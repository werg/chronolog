import {
  newQuickJSWASMModuleFromVariant,
  newVariant,
  type QuickJSContext,
  type QuickJSRuntime,
  type QuickJSSyncVariant,
  type QuickJSWASMModule,
} from 'quickjs-emscripten-core'
import baseVariant from '@jitl/quickjs-ng-wasmfile-release-sync'
import { perfCount } from '@chronolog/canonical'

/**
 * Warm QuickJS memory images.
 *
 * Every consensus invocation needs a fresh runtime and context in which the prelude has run and
 * the entry module graph has been compiled and evaluated ("phase 1"), before the per-call `ctx`,
 * arguments and method call ("phase 2"). Phase 1 is a pure function of the image key (modules,
 * builtins, limits, depth), and compiling a 30–80 KB module graph is most of an invocation's cost.
 *
 * An image is the live linear memory (static data and malloc heap, byte for byte; see
 * `MemoryLayout`) of a dedicated QuickJS WASM instance captured at the end of a clean phase 1, plus the few JS-side tables (`hostRefs`, callback registrations, lazily cached
 * context handles) that point into it. Restoring the image puts the instance back into exactly the
 * state a fresh phase 1 would have produced, interrupt counter, GC thresholds and memory accounting
 * included, so fuel, memory-limit and stack behaviour of phase 2 are those of a fresh context. The
 * sandbox replays the meter charges phase 1 made (`FuelMeter.record` / `replay`: every usage
 * counter, the units under the caller's cost schedule, exhaustion on the same charge), so a
 * restored call reports the usage of a cold one.
 *
 * Instances are per invocation depth (a nested `ctx.query()` restores a different instance while
 * its caller's WASM frames are live) and shared by every sandbox using the same QuickJS build: an
 * image is content-derived and holds no per-call state; each call rebinds the host callbacks.
 */

const PAGE = 65_536
const MAX_DEPTH = 5

/**
 * Where an instance's live memory is, found once per instance by probing its allocator: static
 * data `[0, staticPages)`, the shadow stack below `heapBasePage`, and the malloc heap from
 * `heapBasePage` up to the `sbrk` break (read from `sbrkAddr`). Without a layout every page is
 * restored byte for byte.
 *
 * With one, a restore is exact on all live memory and skips dead memory: the shadow stack (empty
 * whenever control is in JS; only pages the last call dirtied are cleared) and everything above the
 * image's break (never-allocated memory, which malloc and calloc never assume to be zero).
 */
interface MemoryLayout {
  readonly staticPages: number
  readonly heapBasePage: number
  readonly sbrkAddr: number
}

interface MemoryImage {
  /** Page index -> bytes of the non-zero pages of the image's live memory (undefined = zero page). */
  readonly pages: readonly (Uint8Array | undefined)[]
  /** Pages restored exactly: `[0, endPage)` without a layout, the live ranges with one. */
  readonly endPage: number
  readonly bytes: number
}

const heapWordsCache = new WeakMap<ArrayBufferLike, Int32Array>()
function wordsOf(heap: Uint8Array): Int32Array {
  let words = heapWordsCache.get(heap.buffer)
  if (words === undefined) {
    words = new Int32Array(heap.buffer)
    heapWordsCache.set(heap.buffer, words)
  }
  return words
}

const STATIC_PROBE_BYTES = 4 * PAGE
const HEAP_PROBE_BYTES = 4 * PAGE

function heapOf(qjs: QuickJSWASMModule): Uint8Array {
  return (qjs as unknown as { readonly module: { readonly HEAPU8: Uint8Array } }).module.HEAPU8
}

interface EmscriptenAllocator { _malloc(bytes: number): number; _free(ptr: number): void }

/** Probe a fresh instance's allocator for its memory layout (null when it is not the expected one). */
function probeLayout(qjs: QuickJSWASMModule): MemoryLayout | null {
  const mod = (qjs as unknown as { readonly module: EmscriptenAllocator & { readonly HEAPU8: Uint8Array } }).module
  const statics = (): Int32Array => new Int32Array(mod.HEAPU8.buffer, 0, STATIC_PROBE_BYTES >>> 2).slice()
  const before = statics()
  const first = mod._malloc(16)
  const big = mod._malloc(HEAP_PROBE_BYTES)
  const grown = statics()
  mod._free(big)
  const freed = statics()
  mod._free(first)
  if (first === 0 || big === 0) return null
  // The break moved past the probe and stayed there (dlmalloc keeps its top chunk).
  const candidates: number[] = []
  for (let i = 0; i < grown.length; i++) {
    if (grown[i]! > before[i]! && grown[i]! >= big + HEAP_PROBE_BYTES && grown[i]! <= mod.HEAPU8.byteLength && freed[i] === grown[i]) candidates.push(i)
  }
  if (candidates.length !== 1) return null
  const sbrkAddr = candidates[0]! * 4
  const heapBasePage = Math.floor(first / PAGE)
  // Static data ends at the last non-zero page below the stack; keep one page of margin for .bss.
  const heap = mod.HEAPU8
  let lastStatic = 0
  for (let p = 0; p < heapBasePage; p++) if (!pageIsZero(heap, p)) lastStatic = p
  const staticPages = Math.max(lastStatic, Math.floor(sbrkAddr / PAGE)) + 2
  if (staticPages >= heapBasePage - 1) return null
  return { staticPages, heapBasePage, sbrkAddr }
}

const WORDS_PER_PAGE = PAGE >>> 2

function pageIsZero(heap: Uint8Array, page: number): boolean {
  const words = wordsOf(heap)
  const start = page * WORDS_PER_PAGE
  const end = start + WORDS_PER_PAGE
  for (let w = start; w < end; w++) if (words[w] !== 0) return false
  return true
}

function breakPage(heap: Uint8Array, layout: MemoryLayout): number {
  const brk = wordsOf(heap)[layout.sbrkAddr >>> 2]!
  return Math.min(Math.ceil(brk / PAGE), heap.byteLength / PAGE)
}

function captureMemory(heap: Uint8Array, layout: MemoryLayout | null): MemoryImage {
  const endPage = layout === null ? heap.byteLength / PAGE : breakPage(heap, layout)
  const pages = new Array<Uint8Array | undefined>(endPage)
  let nonZero = 0
  for (let p = 0; p < endPage; p++) {
    if (layout !== null && p >= layout.staticPages && p < layout.heapBasePage) continue
    if (pageIsZero(heap, p)) continue
    pages[p] = heap.slice(p * PAGE, (p + 1) * PAGE)
    nonZero++
  }
  return { pages, endPage, bytes: nonZero * PAGE }
}

function restorePages(heap: Uint8Array, image: MemoryImage, from: number, to: number): void {
  const pages = image.pages
  for (let p = from; p < to; p++) {
    const data = pages[p]
    if (data !== undefined) heap.set(data, p * PAGE)
    else heap.fill(0, p * PAGE, (p + 1) * PAGE)
  }
}

function restoreMemory(heap: Uint8Array, image: MemoryImage, layout: MemoryLayout | null): void {
  if (layout === null) {
    restorePages(heap, image, 0, image.endPage)
    // Memory grown since the capture was absent (zero) in the image.
    if (image.endPage * PAGE < heap.byteLength) heap.fill(0, image.endPage * PAGE)
    return
  }
  restorePages(heap, image, 0, layout.staticPages)
  // Shadow stack: clear the pages the last calls dirtied (contiguous below the stack top).
  let low = layout.heapBasePage
  while (low > layout.staticPages && !pageIsZero(heap, low - 1)) low--
  if (low < layout.heapBasePage) heap.fill(0, low * PAGE, layout.heapBasePage * PAGE)
  restorePages(heap, image, layout.heapBasePage, image.endPage)
}

/** The JS-side `quickjs-emscripten-core@0.32.0` state that refers into an instance's memory. */
interface HostRefTable { nextId: number; freelist: number[]; groups: Map<number, Map<number, unknown>> }
interface RuntimeInternals {
  readonly rt: { readonly value: number }
  readonly cToHostCallbacks: unknown
  hostRefs: HostRefTable
}
interface ContextInternals {
  readonly ctx: { readonly value: number }
  readonly cToHostCallbacks: unknown
}
interface ModuleCallbacks {
  setRuntimeCallbacks(rt: number, callbacks: unknown): void
  setContextCallbacks(ctx: number, callbacks: unknown): void
}
/** Lazily created context handles; any created after the capture point into restored memory. */
const CONTEXT_CACHE_FIELDS = ['_global', '_BigInt', '_Symbol', '_SymbolIterator', '_SymbolAsyncIterator'] as const

function cloneHostRefGroups(source: Map<number, Map<number, unknown>>): Map<number, Map<number, unknown>> {
  const groups = new Map<number, Map<number, unknown>>()
  for (const [id, group] of source) groups.set(id, new Map(group))
  return groups
}

function copyHostRefs(table: HostRefTable): HostRefTable {
  return {
    nextId: table.nextId,
    freelist: table.freelist.slice(),
    groups: cloneHostRefGroups(table.groups),
  }
}

/** A captured phase-1 state and the JS objects that address it. `shell` is the sandbox's VM shell. */
export interface VmImage<Shell> {
  readonly key: string
  readonly slot: VmImageSlot
  readonly shell: Shell
  readonly memory: MemoryImage
  readonly runtime: QuickJSRuntime
  readonly context: QuickJSContext
  readonly hostRefs: HostRefTable
  readonly contextFields: readonly unknown[]
}

/** One dedicated QuickJS instance (per depth) whose memory holds at most one image at a time. */
export class VmImageSlot {
  readonly qjs: QuickJSWASMModule
  readonly #layout: MemoryLayout | null
  readonly #pristine: MemoryImage
  readonly images = new Map<string, VmImage<unknown>>()
  /** True while a call runs in this instance (a restore then would corrupt it). */
  busy = false
  retired = false

  constructor(qjs: QuickJSWASMModule) {
    this.qjs = qjs
    this.#layout = probeLayout(qjs)
    this.#pristine = captureMemory(heapOf(qjs), this.#layout)
  }

  /** Back to the state right after instantiation, to build a new image. */
  resetToPristine(): void {
    restoreMemory(heapOf(this.qjs), this.#pristine, this.#layout)
  }

  capture<Shell>(key: string, shell: Shell, runtime: QuickJSRuntime, context: QuickJSContext): VmImage<Shell> {
    const rt = runtime as unknown as RuntimeInternals
    const image: VmImage<Shell> = {
      key,
      slot: this,
      shell,
      memory: captureMemory(heapOf(this.qjs), this.#layout),
      runtime,
      context,
      hostRefs: copyHostRefs(rt.hostRefs),
      contextFields: CONTEXT_CACHE_FIELDS.map(f => (context as unknown as Record<string, unknown>)[f]),
    }
    perfCount('vm.image.capture')
    return image
  }

  /** Put `image` back into this instance's memory and re-point the JS-side tables at it. */
  restore(image: VmImage<unknown>): void {
    restoreMemory(heapOf(this.qjs), image.memory, this.#layout)
    const rt = image.runtime as unknown as RuntimeInternals
    const ctx = image.context as unknown as ContextInternals
    rt.hostRefs.nextId = image.hostRefs.nextId
    rt.hostRefs.freelist = image.hostRefs.freelist.slice()
    rt.hostRefs.groups = cloneHostRefGroups(image.hostRefs.groups)
    const fields = image.context as unknown as Record<string, unknown>
    for (let i = 0; i < CONTEXT_CACHE_FIELDS.length; i++) fields[CONTEXT_CACHE_FIELDS[i]!] = image.contextFields[i]
    // Images built from the same pristine state share runtime/context addresses: re-register.
    const callbacks = (this.qjs as unknown as { readonly callbacks: ModuleCallbacks }).callbacks
    callbacks.setRuntimeCallbacks(rt.rt.value, rt.cToHostCallbacks)
    callbacks.setContextCallbacks(ctx.ctx.value, ctx.cToHostCallbacks)
  }
}

/** Default byte budget of all retained images (each holds only its non-zero pages, ~1–3 MiB). */
export const DEFAULT_VM_IMAGE_BUDGET_BYTES = 48 * 1024 * 1024

let budgetBytes = DEFAULT_VM_IMAGE_BUDGET_BYTES
let retainedBytes = 0
/** Insertion-ordered LRU of every retained image across slots. */
const lru = new Map<VmImage<unknown>, true>()

/**
 * Set the byte budget of retained warm QuickJS images for this process (0 disables them; the
 * default is `DEFAULT_VM_IMAGE_BUDGET_BYTES`). Images never change results, only speed.
 */
export function setVmImageBudget(bytes: number): void {
  if (!Number.isSafeInteger(bytes) || bytes < 0) throw new Error('VM_IMAGE_BUDGET_INVALID')
  budgetBytes = bytes
  evict()
}

export function vmImageBudget(): number { return budgetBytes }

function evict(): void {
  for (const image of lru.keys()) {
    if (retainedBytes <= budgetBytes) break
    dropImage(image)
  }
}

function dropImage(image: VmImage<unknown>): void {
  if (!lru.delete(image)) return
  retainedBytes -= image.memory.bytes
  if (image.slot.images.get(image.key) === image) image.slot.images.delete(image.key)
}

/** Look up an image (and mark it recently used). */
export function touchVmImage<Shell>(slot: VmImageSlot, key: string): VmImage<Shell> | undefined {
  const image = slot.images.get(key)
  if (image === undefined) return undefined
  lru.delete(image)
  lru.set(image, true)
  return image as VmImage<Shell>
}

export function retainVmImage(image: VmImage<unknown>): void {
  if (image.memory.bytes > budgetBytes) return
  const previous = image.slot.images.get(image.key)
  if (previous !== undefined) dropImage(previous)
  image.slot.images.set(image.key, image)
  lru.set(image, true)
  retainedBytes += image.memory.bytes
  evict()
}

/** Abandon a slot whose instance may be corrupted (host-native stack overflow). */
export function retireVmImageSlot(slot: VmImageSlot): void {
  slot.retired = true
  for (const image of [...slot.images.values()]) dropImage(image)
}

interface SlotSet {
  readonly slots: (VmImageSlot | undefined)[]
  readonly pending: (Promise<void> | undefined)[]
}

const defaultSlots: SlotSet = { slots: [], pending: [] }
const moduleSlots = new WeakMap<WebAssembly.Module, SlotSet>()

function slotSet(wasmModule: WebAssembly.Module | undefined): SlotSet {
  if (wasmModule === undefined) return defaultSlots
  let set = moduleSlots.get(wasmModule)
  if (set === undefined) {
    set = { slots: [], pending: [] }
    moduleSlots.set(wasmModule, set)
  }
  return set
}

/** The idle image slot for `depth`, or undefined (then starts instantiating one for next time). */
export function vmImageSlot(wasmModule: WebAssembly.Module | undefined, depth: number): VmImageSlot | undefined {
  if (budgetBytes === 0 || depth >= MAX_DEPTH) return undefined
  const set = slotSet(wasmModule)
  const slot = set.slots[depth]
  if (slot !== undefined && !slot.retired) return slot.busy ? undefined : slot
  void ensureVmImageSlot(wasmModule, depth)
  return undefined
}

/** Whether the image slot for `depth` is already instantiated (sync fast-path check). */
export function hasVmImageSlot(wasmModule: WebAssembly.Module | undefined, depth: number): boolean {
  if (budgetBytes === 0 || depth >= MAX_DEPTH) return true
  const existing = slotSet(wasmModule).slots[depth]
  return existing !== undefined && !existing.retired
}

/** Instantiate the image slot for `depth` (idempotent). */
export function ensureVmImageSlot(wasmModule: WebAssembly.Module | undefined, depth: number): Promise<void> {
  if (budgetBytes === 0 || depth >= MAX_DEPTH) return Promise.resolve()
  const set = slotSet(wasmModule)
  const existing = set.slots[depth]
  if (existing !== undefined && !existing.retired) return Promise.resolve()
  const pending = set.pending[depth]
  if (pending !== undefined) return pending
  const syncBase = baseVariant as unknown as QuickJSSyncVariant
  const created = (wasmModule === undefined
    ? newQuickJSWASMModuleFromVariant(syncBase)
    : newQuickJSWASMModuleFromVariant(newVariant(syncBase, { wasmModule })))
    .then(qjs => { set.slots[depth] = new VmImageSlot(qjs) })
    .catch(() => { /* images are an optimization; invocations take the fresh path */ })
    .finally(() => { set.pending[depth] = undefined })
  set.pending[depth] = created
  return created
}
