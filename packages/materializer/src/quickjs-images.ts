import type { QuickJSContext, QuickJSRuntime, QuickJSWASMModule } from 'quickjs-emscripten-core'
import { perfCount } from '@chronolog/canonical'
import type { QuickJsEngine } from './quickjs-engine.js'

/**
 * Warm QuickJS memory images.
 *
 * Every consensus invocation needs a fresh runtime and context in which the prelude has run and
 * the entry module graph has been compiled and evaluated ("phase 1"), before the per-call `ctx`,
 * arguments and method call ("phase 2"). Phase 1 is a pure function of the image key (modules,
 * builtins, limits, depth), and compiling a 30–80 KB module graph is most of an invocation's cost.
 *
 * An image is the whole linear memory of a dedicated QuickJS WASM instance, byte for byte, captured
 * at the end of a clean phase 1, plus the few JS-side tables (`hostRefs`, callback registrations,
 * lazily cached context handles) that point into it. Restoring the image puts the instance back into
 * exactly the state a fresh phase 1 would have produced, interrupt counter, GC thresholds and memory
 * accounting included, so fuel, memory-limit and stack behaviour of phase 2 are those of a fresh
 * context. The sandbox replays the meter charges phase 1 made (`FuelMeter.record` / `replay`: every usage
 * counter, the units under the caller's cost schedule, exhaustion on the same charge), so a
 * restored call reports the usage of a cold one.
 *
 * Every invocation runs in such an instance and begins with a restore, of its image or of the
 * memory right after instantiation: whatever the engine did to its memory under an earlier call,
 * of any program, topic or log, no later one sees. A restore therefore trusts nothing it finds in
 * the memory, and leaves no byte out because the engine wouldn't use it.
 *
 * Instances are per invocation depth (a nested `ctx.query()` runs in a different instance than its
 * caller, whose WASM frames are live) and shared by every sandbox using the same QuickJS build (`QuickJsEngine`): an
 * image is content-derived and holds no per-call state; each call rebinds the host callbacks.
 */

const PAGE = 65_536

/** All of an instance's memory: what isn't in a run is zero. */
interface MemoryImage {
  readonly runs: readonly { readonly at: number; readonly data: Uint8Array }[]
  readonly bytes: number
}

function heapOf(qjs: QuickJSWASMModule): Uint8Array {
  return (qjs as unknown as { readonly module: { readonly HEAPU8: Uint8Array } }).module.HEAPU8
}

/** Whether the page of `words` that begins at `from` is zero (eight words at a time: a capture reads all of the memory). */
function pageIsZero(words: Int32Array, from: number): boolean {
  for (let w = from, end = from + PAGE / 4; w < end; w += 8) {
    if ((words[w]! | words[w + 1]! | words[w + 2]! | words[w + 3]! | words[w + 4]! | words[w + 5]! | words[w + 6]! | words[w + 7]!) !== 0) return false
  }
  return true
}

function captureMemory(heap: Uint8Array): MemoryImage {
  const runs: { at: number; data: Uint8Array }[] = [], words = new Int32Array(heap.buffer)
  const zero = (page: number): boolean => pageIsZero(words, page * PAGE / 4)
  let bytes = 0
  for (let page = 0, pages = heap.byteLength / PAGE; page < pages; page++) {
    const from = page
    while (page < pages && !zero(page)) page++
    if (page === from) continue
    runs.push({ at: from * PAGE, data: heap.slice(from * PAGE, page * PAGE) })
    bytes += (page - from) * PAGE
  }
  return { runs, bytes }
}

/** Every byte: writing zeros costs less than looking for what isn't zero. */
function restoreMemory(heap: Uint8Array, image: MemoryImage): void {
  let end = 0
  for (const { at, data } of image.runs) {
    heap.fill(0, end, at)
    heap.set(data, at)
    end = at + data.length
  }
  heap.fill(0, end)
}

/**
 * Reads the instance's stack pointer, which the build doesn't export: `cwrap` puts a string argument on
 * the WASM stack, passes its address and takes it off again.
 */
function stackPointerOf(qjs: QuickJSWASMModule): () => number {
  const module = (qjs as unknown as { readonly module: { _chronologStackAt?: (at: number) => void; cwrap(name: string, returns: null, args: ['string']): (text: string) => void } }).module
  let at = 0
  module._chronologStackAt = address => { at = address }
  const read = module.cwrap('chronologStackAt', null, ['string'])
  return () => { at = 0; try { read('') } catch { /* an instance that ended itself: nowhere */ } return at }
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
  readonly #size: number
  readonly #stack: () => number
  readonly #stackTop: number
  readonly images = new Map<string, VmImage<unknown>>()
  /** True while a call runs in this instance (a restore then would corrupt it). */
  busy = false
  retired = false
  /** `watched`: a build that this device wasn't built with (`EngineWatch`), so one that may look at the size of its memory. */
  readonly watched: boolean

  /** `pristine`: the memory of the same build's first instance as it was made, which this one's equals. */
  constructor(engine: QuickJsEngine, qjs: QuickJSWASMModule, readonly pristine = captureMemory(heapOf(qjs))) {
    this.qjs = qjs
    this.watched = engine.watch !== undefined
    this.#stack = engine.watch === undefined ? stackPointerOf(qjs) : () => engine.watch!.stack(qjs)
    this.#stackTop = this.#stack()
    this.#size = heapOf(qjs).byteLength
  }

  /** Begin a call: back to `image`, or to the state right after instantiation, to build a new one. */
  begin(image: VmImage<unknown> | undefined): void {
    this.busy = true
    if (image !== undefined) this.#restore(image)
    else restoreMemory(heapOf(this.qjs), this.pristine)
  }

  /**
   * End a call. Beside its memory an instance keeps its stack pointer: one that didn't come back to the
   * top lost frames (a trap, the host's stack overflowing), and the instance is replaced.
   */
  end(corrupted: boolean): void {
    this.busy = false
    if (heapOf(this.qjs).byteLength !== this.#size) grown.add(this)
    if (corrupted || this.#stack() !== this.#stackTop) retireVmImageSlot(this)
  }

  capture<Shell>(key: string, shell: Shell, runtime: QuickJSRuntime, context: QuickJSContext): VmImage<Shell> {
    const rt = runtime as unknown as RuntimeInternals
    const image: VmImage<Shell> = {
      key,
      slot: this,
      shell,
      memory: captureMemory(heapOf(this.qjs)),
      runtime,
      context,
      hostRefs: copyHostRefs(rt.hostRefs),
      contextFields: CONTEXT_CACHE_FIELDS.map(f => (context as unknown as Record<string, unknown>)[f]),
    }
    perfCount('vm.image.capture')
    return image
  }

  /** Put `image` back into this instance's memory and re-point the JS-side tables at it. */
  #restore(image: VmImage<unknown>): void {
    restoreMemory(heapOf(this.qjs), image.memory)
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

/** Bytes of all retained images (each holds only its non-zero pages, ~1–3 MiB). */
const IMAGE_BYTES = 48 * 1024 * 1024
let retainedBytes = 0
/** Insertion-ordered LRU of every retained image across slots. */
const lru = new Map<VmImage<unknown>, true>()

function evict(): void {
  for (const image of lru.keys()) {
    if (retainedBytes <= IMAGE_BYTES) break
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
  if (image.memory.bytes > IMAGE_BYTES) return
  const previous = image.slot.images.get(image.key)
  if (previous !== undefined) dropImage(previous)
  image.slot.images.set(image.key, image)
  lru.set(image, true)
  retainedBytes += image.memory.bytes
  evict()
}

/** Abandon a slot: its instance can't be put back, or a new one takes its place. */
function retireVmImageSlot(slot: VmImageSlot): void {
  slot.retired = true
  for (const image of [...slot.images.values()]) dropImage(image)
}

/** The instances, of whichever build, whose memory grew under the top-level call that runs. It never shrinks again. */
const grown = new Set<VmImageSlot>()

/** Whether a build that can tell runs in more memory than it began with. Then nothing kept from before stands for running it: not every device has kept the same. */
export function vmMemoryShows(): boolean {
  for (const slot of grown) if (slot.watched) return true
  return false
}

/** An instance of our own build keeps its images and its memory up to this size, since no program can tell; clearing it costs less than making another. */
const KEPT_BYTES = 8 * 1024 * 1024

/** End a top-level call: the next one finds each instance that shows it at its first size, and one large heap isn't cleared before each small call. */
export function endTopCall(): void {
  for (const slot of grown) if (slot.watched || heapOf(slot.qjs).byteLength > KEPT_BYTES) retireVmImageSlot(slot)
  grown.clear()
}

interface SlotSet {
  pristine?: MemoryImage
  readonly slots: (VmImageSlot | undefined)[]
  readonly pending: (Promise<void> | undefined)[]
}

const engineSlots = new WeakMap<QuickJsEngine, SlotSet>()

function slotSet(engine: QuickJsEngine): SlotSet {
  let set = engineSlots.get(engine)
  if (set === undefined) engineSlots.set(engine, set = { slots: [], pending: [] })
  return set
}

/** The idle instance for a call at `depth`; undefined where `prepareVmSlots` has to make one first. */
export function vmImageSlot(engine: QuickJsEngine, depth: number): VmImageSlot | undefined {
  const slot = slotSet(engine).slots[depth]
  return slot === undefined || slot.retired || slot.busy ? undefined : slot
}

/** The depths at which a top-level call finds no instance as it was made: a call and one nested query always have theirs. */
function depthsWanting({ slots }: SlotSet): number[] {
  const wanting: number[] = []
  for (let depth = 0; depth < Math.max(2, slots.length); depth++) {
    const slot = slots[depth]
    if (slot === undefined ? depth < 2 : slot.retired || slot.busy) wanting.push(depth)
  }
  return wanting
}

/** Whether a top-level call can begin. */
export function vmSlotsReady(engine: QuickJsEngine): boolean {
  return depthsWanting(slotSet(engine)).length === 0
}

/** Make the instances that `vmSlotsReady` misses, and the first one for `depth`. No call runs while this waits, so one still busy was given up. */
export async function prepareVmSlots(engine: QuickJsEngine, depth = 0): Promise<void> {
  const set = slotSet(engine), { slots, pending } = set
  const wanting = new Set(depthsWanting(set))
  if (slots[depth] === undefined) wanting.add(depth)
  await Promise.all([...wanting].map(d => pending[d] ??= engine.create().then(qjs => {
    if (slots[d] !== undefined) retireVmImageSlot(slots[d])
    slots[d] = new VmImageSlot(engine, qjs, set.pristine)
    set.pristine ??= slots[d].pristine
  }).finally(() => { pending[d] = undefined })))
}
