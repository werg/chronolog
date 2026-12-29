/**
 * Pausing, metering and page checks in one pass (docs/OWN_PAUSING.md).
 *
 * All compilation, body walking, counted-loop analysis, frame-layout calculation, part emission,
 * and resume-module emission run in the single authoritative Rust implementation inside
 * `wasm-passes.wasm` (`proofs/system/core/src/pausing.rs`). This module provides the thin host
 * bridge, frame packing/unpacking, and runtime constants.
 */
import { VAL_F32 as F32, VAL_F64 as F64, VAL_I32 as I32, VAL_I64 as I64, VAL_V128 as V128, type FunctionType, type NumericType } from './wasm-rules.js'
import { assertWasmCompilable } from './wasm-compile-budget.js'
import {
  WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT,
  WASM_MAX_CALL_DEPTH, WasmModuleRejectedError, type WasmInstrumentationOptions,
} from './wasm-instrumentation.js'
import {
  rustPausingActiveData, rustPausingCompile, rustPausingEmit, rustPausingEmitPart,
  rustPausingFramesOf, rustPausingOpen, rustPausingResumeModule, rustPausingWorks,
  type RustPausingMeta,
} from './wasm-passes.js'

const reject = (reason: string): never => { throw new WasmModuleRejectedError(reason) }

/** Where both modules and the host find what they share. */
export const PAUSE_MODULE = '__chronolog_pause'
/** The functions a resume module calls, by their index in the source. */
export const PAUSE_FUNCTIONS = '__chronolog_pause_function'
const own = (name: string): string => `${PAUSE_MODULE}_${name}`
export const PAUSE_TAG = own('tag')
export const PAUSE_FRAMES = own('frames')
export const PAUSE_FRAMES_END = own('frames_end')
export const PAUSE_SLICE = own('slice')
export const PAUSE_MEMORY = own('memory')
export const PAUSE_TABLE = own('table')
const PAUSE_CALLEES = own('callees'), PAUSE_PART = own('callees_part'), CALLEES_AT_ONCE = 256

/** The functions of the program or library with these exports that a resumed form calls (`PausingResumeModule.callees`), by their names in `PAUSE_FUNCTIONS`. */
export function pausingCallees(exports: Readonly<Record<string, unknown>>, callees: readonly number[]): Record<string, WebAssembly.ExportValue> {
  const table = exports[PAUSE_CALLEES] as WebAssembly.Table, part = exports[PAUSE_PART] as (part: number) => void, functions: Record<string, WebAssembly.ExportValue> = {}
  let there = -1
  for (const c of callees) {
    const wanted = Math.floor(c / CALLEES_AT_ONCE)
    if (wanted !== there) part(there = wanted)
    functions[c] = table.get(c % CALLEES_AT_ONCE) as WebAssembly.ExportValue
  }
  return functions
}

export const PAUSE_STOP = own('stop')
export const PAUSE_LIMIT = own('limit')
export const pauseGlobal = (index: number): string => own(`global_${index}`)
export const PAUSE_ABSENT = own('absent')
export const PAUSE_MISS = own('miss')
export const PAUSE_STALE = own('stale')
export const PAUSE_SIGNAL = own('signal')
export const pauseGlobalBits = (index: number): { readonly get: string; readonly set: string } => ({ get: own(`global_${index}_bits`), set: own(`global_${index}_set_bits`) })
export const PAUSE_RESUMED = own('resumed')

/** Makes room in the program's table for the resumed form of the function `number`. */
export function roomForResumed(exports: Readonly<Record<string, unknown>>, number: number): void {
  const table = exports[PAUSE_RESUMED] as WebAssembly.Table
  if (number >= table.length) table.grow(number + 1 - table.length)
}

const TYPE_NAME: Readonly<Record<NumericType, string>> = { [I32]: 'i32', [I64]: 'i64', [F32]: 'f32', [F64]: 'f64', [V128]: 'v128' }
export const pauseResume = (results: readonly NumericType[]): string => own(`resume_${results.map(t => TYPE_NAME[t]).join('_')}`)
export const pauseReturn = (results: readonly NumericType[]): string => own(`return_${results.map(t => TYPE_NAME[t]).join('_')}`)
export const PAUSE_BASE = own('base')
export const PAUSE_DEEPEST = own('deepest')
export const pauseDeep = (name: string): string => own(`deep_${name}`)
export const PAUSE_EXPORTED = own('exported')
export const PAUSE_SHARED: readonly string[] = [WASM_FUEL_GLOBAL_EXPORT, WASM_DEPTH_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT, PAUSE_SLICE, PAUSE_FRAMES_END, PAUSE_LIMIT, PAUSE_DEEPEST, PAUSE_FRAMES, PAUSE_ABSENT, PAUSE_RESUMED, PAUSE_TAG]
export const PAUSE_FRAMES_BASE = 16
const MOST_FRAME_PAGES = 1024
export const PAUSE_MOST_FRAME_BYTES = MOST_FRAME_PAGES * 65_536
const LEAF_DEPTH = 16
export const PAUSE_STACK_DEPTH = WASM_MAX_CALL_DEPTH - LEAF_DEPTH
export const PAUSE_ROOM = PAUSE_STACK_DEPTH / 2

export interface PausingOptions extends Pick<WasmInstrumentationOptions, 'allowWasiImports' | 'allowProcImports' | 'allowHttpWait'> {
  readonly memoryMaxBytes: number
  readonly pages?: 'checked' | 'proved'
  readonly maxDepth?: number
  readonly stackBytes?: number
  readonly linking?: 'main' | 'side'
  readonly forks?: boolean
  readonly exactTrap?: boolean
}

export const CALL_STOPS = -1
export const LEAVES = 2n ** 63n - 1n

export interface PausingProgram extends PausingCode, PausingFrames {
  readonly bytes: Uint8Array<ArrayBuffer>
  readonly source: Uint8Array<ArrayBuffer>
  readonly pages: PausingOptions['pages'] | undefined
}

export interface PausingCode {
  readonly emit: (parts?: readonly PausingPart[]) => Generator<void, Uint8Array<ArrayBuffer>, void>
  readonly entries: ReadonlyMap<string, FunctionType>
  readonly exported: ReadonlyMap<string, { readonly slot: number } | { readonly constant: number }>
  readonly globals: readonly { readonly index: number; readonly type: NumericType }[]
  readonly functions: number
  readonly maxDepth: number
  readonly framePages: number
  readonly memoryLimits: { readonly min: number; readonly max: number }
  readonly tableLimits: { readonly min: number; readonly max: number | null } | null
  readonly applyData: (memory: Uint8Array) => void
  framesOf(number: number): FunctionFrames
  readonly interrupt: number
  numberOf(name: string): number
  resumeModule(functions?: Iterable<number>): PausingResumeModule
}

export interface PausingFrames {
  frames(raw: Uint8Array): PausingFrame[]
  withSignals(frames: Uint8Array): Uint8Array
  packFrames(written: Uint8Array): Uint8Array<ArrayBuffer>
  unpackFrames(frames: Uint8Array, entry: string): { readonly bytes: Uint8Array<ArrayBuffer>; readonly functions: ReadonlySet<number> } | null
}

export interface PausingFrame {
  readonly number: number
  readonly results: readonly NumericType[]
  readonly weight: number
  readonly bytes: Uint8Array
}

export interface PausingResumeModule {
  readonly bytes: Uint8Array<ArrayBuffer>
  readonly callees: readonly number[]
  readonly exported: readonly number[]
}

interface FrameValue { readonly local: number; readonly height: number; readonly type: NumericType; readonly at: number }
interface FrameLayout { readonly values: readonly FrameValue[]; readonly size: number }
interface SiteFrame { readonly values: readonly FrameValue[]; readonly size: number; readonly callee: { readonly number: number; readonly type: string } | null; readonly between: boolean }
export interface FunctionFrames { readonly layout: FrameLayout; readonly weight: number; readonly results: readonly NumericType[]; readonly type: string; readonly sites: ReadonlyMap<number, SiteFrame>; readonly returning: boolean }

interface EmittedBodies { readonly widest: number; readonly widestOwn: number; readonly heaviest: number }

export interface PausingWork {
  readonly key: number
  readonly outline: Uint8Array
  readonly options: { readonly linking: PausingOptions['linking'] | undefined; readonly forks: boolean; readonly pages: number; readonly checks: PausingOptions['pages'] | undefined; readonly exactTrap: boolean }
  readonly heights: Int32Array
  readonly from: number
  readonly lengths: Uint32Array
  readonly bodies: Uint8Array
}

export interface PausingPart extends EmittedBodies {
  readonly types: readonly FunctionType[]
  readonly functionTypes: Uint32Array
  readonly lengths: Uint32Array
  readonly code: Uint8Array
  readonly marks: Float64Array
}

export type EmitElsewhere = (works: readonly PausingWork[]) => Promise<readonly PausingPart[] | null>

export const ELSEWHERE_BYTES = 1 << 20
let lastKey = 0

const sizeOf = (t: NumericType): number => t === V128 ? 16 : t === I64 || t === F64 ? 8 : 4

function wrapPausingCode(
  source: Uint8Array,
  initialMeta: RustPausingMeta,
  pages: PausingOptions['pages'] | undefined,
  exactTrap: boolean,
  importMemory: boolean,
): PausingCode {
  let cacheKey = initialMeta.key
  const withOpen = <T>(fn: (key: bigint) => T | null): T => {
    const first = fn(cacheKey)
    if (first !== null) return first
    cacheKey = rustPausingOpen(source, pages, exactTrap, importMemory, reject).key
    const second = fn(cacheKey)
    if (second === null) return reject('pausing_cache_miss')
    return second
  }
  const knownFrames = new Map<number, FunctionFrames>()
  let cachedData: readonly { readonly offset: number; readonly bytes: Uint8Array }[] | null = null
  const entries = initialMeta.entries as ReadonlyMap<string, FunctionType>
  const globals = initialMeta.globals as readonly { readonly index: number; readonly type: NumericType }[]
  return {
    // eslint-disable-next-line require-yield
    *emit(parts?: readonly PausingPart[]): Generator<void, Uint8Array<ArrayBuffer>, void> {
      const program = withOpen(k => rustPausingEmit(k, parts, reject))
      assertWasmCompilable(program)
      return program
    },
    entries,
    exported: initialMeta.exported,
    globals,
    functions: initialMeta.functions,
    maxDepth: initialMeta.maxDepth,
    framePages: initialMeta.framePages,
    memoryLimits: initialMeta.memoryLimits,
    tableLimits: initialMeta.tableLimits,
    applyData(memory: Uint8Array): void {
      if (cachedData === null) cachedData = withOpen(k => rustPausingActiveData(k, reject))
      for (const seg of cachedData) {
        if (seg.offset + seg.bytes.byteLength > memory.byteLength) reject('data_offset')
        memory.set(seg.bytes, seg.offset)
      }
    },
    framesOf(number: number): FunctionFrames {
      let of = knownFrames.get(number)
      if (of === undefined) {
        of = withOpen(k => rustPausingFramesOf(k, number, reject)) as unknown as FunctionFrames
        knownFrames.set(number, of)
      }
      return of
    },
    interrupt: initialMeta.interrupt,
    numberOf(name: string): number {
      return initialMeta.exportNumbers.get(name) ?? -1
    },
    resumeModule(wanted?: Iterable<number>): PausingResumeModule {
      const list = wanted === undefined ? undefined : Array.from(wanted)
      const res = withOpen(k => rustPausingResumeModule(k, list, reject))
      assertWasmCompilable(res.bytes)
      return res
    },
  }
}

export function compilePausing(bytes: Uint8Array, options: PausingOptions): PausingProgram {
  const { meta, bytes: made, source } = rustPausingCompile(bytes, options, undefined, reject)
  assertWasmCompilable(made)
  const code = wrapPausingCode(source, meta, options.pages, options.exactTrap === true, false)
  return { ...code, ...framesIn([{ base: 0, code }]), bytes: made, pages: options.pages, source }
}

export async function compilePausingElsewhere(bytes: Uint8Array, options: PausingOptions, elsewhere: EmitElsewhere): Promise<PausingProgram> {
  const prepared = rustPausingWorks(bytes, options, reject)
  let parts: readonly PausingPart[] | null = null
  if (prepared !== null) {
    const key = ++lastKey
    const pages = Math.floor(options.memoryMaxBytes / 65_536)
    const workOptions = { linking: options.linking, forks: options.forks === true, pages, checks: options.pages, exactTrap: options.exactTrap === true }
    const works: PausingWork[] = prepared.works.map(w => ({
      key,
      outline: prepared.outline,
      options: workOptions,
      heights: prepared.heights,
      from: w.from,
      lengths: w.lengths,
      bodies: w.bodies,
    }))
    parts = await elsewhere(works)
  }
  // Parts that came were made of what the split checked. Without them the module is checked and rewritten here, in one
  const { meta, bytes: made, source } = rustPausingCompile(bytes, options, parts ?? undefined, reject, parts === null ? undefined : prepared?.heights)
  assertWasmCompilable(made)
  const code = wrapPausingCode(source, meta, options.pages, options.exactTrap === true, false)
  return { ...code, ...framesIn([{ base: 0, code }]), bytes: made, pages: options.pages, source }
}

export function openPausing(source: Uint8Array, pages?: PausingOptions['pages'], exactTrap = false, importMemory = false): PausingCode & PausingFrames {
  const meta = rustPausingOpen(source, pages, exactTrap, importMemory, reject)
  const code = wrapPausingCode(source, meta, pages, exactTrap, importMemory)
  return { ...code, ...framesIn([{ base: 0, code }]) }
}

export function emitPausingPart({ outline, options, heights, from, lengths, bodies }: PausingWork): PausingPart {
  return rustPausingEmitPart(
    outline,
    options.linking,
    options.forks,
    options.pages,
    options.checks,
    options.exactTrap,
    heights,
    from,
    lengths,
    bodies,
    reject,
  ) as PausingPart
}

/** A module of a process: its first number among the functions of all (`PAUSE_BASE`). */
export interface PausingModule { readonly base: number; readonly code: PausingCode }

/** Reads and writes the frames of a process of these modules, the program first, by rising `base`. The list may grow. */
export function framesIn(modules: readonly PausingModule[]): PausingFrames {
  const main = modules[0]!.code
  const moduleOf = (number: number): PausingModule | undefined => {
    let from = 0, to = modules.length
    while (to - from > 1) { const middle = (from + to) >>> 1; if (modules[middle]!.base <= number) from = middle; else to = middle }
    const found = modules[from]!
    return number < found.base + found.code.functions ? found : undefined
  }
  const framesOf = (number: number): FunctionFrames => { const { base, code } = moduleOf(number)!; return code.framesOf(number - base) }
  const packFrames = (written: Uint8Array): Uint8Array<ArrayBuffer> => {
    const view = new DataView(written.buffer, written.byteOffset, written.length), out = new Uint8Array(written.length)
    let to = out.length
    for (let end = written.length; end > 0;) {
      const { layout, sites } = framesOf(view.getUint32(end - 4, true)), { values, size } = sites.get(view.getUint32(end - 8, true))!
      const from = end - layout.size
      to -= size
      let at = to
      for (const v of values) { const n = sizeOf(v.type); out.set(written.subarray(from + v.at, from + v.at + n), at); at += n }
      out.set(written.subarray(end - 8, end), at)
      end = from
    }
    return out.slice(to)
  }
  const frameList = (raw: Uint8Array): PausingFrame[] => {
    const view = new DataView(raw.buffer, raw.byteOffset, raw.length), list: PausingFrame[] = []
    for (let end = raw.length; end > 0;) {
      const number = view.getUint32(end - 4, true), { layout, weight, results } = framesOf(number)
      list.push({ number, results, weight, bytes: raw.subarray(end - layout.size, end) })
      end -= layout.size
    }
    return list
  }
  const unpackFrames = (frames: Uint8Array, entry: string): { readonly bytes: Uint8Array<ArrayBuffer>; readonly functions: ReadonlySet<number> } | null => {
    const view = new DataView(frames.buffer, frames.byteOffset, frames.length), functions = new Set<number>()
    const list: { readonly layout: FrameLayout; readonly values: readonly FrameValue[]; readonly start: number; readonly size: number }[] = []
    let between = false, deep = 0
    let callee: { readonly number: number; readonly type: string } | null = { number: main.numberOf(entry), type: '' }
    for (let end = frames.length; end > 0;) {
      if (end < 8) return null
      const number = view.getUint32(end - 4, true)
      const module = moduleOf(number)
      if (module === undefined) return null
      const { layout, weight, type, returning, sites } = module.code.framesOf(number - module.base), found = sites.get(view.getUint32(end - 8, true))
      if (returning || (callee === null ? !between || number !== main.interrupt : callee.number >= 0 ? number !== callee.number : type !== callee.type)) return null
      if (found === undefined || found.size > end || (deep += weight) > main.maxDepth) return null
      between = found.between
      callee = found.callee === null || found.callee.number < 0 ? found.callee : { number: module.base + found.callee.number, type: '' }
      functions.add(number)
      list.push({ layout, values: found.values, start: end - found.size, size: found.size })
      end -= found.size
    }
    if (callee !== null) return null
    const bytes = new Uint8Array(list.reduce((n, f) => n + f.layout.size, 0))
    let end = bytes.length
    for (const { layout, values, start, size } of list) {
      let at = start
      for (const v of values) { const n = sizeOf(v.type); bytes.set(frames.subarray(at, at + n), end - layout.size + v.at); at += n }
      bytes.set(frames.subarray(start + size - 8, start + size), end - 8)
      end -= layout.size
    }
    return { bytes, functions }
  }
  const withSignals = (frames: Uint8Array): Uint8Array => {
    if (main.interrupt < 0) return frames
    const view = new DataView(frames.buffer, frames.byteOffset, frames.length)
    let between = false
    for (let end = frames.length; end > 0;) {
      const found = framesOf(view.getUint32(end - 4, true)).sites.get(view.getUint32(end - 8, true))!
      between = found.between
      end -= found.size
    }
    if (!between) return frames
    const stop = [...framesOf(main.interrupt).sites].find(([, s]) => s.callee === null)!, out = new Uint8Array(frames.length + 8), top = new DataView(out.buffer)
    top.setUint32(0, stop[0], true)
    top.setUint32(4, main.interrupt, true)
    out.set(frames, 8)
    return out
  }
  return { frames: frameList, packFrames, unpackFrames, withSignals }
}
