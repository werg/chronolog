/**
 * Runs a program that can be stopped, one quantum at a time, from its entry or from a checkpoint
 * (docs/WASM_CONTINUATIONS.md). A state it is given is taken as it is: that is no evidence that the
 * state is correct. `compileWasmContinuation` makes the programs.
 */
import { keptProgramBytes } from '@chronolog/kernel'
import { PAGE_MARK_BYTES } from './page-marks.js'
import { AGAIN, canPause, pausable, type PausedReads, pausingImports } from './wasm-paused-reads.js'
import { assertWasmCompilable } from './wasm-compile-budget.js'
import { assertCallsOffered, type DeclaredCalls, declaredCalls, offersModule } from './wasm-call-types.js'
import { WasmModuleRejectedError } from './wasm-instrumentation.js'
import { segmentsFit } from './wasm-segments.js'
import {
  assertCanonicalCbor, bytesToHex, CanonicalError, canonicalCborSize, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor,
  equalBytes, perfCount, sha256Sync, type CborValue,
} from '@chronolog/canonical'
import { HostFaultError, MissingDependencyError, PendingWasmCompileError, programErrorText, WasmContinuationPagesMissingError } from './sandbox-errors.js'
import { HOST_CALL_FUEL, hostBytesFuel } from './fuel.js'
import { WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT } from './wasm-instrumentation.js'
import {
  LEAVES, openPausing, PAUSE_ABSENT, PAUSE_FRAMES, PAUSE_MEMORY, PAUSE_MODULE, PAUSE_MOST_FRAME_BYTES, PAUSE_SLICE, pauseDeep,
} from './wasm-pausing.js'
import { exportsToLibraries } from './process-libraries.js'
import { StoppableCalls, StoppableInstances, StoppableProgram } from './wasm-stoppable-calls.js'
import {
  completeWasiImports, deferredDynamicLinkImports, DYNAMIC_LINK_FUNCTIONS, DynamicLinker, DynamicLinkError, emptyDynamicLinkState, isDynamicMain, isModuleRefusal,
  type DynamicLinkHost, type DynamicLinkState, type LinkedModule, type SideModule, MAX_CACHED_LIBRARIES,
} from './wasm-dynamic-linking.js'

/** What the pass makes (docs/OWN_PAUSING.md). A change to the numbers a frame holds is another transform. */
export const WASM_CONTINUATION_TRANSFORM = 'chronolog-pausing/v2' as const
/**
 * The same with a check before a memory access that its page is there (docs/LAZY_MEMORY.md): a resume
 * may then start with pages of its image absent and fill each when the program first touches it.
 */
export const WASM_CONTINUATION_RESIDENT_TRANSFORM = 'chronolog-pausing/v2+pages' as const
export type WasmContinuationTransform = typeof WASM_CONTINUATION_TRANSFORM | typeof WASM_CONTINUATION_RESIDENT_TRANSFORM
export const WASM_CONTINUATION_CHECKPOINT = 'chronolog-wasm-continuation/v3' as const
/** What a page of a lazily filled memory holds. */
export const WASM_CONTINUATION_RESIDENT_PAGE = 4096

/** The compiler a program's profile names; a process builds side modules only with this one. */
export const WASM_CONTINUATION_COMPILER = 'chronolog-pausing-compiler/v6'

export type ContinuationNumericType = 'i32' | 'i64' | 'f32' | 'f64' | 'v128'
/** How a program was compiled (`compileWasmContinuation`), so its side modules build the same way. */
export interface ContinuationProfile {
  readonly compiler: string
  readonly polls: 'io' | 'io+fuel'
}
export interface ContinuationGlobal {
  readonly exportName: string
  readonly type: ContinuationNumericType
  /** Integer-bit accessors prevent JS from canonicalizing a floating-point global's NaN. */
  readonly getBits?: string
  readonly setBits?: string
}
export interface ContinuationEntry {
  readonly name: string
  readonly params: readonly ContinuationNumericType[]
  readonly results: readonly ContinuationNumericType[]
}
export interface WasmContinuationProgram {
  readonly format: WasmContinuationTransform
  readonly sourceHash: string
  readonly moduleHash: string
  readonly bytes: Uint8Array
  /** What a device goes on from a stop with (`openPausing`): the source that the module was made from, and its hash. */
  readonly prepared: Uint8Array
  readonly preparedHash: string
  readonly maxMemoryBytes: number
  /** The most memory for the frames of nested calls. */
  readonly stackMemoryBytes: number
  readonly globals: readonly ContinuationGlobal[]
  readonly entries: readonly ContinuationEntry[]
  /** Maximum unsigned bytes for cumulative work and transition counters (default 32). */
  readonly maxCounterBytes: number
  /** The compiler and its options: side modules are built by the same one. */
  readonly profile: ContinuationProfile
}
export interface WasmContinuationQuantumOptions {
  readonly entry: string
  readonly args?: readonly (number | bigint)[]
  /** Explicit experimental policy; both its kind and hard cap are bound in every checkpoint. */
  readonly fuelPolicy: 'lifetime' | 'per-transition'
  /** Hard cap for the lifetime or for each individual transition, according to fuelPolicy. */
  readonly maxFuel: number
  /** This transition's allowance. A later transition may choose a different allowance. */
  readonly quantumFuel: number
  /** Optional host imports (e.g. `wasi_snapshot_preview1` / `chronolog_proc`) for WASI continuations. */
  readonly extraImports?: WebAssembly.Imports
  /**
   * Optional callback receiving the live guest linear memory right after instantiation. With
   * `lazyMemory`, `residency` is how the host makes a range resident before it reads or writes it.
   * `stopNext`, called from a host import, has the program ask `shouldYield` at its next stop.
   * `asksSignals`: the program asks for its signals itself. `takesEvents`: and for what else is sent to it. `globals`: what they
   * are now, for a thread that starts with them.
   */
  readonly onMemory?: (memory: WebAssembly.Memory, fuel: WebAssembly.Global, residency: ContinuationResidency | undefined, stopNext: () => void, asksSignals: boolean, takesEvents: boolean, globals: () => Uint8Array) => void
  /**
   * Resume a resident program (`WASM_CONTINUATION_RESIDENT_TRANSFORM`) without its memory image:
   * the checkpoint's memory is empty and each page is filled from here when the program or the host
   * first touches it (docs/LAZY_MEMORY.md, B). Run, outputs and fuel are the same as with the image.
   */
  readonly lazyMemory?: LazyContinuationMemory
  /** Called with the memory as the last transition left it, before the program goes on, and once it has stopped or ended. Both may use fuel. */
  readonly onStart?: () => void
  readonly onStop?: (ended: boolean) => void
  /** Optional cooperative yield predicate checked at poll sites (e.g. `chronolog_proc.await_input`). */
  readonly shouldYield?: () => boolean
  /**
   * The signal, if any, that ends the program at a quantum boundary: where it resumes from the
   * checkpoint and where it stops. Asked only of a program that takes no signals itself (it
   * imports no `wasi_ext.sig_next` and exports no `raise`), and the host takes a
   * signal whose default action ends a process. A returned signal `n` ends the program there with
   * status `128 + n` (`signal` in the result). Both boundaries are fuel counts (or waits), and the
   * queued signals are the step's recorded input, so every replica ends it at the same point.
   */
  readonly boundarySignal?: () => number
  /** Takes the oldest signal queued for a program that takes its signals through its `raise`: 0 when there is none. */
  readonly nextSignal?: () => number
  /**
   * After a call of `extraImports` failed, or the program touched pages that are absent
   * (`WasmContinuationPagesMissingError`): what loads the content it lacked, or null when nothing can. Where the engine can keep the stack, the program then pauses in the call and goes on once
   * that ends (`pausingImports`); it may not notice, and nor may what the quantum answers. What
   * the loading fails with ends the attempt, as the call's own error does where it cannot pause.
   * For absent pages it says which it loaded: they go into the memory at once, still counted as untouched.
   */
  readonly loadMissing?: (error: unknown) => Promise<void | readonly number[]> | null
  /** The loader of a dynamic main, which imports any of the dl calls (docs/WASI_DYNAMIC_LINKING.md). */
  readonly linking?: ContinuationLinking
  /**
   * Optional content-addressed key (`checkpointRoot`) of the checkpoint being resumed, enabling
   * content-addressed warm `WebAssembly.Instance` reuse with move semantics.
   */
  readonly warmCheckpointKey?: string
  /**
   * Internal, with `warmCheckpointKey`: a noted step, whose memory is saved nowhere. The run goes on in the kept
   * instance that has `state` and this much linear memory, or throws `WasmContinuationKeptLostError`: the image
   * that the caller names is older, so loading from it would go on with other memory.
   */
  readonly keptInstance?: { readonly state: unknown; readonly imageBytes: number }
  /**
   * Internal: the program can have several threads (docs/THREADS.md), and this turn is of the one whose frames and globals the row
   * has, whatever the instance was left with. It begins where there are no frames. `ends`, asked when it returns: only it has
   * ended, and the row then has no frames. `returned`: not by `thread_exit`.
   */
  readonly thread?: { readonly ends: (returned: boolean) => boolean }
  /** Internal: go on in the instance that `hold` gave, with the row of that result (its memory left out). */
  readonly held?: HeldContinuation
  /**
   * Internal: when true, `memory` on the result may borrow the live `WebAssembly.Memory` buffer
   * directly without slicing/zeroing absent pages (safe when consumed synchronously before parking).
   */
  readonly borrowMemory?: boolean
  /**
   * Internal: when true and a warm resident instance is fully resident in RAM (e.g. private domain
   * where hot-pages advice is not published), go on in the form of the program without page checks,
   * which this device makes in the background.
   */
  readonly preferUnguardedWarm?: boolean
  /**
   * Internal: run the exact-trap form (writes fuel back before loads/stores/divs/truncs) to recover
   * exact fuel and outcome after a guest trap.
   */
  readonly exactTrap?: boolean
  /** Internal: paired with `exactTrap: true` during trap replay — completing without trapping is a HostFaultError. */
  readonly expectTrap?: boolean
  /**
   * Optional build cache / store for emitted WebAssembly modules (`WASM_EMITTED_BUILD_FORMAT`):
   * loads shipped, claimed, or locally persisted emitted variants instead of re-emitting from
   * `prepared`, and optionally offloads missing emissions to a worker thread.
   */
  readonly emittedBuilds?: EmittedModuleBuilds
}

/** Variant options for an emitted WebAssembly module (`stoppableProgram(...).code.emit()`). */
export interface EmittedModuleVariant {
  readonly pages: boolean
  readonly exactTrap: boolean
  readonly importMemory: boolean
}

/** Hook for looking up, storing, and optionally offloading emitted WebAssembly module builds. */
export interface EmittedModuleBuilds {
  /** Return validated emitted Wasm bytes for `(preparedHash, variant)`, or undefined if absent/mismatched. */
  find(preparedHash: string, variant: EmittedModuleVariant): Promise<Uint8Array<ArrayBuffer> | undefined>
  /** A run uses the program prepared as `preparedHash`: its `keep` is for that program's modules. */
  saw?(preparedHash: string): void
  /** Wasm bytes emitted here, to be kept by `keep`: emitting often outlasts the run that asked for it. */
  made?(preparedHash: string, variant: EmittedModuleVariant, bytes: Uint8Array<ArrayBuffer>): void
  /** Store what was emitted here for the programs this run used, at its end. */
  keep?(options?: { readonly defer?: boolean }): Promise<readonly { readonly key: string; readonly ref: string }[]>
  /** The programs this run used that `keep` has something to store for. */
  unkept?(): readonly string[]
  /** Optional off-thread emitter (worker pool) used when `find` misses. */
  emit?(prepared: Uint8Array, variant: EmittedModuleVariant): Promise<Uint8Array<ArrayBuffer> | null>
}
/** The kept instance that a noted step goes on in is gone (`keptInstance`): its steps have to be made again. */
export class WasmContinuationKeptLostError extends Error {
  constructor() { super('WASM_CONTINUATION_KEPT_LOST') }
}

/**
 * Thrown when a guest trapped under the fast (non-`exactTrap`) build while host imports were active:
 * the caller must recreate its host state from the pre-step checkpoint and replay with `{ exactTrap: true, expectTrap: true }`.
 */
export class WasmContinuationTrapReplayError extends Error {
  constructor() {
    super('WASM_CONTINUATION_TRAP_REPLAY')
    this.name = 'WasmContinuationTrapReplayError'
  }
}
/** The memory image a resident program resumes from, page by page. */
export interface LazyContinuationMemory {
  /** The image's size in bytes: a multiple of 64 KiB. */
  readonly byteLength: number
  /** Copy 4 KiB page `index` of the image into `out`; false when this device does not hold it yet. */
  readonly read: (index: number, out: Uint8Array) => boolean
}
/** What a host that reads or writes a lazily resumed program's memory must do first. */
export interface ContinuationResidency {
  /** Make `[ptr, ptr + length)` resident, or throw `WasmContinuationPagesMissingError`. */
  readonly touch: (ptr: number, length: number) => void
}
export { WasmContinuationPagesMissingError }
const INDEX_KEY = /^(?:0|[1-9][0-9]*)$/u
const VIEW_ACCESS = /^(?:get|set)(Int8|Uint8|Int16|Uint16|Int32|Uint32|Float32|Float64|BigInt64|BigUint64)$/u
const VIEW_BYTES: Readonly<Record<string, number>> = {
  Int8: 1, Uint8: 1, Int16: 2, Uint16: 2, Int32: 4, Uint32: 4, Float32: 4, Float64: 8, BigInt64: 8, BigUint64: 8,
}
function span(length: number, start?: number, end?: number): [number, number] {
  const at = (value: number | undefined, fallback: number): number => {
    if (value === undefined) return fallback
    const n = Math.trunc(Number(value)) || 0
    return n < 0 ? Math.max(length + n, 0) : Math.min(n, length)
  }
  const a = at(start, 0)
  return [a, Math.max(a, at(end, length))]
}
/**
 * A host's view of a lazily resumed program's memory: every element, range, `set` and `fill` makes
 * the bytes it reaches resident first (`ContinuationResidency.touch`). A view a range method returns
 * is an ordinary one over bytes already resident. Anything else (the buffer itself) makes the whole
 * memory resident: slow, never wrong.
 */
export function residentBytes<T extends Uint8Array>(bytes: T, residency: ContinuationResidency): T {
  const whole = (): void => residency.touch(0, bytes.length)
  return new Proxy(bytes, {
    get(target, key) {
      if (typeof key === 'string' && INDEX_KEY.test(key)) { residency.touch(Number(key), 1); return target[Number(key)] }
      switch (key) {
        case 'length': case 'byteLength': case 'byteOffset': case 'BYTES_PER_ELEMENT': return target[key]
        case 'subarray': case 'slice': return (start?: number, end?: number) => {
          const [a, b] = span(target.length, start, end)
          residency.touch(a, b - a)
          return target[key](a, b)
        }
        case 'set': return (source: ArrayLike<number>, offset = 0) => {
          residency.touch(offset, source.length)
          target.set(source, offset)
        }
        case 'fill': return (value: number, start?: number, end?: number) => {
          const [a, b] = span(target.length, start, end)
          residency.touch(a, b - a)
          target.fill(value, a, b)
          return target
        }
        default: {
          whole()
          const value: unknown = Reflect.get(target, key, target)
          return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
        }
      }
    },
    set(target, key, value) {
      if (typeof key === 'string' && INDEX_KEY.test(key)) { residency.touch(Number(key), 1); target[Number(key)] = value as number; return true }
      whole()
      return Reflect.set(target, key, value, target)
    },
  })
}
/** `residentBytes` for a `DataView` over the memory: each read or write touches its own bytes. */
export function residentDataView<T extends DataView>(view: T, residency: ContinuationResidency): T {
  return new Proxy(view, {
    get(target, key) {
      const access = typeof key === 'string' ? VIEW_ACCESS.exec(key) : null
      if (access !== null) {
        const method = (target[key as keyof DataView] as (...args: unknown[]) => unknown).bind(target)
        const size = VIEW_BYTES[access[1]!]!
        return (offset: number, ...rest: unknown[]) => { residency.touch(offset, size); return method(offset, ...rest) }
      }
      if (key === 'byteLength' || key === 'byteOffset') return target[key]
      residency.touch(0, target.byteLength)
      const value: unknown = Reflect.get(target, key, target)
      return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
    },
  })
}

/**
 * After a miss in guest code, an attempt goes on as if the absent pages held zeros, to learn the
 * other pages it needs before it ends: this many pages at most. What it computes there is never
 * used (docs/LAZY_MEMORY.md, speculation).
 */
export const WASM_CONTINUATION_SPECULATION_PAGES = 4096

export interface ContinuationLinking {
  /** A whole file of the process's view, or null. The host records the read. */
  readonly readFile: (path: string) => Uint8Array | null
  readonly cwd: () => string | null
  readonly libraryPath: () => readonly string[]
  /** Build a side module that `dlopen` loads, from its bytes and the main's profile. */
  readonly build: (side: SideModule) => WasmContinuationProgram
  /**
   * The programs a checkpoint's loaded modules run, as the host stored them with the checkpoint,
   * by the SHA-256 of each module's bytes. The checkpoint's commitments must match.
   */
  readonly stored?: (sourceHash: string) => WasmContinuationProgram | undefined
}

export class WasmContinuationExitSignal extends Error {
  readonly code: number
  /** The signal whose default action ended the program (`code` is then `128 + signal`). */
  readonly signal: number | undefined
  constructor(code: number, signal?: number) {
    super(`WASM_CONTINUATION_EXIT:${code}`)
    this.code = code
    this.signal = signal
  }
}
/** The thread that runs ends in the middle of its calls: if it is the last, the program does, with the status 0. */
export class WasmThreadEnded extends Error {}

interface QuantumObservations {
  readonly memory: Uint8Array
  /** Every mutable numeric global, in the compiler's fixed order, as exact little-endian bits. */
  readonly globals: Uint8Array
  /** Work charged against the selected hard budget: lifetime or the current transition. */
  readonly fuelUsed: number
  readonly quantumFuelUsed: number
  /** Exact work over the whole finite prefix, including renewable-budget transitions. */
  readonly cumulativeFuelUsed: bigint
  /**
   * With `lazyMemory`: one byte per 4 KiB page of the image, set for a page the run never touched.
   * Such a page is unchanged, and `memory` (and the checkpoint) holds zeros there.
   */
  readonly absent?: Uint8Array
  /** With `absent`: 1 for each page whose content the instance has. In one that was kept, also pages this step did not touch. */
  readonly loaded?: Uint8Array
}
type QuantumResult<CheckpointFields> = QuantumObservations & (
  | (CheckpointFields & {
    readonly status: 'suspended'
    /** A dynamic process's side module programs, in load order, which its checkpoint needs. */
    readonly libraries?: readonly WasmContinuationProgram[]
    /**
     * Optional one-shot callback to park the live warm `WebAssembly.Instance` under its committed
     * content-addressed checkpoint root after all CAS writes succeed.
     */
    readonly parkWarmInstance?: (nextCheckpointKey: string, snapshotMemory?: Uint8Array, state?: unknown, snapshotHashes?: Uint8Array) => void
    /**
     * Instead of that: the live instance for the process's next turn in the same step (`held`), which counts the pages it
     * touches on from here. Nothing is saved, so whoever has it answers for the memory.
     */
    readonly hold?: () => HeldContinuation
  })
  | {
    readonly status: 'returned'; readonly value: number | bigint | readonly (number | bigint)[] | undefined
    /** The signal that ended it at a boundary (`boundarySignal`); `value` is `128 + signal`. */
    readonly signal?: number
  }
)

export type WasmContinuationQuantumResult = QuantumResult<{
  readonly checkpoint: Uint8Array
  readonly checkpointHash: string
}>

const PAGE = 65_536
const scalarBytes = (type: ContinuationNumericType): number => type === 'v128' ? 16 : type === 'i32' || type === 'f32' ? 4 : 8
type WasmFunction = (...args: (number | bigint)[]) => number | bigint | (number | bigint)[] | undefined
const FAILURE_BRAND = Symbol.for('chronolog.wasm-continuation-failure')
/**
 * A run refused by the continuation runner's own rules (`code`: `WASM_CONTINUATION_<reason>`): fuel,
 * depth, counters, a checkpoint that does not bind, a guest trap. Its code is the runner's, the
 * same on every engine, unlike an engine error's message.
 */
export class WasmContinuationFailure extends Error {
  readonly code: string
  readonly fuelUsed: number | undefined
  readonly [FAILURE_BRAND] = true
  constructor(code: string, fuelUsed?: number) {
    super(code)
    this.name = 'WasmContinuationFailure'
    this.code = code
    this.fuelUsed = fuelUsed
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (FAILURE_BRAND in value || Object.prototype.isPrototypeOf.call(WasmContinuationFailure.prototype, value))
  }
}
const fail = (code: string, fuelUsed?: number): never => { throw new WasmContinuationFailure(`WASM_CONTINUATION_${code}`, fuelUsed) }
const digest = (bytes: Uint8Array): string => bytesToHex(sha256Sync(bytes))

/** Hardware-accelerated SHA-256 via WebCrypto when available (~6 ms for 12 MiB vs ~1.1 s sync JS). */
async function digestAsync(bytes: Uint8Array): Promise<string> {
  const subtle = globalThis.crypto?.subtle
  if (subtle !== undefined) {
    const view = bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength && bytes.buffer instanceof ArrayBuffer
      ? bytes
      : new Uint8Array(bytes)
    return bytesToHex(new Uint8Array(await subtle.digest('SHA-256', view as BufferSource)))
  }
  return digest(bytes)
}

function functionExport(instance: WebAssembly.Instance, name: string): WasmFunction {
  const found = instance.exports[name]
  if (typeof found !== 'function') return fail(`EXPORT_INVALID:${name}`)
  return found as WasmFunction
}
function memoryExport(instance: WebAssembly.Instance, name: string): WebAssembly.Memory {
  const found = instance.exports[name]
  if (!(found instanceof WebAssembly.Memory)) return fail(`EXPORT_INVALID:${name}`)
  return found
}
function globalExport(instance: WebAssembly.Instance, name: string): WebAssembly.Global {
  const found = instance.exports[name]
  if (!(found instanceof WebAssembly.Global)) return fail(`EXPORT_INVALID:${name}`)
  return found
}

export function encodeArgs(types: readonly ContinuationNumericType[], args: readonly (number | bigint)[]): Uint8Array {
  if (types.length !== args.length) return fail('ARGS_INVALID')
  const image = new Uint8Array(types.reduce((n, type) => n + scalarBytes(type), 0))
  const view = new DataView(image.buffer)
  let at = 0
  types.forEach((type, i) => {
    const value = args[i]!
    if (type === 'i64') {
      if (typeof value !== 'bigint' || value < -(1n << 63n) || value >= (1n << 64n)) fail('ARGS_INVALID')
      view.setBigInt64(at, value as bigint, true)
    } else {
      if (typeof value !== 'number') fail('ARGS_INVALID')
      if (type === 'i32') {
        if (!Number.isInteger(value) || value < -2_147_483_648 || value > 4_294_967_295) fail('ARGS_INVALID')
        view.setInt32(at, value as number, true)
      } else if (type === 'f32') view.setFloat32(at, value as number, true)
      else view.setFloat64(at, value as number, true)
    }
    at += scalarBytes(type)
  })
  return image
}
export function decodeArgs(types: readonly ContinuationNumericType[], image: Uint8Array): (number | bigint)[] {
  const view = new DataView(image.buffer, image.byteOffset, image.byteLength)
  let at = 0
  return types.map(type => {
    const value = type === 'i32' ? view.getInt32(at, true)
      : type === 'i64' ? view.getBigInt64(at, true)
        : type === 'f32' ? view.getFloat32(at, true) : view.getFloat64(at, true)
    at += scalarBytes(type)
    return value
  })
}

const NO_FRAMES = new Uint8Array(0)
function readGlobals(instance: WebAssembly.Instance, globals: readonly ContinuationGlobal[]): Uint8Array {
  const image = new Uint8Array(globals.reduce((n, global) => n + scalarBytes(global.type), 0))
  const view = new DataView(image.buffer)
  let at = 0
  for (const global of globals) {
    if (global.type === 'v128') {
      if (global.getBits === undefined) fail('GLOBAL_INVALID')
      functionExport(instance, global.getBits!)(0)
      image.set(new Uint8Array(memoryExport(instance, PAUSE_FRAMES).buffer, 0, 16), at)
      at += 16
      continue
    }
    const value: unknown = global.getBits === undefined
      ? globalExport(instance, global.exportName).value
      : functionExport(instance, global.getBits)()
    if (scalarBytes(global.type) === 4) {
      if (typeof value !== 'number') fail('GLOBAL_INVALID')
      view.setInt32(at, value as number, true)
    } else {
      if (typeof value !== 'bigint') fail('GLOBAL_INVALID')
      view.setBigInt64(at, value as bigint, true)
    }
    at += scalarBytes(global.type)
  }
  return image
}
function restoreGlobals(instance: WebAssembly.Instance, globals: readonly ContinuationGlobal[], image: Uint8Array): void {
  if (image.length !== globals.reduce((n, global) => n + scalarBytes(global.type), 0)) fail('CHECKPOINT_GLOBALS')
  const view = new DataView(image.buffer, image.byteOffset, image.byteLength)
  let at = 0
  for (const global of globals) {
    if (global.type === 'v128') {
      if (global.setBits === undefined) fail('GLOBAL_INVALID')
      new Uint8Array(memoryExport(instance, PAUSE_FRAMES).buffer, 0, 16).set(image.subarray(at, at + 16))
      functionExport(instance, global.setBits!)(0)
      at += 16
      continue
    }
    const value = scalarBytes(global.type) === 4 ? view.getInt32(at, true) : view.getBigInt64(at, true)
    if (global.setBits === undefined) globalExport(instance, global.exportName).value = value
    else functionExport(instance, global.setBits)(value)
    at += scalarBytes(global.type)
  }
}

const frozenPrograms = new WeakSet<WasmContinuationProgram>()
const cachedCommitments = new WeakMap<WasmContinuationProgram, string>()

/**
 * Mark an immutable CAS-loaded `WasmContinuationProgram` as deeply frozen so repeated quanta skip
 * defensive cloning of its `globals` / `entries` (e.g. CPython's 7,192 exports) and of its bytes, check
 * them against its hashes once, and reuse its memoized cryptographic `programCommitment`. Whoever
 * freezes a program changes its bytes no more.
 */
export function freezeContinuationProgram<T extends WasmContinuationProgram>(program: T): T {
  if (frozenPrograms.has(program)) return program
  for (const g of program.globals) Object.freeze(g)
  Object.freeze(program.globals)
  for (const e of program.entries) {
    Object.freeze(e.params)
    Object.freeze(e.results)
    Object.freeze(e)
  }
  Object.freeze(program.entries)
  Object.freeze(program.profile)
  Object.freeze(program)
  frozenPrograms.add(program)
  return program
}

/** What a checkpoint of `program` is bound to. */
export function programCommitment(program: WasmContinuationProgram): string {
  const cached = cachedCommitments.get(program)
  if (cached !== undefined) return cached
  const commitment = digest(encodeCanonicalCbor([
    program.format, program.sourceHash, program.moduleHash, program.preparedHash, BigInt(program.maxMemoryBytes), BigInt(program.stackMemoryBytes),
    program.globals.map(global => [global.exportName, global.type, global.getBits ?? null, global.setBits ?? null]),
    program.entries.map(entry => [entry.name, entry.params, entry.results]),
    BigInt(program.maxCounterBytes),
    [program.profile.compiler, program.profile.polls],
  ]))
  if (frozenPrograms.has(program)) cachedCommitments.set(program, commitment)
  return commitment
}

interface ModuleImportInfo {
  readonly imports: readonly WebAssembly.ModuleImportDescriptor[]
  readonly hasDynamicLinking: boolean
  readonly handlesSignals: boolean
  /** Whether it asks for its signals itself: a wait of such a program is not ended for it (`Wait` in wasm-pausing.ts). */
  readonly asksSignals: boolean
  /** Whether it takes what is sent to it (`poll_event`): its wait for typing ends for that too. */
  readonly takesEvents: boolean
  /** Whether it takes its signals through its `raise`, where it goes on after a stop and where it waits. */
  readonly raises: boolean
  /** Whether the module imports its guest linear memory (`PAUSE_MODULE.PAUSE_MEMORY`) for zero-copy changeover. */
  readonly importsMemory: boolean
  /** Whether the module imports the lazy-memory residency fault handler (`PAUSE_MODULE.miss`). */
  readonly hasResidency: boolean
  readonly allFunctionImports: boolean
}

const moduleImportCache = new WeakMap<WebAssembly.Module, ModuleImportInfo>()

function inspectModuleImports(module: WebAssembly.Module): ModuleImportInfo {
  let info = moduleImportCache.get(module)
  if (info === undefined) {
    const imports = WebAssembly.Module.imports(module)
    const has = (module: string, name: string): boolean => imports.some(i => i.module === module && i.name === name)
    const raises = has(PAUSE_MODULE, 'signal'), takesEvents = has('chronolog_proc', 'poll_event'), asksSignals = has('wasi_ext', 'sig_next') || (!raises && takesEvents)
    info = {
      imports,
      hasDynamicLinking: imports.some(i => i.module === 'env' && i.kind === 'function' && Object.hasOwn(DYNAMIC_LINK_FUNCTIONS, i.name)),
      handlesSignals: raises || asksSignals,
      asksSignals,
      takesEvents,
      raises,
      importsMemory: imports.some(i => i.module === PAUSE_MODULE && i.kind === 'memory' && i.name === PAUSE_MEMORY),
      hasResidency: has(PAUSE_MODULE, 'miss'),
      allFunctionImports: imports.every(i => i.kind === 'function' || (i.module === PAUSE_MODULE && i.kind === 'memory' && i.name === PAUSE_MEMORY)),
    }
    moduleImportCache.set(module, info)
  }
  return info
}

/** What the host answers a program for one quantum. */
interface QuantumHost {
  readonly extraImports: WebAssembly.Imports | undefined
  /** What the program asks of us (`PAUSE_MODULE`). */
  readonly asked: Readonly<Record<string, (...args: number[]) => number | void>>
  readonly reads: PausedReads
}
interface WarmHostSlot { current: QuantumHost | null }

/** The libraries of a kept instance, and the loaded set (`encodeLinkRow`) its checkpoint names. */
interface LinkedLibraries {
  readonly linker: DynamicLinker
  readonly programs: ReadonlyMap<string, WasmContinuationProgram>
  readonly row: Uint8Array
}

interface WarmContinuationInstance {
  readonly key: string
  readonly module: WebAssembly.Module
  readonly commitment: string
  readonly entryName: string
  readonly argsImage: Uint8Array
  readonly fuelPolicy: 'lifetime' | 'per-transition'
  readonly maxFuel: number
  readonly instance: WebAssembly.Instance
  readonly memory: WebAssembly.Memory
  /** 1 = linear memory already holds the exact bytes of this checkpoint for that 4 KiB page. */
  readonly residentPages: Uint8Array
  /** Optional retained snapshot of this checkpoint's linear memory for O(dirty) diffing & updates (<= 128 MiB). */
  readonly snapshotMemory?: Uint8Array
  /** Above 128 MiB in place of `snapshotMemory`: a mark for each page (page-marks.ts). */
  readonly snapshotHashes?: Uint8Array
  /** What its host keeps of it beside the instance. */
  readonly state?: unknown
  /** True when `instance` runs the form without page checks. */
  readonly unguarded: boolean
  /** With the resumed forms that have been needed. */
  readonly modules: StoppableInstances
  readonly imageBytes: number
  readonly accountingBytes: number
  readonly slot: WarmHostSlot
  readonly dl: ReturnType<typeof deferredDynamicLinkImports>
  readonly hasDynamicLinking: boolean
  readonly libraries?: LinkedLibraries
  readonly parkedAtMs: number
}

/** A process between two turns of a step: its instance, whose memory is saved nowhere. */
export interface HeldContinuation {
  readonly at: WarmContinuationInstance
  /** Per page of the image that the step began with: 1 as long as no turn has touched it. */
  readonly absent: Uint8Array | undefined
}

/** `held` for another step: all pages count as untouched again. Its instance keeps those it has, and asks for none of them. */
export function heldForStep({ at }: HeldContinuation): HeldContinuation {
  if (at.unguarded) fail('HELD')
  const absent = new Uint8Array(Math.ceil(at.memory.buffer.byteLength / WASM_CONTINUATION_RESIDENT_PAGE)).fill(1)
  const map = new Uint8Array(memoryExport(at.instance, PAUSE_ABSENT).buffer)
  map.fill(1, 0, absent.length)
  // An access that begins in the last page of the address space ends in the first
  map[map.length - 1] = 1
  return { at, absent }
}
/** Puts back in the instance what it had earlier: `pages` by index, each of which it has loaded, and its globals. */
export function putBackHeld({ at }: HeldContinuation, program: WasmContinuationProgram, pages: ReadonlyMap<number, Uint8Array>, globals: Uint8Array): void {
  const memory = new Uint8Array(at.memory.buffer)
  for (const [page, bytes] of pages) memory.set(bytes, page * WASM_CONTINUATION_RESIDENT_PAGE)
  restoreGlobals(at.instance, program.globals, globals)
}

/** Each kept instance also holds address space and compiled code that its bytes do not say. */
const MAX_WARM_INSTANCES = 16
/** How long a program is kept after its last step while somebody looks at the page (`setWarmContinuationIdle`). */
const WARM_INSTANCE_IDLE_MS = 15 * 60_000
let warmLimitBytes: number | undefined
let warmIdleMs = WARM_INSTANCE_IDLE_MS
let warmListener: ((kept: KeptPrograms) => void) | undefined
const warmBytes = (): number => warmLimitBytes ??= keptProgramBytes()

/** The programs a thread keeps between their steps: the checkpoints they stand at (hashes), and the memory they hold. */
export interface KeptPrograms { readonly checkpoints: readonly string[]; readonly bytes: number }

/** Hear of every change of what is kept here (a reducer worker tells its host, which sends a program's next step there). */
export function onWarmContinuations(listener: ((kept: KeptPrograms) => void) | undefined): void { warmListener = listener }
/** The checkpoints of several processes, and the hashes these are saved under (`warmContinuationsOf`). */
const warmJobs = new Map<string, readonly string[]>()
const MAX_WARM_JOBS = 32
const warmChanged = (): void => {
  // A checkpoint's key ends with its reference, and that with its hash
  const kept = new Set([...warmInstances.keys()].map(key => key.slice(-64)))
  for (const [checkpoint, processes] of warmJobs) if (processes.some(hash => kept.has(hash))) kept.add(checkpoint); else warmJobs.delete(checkpoint)
  warmListener?.({ checkpoints: [...kept], bytes: warmInstanceBytes })
}
/** The checkpoint `checkpoint` has the processes saved under `processes`, whose instances are kept each by itself. */
export function warmContinuationsOf(checkpoint: string, processes: readonly string[]): void {
  warmJobs.delete(checkpoint)
  warmJobs.set(checkpoint, processes)
  if (warmJobs.size > MAX_WARM_JOBS) warmJobs.delete(warmJobs.keys().next().value!)
  warmChanged()
}
/** How much memory the kept instances may hold (undefined: what suits the device). */
export function setWarmContinuationBytes(bytes: number | undefined): void {
  warmLimitBytes = bytes
  freeWarmContinuations(warmBytes())
}
/** How long an instance is kept after its last step, from now on. */
export function setWarmContinuationIdle(ms: number): void {
  warmIdleMs = ms
  if (warmEvictTimer !== null) clearTimeout(warmEvictTimer)
  warmEvictTimer = null
  evictIdleWarm()
}
/** Let go of the oldest kept instances until they hold at most `bytes`. */
export function freeWarmContinuations(bytes: number): void {
  const before = warmInstances.size
  shrinkWarmInstances(MAX_WARM_INSTANCES, bytes)
  if (warmInstances.size !== before) warmChanged()
}
const warmInstances = new Map<string, WarmContinuationInstance>()
let warmInstanceBytes = 0
let warmEvictTimer: ReturnType<typeof setTimeout> | null = null

function scheduleWarmEviction(): void {
  if (warmEvictTimer !== null || warmInstances.size === 0) return
  // They lie in the order they were parked in
  const due = warmInstances.values().next().value!.parkedAtMs + warmIdleMs - Date.now()
  warmEvictTimer = setTimeout(() => { warmEvictTimer = null; evictIdleWarm() }, Math.max(1, due))
  ;(warmEvictTimer as { unref?: () => void }).unref?.()
}
function evictIdleWarm(): void {
  const now = Date.now(), before = warmInstances.size
  for (const [k, entry] of warmInstances) {
    if (now - entry.parkedAtMs < warmIdleMs) break
    warmInstances.delete(k)
    warmInstanceBytes -= entry.accountingBytes
  }
  if (warmInstances.size !== before) warmChanged()
  scheduleWarmEviction()
}

/** Release all cached live Wasm continuation instances (e.g. on session close or test teardown). */
export function clearWarmContinuationInstances(): void {
  const held = warmInstances.size > 0
  warmInstances.clear()
  warmInstanceBytes = 0
  if (warmEvictTimer !== null) {
    clearTimeout(warmEvictTimer)
    warmEvictTimer = null
  }
  if (held) warmChanged()
}

/**
 * Peek a parked warm instance's retained memory snapshot for `commitment` + `warmCheckpointKey`
 * without consuming the warm instance, allowing callers to skip reading all Merkle pages from CAS
 * when a warm resume is about to take ownership of this checkpoint.
 */
export function peekWarmContinuationSnapshot(
  commitment: string,
  warmCheckpointKey: string,
  imageBytes: number,
): Uint8Array | undefined {
  const entry = warmInstances.get(`${commitment}:${warmCheckpointKey}`)
  if (entry === undefined || entry.imageBytes !== imageBytes) return undefined
  if (entry.snapshotMemory === undefined || entry.snapshotMemory.byteLength !== imageBytes) return undefined
  return entry.snapshotMemory
}

/** Above this image size no second copy is kept to compare pages with, but a mark for each (page-marks.ts). */
export const SNAPSHOT_MEMORY_CAP_BYTES = 128 * 1024 * 1024
let snapshotMemoryCapBytesOverride: number | undefined
export function snapshotMemoryCapBytes(): number { return snapshotMemoryCapBytesOverride ?? SNAPSHOT_MEMORY_CAP_BYTES }
/** Test hook: override the 128 MiB snapshot-copy threshold to exercise hash-based dirty comparison on smaller memories. */
export function setSnapshotMemoryCapBytes(bytes: number | undefined): void { snapshotMemoryCapBytesOverride = bytes }

/** The page marks kept with a parked instance larger than `SNAPSHOT_MEMORY_CAP_BYTES`. */
export function peekWarmContinuationSnapshotHashes(
  commitment: string,
  warmCheckpointKey: string,
  imageBytes: number,
): Uint8Array | undefined {
  const entry = warmInstances.get(`${commitment}:${warmCheckpointKey}`)
  if (entry === undefined || entry.imageBytes !== imageBytes) return undefined
  const expectedLen = Math.ceil(imageBytes / WASM_CONTINUATION_RESIDENT_PAGE) * PAGE_MARK_BYTES
  if (entry.snapshotHashes === undefined || entry.snapshotHashes.byteLength !== expectedLen) return undefined
  return entry.snapshotHashes
}

/** Pages asked of the store at once, and the largest image filled in the background. */
const HYDRATE_PAGES = 64, HYDRATE_MAX_BYTES = 256 * 1024 * 1024

/**
 * Load what a kept instance lacks of its memory — from this device's store, and from a remote host
 * when `memory.fetch` brings absent nodes — a little at a time. It ends where a page cannot be
 * fetched, or once the instance is taken for its next step. With all of them the next step may go
 * over to the form without page checks, which is then made. Whether it is whole.
 */
export async function hydrateWarmContinuation(
  program: WasmContinuationProgram,
  warmCheckpointKey: string,
  memory: LazyContinuationMemory & { readonly fetch: (pages: readonly number[]) => Promise<void> },
  emittedBuilds?: EmittedModuleBuilds,
): Promise<boolean> {
  const key = `${programCommitment(program)}:${warmCheckpointKey}`, entry = warmInstances.get(key)
  if (entry === undefined || entry.unguarded || entry.imageBytes > HYDRATE_MAX_BYTES) return false
  const absent: number[] = []
  const backingPages = Math.floor(memory.byteLength / WASM_CONTINUATION_RESIDENT_PAGE)
  entry.residentPages.forEach((there, page) => { if (there !== 1 && page < backingPages) absent.push(page) })
  for (let from = 0, until = 0; from < absent.length; from += HYDRATE_PAGES) {
    if (performance.now() >= until) {
      await new Promise(resolve => { setTimeout(resolve, 0) })
      until = performance.now() + 8
    }
    if (warmInstances.get(key) !== entry) return false
    const pages = absent.slice(from, from + HYDRATE_PAGES)
    try { await memory.fetch(pages) } catch { return false }
    // Taken meanwhile: the memory is the running step's
    if (warmInstances.get(key) !== entry) return false
    const image = new Uint8Array(entry.memory.buffer)
    for (const page of pages) {
      // Put there while the page was fetched (`markWarmContinuationResident`)
      if (entry.residentPages[page] === 1) continue
      const at = page * WASM_CONTINUATION_RESIDENT_PAGE
      if (!memory.read(page, image.subarray(at, at + WASM_CONTINUATION_RESIDENT_PAGE))) return false
      entry.residentPages[page] = 1
    }
  }
  if (!isFullyResident(entry.residentPages)) return false
  await wantUnguarded(program, emittedBuilds)
  perfCount('wasm-continuation.background-hydrated')
  return true
}

/** Whether a warm instance is still parked under `(program, warmCheckpointKey)`. */
export function isWarmContinuationParked(program: WasmContinuationProgram, warmCheckpointKey: string): boolean {
  return warmInstances.has(`${programCommitment(program)}:${warmCheckpointKey}`)
}

/** What the host gave with a kept instance (`parkWarmInstance`), and the memory image it gave: the last one it saved. */
export function peekWarmContinuationState(commitment: string, warmCheckpointKey: string): { readonly state: unknown; readonly snapshot?: Uint8Array; readonly snapshotHashes?: Uint8Array } | undefined {
  const entry = warmInstances.get(`${commitment}:${warmCheckpointKey}`)
  if (entry?.state === undefined) return undefined
  return {
    state: entry.state,
    ...(entry.snapshotMemory === undefined ? {} : { snapshot: entry.snapshotMemory }),
    ...(entry.snapshotHashes === undefined ? {} : { snapshotHashes: entry.snapshotHashes }),
  }
}

/** A state of several instances, each kept by itself (a job's noted step): that of the newest whose state `is` takes. */
export function findWarmContinuationState(is: (state: unknown) => boolean): unknown {
  let found: unknown
  for (const { state } of warmInstances.values()) if (state !== undefined && is(state)) found = state
  return found
}
/** The instance kept under `(commitment, key)` with `state`, if it is still there. */
function keptAs(commitment: string, key: string, state: unknown): WarmContinuationInstance | undefined {
  const entry = warmInstances.get(`${commitment}:${key}`)
  return entry?.state === state ? entry : undefined
}
/** The snapshot of the instance kept under `(commitment, key)` with `state`; undefined where it is not there. */
export function peekWarmContinuation(commitment: string, key: string, state: unknown): { readonly snapshot?: Uint8Array; readonly snapshotHashes?: Uint8Array } | undefined {
  const entry = keptAs(commitment, key, state)
  return entry === undefined ? undefined : {
    ...(entry.snapshotMemory === undefined ? {} : { snapshot: entry.snapshotMemory }),
    ...(entry.snapshotHashes === undefined ? {} : { snapshotHashes: entry.snapshotHashes }),
  }
}
/** The kept instance goes on as part of `next`, as the newest of those kept. */
export function restateWarmContinuation(commitment: string, key: string, state: unknown, next: unknown): void {
  const entry = keptAs(commitment, key, state)
  if (entry === undefined) return
  warmInstances.delete(entry.key)
  warmInstances.set(entry.key, Object.assign(entry, { state: next, parkedAtMs: Date.now() }))
}
/**
 * Take a kept instance for its memory alone. `resident`: by page, 1 where it has loaded it. `park` keeps it again, under
 * the key of the checkpoint that has its memory now.
 */
export function takeWarmContinuationMemory(commitment: string, key: string, state: unknown): {
  readonly memory: Uint8Array
  readonly resident: Uint8Array
  readonly park: (nextKey: string) => void
} | undefined {
  const entry = keptAs(commitment, key, state)
  if (entry === undefined) return undefined
  warmInstances.delete(entry.key)
  warmInstanceBytes -= entry.accountingBytes
  warmChanged()
  return {
    memory: new Uint8Array(entry.memory.buffer), resident: entry.residentPages,
    park: nextKey => {
      const { state: _, snapshotMemory: _snapshot, snapshotHashes: _hashes, ...bare } = entry
      parkWarmInstanceEntry({ ...bare, key: `${commitment}:${nextKey}`, accountingBytes: entry.imageBytes, parkedAtMs: Date.now() })
    },
  }
}
/** The host has put these pages into the kept instance's memory: it does not load them. */
export function markWarmContinuationResident(commitment: string, key: string, pages: readonly number[]): void {
  const entry = warmInstances.get(`${commitment}:${key}`)
  if (entry !== undefined) for (const page of pages) entry.residentPages[page] = 1
}
/** The most memory that the kept instances may hold. */
export function warmContinuationLimit(): number { return warmBytes() }

function isFullyResident(residentPages: Uint8Array): boolean {
  for (let i = 0; i < residentPages.length; i++) {
    if (residentPages[i] !== 1) return false
  }
  return true
}

const NO_LINK = new Uint8Array(0)

function takeWarmInstance(
  key: string,
  commitment: string,
  entryName: string,
  argsImage: Uint8Array,
  fuelPolicy: 'lifetime' | 'per-transition',
  maxFuel: number,
  imageBytes: number,
  hasDynamicLinking: boolean,
  link: Uint8Array | undefined,
  allowedModules: readonly WebAssembly.Module[],
  threads: boolean,
): WarmContinuationInstance | undefined {
  const entry = warmInstances.get(key)
  if (entry === undefined) return undefined
  // Move semantics: always remove on lookup so concurrent runs/branches can never alias memory.
  warmInstances.delete(key)
  warmInstanceBytes -= entry.accountingBytes
  warmChanged()
  if (
    !allowedModules.includes(entry.module) ||
    entry.commitment !== commitment ||
    // Of a program with threads another one may go on than the one that stopped: its globals are put back
    (!threads && (entry.entryName !== entryName || !equalBytes(entry.argsImage, argsImage))) ||
    entry.fuelPolicy !== fuelPolicy ||
    entry.maxFuel !== maxFuel ||
    entry.imageBytes !== imageBytes ||
    entry.memory.buffer.byteLength !== imageBytes ||
    entry.hasDynamicLinking !== hasDynamicLinking ||
    !equalBytes(entry.libraries?.row ?? NO_LINK, link ?? NO_LINK)
  ) {
    return undefined
  }
  return entry
}

/** Let go of the oldest kept instances until no more than `limit` instances and `bytes` are left. */
function shrinkWarmInstances(limit: number, bytes: number): void {
  for (const [key, entry] of warmInstances) {
    if (warmInstances.size <= limit && warmInstanceBytes <= bytes) return
    warmInstances.delete(key)
    warmInstanceBytes -= entry.accountingBytes
  }
}

/** What instances are kept now, and how much memory they hold. */
export function warmContinuationInstances(): { readonly count: number; readonly bytes: number } {
  return { count: warmInstances.size, bytes: warmInstanceBytes }
}

function parkWarmInstanceEntry(parked: WarmContinuationInstance): void {
  // The snapshot only saves the next step the work of finding what changed: a large program goes without it
  const { snapshotMemory: _, ...bare } = parked
  const entry = parked.accountingBytes > warmBytes() ? { ...bare, accountingBytes: parked.imageBytes } : parked
  // A program is taken out for its step, which the listener has not heard of yet
  if (entry.accountingBytes > warmBytes()) { warmChanged(); return }
  const existing = warmInstances.get(entry.key)
  if (existing !== undefined) {
    warmInstances.delete(entry.key)
    warmInstanceBytes -= existing.accountingBytes
  }
  shrinkWarmInstances(MAX_WARM_INSTANCES - 1, warmBytes() - entry.accountingBytes)
  warmInstances.set(entry.key, entry)
  warmInstanceBytes += entry.accountingBytes
  scheduleWarmEviction()
  warmChanged()
}

const ERRNO_NOSYS_WARM = 52

function hasRequiredSlotImports(importInfo: ModuleImportInfo, extraImports: WebAssembly.Imports | undefined): boolean {
  for (const desc of importInfo.imports) {
    if (desc.module === PAUSE_MODULE) continue
    if (importInfo.hasDynamicLinking && desc.module === 'env' && Object.hasOwn(DYNAMIC_LINK_FUNCTIONS, desc.name)) continue
    const target = extraImports?.[desc.module]?.[desc.name]
    if (typeof target === 'function') continue
    if (desc.module === 'wasi_snapshot_preview1' && importInfo.hasDynamicLinking) continue
    return false
  }
  return true
}

function buildSlotImports(
  importInfo: ModuleImportInfo,
  slot: WarmHostSlot,
  dl: ReturnType<typeof deferredDynamicLinkImports>,
  sharedMemory?: WebAssembly.Memory,
): WebAssembly.Imports {
  const out: Record<string, Record<string, WebAssembly.ImportValue>> = {}
  for (const desc of importInfo.imports) {
    let modObj = out[desc.module]
    if (modObj === undefined) {
      modObj = {}
      out[desc.module] = modObj
    }
    if (desc.module === PAUSE_MODULE) {
      if (desc.kind === 'memory' && desc.name === PAUSE_MEMORY) {
        modObj[desc.name] = sharedMemory!
      } else {
        modObj[desc.name] = (...args: number[]) => slot.current!.asked[desc.name]!(...args)
      }
      continue
    }
    if (importInfo.hasDynamicLinking && desc.module === 'env' && Object.hasOwn(DYNAMIC_LINK_FUNCTIONS, desc.name)) {
      modObj[desc.name] = dl.env[desc.name]!
      continue
    }
    const modName = desc.module
    const fnName = desc.name
    const isWasi = modName === 'wasi_snapshot_preview1'
    modObj[fnName] = (...args: unknown[]) => {
      const target = slot.current?.extraImports?.[modName]?.[fnName]
      if (typeof target === 'function') return (target as (...a: unknown[]) => unknown)(...args)
      if (isWasi && importInfo.hasDynamicLinking) return ERRNO_NOSYS_WARM
      throw new Error(`WASM_CONTINUATION_UNBOUND_IMPORT:${modName}.${fnName}`)
    }
  }
  // An unguarded dynamic main still loads checked side modules whose `PAUSE_MODULE` imports need `miss` and `stale`.
  if (importInfo.hasDynamicLinking) {
    const pauseObj = out[PAUSE_MODULE] ?? (out[PAUSE_MODULE] = {})
    for (const extra of ['miss', 'stale'] as const) {
      if (!(extra in pauseObj)) pauseObj[extra] = (...args: number[]) => slot.current!.asked[extra]!(...args)
    }
  }
  return canPause() ? pausingImports(out, {
    pauses: error => slot.current!.reads.pauses(error), loaded: () => slot.current!.reads.loaded(), mark: () => slot.current!.reads.mark(), memory: () => slot.current!.reads.memory(),
  }) : out
}

/** Refuses a module one of whose imports nobody gives, before an engine does so in its own words. */
function assertImportsGiven(module: WebAssembly.Module, imports: WebAssembly.Imports): void {
  for (const { module: from, name, kind } of inspectModuleImports(module).imports) {
    const given = Object.hasOwn(imports, from) && Object.hasOwn(imports[from]!, name) ? imports[from]![name] : undefined
    if (kind === 'function' ? typeof given !== 'function' : given === undefined) throw new WasmModuleRejectedError(`import_missing:${from}.${name}`)
  }
}

/** Instantiates a module nothing of which can fail here (`assertContinuationAdmitted`, `assertImportsGiven`): what fails is the device. */
function instantiateAdmitted(module: WebAssembly.Module, imports: WebAssembly.Imports): WebAssembly.Instance {
  try { return new WebAssembly.Instance(module, imports) } catch (first) {
    // What is kept for later steps gives way to the one that runs
    let error = first
    if (warmInstances.size > 0) {
      clearWarmContinuationInstances()
      try { return new WebAssembly.Instance(module, imports) } catch (again) { error = again }
    }
    throw new HostFaultError('wasm continuation: the engine could not instantiate a program', { cause: error })
  }
}

interface Checkpoint {
  readonly index: bigint
  readonly cumulativeFuelUsed: bigint
  readonly memory: Uint8Array
  /** The frames of its calls, packed (`PausingCode`). */
  readonly frames: Uint8Array
  readonly globals: Uint8Array
  /** A dynamic process's loaded set, canonical CBOR (see `encodeLinkRow`). */
  readonly link?: Uint8Array
}
/** The loaded set travels with every checkpoint of a dynamic process; this bounds it. */
export const MAX_LINK_BYTES = 1 << 22

/** The loaded set, each module's program commitment and each module's mutable globals, as CBOR. */
export function encodeLinkRow(state: DynamicLinkState, commitments: readonly string[], globals: readonly Uint8Array[]): Uint8Array {
  return encodeCanonicalCbor([
    state.modules.map((m, i) => [
      m.path, m.hash, commitments[i]!, m.global, BigInt(m.refs), BigInt(m.memoryBase), BigInt(m.tableBase),
      m.needed.map(BigInt), m.bindings.map(([key, value]) => [key, BigInt(value)]), globals[i]!,
    ]),
    state.slots.map(([index, provider, name]) => [BigInt(index), BigInt(provider), name]),
    BigInt(state.tableSize), BigInt(state.errorBuffer), state.error,
  ])
}
export function decodeLinkRow(bytes: Uint8Array): { state: DynamicLinkState; commitments: string[]; globals: Uint8Array[] } {
  const row = assertCanonicalCbor(bytes, { ...DEFAULT_DECODE_LIMITS, maxBytes: MAX_LINK_BYTES, maxBlobBytes: MAX_LINK_BYTES })
  const int = (value: CborValue | undefined, min = 0n): number => {
    if (typeof value !== 'bigint' || value < min || value >= 2n ** 32n) return fail('CHECKPOINT_LINK')
    return Number(value)
  }
  const text = (value: CborValue | undefined): string => typeof value === 'string' ? value : fail('CHECKPOINT_LINK')
  const list = (value: CborValue | undefined): readonly CborValue[] => Array.isArray(value) ? value as readonly CborValue[] : fail('CHECKPOINT_LINK')
  const top = list(row)
  if (top.length !== 5) fail('CHECKPOINT_LINK')
  const commitments: string[] = []
  const globals: Uint8Array[] = []
  const modules: LinkedModule[] = list(top[0]).map((value, i) => {
    const m = list(value)
    if (m.length !== 10 || typeof m[3] !== 'boolean' || !(m[9] instanceof Uint8Array)) fail('CHECKPOINT_LINK')
    commitments.push(text(m[2]))
    globals.push(m[9] as Uint8Array)
    const needed = list(m[7]).map(n => int(n))
    if (needed.some(n => n >= i)) fail('CHECKPOINT_LINK')
    return {
      path: text(m[0]), hash: text(m[1]), global: m[3] as boolean, refs: int(m[4]),
      memoryBase: int(m[5]), tableBase: int(m[6]), needed,
      // Older checkpoints say -2 of the dl calls, which are the host's whether that is said or not
      bindings: list(m[8]).map(b => { const [key, v] = list(b); return [text(key), Number(typeof v === 'bigint' ? v : fail('CHECKPOINT_LINK'))] as const }).filter(([, by]) => by !== -2),
    }
  })
  const slots = list(top[1]).map(value => {
    const [index, provider, name] = list(value)
    return [int(index), int(provider, -1n), text(name)] as const
  })
  const error = top[4] === null ? null : text(top[4])
  return { state: { modules, slots, tableSize: int(top[2]), errorBuffer: int(top[3]), error }, commitments, globals }
}
function validateCheckpointRow(
  row: CborValue, program: WasmContinuationProgram, commitment: string,
  entry: string, args: Uint8Array, fuelPolicy: WasmContinuationQuantumOptions['fuelPolicy'], maxFuel: number, dynamic: boolean,
): Checkpoint {
  const counterLimit = 1n << BigInt(program.maxCounterBytes * 8)
  if (!Array.isArray(row) || row.length !== (dynamic ? 13 : 12) || row[0] !== WASM_CONTINUATION_CHECKPOINT ||
      row[1] !== commitment || row[2] !== entry || !(row[3] instanceof Uint8Array) || !equalBytes(row[3], args) ||
      row[4] !== fuelPolicy || row[5] !== BigInt(maxFuel) || typeof row[6] !== 'bigint' || row[6] <= 0n || row[6] > BigInt(Number.MAX_SAFE_INTEGER) ||
      typeof row[7] !== 'bigint' || row[7] < 1n || row[7] >= counterLimit ||
      typeof row[8] !== 'bigint' || row[8] < 0n || row[8] >= counterLimit ||
      !(row[9] instanceof Uint8Array) || !(row[10] instanceof Uint8Array) || !(row[11] instanceof Uint8Array) ||
      (dynamic && !(row[12] instanceof Uint8Array))) {
    return fail('CHECKPOINT_BINDING')
  }
  const memory = row[9], frames = row[10], globals = row[11]
  if (memory.length % PAGE !== 0 || memory.length > program.maxMemoryBytes) return fail('CHECKPOINT_MEMORY')
  if (frames.length > maxFrameBytes(program)) return fail('CHECKPOINT_STACK')
  return { index: row[7], cumulativeFuelUsed: row[8], memory, frames, globals, ...(dynamic ? { link: row[12] as Uint8Array } : {}) }
}
/** The most a checkpoint of `program` holds of frames. A program whose calls are never deeper than a stack may use what that takes. */
export const maxFrameBytes = (program: WasmContinuationProgram): number => Math.max(program.stackMemoryBytes, PAUSE_MOST_FRAME_BYTES)
function readCheckpoint(
  encoded: Uint8Array | readonly CborValue[], program: WasmContinuationProgram, commitment: string,
  entry: string, args: Uint8Array, fuelPolicy: WasmContinuationQuantumOptions['fuelPolicy'], maxFuel: number, dynamic: boolean,
): Checkpoint {
  const maxBytes = program.maxMemoryBytes + maxFrameBytes(program) +
    program.globals.reduce((n, global) => n + scalarBytes(global.type), 0) + args.length + 65_536 + (dynamic ? MAX_LINK_BYTES : 0)
  if (Array.isArray(encoded)) {
    if (canonicalCborSize(encoded) > maxBytes) return fail('CHECKPOINT_LIMIT')
    return validateCheckpointRow(encoded, program, commitment, entry, args, fuelPolicy, maxFuel, dynamic)
  }
  if ((encoded as Uint8Array).length > maxBytes) return fail('CHECKPOINT_LIMIT')
  const row = assertCanonicalCbor(encoded as Uint8Array, {
    ...DEFAULT_DECODE_LIMITS, maxBytes, maxBlobBytes: maxBytes, maxBignumBytes: program.maxCounterBytes,
  })
  return validateCheckpointRow(row, program, commitment, entry, args, fuelPolicy, maxFuel, dynamic)
}

const compiled = new Map<string, Promise<WebAssembly.Module>>()
const compiledReady = new Map<string, WebAssembly.Module>()
const compiledBytes = new Map<string, number>()
let totalCompiledBytes = 0
const precompiledPrograms = new WeakSet<WasmContinuationProgram>()
let onCompiledModule: ((moduleHash: string, module: WebAssembly.Module) => void) | null = null

function evictCompiledKey(key: string): void {
  compiled.delete(key)
  compiledReady.delete(key)
  totalCompiledBytes -= compiledBytes.get(key) ?? 0
  compiledBytes.delete(key)
}

function cacheCompilation(hash: string, pending: Promise<WebAssembly.Module>, estimatedBytes = 256 * 1024): void {
  if (compiled.has(hash)) evictCompiledKey(hash)
  compiled.set(hash, pending)
  const cost = Math.max(1, estimatedBytes)
  compiledBytes.set(hash, cost)
  totalCompiledBytes += cost
  void pending.then(mod => {
    if (compiled.get(hash) === pending) compiledReady.set(hash, mod)
  }, () => undefined)
  const budget = Math.max(16 * 1024 * 1024, warmBytes())
  while (compiled.size > 1 && totalCompiledBytes + warmInstanceBytes > budget) {
    const oldest = compiled.keys().next().value!
    evictCompiledKey(oldest)
  }
}

/** Whether a verified compiled module for `moduleHash` is already installed in this isolate. */
export function hasCompiledWasmContinuation(moduleHash: string): boolean {
  return compiled.has(moduleHash)
}

/**
 * Mark a continuation program shell as backed by an already-verified compiled module in this
 * isolate (e.g. streamed & SHA-256 verified on the host and shared via `useWasmContinuation`).
 * Ignored unless `moduleHash` is actually installed in `compiled`.
 */
export function markPrecompiledContinuationProgram(program: WasmContinuationProgram): WasmContinuationProgram {
  if (compiled.has(program.moduleHash)) precompiledPrograms.add(program)
  return program
}

/** Install a pre-compiled module shared by the host or a sibling worker. */
export function installCompiledWasmContinuation(moduleHash: string, module: WebAssembly.Module): void {
  if (!compiled.has(moduleHash)) {
    compiledReady.set(moduleHash, module)
    cacheCompilation(moduleHash, Promise.resolve(module))
  }
}

/** Forms emitted from a program's `prepared` data go by that data's hash: programs with the same `bytes` need not share it. */
function unguardedKeyOf(preparedHash: string): string {
  return `${preparedHash}:unguarded`
}
function exactTrapKeyOf(preparedHash: string, pages: boolean): string {
  return `${preparedHash}:exactTrap${pages ? ':pages' : ''}`
}

/** By the hash of what they are opened from, with/without page checks, exactTrap, and imported guest memory. */
const stoppable = new Map<string, StoppableProgram>()
const MAX_STOPPABLE_PROGRAMS = 16
function stoppableProgram(program: WasmContinuationProgram, pages: boolean, exactTrap = false, importMemory = false): StoppableProgram {
  const key = `${program.preparedHash}:${pages ? 'pages' : ''}:${exactTrap ? 'exact' : ''}:${importMemory ? 'import' : ''}`
  let found = stoppable.get(key)
  if (found !== undefined) stoppable.delete(key)
  else found = new StoppableProgram(openPausing(program.prepared, pages ? 'checked' : undefined, exactTrap, importMemory))
  stoppable.set(key, found)
  if (stoppable.size > MAX_STOPPABLE_PROGRAMS) stoppable.delete(stoppable.keys().next().value!)
  return found
}

/** Emit a WebAssembly module variant synchronously from a prepared continuation program. */
export function emitWasmContinuationModule(program: WasmContinuationProgram, variant: EmittedModuleVariant): Uint8Array<ArrayBuffer> {
  return stoppableProgram(program, variant.pages, variant.exactTrap, variant.importMemory).code.emit()
}

/** Validate and compile a pre-emitted module taken from `emittedBuilds`; returns null if it does not match `variant`. */
async function tryCompileEmitted(bytes: Uint8Array<ArrayBuffer>, variant: EmittedModuleVariant): Promise<WebAssembly.Module | null> {
  try {
    assertContinuationAdmitted(bytes)
    const module = await WebAssembly.compile(bytes)
    const info = inspectModuleImports(module)
    if (info.importsMemory !== variant.importMemory || info.hasResidency !== variant.pages) return null
    return module
  } catch {
    return null
  }
}

/** Lazily emit and compile the exact-trap form of a program on its first trap. */
function compileExactTrap(program: WasmContinuationProgram, pages: boolean, emittedBuilds?: EmittedModuleBuilds): Promise<WebAssembly.Module> {
  const key = exactTrapKeyOf(program.preparedHash, pages), cached = compiled.get(key)
  if (cached !== undefined) return cached
  const variant: EmittedModuleVariant = { pages, exactTrap: true, importMemory: false }
  const make = async (): Promise<WebAssembly.Module> => {
    if (emittedBuilds !== undefined) {
      const stored = await emittedBuilds.find(program.preparedHash, variant).catch(() => undefined)
      if (stored !== undefined) {
        const compiledStored = await tryCompileEmitted(stored, variant)
        if (compiledStored !== null) {
          perfCount('wasm-continuation.emitted-build-hit')
          return compiledStored
        }
      }
    }
    let bytes: Uint8Array<ArrayBuffer> | null = null
    if (emittedBuilds?.emit !== undefined) {
      bytes = await emittedBuilds.emit(program.prepared, variant).catch(() => null)
    }
    if (bytes === null) {
      bytes = emitWasmContinuationModule(program, variant)
    }
    const module = await WebAssembly.compile(bytes)
    emittedBuilds?.made?.(program.preparedHash, variant, bytes)
    return module
  }
  const pending = make().catch((error: unknown) => {
    if (compiled.get(key) === pending) {
      compiled.delete(key)
      compiledReady.delete(key)
    }
    throw error
  })
  cacheCompilation(key, pending)
  return pending
}

/** So large a program gets its form without page checks at once: it takes a few seconds beside its first steps. */
const UNGUARDED_AT_ONCE_BYTES = 128 * 1024 * 1024
/** How long making that form takes, in ms for each byte of the other one. */
const UNGUARDED_MS_PER_BYTE = 80 / (1024 * 1024)
/** How long programs have run here with page checks, in ms, by module hash. */
const ranGuarded = new Map<string, number>()
/** Whether a program whose form has `bytes`, and which has run for `ranMs`, is to get the one without page checks: of a large one, which may run once and briefly, only when it has run for as long as that takes. */
export const isUnguardedWorthMaking = (bytes: number, ranMs: number): boolean => bytes <= UNGUARDED_AT_ONCE_BYTES || ranMs >= bytes * UNGUARDED_MS_PER_BYTE

/** Have the form without page checks made (or loaded from `emittedBuilds`) in the background, if it is worth that. */
function wantUnguarded(program: WasmContinuationProgram, emittedBuilds?: EmittedModuleBuilds): Promise<unknown> {
  if (isUnguardedWorthMaking(program.bytes.byteLength, ranGuarded.get(program.moduleHash) ?? 0)) {
    return compileUnguarded(program, emittedBuilds).catch(() => undefined)
  }
  if (emittedBuilds !== undefined) {
    return compileUnguarded(program, emittedBuilds, true).catch(() => undefined)
  }
  return Promise.resolve()
}
function noteRanGuarded({ moduleHash }: WasmContinuationProgram, ms: number): void {
  const before = ranGuarded.get(moduleHash) ?? 0
  ranGuarded.delete(moduleHash)
  ranGuarded.set(moduleHash, before + ms)
  if (ranGuarded.size > MAX_STOPPABLE_PROGRAMS) ranGuarded.delete(ranGuarded.keys().next().value!)
}

/**
 * Make (or load from `emittedBuilds`) and cache the form of a resident program without page checks,
 * in the background. It imports its guest linear memory (`PAUSE_MEMORY`) so changeover from a
 * guarded instance copies zero bytes.
 */
function compileUnguarded(program: WasmContinuationProgram, emittedBuilds?: EmittedModuleBuilds, findOnly = false): Promise<WebAssembly.Module> {
  const key = unguardedKeyOf(program.preparedHash), cached = compiled.get(key)
  if (cached !== undefined) return cached
  const variant: EmittedModuleVariant = { pages: false, exactTrap: false, importMemory: true }
  const make = async (): Promise<WebAssembly.Module> => {
    if (emittedBuilds !== undefined) {
      const stored = await emittedBuilds.find(program.preparedHash, variant).catch(() => undefined)
      if (stored !== undefined) {
        const compiledStored = await tryCompileEmitted(stored, variant)
        if (compiledStored !== null) {
          perfCount('wasm-continuation.emitted-build-hit')
          return compiledStored
        }
      }
    }
    if (findOnly) throw new Error('WASM_EMITTED_BUILD_ABSENT')
    let bytes: Uint8Array<ArrayBuffer> | null = null
    if (emittedBuilds?.emit !== undefined) {
      bytes = await emittedBuilds.emit(program.prepared, variant).catch(() => null)
    }
    if (bytes === null) {
      bytes = stoppableProgram(program, false, false, true).code.emit()
    }
    const module = await WebAssembly.compile(bytes)
    emittedBuilds?.made?.(program.preparedHash, variant, bytes)
    return module
  }
  const pending = make().then(module => {
    try { onCompiledModule?.(key, module) } catch { /* sharing is optional */ }
    return module
  }, (error: unknown) => {
    if (compiled.get(key) === pending) {
      compiled.delete(key)
      compiledReady.delete(key)
    }
    throw error
  })
  cacheCompilation(key, pending)
  return pending
}

/**
 * Refuses a main module by its bytes, before any engine compiles it: over the compile budget, with a
 * call the host does not have or has with another type, or with a segment outside its memory or
 * tables, which would crash it as it starts. Only a module that passes is ever kept compiled.
 */
function assertContinuationAdmitted(bytes: Uint8Array): void {
  assertWasmCompilable(bytes)
  let calls: DeclaredCalls
  try { calls = declaredCalls(bytes, '_start') } catch (error) {
    if (error instanceof CanonicalError) throw new WasmModuleRejectedError('name_not_utf8')
    throw error
  }
  // What another module name offers is the caller's (`extraImports`): see `assertImportsGiven`.
  assertCallsOffered({ ...calls, imports: calls.imports.filter(call => offersModule(call.module)) }, 'resident', isDynamicMain(bytes))
  if (!segmentsFit(bytes)) fail('GUEST_TRAP')
}

/** Whether a main module would be run at all; one that would not is refused by the step that runs it. */
export function isContinuationAdmitted(bytes: Uint8Array): boolean {
  try { assertContinuationAdmitted(bytes) } catch (error) {
    if (error instanceof WasmModuleRejectedError || error instanceof WasmContinuationFailure) return false
    throw error
  }
  return true
}

// Prewarming and execution share the same check and in-flight work.
function compileVerified(program: WasmContinuationProgram): Promise<WebAssembly.Module> {
  const hash = program.moduleHash
  const cached = compiled.get(hash)
  if (cached) return cached
  assertContinuationAdmitted(program.bytes)
  const pending = WebAssembly.compile(program.bytes as Uint8Array<ArrayBuffer>).then(module => {
    try { onCompiledModule?.(hash, module) } catch { /* sharing is optional */ }
    return module
  }, (error: unknown) => {
    // A late failure must not evict a newer attempt.
    if (compiled.get(hash) === pending) compiled.delete(hash)
    throw error
  })
  cacheCompilation(hash, pending)
  return pending
}

/** Observe newly compiled continuation modules on this thread so a worker pool can share them to siblings. */
export function setWasmContinuationCompiledListener(
  listener: ((moduleHash: string, module: WebAssembly.Module) => void) | null,
): void {
  onCompiledModule = listener
}

/**
 * Bytes that hashed to their program's `moduleHash` or `preparedHash`, by hash (at most `VERIFIED_PROGRAM_BYTES` of
 * them): a later quantum of the program compares what it is given with them, word by word, instead
 * of hashing them again. First verification uses WebCrypto SHA-256 when available. Other bytes
 * under the hash are still refused.
 */
const verifiedPrograms = new Map<string, Uint8Array>()
const VERIFIED_PROGRAM_BYTES = 128 * 1024 * 1024
let verifiedProgramBytes = 0

/** Whether `bytes` are those `hash` names. */
async function areNamed(bytes: Uint8Array, hash: string): Promise<boolean> {
  const known = verifiedPrograms.get(hash)
  if (known !== undefined) return known === bytes || equalBytes(known, bytes)
  perfCount('wasm-continuation.program-hash')
  if ((await digestAsync(bytes)) !== hash) return false
  if (bytes.byteLength <= VERIFIED_PROGRAM_BYTES) {
    verifiedPrograms.set(hash, bytes)
    verifiedProgramBytes += bytes.byteLength
    while (verifiedProgramBytes > VERIFIED_PROGRAM_BYTES) {
      const [oldest, dropped] = verifiedPrograms.entries().next().value!
      verifiedPrograms.delete(oldest)
      verifiedProgramBytes -= dropped.byteLength
    }
  }
  return true
}

/** The bytes of frozen programs that were checked, each with the hash that names it. */
const checkedBytes = new WeakMap<Uint8Array, string>()

/** Whether nobody else can change the bytes of `program`: it is frozen, or they are the ones kept here. */
const ownsBytes = (program: WasmContinuationProgram): boolean => frozenPrograms.has(program) || verifiedPrograms.get(program.preparedHash) === program.prepared &&
  ((precompiledPrograms.has(program) && compiled.has(program.moduleHash)) || verifiedPrograms.get(program.moduleHash) === program.bytes)
const withOwnBytes = (program: WasmContinuationProgram): WasmContinuationProgram => {
  const own = (bytes: Uint8Array, hash: string): Uint8Array => verifiedPrograms.get(hash) === bytes ? bytes : new Uint8Array(bytes)
  perfCount('wasm-continuation.program-copy')
  const copy = { ...program, bytes: own(program.bytes, program.moduleHash), prepared: own(program.prepared, program.preparedHash) }
  if (precompiledPrograms.has(program)) precompiledPrograms.add(copy)
  return copy
}

/** Whether the module and the source of `program` (the caller's, captured) are the bytes its hashes name. */
async function hasIdentity(program: WasmContinuationProgram): Promise<boolean> {
  const frozen = frozenPrograms.has(program)
  const named = async (bytes: Uint8Array, hash: string): Promise<boolean> => {
    if (frozen && checkedBytes.get(bytes) === hash) return true
    if (!(await areNamed(bytes, hash))) return false
    if (frozen) checkedBytes.set(bytes, hash)
    return true
  }
  if (!(await named(program.prepared, program.preparedHash))) return false
  return (precompiledPrograms.has(program) && compiled.has(program.moduleHash)) || named(program.bytes, program.moduleHash)
}

/** Side modules compile while the main runs, inside its `dlopen`, unless `precompileSideModule` compiled them before. */
const compiledSides = new Map<string, WebAssembly.Module>()
function keepSide(moduleHash: string, module: WebAssembly.Module): WebAssembly.Module {
  compiledSides.set(moduleHash, module)
  if (compiledSides.size > MAX_CACHED_LIBRARIES) compiledSides.delete(compiledSides.keys().next().value!)
  return module
}
const knownTransform = (format: string): boolean => format === WASM_CONTINUATION_TRANSFORM || format === WASM_CONTINUATION_RESIDENT_TRANSFORM
function compileSide(program: WasmContinuationProgram, exactTrap = false): WebAssembly.Module {
  const key = exactTrap ? `${program.moduleHash}:exactTrap` : program.moduleHash
  const known = compiledSides.get(key)
  if (known !== undefined) return known
  if (!knownTransform(program.format) || digest(program.bytes) !== program.moduleHash) fail('PROGRAM_IDENTITY')
  const bytes: Uint8Array<ArrayBuffer> = exactTrap
    ? stoppableProgram(program, program.format === WASM_CONTINUATION_RESIDENT_TRANSFORM, true).code.emit()
    : program.bytes as Uint8Array<ArrayBuffer>
  assertWasmCompilable(bytes)
  try { return keepSide(key, new WebAssembly.Module(bytes)) } catch (error) {
    // A page's main thread compiles only small modules in a call
    if (!(error instanceof RangeError)) throw error
    throw new PendingWasmCompileError(() => precompileSideModule(program, exactTrap), () => { throw error })
  }
}

/**
 * Compile a side module off the calling thread before a run loads it. One that is not the program its
 * hash names, or that the engine or its budget refuses, is left for the `dlopen` to refuse.
 */
export async function precompileSideModule(program: WasmContinuationProgram, exactTrap = false): Promise<void> {
  const key = exactTrap ? `${program.moduleHash}:exactTrap` : program.moduleHash
  if (compiledSides.has(key) || !knownTransform(program.format) || await digestAsync(program.bytes) !== program.moduleHash) return
  try {
    const bytes: Uint8Array<ArrayBuffer> = exactTrap
      ? stoppableProgram(program, program.format === WASM_CONTINUATION_RESIDENT_TRANSFORM, true).code.emit()
      : program.bytes as Uint8Array<ArrayBuffer>
    assertWasmCompilable(bytes)
    keepSide(key, await WebAssembly.compile(bytes))
  } catch { /* the `dlopen` reports it */ }
}

/**
 * Verify identity (`verifiedPrograms`) and pre-compile (`compiled`) a continuation program
 * ahead of its first interactive quantum so cold SHA-256 + `WebAssembly.compile` stay off
 * the foreground critical path. Purely an execution-cache hint: changes no observable output.
 */
export async function precompileWasmContinuation(
  suppliedProgram: WasmContinuationProgram,
): Promise<{ readonly moduleHash: string; readonly module: WebAssembly.Module } | null> {
  if (!knownTransform(suppliedProgram.format)) return null
  const program: WasmContinuationProgram = ownsBytes(suppliedProgram) ? suppliedProgram : withOwnBytes(suppliedProgram)
  if (!(await hasIdentity(program))) return null
  const module = await compileVerified(program)
  return { moduleHash: program.moduleHash, module }
}

/**
 * Execute one bounded quantum in a fresh instance. Resuming supplied bytes is a conditional
 * state transition, not independent verification of their ancestry. No instance escapes, and
 * traps publish no result or continuation. The caller's bytes are never mutated.
 */
export async function runWasmContinuationQuantum(
  suppliedProgram: WasmContinuationProgram,
  options: WasmContinuationQuantumOptions,
  checkpoint?: Uint8Array,
): Promise<WasmContinuationQuantumResult> {
  const result = await runContinuationParts(suppliedProgram, options, checkpoint)
  if (result.status === 'returned') return result
  const { row, ...observations } = result
  const encoded = encodeCanonicalCbor(row)
  return { ...observations, checkpoint: encoded, checkpointHash: digest(encoded) }
}

/** Internal. Paged storage consumes the freshly produced fields directly. */
export async function runContinuationParts(
  suppliedProgram: WasmContinuationProgram,
  options: WasmContinuationQuantumOptions,
  checkpoint?: Uint8Array | readonly CborValue[],
): Promise<QuantumResult<{ readonly row: readonly CborValue[] }>> {
  // Capture all mutable caller inputs before compilation or any other await.
  // An internal cached buffer already owned by `verifiedPrograms` is immutable and needs no copy.
  const owned = ownsBytes(suppliedProgram) ? suppliedProgram : withOwnBytes(suppliedProgram)
  const program: WasmContinuationProgram = frozenPrograms.has(owned) ? owned : {
    ...owned,
    globals: owned.globals.map(global => ({ ...global })),
    entries: owned.entries.map(entry => ({ ...entry, params: [...entry.params], results: [...entry.results] })),
  }
  if (precompiledPrograms.has(owned)) precompiledPrograms.add(program)
  const { entry: entryName, fuelPolicy, maxFuel, quantumFuel } = options
  const args = [...(options.args ?? [])]
  if (!knownTransform(program.format) || !(await hasIdentity(program))) fail('PROGRAM_IDENTITY')
  const residentProgram = program.format === WASM_CONTINUATION_RESIDENT_TRANSFORM
  const lazy = options.lazyMemory
  if (lazy !== undefined && (!residentProgram || checkpoint === undefined)) fail('LAZY_MEMORY_UNSUPPORTED')
  if (fuelPolicy !== 'lifetime' && fuelPolicy !== 'per-transition') fail('FUEL_POLICY_INVALID')
  if (!Number.isSafeInteger(maxFuel) || maxFuel <= 0 || !Number.isSafeInteger(quantumFuel) || quantumFuel <= 0) fail('FUEL_INVALID')
  const entry = program.entries.find(item => item.name === entryName)
  if (entry === undefined) return fail('ENTRY_INVALID')
  const argsImage = encodeArgs(entry.params, args)
  const commitment = programCommitment(program)
  const exactTrap = options.exactTrap === true
  const emittedBuilds = options.emittedBuilds
  emittedBuilds?.saw?.(program.preparedHash)
  const module = exactTrap
    ? await compileExactTrap(program, residentProgram && lazy !== undefined, emittedBuilds)
    : await compileVerified(program)
  // The form without page checks serves while the whole image is there: in memory that was filled at once, or once all of it was touched
  const ready = !exactTrap && residentProgram ? compiledReady.get(unguardedKeyOf(program.preparedHash)) ?? null : null
  // A start keeps the checks where the next step has them too, or that one could not go on in its instance
  const held = options.held
  const eagerUnguarded = held === undefined && lazy === undefined && (checkpoint !== undefined || options.preferUnguardedWarm === true) ? ready : null
  const unguardedReady = options.preferUnguardedWarm === true ? ready : null
  // A program that starts here comes back, or another run of it does
  if (!exactTrap && residentProgram && options.preferUnguardedWarm === true && checkpoint === undefined && ready === null) void wantUnguarded(program, emittedBuilds)
  let activeModule: WebAssembly.Module = held?.at.module ?? eagerUnguarded ?? module
  let isUnguarded = held !== undefined ? held.at.unguarded : eagerUnguarded !== null || (exactTrap && (!residentProgram || lazy === undefined))
  const importInfo = inspectModuleImports(activeModule)
  const linking = importInfo.hasDynamicLinking ? options.linking : undefined
  const previous = checkpoint === undefined ? undefined
    : readCheckpoint(Array.isArray(checkpoint) ? checkpoint : new Uint8Array(checkpoint as Uint8Array), program, commitment, entryName, argsImage, fuelPolicy, maxFuel, linking !== undefined)
  let threshold = 0n
  /** Guest code the host runs inside a host call (a constructor in `dlopen`) cannot stop. */
  let nested = 0
  // A program that takes no signals itself gets their default actions from the host. One that
  // imports `sig_next`, or `chronolog_proc.poll_event` (which hands it each queued delivery, signals
  // included), takes them when it asks.
  const defaultActions = options.boundarySignal !== undefined && !importInfo.handlesSignals
  const boundary = (): void => {
    if (!defaultActions) return
    const signo = options.boundarySignal?.() ?? 0
    if (signo > 0) throw new WasmContinuationExitSignal(128 + signo, signo)
  }
  /** `to`: the form without page checks, which the program goes over to at its next stop. Nobody else may notice that stop. */
  const promote: { to: WebAssembly.Module | null } = { to: null }
  /** Where the slice's fuel ends, by which a loop's head or an entry asks (`PAUSE_SLICE`), and whether the host had it ask at the next one (`stopNext`). */
  let sliceMark = -1n, hostAsks = false
  const asksAt = (): bigint => hostAsks ? LEAVES : sliceMark
  const ends = (): boolean => (fuelGlobal.value as bigint) <= threshold || options.shouldYield?.() === true
  const poll = (): number => {
    if (nested > 0) return 0
    // Whether the step ends here is asked once its frames say where it is (`endsAt`)
    if (promote.to === null) {
      if (!ends()) return 0
      boundary()
    }
    calls.stopping = true
    return 1
  }
  /**
   * Whether the step ends at this stop, made to go over to the other form, as it would in the one form alone. That asks where the slice's fuel ends, where
   * the host has said so, and where the program may wait. At any other place it goes on, also if the host would say yes: a call of `await_input` that the
   * program was told to make again and that had nothing still counts as waiting there. Only the functions that wait for the program weigh nothing.
   */
  const endsAt = (frames: Uint8Array): boolean =>
    (hostAsks || (fuelGlobal.value as bigint) <= sliceMark || modules.frames.frames(frames).at(-1)?.weight === 0) && ends()

  // A lazily resumed image (docs/LAZY_MEMORY.md): pages of the image start absent and are filled
  // from `lazy` when the program (`miss`) or the host (`touch`) first touches them. Filling is
  // invisible to the program: no fuel, no quantum boundary, no checkpoint.
  const imageBytes = held?.at.imageBytes ?? lazy?.byteLength ?? options.keptInstance?.imageBytes ?? previous?.memory.length ?? 0
  const imagePages = Math.ceil((held === undefined ? imageBytes : lazy?.byteLength ?? 0) / WASM_CONTINUATION_RESIDENT_PAGE)
  // Its host can be another one in its next turn
  const slotted = importInfo.allFunctionImports && options.borrowMemory === true && hasRequiredSlotImports(importInfo, options.extraImports)
  const canUseWarmCache = slotted && !exactTrap
  const allowedWarmModules = [activeModule, ...(module !== activeModule ? [module] : []), ...(unguardedReady !== null && unguardedReady !== activeModule && unguardedReady !== module ? [unguardedReady] : [])]
  if (held !== undefined && (previous === undefined || !slotted || held.at.commitment !== commitment || held.at.hasDynamicLinking !== (linking !== undefined))) fail('HELD')
  const rawWarmHit = held !== undefined ? held.at : (canUseWarmCache && previous !== undefined && options.warmCheckpointKey !== undefined)
    ? takeWarmInstance(
        `${commitment}:${options.warmCheckpointKey}`,
        commitment, entryName, argsImage, fuelPolicy, maxFuel, imageBytes, linking !== undefined, previous.link,
        allowedWarmModules, options.thread !== undefined,
      )
    : undefined
  // A guarded lazy resume without `preferUnguardedWarm` must not reuse an unguarded instance (it tracks absentPages).
  const warmHit = (rawWarmHit !== undefined && held === undefined && rawWarmHit.unguarded && lazy !== undefined && options.preferUnguardedWarm !== true)
    ? undefined
    : rawWarmHit
  // Never a recorded failure: another device, or this one a moment earlier, has the instance
  if (options.keptInstance !== undefined && warmHit?.state !== options.keptInstance.state) throw new WasmContinuationKeptLostError()
  let promotedFromWarm: WarmContinuationInstance | undefined
  if (warmHit !== undefined && !exactTrap && (lazy !== undefined || held !== undefined || options.keptInstance !== undefined) && options.preferUnguardedWarm === true) {
    if (warmHit.unguarded) {
      activeModule = warmHit.module
      isUnguarded = true
    } else if (isFullyResident(warmHit.residentPages)) {
      if (unguardedReady !== null) {
        promotedFromWarm = warmHit
        activeModule = unguardedReady
        isUnguarded = true
      } else {
        activeModule = warmHit.module
        isUnguarded = false
        void wantUnguarded(program, emittedBuilds)
      }
    } else {
      activeModule = warmHit.module
      isUnguarded = false
    }
  } else if (warmHit !== undefined) {
    activeModule = warmHit.module
    isUnguarded = warmHit.unguarded
  }
  let activeLazy = isUnguarded ? undefined : lazy
  if (held === undefined && previous !== undefined && options.warmCheckpointKey !== undefined) {
    perfCount(warmHit !== undefined ? 'wasm-continuation.warm-instance-hit' : 'wasm-continuation.warm-instance-miss')
  }
  /** Per page of the image: 0 touched in this step, 1 not yet touched, 2 speculated past. */
  const absentPages = activeLazy === undefined ? new Uint8Array(0) : held?.absent ?? new Uint8Array(imagePages)
  /** 1 = `memory.buffer` already holds exact bytes for this page (zero CAS read), touched or not. */
  const residentPages = warmHit?.residentPages ?? new Uint8Array(activeLazy === undefined ? 0 : imagePages)
  let remainingAbsentCount = 0
  if (activeLazy !== undefined) {
    for (let i = 0; i < imagePages; i++) if (residentPages[i] !== 1) remainingAbsentCount++
  }
  const canMidStepPromote = !exactTrap && residentProgram && !isUnguarded && options.preferUnguardedWarm === true && linking === undefined
  const maybeRequestMidStepPromote = (): void => {
    if (!canMidStepPromote || isUnguarded || promote.to !== null || remainingAbsentCount > 0 || speculated.size > 0) return
    const readyNow = compiledReady.get(unguardedKeyOf(program.preparedHash))
    if (readyNow !== undefined) {
      promote.to = readyNow
      if (sliceGlobal !== undefined) sliceGlobal.value = LEAVES
    } else {
      void wantUnguarded(program, emittedBuilds)
    }
  }
  let sliceGlobal: WebAssembly.Global | undefined
  /** Pages this attempt went on past as zeros: it ends with all of them missing. */
  const speculated = new Set<number>()
  const missingSpeculated = (more: readonly number[] = []): WasmContinuationPagesMissingError =>
    new WasmContinuationPagesMissingError([...new Set([...speculated, ...more])].sort((a, b) => a - b))
  /** The map byte of a page is set while it or the next one (after the last of the address space: the first) is absent: one lookup covers an access that crosses. */
  const setMap = (map: Uint8Array, page: number): void => {
    map[page & map.length - 1] = absentPages[page] === 1 || absentPages[page + 1 & map.length - 1] === 1 ? 1 : 0
  }
  const residentMap = (): Uint8Array => new Uint8Array(memoryExport(instance, PAUSE_ABSENT).buffer)
  /** All pages of the image are absent. */
  const clearPages = (): void => {
    absentPages.fill(1)
    const map = residentMap()
    map.fill(1, 0, imagePages)
    setMap(map, -1)
  }
  /** Copies a page the instance lacks into it: whether this device holds it. */
  const bring = (page: number, bytes: Uint8Array): boolean => {
    const at = page * WASM_CONTINUATION_RESIDENT_PAGE
    if (!activeLazy!.read(page, bytes.subarray(at, at + WASM_CONTINUATION_RESIDENT_PAGE))) return false
    residentPages[page] = 1
    if (remainingAbsentCount > 0) remainingAbsentCount--
    return true
  }
  /**
   * What was loaded around a missed page goes into the instance too. The store keeps it only for a while: a program that
   * goes back and forth in more memory than that would have the same pages loaded for each one it touches.
   */
  const bringLoaded = (pages: void | readonly number[]): void => {
    if (activeLazy === undefined || pages === undefined) return
    const bytes = new Uint8Array(memory.buffer)
    for (const page of pages) if (page < imagePages && residentPages[page] !== 1 && absentPages[page] === 1) bring(page, bytes)
  }
  /** Fill each absent page of `first..last` this device holds; return the rest. */
  const fillHeld = (first: number, last: number): number[] => {
    // It has gone over to the form without checks, which has every page and no map
    if (activeLazy === undefined) return []
    const map = residentMap()
    const bytes = new Uint8Array(memory.buffer)
    const absent: number[] = []
    for (let page = first; page <= Math.min(last, imagePages - 1); page++) {
      if (absentPages[page] !== 1) continue
      if (residentPages[page] === 1) {
        // Linear memory already holds this checkpoint's exact page: zero CAS read, zero copy,
        // while keeping `absentPages` (and hot-pages advice / dirty diff) identical to a cold resume.
        absentPages[page] = 0
        setMap(map, page - 1)
        setMap(map, page)
        continue
      }
      if (!bring(page, bytes)) { absent.push(page); continue }
      absentPages[page] = 0
      setMap(map, page - 1)
      setMap(map, page)
    }
    if (absent.length === 0 && remainingAbsentCount === 0) maybeRequestMidStepPromote()
    return absent
  }
  const miss = (address: number): number | void => {
    if (activeLazy === undefined) return fail('RESIDENCY_MAP')
    const page = Math.floor((address >>> 0) / WASM_CONTINUATION_RESIDENT_PAGE)
    const absent = fillHeld(page, page + 1)
    if (page === 2 ** 32 / WASM_CONTINUATION_RESIDENT_PAGE - 1) absent.push(...fillHeld(0, 0))
    if (absent.length === 0) return
    // What this device holds is loaded while the program waits: nothing it did is done again
    if (reads.pauses(new WasmContinuationPagesMissingError(absent))) return AGAIN
    // Guest code a host call runs cannot go on past it: the host would see what it computes
    if (nested > 0) throw missingSpeculated(absent)
    // Go on as if the pages held zeros, to learn what else the attempt needs; it ends at the
    // first host call that touches memory, at its end or past the bound, never with an outcome.
    const map = residentMap()
    for (const p of absent) {
      speculated.add(p)
      absentPages[p] = 2
      setMap(map, p - 1)
      setMap(map, p)
    }
    if (speculated.size >= WASM_CONTINUATION_SPECULATION_PAGES) throw missingSpeculated()
  }
  const residency: ContinuationResidency | undefined = activeLazy === undefined ? undefined : {
    touch: (ptr, length) => {
      if (!(length > 0)) return
      const start = ptr >>> 0
      const absent = fillHeld(Math.floor(start / WASM_CONTINUATION_RESIDENT_PAGE),
        Math.floor(Math.min(start + length - 1, 2 ** 32 - 1) / WASM_CONTINUATION_RESIDENT_PAGE))
      if (absent.length > 0 || speculated.size > 0) throw missingSpeculated(absent)
    },
  }
  const pausing = options.loadMissing !== undefined && canPause()
  let loading: Promise<void> | null = null
  const reads: PausedReads = {
    memory: () => residency === undefined || activeLazy === undefined ? undefined : { view: residentDataView(new DataView(memory.buffer), residency), touch: residency.touch },
    pauses: error => {
      // Below a call of the host's (a constructor in `dlopen`) no engine keeps the stack
      if (!pausing || nested > 0) return false
      // It has gone on past pages it did not have: this attempt is for nothing but to learn which
      if (speculated.size > 0) return false
      loading = options.loadMissing(error)?.then(bringLoaded) ?? null
      return loading !== null
    },
    loaded: () => loading!,
    mark: () => {
      const before = fuelGlobal.value as bigint
      return () => { fuelGlobal.value = before }
    },
  }
  const host: QuantumHost = {
    extraImports: options.extraImports, reads,
    asked: {
      poll, miss, signal: () => options.nextSignal?.() ?? 0,
      stale: () => { throw new Error('WASM_CONTINUATION_PROVING_BUILD') },
    },
  }

  // The compiler rejects Wasm start functions, so the import cannot run during construction.
  const activeStoppable = stoppableProgram(program, residentProgram && !isUnguarded, exactTrap, inspectModuleImports(activeModule).importsMemory)
  const instantiateModule = (
    targetModule: WebAssembly.Module,
    targetStoppable: StoppableProgram,
    sharedMemory?: WebAssembly.Memory,
  ): { readonly slot: WarmHostSlot | undefined; readonly dl: ReturnType<typeof deferredDynamicLinkImports>; readonly instance: WebAssembly.Instance; readonly modules: StoppableInstances } => {
    const targetInfo = inspectModuleImports(targetModule)
    const nextDl = deferredDynamicLinkImports()
    let memForImport = sharedMemory
    if (targetInfo.importsMemory && memForImport === undefined) {
      const { min, max } = targetStoppable.code.memoryLimits
      const initialPages = previous !== undefined ? Math.max(min, Math.ceil(imageBytes / PAGE)) : min
      memForImport = new WebAssembly.Memory({ initial: initialPages, maximum: max })
      if (previous === undefined) targetStoppable.code.applyData(new Uint8Array(memForImport.buffer))
    }
    let nextSlot: WarmHostSlot | undefined
    let imports: WebAssembly.Imports
    if (slotted) {
      nextSlot = { current: host }
      imports = buildSlotImports(targetInfo, nextSlot, nextDl, memForImport)
    } else {
      const called: WebAssembly.Imports = { ...options.extraImports, ...(linking === undefined ? {} : { env: nextDl.env }) }
      const pauseObj: Record<string, WebAssembly.ImportValue> = { ...host.asked }
      if (targetInfo.importsMemory) pauseObj[PAUSE_MEMORY] = memForImport!
      const all: WebAssembly.Imports = { ...called, [PAUSE_MODULE]: pauseObj }, given = pausing ? pausingImports(all, reads) : all
      imports = linking === undefined ? given : completeWasiImports(targetModule, given)
      assertImportsGiven(targetModule, imports)
    }
    const nextInstance = instantiateAdmitted(targetModule, imports)
    const nextModules = new StoppableInstances(targetStoppable, nextInstance.exports, imports, linking !== undefined)
    return { slot: nextSlot, dl: nextDl, instance: nextInstance, modules: nextModules }
  }
  let slot: WarmHostSlot | undefined
  let dl: ReturnType<typeof deferredDynamicLinkImports>
  let instance: WebAssembly.Instance
  let modules: StoppableInstances
  if (warmHit !== undefined && promotedFromWarm === undefined) {
    ({ slot, dl, instance, modules } = warmHit)
    slot.current = host
  } else {
    ({ slot, dl, instance, modules } = instantiateModule(activeModule, activeStoppable, promotedFromWarm?.memory))
    if (promotedFromWarm !== undefined) perfCount('wasm-continuation.zero-copy-promote')
  }
  let memory = memoryExport(instance, PAUSE_MEMORY)
  // The kept ones and this one together stay within the bound, or this one is alone
  if (canUseWarmCache && (warmHit === undefined || promotedFromWarm !== undefined)) shrinkWarmInstances(MAX_WARM_INSTANCES, Math.max(0, warmBytes() - Math.max(imageBytes, memory.buffer.byteLength)))
  let fuelGlobal = globalExport(instance, WASM_FUEL_GLOBAL_EXPORT)
  let calls = new StoppableCalls(modules)

  let value: number | bigint | (number | bigint)[] | undefined
  /** The frames of the program where it stopped. */
  let stopped: Uint8Array | undefined
  let signal: number | undefined
  let startingFuel: bigint
  let linker: DynamicLinker | undefined
  /** The libraries a kept instance still has loaded: neither the loaded set nor their globals are restored. */
  const kept = promotedFromWarm === undefined ? warmHit?.libraries : undefined
  const restored = kept === undefined && linking !== undefined && previous?.link !== undefined ? decodeLinkRow(previous.link) : undefined
  const sidePrograms = new Map<string, WasmContinuationProgram>(kept?.programs)
  const sideOf = (hash: string): WasmContinuationProgram => sidePrograms.get(hash) ?? fail('CHECKPOINT_LIBRARY')
  try {
    sliceGlobal = globalExport(instance, PAUSE_SLICE)
    const stopNext = (): void => { hostAsks = true; sliceGlobal!.value = LEAVES }
    options.onMemory?.(memory, fuelGlobal, residency, stopNext, importInfo.asksSignals, importInfo.takesEvents, () => readGlobals(instance, program.globals))
    if (promotedFromWarm !== undefined) {
      // Zero-copy promotion from a fully-resident guarded warm instance to the unguarded variant:
      // the unguarded module imported `promotedFromWarm.memory` directly, so zero bytes are copied.
      if (imageBytes !== memory.buffer.byteLength) return fail('CHECKPOINT_MEMORY')
      restoreGlobals(instance, program.globals, readGlobals(promotedFromWarm.instance, program.globals))
    } else if (warmHit !== undefined) {
      // Warm instance already holds the exact post-unwind linear memory and globals
      // for this checkpointRoot.
      if (held !== undefined) {
        // Its pages are as its last turn left them
        if (previous!.memory.length !== 0 || imageBytes !== memory.buffer.byteLength) return fail('CHECKPOINT_MEMORY')
      } else if (activeLazy !== undefined) {
        if (previous!.memory.length !== 0 || imageBytes % PAGE !== 0 || imageBytes > program.maxMemoryBytes) {
          return fail('CHECKPOINT_MEMORY')
        }
        clearPages()
      } else {
        if (imageBytes % PAGE !== 0 || imageBytes > program.maxMemoryBytes) {
          return fail('CHECKPOINT_MEMORY')
        }
        if (!isUnguarded && residentProgram && isFullyResident(residentPages)) residentMap().fill(0)
      }
    } else if (previous !== undefined) {
      if (activeLazy !== undefined && (previous.memory.length !== 0 || imageBytes % PAGE !== 0 || imageBytes > program.maxMemoryBytes)) {
        return fail('CHECKPOINT_MEMORY')
      }
      if (imageBytes < memory.buffer.byteLength) return fail('CHECKPOINT_MEMORY')
      if (imageBytes > memory.buffer.byteLength) {
        try { memory.grow((imageBytes - memory.buffer.byteLength) / PAGE) }
        catch { return fail('CHECKPOINT_MEMORY') }
      }
      // Pages past the image, and those `memory.grow` adds later, are resident from the start.
      if (activeLazy !== undefined) {
        clearPages()
      }
      else new Uint8Array(memory.buffer).set(previous.memory)
      restoreGlobals(instance, program.globals, previous.globals)
    } else {
      fuelGlobal.value = BigInt(maxFuel)
    }
    if (previous !== undefined && options.thread !== undefined) {
      restoreGlobals(instance, program.globals, previous.globals)
      // The threads have one counter, and a new one is in no call yet
      if (fuelPolicy === 'lifetime') fuelGlobal.value = BigInt(maxFuel) - previous.cumulativeFuelUsed
      if (previous.frames.length === 0) globalExport(instance, WASM_DEPTH_GLOBAL_EXPORT).value = 0
    }
    // A dynamic process: its side modules' programs, by content hash.
    const sideProgram = (hash: string, side: WasmContinuationProgram | undefined): WasmContinuationProgram => {
      const known = sidePrograms.get(hash)
      if (known !== undefined) return known
      // The program must be built from exactly the bytes the process loads, as the main was.
      if (side === undefined || side.sourceHash !== hash || side.format !== program.format || side.stackMemoryBytes !== program.stackMemoryBytes ||
          side.maxMemoryBytes !== program.maxMemoryBytes || side.maxCounterBytes !== program.maxCounterBytes ||
          side.profile.compiler !== program.profile.compiler || side.profile.polls !== program.profile.polls) {
        return fail('CHECKPOINT_LIBRARY')
      }
      sidePrograms.set(hash, side)
      return side
    }
    if (linking !== undefined) {
      const linkHost: DynamicLinkHost = {
        readFile: linking.readFile, cwd: linking.cwd, libraryPath: linking.libraryPath,
        charge: bytes => {
          fuelGlobal.value = (fuelGlobal.value as bigint) - BigInt(HOST_CALL_FUEL + (bytes > 0 ? hostBytesFuel(bytes) : 0))
          if ((fuelGlobal.value as bigint) < 0n) throw new WebAssembly.RuntimeError('fuel exhausted')
        },
        compile: side => {
          let built = sidePrograms.get(side.hash)
          try { built ??= linking.build(side) } catch (error) {
            // A library the compiler refuses fails its dlopen, like one the loader refuses.
            if (isModuleRefusal(error)) throw new DynamicLinkError(`refused (${programErrorText(error)})`)
            // The compiler failing on this device (out of memory) is never the guest's outcome: it stops the step.
            if (error instanceof HostFaultError || error instanceof MissingDependencyError || error instanceof PendingWasmCompileError) throw error
            throw new HostFaultError(`side module build: ${error instanceof Error ? error.message : String(error)}`, { cause: error })
          }
          return compileSide(sideProgram(side.hash, built), exactTrap)
        },
        compiled: hash => compileSide(sideOf(hash), exactTrap),
        stoppable: {
          deep: pauseDeep, imports: () => ({ [PAUSE_MODULE]: modules.nextImports() }),
          loaded: (hash, { exports }, imports) => { modules.add(stoppableProgram(sideOf(hash), residentProgram, exactTrap), exports, imports) },
        },
        ...(residency !== undefined ? { touch: residency.touch } : {}),
        callGuest: call => {
          nested++
          try { return calls.within(call, () => fail('DEPTH_EXHAUSTED')) } finally { nested-- }
        },
      }
      linker = kept?.linker ?? new DynamicLinker(linkHost, { exports: exportsToLibraries(modules.main.code, instance.exports) }, restored?.state ?? emptyDynamicLinkState())
      if (kept !== undefined) linker.serve(linkHost)
      dl.bind(linker)
      if (restored !== undefined) {
        // Each module's stored build must be the one the checkpoint committed to, before any runs.
        restored.state.modules.forEach((record, i) => {
          if (programCommitment(sideProgram(record.hash, linking.stored?.(record.hash))) !== restored.commitments[i]) fail('CHECKPOINT_LINK')
        })
        linker.restore()
        restored.state.modules.forEach((record, i) => restoreGlobals(linker!.instances[i]!, sideOf(record.hash).globals, restored.globals[i]!))
      }
    }
    const restoredFuel = fuelGlobal.value as bigint
    if (restoredFuel < 0n || restoredFuel > BigInt(maxFuel)) return fail('CHECKPOINT_FUEL')
    if (previous !== undefined && fuelPolicy === 'lifetime' &&
        previous.cumulativeFuelUsed !== BigInt(maxFuel) - restoredFuel) return fail('CHECKPOINT_FUEL')
    // Renewal is a separately bound policy. Only fuel renews; the calls under way and every guest global are restored.
    if (fuelPolicy === 'per-transition') fuelGlobal.value = BigInt(maxFuel)
    startingFuel = fuelGlobal.value as bigint
    if (globalExport(instance, WASM_DEPTH_GLOBAL_EXPORT).value !== 0) return fail('CHECKPOINT_DEPTH')
    threshold = startingFuel - BigInt(quantumFuel)
    // Below -1 the program would not see where its fuel ends. Under `io` it asks only where it waits
    sliceMark = program.profile.polls === 'io' || threshold < -1n ? -1n : threshold
    hostAsks = false
    sliceGlobal.value = sliceMark
    let from: Parameters<StoppableCalls['run']>[0] = { entry: functionExport(instance, entryName), args: decodeArgs(entry.params, argsImage) }
    if (previous !== undefined && !(options.thread !== undefined && previous.frames.length === 0)) {
      const { frames } = modules
      from = frames.unpackFrames(previous.frames, entryName)?.bytes ?? fail('CHECKPOINT_STACK')
      // Its queued signals come first where it goes on between two instructions: where it waits, it asks by itself
      if (importInfo.raises) from = frames.unpackFrames(frames.withSignals(previous.frames), entryName)!.bytes
    }
    try {
      if (previous !== undefined) boundary()
      options.onStart?.()
      for (;;) {
        const guardedSince = isUnguarded || !residentProgram ? undefined : performance.now()
        const result = await calls.run(from, entry => pausing ? pausable(entry) : entry)
        if (guardedSince !== undefined) noteRanGuarded(program, performance.now() - guardedSince)
        if ('frames' in result) {
          const readyNow = promote.to
          promote.to = null
          if (readyNow !== null && speculated.size === 0) {
            const frames = modules.frames.unpackFrames(result.frames, entryName)?.bytes ?? fail('CHECKPOINT_STACK')
            if (endsAt(frames)) boundary()
            else {
              // Mid-step zero-copy changeover: all pages are now resident and the unguarded
              // module is compiled. Swap to it on the exact same `WebAssembly.Memory` and continue.
              if (activeLazy !== undefined) fillHeld(0, imagePages - 1)
              const liveGlobals = readGlobals(instance, program.globals)
              if (slot !== undefined) slot.current = null
              dl.unbind()
              const promotedStoppable = stoppableProgram(program, false, false, true)
              ;({ slot, dl, instance, modules } = instantiateModule(readyNow, promotedStoppable, memory))
              activeModule = readyNow
              isUnguarded = true
              activeLazy = undefined
              memory = memoryExport(instance, PAUSE_MEMORY)
              fuelGlobal = globalExport(instance, WASM_FUEL_GLOBAL_EXPORT)
              sliceGlobal = globalExport(instance, PAUSE_SLICE)
              calls = new StoppableCalls(modules)
              restoreGlobals(instance, program.globals, liveGlobals)
              globalExport(instance, WASM_DEPTH_GLOBAL_EXPORT).value = 0
              options.onMemory?.(memory, fuelGlobal, undefined, stopNext, importInfo.asksSignals, importInfo.takesEvents, () => readGlobals(instance, program.globals))
              sliceGlobal.value = asksAt()
              from = frames
              perfCount('wasm-continuation.mid-step-promote')
              continue
            }
          }
          stopped = result.frames
          // The program's depth is measured by its own functions. A library may have larger frames
          if (stopped.length > maxFrameBytes(program)) return fail('DEPTH_EXHAUSTED')
        }
        else if (options.thread?.ends(true) === true) stopped = NO_FRAMES
        else value = result.value
        break
      }
    } catch (error) {
      // Whatever a speculative attempt met (a trap, an exit, no fuel) came from pages it did not have
      if (speculated.size > 0) throw missingSpeculated()
      if (error instanceof WasmContinuationExitSignal) {
        value = error.code
        signal = error.signal
      } else if (error instanceof WasmThreadEnded) {
        if (options.thread?.ends(false) === true) stopped = NO_FRAMES
        else value = 0
      } else {
        if ((globalExport(instance, WASM_GROW_REFUSED_GLOBAL_EXPORT).value as number) !== 0) {
          throw new HostFaultError('wasm continuation: host refused memory.grow below declared maximum')
        }
        if ((fuelGlobal.value as bigint) < 0n) return fail('FUEL_EXHAUSTED', maxFuel)
        if ((globalExport(instance, WASM_DEPTH_GLOBAL_EXPORT).value as number) > modules.main.code.maxDepth) {
          return fail('DEPTH_EXHAUSTED', Number(startingFuel - (fuelGlobal.value as bigint)))
        }
        // The engine's stack or memory, not the program: never an outcome (the host rethrows it as a device fault)
        if (!(error instanceof WebAssembly.RuntimeError)) throw error
        if (!exactTrap) {
          if (options.extraImports !== undefined) throw new WasmContinuationTrapReplayError()
          const { warmCheckpointKey: _dropWarm, ...replayOpts } = options
          return runContinuationParts(suppliedProgram, { ...replayOpts, exactTrap: true, expectTrap: true }, checkpoint)
        }
        const trapUsed = Number(startingFuel - (fuelGlobal.value as bigint))
        try { options.onStop?.(true) } catch (cause) {
          // It ends by its trap, with room for what it wrote or without
          if (!(cause instanceof WasmContinuationExitSignal) && (fuelGlobal.value as bigint) >= 0n) throw cause
        }
        return fail('GUEST_TRAP', trapUsed)
      }
    }
    if (options.expectTrap === true) {
      throw new HostFaultError('wasm continuation: guest trap did not reproduce under exact-trap replay')
    }
    // Left over from the last host call: the frames say how deep the program is
    globalExport(instance, WASM_DEPTH_GLOBAL_EXPORT).value = 0
    if (speculated.size > 0) throw missingSpeculated()
    if (options.onStop !== undefined) {
      try { options.onStop(stopped === undefined) } catch (error) {
        if ((fuelGlobal.value as bigint) < 0n) return fail('FUEL_EXHAUSTED', maxFuel)
        if (!(error instanceof WasmContinuationExitSignal)) throw error
        value = error.code
        signal = error.signal
        stopped = undefined
      }
    }
  } finally {
    // Always release per-quantum closures so a parked instance holds no reference to wasiHost/CAS.
    if (slot !== undefined) slot.current = null
    dl.unbind()
    linker?.serve(null)
  }
  const memoryImage = options.borrowMemory === true
    ? new Uint8Array(memory.buffer)
    : new Uint8Array(memory.buffer).slice()
  let absent: Uint8Array | undefined
  if (activeLazy !== undefined) {
    // What an absent page holds here is not the image (a data segment, or zeros): leave it out.
    absent = absentPages.slice()
    if (options.borrowMemory !== true) {
      absent.forEach((flag, page) => {
        if (flag !== 0) memoryImage.fill(0, page * WASM_CONTINUATION_RESIDENT_PAGE, (page + 1) * WASM_CONTINUATION_RESIDENT_PAGE)
      })
    }
  }
  const loadedPages = (): Uint8Array => {
    const count = Math.ceil(memory.buffer.byteLength / WASM_CONTINUATION_RESIDENT_PAGE)
    if (isUnguarded || activeLazy === undefined) return new Uint8Array(count).fill(1)
    // Pages the memory has grown by are the program's own
    const loaded = new Uint8Array(count).fill(1, Math.min(residentPages.length, count))
    loaded.set(residentPages.subarray(0, count))
    return loaded
  }
  const globalsImage = readGlobals(instance, program.globals)
  const fuelUsed = Number(BigInt(maxFuel) - (fuelGlobal.value as bigint))
  const quantumFuelUsed = Number(startingFuel - (fuelGlobal.value as bigint))
  const cumulativeFuelUsed = (previous?.cumulativeFuelUsed ?? 0n) + BigInt(quantumFuelUsed)
  const index = (previous?.index ?? 0n) + 1n
  const counterLimit = 1n << BigInt(program.maxCounterBytes * 8)
  if (index >= counterLimit || cumulativeFuelUsed >= counterLimit) return fail('COUNTER_EXHAUSTED')
  const observations: QuantumObservations = {
    memory: memoryImage, globals: globalsImage, fuelUsed, quantumFuelUsed, cumulativeFuelUsed, ...(absent !== undefined ? { absent, loaded: loadedPages() } : {}),
  }
  if (stopped === undefined) return { status: 'returned', value, ...observations, ...(signal === undefined ? {} : { signal }) }
  const row: readonly CborValue[] = [
    WASM_CONTINUATION_CHECKPOINT, commitment, entryName, argsImage, fuelPolicy, BigInt(maxFuel), BigInt(quantumFuel),
    index, cumulativeFuelUsed, memoryImage, stopped, globalsImage,
    ...(linker === undefined ? [] : [encodeLinkRow(
      linker.state,
      linker.state.modules.map(m => programCommitment(sideOf(m.hash))),
      linker.instances.map((side, i) => readGlobals(side, sideOf(linker.state.modules[i]!.hash).globals)),
    )]),
  ]
  const canHold = slot !== undefined && signal === undefined
  const canPark = canHold && !exactTrap
  let parked = false
  const now = (): WarmContinuationInstance => ({
    key: '', module: activeModule, commitment, entryName, argsImage, fuelPolicy, maxFuel, instance, modules, memory,
    residentPages: loadedPages(), unguarded: isUnguarded, imageBytes: memory.buffer.byteLength, accountingBytes: memory.buffer.byteLength,
    slot: slot!, dl, hasDynamicLinking: linking !== undefined,
    ...(linker === undefined ? {} : { libraries: { linker, programs: sidePrograms, row: row[12] as Uint8Array } }),
    parkedAtMs: Date.now(),
  })
  const parkWarmInstance = canPark ? (nextCheckpointKey: string, snapshotMemory?: Uint8Array, state?: unknown, snapshotHashes?: Uint8Array): void => {
    if (parked) return
    parked = true
    const nextImageBytes = memory.buffer.byteLength
    const validSnapshot = snapshotMemory !== undefined && (state !== undefined || snapshotMemory.byteLength === nextImageBytes)
      ? snapshotMemory : undefined
    const expectedHashLen = Math.ceil(nextImageBytes / WASM_CONTINUATION_RESIDENT_PAGE) * PAGE_MARK_BYTES
    const validHashes = snapshotHashes !== undefined && (state !== undefined || snapshotHashes.byteLength === expectedHashLen)
      ? snapshotHashes : undefined
    parkWarmInstanceEntry({
      ...now(),
      key: `${commitment}:${nextCheckpointKey}`,
      ...(validSnapshot !== undefined ? { snapshotMemory: validSnapshot } : {}),
      ...(validHashes !== undefined ? { snapshotHashes: validHashes } : {}),
      ...(state !== undefined ? { state } : {}),
      accountingBytes: nextImageBytes + (validSnapshot?.byteLength ?? 0) + (validHashes?.byteLength ?? 0),
    })
  } : undefined
  return {
    status: 'suspended', row, ...observations,
    ...(linker === undefined ? {} : { libraries: linker.state.modules.map(m => sideOf(m.hash)) }),
    ...(parkWarmInstance !== undefined ? { parkWarmInstance } : {}),
    ...(canHold ? { hold: () => { parked = true; return { at: now(), absent: activeLazy === undefined ? undefined : absentPages } } } : {}),
  }
}
