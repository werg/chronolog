/** What a module is that Chronolog runs: the profile it is held to and the metering it gets, both done by `proofs/system/core/src/meter.rs`. */
import { HostFaultError } from './sandbox-errors.js'
import { rustMeterWasmModule, type RustMeterOptions } from './wasm-passes.js'
import { WasmModuleRejectedError, WasmReader } from './wasm-reader.js'
import { simdOpInfo } from './wasm-rules.js'

export * from './wasm-reader.js'
export { WASM_RULES_VERSION } from './wasm-rules.js'

/**
 * Deterministic WASM call-depth budget, in frame units. Every function entry adds
 * `1 + floor(locals / WASM_LOCALS_PER_DEPTH_UNIT)` (params, declared locals and the injected scratch
 * locals), so a frame's weight tracks its native size and the budget is exhausted long before any
 * engine's native stack (~1 MiB on V8): the trap fires at the same call on every replica.
 */
export const WASM_MAX_CALL_DEPTH = 1024
/**
 * How deep the calls of a process may nest (`wasi-proc-v3`), in the same units: its frames leave the engine's stack in time
 * (`wasm-pausing.ts`). 8 MiB of locals, which is the stack a program has on Linux.
 */
export const PROCESS_MAX_CALL_DEPTH = 65_536
/** Raised by a module of the deep-call compiler that ran out of memory for frames (`wasm-deep-calls.ts`), before it traps. */
export const WASM_OUT_OF_FRAMES_EXPORT = 'chronolog_out_of_frames'
/** Whether a run ended because the module's memory for frames was full: its stack is exhausted, it did not crash. */
export const outOfFrames = (exports: WebAssembly.Exports): boolean => {
  const flag = exports[WASM_OUT_OF_FRAMES_EXPORT]
  return flag instanceof WebAssembly.Global && flag.value === 1
}
/** Locals per extra call-depth unit (see `WASM_MAX_CALL_DEPTH`). */
export const WASM_LOCALS_PER_DEPTH_UNIT = 16

// ---------------------------------------------------------------------------------------------
// Deterministic metering (`meter.rs` and `body_walk.rs`)
//
// Every WASM module is rewritten before compilation (the CAS hash still names the original bytes;
// the rewrite is a pure function of them, so every replica runs identical code):
//
// - Fuel: a mutable i64 global (exported as `__chronolog_fuel`) holds the remaining instruction
//   budget. A charge sequence that subtracts a constant and traps with `unreachable` when the
//   counter goes negative is inserted at every function entry, every loop header, after every
//   `else` and after every non-final `end`. Each charge covers the straight-line instructions up
//   to the next charge point in code order; branch targets are always charge points, so every
//   executed instruction is paid for (conditional arms are over-charged, deterministically).
//   `memory.copy`/`memory.fill`/`memory.init` additionally charge their dynamic length. A module
//   cannot opt out of metering (`loop br 0` traps as `vm:fuel_exhausted`).
// - Call depth: a mutable i32 global (exported as `__chronolog_depth`, zeroed before every export
//   call) is raised by the frame's weight at every function entry, trapping with `unreachable` once
//   it exceeds `WASM_MAX_CALL_DEPTH`, and lowered again before every `return` and at the end of the
//   body. The original body is wrapped in a `block` of the function's result type so that branches
//   to the function label also pass through the decrement. Recursion therefore traps at the same
//   call on every engine (`vm:stack_exhausted`), well before any native stack limit.
// - Memory: one memory (`fixedMemories`: more, of a fixed size), which must declare a maximum; a call is refused (`vm:limit`) when
//   that maximum exceeds genesis `maxMemoryBytes`, so `memory.grow` failures are deterministic.
//   A host may still refuse to grow a memory below its maximum (it is out of memory itself): every
//   `memory.grow` is followed by a check that, when the grow failed although the new size was within
//   the maximum, sets the exported `__chronolog_grow_refused` flag and traps, so the program never
//   sees that `-1` and the call ends as a fault of the host, not as the program's outcome.
// - forbidFloats rejects float types and operations before rewriting and verifies the emitted
//   module with the same decoder. The default profile instead normalizes NaNs as follows.
// - Floats: every arithmetic op that may produce a NaN with a platform-dependent payload
//   (add/sub/mul/div/sqrt/min/max/ceil/floor/trunc/nearest/demote/promote) is followed by a
//   select that replaces any NaN with the canonical quiet NaN, making results bit-identical.
// - Features: MVP + sign-extension + non-trapping float-to-int + bulk memory (memory and data
//   segments only) + reference-type `select t`/`ref.*`/`table.get|set` + SIMD of 128 bits. Relaxed SIMD,
//   threads/atomics, shared or 64-bit memory, multi-memory, exceptions, tail calls, GC, table bulk
//   ops and start functions are rejected. Programs with exceptions are first lowered to plain Wasm
//   (wasm-exception-lowering.ts). Default imports are limited to `chronolog.{sha256,cas_put,cas_get}`.
// ---------------------------------------------------------------------------------------------

export function encodeU32(n: number): number[] {
  const out: number[] = []
  let v = n >>> 0
  do {
    let b = v & 0x7f
    v >>>= 7
    if (v !== 0) b |= 0x80
    out.push(b)
  } while (v !== 0)
  return out
}

const VALTYPES: ReadonlySet<number> = new Set([0x7f, 0x7e, 0x7d, 0x7c, 0x7b, 0x70, 0x6f])

/** Skip the immediates of opcode `op` (already consumed), one of those that a module with one memory may have. */
export function skipImmediates(r: WasmReader, op: number): void {
  const memory = (): void => { if (r.byte() !== 0x00) throw new WasmModuleRejectedError('multi_memory') }
  const memarg = (): void => {
    if ((r.u32() & 0x40) !== 0) throw new WasmModuleRejectedError('multi_memory')
    r.u32()
  }
  const valtype = (): void => {
    const t = r.byte()
    if (!VALTYPES.has(t)) throw new WasmModuleRejectedError(`valtype_0x${t.toString(16)}`)
  }
  if (op === 0x02 || op === 0x03 || op === 0x04) {
    const b = r.peek()
    if (b === 0x40 || (b !== undefined && VALTYPES.has(b))) r.pos++
    else r.s33()
  } else if (op === 0x0c || op === 0x0d || op === 0x10 || (op >= 0x20 && op <= 0x26) || op === 0xd2) r.u32()
  else if (op === 0x0e) for (let n = r.u32(); n >= 0; n--) r.u32()
  else if (op === 0x11) { r.u32(); r.u32() }
  else if (op === 0x1c) for (let n = r.u32(); n > 0; n--) valtype()
  else if (op >= 0x28 && op <= 0x3e) memarg()
  else if (op === 0x3f || op === 0x40) memory()
  else if (op === 0x41) r.skipSleb(5)
  else if (op === 0x42) r.skipSleb(10)
  else if (op === 0x43) r.skip(4)
  else if (op === 0x44) r.skip(8)
  else if (op === 0xd0) { const t = r.byte(); if (t !== 0x70 && t !== 0x6f) throw new WasmModuleRejectedError('ref_null_type') }
  else if (op === 0xfc) {
    const sub = r.u32()
    if (sub === 8) { r.u32(); memory() }
    else if (sub === 9) r.u32()
    else if (sub === 10) { memory(); memory() }
    else if (sub === 11) memory()
    else if (sub > 11) throw new WasmModuleRejectedError(`table_bulk_0xfc_${sub}`)
  } else if (op === 0xfd) {
    const sub = r.u32()
    if (sub >= 0x100) throw new WasmModuleRejectedError('relaxed_simd')
    const info = simdOpInfo(sub)
    if (info === undefined) throw new WasmModuleRejectedError(`simd_0xfd_${sub}`)
    if (info.imm === 'memarg' || info.imm === 'memarg_lane') {
      memarg()
      if (info.imm === 'memarg_lane') r.byte()
    } else if (info.imm === 'v128' || info.imm === 'shuffle') r.skip(16)
    else if (info.imm === 'lane') r.byte()
  } else if (!(op >= 0x45 && op <= 0xc4) && ![0x00, 0x01, 0x05, 0x0b, 0x0f, 0x1a, 0x1b, 0xd1].includes(op)) {
    throw new WasmModuleRejectedError(op === 0xfe ? 'threads' : op === 0xfb ? 'gc' : op === 0x12 || op === 0x13 ? 'tail_call'
      : (op >= 0x06 && op <= 0x0a) || op === 0x18 || op === 0x19 || op === 0x1f ? 'exceptions' : `opcode_0x${op.toString(16)}`)
  }
}

export interface InstrumentedWasm {
  readonly bytes: Uint8Array<ArrayBuffer>
  /** Declared memory maximum in bytes (0 without a memory). */
  readonly maxMemoryBytes: number
}

export interface WasmInstrumentationOptions {
  /** Reject floating-point types and instructions, including unreachable code. */
  readonly forbidFloats?: boolean
  /** Allow `wasi_snapshot_preview1` function imports (for `wasi-cas-v1`). */
  readonly allowWasiImports?: boolean
  /** Allow `wasi_ext` and `chronolog_proc` direct log/VFS/CAS/crypto/compress/spawn host imports (`wasi-proc-v3`). */
  readonly allowProcImports?: boolean
  /**
   * Clamp linear memory to this many bytes (whole 64 KiB pages): a memory without a maximum, or
   * with a larger one, is rewritten to declare this maximum, so `memory.grow` fails at the same
   * size on every replica. Without it the module must declare its own maximum.
   */
  readonly memoryMaxBytes?: number
  /**
   * A dynamically linked process (docs/WASI_DYNAMIC_LINKING.md). A `main` may import the host's
   * `env.dlopen`, `env.dlsym`, `env.dlclose`, `env.dlerror` and `env.dl_param_counts`. A `side` module imports its memory,
   * table, globals and functions from the process, and its fuel, depth and grow-refused counters
   * from the main (`env.__chronolog_fuel` …) instead of defining its own.
   */
  readonly linking?: 'main' | 'side'
  /**
   * Allow further memories beside the first. Each has a fixed size (its maximum is its minimum), which
   * counts towards `memoryMaxBytes`. For runners that keep nothing of an instance between calls: a
   * process that is stopped and resumed saves its first memory only.
   */
  readonly fixedMemories?: boolean
  /**
   * An interpreter of reducers (`quickjs-interpreter.ts`), whose imports and exports the caller has checked: it takes its memory
   * and its host functions from the bridge and has a start function, which runs before the host can set the counter. So the counter
   * begins with this many instructions. Each call begins with the memory written anew, so it is held to what `words` is, and has one
   * mutable global, its stack pointer.
   */
  readonly interpreter?: { readonly instructions: bigint }
  /**
   * A program whose instance begins each call as it was compiled (batch-machine.ts). It may import these functions of the host and no others, each as `parameters` and
   * `results` say (value types). Its mutable globals are exported (`isWasmStateGlobal`), so that they can be put back. Whatever else it could keep something in is refused.
   */
  readonly words?: { readonly module: string; readonly functions: ReadonlyMap<string, readonly [parameters: readonly number[], results: readonly number[]]> }
  /** How deep calls may nest. `WASM_MAX_CALL_DEPTH`, or more for an engine that keeps the program's frames off its own stack. */
  readonly maxCallDepth?: number
}

const STATE_GLOBAL = '__chronolog_global_'
/** Whether an export is one of the module's own mutable globals (`WasmInstrumentationOptions.words`, `.interpreter`). */
export const isWasmStateGlobal = (name: string): boolean => name.startsWith(STATE_GLOBAL)

export type InstrumentWasmOptions = WasmInstrumentationOptions

function declaresSeveralMemories(bytes: Uint8Array): boolean {
  const r = new WasmReader(bytes)
  r.pos = 8
  while (!r.done) {
    const id = r.byte(), size = r.u32()
    if (id === 5) return r.u32() > 1
    r.skip(size)
  }
  return false
}
/** Whether this engine validates `(module (memory 0 0) (memory 0 0))`. */
const engineRunsSeveralMemories = (): boolean =>
  WebAssembly.validate(Uint8Array.of(0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 5, 7, 2, 1, 0, 0, 1, 0, 0))

/** The pass in Rust, for an engine that can run what it makes: one with a single memory cannot judge a module that has several. */
export function meterWasmModule(bytes: Uint8Array, options: RustMeterOptions): InstrumentedWasm {
  const { memoryMaxBytes = 0, fixedMemories } = options
  if (!Number.isSafeInteger(Math.floor(memoryMaxBytes / 65_536)) || memoryMaxBytes < 0) throw new Error('WASM_MEMORY_MAX_INVALID')
  if (fixedMemories === true && !WebAssembly.validate(bytes as Uint8Array<ArrayBuffer>) && !engineRunsSeveralMemories() && declaresSeveralMemories(bytes)) {
    throw new HostFaultError('wasm: this engine runs modules with one memory only')
  }
  return rustMeterWasmModule(bytes, options, reason => { throw new WasmModuleRejectedError(reason) })
}

/** Checks a module against the profile above, without making anything of it. */
export function validateWasmModule(bytes: Uint8Array, options: InstrumentWasmOptions = {}): { readonly maxMemoryBytes: number } {
  const { maxMemoryBytes } = meterWasmModule(bytes, { ...options, validateOnly: true })
  return { maxMemoryBytes }
}

/**
 * Validate a WASM binary against the deterministic profile and inject mandatory fuel metering and
 * NaN canonicalization (see the profile description above). Pure function of `bytes`; throws
 * `WasmModuleRejectedError` for anything outside the profile.
 */
export function instrumentWasmModule(bytes: Uint8Array, options: InstrumentWasmOptions = {}): InstrumentedWasm {
  return meterWasmModule(bytes, options)
}
