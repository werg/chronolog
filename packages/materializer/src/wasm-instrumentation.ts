/** Shared bytecode metering; production admission is the default and remains fixed. */
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { HostFaultError } from './sandbox-errors.js'
import { callParams } from './wasm-call-types.js'
import { WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT, WasmModuleRejectedError, WasmReader } from './wasm-reader.js'
import { CANONICAL_F32X4_NAN, CANONICAL_F64X2_NAN, opFuel, simdOpInfo, VAL_V128, WASM_STRETCH_OVERRUN } from './wasm-rules.js'
import { rustMeterWasmModule } from './wasm-passes.js'

export * from './wasm-reader.js'
export { WASM_RULES_VERSION } from './wasm-rules.js'

/** Internal transform policy. Only the pinned offline experiment selects native admission. */
export interface InstrumentationPolicy {
  readonly forbidFloats?: boolean
  readonly native: boolean
  readonly poll?: NativeWasmPollHook | undefined
  /** See `WasmInstrumentationOptions.fixedMemories`. */
  readonly fixedMemories?: boolean
  /** See `WasmInstrumentationOptions.words` and `.interpreter`. */
  readonly restarts?: boolean
}

/** A compiler-created, zero-argument import gated until instance registration. */
export interface NativeWasmPollHook {
  readonly functionIndex: number
  readonly enabledGlobalIndex: number
}

const PRODUCTION_ADMISSION: InstrumentationPolicy = { native: false }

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

/** log2 of the bytes moved by `memory.copy` / `memory.fill` / `memory.init` per metered instruction. */
const WASM_BULK_BYTES_SHIFT = 6

const ALLOWED_IMPORT_MODULE = 'chronolog'
const ALLOWED_CHRONOLOG_IMPORTS = new Set(['sha256', 'cas_put', 'cas_get'])
export const WASI_EXT_IMPORT_MODULE = 'wasi_ext'
export const PROC_IMPORT_MODULE = 'chronolog_proc'
export const ALLOWED_PROC_IMPORTS = new Set([
  'log_query', 'sql_query', 'sql_exec', 'source_query', 'source_push', 'user_lookup', 'topic_write',
  'cas_get', 'cas_put', 'sha256', 'sha1', 'deflate_raw', 'inflate_raw',
  'spawn', 'last_out_len', 'read_last_out', 'poll_event', 'await_input',
  'tty_size', 'present_frame', 'zk_verify', 'zk_verify_module',
])

// ---------------------------------------------------------------------------------------------
// Deterministic metering rewriter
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
//   segments only) + reference-type `select t`/`ref.*`/`table.get|set`. SIMD (incl. relaxed),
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

type ByteSpan = readonly number[] | Uint8Array

// Hold source sections as views. Keep rewritten code in packed pages until
// the LEB length of its section is known, then allocate the final module once.
// Compiler-sized guests otherwise require two module-sized number[] copies.
class PackedCode {
  readonly #pages: Uint8Array[] = []
  #page: Uint8Array = new Uint8Array(0)
  #used = 0
  append(bytes: ByteSpan): void {
    if (this.#page.length - this.#used < bytes.length) {
      if (this.#used > 0) this.#pages.push(this.#page.subarray(0, this.#used))
      this.#page = new Uint8Array(Math.max(64 * 1024, bytes.length))
      this.#used = 0
    }
    this.#page.set(bytes, this.#used)
    this.#used += bytes.length
  }
  get pages(): Uint8Array[] {
    return [...this.#pages, this.#page.subarray(0, this.#used)]
  }
}

export function encodeS64(n: bigint): number[] {
  const out: number[] = []
  let v = n
  for (;;) {
    const b = Number(v & 0x7fn)
    v >>= 7n
    if ((v === 0n && (b & 0x40) === 0) || (v === -1n && (b & 0x40) !== 0)) {
      out.push(b)
      return out
    }
    out.push(b | 0x80)
  }
}

const NUM_VALTYPES = new Set([0x7f, 0x7e, 0x7d, 0x7c])
const REF_VALTYPES = new Set([0x70, 0x6f])

function isRefValType(type: number): boolean {
  return REF_VALTYPES.has(type)
}

// Integer/bitvector instructions in the audited native-kernel fixture. Their binary encodings
// follow WebAssembly/wabt 1.0.36 include/wabt/opcode.def. No vector floating-point operation is
// admitted: scalar NaN normalization is not a vector-lane NaN policy.
const NATIVE_INTEGER_SIMD = new Set([
  0x00, 0x04, 0x06, 0x0a, 0x0b, 0x0c, 0x0d, 0x0f, 0x11, 0x12,
  0x16, 0x17, 0x1b, 0x1c, 0x1d, 0x1e, 0x23, 0x37, 0x38, 0x3a, 0x3e,
  0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x56, 0x57, 0x58, 0x59,
  0x5a, 0x5b, 0x5c, 0x5d, 0x6e, 0x86, 0x87, 0x89, 0xa4, 0xa7, 0xa9,
  0xab, 0xad, 0xae, 0xb1, 0xc7, 0xc9, 0xcb, 0xce, 0xd1, 0xd6,
])
const SIMD_MEMORY = new Set([0x00, 0x04, 0x06, 0x0a, 0x0b, 0x54, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d])
const SIMD_MEMORY_LANE = new Set([0x54, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b])
const SIMD_LANE = new Set([0x16, 0x17, 0x1b, 0x1c, 0x1d, 0x1e])

function readValType(r: WasmReader, policy: InstrumentationPolicy): number {
  const t = r.byte()
  if (policy.forbidFloats && (t === 0x7d || t === 0x7c)) throw new WasmModuleRejectedError('float_forbidden')
  if (policy.native && REF_VALTYPES.has(t)) throw new WasmModuleRejectedError('native_reference_value')
  if (!NUM_VALTYPES.has(t) && !isRefValType(t) && t !== VAL_V128) {
    throw new WasmModuleRejectedError(`valtype_0x${t.toString(16)}`)
  }
  return t
}

function readLimits(r: WasmReader, kind: 'memory' | 'table', policy: InstrumentationPolicy): {
  readonly min: number; readonly max: number | null; readonly shared: boolean
} {
  const flags = r.byte()
  if (flags > 1 && !(policy.native && kind === 'memory' && flags === 3)) {
    throw new WasmModuleRejectedError(kind === 'table' ? 'table_limits' : (flags & 0x02) !== 0 ? 'shared_memory' : 'memory64')
  }
  const min = r.u32()
  const max = (flags & 1) !== 0 ? r.u32() : null
  return { min, max, shared: (flags & 2) !== 0 }
}

// Decode instructions, never scan bytes. For example, 0x7d is also i64.sub.
function rejectFloatOpcode(op: number): void {
  if (op === 0x2a || op === 0x2b || op === 0x38 || op === 0x39 || op === 0x43 || op === 0x44 ||
      (op >= 0x5b && op <= 0x66) || (op >= 0x8b && op <= 0xa6) || (op >= 0xa8 && op <= 0xab) ||
      (op >= 0xae && op <= 0xbf)) throw new WasmModuleRejectedError('float_forbidden')
}

/** Skip a constant expression (global/data/elem initializer) up to and including its `end`. */
function skipConstExpr(r: WasmReader, policy: InstrumentationPolicy, onFunctionRef?: (index: number) => void): void {
  for (;;) {
    const op = r.byte()
    if (policy.forbidFloats) {
      rejectFloatOpcode(op)
      if (op === 0xfc && r.u32() <= 7) throw new WasmModuleRejectedError('float_forbidden')
    }
    if (op === 0x0b) return
    if (op === 0x41) r.skipSleb(5)
    else if (op === 0x42) r.skipSleb(10)
    else if (op === 0x43) r.skip(4)
    else if (op === 0x44) r.skip(8)
    else if (op === 0x23) r.u32()
    else if (op === 0xd2) { const index = r.u32(); onFunctionRef?.(index) }
    else if (op === 0xd0) r.byte()
    else if (op === 0x6a || op === 0x6b || op === 0x6c || op === 0x7c || op === 0x7d || op === 0x7e) { /* a sum or product of constants */ }
    else if (op === 0xfd && r.u32() === 12) r.skip(16)
    else throw new WasmModuleRejectedError(`const_expr_0x${op.toString(16)}`)
  }
}

/** f32/f64 ops whose NaN results may carry a platform-dependent payload. */
const FLOAT32_NAN_OPS = new Set([0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0xb6])
const FLOAT64_NAN_OPS = new Set([0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xbb])

/** Stack-neutral sequence: fuel -= cost; if (fuel < 0) unreachable. */
function pollSequence(poll: NativeWasmPollHook | undefined): number[] {
  return poll === undefined ? [] : [0x23, ...encodeU32(poll.enabledGlobalIndex), 0x04, 0x40,
    0x10, ...encodeU32(poll.functionIndex), 0x0b]
}

function chargeSequence(fuelGlobal: number, cost: number, poll: NativeWasmPollHook | undefined): number[] {
  if (cost <= 0) return []
  const g = encodeU32(fuelGlobal)
  return [
    0x23, ...g, 0x42, ...encodeS64(BigInt(cost)), 0x7d, 0x24, ...g,
    0x23, ...g, 0x42, 0x00, 0x53, 0x04, 0x40, 0x00, 0x0b,
    ...pollSequence(poll),
  ]
}

/**
 * The memory an instruction names, in a module that has several (`fixedMemories`). In any other the
 * place holds one zero byte: an engine that runs one memory only knows no other form of it.
 */
function memoryIndex(r: WasmReader, policy: InstrumentationPolicy): number {
  if (policy.fixedMemories === true) return r.u32()
  if (r.byte() !== 0x00) throw new WasmModuleRejectedError('multi_memory')
  return 0
}

/** Stack-neutral dynamic charge for bulk memory ops (the i32 length is on top of the stack). */
function bulkChargeSequence(fuelGlobal: number, scratchI32: number, poll: NativeWasmPollHook | undefined): number[] {
  const g = encodeU32(fuelGlobal)
  const t = encodeU32(scratchI32)
  return [
    0x22, ...t,
    0x23, ...g, 0x20, ...t, 0xad, 0x42, WASM_BULK_BYTES_SHIFT, 0x88, 0x7d, 0x24, ...g,
    0x23, ...g, 0x42, 0x00, 0x53, 0x04, 0x40, 0x00, 0x0b,
    ...pollSequence(poll),
  ]
}

/** v -> (v == v) ? v : canonical NaN. */
function canonicalizeF32(scratch: number): number[] {
  const s = encodeU32(scratch)
  return [0x22, ...s, 0x43, 0x00, 0x00, 0xc0, 0x7f, 0x20, ...s, 0x20, ...s, 0x5b, 0x1b]
}

function canonicalizeF64(scratch: number): number[] {
  const s = encodeU32(scratch)
  return [0x22, ...s, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x7f, 0x20, ...s, 0x20, ...s, 0x61, 0x1b]
}

/** v128 f32x4 -> bitselect(v, canonNaN, f32x4.eq(v, v)). */
function canonicalizeF32x4(scratch: number): number[] {
  const s = encodeU32(scratch)
  return [0x22, ...s, 0xfd, 0x0c, ...CANONICAL_F32X4_NAN, 0x20, ...s, 0x20, ...s, 0xfd, 0x41, 0xfd, 0x52]
}

/** v128 f64x2 -> bitselect(v, canonNaN, f64x2.eq(v, v)). */
function canonicalizeF64x2(scratch: number): number[] {
  const s = encodeU32(scratch)
  return [0x22, ...s, 0xfd, 0x0c, ...CANONICAL_F64X2_NAN, 0x20, ...s, 0x20, ...s, 0xfd, 0x47, 0xfd, 0x52]
}

/** Skip the immediates of opcode `op` (already consumed). Returns the 0xFC or 0xFD sub-opcode, else -1. */
export function skipImmediates(r: WasmReader, op: number, policy: InstrumentationPolicy): number {
  if (policy.forbidFloats) rejectFloatOpcode(op)
  if (op === 0x02 || op === 0x03 || op === 0x04) {
    const b = r.peek()
    if (policy.forbidFloats && (b === 0x7d || b === 0x7c)) throw new WasmModuleRejectedError('float_forbidden')
    if (b === 0x40 || (b !== undefined && (NUM_VALTYPES.has(b) || isRefValType(b) || b === VAL_V128))) r.pos++
    else r.s33()
    return -1
  }
  if (op === 0x0c || op === 0x0d || op === 0x10) { r.u32(); return -1 }
  if (op === 0x0e) {
    const n = r.u32()
    for (let i = 0; i <= n; i++) r.u32()
    return -1
  }
  if (op === 0x11) { r.u32(); r.u32(); return -1 }
  if (op === 0x1c) {
    const n = r.u32()
    for (let i = 0; i < n; i++) readValType(r, policy)
    return -1
  }
  if (op >= 0x20 && op <= 0x26) {
    if (policy.native && (op === 0x25 || op === 0x26)) throw new WasmModuleRejectedError('native_table_state')
    if (policy.restarts && op === 0x26) throw new WasmModuleRejectedError('table_state')
    r.u32(); return -1
  }
  if (op >= 0x28 && op <= 0x3e) {
    const align = r.u32()
    if ((align & 0x40) !== 0) {
      if (policy.fixedMemories !== true) throw new WasmModuleRejectedError('multi_memory')
      r.u32()
    }
    r.u32()
    return -1
  }
  if (op === 0x3f || op === 0x40) {
    if (memoryIndex(r, policy) !== 0 && op === 0x40) throw new WasmModuleRejectedError('multi_memory_grow')
    return -1
  }
  if (op === 0x41) { r.skipSleb(5); return -1 }
  if (op === 0x42) { r.skipSleb(10); return -1 }
  if (op === 0x43) { r.skip(4); return -1 }
  if (op === 0x44) { r.skip(8); return -1 }
  if (op >= 0x45 && op <= 0xc4) return -1
  if (op === 0xd0) {
    if (policy.native) throw new WasmModuleRejectedError('native_reference_value')
    if (!isRefValType(r.byte())) throw new WasmModuleRejectedError('ref_null_type')
    return -1
  }
  if (op === 0xd1) {
    if (policy.native) throw new WasmModuleRejectedError('native_reference_value')
    return -1
  }
  if (op === 0xd2) {
    if (policy.native) throw new WasmModuleRejectedError('native_reference_value')
    r.u32(); return -1
  }
  if (op === 0xfc) {
    const sub = r.u32()
    if (sub <= 7 && policy.forbidFloats) throw new WasmModuleRejectedError('float_forbidden')
    if (sub <= 7) return sub
    if (sub === 8) {
      r.u32()
      memoryIndex(r, policy)
      return sub
    }
    if (sub === 9) {
      if (policy.restarts) throw new WasmModuleRejectedError('segment_state')
      r.u32()
      return sub
    }
    if (sub === 10) {
      memoryIndex(r, policy)
      memoryIndex(r, policy)
      return sub
    }
    if (sub === 11) {
      memoryIndex(r, policy)
      return sub
    }
    throw new WasmModuleRejectedError(`table_bulk_0xfc_${sub}`)
  }
  if (policy.native && op === 0xfe) {
    const sub = r.u32()
    // Blocking waits must first be lowered to the machine adapter's explicit wait protocol.
    if (sub === 1 || sub === 2) throw new WasmModuleRejectedError('native_atomic_wait_requires_lowering')
    if (sub === 0) throw new WasmModuleRejectedError('native_atomic_notify_requires_lowering')
    if (sub === 3) {
      if (r.byte() !== 0) throw new WasmModuleRejectedError('atomic_fence_reserved')
      return -1
    }
    if (sub >= 0x10 && sub <= 0x4e) {
      if ((r.u32() & 0x40) !== 0) throw new WasmModuleRejectedError('multi_memory')
      r.u32()
      return -1
    }
    throw new WasmModuleRejectedError(`native_atomic_0xfe_${sub}`)
  }
  if (op === 0xfd) {
    const sub = r.u32()
    if (policy.native) {
      if (!NATIVE_INTEGER_SIMD.has(sub)) throw new WasmModuleRejectedError(`native_simd_0xfd_${sub}`)
      if (SIMD_MEMORY.has(sub)) {
        if ((r.u32() & 0x40) !== 0) throw new WasmModuleRejectedError('multi_memory')
        r.u32()
        if (SIMD_MEMORY_LANE.has(sub)) r.byte()
      } else if (sub === 0x0c || sub === 0x0d) r.skip(16)
      else if (SIMD_LANE.has(sub)) r.byte()
      return -1
    }
    if (sub >= 0x100) throw new WasmModuleRejectedError('relaxed_simd')
    const info = simdOpInfo(sub)
    if (info === undefined) throw new WasmModuleRejectedError(`simd_0xfd_${sub}`)
    if (policy.forbidFloats && info.isFloat) throw new WasmModuleRejectedError('float_forbidden')
    if (info.imm === 'memarg' || info.imm === 'memarg_lane') {
      const align = r.u32()
      if ((align & 0x40) !== 0) {
        if (policy.fixedMemories !== true) throw new WasmModuleRejectedError('multi_memory')
        r.u32()
      }
      r.u32()
      if (info.imm === 'memarg_lane') r.byte()
    } else if (info.imm === 'v128' || info.imm === 'shuffle') {
      r.skip(16)
    } else if (info.imm === 'lane') {
      r.byte()
    }
    return sub
  }
  if (op === 0x00 || op === 0x01 || op === 0x05 || op === 0x0b || op === 0x0f || op === 0x1a || op === 0x1b) return -1
  const feature = op === 0xfd ? 'simd'
    : op === 0xfe ? 'threads'
      : op === 0xfb ? 'gc'
        : op === 0x12 || op === 0x13 ? 'tail_call'
          : (op >= 0x06 && op <= 0x0a) || op === 0x18 || op === 0x19 || op === 0x1f ? 'exceptions'
            : `opcode_0x${op.toString(16)}`
  throw new WasmModuleRejectedError(feature)
}

/** Stack-neutral sequence: depth += weight; if (depth > limit) unreachable. */
function depthEnterSequence(depthGlobal: number, weight: number, limit: number): number[] {
  const g = encodeU32(depthGlobal)
  return [
    0x23, ...g, 0x41, ...encodeS64(BigInt(weight)), 0x6a, 0x24, ...g,
    0x23, ...g, 0x41, ...encodeS64(BigInt(limit)), 0x4b, 0x04, 0x40, 0x00, 0x0b,
  ]
}

/** Stack-neutral sequence: depth -= weight. */
function depthExitSequence(depthGlobal: number, weight: number): number[] {
  const g = encodeU32(depthGlobal)
  return [0x23, ...g, 0x41, ...encodeS64(BigInt(weight)), 0x6b, 0x24, ...g]
}

/**
 * What `walkBody` (wasm-body-walk.ts) finds out of a body: by instruction, the kind of number (`NanKind`)
 * whose NaNs have to be made canonical after it, since the bits may be read. The operations are in `ops`.
 */
export interface BodyAnalysis { readonly ops: Uint8Array; readonly count: number; readonly canonical: Uint8Array; readonly cleanLocalGet: Uint8Array }
/** Looks at one body, or answers null for one it does not know how to follow. */
export type AnalyseBody = (module: { readonly types: readonly { readonly params: readonly number[]; readonly results: readonly number[] }[]; readonly functions: readonly number[]; readonly globals: readonly number[] },
  type: number, body: Uint8Array) => BodyAnalysis | null

interface FunctionMetering {
  readonly fuelGlobal: number
  readonly depthGlobal: number
  readonly growGlobal: number
  /** Renumbers the module's own globals when the counters are imported (a side module). */
  readonly globalIndex: ((index: number) => number) | undefined
  /** The memory's declared maximum in pages (`memory.grow` beyond it fails on every host). */
  readonly memoryMaxPages: number
  /** Block type (encoded) of the function's results, for the depth-accounting wrapper block. */
  readonly resultBlockType: readonly number[]
  readonly parameterWeight: number
  readonly maxCallDepth: number
  readonly policy: InstrumentationPolicy
  readonly stats: { maxFuelDebit: number; sites: number }
  readonly analysis: BodyAnalysis | null
}

/** `chargeSequence` with the counter in a local as well: the global has it before anything can trap or be called, and is not read. */
function localChargeSequence(fuelGlobal: number, local: number, cost: number): number[] {
  if (cost <= 0) return []
  const g = encodeU32(fuelGlobal), l = encodeU32(local)
  return [0x20, ...l, 0x42, ...encodeS64(BigInt(cost)), 0x7d, 0x22, ...l, 0x24, ...g, 0x20, ...l, 0x42, 0x00, 0x53, 0x04, 0x40, 0x00, 0x0b]
}

/**
 * After `memory.grow` (the delta saved in `delta`, the result on the stack): a `-1` for a size within
 * the declared maximum is the host's refusal, so raise the flag and trap; otherwise leave the result.
 */
function growCheckSequence(growGlobal: number, delta: number, result: number, maxPages: number): number[] {
  const d = encodeU32(delta)
  const g = encodeU32(result)
  return [
    0x22, ...g, 0x41, 0x7f, 0x46, 0x04, 0x40,
    0x3f, 0x00, 0xad, 0x20, ...d, 0xad, 0x7c, 0x42, ...encodeS64(BigInt(maxPages)), 0x58, 0x04, 0x40,
    0x41, 0x01, 0x24, ...encodeU32(growGlobal), 0x00,
    0x0b, 0x0b,
    0x20, ...g,
  ]
}

function instrumentFunctionBody(body: Uint8Array, typeParamCount: number, metering: FunctionMetering): number[] {
  const { fuelGlobal, depthGlobal, policy, stats, analysis } = metering
  const r = new WasmReader(body)
  const localGroups = r.u32()
  const locals: number[] = []
  let localCount = typeParamCount
  let localWeight = metering.parameterWeight
  for (let i = 0; i < localGroups; i++) {
    const n = r.u32()
    const t = readValType(r, policy)
    localCount += n
    localWeight += n * (t === 0x7b ? 4 : 1)
    if (localCount > 50_000) throw new WasmModuleRejectedError('too_many_locals')
    locals.push(...encodeU32(n), t)
  }
  // Scratch locals appended after all existing ones: i32 (bulk length, grow delta), f32, f64 (NaN
  // checks; none in the float-free profile), i32 (grow result). The default profile's frame weight
  // counts three, as its pinned module hashes fix; a strict (float-free) frame counts the locals emitted.
  const scratchI32 = localCount
  const scratchF32 = localCount + 1
  const scratchF64 = localCount + 2
  const scratchGrow = localCount + (policy.forbidFloats ? 1 : 3)
  const scratchV128 = scratchGrow + 1
  const added = scratchGrow + 1 - localCount
  const units = 1 + Math.floor((localWeight + (policy.forbidFloats ? added : 3)) / WASM_LOCALS_PER_DEPTH_UNIT)
  // A frame that an engine's stack has no room for is past every limit
  const weight = units > WASM_MAX_CALL_DEPTH ? PROCESS_MAX_CALL_DEPTH + 1 : units
  const exit = depthExitSequence(depthGlobal, weight)
  let usesV128Scratch = analysis !== null && (analysis.canonical.some(kind => kind > 2) || analysis.cleanLocalGet.some(kind => kind > 2))
  // Where code comes round again the counter is in a local, read back after what may have charged it elsewhere
  const loops = analysis !== null && policy.poll === undefined && analysis.ops.subarray(0, analysis.count).includes(0x03)
  const fuelLocal = scratchGrow + 1 + (usesV128Scratch ? 1 : 0)
  const reload = loops ? [0x23, ...encodeU32(fuelGlobal), 0x21, ...encodeU32(fuelLocal)] : []
  const bodyOut: number[] = []
  bodyOut.push(...depthEnterSequence(depthGlobal, weight, metering.maxCallDepth), ...reload)
  bodyOut.push(0x02, ...metering.resultBlockType)

  // A stretch is one piece, or several with a `br_if` or an `if` between them: `segment` and `cost` are of the piece being read,
  // `stretch` and `charged` of those before it, `overrun` of those but the first (WASM_STRETCH_OVERRUN)
  let segment: number[] = []
  let cost = 0
  let stretch: number[] = []
  let charged = 0
  let overrun = -1
  const emitStretch = (): void => {
    stats.maxFuelDebit = Math.max(stats.maxFuelDebit, charged)
    if (charged > 0) stats.sites++
    for (const b of loops ? localChargeSequence(fuelGlobal, fuelLocal, charged) : chargeSequence(fuelGlobal, charged, policy.poll)) bodyOut.push(b)
    for (const b of stretch) bodyOut.push(b)
  }
  const closePiece = (): void => {
    if (overrun < 0) { stretch = segment; charged = cost; overrun = 0 }
    else if (overrun + cost <= WASM_STRETCH_OVERRUN) { for (const b of segment) stretch.push(b); charged += cost; overrun += cost }
    else { emitStretch(); stretch = segment; charged = cost; overrun = 0 }
    segment = []
    cost = 0
  }
  const closeSegment = (): void => {
    closePiece()
    emitStretch()
    overrun = -1
  }
  let depth = 1
  let finished = false
  for (let at = 0; !r.done; at++) {
    if (finished) throw new WasmModuleRejectedError('code_after_function_end')
    const start = r.pos
    const op = r.byte()
    const sub = skipImmediates(r, op, policy)
    const simd = op === 0xfd && !policy.native ? simdOpInfo(sub) : undefined
    cost += simd !== undefined ? simd.fuel : opFuel(op)
    if (op === 0xfc && (sub === 8 || sub === 10 || sub === 11)) {
      stats.maxFuelDebit = Math.max(stats.maxFuelDebit, Math.floor(0xffff_ffff / (1 << WASM_BULK_BYTES_SHIFT)))
      stats.sites++
      for (const b of bulkChargeSequence(fuelGlobal, scratchI32, policy.poll)) segment.push(b)
      segment.push(...reload)
    }
    if (op === 0x0f) for (const b of exit) segment.push(b)
    if (op === 0x40) segment.push(0x22, ...encodeU32(scratchI32))
    if ((op === 0x23 || op === 0x24) && metering.globalIndex !== undefined) {
      segment.push(op, ...encodeU32(metering.globalIndex(new WasmReader(body.subarray(start + 1, r.pos)).u32())))
    } else for (let i = start; i < r.pos; i++) segment.push(body[i]!)
    if (op === 0x40) segment.push(...growCheckSequence(metering.growGlobal, scratchI32, scratchGrow, metering.memoryMaxPages))
    if (op === 0x10 || op === 0x11) segment.push(...reload)
    if (analysis !== null) {
      const kind = analysis.canonical[at]! || analysis.cleanLocalGet[at]!
      if (kind !== 0) segment.push(...kind === 1 ? canonicalizeF32(scratchF32) : kind === 2 ? canonicalizeF64(scratchF64) : kind === 3 ? canonicalizeF32x4(scratchV128) : canonicalizeF64x2(scratchV128))
    } else if (FLOAT32_NAN_OPS.has(op)) segment.push(...canonicalizeF32(scratchF32))
    else if (FLOAT64_NAN_OPS.has(op)) segment.push(...canonicalizeF64(scratchF64))
    else if (simd !== undefined && simd.nan !== 0) {
      usesV128Scratch = true
      segment.push(...(simd.nan === 'f32x4' ? canonicalizeF32x4(scratchV128) : canonicalizeF64x2(scratchV128)))
    }
    if (op === 0x0d || op === 0x04) closePiece()
    if (op === 0x02 || op === 0x04) depth++
    else if (op === 0x03) {
      depth++
      closeSegment()
    }
    else if (op === 0x05) closeSegment()
    else if (op === 0x0b) {
      depth--
      if (depth === 0) finished = true
      else closeSegment()
    }
  }
  if (!finished) throw new WasmModuleRejectedError('function_body_unterminated')
  closeSegment()
  // The original final `end` closed the wrapper block; leave the frame, then end the function.
  bodyOut.push(...exit, 0x0b)
  const totalAdded = added + (usesV128Scratch ? 1 : 0) + (loops ? 1 : 0)
  const out: number[] = [...encodeU32(localGroups + totalAdded), ...locals, 0x01, 0x7f]
  if (!policy.forbidFloats) out.push(0x01, 0x7d, 0x01, 0x7c)
  out.push(0x01, 0x7f)
  if (usesV128Scratch) out.push(0x01, VAL_V128)
  if (loops) out.push(0x01, 0x7e)
  for (const b of bodyOut) out.push(b)
  return out
}

export interface InstrumentedWasm {
  readonly bytes: Uint8Array<ArrayBuffer>
  /** Declared memory maximum in bytes (0 without a memory). */
  readonly maxMemoryBytes: number
}

/**
 * Validate a WASM binary against the deterministic profile and inject mandatory fuel metering and
 * NaN canonicalization (see the profile description above). Pure function of `bytes`; throws
 * `WasmModuleRejectedError` for anything outside the profile.
 */
export interface WasmInstrumentationOptions {
  /** Reject floating-point types and instructions, including unreachable code. */
  readonly forbidFloats?: boolean
  /** Allow `wasi_snapshot_preview1` function imports (for `wasi-cas-v1`). */
  readonly allowWasiImports?: boolean
  /** Allow `wasi_ext` and `chronolog_proc` direct log/VFS/CAS/crypto/compress/spawn host imports (`wasi-proc-v3`). */
  readonly allowProcImports?: boolean
  /** Only a program that can be stopped can wait for an external observation. */
  readonly allowHttpWait?: boolean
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

const DL_FUNCTIONS: ReadonlyMap<string, number> = new Map([['dlopen', 2], ['dlsym', 2], ['dlclose', 1], ['dlerror', 0], ['dl_param_counts', 3]])

export type InstrumentWasmOptions = WasmInstrumentationOptions

const policyOf = ({ forbidFloats, fixedMemories, words, interpreter }: InstrumentWasmOptions): InstrumentationPolicy => {
  const restarts = words !== undefined || interpreter !== undefined
  return forbidFloats !== true && fixedMemories !== true && !restarts ? PRODUCTION_ADMISSION
    : { native: false, ...(forbidFloats === true ? { forbidFloats } : {}), ...(fixedMemories === true ? { fixedMemories } : {}), ...(restarts ? { restarts } : {}) }
}

const usesRustMeter = (_options: InstrumentWasmOptions, analyse?: AnalyseBody): boolean =>
  analyse === undefined

const rejectRustMeter = (reason: string): never => { throw new WasmModuleRejectedError(reason) }

function checkEngineMultiMemory(bytes: Uint8Array, options: InstrumentWasmOptions): void {
  if (options.fixedMemories === true && !WebAssembly.validate(bytes as Uint8Array<ArrayBuffer>)
      && !engineRunsSeveralMemories() && declaresSeveralMemories(bytes)) {
    throw new HostFaultError('wasm: this engine runs modules with one memory only')
  }
}

export function validateWasmModule(bytes: Uint8Array, options: InstrumentWasmOptions = {}): { readonly maxMemoryBytes: number } {
  if (usesRustMeter(options)) {
    const clampPages = options.memoryMaxBytes === undefined ? null : Math.floor(options.memoryMaxBytes / 65_536)
    if (clampPages !== null && (!Number.isSafeInteger(clampPages) || clampPages < 0)) throw new Error('WASM_MEMORY_MAX_INVALID')
    checkEngineMultiMemory(bytes, options)
    const { maxMemoryBytes } = rustMeterWasmModule(bytes, { ...options, validateOnly: true }, rejectRustMeter)
    return { maxMemoryBytes }
  }
  const policy = policyOf(options)
  return rewriteWasm(bytes, options, policy, 'validate-only')
}

/**
 * The canonical form, or with `analyse` one that does the same with less: a program cannot tell them apart, nor can its host
 * by the outcome, the memory, or the counters, whether it returns, traps or runs out of fuel (`tightenWasmModule`).
 */
export function instrumentWasmModule(bytes: Uint8Array, options: InstrumentWasmOptions = {}, analyse?: AnalyseBody): InstrumentedWasm {
  if (usesRustMeter(options, analyse)) {
    const clampPages = options.memoryMaxBytes === undefined ? null : Math.floor(options.memoryMaxBytes / 65_536)
    if (clampPages !== null && (!Number.isSafeInteger(clampPages) || clampPages < 0)) throw new Error('WASM_MEMORY_MAX_INVALID')
    checkEngineMultiMemory(bytes, options)
    return rustMeterWasmModule(bytes, options, rejectRustMeter)
  }
  const policy = policyOf(options)
  const result = rewriteWasm(bytes, options, policy, 'rewrite', analyse)
  if (policy.forbidFloats) rewriteWasm(result.bytes, options, policy, 'validate-output')
  return { bytes: result.bytes, maxMemoryBytes: result.maxMemoryBytes }
}

/**
 * Internal offline-only seam for a source-pinned, separately audited native experiment.
 * This is not a production admission profile or a sandbox. The host must provide deterministic
 * imports, one executor for shared memory, bounded constructors, and complete state restoration.
 */
export interface PinnedNativeWasmOptions {
  readonly expectedSourceHash: string
  readonly memoryMaxBytes: number
  readonly poll?: NativeWasmPollHook
}

export interface NativeInstrumentedWasm extends InstrumentedWasm {
  readonly maxFuelDebit: number
  readonly meteringSites: number
  /** Soft polls omitted only after proving this constructor cannot be reached after start. */
  readonly unpolledStartFunctionIndex: number | null
}

export function instrumentPinnedNativeWasm(bytes: Uint8Array, options: PinnedNativeWasmOptions): NativeInstrumentedWasm {
  const source = new Uint8Array(bytes)
  if (!/^[0-9a-f]{64}$/.test(options.expectedSourceHash) ||
      bytesToHex(sha256Sync(source)) !== options.expectedSourceHash) {
    throw new WasmModuleRejectedError('native_source_hash')
  }
  return rewriteWasm(source, { memoryMaxBytes: options.memoryMaxBytes }, { native: true, poll: options.poll })
}

/** Whether this engine validates `(module (memory 0 0) (memory 0 0))`. */
const engineRunsSeveralMemories = (): boolean =>
  WebAssembly.validate(Uint8Array.of(0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 5, 7, 2, 1, 0, 0, 1, 0, 0))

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

/** An export section with each global export's index renumbered. */
function shiftExports(body: Uint8Array, globalIndex: (index: number) => number): Uint8Array {
  const r = new WasmReader(body)
  const out: number[] = []
  const n = r.u32()
  out.push(...encodeU32(n))
  for (let i = 0; i < n; i++) {
    const start = r.pos
    r.name()
    const kind = r.byte()
    for (let j = start; j < r.pos; j++) out.push(body[j]!)
    const index = r.u32()
    out.push(...encodeU32(kind === 3 ? globalIndex(index) : index))
  }
  return new Uint8Array(out)
}

function rewriteWasm(bytes: Uint8Array, options: InstrumentWasmOptions, policy: InstrumentationPolicy, mode?: 'rewrite', analyse?: AnalyseBody): NativeInstrumentedWasm
function rewriteWasm(bytes: Uint8Array, options: InstrumentWasmOptions, policy: InstrumentationPolicy, mode: 'validate-output'): void
function rewriteWasm(bytes: Uint8Array, options: InstrumentWasmOptions, policy: InstrumentationPolicy, mode: 'validate-only'): { readonly maxMemoryBytes: number }
function rewriteWasm(
  bytes: Uint8Array, options: InstrumentWasmOptions, allowed: InstrumentationPolicy, mode: 'rewrite' | 'validate-output' | 'validate-only' = 'rewrite', analyse?: AnalyseBody,
): NativeInstrumentedWasm | { readonly maxMemoryBytes: number } | void {
  let policy = allowed
  const allowWasiImports = options.allowWasiImports === true
  const allowProcImports = options.allowProcImports === true
  const clampPages = options.memoryMaxBytes === undefined ? null : Math.floor(options.memoryMaxBytes / 65_536)
  if (clampPages !== null && (!Number.isSafeInteger(clampPages) || clampPages < 0)) throw new Error('WASM_MEMORY_MAX_INVALID')
  let memorySection: number[] | null = null
  let importSection: ByteSpan[] | null = null
  if (bytes.byteLength < 8 || bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d) {
    throw new WasmModuleRejectedError('bad_magic')
  }
  if (bytes[4] !== 0x01 || bytes[5] !== 0x00 || bytes[6] !== 0x00 || bytes[7] !== 0x00) throw new WasmModuleRejectedError('bad_version')
  // Validate the original, so code cannot access the synthetic globals.
  if (!WebAssembly.validate(bytes as Uint8Array<ArrayBuffer>)) {
    // An engine that runs one memory only cannot judge a module with several: its lack, not the module's fault.
    if (policy.fixedMemories === true && !engineRunsSeveralMemories() && declaresSeveralMemories(bytes)) {
      throw new HostFaultError('wasm: this engine runs modules with one memory only')
    }
    throw new WasmModuleRejectedError('invalid_module')
  }
  if (policy.fixedMemories === true && !declaresSeveralMemories(bytes)) policy = { ...policy, fixedMemories: false }
  const sections: { readonly id: number; readonly body: Uint8Array }[] = []
  const top = new WasmReader(bytes)
  top.pos = 8
  while (!top.done) {
    const id = top.byte()
    const size = top.u32()
    const start = top.pos
    top.skip(size)
    sections.push({ id, body: bytes.subarray(start, start + size) })
  }

  const typeParams: Uint8Array[] = []
  const typeParamCounts: number[] = []
  const typeParamWeights: number[] = []
  const typeResults: number[][] = []
  const typeHasV128: boolean[] = []
  let importedFuncs = 0
  let importedGlobals = 0
  const side = options.linking === 'side'
  const funcTypes: number[] = []
  let definedGlobals = 0
  let memoryMaxBytes = 0
  let memories = 0
  /** Pages of the memories after the first (`fixedMemories`). */
  let fixedPages = 0
  const exportNames = new Set<string>()
  const exportedFunctions = new Set<number>()
  let startFunction: number | null = null
  let codeBodies: Uint8Array[] | null = null
  const globalTypes: { type: number; mutable: number }[] = []
  const stats = { maxFuelDebit: 0, sites: 0 }

  const memoryLimits = (reader: WasmReader): number[] => {
    memories++
    if (memories > 1) throw new WasmModuleRejectedError('multi_memory')
    const lim = readLimits(reader, 'memory', policy)
    if (clampPages === null) {
      if (lim.max === null) throw new WasmModuleRejectedError('memory_max_required')
      memoryMaxBytes = lim.max * 65_536
    } else {
      const room = clampPages - fixedPages
      if (lim.min > room) throw new WasmModuleRejectedError('memory_limit')
      memoryMaxBytes = (lim.max === null ? room : Math.min(lim.max, room)) * 65_536
    }
    return [lim.shared ? 3 : 1, ...encodeU32(lim.min), ...encodeU32(memoryMaxBytes / 65_536)]
  }

  for (const { id, body } of sections) {
    const s = new WasmReader(body)
    if (id === 0) continue
    if (id === 1) {
      const n = s.u32()
      for (let i = 0; i < n; i++) {
        if (s.byte() !== 0x60) throw new WasmModuleRejectedError('non_func_type')
        const params = s.u32()
        const paramsStart = s.pos
        let parameterWeight = 0
        let hasV128 = false
        for (let j = 0; j < params; j++) {
          const pt = readValType(s, policy)
          if (pt === VAL_V128) hasV128 = true
          parameterWeight += pt === VAL_V128 ? 4 : 1
        }
        if (allowProcImports || options.linking !== undefined || options.words !== undefined || analyse !== undefined) typeParams.push(body.subarray(paramsStart, s.pos))
        const results = s.u32()
        const resultTypes: number[] = []
        for (let j = 0; j < results; j++) {
          const rt = readValType(s, policy)
          if (rt === VAL_V128) hasV128 = true
          resultTypes.push(rt)
        }
        typeParamCounts.push(params)
        typeParamWeights.push(parameterWeight)
        typeResults.push(resultTypes)
        typeHasV128.push(hasV128)
      }
    } else if (id === 2) {
      const n = s.u32()
      const rewritten: ByteSpan[] | null = policy.native ? [encodeU32(n)] : side ? [encodeU32(n + 3)] : null
      for (let i = 0; i < n; i++) {
        const importStart = s.pos
        const mod = s.name()
        const field = s.name()
        const kind = s.byte()
        if (kind === 3 && policy.forbidFloats) readValType(s, policy)
        if (kind === 4) throw new WasmModuleRejectedError('tag_import_forbidden')
        const headerEnd = s.pos
        if (side && mod === 'env' && kind === 0x02 && field === 'memory') {
          memoryLimits(s)
          rewritten?.push(body.subarray(importStart, s.pos))
          continue
        }
        if (side && mod === 'env' && kind === 0x01 && field === '__indirect_function_table') {
          if (!isRefValType(s.byte())) throw new WasmModuleRejectedError('table_type')
          readLimits(s, 'table', policy)
          rewritten?.push(body.subarray(importStart, s.pos))
          continue
        }
        if (side && (mod === 'env' || mod === 'GOT.mem' || mod === 'GOT.func') && kind === 0x03) {
          globalTypes.push({ type: readValType(s, policy), mutable: s.byte() })
          importedGlobals++
          rewritten?.push(body.subarray(importStart, s.pos))
          continue
        }
        const allowedChronolog = options.words === undefined && mod === ALLOWED_IMPORT_MODULE && kind === 0x00 && ALLOWED_CHRONOLOG_IMPORTS.has(field)
        const allowedWasi = allowWasiImports && mod === 'wasi_snapshot_preview1' && kind === 0x00
        const allowedExt = allowProcImports && mod === WASI_EXT_IMPORT_MODULE && kind === 0
        // The host's dl calls, any of them, in a main or a side module alike.
        const allowedDl = options.linking !== undefined && mod === 'env' && kind === 0 && DL_FUNCTIONS.has(field)
        const allowedSide = side && mod === 'env' && kind === 0
        const word = mod === options.words?.module && kind === 0 ? options.words.functions.get(field) : undefined
        const allowedProc = allowProcImports && mod === PROC_IMPORT_MODULE && kind === 0x00 &&
          (ALLOWED_PROC_IMPORTS.has(field) || (options.allowHttpWait === true && field === 'await_http'))
        if (options.interpreter !== undefined && kind === 0x02) { memoryLimits(s); continue }
        if (policy.native && kind === 0x02) {
          const limits = memoryLimits(s)
          rewritten?.push(body.subarray(importStart, headerEnd), limits)
          continue
        }
        if (!allowedChronolog && !allowedWasi && !allowedProc && !allowedExt && !allowedDl && !allowedSide && word === undefined &&
            !((policy.native || options.interpreter !== undefined) && kind === 0x00)) {
          throw new WasmModuleRejectedError(`import_forbidden:${mod}.${field}`)
        }
        const type = s.u32()
        if (!policy.native && !allowedSide && typeHasV128[type] === true) {
          throw new WasmModuleRejectedError('v128_boundary')
        }
        if (allowedExt) {
          const params = typeParams[type], results = typeResults[type], known = callParams(mod, field)
          if (!params || !results || known === undefined || params.length !== known.length ||
              params.some((t, i) => t !== (known[i] === 'I' ? 0x7e : 0x7f)) ||
              results.length !== 1 || results[0] !== 0x7f) {
            throw new WasmModuleRejectedError(`import_signature:${mod}.${field}`)
          }
        }
        if (word !== undefined && !([[typeParams, word[0]], [typeResults, word[1]]] as const).every(([all, right]) => [...all[type] ?? []].join() === right.join())) {
          throw new WasmModuleRejectedError(`import_signature:${mod}.${field}`)
        }
        if (allowedDl) {
          const params = typeParams[type], results = typeResults[type]
          if (params === undefined || results === undefined || params.length !== DL_FUNCTIONS.get(field) ||
              params.some(t => t !== 0x7f) || results.length !== 1 || results[0] !== 0x7f) {
            throw new WasmModuleRejectedError(`import_signature:${mod}.${field}`)
          }
        }
        funcTypes.push(type)
        importedFuncs++
        rewritten?.push(body.subarray(importStart, s.pos))
      }
      if (side) {
        // The process's counters, which the main defines, after the module's own global imports.
        for (const [name, type] of [[WASM_FUEL_GLOBAL_EXPORT, 0x7e], [WASM_DEPTH_GLOBAL_EXPORT, 0x7f], [WASM_GROW_REFUSED_GLOBAL_EXPORT, 0x7f]] as const) {
          rewritten!.push([3, ...utf8('env'), ...encodeU32(utf8(name).length), ...utf8(name), 0x03, type, 0x01])
        }
      }
      if (policy.native || side) importSection = rewritten
    } else if (id === 3) {
      const n = s.u32()
      for (let i = 0; i < n; i++) funcTypes.push(s.u32())
    } else if (id === 4) {
      const n = s.u32()
      for (let i = 0; i < n; i++) {
        if (!isRefValType(s.byte())) throw new WasmModuleRejectedError('table_type')
        readLimits(s, 'table', policy)
      }
    } else if (id === 5) {
      const n = s.u32()
      if (memories + n > 1 && policy.fixedMemories !== true) throw new WasmModuleRejectedError('multi_memory')
      if (n > 1) {
        // The first memory gets what the others, whose size is fixed, leave of the limit.
        const ahead = new WasmReader(body)
        ahead.u32()
        readLimits(ahead, 'memory', policy)
        for (let i = 1; i < n; i++) {
          const { min, max } = readLimits(ahead, 'memory', policy)
          if (max !== min) throw new WasmModuleRejectedError('multi_memory_size')
          fixedPages += min
        }
      }
      const limits = n > 0 ? memoryLimits(s) : []
      if (clampPages !== null && n > 0) memorySection = [...encodeU32(n), ...limits, ...body.subarray(s.pos)]
    } else if (id === 6) {
      const n = s.u32()
      for (let i = 0; i < n; i++) {
        const type = readValType(s, policy)
        const mutable = s.byte()
        globalTypes.push({ type, mutable })
        skipConstExpr(s, policy)
      }
      definedGlobals = n
    } else if (id === 7) {
      const n = s.u32()
      for (let i = 0; i < n; i++) {
        const name = s.name()
        if (policy.restarts === true && name.startsWith(STATE_GLOBAL)) throw new WasmModuleRejectedError('reserved_export')
        exportNames.add(name)
        const kind = s.byte()
        if (kind === 4) throw new WasmModuleRejectedError('tag_export_forbidden')
        const index = s.u32()
        if (kind === 0) {
          if (!policy.native && !side && typeHasV128[funcTypes[index]!] === true) {
            throw new WasmModuleRejectedError('v128_boundary')
          }
          exportedFunctions.add(index)
        }
      }
    } else if (id === 8) {
      if (!policy.native && options.interpreter === undefined) throw new WasmModuleRejectedError('start_function')
      startFunction = s.u32()
    } else if (policy.forbidFloats && (id === 9 || id === 11)) {
      // Inspect active segment offsets and element expressions, skipping opaque data bytes.
      const count = s.u32()
      for (let i = 0; i < count; i++) {
        const flags = s.u32()
        if (flags > (id === 9 ? 7 : 2)) throw new WasmModuleRejectedError('segment_flags')
        if ((flags & 3) === 2) s.u32()
        if ((flags & 1) === 0) skipConstExpr(s, policy)
        if (id === 11) { s.skip(s.u32()); continue }
        if ((flags & 3) !== 0) {
          const type = s.byte()
          if ((flags & 4) === 0 ? type !== 0 : !isRefValType(type)) throw new WasmModuleRejectedError('element_type')
        }
        const elements = s.u32()
        for (let j = 0; j < elements; j++) {
          if ((flags & 4) === 0) s.u32()
          else skipConstExpr(s, policy)
        }
      }
    } else if (id === 10) {
      const n = s.u32()
      codeBodies = []
      for (let i = 0; i < n; i++) {
        const size = s.u32()
        const start = s.pos
        s.skip(size)
        codeBodies.push(body.subarray(start, start + size))
      }
    } else if (id === 13) {
      // Exceptions run lowered to plain Wasm (wasm-exception-lowering.ts), never metered as such.
      throw new WasmModuleRejectedError('exceptions')
    } else if (id !== 9 && id !== 11 && id !== 12) {
      throw new WasmModuleRejectedError(`section_${id}`)
    }
  }
  if (mode === 'validate-output') {
    // Reparse the actual emitted bodies, including synthetic locals and control flow.
    for (const body of codeBodies ?? []) {
      const r = new WasmReader(body)
      const groups = r.u32()
      for (let i = 0; i < groups; i++) { r.u32(); readValType(r, policy) }
      while (!r.done) skipImmediates(r, r.byte(), policy)
    }
    return
  }
  if (options.interpreter !== undefined) {
    const kept = globalTypes.filter(({ mutable }) => mutable === 1)
    if (kept.length !== 1 || kept[0]!.type !== 0x7f) throw new WasmModuleRejectedError('interpreter_state')
  }
  if (exportNames.has(WASM_FUEL_GLOBAL_EXPORT) || exportNames.has(WASM_DEPTH_GLOBAL_EXPORT) || exportNames.has(WASM_GROW_REFUSED_GLOBAL_EXPORT)) throw new WasmModuleRejectedError('reserved_export')
  if ((codeBodies?.length ?? 0) !== funcTypes.length - importedFuncs) throw new WasmModuleRejectedError('function_code_mismatch')
  if (mode === 'validate-only') {
    for (let idx = 0; idx < (codeBodies?.length ?? 0); idx++) {
      const body = codeBodies![idx]!
      const typeIndex = funcTypes[importedFuncs + idx]!
      const params = typeParamCounts[typeIndex]
      if (params === undefined) throw new WasmModuleRejectedError('type_index')
      const r = new WasmReader(body)
      const groups = r.u32()
      let localCount = params
      for (let i = 0; i < groups; i++) {
        const n = r.u32()
        readValType(r, policy)
        localCount += n
        if (localCount > 50_000) throw new WasmModuleRejectedError('too_many_locals')
      }
      let depth = 1
      let finished = false
      while (!r.done) {
        if (finished) throw new WasmModuleRejectedError('code_after_function_end')
        const op = r.byte()
        skipImmediates(r, op, policy)
        if (op === 0x02 || op === 0x03 || op === 0x04) depth++
        else if (op === 0x0b) { depth--; if (depth === 0) finished = true }
      }
      if (!finished) throw new WasmModuleRejectedError('function_body_unterminated')
    }
    return { maxMemoryBytes: memoryMaxBytes + fixedPages * 65_536 }
  }
  if (policy.poll !== undefined) {
    const hook = policy.poll
    const typeIndex = funcTypes[hook.functionIndex]
    const global = globalTypes[hook.enabledGlobalIndex]
    if (!Number.isSafeInteger(hook.functionIndex) || hook.functionIndex < 0 || hook.functionIndex >= importedFuncs ||
        typeIndex === undefined || typeParamCounts[typeIndex] !== 0 || typeResults[typeIndex]?.length !== 0 ||
        !Number.isSafeInteger(hook.enabledGlobalIndex) || global?.type !== 0x7f || global.mutable !== 1) {
      throw new WasmModuleRejectedError('native_poll_hook')
    }
  }

  // Only a side module imports globals. Elsewhere the counters follow the defined globals; in a side
  // module they are imports after its own, which moves each defined global up by three.
  const fuelGlobal = side ? importedGlobals : definedGlobals
  const depthGlobal = fuelGlobal + 1
  const growGlobal = fuelGlobal + 2
  const globalIndex = (index: number): number => side && index >= importedGlobals ? index + 3 : index
  const newGlobalEntries = side ? [] : [[0x7e, 0x01, 0x42, ...encodeS64(options.interpreter?.instructions ?? 0n), 0x0b], [0x7f, 0x01, 0x41, 0x00, 0x0b], [0x7f, 0x01, 0x41, 0x00, 0x0b]]
  const exportEntry = (name: string, globalIndex: number): number[] => {
    const bytes = utf8(name)
    return [...encodeU32(bytes.byteLength), ...bytes, 0x03, ...encodeU32(globalIndex)]
  }
  const newExportEntries = side ? [] : [
    exportEntry(WASM_FUEL_GLOBAL_EXPORT, fuelGlobal), exportEntry(WASM_DEPTH_GLOBAL_EXPORT, depthGlobal), exportEntry(WASM_GROW_REFUSED_GLOBAL_EXPORT, growGlobal),
    ...policy.restarts !== true ? [] : globalTypes.flatMap(({ type, mutable }, i) => {
      if (mutable === 0) return []
      // No host can read or write one of these
      if (type === VAL_V128 || isRefValType(type)) throw new WasmModuleRejectedError('global_state')
      return [exportEntry(`${STATE_GLOBAL}${i}`, i)]
    }),
  ]

  // Wrapper block types: none / single value type / a `[] -> results` type index (appended when the
  // function's own type takes parameters).
  const extraTypes: number[][] = []
  const extraTypeIndex = new Map<string, number>()
  const resultBlockType = (typeIndex: number): number[] => {
    const results = typeResults[typeIndex]
    if (results === undefined) throw new WasmModuleRejectedError('type_index')
    if (results.length === 0) return [0x40]
    if (results.length === 1) return [results[0]!]
    if (typeParamCounts[typeIndex] === 0) return encodeS64(BigInt(typeIndex))
    const key = results.join(',')
    let index = extraTypeIndex.get(key)
    if (index === undefined) {
      index = typeResults.length + extraTypes.length
      extraTypes.push([0x60, 0x00, ...encodeU32(results.length), ...results])
      extraTypeIndex.set(key, index)
    }
    return encodeS64(BigInt(index))
  }
  const blockTypes = (codeBodies ?? []).map((_, i) => resultBlockType(funcTypes[importedFuncs + i]!))

  // A constructor is hard-bounded and runs before the host can register its instance. Avoid
  // thousands of impossible suspension sites in linker-generated memory initialization, but
  // only when there is no way for guest code or the host to call this function after start.
  // Original constructor imports remain in place and remain visible to Asyncify; this proof
  // does not exempt their behavior, their hard costs, or any called function from the meter.
  const isolatedStart = (): number | null => {
    if (!policy.native || policy.poll === undefined || startFunction === null ||
        startFunction < importedFuncs || exportedFunctions.has(startFunction)) return null
    for (const { id, body } of sections) {
      if (id !== 9) continue
      const reader = new WasmReader(body)
      const count = reader.u32()
      for (let i = 0; i < count; i++) {
        const flags = reader.u32()
        if (flags > 7) return null // An unfamiliar element encoding cannot establish isolation.
        if ((flags & 3) === 2) reader.u32() // Explicit table index.
        if ((flags & 1) === 0) skipConstExpr(reader, policy)
        if ((flags & 3) !== 0) {
          const elementType = reader.byte()
          // Explicit typed references can use a prefix plus a multi-byte heap type. This small
          // isolation proof only understands the MVP one-byte types; retain polls otherwise.
          if ((flags & 4) === 0 ? elementType !== 0 : !REF_VALTYPES.has(elementType)) return null
        }
        const elements = reader.u32()
        for (let j = 0; j < elements; j++) {
          if ((flags & 4) === 0) {
            if (reader.u32() === startFunction) return null
          } else {
            let referenced = false
            skipConstExpr(reader, policy, index => { if (index === startFunction) referenced = true })
            if (referenced) return null
          }
        }
      }
      if (!reader.done) return null
    }
    for (const body of codeBodies ?? []) {
      const reader = new WasmReader(body)
      const groups = reader.u32()
      for (let i = 0; i < groups; i++) { reader.u32(); readValType(reader, policy) }
      while (!reader.done) {
        const op = reader.byte()
        if (op === 0x10) {
          if (reader.u32() === startFunction) return null
        } else {
          // Native admission rejects ref.func values, table mutation, call_ref and tail calls.
          // Element references above and ordinary direct calls exhaust the remaining paths.
          skipImmediates(reader, op, policy)
        }
      }
    }
    return startFunction
  }
  const unpolledStartFunctionIndex = isolatedStart()
  const constructorPolicy: InstrumentationPolicy = { native: true }

  const out: ByteSpan[] = [bytes.subarray(0, 8)]
  const emitParts = (id: number, parts: readonly ByteSpan[]): void => {
    const length = parts.reduce((n, span) => n + span.length, 0)
    out.push([id, ...encodeU32(length)])
    for (const part of parts) out.push(part)
  }
  const emit = (id: number, content: ByteSpan): void => emitParts(id, [content])
  const appendEntries = (body: Uint8Array, entries: readonly (readonly number[])[]): ByteSpan[] => {
    const s = new WasmReader(body)
    const n = s.u32()
    return [encodeU32(n + entries.length), body.subarray(s.pos), ...entries]
  }
  // Data count sits between element and code.
  const rank = (id: number): number => id === 12 ? 9.5 : id
  let globalDone = false
  let exportDone = false
  const emitMissingBefore = (id: number): void => {
    if (!globalDone && rank(id) > 6) { emit(6, [newGlobalEntries.length, ...newGlobalEntries.flat()]); globalDone = true }
    if (!exportDone && rank(id) > 7) { emit(7, [newExportEntries.length, ...newExportEntries.flat()]); exportDone = true }
  }
  for (const { id, body } of sections) {
    if (id === 0) continue // custom sections (names, producers) carry no semantics; drop them
    emitMissingBefore(id)
    if (id === 1 && extraTypes.length > 0) { emitParts(1, appendEntries(body, extraTypes)); continue }
    if (id === 6) { emitParts(6, appendEntries(body, newGlobalEntries)); globalDone = true; continue }
    if (id === 7) { emitParts(7, appendEntries(side ? shiftExports(body, globalIndex) : body, newExportEntries)); exportDone = true; continue }
    if (id === 2 && importSection !== null) { emitParts(2, importSection); continue }
    if (id === 5 && memorySection !== null) { emit(5, memorySection); continue }
    if (id === 10 && codeBodies !== null) {
      const content = new PackedCode()
      content.append(encodeU32(codeBodies.length))
      const module = analyse === undefined ? null : {
        types: typeParams.map((params, i) => ({ params: [...params], results: typeResults[i]! })), functions: funcTypes, globals: globalTypes.map(global => global.type),
      }
      codeBodies.forEach((fnBody, i) => {
        const params = typeParamCounts[funcTypes[importedFuncs + i]!]
        if (params === undefined) throw new WasmModuleRejectedError('type_index')
        const instrumented = instrumentFunctionBody(fnBody, params, {
          fuelGlobal, depthGlobal, growGlobal, globalIndex: side ? globalIndex : undefined,
          memoryMaxPages: memoryMaxBytes / 65_536, resultBlockType: blockTypes[i]!,
          parameterWeight: typeParamWeights[funcTypes[importedFuncs + i]!]!,
          maxCallDepth: options.maxCallDepth ?? WASM_MAX_CALL_DEPTH,
          policy: importedFuncs + i === unpolledStartFunctionIndex ? constructorPolicy : policy, stats,
          analysis: module === null ? null : analyse!(module, funcTypes[importedFuncs + i]!, fnBody),
        })
        content.append(encodeU32(instrumented.length))
        content.append(instrumented)
      })
      emitParts(10, content.pages)
      continue
    }
    emit(id, body)
  }
  emitMissingBefore(11)
  const result = new Uint8Array(out.reduce((size, span) => size + span.length, 0))
  let offset = 0
  for (const span of out) { result.set(span, offset); offset += span.length }
  return { bytes: result, maxMemoryBytes: memoryMaxBytes + fixedPages * 65_536,
    maxFuelDebit: stats.maxFuelDebit, meteringSites: stats.sites, unpolledStartFunctionIndex }
}

