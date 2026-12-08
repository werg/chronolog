import { bytesToHex, decodeUtf8, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, normalizeJsonValue, type JsonValue } from '@chronolog/protocol'
import {
  isJetOutcome,
  USAGE_COUNTER_KINDS,
  validateCostSchedule,
  type ChronologJet,
  type JetOutcome,
  type CostSchedule,
  type HostCapabilityProfile,
  type JetRegistry,
  type MeteringPolicy,
  type UsageCounterKind,
  type UsageVector,
} from '@chronolog/kernel'
import {
  readBlobDagSync,
  type CasPartition,
  type ContentAddressedStore,
} from '@chronolog/records'

export const WASM_BUILTIN_ID = 'wasm@1'

const FUEL_EXHAUSTED_BRAND = Symbol.for('chronolog.FuelExhaustedError')
const REDUCER_STUCK_BRAND = Symbol.for('chronolog.ReducerStuckError')
const WASM_STACK_EXHAUSTED_BRAND = Symbol.for('chronolog.WasmStackExhaustedError')

/** Thrown by `FuelMeter.charge` once the per-call deterministic budget is spent. */
export class FuelExhaustedError extends Error {
  readonly code = 'FUEL_EXHAUSTED' as const
  readonly [FUEL_EXHAUSTED_BRAND] = true
  constructor() {
    super('FUEL_EXHAUSTED')
    this.name = 'FuelExhaustedError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (FUEL_EXHAUSTED_BRAND in value || Object.prototype.isPrototypeOf.call(FuelExhaustedError.prototype, value))
  }
}

/**
 * One deterministic fuel budget for a whole invocation (genesis `limits.maxFuel`), shared by
 * nested `ctx.query()` calls. Every metered resource charges it: QuickJS interrupt ticks, metered
 * WASM instructions, SQLite VM steps and page reads, and host bridges (hashing, signature checks,
 * CAS reads/writes, topic transfer). Once exhausted it stays exhausted, so a reducer that catches
 * the thrown error cannot continue: the invocation still ends as `vm:fuel_exhausted`.
 */
export class FuelMeter {
  #remaining: number
  #exhausted = false
  #stuck = false
  #checks = 0
  readonly #deadlineMs: number
  readonly #costSchedule: CostSchedule | null
  #wasmOps = 0
  #jsTicks = 0
  #sqlSteps = 0
  #pageReads = 0
  #pageWrites = 0
  #casBytes = 0
  #bytesHashed = 0
  #sigVerifies = 0
  /**
   * `deadlineMs` (unmetered consensus calls only): a LOCAL wall-clock watchdog. Past it the meter
   * latches as exhausted and `stuck` (every path stops as on exhaustion) and the sandbox throws
   * `ReducerStuckError` instead of returning: no outcome is recorded.
   *
   * `costSchedule`: optional sovereign on-log CostSchedule register parameterizing this native
   * FuelMeter jet directly (zero runtime double-wrapping).
   */
  constructor(
    readonly limit: number,
    options: { readonly deadlineMs?: number; readonly costSchedule?: CostSchedule } = {},
  ) {
    if (!Number.isSafeInteger(limit) || limit <= 0) throw new Error('FUEL_LIMIT_INVALID')
    if (options.costSchedule !== undefined) validateCostSchedule(options.costSchedule)
    this.#remaining = limit
    this.#deadlineMs = options.deadlineMs ?? Infinity
    this.#costSchedule = options.costSchedule ?? null
  }
  get remaining(): number { return this.#remaining }
  get used(): number { return this.limit - this.#remaining }
  get exhausted(): boolean { return this.#exhausted }
  get costSchedule(): CostSchedule | null { return this.#costSchedule }
  /** The local watchdog stopped this invocation (`ReducerStuckError`); never an outcome. */
  get stuck(): boolean { return this.#stuck }
  /** Wall-clock deadline of the local watchdog (Infinity when there is none). */
  get deadlineMs(): number { return this.#deadlineMs }
  /** Exact deterministic resource UsageVector (preserved even after `vm:fuel_exhausted` rollback). */
  usage(): UsageVector {
    return {
      wasmOps: this.#wasmOps,
      jsTicks: this.#jsTicks,
      sqlSteps: this.#sqlSteps,
      pageReads: this.#pageReads,
      pageWrites: this.#pageWrites,
      casBytes: this.#casBytes,
      bytesHashed: this.#bytesHashed,
      sigVerifies: this.#sigVerifies,
    }
  }
  /** Latch the watchdog's stop when a local wall-clock watchdog check fires. */
  trip(): void { this.#stuck = true; this.#exhausted = true }
  /**
   * Record a typed deterministic counter delta and debit the corresponding fuel units
   * (using the sovereign `costSchedule` when configured, or `unscheduledUnits` otherwise).
   */
  chargeResource(kind: UsageCounterKind, delta: number, unscheduledUnits?: number): void {
    if (delta > 0) {
      switch (kind) {
        case 'wasmOps': this.#wasmOps += delta; break
        case 'jsTicks': this.#jsTicks += delta; break
        case 'sqlSteps': this.#sqlSteps += delta; break
        case 'pageReads': this.#pageReads += delta; break
        case 'pageWrites': this.#pageWrites += delta; break
        case 'casBytes': this.#casBytes += delta; break
        case 'bytesHashed': this.#bytesHashed += delta; break
        case 'sigVerifies': this.#sigVerifies += delta; break
      }
    }
    const units = this.#costSchedule !== null
      ? delta * this.#costSchedule.weights[kind]
      : (unscheduledUnits ?? delta)
    this.charge(units)
  }
  /** Debit `units`; throws `FuelExhaustedError` (and latches exhaustion) when over budget. */
  charge(units: number): void {
    if (this.#exhausted) throw new FuelExhaustedError()
    if (this.#deadlineMs !== Infinity && (++this.#checks & 15) === 0 && Date.now() > this.#deadlineMs) {
      this.#stuck = true
      this.#exhausted = true
      throw new FuelExhaustedError()
    }
    if (units <= 0) return
    if (units > this.#remaining) {
      this.#remaining = 0
      this.#exhausted = true
      throw new FuelExhaustedError()
    }
    this.#remaining -= units
  }
}

/** Fuel limit of an unmetered invocation: never reached; the local watchdog bounds it instead. */
export const UNMETERED_FUEL = Number.MAX_SAFE_INTEGER

/**
 * An unmetered invocation ran past the local wall-clock watchdog. Not an outcome: the kernel stops
 * materializing before the op and reports it as `stuck` until an administrator quarantines it.
 */
export class ReducerStuckError extends Error {
  readonly code = 'REDUCER_STUCK' as const
  readonly [REDUCER_STUCK_BRAND] = true
  constructor() {
    super('REDUCER_STUCK')
    this.name = 'ReducerStuckError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (REDUCER_STUCK_BRAND in value || Object.prototype.isPrototypeOf.call(ReducerStuckError.prototype, value))
  }
}

/**
 * Thrown when a metered WASM call exceeds the deterministic call-depth budget (`WASM_MAX_CALL_DEPTH`).
 * A reducer invocation that hits it ends as `vm:stack_exhausted`.
 */
export class WasmStackExhaustedError extends Error {
  readonly code = 'STACK_EXHAUSTED' as const
  readonly [WASM_STACK_EXHAUSTED_BRAND] = true
  constructor() {
    super('WASM_STACK_EXHAUSTED')
    this.name = 'WasmStackExhaustedError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (WASM_STACK_EXHAUSTED_BRAND in value || Object.prototype.isPrototypeOf.call(WasmStackExhaustedError.prototype, value))
  }
}

/** True for the host engine's own native stack overflow (V8/JSC/SpiderMonkey `RangeError`/`InternalError`). */
export function isHostStackOverflow(err: unknown): boolean {
  return err instanceof Error && (err.name === 'RangeError' || err.name === 'InternalError') && /call stack|too much recursion/i.test(err.message)
}

/**
 * Deterministic WASM call-depth budget, in frame units. Every function entry adds
 * `1 + floor(locals / WASM_LOCALS_PER_DEPTH_UNIT)` (params, declared locals and the injected scratch
 * locals), so a frame's weight tracks its native size and the budget is exhausted long before any
 * engine's native stack (~1 MiB on V8): the trap fires at the same call on every replica.
 */
export const WASM_MAX_CALL_DEPTH = 1024
/** Locals per extra call-depth unit (see `WASM_MAX_CALL_DEPTH`). */
export const WASM_LOCALS_PER_DEPTH_UNIT = 16

/** Fuel units per host bridge call (on top of its byte-proportional cost). */
export const HOST_CALL_FUEL = 1
/** Bytes processed by a host bridge (hashing, CAS, JSON transfer) per fuel unit. */
export const HOST_BYTES_PER_FUEL = 32 * 1024
/** Metered WASM instructions per fuel unit (one QuickJS interrupt tick is ~10k bytecodes). */
export const WASM_INSTRUCTIONS_PER_FUEL = 10_000
/** log2 of the bytes moved by `memory.copy` / `memory.fill` / `memory.init` per metered instruction. */
const WASM_BULK_BYTES_SHIFT = 6

/** Deterministic fuel cost of one host bridge call that processes `bytes` bytes. */
export function hostBytesFuel(bytes: number): number {
  return HOST_CALL_FUEL + Math.floor(Math.max(0, bytes) / HOST_BYTES_PER_FUEL)
}

interface CompiledWasmEntry {
  readonly module: WebAssembly.Module
  readonly byteLength: number
  /** Declared linear-memory maximum in bytes (0 when the module defines no memory). */
  readonly maxMemoryBytes: number
}

export interface WasmCallHostContext {
  readonly cas: ContentAddressedStore
  readonly readPartition: CasPartition | 'any'
  readonly writePartition: CasPartition
  readonly readOnly: boolean
  readonly maxMemoryBytes: number
  /** The invocation's shared fuel budget; metered WASM instructions and host imports charge it. */
  readonly fuel: FuelMeter
  readonly onMissingCas: (hash: string) => never
}

export interface WasmReducerInvocationInput {
  readonly wasmHash: string
  readonly method: 'reduce' | 'query' | 'describe' | 'onConflict' | 'admit' | 'authorize' | 'authorizeLogTarget' | 'verify'
  /** Lowercase-hex log id (envelope `logId`). */
  readonly logId: string
  readonly state: JsonValue
  readonly payload: JsonValue
  readonly tx?: {
    readonly logId?: string
    readonly importedFrom?: JsonValue
    readonly opId: string
    readonly author: string
    readonly authorTimestampMs: number
    readonly operationId: string
  }
  readonly conflict?: {
    readonly code: string
    readonly detail?: string
    readonly checkIndex?: number
  }
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly config?: JsonValue
  readonly host: WasmCallHostContext
}

export type WasmReducerInvocationResult =
  | { readonly ok: true; readonly value: JsonValue; readonly usage?: UsageVector }
  | { readonly ok: false; readonly code: string; readonly detail?: string; readonly usage?: UsageVector }

const ALLOWED_IMPORT_MODULE = 'chronolog'
const ALLOWED_CHRONOLOG_IMPORTS = new Set(['sha256', 'cas_put', 'cas_get'])
export const PAGES_IMPORT_MODULE = 'chronolog_pages'
export const ALLOWED_PAGES_IMPORTS = new Set(['open', 'size', 'read', 'write', 'truncate', 'commit', 'close'])

/**
 * Enforce Chronolog's metering contract: Sovereign / Paranoid logs MUST run under `'bytecode'`
 * metering; `'cooperative'` or `'none'` are permitted ONLY for explicitly cooperative / trusted logs.
 */
export function validateMeteringPolicy(metering: MeteringPolicy, sovereign: boolean): MeteringPolicy {
  if (sovereign && metering !== 'bytecode') {
    throw new Error(`METERING_POLICY_FORBIDDEN_SOVEREIGN:${metering}`)
  }
  return metering
}

/** Projection used to compare jet and canonical results: bytes become `{ $bytes: hex }`. */
function jetComparable(value: unknown): JsonValue {
  if (value instanceof Uint8Array) return { $bytes: bytesToHex(value) }
  if (Array.isArray(value)) return value.map(jetComparable)
  if (value !== null && typeof value === 'object') {
    const out: Record<string, JsonValue> = {}
    for (const [k, v] of Object.entries(value)) if (v !== undefined) out[k] = jetComparable(v)
    return out
  }
  return value as JsonValue
}

const JET_COMPARE_LIMITS = { maxBytes: 64 * 1024 * 1024, maxNodes: 4_000_000, maxDepth: 256 }

/** Canonical comparison key of a jet/canonical outcome: value, usage and whether depth is exhausted. */
function jetOutcomeKey(outcome: JetOutcome): string {
  return canonicalJson({
    value: jetComparable(outcome.value),
    usage: jetComparable(outcome.usage),
    stackExhausted: outcome.maxCallDepth > WASM_MAX_CALL_DEPTH,
  }, JET_COMPARE_LIMITS)
}

/**
 * Differential verification oracle for a `ChronologJet`: runs both the accelerated jet and the
 * canonical reference executor over the exact same test inputs, comparing the canonical JSON of
 * each `JetOutcome` (value, usage vector, and whether the depth budget is exhausted). Any mismatch
 * or malformed outcome quarantines the jet in `registry` (when provided) and returns `ok: false`.
 */
export async function verifyJetEquivalence<TInput, TContext, TOutput>(params: {
  readonly jet: ChronologJet<TInput, TContext, TOutput>
  readonly canonical: (input: TInput, ctx: TContext) => JetOutcome<TOutput> | Promise<JetOutcome<TOutput>>
  readonly inputs: readonly { readonly input: TInput; readonly ctx: TContext }[]
  readonly registry?: JetRegistry
}): Promise<{
  readonly ok: boolean
  readonly checked: number
  readonly mismatchIndex?: number
  readonly reason?: string
}> {
  for (let i = 0; i < params.inputs.length; i++) {
    const { input, ctx } = params.inputs[i]!
    const [jetOut, canonicalOut] = await Promise.all([
      Promise.resolve(params.jet.invoke(input, ctx)),
      Promise.resolve(params.canonical(input, ctx)),
    ])
    let reason: string | null = null
    if (!isJetOutcome(jetOut)) reason = `JET_OUTCOME_MALFORMED:index=${i}`
    else if (jetOutcomeKey(jetOut) !== jetOutcomeKey(canonicalOut)) reason = `JET_EQUIVALENCE_MISMATCH:index=${i}`
    if (reason !== null) {
      params.registry?.quarantine(params.jet.jetId, reason)
      return { ok: false, checked: i + 1, mismatchIndex: i, reason }
    }
  }
  return { ok: true, checked: params.inputs.length }
}

/**
 * Settle `opsSpent` metered WASM instructions of one export call into `fuel`, exactly as the
 * canonical instrumented path does: past the call's budget the meter latches exhausted.
 */
function settleWasmOps(fuel: FuelMeter, budget: bigint, left: bigint): void {
  const perFuel = BigInt(WASM_INSTRUCTIONS_PER_FUEL)
  if (left < 0n) {
    try { fuel.chargeResource('wasmOps', Number(budget), fuel.remaining + 1) } catch { /* latched exhausted */ }
    throw new FuelExhaustedError()
  }
  fuel.chargeResource('wasmOps', Number(budget - left), Number((budget - left + perFuel - 1n) / perFuel))
}

/**
 * Charge a `wasm-pure` jet's reported usage exactly as the canonical instrumented call would have:
 * its `wasmOps` against the call's instruction budget, every other counter at face value, then the
 * depth budget. Throws `FuelExhaustedError` / `WasmStackExhaustedError` where the canonical call would.
 */
export function chargeWasmJetOutcome(fuel: FuelMeter, outcome: JetOutcome): void {
  if (fuel.exhausted) throw new FuelExhaustedError()
  const budget = BigInt(fuel.remaining) * BigInt(WASM_INSTRUCTIONS_PER_FUEL)
  settleWasmOps(fuel, budget, budget - BigInt(outcome.usage.wasmOps))
  for (const kind of USAGE_COUNTER_KINDS) {
    if (kind !== 'wasmOps' && outcome.usage[kind] > 0) fuel.chargeResource(kind, outcome.usage[kind])
  }
  if (outcome.maxCallDepth > WASM_MAX_CALL_DEPTH) throw new WasmStackExhaustedError()
}

/** Export name of the injected fuel counter global (reserved; user modules may not export it). */
export const WASM_FUEL_GLOBAL_EXPORT = '__chronolog_fuel'
/** Export name of the injected call-depth counter global (reserved). */
export const WASM_DEPTH_GLOBAL_EXPORT = '__chronolog_depth'

/** A module the deterministic WASM profile refuses (malformed, non-MVP feature, unmeterable construct). */
export class WasmModuleRejectedError extends Error {
  readonly code = 'WASM_MODULE_REJECTED' as const
  constructor(readonly reason: string) {
    super(`WASM_MODULE_REJECTED:${reason}`)
    this.name = 'WasmModuleRejectedError'
  }
}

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
// - Memory: at most one memory, which must declare a maximum; a call is refused (`vm:limit`) when
//   that maximum exceeds genesis `maxMemoryBytes`, so `memory.grow` failures are deterministic.
// - Floats: every arithmetic op that may produce a NaN with a platform-dependent payload
//   (add/sub/mul/div/sqrt/min/max/ceil/floor/trunc/nearest/demote/promote) is followed by a
//   select that replaces any NaN with the canonical quiet NaN, making results bit-identical.
// - Features: MVP + sign-extension + non-trapping float-to-int + bulk memory (memory and data
//   segments only) + reference-type `select t`/`ref.*`/`table.get|set`. SIMD (incl. relaxed),
//   threads/atomics, shared or 64-bit memory, multi-memory, exceptions, tail calls, GC, table bulk
//   ops and start functions are rejected. Imports are limited to `chronolog.{sha256,cas_put,cas_get}`.
// ---------------------------------------------------------------------------------------------

class WasmReader {
  pos = 0
  constructor(readonly bytes: Uint8Array) {}
  get done(): boolean { return this.pos >= this.bytes.byteLength }
  peek(): number | undefined { return this.bytes[this.pos] }
  byte(): number {
    if (this.pos >= this.bytes.byteLength) throw new WasmModuleRejectedError('unexpected_end')
    return this.bytes[this.pos++]!
  }
  u32(): number {
    let result = 0
    for (let i = 0; i < 5; i++) {
      const b = this.byte()
      result += (b & 0x7f) * 2 ** (7 * i)
      if ((b & 0x80) === 0) {
        if (result > 0xffff_ffff) throw new WasmModuleRejectedError('leb_overflow')
        return result
      }
    }
    throw new WasmModuleRejectedError('leb_too_long')
  }
  /** Skip a signed LEB128 of at most `maxBytes` bytes. */
  skipSleb(maxBytes: number): void {
    for (let i = 0; i < maxBytes; i++) {
      if ((this.byte() & 0x80) === 0) return
    }
    throw new WasmModuleRejectedError('leb_too_long')
  }
  /** Non-negative signed-33 block type index. */
  s33(): number {
    let result = 0
    for (let i = 0; i < 5; i++) {
      const b = this.byte()
      result += (b & 0x7f) * 2 ** (7 * i)
      if ((b & 0x80) === 0) {
        if ((b & 0x40) !== 0) throw new WasmModuleRejectedError('blocktype_negative')
        return result
      }
    }
    throw new WasmModuleRejectedError('leb_too_long')
  }
  skip(n: number): void {
    if (this.pos + n > this.bytes.byteLength) throw new WasmModuleRejectedError('unexpected_end')
    this.pos += n
  }
  name(): string {
    const len = this.u32()
    const start = this.pos
    this.skip(len)
    return decodeUtf8(this.bytes.subarray(start, start + len))
  }
}

function encodeU32(n: number): number[] {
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

function encodeS64(n: bigint): number[] {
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

function readValType(r: WasmReader): number {
  const t = r.byte()
  if (!NUM_VALTYPES.has(t) && !REF_VALTYPES.has(t)) throw new WasmModuleRejectedError(t === 0x7b ? 'simd' : `valtype_0x${t.toString(16)}`)
  return t
}

function readLimits(r: WasmReader, kind: 'memory' | 'table'): { readonly min: number; readonly max: number | null } {
  const flags = r.byte()
  if (flags > 1) {
    throw new WasmModuleRejectedError(kind === 'table' ? 'table_limits' : (flags & 0x02) !== 0 ? 'shared_memory' : 'memory64')
  }
  const min = r.u32()
  const max = flags === 1 ? r.u32() : null
  return { min, max }
}

/** Skip a constant expression (global/data/elem initializer) up to and including its `end`. */
function skipConstExpr(r: WasmReader): void {
  for (;;) {
    const op = r.byte()
    if (op === 0x0b) return
    if (op === 0x41) r.skipSleb(5)
    else if (op === 0x42) r.skipSleb(10)
    else if (op === 0x43) r.skip(4)
    else if (op === 0x44) r.skip(8)
    else if (op === 0x23 || op === 0xd2) r.u32()
    else if (op === 0xd0) r.byte()
    else throw new WasmModuleRejectedError(`const_expr_0x${op.toString(16)}`)
  }
}

/** f32/f64 ops whose NaN results may carry a platform-dependent payload. */
const FLOAT32_NAN_OPS = new Set([0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0xb6])
const FLOAT64_NAN_OPS = new Set([0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xbb])

/** Stack-neutral sequence: fuel -= cost; if (fuel < 0) unreachable. */
function chargeSequence(fuelGlobal: number, cost: number): number[] {
  if (cost <= 0) return []
  const g = encodeU32(fuelGlobal)
  return [
    0x23, ...g, 0x42, ...encodeS64(BigInt(cost)), 0x7d, 0x24, ...g,
    0x23, ...g, 0x42, 0x00, 0x53, 0x04, 0x40, 0x00, 0x0b,
  ]
}

/** Stack-neutral dynamic charge for bulk memory ops (the i32 length is on top of the stack). */
function bulkChargeSequence(fuelGlobal: number, scratchI32: number): number[] {
  const g = encodeU32(fuelGlobal)
  const t = encodeU32(scratchI32)
  return [
    0x22, ...t,
    0x23, ...g, 0x20, ...t, 0xad, 0x42, WASM_BULK_BYTES_SHIFT, 0x88, 0x7d, 0x24, ...g,
    0x23, ...g, 0x42, 0x00, 0x53, 0x04, 0x40, 0x00, 0x0b,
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

/** Skip the immediates of opcode `op` (already consumed). Returns the 0xFC sub-opcode, else -1. */
function skipImmediates(r: WasmReader, op: number): number {
  if (op === 0x02 || op === 0x03 || op === 0x04) {
    const b = r.peek()
    if (b === 0x40 || (b !== undefined && (NUM_VALTYPES.has(b) || REF_VALTYPES.has(b)))) r.pos++
    else if (b === 0x7b) throw new WasmModuleRejectedError('simd')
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
    for (let i = 0; i < n; i++) readValType(r)
    return -1
  }
  if (op >= 0x20 && op <= 0x26) { r.u32(); return -1 }
  if (op >= 0x28 && op <= 0x3e) {
    const align = r.u32()
    if ((align & 0x40) !== 0) throw new WasmModuleRejectedError('multi_memory')
    r.u32()
    return -1
  }
  if (op === 0x3f || op === 0x40) {
    if (r.byte() !== 0x00) throw new WasmModuleRejectedError('multi_memory')
    return -1
  }
  if (op === 0x41) { r.skipSleb(5); return -1 }
  if (op === 0x42) { r.skipSleb(10); return -1 }
  if (op === 0x43) { r.skip(4); return -1 }
  if (op === 0x44) { r.skip(8); return -1 }
  if (op >= 0x45 && op <= 0xc4) return -1
  if (op === 0xd0) {
    if (!REF_VALTYPES.has(r.byte())) throw new WasmModuleRejectedError('ref_null_type')
    return -1
  }
  if (op === 0xd1) return -1
  if (op === 0xd2) { r.u32(); return -1 }
  if (op === 0xfc) {
    const sub = r.u32()
    if (sub <= 7) return sub
    if (sub === 8) {
      r.u32()
      if (r.byte() !== 0x00) throw new WasmModuleRejectedError('multi_memory')
      return sub
    }
    if (sub === 9) { r.u32(); return sub }
    if (sub === 10) {
      if (r.byte() !== 0x00 || r.byte() !== 0x00) throw new WasmModuleRejectedError('multi_memory')
      return sub
    }
    if (sub === 11) {
      if (r.byte() !== 0x00) throw new WasmModuleRejectedError('multi_memory')
      return sub
    }
    throw new WasmModuleRejectedError(`table_bulk_0xfc_${sub}`)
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

/** Stack-neutral sequence: depth += weight; if (depth > WASM_MAX_CALL_DEPTH) unreachable. */
function depthEnterSequence(depthGlobal: number, weight: number): number[] {
  const g = encodeU32(depthGlobal)
  return [
    0x23, ...g, 0x41, ...encodeS64(BigInt(weight)), 0x6a, 0x24, ...g,
    0x23, ...g, 0x41, ...encodeS64(BigInt(WASM_MAX_CALL_DEPTH)), 0x4b, 0x04, 0x40, 0x00, 0x0b,
  ]
}

/** Stack-neutral sequence: depth -= weight. */
function depthExitSequence(depthGlobal: number, weight: number): number[] {
  const g = encodeU32(depthGlobal)
  return [0x23, ...g, 0x41, ...encodeS64(BigInt(weight)), 0x6b, 0x24, ...g]
}

interface FunctionMetering {
  readonly fuelGlobal: number
  readonly depthGlobal: number
  /** Block type (encoded) of the function's results, for the depth-accounting wrapper block. */
  readonly resultBlockType: readonly number[]
}

function instrumentFunctionBody(body: Uint8Array, typeParamCount: number, metering: FunctionMetering): number[] {
  const { fuelGlobal, depthGlobal } = metering
  const r = new WasmReader(body)
  const localGroups = r.u32()
  const locals: number[] = []
  let localCount = typeParamCount
  for (let i = 0; i < localGroups; i++) {
    const n = r.u32()
    const t = readValType(r)
    localCount += n
    if (localCount > 50_000) throw new WasmModuleRejectedError('too_many_locals')
    locals.push(...encodeU32(n), t)
  }
  // Three scratch locals appended after all existing ones: i32 (bulk length), f32, f64 (NaN checks).
  const scratchI32 = localCount
  const scratchF32 = localCount + 1
  const scratchF64 = localCount + 2
  const out: number[] = [...encodeU32(localGroups + 3), ...locals, 0x01, 0x7f, 0x01, 0x7d, 0x01, 0x7c]
  const weight = 1 + Math.floor((localCount + 3) / WASM_LOCALS_PER_DEPTH_UNIT)
  const exit = depthExitSequence(depthGlobal, weight)
  out.push(...depthEnterSequence(depthGlobal, weight), 0x02, ...metering.resultBlockType)

  let segment: number[] = []
  let cost = 0
  const closeSegment = (): void => {
    for (const b of chargeSequence(fuelGlobal, cost)) out.push(b)
    for (const b of segment) out.push(b)
    segment = []
    cost = 0
  }
  let depth = 1
  let finished = false
  while (!r.done) {
    if (finished) throw new WasmModuleRejectedError('code_after_function_end')
    const start = r.pos
    const op = r.byte()
    const sub = skipImmediates(r, op)
    cost++
    if (op === 0xfc && (sub === 8 || sub === 10 || sub === 11)) {
      for (const b of bulkChargeSequence(fuelGlobal, scratchI32)) segment.push(b)
    }
    if (op === 0x0f) for (const b of exit) segment.push(b)
    for (let i = start; i < r.pos; i++) segment.push(body[i]!)
    if (FLOAT32_NAN_OPS.has(op)) segment.push(...canonicalizeF32(scratchF32))
    else if (FLOAT64_NAN_OPS.has(op)) segment.push(...canonicalizeF64(scratchF64))
    if (op === 0x02 || op === 0x04) depth++
    else if (op === 0x03) { depth++; closeSegment() }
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
  out.push(...exit, 0x0b)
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
export interface InstrumentWasmOptions {
  /** Allow `wasi_snapshot_preview1` function imports (for `wasi-cas-v1` / `wasi-proc-v1`). */
  readonly allowWasiImports?: boolean
  /** Allow `chronolog_pages` Merkle-paged file host imports. */
  readonly allowPagesImports?: boolean
  /**
   * Clamp linear memory to this many bytes (whole 64 KiB pages): a memory without a maximum, or
   * with a larger one, is rewritten to declare this maximum, so `memory.grow` fails at the same
   * size on every replica. Without it the module must declare its own maximum.
   */
  readonly memoryMaxBytes?: number
}

export function instrumentWasmModule(bytes: Uint8Array, options: InstrumentWasmOptions = {}): InstrumentedWasm {
  const allowWasiImports = options.allowWasiImports === true
  const allowPagesImports = options.allowPagesImports === true
  const clampPages = options.memoryMaxBytes === undefined ? null : Math.floor(options.memoryMaxBytes / 65_536)
  if (clampPages !== null && (!Number.isSafeInteger(clampPages) || clampPages < 0)) throw new Error('WASM_MEMORY_MAX_INVALID')
  let memorySection: number[] | null = null
  if (bytes.byteLength < 8 || bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d) {
    throw new WasmModuleRejectedError('bad_magic')
  }
  if (bytes[4] !== 0x01 || bytes[5] !== 0x00 || bytes[6] !== 0x00 || bytes[7] !== 0x00) throw new WasmModuleRejectedError('bad_version')
  // Validate the original uninstrumented module first so user code cannot reference the
  // synthetic __chronolog_fuel / __chronolog_depth globals we append below!
  if (!WebAssembly.validate(bytes as Uint8Array<ArrayBuffer>)) throw new WasmModuleRejectedError('invalid_module')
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

  const typeParamCounts: number[] = []
  const typeResults: number[][] = []
  let importedFuncs = 0
  const funcTypes: number[] = []
  let definedGlobals = 0
  let memoryMaxBytes = 0
  let memories = 0
  const exportNames = new Set<string>()
  let codeBodies: Uint8Array[] | null = null

  for (const { id, body } of sections) {
    const s = new WasmReader(body)
    if (id === 0) continue
    if (id === 1) {
      const n = s.u32()
      for (let i = 0; i < n; i++) {
        if (s.byte() !== 0x60) throw new WasmModuleRejectedError('non_func_type')
        const params = s.u32()
        for (let j = 0; j < params; j++) readValType(s)
        const results = s.u32()
        const resultTypes: number[] = []
        for (let j = 0; j < results; j++) resultTypes.push(readValType(s))
        typeParamCounts.push(params)
        typeResults.push(resultTypes)
      }
    } else if (id === 2) {
      const n = s.u32()
      for (let i = 0; i < n; i++) {
        const mod = s.name()
        const field = s.name()
        const kind = s.byte()
        const allowedChronolog = mod === ALLOWED_IMPORT_MODULE && kind === 0x00 && ALLOWED_CHRONOLOG_IMPORTS.has(field)
        const allowedWasi = allowWasiImports && mod === 'wasi_snapshot_preview1' && kind === 0x00
        const allowedPages = allowPagesImports && mod === PAGES_IMPORT_MODULE && kind === 0x00 && ALLOWED_PAGES_IMPORTS.has(field)
        if (!allowedChronolog && !allowedWasi && !allowedPages) {
          throw new WasmModuleRejectedError(`import_forbidden:${mod}.${field}`)
        }
        funcTypes.push(s.u32())
        importedFuncs++
      }
    } else if (id === 3) {
      const n = s.u32()
      for (let i = 0; i < n; i++) funcTypes.push(s.u32())
    } else if (id === 4) {
      const n = s.u32()
      for (let i = 0; i < n; i++) {
        if (!REF_VALTYPES.has(s.byte())) throw new WasmModuleRejectedError('table_type')
        readLimits(s, 'table')
      }
    } else if (id === 5) {
      const n = s.u32()
      memories += n
      if (memories > 1) throw new WasmModuleRejectedError('multi_memory')
      for (let i = 0; i < n; i++) {
        const lim = readLimits(s, 'memory')
        if (clampPages === null) {
          if (lim.max === null) throw new WasmModuleRejectedError('memory_max_required')
          memoryMaxBytes = lim.max * 65_536
        } else {
          if (lim.min > clampPages) throw new WasmModuleRejectedError('memory_limit')
          const max = lim.max === null ? clampPages : Math.min(lim.max, clampPages)
          memoryMaxBytes = max * 65_536
          memorySection = [...encodeU32(1), 0x01, ...encodeU32(lim.min), ...encodeU32(max)]
        }
      }
    } else if (id === 6) {
      const n = s.u32()
      for (let i = 0; i < n; i++) {
        readValType(s)
        s.byte()
        skipConstExpr(s)
      }
      definedGlobals = n
    } else if (id === 7) {
      const n = s.u32()
      for (let i = 0; i < n; i++) {
        exportNames.add(s.name())
        s.byte()
        s.u32()
      }
    } else if (id === 8) {
      throw new WasmModuleRejectedError('start_function')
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
      throw new WasmModuleRejectedError('exceptions')
    } else if (id !== 9 && id !== 11 && id !== 12) {
      throw new WasmModuleRejectedError(`section_${id}`)
    }
  }
  if (exportNames.has(WASM_FUEL_GLOBAL_EXPORT) || exportNames.has(WASM_DEPTH_GLOBAL_EXPORT)) throw new WasmModuleRejectedError('reserved_export')
  if ((codeBodies?.length ?? 0) !== funcTypes.length - importedFuncs) throw new WasmModuleRejectedError('function_code_mismatch')

  // Only function imports are allowed, so the new globals' indices follow the defined globals.
  const fuelGlobal = definedGlobals
  const depthGlobal = definedGlobals + 1
  const newGlobalEntries = [[0x7e, 0x01, 0x42, 0x00, 0x0b], [0x7f, 0x01, 0x41, 0x00, 0x0b]]
  const exportEntry = (name: string, globalIndex: number): number[] => {
    const bytes = utf8(name)
    return [...encodeU32(bytes.byteLength), ...bytes, 0x03, ...encodeU32(globalIndex)]
  }
  const newExportEntries = [exportEntry(WASM_FUEL_GLOBAL_EXPORT, fuelGlobal), exportEntry(WASM_DEPTH_GLOBAL_EXPORT, depthGlobal)]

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

  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
  const emit = (id: number, content: readonly number[] | Uint8Array): void => {
    out.push(id, ...encodeU32(content.length))
    for (const b of content) out.push(b)
  }
  const appendEntries = (body: Uint8Array, entries: readonly (readonly number[])[]): number[] => {
    const s = new WasmReader(body)
    const n = s.u32()
    return [...encodeU32(n + entries.length), ...body.subarray(s.pos), ...entries.flat()]
  }
  // Canonical section order (data count 12 sits between element 9 and code 10).
  const rank = (id: number): number => (id === 12 ? 9.5 : id)
  let globalDone = false
  let exportDone = false
  const emitMissingBefore = (id: number): void => {
    if (!globalDone && rank(id) > 6) { emit(6, [newGlobalEntries.length, ...newGlobalEntries.flat()]); globalDone = true }
    if (!exportDone && rank(id) > 7) { emit(7, [newExportEntries.length, ...newExportEntries.flat()]); exportDone = true }
  }
  for (const { id, body } of sections) {
    if (id === 0) continue // custom sections (names, producers) carry no semantics; drop them
    emitMissingBefore(id)
    if (id === 1 && extraTypes.length > 0) { emit(1, appendEntries(body, extraTypes)); continue }
    if (id === 6) { emit(6, appendEntries(body, newGlobalEntries)); globalDone = true; continue }
    if (id === 7) { emit(7, appendEntries(body, newExportEntries)); exportDone = true; continue }
    if (id === 5 && memorySection !== null) { emit(5, memorySection); continue }
    if (id === 10 && codeBodies !== null) {
      const content: number[] = [...encodeU32(codeBodies.length)]
      codeBodies.forEach((fnBody, i) => {
        const params = typeParamCounts[funcTypes[importedFuncs + i]!]
        if (params === undefined) throw new WasmModuleRejectedError('type_index')
        const instrumented = instrumentFunctionBody(fnBody, params, { fuelGlobal, depthGlobal, resultBlockType: blockTypes[i]! })
        content.push(...encodeU32(instrumented.length))
        for (const b of instrumented) content.push(b)
      })
      emit(10, content)
      continue
    }
    emit(id, body)
  }
  emitMissingBefore(11)
  return { bytes: Uint8Array.from(out), maxMemoryBytes: memoryMaxBytes }
}

/**
 * Pure deterministic WebAssembly execution engine for Chronolog reducers and libraries.
 * - Validates, meters and NaN-canonicalizes each cas:sha256-<hash> binary ONCE and caches the
 *   compiled WebAssembly.Module in memory.
 * - Strictly rejects any non-'chronolog' host imports (zero WASI, clock, network, or host FS).
 * - Instantiates fresh linear memory per invocation with memory & mandatory fuel enforcement.
 */
export interface WasmSandboxOptions {
  readonly maxCachedModules?: number
  /** Optional conforming JetRegistry for accelerated execution (bypassed when `auditMode: true`). */
  readonly jetRegistry?: JetRegistry
  /** When true, always execute canonical WASM and never dispatch through `jetRegistry`. */
  readonly auditMode?: boolean
  /** Optional host capability profile for diagnostics and jet selection. */
  readonly hostCapabilities?: HostCapabilityProfile
}

export class WasmSandbox {
  readonly #moduleCache = new Map<string, CompiledWasmEntry>()
  readonly #maxCachedModules: number
  readonly #jetRegistry: JetRegistry | undefined
  readonly #auditMode: boolean
  readonly hostCapabilities: HostCapabilityProfile | undefined

  constructor(options: WasmSandboxOptions = {}) {
    this.#maxCachedModules = options.maxCachedModules ?? 128
    this.#jetRegistry = options.jetRegistry
    this.#auditMode = options.auditMode === true
    this.hostCapabilities = options.hostCapabilities
  }

  get cachedModuleCount(): number {
    return this.#moduleCache.size
  }

  clearCache(): void {
    this.#moduleCache.clear()
  }

  #compileOrGet(wasmHash: string, host: WasmCallHostContext): CompiledWasmEntry {
    const existing = this.#moduleCache.get(wasmHash)
    if (existing !== undefined) {
      if (host.readPartition === 'public' && !host.cas.hasSync(wasmHash, 'public')) {
        host.onMissingCas(wasmHash)
      }
      this.#moduleCache.delete(wasmHash)
      this.#moduleCache.set(wasmHash, existing)
      return existing
    }
    const bytes = readBlobDagSync(host.cas, wasmHash, host.readPartition, host.onMissingCas)
    const instrumented = instrumentWasmModule(bytes)
    let mod: WebAssembly.Module
    try {
      mod = new WebAssembly.Module(instrumented.bytes)
    } catch (err) {
      throw new WasmModuleRejectedError(`invalid:${err instanceof Error ? err.message : String(err)}`)
    }
    const entry: CompiledWasmEntry = { module: mod, byteLength: bytes.byteLength, maxMemoryBytes: instrumented.maxMemoryBytes }
    this.#moduleCache.set(wasmHash, entry)
    while (this.#moduleCache.size > this.#maxCachedModules) {
      const oldest = this.#moduleCache.keys().next().value
      if (oldest === undefined) break
      this.#moduleCache.delete(oldest)
    }
    return entry
  }

  #instantiate(wasmHash: string, host: WasmCallHostContext): {
    readonly instance: WebAssembly.Instance
    /** Run one export call with the shared fuel meter loaded into the instance's fuel global. */
    readonly metered: <T>(fn: () => T) => T
  } {
    const compiled = this.#compileOrGet(wasmHash, host)
    if (compiled.maxMemoryBytes > host.maxMemoryBytes) throw new Error('WASM_MEMORY_LIMIT_EXCEEDED')
    let mem: WebAssembly.Memory | null = null
    let fuelGlobal: WebAssembly.Global | null = null

    const getMemory = (): Uint8Array => {
      if (mem === null) throw new Error('WASM_MEMORY_MISSING')
      return new Uint8Array(mem.buffer)
    }
    /** Host imports debit the in-instance counter directly (it is settled into the meter on exit). */
    const chargeHost = (bytes: number): void => {
      if (fuelGlobal === null) throw new Error('WASM_FUEL_GLOBAL_MISSING')
      const next = (fuelGlobal.value as bigint) - BigInt(hostBytesFuel(bytes) * WASM_INSTRUCTIONS_PER_FUEL)
      fuelGlobal.value = next
      if (next < 0n) throw new FuelExhaustedError()
    }

    const checkedBounds = (view: Uint8Array, ptr: number, len: number): { readonly start: number; readonly end: number } => {
      const start = ptr >>> 0
      const size = len >>> 0
      const end = start + size
      if (end < start || end > view.byteLength) throw new Error('WASM_MEMORY_OUT_OF_BOUNDS')
      return { start, end }
    }

    const imports: WebAssembly.Imports = {
      chronolog: {
        sha256(inPtr: number, inLen: number, outPtr: number): number {
          chargeHost(inLen >>> 0)
          const view = getMemory()
          const src = checkedBounds(view, inPtr, inLen)
          const dst = checkedBounds(view, outPtr, 32)
          const digest = sha256Sync(view.subarray(src.start, src.end))
          view.set(digest, dst.start)
          return digest.byteLength
        },
        cas_put(inPtr: number, inLen: number, outHashPtr: number): number {
          if (host.readOnly) throw new Error('CAS_READ_ONLY')
          chargeHost(inLen >>> 0)
          const view = getMemory()
          const src = checkedBounds(view, inPtr, inLen)
          const dst = checkedBounds(view, outHashPtr, 32)
          const slice = view.slice(src.start, src.end)
          const hashHex = host.cas.putSync(slice, [], host.writePartition)
          const hashBytes = hexToBytes(hashHex)
          view.set(hashBytes, dst.start)
          return hashBytes.byteLength
        },
        cas_get(hashPtr: number, outPtr: number, maxLen: number): number {
          const view = getMemory()
          const hRange = checkedBounds(view, hashPtr, 32)
          const hashBytes = view.subarray(hRange.start, hRange.end)
          const hashHex = bytesToHex(hashBytes)
          const node = host.cas.getSync(hashHex, host.readPartition)
          if (node === null) host.onMissingCas(hashHex)
          const len = node.bytes.byteLength
          chargeHost(len)
          if (len > (maxLen >>> 0)) return -len
          const dst = checkedBounds(view, outPtr, len)
          view.set(node.bytes, dst.start)
          return len
        },
      },
    }

    const instance = new WebAssembly.Instance(compiled.module, imports)
    const exportedMem = instance.exports.memory
    if (exportedMem instanceof WebAssembly.Memory) mem = exportedMem
    const g = instance.exports[WASM_FUEL_GLOBAL_EXPORT]
    if (!(g instanceof WebAssembly.Global)) throw new Error('WASM_FUEL_GLOBAL_MISSING')
    fuelGlobal = g
    const depth = instance.exports[WASM_DEPTH_GLOBAL_EXPORT]
    if (!(depth instanceof WebAssembly.Global)) throw new Error('WASM_DEPTH_GLOBAL_MISSING')
    const perFuel = BigInt(WASM_INSTRUCTIONS_PER_FUEL)
    const settle = (budget: bigint): void => { settleWasmOps(host.fuel, budget, g.value as bigint) }
    const metered = <T>(fn: () => T): T => {
      if (host.fuel.exhausted) throw new FuelExhaustedError()
      const budget = BigInt(host.fuel.remaining) * perFuel
      g.value = budget
      // A trap leaves the depth counter raised; every export call starts from an empty stack.
      depth.value = 0
      let result: T
      try {
        result = fn()
      } catch (err) {
        settle(budget)
        if ((depth.value as number) > WASM_MAX_CALL_DEPTH || isHostStackOverflow(err)) throw new WasmStackExhaustedError()
        throw err
      }
      settle(budget)
      return result
    }
    return { instance, metered }
  }

  /** Invoke a numeric export on a cached pure WASM module (for JS reducers using chronolog:wasm). */
  invokeNumeric(
    wasmHash: string,
    exportName: string,
    args: readonly number[],
    host: WasmCallHostContext,
  ): number {
    if (!this.#auditMode && this.#jetRegistry !== undefined) {
      const jet = this.#jetRegistry.resolve(wasmHash, { profileId: 'wasm-pure' })
      if (jet !== null) {
        const outcome = jet.invoke({ exportName, args }, host)
        if (isJetOutcome(outcome) && typeof outcome.value === 'number' && Number.isFinite(outcome.value)) {
          chargeWasmJetOutcome(host.fuel, outcome)
          return Object.is(outcome.value, -0) ? 0 : outcome.value
        }
        // A malformed (or asynchronous) outcome is never trusted: quarantine and run canonically.
        this.#jetRegistry.quarantine(jet.jetId, 'JET_OUTCOME_MALFORMED')
      }
    }
    const { instance, metered } = this.#instantiate(wasmHash, host)
    const fn = instance.exports[exportName]
    if (typeof fn !== 'function') throw new Error(`WASM_EXPORT_NOT_FOUND:${exportName}`)
    const out = metered(() => (fn as (...a: number[]) => unknown)(...args))
    if (typeof out === 'bigint') return Number(out)
    if (typeof out === 'number') {
      if (!Number.isFinite(out)) throw new Error('WASM_NON_FINITE_RESULT')
      return Object.is(out, -0) ? 0 : out
    }
    return 0
  }

  /** Invoke a JSON-ABI export (alloc + ptr/len -> packed i64 or i32 + result_len) on a pure WASM module. */
  #invokeJsonOnInstance(
    instance: WebAssembly.Instance,
    exportName: string,
    input: JsonValue,
    metered: <T>(fn: () => T) => T,
  ): JsonValue {
    const mem = instance.exports.memory
    const alloc = instance.exports.alloc
    const fn = instance.exports[exportName]
    if (!(mem instanceof WebAssembly.Memory)) throw new Error('WASM_MEMORY_MISSING')
    if (typeof alloc !== 'function') throw new Error('WASM_ALLOC_MISSING')
    if (typeof fn !== 'function') throw new Error(`WASM_EXPORT_NOT_FOUND:${exportName}`)

    const inputBytes = utf8(JSON.stringify(input))
    const inPtr = Number(metered(() => (alloc as (n: number) => number)(inputBytes.byteLength))) >>> 0
    if (inPtr + inputBytes.byteLength > mem.buffer.byteLength) throw new Error('WASM_OUT_OF_BOUNDS_INPUT')
    new Uint8Array(mem.buffer, inPtr, inputBytes.byteLength).set(inputBytes)

    const rawResult = metered(() => (fn as (ptr: number, len: number) => unknown)(inPtr, inputBytes.byteLength))

    let outPtr: number
    let outLen: number
    if (typeof rawResult === 'bigint') {
      outPtr = Number((rawResult >> 32n) & 0xffff_ffffn) >>> 0
      outLen = Number(rawResult & 0xffff_ffffn) >>> 0
    } else if (typeof rawResult === 'number') {
      const resultLenFn = instance.exports.result_len
      if (typeof resultLenFn !== 'function') throw new Error('WASM_RESULT_LEN_MISSING')
      outPtr = rawResult >>> 0
      outLen = Number(metered(() => (resultLenFn as () => number)())) >>> 0
    } else {
      throw new Error('WASM_INVALID_RETURN_ABI')
    }

    if (outPtr + outLen > mem.buffer.byteLength) throw new Error('WASM_OUT_OF_BOUNDS_RESULT')
    const outText = decodeUtf8(new Uint8Array(mem.buffer, outPtr, outLen))
    return normalizeJsonValue(JSON.parse(outText) as unknown)
  }

  invokeJson(
    wasmHash: string,
    exportName: string,
    input: JsonValue,
    host: WasmCallHostContext,
  ): JsonValue {
    const { instance, metered } = this.#instantiate(wasmHash, host)
    return this.#invokeJsonOnInstance(instance, exportName, input, metered)
  }

  /** Execute a standalone pure WASM topic reducer (chronolog-wasm/v1 ABI). */
  invokeReducer(input: WasmReducerInvocationInput): WasmReducerInvocationResult {
    try {
      const { instance, metered } = this.#instantiate(input.wasmHash, input.host)
      if (typeof instance.exports[input.method] !== 'function') {
        return { ok: false, code: `vm:missing_method:${input.method}` }
      }
      const envelope: JsonValue = {
        state: input.state,
        payload: input.payload,
        tx: input.tx === undefined ? null : { ...input.tx, payload: input.payload },
        conflict: input.conflict ?? null,
        topics: input.topics,
        config: input.config ?? null,
        logId: input.logId,
      }
      const value = this.#invokeJsonOnInstance(instance, input.method, envelope, metered)
      const withUsage = input.host.fuel.costSchedule !== null ? { usage: input.host.fuel.usage() } : {}
      return { ok: true, value, ...withUsage }
    } catch (err) {
      if (err !== null && typeof err === 'object' && 'code' in err && (err as { code?: unknown }).code === 'MISSING_DEPENDENCY') {
        throw err
      }
      const withUsage = input.host.fuel.costSchedule !== null ? { usage: input.host.fuel.usage() } : {}
      if (err instanceof FuelExhaustedError || input.host.fuel.exhausted) return { ok: false, code: 'vm:fuel_exhausted', ...withUsage }
      if (err instanceof WasmStackExhaustedError) return { ok: false, code: 'vm:stack_exhausted', ...withUsage }
      if (err instanceof WasmModuleRejectedError) return { ok: false, code: 'vm:module_rejected', detail: err.reason, ...withUsage }
      if (err instanceof Error && err.message === 'WASM_MEMORY_LIMIT_EXCEEDED') return { ok: false, code: 'vm:limit', ...withUsage }
      return { ok: false, code: 'reducer:crash', detail: err instanceof Error ? err.message : String(err), ...withUsage }
    }
  }
}
