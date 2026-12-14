import {
  instrumentWasmModule, WasmModuleRejectedError,
  WASM_MAX_CALL_DEPTH,
  WASM_FUEL_GLOBAL_EXPORT, WASM_DEPTH_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT,
} from './wasm-instrumentation.js'
export {
  instrumentWasmModule, WasmModuleRejectedError,
  WASM_MAX_CALL_DEPTH, WASM_LOCALS_PER_DEPTH_UNIT,
  WASM_FUEL_GLOBAL_EXPORT, WASM_DEPTH_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT,
  PAGES_IMPORT_MODULE, ALLOWED_PAGES_IMPORTS,
} from './wasm-instrumentation.js'
export type { WasmInstrumentationOptions, InstrumentWasmOptions, InstrumentedWasm } from './wasm-instrumentation.js'
export { lowerWasmExceptions } from './wasm-exception-lowering.js'

import { bytesToHex, decodeUtf8, hexToBytes, sha256Sync, utf8, compileAsyncFirst, compileWasm, compileWasmSync, instantiateWasm } from '@chronolog/canonical'
import { canonicalJson, normalizeJsonValue, type JsonValue } from '@chronolog/protocol'
import {
  isJetOutcome,
  USAGE_COUNTER_KINDS,
  validateCostSchedule,
  WASM_INSTRUCTIONS_PER_FUEL,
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
import { HostFaultError, isHostAllocationFailure, OperationalTimeoutError, PendingWasmCompileError } from './sandbox-errors.js'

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
  readonly #recordings: FuelChargeRun[][] = []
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
   * Once the meter is exhausted it throws before counting, so the usage of an exhausted call is
   * the usage up to and including the charge that exhausted it.
   */
  chargeResource(kind: UsageCounterKind, delta: number, unscheduledUnits?: number): void {
    this.#apply(kind, delta, unscheduledUnits ?? delta, 1)
  }
  /** Debit `units`; throws `FuelExhaustedError` (and latches exhaustion) when over budget. */
  charge(units: number): void {
    this.#apply(null, 0, units, 1)
  }
  /**
   * Start recording every charge made to this meter (nested recordings each see every charge).
   * A recording made of a computation that is a function of its own inputs (a phase-1 VM image, a
   * pure nested query) replays onto any meter (`replay`) exactly as running it again would charge:
   * the same counters, the same units under that meter's cost schedule, and exhaustion on the same
   * charge. Stop it with `stopRecording`.
   */
  record(): FuelRecording {
    const recording: FuelChargeRun[] = []
    this.#recordings.push(recording)
    return recording
  }
  stopRecording(recording: FuelRecording): void {
    const i = this.#recordings.lastIndexOf(recording as FuelChargeRun[])
    if (i >= 0) this.#recordings.splice(i, 1)
  }
  /** Charge a recording's charges in order, as if the recorded computation ran again on this meter. */
  replay(recording: FuelRecording): void {
    for (let i = 0; i < recording.length; i++) {
      const run = recording[i]!
      this.#apply(run.kind, run.delta, run.unscheduled, run.count)
    }
  }
  /** `count` identical charges (one per call outside `replay`). */
  #apply(kind: UsageCounterKind | null, delta: number, unscheduled: number, count: number): void {
    if (this.#exhausted) throw new FuelExhaustedError()
    if (this.#deadlineMs !== Infinity) {
      const before = this.#checks
      this.#checks += count
      if ((before >>> 4) !== (this.#checks >>> 4) && Date.now() > this.#deadlineMs) {
        this.#stuck = true
        this.#exhausted = true
        throw new FuelExhaustedError()
      }
    }
    const units = kind !== null && this.#costSchedule !== null ? delta * this.#costSchedule.weights[kind] : unscheduled
    // How many of the `count` charges are made: all of them, or up to and including the first
    // one past the budget
    const fits = units <= 0 ? Infinity : count === 1 ? (units > this.#remaining ? 0 : 1) : affordable(this.#remaining, units)
    const made = fits < count ? fits + 1 : count
    for (let r = 0; r < this.#recordings.length; r++) {
      const recording = this.#recordings[r]!
      const last = recording.at(-1)
      if (last !== undefined && last.kind === kind && last.delta === delta && last.unscheduled === unscheduled) last.count += made
      else recording.push({ kind, delta, unscheduled, count: made })
    }
    if (kind !== null && delta > 0) {
      const added = delta * made
      switch (kind) {
        case 'wasmOps': this.#wasmOps += added; break
        case 'jsTicks': this.#jsTicks += added; break
        case 'sqlSteps': this.#sqlSteps += added; break
        case 'pageReads': this.#pageReads += added; break
        case 'pageWrites': this.#pageWrites += added; break
        case 'casBytes': this.#casBytes += added; break
        case 'bytesHashed': this.#bytesHashed += added; break
        case 'sigVerifies': this.#sigVerifies += added; break
      }
    }
    if (units <= 0) return
    if (made > fits) {
      this.#remaining = 0
      this.#exhausted = true
      throw new FuelExhaustedError()
    }
    this.#remaining -= units * made
  }
}

/** The largest n with n * units <= remaining (exact for safe integers). */
function affordable(remaining: number, units: number): number {
  let n = Math.floor(remaining / units)
  while (n > 0 && n * units > remaining) n--
  while ((n + 1) * units <= remaining) n++
  return n
}

/** One run of identical charges in a `FuelRecording`. */
interface FuelChargeRun {
  readonly kind: UsageCounterKind | null
  readonly delta: number
  readonly unscheduled: number
  count: number
}
/** The charges a meter recorded (`FuelMeter.record`), in order, run-length encoded. */
export type FuelRecording = readonly Readonly<FuelChargeRun>[]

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

const WASM_MEMORY_LIMIT_BRAND = Symbol.for('chronolog.wasm-memory-limit')
/** A module declaring more memory than the invocation may use: `vm:limit`, on every engine. */
export class WasmMemoryLimitError extends Error {
  readonly code = 'WASM_MEMORY_LIMIT_EXCEEDED' as const
  readonly [WASM_MEMORY_LIMIT_BRAND] = true
  constructor() {
    super('WASM_MEMORY_LIMIT_EXCEEDED')
    this.name = 'WasmMemoryLimitError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (WASM_MEMORY_LIMIT_BRAND in value || Object.prototype.isPrototypeOf.call(WasmMemoryLimitError.prototype, value))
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

/** Fuel units per host bridge call (on top of its byte-proportional cost). */
export const HOST_CALL_FUEL = 1
/** Bytes processed by a host bridge (hashing, CAS, JSON transfer) per fuel unit. */
export const HOST_BYTES_PER_FUEL = 32 * 1024
/** Metered WASM instructions per fuel unit: the kernel's constant, shared with the fold's meter. */
export { WASM_INSTRUCTIONS_PER_FUEL }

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

export interface WasmPolicy {
  /** A call may tighten the sandbox policy, never relax it. */
  readonly forbidFloats?: boolean
}

export interface WasmCallHostContext extends WasmPolicy {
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
  readonly method: 'reduce' | 'query' | 'describe' | 'onConflict'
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

/**
 * Pure deterministic WebAssembly execution engine for Chronolog reducers and libraries.
 * - Validates, meters and NaN-canonicalizes each cas:sha256-<hash> binary ONCE and caches the
 *   compiled WebAssembly.Module in memory.
 * - Strictly rejects any non-'chronolog' host imports (zero WASI, clock, network, or host FS).
 * - Instantiates fresh linear memory per invocation with memory & mandatory fuel enforcement.
 */
export interface WasmSandboxOptions extends WasmPolicy {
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
  readonly #forbidFloats: boolean
  readonly hostCapabilities: HostCapabilityProfile | undefined

  constructor(options: WasmSandboxOptions = {}) {
    this.#maxCachedModules = options.maxCachedModules ?? 128
    this.#jetRegistry = options.jetRegistry
    this.#forbidFloats = options.forbidFloats === true
    this.#auditMode = options.auditMode === true
    this.hostCapabilities = options.hostCapabilities
  }

  get cachedModuleCount(): number {
    return this.#moduleCache.size
  }

  clearCache(): void {
    this.#moduleCache.clear()
    this.#compileSync.clear()
  }

  /** Keys whose asynchronous compile failed: compiled synchronously, so the refusal reads the same. */
  readonly #compileSync = new Set<string>()

  #remember(key: string, entry: CompiledWasmEntry): void {
    this.#moduleCache.set(key, entry)
    while (this.#moduleCache.size > this.#maxCachedModules) {
      const oldest = this.#moduleCache.keys().next().value
      if (oldest === undefined) break
      this.#moduleCache.delete(oldest)
    }
  }

  #compileOrGet(wasmHash: string, host: WasmCallHostContext): CompiledWasmEntry {
    const forbidFloats = this.#forbidFloats || host.forbidFloats === true
    const key = `wasm-meter/v1:${WASM_MAX_CALL_DEPTH}:${host.maxMemoryBytes}:${forbidFloats ? 'strict' : 'default'}:${wasmHash}`
    const existing = this.#moduleCache.get(key)
    if (existing !== undefined) {
      if (host.readPartition === 'public' && !host.cas.hasSync(wasmHash, 'public')) {
        host.onMissingCas(wasmHash)
      }
      this.#moduleCache.delete(key)
      this.#moduleCache.set(key, existing)
      return existing
    }
    const bytes = readBlobDagSync(host.cas, wasmHash, host.readPartition, host.onMissingCas)
    const instrumented = instrumentWasmModule(bytes, { forbidFloats })
    if (compileAsyncFirst(instrumented.bytes) && !this.#compileSync.has(key)) {
      // Never compiled in the call: a `PendingWasmCompileError`, whose `compile()` the caller awaits
      // before running the call again (which finds the entry here)
      const byteLength = bytes.byteLength
      const pending = new PendingWasmCompileError(async () => {
        try {
          const module = await compileWasm(instrumented.bytes, 'wasm-sandbox')
          this.#remember(key, { module, byteLength, maxMemoryBytes: instrumented.maxMemoryBytes })
        } catch {
          this.#compileSync.add(key)
        }
      }, () => {
        // Past the caller's restarts: compiled here, cached as after `compile()`; a module that does
        // not compile is refused in the call, as on the sync-only path
        try {
          this.#remember(key, { module: compileWasmSync(instrumented.bytes, 'wasm-sandbox'), byteLength, maxMemoryBytes: instrumented.maxMemoryBytes })
        } catch {
          this.#compileSync.add(key)
        }
      })
      throw pending
    }
    let mod: WebAssembly.Module
    try {
      mod = compileWasmSync(instrumented.bytes, 'wasm-sandbox')
    } catch (err) {
      throw new WasmModuleRejectedError(`invalid:${err instanceof Error ? err.message : String(err)}`)
    }
    const entry: CompiledWasmEntry = { module: mod, byteLength: bytes.byteLength, maxMemoryBytes: instrumented.maxMemoryBytes }
    this.#remember(key, entry)
    return entry
  }

  #instantiate(wasmHash: string, host: WasmCallHostContext): {
    readonly instance: WebAssembly.Instance
    /** Run one export call with the shared fuel meter loaded into the instance's fuel global. */
    readonly metered: <T>(fn: () => T) => T
  } {
    const compiled = this.#compileOrGet(wasmHash, host)
    if (compiled.maxMemoryBytes > host.maxMemoryBytes) throw new WasmMemoryLimitError()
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

    const instance = instantiateWasm(compiled.module, imports)
    const exportedMem = instance.exports.memory
    if (exportedMem instanceof WebAssembly.Memory) mem = exportedMem
    const g = instance.exports[WASM_FUEL_GLOBAL_EXPORT]
    if (!(g instanceof WebAssembly.Global)) throw new Error('WASM_FUEL_GLOBAL_MISSING')
    fuelGlobal = g
    const depth = instance.exports[WASM_DEPTH_GLOBAL_EXPORT]
    if (!(depth instanceof WebAssembly.Global)) throw new Error('WASM_DEPTH_GLOBAL_MISSING')
    const growRefused = instance.exports[WASM_GROW_REFUSED_GLOBAL_EXPORT]
    if (!(growRefused instanceof WebAssembly.Global)) throw new Error('WASM_GROW_GLOBAL_MISSING')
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
        // The instrumented `memory.grow` check trapped: the host, not the program, ran out of memory
        if ((growRefused.value as number) !== 0) throw new HostFaultError('wasm: the host refused to grow memory below the module maximum', { cause: err })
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
    if (!this.#auditMode && !this.#forbidFloats && !host.forbidFloats && this.#jetRegistry !== undefined) {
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
      // A module to compile asynchronously first: the call runs again after it
      if (err instanceof PendingWasmCompileError) throw err
      // The device failed (storage, or memory the host could not allocate): never the program's outcome
      if (err instanceof HostFaultError) throw err
      if (isHostAllocationFailure(err)) throw new HostFaultError(`wasm: ${(err as Error).message}`, { cause: err })
      // The engine's own stack ran out below the metered depth limit (`WasmStackExhaustedError`):
      // how deep a host goes depends on the engine and the thread, never the program's outcome
      if (isHostStackOverflow(err)) throw new HostFaultError('wasm: engine stack exhausted', { cause: err })
      if (err instanceof OperationalTimeoutError) throw err
      const withUsage = input.host.fuel.costSchedule !== null ? { usage: input.host.fuel.usage() } : {}
      if (err instanceof FuelExhaustedError || input.host.fuel.exhausted) return { ok: false, code: 'vm:fuel_exhausted', ...withUsage }
      if (err instanceof WasmStackExhaustedError) return { ok: false, code: 'vm:stack_exhausted', ...withUsage }
      if (err instanceof WasmModuleRejectedError) return { ok: false, code: 'vm:module_rejected', detail: err.reason, ...withUsage }
      if (err instanceof WasmMemoryLimitError) return { ok: false, code: 'vm:limit', ...withUsage }
      // Recorded with the outcome, so it says what failed, never an engine's words for it (V8,
      // SpiderMonkey and JavaScriptCore word a trap or a host error differently)
      return { ok: false, code: 'reducer:crash', detail: err instanceof WebAssembly.RuntimeError ? 'trap' : 'host_error', ...withUsage }
    }
  }
}
