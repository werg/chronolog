/**
 * The deterministic fuel meter and the host bridges' fuel prices, with nothing else of the
 * materializer: `@chronolog/materializer/fuel`, which a driver that charges an invocation's fuel
 * (`chronolog-db`) imports without loading the sandbox.
 */
import { counterFuel, validateCostSchedule, type CostSchedule, type UsageCounterKind, type UsageVector } from '@chronolog/kernel'

const FUEL_EXHAUSTED_BRAND = Symbol.for('chronolog.FuelExhaustedError')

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

/** Fuel limit of an unmetered invocation: never reached; the local watchdog bounds it instead. */
export const UNMETERED_FUEL = Number.MAX_SAFE_INTEGER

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
  /** What takes the meter back to where it is now, for a call that is made once more. Not where charges are recorded. */
  mark(): () => void {
    const remaining = this.#remaining, { wasmOps, jsTicks, sqlSteps, pageReads, pageWrites, casBytes, bytesHashed, sigVerifies } = this.usage()
    return () => {
      if (this.#recordings.length > 0) throw new Error('FUEL_MARK_RECORDED')
      this.#remaining = remaining
      this.#exhausted = this.#stuck
      this.#wasmOps = wasmOps
      this.#jsTicks = jsTicks
      this.#sqlSteps = sqlSteps
      this.#pageReads = pageReads
      this.#pageWrites = pageWrites
      this.#casBytes = casBytes
      this.#bytesHashed = bytesHashed
      this.#sigVerifies = sigVerifies
    }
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
    const schedule = this.#costSchedule, from = kind === 'casBytes' ? this.#casBytes : kind === 'bytesHashed' ? this.#bytesHashed : 0
    /** What `n` of the charges take: bytes weigh by their running total (`counterFuel`). */
    const cost = (n: number): number => kind === null || schedule === null ? unscheduled * n
      : counterFuel(schedule, kind, from + delta * n) - counterFuel(schedule, kind, from)
    // How many of the `count` charges are made: all of them, or up to and including the first
    // one past the budget
    const all = cost(count), fits = all <= this.#remaining ? count : count === 1 ? 0 : affordable(this.#remaining, all / count, cost)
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
    if (all <= 0) return
    if (made > fits) {
      this.#remaining = 0
      this.#exhausted = true
      throw new FuelExhaustedError()
    }
    this.#remaining -= all
  }
}

/** The largest n with cost(n) <= remaining (exact for safe integers), looked for from what `each` says. */
function affordable(remaining: number, each: number, cost: (n: number) => number): number {
  let n = Math.floor(remaining / each)
  while (n > 0 && cost(n) > remaining) n--
  while (cost(n + 1) <= remaining) n++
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

/** Fuel units per host bridge call (on top of its byte-proportional cost). */
export const HOST_CALL_FUEL = 1
/** Bytes processed by a host bridge (hashing, CAS, JSON transfer) per fuel unit. */
export const HOST_BYTES_PER_FUEL = 32 * 1024
/** Deterministic fuel cost of one host bridge call that processes `bytes` bytes. */
export function hostBytesFuel(bytes: number): number {
  return HOST_CALL_FUEL + Math.floor(Math.max(0, bytes) / HOST_BYTES_PER_FUEL)
}
