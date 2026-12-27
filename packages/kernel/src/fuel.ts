/**
 * Fixed deterministic resource counters tracked by the runtime (§6.5).
 * Native jets and pinned WASM modules charge the exact same logical units.
 */
export interface UsageVector {
  readonly wasmOps: number
  readonly jsTicks: number
  readonly sqlSteps: number
  readonly pageReads: number
  readonly pageWrites: number
  readonly casBytes: number
  readonly bytesHashed: number
  readonly sigVerifies: number
}

export type UsageCounterKind = keyof UsageVector

/** Every `UsageVector` counter, in canonical order. */
export const USAGE_COUNTER_KINDS: readonly UsageCounterKind[] = Object.freeze([
  'wasmOps', 'jsTicks', 'sqlSteps', 'pageReads', 'pageWrites', 'casBytes', 'bytesHashed', 'sigVerifies',
])

/**
 * On-log declarative cost schedule register (§6.5).
 * Parameterizes the single native/WASM FuelMeter jet — zero runtime double-wrapping.
 */
export interface CostSchedule {
  readonly v: 1
  readonly format: 'chronolog-cost-schedule/v1'
  readonly weights: Readonly<Record<UsageCounterKind, number>>
  readonly wasmOpcodeWeights: {
    readonly base: number
    readonly memory: number
    readonly call: number
    readonly branch: number
  }
  readonly perPartMaxFuel: number
  readonly perFactMaxFuel: number
}

/**
 * Metered WASM instructions per fuel unit (one QuickJS interrupt tick is ~10k bytecodes). The
 * reducer sandbox debits a WASM call at this rate, and the fold charges a call's reported
 * `wasmOps` at the same rate, so a budget means the same work on both meters.
 */
export const WASM_INSTRUCTIONS_PER_FUEL = 10_000

/** The fuel for so many instructions of WebAssembly. */
export const wasmFuel = (instructions: number): number => Math.ceil(instructions / WASM_INSTRUCTIONS_PER_FUEL)

/** The counters of computing. The others count what is read and written. */
const COMPUTING: readonly UsageCounterKind[] = ['wasmOps', 'jsTicks', 'sqlSteps', 'sigVerifies']

/** What a run reports, in the units a meter counts in: it reports WASM by the instruction. */
export const meteredUsage = (reported: UsageVector): UsageVector => ({ ...reported, wasmOps: wasmFuel(reported.wasmOps) })

/** The fuel for what a run computed (`meteredUsage`), without what it read and wrote: about how long it takes, wherever its files lie. */
export const computingFuel = (usage: UsageVector, schedule: CostSchedule): number =>
  COMPUTING.reduce((sum, kind) => sum + counterFuel(schedule, kind, usage[kind]), 0)

/** Bytes a fuel unit pays for, at a weight of 1: `casBytes` and `bytesHashed` weigh by it. */
export const BYTES_PER_FUEL = 64

/**
 * What `count` units of a counter weigh in all. Bytes round down over their running total, so a sum of
 * charges is the weight of the sum, however it was split.
 */
export function counterFuel(schedule: CostSchedule, kind: UsageCounterKind, count: number): number {
  const weighed = count * schedule.weights[kind]
  return kind === 'casBytes' || kind === 'bytesHashed' ? Math.floor(weighed / BYTES_PER_FUEL) : weighed
}

/**
 * A page written is a node of some hundred bytes to a few KiB hashed and stored: a file that a command
 * puts on a drive is one. At 64 a fact of the default budget writes 10,000 files, and at most 15,625 pages.
 */
export const DEFAULT_COST_SCHEDULE: CostSchedule = Object.freeze({
  v: 1,
  format: 'chronolog-cost-schedule/v1',
  weights: Object.freeze({
    wasmOps: 1,
    jsTicks: 4,
    sqlSteps: 2,
    pageReads: 8,
    pageWrites: 64,
    casBytes: 1,
    bytesHashed: 1,
    sigVerifies: 2500,
  }),
  wasmOpcodeWeights: Object.freeze({
    base: 1,
    memory: 3,
    call: 8,
    branch: 2,
  }),
  perPartMaxFuel: 5_000_000,
  perFactMaxFuel: 50_000_000,
})

export const ZERO_USAGE: UsageVector = Object.freeze({
  wasmOps: 0,
  jsTicks: 0,
  sqlSteps: 0,
  pageReads: 0,
  pageWrites: 0,
  casBytes: 0,
  bytesHashed: 0,
  sigVerifies: 0,
})

const VALIDATED_SCHEDULES = new WeakSet<CostSchedule>()

export function validateCostSchedule(schedule: CostSchedule): void {
  if (VALIDATED_SCHEDULES.has(schedule)) return
  if (schedule.v !== 1 || schedule.format !== 'chronolog-cost-schedule/v1') {
    throw new Error('INVALID_COST_SCHEDULE: bad header')
  }
  for (const key of USAGE_COUNTER_KINDS) {
    const w = schedule.weights[key]
    if (!Number.isSafeInteger(w) || w < 0) {
      throw new Error(`INVALID_COST_SCHEDULE: weight.${key} must be a non-negative integer`)
    }
  }
  if (!Number.isSafeInteger(schedule.perPartMaxFuel) || schedule.perPartMaxFuel <= 0) {
    throw new Error('INVALID_COST_SCHEDULE: perPartMaxFuel must be > 0')
  }
  if (!Number.isSafeInteger(schedule.perFactMaxFuel) || schedule.perFactMaxFuel < schedule.perPartMaxFuel) {
    throw new Error('INVALID_COST_SCHEDULE: perFactMaxFuel must be >= perPartMaxFuel')
  }
  if (Object.isFrozen(schedule) && Object.isFrozen(schedule.weights)) {
    VALIDATED_SCHEDULES.add(schedule)
  }
}

export function computeTotalFuel(usage: UsageVector, schedule: CostSchedule): number {
  return USAGE_COUNTER_KINDS.reduce((sum, kind) => sum + counterFuel(schedule, kind, usage[kind]), 0)
}

const SOVEREIGN_FUEL_EXHAUSTED_BRAND = Symbol.for('chronolog.SovereignFuelExhaustedError')

export class SovereignFuelExhaustedError extends Error {
  readonly code = 'vm:fuel_exhausted' as const
  readonly [SOVEREIGN_FUEL_EXHAUSTED_BRAND] = true
  constructor(
    readonly budget: number,
    readonly usage: UsageVector,
    readonly totalFuel: number,
  ) {
    super(`vm:fuel_exhausted: budget ${budget} exceeded (totalFuel=${totalFuel})`)
    this.name = 'SovereignFuelExhaustedError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (SOVEREIGN_FUEL_EXHAUSTED_BRAND in value || Object.prototype.isPrototypeOf.call(SovereignFuelExhaustedError.prototype, value))
  }
}

/**
 * Single native/WASM parameterized FuelMeter jet (§6.5).
 * Runs at native speed with zero runtime double-wrapping and preserves deterministic UsageVector on exhaustion.
 */
export class SovereignFuelMeter {
  readonly #schedule: CostSchedule
  readonly #budget: number
  readonly #unmetered: boolean
  #totalFuel = 0
  #exhausted = false
  #wasmOps = 0
  #jsTicks = 0
  #sqlSteps = 0
  #pageReads = 0
  #pageWrites = 0
  #casBytes = 0
  #bytesHashed = 0
  #sigVerifies = 0

  constructor(options: {
    readonly budget: number
    readonly schedule?: CostSchedule
    readonly unmetered?: boolean
  }) {
    const schedule = options.schedule ?? DEFAULT_COST_SCHEDULE
    validateCostSchedule(schedule)
    this.#schedule = schedule
    this.#unmetered = options.unmetered === true
    if (!this.#unmetered && (!Number.isSafeInteger(options.budget) || options.budget <= 0)) {
      throw new Error('INVALID_FUEL_BUDGET')
    }
    this.#budget = this.#unmetered ? Number.MAX_SAFE_INTEGER : options.budget
  }

  get budget(): number {
    return this.#budget
  }

  get totalFuel(): number {
    return this.#totalFuel
  }

  get remaining(): number {
    return Math.max(0, this.#budget - this.#totalFuel)
  }

  get exhausted(): boolean {
    return this.#exhausted
  }

  snapshotUsage(): UsageVector {
    return Object.freeze({
      wasmOps: this.#wasmOps,
      jsTicks: this.#jsTicks,
      sqlSteps: this.#sqlSteps,
      pageReads: this.#pageReads,
      pageWrites: this.#pageWrites,
      casBytes: this.#casBytes,
      bytesHashed: this.#bytesHashed,
      sigVerifies: this.#sigVerifies,
    })
  }

  charge(kind: UsageCounterKind, count: number): void {
    if (!Number.isFinite(count)) {
      throw new Error(`FUEL_INVALID_COUNT:${String(count)}`)
    }
    if (count <= 0) return
    if (this.#exhausted) {
      throw new SovereignFuelExhaustedError(this.#budget, this.snapshotUsage(), this.#totalFuel)
    }
    const bytes = kind === 'casBytes' ? this.#casBytes : kind === 'bytesHashed' ? this.#bytesHashed : 0
    switch (kind) {
      case 'wasmOps': this.#wasmOps += count; break
      case 'jsTicks': this.#jsTicks += count; break
      case 'sqlSteps': this.#sqlSteps += count; break
      case 'pageReads': this.#pageReads += count; break
      case 'pageWrites': this.#pageWrites += count; break
      case 'casBytes': this.#casBytes += count; break
      case 'bytesHashed': this.#bytesHashed += count; break
      case 'sigVerifies': this.#sigVerifies += count; break
    }
    this.#totalFuel += counterFuel(this.#schedule, kind, bytes + count) - counterFuel(this.#schedule, kind, bytes)
    if (!this.#unmetered && this.#totalFuel > this.#budget) {
      this.#exhausted = true
      this.#totalFuel = this.#budget
      throw new SovereignFuelExhaustedError(this.#budget, this.snapshotUsage(), this.#budget)
    }
  }
}
