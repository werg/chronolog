import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { encodeKernelCbor } from './cbor-helper.js'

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
  readonly perFactMaxFuel: number
  readonly perStatementMaxFuel: number
}

export const DEFAULT_COST_SCHEDULE: CostSchedule = Object.freeze({
  v: 1,
  format: 'chronolog-cost-schedule/v1',
  weights: Object.freeze({
    wasmOps: 1,
    jsTicks: 4,
    sqlSteps: 2,
    pageReads: 64,
    pageWrites: 512,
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
  perFactMaxFuel: 5_000_000,
  perStatementMaxFuel: 50_000_000,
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

export function addUsage(a: UsageVector, b: UsageVector): UsageVector {
  return {
    wasmOps: a.wasmOps + b.wasmOps,
    jsTicks: a.jsTicks + b.jsTicks,
    sqlSteps: a.sqlSteps + b.sqlSteps,
    pageReads: a.pageReads + b.pageReads,
    pageWrites: a.pageWrites + b.pageWrites,
    casBytes: a.casBytes + b.casBytes,
    bytesHashed: a.bytesHashed + b.bytesHashed,
    sigVerifies: a.sigVerifies + b.sigVerifies,
  }
}

export function computeCostScheduleHash(schedule: CostSchedule): string {
  validateCostSchedule(schedule)
  return bytesToHex(sha256Sync(encodeKernelCbor(schedule)))
}

export function computeWasmWeightTableHash(schedule: CostSchedule): string {
  validateCostSchedule(schedule)
  return bytesToHex(sha256Sync(encodeKernelCbor(schedule.wasmOpcodeWeights)))
}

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
  if (!Number.isSafeInteger(schedule.perFactMaxFuel) || schedule.perFactMaxFuel <= 0) {
    throw new Error('INVALID_COST_SCHEDULE: perFactMaxFuel must be > 0')
  }
  if (!Number.isSafeInteger(schedule.perStatementMaxFuel) || schedule.perStatementMaxFuel < schedule.perFactMaxFuel) {
    throw new Error('INVALID_COST_SCHEDULE: perStatementMaxFuel must be >= perFactMaxFuel')
  }
  if (Object.isFrozen(schedule) && Object.isFrozen(schedule.weights)) {
    VALIDATED_SCHEDULES.add(schedule)
  }
}

export function computeTotalFuel(usage: UsageVector, schedule: CostSchedule): number {
  const w = schedule.weights
  return (
    usage.wasmOps * w.wasmOps +
    usage.jsTicks * w.jsTicks +
    usage.sqlSteps * w.sqlSteps +
    usage.pageReads * w.pageReads +
    usage.pageWrites * w.pageWrites +
    usage.casBytes * w.casBytes +
    usage.bytesHashed * w.bytesHashed +
    usage.sigVerifies * w.sigVerifies
  )
}

const SOVEREIGN_FUEL_EXHAUSTED_BRAND = Symbol.for('chronolog.SovereignFuelExhaustedError')
const VERIFIER_FUEL_CEILING_BRAND = Symbol.for('chronolog.VerifierFuelCeilingError')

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

export class VerifierFuelCeilingError extends Error {
  readonly code = 'VERIFIER_FUEL_CEILING_EXCEEDED' as const
  readonly [VERIFIER_FUEL_CEILING_BRAND] = true
  constructor(
    readonly requested: number | 'unmetered',
    readonly ceiling: number,
  ) {
    super(`VERIFIER_FUEL_CEILING_EXCEEDED: requested=${String(requested)} > ceiling=${ceiling}`)
    this.name = 'VerifierFuelCeilingError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (VERIFIER_FUEL_CEILING_BRAND in value || Object.prototype.isPrototypeOf.call(VerifierFuelCeilingError.prototype, value))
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
    readonly verificationMaxFuel?: number
  }) {
    const schedule = options.schedule ?? DEFAULT_COST_SCHEDULE
    validateCostSchedule(schedule)
    this.#schedule = schedule
    this.#unmetered = options.unmetered === true
    if (options.verificationMaxFuel !== undefined) {
      if (this.#unmetered || options.budget > options.verificationMaxFuel) {
        throw new VerifierFuelCeilingError(
          this.#unmetered ? 'unmetered' : options.budget,
          options.verificationMaxFuel,
        )
      }
    }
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
    const cost = count * this.#schedule.weights[kind]
    this.#totalFuel += cost
    if (!this.#unmetered && this.#totalFuel > this.#budget) {
      this.#exhausted = true
      this.#totalFuel = this.#budget
      throw new SovereignFuelExhaustedError(this.#budget, this.snapshotUsage(), this.#budget)
    }
  }
}

/** Optional domain fee-policy hook (§6.5) supporting EIP-1559, paymasters, storage gas & block limits. */
export interface FeePolicyHook<State = unknown> {
  readonly name: string
  beforeCommand(ctx: {
    readonly state: State
    readonly author: Uint8Array
    readonly budget: number
    readonly gasLimit?: number
    readonly maxFeePerGas?: number
    readonly statementFuelUsed: number
    readonly statementMaxFuel: number
  }): { readonly ok: true; readonly effectiveBudget: number; readonly escrowToken: unknown } | { readonly ok: false; readonly reason: string }
  afterCommand(ctx: {
    readonly state: State
    readonly author: Uint8Array
    readonly escrowToken: unknown
    readonly accepted: boolean
    readonly usage: UsageVector
    readonly totalFuel: number
    readonly schedule: CostSchedule
  }): { readonly state: State; readonly feeCharged: number; readonly refunded: number }
}
