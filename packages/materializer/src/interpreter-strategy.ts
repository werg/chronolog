import { bytesToHex } from '@chronolog/canonical'
import type { InterpretationMode, JsonValue, LogGenesis } from '@chronolog/protocol'
import type { ContentAddressedStore } from '@chronolog/records'
import { MissingDependencyError } from './quickjs-sandbox.js'
import type { VerifiedObservationContext } from './observation-context.js'
import {
  canUseChronologicalIndex,
  compareOrderKey,
  deriveAppendBatch,
  deriveInterpretation,
  deriveOrderKey,
  interpretationBinding,
  interpretationMode,
  isPrefixStableInterpreter,
  usesStandardSettlementOrder,
  type DerivedInterpretation,
  type InterpretationEnvironment,
  type OrderKeyTuple,
} from './interpretation-program.js'
import { InterpretationFailure } from './interpretation-program.js'
import type { ReducerSandbox } from './reducer-host.js'
import type { KernelOperationInput, KernelSettlementBatch } from './kernel.js'

export interface InterpreterPlanParams {
  readonly genesis: LogGenesis
  readonly logId: string
  readonly sandbox: ReducerSandbox
  readonly cas: ContentAddressedStore
  readonly blindHostMode: boolean
  readonly inputs: readonly KernelOperationInput[]
  readonly originalInputs: readonly KernelOperationInput[]
  readonly environment: InterpretationEnvironment
  readonly observations?: VerifiedObservationContext
  readonly verificationMaxFuel?: number
  readonly frontierOrderLength: number
  readonly frontierOpIds: ReadonlySet<string>
  readonly fixedInterpretationInputs: readonly KernelOperationInput[] | null
  readonly fixedPlan: () => Promise<DerivedInterpretation>
  readonly settlementBatches?: readonly KernelSettlementBatch[]
  readonly opIdHexOf: (input: KernelOperationInput) => string
  readonly visibilityOf: (input: KernelOperationInput) => 'public' | 'encrypted'
  readonly compareChronological: (a: KernelOperationInput, b: KernelOperationInput) => number
}

export interface InterpreterPlanResult {
  readonly selection?: readonly string[]
  readonly context: JsonValue
  readonly requirements: readonly string[]
}

/**
 * Pluggable interpretation strategy separating the 4 execution modes
 * (`chronological`, `order-key`, `append-only`, `derive`) cleanly from `TopicKernel`.
 */
export interface InterpreterStrategy {
  readonly mode: InterpretationMode
  /** True when the strategy supports suffix-only folding and incremental checkpoints. */
  readonly foldable: boolean
  /** True when `TopicKernel` sorts eligible inputs via `SortedInputIndex(compare)`. */
  readonly usesSortedIndex: boolean
  /** True when `TopicKernel` evaluates public and private partitions separately. */
  readonly partitioned: boolean
  /** Structural stability guarantee under `executionEnvironment: 'on-log'`. */
  readonly stability: 'prefix' | 'membership'
  /** True when the standard `chronolog/interpretation` module must be ensured in CAS. */
  readonly needsStandardModuleInCas: boolean
  /** Strict weak ordering comparator used when `usesSortedIndex` is true. */
  compare(a: KernelOperationInput, b: KernelOperationInput, opIdHexOf: (input: KernelOperationInput) => string, fallback: (a: KernelOperationInput, b: KernelOperationInput) => number): number
  /** True when a fact was deterministically omitted (e.g., `orderKey === null` or per-fact failure). */
  isOmitted(opIdHex: string): boolean
  /** Clear incremental caches when the kernel resets its logs. */
  reset(): void
  /** Compute selection, context, and any missing-input requirements for this materialization pass. */
  plan(params: InterpreterPlanParams): Promise<InterpreterPlanResult>
}

/** Fast native `(authorTimestampMs, author, opId)` index — zero VM overhead. */
export class ChronologicalStrategy implements InterpreterStrategy {
  readonly mode: InterpretationMode = 'order-key'
  readonly foldable = true
  readonly usesSortedIndex = true
  readonly partitioned = false
  readonly stability = 'prefix' as const
  readonly needsStandardModuleInCas = true

  compare(a: KernelOperationInput, b: KernelOperationInput, _opIdHexOf: (input: KernelOperationInput) => string, fallback: (a: KernelOperationInput, b: KernelOperationInput) => number): number {
    return fallback(a, b)
  }

  isOmitted(_opIdHex: string): boolean { return false }
  reset(): void { /* stateless */ }

  plan(params: InterpreterPlanParams): Promise<InterpreterPlanResult> {
    return Promise.resolve({
      context: params.environment.views ?? {},
      requirements: [],
    })
  }
}

/**
 * Per-fact pure `orderKey(fact, ctx)` strategy.
 * Memoizes each fact's canonical tuple (or `null` omit) by `opId` for O(1) incremental appends.
 * Deterministic per-fact failures (`InterpretationFailure('fact')`) omit ONLY that fact so a
 * single adversarial write cannot stall the log.
 */
export class OrderKeyStrategy implements InterpreterStrategy {
  readonly mode: InterpretationMode = 'order-key'
  readonly foldable = true
  readonly usesSortedIndex = true
  readonly partitioned = false
  readonly stability: 'prefix' | 'membership'
  readonly needsStandardModuleInCas = false
  readonly #keys = new Map<string, OrderKeyTuple | null>()

  constructor(genesis: LogGenesis) {
    this.stability = isPrefixStableInterpreter(genesis) ? 'prefix' : 'membership'
  }

  compare(a: KernelOperationInput, b: KernelOperationInput, opIdHexOf: (input: KernelOperationInput) => string, fallback: (a: KernelOperationInput, b: KernelOperationInput) => number): number {
    const ka = this.#keys.get(opIdHexOf(a))
    const kb = this.#keys.get(opIdHexOf(b))
    const aHas = ka !== undefined && ka !== null
    const bHas = kb !== undefined && kb !== null
    if (aHas && bHas) return compareOrderKey(ka, kb)
    // Partition keyed facts strictly before keyless facts so strict weak ordering always holds.
    if (aHas !== bHas) return aHas ? -1 : 1
    return fallback(a, b)
  }

  isOmitted(opIdHex: string): boolean {
    return this.#keys.get(opIdHex) === null
  }

  reset(): void {
    // Pure per-fact keys depend only on immutable fact bytes and genesis binding, so we keep the memo.
  }

  async plan(params: InterpreterPlanParams): Promise<InterpreterPlanResult> {
    for (const input of params.inputs) {
      if (params.blindHostMode && params.genesis.privateLog && params.visibilityOf(input) !== 'public') continue
      const id = params.opIdHexOf(input)
      if (!this.#keys.has(id)) {
        try {
          const key = await deriveOrderKey({
            genesis: params.genesis,
            logId: params.logId,
            sandbox: params.sandbox,
            cas: params.cas,
            fact: input,
            ...(params.verificationMaxFuel === undefined ? {} : { verificationMaxFuel: params.verificationMaxFuel }),
          })
          this.#keys.set(id, key)
        } catch (error) {
          if (error instanceof MissingDependencyError) throw error
          if (error instanceof InterpretationFailure && error.kind === 'fact') {
            this.#keys.set(id, null)
          } else {
            throw error
          }
        }
      }
    }
    return {
      context: params.environment.views ?? {},
      requirements: [],
    }
  }
}

/**
 * Height-monotonic SMR `append-only` strategy (`settlementOrder` or custom `orderBatch(facts, ctx)`).
 * - Never advances a scope's settled height while any batch member (op or envelope) is missing.
 * - Deterministic per-batch failures (`InterpretationFailure('fact')`) fall back to canonical
 *   chronological order for that batch so one poison fact cannot stall consensus.
 * - Multi-scope live views merge committed batches deterministically by `(height, scope)`.
 */
export class AppendOnlyStrategy implements InterpreterStrategy {
  readonly mode: InterpretationMode = 'append-only'
  readonly foldable = true
  readonly usesSortedIndex = false
  readonly partitioned = false
  readonly stability = 'prefix' as const
  readonly needsStandardModuleInCas: boolean
  readonly #standardFast: boolean
  readonly #settledBatches = new Map<string, { readonly scope: string; readonly height: number; readonly ids: readonly string[] }>()
  readonly #settledSet = new Set<string>()
  readonly #settledHeights = new Map<string, number>()

  constructor(genesis: LogGenesis) {
    this.needsStandardModuleInCas = usesStandardSettlementOrder(genesis)
    const fuel = interpretationBinding(genesis).fuel
    this.#standardFast = this.needsStandardModuleInCas && (fuel === undefined || fuel === 'inherit' || fuel.mode !== 'metered')
  }

  compare(a: KernelOperationInput, b: KernelOperationInput, _opIdHexOf: (input: KernelOperationInput) => string, fallback: (a: KernelOperationInput, b: KernelOperationInput) => number): number {
    return fallback(a, b)
  }

  isOmitted(_opIdHex: string): boolean { return false }

  reset(): void {
    this.#settledBatches.clear()
    this.#settledSet.clear()
    this.#settledHeights.clear()
  }

  async plan(params: InterpreterPlanParams): Promise<InterpreterPlanResult> {
    const byId = new Map<string, KernelOperationInput>()
    for (const input of params.inputs) {
      if (params.blindHostMode && params.genesis.privateLog && params.visibilityOf(input) !== 'public') continue
      byId.set(params.opIdHexOf(input), input)
    }
    const missingDeps = new Set<string>()
    const batches = params.settlementBatches
    if (batches !== undefined && batches.length > 0) {
      const byScope = new Map<string, KernelSettlementBatch[]>()
      for (const batch of batches) {
        const scope = batch.scope ?? 'default'
        let list = byScope.get(scope)
        if (list === undefined) { list = []; byScope.set(scope, list) }
        list.push(batch)
      }
      for (const scope of [...byScope.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
        const list = byScope.get(scope)!
        list.sort((a, b) => a.height - b.height)
        let scopeHeight = this.#settledHeights.get(scope) ?? 0
        for (const batch of list) {
          if (batch.height <= scopeHeight) continue
          const batchMissing: string[] = []
          if (batch.missingIds !== undefined) {
            for (const m of batch.missingIds) batchMissing.push(m)
          }
          const fresh: KernelOperationInput[] = []
          for (const id of batch.opIds) {
            if (this.#settledSet.has(id) || params.frontierOpIds.has(id)) continue
            const item = byId.get(id)
            if (item === undefined) batchMissing.push(id)
            else fresh.push(item)
          }
          if (batchMissing.length > 0) {
            for (const m of batchMissing) missingDeps.add(m)
            break
          }
          let orderedIds: readonly string[]
          if (this.#standardFast) {
            orderedIds = [...fresh].sort(params.compareChronological).map(item => params.opIdHexOf(item))
          } else {
            try {
              orderedIds = await deriveAppendBatch({
                genesis: params.genesis,
                logId: params.logId,
                sandbox: params.sandbox,
                cas: params.cas,
                height: batch.height,
                facts: fresh,
                ...(params.verificationMaxFuel === undefined ? {} : { verificationMaxFuel: params.verificationMaxFuel }),
              })
            } catch (error) {
              if (error instanceof MissingDependencyError) throw error
              if (error instanceof InterpretationFailure && error.kind === 'fact') {
                orderedIds = [...fresh].sort(params.compareChronological).map(item => params.opIdHexOf(item))
              } else {
                throw error
              }
            }
          }
          const committed: string[] = []
          for (const id of orderedIds) {
            if (!this.#settledSet.has(id)) {
              this.#settledSet.add(id)
              committed.push(id)
            }
          }
          this.#settledBatches.set(`${scope}\0${batch.height}`, { scope, height: batch.height, ids: committed })
          scopeHeight = batch.height
          this.#settledHeights.set(scope, scopeHeight)
        }
      }
    }
    const settledPresent: string[] = []
    const inPrefix = new Set<string>()
    const orderedBatches = [...this.#settledBatches.values()].sort((a, b) =>
      a.height !== b.height ? a.height - b.height : (a.scope < b.scope ? -1 : a.scope > b.scope ? 1 : 0))
    for (const entry of orderedBatches) {
      for (const id of entry.ids) {
        if (byId.has(id) && !inPrefix.has(id)) { settledPresent.push(id); inPrefix.add(id) }
      }
    }
    const tail: KernelOperationInput[] = []
    for (const [id, item] of byId) if (!inPrefix.has(id)) tail.push(item)
    tail.sort(params.compareChronological)
    return {
      selection: [...settledPresent, ...tail.map(item => params.opIdHexOf(item))],
      context: params.environment.views ?? {},
      requirements: [...missingDeps].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
    }
  }
}

/** Full-cut retrospective `derive(input, ctx)` strategy. */
export class DeriveStrategy implements InterpreterStrategy {
  readonly mode: InterpretationMode = 'derive'
  readonly foldable = false
  readonly usesSortedIndex = false
  readonly partitioned: boolean
  readonly stability = 'membership' as const
  readonly needsStandardModuleInCas = false

  constructor(genesis: LogGenesis) {
    this.partitioned = genesis.privateLog
  }

  compare(a: KernelOperationInput, b: KernelOperationInput, _opIdHexOf: (input: KernelOperationInput) => string, fallback: (a: KernelOperationInput, b: KernelOperationInput) => number): number {
    return fallback(a, b)
  }

  isOmitted(_opIdHex: string): boolean { return false }
  reset(): void { /* stateless */ }

  async plan(params: InterpreterPlanParams): Promise<InterpreterPlanResult> {
    if (params.frontierOrderLength > 0 && params.fixedInterpretationInputs === null) {
      throw new Error('INTERPRETATION_COMPLETE_INPUTS_REQUIRED')
    }
    const derived = params.fixedInterpretationInputs !== null
      ? await params.fixedPlan()
      : await deriveInterpretation({
        genesis: params.genesis,
        logId: params.logId,
        sandbox: params.sandbox,
        cas: params.cas,
        publicOnly: params.blindHostMode,
        facts: params.blindHostMode && params.genesis.privateLog
          ? params.originalInputs.filter(input => params.visibilityOf(input) === 'public')
          : params.originalInputs,
        environment: params.environment,
        ...(params.verificationMaxFuel === undefined ? {} : { verificationMaxFuel: params.verificationMaxFuel }),
        ...(params.observations === undefined ? {} : { observations: params.observations }),
      })
    if (params.fixedInterpretationInputs !== null) {
      const selected = new Set(derived.commands)
      const held = params.frontierOpIds
      const incoming = new Set(params.inputs.map(input => bytesToHex(input.opId)).filter(id => selected.has(id) && !held.has(id)))
      if (derived.commands.slice(0, held.size).some(id => !held.has(id)) ||
          derived.commands.slice(held.size, held.size + incoming.size).some(id => !incoming.has(id))) {
        throw new Error('INTERPRETATION_PREFIX_REQUIRED')
      }
    }
    return {
      selection: derived.commands,
      context: derived.context,
      requirements: derived.requirements,
    }
  }
}

/** Instantiate the single plug-in interpreter strategy for a log's genesis binding. */
export function createInterpreterStrategy(genesis: LogGenesis): InterpreterStrategy {
  if (canUseChronologicalIndex(genesis)) return new ChronologicalStrategy()
  const mode = interpretationMode(genesis)
  if (mode === 'order-key') return new OrderKeyStrategy(genesis)
  if (mode === 'append-only') return new AppendOnlyStrategy(genesis)
  return new DeriveStrategy(genesis)
}
