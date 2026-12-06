import { bytesToHex, utf8 } from '@chronolog/canonical'
import type { InterpretationMode, JsonValue, LogGenesis } from '@chronolog/protocol'
import type { ContentAddressedStore } from '@chronolog/records'
import { MissingDependencyError } from './quickjs-sandbox.js'
import type { VerifiedObservationContext } from './observation-context.js'
import { scopedInterpretationContext } from './interpretation-context.js'
import { standardProgramSource } from './std-modules.js'
import { SortedInputIndex, type SortedInputEntry } from './sorted-inputs.js'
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
  InterpretationFailure,
  type DerivedInterpretation,
  type InterpretationEnvironment,
  type OrderKeyTuple,
} from './interpretation-program.js'
import type { ReducerSandbox } from './reducer-host.js'
import type { KernelOperationInput, KernelSettlementBatch } from './kernel.js'

const STD_INTERPRETATION_BYTES = utf8(standardProgramSource('chronolog/interpretation'))

export type InterpreterKind = 'chronological' | 'order-key' | 'append-only' | 'derive'

/** Immutable host environment supplied once when instantiating an `InterpreterStrategy`. */
export interface InterpreterHostConfig {
  readonly genesis: LogGenesis
  readonly logId: string
  readonly sandbox: ReducerSandbox
  readonly cas: ContentAddressedStore
  readonly blindHostMode: boolean
  readonly environment: InterpretationEnvironment
  readonly observations?: VerifiedObservationContext
  readonly verificationMaxFuel?: number
  readonly opIdHexOf: (input: KernelOperationInput) => string
  readonly visibilityOf: (input: KernelOperationInput) => 'public' | 'encrypted'
  readonly compareChronological: (a: KernelOperationInput, b: KernelOperationInput) => number
}

/** Per-pass mutable inputs passed to `InterpreterStrategy.plan()`. */
export interface InterpreterPassInput {
  readonly inputs: readonly KernelOperationInput[]
  readonly originalInputs: readonly KernelOperationInput[]
  readonly frontierOrderLength: number
  readonly frontierOpIds: ReadonlySet<string>
  readonly fixedInterpretationInputs: readonly KernelOperationInput[] | null
  readonly fixedPlan: () => Promise<DerivedInterpretation>
  readonly settlementBatches?: readonly KernelSettlementBatch[]
}

export interface InterpreterPlanResult {
  readonly selection?: readonly string[]
  readonly context: JsonValue
  readonly requirements: readonly string[]
}

/**
 * Self-contained plug-in interpreter strategy owning:
 * - CAS preparation (`prepare`),
 * - per-pass selection/keying (`plan`),
 * - ordered index maintenance (`order`, `dropPrefix`, `resetIndex`, `reset`), and
 * - partition context scoping (`contextFor`, `publicContextFor`).
 *
 * `TopicKernel` holds inputs, delegates ordering/context to this strategy, applies ops, and folds.
 */
export interface InterpreterStrategy {
  readonly kind: InterpreterKind
  readonly mode: InterpretationMode
  /** True when the strategy supports suffix-only folding and incremental checkpoints. */
  readonly foldable: boolean
  /** Structural stability guarantee under `executionEnvironment: 'on-log'`. */
  readonly stability: 'prefix' | 'membership'
  /** True when the empty-input interpretation description is known immediately at genesis. */
  readonly hasEmptyInitialDescription: boolean
  /** Ensure any required standard interpretation CAS module is stored once. */
  prepare(): Promise<void>
  /** Compute selection, context, and any missing-input requirements for this materialization pass. */
  plan(pass: InterpreterPassInput): Promise<InterpreterPlanResult>
  /** True when a fact was deterministically omitted (e.g., `orderKey === null` or per-fact failure). */
  isOmitted(opIdHex: string): boolean
  /** Order eligible entries using the strategy's own index or explicit selection sequence. */
  order(entries: readonly SortedInputEntry<KernelOperationInput>[], selection?: readonly string[]): KernelOperationInput[]
  /** Drop a folded prefix of length `k` from any incremental sorted index. */
  dropPrefix(k: number): void
  /** Reset only the sorted index (used during unfold without discarding pure per-fact caches). */
  resetIndex(): void
  /** Clear all strategy state when the kernel resets its logs. */
  reset(): void
  /** Project the executing interpretation context for an invocation in `partition` (`'public'` or group id). */
  contextFor(context: JsonValue, partition: string): JsonValue
  /** Project the public interpretation context for nested public control queries (undefined when unpartitioned). */
  publicContextFor(context: JsonValue): JsonValue | undefined
}

/** Fast native `(authorTimestampMs, author, opId)` strategy — zero VM overhead. */
export class ChronologicalStrategy implements InterpreterStrategy {
  readonly kind: InterpreterKind = 'chronological'
  readonly mode: InterpretationMode = 'order-key'
  readonly foldable = true
  readonly stability = 'prefix' as const
  readonly hasEmptyInitialDescription = true
  readonly #host: InterpreterHostConfig
  readonly #index: SortedInputIndex<KernelOperationInput>
  #prepared = false

  constructor(host: InterpreterHostConfig) {
    this.#host = host
    this.#index = new SortedInputIndex<KernelOperationInput>(host.compareChronological)
  }

  async prepare(): Promise<void> {
    if (this.#prepared) return
    await this.#host.cas.put(STD_INTERPRETATION_BYTES, [], 'public')
    this.#prepared = true
  }

  plan(_pass: InterpreterPassInput): Promise<InterpreterPlanResult> {
    return Promise.resolve({
      context: this.#host.environment.views ?? {},
      requirements: [],
    })
  }

  isOmitted(_opIdHex: string): boolean { return false }

  order(entries: readonly SortedInputEntry<KernelOperationInput>[]): KernelOperationInput[] {
    return this.#index.update(entries)
  }

  dropPrefix(k: number): void { this.#index.dropPrefix(k) }
  resetIndex(): void { this.#index.reset() }
  reset(): void { this.#index.reset() }
  contextFor(context: JsonValue, _partition: string): JsonValue { return context }
  publicContextFor(_context: JsonValue): JsonValue | undefined { return undefined }
}

/**
 * Per-fact pure `orderKey(fact, ctx)` strategy.
 * Memoizes each fact's canonical tuple (or `null` omit) by `opId` for O(1) incremental appends,
 * owns its own `SortedInputIndex`, and deterministically omits ONLY poison facts on
 * `InterpretationFailure('fact')` so a single adversarial write cannot stall the log.
 */
export class OrderKeyStrategy implements InterpreterStrategy {
  readonly kind: InterpreterKind = 'order-key'
  readonly mode: InterpretationMode = 'order-key'
  readonly foldable = true
  readonly stability: 'prefix' | 'membership'
  readonly hasEmptyInitialDescription = false
  readonly #host: InterpreterHostConfig
  readonly #keys = new Map<string, OrderKeyTuple | null>()
  readonly #index: SortedInputIndex<KernelOperationInput>

  constructor(host: InterpreterHostConfig) {
    this.#host = host
    this.stability = isPrefixStableInterpreter(host.genesis) ? 'prefix' : 'membership'
    this.#index = new SortedInputIndex<KernelOperationInput>((a, b) => this.#compare(a, b))
  }

  #compare(a: KernelOperationInput, b: KernelOperationInput): number {
    const ka = this.#keys.get(this.#host.opIdHexOf(a))
    const kb = this.#keys.get(this.#host.opIdHexOf(b))
    const aHas = ka !== undefined && ka !== null
    const bHas = kb !== undefined && kb !== null
    if (aHas && bHas) return compareOrderKey(ka, kb)
    // Partition keyed facts strictly before keyless facts so strict weak ordering always holds.
    if (aHas !== bHas) return aHas ? -1 : 1
    return this.#host.compareChronological(a, b)
  }

  prepare(): Promise<void> { return Promise.resolve() }

  async plan(pass: InterpreterPassInput): Promise<InterpreterPlanResult> {
    const h = this.#host
    for (const input of pass.inputs) {
      if (h.blindHostMode && h.genesis.privateLog && h.visibilityOf(input) !== 'public') continue
      const id = h.opIdHexOf(input)
      if (!this.#keys.has(id)) {
        try {
          const key = await deriveOrderKey({
            genesis: h.genesis,
            logId: h.logId,
            sandbox: h.sandbox,
            cas: h.cas,
            fact: input,
            ...(h.verificationMaxFuel === undefined ? {} : { verificationMaxFuel: h.verificationMaxFuel }),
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
      context: h.environment.views ?? {},
      requirements: [],
    }
  }

  isOmitted(opIdHex: string): boolean { return this.#keys.get(opIdHex) === null }

  order(entries: readonly SortedInputEntry<KernelOperationInput>[]): KernelOperationInput[] {
    return this.#index.update(entries)
  }

  dropPrefix(k: number): void { this.#index.dropPrefix(k) }
  resetIndex(): void { this.#index.reset() }
  reset(): void { this.#index.reset() }
  contextFor(context: JsonValue, _partition: string): JsonValue { return context }
  publicContextFor(_context: JsonValue): JsonValue | undefined { return undefined }
}

/**
 * Height-monotonic SMR `append-only` strategy (`settlementOrder` or custom `orderBatch(facts, ctx)`).
 * - Never advances a partition's settled height while any batch member (op or envelope) is missing.
 * - Deterministic per-batch failures (`InterpretationFailure('fact')`) fall back to canonical
 *   chronological order for that batch so one poison fact cannot stall consensus.
 * - Multi-partition live views merge committed batches deterministically by `(height, partition)`.
 */
export class AppendOnlyStrategy implements InterpreterStrategy {
  readonly kind: InterpreterKind = 'append-only'
  readonly mode: InterpretationMode = 'append-only'
  readonly foldable = true
  readonly stability = 'prefix' as const
  readonly hasEmptyInitialDescription = false
  readonly #host: InterpreterHostConfig
  readonly #usesStdModule: boolean
  readonly #standardFast: boolean
  readonly #settledBatches = new Map<string, { readonly partition: string; readonly height: number; readonly ids: readonly string[] }>()
  readonly #settledSet = new Set<string>()
  readonly #settledHeights = new Map<string, number>()
  #prepared = false

  constructor(host: InterpreterHostConfig) {
    this.#host = host
    this.#usesStdModule = usesStandardSettlementOrder(host.genesis)
    const fuel = interpretationBinding(host.genesis).fuel
    this.#standardFast = this.#usesStdModule && (fuel === undefined || fuel === 'inherit' || fuel.mode !== 'metered')
  }

  async prepare(): Promise<void> {
    if (this.#prepared || !this.#usesStdModule) return
    await this.#host.cas.put(STD_INTERPRETATION_BYTES, [], 'public')
    this.#prepared = true
  }

  isOmitted(_opIdHex: string): boolean { return false }

  order(entries: readonly SortedInputEntry<KernelOperationInput>[], selection?: readonly string[]): KernelOperationInput[] {
    if (selection === undefined) return entries.map(e => e.item).sort(this.#host.compareChronological)
    const pos = new Map(selection.map((id, idx) => [id, idx]))
    return [...entries].sort((a, b) => pos.get(a.id)! - pos.get(b.id)!).map(e => e.item)
  }

  dropPrefix(_k: number): void { /* append-only maintains height map */ }
  resetIndex(): void { /* stateless per-pass selection */ }

  reset(): void {
    this.#settledBatches.clear()
    this.#settledSet.clear()
    this.#settledHeights.clear()
  }

  contextFor(context: JsonValue, _partition: string): JsonValue { return context }
  publicContextFor(_context: JsonValue): JsonValue | undefined { return undefined }

  async plan(pass: InterpreterPassInput): Promise<InterpreterPlanResult> {
    const h = this.#host
    const byId = new Map<string, KernelOperationInput>()
    for (const input of pass.inputs) {
      if (h.blindHostMode && h.genesis.privateLog && h.visibilityOf(input) !== 'public') continue
      byId.set(h.opIdHexOf(input), input)
    }
    const missingDeps = new Set<string>()
    const batches = pass.settlementBatches
    if (batches !== undefined && batches.length > 0) {
      const byPartition = new Map<string, KernelSettlementBatch[]>()
      for (const batch of batches) {
        const partition = batch.partition ?? 'default'
        let list = byPartition.get(partition)
        if (list === undefined) { list = []; byPartition.set(partition, list) }
        list.push(batch)
      }
      for (const partition of [...byPartition.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
        const list = byPartition.get(partition)!
        list.sort((a, b) => a.height - b.height)
        let partitionHeight = this.#settledHeights.get(partition) ?? 0
        for (const batch of list) {
          if (batch.height <= partitionHeight) continue
          const batchMissing: string[] = []
          if (batch.missingIds !== undefined) {
            for (const m of batch.missingIds) batchMissing.push(m)
          }
          const fresh: KernelOperationInput[] = []
          for (const id of batch.opIds) {
            if (this.#settledSet.has(id) || pass.frontierOpIds.has(id)) continue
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
            orderedIds = [...fresh].sort(h.compareChronological).map(item => h.opIdHexOf(item))
          } else {
            try {
              orderedIds = await deriveAppendBatch({
                genesis: h.genesis,
                logId: h.logId,
                sandbox: h.sandbox,
                cas: h.cas,
                height: batch.height,
                facts: fresh,
                ...(h.verificationMaxFuel === undefined ? {} : { verificationMaxFuel: h.verificationMaxFuel }),
              })
            } catch (error) {
              if (error instanceof MissingDependencyError) throw error
              if (error instanceof InterpretationFailure && error.kind === 'fact') {
                orderedIds = [...fresh].sort(h.compareChronological).map(item => h.opIdHexOf(item))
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
          this.#settledBatches.set(`${partition}\0${batch.height}`, { partition, height: batch.height, ids: committed })
          partitionHeight = batch.height
          this.#settledHeights.set(partition, partitionHeight)
        }
      }
    }
    const settledPresent: string[] = []
    const inPrefix = new Set<string>()
    const orderedBatches = [...this.#settledBatches.values()].sort((a, b) =>
      a.height !== b.height ? a.height - b.height : (a.partition < b.partition ? -1 : a.partition > b.partition ? 1 : 0))
    for (const entry of orderedBatches) {
      for (const id of entry.ids) {
        if (byId.has(id) && !inPrefix.has(id)) { settledPresent.push(id); inPrefix.add(id) }
      }
    }
    const tail: KernelOperationInput[] = []
    for (const [id, item] of byId) if (!inPrefix.has(id)) tail.push(item)
    tail.sort(h.compareChronological)
    return {
      selection: [...settledPresent, ...tail.map(item => h.opIdHexOf(item))],
      context: h.environment.views ?? {},
      requirements: [...missingDeps].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
    }
  }
}

/** Full-cut retrospective `derive(input, ctx)` strategy (partitioned context on private logs). */
export class DeriveStrategy implements InterpreterStrategy {
  readonly kind: InterpreterKind = 'derive'
  readonly mode: InterpretationMode = 'derive'
  readonly foldable = false
  readonly stability = 'membership' as const
  readonly hasEmptyInitialDescription = false
  readonly #host: InterpreterHostConfig
  readonly #partitioned: boolean

  constructor(host: InterpreterHostConfig) {
    this.#host = host
    this.#partitioned = host.genesis.privateLog
  }

  prepare(): Promise<void> { return Promise.resolve() }
  isOmitted(_opIdHex: string): boolean { return false }

  order(entries: readonly SortedInputEntry<KernelOperationInput>[], selection?: readonly string[]): KernelOperationInput[] {
    if (selection === undefined) return entries.map(e => e.item).sort(this.#host.compareChronological)
    const pos = new Map(selection.map((id, idx) => [id, idx]))
    return [...entries].sort((a, b) => pos.get(a.id)! - pos.get(b.id)!).map(e => e.item)
  }

  dropPrefix(_k: number): void { /* non-foldable */ }
  resetIndex(): void { /* stateless */ }
  reset(): void { /* stateless */ }

  contextFor(context: JsonValue, partition: string): JsonValue {
    return this.#partitioned ? scopedInterpretationContext(context, partition) : context
  }

  publicContextFor(context: JsonValue): JsonValue | undefined {
    return this.#partitioned ? scopedInterpretationContext(context, 'public') : undefined
  }

  async plan(pass: InterpreterPassInput): Promise<InterpreterPlanResult> {
    const h = this.#host
    if (pass.frontierOrderLength > 0 && pass.fixedInterpretationInputs === null) {
      throw new Error('INTERPRETATION_COMPLETE_INPUTS_REQUIRED')
    }
    const derived = pass.fixedInterpretationInputs !== null
      ? await pass.fixedPlan()
      : await deriveInterpretation({
        genesis: h.genesis,
        logId: h.logId,
        sandbox: h.sandbox,
        cas: h.cas,
        publicOnly: h.blindHostMode,
        facts: h.blindHostMode && h.genesis.privateLog
          ? pass.originalInputs.filter(input => h.visibilityOf(input) === 'public')
          : pass.originalInputs,
        environment: h.environment,
        ...(h.verificationMaxFuel === undefined ? {} : { verificationMaxFuel: h.verificationMaxFuel }),
        ...(h.observations === undefined ? {} : { observations: h.observations }),
      })
    if (pass.fixedInterpretationInputs !== null) {
      const selected = new Set(derived.commands)
      const held = pass.frontierOpIds
      const incoming = new Set(pass.inputs.map(input => bytesToHex(input.opId)).filter(id => selected.has(id) && !held.has(id)))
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
export function createInterpreterStrategy(host: InterpreterHostConfig): InterpreterStrategy {
  if (canUseChronologicalIndex(host.genesis)) return new ChronologicalStrategy(host)
  const mode = interpretationMode(host.genesis)
  if (mode === 'order-key') return new OrderKeyStrategy(host)
  if (mode === 'append-only') return new AppendOnlyStrategy(host)
  return new DeriveStrategy(host)
}
