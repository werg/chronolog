import { invocationFuel } from './fuel-policy.js'
import { PRIVATE_INTERPRETATION_PROFILE } from './interpretation-context.js'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import {
  assertValidReducersConfig,
  commitNormalizedInterpretationInput,
  executionPlanId,
  interpretationCommitment,
  INTERPRETATION_LIMITS,
  normalizeInterpretationInput,
  type ExecutionPlan,
  type InterpretationBinding,
  type InterpretationInput,
  type InterpretationMode,
  type JsonValue,
  type LogGenesis,
} from '@chronolog/protocol'
import { computeCasHash, type ContentAddressedStore } from '@chronolog/records'
import type { KernelOperationInput } from './kernel.js'
import type { ReducerSandbox } from './reducer-host.js'
import type { VerifiedObservationContext } from './observation-context.js'
import { coreExecutionHandle, coreExecutionIntent } from './execution-state.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { standardProgramSource } from './std-modules.js'

export const CHRONOLOGICAL_INTERPRETATION: InterpretationBinding = Object.freeze({
  module: `cas:sha256-${computeCasHash(utf8(standardProgramSource('chronolog/interpretation')))}`,
  export: 'chronological',
})

export const SETTLEMENT_ORDER_INTERPRETATION: InterpretationBinding = Object.freeze({
  module: `cas:sha256-${computeCasHash(utf8(standardProgramSource('chronolog/interpretation')))}`,
  export: 'settlementOrder',
  mode: 'append-only',
})

export type SortKeyElement = number | bigint | string
export type OrderKeyTuple = readonly SortKeyElement[]

/** Canonical strict total-order comparator over `OrderKeyTuple` values (always tie-broken by trailing opId). */
export function compareOrderKey(a: OrderKeyTuple, b: OrderKeyTuple): number {
  const len = Math.min(a.length, b.length)
  for (let i = 0; i < len; i++) {
    const x = a[i]!, y = b[i]!
    if (x === y) continue
    const tx = typeof x === 'string' ? 1 : 0
    const ty = typeof y === 'string' ? 1 : 0
    if (tx !== ty) return tx - ty
    if (tx === 1) return (x as string) < (y as string) ? -1 : 1
    if (typeof x === 'bigint' || typeof y === 'bigint') {
      const bx = typeof x === 'bigint' ? x : BigInt(x)
      const by = typeof y === 'bigint' ? y : BigInt(y)
      if (bx !== by) return bx < by ? -1 : 1
    } else if (x !== y) {
      return x < y ? -1 : 1
    }
  }
  return a.length - b.length
}

export interface InterpretationEnvironment {
  /** Immutable named dependency values. Their commitments enter the exact cut. */
  readonly views?: Readonly<Record<string, JsonValue>>
  /** Explicit proposal inputs, including a protocol-selected sequence when applicable. */
  readonly proposalContext?: JsonValue
  /** Private domains receive only their own explicitly declared dependencies in addition to public views. */
  readonly partitions?: Readonly<Record<string, { readonly views?: Readonly<Record<string, JsonValue>>; readonly proposalContext?: JsonValue }>>
}

/** An unresolved original fact prevents certifying this otherwise deterministic preview. */
export type InterpretationFailureKind = 'fact' | 'host'

/**
 * Typed interpretation failure replacing fragile error-string matching:
 * - `'fact'`: deterministic per-fact/per-batch failure (e.g. bad output, rejection, per-fact fuel)
 *   that incremental modes can deterministically omit or fall back on without stalling the log.
 * - `'host'`: host capability refusal (e.g. unbounded fuel budget) that must propagate.
 * Missing dependencies continue to throw `MissingDependencyError`.
 */
export class InterpretationFailure extends Error {
  readonly kind: InterpretationFailureKind
  readonly code: string
  constructor(kind: InterpretationFailureKind, code: string, message = code) {
    super(message)
    this.name = 'InterpretationFailure'
    this.kind = kind
    this.code = code
  }
}

export interface DerivedInterpretation {
  readonly commands: readonly string[]
  readonly context: JsonValue
  readonly requirements: readonly string[]
}

export interface KernelInterpretation {
  readonly input: InterpretationInput
  readonly plan: ExecutionPlan
  readonly inputId: string
  readonly planId: string
}

export function interpretationBinding(genesis: LogGenesis): InterpretationBinding {
  return genesis.interpretation ?? CHRONOLOGICAL_INTERPRETATION
}

export function usesChronologicalInterpretation(genesis: LogGenesis): boolean {
  const binding = interpretationBinding(genesis)
  return binding.module === CHRONOLOGICAL_INTERPRETATION.module &&
    (binding.export === 'chronological' || binding.export === 'default') &&
    (binding.mode === undefined || binding.mode === 'order-key') &&
    binding.config === undefined
}

export function usesStandardSettlementOrder(genesis: LogGenesis): boolean {
  const binding = interpretationBinding(genesis)
  return binding.module === SETTLEMENT_ORDER_INTERPRETATION.module &&
    binding.export === 'settlementOrder' &&
    binding.mode === 'append-only' &&
    binding.config === undefined
}

/** Structural execution mode of a log's pinned interpreter. */
export function interpretationMode(genesis: LogGenesis): InterpretationMode {
  const binding = interpretationBinding(genesis)
  if (binding.mode !== undefined) return binding.mode
  if (canUseChronologicalIndex(genesis)) return 'order-key'
  return 'derive'
}

/** Explicit metered budgets are executed by the VM; the ordinary chronological index stays fast. */
export function canUseChronologicalIndex(genesis: LogGenesis): boolean {
  const fuel = interpretationBinding(genesis).fuel
  return usesChronologicalInterpretation(genesis) && (fuel === undefined || fuel === 'inherit' || fuel.mode !== 'metered')
}

/** True when the interpreter is structurally incremental (`order-key` or `append-only`) and supports suffix-only replay & folding. */
export function isIncrementalInterpreter(genesis: LogGenesis): boolean {
  const mode = interpretationMode(genesis)
  return mode === 'order-key' || mode === 'append-only'
}

/**
 * True when the interpreter's structural contract guarantees settled prefixes never rewrite:
 * - standard chronological order,
 * - `mode: 'order-key'` with kernel-prepended `primary: 'authorTimestampMs'`, or
 * - `mode: 'append-only'` (settlement-ordered SMR batches).
 */
export function isPrefixStableInterpreter(genesis: LogGenesis): boolean {
  if (usesChronologicalInterpretation(genesis)) return true
  const binding = interpretationBinding(genesis)
  if (binding.mode === 'order-key' && binding.primary === 'authorTimestampMs') return true
  if (binding.mode === 'append-only') return true
  return false
}

/** A definition names the pinned interpreter and runtime as well as the effective genesis. */
export function kernelDefinitionId(genesis: LogGenesis, logId: string): string {
  return interpretationCommitment('kernel-definition', {
    logId, interpreter: interpretationBinding(genesis),
    ...(genesis.privateLog && interpretationMode(genesis) === 'derive' ? { scope: PRIVATE_INTERPRETATION_PROFILE } : {}),
    runtime: assertValidReducersConfig(genesis.initialTopics.$reducers).runtime,
    limits: genesis.limits,
  })
}

async function canonicalFactRow(fact: KernelOperationInput, logId: string): Promise<JsonValue> {
  const id = bytesToHex(fact.opId)
  try { await fact.load?.() } catch { throw new MissingDependencyError(id, 'op', undefined, logId) }
  const core = fact.core
  return { id, version: core.version, logId: bytesToHex(core.logId), author: bytesToHex(core.author),
    authorTimestampMs: core.authorTimestampMs.toString(), commandId: core.operationId,
    nonce: bytesToHex(core.nonce), requestKey: coreExecutionHandle(core), intent: coreExecutionIntent(core),
    visibility: core.visibility, updates: core.updates as unknown as JsonValue,
    ...(core.assumptions === undefined ? {} : { assumptions: core.assumptions as unknown as JsonValue }),
    ...(core.historyInclusion === undefined ? {} : { historyInclusion: core.historyInclusion as unknown as JsonValue }),
    ...(core.encryptionContext === undefined ? {} : { encryptionContext: core.encryptionContext }),
    ...(core.attestation === undefined ? {} : { attestation: core.attestation as unknown as JsonValue }),
    ...(core.importedFrom === undefined ? {} : { importedFrom: {
      coreBytes: bytesToHex(core.importedFrom.coreBytes), signature: bytesToHex(core.importedFrom.signature),
    } }),
  }
}

/**
 * Pure per-fact key derivation for `mode: 'order-key'` interpreters.
 * Sees ONLY the single fact (never other facts, views, or observations), making it structurally non-retrospective.
 */
export async function deriveOrderKey(options: {
  readonly genesis: LogGenesis
  readonly logId: string
  readonly sandbox: ReducerSandbox
  readonly cas: ContentAddressedStore
  readonly fact: KernelOperationInput
  readonly verificationMaxFuel?: number
}): Promise<OrderKeyTuple | null> {
  const { genesis, logId, sandbox, cas, fact } = options
  const binding = interpretationBinding(genesis)
  const config = assertValidReducersConfig(genesis.initialTopics.$reducers)
  const id = bytesToHex(fact.opId)
  const row = await canonicalFactRow(fact, logId)
  const isPublic = !genesis.privateLog || fact.core.visibility === 'public'
  const result = await sandbox.invoke({
    executionEnvironment: genesis.executionEnvironment,
    imports: config.imports, builtins: config.runtime.builtins,
    moduleSpecifier: binding.module, exportName: binding.export, method: 'orderKey',
    logId, state: null, payload: row,
    topics: {}, executionState: null, publicOnly: isPublic,
    ...(binding.config === undefined ? {} : { config: binding.config }),
    cas, casPartition: isPublic ? 'public' : 'private', readOnly: true,
    maxMemoryBytes: genesis.limits.maxMemoryBytes,
    ...invocationFuel(config, binding, genesis.limits.maxFuel, 'interpretation', options.verificationMaxFuel),
  })
  if (!result.ok) throw new InterpretationFailure('fact', result.code, `INTERPRETATION_REJECTED:${result.code}`)
  if (result.value === null) return null
  if (!Array.isArray(result.value) || result.value.length === 0 || result.value.length > 8) {
    throw new InterpretationFailure('fact', 'INTERPRETATION_ORDER_KEY_INVALID')
  }
  const tuple: SortKeyElement[] = []
  if (binding.primary === 'authorTimestampMs') tuple.push(fact.core.authorTimestampMs)
  for (const el of result.value as unknown[]) {
    if (typeof el === 'number') {
      if (!Number.isSafeInteger(el)) throw new InterpretationFailure('fact', 'INTERPRETATION_ORDER_KEY_INVALID')
      tuple.push(el)
    } else if (typeof el === 'string') {
      if (el.length > 4096) throw new InterpretationFailure('fact', 'INTERPRETATION_ORDER_KEY_INVALID')
      tuple.push(el)
    } else {
      throw new InterpretationFailure('fact', 'INTERPRETATION_ORDER_KEY_INVALID')
    }
  }
  tuple.push(id)
  return tuple
}

/**
 * Pure per-batch ordering for `mode: 'append-only'` SMR interpreters.
 * Invoked ONLY on the newly committed height's batch; past heights are never re-evaluated.
 */
export async function deriveAppendBatch(options: {
  readonly genesis: LogGenesis
  readonly logId: string
  readonly sandbox: ReducerSandbox
  readonly cas: ContentAddressedStore
  readonly height: number
  readonly facts: readonly KernelOperationInput[]
  readonly verificationMaxFuel?: number
}): Promise<readonly string[]> {
  const { genesis, logId, sandbox, cas, facts } = options
  if (facts.length === 0) return []
  const binding = interpretationBinding(genesis)
  const config = assertValidReducersConfig(genesis.initialTopics.$reducers)
  const rows: JsonValue[] = []
  const known = new Set<string>()
  let allPublic = true
  for (const fact of facts) {
    const id = bytesToHex(fact.opId)
    if (known.has(id)) continue
    known.add(id)
    const row = await canonicalFactRow(fact, logId)
    if (genesis.privateLog && fact.core.visibility !== 'public') allPublic = false
    rows.push(row)
  }
  rows.sort((a, b) => (a as { id: string }).id < (b as { id: string }).id ? -1 : 1)
  const result = await sandbox.invoke({
    executionEnvironment: genesis.executionEnvironment,
    imports: config.imports, builtins: config.runtime.builtins,
    moduleSpecifier: binding.module, exportName: binding.export, method: 'orderBatch',
    logId, state: null, payload: rows,
    topics: {}, executionState: null, publicOnly: allPublic,
    ...(binding.config === undefined ? {} : { config: binding.config }),
    cas, casPartition: allPublic ? 'public' : 'private', readOnly: true,
    maxMemoryBytes: genesis.limits.maxMemoryBytes,
    ...invocationFuel(config, binding, genesis.limits.maxFuel, 'interpretation', options.verificationMaxFuel),
  })
  if (!result.ok) throw new InterpretationFailure('fact', result.code, `INTERPRETATION_REJECTED:${result.code}`)
  if (!Array.isArray(result.value) || result.value.length > known.size) {
    throw new InterpretationFailure('fact', 'INTERPRETATION_RESULT_INVALID')
  }
  const seen = new Set<string>()
  for (const id of result.value as unknown[]) {
    if (typeof id !== 'string' || !known.has(id) || seen.has(id)) {
      throw new InterpretationFailure('fact', 'INTERPRETATION_COMMAND_INVALID')
    }
    seen.add(id)
  }
  return result.value as string[]
}

/**
 * Derive a sequence and immutable context using the same metered sandbox as application code.
 * It has no application state or mutable host capabilities. The host checks every returned ID.
 */
async function deriveOneInterpretation(options: {
  readonly genesis: LogGenesis
  readonly logId: string
  readonly sandbox: ReducerSandbox
  readonly cas: ContentAddressedStore
  readonly facts: readonly KernelOperationInput[]
  readonly environment: InterpretationEnvironment
  readonly observations?: VerifiedObservationContext
  readonly publicOnly?: boolean
  readonly scope?: string
  readonly verificationMaxFuel?: number
}): Promise<DerivedInterpretation> {
  const { genesis, logId, sandbox, cas, facts, environment } = options
  const binding = interpretationBinding(genesis)
  const config = assertValidReducersConfig(genesis.initialTopics.$reducers)
  const rows: JsonValue[] = []
  const known = new Set<string>()
  for (const fact of facts) {
    const id = bytesToHex(fact.opId)
    if (known.has(id)) continue
    known.add(id)
    try { await fact.load?.() } catch { throw new MissingDependencyError(id, 'op', undefined, logId) }
    const core = fact.core
    rows.push({ id, version: core.version, logId: bytesToHex(core.logId), author: bytesToHex(core.author),
      authorTimestampMs: core.authorTimestampMs.toString(), commandId: core.operationId,
      nonce: bytesToHex(core.nonce), requestKey: coreExecutionHandle(core), intent: coreExecutionIntent(core),
      visibility: core.visibility, updates: core.updates as unknown as JsonValue,
      ...(core.assumptions === undefined ? {} : { assumptions: core.assumptions as unknown as JsonValue }),
      ...(core.historyInclusion === undefined ? {} : { historyInclusion: core.historyInclusion as unknown as JsonValue }),
      ...(core.encryptionContext === undefined ? {} : { encryptionContext: core.encryptionContext }),
      ...(core.attestation === undefined ? {} : { attestation: core.attestation as unknown as JsonValue }),
      ...(core.importedFrom === undefined ? {} : { importedFrom: {
        coreBytes: bytesToHex(core.importedFrom.coreBytes), signature: bytesToHex(core.importedFrom.signature),
      } }),
    })
  }
  // The program cannot inspect discovery order: its fact input is a canonical set.
  rows.sort((a, b) => (a as { id: string }).id < (b as { id: string }).id ? -1 : 1)
  const result = await sandbox.invoke({
    executionEnvironment: genesis.executionEnvironment,
    imports: config.imports, builtins: config.runtime.builtins,
    moduleSpecifier: binding.module, exportName: binding.export, method: 'derive',
    logId, state: null, payload: { facts: rows, views: environment.views ?? {},
      ...(options.scope === undefined ? {} : { scope: { logId, owner: 'application', partition: options.scope } }),
      observations: { values: options.observations?.values ?? {}, knowledge: options.observations?.knowledgeFor(logId) ?? {} },
      proposalContext: environment.proposalContext ?? null },
    topics: {}, executionState: null, publicOnly: options.scope === 'public',
    ...(binding.config === undefined ? {} : { config: binding.config }),
    cas, casPartition: options.scope === undefined || options.scope === 'public' ? 'public' : 'private', readOnly: true,
    maxMemoryBytes: genesis.limits.maxMemoryBytes,
    ...invocationFuel(config, binding, genesis.limits.maxFuel, 'interpretation', options.verificationMaxFuel),
  })
  if (!result.ok) throw new Error(`INTERPRETATION_REJECTED:${result.code}`)
  const value = result.value as { commands?: unknown; context?: JsonValue; requirements?: unknown } | null
  if (value === null || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(key => key !== 'commands' && key !== 'context' && key !== 'requirements') || !Object.hasOwn(value, 'context') ||
      !Array.isArray(value.commands) || value.commands.length > known.size) throw new Error('INTERPRETATION_RESULT_INVALID')
  const seen = new Set<string>()
  for (const id of value.commands as unknown[]) {
    if (typeof id !== 'string' || !known.has(id) || seen.has(id)) throw new Error('INTERPRETATION_COMMAND_INVALID')
    seen.add(id)
  }
  const requirements = value.requirements === undefined ? [] : value.requirements
  if (!Array.isArray(requirements) || requirements.length > INTERPRETATION_LIMITS.maxFacts) {
    throw new Error('INTERPRETATION_REQUIREMENT_INVALID')
  }
  let previous = ''
  for (const id of requirements as unknown[]) {
    if (typeof id !== 'string' || !/^[0-9a-f]{64}$/u.test(id) || id <= previous || known.has(id)) {
      throw new Error('INTERPRETATION_REQUIREMENT_INVALID')
    }
    previous = id
  }
  return { commands: value.commands as string[], context: value.context!, requirements: requirements as string[] }
}

/** One interpreter with explicit domain projection for private logs; the chronological kernel fast path is unchanged. */
export function deriveInterpretation(options: Omit<Parameters<typeof deriveOneInterpretation>[0], 'scope'>): Promise<DerivedInterpretation> {
  if (options.genesis.executionEnvironment === 'on-log') {
    const { observations: _observations, ...closed } = options
    options = { ...closed, environment: {} }
  }
  if (!options.genesis.privateLog || usesChronologicalInterpretation(options.genesis)) return deriveOneInterpretation(options)
  return import('./scoped-interpretation.js').then(({ deriveScopedInterpretation }) =>
    deriveScopedInterpretation({ ...options, derive: (facts, environment, cas, scope) =>
      deriveOneInterpretation({ ...options, facts, environment, cas, scope }) }))
}

/** Physical resumption checkpoints deliberately never enter this canonical semantic plan. */
export function describeKernelInterpretation(options: {
  readonly genesis: LogGenesis
  readonly logId: string
  readonly definition?: string
  readonly semanticBase: string
  readonly facts: readonly string[]
  readonly commands: readonly string[]
  readonly environment: InterpretationEnvironment
  readonly context: JsonValue
  readonly evidenceContext: string
  readonly visibility: JsonValue
}): KernelInterpretation {
  const definition = options.definition ?? kernelDefinitionId(options.genesis, options.logId)
  const imports: Record<string, string> = Object.create(null) as Record<string, string>
  for (const [name, value] of Object.entries(options.environment.views ?? {})) imports[name] = interpretationCommitment('dependency-view', value)
  if (options.environment.partitions !== undefined) imports['chronolog:partition-dependencies'] = interpretationCommitment('partition-dependencies', options.environment.partitions)
  imports['chronolog:evidence'] = options.evidenceContext
  imports['chronolog:visibility'] = interpretationCommitment('visibility', options.visibility)
  const input = normalizeInterpretationInput({
    format: 'chronolog-interpretation-input/v1', logId: options.logId, topic: 'application', definition,
    facts: options.facts, imports, baseline: options.semanticBase,
    proposalContext: options.environment.proposalContext ?? null,
  })
  const inputId = commitNormalizedInterpretationInput(input)
  const plan: ExecutionPlan = {
    format: 'chronolog-execution-plan/v1', interpretation: inputId, logId: options.logId,
    topic: input.topic, executionDefinition: definition, semanticBase: options.semanticBase,
    commands: options.commands, context: options.context, limits: options.genesis.limits as unknown as JsonValue,
  }
  return { input, inputId, plan, planId: executionPlanId(plan) }
}
