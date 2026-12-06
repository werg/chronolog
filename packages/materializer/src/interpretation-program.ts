import { invocationFuel } from './fuel-policy.js'
import { PRIVATE_INTERPRETATION_PROFILE } from './interpretation-context.js'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import {
  assertValidReducersConfig,
  executionPlanId,
  interpretationCommitment,
  interpretationInputId,
  INTERPRETATION_LIMITS,
  normalizeInterpretationInput,
  type ExecutionPlan,
  type InterpretationBinding,
  type InterpretationInput,
  type JsonValue,
  type LogGenesis,
} from '@chronolog/protocol'
import { computeCasHash, type ContentAddressedStore } from '@chronolog/records'
import type { KernelOperationInput } from './kernel.js'
import type { ReducerSandbox } from './reducer-host.js'
import type { VerifiedObservationContext } from './observation-context.js'
import { coreExecutionHandle, coreExecutionIntent } from './execution-state.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { STD_INTERPRETATION_SOURCE } from './std/interpretation.js'

export const CHRONOLOGICAL_INTERPRETATION: InterpretationBinding = Object.freeze({
  module: `cas:sha256-${computeCasHash(utf8(STD_INTERPRETATION_SOURCE))}`,
  export: 'chronological',
})

export interface InterpretationEnvironment {
  /** Immutable named dependency values. Their commitments enter the exact cut. */
  readonly views?: Readonly<Record<string, JsonValue>>
  /** Explicit proposal inputs, including a protocol-selected sequence when applicable. */
  readonly proposalContext?: JsonValue
  /** Private domains receive only their own explicitly declared dependencies in addition to public views. */
  readonly partitions?: Readonly<Record<string, { readonly views?: Readonly<Record<string, JsonValue>>; readonly proposalContext?: JsonValue }>>
}

/** An unresolved original fact prevents certifying this otherwise deterministic preview. */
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
    (binding.export === 'chronological' || binding.export === 'default') && binding.config === undefined
}

/** Explicit metered budgets are executed by the VM; the ordinary chronological index stays fast. */
export function canUseChronologicalIndex(genesis: LogGenesis): boolean {
  const fuel = interpretationBinding(genesis).fuel
  return usesChronologicalInterpretation(genesis) && (fuel === undefined || fuel === 'inherit' || fuel.mode !== 'metered')
}

/** A definition names the pinned interpreter and runtime as well as the effective genesis. */
export function kernelDefinitionId(genesis: LogGenesis, logId: string): string {
  return interpretationCommitment('kernel-definition', {
    logId, interpreter: interpretationBinding(genesis),
    ...(genesis.privateLog && !usesChronologicalInterpretation(genesis) ? { scope: PRIVATE_INTERPRETATION_PROFILE } : {}),
    runtime: assertValidReducersConfig(genesis.initialTopics.$reducers).runtime,
    limits: genesis.limits,
  })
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
  const inputId = interpretationInputId(input)
  const plan: ExecutionPlan = {
    format: 'chronolog-execution-plan/v1', interpretation: inputId, logId: options.logId,
    topic: input.topic, executionDefinition: definition, semanticBase: options.semanticBase,
    commands: options.commands, context: options.context, limits: options.genesis.limits as unknown as JsonValue,
  }
  return { input, inputId, plan, planId: executionPlanId(plan) }
}
