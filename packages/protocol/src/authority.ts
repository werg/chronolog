import { bytesToHex } from '@chronolog/canonical'
import { canonicalJson, compareOperationOrder, genesisLogId, type JsonValue, type LogGenesis, type OperationCore } from './v2.js'
import { commandRequestKey, operationRequestIdentity, operationRequestIntent } from './interpretation.js'
import { AUTHORITY_PROGRAM_REF, AUTHORITY_INTERPRETATION_REF } from './authority-artifact.generated.js'
import { AUTHORITY_TOPIC, deriveAuthorityContext, normalizeAuthorityPolicy, validateAuthorityFact,
  type AuthorityCommand, type AuthorityInterpretationFact, type AuthorityView, type AuthorityPolicy } from './authority-model.js'
export * from './authority-model.js'
export { AUTHORITY_PROGRAM_REF, AUTHORITY_INTERPRETATION_REF } from './authority-artifact.generated.js'

const invalid = (): never => { throw new Error('AUTHORITY_PROFILE_INVALID') }
const object = (value: unknown): Record<string, unknown> | null =>
  value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null

/** Exact standard-source qualification. Absence is ordinary; a malformed claimed profile fails closed. */
export function authorityPolicyOf(genesis: LogGenesis): AuthorityPolicy | undefined {
  const reducers = object(genesis.initialTopics.$reducers), topics = object(reducers?.topics)
  const raw = topics?.[AUTHORITY_TOPIC]
  if (raw === undefined) return undefined
  const binding = object(raw), imports = object(reducers?.imports)
  if (!binding || typeof binding.module !== 'string') return invalid()
  const module = imports?.[binding.module] ?? binding.module
  const config = object(binding.config)
  const policy = normalizeAuthorityPolicy(config?.policy)
  const interpreter = genesis.interpretation
  if (module !== AUTHORITY_PROGRAM_REF || (binding.export !== undefined && binding.export !== 'authority' && binding.export !== 'default') ||
      binding.closedImports !== true || !config || Object.keys(config).length !== 1 ||
      !interpreter || (imports?.[interpreter.module] ?? interpreter.module) !== AUTHORITY_INTERPRETATION_REF ||
      interpreter.export !== 'authorityChronological' ||
      canonicalJson(interpreter.config ?? null) !== canonicalJson({ authority: policy } as unknown as JsonValue)) return invalid()
  const seals = object(genesis.initialTopics.$seals)
  if (object(seals?.reducers)?.[AUTHORITY_TOPIC] !== true) return invalid()
  return policy
}

function factOf(core: OperationCore, id: string): AuthorityInterpretationFact {
  return { id, logId: bytesToHex(core.logId), author: bytesToHex(core.author),
    requestKey: commandRequestKey(operationRequestIdentity(core)), intent: operationRequestIntent(core),
    visibility: core.visibility, updates: core.updates,
    ...(core.assumptions === undefined ? {} : { assumptions: core.assumptions }),
    ...(core.importedFrom === undefined ? {} : { importedFrom: core.importedFrom }),
    ...(core.historyInclusion === undefined ? {} : { historyInclusion: core.historyInclusion }),
    ...(core.attestation === undefined ? {} : { attestation: core.attestation }),
    ...(core.encryptionContext === undefined ? {} : { encryptionContext: core.encryptionContext }),
  }
}
export function validateAuthorityOperation(genesis: LogGenesis, core: OperationCore): AuthorityCommand {
  if (authorityPolicyOf(genesis) === undefined) return invalid()
  return validateAuthorityFact(bytesToHex(genesisLogId(genesis)), factOf(core, ''))
}

export interface AuthorityOperation { readonly core: OperationCore; readonly opId: Uint8Array }
/**
 * Codec/proof adapter for this exact standard profile. Production application execution derives
 * the same model inside the pinned VM; this helper does not install state or authorize a revision.
 * All supplied bodies and IDs must already be authenticated by ingress.
 */
export function replayAuthority(genesis: LogGenesis, inputs: readonly AuthorityOperation[]): {
  readonly view: AuthorityView
  readonly outcomes: ReadonlyMap<string, { readonly accepted: boolean; readonly code: string | null }>
} {
  const policy = authorityPolicyOf(genesis)
  if (!policy) return invalid()
  const operations = [...new Map(inputs.map(input => [bytesToHex(input.opId), input])).values()]
    .sort((a, b) => compareOperationOrder({ ...a.core, opId: a.opId }, { ...b.core, opId: b.opId }))
  const facts = operations.map(({ core, opId }) => factOf(core, bytesToHex(opId)))
  const result = deriveAuthorityContext({ source: bytesToHex(genesisLogId(genesis)), policy, facts, commands: facts.map(fact => fact.id) })
  return { view: result.view, outcomes: new Map(Object.entries(result.outcomes)) }
}

export { AUTHORITY_COMMAND_SCHEMA } from './authority-command-schema.js'
