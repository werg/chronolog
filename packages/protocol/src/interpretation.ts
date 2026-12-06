import { encodeCanonicalCbor, hashDomainSync } from '@chronolog/canonical'
import { bytesToHex } from './bytes.js'
import { canonicalJson, encodeOperationCore, isKeyGroupId, jsonToCbor, type JsonValue, type OperationCore, type OperationVisibility } from './v2.js'

/** One versioned semantic vocabulary, independent of discovery order and host caches. */
export interface InterpretationInput {
  readonly format: 'chronolog-interpretation-input/v1'
  readonly logId: string
  readonly topic: string
  readonly definition: string
  readonly facts: readonly string[]
  readonly imports: Readonly<Record<string, string>>
  readonly baseline: string | null
  readonly proposalContext: JsonValue
}

export interface ExecutionPlan {
  readonly format: 'chronolog-execution-plan/v1'
  readonly interpretation: string
  readonly logId: string
  readonly topic: string
  readonly executionDefinition: string
  readonly semanticBase: string
  readonly commands: readonly string[]
  readonly context: JsonValue
  readonly limits: JsonValue
}

/** Protocol ancestry belongs to an acceptance record, never to this computation identity. */
export interface TopicRevision {
  readonly format: 'chronolog-topic-revision/v1'
  readonly logId: string
  readonly topic: string
  readonly definition: string
  readonly input: string
  readonly plan: string
  readonly completeState: string
  readonly outcomes: string
  readonly effectIntentions: string
  readonly visibility: JsonValue
}

export const INTERPRETATION_LIMITS = Object.freeze({
  maxFacts: 262_144,
  maxImports: 4096,
  maxBytes: 64 * 1024 * 1024,
  maxNodes: 2_000_000,
  maxDepth: 64,
})

const REF = /^[0-9a-f]{64}$/u

export function assertInterpretationRef(value: unknown, label = 'reference'): asserts value is string {
  if (typeof value !== 'string' || !REF.test(value)) throw new Error(`INTERPRETATION_INVALID:${label}`)
}

function topic(value: unknown): asserts value is string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 256 || value.includes('\0')) {
    throw new Error('INTERPRETATION_INVALID:topic')
  }
}

function exactKeys(value: object, keys: readonly string[]): void {
  if (Object.keys(value).length !== keys.length || Object.keys(value).some(key => !keys.includes(key))) {
    throw new Error('INTERPRETATION_INVALID:fields')
  }
}

function refs(value: readonly string[], label: string): void {
  if (!Array.isArray(value) || value.length > INTERPRETATION_LIMITS.maxFacts) throw new Error(`INTERPRETATION_INVALID:${label}`)
  for (const ref of value) assertInterpretationRef(ref, label)
}

/** The larger bounds are deliberate: an exact cut can contain hundreds of thousands of facts. */
export function canonicalInterpretationBytes(value: unknown): Uint8Array {
  canonicalJson(value as JsonValue, INTERPRETATION_LIMITS)
  return encodeCanonicalCbor(jsonToCbor(value as JsonValue, INTERPRETATION_LIMITS))
}

/** Domain-bound commitment for an explicitly typed semantic object. */
export function interpretationCommitment(kind: string, value: unknown): string {
  if (!/^[a-z][a-z0-9/-]{0,127}$/u.test(kind)) throw new Error('INTERPRETATION_INVALID:domain')
  return bytesToHex(hashDomainSync('interpretation', canonicalInterpretationBytes({ kind, value })))
}

/** Commit a value whose fields and nested JSON payloads were already validated against `INTERPRETATION_LIMITS`. */
function commitValidated(kind: string, value: JsonValue): string {
  return bytesToHex(hashDomainSync('interpretation', encodeCanonicalCbor(jsonToCbor({ kind, value }, INTERPRETATION_LIMITS))))
}

function dedupeSortedRefs(values: readonly string[]): string[] {
  let ordered = true
  for (let i = 1; i < values.length; i++) {
    if (values[i]! <= values[i - 1]!) { ordered = false; break }
  }
  return ordered ? values.slice() : [...new Set(values)].sort()
}

export function normalizeInterpretationInput(input: InterpretationInput): InterpretationInput {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) canonicalInterpretationBytes(input)
  exactKeys(input, ['format', 'logId', 'topic', 'definition', 'facts', 'imports', 'baseline', 'proposalContext'])
  if (input.format !== 'chronolog-interpretation-input/v1') throw new Error('INTERPRETATION_INVALID:input-format')
  assertInterpretationRef(input.logId, 'logId')
  topic(input.topic)
  assertInterpretationRef(input.definition, 'definition')
  refs(input.facts, 'facts')
  if (input.baseline !== null) assertInterpretationRef(input.baseline, 'baseline')
  if (input.imports === null || typeof input.imports !== 'object' || Array.isArray(input.imports) ||
      Object.keys(input.imports).length > INTERPRETATION_LIMITS.maxImports) throw new Error('INTERPRETATION_INVALID:imports')
  canonicalJson(input.proposalContext, INTERPRETATION_LIMITS)
  const imports: Record<string, string> = Object.create(null) as Record<string, string>
  for (const [name, ref] of Object.entries(input.imports).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) {
    if (name.length === 0 || name.length > 256) throw new Error('INTERPRETATION_INVALID:import-name')
    assertInterpretationRef(ref, 'import')
    imports[name] = ref
  }
  return {
    ...input,
    facts: dedupeSortedRefs(input.facts),
    imports,
    proposalContext: structuredClone(input.proposalContext),
  }
}

/** Commit an `InterpretationInput` already returned by `normalizeInterpretationInput` without re-normalizing or re-sorting. */
export function commitNormalizedInterpretationInput(normalized: InterpretationInput): string {
  return commitValidated('input', normalized as unknown as JsonValue)
}

export function interpretationInputId(input: InterpretationInput): string {
  return commitNormalizedInterpretationInput(normalizeInterpretationInput(input))
}

export function assertExecutionPlan(plan: ExecutionPlan): void {
  if (plan === null || typeof plan !== 'object' || Array.isArray(plan)) canonicalInterpretationBytes(plan)
  exactKeys(plan, ['format', 'interpretation', 'logId', 'topic', 'executionDefinition', 'semanticBase', 'commands', 'context', 'limits'])
  if (plan.format !== 'chronolog-execution-plan/v1') throw new Error('INTERPRETATION_INVALID:plan-format')
  for (const ref of [plan.interpretation, plan.logId, plan.executionDefinition, plan.semanticBase]) assertInterpretationRef(ref)
  topic(plan.topic)
  refs(plan.commands, 'commands')
  if (new Set(plan.commands).size !== plan.commands.length) throw new Error('INTERPRETATION_INVALID:duplicate-command')
  canonicalJson(plan.context, INTERPRETATION_LIMITS)
  canonicalJson(plan.limits, INTERPRETATION_LIMITS)
}

export function executionPlanId(plan: ExecutionPlan): string {
  assertExecutionPlan(plan)
  return commitValidated('plan', plan as unknown as JsonValue)
}

export function assertTopicRevision(revision: TopicRevision): void {
  canonicalInterpretationBytes(revision)
  exactKeys(revision, ['format', 'logId', 'topic', 'definition', 'input', 'plan', 'completeState', 'outcomes', 'effectIntentions', 'visibility'])
  if (revision.format !== 'chronolog-topic-revision/v1') throw new Error('INTERPRETATION_INVALID:revision-format')
  for (const ref of [revision.logId, revision.definition, revision.input, revision.plan, revision.completeState, revision.outcomes, revision.effectIntentions]) {
    assertInterpretationRef(ref)
  }
  topic(revision.topic)
}

export function topicRevisionId(revision: TopicRevision): string {
  assertTopicRevision(revision)
  return interpretationCommitment('revision', revision)
}

export type RevisionClaim = 'execution' | 'interpretation'

/** Immutable privacy domain inside an application's atomic owner. */
export type RequestPartition = 'public' | `encrypted/${string}`

export function requestPartition(visibility: OperationVisibility, group?: string): RequestPartition {
  if (visibility === 'public' && group === undefined) return 'public'
  if (visibility !== 'encrypted' || !isKeyGroupId(group)) throw new Error('INTERPRETATION_INVALID:request-partition')
  return `encrypted/${group}`
}

export interface CommandRequestIdentity {
  readonly logId: string
  readonly topic: string
  readonly partition: RequestPartition
  readonly author: string
  readonly commandId: string
}

/** Request identity is shared by receipts, retry lookup and application effect IDs. */
export function operationRequestIdentity(core: OperationCore): CommandRequestIdentity {
  return { logId: bytesToHex(core.logId), topic: 'application',
    partition: requestPartition(core.visibility, core.encryptionContext?.group),
    author: bytesToHex(core.author), commandId: core.operationId }
}

/** Re-signing/repacking a request does not change its canonical application intent. */
export function operationRequestIntent(core: OperationCore): string {
  return interpretationCommitment('command-intent', bytesToHex(encodeOperationCore({ ...core, nonce: new Uint8Array(16) })))
}

export function commandRequestKey(request: CommandRequestIdentity): string {
  if (request === null || typeof request !== 'object' || Array.isArray(request) || Object.keys(request).length !== 5 ||
      ['logId', 'topic', 'partition', 'author', 'commandId'].some(key =>
        typeof (request as unknown as Record<string, unknown>)[key] !== 'string')) throw new Error('INTERPRETATION_INVALID:request')
  assertInterpretationRef(request.logId)
  topic(request.topic)
  if (request.partition !== 'public' && (request.partition.slice(0, 10) !== 'encrypted/' ||
      requestPartition('encrypted', request.partition.slice(10)) !== request.partition)) throw new Error('INTERPRETATION_INVALID:request-partition')
  if (request.author.length === 0 || request.author.length > 8192 || request.commandId.length === 0 || request.commandId.length > 512) throw new Error('INTERPRETATION_INVALID:request')
  return interpretationCommitment('request', request)
}

/** A new materialization never silently creates another external delivery identity. */
export function applicationEffectId(request: CommandRequestIdentity, slot: string, generation = 0): string {
  if (typeof slot !== 'string' || slot.length === 0 || slot.length > 256 || !Number.isSafeInteger(generation) || generation < 0) throw new Error('INTERPRETATION_INVALID:effect')
  return interpretationCommitment('effect', { request: commandRequestKey(request), slot, generation })
}
