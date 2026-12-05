import {
  assertInterpretationRef, canonicalJson, decisionPositionId, decisionStatementId, interpretationCommitment, isVerifiedEpochHandoff, isVerifiedRevision,
  topicRevisionId, type DecisionCertificate, type DecisionStatement, type JsonValue, type TopicRevision, type VerifiedEpochHandoff, type VerifiedRevision,
} from '@chronolog/protocol'
import type { BytesStore } from '@chronolog/records'
import { DecisionEvidenceStore } from './decision-evidence-store.js'

export interface AcceptedRevisionFrontier {
  readonly format: 'chronolog-accepted-frontier/v1'
  readonly revision: TopicRevision
  readonly id: string
  /** Identity of the accepted relation; one revision can be accepted at several positions. */
  readonly acceptance: string
  readonly adoption: { readonly kind: 'replay' | 'successor' | 'checkpoint'; readonly previous: string | null }
  /** Physical continuation root, atomically installed with authority; excluded from semantic identity. */
  readonly continuation?: string
  readonly trustAnchor: string
  readonly statement: DecisionStatement | null
  readonly agreement: boolean
  readonly evidence: readonly string[]
  readonly assumptions: readonly string[]
  readonly conflicts: readonly string[]
}
export type RevisionAdoptionResult =
  | { readonly kind: 'advanced' | 'known'; readonly frontier: AcceptedRevisionFrontier }
  | { readonly kind: 'stale'; readonly frontier: string | null }
  | { readonly kind: 'missing-predecessor'; readonly predecessor: string }
  | { readonly kind: 'unavailable'; readonly requirements: readonly string[] }
  | { readonly kind: 'unsupported'; readonly reason: string }
  | { readonly kind: 'conflict'; readonly evidence: readonly string[] }

export interface RevisionAdoptionOptions {
    /** The last observed acceptance identity, not merely its revision hash. */
    readonly expectedFrontier: string | null
    readonly accepted: VerifiedRevision
    /** Trusted state adapter checks every page/input required by the continuation contract. */
    readonly stateReady: (revision: TopicRevision) => Promise<
      { readonly kind: 'ready'; readonly continuation?: string } | { readonly kind: 'missing'; readonly requirements: readonly string[] }
    >
    readonly handoff?: VerifiedEpochHandoff

}

interface ResultBinding { readonly revision: string; readonly output: string; readonly evidence: string; readonly acceptance: string }
const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true })
const limits = { maxBytes: 64 * 1024 * 1024, maxNodes: 2_000_000, maxDepth: 64 }
function encode(value: unknown): Uint8Array { return encoder.encode(canonicalJson(value as JsonValue, limits)) }
function parse<T>(bytes: Uint8Array): T { return JSON.parse(decoder.decode(bytes)) as T }

export type RevisionFrontierReader = Pick<RevisionFrontierStore, 'read' | 'readRevision' | 'readAcceptance' | 'readPosition'>
/** Public native replicas expose inspection while their host owns verification and adoption. */
export function revisionFrontierReader(store: RevisionFrontierStore): RevisionFrontierReader {
  return Object.freeze({ read: store.read.bind(store), readRevision: store.readRevision.bind(store),
    readAcceptance: store.readAcceptance.bind(store), readPosition: store.readPosition.bind(store) })
}

/** Verification is immutable; only this fenced host operation advances local authority. */
export class RevisionFrontierStore {
  readonly #store: BytesStore
  readonly #logId: string
  readonly #topic: string
  readonly #prefix: string
  readonly #head: string

  constructor(store: BytesStore, scope: { readonly logId: string; readonly topic: string }) {
    if (store.conditionalBatch === undefined) throw new Error('REVISION_ATOMIC_STORE_REQUIRED')
    this.#store = store
    this.#logId = scope.logId
    this.#topic = scope.topic
    this.#prefix = `chronolog-revisions:${interpretationCommitment('frontier-scope', scope)}:`
    this.#head = `${this.#prefix}head`
  }

  async #read(): Promise<{ readonly bytes: Uint8Array | null; readonly frontier: AcceptedRevisionFrontier | null }> {
    const bytes = await this.#store.get(this.#head)
    if (bytes === null) return { bytes, frontier: null }
    const frontier = parse<AcceptedRevisionFrontier>(bytes)
    if (frontier.continuation !== undefined) assertInterpretationRef(frontier.continuation, 'continuation')
    if (frontier.format !== 'chronolog-accepted-frontier/v1' || topicRevisionId(frontier.revision) !== frontier.id ||
        frontier.revision.logId !== this.#logId || frontier.revision.topic !== this.#topic ||
        (frontier.agreement && frontier.statement === null) ||
        frontier.acceptance !== interpretationCommitment('accepted-frontier', { revision: frontier.id,
          statement: frontier.statement === null ? null : decisionStatementId(frontier.statement), trustAnchor: frontier.trustAnchor })) throw new Error('REVISION_FRONTIER_CORRUPT')
    return { bytes, frontier }
  }

  async read(): Promise<AcceptedRevisionFrontier | null> { return (await this.#read()).frontier }

  /** Most recent accepted representation of this computation; position ancestry uses readPosition. */
  async readRevision(id: string): Promise<AcceptedRevisionFrontier | null> {
    assertInterpretationRef(id)
    const bytes = await this.#store.get(`${this.#prefix}revision:${id}`)
    if (bytes === null) return null
    const frontier = parse<AcceptedRevisionFrontier>(bytes)
    if (frontier.id !== id || topicRevisionId(frontier.revision) !== id || frontier.revision.logId !== this.#logId || frontier.revision.topic !== this.#topic ||
        frontier.acceptance !== interpretationCommitment('accepted-frontier', { revision: id,
          statement: frontier.statement === null ? null : decisionStatementId(frontier.statement), trustAnchor: frontier.trustAnchor })) throw new Error('REVISION_FRONTIER_CORRUPT')
    if (frontier.continuation !== undefined) assertInterpretationRef(frontier.continuation, 'continuation')
    return frontier
  }

  /** Exact acceptance identity is preserved even when the same computation is selected again. */
  async readAcceptance(acceptance: string): Promise<AcceptedRevisionFrontier | null> {
    assertInterpretationRef(acceptance)
    const bytes = await this.#store.get(`${this.#prefix}acceptance:${acceptance}`)
    if (bytes === null) return null
    const frontier = parse<AcceptedRevisionFrontier>(bytes)
    if (frontier.acceptance !== acceptance || frontier.id !== topicRevisionId(frontier.revision) ||
        frontier.revision.logId !== this.#logId || frontier.revision.topic !== this.#topic ||
        acceptance !== interpretationCommitment('accepted-frontier', { revision: frontier.id,
          statement: frontier.statement === null ? null : decisionStatementId(frontier.statement), trustAnchor: frontier.trustAnchor })) throw new Error('REVISION_FRONTIER_CORRUPT')
    if (frontier.continuation !== undefined) assertInterpretationRef(frontier.continuation, 'continuation')
    return frontier
  }
  async readPosition(position: Pick<DecisionStatement, 'profile' | 'configuration' | 'epoch' | 'position'>): Promise<AcceptedRevisionFrontier | null> {
    const key = decisionPositionId({ ...position, logId: this.#logId, topic: this.#topic })
    const bytes = await this.#store.get(`${this.#prefix}position:${key}`)
    if (bytes === null) return null
    const binding = parse<ResultBinding>(bytes), frontier = await this.readAcceptance(binding.acceptance)
    if (frontier === null || frontier.id !== binding.revision || frontier.statement === null ||
        decisionPositionId(frontier.statement) !== key || frontier.statement.configuration !== position.configuration) throw new Error('REVISION_POSITION_CORRUPT')
    return frontier
  }

  adopt(options: RevisionAdoptionOptions): Promise<RevisionAdoptionResult> { return this.#adopt(options, false) }
  async adoptCheckpoint(options: Omit<RevisionAdoptionOptions, 'handoff'> & { readonly certificate: DecisionCertificate }): Promise<RevisionAdoptionResult> {
    if (!isVerifiedRevision(options.accepted) || interpretationCommitment('decision-certificate', options.certificate) !== options.accepted.evidence) throw new Error('REVISION_CHECKPOINT_EVIDENCE_BINDING')
    await new DecisionEvidenceStore(this.#store).retain(options.certificate)
    return this.#adopt(options, true)
  }
  async #adopt(options: RevisionAdoptionOptions, checkpoint: boolean): Promise<RevisionAdoptionResult> {
    const accepted = options.accepted
    if (!isVerifiedRevision(accepted)) throw new Error('REVISION_NOT_VERIFIED')
    if (accepted.revision.logId !== this.#logId || accepted.revision.topic !== this.#topic) throw new Error('REVISION_SCOPE_MISMATCH')
    if (!accepted.claims.includes('interpretation') || !accepted.claims.includes('execution')) return { kind: 'unsupported', reason: 'plan-validity-and-execution-required' }
    if (checkpoint && (accepted.statement === null || !accepted.claims.includes('agreement'))) return { kind: 'unsupported', reason: 'checkpoint-agreement-required' }
    const acceptance = interpretationCommitment('accepted-frontier', { revision: accepted.id,
      statement: accepted.statement === null ? null : decisionStatementId(accepted.statement), trustAnchor: accepted.trustAnchor })
    const current = await this.#read()
    if (current.frontier !== null && current.frontier.conflicts.length > 0) return { kind: 'conflict', evidence: current.frontier.conflicts }
    const statement = accepted.statement
    const output = interpretationCommitment('execution-result', {
      state: accepted.revision.completeState, outcomes: accepted.revision.outcomes, effects: accepted.revision.effectIntentions,
    })
    const executionKey = `${this.#prefix}execution:${accepted.revision.plan}`
    const executionBytes = await this.#store.get(executionKey)
    const previousExecution = executionBytes === null ? null : parse<ResultBinding>(executionBytes)
    const positionKey = statement !== null && accepted.claims.includes('agreement') ?
      `${this.#prefix}position:${decisionPositionId(statement)}` : null
    const positionBytes = positionKey === null ? null : await this.#store.get(positionKey)
    const previousPosition = positionBytes === null ? null : parse<ResultBinding>(positionBytes)
    const conflict = previousExecution !== null && previousExecution.output !== output ? { kind: 'execution', previous: previousExecution } :
      previousPosition !== null && previousPosition.revision !== accepted.id ? { kind: 'protocol', previous: previousPosition } : null
    if (conflict !== null) {
      const record = { kind: conflict.kind, first: conflict.previous, second: { revision: accepted.id, output, evidence: accepted.evidence } }
      const id = interpretationCommitment('revision-conflict', record)
      const changes = [{ key: `${this.#prefix}conflict:${id}`, value: encode(record) }]
      if (current.frontier !== null) changes.push({ key: this.#head, value: encode({ ...current.frontier, conflicts: [id] }) })
      if (!await this.#store.conditionalBatch!({ key: this.#head, expected: current.bytes }, changes, { durability: 'strict' })) {
        return { kind: 'stale', frontier: (await this.read())?.acceptance ?? null }
      }
      return { kind: 'conflict', evidence: [id] }
    }
    if (current.frontier?.acceptance === acceptance) {
      const evidence = [...new Set([...current.frontier.evidence, accepted.evidence])].sort()
      const assumptions = [...new Set([...current.frontier.assumptions, ...accepted.assumptions])].sort()
      if (evidence.length === current.frontier.evidence.length && assumptions.length === current.frontier.assumptions.length) {
        return { kind: 'known', frontier: current.frontier }
      }
      const enriched: AcceptedRevisionFrontier = { ...current.frontier, evidence, assumptions }
      if (!await this.#store.conditionalBatch!({ key: this.#head, expected: current.bytes }, [
        { key: this.#head, value: encode(enriched) },
        { key: `${this.#prefix}revision:${accepted.id}`, value: encode(enriched) },
        { key: `${this.#prefix}acceptance:${acceptance}`, value: encode(enriched) },
      ], { durability: 'strict' })) return { kind: 'stale', frontier: (await this.read())?.acceptance ?? null }
      return { kind: 'known', frontier: enriched }
    }
    if ((current.frontier?.acceptance ?? null) !== options.expectedFrontier) return { kind: 'stale', frontier: current.frontier?.acceptance ?? null }
    const handoff = options.handoff
    const changingEpoch = current.frontier?.agreement === true && current.frontier.statement !== null &&
      (statement === null || current.frontier.statement.epoch !== statement.epoch || current.frontier.statement.configuration !== statement.configuration)
    if (changingEpoch) {
      if (!isVerifiedEpochHandoff(handoff) || current.frontier?.id !== handoff.activatedAt ||
          handoff.proposal.targetRevision !== accepted.id || statement?.epoch !== handoff.proposal.toEpoch ||
          statement.configuration !== handoff.proposal.toConfiguration) return { kind: 'unsupported', reason: 'authenticated-epoch-handoff-required' }
    } else if (statement !== null && accepted.claims.includes('agreement')) {
      if (current.frontier?.agreement === true && current.frontier.statement !== null &&
          statement.position < current.frontier.statement.position) return { kind: 'stale', frontier: current.frontier.acceptance }
      if (!checkpoint && statement.predecessor !== (current.frontier?.id ?? null)) {
        return statement.predecessor === null ? { kind: 'stale', frontier: current.frontier?.acceptance ?? null } :
          { kind: 'missing-predecessor', predecessor: statement.predecessor }
      }
      if (current.frontier?.agreement === true && current.frontier.statement !== null &&
          (statement.position <= current.frontier.statement.position ||
            (!checkpoint && statement.profile === 'tendermint-bft' && statement.position !== current.frontier.statement.position + 1))) return { kind: 'unsupported', reason: 'non-successor-position' }
    } else if (current.frontier?.agreement === true && current.frontier.statement !== null) {
      return { kind: 'unsupported', reason: 'agreement-required' }
    }
    const readiness = await options.stateReady(accepted.revision)
    if (readiness.kind === 'missing') return { kind: 'unavailable', requirements: readiness.requirements }
    if (readiness.continuation !== undefined) assertInterpretationRef(readiness.continuation, 'continuation')
    const frontier: AcceptedRevisionFrontier = {
      format: 'chronolog-accepted-frontier/v1', revision: accepted.revision, id: accepted.id, acceptance,
      adoption: { kind: checkpoint ? 'checkpoint' : statement === null ? 'replay' : 'successor', previous: current.frontier?.acceptance ?? null }, trustAnchor: accepted.trustAnchor,
      statement, agreement: statement !== null && (accepted.claims.includes('agreement') || changingEpoch),
      evidence: [accepted.evidence],
      ...(readiness.continuation === undefined ? {} : { continuation: readiness.continuation }),
      assumptions: [...new Set([...(current.frontier?.assumptions ?? []), ...accepted.assumptions,
        ...(handoff === undefined ? [] : handoff.inheritedAssumptions)])].sort(),
      conflicts: [],
    }
    const binding: ResultBinding = { revision: accepted.id, output, evidence: accepted.evidence, acceptance }
    const mutations = [
      { key: this.#head, value: encode(frontier) },
      { key: `${this.#prefix}revision:${accepted.id}`, value: encode(frontier) },
      { key: `${this.#prefix}acceptance:${acceptance}`, value: encode(frontier) },
      { key: executionKey, value: encode(binding) },
    ]
    if (positionKey !== null) mutations.push({ key: positionKey, value: encode(binding) })
    if (!await this.#store.conditionalBatch!({ key: this.#head, expected: current.bytes }, mutations, { durability: 'strict' })) {
      return { kind: 'stale', frontier: (await this.read())?.acceptance ?? null }
    }
    return { kind: 'advanced', frontier }
  }
}
