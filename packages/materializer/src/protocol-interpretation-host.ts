import {
  assertDecisionStatement, assertInterpretationRef, assertProtocolCheckpoint, assertProtocolInterpretationValue, decisionConfigurationId, decisionStatementId, immutableDecisionConfiguration,
  protocolInterpretationValue, topicRevisionId, verifyDecisionCertificate,
  type DecisionCertificate, type DecisionConfiguration, type DecisionStatement, type JsonValue,
  type ProtocolCheckpoint, type ProtocolInterpretationValue, type TopicRevision, type VerifiedRevision,
} from '@chronolog/protocol'
import type { BytesStore } from '@chronolog/records'
import {
  prepareInterpretationProposal, preparePublishedInterpretationProposal, restorePreparedInterpretation,
  type InterpretationKernelOptions, type InterpretationProposal, type InterpretationStorageBudget,
  type PreparedInterpretation, type PrepareInterpretationResult,
} from './interpretation-host.js'
import { DecisionEvidenceStore } from './decision-evidence-store.js'
import { RevisionFrontierStore, type AcceptedRevisionFrontier, type RevisionAdoptionResult } from './revision-adoption.js'

export type ProtocolInterpretationFailure = Exclude<PrepareInterpretationResult, { readonly kind: 'prepared' }>
export interface ProtocolInterpretationHostOptions {
  readonly store: BytesStore
  readonly kernel: InterpretationKernelOptions
  readonly configuration: DecisionConfiguration
  readonly trustAnchor: string
  readonly inheritedAssumptions?: readonly string[]
  readonly budget?: InterpretationStorageBudget
}
export type ProtocolInterpretationPublication = { readonly kind: 'published'; readonly value: ProtocolInterpretationValue; readonly revision: TopicRevision } | ProtocolInterpretationFailure
export const EXECUTED_INTERPRETATION_CLAIMS = ['agreement', 'execution', 'interpretation'] as const

function certificateValue(certificate: DecisionCertificate): ProtocolInterpretationValue | null {
  try {
    assertDecisionStatement(certificate.statement)
    const context = certificate.statement.context
    if (context === null || typeof context !== 'object' || Array.isArray(context)) return null
    const object = context as Readonly<Record<string, JsonValue>>
    if (Object.keys(object).length !== 2 || object.kind !== 'protocol-interpretation' || typeof object.proposal !== 'string') return null
    return protocolInterpretationValue(object.proposal, certificate.statement.revision, certificate.statement.predecessor)
  } catch { return null }
}

/** Shared execution/publication/acceptance service; consensus engines never implement an executor. */
export class ProtocolInterpretationHost {
  readonly #options: ProtocolInterpretationHostOptions
  readonly configuration: DecisionConfiguration
  readonly configurationId: string
  readonly frontier: RevisionFrontierStore
  readonly evidence: DecisionEvidenceStore
  constructor(options: ProtocolInterpretationHostOptions) {
    this.configuration = immutableDecisionConfiguration(options.configuration)
    this.configurationId = decisionConfigurationId(this.configuration)
    assertInterpretationRef(options.trustAnchor)
    this.#options = { ...options, configuration: this.configuration, inheritedAssumptions: Object.freeze([...options.inheritedAssumptions ?? []]) }
    this.evidence = new DecisionEvidenceStore(options.store)
    this.frontier = new RevisionFrontierStore(options.store, { logId: this.configuration.logId, topic: this.configuration.topic })
  }
  #binding(revision: TopicRevision): boolean {
    return revision.definition === this.configuration.definition && revision.logId === this.configuration.logId && revision.topic === this.configuration.topic
  }
  async prepare(root: string): Promise<PrepareInterpretationResult> {
    const result = await preparePublishedInterpretationProposal({ kernel: this.#options.kernel, root,
      ...(this.#options.budget === undefined ? {} : { budget: this.#options.budget }) })
    if (result.kind === 'prepared' && !this.#binding(result.candidate.revision)) {
      result.candidate.dispose(); return { kind: 'invalid', reason: 'proposal-configuration-binding' }
    }
    return result
  }
  async #extends(candidate: PreparedInterpretation, previous: { readonly proposal: string; readonly revision: string } | null): Promise<ProtocolInterpretationFailure | null> {
    if (previous === null) return null
    const base = await this.prepare(previous.proposal)
    if (base.kind !== 'prepared') return base
    try {
      if (topicRevisionId(base.candidate.revision) !== previous.revision) return { kind: 'invalid', reason: 'predecessor-commitment' }
      const facts = new Set(candidate.exportProposal().facts)
      return base.candidate.exportProposal().facts.every(fact => facts.has(fact)) ? null : { kind: 'invalid', reason: 'proposal-cut-regression' }
    } finally { base.candidate.dispose() }
  }
  /** Missing private content and unsupported execution retain their distinct suspended result. */
  async validate(value: ProtocolInterpretationValue, previous: { readonly proposal: string; readonly revision: string } | null): Promise<PrepareInterpretationResult> {
    try { assertProtocolInterpretationValue(value) } catch { return { kind: 'invalid', reason: 'proposal-value' } }
    if (value.predecessor !== (previous?.revision ?? null)) return { kind: 'invalid', reason: 'proposal-predecessor' }
    const result = await this.prepare(value.proposal)
    if (result.kind !== 'prepared') return result
    if (topicRevisionId(result.candidate.revision) !== value.revision) { result.candidate.dispose(); return { kind: 'invalid', reason: 'proposal-revision' } }
    const failure = await this.#extends(result.candidate, previous)
    if (failure !== null) { result.candidate.dispose(); return failure }
    return result
  }
  async publish(input: InterpretationProposal, previous: { readonly proposal: string; readonly revision: string } | null): Promise<ProtocolInterpretationPublication> {
    const result = await prepareInterpretationProposal({ kernel: this.#options.kernel, proposal: input,
      ...(this.#options.budget === undefined ? {} : { budget: this.#options.budget }) })
    if (result.kind !== 'prepared') return result
    try {
      if (!this.#binding(result.candidate.revision)) return { kind: 'invalid', reason: 'proposal-configuration-binding' }
      const failure = await this.#extends(result.candidate, previous)
      if (failure !== null) return failure
      const publication = await result.candidate.publishProposal()
      if (publication.kind !== 'published') return publication
      return { kind: 'published', value: protocolInterpretationValue(publication.root, topicRevisionId(publication.revision), previous?.revision ?? null), revision: publication.revision }
    } finally { result.candidate.dispose() }
  }
  statement(value: ProtocolInterpretationValue, revision: TopicRevision, position: number, round: number): DecisionStatement {
    assertProtocolInterpretationValue(value)
    if (!this.#binding(revision) || topicRevisionId(revision) !== value.revision) throw new Error('PROTOCOL_EXECUTION_BINDING')
    return { format: 'chronolog-decision/v1', logId: this.configuration.logId, topic: this.configuration.topic,
      profile: this.configuration.profile, configuration: this.configurationId, epoch: this.configuration.epoch,
      position, round, predecessor: value.predecessor, revision: value.revision, plan: revision.plan, completeState: revision.completeState,
      claims: EXECUTED_INTERPRETATION_CLAIMS, context: { kind: 'protocol-interpretation', proposal: value.proposal } }
  }
  async #certified(certificate: DecisionCertificate): Promise<{
    readonly kind: 'prepared'; readonly candidate: PreparedInterpretation; readonly accepted: VerifiedRevision; readonly value: ProtocolInterpretationValue
  } | ProtocolInterpretationFailure> {
    const value = certificateValue(certificate)
    if (value === null) return { kind: 'invalid', reason: 'certificate-proposal-context' }
    if (certificate.statement.configuration !== this.configurationId) return { kind: 'invalid', reason: 'certificate-configuration' }
    const prepared = await this.prepare(value.proposal)
    if (prepared.kind !== 'prepared') return prepared
    const verification = verifyDecisionCertificate(certificate, prepared.candidate.revision, { configuration: this.configuration,
      expectedConfiguration: this.configurationId, trustAnchor: this.#options.trustAnchor, requiredClaims: EXECUTED_INTERPRETATION_CLAIMS,
      inheritedAssumptions: [...this.#options.inheritedAssumptions ?? []] })
    if (verification.kind !== 'verified') { prepared.candidate.dispose(); return verification }
    return { ...prepared, accepted: verification.accepted, value }
  }
  async #containsAccepted(candidate: PreparedInterpretation, current: AcceptedRevisionFrontier | null): Promise<ProtocolInterpretationFailure | null> {
    if (current === null) return null
    if (current.continuation === undefined) return { kind: 'missing', requirements: ['continuation/' + current.id] }
    const base = await restorePreparedInterpretation({ kernel: this.#options.kernel, continuation: current.continuation, expected: current.revision,
      ...(this.#options.budget === undefined ? {} : { budget: this.#options.budget }) })
    if (base.kind !== 'prepared') return base
    try {
      const facts = new Set(candidate.exportProposal().facts)
      return base.candidate.exportProposal().facts.every(fact => facts.has(fact)) ? null : { kind: 'invalid', reason: 'proposal-cut-regression' }
    } finally { base.candidate.dispose() }
  }
  acceptCertificate(certificate: DecisionCertificate, expectedFrontier: string | null, onAccepted?: (accepted: VerifiedRevision) => Promise<void>): Promise<RevisionAdoptionResult | ProtocolInterpretationFailure> {
    return this.#accept(structuredClone(certificate), expectedFrontier, false, onAccepted)
  }
  async #accept(certificate: DecisionCertificate, expectedFrontier: string | null, checkpoint: boolean, onAccepted?: (accepted: VerifiedRevision) => Promise<void>): Promise<RevisionAdoptionResult | ProtocolInterpretationFailure> {
    const prepared = await this.#certified(certificate)
    if (prepared.kind !== 'prepared') return prepared
    try {
      const current = await this.frontier.read()
      const sameAcceptance = current !== null && current.id === prepared.accepted.id && current.statement !== null &&
        decisionStatementId(current.statement) === decisionStatementId(certificate.statement) && current.trustAnchor === prepared.accepted.trustAnchor
      if (!sameAcceptance) {
        if ((current?.acceptance ?? null) !== expectedFrontier) return { kind: 'stale', frontier: current?.acceptance ?? null }
        if (checkpoint && current?.agreement === true && (current.statement?.configuration !== this.configurationId || current.statement.epoch !== this.configuration.epoch)) return { kind: 'unsupported', reason: 'checkpoint-fixed-epoch-required' }
        if (!checkpoint && certificate.statement.predecessor !== (current?.id ?? null)) return certificate.statement.predecessor === null
          ? { kind: 'stale', frontier: current?.acceptance ?? null }
          : { kind: 'missing-predecessor', predecessor: certificate.statement.predecessor }
        const extension = await this.#containsAccepted(prepared.candidate, current)
        if (extension !== null) return extension
      }
      await this.evidence.retain(certificate)
      const options = { frontier: this.frontier, expectedFrontier, accepted: prepared.accepted }
      const adoption = checkpoint ? await prepared.candidate.adoptCheckpoint({ ...options, certificate }) : await prepared.candidate.adopt(options)
      if ((adoption.kind === 'advanced' || adoption.kind === 'known') && onAccepted !== undefined) await onAccepted(prepared.accepted)
      return adoption
    } finally { prepared.candidate.dispose() }
  }
  async verifyCheckpoint(input: ProtocolCheckpoint): Promise<{ readonly kind: 'verified'; readonly accepted: VerifiedRevision; readonly value: ProtocolInterpretationValue } | ProtocolInterpretationFailure> {
    const checkpoint = structuredClone(input)
    try { assertProtocolCheckpoint(checkpoint) } catch { return { kind: 'invalid', reason: 'checkpoint-format' } }
    const prepared = await this.#certified(checkpoint.certificate)
    if (prepared.kind !== 'prepared') return prepared
    try {
      if (prepared.value.id !== checkpoint.value.id) return { kind: 'invalid', reason: 'checkpoint-value-binding' }
      const current = await this.frontier.read(), statement = checkpoint.certificate.statement
      if (current?.agreement === true) {
        if (current.statement?.configuration !== this.configurationId || current.statement.epoch !== statement.epoch) return { kind: 'unsupported', reason: 'checkpoint-fixed-epoch-required' }
        if (statement.position < current.statement.position) {
          const known = await this.frontier.readPosition(statement)
          if (known?.id !== prepared.accepted.id || known.statement === null || decisionStatementId(known.statement) !== decisionStatementId(statement)) return { kind: 'invalid', reason: 'checkpoint-unrecognized-history' }
          return { kind: 'verified', accepted: prepared.accepted, value: prepared.value }
        }
      }
      const extension = await this.#containsAccepted(prepared.candidate, current)
      return extension ?? { kind: 'verified', accepted: prepared.accepted, value: prepared.value }
    } finally { prepared.candidate.dispose() }
  }
  async acceptCheckpoint(input: ProtocolCheckpoint, onAccepted?: (accepted: VerifiedRevision) => Promise<void>): Promise<RevisionAdoptionResult | ProtocolInterpretationFailure> {
    const checkpoint = structuredClone(input)
    try { assertProtocolCheckpoint(checkpoint) } catch { return { kind: 'invalid', reason: 'checkpoint-format' } }
    const expectedValue = certificateValue(checkpoint.certificate)
    if (expectedValue?.id !== checkpoint.value.id) return { kind: 'invalid', reason: 'checkpoint-value-binding' }
    const current = await this.frontier.read()
    if (current?.agreement === true && current.statement !== null && checkpoint.certificate.statement.position < current.statement.position) {
      const verification = await this.verifyCheckpoint(checkpoint)
      return verification.kind === 'verified' ? { kind: 'known', frontier: current } : verification
    }
    return this.#accept(checkpoint.certificate, current?.acceptance ?? null, true, onAccepted)
  }
  async exportCheckpoint(position?: number): Promise<{ readonly kind: 'checkpoint'; readonly checkpoint: ProtocolCheckpoint } | ProtocolInterpretationFailure> {
    const current = position === undefined ? await this.frontier.read() : await this.frontier.readPosition({ profile: this.configuration.profile,
      configuration: this.configurationId, epoch: this.configuration.epoch, position })
    if (current?.agreement !== true || current.statement === null) return { kind: 'unsupported', reason: 'accepted-agreement-required' }
    for (const id of current.evidence) {
      const certificate = await this.evidence.read(id)
      if (certificate === null || decisionStatementId(certificate.statement) !== decisionStatementId(current.statement)) continue
      const value = certificateValue(certificate)
      if (value === null) continue
      return { kind: 'checkpoint', checkpoint: { format: 'chronolog-protocol-checkpoint/v1', value, certificate } }
    }
    return { kind: 'missing', requirements: current.evidence.map(id => 'decision-evidence/' + id) }
  }
  async query(topic: string, input: JsonValue = null): Promise<{ readonly acceptance: string; readonly revision: string; readonly value: JsonValue }> {
    const frontier = await this.frontier.read()
    if (frontier?.continuation === undefined) throw new Error('PROTOCOL_ACCEPTED_STATE_MISSING')
    const result = await restorePreparedInterpretation({ kernel: this.#options.kernel, continuation: frontier.continuation, expected: frontier.revision,
      ...(this.#options.budget === undefined ? {} : { budget: this.#options.budget }) })
    if (result.kind !== 'prepared') throw new Error('PROTOCOL_ACCEPTED_STATE_' + result.kind.toUpperCase())
    try { return { acceptance: frontier.acceptance, revision: frontier.id, value: await result.candidate.query(topic, input) } }
    finally { result.candidate.dispose() }
  }
}
