import { concatBytes, utf8 } from '@chronolog/canonical'
import { bytesToHex, hexToBytes } from './bytes.js'
import { isSigningPublicKeyHex, isSignatureHex, signMLDSA65, verifyMLDSA65Sync, type SigningPrivateKey } from './primitives.js'
import {
  assertDecisionStatement, assertInterpretationRef, assertTopicRevision, canonicalInterpretationBytes,
  decisionStatementId, interpretationCommitment, topicRevisionId,
  type DecisionProfile, type DecisionStatement, type RevisionClaim, type TopicRevision,
} from './interpretation.js'

export interface DecisionConfiguration {
  readonly format: 'chronolog-decision-configuration/v1'
  readonly logId: string
  readonly topic: string
  readonly profile: DecisionProfile
  /** Pinned actor/verifier package; its qualification is part of the receiver's trust policy. */
  readonly protocol: string
  readonly definition: string
  readonly epoch: string
  readonly members: readonly string[]
  readonly faults: number
  readonly closureQuorum: number | null
  /** Claims whose honest-signing obligations this precise configuration establishes. */
  readonly claims: readonly RevisionClaim[]
}

export type ProtocolStatementPhase = 'proposal' | 'prevote' | 'precommit' | 'execution-attestation' | 'closure' | 'readiness'
export interface DecisionSignature {
  readonly signer: string
  readonly phase: ProtocolStatementPhase
  readonly signature: string
}
export interface DecisionCertificate {
  readonly format: 'chronolog-decision-certificate/v1'
  readonly statement: DecisionStatement
  readonly signatures: readonly DecisionSignature[]
}

/**
 * Reader-owned trust context. expectedConfiguration is an authenticated or explicitly trusted
 * configuration commitment; never copy it from an unverified certificate.
 */
export interface DecisionTrustContext {
  readonly expectedConfiguration: string
  readonly configuration: DecisionConfiguration
  readonly trustAnchor: string
  readonly requiredClaims: readonly RevisionClaim[]
  readonly inheritedAssumptions: readonly string[]
  readonly maxSignatures?: number
}

export interface VerifiedRevision {
  readonly kind: 'chronolog-verified-revision/v1'
  readonly revision: TopicRevision
  readonly id: string
  readonly claims: readonly RevisionClaim[]
  readonly method: 'replay' | 'committee'
  readonly trustAnchor: string
  readonly assumptions: readonly string[]
  readonly statement: DecisionStatement | null
  readonly evidence: string
}
export type RevisionVerificationResult =
  | { readonly kind: 'verified'; readonly accepted: VerifiedRevision }
  | { readonly kind: 'invalid'; readonly reason: string }
  | { readonly kind: 'unsupported'; readonly reason: string }
  | { readonly kind: 'missing'; readonly requirements: readonly string[] }

const verified = new WeakSet<object>()
const claimNames = new Set<RevisionClaim>(['agreement', 'execution', 'interpretation', 'closure', 'governance', 'readiness'])
const phases = new Set<ProtocolStatementPhase>(['proposal', 'prevote', 'precommit', 'execution-attestation', 'closure', 'readiness'])

function freezeTree<T>(value: T): T {
  if (value !== null && typeof value === 'object') {
    for (const child of Object.values(value)) freezeTree(child)
    Object.freeze(value)
  }
  return value
}

function mint(value: Omit<VerifiedRevision, 'kind'>): VerifiedRevision {
  const result = freezeTree(structuredClone({ kind: 'chronolog-verified-revision/v1' as const, ...value }))
  verified.add(result)
  return result
}

/** Serialized flags or copies cannot recreate process-local verified authority. */
export function isVerifiedRevision(value: unknown): value is VerifiedRevision {
  return typeof value === 'object' && value !== null && verified.has(value)
}

export function assertDecisionConfiguration(config: DecisionConfiguration): void {
  canonicalInterpretationBytes(config)
  const keys = ['format', 'logId', 'topic', 'profile', 'protocol', 'definition', 'epoch', 'members', 'faults', 'closureQuorum', 'claims']
  if (config.format !== 'chronolog-decision-configuration/v1' ||
      Object.keys(config).length !== keys.length || Object.keys(config).some(key => !keys.includes(key))) throw new Error('CONFIGURATION_INVALID:format')
  for (const ref of [config.logId, config.protocol, config.definition, config.epoch]) assertInterpretationRef(ref)
  if (config.topic.length === 0 || config.topic.length > 256 || !Array.isArray(config.members) || config.members.length === 0 ||
      config.members.length > 4096 || config.members.some(key => !isSigningPublicKeyHex(key)) ||
      new Set(config.members).size !== config.members.length) throw new Error('CONFIGURATION_INVALID:members')
  if (!Number.isSafeInteger(config.faults) || config.faults < 0) throw new Error('CONFIGURATION_INVALID:faults')
  if (!Array.isArray(config.claims) || config.claims.length === 0 || config.claims.some((claim: RevisionClaim) => !claimNames.has(claim)) ||
      new Set(config.claims).size !== config.claims.length ||
      config.claims.some((claim, index) => index > 0 && config.claims[index - 1]! >= claim)) throw new Error('CONFIGURATION_INVALID:claims')
  if (config.profile === 'raft-cft') {
    if (config.members.length < 2 * config.faults + 1 || config.closureQuorum !== null) throw new Error('CONFIGURATION_INVALID:cft-budget')
  } else if (config.profile === 'tendermint-bft') {
    if (config.members.length !== 3 * config.faults + 1 || config.closureQuorum !== null) throw new Error('CONFIGURATION_INVALID:bft-budget')
  } else if (config.profile === 'certified-closure') {
    if (!Number.isSafeInteger(config.closureQuorum) || config.closureQuorum! <= config.faults ||
        config.closureQuorum! > config.members.length || config.claims.includes('agreement')) throw new Error('CONFIGURATION_INVALID:closure-quorum')
  } else throw new Error('CONFIGURATION_INVALID:profile')
}

/** Pin a reader-owned configuration without changing its consensus-significant member order. */
export function immutableDecisionConfiguration(config: DecisionConfiguration): DecisionConfiguration {
  assertDecisionConfiguration(config)
  return Object.freeze({ ...structuredClone(config), members: Object.freeze([...config.members]), claims: Object.freeze([...config.claims]) })
}

export function decisionConfigurationId(config: DecisionConfiguration): string {
  assertDecisionConfiguration(config)
  return interpretationCommitment('decision-configuration', config)
}

export function decisionQuorum(config: DecisionConfiguration): number {
  assertDecisionConfiguration(config)
  return config.profile === 'raft-cft' ? Math.floor(config.members.length / 2) + 1 :
    config.profile === 'tendermint-bft' ? 2 * config.faults + 1 : config.closureQuorum!
}

export function decisionCertificatePhase(statement: DecisionStatement): ProtocolStatementPhase {
  if (statement.claims.includes('readiness')) return 'readiness'
  return statement.profile === 'raft-cft' ? 'execution-attestation' : statement.profile === 'tendermint-bft' ? 'precommit' : 'closure'
}

/** Phase is signed: a proposal, prevote or replication acknowledgment cannot become a commit. */
export function decisionSigningBytes(statement: DecisionStatement, phase: ProtocolStatementPhase): Uint8Array {
  assertDecisionStatement(statement)
  if (!phases.has(phase)) throw new Error('DECISION_INVALID:phase')
  return concatBytes(utf8('chronolog/revision-attestation/v1'), Uint8Array.of(0), canonicalInterpretationBytes({ phase, statement }))
}

export async function signDecisionStatement(
  statement: DecisionStatement,
  key: SigningPrivateKey,
  phase: ProtocolStatementPhase = decisionCertificatePhase(statement),
): Promise<DecisionSignature> {
  const payload = decisionSigningBytes(statement, phase)
  const signer = bytesToHex(key.publicKey())
  return { signer, phase, signature: bytesToHex(await signMLDSA65(key, payload)) }
}

/**
 * Verifies portable statements under an exact receiver-pinned configuration.
 * These are execution attestations, not a consensus implementation. In particular:
 * - Raft signers attest only committed, executed entries under crash-only assumptions.
 * - BFT precommits attest a fully validated interpretation under the pinned protocol's locks.
 * - Closure signers establish only the named closure contract, never generic agreement.
 */
export function verifyDecisionCertificate(
  certificate: DecisionCertificate,
  revision: TopicRevision,
  trust: DecisionTrustContext,
): RevisionVerificationResult {
  try {
    assertInterpretationRef(trust.trustAnchor)
    assertInterpretationRef(trust.expectedConfiguration)
    const config = trust.configuration
    if (decisionConfigurationId(config) !== trust.expectedConfiguration) return { kind: 'invalid', reason: 'configuration-anchor-mismatch' }
    assertDecisionStatement(certificate.statement)
    assertTopicRevision(revision)
    if (certificate.format !== 'chronolog-decision-certificate/v1' ||
        Object.keys(certificate).length !== 3 || !Array.isArray(certificate.signatures)) return { kind: 'invalid', reason: 'certificate-format' }
    const maxSignatures = trust.maxSignatures ?? 256
    if (!Number.isSafeInteger(maxSignatures) || maxSignatures < 1 || maxSignatures > 4096) return { kind: 'unsupported', reason: 'signature-budget' }
    if (certificate.signatures.length > maxSignatures) return { kind: 'unsupported', reason: 'signature-budget' }
    const statement = certificate.statement
    if (statement.configuration !== trust.expectedConfiguration || statement.logId !== config.logId ||
        statement.topic !== config.topic || statement.profile !== config.profile || statement.epoch !== config.epoch) return { kind: 'invalid', reason: 'decision-context-mismatch' }
    if (revision.logId !== config.logId || revision.topic !== config.topic || revision.definition !== config.definition ||
        topicRevisionId(revision) !== statement.revision || revision.plan !== statement.plan || revision.completeState !== statement.completeState) return { kind: 'invalid', reason: 'revision-binding-mismatch' }
    if (statement.claims.some(claim => !config.claims.includes(claim))) return { kind: 'invalid', reason: 'unqualified-claim' }
    if (trust.requiredClaims.some(claim => !statement.claims.includes(claim))) return { kind: 'unsupported', reason: 'claim-coverage' }
    const seen = new Set<string>()
    const members = new Set(config.members)
    const phase = decisionCertificatePhase(statement)
    const message = decisionSigningBytes(statement, phase)
    for (const signature of certificate.signatures as readonly DecisionSignature[]) {
      if (Object.keys(signature).length !== 3 || !isSigningPublicKeyHex(signature.signer) || !isSignatureHex(signature.signature) ||
          signature.phase !== phase || seen.has(signature.signer) || !members.has(signature.signer)) return { kind: 'invalid', reason: 'signer-or-phase' }
      seen.add(signature.signer)
      if (!verifyMLDSA65Sync(hexToBytes(signature.signer), message, hexToBytes(signature.signature))) return { kind: 'invalid', reason: 'signature' }
    }
    if (seen.size < decisionQuorum(config)) return { kind: 'invalid', reason: 'insufficient-quorum' }
    const assumptions = [...new Set([...trust.inheritedAssumptions,
      config.profile === 'raft-cft' ? 'crash-only-committee' : config.profile === 'tendermint-bft' ? 'bounded-byzantine-committee' : 'configured-closure-authority',
      `protocol:${config.protocol}`,
    ])].sort()
    return { kind: 'verified', accepted: mint({
      revision, id: statement.revision, claims: statement.claims, method: 'committee', trustAnchor: trust.trustAnchor,
      assumptions, statement, evidence: interpretationCommitment('decision-certificate', certificate),
    }) }
  } catch { return { kind: 'invalid', reason: 'malformed-evidence' } }
}

export class InterpretationMissingError extends Error {
  constructor(readonly requirements: readonly string[]) { super('INTERPRETATION_MISSING'); this.name = 'InterpretationMissingError' }
}

/**
 * Receiver-controlled recomputation must derive the plan from the exact input and execute it.
 * The callback returns the same production revision format; no claimed serialized trust flag
 * or host cache is accepted in lieu of recomputation.
 */
export async function verifyReplayedRevision(options: {
  readonly revision: TopicRevision
  readonly trustAnchor: string
  readonly inheritedAssumptions: readonly string[]
  readonly derive: (input: string, definition: string) => Promise<TopicRevision>
}): Promise<RevisionVerificationResult> {
  try {
    assertTopicRevision(options.revision)
    assertInterpretationRef(options.trustAnchor)
    const expected = structuredClone(options.revision)
    const actual = await options.derive(expected.input, expected.definition)
    const id = topicRevisionId(expected)
    if (topicRevisionId(actual) !== id) return { kind: 'invalid', reason: 'replay-mismatch' }
    return { kind: 'verified', accepted: mint({
      revision: expected, id, claims: ['execution', 'interpretation'], method: 'replay',
      trustAnchor: options.trustAnchor, assumptions: [...options.inheritedAssumptions],
      statement: null, evidence: interpretationCommitment('replay', { revision: id, anchor: options.trustAnchor }),
    }) }
  } catch (error) {
    return error instanceof InterpretationMissingError ? { kind: 'missing', requirements: [...error.requirements] } :
      { kind: 'invalid', reason: 'replay-invalid' }
  }
}

export function verifiedDecisionIdentity(accepted: VerifiedRevision): string | null {
  if (!isVerifiedRevision(accepted)) throw new Error('REVISION_NOT_VERIFIED')
  return accepted.statement === null ? null : decisionStatementId(accepted.statement)
}
