import type { JsonValue } from './v2.js'
import { assertInterpretationRef, interpretationCommitment } from './interpretation.js'
import { isVerifiedRevision, type VerifiedRevision } from './revision-evidence.js'

/** Source is the stable application boundary preceding the accepted handoff proposal. */
export interface EpochHandoffProposal {
  readonly format: 'chronolog-epoch-handoff/v1'
  readonly logId: string
  readonly topic: string
  readonly fromConfiguration: string
  readonly toConfiguration: string
  readonly fromEpoch: string
  readonly toEpoch: string
  readonly sourceRevision: string
  readonly targetRevision: string
  readonly targetAnchor: string
  readonly migration: string
  readonly obligations: string
}
export interface VerifiedEpochHandoff {
  readonly kind: 'chronolog-verified-epoch-handoff/v1'
  readonly id: string
  readonly proposal: EpochHandoffProposal
  readonly proposedAt: string
  readonly activatedAt: string
  readonly readiness: string
  readonly inheritedAssumptions: readonly string[]
}
const verified = new WeakSet<object>()

export function epochHandoffTargetAnchor(proposal: Omit<EpochHandoffProposal, 'targetAnchor'>): string {
  return interpretationCommitment('epoch-target-anchor', proposal)
}

export function epochHandoffId(proposal: EpochHandoffProposal): string {
  const keys = ['format', 'logId', 'topic', 'fromConfiguration', 'toConfiguration', 'fromEpoch', 'toEpoch',
    'sourceRevision', 'targetRevision', 'targetAnchor', 'migration', 'obligations']
  if (proposal.format !== 'chronolog-epoch-handoff/v1' || Object.keys(proposal).length !== keys.length ||
      Object.keys(proposal).some(key => !keys.includes(key)) || proposal.topic.length === 0 || proposal.topic.length > 256) throw new Error('HANDOFF_INVALID')
  for (const [key, ref] of Object.entries(proposal)) if (key !== 'format' && key !== 'topic') assertInterpretationRef(ref)
  if (proposal.fromEpoch === proposal.toEpoch || proposal.fromConfiguration === proposal.toConfiguration) throw new Error('HANDOFF_REQUIRES_NEW_EPOCH')
  const { targetAnchor, ...target } = proposal
  if (epochHandoffTargetAnchor(target) !== targetAnchor) throw new Error('HANDOFF_TARGET_ANCHOR')
  return interpretationCommitment('epoch-handoff', proposal)
}

export function isVerifiedEpochHandoff(value: unknown): value is VerifiedEpochHandoff {
  return value !== null && typeof value === 'object' && verified.has(value)
}

function contextMatches(decision: VerifiedRevision, kind: string, proposal: EpochHandoffProposal): boolean {
  const context = decision.statement?.context
  if (context === null || typeof context !== 'object' || Array.isArray(context)) return false
  const fields = context as Readonly<Record<string, JsonValue>>
  return Object.keys(fields).length === 3 && fields.kind === kind &&
    fields.handoff === epochHandoffId(proposal) && fields.targetAnchor === proposal.targetAnchor
}

function oldDecision(decision: VerifiedRevision, proposal: EpochHandoffProposal): boolean {
  return isVerifiedRevision(decision) && decision.statement !== null &&
    decision.statement.logId === proposal.logId && decision.statement.topic === proposal.topic &&
    decision.statement.configuration === proposal.fromConfiguration && decision.statement.epoch === proposal.fromEpoch &&
    decision.claims.includes('governance') && decision.claims.includes('agreement')
}

/**
 * Readiness binds the predeclared target anchor. It never refers to the later activation
 * certificate, avoiding a hash cycle and withholding authority until predecessor activation.
 */
export function verifyEpochHandoff(options: {
  readonly proposal: EpochHandoffProposal
  readonly proposed: VerifiedRevision
  readonly ready: VerifiedRevision
  readonly activated: VerifiedRevision
}): { readonly kind: 'verified'; readonly handoff: VerifiedEpochHandoff } | { readonly kind: 'invalid'; readonly reason: string } {
  try {
    const { proposal, proposed, ready, activated } = options
    const id = epochHandoffId(proposal)
    if (!oldDecision(proposed, proposal) || !contextMatches(proposed, 'epoch-handoff', proposal) ||
        proposed.statement!.predecessor !== proposal.sourceRevision) return { kind: 'invalid', reason: 'unauthorized-proposal' }
    if (!isVerifiedRevision(ready) || ready.statement === null || !ready.claims.includes('readiness') ||
        ready.statement.configuration !== proposal.toConfiguration || ready.statement.epoch !== proposal.toEpoch ||
        ready.statement.logId !== proposal.logId || ready.statement.topic !== proposal.topic ||
        ready.id !== proposal.targetRevision || !contextMatches(ready, 'epoch-readiness', proposal)) return { kind: 'invalid', reason: 'readiness-context' }
    if (!oldDecision(activated, proposal) || !contextMatches(activated, 'epoch-activation', proposal) ||
        activated.statement!.predecessor !== proposed.id || activated.statement!.position !== proposed.statement!.position + 1) {
      return { kind: 'invalid', reason: 'unauthorized-activation' }
    }
    const capturedProposal = Object.freeze(structuredClone(proposal))
    const result: VerifiedEpochHandoff = Object.freeze({
      kind: 'chronolog-verified-epoch-handoff/v1', id, proposal: capturedProposal,
      proposedAt: proposed.id, activatedAt: activated.id, readiness: ready.evidence,
      inheritedAssumptions: Object.freeze([...new Set([...proposed.assumptions, ...ready.assumptions, ...activated.assumptions])].sort()),
    })
    verified.add(result)
    return { kind: 'verified', handoff: result }
  } catch { return { kind: 'invalid', reason: 'malformed-handoff' } }
}

export function verifyEpochHandoffCancellation(proposal: EpochHandoffProposal, proposed: VerifiedRevision, cancelled: VerifiedRevision): boolean {
  try {
    epochHandoffId(proposal)
    return oldDecision(proposed, proposal) && contextMatches(proposed, 'epoch-handoff', proposal) &&
      oldDecision(cancelled, proposal) && contextMatches(cancelled, 'epoch-cancellation', proposal) &&
      cancelled.statement!.predecessor === proposed.id && cancelled.statement!.position === proposed.statement!.position + 1
  } catch { return false }
}
