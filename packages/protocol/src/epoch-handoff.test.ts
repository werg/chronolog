import { beforeAll, describe, expect, it } from 'vitest'
import {
  decisionConfigurationId, epochHandoffId, epochHandoffTargetAnchor, isVerifiedEpochHandoff, topicRevisionId, verifyEpochHandoff,
  verifyEpochHandoffCancellation, type EpochHandoffProposal, type SigningPrivateKey,
} from './index.js'
import { certify, configuration, ref, revision, testSigningKeys } from '../../../test/interpretation-fixtures.js'

describe('authenticated epoch handoff', () => {
  let keys: readonly SigningPrivateKey[]
  beforeAll(async () => { keys = await testSigningKeys() })

  async function example() {
    const old = configuration(keys)
    const next = configuration(keys, { epoch: ref(200), definition: ref(201), protocol: ref(202) })
    const target = revision({ definition: next.definition, input: ref(203), plan: ref(204), completeState: ref(205) })
    const base = {
      format: 'chronolog-epoch-handoff/v1' as const, logId: ref(1), topic: 'application',
      fromConfiguration: decisionConfigurationId(old), toConfiguration: decisionConfigurationId(next),
      fromEpoch: old.epoch, toEpoch: next.epoch, sourceRevision: ref(210), targetRevision: topicRevisionId(target),
      migration: ref(211), obligations: ref(212),
    }
    const proposal: EpochHandoffProposal = { ...base, targetAnchor: epochHandoffTargetAnchor(base) }
    const handoff = epochHandoffId(proposal)
    const proposed = await certify(keys.slice(0, 3), old, revision(), {
      predecessor: proposal.sourceRevision, position: 3, claims: ['agreement', 'governance', 'interpretation'],
      context: { kind: 'epoch-handoff', handoff, targetAnchor: proposal.targetAnchor },
    })
    const ready = await certify(keys.slice(0, 3), next, target, {
      claims: ['interpretation', 'readiness'], context: { kind: 'epoch-readiness', handoff, targetAnchor: proposal.targetAnchor },
    })
    const activated = await certify(keys.slice(0, 3), old, revision({ input: ref(220), plan: ref(221), completeState: ref(222) }), {
      predecessor: proposed.id, position: 4, claims: ['agreement', 'governance', 'interpretation'],
      context: { kind: 'epoch-activation', handoff, targetAnchor: proposal.targetAnchor },
    })
    return { old, next, proposal, proposed, ready, activated, handoff }
  }

  it('requires both successor readiness and outgoing terminal authority', async () => {
    const proof = await example()
    const result = verifyEpochHandoff(proof)
    expect(result.kind).toBe('verified')
    if (result.kind === 'verified') {
      expect(isVerifiedEpochHandoff(result.handoff)).toBe(true)
      expect(isVerifiedEpochHandoff(structuredClone(result.handoff))).toBe(false)
      expect(result.handoff.inheritedAssumptions).toContain('genesis-authority')
    }
    expect(verifyEpochHandoff({ ...proof, activated: proof.ready })).toMatchObject({ kind: 'invalid', reason: 'unauthorized-activation' })
    expect(verifyEpochHandoff({ ...proof, ready: structuredClone(proof.ready) }).kind).toBe('invalid')
  })

  it('rejects stale readiness, changed target commitments, and activation at the wrong predecessor', async () => {
    const proof = await example()
    const wrong = await certify(keys.slice(0, 3), proof.next, proof.ready.revision, {
      claims: ['interpretation', 'readiness'], context: { kind: 'epoch-readiness', handoff: ref(333), targetAnchor: proof.proposal.targetAnchor },
    })
    expect(verifyEpochHandoff({ ...proof, ready: wrong })).toMatchObject({ kind: 'invalid', reason: 'readiness-context' })
    expect(verifyEpochHandoff({ ...proof, proposal: { ...proof.proposal, obligations: ref(334) } }).kind).toBe('invalid')
    const reordered = await certify(keys.slice(0, 3), proof.old, proof.activated.revision, {
      predecessor: proof.proposal.sourceRevision, position: 4, claims: ['agreement', 'governance', 'interpretation'],
      context: { kind: 'epoch-activation', handoff: proof.handoff, targetAnchor: proof.proposal.targetAnchor },
    })
    expect(verifyEpochHandoff({ ...proof, activated: reordered })).toMatchObject({ kind: 'invalid', reason: 'unauthorized-activation' })
  })

  it('binds cancellation to outgoing authority and the exact outstanding proposal', async () => {
    const proof = await example()
    const cancelled = await certify(keys.slice(0, 3), proof.old, revision({ plan: ref(400), completeState: ref(401) }), {
      predecessor: proof.proposed.id, position: 4, claims: ['agreement', 'governance', 'interpretation'],
      context: { kind: 'epoch-cancellation', handoff: proof.handoff, targetAnchor: proof.proposal.targetAnchor },
    })
    expect(verifyEpochHandoffCancellation(proof.proposal, proof.proposed, cancelled)).toBe(true)
    expect(verifyEpochHandoff({ ...proof, activated: cancelled }).kind).toBe('invalid')
  })
})
