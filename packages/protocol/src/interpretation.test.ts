import { assertCanonicalCbor, DEFAULT_DECODE_LIMITS } from '@chronolog/canonical'
import { beforeAll, describe, expect, it } from 'vitest'
import {
  applicationEffectId, canonicalInterpretationBytes, cborToJson, INTERPRETATION_LIMITS, decisionConfigurationId, decisionPositionId, executionPlanId, interpretationCommitment, interpretationInputId,
  isVerifiedRevision, normalizeInterpretationInput, signDecisionStatement, topicRevisionId, verifyDecisionCertificate, verifyReplayedRevision,
  type ExecutionPlan, type InterpretationInput, type SigningPrivateKey,
} from './index.js'
import { certificate, configuration, ref, revision, statement, testSigningKeys, trust } from '../../../test/interpretation-fixtures.js'

const input: InterpretationInput = {
  format: 'chronolog-interpretation-input/v1', logId: ref(1), topic: 'application', definition: ref(2),
  facts: [ref(10), ref(11)], imports: { authority: ref(20) }, baseline: null, proposalContext: {},
}
const plan: ExecutionPlan = {
  format: 'chronolog-execution-plan/v1', interpretation: interpretationInputId(input), logId: ref(1), topic: 'application',
  executionDefinition: ref(2), semanticBase: ref(30), commands: [ref(10), ref(11)], context: { authority: ref(20) }, limits: { fuel: 100 },
}

describe('exact interpretation identity', () => {
  it('canonicalizes sets without discarding sequence order or authority inputs', () => {
    expect(interpretationInputId({ ...input, facts: [ref(11), ref(10), ref(10)] })).toBe(interpretationInputId(input))
    expect(normalizeInterpretationInput(input).facts).toEqual([ref(10), ref(11)])
    expect(executionPlanId({ ...plan, commands: [...plan.commands].reverse() })).not.toBe(executionPlanId(plan))
    expect(executionPlanId({ ...plan, context: { authority: ref(21) } })).not.toBe(executionPlanId(plan))
    expect(interpretationInputId({ ...input, imports: { authority: ref(21) } })).not.toBe(interpretationInputId(input))
  })
  it('supports exact cuts over 100,000 facts without the small event-payload limit', () => {
    const facts = Array.from({ length: 100_001 }, (_, i) => ref(i))
    expect(interpretationInputId({ ...input, facts })).toMatch(/^[a-f0-9]{64}$/u)
  }, 20_000)
  it('applies declared interpretation bounds consistently across JSON and CBOR', () => {
    let nested: unknown = 'leaf'
    for (let depth = 0; depth < 48; depth++) nested = { next: nested }
    const bytes = canonicalInterpretationBytes(nested)
    expect(cborToJson(assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS), INTERPRETATION_LIMITS)).toEqual(nested)
    expect(() => cborToJson(assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS))).toThrow('depth/node limits')
    for (let depth = 48; depth < 65; depth++) nested = { next: nested }
    expect(() => canonicalInterpretationBytes(nested)).toThrow()
  })
  it('domain-separates semantic objects and rejects ambient lineage', () => {
    expect(interpretationCommitment('input', {})).not.toBe(interpretationCommitment('plan', {}))
    expect(() => topicRevisionId({ ...revision(), predecessor: ref(50) } as never)).toThrow()
    expect(() => executionPlanId({ ...plan, commands: [ref(10), ref(10)] })).toThrow()
    expect(() => interpretationInputId({ ...input, proposalContext: { clock: NaN } })).toThrow()
  })
  it('keeps effect identity stable independently of materializations and separates explicit generations', () => {
    const request = { logId: ref(1), topic: 'application', scope: 'public' as const, author: 'alice', commandId: 'request-1' }
    expect(applicationEffectId(request, 'email')).toBe(applicationEffectId(request, 'email', 0))
    expect(applicationEffectId(request, 'email', 1)).not.toBe(applicationEffectId(request, 'email'))
    expect(applicationEffectId({ ...request, topic: 'other' }, 'email')).not.toBe(applicationEffectId(request, 'email'))
    expect(applicationEffectId({ ...request, scope: 'encrypted/default' }, 'email')).not.toBe(applicationEffectId(request, 'email'))
    expect(() => applicationEffectId({ ...request, scope: 'encrypted/' }, 'email')).toThrow('request-scope')
  })
})

describe('portable revision attestation coverage', () => {
  let keys: readonly SigningPrivateKey[]
  beforeAll(async () => { keys = await testSigningKeys() })

  it('verifies quorum signatures over the complete result and preserves assumptions', async () => {
    const config = configuration(keys)
    const value = revision()
    const result = verifyDecisionCertificate(await certificate(keys.slice(0, 3), statement(config, value)), value, trust(config))
    expect(result.kind).toBe('verified')
    if (result.kind !== 'verified') return
    expect(result.accepted.assumptions).toContain('genesis-authority')
    expect(isVerifiedRevision(result.accepted)).toBe(true)
    expect(isVerifiedRevision(structuredClone(result.accepted))).toBe(false)
    expect(Object.isFrozen(result.accepted.revision)).toBe(true)
  })

  it('rejects duplicate signers, insufficient quorum, and context replay', async () => {
    const config = configuration(keys)
    const value = revision()
    const cert = await certificate(keys.slice(0, 3), statement(config, value))
    expect(verifyDecisionCertificate({ ...cert, signatures: [cert.signatures[0]!, cert.signatures[0]!, cert.signatures[1]!] }, value, trust(config))).toMatchObject({ kind: 'invalid', reason: 'signer-or-phase' })
    expect(verifyDecisionCertificate({ ...cert, signatures: cert.signatures.slice(0, 2) }, value, trust(config))).toMatchObject({ kind: 'invalid', reason: 'insufficient-quorum' })
    expect(verifyDecisionCertificate({ ...cert, statement: { ...cert.statement, epoch: ref(90) } }, value, trust(config))).toMatchObject({ kind: 'invalid', reason: 'decision-context-mismatch' })
    expect(verifyDecisionCertificate(cert, revision({ completeState: ref(91) }), trust(config))).toMatchObject({ kind: 'invalid', reason: 'revision-binding-mismatch' })
    expect(verifyDecisionCertificate(cert, value, { ...trust(config), expectedConfiguration: ref(99) })).toMatchObject({ kind: 'invalid', reason: 'configuration-anchor-mismatch' })
  })

  it('cannot promote prevotes, ordering-only signatures, or a foreign phase into execution acceptance', async () => {
    const config = configuration(keys)
    const value = revision()
    const full = statement(config, value)
    const prevotes = await Promise.all(keys.slice(0, 3).map(key => signDecisionStatement(full, key, 'prevote')))
    expect(verifyDecisionCertificate({ format: 'chronolog-decision-certificate/v1', statement: full, signatures: prevotes }, value, trust(config)).kind).toBe('invalid')
    const ordering = await certificate(keys.slice(0, 3), { ...full, claims: ['agreement'] })
    expect(verifyDecisionCertificate(ordering, value, trust(config))).toMatchObject({ kind: 'unsupported', reason: 'claim-coverage' })
    const relabeled = prevotes.map(sig => ({ ...sig, phase: 'precommit' as const }))
    expect(verifyDecisionCertificate({ format: 'chronolog-decision-certificate/v1', statement: full, signatures: relabeled }, value, trust(config))).toMatchObject({ kind: 'invalid', reason: 'signature' })
  })

  it('uses a fixed BFT budget and a crash-only majority for CFT execution attestations', async () => {
    expect(() => decisionConfigurationId(configuration(keys, { faults: 0 }))).toThrow('bft-budget')
    const config = configuration(keys.slice(0, 3), { profile: 'raft-cft' })
    const value = revision()
    const result = verifyDecisionCertificate(await certificate(keys.slice(0, 2), statement(config, value)), value, trust(config))
    expect(result.kind).toBe('verified')
    if (result.kind === 'verified') expect(result.accepted.assumptions).toContain('crash-only-committee')
  })

  it('keys conflicts by unique decision position regardless of cut, result, round, or conflicting config', () => {
    const config = configuration(keys)
    const a = statement(config, revision())
    const b = { ...a, round: 5, revision: ref(77), plan: ref(78), configuration: ref(79) }
    expect(decisionPositionId(a)).toBe(decisionPositionId(b))
  })

  it('mints replay authority only after complete-revision equality', async () => {
    const value = revision()
    expect((await verifyReplayedRevision({ revision: value, trustAnchor: ref(10), inheritedAssumptions: [],
      derive: async () => revision({ outcomes: ref(55) }) })).kind).toBe('invalid')
    const result = await verifyReplayedRevision({ revision: value, trustAnchor: ref(10), inheritedAssumptions: ['certified-base'],
      derive: async () => value })
    expect(result.kind).toBe('verified')
    if (result.kind === 'verified') expect(result.accepted.claims).toEqual(['execution', 'interpretation'])
  })
})
