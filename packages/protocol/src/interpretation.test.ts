import { assertCanonicalCbor, DEFAULT_DECODE_LIMITS } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import {
  applicationEffectId, canonicalInterpretationBytes, cborToJson, INTERPRETATION_LIMITS, executionPlanId, interpretationCommitment, interpretationInputId,
  isVerifiedRevision, normalizeInterpretationInput, topicRevisionId, verifyReplayedRevision,
  type ExecutionPlan, type InterpretationInput,
} from './index.js'
import { ref, revision } from '../../../test/interpretation-fixtures.js'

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
    const request = { logId: ref(1), topic: 'application', partition: 'public' as const, author: 'alice', commandId: 'request-1' }
    expect(applicationEffectId(request, 'email')).toBe(applicationEffectId(request, 'email', 0))
    expect(applicationEffectId(request, 'email', 1)).not.toBe(applicationEffectId(request, 'email'))
    expect(applicationEffectId({ ...request, topic: 'other' }, 'email')).not.toBe(applicationEffectId(request, 'email'))
    expect(applicationEffectId({ ...request, partition: 'encrypted/default' }, 'email')).not.toBe(applicationEffectId(request, 'email'))
    expect(() => applicationEffectId({ ...request, partition: 'encrypted/' }, 'email')).toThrow('request-partition')
  })
})

describe('independent computation verification', () => {
  it('mints a local computation capability only after complete-revision equality', async () => {
    const value = revision()
    expect((await verifyReplayedRevision({ revision: value, trustAnchor: ref(10), inheritedAssumptions: [],
      derive: async () => revision({ outcomes: ref(55) }) })).kind).toBe('invalid')
    const result = await verifyReplayedRevision({ revision: value, trustAnchor: ref(10), inheritedAssumptions: ['certified-base'],
      derive: async () => value })
    expect(result.kind).toBe('verified')
    if (result.kind === 'verified') {
      expect(result.accepted.claims).toEqual(['execution', 'interpretation'])
      expect(isVerifiedRevision(result.accepted)).toBe(true)
      expect(isVerifiedRevision(structuredClone(result.accepted))).toBe(false)
      expect(Object.isFrozen(result.accepted.revision)).toBe(true)
      expect(result.accepted.assumptions).toEqual(['certified-base'])
    }
  })
})
