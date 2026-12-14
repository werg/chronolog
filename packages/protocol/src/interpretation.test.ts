import { assertCanonicalCbor, DEFAULT_DECODE_LIMITS } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { applicationEffectId, canonicalInterpretationBytes, cborToJson, INTERPRETATION_LIMITS, interpretationCommitment } from './index.js'
import { ref } from '../../../test/interpretation-fixtures.js'

describe('interpretation commitments', () => {
  it('applies declared interpretation bounds consistently across JSON and CBOR', () => {
    let nested: unknown = 'leaf'
    for (let depth = 0; depth < 48; depth++) nested = { next: nested }
    const bytes = canonicalInterpretationBytes(nested)
    expect(cborToJson(assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS), INTERPRETATION_LIMITS)).toEqual(nested)
    expect(() => cborToJson(assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS))).toThrow('depth/node limits')
    for (let depth = 48; depth < 65; depth++) nested = { next: nested }
    expect(() => canonicalInterpretationBytes(nested)).toThrow()
  })
  it('domain-separates semantic objects and rejects malformed kinds and values', () => {
    expect(interpretationCommitment('input', {})).not.toBe(interpretationCommitment('plan', {}))
    expect(() => interpretationCommitment('Bad Kind', {})).toThrow('INTERPRETATION_INVALID:domain')
    expect(() => interpretationCommitment('input', { clock: NaN })).toThrow()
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
