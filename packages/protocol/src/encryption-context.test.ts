import { describe, expect, it } from 'vitest'
import { assertCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, type CborMapKey, type CborValue } from '@chronolog/canonical'
import { decodeOperationCore, encodeOperationCore, operationIdDigest, type OperationCore } from './v2.js'

const encrypted: OperationCore = {
  version: 1, logId: new Uint8Array(32).fill(1), author: new Uint8Array(1952).fill(2),
  nonce: new Uint8Array(16).fill(3), authorTimestampMs: 1n, operationId: 'context',
  visibility: 'encrypted', encryptionContext: { group: 'default', epoch: 7 },
  updates: [{ topic: 'counter', input: { delta: 1 } }],
}

describe('immutable encrypted operation context', () => {
  it('commits the original group and epoch in the signed operation identity', () => {
    expect(decodeOperationCore(encodeOperationCore(encrypted))).toEqual(encrypted)
    expect(operationIdDigest(encrypted)).not.toEqual(operationIdDigest({ ...encrypted, encryptionContext: { group: 'default', epoch: 8 } }))
    expect(operationIdDigest(encrypted)).not.toEqual(operationIdDigest({ ...encrypted, encryptionContext: { group: 'aa'.repeat(32), epoch: 7 } }))
  })

  it('rejects old encrypted cores without context instead of inferring it from mutable envelopes', () => {
    const fields = assertCanonicalCbor(encodeOperationCore(encrypted), DEFAULT_DECODE_LIMITS) as Map<CborMapKey, CborValue>
    fields.delete(11n)
    expect(() => decodeOperationCore(encodeCanonicalCbor(fields))).toThrow('encryption context')
    const { encryptionContext: _context, ...missing } = encrypted
    expect(() => encodeOperationCore(missing)).toThrow('encryption context')
  })

  it('rejects encryption context on a public operation', () => {
    expect(() => encodeOperationCore({ ...encrypted, visibility: 'public' })).toThrow('encryption context')
  })
})
