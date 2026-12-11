import { describe, expect, it } from 'vitest'
import { bytesToBase64Url } from './bytes.js'
import { cloneEventOrigin, type ChronologEventOrigin } from './events.js'
import { MLDSA65_PUBLIC_KEY_BYTES } from './primitives.js'

const signer = 'ab'.repeat(MLDSA65_PUBLIC_KEY_BYTES)
const digest = bytesToBase64Url(new Uint8Array(32).fill(7))
const origin: ChronologEventOrigin = {
  kind: 'chronolog', groupId: digest, authorId: signer, operationId: 'save-1',
  authorTimestampMs: '123', membershipRevision: digest, writerCapability: digest,
}

describe('ML-DSA-65 event origin identities', () => {
  it('retains the complete author and separate 32-byte scope digests', () => {
    expect(cloneEventOrigin(origin)).toEqual(origin)
    expect(cloneEventOrigin({ ...origin, writerCapability: null }).writerCapability).toBeNull()
  })

  it.each(['ab'.repeat(32), signer.slice(2), signer + '00', signer.toUpperCase(), 'zz' + signer.slice(2)])('rejects malformed or classical-sized author case %#', authorId => {
    expect(() => cloneEventOrigin({ ...origin, authorId })).toThrow('EVENT_ORIGIN_INVALID')
  })

  it('does not confuse signing keys with group or grant digests', () => {
    for (const field of ['groupId', 'membershipRevision', 'writerCapability'] as const) {
      expect(() => cloneEventOrigin({ ...origin, [field]: signer })).toThrow('EVENT_ORIGIN_INVALID')
    }
  })
})
