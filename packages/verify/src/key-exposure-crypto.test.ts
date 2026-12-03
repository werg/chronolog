import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { deriveEpochMailboxKeyPair, signEd25519Sync } from '@chronolog/crypto'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import type { AdmissionEvidence } from '@chronolog/authority'
import { keyExposureKey, keyExposureValues, signKeyExposure, verifiedKeyExposures, type KeyExposure } from '../../materializer/src/key-exposure.js'

const logId = '11'.repeat(32), group = '22'.repeat(32)
const recipient = { publicKey: '33'.repeat(32), wrapKey: '44'.repeat(32), pqWrapKey: '66'.repeat(1216) }
const evidence = (value: KeyExposure) => value as unknown as AdmissionEvidence
const different = (hex: string) => (hex[0] === '0' ? '1' : '0') + hex.slice(1)

describe('independently authenticated key exposure', () => {
  it('binds log, group, exact key commitment, verifier and recipient keys', () => {
    fc.assert(fc.property(fc.uint8Array({ minLength: 32, maxLength: 32 }), key => {
      const valid = signKeyExposure(logId, group, key, recipient)
      expect(verifiedKeyExposures([evidence(valid), evidence(valid)], logId)).toHaveLength(1)
      for (const field of ['logId', 'group', 'keyCommitment', 'mailboxVerifyKey'] as const) {
        const changed = { ...valid, payload: { ...valid.payload, [field]: different(valid.payload[field]) } }
        expect(verifiedKeyExposures([evidence(changed)], changed.payload.logId)).toEqual([])
      }
      for (const field of ['publicKey', 'wrapKey', 'pqWrapKey'] as const) {
        const changed = { ...valid, payload: { ...valid.payload, recipient: { ...recipient, [field]: different(recipient[field]) } } }
        expect(verifiedKeyExposures([evidence(changed)], logId)).toEqual([])
      }
      const changed = { ...valid, data: { signature: different(valid.data.signature) } }
      expect(verifiedKeyExposures([evidence(changed)], logId)).toEqual([])
    }), { numRuns: 20 })
  })

  it('refuses signatures from another protocol even with the same epoch mailbox key', () => {
    const key = new Uint8Array(32).fill(17), valid = signKeyExposure(logId, group, key, recipient)
    const signer = deriveEpochMailboxKeyPair(key)
    try {
      const bytes = utf8(canonicalJson(['chronolog-envelope/v1', valid.payload] as unknown as JsonValue))
      const changed = { ...valid, data: { signature: bytesToHex(signEd25519Sync(signer.seed, bytes)) } }
      expect(verifiedKeyExposures([evidence(changed)], logId)).toEqual([])
    } finally { signer.seed.fill(0) }
  })

  it('cannot taint a different committed epoch; actual holders can declare potential disclosure', () => {
    const a = signKeyExposure(logId, group, new Uint8Array(32).fill(1), recipient)
    const b = signKeyExposure(logId, group, new Uint8Array(32).fill(2), recipient)
    const key = (v: KeyExposure) => keyExposureKey(v.payload.group, v.payload.keyCommitment, v.payload.mailboxVerifyKey)
    const other = keyExposureValues(verifiedKeyExposures([evidence(b)], logId))
    expect(other[key(a)]).toBeUndefined()
    expect(other[key(b)]).toEqual([recipient])
    // The signer need not have a current target role: possession proves possible exposure.
    const holder = signKeyExposure(logId, group, new Uint8Array(32).fill(1), { ...recipient, publicKey: '55'.repeat(32) })
    expect(keyExposureValues(verifiedKeyExposures([evidence(a), evidence(holder)], logId))[key(a)]).toHaveLength(2)
  })
})
