import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { deriveEpochMailboxKeyPair, signMLDSA65Sync } from '@chronolog/crypto'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import type { AdmissionEvidence } from '@chronolog/authority'
import { keyExposureKey, keyExposureValues, signKeyExposure, verifiedKeyExposures, type KeyExposure } from '../../materializer/src/key-exposure.js'

const logId = '11'.repeat(32), group = '22'.repeat(32)
const recipient = { publicKey: '33'.repeat(1952), wrapKey: '66'.repeat(1184) }
const evidence = (value: KeyExposure) => value as unknown as AdmissionEvidence
const different = (hex: string) => (hex[0] === '0' ? '1' : '0') + hex.slice(1)

describe('independently authenticated key exposure', () => {
  it('canonicalizes independently randomized signatures for the same exposure regardless of delivery order', () => {
    const key=new Uint8Array(32).fill(71)
    const notices=Array.from({length:3},()=>signKeyExposure(logId,group,key,recipient))
    expect(new Set(notices.map(e=>e.data.signature)).size).toBe(3)
    const expected=[...notices].sort((a,b)=>a.data.signature<b.data.signature?-1:1)[0]!
    fc.assert(fc.property(fc.shuffledSubarray(notices,{minLength:3,maxLength:3}),order=>{
      expect(verifiedKeyExposures([...order,...order].map(evidence),logId)).toEqual([expected])
    }),{numRuns:12,seed:7101})
  })

  it('binds log, group, exact key commitment, verifier and recipient keys', () => {
    fc.assert(fc.property(fc.uint8Array({ minLength: 32, maxLength: 32 }), key => {
      const valid = signKeyExposure(logId, group, key, recipient)
      expect(verifiedKeyExposures([evidence(valid), evidence(valid)], logId)).toHaveLength(1)
      for (const field of ['logId', 'group', 'keyCommitment', 'mailboxVerifyKey'] as const) {
        const changed = { ...valid, payload: { ...valid.payload, [field]: different(valid.payload[field]) } }
        expect(verifiedKeyExposures([evidence(changed)], changed.payload.logId)).toEqual([])
      }
      for (const field of ['publicKey', 'wrapKey'] as const) {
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
      const changed = { ...valid, data: { signature: bytesToHex(signMLDSA65Sync(signer.seed, bytes)) } }
      expect(verifiedKeyExposures([evidence(changed)], logId)).toEqual([])
    } finally { signer.seed.fill(0) }
  })

  it('retains authenticated historical exposure when a removed recipient has no current wrapping key', () => {
    fc.assert(fc.property(fc.uint8Array({ minLength: 32, maxLength: 32 }), key => {
      const identityOnly={publicKey:recipient.publicKey}
      const valid=signKeyExposure(logId,group,key,identityOnly)
      const verified=verifiedKeyExposures([evidence(valid),evidence(valid)],logId)
      expect(verified).toHaveLength(1)
      const slot=keyExposureKey(group,valid.payload.keyCommitment,valid.payload.mailboxVerifyKey)
      expect(keyExposureValues(verified)[slot]).toEqual([identityOnly])
      // A later roster record cannot relabel an already signed exposure.
      const relabeled={...valid,payload:{...valid.payload,recipient}}
      expect(verifiedKeyExposures([evidence(relabeled)],logId)).toEqual([])
      const changed={...valid,payload:{...valid.payload,recipient:{publicKey:different(recipient.publicKey)}}}
      expect(verifiedKeyExposures([evidence(changed)],logId)).toEqual([])
    }), { numRuns: 20 })
  })

  it('cannot taint a different committed epoch; actual holders can declare potential disclosure', () => {
    const a = signKeyExposure(logId, group, new Uint8Array(32).fill(1), recipient)
    const b = signKeyExposure(logId, group, new Uint8Array(32).fill(2), recipient)
    const key = (v: KeyExposure) => keyExposureKey(v.payload.group, v.payload.keyCommitment, v.payload.mailboxVerifyKey)
    const other = keyExposureValues(verifiedKeyExposures([evidence(b)], logId))
    expect(other[key(a)]).toBeUndefined()
    expect(other[key(b)]).toEqual([recipient])
    // The signer need not have a current target role: possession proves possible exposure.
    const holder = signKeyExposure(logId, group, new Uint8Array(32).fill(1), { ...recipient, publicKey: '55'.repeat(1952) })
    expect(keyExposureValues(verifiedKeyExposures([evidence(a), evidence(holder)], logId))[key(a)]).toHaveLength(2)
  })

  it('rejects classical identities, wrapping keys, signatures and the removed second wrap identity', () => {
    const key = new Uint8Array(32).fill(3), valid = signKeyExposure(logId, group, key, recipient)
    for (const changed of [
      { ...valid, payload: { ...valid.payload, recipient: { ...recipient, publicKey: '33'.repeat(32) } } },
      { ...valid, payload: { ...valid.payload, recipient: { ...recipient, wrapKey: '44'.repeat(32) } } },
      { ...valid, payload: { ...valid.payload, recipient: { ...recipient, pqWrapKey: recipient.wrapKey } } },
      { ...valid, payload: { ...valid.payload, mailboxVerifyKey: '55'.repeat(32) } },
      { ...valid, data: { signature: '66'.repeat(64) } },
    ]) expect(verifiedKeyExposures([evidence(changed)], logId)).toEqual([])
    // A correctly authenticated receipt must still reject the classical recipient schema.
    for (const invalid of [
      { ...recipient, publicKey: '33'.repeat(32) },
      { ...recipient, wrapKey: '44'.repeat(32) },
      { ...recipient, pqWrapKey: recipient.wrapKey },
    ]) expect(() => signKeyExposure(logId, group, key, invalid)).toThrow('KEY_EXPOSURE_INVALID')
  })
})
