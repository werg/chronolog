import { describe, expect, it } from 'vitest'
import {
  DOMAINS, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES,
  generateSigningKeyPair, signingDomainBytes, signDomain, signMLDSA65, utf8,
  verifyDomain, verifyMLDSA65, verifyMLDSA65Sync, clearMLDSA65Memo,
  isSigningPublicKeyHex, isSignatureHex, bytesToHex,
} from './index.js'

describe('ML-DSA-65 protocol signatures', () => {
  it('signs and verifies only under the exact domain and message', async () => {
    const pair = await generateSigningKeyPair()
    const payload = utf8('canonical protocol bytes')
    const signature = await signDomain(DOMAINS.transaction, payload, pair.privateKey)
    expect(pair.publicKeyBytes).toHaveLength(MLDSA65_PUBLIC_KEY_BYTES)
    expect(signature).toHaveLength(MLDSA65_SIGNATURE_BYTES)
    expect(verifyDomain(DOMAINS.transaction, payload, signature, pair.publicKeyBytes)).toBe(true)
    expect(verifyDomain(DOMAINS.materializedLog, payload, signature, pair.publicKeyBytes)).toBe(false)
    expect(verifyDomain(DOMAINS.transaction, utf8('changed'), signature, pair.publicKeyBytes)).toBe(false)
    // Hedged: fresh randomness every time
    expect(await signDomain(DOMAINS.transaction, payload, pair.privateKey)).not.toEqual(signature)
  })

  it('signs the domain, a zero byte, then the payload', async () => {
    expect(signingDomainBytes(DOMAINS.transaction, Uint8Array.of(9))).toEqual(Uint8Array.of(...utf8(DOMAINS.transaction), 0, 9))
  })

  it('rejects malformed, oversized and corrupted values identically in async and sync paths', async () => {
    const pair = await generateSigningKeyPair(), other = await generateSigningKeyPair()
    const message = utf8('authenticated bytes')
    const signature = await signMLDSA65(pair.privateKey, message)
    const changed = signature.slice(); changed[100]! ^= 1
    const cases: readonly [Uint8Array, Uint8Array, Uint8Array][] = [
      [pair.publicKeyBytes.subarray(1), message, signature],
      [new Uint8Array(MLDSA65_PUBLIC_KEY_BYTES + 1), message, signature],
      [new Uint8Array(32), message, new Uint8Array(64)],
      [pair.publicKeyBytes, message, signature.subarray(1)],
      [pair.publicKeyBytes, message, new Uint8Array(MLDSA65_SIGNATURE_BYTES + 1)],
      [pair.publicKeyBytes, message, changed],
      [other.publicKeyBytes, message, signature],
      [pair.publicKeyBytes, utf8('other'), signature],
    ]
    for (const [key, msg, sig] of cases) {
      clearMLDSA65Memo()
      expect(verifyMLDSA65Sync(key, msg, sig)).toBe(false)
      expect(await verifyMLDSA65(key, msg, sig)).toBe(false)
    }
    expect(isSigningPublicKeyHex(bytesToHex(pair.publicKeyBytes))).toBe(true)
    expect(isSigningPublicKeyHex(bytesToHex(pair.publicKeyBytes).toUpperCase())).toBe(false)
    expect(isSignatureHex(bytesToHex(signature))).toBe(true)
    expect(isSignatureHex('00'.repeat(64))).toBe(false)
  })
})
