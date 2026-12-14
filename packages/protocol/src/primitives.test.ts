import { describe, expect, it } from 'vitest'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import {
  DOMAINS, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, SIGNING_CONTEXT,
  generateSigningKeyPair, exportSigningPrivateKey, signingDomainBytes,
  importSigningPrivateKey, importSigningPublicKey, destroySigningPrivateKey,
  signDomain, signMLDSA65, signMLDSA65Sync, signingPublicKey, utf8,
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
  })

  it('separates hashes for identical bytes in different structures', async () => {
    const payload = utf8('same')
    expect(signingDomainBytes(DOMAINS.materializedLog, payload)).not.toEqual(signingDomainBytes(DOMAINS.transaction, payload))
    expect(signingDomainBytes(DOMAINS.transaction, Uint8Array.of(9))).toEqual(Uint8Array.of(...utf8(DOMAINS.transaction), 0, 9))
  })

  it('imports exact Buffer views, captures seeds and returns copies', async () => {
    const pair = await generateSigningKeyPair()
    const view = (bytes: Uint8Array): Buffer => {
      const allocation = Buffer.alloc(bytes.length + 40, 0x5a)
      const selected = allocation.subarray(17, 17 + bytes.length)
      selected.set(bytes)
      return selected
    }
    const publicKeyBytes = view(pair.publicKeyBytes)
    const privateSeed = view(await exportSigningPrivateKey(pair.privateKey))
    const originalSeed = Uint8Array.from(privateSeed)
    const publicKey = await importSigningPublicKey(publicKeyBytes)
    const privateKey = await importSigningPrivateKey(privateSeed)
    privateSeed.fill(0)
    expect(await exportSigningPrivateKey(privateKey)).toEqual(originalSeed)
    const exported = await exportSigningPrivateKey(privateKey)
    exported.fill(0)
    expect(await exportSigningPrivateKey(privateKey)).toEqual(originalSeed)
    const payload = view(utf8('exact signing bytes'))
    const signature = view(await signDomain(DOMAINS.transaction, payload, privateKey))
    expect(verifyDomain(DOMAINS.transaction, payload, signature, publicKey)).toBe(true)
    signature[0]! ^= 1
    expect(verifyDomain(DOMAINS.transaction, payload, signature, publicKeyBytes)).toBe(false)
  })

  it('uses the FIPS external context and hedged signing', async () => {
    const pair = await generateSigningKeyPair()
    const msg = utf8('chronolog')
    const first = await signMLDSA65(pair.privateKey, msg)
    const second = await signMLDSA65(pair.privateKey, msg)
    expect(first).not.toEqual(second)
    expect(ml_dsa65.verify(first, msg, pair.publicKeyBytes, { context: utf8(SIGNING_CONTEXT) })).toBe(true)
    expect(ml_dsa65.verify(first, msg, pair.publicKeyBytes)).toBe(false)
    expect(ml_dsa65.verify(first, msg, pair.publicKeyBytes, { context: utf8('another protocol') })).toBe(false)
    const seed = await exportSigningPrivateKey(pair.privateKey)
    expect(verifyMLDSA65Sync(pair.publicKeyBytes, msg, signMLDSA65Sync(seed, msg))).toBe(true)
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

  it('enforces extraction policy and erases revoked key handles', async () => {
    const pair = await generateSigningKeyPair(false)
    await expect(exportSigningPrivateKey(pair.privateKey)).rejects.toThrow('not extractable')
    expect(signingPublicKey(pair.privateKey)).toEqual(pair.publicKeyBytes)
    destroySigningPrivateKey(pair.privateKey)
    await expect(signMLDSA65(pair.privateKey, utf8('after erase'))).rejects.toMatchObject({ code: 'INVALID_KEY' })
    await expect(importSigningPrivateKey(new Uint8Array(31))).rejects.toThrow('32 bytes')
    await expect(importSigningPublicKey(new Uint8Array(32))).rejects.toThrow('1952 bytes')
  })
})
