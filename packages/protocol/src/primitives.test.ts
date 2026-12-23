import { describe, expect, it } from 'vitest'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { perfCounters, sha256Sync } from '@chronolog/canonical'
import { acceptMLDSA65Receipts, collectMLDSA65Receipts } from './primitives.js'
import {
  DOMAINS, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, SIGNING_CONTEXT,
  generateSigningKeyPair, exportSigningPrivateKey, signingDomainBytes,
  mldsa65PublicKeyFromSeedSync, importSigningPrivateKey, importSigningPublicKey, destroySigningPrivateKey,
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

  it('gives a remembered verdict only for the same key, message and signature, though the first 48 bytes agree', async () => {
    const pair = await generateSigningKeyPair(), other = await generateSigningKeyPair()
    const checks = () => perfCounters()['mldsa65.verify'] ?? 0
    const run = (key: Uint8Array, msg: Uint8Array, sig: Uint8Array) => { const before = checks(); return [verifyMLDSA65Sync(key, msg, sig), checks() - before] }
    for (const message of [utf8('short'), new Uint8Array(5000).fill(7)]) {
      clearMLDSA65Memo()
      const key = Uint8Array.from(pair.publicKeyBytes), signature = await signMLDSA65(pair.privateKey, message)
      expect(run(key, message, signature)).toEqual([true, 1])
      expect(run(key, message, signature)).toEqual([true, 0])
      const tail = signature.slice(); tail[3308]! ^= 1
      const early = signature.slice(); early[48]! ^= 1
      const altered = message.slice(); altered[altered.length - 1]! ^= 1
      const nearKey = key.slice(); nearKey[1951]! ^= 1
      const near: readonly [Uint8Array, Uint8Array, Uint8Array][] = [
        [key, message, tail], [key, message, early], [key, altered, signature], [key, message.slice(1), signature], [key, sha256Sync(message), signature],
        [other.publicKeyBytes, message, signature], [nearKey, message, signature],
      ]
      for (const [k, m, s] of near) {
        expect(run(k, m, s)).toEqual([false, 1])
        expect(run(k, m, s)).toEqual([false, 0])
        // Nor does the refusal push the accepted one out, or answer for it
        expect(run(key, message, signature)).toEqual([true, 0])
      }
      // Refused first: the honest signature is checked for itself, and then remembered
      clearMLDSA65Memo()
      expect(run(key, message, tail)).toEqual([false, 1])
      expect(run(key, message, tail)).toEqual([false, 0])
      expect(run(key, message, signature)).toEqual([true, 1])
      expect(run(key, message, signature)).toEqual([true, 0])
    }
  })

  it('remembers what it checked, not the buffers it was given', async () => {
    clearMLDSA65Memo()
    const pair = await generateSigningKeyPair(), good = utf8('pay 1'), bad = utf8('pay 9')
    // Buffers: their `slice` is a view
    const key = Buffer.from(pair.publicKeyBytes), message = Buffer.from(good), signature = Buffer.from(await signMLDSA65(pair.privateKey, good))
    const kept = [Uint8Array.from(key), Uint8Array.from(signature)] as const
    expect(verifyMLDSA65Sync(key, message, signature)).toBe(true)
    message.set(bad)
    expect(verifyMLDSA65Sync(key, message, signature)).toBe(false)
    signature[3000]! ^= 1
    expect(verifyMLDSA65Sync(key, good, signature)).toBe(false)
    key[1000]! ^= 1
    expect(verifyMLDSA65Sync(key, good, kept[1])).toBe(false)
    expect(verifyMLDSA65Sync(kept[0], good, kept[1])).toBe(true)
  })

  it('takes a receipt for exactly the signature it names, and once taken remembers it like one it checked', async () => {
    clearMLDSA65Memo()
    const pair = await generateSigningKeyPair(), message = utf8('receipt'), signature = await signMLDSA65(pair.privateKey, message)
    const tail = signature.slice(); tail[3308]! ^= 1
    const checks = () => perfCounters()['mldsa65.verify'] ?? 0
    const collect = () => collectMLDSA65Receipts(() => [verifyMLDSA65Sync(pair.publicKeyBytes, message, tail), verifyMLDSA65Sync(pair.publicKeyBytes, message, signature)])
    const first = collect()
    expect([first.value, first.receipts.length]).toEqual([[false, true], 1])
    // From the memo it is the same receipt
    expect(collect().receipts).toEqual(first.receipts)
    clearMLDSA65Memo()
    expect(acceptMLDSA65Receipts([...first.receipts, 'no receipt'])).toBe(1)
    const before = checks()
    expect(verifyMLDSA65Sync(pair.publicKeyBytes, message, tail)).toBe(false)
    expect(verifyMLDSA65Sync(pair.publicKeyBytes, utf8('another'), signature)).toBe(false)
    expect(checks() - before).toBe(2)
    for (let i = 0; i < 2; i++) expect(verifyMLDSA65Sync(pair.publicKeyBytes, message, signature)).toBe(true)
    expect(checks() - before).toBe(2)
    expect(collect().receipts).toEqual(first.receipts)
  })

  it('knows a signature this device made and will meet again, and only that one', async () => {
    clearMLDSA65Memo()
    const seed = crypto.getRandomValues(new Uint8Array(32)), key = mldsa65PublicKeyFromSeedSync(seed), message = utf8('my vote')
    const checks = () => perfCounters()['mldsa65.verify'] ?? 0, before = checks()
    const mine = signMLDSA65Sync(seed, message, key), tail = mine.slice(); tail[3308]! ^= 1
    expect(verifyMLDSA65Sync(key, message, mine)).toBe(true)
    expect(checks() - before).toBe(0)
    expect([verifyMLDSA65Sync(key, utf8('another'), mine), verifyMLDSA65Sync(key, message, tail)]).toEqual([false, false])
    expect(checks() - before).toBe(2)
    // It is a good signature to everybody else
    clearMLDSA65Memo()
    expect(verifyMLDSA65Sync(key, message, mine)).toBe(true)
    expect(checks() - before).toBe(3)
  })

  it('hashes nothing to find a short message’s verdict again', async () => {
    clearMLDSA65Memo()
    const pair = await generateSigningKeyPair(), message = utf8('payment'), signature = await signMLDSA65(pair.privateKey, message)
    expect(verifyMLDSA65Sync(pair.publicKeyBytes, message, signature)).toBe(true)
    const before = perfCounters()['sha256Sync'] ?? 0
    for (let i = 0; i < 10; i++) expect(verifyMLDSA65Sync(pair.publicKeyBytes, message, signature)).toBe(true)
    expect((perfCounters()['sha256Sync'] ?? 0) - before).toBe(0)
  })
})
