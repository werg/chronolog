import { aesGcmOpen } from './aes-gcm.js'
import { verifyP256Sync } from './standards.js'
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { p256 } from '@noble/curves/nist.js'
import { bytesToHex, hexToBytes, utf8 } from '@chronolog/protocol'
import { decryptEpochPayload, encryptEpochPayload, generateMlKemKeyPair, HostFaultError, hpkeSendExportBase, hpkeReceiveExportBase, padPlaintext, unpadPlaintext, mlkemOpenBase, mlkemPublicKeyFromSeed, mlkemSealBase, hpkeSealBase, hpkeOpenBase } from './index.js'

const bytes = (value: number, length = 32) => new Uint8Array(length).fill(value)

describe('NIST ACVP FIPS 203 ML-KEM-768 key generation', () => {
  it('derives the NIST key pair from a stored seed', () => {
    const { testGroups } = JSON.parse(readFileSync(new URL('../../../test/fixtures/mlkem/keyGen.json', import.meta.url), 'utf8')) as {
      testGroups: { tests: { d: string; z: string; ek: string }[] }[]
    }
    for (const vector of testGroups.flatMap(group => group.tests)) {
      const seed = hexToBytes((vector.d + vector.z).toLowerCase())
      const pair = generateMlKemKeyPair(seed)
      expect(pair.secretKey).toEqual(seed)
      expect(bytesToHex(pair.publicKey)).toBe(vector.ek.toLowerCase())
    }
  })
})

describe('RFC 9180 base-mode adapter', () => {
  it('exports matching application secrets bound to context, recipient and fresh encapsulation', async () => {
    const recipient = generateMlKemKeyPair(), other = generateMlKemKeyPair()
    const info = utf8('signed peer transcript'), label = utf8('independent reliable/live keys')
    const sent = await hpkeSendExportBase(recipient.publicKey, info, label, 88)
    const receive = (context = label, transcript = info, key = recipient) => hpkeReceiveExportBase(
      key.secretKey, key.publicKey, sent.encapsulatedKey, transcript, context, 88)
    expect(await receive()).toEqual(sent.exportedSecret)
    expect(await receive(utf8('another purpose'))).not.toEqual(sent.exportedSecret)
    expect(await receive(label, utf8('another connection'))).not.toEqual(sent.exportedSecret)
    expect(await receive(label, info, other)).not.toEqual(sent.exportedSecret)
    expect((await hpkeSendExportBase(recipient.publicKey, info, label, 88)).exportedSecret).not.toEqual(sent.exportedSecret)
    await expect(hpkeSendExportBase(recipient.publicKey, info, label, 8161)).rejects.toThrow('HKDF output is too long')
    await expect(hpkeReceiveExportBase(recipient.secretKey, recipient.publicKey, new Uint8Array(32), info, label, 88)).rejects.toThrow('ML-KEM-768')
  })
})

describe('epoch payload encryption', () => {
  it('encrypts payloads with the epoch and caller routing header bound as AAD', async () => {
    const key = bytes(9)
    const encrypted = await encryptEpochPayload(key, 12n, utf8('private transaction'), utf8('visible header'))
    expect(await decryptEpochPayload(key, encrypted, utf8('visible header'))).toEqual(utf8('private transaction'))
    await expect(decryptEpochPayload(key, encrypted, utf8('different header'))).rejects.toMatchObject({ code: 'INVALID_SIGNATURE' })
    await expect(decryptEpochPayload(key, { ...encrypted, epoch: 13n }, utf8('visible header'))).rejects.toMatchObject({ code: 'INVALID_SIGNATURE' })
  })

  it('takes a fault of this device for no answer about a ciphertext', async () => {
    const key = bytes(9), aad = utf8('header'), recipient = generateMlKemKeyPair()
    const encrypted = await encryptEpochPayload(key, 12n, utf8('text'), aad)
    const sealed = await hpkeSealBase(recipient.publicKey, utf8('text'), aad, aad)
    const open = [
      () => decryptEpochPayload(key, encrypted, aad),
      () => hpkeOpenBase(recipient.secretKey, recipient.publicKey, sealed.encapsulatedKey, sealed.ciphertext, aad, aad),
    ]
    const real = crypto.subtle.decrypt.bind(crypto.subtle)
    const failWith = (error: Error): void => { crypto.subtle.decrypt = () => Promise.reject(error) }
    try {
      for (const one of open) {
        failWith(new RangeError('Array buffer allocation failed'))
        await expect(one()).rejects.toBeInstanceOf(HostFaultError)
        failWith(new TypeError('no such parameter'))
        await expect(one()).rejects.toBeInstanceOf(HostFaultError)
        failWith(new DOMException('no key store', 'UnknownError'))
        await expect(one()).rejects.toBeInstanceOf(HostFaultError)
        failWith(new DOMException('', 'OperationError'))
        await expect(one()).rejects.toMatchObject({ code: 'INVALID_SIGNATURE' })
      }
    } finally {
      crypto.subtle.decrypt = real
    }
    for (const one of open) expect(await one()).toEqual(utf8('text'))
    // What the ciphertext brings about: empty, cut off, no bytes at all
    await expect(decryptEpochPayload(key, { ...encrypted, ciphertext: new Uint8Array() }, aad)).rejects.toMatchObject({ code: 'INVALID_SIGNATURE' })
    await expect(decryptEpochPayload(key, { ...encrypted, ciphertext: encrypted.ciphertext.subarray(0, 5) }, aad)).rejects.toMatchObject({ code: 'INVALID_SIGNATURE' })
    await expect(decryptEpochPayload(key, { ...encrypted, ciphertext: undefined as never }, aad)).rejects.toMatchObject({ code: 'INVALID_SIGNATURE' })
    // What we do wrong: a buffer that was handed to another thread, a key and a nonce of another length
    const gone = encrypted.ciphertext.slice()
    structuredClone(gone, { transfer: [gone.buffer] })
    await expect(decryptEpochPayload(key, { ...encrypted, ciphertext: gone }, aad)).rejects.toBeInstanceOf(HostFaultError)
    await expect(aesGcmOpen(bytes(1, 31), bytes(1, 12), encrypted.ciphertext, aad, '')).rejects.toBeInstanceOf(HostFaultError)
    await expect(aesGcmOpen(bytes(1), bytes(1, 11), encrypted.ciphertext, aad, '')).rejects.toBeInstanceOf(HostFaultError)
  })

  it('uses hkdf-aes-256-gcm (192-bit salt) with power-of-two bucket padding', async () => {
    const key = bytes(0x33)
    const aad = utf8('log/op/anon')
    const shortMsg = utf8('hi')
    const medMsg = utf8('a slightly longer message inside the same bucket')
    const enc1 = await encryptEpochPayload(key, 3n, shortMsg, aad, undefined, { paddingBucketBytes: 256 })
    const enc2 = await encryptEpochPayload(key, 3n, medMsg, aad, undefined, { paddingBucketBytes: 256 })
    expect(enc1.nonce).toHaveLength(24)
    expect(enc1.ciphertext.byteLength).toBe(256 + 16)
    expect(enc2.ciphertext.byteLength).toBe(256 + 16)
    expect(await decryptEpochPayload(key, enc1, aad)).toEqual(shortMsg)
    expect(await decryptEpochPayload(key, enc2, aad)).toEqual(medMsg)
    expect(unpadPlaintext(padPlaintext(shortMsg, 0))).toEqual(shortMsg)
    const padded = padPlaintext(shortMsg, 128)
    expect(padded).toHaveLength(128)
    expect(unpadPlaintext(padded)).toEqual(shortMsg)
    padded[127] = 1
    expect(() => unpadPlaintext(padded)).toThrow()
  })
})

describe('ML-KEM-768 HPKE, P-256 and mailbox derivation', () => {
  it('seals and opens ML-KEM-768  ciphertexts with deterministic seed derivation', async () => {
    const seed = bytes(0x42, 64)
    const kp = generateMlKemKeyPair(seed)
    expect(kp.publicKey).toHaveLength(1184)
    expect(kp.secretKey).toHaveLength(64)
    expect(mlkemPublicKeyFromSeed(seed)).toEqual(kp.publicKey)

    const plaintext = bytes(0x99, 32)
    const info = utf8('chronolog/epoch-key/v2:test:0')
    const aad = utf8('epoch:0')
    const sealed = await mlkemSealBase(kp.publicKey, plaintext, info, aad)
    expect(sealed.encapsulatedKey).toHaveLength(1088)
    expect(await mlkemOpenBase(kp.secretKey, sealed.encapsulatedKey, sealed.ciphertext, info, aad)).toEqual(plaintext)
    await expect(mlkemOpenBase(kp.secretKey, sealed.encapsulatedKey, sealed.ciphertext, info, utf8('wrong'))).rejects.toMatchObject({ code: 'INVALID_SIGNATURE' })

    const other = generateMlKemKeyPair()
    await expect(mlkemOpenBase(other.secretKey, sealed.encapsulatedKey, sealed.ciphertext, info, aad)).rejects.toMatchObject({ code: 'INVALID_SIGNATURE' })
  })

  it('verifies P-256 WebAuthn compact and DER signatures, and epoch mailbox keys', () => {
    const priv = p256.utils.randomSecretKey()
    const pubUncompressed = p256.getPublicKey(priv, false)
    const pubCompressed = p256.getPublicKey(priv, true)
    const msg = utf8('webauthn-challenge-payload')
    const compactSig = p256.sign(msg, priv, { format: 'compact' })
    const derSig = p256.sign(msg, priv, { format: 'der' })
    expect(verifyP256Sync(pubUncompressed, msg, compactSig, 'compact')).toBe(true)
    expect(verifyP256Sync(pubCompressed, msg, derSig, 'der')).toBe(true)
    expect(verifyP256Sync(pubUncompressed, utf8('tampered'), derSig, 'der')).toBe(false)
    // Format is explicit: a DER signature is never accepted as compact and vice versa.
    expect(verifyP256Sync(pubUncompressed, msg, derSig, 'compact')).toBe(false)
    expect(verifyP256Sync(pubUncompressed, msg, compactSig, 'der')).toBe(false)

    // Regression: a 64-byte compact signature whose r starts with 0x30 used to be misparsed as DER.
    let found: { readonly m: Uint8Array; readonly sig: Uint8Array } | null = null
    for (let i = 0; i < 20_000 && found === null; i++) {
      const m = utf8(`webauthn-r30-${i}`)
      const sig = p256.sign(m, priv, { format: 'compact' })
      if (sig[0] === 0x30) found = { m, sig }
    }
    expect(found).not.toBeNull()
    expect(verifyP256Sync(pubUncompressed, found!.m, found!.sig, 'compact')).toBe(true)
  })
})
