import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify, type KeyObject } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { importSigningPrivateKey, signMLDSA65, verifyMLDSA65Sync, signingPublicKey, SIGNING_CONTEXT, utf8, clearMLDSA65Memo, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SEED_BYTES } from './index.js'

// RFC 9881 §§2,4,6: id-ml-dsa-65 has absent parameters; the private seed is
// IMPLICIT [0], while the public key is a byte-aligned BIT STRING.
// https://www.rfc-editor.org/rfc/rfc9881.html#section-6
const ML_DSA_65_OID = Buffer.from('608648016503040312', 'hex')
function der(tag: number, ...parts: readonly Uint8Array[]): Buffer {
  const content = Buffer.concat(parts)
  if (content.length > 0xffff) throw new Error('differential fixture DER size')
  const length = content.length < 0x80 ? [content.length]
    : content.length <= 0xff ? [0x81, content.length]
      : [0x82, content.length >>> 8, content.length & 0xff]
  return Buffer.concat([Buffer.from([tag, ...length]), content])
}
const ALGORITHM = der(0x30, der(0x06, ML_DSA_65_OID))
function nativePrivateKey(seed: Uint8Array): KeyObject {
  expect(seed).toHaveLength(MLDSA65_SEED_BYTES)
  // Supply a known seed to both implementations. OpenSSL may export seed,
  // expandedKey, or both; no suffix of its PKCS#8 export is assumed to be a seed.
  const encoded = der(0x30, der(0x02, Uint8Array.of(0)), ALGORITHM, der(0x04, der(0x80, seed)))
  try { return createPrivateKey({ key: encoded, format: 'der', type: 'pkcs8' }) }
  finally { encoded.fill(0) }
}
function publicKeyInfo(publicKey: Uint8Array): Buffer {
  expect(publicKey).toHaveLength(MLDSA65_PUBLIC_KEY_BYTES)
  return der(0x30, ALGORITHM, der(0x03, Uint8Array.of(0), publicKey))
}
function nativePublicKey(key: KeyObject): Uint8Array {
  const encoded = key.export({ format: 'der', type: 'spki' })
  const layout = publicKeyInfo(new Uint8Array(MLDSA65_PUBLIC_KEY_BYTES))
  const offset = layout.length - MLDSA65_PUBLIC_KEY_BYTES
  // Check the entire DER envelope: lengths, OID, absent parameters, BIT STRING
  // tag, and zero unused bits. The remaining bytes are then exactly the key.
  expect(encoded).toHaveLength(layout.length)
  expect(encoded.subarray(0, offset)).toEqual(layout.subarray(0, offset))
  return new Uint8Array(encoded.subarray(offset))
}

// Native ML-DSA + external context support needs Node >= 24.8. The runtime itself remains portable.
// https://nodejs.org/download/release/v24.15.0/docs/api/crypto.html#cryptosignalgorithm-data-key-callback
const [major, minor] = process.versions.node.split('.').map(Number)
describe.skipIf(major! < 24 || major === 24 && minor! < 8)('ML-DSA-65 independent OpenSSL differential', () => {
  it('agrees on explicit RFC 9881 seed-derived keys, both signing directions, mutation and context rejection', async () => {
    for (let i = 0; i < 16; i++) {
      const seed = i === 0 ? new Uint8Array(MLDSA65_SEED_BYTES) : randomBytes(MLDSA65_SEED_BYTES)
      try {
        const nativePrivate = nativePrivateKey(seed), nativePublic = createPublicKey(nativePrivate)
        const portable = await importSigningPrivateKey(seed), publicKey = signingPublicKey(portable)
        expect(nativePublic.export({ format: 'der', type: 'spki' })).toEqual(publicKeyInfo(publicKey))
        const message = randomBytes(i * 127), context = utf8(SIGNING_CONTEXT)
        const nativeSignature = new Uint8Array(sign(null, message, { key: nativePrivate, context }))
        clearMLDSA65Memo()
        expect(verifyMLDSA65Sync(publicKey, message, nativeSignature)).toBe(true)
        const portableSignature = await signMLDSA65(portable, message)
        expect(verify(null, message, { key: nativePublic, context }, portableSignature)).toBe(true)
        expect(verify(null, message, { key: nativePublic, context: utf8('wrong context') }, portableSignature)).toBe(false)
        const wrongContext = new Uint8Array(sign(null, message, { key: nativePrivate, context: utf8('wrong context') }))
        expect(verifyMLDSA65Sync(publicKey, message, wrongContext)).toBe(false)
        const changedMessage = Buffer.concat([message, Uint8Array.of(1)])
        expect(verifyMLDSA65Sync(publicKey, changedMessage, nativeSignature)).toBe(false)
        expect(verify(null, changedMessage, { key: nativePublic, context }, portableSignature)).toBe(false)
        nativeSignature[i * 17]! ^= 1
        expect(verifyMLDSA65Sync(publicKey, message, nativeSignature)).toBe(false)
        expect(verify(null, message, { key: nativePublic, context }, nativeSignature)).toBe(false)
      } finally { seed.fill(0) }
    }
  })

  it('verifies independently generated OpenSSL keys without inspecting their private-key encoding', () => {
    for (let i = 0; i < 4; i++) {
      const native = generateKeyPairSync('ml-dsa-65'), publicKey = nativePublicKey(native.publicKey)
      const message = randomBytes(i * 257), context = utf8(SIGNING_CONTEXT)
      const signature = new Uint8Array(sign(null, message, { key: native.privateKey, context }))
      clearMLDSA65Memo()
      expect(verifyMLDSA65Sync(publicKey, message, signature)).toBe(true)
      signature[i * 19]! ^= 1
      expect(verifyMLDSA65Sync(publicKey, message, signature)).toBe(false)
      expect(verify(null, message, { key: native.publicKey, context }, signature)).toBe(false)
    }
  })
})
