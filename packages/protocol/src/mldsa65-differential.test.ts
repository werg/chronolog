import { generateKeyPairSync, sign, verify } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { importSigningPrivateKey, signMLDSA65, verifyMLDSA65Sync, signingPublicKey, SIGNING_CONTEXT, utf8, clearMLDSA65Memo } from './index.js'

// Native ML-DSA + external context support needs Node >= 24.8. The runtime itself remains portable.
const [major, minor] = process.versions.node.split('.').map(Number)
describe.skipIf(major! < 24 || major === 24 && minor! < 8)('ML-DSA-65 independent OpenSSL differential', () => {
  it('agrees on seed-derived keys, both signing directions, mutation and context rejection', async () => {
    for (let i = 0; i < 16; i++) {
      const native = generateKeyPairSync('ml-dsa-65')
      const seed = new Uint8Array(native.privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(-32))
      const publicKey = new Uint8Array(native.publicKey.export({ format: 'der', type: 'spki' }).subarray(-1952))
      const portable = await importSigningPrivateKey(seed)
      expect(signingPublicKey(portable)).toEqual(publicKey)
      const message = crypto.getRandomValues(new Uint8Array(i * 127)), context = utf8(SIGNING_CONTEXT)
      const nativeSignature = new Uint8Array(sign(null, message, { key: native.privateKey, context }))
      clearMLDSA65Memo()
      expect(verifyMLDSA65Sync(publicKey, message, nativeSignature)).toBe(true)
      const portableSignature = await signMLDSA65(portable, message)
      expect(verify(null, message, { key: native.publicKey, context }, portableSignature)).toBe(true)
      expect(verify(null, message, { key: native.publicKey, context: utf8('wrong context') }, portableSignature)).toBe(false)
      nativeSignature[i * 17]! ^= 1
      expect(verifyMLDSA65Sync(publicKey, message, nativeSignature)).toBe(false)
      expect(verify(null, message, { key: native.publicKey, context }, nativeSignature)).toBe(false)
      seed.fill(0)
    }
  })
})
