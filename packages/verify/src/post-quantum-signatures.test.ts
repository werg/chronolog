import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import {
  importSigningPrivateKey,
  signingPublicKey, signMLDSA65,
  verifyMLDSA65, verifyMLDSA65Sync,
} from '@chronolog/protocol'

/** Layer 3: adversarial signature binding. */
describe('ML-DSA-65 signature and replay properties', () => {
  it('rejects altered message, key and signature bytes in both sync and async verification', async () => {
    await fc.assert(fc.asyncProperty(
      fc.uint8Array({ minLength: 32, maxLength: 32 }), fc.uint8Array({ minLength: 0, maxLength: 256 }), fc.nat(),
      async (seed, message, position) => {
        const key = await importSigningPrivateKey(seed), publicKey = signingPublicKey(key)
        const signature = await signMLDSA65(key, message)
        const changedSignature = signature.slice(); changedSignature[position % signature.length]! ^= 1
        const changedKey = publicKey.slice(); changedKey[position % publicKey.length]! ^= 1
        const changedMessage = new Uint8Array(message.length + 1); changedMessage.set(message); changedMessage[message.length] = 1
        for (const [pk, msg, sig, accepted] of [
          [publicKey, message, signature, true], [publicKey, message, changedSignature, false],
          [changedKey, message, signature, false], [publicKey, changedMessage, signature, false],
          [publicKey, message, signature.subarray(1), false], [publicKey.subarray(1), message, signature, false],
          [publicKey, message, signature, true], // Negative checks cannot poison a valid cached result.
        ] as const) {
          expect(verifyMLDSA65Sync(pk, msg, sig)).toBe(accepted)
          expect(await verifyMLDSA65(pk, msg, sig)).toBe(accepted)
        }
      },
    ), { seed: 20261203, numRuns: 20 })
  })
})
