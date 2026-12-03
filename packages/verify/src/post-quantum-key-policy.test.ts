import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { KEY_BOX_SUITE_XWING, hpkeOpenBase, hpkeSealBase, mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { createLogGenesis, createWrapKeyPair, hpkeOpenEpochKey, hpkeSealEpochKey, importWrapPrivateKey, type EpochKeyBox } from '@chronolog/peer-session'

describe('Post-quantum key policy — ciphertext integrity and mandatory X-Wing', () => {
  it('fast-check: epoch lockboxes bind the recipient, scope, epoch and complete encapsulation', async () => {
    await fc.assert(fc.asyncProperty(
      fc.uint8Array({ minLength: 32, maxLength: 32 }),
      fc.uint8Array({ minLength: 32, maxLength: 32 }),
      fc.nat({ max: 1_000_000 }),
      fc.integer({ min: 0, max: 1119 }),
      async (seed, epochKey, epoch, mutationIndex) => {
        const recipient = await createWrapKeyPair(seed)
        const originalSecret = recipient.privateKey.slice()
        const scope = 'ab'.repeat(32)
        const sealed = await hpkeSealEpochKey(recipient.publicKey, epochKey, scope, epoch)
        expect(sealed.suite).toBe(KEY_BOX_SUITE_XWING)
        expect(sealed.encapsulatedKey).toHaveLength(2240)
        expect(await hpkeOpenEpochKey(recipient.privateKey, recipient.publicKey, sealed, scope, epoch)).toEqual(epochKey)
        expect(recipient.privateKey).toEqual(originalSecret)
        await expect(hpkeOpenEpochKey(recipient.privateKey, recipient.publicKey, sealed, `${scope}:other`, epoch)).rejects.toBeDefined()
        await expect(hpkeOpenEpochKey(recipient.privateKey, recipient.publicKey, sealed, scope, epoch + 1)).rejects.toBeDefined()

        // Always mutate both the ML-KEM ciphertext (first 1088 bytes) and the
        // X25519 encapsulation (last 32 bytes), as well as a generated position.
        for (const index of new Set([0, 1087, 1088, 1119, mutationIndex])) {
          const damaged = Uint8Array.from(Buffer.from(sealed.encapsulatedKey, 'hex'))
          damaged[index]! ^= 1
          await expect(hpkeOpenEpochKey(recipient.privateKey, recipient.publicKey,
            { ...sealed, encapsulatedKey: bytesToHex(damaged) }, scope, epoch)).rejects.toBeDefined()
        }

        const otherSeed = seed.slice()
        otherSeed[0]! ^= 1
        const other = await createWrapKeyPair(otherSeed)
        await expect(hpkeOpenEpochKey(other.privateKey, other.publicKey, sealed, scope, epoch)).rejects.toBeDefined()
        await expect(hpkeOpenEpochKey(other.privateKey, recipient.publicKey, sealed, scope, epoch)).rejects.toBeDefined()
      }), { seed: 20261203, numRuns: 12 })
  })

  it('rejects suite relabeling, classical key sizes and PKCS#8 private material', async () => {
    const recipient = await createWrapKeyPair()
    const plaintext = new Uint8Array(32).fill(7)
    const sealed = await hpkeSealEpochKey(recipient.publicKey, plaintext, 'scope', 0)
    for (const suite of ['hpke-x25519-aes256gcm', 'hpke-tree-x25519-aes256gcm', '', 'unknown']) {
      const relabeled = { ...sealed, suite } as EpochKeyBox
      await expect(hpkeOpenEpochKey(recipient.privateKey, recipient.publicKey, relabeled, 'scope', 0)).rejects.toThrow('KEY_BOX_SUITE_INVALID')
      await expect(hpkeSealEpochKey(recipient.publicKey, plaintext, 'scope', 0, suite as EpochKeyBox['suite'])).rejects.toThrow('KEY_BOX_SUITE_INVALID')
    }
    await expect(hpkeSealBase(new Uint8Array(32), plaintext, utf8('info'), utf8('aad'))).rejects.toMatchObject({ code: 'INVALID_KEY' })
    await expect(importWrapPrivateKey(new Uint8Array(48))).rejects.toMatchObject({ code: 'INVALID_KEY' })
    await expect(hpkeOpenBase(recipient.privateKey, Uint8Array.from(Buffer.from(recipient.publicKey, 'hex')),
      new Uint8Array(32), plaintext, utf8('info'), utf8('aad'))).rejects.toMatchObject({ code: 'INVALID_KEY' })
  })

  it('rejects classical material in genesis while permitting an out-of-band creator with no distributed lockbox', async () => {
    const creator = { publicKey: bytesToHex(mldsa65PublicKeyFromSeedSync(new Uint8Array(32).fill(42))) }
    for (const privateLog of [false, true]) {
      await expect(createLogGenesis({ creator: { publicKey: 'ab'.repeat(32) }, privateLog })).rejects.toThrow('GENESIS_MEMBER_SIGNING_KEY_INVALID')
      await expect(createLogGenesis({ creator: { ...creator, wrapKey: 'ab'.repeat(32) }, privateLog })).rejects.toThrow('GENESIS_MEMBER_WRAP_KEY_INVALID')
      await expect(createLogGenesis({ creator, members: [{ publicKey: 'ab'.repeat(32) }], privateLog })).rejects.toThrow('GENESIS_MEMBER_SIGNING_KEY_INVALID')
      const created = await createLogGenesis({ creator, privateLog })
      expect(created.genesis.privateLog).toBe(privateLog)
    }
  })
})
