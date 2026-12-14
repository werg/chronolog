import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { KEY_BOX_SUITE_MLKEM, hpkeOpenBase, hpkeSealBase } from '@chronolog/crypto'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import {
  LogService, LogSession, createLog, createLogIdentity, createWrapKeyPair, importWrapPrivateKey, openGroupLockbox, sealGroupLockbox,
  type GroupLockbox, type LogPrincipalIdentity,
} from '@chronolog/peer-session'

describe('Post-quantum key policy — ciphertext integrity and mandatory ML-KEM-768', () => {
  it('fast-check: group lockboxes bind the log, recipient, group, epoch, key commitment and complete encapsulation', async () => {
    await fc.assert(fc.asyncProperty(
      fc.uint8Array({ minLength: 64, maxLength: 64 }),
      fc.uint8Array({ minLength: 32, maxLength: 32 }),
      fc.nat({ max: 1_000_000 }),
      fc.integer({ min: 0, max: 1087 }),
      async (wrapSeed, epochKey, epoch, mutationIndex) => {
        const recipient = createLogIdentity({ wrapSeed })
        const originalSecret = recipient.wrapSecretKey.slice()
        const logId = 'ab'.repeat(32), group = 'cd'.repeat(32)
        const seal = (over: Partial<Parameters<typeof sealGroupLockbox>[0]> = {}) => sealGroupLockbox({
          logId, group, epoch, epochKey, recipientPublicKeyHex: recipient.publicKeyHex, recipientWrapPublicKey: recipient.wrapPublicKey, ...over,
        })
        const sealed = await seal()
        expect(sealed.suite).toBe(KEY_BOX_SUITE_MLKEM)
        expect(sealed.encapsulatedKey).toHaveLength(1088)
        const open = (lockbox: GroupLockbox, identity = recipient, id = logId) => openGroupLockbox({ logId: id, lockbox, identity })
        expect((await open(sealed)).epochKey).toEqual(epochKey)
        expect(recipient.wrapSecretKey).toEqual(originalSecret)
        // Another log, group or epoch, or a substituted key commitment, does not open
        await expect(open(sealed, recipient, 'ef'.repeat(32))).rejects.toBeDefined()
        await expect(open({ ...sealed, group: `${group}:other` })).rejects.toBeDefined()
        await expect(open({ ...sealed, epoch: epoch + 1 })).rejects.toBeDefined()
        await expect(open({ ...sealed, keyCommitment: (await seal({ epochKey: epochKey.map(b => b ^ 1) })).keyCommitment })).rejects.toBeDefined()
        // Mutate both boundaries and a generated position in the complete ML-KEM ciphertext
        for (const index of new Set([0, 1087, mutationIndex])) {
          const damaged = sealed.encapsulatedKey.slice()
          damaged[index]! ^= 1
          await expect(open({ ...sealed, encapsulatedKey: damaged })).rejects.toBeDefined()
        }
        // Another recipient cannot open it, under its own name or the recipient's
        const otherSeed = wrapSeed.slice()
        otherSeed[0]! ^= 1
        const other = createLogIdentity({ wrapSeed: otherSeed })
        await expect(open(sealed, other)).rejects.toThrow('LOCKBOX_RECIPIENT_MISMATCH')
        await expect(open(sealed, { ...other, publicKeyHex: recipient.publicKeyHex })).rejects.toBeDefined()
      }), { seed: 20261203, numRuns: 12 })
  })

  it('rejects classical key sizes and PKCS#8 private material', async () => {
    const recipient = await createWrapKeyPair()
    const plaintext = new Uint8Array(32).fill(7)
    await expect(hpkeSealBase(new Uint8Array(32), plaintext, utf8('info'), utf8('aad'))).rejects.toMatchObject({ code: 'INVALID_KEY' })
    await expect(importWrapPrivateKey(new Uint8Array(48))).rejects.toMatchObject({ code: 'INVALID_KEY' })
    await expect(hpkeOpenBase(recipient.privateKey, Uint8Array.from(Buffer.from(recipient.publicKey, 'hex')),
      new Uint8Array(32), plaintext, utf8('info'), utf8('aad'))).rejects.toMatchObject({ code: 'INVALID_KEY' })
    await expect(sealGroupLockbox({
      logId: 'ab'.repeat(32), group: 'g', epoch: 0, epochKey: plaintext, recipientPublicKeyHex: 'ab'.repeat(32), recipientWrapPublicKey: new Uint8Array(32),
    })).rejects.toBeDefined()
  })

  it('refuses a classical creator key at boot authentication and admits a post-quantum one', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const domains = [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['t'] }]
    const open = async (identity: LogPrincipalIdentity) => {
      const genesis = await createLog(host, { creator: identity, domains })
      const sandbox = new QuickJsSandbox()
      const session = await LogSession.open({ logId: genesis.logId, identity, host, domains: genesis.domains, modules: { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox } })
      try { await session.bootFromHost(); return session.bindings().length >= 0 } finally { sandbox.dispose() }
    }
    const real = createLogIdentity()
    // A 32-byte (classical-size) creator key can never prove its authority: the host refuses its boot
    await expect(open({ ...real, publicKey: new Uint8Array(32), publicKeyHex: 'ab'.repeat(32) })).rejects.toThrow('BOOT_AUTH_PROOF_INVALID')
    expect(await open(real)).toBe(true)
  })
})
