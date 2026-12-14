import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { KEY_BOX_SUITE_MLKEM, hpkeOpenBase, hpkeSealBase } from '@chronolog/crypto'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import {
  LogService, LogSession, buildLogGenesis, computeGenesisLogId, createLog, createLogIdentity, createWrapKeyPair, importWrapPrivateKey, openGroupLockbox, sealGroupLockbox,
  type GroupLockbox,
} from '@chronolog/peer-session'

/** What opening a lockbox gave: its epoch key, or the code or message it was refused with. */
const outcome = (opening: Promise<{ readonly epochKey: Uint8Array }>) => opening.then(
  opened => ({ epochKey: opened.epochKey }),
  (error: unknown) => ({ refused: (error as { code?: string }).code ?? (error as Error).message }),
)

describe('Post-quantum key policy — ciphertext integrity and mandatory ML-KEM-768', () => {
  it('fast-check: group lockboxes bind the log, recipient, group, epoch, key commitment and complete encapsulation', async () => {
    const run = await fc.check(fc.asyncProperty(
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
        expect(await outcome(open(sealed))).toEqual({ epochKey })
        expect(recipient.wrapSecretKey).toEqual(originalSecret)
        // Another log, group or epoch, or a substituted key commitment, does not open: the box fails authentication
        const unauthentic = { refused: 'INVALID_SIGNATURE' }
        expect(await outcome(open(sealed, recipient, 'ef'.repeat(32)))).toEqual(unauthentic)
        expect(await outcome(open({ ...sealed, group: `${group}:other` }))).toEqual(unauthentic)
        expect(await outcome(open({ ...sealed, epoch: epoch + 1 }))).toEqual(unauthentic)
        expect(await outcome(open({ ...sealed, keyCommitment: (await seal({ epochKey: epochKey.map(b => b ^ 1) })).keyCommitment }))).toEqual(unauthentic)
        // Mutate both boundaries and a generated position in the complete ML-KEM ciphertext
        for (const index of new Set([0, 1087, mutationIndex])) {
          const damaged = sealed.encapsulatedKey.slice()
          damaged[index]! ^= 1
          expect(await outcome(open({ ...sealed, encapsulatedKey: damaged }))).toEqual(unauthentic)
        }
        // Another recipient cannot open it, under its own name or the recipient's
        const otherSeed = wrapSeed.slice()
        otherSeed[0]! ^= 1
        const other = createLogIdentity({ wrapSeed: otherSeed })
        expect(await outcome(open(sealed, other))).toEqual({ refused: 'LOCKBOX_RECIPIENT_MISMATCH' })
        expect(await outcome(open(sealed, { ...other, publicKeyHex: recipient.publicKeyHex }))).toEqual(unauthentic)
      }), { seed: 20261203, numRuns: 12 })
    // A counterexample fails by the assertion it broke; anything else (a crash) is no evidence and escapes as it is
    if (run.failed && (run.errorInstance as Error | null)?.name !== 'AssertionError') throw run.errorInstance
    expect(run.failed ? `seed ${run.seed} path ${run.counterexamplePath}: ${String(run.errorInstance)}` : null).toBeNull()
  })

  it('binds a group lockbox to its suite: a box moved to another suite is refused', async () => {
    const recipient = createLogIdentity()
    const sealed = await sealGroupLockbox({
      logId: 'ab'.repeat(32), group: 'cd'.repeat(32), epoch: 3, epochKey: new Uint8Array(32).fill(7),
      recipientPublicKeyHex: recipient.publicKeyHex, recipientWrapPublicKey: recipient.wrapPublicKey,
    })
    const open = (lockbox: GroupLockbox) => openGroupLockbox({ logId: 'ab'.repeat(32), lockbox, identity: recipient })
    // The nearest accepted case: the box opens under the suite it was sealed for
    expect(await outcome(open(sealed))).toEqual({ epochKey: new Uint8Array(32).fill(7) })
    const moved = { ...sealed, suite: 'hpke-x25519-aes256gcm' } as unknown as GroupLockbox
    expect(await outcome(open(moved))).toEqual({ refused: 'LOCKBOX_SUITE_UNSUPPORTED' })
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

  it('refuses a classical creator key when the log is created and when a service opens it, and admits a post-quantum one', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const domains = [{ domain: 'app', isDefaultDomain: true, topics: ['t'] }]
    const real = createLogIdentity()
    const classical = { ...real, publicKey: new Uint8Array(32), publicKeyHex: 'ab'.repeat(32) }
    // Refused while building the genesis, before anything reaches a service
    await expect(createLog(host, { creator: classical, domains })).rejects.toThrow('GENESIS_CREATOR_KEY_INVALID')
    // A genesis built by hand around the check is refused by the service that would open it
    const built = buildLogGenesis({ creator: real, domains })
    const { logId: _logId, ...body } = { ...built.genesis, creatorPublicKeyHex: classical.publicKeyHex }
    const forged = { ...body, logId: computeGenesisLogId(body) }
    await expect(host.openLog({ genesis: forged, facts: [] })).rejects.toThrow('GENESIS_CREATOR_KEY_INVALID')
    // The nearest accepted case: a post-quantum creator creates and boots its log
    const genesis = await createLog(host, { creator: real, domains })
    const sandbox = new QuickJsSandbox()
    const session = await LogSession.open({ logId: genesis.logId, identity: real, host, domains: genesis.domains, modules: { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox } })
    try {
      await session.bootFromHost()
      expect(session.authority).not.toBeNull()
    } finally { sandbox.dispose() }
  })
})
