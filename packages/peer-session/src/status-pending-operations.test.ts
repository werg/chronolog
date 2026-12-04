import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { encodeEncryptedEnvelope, hexToBytes } from '@chronolog/protocol'
import {
  createApplicationSession,
  createLogGenesis,
  openApplicationDevice,
} from './index.js'

async function createPrivateFixture() {
  const aliceDev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const created = await createLogGenesis({
    creator: {
      publicKey: aliceDev.identity.publicKey,
      wrapKey: aliceDev.wrapKey.publicKey,
      subject: 'device',
      reader: true,
      writer: true,
      administrator: true,
      publisher: true,
    },
    privateLog: true,
    admission: { mode: 'open', openRead: false, openWrite: false },
    topics: {
      notes: { module: 'chronolog/crdt', export: 'lwwMap' },
    },
  })
  const alice = await createApplicationSession({
    device: aliceDev,
    genesis: created.genesisBytes,
    casNodes: created.casNodes,
    ...(created.epoch0Key ? { epochKeys: new Map([[0, created.epoch0Key]]) } : {}),
  })
  return { aliceDev, created, alice }
}

describe('SessionStatus.pendingOperations semantics', () => {
  it('stays 0 for unheld subset key groups, wakes up and decrypts once granted, and stays 0 after epoch removal', async () => {
    const { aliceDev, created, alice } = await createPrivateFixture()
    const bobDev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const bob = await createApplicationSession({
      device: bobDev,
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
    })

    try {
      // Alice creates a subset key group `journal` holding ONLY Alice (like an `agents: false` group)
      const journalGroup = await alice.groups.create({
        topics: { journal: { module: 'chronolog/crdt', export: 'lwwMap' } },
        members: [],
      })
      expect((await journalGroup.operation.materialized()).outcome).toBe('accepted')
      const G = journalGroup.groupId

      // Alice writes to both `default` (`notes`) and `journal`
      expect((await (await alice.command('notes:set', { key: 'a', value: 'shared' })).materialized()).outcome).toBe('accepted')
      expect((await (await alice.command('journal:set', { key: 's1', value: 'diary-1' })).materialized()).outcome).toBe('accepted')
      expect((await (await alice.command('journal:set', { key: 's2', value: 'diary-2' })).materialized()).outcome).toBe('accepted')
      expect(alice.status.pendingOperations).toBe(0)

      // Alice admits Bob to the page (default group only, NOT `journal`)
      expect((await (await alice.admitMember({
        publicKey: bobDev.identity.publicKey,
        wrapKey: bobDev.wrapKey.publicKey,
        reader: true,
        writer: true,
      })).materialized()).outcome).toBe('accepted')

      // Bob receives ALL facts from Alice (including the 2 encrypted `journal@e0` envelopes)
      await bob.mergeFacts(await alice.exportFacts())
      expect(bob.groups.hasKey(G)).toBe(false)
      expect((await bob.query('notes')).value).toEqual({ a: 'shared' })
      // Crucial regression check: unheld subset key group envelopes must NOT stick pendingOperations > 0!
      expect(bob.status.pendingOperations).toBe(0)

      // Bob writes a change on `default` and syncs back; both peers remain settled at pendingOperations === 0
      expect((await (await bob.command('notes:set', { key: 'b', value: 'from-phone' })).materialized()).outcome).toBe('accepted')
      expect(bob.status.pendingOperations).toBe(0)
      await alice.mergeFacts(await bob.exportFacts())
      expect((await alice.query('notes')).value).toEqual({ a: 'shared', b: 'from-phone' })
      expect(alice.status.pendingOperations).toBe(0)

      // Later, Alice grants `journal` to Bob: Bob unlocks, decrypts BOTH prior journal entries, and returns to pendingOperations === 0
      expect((await (await alice.groups.addMember(G, bobDev.identity.publicKey)).materialized()).outcome).toBe('accepted')
      await bob.mergeFacts(await alice.exportFacts())
      expect(bob.groups.hasKey(G)).toBe(true)
      expect((await bob.query('journal')).value).toEqual({ s1: 'diary-1', s2: 'diary-2' })
      expect(bob.status.pendingOperations).toBe(0)

      // Now Alice removes Bob from `journal` (rotating to epoch 1) and writes a new op on `journal@e1`
      expect((await (await alice.groups.removeMember(G, bobDev.identity.publicKey)).operation.materialized()).outcome).toBe('accepted')
      expect((await (await alice.command('journal:set', { key: 's3', value: 'after-removal' })).materialized()).outcome).toBe('accepted')
      await bob.mergeFacts(await alice.exportFacts())
      expect(bob.groups.hasKey(G, 1)).toBe(false)
      expect((await bob.query('journal')).value).toEqual({ s1: 'diary-1', s2: 'diary-2' })
      expect(bob.status.pendingOperations).toBe(0)
    } finally {
      await Promise.all([alice.close(), bob.close(), aliceDev.close(), bobDev.close()])
    }
  })

  it('stays 0 for pre-join epochs under history: "from-join" and for forged ciphertext envelopes on a held epoch', async () => {
    const { aliceDev, created, alice } = await createPrivateFixture()
    const charlieDev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const charlie = await createApplicationSession({
      device: charlieDev,
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
    })

    try {
      // Alice writes 2 ops on default@e0 before Charlie joins
      expect((await (await alice.command('notes:set', { key: 'pre1', value: 'old-1' })).materialized()).outcome).toBe('accepted')
      expect((await (await alice.command('notes:set', { key: 'pre2', value: 'old-2' })).materialized()).outcome).toBe('accepted')

      // Admit Charlie with history: 'from-join' (Charlie gets default@e1 only, never e0)
      expect((await (await alice.admitMember({
        publicKey: charlieDev.identity.publicKey,
        wrapKey: charlieDev.wrapKey.publicKey,
        reader: true,
        writer: true,
        history: 'from-join',
      })).materialized()).outcome).toBe('accepted')
      expect((await (await alice.command('notes:set', { key: 'post', value: 'new-1' })).materialized()).outcome).toBe('accepted')

      await charlie.mergeFacts(await alice.exportFacts())
      expect(charlie.hasEpochKey(0)).toBe(false)
      expect(charlie.hasEpochKey(1)).toBe(true)
      expect((await charlie.query('notes')).value).toEqual({ post: 'new-1' })
      // Historical default@e0 envelopes must NOT wedge Charlie in pendingOperations > 0!
      expect(charlie.status.pendingOperations).toBe(0)

      // Inject a forged/corrupted ciphertext envelope targeting default@e1 (which Charlie DOES hold):
      // decryption fails against the held key and must NOT wedge pendingOperations > 0 forever!
      const forged = encodeEncryptedEnvelope({
        version: 1,
        logId: hexToBytes(created.logId),
        opId: new Uint8Array(32).fill(0xab),
        author: hexToBytes(aliceDev.identity.publicKey),
        epoch: 1,
        nonce: new Uint8Array(24).fill(0xcd),
        ciphertext: new Uint8Array(64).fill(0xef),
      })
      await charlie.mergeFacts({
        publicOps: [],
        encryptedEnvelopes: [forged],
        casNodes: [],
        retentions: [],
        evidence: [],
      })
      expect(charlie.status.pendingOperations).toBe(0)
    } finally {
      await Promise.all([alice.close(), charlie.close(), aliceDev.close(), charlieDev.close()])
    }
  })

  it('still reports pendingOperations > 0 while an admitted reader is awaiting its default group key, then drops to 0 once unlocked', async () => {
    const { created, alice } = await createPrivateFixture()
    const daveDev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const dave = await createApplicationSession({
      device: daveDev,
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
    })

    try {
      expect((await (await alice.rotateEpoch()).operation.materialized()).outcome).toBe('accepted')
      expect((await (await alice.command('notes:set', { key: 'k1', value: 'v1' })).materialized()).outcome).toBe('accepted')
      // Admit Dave to $admission WITHOUT granting his default lockbox yet (by submitting $admission only)
      expect((await (await alice.submit({
        visibility: 'public',
        updates: [{
          topic: '$admission',
          input: {
            action: 'setMember',
            member: { publicKey: daveDev.identity.publicKey, wrapKey: daveDev.wrapKey.publicKey, reader: true, writer: true },
          },
        }],
      })).materialized()).outcome).toBe('accepted')

      await dave.mergeFacts(await alice.exportFacts())
      expect(dave.status.phase).toBe('awaiting-keys')
      // Dave is an admitted reader waiting for default@e0: default@e0 envelopes MUST still count as pending!
      expect(dave.status.pendingOperations).toBeGreaterThan(0)

      // Now Alice grants Dave his default group key via admitMember -> Dave decrypts and pendingOperations drops to 0!
      expect((await (await alice.admitMember({
        publicKey: daveDev.identity.publicKey,
        wrapKey: daveDev.wrapKey.publicKey,
        reader: true,
        writer: true,
      })).materialized()).outcome).toBe('accepted')
      await dave.mergeFacts(await alice.exportFacts())
      expect(dave.status.phase).toBe('ready')
      expect((await dave.query('notes')).value).toEqual({ k1: 'v1' })
      expect(dave.status.pendingOperations).toBe(0)
    } finally {
      await Promise.all([alice.close(), dave.close(), daveDev.close()])
    }
  })
})
