import { describe, expect, it } from 'vitest'
import { createSigningIdentity } from '@chronolog/authority'
import { MemoryBytesStore } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { runEphemeralHostedSession } from './hosted-runner.js'
import { keyedMapGet } from '@chronolog/protocol'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'
import { createWrapKeyPair } from './wrap-keys.js'

const NOTES = `export default {
  reduce(state, tx) { return { ok: true, state: (Array.isArray(state) ? state : []).concat([tx.payload.text]) }; },
  query(state) { return Array.isArray(state) ? state : []; },
};`

describe('runEphemeralHostedSession opens its own lockboxes with the hosted wrap key', () => {
  for (const distribution of ['flat', 'tree'] as const) {
    it(`reads and writes across a rotation in a ${distribution} group without pre-unwrapped epoch keys`, async () => {
      const owner = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
      const hostedSigner = await createSigningIdentity()
      const wrapKey = await createWrapKeyPair()
      const created = await createLogGenesis({
        creator: { publicKey: owner.identity.publicKey, wrapKey: owner.wrapKey.publicKey, reader: true, writer: true, administrator: true },
        privateLog: true,
        keysPolicy: { distribution },
        imports: { 'app/notes': NOTES },
        topics: { notes: { module: 'app/notes' } },
      })
      const sOwner = await createApplicationSession({ device: owner, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]) })
      try {
        await (await sOwner.rotateEpoch({ newEpochKey: created.epoch0Key! })).operation.materialized()
        expect((await (await sOwner.admitMember({ publicKey: hostedSigner.publicKey, wrapKey: wrapKey.publicKey, reader: true, writer: true })).materialized()).outcome).toBe('accepted')
        await (await sOwner.submit({ updates: [{ topic: 'notes', input: { text: 'epoch 0' } }] })).materialized()
        const rotated = await sOwner.rotateEpoch()
        await rotated.operation.materialized()
        // (A tree group's admission already rotated the newcomer into a fresh tree epoch.)
        const latest = rotated.epoch
        expect(latest).toBeGreaterThanOrEqual(1)
        if (distribution === 'tree') {
          expect(rotated.treeRef).toMatch(/^cas:sha256-/u)
          // The hosted identity's only way into the latest epoch is its TreeKEM path.
          const entry = sOwner.keysState().groups.default!.epochs[String(latest)]!
          expect(keyedMapGet(entry.boxes, hostedSigner.publicKey)).toBeUndefined()
        }
        await (await sOwner.submit({ updates: [{ topic: 'notes', input: { text: 'epoch 1' } }] })).materialized()

        const facts = await sOwner.exportFacts()
        const callerWrapBytes = wrapKey.privateKey.slice()
        let hosted: ApplicationSession | undefined
        const { value, delta } = await runEphemeralHostedSession({
          genesisBytes: created.genesisBytes,
          signer: hostedSigner,
          wrapKey,
          publicOps: facts.publicOps,
          encryptedEnvelopes: facts.encryptedEnvelopes,
          publicCasNodes: facts.casNodes.filter(n => n.partition === 'public').map(n => ({ hash: n.hash, bytes: n.bytes })),
        }, async session => {
          hosted = session
          for (let epoch = 0; epoch <= latest; epoch++) expect(session.hasEpochKey(epoch)).toBe(true)
          await (await session.submit({ updates: [{ topic: 'notes', input: { text: 'from hosted' } }] })).materialized()
          return (await session.query('notes', {})).value
        })
        expect(value).toEqual(['epoch 0', 'epoch 1', 'from hosted'])
        expect(delta.newEnvelopes).toHaveLength(1)
        expect(delta.newEnvelopes[0]!.epoch).toBe(latest)
        // Every opened key is zeroed and dropped; the caller's own wrap key bytes are untouched.
        for (let epoch = 0; epoch <= latest; epoch++) expect(hosted!.hasEpochKey(epoch)).toBe(false)
        expect(wrapKey.privateKey).toEqual(callerWrapBytes)

        await sOwner.mergeFacts({ publicOps: [], encryptedEnvelopes: delta.newEnvelopes.map(e => e.raw), casNodes: [], retentions: [], evidence: [] })
        expect(sOwner.topic('notes')).toEqual(['epoch 0', 'epoch 1', 'from hosted'])
      } finally {
        await sOwner.close()
      }
    })
  }

  it('cannot read without the wrap key the lockboxes were sealed to', async () => {
    const owner = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const hostedSigner = await createSigningIdentity()
    const wrapKey = await createWrapKeyPair(), otherWrapKey = await createWrapKeyPair()
    const created = await createLogGenesis({
      creator: { publicKey: owner.identity.publicKey, wrapKey: owner.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      privateLog: true,
      imports: { 'app/notes': NOTES },
      topics: { notes: { module: 'app/notes' } },
    })
    const sOwner = await createApplicationSession({ device: owner, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]) })
    try {
      await (await sOwner.rotateEpoch({ newEpochKey: created.epoch0Key! })).operation.materialized()
      await (await sOwner.admitMember({ publicKey: hostedSigner.publicKey, wrapKey: wrapKey.publicKey, reader: true, writer: true })).materialized()
      await (await sOwner.submit({ updates: [{ topic: 'notes', input: { text: 'secret' } }] })).materialized()
      const facts = await sOwner.exportFacts()
      const input = {
        genesisBytes: created.genesisBytes,
        signer: hostedSigner,
        publicOps: facts.publicOps,
        encryptedEnvelopes: facts.encryptedEnvelopes,
        publicCasNodes: facts.casNodes.filter(n => n.partition === 'public').map(n => ({ hash: n.hash, bytes: n.bytes })),
      }
      await expect(runEphemeralHostedSession({
        ...input, wrapKey: { publicKey: wrapKey.publicKey, privateKey: otherWrapKey.privateKey },
      }, async session => session.hasEpochKey(0))).rejects.toThrow('APPLICATION_DEVICE_WRAP_KEY_INVALID')
      const { value } = await runEphemeralHostedSession({ ...input, wrapKey: otherWrapKey }, async session => session.hasEpochKey(0))
      expect(value).toBe(false)
    } finally {
      await sOwner.close()
    }
  })
})

describe('session signals follow role- and subject-matching $admission rules', () => {
  it('rejects a reader, keeps agent/* to agent members, and admits a new writer without rewriting rules', async () => {
    const [admin, reader, writer, agent, late] = await Promise.all([0, 1, 2, 3, 4].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const seed = (d: typeof admin, roles: { writer?: boolean; subject?: string } = {}) => ({
      publicKey: d!.identity.publicKey, wrapKey: d!.wrapKey.publicKey, reader: true, writer: roles.writer ?? true, ...(roles.subject ? { subject: roles.subject } : {}),
    })
    const created = await createLogGenesis({
      creator: { ...seed(admin), administrator: true },
      members: [seed(reader, { writer: false }), seed(writer), seed(agent, { subject: 'agent' })],
      signalPolicy: {
        rules: [
          { topicPattern: 'agent/*', effect: 'allow', authors: [['agent', 'writer']] },
          { topicPattern: 'agent/*', effect: 'deny', authors: ['*'] },
          { topicPattern: '*', effect: 'allow', authors: ['writer'] },
        ],
      },
    })
    const open = (d: typeof admin) => createApplicationSession({ device: d!, genesis: created.genesisBytes, casNodes: created.casNodes })
    const [sAdmin, sReader, sWriter, sAgent, sLate] = await Promise.all([admin, reader, writer, agent, late].map(open))
    try {
      await expect(sReader!.signals.send('presence', { here: true })).rejects.toThrow('SIGNAL_UNAUTHORIZED')
      await expect(sWriter!.signals.send('presence', { here: true })).resolves.toBeDefined()
      await expect(sWriter!.signals.send('agent/stream', { delta: 'x' })).rejects.toThrow('SIGNAL_UNAUTHORIZED')
      await expect(sAdmin!.signals.send('agent/stream', { delta: 'x' })).rejects.toThrow('SIGNAL_UNAUTHORIZED')
      await expect(sAgent!.signals.send('agent/stream', { delta: 'x' })).resolves.toBeDefined()
      // Only the admin is online; admitting a writer is enough for it to publish.
      await expect(sLate!.signals.send('presence', { here: true })).rejects.toThrow('SIGNAL_UNAUTHORIZED')
      await (await sAdmin!.admitMember({ publicKey: late!.identity.publicKey, wrapKey: late!.wrapKey.publicKey, reader: true, writer: true })).materialized()
      await sLate!.mergeFacts(await sAdmin!.exportFacts())
      await expect(sLate!.signals.send('presence', { here: true })).resolves.toBeDefined()
    } finally {
      await Promise.all([sAdmin, sReader, sWriter, sAgent, sLate].map(s => s!.close()))
    }
  })
})
