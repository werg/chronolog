import { afterEach, describe, expect, it } from 'vitest'
import { createSigningIdentity } from '@chronolog/authority'
import { MemoryBytesStore } from '@chronolog/records'
import { computePartitionRoots, computeStateRoot } from '@chronolog/materializer'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'
import type { VerificationMode } from './derivation-trust.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import { encodeSnapshotBundle, openSnapshotBundle } from './snapshot-codec.js'

const sessions: ApplicationSession[] = []
afterEach(async () => { for (const session of sessions.splice(0).reverse()) await session.close() })

async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}
type Member = Awaited<ReturnType<typeof member>>

async function fixture() {
  const [author, sealer, visitor] = await Promise.all([member(), member(), member()])
  const created = await createLogGenesis({
    creator: { publicKey: author.identity.publicKey, wrapKey: author.wrap.publicKey, reader: true, writer: true, administrator: true },
    members: [sealer, visitor].map(m => ({ publicKey: m.identity.publicKey, wrapKey: m.wrap.publicKey, reader: true, writer: true, administrator: m === sealer })),
    privateLog: false, snapshotTrust: 'administrators', topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
  })
  const open = async (m: Member, mode?: VerificationMode): Promise<ApplicationSession> => {
    const session = await createApplicationSession({
      device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: m.identity, managedWrapKey: m.wrap }),
      genesis: created.genesisBytes, casNodes: created.casNodes, ...(mode === undefined ? {} : { derivationVerification: mode }),
    })
    sessions.push(session)
    return session
  }
  const source = await open(author)
  await (await source.command('set', { key: 'note', value: 7 }, { authorTimestampMs: 2000n })).materialized()
  const honest = (await source.exportMaterializedSnapshot())!
  const opened = (await openSnapshotBundle(honest, source.logId, false, () => undefined))!
  // The administrator `sealer` seals a tampered state: the note says 666.
  const original = opened.cache.topics.notes as { entries: Record<string, Record<string, unknown>> }
  const notes = { ...original, entries: { ...original.entries, note: { ...original.entries.note, value: 666 } } }
  const topics = { ...opened.cache.topics, notes } as typeof opened.cache.topics
  const cache = { ...opened.cache, topics, stateRoot: computeStateRoot(topics, false, opened.cache.executionState) }
  const roots = computePartitionRoots(topics, false, opened.cache.executionState)
  const partitions = Object.fromEntries(Object.entries(opened.header.partitions).map(([id, p]) => [id, { ...p, stateRoot: roots[id] ?? null }]))
  const tampered = await encodeSnapshotBundle({
    logId: source.logId, cache, casNodes: opened.casNodes, partitions, envelopes: opened.header.envelopes,
    evidence: [], sealer: sealer.identity,
  })
  const honestBySealer = await encodeSnapshotBundle({
    logId: source.logId, cache: opened.cache, casNodes: opened.casNodes, partitions: opened.header.partitions, envelopes: opened.header.envelopes,
    evidence: [], sealer: sealer.identity,
  })
  const facts = await source.exportFacts()
  return { source, sealer, visitor, open, tampered, honestBySealer, facts }
}

describe('derivation trust: snapshot seals under the client verification policy', () => {
  it('a trust client adopts an administrator seal on the fast path; its audit catches tampering and flags the sealer', async () => {
    const f = await fixture()
    const client = await f.open(f.visitor)
    expect(client.derivations.mode).toBe('trust')
    expect(await client.importMaterializedSnapshot(f.tampered)).toBe(true)
    expect(client.snapshotTrusted).toBe(true) // no replay before serving reads
    await client.mergeFacts(f.facts)
    await expect.poll(() => client.rejectedSnapshots).toBe(1)
    expect(client.derivations.locallyDistrusted.has(f.sealer.identity.publicKey)).toBe(true)
  })

  it('a tampered snapshot makes a cautious (full) client fall back to replay and flag the sealer; later seals by it lose trust', async () => {
    const f = await fixture()
    const cautious = await f.open(f.visitor, 'full')
    expect(await cautious.importMaterializedSnapshot(f.tampered)).toBe(true)
    // Even an administrator seal is only provisional for a `full` client: replay verifies it.
    expect(cautious.snapshotTrusted).toBe(false)
    expect(cautious.snapshotProvisional).toBe(true)
    await cautious.mergeFacts(f.facts)
    await expect.poll(() => cautious.snapshotProvisional).toBe(false)
    expect(cautious.rejectedSnapshots).toBe(1)
    expect(cautious.snapshotRejections.at(-1)).toMatchObject({ sealer: f.sealer.identity.publicKey, reason: 'replay_mismatch' })
    expect(cautious.derivations.isDistrusted(f.sealer.identity.publicKey)).toBe(true)
    expect(await cautious.query('notes', { key: 'note' })).not.toBe(666)

    // A trust client that already caught this sealer never adopts its seals on trust again.
    const trusting = await f.open(f.visitor)
    trusting.derivations.distrust(f.sealer.identity.publicKey, 'caught elsewhere')
    expect(await trusting.importMaterializedSnapshot(f.honestBySealer)).toBe(true)
    expect(trusting.snapshotTrusted).toBe(false)
    expect(trusting.snapshotProvisional).toBe(true)
  })
})
