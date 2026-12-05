/**
 * A pending application snapshot survives reload as a candidate, never as readable state.
 * Original signed operations must independently replay before its claims can settle.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { decodeSignedOperation, operationIdDigest } from '@chronolog/protocol'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import { encodeSnapshotBundle, openSnapshotBundle, snapshotCoverage } from './snapshot-codec.js'
import type { ApplicationSession } from './session.js'

const KV = `
export default {
  reduce(state, tx) {
    const next = Object.assign({}, state || {});
    next[tx.payload.arguments.key] = tx.payload.arguments.value;
    return { ok: true, state: next };
  },
  query(state, input) { return input && input.key ? (state || {})[input.key] ?? null : null; },
};
`

async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}
type Member = Awaited<ReturnType<typeof member>>

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

const opIdOf = (raw: Uint8Array): string => Buffer.from(operationIdDigest(decodeSignedOperation(raw).coreBytes)).toString('hex')

async function fixture() {
  const [a, b] = await Promise.all([member(), member()])
  const created = await createLogGenesis({
    creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
    members: [{ publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true }],
    privateLog: false,
    imports: { 'app/kv': KV },
    topics: { kv: { module: 'app/kv', initialState: {} } },
  })
  const open = async (m: Member, store = new MemoryBytesStore()): Promise<ApplicationSession> => {
    const session = await createApplicationSession({
      device: await openApplicationDevice({ store, create: true, managedSigner: m.identity, managedWrapKey: m.wrap }),
      genesis: created.genesisBytes, casNodes: created.casNodes,
    })
    closes.push(() => session.close())
    return session
  }
  const source = await open(a)
  for (let i = 0; i < 10; i++) {
    await (await source.command('set', { key: `k${i % 3}`, value: i }, { authorTimestampMs: BigInt(1_000 + i) })).materialized()
  }
  const facts = await source.exportFacts()
  /** A bundle covering `source`'s ops sealed by writer `b` (provisional for anyone else); forged unless `honest`. */
  const bundle = async (honest: boolean): Promise<Uint8Array> => {
    let from = source
    if (!honest) {
      from = await open(b)
      for (let i = 0; i < 10; i++) await (await from.command('set', { key: `k${i % 3}`, value: 999 }, { authorTimestampMs: BigInt(2_000 + i) })).materialized()
    }
    const opened = (await openSnapshotBundle((await from.exportMaterializedSnapshot())!, from.logId, false, () => undefined))!
    return encodeSnapshotBundle({
      logId: source.logId,
      cache: { ...opened.cache, frontierOpIds: facts.publicOps.map(opIdOf), frontierMaxTimestampMs: 1_009n },
      casNodes: opened.casNodes,
      partitions: opened.header.partitions,
      envelopes: snapshotCoverage([]),
      evidence: [],
      sealer: b.identity,
    })
  }
  const storedKey = (session: ApplicationSession): string => `v2/${session.logId}/pending-snapshot`
  const stored = async (store: MemoryBytesStore, key: string): Promise<boolean> => ((await store.get(key))?.length ?? 0) > 0
  return { open, source, facts, bundle, storedKey, stored }
}

describe('persisted provisional application snapshot', () => {
  it('retains a pending candidate across reload without exposing it and forgets it after independent replay', async () => {
    const { open, source, facts, bundle, storedKey, stored } = await fixture()
    const visitor = await member()
    const store = new MemoryBytesStore()
    const first = await open(visitor, store)
    expect(await first.importMaterializedSnapshot(await bundle(true))).toBe(true)
    expect(first.snapshotProvisional).toBe(true)
    expect(first.status.snapshot).toBe('pending-verification')
    const key = storedKey(first)
    await first.close()
    expect(await stored(store, key)).toBe(true)

    // Reload before any covered operation arrived: only independently known state serves reads.
    const second = await open(visitor, store)
    expect(second.snapshotProvisional).toBe(true)
    expect(second.revision().stateRoot).not.toBe(source.revision().stateRoot)
    expect((await second.query('kv', { key: 'k1' })).value).toBeNull()
    await second.settleProvisionalSnapshot()
    expect((await second.query('kv', { key: 'k1' })).value).toBeNull()

    // Every covered op arrives: the background replay settles the frontier and the bundle is dropped.
    await second.mergeFacts({ ...facts, casNodes: [], retentions: [] })
    await expect.poll(() => second.snapshotProvisional).toBe(false)
    expect(second.status.snapshot).toBeUndefined()
    expect(second.revision().stateRoot).toBe(source.revision().stateRoot)
    await second.close()
    expect(await stored(store, key)).toBe(false)

    const third = await open(visitor, store)
    expect(third.snapshotProvisional).toBe(false)
    expect(third.revision().stateRoot).toBe(source.revision().stateRoot)
  })

  it('forgets a forged bundle once replay rejects it, and never re-stages it', async () => {
    const { open, source, facts, bundle, storedKey, stored } = await fixture()
    const visitor = await member()
    const store = new MemoryBytesStore()
    const first = await open(visitor, store)
    expect(await first.importMaterializedSnapshot(await bundle(false))).toBe(true)
    const key = storedKey(first)
    await first.close()
    expect(await stored(store, key)).toBe(true)

    const second = await open(visitor, store)
    expect(second.snapshotProvisional).toBe(true)
    expect((await second.query('kv', { key: 'k1' })).value).toBeNull()
    await second.mergeFacts({ ...facts, casNodes: [], retentions: [] })
    await expect.poll(() => second.status.snapshotRejections?.length ?? 0).toBe(1)
    expect(second.snapshotProvisional).toBe(false)
    expect(second.revision().stateRoot).toBe(source.revision().stateRoot)
    await second.close()
    expect(await stored(store, key)).toBe(false)

    const third = await open(visitor, store)
    expect(third.snapshotProvisional).toBe(false)
    expect(third.revision().stateRoot).toBe(source.revision().stateRoot)
  })

  it('waits on reload for the private key, then retains a candidate until encrypted originals replay', async () => {
    const [a, b, c] = await Promise.all([member(), member(), member()])
    const created = await createLogGenesis({
      creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true }],
      privateLog: true,
      imports: { 'app/kv': KV },
      topics: { kv: { module: 'app/kv', initialState: {} } },
    })
    const open = async (m: Member, store: MemoryBytesStore, epochKeys?: Map<number, Uint8Array>): Promise<ApplicationSession> => {
      const session = await createApplicationSession({
        device: await openApplicationDevice({ store, create: true, managedSigner: m.identity, managedWrapKey: m.wrap }),
        genesis: created.genesisBytes, casNodes: created.casNodes, ...(epochKeys === undefined ? {} : { epochKeys }),
      })
      closes.push(() => session.close())
      return session
    }
    const source = await open(a, new MemoryBytesStore(), new Map([[0, created.epoch0Key!]]))
    for (let i = 0; i < 6; i++) await (await source.command('set', { key: `k${i % 3}`, value: i }, { authorTimestampMs: BigInt(1_000 + i) })).materialized()
    // c is admitted after genesis: its lockbox exists only in a later public $keys op.
    await (await source.admitMember({ publicKey: c.identity.publicKey, wrapKey: c.wrap.publicKey, reader: true, writer: true, authorTimestampMs: 2_000n })).materialized()
    // The same state resealed by writer b without evidence: provisional for c.
    const key = (epoch: number): Uint8Array | undefined => source.epochKey(epoch) ?? undefined
    const opened = (await openSnapshotBundle((await source.exportMaterializedSnapshot())!, source.logId, true, key))!
    const bytes = await encodeSnapshotBundle({
      logId: source.logId, cache: opened.cache, casNodes: opened.casNodes, partitions: opened.header.partitions,
      envelopes: opened.header.envelopes, evidence: [], sealer: b.identity,
      encryption: { epoch: opened.header.epoch, key: key(opened.header.epoch)! },
    })
    const control = await source.exportPublicControlFacts()
    const facts = await source.exportFacts()
    const controlOnly = { publicOps: control.publicOps, encryptedEnvelopes: [], casNodes: control.casNodes, retentions: [], evidence: [] }

    // First visit: c learns its key from the control facts and adopts the bundle provisionally.
    const firstStore = new MemoryBytesStore()
    const first = await open(c, firstStore)
    await first.mergeFacts(controlOnly)
    expect(await first.importMaterializedSnapshot(bytes)).toBe(true)
    expect(first.snapshotProvisional).toBe(true)
    // Candidate coverage never counts as held evidence or suppresses original-envelope sync.
    expect(opened.header.envelopes.ids).toHaveLength(6)
    expect(first.snapshotCoveredFactIds('private')).toEqual([])
    expect(first.snapshotCoveredFactIds('public')).toEqual([])
    expect(first.factIds('private').size).toBe(0)
    expect((await first.query('kv', { key: 'k1' })).value).toBeNull()
    const storeKey = `v2/${first.logId}/pending-snapshot`
    await first.close()

    // Reload on a store holding only the stored bundle: it cannot open until the key arrives.
    const store = new MemoryBytesStore()
    await store.put(storeKey, (await firstStore.get(storeKey))!)
    const second = await open(c, store)
    expect(second.snapshotProvisional).toBe(false)
    expect(second.status.snapshot).toBeUndefined()
    expect(((await store.get(storeKey))?.length ?? 0) > 0).toBe(true)
    await second.mergeFacts(controlOnly)
    await expect.poll(() => second.snapshotProvisional).toBe(true)
    expect(second.status.snapshot).toBe('pending-verification')
    expect(second.revision().stateRoot).not.toBe(source.revision().stateRoot)
    expect((await second.query('kv', { key: 'k1' })).value).toBeNull()
    await second.settleProvisionalSnapshot()
    expect((await second.query('kv', { key: 'k1' })).value).toBeNull()

    // Every covered op arrives: the frontier settles and the stored bundle is dropped.
    await second.mergeFacts({ ...facts, casNodes: [], retentions: [] })
    await expect.poll(() => second.snapshotProvisional).toBe(false)
    expect(second.snapshotCoveredFactIds('private')).toEqual([])
    expect(second.revision().stateRoot).toBe(source.revision().stateRoot)
    expect(second.rejectedSnapshots).toBe(0)
    expect((await second.query('kv', { key: 'k1' })).value).toBe(4)
    await second.close()
    expect(((await store.get(storeKey))?.length ?? 0) > 0).toBe(false)
  })
})
