import { afterEach, describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { MemoryBytesStore, type BytesStore } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import { createSigningIdentity } from '@chronolog/authority'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import type { ApplicationSession } from './session.js'

const COUNTER = `
export default {
  reduce(state, tx) {
    const s = state || { n: 0, log: [] };
    return { ok: true, state: { n: s.n + 1, log: [...s.log, tx.payload.v] } };
  },
};
`

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}

describe('warm open of a private log', () => {
  it('leaves the envelopes the local cache folded encrypted, and loads them when a late earlier op needs a replay', async () => {
    const [a, b] = await Promise.all([member(), member()])
    const created = await createLogGenesis({
      creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true }],
      privateLog: true,
      imports: { 'app/counter': COUNTER },
      topics: { counter: { module: 'app/counter', initialState: null } },
    })
    const epochKeys = new Map([[0, created.epoch0Key!]])
    const open = async (store: BytesStore, who: typeof a): Promise<ApplicationSession> => {
      const session = await createApplicationSession({
        device: await openApplicationDevice({ store, create: true, managedSigner: who.identity, managedWrapKey: who.wrap }),
        genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys,
      })
      closes.push(() => session.close())
      return session
    }
    const write = async (s: ApplicationSession, v: number, ts: number, operationId?: string) => {
      const op = await s.submit({ visibility: 'encrypted', updates: [{ topic: 'counter', input: { v } }], authorTimestampMs: BigInt(ts), ...(operationId === undefined ? {} : { operationId }) })
      expect((await op.materialized()).outcome).toBe('accepted')
      return op
    }

    // A authors ten ops (own, still local-pending) and B two; A holds all twelve.
    const storeA = new MemoryBytesStore()
    const sa = await open(storeA, a)
    const first = await write(sa, 0, 1_000, 'a-first')
    for (let i = 1; i < 10; i++) await write(sa, i, 1_000 + 10 * i)
    const sb = await open(new MemoryBytesStore(), b)
    await sb.mergeFacts(await sa.exportFacts())
    const peerOp = await write(sb, 100, 1_200)
    await write(sb, 101, 1_210)
    await sa.mergeFacts(await sb.exportFacts())
    const digest = sa.revision().digest
    await sa.flushMaterializedCache()
    await sa.close()

    // Warm open: the same revision without decrypting a single envelope.
    resetPerfCounters()
    const reopened = await open(storeA, a)
    expect(reopened.revision().digest).toBe(digest)
    expect(perfCounters()['envelope.decrypt'] ?? 0).toBe(0)
    expect((await reopened.query('counter')).value).toMatchObject({ n: 12 })
    // Own-op idempotency survives without the op being decoded.
    const again = await reopened.submit({ visibility: 'encrypted', updates: [{ topic: 'counter', input: { v: 0 } }], operationId: 'a-first' })
    expect(again.id).toBe(first.id)
    expect((await reopened.inspectOperation(first.id)).materialized?.outcome).toBe('accepted')
    // Deferral is invisible: held ops are stored, found by op id and (own) operation id, and keep
    // their author, time and operation id, own ops (plaintext held) and peers' ops alike.
    const own = await reopened.inspectOperation('a-first')
    expect(own).toMatchObject({ opId: first.id, operationId: 'a-first', stored: true, author: a.identity.publicKey, authorTimestampMs: '1000', pending: null })
    expect(own.materialized?.outcome).toBe('accepted')
    expect((await reopened.operations.get('a-first'))?.id).toBe(first.id)
    expect((await reopened.operations.retry('a-first')).id).toBe(first.id)
    const peer = await reopened.inspectOperation(peerOp.id)
    expect(peer).toMatchObject({ opId: peerOp.id, operationId: peerOp.operationId, stored: true, author: b.identity.publicKey, authorTimestampMs: '1200', visibility: 'encrypted', pending: null })
    expect((await reopened.operations.get(peerOp.id))?.operationId).toBe(peerOp.operationId)
    expect(perfCounters()['envelope.decrypt'] ?? 0).toBe(0)

    // An op that sorts before folded history forces a replay: the deferred ops load then.
    await write(sb, 50, 1_055)
    await reopened.mergeFacts(await sb.exportFacts())
    expect(perfCounters()['envelope.decrypt'] ?? 0).toBeGreaterThan(0)
    const reference = await open(new MemoryBytesStore(), b)
    await reference.mergeFacts(await sb.exportFacts())
    await reference.mergeFacts(await reopened.exportFacts())
    expect(reopened.revision().stateRoot).toBe(reference.revision().stateRoot)
    expect(reopened.revision().digest).toBe(reference.revision().digest)
    expect((await reopened.query('counter')).value).toEqual((await reference.query('counter')).value)
    expect(((await reopened.query('counter')).value as { log: number[] }).log).toEqual([0, 1, 2, 3, 4, 5, 50, 6, 7, 8, 9, 100, 101])
  })
})

const KV = `
import { openDb } from 'chronolog:sqlite';
export default {
  reduce(state, tx) {
    const db = openDb(state);
    db.exec('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)', [], { mode: 'admin' });
    db.exec('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v', [tx.payload.k, String(tx.payload.v)], { mode: 'admin' });
    return { ok: true, state: db.commit() };
  },
  query(state) {
    const db = openDb(state);
    if (db.query("SELECT name FROM sqlite_master WHERE type='table' AND name='kv'").rows.length === 0) return null;
    return db.query('SELECT count(*), sum(v) FROM kv').rows[0];
  },
};
`

/** The same store, recording every key whose value is read. */
function recording(store: MemoryBytesStore): { store: BytesStore; reads: string[]; listed: string[] } {
  const reads: string[] = []
  const listed: string[] = []
  const wrapped: BytesStore = {
    get: async key => { const v = await store.get(key); if (v !== null) reads.push(key); return v },
    getMany: async keys => { const vs = await Promise.all(keys.map(k => store.get(k))); keys.forEach((k, i) => { if (vs[i] !== null) reads.push(k) }); return vs },
    put: (k, v) => store.put(k, v),
    compareAndSwap: (key, expected, next, options) => store.compareAndSwap(key, expected, next, options),
    conditionalBatch: (condition, changes, options) => store.conditionalBatch(condition, changes, options),
    putMany: entries => store.putMany(entries),
    delete: k => store.delete(k),
    deleteMany: ks => store.deleteMany(ks),
    keys: async prefix => { const keys = await store.keys(prefix); listed.push(...keys); return keys },
    latestChangeSeq: () => store.latestChangeSeq(),
    readChangesSince: seq => store.readChangesSince(seq),
  }
  return { store: wrapped, reads, listed }
}

const factKey = (key: string): boolean => /\/(enc-env|public-op)\//u.test(key)
const sortedHex = (list: readonly Uint8Array[]): string[] => list.map(b => Buffer.from(b).toString('hex')).sort()

describe('warm open reads keys, not history', () => {
  async function setup(privateLog: boolean) {
    const [a, b] = await Promise.all([member(), member()])
    const created = await createLogGenesis({
      creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true }],
      privateLog,
      imports: { 'app/kv': KV, 'app/counter': COUNTER },
      topics: { kv: { module: 'app/kv', initialState: null }, counter: { module: 'app/counter', initialState: null } },
    })
    const epochKeys = created.epoch0Key === undefined ? undefined : new Map([[0, created.epoch0Key]])
    const open = async (store: BytesStore, who: typeof a): Promise<ApplicationSession> => {
      const session = await createApplicationSession({
        device: await openApplicationDevice({ store, create: true, managedSigner: who.identity, managedWrapKey: who.wrap }),
        genesis: created.genesisBytes, casNodes: created.casNodes, ...(epochKeys === undefined ? {} : { epochKeys }),
      })
      closes.push(() => session.close())
      return session
    }
    const visibility = privateLog ? 'encrypted' as const : 'public' as const
    const write = async (s: ApplicationSession, topic: string, input: { readonly [key: string]: JsonValue }, ts: number, operationId?: string) => {
      const op = await s.submit({ visibility, updates: [{ topic, input }], authorTimestampMs: BigInt(ts), ...(operationId === undefined ? {} : { operationId }) })
      expect((await op.materialized()).outcome).toBe('accepted')
      return op
    }
    // A authors 30 ops, B two; B retains everything, so none of A's ops stays local-pending.
    const storeA = new MemoryBytesStore()
    const sa = await open(storeA, a)
    const first = await write(sa, 'counter', { v: 0 }, 1_000, 'a-first')
    for (let i = 1; i < 30; i++) await write(sa, 'kv', { k: `k${i % 7}`, v: i }, 1_000 + 10 * i)
    const sb = await open(new MemoryBytesStore(), b)
    await sb.mergeFacts(await sa.exportFacts())
    const peerOp = await write(sb, 'counter', { v: 100 }, 1_500)
    await sa.mergeFacts(await sb.exportFacts())
    const receipts = await sb.retainMany(sb.unreceiptedOpIdsByAuthor(a.identity.publicKey, true).map(opId => ({ opId })))
    await sa.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [], retentions: receipts, evidence: [] })
    const exported = await sa.exportFacts()
    const digest = sa.revision().digest
    await sa.flushMaterializedCache()
    await sa.close()
    return { a, b, open, write, storeA, sb, first, peerOp, exported, digest }
  }

  for (const privateLog of [true, false]) {
    it(`holds the ${privateLog ? 'envelopes' : 'public ops'} and CAS nodes the cache folded without reading them, and reads them on use`, async () => {
      const { a, b, open, write, storeA, sb, first, peerOp, exported, digest } = await setup(privateLog)
      const { store, reads, listed } = recording(storeA)
      resetPerfCounters()
      const reopened = await open(store, a)
      expect(reopened.revision().digest).toBe(digest)
      // Only the log's own keys are listed: CAS nodes are read on first use, never enumerated.
      expect(listed.filter(k => !k.startsWith('v2/'))).toEqual([])
      // History is never read: no op, no envelope, and only the CAS nodes opening itself runs on
      // (the modules of the calls it makes, a root or two), whatever the history length.
      expect(reads.filter(factKey)).toEqual([])
      expect(reads.filter(k => k.startsWith('cas/')).length).toBeLessThan(12)
      expect(reads.length, reads.join('\n')).toBeLessThan(25)
      expect(perfCounters()['envelope.decrypt'] ?? 0).toBe(0)

      // Held means stored: inspection, get and retry describe the unread ops exactly.
      const visibility = privateLog ? 'encrypted' : 'public'
      expect(await reopened.inspectOperation('a-first')).toMatchObject({ opId: first.id, operationId: 'a-first', stored: true, author: a.identity.publicKey, authorTimestampMs: '1000', visibility, pending: null })
      expect(await reopened.inspectOperation(peerOp.id)).toMatchObject({ opId: peerOp.id, operationId: peerOp.operationId, stored: true, author: b.identity.publicKey, authorTimestampMs: '1500', visibility })
      expect((await reopened.operations.get('a-first'))?.id).toBe(first.id)
      expect((await reopened.operations.retry('a-first')).id).toBe(first.id)
      expect((await reopened.submit({ visibility, updates: [{ topic: 'counter', input: { v: 0 } }], operationId: 'a-first' })).id).toBe(first.id)

      // The first read pages in the SQLite tree it needs; export reads every held fact.
      expect((await reopened.query('kv')).value).toEqual([7, 29 + 28 + 27 + 26 + 25 + 24 + 23])
      expect(reads.some(k => k.startsWith('cas/'))).toBe(true)
      const again = await reopened.exportFacts()
      expect(sortedHex(again.publicOps)).toEqual(sortedHex(exported.publicOps))
      expect(sortedHex(again.encryptedEnvelopes)).toEqual(sortedHex(exported.encryptedEnvelopes))

      // Offline authoring after a warm open, then a late earlier op that forces a full replay.
      await write(reopened, 'kv', { k: 'late-own', v: 1 }, 2_000)
      await write(sb, 'kv', { k: 'k1', v: 1000 }, 1_005)
      await reopened.mergeFacts(await sb.exportFacts())
      const reference = await open(new MemoryBytesStore(), b)
      await reference.mergeFacts(await sb.exportFacts())
      await reference.mergeFacts(await reopened.exportFacts())
      expect(reopened.revision().digest).toBe(reference.revision().digest)
      expect((await reopened.query('kv')).value).toEqual((await reference.query('kv')).value)
      expect((await reopened.query('counter')).value).toEqual((await reference.query('counter')).value)
    })
  }

  it('pays no warm-open cost on a never-opened device', async () => {
    const { a, open, exported, digest } = await setup(true)
    const fresh = new MemoryBytesStore()
    const { store, reads } = recording(fresh)
    resetPerfCounters()
    const cold = await open(store, a)
    expect(perfCounters()['session.open.cold']).toBe(1)
    expect(perfCounters()['session.open.warm'] ?? 0).toBe(0)
    expect(reads.filter(k => k.startsWith('v2/') && !k.endsWith('/genesis'))).toEqual([])
    await cold.mergeFacts(exported)
    expect(cold.revision().digest).toBe(digest)
  })

  it('reads the envelopes of a store written before fact-heads once, then writes the heads', async () => {
    const { a, open, storeA, digest } = await setup(true)
    const headsKey = (await storeA.keys()).find(k => k.endsWith('/fact-heads'))!
    await storeA.delete(headsKey)
    const first = recording(storeA)
    const s1 = await open(first.store, a)
    expect(s1.revision().digest).toBe(digest)
    expect(first.reads.filter(k => k.includes("/enc-env/")).length).toBe(31)
    expect(await storeA.get(headsKey)).not.toBeNull()
    await s1.close()
    const second = recording(storeA)
    const s2 = await open(second.store, a)
    expect(s2.revision().digest).toBe(digest)
    expect(second.reads.filter(factKey)).toEqual([])
  })
})

describe('warm open lists what did not fold', () => {
  // V8 coverage instruments 288 signed/encrypted setup operations; the assertions
  // bound store I/O, so allow their setup cost without changing those bounds.
  it('lists the same number of store keys whatever the history length (fact packs)', { timeout: 120_000 }, async () => {
    const [a, b] = await Promise.all([member(), member()])
    const created = await createLogGenesis({
      creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true }],
      privateLog: true,
      imports: { 'app/counter': COUNTER },
      topics: { counter: { module: 'app/counter', initialState: null } },
    })
    const fold = { high: 16, keep: 4, pack: 8 }
    const open = async (store: BytesStore, who: typeof a): Promise<ApplicationSession> => {
      const session = await createApplicationSession({
        device: await openApplicationDevice({ store, create: true, managedSigner: who.identity, managedWrapKey: who.wrap }),
        genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]), fold,
      })
      closes.push(() => session.close())
      return session
    }
    const listedAfter = async (n: number): Promise<{ listed: number; reads: number }> => {
      const storeA = new MemoryBytesStore()
      const sa = await open(storeA, a)
      const sb = await open(new MemoryBytesStore(), b)
      for (let i = 0; i < n; i++) {
        const op = await sa.submit({ visibility: 'encrypted', updates: [{ topic: 'counter', input: { v: i } }], authorTimestampMs: BigInt(1_000 + i) })
        expect((await op.materialized()).outcome).toBe('accepted')
        if (i % 32 === 31 || i === n - 1) {
          // B retains A's ops, so they settle and can pack.
          await sb.mergeFacts(await sa.exportFacts())
          const retentions = await sb.retainMany(sb.unreceiptedOpIdsByAuthor(a.identity.publicKey, true).map(opId => ({ opId })))
          await sa.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [], retentions, evidence: [] })
        }
      }
      const digest = sa.revision().digest
      await sa.close()
      await sb.close()
      const { store, reads, listed } = recording(storeA)
      const reopened = await open(store, a)
      expect(reopened.revision().digest).toBe(digest)
      expect(((await reopened.query('counter')).value as { n: number }).n).toBe(n)
      await reopened.close()
      return { listed: listed.length, reads: reads.length }
    }
    const small = await listedAfter(48)
    const large = await listedAfter(240)
    // Five times the history: at most one fold suffix plus one partial pack more keys listed.
    expect(large.listed - small.listed).toBeLessThanOrEqual(fold.high + fold.pack)
    expect(large.reads - small.reads).toBeLessThanOrEqual(fold.high + fold.pack)
  })
})
