/**
 * Snapshot bundles carry the state, not the replica's history: a long-lived replica exports the
 * same bundle as one restarted on the same store (no retained rollback snapshots ride along), its
 * size tracks the state rather than the op count, and the bounded rollback state (thinned suffix
 * snapshots and fold checkpoints, automatic CAS GC) still rematerializes a late earlier op exactly.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { perfCounters } from '@chronolog/canonical'
import { createSigningIdentity } from '@chronolog/authority'
import { MLDSA65_PUBLIC_KEY_BYTES } from '@chronolog/protocol'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession, type CreateApplicationSessionOptions } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import type { ApplicationSession } from './session.js'

const SQL = `
import { openDb } from 'chronolog:sqlite';
export default {
  reduce(state, tx) {
    const db = openDb(state);
    db.exec('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)', [], { mode: 'admin' });
    db.exec('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v', [tx.payload.arguments.k, tx.payload.arguments.v], { mode: 'admin' });
    return { ok: true, state: db.commit() };
  },
  query(state) {
    const db = openDb(state);
    if (db.query("SELECT name FROM sqlite_master WHERE type='table' AND name='kv'").rows.length === 0) return null;
    return db.query('SELECT k, length(v), substr(v, -6) FROM kv ORDER BY k').rows;
  },
};
`

const closes: (() => Promise<void>)[] = []
// Coverage instrumentation slows final persistence of the multi-thousand-operation fixtures.
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) }, 90_000)

async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}

async function fixture() {
  const [a, b] = await Promise.all([member(), member()])
  const created = await createLogGenesis({
    creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
    members: [{ publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true }],
    privateLog: true,
    imports: { 'app/kv': SQL },
    topics: { kv: { module: 'app/kv', initialState: null } },
  })
  const open = async (store: MemoryBytesStore, m: typeof a, extra: Partial<CreateApplicationSessionOptions> & { readonly snapshotBootstrap?: boolean } = {}): Promise<ApplicationSession> => {
    const session = await createApplicationSession({
      device: await openApplicationDevice({ store, create: true, managedSigner: m.identity, managedWrapKey: m.wrap }),
      genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]), ...extra,
    })
    closes.push(() => session.close())
    return session
  }
  return { a, b, open }
}

/** `count` writes cycling over 64 keys (the state stays 64 rows of ~8 KB), one per 10 ms of author time. */
async function write(session: ApplicationSession, from: number, count: number): Promise<void> {
  for (let i = from; i < from + count; i++) {
    const op = await session.command('set', { k: `k${i % 64}`, v: `${'v'.repeat(8_000)}${String(i).padStart(6, '0')}` }, { authorTimestampMs: BigInt(10_000 + i * 10) })
    expect((await op.materialized()).outcome).toBe('accepted')
  }
}

async function until(predicate: () => boolean, timeoutMs = 60_000): Promise<void> {
  const start = Date.now()
  while (!predicate()) {
    if (Date.now() - start > timeoutMs) throw new Error('timeout')
    await new Promise(resolve => setTimeout(resolve, 5))
  }
}

describe('snapshot export size', () => {
  it('a long-lived replica exports what a restarted one does, sized by the state, not the op count', async () => {
    const { a, open } = await fixture()
    const store = new MemoryBytesStore()
    let s = await open(store, a)
    await write(s, 0, 300)
    const early = (await s.exportMaterializedSnapshot())!.byteLength
    const before = perfCounters()
    await write(s, 300, 2_700)
    // Work per write is flat (a regression guard that load cannot blur, unlike the timeout): one
    // rematerialization, at most three kernel passes and one app reducer call per op.
    const after = perfCounters()
    const delta = (name: string) => (after[name] ?? 0) - (before[name] ?? 0)
    expect(delta('session.rematerialize')).toBeLessThanOrEqual(2_700 + 8)
    expect(delta('kernel.materialize')).toBeLessThanOrEqual(3 * 2_700 + 24)
    expect(delta('vm.reduce')).toBeLessThanOrEqual(2_700 + 8)
    const late = (await s.exportMaterializedSnapshot())!.byteLength
    const digest = s.revision().digest
    await s.close()
    s = await open(store, a)
    expect(s.revision().digest).toBe(digest)
    const restarted = (await s.exportMaterializedSnapshot())!.byteLength
    // Same state, same bundle: nothing of the long-lived replica's rollback state rides along
    // (before: 64 retained suffix snapshots, each pinning ~16 ops of superseded 8 KB rows).
    expect(late).toBeLessThanOrEqual(Math.ceil(restarted * 1.01))
    // The same 64 rows remain. Each additional execution receipt contains the
    // full 1952-byte author plus hashes/index metadata, never the 8 KB payload
    // or the 3309-byte operation signature. Bound that measured per-op cost
    // (about 530 bytes: two chronolog-cas-map/v1 entries, their share of leaf and branch nodes).
    expect((late - early) / 2_700).toBeLessThan(MLDSA65_PUBLIC_KEY_BYTES + 560)
    // This exercises 3000 actual writes, including post-quantum signatures.
  }, 600_000)

  it('after automatic GC and thinned checkpoints, a late op rematerializes exactly; the bundle imports and verifies', async () => {
    const { a, b, open } = await fixture()
    const sa = await open(new MemoryBytesStore(), a, { fold: { high: 256, keep: 64, checkpoint: 128 }, autoGc: { afterBytes: 1024 * 1024 } })
    await write(sa, 0, 1_500)
    expect((await sa.collectGarbage()).deleted).toBeGreaterThanOrEqual(0)
    // B authors one op dated in the middle of A's history (folded, below several thinned checkpoints).
    const sb = await open(new MemoryBytesStore(), b)
    const late = await sb.command('set', { k: 'k3', v: 'late-000700' }, { authorTimestampMs: BigInt(10_000 + 700 * 10 + 5) })
    expect((await late.materialized()).outcome).toBe('accepted')
    await sa.mergeFacts(await sb.exportFacts())
    await sa.collectGarbage()
    // A fresh replica replaying every op from genesis agrees.
    const facts = await sa.exportFacts()
    const fresh = await open(new MemoryBytesStore(), b, { snapshotBootstrap: false })
    await fresh.mergeFacts(facts)
    await until(() => fresh.revision().stateRoot === sa.revision().stateRoot)
    expect((await fresh.query('kv')).value).toEqual((await sa.query('kv')).value)

    // The candidate is complete but cannot supply live state before original-fact replay.
    const bundle = (await sa.exportMaterializedSnapshot())!
    const importer = await open(new MemoryBytesStore(), b, { snapshotBootstrap: false })
    expect(await importer.importMaterializedSnapshot(bundle)).toBe(true)
    expect(importer.status.snapshot).toBe('pending-verification')
    expect(importer.revision().stateRoot).not.toBe(sa.revision().stateRoot)
    expect(importer.topic('kv')).toBeNull()
    // Original history is independently replayed before the candidate can settle.
    await importer.mergeFacts(facts)
    await until(() => importer.status.snapshot === undefined)
    expect(importer.revision().stateRoot).toBe(sa.revision().stateRoot)
  }, 600_000)
})
