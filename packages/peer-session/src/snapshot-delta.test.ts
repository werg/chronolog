/**
 * `session.snapshotDelta(sinceStateRoot)` (C2): the CAS pages and bytes a bundle of the current
 * state adds to one exported earlier, by a Merkle diff that never descends into shared subtrees.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import { readSnapshotBundleHeader } from './snapshot-codec.js'
import type { ApplicationSession } from './session.js'

const SQL = `
import { openDb } from 'chronolog:sqlite';
export default {
  reduce(state, tx) {
    const db = openDb(state);
    db.exec('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)', [], { mode: 'admin' });
    db.exec('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v', [tx.payload.k, tx.payload.v], { mode: 'admin' });
    return { ok: true, state: db.commit() };
  },
};
`

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

async function page(): Promise<ApplicationSession> {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  const wrap = { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) }
  const created = await createLogGenesis({
    creator: { publicKey: identity.publicKey, wrapKey: wrap.publicKey, reader: true, writer: true, administrator: true },
    privateLog: true,
    imports: { 'app/kv': SQL },
    topics: { kv: { module: 'app/kv', initialState: null } },
  })
  const session = await createApplicationSession({
    device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: identity, managedWrapKey: wrap }),
    genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]),
  })
  closes.push(() => session.close())
  return session
}

describe('snapshotDelta', () => {
  it('counts only the pages that changed since an exported state, and all of them for an unknown one', async () => {
    const s = await page()
    let ts = 1_000n
    // Enough rows for a multi-page SQLite tree, with large values so pages fill.
    for (let i = 0; i < 120; i++) await (await s.command('set', { k: `k${i}`, v: 'x'.repeat(400) + i }, { authorTimestampMs: ts++ })).materialized()
    const bundle = (await s.exportMaterializedSnapshot())!
    const header = (await readSnapshotBundleHeader(bundle, s.logId))!
    const first = (await s.snapshotDelta(header.stateRoot))!
    // Nothing changed since the export.
    expect(first).toMatchObject({ known: true, pages: 0, bytes: 0, stateRoot: header.stateRoot })
    const full = (await s.snapshotDelta(null))!
    expect(full.known).toBe(false)
    expect(full.pages).toBeGreaterThan(8)
    // One row changes: a few pages along one path, far fewer than the whole tree.
    await (await s.command('set', { k: 'k7', v: 'changed' }, { authorTimestampMs: ts })).materialized()
    const delta = (await s.snapshotDelta(header.stateRoot))!
    expect(delta.known).toBe(true)
    expect(delta.stateRoot).not.toBe(header.stateRoot)
    expect(delta.pages).toBeGreaterThan(0)
    expect(delta.pages).toBeLessThan(full.pages / 2)
    expect(delta.bytes).toBeLessThan(full.bytes / 2)
    expect(delta.stateBytes).toBeGreaterThan(0)
    // An unknown earlier state counts every page, like a full bundle.
    const unknown = (await s.snapshotDelta('00'.repeat(32)))!
    expect(unknown.known).toBe(false)
    expect(unknown.pages).toBeGreaterThanOrEqual(full.pages)
  })
})
