import { bytesToHex, utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService } from './log-session.js'

const TEAM = '33'.repeat(32)

const SQL_INVOICES_PROGRAM = `import { openDb } from 'chronolog:sqlite';
export default {
  reduce(state, tx) {
    const db = openDb(state && state.dbRoot ? state.dbRoot : null);
    db.exec('CREATE TABLE IF NOT EXISTS invoices (id TEXT PRIMARY KEY, amount INTEGER NOT NULL, secret_note TEXT NOT NULL)', [], 'admin');
    db.exec('INSERT OR REPLACE INTO invoices (id, amount, secret_note) VALUES (?, ?, ?)', [tx.payload.id, tx.payload.amount, tx.payload.secretNote], 'admin');
    const dbRoot = db.commit();
    db.close();
    return { ok: true, state: { dbRoot } };
  },
  query(state, input) {
    if (!state || !state.dbRoot) return { columns: ['id', 'amount', 'secret_note'], rows: [] };
    const db = openDb(state.dbRoot);
    const res = db.query('SELECT id, amount, secret_note FROM invoices ORDER BY id', []);
    db.close();
    return res;
  },
}`

const POSTS_PROGRAM = `export default {
  reduce(state, tx) {
    if (tx.payload.kind === 'record') {
      return { ok: true, state: { ...state, records: [...(state.records || []), tx.payload.hex] } }
    }
    return { ok: true, state: { ...state, posts: [...(state.posts || []), tx.payload] } }
  },
  query(state) { return state },
}`

/** Its rows come from another topic. */
const COUNTS_PROGRAM = `export default {
  reduce(state) { return { ok: true, state } },
  query(state, input, ctx) { return [{ id: 'posts', n: (ctx.topic('other')?.posts || []).length }] },
}`

const CONSUMER_PROGRAM = `export default {
  reduce(state, tx) {
    return { ok: true, state: { ...state, [tx.payload.key]: tx.shown || [] } }
  },
  query(state) { return state },
}`

const open: LogApplicationSession[] = []
afterEach(async () => {
  for (const app of open.splice(0)) await app.close()
})

describe('Phase 2: state-tree exports (from/by/order/query, fields, record64, caching)', () => {
  it('exports SQLite query rows with field projection, caches what comes from an unchanged state, and proves rows cross-log', async () => {
    const owner = createLogIdentity()
    const service = createLogIdentity()
    const host = new LogService({ identity: service, store: new MemoryBytesStore() })
    const key = generateEpochKey()
    const genesis = await createLog(host, {
      creator: owner,
      finality: notaryPolicy(host.info().voterId, { quietMs: 200, intervalMs: 0 }),
      trustedIssuers: [service.publicKeyHex],
      domains: [{ domain: 'app', privacy: { content: { group: TEAM } }, isDefaultDomain: true, topics: ['invoices', 'other', 'still', 'counts'] }],
      initialGroups: [groupEpoch(TEAM, key)],
    })
    const bank = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    open.push(bank)
    bank.session.setGroupKey(TEAM, key)
    await bank.sync()

    const sqlMod = 'cas:sha256-' + await bank.cas.put(utf8(SQL_INVOICES_PROGRAM), [], 'public')
    const postsMod = 'cas:sha256-' + await bank.cas.put(utf8(POSTS_PROGRAM), [], 'public')

    expect(await bank.session.bindTopic({
      domain: 'app',
      topic: 'invoices',
      module: sqlMod,
      initialState: {},
      config: {
        exports: {
          byId: { query: null, by: 'id', fields: ['id', 'amount'] },
        },
      },
    })).toMatchObject({ ok: true })
    expect(await bank.session.bindTopic({
      domain: 'app',
      topic: 'other',
      module: postsMod,
      initialState: {},
      config: {
        exports: {
          recent: { from: 'posts', order: 'atMs', last: 2, fields: ['title'] },
          fixed: { from: 'records', layout: 'record64' },
        },
      },
    })).toMatchObject({ ok: true })
    expect(await bank.session.bindTopic({
      domain: 'app',
      topic: 'still',
      module: postsMod,
      initialState: { posts: [{ title: 'unchanged', atMs: 1 }] },
      config: { exports: { recent: { from: 'posts', order: 'atMs', last: 2, fields: ['title'] } } },
    })).toMatchObject({ ok: true })
    expect(await bank.session.bindTopic({
      domain: 'app',
      topic: 'counts',
      module: 'cas:sha256-' + await bank.cas.put(utf8(COUNTS_PROGRAM), [], 'public'),
      initialState: {},
      config: { exports: { of: { query: null, by: 'id', fields: ['id', 'n'] } } },
    })).toMatchObject({ ok: true })
    await bank.sync()

    await bank.write('invoices', 'put', { id: 'inv-1', amount: 250, secretNote: 'TOP-SECRET-MEMO' })
    await bank.write('other', 'add', { title: 'first', atMs: 10, secret: 'x' })
    await bank.write('other', 'add', { title: 'second', atMs: 20, secret: 'y' })
    await bank.write('other', 'add', { title: 'third', atMs: 30, secret: 'z' })
    const rec64 = new Uint8Array(64)
    rec64.fill(0x5a)
    await bank.write('other', 'add', { kind: 'record', hex: bytesToHex(rec64) })

    await expect.poll(async () => { await bank.sync(); return bank.session.finality('app').finalCount }, { timeout: 30_000, interval: 100 }).toBe(5)

    // Prove an exported SQLite row, an ordered list element, and a 64-byte record leaf
    const shown = await bank.show('app', [
      { path: ['export', 'invoices', 'byId', 'inv-1', 'amount'], taker: null },
      { path: ['export', 'other', 'recent', 0, 'title'], taker: null },
      { path: ['export', 'other', 'recent', 1, 'title'], taker: null },
      { path: ['export', 'other', 'fixed', 0], taker: null },
    ])
    expect(shown).not.toBeNull()

    // Verify unexported secret_note does not exist in export/invoices/byId/inv-1
    const secretShown = await bank.show('app', [
      { path: ['export', 'invoices', 'byId', 'inv-1', 'secret_note'], taker: null },
    ], { neighbours: true })
    expect(secretShown).not.toBeNull()

    // Consumer log verifies the exported rows via standard cross-log `shown`!
    const shopGen = await createLog(host, {
      creator: owner,
      finality: notaryPolicy(host.info().voterId, { quietMs: 200, intervalMs: 0 }),
      trustedIssuers: [service.publicKeyHex],
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['orders'] }],
    })
    const shop = await LogApplicationSession.open({ genesis: shopGen, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    open.push(shop)
    await shop.sync()
    const consumerMod = 'cas:sha256-' + await shop.cas.put(utf8(CONSUMER_PROGRAM), [], 'public')
    expect(await shop.session.bindTopic({ domain: 'app', topic: 'orders', module: consumerMod, initialState: {} })).toMatchObject({ ok: true })
    await shop.sync()

    const op = await shop.submit({ updates: [{ topic: 'orders', command: 'record', input: { key: 'a' } }], shown: shown! })
    expect((await op.materialized()).outcome).toBe('accepted')
    const recorded = (await shop.query<Record<string, Array<{ readonly rows: readonly { readonly found: unknown; readonly value: unknown }[] }>>>('orders', null))['a']![0]!
    expect(recorded.rows).toMatchObject([
      { found: 'value', value: 250 },
      { found: 'value', value: 'second' },
      { found: 'value', value: 'third' },
      { found: 'record', value: bytesToHex(rec64) },
    ])

    // Confirm unexported private column `secret_note` was stripped by `fields` projection
    const opSecret = await shop.submit({ updates: [{ topic: 'orders', command: 'record', input: { key: 's' } }], shown: secretShown! })
    expect((await opSecret.materialized()).outcome).toBe('accepted')
    const secretRow = (await shop.query<Record<string, Array<{ readonly rows: readonly { readonly found: unknown; readonly value: unknown }[] }>>>('orders', null))['s']![0]!
    expect(secretRow.rows[0]).toMatchObject({ found: false, value: null })

    // A write to `other` leaves the state of `still` as it was, so its export comes from the cache. That of
    // `counts` is a query over `other`: it is asked again though its own topic has not changed.
    expect(await bank.show('app', [{ path: ['export', 'counts', 'of', 'posts', 'n'], taker: null }])).not.toBeNull()
    expect(await bank.session.readExport('app', 'counts', 'of')).toMatchObject({ posts: { n: 3 } })
    const before = bank.session.exportCacheStats()
    await bank.write('other', 'add', { title: 'fourth', atMs: 40, secret: 'w' })
    await expect.poll(async () => { await bank.sync(); return bank.session.finality('app').finalCount }, { timeout: 30_000, interval: 100 }).toBe(6)
    expect(await bank.show('app', [{ path: ['export', 'still', 'recent', 0, 'title'], taker: null }])).not.toBeNull()
    expect(bank.session.exportCacheStats().hits).toBeGreaterThan(before.hits)
    expect(await bank.session.readExport('app', 'counts', 'of')).toMatchObject({ posts: { n: 4 } })
  }, 60_000)
})
