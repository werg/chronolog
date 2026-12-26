import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService } from './log-session.js'

const TEAM = '11'.repeat(32)
const EXEC = '22'.repeat(32)

const CATALOG_PROGRAM = `export default {
  reduce(state, tx) {
    return { ok: true, state: { ...state, [tx.payload.id]: tx.payload.price } }
  },
  query(state, input) {
    if (input && input.id) return { id: input.id, price: state[input.id] ?? null, viaQuery: true }
    return state
  },
}`

const JOIN_PROGRAM = `export default {
  reduce(state, tx, ctx) {
    if (tx.payload && tx.payload.tryDomain) {
      return { ok: true, state: { ...state, hasDomainInReduce: typeof ctx.domain } }
    }
    return { ok: true, state: { ...state, [tx.payload.order]: tx.payload.item } }
  },
  query(state, input, ctx) {
    if (input && input.readDomain) {
      const d = ctx.domain(input.readDomain)
      if (input.useQuery) return d.query(input.topic, input.args ?? null)
      return d.topic(input.topic)
    }
    if (input && input.join) {
      const prices = ctx.domain('catalog').topic('items')
      const out = {}
      for (const [order, item] of Object.entries(state)) {
        out[order] = { item, price: prices[item] ?? null }
      }
      return out
    }
    return state
  },
}`

const SQL_CATALOG_PROGRAM = `import { openDb } from 'chronolog:sqlite';
export default {
  reduce(state, tx) {
    const db = openDb(state && state.dbRoot ? state.dbRoot : null);
    db.exec('CREATE TABLE IF NOT EXISTS products (id TEXT PRIMARY KEY, price INTEGER NOT NULL)', [], 'admin');
    db.exec('INSERT OR REPLACE INTO products (id, price) VALUES (?, ?)', [tx.payload.id, tx.payload.price], 'admin');
    const dbRoot = db.commit();
    db.close();
    return { ok: true, state: { dbRoot } };
  },
  query(state, input) {
    if (!state || !state.dbRoot) return [];
    const db = openDb(state.dbRoot);
    const rows = input && input.id
      ? db.query('SELECT id, price FROM products WHERE id = ?', [input.id])
      : db.query('SELECT id, price FROM products ORDER BY id', []);
    db.close();
    return rows;
  },
}`

const open: LogApplicationSession[] = []
afterEach(async () => {
  for (const app of open.splice(0)) await app.close()
})

async function createMultiDomainApp() {
  const owner = createLogIdentity()
  const service = createLogIdentity()
  const host = new LogService({ identity: service, store: new MemoryBytesStore() })
  const teamKey = generateEpochKey()
  const execKey = generateEpochKey()
  const genesis = await createLog(host, {
    creator: owner,
    finality: notaryPolicy(host.info().voterId, { quietMs: 200, intervalMs: 0 }),
    trustedIssuers: [service.publicKeyHex],
    domains: [
      { domain: 'catalog', isDefaultDomain: true, topics: ['items', 'sqldb'] },
      { domain: 'public_orders', topics: ['pub_orders'] },
      { domain: 'team_orders', privacy: { content: { group: TEAM } }, topics: ['orders'] },
      { domain: 'team_notes', privacy: { content: { group: TEAM } }, topics: ['notes'] },
      { domain: 'exec_vault', privacy: { content: { group: EXEC } }, topics: ['secrets'] },
    ],
    initialGroups: [groupEpoch(TEAM, teamKey), groupEpoch(EXEC, execKey)],
  })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  open.push(app)
  app.session.setGroupKey(TEAM, teamKey)
  app.session.setGroupKey(EXEC, execKey)
  await app.sync()

  const catalogMod = 'cas:sha256-' + await app.cas.put(utf8(CATALOG_PROGRAM), [], 'public')
  const joinMod = 'cas:sha256-' + await app.cas.put(utf8(JOIN_PROGRAM), [], 'public')
  const sqlMod = 'cas:sha256-' + await app.cas.put(utf8(SQL_CATALOG_PROGRAM), [], 'public')

  for (const [domain, topic, module] of [
    ['catalog', 'items', catalogMod],
    ['catalog', 'sqldb', sqlMod],
    ['public_orders', 'pub_orders', joinMod],
    ['team_orders', 'orders', joinMod],
    ['team_notes', 'notes', catalogMod],
    ['exec_vault', 'secrets', joinMod],
  ] as const) {
    const res = await app.session.bindTopic({ domain, topic, module, initialState: {} })
    expect(res).toMatchObject({ ok: true })
  }
  await app.sync()
  return { app, host, genesis, owner, teamKey, execKey }
}

describe('Phase 1: cross-domain read-only query()', () => {
  it('allows public->public, private(G)->public, and private(G)->private(G) reads and nested queries including SQLite', async () => {
    const { app } = await createMultiDomainApp()
    await app.write('items', 'set', { id: 'tea', price: 5 })
    await app.write('sqldb', 'set', { id: 'coffee', price: 9 })
    await app.write('pub_orders', 'add', { order: 'p1', item: 'tea' })
    await app.write('orders', 'add', { order: 't1', item: 'tea' })
    await app.write('notes', 'set', { id: 'memo', price: 42 })

    // public -> public (topic & nested query)
    expect(await app.query('pub_orders', { join: true })).toEqual({ p1: { item: 'tea', price: 5 } })
    expect(await app.query('pub_orders', { readDomain: 'catalog', topic: 'items', useQuery: true, args: { id: 'tea' } })).toEqual({ id: 'tea', price: 5, viaQuery: true })

    // private(TEAM) -> public (topic, nested query, and SQLite sibling query)
    expect(await app.query('orders', { join: true })).toEqual({ t1: { item: 'tea', price: 5 } })
    expect(await app.query('orders', { readDomain: 'catalog', topic: 'sqldb', useQuery: true, args: { id: 'coffee' } })).toEqual({ columns: ['id', 'price'], rows: [['coffee', 9]] })

    // private(TEAM) -> private(TEAM) (same key group)
    expect(await app.query('orders', { readDomain: 'team_notes', topic: 'notes' })).toEqual({ memo: 42 })

    // Through LogReadView (queryAtSnapshot)
    const view = await app.readView()
    try {
      expect(await view.query('orders', { join: true })).toEqual({ t1: { item: 'tea', price: 5 } })
      expect(await view.query('orders', { readDomain: 'catalog', topic: 'sqldb', useQuery: true, args: { id: 'coffee' } })).toEqual({ columns: ['id', 'price'], rows: [['coffee', 9]] })
    } finally {
      view.release()
    }
  }, 60_000)

  it('enforces flowRulePermitsRead: blocks public->private and private(G1)->private(G2) and unknown domains', async () => {
    const { app } = await createMultiDomainApp()
    await app.write('orders', 'add', { order: 't1', item: 'tea' })
    await app.write('secrets', 'add', { order: 'e1', item: 'gold' })

    // public -> private(TEAM): MUST FAIL
    await expect(app.query('pub_orders', { readDomain: 'team_orders', topic: 'orders' })).rejects.toThrow(/DOMAIN_READ_FORBIDDEN:team_orders/u)
    await expect(app.query('pub_orders', { readDomain: 'team_orders', topic: 'orders', useQuery: true })).rejects.toThrow(/DOMAIN_READ_FORBIDDEN:team_orders/u)

    // private(TEAM) -> private(EXEC): MUST FAIL
    await expect(app.query('orders', { readDomain: 'exec_vault', topic: 'secrets' })).rejects.toThrow(/DOMAIN_READ_FORBIDDEN:exec_vault/u)
    // private(EXEC) -> private(TEAM): MUST FAIL
    await expect(app.query('secrets', { readDomain: 'team_orders', topic: 'orders' })).rejects.toThrow(/DOMAIN_READ_FORBIDDEN:team_orders/u)

    // Unknown domain: MUST FAIL
    await expect(app.query('orders', { readDomain: 'nonexistent', topic: 'x' })).rejects.toThrow(/UNKNOWN_DOMAIN:nonexistent/u)
  }, 60_000)

  it('never exposes ctx.domain inside reduce()', async () => {
    const { app } = await createMultiDomainApp()
    const op = await app.submit({ updates: [{ topic: 'orders', command: 'check', input: { tryDomain: true } }] })
    expect((await op.materialized()).outcome).toBe('accepted')
    expect(await app.query('orders', null)).toEqual({ hasDomainInReduce: 'undefined' })
  }, 60_000)

  it('matches blind/public-only replica parity without private group keys', async () => {
    const { app, host, genesis } = await createMultiDomainApp()
    await app.write('items', 'set', { id: 'tea', price: 5 })
    await app.write('pub_orders', 'add', { order: 'p1', item: 'tea' })
    await app.write('orders', 'add', { order: 't1', item: 'tea' })
    await app.sync()

    // A public-only reader holds no private group keys
    const guest = createLogIdentity()
    const pubReader = await LogApplicationSession.open({ genesis, identity: guest, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    open.push(pubReader)
    await pubReader.sync()
    expect(await pubReader.query('pub_orders', { join: true })).toEqual({ p1: { item: 'tea', price: 5 } })
    await expect(pubReader.query('pub_orders', { readDomain: 'team_orders', topic: 'orders' })).rejects.toThrow(/DOMAIN_READ_FORBIDDEN:team_orders/u)
  }, 60_000)
})
