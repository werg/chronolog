import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService } from './log-session.js'

const TEAM = '44'.repeat(32)

const LEDGER_PROGRAM = `export default {
  reduce(state, tx) {
    return { ok: true, state: { ...state, [tx.payload.id]: { order: tx.payload.order, amount: tx.payload.amount } } }
  },
  query(state) { return state },
}`

const ORDERS_PROGRAM = `export default {
  reduce(state, tx) {
    const shown = tx.shown || []
    const sibling = shown.find(s => Array.isArray(s.of) && s.of[0] === 'self' && s.of[1] === 'ledger')
    if (!sibling) return { ok: false, code: 'missing_sibling_proof' }
    const amountRow = sibling.rows.find(r => r.path[r.path.length - 1] === 'amount')
    const orderRow = sibling.rows.find(r => r.path[r.path.length - 1] === 'order')
    return {
      ok: true,
      state: {
        ...state,
        [tx.payload.key]: {
          of: sibling.of,
          order: orderRow ? orderRow.value : null,
          amount: amountRow ? amountRow.value : null,
        },
      },
    }
  },
  query(state) { return state },
}`

const open: LogApplicationSession[] = []
afterEach(async () => {
  for (const app of open.splice(0)) await app.close()
})

describe('Phase 3A-B: sibling-domain shown (of: ["self", domain]) & submit({ refs })', () => {
  it.each([false, true])('proves sibling domain rows via submit({ refs }) without setSource, enforces once, and keeps zero source/ topic (ledger private: %s)', async ledgerPrivate => {
    const owner = createLogIdentity()
    const service = createLogIdentity()
    const host = new LogService({ identity: service, store: new MemoryBytesStore() })
    const key = generateEpochKey()
    const pol = notaryPolicy(host.info().voterId, { quietMs: 200, intervalMs: 0 })
    const genesis = await createLog(host, {
      creator: owner,
      finality: pol,
      trustedIssuers: [service.publicKeyHex],
      domains: [
        { domain: 'ledger', finality: pol, ...(ledgerPrivate ? { privacy: { content: { group: TEAM } } } : {}), topics: ['payments'] },
        { domain: 'orders', finality: pol, isDefaultDomain: true, topics: ['orders'] },
      ],
      ...(ledgerPrivate ? { initialGroups: [groupEpoch(TEAM, key)] } : {}),
    })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    open.push(app)
    if (ledgerPrivate) app.session.setGroupKey(TEAM, key)
    await app.sync()

    const ledgerMod = 'cas:sha256-' + await app.cas.put(utf8(LEDGER_PROGRAM), [], 'public')
    const ordersMod = 'cas:sha256-' + await app.cas.put(utf8(ORDERS_PROGRAM), [], 'public')
    expect(await app.session.bindTopic({ domain: 'ledger', topic: 'payments', module: ledgerMod, initialState: {} })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({ domain: 'orders', topic: 'orders', module: ordersMod, initialState: {} })).toMatchObject({ ok: true })
    await app.sync()

    // Write payment to sibling `ledger` domain and wait for finality
    await app.write('payments', 'pay', { id: 'p-1', order: 'ord-42', amount: 99 })
    await expect.poll(async () => { await app.sync(); return app.session.finality('ledger').finalCount }, { timeout: 30_000, interval: 100 }).toBe(1)

    // Submit to `orders` using ergonomic `refs` (no setSource needed!)
    const op1 = await app.submit({
      updates: [{ topic: 'orders', command: 'confirm', input: { key: 'k1' } }],
      refs: [{
        domain: 'ledger',
        path: ['topic', 'payments', 'p-1'],
        fields: ['order', 'amount'],
        once: ['topic', 'orders'],
      }],
    })
    expect((await op1.materialized()).outcome).toBe('accepted')
    expect(await app.query('orders', null)).toEqual({
      k1: { of: ['self', 'ledger'], order: 'ord-42', amount: 99 },
    })

    // Zero `source/*` tracking topic created in `orders` domain (no parallel-fold serialization!)
    const view = await app.readView()
    try {
      expect(view.topics.filter(t => t.startsWith('source/'))).toEqual([])
    } finally {
      view.release()
    }

    // Reusing the same `once` payment row MUST be refused with `shown:taken`!
    const opDup = await app.submit({
      updates: [{ topic: 'orders', command: 'confirm', input: { key: 'k2' } }],
      refs: [{
        domain: 'ledger',
        path: ['topic', 'payments', 'p-1'],
        fields: ['order', 'amount'],
        once: ['topic', 'orders'],
      }],
    })
    expect((await opDup.materialized()).rejectionCode).toBe('shown:taken')

    // Forged root MUST be refused with `shown:word`!
    const realShown = (await app.show('ledger', [{ path: ['topic', 'payments', 'p-1', 'amount'], taker: null }], { self: true }))!
    const tamperedRoot = new Uint8Array(realShown.rows[0]!.root)
    tamperedRoot[0] = (tamperedRoot[0]! + 1) & 0xff
    const opForged = await app.submit({
      updates: [{ topic: 'orders', command: 'confirm', input: { key: 'k3' } }],
      shown: { ...realShown, rows: [{ ...realShown.rows[0]!, root: tamperedRoot }] },
    })
    expect((await opForged.materialized()).rejectionCode).toBe('shown:word')

    // Blind/public-only replica (holding NO private keys!) folds the public `orders` domain identically!
    await app.sync()
    const guest = createLogIdentity()
    const pubReader = await LogApplicationSession.open({ genesis, identity: guest, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    open.push(pubReader)
    await pubReader.sync()
    expect(await pubReader.query('orders', null)).toEqual({
      k1: { of: ['self', 'ledger'], order: 'ord-42', amount: 99 },
    })
  }, 60_000)
})
