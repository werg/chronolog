/**
 * End-to-end coverage for cross-domain ergonomics, automatic couriers, SQL joins,
 * `domainRefs` allowlist, and full ZK `Message` / `Total` / `showZk` helpers (`docs/CROSS_DOMAIN.md`).
 */
import { afterEach, describe, expect, it } from 'vitest'
import { blake3Sync, bytesToHex, utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { encodeUnnamed, MINUTE } from '@chronolog/authority/seats'
import { memberChanging, memberCommitment, memberLasting } from '@chronolog/crypto'
import { Tree } from '@chronolog/state-tree'
import {
  encodeMessageHead,
  encodeSeatStatement,
  encodeTotalEntry,
  extractRecordListWitness,
  extractSeatsListWitness,
  loadZkSeat,
  proveMessage,
  proveSeat,
  proveTotal,
  verifyMessageProof,
  verifyTotalProof,
  ZK_SHOWN_VERIFIER_REF,
} from '@chronolog/zk-seat'
import {
  admitPrincipal,
  createLog,
  createLogIdentity,
  generateEpochKey,
  groupEpoch,
  LogApplicationSession,
  LogService,
  notaryPolicy,
  outboxReceiverKey,
  STANDARD_USES,
} from './index.js'

const open: LogApplicationSession[] = []
afterEach(async () => {
  for (const app of open.splice(0).reverse()) {
    try { await app.close() } catch { /* ignore */ }
  }
})

const TEAM = '11'.repeat(32)

describe('cross-domain extras: auto-courier, LogService public outbox, cross-log hearFrom, sqlJoin, domainRefs, shownRow & ZK Message/Total', () => {
  it('auto-delivers intra-log outbox, delivers public->public via LogService, and drains cross-log outbox via hearFrom', async () => {
    const owner = createLogIdentity()
    const svcId = createLogIdentity()
    const host = new LogService({ identity: svcId, store: new MemoryBytesStore() })
    const pol = notaryPolicy(host.info().voterId, { quietMs: 120, intervalMs: 0 })

    // Log A has two public domains (`alpha` -> `beta`) plus sends cross-log outbox to Log B!
    const genesisA = await createLog(host, {
      creator: owner,
      finality: pol,
      trustedIssuers: [svcId.publicKeyHex],
      domains: [
        { domain: 'alpha', finality: pol, isDefaultDomain: true, topics: ['emit'] },
        { domain: 'beta', finality: pol, topics: ['recv'] },
      ],
    })
    const genesisB = await createLog(host, {
      creator: owner,
      finality: pol,
      trustedIssuers: [svcId.publicKeyHex],
      domains: [
        { domain: 'dest', finality: pol, isDefaultDomain: true, topics: ['inbox'] },
      ],
    })
    // Grant service identity write on beta so `LogService.deliverPublicOutbox` can deliver public->public
    await admitPrincipal(host, genesisA.logId, { admitter: owner, principalHex: svcId.id, role: 'writer' })

    const senderSrc = `export default {
      reduce(s, tx) {
        const cur = s || { sent: 0 }
        return {
          ok: true,
          state: { sent: cur.sent + 1 },
          outbox: tx.payload.messages.map(m => ({ to: m.to, slot: m.slot, payload: m.body, amount: 10 })),
        }
      },
      query(s) { return s },
    }`
    const recvSrc = `export default {
      reduce(s, tx) {
        const cur = s || { got: [] }
        return { ok: true, state: { got: [...cur.got, ...(tx.payload.items || []).map(i => i.payload)] } }
      },
      query(s) { return s },
    }`

    const storeA = new MemoryBytesStore()
    const appA = await LogApplicationSession.open({
      genesis: genesisA,
      identity: owner,
      host,
      store: storeA,
      syncIntervalMs: 120,
      outboxCourier: { minJitterMs: 20, maxJitterMs: 40, ack: true },
    })
    const appB = await LogApplicationSession.open({
      genesis: genesisB,
      identity: owner,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 120,
      outboxCourier: { minJitterMs: 20, maxJitterMs: 40, ack: true },
    })
    open.push(appA, appB)
    await Promise.all([appA.sync(), appB.sync()])

    const sendModA = 'cas:sha256-' + await appA.cas.put(utf8(senderSrc), [], 'public')
    const recvModA = 'cas:sha256-' + await appA.cas.put(utf8(recvSrc), [], 'public')
    const recvModB = 'cas:sha256-' + await appB.cas.put(utf8(recvSrc), [], 'public')

    expect(await appA.session.bindTopic({ domain: 'alpha', topic: 'emit', module: sendModA, initialState: { sent: 0 } })).toMatchObject({ ok: true })
    expect(await appA.session.bindTopic({ domain: 'beta', topic: 'recv', module: recvModA, initialState: { got: [] }, config: { takesOutboxFrom: ['self:alpha/emit'] } })).toMatchObject({ ok: true })
    expect(await appB.session.bindTopic({ domain: 'dest', topic: 'inbox', module: recvModB, initialState: { got: [] }, config: { takesOutboxFrom: [`${genesisA.logId}:alpha/emit`] } })).toMatchObject({ ok: true })
    await Promise.all([appA.sync(), appB.sync()])

    // Link Log B to hear from Log A (enables cross-log outbox delivery + GC ack!)
    const stopHear = appB.hearFrom(appA)
    try {
      // Emit BOTH an intra-log message (alpha -> beta) AND a cross-log message (Log A alpha -> Log B dest/inbox)
      await appA.write('emit', 'go', {
        messages: [
          { to: { domain: 'beta', topic: 'recv' }, slot: 'intra-1', body: { kind: 'intra', n: 1 } },
          { to: { logId: genesisB.logId, domain: 'dest', topic: 'inbox' }, slot: 'xlog-1', body: { kind: 'xlog', n: 2 } },
        ],
      })

      // 1) Automatic background courier delivers intra-log message to `beta/recv` AND prunes via `ackOutbox`!
      await expect.poll(async () => appA.query<{ got: unknown[] }>('recv', null), { timeout: 20_000, interval: 100 }).toEqual({
        got: [{ kind: 'intra', n: 1 }],
      })
      const intraKey = outboxReceiverKey({ domain: 'beta', topic: 'recv' })
      await expect.poll(() => appA.session.getEngine('alpha').outboxRows().has(intraKey), { timeout: 20_000, interval: 100 }).toBe(false)

      // 2) `hearFrom` automatically delivers cross-log outbox message to Log B `dest/inbox` AND prunes it on Log A!
      await expect.poll(async () => appB.query<{ got: unknown[] }>('inbox', null), { timeout: 20_000, interval: 100 }).toEqual({
        got: [{ kind: 'xlog', n: 2 }],
      })
      const xlogKey = outboxReceiverKey({ logId: genesisB.logId, domain: 'dest', topic: 'inbox' })
      await expect.poll(async () => {
        await appA.sync()
        return appA.session.getEngine('alpha').outboxRows().has(xlogKey)
      }, { timeout: 20_000, interval: 100 }).toBe(false)
    } finally {
      stopHear()
    }

    // 3) Verify `LogService.deliverPublicOutbox` directly (reopen owner's device store with client auto-courier disabled!)
    await appA.close()
    const appNoCourier = await LogApplicationSession.open({
      genesis: genesisA,
      identity: owner,
      host,
      store: storeA,
      syncIntervalMs: 0,
      outboxCourier: false,
    })
    open.push(appNoCourier)
    await appNoCourier.caughtUp()
    await appNoCourier.sync()

    await appNoCourier.write('emit', 'go', {
      messages: [{ to: { domain: 'beta', topic: 'recv' }, slot: 'svc-1', body: { kind: 'service', n: 3 } }],
    })
    await expect.poll(async () => {
      await appNoCourier.sync()
      const rows = appNoCourier.session.settledEngine('alpha')?.outboxRows().get(outboxReceiverKey({ domain: 'beta', topic: 'recv' }))
      return [...rows?.values() ?? []].some(r => (r.payload as { readonly kind?: string })?.kind === 'service')
    }, { timeout: 20_000, interval: 100 }).toBe(true)

    await expect.poll(async () => {
      await appNoCourier.sync()
      const cps = await appNoCourier.publishCheckpoint('alpha')
      return cps.length
    }, { timeout: 20_000, interval: 100 }).toBeGreaterThan(0)
    // Publishing the public checkpoint triggers LogService's automatic public->public outbox courier!
    await expect.poll(async () => {
      await host.deliverPublicOutbox(genesisA.logId)
      await appNoCourier.sync()
      return appNoCourier.query<{ got: unknown[] }>('recv', null)
    }, { timeout: 10_000, interval: 100 }).toEqual({
      got: [{ kind: 'intra', n: 1 }, { kind: 'service', n: 3 }],
    })
  }, 60_000)

  it('supports ctx.shownRow, ctx.shownZk, app.showZk / submit({ refs: [{ zk }] }), and enforces domainRefs allowlist', async () => {
    const owner = createLogIdentity()
    const svcId = createLogIdentity()
    const host = new LogService({ identity: svcId, store: new MemoryBytesStore() })
    const pol = notaryPolicy(host.info().voterId, { quietMs: 120, intervalMs: 0 })

    const genesis = await createLog(host, {
      creator: owner,
      finality: pol,
      trustedIssuers: [svcId.publicKeyHex],
      domains: [
        { domain: 'ledger', finality: pol, topics: ['payments'] },
        { domain: 'other', finality: pol, topics: ['notes'] },
        { domain: 'roster', finality: pol, topics: ['members'] },
        // `orders` restricts sibling shown proofs to ONLY `ledger` and `roster` (not `other`!)
        { domain: 'orders', finality: pol, isDefaultDomain: true, topics: ['orders', 'ballots'], uses: [...new Set([...STANDARD_USES, 'zk-shown'])].sort(), domainRefs: ['ledger', 'roster'] },
      ],
    })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    open.push(app)
    await app.sync()

    const kvMod = 'cas:sha256-' + await app.cas.put(utf8(`export default {
      reduce(s, tx) { return { ok: true, state: { ...(s || {}), [tx.payload.id]: tx.payload.val } } },
      query(s) { return s },
    }`), [], 'public')
    const rosterMod = 'cas:sha256-' + await app.cas.put(utf8(`export default {
      exports: { seats: { from: 'records', layout: 'record64' } },
      reduce(s, tx) { return { ok: true, state: { records: tx.payload.records } } },
      query(s) { return s },
    }`), [], 'public')
    const ordersMod = 'cas:sha256-' + await app.cas.put(utf8(`export default {
      reduce(s, tx, ctx) {
        const pay = ctx.shownRow({ domain: 'ledger', prefix: ['topic', 'payments', tx.payload.payId], taken: true })
        if (!pay) ctx.reject('MISSING_PAYMENT')
        return { ok: true, state: { ...(s || {}), [tx.payload.orderId]: pay } }
      },
      query(s) { return s },
    }`), [], 'public')
    const ballotMod = 'cas:sha256-' + await app.cas.put(utf8(`export default {
      reduce(s, tx, ctx) {
        const zk = ctx.shownZk({ domain: 'roster', shape: 'seat', verifier: 'zk-shown' })
        if (!zk || !zk.taken) ctx.reject('MISSING_ZK')
        return { ok: true, state: { count: ((s && s.count) || 0) + 1, lastMark: zk.mark } }
      },
      query(s) { return s },
    }`), [], 'public')

    expect(await app.session.bindTopic({ domain: 'ledger', topic: 'payments', module: kvMod, initialState: {} })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({ domain: 'other', topic: 'notes', module: kvMod, initialState: {} })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({ domain: 'roster', topic: 'members', module: rosterMod, initialState: { records: [] }, config: { exports: { seats: { from: 'records', layout: 'record64' } } } })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({ domain: 'orders', topic: 'orders', module: ordersMod, initialState: {} })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({ domain: 'orders', topic: 'ballots', module: ballotMod, initialState: { count: 0 } })).toMatchObject({ ok: true })
    await app.sync()

    // Seed ledger payment, disallowed `other/notes` row, and 2-seat roster record64 export
    const aliceChanging = blake3Sync(utf8('extras-alice-c'))
    const aliceLasting = blake3Sync(utf8('extras-alice-l'))
    const bobChanging = blake3Sync(utf8('extras-bob-c'))
    const bobLasting = blake3Sync(utf8('extras-bob-l'))
    const NOW_MIN = Math.floor(Date.now() / MINUTE)
    const aliceUnnamed = encodeUnnamed({ who: memberCommitment(memberChanging(aliceChanging), memberLasting(aliceLasting)), cohorts: 1n, ending: 0n, end: 0, secretSince: 1, memberSince: 1 })
    const bobUnnamed = encodeUnnamed({ who: memberCommitment(memberChanging(bobChanging), memberLasting(bobLasting)), cohorts: 1n, ending: 0n, end: 0, secretSince: 1, memberSince: 1 })
    const { blake3Key, blake3Keyed } = await import('@chronolog/canonical')
    const SEAT_SELF_KEY = blake3Key(blake3Sync(utf8('chronolog/state-tree/v1/seat-self')))
    const makeRec = (u: Uint8Array, tag: string) => {
      const rec = new Uint8Array(64)
      rec.set(blake3Keyed(SEAT_SELF_KEY, u), 0)
      rec.set(blake3Sync(utf8(tag)), 32)
      return rec
    }
    const aliceRec = makeRec(aliceUnnamed, 'alice-named')
    const bobRec = makeRec(bobUnnamed, 'bob-named')

    await app.write('payments', 'put', { id: 'p1', val: { order: 'o1', amount: 99 } })
    await app.write('payments', 'put', { id: 'p2', val: { order: 'o2', amount: 145, currency: 'EUR' } })
    await app.write('notes', 'put', { id: 'n1', val: { text: 'disallowed' } })
    await app.write('members', 'set', { records: [bytesToHex(aliceRec), bytesToHex(bobRec)] })

    await expect.poll(async () => {
      await app.sync()
      return Math.min(
        app.session.finality('ledger').finalCount,
        app.session.finality('other').finalCount,
        app.session.finality('roster').finalCount,
      )
    }, { timeout: 30_000, interval: 100 }).toBeGreaterThanOrEqual(1)
    await expect.poll(async () => { await app.sync(); return app.session.finality('ledger').finalCount }, { timeout: 30_000, interval: 100 }).toBe(2)

    // 1) `ctx.shownRow` reconstructs `{ order: 'o1', amount: 99 }` from `submit({ refs })`!
    const okOrder = await app.submit({
      updates: [{ topic: 'orders', command: 'confirm', input: { orderId: 'o1', payId: 'p1' } }],
      refs: [{ domain: 'ledger', path: ['topic', 'payments', 'p1'], fields: ['order', 'amount'], once: ['topic', 'orders'] }],
    })
    expect((await okOrder.materialized()).outcome).toBe('accepted')

    // 1b) `app.write(..., { refs })` + `fields: '*'` auto-expands every scalar field of `p2` in one witness!
    const okWild = await app.write('orders', 'confirm', { orderId: 'o2', payId: 'p2' }, {
      refs: [{ domain: 'ledger', path: ['topic', 'payments', 'p2'], fields: '*', once: ['topic', 'orders'] }],
    })
    expect((await okWild.materialized()).outcome).toBe('accepted')
    expect(await app.query('orders', null)).toEqual({
      o1: { order: 'o1', amount: 99 },
      o2: { order: 'o2', amount: 145, currency: 'EUR' },
    })

    // 2) `domainRefs` allowlist refuses `of: ['self', 'other']` with `shown:source`!
    const blocked = await app.submit({
      updates: [{ topic: 'orders', command: 'confirm', input: { orderId: 'o2', payId: 'n1' } }],
      refs: [{ domain: 'other', path: ['topic', 'notes', 'n1'], fields: ['text'] }],
    })
    expect((await blocked.materialized()).rejectionCode).toBe('shown:source')

    // 3) `submit({ refs: [{ zk }] })` (powered by `app.showZk`) + `ctx.shownZk`!
    const bare = Tree.of({ seats: [] })
    const withSeats = bare.with([
      { path: ['seats', 0], record: aliceRec },
      { path: ['seats', 1], record: bobRec },
    ])
    if ('found' in withSeats) throw new Error('expected Tree')
    const listWitness = extractSeatsListWitness(withSeats.prove(['seats', 0]), 0)
    withSeats.release()
    bare.release()

    const scope = blake3Sync(utf8('extras-ballot'))
    const purpose = blake3Sync(utf8('extras-purpose'))
    const zkRuntime = await loadZkSeat()
    const seatBundle = await proveSeat({
      mode: 'changing',
      seat: 0,
      unnamed: aliceUnnamed,
      listWitness,
      changingSecret: aliceChanging,
      lastingSecret: aliceLasting,
      scope,
      cohortsMask: 1n,
      validAtMinute: NOW_MIN,
      purpose,
    }, zkRuntime)
    const statement = encodeSeatStatement({
      mode: 'changing',
      depth: seatBundle.depth,
      seatsRoot: seatBundle.seatsRoot,
      mark: seatBundle.mark,
      scope,
      cohortsMask: 1n,
      validAtMinute: NOW_MIN,
      purpose,
    })

    const voteOp = await app.submit({
      updates: [{ topic: 'ballots', command: 'cast', input: { choice: 'yes' } }],
      refs: [{ domain: 'roster', path: ['export', 'members', 'seats'], zk: { statement, stark: seatBundle.proof }, once: ['topic', 'ballots'] }],
    })
    expect((await voteOp.materialized()).outcome).toBe('accepted')
    const ballotState = await app.query<{ count: number; lastMark: string }>('ballots', null)
    expect(ballotState.count).toBe(1)
    expect(ballotState.lastMark).toMatch(/^[0-9a-f]{64}$/u)
    void ZK_SHOWN_VERIFIER_REF
  }, 60_000)

  it('executes read-only cross-domain SQLite JOIN via view.sqlJoin across public and private domains', async () => {
    const owner = createLogIdentity()
    const svcId = createLogIdentity()
    const host = new LogService({ identity: svcId, store: new MemoryBytesStore() })
    const pol = notaryPolicy(host.info().voterId, { quietMs: 120, intervalMs: 0 })
    const teamKey = generateEpochKey()

    const genesis = await createLog(host, {
      creator: owner,
      finality: pol,
      trustedIssuers: [svcId.publicKeyHex],
      domains: [
        { domain: 'pub', finality: pol, isDefaultDomain: true, topics: ['orders'] },
        { domain: 'team', finality: pol, privacy: { content: { group: TEAM } }, topics: ['billing'] },
      ],
      initialGroups: [groupEpoch(TEAM, teamKey)],
    })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    open.push(app)
    app.session.setGroupKey(TEAM, teamKey)
    await app.sync()

    const ordersSqlMod = 'cas:sha256-' + await app.cas.put(utf8(`import { openDb } from 'chronolog:sqlite'
      export default {
        reduce(s, tx) {
          const db = openDb(s && s.dbRoot ? s.dbRoot : null)
          db.exec('CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, sku TEXT NOT NULL)', [], 'admin')
          db.exec('INSERT OR REPLACE INTO items (id, sku) VALUES (?, ?)', [tx.payload.id, tx.payload.sku], 'admin')
          const dbRoot = db.commit()
          db.close()
          return { ok: true, state: { dbRoot } }
        },
        query(s) { return s },
      }`), [], 'public')
    const billingSqlMod = 'cas:sha256-' + await app.cas.put(utf8(`import { openDb } from 'chronolog:sqlite'
      export default {
        reduce(s, tx) {
          const db = openDb(s && s.dbRoot ? s.dbRoot : null)
          db.exec('CREATE TABLE IF NOT EXISTS invoices (order_id TEXT PRIMARY KEY, cents INTEGER NOT NULL)', [], 'admin')
          db.exec('INSERT OR REPLACE INTO invoices (order_id, cents) VALUES (?, ?)', [tx.payload.orderId, tx.payload.cents], 'admin')
          const dbRoot = db.commit()
          db.close()
          return { ok: true, state: { dbRoot } }
        },
        query(s) { return s },
      }`), [], 'public')

    expect(await app.session.bindTopic({ domain: 'pub', topic: 'orders', module: ordersSqlMod, initialState: {} })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({ domain: 'team', topic: 'billing', module: billingSqlMod, initialState: {} })).toMatchObject({ ok: true })
    await app.sync()

    await app.write('orders', 'add', { id: 'o-1', sku: 'widget' })
    await app.write('orders', 'add', { id: 'o-2', sku: 'gadget' })
    await app.write('billing', 'bill', { orderId: 'o-1', cents: 1500 })
    await app.write('billing', 'bill', { orderId: 'o-2', cents: 2900 })

    const view = await app.readView()
    try {
      const joined = await view.sqlJoin<{ id: string; sku: string; cents: number }>(
        { ord: ['pub', 'orders'], bill: ['team', 'billing'] },
        'SELECT o.id, o.sku, b.cents FROM ord.items o JOIN bill.invoices b ON o.id = b.order_id WHERE b.cents >= ? ORDER BY o.id',
        [1500],
      )
      expect(joined.rows).toEqual([
        { id: 'o-1', sku: 'widget', cents: 1500 },
        { id: 'o-2', sku: 'gadget', cents: 2900 },
      ])

      // Read-only enforcement: mutations MUST be rejected
      await expect(view.sqlJoin(
        { ord: ['pub', 'orders'] },
        "INSERT INTO ord.items (id, sku) VALUES ('bad', 'x')",
      )).rejects.toThrow()
    } finally {
      view.release()
    }

    // `app.sqlJoin()` shorthand hits `SqlJoinCache` when snapshots haven't changed!
    const beforeCache = app.sqlJoinCacheStats()
    const cachedJoin = await app.sqlJoin<{ id: string; sku: string; cents: number }>(
      { ord: ['pub', 'orders'], bill: ['team', 'billing'] },
      'SELECT o.id, o.sku, b.cents FROM ord.items o JOIN bill.invoices b ON o.id = b.order_id WHERE o.id = ?',
      ['o-2'],
    )
    expect(cachedJoin.rows).toEqual([{ id: 'o-2', sku: 'gadget', cents: 2900 }])
    expect(app.sqlJoinCacheStats().hits).toBe(beforeCache.hits + 1)

    // Mutating a source invalidates its `dbRoot` cache key automatically!
    await app.write('billing', 'bill', { orderId: 'o-2', cents: 3100 })
    const refreshedJoin = await app.sqlJoin<{ id: string; cents: number }>(
      { ord: ['pub', 'orders'], bill: ['team', 'billing'] },
      'SELECT o.id, b.cents FROM ord.items o JOIN bill.invoices b ON o.id = b.order_id WHERE o.id = ?',
      ['o-2'],
    )
    expect(refreshedJoin.rows).toEqual([{ id: 'o-2', cents: 3100 }])
    expect(app.sqlJoinCacheStats().misses).toBeGreaterThan(beforeCache.misses)
  }, 60_000)

  it('generates and verifies real Plonky3 BLAKE3 STARK proofs for Shape::Message and Shape::Total over zk-seat.wasm', async () => {
    const zkRuntime = await loadZkSeat()
    const NOW_MIN = 29_800_000

    // 1) Shape::Message over a private blinded 64-byte record list
    const msg0 = encodeMessageHead({ body: blake3Sync(utf8('body-0')), amount: 25_000n, minute: NOW_MIN, kind: 7, asset: 1, from: 44, to: 55 })
    const msg1 = encodeMessageHead({ body: blake3Sync(utf8('body-1')), amount: 1_000n, minute: NOW_MIN, kind: 7, asset: 1, from: 44, to: 99 })
    const privKey = { secret: blake3Sync(utf8('private-tree-secret')), inside: blake3Sync(utf8('private-tree-inside')) }
    const privBase = Tree.of({ msgs: [] }, [privKey])
    const privTree = privBase.with([
      { path: ['msgs', 0], record: msg0 },
      { path: ['msgs', 1], record: msg1 },
    ])
    if ('found' in privTree) throw new Error('expected Tree')
    const msgWitness = extractRecordListWitness(privTree.prove(['msgs', 0]), 0)
    privTree.release()
    privBase.release()

    expect(msgWitness.isPrivate).toBe(true)
    expect(msgWitness.salt).not.toBeNull()
    const context = blake3Sync(utf8('msg-context-1'))
    const purpose = blake3Sync(utf8('msg-purpose-1'))
    const msgProof = await proveMessage({
      index: 0,
      listWitness: msgWitness,
      context,
      validAtMinute: NOW_MIN - 10,
      leastAmount: 20_000n,
      msgKind: 7,
      to: 55,
      purpose,
    }, zkRuntime)

    expect(await verifyMessageProof({
      depth: msgProof.depth,
      listRoot: msgProof.listRoot,
      mark: msgProof.mark,
      context,
      validAtMinute: NOW_MIN - 10,
      leastAmount: 20_000n,
      msgKind: 7,
      to: 55,
      purpose,
    }, msgProof.proof, zkRuntime)).toBe(true)

    // Tampered threshold fails verification
    expect(await verifyMessageProof({
      depth: msgProof.depth,
      listRoot: msgProof.listRoot,
      mark: msgProof.mark,
      context,
      validAtMinute: NOW_MIN - 10,
      leastAmount: 99_999n,
      msgKind: 7,
      to: 55,
      purpose,
    }, msgProof.proof, zkRuntime)).toBe(false)

    // 2) Shape::Total over a 4-entry running-total record list
    let running = 1_000_000n
    const totals = [500n, 700n, 900n, 1_100n].map((amt, i) => {
      running += amt
      return encodeTotalEntry({ what: blake3Sync(utf8(`tx-${i}`)), amount: amt, minute: NOW_MIN + i, total: running, other: 9 })
    })
    const pubBase = Tree.of({ ledger: [] })
    const pubTree = pubBase.with(totals.map((record, i) => ({ path: ['ledger', i] as const, record })))
    if ('found' in pubTree) throw new Error('expected Tree')
    const wFirst = extractRecordListWitness(pubTree.prove(['ledger', 1]), 1)
    const wLast = extractRecordListWitness(pubTree.prove(['ledger', 3]), 3)
    pubTree.release()
    pubBase.release()

    const totalPurpose = blake3Sync(utf8('total-purpose-1'))
    const totalProof = await proveTotal({
      firstIndex: 1,
      firstWitness: wFirst,
      lastIndex: 3,
      lastWitness: wLast,
      sinceMinute: NOW_MIN + 1,
      leastTotal: 2_700n, // 700 + 900 + 1100 = 2700
      purpose: totalPurpose,
    }, zkRuntime)

    expect(await verifyTotalProof({
      depth: totalProof.depth,
      isPrivate: false,
      listRoot: totalProof.listRoot,
      sinceMinute: NOW_MIN + 1,
      leastTotal: 2_700n,
      purpose: totalPurpose,
    }, totalProof.proof, zkRuntime)).toBe(true)

    // Inflated leastTotal fails verification
    expect(await verifyTotalProof({
      depth: totalProof.depth,
      isPrivate: false,
      listRoot: totalProof.listRoot,
      sinceMinute: NOW_MIN + 1,
      leastTotal: 2_701n,
      purpose: totalPurpose,
    }, totalProof.proof, zkRuntime)).toBe(false)
  }, 60_000)
})
