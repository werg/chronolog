import { blake3Sync, bytesToHex, utf8 } from '@chronolog/canonical'
import { ACK_OUTBOX, APPLY_OUTBOX, decodeOutboxHead, encodeKernelCbor, OUTBOX_NO_END, outboxReceiverKey } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it, onTestFinished, vi } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { courier } from './courier.fixture.js'
import { ackDeliveredOutbox, deliverPendingOutbox } from './outbox-courier.js'
import { hasPendingOutbox } from './outbox-pending.js'

vi.mock('./outbox-pending.js', async real => (await import('./courier.fixture.js')).withHeldCourier(await real()))

const TEAM = '55'.repeat(32)
const EXEC = '66'.repeat(32)

const SENDER_PROGRAM = `export default {
  reduce(state, tx) {
    const msgs = Array.isArray(tx.payload.messages) ? tx.payload.messages : [tx.payload]
    const outbox = msgs.map((m, i) => ({
      to: { domain: m.toDomain, topic: m.toTopic },
      slot: m.slot || ('msg-' + i),
      payload: m.body,
      amount: m.amount || 0,
      kind: m.kind || 7,
      asset: m.asset || 3,
      ends: m.ends ?? null,
    }))
    return { ok: true, state: { ...state, sent: (state.sent || 0) + outbox.length }, outbox }
  },
  query(state) { return state },
}`

const RECEIVER_PROGRAM = `export default {
  reduce(state, tx) {
    const received = [...(state.received || [])]
    if (tx.intent === 'applyOutbox') {
      for (const item of tx.payload.items || []) received.push(item.payload)
    }
    return { ok: true, state: { ...state, received } }
  },
  query(state) { return state },
}`

const open: LogApplicationSession[] = []
afterEach(async () => {
  for (const app of open.splice(0)) await app.close()
})

describe('Phase 3C: cross-domain outbox (64-byte head, takesOutboxFrom, courier batching & ack GC)', () => {
  it('emits 64-byte K_record outbox heads, delivers batched messages across privacy domains, enforces takesOutboxFrom and once, and prunes via ackOutbox', async () => {
    const owner = createLogIdentity()
    const service = createLogIdentity()
    const host = new LogService({ identity: service, store: new MemoryBytesStore() })
    const pol = notaryPolicy(host.info().voterId, { quietMs: 150, intervalMs: 0 })
    const teamKey = generateEpochKey()
    const execKey = generateEpochKey()

    const genesis = await createLog(host, {
      creator: owner,
      finality: pol,
      trustedIssuers: [service.publicKeyHex],
      settings: { team: { readers: { group: TEAM } }, audit: { readers: { group: EXEC } } },
      initialGroups: [groupEpoch(TEAM, teamKey), groupEpoch(EXEC, execKey)],
    })

    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    open.push(app)
    app.session.setGroupKey(TEAM, teamKey)
    app.session.setGroupKey(EXEC, execKey)
    await app.sync()

    const senderMod = 'cas:sha256-' + await app.cas.put(utf8(SENDER_PROGRAM), [], 'public')
    const receiverMod = 'cas:sha256-' + await app.cas.put(utf8(RECEIVER_PROGRAM), [], 'public')

    expect(await app.session.bindTopic({ topic: 'team/billing', module: senderMod, initialState: {} })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({ topic: 'team/untrusted', module: senderMod, initialState: {} })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({ topic: 'inbox', module: receiverMod, initialState: {}, config: { takesOutboxFrom: ['self:team/team/billing'] } })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({ topic: 'audit', module: receiverMod, initialState: {}, config: { takesOutboxFrom: ['self:team/*'] } })).toMatchObject({ ok: true })
    await app.sync()

    // Emit 2 outbox messages from private `team/billing` -> public the public `inbox` AND 1 -> private `audit`
    await app.write('team/billing', 'charge', {
      messages: [
        { toDomain: '/', toTopic: 'inbox', slot: 'inv-1', body: { orderId: 101, paid: true }, amount: 500, kind: 7, asset: 3 },
        { toDomain: '/', toTopic: 'inbox', slot: 'inv-2', body: { orderId: 102, paid: true }, amount: 750, kind: 7, asset: 3 },
        { toDomain: 'audit', toTopic: 'audit', slot: 'aud-1', body: { event: 'settled', total: 1250 }, amount: 1250, kind: 9, asset: 1 },
      ],
    })
    // Also emit from `team/untrusted` -> the public `inbox` (NOT in takesOutboxFrom!)
    await app.write('team/untrusted', 'spoof', { toDomain: '/', toTopic: 'inbox', slot: 'bad-1', body: { forged: true } })

    await expect.poll(async () => { await app.sync(); return app.session.finality('team').finalCount }, { timeout: 30_000, interval: 100 }).toBe(2)

    // Verify the 64-byte `head` K_record layout in `team`'s state tree
    const pubRecvKey = outboxReceiverKey({ domain: '/', topic: 'inbox' })
    const outRows = [...app.session.settledEngine('team')!.outboxRows().get(pubRecvKey)!.values()]
    const inv1 = outRows.find(r => r.entry.slot === 'inv-1')!
    expect(inv1.head.length).toBe(64)
    const headDecoded = decodeOutboxHead(inv1.head)
    expect(headDecoded.amount).toBe(500n)
    expect(headDecoded.kind).toBe(7)
    expect(headDecoded.asset).toBe(3)
    expect(headDecoded.endsMinute).toBe(OUTBOX_NO_END)
    expect(bytesToHex(headDecoded.payloadDigest)).toBe(bytesToHex(blake3Sync(encodeKernelCbor({ orderId: 101, paid: true }))))

    // Proving `head` from the state tree returns `found: 'record'` (64 bytes)!
    const headShown = await app.show('team', [{ path: ['out', pubRecvKey, inv1.id, 'head'], taker: null }], { self: true })
    expect(headShown).not.toBeNull()

    // Direct `applyOutbox` without verified `shown` MUST be refused (`OUTBOX_UNVERIFIED`)
    const unverifiedOp = await app.submit({ updates: [{ topic: 'inbox', command: APPLY_OUTBOX, input: { items: [{ payload: { fake: true } }] } }] })
    expect((await unverifiedOp.materialized()).rejectionCode).toBe('OUTBOX_UNVERIFIED:inbox')

    // Delivery from `team/untrusted` MUST be refused (`OUTBOX_NOT_TAKEN:inbox`)
    const badRow = outRows.find(r => r.source === 'team/untrusted')!
    const badShown = (await app.show('team', [
      { path: ['out', pubRecvKey, badRow.id], taker: ['topic', 'inbox'] },
      { path: ['out', pubRecvKey, badRow.id, 'source'], taker: null },
      { path: ['out', pubRecvKey, badRow.id, 'head'], taker: null },
    ], { self: true }))!
    const badOp = await app.submit({ updates: [{ topic: 'inbox', command: APPLY_OUTBOX, input: { items: [{ id: badRow.id, payload: badRow.payload }] } }], shown: badShown })
    expect((await badOp.materialized()).rejectionCode).toContain('OUTBOX_NOT_TAKEN:inbox')

    // Misrouted target: showing `audit`'s outbox row to the public `inbox` MUST fail (`OUTBOX_TARGET_MISMATCH:inbox`)!
    const execRecvKeyEarly = outboxReceiverKey({ domain: 'audit', topic: 'audit' })
    const execRow = [...app.session.settledEngine('team')!.outboxRows().get(execRecvKeyEarly)!.values()][0]!
    const misroutedShown = (await app.show('team', [
      { path: ['out', execRecvKeyEarly, execRow.id], taker: ['topic', 'inbox'] },
      { path: ['out', execRecvKeyEarly, execRow.id, 'source'], taker: null },
      { path: ['out', execRecvKeyEarly, execRow.id, 'head'], taker: null },
    ], { self: true }))!
    const misroutedOp = await app.submit({ updates: [{ topic: 'inbox', command: APPLY_OUTBOX, input: { items: [{ id: execRow.id, payload: execRow.payload }] } }], shown: misroutedShown })
    expect((await misroutedOp.materialized()).rejectionCode).toContain('OUTBOX_TARGET_MISMATCH:inbox')

    // Now test the legit courier delivery for `billing` rows (batched!)
    // First test that `ackOutbox` BEFORE delivery MUST fail (`OUTBOX_ACK_UNVERIFIED`)
    const badAck = await app.submit({ updates: [{ topic: 'team/billing', command: ACK_OUTBOX, input: { items: [{ receiver: pubRecvKey, id: inv1.id }] } }] })
    expect((await badAck.materialized()).rejectionCode).toContain('OUTBOX_ACK_UNVERIFIED')

    // Deliver the authorized `billing` messages to the public `inbox` (batched into 1 entry!) and `audit`
    const billingPubRows = outRows.filter(r => r.source === 'team/billing')
    const batchShowRows = billingPubRows.flatMap(r => [
      { path: ['out', pubRecvKey, r.id], taker: ['topic', 'inbox'] as const },
      { path: ['out', pubRecvKey, r.id, 'source'], taker: null },
      { path: ['out', pubRecvKey, r.id, 'head'], taker: null },
    ])
    const batchShown = (await app.show('team', batchShowRows, { self: true }))!

    // Forged payload with valid `shown` rows MUST fail (`OUTBOX_PAYLOAD_MISMATCH:inbox`)!
    const forgedPayloadOp = await app.submit({
      updates: [{ topic: 'inbox', command: APPLY_OUTBOX, input: { items: billingPubRows.map((r, idx) => ({ id: r.id, payload: idx === 0 ? { orderId: 999, paid: true } : r.payload })) } }],
      shown: batchShown,
    })
    expect((await forgedPayloadOp.materialized()).rejectionCode).toContain('OUTBOX_PAYLOAD_MISMATCH:inbox')

    // Extra smuggled item MUST fail (`OUTBOX_UNVERIFIED:inbox`)!
    const smuggledOp = await app.submit({
      updates: [{ topic: 'inbox', command: APPLY_OUTBOX, input: { items: [...billingPubRows.map(r => ({ id: r.id, payload: r.payload })), { id: 'smuggled', payload: { evil: true } }] } }],
      shown: batchShown,
    })
    expect((await smuggledOp.materialized()).rejectionCode).toContain('OUTBOX_UNVERIFIED:inbox')

    const delivOp = await app.submit({
      updates: [{ topic: 'inbox', command: APPLY_OUTBOX, input: { items: billingPubRows.map(r => ({ id: r.id, payload: r.payload })) } }],
      shown: batchShown,
    })
    expect((await delivOp.materialized()).outcome).toBe('accepted')

    // Duplicate delivery of the exact same outbox batch MUST fail with `shown:taken`!
    const dupOp = await app.submit({
      updates: [{ topic: 'inbox', command: APPLY_OUTBOX, input: { items: billingPubRows.map(r => ({ id: r.id, payload: r.payload })) } }],
      shown: batchShown,
    })
    expect((await dupOp.materialized()).rejectionCode).toBe('shown:taken')

    // Auto-courier delivers the remaining `audit` message (and skips already-delivered `inbox` rows!)
    const courierRes = await deliverPendingOutbox(app)
    expect(courierRes.delivered).toBe(1)
    expect(courierRes.batches).toBe(1)

    expect(await app.query('inbox', null)).toEqual({
      received: [{ orderId: 101, paid: true }, { orderId: 102, paid: true }],
    })
    expect(await app.query('audit', null)).toEqual({
      received: [{ event: 'settled', total: 1250 }],
    })

    // Wait for finality on `public_fulfill` and `exec`, then run GC `ackDeliveredOutbox`!
    await expect.poll(async () => { await app.sync(); return app.session.finality().finalCount }, { timeout: 30_000, interval: 100 }).toBeGreaterThanOrEqual(4)
    await expect.poll(async () => { await app.sync(); return app.session.finality('audit').finalCount }, { timeout: 30_000, interval: 100 }).toBe(1)

    const ackRes = await ackDeliveredOutbox(app)
    expect(ackRes.acked).toBe(3)

    // Verify all 3 delivered `billing` rows were pruned from `team`'s live `out` map (only the undelivered `untrusted` row remains!)
    const remainingPub = app.session.getEngine('team').outboxRows().get(pubRecvKey)
    expect(remainingPub?.size).toBe(1)
    expect([...remainingPub!.values()][0]!.source).toBe('team/untrusted')
    const execRecvKey = outboxReceiverKey({ domain: 'audit', topic: 'audit' })
    expect(app.session.getEngine('team').outboxRows().has(execRecvKey)).toBe(false)

    // Blind/public-only replica reads the public `inbox` domain identically without holding TEAM or EXEC keys!
    await app.sync()
    const guest = createLogIdentity()
    const pubReader = await LogApplicationSession.open({ genesis, identity: guest, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    open.push(pubReader)
    await pubReader.sync()
    expect(await pubReader.query('inbox', null)).toEqual({
      received: [{ orderId: 101, paid: true }, { orderId: 102, paid: true }],
    })
  }, 60_000)

  it('delivers what the receiver takes of a batch, writes nothing for what it refuses, and lets that rest', async () => {
    const owner = createLogIdentity(), service = createLogIdentity()
    const host = new LogService({ identity: service, store: new MemoryBytesStore() })
    const order = notaryPolicy(host.info().voterId, { quietMs: 120, intervalMs: 0 })
    const genesis = await createLog(host, { creator: owner, finality: order, trustedIssuers: [service.publicKeyHex], settings: { '/': { order }, recv: { order } } })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    open.push(app)
    await app.sync()
    const sender = 'cas:sha256-' + await app.cas.put(utf8(SENDER_PROGRAM), [], 'public'), receiver = 'cas:sha256-' + await app.cas.put(utf8(RECEIVER_PROGRAM), [], 'public')
    for (const topic of ['good', 'bad']) expect(await app.session.bindTopic({ topic, module: sender, initialState: {} })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({ topic: 'recv', module: receiver, initialState: {}, config: { takesOutboxFrom: ['self://good'] } })).toMatchObject({ ok: true })
    await app.sync()
    await app.write('bad', 'send', { toDomain: 'recv', toTopic: 'recv', slot: 'b', body: { from: 'bad' } })
    await app.write('good', 'send', { toDomain: 'recv', toTopic: 'recv', slot: 'g', body: { from: 'good' } })
    await expect.poll(async () => { await app.sync(); return app.session.finality().finalCount }, { timeout: 30_000, interval: 100 }).toBe(2)

    courier.held = false
    onTestFinished(() => { courier.held = true })
    expect(hasPendingOutbox(app)).toMatchObject({ ownDue: true, pendingCount: 2 })
    expect(await deliverPendingOutbox(app)).toEqual({ delivered: 1, batches: 1 })
    expect(await app.query('recv', null)).toEqual({ received: [{ from: 'good' }] })
    // The other one stays and isn't due, so that no device writes one refused entry after the other for it
    expect(hasPendingOutbox(app)).toMatchObject({ ownDue: false, otherDelayMs: null, pendingCount: 1 })
    expect(await deliverPendingOutbox(app)).toEqual({ delivered: 0, batches: 0 })
    await expect.poll(async () => { await app.sync(); return app.session.finality('recv').finalCount }, { timeout: 30_000, interval: 100 }).toBe(1)
    expect(app.session.unfinalFacts('recv')).toBe(0)

    // A program that takes it is another one, and it goes at once
    expect(await app.session.rebindTopic({ topic: 'recv', module: receiver, config: { takesOutboxFrom: ['self://*'] } })).toMatchObject({ ok: true })
    await app.sync()
    await expect.poll(async () => { await deliverPendingOutbox(app); return app.query('recv', null) }, { timeout: 30_000, interval: 100 }).toEqual({ received: [{ from: 'good' }, { from: 'bad' }] })
  }, 60_000)

  it('delivers no expired message, and takes it out without a mark, also one for a log that is not linked', async () => {
    const owner = createLogIdentity(), service = createLogIdentity()
    const host = new LogService({ identity: service, store: new MemoryBytesStore() })
    const order = notaryPolicy(host.info().voterId, { quietMs: 120, intervalMs: 0 })
    const genesis = await createLog(host, { creator: owner, finality: order, trustedIssuers: [service.publicKeyHex], settings: { '/': { order }, recv: { order } } })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    open.push(app)
    await app.sync()
    const sender = 'cas:sha256-' + await app.cas.put(utf8(SENDER_PROGRAM.replace('domain: m.toDomain', '...(m.toLog ? { logId: m.toLog } : {}), domain: m.toDomain')), [], 'public')
    const receiver = 'cas:sha256-' + await app.cas.put(utf8(RECEIVER_PROGRAM), [], 'public')
    expect(await app.session.bindTopic({ topic: 'send', module: sender, initialState: {} })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({ topic: 'recv', module: receiver, initialState: {}, config: { takesOutboxFrom: ['self://send'] } })).toMatchObject({ ok: true })
    await app.sync()
    const ends = Date.now() - 1
    await app.write('send', 'send', { messages: [
      { toDomain: 'recv', toTopic: 'recv', slot: 'late', body: { n: 1 }, ends },
      { toDomain: '/', toTopic: 'far', toLog: 'ab'.repeat(32), slot: 'far', body: { n: 2 }, ends },
      { toDomain: 'recv', toTopic: 'recv', slot: 'open', body: { n: 3 }, ends: Date.now() + 3_600_000 },
    ] })
    await expect.poll(async () => { await app.sync(); return app.session.finality().finalCount }, { timeout: 30_000, interval: 100 }).toBe(1)
    const slots = (): readonly string[] => [...app.session.getEngine('/').outboxRows().values()].flatMap(rows => [...rows.values()].map(({ entry }) => entry.slot)).sort()
    expect(slots()).toEqual(['far', 'late', 'open'])

    courier.held = false
    onTestFinished(() => { courier.held = true })
    expect(hasPendingOutbox(app)).toMatchObject({ ownDue: true, ackDue: true, pendingCount: 1, ackCount: 2 })
    expect(await ackDeliveredOutbox(app)).toEqual({ acked: 2 })
    expect(slots()).toEqual(['open'])
    // Before that is final they aren't taken out again
    expect(hasPendingOutbox(app)).toMatchObject({ ackDue: false, ackCount: 0 })
    expect(await ackDeliveredOutbox(app)).toEqual({ acked: 0 })
    await deliverPendingOutbox(app)
    await expect.poll(() => app.query('recv', null), { timeout: 30_000, interval: 100 }).toEqual({ received: [{ n: 3 }] })
  }, 60_000)
})
