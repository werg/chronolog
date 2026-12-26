import { blake3Sync, bytesToHex, utf8 } from '@chronolog/canonical'
import { ACK_OUTBOX, APPLY_OUTBOX, decodeOutboxHead, encodeKernelCbor, OUTBOX_NO_END, outboxReceiverKey } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService } from './log-session.js'
import { ackDeliveredOutbox, deliverPendingOutbox } from './outbox-courier.js'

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
      domains: [
        { domain: 'team', finality: pol, privacy: { content: { group: TEAM } }, topics: ['billing', 'untrusted'] },
        { domain: 'public_fulfill', finality: pol, isDefaultDomain: true, topics: ['inbox'] },
        { domain: 'exec', finality: pol, privacy: { content: { group: EXEC } }, topics: ['audit'] },
      ],
      initialGroups: [groupEpoch(TEAM, teamKey), groupEpoch(EXEC, execKey)],
    })

    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, outboxCourier: false })
    open.push(app)
    app.session.setGroupKey(TEAM, teamKey)
    app.session.setGroupKey(EXEC, execKey)
    await app.sync()

    const senderMod = 'cas:sha256-' + await app.cas.put(utf8(SENDER_PROGRAM), [], 'public')
    const receiverMod = 'cas:sha256-' + await app.cas.put(utf8(RECEIVER_PROGRAM), [], 'public')

    expect(await app.session.bindTopic({ domain: 'team', topic: 'billing', module: senderMod, initialState: {} })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({ domain: 'team', topic: 'untrusted', module: senderMod, initialState: {} })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({ domain: 'public_fulfill', topic: 'inbox', module: receiverMod, initialState: {}, config: { takesOutboxFrom: ['self:team/billing'] } })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({ domain: 'exec', topic: 'audit', module: receiverMod, initialState: {}, config: { takesOutboxFrom: ['self:team/*'] } })).toMatchObject({ ok: true })
    await app.sync()

    // Emit 2 outbox messages from private `team/billing` -> public `public_fulfill/inbox` AND 1 -> private `exec/audit`
    await app.write('billing', 'charge', {
      messages: [
        { toDomain: 'public_fulfill', toTopic: 'inbox', slot: 'inv-1', body: { orderId: 101, paid: true }, amount: 500, kind: 7, asset: 3 },
        { toDomain: 'public_fulfill', toTopic: 'inbox', slot: 'inv-2', body: { orderId: 102, paid: true }, amount: 750, kind: 7, asset: 3 },
        { toDomain: 'exec', toTopic: 'audit', slot: 'aud-1', body: { event: 'settled', total: 1250 }, amount: 1250, kind: 9, asset: 1 },
      ],
    })
    // Also emit from `team/untrusted` -> `public_fulfill/inbox` (NOT in takesOutboxFrom!)
    await app.write('untrusted', 'spoof', { toDomain: 'public_fulfill', toTopic: 'inbox', slot: 'bad-1', body: { forged: true } })

    await expect.poll(async () => { await app.sync(); return app.session.finality('team').finalCount }, { timeout: 30_000, interval: 100 }).toBe(2)

    // Verify the 64-byte `head` K_record layout in `team`'s state tree
    const pubRecvKey = outboxReceiverKey({ domain: 'public_fulfill', topic: 'inbox' })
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
    const badRow = outRows.find(r => r.source === 'untrusted')!
    const badShown = (await app.show('team', [
      { path: ['out', pubRecvKey, badRow.id], taker: ['topic', 'inbox'] },
      { path: ['out', pubRecvKey, badRow.id, 'source'], taker: null },
      { path: ['out', pubRecvKey, badRow.id, 'head'], taker: null },
    ], { self: true }))!
    const badOp = await app.submit({ updates: [{ topic: 'inbox', command: APPLY_OUTBOX, input: { items: [{ id: badRow.id, payload: badRow.payload }] } }], shown: badShown })
    expect((await badOp.materialized()).rejectionCode).toContain('OUTBOX_NOT_TAKEN:inbox')

    // Misrouted target: showing `exec/audit`'s outbox row to `public_fulfill/inbox` MUST fail (`OUTBOX_TARGET_MISMATCH:inbox`)!
    const execRecvKeyEarly = outboxReceiverKey({ domain: 'exec', topic: 'audit' })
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
    const badAck = await app.submit({ updates: [{ topic: 'billing', command: ACK_OUTBOX, input: { items: [{ receiver: pubRecvKey, id: inv1.id }] } }] })
    expect((await badAck.materialized()).rejectionCode).toContain('OUTBOX_ACK_UNVERIFIED')

    // Deliver the authorized `billing` messages to `public_fulfill/inbox` (batched into 1 entry!) and `exec/audit`
    const billingPubRows = outRows.filter(r => r.source === 'billing')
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

    // Auto-courier delivers the remaining `exec/audit` message (and skips already-delivered `inbox` rows!)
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
    await expect.poll(async () => { await app.sync(); return app.session.finality('public_fulfill').finalCount }, { timeout: 30_000, interval: 100 }).toBeGreaterThanOrEqual(4)
    await expect.poll(async () => { await app.sync(); return app.session.finality('exec').finalCount }, { timeout: 30_000, interval: 100 }).toBe(1)

    const ackRes = await ackDeliveredOutbox(app)
    expect(ackRes.acked).toBe(3)

    // Verify all 3 delivered `billing` rows were pruned from `team`'s live `out` map (only the undelivered `untrusted` row remains!)
    const remainingPub = app.session.getEngine('team').outboxRows().get(pubRecvKey)
    expect(remainingPub?.size).toBe(1)
    expect([...remainingPub!.values()][0]!.source).toBe('untrusted')
    const execRecvKey = outboxReceiverKey({ domain: 'exec', topic: 'audit' })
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
})
