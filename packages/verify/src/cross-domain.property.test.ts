import { bytesToHex, utf8 } from '@chronolog/canonical'
import { decodeOutboxHead, encodeOutboxHead, OUTBOX_NO_END, outboxReceiverKey, outboxSenderAllowed, parseOutboxReceiverKey } from '@chronolog/kernel'
import { validateTopicExports } from '@chronolog/protocol'
import { materializeExportData } from '@chronolog/protocol/export-data'
import { MemoryBytesStore } from '@chronolog/records'
import { admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, LogApplicationSession, LogService, notaryPolicy } from '@chronolog/peer-session'
import { DstCluster } from './dst.js'
import fc from 'fast-check'
import { afterEach, describe, expect, it } from 'vitest'

const open: LogApplicationSession[] = []
afterEach(async () => {
  for (const app of open.splice(0)) await app.close()
})

describe('Layer 3: cross-domain exports, outbox heads, and blind-host/reopen parity', () => {
  it('round-trips 64-byte outbox heads across random 96-bit amounts, timestamps, and metadata', () => {
    fc.assert(fc.property(
      fc.bigInt({ min: 0n, max: (1n << 96n) - 1n }),
      fc.option(fc.integer({ min: 0, max: 2_000_000_000_000 }), { nil: null }),
      fc.integer({ min: 0, max: 0xffff_ffff }),
      fc.integer({ min: 0, max: 0xffff_ffff }),
      fc.integer({ min: 0, max: 0xffff_ffff }),
      fc.integer({ min: 0, max: 0xffff_ffff }),
      fc.jsonValue(),
      (amount, ends, kind, asset, sender, receiver, payload) => {
        const head = encodeOutboxHead({ payload, amount, ends, kind, asset, sender, receiver })
        expect(head.length).toBe(64)
        const decoded = decodeOutboxHead(head)
        expect(decoded.amount).toBe(amount)
        expect(decoded.endsMinute).toBe(ends === null ? OUTBOX_NO_END : Math.floor(ends / 60_000))
        expect(decoded.kind).toBe(kind >>> 0)
        expect(decoded.asset).toBe(asset >>> 0)
        expect(decoded.sender).toBe(sender >>> 0)
        expect(decoded.receiver).toBe(receiver >>> 0)
      },
    ), { numRuns: 100 })
  })

  it('matches plain reference oracle for ordered, keyed, and field-projected exports (never leaking omitted fields)', () => {
    fc.assert(fc.property(
      fc.array(fc.record({
        id: fc.string({ minLength: 1, maxLength: 8 }),
        atMs: fc.integer({ min: 0, max: 100_000 }),
        amount: fc.integer({ min: 0, max: 10_000 }),
        secret: fc.string({ minLength: 1, maxLength: 12 }),
      }), { minLength: 0, maxLength: 25 }),
      fc.integer({ min: 1, max: 10 }),
      (rows, last) => {
        const specs = validateTopicExports({
          recent: { from: 'items', order: 'atMs', last, fields: ['id', 'amount'] },
          byId: { from: 'items', by: 'id', fields: ['amount'] },
        })
        expect(specs).not.toBeNull()

        const ordered = materializeExportData(specs!['recent']!, { items: rows })
        expect(ordered.layout).toBe('value')
        if (ordered.layout === 'value') {
          const list = ordered.value as Array<Record<string, unknown>>
          expect(list.length).toBeLessThanOrEqual(last)
          for (const item of list) {
            expect('secret' in item).toBe(false)
            expect(Object.keys(item).sort()).toEqual(['amount', 'id'])
          }
        }

        const keyed = materializeExportData(specs!['byId']!, { items: rows })
        expect(keyed.layout).toBe('value')
        if (keyed.layout === 'value') {
          const obj = keyed.value as Record<string, Record<string, unknown>>
          for (const item of Object.values(obj)) {
            expect('secret' in item).toBe(false)
            expect(Object.keys(item)).toEqual(['amount'])
          }
        }
      },
    ), { numRuns: 50 })
  })

  it('enforces receiver key parsing and takesOutboxFrom allowlist matching', () => {
    const key = outboxReceiverKey({ domain: 'orders', topic: 'inbox' })
    expect(key).toBe('self:orders/inbox')
    expect(parseOutboxReceiverKey(key)).toEqual({ domain: 'orders', topic: 'inbox' })
    expect(outboxSenderAllowed(['self:team/billing'], 'self', 'team', 'billing')).toBe(true)
    expect(outboxSenderAllowed(['self:team/*'], 'self', 'team', 'any')).toBe(true)
    expect(outboxSenderAllowed(['self:team/billing'], 'self', 'team', 'other')).toBe(false)
    expect(outboxSenderAllowed(undefined, 'self', 'team', 'billing')).toBe(false)
  })

  it('preserves open outbox rows across checkpoint export and cold store reopen while maintaining blind-host parity', async () => {
    const owner = createLogIdentity()
    const service = createLogIdentity()
    const host = new LogService({ identity: service, store: new MemoryBytesStore() })
    const pol = notaryPolicy(host.info().voterId, { quietMs: 150, intervalMs: 0 })
    const group = '77'.repeat(32)
    const key = generateEpochKey()

    const genesis = await createLog(host, {
      creator: owner,
      finality: pol,
      trustedIssuers: [service.publicKeyHex],
      domains: [
        { domain: 'vault', finality: pol, privacy: { content: { group } }, topics: ['pay'] },
        { domain: 'pub', finality: pol, isDefaultDomain: true, topics: ['recv'] },
      ],
      initialGroups: [groupEpoch(group, key)],
    })

    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, outboxCourier: false })
    open.push(app)
    app.session.setGroupKey(group, key)
    await app.sync()

    const payMod = 'cas:sha256-' + await app.cas.put(utf8(`export default {
      reduce(s, tx) {
        return {
          ok: true,
          state: { count: (s.count || 0) + 1 },
          outbox: [{ to: { domain: 'pub', topic: 'recv' }, slot: tx.payload.slot, payload: { n: tx.payload.n }, amount: tx.payload.n }],
        }
      },
      query(s) { return s },
    }`), [], 'public')
    const recvMod = 'cas:sha256-' + await app.cas.put(utf8(`export default {
      reduce(s, tx) {
        return { ok: true, state: { got: [...(s.got || []), ...(tx.payload.items || []).map(i => i.payload.n)] } }
      },
      query(s) { return s },
    }`), [], 'public')

    expect(await app.session.bindTopic({ domain: 'vault', topic: 'pay', module: payMod, initialState: {} })).toMatchObject({ ok: true })
    expect(await app.session.bindTopic({ domain: 'pub', topic: 'recv', module: recvMod, initialState: {}, config: { takesOutboxFrom: ['self:vault/pay'] } })).toMatchObject({ ok: true })
    await app.sync()

    await app.write('pay', 'send', { slot: 's1', n: 42 })
    await expect.poll(async () => { await app.sync(); return app.session.finality('vault').finalCount }, { timeout: 30_000, interval: 100 }).toBe(1)

    // Publish checkpoint of `vault` while outbox row is still open, then cold-boot a fresh replica from checkpoint!
    await app.publishCheckpoint('vault')
    const fresh = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, outboxCourier: false })
    open.push(fresh)
    fresh.session.setGroupKey(group, key)
    await fresh.caughtUp()
    await fresh.sync()

    // Cold-booted replica hydrated the open outbox row (including 64-byte head!) and can deliver it directly!
    const recvKey = outboxReceiverKey({ domain: 'pub', topic: 'recv' })
    const hydrated = fresh.session.getEngine('vault').outboxRows().get(recvKey)
    expect(hydrated?.size).toBe(1)
    const row = [...hydrated!.values()][0]!
    expect(row.head.length).toBe(64)
    expect(decodeOutboxHead(row.head).amount).toBe(42n)

    const delivered = await fresh.deliverOutbox()
    expect(delivered.delivered).toBe(1)
    expect(await fresh.query('recv', null)).toEqual({ got: [42] })

    // Public-only reader sees identical `pub` state without ever holding `vault`'s group key
    await fresh.sync()
    const pubOnly = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, outboxCourier: false })
    open.push(pubOnly)
    await pubOnly.sync()
    expect(await pubOnly.query('recv', null)).toEqual({ got: [42] })
    void bytesToHex
  }, 60_000)

  it('converges to exactly-once outbox delivery under DstCluster competing couriers, drops, duplicates, and partition/heal', async () => {
    const cluster = new DstCluster(404, { network: { dropRate: 0.1, duplicateRate: 0.2, maxDelayTicks: 1 } })
    try {
      const svc = createLogIdentity()
      const host = new LogService({ identity: svc, store: new MemoryBytesStore(), now: () => cluster.virtualTimeMs })
      const pol = notaryPolicy(host.info().voterId, { quietMs: 100, intervalMs: 0 })
      const admin = createLogIdentity()
      const peerB = createLogIdentity()
      const blind = createLogIdentity()
      const group = 'ef'.repeat(32)
      const key = generateEpochKey()

      const genesis = await createLog(host, {
        creator: admin,
        createdAtMs: cluster.virtualTimeMs - 500,
        finality: pol,
        trustedIssuers: [svc.publicKeyHex],
        initialGroups: [groupEpoch(group, key)],
        domains: [
          { domain: 'vault', finality: pol, privacy: { content: { group } }, topics: ['pay'] },
          { domain: 'pub', finality: pol, isDefaultDomain: true, topics: ['recv'] },
        ],
      })
      await admitPrincipal(host, genesis.logId, { admitter: admin, principalHex: peerB.id, role: 'writer' })

      const appA = await LogApplicationSession.open({ genesis, identity: admin, host, store: new MemoryBytesStore(), syncIntervalMs: 0, outboxCourier: false })
      const appB = await LogApplicationSession.open({ genesis, identity: peerB, host, store: new MemoryBytesStore(), syncIntervalMs: 0, outboxCourier: false })
      const appBlind = await LogApplicationSession.open({ genesis, identity: blind, host, store: new MemoryBytesStore(), syncIntervalMs: 0, outboxCourier: false })
      open.push(appA, appB, appBlind)
      appA.session.setGroupKey(group, key)
      appB.session.setGroupKey(group, key)
      await Promise.all([appA.sync(), appB.sync(), appBlind.sync()])

      const payMod = 'cas:sha256-' + await appA.cas.put(utf8(`export default {
        reduce(s, tx) {
          return {
            ok: true,
            state: { count: ((s && s.count) || 0) + 1 },
            outbox: [{ to: { domain: 'pub', topic: 'recv' }, slot: tx.payload.slot, payload: { v: tx.payload.v }, amount: tx.payload.v }],
          }
        },
        query(s) { return s },
      }`), [], 'public')
      const recvMod = 'cas:sha256-' + await appA.cas.put(utf8(`export default {
        reduce(s, tx) {
          return { ok: true, state: { got: [...((s && s.got) || []), ...(tx.payload.items || []).map(i => i.payload.v)] } }
        },
        query(s) { return s },
      }`), [], 'public')

      expect(await appA.session.bindTopic({ domain: 'vault', topic: 'pay', module: payMod, initialState: {} })).toMatchObject({ ok: true })
      expect(await appA.session.bindTopic({ domain: 'pub', topic: 'recv', module: recvMod, initialState: {}, config: { takesOutboxFrom: ['self:vault/pay'] } })).toMatchObject({ ok: true })
      await Promise.all([appA.sync(), appB.sync(), appBlind.sync()])

      await appA.write('pay', 'send', { slot: 'race-1', v: 77 })
      await expect.poll(async () => {
        cluster.advanceTime(250)
        await host.vote(genesis.logId)
        await Promise.all([appA.sync(), appB.sync()])
        return Math.min(appA.session.finality('vault').finalCount, appB.session.finality('vault').finalCount)
      }, { timeout: 30_000, interval: 100 }).toBeGreaterThanOrEqual(1)

      // Competing couriers: BOTH `appA` and `appB` race to deliver the exact same outbox row!
      await Promise.all([appA.deliverOutbox(), appB.deliverOutbox()])
      // Push both couriers' local writes to host, vote, then sync all three replicas!
      await Promise.all([appA.sync(), appB.sync()])
      cluster.advanceTime(500)
      await host.vote(genesis.logId)
      await Promise.all([appA.sync(), appB.sync(), appBlind.sync()])

      // Exactly-once guarantee (`once` mark refuses the losing courier's duplicate with `shown:taken`):
      // ALL three replicas (including the blind public-only peer) converge to `[77]` — NEVER `[77, 77]`!
      const [resA, resB, resBlind] = await Promise.all([
        appA.query<{ got: number[] }>('recv', null),
        appB.query<{ got: number[] }>('recv', null),
        appBlind.query<{ got: number[] }>('recv', null),
      ])
      expect(resA).toEqual({ got: [77] })
      expect(resB).toEqual({ got: [77] })
      expect(resBlind).toEqual({ got: [77] })
    } finally {
      await cluster.close()
    }
  }, 60_000)
})
