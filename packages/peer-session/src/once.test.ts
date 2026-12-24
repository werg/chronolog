// What may happen only once: asked for on two devices of one person, away from each other, it happens once, and every device says the same of it.
import { SIGNED_IN } from '@chronolog/authority'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { effectId } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService } from './log-session.js'

const PAY = `export default { reduce(state, tx, ctx) {
  const paid = state ?? [];
  // One at a time, and each payment sets something off
  if (tx.payload.take) return paid.length > 0 ? { ok: false, code: 'taken' } : { ok: true, state: [ctx.effectId('go')] };
  if (tx.payload.free) return { ok: true, state: [] };
  if (tx.payload.amount > 10) return { ok: false, code: 'too_much' };
  return { ok: true, state: [...paid, tx.payload.amount] };
}, query(state) { return state; } }`
const SLACK = 1_000, DAY = 86_400_000, START = 20_000 * DAY

async function page(onTestFinished: (done: () => unknown) => void, isPrivate = false) {
  const group = 'b2'.repeat(32), key = generateEpochKey()
  const service = createLogIdentity(), owner = createLogIdentity(), clock = { ms: START }, now = () => clock.ms
  const host = new LogService({ identity: service, store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(host, {
    creator: owner, createdAtMs: clock.ms, finality: notaryPolicy(service.publicKeyHex, { quietMs: SLACK, intervalMs: 0 }), trustedIssuers: [service.publicKeyHex],
    grants: [{ subject: SIGNED_IN, role: 'writer', target: 'page' }], domains: [{ domain: 'app', isDefaultDomain: true, topics: ['paid'], ...(isPrivate ? { privacy: { content: { group } } } : {}) }],
    ...(isPrivate ? { initialGroups: [groupEpoch(group, key)] } : {}),
  })
  /** Whose entries don't get out: what they write stays with them. */
  const away = new Set<LogApplicationSession>()
  const open = async (identity = createLogIdentity(), store = new MemoryBytesStore()) => {
    const way = new Proxy(host, { get(target, name) {
      const value: unknown = Reflect.get(target, name, target)
      if (typeof value !== 'function') return value
      return (...given: unknown[]): unknown => String(name).startsWith('submit') && away.has(app) ? Promise.reject(new Error('OFFLINE')) : (value as (...given: unknown[]) => unknown).apply(target, given)
    } })
    const app: LogApplicationSession = await LogApplicationSession.open({ genesis, identity, host: way, store, syncIntervalMs: 0, checkpoints: { publishEvery: 0 }, now })
    onTestFinished(() => app.close())
    if (isPrivate) app.session.setGroupKey(group, key)
    await app.caughtUp()
    return app
  }
  const desk = await open(owner)
  const module = `cas:sha256-${await desk.cas.put(new TextEncoder().encode(PAY), [], 'public')}`
  expect((await desk.session.bindTopic({ domain: 'app', topic: 'paid', module, initialState: null })).ok).toBe(true)
  /** Another device of this person. */
  const device = async (accountId: string) => {
    const identity = createLogIdentity(), app = await open(identity)
    await app.join({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId, issuedAtMs: clock.ms }) })
    return app
  }
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (const app of apps) await app.caughtUp()
    await host.vote()
    clock.ms += SLACK + 5_000
    await host.vote()
    for (const app of apps) { await app.caughtUp(); await app.caughtUp() }
  }
  /** Somebody who signed in without a place on the page. */
  const guest = async (accountId: string) => {
    const identity = createLogIdentity(), app = await open(identity)
    app.writeAsGuest({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId, issuedAtMs: clock.ms }) })
    return app
  }
  return { clock, desk, device, guest, open, settle, away }
}
const COUNTED = /^operation:counted:[0-9a-f]{64}$/u

describe('a write that counts once', () => {
  it('counts once for a person, whichever of their devices asked, and once more for somebody else', async context => {
    const { clock, desk, device, open, settle } = await page(done => { context.onTestFinished(async () => { await done() }) })
    const phone = await device('acct:ann'), laptop = await device('acct:ann'), ben = await device('acct:ben'), once = { name: 'fee-2026-12', ends: null }
    // Past what the devices wrote as they came in
    clock.ms += 100
    const first = await phone.write('paid', 'pay', { amount: 1 }, { once })
    clock.ms++
    // It doesn't know yet of the other
    const second = await laptop.write('paid', 'pay', { amount: 2 }, { once })
    expect(second.operationId).toBe(first.operationId)
    clock.ms++
    const his = await ben.write('paid', 'pay', { amount: 3 }, { once })
    expect(his.operationId).not.toBe(first.operationId)
    // The same device gives back the write it made
    expect((await phone.write('paid', 'pay', { amount: 4 }, { once })).id).toBe(first.id)
    await settle(phone, laptop, ben)
    await settle(desk)
    expect(await first.finalized()).toMatchObject({ outcome: 'accepted' })
    expect(await second.finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: expect.stringMatching(COUNTED) as string })
    expect(await his.finalized()).toMatchObject({ outcome: 'accepted' })
    for (const app of [phone, laptop, ben, desk]) expect(await app.query('paid', null)).toEqual([1, 3])
    // Another end is another request, and without an end nothing is remembered
    for (const options of [{ once: { name: once.name, ends: clock.ms + DAY } }, {}, {}]) await (await laptop.write('paid', 'pay', { amount: 5 }, options)).materialized()
    expect(await laptop.query('paid', null)).toEqual([1, 3, 5, 5, 5])

    // A device that starts from what somebody signed knows it too
    await settle(laptop, desk)
    expect(await desk.publishCheckpoint('app')).toHaveLength(1)
    const tablet = await device('acct:ann')
    expect(tablet.session.checkpointBaseOf('app')).toBeDefined()
    expect(await (await tablet.write('paid', 'pay', { amount: 6 }, { once })).materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: expect.stringMatching(COUNTED) as string })
    expect(await tablet.query('paid', null)).toEqual([1, 3, 5, 5, 5])
    const late = await open()
    expect(await late.query('paid', null)).toEqual([1, 3, 5, 5, 5])
  }, 60_000)

  it('is free again once it was refused for good, and over at its end', async context => {
    const { clock, device, settle } = await page(done => { context.onTestFinished(async () => { await done() }) })
    const phone = await device('acct:ann'), ends = START + DAY, once = { name: 'fee', ends }
    const refused = await phone.write('paid', 'pay', { amount: 11 }, { once })
    expect(await refused.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'too_much' })
    // Its place in the order can still change, so it is the write there is
    expect((await phone.write('paid', 'pay', { amount: 1 }, { once })).id).toBe(refused.id)
    await settle(phone)
    const again = await phone.write('paid', 'pay', { amount: 1 }, { once })
    expect(await again.materialized()).toMatchObject({ outcome: 'accepted' })
    expect(again.id).not.toBe(refused.id)
    await settle(phone)
    expect((await phone.write('paid', 'pay', { amount: 2 }, { once })).id).toBe(again.id)
    expect([await phone.refusals(), await phone.query('paid', null)]).toEqual([[], [1]])

    clock.ms = ends + 1
    expect(await (await phone.write('paid', 'pay', { amount: 3 }, { once: { name: 'other', ends } })).materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'operation:over' })
    expect(await (await phone.write('paid', 'pay', { amount: 3 }, { once: { name: 'other', ends: ends + 40 * DAY } })).materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'operation:too_far' })
    await expect(phone.submit({ updates: [{ topic: 'paid', command: 'pay', input: { amount: 3 } }], operationId: 'mine', once })).rejects.toThrow('ONCE_INVALID')
  }, 60_000)

  it.each([['page anybody can read', false], ['private page', true]])('stays counted when it is withdrawn, on a %s, also for who never had it', async (_, isPrivate) => {
    const done: (() => unknown)[] = []
    try {
      const { clock, desk, device, open, settle } = await page(d => { done.push(d) }, isPrivate)
      const phone = await device('acct:ann'), laptop = await device('acct:ann'), once = { name: 'fee', ends: START + DAY }
      clock.ms += 100
      const first = await phone.write('paid', 'pay', { amount: 1 }, { once })
      clock.ms++
      const second = await laptop.write('paid', 'pay', { amount: 2 }, { once })
      await settle(phone, laptop, desk)
      await settle(desk)
      expect(await desk.query('paid', null)).toEqual([1])
      await desk.withdraw([first.id, second.id])
      const { registers } = desk.session.authority!.latest()
      // What was refused counted for nothing, and nobody reads of a private page what was asked for
      expect([...registers.withdrawnRequests.keys()]).toEqual([expect.stringContaining(first.id)])
      expect([...registers.withdrawnRequests.values()][0] instanceof Uint8Array).toBe(!isPrivate)
      await settle(phone, laptop, desk)
      const late = await device('acct:ann'), again = await late.write('paid', 'pay', { amount: 3 }, { once })
      expect(await again.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: `operation:counted:${first.id}` })
      const other = await late.write('paid', 'pay', { amount: 4 }, { once: { ...once, name: 'other' } })
      await settle(late, phone, laptop, desk)
      await settle(desk)
      expect(await desk.publishCheckpoint('app')).toHaveLength(1)
      // It starts from the signed state, and folds the log itself to compare
      const checks = await open(isPrivate ? (await device('acct:ben')).session.identity : undefined)
      expect(checks.session.checkpointBaseOf('app')).toBeDefined()
      await checks.session.checkBases()
      expect([checks.session.entriesUnchecked(), checks.session.wrongRoots]).toEqual([0, []])
      for (const app of [phone, laptop, desk, late, checks]) { await app.caughtUp(); expect(await app.query('paid', null)).toEqual([4]) }
      expect(await other.finalized()).toMatchObject({ outcome: 'accepted' })
    } finally { for (const d of done.reverse()) await d() }
  }, 60_000)

  it('stays counted for a guest by the account they signed in with', async context => {
    const { desk, guest, open, settle } = await page(done => { context.onTestFinished(async () => { await done() }) })
    const phone = await guest('acct:cam'), once = { name: 'fee', ends: START + DAY }
    const first = await phone.write('paid', 'pay', { amount: 1 }, { once })
    await settle(phone, desk)
    expect(await desk.query('paid', null)).toEqual([1])
    await desk.withdraw([first.id])
    await settle(phone, desk)
    const laptop = await guest('acct:cam'), dan = await guest('acct:dan')
    expect(await (await laptop.write('paid', 'pay', { amount: 2 }, { once })).materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: `operation:counted:${first.id}` })
    expect(await (await dan.write('paid', 'pay', { amount: 3 }, { once })).materialized()).toMatchObject({ outcome: 'accepted' })
    await settle(laptop, dan, desk)
    for (const app of [phone, desk, await open()]) { await app.caughtUp(); expect(await app.query('paid', null)).toEqual([3]) }
  }, 60_000)

  it.each(['before', 'after'] as const)('counts once, and sets off one thing, when the write signed again and the first one both turn out right, %s that is final', async when => {
    const done: (() => unknown)[] = []
    try {
      const { clock, desk, device, settle } = await page(d => { done.push(d) }), phone = await device('acct:ann'), named = when === 'before' ? { operationId: 'fee' } : { once: { name: 'fee', ends: START + DAY } }
      const at = clock.ms + 10
      clock.ms += 20
      const first = await phone.submit({ updates: [{ topic: 'paid', command: 'pay', input: { take: true } }], ...named, onLateRefusal: 'rebase', rebaseOn: ['taken'] })
      expect(await first.materialized()).toMatchObject({ outcome: 'accepted' })
      // Somebody was there before, and gave it back since
      const taken = await desk.submit({ updates: [{ topic: 'paid', command: 'pay', input: { take: true } }], authorTimeMs: at })
      clock.ms += 20
      await desk.write('paid', 'pay', { free: true })
      await desk.caughtUp()
      clock.ms += 20
      await phone.caughtUp()
      await phone.recheckOwnWrites()
      const again = (await (await phone.operations.get(named.operationId ?? phone.session.requestNamed(named.once!.name, named.once!.ends).id))!.inspect()).opId
      expect(again).not.toBe(first.id)
      const effect = (entry: string) => bytesToHex(effectId(hexToBytes(entry), 0, 'go'))
      expect(await phone.query('paid', null)).toEqual([effect(again)])
      if (when === 'after') await settle(phone, desk)
      await desk.withdraw([taken.id])
      await settle(phone, desk)
      await settle(phone, desk)
      // The first stands first, and was given back; the second is the same request
      const last = await device('acct:bob')
      for (const app of [phone, desk, last]) {
        expect(await app.query('paid', null)).toEqual([])
        expect([first.id, again].map(id => app.session.finalCommands('app', { limit: 20 }).find(c => c.factId === id)?.parts[0]?.outcome)).toEqual(['accepted', 'rejected'])
      }
      expect(await phone.refusals()).toEqual([])
    } finally { for (const d of done) await d() }
  }, 60_000)

  it('leaves the count to an earlier try that turns up after the withdrawal', async context => {
    const { clock, desk, device, settle, away } = await page(done => { context.onTestFinished(async () => { await done() }) })
    const phone = await device('acct:ann'), laptop = await device('acct:ann'), once = { name: 'fee', ends: START + DAY }
    clock.ms += 100
    away.add(phone)
    const early = await phone.write('paid', 'pay', { amount: 1 }, { once })
    clock.ms++
    const taken = await laptop.write('paid', 'pay', { amount: 2 }, { once })
    await laptop.caughtUp()
    await desk.caughtUp()
    expect(await desk.query('paid', null)).toEqual([2])
    await desk.withdraw([taken.id])
    await desk.caughtUp()
    expect(await desk.query('paid', null)).toBeNull()
    away.delete(phone)
    await settle(phone, laptop, desk)
    await settle(phone, laptop, desk)
    expect(await early.finalized()).toMatchObject({ outcome: 'accepted' })
    const late = await device('acct:ann')
    for (const app of [phone, laptop, desk, late]) expect(await app.query('paid', null)).toEqual([1])
    expect(await (await late.write('paid', 'pay', { amount: 3 }, { once })).materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: `operation:counted:${early.id}` })
  }, 60_000)
})
