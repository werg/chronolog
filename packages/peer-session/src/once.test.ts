// What may happen only once: asked for on two devices of one person, away from each other, it happens once, and every device says the same of it.
import { SIGNED_IN } from '@chronolog/authority'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService } from './log-session.js'

const PAY = `export default { reduce(state, tx) {
  const paid = state ?? [];
  if (tx.payload.amount > 10) return { ok: false, code: 'too_much' };
  return { ok: true, state: [...paid, tx.payload.amount] };
}, query(state) { return state; } }`
const SLACK = 1_000, DAY = 86_400_000, START = 20_000 * DAY

async function page(onTestFinished: (done: () => unknown) => void) {
  const service = createLogIdentity(), owner = createLogIdentity(), clock = { ms: START }, now = () => clock.ms
  const host = new LogService({ identity: service, store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(host, {
    creator: owner, createdAtMs: clock.ms, finality: notaryPolicy(service.publicKeyHex, { slackMs: SLACK, intervalMs: 0 }), trustedIssuers: [service.publicKeyHex],
    grants: [{ subject: SIGNED_IN, role: 'writer', target: 'page' }], domains: [{ domain: 'app', isDefaultDomain: true, topics: ['paid'] }],
  })
  const open = async (identity = createLogIdentity(), store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0, checkpoints: { publishEvery: 0 }, now })
    onTestFinished(() => app.close())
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
  return { clock, desk, device, open, settle }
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
})
