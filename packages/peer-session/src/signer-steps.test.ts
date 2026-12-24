/** Who signs for a page, changed by its people's devices, passkeys and recovery codes, with every other device away. */
import { USUAL_WAIT_MS } from '@chronolog/authority'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { approvedBy } from './approved-by.js'
import type { AuthorityAssertion } from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { connectLogApplication, serveLogApplication } from './log-owner.js'
import { createLog, createLogIdentity, LogService, type LogPrincipalIdentity } from './log-session.js'

const ADA = 'acct:ada', DAY = 24 * 60 * 60 * 1000
const codeOf = (p: Promise<unknown>): Promise<string> => p.then(() => 'done', (e: { code?: string; message: string }) => e.code ?? e.message)

/** Ada's page, made on their laptop, with a passkey and perhaps a paper code. Nobody but the service is there unless a test opens a device. */
async function page(options: { readonly code?: boolean; readonly passkey?: boolean } = {}) {
  let now = 1_800_000_000_000
  // No two acts at the same time
  const clock = () => ++now, service = createLogIdentity(), host = new LogService({ identity: service, store: new MemoryBytesStore(), now: clock })
  const [laptop, passkey, code] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const proofs = { ...(options.passkey === false ? {} : { [passkey.id]: 'passkey' as const }), ...(options.code === true ? { [code.id]: 'code' as const } : {}) }
  const genesis = await createLog(host, {
    finality: notaryPolicy(host.info().voterId, { quietMs: 60_000, intervalMs: 0 }), creator: laptop, creatorAccountId: ADA, createdAtMs: now, trustedIssuers: [service.publicKeyHex],
    grants: [{ subject: `acct:${ADA}`, role: 'owner', target: 'page' }, { subject: 'acct:acct:ben', role: 'writer', target: 'page' }], domains: [{ domain: 'app', isDefaultDomain: true, topics: ['book'] }], signers: { proofs },
  })
  const all: LogApplicationSession[] = []
  const open = async (identity: LogPrincipalIdentity, store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0, now: clock })
    all.push(app)
    await app.sync()
    return app
  }
  /** A new device that signs in as Ada. */
  const signIn = async (identity = createLogIdentity(), accountId = ADA) => {
    const app = await open(identity)
    await app.join({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId, issuedAtMs: now }) })
    return app
  }
  // The service looks when something comes, and again when it is due
  const pass = async (ms: number) => { await host.vote(genesis.logId); now += ms; await host.vote(genesis.logId) }
  const does = async (app: LogApplicationSession, ...assertions: AuthorityAssertion[]) => { const r = await app.session.submitAuthority(assertions); return r.ok ? 'done' : r.code }
  const devices = async (app: LogApplicationSession) => { await app.sync(); return Object.keys(app.whoSigns().devices).sort() }
  const on = (app: LogApplicationSession) => Object.fromEntries([...app.whoSigns().lists].map(([purpose, l]) => [purpose, Object.keys(l.signers).sort()]))
  /** Whether `ms` is now, or `more` from now, but for the few that a call takes. */
  const near = (ms: number | null, more = 0): boolean => ms !== null && Math.abs(ms - now - more) < 5000
  return { host, genesis, laptop, passkey, code, open, signIn, pass, does, devices, on, near, close: async () => { for (const app of all) await app.close() } }
}

describe('who signs for a page, with every other device away', () => {
  it('a new phone with the passkey alone works at once, and signs by itself after the days', async () => {
    const p = await page(), phone = await p.signIn()
    expect([phone.isMember(), phone.can('admin'), await p.devices(phone)]).toEqual([true, true, [p.laptop.id]])
    const asked = await phone.letSign(phone.id, { proofs: [p.passkey] })
    expect([asked.step, p.near(asked.dueMs, USUAL_WAIT_MS)]).toEqual([null, true])
    expect(phone.signersWaiting()).toMatchObject([{ by: phone.id, keys: { passkey: true, code: false, half: false }, dueMs: asked.dueMs }])
    await p.pass(6 * DAY)
    expect(await p.devices(phone)).toEqual([p.laptop.id])
    await phone.close()
    // Nobody comes back for it: the service's word makes the step
    await p.pass(DAY + 10_000)
    const later = await p.signIn()
    expect(await p.devices(later)).toEqual([p.laptop.id, phone.id].sort())
    expect(p.on(later)).toMatchObject({ roots: [p.laptop.id, phone.id].sort(), list: [p.laptop.id, phone.id].sort() })
    await p.close()
  }, 120_000)

  it('a tab whose session runs in a Worker asks and answers with the device, and with a key that signs in a window', async () => {
    const p = await page(), laptop = await p.open(p.laptop), phone = await p.signIn(), { port1, port2 } = new MessageChannel()
    const stop = serveLogApplication(laptop, port1), tab = await connectLogApplication(port2)
    const inWindow = approvedBy(p.passkey, 'https://home.example'), other = createLogIdentity()
    const now = await tab.whoSigns()
    expect([now.creator, Object.keys(now.devices), Object.keys(now.proofs)]).toEqual([p.laptop.id, [p.laptop.id], [p.passkey.id]])
    // With both it is done at once. One of them alone takes the days, and the other says yes later
    expect((await tab.changeSigners([{ proofs: { [p.passkey.id]: 'passkey', [other.id]: 'passkey' }, helpers: null }], { approved: inWindow })).step?.number).toBe(1)
    const { ask, step } = await tab.changeSigners([{ proofs: { [p.passkey.id]: 'passkey' }, helpers: null }])
    expect(step).toBeNull()
    expect(await tab.signersWaiting()).toMatchObject([{ ask, by: p.laptop.id }])
    expect((await tab.answerSigners(ask, { approved: inWindow, device: false })).step?.number).toBe(2)
    expect(Object.keys((await tab.whoSigns()).proofs)).toEqual([p.passkey.id])
    expect(await p.devices(phone)).toEqual([p.laptop.id])
    stop(); port1.close(); port2.close()
    await p.close()
  }, 120_000)

  it('with passkey and code the phone signs at once', async () => {
    const p = await page({ code: true }), phone = await p.signIn()
    const { step, dueMs } = await phone.letSign(phone.id, { proofs: [p.passkey, p.code] })
    expect([step?.number, p.near(dueMs)]).toEqual([1, true])
    expect(await p.devices(phone)).toEqual([p.laptop.id, phone.id].sort())
    await p.close()
  }, 120_000)

  it('a lost phone goes in one act with passkey and code, and every reader refuses it from then on', async () => {
    const p = await page({ code: true }), phone = await p.signIn(), tablet = await p.signIn()
    await phone.letSign(phone.id, { proofs: [p.passkey, p.code] })
    // The tablet signs nothing yet: it comes in with the same step
    expect(p.near((await tablet.removeDevice(phone.id, { proofs: [p.passkey, p.code] })).refusedFromMs)).toBe(true)
    expect([await p.devices(tablet), tablet.members().some(m => m.principalHex === phone.id)]).toEqual([[p.laptop.id, tablet.id].sort(), false])
    // Again it finds nothing left to do
    expect(p.near((await tablet.removeDevice(phone.id, { proofs: [p.passkey] })).refusedFromMs)).toBe(true)
    expect(tablet.whoSigns().step.number).toBe(2)
    await p.close()
  }, 120_000)

  it('with the passkey alone the service refuses the lost phone at once, and everybody from the day it names', async () => {
    const p = await page(), phone = await p.signIn()
    await phone.letSign(phone.id, { proofs: [p.passkey] })
    await p.pass(USUAL_WAIT_MS + 10_000)
    const tablet = await p.signIn()
    expect(await p.devices(tablet)).toEqual([p.laptop.id, phone.id].sort())
    const { refusedFromMs } = await tablet.removeDevice(phone.id, { proofs: [p.passkey] })
    expect(p.near(refusedFromMs, USUAL_WAIT_MS)).toBe(true)
    expect(await p.does(phone, { relation: 'display_name', displayName: 'thief' })).not.toBe('done')
    expect(await codeOf(phone.answerSigners(tablet.signersWaiting()[0]!.ask, { no: true }))).toBe('done')
    await tablet.sync()
    // It still stands on the list, and one device's no stops nothing
    expect([tablet.signersWaiting().filter(w => w.changes.some(c => 'remove' in c)).length, tablet.whoSigns().step.number]).toEqual([1, 1])
    // Nor does asking again make a second one
    expect(await tablet.removeDevice(phone.id, { proofs: [p.passkey] })).toMatchObject({ refusedFromMs })
    await p.pass(USUAL_WAIT_MS + 10_000)
    expect(await p.devices(tablet)).toEqual([p.laptop.id, tablet.id].sort())
    await p.close()
  }, 120_000)

  it('without any proof it names no day, and another device can add its yes', async () => {
    const p = await page({ passkey: false }), laptop = await p.open(p.laptop), phone = await p.signIn(), tablet = await p.signIn()
    // One device is more than half of one: its yes is a key, and the phone waits the days
    await laptop.sync()
    const { step, dueMs } = await laptop.letSign(phone.id)
    expect([step, p.near(dueMs, USUAL_WAIT_MS)]).toEqual([null, true])
    await p.pass(USUAL_WAIT_MS + 10_000)
    expect(await p.devices(phone)).toEqual([p.laptop.id, phone.id].sort())
    // Two devices: one is no half any more
    await laptop.sync()
    await phone.removeDevice(laptop.id).then(r => { expect(r).toMatchObject({ refusedFromMs: null }) })
    await tablet.sync()
    expect(tablet.signersWaiting().map(w => [w.by, w.dueMs])).toContainEqual([phone.id, null])
    await p.close()
  }, 120_000)

  it('a device that governs asks for itself, once after each step, and one that does not is refused', async () => {
    const p = await page({ code: true }), laptop = await p.open(p.laptop), phone = await p.signIn(), ben = await p.signIn(createLogIdentity(), 'acct:ben')
    await phone.sync()
    const mine = () => laptop.signersWaiting().filter(w => w.by === phone.id)
    await laptop.sync()
    expect(mine()).toMatchObject([{ keys: { passkey: false, code: false, half: false }, dueMs: null, changes: [{ admit: phone.id }] }])
    for (let i = 0; i < 3; i++) await phone.sync()
    await laptop.sync()
    expect(mine()).toHaveLength(1)
    expect([ben.isMember(), await codeOf(ben.letSign())]).toEqual([true, 'AUTHORITY_UNAUTHORIZED'])
    // It may ask for nothing else
    expect(await codeOf(phone.changeSigners([{ remove: [p.laptop.id] }]))).toBe('SIGNERS_UNAUTHORIZED')
    // The laptop is half of the devices, and with the passkey that makes two
    expect(await laptop.answerSigners(mine()[0]!.ask, { with: [p.laptop, p.passkey] })).toMatchObject({ step: { number: 1 } })
    expect(await p.devices(phone)).toEqual([p.laptop.id, phone.id].sort())
    await p.close()
  }, 120_000)

  it('a device that hands on its place waits for a yes that somebody gives: no other device says it by itself', async () => {
    const p = await page({ code: true }), laptop = await p.open(p.laptop), phone = await p.signIn()
    await phone.letSign(phone.id, { proofs: [p.passkey, p.code] })
    const next = await p.signIn(), lists = Object.fromEntries([...phone.whoSigns().lists].flatMap(([purpose, l]) => (phone.id in l.signers ? [[purpose, l.signers[phone.id]!.weight]] : [])))
    await phone.sync()
    expect((await phone.changeSigners([{ remove: [phone.id] }, { admit: next.id, lists }])).step).toBe(null)
    const asked = () => laptop.signersWaiting().filter(w => w.by === phone.id)
    for (let i = 0; i < 3; i++) { await laptop.sync(); await p.pass(1000) }
    expect([asked().map(w => w.yes), await p.devices(laptop)]).toEqual([[[phone.id]], [p.laptop.id, phone.id].sort()])
    // Theirs is enough, at once
    expect((await laptop.answerSigners(asked()[0]!.ask)).step?.number).toBe(2)
    expect(await p.devices(laptop)).toEqual([p.laptop.id, next.id].sort())
    await p.close()
  }, 120_000)

  it('the owner takes the place of a step that a thief made with the laptop and the passkey', async () => {
    const p = await page({ code: true }), thief = await p.open(p.laptop), phone = await p.signIn()
    const { step } = await thief.changeSigners([{ proofs: { [thief.id]: 'passkey' }, helpers: null }], { with: [p.laptop, p.passkey] }).catch(() => ({ step: null }))
    // A device is no proof beside it
    expect(step).toBeNull()
    const own = createLogIdentity(), made = await thief.changeSigners([{ proofs: { [own.id]: 'passkey' }, helpers: null }], { with: [p.laptop, p.passkey] })
    expect(made.step).toMatchObject({ number: 1 })
    await phone.sync()
    const back = await phone.changeSigners([{ remove: [p.laptop.id] }, { admit: phone.id, lists: { roots: 1, list: 1 } }], { with: [p.passkey], insteadOf: made.step! })
    expect(back).toMatchObject({ step: null, dueMs: null })
    expect(phone.signersWaiting().filter(w => w.ask === back.ask)).toMatchObject([{ insteadOf: made.step }])
    expect(await phone.answerSigners(back.ask, { with: [p.code] })).toMatchObject({ step: { number: 1 } })
    expect([await p.devices(phone), Object.keys(phone.whoSigns().proofs).sort()]).toEqual([[phone.id], [p.passkey.id, p.code.id].sort()])
    await p.close()
  }, 120_000)
})
