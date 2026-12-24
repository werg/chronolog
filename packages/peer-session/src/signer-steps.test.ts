/** Who signs for a page, changed by its people's devices, passkeys and recovery codes, with every other device away. */
import { USUAL_WAIT_MS } from '@chronolog/authority'
import { MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { ApprovalObject } from './approval.js'
import { approvedBy, testApprovalWindow, type TestApprovalWindow } from './approved-by.js'
import type { AuthorityAssertion } from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { connectLogApplication, serveLogApplication } from './log-owner.js'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService, type LogPrincipalIdentity } from './log-session.js'

const ADA = 'acct:ada', DAY = 24 * 60 * 60 * 1000
const codeOf = (p: Promise<unknown>): Promise<string> => p.then(() => 'done', (e: { code?: string; message: string }) => e.code ?? e.message)

/** Ada's page, made on their laptop, with a passkey and perhaps a paper code. Nobody but the service is there unless a test opens a device. */
async function page(options: { readonly code?: boolean; readonly passkey?: boolean; readonly ben?: string; readonly sealed?: boolean; readonly window?: (now: () => number) => TestApprovalWindow } = {}) {
  let now = 1_800_000_000_000
  // No two acts at the same time
  const clock = () => ++now, service = createLogIdentity(), host = new LogService({ identity: service, store: new MemoryBytesStore(), now: clock }), window = options.window?.(() => now)
  const [laptop, passkey, code] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const proofs = { ...(options.passkey === false ? {} : { [passkey.id]: 'passkey' as const }), ...(options.code === true ? { [code.id]: 'code' as const } : {}), ...(window === undefined ? {} : { [(await window.key(laptop.id)).id]: 'passkey' as const }) }
  const group = 'b2'.repeat(32), key = generateEpochKey()
  const genesis = await createLog(host, {
    finality: notaryPolicy(host.info().voterId, { quietMs: 60_000, intervalMs: 0 }), creator: laptop, creatorAccountId: ADA, createdAtMs: now, trustedIssuers: [service.publicKeyHex],
    grants: [{ subject: `acct:${ADA}`, role: 'owner', target: 'page' }, { subject: 'acct:acct:ben', role: options.ben ?? 'writer', target: 'page' }], signers: { proofs },
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['book'], ...(options.sealed === true ? { privacy: { content: { group } } } : {}) }], ...(options.sealed === true ? { initialGroups: [groupEpoch(group, key)] } : {}),
  })
  const all: LogApplicationSession[] = []
  const open = async (identity: LogPrincipalIdentity, store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0, now: clock })
    all.push(app)
    if (options.sealed === true && identity === laptop) app.session.setGroupKey(group, key)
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
    expect([phone.can('write'), phone.can('admin'), await p.devices(phone)]).toEqual([true, false, [p.laptop.id]])
    expect(phone.status.confirm).toEqual({ by: ['passkey', 'device'] })
    const asked = await phone.letSign(phone.id, { proofs: [p.passkey] })
    expect([phone.can('admin'), phone.status.confirm]).toEqual([true, null])
    expect([asked.step, p.near(asked.dueMs, USUAL_WAIT_MS)]).toEqual([null, true])
    expect(phone.signersWaiting()).toMatchObject([{ by: p.passkey.id, keys: { passkey: true, code: false, half: false }, dueMs: asked.dueMs }])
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
    expect(phone.signersWaiting()).toEqual([])
    await phone.confirmDevice(phone.id, { with: p.passkey })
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

describe('a device that has nothing but a sign-in, where its person set up no other key', () => {
  it('asks for the days, and is told no by the other device', async () => {
    const p = await page({ passkey: false }), laptop = await p.open(p.laptop), phone = await p.signIn()
    await expect.poll(() => phone.status.confirm).toEqual({ by: ['device', 'days'] })
    const asked = await phone.confirmDevice()
    expect([asked.confirmed, p.near(asked.waitsUntilMs, USUAL_WAIT_MS)]).toEqual([false, true])
    expect(phone.status.confirm).toEqual({ by: ['device', 'days'], waitsUntilMs: asked.waitsUntilMs })
    // Once is enough
    expect(await phone.confirmDevice()).toEqual(asked)
    await laptop.sync()
    expect(laptop.signersWaiting()).toMatchObject([{ by: phone.id, keys: { passkey: false, code: false, half: false }, dueMs: asked.waitsUntilMs }])
    await laptop.answerSigners(laptop.signersWaiting()[0]!.ask, { no: true })
    await p.pass(USUAL_WAIT_MS + 10_000)
    await phone.sync()
    expect([phone.can('admin'), phone.status.confirm]).toEqual([false, { by: ['device', 'days'] }])
    // Yes, it is Ada's
    await laptop.sync()
    expect(await laptop.confirmDevice(phone.id)).toEqual({ confirmed: true, waitsUntilMs: null })
    await phone.sync()
    expect([phone.can('admin'), phone.status.confirm, phone.takenOver()]).toEqual([true, null, []])
    await p.close()
  }, 120_000)

  it.each([['open', false], ['sealed', true]])('%s: puts the lost laptop out after the days, which can take the page back with one act', async (_, sealed) => {
    const p = await page({ passkey: false, sealed }), laptop = await p.open(p.laptop), central = createLogIdentity()
    await laptop.enrollKeyring(central, { scope: 'central', role: 'courier' })
    const service = await p.open(central), phone = await p.signIn()
    for (const app of [service, phone]) await app.sync()
    expect(await phone.confirmDevice(phone.id, { lost: [p.laptop.id] })).toMatchObject({ confirmed: false })
    // Until then the laptop has what it had
    await laptop.sync()
    expect([laptop.can('admin'), laptop.takenOver()]).toEqual([true, []])
    await p.pass(USUAL_WAIT_MS + 10_000)
    for (const app of [phone, service, phone]) await app.sync()
    expect([phone.can('admin'), phone.members().some(m => m.principalHex === p.laptop.id)]).toEqual([true, false])
    expect(phone.takenOver()).toMatchObject([{ device: phone.id, out: [p.laptop.id], back: null }])
    await laptop.sync()
    expect([laptop.can('read'), await p.does(laptop, { relation: 'display_name', displayName: 'thief' }) === 'done']).toEqual([false, false])
    expect(laptop.takenOver()).toMatchObject([{ device: phone.id, out: [p.laptop.id], back: { step: { number: 0 } } }])
    await laptop.takeBack()
    for (const app of [service, laptop]) await app.sync()
    expect([laptop.can('admin'), laptop.takenOver(), laptop.members().some(m => m.principalHex === phone.id), laptop.status.awaitingKeys]).toEqual([true, [], false, false])
    await phone.sync()
    expect([phone.can('write'), await codeOf(phone.takeBack())]).toEqual([false, 'TAKEOVER_UNKNOWN'])
    await p.close()
  }, 120_000)

  it('is confirmed for good by a key from before, and the lost one is out then', async () => {
    const p = await page({ passkey: false }), laptop = await p.open(p.laptop), tablet = await p.signIn(), phone = await p.signIn()
    await laptop.sync()
    await laptop.confirmDevice(tablet.id)
    // The laptop also asked that the tablet signs. That is the next step, and it would end what the phone asks for
    await p.pass(USUAL_WAIT_MS + 10_000)
    await phone.sync()
    await phone.confirmDevice(phone.id, { lost: [p.laptop.id] })
    await p.pass(USUAL_WAIT_MS + 10_000)
    for (const app of [phone, tablet, laptop]) await app.sync()
    expect([phone.takenOver().length, tablet.takenOver()[0]?.back !== null, laptop.takenOver()[0]?.back !== null]).toEqual([1, true, true])
    await tablet.confirmDevice(phone.id)
    for (const app of [phone, laptop]) await app.sync()
    expect([phone.takenOver(), laptop.takenOver(), await codeOf(laptop.takeBack())]).toEqual([[], [], 'TAKEOVER_UNKNOWN'])
    await p.close()
  }, 120_000)

  it('waits for another administrator to count the days where there is one, whose device does it by itself', async () => {
    const p = await page({ passkey: false, ben: 'admin' }), laptop = await p.open(p.laptop), ben = await p.signIn(createLogIdentity(), 'acct:ben')
    await laptop.sync()
    await laptop.confirmDevice(ben.id)
    const phone = await p.signIn()
    await expect.poll(() => phone.status.confirm).toEqual({ by: ['device', 'administrator', 'days'] })
    await phone.confirmDevice()
    await p.pass(USUAL_WAIT_MS + 10_000)
    await phone.sync()
    expect(phone.can('admin')).toBe(false)
    // It counts from when it first heard of it
    await ben.sync()
    await p.pass(6 * DAY)
    await ben.sync(); await phone.sync()
    expect(phone.can('admin')).toBe(false)
    await p.pass(DAY + 10_000)
    await ben.sync(); await phone.sync()
    expect([phone.can('admin'), phone.takenOver().length]).toEqual([true, 1])
    await p.close()
  }, 120_000)

  it('refuses when a device on sign-in alone names somebody else\'s device as lost', async () => {
    const p = await page({ passkey: false, ben: 'admin' }), laptop = await p.open(p.laptop), ben = await p.signIn(createLogIdentity(), 'acct:ben')
    await laptop.sync()
    await laptop.confirmDevice(ben.id)
    const phone = await p.signIn()
    await phone.sync()
    expect(await codeOf(phone.confirmDevice(phone.id, { lost: [ben.id] }))).toBe('AUTHORITY_UNCONFIRMED')
    expect(await codeOf(phone.confirmDevice(phone.id, { lost: [p.laptop.id, ben.id] }))).toBe('AUTHORITY_UNCONFIRMED')
    await ben.sync()
    expect([ben.can('admit'), ben.takenOver(), phone.takenOver(), phone.signersWaiting()]).toEqual([true, [], [], []])
    await p.close()
  }, 120_000)
})

describe('the number that a new device and the one that confirms it show', () => {
  afterEach(() => { vi.unstubAllGlobals() })
  /** What the phone shows while its page waits. */
  const shows = (phone: { deviceNumbers: LogApplicationSession['deviceNumbers'] }) => {
    const stop = new AbortController(), numbers: string[] = []
    const over = (async () => { for await (const { number } of phone.deviceNumbers({ signal: stop.signal })) numbers.push(number) })()
    return { numbers, stop: async () => { stop.abort(); await over } }
  }

  it('is the same on both, and nobody guesses twice', async () => {
    const p = await page({ passkey: false }), laptop = await p.open(p.laptop), phone = await p.signIn(), { port1, port2 } = new MessageChannel()
    // The phone's tab has its session in a Worker
    const served = serveLogApplication(phone, port1), tab = await connectLogApplication(port2), there = shows(tab)
    await laptop.sync()
    const number = await laptop.compareDevice(phone.id)
    await expect.poll(() => there.numbers).toEqual([number])
    expect(number).toMatch(/^\d{4}$/u)
    // Another number: that's over then, until a person knows it in another way
    await laptop.deviceDiffers(phone.id)
    expect(await codeOf(laptop.compareDevice(phone.id))).toBe('NUMBER_LINK_ONLY')
    await laptop.confirmDevice(phone.id)
    expect(await laptop.compareDevice(phone.id)).toMatch(/^\d{4}$/u)
    await laptop.confirmDevice(phone.id)
    await there.stop()
    expect(await codeOf(laptop.compareDevice(phone.id))).toBe('NUMBER_AWAY')
    served(); port1.close(); port2.close()
    await p.close()
  }, 120_000)

  it('stands in the approval window, which confirms with the passkey what it showed', async () => {
    const kept = new Map<string, string>()
    vi.stubGlobal('localStorage', { getItem: (key: string) => kept.get(key) ?? null, setItem: (key: string, value: string) => { kept.set(key, value) } })
    let object = async (_: ApprovalObject): Promise<Uint8Array | null> => null
    let window!: TestApprovalWindow
    const p = await page({ passkey: false, window: now => (window = testApprovalWindow({ origin: 'https://home.example', object: what => object(what), now })) })
    const laptop = await p.open(p.laptop), phone = await p.signIn(), tablet = await p.signIn(), there = shows(phone), facts = () => new Map(window.shown.at(-1)!.writes[0]!.facts)
    await laptop.sync()
    object = what => laptop.approvalObject(what)
    await laptop.confirmDevice(phone.id, { with: window.approver })
    await phone.sync()
    expect([phone.can('admin'), there.numbers]).toEqual([true, [facts().get('The other device shows')]])
    expect(facts().get('Key of the device')).toBe(phone.id)
    // Another device's answers in the place of its own
    object = what => laptop.approvalObject('number' in what ? { ...what, number: phone.id } : what)
    await expect(laptop.confirmDevice(tablet.id, { with: window.approver })).rejects.toThrow(/another number/u)
    // On the device itself there is nothing to compare, and the window says so
    object = what => tablet.approvalObject(what)
    await tablet.confirmDevice(tablet.id, { with: window.approver })
    expect([tablet.can('admin'), facts().has('The other device shows'), window.shown.at(-1)!.writes[0]!.warnings!.join(' ')]).toEqual([true, false, expect.stringContaining('No number was compared')])
    await there.stop()
    await p.close()
  }, 120_000)
})
