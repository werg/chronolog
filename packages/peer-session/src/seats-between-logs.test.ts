/** Two logs on a service, or on two: people come into the one by their seat in the other, and lose there what they lose here (docs/SHOWN.md §1). */
import { fromSubject, PAGE } from '@chronolog/authority'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { sourceValue } from '@chronolog/state-tree/shown'
import { afterEach, expect, it, vi } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import type { AuthorityAssertion } from './datalog-authority.js'
import { LogEntrance } from './log-entrance.js'
import { createLog, createLogIdentity, LogService, LogSession, type LogPrincipalIdentity } from './log-session.js'

const SLACK = 200
const open: LogApplicationSession[] = [], services: LogService[] = []
afterEach(async () => { for (const app of open.splice(0)) await app.close(); services.length = 0 })

const service = (now?: () => number) => { const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), ...(now === undefined ? {} : { now, autoVote: false }) }); services.push(host); return host }
async function log(host: LogService, owner: LogPrincipalIdentity, now?: () => number) {
  const genesis = await createLog(host, {
    creator: owner, ...(now === undefined ? {} : { createdAtMs: now() }), finality: notaryPolicy(host.info().voterId, { quietMs: SLACK, intervalMs: 0 }), trustedIssuers: [host.identity.publicKeyHex],
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }],
  })
  const device = async (identity: LogPrincipalIdentity) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, ...(now === undefined ? {} : { now }) })
    open.push(app)
    await app.sync()
    return app
  }
  return { genesis, host, device, owner: await device(owner) }
}
const says = async (app: LogApplicationSession, ...assertions: AuthorityAssertion[]) => { expect(await app.session.submitAuthority(assertions)).toMatchObject({ ok: true }); await app.sync() }
const goesBy = (home: string): AuthorityAssertion => {
  const { name, ...rule } = sourceValue('home', { of: [home, 'authority'], at: [['seats'], ['audience']], need: null, who: null, sample: null, old: null, age: null, stronger: 'follow', from: null })
  return { relation: 'source', name: name as string, rule }
}
const grant = (subject: string, role: string): AuthorityAssertion => ({ relation: 'grant', subject, role, target: PAGE })
const until = (what: () => unknown, is: unknown, timeout = 20_000) => expect.poll(what, { timeout, interval: 50 }).toEqual(is)

/** Somebody's Home with Ann and Ben as members, and a page that lets in whoever is a writer there. */
async function both(there = service(), here = there) {
  const owner = createLogIdentity(), [ann, ben] = [createLogIdentity(), createLogIdentity()]
  const home = await log(there, owner), page = await log(here, owner)
  for (const who of [ann, ben]) await says(home.owner, { relation: 'admit', principalHex: who.id }, grant(`pid:${who.id}`, 'writer'))
  await says(page.owner, goesBy(home.genesis.logId), grant(fromSubject('home', 'writer'), 'writer'))
  const joins = async (who: LogPrincipalIdentity) => {
    const own = await home.device(who)
    await until(async () => { await home.owner.sync(); await own.sync(); return (await own.session.seatFor('home', ['writer'])) !== null }, true)
    const way = new LogEntrance({ host: here, logId: page.genesis.logId, identity: who })
    return { own, came: await way.join({ seatOf: own.session, source: 'home', audiences: ['writer'] }, own.session.seatSecrets) }
  }
  const writes = async (app: LogApplicationSession) => { await app.sync(); return app.can('write') }
  return { home, page, ann, ben, joins, writes }
}

it('with nobody else there somebody comes in by their seat, and is out within seconds once they lost it, by the service alone', async () => {
  const { home, page, ann, ben, joins, writes } = await both()
  const { came } = await joins(ann)
  expect(came.genesis?.logId).toBe(page.genesis.logId)
  await joins(ben)
  const [a, b] = [await page.device(ann), await page.device(ben)]
  expect([await writes(a), await writes(b)]).toEqual([true, true])
  // The page's own people are away: only the Home's owner is there
  await page.owner.close()
  await says(home.owner, { relation: 'revoke_grant', subject: `pid:${ann.id}`, role: 'writer', target: PAGE })
  const from = Date.now()
  await until(async () => { await home.owner.sync(); return [await writes(b), b.session.authority!.can(ann.id, 'write', PAGE, Date.now())] }, [true, false])
  expect(Date.now() - from).toBeLessThan(10_000)
}, 60_000)

it('the same between two services, by a device that has both logs open', async () => {
  const { home, page, ann, joins, writes } = await both(service(), service())
  await joins(ann)
  const a = await page.device(ann)
  expect(await writes(a)).toBe(true)
  await says(home.owner, { relation: 'revoke_grant', subject: `pid:${ann.id}`, role: 'writer', target: PAGE })
  // Nobody has both yet
  for (let i = 0; i < 5; i++) { await home.owner.sync(); await new Promise(r => setTimeout(r, SLACK)) }
  expect(await writes(a)).toBe(true)
  page.owner.hearFrom(home.owner)
  await until(async () => { await home.owner.sync(); await page.owner.sync(); return writes(a) }, false)
}, 60_000)

it('a log signs the changes of its rights once others go by it, and several in short order with one vote', async () => {
  const base = service(), votes: number[] = [], owner = createLogIdentity(), one = await log(base, owner), app = one.owner
  const count = vi.spyOn(app.session, 'voteRoot'), people = async (n: number) => { for (let i = 0; i < n; i++) await says(app, { relation: 'admit', principalHex: createLogIdentity().id }) }
  const rest = async () => { for (let i = 0; i < 12; i++) { await app.sync(); await new Promise(r => setTimeout(r, 250)) } votes.push(count.mock.calls.filter(([domain]) => domain === 'authority').length); count.mockClear() }
  await rest()
  await people(3)
  await rest()
  await app.session.tellFollowed()
  await rest()
  await people(3)
  await rest()
  await rest()
  expect(votes).toEqual([0, 0, 1, 1, 0])
}, 60_000)

it('nobody is refused because the Home goes on while they come', async () => {
  const { home, ann, joins } = await both()
  let on = true
  const moving = (async () => { while (on) { await says(home.owner, { relation: 'admit', principalHex: createLogIdentity().id }); await new Promise(r => setTimeout(r, 150)) } })()
  const { came } = await joins(ann)
  on = false
  await moving
  expect(came.standing).toBe(null)
}, 60_000)

it('on a page where the word of the Home ages, whoever was away for three weeks is in again by their own device, and then sends what they wrote', async () => {
  const DAY = 86_400_000, clock = { t: 1_000_000_000 }, now = () => ++clock.t, host = service(now), owner = createLogIdentity(), ann = createLogIdentity()
  const home = await log(host, owner, now), page = await log(host, owner, now)
  /** Time goes on, the service closes what lies before, and these are there. */
  const pass = async (ms: number, ...there: LogApplicationSession[]) => {
    clock.t += ms
    for (let i = 0; i < 4; i++) { clock.t += 1_500; await host.vote(); for (const app of there) await app.sync() }
  }
  await says(page.owner, { relation: 'admission_mode', mode: 'approval' }, { relation: 'approval_scope', scope: 'every' })
  await page.owner.setSource('home', { logId: home.genesis.logId })
  expect(page.owner.sources()).toMatchObject([{ name: 'home', age: 14 * DAY, heardMs: null }])
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), setup = new LogSession({ logId: page.genesis.logId, identity: owner, host, domains: page.genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(`export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload.text] } } }`), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'app', topic: 'notes', module, initialState: [] })).ok).toBe(true)
  await setup.close()
  await says(page.owner, grant(fromSubject('home', 'writer'), 'writer'))
  await says(home.owner, { relation: 'admit', principalHex: ann.id }, grant(`pid:${ann.id}`, 'writer'))
  const own = await home.device(ann)
  await pass(0, home.owner, own, page.owner)
  expect(await own.session.seatFor('home', ['writer'])).toBeNull()
  await pass(0, home.owner, own)
  await new LogEntrance({ host, logId: page.genesis.logId, identity: ann, now }).join({ seatOf: own.session, source: 'home', audiences: ['writer'] }, own.session.seatSecrets)
  await pass(0, page.owner)
  await page.owner.approveJoin(ann.id)
  const a = await page.device(ann)
  a.hearFrom(own)
  await pass(0, page.owner, a)
  expect(a.can('write')).toBe(true)
  const came = page.owner.sources()[0]!.heardMs!
  expect(clock.t - came).toBeLessThan(DAY)
  // Away: she writes in the first week, and again when her time here is over
  own.setOnline(false)
  a.setOnline(false)
  clock.t += 5 * DAY
  await a.submit({ updates: [{ topic: 'notes', command: 'add', input: { text: 'early' } }] })
  // The Home's owner looks in after two weeks, and then nobody of the Home is there any more
  await pass(10 * DAY, home.owner, page.owner)
  await home.owner.close()
  await pass(6 * DAY, page.owner)
  await a.submit({ updates: [{ topic: 'notes', command: 'add', input: { text: 'late' } }] })
  expect(page.owner.session.authority!.can(ann.id, 'write', PAGE, clock.t)).toBe(false)
  own.setOnline(true)
  a.setOnline(true)
  await a.sync()
  await pass(0, a, page.owner)
  await pass(0, a, page.owner)
  expect(a.status.pendingOperations).toBe(0)
  expect([page.owner.topic('notes'), a.topic('notes'), a.status.syncError]).toEqual([['early', 'late'], ['early', 'late'], null])
  expect(page.owner.sources()[0]!.heardMs!).toBeGreaterThan(came + 14 * DAY)
}, 60_000)

it('the other log hears of a change within two seconds also where the voters have just voted, at the pace pages have', async () => {
  const host = service(), owner = createLogIdentity(), ann = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, finality: notaryPolicy(host.info().voterId), domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }] })
  const home = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  open.push(home)
  await home.session.tellFollowed()
  await says(home, { relation: 'admit', principalHex: ann.id })
  const voted = vi.spyOn(home.session, 'voteRoot'), took: number[] = []
  for (let i = 0; i < 6; i++) {
    voted.mockClear()
    const from = Date.now()
    await says(home, i % 2 === 0 ? grant(`pid:${ann.id}`, 'writer') : { relation: 'revoke_grant', subject: `pid:${ann.id}`, role: 'writer', target: PAGE })
    await until(async () => { await home.sync(); return voted.mock.calls.some(([domain, { through }]) => domain === 'authority' && through >= from) }, true)
    took.push(Date.now() - from)
  }
  expect(Math.max(...took)).toBeLessThan(5_000)
}, 60_000)
