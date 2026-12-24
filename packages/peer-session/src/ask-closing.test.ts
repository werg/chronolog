/** Asking a log's voters to decide an entry that somebody waits for (docs/FINALITY.md "Asking for it"): what it brings, who may, and what it costs at most. */
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { utf8 } from '@chronolog/canonical'
import { expect, it, onTestFinished, vi } from 'vitest'
import { decodePeerFactMessage, encodePeerFactMessage } from './log-peer-facts.js'
import { AUTHORITY_DOMAIN, LogApplicationSession, LogService, LogSession, admitPrincipal, createLog, createLogIdentity, notaryPolicy, signHostRequest, type LogPrincipalIdentity } from './index.js'

const QUIET = 500, INTERVAL = 10_000

/** A page whose service alone votes, or with `device` its owner's device alone, at the pace pages have. `run` lets time pass while somebody writes every 200 ms, and gives the dates of the votes on `app`. */
async function page(grants?: [], device = false) {
  const clock = { t: 1_800_000_000_000 }, now = () => clock.t, owner = createLogIdentity(), [one, two, reader] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(service, {
    creator: owner, createdAtMs: clock.t, ...(grants === undefined ? {} : { grants }), finality: notaryPolicy(device ? owner.id : service.info().voterId, { quietMs: QUIET, intervalMs: INTERVAL }), domains: [{ domain: 'app', isDefaultDomain: true, topics: ['t'] }],
  })
  for (const [who, role] of [[one, 'writer'], [two, 'writer'], [reader, 'reader']] as const) await admitPrincipal(service, genesis.logId, { admitter: owner, principalHex: who.publicKeyHex, role })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const root = await cas.put(utf8('export default { reduce(s) { return { ok: true, state: (s || 0) + 1 } }, query(s) { return s } }'), [], 'public')
  await setup.publishContent([root])
  await setup.bindTopic({ domain: 'app', topic: 't', module: `cas:sha256-${root}`, initialState: 0 })
  await setup.close()
  clock.t += 100
  const heard: (readonly [string, number])[] = []
  service.signalListener = (_, { payload }) => { heard.push(...(payload as { asked?: (readonly [string, number])[] } | null)?.asked ?? []) }
  const open = async (identity: LogPrincipalIdentity) => {
    const app = await LogApplicationSession.open({ genesis, identity, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const apps = { one: await open(one), two: await open(two) }
  const run = async (ms: number, typing = true) => {
    const votes: number[] = [], end = clock.t + ms
    for (let next = clock.t; clock.t < end; clock.t += 20) {
      if (typing && clock.t >= next) { next += 200; await apps.two.write('t', 'add', null); await apps.two.sync() }
      votes.push(...(await service.vote(genesis.logId)).filter(v => v.domain === 'app').map(v => v.atMs))
    }
    return votes
  }
  const ask = (signer: LogPrincipalIdentity, throughMs: number, domain = 'app') =>
    service.askClosing(genesis.logId, signHostRequest({ to: service.address, action: 'ask_closing', logId: genesis.logId, body: { domain, times: [throughMs] }, issuedAtMs: now(), signer }))
  const write = async () => { const { id } = await apps.one.write('t', 'add', null); await apps.one.sync(); return id }
  /** The date of an entry of the first device. */
  const dateOf = (id: string) => apps.one.session.knownFact('app', id)!.head.at!
  const isFinal = async (id: string) => { await apps.one.sync(); return apps.one.session.factStatus('app', id) === 'final' }
  return { clock, service, genesis, owner, open, heard, apps, one, two, reader, run, ask, write, dateOf, isFinal }
}

it('brings one vote soon after the entry, however busy the domain is, and then all goes on as before', async () => {
  const p = await page()
  expect((await p.run(30_000)).length).toBeLessThanOrEqual(4)
  await p.run(3_000)
  const id = await p.write(), from = p.clock.t
  p.apps.one.session.askClosing('app', id)
  await expect.poll(() => p.heard).toEqual([['app', p.dateOf(id)]])
  const votes = await p.run(2_000)
  expect(votes).toHaveLength(1)
  expect(votes[0]! - from).toBeLessThanOrEqual(QUIET + 40)
  expect(await p.isFinal(id)).toBe(true)
  expect((await p.run(7_000)).length).toBeLessThanOrEqual(1)
}, 120_000)

it('nothing depends on it: one that got lost leaves the entry to the next vote', async () => {
  const p = await page()
  await p.run(12_000)
  const id = await p.write()
  await p.run(INTERVAL + QUIET)
  expect(await p.isFinal(id)).toBe(true)
}, 120_000)

it('whoever still waits asks again by itself, each time after twice as long, and stops once it is closed', async () => {
  const p = await page(), id = await p.write(), at = p.dateOf(id)
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  onTestFinished(() => { vi.useRealTimers() })
  const asks: number[] = [], from = p.clock.t
  onTestFinished(p.apps.one.session.onAsk((_, through, own) => { if (own) { expect(through).toBe(at); asks.push(p.clock.t - from) } }))
  p.apps.one.session.askClosing('app', id)
  const pass = async (ms: number) => { for (let i = 0; i < ms; i += 1_000) { p.clock.t += 1_000; await vi.advanceTimersByTimeAsync(1_000) } }
  await pass(150_000)
  expect(asks.map(ms => Math.round(ms / 10_000))).toEqual([0, 2, 6, 14])
  vi.useRealTimers()
  await p.run(1_000, false)
  expect(await p.isFinal(id)).toBe(true)
  const before = asks.length
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  p.clock.t += 600_000
  await p.apps.one.session.syncWithHost()
  await pass(5_000)
  expect(asks).toHaveLength(before)
}, 120_000)

it('only who may write there can ask, for a time that is open and has come: anything else is dropped without a word', async () => {
  // Nobody writes there who hasn't joined
  const p = await page([])
  await p.run(12_000)
  const id = await p.write(), at = p.dateOf(id), due = await p.service.nextVoteAt(p.genesis.logId)
  const dropped = [
    () => p.ask(p.reader, at), () => p.ask(createLogIdentity(), at), () => p.ask(p.one, p.clock.t + 3_600_000), () => p.ask(p.one, -1), () => p.ask(p.one, 'no time' as never), () => p.ask(p.one, at, 'nowhere'),
  ]
  for (const asks of dropped) expect(await asks()).toBeUndefined()
  expect([p.heard, await p.service.nextVoteAt(p.genesis.logId)]).toEqual([[], due])
  await p.ask(p.one, at)
  expect(p.heard).toEqual([['app', at]])
  expect((await p.service.nextVoteAt(p.genesis.logId))!).toBeLessThanOrEqual(p.clock.t + QUIET)
  // Once it is final nobody can ask for it any more
  await p.run(QUIET + 100, false)
  expect(await p.isFinal(id)).toBe(true)
  const after = await p.service.nextVoteAt(p.genesis.logId)
  await p.ask(p.one, at)
  expect(await p.service.nextVoteAt(p.genesis.logId)).toBe(after)
}, 120_000)

it('closes a time nothing is dated at too: a quiet page gives one vote on the domain and one on the authority, and then none', async () => {
  const p = await page()
  await p.run(12_000, false)
  expect(await p.service.nextVoteAt(p.genesis.logId)).toBeNull()
  const at = p.clock.t
  await p.ask(p.one, at)
  const votes: { readonly domain: string; readonly atMs: number }[] = []
  for (const end = p.clock.t + 60_000; p.clock.t < end; p.clock.t += 50) votes.push(...await p.service.vote(p.genesis.logId))
  expect(votes.map(v => v.domain).sort()).toEqual(['app', AUTHORITY_DOMAIN])
  expect(Math.max(...votes.map(v => v.atMs)) - at).toBeLessThanOrEqual(QUIET + 100)
  expect(await p.service.nextVoteAt(p.genesis.logId)).toBeNull()
  // What is dated before that and comes now is too late
  await p.apps.one.sync()
  expect(p.apps.one.session.finality('app').finalThroughMs).toBeGreaterThanOrEqual(at)
}, 120_000)

it('a device that votes closes such a time too, asked over a link', async () => {
  // Nobody writes there who hasn't joined
  const p = await page([], true), voter = await p.open(p.owner)
  const rounds = async (ms: number) => { let votes = 0; for (const end = p.clock.t + ms; p.clock.t < end; p.clock.t += 50) votes += (await voter.session.publishVotes()).length; return votes }
  await rounds(12_000)
  expect([await rounds(12_000), voter.session.nextVoteDueAt()]).toEqual([0, null])
  const at = p.clock.t, ask = { t: 'ask', d: 'app', through: at } as const
  expect(decodePeerFactMessage(encodePeerFactMessage(ask))).toEqual(ask)
  expect(() => decodePeerFactMessage(encodePeerFactMessage({ ...ask, through: -1 }))).toThrow('PEER_FACT_ASK_INVALID')
  // Neither who only reads, nor a time to come
  voter.session.heardAsk('app', at, p.reader.id)
  voter.session.heardAsk('app', at + 3_600_000, p.one.id)
  expect(voter.session.nextVoteDueAt()).toBeNull()
  voter.session.heardAsk('app', at, p.one.id)
  expect(voter.session.nextVoteDueAt()).toBeLessThanOrEqual(at + QUIET)
  expect(await rounds(12_000)).toBe(2)
  expect(voter.session.finality('app').finalThroughMs).toBeGreaterThanOrEqual(at)
}, 120_000)

it('whoever writes one thing after the other and waits for each has every one of them soon', async () => {
  const p = await page(), took: number[] = []
  for (let i = 0; i < 30; i++) {
    const id = await p.write(), from = p.clock.t
    p.apps.one.session.askClosing('app', id)
    // It goes out by itself
    await expect.poll(() => p.heard.some(([, at]) => at === p.dateOf(id))).toBe(true)
    while (!await p.isFinal(id)) await p.run(100, false)
    took.push(p.clock.t - from)
  }
  expect(Math.max(...took)).toBeLessThanOrEqual(QUIET + 200)
}, 240_000)

it('one person who asks without a pause and writes nothing at most doubles how often the voter votes, and many never have it vote twice within half a second', async () => {
  const p = await page(), all: number[] = []
  await p.run(12_000, false)
  p.heard.length = 0
  // What came before lets somebody ask once for each, and then there is what one person may ask at once
  for (let i = 0; i < 40; i++) { p.clock.t++; await p.ask(p.one, p.clock.t) }
  expect(p.heard.length).toBeGreaterThanOrEqual(8)
  expect(p.heard.length).toBeLessThan(20)
  await p.run(2_000, false)
  for (let i = 0; i < 100; i++) { await p.ask(p.one, p.clock.t); all.push(...await p.run(600, false)) }
  expect(all.length).toBeLessThanOrEqual(60_000 / INTERVAL + 1)
  // Many at a time, while others write all the time
  const many: number[] = []
  for (let i = 0; i < 40; i++) { for (const who of [p.one, p.two]) await p.ask(who, p.clock.t); many.push(...await p.run(200)) }
  expect(many.every((at, i) => i === 0 || at - many[i - 1]! >= QUIET)).toBe(true)
  expect(many.length).toBeGreaterThan(5)
}, 240_000)
