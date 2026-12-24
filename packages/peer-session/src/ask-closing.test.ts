/** Asking a log's voters to decide an entry that somebody waits for (docs/FINALITY.md "Asking for it"): what it brings, who may, and what it costs at most. */
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { utf8 } from '@chronolog/canonical'
import { expect, it, onTestFinished } from 'vitest'
import { AUTHORITY_DOMAIN, LogApplicationSession, LogService, LogSession, admitPrincipal, createLog, createLogIdentity, notaryPolicy, signHostRequest, type LogPrincipalIdentity } from './index.js'

const QUIET = 500, INTERVAL = 10_000

/** A page whose service alone votes, at the pace pages have. `run` lets time pass while somebody writes every 200 ms, and gives the dates of the votes on `app`. */
async function page(grants?: []) {
  const clock = { t: 1_800_000_000_000 }, now = () => clock.t, owner = createLogIdentity(), [one, two, reader] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(service, {
    creator: owner, createdAtMs: clock.t, ...(grants === undefined ? {} : { grants }), finality: notaryPolicy(service.info().voterId, { quietMs: QUIET, intervalMs: INTERVAL }), domains: [{ domain: 'app', isDefaultDomain: true, topics: ['t'] }],
  })
  for (const [who, role] of [[one, 'writer'], [two, 'writer'], [reader, 'reader']] as const) await admitPrincipal(service, genesis.logId, { admitter: owner, principalHex: who.publicKeyHex, role })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const root = await cas.put(utf8('export default { reduce(s) { return { ok: true, state: (s || 0) + 1 } }, query(s) { return s } }'), [], 'public')
  await setup.publishContent([root])
  await setup.bindTopic({ domain: 'app', topic: 't', module: `cas:sha256-${root}`, initialState: 0 })
  await setup.close()
  clock.t += 100
  const heard: (readonly [string, string])[] = []
  service.signalListener = (_, { payload }) => { heard.push(...(payload as { asked?: (readonly [string, string])[] } | null)?.asked ?? []) }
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
  const ask = (signer: LogPrincipalIdentity, copy: string, domain = 'app') =>
    service.askClosing(genesis.logId, signHostRequest({ to: service.address, action: 'ask_closing', logId: genesis.logId, body: { domain, copy }, issuedAtMs: now(), signer }))
  const write = async () => { const { id } = await apps.one.write('t', 'add', null); await apps.one.sync(); return id }
  const isFinal = async (id: string) => { await apps.one.sync(); return apps.one.session.factStatus('app', id) === 'final' }
  return { clock, service, genesis, heard, apps, one, two, reader, run, ask, write, isFinal }
}

it('brings one vote soon after the entry, however busy the domain is, and then all goes on as before', async () => {
  const p = await page()
  expect((await p.run(30_000)).length).toBeLessThanOrEqual(4)
  await p.run(3_000)
  const id = await p.write(), from = p.clock.t
  p.apps.one.session.askClosing('app', id)
  await expect.poll(() => p.heard).toEqual([['app', id]])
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

it('only who may write there can ask, for an entry that is there and open: anything else is dropped without a word', async () => {
  // Nobody writes there who hasn't joined
  const p = await page([])
  await p.run(12_000)
  const id = await p.write(), due = await p.service.nextVoteAt(p.genesis.logId)
  const dropped = [
    () => p.ask(p.reader, id), () => p.ask(createLogIdentity(), id), () => p.ask(p.one, 'ab'.repeat(32)), () => p.ask(p.one, 'no copy'), () => p.ask(p.one, id, 'nowhere'), () => p.ask(p.one, id, AUTHORITY_DOMAIN),
  ]
  for (const asks of dropped) expect(await asks()).toBeUndefined()
  expect([p.heard, await p.service.nextVoteAt(p.genesis.logId)]).toEqual([[], due])
  await p.ask(p.one, id)
  expect(p.heard).toEqual([['app', id]])
  expect((await p.service.nextVoteAt(p.genesis.logId))!).toBeLessThanOrEqual(p.clock.t + QUIET)
  // Once it is final nobody can ask for it any more
  await p.run(QUIET + 100, false)
  expect(await p.isFinal(id)).toBe(true)
  const after = await p.service.nextVoteAt(p.genesis.logId)
  await p.ask(p.one, id)
  expect(await p.service.nextVoteAt(p.genesis.logId)).toBe(after)
}, 120_000)

it('one person who asks without a pause at most doubles how often the voter votes, and many never have it vote twice within half a second', async () => {
  const p = await page(), all: number[] = []
  // Past what may come at once
  for (let i = 0; i < 12; i++) await p.ask(p.one, await p.write())
  expect(p.heard).toHaveLength(8)
  await p.run(2_000)
  for (let i = 0; i < 100; i++) { await p.ask(p.one, await p.write()); all.push(...await p.run(600)) }
  expect(all.length).toBeLessThanOrEqual(2 * 60_000 / INTERVAL + 1)
  expect(all.every((at, i) => i === 0 || at - all[i - 1]! >= QUIET)).toBe(true)
}, 240_000)
