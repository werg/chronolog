// Entries of keys that the log has never seen, where a batch program decides who may do what (docs/BATCH_PROGRAMS.md): whoever judges is a
// voter, never the service. It hands them on, keeps what a batch names, and nothing is lost where it lies.
import { readFileSync } from 'node:fs'
import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { afterAll, expect, it, onTestFinished, vi } from 'vitest'
import { config, genesis as rows, pay } from '../../materializer/src/batch-program.test-support.js'
import { journalIn } from './committee-network.fixture.js'
import { admitAs } from './datalog-authority.js'
import { TRIED } from './entry-trials.js'
import { LogApplicationSession } from './log-application.js'
import { batchConfig, createLog, createLogIdentity, LogService, LogSession, putGenesis, reconcilePeerSessions, sequencerPolicy, type LogPrincipalIdentity } from './index.js'
import { orderingKeyOf } from './ordering-key.fixture.js'

const DOMAIN = 'bank', TOPICS = ['t0', 't1', 't2'], READ = 'fixture/read/1', PEOPLE = Array.from({ length: 12 }, (_, i) => `p${i}`)
const WASM = new Uint8Array(readFileSync(new URL('../../materializer/src/fixtures/batch-program/program.wasm', import.meta.url)))
const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox = new QuickJsSandbox()
afterAll(() => { sandbox.dispose() })
const amount = (n: number): Uint8Array => { const out = new Uint8Array(8); new DataView(out.buffer).setBigUint64(0, BigInt(n), true); return out }
const balance = async (s: LogSession, name: string): Promise<number> => {
  const bytes = await s.query(DOMAIN, 't0', { name: READ, ask: utf8(name) }) as Uint8Array
  return bytes.length === 0 ? 0 : Number(new DataView(bytes.buffer, bytes.byteOffset, 8).getBigUint64(0, true))
}
const send = async (s: LogSession, input: Uint8Array) => {
  const bound = await s.boundOf(DOMAIN, 't0', input)
  return s.authorCommand({ domain: DOMAIN, topic: bound!.topics[0]!.name, command: 'entry', input })
}

/** A log whose payments the owner's device orders. The service has no part in that. Everybody has 1,000. */
async function setUp(factFuel = 10_000_000) {
  const clock = { ahead: 0 }, now = () => Date.now() + clock.ahead, owner = createLogIdentity(), orderer = orderingKeyOf(owner), store = new MemoryBytesStore()
  const host = new LogService({ identity: createLogIdentity(), store, now })
  const genesis = await createLog(host, {
    creator: owner, finality: { signers: { roles: ['owner'] }, slackMs: 100, intervalMs: 0, roundMs: 1 },
    domains: [{ domain: DOMAIN, isDefaultDomain: true, topics: TOPICS, factFuel, finality: sequencerPolicy(orderer.publicKeyHex, { windowMs: 1_000, intervalMs: 0 }) }],
    initialAuthority: admitAs(createLogIdentity().id, 'writer'),
  })
  const app = async (identity: LogPrincipalIdentity, service: LogService = host) => {
    const own = identity === owner ? { orderingKey: orderer, signing: await journalIn(new MemoryBytesStore(), orderer.publicKeyHex, true, genesis.logId) } : {}
    const a = await LogApplicationSession.open({ genesis, identity, store: new MemoryBytesStore(), checkpoints: { publishEvery: 0 }, cas, sandbox, host: service, now, ...own })
    onTestFinished(() => a.close())
    await a.caughtUp()
    return a
  }
  const session = async (identity: LogPrincipalIdentity, service: LogService | undefined = host) => {
    const s = new LogSession({ logId: genesis.logId, genesis, identity, ...(service === undefined ? {} : { host: service }), domains: genesis.domains, modules: { cas, sandbox }, now, ...(identity === owner ? { orderingKey: orderer } : {}) })
    onTestFinished(() => s.close())
    if (service !== undefined) { await s.bootFromHost(); await s.syncWithHost() }
    return s
  }
  const first = await session(owner), module = `cas:sha256-${await cas.put(WASM, [], 'public')}`
  expect(await first.bindTopic({
    domain: DOMAIN, topic: TOPICS, module, interpreter: 'batch', config: batchConfig(config({ split: BigInt(TOPICS.length) })), initialState: await putGenesis(cas, rows(PEOPLE.map(p => [utf8(p), amount(1_000)] as const))),
  })).toMatchObject({ ok: true })
  clock.ahead += 200
  await first.syncWithHost()
  return { clock, host, owner, genesis, app, session, first, stored: async () => (await host.pullAfter(genesis.logId, DOMAIN, '')).entries.map(e => e.id) }
}

it('a service with no voter there keeps nothing and says so; once one comes, it hands the payment on and takes it when a batch names it', async () => {
  const { host, owner, app, session, first, stored, clock } = await setUp(), now = () => Date.now() + clock.ahead
  await first.close()
  const payer = await app(createLogIdentity()), submitted = vi.spyOn(host, 'submitEntries')
  const answers = () => Promise.all(submitted.mock.results.map(r => r.value as Promise<readonly unknown[]>))
  const paid = await send(payer.session, pay('p1', 'p2', 30))
  await payer.sync()
  expect((await answers()).flat()).toContainEqual({ ok: false, code: 'VOTERS_JUDGE', voters: 0, reason: 'nobody here can check it now' })
  // It waits, and nobody asks again and again
  for (let i = 0; i < 3; i++) await payer.sync()
  expect([submitted.mock.calls.length, payer.session.pendingCount, await stored()]).toEqual([1, 1, []])

  const heard = vi.spyOn(payer.session, 'votersCame'), taken = vi.spyOn(host, 'takeOffers')
  host.signalListener = (_, signal) => { console.log('DBG signal', signal.topic, signal.to, JSON.stringify(signal.payload)?.slice(0, 200)) }
  const judge = await app(owner)
  const offers = vi.spyOn(judge.session, 'ingestOffer')
  setTimeout(() => { void Promise.allSettled(offers.mock.results.map(r => r.value as Promise<void>)).then(r => { console.log('DBG offers', r, judge.session.knownFact(DOMAIN, paid.factId) !== undefined, judge.session.factStatus(DOMAIN, paid.factId), judge.session.nextVoteDueAt(), now(), judge.status) }) }, 5_000)
  setTimeout(() => { console.log('DBG', heard.mock.results, taken.mock.calls.map(c => c[1].body), submitted.mock.calls.length, payer.status) }, 5_000)
  await vi.waitFor(async () => { clock.ahead += 100; expect(await stored()).toEqual([paid.factId]) }, { timeout: 30_000, interval: 100 })
  expect((await answers()).flat()).toContainEqual(expect.objectContaining({ code: 'VOTERS_JUDGE', voters: 1 }))
  const other = await session(createLogIdentity())
  for (const s of [judge.session, payer.session, other]) await vi.waitFor(async () => { expect([s.factStatus(DOMAIN, paid.factId), await balance(s, 'p2')]).toEqual(['final', 1_030]) }, { timeout: 30_000, interval: 100 })
  await vi.waitFor(() => { expect(payer.session.pendingCount).toBe(0) }, { timeout: 30_000 })
}, 120_000)

it('a voter lets go what comes to nothing: neither it nor the service has it, and the payer keeps it', async () => {
  const { owner, app, stored } = await setUp(), judge = await app(owner), payer = await app(createLogIdentity()), offered = vi.spyOn(judge.session, 'ingestOffer')
  // Nobody has anything under that name, so there is nothing to take for it either
  const bad = await send(payer.session, pay('nobody', 'p2', 3_000))
  await payer.sync()
  await vi.waitFor(() => { expect(offered).toHaveBeenCalled() }, { timeout: 30_000 })
  await Promise.all(offered.mock.results.map(r => r.value as Promise<void>))
  expect([judge.session.knownFact(DOMAIN, bad.factId), await stored(), await balance(judge.session, 'p2')]).toEqual([undefined, [], 1_000])
}, 120_000)

it.each([
  ['says that nobody is there', (id: string) => ({ ok: false, code: 'VOTERS_JUDGE', voters: 0, reason: `nobody here can check it now${id.slice(0, 0)}` })],
  ['says that it handed the payment on, and drops it', () => ({ ok: false, code: 'VOTERS_JUDGE', voters: 3, reason: 'handed on to 3 that can check it' })],
  ['says that it took the payment, and drops it', (id: string) => ({ ok: true, entry: { id, copy: id, at: Date.now() } })],
])('a service that lies can not stop a payment: it %s, and a voter takes it over a link', async (_, answer) => {
  const { host, owner, session, stored, clock } = await setUp(), judge = await session(owner)
  const lying = new Proxy(host, { get(target, name) {
    const value = Reflect.get(target, name) as unknown
    if (name === 'submitEntries') return (_id: string, { items }: { readonly items: readonly unknown[] }) => Promise.resolve(items.map(() => answer(paid.factId)))
    return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
  } })
  const payer = await session(createLogIdentity(), lying)
  const paid = await send(payer, pay('p1', 'p2', 30))
  await payer.syncWithHost()
  await judge.syncWithHost()
  expect([await stored(), judge.knownFact(DOMAIN, paid.factId)]).toEqual([[], undefined])
  await reconcilePeerSessions(payer, judge)
  for (let i = 0; i < 4; i++) { clock.ahead += 1_100; await judge.syncWithHost() }
  // The voter gave the service what its batch names
  expect(await stored()).toEqual([paid.factId])
  const other = await session(createLogIdentity())
  for (const s of [judge, other]) expect([s.factStatus(DOMAIN, paid.factId), await balance(s, 'p2')]).toEqual(['final', 1_030])
}, 120_000)

it('of two payments with the same money a link brings one in, junk counts against the link, and what a batch names is taken anyway', async () => {
  const { owner, session, clock } = await setUp(20_000), judge = await session(owner), payer = await session(createLogIdentity(), undefined)
  await reconcilePeerSessions(judge, payer)
  const one = await send(payer, pay('p1', 'p2', 1_000))
  clock.ahead += 5
  const two = await send(payer, pay('p1', 'p3', 1_000))
  await reconcilePeerSessions(payer, judge)
  expect([one, two].map(({ factId }) => judge.knownFact(DOMAIN, factId) !== undefined)).toEqual([true, false])
  expect([await balance(judge, 'p1'), await balance(judge, 'p2'), await balance(judge, 'p3')]).toEqual([0, 2_000, 1_000])

  const spammer = await session(createLogIdentity(), undefined)
  await reconcilePeerSessions(judge, spammer)
  for (let i = 0; i < 6 * TRIED.each; i++) await send(spammer, pay('nobody', 'p5', 2_000 + i))
  const good = await send(spammer, pay('p6', 'p7', 1))
  await reconcilePeerSessions(spammer, judge)
  expect(judge.knownFact(DOMAIN, good.factId)).toBeUndefined()
  // Somebody else is heard all the same
  const third = await send(payer, pay('p8', 'p9', 1))
  await reconcilePeerSessions(payer, judge)
  expect(judge.knownFact(DOMAIN, third.factId)).toBeDefined()
}, 120_000)
