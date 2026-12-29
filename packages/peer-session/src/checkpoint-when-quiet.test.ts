import { perfCounters, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it, vi } from 'vitest'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { connectLogApplication, serveLogApplication } from './log-owner.js'
import { stateRootOf } from './domain-tree.js'
import { notaryPolicy } from './log-anchors.js'
import { CHECKPOINT_RENEW_MS, DEFAULT_CHECKPOINT_QUIET_MS, LogApplicationSession } from './log-application.js'
import { LogSession, admitPrincipal, createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { createInProcessSandbox } from '@chronolog/materializer'

/** A page has something small to start from as soon as it is quiet, however little is on it. */

const SLACK = 1_000
const LIST = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
const reduces = () => perfCounters()['vm.reduce'] ?? 0

async function page(programs: Readonly<Record<string, string>> = { notes: LIST }) {
  const clock = { t: Date.now() }, now = () => clock.t, owner = createLogIdentity(), second = createLogIdentity(), writer = createLogIdentity()
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(host, { creator: owner, createdAtMs: clock.t, signers: { roots: { keys: [owner.id, second.id], quorum: 'any' } }, finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK, intervalMs: 0 }) })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: second.publicKeyHex, role: 'admin' })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
  await setup.bootFromHost()
  for (const [topic, source] of Object.entries(programs)) expect((await setup.bindTopic({ topic, module: `cas:sha256-${await cas.put(utf8(source), [], 'public')}`, initialState: null })).ok).toBe(true)
  // Behind the bindings, which come one after another
  clock.t += 100
  const open = (identity = createLogIdentity()) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), now, syncIntervalMs: 0 })
  const settle = async (...apps: LogApplicationSession[]) => {
    for (const app of apps) await app.sync()
    // The service notes what came, and closes past it later
    await host.vote()
    clock.t += SLACK + 10
    await host.vote()
    for (const app of apps) await app.sync()
  }
  const published = async () => Promise.all([AUTHORITY_DOMAIN, '/'].map(async domain => (await host.getLatestCheckpoint(genesis.logId, domain))?.throughMs))
  return { clock, host, genesis, owner, second, writer, open, settle, published }
}

it('a few entries are published once nothing more settles, and a new device folds and checks none of them', async () => {
  const { clock, open, owner, writer, settle, published } = await page()
  const a = await open(owner), w = await open(writer)
  for (let i = 0; i < 3; i++) await w.write('notes', 'add', i)
  await settle(w, a)
  expect(await published()).toEqual([undefined, undefined])
  // Something settles before it was quiet: it waits anew
  clock.t += DEFAULT_CHECKPOINT_QUIET_MS - 2 * SLACK
  await w.write('notes', 'add', 3)
  await settle(w, a)
  clock.t += SLACK
  await a.sync()
  expect(await published()).toEqual([undefined, undefined])
  clock.t += 2 * DEFAULT_CHECKPOINT_QUIET_MS
  await w.sync()
  expect(await published()).toEqual([undefined, undefined])
  await a.sync()
  const first = await published()
  expect(first.every(cut => cut !== undefined)).toBe(true)

  const reduced = reduces(), n = await open()
  await n.caughtUp()
  expect(await n.query('notes', null)).toEqual([0, 1, 2, 3])
  expect(reduces() - reduced).toBe(0)
  expect(n.session.checkpointBaseOf('/')?.entryCount).toBe(4)
  expect(n.session.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeDefined()
  // Quiet stays quiet
  for (let i = 0; i < 4; i++) { clock.t += DEFAULT_CHECKPOINT_QUIET_MS; await a.sync() }
  expect(await published()).toEqual(first)
  // Nothing under a root changes by time alone
  const root = async () => (await a.session.exportCheckpoint('/'))!.base.stateRoot, before = await root()
  clock.t += 100 * 86_400_000
  await settle(a)
  expect(await root()).toBe(before)
  for (const app of [a, w, n]) await app.close()
}, 120_000)

it('administrators take turns: one publishes, and another when that one does not', async () => {
  const { clock, open, owner, second, settle, host } = await page()
  const publish = vi.spyOn(host, 'publishCheckpoint'), [early, late] = [owner, second].sort((x, y) => x.id < y.id ? -1 : 1) as [typeof owner, typeof owner]
  const a = await open(early), b = await open(late)
  await a.write('notes', 'add', 0)
  await settle(a, b)
  clock.t += DEFAULT_CHECKPOINT_QUIET_MS
  await b.sync()
  expect(publish).not.toHaveBeenCalled()
  await a.sync()
  expect(publish).toHaveBeenCalledTimes(2)
  clock.t += 3 * DEFAULT_CHECKPOINT_QUIET_MS
  await b.sync()
  expect(publish).toHaveBeenCalledTimes(2)
  await a.write('notes', 'add', 1)
  await settle(a, b)
  await a.close()
  // A page that was published lately waits
  clock.t += 2 * DEFAULT_CHECKPOINT_QUIET_MS
  await b.sync()
  expect(publish).toHaveBeenCalledTimes(2)
  clock.t += CHECKPOINT_RENEW_MS
  await b.sync()
  expect(publish.mock.calls.length).toBeGreaterThan(2)
  await b.close()
}, 120_000)

it('an invitation waits for no quiet', async () => {
  const { open, owner, settle, published } = await page()
  const a = await open(owner)
  await a.write('notes', 'add', 0)
  await settle(a)
  await a.sync()
  expect((await published())[1]).toBeUndefined()
  await a.createInvite({ role: 'writer' })
  await a.sync()
  expect((await published())[1]).toBeDefined()
  await a.close()
}, 120_000)

/** 30 notes in one map, about 30 KB, and a query for some of them. */
const NOTES = `export default {
  reduce(state, tx) { const notes = { ...state?.notes }; for (let i = 0; i < 30; i++) notes['n' + i] = ('note ' + i + ' ' + tx.payload + ' ').repeat(70); return { ok: true, state: { notes } } },
  query(state, input) { if (input.bad) throw new Error('BAD'); return Object.keys(state.notes).filter(key => input.of.includes(key)).map(key => state.notes[key].slice(0, 12)) },
}`

it.each([['names what a page asks', [{ topic: 'other', input: { of: ['n7'] } }], true], ['names nothing that helps', [{ topic: 'none', input: null }, { topic: 'wanted', input: { bad: true } }], false]] as const)('a list that %s', async (_, firstQueries, helps) => {
  // Together far more than goes along with a checkpoint. By itself it takes others along than `other`
  const topics = ['wanted', 'small', 'found', 'rare', 'big', 'other', 'asked']
  const { clock, host, owner, genesis, settle } = await page(Object.fromEntries(topics.map(topic => [topic, NOTES])))
  const open = (identity = createLogIdentity()) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), now: () => clock.t, syncIntervalMs: 0, prefetch: false, residentTopics: [], topicAffinity: { mode: 'focused', always: [] }, firstQueries })
  const a = await open(owner)
  for (const topic of topics) {
    clock.t += 1
    expect(await (await a.write(topic, 'add', topic)).materialized()).toMatchObject({ outcome: 'accepted' })
  }
  await settle(a)
  const bundle = (await a.session.exportCheckpoint('/', { firstQueries }))!
  expect(bundle.count).toBe(7)
  expect(bundle.picture).toEqual(helps ? {
    format: 'chronolog-picture/v1', logId: genesis.logId, domain: '/', root: bundle.base.stateRoot, throughMs: bundle.base.throughMs, without: [],
    answers: [{ topic: 'other', input: { of: ['n7'] }, program: expect.stringMatching(/^[0-9a-f]{64}$/u) as string, value: ['note 7 other'], lastOpId: expect.stringMatching(/^[0-9a-f]{64}$/u) as string }],
  } : null)
  expect(bundle.gaps).toEqual(helps ? [] : [{ topic: 'wanted', code: 'QUERY_FAILED' }])
  await a.publishCheckpoint('/')
  const content = vi.spyOn(host, 'getContent'), n = await open()
  await n.caughtUp()
  content.mockClear()
  expect(await n.query('other', { of: ['n7'] })).toEqual(['note 7 other'])
  // Told the same either way, and with the right list it had to ask nobody
  expect(content.mock.calls.length > 0).toBe(!helps)
  for (const app of [a, n]) await app.close()
}, 120_000)

it('publishing loads no topic that nobody looked at, and whoever starts from it has the same state', async () => {
  // Each entry holds a list, so it lies in a part of its own
  const BIG = "export default { reduce(state, tx) { return { ok: true, state: Object.fromEntries(Array.from({ length: 400 }, (_, i) => ['row ' + i, { text: String(i).repeat(600), tags: [tx.payload] }])) } }, query(state) { return state } }"
  const { host, open, owner, second, settle } = await page({ notes: LIST, big: BIG })
  const a = await open(owner)
  await a.write('big', 'fill', 'first')
  await settle(a)
  await a.publishCheckpoint('/')

  const b = await open(second)
  await b.caughtUp()
  await b.write('notes', 'add', 'from b')
  await settle(b)
  await settle(b)
  const asked = vi.spyOn(host, 'getContent')
  expect(await b.publishCheckpoint('/')).toHaveLength(1)
  expect(asked).not.toHaveBeenCalled()
  expect(b.session.getEngine().rows().states.raw('big')).toMatchObject({ resident: false })
  await settle(a)

  const n = await open()
  await n.caughtUp()
  expect(n.session.checkpointBaseOf('/')?.entryCount).toBe(2)
  expect(await n.query('notes', null)).toEqual(['from b'])
  expect(await n.query('big', null)).toEqual(await a.query('big', null))
  expect(stateRootOf(n.session.getEngine())).toBe(stateRootOf(a.session.getEngine()))
  for (const app of [a, b, n]) await app.close()
}, 120_000)

/** Each entry holds a list, so it lies in a part of its own, which a device need not have. */
const PARTS = "export default { reduce(state, tx) { return { ok: true, state: Object.fromEntries(Array.from({ length: 400 }, (_, i) => ['row ' + i, { text: String(i).repeat(600), tags: [tx.payload] }])) } }, query(state) { return state } }"

it('a page served by a worker reads a device that does not have every topic yet', async context => {
  const { open, owner, second, settle } = await page({ notes: LIST, big: PARTS })
  const a = await open(owner)
  await a.write('big', 'fill', 'first')
  await a.write('notes', 'add', 'x')
  await settle(a)
  await a.publishCheckpoint('/')
  const b = await open(second)
  context.onTestFinished(async () => { for (const app of [a, b]) await app.close() })
  await b.caughtUp()
  expect(b.session.getEngine().rows().states.raw('big')).toMatchObject({ resident: false })

  const channel = new MessageChannel(), stop = serveLogApplication(b, channel.port1)
  const remote = await connectLogApplication(channel.port2)
  context.onTestFinished(() => { remote.close(); stop(); channel.port1.close(); channel.port2.close() })
  expect(remote.topic('notes')).toEqual(['x'])
  expect(() => remote.topic('big')).toThrow('TOPIC_NOT_RESIDENT:big')

  const view = await remote.readView()
  expect(view.topic('notes')).toEqual(['x'])
  expect(() => view.topic('big')).toThrow('TOPIC_NOT_RESIDENT:big')
  const branch = await remote.branch(), branched = await branch.readView()
  expect(branched.topic('notes')).toEqual(['x'])
  expect(() => branched.topic('big')).toThrow('TOPIC_NOT_RESIDENT:big')
  await branch.close()
  // A query loads it
  expect(await view.query('big', null)).toEqual(await a.query('big', null))

  await (await remote.write('big', 'fill', 'second')).materialized()
  await expect.poll(() => (remote.topic('big') as Record<string, { tags: string[] }>)['row 0']!.tags).toEqual(['second'])

  // What a change leaves out, the page forgets: it does not go on showing what was there before
  const engine = b.session.getEngine('big'), read = engine.getTopicState.bind(engine)
  const away = vi.spyOn(engine, 'getTopicState').mockImplementation(name => { if (name === 'big') throw new Error('TOPIC_NOT_RESIDENT:big'); return read(name) })
  context.onTestFinished(() => away.mockRestore())
  await (await remote.write('big', 'fill', 'third')).materialized()
  await expect.poll(() => { try { remote.topic('big'); return 'shows a value' } catch (error) { return (error as Error).message } }).toBe('TOPIC_NOT_RESIDENT:big')
}, 120_000)
