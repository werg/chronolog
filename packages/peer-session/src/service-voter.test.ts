/** What a service that votes does once its store, or its word, may have been lost (docs/FINALITY.md "A voter that lost its votes"). */
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, type BytesStore } from '@chronolog/records'
import { expect, it, onTestFinished } from 'vitest'
import { AUTHORITY_DOMAIN, LogApplicationSession, LogService, LogSession, createLog, createLogIdentity, notaryPolicy, signHostRequest } from './index.js'
import { votesDomain } from './entry-log.js'
import { LOG_SERVICE_METHODS, type LogServiceApi } from './log-session.js'
import { follows, votesBy } from './votes.fixture.js'

const SLACK = 1_000

/** A page whose service closes it, and a device of its owner that holds all of it. `use` puts another service behind the same address. */
async function page(options: { readonly store?: BytesStore; readonly voteStore?: BytesStore } = {}) {
  const clock = { t: 1_800_000_000_000 }, now = () => clock.t, identity = createLogIdentity(), owner = createLogIdentity(), passkey = createLogIdentity()
  const service = (given: typeof options = {}) => new LogService({ identity, now, autoVote: false, ...given })
  let current = service(options)
  const host = { ...Object.fromEntries(LOG_SERVICE_METHODS.map(m => [m, (...args: unknown[]) => (current[m] as (...a: unknown[]) => unknown).apply(current, args)])), address: current.address } as unknown as LogServiceApi
  const genesis = await createLog(current, {
    creator: owner, createdAtMs: clock.t, finality: notaryPolicy(identity.id, { quietMs: SLACK, intervalMs: 0 }), signers: { proofs: { [passkey.id]: 'passkey' } },
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['t'] }],
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), setup = new LogSession({ logId: genesis.logId, identity: owner, host: current, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const root = await cas.put(utf8('export default { reduce(s) { return { ok: true, state: (s || 0) + 1 } }, query(s) { return s } }'), [], 'public')
  await setup.publishContent([root])
  await setup.bindTopic({ domain: 'app', topic: 't', module: `cas:sha256-${root}`, initialState: 0 })
  await setup.close()
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
  onTestFinished(() => app.close())
  const write = async () => { clock.t += 5; const { id } = await app.write('t', 'add', null); await app.sync(); return id }
  /** The service votes, the window passes, and it votes again. */
  const pass = async () => {
    const given = [...await current.vote(genesis.logId)]
    clock.t += SLACK + 1
    given.push(...await current.vote(genesis.logId))
    await app.sync()
    return given
  }
  const status = (id: string) => app.session.factStatus('app', id)
  const votes = (key = identity.publicKeyHex) => votesBy(app.session, 'app', key)
  return { clock, identity, owner, passkey, genesis, app, service, write, pass, status, votes, use: (next: LogService) => { current = next }, remove: () => current.deleteLog(signHostRequest({ to: current.address, action: 'delete_log', logId: genesis.logId, body: {}, issuedAtMs: now(), signer: owner })) }
}

it('a log that came back complete goes on under the same key, as the notes kept elsewhere show', async () => {
  const voteStore = new MemoryBytesStore(), p = await page({ voteStore }), first = await p.write()
  await p.pass()
  expect(p.status(first)).toBe('final')
  p.use(p.service({ voteStore }))
  await p.app.addHost()
  expect(p.app.status.hostMissing).toBe(false)
  const next = await p.write()
  expect((await p.pass()).length).toBeGreaterThan(0)
  await p.pass()
  expect(p.status(next)).toBe('final')
  expect([follows(p.votes()), p.app.session.finality('app').forks, p.app.signersWaiting()]).toEqual([true, [], []])
})

it('one that deleted the log and gets it back complete goes on too, by the notes beside it', async () => {
  const p = await page(), first = await p.write()
  await p.pass()
  await p.remove()
  await p.app.addHost()
  expect(p.app.status.hostMissing).toBe(false)
  const next = await p.write()
  for (let i = 0; i < 2; i++) await p.pass()
  expect([p.status(first), p.status(next), follows(p.votes())]).toEqual(['final', 'final', true])
})

it('one that lost its votes signs no other, asks for a key in its place, and that key votes once the owner said yes', async () => {
  const p = await page()
  await p.write()
  await p.pass()
  const before = p.votes().map(v => v.id)
  p.use(p.service())
  await p.app.addHost()
  expect(p.app.status.hostMissing).toBe(false)
  await p.write()
  expect(await p.pass()).toEqual([])
  // The owner's device said yes by itself
  for (const { ask, by, yes, changes } of p.app.signersWaiting()) {
    expect({ by, yes, changes }).toMatchObject({ by: p.identity.id, yes: [p.owner.id], changes: [{ service: p.identity.id }] })
    await p.app.answerSigners(ask, { with: [p.passkey] })
  }
  await p.app.sync()
  const { step, lists } = p.app.whoSigns(), [next] = Object.keys(lists.get('closings')!.signers)
  expect([step.number, next === p.identity.id, p.app.signersWaiting()]).toEqual([1, false, []])
  // Nothing is closed for a window: whoever holds more of the log brings it
  expect((await p.pass()).length).toBeGreaterThan(0)
  for (let i = 0; i < 2; i++) await p.pass()
  expect(p.votes().map(v => v.id)).toEqual(before)
  const its = p.app.session.votesOn('app').filter(v => bytesToHex(v.head.by) === next)
  expect(its.length).toBeGreaterThan(0)
  expect(follows(its)).toBe(true)
  expect(p.app.session.finality('app').forks).toEqual([])
})

it('a vote that was written down and did not get into the store goes out first, as it was', async () => {
  const store = new MemoryBytesStore(), voteStore = new MemoryBytesStore()
  let fails = false
  const flaky = new Proxy(store, { get(target, name) {
    const value = Reflect.get(target, name) as unknown
    if (typeof value !== 'function') return value
    const call = (...args: unknown[]) => (value as (...a: unknown[]) => unknown).apply(target, args)
    return name !== 'conditionalBatch' ? call : async (...args: unknown[]) => { if (fails) { fails = false; throw new Error('STORE_DOWN') } return call(...args) }
  } })
  const p = await page({ store: flaky, voteStore }), written = await p.write()
  fails = true
  await expect(p.pass()).rejects.toThrow('STORE_DOWN')
  p.use(p.service({ store: flaky, voteStore }))
  for (let i = 0; i < 2; i++) await p.pass()
  expect([p.status(written), follows(p.votes()), p.app.signersWaiting()]).toEqual(['final', true, []])
})

it('a store set back behind what it signed is noticed by the notes, and by an old vote that turns up', async () => {
  for (const elsewhere of [true, false]) {
    const store = new MemoryBytesStore(), voteStore = elsewhere ? { voteStore: new MemoryBytesStore() } : {}, p = await page({ store, ...voteStore })
    await p.write()
    await p.pass()
    const old = new MemoryBytesStore()
    for (const { key, value } of await store.entries()) await old.put(key, value)
    await p.write()
    await p.pass()
    const lost = p.votes().at(-1)!, service = p.service({ store: old, ...voteStore })
    p.use(service)
    if (!elsewhere) await service.submitEntries(p.genesis.logId, { domain: votesDomain('app'), items: p.app.session.peerVotes('app', [lost.copy]).map(entry => ({ entry, keys: [] })) })
    expect(await service.vote(p.genesis.logId)).toEqual([])
    await p.app.sync()
    expect([p.app.signersWaiting().length + p.app.whoSigns().step.number, p.app.session.finality('app').forks, p.app.session.finality(AUTHORITY_DOMAIN).forks]).toEqual([1, [], []])
  }
})

it('whoever dates ahead waits for that date alone: what came with it is final as soon as ever', async () => {
  const p = await page(), plain = await p.write()
  const ahead = [3_000, 30_000].map(async ms => { const { id } = await p.app.write('t', 'add', null, { authorTimeMs: p.clock.t + ms }); return id })
  const [soon, late] = await Promise.all(ahead)
  await p.app.sync()
  await p.pass()
  expect([plain, soon!, late!].map(p.status)).toEqual(['final', 'provisional', 'provisional'])
  p.clock.t += 3_000
  await p.pass()
  expect([soon!, late!].map(p.status)).toEqual(['final', 'provisional'])
  p.clock.t += 30_000
  for (let i = 0; i < 2; i++) await p.pass()
  expect(p.status(late!)).toBe('final')
  expect(p.votes().length).toBeLessThanOrEqual(8)
})
