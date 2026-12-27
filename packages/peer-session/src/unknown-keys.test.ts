// Entries of keys that the log has never seen, where a batch program decides who may do what (docs/BATCH_PROGRAMS.md): whoever judges is a
// voter, never the service. It hands them on, keeps what a batch names, and nothing is lost where it lies.
import { readFileSync } from 'node:fs'
import { utf8 } from '@chronolog/canonical'
import { generateEpochKey } from './log-session-identity.js'
import { QuickJsSandbox } from '@chronolog/materializer'
import { PROTOCOL_ENGINE_MANIFESTS } from '@chronolog/materializer/protocol-artifacts'
import { createWasiProtocolEngine } from '@chronolog/materializer/protocol-wasi'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { afterAll, expect, it, onTestFinished, vi } from 'vitest'
import { config, genesis as rows, pay } from '../../materializer/src/batch-program.test-support.js'
import { journalIn } from './committee-network.fixture.js'
import { admitAs } from './datalog-authority.js'
import { give, held } from './entries.fixture.js'
import { votedOn } from './entry-log.js'
import { TRIED } from './entry-trials.js'
import { SPARED, SparedEntries } from './spared-entries.js'
import { memoryFrameLanePair, PeerFactLink } from './log-peer-facts.js'
import { joinCommittee } from './sequence-member.js'
import { LogApplicationSession } from './log-application.js'
import { batchConfig, bftPolicy, createLog, createLogIdentity, groupEpoch, LogService, LogSession, putGenesis, reconcilePeerSessions, sequencerPolicy, type LogPrincipalIdentity } from './index.js'
import { orderingKeyOf } from './ordering-key.fixture.js'

const TIMES = { windowMs: 1_000, intervalMs: 0 }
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

/** Where an entry may cost 20,000 units, a payment announces a good fifth of that: twice as many as one sender may have tried in vain. */
const JUNK = 10 * TRIED.each

const GROUP = 'a1'.repeat(32), KEY = generateEpochKey()
/** A log whose payments the owner's device orders, or these members together. The service has no part in that. Everybody has 1,000. */
async function setUp({ factFuel = 10_000_000, isPrivate = false, members = [] }: { readonly factFuel?: number; readonly isPrivate?: boolean; readonly members?: readonly LogPrincipalIdentity[] } = {}) {
  const clock = { ahead: 0 }, now = () => Date.now() + clock.ahead, owner = createLogIdentity(), orderer = orderingKeyOf(owner), store = new MemoryBytesStore(), device = new MemoryBytesStore()
  const host = new LogService({ identity: createLogIdentity(), store, now })
  const genesis = await createLog(host, {
    creator: owner, finality: { signers: { roles: ['owner'] }, quietMs: 100, intervalMs: 0 },
    domains: [{ domain: DOMAIN, isDefaultDomain: true, topics: TOPICS, factFuel, finality: members.length === 0 ? sequencerPolicy(orderer.publicKeyHex, TIMES) : bftPolicy([owner, ...members].map(m => orderingKeyOf(m).publicKeyHex), TIMES), ...(isPrivate ? { privacy: { content: { group: GROUP } } } : {}) }],
    initialAuthority: [createLogIdentity(), ...members].flatMap(m => admitAs(m.id, 'writer')), ...(isPrivate ? { initialGroups: [groupEpoch(GROUP, KEY)] } : {}),
  })
  const app = async (identity: LogPrincipalIdentity, service: LogService = host) => {
    const key = orderingKeyOf(identity), own = identity === owner || members.includes(identity) ? { orderingKey: key, signing: await journalIn(new MemoryBytesStore(), key.publicKeyHex, true, genesis.logId) } : {}
    const a = await LogApplicationSession.open({ genesis, identity, store: identity === owner ? device : new MemoryBytesStore(), checkpoints: { publishEvery: 0 }, cas, sandbox, host: service, now, ...own })
    onTestFinished(() => a.close())
    await a.caughtUp()
    return a
  }
  const session = async (identity: LogPrincipalIdentity, service: LogService | null = host) => {
    const s = await LogSession.open({ logId: genesis.logId, genesis, identity, ...(identity === owner ? { store: device } : {}), ...(service === null ? {} : { host: service }), domains: genesis.domains, modules: { cas, sandbox }, now, ...(identity === owner ? { orderingKey: orderer } : {}) })
    onTestFinished(() => s.close())
    if (isPrivate) s.setGroupKey(GROUP, KEY)
    if (service !== null) { await s.bootFromHost(); await s.syncWithHost() }
    return s
  }
  const first = await session(owner), module = `cas:sha256-${await cas.put(WASM, [], 'public')}`
  expect(await first.bindTopic({
    domain: DOMAIN, topic: TOPICS, module, interpreter: 'batch', config: batchConfig(config({ split: BigInt(TOPICS.length) })), initialState: await putGenesis(cas, rows(PEOPLE.map(p => [utf8(p), amount(1_000)] as const))),
  })).toMatchObject({ ok: true })
  clock.ahead += 200
  await first.syncWithHost()
  // The owner goes on with the same device: a key votes on one alone
  await first.close()
  return { clock, host, owner, genesis, app, session, stored: async () => (await host.pullAfter(genesis.logId, DOMAIN, '')).entries.map(e => e.id) }
}

it('a service with no voter there keeps nothing and says so; once one comes, it hands the payment on and takes it when a batch names it', async () => {
  const { host, owner, app, session, stored, clock } = await setUp()
  const payer = await app(createLogIdentity()), submitted = vi.spyOn(host, 'submitEntries')
  const answers = () => Promise.all(submitted.mock.results.map(r => r.value as Promise<readonly unknown[]>))
  const paid = await send(payer.session, pay('p1', 'p2', 30))
  await payer.sync()
  expect((await answers()).flat()).toContainEqual({ ok: false, code: 'VOTERS_JUDGE', voters: 0, reason: 'nobody here can check it now' })
  // It waits, and nobody asks again and again
  for (let i = 0; i < 3; i++) await payer.sync()
  expect([submitted.mock.calls.length, payer.session.pendingCount, await stored()]).toEqual([1, 1, []])

  const judge = await app(owner)
  await vi.waitFor(async () => { clock.ahead += 100; expect(await stored()).toEqual([paid.factId]) }, { timeout: 30_000, interval: 100 })
  expect((await answers()).flat()).toContainEqual(expect.objectContaining({ code: 'VOTERS_JUDGE', voters: 1 }))
  const other = await session(createLogIdentity())
  for (const s of [judge.session, payer.session, other]) await vi.waitFor(async () => { expect([s.factStatus(DOMAIN, paid.factId), await balance(s, 'p2')]).toEqual(['final', 1_030]) }, { timeout: 30_000, interval: 100 })
  await vi.waitFor(() => { expect(payer.session.pendingCount).toBe(0) }, { timeout: 30_000 })
  // Then it is quiet: no sync brings on the next
  const pulled = vi.spyOn(host, 'pullAfter')
  await new Promise(resolve => setTimeout(resolve, 2_000))
  expect(pulled.mock.calls.length).toBeLessThan(20)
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
  const { owner, session, clock } = await setUp({ factFuel: 20_000 }), judge = await session(owner), payer = await session(createLogIdentity(), null)
  await reconcilePeerSessions(judge, payer)
  const one = await send(payer, pay('p1', 'p2', 1_000))
  clock.ahead += 5
  const two = await send(payer, pay('p1', 'p3', 1_000))
  await reconcilePeerSessions(payer, judge)
  expect([one, two].map(({ factId }) => judge.knownFact(DOMAIN, factId) !== undefined)).toEqual([true, false])
  expect([await balance(judge, 'p1'), await balance(judge, 'p2'), await balance(judge, 'p3')]).toEqual([0, 2_000, 1_000])

  const spammer = await session(createLogIdentity(), null)
  await reconcilePeerSessions(judge, spammer)
  const good: string[] = []
  for (let i = 0; i < JUNK; i++) {
    await send(spammer, pay('nobody', 'p5', 2_000 + i))
    if (i % 8 === 0) good.push((await send(spammer, pay('p6', 'p7', 1))).factId)
  }
  await reconcilePeerSessions(spammer, judge)
  expect(good.filter(id => judge.knownFact(DOMAIN, id) !== undefined).length).toBeLessThan(good.length)
  // Somebody else is heard all the same
  const third = await send(payer, pay('p8', 'p9', 1))
  await reconcilePeerSessions(payer, judge)
  expect(judge.knownFact(DOMAIN, third.factId)).toBeDefined()
}, 120_000)

it('what a batch names is taken by a device that had let it go: there somebody else had spent the money first', async () => {
  const { owner, session, clock } = await setUp(), judge = await session(owner), other = await session(createLogIdentity(), null), [ann, ben] = [await session(createLogIdentity(), null), await session(createLogIdentity(), null)]
  for (const s of [other, ann, ben]) await reconcilePeerSessions(judge, s)
  const one = await send(ann, pay('p1', 'p2', 1_000)), two = await send(ben, pay('p1', 'p3', 1_000))
  await reconcilePeerSessions(ben, other)
  await reconcilePeerSessions(ann, other)
  expect([one, two].map(({ factId }) => other.knownFact(DOMAIN, factId) !== undefined)).toEqual([false, true])
  await reconcilePeerSessions(ann, judge)
  for (let i = 0; i < 3; i++) { clock.ahead += 1_100; await judge.syncWithHost() }
  // The batch comes with the entry it names, or the link is asked for it
  for (let i = 0; i < 2; i++) await reconcilePeerSessions(judge, other)
  for (const s of [judge, other]) expect([s.factStatus(DOMAIN, one.factId), await balance(s, 'p1'), await balance(s, 'p2'), await balance(s, 'p3')]).toEqual(['final', 0, 2_000, 1_000])
}, 120_000)

it('somebody who hands in junk is handed on no more for a while, and everybody else is', async () => {
  const { owner, app, host, genesis, session, stored } = await setUp({ factFuel: 20_000 }), judge = await app(owner), offered = vi.spyOn(judge.session, 'ingestOffer')
  const junk = await session(createLogIdentity(), null), payer = await session(createLogIdentity(), null)
  for (const s of [junk, payer]) await reconcilePeerSessions(judge.session, s)
  const handIn = async (from: LogSession, id: string, caller: string) => {
    const { entry, keys } = held(from, DOMAIN, id)!
    return (await host.submitEntries(genesis.logId, { domain: DOMAIN, items: [{ entry, keys }] }, caller))[0]!
  }
  const voters: unknown[] = []
  for (let i = 0; i < JUNK && voters.at(-1) !== 0; i++) {
    const answer = await handIn(junk, (await send(junk, pay('nobody', 'p5', 2_000 + i))).factId, 'one place')
    voters.push(!answer.ok && answer.code === 'VOTERS_JUDGE' ? answer.voters : answer)
    await vi.waitFor(() => { expect(offered.mock.calls.length).toBeGreaterThanOrEqual(voters.filter(v => v === 1).length) }, { timeout: 30_000 })
    await Promise.all(offered.mock.results.map(r => r.value as Promise<void>))
  }
  // It had some of them tried
  expect([voters.length > TRIED.each / 2, voters.at(-1)]).toEqual([true, 0])
  expect(await stored()).toEqual([])
  const paid = await send(payer, pay('p6', 'p7', 1))
  expect(await handIn(payer, paid.factId, 'another')).toMatchObject({ code: 'VOTERS_JUDGE', voters: 1 })
  await vi.waitFor(async () => { expect(await stored()).toEqual([paid.factId]) }, { timeout: 30_000, interval: 100 })
}, 120_000)

it('in a private domain nobody is tried: whoever reads it and may not write there brings nothing in, by the service or a link', async () => {
  const { owner, session, host, genesis } = await setUp({ isPrivate: true }), judge = await session(owner), author = createLogIdentity(), reader = await session(author, null)
  await reconcilePeerSessions(judge, reader)
  await give(reader, 'authority', judge.heldEntries('authority')!)
  const { factId } = await send(reader, pay('p1', 'p2', 30)), entry = held(reader, DOMAIN, factId)!
  expect(await host.submitEntries(genesis.logId, { domain: DOMAIN, items: [entry] })).toEqual([expect.objectContaining({ ok: false, code: 'UNAUTHORIZED' })])
  await give(judge, DOMAIN, [entry])
  await judge.syncWithHost()
  expect([judge.knownFact(DOMAIN, factId), await balance(judge, 'p2')]).toEqual([undefined, 1_000])
}, 120_000)

it('a member that names junk in its batch gets no more of it in than one sender may, and what another member names is looked at all the same', async () => {
  const members = [1, 2, 3].map(() => createLogIdentity()), { owner, session, clock } = await setUp({ factFuel: 20_000, members })
  const judge = await session(owner), other = await session(members[0]!), junk = await session(createLogIdentity(), null), payer = await session(createLogIdentity(), null)
  for (const s of [junk, payer]) await reconcilePeerSessions(judge, s)
  const ids: string[] = [], known = (some: readonly string[]) => some.filter(id => judge.knownFact(DOMAIN, id) !== undefined)
  for (let i = 0; i < JUNK; i++) ids.push((await send(junk, pay('nobody', 'p5', 2_000 + i))).factId)
  const last = (await send(junk, pay('nobody', 'p6', 5_000))).factId
  // A batch that is in order but for what it names
  await send(payer, pay('p1', 'p2', 30))
  for (const s of [other, judge]) await reconcilePeerSessions(payer, s)
  // Payments go by an authority that is final around their time
  clock.ahead += 200
  for (const s of [judge, other]) await s.syncWithHost()
  const side = await judge.sequenceHost(DOMAIN), batch = (await other.sequenceHost(DOMAIN)).propose(side.chain())
  if (batch === null || batch === 'app-state') throw new Error('no batch')
  const naming = (some: readonly string[], by: string) => side.validate({ ...batch, ids: some }, side.chain(), false, by)
  expect(naming(ids, orderingKeyOf(members[1]!).publicKeyHex)).toBe('wait')
  await reconcilePeerSessions(junk, judge)
  const first = known(ids).length
  expect(first).toBeGreaterThan(0)
  expect(first).toBeLessThan(JUNK / 2 + 1)
  expect(naming([last], orderingKeyOf(members[2]!).publicKeyHex)).toBe('wait')
  await reconcilePeerSessions(junk, judge)
  expect([known(ids).length, known([last])]).toEqual([first, [last]])
  // It votes for none of it, and nothing of it counts
  expect(await balance(judge, 'p5')).toBe(1_000)
}, 180_000)

it('four who order together: two payments with the same money come in at two of them, and everybody counts the same one', async () => {
  const engine = await createWasiProtocolEngine({ bytes: readFileSync(new URL('../../materializer/wasm/engine.wasm', import.meta.url)), manifest: PROTOCOL_ENGINE_MANIFESTS.bft })
  const members = [1, 2, 3].map(() => createLogIdentity()), { owner, app, session, stored } = await setUp({ members }), apps = [await app(owner)]
  for (const m of members) apps.push(await app(m))
  const reads = (a: LogApplicationSession) => (domain: string) => a.session.peerDomain(domain) !== undefined
  for (const [i, a] of apps.entries()) for (const b of apps.slice(i + 1)) {
    const [left, right] = memoryFrameLanePair(), stop = new AbortController(), first = a.publicKeyHex < b.publicKeyHex
    onTestFinished(() => { stop.abort() })
    for (const [me, link] of [
      [a.session, new PeerFactLink({ session: a.session, lane: left, peerMayRead: reads(b), selfReads: reads(a), initiator: first, signal: stop.signal, peer: b.id })],
      [b.session, new PeerFactLink({ session: b.session, lane: right, peerMayRead: reads(a), selfReads: reads(b), initiator: !first, signal: stop.signal, peer: a.id })],
    ] as const) {
      link.start()
      onTestFinished(me.onPeerFacts(({ domain, copies, from }) => { const on = votedOn(domain); if (from !== link) { if (on === null) link.push(domain, copies); else link.pushVotes(on, copies) } }))
    }
  }
  for (const a of apps) { const member = await joinCommittee(a.session, { domain: DOMAIN, engine }); onTestFinished(() => member.close()) }
  const [ann, ben] = [await session(createLogIdentity(), null), await session(createLogIdentity(), null)]
  for (const s of [ann, ben]) await reconcilePeerSessions(apps[0]!.session, s)
  const one = await send(ann, pay('p1', 'p2', 1_000)), two = await send(ben, pay('p1', 'p3', 1_000))
  await Promise.all([reconcilePeerSessions(ann, apps[1]!.session), reconcilePeerSessions(ben, apps[2]!.session)])
  await vi.waitFor(() => { for (const a of apps) expect([one, two].map(({ factId }) => a.session.factStatus(DOMAIN, factId))).toContain('final') }, { timeout: 60_000, interval: 100 })
  await vi.waitFor(async () => { expect((await stored()).length).toBeGreaterThan(0) }, { timeout: 30_000, interval: 100 })
  const cold = await session(createLogIdentity()), sums = await Promise.all([...apps.map(a => a.session), cold].map(async s => [await balance(s, 'p1'), await balance(s, 'p2'), await balance(s, 'p3')]))
  expect(new Set(sums.map(String)).size).toBe(1)
  expect([[0, 2_000, 1_000], [0, 1_000, 2_000]]).toContainEqual(sums[0])
}, 180_000)

it('the junk of a member is kept up to a bound, by the service and by a voter alike, and what comes to something gets in past it', async () => {
  const member = createLogIdentity(), { host, owner, session, stored } = await setUp({ members: [member] }), ids: string[] = []
  const judge = await session(owner), own = await session(member), linked = await session(member, null), submitted = vi.spyOn(host, 'submitEntries')
  const answers = async () => (await Promise.all(submitted.mock.results.map(r => r.value as Promise<readonly { readonly ok: boolean }[]>))).flat()
  for (let i = 0; i < SPARED.entries + 20; i++) ids.push((await send(own, pay('nobody', 'p5', 2_000 + i))).factId)
  // The service runs nothing. Of what nobody named it keeps so many, and asks those who vote about the others
  await own.syncWithHost()
  expect((await stored()).length).toBe(SPARED.entries)
  expect((await answers()).filter(a => !a.ok)[0]).toMatchObject({ code: 'VOTERS_JUDGE' })
  await judge.syncWithHost()
  await vi.waitFor(async () => { expect(await balance(judge, 'p5')).toBe(1_000) }, { timeout: 30_000 })
  const known = () => ids.filter(id => judge.knownFact(DOMAIN, id) !== undefined).length
  expect(known()).toBe(SPARED.entries)
  // By a link nothing more of it comes in either, and a payment that is covered does
  await reconcilePeerSessions(own, linked)
  for (let i = 0; i < 5; i++) ids.push((await send(linked, pay('nobody', 'p6', 2_000 + i))).factId)
  const good = await send(linked, pay('p1', 'p2', 30))
  await reconcilePeerSessions(linked, judge)
  expect([known(), judge.knownFact(DOMAIN, good.factId) !== undefined, await balance(judge, 'p2')]).toEqual([SPARED.entries, true, 1_030])
}, 180_000)

it('what a member may send in vain is counted by the dates of the entries, and what came of something does not count', () => {
  const spared = new SparedEntries(), day = SPARED.spanMs
  for (let i = 0; i < SPARED.entries; i++) spared.note('d', 'ann', day + i, `a${i}`)
  expect([spared.spent('d', 'ann', day), spared.spent('d', 'ann', 2 * day), spared.spent('d', 'ben', day), spared.spent('e', 'ann', day)]).toEqual([true, false, false, false])
  // Not known yet: only for whoever can ask again
  expect([spared.spent('d', 'ann', day, () => undefined), spared.spent('d', 'ann', day, () => undefined, true)]).toEqual([true, false])
  expect(spared.spent('d', 'ann', day, id => id === 'a0')).toBe(false)
  spared.note('d', 'ann', day, 'more')
  expect(spared.spent('d', 'ann', day)).toBe(true)
  spared.came('d', ['more', 'unknown'])
  expect(spared.spent('d', 'ann', day)).toBe(false)
})
