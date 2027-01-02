// An entry that names content nobody gives must not stop a log for good: no batch takes it in until enough
// members hold what it names.
import { readFile } from 'node:fs/promises'
import { bytesToHex, utf8, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { PROTOCOL_ENGINE_MANIFESTS } from '@chronolog/materializer/protocol-artifacts'
import { createWasiProtocolEngine } from '@chronolog/materializer/protocol-wasi'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, onTestFinished, vi } from 'vitest'
import { journalIn } from './committee-network.fixture.js'
import { createAuthorityEntry, signHostRequest } from './authority-fold.js'
import { DeclaredContent } from './declared-content.js'
import { handIn, give, written } from './entries.fixture.js'
import { votedOn } from './entry-log.js'
import { LogApplicationSession } from './log-application.js'
import { SessionContent } from './log-session-content.js'
import { memoryFrameLanePair, PeerFactLink } from './log-peer-facts.js'
import { buildLogGenesis, createLog, createLogIdentity, LogSession } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { finalTexts, LIST as PROGRAM } from './ordered-log.fixture.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { said } from './votes.fixture.js'
import { joinCommittee, type CommitteeMember } from './sequence-member.js'
import { bftPolicy } from './settled-sequence.js'
import { admitAs } from './authority-page.fixture.js'

const LIST = `export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state } }`

/** Four members of a committee, all linked, and a device that holds no seat. */
async function committee() {
  const engine = await createWasiProtocolEngine({ bytes: await readFile(new URL('../../materializer/wasm/engine.wasm', import.meta.url)), manifest: PROTOCOL_ENGINE_MANIFESTS.bft })
  const ids = Array.from({ length: 4 }, () => createLogIdentity()), host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(host, {
    creator: ids[0]!, finality: { signers: { holders: ['govern'] }, quietMs: 200, intervalMs: 0 },
    settings: { '/': { order: bftPolicy(ids.map(i => orderingKeyOf(i).publicKeyHex), { windowMs: 60_000, intervalMs: 0 }) } },
    initialAuthority: ids.slice(1).flatMap(i => admitAs(i.publicKeyHex, 'writer')),
  })
  const apps: LogApplicationSession[] = [], members: CommitteeMember[] = [], stops: AbortController[] = []
  for (const identity of ids) {
    const app = await LogApplicationSession.open({ genesis, identity, orderingKey: orderingKeyOf(identity), signing: await journalIn(new MemoryBytesStore(), orderingKeyOf(identity).publicKeyHex, true, genesis.logId), host, store: new MemoryBytesStore() })
    onTestFinished(() => app.close())
    apps.push(app)
  }
  await apps[0]!.session.bindTopic({ topic: 'pay', module: `cas:sha256-${await apps[0]!.cas.put(utf8(LIST), [], 'public')}` })
  for (const app of apps) await app.caughtUp()
  const link = (a: LogApplicationSession, b: LogApplicationSession) => {
    const [left, right] = memoryFrameLanePair(), stop = new AbortController(), first = a.publicKeyHex < b.publicKeyHex
    stops.push(stop)
    onTestFinished(() => { stop.abort() })
    const reads = (app: LogApplicationSession) => (domain: string) => app.session.peerDomain(domain) !== undefined
    for (const [session, l] of [
      [a.session, new PeerFactLink({ session: a.session, lane: left, peerMayRead: reads(b), selfReads: reads(a), initiator: first, signal: stop.signal, peer: b.id })],
      [b.session, new PeerFactLink({ session: b.session, lane: right, peerMayRead: reads(a), selfReads: reads(b), initiator: !first, signal: stop.signal, peer: a.id })],
    ] as const) {
      l.start()
      onTestFinished(session.onPeerFacts(({ domain, copies, from }) => { const on = votedOn(domain); if (on !== null && from !== l) l.pushVotes(on, copies) }))
    }
  }
  for (const [i, a] of apps.entries()) for (const b of apps.slice(i + 1)) link(a, b)
  for (const app of apps) {
    const member = await joinCommittee(app.session, { domain: '/', engine })
    onTestFinished(() => member.close())
    members.push(member)
  }
  const list = (app: LogApplicationSession) => app.query<string[] | null>('pay', null)
  const settled = (app: LogApplicationSession, id: string) => app.session.sequenceCertificates().some(c => c.batch.ids.includes(id))
  /** An entry by `by` that names `content`, given over links alone: a service would refuse it. */
  const naming = async (by: number, input: string, content: readonly string[], to = apps) => {
    const entry = written(ids[by]!, { logId: genesis.logId, domain: '/', at: Date.now(), commands: [{ topic: 'pay', command: 'add', input }], content })
    for (const app of to) await give(app.session, '/', [entry])
    return entry.said.id
  }
  return { ids, host, genesis, apps, members, stops, link, list, settled, naming }
}

describe('content that an entry declares', () => {
  it('nobody has: a member that names it anyway is passed over, and all others go on; once it comes, the entry counts', { timeout: 180_000 }, async () => {
    const c = await committee(), [a, , , liar] = c.apps as [LogApplicationSession, LogApplicationSession, LogApplicationSession, LogApplicationSession]
    // The liar holds it, so it proposes the entry, and gives it to nobody
    const hash = await liar.cas.put(utf8('for me alone'), [], 'public')
    const keeps = vi.spyOn(liar.session, 'peerContentNode').mockResolvedValue(null)
    const id = await c.naming(3, 'lie', [hash])
    for (const n of [1, 2, 3]) {
      await c.apps[n % 3]!.submit({ updates: [{ topic: 'pay', input: `good ${n}` }] })
      await vi.waitUntil(async () => (await c.list(a))?.includes(`good ${n}`) === true, { timeout: 40_000, interval: 50 })
      await vi.waitUntil(() => a.session.finality().finalCount >= n, { timeout: 40_000, interval: 50 })
    }
    expect(c.apps.map(app => c.settled(app, id))).toEqual([false, false, false, false])
    keeps.mockRestore()
    for (const app of c.apps) await vi.waitUntil(() => c.settled(app, id), { timeout: 60_000, interval: 50 })
    await vi.waitUntil(async () => (await Promise.all(c.apps.map(c.list))).every(l => l?.length === 4), { timeout: 40_000, interval: 50 })
    const [first, ...others] = await Promise.all(c.apps.map(c.list))
    for (const other of others) expect(other).toEqual(first)
  })

  it('stays when its only holder is gone after more than two thirds had it', { timeout: 180_000 }, async () => {
    const c = await committee(), away = c.apps[3]!
    // The fourth hears of nothing until the author is gone
    const [b, author, d] = c.apps as [LogApplicationSession, LogApplicationSession, LogApplicationSession]
    const hash = await author.cas.put(utf8('from me'), [], 'public')
    const mute = vi.spyOn(author.session, 'peerContentNode'), fetchContent = Reflect.get(SessionContent.prototype, 'fetchContent'), fetched = vi.spyOn(SessionContent.prototype, 'fetchContent')
    // Which one is the fourth's: everything in its session fetches there
    await away.session.fetchContent([])
    const own = fetched.mock.contexts[0]
    fetched.mockImplementation(function (this: SessionContent, ...args) { return this === own ? Promise.reject(new Error('out of reach')) : fetchContent.apply(this, args) })
    const id = await c.naming(1, 'mine', [hash])
    for (const app of [b, d]) await vi.waitUntil(() => app.cas.getRaw(hash, 'public').then(b => b !== null), { timeout: 40_000, interval: 20 })
    await vi.waitUntil(() => c.settled(b, id), { timeout: 40_000, interval: 20 })
    expect(mute).toHaveBeenCalled()
    // Not the owner: without them nobody closes the authority
    await c.members[1]!.close()
    await author.close()
    fetched.mockRestore()
    await vi.waitUntil(() => c.settled(away, id), { timeout: 40_000, interval: 50 })
    await vi.waitUntil(async () => (await c.list(away))?.includes('mine') === true, { timeout: 60_000, interval: 50 })
    // The three that are left are still a quorum
    await b.submit({ updates: [{ topic: 'pay', input: 'after' }] })
    await vi.waitUntil(async () => (await c.list(away))?.includes('after') === true && away.session.finality().finalCount >= 2, { timeout: 60_000, interval: 50 })
  })
})

describe('where votes decide', () => {
  /** An owner, whose votes decide, and a writer, both with a store of their own for content. */
  function voted() {
    const clock = { t: 1_000_000 }, owner = createLogIdentity(), writer = createLogIdentity(), policy = { signers: { holders: ['govern'] }, quietMs: 200, intervalMs: 0 } as const
    const { genesis, entries } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: policy, settings: { '/': { order: policy } },
      initialAuthority: admitAs(writer.publicKeyHex, 'writer'),
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const a = new LogSession({
      logId: genesis.logId, genesis, identity: owner, programs: [PROGRAM], initialBindings: [{ topic: 'list', programHash: PROGRAM.hash, initialState: [] }],
      modules: { cas, sandbox: {} as never }, now: () => clock.t,
    })
    const from = (input: string, content: readonly string[]) => written(writer, { logId: genesis.logId, domain: '/', at: clock.t, commands: [{ topic: 'list', command: 'add', input }], content })
    /** Time passes, and `a` votes as often as it owes a vote. */
    const settle = async () => { for (let i = 0; i < 4; i++) { clock.t += 210; await a.publishVotes() } }
    return { clock, owner, genesis, entries, cas, a, from, settle }
  }

  it('a voter lists no entry whose content it lacks, and closes over it: all others go on without it', async () => {
    const { clock, entries, cas, a, from, settle } = voted(), nowhere = 'ab'.repeat(32)
    await give(a, AUTHORITY_DOMAIN, entries)
    clock.t += 10
    const lost = from('lost', [nowhere]), late = from('late', [await new ContentAddressedStore({ store: new MemoryBytesStore() }).put(utf8('late'), [], 'public')])
    await give(a, '/', [lost, from('plain', []), late, from('here', [await cas.put(utf8('here'), [], 'public')])])
    clock.t += 10
    await a.publishVotes()
    const listed = new Set(a.votesOn('/').flatMap(v => said(v).list.map(l => bytesToHex(l.copy))))
    expect([listed.size, listed.has(lost.said.id), listed.has(late.said.id)]).toEqual([2, false, false])
    // Nothing is due for them until their window passes
    expect(a.nextVoteDueAt()!).toBeGreaterThan(clock.t + 100)
    const came = new Promise<string>(resolve => { onTestFinished(a.onSequence((domain, why) => { if (why === 'content') resolve(domain) })) })
    await cas.put(utf8('late'), [], 'public')
    expect(await came).toBe('/')
    expect(a.nextVoteDueAt()!).toBeLessThanOrEqual(clock.t + 1)
    await settle()
    expect(finalTexts(a).sort()).toEqual(['here', 'late', 'plain'])
    await a.close()
  })

  it('nor a `bind` whose program it lacks, so nobody can stop a domain with one', async () => {
    const { clock, owner, genesis, entries, a, from, settle } = voted()
    await give(a, AUTHORITY_DOMAIN, entries)
    clock.t += 10
    const bind = createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: clock.t, assertions: [{
      relation: 'bind', topics: ['other'], module: `cas:sha256-${'cd'.repeat(32)}`, exportName: 'default', imports: {}, builtins: {}, config: null, initialState: null,
    }] })
    await give(a, AUTHORITY_DOMAIN, [bind])
    clock.t += 10
    await give(a, '/', [from('one', [])])
    await settle()
    expect(a.votesOn(AUTHORITY_DOMAIN).some(v => said(v).list.some(l => bytesToHex(l.copy) === bind.said.id))).toBe(false)
    expect(finalTexts(a)).toEqual(['one'])
    expect(a.bindings().some(b => b.topics.includes('other'))).toBe(false)
    await a.close()
  })
})

describe('where nobody is reckoned to lie', () => {
  it('an entry counts once its content lies in one of the places of the log, however it came here; no vote loads it', async () => {
    const clock = { t: 1_000_000 }, owner = createLogIdentity(), writer = createLogIdentity(), now = () => clock.t
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now }), finality = { signers: { holders: ['govern'] }, quietMs: 60_000, intervalMs: 0 } as const
    const genesis = await createLog(host, { creator: owner, createdAtMs: clock.t, finality, settings: { '/': { order: finality } }, initialAuthority: admitAs(writer.publicKeyHex, 'writer') })
    const far = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const put = async (name: string) => {
      const leaf = await far.put(utf8(`leaf ${name}`), [], 'public'), root = await far.put(utf8(name), [leaf], 'public')
      const nodes = await Promise.all([leaf, root].map(async hash => ({ hash, encoded: (await far.getRaw(hash, 'public'))!, partition: 'public' as const })))
      return { root, give: () => host.putContent(signHostRequest({ to: host.address, action: 'put_content', logId: genesis.logId, signer: writer, issuedAtMs: clock.t, body: { nodes, roots: [root] } })) }
    }
    const read = vi.spyOn(host, 'getContent'), asked = vi.spyOn(host, 'holdsContent')
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), now, syncIntervalMs: 0 })
    onTestFinished(() => app.close())
    await app.sync()
    const write = (root: string) => { clock.t += 10; return written(writer, { logId: genesis.logId, domain: '/', at: clock.t, commands: [{ topic: 'list', command: 'add', input: 'x' }], content: [root] }) }
    const listed = (id: string) => app.session.votesOn('/').some(v => said(v).list.some(l => bytesToHex(l.copy) === id))
    const lists = async (id: string) => vi.waitFor(async () => { clock.t += 10; await app.session.publishVotes(); expect(listed(id)).toBe(true) }, { timeout: 5_000 })
    // From another device, and the service has not even seen the entry
    const early = await put('early'), late = await put('late')
    await early.give()
    const one = write(early.root), two = write(late.root)
    await give(app.session, '/', [one, two])
    await lists(one.said.id)
    expect(listed(two.said.id)).toBe(false)
    await late.give()
    await lists(two.said.id)
    // The service gives this one: nobody has to ask whether it has the content
    const third = await put('third'), three = write(third.root)
    await third.give()
    expect(await handIn(host, genesis.logId, { domain: '/', ...three })).toMatchObject({ ok: true })
    asked.mockClear()
    await app.sync()
    await lists(three.said.id)
    expect([asked.mock.calls.length, read.mock.calls.length, await app.cas.get(early.root, 'public')]).toEqual([0, 0, null])
  })
})

describe('what this device looks for', () => {
  const store = () => new ContentAddressedStore({ store: new MemoryBytesStore() })

  it('asks for each entry alone, waits longer each time, and says so once all it names is there', async () => {
    vi.useFakeTimers()
    onTestFinished(() => { vi.useRealTimers() })
    const cas = store(), other = store(), leaf = await other.put(utf8('leaf'), [], 'public'), root = await other.put(utf8('root'), [leaf], 'public')
    const asked: string[][] = [], came: string[] = []
    const content = new DeclaredContent({ cas: () => cas, fetch: roots => { asked.push([...roots]); return Promise.resolve() }, places: () => [], turn: () => 0, came: d => { came.push(d) } })
    onTestFinished(() => { content.close() })
    expect(content.holds('d', 'nothing named', false, () => [])).toBe(true)
    expect([content.holds('d', 'x', false, () => [root]), content.holds('d', 'y', false, () => ['ab'.repeat(32)])]).toEqual([false, false])
    await vi.advanceTimersByTimeAsync(0)
    expect(asked).toEqual([[root], ['ab'.repeat(32)]])
    // The root without what it links is not enough
    await cas.put(utf8('root'), [leaf], 'public')
    await vi.advanceTimersByTimeAsync(500)
    expect([content.holds('d', 'x', false, () => [root]), came]).toEqual([false, []])
    await cas.put(utf8('leaf'), [], 'public')
    await vi.advanceTimersByTimeAsync(999)
    expect(came).toEqual([])
    await vi.advanceTimersByTimeAsync(1)
    expect([content.holds('d', 'x', false, () => [root]), content.holds('d', 'y', false, () => [])]).toEqual([true, false])
    expect(came).toEqual(['d'])
    // Somebody new may have it: at once
    const before = asked.length
    content.again()
    await vi.advanceTimersByTimeAsync(0)
    expect(asked.slice(before)).toEqual([['ab'.repeat(32)]])
    // At most half a minute apart
    await vi.advanceTimersByTimeAsync(600_000)
    const now = asked.length
    await vi.advanceTimersByTimeAsync(300_000)
    expect(asked.length - now).toBe(10)
    content.close()
    await vi.advanceTimersByTimeAsync(300_000)
    expect(asked.length - now).toBe(10)
  })

  it('finds what lies here already without asking anybody', async () => {
    const cas = store(), hash = await cas.put(utf8('mine'), [], 'public'), fetch = vi.fn(() => Promise.resolve())
    const content = new DeclaredContent({ cas: () => cas, fetch, places: () => [], turn: () => 0, came: () => undefined })
    expect(content.holds('d', 'x', false, () => [hash])).toBe(false)
    await content.looked()
    expect(content.holds('d', 'x', false, () => [hash])).toBe(true)
    expect(fetch).not.toHaveBeenCalled()
  })

  it('loads what no place has in turn with the other signers, and gives it to the places', async () => {
    vi.useFakeTimers()
    onTestFinished(() => { vi.useRealTimers() })
    const far = store(), root = await far.put(utf8('root'), [], 'public'), has = new Set<string>()
    const place = { held: (hashes: readonly string[]) => Promise.resolve(new Set(hashes.filter(h => has.has(h)))), put: vi.fn((roots: readonly string[]) => { for (const r of roots) has.add(r); return Promise.resolve() }) }
    const devices = [0, 1, 2].map(turn => {
      const cas = store(), fetch = vi.fn(async () => { await cas.put(utf8('root'), [], 'public') })
      const content = new DeclaredContent({ cas: () => cas, fetch, came: () => undefined, places: () => [place], turn: () => turn })
      onTestFinished(() => { content.close() })
      return { content, fetch }
    })
    const holds = () => devices.map(d => d.content.holds('d', 'x', true, () => [root]))
    expect(holds()).toEqual([false, false, false])
    await vi.advanceTimersByTimeAsync(3_000)
    expect([devices.map(d => d.fetch.mock.calls.length), place.put.mock.calls.length]).toEqual([[0, 0, 0], 0])
    await vi.advanceTimersByTimeAsync(60_000)
    expect([devices.map(d => d.fetch.mock.calls.length), place.put.mock.calls, holds()]).toEqual([[1, 0, 0], [[[root]]], [true, true, true]])
    // The first is gone: the next one does it
    const other = await far.put(utf8('other'), [], 'public'), [, second, third] = devices
    for (const d of [second!, third!]) d.content.holds('d', 'y', true, () => [other])
    await vi.advanceTimersByTimeAsync(100_000)
    expect(devices.map(d => d.fetch.mock.calls.length > 0)).toEqual([true, true, false])
  })

  it('goes by the places of the log where nobody is reckoned to lie, and holds the content itself as soon as somebody may lie', async () => {
    vi.useFakeTimers()
    onTestFinished(() => { vi.useRealTimers() })
    const [x, y] = ['ab'.repeat(32), 'cd'.repeat(32)] as [string, string], asked: string[][] = []
    const place = (has: Set<string> | null) => ({ has, put: vi.fn(() => Promise.resolve()), held(hashes: readonly string[]) { asked.push([...hashes]); return Promise.resolve(this.has === null ? null : new Set(hashes.filter(h => this.has!.has(h)))) } })
    const first = place(new Set([x])), second = place(new Set()), places = [first], fetch = vi.fn(() => Promise.resolve()), came = vi.fn(), cas = store()
    const content = new DeclaredContent({ cas: () => cas, fetch, came, places: () => places, turn: () => 0 })
    onTestFinished(() => { content.close() })
    const holds = (elsewhere: boolean) => [content.holds('d', 'x', elsewhere, () => [x]), content.holds('d', 'y', elsewhere, () => [y])]
    expect(holds(true)).toEqual([false, false])
    // About all in one question
    await vi.advanceTimersByTimeAsync(1)
    expect([holds(true), asked, came.mock.calls.length]).toEqual([[true, false], [[x, y]], 1])
    // One that gives an entry has what it names
    content.lieAt(first, 'd', ['y'])
    await vi.advanceTimersByTimeAsync(60_000)
    expect([holds(true), came.mock.calls.length, asked.length, fetch.mock.calls.length]).toEqual([[true, true], 2, 1, 0])
    // One that is away holds up nothing
    places.push(place(null))
    expect(holds(true)).toEqual([true, true])
    // What is no place of the log any more doesn't count
    places.splice(0, 2, second)
    second.has!.add(y)
    expect(holds(true)).toEqual([false, false])
    await vi.advanceTimersByTimeAsync(1)
    expect(holds(true)).toEqual([false, true])
    // It is given time to come there, then this device loads it itself
    expect(fetch).not.toHaveBeenCalled()
    await vi.advanceTimersByTimeAsync(4_000)
    expect(fetch.mock.calls).toEqual([[[x], expect.anything()]])
    // Another policy: nobody's word is enough
    expect(holds(false)).toEqual([false, false])
    await vi.advanceTimersByTimeAsync(1)
    expect(fetch).toHaveBeenLastCalledWith([y], expect.anything())
    // With nobody to ask only what is here counts
    fetch.mockClear()
    second.has = null
    expect(content.holds('d', 'z', true, () => [x, y])).toBe(false)
    await vi.advanceTimersByTimeAsync(1)
    expect(fetch.mock.calls).toEqual([[[x, y], expect.anything()]])
  })
})
