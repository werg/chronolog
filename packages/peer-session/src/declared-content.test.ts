// An entry that names content nobody gives must not stop a log for good: no batch takes it in until enough
// members hold what it names.
import { readFile } from 'node:fs/promises'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { PROTOCOL_ENGINE_MANIFESTS } from '@chronolog/materializer/protocol-artifacts'
import { createWasiProtocolEngine } from '@chronolog/materializer/protocol-wasi'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, onTestFinished, vi } from 'vitest'
import { journalIn } from './committee-network.fixture.js'
import { admitAs, AUTHORITY_DOMAIN, createAuthorityEntry } from './datalog-authority.js'
import { DeclaredContent } from './declared-content.js'
import { give, written } from './entries.fixture.js'
import { votedOn } from './entry-log.js'
import { LogApplicationSession } from './log-application.js'
import { memoryFrameLanePair, PeerFactLink } from './log-peer-facts.js'
import { buildLogGenesis, createLog, createLogIdentity, LogService, LogSession } from './log-session.js'
import { finalTexts, LIST as PROGRAM } from './ordered-log.fixture.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { said } from './votes.fixture.js'
import { joinCommittee, type CommitteeMember } from './sequence-member.js'
import { bftPolicy } from './settled-sequence.js'

const LIST = `export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state } }`

/** Four members of a committee, all linked, and a device that holds no seat. */
async function committee() {
  const engine = await createWasiProtocolEngine({ bytes: await readFile(new URL('../../materializer/wasm/engine.wasm', import.meta.url)), manifest: PROTOCOL_ENGINE_MANIFESTS.bft })
  const ids = Array.from({ length: 4 }, () => createLogIdentity()), host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(host, {
    creator: ids[0]!, finality: { signers: { roles: ['owner'] }, slackMs: 200, intervalMs: 0 },
    domains: [{ domain: 'pay', isDefaultDomain: true, privacy: { content: 'public' }, topics: ['pay'], finality: bftPolicy(ids.map(i => orderingKeyOf(i).publicKeyHex), { windowMs: 60_000, intervalMs: 0 }) }],
    initialAuthority: ids.slice(1).flatMap(i => admitAs(i.publicKeyHex, 'writer')),
  })
  const apps: LogApplicationSession[] = [], members: CommitteeMember[] = [], stops: AbortController[] = []
  for (const identity of ids) {
    const app = await LogApplicationSession.open({ genesis, identity, orderingKey: orderingKeyOf(identity), signing: await journalIn(new MemoryBytesStore(), orderingKeyOf(identity).publicKeyHex, true, genesis.logId), host, store: new MemoryBytesStore() })
    onTestFinished(() => app.close())
    apps.push(app)
  }
  await apps[0]!.session.bindTopic({ domain: 'pay', topic: 'pay', module: `cas:sha256-${await apps[0]!.cas.put(utf8(LIST), [], 'public')}` })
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
    const member = await joinCommittee(app.session, { domain: 'pay', engine })
    onTestFinished(() => member.close())
    members.push(member)
  }
  const list = async (app: LogApplicationSession) => await app.query('pay', null) as string[] | null
  const settled = (app: LogApplicationSession, id: string) => app.session.sequenceCertificates('pay').some(c => c.batch.ids.includes(id))
  /** An entry by `by` that names `content`, given over links alone: a service would refuse it. */
  const naming = async (by: number, input: string, content: readonly string[], to = apps) => {
    const entry = written(ids[by]!, { logId: genesis.logId, domain: 'pay', at: Date.now(), commands: [{ topic: 'pay', command: 'add', input }], content })
    for (const app of to) await give(app.session, 'pay', [entry])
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
      await vi.waitUntil(() => a.session.finality('pay').finalCount >= n, { timeout: 40_000, interval: 50 })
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
    const mute = vi.spyOn(author.session, 'peerContentNode'), fetched = vi.spyOn(away.session, 'fetchContent').mockRejectedValue(new Error('out of reach'))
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
    await vi.waitUntil(async () => (await c.list(away))?.includes('after') === true && away.session.finality('pay').finalCount >= 2, { timeout: 60_000, interval: 50 })
  })
})

describe('where votes decide', () => {
  /** An owner, whose votes decide, and a writer, both with a store of their own for content. */
  function voted() {
    const clock = { t: 1_000_000 }, owner = createLogIdentity(), writer = createLogIdentity(), policy = { signers: { roles: ['owner'] }, slackMs: 200, intervalMs: 0 } as const
    const { genesis, entries } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: policy, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list', 'other'], finality: policy }],
      initialAuthority: admitAs(writer.publicKeyHex, 'writer'),
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const a = new LogSession({
      logId: genesis.logId, genesis, identity: owner, domains: genesis.domains, programs: [PROGRAM], initialBindings: [{ domain: 'notes', topic: 'list', programHash: PROGRAM.hash, initialState: [] }],
      modules: { cas, sandbox: {} as never }, now: () => clock.t,
    })
    const from = (input: string, content: readonly string[]) => written(writer, { logId: genesis.logId, domain: 'notes', at: clock.t, commands: [{ topic: 'list', command: 'add', input }], content })
    /** Time passes, and `a` votes as often as it owes a vote. */
    const settle = async () => { for (let i = 0; i < 4; i++) { clock.t += 210; await a.publishVotes() } }
    return { clock, owner, genesis, entries, cas, a, from, settle }
  }

  it('a voter lists no entry whose content it lacks, and closes over it: all others go on without it', async () => {
    const { clock, entries, cas, a, from, settle } = voted(), nowhere = 'ab'.repeat(32)
    await give(a, AUTHORITY_DOMAIN, entries)
    clock.t += 10
    const lost = from('lost', [nowhere]), late = from('late', [await new ContentAddressedStore({ store: new MemoryBytesStore() }).put(utf8('late'), [], 'public')])
    await give(a, 'notes', [lost, from('plain', []), late, from('here', [await cas.put(utf8('here'), [], 'public')])])
    clock.t += 10
    await a.publishVotes()
    const listed = new Set(a.votesOn('notes').flatMap(v => said(v).list.map(l => bytesToHex(l.copy))))
    expect([listed.size, listed.has(lost.said.id), listed.has(late.said.id)]).toEqual([2, false, false])
    // Nothing is due for them until their window passes
    expect(a.nextVoteDueAt()!).toBeGreaterThan(clock.t + 100)
    const came = new Promise<string>(resolve => { onTestFinished(a.onSequence((domain, why) => { if (why === 'content') resolve(domain) })) })
    await cas.put(utf8('late'), [], 'public')
    expect(await came).toBe('notes')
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
      relation: 'bind', domain: 'notes', topics: ['other'], module: `cas:sha256-${'cd'.repeat(32)}`, exportName: 'default', imports: {}, builtins: {}, config: null, initialState: null,
    }] })
    await give(a, AUTHORITY_DOMAIN, [bind])
    clock.t += 10
    await give(a, 'notes', [from('one', [])])
    await settle()
    expect(a.votesOn(AUTHORITY_DOMAIN).some(v => said(v).list.some(l => bytesToHex(l.copy) === bind.said.id))).toBe(false)
    expect(finalTexts(a)).toEqual(['one'])
    expect(a.bindings().some(b => b.topics.includes('other'))).toBe(false)
    await a.close()
  })
})

describe('what this device looks for', () => {
  const store = () => new ContentAddressedStore({ store: new MemoryBytesStore() })

  it('asks for each entry alone, waits longer each time, and says so once all it names is there', async () => {
    vi.useFakeTimers()
    onTestFinished(() => { vi.useRealTimers() })
    const cas = store(), other = store(), leaf = await other.put(utf8('leaf'), [], 'public'), root = await other.put(utf8('root'), [leaf], 'public')
    const asked: string[][] = [], came: string[] = []
    const content = new DeclaredContent({ cas: () => cas, fetch: roots => { asked.push([...roots]); return Promise.resolve() }, came: d => { came.push(d) } })
    onTestFinished(() => { content.close() })
    expect(content.holds('d', 'nothing named', () => [])).toBe(true)
    expect([content.holds('d', 'x', () => [root]), content.holds('d', 'y', () => ['ab'.repeat(32)])]).toEqual([false, false])
    await vi.advanceTimersByTimeAsync(0)
    expect(asked).toEqual([[root], ['ab'.repeat(32)]])
    // The root without what it links is not enough
    await cas.put(utf8('root'), [leaf], 'public')
    await vi.advanceTimersByTimeAsync(500)
    expect([content.holds('d', 'x', () => [root]), came]).toEqual([false, []])
    await cas.put(utf8('leaf'), [], 'public')
    await vi.advanceTimersByTimeAsync(999)
    expect(came).toEqual([])
    await vi.advanceTimersByTimeAsync(1)
    expect([content.holds('d', 'x', () => [root]), content.holds('d', 'y', () => [])]).toEqual([true, false])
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
    const content = new DeclaredContent({ cas: () => cas, fetch, came: () => undefined })
    expect(content.holds('d', 'x', () => [hash])).toBe(false)
    await content.looked()
    expect(content.holds('d', 'x', () => [hash])).toBe(true)
    expect(fetch).not.toHaveBeenCalled()
  })
})
