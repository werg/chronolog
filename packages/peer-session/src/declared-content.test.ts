// An entry that names content nobody gives must not stop a log for good: no batch takes it in until enough
// members hold what it names.
import { readFile } from 'node:fs/promises'
import { utf8 } from '@chronolog/canonical'
import { PROTOCOL_ENGINE_MANIFESTS } from '@chronolog/materializer/protocol-artifacts'
import { createWasiProtocolEngine } from '@chronolog/materializer/protocol-wasi'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, onTestFinished, vi } from 'vitest'
import { admitAs } from './datalog-authority.js'
import { DeclaredContent } from './declared-content.js'
import { give, written } from './entries.fixture.js'
import { votedOn } from './entry-log.js'
import { LogApplicationSession } from './log-application.js'
import { memoryFrameLanePair, PeerFactLink } from './log-peer-facts.js'
import { createLog, createLogIdentity, LogService } from './log-session.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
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
    const app = await LogApplicationSession.open({ genesis, identity, orderingKey: orderingKeyOf(identity), host, store: new MemoryBytesStore() })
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
