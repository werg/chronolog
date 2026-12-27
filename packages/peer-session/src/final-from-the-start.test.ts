import { give } from './entries.fixture.js'
import { describe, expect, it } from 'vitest'
import { utf8, NO_STEP } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { programsRoot } from './authority-roots.js'
import { AUTHORITY_DOMAIN, admitAs } from './datalog-authority.js'
import type { SettlementPolicy } from './log-anchors.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { buildLogGenesis, createLog, createLogIdentity, LogService, LogSession } from './log-session.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { bftPolicy, sequenceGenesisHead, sequencerPolicy } from './settled-sequence.js'
import { giveVotes } from './votes.fixture.js'

/**
 * A domain on the `settled-sequence` lane before its first batch (docs/SOVEREIGN_DOMAINS.md §2): the
 * state its programs start with is final once the authority is final past their bindings.
 */

const SLACK = 200, WINDOW = 1_000
const POLICY = { signers: { roles: ['owner'] }, quietMs: SLACK, intervalMs: 0 } as const satisfies SettlementPolicy
const TIMING = { windowMs: WINDOW, intervalMs: 0, quietMs: 0 } as const
const LIST = 'export default { reduce(state, tx) { return { ok: true, state: [...state, tx.payload] } }, query(state) { return state } }'

async function ordered(committee = false) {
  const clock = { t: 1_000_000 }, now = () => clock.t
  const ids = Array.from({ length: 5 }, () => createLogIdentity()), [owner, writer, orderer] = ids as [typeof ids[0], typeof ids[0], typeof ids[0]]
  const { genesis, entries: facts } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY,
    domains: [{ domain: 'pay', isDefaultDomain: true, topics: ['pay', 'other'], finality: committee ? bftPolicy(ids.slice(1).map(i => orderingKeyOf(i).publicKeyHex), TIMING) : sequencerPolicy(orderingKeyOf(orderer).publicKeyHex, TIMING) }],
    initialAuthority: [writer, orderer].flatMap(i => admitAs(i.publicKeyHex, 'writer')),
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), module = `cas:sha256-${await cas.put(utf8(LIST), [], 'public')}`
  const other = `cas:sha256-${await cas.put(utf8(`${LIST} // 2`), [], 'public')}`
  const open = (identity = createLogIdentity()) => new LogSession({ logId: genesis.logId, genesis, identity, orderingKey: orderingKeyOf(identity), domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  const a = open(owner), w = open(writer), q = open(orderer)
  await give(a, AUTHORITY_DOMAIN, facts)
  const gossip = async (...sessions: LogSession[]) => { for (const [i, x] of sessions.entries()) for (const y of sessions.slice(i + 1)) await reconcilePeerSessions(x, y) }
  /** The authority's signer says how far it is final, and nobody orders anything. */
  const anchor = async (...sessions: LogSession[]) => { clock.t += SLACK + 10; await a.publishVotes(); await gossip(a, ...sessions) }
  await gossip(a, w, q)
  clock.t += 5 * WINDOW
  return { clock, genesis, module, other, open, gossip, anchor, a, w, q }
}
const write = async (s: LogSession, input: string, authorTimeMs?: number) => (await s.authorCommand({ domain: 'pay', topic: 'pay', command: 'add', input, ...(authorTimeMs === undefined ? {} : { authorTimeMs }) })).factId
const pending = { kind: 'pending', reason: 'prefix-incomplete' }

describe('an ordered domain before its first batch', () => {
  it.each([['one orderer', false], ['a committee', true]] as const)('has a final state as soon as its program is final, on every device alike: %s', async (_, committee) => {
    const { clock, genesis, module, open, gossip, anchor, a, w, q } = await ordered(committee)
    expect(await a.queryFinal('pay', 'pay', null)).toEqual(pending)
    const boundMs = clock.t
    expect((await a.bindTopic({ domain: 'pay', topic: 'pay', module, initialState: ['treasury'] })).ok).toBe(true)
    await gossip(a, w, q)
    // Bound, but the authority may still get an entry dated before
    for (const s of [a, q]) expect([await s.queryFinal('pay', 'pay', null), s.finality('pay').sequence!.atMs]).toEqual([pending, null])

    await anchor(w, q)
    const late = open()
    await anchor(w, q, late)
    const start = { height: 0, head: sequenceGenesisHead(genesis.logId, 'pay') }
    for (const s of [a, w, q, late]) {
      expect(await s.queryFinal('pay', 'pay', null)).toMatchObject({ kind: 'final', value: ['treasury'], cut: { throughMs: boundMs - WINDOW - 1, sequence: start } })
      expect(await s.queryFinal('pay', 'other', null)).toEqual({ kind: 'pending', reason: 'topic-not-bound' })
      expect(s.finality('pay')).toMatchObject({ finalThroughMs: boundMs - WINDOW - 1, finalCount: 0, sequence: { ...start, atMs: boundMs, authorityMs: boundMs } })
      // Nobody signed anything for it, and there is nothing to start another device from
      expect(await s.publishBatches()).toEqual([])
      expect(s.sequenceCertificates('pay')).toEqual([])
      expect(await s.exportCheckpoint('pay')).toBeNull()
    }
  }, 120_000)

  it('stands under the program bound last, and the first batch comes after that', async () => {
    const { clock, module, other, gossip, anchor, a, w, q } = await ordered()
    await a.bindTopic({ domain: 'pay', topic: 'pay', module, initialState: ['one'] })
    await anchor(w, q)
    const before = a.finality('pay')
    const reboundMs = clock.t += 3 * WINDOW
    expect((await a.rebindTopic({ topic: 'pay', module: other, initialState: ['two'] })).ok).toBe(true)
    await gossip(a, w, q)
    for (const s of [a, w, q]) expect(await s.queryFinal('pay', 'pay', null)).toMatchObject({ kind: 'final', value: ['one'] })
    await anchor(w, q)
    // The program is another one, and the topic goes on from what it began with
    for (const s of [a, w, q]) {
      expect(await s.queryFinal('pay', 'pay', null)).toMatchObject({ kind: 'final', value: ['one'], cut: { sequence: { height: 0 } } })
      expect(s.finality('pay').sequence!.atMs).toBe(reboundMs)
    }
    const now = a.finality('pay')
    expect(now.finalThroughMs).toBeGreaterThan(before.finalThroughMs!)

    // An entry dated long before the program is too late for any batch, one in time folds on what was final
    const early = await write(w, 'early', reboundMs - WINDOW - 5), x = await write(w, 'x')
    await gossip(a, w, q)
    await anchor(w, q)
    expect(await q.publishBatches()).toHaveLength(1)
    await gossip(a, w, q)
    for (const s of [a, w, q]) {
      expect(await s.queryFinal('pay', 'pay', null)).toMatchObject({ kind: 'final', value: ['one', 'x'], cut: { sequence: { height: 1 } } })
      expect([early, x].map(id => s.factStatus('pay', id))).toEqual(['refused', 'final'])
      const { finalThroughMs, sequence } = s.finality('pay')
      expect(sequence!.atMs).toBeGreaterThan(reboundMs)
      expect(sequence!.authorityMs).toBeGreaterThanOrEqual(reboundMs)
      expect(finalThroughMs).toBeGreaterThanOrEqual(now.finalThroughMs!)
    }
  }, 120_000)

  it('no member votes for a first batch from before the program that is final', async () => {
    const { clock, module, anchor, a, w, q } = await ordered(true)
    const boundMs = clock.t
    await a.bindTopic({ domain: 'pay', topic: 'pay', module, initialState: [] })
    await anchor(w, q)
    const host = await w.sequenceHost('pay'), chain = host.chain()
    const batch = (authorityMs: number) => ({ height: 1, prev: chain.head, step: NO_STEP, atMs: clock.t, authorityMs, programs: programsRoot(w.authority!.bindings(authorityMs), 'pay'), ids: [] })
    expect([boundMs - 1, boundMs].map(at => host.validate(batch(at), chain, false))).toEqual(['invalid', 'valid'])
  }, 120_000)

  it('is not final any more for a device that hears of a batch it cannot settle', async () => {
    const { module, open, gossip, anchor, a, w, q } = await ordered()
    await a.bindTopic({ domain: 'pay', topic: 'pay', module, initialState: [] })
    await anchor(w, q)
    await write(w, 'x')
    await gossip(a, w, q)
    await anchor(q)
    const [certificate] = await q.publishBatches(), n = open()
    await give(n, AUTHORITY_DOMAIN, a.heldEntries('authority')!)
    await giveVotes(a, n)
    // As far as it knows nobody wrote anything
    expect(await n.queryFinal('pay', 'pay', null)).toMatchObject({ kind: 'final', value: [], cut: { sequence: { height: 0 } } })
    await n.ingestCertificates([certificate!])
    expect(await n.queryFinal('pay', 'pay', null)).toEqual(pending)
    expect(n.finality('pay')).toMatchObject({ finalThroughMs: null, sequence: { height: 0, atMs: null, waiting: { kind: 'facts' } } })
    await gossip(q, n)
    expect(await n.queryFinal('pay', 'pay', null)).toMatchObject({ kind: 'final', value: ['x'], cut: { sequence: { height: 1 } } })
  }, 120_000)

  it('asks its service first', async () => {
    const clock = { t: 1_000_000 }, now = () => clock.t, owner = createLogIdentity()
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
    const genesis = await createLog(host, { creator: owner, createdAtMs: clock.t, finality: POLICY, domains: [{ domain: 'pay', isDefaultDomain: true, topics: ['pay'], finality: sequencerPolicy(orderingKeyOf(owner).publicKeyHex, TIMING) }] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), module = `cas:sha256-${await cas.put(utf8(LIST), [], 'public')}`
    const open = () => new LogSession({ logId: genesis.logId, genesis, identity: owner, orderingKey: orderingKeyOf(owner), host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
    const a = open()
    await a.bootFromHost()
    await a.bindTopic({ domain: 'pay', topic: 'pay', module, initialState: [] })
    clock.t += SLACK + 10
    await a.publishVotes()
    await a.syncWithHost()
    expect(await a.queryFinal('pay', 'pay', null)).toMatchObject({ kind: 'final', value: [] })
    // One that has it all from another device, and could hear of a batch where it can ask
    const n = open()
    await give(n, AUTHORITY_DOMAIN, a.heldEntries('authority')!)
    await giveVotes(a, n)
    expect(await n.queryFinal('pay', 'pay', null)).toEqual(pending)
    await n.pullCertificates()
    expect(await n.queryFinal('pay', 'pay', null)).toMatchObject({ kind: 'final', value: [] })
  }, 120_000)

  it('a write of a device that was long away gets in while nothing else came, and nobody has to make batches for that', async () => {
    const { clock, module, gossip, anchor, a, w, q } = await ordered()
    await a.bindTopic({ domain: 'pay', topic: 'pay', module, initialState: [] })
    await anchor(w, q)
    // Written on devices nobody heard of, until long after their last minute
    const lost = [await write(w, 'x'), await write(a, 'y')]
    const at = a.finality('pay').sequence!.atMs!
    for (let i = 0; i < 20; i++) { clock.t += WINDOW; await a.publishVotes(); expect(await q.publishBatches()).toEqual([]) }
    expect(a.finality('pay').sequence!.atMs).toBe(at)
    await gossip(a, w, q)
    const batches = await q.publishBatches()
    expect(batches.map(c => [...c.batch.ids].sort())).toEqual([[...lost].sort()])
    await gossip(a, w, q)
    for (const s of [a, w, q]) expect(lost.map(id => s.factStatus('pay', id))).toEqual(['final', 'final'])
  }, 120_000)
})
