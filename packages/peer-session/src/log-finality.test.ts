import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it, vi } from 'vitest'
import { bytesToHex, perfCounters, resetPerfCounters, sha256Sync, utf8 } from '@chronolog/canonical'
import { generateEpochKey } from './log-session-identity.js'
import { computeFactId, DomainFoldEngine, signFact, type DomainProgram } from '@chronolog/kernel'
import { requestIdOf } from './log-session-derivations.js'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import { committeePolicy, notaryPolicy, type SettlementPolicy } from './log-anchors.js'
import { memoryFrameLanePair, PEER_BODY_TIMEOUT_MS, PeerFactLink, reconcilePeerSessions } from './log-peer-facts.js'
import { buildLogGenesis, createLog, createLogIdentity, groupEpoch, LogService, LogSession } from './log-session.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { DomainLogGenesis, DomainOptions, DomainRecord } from './log-session-types.js'
import { admitAs, createAuthorityFact, domainFactKey } from './datalog-authority.js'
import { anchorBinding } from './domain-records.js'
import { ANCHOR_QUORUM_PROGRAM_REF } from './finality-anchor-quorum.js'
import { verifierProgramsSettled } from './finality-runtime.js'
import { decodeRecord, LogStoreKeys } from './log-session-storage.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { programRef } from './program-bodies.js'
import { ANCHOR_QUORUM_PROFILE, STANDARD_USES } from './program-registry.js'
import { sequencerPolicy } from './settled-sequence.js'
import { giveVotes } from './votes.fixture.js'
import { decodeEntry } from '@chronolog/kernel'
import { votesDomain } from './entry-log.js'
import { signedVote } from './votes.fixture.js'

/**
 * Order and finality with no trusted clock (docs/FINALITY.md): logs that run with no service at
 * all, over the peer fact protocol, and logs whose service only stores and relays (and may lie).
 */

const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) {
    return { state: [...(Array.isArray(state) ? state : []), input] }
  },
}
const DOMAIN: DomainOptions = { domain: 'notes', isDefaultDomain: true, topics: ['list'] }
const SLACK = 1_000
const POLICY = { signers: { roles: ['owner', 'admin'] }, slackMs: SLACK, intervalMs: 0 } as const satisfies SettlementPolicy

interface Clock { t: number }

function options(genesis: DomainLogGenesis, identity: ReturnType<typeof createLogIdentity>, clock: Clock, extra: { host?: LogServiceApi; store?: MemoryBytesStore; domains?: readonly DomainRecord[] } = {}) {
  return {
    logId: genesis.logId,
    genesis,
    identity,
    orderingKey: orderingKeyOf(identity),
    domains: extra.domains ?? genesis.domains,
    programs: [LIST],
    initialBindings: (extra.domains ?? genesis.domains).map(d => ({ domain: d.domain, topic: d.topics[0]!, programHash: LIST.hash, initialState: [] })),
    now: () => clock.t,
    ...(extra.host !== undefined ? { host: extra.host } : {}),
    ...(extra.store !== undefined ? { store: extra.store } : {}),
  }
}

function open(...args: Parameters<typeof options>): LogSession {
  return new LogSession(options(...args))
}

async function write(s: LogSession, text: string, authorTimeMs?: number, domain = 'notes'): Promise<string> {
  const topic = domain === 'notes' ? 'list' : 'secret'
  const res = await s.authorCommand({ domain, topic, command: 'add', input: text, ...(authorTimeMs !== undefined ? { authorTimeMs } : {}) })
  return res.factId
}

const finalTexts = (s: LogSession, domain = 'notes'): unknown[] => s.finalCommands(domain, { limit: 1000 }).map(c => c.parts[0]!.kind === 'command' ? (c.parts[0] as { input: unknown }).input : null)
const liveState = (s: LogSession, domain = 'notes', topic = 'list'): unknown => s.getEngine(domain).getTopicState(topic)

/** Every pair linked once, in order (a gossip round). */
async function gossip(...sessions: LogSession[]): Promise<void> {
  for (let i = 0; i < sessions.length; i++) for (let j = i + 1; j < sessions.length; j++) await reconcilePeerSessions(sessions[i]!, sessions[j]!)
}

/** Let `ms` pass, then have every signer sign what it owes and spread it. */
async function settle(clock: Clock, ms: number, ...sessions: LogSession[]): Promise<void> {
  clock.t += ms
  for (const s of sessions) await s.publishVotes()
  await gossip(...sessions)
}

describe('finality with no service', () => {
  it('orders by author time, converges after a partition and turns provisional writes final', async () => {
    const clock = { t: 10_000 }
    const owner = createLogIdentity()
    const admin = createLogIdentity()
    const writer = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, domains: [DOMAIN],
      initialAuthority: [
        ...admitAs(admin.publicKeyHex, 'admin'),
        ...admitAs(writer.publicKeyHex, 'writer'),
      ],
    })
    expect(genesis).not.toHaveProperty('notaryPublicKeyHex')
    const a = open(genesis, owner, clock)
    const b = open(genesis, admin, clock)
    const c = open(genesis, writer, clock)
    await a.ingestPeerFacts('authority', facts)
    await gossip(a, b, c)
    expect(b.authority?.can(writer.publicKeyHex, 'write', genesis.logId, Number.MAX_SAFE_INTEGER)).toBe(true)

    // A partition: {a} and {b, c} write concurrently
    clock.t += 10
    const fa = await write(a, 'a1', clock.t + 5)
    const fc = await write(c, 'c1', clock.t + 1)
    await gossip(b, c)
    const fb = await write(b, 'b1', clock.t + 3)
    expect(a.factStatus('notes', fa)).toBe('provisional')
    expect(a.finality('notes').finalThroughMs).toBeNull()

    // Healed: every replica folds the same authored order
    await gossip(a, b, c)
    for (const s of [a, b, c]) expect(liveState(s)).toEqual(['c1', 'b1', 'a1'])

    // The signers (owner and admin, a majority of two is both) list the writes; after the window
    // closes their closing statements make them final everywhere, the writer's replica included
    await settle(clock, 0, a, b, c)
    for (const s of [a, b, c]) for (const id of [fa, fb, fc]) expect(['accepted', 'provisional']).toContain(s.factStatus('notes', id))
    await settle(clock, SLACK + 10, a, b, c)
    for (const s of [a, b, c]) {
      expect(finalTexts(s)).toEqual(['c1', 'b1', 'a1'])
      for (const id of [fa, fb, fc]) expect(s.factStatus('notes', id)).toBe('final')
      expect(s.finality('notes').finalThroughMs).toBeGreaterThanOrEqual(clock.t - SLACK - 10)
    }
  }, 120_000)

  it('refuses a fact backdated behind a closed window, the same way on every replica', async () => {
    const clock = { t: 50_000 }
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, domains: [DOMAIN],
      initialAuthority: admitAs(writer.publicKeyHex, 'writer'),
    })
    const a = open(genesis, owner, clock)
    const w = open(genesis, writer, clock)
    await a.ingestPeerFacts('authority', facts)
    await gossip(a, w)
    clock.t += 10
    const early = await write(a, 'early')
    await settle(clock, 0, a, w)
    await settle(clock, SLACK + 10, a, w)
    expect(a.factStatus('notes', early)).toBe('final')
    const cut = a.finality('notes').finalThroughMs!

    // A write dated inside the final prefix, delivered after the window closed: refused as late
    const late = await write(w, 'backdated', cut - 5)
    await gossip(a, w)
    await settle(clock, 10, a, w)
    // Two devices that decided that time hand each other nothing dated in it
    expect(a.factStatus('notes', late)).toBe('unknown')
    await a.ingestPeerFacts('notes', (await w.peerFacts('notes', [late])).facts)
    for (const s of [a, w]) {
      expect(s.factStatus('notes', late)).toBe('refused')
      expect(s.refusalOf(late)?.code).toBe('late')
      expect(finalTexts(s)).toEqual(['early'])
      expect(liveState(s)).toEqual(['early'])
    }

    // A write within the open window is taken and becomes final
    const timely = await write(w, 'timely')
    await gossip(a, w)
    await settle(clock, 0, a, w)
    await settle(clock, SLACK + 10, a, w)
    for (const s of [a, w]) expect(s.factStatus('notes', timely)).toBe('final')
    expect(finalTexts(w)).toEqual(['early', 'timely'])
  }, 120_000)

  it('read evidence reports what factStatus and finality decide, and a refusal that leaves the state as it was is still announced', async () => {
    const clock = { t: 55_000 }
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, domains: [DOMAIN],
      initialAuthority: admitAs(writer.publicKeyHex, 'writer'),
    })
    const a = open(genesis, owner, clock)
    const w = open(genesis, writer, clock)
    await a.ingestPeerFacts('authority', facts)
    await gossip(a, w)
    const agrees = (s: LogSession, ids: readonly string[]) => {
      const e = s.readEvidence('notes'), f = s.finality('notes')
      const status = ids.map(id => s.factStatus('notes', id))
      expect(e.ordering).toEqual({
        state: e.ordering.provisional > 0 ? 'provisional' : 'final',
        finalThroughMs: f.finalThroughMs, final: f.finalCount, refused: f.refused,
        provisional: status.filter(x => x === 'provisional' || x === 'accepted').length,
      })
      expect(e.ordering.final).toBe(status.filter(x => x === 'final').length)
      expect(e.ordering.refused).toBe(status.filter(x => x === 'refused').length)
      expect(s.captureSnapshot().domains.get('notes')!.evidence).toEqual(e)
      return e
    }
    clock.t += 10
    const early = await write(a, 'early')
    expect(agrees(a, [early])).toMatchObject({ ordering: { state: 'provisional', final: 0, provisional: 1, refused: 0 }, computation: { kind: 'local-replay' }, availability: { kind: 'history-complete' } })
    await gossip(a, w)
    await settle(clock, 0, a, w)
    await settle(clock, SLACK + 10, a, w)
    expect(agrees(a, [early]).ordering).toMatchObject({ state: 'final', final: 1, provisional: 0, refused: 0 })
    const cut = a.finality('notes').finalThroughMs!
    const pending = await write(a, 'pending')
    expect(agrees(a, [early, pending]).ordering).toMatchObject({ state: 'provisional', final: 1, provisional: 1, refused: 0 })

    // A write dated inside the final prefix is refused on arrival: never folded, so no state moves,
    // and yet what the state rests on did (one refused), so the change is announced
    const announced: string[] = []
    const stop = a.onChange(domains => { announced.push(...domains) })
    const root = a.computeStateRoot()
    const late = await write(w, 'backdated', cut - 5)
    await a.ingestPeerFacts('notes', (await w.peerFacts('notes', [late])).facts)
    stop()
    expect(a.factStatus('notes', late)).toBe('refused')
    expect(a.computeStateRoot()).toBe(root)
    expect(agrees(a, [early, pending, late]).ordering).toMatchObject({ state: 'provisional', final: 1, provisional: 1, refused: 1 })
    expect(announced).toContain('notes')
    // A read of the past reports its own facts as decided now: the refusal counts from its time on
    const before = (await a.snapshotAt({ atMs: 55_001 })).snapshot.domains.get('notes')!.evidence
    expect(before.ordering).toMatchObject({ state: 'final', final: 0, provisional: 0, refused: 0 })
    const now = (await a.snapshotAt({ factId: pending })).snapshot.domains.get('notes')!.evidence
    expect(now).toEqual(a.readEvidence('notes'))
  }, 120_000)

  it('a signer never closes a window over its own write still being written: the write is listed, never refused as late', async () => {
    const clock = { t: 70_000 }
    const owner = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, domains: [DOMAIN] })
    const a = open(genesis, owner, clock)
    await a.ingestPeerFacts('authority', facts)
    clock.t += 10
    await write(a, 'before')
    // The write takes its time now, then waits (signing, the domain's lock: a loaded device can
    // wait longer than the window) while the signer's statement falls due past that window
    const writing = write(a, 'in flight')
    clock.t += SLACK + 10
    const statements = a.publishVotes()
    const id = await writing
    await statements
    await settle(clock, 10, a)
    await settle(clock, SLACK + 10, a)
    expect(a.refusalOf(id)).toBeUndefined()
    expect(a.factStatus('notes', id)).toBe('final')
    expect(finalTexts(a)).toEqual(['before', 'in flight'])
  }, 60_000)

  it('a write that reached the signer after its window closed is written again in the open window, never lost; one dated where asked stays refused', async () => {
    const clock = { t: 90_000 }
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, domains: [DOMAIN], initialAuthority: admitAs(writer.publicKeyHex, 'writer') })
    const a = open(genesis, owner, clock)
    const w = open(genesis, writer, clock)
    await a.ingestPeerFacts('authority', facts)
    await gossip(a, w)
    clock.t += 10
    resetPerfCounters()
    // Written by the clock while away from the signer, longer than the window
    const away = await write(w, 'while away')
    await settle(clock, SLACK + 10, a)
    await settle(clock, SLACK + 10, a)
    await gossip(a, w)
    await settle(clock, 10, a, w)
    expect(w.refusalOf(away)?.code).toBe('late')
    // Written again, once, in the open window, by itself: the same command, a new fact
    await w.requeueQuotaWrites()
    const again = w.revisedWrite(away)!
    expect(again).toBeDefined()
    expect(w.requeuePending(away)).toBe(false)
    expect(w.knownFact('notes', again)?.commandId).toBe(requestIdOf(w.knownFact('notes', away)!))
    expect(await w.requeueQuotaWrites()).toBe(0)
    await gossip(a, w)
    await settle(clock, 10, a, w)
    await settle(clock, SLACK + 10, a, w)
    for (const s of [a, w]) expect(s.factStatus('notes', again)).toBe('final')
    expect(finalTexts(w)).toEqual(['while away'])
    // Written again, never refused for good: the counter a bench holds at 0 stays there
    expect(perfCounters()['session.ownWrite.rewritten:late']).toBe(1)
    expect(perfCounters()['session.ownWrite.refused:late']).toBeUndefined()
    // Dated where the writer asked, behind the closed window: refused, and stays refused
    const backdated = await write(w, 'backdated', a.finality('notes').finalThroughMs! - 5)
    await gossip(a, w)
    await settle(clock, 10, a, w)
    expect(w.refusalOf(backdated)?.code).toBe('late')
    expect(w.requeuePending(backdated)).toBe(false)
    expect(await w.requeueQuotaWrites()).toBe(0)
    expect(finalTexts(w)).toEqual(['while away'])
    expect(perfCounters()['session.ownWrite.refused:late']).toBe(1)
  }, 60_000)

  it.each(['taken', 'refused'])('a late write whose withdrawal is open waits for the signers: the withdrawal is %s', async outcome => {
    const clock = { t: 90_000 }
    const owner = createLogIdentity(), writer = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, domains: [DOMAIN], initialAuthority: admitAs(writer.publicKeyHex, 'writer') })
    const a = open(genesis, owner, clock), w = open(genesis, writer, clock)
    await a.ingestPeerFacts('authority', facts)
    await gossip(a, w)
    clock.t += 10
    const away = await write(w, 'while away')
    for (let i = 0; i < 2; i++) await settle(clock, SLACK + 10, a)
    // The writer hears of the withdrawal before the signer does
    clock.t += 10
    const withdraw = createAuthorityFact({ logId: genesis.logId, author: owner, authorTimeMs: clock.t, assertions: [{ relation: 'withdraw', domain: 'notes', factIds: [away] }] })
    const statements = async () => { for (const domain of ['authority', 'notes']) await giveVotes(a, w, [domain]) }
    await w.ingestPeerFacts('authority', [withdraw])
    await statements()
    expect(w.refusalOf(away)?.code).toBe('late')
    expect([await w.requeueQuotaWrites(), w.requeuePending(away)]).toEqual([0, true])
    if (outcome === 'taken') await a.ingestPeerFacts('authority', [withdraw])
    // Something of its own to sign for, so its cut goes on
    await write(a, 'after')
    for (let i = 0; i < 2; i++) await settle(clock, SLACK + 10, a)
    await statements()
    await w.requeueQuotaWrites()
    expect(w.authority!.latest().registers.withdrawn.has(domainFactKey('notes', away))).toBe(outcome === 'taken')
    expect(w.revisedWrite(away) !== undefined).toBe(outcome === 'refused')
    expect(w.requeuePending(away)).toBe(false)
    expect(liveState(w)).toEqual(outcome === 'refused' ? ['while away'] : [])
  }, 60_000)

  it('a fact withdrawn after it was final leaves the final state of a device that hears of it over a link', async () => {
    const clock = { t: 60_000 }
    const owner = createLogIdentity()
    const reader = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, domains: [DOMAIN], initialAuthority: admitAs(reader.publicKeyHex, 'reader') })
    const store = new MemoryBytesStore()
    const a = open(genesis, owner, clock)
    const r = open(genesis, reader, clock, { store })
    await a.ingestPeerFacts('authority', facts)
    clock.t += 10
    const x = await write(a, 'x')
    await write(a, 'y')
    for (let i = 0; i < 2; i++) { await settle(clock, SLACK + 10, a); await gossip(a, r) }
    expect([liveState(a), liveState(r), finalTexts(r)]).toEqual([['x', 'y'], ['x', 'y'], ['x', 'y']])
    expect(await a.submitAuthority([{ relation: 'withdraw', domain: 'notes', factIds: [x] }])).toMatchObject({ ok: true })
    await write(a, 'z')
    for (let i = 0; i < 3; i++) { await settle(clock, SLACK + 10, a); await gossip(a, r) }
    // One that never saw it before the withdrawal has the same state as those that did
    const late = open(genesis, createLogIdentity(), clock)
    await gossip(a, late)
    expect([liveState(a), liveState(r), liveState(late)]).toEqual([['y', 'z'], ['y', 'z'], ['y', 'z']])
  }, 60_000)

  it('a withdrawal that comes after a fold broke off leaves the final state too', async () => {
    const clock = { t: 60_000 }
    const owner = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, domains: [DOMAIN] })
    const a = open(genesis, owner, clock)
    await a.ingestPeerFacts('authority', facts)
    clock.t += 10
    const x = await write(a, 'x')
    await write(a, 'y')
    for (let i = 0; i < 2; i++) await settle(clock, SLACK + 10, a)
    expect([liveState(a), finalTexts(a)]).toEqual([['x', 'y'], ['x', 'y']])
    // The fold of the next write breaks off: its live fold is gone, the final prefix stays
    const broken = vi.spyOn(DomainFoldEngine.prototype, 'fold').mockRejectedValue(new Error('BROKE_OFF'))
    await write(a, 'z').catch(() => undefined)
    broken.mockRestore()
    expect(await a.submitAuthority([{ relation: 'withdraw', domain: 'notes', factIds: [x] }])).toMatchObject({ ok: true })
    for (let i = 0; i < 2; i++) await settle(clock, SLACK + 10, a)
    expect((liveState(a) as string[]).includes('x')).toBe(false)
    expect((await a.queryFinal('notes', 'list', null) as { value?: unknown }).value ?? []).not.toContain('x')
  }, 60_000)

  it('a signer back from offline accepts what reached it meanwhile, but not what came after its statement', async () => {
    const clock = { t: 60_000 }
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, domains: [DOMAIN],
      initialAuthority: admitAs(writer.publicKeyHex, 'writer'),
    })
    const a = open(genesis, owner, clock)
    const w = open(genesis, writer, clock)
    await a.ingestPeerFacts('authority', facts)
    await gossip(a, w)
    // The only signer is away for longer than the window
    clock.t += 10
    const meanwhile = await write(w, 'meanwhile')
    clock.t += SLACK * 5
    await gossip(a, w)
    await settle(clock, 0, a, w)
    await settle(clock, SLACK + 10, a, w)
    for (const s of [a, w]) expect(s.factStatus('notes', meanwhile)).toBe('final')
    // Dated as long ago, but reaching the signer after it signed past that time: vetoed
    const behind = await write(w, 'behind', clock.t - SLACK * 3)
    await a.ingestPeerFacts('notes', (await w.peerFacts('notes', [behind])).facts)
    await gossip(a, w)
    await settle(clock, 10, a, w)
    for (const s of [a, w]) expect(s.refusalOf(behind)?.code).toBe('late')
    expect(finalTexts(a)).toEqual(['meanwhile'])
  }, 120_000)

  it('admits a new member over peers and lets its writes finalize', async () => {
    const clock = { t: 70_000 }
    const owner = createLogIdentity()
    const newcomer = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, domains: [DOMAIN] })
    const a = open(genesis, owner, clock)
    await a.ingestPeerFacts('authority', facts)
    clock.t += 10
    const admitted = await a.submitAuthority(admitAs(newcomer.publicKeyHex, 'writer'))
    expect(admitted.ok).toBe(true)
    const n = open(genesis, newcomer, clock)
    await gossip(a, n)
    expect(n.authority?.can(newcomer.publicKeyHex, 'write', genesis.logId, Number.MAX_SAFE_INTEGER)).toBe(true)
    await settle(clock, 0, a, n)
    await settle(clock, SLACK + 10, a, n)
    expect(n.factStatus('authority', admitted.ok ? admitted.factId : '')).toBe('final')
    clock.t += 10
    const id = await write(n, 'hello')
    await gossip(a, n)
    await settle(clock, 0, a, n)
    await settle(clock, SLACK + 10, a, n)
    expect(a.factStatus('notes', id)).toBe('final')
    expect(finalTexts(a)).toEqual(['hello'])
  }, 120_000)

  it('rotates a private group key and folds the new epoch over peers', async () => {
    const clock = { t: 90_000 }
    const owner = createLogIdentity()
    const member = createLogIdentity()
    const group = bytesToHex(sha256Sync(utf8('test:group')))
    const key1 = generateEpochKey()
    const secret: DomainOptions = { domain: 'secret', privacy: { content: { group } }, isDefaultDomain: false, topics: ['secret'] }
    const { genesis, facts } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, domains: [DOMAIN, secret],
      initialAuthority: admitAs(member.publicKeyHex, 'writer'),
      initialGroups: [groupEpoch(group, key1)],
    })
    const a = open(genesis, owner, clock)
    const m = open(genesis, member, clock)
    await a.ingestPeerFacts('authority', facts)
    for (const s of [a, m]) s.setGroupKey(group, 1, key1)
    await gossip(a, m)
    clock.t += 10
    await write(m, 's1', undefined, 'secret')
    await gossip(a, m)
    expect(liveState(a, 'secret', 'secret')).toEqual(['s1'])

    // The owner starts epoch 2; the key reaches the member out of band (no lockbox service here)
    const key2 = generateEpochKey()
    const rotated = await a.submitAuthority([{ relation: 'group_epoch', ...groupEpoch(group, key2, 2) }])
    expect(rotated.ok).toBe(true)
    a.setGroupKey(group, 2, key2)
    m.setGroupKey(group, 2, key2)
    clock.t += 10
    await write(a, 's2', undefined, 'secret')
    await gossip(a, m)
    await settle(clock, 0, a, m)
    await settle(clock, SLACK + 10, a, m)
    for (const s of [a, m]) {
      expect(liveState(s, 'secret', 'secret')).toEqual(['s1', 's2'])
      expect(finalTexts(s, 'secret')).toEqual(['s1', 's2'])
    }
  }, 120_000)

  it("keeps one writer's offline batch in program order, writes and deletes, with the clock standing still", async () => {
    const clock = { t: 100_000 }
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, domains: [DOMAIN],
      initialAuthority: admitAs(writer.publicKeyHex, 'writer'),
    })
    const a = open(genesis, owner, clock)
    const w = open(genesis, writer, clock)
    await a.ingestPeerFacts('authority', facts)
    await gossip(a, w)
    // Offline: 20 writes in one millisecond, alternating adds and deletes; author times increase
    clock.t += 10
    const program: string[] = []
    for (let i = 0; i < 20; i++) {
      const text = i % 3 === 2 ? `delete:${i - 1}` : `add:${i}`
      program.push(text)
      await write(w, text)
    }
    expect(new Set(w.peerItems('notes').map(i => i.timestamp)).size).toBe(20)
    await gossip(a, w)
    await settle(clock, 0, a, w)
    // The batch's author times run 19 ms past the clock: its last window closes 19 ms later too
    await settle(clock, SLACK + 30, a, w)
    for (const s of [a, w]) {
      expect(liveState(s)).toEqual(program)
      expect(finalTexts(s)).toEqual(program)
    }
  }, 120_000)

  it('keeps finality across a reopen from the device store', async () => {
    const clock = { t: 110_000 }
    const owner = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, domains: [DOMAIN] })
    const store = new MemoryBytesStore()
    const a = open(genesis, owner, clock, { store })
    await a.ingestPeerFacts('authority', facts)
    clock.t += 10
    await write(a, 'x')
    await write(a, 'y')
    await settle(clock, 0, a)
    await settle(clock, SLACK + 10, a)
    expect(finalTexts(a)).toEqual(['x', 'y'])
    const through = a.finality('notes').finalThroughMs
    await a.flush()
    const again = await LogSession.open(options(genesis, owner, clock, { store }))
    expect(again.finality('notes').finalThroughMs).toBe(through)
    expect(finalTexts(again)).toEqual(['x', 'y'])
  }, 120_000)

  it('finalizes with a committee quorum and not without one', async () => {
    const clock = { t: 130_000 }
    const owner = createLogIdentity()
    const k = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const { genesis, facts } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY,
      domains: [{ ...DOMAIN, finality: committeePolicy(k.map(x => x.publicKeyHex), 2, { slackMs: SLACK, intervalMs: 0 }) }],
    })
    const a = open(genesis, owner, clock)
    const s1 = open(genesis, k[0]!, clock)
    const s2 = open(genesis, k[1]!, clock)
    await a.ingestPeerFacts('authority', facts)
    await gossip(a, s1, s2)
    clock.t += 10
    const id = await write(a, 'c')
    await gossip(a, s1, s2)
    // Two members list it in its window (the third never shows up): a quorum of two, but the
    // domain's binding is known only through the authority domain's final cut (a rotation could
    // still apply there), so the fact is decided once the owner's statements make that cut pass it
    await settle(clock, 0, s1, s2)
    await gossip(a, s1, s2)
    expect(a.factStatus('notes', id)).toBe('provisional')
    // The added latency (docs/PERFORMANCE.md): the quorum listed the fact as it was written; the
    // owner signs every 100 ms here (its interval). Acceptance comes with the authority domain's
    // first statement a slack past the fact: slack plus at most one authority interval
    const quorumAt = clock.t
    while (a.factStatus('notes', id) !== 'accepted') {
      expect(clock.t - quorumAt).toBeLessThan(10 * SLACK)
      await settle(clock, 100, a)
      await gossip(a, s1, s2)
    }
    const added = clock.t - quorumAt
    expect(added).toBeGreaterThanOrEqual(SLACK)
    expect(added).toBeLessThanOrEqual(SLACK + 100)
    // One closes its window: refusing would take two, so the cut waits for a second
    await settle(clock, SLACK + 10, s1)
    await gossip(a, s1)
    expect(a.factStatus('notes', id)).toBe('accepted')
    expect(a.finality('notes').waitingOn).toEqual(expect.arrayContaining([k[1]!.publicKeyHex, k[2]!.publicKeyHex]))
    await settle(clock, 0, s2)
    await gossip(a, s1, s2)
    expect(a.factStatus('notes', id)).toBe('final')
  }, 120_000)
  it('a verifier rotation applies only once the authority domain is final behind it; earlier facts keep their binding', async () => {
    const clock = { t: 150_000 }
    const owner = createLogIdentity()
    const notary = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, domains: [DOMAIN], finality: POLICY })
    const a = open(genesis, owner, clock)
    const n = open(genesis, notary, clock)
    await a.ingestPeerFacts('authority', facts)
    clock.t += 10
    const before = await write(a, 'before')
    await settle(clock, SLACK + 10, a)
    await settle(clock, SLACK + 10, a)
    expect(a.factStatus('notes', before)).toBe('final')
    // The owner rotates notes to a notary; the rotation starts a segment after its author time
    clock.t += 10
    await a.submitAuthority([{ relation: 'domain_finality', domain: 'notes', verifier: anchorBinding(notaryPolicy(notary.publicKeyHex, { slackMs: SLACK, intervalMs: 0 })) }])
    clock.t += 10
    const after = await write(a, 'after')
    await gossip(a, n)
    // Not yet final behind the rotation: notes is judged by its genesis binding only
    expect(a.finalityRecord('notes').segments).toHaveLength(1)
    await settle(clock, SLACK + 10, a)
    await settle(clock, SLACK + 10, a)
    // Final behind it: two segments. The owner's statements no longer decide the later write
    const record = a.finalityRecord('notes')
    expect(record.segments.map(s => s.program)).toEqual([record.segments[0]!.program, record.segments[0]!.program])
    expect(record.segments[1]!.bindingRef).not.toBe(record.segments[0]!.bindingRef)
    expect(a.factStatus('notes', before)).toBe('final')
    expect(a.factStatus('notes', after)).toBe('provisional')
    expect(a.finality('notes').waitingOn).toEqual([notary.publicKeyHex])
    // The notary's statements do
    await settle(clock, 0, n)
    await settle(clock, SLACK + 10, n)
    await gossip(a, n)
    expect(a.factStatus('notes', after)).toBe('final')
    expect(record.segments[0]!.accepted.has(before)).toBe(true)
  }, 120_000)
})

/** `wasm` with a custom section appended: the same program, another build (another ref). */
function withCustomSection(wasm: Uint8Array, name: string, payload: string): Uint8Array {
  const body = [name.length, ...utf8(name), ...utf8(payload)]
  return new Uint8Array([...wasm, 0, body.length, ...body])
}

describe('finality verifiers named through the registry', () => {
  it('a binding to another build of the verifier, inline in its registry entry, decides from its segment on; one whose body is not to be had decides nothing and holds no write', async () => {
    const clock = { t: 150_000 }
    const owner = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, domains: [DOMAIN, { domain: 'other', topics: ['secret'] }], finality: POLICY })
    const a = open(genesis, owner, clock)
    await a.ingestPeerFacts('authority', facts)
    const wasm = new Uint8Array(readFileSync(resolve(import.meta.dirname, '../wasm/finality-anchor-quorum.wasm')))
    const variant = withCustomSection(wasm, 'build', 'variant 2')
    const ref = programRef(variant)
    const absent = programRef(withCustomSection(wasm, 'build', 'never published'))
    clock.t += 10
    // An inline body that does not hash to its ref is refused with the fact
    expect(await a.submitAuthority([{ relation: 'registry_entry', registry: 'finality', name: 'aq-bad', ref: absent, profile: ANCHOR_QUORUM_PROFILE, body: variant }])).toMatchObject({ ok: false, code: 'PROGRAM_BODY_MISMATCH' })
    expect(await a.submitAuthority([
      { relation: 'registry_entry', registry: 'finality', name: 'aq-2', ref, profile: ANCHOR_QUORUM_PROFILE, body: variant },
      { relation: 'registry_entry', registry: 'finality', name: 'aq-absent', ref: absent, profile: ANCHOR_QUORUM_PROFILE },
      // A domain binds only a verifier it lists
      { relation: 'domain_uses', domain: 'notes', uses: [...STANDARD_USES, 'aq-2'].sort() },
      { relation: 'domain_uses', domain: 'other', uses: [...STANDARD_USES, 'aq-absent'].sort() },
    ])).toMatchObject({ ok: true })
    clock.t += 10
    expect(await a.submitAuthority([
      { relation: 'domain_finality', domain: 'notes', verifier: { verifier: 'aq-2', policy: POLICY } },
      { relation: 'domain_finality', domain: 'other', verifier: { verifier: 'aq-absent', policy: POLICY } },
    ])).toMatchObject({ ok: true })
    clock.t += 10
    // Rotating aq-2 later leaves the binding on the build it resolved to where it started
    expect(await a.submitAuthority([{ relation: 'registry_entry', registry: 'finality', name: 'aq-2', ref: absent, profile: ANCHOR_QUORUM_PROFILE }])).toMatchObject({ ok: true })
    clock.t += 10
    const w = await write(a, 'x')
    const o = await write(a, 'y', undefined, 'other')
    for (let i = 0; i < 3; i++) {
      await settle(clock, SLACK + 10, a)
      await verifierProgramsSettled()
    }
    await settle(clock, SLACK + 10, a)
    // notes: the genesis segment ran the standard build, the new one the variant (in the sandbox: no jet names it)
    expect(a.finalityRecord('notes').segments.map(s => s.program)).toEqual([ANCHOR_QUORUM_PROGRAM_REF, ref])
    expect(a.factStatus('notes', w)).toBe('final')
    // other: its new segment cannot load its program; the write folds and stays provisional
    expect(a.finalityRecord('other').segments.map(s => s.program)).toEqual([ANCHOR_QUORUM_PROGRAM_REF, absent])
    expect(a.factStatus('other', o)).toBe('provisional')
    expect(liveState(a, 'other', 'secret')).toEqual(['y'])
  }, 120_000)
})

describe('finality program bodies from peers', () => {
  it('a body only a linked peer holds is fetched from it, checked, kept and served on, while a silent peer is not waited for; one nobody holds is unavailable at once and holds no write', async () => {
    const clock = { t: 150_000 }
    const owner = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, domains: [DOMAIN, { domain: 'other', topics: ['secret'] }], finality: POLICY })
    const modules = () => ({ cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox: new QuickJsSandbox() })
    const o = open(genesis, owner, clock)
    await o.ingestPeerFacts('authority', facts)
    const wasm = new Uint8Array(readFileSync(resolve(import.meta.dirname, '../wasm/finality-anchor-quorum.wasm')))
    // A build of its own, so no other test in this process has compiled it already
    const variant = withCustomSection(wasm, 'build', 'held by one peer only')
    const ref = programRef(variant)
    const absent = programRef(withCustomSection(wasm, 'build', 'held by nobody'))
    clock.t += 10
    // Registry entries without inline bodies
    expect(await o.submitAuthority([
      { relation: 'registry_entry', registry: 'finality', name: 'aq-peer', ref, profile: ANCHOR_QUORUM_PROFILE },
      { relation: 'registry_entry', registry: 'finality', name: 'aq-none', ref: absent, profile: ANCHOR_QUORUM_PROFILE },
      { relation: 'domain_uses', domain: 'notes', uses: [...STANDARD_USES, 'aq-peer'].sort() },
      { relation: 'domain_uses', domain: 'other', uses: [...STANDARD_USES, 'aq-none'].sort() },
    ])).toMatchObject({ ok: true })
    // The peer holds the body in its own store and knows the registry, but not the bindings (it never runs the build itself)
    const peerModules = modules()
    await putBlobDag(peerModules.cas, variant, 'public')
    const peer = new LogSession({ ...options(genesis, createLogIdentity(), clock), modules: peerModules })
    const authority = o.peerItems('authority').map(i => i.id)
    await peer.ingestPeerFacts('authority', (await o.peerFacts('authority', authority)).facts)
    clock.t += 10
    expect(await o.submitAuthority([
      { relation: 'domain_finality', domain: 'notes', verifier: { verifier: 'aq-peer', policy: POLICY } },
      { relation: 'domain_finality', domain: 'other', verifier: { verifier: 'aq-none', policy: POLICY } },
    ])).toMatchObject({ ok: true })
    clock.t += 10
    const w = await write(o, 'x')
    const y = await write(o, 'y', undefined, 'other')

    const bModules = modules()
    const b = new LogSession({ ...options(genesis, createLogIdentity(), clock), modules: bModules })
    await b.ingestPeerFacts('authority', facts)
    // A source silent about the peer's body, which gives up after a link's body timeout: asked at the same time as the peer, it holds nothing up
    let silentAsked = 0
    b.attachBodyPeer({
      fetchBody: (asked, opts) => {
        if (asked !== ref) return Promise.resolve(null)
        silentAsked += 1
        return new Promise(done => {
          const timer = setTimeout(() => done(null), PEER_BODY_TIMEOUT_MS)
          opts?.signal?.addEventListener('abort', () => { clearTimeout(timer); done(null) }, { once: true })
        })
      },
    })
    const [left, right] = memoryFrameLanePair()
    const stop = new AbortController()
    const violations: string[] = []
    const serving = new PeerFactLink({ session: peer, lane: left, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal })
    const asking = new PeerFactLink({ session: b, lane: right, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal, onViolation: e => violations.push(e.message) })
    serving.start()
    asking.start()
    const started = Date.now()
    for (let i = 0; i < 4; i++) {
      clock.t += SLACK + 10
      await o.publishVotes()
      await gossip(o, b)
      await verifierProgramsSettled()
    }
    await settle(clock, SLACK + 10, o, b)
    // Well inside one body timeout (10 s): neither the silent source nor the peer without `absent` was waited out
    expect(Date.now() - started).toBeLessThan(8_000)
    expect(b.finalityRecord('notes').segments.map(s => s.program)).toEqual([ANCHOR_QUORUM_PROGRAM_REF, ref])
    // Decided by the build the peer gave, and final: 'other' holds no one back (the log takes no guest
    // writes, so its public domains keep their own cuts)
    expect(b.finalityRecord('notes').decisions.get(w)).toBe('accepted')
    expect(b.factStatus('notes', w)).toBe('final')
    expect(silentAsked).toBeGreaterThan(0)
    expect(asking.stats.bodyBytesReceived).toBeGreaterThanOrEqual(variant.byteLength)
    expect(violations).toEqual([])
    // Kept in this device's store, so it serves the body on from its own copy
    expect(await readBlobDag(bModules.cas, parseCasRef(ref), 'public')).toEqual(variant)
    expect(await b.peerProgramBody(ref)).toEqual(variant)
    // other: nobody holds its build; the segment decides nothing and the write folds, provisional
    expect(b.finalityRecord('other').segments.map(s => s.program)).toEqual([ANCHOR_QUORUM_PROGRAM_REF, absent])
    expect(b.factStatus('other', y)).toBe('provisional')
    expect(liveState(b, 'other', 'secret')).toEqual(['y'])
    stop.abort()
  }, 120_000)
})

describe('finality program body sources', () => {
  /**
   * A replica with the given body sources, one write in a domain bound to a verifier build (`tag`
   * names it, so no other test has compiled it) whose registry entry carries no body.
   */
  async function replicaNeedingBody(tag: string, sources: (variant: Uint8Array) => Parameters<LogSession['attachBodyPeer']>[0][]) {
    const clock = { t: 150_000 }
    const owner = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, domains: [DOMAIN], finality: POLICY })
    const o = open(genesis, owner, clock)
    await o.ingestPeerFacts('authority', facts)
    const wasm = new Uint8Array(readFileSync(resolve(import.meta.dirname, '../wasm/finality-anchor-quorum.wasm')))
    const variant = withCustomSection(wasm, 'build', tag)
    const ref = programRef(variant)
    clock.t += 10
    expect(await o.submitAuthority([
      { relation: 'registry_entry', registry: 'finality', name: 'aq-peer', ref, profile: ANCHOR_QUORUM_PROFILE },
      { relation: 'domain_uses', domain: 'notes', uses: [...STANDARD_USES, 'aq-peer'].sort() },
    ])).toMatchObject({ ok: true })
    clock.t += 10
    expect(await o.submitAuthority([{ relation: 'domain_finality', domain: 'notes', verifier: { verifier: 'aq-peer', policy: POLICY } }])).toMatchObject({ ok: true })
    clock.t += 10
    await write(o, 'x')
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const b = new LogSession({ ...options(genesis, createLogIdentity(), clock), modules: { cas, sandbox: new QuickJsSandbox() } })
    await b.ingestPeerFacts('authority', facts)
    for (const source of sources(variant)) b.attachBodyPeer(source)
    await settle(clock, SLACK + 10, o, b)
    return { b, cas, ref, variant }
  }

  it('asks every source for a body at once: one that has not answered holds back no other', async () => {
    const asked: string[] = []
    let answerFirst: (body: null) => void = () => undefined
    let firstAsked: () => void = () => undefined
    const reached = new Promise<void>(done => { firstAsked = done })
    const { ref } = await replicaNeedingBody('asked at once', variant => {
      return [
        { fetchBody: wanted => { asked.push(`first ${wanted}`); firstAsked(); return new Promise(done => { answerFirst = done }) } },
        { fetchBody: wanted => { asked.push(`second ${wanted}`); return Promise.resolve(variant) } },
      ]
    })
    await reached
    // The first source is still silent
    expect(asked).toEqual([`first ${ref}`, `second ${ref}`])
    answerFirst(null)
    await verifierProgramsSettled()
  }, 120_000)

  it('keeps a body a peer gave in this device\'s store, and serves it on from there', async () => {
    // The source answers for bodies only: nothing else brings the bytes into the store
    let asked = 0
    const { b, cas, ref, variant } = await replicaNeedingBody('kept by the asker', body => [
      { fetchBody: () => { asked += 1; return Promise.resolve(body) } },
    ])
    await verifierProgramsSettled()
    expect(asked).toBe(1)
    expect(await readBlobDag(cas, parseCasRef(ref), 'public')).toEqual(variant)
    expect(await b.peerProgramBody(ref)).toEqual(variant)
  }, 120_000)
})

describe('the cut and equivocating signers', () => {
  it('a late minority listing of a fact the others refused, which no replica here holds, leaves the cut where it was, warm and after a reopen', async () => {
    const clock = { t: 150_000 }
    const owner = createLogIdentity()
    const k = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const { genesis, facts } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, domains: [DOMAIN],
      finality: committeePolicy(k.map(x => x.publicKeyHex), 2, { slackMs: SLACK, intervalMs: 0 }),
    })
    const store = new MemoryBytesStore()
    const a = open(genesis, owner, clock, { store })
    const s1 = open(genesis, k[0]!, clock)
    const s2 = open(genesis, k[1]!, clock)
    await a.ingestPeerFacts('authority', facts)
    await gossip(a, s1, s2)
    clock.t += 10
    await write(a, 'x')
    await gossip(a, s1, s2)
    await settle(clock, 0, s1, s2)
    await settle(clock, SLACK + 10, s1, s2)
    await gossip(a, s1, s2)
    expect(finalTexts(a)).toEqual(['x'])
    const cut = a.finality('notes').finalThroughMs!
    // The third member, silent so far, lists a fact dated inside the final prefix that never
    // reached anyone here: its one accept against two vetoes, refused
    const unseen = bytesToHex(sha256Sync(utf8('never delivered')))
    const late = await signedVote(k[2]!, { logId: genesis.logId, domain: 'notes', at: clock.t, list: [[unseen, cut - 5]], closed: clock.t - SLACK })
    expect(await a.ingestPeerVotes('notes', [late.entry])).toMatchObject({ rejected: 0 })
    expect(a.finality('notes').finalThroughMs).toBe(cut)
    expect(finalTexts(a)).toEqual(['x'])
    // Cold: the same votes read back from the store give the same cut
    await a.flush()
    const again = await LogSession.open(options(genesis, owner, clock, { store }))
    expect(again.finality('notes').finalThroughMs).toBe(cut)
    expect(finalTexts(again)).toEqual(['x'])
  }, 120_000)

  it('a weighted committee: the heavy member alone accepts and seals, and its veto refuses what the two light members of three accepted', async () => {
    const clock = { t: 190_000 }
    const owner = createLogIdentity()
    const k = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    // k0 weighs 3, k1 and k2 1 each: W = 5, q = 3, no equivocators, so refusing and sealing take 3
    const { genesis, facts } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, domains: [DOMAIN],
      finality: committeePolicy([{ key: k[0]!.publicKeyHex, weight: 3 }, k[1]!.publicKeyHex, k[2]!.publicKeyHex], 3, { slackMs: SLACK, intervalMs: 0, equivocators: 0 }),
    })
    const a = open(genesis, owner, clock)
    const [s0, s1, s2] = k.map(x => open(genesis, x, clock)) as [LogSession, LogSession, LogSession]
    await a.ingestPeerFacts('authority', facts)
    await gossip(a, s0, s1, s2)
    clock.t += 10
    // Only the heavy member hears of it: it lists it in its window, then closes the window
    const heavy = await write(a, 'h')
    await gossip(a, s0)
    await settle(clock, 0, s0)
    await settle(clock, SLACK + 10, s0)
    await gossip(a, s0)
    expect(a.factStatus('notes', heavy)).toBe('final')
    // Two light members of three list the next one in its window (weight 2 < q). The heavy member
    // never hears of it: its next statement, past that window, lists only its own later write and
    // so vetoes this one with weight 3
    const light = await write(a, 'l')
    await gossip(a, s1, s2)
    await settle(clock, 0, s1, s2)
    clock.t += SLACK + 10
    const later = await write(s0, 'm')
    await settle(clock, 0, s0)
    await settle(clock, SLACK + 10, s0)
    await gossip(a, s0, s1, s2)
    expect(a.factStatus('notes', light)).toBe('refused')
    expect(a.factStatus('notes', later)).toBe('final')
    expect(finalTexts(a)).toEqual(['h', 'm'])
  }, 120_000)

  it('with four members tolerating one equivocator, a fact whose votes split two and two stays pending for good, shown provisionally, and the cut waits before it', async () => {
    const clock = { t: 170_000 }
    const owner = createLogIdentity()
    const k = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const { genesis, facts } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, domains: [DOMAIN],
      // A committee of four tolerates floor(3 / 3) = 1 equivocator unless it says otherwise
      finality: committeePolicy(k.map(x => x.publicKeyHex), 'majority', { slackMs: SLACK, intervalMs: 0 }),
    })
    const a = open(genesis, owner, clock)
    const [s1, s2, s3, s4] = k.map(x => open(genesis, x, clock))
    await a.ingestPeerFacts('authority', facts)
    await gossip(a, s1!, s2!, s3!, s4!)
    clock.t += 10
    const id = await write(a, 'p')
    // Only the first member hears of it in its window; two more close the window without it
    await gossip(a, s1!)
    await settle(clock, 0, s1!)
    await settle(clock, SLACK + 10, s2!, s3!)
    await gossip(a, s1!, s2!, s3!)
    // One accept, two vetoes of four: refusing takes three, accepting three. Pending, not refused
    expect(a.factStatus('notes', id)).toBe('provisional')
    expect(liveState(a)).toEqual(['p'])
    expect(a.finality('notes').finalThroughMs ?? Number.NEGATIVE_INFINITY).toBeLessThan(clock.t - SLACK - 10)
    expect(a.finality('notes').waitingOn).toContain(k[3]!.publicKeyHex)
    // The fourth was offline and accepts what reached the log meanwhile: two accepts, two vetoes.
    // Neither quorum (three) can be reached any more: pending for good, never a refusal and never a wait
    await gossip(a, s4!)
    await settle(clock, 0, s4!)
    await gossip(a, s1!, s2!, s3!, s4!)
    expect(a.factStatus('notes', id)).toBe('provisional')
    expect(liveState(a)).toEqual(['p'])
    expect(a.finality('notes').finalThroughMs ?? Number.NEGATIVE_INFINITY).toBeLessThan(clock.t - SLACK - 10)
    // Withdrawn, it is in no state; the cut stays the same with it and without
    expect(await a.submitAuthority([{ relation: 'withdraw', domain: 'notes', factIds: [id] }])).toMatchObject({ ok: true })
    await gossip(a, s1!, s2!, s3!, s4!)
    for (let i = 0; i < 2; i++) await settle(clock, SLACK + 10, a, s1!, s2!, s3!, s4!)
    const without = open(genesis, createLogIdentity(), clock)
    await without.ingestPeerFacts('authority', [...a.authority!.facts().values()])
    for (const domain of ['authority', 'notes']) await giveVotes(a, without, [domain])
    expect(without.knownFact('notes', id)).toBeUndefined()
    expect([liveState(a), liveState(without)]).toEqual([[], []])
    expect(a.finality('authority').finalThroughMs!).toBeGreaterThan(clock.t - 3 * SLACK)
    expect(without.finality('notes').finalThroughMs).toBe(a.finality('notes').finalThroughMs)
  }, 120_000)

  it.each([3, 2, 1].flatMap(listers => (['too early', 'too late', 'far too late'] as const).map(lie => [listers, lie] as const)))('a withdrawn fact %i of three honest members list, and one lies about as dated %s, moves the cut of a device without it as of one with it', async (listers, lie) => {
    const clock = { t: 170_000 }
    const owner = createLogIdentity()
    const k = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const { genesis, facts } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, domains: [DOMAIN],
      finality: committeePolicy(k.map(x => x.publicKeyHex), 'majority', { slackMs: SLACK, intervalMs: 0 }),
    })
    const a = open(genesis, owner, clock)
    const honest = k.slice(0, 3).map(x => open(genesis, x, clock))
    await a.ingestPeerFacts('authority', facts)
    await gossip(a, ...honest)
    clock.t += 100
    const id = await write(a, 'x'), t = a.knownFact('notes', id)!.authorTime!
    // The fourth member's own chain: it lists the fact at another time, then only closes
    let last: string | null = null
    const lies = async (list: readonly (readonly [string, number])[] = []) => {
      const { id: next, entry } = await signedVote(k[3]!, { logId: genesis.logId, domain: 'notes', at: clock.t, after: last, list, closed: clock.t - SLACK })
      last = next
      expect((await a.ingestPeerVotes('notes', [entry])).accepted).toHaveLength(1)
    }
    // The others hear of a later write alone, so they close the window of the first without it
    const heard = honest.slice(0, listers), deaf = honest.slice(listers)
    clock.t += 1
    const y = await write(a, 'y')
    for (const s of deaf) await s.ingestPeerFacts('notes', [a.knownFact('notes', y)!])
    await gossip(a, ...heard)
    await settle(clock, 0, ...heard)
    await lies([[id, lie === 'too early' ? t - 50 : lie === 'too late' ? t + SLACK / 2 : t + 20 * SLACK]])
    for (const s of deaf) await s.publishVotes()
    clock.t += SLACK + 10
    for (const s of deaf) await s.publishVotes()
    const all = [a, ...honest]
    await gossip(...all)
    expect(await a.submitAuthority([{ relation: 'withdraw', domain: 'notes', factIds: [id] }])).toMatchObject({ ok: true })
    await gossip(...all)
    for (let i = 0; i < 4; i++) {
      await settle(clock, SLACK + 10, ...all)
      await lies()
      const without = open(genesis, createLogIdentity(), clock)
      await without.ingestPeerFacts('authority', [...a.authority!.facts().values()])
      await without.ingestPeerFacts('notes', [a.knownFact('notes', y)!])
      for (const domain of ['authority', 'notes']) await giveVotes(a, without, [domain])
      expect(without.knownFact('notes', id)).toBeUndefined()
      // From the round on in which the withdrawal is final
      const final = a.authority!.atTime(a.finality('authority').finalThroughMs!).registers.withdrawn.has(domainFactKey('notes', id))
      expect(final || i === 0).toBe(true)
      if (final) expect([liveState(without), without.finality('notes').finalThroughMs]).toEqual([['y'], a.finality('notes').finalThroughMs])
    }
    // However its votes stood, also split for good (two of the honest ones against one): it holds nothing any more
    expect([a.factStatus('notes', id), a.factStatus('notes', y)]).toEqual(['refused', 'final'])
    expect(a.finality('notes').finalThroughMs!).toBeGreaterThan(t)
    // Refused as late as well, it is not written again: it was withdrawn
    expect([liveState(a), await a.requeueQuotaWrites(), a.revisedWrite(id)]).toEqual([['y'], 0, undefined])
  }, 60_000)
})

describe('facts dated before the genesis', () => {
  it('are refused as before_genesis at once on every replica, never fold, never hold the cut, and stay refused after a reopen', async () => {
    const clock = { t: 190_000 }
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, domains: [DOMAIN],
      initialAuthority: admitAs(writer.publicKeyHex, 'writer'),
    })
    const store = new MemoryBytesStore()
    const a = open(genesis, owner, clock, { store })
    const w = open(genesis, writer, clock)
    await a.ingestPeerFacts('authority', facts)
    await gossip(a, w)
    clock.t += 10
    const ok = await write(w, 'ok')
    // The writer's own session will not author one; a peer with a skewed clock (or a forger) signs it directly
    const early = signFact({ v: 1, author: writer.publicKey, authorTime: genesis.createdAtMs - 5_000, target: { kind: 'log', logId: genesis.logId }, label: 'public',
      parts: [{ kind: 'command', topic: 'list', command: 'add', input: 'early' }], nonce: new Uint8Array(12) }, writer.signingSeed)
    const earlyId = computeFactId(early)
    await expect(write(w, 'refused here', genesis.createdAtMs - 1)).rejects.toThrow(/AUTHOR_TIME_BEFORE_GENESIS/u)
    await a.ingestPeerFacts('notes', [early])
    await gossip(a, w)
    // Decided with no signer's vote: refused, out of the live fold, on both replicas
    for (const s of [a, w]) {
      expect(s.factStatus('notes', earlyId)).toBe('refused')
      expect(s.refusalOf(earlyId)?.code).toBe('before_genesis')
      expect(liveState(s)).toEqual(['ok'])
    }
    // An authority fact dated before the genesis likewise
    const auth = createAuthorityFact({ logId: genesis.logId, author: owner, authorTimeMs: genesis.createdAtMs - 1, assertions: admitAs(createLogIdentity().publicKeyHex, 'reader') })
    await a.ingestPeerFacts('authority', [auth])
    expect(a.factStatus('authority', computeFactId(auth))).toBe('refused')
    expect(a.refusalOf(computeFactId(auth))?.code).toBe('before_genesis')
    // The cut passes it: the later write becomes final
    await settle(clock, 0, a, w)
    await settle(clock, SLACK + 10, a, w)
    for (const s of [a, w]) {
      expect(s.factStatus('notes', ok)).toBe('final')
      expect(s.factStatus('notes', earlyId)).toBe('refused')
      expect(finalTexts(s)).toEqual(['ok'])
    }
    const cut = a.finality('notes').finalThroughMs
    expect(cut).toBeGreaterThan(genesis.createdAtMs)
    // Cold: read back from the device store, the same decisions and cut
    await a.flush()
    const again = await LogSession.open(options(genesis, owner, clock, { store }))
    expect(again.factStatus('notes', earlyId)).toBe('refused')
    expect(again.refusalOf(earlyId)?.code).toBe('before_genesis')
    expect(again.factStatus('authority', computeFactId(auth))).toBe('refused')
    expect(finalTexts(again)).toEqual(['ok'])
    expect(liveState(again)).toEqual(['ok'])
    expect(again.finality('notes').finalThroughMs).toBe(cut)
  }, 120_000)

  it('a service refuses to store one (BEFORE_GENESIS) and stores the same write dated at the genesis', async () => {
    const clock = { t: 1_700_000_000_000 }
    const notary = createLogIdentity()
    const service = new LogService({ identity: notary, store: new MemoryBytesStore(), now: () => clock.t, autoVote: false })
    const owner = createLogIdentity()
    const genesis = await createLog(service, { creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, domains: [DOMAIN], finality: notaryPolicy(notary.publicKeyHex, { slackMs: SLACK, intervalMs: 0 }) })
    const fact = (authorTime: number) => signFact({ v: 1, author: owner.publicKey, authorTime, target: { kind: 'log', logId: genesis.logId }, label: 'public',
      parts: [{ kind: 'command', topic: 'list', command: 'add', input: authorTime }] }, owner.signingSeed)
    const before = await service.submitEntry(genesis.logId, { domain: 'notes', publicFact: fact(genesis.createdAtMs - 1) })
    expect(before).toMatchObject({ ok: false, code: 'BEFORE_GENESIS' })
    expect(await service.submitEntry(genesis.logId, { domain: 'notes', publicFact: fact(genesis.createdAtMs) })).toMatchObject({ ok: true })
    const auth = (t: number) => createAuthorityFact({ logId: genesis.logId, author: owner, authorTimeMs: t, assertions: admitAs(createLogIdentity().publicKeyHex, 'reader') })
    expect(await service.submitAuthorityFact(genesis.logId, auth(genesis.createdAtMs - 1))).toMatchObject({ ok: false, code: 'BEFORE_GENESIS' })
    expect(await service.submitAuthorityFact(genesis.logId, auth(genesis.createdAtMs + 1))).toMatchObject({ ok: true })
  }, 120_000)
})

describe('finality with an untrusted service', () => {
  it('a notary is just one signer: its votes finalize, and a relay that reorders and drops cannot change the order', async () => {
    const clock = { t: 1_700_000_000_000 }
    const notary = createLogIdentity()
    const service = new LogService({ identity: notary, store: new MemoryBytesStore(), now: () => clock.t, autoVote: false })
    const owner = createLogIdentity()
    const genesis = await createLog(service, { creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, domains: [DOMAIN], finality: notaryPolicy(notary.publicKeyHex, { slackMs: SLACK, intervalMs: 0 }) })
    // A relay that hands entries back reversed, drops every other vote on the first
    // pass and adds one more under a key the policy does not name
    const stranger = createLogIdentity()
    let pass = 0
    const evil: LogServiceApi = new Proxy(service, {
      get(target, prop, receiver) {
        if (prop === 'pullAfter') {
          return async (...args: Parameters<LogServiceApi['pullAfter']>) => {
            const res = await target.pullAfter(...args)
            pass++
            const forged = await signedVote(stranger, { logId: genesis.logId, domain: args[1], at: clock.t, list: res.entries.filter(e => e.authorTime <= clock.t).map(e => [e.factId, e.authorTime] as const), closed: clock.t - SLACK })
            const row = { domain: votesDomain(args[1]), label: 'public' as const, factId: forged.id, authorTime: clock.t, entry: forged.entry }
            return { ...res, entries: [...res.entries].reverse(), votes: [...(pass === 1 ? res.votes.filter((_, i) => i % 2 === 1) : res.votes), row] }
          }
        }
        return Reflect.get(target, prop, receiver) as unknown
      },
    })
    const honest = open(genesis, owner, clock, { host: service })
    const lied = open(genesis, createLogIdentity(), clock, { host: evil })
    await honest.syncWithHost()
    clock.t += 10
    await write(honest, 'one', clock.t + 3)
    await write(honest, 'two', clock.t + 1)
    await write(honest, 'three', clock.t + 2)
    await honest.syncWithHost()
    await lied.syncWithHost()
    // Provisional until the notary's window closes; the forged vote counts for nothing
    expect(lied.finality('notes').finalThroughMs).toBeNull()
    await service.vote()
    clock.t += SLACK + 10
    await service.vote()
    for (const s of [honest, lied]) await s.syncWithHost()
    // The relay dropped votes on the first pass only: later pulls bring them
    await lied.syncWithHost()
    for (const s of [honest, lied]) {
      expect(finalTexts(s)).toEqual(['two', 'three', 'one'])
      expect(s.finality('notes').finalThroughMs).not.toBeNull()
    }
  }, 120_000)
})

describe('finality a service votes for', () => {
  const WINDOW = 1_000
  async function hosted(slack: { readonly authority: number; readonly notes: number }, notesFinality?: DomainOptions['finality'], store = new MemoryBytesStore()) {
    const clock = { t: 10_000 }, notary = createLogIdentity(), owner = createLogIdentity()
    const service = new LogService({ identity: notary, store, now: () => clock.t, autoVote: false })
    const by = (key: string, slackMs: number) => notaryPolicy(key, { slackMs, intervalMs: 0 })
    const genesis = await createLog(service, { creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: by(notary.publicKeyHex, slack.authority),
      domains: [{ ...DOMAIN, finality: notesFinality ?? by(notary.publicKeyHex, slack.notes) }] })
    const session = open(genesis, owner, clock, { host: service })
    const settled = async () => { await service.vote(genesis.logId); await session.syncWithHost() }
    const votes = async (domain: string) => (await service.pullAfter(genesis.logId, domain, '')).votes.map(v => voteOf(decodeEntry(v.entry!)))
    /** Writes a quarter of a window apart, for ten windows. */
    const busy = async (each?: () => Promise<unknown>) => {
      for (let i = 0; i < 40; i++) {
        clock.t += WINDOW / 4
        await write(session, String(i))
        await session.syncWithHost()
        await each?.()
        await settled()
      }
    }
    return { clock, notary, owner, service, genesis, session, settled, statements, busy }
  }

  it('settles while writes go on without a pause as long as the window, and signs few statements for a quiet domain', async () => {
    const { clock, service, genesis, session, settled, statements, busy } = await hosted({ authority: WINDOW, notes: WINDOW })
    await busy()
    expect(finalTexts(session).length).toBeGreaterThanOrEqual(34)
    // The authority domain, where nothing is written, costs at most eight statements a window
    expect((await statements('authority')).length).toBeLessThanOrEqual(80)
    // Nothing more is written: the service says when the last window ends, then owes nothing
    for (let at = await service.nextVoteAt(genesis.logId); at !== null; at = await service.nextVoteAt(genesis.logId)) { expect(at).toBeGreaterThan(clock.t); clock.t = at; await settled() }
    expect(finalTexts(session)).toHaveLength(40)
    const signed = [await statements('authority'), await statements('notes')].map(s => s.length)
    clock.t += 100 * WINDOW
    await settled()
    expect([await statements('authority'), await statements('notes')].map(s => s.length)).toEqual(signed)
  }, 60_000)

  for (const [name, slack] of [['longer', { authority: 4 * WINDOW, notes: WINDOW }], ['shorter', { authority: WINDOW, notes: 4 * WINDOW }]] as const) {
    it(`settles under an authority whose window is ${name}, during writes and after the last`, async () => {
      const { clock, service, genesis, session, settled, busy } = await hosted(slack)
      await busy()
      expect(finalTexts(session).length).toBeGreaterThanOrEqual(20)
      for (let at = await service.nextVoteAt(genesis.logId); at !== null; at = await service.nextVoteAt(genesis.logId)) { clock.t = at; await settled() }
      expect(clock.t).toBeLessThanOrEqual(20_000 + 4 * WINDOW)
      expect(finalTexts(session)).toHaveLength(40)
    }, 60_000)
  }

  for (const [name, finality] of [['others sign', (key: string) => notaryPolicy(key, { slackMs: WINDOW, intervalMs: 0 })], ['a sequencer orders', (_key: string, orders: string) => sequencerPolicy(orders, { intervalMs: 0 })]] as const) it(`seals the authority domain past writes of a domain ${name}`, async () => {
    const signer = createLogIdentity(), { clock, service, genesis, session, settled, busy } = await hosted({ authority: WINDOW, notes: WINDOW }, finality(signer.publicKeyHex, orderingKeyOf(signer).publicKeyHex))
    const other = open(genesis, signer, clock, { host: service }), signs = async () => { await other.syncWithHost(); await other.publishVotes(); await other.syncWithHost() }
    await busy(signs)
    expect(finalTexts(session).length).toBeGreaterThanOrEqual(34)
    // One dated an hour ahead holds back no other
    await write(session, 'later', clock.t + 3_600_000)
    await session.syncWithHost()
    await settled()
    await write(session, 'now', clock.t)
    await session.syncWithHost()
    clock.t += WINDOW
    for (let i = 0; i < 3; i++) { await settled(); await signs() }
    await settled()
    expect([finalTexts(session).length, finalTexts(session).includes('now')]).toEqual([41, true])
  }, 60_000)

  it('a device that starts after a withdrawal has the same final cut as those that held the fact, and a fact it lacks otherwise still holds it', async () => {
    const { clock, service, genesis, session, settled } = await hosted({ authority: WINDOW, notes: WINDOW })
    const ids: string[] = []
    for (const text of ['w', 'x', 'y']) { clock.t += 10; ids.push(await write(session, text)) }
    await session.syncWithHost()
    await settled()
    clock.t += 2 * WINDOW
    await settled()
    expect(finalTexts(session)).toEqual(['w', 'x', 'y'])
    /** A new device; the service's answers to it leave out `lost`. */
    const joins = async (lost?: string) => {
      const host = new Proxy(service, { get(target, key) {
        const value = Reflect.get(target, key) as unknown
        if (typeof value !== 'function') return value
        const call = async (...args: unknown[]): Promise<unknown> => {
          const answer = await (value as (...a: unknown[]) => unknown).apply(target, args)
          const entries = (answer as { entries?: readonly { factId: string }[] } | null)?.entries
          return key === 'pullAfter' && entries !== undefined ? { ...answer as object, entries: entries.filter(e => e.factId !== lost) } : answer
        }
        return call
      } })
      const s = open(genesis, createLogIdentity(), clock, { host: host as unknown as LogServiceApi })
      await s.syncWithHost()
      return s
    }
    const cut = (s: LogSession) => s.finality('notes').finalThroughMs
    // Not withdrawn: the fact it lacks is waited for
    const lacks = await joins(ids[1])
    expect(liveState(lacks)).toEqual(['w', 'y'])
    expect(finalTexts(lacks)).toEqual(['w'])
    expect(await session.submitAuthority([{ relation: 'withdraw', domain: 'notes', factIds: [ids[1]!] }])).toMatchObject({ ok: true })
    await session.syncWithHost()
    // Withdrawn, but the authority is not final there yet
    const early = await joins()
    expect(liveState(early)).toEqual(['w', 'y'])
    expect(cut(early)!).toBeLessThan(cut(session)!)
    for (let i = 0; i < 2; i++) { clock.t += 2 * WINDOW; await settled() }
    clock.t += 10
    await write(session, 'z')
    await session.syncWithHost()
    await settled()
    for (let i = 0; i < 2; i++) { clock.t += 2 * WINDOW; await settled() }
    const late = await joins()
    for (const s of [lacks, early]) await s.syncWithHost()
    for (const s of [lacks, early, late]) {
      expect(s.knownFact('notes', ids[1]!)).toBeUndefined()
      expect([liveState(s), finalTexts(s), cut(s)]).toEqual([['w', 'y', 'z'], ['w', 'y', 'z'], cut(session)])
    }
    // Where the fact is held it is listed no more either: the same list, and the same count, on every device
    const listed = (s: LogSession) => s.finalCommands('notes').map(c => c.factId)
    expect(listed(session)).not.toContain(ids[1])
    for (const s of [lacks, early, late]) expect([listed(s), s.finality('notes').finalCount]).toEqual([listed(session), session.finality('notes').finalCount])
  }, 60_000)

  it('signs a domain at most once per interval while writes go on: one statement lists the new ones and seals what has passed', async () => {
    const clock = { t: 10_000 }, notary = createLogIdentity(), owner = createLogIdentity(), slackMs = 5_000, intervalMs = 1_000
    const service = new LogService({ identity: notary, store: new MemoryBytesStore(), now: () => clock.t, autoVote: false })
    const finality = notaryPolicy(notary.publicKeyHex, { slackMs, intervalMs })
    const genesis = await createLog(service, { creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality, domains: [{ ...DOMAIN, finality }] })
    const session = open(genesis, owner, clock, { host: service })
    let runs = 0
    // As a host with an alarm of its own: the alarm runs when the service said, and soon after a write
    const until = async (end: number) => {
      for (let at = await service.nextVoteAt(genesis.logId); at !== null && at <= end; at = await service.nextVoteAt(genesis.logId)) {
        expect(at).toBeGreaterThan(clock.t)
        clock.t = at
        await service.vote(genesis.logId)
        runs++
      }
      clock.t = end
    }
    for (let i = 0; i < 12; i++) {
      await until(10_000 + (i + 1) * 1_250)
      await write(session, String(i))
      await session.syncWithHost()
      await service.vote(genesis.logId)
    }
    // Final while writes go on: all but those of the last window and an interval
    await session.syncWithHost()
    expect(finalTexts(session).length).toBeGreaterThanOrEqual(6)
    await until(Number.MAX_SAFE_INTEGER - 1)
    await session.syncWithHost()
    expect(finalTexts(session)).toHaveLength(12)
    for (const domain of ['authority', 'notes']) {
      const at = (await service.pullAfter(genesis.logId, domain, '')).votes.map(v => v.authorTime)
      expect(at.every((t, i) => i === 0 || t - at[i - 1]! >= intervalMs), `${domain} ${at.join()}`).toBe(true)
      // The last seals the last write, and none follows it
      expect(at.at(-1)! - (10_000 + 12 * 1_250)).toBeLessThanOrEqual(slackMs + intervalMs)
    }
    expect(runs).toBeLessThanOrEqual(25)
  }, 60_000)

  it('its first run on a log that others wrote to for long settles all of it and keeps a small record', async () => {
    const store = new MemoryBytesStore(), signer = createLogIdentity()
    const { clock, service, genesis, session, settled } = await hosted({ authority: WINDOW, notes: WINDOW }, notaryPolicy(signer.publicKeyHex, { slackMs: WINDOW, intervalMs: 0 }), store)
    const other = open(genesis, signer, clock, { host: service }), signs = async () => { await other.syncWithHost(); await other.publishVotes(); await other.syncWithHost() }
    for (let i = 0; i < 40; i++) { clock.t += 2 * WINDOW; await write(session, String(i)); await session.syncWithHost(); await signs() }
    expect(finalTexts(session)).toHaveLength(0)
    clock.t += WINDOW
    await signs()
    await settled()
    expect(finalTexts(session)).toHaveLength(40)
    const { marks } = decodeRecord<{ readonly marks: readonly number[] }>((await store.get(`${LogStoreKeys.domain(genesis.logId, 'notes')}/duty`))!)
    expect(marks.length).toBeLessThanOrEqual(1)
  }, 60_000)

  it('a service that comes up again seals what it had not, with no new write', async () => {
    const store = new MemoryBytesStore(), { clock, notary, genesis, session, busy } = await hosted({ authority: 4 * WINDOW, notes: WINDOW }, undefined, store)
    await busy()
    clock.t += 100 * WINDOW
    const again = new LogService({ identity: notary, store, now: () => clock.t })
    // Nobody writes and nobody opens the log: it signs all the same, and then owes nothing
    await vi.waitFor(async () => { expect(await again.nextVoteAt(genesis.logId)).toBeNull() }, { timeout: 10_000 })
    const reader = open(genesis, createLogIdentity(), clock, { host: again })
    await reader.syncWithHost()
    expect(finalTexts(reader)).toHaveLength(40)
    expect(finalTexts(session).length).toBeLessThan(40)
  }, 60_000)
})
