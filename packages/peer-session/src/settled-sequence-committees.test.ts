import { give, held } from './entries.fixture.js'
import { readFile } from 'node:fs/promises'
import { beforeAll, describe, expect, it } from 'vitest'
import { bytesToHex, perfCounters, resetPerfCounters, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { PROTOCOL_ENGINE_MANIFESTS } from '@chronolog/materializer/protocol-artifacts'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import { createWasiProtocolEngine } from '@chronolog/materializer/protocol-wasi'
import { MemoryBytesStore } from '@chronolog/records'
import { journalIn } from './committee-network.fixture.js'
import { programsRoot } from './authority-roots.js'
import { AUTHORITY_DOMAIN, admitAs } from './datalog-authority.js'
import { domainLabel, finalityBinding } from './domain-records.js'
import type { SettlementPolicy } from './log-anchors.js'
import { memoryFrameLanePair, PeerFactLink, reconcilePeerSessions } from './log-peer-facts.js'
import { buildLogGenesis, createLogIdentity, encodeCheckpointBundle, groupEpoch, LogSession } from './log-session.js'
import { generateEpochKey } from './log-session-identity.js'
import type { DomainLogGenesis, DomainOptions } from './log-session-types.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { nameOrderers, withPasskey } from './ordering-step.fixture.js'
import { SEQUENCE_REGISTRY, STANDARD_USES } from './program-registry.js'
import type { MemberEquivocation } from './sequence-committee.js'
import { joinCommittee, type CommitteeMember } from './sequence-member.js'
import {
  bftPolicy, crashQuorumPolicy, sequencerPolicy, signSequencerCertificate, type SequenceBatch,
} from './settled-sequence.js'
import { giveVotes } from './votes.fixture.js'
import { votedOn } from './entry-log.js'

/**
 * Domains of one log under different orderings and verifiers (docs/SOVEREIGN_DOMAINS.md §2, §3): each
 * folds in its own order, is final by its own members, and depends on none of the others.
 */

const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
const SLACK = 200
const POLICY = { signers: { roles: ['owner'] }, quietMs: SLACK, intervalMs: 0 } as const satisfies SettlementPolicy
const TIMING = { windowMs: 60_000, intervalMs: 0, quietMs: 0 } as const
type Identity = ReturnType<typeof createLogIdentity>

let engine: ProtocolEngineFactory, raft: ProtocolEngineFactory
beforeAll(async () => {
  const bytes = await readFile(new URL('../../materializer/wasm/engine.wasm', import.meta.url))
  engine = await createWasiProtocolEngine({ bytes, manifest: PROTOCOL_ENGINE_MANIFESTS.bft })
  raft = await createWasiProtocolEngine({ bytes, manifest: PROTOCOL_ENGINE_MANIFESTS.raft })
})

/** Time that moves only when told to; timers run as it passes them. */
class Clock {
  t = 1_000_000
  readonly timers = new Set<{ at: number; run: () => void }>()
  now = () => this.t
  after = (ms: number, run: () => void) => {
    const timer = { at: this.t + ms, run }
    this.timers.add(timer)
    return () => { this.timers.delete(timer) }
  }
  next(until: number): boolean {
    const due = [...this.timers].filter(x => x.at <= until).sort((a, b) => a.at - b.at)[0]
    if (due === undefined) return false
    this.t = Math.max(this.t, due.at)
    this.timers.delete(due)
    due.run()
    return true
  }
}

/** A device whose ordering key never signed, unless `signed` and `create` say something else. */
async function open(genesis: DomainLogGenesis, identity: Identity, clock: Clock, signed = new MemoryBytesStore(), create: true | null = true): Promise<LogSession> {
  const orderingKey = orderingKeyOf(identity)
  return new LogSession({
    logId: genesis.logId, genesis, identity, orderingKey, signing: await journalIn(signed, orderingKey.publicKeyHex, create ?? undefined, genesis.logId), gatherMs: 0, domains: genesis.domains, programs: [LIST],
    initialBindings: genesis.domains.map(d => ({ domain: d.domain, topic: d.topics[0]!, programHash: LIST.hash, initialState: [] })), now: clock.now,
  })
}
const reads = (s: LogSession) => (domain: string): boolean => {
  const spec = s.peerDomain(domain)
  return spec !== undefined && (domainLabel(spec) === 'public' || s.getGroupKey(domainLabel(spec)) !== null)
}
const write = async (s: LogSession, domain: string, text: string, authorTimeMs?: number): Promise<string> =>
  (await s.authorCommand({ domain, topic: s.peerDomain(domain)!.topics[0]!, command: 'add', input: text, ...(authorTimeMs !== undefined ? { authorTimeMs } : {}) })).factId
const live = (s: LogSession, domain: string): unknown => s.getEngine(domain).getTopicState(s.peerDomain(domain)!.topics[0]!)
const finalTexts = (s: LogSession, domain: string): unknown[] => s.finalCommands(domain, { limit: 1000 }).map(c => (c.parts[0] as { input: unknown }).input)

/** Makes the session that is first asked for a batch while `lies` the one that lies: it proposes what `bend` makes of its batches. The others stay as they are, but with `each`: then all of them do. */
function oneLiar(lies: () => boolean, bend: (batch: SequenceBatch, by: LogSession) => SequenceBatch | null, each = false): (s: LogSession) => LogSession {
  let liar: LogSession | null = null
  return s => new Proxy(s, { get(target, name) {
    if (name !== 'sequenceHost') { const value = Reflect.get(target, name, target) as unknown; return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value }
    return async (domain: string): ReturnType<LogSession['sequenceHost']> => {
      const side = await target.sequenceHost(domain)
      return { ...side, propose: (chain, agreed) => {
        const batch = side.propose(chain, agreed)
        if (!lies() || batch === null || batch === 'app-state' || (!each && liar !== null && liar !== target)) return batch
        liar = target
        return bend(batch, target)
      } }
    }
  } })
}

/** Sessions with a standing link between each pair, as the peer mesh keeps them: news goes on as it comes. */
class Mesh {
  readonly links: { readonly a: LogSession; readonly b: LogSession; readonly ends: readonly PeerFactLink[]; readonly queued: () => number; readonly stop: AbortController }[] = []
  readonly members: CommitteeMember[] = []
  /** Who gave two votes at one place, as any member saw it. */
  readonly liars: MemberEquivocation[] = []
  constructor(readonly clock: Clock) {}
  link(a: LogSession, b: LogSession): void {
    const [left, right] = memoryFrameLanePair(), stop = new AbortController()
    const first = a.identity.publicKeyHex < b.identity.publicKeyHex
    const la = new PeerFactLink({ session: a, lane: left, peerMayRead: reads(b), selfReads: reads(a), initiator: first, signal: stop.signal, peer: b.identity.id })
    const lb = new PeerFactLink({ session: b, lane: right, peerMayRead: reads(a), selfReads: reads(b), initiator: !first, signal: stop.signal, peer: a.identity.id })
    for (const [s, link] of [[a, la], [b, lb]] as const) {
      const off = s.onPeerFacts(({ domain, copies, from }) => { const on = votedOn(domain); if (on !== null && from !== link) link.pushVotes(on, copies) })
      // Certificates, too
      const quiet = s.onEvidence((domains, from) => { if (from !== link) for (const d of domains) link.pushEvidence(d) })
      stop.signal.addEventListener('abort', () => { off(); quiet() })
    }
    la.start()
    lb.start()
    this.links.push({ a, b, ends: [la, lb], queued: () => left.queued() + right.queued(), stop })
  }
  all(...sessions: LogSession[]): void { for (let i = 0; i < sessions.length; i++) for (let j = i + 1; j < sessions.length; j++) this.link(sessions[i]!, sessions[j]!) }
  cut(s: LogSession): void {
    for (const l of this.links.filter(l => l.a === s || l.b === s)) { l.stop.abort(); this.links.splice(this.links.indexOf(l), 1) }
  }
  async quiet(): Promise<void> {
    for (let calm = 0; calm < 3;) {
      for (const m of this.members) await m.settled()
      await Promise.all(this.links.flatMap(l => l.ends.map(e => e.settled())))
      await new Promise(resolve => setTimeout(resolve, 0))
      calm = this.links.every(l => l.queued() === 0 && !l.ends.some(e => e.busy)) ? calm + 1 : 0
    }
  }
  /** Everyone tells its linked peers what it holds, the owner anchors and the sequencers settle. */
  async exchange(): Promise<void> {
    const sessions = [...new Set(this.links.flatMap(l => [l.a, l.b]))]
    for (const l of this.links) for (const d of l.a.peerDomains()) if (reads(l.a)(d.domain) && reads(l.b)(d.domain)) l.ends[l.a.identity.publicKeyHex < l.b.identity.publicKeyHex ? 0 : 1]!.reconcile(d.domain)
    await this.quiet()
    for (const s of sessions) await s.publishVotes()
    await this.quiet()
    for (const s of sessions) await s.publishBatches()
    await this.quiet()
  }
  /** Run the network's time until `done`, or for `ms` of it. */
  async run(ms: number, done: () => boolean = () => false): Promise<void> {
    const until = this.clock.t + ms
    for (;;) {
      await this.quiet()
      if (done() || !this.clock.next(until)) break
    }
  }
  async settle(ms = SLACK + 10): Promise<void> {
    this.clock.t += ms
    await this.exchange()
    // A height begins once there is a time past the last one's: a moment later, and maybe more than one
    for (let i = 0; i < 3; i++) {
      await this.run(5)
      await this.run(20_000, () => this.members.every(m => m.status().committee?.phase !== 'deciding'))
    }
  }
  async seat(s: LogSession, domain: string): Promise<CommitteeMember> {
    const member = await joinCommittee(s, { domain, engine: async kind => kind === 'bft-qc' ? engine : raft, clock: this.clock, onEquivocation: proof => { this.liars.push(proof) } })
    this.members.push(member)
    return member
  }
  async close(): Promise<void> {
    for (const m of this.members) await m.close()
    for (const l of this.links) l.stop.abort()
  }
}

async function committeeLog(count: number, domains: (keys: readonly string[]) => readonly DomainOptions[], groups?: Parameters<typeof buildLogGenesis>[0]['initialGroups']) {
  const clock = new Clock()
  const ids = Array.from({ length: count }, () => createLogIdentity())
  const { genesis, entries: facts } = buildLogGenesis({
    creator: ids[0]!, creatorAccountId: 'owner', signers: withPasskey(ids[0]!), createdAtMs: clock.t, finality: POLICY, domains: domains(ids.map(i => orderingKeyOf(i).publicKeyHex)),
    initialAuthority: ids.slice(1).flatMap(i => admitAs(i.publicKeyHex, 'writer')), ...(groups !== undefined ? { initialGroups: groups } : {}),
  })
  const signed = ids.map(() => new MemoryBytesStore()), sessions = await Promise.all(ids.map((id, i) => open(genesis, id, clock, signed[i])))
  for (const s of sessions) await give(s, AUTHORITY_DOMAIN, facts)
  clock.t += 10
  return { clock, ids, genesis, facts, sessions, signed, mesh: new Mesh(clock) }
}

describe('a crash-quorum domain in a log session', () => {
  it('settles by Raft over the links, goes on without one member, and hands over to a bft-qc committee', async () => {
    const { sessions, mesh, clock, ids } = await committeeLog(4, keys => [{ domain: 'pay', isDefaultDomain: true, topics: ['pay'], finality: crashQuorumPolicy(keys.slice(0, 3), TIMING) }])
    mesh.all(...sessions)
    for (const s of sessions) await mesh.seat(s, 'pay')
    expect(mesh.members.map(m => m.status().committee?.phase ?? null)).toEqual(['idle', 'idle', 'idle', null])
    await write(sessions[3]!, 'pay', 'two', clock.t + 2)
    await write(sessions[1]!, 'pay', 'one', clock.t + 1)
    await mesh.exchange()
    await mesh.settle()
    for (const s of sessions) expect(finalTexts(s, 'pay')).toEqual(['one', 'two'])
    // The second member stops; two of three go on
    await mesh.members.splice(1, 1)[0]!.close()
    await write(sessions[3]!, 'pay', 'three')
    await mesh.exchange()
    await mesh.settle()
    for (const s of sessions) expect(finalTexts(s, 'pay')).toEqual(['one', 'two', 'three'])
    clock.t += 10
    const next = bftPolicy([0, 2, 3].map(i => orderingKeyOf(ids[i]!).publicKeyHex), TIMING)
    // The log was founded with the Raft verifier alone: it names the other as the domain turns to it
    await nameOrderers(sessions[0]!, { pay: finalityBinding(next) }, clock.t, [
      { relation: 'registry_entry', name: 'bft-qc', ...SEQUENCE_REGISTRY.get('bft-qc')! },
      { relation: 'domain_uses', domain: 'pay', uses: [...STANDARD_USES, 'bft-qc', 'crash-quorum'].sort() },
    ])
    for (let i = 0; i < 3; i++) { await mesh.exchange(); await mesh.settle() }
    await write(sessions[1]!, 'pay', 'four')
    await mesh.exchange()
    await mesh.settle()
    for (const s of sessions) expect(finalTexts(s, 'pay')).toEqual(['one', 'two', 'three', 'four'])
    expect(sessions[0]!.finality('pay').sequence!.policy).toEqual(next)
    await mesh.close()
  }, 60_000)
})

describe('a committee in one process', () => {
  // Its members share what the process knows of signatures: one the signer knows, nobody checks
  it.each([['bft-qc', bftPolicy], ['crash-quorum', crashQuorumPolicy]] as const)('no member checks its own closing or vote again: %s', async (_, policy) => {
    const { sessions, mesh } = await committeeLog(4, keys => [{ domain: 'pay', isDefaultDomain: true, topics: ['pay'], finality: policy(policy === bftPolicy ? keys : keys.slice(0, 3), TIMING) }])
    mesh.all(...sessions)
    for (const s of sessions) await mesh.seat(s, 'pay')
    resetPerfCounters()
    await write(sessions[1]!, 'pay', 'one')
    await mesh.exchange()
    await mesh.settle()
    for (const s of sessions) expect(finalTexts(s, 'pay')).toEqual(['one'])
    const counts = Object.entries(perfCounters()).filter(([name]) => /:chronolog\/(anchor|bft|crash|raft-commit)/u.test(name) && !name.endsWith('.ms'))
    expect(counts.some(([name]) => name.startsWith('mldsa65.sign:'))).toBe(true)
    expect(counts.some(([name]) => name.startsWith('mldsa65.memo:'))).toBe(true)
    expect(counts.filter(([name]) => name.startsWith('mldsa65.verify:'))).toEqual([])
    await mesh.close()
  }, 60_000)
})

describe('a bft-qc domain in a log session', () => {
  it('settles by the committee over the links; a member that was away catches up from certificates and votes again', async () => {
    const { sessions, mesh, clock } = await committeeLog(4, keys => [{ domain: 'pay', isDefaultDomain: true, topics: ['pay'], finality: bftPolicy(keys, TIMING) }])
    mesh.all(...sessions)
    for (const s of sessions) await mesh.seat(s, 'pay')
    await write(sessions[1]!, 'pay', 'two', clock.t + 2)
    await write(sessions[2]!, 'pay', 'one', clock.t + 1)
    await mesh.exchange()
    await mesh.settle()
    for (const s of sessions) expect(finalTexts(s, 'pay')).toEqual(['one', 'two'])
    // The fourth goes away; three of four go on without it, several heights
    const away = sessions[3]!, others = sessions.slice(0, 3)
    mesh.cut(away)
    await mesh.members.pop()!.close()
    for (const text of ['three', 'four', 'five']) {
      await write(sessions[1]!, 'pay', text)
      await mesh.exchange()
      await mesh.settle()
    }
    for (const s of others) expect(finalTexts(s, 'pay')).toEqual(['one', 'two', 'three', 'four', 'five'])
    const behind = away.finality('pay').sequence!.height
    expect(others[0]!.finality('pay').sequence!.height).toBeGreaterThanOrEqual(behind + 3)
    // Back: the links bring it the facts and the certificates; the driver sends neither
    for (const s of others) mesh.link(s, away)
    await mesh.exchange()
    expect(finalTexts(away, 'pay')).toEqual(['one', 'two', 'three', 'four', 'five'])
    expect(away.finality('pay').sequence!.head).toBe(others[0]!.finality('pay').sequence!.head)
    // With another member gone the quorum needs its vote
    await mesh.seat(away, 'pay')
    mesh.cut(sessions[0]!)
    await mesh.members.shift()!.close()
    await write(away, 'pay', 'six')
    // The authority's signer still has to pass it
    clock.t += SLACK + 10
    const [owner] = sessions
    await reconcilePeerSessions(owner!, away)
    await owner!.publishVotes()
    await reconcilePeerSessions(owner!, away)
    await mesh.exchange()
    await mesh.run(60_000, () => finalTexts(away, 'pay').length === 6)
    for (const s of sessions.slice(1)) expect(finalTexts(s, 'pay')).toEqual(['one', 'two', 'three', 'four', 'five', 'six'])
    await mesh.close()
  }, 240_000)

  it.each([
    'a removal', 'a removal, in a batch dated before it', 'the admission of its author, who would be refused for good', "somebody else's role, which a program may ask for",
  ] as const)('an orderer who leaves out a final change finds no votes, whoever it is, and the first who does not goes by it: %s', async change => {
    const { sessions, mesh, clock, genesis } = await committeeLog(5, keys => [{ domain: 'pay', isDefaultDomain: true, topics: ['pay'], finality: bftPolicy(keys.slice(0, 4), TIMING) }])
    const members = sessions.slice(0, 4), other = sessions[4]!, owner = sessions[0]!, proposed: LogSession[] = [], removes = change.startsWith('a removal')
    mesh.all(...members)
    let lies = false
    const lie = oneLiar(() => lies, (batch, target) => {
      // Nobody orders before all have the change as final: whoever hasn't may well vote for a batch without it
      if (!knows()) return null
      proposed.push(target)
      return { ...batch, authorityMs: before, programs: programsRoot(target.authority!.registersAt(before).bindings, 'pay'), ...(change === 'a removal, in a batch dated before it' ? { atMs: changedMs - 1 } : {}) }
    }, true)
    for (const s of members) await mesh.seat(lie(s), 'pay')
    // Who is let in at the start is final before the first batch
    await mesh.settle()
    await write(owner, 'pay', 'one')
    await mesh.exchange()
    await mesh.settle()
    const before = Math.max(...owner.sequenceCertificates('pay').map(c => c.batch.authorityMs))
    expect(before).toBeGreaterThanOrEqual(genesis.createdAtMs)
    clock.t += 5
    let author = other, x = removes ? await write(other, 'pay', 'x') : ''
    clock.t += 5
    const late = createLogIdentity()
    expect(await owner.submitAuthority(removes ? [{ relation: 'revoke_device', principalHex: other.identity.id }]
      : change.startsWith('the admission') ? admitAs(late.publicKeyHex, 'writer') : [{ relation: 'grant', subject: `pid:${members[2]!.identity.id}`, role: 'admin', target: 'page' }])).toMatchObject({ ok: true })
    const changedMs = owner.authority!.latestTimeMs, knows = () => members.every(s => (s.finality(AUTHORITY_DOMAIN).finalThroughMs ?? 0) >= changedMs)
    if (!removes) {
      if (change.startsWith('the admission')) author = await open(genesis, late, clock)
      await reconcilePeerSessions(owner, author)
      x = await write(author, 'pay', 'x')
    }
    // Whoever has the removal as final makes a batch for it alone, so the entry is there before
    const hand = async () => { lies = true; for (const s of members) await give(s, 'pay', [held(author, 'pay', x)!]) }
    if (removes) await hand()
    for (let i = 0; i < 10 && !knows(); i++) await mesh.settle()
    expect(knows()).toBe(true)
    if (!removes) await hand()
    await mesh.exchange()
    await mesh.settle()
    expect(proposed.length).toBeGreaterThan(0)
    for (const s of members) expect(s.sequenceCertificates('pay').some(c => c.batch.ids.includes(x))).toBe(false)
    lies = false
    for (let i = 0; i < 2; i++) await mesh.settle()
    for (const s of members) {
      expect(s.sequenceCertificates('pay').find(c => c.batch.ids.includes(x))!.batch.authorityMs).toBeGreaterThanOrEqual(changedMs)
      expect(s.finalCommands('pay', { limit: 10 }).map(c => c.parts[0]!.outcome)).toEqual(['accepted', removes ? 'rejected' : 'accepted'])
    }
    await mesh.close()
  }, 120_000)

  it('one orderer who names an entry that nobody can get finds no votes, and the others go on without it', async () => {
    const { sessions, mesh } = await committeeLog(5, keys => [{ domain: 'pay', isDefaultDomain: true, topics: ['pay'], finality: bftPolicy(keys.slice(0, 4), TIMING) }])
    const members = sessions.slice(0, 4), [owner] = sessions
    mesh.all(...members)
    // Its author stays away for good, and whoever got it from there keeps it to itself
    const kept = await write(sessions[4]!, 'pay', 'kept')
    let lied = 0
    const lie = oneLiar(() => true, batch => { lied++; return { ...batch, ids: [...batch.ids, kept] } })
    for (const s of members) await mesh.seat(lie(s), 'pay')
    await write(owner!, 'pay', 'one')
    await mesh.exchange()
    for (let i = 0; i < 3; i++) await mesh.settle()
    expect(lied).toBeGreaterThan(0)
    for (const s of members) {
      expect(finalTexts(s, 'pay')).toEqual(['one'])
      expect(s.sequenceCertificates('pay').some(c => c.batch.ids.includes(kept))).toBe(false)
    }
    await mesh.close()
  }, 120_000)
})

const FORMAT = 'test/list/v1'
const stateOf = (list: unknown) => bytesToHex(sha256Sync(utf8(JSON.stringify(list))))
/** What a member's host does where batches name the application's state: here the hash of the final list. `base` is what the device started from (its checkpoint). */
const namesState = (s: LogSession, domain: string, options: { readonly base?: readonly unknown[]; readonly of?: (list: unknown) => string } = {}) => s.attachAppState(domain, async at => {
  const list = [...options.base ?? [], ...finalTexts(s, domain)]
  await new Promise(resolve => setTimeout(resolve, 0))
  // Asked only where the final fold stands
  expect(at.height === 0 || list.length > 0).toBe(true)
  return (options.of ?? stateOf)(list)
})

describe.each(['bft-qc', 'crash-quorum'] as const)('a %s domain whose batches name the application’s state', kind => {
  const size = kind === 'bft-qc' ? 4 : 3
  const start = () => committeeLog(size + 1, keys => [{ domain: 'pay', isDefaultDomain: true, topics: ['pay'], finality: (kind === 'bft-qc' ? bftPolicy : crashQuorumPolicy)(keys.slice(0, size), { ...TIMING, stateBefore: FORMAT }) }])

  it('certifies the state after the last facts without being asked; a member with another state shows it and follows', async () => {
    const { sessions, mesh, clock } = await start(), members = sessions.slice(0, size)
    mesh.all(...sessions)
    for (const s of members) await mesh.seat(s, 'pay')
    await write(sessions[size]!, 'pay', 'one', clock.t + 1)
    await mesh.exchange()
    await mesh.settle()
    // No member knows its state: nothing is certified, and each says why
    for (const [i, s] of members.entries()) {
      expect(s.finality('pay').sequence).toMatchObject({ height: 0, waiting: { kind: 'app-state' } })
      expect(mesh.members[i]!.status().committee!.appState).toEqual({ known: false, mismatch: null })
    }
    for (const [i, s] of members.entries()) namesState(s, 'pay', i === 1 ? { of: list => stateOf([list, 'wrong']) } : {})
    await mesh.settle()
    await write(sessions[size]!, 'pay', 'two')
    await mesh.exchange()
    for (let i = 0; i < 3; i++) await mesh.settle()
    for (const s of sessions) {
      expect(finalTexts(s, 'pay')).toEqual(['one', 'two'])
      expect(s.finality('pay').sequence!.head).toBe(sessions[0]!.finality('pay').sequence!.head)
      expect(s.sequenceCertificates('pay').map(c => [c.batch.ids.length, c.batch.stateBefore!.root])).toEqual([[1, stateOf([])], [0, stateOf(['one'])], [1, stateOf(['one'])], [0, stateOf(['one', 'two'])]])
    }
    expect(mesh.members[1]!.status().committee!.appState!.mismatch).toMatchObject({ proposed: stateOf(['one', 'two']) })
    expect(mesh.members[0]!.status().committee!.appState).toMatchObject({ known: true })
    await mesh.close()
  }, 120_000)

  it('is certified by a member that joined from a checkpoint and never folded what came before', async () => {
    const { sessions, mesh, clock, ids, genesis, facts } = await start(), members = sessions.slice(0, size), owner = sessions[0]!
    mesh.all(...sessions)
    const last = size - 1
    // The last member's device has never run
    for (const s of members.slice(0, last)) { await mesh.seat(s, 'pay'); namesState(s, 'pay') }
    await write(owner, 'pay', 'one')
    await mesh.exchange()
    for (let i = 0; i < 2; i++) await mesh.settle()
    clock.t += 61_000
    for (let i = 0; i < 3; i++) await mesh.settle()
    const bundle = (await owner.exportCheckpoint('pay'))!, checkpoint = (await owner.signCheckpoint(bundle.base))!
    mesh.cut(sessions[last]!)
    const fresh = await open(genesis, ids[last]!, clock)
    await give(fresh, AUTHORITY_DOMAIN, facts)
    await giveVotes(owner, fresh)
    expect(await fresh.installCheckpoints([{ checkpoint, bundle: encodeCheckpointBundle(bundle) }])).toEqual({ installed: ['pay'], refused: [] })
    expect(finalTexts(fresh, 'pay')).toEqual([])
    for (const s of sessions) if (s !== sessions[last]) mesh.link(s, fresh)
    // One of the others stops: the new device's vote is needed
    await mesh.members.splice(1, 1)[0]!.close()
    await mesh.seat(fresh, 'pay')
    await write(owner, 'pay', 'two')
    await mesh.exchange()
    for (let i = 0; i < 2; i++) await mesh.settle()
    expect(finalTexts(owner, 'pay')).toEqual(['one'])
    expect(fresh.finality('pay').sequence!.waiting).toEqual({ kind: 'app-state' })
    namesState(fresh, 'pay', { base: ['one'] })
    for (let i = 0; i < 3; i++) await mesh.settle()
    expect(finalTexts(owner, 'pay')).toEqual(['one', 'two'])
    expect(finalTexts(fresh, 'pay')).toEqual(['two'])
    expect(owner.sequenceCertificates('pay').at(-1)!.batch).toMatchObject({ ids: [], stateBefore: { format: FORMAT, root: stateOf(['one', 'two']) } })
    await mesh.close()
  }, 120_000)
})

describe.each(['bft-qc', 'crash-quorum'] as const)('the key a private %s domain writes its state under', kind => {
  const size = kind === 'bft-qc' ? 4 : 3, quorum = kind === 'bft-qc' ? 3 : 2
  const group = bytesToHex(sha256Sync(utf8('test:group'))), key = (n: number) => sha256Sync(utf8(`group key ${n}`))
  const start = async () => {
    const log = await committeeLog(size, keys => [{ domain: 'pay', isDefaultDomain: true, topics: ['pay'], privacy: { content: { group } }, finality: (kind === 'bft-qc' ? bftPolicy : crashQuorumPolicy)(keys, { ...TIMING, stateBefore: FORMAT }) }], [groupEpoch(group, key(1))])
    for (const s of log.sessions) { s.setGroupKey(group, key(1)); s.attachAppState('pay', at => stateOf([finalTexts(s, 'pay'), at.stateKey])) }
    log.mesh.all(...log.sessions)
    for (const s of log.sessions) await log.mesh.seat(s, 'pay')
    const { mesh, clock, sessions: [owner] } = log
    return {
      ...log, keys: (s = owner!) => s.sequenceCertificates('pay').map(c => c.batch.stateBefore!.key),
      settle: async () => { await mesh.exchange(); for (let i = 0; i < 3; i++) await mesh.settle() },
      rotate: async (epoch: number) => { clock.t += 10; expect(await owner!.submitAuthority([{ relation: 'group_epoch', ...groupEpoch(group, key(epoch)) }])).toMatchObject({ ok: true }) },
      /** The authority changes, so the quiet domain makes a batch. */
      stir: async () => { clock.t += 10; expect(await owner!.submitAuthority(admitAs(createLogIdentity().publicKeyHex, 'reader'))).toMatchObject({ ok: true }) },
    }
  }

  it('stays the old one while nobody, or one member too few, holds the new; a quorum that has it goes on, and the last member votes again once it has it', async () => {
    const { sessions, mesh, clock, keys, settle, rotate, stir } = await start(), last = sessions[size - 1]!
    await write(sessions[1]!, 'pay', 'one')
    await settle()
    expect(finalTexts(last, 'pay')).toEqual(['one'])
    expect(new Set(keys())).toEqual(new Set([1]))
    // Sealed to nobody
    await rotate(2)
    let height = keys().length
    await settle()
    expect(keys().length).toBeGreaterThan(height)
    // To one too few, who tried it once they had it for a while
    for (const s of sessions.slice(0, quorum - 1)) s.setGroupKey(group, key(2))
    for (let i = 0; i < 3; i++) {
      clock.t += 61_000
      await stir()
      height = keys().length
      await settle()
      expect(keys().length).toBeGreaterThan(height)
    }
    expect(new Set(keys())).toEqual(new Set([1]))
    // To a quorum
    sessions[quorum - 1]!.setGroupKey(group, key(2))
    // By itself: a leader who lacks it goes on under the old one, and it may lead
    mesh.cut(last)
    for (let i = 0; i < 8 && keys().at(-1) !== 2; i++) { clock.t += 600_000; await stir(); await settle() }
    expect(keys().at(-1)).toBe(2)
    for (const s of sessions.slice(0, -1)) mesh.link(s, last)
    // The last one has no part in it: it can't read what is written now, and says so
    await write(sessions[0]!, 'pay', 'two')
    await settle()
    expect(finalTexts(sessions[0]!, 'pay')).toEqual(['one', 'two'])
    expect(finalTexts(last, 'pay')).toEqual(['one'])
    last.setGroupKey(group, key(2))
    await settle()
    expect(finalTexts(last, 'pay')).toEqual(['one', 'two'])
    expect(last.finality('pay').sequence!.head).toBe(sessions[0]!.finality('pay').sequence!.head)
    // The others are one short without it
    await mesh.members.shift()!.close()
    await write(sessions[1]!, 'pay', 'three')
    await settle()
    expect(finalTexts(last, 'pay')).toEqual(['one', 'two', 'three'])
    expect(keys(last).at(-1)).toBe(2)
    await mesh.close()
  }, 240_000)

  it('is never the public one, an older one or one the log does not know; a member without it says nothing about the batch', async () => {
    const { sessions, mesh, clock, settle, rotate } = await start(), [owner, other] = sessions
    await write(owner!, 'pay', 'one')
    await settle()
    await rotate(2)
    await settle()
    owner!.setGroupKey(group, key(2))
    await write(owner!, 'pay', 'two')
    clock.t += SLACK + 10
    await owner!.publishVotes()
    await reconcilePeerSessions(owner!, other!)
    const host = await other!.sequenceHost('pay'), chain = host.chain(), batch = (await owner!.sequenceHost('pay')).propose(chain) as SequenceBatch
    const verdict = (n: number) => host.validate({ ...batch, ids: [], stateBefore: { ...batch.stateBefore!, key: n } }, chain, false)
    expect([0, 1, 2, 3].map(verdict)).toEqual(['invalid', 'valid', 'wait', 'invalid'])
    // Another key than the log committed to
    other!.setGroupKey(group, key(9))
    expect(verdict(2)).toBe('wait')
    other!.setGroupKey(group, key(2))
    expect(verdict(2)).toBe('valid')
    await mesh.close()
  }, 120_000)
})

describe('one journal for all that a key signs in a log', () => {
  const log = () => committeeLog(4, keys => [
    { domain: 'a', isDefaultDomain: true, topics: ['a'], finality: bftPolicy(keys, TIMING) },
    { domain: 'b', topics: ['b'], finality: bftPolicy(keys, TIMING) },
    { domain: 'c', topics: ['c'], finality: crashQuorumPolicy(keys.slice(1), TIMING) },
  ])

  it('two committees write to it; a write in doubt stops both and each says so; opened again, both go on where they were', async () => {
    const { sessions, mesh, clock, ids, genesis, facts, signed } = await log(), last = sessions[3]!, disk = signed[3]!
    mesh.all(...sessions)
    for (const s of sessions) for (const d of ['a', 'b']) await mesh.seat(s, d)
    for (const d of ['a', 'b']) await write(sessions[0]!, d, 'one')
    await mesh.exchange()
    await mesh.settle()
    for (const s of sessions) for (const d of ['a', 'b']) expect(finalTexts(s, d)).toEqual(['one'])
    // What it writes is there, and nobody tells it
    const put = disk.conditionalBatch.bind(disk)
    disk.conditionalBatch = async (...args) => { await put(...args); throw new Error('test:lost-ack') }
    await write(sessions[0]!, 'a', 'two')
    await mesh.exchange()
    await mesh.settle()
    const [ofA, ofB] = mesh.members.slice(6)
    expect(ofA!.status().committee).toMatchObject({ phase: 'failed' })
    expect(ofB!.status().committee).toMatchObject({ phase: 'failed', error: 'CONSENSUS_JOURNAL_RECOVERY_REQUIRED' })
    expect(finalTexts(sessions[0]!, 'a')).toEqual(['one', 'two'])

    disk.conditionalBatch = put
    for (const m of mesh.members.splice(6)) await m.close()
    mesh.cut(last)
    const again = await open(genesis, ids[3]!, clock, disk, null)
    await give(again, AUTHORITY_DOMAIN, facts)
    for (const s of sessions.slice(0, 3)) mesh.link(s, again)
    await mesh.exchange()
    for (const d of ['a', 'b']) await mesh.seat(again, d)
    // Without the second member nothing settles but by its vote
    for (const m of mesh.members.splice(2, 2)) await m.close()
    for (const d of ['a', 'b']) await write(sessions[0]!, d, 'three')
    for (let i = 0; i < 3; i++) { await mesh.exchange(); await mesh.settle() }
    expect(finalTexts(again, 'a')).toEqual(['one', 'two', 'three'])
    expect(finalTexts(again, 'b')).toEqual(['one', 'three'])
    expect(mesh.liars).toEqual([])
    await mesh.close()
  }, 240_000)

  it('if it was lost, the key signs in none of its committees, nor in one that it never sat in', async () => {
    const { sessions, mesh, clock, ids, genesis, facts } = await log(), others = sessions.slice(0, 3)
    // The third is away, so the first batch has the vote of the last, whose disk is then gone. In `b` that one never had a seat
    const there = sessions.filter(s => s !== sessions[2])
    mesh.all(...there)
    for (const s of sessions) await mesh.seat(s, 'a')
    await write(sessions[0]!, 'a', 'one')
    await mesh.exchange()
    await mesh.settle()
    for (const s of there) expect(finalTexts(s, 'a')).toEqual(['one'])
    await mesh.members.pop()!.close()
    mesh.cut(sessions[3]!)
    mesh.link(sessions[0]!, sessions[2]!)
    mesh.link(sessions[1]!, sessions[2]!)
    const lost = await open(genesis, ids[3]!, clock, new MemoryBytesStore())
    await give(lost, AUTHORITY_DOMAIN, facts)
    for (const s of others) { mesh.link(s, lost); await mesh.seat(s, 'b') }
    await mesh.exchange()
    const mine = [await mesh.seat(lost, 'a'), await mesh.seat(lost, 'b')]
    // The third is away as well, so only the vote of the one that lost its journal could settle anything
    for (const m of [mesh.members[2]!, mesh.members[5]!]) { await m.close(); mesh.members.splice(mesh.members.indexOf(m), 1) }
    for (const d of ['a', 'b']) await write(sessions[0]!, d, 'two')
    for (let i = 0; i < 2; i++) { clock.t += SLACK + 10; await mesh.exchange() }
    await mesh.run(30_000)
    for (const m of mine) expect(m.status().committee).toMatchObject({ phase: 'silent', waiting: { state: 'journal-lost' } })
    expect(finalTexts(sessions[0]!, 'a')).toEqual(['one'])
    expect(finalTexts(sessions[0]!, 'b')).toEqual([])
    // Raft follows certificates alone, so it doesn't begin
    await expect(mesh.seat(lost, 'c')).rejects.toThrow('CONSENSUS_JOURNAL_LOST')
    await mesh.close()
  }, 120_000)

  it('of a key that never signed is new and not lost: its device takes its seats while all others are offline, and votes once they are back', async () => {
    const { sessions, mesh, clock } = await log(), [first, second, , fresh] = sessions
    const mine = [await mesh.seat(fresh!, 'a'), await mesh.seat(fresh!, 'b')]
    for (const d of ['a', 'b']) await write(fresh!, d, 'alone')
    clock.t += SLACK + 10
    await mesh.run(30_000)
    expect(fresh!.signing!.lost).toBe(false)
    for (const m of mine) {
      expect(m.status().error).toBeNull()
      expect(m.status().committee).toMatchObject({ error: null })
      expect(m.status().committee!.phase).not.toBe('failed')
      expect(m.status().committee!.waiting?.state).not.toBe('journal-lost')
    }
    // Three of four are enough, so its vote is needed
    mesh.all(first!, second!, fresh!)
    for (const s of [first!, second!]) for (const d of ['a', 'b']) await mesh.seat(s, d)
    for (let i = 0; i < 3; i++) { await mesh.exchange(); await mesh.settle() }
    for (const s of [first!, second!, fresh!]) for (const d of ['a', 'b']) expect(finalTexts(s, d)).toEqual(['alone'])
    expect(mesh.liars).toEqual([])
    await mesh.close()
  }, 120_000)
})

describe('different orderings in one log', () => {
  /** 0 is the owner and authority signer, 1 to 4 the BFT committee, 4 also the sequencer, 1 to 3 the crash quorum. */
  const mixed = () => committeeLog(5, keys => [
    { domain: 'notes', isDefaultDomain: true, topics: ['notes'] },
    { domain: 'seq', topics: ['seq'], finality: sequencerPolicy(keys[4]!, TIMING) },
    { domain: 'bft', topics: ['bft'], finality: bftPolicy(keys.slice(1, 5), TIMING) },
    { domain: 'crash', topics: ['crash'], finality: crashQuorumPolicy(keys.slice(1, 4), TIMING) },
  ])
  const DOMAINS = ['notes', 'seq', 'bft', 'crash']

  it('each domain has its own order and finality; a stalled committee holds back no other; a new device joins from checkpoints and from the whole log', async () => {
    const { sessions, mesh, clock, genesis, facts } = await mixed()
    const [owner, , , , sequencer] = sessions
    mesh.all(...sessions)
    for (const s of sessions.slice(1)) await mesh.seat(s, 'bft')
    for (const s of sessions.slice(1, 4)) await mesh.seat(s, 'crash')
    // Written at once by different members, the later-dated one first where a batch can settle it alone
    const t = clock.t
    for (const d of DOMAINS) await write(owner!, d, `${d} b`, t + 6)
    await mesh.exchange()
    await mesh.settle()
    await Promise.all(DOMAINS.map(d => write(sessions[1]!, d, `${d} a`, t + 3)))
    await mesh.exchange()
    await mesh.settle()
    await mesh.settle()
    for (const s of sessions) {
      for (const d of ['seq', 'bft', 'crash']) expect([d, finalTexts(s, d)]).toEqual([d, [`${d} b`, `${d} a`]])
    }
    // The authored domain closed its window over the first write: the second came too late there, and only there
    const authored = finalTexts(owner!, 'notes')
    expect(authored[0]).toBe('notes b')
    for (const s of sessions) expect(finalTexts(s, 'notes')).toEqual(authored)

    // Evidence of one domain says nothing in another
    const certificates = (['seq', 'bft', 'crash'] as const).map(d => owner!.sequenceCertificates(d)[0]!)
    for (const c of certificates) for (const d of DOMAINS) if (d !== c.domain) {
      const heads = DOMAINS.map(x => owner!.finality(x).sequence?.head)
      expect((await owner!.ingestCertificates([{ ...c, domain: d }])).accepted).toEqual([])
      expect(DOMAINS.map(x => owner!.finality(x).sequence?.head)).toEqual(heads)
    }

    // Two of the four committee members stop: `bft` stands still, and nothing else notices
    for (const m of mesh.members.splice(0, 2)) await m.close()
    const stalled = owner!.finality('bft').sequence!.height, cut = owner!.finality('notes').finalThroughMs!
    for (const d of DOMAINS) await write(owner!, d, `${d} c`)
    await mesh.exchange()
    clock.t += SLACK + 10
    await mesh.exchange()
    await mesh.run(20_000)
    await mesh.exchange()
    for (const s of sessions) {
      expect(s.finality('bft').sequence!.height).toBe(stalled)
      expect(live(s, 'bft')).toEqual(['bft b', 'bft a', 'bft c'])
      expect(finalTexts(s, 'bft')).toEqual(['bft b', 'bft a'])
      expect(s.finality('notes').finalThroughMs!).toBeGreaterThan(cut)
      expect(finalTexts(s, 'notes')).toEqual([...authored, 'notes c'])
      expect(finalTexts(s, 'seq')).toEqual(['seq b', 'seq a', 'seq c'])
      expect(finalTexts(s, 'crash')).toEqual(['crash b', 'crash a', 'crash c'])
      expect(s.finality(AUTHORITY_DOMAIN).sequence).toBeUndefined()
    }

    // A new device: the whole log over links, and another from the checkpoints
    const late = await open(genesis, createLogIdentity(), clock), quick = await open(genesis, createLogIdentity(), clock)
    await reconcilePeerSessions(sequencer!, late)
    for (const d of DOMAINS) expect([finalTexts(late, d), live(late, d), late.finality(d).sequence?.head]).toEqual([finalTexts(owner!, d), live(owner!, d), owner!.finality(d).sequence?.head])
    await give(quick, AUTHORITY_DOMAIN, facts)
    await giveVotes(owner!, quick)
    // Every window closes first, so that a cut is there
    clock.t += 61_000
    await mesh.exchange()
    await giveVotes(owner!, quick)
    const bundles = []
    for (const domain of ['notes', 'seq']) {
      const bundle = (await owner!.exportCheckpoint(domain))!
      expect(bundle.base.height === undefined).toBe(domain === 'notes')
      bundles.push({ checkpoint: (await owner!.signCheckpoint(bundle.base))!, bundle: encodeCheckpointBundle(bundle) })
    }
    expect(await quick.installCheckpoints(bundles)).toEqual({ installed: ['notes', 'seq'], refused: [] })
    await reconcilePeerSessions(owner!, quick)
    for (const d of DOMAINS) expect([d, live(quick, d)]).toEqual([d, live(owner!, d)])
    await mesh.close()
  }, 300_000)
})

describe('a private domain one member orders, beside a public committee', () => {
  it('members fold it in the sequencer\'s order; others hold neither content nor certificates; no evidence crosses; a sequencer without the key orders nothing and says so', async () => {
    const group = bytesToHex(sha256Sync(utf8('test:group'))), key = generateEpochKey()
    const { sessions, mesh, clock, ids, genesis } = await committeeLog(5, keys => [
      { domain: 'open', isDefaultDomain: true, topics: ['open'], finality: bftPolicy(keys.slice(0, 4), TIMING) },
      { domain: 'secret', topics: ['secret'], privacy: { content: { group } }, finality: sequencerPolicy(keys[1]!, TIMING) },
    ], [groupEpoch(group, key)])
    const [owner, sequencer, member, outsider, other] = sessions
    for (const s of [owner!, sequencer!, member!]) s.setGroupKey(group, key)
    mesh.all(...sessions)
    for (const s of sessions.slice(0, 4)) await mesh.seat(s, 'open')
    const t = clock.t
    await write(owner!, 'secret', 'second by date', t + 6)
    await write(outsider!, 'open', 'public', t + 1)
    await mesh.exchange()
    await mesh.settle()
    await write(member!, 'secret', 'first by date', t + 2)
    await mesh.exchange()
    await mesh.settle()
    for (const s of [owner!, sequencer!, member!]) expect(finalTexts(s, 'secret')).toEqual(['second by date', 'first by date'])
    for (const s of sessions) expect(finalTexts(s, 'open')).toEqual(['public'])
    for (const s of [outsider!, other!]) {
      expect(s.sequenceCertificates('secret')).toEqual([])
      expect(s.exportNegentropyItems('secret')).toEqual([])
      expect(live(s, 'secret')).toEqual([])
    }
    // Neither domain's evidence stands in the other, even signed by the right key for the wrong domain
    const secret = owner!.sequenceCertificates('secret')[0]!, open_ = owner!.sequenceCertificates('open')[0]!
    expect((await owner!.ingestCertificates([{ ...secret, domain: 'open' }, { ...open_, domain: 'secret' }])).accepted).toEqual([])
    expect((await owner!.ingestCertificates([signSequencerCertificate(orderingKeyOf(ids[1]!), genesis.logId, 'open', { ...open_.batch, ids: [] })])).accepted).toEqual([])
    expect(owner!.finality('secret').sequence!.conflicts).toEqual([])

    // The same sequencer key on a device that holds no group key
    const blind = await open(genesis, ids[1]!, clock)
    await reconcilePeerSessions(owner!, blind)
    expect(blind.finality('secret').sequence!.waiting).toEqual({ kind: 'key' })
    // Not even the empty batch that would take the chain past a change of the rules
    clock.t += 10
    expect(await owner!.submitAuthority([{ relation: 'domain_finality', domain: 'secret', verifier: finalityBinding(sequencerPolicy(orderingKeyOf(ids[1]!).publicKeyHex, { ...TIMING, windowMs: TIMING.windowMs + 1 })) }])).toMatchObject({ ok: true })
    clock.t += SLACK + 10
    await owner!.publishVotes()
    await reconcilePeerSessions(owner!, blind)
    expect(blind.finality('secret').sequence!.waiting).toEqual({ kind: 'key' })
    expect(await blind.publishBatches()).toEqual([])
    // The device that can read does settle it, from the same facts and anchors
    await reconcilePeerSessions(owner!, sequencer!)
    expect(await sequencer!.publishBatches()).toHaveLength(1)
    await mesh.close()
  }, 300_000)
})
