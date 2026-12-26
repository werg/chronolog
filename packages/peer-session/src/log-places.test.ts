import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { admitAs, AUTHORITY_DOMAIN } from './datalog-authority.js'
import { handedOver, saidBy } from './checkpoint-state-fixture.js'
import { give } from './entries.fixture.js'
import { committeePolicy, notaryPolicy, settlementPolicyProblem } from './log-anchors.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { LogService } from './log-service.js'
import { buildLogGenesis, createLog, createLogIdentity, LogSession } from './log-session.js'
import type { DomainOptions } from './log-session-types.js'
import { loadCommitteeEngine } from './native.js'
import { giveVotes } from './votes.fixture.js'
import { steppedClock } from './stepped-clock.fixture.js'

/**
 * Domains that settle each topic by itself, in sessions (docs/FINALITY.md#histories-by-topic): four voters, one of whom may lie. All four
 * together make an entry final with one exchange; with three of them there is a settlement.
 */
const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
const DOMAIN: DomainOptions = { domain: 'notes', isDefaultDomain: true, topics: ['one', 'two'] }, START = 1_766_400_000_000
type Identity = ReturnType<typeof createLogIdentity>

async function world(n = 4) {
  const clock = steppedClock(START), owner = createLogIdentity(), k = Array.from({ length: n }, () => createLogIdentity()), ids = k.map(x => x.publicKeyHex)
  const { genesis, entries } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, domains: [{ ...DOMAIN, finality: committeePolicy(ids, 'majority', { settles: 'topics' }) }],
    initialAuthority: k.flatMap((x, i) => admitAs(x.publicKeyHex, 'writer', `voter-${i}`)),
    finality: committeePolicy(ids, 'majority', { quietMs: 100, intervalMs: 0 }),
  })
  const open = (identity: Identity, store = new MemoryBytesStore(), engine = true) => LogSession.open({
    logId: genesis.logId, genesis, identity, domains: genesis.domains, programs: [LIST], store,
    initialBindings: genesis.domains.flatMap(d => d.topics.map(topic => ({ domain: d.domain, topic, programHash: LIST.hash, initialState: [] }))),
    now: clock.now, after: clock.after, ...(engine ? { engine: loadCommitteeEngine } : {}),
  })
  const stores = k.map(() => new MemoryBytesStore()), voters = await Promise.all(k.map((x, i) => open(x, stores[i])))
  for (const s of voters) await give(s, 'authority', entries)
  return { clock, owner, k, open, stores, voters, entries }
}

async function gossip(sessions: readonly LogSession[]): Promise<void> {
  for (let i = 0; i < sessions.length; i++) for (let j = i + 1; j < sessions.length; j++) await reconcilePeerSessions(sessions[i]!, sessions[j]!)
}
const write = async (s: LogSession, topic: string, text: string): Promise<string> => (await s.authorCommand({ domain: 'notes', topic, command: 'add', input: text })).factId
const states = (s: LogSession) => ['one', 'two'].map(t => s.getEngine('notes').getTopicState(t))

/** Vote and tell each other, `ms` at a time, until `done`; how long that took by the voters' clock. */
async function until(clock: { t: number }, sessions: readonly LogSession[], done: () => boolean, ms = 100, turns = 600): Promise<number> {
  const from = clock.t
  for (let turn = 0; turn < turns; turn++) {
    if (done()) return clock.t - from
    clock.t += ms
    for (const s of sessions) await s.publishVotes()
    await new Promise(r => setTimeout(r, 5))
    await gossip(sessions)
  }
  throw new Error(`not in ${turns} turns: ${JSON.stringify(sessions.map(s => [s.finality('authority').finalThroughMs, s.finality('notes').finalThroughMs, s.votingError ?? null]))}`)
}
const final = (sessions: readonly LogSession[], ...ids: string[]) => () => sessions.every(s => ids.every(id => s.factStatus('notes', id) === 'final'))

describe('domains that settle each topic by itself', () => {
  it('makes entries final with one exchange, long before their time is closed, and closes all topics together', async () => {
    const { clock, voters } = await world()
    clock.t += 10
    const [x, y] = [await write(voters[0]!, 'one', 'x'), await write(voters[1]!, 'two', 'y')]
    await gossip(voters)
    const took = await until(clock, voters, () => voters.every(s => [x, y].every(id => s.factStatus('notes', id) === 'accepted')))
    expect(took).toBeLessThanOrEqual(500)
    await until(clock, voters, final(voters, x, y), 5_000)
    await expect.poll(() => voters.map(states)).toEqual(voters.map(() => [['x'], ['y']]))
  }, 60_000)

  it('keeps its calendar for good, while others can come to vote', async () => {
    const { owner, k, open, entries } = await world(), s = await open(owner), ids = k.map(x => x.publicKeyHex)
    await give(s, AUTHORITY_DOMAIN, entries)
    const change = (options: Parameters<typeof committeePolicy>[2], voters = ids) => s.submitAuthority([{ relation: 'domain_finality', domain: 'notes', verifier: { verifier: 'anchor-quorum', policy: committeePolicy(voters, 'majority', options) } }])
    for (const other of [{}, { settles: 'topics', closingEveryMs: 30_000 }, { settles: 'topics', quietMs: 5_000 }] as const) expect(await change(other)).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(await change({ settles: 'topics' }, ids.slice(1))).toMatchObject({ ok: true })
    for (const wrong of [{ closingEveryMs: 1_000 }, { settles: 'topics', intervalMs: 1_000 }, { settles: 'topics', closingEveryMs: 0 }] as const) expect(settlementPolicyProblem(committeePolicy(ids, 'majority', wrong))).toMatch('closingEveryMs')
  })

  it('settles with one of four away, who finds the same once it is back', async () => {
    const { clock, voters } = await world(), here = voters.slice(0, 3)
    clock.t += 10
    // Two who want the same place: the earlier one goes first, and both count
    const x = await write(here[0]!, 'one', 'x')
    clock.t += 1
    const y = await write(here[1]!, 'one', 'y')
    await gossip(here)
    await until(clock, here, final(here, x, y), 1_000)
    await gossip(voters)
    await until(clock, voters, final(voters, x, y), 1_000)
    await expect.poll(() => voters.map(states)).toEqual(voters.map(() => [['x', 'y'], []]))
  }, 60_000)

  it('goes on after a restart, and a device without the engine counts the same', async () => {
    const { clock, k, open, stores, voters, entries } = await world(), reader = await open(createLogIdentity(), undefined, false), ids: string[] = []
    await give(reader, 'authority', entries)
    let here = voters.slice(0, 3)
    for (let round = 0; round < 3; round++) {
      clock.t += 10
      ids.push(await write(here[round]!, 'one', `w${round}`))
      await gossip([reader, ...here])
      await until(clock, [reader, ...here], final([reader, ...here], ...ids), 1_000)
      for (const s of here) await s.close()
      here = await Promise.all([0, 1, 2].map(i => open(k[i]!, stores[i])))
      expect(final(here, ...ids)()).toBe(true)
    }
    await expect.poll(() => [reader, ...here].map(s => states(s)[0])).toEqual([0, 1, 2, 3].map(() => ['w0', 'w1', 'w2']))
  }, 60_000)

  it('lasts where the service votes for the authority: it closes it through the times that the topics close at', async () => {
    const clock = { t: START }, now = () => clock.t, voter = createLogIdentity(), k = Array.from({ length: 4 }, () => createLogIdentity())
    const host = new LogService({ identity: voter, store: new MemoryBytesStore(), now, autoVote: false }), genesis = await createLog(host, {
      creator: createLogIdentity(), createdAtMs: clock.t, finality: notaryPolicy(voter.id),
      domains: [{ ...DOMAIN, finality: committeePolicy(k.map(x => x.id), 'majority', { settles: 'topics' }) }],
      initialAuthority: k.flatMap((x, i) => admitAs(x.publicKeyHex, 'writer', `voter-${i}`)),
    })
    const voters = await Promise.all(k.map(identity => LogSession.open({
      logId: genesis.logId, genesis, identity, host, domains: genesis.domains, programs: [LIST], store: new MemoryBytesStore(), now, engine: loadCommitteeEngine,
      initialBindings: DOMAIN.topics.map(topic => ({ domain: 'notes', topic, programHash: LIST.hash, initialState: [] })),
    })))
    for (const s of voters) await s.syncWithHost()
    clock.t += 5 * 3_600_000
    const id = await write(voters[0]!, 'one', 'x')
    let turns = 0
    for (; turns < 90 && !voters.every(s => s.lasts('notes', id)); turns++) {
      for (const s of voters) await s.syncWithHost()
      await until(clock, voters, () => false, 100, 1).catch(() => undefined)
      clock.t += 900
      await host.vote(genesis.logId)
    }
    expect(voters.map(s => s.lasts('notes', id))).toEqual(voters.map(() => true))
    // The minute is over, and nothing more is owed
    expect(await host.nextVoteAt(genesis.logId)).toBeNull()
  }, 60_000)

  it('the first payment after quiet hours waits for nothing but its votes: the authority catches up beside it', async () => {
    const { clock, voters } = await world()
    for (let round = 0; round < 3; round++) {
      clock.t += 3 * 3_600_000 + 10
      const id = await write(voters[round]!, 'one', `w${round}`)
      await gossip(voters)
      expect(await until(clock, voters, () => voters.every(s => ['accepted', 'final'].includes(s.factStatus('notes', id))))).toBeLessThanOrEqual(1_000)
    }
    await expect.poll(() => voters.map(s => states(s)[0])).toEqual(voters.map(() => ['w0', 'w1', 'w2']))
  }, 60_000)

  it('whoever starts at a closing goes on from there, in the middle of what the others settle', async () => {
    const { clock, owner, k, open, voters, entries } = await world(), here = voters.slice(0, 3), ids: string[] = []
    const pay = async (from: LogSession, text: string, all: readonly LogSession[], topic = 'one') => {
      ids.push(await write(from, topic, text))
      await gossip(all)
      await until(clock, all, final(all, ids.at(-1)!), 1_000)
    }
    clock.t += 10
    for (const text of ['a', 'b', 'c']) await pay(here[0]!, text, here)
    const bundle = (await here[0]!.exportCheckpoint('notes'))!, checkpoint = await saidBy(owner, bundle.base)
    expect((bundle.base.throughMs + 1) % 60_000).toBe(0)
    await pay(here[1]!, 'd', here)
    // The fourth voter lost all it had, and starts from what the others say
    const fourth = await open(k[3]!)
    await give(fourth, AUTHORITY_DOMAIN, entries)
    fourth.keys.add(owner.publicKey)
    await giveVotes(here[0]!, fourth)
    expect(await fourth.installCheckpoints([handedOver(fourth, checkpoint, bundle)])).toEqual({ installed: ['notes'], refused: [] })
    const all = [...here, fourth]
    await gossip(all)
    await pay(here[2]!, 'e', all)
    await pay(fourth, 'f', all, 'two')
    await expect.poll(() => all.map(states)).toEqual(all.map(() => [['a', 'b', 'c', 'd', 'e'], ['f']]))
    expect(all.map(s => s.votingError ?? null)).toEqual([null, null, null, null])
  }, 60_000)
})
