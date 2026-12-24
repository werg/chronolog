import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { admitAs } from './datalog-authority.js'
import { give } from './entries.fixture.js'
import { committeePolicy } from './log-anchors.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { buildLogGenesis, createLogIdentity, LogSession } from './log-session.js'
import type { DomainLogGenesis, DomainOptions } from './log-session-types.js'
import { loadCommitteeEngine } from './native.js'

/**
 * Closings in sessions (docs/FINALITY.md): four voters, one of whom may lie. Then an entry is in with four
 * votes and out with three against it, so with one voter away votes alone settle nothing.
 */
const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
const DOMAIN: DomainOptions = { domain: 'notes', isDefaultDomain: true, topics: ['list'] }, SLACK = 1_000

type Identity = ReturnType<typeof createLogIdentity>
interface World {
  readonly clock: { t: number }
  readonly genesis: DomainLogGenesis
  readonly k: readonly Identity[]
  readonly open: (identity: Identity, store?: MemoryBytesStore, engine?: boolean, now?: () => number) => Promise<LogSession>
}

async function world(n = 4): Promise<World & { readonly a: LogSession; readonly voters: LogSession[] }> {
  const clock = { t: 170_000 }, owner = createLogIdentity(), k = Array.from({ length: n }, () => createLogIdentity())
  const { genesis, entries } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, domains: [DOMAIN],
    initialAuthority: k.flatMap((x, i) => admitAs(x.publicKeyHex, 'writer', `voter-${i}`)),
    finality: committeePolicy(k.map(x => x.publicKeyHex), 'majority', { quietMs: SLACK, intervalMs: 0 }),
  })
  const open = (identity: Identity, store = new MemoryBytesStore(), engine = true, now = () => clock.t) => LogSession.open({
    logId: genesis.logId, genesis, identity, domains: genesis.domains, programs: [LIST], store,
    initialBindings: genesis.domains.map(d => ({ domain: d.domain, topic: d.topics[0]!, programHash: LIST.hash, initialState: [] })),
    now, ...(engine ? { engine: loadCommitteeEngine } : {}),
  })
  const a = await open(owner), voters = await Promise.all(k.map(x => open(x)))
  await give(a, 'authority', entries)
  return { clock, genesis, k, open, a, voters }
}

async function gossip(...sessions: LogSession[]): Promise<void> {
  for (let i = 0; i < sessions.length; i++) for (let j = i + 1; j < sessions.length; j++) await reconcilePeerSessions(sessions[i]!, sessions[j]!)
}
const write = async (s: LogSession, text: string, authorTimeMs?: number): Promise<string> =>
  (await s.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input: text, ...(authorTimeMs === undefined ? {} : { authorTimeMs }) })).factId
/** An entry of `a` that only the first of `voters` hears of before the others close its time, and a later one that all of them know. */
async function lateFor(clock: { t: number }, a: LogSession, voters: readonly LogSession[]): Promise<{ readonly late: string; readonly next: string }> {
  // Dated by hand, so its author doesn't write it again once it is out
  const late = await write(a, 'late', clock.t)
  await gossip(a, voters[0]!)
  clock.t += 1
  const next = await write(voters[1]!, 'b')
  await gossip(...voters.slice(1))
  for (const ms of [1, SLACK + 100, 1, 1]) await vote(clock, ms, ...voters)
  return { late, next }
}
const state = (s: LogSession): unknown => s.getEngine('notes').getTopicState('list')

/** Vote `ms` later. What voters agree by goes out by itself, one word in each vote, and no two votes have one time. */
async function vote(clock: { t: number }, ms: number, ...sessions: LogSession[]): Promise<void> {
  clock.t += ms
  for (const s of sessions) await s.publishVotes()
  await new Promise(done => setTimeout(done, 10))
}

/** Vote and tell each other, a second at a time, until `done`. Whoever is away and has its turn to propose is waited for by the real clock. */
async function until(clock: { t: number }, sessions: readonly LogSession[], done: () => boolean, turns = 1_500): Promise<number> {
  for (let turn = 0; turn < turns; turn++) {
    if (done()) return turn
    await vote(clock, 1_000, ...sessions)
    await gossip(...sessions)
  }
  throw new Error(`not in ${turns} turns: ${JSON.stringify(sessions.map(s => [s.finality('authority').finalThroughMs, s.finality('notes').finalThroughMs, s.votingError ?? null]))}`)
}

describe('closings in sessions', () => {
  it('settles what four voters left open with one of them away, on every device to the same', async () => {
    const { clock, a, voters } = await world(), three = voters.slice(0, 3), here = [a, ...three]
    await gossip(...here)
    clock.t += 10
    const id = await write(a, 'a')
    await gossip(...here)
    await until(clock, here, () => here.every(s => s.factStatus('notes', id) === 'final'))
    // One only a single voter hears of in time is out
    const { late, next } = await lateFor(clock, a, three)
    await until(clock, here, () => here.every(s => s.factStatus('notes', next) === 'final'))
    expect(here.map(s => s.factStatus('notes', late))).toEqual(['refused', 'refused', 'refused', 'refused'])
    await expect.poll(() => here.map(state)).toEqual([['a', 'b'], ['a', 'b'], ['a', 'b'], ['a', 'b']])
    // The fourth comes back, and holds the same
    await gossip(...here, voters[3]!)
    await until(clock, [...here, voters[3]!], () => voters[3]!.factStatus('notes', next) === 'final')
    await expect.poll(() => [state(voters[3]!), voters[3]!.factStatus('notes', late)]).toEqual([['a', 'b'], 'refused'])
  }, 120_000)

  it('says by itself what its clock kept it from saying, though all others wait for just that', async () => {
    const { clock, k, open, a, voters: [one, two, three] } = await world()
    await three!.close()
    // Set back right after it said yes to what was proposed. That it saw enough others do so, too, is what the two then wait for
    let back: LogSession | undefined, turns = 0
    const said = (word: string) => ['authority', 'notes'].some(d => back?.votesOn(d).some(v => bytesToHex(v.head.by) === k[2]!.id && v.parts.some(p => p.includes(word)))), behind = () => (turns < 20 && said('prevote') ? 60_000 : 0)
    const third = back = await open(k[2]!, undefined, true, () => clock.t - behind()), here = [a, one!, two!, third]
    await gossip(...here)
    clock.t += 10
    const id = await write(a, 'a')
    await gossip(...here)
    // Who is away may be the first to propose, and the others wait for it by the time of day (`proposeMs`): so the turns say nothing about that
    const giveUp = Date.now() + 60_000
    for (let heard = 0, wrong = 0; a.factStatus('notes', id) !== 'final'; turns += said('prevote') ? 1 : 0) {
      const votes = third.votesOn('notes').length + third.votesOn('authority').length, news = votes !== heard
      heard = votes
      await vote(clock, 1_000, one!, two!)
      // Its session looks when something came, and when it said it would
      if (news || (third.nextVoteDueAt() ?? Number.POSITIVE_INFINITY) <= clock.t - behind()) await vote(clock, 0, third)
      if (behind() > 0) { wrong++; expect(said('precommit')).toBe(false) }
      await gossip(...here)
      if (Date.now() > giveUp) throw new Error(`waits after ${wrong} turns with a wrong clock`)
    }
    await gossip(...here)
    expect([turns >= 20, here.map(s => s.factStatus('notes', id))]).toEqual([true, ['final', 'final', 'final', 'final']])
  }, 120_000)

  it('goes on after a restart, and a device without the engine counts closings', async () => {
    const { clock, k, open, a, voters } = await world(), stores = [new MemoryBytesStore(), new MemoryBytesStore(), new MemoryBytesStore()]
    for (const s of voters) await s.close()
    let three = await Promise.all(stores.map((store, i) => open(k[i]!, store)))
    const reader = await open(createLogIdentity(), undefined, false)
    for (let round = 0; round < 3; round++) {
      await gossip(a, reader, ...three)
      clock.t += 10
      const id = await write(a, `w${round}`)
      await gossip(a, ...three)
      await until(clock, [a, reader, ...three], () => [a, reader, ...three].every(s => s.factStatus('notes', id) === 'final'))
      for (const s of three) await s.close()
      three = await Promise.all(stores.map((store, i) => open(k[i]!, store)))
      expect(three.map(s => s.factStatus('notes', id))).toEqual(['final', 'final', 'final'])
    }
    await expect.poll(() => [state(a), state(reader)]).toEqual([['w0', 'w1', 'w2'], ['w0', 'w1', 'w2']])
  }, 120_000)

  it('goes on where everybody stopped, also after months: four with one away, three once all are there', async () => {
    for (const n of [4, 3]) {
      const { clock, k, open, a, voters } = await world(n), stores = Array.from({ length: n }, () => new MemoryBytesStore())
      for (const s of voters) await s.close()
      const start = (which: readonly number[]) => Promise.all(which.map(i => open(k[i]!, stores[i])))
      const here = Array.from({ length: n - 1 }, (_, i) => i)
      let some = await start(here)
      await gossip(a, ...some)
      const { late, next } = await lateFor(clock, a, some)
      for (const s of some) await s.close()
      clock.t += 100 * 86_400_000
      some = await start(here)
      if (n === 3) {
        // Nobody of three may lie, so one for it and one against leave it open until the third speaks
        for (let i = 0; i < 5; i++) { await vote(clock, 1_000, ...some); await gossip(a, ...some) }
        expect([a, ...some].map(s => s.factStatus('notes', next) === 'final')).toEqual([false, false, false])
        some.push(...await start([2]))
      }
      await until(clock, [a, ...some], () => [a, ...some].every(s => s.factStatus('notes', next) === 'final'))
      // The third heard of it only now, but had closed nothing
      const decided = n === 3 ? ['final', ['late', 'b']] : ['refused', ['b']]
      for (const s of [a, ...some]) await expect.poll(() => [s.factStatus('notes', late), state(s)]).toEqual(decided)
    }
  }, 120_000)
})
