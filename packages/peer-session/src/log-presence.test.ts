import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8, type PrincipalId, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { createAuthorityEntry } from './authority-fold.js'
import { saidBy } from './checkpoint-state-fixture.js'
import { give } from './entries.fixture.js'
import type { SettlementPolicy } from './log-anchors.js'
import { encodeCheckpointBundle } from './log-session-checkpoint-format.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { buildLogGenesis, createLogIdentity, LogSession } from './log-session.js'
import { loadCommitteeEngine } from './native.js'
import { askedAt, liarsAmong, presenceOf } from './member-draw.js'
import { ANSWER_MS, CALL_MS, VOTING_PERIODS } from './periods.js'
import type { TagRelay } from './log-session-tags.js'
import { openTagMail, packTagMail, placeOf, sortTagMail } from './tag-mail.js'
import { giveVotes } from './votes.fixture.js'
import { admitAs, agent, agentOf, loan, rekey } from './authority-page.fixture.js'

/** Who votes is settled every hour by those who are there (docs/FINALITY.md#members-who-validate-while-present), in sessions without any service. */
const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
const { periodMs: HOUR, noticeMs } = VOTING_PERIODS
/** Half an hour before a period begins. */
const NEXT = Math.ceil(1_766_400_000_000 / HOUR) * HOUR, START = NEXT - HOUR / 2, FIXED = NEXT - noticeMs, CALL = FIXED - CALL_MS

/** `members` can vote, and the first `voting` of them begin. */
async function world(members: number, voting = members) {
  const clock = { t: START }, owner = createLogIdentity(), k = Array.from({ length: members }, () => createLogIdentity())
  const policy = (more: object): SettlementPolicy => ({ signers: { keys: k.slice(0, voting).map(x => x.id), present: { oneLiarIn: 10 } }, ...more })
  const { genesis, entries: first } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t - 1_000, finality: policy({}),
    settings: { '/': { order: policy({ settles: 'topics' }) } },
    initialAuthority: [{ relation: 'words', at: '/', name: 'voter', may: ['anchor', 'read', 'write'] }],
  })
  const admitted = createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: clock.t - 500, assertions: k.flatMap((x, i) => admitAs(x.publicKeyHex, 'voter', `person-${i}`)) })
  const entries = [...first, admitted]
  const open = (identity: typeof owner, store = new MemoryBytesStore()) => LogSession.open({
    logId: genesis.logId, genesis, identity, programs: [LIST], store, now: () => clock.t, engine: loadCommitteeEngine,
    initialBindings: [{ topic: 'one', programHash: LIST.hash, initialState: [] }],
  })
  const stores = k.map(() => new MemoryBytesStore()), sessions = await Promise.all(k.map((x, i) => open(x, stores[i])))
  for (const s of sessions) await give(s, AUTHORITY_DOMAIN, entries)
  return { clock, k, ids: k.map(x => x.id), owner, logId: genesis.logId, open, stores, sessions, entries }
}

async function gossip(sessions: readonly LogSession[]): Promise<void> {
  for (let i = 0; i < sessions.length; i++) for (let j = i + 1; j < sessions.length; j++) await reconcilePeerSessions(sessions[i]!, sessions[j]!)
}
/** The clock goes on to `until`, and those who are there do what they owe: `stepMs` at a time. */
async function run(clock: { t: number }, sessions: readonly LogSession[], until: number, stepMs = 1_000): Promise<void> {
  while (clock.t < until) {
    clock.t = Math.min(until, clock.t + stepMs)
    for (const s of sessions) await s.publishVotes()
    await new Promise(r => setTimeout(r, 2))
    await gossip(sessions)
  }
}
const votersAt = (s: LogSession, ms: number): readonly PrincipalId[] => {
  return s.authority!.signerSegments(AUTHORITY_DOMAIN, s.finality(AUTHORITY_DOMAIN).policy!, Number.NEGATIVE_INFINITY).findLast(x => x.from <= ms)!.signers
}
/** `by` writes a line, and everybody comes to see it for good. */
async function lasts(clock: { t: number }, sessions: readonly LogSession[], by: LogSession, text: string): Promise<void> {
  const { factId } = await by.authorCommand({ topic: 'one', command: 'add', input: text })
  await gossip(sessions)
  const from = clock.t, all = (done: (s: LogSession) => boolean) => sessions.every(done)
  while (!all(s => s.factStatus('/', factId) === 'accepted') && clock.t < from + 60_000) await run(clock, sessions, clock.t + 100, 100)
  expect(sessions.map(s => s.factStatus('/', factId))).toEqual(sessions.map(() => 'accepted'))
  while (!all(s => s.lasts('/', factId)) && clock.t < from + 180_000) await run(clock, sessions, clock.t + 1_000)
  expect(sessions.map(s => s.lasts('/', factId))).toEqual(sessions.map(() => true))
}
/** Those who are there settle who votes from `from` on. With one asleep votes alone are too few, and they agree on it: whoever waits for a proposer waits by the real clock. */
async function settle(clock: { t: number }, sessions: readonly LogSession[], from = NEXT): Promise<void> {
  await run(clock, sessions, from - noticeMs + 10_000)
  const open = () => sessions.some(s => presentEntries(s).some(({ id }) => s.factStatus(AUTHORITY_DOMAIN, id) === 'provisional'))
  for (let turn = 0; turn < 1_500 && open(); turn++) await run(clock, sessions, clock.t + 100, 100)
  expect(open()).toBe(false)
}
const presentEntries = (s: LogSession) => [...s.authority!.entries().values()].filter(e => e.says.some(x => x.relation === 'present'))

describe('a log whose members vote while they are there', () => {
  it('lets go of one who is away and takes in one who came, with one entry and nobody told to', async () => {
    const { clock, ids, sessions } = await world(6, 5), there = [...sessions.slice(1)]
    await run(clock, there, CALL - 1_000, HOUR / 4)
    await settle(clock, there)
    for (const s of there) {
      expect(presentEntries(s).map(({ id }) => s.factStatus(AUTHORITY_DOMAIN, id))).toEqual(['final'])
      expect(votersAt(s, NEXT - 1)).toEqual([...ids.slice(0, 5)].sort())
      expect(votersAt(s, NEXT)).toEqual([...ids.slice(1)].sort())
    }
    // The newcomer's vote counts from the next period on, in every domain
    clock.t = NEXT + 60_000
    await lasts(clock, there, there[4]!, 'hello')
    expect(there.map(s => s.getEngine().getTopicState('one'))).toEqual(there.map(() => ['hello']))
  }, 120_000)

  it('serves one who comes back in the middle of a period as always, and lets them vote again from the next one on', async () => {
    const { clock, ids, sessions } = await world(5), [late, ...there] = sessions
    await run(clock, there, CALL - 1_000, HOUR / 4)
    await settle(clock, there)
    clock.t = NEXT + 5 * 60_000
    await gossip(sessions)
    await lasts(clock, sessions, late!, 'back')
    expect(votersAt(late!, clock.t)).toEqual([...ids.slice(1)].sort())
    await run(clock, sessions, CALL + HOUR - 1_000, HOUR / 4)
    await settle(clock, sessions, NEXT + HOUR)
    for (const s of sessions) expect(votersAt(s, NEXT + HOUR)).toEqual([...ids].sort())
  }, 120_000)

  it('goes on with what its store holds, in the middle of settling who votes next', async () => {
    const { clock, k, ids, open, stores, sessions } = await world(5), [, ...there] = sessions
    await run(clock, there, CALL - 1_000, HOUR / 4)
    await run(clock, there, CALL + ANSWER_MS - 1_000)
    await there[0]!.close()
    const again = await open(k[1]!, stores[1]), now = [again, ...there.slice(1)]
    await settle(clock, now)
    for (const s of now) expect(votersAt(s, NEXT)).toEqual([...ids.slice(1)].sort())
  }, 60_000)

  it('knows the voters from a checkpoint alone, and lets whoever starts there vote again', async () => {
    const { clock, k, ids, open, sessions, owner } = await world(5), there = sessions.slice(1)
    await run(clock, there, CALL - 1_000, HOUR / 4)
    await settle(clock, there)
    const bundle = (await there[0]!.exportCheckpoint(AUTHORITY_DOMAIN))!, checkpoint = await saidBy(owner, bundle.base)
    // The one who was away lost all it had
    const fresh = await open(k[0]!)
    fresh.keys.add(owner.publicKey)
    await giveVotes(there[0]!, fresh)
    expect(await fresh.installCheckpoints([{ checkpoint, bundle: encodeCheckpointBundle(bundle) }])).toEqual({ installed: [AUTHORITY_DOMAIN], refused: [] })
    expect(fresh.authority!.entries().size).toBe(0)
    const { policy } = fresh.finality(AUTHORITY_DOMAIN), after = fresh.authority!.startsAtMs + 1
    expect(fresh.authority!.signerSegments(AUTHORITY_DOMAIN, policy!, after)).toEqual(there[0]!.authority!.signerSegments(AUTHORITY_DOMAIN, policy!, after).slice(-2).map((s, i) => i === 0 ? { ...s, from: Number.NEGATIVE_INFINITY } : s))
    const all = [fresh, ...there]
    await gossip(all)
    await run(clock, all, CALL + HOUR - 1_000, HOUR / 4)
    await settle(clock, all, NEXT + HOUR)
    for (const s of there) expect(votersAt(s, NEXT + HOUR)).toEqual([...ids].sort())
    expect(fresh.authority!.signerSegments(AUTHORITY_DOMAIN, policy!, after).at(-1)!.signers).toEqual([...ids].sort())
  }, 60_000)

  it('lets a device that would rather not vote go at the end of the period, and come back when it likes', async () => {
    const { clock, ids, sessions } = await world(5), [tired] = sessions as [LogSession]
    tired.validates = false
    // It still votes for the others in this period
    await lasts(clock, sessions, tired, 'still here')
    await run(clock, sessions, CALL - 1_000, HOUR / 4)
    // Not asked for anything before the voters are fixed
    await run(clock, sessions, CALL + ANSWER_MS - 1_000)
    expect(tired.nextVoteDueAt() ?? Number.POSITIVE_INFINITY).toBeGreaterThan(clock.t)
    await settle(clock, sessions)
    for (const s of sessions) expect(votersAt(s, NEXT)).toEqual([...ids.slice(1)].sort())
    clock.t = NEXT + 5 * 60_000
    await gossip(sessions)
    await lasts(clock, sessions, tired, 'reads and writes as always')
    expect(tired.signsFinality).toBe(false)
    tired.validates = true
    await run(clock, sessions, CALL + HOUR - 1_000, HOUR / 4)
    await settle(clock, sessions, NEXT + HOUR)
    for (const s of sessions) expect(votersAt(s, NEXT + HOUR)).toEqual([...ids].sort())
  }, 120_000)

  it('counts a person once, whatever agents they have and however many devices they have', async () => {
    const { clock, k, ids, open, sessions, owner, logId, entries } = await world(6, 5), workers = Array.from({ length: 3 }, () => createLogIdentity()), second = createLogIdentity(), nobody = createLogIdentity()
    clock.t += 1_000
    // The sixth person comes with two devices, and with three agents
    const more = createAuthorityEntry({ logId, author: owner, authorTimeMs: clock.t, assertions: [
      ...admitAs(second.publicKeyHex, 'voter', 'person-5'),
      ...admitAs(nobody.publicKeyHex, 'voter'),
    ] })
    clock.t += 1_000
    const theirs = createAuthorityEntry({ logId, author: k[5]!, authorTimeMs: clock.t, assertions: workers.flatMap(w => {
      const id = agentOf(w)
      return [agent(id, 'person-5'), rekey(id, 'person-5', w, logId), loan(`acct:${id}`, ['anchor', 'read', 'write'])]
    }) })
    const all = [...sessions, ...await Promise.all([second, ...workers].map(x => open(x)))]
    for (const s of all) await give(s, AUTHORITY_DOMAIN, [...entries, more, theirs])
    // What is lent to them they have, and it makes nobody of theirs a voter: each would be its person's second vote
    expect(all.map(s => s.authority!.can(s.identity.id, 'anchor', logId, clock.t + 1))).toEqual(all.map(() => true))
    await run(clock, all, CALL - 1_000, HOUR / 4)
    await settle(clock, all)
    // Six voters and the owner of the log may vote, by any of their devices, and nobody who belongs to no account, whoever let them in
    for (const s of all) {
      const now = s.authority!.signerSegments(AUTHORITY_DOMAIN, s.finality(AUTHORITY_DOMAIN).policy!, Number.NEGATIVE_INFINITY).at(-1)!
      expect([now.from, now.signers.length, now.liars]).toEqual([NEXT, 6, 1])
      expect(now.signers.filter(id => !ids.includes(id) && id !== second.id)).toEqual([])
      expect(new Set([...s.authority!.latest().registers.validators.standing.values()].map(d => d.person))).toEqual(new Set(k.map((_, i) => `acct:person-${i}`)))
    }
    // Who works for somebody isn't even asked
    for (const w of all.slice(-3)) expect([w.votesOn(AUTHORITY_DOMAIN).filter(v => v.by === w.identity.id).length, w.signsFinality]).toEqual([0, false])
  }, 120_000)

  it('stops one who is removed at once, and what a decision takes stays the same until the period ends', async () => {
    const { clock, ids, sessions, owner, logId } = await world(5), out = ids[2]!
    clock.t += 1_000
    const removal = createAuthorityEntry({ logId, author: owner, authorTimeMs: clock.t, assertions: [{ relation: 'revoke_device', principalHex: out }] })
    for (const s of sessions) await give(s, AUTHORITY_DOMAIN, [removal])
    const now = sessions[0]!.authority!.signerSegments(AUTHORITY_DOMAIN, sessions[0]!.finality(AUTHORITY_DOMAIN).policy!, Number.NEGATIVE_INFINITY).at(-1)!
    expect(now).toMatchObject({ from: clock.t + 1, signers: [...ids].sort(), stopped: [out], liars: 1 })
    // Nobody brings them back by an entry about who is there
    const left = sessions.filter((_, i) => i !== 2)
    await run(clock, left, CALL - 1_000, HOUR / 4)
    await settle(clock, left)
    for (const s of left) expect(votersAt(s, NEXT)).toEqual(ids.filter(id => id !== out).sort())
  }, 60_000)

  it('writes nothing where the same ones are there, and asks nobody to do anything until the next call', async () => {
    const { clock, ids, sessions } = await world(4)
    await run(clock, sessions, CALL - 1_000, HOUR / 4)
    // All that wakes a quiet device is the call, and closing the time by which somebody has to stand for it
    expect(sessions.map(s => s.nextVoteDueAt())).toEqual(sessions.map(() => CALL))
    await settle(clock, sessions)
    for (const s of sessions) {
      expect(presentEntries(s)).toEqual([])
      expect(votersAt(s, NEXT)).toEqual([...ids].sort())
    }
    expect(sessions.map(s => s.nextVoteDueAt())).toEqual(sessions.map(() => CALL - 60_000 + HOUR + 500))
  }, 60_000)

  it('does not list an entry that leaves out somebody who is there, and settles it rightly all the same', async () => {
    const { clock, ids, sessions } = await world(5), [liar, ...honest] = sessions, out = ids[4]!
    await run(clock, sessions, CALL - 1_000, HOUR / 4)
    await run(clock, sessions, CALL + ANSWER_MS - 1_000)
    clock.t = CALL + ANSWER_MS
    const { validators } = liar!.authority!.latest().registers, now = { from: Number.NEGATIVE_INFINITY, seed: '', groups: [[...ids].sort()], liars: liarsAmong(10, 5) }
    const said = presenceOf(askedAt(validators, now, NEXT, HOUR), new Map(ids.filter(id => id !== out).map(id => [id, ''])), HOUR)
    expect(await liar!.submitAuthority([{ relation: 'present', ...said }])).toMatchObject({ ok: true })
    await gossip(sessions)
    await settle(clock, sessions)
    for (const s of honest) {
      expect(presentEntries(s).map(({ id }) => s.factStatus(AUTHORITY_DOMAIN, id))).toEqual(['refused'])
      expect(votersAt(s, NEXT)).toEqual([...ids].sort())
    }
  }, 60_000)

  it('changes nothing in the smaller half of a split network, however long it lasts', async () => {
    const { clock, ids, sessions } = await world(5), few = sessions.slice(0, 2)
    await run(clock, few, CALL - 1_000, HOUR / 4)
    await run(clock, few, FIXED + 10_000)
    for (const s of few) {
      expect(presentEntries(s).filter(({ id }) => s.factStatus(AUTHORITY_DOMAIN, id) === 'final')).toEqual([])
      expect(votersAt(s, NEXT)).toEqual([...ids].sort())
    }
  }, 60_000)

  it('refuses one who does not vote, another time and a policy that the authority does not have', async () => {
    const { clock, sessions } = await world(5, 4), [voter, , , , waiting] = sessions
    const say = (s: LogSession, change: object = {}) => s.submitAuthority([{ relation: 'present', from: NEXT, there: new Uint8Array(1), numbers: new Uint8Array(), ...change }])
    expect(await say(voter!)).toMatchObject({ ok: false, code: 'AUTHORITY_PRESENT' })
    clock.t = CALL + ANSWER_MS
    expect(await say(waiting!)).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(await say(voter!, { from: NEXT + HOUR })).toMatchObject({ ok: false, code: 'AUTHORITY_PRESENT' })
    expect(await say(voter!, { numbers: new Uint8Array(32) })).toMatchObject({ ok: false, code: 'AUTHORITY_PRESENT' })
    const creator = createLogIdentity()
    expect(() => buildLogGenesis({ creator, creatorAccountId: 'a', createdAtMs: START, settings: { '/': { order: { signers: { keys: [creator.id], present: { oneLiarIn: 10 } } } } } })).toThrow(/while they are there only where they do so/u)
  })

  it('takes in one who has no link to any voter and sends its number over the relay', async () => {
    const { clock, ids, sessions } = await world(6, 5), voters = sessions.slice(1, 5), newcomer = sessions[5]!
    // Newcomer stands before the call, then has no direct peer link at the call
    await run(clock, [...voters, newcomer], CALL - 1_000, HOUR / 4)
    const online = new Set([...voters, newcomer].map(s => s.identity.id)), byPlace = new Map(voters.map(s => [placeOf(s.identity.id), s]))
    let relayed = 0
    const delivered: Promise<void>[] = []
    const relay: TagRelay = {
      online: () => online,
      send: mail => {
        relayed += mail.length
        for (const [place, part] of sortTagMail(openTagMail(packTagMail(mail)))) {
          const to = byPlace.get(place)
          if (to?.tags !== null && to !== undefined) delivered.push(to.tags.receiveMail(relay, part))
        }
      },
    }
    newcomer.tagRelay = relay
    await run(clock, voters, CALL + 1_000, 1_000)
    await newcomer.publishVotes()
    await Promise.all(delivered)
    expect(relayed).toBe(voters.length)
    await settle(clock, voters)
    for (const s of voters) expect(votersAt(s, NEXT)).toEqual([...ids.slice(1)].sort())
    for (const s of sessions) await s.close()
  }, 60_000)

  it('does not split honest voters when a liar shows its number to only one of them or withholds it from them', async () => {
    // Part A: liar tells only one honest voter; honest gossip spreads the number to all honest voters
    const a = await world(5), [liarA] = a.sessions.slice(4), honestA = a.sessions.slice(0, 4)
    await run(a.clock, a.sessions, CALL - 1_000, HOUR / 4)
    a.clock.t = CALL + 1_000
    for (const s of a.sessions) await s.publishVotes()
    await reconcilePeerSessions(liarA!, honestA[1]!)
    await settle(a.clock, honestA)
    for (const s of honestA) expect(votersAt(s, NEXT)).toEqual([...a.ids].sort())
    for (const s of a.sessions) await s.close()

    // Part B: liar hides its number from honest voters and submits a present entry claiming itself there
    const b = await world(5), honestB = b.sessions.slice(0, 4), liarB = b.sessions[4]!
    await run(b.clock, b.sessions, CALL - 1_000, HOUR / 4)
    await run(b.clock, honestB, CALL + ANSWER_MS - 1_000)
    b.clock.t = CALL + ANSWER_MS
    const { validators } = liarB.authority!.latest().registers, now = { from: Number.NEGATIVE_INFINITY, seed: '', groups: [[...b.ids].sort()], liars: liarsAmong(10, 5) }
    const forged = presenceOf(askedAt(validators, now, NEXT, HOUR), new Map(b.ids.map(id => [id, ''])), HOUR)
    expect(await liarB.submitAuthority([{ relation: 'present', ...forged }])).toMatchObject({ ok: true })
    await reconcilePeerSessions(liarB, honestB[0]!)
    await settle(b.clock, honestB)
    for (const s of honestB) {
      expect(presentEntries(s).map(({ id }) => s.factStatus(AUTHORITY_DOMAIN, id)).sort()).toEqual(['final', 'refused'])
      expect(votersAt(s, NEXT)).toEqual([...b.ids.slice(0, 4)].sort())
    }
    for (const s of b.sessions) await s.close()
  }, 120_000)

  it('passes numbers through a peer that does not vote now when no voter link is open', async () => {
    const { clock, ids, sessions } = await world(6, 5), left = sessions.slice(0, 2), right = sessions.slice(2, 5), bridge = sessions[5]!
    await run(clock, sessions, CALL - 1_000, HOUR / 4)
    const viaBridge = async () => {
      await gossip(left)
      await gossip(right)
      await reconcilePeerSessions(left[0]!, bridge)
      await reconcilePeerSessions(right[0]!, bridge)
      await reconcilePeerSessions(left[0]!, bridge)
      await gossip(left)
      await gossip(right)
    }
    const step = async (until: number, stepMs = 1_000) => {
      while (clock.t < until) {
        clock.t = Math.min(until, clock.t + stepMs)
        for (const s of sessions) await s.publishVotes()
        await new Promise(r => setTimeout(r, 2))
        await viaBridge()
      }
    }
    await step(FIXED + 10_000)
    for (let turn = 0; turn < 1_500 && sessions.some(s => presentEntries(s).some(({ id }) => s.factStatus(AUTHORITY_DOMAIN, id) === 'provisional')); turn++) await step(clock.t + 100, 100)
    for (const s of sessions) expect(votersAt(s, NEXT)).toEqual([...ids].sort())
    for (const s of sessions) await s.close()
  }, 120_000)
})
