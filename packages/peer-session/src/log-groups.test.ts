import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { admitAs, AUTHORITY_DOMAIN, createAuthorityEntry } from './datalog-authority.js'
import { anchorBinding } from './domain-records.js'
import { give } from './entries.fixture.js'
import { settlementOf, type SettlementPolicy } from './log-anchors.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { buildLogGenesis, createLogIdentity, LogSession } from './log-session.js'
import { groupsOf, openersAt } from './member-groups.js'
import { loadCommitteeEngine } from './native.js'
import { CALL_MS, VOTING_PERIODS } from './periods.js'
import { said } from './votes.fixture.js'

/** Voters draw themselves into groups by numbers they fixed before (docs/FINALITY.md#members-who-validate-while-present), in sessions without any service. */
const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
const { periodMs: HOUR, noticeMs } = VOTING_PERIODS, NEXT = Math.ceil(1_766_400_000_000 / HOUR) * HOUR, TOPICS = Array.from({ length: 6 }, (_, i) => `t${i}`)

describe('a log whose voters are enough for two groups', () => {
  it('draws them by itself from the fourth draw on, and each group decides its topics alone', async () => {
    const clock = { t: NEXT - HOUR / 2 }, owner = createLogIdentity(), k = Array.from({ length: 12 }, () => createLogIdentity())
    const settles = (more: object): SettlementPolicy => ({ signers: { keys: k.map(x => x.id), present: { oneLiarIn: 10 } }, ...more })
    const { genesis, entries: first } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t - 1_000, finality: settles({}),
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: TOPICS, finality: settles({ settles: 'topics' }) }],
      initialAuthority: [{ relation: 'role', name: 'voter', label: 'Voter', caps: ['read', 'write', 'anchor'] }],
    })
    const admitted = createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: clock.t - 500, assertions: k.flatMap((x, i) => admitAs(x.publicKeyHex, 'voter', `person-${i}`)) })
    const sessions = await Promise.all(k.map(identity => LogSession.open({
      logId: genesis.logId, genesis, identity, domains: genesis.domains, programs: [LIST], store: new MemoryBytesStore(), now: () => clock.t, engine: loadCommitteeEngine,
      initialBindings: TOPICS.map(topic => ({ domain: 'notes', topic, programHash: LIST.hash, initialState: [] })),
    })))
    for (const s of sessions) await give(s, AUTHORITY_DOMAIN, [...first, admitted])
    /** From one to the next, and back. */
    const gossip = async (who: readonly LogSession[] = sessions) => {
      for (let i = 1; i < who.length; i++) await reconcilePeerSessions(who[i - 1]!, who[i]!)
      for (let i = who.length - 1; i > 0; i--) await reconcilePeerSessions(who[i - 1]!, who[i]!)
    }
    const run = async (until: number, stepMs: number, who: readonly LogSession[] = sessions) => {
      while (clock.t < until) {
        clock.t = Math.min(until, clock.t + stepMs)
        for (const s of who) await s.publishVotes()
        await new Promise(r => setTimeout(r, 2))
        await gossip(who)
      }
    }
    const spoken = (s: LogSession) => [...s.authority!.entries().values()].filter(e => e.says.some(x => x.relation === 'opens'))
    await run(clock.t + 2_000, 1_000)
    // Each begins its chain at once, and says nothing more until it is drawn
    expect(sessions.map(s => spoken(s).length)).toEqual(sessions.map(() => 12))
    for (let i = 0; i <= 4; i++) {
      const fixed = NEXT + i * HOUR - noticeMs
      await run(fixed - CALL_MS, HOUR / 2)
      // At the last draw one of the eight keeps its number to itself
      const { registers } = sessions[0]!.authority!.latest(), eight = openersAt(registers, { signers: k.map(x => x.id).sort(), liars: 1 }, NEXT + i * HOUR, VOTING_PERIODS), silent = i < 4 ? -1 : k.findIndex(x => x.id === eight[0])
      await run(fixed, 5_000)
      await run(fixed + 65_000, 5_000, sessions.filter((_, j) => j !== silent))
      await run(fixed + 70_000, 5_000)
      expect([eight.length, ...sessions.map(s => spoken(s).length)]).toEqual([i === 0 ? 0 : 8, ...sessions.map(() => 12 + 8 * i - (i < 4 ? 0 : 1))])
    }
    clock.t = NEXT + 4 * HOUR + 60_000
    /** Each of `who` writes in a topic of its own, all at once: how long it took until all of them were in, and lasted, and in how many votes and bytes. */
    const writes = async (who: readonly LogSession[]) => {
      const written: { readonly topic: string; readonly id: string }[] = [], fromMs = clock.t, held = who[0]!.votesOn('notes').length
      for (const [i, topic] of TOPICS.entries()) written.push({ topic, id: (await who[i]!.authorCommand({ domain: 'notes', topic, command: 'add', input: topic })).factId })
      await gossip(who)
      const until = async (done: (s: LogSession, id: string) => boolean, stepMs: number, most: number) => {
        for (let i = 0; i < most && !who.every(s => written.every(({ id }) => done(s, id))); i++) await run(clock.t + stepMs, stepMs, who)
        expect(who.map(s => written.map(({ id }) => done(s, id)))).toEqual(who.map(() => written.map(() => true)))
        return clock.t - fromMs
      }
      const inMs = await until((s, id) => s.factStatus('notes', id) === 'accepted', 100, 1_000), votes = who[0]!.votesOn('notes').length - held
      return { inMs, votes, lastsMs: await until((s, id) => s.lasts('notes', id), 1_000, 200) }
    }
    const all = await writes(sessions)
    // Who named something in a topic belongs to the group that decides it
    const view = sessions[0]!.authority!, from = NEXT + 4 * HOUR, policy = settlementOf(anchorBinding(settles({ settles: 'topics' })))!, voters = view.presentVoters(policy, 10, from, from - noticeMs), drawn = view.drawnBy(voters, from, from - noticeMs, clock.t) as { readonly seed: string }
    const groups = groupsOf({ from, untilMs: from + HOUR - 1, policy, voters: { ...voters, from } }, drawn.seed), named = new Map<string, Set<string>>()
    expect(groups.all.map(g => g.voters.signers.length)).toEqual([6, 6])
    for (const vote of sessions[0]!.votesOn('notes')) for (const { topic } of said(vote).places ?? []) named.set(topic, (named.get(topic) ?? new Set()).add(vote.by))
    expect([...named.keys()].sort()).toEqual(TOPICS)
    for (const [topic, who] of named) expect([...who].filter(by => !groups.of(topic).voters.signers.includes(by as never))).toEqual([])
    // One of a group falls asleep after it has answered: five of six are enough for one exchange still
    const asleep = groups.of(TOPICS[0]!).voters.signers[0]!, awake = sessions.filter((_, i) => k[i]!.id !== asleep)
    const less = await writes(awake)
    // Away at the next call, it doesn't vote in the next period: eleven are too few for two groups, and decide together
    const fixed = from + HOUR - noticeMs
    await run(fixed - CALL_MS, HOUR / 2, awake)
    await run(fixed + 70_000, 5_000, awake)
    clock.t = from + HOUR + 60_000
    const next = awake[0]!.authority!, eleven = next.presentVoters(policy, 10, from + HOUR, fixed)
    expect([eleven.signers.length, eleven.signers.some(by => by === asleep), next.drawnBy(eleven, from + HOUR, fixed, clock.t)]).toEqual([11, false, {}])
    const together = await writes(awake)
    if (process.env['GROUP_COST'] !== undefined) console.log(JSON.stringify({ all, less, together }))
    for (const s of sessions) await s.close()
  }, 280_000)
})
