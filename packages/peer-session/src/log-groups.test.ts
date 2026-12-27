import { describe, expect, it, vi } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { admitAs, AUTHORITY_DOMAIN, createAuthorityEntry } from './datalog-authority.js'
import { anchorBinding } from './domain-records.js'
import { give } from './entries.fixture.js'
import { settlementOf, type SettlementPolicy } from './log-anchors.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { buildLogGenesis, createLogIdentity, LogSession } from './log-session.js'
import { SessionPresence } from './log-session-presence.js'
import type * as GroupSize from './group-size.js'
import { AGED } from './member-draw.js'
import { groupsOf } from './member-groups.js'
import { loadCommitteeEngine } from './native.js'
import { CALL_MS, VOTING_PERIODS } from './periods.js'
import { said } from './votes.fixture.js'
import { steppedClock } from './stepped-clock.fixture.js'

/** Really it takes more than a hundred voters for two groups. */
vi.mock('./group-size.js', async original => ({ ...await original<typeof GroupSize>(), piecesOf: (there: number) => ({ pieces: there >= 14 ? 2 : 1, liars: 1 }) }))

/** Voters draw themselves into groups by numbers they fixed before (docs/FINALITY.md#members-who-validate-while-present), in sessions without any service. */
const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
const { periodMs: HOUR, noticeMs } = VOTING_PERIODS, NEXT = Math.ceil(1_766_400_000_000 / HOUR) * HOUR, TOPICS = Array.from({ length: 6 }, (_, i) => `t${i}`)

describe('a log whose voters are enough for two groups', () => {
  it('draws them by itself once three draws came before it, and each group decides its topics alone', async () => {
    const clock = steppedClock(NEXT - HOUR / 2), owner = createLogIdentity({ signingSeed: new Uint8Array(32).fill(99), wrapSeed: new Uint8Array(64).fill(99) })
    const k = Array.from({ length: 16 }, (_, i) => createLogIdentity({ signingSeed: new Uint8Array(32).fill(i + 1), wrapSeed: new Uint8Array(64).fill(i + 1) }))
    const settles = (more: object): SettlementPolicy => ({ signers: { keys: k.map(x => x.id), present: { oneLiarIn: 16, groups: 2 } }, ...more })
    const { genesis, entries: first } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t - 1_000, finality: settles({}),
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: TOPICS, finality: settles({ settles: 'topics' }) }],
      initialAuthority: [{ relation: 'role', name: 'voter', label: 'Voter', caps: ['read', 'write', 'anchor'] }],
    })
    const admitted = createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: clock.t - 500, assertions: k.flatMap((x, i) => admitAs(x.publicKeyHex, 'voter', `person-${i}`)) })
    const sessions = await Promise.all(k.map(identity => LogSession.open({
      logId: genesis.logId, genesis, identity, domains: genesis.domains, programs: [LIST], store: new MemoryBytesStore(), now: clock.now, after: clock.after, engine: loadCommitteeEngine,
      initialBindings: TOPICS.map(topic => ({ domain: 'notes', topic, programHash: LIST.hash, initialState: [] })),
    })))
    for (const s of sessions) await give(s, AUTHORITY_DOMAIN, [...first, admitted])
    /** From one to the next, and back. */
    const gossip = async (who: readonly LogSession[] = sessions) => {
      for (let i = 1; i < who.length; i++) await reconcilePeerSessions(who[i - 1]!, who[i]!)
      for (let i = who.length - 1; i > 0; i--) await reconcilePeerSessions(who[i - 1]!, who[i]!)
    }
    const looks = vi.spyOn(SessionPresence.prototype, 'look')
    const run = async (until: number, stepMs: number, who: readonly LogSession[] = sessions) => {
      while (clock.t < until) {
        clock.t = Math.min(until, clock.t + stepMs)
        for (const s of who) await s.publishVotes()
        // No vote waits for what a session says of being there: a real clock leaves it a minute, this one goes on at once
        await Promise.all(looks.mock.results.splice(0).map(({ value }) => value as Promise<void>))
        await gossip(who)
      }
    }
    // Each stands at once, and the first draw takes what became of the first few seeds
    const LAST = AGED + 1
    for (let i = 0; i <= LAST; i++) {
      const fixed = NEXT + i * HOUR - noticeMs
      await run(fixed - CALL_MS - 61_000, HOUR / 4)
      await run(fixed + 5_000, 5_000)
      expect(sessions.map(s => s.authority!.latest().registers.validators.voters.at(-1)?.groups.length)).toEqual(sessions.map(() => i < AGED ? 1 : 2))
    }
    clock.t = NEXT + LAST * HOUR + 60_000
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
    const view = sessions[0]!.authority!, from = NEXT + LAST * HOUR, policy = settlementOf(anchorBinding(settles({ settles: 'topics' })))!, drawn = view.presentVoters(policy, from, from - noticeMs)
    const groups = groupsOf({ from, untilMs: from + HOUR - 1, policy }, drawn.seed, drawn.groups.map(g => ({ ...g, from }))), named = new Map<string, Set<string>>()
    expect(groups.all.flatMap(g => g.voters.signers).sort()).toEqual(k.map(x => x.id).sort())
    expect(groups.all).toHaveLength(2)
    for (const vote of sessions[0]!.votesOn('notes')) for (const { topic } of said(vote).places ?? []) named.set(topic, (named.get(topic) ?? new Set()).add(vote.by))
    expect([...named.keys()].sort()).toEqual(TOPICS)
    for (const [topic, who] of named) expect([...who].filter(by => !groups.of(topic).voters.signers.includes(by as never))).toEqual([])
    // One of the larger group falls asleep after it has answered: the others are enough for one exchange still
    const asleep = [...groups.all].sort((a, b) => b.voters.signers.length - a.voters.signers.length)[0]!.voters.signers[0]!, awake = sessions.filter((_, i) => k[i]!.id !== asleep)
    const less = await writes(awake)
    const together = null
    if (process.env['GROUP_COST'] !== undefined) console.log(JSON.stringify({ all, less, together }))
    for (const s of sessions) await s.close()
  }, 280_000)
})
