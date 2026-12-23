/**
 * In or out by topic (chronolog-ledger, docs/specs/10-MEMBER-CONSENSUS.md section 3). What takes time in
 * closing a window is to know that nothing earlier comes any more, in the whole domain. An entry only
 * has to know that for the topics it writes. So signers vote on what comes next in each topic's
 * history, and an entry is final as soon as enough of them agree, long before its window closes.
 *
 * A *place* is a topic and all of its history so far. One entry at most is ever final in a place. An
 * entry counts when it is final in every topic it writes.
 *
 * **Closing is an entry like any other**, one that writes every topic. Once it is final in them all,
 * everything dated before it is in or out, and the state there has one root. So there is no second
 * decision beside the histories that could say something else. With late messages one that let
 * entries in by listings of its own did.
 *
 * **A change of who may write goes first.** Otherwise whoever has a stolen device could hold up the very
 * entry that takes it away. The dates still rise in every history: a change that is dated ahead puts
 * out what waits with an earlier date, and that is dated anew.
 *
 * Nothing here reads a clock (the caller gives the time) or checks a signature. Votes are those of one stretch of signers, and
 * none of a signer that showed two chains or was stopped; its weight still counts in what is needed.
 */
import { liarsOf, segmentWeight, signerWeight, type ResolvedSettlement, type SignerSegment } from './log-anchors.js'

type Quorums = Pick<ResolvedSettlement, 'quorum' | 'equivocators'>

export interface TopicEntry {
  readonly id: string
  readonly atMs: number
  /** The topics it writes. What it only adds to has no place there. */
  readonly writes: readonly string[]
  /** Where it changes who may write, and how strongly: 1 for a single key, 2 for two at once, enough helpers, or the end of a change that has waited. */
  readonly changes?: Readonly<Record<string, 1 | 2>>
}

/** A signer's clock, and how far ahead of it a change by a single key may be dated; twice as far for a strong one. That has to be more than one message takes and twice what two clocks differ by. */
export interface PlaceClock { readonly nowMs: number; readonly aheadMs: number }

/** Each signer's one vote for a place: an entry's id, or null for "none". */
export type PlaceVotes = ReadonlyMap<string, string | null>

/** The order in every topic: by date, then id. */
export const comesBefore = (a: Pick<TopicEntry, 'atMs' | 'id'>, b: Pick<TopicEntry, 'atMs' | 'id'>): boolean =>
  a.atMs < b.atMs || (a.atMs === b.atMs && a.id < b.id)

/** The weight that makes an entry final in a place: more than `(n + 3 L) / 2`. Then whoever holds the votes of all but `L` sees more than `(n - L) / 2` for it, and for no other. */
export function placeWeight(policy: Quorums, seg: SignerSegment): number {
  return Math.floor((segmentWeight(seg) + 3 * liarsOf(policy, seg)) / 2) + 1
}

/** Whether `entry` can come next in a topic after `last`: it writes the topic and is dated later. So the dates rise in every history, one order fits them all, and what a history has passed never comes back. */
export const comesNext = (entry: TopicEntry, topic: string, last: TopicEntry | null): boolean =>
  entry.writes.includes(topic) && (last === null || comesBefore(last, entry))

const strength = (e: TopicEntry, topic: string): number => e.changes?.[topic] ?? 0

/** Whether a signer may vote for `entry` already. Its date has come, or it is a change and not too far ahead, or it stands right after `last`: else whatever follows a change would wait for that one's date. */
export const inTime = (entry: TopicEntry, topic: string, last: TopicEntry | null, clock: PlaceClock): boolean =>
  entry.atMs <= Math.max(clock.nowMs + strength(entry, topic) * clock.aheadMs, last === null ? -Infinity : last.atMs + 1)

/** What a signer votes for in a place: of the entries it holds that can come next and are in time, the strongest change, else the earliest. Null while there is none. */
export function placeVote(topic: string, last: TopicEntry | null, held: Iterable<TopicEntry>, clock: PlaceClock): TopicEntry | null {
  let first: TopicEntry | null = null
  for (const e of held) {
    if (!comesNext(e, topic, last) || !inTime(e, topic, last, clock)) continue
    const more = first === null ? 1 : strength(e, topic) - strength(first, topic)
    if (more > 0 || (more === 0 && comesBefore(e, first!))) first = e
  }
  return first
}

function weightsFor(seg: SignerSegment, votes: PlaceVotes): ReadonlyMap<string, number> {
  const weights = new Map<string, number>()
  seg.signers.forEach((s, i) => {
    const vote = votes.get(s)
    if (vote !== undefined && vote !== null) weights.set(vote, (weights.get(vote) ?? 0) + signerWeight(seg, i))
  })
  return weights
}

/**
 * The entry that enough signers voted for in a place, or null. More votes never change it. It can come
 * next there, since honest signers vote for no other and liars alone are too few.
 *
 * Whoever sees a place final hands on the votes that made it so. A liar may have shown its own to
 * some only, and where they were needed the others would wait for good.
 */
export function finalByVotes(policy: Quorums, seg: SignerSegment, votes: PlaceVotes): string | null {
  const need = placeWeight(policy, seg)
  for (const [id, weight] of weightsFor(seg, votes)) if (weight >= need) return id
  return null
}

/**
 * What may be proposed for a place on which the signers did not agree, or null where `votes` do not
 * allow a proposal. They then settle it with a protocol that stands `L` liars of more than `3 L`
 * (Malachite), and a proposal of anything else is not valid. `votes` are those of just enough signers
 * to leave out no more than may lie. Whoever proposes hands on the entries they name (`entryOf`).
 *
 * - An entry with more than `(n - L) / 2` of these votes is the one. What is final by votes for
 *   anybody has more than that in every such set, so nothing else can be proposed, however late
 *   messages are. Both steps together are Bosco (Song and van Renesse, 2008).
 * - Otherwise it is the one that `placeVote` takes of those named. Were it the proposer's choice, one
 *   that lies could take a later entry and put the others out.
 *
 * Each signer asks this with its own clock before it accepts a proposal, and again in the next round.
 * So a liar who names a change dated a year ahead puts nothing out, and one at the edge is in time for
 * all as soon as the slowest clock is there. The first rule asks no clock: an honest signer is among
 * more than half, and the entry may be final already.
 */
export function placeProposal(input: {
  readonly policy: Quorums
  readonly segment: SignerSegment
  readonly topic: string
  readonly last: TopicEntry | null
  readonly votes: PlaceVotes
  readonly entryOf: (id: string) => TopicEntry | undefined
  readonly clock: PlaceClock
}): TopicEntry | null {
  const { policy, segment: seg, votes, topic, last } = input, enough = segmentWeight(seg) - liarsOf(policy, seg)
  const voted = seg.signers.flatMap((s, i) => votes.has(s) ? [signerWeight(seg, i)] : []), weight = voted.reduce((a, b) => a + b, 0)
  if (voted.length !== votes.size || weight < enough || weight - Math.min(...voted) >= enough) return null
  const named: TopicEntry[] = []
  for (const [id, w] of weightsFor(seg, votes)) {
    const entry = input.entryOf(id)
    if (entry === undefined) return null
    if (2 * w > enough) return comesNext(entry, topic, last) ? entry : null
    named.push(entry)
  }
  return placeVote(topic, last, named, input.clock)
}

/** The history of a topic as far as it is final, from the state at the last closing on. `next` links an entry to the history before it, and `final` says what is final in the place after a history, by votes or settled. */
export function finalHistory(input: {
  readonly after: string
  readonly next: (after: string, id: string) => string
  readonly final: (after: string) => string | null
}): { readonly entries: readonly string[]; readonly after: string } {
  const entries: string[] = []
  let after = input.after
  for (let id = input.final(after); id !== null; id = input.final(after)) {
    entries.push(id)
    after = input.next(after, id)
  }
  return { entries, after }
}

/**
 * What the final histories say of an entry. It is *in* when it stands in that of every topic it
 * writes, and *out* as soon as one of them has gone past its date without it, since a history only
 * grows at its end. An entry that is in one topic's history and out in another has no effect in
 * either. Whether an entry is out, and what it comes to, depends only on earlier dated ones. So
 * entries over several topics can never wait for each other in a circle.
 */
export function inHistories(entry: TopicEntry, histories: (topic: string) => readonly TopicEntry[]): 'in' | 'out' | 'open' {
  let open = false
  for (const topic of entry.writes) {
    const history = histories(topic)
    if (history.some(e => e.id === entry.id)) continue
    const last = history.at(-1)
    if (last !== undefined && comesBefore(entry, last)) return 'out'
    open = true
  }
  return open ? 'open' : 'in'
}
