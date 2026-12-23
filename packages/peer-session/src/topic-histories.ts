/**
 * The fast way (chronolog-ledger, docs/specs/10-MEMBER-CONSENSUS.md section 7). What takes time in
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
 * Nothing here reads a clock or checks a signature. Votes are those of one stretch of signers, and
 * none of a signer that showed two chains or was stopped; its weight still counts in what is needed.
 */
import { liarsOf, segmentWeight, signerWeight, type ResolvedSettlement, type SignerSegment } from './log-anchors.js'

type Quorums = Pick<ResolvedSettlement, 'quorum' | 'equivocators'>

export interface TopicEntry {
  readonly id: string
  readonly atMs: number
  /** The topics it writes. What it only adds to has no place there. */
  readonly writes: readonly string[]
}

/** One signer's votes for a place, by round: an entry's id, null for "none", undefined where it has not voted. */
export type PlaceVotes = ReadonlyMap<string, readonly (string | null | undefined)[]>

/** The order in every topic: by date, then id. */
export const comesBefore = (a: Pick<TopicEntry, 'atMs' | 'id'>, b: Pick<TopicEntry, 'atMs' | 'id'>): boolean =>
  a.atMs < b.atMs || (a.atMs === b.atMs && a.id < b.id)

/** The weight that makes an entry final in a place: more than `(n + 3 L) / 2`. Then whoever holds the votes of all but `L` sees more than `(n - L) / 2` for it, and for no other. */
export function placeWeight(policy: Quorums, seg: SignerSegment): number {
  return Math.floor((segmentWeight(seg) + 3 * liarsOf(policy, seg)) / 2) + 1
}

function tally(seg: SignerSegment, votes: PlaceVotes, round: number): { readonly weight: ReadonlyMap<string, number>; readonly voted: number } {
  const weight = new Map<string, number>()
  let voted = 0
  seg.signers.forEach((s, i) => {
    const vote = votes.get(s)?.[round]
    if (vote === undefined) return
    voted += signerWeight(seg, i)
    if (vote !== null) weight.set(vote, (weight.get(vote) ?? 0) + signerWeight(seg, i))
  })
  return { weight, voted }
}

/**
 * The entry that is final in a place, or null. More votes never change it. It is dated after the last
 * one of the history, since honest signers vote for no other and liars alone are too few.
 */
export function finalInPlace(policy: Quorums, seg: SignerSegment, votes: PlaceVotes): string | null {
  const need = placeWeight(policy, seg), rounds = Math.max(0, ...[...votes.values()].map(v => v.length))
  for (let round = 0; round < rounds; round++) for (const [id, weight] of tally(seg, votes, round).weight) if (weight >= need) return id
  return null
}

/**
 * `me`'s next vote for a place, or null while there is none to cast. Each round is one of Bosco (Song
 * and van Renesse, 2008): more than `(n + 3 L) / 2` votes decide, and whoever sees more than
 * `(n - L) / 2` for an entry goes on with that one. There is at most one such entry, and one that is
 * final for anybody is always such a one. If there is none, nothing was final, and the signer takes
 * the earliest entry it knows of.
 *
 * It goes on when everybody has voted and there is such an entry, or else when `handedOn`: the rounds
 * have passed after which every honest signer holds the same votes and entries (`closingRounds`). Then all of them
 * take the same entry, and it is final. Before that nothing false happens, but nobody can say how many
 * rounds it takes.
 *
 * Only an entry that writes the topic and is dated after `last` can come next. A vote for any other
 * counts as one for none. So the dates rise in every topic's history, one order fits them all, and
 * what a history has passed never comes back.
 */
export function nextPlaceVote(input: {
  readonly policy: Quorums
  readonly segment: SignerSegment
  readonly me: string
  readonly topic: string
  /** The last entry of the history before the place, or null. */
  readonly last: TopicEntry | null
  readonly votes: PlaceVotes
  /** The entries `me` holds that are in no history yet. */
  readonly held: ReadonlyMap<string, TopicEntry>
  readonly handedOn: boolean
}): { readonly round: number; readonly entry: string | null } | null {
  const { policy, segment: seg, votes, held, last } = input, round = votes.get(input.me)?.length ?? 0
  const comesNext = (e: TopicEntry) => e.writes.includes(input.topic) && (last === null || comesBefore(last, e))
  let first: TopicEntry | null = null
  for (const e of held.values()) if (comesNext(e) && (first === null || comesBefore(e, first))) first = e
  const all = segmentWeight(seg), liars = liarsOf(policy, seg)
  if (round === 0) {
    if (first !== null) return { round, entry: first.id }
    // An honest signer has voted, and what it voted for has not come: it says that it has none
    return input.handedOn && tally(seg, votes, 0).voted > liars ? { round, entry: null } : null
  }
  if (finalInPlace(policy, seg, votes) !== null) return null
  const { weight, voted } = tally(seg, votes, round - 1)
  if (voted < all - liars || (!input.handedOn && voted < all)) return null
  for (const [id, w] of weight) {
    if (2 * w <= all - liars) continue
    const entry = held.get(id)
    // An honest signer voted for it, so it comes
    if (entry === undefined) return null
    if (comesNext(entry)) return { round, entry: id }
  }
  // Which entry is the earliest all agree on only once they hold the same ones
  return input.handedOn ? { round, entry: first?.id ?? null } : null
}

/** The history of a topic as far as it is final, from the state at the last cut on. `next` links an entry to the history before it, `votes` gives those for the place after a history. */
export function finalHistory(input: {
  readonly policy: Quorums
  readonly segment: SignerSegment
  readonly after: string
  readonly next: (after: string, id: string) => string
  readonly votes: (after: string) => PlaceVotes | undefined
}): { readonly entries: readonly string[]; readonly after: string } {
  const entries: string[] = []
  let after = input.after
  for (;;) {
    const votes = input.votes(after), id = votes === undefined ? null : finalInPlace(input.policy, input.segment, votes)
    if (id === null) return { entries, after }
    entries.push(id)
    after = input.next(after, id)
  }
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
