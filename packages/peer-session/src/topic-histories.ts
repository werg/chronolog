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
 * none of a signer that showed two chains.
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

/**
 * The weight that makes an entry final in a place: more than `(n + 3 L) / 2`. Then whoever holds the
 * votes of all but `L` can tell which entry somebody may already hold to be final.
 */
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

/** The entry that is final in a place, or null. More votes never change it. */
export function finalInPlace(policy: Quorums, seg: SignerSegment, votes: PlaceVotes): string | null {
  const need = placeWeight(policy, seg), rounds = Math.max(0, ...[...votes.values()].map(v => v.length))
  for (let round = 0; round < rounds; round++) for (const [id, weight] of tally(seg, votes, round).weight) if (weight >= need) return id
  return null
}

/**
 * `me`'s next vote for a place, or null while there is none to cast. In the first round it takes the
 * earliest of `candidates`: the entries it holds that could come next. In a later one it goes by the
 * votes of the round before, in the order of the dates: it takes the first entry that has, together with all
 * before it, enough votes that one of these may be final already. It
 * goes on only if that round can decide nothing any more, or `handedOn`: the rounds have passed after
 * which every honest signer holds the same votes (`closingRounds`).
 */
export function nextPlaceVote(input: {
  readonly policy: Quorums
  readonly segment: SignerSegment
  readonly me: string
  readonly votes: PlaceVotes
  readonly candidates: readonly TopicEntry[]
  readonly entry: (id: string) => TopicEntry | undefined
  readonly handedOn: boolean
}): { readonly round: number; readonly entry: string | null } | null {
  const { policy, segment: seg, votes } = input, round = votes.get(input.me)?.length ?? 0
  const earliest = (of: readonly TopicEntry[]) => of.reduce<TopicEntry | null>((a, b) => a === null || comesBefore(b, a) ? b : a, null)
  if (round === 0) {
    const first = earliest(input.candidates)
    // Others are in a later round already: it says that it had voted for none
    if (first === null) return [...votes.values()].some(v => v.length > 1) ? { round, entry: null } : null
    return { round, entry: first.id }
  }
  if (finalInPlace(policy, seg, votes) !== null) return null
  const all = segmentWeight(seg), liars = liarsOf(policy, seg), need = placeWeight(policy, seg), { weight, voted } = tally(seg, votes, round - 1)
  if (voted < all - liars) return null
  if (!input.handedOn && voted < all) return null
  // Those named that it does not hold: it waits for them, and at last takes them for the earliest
  let upTo = 0
  const held: { readonly entry: TopicEntry; readonly w: number }[] = []
  for (const [id, w] of weight) {
    const entry = input.entry(id)
    if (entry !== undefined) held.push({ entry, w })
    else if (!input.handedOn) return null
    else upTo += w
  }
  held.sort((a, b) => comesBefore(a.entry, b.entry) ? -1 : 1)
  const pick = held.find(k => (upTo += k.w) + 2 * liars >= need)?.entry ?? held[0]?.entry
  return { round, entry: pick?.id ?? null }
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
