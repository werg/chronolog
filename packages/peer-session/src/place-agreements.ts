/**
 * What an agreement asks about one place in a topic's history (`VoteAgreements`): which entry the
 * first votes held allow, and whether a proposal keeps to those it names. The rule is
 * `placeProposal`; here are the votes and entries it goes by, any of which may still be missing.
 */
import { bytesToHex, compareBytes, hexToBytes } from '@chronolog/canonical'
import { segmentWeight, voteWeight, type SignerSegment } from './log-anchors.js'
import { comesNext, namedByMost, placeProposal, type MayComeNext, type PlaceClock, type TopicEntry } from './topic-histories.js'
import type { AnswerProposal } from './vote-agreements.js'
import { mayLie, type VotePolicy } from './vote-decision.js'

/** A voter's first vote on the place, by hex ids. A liar may have made several. */
export interface PlaceVote { readonly id: string; readonly by: string; readonly entry: string }

export interface PlaceAsked {
  readonly policy: VotePolicy
  readonly segment: SignerSegment
  readonly topic: string
  /** The last entry before the place; null at the start of the history. */
  readonly last: TopicEntry | null
  /** An entry held and checked, or undefined. */
  readonly entryOf: (id: string) => TopicEntry | undefined
  readonly mayComeNext: MayComeNext
  /** This voter's own, now. */
  readonly clock: PlaceClock
}

/** What keeps a voter from judging a proposal: whoever made it has all of it (`VoteAgreementsHost.judge`). */
export interface PlaceMissing {
  readonly votes: readonly string[]
  /** Not held, */
  readonly entries: readonly string[]
  /** or held, and the application can't say whether they may come next. */
  readonly unjudged: readonly string[]
}

function standing(asked: PlaceAsked, id: string): 'known' | 'missing' | 'unjudged' {
  const entry = asked.entryOf(id)
  if (entry === undefined) return 'missing'
  return comesNext(entry, asked.topic, asked.last) && asked.mayComeNext(entry, asked.topic) === null ? 'unjudged' : 'known'
}

/** What to propose by the first votes held, or null while those with their entries are too few. */
export function proposeForPlace(asked: PlaceAsked, votes: Iterable<PlaceVote>): AnswerProposal | null {
  const { segment } = asked, first = new Map<string, PlaceVote>()
  // One for an entry that isn't here, or that can't be judged, is no use: nobody could tell whether it comes first
  for (const vote of votes) if (!first.has(vote.by) && standing(asked, vote.entry) === 'known') first.set(vote.by, vote)
  const need = segmentWeight(segment) - mayLie(asked.policy, segment), named: PlaceVote[] = []
  let weight = 0
  // The heaviest first, so none of them could be left out
  for (const [w, vote] of segment.signers.map((s, i) => [voteWeight(segment, i), first.get(s)] as const).sort(([a], [b]) => b - a)) {
    if (vote === undefined || w === 0 || weight >= need) continue
    named.push(vote)
    weight += w
  }
  const entry = weight < need ? null : placeProposal({ ...asked, votes: new Map(named.map(v => [v.by, v.entry])) })
  return entry === null ? null : { answer: hexToBytes(entry.id), votes: named.map(v => hexToBytes(v.id)).sort(compareBytes), throughMs: null }
}

/**
 * Judge a proposal by the votes it names, and by the own clock which of them are in time: at the edge the
 * next try may say otherwise. `voteOf` gives one: undefined while it is
 * missing, null when it says nothing on this place. With `missing` nobody votes for it yet.
 */
export function judgeForPlace(asked: PlaceAsked, proposal: AnswerProposal, voteOf: (id: string) => PlaceVote | null | undefined): { readonly verdict: 'valid' | 'invalid' } | { readonly verdict: 'wait'; readonly missing: PlaceMissing } {
  const votes = new Map<string, string>(), missing = { votes: [] as string[], entries: [] as string[], unjudged: [] as string[] }
  for (const id of proposal.votes.map(bytesToHex)) {
    const vote = voteOf(id)
    if (vote === undefined) { missing.votes.push(id); continue }
    if (vote === null || votes.has(vote.by)) return { verdict: 'invalid' }
    votes.set(vote.by, vote.entry)
  }
  // With all the votes here, one that more than half of them name needs no look at the others
  const most = missing.votes.length > 0 ? null : namedByMost(asked.segment, votes)
  for (const id of new Set(most === null ? votes.values() : [most])) {
    const is = standing(asked, id)
    if (is !== 'known') (is === 'missing' ? missing.entries : missing.unjudged).push(id)
  }
  if (missing.votes.length + missing.entries.length + missing.unjudged.length > 0) return { verdict: 'wait', missing }
  return { verdict: placeProposal({ ...asked, votes })?.id === bytesToHex(proposal.answer) ? 'valid' : 'invalid' }
}
