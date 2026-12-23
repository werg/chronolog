/**
 * What votes leave open, settled as one thing: a closing (docs/FINALITY.md). It says for everything of
 * one stretch of voters up to a time, after the closing before it, what is in; all else is out. The
 * voters agree on it by the consensus engine when their votes alone do not settle it.
 *
 * A proposal names a vote of each voter who closed that time, of all but the weight that may lie. What
 * these votes say, each with those before it, decides what is in. So everybody comes to the same
 * answer, whatever else they hold, and nobody waits for a voter who is away. The answer never
 * contradicts what somebody holds to be final by votes, or ever will: it reckons with all votes it does
 * not name, and with voters of the weight that may lie having shown others something else
 * (`voteWeights`). Nothing here reads a clock.
 */
import { segmentWeight, voteWeight, type SignerSegment } from './log-anchors.js'
import type { VoteBook } from './vote-book.js'
import { mayLie, voteWeights, type VoteQuestion } from './vote-decision.js'

export interface Closing {
  readonly throughMs: number
  /** What is in, ascending by id. */
  readonly in: readonly string[]
}

export type ClosingQuestion = Pick<VoteQuestion, 'policy' | 'segments' | 'signersKnownThrough' | 'genesisMs'> & {
  readonly votes: VoteBook
  /** A time in the stretch of voters it is about, and through which time the closing before it in the same stretch went. */
  readonly from: number
  readonly afterMs: number | null
  /** Through which time the domain is final here. A stretch is closed only once all before it is. */
  readonly finalThroughMs: number | null
  /** The author time of what is held here. */
  readonly timeOf: (id: string) => number | undefined
}

/**
 * Why a proposal has no answer. These four pass once more comes: `voters`: who votes is not known up
 * to there; `before`: the stretch before is not final to its end; `votes`: a vote is not held; `entries`: one that may be in is not held. These hold for
 * good: `span`: it does not lie in the stretch after the closing before; `few`: the votes named do not
 * weigh enough; `invalid`: they are not one of each voter, in order, by the rules.
 */
export type ClosingProblem = 'voters' | 'before' | 'votes' | 'entries' | 'span' | 'few' | 'invalid'

function stretch(q: ClosingQuestion, throughMs: number): { readonly seg: SignerSegment; readonly first: number } | ClosingProblem {
  if (Math.max(q.from, throughMs) > q.signersKnownThrough) return 'voters'
  const at = q.segments.findLastIndex(s => s.from <= q.from), seg = q.segments[at]
  if (seg === undefined || throughMs >= (q.segments[at + 1]?.from ?? Number.POSITIVE_INFINITY)) return 'span'
  if ((q.finalThroughMs ?? Number.NEGATIVE_INFINITY) < seg.from - 1) return 'before'
  const first = Math.max(seg.from, (q.afterMs ?? Number.NEGATIVE_INFINITY) + 1)
  return throughMs < first ? 'span' : { seg, first }
}

/** The closing through `throughMs` that the votes `named` (ascending by id) make. */
export function closingBy(q: ClosingQuestion, throughMs: number, named: readonly string[]): { readonly closing: Closing } | { readonly problem: ClosingProblem } {
  const where = stretch(q, throughMs)
  if (typeof where === 'string') return { problem: where }
  if (named.length > where.seg.signers.length || named.some((id, i) => i > 0 && named[i - 1]! >= id)) return { problem: 'invalid' }
  const votes = q.votes.asOf(named)
  if (typeof votes === 'string') return { problem: votes === 'missing' ? 'votes' : votes }
  const { seg } = where, all = segmentWeight(seg), liars = mayLie(q.policy, seg), first = Math.max(where.first, q.genesisMs ?? Number.NEGATIVE_INFINITY)
  const closed = seg.signers.reduce((w, by, i) => votes.closedThrough(by) >= throughMs ? w + voteWeight(seg, i) : w, 0)
  if (closed === 0 || closed < all - liars) return { problem: 'few' }
  const { refuse } = voteWeights(q.policy, seg)
  const isIn = (id: string, t: number) => {
    const yes = seg.signers.reduce((w, by, i) => votes.vote(by, [id], t) === 'accept' ? w + voteWeight(seg, i) : w, 0)
    // An honest voter listed it, and nobody can hold it to be refused
    return yes > liars && all - yes + Math.min(liars, yes) < refuse
  }
  const taken: string[] = []
  let missing = false
  for (const [id, times] of votes.listed()) {
    const t = q.timeOf(id)
    if (t !== undefined) { if (t >= first && t <= throughMs && isIn(id, t)) taken.push(id); continue }
    // Not held, it may be dated as any vote says; one that hides its time, anywhere in here
    if (times.has(null) ? seg.signers.reduce((w, by, i) => votes.listedBy(by, [id]) ? w + voteWeight(seg, i) : w, 0) > liars : [...times].some(s => s! >= first && s! <= throughMs && isIn(id, s!))) missing = true
  }
  return missing ? { problem: 'entries' } : { closing: { throughMs, in: taken.sort() } }
}

/** The votes a proposal through `throughMs` names, ascending by id: of each voter the first that closes it. Null while they do not weigh enough. */
export function votesToClose(q: ClosingQuestion, throughMs: number): string[] | null {
  const where = stretch(q, throughMs)
  if (typeof where === 'string') return null
  const { seg } = where, named = seg.signers.flatMap((by, i) => { const v = voteWeight(seg, i) > 0 ? q.votes.closing(by, throughMs) : undefined; return v === undefined ? [] : [{ id: v.id, weight: voteWeight(seg, i) }] })
  const closed = named.reduce((w, v) => w + v.weight, 0)
  return closed === 0 || closed < segmentWeight(seg) - mayLie(q.policy, seg) ? null : named.map(v => v.id).sort()
}
