/**
 * What votes leave open, settled as one thing: a closing (docs/FINALITY.md). It says for everything dated
 * in a span of time what is in; all else is out. The voters agree on it by the consensus engine when
 * their votes alone do not settle it.
 *
 * A proposal names the span and a vote of each voter who closed its end, of all but the weight that may
 * lie. What these votes say, each with those before it, decides what is in. So everybody comes to the
 * same answer, whatever else they hold, and nobody waits for a voter who is away. The answer never
 * contradicts what somebody holds to be final by votes, or ever will: it reckons with all votes it does
 * not name, and with voters of the weight that may lie having shown others something else
 * (`voteWeights`). Nothing here reads a clock.
 *
 * The span begins where the domain is final by the votes and closings before. So whoever starts at a
 * cut can check every closing that begins there or later, without the entries from before it.
 *
 * What the engine settles is the closing's digest (docs/ENTRY_FORMAT.md §11), and `proposeClosing` and
 * `judgeClosing` are what it asks for that (`VoteAgreementsHost`).
 */
import { bytesToHex, compareBytes, hexToBytes } from '@chronolog/canonical'
import { closingDigest, type ClosingSpan } from '@chronolog/kernel'
import { segmentWeight, voteWeight, type SignerSegment } from './log-anchors.js'
import type { VoteBook } from './vote-book.js'
import type { AnswerProposal } from './vote-agreements.js'
import { mayLie, voteWeights, type VoteQuestion } from './vote-decision.js'

export interface Closing {
  readonly span: ClosingSpan
  /** The copies that are in, ascending. */
  readonly in: readonly string[]
}

export type ClosingQuestion = Pick<VoteQuestion, 'policy' | 'segments' | 'signersKnownThrough' | 'genesisMs'> & {
  readonly votes: VoteBook
  /** A time in the stretch of voters it is about, and through which time the closing before it in the same stretch went. */
  readonly from: number
  readonly afterMs: number | null
  /** Through which time the domain is final here. A closing begins no later. */
  readonly finalThroughMs: number | null
  /** The cut this device started at: of what is dated up to it, it doesn't hold everything. */
  readonly startedAt?: number
  /** The date of a copy that is held here. */
  readonly timeOf: (id: string) => number | undefined
  /** Whether the log took a copy back for good. Nobody hands it out any more, so it counts by the date that its voters give. */
  readonly withdrawn?: (id: string) => boolean
  /**
   * In the domain of the authority, whose own entries say who votes: through which time the stretch goes if of
   * everything dated in `span` only the copies `taken` are in. The next segment here may come from one that is out.
   */
  readonly untilIf?: (span: ClosingSpan, taken: readonly string[]) => number
}

/**
 * Why a proposal has no answer. These four pass once more comes: `voters`: who votes is not known up
 * to there; `before`: what comes before is not final here; `votes`: a vote is not held; `entries`: one that may be in is not held. These hold for
 * good: `span`: it goes beyond the stretch of voters or back over the closing before; `cut`: it begins before the cut this device started at; `few`: the votes named do not
 * weigh enough; `invalid`: they are not one of each voter, in order, by the rules.
 */
export type ClosingProblem = 'voters' | 'before' | 'votes' | 'entries' | 'span' | 'cut' | 'few' | 'invalid'

/** Whose stretch it is and when that begins; and through which time the domain is final here. */
function stretch(q: ClosingQuestion, throughMs: number): { readonly seg: SignerSegment<string>; readonly startMs: number; readonly finalMs: number } | ClosingProblem {
  if (Math.max(q.from, throughMs) > q.signersKnownThrough) return 'voters'
  const at = q.segments.findLastIndex(s => s.from <= q.from), seg = q.segments[at]
  if (seg === undefined || (q.untilIf === undefined && throughMs >= (q.segments[at + 1]?.from ?? Number.POSITIVE_INFINITY))) return 'span'
  // Nothing is dated before the genesis
  const genesis = (q.genesisMs ?? 0) - 1
  return { seg, startMs: Math.max(seg.from - 1, genesis, q.afterMs ?? genesis), finalMs: Math.max(q.finalThroughMs ?? genesis, genesis) }
}

/** The closing about `span` that the votes `named` (ascending by id) make. */
export function closingBy(q: ClosingQuestion, span: ClosingSpan, named: readonly string[]): { readonly closing: Closing } | { readonly problem: ClosingProblem; readonly missing?: readonly string[]; readonly untilMs?: number } {
  const { afterMs, throughMs } = span, where = stretch(q, throughMs)
  if (typeof where === 'string') return { problem: where }
  if (afterMs >= throughMs || afterMs < where.startMs) return { problem: 'span' }
  if (afterMs < (q.startedAt ?? Number.NEGATIVE_INFINITY)) return { problem: 'cut' }
  if (afterMs > where.finalMs) return { problem: 'before' }
  if (named.length > where.seg.signers.length || named.some((id, i) => i > 0 && named[i - 1]! >= id)) return { problem: 'invalid' }
  const votes = q.votes.asOf(named)
  if (votes === 'invalid') return { problem: votes }
  if ('missing' in votes) return { problem: 'votes', missing: votes.missing }
  const { seg } = where, all = segmentWeight(seg), liars = mayLie(q.policy, seg)
  const closed = seg.signers.reduce((w, by, i) => votes.closedThrough(by) >= throughMs ? w + voteWeight(seg, i) : w, 0)
  if (closed === 0 || closed < all - liars) return { problem: 'few' }
  const { refuse } = voteWeights(q.policy, seg)
  const isIn = (id: string, t: number) => {
    const yes = seg.signers.reduce((w, by, i) => votes.vote(by, id, t) === 'accept' ? w + voteWeight(seg, i) : w, 0)
    // Nobody can hold it to be refused, which also takes more than may lie: all together can always refuse
    return all - yes + Math.min(liars, yes) < refuse
  }
  const taken: string[] = [], missing: string[] = []
  for (const [id, times] of votes.listed()) {
    const t = q.timeOf(id)
    if (t !== undefined) { if (t > afterMs && t <= throughMs && isIn(id, t)) taken.push(id); continue }
    if (q.withdrawn?.(id) === true && !times.has(null)) { if ([...times].some(s => s! > afterMs && s! <= throughMs && isIn(id, s!))) taken.push(id); continue }
    // Not held, it may be dated as any vote says; one that hides its time, anywhere in here
    if (times.has(null) ? seg.signers.reduce((w, by, i) => votes.listedBy(by, id) ? w + voteWeight(seg, i) : w, 0) > liars : [...times].some(s => s! > afterMs && s! <= throughMs && isIn(id, s!))) missing.push(id)
  }
  if (missing.length > 0) return { problem: 'entries', missing }
  const untilMs = q.untilIf?.(span, taken.sort()) ?? throughMs
  return untilMs < throughMs ? { problem: 'span', untilMs } : { closing: { span, in: taken.sort() } }
}

/** The votes a proposal through `throughMs` names, ascending by id: of each voter the first that closes it. Null while they do not weigh enough. */
export function votesToClose(q: ClosingQuestion, throughMs: number): string[] | null {
  const where = stretch(q, throughMs)
  if (typeof where === 'string') return null
  const { seg } = where, named = seg.signers.flatMap((by, i) => { const v = voteWeight(seg, i) > 0 ? q.votes.closing(by, throughMs) : undefined; return v === undefined ? [] : [{ id: v.id, weight: voteWeight(seg, i) }] })
  const closed = named.reduce((w, v) => w + v.weight, 0)
  return closed === 0 || closed < segmentWeight(seg) - mayLie(q.policy, seg) ? null : named.map(v => v.id).sort()
}

/** The answer to ask the engine for: the closing from where the domain is final here through `throughMs`, by the votes held here. Null while they allow none. */
export function proposeClosing(q: ClosingQuestion, throughMs: number): AnswerProposal | null {
  const votes = votesToClose(q, throughMs), where = stretch(q, throughMs)
  if (votes === null || typeof where === 'string') return null
  const afterMs = Math.max(where.startMs, where.finalMs), made = closingBy(q, { afterMs, throughMs }, votes)
  if ('closing' in made) return { answer: digestOf(made.closing), votes: votes.map(hexToBytes), span: made.closing.span }
  // An entry in it changes who votes: up to there, then
  return made.untilMs !== undefined && made.untilMs > afterMs ? proposeClosing(q, made.untilMs) : null
}

/**
 * Whether a proposal is the closing that its votes make. With `wait` nobody votes for it yet; `missing` are the votes and the copies to ask for.
 * One that begins before this device's cut it can't check: it says no to this try, and the next voter proposes one that begins later.
 */
export function judgeClosing(q: ClosingQuestion, { answer, votes, span }: AnswerProposal): { readonly verdict: 'valid' | 'invalid' } | { readonly verdict: 'wait'; readonly missing: { readonly votes: readonly string[]; readonly copies: readonly string[] } } {
  if (span === null) return { verdict: 'invalid' }
  const made = closingBy(q, span, votes.map(bytesToHex))
  if ('closing' in made) return { verdict: compareBytes(digestOf(made.closing), answer) === 0 ? 'valid' : 'invalid' }
  const { problem, missing = [] } = made
  if (problem === 'span' || problem === 'cut' || problem === 'few' || problem === 'invalid') return { verdict: 'invalid' }
  return { verdict: 'wait', missing: { votes: problem === 'votes' ? missing : [], copies: problem === 'entries' ? missing : [] } }
}

export const digestOf = ({ span, in: copies }: Closing): Uint8Array => closingDigest(span, copies.map(hexToBytes))
