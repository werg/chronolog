/**
 * How signers close a window so that a fact at its very end is not listed by half of them
 * (docs/FINALITY.md "The edge of a window"; after Dolev and Strong). A signer casts one vote a round.
 * A vote says its round, the time its signer had reached, all it lists, and through when it closes.
 * Nothing here reads a clock or checks a signature.
 */
import { acceptWeight, mostLiars, signerWeight, type ResolvedSettlement, type SignerSegment } from './log-anchors.js'

type Quorums = Pick<ResolvedSettlement, 'quorum' | 'equivocators'>

/** A signer's newest vote, as another signer holds it. */
export interface HeardRound {
  readonly round: number
  readonly reachedMs: number
}

/**
 * The rounds after a signer has passed a window until it closes it: two for each signer that may lie
 * and two more. Two, because signers pass a window up to one round apart. A signer alone closes at once.
 */
export function closingRounds(policy: Quorums, seg: SignerSegment): number {
  return seg.signers.length < 2 ? 1 : 2 * (mostLiars(policy, seg) + 1)
}

/** In how many of its rounds, `reached` being the time of each, a signer was past `endMs`. */
function roundsPast(reached: readonly number[], endMs: number): number {
  let n = 0
  while (n < reached.length && reached[reached.length - 1 - n]! >= endMs) n++
  return n
}

/**
 * The time `me` reaches in its next round, or null while it has to wait. `reached` are the times of
 * its rounds so far, `startedMs` when the last one began. It has to hold votes of this round, or a
 * later one, from others who make up an accepting quorum with it, and `roundMs` must have passed. It
 * goes to its own clock, or to what others had reached if that is later (at most `leadMs`), so that
 * no two signers are more than a round apart.
 */
export function nextRound(input: {
  readonly policy: Quorums
  readonly segment: SignerSegment
  readonly me: string
  readonly reached: readonly number[]
  readonly startedMs: number
  readonly nowMs: number
  readonly roundMs: number
  readonly leadMs: number
  readonly heard: ReadonlyMap<string, HeardRound>
}): number | null {
  const { segment: seg, reached, nowMs, heard } = input, before = reached.at(-1) ?? Number.NEGATIVE_INFINITY
  if (reached.length > 0) {
    if (nowMs < input.startedMs + input.roundMs) return null
    let weight = 0
    seg.signers.forEach((s, i) => { if (s === input.me || (heard.get(s)?.round ?? -1) >= reached.length - 1) weight += signerWeight(seg, i) })
    if (weight < acceptWeight(input.policy, seg)) return null
  }
  let to = Math.max(before, nowMs)
  for (const s of seg.signers) {
    const h = heard.get(s)
    if (h !== undefined && h.reachedMs <= nowMs + input.leadMs) to = Math.max(to, h.reachedMs)
  }
  return to
}

/** How many other signers must have listed a fact whose window ends at `endMs` before a signer lists it in the round it is in: none while that is open. */
export function listersNeeded(reached: readonly number[], endMs: number): number {
  return Math.ceil(roundsPast(reached, endMs) / 2)
}

/** Whether `me`, in the round it is in, lists a fact whose window ends at `endMs`, `listers` being all it knows to have signed a listing (`AnchorBook.listers`). */
export function mayList(seg: SignerSegment, me: string, reached: readonly number[], endMs: number, listers: Iterable<string>): boolean {
  const others = new Set(listers)
  return seg.signers.filter(s => s !== me && others.has(s)).length >= listersNeeded(reached, endMs)
}

/** Through which end of a window the vote of the round a signer is in closes: it lists nothing whose window ended by then in any later one. */
export function closesThrough(policy: Quorums, seg: SignerSegment, reached: readonly number[]): number {
  return reached.at(-closingRounds(policy, seg)) ?? Number.NEGATIVE_INFINITY
}
