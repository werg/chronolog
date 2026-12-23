/**
 * How signers close a window so that a fact at its very end is not listed by half of them
 * (docs/FINALITY.md "The edge of a window"; after Dolev and Strong). A signer casts one vote a round.
 * A vote says its round, the time its signer had reached, all it lists, and through when it closes.
 * Nothing here reads a clock or checks a signature.
 */
import { acceptWeight, mostLiars, signerWeight, type ResolvedSettlement, type SignerSegment } from './log-anchors.js'

type Quorums = Pick<ResolvedSettlement, 'quorum' | 'equivocators'>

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
 * The times `me` reaches in the rounds it enters now: none while it has to wait, one as a rule.
 * `reached` are the times of its rounds so far, `startedMs` when the last one began, `heard` the times
 * of each other signer's rounds, from its votes (none of a signer that was stopped). It has to hold votes of this round, or a later one,
 * from others who make up an accepting quorum with it, and `roundMs` must have passed. It goes to its
 * own clock, or to what others had reached if that is later (at most `leadMs`), so that no two signers
 * are more than a round apart.
 *
 * A signer that was away enters the round where enough others are, without going through those it
 * missed. For these it takes a time that at least one honest signer had reached.
 */
export function nextRounds(input: {
  readonly policy: Quorums
  readonly segment: SignerSegment
  readonly me: string
  readonly reached: readonly number[]
  readonly startedMs: number
  readonly nowMs: number
  readonly roundMs: number
  readonly leadMs: number
  readonly heard: ReadonlyMap<string, readonly number[]>
}): readonly number[] {
  const { policy, segment: seg, me, reached, nowMs, heard } = input, before = reached.at(-1) ?? Number.NEGATIVE_INFINITY
  const others = seg.signers.flatMap((s, i) => s === me ? [] : [{ weight: signerWeight(seg, i), rounds: heard.get(s) ?? [] }])
  const own = seg.signers.indexOf(me), need = acceptWeight(policy, seg) - (own < 0 ? 0 : signerWeight(seg, own))
  const due = reached.length === 0 || nowMs >= input.startedMs + input.roundMs
  if (!due && !others.some(o => o.rounds.length > reached.length + 1)) return []
  // In how many rounds enough others have voted
  let there = Number.POSITIVE_INFINITY, weight = 0
  for (const o of [...others].sort((a, b) => b.rounds.length - a.rounds.length)) {
    if (weight >= need) break
    weight += o.weight
    there = o.rounds.length
  }
  if (weight < need) return []
  if (there !== Number.POSITIVE_INFINITY && there > reached.length + 1) {
    const missed: number[] = [], liars = mostLiars(policy, seg)
    for (let k = reached.length, last = before; k < there; k++) {
      const times = others.flatMap(o => o.rounds.length > k ? [o.rounds[k]!] : []).sort((a, b) => a - b)
      missed.push(last = Math.max(last, times[Math.min(liars, times.length - 1)]!))
    }
    return missed
  }
  if (reached.length > 0 && (there < reached.length || !due)) return []
  let to = Math.max(before, nowMs)
  for (const o of others) {
    const at = o.rounds.at(-1)
    if (at !== undefined && at <= nowMs + input.leadMs) to = Math.max(to, at)
  }
  return [to]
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
