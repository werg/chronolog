/**
 * Members who validate while they are present (chronolog-ledger, docs/specs/10-MEMBER-CONSENSUS.md
 * section 5). Time is divided into periods. Who validates in a period is settled in the one before
 * it, by those who validate then: each signs one list of everybody who answered it, and whoever is
 * on more lists than may lie is present in the next period. So the liars alone can neither bring
 * somebody in nor keep somebody out, and whoever does nothing drops out by itself.
 *
 * Nothing here reads a clock or checks a signature: it goes by entries of the authority that are
 * final. Everybody who holds the same ones comes to the same periods.
 */
import type { SignerSegment } from './log-anchors.js'

export interface PresencePolicy {
  /** When the first period begins. Before it, and in it, the first signers validate. */
  readonly startMs: number
  readonly periodMs: number
  /** How long before a period ends the lists for the next one must be dated: long enough for that time to be final by then. */
  readonly settleMs: number
  /** Of how many enrolled one may lie: 10 for a tenth. Those who lie may always be awake, so it counts those enrolled and not those present. */
  readonly oneLiarIn: number
  /**
   * For how long after enrolling somebody is new (the domain's `noticeMs`). Of those who are new, no
   * more validate at once than may lie. So whoever admits members cannot take the domain over by
   * admitting many: they count one after another, or after the time in which others can object.
   */
  readonly newForMs: number
}

/** "These have answered me in this period", by a member present in it. */
export interface PresenceList {
  readonly by: string
  /** The entry's date, which says for which period it counts: the one after that in which it lies. */
  readonly atMs: number
  readonly answered: readonly string[]
}

/** Why `policy` cannot be used, or null. */
export function presencePolicyProblem(p: PresencePolicy): string | null {
  for (const [name, value] of Object.entries(p)) if (!Number.isSafeInteger(value) || value < 0) return `${name} must be a non-negative integer`
  if (p.periodMs <= p.settleMs) return 'periodMs must be longer than settleMs'
  if (p.oneLiarIn < 4) return 'fewer than a third may lie, so oneLiarIn is at least 4'
  return null
}

/**
 * How many of `enrolled` members may lie: at least one wherever there are enough others to stand
 * it. With none reckoned with, a single signer that shows two chains could split the replicas.
 */
export const liarsAmong = (policy: Pick<PresencePolicy, 'oneLiarIn'>, enrolled: number): number =>
  enrolled < 4 ? 0 : Math.max(1, Math.floor(enrolled / policy.oneLiarIn))

export interface Presence {
  readonly segments: readonly SignerSegment<string>[]
  /** The signers are settled for times up to here (`decideDomain`'s `signersKnownThrough`). */
  readonly knownThrough: number
  /** Periods in which too few would have been present, so that those of the period before went on, by when they begin. */
  readonly carriedOver: readonly number[]
}

/**
 * The signers of every period settled so far. `lists` are the authority's accepted entries, in any
 * order, and `finalThroughMs` how far it is final. `enrolledAt` says who is enrolled at a time that
 * is final. A period is settled once the authority is final up to its `settleMs`; until then
 * nothing dated in it can become final.
 *
 * With `L` who may lie, more than `3 L` must be present. If fewer would be, those of the period
 * before go on: two halves of a split network could otherwise each go on with their own few.
 *
 * Whoever is stopped, for a stolen key say, votes no more at once and is not present in the next
 * period, but is counted: in the votes a fact needs until the period ends, and among those enrolled
 * until taking them out has waited `newForMs`. So by stopping others nobody comes to decide alone.
 * At worst nothing goes on.
 */
export function presentSegments(input: {
  readonly policy: PresencePolicy
  readonly first: readonly string[]
  /** Who is enrolled at a time that is final, each with since when. */
  readonly enrolledAt: (atMs: number) => ReadonlyMap<string, number>
  /** Who of them is stopped at that time. */
  readonly stoppedAt?: (atMs: number) => ReadonlySet<string>
  readonly lists: readonly PresenceList[]
  readonly finalThroughMs: number | null
}): Presence {
  const { policy } = input, problem = presencePolicyProblem(policy)
  if (problem !== null) throw new Error(`PRESENCE_POLICY_INVALID: ${problem}`)
  const final = input.finalThroughMs ?? Number.NEGATIVE_INFINITY
  const byPeriod = new Map<number, PresenceList[]>()
  for (const l of input.lists) {
    const into = l.atMs - policy.startMs, period = Math.floor(into / policy.periodMs)
    // Too late for the next period, or not final yet
    if (into < 0 || into - period * policy.periodMs > policy.periodMs - policy.settleMs || l.atMs > final) continue
    const held = byPeriod.get(period)
    if (held === undefined) byPeriod.set(period, [l]); else held.push(l)
  }
  const first = new Set(input.first)
  let present = [...first].sort()
  const segments: SignerSegment<string>[] = [{ from: Number.NEGATIVE_INFINITY, signers: present, liars: liarsAmong(policy, present.length) }]
  const carriedOver: number[] = []
  for (let period = 0; ; period++) {
    const next = policy.startMs + (period + 1) * policy.periodMs, settled = next - policy.settleMs
    if (final < settled) return { segments, knownThrough: next - 1, carriedOver }
    const enrolled = input.enrolledAt(settled), liars = liarsAmong(policy, enrolled.size), now = new Set(present)
    const stopped = input.stoppedAt?.(settled) ?? new Set<string>()
    // Each member's word counts once, however many lists it signs: for whomever any of them names
    const word = new Map<string, Set<string>>()
    for (const l of byPeriod.get(period) ?? []) {
      if (!now.has(l.by) || !enrolled.has(l.by) || stopped.has(l.by)) continue
      for (const who of l.answered) {
        if (!enrolled.has(who) || stopped.has(who) || who === l.by) continue
        let by = word.get(who)
        if (by === undefined) word.set(who, by = new Set())
        by.add(l.by)
      }
    }
    const since = (who: string) => enrolled.get(who)!, isNew = (who: string) => !first.has(who) && since(who) > settled - policy.newForMs
    const answered = [...word].filter(([, by]) => by.size > liars).map(([who]) => who)
    const recent = answered.filter(isNew).sort((a, b) => since(a) - since(b) || (a < b ? -1 : 1)).slice(0, liars)
    const renewed = [...answered.filter(who => !isNew(who)), ...recent].sort()
    if (renewed.length > 3 * liars && renewed.length > 0) present = renewed
    else {
      present = present.filter(who => enrolled.has(who))
      carriedOver.push(next)
    }
    segments.push({ from: next, signers: present, liars })
  }
}
