import type { SignedFact } from '@chronolog/kernel'
import type { ResolvedSettlement } from './log-anchors.js'

/**
 * Writes of this device refused as late, and its own later writes on the same topics: which of them
 * move together, and how long the later ones are kept back (docs/FINALITY.md). The rule above all:
 * no write may count twice, so one that somebody else may hold moves only once the signers refused it.
 */

/**
 * Where a write of this device stands:
 * - `free`: it can never count (refused as late), or nobody else ever got it. It can be written again.
 * - `out`: somebody may hold it (handed to a link, or sent without an answer) and the signers have not decided it.
 * - `taken`: in the log or on its way there, or dated at a time asked for. It stays where it is.
 */
export type OwnStanding = 'free' | 'out' | 'taken'

export interface OwnWrite {
  readonly id: string
  readonly fact: SignedFact
  /** When it was first made: its place among this device's writes, kept when it is written again. */
  readonly place: number
  readonly topics: readonly string[]
  readonly standing: OwnStanding
}

/** The most writes moved behind one late write; with more, that one stays refused. */
export const MAX_LATE_MOVED = 1024

/** Of `own`, the writes on `topics`, followed from write to write (one on `a` and `b` brings the later ones on `b`), oldest first. */
export function writesFollowing(topics: readonly string[], own: readonly OwnWrite[]): OwnWrite[] {
  const seen = new Set(topics)
  return [...own].sort((x, y) => x.place - y.place || (x.id < y.id ? -1 : 1)).filter(w => {
    if (!w.topics.some(t => seen.has(t))) return false
    for (const t of w.topics) seen.add(t)
    return true
  })
}

// --- The wait. Once a log counts an author's command id only once, all of this can go: the late
// write and the later ones are then written again at once, and a copy that turns up counts no more.

/** Writes are kept back at most this long; a log whose windows would ask for more keeps none back. */
export const LATE_HOLD_MAX_MS = 30 * 60_000

/**
 * How long after an `out` write its signers are expected to have decided it, or null: this log's
 * windows are too long to wait for. Only an expectation: past it the later writes go out as they
 * are, and none is written again before the signers refused what is `out`.
 */
export function lateHoldMs(settlement: Pick<ResolvedSettlement, 'slackMs' | 'intervalMs'> | null): number | null {
  if (settlement === null) return null
  const ms = settlement.slackMs + 2 * settlement.intervalMs
  return ms <= LATE_HOLD_MAX_MS ? ms : null
}

/** When keeping `following` back ends though nobody decided: counted from its oldest `out` write; null with none. */
export function lateHoldEnds(following: readonly OwnWrite[], holdMs: number): number | null {
  const times = following.filter(w => w.standing === 'out').map(w => w.fact.authorTime ?? 0)
  return times.length === 0 ? null : Math.min(...times) + holdMs
}

/** When every window of the `out` writes is over, with room for a clock that is a little off: a statement from then on decides them. Null with none. */
export function lateAsksAt(following: readonly OwnWrite[], { slackMs, intervalMs }: Pick<ResolvedSettlement, 'slackMs' | 'intervalMs'>): number | null {
  const times = following.filter(w => w.standing === 'out').map(w => w.fact.authorTime ?? 0)
  return times.length === 0 ? null : Math.max(...times) + slackMs + intervalMs / 2
}
