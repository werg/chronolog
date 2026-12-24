import type { LogEntry } from '@chronolog/kernel'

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
  readonly entry: LogEntry
  /** When it was first made: its place among this device's writes, kept when it is written again. */
  readonly place: number
  readonly topics: readonly string[]
  readonly standing: OwnStanding
}

/** Of `own`, the writes on `topics`, followed from write to write (one on `a` and `b` brings the later ones on `b`), oldest first. */
export function writesFollowing(topics: readonly string[], own: readonly OwnWrite[]): OwnWrite[] {
  const seen = new Set(topics)
  return [...own].sort((x, y) => x.place - y.place || (x.id < y.id ? -1 : 1)).filter(w => {
    if (!w.topics.some(t => seen.has(t))) return false
    for (const t of w.topics) seen.add(t)
    return true
  })
}

/**
 * So long writes behind a late one are kept from the others. Its signers are asked at once to decide those that somebody may hold
 * (`LogSession.askClosing`), which takes a moment where they are there. Where they are not, the others get to see the later ones as they are; the
 * late one still waits for the signers' word, however long that takes.
 */
export const LATE_HOLD_MS = 60_000

/** The latest of the `out` writes: once the signers closed its date, each of them is decided. */
export function latestOut(following: readonly OwnWrite[]): OwnWrite | undefined {
  return following.filter(w => w.standing === 'out').sort((a, b) => b.entry.head.at! - a.entry.head.at!)[0]
}
