/**
 * A write goes out before its programs run (`authorCommand`), so everybody would run them at the same time. Its author says in it that
 * it claims what they come to, and how much computing it expects (`runs`): one who takes its word waits for that where running
 * them would take long, or would have to fetch the program first, and runs them itself when nothing came.
 */
import type { EntryStatement, LogEntry } from '@chronolog/kernel'

export const RUNS_RELATION = 'runs'

/** WebAssembly fuel that a slow device computes in a millisecond. */
const FUEL_PER_MS = 15
/** So much computing or more is waited for by everybody, and claimed whatever its content weighs. */
const LONG_FUEL = 1_000 * FUEL_PER_MS
/** What signing a claim and passing it on may take. Of short runs the author claims several together (`CLAIMS_TOGETHER_MS`). */
const PASSING_MS = 2_000
/** Runs of a while are claimed in one entry. */
export const CLAIMS_TOGETHER_MS = 1_500
/** Nobody waits longer: its author may be gone. */
const LONGEST_MS = 120_000

/** `fuel`: what its runs are expected to compute, 0 where nobody knows. */
export const runsNote = (fuel: number): EntryStatement => ({ relation: RUNS_RELATION, value: Math.round(fuel) })

/** What its author expects the runs of `entry` to compute. Null where it doesn't say that it claims them. */
export function announcedRuns(entry: Pick<LogEntry, 'notes'>): number | null {
  const value = entry.notes.find(note => note.relation === RUNS_RELATION)?.value
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null
}

export const isLong = (fuel: number): boolean => fuel >= LONG_FUEL

/** For how long to wait for a claim of runs that were announced to compute `fuel`. `cold`: the program would have to be fetched first. */
export const waitsForRuns = (fuel: number, cold: boolean): number =>
  isLong(fuel) ? Math.min(LONGEST_MS, PASSING_MS + fuel / FUEL_PER_MS) : cold ? CLAIMS_TOGETHER_MS + PASSING_MS + fuel / FUEL_PER_MS : 0
