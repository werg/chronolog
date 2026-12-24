/** What a device does at the call for those who validate while they are there (member-presence.ts): who writes the entry about it, what it says, and who lists it. */
import type { PrincipalId } from '@chronolog/canonical'
import { afterChange, ANSWER_MS, type Enrolled, type PresenceChange, type PresentVoters } from './member-presence.js'
import type { PeriodTimes } from './periods.js'

/** Whom a voter heard no longer than this before the entry's date may be missing in it: they may not have reached its author. */
export const HEARD_MS = 2_000
/** The first voter in turn writes the entry `ANSWER_MS` after the call, and each next one so much later if there is no right one yet. */
export const TURN_MS = 5_000

/** When the voter `me` writes the entry, if there is no right one by then; null for one that doesn't vote now. Another one begins every period. */
export function turnMs({ keys }: Pick<PresentVoters, 'keys'>, me: PrincipalId, { from, callMs, fixedMs }: { readonly from: number; readonly callMs: number; readonly fixedMs: number }, { periodMs }: PeriodTimes): number | null {
  const i = keys.indexOf(me), n = keys.length, ms = callMs + ANSWER_MS + ((i - from / periodMs) % n + n) % n * TURN_MS
  return i < 0 || ms > fixedMs ? null : ms
}

/** What to write by whom this device has `heard`; null where nothing changes, or it couldn't be. A person goes on with the key they vote with. */
export function changeOf(before: PresentVoters, from: number, enrolled: Enrolled, oneLiarIn: number, heard: (key: PrincipalId) => boolean): PresenceChange | null {
  const had = new Set(before.keys), chosen = new Map<string, PrincipalId>()
  for (const [key, person] of [...enrolled].sort(([a], [b]) => Number(had.has(b)) - Number(had.has(a)) || (a < b ? -1 : 1))) if (!chosen.has(person) && heard(key)) chosen.set(person, key)
  const now = new Set(chosen.values()), change = { from, came: [...now].filter(key => !had.has(key)).sort(), gone: before.keys.filter(key => !now.has(key)) }
  return typeof afterChange(before, change, enrolled, oneLiarIn) === 'string' ? null : change
}

/**
 * Whether a voter lists the entry with this change: whoever comes has said that they are there, and nobody goes, or is left out, whom this
 * voter heard longer than `HEARD_MS` before the entry's date. `heardMs`: when it first heard that; undefined: not yet.
 */
export function rightly(before: PresentVoters, { came, gone }: PresenceChange, atMs: number, enrolled: Enrolled, heardMs: (key: PrincipalId) => number | undefined): boolean {
  if (came.some(key => heardMs(key) === undefined)) return false
  const leave = new Set(gone), there = new Set([...before.keys.filter(key => !leave.has(key)), ...came].map(key => enrolled.get(key)))
  return [...enrolled].every(([key, person]) => there.has(person) || (heardMs(key) ?? Number.POSITIVE_INFINITY) > atMs - HEARD_MS)
}
