/**
 * Members who validate while they are there (chronolog-ledger, docs/specs/10-MEMBER-CONSENSUS.md section 5).
 *
 * Whoever holds `anchor` on the page is *enrolled*, one vote a person. Who of them votes is settled anew for every
 * period (voting-periods.ts), by those who vote in the one before it: with `present`, an ordinary entry of the authority,
 * that says who comes and who goes.
 *
 * - **Whoever is there closes the authority at one time shortly before** (`callMs`), in a vote like any other. Those who vote
 *   already owe that anyway. Nobody can do it for somebody else, so nobody is brought in who isn't there.
 * - **Any voter writes the entry, and voters list only one that leaves out nobody they heard in time** (`rightly`). So as long as no more
 *   lie than reckoned with, nobody is kept out who was heard.
 *
 * An entry that isn't right gets in nobody's way: the last one dated in time counts, and one that voters didn't list falls away.
 * Where nothing changes nobody writes anything. Without such an entry, or if fewer would be left than the liars reckoned with
 * allow, those of the period before go on: two halves of a split network could otherwise each go on with their own few.
 */
import type { PrincipalId } from '@chronolog/canonical'
import type { SignerSegment } from './log-anchors.js'
import type { PeriodTimes } from './voting-periods.js'

/** Who votes from `from` on, until the next of them. */
export interface PresentVoters {
  readonly from: number
  /** Ascending. */
  readonly keys: readonly PrincipalId[]
  /** How many were enrolled when it was settled. Whoever lies may always be awake, so that says how many may lie, and not how many are there. */
  readonly enrolled: number
}
/** What `present` says of the voters from `from` on, against those before. Both ascending. */
export interface PresenceChange { readonly from: number; readonly came: readonly PrincipalId[]; readonly gone: readonly PrincipalId[] }

/** Whose vote each enrolled key gives: a person has one, however many devices they have. */
export type Enrolled = ReadonlyMap<PrincipalId, string>

/** How long before the voters of a period are fixed everybody who is there says so. In between the entry is written. */
export const CALL_MS = 60_000
/** So long after the call the entry is dated at the earliest: by then whoever is there has said so, and that went around. */
export const ANSWER_MS = 10_000
/** Whom a voter heard no longer than this before the entry's date may be missing in it: they may not have reached its author. */
export const HEARD_MS = 2_000
/** The first voter in turn writes the entry `ANSWER_MS` after the call, and each next one so much later if there is no right one yet. */
export const TURN_MS = 5_000

/** The first period whose voters aren't fixed yet at `ms`, and when those who are there for it say so. */
export function nextCall({ periodMs, noticeMs }: PeriodTimes, ms: number): { readonly from: number; readonly callMs: number; readonly fixedMs: number } {
  const from = Math.ceil((ms + noticeMs) / periodMs) * periodMs
  return { from, callMs: from - noticeMs - CALL_MS, fixedMs: from - noticeMs }
}

/** When the voter `me` writes the entry, if there is no right one by then; null for one that doesn't vote now. Another one begins every period. */
export function turnMs({ keys }: Pick<PresentVoters, 'keys'>, me: PrincipalId, { from, callMs, fixedMs }: { readonly from: number; readonly callMs: number; readonly fixedMs: number }, { periodMs }: PeriodTimes): number | null {
  const i = keys.indexOf(me), n = keys.length, ms = callMs + ANSWER_MS + ((i - from / periodMs) % n + n) % n * TURN_MS
  return i < 0 || ms > fixedMs ? null : ms
}

/** With one liar in so many. At least one wherever there are enough others to stand it: with none, a signer with two chains could split the replicas. */
export const liarsAmong = (oneLiarIn: number, enrolled: number): number => enrolled < 4 ? 0 : Math.max(1, Math.floor(enrolled / oneLiarIn))

export const presentSegment = ({ from, keys, enrolled }: PresentVoters, oneLiarIn: number): SignerSegment => ({ from, signers: keys, liars: liarsAmong(oneLiarIn, enrolled) })

/** The voters after `change`, or why it can't be. */
export function afterChange(before: PresentVoters, { from, came, gone }: PresenceChange, enrolled: Enrolled, oneLiarIn: number): PresentVoters | string {
  const had = new Set(before.keys), leave = new Set(gone)
  if (came.length + gone.length === 0) return 'nobody comes or goes'
  if (gone.some(key => !had.has(key)) || came.some(key => had.has(key))) return 'whoever goes voted, and whoever comes did not'
  const keys = [...before.keys.filter(key => !leave.has(key)), ...came].sort(), people = keys.map(key => enrolled.get(key))
  if (people.includes(undefined)) return 'somebody is not enrolled'
  if (new Set(people).size < keys.length) return 'a person votes once'
  const all = new Set(enrolled.values()).size, liars = liarsAmong(oneLiarIn, all)
  if (keys.length === 0 || keys.length <= 3 * liars) return `more than ${3 * liars} must be there`
  return { from, keys, enrolled: all }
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
