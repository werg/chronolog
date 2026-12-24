/**
 * Members who validate while they are there (chronolog-ledger, docs/specs/10-MEMBER-CONSENSUS.md section 5).
 *
 * Whoever holds `anchor` on the page is *enrolled*, one vote a person. Who of them votes is settled anew for every
 * period (voting-periods.ts), by those who vote in the one before it: with `present`, an ordinary entry of the authority,
 * that says who comes and who goes.
 *
 * - **Whoever is there closes the authority at one time shortly before** (`callMs`), in a vote like any other. Those who vote
 *   already owe that anyway. Nobody can do it for somebody else, so nobody is brought in who isn't there.
 * - **Any voter writes the entry, and voters list only one that leaves out nobody they heard in time** (`rightly`, member-call.ts). So as long as no more
 *   lie than reckoned with, nobody is kept out who was heard.
 *
 * An entry that isn't right gets in nobody's way: the last one dated in time counts, and one that voters didn't list falls away.
 * Where nothing changes nobody writes anything. Without such an entry, or if fewer would be left than the liars reckoned with
 * allow, those of the period before go on: two halves of a split network could otherwise each go on with their own few.
 */
import type { PrincipalId } from '@chronolog/canonical'
import type { SignerSegment } from './log-anchors.js'

/** Who votes from `from` on, until the next of them. */
export interface PresentVoters {
  readonly from: number
  /** Ascending. */
  readonly keys: readonly PrincipalId[]
  /** Whose vote each of them gives, in the order of `keys`. The first voters have none: the policy names them, before anybody was enrolled. */
  readonly people?: readonly string[]
  /** How many were enrolled when it was settled. Whoever lies may always be awake, so that says how many may lie, and not how many are there. */
  readonly enrolled: number
}
/** What `present` says of the voters from `from` on, against those before. Both ascending. */
export interface PresenceChange { readonly from: number; readonly came: readonly PrincipalId[]; readonly gone: readonly PrincipalId[] }

/** Whose vote each enrolled key gives: a person has one, however many devices they have. */
export type Enrolled = ReadonlyMap<PrincipalId, string>

/** So long after the call the entry is dated at the earliest: by then whoever is there has said so, and that went around. */
export const ANSWER_MS = 10_000
/** With one liar in so many. At least one wherever there are enough others to stand it: with none, a signer with two chains could split the replicas. */
export const liarsAmong = (oneLiarIn: number, enrolled: number): number => enrolled < 4 ? 0 : Math.max(1, Math.floor(enrolled / oneLiarIn))

export const presentSegment = ({ from, keys, people, enrolled }: PresentVoters, oneLiarIn: number): SignerSegment => ({ from, signers: keys, ...people === undefined ? {} : { people }, liars: liarsAmong(oneLiarIn, enrolled) })

/** The voters after `change`, or why it can't be. */
export function afterChange(before: PresentVoters, { from, came, gone }: PresenceChange, enrolled: Enrolled, oneLiarIn: number): PresentVoters | string {
  const had = new Set(before.keys), leave = new Set(gone)
  if (came.length + gone.length === 0) return 'nobody comes or goes'
  if (gone.some(key => !had.has(key)) || came.some(key => had.has(key))) return 'whoever goes voted, and whoever comes did not'
  const keys = [...before.keys.filter(key => !leave.has(key)), ...came].sort(), people = keys.flatMap(key => enrolled.get(key) ?? [])
  if (people.length < keys.length) return 'somebody is not enrolled'
  if (new Set(people).size < keys.length) return 'a person votes once'
  const all = new Set(enrolled.values()).size, liars = liarsAmong(oneLiarIn, all)
  if (keys.length === 0 || keys.length <= 3 * liars) return `more than ${3 * liars} must be there`
  return { from, keys, people, enrolled: all }
}
