/**
 * What somebody proves who stands or asks in a domain without saying who they are (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.7): that they are in the log, for this entry, and with a mark that is the same only where it has to be. The program
 * `groups` works out the same and takes nothing else (`rust/private/groups-program/src/names.rs`), so nothing in a proof tells two people apart.
 *
 * The proof itself is made by `proveSeat` of `@chronolog/peer-session/zk-seat`, from this, the person's seat and their two secrets for the log. It is shown with the anchor `['seats']` of the authority (`showZk`).
 */
import { concatBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { hashOf } from './form.js'

const MINUTE = 60_000, DAY = 86_400_000, WEEK = 7 * DAY, SEASON = 4 * WEEK
/** So many requests each person has on a day. */
export const PASSES_A_DAY = 8
/** Cohorts of every log: whoever was let in at `/`, and agents, of which one person may have many (`JOINED_COHORT`, `AGENT_COHORT` of `@chronolog/authority/seats`). */
const JOINED = 1n << 3n, AGENTS = 1n << 1n

/** Where the program runs: the log's id, 32 bytes, and the domain. */
export interface NamePlace { readonly log: Uint8Array; readonly domain: string }
/** The entry that the proof goes with. It is no good for another one. */
export interface NamedEntry {
  /** The id of the key that signs it: 32 bytes. For a name it is a key that was never used for anything else. */
  readonly author: Uint8Array
  /** The canonical CBOR of the entry. */
  readonly payload: Uint8Array
  /** Its date, in ms. */
  readonly now: number
}
/** What `proveSeat` is asked to prove. */
export interface SeatClaim {
  readonly mode: 'lasting'
  readonly scope: Uint8Array
  readonly cohortsMask: bigint
  readonly forbiddenCohortsMask: bigint
  readonly validAtMinute: number
  /** Whoever came later can't prove it yet: they wait a day at least and eight at most. */
  readonly memberSinceMaxMinute: number
  readonly purpose: Uint8Array
}

/** Until when a name holds that stands or is proved again at `now`. From a week before that on it can be proved for the next season (`['prove']`). */
export const seasonEnd = (now: number): number => (Math.floor((now + WEEK) / SEASON) + 1) * SEASON

const claim = (scope: Uint8Array, until: number, { author, payload, now }: NamedEntry): SeatClaim => ({
  mode: 'lasting', scope, cohortsMask: JOINED, forbiddenCohortsMask: AGENTS, validAtMinute: until / MINUTE, memberSinceMaxMinute: now < DAY ? 0 : Math.floor((now - DAY) / WEEK) * WEEK / MINUTE,
  purpose: hashOf('chronolog/groups/purpose', author, sha256Sync(payload)),
})

/** For `['stand', …]` and `['prove']`. The mark is one for each person in this domain, for good. */
export const standClaim = ({ log, domain }: NamePlace, entry: NamedEntry): SeatClaim => claim(hashOf('chronolog/groups/person', log, utf8(domain)), seasonEnd(entry.now), entry)

/** For `['ask', …]`. `which`: from 0 on, one that this person didn't use on that day (UTC). Nobody sees that two of them are of one person. */
export function askClaim({ log, domain }: NamePlace, which: number, entry: NamedEntry): SeatClaim {
  if (!Number.isInteger(which) || which < 0 || which >= PASSES_A_DAY) throw new RangeError(`a person asks ${PASSES_A_DAY} times a day`)
  const day = Math.floor(entry.now / DAY), number = new Uint8Array(9)
  new DataView(number.buffer).setBigUint64(0, BigInt(day))
  number[8] = which
  return claim(hashOf('chronolog/groups/pass', concatBytes(log, number), utf8(domain)), (day + 1) * DAY, entry)
}
