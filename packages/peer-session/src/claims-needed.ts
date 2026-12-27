/**
 * When what a device ran is claimed, and who waits for that. A write goes out before its programs run (`authorCommand`), and whoever is there and can compute runs them
 * at the same time: nobody waits, and no claim is needed. One gains from a claim who would have to fetch the program, or computes slowly: it waits a while, and says so
 * (`LOG_CLAIMS_TOPIC`, unsigned and never in the log). The others are those who come later: for them, everything goes into one entry once it is quiet.
 *
 * None of it decides what a claim counts for. Whoever says something wrong costs the others an entry or a wait that has an end.
 */
import type { PrincipalId } from '@chronolog/canonical'

/** The others, as this device sees them now. */
export interface ClaimPeers {
  /** Whether the device `id` is there, so that it could be asked. */
  online(id: PrincipalId): boolean
  /** Tell all who are there that this device waits for claims. */
  ask(): void
}

/** So much WebAssembly fuel in a millisecond, or more, is a device that runs everything itself. */
const ABLE_FUEL_PER_MS = 50
/** What takes less than this is run at once, also by a slow device. */
const LONG_MS = 1_000
/** What it may take to ask, to sign a claim and to pass it on. */
const PASSING_MS = 2_000
/** Nobody waits longer: its author may be gone. */
const LONGEST_MS = 120_000

/**
 * For how long to wait for a claim of runs that are expected to compute `fuel` (0: nobody knows), where their author is there to be asked. `cold`: the program would
 * have to be fetched first. `speed`: the fuel this device computes in a millisecond, null where it never measured it. About as long as they would take here.
 */
export function waitsForClaim(fuel: number, speed: number | null, cold: boolean): number {
  const slow = speed !== null && speed < ABLE_FUEL_PER_MS, ms = speed === null ? 0 : fuel / speed
  return cold || (slow && ms >= LONG_MS) ? Math.min(LONGEST_MS, PASSING_MS + ms) : 0
}

/** Runs of a while are claimed in one entry, also when somebody asks. */
export const CLAIMS_TOGETHER_MS = 1_500
/** Nothing ran for so long: whoever comes later finds all of it claimed. */
export const CLAIMS_QUIET_MS = 15_000
/** Where it never gets quiet. */
const CLAIMS_LATEST_MS = 300_000
/** Who asked once counts as asking for so long, and doesn't ask again for half of it. */
export const ASKED_MS = 60_000

/** When what is owed since `first`, and last grew at `last`, goes out. `asked`: somebody waits for it. `sent`: when claims went out before. */
export const claimsDueAt = ({ first, last, sent, asked }: { readonly first: number; readonly last: number; readonly sent: number; readonly asked: boolean }): number =>
  asked ? sent + CLAIMS_TOGETHER_MS : Math.min(last + CLAIMS_QUIET_MS, first + CLAIMS_LATEST_MS)
