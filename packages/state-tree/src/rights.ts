/**
 * A right shown by name (docs/AUTHORITY_MODEL.md §2.10), for a reader that keeps no state: it holds a root of the log's authority, and one short proof tells
 * it that the holder of a key may do what an audience of that log is about. The rows are in packages/authority/src/seats.ts.
 */
import { endMs, onSignIn, rightPaths } from '@chronolog/authority/seats'
import { checkAll, seated, type SeatBinding } from './check.js'
import { WitnessError } from './module.js'
import { seatHandleDigest, seatSubjectDigest } from './seats-witness.js'
import type { Plain } from './value.js'

/** What a person shows: their seat's number, the cohort that gives the right, until when they are in it (minutes), two slots of the seat, and the proof of the rows. */
export interface ShownRight {
  readonly seat: number
  readonly cohort: number
  readonly until: number
  readonly slots: Uint8Array
  readonly proof: Uint8Array
}
export interface HeldRight {
  /** Until when, in ms, if nobody takes it away (`MAX_SAFE_INTEGER`: no end). */
  readonly until: number
  /** `AudienceRow.lost` under this root. */
  readonly lost: number
  /**
   * Whether more than a host's word stands behind this device. Where it is false, the person has the right and the device only reads and writes for
   * them: an audience about letting people in, removing them or governing takes `true` (docs/AUTHORITY_MODEL.md §2.15).
   */
  readonly confirmed: boolean
}

/**
 * Until when whoever holds the key `device` (its id) has the right of `audience`, or null for not at `at`. `root` is of the log's authority and comes from a
 * signed point, `audience` and `device` from whoever asks. That the person holds the key they show separately, by a signature over what they want.
 * Throws a `WitnessError` for a proof that shows something else, or nothing.
 */
export function checkRight(
  root: Uint8Array,
  ask: {
    readonly audience: string
    readonly device: Uint8Array
    readonly at: number
    readonly subject?: Uint8Array
    readonly handle?: Uint8Array
  },
  shown: ShownRight,
): HeldRight | null {
  const [lost, cohort, seat] = checkAll(root, rightPaths(ask.audience, shown.seat, shown.cohort), shown.proof)
  const place = whole(lost!)
  if (place === null) throw new WitnessError(`the log has no audience ${JSON.stringify(ask.audience)}`)
  const until = whole(cohort!)
  if (until === null || seat?.found !== 'record') return null
  const bound: SeatBinding | undefined = (ask.subject !== undefined || ask.handle !== undefined)
    ? { ...(ask.subject !== undefined ? { subject: ask.subject } : {}), ...(ask.handle !== undefined ? { handle: ask.handle } : {}) }
    : undefined
  const { bytes } = seat, has = (device: Uint8Array): boolean => seated(bytes, device, shown.cohort, shown.until, shown.slots, bound), confirmed = has(ask.device)
  if (!confirmed && !has(onSignIn(ask.device))) throw new WitnessError('the seat has not this key and this cohort')
  const end = Math.min(endMs(until), endMs(shown.until))
  return end >= ask.at ? { until: end, lost: place, confirmed } : null
}

export { seatHandleDigest, seatSubjectDigest }

function whole(answer: { readonly found: unknown; readonly value?: Plain }): number | null {
  if (answer.found === false) return null
  if (answer.found !== 'value' || !Number.isSafeInteger(answer.value)) throw new WitnessError('this is no row of an audience')
  return answer.value as number
}
