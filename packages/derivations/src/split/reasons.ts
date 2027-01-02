/**
 * Why a seat doesn't go on, in the words of the entry `fail` of the program `groups` (`WHY` in rust/private/groups-program/src/entry.rs): the sessions and the log have the same ones, and
 * packages/verify/src/groups-program-seats.test.ts holds the two together.
 */
import { SplitFormatError } from './form.js'

/**
 * - `check`: somebody lied or is broken, and nobody knows who. `message`: what another seat sent is no message by its length alone. `told`: another seat said that it stopped. `broken`: this seat's own engine broke down.
 * - `unreadable`: its box or the body doesn't open, or isn't as the entry says. `other_circuit`: the circuit isn't that of the work's program. `incomplete`: the work doesn't hold what it needs.
 * - `too_much`: more than it takes on. `terms`: not on these terms. `busy`: not now.
 */
export const SPLIT_REASONS = ['check', 'message', 'told', 'broken', 'unreadable', 'other_circuit', 'incomplete', 'too_much', 'terms', 'busy'] as const
export type SplitReason = typeof SPLIT_REASONS[number]
/** Why a seat stopped that had begun. `gone`, that nothing came from others in time, is an entry of its own in the log. */
export type SplitStop = Extract<SplitReason, 'check' | 'message' | 'told' | 'broken'> | 'gone'

/** The reason in an error that a seat's work on a request ended with. Null where it is this device's own fault and no answer to the request, such as a full disk. */
export function reasonOf(error: unknown): SplitReason | null {
  if (!(error instanceof SplitFormatError)) return null
  switch (error.code) {
    case 'invalid_circuit': return 'other_circuit'
    // With another dealing than the attempt began with nothing of it can be gone on with
    case 'unreadable': case 'other_dealing': return 'unreadable'
    case 'invalid_request': case 'unsupported': return 'terms'
    case 'invalid_input': return null
  }
}
