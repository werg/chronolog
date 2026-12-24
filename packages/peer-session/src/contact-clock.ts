import type { StepName } from '@chronolog/canonical'
import type { Since } from './sequence-runtime.js'

/**
 * How long a device has been in touch with anybody about a log, the service included. By this count, and not by the
 * calendar, it says how long it has held a batch: a phone that was off for a week had no chance to hear that the batch
 * was given up. The time between two contacts counts, but at most `share` of it all, so that one contact after
 * a long silence is not taken for days of being in touch.
 */
export interface ContactTime {
  readonly countedMs: number
  /** The time before the last contact: counted at the next one, so that what a contact brings is judged first. */
  readonly pendingMs: number
  /** When that contact began, by the device's clock. */
  readonly atMs: number
}

/** The share of the log's waiting time that one silence counts for at most. */
export const SILENCE_SHARE = 7
/** Whatever comes within this time is one contact. */
export const CONTACT_MS = 600_000

export class ContactClock {
  #time: ContactTime | null

  constructor(time: ContactTime | null = null) { this.#time = time }

  /** Somebody answered or sent something at `nowMs`; the time to keep if that began a new contact, else null. */
  contact(nowMs: number, waitMs: number): ContactTime | null {
    const before = this.#time
    // A clock that was set back starts anew
    if (before !== null && nowMs >= before.atMs && nowMs - before.atMs < CONTACT_MS) return null
    const silence = before === null ? 0 : Math.min(Math.max(0, nowMs - before.atMs), Math.floor(waitMs / SILENCE_SHARE))
    return this.#time = { countedMs: before === null ? 0 : before.countedMs + before.pendingMs, pendingMs: silence, atMs: nowMs }
  }

  /** How long the device has been in touch since a batch came. */
  heldMs(since: Since): number { return Math.max(0, (this.#time?.countedMs ?? 0) - since.contactMs) }

  /** What a batch that comes now is marked with. */
  since(nowMs: number): Since { return { contactMs: this.#time === null ? 0 : this.#time.countedMs + this.#time.pendingMs, atMs: nowMs } }

  /** Another session of this device (a tab) counted further. */
  take(time: ContactTime): void {
    if (this.#time === null || time.atMs > this.#time.atMs) this.#time = time
  }
}

/** An entry that was final here and is so no more, since the log goes on from before it: its next orderer does, or a step said so (`EndsNamed`). */
export interface GivenUp {
  readonly domain: string
  readonly factId: string
  /** The batch it was in; 0 where voters decided it. */
  readonly height: number
  /** Its place in the order as it was. */
  readonly place: number
  /** Since when it was final here (where voters decided: no earlier than its date), and when that ended, by the device's clock. */
  readonly finalMs: number
  readonly givenUpMs: number
  readonly step: StepName
}
