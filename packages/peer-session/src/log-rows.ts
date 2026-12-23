/**
 * What a log goes by to judge the next entry of a domain, beside what its topics hold: it stands under the root with them (domain-tree.ts), so a device that
 * starts from a signed root judges as one that has every entry.
 *
 * All of it follows from the entries folded and from nothing else. Whatever is no longer needed goes when the next entry is folded, never because time has
 * passed: a domain where nobody writes keeps its root.
 */
import { GUEST_LIMIT_FIELDS, type GuestLimits } from './datalog-authority.js'
import { guestQuotaLookBackMs, guestQuotaWindow, type GuestQuotaItem } from './log-guest-quota.js'

/** A guest's write as the limits count it, by its id. The limits are those of its time: the reader's authority may start after it. */
export type GuestRow = Pick<GuestQuotaItem, 't' | 'key' | 'account' | 'bytes' | 'limits'>

export interface LogRows {
  /** How many entries are folded. */
  readonly count: number
  /** The guests' writes that a later one may still be counted with (log-guest-quota.ts). */
  readonly guests: ReadonlyMap<string, GuestRow>
  /** Entries settled by a batch whose dates a later batch may still take, with those dates: none of them settles again. */
  readonly settled: ReadonlyMap<string, number>
  /** The floor of the last batch that settled something: an entry dated before it comes too late. */
  readonly floorMs: number | null
}

export const NO_LOG_ROWS: LogRows = Object.freeze({ count: 0, guests: new Map(), settled: new Map(), floorMs: null })

/** An entry that was folded, in the order of the fold. `floorMs`, `reachedMs`: of the batch that settled it, and what is dated up to there is decided. */
export interface FoldedEntry {
  readonly id: string
  readonly t: number
  readonly guest: GuestRow | null
  readonly batch?: { readonly floorMs: number; readonly reachedMs: number }
}

const counts = ({ t, limits }: GuestRow, last: number): boolean => guestQuotaWindow(t, limits).to > last || t + guestQuotaLookBackMs(limits) >= last

/** The rows after `entries`, which were folded on top of `before`. */
export function logRowsAfter(before: LogRows, entries: readonly FoldedEntry[]): LogRows {
  if (entries.length === 0) return before
  const guests = new Map(before.guests), settled = new Map(before.settled)
  let { floorMs } = before, last = Number.NEGATIVE_INFINITY, reached = Number.NEGATIVE_INFINITY
  for (const { id, t, guest, batch } of entries) {
    last = Math.max(last, t)
    if (guest !== null) guests.set(id, guest)
    if (batch === undefined) { reached = Math.max(reached, t); continue }
    settled.set(id, t)
    floorMs = batch.floorMs
    reached = Math.max(reached, batch.reachedMs)
  }
  for (const [id, row] of guests) if (!counts(row, last)) guests.delete(id)
  for (const [id, t] of settled) if (t <= reached) settled.delete(id)
  return { count: before.count + entries.length, guests, settled, floorMs }
}
