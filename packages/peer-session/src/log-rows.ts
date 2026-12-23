/**
 * What a log goes by to judge the next entry of a domain, beside what its topics hold: it stands under the root with them (domain-tree.ts), so a device that
 * starts from a signed root judges as one that has every entry.
 *
 * All of it follows from the entries folded and from nothing else. Whatever is no longer needed goes when the next entry is folded, never because time has
 * passed: a domain where nobody writes keeps its root.
 */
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
  /** How many entries of the domain the log had withdrawn: they are left out of the state. */
  readonly withdrawn: number
  /** Where the chain of batches stands; null in a domain that never had one. */
  readonly chain: ChainRow | null
}

/** The last batch of a domain with an orderer: the next one goes on from it. */
export interface ChainRow {
  readonly height: number
  readonly head: string
  readonly atMs: number
  readonly authorityMs: number
  /** An entry dated before it comes too late. */
  readonly floorMs: number
  /** The number of the key its last batch with a state wrote under (`BatchState.key`). */
  readonly stateKey: number
  /** What judged that batch (`sequenceBindingRef`). */
  readonly binding: string
  /** Up to when everything is decided. Null once the domain left its orderer: then it is the date of the root. */
  readonly throughMs: number | null
}

export const NO_LOG_ROWS: LogRows = Object.freeze({ count: 0, guests: new Map(), settled: new Map(), withdrawn: 0, chain: null })

/** An entry that was folded, in the order of the fold. `reachedMs`: what is dated up to there was decided with the batch that settled it. */
export interface FoldedEntry {
  readonly id: string
  readonly t: number
  readonly guest: GuestRow | null
  readonly batch?: { readonly reachedMs: number }
}

const counts = ({ t, limits }: GuestRow, last: number): boolean => guestQuotaWindow(t, limits).to > last || t + guestQuotaLookBackMs(limits) >= last

/** The rows after `entries`, which were folded on top of `before`. What was withdrawn and where the chain stands is said as of now. */
export function logRowsAfter(before: LogRows, entries: readonly FoldedEntry[], now: Pick<LogRows, 'withdrawn' | 'chain'>): LogRows {
  const guests = new Map(before.guests), settled = new Map(before.settled)
  let last = Number.NEGATIVE_INFINITY, reached = Number.NEGATIVE_INFINITY
  for (const { id, t, guest, batch } of entries) {
    last = Math.max(last, t)
    if (guest !== null) guests.set(id, guest)
    if (batch === undefined) { reached = Math.max(reached, t); continue }
    settled.set(id, t)
    reached = Math.max(reached, batch.reachedMs)
  }
  if (entries.length > 0) for (const [id, row] of guests) if (!counts(row, last)) guests.delete(id)
  for (const [id, t] of settled) if (t <= reached) settled.delete(id)
  return { count: before.count + entries.length, guests, settled, ...now }
}
