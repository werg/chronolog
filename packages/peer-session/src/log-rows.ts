/**
 * What a log goes by to judge the next entry of a domain, beside what its topics hold: it stands under the root with them (domain-tree.ts), so a device that
 * starts from a signed root judges as one that has every entry.
 *
 * All of it follows from the entries folded and from nothing else. Whatever is no longer needed goes when the next entry is folded, never because time has
 * passed: a domain where nobody writes keeps its root.
 */
export interface LogRows {
  /** How many entries are folded. */
  readonly count: number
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

export const NO_LOG_ROWS: LogRows = Object.freeze({ count: 0, settled: new Map(), withdrawn: 0, chain: null })

/** An entry that was folded, in the order of the fold. `reachedMs`: what is dated up to there was decided with the batch that settled it. */
export interface FoldedEntry {
  readonly id: string
  readonly t: number
  readonly batch?: { readonly reachedMs: number }
}

/** The rows after `entries`, which were folded on top of `before`. What was withdrawn and where the chain stands is said as of now. */
export function logRowsAfter(before: LogRows, entries: readonly FoldedEntry[], now: Pick<LogRows, 'withdrawn' | 'chain'>): LogRows {
  const settled = new Map(before.settled)
  let reached = Number.NEGATIVE_INFINITY
  for (const { id, t, batch } of entries) {
    if (batch === undefined) { reached = Math.max(reached, t); continue }
    settled.set(id, t)
    reached = Math.max(reached, batch.reachedMs)
  }
  for (const [id, t] of settled) if (t <= reached) settled.delete(id)
  return { count: before.count + entries.length, settled, ...now }
}
