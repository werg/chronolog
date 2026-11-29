/**
 * Running canonical-order index of a kernel's eligible inputs.
 *
 * Each materialization pass hands the kernel its whole eligible set. Re-sorting it costs
 * O(N log N) comparisons per pass, so a page's write costs grow with its history. The index keeps
 * the previous pass's sorted order: when every op it held is still eligible, the new ops alone are
 * sorted and inserted by binary search (O(k log N) comparisons); anything else (an op left the set,
 * or a large batch arrived) falls back to a full sort. Op ids are unique and the order is a strict
 * total order, so both paths give exactly the array a full sort would.
 */

/** One eligible input: its op id (hex) and the object the kernel applies. */
export interface SortedInputEntry<T> {
  readonly id: string
  readonly item: T
}

export class SortedInputIndex<T> {
  readonly #compare: (a: T, b: T) => number
  /** Op ids in canonical order as of the previous pass. */
  #ids: string[] = []

  constructor(compare: (a: T, b: T) => number) { this.#compare = compare }

  /** Forget the previous order (the next `update` sorts in full). */
  reset(): void { this.#ids = [] }

  /** The first `k` ops left the set for good (folded into a frontier): drop them from the order. */
  dropPrefix(k: number): void { this.#ids = this.#ids.slice(k) }

  /**
   * The canonical order of `entries` (unique ids), reusing the previous order when it still
   * applies. The returned array holds each id's current item.
   */
  update(entries: readonly SortedInputEntry<T>[]): T[] {
    const byId = new Map<string, T>()
    for (const e of entries) byId.set(e.id, e.item)
    const prev = this.#ids
    let kept = 0
    for (const id of prev) if (byId.has(id)) kept++
    const added = entries.length - kept
    // Incremental only when nothing left the set and the new ops are few relative to the old.
    if (prev.length === 0 || kept !== prev.length || added * 8 > prev.length) return this.#full(entries)
    const out: T[] = prev.map(id => byId.get(id)!)
    const ids = prev.slice()
    if (added > 0) {
      const prevSet = new Set(prev)
      const fresh = entries.filter(e => !prevSet.has(e.id))
      fresh.sort((a, b) => this.#compare(a.item, b.item))
      // Insert in order; each insert's lower bound is at least the previous one's.
      let lo = 0
      for (const e of fresh) {
        let hi = out.length
        while (lo < hi) {
          const mid = (lo + hi) >>> 1
          if (this.#compare(out[mid]!, e.item) < 0) lo = mid + 1
          else hi = mid
        }
        out.splice(lo, 0, e.item)
        ids.splice(lo, 0, e.id)
        lo++
      }
    }
    this.#ids = ids
    return out
  }

  #full(entries: readonly SortedInputEntry<T>[]): T[] {
    const sorted = [...entries].sort((a, b) => this.#compare(a.item, b.item))
    this.#ids = sorted.map(e => e.id)
    return sorted.map(e => e.item)
  }
}
