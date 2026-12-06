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
  /** Membership mirror of `#ids` for O(1) incremental diffing. */
  #idSet = new Set<string>()

  constructor(compare: (a: T, b: T) => number) { this.#compare = compare }

  /** Forget the previous order (the next `update` sorts in full). */
  reset(): void {
    this.#ids = []
    this.#idSet.clear()
  }

  /** The first `k` ops left the set for good (folded into a frontier): drop them from the order. */
  dropPrefix(k: number): void {
    const limit = Math.min(k, this.#ids.length)
    for (let i = 0; i < limit; i++) this.#idSet.delete(this.#ids[i]!)
    this.#ids = this.#ids.slice(k)
  }

  /**
   * The canonical order of `entries` (unique ids), reusing the previous order when it still
   * applies. The returned array holds each id's current item.
   */
  update(entries: readonly SortedInputEntry<T>[]): T[] {
    const prev = this.#ids
    if (prev.length === 0) return this.#full(entries)
    const byId = new Map<string, T>()
    const prevSet = this.#idSet
    const fresh: SortedInputEntry<T>[] = []
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i]!
      byId.set(e.id, e.item)
      if (!prevSet.has(e.id)) fresh.push(e)
    }
    const added = fresh.length
    const kept = entries.length - added
    // Incremental only when nothing left the set and the new ops are few relative to the old.
    if (kept !== prev.length || added * 8 > prev.length) return this.#full(entries)
    if (added === 0) {
      const out = new Array<T>(prev.length)
      for (let i = 0; i < prev.length; i++) out[i] = byId.get(prev[i]!)!
      return out
    }
    if (added > 1) fresh.sort((a, b) => this.#compare(a.item, b.item))
    // Binary-search each fresh op's insertion slot in `prev` (monotonically advancing `lo`),
    // then materialize `out` and `ids` in one linear pass (O(k log N) comparisons, O(N + k) copies).
    const prevItems = new Array<T>(prev.length)
    for (let i = 0; i < prev.length; i++) prevItems[i] = byId.get(prev[i]!)!
    const slots = new Array<number>(added)
    let lo = 0
    for (let j = 0; j < added; j++) {
      const item = fresh[j]!.item
      let hi = prev.length
      while (lo < hi) {
        const mid = (lo + hi) >>> 1
        if (this.#compare(prevItems[mid]!, item) < 0) lo = mid + 1
        else hi = mid
      }
      slots[j] = lo
    }
    const total = prev.length + added
    const out = new Array<T>(total)
    const ids = new Array<string>(total)
    let p = 0
    let w = 0
    for (let j = 0; j < added; j++) {
      const target = slots[j]!
      while (p < target) {
        out[w] = prevItems[p]!
        ids[w] = prev[p]!
        p++
        w++
      }
      const f = fresh[j]!
      out[w] = f.item
      ids[w] = f.id
      prevSet.add(f.id)
      w++
    }
    while (p < prev.length) {
      out[w] = prevItems[p]!
      ids[w] = prev[p]!
      p++
      w++
    }
    this.#ids = ids
    return out
  }

  #full(entries: readonly SortedInputEntry<T>[]): T[] {
    const sorted = [...entries].sort((a, b) => this.#compare(a.item, b.item))
    const ids = new Array<string>(sorted.length)
    const out = new Array<T>(sorted.length)
    this.#idSet.clear()
    for (let i = 0; i < sorted.length; i++) {
      const e = sorted[i]!
      ids[i] = e.id
      out[i] = e.item
      this.#idSet.add(e.id)
    }
    this.#ids = ids
    return out
  }
}
