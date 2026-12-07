/**
 * Range-fingerprint set reconciliation over content-intrinsic 32-byte fact identifiers.
 *
 * Ids are kept sorted as lowercase hex, so a hex prefix names a contiguous range. A range is
 * summarized in O(log N) binary search + O(1) prefix-XOR lookup as `(count, fingerprint)` where
 * the fingerprint is the XOR of the first 16 bytes of every id in the range. Peers compare
 * summaries top-down: equal ranges stop immediately, small ranges are exchanged as explicit id
 * lists, and large differing ranges split into 16 children.
 *
 * Cost: identical sets settle in one message each way; d differences in N ids cost
 * O(d · log16(N)) summaries. A differing summary range where one side holds exactly one more id
 * settles immediately: the XOR of the fingerprints names that id (`soleSurplus`), so it is
 * pushed without splitting. Fingerprints are not authenticated (a dishonest peer can only hide
 * facts it could equally withhold), and every fact is still verified on arrival.
 */

const HEX = /^[0-9a-f]{64}$/u

/** Ranges at or below this size are exchanged as explicit id lists instead of being split. */
export const RECONCILE_LIST_THRESHOLD = 32
/** Deepest prefix (in hex nibbles) a peer may ask about; bounds recursion on adversarial input. */
export const RECONCILE_MAX_PREFIX = 16

export interface RangeSummary {
  readonly prefix: string
  readonly count: number
  /** 16-byte XOR fingerprint. */
  readonly fp: Uint8Array
}

function words(hex: string): [number, number, number, number] {
  return [
    Number.parseInt(hex.slice(0, 8), 16) >>> 0,
    Number.parseInt(hex.slice(8, 16), 16) >>> 0,
    Number.parseInt(hex.slice(16, 24), 16) >>> 0,
    Number.parseInt(hex.slice(24, 32), 16) >>> 0,
  ]
}

function lowerBound(ids: readonly string[], target: string): number {
  let lo = 0, hi = ids.length
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (ids[mid]! < target) lo = mid + 1
    else hi = mid
  }
  return lo
}

/**
 * Unique set of 32-byte ids. Membership is a hash lookup; the sorted index (and its packed
 * fingerprint words) is rebuilt lazily on the first range query after a change, so bulk loads and
 * live appends stay O(1) and reconciliation rounds pay one O(N log N) sort at most.
 */
/** Ids held outside the set's own members (packed facts): sorted on demand, never removed. */
export interface FactIdBase {
  readonly size: number
  has(id: string): boolean
  /** Every id, sorted. */
  sorted(): readonly string[]
}

export class FactIdSet {
  readonly #set = new Set<string>()
  #sorted: string[] | null = []
  /** Prefix XOR table of length `(N + 1) * 4` uint32 words for O(1) range fingerprints. */
  #prefixXor = new Uint32Array(4)
  #base: FactIdBase | null = null

  get size(): number { return this.#set.size + (this.#base?.size ?? 0) }

  has(id: string): boolean { return this.#set.has(id) || this.#base?.has(id) === true }

  /** Ids held as a base (packed facts); members already in it leave the own set. */
  setBase(base: FactIdBase | null): void {
    this.#base = base
    if (base !== null) for (const id of [...this.#set]) if (base.has(id)) this.#set.delete(id)
    this.#sorted = null
  }

  add(id: string): boolean {
    if (this.has(id)) return false
    if (!HEX.test(id)) throw new Error('FACT_ID_INVALID')
    this.#set.add(id); this.#sorted = null
    return true
  }

  delete(id: string): boolean {
    if (!this.#set.delete(id)) return false
    this.#sorted = null
    return true
  }

  clear(): void { this.#set.clear(); this.#base = null; this.#sorted = []; this.#prefixXor = new Uint32Array(4) }

  #index(): string[] {
    if (this.#sorted === null) {
      const own = [...this.#set].sort()
      const base = this.#base?.sorted() ?? []
      let sorted: string[]
      if (base.length === 0) sorted = own
      else {
        sorted = new Array<string>(own.length + base.length)
        let i = 0, j = 0, k = 0
        while (i < own.length && j < base.length) sorted[k++] = own[i]! < base[j]! ? own[i++]! : base[j++]!
        while (i < own.length) sorted[k++] = own[i++]!
        while (j < base.length) sorted[k++] = base[j++]!
      }
      const prefix = new Uint32Array((sorted.length + 1) * 4)
      let a = 0, b = 0, c = 0, d = 0
      for (let i = 0; i < sorted.length; i++) {
        const [w0, w1, w2, w3] = words(sorted[i]!)
        a = (a ^ w0) >>> 0
        b = (b ^ w1) >>> 0
        c = (c ^ w2) >>> 0
        d = (d ^ w3) >>> 0
        const off = (i + 1) * 4
        prefix[off] = a; prefix[off + 1] = b; prefix[off + 2] = c; prefix[off + 3] = d
      }
      this.#sorted = sorted; this.#prefixXor = prefix
    }
    return this.#sorted
  }

  #range(prefix: string): readonly [number, number] {
    const ids = this.#index()
    if (prefix === '') return [0, ids.length]
    return [lowerBound(ids, prefix), lowerBound(ids, `${prefix}g`)]
  }

  ids(prefix = ''): string[] {
    const [start, end] = this.#range(prefix)
    return this.#index().slice(start, end)
  }

  count(prefix = ''): number {
    const [start, end] = this.#range(prefix)
    return end - start
  }

  summary(prefix = ''): RangeSummary {
    const [start, end] = this.#range(prefix)
    const p = this.#prefixXor
    const sOff = start * 4
    const eOff = end * 4
    const fp = new Uint8Array(16), view = new DataView(fp.buffer)
    view.setUint32(0, (p[eOff]! ^ p[sOff]!) >>> 0)
    view.setUint32(4, (p[eOff + 1]! ^ p[sOff + 1]!) >>> 0)
    view.setUint32(8, (p[eOff + 2]! ^ p[sOff + 2]!) >>> 0)
    view.setUint32(12, (p[eOff + 3]! ^ p[sOff + 3]!) >>> 0)
    return { prefix, count: end - start, fp }
  }
}

function sameFingerprint(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false
  return true
}

/** One range in a reconciliation message: either a summary to compare or an explicit id list. */
export type ReconcileRange =
  | { readonly prefix: string; readonly count: number; readonly fp: Uint8Array }
  | { readonly prefix: string; readonly ids: readonly string[] }

export interface ReconcileStep {
  /** Ranges to send back (summaries need a reply; id lists do not). */
  readonly reply: readonly ReconcileRange[]
  /** Ids the peer lacks that we hold: push these facts. */
  readonly push: readonly string[]
  /** Ids the peer holds that we lack: request these facts. */
  readonly want: readonly string[]
}

const CHILDREN = '0123456789abcdef'

/**
 * Process one batch of peer ranges against the local set. Pure: callers move facts and replies.
 * `peerHas` collects ids the peer revealed holding (used to avoid echoing those facts).
 */
export function reconcileRanges(local: FactIdSet, ranges: readonly ReconcileRange[]): ReconcileStep {
  const reply: ReconcileRange[] = [], push: string[] = [], want: string[] = []
  for (const range of ranges) {
    if (typeof range.prefix !== 'string' || range.prefix.length > RECONCILE_MAX_PREFIX || !/^[0-9a-f]*$/u.test(range.prefix)) {
      throw new Error('RECONCILE_RANGE_INVALID')
    }
    if ('ids' in range) {
      const theirs = new Set<string>()
      for (const id of range.ids) {
        if (!HEX.test(id) || !id.startsWith(range.prefix)) throw new Error('RECONCILE_RANGE_INVALID')
        theirs.add(id)
        if (!local.has(id)) want.push(id)
      }
      for (const id of local.ids(range.prefix)) if (!theirs.has(id)) push.push(id)
      continue
    }
    const mine = local.summary(range.prefix)
    if (mine.count === range.count && sameFingerprint(mine.fp, range.fp)) continue
    if (range.count === 0) { push.push(...local.ids(range.prefix)); continue }
    if (mine.count === range.count + 1) {
      const surplus = soleSurplus(local, range.prefix, mine.fp, range.fp)
      if (surplus !== null) { push.push(surplus); continue }
    }
    if (mine.count <= RECONCILE_LIST_THRESHOLD || range.prefix.length >= RECONCILE_MAX_PREFIX) {
      reply.push({ prefix: range.prefix, ids: local.ids(range.prefix) })
      continue
    }
    for (const nibble of CHILDREN) reply.push(local.summary(range.prefix + nibble))
  }
  return { reply, push, want }
}

/**
 * When the local range holds exactly one id more than the peer's, and the peer's range is a subset
 * of ours, the XOR of the two fingerprints is the first 16 bytes of that one id. Returns it when
 * the local range holds an id with exactly that 16-byte head, else null. The answer is optimistic:
 * a wrong guess only pushes a fact the peer already holds, and the next root comparison falls
 * back to ordinary splitting.
 */
export function soleSurplus(local: FactIdSet, prefix: string, mine: Uint8Array, theirs: Uint8Array): string | null {
  let head = ''
  for (let i = 0; i < 16; i++) head += ((mine[i]! ^ theirs[i]!) & 0xff).toString(16).padStart(2, '0')
  if (!head.startsWith(prefix)) return null
  const candidates = local.ids(head)
  return candidates.length === 1 ? candidates[0]! : null
}

/** Equal `(count, fingerprint)` summaries. */
export function sameSummary(a: { readonly count: number; readonly fp: Uint8Array }, b: { readonly count: number; readonly fp: Uint8Array }): boolean {
  return a.count === b.count && sameFingerprint(a.fp, b.fp)
}

/** Does a range list contain anything that needs the peer to answer? */
export function rangesNeedReply(ranges: readonly ReconcileRange[]): boolean {
  return ranges.some(range => !('ids' in range))
}
