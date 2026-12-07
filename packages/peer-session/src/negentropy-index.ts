import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import {
  compareBounds,
  type NegentropyBound,
  type NegentropyItem,
  type NegentropyMessage,
  type NegentropyRange,
} from '@chronolog/kernel'

/**
 * A persistent Negentropy index: the `(timestamp, id)` items of one set in a B+tree whose nodes
 * carry each subtree's item count and the sum of its ids (mod 2^256). Any range's fingerprint, the
 * item at any rank, and a range's items cost O(tree height) node reads, so a service answers a
 * reconciliation round in time that does not grow with the set, and keeps nothing in memory.
 *
 * It answers exactly as `NegentropyReconciler` (kernel) does over the same items: the same
 * fingerprints (`sha256(sum ‖ count)[0..16]`), the same split points and the same id lists, so a
 * peer cannot tell which one it speaks to.
 */

/** Where the index keeps its nodes: reads and writes of one call (`LogService` gives its own). */
export interface NegentropyIndexStore {
  get<T>(key: string): Promise<T | null>
  put(key: string, value: unknown): void
}

type Item = readonly [timestamp: number, id: string]

interface ChildRef {
  /** The least item under the child. */
  readonly min: Item
  readonly node: number
  readonly count: number
  readonly sum: bigint
}

type IndexNode = { readonly leaf: true; readonly items: readonly Item[] } | { readonly leaf: false; readonly children: readonly ChildRef[] }

interface IndexMeta {
  readonly root: number
  readonly nextNode: number
}

const MAX_FANOUT = 64
const MOD = 1n << 256n
const ZERO_BOUND: NegentropyBound = Object.freeze({ timestamp: 0, id: '' })

const bound = (item: Item): NegentropyBound => ({ timestamp: item[0], id: item[1] })
const cmp = (a: Item, b: NegentropyBound): number => compareBounds(bound(a), b)

/** An id as the kernel's fingerprint adds it: its 32 bytes, little-endian. */
function idValue(hexId: string): bigint {
  let v = 0n
  const bytes = Math.min(32, hexId.length >>> 1)
  for (let i = bytes - 1; i >= 0; i--) v = (v << 8n) | BigInt(parseInt(hexId.slice(i * 2, i * 2 + 2), 16) || 0)
  return v
}

/** The kernel's range fingerprint, from a range's id sum and count. */
export function negentropyFingerprint(sum: bigint, count: number): string {
  const buf = new Uint8Array(36)
  let v = ((sum % MOD) + MOD) % MOD
  if (count > 0) {
    for (let i = 0; i < 32; i++) {
      buf[i] = Number(v & 0xffn)
      v >>= 8n
    }
  }
  buf[32] = (count >>> 24) & 0xff
  buf[33] = (count >>> 16) & 0xff
  buf[34] = (count >>> 8) & 0xff
  buf[35] = count & 0xff
  return bytesToHex(sha256Sync(buf).subarray(0, 16))
}

const leafAggregate = (items: readonly Item[]): { count: number; sum: bigint } => ({
  count: items.length,
  sum: items.reduce((s, it) => (s + idValue(it[1])) % MOD, 0n),
})

export class NegentropyIndex {
  readonly #store: NegentropyIndexStore
  readonly #prefix: string

  /** The index under `prefix` (`<prefix>meta`, `<prefix><node>`). */
  constructor(store: NegentropyIndexStore, prefix: string) {
    this.#store = store
    this.#prefix = prefix
  }

  async #meta(): Promise<IndexMeta | null> {
    return this.#store.get<IndexMeta>(`${this.#prefix}meta`)
  }

  async #node(id: number): Promise<IndexNode> {
    const node = await this.#store.get<IndexNode>(`${this.#prefix}${id}`)
    if (node === null) throw new Error(`NEGENTROPY_INDEX_CORRUPT: node ${id} is missing`)
    return node
  }

  #write(id: number, node: IndexNode): void {
    this.#store.put(`${this.#prefix}${id}`, node)
  }

  /** Add an item; adding one already held changes nothing. */
  async insert(item: NegentropyItem): Promise<void> {
    const it: Item = [item.timestamp, item.id]
    let meta = await this.#meta()
    if (meta === null) {
      this.#write(0, { leaf: true, items: [it] })
      this.#store.put(`${this.#prefix}meta`, { root: 0, nextNode: 1 } satisfies IndexMeta)
      return
    }
    let nextNode = meta.nextNode
    const fresh = (): number => nextNode++

    // Descend to the leaf, remembering the path
    const path: { id: number; node: Extract<IndexNode, { leaf: false }>; slot: number }[] = []
    let id = meta.root
    let node = await this.#node(id)
    while (!node.leaf) {
      let slot = 0
      while (slot + 1 < node.children.length && cmp(node.children[slot + 1]!.min, bound(it)) <= 0) slot++
      path.push({ id, node, slot })
      id = node.children[slot]!.node
      node = await this.#node(id)
    }
    let at = 0
    while (at < node.items.length && cmp(node.items[at]!, bound(it)) < 0) at++
    if (at < node.items.length && cmp(node.items[at]!, bound(it)) === 0) return
    const items = [...node.items.slice(0, at), it, ...node.items.slice(at)]

    // Write the leaf, split if full, and carry the change up
    let pieces: { id: number; node: IndexNode; min: Item; count: number; sum: bigint }[]
    // A leaf's aggregate is summed only when it splits; otherwise its parent adds the one item
    const leafPiece = (pid: number, part: readonly Item[], split: boolean) => ({
      id: pid,
      node: { leaf: true, items: part } as IndexNode,
      min: part[0]!,
      ...(split ? leafAggregate(part) : { count: part.length, sum: 0n }),
    })
    if (items.length > MAX_FANOUT) {
      const half = items.length >>> 1
      pieces = [leafPiece(id, items.slice(0, half), true), leafPiece(fresh(), items.slice(half), true)]
    } else {
      pieces = [leafPiece(id, items, false)]
    }
    const add = idValue(it[1])
    for (let level = path.length - 1; level >= 0; level--) {
      for (const p of pieces) this.#write(p.id, p.node)
      const { id: pid, node: parent, slot } = path[level]!
      const children = [...parent.children]
      const old = children[slot]!
      // The child that held the insert: with one more item, or replaced by its split halves
      const replaced: ChildRef[] =
        pieces.length === 1
          ? [{ min: cmp(old.min, bound(it)) <= 0 ? old.min : it, node: old.node, count: old.count + 1, sum: (old.sum + add) % MOD }]
          : pieces.map(p => ({ min: p.min, node: p.id, count: p.count, sum: p.sum }))
      children.splice(slot, 1, ...replaced)
      // Above the leaf a node's aggregate is only read when the node splits or becomes the new root
      const piece = (nid: number, part: ChildRef[]) => ({
        id: nid,
        node: { leaf: false, children: part } as IndexNode,
        min: part[0]!.min,
        count: part.reduce((c, ch) => c + ch.count, 0),
        sum: part.reduce((s, ch) => (s + ch.sum) % MOD, 0n),
      })
      if (children.length > MAX_FANOUT) {
        const half = children.length >>> 1
        pieces = [piece(pid, children.slice(0, half)), piece(fresh(), children.slice(half))]
      } else {
        pieces = [piece(pid, children)]
      }
    }
    for (const p of pieces) this.#write(p.id, p.node)
    let root = meta.root
    if (pieces.length > 1) {
      root = fresh()
      this.#write(root, { leaf: false, children: pieces.map(p => ({ min: p.min, node: p.id, count: p.count, sum: p.sum })) })
    }
    meta = { root, nextNode }
    this.#store.put(`${this.#prefix}meta`, meta)
  }

  /** Count and id sum of the items before `b`. */
  async #before(b: NegentropyBound): Promise<{ count: number; sum: bigint }> {
    const meta = await this.#meta()
    if (meta === null) return { count: 0, sum: 0n }
    let count = 0
    let sum = 0n
    let node = await this.#node(meta.root)
    for (;;) {
      if (node.leaf) {
        for (const it of node.items) {
          if (cmp(it, b) >= 0) break
          count++
          sum += idValue(it[1])
        }
        return { count, sum: sum % MOD }
      }
      let into: ChildRef | null = null
      for (let i = 0; i < node.children.length; i++) {
        const ch = node.children[i]!
        if (cmp(ch.min, b) >= 0) break
        const next = node.children[i + 1]
        if (next !== undefined && cmp(next.min, b) <= 0) {
          count += ch.count
          sum += ch.sum
        } else {
          into = ch
          break
        }
      }
      if (into === null) return { count, sum: sum % MOD }
      node = await this.#node(into.node)
    }
  }

  /** The item at `rank` (0-based) in order, or `null` past the end. */
  async #at(rank: number): Promise<Item | null> {
    const meta = await this.#meta()
    if (meta === null) return null
    let node = await this.#node(meta.root)
    let r = rank
    for (;;) {
      if (node.leaf) return node.items[r] ?? null
      let into: ChildRef | null = null
      for (const ch of node.children) {
        if (r < ch.count) {
          into = ch
          break
        }
        r -= ch.count
      }
      if (into === null) return null
      node = await this.#node(into.node)
    }
  }

  /** The items of ranks `[start, end)`, in order. */
  async #slice(start: number, end: number): Promise<NegentropyItem[]> {
    const out: NegentropyItem[] = []
    const meta = await this.#meta()
    if (meta === null || end <= start) return out
    const walk = async (nodeId: number, offset: number): Promise<void> => {
      const node = await this.#node(nodeId)
      if (node.leaf) {
        for (let i = Math.max(0, start - offset); i < node.items.length && offset + i < end; i++) {
          const it = node.items[i]!
          out.push({ timestamp: it[0], id: it[1] })
        }
        return
      }
      let o = offset
      for (const ch of node.children) {
        if (o >= end) break
        if (o + ch.count > start) await walk(ch.node, o)
        o += ch.count
      }
    }
    await walk(meta.root, 0)
    return out
  }

  /** The number of items held. */
  async size(): Promise<number> {
    const meta = await this.#meta()
    if (meta === null) return 0
    const root = await this.#node(meta.root)
    return root.leaf ? root.items.length : root.children.reduce((c, ch) => c + ch.count, 0)
  }

  /** Answer one reconciliation message, as `NegentropyReconciler.reconcile` does over the same items. */
  async reconcile(
    incoming: NegentropyMessage,
    options?: { readonly idListThreshold?: number; readonly splitBuckets?: number },
  ): Promise<{ readonly nextMessage: NegentropyMessage | null; readonly haveIds: readonly string[]; readonly needIds: readonly string[] }> {
    const idListThreshold = options?.idListThreshold ?? 16
    const splitBuckets = options?.splitBuckets ?? 8
    const outRanges: NegentropyRange[] = []
    const haveIds: string[] = []
    const needIds: string[] = []
    const pushSkip = (upperBound: NegentropyBound) => {
      const last = outRanges[outRanges.length - 1]
      if (last?.mode === 'skip') outRanges[outRanges.length - 1] = { upperBound, mode: 'skip' }
      else outRanges.push({ upperBound, mode: 'skip' })
    }
    let prevBound: NegentropyBound = ZERO_BOUND
    let cursor = 0
    let cursorSum = 0n
    for (const range of incoming.ranges) {
      const upper = range.upperBound
      // Where the range starts: from the previous bound on the first range, else where the last one ended
      let start = cursor
      let startSum = cursorSum
      if (cursor === 0 || compareBounds(prevBound, ZERO_BOUND) === 0) {
        const lo = await this.#before(prevBound)
        if (lo.count >= cursor) {
          start = lo.count
          startSum = lo.sum
        }
      }
      const hi = await this.#before(upper)
      const end = Math.max(start, hi.count)
      const endSum = hi.count >= start ? hi.sum : startSum
      cursor = end
      cursorSum = endSum
      const sliceLen = end - start

      if (range.mode === 'skip') {
        pushSkip(upper)
      } else if (range.mode === 'fingerprint') {
        if (negentropyFingerprint(endSum - startSum, sliceLen) === range.fingerprint) {
          pushSkip(upper)
        } else if (sliceLen <= idListThreshold) {
          outRanges.push({ upperBound: upper, mode: 'idlist', ids: await this.#slice(start, end) })
        } else {
          const buckets = Math.min(splitBuckets, sliceLen)
          const step = Math.ceil(sliceLen / buckets)
          let subSum = startSum
          for (let i = 0; i < sliceLen; i += step) {
            const subStart = start + i
            const subEnd = Math.min(end, subStart + step)
            const nextItem = subEnd < end ? await this.#at(subEnd) : null
            const subUpper = nextItem ? bound(nextItem) : upper
            if (subEnd - subStart <= idListThreshold) {
              outRanges.push({ upperBound: subUpper, mode: 'idlist', ids: await this.#slice(subStart, subEnd) })
              subSum = nextItem ? (await this.#before(subUpper)).sum : endSum
            } else {
              const nextSum = nextItem ? (await this.#before(subUpper)).sum : endSum
              outRanges.push({ upperBound: subUpper, mode: 'fingerprint', fingerprint: negentropyFingerprint(nextSum - subSum, subEnd - subStart) })
              subSum = nextSum
            }
          }
        }
      } else if (range.mode === 'idlist') {
        const remoteIds = range.ids ?? []
        const remote = new Set(remoteIds.map(r => r.id))
        const local = new Set<string>()
        for (const it of await this.#slice(start, end)) {
          local.add(it.id)
          if (!remote.has(it.id)) haveIds.push(it.id)
        }
        for (const r of remoteIds) if (!local.has(r.id)) needIds.push(r.id)
        pushSkip(upper)
      }
      prevBound = upper
    }
    const allSkipped = outRanges.every(r => r.mode === 'skip')
    return { nextMessage: allSkipped ? null : { v: 1, ranges: outRanges }, haveIds, needIds }
  }
}

