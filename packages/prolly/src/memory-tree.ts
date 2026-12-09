/**
 * A prolly tree held in memory, mutated synchronously in O(changed) hashing.
 *
 * `ProllyMemoryTree.root` is always the root `buildProllyTree` / `prollyTreeRoot` give for the
 * same entries (prolly trees are history independent). A mutation re-chunks only the chunks its
 * changes touch, at each level, and reuses every other chunk's node: a chunk whose items are
 * unchanged and contiguous ends where it ended before, because a boundary depends only on the item
 * key and the count since the chunk started. Hashing is O(changes x chunk size x height); copying
 * the item arrays is O(entries) pointer moves. Trees are immutable: `mutate` returns a new tree.
 *
 * A deterministic rule that must check an entry set against a signed root keeps the previous
 * tree and applies only what changed (a delegation view import), where `prollyTreeRoot` would hash
 * every entry again.
 */
import { compareBytes, copyBytes, equalBytes } from '@chronolog/canonical'
import {
  computeCasHashPure,
  EMPTY_TREE_MERKLE_HASH,
  encodeProllyBranchNode,
  encodeProllyLeafNode,
  encodeProllyRootHeader,
  isProllyBoundary,
  prollyValueLinks,
  toStorageKey,
  validateChunkerConfig,
  validateDomain,
} from './chunker.js'
import type { ProllyBranchChild, ProllyChunkerConfig, ProllyKeyMode, ProllyLeafEntry } from './chunker.js'
import type { ProllyEntry, ProllyMutation, ProllyTreeOptions } from './tree.js'

/** One level of chunks: the items it chunks, where each chunk starts, its node, and whether a boundary (not the end of the items) closed it. */
interface MemoryLevel<T> {
  readonly items: readonly T[]
  readonly starts: readonly number[]
  readonly nodes: readonly ProllyBranchChild[]
  readonly natural: readonly boolean[]
}

type AnyLevel = MemoryLevel<ProllyLeafEntry> | MemoryLevel<ProllyBranchChild>

const NO_ORIGIN = -1

function chunkLevel<T>(
  items: readonly T[],
  /** For each item, the index of the identical item in `old.items`, or -1 if it is new or changed. */
  origin: Int32Array | null,
  old: MemoryLevel<T> | null,
  level: number,
  chunker: ProllyChunkerConfig,
  keyOf: (item: T) => Uint8Array,
  nodeOf: (group: readonly T[]) => ProllyBranchChild,
): { readonly level: MemoryLevel<T>; readonly nodeOrigin: Int32Array } {
  const starts: number[] = []
  const nodes: ProllyBranchChild[] = []
  const natural: boolean[] = []
  const origins: number[] = []
  const n = items.length
  let j = 0
  let c = 0
  while (j < n) {
    const o = origin === null ? NO_ORIGIN : origin[j]!
    if (o !== NO_ORIGIN && old !== null) {
      while (c < old.starts.length && old.starts[c]! < o) c += 1
      if (c < old.starts.length && old.starts[c] === o) {
        const len = (c + 1 < old.starts.length ? old.starts[c + 1]! : old.items.length) - o
        // A chunk the end of the items closed is reused only where it still ends them
        let same = j + len <= n && (old.natural[c]! || j + len === n)
        for (let k = 1; same && k < len; k++) same = origin![j + k] === o + k
        if (same) {
          starts.push(j)
          nodes.push(old.nodes[c]!)
          natural.push(old.natural[c]!)
          origins.push(c)
          j += len
          continue
        }
      }
    }
    // Chunk afresh from `j`, exactly as `chunkItems` does
    let k = j
    let closed = false
    for (;;) {
      const size = k - j + 1
      if (size >= chunker.maxSize || (size >= chunker.minSize && isProllyBoundary(keyOf(items[k]!), level, chunker))) {
        closed = true
        break
      }
      if (k === n - 1) break
      k += 1
    }
    starts.push(j)
    nodes.push(nodeOf(items.slice(j, k + 1)))
    natural.push(closed)
    origins.push(NO_ORIGIN)
    j = k + 1
  }
  return { level: { items, starts, nodes, natural }, nodeOrigin: Int32Array.from(origins) }
}

const leafNode = (group: readonly ProllyLeafEntry[]): ProllyBranchChild => {
  const { bytes, links, merkleHash } = encodeProllyLeafNode(group)
  return { maxKey: copyBytes(group[group.length - 1]!.storageKey), casHash: computeCasHashPure(bytes, links), merkleHash, count: group.length }
}

const branchNode = (level: number) => (group: readonly ProllyBranchChild[]): ProllyBranchChild => {
  const { bytes, links, merkleHash, count } = encodeProllyBranchNode(level, group)
  return { maxKey: copyBytes(group[group.length - 1]!.maxKey), casHash: computeCasHashPure(bytes, links), merkleHash, count }
}

export class ProllyMemoryTree {
  readonly keyMode: ProllyKeyMode
  readonly domain: string
  readonly chunker: ProllyChunkerConfig
  /** The root hash `buildProllyTree` gives for these entries. */
  readonly root: string
  readonly #levels: readonly AnyLevel[]

  private constructor(keyMode: ProllyKeyMode, domain: string, chunker: ProllyChunkerConfig, levels: readonly AnyLevel[]) {
    this.keyMode = keyMode
    this.domain = domain
    this.chunker = chunker
    this.#levels = levels
    const top = levels.length === 0 ? null : levels[levels.length - 1]!.nodes[0]!
    const { bytes, links } = encodeProllyRootHeader(top === null
      ? { keyMode, domain, chunker, count: 0, height: 0, merkleRoot: copyBytes(EMPTY_TREE_MERKLE_HASH), nodeCasHash: '' }
      : { keyMode, domain, chunker, count: top.count, height: levels.length - 1, merkleRoot: top.merkleHash, nodeCasHash: top.casHash })
    this.root = computeCasHashPure(bytes, links)
  }

  /** A tree of `entries` (duplicate keys: the last wins). */
  static build(entries: Iterable<ProllyEntry>, options: Omit<ProllyTreeOptions, 'partition'> = {}): ProllyMemoryTree {
    const empty = new ProllyMemoryTree(options.keyMode ?? 'hash-keyed', validateDomain(options.domain), validateChunkerConfig(options.chunker), [])
    return empty.mutate([...entries].map(e => ({ type: 'set' as const, key: e.key, value: e.value })))
  }

  /** How many entries the tree holds. */
  get size(): number {
    return this.#levels.length === 0 ? 0 : this.#levels[0]!.items.length
  }

  /** The tree with `mutations` applied (in order: the last for a key wins). */
  mutate(mutations: readonly ProllyMutation[]): ProllyMemoryTree {
    if (mutations.length === 0) return this
    const byKey = new Map<string, { readonly storageKey: Uint8Array; readonly valueHash: string | null }>()
    for (const m of mutations) {
      const storageKey = toStorageKey(m.key, this.keyMode, this.domain)
      byKey.set(String.fromCharCode(...storageKey), { storageKey, valueHash: m.type === 'set' ? computeCasHashPure(m.value, prollyValueLinks(m.value)) : null })
    }
    const edits = [...byKey.values()].sort((a, b) => compareBytes(a.storageKey, b.storageKey))
    const old = (this.#levels[0] ?? null) as MemoryLevel<ProllyLeafEntry> | null
    const before = old?.items ?? []
    // Merge the sorted edits into the sorted entries, noting where each kept entry came from
    const items: ProllyLeafEntry[] = []
    const origin: number[] = []
    let i = 0
    for (const edit of edits) {
      while (i < before.length && compareBytes(before[i]!.storageKey, edit.storageKey) < 0) {
        items.push(before[i]!)
        origin.push(i)
        i += 1
      }
      const existing = i < before.length && equalBytes(before[i]!.storageKey, edit.storageKey) ? before[i]! : null
      if (existing !== null && edit.valueHash === existing.valueHash) {
        items.push(existing)
        origin.push(i)
      } else if (edit.valueHash !== null) {
        items.push({ storageKey: edit.storageKey, valueHash: edit.valueHash })
        origin.push(NO_ORIGIN)
      }
      if (existing !== null) i += 1
    }
    for (; i < before.length; i++) {
      items.push(before[i]!)
      origin.push(i)
    }
    if (items.length === 0) return new ProllyMemoryTree(this.keyMode, this.domain, this.chunker, [])

    const levels: AnyLevel[] = []
    let built: { readonly level: AnyLevel; readonly nodeOrigin: Int32Array } = chunkLevel(items, Int32Array.from(origin), old, 0, this.chunker, e => e.storageKey, leafNode)
    levels.push(built.level)
    let height = 0
    while (built.level.nodes.length > 1) {
      height += 1
      const below = built
      const previous = (this.#levels[height] ?? null) as MemoryLevel<ProllyBranchChild> | null
      built = chunkLevel<ProllyBranchChild>(below.level.nodes, below.nodeOrigin, previous, height, this.chunker, n => n.maxKey, branchNode(height))
      levels.push(built.level)
    }
    return new ProllyMemoryTree(this.keyMode, this.domain, this.chunker, levels)
  }
}
