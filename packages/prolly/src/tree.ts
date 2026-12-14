import {
  bytesToHex,
  compareBytes,
  copyBytes,
  equalBytes,
} from '@chronolog/canonical'
import type { CasPartition, ContentAddressedStore } from '@chronolog/records'
import { ProllyMissingNodeError } from './errors.js'
import {
  chunkItems,
  computeCasHashPure,
  decodeProllyNodeCached,
  EMPTY_TREE_MERKLE_HASH,
  encodeProllyBranchNode,
  encodeProllyLeafNode,
  encodeProllyRootHeader,
  isHex32,
  isProllyBoundary,
  prollyValueLinks,
  toStorageKey,
  validateChunkerConfig,
  validateDomain,
} from './chunker.js'
import type {
  ProllyBranchChild,
  ProllyBranchNode,
  ProllyChunkerConfig,
  ProllyKeyMode,
  ProllyLeafEntry,
  ProllyLeafNode,
  ProllyRootHeader,
} from './chunker.js'

export interface ProllyTreeOptions {
  /** Keying mode: `'hash-keyed'` (default, hides keys in absence proofs) or `'order-keyed'` (supports range queries). */
  readonly keyMode?: ProllyKeyMode
  /** Optional domain separator for `'hash-keyed'` mode (default: `''`). */
  readonly domain?: string
  /** Optional content-defined chunking parameters. */
  readonly chunker?: Partial<ProllyChunkerConfig>
  /** CAS partition for stored nodes and value blobs (default: `'public'`). */
  readonly partition?: CasPartition
}

export interface ProllyEntry {
  /** Unhashed key bytes (canonical CBOR bytes or arbitrary key bytes). */
  readonly key: Uint8Array
  /** Value bytes (stored separately as a CAS object for selective disclosure). */
  readonly value: Uint8Array
}

export type ProllyMutation =
  | { readonly type: 'set'; readonly key: Uint8Array; readonly value: Uint8Array }
  | { readonly type: 'delete'; readonly key: Uint8Array }

export interface ProllyReadOptions {
  readonly partition?: CasPartition | 'any'
}

export interface ProllyWriteOptions {
  readonly partition?: CasPartition
}

export interface ProllyRangeOptions {
  /** Lower key bound (inclusive by default; only valid for `'order-keyed'` trees). */
  readonly start?: Uint8Array
  /** Upper key bound (exclusive by default; only valid for `'order-keyed'` trees). */
  readonly end?: Uint8Array
  /** Whether `start` is inclusive (default: `true`). */
  readonly startInclusive?: boolean
  /** Whether `end` is inclusive (default: `false`). */
  readonly endInclusive?: boolean
  /** Optional maximum number of entries to return. */
  readonly limit?: number
  readonly partition?: CasPartition | 'any'
}

export interface ProllyRangeEntry {
  /** Storage key (original key in `'order-keyed'` mode, 32-byte key hash in `'hash-keyed'` mode). */
  readonly key: Uint8Array
  /** CAS hash of the value blob. */
  readonly valueHash: string
  /** Value bytes loaded from CAS. */
  readonly value: Uint8Array
}

export interface ProllyDiffHashEntry {
  readonly key: Uint8Array
  readonly valueHash: string
}

export interface ProllyDiffChangedHashEntry {
  readonly key: Uint8Array
  readonly oldValueHash: string
  readonly newValueHash: string
}

export interface ProllyHashDiff {
  readonly added: readonly ProllyDiffHashEntry[]
  readonly removed: readonly ProllyDiffHashEntry[]
  readonly changed: readonly ProllyDiffChangedHashEntry[]
}

export interface ProllyDiffAddedOrRemoved {
  readonly key: Uint8Array
  readonly valueHash: string
  readonly value: Uint8Array
}

export interface ProllyDiffChanged {
  readonly key: Uint8Array
  readonly oldValueHash: string
  readonly newValueHash: string
  readonly oldValue: Uint8Array
  readonly newValue: Uint8Array
}

export interface ProllyDiff {
  readonly added: readonly ProllyDiffAddedOrRemoved[]
  readonly removed: readonly ProllyDiffAddedOrRemoved[]
  readonly changed: readonly ProllyDiffChanged[]
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

function lowerBound<T>(items: readonly T[], getKey: (item: T) => Uint8Array, target: Uint8Array): number {
  let lo = 0
  let hi = items.length
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (compareBytes(getKey(items[mid]!), target) < 0) lo = mid + 1
    else hi = mid
  }
  return lo
}

async function putLeafNode(
  store: ContentAddressedStore,
  entries: readonly ProllyLeafEntry[],
  partition: CasPartition,
): Promise<ProllyBranchChild> {
  const { bytes, links, merkleHash } = encodeProllyLeafNode(entries)
  const casHash = await store.put(bytes, links, partition)
  return {
    maxKey: copyBytes(entries[entries.length - 1]!.storageKey),
    casHash,
    merkleHash,
    count: entries.length,
  }
}

async function putBranchNode(
  store: ContentAddressedStore,
  level: number,
  children: readonly ProllyBranchChild[],
  partition: CasPartition,
): Promise<ProllyBranchChild> {
  const { bytes, links, merkleHash, count } = encodeProllyBranchNode(level, children)
  const casHash = await store.put(bytes, links, partition)
  return {
    maxKey: copyBytes(children[children.length - 1]!.maxKey),
    casHash,
    merkleHash,
    count,
  }
}

async function putRootHeader(
  store: ContentAddressedStore,
  header: ProllyRootHeader,
  partition: CasPartition,
): Promise<string> {
  const { bytes, links } = encodeProllyRootHeader(header)
  return store.put(bytes, links, partition)
}

async function loadLeafOrBranch(
  store: ContentAddressedStore,
  hash: string,
  partition: CasPartition | 'any',
): Promise<ProllyLeafNode | ProllyBranchNode> {
  const casNode = await store.get(hash, partition)
  if (casNode === null) throw new ProllyMissingNodeError(hash, 'node')
  const decoded = decodeProllyNodeCached(store, hash, casNode.bytes)
  if (decoded.kind === 'root') throw new Error(`PROLLY_UNEXPECTED_ROOT_NODE: ${hash}`)
  return decoded
}

async function buildUpperLevels(
  store: ContentAddressedStore,
  startLevel: number,
  initialNodes: readonly ProllyBranchChild[],
  chunker: ProllyChunkerConfig,
  partition: CasPartition,
): Promise<{ readonly top: ProllyBranchChild; readonly height: number }> {
  let current = initialNodes
  let level = startLevel
  while (current.length > 1) {
    const groups = chunkItems(current, n => n.maxKey, level, chunker)
    const next: ProllyBranchChild[] = new Array<ProllyBranchChild>(groups.length)
    for (let i = 0; i < groups.length; i++) {
      next[i] = await putBranchNode(store, level, groups[i]!, partition)
    }
    current = next
    level += 1
  }
  return { top: current[0]!, height: level - 1 }
}

async function buildFromSortedEntries(
  store: ContentAddressedStore,
  sortedEntries: readonly ProllyLeafEntry[],
  keyMode: ProllyKeyMode,
  domain: string,
  chunker: ProllyChunkerConfig,
  partition: CasPartition,
): Promise<string> {
  if (sortedEntries.length === 0) {
    return putRootHeader(
      store,
      {
        keyMode,
        domain,
        chunker,
        count: 0,
        height: 0,
        merkleRoot: copyBytes(EMPTY_TREE_MERKLE_HASH),
        nodeCasHash: '',
      },
      partition,
    )
  }
  const leafGroups = chunkItems(sortedEntries, e => e.storageKey, 0, chunker)
  const leaves: ProllyBranchChild[] = new Array<ProllyBranchChild>(leafGroups.length)
  for (let i = 0; i < leafGroups.length; i++) {
    leaves[i] = await putLeafNode(store, leafGroups[i]!, partition)
  }
  const { top, height } = await buildUpperLevels(store, 1, leaves, chunker, partition)
  return putRootHeader(
    store,
    {
      keyMode,
      domain,
      chunker,
      count: top.count,
      height,
      merkleRoot: top.merkleHash,
      nodeCasHash: top.casHash,
    },
    partition,
  )
}

// ---------------------------------------------------------------------------
// Public Tree API
// ---------------------------------------------------------------------------

/** Read and validate the root header metadata for a Prolly tree root hash. */
export async function getProllyRootInfo(
  store: ContentAddressedStore,
  root: string,
  options: ProllyReadOptions = {},
): Promise<ProllyRootHeader> {
  if (!isHex32(root)) throw new Error(`PROLLY_ROOT_HASH_INVALID: ${root}`)
  const casNode = await store.get(root, options.partition ?? 'any')
  if (casNode === null) throw new ProllyMissingNodeError(root, 'node')
  const decoded = decodeProllyNodeCached(store, root, casNode.bytes)
  if (decoded.kind !== 'root') throw new Error(`PROLLY_ROOT_INVALID: ${root}`)
  return {
    keyMode: decoded.keyMode,
    domain: decoded.domain,
    chunker: decoded.chunker,
    count: decoded.count,
    height: decoded.height,
    merkleRoot: decoded.merkleRoot,
    nodeCasHash: decoded.nodeCasHash,
  }
}

/** Create and persist an empty canonical Prolly tree in CAS. */
export async function createEmptyProllyTree(
  store: ContentAddressedStore,
  options: ProllyTreeOptions = {},
): Promise<string> {
  const keyMode: ProllyKeyMode = options.keyMode ?? 'hash-keyed'
  const domain = validateDomain(options.domain)
  const chunker = validateChunkerConfig(options.chunker)
  const partition: CasPartition = options.partition ?? 'public'
  return buildFromSortedEntries(store, [], keyMode, domain, chunker, partition)
}

/**
 * Build a canonical, history- and order-independent Prolly tree from an iterable of `(key, value)` pairs.
 * Duplicate keys resolve last-write-wins.
 */
export async function buildProllyTree(
  store: ContentAddressedStore,
  entries: Iterable<ProllyEntry>,
  options: ProllyTreeOptions = {},
): Promise<string> {
  const keyMode: ProllyKeyMode = options.keyMode ?? 'hash-keyed'
  const domain = validateDomain(options.domain)
  const chunker = validateChunkerConfig(options.chunker)
  const partition: CasPartition = options.partition ?? 'public'

  const deduped = new Map<string, { readonly storageKey: Uint8Array; readonly value: Uint8Array }>()
  for (const entry of entries) {
    const storageKey = toStorageKey(entry.key, keyMode, domain)
    deduped.set(bytesToHex(storageKey), { storageKey, value: entry.value })
  }

  const sortedRaw = [...deduped.values()].sort((a, b) => compareBytes(a.storageKey, b.storageKey))
  const sortedEntries: ProllyLeafEntry[] = new Array<ProllyLeafEntry>(sortedRaw.length)
  for (let i = 0; i < sortedRaw.length; i++) {
    const item = sortedRaw[i]!
    const valueHash = await store.put(item.value, prollyValueLinks(item.value), partition)
    sortedEntries[i] = { storageKey: item.storageKey, valueHash }
  }

  return buildFromSortedEntries(store, sortedEntries, keyMode, domain, chunker, partition)
}

/**
 * The root `buildProllyTree` would return for `entries`, computed in memory without a store
 * (synchronously, so a deterministic rule can check that a small, fully disclosed entry set is the
 * view a signed root commits to). Duplicate keys resolve last-write-wins, as there.
 */
export function prollyTreeRoot(entries: Iterable<ProllyEntry>, options: Omit<ProllyTreeOptions, 'partition'> = {}): string {
  const keyMode: ProllyKeyMode = options.keyMode ?? 'hash-keyed'
  const domain = validateDomain(options.domain)
  const chunker = validateChunkerConfig(options.chunker)
  const deduped = new Map<string, ProllyLeafEntry>()
  for (const entry of entries) {
    const storageKey = toStorageKey(entry.key, keyMode, domain)
    deduped.set(bytesToHex(storageKey), { storageKey, valueHash: computeCasHashPure(entry.value, prollyValueLinks(entry.value)) })
  }
  const sorted = [...deduped.values()].sort((a, b) => compareBytes(a.storageKey, b.storageKey))
  const root = (header: Omit<ProllyRootHeader, 'keyMode' | 'domain' | 'chunker'>): string => {
    const { bytes, links } = encodeProllyRootHeader({ keyMode, domain, chunker, ...header })
    return computeCasHashPure(bytes, links)
  }
  if (sorted.length === 0) return root({ count: 0, height: 0, merkleRoot: copyBytes(EMPTY_TREE_MERKLE_HASH), nodeCasHash: '' })
  let level: ProllyBranchChild[] = chunkItems(sorted, e => e.storageKey, 0, chunker).map(group => {
    const { bytes, links, merkleHash } = encodeProllyLeafNode(group)
    return { maxKey: copyBytes(group[group.length - 1]!.storageKey), casHash: computeCasHashPure(bytes, links), merkleHash, count: group.length }
  })
  let height = 0
  while (level.length > 1) {
    height += 1
    const at = height
    level = chunkItems(level, n => n.maxKey, at, chunker).map(group => {
      const { bytes, links, merkleHash, count } = encodeProllyBranchNode(at, group)
      return { maxKey: copyBytes(group[group.length - 1]!.maxKey), casHash: computeCasHashPure(bytes, links), merkleHash, count }
    })
  }
  const top = level[0]!
  return root({ count: top.count, height, merkleRoot: top.merkleHash, nodeCasHash: top.casHash })
}

/** Look up the value CAS hash for `key` in O(log N) CAS reads, or `null` if absent. */
export async function getProllyValueHash(
  store: ContentAddressedStore,
  root: string,
  key: Uint8Array,
  options: ProllyReadOptions = {},
): Promise<string | null> {
  const partition = options.partition ?? 'any'
  const header = await getProllyRootInfo(store, root, { partition })
  if (header.count === 0) return null
  const targetStorageKey = toStorageKey(key, header.keyMode, header.domain)
  let currentHash = header.nodeCasHash
  let expectedLevel = header.height

  while (expectedLevel > 0) {
    const node = await loadLeafOrBranch(store, currentHash, partition)
    if (node.kind !== 'branch' || node.level !== expectedLevel) {
      throw new Error(`PROLLY_CORRUPT_LEVEL: expected branch at ${expectedLevel}`)
    }
    const idx = lowerBound(node.children, c => c.maxKey, targetStorageKey)
    if (idx === node.children.length) return null
    currentHash = node.children[idx]!.casHash
    expectedLevel -= 1
  }

  const leaf = await loadLeafOrBranch(store, currentHash, partition)
  if (leaf.kind !== 'leaf') throw new Error('PROLLY_CORRUPT_LEVEL: expected leaf at 0')
  const pos = lowerBound(leaf.entries, e => e.storageKey, targetStorageKey)
  if (pos < leaf.entries.length && equalBytes(leaf.entries[pos]!.storageKey, targetStorageKey)) {
    return leaf.entries[pos]!.valueHash
  }
  return null
}

/** Look up `key` in O(log N) CAS reads, returning its value bytes or `null` if absent. */
export async function getProllyEntry(
  store: ContentAddressedStore,
  root: string,
  key: Uint8Array,
  options: ProllyReadOptions = {},
): Promise<Uint8Array | null> {
  const partition = options.partition ?? 'any'
  const valueHash = await getProllyValueHash(store, root, key, { partition })
  if (valueHash === null) return null
  const valueNode = await store.get(valueHash, partition)
  if (valueNode === null) throw new ProllyMissingNodeError(valueHash, 'value')
  return copyBytes(valueNode.bytes)
}

/** Return `true` iff `key` is present in the Prolly tree. */
export async function hasProllyEntry(
  store: ContentAddressedStore,
  root: string,
  key: Uint8Array,
  options: ProllyReadOptions = {},
): Promise<boolean> {
  return (await getProllyValueHash(store, root, key, options)) !== null
}

/** Insert or update a single `(key, value)` entry, returning the new canonical root hash. */
export async function setProllyEntry(
  store: ContentAddressedStore,
  root: string,
  key: Uint8Array,
  value: Uint8Array,
  options: ProllyWriteOptions = {},
): Promise<string> {
  return mutateProllyTree(store, root, [{ type: 'set', key, value }], options)
}

/** Delete a single `key` (no-op if absent), returning the new canonical root hash. */
export async function deleteProllyEntry(
  store: ContentAddressedStore,
  root: string,
  key: Uint8Array,
  options: ProllyWriteOptions = {},
): Promise<string> {
  return mutateProllyTree(store, root, [{ type: 'delete', key }], options)
}

// ---------------------------------------------------------------------------
// Incremental, history-independent batch mutation (O(k log N))
// ---------------------------------------------------------------------------

interface LevelCursorFrame {
  readonly node: ProllyBranchNode
  index: number
}

class OldLevelCursor {
  readonly #store: ContentAddressedStore
  readonly #header: ProllyRootHeader
  readonly #targetLevel: number
  readonly #partition: CasPartition | 'any'
  #stack: LevelCursorFrame[] = []
  #currentNode: ProllyLeafNode | ProllyBranchNode | null = null

  constructor(
    store: ContentAddressedStore,
    header: ProllyRootHeader,
    targetLevel: number,
    partition: CasPartition | 'any',
  ) {
    this.#store = store
    this.#header = header
    this.#targetLevel = targetLevel
    this.#partition = partition
  }

  get currentNode(): ProllyLeafNode | ProllyBranchNode {
    if (this.#currentNode === null) throw new Error('PROLLY_CURSOR_UNPOSITIONED')
    return this.#currentNode
  }

  maxKeyOfCurrent(): Uint8Array {
    const node = this.currentNode
    if (node.kind === 'leaf') return node.entries[node.entries.length - 1]!.storageKey
    return node.children[node.children.length - 1]!.maxKey
  }

  isAtLastChunk(): boolean {
    for (const frame of this.#stack) {
      if (frame.index !== frame.node.children.length - 1) return false
    }
    return true
  }

  async seekToKey(key: Uint8Array): Promise<void> {
    this.#stack = []
    let currentHash = this.#header.nodeCasHash
    let level = this.#header.height

    while (level > this.#targetLevel) {
      const node = await loadLeafOrBranch(this.#store, currentHash, this.#partition)
      if (node.kind !== 'branch' || node.level !== level) {
        throw new Error(`PROLLY_CORRUPT_LEVEL: expected branch at ${level}`)
      }
      let idx = lowerBound(node.children, c => c.maxKey, key)
      if (idx === node.children.length) idx = node.children.length - 1
      this.#stack.push({ node, index: idx })
      currentHash = node.children[idx]!.casHash
      level -= 1
    }

    const target = await loadLeafOrBranch(this.#store, currentHash, this.#partition)
    if (this.#targetLevel === 0) {
      if (target.kind !== 'leaf') throw new Error('PROLLY_CORRUPT_LEVEL: expected leaf')
    } else if (target.kind !== 'branch' || target.level !== this.#targetLevel) {
      throw new Error(`PROLLY_CORRUPT_LEVEL: expected branch at ${this.#targetLevel}`)
    }
    this.#currentNode = target
  }

  async advanceNext(): Promise<boolean> {
    let popTo = this.#stack.length - 1
    while (popTo >= 0 && this.#stack[popTo]!.index + 1 >= this.#stack[popTo]!.node.children.length) {
      popTo -= 1
    }
    if (popTo < 0) {
      this.#currentNode = null
      return false
    }
    this.#stack.length = popTo + 1
    const frame = this.#stack[popTo]!
    frame.index += 1
    let currentHash = frame.node.children[frame.index]!.casHash
    let level = frame.node.level - 1

    while (level > this.#targetLevel) {
      const node = await loadLeafOrBranch(this.#store, currentHash, this.#partition)
      if (node.kind !== 'branch' || node.level !== level) {
        throw new Error(`PROLLY_CORRUPT_LEVEL: expected branch at ${level}`)
      }
      this.#stack.push({ node, index: 0 })
      currentHash = node.children[0]!.casHash
      level -= 1
    }

    const target = await loadLeafOrBranch(this.#store, currentHash, this.#partition)
    this.#currentNode = target
    return true
  }
}

interface PointEdit {
  readonly storageKey: Uint8Array
  /** New value CAS hash, or `null` for deletion. */
  readonly valueHash: string | null
}

interface SpanReplacement {
  readonly oldStartMaxKey: Uint8Array
  readonly oldEndMaxKey: Uint8Array
  readonly replacement: readonly ProllyBranchChild[]
}

/**
 * Incrementally apply a batch of `set` and `delete` mutations to an existing Prolly tree.
 * Re-chunks only touched subtrees and synchronizes boundaries in O(k log N), producing a root
 * **bit-identical** to rebuilding the final entry set from scratch in any order.
 */
export async function mutateProllyTree(
  store: ContentAddressedStore,
  root: string,
  mutations: readonly ProllyMutation[],
  options: ProllyWriteOptions = {},
): Promise<string> {
  if (mutations.length === 0) return root
  const writePartition: CasPartition = options.partition ?? 'public'
  const header = await getProllyRootInfo(store, root, { partition: writePartition })

  const deduped = new Map<string, { readonly storageKey: Uint8Array; readonly value: Uint8Array | null }>()
  for (const mutation of mutations) {
    const storageKey = toStorageKey(mutation.key, header.keyMode, header.domain)
    deduped.set(bytesToHex(storageKey), {
      storageKey,
      value: mutation.type === 'set' ? mutation.value : null,
    })
  }

  const sortedRaw = [...deduped.values()].sort((a, b) => compareBytes(a.storageKey, b.storageKey))
  const edits: PointEdit[] = new Array<PointEdit>(sortedRaw.length)
  for (let i = 0; i < sortedRaw.length; i++) {
    const item = sortedRaw[i]!
    const valueHash = item.value === null ? null : await store.put(item.value, prollyValueLinks(item.value), writePartition)
    edits[i] = { storageKey: item.storageKey, valueHash }
  }

  if (header.count === 0) {
    const initial: ProllyLeafEntry[] = []
    for (const edit of edits) {
      if (edit.valueHash !== null) {
        initial.push({ storageKey: edit.storageKey, valueHash: edit.valueHash })
      }
    }
    return buildFromSortedEntries(
      store,
      initial,
      header.keyMode,
      header.domain,
      header.chunker,
      writePartition,
    )
  }

  // Step 1: Level 0 incremental leaf splicing
  const leafCursor = new OldLevelCursor(store, header, 0, writePartition)
  let spans: SpanReplacement[] = []
  let eIdx = 0

  while (eIdx < edits.length) {
    await leafCursor.seekToKey(edits[eIdx]!.storageKey)
    const oldStartMaxKey = copyBytes(leafCursor.maxKeyOfCurrent())
    let oldEndMaxKey: Uint8Array
    let buf: ProllyLeafEntry[] = []
    const emitted: ProllyBranchChild[] = []

    const pushLeafEntry = async (entry: ProllyLeafEntry): Promise<void> => {
      buf.push(entry)
      if (
        buf.length >= header.chunker.maxSize ||
        (buf.length >= header.chunker.minSize &&
          isProllyBoundary(entry.storageKey, 0, header.chunker))
      ) {
        emitted.push(await putLeafNode(store, buf, writePartition))
        buf = []
      }
    }

    for (;;) {
      const leaf = leafCursor.currentNode
      if (leaf.kind !== 'leaf') throw new Error('PROLLY_CORRUPT_LEVEL: expected leaf')
      oldEndMaxKey = copyBytes(leaf.entries[leaf.entries.length - 1]!.storageKey)
      const isLast = leafCursor.isAtLastChunk()

      let lIdx = 0
      while (lIdx < leaf.entries.length || (eIdx < edits.length && (isLast || compareBytes(edits[eIdx]!.storageKey, oldEndMaxKey) <= 0))) {
        const hasLeaf = lIdx < leaf.entries.length
        const hasEdit = eIdx < edits.length && (isLast || compareBytes(edits[eIdx]!.storageKey, oldEndMaxKey) <= 0)

        if (hasLeaf && hasEdit) {
          const cmp = compareBytes(leaf.entries[lIdx]!.storageKey, edits[eIdx]!.storageKey)
          if (cmp < 0) {
            await pushLeafEntry(leaf.entries[lIdx]!)
            lIdx += 1
          } else if (cmp > 0) {
            const edit = edits[eIdx]!
            if (edit.valueHash !== null) {
              await pushLeafEntry({ storageKey: edit.storageKey, valueHash: edit.valueHash })
            }
            eIdx += 1
          } else {
            const edit = edits[eIdx]!
            if (edit.valueHash !== null) {
              await pushLeafEntry({ storageKey: edit.storageKey, valueHash: edit.valueHash })
            }
            lIdx += 1
            eIdx += 1
          }
        } else if (hasLeaf) {
          await pushLeafEntry(leaf.entries[lIdx]!)
          lIdx += 1
        } else {
          const edit = edits[eIdx]!
          if (edit.valueHash !== null) {
            await pushLeafEntry({ storageKey: edit.storageKey, valueHash: edit.valueHash })
          }
          eIdx += 1
        }
      }

      if (isLast) {
        if (buf.length > 0) {
          emitted.push(await putLeafNode(store, buf, writePartition))
          buf = []
        }
        break
      }
      if (buf.length === 0) break
      const advanced = await leafCursor.advanceNext()
      if (!advanced) {
        if (buf.length > 0) {
          emitted.push(await putLeafNode(store, buf, writePartition))
          buf = []
        }
        break
      }
    }

    spans.push({ oldStartMaxKey, oldEndMaxKey, replacement: emitted })
  }

  // Step 2: Propagate span replacements up through levels 1..header.height
  for (let level = 1; level <= header.height; level++) {
    const branchCursor = new OldLevelCursor(store, header, level, writePartition)
    const nextSpans: SpanReplacement[] = []
    let sIdx = 0

    while (sIdx < spans.length) {
      await branchCursor.seekToKey(spans[sIdx]!.oldStartMaxKey)
      const oldStartMaxKey = copyBytes(branchCursor.maxKeyOfCurrent())
      let oldEndMaxKey: Uint8Array
      let buf: ProllyBranchChild[] = []
      const emitted: ProllyBranchChild[] = []

      const pushBranchChild = async (child: ProllyBranchChild): Promise<void> => {
        buf.push(child)
        if (
          buf.length >= header.chunker.maxSize ||
          (buf.length >= header.chunker.minSize &&
            isProllyBoundary(child.maxKey, level, header.chunker))
        ) {
          emitted.push(await putBranchNode(store, level, buf, writePartition))
          buf = []
        }
      }

      for (;;) {
        const branch = branchCursor.currentNode
        if (branch.kind !== 'branch' || branch.level !== level) {
          throw new Error(`PROLLY_CORRUPT_LEVEL: expected branch at ${level}`)
        }
        oldEndMaxKey = copyBytes(branch.children[branch.children.length - 1]!.maxKey)
        const isLast = branchCursor.isAtLastChunk()

        for (const child of branch.children) {
          if (
            sIdx < spans.length &&
            compareBytes(child.maxKey, spans[sIdx]!.oldStartMaxKey) >= 0 &&
            compareBytes(child.maxKey, spans[sIdx]!.oldEndMaxKey) <= 0
          ) {
            if (equalBytes(child.maxKey, spans[sIdx]!.oldStartMaxKey)) {
              for (const rep of spans[sIdx]!.replacement) {
                await pushBranchChild(rep)
              }
            }
            if (equalBytes(child.maxKey, spans[sIdx]!.oldEndMaxKey)) {
              sIdx += 1
            }
          } else {
            await pushBranchChild(child)
          }
        }

        const spanStillOpen =
          sIdx < spans.length && compareBytes(spans[sIdx]!.oldStartMaxKey, oldEndMaxKey) <= 0

        if (isLast) {
          if (buf.length > 0) {
            emitted.push(await putBranchNode(store, level, buf, writePartition))
            buf = []
          }
          break
        }
        if (!spanStillOpen && buf.length === 0) break
        const advanced = await branchCursor.advanceNext()
        if (!advanced) {
          if (buf.length > 0) {
            emitted.push(await putBranchNode(store, level, buf, writePartition))
            buf = []
          }
          break
        }
      }

      nextSpans.push({ oldStartMaxKey, oldEndMaxKey, replacement: emitted })
    }

    spans = nextSpans
  }

  // Step 3: Finalize root (grow above oldHeight or shrink single-child root levels)
  const topNodes = spans.flatMap(s => s.replacement)
  if (topNodes.length === 0) {
    return buildFromSortedEntries(
      store,
      [],
      header.keyMode,
      header.domain,
      header.chunker,
      writePartition,
    )
  }

  let top: ProllyBranchChild
  let height: number
  if (topNodes.length > 1) {
    const built = await buildUpperLevels(
      store,
      header.height + 1,
      topNodes,
      header.chunker,
      writePartition,
    )
    top = built.top
    height = built.height
  } else {
    top = topNodes[0]!
    height = header.height
    while (height > 0) {
      const node = await loadLeafOrBranch(store, top.casHash, writePartition)
      if (node.kind === 'branch' && node.children.length === 1) {
        top = node.children[0]!
        height -= 1
      } else {
        break
      }
    }
  }

  return putRootHeader(
    store,
    {
      keyMode: header.keyMode,
      domain: header.domain,
      chunker: header.chunker,
      count: top.count,
      height,
      merkleRoot: top.merkleHash,
      nodeCasHash: top.casHash,
    },
    writePartition,
  )
}

// ---------------------------------------------------------------------------
// Range queries (`order-keyed` bounds; full scan for either mode)
// ---------------------------------------------------------------------------

/**
 * Iterate entries in canonical sorted order.
 * Range bounds (`start`, `end`) are supported for `'order-keyed'` trees (and rejected for
 * `'hash-keyed'` trees since hashed keys are unordered with respect to plaintext keys).
 */
export async function rangeProllyEntries(
  store: ContentAddressedStore,
  root: string,
  options: ProllyRangeOptions = {},
): Promise<readonly ProllyRangeEntry[]> {
  const partition = options.partition ?? 'any'
  const header = await getProllyRootInfo(store, root, { partition })
  const hasBounds = options.start !== undefined || options.end !== undefined
  if (hasBounds && header.keyMode !== 'order-keyed') {
    throw new Error('PROLLY_RANGE_REQUIRES_ORDER_KEYED')
  }
  const limit = options.limit ?? Infinity
  if (limit <= 0 || header.count === 0) return []

  const start = options.start
  const end = options.end
  const startInclusive = options.startInclusive ?? true
  const endInclusive = options.endInclusive ?? false

  const results: ProllyRangeEntry[] = []

  const visit = async (casHash: string, expectedLevel: number): Promise<boolean> => {
    if (results.length >= limit) return false
    const node = await loadLeafOrBranch(store, casHash, partition)
    if (expectedLevel === 0) {
      if (node.kind !== 'leaf') throw new Error('PROLLY_CORRUPT_LEVEL: expected leaf')
      let idx = start === undefined ? 0 : lowerBound(node.entries, e => e.storageKey, start)
      while (idx < node.entries.length && results.length < limit) {
        const entry = node.entries[idx]!
        idx += 1
        if (start !== undefined && !startInclusive && equalBytes(entry.storageKey, start)) {
          continue
        }
        if (end !== undefined) {
          const cmpEnd = compareBytes(entry.storageKey, end)
          if (endInclusive ? cmpEnd > 0 : cmpEnd >= 0) return false
        }
        const valueNode = await store.get(entry.valueHash, partition)
        if (valueNode === null) throw new ProllyMissingNodeError(entry.valueHash, 'value')
        results.push({
          key: copyBytes(entry.storageKey),
          valueHash: entry.valueHash,
          value: copyBytes(valueNode.bytes),
        })
      }
      return results.length < limit
    }

    if (node.kind !== 'branch' || node.level !== expectedLevel) {
      throw new Error(`PROLLY_CORRUPT_LEVEL: expected branch at ${expectedLevel}`)
    }
    let idx = start === undefined ? 0 : lowerBound(node.children, c => c.maxKey, start)
    while (idx < node.children.length && results.length < limit) {
      const child = node.children[idx]!
      idx += 1
      const keepGoing = await visit(child.casHash, expectedLevel - 1)
      if (!keepGoing) return false
      if (end !== undefined) {
        const cmpEnd = compareBytes(child.maxKey, end)
        if (endInclusive ? cmpEnd > 0 : cmpEnd >= 0) return false
      }
    }
    return results.length < limit
  }

  await visit(header.nodeCasHash, header.height)
  return results
}

// ---------------------------------------------------------------------------
// O(diff) two-tree diffing with O(1) identical-subtree skipping
// ---------------------------------------------------------------------------

interface DiffFrame {
  readonly casHash: string
  readonly level: number
  readonly node: ProllyLeafNode | ProllyBranchNode
  index: number
}

class LazyDiffCursor {
  readonly #store: ContentAddressedStore
  readonly #partition: CasPartition | 'any'
  readonly frames: DiffFrame[] = []
  #done = false

  constructor(store: ContentAddressedStore, partition: CasPartition | 'any') {
    this.#store = store
    this.#partition = partition
  }

  get done(): boolean {
    return this.#done
  }

  async init(rootNodeCasHash: string, rootHeight: number): Promise<void> {
    if (rootNodeCasHash === '') {
      this.#done = true
      return
    }
    const rootNode = await loadLeafOrBranch(this.#store, rootNodeCasHash, this.#partition)
    this.frames.push({ casHash: rootNodeCasHash, level: rootHeight, node: rootNode, index: 0 })
  }

  /**
   * If this cursor is positioned at the exact start of a node at `targetLevel` (either via a loaded
   * frame at `targetLevel` with index 0 and all descendants at index 0, or via a parent branch frame
   * at `targetLevel + 1` that has not yet descended), return its CAS hash and a skip callback.
   */
  nodeAtStartOfLevel(
    targetLevel: number,
  ): { readonly casHash: string; readonly skip: () => void } | null {
    if (this.#done || this.frames.length === 0) return null
    for (let i = 0; i < this.frames.length; i++) {
      const frame = this.frames[i]!
      if (frame.level === targetLevel) {
        if (frame.index !== 0) return null
        for (let j = i + 1; j < this.frames.length; j++) {
          if (this.frames[j]!.index !== 0) return null
        }
        return {
          casHash: frame.casHash,
          skip: () => {
            this.frames.length = i
            this.#advanceParent()
          },
        }
      }
      if (frame.level === targetLevel + 1 && i === this.frames.length - 1 && frame.node.kind === 'branch') {
        const child = frame.node.children[frame.index]
        if (child === undefined) return null
        return {
          casHash: child.casHash,
          skip: () => {
            frame.index += 1
            if (frame.index >= (frame.node as ProllyBranchNode).children.length) {
              this.frames.pop()
              this.#advanceParent()
            }
          },
        }
      }
    }
    return null
  }

  #advanceParent(): void {
    while (this.frames.length > 0) {
      const top = this.frames[this.frames.length - 1]!
      const limit = top.node.kind === 'leaf' ? top.node.entries.length : top.node.children.length
      top.index += 1
      if (top.index < limit) return
      this.frames.pop()
    }
    this.#done = true
  }

  /** Ensure the cursor is descended all the way to a level-0 leaf entry. */
  async ensureAtLeaf(): Promise<ProllyLeafEntry | null> {
    if (this.#done) return null
    for (;;) {
      if (this.frames.length === 0) {
        this.#done = true
        return null
      }
      const top = this.frames[this.frames.length - 1]!
      if (top.node.kind === 'leaf') {
        const entry = top.node.entries[top.index]
        if (entry !== undefined) return entry
        this.frames.pop()
        this.#advanceParent()
        if (this.#done) return null
        continue
      }
      const child = top.node.children[top.index]
      if (child === undefined) {
        this.frames.pop()
        this.#advanceParent()
        if (this.#done) return null
        continue
      }
      const childNode = await loadLeafOrBranch(this.#store, child.casHash, this.#partition)
      this.frames.push({
        casHash: child.casHash,
        level: top.level - 1,
        node: childNode,
        index: 0,
      })
    }
  }

  /** Advance by one leaf entry (without descending into any newly entered sibling subtree). */
  advanceLeafEntry(): void {
    if (this.#done || this.frames.length === 0) return
    const top = this.frames[this.frames.length - 1]!
    if (top.node.kind !== 'leaf') throw new Error('PROLLY_DIFF_CURSOR_NOT_AT_LEAF')
    top.index += 1
    if (top.index >= top.node.entries.length) {
      this.frames.pop()
      this.#advanceParent()
    }
  }
}

function trySkipEqualSubtrees(curA: LazyDiffCursor, curB: LazyDiffCursor): boolean {
  if (curA.done || curB.done || curA.frames.length === 0 || curB.frames.length === 0) return false
  const maxLevel = Math.min(curA.frames[0]!.level, curB.frames[0]!.level)
  for (let level = maxLevel; level >= 0; level--) {
    const a = curA.nodeAtStartOfLevel(level)
    if (a === null) continue
    const b = curB.nodeAtStartOfLevel(level)
    if (b === null) continue
    if (a.casHash === b.casHash) {
      a.skip()
      b.skip()
      return true
    }
  }
  return false
}

/**
 * Compute an O(diff) hash-level diff between two Prolly trees without loading unchanged subtrees
 * or any value blobs.
 */
export async function diffProllyTreeHashes(
  store: ContentAddressedStore,
  rootA: string,
  rootB: string,
  options: ProllyReadOptions = {},
): Promise<ProllyHashDiff> {
  if (rootA === rootB) return { added: [], removed: [], changed: [] }
  const partition = options.partition ?? 'any'
  const [headerA, headerB] = await Promise.all([
    getProllyRootInfo(store, rootA, { partition }),
    getProllyRootInfo(store, rootB, { partition }),
  ])
  if (headerA.keyMode !== headerB.keyMode || headerA.domain !== headerB.domain) {
    throw new Error('PROLLY_DIFF_INCOMPATIBLE: trees must share keyMode and domain')
  }
  if (headerA.nodeCasHash === headerB.nodeCasHash) {
    return { added: [], removed: [], changed: [] }
  }

  const curA = new LazyDiffCursor(store, partition)
  const curB = new LazyDiffCursor(store, partition)
  await Promise.all([
    curA.init(headerA.nodeCasHash, headerA.height),
    curB.init(headerB.nodeCasHash, headerB.height),
  ])

  const added: ProllyDiffHashEntry[] = []
  const removed: ProllyDiffHashEntry[] = []
  const changed: ProllyDiffChangedHashEntry[] = []

  while (!curA.done && !curB.done) {
    if (trySkipEqualSubtrees(curA, curB)) continue
    const entryA = await curA.ensureAtLeaf()
    const entryB = await curB.ensureAtLeaf()
    if (entryA === null || entryB === null) break

    const cmp = compareBytes(entryA.storageKey, entryB.storageKey)
    if (cmp < 0) {
      removed.push({ key: copyBytes(entryA.storageKey), valueHash: entryA.valueHash })
      curA.advanceLeafEntry()
    } else if (cmp > 0) {
      added.push({ key: copyBytes(entryB.storageKey), valueHash: entryB.valueHash })
      curB.advanceLeafEntry()
    } else {
      if (entryA.valueHash !== entryB.valueHash) {
        changed.push({
          key: copyBytes(entryA.storageKey),
          oldValueHash: entryA.valueHash,
          newValueHash: entryB.valueHash,
        })
      }
      curA.advanceLeafEntry()
      curB.advanceLeafEntry()
    }
  }

  while (!curA.done) {
    const entryA = await curA.ensureAtLeaf()
    if (entryA === null) break
    removed.push({ key: copyBytes(entryA.storageKey), valueHash: entryA.valueHash })
    curA.advanceLeafEntry()
  }

  while (!curB.done) {
    const entryB = await curB.ensureAtLeaf()
    if (entryB === null) break
    added.push({ key: copyBytes(entryB.storageKey), valueHash: entryB.valueHash })
    curB.advanceLeafEntry()
  }

  return { added, removed, changed }
}

/**
 * Compute an O(diff) diff between two Prolly trees, skipping identical subtree hashes in O(1)
 * and loading value blobs ONLY for the `{ added, removed, changed }` entries.
 */
export async function diffProllyTrees(
  store: ContentAddressedStore,
  rootA: string,
  rootB: string,
  options: ProllyReadOptions = {},
): Promise<ProllyDiff> {
  const partition = options.partition ?? 'any'
  const hashDiff = await diffProllyTreeHashes(store, rootA, rootB, { partition })

  const loadValue = async (valueHash: string): Promise<Uint8Array> => {
    const node = await store.get(valueHash, partition)
    if (node === null) throw new ProllyMissingNodeError(valueHash, 'value')
    return copyBytes(node.bytes)
  }

  const [added, removed, changed] = await Promise.all([
    Promise.all(
      hashDiff.added.map(async item => ({
        key: item.key,
        valueHash: item.valueHash,
        value: await loadValue(item.valueHash),
      })),
    ),
    Promise.all(
      hashDiff.removed.map(async item => ({
        key: item.key,
        valueHash: item.valueHash,
        value: await loadValue(item.valueHash),
      })),
    ),
    Promise.all(
      hashDiff.changed.map(async item => {
        const [oldValue, newValue] = await Promise.all([
          loadValue(item.oldValueHash),
          loadValue(item.newValueHash),
        ])
        return {
          key: item.key,
          oldValueHash: item.oldValueHash,
          newValueHash: item.newValueHash,
          oldValue,
          newValue,
        }
      }),
    ),
  ])

  return { added, removed, changed }
}
