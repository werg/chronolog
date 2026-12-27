import {
  bytesToHex,
  compareBytes,
  copyBytes,
  equalBytes,
} from '@chronolog/canonical'
import { CasContentInvalidError, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import { ProllyMissingNodeError } from './errors.js'
import {
  chunkItems,
  decodeProllyNodeCached,
  EMPTY_TREE_MERKLE_HASH,
  encodeProllyBranchNode,
  encodeProllyLeafNode,
  encodeProllyRootHeader,
  isHex32,
  isLeafBoundary,
  isProllyBoundary,
  keepDecodedNode,
  prollyValueLinks,
  toStorageKey,
  validateChunkerConfig,
  validateDomain,
  type ProllyBranchChild,
  type ProllyBranchNode,
  type ProllyChunkerConfig,
  type ProllyKeyMode,
  type ProllyLeafEntry,
  type ProllyLeafNode,
  type ProllyRootHeader,
} from './chunker.js'
import type {
  ProllyMutation,
  ProllyRangeEntry,
  ProllyRangeOptions,
  ProllyReadOptions,
  ProllyTreeOptions,
  ProllyWriteOptions,
} from './tree.js'

export interface ProllySyncReadOptions extends ProllyReadOptions {
  /** A missing point value names its leaf so a reader can read ahead adjacent values. */
  readonly onMissingCas?: (hash: string, parent?: string) => never
}

export interface ProllySyncWriteOptions extends ProllyWriteOptions {
  readonly readPartition?: CasPartition | 'any'
  readonly onMissingCas?: (hash: string, parent?: string) => never
}

export interface ProllySyncRangeOptions extends ProllyRangeOptions {
  /** A missing leaf or branch names the branch that links it: a range reads its siblings next. */
  readonly onMissingCas?: (hash: string, parent?: string) => never
}

function findChildIndex(children: readonly ProllyBranchChild[], targetKey: Uint8Array): number {
  let lo = 0
  let hi = children.length - 1
  let ans = children.length - 1
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1
    if (compareBytes(children[mid]!.maxKey, targetKey) >= 0) {
      ans = mid
      hi = mid - 1
    } else {
      lo = mid + 1
    }
  }
  return ans
}

function findEntryIndex(entries: readonly ProllyLeafEntry[], targetKey: Uint8Array): number {
  let lo = 0
  let hi = entries.length - 1
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1
    const cmp = compareBytes(entries[mid]!.storageKey, targetKey)
    if (cmp === 0) return mid
    if (cmp < 0) lo = mid + 1
    else hi = mid - 1
  }
  return -1
}

function getCasSync(
  store: ContentAddressedStore,
  hash: string,
  partition: CasPartition | 'any',
  onMissingCas?: (hash: string, parent?: string) => never,
  kind: ProllyMissingNodeError['kind'] = 'node',
  parent?: string,
): { readonly bytes: Uint8Array; readonly links: readonly string[] } {
  const node = store.getSync(hash, partition)
  if (node === null) {
    if (onMissingCas !== undefined) onMissingCas(hash, parent)
    throw new ProllyMissingNodeError(hash, kind)
  }
  return node
}

/** `keep`: the next change of the tree likely reads it again. */
function putLeafNodeSync(
  store: ContentAddressedStore,
  entries: readonly ProllyLeafEntry[],
  partition: CasPartition,
  keep = false,
): ProllyBranchChild {
  const { bytes, links, merkleHash } = encodeProllyLeafNode(entries)
  const casHash = store.putSync(bytes, links, partition)
  if (keep) keepDecodedNode(store, casHash, bytes, { kind: 'leaf', level: 0, entries, merkleHash })
  return {
    maxKey: copyBytes(entries[entries.length - 1]!.storageKey),
    casHash,
    merkleHash,
    count: entries.length,
  }
}

function putBranchNodeSync(
  store: ContentAddressedStore,
  level: number,
  children: readonly ProllyBranchChild[],
  partition: CasPartition,
  keep = false,
): ProllyBranchChild {
  const { bytes, links, merkleHash, count } = encodeProllyBranchNode(level, children)
  const casHash = store.putSync(bytes, links, partition)
  if (keep) keepDecodedNode(store, casHash, bytes, { kind: 'branch', level, children, merkleHash })
  return {
    maxKey: copyBytes(children[children.length - 1]!.maxKey),
    casHash,
    merkleHash,
    count,
  }
}

function putRootHeaderSync(
  store: ContentAddressedStore,
  header: ProllyRootHeader,
  partition: CasPartition,
): string {
  const { bytes, links } = encodeProllyRootHeader(header)
  return store.putSync(bytes, links, partition)
}

function loadLeafOrBranchSync(
  store: ContentAddressedStore,
  hash: string,
  partition: CasPartition | 'any',
  onMissingCas?: (hash: string, parent?: string) => never,
  parent?: string,
): ProllyLeafNode | ProllyBranchNode {
  const casNode = getCasSync(store, hash, partition, onMissingCas, 'node', parent)
  const decoded = decodeProllyNodeCached(store, hash, casNode)
  if (decoded.kind === 'root') throw new CasContentInvalidError(`PROLLY_UNEXPECTED_ROOT_NODE: ${hash}`)
  return decoded
}

function buildUpperLevelsSync(
  store: ContentAddressedStore,
  startLevel: number,
  initialNodes: readonly ProllyBranchChild[],
  chunker: ProllyChunkerConfig,
  partition: CasPartition,
): { readonly top: ProllyBranchChild; readonly height: number } {
  let current = initialNodes
  let level = startLevel
  while (current.length > 1) {
    const groups = chunkItems(current, n => n.maxKey, level, chunker)
    const next: ProllyBranchChild[] = new Array<ProllyBranchChild>(groups.length)
    for (let i = 0; i < groups.length; i++) {
      next[i] = putBranchNodeSync(store, level, groups[i]!, partition)
    }
    current = next
    level += 1
  }
  return { top: current[0]!, height: level - 1 }
}

function buildFromSortedEntriesSync(
  store: ContentAddressedStore,
  sortedEntries: readonly ProllyLeafEntry[],
  keyMode: ProllyKeyMode,
  domain: string,
  chunker: ProllyChunkerConfig,
  partition: CasPartition,
): string {
  if (sortedEntries.length === 0) {
    return putRootHeaderSync(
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
    leaves[i] = putLeafNodeSync(store, leafGroups[i]!, partition)
  }
  const { top, height } = buildUpperLevelsSync(store, 1, leaves, chunker, partition)
  return putRootHeaderSync(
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

interface SyncCursorFrame {
  readonly hash: string
  readonly node: ProllyBranchNode
  index: number
}

class OldLevelCursorSync {
  readonly #store: ContentAddressedStore
  readonly #header: ProllyRootHeader
  readonly #targetLevel: number
  readonly #partition: CasPartition | 'any'
  readonly #onMissingCas: ((hash: string, parent?: string) => never) | undefined
  readonly #stack: SyncCursorFrame[] = []
  #currentNode: ProllyLeafNode | ProllyBranchNode | null = null

  constructor(
    store: ContentAddressedStore,
    header: ProllyRootHeader,
    targetLevel: number,
    partition: CasPartition | 'any',
    onMissingCas?: (hash: string, parent?: string) => never,
  ) {
    this.#store = store
    this.#header = header
    this.#targetLevel = targetLevel
    this.#partition = partition
    this.#onMissingCas = onMissingCas
  }

  get currentNode(): ProllyLeafNode | ProllyBranchNode {
    if (this.#currentNode === null) throw new Error('PROLLY_CURSOR_UNPOSITIONED')
    return this.#currentNode
  }

  #load(hash: string): ProllyLeafNode | ProllyBranchNode {
    return loadLeafOrBranchSync(this.#store, hash, this.#partition, this.#onMissingCas, this.#stack[this.#stack.length - 1]?.hash)
  }

  maxKeyOfCurrent(): Uint8Array {
    const n = this.currentNode
    if (n.kind === 'leaf') return n.entries[n.entries.length - 1]!.storageKey
    return n.children[n.children.length - 1]!.maxKey
  }

  isAtLastChunk(): boolean {
    for (let i = 0; i < this.#stack.length; i++) {
      const f = this.#stack[i]!
      if (f.index < f.node.children.length - 1) return false
    }
    return true
  }

  seekToKey(targetKey: Uint8Array): void {
    this.#stack.length = 0
    let currentHash = this.#header.nodeCasHash
    let level = this.#header.height
    while (level > this.#targetLevel) {
      const node = this.#load(currentHash)
      if (node.kind !== 'branch' || node.level !== level) {
        throw new CasContentInvalidError(`PROLLY_CORRUPT_LEVEL: expected branch at ${level}`)
      }
      const idx = findChildIndex(node.children, targetKey)
      this.#stack.push({ hash: currentHash, node, index: idx })
      currentHash = node.children[idx]!.casHash
      level -= 1
    }
    const target = this.#load(currentHash)
    if (this.#targetLevel === 0 && target.kind !== 'leaf') {
      throw new CasContentInvalidError('PROLLY_CORRUPT_LEVEL: expected leaf at 0')
    }
    if (this.#targetLevel > 0 && (target.kind !== 'branch' || target.level !== this.#targetLevel)) {
      throw new CasContentInvalidError(`PROLLY_CORRUPT_LEVEL: expected branch at ${this.#targetLevel}`)
    }
    this.#currentNode = target
  }

  advanceNext(): boolean {
    let popTo = this.#stack.length - 1
    while (popTo >= 0) {
      const f = this.#stack[popTo]!
      if (f.index + 1 < f.node.children.length) break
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
      const node = this.#load(currentHash)
      if (node.kind !== 'branch' || node.level !== level) {
        throw new CasContentInvalidError(`PROLLY_CORRUPT_LEVEL: expected branch at ${level}`)
      }
      this.#stack.push({ hash: currentHash, node, index: 0 })
      currentHash = node.children[0]!.casHash
      level -= 1
    }
    this.#currentNode = this.#load(currentHash)
    return true
  }
}

/** Synchronously read and validate the Prolly tree root header from CAS. */
export function getProllyRootInfoSync(
  store: ContentAddressedStore,
  root: string,
  options: ProllySyncReadOptions = {},
): ProllyRootHeader {
  if (!isHex32(root)) throw new Error(`PROLLY_ROOT_HASH_INVALID: ${root}`)
  const casNode = getCasSync(store, root, options.partition ?? 'any', options.onMissingCas)
  const decoded = decodeProllyNodeCached(store, root, casNode)
  if (decoded.kind !== 'root') throw new CasContentInvalidError(`PROLLY_ROOT_INVALID: ${root}`)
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

/** Synchronously create an empty canonical Prolly tree in CAS. */
export function createEmptyProllyTreeSync(
  store: ContentAddressedStore,
  options: ProllyTreeOptions = {},
): string {
  const keyMode: ProllyKeyMode = options.keyMode ?? 'hash-keyed'
  const domain = validateDomain(options.domain)
  const chunker = validateChunkerConfig(options.chunker)
  const partition: CasPartition = options.partition ?? 'public'
  return buildFromSortedEntriesSync(store, [], keyMode, domain, chunker, partition)
}

/** Synchronously look up the value bytes for `key` in a Prolly tree (or `null` if absent). */
export function getProllyEntrySync(
  store: ContentAddressedStore,
  root: string,
  key: Uint8Array,
  options: ProllySyncReadOptions = {},
): Uint8Array | null {
  return getProllyValueNodeSync(store, root, key, options)?.bytes ?? null
}

/** The CAS node of a value: its bytes and the content it links. */
export function getProllyValueNodeSync(
  store: ContentAddressedStore,
  root: string,
  key: Uint8Array,
  options: ProllySyncReadOptions = {},
): { readonly bytes: Uint8Array; readonly links: readonly string[] } | null {
  const partition = options.partition ?? 'any'
  const header = getProllyRootInfoSync(store, root, options)
  if (header.count === 0) return null
  const storageKey = toStorageKey(key, header.keyMode, header.domain)
  let currentHash = header.nodeCasHash
  let level = header.height, parent: string | undefined
  while (level > 0) {
    const node = loadLeafOrBranchSync(store, currentHash, partition, options.onMissingCas, parent)
    if (node.kind !== 'branch' || node.level !== level) {
      throw new CasContentInvalidError(`PROLLY_CORRUPT_LEVEL: expected branch at ${level}`)
    }
    const idx = findChildIndex(node.children, storageKey)
    if (compareBytes(storageKey, node.children[idx]!.maxKey) > 0) return null
    parent = currentHash
    currentHash = node.children[idx]!.casHash
    level -= 1
  }
  const leaf = loadLeafOrBranchSync(store, currentHash, partition, options.onMissingCas, parent)
  if (leaf.kind !== 'leaf') throw new CasContentInvalidError('PROLLY_CORRUPT_LEVEL: expected leaf at 0')
  const entryIdx = findEntryIndex(leaf.entries, storageKey)
  if (entryIdx < 0) return null
  const valHash = leaf.entries[entryIdx]!.valueHash
  return getCasSync(store, valHash, partition, options.onMissingCas, 'value', currentHash)
}

/**
 * The value hash at each of `keys`, null where the tree has none: `getProllyValueNodeSync` for many keys,
 * which reads every node on the way to them once. The nodes a level lacks are named together.
 */
export function prollyValueHashesSync(
  store: ContentAddressedStore,
  root: string,
  keys: readonly Uint8Array[],
  options: { readonly partition?: CasPartition | 'any'; readonly onMissingCas?: (hashes: readonly string[]) => never } = {},
): readonly (string | null)[] {
  const partition = options.partition ?? 'any'
  const load = (hashes: readonly string[]) => loadNodesSync(store, hashes, partition, options.onMissingCas)
  const { onMissingCas } = options
  const header = getProllyRootInfoSync(store, root, { partition, ...(onMissingCas === undefined ? {} : { onMissingCas: hash => onMissingCas([hash]) }) })
  const out = new Array<string | null>(keys.length).fill(null)
  if (header.count === 0 || keys.length === 0) return out
  const storageKeys = keys.map(key => toStorageKey(key, header.keyMode, header.domain))
  // Each node with the keys below it, by their places in `keys`
  let nodes: [hash: string, wanted: number[]][] = [[header.nodeCasHash, keys.map((_, i) => i)]]
  for (let level = header.height; level > 0; level--) {
    const loaded = load(nodes.map(([hash]) => hash))
    const below: typeof nodes = []
    for (const [n, [, wanted]] of nodes.entries()) {
      const node = loaded[n]!
      if (node.kind !== 'branch' || node.level !== level) throw new CasContentInvalidError(`PROLLY_CORRUPT_LEVEL: expected branch at ${level}`)
      const perChild = new Map<number, number[]>()
      for (const i of wanted) {
        const at = findChildIndex(node.children, storageKeys[i]!)
        if (compareBytes(storageKeys[i]!, node.children[at]!.maxKey) > 0) continue
        const known = perChild.get(at)
        if (known === undefined) perChild.set(at, [i])
        else known.push(i)
      }
      for (const [at, of] of perChild) below.push([node.children[at]!.casHash, of])
    }
    nodes = below
  }
  const leaves = load(nodes.map(([hash]) => hash))
  for (const [n, [, wanted]] of nodes.entries()) {
    const leaf = leaves[n]!
    if (leaf.kind !== 'leaf') throw new CasContentInvalidError('PROLLY_CORRUPT_LEVEL: expected leaf at 0')
    for (const i of wanted) out[i] = leaf.entries[findEntryIndex(leaf.entries, storageKeys[i]!)]?.valueHash ?? null
  }
  return out
}

export interface ProllyRangeNodesOptions {
  readonly partition?: CasPartition | 'any'
  readonly start: Uint8Array
  readonly end?: Uint8Array
  /** Every leaf of the range, not the highest nodes that lie in it. */
  readonly leaves?: boolean
  /** Hears of all nodes of a level that are missing at once. */
  readonly onMissingCas?: (hashes: readonly string[]) => never
}

/**
 * The hashes of the nodes that hold the range of an `'order-keyed'` tree, in its order: the highest ones that lie in it, and at its edges the leaves that
 * reach beyond. Two trees with the same nodes there hold the same there, and O(log N) nodes are read to see that.
 */
export function prollyRangeNodesSync(store: ContentAddressedStore, root: string, options: ProllyRangeNodesOptions): readonly string[] {
  const { partition = 'any', start, end, leaves = false, onMissingCas } = options
  const header = getProllyRootInfoSync(store, root, { partition, ...(onMissingCas === undefined ? {} : { onMissingCas: hash => onMissingCas([hash]) }) })
  if (header.keyMode !== 'order-keyed') throw new CasContentInvalidError('PROLLY_RANGE_REQUIRES_ORDER_KEYED')
  if (header.count === 0) return []
  // `open`: it is to be looked into. The root of the nodes may hold keys on both sides
  let nodes: { readonly hash: string; readonly open: boolean; readonly after: Uint8Array | null }[] = [{ hash: header.nodeCasHash, open: true, after: null }]
  for (let level = header.height; level > 0; level--) {
    const branches = loadNodesSync(store, nodes.filter(({ open }) => open).map(({ hash }) => hash), partition, onMissingCas)[Symbol.iterator]()
    nodes = nodes.flatMap(node => {
      if (!node.open) return [node]
      const branch = branches.next().value
      if (branch?.kind !== 'branch' || branch.level !== level) throw new CasContentInvalidError(`PROLLY_CORRUPT_LEVEL: expected branch at ${level}`)
      let { after } = node
      return branch.children.flatMap(({ casHash, maxKey }) => {
        const before = after
        after = maxKey
        if (compareBytes(maxKey, start) < 0 || (before !== null && end !== undefined && compareBytes(before, end) >= 0)) return []
        const within = before !== null && compareBytes(before, start) >= 0 && (end === undefined || compareBytes(maxKey, end) < 0)
        return [{ hash: casHash, open: leaves || !within, after: before }]
      })
    })
  }
  return nodes.map(({ hash }) => hash)
}

/** The entries of leaves by their hashes, as `prollyRangeNodesSync` gives them. */
export function prollyLeafEntriesSync(store: ContentAddressedStore, hashes: readonly string[], options: Pick<ProllyRangeNodesOptions, 'partition' | 'onMissingCas'> = {}): readonly (readonly ProllyLeafEntry[])[] {
  return loadNodesSync(store, hashes, options.partition ?? 'any', options.onMissingCas).map(node => {
    if (node.kind !== 'leaf') throw new CasContentInvalidError('PROLLY_CORRUPT_LEVEL: expected leaf at 0')
    return node.entries
  })
}

export interface ProllyChangedKeysOptions {
  readonly partition?: CasPartition | 'any'
  readonly start?: Uint8Array
  readonly end?: Uint8Array
  /** No more keys than this, and no node is read for others. */
  readonly limit?: number
  /** `side`: which of the two trees a node is missing of. */
  readonly onMissingCas?: (hash: string, side: 'from' | 'to', parent?: string) => never
}
/** What a walk has before it: a node (`level` 0 and up) or an entry (-1, `hash` of its value), with its last key, and the last one before it. Null: nobody knows. */
interface Ahead { readonly hash: string; readonly level: number; readonly key: Uint8Array | null; readonly after: Uint8Array | null; readonly parent?: string }

/**
 * The keys of a range that only one of two `'order-keyed'` trees has or that have another value in the other one, in order. Null is a tree without anything.
 * A node that both have is not read, and neither is a value.
 */
export function prollyChangedKeysSync(store: ContentAddressedStore, from: string | null, to: string | null, options: ProllyChangedKeysOptions = {}): readonly Uint8Array[] {
  const { partition = 'any', start, end, limit = Infinity, onMissingCas } = options, changed: Uint8Array[] = []
  const walk = (root: string | null, side: 'from' | 'to') => {
    const missing = onMissingCas === undefined ? undefined : (hash: string, parent?: string): never => onMissingCas(hash, side, parent)
    const header = root === null ? null : getProllyRootInfoSync(store, root, { partition, ...(missing === undefined ? {} : { onMissingCas: missing }) })
    if (header !== null && header.keyMode !== 'order-keyed') throw new CasContentInvalidError('PROLLY_RANGE_REQUIRES_ORDER_KEYED')
    // The next one is the last
    const ahead: Ahead[] = header === null || header.count === 0 ? [] : [{ hash: header.nodeCasHash, level: header.height, key: null, after: null }]
    return {
      next(): Ahead | undefined {
        for (let at = ahead.at(-1); at !== undefined; at = ahead.at(-1)) {
          if (end !== undefined && ((at.after !== null && compareBytes(at.after, end) >= 0) || (at.level < 0 && compareBytes(at.key!, end) >= 0))) ahead.length = 0
          else if (start !== undefined && at.key !== null && compareBytes(at.key, start) < 0) ahead.pop()
          else return at
        }
        return undefined
      },
      pass(): void { ahead.pop() },
      open(): void {
        const { hash, level, after, parent } = ahead.pop()!, node = loadLeafOrBranchSync(store, hash, partition, missing, parent)
        if (node.level !== level) throw new CasContentInvalidError(`PROLLY_CORRUPT_LEVEL: expected ${level}`)
        const below = node.kind === 'leaf' ? node.entries.map(entry => ({ hash: entry.valueHash, key: entry.storageKey })) : node.children.map(child => ({ hash: child.casHash, key: child.maxKey }))
        for (let i = below.length - 1; i >= 0; i--) ahead.push({ ...below[i]!, level: level - 1, after: i === 0 ? after : below[i - 1]!.key, parent: hash })
      },
    }
  }
  const a = walk(from, 'from'), b = walk(to, 'to')
  /** Whether `x` is an entry of which the other tree, with `y` next, has nothing. */
  const alone = (x: Ahead | undefined, y: Ahead | undefined): boolean => x !== undefined && x.level < 0 &&
    (y === undefined || (y.level < 0 ? compareBytes(x.key!, y.key!) < 0 : y.after !== null && compareBytes(x.key!, y.after) <= 0))
  while (changed.length < limit) {
    const x = a.next(), y = b.next()
    if (x === undefined && y === undefined) break
    if (alone(x, y)) { changed.push(copyBytes(x!.key!)); a.pass() }
    else if (alone(y, x)) { changed.push(copyBytes(y!.key!)); b.pass() }
    else if (x !== undefined && y !== undefined && x.level === y.level && (x.level < 0 || x.hash === y.hash)) {
      if (x.hash !== y.hash) changed.push(copyBytes(x.key!))
      a.pass()
      b.pass()
    } else {
      const high = Math.max(x?.level ?? -1, y?.level ?? -1)
      if (x?.level === high) a.open()
      if (y?.level === high) b.open()
    }
  }
  return changed
}

function loadNodesSync(store: ContentAddressedStore, hashes: readonly string[], partition: CasPartition | 'any', onMissingCas?: (hashes: readonly string[]) => never): readonly (ProllyLeafNode | ProllyBranchNode)[] {
  const found = hashes.map(hash => store.getSyncView(hash, partition)), missing = hashes.filter((_, i) => found[i] === null)
  if (missing.length > 0) {
    onMissingCas?.(missing)
    throw new ProllyMissingNodeError(missing[0]!, 'node')
  }
  return found.map((node, i) => {
    const decoded = decodeProllyNodeCached(store, hashes[i]!, node!)
    if (decoded.kind === 'root') throw new CasContentInvalidError(`PROLLY_UNEXPECTED_ROOT_NODE: ${hashes[i]!}`)
    return decoded
  })
}

interface PointEdit {
  readonly storageKey: Uint8Array
  readonly valueHash: string | null
}

interface SpanReplacement {
  readonly oldStartMaxKey: Uint8Array
  readonly oldEndMaxKey: Uint8Array
  readonly replacement: readonly ProllyBranchChild[]
}

/**
 * Synchronously apply incremental `set`/`delete` mutations in O(k log N), producing a root
 * bit-for-bit identical to async `mutateProllyTree` and `buildProllyTree`.
 */
export function mutateProllyTreeSync(
  store: ContentAddressedStore,
  root: string,
  mutations: readonly ProllyMutation[],
  options: ProllySyncWriteOptions = {},
): string {
  if (mutations.length === 0) return root
  const writePartition: CasPartition = options.partition ?? 'public'
  const readPartition: CasPartition | 'any' = options.readPartition ?? writePartition
  const header = getProllyRootInfoSync(store, root, {
    partition: readPartition,
    ...(options.onMissingCas !== undefined ? { onMissingCas: options.onMissingCas } : {}),
  })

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
    const valueHash = item.value === null ? null : store.putSync(item.value, prollyValueLinks(item.value), writePartition)
    edits[i] = { storageKey: item.storageKey, valueHash }
  }

  if (header.count === 0) {
    const initial: ProllyLeafEntry[] = []
    for (const edit of edits) {
      if (edit.valueHash !== null) {
        initial.push({ storageKey: edit.storageKey, valueHash: edit.valueHash })
      }
    }
    return buildFromSortedEntriesSync(store, initial, header.keyMode, header.domain, header.chunker, writePartition)
  }

  const leafCursor = new OldLevelCursorSync(store, header, 0, readPartition, options.onMissingCas)
  let spans: SpanReplacement[] = []
  let eIdx = 0

  while (eIdx < edits.length) {
    leafCursor.seekToKey(edits[eIdx]!.storageKey)
    const oldStartMaxKey = copyBytes(leafCursor.maxKeyOfCurrent())
    let oldEndMaxKey: Uint8Array
    let buf: ProllyLeafEntry[] = []
    const emitted: ProllyBranchChild[] = []

    const pushLeafEntry = (entry: ProllyLeafEntry): void => {
      buf.push(entry)
      if (
        buf.length >= header.chunker.maxSize ||
        (buf.length >= header.chunker.minSize && isLeafBoundary(entry, header.chunker))
      ) {
        emitted.push(putLeafNodeSync(store, buf, writePartition, true))
        buf = []
      }
    }

    for (;;) {
      const leaf = leafCursor.currentNode
      if (leaf.kind !== 'leaf') throw new CasContentInvalidError('PROLLY_CORRUPT_LEVEL: expected leaf')
      oldEndMaxKey = copyBytes(leaf.entries[leaf.entries.length - 1]!.storageKey)
      const isLast = leafCursor.isAtLastChunk()

      let lIdx = 0
      while (lIdx < leaf.entries.length || (eIdx < edits.length && (isLast || compareBytes(edits[eIdx]!.storageKey, oldEndMaxKey) <= 0))) {
        const hasLeaf = lIdx < leaf.entries.length
        const hasEdit = eIdx < edits.length && (isLast || compareBytes(edits[eIdx]!.storageKey, oldEndMaxKey) <= 0)

        if (hasLeaf && hasEdit) {
          const cmp = compareBytes(leaf.entries[lIdx]!.storageKey, edits[eIdx]!.storageKey)
          if (cmp < 0) {
            pushLeafEntry(leaf.entries[lIdx]!)
            lIdx += 1
          } else if (cmp > 0) {
            const edit = edits[eIdx]!
            if (edit.valueHash !== null) pushLeafEntry({ storageKey: edit.storageKey, valueHash: edit.valueHash })
            eIdx += 1
          } else {
            const edit = edits[eIdx]!
            if (edit.valueHash !== null) pushLeafEntry({ storageKey: edit.storageKey, valueHash: edit.valueHash })
            lIdx += 1
            eIdx += 1
          }
        } else if (hasLeaf) {
          pushLeafEntry(leaf.entries[lIdx]!)
          lIdx += 1
        } else {
          const edit = edits[eIdx]!
          if (edit.valueHash !== null) pushLeafEntry({ storageKey: edit.storageKey, valueHash: edit.valueHash })
          eIdx += 1
        }
      }

      if (isLast) {
        if (buf.length > 0) { emitted.push(putLeafNodeSync(store, buf, writePartition, true)); buf = [] }
        break
      }
      if (buf.length === 0) break
      if (!leafCursor.advanceNext()) {
        if (buf.length > 0) { emitted.push(putLeafNodeSync(store, buf, writePartition, true)); buf = [] }
        break
      }
    }

    spans.push({ oldStartMaxKey, oldEndMaxKey, replacement: emitted })
  }

  for (let level = 1; level <= header.height; level++) {
    const branchCursor = new OldLevelCursorSync(store, header, level, readPartition, options.onMissingCas)
    const nextSpans: SpanReplacement[] = []
    let sIdx = 0

    while (sIdx < spans.length) {
      branchCursor.seekToKey(spans[sIdx]!.oldStartMaxKey)
      const oldStartMaxKey = copyBytes(branchCursor.maxKeyOfCurrent())
      let oldEndMaxKey: Uint8Array
      let buf: ProllyBranchChild[] = []
      const emitted: ProllyBranchChild[] = []

      const pushBranchChild = (child: ProllyBranchChild): void => {
        buf.push(child)
        if (
          buf.length >= header.chunker.maxSize ||
          (buf.length >= header.chunker.minSize && isProllyBoundary(child.maxKey, level, header.chunker))
        ) {
          emitted.push(putBranchNodeSync(store, level, buf, writePartition, true))
          buf = []
        }
      }

      for (;;) {
        const branch = branchCursor.currentNode
        if (branch.kind !== 'branch' || branch.level !== level) {
          throw new CasContentInvalidError(`PROLLY_CORRUPT_LEVEL: expected branch at ${level}`)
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
              for (const rep of spans[sIdx]!.replacement) pushBranchChild(rep)
            }
            if (equalBytes(child.maxKey, spans[sIdx]!.oldEndMaxKey)) sIdx += 1
          } else {
            pushBranchChild(child)
          }
        }

        const spanStillOpen = sIdx < spans.length && compareBytes(spans[sIdx]!.oldStartMaxKey, oldEndMaxKey) <= 0
        if (isLast) {
          if (buf.length > 0) { emitted.push(putBranchNodeSync(store, level, buf, writePartition, true)); buf = [] }
          break
        }
        if (!spanStillOpen && buf.length === 0) break
        if (!branchCursor.advanceNext()) {
          if (buf.length > 0) { emitted.push(putBranchNodeSync(store, level, buf, writePartition, true)); buf = [] }
          break
        }
      }

      nextSpans.push({ oldStartMaxKey, oldEndMaxKey, replacement: emitted })
    }
    spans = nextSpans
  }

  const topNodes = spans.flatMap(s => s.replacement)
  if (topNodes.length === 0) {
    return buildFromSortedEntriesSync(store, [], header.keyMode, header.domain, header.chunker, writePartition)
  }

  let top: ProllyBranchChild
  let height: number
  if (topNodes.length > 1) {
    const built = buildUpperLevelsSync(store, header.height + 1, topNodes, header.chunker, writePartition)
    top = built.top
    height = built.height
  } else {
    top = topNodes[0]!
    height = header.height
    while (height > 0) {
      const node = loadLeafOrBranchSync(store, top.casHash, readPartition, options.onMissingCas)
      if (node.kind === 'branch' && node.children.length === 1) {
        top = node.children[0]!
        height -= 1
      } else {
        break
      }
    }
  }

  return putRootHeaderSync(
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

/** Synchronously range/prefix scan an `'order-keyed'` Prolly tree in O(limit + log N). */
export function rangeProllyEntriesSync(
  store: ContentAddressedStore,
  root: string,
  options: ProllySyncRangeOptions = {},
): readonly ProllyRangeEntry[] {
  return mapRangeSync(store, root, options, (key, valueHash) => {
    const node = getCasSync(store, valueHash, options.partition ?? 'any', options.onMissingCas, 'value')
    return { key, value: node.bytes, valueHash }
  })
}

/**
 * The values of a range that memory lacks, in its order and at most `MISSING_VALUES`, as far as memory
 * has the leaves that name them: what a range read that missed one of them is going to read. A hint,
 * so it never throws: what is broken further on is for the read to meet, in its turn, as on a device that has every value.
 */
export function missingRangeValuesSync(store: ContentAddressedStore, root: string, options: Omit<ProllySyncRangeOptions, 'onMissingCas'> = {}): readonly string[] {
  const missing: string[] = []
  try {
    mapRangeSync(store, root, options, (_, valueHash) => {
      if (missing.length < MISSING_VALUES && store.getSyncView(valueHash, options.partition ?? 'any') === null) missing.push(valueHash)
    })
  } catch { /* This far */ }
  return missing
}
const MISSING_VALUES = 4096

/**
 * `hash`, which memory lacks, and up to `most` nodes beside it under the branch `parent` that it lacks too: whoever reads or writes one key after another goes
 * there next. Never what the tree's values name. A hint, as `missingRangeValuesSync` is.
 */
export function missingBesideSync(store: ContentAddressedStore, hash: string, parent: string | undefined, partition: CasPartition | 'any' = 'any', most = MISSING_BESIDE): readonly string[] {
  try {
    const node = parent === undefined ? null : store.getSyncView(parent, partition), branch = node === null ? null : decodeProllyNodeCached(store, parent!, node)
    if (branch?.kind !== 'branch') return [hash]
    const all = branch.children.map(child => child.casHash), at = all.indexOf(hash), from = Math.max(0, Math.min(at - (most >> 1), all.length - most))
    return [hash, ...at < 0 ? [] : all.slice(from, from + most).filter(other => other !== hash && store.getSyncView(other, partition) === null)]
  } catch { return [hash] }
}
const MISSING_BESIDE = 32

/** Read the ordered keys in a range without loading the value nodes. */
export function rangeProllyKeysSync(
  store: ContentAddressedStore,
  root: string,
  options: ProllySyncRangeOptions = {},
): readonly Uint8Array[] {
  return mapRangeSync(store, root, options, key => key.slice())
}

function mapRangeSync<T>(
  store: ContentAddressedStore,
  root: string,
  options: ProllySyncRangeOptions,
  project: (key: Uint8Array, valueHash: string) => T,
): readonly T[] {
  const partition = options.partition ?? 'any'
  const header = getProllyRootInfoSync(store, root, {
    partition,
    ...(options.onMissingCas !== undefined ? { onMissingCas: options.onMissingCas } : {}),
  })
  const hasBounds = options.start !== undefined || options.end !== undefined
  if (hasBounds && header.keyMode !== 'order-keyed') {
    throw new CasContentInvalidError('PROLLY_RANGE_REQUIRES_ORDER_KEYED')
  }
  const limit = options.limit ?? Infinity
  if (limit <= 0 || header.count === 0) return []

  const cursor = new OldLevelCursorSync(store, header, 0, partition, options.onMissingCas)
  cursor.seekToKey(options.start ?? new Uint8Array(0))

  const out: T[] = []
  for (;;) {
    const leaf = cursor.currentNode
    if (leaf.kind !== 'leaf') throw new CasContentInvalidError('PROLLY_CORRUPT_LEVEL: expected leaf')
    for (const entry of leaf.entries) {
      if (options.start !== undefined && compareBytes(entry.storageKey, options.start) < 0) continue
      if (options.end !== undefined && compareBytes(entry.storageKey, options.end) >= 0) return out
      out.push(project(entry.storageKey, entry.valueHash))
      if (out.length >= limit) return out
    }
    if (!cursor.advanceNext()) break
  }
  return out
}
