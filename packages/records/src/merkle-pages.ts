import { equalBytes, bytesToHex, decodeUtf8, hexToBytes, utf8 } from '@chronolog/canonical'
import { CAS_NODES_AT_ONCE, computeCasHash, encodeCasNode, hashCasNodes, prepareCasNode, preparedCasBytes, type CasNode, type CasPartition, type ContentAddressedStore, type PreparedCasNode } from './cas.js'
import { CasContentInvalidError, CasMissingNodeError } from './cas-errors.js'

export const MERKLE_PAGE_SIZE = 4096
export const MERKLE_FANOUT = 64
/** Interior nodes a page file keeps (2 KiB each): enough for every interior node of 256 MiB in 4 KiB pages. */
const MAX_CACHED_INTERIOR_NODES = 2048
export const ALLOWED_MERKLE_PAGE_SIZES = [4096, 16384, 65536] as const
export type MerklePageSize = (typeof ALLOWED_MERKLE_PAGE_SIZES)[number]

const HASH_BYTES = 32
const INTERIOR_NODE_BYTES = MERKLE_FANOUT * HASH_BYTES
const MAX_MERKLE_DEPTH = 6
const DEFAULT_MAX_CACHED_PAGES = 1024
const ZERO_HASH = '0'.repeat(64)
const HEX32 = /^[0-9a-f]{64}$/u

export interface MerklePageManifest {
  readonly v: 1
  readonly pageSize: MerklePageSize
  readonly byteLength: number
  readonly depth: number
  readonly treeRoot: string | null
}

type RootManifest = MerklePageManifest

/**
 * Detect and parse a `MerklePageFile` root manifest CAS node without throwing.
 * Returns `null` for any non-manifest payload (leaf bytes, blob-dag, or other JSON).
 */
export function tryDecodeMerklePageManifest(bytes: Uint8Array, links: readonly string[]): MerklePageManifest | null {
  if (bytes.byteLength < 32 || bytes.byteLength > 1024 || bytes[0] !== 0x7b) return null
  try {
    const raw = JSON.parse(decodeUtf8(bytes)) as unknown
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
    if (Object.keys(raw).length !== 5) return null
    const manifest = parseManifest(bytes)
    if (manifest.treeRoot === null) {
      if (links.length !== 0) return null
    } else {
      if (links.length !== 1 || links[0] !== manifest.treeRoot) return null
    }
    return manifest
  } catch {
    return null
  }
}

export interface ReconstructedMerkleNode {
  readonly hash: string
  readonly bytes: Uint8Array
  readonly links: readonly string[]
  readonly encoded: Uint8Array
}

export interface ReconstructedMerkleTree {
  readonly rootHash: string
  readonly manifest: MerklePageManifest
  /** Root manifest + interior tree nodes (~330 KiB for a 40 MiB image), sufficient for CoW commits. */
  readonly structureNodes: readonly ReconstructedMerkleNode[]
  /** Every CAS hash in the tree (manifest, interior nodes, and unique non-zero leaves). */
  readonly allHashes: readonly string[]
  /** Mapping from each unique non-zero leaf CAS hash to a page index in `bytes` holding those bytes. */
  readonly leafPages: readonly (readonly [string, number])[]
}

function isZeroRange(bytes: Uint8Array, start: number, end: number): boolean {
  let i = start
  if (((bytes.byteOffset + i) & 7) === 0 && end - i >= 8) {
    const words = (end - i) >>> 3
    const view = new BigUint64Array(bytes.buffer, bytes.byteOffset + i, words)
    for (let w = 0; w < words; w++) if (view[w] !== 0n) return false
    i += words << 3
  }
  for (; i < end; i++) if (bytes[i] !== 0) return false
  return true
}

/**
 * Reconstruct and cryptographically hash a `MerklePageFile` tree from a flat byte image, matching
 * `MerklePageFile.commit()` bit-for-bit using parallel WebCrypto hashing (`hashCasNodes`).
 * Returns the root hash, the lightweight manifest + interior structure nodes (for O(dirty) CoW
 * commits without writing thousands of unchanged leaves), and all hashes in the tree.
 */
export async function reconstructMerklePageTree(
  bytes: Uint8Array,
  pageSize: MerklePageSize = MERKLE_PAGE_SIZE,
): Promise<ReconstructedMerkleTree> {
  const byteLength = bytes.byteLength
  const pageCount = Math.ceil(byteLength / pageSize)
  const depth = requiredDepth(pageCount)
  const structureNodes: ReconstructedMerkleNode[] = []
  const allHashes = new Set<string>()

  // 1. Hash all non-zero pages in parallel batches (all-zero pages are sparse holes -> null).
  let level = new Map<number, string>()
  const leafPageByHash = new Map<string, number>()
  const nonZeroIndices: number[] = []
  for (let p = 0; p < pageCount; p++) {
    const start = p * pageSize
    const end = Math.min(start + pageSize, byteLength)
    if (!isZeroRange(bytes, start, end)) nonZeroIndices.push(p)
  }
  const LEAF_HASH_BATCH = 512
  for (let at = 0; at < nonZeroIndices.length; at += LEAF_HASH_BATCH) {
    const slice = nonZeroIndices.slice(at, at + LEAF_HASH_BATCH)
    const encodedBatch = slice.map(p => {
      const start = p * pageSize
      const end = Math.min(start + pageSize, byteLength)
      let pageBuf: Uint8Array
      if (end - start === pageSize) {
        pageBuf = bytes.subarray(start, end)
      } else {
        pageBuf = new Uint8Array(pageSize)
        pageBuf.set(bytes.subarray(start, end), 0)
      }
      return encodeCasNode(pageBuf, [])
    })
    const hashes = await hashCasNodes(encodedBatch)
    for (let i = 0; i < slice.length; i++) {
      const pageIdx = slice[i]!
      const hash = hashes[i]!
      level.set(pageIdx, hash)
      if (!leafPageByHash.has(hash)) leafPageByHash.set(hash, pageIdx)
      allHashes.add(hash)
    }
  }

  // 2. Build interior levels bottom-up (64-ary fanout, 2 KiB per interior node).
  for (let d = 1; d <= depth; d++) {
    const groups = new Map<number, Map<number, string>>()
    for (const [idx, hash] of level) {
      const parentIdx = Math.floor(idx / MERKLE_FANOUT)
      const slot = idx % MERKLE_FANOUT
      let g = groups.get(parentIdx)
      if (g === undefined) groups.set(parentIdx, g = new Map<number, string>())
      g.set(slot, hash)
    }
    const parentIndices = [...groups.keys()].sort((a, b) => a - b)
    const payloads: { readonly parentIdx: number; readonly buf: Uint8Array; readonly links: readonly string[]; readonly encoded: Uint8Array }[] = []
    for (const parentIdx of parentIndices) {
      const g = groups.get(parentIdx)!
      const buf = new Uint8Array(INTERIOR_NODE_BYTES)
      const linkSet = new Set<string>()
      for (const [slot, childHash] of g) {
        buf.set(hexToBytes(childHash), slot * HASH_BYTES)
        linkSet.add(childHash)
      }
      const links = [...linkSet].sort()
      payloads.push({ parentIdx, buf, links, encoded: encodeCasNode(buf, links) })
    }
    const hashes = payloads.length > 0 ? await hashCasNodes(payloads.map(p => p.encoded)) : []
    const nextLevel = new Map<number, string>()
    for (let i = 0; i < payloads.length; i++) {
      const p = payloads[i]!
      const hash = hashes[i]!
      nextLevel.set(p.parentIdx, hash)
      allHashes.add(hash)
      structureNodes.push({ hash, bytes: p.buf, links: p.links, encoded: p.encoded })
    }
    level = nextLevel
  }

  const treeRoot = level.get(0) ?? null
  const manifest: MerklePageManifest = { v: 1, pageSize, byteLength, depth, treeRoot }
  const manifestBytes = utf8(JSON.stringify(manifest))
  const manifestLinks = treeRoot === null ? [] : [treeRoot]
  const manifestEncoded = encodeCasNode(manifestBytes, manifestLinks)
  const [rootHash] = await hashCasNodes([manifestEncoded])
  allHashes.add(rootHash!)
  structureNodes.push({ hash: rootHash!, bytes: manifestBytes, links: manifestLinks, encoded: manifestEncoded })

  return { rootHash: rootHash!, manifest, structureNodes, allHashes: [...allHashes], leafPages: [...leafPageByHash.entries()] }
}

function isAllowedPageSize(value: unknown): value is MerklePageSize {
  return value === 4096 || value === 16384 || value === 65536
}

function assertNonNegativeSafeInt(value: number, code: string): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`${code}:${String(value)}`)
  }
}

function parseManifest(bytes: Uint8Array, expectedPageSize?: MerklePageSize): RootManifest {
  let parsed: unknown
  try {
    parsed = JSON.parse(decodeUtf8(bytes))
  } catch {
    throw new CasContentInvalidError('MERKLE_PAGE_MANIFEST_INVALID')
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new CasContentInvalidError('MERKLE_PAGE_MANIFEST_INVALID')
  }
  const m = parsed as Record<string, unknown>
  if (m['v'] !== 1 || !isAllowedPageSize(m['pageSize'])) {
    throw new CasContentInvalidError('MERKLE_PAGE_MANIFEST_INVALID')
  }
  if (expectedPageSize !== undefined && m['pageSize'] !== expectedPageSize) {
    throw new CasContentInvalidError('MERKLE_PAGE_SIZE_MISMATCH')
  }
  const byteLength = m['byteLength']
  const depth = m['depth']
  const treeRoot = m['treeRoot']
  if (
    typeof byteLength !== 'number' || !Number.isSafeInteger(byteLength) || byteLength < 0 ||
    typeof depth !== 'number' || !Number.isSafeInteger(depth) || depth < 0 || depth > MAX_MERKLE_DEPTH ||
    (treeRoot !== null && (typeof treeRoot !== 'string' || !HEX32.test(treeRoot)))
  ) {
    throw new CasContentInvalidError('MERKLE_PAGE_MANIFEST_INVALID')
  }
  // The depth is a function of the length: a shallower tree would wrap page indices onto other
  // pages, a deeper one would give one content two roots. An empty file has no tree.
  const pageCount = Math.ceil(byteLength / m['pageSize'])
  if (pageCount > MERKLE_FANOUT ** MAX_MERKLE_DEPTH || depth !== requiredDepth(pageCount) || (pageCount === 0 && treeRoot !== null)) {
    throw new CasContentInvalidError('MERKLE_PAGE_MANIFEST_INVALID')
  }
  return {
    v: 1,
    pageSize: m['pageSize'],
    byteLength,
    depth,
    treeRoot,
  }
}

/** The child an interior node's bytes name in `slot`, null for a hole. */
function childAt(interior: Uint8Array, slot: number): string | null {
  const hash = bytesToHex(interior.subarray(slot * HASH_BYTES, (slot + 1) * HASH_BYTES))
  return hash === ZERO_HASH ? null : hash
}

const zeroPages = new Map<number, Uint8Array>()
/** The one page of zeros of a size that every reader of a hole gets: never written to. */
function zeroPage(size: number): Uint8Array {
  let page = zeroPages.get(size)
  if (page === undefined) zeroPages.set(size, page = new Uint8Array(size))
  return page
}

function isZeroPage(page: Uint8Array): boolean {
  for (let i = 0; i < page.length; i++) if (page[i] !== 0) return false
  return true
}

function requiredDepth(pageCount: number): number {
  if (pageCount <= 1) return 0
  let cap = 1
  let depth = 0
  while (cap < pageCount) {
    cap *= MERKLE_FANOUT
    depth++
    if (depth > MAX_MERKLE_DEPTH) throw new Error('MERKLE_PAGE_MAX_DEPTH_EXCEEDED')
  }
  return depth
}

/** An authenticated, bounded page-file graph ready for an isolated synchronous executor. */
export interface MerklePageGraph {
  readonly nodes: readonly { readonly hash: string; readonly bytes: Uint8Array; readonly links: readonly string[] }[]
  /** Encoded payload, explicit links and fixed metadata accounting per distinct node. */
  readonly bytes: number
}

/**
 * Read and validate every typed page-file edge before execution. A child already present in
 * another input or in a warm CAS cache cannot repair an omitted manifest/interior link.
 * Sparse logical length does not allocate data: the budget counts actual distinct CAS nodes.
 */
export async function readMerklePageGraph(
  cas: ContentAddressedStore,
  rootHash: string,
  partition: CasPartition | 'any',
  options: { readonly maxBytes: number },
): Promise<MerklePageGraph> {
  if (!HEX32.test(rootHash)) throw new Error('MERKLE_PAGE_GRAPH_INVALID')
  const maxBytes = options.maxBytes
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new Error('MERKLE_PAGE_GRAPH_LIMIT_INVALID')
  const nodes = new Map<string, CasNode>()
  const validated = new Set<string>()
  let bytes = 0
  const load = async (hash: string): Promise<CasNode> => {
    const previous = nodes.get(hash)
    if (previous !== undefined) return previous
    const node = await cas.get(hash, partition)
    if (node === null) throw new CasMissingNodeError(hash, partition === 'any' ? 'private' : partition)
    const size = node.bytes.byteLength + node.links.length * 32 + 64
    if (!Number.isSafeInteger(size) || size > maxBytes - bytes) throw new Error('MERKLE_PAGE_GRAPH_LIMIT_EXCEEDED')
    bytes += size
    nodes.set(hash, node)
    return node
  }
  const checkLinks = (node: CasNode, expected: readonly string[]): void => {
    if (node.links.length !== expected.length || node.links.some((link, index) => link !== expected[index])) {
      throw new Error('MERKLE_PAGE_GRAPH_INVALID')
    }
  }
  const root = await load(rootHash)
  const manifest = parseManifest(root.bytes)
  checkLinks(root, manifest.treeRoot === null ? [] : [manifest.treeRoot])
  const visit = async (hash: string, depth: number): Promise<void> => {
    const key = `${depth}:${hash}`
    if (validated.has(key)) return
    validated.add(key)
    const node = await load(hash)
    if (depth === 0) {
      if (node.bytes.byteLength !== manifest.pageSize) throw new Error('MERKLE_PAGE_GRAPH_INVALID')
      checkLinks(node, [])
      return
    }
    if (node.bytes.byteLength !== INTERIOR_NODE_BYTES) throw new Error('MERKLE_PAGE_GRAPH_INVALID')
    const children = new Set<string>()
    for (let slot = 0; slot < MERKLE_FANOUT; slot++) {
      const child = bytesToHex(node.bytes.subarray(slot * HASH_BYTES, (slot + 1) * HASH_BYTES))
      if (child !== ZERO_HASH) children.add(child)
    }
    const links = [...children].sort()
    checkLinks(node, links)
    for (const child of links) await visit(child, depth - 1)
  }
  if (manifest.treeRoot !== null) await visit(manifest.treeRoot, manifest.depth)
  return { nodes: [...nodes].map(([hash, node]) => ({ hash, ...node })), bytes }
}

export interface MerklePageFileOptions {
  readonly dbRoot: string | null
  readonly cas: ContentAddressedStore
  readonly partition: CasPartition
  /** Explicit read partitions permitted by the Flow Rule (defaults to `['public']` when `partition === 'public'`, else `[partition, 'public']`). */
  readonly allowedReadPartitions?: readonly CasPartition[]
  /** Page size in bytes for a new file (default 4096). An existing `dbRoot` keeps its own; a different value here is `MERKLE_PAGE_SIZE_MISMATCH`. */
  readonly pageSize?: MerklePageSize
  /** Bounded clean-page LRU capacity (default 1024 pages). */
  readonly maxCachedPages?: number
  /** `parent`: the tree node linking `hash` (a reader can read its siblings ahead). */
  readonly onMissingCas: (hash: string, parent?: string) => never
  /** Optional verified in-memory leaf lookup (e.g. a streamed flat memory image) consulted before CAS on leaf reads. */
  readonly readLeaf?: (hash: string) => Uint8Array | null
}

/**
 * Pure Merkle-paged sparse virtual file backed by `ContentAddressedStore`.
 * - Fixed-size pages (4 KiB, 16 KiB, or 64 KiB) organized in a 64-way Merkle tree
 * - Every interior node stores explicit child links in CAS so `cas.reachable([root])` covers the full file
 * - Unchanged pages stay untouched; `commit()` writes only dirty pages + O(log_64 N) interior nodes
 * - Sparse holes and truncated tail regions deterministically read as zeros
 * - Reads only the partitions it is given (`allowedReadPartitions`; by default its own and public).
 *   This is partition hygiene, not isolation between logs: that comes from the log-scoped CAS the
 *   caller passes in
 */
export class MerklePageFile {
  readonly #baseCas: ContentAddressedStore
  readonly #cas: ContentAddressedStore
  readonly #allowedReadPartitions: readonly CasPartition[]
  readonly #writePartition: CasPartition
  readonly #onMissingCas: (hash: string, parent?: string) => never
  readonly #readLeaf: ((hash: string) => Uint8Array | null) | undefined
  readonly #pageSize: MerklePageSize
  readonly #maxCachedPages: number
  #baseRoot: string | null
  #baseTreeRoot: string | null = null
  #baseDepth = 0
  #baseByteLength = 0
  /** Base pages below this index still hold base content; a truncate lowers it, a commit resets it. */
  #baseLivePages = 0
  #byteLength = 0
  #dirtyPages = new Map<number, Uint8Array | null>()
  /** Dirty pages that are nodes already (`replacePage`): their bytes in `#dirtyPages` are the node's, never written to. */
  #prepared = new Map<number, PreparedCasNode>()
  #cleanPageCache = new Map<number, Uint8Array>()
  /** Interior nodes read so far, by hash (immutable): a page read walks the tree without the store. */
  #interiorCache = new Map<string, Uint8Array>()
  #mutated = false

  constructor(options: MerklePageFileOptions) {
    if (options.pageSize !== undefined && !isAllowedPageSize(options.pageSize)) {
      throw new Error(`MERKLE_PAGE_SIZE_INVALID:${String(options.pageSize)}`)
    }
    const maxCached = options.maxCachedPages ?? DEFAULT_MAX_CACHED_PAGES
    if (!Number.isSafeInteger(maxCached) || maxCached < 0) {
      throw new Error(`MERKLE_PAGE_CACHE_LIMIT_INVALID:${String(maxCached)}`)
    }
    this.#baseCas = options.cas
    this.#writePartition = options.partition
    this.#allowedReadPartitions = options.allowedReadPartitions ?? (options.partition === 'public' ? ['public'] : [options.partition, 'public'])
    this.#cas = createScopedCas(options.cas, {
      readPartitions: this.#allowedReadPartitions,
      writePartition: this.#writePartition,
    })
    this.#onMissingCas = options.onMissingCas
    this.#readLeaf = options.readLeaf
    this.#maxCachedPages = maxCached
    this.#baseRoot = options.dbRoot

    if (options.dbRoot !== null) {
      const node = this.#getNode(options.dbRoot)
      const manifest = parseManifest(node.bytes, options.pageSize)
      if (manifest.treeRoot !== null && !node.links.includes(manifest.treeRoot)) throw new CasContentInvalidError('MERKLE_PAGE_MANIFEST_INVALID')
      this.#pageSize = manifest.pageSize
      this.#baseTreeRoot = manifest.treeRoot
      this.#baseDepth = manifest.depth
      this.#baseByteLength = manifest.byteLength
      this.#baseLivePages = Math.ceil(manifest.byteLength / manifest.pageSize)
      this.#byteLength = manifest.byteLength
    } else {
      this.#pageSize = options.pageSize ?? MERKLE_PAGE_SIZE
    }
  }

  get byteLength(): number {
    return this.#byteLength
  }

  get pageSize(): MerklePageSize {
    return this.#pageSize
  }

  get baseRoot(): string | null {
    return this.#baseRoot
  }

  get dirtyPageCount(): number {
    return this.#dirtyPages.size
  }

  dirtyPageIndices(): readonly number[] {
    return [...this.#dirtyPages.keys()].sort((a, b) => a - b)
  }

  /** Create an isolated copy-on-write clone preserving all uncommitted dirty writes and deletions. */
  clone(casOverride?: ContentAddressedStore): MerklePageFile {
    const copy = new MerklePageFile({
      dbRoot: this.#baseRoot,
      cas: casOverride ?? this.#baseCas,
      partition: this.#writePartition,
      allowedReadPartitions: this.#allowedReadPartitions,
      pageSize: this.#pageSize,
      maxCachedPages: this.#maxCachedPages,
      onMissingCas: this.#onMissingCas,
      ...(this.#readLeaf !== undefined ? { readLeaf: this.#readLeaf } : {}),
    })
    copy.#baseTreeRoot = this.#baseTreeRoot
    copy.#baseDepth = this.#baseDepth
    copy.#baseByteLength = this.#baseByteLength
    copy.#baseLivePages = this.#baseLivePages
    copy.#byteLength = this.#byteLength
    copy.#mutated = this.#mutated
    for (const [idx, page] of this.#dirtyPages) {
      copy.#dirtyPages.set(idx, page === null ? null : page.slice())
    }
    return copy
  }

  #getNode(hash: string, parent?: string): { readonly bytes: Uint8Array; readonly links: readonly string[] } {
    return this.#heldNode(hash) ?? this.#onMissingCas(hash, parent)
  }

  #heldNode(hash: string): { readonly bytes: Uint8Array; readonly links: readonly string[] } | null {
    for (const p of this.#allowedReadPartitions) {
      const node = this.#cas.getSyncView !== undefined ? this.#cas.getSyncView(hash, p) : this.#cas.getSync(hash, p)
      if (node !== null) return node
    }
    return null
  }

  /**
   * An interior node's 64 child hashes, read once per file. Callers never mutate what this returns.
   * Its links are the children it names: one they leave out would not arrive with the file, so whether
   * it can be read, or kept in a changed file, would depend on the device.
   */
  #interior(hash: string, parent?: string): Uint8Array {
    const cached = this.#interiorCache.get(hash)
    if (cached !== undefined) return cached
    const { bytes, links } = this.#getNode(hash, parent)
    const known = new Set(links)
    let named = bytes.byteLength === INTERIOR_NODE_BYTES
    for (let slot = 0; named && slot < MERKLE_FANOUT; slot++) {
      const child = childAt(bytes, slot)
      named = child === null || known.has(child)
    }
    if (!named) throw new CasContentInvalidError('MERKLE_PAGE_INTERIOR_CORRUPT')
    if (this.#interiorCache.size >= MAX_CACHED_INTERIOR_NODES) {
      const oldest = this.#interiorCache.keys().next().value
      if (oldest !== undefined) this.#interiorCache.delete(oldest)
    }
    this.#interiorCache.set(hash, bytes)
    return bytes
  }

  #cacheCleanPage(pageIndex: number, page: Uint8Array): void {
    if (this.#maxCachedPages === 0) return
    if (this.#cleanPageCache.has(pageIndex)) {
      this.#cleanPageCache.delete(pageIndex)
    } else if (this.#cleanPageCache.size >= this.#maxCachedPages) {
      const oldest = this.#cleanPageCache.keys().next().value
      if (oldest !== undefined) this.#cleanPageCache.delete(oldest)
    }
    this.#cleanPageCache.set(pageIndex, page)
  }

  /** The leaf of a live page of the base, null for a hole, and the node that names it. */
  #leafOf(pageIndex: number): { readonly hash: string | null; readonly parent: string | undefined } {
    let hash = this.#baseTreeRoot, parent: string | undefined
    for (let depth = this.#baseDepth; depth > 0 && hash !== null; depth--) {
      const child = childAt(this.#interior(hash, parent), Math.floor(pageIndex / MERKLE_FANOUT ** (depth - 1)) % MERKLE_FANOUT)
      parent = hash
      hash = child
    }
    return { hash, parent }
  }

  #readCleanPage(pageIndex: number): Uint8Array {
    if (this.#baseTreeRoot === null || pageIndex >= this.#baseLivePages) {
      return new Uint8Array(this.#pageSize)
    }
    const cached = this.#cleanPageCache.get(pageIndex)
    if (cached !== undefined) {
      this.#cacheCleanPage(pageIndex, cached)
      return cached
    }
    const { hash, parent } = this.#leafOf(pageIndex)
    // A hole takes no room here either: callers copy a page before they change it
    if (hash === null) return zeroPage(this.#pageSize)
    const page = this.#readLeaf?.(hash) ?? this.#getNode(hash, parent).bytes
    if (page.byteLength !== this.#pageSize) throw new CasContentInvalidError('MERKLE_PAGE_LEAF_CORRUPT')
    this.#cacheCleanPage(pageIndex, page)
    return page
  }

  #getPage(pageIndex: number): Uint8Array {
    if (this.#dirtyPages.has(pageIndex)) {
      return this.#dirtyPages.get(pageIndex) ?? new Uint8Array(this.#pageSize)
    }
    return this.#readCleanPage(pageIndex)
  }

  /**
   * Compare in place without exposing the cached page or allocating a read buffer. A whole page that
   * the store does not hold in memory is compared by its hash: it is not loaded for this.
   */
  matchesPage(index: number, bytes: Uint8Array): boolean {
    assertNonNegativeSafeInt(index, 'MERKLE_PAGE_INVALID_OFFSET')
    const left = this.#byteLength - index * this.#pageSize
    if (left <= 0 || bytes.length !== Math.min(left, this.#pageSize)) return false
    if (bytes.length === this.#pageSize && index < this.#baseLivePages && !this.#dirtyPages.has(index) && !this.#cleanPageCache.has(index)) {
      const { hash } = this.#leafOf(index)
      if (hash !== null && (this.#readLeaf?.(hash) ?? this.#heldNode(hash)) === null) return computeCasHash(bytes) === hash
    }
    const page = this.#getPage(index)
    return equalBytes(bytes, bytes.length === page.length ? page : page.subarray(0, bytes.length))
  }

  /**
   * Put `bytes` in the place of a whole page of the base, unless it has them already: false then. One hash tells that and
   * names the page that `commit` stores. For a page the store holds in memory, equal bytes tell it without one.
   */
  replacePage(index: number, bytes: Uint8Array): boolean {
    assertNonNegativeSafeInt(index, 'MERKLE_PAGE_INVALID_OFFSET')
    const size = this.#pageSize
    if (bytes.length !== size || index >= this.#baseLivePages || (index + 1) * size > this.#byteLength || this.#dirtyPages.has(index)) {
      if (this.matchesPage(index, bytes)) return false
      this.writeFrom(index * size, bytes)
      return true
    }
    const { hash } = this.#leafOf(index)
    if (isZeroPage(bytes)) {
      if (hash === null) return false
      this.#dirtyPages.set(index, null)
    } else {
      const held = hash === null ? null : this.#cleanPageCache.get(index) ?? this.#readLeaf?.(hash) ?? this.#heldNode(hash)?.bytes
      if (held != null && equalBytes(bytes, held)) return false
      const prepared = prepareCasNode(bytes)
      if (prepared.hash === hash) return false
      this.#prepared.set(index, prepared)
      this.#dirtyPages.set(index, preparedCasBytes(prepared))
    }
    this.#cleanPageCache.delete(index)
    this.#mutated = true
    return true
  }

  /** A dirty page that may be written to. */
  #writablePage(index: number): Uint8Array | null | undefined {
    const page = this.#dirtyPages.get(index)
    if (page == null || !this.#prepared.delete(index)) return page
    const own = page.slice()
    this.#dirtyPages.set(index, own)
    return own
  }

  readInto(offset: number, dest: Uint8Array): boolean {
    assertNonNegativeSafeInt(offset, 'MERKLE_PAGE_INVALID_OFFSET')
    const amt = dest.length
    if (amt === 0) return true
    if (offset + amt > Number.MAX_SAFE_INTEGER) {
      throw new Error('MERKLE_PAGE_OFFSET_OVERFLOW')
    }
    if (offset >= this.#byteLength) {
      dest.fill(0)
      return false
    }
    let copied = 0
    while (copied < amt) {
      const pos = offset + copied
      if (pos >= this.#byteLength) {
        dest.fill(0, copied)
        return false
      }
      const pageIndex = Math.floor(pos / this.#pageSize)
      const pageOffset = pos % this.#pageSize
      const availInFile = this.#byteLength - pos
      const chunk = Math.min(amt - copied, this.#pageSize - pageOffset, availInFile)
      const page = this.#getPage(pageIndex)
      dest.set(page.subarray(pageOffset, pageOffset + chunk), copied)
      copied += chunk
    }
    return true
  }

  /** Convenience range read returning a freshly allocated Uint8Array of `length` bytes (zero-padded past EOF). */
  readRange(offset: number, length: number): Uint8Array {
    assertNonNegativeSafeInt(offset, 'MERKLE_PAGE_INVALID_OFFSET')
    assertNonNegativeSafeInt(length, 'MERKLE_PAGE_INVALID_LENGTH')
    const out = new Uint8Array(length)
    this.readInto(offset, out)
    return out
  }

  writeFrom(offset: number, src: Uint8Array): void {
    assertNonNegativeSafeInt(offset, 'MERKLE_PAGE_INVALID_OFFSET')
    if (offset + src.length > Number.MAX_SAFE_INTEGER) {
      throw new Error('MERKLE_PAGE_OFFSET_OVERFLOW')
    }
    this.#mutated = true
    let written = 0
    while (written < src.length) {
      const pos = offset + written
      const pageIndex = Math.floor(pos / this.#pageSize)
      const pageOffset = pos % this.#pageSize
      const chunk = Math.min(src.length - written, this.#pageSize - pageOffset)
      let page = this.#writablePage(pageIndex)
      if (page === undefined || page === null) {
        const fresh = new Uint8Array(this.#pageSize)
        if (page === undefined && chunk < this.#pageSize) {
          fresh.set(this.#readCleanPage(pageIndex))
        }
        page = fresh
        this.#dirtyPages.set(pageIndex, page)
      }
      page.set(src.subarray(written, written + chunk), pageOffset)
      written += chunk
    }
    if (offset + src.length > this.#byteLength) {
      this.#byteLength = offset + src.length
    }
  }

  truncate(newSize: number): void {
    assertNonNegativeSafeInt(newSize, 'MERKLE_PAGE_INVALID_SIZE')
    this.#mutated = true
    const newPages = Math.ceil(newSize / this.#pageSize)
    const prevByteLength = this.#byteLength
    this.#byteLength = newSize

    // When shrinking, zero the partial tail of the new final page, drop dirty pages past it, and
    // lower the base watermark: base pages past it read as holes and commit prunes them in
    // O(tree depth). The work never depends on how far the file reached (it may be sparse and huge).
    if (newSize < prevByteLength) {
      const tailOffset = newSize % this.#pageSize
      if (tailOffset !== 0 && newPages > 0) {
        const lastIdx = newPages - 1
        let lastPage = this.#writablePage(lastIdx)
        if (lastPage === undefined) {
          lastPage = this.#readCleanPage(lastIdx).slice()
          this.#dirtyPages.set(lastIdx, lastPage)
        } else if (lastPage === null) {
          lastPage = new Uint8Array(this.#pageSize)
          this.#dirtyPages.set(lastIdx, lastPage)
        }
        lastPage.fill(0, tailOffset)
      }
      for (const p of [...this.#dirtyPages.keys()]) {
        if (p >= newPages) {
          this.#dirtyPages.delete(p)
          this.#prepared.delete(p)
        }
      }
      this.#baseLivePages = Math.min(this.#baseLivePages, newPages)
    }
  }

  /** `hash` (a subtree of `depth` levels over pages from `baseIndex`) without its pages at or past `cut`. */
  #pruneFrom(hash: string | null, depth: number, baseIndex: number, cut: number): string | null {
    if (hash === null || cut <= baseIndex) return null
    if (depth === 0 || baseIndex + MERKLE_FANOUT ** depth <= cut) return hash
    const buf = this.#interior(hash).slice()
    const stride = MERKLE_FANOUT ** (depth - 1)
    let changed = false
    const links: string[] = []
    for (let slot = 0; slot < MERKLE_FANOUT; slot++) {
      const childSlice = buf.subarray(slot * HASH_BYTES, (slot + 1) * HASH_BYTES)
      const childHex = childAt(buf, slot)
      if (childHex === null) continue
      const next = this.#pruneFrom(childHex, depth - 1, baseIndex + slot * stride, cut)
      if (next !== childHex) {
        changed = true
        if (next === null) childSlice.fill(0)
        else childSlice.set(hexToBytes(next))
      }
      if (next !== null) links.push(next)
    }
    if (!changed) return hash
    if (links.length === 0) return null
    return this.#cas.putSync(buf, links, this.#writePartition)
  }

  /** Commit all dirty pages into CAS and return the new 32-byte manifest root hash. */
  commit(): string {
    if (!this.#mutated && this.#baseRoot !== null) return this.#baseRoot

    const pageCount = Math.ceil(this.#byteLength / this.#pageSize)
    if (pageCount === 0) {
      const manifest: RootManifest = {
        v: 1,
        pageSize: this.#pageSize,
        byteLength: 0,
        depth: 0,
        treeRoot: null,
      }
      const root = this.#cas.putSync(utf8(JSON.stringify(manifest)), [], this.#writePartition)
      this.#baseRoot = root
      this.#baseTreeRoot = null
      this.#baseDepth = 0
      this.#baseByteLength = 0
      this.#baseLivePages = 0
      this.#dirtyPages.clear()
    this.#prepared.clear()
      this.#cleanPageCache.clear()
      this.#mutated = false
      return root
    }

    const targetDepth = requiredDepth(pageCount)
    // Lift existing tree root if depth grew
    let startTreeRoot = this.#baseTreeRoot
    let curDepth = this.#baseDepth
    while (curDepth < targetDepth && startTreeRoot !== null) {
      const buf = new Uint8Array(INTERIOR_NODE_BYTES)
      buf.set(hexToBytes(startTreeRoot), 0)
      startTreeRoot = this.#cas.putSync(buf, [startTreeRoot], this.#writePartition)
      curDepth++
    }
    // Descend if tree shrank via truncate
    while (curDepth > targetDepth && startTreeRoot !== null) {
      startTreeRoot = childAt(this.#interior(startTreeRoot), 0)
      curDepth--
    }

    // Base pages a truncate cut off become holes
    startTreeRoot = this.#pruneFrom(startTreeRoot, targetDepth, 0, this.#baseLivePages)

    // Build leaf hash map for dirty pages within the target tree capacity
    const treeCapacity = MERKLE_FANOUT ** targetDepth
    const dirtyLeaves = new Map<number, string | null>()
    for (const [pageIdx, pageBytes] of this.#dirtyPages) {
      if (pageIdx >= treeCapacity) continue
      // An all-zero page is a hole: the root is a function of the bytes, never of how they were written.
      if (pageIdx >= pageCount || pageBytes === null || isZeroPage(pageBytes)) {
        dirtyLeaves.set(pageIdx, null)
      } else {
        const prepared = this.#prepared.get(pageIdx)
        dirtyLeaves.set(pageIdx, prepared === undefined ? this.#cas.putSync(pageBytes, [], this.#writePartition) : this.#cas.putPreparedSync(prepared, this.#writePartition))
      }
    }

    const updateSubtree = (
      existingHash: string | null,
      depth: number,
      baseIndex: number,
      updates: Map<number, string | null>,
    ): string | null => {
      if (updates.size === 0) return existingHash
      if (depth === 0) {
        // Explicit `null` means delete leaf; never fall back to `existingHash`.
        return updates.has(baseIndex) ? updates.get(baseIndex)! : existingHash
      }
      const stride = MERKLE_FANOUT ** (depth - 1)
      const bySlot = new Map<number, Map<number, string | null>>()
      for (const [idx, val] of updates) {
        const slot = Math.floor((idx - baseIndex) / stride)
        let sub = bySlot.get(slot)
        if (sub === undefined) {
          sub = new Map()
          bySlot.set(slot, sub)
        }
        sub.set(idx, val)
      }

      let buf: Uint8Array
      if (existingHash === null) {
        buf = new Uint8Array(INTERIOR_NODE_BYTES)
      } else {
        buf = this.#interior(existingHash).slice()
      }

      for (const [slot, subUpdates] of bySlot) {
        const childSlice = buf.subarray(slot * HASH_BYTES, (slot + 1) * HASH_BYTES)
        const nextChild = updateSubtree(childAt(buf, slot), depth - 1, baseIndex + slot * stride, subUpdates)
        if (nextChild === null) childSlice.fill(0)
        else childSlice.set(hexToBytes(nextChild))
      }

      const links: string[] = []
      for (let slot = 0; slot < MERKLE_FANOUT; slot++) {
        const hex = bytesToHex(buf.subarray(slot * HASH_BYTES, (slot + 1) * HASH_BYTES))
        if (hex !== ZERO_HASH) links.push(hex)
      }
      if (links.length === 0) return null
      return this.#cas.putSync(buf, links, this.#writePartition)
    }

    const nextTreeRoot = updateSubtree(startTreeRoot, targetDepth, 0, dirtyLeaves)
    const manifest: RootManifest = {
      v: 1,
      pageSize: this.#pageSize,
      byteLength: this.#byteLength,
      depth: targetDepth,
      treeRoot: nextTreeRoot,
    }
    const nextRoot = this.#cas.putSync(
      utf8(JSON.stringify(manifest)),
      nextTreeRoot === null ? [] : [nextTreeRoot],
      this.#writePartition,
    )

    this.#baseRoot = nextRoot
    this.#baseTreeRoot = nextTreeRoot
    this.#baseDepth = targetDepth
    this.#baseByteLength = this.#byteLength
    this.#baseLivePages = pageCount
    this.#dirtyPages.clear()
    this.#prepared.clear()
    this.#cleanPageCache.clear()
    this.#mutated = false
    return nextRoot
  }
}

export interface MerkleDbDiff {
  readonly baseRoot: string | null
  readonly nextRoot: string | null
  readonly baseByteLength: number
  readonly nextByteLength: number
  readonly addedPages: readonly number[]
  readonly removedPages: readonly number[]
  readonly modifiedPages: readonly number[]
  readonly totalChangedPages: number
}

/**
 * Result of streaming a whole Merkle page file asynchronously (`readMerklePageFile`).
 * `readSizes` lists the exact byte length of every CAS node a sequential `MerklePageFile.readRange`
 * visits (manifest, each distinct non-zero interior node, and each non-zero leaf page), so
 * metered sandboxes charge identical `pageReads` and fuel whether read cold or warm.
 */
export interface ReadMerklePageFileResult {
  readonly bytes: Uint8Array
  readonly readSizes: readonly number[]
}

/**
 * Stream a whole Merkle page file directly from CAS into one contiguous buffer without polluting
 * the synchronous LRU cache or re-reading prefixes on demand-page faults. Returns `null` if any
 * node of the file is absent from the store.
 */
export async function readMerklePageFile(
  cas: ContentAddressedStore,
  rootHash: string,
  allowedReadPartitions: readonly CasPartition[],
  expectedPageSize?: MerklePageSize,
): Promise<ReadMerklePageFileResult | null> {
  const getNodes = async (hashes: readonly string[]): Promise<(CasNode | null)[]> => {
    const out = new Array<CasNode | null>(hashes.length).fill(null)
    let missing: number[] = []
    for (let i = 0; i < hashes.length; i++) {
      const hash = hashes[i]!
      let hit: CasNode | null = null
      for (const p of allowedReadPartitions) {
        hit = cas.getSyncView !== undefined ? cas.getSyncView(hash, p) : cas.getSync(hash, p)
        if (hit !== null) break
      }
      if (hit !== null) out[i] = hit
      else missing.push(i)
    }
    for (const p of allowedReadPartitions) {
      if (missing.length === 0) break
      const loaded = await cas.getMany(missing.map(i => hashes[i]!), p, { cache: false, view: true })
      const stillMissing: number[] = []
      for (let j = 0; j < missing.length; j++) {
        const node = loaded[j] ?? null
        if (node !== null) out[missing[j]!] = node
        else stillMissing.push(missing[j]!)
      }
      missing = stillMissing
    }
    return out
  }

  const manifestNode = (await getNodes([rootHash]))[0] ?? null
  if (manifestNode === null) return null
  const manifest = parseManifest(manifestNode.bytes, expectedPageSize)
  const readSizes: number[] = [manifestNode.bytes.byteLength]
  const out = new Uint8Array(manifest.byteLength)
  if (manifest.treeRoot === null || manifest.byteLength === 0) {
    return { bytes: out, readSizes }
  }

  const livePages = Math.ceil(manifest.byteLength / manifest.pageSize)
  type LevelItem = { readonly hash: string; readonly basePageIndex: number }
  let level: LevelItem[] = [{ hash: manifest.treeRoot, basePageIndex: 0 }]
  const seenInteriors = new Map<string, Uint8Array>()

  for (let d = manifest.depth; d > 0; d--) {
    const stride = MERKLE_FANOUT ** (d - 1)
    const missingHashes: string[] = []
    for (const item of level) {
      if (!seenInteriors.has(item.hash)) {
        seenInteriors.set(item.hash, new Uint8Array(0))
        missingHashes.push(item.hash)
      }
    }
    for (let offset = 0; offset < missingHashes.length; offset += CAS_NODES_AT_ONCE) {
      const batch = missingHashes.slice(offset, offset + CAS_NODES_AT_ONCE)
      const nodes = await getNodes(batch)
      for (let i = 0; i < batch.length; i++) {
        const node = nodes[i]
        if (node === null || node === undefined) return null
        if (node.bytes.byteLength !== INTERIOR_NODE_BYTES) throw new CasContentInvalidError('MERKLE_PAGE_INTERIOR_CORRUPT')
        seenInteriors.set(batch[i]!, node.bytes)
        readSizes.push(node.bytes.byteLength)
      }
    }
    const nextLevel: LevelItem[] = []
    for (const item of level) {
      const bytes = seenInteriors.get(item.hash)!
      for (let slot = 0; slot < MERKLE_FANOUT; slot++) {
        const childBase = item.basePageIndex + slot * stride
        if (childBase >= livePages) break
        const hex = bytesToHex(bytes.subarray(slot * HASH_BYTES, (slot + 1) * HASH_BYTES))
        if (hex !== ZERO_HASH) nextLevel.push({ hash: hex, basePageIndex: childBase })
      }
    }
    level = nextLevel
  }

  // Deduplicate disk fetches for identical leaf hashes, while recording one read charge per
  // live non-zero page index (matching sequential MerklePageFile.readRange).
  const leafByHash = new Map<string, number[]>()
  for (const item of level) {
    if (item.basePageIndex >= livePages) continue
    let indices = leafByHash.get(item.hash)
    if (indices === undefined) {
      indices = []
      leafByHash.set(item.hash, indices)
    }
    indices.push(item.basePageIndex)
  }
  const uniqueLeafHashes = [...leafByHash.keys()]
  for (let offset = 0; offset < uniqueLeafHashes.length; offset += CAS_NODES_AT_ONCE) {
    const batch = uniqueLeafHashes.slice(offset, offset + CAS_NODES_AT_ONCE)
    const nodes = await getNodes(batch)
    for (let i = 0; i < batch.length; i++) {
      const node = nodes[i]
      if (node === null || node === undefined) return null
      if (node.bytes.byteLength !== manifest.pageSize) throw new CasContentInvalidError('MERKLE_PAGE_LEAF_CORRUPT')
      for (const pageIndex of leafByHash.get(batch[i]!)!) {
        const destOffset = pageIndex * manifest.pageSize
        const len = Math.min(manifest.pageSize, manifest.byteLength - destOffset)
        out.set(node.bytes.subarray(0, len), destOffset)
        readSizes.push(manifest.pageSize)
      }
    }
  }

  return { bytes: out, readSizes }
}

/**
 * Bring the nodes that the pages `pageIndices` of the page file `rootHash` read into `cas`: the
 * manifest, the interior nodes on their paths and their leaves, one tree level at a time. Each
 * level's missing nodes go to `fetch` in one call, so a cold read of `k` pages costs the depth of
 * the tree in requests instead of one per node. Nothing else is fetched: no sibling, no subtree.
 * Best effort: a node `fetch` does not bring is skipped, and a reader that needs it faults on it as
 * before. Fetching changes what the store holds, never what a read of the file returns or charges.
 * Without `leaves` it stops at the nodes above them: all that writing or comparing whole pages needs.
 * Returns how many nodes were missing and asked for.
 */
export async function prefetchMerklePages(
  cas: ContentAddressedStore,
  rootHash: string,
  pageIndices: readonly number[],
  options: {
    readonly partition: CasPartition
    readonly fetch: (hashes: readonly string[]) => Promise<unknown>
    readonly leaves?: boolean
  },
): Promise<number> {
  if (!HEX32.test(rootHash)) return 0
  const { partition, fetch } = options
  let asked = 0
  /** The nodes of `hashes`, fetching those the store lacks in one call. */
  const level = async (hashes: readonly string[]): Promise<Map<string, CasNode>> => {
    const out = new Map<string, CasNode>()
    const missing: string[] = []
    const loaded = await cas.getMany(hashes, partition, { view: true })
    for (let i = 0; i < hashes.length; i++) {
      const node = loaded[i] ?? null
      if (node === null) missing.push(hashes[i]!)
      else out.set(hashes[i]!, node)
    }
    if (missing.length > 0) {
      asked += missing.length
      await fetch(missing).catch(() => {})
      const refetched = await cas.getMany(missing, partition, { view: true })
      for (let i = 0; i < missing.length; i++) {
        const node = refetched[i] ?? null
        if (node !== null) out.set(missing[i]!, node)
      }
    }
    return out
  }
  const manifestNode = (await level([rootHash])).get(rootHash)
  if (manifestNode === undefined) return asked
  let manifest: RootManifest
  try { manifest = parseManifest(manifestNode.bytes) } catch { return asked }
  if (manifest.treeRoot === null) return asked
  const livePages = Math.ceil(manifest.byteLength / manifest.pageSize)
  const wanted = [...new Set(pageIndices.filter(i => Number.isSafeInteger(i) && i >= 0 && i < livePages))]
  if (wanted.length === 0) return asked
  // Each node of the current level, with the wanted pages below it
  let frontier = new Map<string, number[]>([[manifest.treeRoot, wanted]])
  for (let depth = manifest.depth; depth > 0; depth--) {
    const nodes = await level([...frontier.keys()])
    const stride = MERKLE_FANOUT ** (depth - 1)
    const next = new Map<string, number[]>()
    for (const [hash, pages] of frontier) {
      const node = nodes.get(hash)
      if (node === undefined || node.bytes.byteLength !== INTERIOR_NODE_BYTES) continue
      for (const page of pages) {
        const slot = Math.floor(page / stride) % MERKLE_FANOUT
        const child = bytesToHex(node.bytes.subarray(slot * HASH_BYTES, (slot + 1) * HASH_BYTES))
        if (child === ZERO_HASH) continue
        let below = next.get(child)
        if (below === undefined) next.set(child, below = [])
        below.push(page)
      }
    }
    frontier = next
  }
  // The leaves: what they are is all a reader needs of them
  if (frontier.size > 0 && options.leaves !== false) await level([...frontier.keys()])
  return asked
}

/**
 * Walk two 64-way Merkle page trees in lockstep, skipping identical subtree hashes in O(1),
 * and return the exact list of added, removed, and modified page indices.
 */
export function diffMerklePageRoots(
  cas: Pick<ContentAddressedStore, 'getSync'> & { getSyncView?: ContentAddressedStore['getSyncView'] },
  baseRoot: string | null,
  nextRoot: string | null,
  partition: CasPartition | 'any' = 'any',
): MerkleDbDiff {
  const readNode = (hash: string): CasNode | null =>
    cas.getSyncView !== undefined ? cas.getSyncView(hash, partition) : cas.getSync(hash, partition)
  if (baseRoot === nextRoot) {
    let byteLength = 0
    if (baseRoot !== null) {
      const node = readNode(baseRoot)
      // Never a guess from what this replica happens to hold: the caller fetches the node and retries
      if (node === null) throw new Error(`MERKLE_PAGE_MISSING_ROOT:${baseRoot}`)
      byteLength = parseManifest(node.bytes).byteLength
    }
    return {
      baseRoot,
      nextRoot,
      baseByteLength: byteLength,
      nextByteLength: byteLength,
      addedPages: [],
      removedPages: [],
      modifiedPages: [],
      totalChangedPages: 0,
    }
  }

  const readManifest = (root: string | null, fallbackSize: MerklePageSize): RootManifest => {
    if (root === null) return { v: 1, pageSize: fallbackSize, byteLength: 0, depth: 0, treeRoot: null }
    const node = readNode(root)
    if (node === null) throw new Error(`MERKLE_PAGE_MISSING_ROOT:${root}`)
    return parseManifest(node.bytes)
  }

  const firstMan = baseRoot !== null
    ? readManifest(baseRoot, MERKLE_PAGE_SIZE)
    : readManifest(nextRoot, MERKLE_PAGE_SIZE)
  const pageSize = firstMan.pageSize
  const baseMan = baseRoot !== null ? firstMan : readManifest(null, pageSize)
  const nextMan = nextRoot !== null ? readManifest(nextRoot, pageSize) : readManifest(null, pageSize)
  if (baseMan.pageSize !== nextMan.pageSize) {
    throw new Error('MERKLE_PAGE_SIZE_MISMATCH')
  }

  const basePages = Math.ceil(baseMan.byteLength / pageSize)
  const nextPages = Math.ceil(nextMan.byteLength / pageSize)

  // Fast subtree walk when depths match; lift virtual tree if depths differ
  const maxDepth = Math.max(baseMan.depth, nextMan.depth)
  const addedPages: number[] = []
  const removedPages: number[] = []
  const modifiedPages: number[] = []

  const getChildHash = (nodeHash: string | null, depth: number, actualDepth: number, slot: number): string | null => {
    if (nodeHash === null) return null
    if (depth > actualDepth) {
      return slot === 0 ? nodeHash : null
    }
    const node = readNode(nodeHash)
    if (node === null) throw new Error(`MERKLE_PAGE_MISSING_NODE:${nodeHash}`)
    if (node.bytes.byteLength !== INTERIOR_NODE_BYTES) {
      throw new CasContentInvalidError('MERKLE_PAGE_INTERIOR_CORRUPT')
    }
    const hex = bytesToHex(node.bytes.subarray(slot * HASH_BYTES, (slot + 1) * HASH_BYTES))
    return hex === ZERO_HASH ? null : hex
  }

  const walk = (
    hashA: string | null,
    depthA: number,
    hashB: string | null,
    depthB: number,
    depth: number,
    baseIdx: number,
  ): void => {
    if (hashA === hashB && depthA === depthB) return
    if (hashA === null && hashB === null) return
    if (depth === 0) {
      const inA = baseIdx < basePages && hashA !== null
      const inB = baseIdx < nextPages && hashB !== null
      if (!inA && inB) addedPages.push(baseIdx)
      else if (inA && !inB) removedPages.push(baseIdx)
      else if (inA && inB && hashA !== hashB) modifiedPages.push(baseIdx)
      return
    }
    const stride = MERKLE_FANOUT ** (depth - 1)
    const maxPages = Math.max(basePages, nextPages)
    for (let slot = 0; slot < MERKLE_FANOUT; slot++) {
      const childBase = baseIdx + slot * stride
      if (childBase >= maxPages) break
      const childA = getChildHash(hashA, depth, depthA, slot)
      const childB = getChildHash(hashB, depth, depthB, slot)
      const nextDepthA = depth > depthA ? depthA : depth - 1
      const nextDepthB = depth > depthB ? depthB : depth - 1
      walk(childA, nextDepthA, childB, nextDepthB, depth - 1, childBase)
    }
  }

  walk(baseMan.treeRoot, baseMan.depth, nextMan.treeRoot, nextMan.depth, maxDepth, 0)
  return {
    baseRoot,
    nextRoot,
    baseByteLength: baseMan.byteLength,
    nextByteLength: nextMan.byteLength,
    addedPages,
    removedPages,
    modifiedPages,
    totalChangedPages: addedPages.length + removedPages.length + modifiedPages.length,
  }
}

export interface ScopedCasOptions {
  readonly readPartitions: readonly CasPartition[]
  readonly writePartition: CasPartition | null
}

/**
 * Wrap a `ContentAddressedStore` in an explicitly attenuated partition capability handle.
 * Prevents callers from bypassing confidentiality boundaries via `readPartition: 'any'`
 * or writing to an unauthorized partition.
 */
export function createScopedCas(
  baseCas: ContentAddressedStore,
  options: ScopedCasOptions,
): ContentAddressedStore {
  const allowedReads = new Set<CasPartition>(options.readPartitions)
  const resolveReadPartition = (requested: CasPartition | 'any'): CasPartition[] => {
    if (requested === 'any') return [...allowedReads]
    if (!allowedReads.has(requested)) {
      throw new Error(`CAS_READ_PARTITION_FORBIDDEN:${requested}`)
    }
    return [requested]
  }
  const assertWritePartition = (requested: CasPartition): CasPartition => {
    if (options.writePartition === null || requested !== options.writePartition) {
      throw new Error(`CAS_WRITE_PARTITION_FORBIDDEN:${requested}`)
    }
    return options.writePartition
  }

  return {
    getSyncView(hash: string, partition: CasPartition | 'any' = 'any'): CasNode | null {
      for (const p of resolveReadPartition(partition)) {
        const node = baseCas.getSyncView !== undefined ? baseCas.getSyncView(hash, p) : baseCas.getSync(hash, p)
        if (node !== null) return node
      }
      return null
    },
    getSync(hash: string, partition: CasPartition | 'any' = 'any'): CasNode | null {
      for (const p of resolveReadPartition(partition)) {
        const node = baseCas.getSync(hash, p)
        if (node !== null) return node
      }
      return null
    },
    async get(hash: string, partition: CasPartition | 'any' = 'any'): Promise<CasNode | null> {
      for (const p of resolveReadPartition(partition)) {
        const node = await baseCas.get(hash, p)
        if (node !== null) return node
      }
      return null
    },
    hasSync(hash: string, partition: CasPartition | 'any' = 'any'): boolean {
      for (const p of resolveReadPartition(partition)) {
        if (baseCas.hasSync(hash, p)) return true
      }
      return false
    },
    putSync(bytes: Uint8Array, links: readonly string[] = [], partition: CasPartition = options.writePartition ?? 'private'): string {
      return baseCas.putSync(bytes, links, assertWritePartition(partition))
    },
    putPreparedSync(prepared: PreparedCasNode, partition: CasPartition = options.writePartition ?? 'private'): string {
      const part = assertWritePartition(partition)
      // A store that only counts what is put (`pages-bridge.ts`) knows no prepared nodes
      return baseCas.putPreparedSync !== undefined ? baseCas.putPreparedSync(prepared, part) : baseCas.putSync(preparedCasBytes(prepared), [], part)
    },
    async put(bytes: Uint8Array, links: readonly string[] = [], partition: CasPartition = options.writePartition ?? 'private'): Promise<string> {
      return baseCas.put(bytes, links, assertWritePartition(partition))
    },
  } as unknown as ContentAddressedStore
}
