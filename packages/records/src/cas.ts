import {
  assertCanonicalCbor,
  bytesToHex,
  copyBytes,
  decodeCanonicalCbor,
  DEFAULT_DECODE_LIMITS,
  encodeCanonicalCbor,
  equalBytes,
  hashDomainSync,
  hexToBytes,
  type CborValue,
} from '@chronolog/canonical'
import { deleteBytesMany, writeBytesMany, type BytesStore, type BytesStoreEntry } from './bytes-store.js'

export type CasPartition = 'public' | 'private'

export interface CasNode {
  readonly bytes: Uint8Array
  readonly links: readonly string[]
}

const PREPARED_NODE = Symbol('chronolog.preparedCasNode')
/** An immutable, already encoded and hashed node; constructing one does not store it anywhere. */
export interface PreparedCasNode {
  readonly hash: string
  readonly byteLength: number
  readonly [PREPARED_NODE]: true
}
interface PreparedNodeData { readonly encoded: Uint8Array; readonly node: CasNode }
const preparedNodes = new WeakMap<PreparedCasNode, PreparedNodeData>()

function preparedData(prepared: PreparedCasNode): PreparedNodeData {
  const data = preparedNodes.get(prepared)
  if (data === undefined) throw new Error('CAS_PREPARED_NODE_INVALID')
  return data
}

export interface CasOptions {
  readonly store: BytesStore
  readonly prefix?: string
  readonly maxCacheEntries?: number
  /** Byte bound of the in-memory read cache (encoded plus decoded bytes; default 64 MiB). */
  readonly maxCacheBytes?: number
  readonly maxChunkBytes?: number
}

/** Default byte bound of a store's in-memory read cache (`CasOptions.maxCacheBytes`). */
export const DEFAULT_CAS_CACHE_BYTES = 64 * 1024 * 1024

interface CacheEntry {
  readonly hash: string
  readonly encoded: Uint8Array
  node: CasNode | null
  readonly partitions: Set<CasPartition>
  /** Bytes this entry holds (encoded, plus the decoded copy once decoded). */
  size: number
}

const HEX32 = /^[0-9a-f]{64}$/u

// Verification can reuse a prior SHA only for exactly equal immutable bytes. This is host work,
// not a claim that any store holds the node or that a caller may read a partition. The separate
// bound avoids keeping large content transfers alive or displacing a store's useful read pages.
const MAX_VERIFIED_NODES = 16_384
const MAX_VERIFIED_BYTES = 16 * 1024 * 1024
const MAX_VERIFIED_NODE_BYTES = 128 * 1024
const verifiedNodes = new Map<string, Uint8Array>()
let verifiedBytes = 0

/** `encoded` is the private snapshot used to calculate `hash`, never a caller-owned buffer. */
function rememberVerifiedBytes(hash: string, encoded: Uint8Array): void {
  if (encoded.byteLength > MAX_VERIFIED_NODE_BYTES) return
  const previous = verifiedNodes.get(hash)
  if (previous !== undefined) {
    verifiedNodes.delete(hash)
    verifiedBytes -= previous.byteLength + 256
  }
  verifiedNodes.set(hash, encoded)
  verifiedBytes += encoded.byteLength + 256
  while (verifiedNodes.size > MAX_VERIFIED_NODES || verifiedBytes > MAX_VERIFIED_BYTES) {
    const oldest = verifiedNodes.keys().next().value!
    verifiedBytes -= verifiedNodes.get(oldest)!.byteLength + 256
    verifiedNodes.delete(oldest)
  }
}

/** Return the actual hash; an expected hash only selects an exact-byte comparison candidate. */
function hashAgainstExpected(expected: string, encoded: Uint8Array): string {
  const known = verifiedNodes.get(expected)
  if (known !== undefined && equalBytes(known, encoded)) {
    verifiedNodes.delete(expected)
    verifiedNodes.set(expected, known)
    return expected
  }
  return hashCasNode(encoded)
}

function assertHashHex(hash: string): void {
  if (!HEX32.test(hash)) throw new Error(`CAS_HASH_INVALID: ${hash}`)
}

/**
 * Canonical encoding of an explicit-link CAS DAG node.
 * Node hash = hashDomainSync('cas', canonicalCbor([bytes, sortedUniqueLinkBytes])).
 */
export function encodeCasNode(bytes: Uint8Array, links: readonly string[] = []): Uint8Array {
  const unique = [...new Set(links)].sort()
  for (const hash of unique) assertHashHex(hash)
  const linkBytes: readonly CborValue[] = unique.map(h => hexToBytes(h))
  return encodeCanonicalCbor([bytes, linkBytes])
}

export function decodeCasNode(encoded: Uint8Array): CasNode {
  const decoded = assertCanonicalCbor(encoded, DEFAULT_DECODE_LIMITS)
  if (!Array.isArray(decoded) || decoded.length !== 2) throw new Error('CAS_NODE_INVALID')
  const [bytes, rawLinks] = (decoded as unknown) as readonly [CborValue, CborValue]
  if (!(bytes instanceof Uint8Array) || !Array.isArray(rawLinks)) throw new Error('CAS_NODE_INVALID')
  const links: string[] = []
  for (const item of rawLinks) {
    if (!(item instanceof Uint8Array) || item.length !== 32) throw new Error('CAS_NODE_LINK_INVALID')
    links.push(bytesToHex(item))
  }
  return { bytes: copyBytes(bytes), links }
}

function decodeCasNodeTrusted(encoded: Uint8Array): CasNode {
  const decoded = decodeCanonicalCbor(encoded, DEFAULT_DECODE_LIMITS)
  if (!Array.isArray(decoded) || decoded.length !== 2) throw new Error('CAS_NODE_INVALID')
  const [bytes, rawLinks] = (decoded as unknown) as readonly [CborValue, CborValue]
  if (!(bytes instanceof Uint8Array) || !Array.isArray(rawLinks)) throw new Error('CAS_NODE_INVALID')
  const links: string[] = []
  for (const item of rawLinks) {
    if (!(item instanceof Uint8Array) || item.length !== 32) throw new Error('CAS_NODE_LINK_INVALID')
    links.push(bytesToHex(item))
  }
  return { bytes, links }
}

export function hashCasNode(encoded: Uint8Array): string {
  // Capture before hashing so a shared caller buffer cannot change the verification evidence
  // between the digest calculation and memo publication.
  const captured = encoded.byteLength <= MAX_VERIFIED_NODE_BYTES ? copyBytes(encoded) : null
  const hash = bytesToHex(hashDomainSync('cas', captured ?? encoded))
  if (captured !== null) rememberVerifiedBytes(hash, captured)
  return hash
}

export function computeCasHash(bytes: Uint8Array, links: readonly string[] = []): string {
  return hashCasNode(encodeCasNode(bytes, links))
}

/** Copy mutable inputs once so callers can safely reuse the same canonical node across writes. */
export function prepareCasNode(bytes: Uint8Array, links: readonly string[] = []): PreparedCasNode {
  const node: CasNode = { bytes: copyBytes(bytes), links: [...new Set(links)].sort() }
  const encoded = encodeCasNode(node.bytes, node.links)
  const prepared: PreparedCasNode = Object.freeze({ hash: hashCasNode(encoded), byteLength: node.bytes.byteLength, [PREPARED_NODE]: true as const })
  preparedNodes.set(prepared, { encoded, node })
  return prepared
}

/**
 * Pure content-addressed DAG store backed by BytesStore.
 * Supports:
 * - Synchronous in-memory cache + staged batch writes during suffix replay
 * - Public vs. private partition isolation (so public control ops never read private chunks)
 * - Exact mark-and-sweep GC over explicit node links
 */
/** Nodes `ensureLoaded` reads ahead below a faulted node (see `#prefetchLinks`). */
const FAULT_PREFETCH_NODES = 512

export class ContentAddressedStore {
  readonly #store: BytesStore
  readonly #prefix: string
  readonly #maxCacheEntries: number
  readonly #maxChunkBytes: number
  /** `node` is decoded lazily: nodes preloaded on cold open are only decoded when first read. */
  /** LRU read cache, bounded by entries and by bytes. */
  readonly #cache = new Map<string, CacheEntry>()
  #cacheBytes = 0
  readonly #maxCacheBytes: number
  readonly #staged = new Map<string, { readonly encoded: Uint8Array; readonly node: CasNode; readonly partitions: Set<CasPartition> }>()
  readonly #known = new Map<string, Set<CasPartition>>()
  readonly #pinned = new Set<string>()
  /** Open staged batches (kernels replaying concurrently on one store each hold one). */
  #batchDepth = 0
  #gcInProgress = false
  /**
   * True when the persisted index is partial (`markPartial`: a warm open that did not list the
   * store's CAS keys). Lookups then fall through to the store; whatever needs every persisted
   * node (GC, `deleteNodes`, exports of every known node) lists the keys once (`indexAll`).
   */
  #partial = false

  constructor(options: CasOptions) {
    this.#store = options.store
    this.#prefix = options.prefix ?? 'cas/'
    this.#maxCacheEntries = options.maxCacheEntries ?? 4096
    this.#maxCacheBytes = options.maxCacheBytes ?? DEFAULT_CAS_CACHE_BYTES
    this.#maxChunkBytes = options.maxChunkBytes ?? 4 * 1024 * 1024
  }

  #key(partition: CasPartition, hash: string): string {
    return `${this.#prefix}${partition === 'public' ? 'pub' : 'priv'}/${hash}`
  }

  #nodeOf(entry: CacheEntry): CasNode {
    // Entries are keyed by their content hash (checked on put, trusted for this device's own store
    // on preload), so a plain structural decode suffices here.
    if (entry.node === null) {
      entry.node = decodeCasNodeTrusted(entry.encoded)
      if (this.#cache.get(entry.hash) === entry) {
        entry.size += entry.node.bytes.byteLength
        this.#cacheBytes += entry.node.bytes.byteLength
        this.#evictCache()
      }
    }
    return entry.node
  }

  #evictCache(): void {
    while (this.#cache.size > this.#maxCacheEntries || (this.#cacheBytes > this.#maxCacheBytes && this.#cache.size > 1)) {
      const oldest = this.#cache.keys().next().value
      if (oldest === undefined) break
      this.#dropCached(oldest)
    }
  }

  #dropCached(hash: string): void {
    const entry = this.#cache.get(hash)
    if (entry === undefined) return
    this.#cache.delete(hash)
    this.#cacheBytes -= entry.size
  }

  /** Bytes currently held by the in-memory read cache. */
  get cacheBytes(): number { return this.#cacheBytes }

  #touchCache(hash: string, encoded: Uint8Array, node: CasNode | null, partition: CasPartition): void {
    const existing = this.#cache.get(hash)
    if (existing !== undefined) {
      existing.partitions.add(partition)
      this.#cache.delete(hash)
      this.#cache.set(hash, existing)
      return
    }
    const entry: CacheEntry = { hash, encoded, node, partitions: new Set([partition]), size: encoded.byteLength + (node === null ? 0 : node.bytes.byteLength) }
    this.#cache.set(hash, entry)
    this.#cacheBytes += entry.size
    this.#evictCache()
  }

  /** Preload persisted CAS entries from BytesStore into the in-memory index/cache. */
  async preload(): Promise<void> {
    if (this.#store.iteratePrefix !== undefined) {
      for await (const entry of this.#store.iteratePrefix(this.#prefix)) this.indexPersistedEntry(entry)
      return
    }
    if (this.#store.iterateEntries !== undefined) {
      for await (const entry of this.#store.iterateEntries()) this.indexPersistedEntry(entry)
      return
    }
    if (this.#store.entries !== undefined) {
      for (const entry of await this.#store.entries()) this.indexPersistedEntry(entry)
    }
  }

  /**
   * Index a single persisted BytesStore entry if it belongs to this CAS prefix.
   * Returns true if the key was a CAS entry (allowing single-pass hydration in ApplicationSession.open).
   */
  indexPersistedEntry(
    entry: BytesStoreEntry,
    options: { readonly verifyHash?: boolean; readonly preloadCache?: boolean } = {},
  ): boolean {
    if (!entry.key.startsWith(this.#prefix)) return false
    const rest = entry.key.slice(this.#prefix.length)
    let partition: CasPartition
    let hash: string
    if (rest.startsWith('pub/')) { partition = 'public'; hash = rest.slice(4) }
    else if (rest.startsWith('priv/')) { partition = 'private'; hash = rest.slice(5) }
    else return true
    if (!HEX32.test(hash)) return true
    const encoded = copyBytes(entry.value)
    const verifyHash = options.verifyHash ?? true
    if (verifyHash) {
      const verifiedHash = hashAgainstExpected(hash, encoded)
      if (verifiedHash !== hash) throw new Error(`CAS_CORRUPT: ${hash}`)
    }
    const parts = this.#known.get(hash) ?? new Set<CasPartition>()
    parts.add(partition)
    this.#known.set(hash, parts)
    const shouldPreload = options.preloadCache ?? (partition === 'public' || this.#cache.size < this.#maxCacheEntries)
    if (shouldPreload) this.#touchCache(hash, encoded, null, partition)
    return true
  }

  /**
   * Index a persisted CAS key without its value (warm open: a keys-only store scan). The node is
   * read on first use (`get`, or `ensureLoaded` when a synchronous reader faults on it). Returns
   * true if the key belongs to this CAS prefix.
   */
  indexPersistedKey(key: string): boolean {
    if (!key.startsWith(this.#prefix)) return false
    const rest = key.slice(this.#prefix.length)
    const partition: CasPartition | null = rest.startsWith('pub/') ? 'public' : rest.startsWith('priv/') ? 'private' : null
    if (partition === null) return true
    const hash = rest.slice(partition === 'public' ? 4 : 5)
    if (!HEX32.test(hash)) return true
    const parts = this.#known.get(hash) ?? new Set<CasPartition>()
    parts.add(partition)
    this.#known.set(hash, parts)
    return true
  }

  /**
   * Declare the persisted index partial: persisted nodes are not listed up front (warm open lists
   * only its log's keys, so its cost does not grow with the CAS). `get`, `getRaw` and
   * `ensureLoaded` read unlisted nodes from the store on demand; `hasSync` answers for nodes
   * indexed, cached or read so far (a sandbox that misses a node faults it in via `ensureLoaded`).
   */
  markPartial(): void { this.#partial = true }

  /** True while persisted nodes may exist that the index has not seen (see `markPartial`). */
  get partial(): boolean { return this.#partial }

  /** Complete a partial index by listing the store's CAS keys once (GC, deletions, full exports). */
  async indexAll(): Promise<void> {
    if (!this.#partial) return
    if (this.#store.keys !== undefined) {
      for (const key of await this.#store.keys(this.#prefix)) this.indexPersistedKey(key)
    } else {
      await this.preload()
    }
    this.#partial = false
  }

  get #inBatch(): boolean { return this.#batchDepth > 0 }

  /**
   * Begin a staged replay batch: synchronous puts stay in RAM until flushBatch(). Batches nest
   * (several kernels may replay concurrently on one store): staged nodes are content-addressed and
   * shared, every flush persists what is staged, and staged nodes are discarded only when the last
   * open batch rolls back.
   */
  beginBatch(): void {
    this.#batchDepth++
  }

  /** Close one batch without persisting; the staged nodes are dropped once no batch is open. */
  rollbackBatch(): void {
    if (this.#batchDepth === 0) return
    this.#batchDepth--
    if (this.#batchDepth === 0) this.#staged.clear()
  }

  /** Persist staged chunks (optionally filtered to a reachable set) to BytesStore in one flush, closing one batch. */
  async flushBatch(keepHashes?: ReadonlySet<string>): Promise<void> {
    if (this.#batchDepth === 0) return
    const items = [...this.#staged]
      .filter(([hash]) => keepHashes === undefined || keepHashes.has(hash))
      .map(([hash, item]) => [hash, { ...item, partitions: [...item.partitions] }] as const)
    const entries: BytesStoreEntry[] = []
    for (const [hash, item] of items) {
      const known = this.#known.get(hash)
      for (const partition of item.partitions) {
        if (known?.has(partition)) continue
        // Store implementations receive their own buffer, never an alias into a prepared memo.
        entries.push({ key: this.#key(partition, hash), value: item.encoded.slice() })
      }
    }
    try {
      for (let i = 0; i < entries.length; i += 128) {
        await writeBytesMany(this.#store, entries.slice(i, i + 128), { durability: 'relaxed' })
      }
    } catch (error) {
      this.rollbackBatch()
      throw error
    }
    for (const [hash, item] of items) {
      const parts = this.#known.get(hash) ?? new Set<CasPartition>()
      for (const partition of item.partitions) {
        parts.add(partition)
        this.#touchCache(hash, item.encoded, item.node, partition)
      }
      this.#known.set(hash, parts)
      // A partition added by a concurrent batch after the snapshot above stays staged.
      if ([...this.#staged.get(hash)?.partitions ?? []].every(p => parts.has(p))) this.#staged.delete(hash)
    }
    this.#batchDepth--
    if (this.#batchDepth === 0) this.#staged.clear()
  }

  /** Synchronous put into staged RAM for deterministic reducer execution (committed on flushBatch()). */
  putSync(bytes: Uint8Array, links: readonly string[] = [], partition: CasPartition = 'private'): string {
    if (bytes.byteLength > this.#maxChunkBytes) throw new Error('CAS_CHUNK_TOO_LARGE')
    const node: CasNode = { bytes: copyBytes(bytes), links: [...new Set(links)].sort() }
    const encoded = encodeCasNode(node.bytes, node.links)
    const hash = hashCasNode(encoded)
    const existing = this.#staged.get(hash)
    if (existing !== undefined) {
      existing.partitions.add(partition)
      return hash
    }
    this.#staged.set(hash, { encoded, node, partitions: new Set([partition]) })
    return hash
  }

  /**
   * Async durable put. An explicit `staged` write joins an active replay batch instead;
   * without an active batch it remains durable. Ordinary concurrent callers are unaffected.
   */
  async put(bytes: Uint8Array, links: readonly string[] = [], partition: CasPartition = 'private', options: { readonly cache?: boolean; readonly staged?: boolean } = {}): Promise<string> {
    if (options.staged === true && this.#inBatch) return this.putSync(bytes, links, partition)
    if (bytes.byteLength > this.#maxChunkBytes) throw new Error('CAS_CHUNK_TOO_LARGE')
    const node: CasNode = { bytes: copyBytes(bytes), links: [...new Set(links)].sort() }
    const encoded = encodeCasNode(node.bytes, node.links)
    const hash = hashCasNode(encoded)
    if (!this.#known.get(hash)?.has(partition)) {
      await this.#store.put(this.#key(partition, hash), encoded, { durability: 'relaxed' })
      const parts = this.#known.get(hash) ?? new Set<CasPartition>()
      parts.add(partition)
      this.#known.set(hash, parts)
    }
    if (options.cache !== false) this.#touchCache(hash, encoded, node, partition)
    return hash
  }

  /** Stage a verified prepared node without repeating its canonical encoding or hash. */
  putPreparedSync(prepared: PreparedCasNode, partition: CasPartition = 'private'): string {
    const { encoded, node } = preparedData(prepared)
    if (node.bytes.byteLength > this.#maxChunkBytes) throw new Error('CAS_CHUNK_TOO_LARGE')
    if (this.#known.get(prepared.hash)?.has(partition)) {
      this.#touchCache(prepared.hash, encoded, node, partition)
      return prepared.hash
    }
    const existing = this.#staged.get(prepared.hash)
    if (existing !== undefined) existing.partitions.add(partition)
    else this.#staged.set(prepared.hash, {
      encoded, node, partitions: new Set([partition]),
    })
    return prepared.hash
  }

  /** Reusing host computation never skips the requested partition or durable-write semantics. */
  async putPrepared(prepared: PreparedCasNode, partition: CasPartition = 'private', options: { readonly cache?: boolean; readonly staged?: boolean } = {}): Promise<string> {
    const { encoded, node } = preparedData(prepared)
    if (options.staged === true && this.#inBatch) return this.putPreparedSync(prepared, partition)
    if (node.bytes.byteLength > this.#maxChunkBytes) throw new Error('CAS_CHUNK_TOO_LARGE')
    const hash = prepared.hash
    if (!this.#known.get(hash)?.has(partition)) {
      await this.#store.put(this.#key(partition, hash), encoded.slice(), { durability: 'relaxed' })
      const parts = this.#known.get(hash) ?? new Set<CasPartition>()
      parts.add(partition)
      this.#known.set(hash, parts)
    }
    if (options.cache !== false) this.#touchCache(hash, encoded, node, partition)
    return hash
  }

  /**
   * Verify-and-store in one pass: encodes and hashes `bytes` exactly once, rejects with
   * `CAS_HASH_MISMATCH` unless the node hash equals `expectedHash`, then persists it. Bulk content
   * (`cache: false`) is not kept in the synchronous LRU, so large transfers never evict reducer pages.
   */
  async putVerified(
    expectedHash: string,
    bytes: Uint8Array,
    links: readonly string[] = [],
    partition: CasPartition = 'private',
    options: { readonly cache?: boolean } = {},
  ): Promise<void> {
    assertHashHex(expectedHash)
    if (bytes.byteLength > this.#maxChunkBytes) throw new Error('CAS_CHUNK_TOO_LARGE')
    const node: CasNode = { bytes: copyBytes(bytes), links: [...new Set(links)].sort() }
    const encoded = encodeCasNode(node.bytes, node.links)
    if (hashAgainstExpected(expectedHash, encoded) !== expectedHash) throw new Error('CAS_HASH_MISMATCH')
    if (!this.#known.get(expectedHash)?.has(partition)) {
      await this.#store.put(this.#key(partition, expectedHash), encoded, { durability: 'relaxed' })
      const parts = this.#known.get(expectedHash) ?? new Set<CasPartition>()
      parts.add(partition)
      this.#known.set(expectedHash, parts)
    }
    if (options.cache !== false) this.#touchCache(expectedHash, encoded, node, partition)
  }

  /** Put raw pre-encoded canonical CAS node bytes (verifying digest matches expectedHash). */
  async putRaw(expectedHash: string, encoded: Uint8Array, partition: CasPartition = 'private'): Promise<void> {
    assertHashHex(expectedHash)
    if (encoded.byteLength > this.#maxChunkBytes + 65_536) throw new Error('CAS_CHUNK_TOO_LARGE')
    const captured = copyBytes(encoded)
    const actual = hashAgainstExpected(expectedHash, captured)
    if (actual !== expectedHash) throw new Error(`CAS_HASH_MISMATCH: expected ${expectedHash}, got ${actual}`)
    const node = decodeCasNode(captured)
    if (!equalBytes(encodeCasNode(node.bytes, node.links), captured)) throw new Error('CAS_NODE_NOT_CANONICAL')
    await this.#store.put(this.#key(partition, expectedHash), captured, { durability: 'relaxed' })
    const parts = this.#known.get(expectedHash) ?? new Set<CasPartition>()
    parts.add(partition)
    this.#known.set(expectedHash, parts)
    this.#touchCache(expectedHash, captured, node, partition)
  }

  /** Batched put for peer/host CAS sync (single putMany per 128 chunks instead of N transactions). */
  async putManyVerified(
    items: readonly { readonly hash: string; readonly bytes: Uint8Array; readonly partition: CasPartition }[],
  ): Promise<number> {
    const toWrite: BytesStoreEntry[] = []
    const stagedMeta: { hash: string; encoded: Uint8Array; node: CasNode; partition: CasPartition }[] = []
    for (const item of items) {
      if (this.hasSync(item.hash, item.partition)) continue
      assertHashHex(item.hash)
      if (item.bytes.byteLength > this.#maxChunkBytes + 65_536) throw new Error('CAS_CHUNK_TOO_LARGE')
      const captured = copyBytes(item.bytes)
      let encoded: Uint8Array
      let node: CasNode
      if (hashAgainstExpected(item.hash, captured) === item.hash) {
        if (captured.byteLength > this.#maxChunkBytes + 65_536) throw new Error('CAS_CHUNK_TOO_LARGE')
        node = decodeCasNode(captured)
        if (!equalBytes(encodeCasNode(node.bytes, node.links), captured)) throw new Error('CAS_NODE_NOT_CANONICAL')
        encoded = captured
      } else if (computeCasHash(captured, []) === item.hash) {
        if (captured.byteLength > this.#maxChunkBytes) throw new Error('CAS_CHUNK_TOO_LARGE')
        encoded = encodeCasNode(captured, [])
        node = { bytes: captured, links: [] }
      } else {
        throw new Error(`CAS_NODE_HASH_MISMATCH:${item.hash}`)
      }
      toWrite.push({ key: this.#key(item.partition, item.hash), value: encoded })
      stagedMeta.push({ hash: item.hash, encoded, node, partition: item.partition })
    }
    if (toWrite.length === 0) return 0
    for (let i = 0; i < toWrite.length; i += 128) {
      await writeBytesMany(this.#store, toWrite.slice(i, i + 128), { durability: 'relaxed' })
    }
    for (const meta of stagedMeta) {
      const parts = this.#known.get(meta.hash) ?? new Set<CasPartition>()
      parts.add(meta.partition)
      this.#known.set(meta.hash, parts)
      this.#touchCache(meta.hash, meta.encoded, meta.node, meta.partition)
    }
    return stagedMeta.length
  }

  /** Fault a known-on-disk CAS node back into the synchronous RAM LRU (demand paging for >16 MiB DBs). */
  async ensureLoaded(hash: string, allowedPartition: CasPartition | 'any' = 'any'): Promise<boolean> {
    if (!HEX32.test(hash)) return false
    if (this.getSync(hash, allowedPartition) !== null) return true
    const loaded = await this.get(hash, allowedPartition)
    if (loaded === null) return false
    await this.#prefetchLinks(loaded.links, allowedPartition)
    return true
  }

  /**
   * After a fault, read the faulted node's on-disk descendants too (breadth first, batched, at
   * most `FAULT_PREFETCH_NODES`): a reader that faulted on a tree root (an SQLite page tree, a
   * module graph, a blob DAG) would otherwise restart once per node it walks.
   */
  async #prefetchLinks(links: readonly string[], allowedPartition: CasPartition | 'any'): Promise<void> {
    const queue = [...links]
    const seen = new Set<string>()
    let budget = Math.min(FAULT_PREFETCH_NODES, Math.max(0, Math.floor(this.#maxCacheEntries / 2) - this.#cache.size))
    // Read-ahead never evicts: it stops once the cache is half full (by entries or bytes).
    while (queue.length > 0 && budget > 0 && this.#cacheBytes < this.#maxCacheBytes / 2) {
      const batch: { readonly hash: string; readonly partition: CasPartition }[] = []
      while (queue.length > 0 && batch.length < 128 && batch.length < budget) {
        const h = queue.shift()!
        if (seen.has(h) || !HEX32.test(h)) continue
        seen.add(h)
        if (this.#staged.has(h) || this.#cache.has(h)) continue
        const parts = this.#known.get(h)
        if (parts === undefined && !this.#partial) continue
        // An unlisted node of a partial index: read it where a read of `allowedPartition` would.
        const partition: CasPartition | null = parts === undefined ? (allowedPartition === 'any' ? 'private' : allowedPartition)
          : allowedPartition === 'any' ? (parts.has('private') ? 'private' : 'public') : parts.has(allowedPartition) ? allowedPartition : null
        if (partition !== null) batch.push({ hash: h, partition })
      }
      if (batch.length === 0) continue
      budget -= batch.length
      const keys = batch.map(b => this.#key(b.partition, b.hash))
      const raws = this.#store.getMany !== undefined ? await this.#store.getMany(keys) : await Promise.all(keys.map(k => this.#store.get(k)))
      for (let i = 0; i < batch.length; i++) {
        let raw = raws[i]
        const { hash } = batch[i]!
        let { partition } = batch[i]!
        if ((raw === null || raw === undefined) && allowedPartition === 'any' && !this.#known.has(hash)) {
          raw = await this.#store.get(this.#key('public', hash))
          partition = 'public'
        }
        if (raw === null || raw === undefined) continue
        if (hashAgainstExpected(hash, raw) !== hash) throw new Error(`CAS_CORRUPT: ${hash}`)
        const node = decodeCasNode(raw)
        const known = this.#known.get(hash) ?? new Set<CasPartition>()
        known.add(partition)
        this.#known.set(hash, known)
        this.#touchCache(hash, raw, node, partition)
        for (const link of node.links) queue.push(link)
      }
    }
  }

  /** Synchronous read from staged RAM + LRU cache (respecting partition visibility). */
  getSync(hash: string, allowedPartition: CasPartition | 'any' = 'any'): CasNode | null {
    assertHashHex(hash)
    const staged = this.#staged.get(hash)
    if (staged !== undefined && (allowedPartition === 'any' || staged.partitions.has(allowedPartition))) {
      return { bytes: copyBytes(staged.node.bytes), links: [...staged.node.links] }
    }
    const cached = this.#cache.get(hash)
    if (cached !== undefined && (allowedPartition === 'any' || cached.partitions.has(allowedPartition))) {
      this.#cache.delete(hash)
      this.#cache.set(hash, cached)
      const node = this.#nodeOf(cached)
      return { bytes: copyBytes(node.bytes), links: [...node.links] }
    }
    return null
  }

  /** Async read checking RAM cache first, then BytesStore (respecting partition visibility). */
  async get(hash: string, allowedPartition: CasPartition | 'any' = 'any', options: { readonly cache?: boolean } = {}): Promise<CasNode | null> {
    const sync = this.getSync(hash, allowedPartition)
    if (sync !== null) return sync
    const partitions: readonly CasPartition[] = allowedPartition === 'any' ? ['public', 'private'] : [allowedPartition]
    for (const partition of partitions) {
      const raw = await this.#store.get(this.#key(partition, hash))
      if (raw === null) continue
      if (hashAgainstExpected(hash, raw) !== hash) throw new Error(`CAS_CORRUPT: ${hash}`)
      const node = decodeCasNode(raw)
      const parts = this.#known.get(hash) ?? new Set<CasPartition>()
      parts.add(partition)
      this.#known.set(hash, parts)
      // decodeCasNode already returned a fresh copy; only a cached node needs a defensive one.
      if (options.cache === false) return node
      this.#touchCache(hash, raw, node, partition)
      return { bytes: copyBytes(node.bytes), links: [...node.links] }
    }
    return null
  }

  /** Get raw canonical node bytes for peer replication. */
  async getRaw(hash: string, allowedPartition: CasPartition | 'any' = 'any'): Promise<Uint8Array | null> {
    assertHashHex(hash)
    const staged = this.#staged.get(hash)
    if (staged !== undefined && (allowedPartition === 'any' || staged.partitions.has(allowedPartition))) {
      return copyBytes(staged.encoded)
    }
    const cached = this.#cache.get(hash)
    if (cached !== undefined && (allowedPartition === 'any' || cached.partitions.has(allowedPartition))) {
      return copyBytes(cached.encoded)
    }
    const partitions: readonly CasPartition[] = allowedPartition === 'any' ? ['public', 'private'] : [allowedPartition]
    for (const partition of partitions) {
      const raw = await this.#store.get(this.#key(partition, hash))
      if (raw !== null) {
        if (hashAgainstExpected(hash, raw) !== hash) throw new Error(`CAS_CORRUPT: ${hash}`)
        return raw
      }
    }
    return null
  }

  hasSync(hash: string, allowedPartition: CasPartition | 'any' = 'any'): boolean {
    if (!HEX32.test(hash)) return false
    const staged = this.#staged.get(hash)
    if (staged !== undefined && (allowedPartition === 'any' || staged.partitions.has(allowedPartition))) return true
    const cached = this.#cache.get(hash)
    if (cached !== undefined && (allowedPartition === 'any' || cached.partitions.has(allowedPartition))) return true
    const known = this.#known.get(hash)
    if (known !== undefined && (allowedPartition === 'any' || known.has(allowedPartition))) return true
    return false
  }

  /** Walk all explicit DAG links reachable from rootHashes (in RAM or durable store). */
  async reachable(rootHashes: Iterable<string>): Promise<Set<string>> {
    const visited = new Set<string>()
    const queue: string[] = []
    for (const hash of rootHashes) {
      if (HEX32.test(hash) && !visited.has(hash)) { visited.add(hash); queue.push(hash) }
    }
    while (queue.length > 0) {
      const current = queue.pop()!
      const node = await this.get(current, 'any', { cache: false })
      if (node === null) continue
      for (const link of node.links) {
        if (!visited.has(link)) { visited.add(link); queue.push(link) }
      }
    }
    return visited
  }

  /**
   * Nodes reachable from `rootHashes` that are not in `known`, never descending into a known node.
   * `known` must be closed under links (a `reachable` set), so a known node's whole subgraph is
   * known: the walk visits only the new part of a Merkle DAG (a CAS page diff), not the shared rest.
   */
  async reachableExcept(rootHashes: Iterable<string>, known: ReadonlySet<string>): Promise<Set<string>> {
    const visited = new Set<string>()
    const queue: string[] = []
    for (const hash of rootHashes) {
      if (HEX32.test(hash) && !known.has(hash) && !visited.has(hash)) { visited.add(hash); queue.push(hash) }
    }
    while (queue.length > 0) {
      const node = await this.get(queue.pop()!, 'any', { cache: false })
      if (node === null) continue
      for (const link of node.links) {
        if (!known.has(link) && !visited.has(link)) { visited.add(link); queue.push(link) }
      }
    }
    return visited
  }

  /** Pin a CAS root hash locally so mark-and-sweep GC preserves it and its transitive links. */
  pin(hash: string): void {
    assertHashHex(hash)
    this.#pinned.add(hash)
  }

  /** Remove a local pin from a CAS root hash. */
  unpin(hash: string): void {
    this.#pinned.delete(hash)
  }

  isPinned(hash: string): boolean {
    return this.#pinned.has(hash)
  }

  pinnedHashes(): readonly string[] {
    return [...this.#pinned].sort()
  }

  /**
   * Collect a bounded CAS subgraph reachable from rootHashes for single-round-trip peer replication.
   * Respects partition visibility (e.g. 'public' for unprivileged peers / blind hosts).
   */
  async collectSubgraph(
    rootHashes: Iterable<string>,
    options: {
      readonly allowedPartition?: CasPartition | 'any'
      readonly maxNodes?: number
      readonly maxBytes?: number
    } = {},
  ): Promise<readonly { readonly hash: string; readonly bytes: Uint8Array; readonly partition: CasPartition }[]> {
    const allowed = options.allowedPartition ?? 'any'
    const maxNodes = options.maxNodes ?? 256
    const maxBytes = options.maxBytes ?? 8 * 1024 * 1024
    const visited = new Set<string>()
    const queue: string[] = []
    for (const hash of rootHashes) {
      if (HEX32.test(hash) && !visited.has(hash)) {
        visited.add(hash)
        queue.push(hash)
      }
    }
    const out: { readonly hash: string; readonly bytes: Uint8Array; readonly partition: CasPartition }[] = []
    let totalBytes = 0
    while (queue.length > 0 && out.length < maxNodes) {
      const current = queue.shift()!
      const partitions: readonly CasPartition[] = allowed === 'any' ? ['public', 'private'] : [allowed]
      let chosenPartition: CasPartition | null = null
      let raw: Uint8Array | null = null
      for (const p of partitions) {
        const candidate = await this.getRaw(current, p)
        if (candidate !== null) {
          chosenPartition = p
          raw = candidate
          break
        }
      }
      if (raw === null || chosenPartition === null) continue
      if (out.length > 0 && totalBytes + raw.byteLength > maxBytes) break
      out.push({ hash: current, bytes: raw, partition: chosenPartition })
      totalBytes += raw.byteLength
      const node = decodeCasNode(raw)
      for (const link of node.links) {
        if (!visited.has(link)) {
          visited.add(link)
          queue.push(link)
        }
      }
    }
    return out
  }

  /** Delete specific unpinned CAS nodes from a partition (used for lazy-bulk LRU cache eviction). */
  async deleteNodes(hashes: Iterable<string>, partition: CasPartition): Promise<number> {
    if (this.#inBatch) throw new Error('CAS_DELETE_DURING_BATCH')
    await this.indexAll()
    const toDrop: { readonly key: string; readonly hash: string }[] = []
    for (const hash of hashes) {
      if (!HEX32.test(hash) || this.#pinned.has(hash)) continue
      const parts = this.#known.get(hash)
      if (parts !== undefined && parts.has(partition)) {
        toDrop.push({ key: this.#key(partition, hash), hash })
      }
    }
    if (toDrop.length === 0) return 0
    let deleted = 0
    for (let i = 0; i < toDrop.length; i += 32) {
      const batch = toDrop.slice(i, i + 32)
      await deleteBytesMany(this.#store, batch.map(b => b.key), { durability: 'relaxed' })
      for (const item of batch) {
        const parts = this.#known.get(item.hash)
        if (parts !== undefined) {
          parts.delete(partition)
          if (parts.size === 0) this.#known.delete(item.hash)
        }
        const cached = this.#cache.get(item.hash)
        if (cached !== undefined) {
          cached.partitions.delete(partition)
          if (cached.partitions.size === 0) this.#dropCached(item.hash)
        }
        deleted++
      }
    }
    return deleted
  }

  /** Exact local mark-and-sweep GC preserving everything reachable from rootHashes + pinned roots, deleting in yielding batches. */
  async collectGarbage(rootHashes: Iterable<string>): Promise<{ readonly kept: number; readonly deleted: number }> {
    if (this.#inBatch) throw new Error('CAS_GC_DURING_BATCH')
    if (this.#gcInProgress) throw new Error('CAS_GC_ALREADY_ACTIVE')
    this.#gcInProgress = true
    try {
      await this.indexAll()
      const allRoots = new Set<string>(this.#pinned)
      for (const h of rootHashes) allRoots.add(h)
      const keep = await this.reachable(allRoots)
      const toDelete: { readonly key: string; readonly hash: string; readonly partition: CasPartition }[] = []
      for (const [hash, partitions] of [...this.#known.entries()]) {
        if (keep.has(hash) || this.#pinned.has(hash)) continue
        for (const partition of partitions) {
          toDelete.push({ key: this.#key(partition, hash), hash, partition })
        }
      }
      let deleted = 0
      for (let i = 0; i < toDelete.length; i += 32) {
        const batch = toDelete.slice(i, i + 32).filter(item => !this.#pinned.has(item.hash) && !this.#staged.has(item.hash))
        if (batch.length > 0) {
          await deleteBytesMany(this.#store, batch.map(b => b.key), { durability: 'relaxed' })
          for (const item of batch) {
            const parts = this.#known.get(item.hash)
            if (parts !== undefined) {
              parts.delete(item.partition)
              if (parts.size === 0) this.#known.delete(item.hash)
            }
            const cached = this.#cache.get(item.hash)
            if (cached !== undefined) {
              cached.partitions.delete(item.partition)
              if (cached.partitions.size === 0) this.#dropCached(item.hash)
            }
            deleted++
          }
        }
        if (i + 32 < toDelete.length) {
          await new Promise<void>(resolve => setTimeout(resolve, 0))
        }
      }
      return { kept: keep.size, deleted }
    } finally {
      this.#gcInProgress = false
    }
  }

  /** Hashes indexed so far (complete unless `partial`: call `indexAll` first for every persisted node). */
  listKnownHashes(partition?: CasPartition): readonly string[] {
    const out = new Set<string>()
    for (const [hash, parts] of this.#known) {
      if (partition === undefined || parts.has(partition)) out.add(hash)
    }
    for (const [hash, item] of this.#staged) {
      if (partition === undefined || item.partitions.has(partition)) out.add(hash)
    }
    return [...out].sort()
  }
}
