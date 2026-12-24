import {
  assertCanonicalCbor,
  bytesToHex,
  CanonicalError,
  compareBytes,
  copyBytes,
  createSha256,
  decodeUtf8,
  DEFAULT_DECODE_LIMITS,
  encodeCanonicalCbor,
  hashDomainSync,
  hexToBytes,
  sha256Sync,
  utf8,
} from '@chronolog/canonical'
import type { CborMapKey, CborValue } from '@chronolog/canonical'
import { CasContentInvalidError, contentResourceHashes } from '@chronolog/records'

export const PROLLY_NODE_FORMAT = 'chronolog-prolly-node/v1' as const

export type ProllyKeyMode = 'hash-keyed' | 'order-keyed'

export interface ProllyChunkerConfig {
  /** Expected average number of entries per chunk (default: 32). Must be >= 2. */
  readonly targetSize: number
  /** Minimum entries before a natural boundary can trigger (default: 4). Must be >= 1 and <= targetSize. */
  readonly minSize: number
  /** Hard maximum entries per chunk (default: 256). Must be >= targetSize. */
  readonly maxSize: number
}

export const DEFAULT_PROLLY_CHUNKER_CONFIG: ProllyChunkerConfig = Object.freeze({
  targetSize: 32,
  minSize: 4,
  maxSize: 256,
})

const HEX32 = /^[0-9a-f]{64}$/u
const PROLLY_KEY_PREFIX = utf8('chronolog-prolly-key/v1:')
const PROLLY_BOUNDARY_PREFIX = utf8('chronolog-prolly-boundary/v1:')
const PROLLY_ENTRY_PREFIX = utf8('chronolog-prolly-entry/v1:')
const PROLLY_INNER_PREFIX = utf8('chronolog-prolly-inner/v1:')
const PROLLY_NODE_MERKLE_PREFIX = utf8('chronolog-prolly-node/v1:')
const PROLLY_EMPTY_PREFIX = utf8('chronolog-prolly-empty/v1')
const NULL_BYTE = new Uint8Array([0])

// Reusable synchronous scratch buffers for zero-allocation canonical CBOR + SHA-256 hot paths.
const BOUNDARY_SCRATCH = new Uint8Array(PROLLY_BOUNDARY_PREFIX.length + 4 + 256)
BOUNDARY_SCRATCH.set(PROLLY_BOUNDARY_PREFIX, 0)

const ENTRY_SCRATCH = new Uint8Array(PROLLY_ENTRY_PREFIX.length + 1 + 9 + 256 + 2 + 32)
ENTRY_SCRATCH.set(PROLLY_ENTRY_PREFIX, 0)

const INNER_SCRATCH = new Uint8Array(PROLLY_INNER_PREFIX.length + 1 + 9 + 34 + 9 + 34)
INNER_SCRATCH.set(PROLLY_INNER_PREFIX, 0)

const NODE_MERKLE_SCRATCH = new Uint8Array(PROLLY_NODE_MERKLE_PREFIX.length + 1 + 9 + 9 + 34)
NODE_MERKLE_SCRATCH.set(PROLLY_NODE_MERKLE_PREFIX, 0)

const KEY_HASH_SCRATCH = new Uint8Array(PROLLY_KEY_PREFIX.length + 256)
KEY_HASH_SCRATCH.set(PROLLY_KEY_PREFIX, 0)

const DOMAIN_UTF8_CACHE = new Map<string, Uint8Array>()

function getCachedDomainUtf8(domain: string): Uint8Array {
  let cached = DOMAIN_UTF8_CACHE.get(domain)
  if (cached === undefined) {
    cached = utf8(domain)
    if (DOMAIN_UTF8_CACHE.size < 256) DOMAIN_UTF8_CACHE.set(domain, cached)
  }
  return cached
}

function writeCborHead(buf: Uint8Array, off: number, majorType: number, n: number): number {
  const prefix = majorType << 5
  if (n < 24) {
    buf[off] = prefix | n
    return off + 1
  }
  if (n <= 0xff) {
    buf[off] = prefix | 24
    buf[off + 1] = n
    return off + 2
  }
  if (n <= 0xffff) {
    buf[off] = prefix | 25
    buf[off + 1] = (n >>> 8) & 0xff
    buf[off + 2] = n & 0xff
    return off + 3
  }
  if (n <= 0xffff_ffff) {
    buf[off] = prefix | 26
    buf[off + 1] = (n >>> 24) & 0xff
    buf[off + 2] = (n >>> 16) & 0xff
    buf[off + 3] = (n >>> 8) & 0xff
    buf[off + 4] = n & 0xff
    return off + 5
  }
  buf[off] = prefix | 27
  const hi = Math.floor(n / 0x1_0000_0000)
  const lo = n >>> 0
  buf[off + 1] = (hi >>> 24) & 0xff
  buf[off + 2] = (hi >>> 16) & 0xff
  buf[off + 3] = (hi >>> 8) & 0xff
  buf[off + 4] = hi & 0xff
  buf[off + 5] = (lo >>> 24) & 0xff
  buf[off + 6] = (lo >>> 16) & 0xff
  buf[off + 7] = (lo >>> 8) & 0xff
  buf[off + 8] = lo & 0xff
  return off + 9
}

function hexNibble(code: number): number {
  if (code >= 48 && code <= 57) return code - 48
  if (code >= 97 && code <= 102) return code - 87
  return -1
}

function writeHex32Strict(buf: Uint8Array, off: number, hex: string): boolean {
  if (hex.length !== 64) return false
  for (let i = 0; i < 32; i++) {
    const hi = hexNibble(hex.charCodeAt(i * 2))
    const lo = hexNibble(hex.charCodeAt(i * 2 + 1))
    if ((hi | lo) < 0) return false
    buf[off + i] = (hi << 4) | lo
  }
  return true
}

const DECODED_NODE_CACHE_LIMIT = 4096
const decodedNodeCaches = new WeakMap<object, Map<string, DecodedProllyNode>>()

/**
 * Decode an immutable Prolly CAS node with a bounded per-store cache keyed by CAS hash.
 * Callers MUST still fetch through `store.get(hash, partition)` first so partition checks
 * and missing-node errors are preserved identically. A node that is none, or names one its `links`
 * leave out (which would not arrive with it), is a `CasContentInvalidError`.
 */
export function decodeProllyNodeCached(
  storeKey: object,
  casHash: string,
  node: { readonly bytes: Uint8Array; readonly links: readonly string[] },
): DecodedProllyNode {
  const hit = decodedNodeCaches.get(storeKey)?.get(casHash)
  if (hit !== undefined) return hit
  let decoded: DecodedProllyNode
  try { decoded = decodeProllyNode(node.bytes) } catch (error) {
    throw new CasContentInvalidError(error instanceof Error ? error.message : 'PROLLY_NODE_INVALID', { cause: error })
  }
  const links = new Set(node.links)
  if (!namedNodes(decoded).every(hash => links.has(hash))) throw new CasContentInvalidError('PROLLY_LINKS_INVALID')
  cacheDecodedNode(storeKey, casHash, decoded)
  return decoded
}

/**
 * What was just encoded and stored needs no decoding when it is read next. Only a node that decodes for certain, far below all limits of the decoder: one that
 * doesn't has to fail here as on a device that got its bytes.
 */
export function keepDecodedNode(storeKey: object, casHash: string, bytes: Uint8Array, decoded: ProllyLeafNode | ProllyBranchNode): void {
  if (bytes.length <= KEPT_NODE_BYTES) cacheDecodedNode(storeKey, casHash, decoded)
}
const KEPT_NODE_BYTES = 64 * 1024

function cacheDecodedNode(storeKey: object, casHash: string, decoded: DecodedProllyNode): void {
  let cache = decodedNodeCaches.get(storeKey)
  if (cache === undefined) {
    cache = new Map()
    decodedNodeCaches.set(storeKey, cache)
  } else if (cache.size >= DECODED_NODE_CACHE_LIMIT) {
    const oldest = cache.keys().next().value
    if (oldest !== undefined) cache.delete(oldest)
  }
  cache.set(casHash, decoded)
}

function namedNodes(node: DecodedProllyNode): readonly string[] {
  if (node.kind === 'leaf') return node.entries.map(entry => entry.valueHash)
  if (node.kind === 'branch') return node.children.map(child => child.casHash)
  return node.count === 0 ? [] : [node.nodeCasHash]
}

/** Canonical Merkle root hash of an empty prolly tree. */
export const EMPTY_TREE_MERKLE_HASH: Uint8Array = sha256Sync(PROLLY_EMPTY_PREFIX)

export function isHex32(value: string): boolean {
  return HEX32.test(value)
}

export function validateChunkerConfig(config?: Partial<ProllyChunkerConfig>): ProllyChunkerConfig {
  const targetSize = config?.targetSize ?? DEFAULT_PROLLY_CHUNKER_CONFIG.targetSize
  const minSize = config?.minSize ?? DEFAULT_PROLLY_CHUNKER_CONFIG.minSize
  const maxSize = config?.maxSize ?? DEFAULT_PROLLY_CHUNKER_CONFIG.maxSize
  if (!Number.isSafeInteger(targetSize) || targetSize < 2) {
    throw new Error('PROLLY_CHUNKER_INVALID: targetSize must be an integer >= 2')
  }
  // A node of one entry would let a level repeat the one below it: every level must shrink
  if (!Number.isSafeInteger(minSize) || minSize < 2 || minSize > targetSize) {
    throw new Error('PROLLY_CHUNKER_INVALID: minSize must be an integer in [2, targetSize]')
  }
  if (!Number.isSafeInteger(maxSize) || maxSize < targetSize) {
    throw new Error('PROLLY_CHUNKER_INVALID: maxSize must be an integer >= targetSize')
  }
  return Object.freeze({ targetSize, minSize, maxSize })
}

export function validateDomain(domain: string | undefined): string {
  const normalized = domain ?? ''
  if (normalized.includes('\0')) {
    throw new Error('PROLLY_DOMAIN_INVALID: domain must not contain NUL bytes')
  }
  return normalized
}

/** Encode a canonical CBOR key value (e.g., an ordered relation tuple) into key bytes. */
export function encodeProllyKey(key: CborValue): Uint8Array {
  return encodeCanonicalCbor(key)
}

/**
 * Derive a 32-byte hash-keyed storage key:
 * `SHA-256("chronolog-prolly-key/v1:" || domainSep || keyBytes)`
 * where `domainSep` is empty when `domain` is empty, or `utf8(domain) || 0x00`.
 */
export function hashProllyKey(keyBytes: Uint8Array, domain?: string): Uint8Array {
  const normalizedDomain = validateDomain(domain)
  const domLen = normalizedDomain.length
  if (domLen === 0 && keyBytes.length <= 256) {
    const off = PROLLY_KEY_PREFIX.length
    KEY_HASH_SCRATCH.set(keyBytes, off)
    return sha256Sync(KEY_HASH_SCRATCH.subarray(0, off + keyBytes.length))
  }
  const domBytes = domLen > 0 ? getCachedDomainUtf8(normalizedDomain) : null
  const extraLen = (domBytes !== null ? domBytes.length + 1 : 0) + keyBytes.length
  if (extraLen <= 256) {
    let off = PROLLY_KEY_PREFIX.length
    if (domBytes !== null) {
      KEY_HASH_SCRATCH.set(domBytes, off)
      off += domBytes.length
      KEY_HASH_SCRATCH[off++] = 0
    }
    KEY_HASH_SCRATCH.set(keyBytes, off)
    off += keyBytes.length
    return sha256Sync(KEY_HASH_SCRATCH.subarray(0, off))
  }
  const hasher = createSha256().update(PROLLY_KEY_PREFIX)
  if (domBytes !== null) {
    hasher.update(domBytes).update(NULL_BYTE)
  }
  return hasher.update(keyBytes).digest()
}

/** Convert a caller key into its sorted storage key according to the tree's keying mode. */
export function toStorageKey(keyBytes: Uint8Array, keyMode: ProllyKeyMode, domain?: string): Uint8Array {
  return keyMode === 'hash-keyed' ? hashProllyKey(keyBytes, domain) : copyBytes(keyBytes)
}

/**
 * Deterministic content-defined boundary predicate.
 * Depends solely on `(keyBytes, level, config.targetSize)`, guaranteeing strict history- and
 * order-independence across all peers, evaluators, and insertion orders.
 */
export function isProllyBoundary(
  keyBytes: Uint8Array,
  level: number,
  config: ProllyChunkerConfig = DEFAULT_PROLLY_CHUNKER_CONFIG,
): boolean {
  return boundaryScore(keyBytes, level) < boundaryBelow(config)
}

/** `isProllyBoundary` for an entry of a leaf, which passes unchanged from one version of a tree to the next: its key is hashed once. */
export function isLeafBoundary(entry: ProllyLeafEntry, config: ProllyChunkerConfig): boolean {
  let score = LEAF_SCORES.get(entry)
  if (score === undefined) LEAF_SCORES.set(entry, score = boundaryScore(entry.storageKey, 0))
  return score < boundaryBelow(config)
}
const LEAF_SCORES = new WeakMap<ProllyLeafEntry, number>()

const boundaryBelow = (config: ProllyChunkerConfig): number => Math.max(1, Math.floor(0x1_0000_0000 / config.targetSize))

function boundaryScore(keyBytes: Uint8Array, level: number): number {
  if (!Number.isSafeInteger(level) || level < 0 || level > 0xffff_ffff) {
    throw new Error('PROLLY_LEVEL_INVALID')
  }
  let digest: Uint8Array
  if (keyBytes.length <= 256) {
    let off = PROLLY_BOUNDARY_PREFIX.length
    BOUNDARY_SCRATCH[off++] = (level >>> 24) & 0xff
    BOUNDARY_SCRATCH[off++] = (level >>> 16) & 0xff
    BOUNDARY_SCRATCH[off++] = (level >>> 8) & 0xff
    BOUNDARY_SCRATCH[off++] = level & 0xff
    BOUNDARY_SCRATCH.set(keyBytes, off)
    digest = sha256Sync(BOUNDARY_SCRATCH.subarray(0, off + keyBytes.length))
  } else {
    const levelBytes = new Uint8Array(4)
    levelBytes[0] = (level >>> 24) & 0xff
    levelBytes[1] = (level >>> 16) & 0xff
    levelBytes[2] = (level >>> 8) & 0xff
    levelBytes[3] = level & 0xff
    digest = createSha256()
      .update(PROLLY_BOUNDARY_PREFIX)
      .update(levelBytes)
      .update(keyBytes)
      .digest()
  }
  return ((digest[0]! << 24) | (digest[1]! << 16) | (digest[2]! << 8) | digest[3]!) >>> 0
}

/**
 * Partition a sorted sequence of items into canonical content-defined chunks.
 * Boundary decisions depend only on the sorted item stream and chunker config.
 */
export function chunkItems<T>(
  items: readonly T[],
  getKey: (item: T) => Uint8Array,
  level: number,
  config: ProllyChunkerConfig = DEFAULT_PROLLY_CHUNKER_CONFIG,
): readonly (readonly T[])[] {
  if (items.length === 0) return []
  const chunks: T[][] = []
  let current: T[] = []
  for (const item of items) {
    current.push(item)
    if (
      current.length >= config.maxSize ||
      (current.length >= config.minSize && isProllyBoundary(getKey(item), level, config))
    ) {
      chunks.push(current)
      current = []
    }
  }
  if (current.length > 0) chunks.push(current)
  return chunks
}

/**
 * Pure-JS computation of a Chronolog CAS node hash matching `@chronolog/records`'s `computeCasHash`.
 * Uses only `@chronolog/canonical` (SHA-256 + canonical CBOR) with zero CAS/SQLite/WASM imports.
 */
export function computeCasHashPure(bytes: Uint8Array, links: readonly string[] = []): string {
  if (links.length === 0) {
    const encoded = new Uint8Array(1 + 9 + bytes.length + 1)
    encoded[0] = 0x82
    let off = writeCborHead(encoded, 1, 2, bytes.length)
    encoded.set(bytes, off)
    off += bytes.length
    encoded[off++] = 0x80
    return bytesToHex(hashDomainSync('cas', encoded.subarray(0, off)))
  }
  const unique = links.length <= 1 ? links : [...new Set(links)].sort()
  const linkBytes: CborValue[] = new Array<CborValue>(unique.length)
  for (let i = 0; i < unique.length; i++) {
    const hash = unique[i]!
    if (!HEX32.test(hash)) throw new Error(`PROLLY_CAS_HASH_INVALID: ${hash}`)
    linkBytes[i] = hexToBytes(hash)
  }
  const encoded = encodeCanonicalCbor([bytes, linkBytes])
  return bytesToHex(hashDomainSync('cas', encoded))
}

/** ASCII `cas:sha256-`, the prefix of a CAS reference (`casRef`). */
const CAS_REF_PREFIX = Uint8Array.from('cas:sha256-', c => c.charCodeAt(0))
/** In JSON, how a description of a file begins that names it by its hash or id alone. */
const PROFILE = Uint8Array.from('"profile"', c => c.charCodeAt(0))

function indexOfBytes(bytes: Uint8Array, part: Uint8Array): number {
  for (let at = bytes.indexOf(part[0]!); at >= 0; at = bytes.indexOf(part[0]!, at + 1)) if (part.every((b, i) => bytes[at + i] === b)) return at
  return -1
}

function lowerHexAt(bytes: Uint8Array, start: number): boolean {
  if (start + 64 > bytes.length) return false
  for (let i = start; i < start + 64; i++) {
    const c = bytes[i]!
    if (!((c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66))) return false
  }
  return true
}

const VALUE_LIMITS = { ...DEFAULT_DECODE_LIMITS, maxDepth: 32, maxBignumBytes: 0 }

function collectCasRefs(item: CborValue, found: Set<string>): void {
  if (Array.isArray(item)) {
    const items = item as readonly CborValue[]
    if (items.length === 2 && items[0] === 'cas' && items[1] instanceof Uint8Array && items[1].length === 32) {
      found.add(bytesToHex(items[1]))
      return
    }
    for (const child of items) collectCasRefs(child, found)
  } else if (item instanceof Map) {
    // Canonical map keys are scalars.
    const map: ReadonlyMap<CborMapKey, CborValue> = item
    for (const child of map.values()) collectCasRefs(child, found)
  }
}

/**
 * CAS links of a value blob: ASCII `cas:sha256-<64 lowercase hex>`, canonical CBOR
 * `['cas', bstr(32)]` references and what descriptions of files in JSON name, sorted and unique. A value naming a CAS root therefore links it,
 * so the closure of a tree root (GC, export, sync) holds everything its values reference. A pure
 * function of the value bytes: a value's CAS hash is `computeCasHash(value, prollyValueLinks(value))`.
 */
export function prollyValueLinks(value: Uint8Array): readonly string[] {
  // The smallest typed reference takes 39 bytes and must be in an array or map.
  const major = value.length === 0 ? 0 : value[0]! >> 5
  const binary = value.length >= 39 && (major === 4 || major === 5)
  if (!binary && value.length < CAS_REF_PREFIX.length + 64) return []
  const found = new Set<string>()
  const first = CAS_REF_PREFIX[0]!
  const last = value.length - CAS_REF_PREFIX.length - 64
  for (let i = 0; i <= last; i++) {
    if (value[i] !== first) continue
    let match = true
    for (let k = 1; k < CAS_REF_PREFIX.length; k++) {
      if (value[i + k] !== CAS_REF_PREFIX[k]) { match = false; break }
    }
    if (!match) continue
    const start = i + CAS_REF_PREFIX.length
    if (!lowerHexAt(value, start)) continue
    let hex = ''
    for (let k = start; k < start + 64; k++) hex += String.fromCharCode(value[k]!)
    found.add(hex)
    i = start + 63
  }
  if ((value[0] === 0x7b || value[0] === 0x5b) && indexOfBytes(value, PROFILE) >= 0) {
    try {
      for (const hash of contentResourceHashes([JSON.parse(decodeUtf8(value))])) found.add(hash)
    } catch { /* no JSON */ }
  }
  if (binary) {
    try {
      collectCasRefs(assertCanonicalCbor(value, VALUE_LIMITS), found)
    } catch (err) {
      // Arbitrary blobs are legal. Keep their ASCII links even when CBOR decoding fails.
      if (!(err instanceof CanonicalError)) throw err
    }
  }
  return [...found].sort()
}

export interface ProllyMerkleStep {
  /** Side of the sibling subtree relative to the proven node. */
  readonly side: 'left' | 'right'
  /** Entry count of the sibling subtree (>= 1). */
  readonly count: number
  /** 32-byte Merkle hash of the sibling subtree. */
  readonly hash: Uint8Array
}

export interface ProllyLevelProof {
  /** Bottom-up binary Merkle steps inside this Prolly node. */
  readonly steps: readonly ProllyMerkleStep[]
}

export interface MerkleLeafItem {
  readonly count: number
  readonly hash: Uint8Array
}

/** Per-entry leaf digest binding storageKey and 32-byte value CAS hash. */
export function hashProllyEntry(storageKey: Uint8Array, valueHash: string): Uint8Array {
  if (storageKey.length <= 256) {
    let off = PROLLY_ENTRY_PREFIX.length
    ENTRY_SCRATCH[off++] = 0x82
    off = writeCborHead(ENTRY_SCRATCH, off, 2, storageKey.length)
    ENTRY_SCRATCH.set(storageKey, off)
    off += storageKey.length
    ENTRY_SCRATCH[off++] = 0x58
    ENTRY_SCRATCH[off++] = 32
    if (!writeHex32Strict(ENTRY_SCRATCH, off, valueHash)) {
      throw new Error(`PROLLY_VALUE_HASH_INVALID: ${valueHash}`)
    }
    off += 32
    return sha256Sync(ENTRY_SCRATCH.subarray(0, off))
  }
  if (!HEX32.test(valueHash)) throw new Error(`PROLLY_VALUE_HASH_INVALID: ${valueHash}`)
  return createSha256()
    .update(PROLLY_ENTRY_PREFIX)
    .update(encodeCanonicalCbor([storageKey, hexToBytes(valueHash)]))
    .digest()
}

/** `hashProllyEntry`, made once for each entry (`isLeafBoundary`). */
function digestOfEntry(entry: ProllyLeafEntry): Uint8Array {
  let digest = ENTRY_DIGESTS.get(entry)
  if (digest === undefined) ENTRY_DIGESTS.set(entry, digest = hashProllyEntry(entry.storageKey, entry.valueHash))
  return digest
}
const ENTRY_DIGESTS = new WeakMap<ProllyLeafEntry, Uint8Array>()

/** Internal binary Merkle branch digest committing to exact child counts and hashes. */
export function hashProllyInnerBranch(
  leftCount: number,
  leftHash: Uint8Array,
  rightCount: number,
  rightHash: Uint8Array,
): Uint8Array {
  if (leftHash.length === 32 && rightHash.length === 32 && leftCount >= 0 && rightCount >= 0) {
    let off = PROLLY_INNER_PREFIX.length
    INNER_SCRATCH[off++] = 0x84
    off = writeCborHead(INNER_SCRATCH, off, 0, leftCount)
    INNER_SCRATCH[off++] = 0x58
    INNER_SCRATCH[off++] = 32
    INNER_SCRATCH.set(leftHash, off)
    off += 32
    off = writeCborHead(INNER_SCRATCH, off, 0, rightCount)
    INNER_SCRATCH[off++] = 0x58
    INNER_SCRATCH[off++] = 32
    INNER_SCRATCH.set(rightHash, off)
    off += 32
    return sha256Sync(INNER_SCRATCH.subarray(0, off))
  }
  return createSha256()
    .update(PROLLY_INNER_PREFIX)
    .update(encodeCanonicalCbor([BigInt(leftCount), leftHash, BigInt(rightCount), rightHash]))
    .digest()
}

/** Prolly node Merkle commitment binding level, total entry count, and inner binary Merkle root. */
export function hashProllyNodeMerkle(level: number, count: number, innerRoot: Uint8Array): Uint8Array {
  if (innerRoot.length === 32 && level >= 0 && count >= 0) {
    let off = PROLLY_NODE_MERKLE_PREFIX.length
    NODE_MERKLE_SCRATCH[off++] = 0x83
    off = writeCborHead(NODE_MERKLE_SCRATCH, off, 0, level)
    off = writeCborHead(NODE_MERKLE_SCRATCH, off, 0, count)
    NODE_MERKLE_SCRATCH[off++] = 0x58
    NODE_MERKLE_SCRATCH[off++] = 32
    NODE_MERKLE_SCRATCH.set(innerRoot, off)
    off += 32
    return sha256Sync(NODE_MERKLE_SCRATCH.subarray(0, off))
  }
  return createSha256()
    .update(PROLLY_NODE_MERKLE_PREFIX)
    .update(encodeCanonicalCbor([BigInt(level), BigInt(count), innerRoot]))
    .digest()
}

function largestPowerOfTwoLessThan(n: number): number {
  let k = 1
  while ((k << 1) < n) k <<= 1
  return k
}

function computeSubtree(items: readonly MerkleLeafItem[], start: number, end: number): MerkleLeafItem {
  const len = end - start
  if (len === 1) return items[start]!
  const split = start + largestPowerOfTwoLessThan(len)
  const left = computeSubtree(items, start, split)
  const right = computeSubtree(items, split, end)
  return {
    count: left.count + right.count,
    hash: hashProllyInnerBranch(left.count, left.hash, right.count, right.hash),
  }
}

/** Compute the canonical RFC-6962-shaped counted binary Merkle root over non-empty items. */
export function computeBinaryMerkleRoot(items: readonly MerkleLeafItem[]): MerkleLeafItem {
  if (items.length === 0) {
    throw new Error('PROLLY_MERKLE_EMPTY: binary Merkle root requires at least one item')
  }
  return computeSubtree(items, 0, items.length)
}

/** Extract the bottom-up blinded sibling path for `targetIndex` within `items`. */
export function buildBinaryMerkleSteps(
  items: readonly MerkleLeafItem[],
  targetIndex: number,
): readonly ProllyMerkleStep[] {
  if (targetIndex < 0 || targetIndex >= items.length) {
    throw new Error('PROLLY_MERKLE_INDEX_OUT_OF_RANGE')
  }
  const steps: ProllyMerkleStep[] = []
  const descend = (start: number, end: number): void => {
    const len = end - start
    if (len === 1) return
    const split = start + largestPowerOfTwoLessThan(len)
    if (targetIndex < split) {
      descend(start, split)
      const sibling = computeSubtree(items, split, end)
      steps.push({ side: 'right', count: sibling.count, hash: copyBytes(sibling.hash) })
    } else {
      descend(split, end)
      const sibling = computeSubtree(items, start, split)
      steps.push({ side: 'left', count: sibling.count, hash: copyBytes(sibling.hash) })
    }
  }
  descend(0, items.length)
  return steps
}

// ---------------------------------------------------------------------------
// Canonical CBOR codecs for `chronolog-prolly-node/v1` CAS nodes
// ---------------------------------------------------------------------------

export interface ProllyRootHeader {
  readonly keyMode: ProllyKeyMode
  readonly domain: string
  readonly chunker: ProllyChunkerConfig
  readonly count: number
  readonly height: number
  readonly merkleRoot: Uint8Array
  /** CAS hash of the top-level prolly node, or '' when count === 0. */
  readonly nodeCasHash: string
}

export interface ProllyLeafEntry {
  readonly storageKey: Uint8Array
  readonly valueHash: string
}

export interface ProllyLeafNode {
  readonly kind: 'leaf'
  readonly level: 0
  readonly entries: readonly ProllyLeafEntry[]
  readonly merkleHash: Uint8Array
}

export interface ProllyBranchChild {
  readonly maxKey: Uint8Array
  readonly casHash: string
  readonly merkleHash: Uint8Array
  readonly count: number
}

export interface ProllyBranchNode {
  readonly kind: 'branch'
  readonly level: number
  readonly children: readonly ProllyBranchChild[]
  readonly merkleHash: Uint8Array
}

export interface ProllyRootNode extends ProllyRootHeader {
  readonly kind: 'root'
}

export type DecodedProllyNode = ProllyRootNode | ProllyLeafNode | ProllyBranchNode

export function encodeProllyRootHeader(header: ProllyRootHeader): {
  readonly bytes: Uint8Array
  readonly links: readonly string[]
} {
  const domain = validateDomain(header.domain)
  const chunker = validateChunkerConfig(header.chunker)
  if (!Number.isSafeInteger(header.count) || header.count < 0) throw new Error('PROLLY_ROOT_INVALID')
  if (!Number.isSafeInteger(header.height) || header.height < 0) throw new Error('PROLLY_ROOT_INVALID')
  if (header.merkleRoot.length !== 32) throw new Error('PROLLY_ROOT_INVALID')
  if (header.count === 0) {
    if (header.height !== 0 || header.nodeCasHash !== '') throw new Error('PROLLY_ROOT_INVALID')
  } else if (!HEX32.test(header.nodeCasHash)) {
    throw new Error('PROLLY_ROOT_INVALID')
  }
  const nodeBytes = header.count === 0 ? new Uint8Array(0) : hexToBytes(header.nodeCasHash)
  const bytes = encodeCanonicalCbor(
    new Map<CborMapKey, CborValue>([
      ['format', PROLLY_NODE_FORMAT],
      ['kind', 'root'],
      ['keyMode', header.keyMode],
      ['domain', domain],
      ['chunker', [BigInt(chunker.targetSize), BigInt(chunker.minSize), BigInt(chunker.maxSize)]],
      ['count', BigInt(header.count)],
      ['height', BigInt(header.height)],
      ['merkleRoot', header.merkleRoot],
      ['node', nodeBytes],
    ]),
  )
  const links = header.count === 0 ? [] : [header.nodeCasHash]
  return { bytes, links }
}

export function computeProllyRootHeaderHash(header: ProllyRootHeader): string {
  const { bytes, links } = encodeProllyRootHeader(header)
  return computeCasHashPure(bytes, links)
}

export function encodeProllyLeafNode(entries: readonly ProllyLeafEntry[]): {
  readonly bytes: Uint8Array
  readonly links: readonly string[]
  readonly merkleHash: Uint8Array
} {
  if (entries.length === 0) {
    throw new Error('PROLLY_LEAF_EMPTY: non-empty leaf entries required')
  }
  const merkleItems: MerkleLeafItem[] = new Array<MerkleLeafItem>(entries.length)
  const encodedEntries: CborValue[] = new Array<CborValue>(entries.length)
  const links: string[] = new Array<string>(entries.length)
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!
    if (i > 0 && compareBytes(entries[i - 1]!.storageKey, entry.storageKey) >= 0) {
      throw new Error('PROLLY_LEAF_NOT_SORTED')
    }
    if (!HEX32.test(entry.valueHash)) throw new Error('PROLLY_VALUE_HASH_INVALID')
    merkleItems[i] = { count: 1, hash: digestOfEntry(entry) }
    encodedEntries[i] = [entry.storageKey, hexToBytes(entry.valueHash)]
    links[i] = entry.valueHash
  }
  const inner = computeBinaryMerkleRoot(merkleItems)
  const merkleHash = hashProllyNodeMerkle(0, entries.length, inner.hash)
  const bytes = encodeCanonicalCbor(
    new Map<CborMapKey, CborValue>([
      ['format', PROLLY_NODE_FORMAT],
      ['kind', 'leaf'],
      ['level', 0n],
      ['entries', encodedEntries],
      ['merkleHash', merkleHash],
    ]),
  )
  return { bytes, links, merkleHash }
}

export function encodeProllyBranchNode(
  level: number,
  children: readonly ProllyBranchChild[],
): {
  readonly bytes: Uint8Array
  readonly links: readonly string[]
  readonly merkleHash: Uint8Array
  readonly count: number
} {
  if (!Number.isSafeInteger(level) || level < 1) throw new Error('PROLLY_BRANCH_LEVEL_INVALID')
  if (children.length === 0) throw new Error('PROLLY_BRANCH_EMPTY')
  const merkleItems: MerkleLeafItem[] = new Array<MerkleLeafItem>(children.length)
  const encodedChildren: CborValue[] = new Array<CborValue>(children.length)
  const links: string[] = new Array<string>(children.length)
  let totalCount = 0
  for (let i = 0; i < children.length; i++) {
    const child = children[i]!
    if (i > 0 && compareBytes(children[i - 1]!.maxKey, child.maxKey) >= 0) {
      throw new Error('PROLLY_BRANCH_NOT_SORTED')
    }
    if (!HEX32.test(child.casHash)) throw new Error('PROLLY_CHILD_HASH_INVALID')
    if (child.merkleHash.length !== 32) throw new Error('PROLLY_CHILD_MERKLE_INVALID')
    if (!Number.isSafeInteger(child.count) || child.count < 1) throw new Error('PROLLY_CHILD_COUNT_INVALID')
    totalCount += child.count
    merkleItems[i] = { count: child.count, hash: child.merkleHash }
    encodedChildren[i] = [child.maxKey, hexToBytes(child.casHash), child.merkleHash, BigInt(child.count)]
    links[i] = child.casHash
  }
  const inner = computeBinaryMerkleRoot(merkleItems)
  const merkleHash = hashProllyNodeMerkle(level, totalCount, inner.hash)
  const bytes = encodeCanonicalCbor(
    new Map<CborMapKey, CborValue>([
      ['format', PROLLY_NODE_FORMAT],
      ['kind', 'branch'],
      ['level', BigInt(level)],
      ['children', encodedChildren],
      ['merkleHash', merkleHash],
    ]),
  )
  return { bytes, links, merkleHash, count: totalCount }
}

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER)

export function decodeSafeNonNegInt(value: CborValue | undefined): number | null {
  if (typeof value !== 'bigint' || value < 0n || value > MAX_SAFE_BIGINT) return null
  return Number(value)
}

export function decodeProllyNode(bytes: Uint8Array): DecodedProllyNode {
  const raw = assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
  if (!(raw instanceof Map)) {
    throw new Error('PROLLY_NODE_INVALID')
  }
  const decoded: ReadonlyMap<CborMapKey, CborValue> = raw
  if (decoded.get('format') !== PROLLY_NODE_FORMAT) {
    throw new Error('PROLLY_NODE_INVALID')
  }
  const kind = decoded.get('kind')
  if (kind === 'root') {
    const keyMode = decoded.get('keyMode')
    if (keyMode !== 'hash-keyed' && keyMode !== 'order-keyed') throw new Error('PROLLY_ROOT_INVALID')
    const domain = decoded.get('domain')
    if (typeof domain !== 'string' || domain.includes('\0')) throw new Error('PROLLY_ROOT_INVALID')
    const rawChunker = decoded.get('chunker')
    if (!Array.isArray(rawChunker) || rawChunker.length !== 3) throw new Error('PROLLY_ROOT_INVALID')
    const [rawTarget, rawMin, rawMax] = rawChunker as readonly CborValue[]
    const targetSize = decodeSafeNonNegInt(rawTarget)
    const minSize = decodeSafeNonNegInt(rawMin)
    const maxSize = decodeSafeNonNegInt(rawMax)
    if (targetSize === null || minSize === null || maxSize === null) {
      throw new Error('PROLLY_ROOT_INVALID')
    }
    const chunker = validateChunkerConfig({ targetSize, minSize, maxSize })
    const count = decodeSafeNonNegInt(decoded.get('count'))
    const height = decodeSafeNonNegInt(decoded.get('height'))
    const merkleRoot = decoded.get('merkleRoot')
    const nodeBytes = decoded.get('node')
    if (
      count === null ||
      height === null ||
      !(merkleRoot instanceof Uint8Array) ||
      merkleRoot.length !== 32 ||
      !(nodeBytes instanceof Uint8Array)
    ) {
      throw new Error('PROLLY_ROOT_INVALID')
    }
    if (count === 0) {
      if (height !== 0 || nodeBytes.length !== 0) throw new Error('PROLLY_ROOT_INVALID')
    } else if (nodeBytes.length !== 32) {
      throw new Error('PROLLY_ROOT_INVALID')
    }
    return {
      kind: 'root',
      keyMode,
      domain,
      chunker,
      count,
      height,
      merkleRoot: copyBytes(merkleRoot),
      nodeCasHash: count === 0 ? '' : bytesToHex(nodeBytes),
    }
  }
  if (kind === 'leaf') {
    if (decoded.get('level') !== 0n) throw new Error('PROLLY_LEAF_INVALID')
    const rawEntries = decoded.get('entries')
    const merkleHash = decoded.get('merkleHash')
    if (!Array.isArray(rawEntries) || rawEntries.length === 0 || !(merkleHash instanceof Uint8Array) || merkleHash.length !== 32) {
      throw new Error('PROLLY_LEAF_INVALID')
    }
    const rawEntryList = rawEntries as readonly CborValue[]
    const entries: ProllyLeafEntry[] = new Array<ProllyLeafEntry>(rawEntryList.length)
    for (let i = 0; i < rawEntryList.length; i++) {
      const item = rawEntryList[i]
      if (!Array.isArray(item) || item.length !== 2) throw new Error('PROLLY_LEAF_INVALID')
      const [k, vh] = item as readonly CborValue[]
      if (!(k instanceof Uint8Array) || !(vh instanceof Uint8Array) || vh.length !== 32) {
        throw new Error('PROLLY_LEAF_INVALID')
      }
      if (i > 0 && compareBytes(entries[i - 1]!.storageKey, k) >= 0) {
        throw new Error('PROLLY_LEAF_NOT_SORTED')
      }
      entries[i] = { storageKey: copyBytes(k), valueHash: bytesToHex(vh) }
    }
    return { kind: 'leaf', level: 0, entries, merkleHash: copyBytes(merkleHash) }
  }
  if (kind === 'branch') {
    const level = decodeSafeNonNegInt(decoded.get('level'))
    const rawChildren = decoded.get('children')
    const merkleHash = decoded.get('merkleHash')
    if (
      level === null ||
      level < 1 ||
      !Array.isArray(rawChildren) ||
      rawChildren.length === 0 ||
      !(merkleHash instanceof Uint8Array) ||
      merkleHash.length !== 32
    ) {
      throw new Error('PROLLY_BRANCH_INVALID')
    }
    const rawChildList = rawChildren as readonly CborValue[]
    const children: ProllyBranchChild[] = new Array<ProllyBranchChild>(rawChildList.length)
    for (let i = 0; i < rawChildList.length; i++) {
      const item = rawChildList[i]
      if (!Array.isArray(item) || item.length !== 4) throw new Error('PROLLY_BRANCH_INVALID')
      const [maxKey, casHashBytes, childMerkleHash, rawCount] = item as readonly CborValue[]
      const count = decodeSafeNonNegInt(rawCount)
      if (
        !(maxKey instanceof Uint8Array) ||
        !(casHashBytes instanceof Uint8Array) ||
        casHashBytes.length !== 32 ||
        !(childMerkleHash instanceof Uint8Array) ||
        childMerkleHash.length !== 32 ||
        count === null ||
        count < 1
      ) {
        throw new Error('PROLLY_BRANCH_INVALID')
      }
      if (i > 0 && compareBytes(children[i - 1]!.maxKey, maxKey) >= 0) {
        throw new Error('PROLLY_BRANCH_NOT_SORTED')
      }
      children[i] = {
        maxKey: copyBytes(maxKey),
        casHash: bytesToHex(casHashBytes),
        merkleHash: copyBytes(childMerkleHash),
        count,
      }
    }
    return { kind: 'branch', level, children, merkleHash: copyBytes(merkleHash) }
  }
  throw new Error('PROLLY_NODE_INVALID')
}
