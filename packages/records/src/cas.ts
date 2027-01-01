import { OverlayBytesStore, PersistentOverlayBytesStore } from './overlay-store.js'
import {
  assertCanonicalCbor,
  bytesToHex,
  copyBytes,
  decodeCanonicalCbor,
  DEFAULT_DECODE_LIMITS,
  equalBytes,
  hashDomainMany,
  hashDomainSync,
  hexToBytes,
  perfCount,
  reportFault,
  takeOldest,
  type CborValue,
} from '@chronolog/canonical'
import { deleteBytesMany, readBytesMany, writeBytesMany, type BytesStore, type BytesStoreEntry } from './bytes-store.js'
import { CasRetention, casRetentionOwner, type CasRetentionRevision, type CasRetentionUpdate, type CasRetentionNode } from './cas-retention.js'
import { decodePrivateCasEnvelope, encodePrivateCasEnvelope } from './private-cas-envelope.js'
import { CAS_COMPRESSION_MIN_BYTES, CAS_TRANSFER_MAX_INFLATED_BYTES, compressedCasBodyPlainLength, decodeCasBody, decodeCasBodyAsync, encodeCasBodyAsync, isCompressedCasBody, NATIVE_STREAM_MIN_BYTES, type CasCompression } from './cas-body-encoding.js'

export type CasPartition = 'public' | 'private'

export interface CasNode {
  readonly bytes: Uint8Array
  readonly links: readonly string[]
}

const BATCH = Symbol('chronolog.casBatch')
/** A staged replay has its own lifetime even when several kernels share one CAS cache. */
export interface CasBatch { readonly [BATCH]: true }
/** `body` as in `WriteNode`. */
interface StagedNode { readonly encoded: Uint8Array; readonly node: CasNode; readonly partitions: Set<CasPartition>; readonly body?: Uint8Array }
interface BatchData { readonly items: Map<string, StagedNode>; readonly publication?: PublicationData; flushing: boolean }
interface PublicationData { readonly owner: string | null; readonly children: Set<string>; active: boolean; closing: boolean; finishing: Promise<unknown> | null; pending: number }
export interface CasPublication {
  /** A scoped writer sharing the original store's read cache and partition checks. */
  readonly cas: ContentAddressedStore
  readonly owner: string | null
  /** False leaves the hold active: reread the reference record before retrying its revision. */
  finish(update?: CasRetentionUpdate, options?: { readonly revision?: CasRetentionRevision }): Promise<boolean>
  /** Run `prepare` and the atomic finish inside the retention guard, then prune outside the lane. */
  finishGuarded(prepare: (revision: CasRetentionRevision | undefined) => Promise<CasRetentionUpdate>): Promise<void>
  abort(): Promise<void>
}
/** `brief`: it is not kept for long, so it is stored as it is instead of compressed. */
interface CasPutOptions { readonly cache?: boolean; readonly staged?: boolean; readonly brief?: boolean; readonly soon?: boolean }
/** `body`: a compressed frame that inflates to `encoded` (a transferred one), or `encoded` itself, stored as it is instead of compressing `encoded`. */
interface WriteNode { readonly hash: string; readonly encoded: Uint8Array; readonly node: CasNode; readonly partition: CasPartition; readonly force?: boolean; readonly body?: Uint8Array }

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

/** A prepared node's own bytes, never to be written to. */
export function preparedCasBytes(prepared: PreparedCasNode): Uint8Array { return preparedData(prepared).node.bytes }

export interface CasOffload {
  /** The hashes of canonical CAS node encodings, found off-thread; `items` stay the caller's. `null`: hash them here. */
  hashNodes?(items: readonly Uint8Array[]): Promise<readonly string[] | null>
  /**
   * `encodeCasBodyAsync` of one encoding off-thread, batched with those asked for alongside it: what is
   * worth a batch is the offload's to say. `undefined`: not one it takes.
   */
  encode?(plain: Uint8Array, compression: CasCompression): Promise<Uint8Array> | undefined
}

export interface CasOptions {
  readonly store: BytesStore
  readonly prefix?: string
  /** Verified log identity for private-node access. Omit only for trusted host storage utilities. */
  readonly scope?: string
  /** Optional off-thread offload for CAS hashing and compression (process workers). */
  readonly offload?: CasOffload
  /**
   * Entry bound of the in-memory read cache (default: one entry per KiB of `maxCacheBytes`). The
   * byte bound is the real limit; this one only caps per-entry overhead, so small nodes (a machine's
   * 4 KiB RAM pages) get the same room as large ones.
   */
  readonly maxCacheEntries?: number
  /** Byte bound of the in-memory read cache (encoded plus decoded bytes; default 64 MiB). */
  readonly maxCacheBytes?: number
  /**
   * Byte bound of the nodes a reader that loads whole trees (`retainReads({ wholeTrees: true })`,
   * `hydrateTree`) keeps in memory while it runs (default 512 MiB, `DEFAULT_CAS_RETAINED_BYTES`):
   * a WASI run holds the packages and drive files it reads, so it does not restart once per node.
   * The bound is the largest working set one run can finish with: a run restarts on each node it
   * misses, so past the bound (with the LRU cache) it faults per node and can run out of attempts
   * (`WASI_PROC_V3_MAX_ATTEMPTS_EXCEEDED`, as `%pip install numpy` did at 128 MiB). Other readers
   * keep at most `maxCacheBytes`. When the last reader releases, the nodes go to the read cache, for
   * the next run of the same program; of more than that cache may hold
   * (`maxCacheBytes`), the smallest, up to half of it.
   */
  readonly maxRetainedBytes?: number
  readonly maxChunkBytes?: number
  /**
   * How node bodies are written at rest (`deflate-raw`, the default, or `none`). Bodies of either
   * encoding are always readable, and hashes cover the plain canonical bytes either way.
   */
  readonly compression?: CasCompression
  /**
   * `false`: never deflate a node itself, only keep the frames it receives as they came (a
   * disposable in-memory overlay, whose own writes are read back and dropped: deflating them is
   * work for nothing). What it holds plain it reads and sends plain, a valid encoding everywhere.
   * Default `true`.
   */
  readonly compressWrites?: boolean
}

/** Default byte bound of a store's in-memory read cache (`CasOptions.maxCacheBytes`). */
export const DEFAULT_CAS_CACHE_BYTES = 64 * 1024 * 1024
/** Default byte bound of the nodes whole-tree readers hold (`CasOptions.maxRetainedBytes`). */
export const DEFAULT_CAS_RETAINED_BYTES = 512 * 1024 * 1024
/** Default maximum payload of one CAS node (`CasOptions.maxChunkBytes`). */
export const DEFAULT_CAS_MAX_CHUNK_BYTES = 4 * 1024 * 1024

interface CacheEntry {
  readonly hash: string
  readonly encoded: Uint8Array
  /** A view of `encoded` (`casNodeView`), made on first read: it holds no bytes of its own. */
  node: CasNode | null
  canonical: boolean
  readonly partitions: Set<CasPartition>
  /** Bytes this entry holds: its encoding, which its node views. */
  readonly size: number
}

const HEX32 = /^[0-9a-f]{64}$/u
/** What a node that `readAhead` asks for and the store does not hold counts against the call's bytes. */
const READ_AHEAD_MISS_BYTES = 1024
const DEFAULT_STORE_PREFIX = 'cas/'
/** Public CAS keys in a BytesStore using the default prefix. */
export const PUBLIC_CAS_STORE_PREFIX = `${DEFAULT_STORE_PREFIX}pub/`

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
    verifiedBytes -= takeOldest(verifiedNodes)![1].byteLength + 256
  }
}

/** Return the actual hash; an expected hash only selects an exact-byte comparison candidate. `own`: nobody else holds `encoded`, or ever changes it. */
function hashAgainstExpected(expected: string, encoded: Uint8Array, own = false): string {
  const known = verifiedNodes.get(expected)
  if (known !== undefined && equalBytes(known, encoded)) {
    verifiedNodes.delete(expected)
    verifiedNodes.set(expected, known)
    return expected
  }
  return own ? hashFreshCasNode(encoded) : hashCasNode(encoded)
}

/** So many of those are under way at once: a store answers one after a round trip, on a thread that has other things to do. */
const CAS_READS_AT_ONCE = 4
/** Bytes of nodes that one transaction writes, beyond its first node. */
const CAS_WRITE_BYTES = 8 * 1024 * 1024
/** Trees known to be whole that are kept in mind (`isWhole`), 100 bytes each. */
const MAX_WHOLE = 16_384
/** Max keys per single `BytesStore.getMany` call (`BYTES_STORE_CONDITIONAL_BATCH_LIMIT`). */
const CAS_GET_MANY_CHUNK = 128
/** What `getMany` reads side by side. Who reads a graph level by level asks for so many at a time: with fewer, each batch waits for the one before. */
export const CAS_NODES_AT_ONCE = CAS_READS_AT_ONCE * CAS_GET_MANY_CHUNK
/** Most bytes of nodes from elsewhere that are read from memory while the store takes them in (`putManyVerified` with `soon`): from there on whoever brings more waits. */
export const CAS_ARRIVED_BYTES = 32 * 1024 * 1024
/** Past this much of what this device made and hasn't stored yet, whoever writes more waits for the store (`put` with `soon`). */
export const CAS_LOOSE_BYTES = 128 * 1024 * 1024

/** Verify a batch of stored canonical node encodings against their expected hashes via WebCrypto. `own`: as `hashAgainstExpected`'s. */
async function assertCasHashesMatch(items: readonly { readonly hash: string; readonly raw: Uint8Array }[], own = false, offload?: CasOffload): Promise<void> {
  const toHash: { readonly hash: string; readonly raw: Uint8Array }[] = []
  for (const item of items) {
    const known = verifiedNodes.get(item.hash)
    if (known !== undefined && equalBytes(known, item.raw)) {
      verifiedNodes.delete(item.hash)
      verifiedNodes.set(item.hash, known)
      continue
    }
    toHash.push(item)
  }
  if (toHash.length === 0) return
  const raws = toHash.map(item => item.raw)
  const away = own ? await offload?.hashNodes?.(raws).catch(() => null) : undefined
  if (away) countHash(raws.length)
  const actual = away ?? await hashEncodings(raws, own)
  for (let i = 0; i < toHash.length; i++) {
    if (actual[i] !== toHash[i]!.hash) throw new Error(`CAS_CORRUPT: ${toHash[i]!.hash}`)
    // As hashing here remembers it
    if (away) rememberVerifiedBytes(toHash[i]!.hash, raws[i]!)
  }
}

function assertHashHex(hash: string): void {
  if (!HEX32.test(hash)) throw new Error(`CAS_HASH_INVALID: ${hash}`)
}

function encodeSortedCasNode(bytes: Uint8Array, uniqueLinks: readonly string[]): Uint8Array {
  // `encodeCanonicalCbor([bytes, links])`, written at once: every write and many reads make one
  const count = uniqueLinks.length
  const out = new Uint8Array(1 + headBytes(bytes.length) + bytes.length + headBytes(count) + count * 34)
  let at = putHead(out, 0, 4, 2)
  at = putHead(out, at, 2, bytes.length)
  out.set(bytes, at)
  at = putHead(out, at + bytes.length, 4, count)
  for (const hash of uniqueLinks) {
    assertHashHex(hash)
    at = putHead(out, at, 2, 32)
    out.set(hexToBytes(hash), at)
    at += 32
  }
  return out
}

/** How many bytes canonical CBOR's head of `value` takes. */
const headBytes = (value: number): number => value < 24 ? 1 : value < 0x100 ? 2 : value < 0x1_0000 ? 3 : value < 0x1_0000_0000 ? 5 : 9

/** Writes that head at `at`. Returns where it ends. */
function putHead(out: Uint8Array, at: number, major: number, value: number): number {
  const size = headBytes(value) - 1
  out[at] = major << 5 | (size === 0 ? value : 23 + 32 - Math.clz32(size))
  for (let i = size, rest = value; i > 0; i--, rest = Math.floor(rest / 256)) out[at + i] = rest % 256
  return at + size + 1
}

/**
 * Canonical encoding of an explicit-link CAS DAG node.
 * Node hash = hashDomainSync('cas', canonicalCbor([bytes, sortedUniqueLinkBytes])).
 */
export function encodeCasNode(bytes: Uint8Array, links: readonly string[] = []): Uint8Array {
  const unique = links.length <= 1 ? links : [...new Set(links)].sort()
  return encodeSortedCasNode(bytes, unique)
}

function assertStrictlyAscendingLinks(links: readonly string[]): void {
  for (let i = 1; i < links.length; i++) {
    if (links[i]! <= links[i - 1]!) throw new Error('CAS_NODE_NOT_CANONICAL')
  }
}

export function decodeCasNode(encoded: Uint8Array): CasNode {
  const { bytes, links } = checkedNodeView(encoded)
  return { bytes: copyBytes(bytes), links }
}

/** `decodeCasNode`, whose data is a view of `encoded`: for bytes the store holds as its own, and never hands out to be changed. */
function checkedNodeView(encoded: Uint8Array): CasNode {
  // The framing says all there is to check. What it refuses, the decoder below names.
  try {
    const { data, end, links } = casNodeFrame(encoded, true)
    return { bytes: encoded.subarray(data, end), links }
  } catch { /* below */ }
  const decoded = assertCanonicalCbor(encoded, DEFAULT_DECODE_LIMITS)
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

/**
 * The links of a canonical CAS node encoding (`encodeCasNode`), read from its framing alone: the
 * two-element array, the data's length (skipped, never decoded) and the list of 32-byte links. For
 * bytes a store holds as its own (`exportOwnBodies`); anything else is decoded and verified.
 * CAS_NODE_INVALID when the framing is not a node's.
 */
export function trustedCasNodeLinks(encoded: Uint8Array): string[] {
  return casNodeFrame(encoded).links
}

/**
 * The node a canonical CAS node encoding holds, read from its framing alone (`trustedCasNodeLinks`),
 * whose data is a view of `encoded`: for bytes a store already checked against their hash, or checks before it takes them.
 */
export function casNodeView(encoded: Uint8Array): CasNode {
  const { data, end, links } = casNodeFrame(encoded)
  return { bytes: encoded.subarray(data, end), links }
}

/** Where a node encoding's data starts and ends, and its links, from its framing alone. `strict`: only as `encodeCanonicalCbor` writes it, within the decoder's limits. */
function casNodeFrame(encoded: Uint8Array, strict = false): { readonly data: number; readonly end: number; readonly links: string[] } {
  let at = 0
  const head = (major: number): number => {
    const byte = encoded[at++]
    if (byte === undefined || byte >> 5 !== major) throw new Error('CAS_NODE_INVALID')
    const info = byte & 31
    if (info < 24) return info
    const size = info === 24 ? 1 : info === 25 ? 2 : info === 26 ? 4 : info === 27 ? 8 : 0
    if (size === 0 || at + size > encoded.length) throw new Error('CAS_NODE_INVALID')
    let value = 0
    for (let i = 0; i < size; i++) value = value * 256 + encoded[at++]!
    if (strict && headBytes(value) !== size + 1) throw new Error('CAS_NODE_INVALID')
    return value
  }
  if (head(4) !== 2) throw new Error('CAS_NODE_INVALID')
  const dataLen = head(2)
  const data = at
  at += dataLen
  if (at > encoded.length) throw new Error('CAS_NODE_INVALID')
  const end = at
  const count = head(4)
  if (count > (encoded.length - at) / 34) throw new Error('CAS_NODE_INVALID')
  const links = new Array<string>(count)
  for (let i = 0; i < count; i++) {
    if (head(2) !== 32 || at + 32 > encoded.length) throw new Error('CAS_NODE_INVALID')
    links[i] = bytesToHex(encoded.subarray(at, at + 32))
    at += 32
  }
  if (at !== encoded.length || (strict && (at > DEFAULT_DECODE_LIMITS.maxBytes || count > DEFAULT_DECODE_LIMITS.maxArrayItems))) throw new Error('CAS_NODE_INVALID')
  return { data, end, links }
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

/** Every node hash that is computed (`cas.hash`), not one compared with bytes verified before. */
const countHash = (nodes: number): void => { perfCount('cas.hash', nodes) }

/** Hash an internally created, unshared encoded CAS node buffer without copying it again. */
function hashFreshCasNode(encoded: Uint8Array): string {
  countHash(1)
  const hash = bytesToHex(hashDomainSync('cas', encoded))
  if (encoded.byteLength <= MAX_VERIFIED_NODE_BYTES) rememberVerifiedBytes(hash, encoded)
  return hash
}

export function hashCasNode(encoded: Uint8Array): string {
  // Capture before hashing so a shared caller buffer cannot change the verification evidence
  // between the digest calculation and memo publication.
  const captured = encoded.byteLength <= MAX_VERIFIED_NODE_BYTES ? copyBytes(encoded) : null
  countHash(1)
  const hash = bytesToHex(hashDomainSync('cas', captured ?? encoded))
  if (captured !== null) rememberVerifiedBytes(hash, captured)
  return hash
}

/**
 * The hashes of nodes' encodings (`hashCasNode` of each), hashed in one batch (`hashDomainMany`:
 * WebCrypto in parallel in a browser). Each is remembered as verified, so a later check of the same
 * bytes against its hash (`casNodeHashMatches`, `putManyVerified`) compares them instead of hashing
 * again. `webCrypto` is `hashDomainMany`'s.
 */
export function hashCasNodes(encoded: readonly Uint8Array[], options: { readonly webCrypto?: boolean } = {}): Promise<string[]> {
  return hashEncodings(encoded, false, options)
}

async function hashEncodings(encoded: readonly Uint8Array[], own: boolean, options: { readonly webCrypto?: boolean } = {}): Promise<string[]> {
  // Captured before hashing, as `hashCasNode` does: what is remembered is what was hashed
  const captured = own ? encoded : encoded.map(bytes => bytes.byteLength <= MAX_VERIFIED_NODE_BYTES ? copyBytes(bytes) : bytes)
  countHash(captured.length)
  const digests = await hashDomainMany('cas', captured, options)
  return captured.map((bytes, index) => {
    const hash = bytesToHex(digests[index]!)
    if (bytes.byteLength <= MAX_VERIFIED_NODE_BYTES) rememberVerifiedBytes(hash, bytes)
    return hash
  })
}

/** Whether `encoded` hashes to `expected` (`hashCasNode`), compared with bytes verified before when they were. */
export function casNodeHashMatches(expected: string, encoded: Uint8Array): boolean {
  return hashAgainstExpected(expected, encoded) === expected
}

/**
 * The canonical bytes a transferred body stands for when it is a compressed frame
 * (`encodeCasBody`) that inflates, within `maxPlainBytes`, to a node hashing to `expectedHash`;
 * otherwise `body` itself (a canonical node or bare leaf, which the caller verifies).
 * `budget.inflated` totals the bytes inflated across one transfer, which throws
 * `CAS_TRANSFER_TOO_LARGE` past `budget.max` (default `CAS_TRANSFER_MAX_INFLATED_BYTES`).
 */
export function plainCasTransferBody(
  expectedHash: string, body: Uint8Array, maxPlainBytes: number,
  budget: { inflated: number; readonly max?: number } = { inflated: 0 },
): Uint8Array {
  if (!isCompressedCasBody(body)) return body
  let plain: Uint8Array
  try { plain = decodeCasBody(body, maxPlainBytes) } catch { return body }
  budget.inflated += plain.byteLength
  if (budget.inflated > (budget.max ?? CAS_TRANSFER_MAX_INFLATED_BYTES)) throw new Error('CAS_TRANSFER_TOO_LARGE')
  if (hashAgainstExpected(expectedHash, plain) !== expectedHash) return body
  transferFrames.set(plain, copyBytes(body))
  return plain
}

/**
 * `plainCasTransferBody` of each `items` body, the same bytes, with every node hashed in one batch
 * (`hashCasNodes`) instead of one after another: what each inflates to, and each body as it came.
 * `budget.inflated` counts, as `plainCasTransferBody` does, the bytes actually inflated: a frame
 * that does not inflate counts nothing, whatever length it declares, and the call throws
 * `CAS_TRANSFER_TOO_LARGE` once the count passes `budget.max`, before any node is hashed. Frames
 * inflate concurrently only while the lengths they declare fit what is left of the budget (at least
 * one at a time), so the bytes in flight stay within it.
 */
export async function plainCasTransferBodies(
  items: readonly { readonly hash: string; readonly body: Uint8Array }[], maxPlainBytes: number,
  budget: { inflated: number; readonly max?: number } = { inflated: 0 },
): Promise<Uint8Array[]> {
  const max = budget.max ?? CAS_TRANSFER_MAX_INFLATED_BYTES
  const plains: (Uint8Array | null)[] = items.map(() => null)
  const frames = items.flatMap(({ body }, index) => (isCompressedCasBody(body) ? [index] : []))
  for (let at = 0; at < frames.length;) {
    // A window of frames whose declared lengths fit what is left (a declared length is only a bound)
    const window: number[] = []
    let reserved = 0
    for (; at < frames.length; at++) {
      const declared = Math.min(compressedCasBodyPlainLength(items[frames[at]!]!.body) ?? 0, maxPlainBytes)
      if (window.length > 0 && budget.inflated + reserved + declared > max) break
      window.push(frames[at]!)
      reserved += declared
    }
    const inflated = await Promise.all(window.map(async index => {
      try { return await decodeCasBodyAsync(items[index]!.body, maxPlainBytes) } catch { return null }
    }))
    for (const [i, plain] of inflated.entries()) {
      if (plain === null) continue
      budget.inflated += plain.byteLength
      if (budget.inflated > max) throw new Error('CAS_TRANSFER_TOO_LARGE')
      plains[window[i]!] = plain
    }
  }
  // Every candidate encoding at once: a plain body, and what a frame inflates to
  await hashCasNodes(items.map(({ body }, index) => plains[index] ?? body))
  return items.map(({ hash, body }, index) => {
    const plain = plains[index]
    if (plain === null || plain === undefined || !casNodeHashMatches(hash, plain)) return body
    transferFrames.set(plain, copyBytes(body))
    return plain
  })
}

/**
 * The compressed frames plain transferred bytes were inflated from (`inflateCasTransferFrame`,
 * `plainCasTransferBody`), by the plain bytes. Only an inflate here records one, so a frame is
 * known to inflate to its key: `putManyVerified` stores it as it came, never compressing the node
 * again (the encoding is physical framing; the store still verifies the plain bytes' hash).
 */
const transferFrames = new WeakMap<Uint8Array, Uint8Array>()

/**
 * The canonical bytes of a compressed transfer frame (`decodeCasBody`), remembered with the frame
 * so that `putManyVerified` of the result stores the frame instead of compressing again. `frame`
 * must be the caller's own copy (it is kept, not copied).
 */
export function inflateCasTransferFrame(frame: Uint8Array, maxPlainBytes: number): Uint8Array {
  const plain = decodeCasBody(frame, maxPlainBytes)
  if (plain !== frame) transferFrames.set(plain, frame)
  return plain
}

/**
 * The canonical bytes of each transfer body, a frame remembered as `inflateCasTransferFrame` does,
 * so that the store keeps it as it came. A body that does not inflate within `maxPlainBytes`
 * throws. The caller bounds what the bodies declare together, and checks each node's hash.
 */
export async function inflateCasTransferFrames(bodies: readonly Uint8Array[], maxPlainBytes: number): Promise<Uint8Array[]> {
  return Promise.all(bodies.map(async body => {
    if (!isCompressedCasBody(body)) return body
    const plain = await decodeCasBodyAsync(body, maxPlainBytes)
    transferFrames.set(plain, body)
    return plain
  }))
}

/** A node's transfer body, as `getTransferBody` gives it. */
/** `links` and `bytes`: the node itself, where whoever reads asks for its links. */
export interface TransferBody { readonly body: Uint8Array; readonly plainByteLength: number; readonly links?: readonly string[]; readonly bytes?: Uint8Array }
/** One hash's outcome in `getTransferBodies`: what `getTransferBody` gives, or what it throws. */
export type TransferOutcome = { readonly ok: true; readonly value: TransferBody | null } | { readonly ok: false; readonly error: unknown }
/** Store reads a batch of transfer bodies has out at once on a store without `getMany`. */
const TRANSFER_READS_PARALLEL = 16

function transferOf(got: Uint8Array | { readonly plain: Uint8Array; readonly body: Uint8Array } | null, links: boolean): TransferBody | null {
  if (got === null) return null
  const plain = got instanceof Uint8Array ? got : got.plain
  const linked: Partial<CasNode> = links ? decodeCasNodeTrusted(plain) : {}
  return got instanceof Uint8Array ? { body: got, plainByteLength: got.byteLength, ...linked } : { body: got.body, plainByteLength: got.plain.byteLength, ...linked }
}

async function settle(read: () => Promise<TransferBody | null>, options: { readonly links?: boolean }): Promise<TransferOutcome> {
  try {
    const value = await read()
    return { ok: true, value: value === null || options.links === true ? value : { body: value.body, plainByteLength: value.plainByteLength } }
  } catch (error) { return { ok: false, error } }
}

export function computeCasHash(bytes: Uint8Array, links: readonly string[] = []): string {
  return hashFreshCasNode(encodeCasNode(bytes, links))
}

type FreshCasNode = { readonly hash: string; readonly node: CasNode; readonly encoded: Uint8Array }

/** The node of `bytes`, copied once: its encoding, which the node's own bytes are a part of, and the node, without its hash. */
function encodeFreshCasNode(bytes: Uint8Array, links: readonly string[]): Omit<FreshCasNode, 'hash'> {
  const unique = links.length <= 1 ? (links.length === 1 ? [links[0]!] : []) : [...new Set(links)].sort()
  const encoded = encodeSortedCasNode(bytes, unique), at = 1 + headBytes(bytes.byteLength)
  return { node: { bytes: encoded.subarray(at, at + bytes.byteLength), links: unique }, encoded }
}

function freshCasNode(bytes: Uint8Array, links: readonly string[]): FreshCasNode {
  const fresh = encodeFreshCasNode(bytes, links)
  return { hash: hashFreshCasNode(fresh.encoded), ...fresh }
}

/** From this size a write that is awaited anyway has its node hashed by `hashDomainMany`. */
const HASH_BESIDE_BYTES = 32 * 1024

/**
 * `freshCasNode`, of the bytes as they are now, with the hash that a browser's WebCrypto takes where it has no native
 * hasher to call at once: its JavaScript one is several times slower on large nodes.
 */
async function freshCasNodeBeside(bytes: Uint8Array, links: readonly string[]): Promise<FreshCasNode> {
  const fresh = encodeFreshCasNode(bytes, links)
  const [hash] = await hashEncodings([fresh.encoded], true)
  return { hash: hash!, ...fresh }
}

/** Copy mutable inputs once so callers can safely reuse the same canonical node across writes. */
export function prepareCasNode(bytes: Uint8Array, links: readonly string[] = []): PreparedCasNode {
  const { hash, node, encoded } = freshCasNode(bytes, links)
  const prepared: PreparedCasNode = Object.freeze({ hash, byteLength: node.bytes.byteLength, [PREPARED_NODE]: true as const })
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
const isIn = <T extends { readonly partitions: ReadonlySet<CasPartition> }>(node: T | undefined, partition: CasPartition | 'any'): node is T =>
  node !== undefined && (partition === 'any' || node.partitions.has(partition))

/** Nodes `ensureLoaded` reads ahead below a faulted node (see `#prefetchLinks`). */
const FAULT_PREFETCH_NODES = 512

export class ContentAddressedStore {
  readonly retention: CasRetention
  readonly #store: BytesStore
  readonly #overlayStore: OverlayBytesStore | PersistentOverlayBytesStore | null
  readonly #prefix: string
  readonly #scope: string | null
  readonly #privateGrants = new Set<string>()
  readonly #maxCacheEntries: number
  readonly #maxChunkBytes: number
  /** `node` is decoded lazily: nodes preloaded on cold open are only decoded when first read. */
  /** LRU read cache, bounded by entries and by bytes. */
  readonly #cache = new Map<string, CacheEntry>()
  #cacheBytes = 0
  readonly #maxCacheBytes: number
  readonly #compression: CasCompression
  readonly #staged = new Map<string, StagedNode>()
  /**
   * Nodes a reducer staged while no open batch could take them (none open, or every open one
   * flushing), such as a session's provisional fold. No batch will flush them, so they are
   * persisted at once like an ordinary `put`, and stay readable as staged until that commits.
   * Before, another batch's flush or rollback dropped them while state still named them, and a
   * durable store then missed them (MISSING_DEPENDENCY).
   */
  readonly #loose = new Map<string, StagedNode>()
  /** Those of them that came from elsewhere, a node before what it names (`putManyVerified` with `soon`), and their bytes. */
  readonly #arrived = new Set<string>()
  #arrivedBytes = 0
  /** Of all that waits in `#loose` to be stored. */
  #looseBytes = 0
  /** Ends when those written now are stored. */
  #looseRound: Promise<void> = Promise.resolve()
  #looseWrite: Promise<void> | null = null
  readonly #batches = new Map<CasBatch, BatchData>()
  readonly #publications = new WeakMap<CasPublication, PublicationData>()
  readonly #known = new Map<string, Set<CasPartition>>()
  /** Of those, the ones read or written here that link nothing, with the size of their payload (`leafSize`). */
  readonly #leaves = new Map<string, number>()
  /** Public nodes known to be here with all they link, the one asked for last at the end. */
  readonly #whole = new Set<string>()
  /** As of which `readCacheIdentity` `#whole` has what earlier pages found, and how many are new since it was kept. */
  #wholeOf: object | null = null
  #wholeNew = 0
  readonly #pinned = new Set<string>()
  readonly #pinOwners = new Map<string, Promise<string | null>>()
  #sweepEpoch = 0n
  #observedSweep = 0n
  #readCacheIdentity: object = {}
  /** A new object whenever this store dropped content, deleted or in a batch given up: what a
   * worker or a memo holds to be here may not be. */
  get readCacheIdentity(): object { return this.#readCacheIdentity }
  #writeTail: Promise<void> = Promise.resolve()
  /**
   * Nodes demand-paged in (`ensureLoaded`, its read-ahead) while a reader holds `retainReads()`:
   * an invocation restarts after each fault, so a working set larger than the LRU cache would
   * otherwise evict what the restart needs again. Bounded by the cache's byte capacity.
   */
  readonly #retained = new Map<string, { readonly node: CasNode; readonly partitions: Set<CasPartition>; ahead?: boolean }>()
  #retainedBytes = 0
  /** Bytes that `readAhead` loaded and a reader then read (`aheadRead`). */
  #aheadRead = 0
  /** `#sweepEpoch` as the first of them was read: content deleted since may be among them. */
  #retainedEpoch = 0n
  #retainers = 0
  /** Readers holding `retainReads({ wholeTrees: true })`: while any does, the bound is `maxRetainedBytes`. */
  #treeReaders = 0
  readonly #maxRetainedBytes: number
  #gcInProgress = false
  #bytesWritten = 0
  readonly #compressWrites: boolean
  #offload: CasOffload | undefined
  /** Optional one-collection grace period for producers not yet named by committed state. */
  #recent: Set<string> | null = null
  /**
   * True when the persisted index is partial (`markPartial`: a warm open that did not list the
   * store's CAS keys). Lookups then fall through to the store; whatever needs every persisted
   * node (GC, `deleteNodes`, exports of every known node) lists the keys once (`indexAll`).
   */
  #partial = false

  constructor(options: CasOptions) {
    this.#store = options.store
    this.#overlayStore = options.store instanceof OverlayBytesStore || options.store instanceof PersistentOverlayBytesStore
      ? options.store
      : null
    this.#prefix = options.prefix ?? DEFAULT_STORE_PREFIX
    this.#scope = options.scope ?? null
    if (this.#scope !== null) assertHashHex(this.#scope)
    this.retention = new CasRetention(this.#store, { casPrefix: this.#prefix })
    this.#maxCacheBytes = options.maxCacheBytes ?? DEFAULT_CAS_CACHE_BYTES
    this.#maxRetainedBytes = Math.max(this.#maxCacheBytes, options.maxRetainedBytes ?? DEFAULT_CAS_RETAINED_BYTES)
    this.#maxCacheEntries = options.maxCacheEntries ?? Math.max(4096, Math.floor(this.#maxCacheBytes / 1024))
    this.#maxChunkBytes = options.maxChunkBytes ?? DEFAULT_CAS_MAX_CHUNK_BYTES
    this.#compression = options.compression ?? 'deflate-raw'
    this.#compressWrites = options.compressWrites ?? true
    this.#offload = options.offload
  }

  /** Attach or clear an off-thread worker offload for CAS hashing and compression. */
  setOffload(offload: CasOffload | undefined): void { this.#offload = offload }

  /** Monotonic sweep epoch incremented whenever nodes are deleted by GC or `deleteNodes`. */
  get sweepEpoch(): bigint {
    return this.#sweepEpoch
  }

  /** `createOverlay({ readThrough: true })`: the store whose in-memory nodes synchronous reads fall back to. */
  #syncParent: ContentAddressedStore | null = null

  #key(partition: CasPartition, hash: string): string {
    return `${this.#prefix}${partition === 'public' ? 'pub' : 'priv'}/${hash}`
  }

  /**
   * Isolated candidate writes over the same immutable bytes and exact private access scope.
   * `readThrough`: synchronous reads also see this store's in-memory nodes (staged, retained,
   * cached), for synchronous engines (a scratch SQL branch) that cannot fault a node in. Writes stay
   * in the overlay either way. `compressWrites: false`: the overlay deflates none of its own writes
   * (`CasOptions.compressWrites`); default as this store.
   */
  createOverlay(options: { readonly readThrough?: boolean; readonly compressWrites?: boolean; readonly persistPrefix?: string } = {}): ContentAddressedStore {
    const store = options.persistPrefix === undefined
      ? new OverlayBytesStore(this.#store)
      : new PersistentOverlayBytesStore(this.#store, options.persistPrefix)
    return this.#createOverlay(store, options)
  }

  #createOverlay(
    store: OverlayBytesStore | PersistentOverlayBytesStore,
    options: { readonly readThrough?: boolean; readonly compressWrites?: boolean },
  ): ContentAddressedStore {
    const candidate = new ContentAddressedStore({
      store, prefix: this.#prefix,
      ...(this.#scope === null ? {} : { scope: this.#scope }),
      maxCacheEntries: this.#maxCacheEntries, maxCacheBytes: this.#maxCacheBytes, maxChunkBytes: this.#maxChunkBytes,
      maxRetainedBytes: this.#maxRetainedBytes, compression: this.#compression,
      compressWrites: options.compressWrites ?? this.#compressWrites,
      ...(this.#offload === undefined ? {} : { offload: this.#offload }),
    })
    candidate.markPartial()
    if (options.readThrough === true) candidate.#syncParent = this
    return candidate
  }

  /**
   * Durable isolated CAS overlay backed by `PersistentOverlayBytesStore` under `prefix` in the
   * same `BytesStore`. Reads fall through to this store; writes persist across reloads under
   * `prefix` without mutating or leaking into the parent CAS keyspace.
   */
  createPersistentOverlay(
    prefix: string,
    options: { readonly readThrough?: boolean; readonly compressWrites?: boolean } = {},
  ): { readonly cas: ContentAddressedStore; readonly overlay: PersistentOverlayBytesStore } {
    const overlay = new PersistentOverlayBytesStore(this.#store, prefix)
    return { cas: this.#createOverlay(overlay, options), overlay }
  }

  /** Underlying overlay store when this CAS was created by `createOverlay` or `createPersistentOverlay`. */
  get overlayStore(): OverlayBytesStore | PersistentOverlayBytesStore | null {
    return this.#overlayStore
  }

  /**
   * Copy locally created public CAS nodes from an overlay (`OverlayBytesStore` or
   * `PersistentOverlayBytesStore`) into this store for explicit promotion.
   */
  async promoteOverlay(overlay: OverlayBytesStore | PersistentOverlayBytesStore): Promise<number> {
    const pubPrefix = `${this.#prefix}pub/`
    const mutations = await overlay.mutations(pubPrefix)
    let promoted = 0
    // Keep parent sweep fencing, integrity checks and cache invalidation on the
    // same write path as received content. A branch may hold unrelated metadata.
    for (let i = 0; i < mutations.length; i += 32) {
      const batch = mutations.slice(i, i + 32).filter(m => m.value !== null && HEX32.test(m.key.slice(pubPrefix.length)))
      if (!batch.length) continue
      const stored = await readBytesMany(this.#store, batch.map(m => m.key))
      const writes: WriteNode[] = []
      for (const [j, item] of batch.entries()) {
        if (stored[j] !== null) continue
        const hash = item.key.slice(pubPrefix.length)
        const encoded = this.#readBody(item.value!, 'public', hash)!
        if (hashAgainstExpected(hash, encoded) !== hash) throw new Error(`CAS_CORRUPT: ${hash}`)
        writes.push({ hash, encoded, partition: 'public', node: decodeCasNode(encoded), force: true })
      }
      if (writes.length) promoted += await this.#persistNodes(writes)
    }
    return promoted
  }

  /** Largest node payload this store accepts (`CasOptions.maxChunkBytes`). */
  get maxChunkBytes(): number { return this.#maxChunkBytes }

  /** Private bytes are shared physically; a hash alone never grants a scoped reader access. */
  get scope(): string | null { return this.#scope }

  #readable(hash: string, parts: ReadonlySet<CasPartition>, allowed: CasPartition | 'any'): boolean {
    if ((allowed === 'public' || allowed === 'any') && parts.has('public')) return true
    return allowed !== 'public' && parts.has('private') && (this.#scope === null || this.#privateGrants.has(hash))
  }

  #knowPart(hash: string, partition: CasPartition): void {
    const parts = this.#known.get(hash)
    if (parts === undefined) this.#known.set(hash, new Set([partition]))
    else parts.add(partition)
  }

  /** The store holds `hash` in `partition`, as was just read or written, and this scope may read it. `node`: what it is, where that is at hand. */
  #learn(hash: string, partition: CasPartition, node?: CasNode): void {
    this.#knowPart(hash, partition)
    this.#grantRead(hash, partition)
    // JSON is left out: it may name content that it doesn't link (a program's descriptor), so whoever walks reads it
    if (node !== undefined && node.links.length === 0 && node.bytes[0] !== 0x7b) this.#leaves.set(hash, node.bytes.byteLength)
    else if (node !== undefined && partition === 'public') this.#lookWhole(hash, node)
  }

  /** What comes from the leaves up is known to be whole as it comes: the memory of a program, a file. */
  #lookWhole(hash: string, node: CasNode): void {
    if (node.links.every(link => this.#whole.has(link) || (this.#leaves.has(link) && this.#persisted(link, 'public')) || this.#loose.get(link)?.node.links.length === 0)) this.#sayWhole(hash)
  }

  #sayWhole(hash: string): void {
    if (!this.#whole.delete(hash)) this.#wholeNew++
    this.#whole.add(hash)
    if (this.#whole.size > MAX_WHOLE) this.#whole.delete(this.#whole.values().next().value!)
  }

  /**
   * Whether the public node `hash` and all it links, down to the leaves, can be read here. False: nobody knows, so whoever needs them looks.
   * It ends with any deletion (`readCacheIdentity`), except for what the collection itself found reachable.
   */
  isWhole(hash: string): boolean {
    if (!this.#whole.has(hash)) return false
    this.#whole.delete(hash)
    this.#whole.add(hash)
    return true
  }

  /** `roots` were found whole, by somebody who began to look when `readCacheIdentity` was `since`. */
  noteWhole(roots: Iterable<string>, since: object): void {
    if (since !== this.#readCacheIdentity) return
    for (const hash of roots) this.#sayWhole(hash)
  }

  /** Brings in what an earlier page found whole in this store (`keepWhole`). Null: that is here already. */
  loadWhole(): Promise<void> | null {
    if (this.#wholeComing !== null) return this.#wholeComing
    if (this.#wholeOf === this.#readCacheIdentity || !this.retention.supported || this.#overlayStore !== null) return null
    return this.#wholeComing = this.#bringWhole().finally(() => { this.#wholeComing = null })
  }
  #wholeComing: Promise<void> | null = null

  async #bringWhole(): Promise<void> {
    this.#observeRevision(await this.retention.revision())
    const since = this.#wholeOf = this.#readCacheIdentity
    const known = await this.retention.whole(this.#observedSweep).catch(() => [])
    if (since !== this.#readCacheIdentity) return
    const found = [...this.#whole]
    this.#whole.clear()
    for (const hash of [...known, ...found]) this.#whole.add(hash)
  }

  /** Remembers for the next page what is whole, unless too little is new to be worth a write. */
  async keepWhole(least = 64): Promise<void> {
    if (this.#wholeNew < least || !this.retention.supported || this.#overlayStore !== null) return
    const since = this.#readCacheIdentity, sweep = this.#observedSweep
    if (this.#wholeOf !== since) await this.loadWhole()
    // It outlives the page, so all of it has to be stored first
    const whole = [...this.#whole]
    if (!await this.stored() || since !== this.#readCacheIdentity) return
    this.#wholeNew = 0
    await this.retention.noteWhole(whole, sweep)
  }

  /**
   * The payload size of a node that links nothing and is no JSON, where this store has seen it and holds it for `partition`; null: read it to know. What
   * walks a graph for its links or its size needs no more of a leaf, and nearly all nodes are one: the pages of a memory image, the chunks of a file.
   * What a hash names never changes, so only whether it is still held can, and that is asked each time.
   */
  leafSize(hash: string, partition: CasPartition): number | null {
    const size = this.#leaves.get(hash)
    return size !== undefined && this.#persisted(hash, partition) ? size : this.#syncParent?.leafSize(hash, partition) ?? null
  }

  #persisted(hash: string, partition: CasPartition): boolean {
    const parts = this.#known.get(hash)
    return parts !== undefined && this.#readable(hash, parts, partition)
  }

  /**
   * The plain canonical bytes of a stored value, or null when this scope may not read it. A
   * compressed body that does not inflate within bounds is the same corruption as a body whose
   * hash differs (`CAS_CORRUPT`); callers still verify the hash of what this returns.
   */
  #readBody(raw: Uint8Array, partition: CasPartition, hash: string): Uint8Array | null {
    const body = this.#storedBody(raw, partition)
    if (body === null) return null
    try { return decodeCasBody(body, this.#maxChunkBytes + 65_536) } catch { throw new Error(`CAS_CORRUPT: ${hash}`) }
  }

  /** `#readBody`, inflating with the platform's native inflate where only an asynchronous one exists (`decodeCasBodyAsync`). */
  async #readBodyAsync(raw: Uint8Array, partition: CasPartition, hash: string): Promise<Uint8Array | null> {
    const body = this.#storedBody(raw, partition)
    if (body === null) return null
    try { return await decodeCasBodyAsync(body, this.#maxChunkBytes + 65_536) } catch { throw new Error(`CAS_CORRUPT: ${hash}`) }
  }

  /** The body a stored value frames: itself in public, its envelope's body in private, or null when this scope may not read it. */
  #storedBody(raw: Uint8Array, partition: CasPartition): Uint8Array | null {
    if (partition === 'public') return raw
    const envelope = decodePrivateCasEnvelope(raw, { maxBodyBytes: this.#maxChunkBytes + 65_536 })
    if (this.#scope !== null && !envelope.scopes.includes(this.#scope)) return null
    return envelope.body
  }

  #grantRead(hash: string, partition: CasPartition): void {
    if (partition === 'private' && this.#scope !== null) this.#privateGrants.add(hash)
  }

  /** `bodies` keeps a node's encoded body across a write's guarded attempts: only the private
   * envelope merge depends on the guard, so a retry never deflates the same node again. */
  async #prepareWrite(node: WriteNode, bodies?: Map<WriteNode, Uint8Array>): Promise<BytesStoreEntry> {
    const key = this.#key(node.partition, node.hash)
    const body = bodies?.get(node) ?? await this.#encodeBody(node)
    bodies?.set(node, body)
    if (node.partition === 'public') return { key, value: body }
    const old = await this.#store.get(key)
    const envelope = old === null ? null : decodePrivateCasEnvelope(old, { maxBodyBytes: this.#maxChunkBytes + 65_536 })
    // The incoming body was verified before this transaction. It can repair corrupt stored
    // bytes while preserving the separately validated grants attached to this content key.
    const scopes = this.#scope === null ? envelope?.scopes ?? [] : [...envelope?.scopes ?? [], this.#scope]
    return { key, value: encodePrivateCasEnvelope(body, scopes, { maxBodyBytes: this.#maxChunkBytes + 65_536 }) }
  }

  /** The store below packs what it writes (`BytesStore.packsValues`): nodes the size of a memory's pages lie there as they are, and are compressed when they are sent. */
  get packsValues(): boolean { return this.#store.packsValues === true }

  /** `encodeCasBodyAsync`, on the offload where it takes it. */
  #encode(plain: Uint8Array): Promise<Uint8Array> {
    return this.#offload?.encode?.(plain, this.#compression) ?? encodeCasBodyAsync(plain, this.#compression)
  }

  async #encodeBody(node: WriteNode): Promise<Uint8Array> {
    return node.body !== undefined && this.#compression === 'deflate-raw' ? node.body
      : this.#compressWrites && !(this.packsValues && node.encoded.byteLength < NATIVE_STREAM_MIN_BYTES) ? await this.#encode(node.encoded) : node.encoded
  }

  #nodeOf(entry: CacheEntry): CasNode {
    // Entries are keyed by their content hash (checked on put, trusted for this device's own store
    // on preload), so reading the framing suffices here, and the node views the entry's bytes: an
    // entry costs its encoding once, so a node verified as it arrived is still held when it is read.
    entry.node ??= casNodeView(entry.encoded)
    return entry.node
  }

  #evictCache(): void {
    while (this.#cache.size > this.#maxCacheEntries || (this.#cacheBytes > this.#maxCacheBytes && this.#cache.size > 1)) {
      const oldest = takeOldest(this.#cache)
      if (oldest === undefined) break
      this.#cacheBytes -= oldest[1].size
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
  /** The bound on the read cache, and on what `retainReads()` keeps beside it (`CasOptions.maxCacheBytes`). */
  get maxCacheBytes(): number { return this.#maxCacheBytes }

  /** Record written hashes from now on, for `collectGarbage({ spareRecent: true })`. Idempotent. */
  trackRecentWrites(): void { this.#recent ??= new Set() }

  /** The sets `recordWrites` fills. */
  readonly #writeRecords = new Set<Set<string>>()

  /**
   * Note the hash of every node written through this instance from now on, also one it already
   * holds, until `stop`. Writes of others in between are noted too.
   */
  recordWrites(): { readonly hashes: ReadonlySet<string>; stop(): void } {
    const hashes = new Set<string>()
    this.#writeRecords.add(hashes)
    return { hashes, stop: () => { this.#writeRecords.delete(hashes) } }
  }

  /**
   * As writing nodes again that were written through this instance when its `readCacheIdentity` was
   * `since`: they are noted, and spared by a collection, as written now. False where it may have
   * dropped one of them since: they have to be written.
   */
  writtenAgain(since: object, hashes: readonly string[]): boolean {
    if (since !== this.#readCacheIdentity) return false
    for (const hash of hashes) {
      this.#recent?.add(hash)
      for (const record of this.#writeRecords) record.add(hash)
    }
    return true
  }

  /** Who waits for a node to be written (`whenWritten`), by its hash. */
  readonly #awaited = new Map<string, Set<() => void>>()

  /**
   * Call `came` once one of `hashes` is written through this instance, whoever writes it, and can be
   * read. Once at most; the returned function ends the wait. Writes look here only while somebody waits.
   */
  whenWritten(hashes: Iterable<string>, came: () => void): () => void {
    const awaited = new Set(hashes)
    const stop = () => {
      for (const hash of awaited) {
        const waiting = this.#awaited.get(hash)
        if (waiting?.delete(told) === true && waiting.size === 0) this.#awaited.delete(hash)
      }
      awaited.clear()
    }
    const told = () => { stop(); came() }
    for (const hash of awaited) this.#awaited.set(hash, (this.#awaited.get(hash) ?? new Set()).add(told))
    return stop
  }

  #tellWritten(nodes: readonly WriteNode[]): void {
    const told = new Set<() => void>()
    for (const { hash } of nodes) for (const tell of this.#awaited.get(hash) ?? []) told.add(tell)
    for (const tell of told) try { tell() } catch { /* Its failure is its own: the nodes are written */ }
  }

  /** Encoded bytes this instance has written to its store (a monotonic counter; GC never lowers it). */
  get bytesWritten(): number { return this.#bytesWritten }

  #touchCache(hash: string, encoded: Uint8Array, partition: CasPartition, canonical = false): void {
    // A cached partition is already authorized for this store's immutable scope: every caller
    // either read its validated grant or completed a verified scoped write. Unlike #known,
    // cache partitions never come from key-only indexing. Collection removes them with grants.
    const existing = this.#cache.get(hash)
    if (existing !== undefined) {
      existing.partitions.add(partition)
      existing.canonical ||= canonical
      this.#cache.delete(hash)
      this.#cache.set(hash, existing)
      return
    }
    // The entry's node views its encoding (`#nodeOf`): a decoded copy is never kept beside it
    const entry: CacheEntry = { hash, encoded, node: null, canonical, partitions: new Set([partition]), size: encoded.byteLength }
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
    const encoded = this.#readBody(entry.value, partition, hash)
    if (encoded === null) return true
    const verifyHash = options.verifyHash ?? true
    if (verifyHash) {
      const verifiedHash = hashAgainstExpected(hash, encoded)
      if (verifiedHash !== hash) throw new Error(`CAS_CORRUPT: ${hash}`)
    }
    this.#learn(hash, partition)
    const shouldPreload = options.preloadCache ?? (partition === 'public' || this.#cache.size < this.#maxCacheEntries)
    if (shouldPreload) this.#touchCache(hash, encoded, partition)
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
    this.#knowPart(hash, partition)
    // A key proves physical presence, not this log's grant. Full exports must still resolve
    // private envelopes even when the session has listed every physical CAS key already.
    if (partition === 'private' && this.#scope !== null && !this.#privateGrants.has(hash)) this.#partial = true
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
      for (const key of await this.#store.keys(this.#prefix)) {
        if (this.#scope !== null && key.startsWith(this.#prefix + 'priv/')) {
          const value = await this.#store.get(key)
          if (value !== null) this.indexPersistedEntry({ key, value }, { verifyHash: false, preloadCache: false })
        } else this.indexPersistedKey(key)
      }
    } else {
      await this.preload()
    }
    this.#partial = false
  }

  get #inBatch(): boolean { return this.#batches.size > 0 }

  #invalidatePresence(): void {
    this.#known.clear()
    this.#leaves.clear()
    this.#reading.clear()
    this.#privateGrants.clear()
    this.#cache.clear()
    this.#cacheBytes = 0
    this.#partial = true
  }

  /** Content was deleted, as of the catalogue's `sweep`: epoch and identity go together. */
  #swept(sweep: bigint): void {
    this.#observedSweep = sweep
    this.#sweepEpoch++
    this.#readCacheIdentity = {}
    this.#whole.clear()
  }

  /** Nodes of a batch that could be read are gone. */
  #gaveUp(): void {
    this.#readCacheIdentity = {}
    this.#whole.clear()
  }

  #observeRevision(revision: CasRetentionRevision): void {
    if (this.#observedSweep === revision.sweep) return
    this.#swept(revision.sweep)
    this.#invalidatePresence()
  }

  /**
   * `readCacheIdentity`, once this store has seen what others deleted: a view of the same bytes, or
   * another session, collects in the shared catalogue. A store learns of it here and when it writes.
   */
  async observeSweeps(): Promise<object> {
    if (this.retention.supported) this.#observeRevision(await this.retention.revision())
    return this.#readCacheIdentity
  }

  /** Called by a branch while it owns the mutation queue. Even a failed
   * multi-batch clear can remove nodes, so discard presence on either outcome. */
  async clearOverlay(): Promise<void> {
    if (this.#overlayStore === null) throw new Error('CAS_NOT_OVERLAY')
    await this.looseSettled
    await this.#writeTail
    try { await this.#overlayStore.clear() } finally {
      this.#swept(0n)
      this.#invalidatePresence()
    }
  }

  /** Persist node bytes and a publication's provisional roots in the same fenced transaction. */
  async #persistNodes(input: readonly WriteNode[], publication?: PublicationData, owners?: readonly { readonly owner: string; readonly roots: readonly string[] }[]): Promise<number> {
    if (publication !== undefined && (!publication.active || publication.closing)) throw new Error('CAS_PUBLICATION_CLOSED')
    if (this.#scope !== null && !this.retention.supported && input.some(node => node.partition === 'private')) throw new Error('CAS_SCOPE_REQUIRES_ATOMIC_STORE')
    if (publication !== undefined) publication.pending++
    for (const hashes of this.#writeRecords) for (const node of input) hashes.add(node.hash)
    const task = this.#writeTail.then(() => this.#persistNodesInLane(input, publication, owners))
    this.#writeTail = task.then(() => {}, () => {})
    try {
      const written = await task
      if (this.#awaited.size > 0) this.#tellWritten(input)
      return written
    } finally {
      if (this.#reading.size) for (const item of input) this.#reading.delete(this.#key(item.partition, item.hash))
      if (publication !== undefined) publication.pending--
    }
  }

  /** The write that `#persistOne` calls join until its turn in the lane comes. */
  #joinable: { readonly publication: PublicationData | undefined; readonly partition: CasPartition; readonly nodes: WriteNode[]; readonly written: Promise<number> } | null = null

  /**
   * Persist one node, in one transaction with others that wait for the lane just then: a program is a
   * node per 64 KiB, and a transaction for each costs more than what they hold. Resolves once the node
   * is stored. Where a joint write fails, each goes by itself, so nobody answers for another's node.
   */
  async #persistOne(node: WriteNode, publication?: PublicationData): Promise<void> {
    if (publication !== undefined && (!publication.active || publication.closing)) throw new Error('CAS_PUBLICATION_CLOSED')
    if (this.#scope !== null && !this.retention.supported && node.partition === 'private') throw new Error('CAS_SCOPE_REQUIRES_ATOMIC_STORE')
    for (const hashes of this.#writeRecords) hashes.add(node.hash)
    if (publication !== undefined) publication.pending++
    try {
      let joint = this.#joinable
      if (joint === null || joint.publication !== publication || joint.partition !== node.partition || joint.nodes.length >= this.retention.batchLimit - 2) {
        const nodes: WriteNode[] = []
        this.#writeTail = this.#writeTail.then(() => {
          if (this.#joinable?.nodes === nodes) this.#joinable = null
        })
        joint = this.#joinable = { publication, partition: node.partition, nodes, written: this.#persistNodes(nodes, publication) }
      }
      joint.nodes.push(node)
      try {
        await joint.written
      } catch (error) {
        if (joint.nodes.length === 1) throw error
        await this.#persistNodes([node], publication)
      }
    } finally {
      if (publication !== undefined) publication.pending--
    }
  }

  /** `nodes` by transactions: as many as the store takes in one, and no more bytes than are copied without a stall. */
  *#writeChunks(nodes: readonly WriteNode[]): Generator<readonly WriteNode[]> {
    // One mutation for the revision and one for the owner that holds them
    const most = this.retention.batchLimit - 2
    let from = 0, bytes = 0
    for (const [at, { encoded }] of nodes.entries()) {
      if (at > from && (at - from === most || bytes + encoded.byteLength > CAS_WRITE_BYTES)) { yield nodes.slice(from, at); from = at; bytes = 0 }
      bytes += encoded.byteLength
    }
    if (from < nodes.length) yield nodes.slice(from)
  }

  async #persistNodesInLane(input: readonly WriteNode[], publication?: PublicationData, owners?: readonly { readonly owner: string; readonly roots: readonly string[] }[]): Promise<number> {
    const nodes = [...new Map(input.map(node => [this.#key(node.partition, node.hash), node])).values()]
    let written = 0
    const chunks = nodes.length === 0 && owners !== undefined && owners.length > 0 ? [[]] : [...this.#writeChunks(nodes)]
    for (const chunk of chunks) {
      if (!this.retention.supported) {
        const missing = chunk.filter(node => node.force === true || !this.#persisted(node.hash, node.partition))
        const writes = await Promise.all(missing.map(node => this.#prepareWrite(node)))
        await writeBytesMany(this.#store, writes, { durability: 'relaxed' })
        for (const entry of writes) this.#bytesWritten += entry.value.byteLength
        written += missing.length
      } else {
        // In the catalogue's lanes: holds, releases and publication finishes on this store no
        // longer win every round against a write's longer window (see CasRetention.commitGuarded).
        // A guard the store refused can follow a sweep, so presence is re-read on each attempt.
        // Compressed before the guard is read, so a commit's window holds no compression.
        const bodies = new Map<WriteNode, Uint8Array>()
        const toWrite = chunk.filter(node => node.force === true || !this.#persisted(node.hash, node.partition))
        await Promise.all(toWrite.map(async node => {
          bodies.set(node, await this.#encodeBody(node))
        }))
        const done = await this.retention.commitGuarded(async revision => {
          this.#observeRevision(revision)
          const missing = chunk.filter(node => node.force === true || !this.#persisted(node.hash, node.partition))
          const owner = publication?.owner === null || publication === undefined ? null : casRetentionOwner(revision, 'chunks')
          const hasOwners = owners !== undefined && owners.length > 0
          const writes = await Promise.all(missing.map(node => this.#prepareWrite(node, bodies)))
          const result = await this.retention.tryCommit(revision, {
            writes,
            ...(owner !== null ? {
              owners: [{ owner, create: true, parent: publication!.owner!, roots: [...new Set(chunk.map(node => node.hash))] }],
              requireActive: [publication!.owner!],
            } : hasOwners ? { owners } : {}),
          }, { durability: 'relaxed' })
          return result === null ? null : { result, writes, owner, count: missing.length }
        })
        for (const entry of done.writes) this.#bytesWritten += entry.value.byteLength
        if (done.owner !== null) publication!.children.add(done.owner)
        this.#observeRevision(done.result); written += done.count
      }
      for (const node of chunk) {
        this.#recent?.add(node.hash)
        this.#learn(node.hash, node.partition, node.node)
      }
    }
    return written
  }
  /**
   * Hold every node produced by this scoped writer until roots and their durable reference
   * are published together. Raw puts alone create unrooted CAS values, not ownership.
   */
  async beginPublication(roots: readonly string[] = []): Promise<CasPublication> {
    const allocated = this.retention.supported ? await this.retention.createOwner({ label: 'publication', roots }) : null
    if (allocated !== null) this.#observeRevision(allocated.revision)
    const data: PublicationData = { owner: allocated?.owner ?? null, children: new Set(), active: true, closing: false, finishing: null, pending: 0 }
    const cas = new Proxy(this, {
      get: (target, property) => {
        switch (property) {
          case 'put': return (bytes: Uint8Array, links: readonly string[] = [], partition: CasPartition = 'private', options = {}) => this.#put(bytes, links, partition, options, data)
          case 'putPrepared': return (node: PreparedCasNode, partition: CasPartition = 'private', options = {}) => this.#putPrepared(node, partition, options, data)
          case 'putVerified': return (hash: string, bytes: Uint8Array, links: readonly string[] = [], partition: CasPartition = 'private', options = {}) => this.#putVerified(hash, bytes, links, partition, options, data)
          case 'putRaw': return (hash: string, bytes: Uint8Array, partition: CasPartition = 'private') => this.#putRaw(hash, bytes, partition, data)
          case 'putManyVerified': return (items: readonly { readonly hash: string; readonly bytes: Uint8Array; readonly partition: CasPartition }[]) => this.#putManyVerified(items, data)
          case 'putSync': return (bytes: Uint8Array, links: readonly string[] = [], partition: CasPartition = 'private') => { this.#assertStagedPublication(data); return this.putSync(bytes, links, partition) }
          case 'putPreparedSync': return (node: PreparedCasNode, partition: CasPartition = 'private') => { this.#assertStagedPublication(data); return this.putPreparedSync(node, partition) }
          case 'beginBatch': return () => this.#beginBatch(data)
          default: {
            const value: unknown = Reflect.get(target, property, target)
            return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
          }
        }
      },
    })
    const finish = (update: CasRetentionUpdate = {}, options: { readonly revision?: CasRetentionRevision } = {}): Promise<boolean> => {
      if (!data.active || data.closing) return Promise.reject(new Error('CAS_PUBLICATION_CLOSED'))
      if (data.pending !== 0) return Promise.reject(new Error('CAS_PUBLICATION_BUSY'))
      // Seal before the first await: a late write must not sneak behind the final root set.
      data.closing = true
      const task = (async (): Promise<boolean> => {
        if (data.owner === null) {
          for (const write of update.writes ?? []) {
            if (write.value === null) await deleteBytesMany(this.#store, [write.key], { durability: 'relaxed' })
            else await this.#store.put(write.key, write.value, { durability: 'relaxed' })
          }
        } else {
          const changes: CasRetentionUpdate = { ...update,
            owners: [...update.owners ?? [], { owner: data.owner, release: true }],
            requireActive: [...update.requireActive ?? [], data.owner],
          }
          const result = options.revision === undefined ? await this.retention.commit(changes)
            : await this.retention.tryCommit(options.revision, changes)
          if (result === null) { data.closing = false; return false }
          this.#observeRevision(result)
        }
        data.active = false
        // Obsolete bookkeeping cannot undo the successful reference publication. A later
        // collector retries pruning if the device failed after this transaction committed.
        await this.#prunePublication(data).catch(() => {})
        return true
      })()
      data.finishing = task
      return task.finally(() => { if (data.finishing === task) data.finishing = null })
    }
    const finishGuarded = (prepare: (revision: CasRetentionRevision | undefined) => Promise<CasRetentionUpdate>): Promise<void> => {
      if (!data.active || data.closing) return Promise.reject(new Error('CAS_PUBLICATION_CLOSED'))
      if (data.pending !== 0) return Promise.reject(new Error('CAS_PUBLICATION_BUSY'))
      // Seal before the first await: a late write must not sneak behind the final root set.
      data.closing = true
      const task = (async (): Promise<void> => {
        try {
          if (data.owner === null) {
            const update = await prepare(undefined)
            for (const write of update.writes ?? []) {
              if (write.value === null) await deleteBytesMany(this.#store, [write.key], { durability: 'relaxed' })
              else await this.#store.put(write.key, write.value, { durability: 'relaxed' })
            }
          } else {
            const owner = data.owner
            const committed = await this.retention.commitGuarded(async revision => {
              const update = await prepare(revision)
              const changes: CasRetentionUpdate = { ...update,
                owners: [...update.owners ?? [], { owner, release: true }],
                requireActive: [...update.requireActive ?? [], owner],
              }
              return this.retention.tryCommit(revision, changes)
            })
            this.#observeRevision(committed)
          }
        } catch (error) {
          data.closing = false
          throw error
        }
        data.active = false
        // Prune outside `commitGuarded` so the lane never nests onto itself.
        await this.#prunePublication(data).catch(() => {})
      })()
      data.finishing = task
      return task.finally(() => { if (data.finishing === task) data.finishing = null })
    }
    const publication: CasPublication = Object.freeze({ cas, owner: data.owner, finish, finishGuarded, abort: async () => {
      if (data.finishing !== null) await data.finishing.catch(() => {})
      if (!data.active) return
      if (data.pending !== 0) throw new Error('CAS_PUBLICATION_BUSY')
      data.closing = true
      // Retirement is idempotent even if a successful finish lost its acknowledgement, or
      // a reader's finally and its owner's close release the same hold concurrently.
      if (data.owner !== null) await this.retention.commit({ owners: [{ owner: data.owner, release: true }] })
      data.active = false
      await this.#prunePublication(data).catch(() => {})
    } })
    this.#publications.set(publication, data)
    return publication
  }

  async #prunePublication(data: PublicationData): Promise<void> {
    const children = [...data.children]
    for (let offset = 0; offset < children.length; offset += 127) {
      // Queued like any other mutation of this catalogue, so pruning after every flush never
      // invalidates a write's retry (a throw leaves the children to the next collection).
      await this.retention.commitGuarded(revision => this.retention.prune(revision, children.slice(offset, offset + 127)))
    }
    data.children.clear()
  }

  #assertStagedPublication(data: PublicationData): void {
    if (!data.active || data.closing) throw new Error('CAS_PUBLICATION_CLOSED')
    if (![...this.#batches.values()].some(batch => batch.publication === data && !batch.flushing)) throw new Error('CAS_PUBLICATION_SYNC_REQUIRES_BATCH')
  }

  /** Every active replay records its own staged bytes; a sibling's flush/rollback cannot lose them. */
  beginBatch(): CasBatch { return this.#beginBatch() }
  #beginBatch(publication?: PublicationData): CasBatch {
    if (publication !== undefined && (!publication.active || publication.closing)) throw new Error('CAS_PUBLICATION_CLOSED')
    const handle: CasBatch = Object.freeze({ [BATCH]: true as const })
    if (publication !== undefined) publication.pending++
    this.#batches.set(handle, { items: new Map([...this.#staged].map(([hash, node]) => [hash, { ...node, partitions: new Set(node.partitions) }])), flushing: false,
      ...(publication === undefined ? {} : { publication }) })
    return handle
  }

  #rebuildStaged(): void {
    this.#staged.clear()
    const sources = [...[...this.#batches.values()].map(batch => batch.items), this.#loose]
    for (const items of sources) for (const [hash, item] of items) {
      const existing = this.#staged.get(hash)
      if (existing === undefined) this.#staged.set(hash, { ...item, partitions: new Set(item.partitions) })
      else for (const partition of item.partitions) existing.partitions.add(partition)
    }
  }

  /** Identity-specific and idempotent: closing an old handle never closes another replay. */
  rollbackBatch(batch: CasBatch): void {
    const data = this.#batches.get(batch)
    if (data === undefined) return
    if (data.flushing) throw new Error('CAS_BATCH_FLUSH_IN_PROGRESS')
    if (data.items.size > 0) this.#gaveUp()
    const publication = data.publication
    if (publication !== undefined) publication.pending--
    this.#batches.delete(batch)
    this.#rebuildStaged()
  }

  async flushBatch(batch: CasBatch, options: { readonly keepHashes?: ReadonlySet<string>; readonly retention?: { readonly owner: string; readonly roots: readonly string[] } } = {}): Promise<void> {
    const data = this.#batches.get(batch)
    if (data === undefined) return
    if (data.flushing) throw new Error('CAS_BATCH_FLUSH_IN_PROGRESS')
    data.flushing = true
    const items: WriteNode[] = []
    let discarded = false
    for (const [hash, item] of data.items) {
      if (options.keepHashes !== undefined && !options.keepHashes.has(hash)) {
        discarded = true
        continue
      }
      for (const partition of item.partitions) items.push({ hash, ...item, partition })
    }
    // A local hold spans all chunks. A surrounding publication additionally owns the result.
    let publication: CasPublication | null = null
    try {
      if (this.#loose.size > 0) await this.#linksStored(items)
      const owners = options.retention === undefined ? [] : [{ owner: options.retention.owner, roots: options.retention.roots }]
      const singleChunk = this.retention.supported && data.publication === undefined
        && items.length <= this.retention.batchLimit - 2 // as `#writeChunks` splits
        && items.reduce((sum, item) => sum + item.encoded.byteLength, 0) <= CAS_WRITE_BYTES
      if (singleChunk) {
        if (items.length > 0 || owners.length > 0) await this.#persistNodes(items, undefined, owners)
      } else {
        publication = await this.beginPublication()
        // Reuse already verified immutable bytes, without re-encoding or hashing the staged graph.
        await this.#persistNodes(items, this.#publications.get(publication))
        if (data.publication?.owner !== undefined && data.publication.owner !== null) {
          // A batch inside a build/upload scope must keep its output until that outer reference commits.
          await this.#persistNodes(items, data.publication)
        }
        await publication.finish({ owners })
      }
      for (const item of items) this.#touchCache(item.hash, item.encoded, item.partition, true)
      if (data.publication !== undefined) data.publication.pending--
      if (discarded) this.#gaveUp()
      this.#batches.delete(batch)
      this.#rebuildStaged()
    } catch (error) {
      data.flushing = false
      // Failed publication keeps its durable chunks until explicitly aborted; no shared roots were exposed.
      if (publication !== null) await publication.abort().catch(() => {})
      this.rollbackBatch(batch)
      throw error
    }
  }

  #stage(hash: string, node: CasNode, encoded: Uint8Array, partition: CasPartition): void {
    if (this.#scope !== null && partition === 'private' && !this.retention.supported) throw new Error('CAS_SCOPE_REQUIRES_ATOMIC_STORE')
    const put = (items: Map<string, StagedNode>): void => {
      const existing = items.get(hash)
      if (existing === undefined) items.set(hash, { encoded, node, partitions: new Set([partition]) })
      else existing.partitions.add(partition)
    }
    put(this.#staged)
    for (const hashes of this.#writeRecords) hashes.add(hash)
    let adopted = false
    for (const batch of this.#batches.values()) if (!batch.flushing) { put(batch.items); adopted = true }
    if (!adopted) {
      if (!this.#loose.has(hash)) this.#looseBytes += encoded.byteLength
      put(this.#loose)
      this.#persistLoose()
    }
  }

  /**
   * Nodes that this device's own worker made and hashed, in the bodies its store would keep: they can be read here at once,
   * and are stored right after (`stored`). The caller hands the buffers over. Nothing is hashed again, so
   * this is only for what our own code just hashed, never for what came from elsewhere (`putManyVerified`).
   */
  adopt(items: readonly { readonly hash: string; readonly bytes: Uint8Array; readonly partition: CasPartition }[]): void {
    for (const { hash, bytes, partition } of items) {
      assertHashHex(hash)
      if (this.#persisted(hash, partition) || isIn(this.#loose.get(hash), partition)) continue
      const framed = isCompressedCasBody(bytes), encoded = framed ? decodeCasBody(bytes, this.#maxChunkBytes + 65_536) : bytes
      this.#stageLoose(hash, decodeCasNodeTrusted(encoded), encoded, partition, framed ? bytes : undefined)
    }
    if (this.#loose.size > 0) this.#persistLoose()
  }

  /** Beside every open batch, which its owner may give up. */
  #stageLoose(hash: string, node: CasNode, encoded: Uint8Array, partition: CasPartition, body?: Uint8Array): void {
    if (this.#scope !== null && partition === 'private' && !this.retention.supported) throw new Error('CAS_SCOPE_REQUIRES_ATOMIC_STORE')
    for (const items of [this.#staged, this.#loose]) {
      const existing = items.get(hash)
      if (existing !== undefined) { existing.partitions.add(partition); continue }
      items.set(hash, { encoded, node, partitions: new Set([partition]), ...(body === undefined ? {} : { body }) })
      if (items === this.#loose) this.#looseBytes += encoded.byteLength
    }
    for (const hashes of this.#writeRecords) hashes.add(hash)
    if (partition === 'public' && node.links.length > 0) this.#lookWhole(hash, node)
  }

  /** Whether some nodes can be read here that aren't stored yet (`adopt`, `put` with `soon`). */
  get storing(): boolean { return this.#loose.size > 0 }

  /**
   * Once `roots` and all they name are stored, or everything that can be read here now. False where it couldn't be stored: it can
   * still be read here, and whoever asks next, or writes next, has it tried again. What isn't here at all counts for nothing.
   */
  async stored(roots?: Iterable<string>): Promise<boolean> {
    if (this.#loose.size === 0) return true
    const waiting = roots === undefined ? [...this.#loose.keys()] : this.#looseUnder(roots), left = (): boolean => waiting.some(hash => this.#loose.has(hash))
    if (left() && this.#looseWrite === null) this.#persistLoose()
    while (left() && this.#looseWrite !== null) await Promise.race([this.#looseWrite, this.#looseRound])
    return !left()
  }

  /**
   * What everybody awaits who names content to somebody else or in what outlives this page: an entry, a claim, a checkpoint, a
   * record of this device. The person here is shown a result before that. Throws `CONTENT_NOT_STORED` where it can't be stored:
   * then nothing that names it may go out, as this page may be the only one that has it.
   */
  async assertStored(roots?: Iterable<string>): Promise<void> {
    if (!await this.stored(roots)) throw new Error('CONTENT_NOT_STORED', { cause: this.#looseFault })
  }

  /**
   * Those of `roots` and of what they name that aren't stored yet. A node made here is stored after all that it names, so nothing is left under one that is.
   * One that came from elsewhere may be stored before what it names, so all that came counts.
   */
  #looseUnder(roots: Iterable<string>): string[] {
    const found = new Set<string>(this.#arrived), way = [...roots]
    for (let hash = way.pop(); hash !== undefined; hash = way.pop()) {
      const item = found.has(hash) ? undefined : this.#loose.get(hash)
      if (item === undefined) continue
      found.add(hash)
      way.push(...item.node.links)
    }
    return [...found]
  }

  /** Before `nodes` are stored together: what they name besides each other and what isn't stored yet. */
  async #linksStored(nodes: readonly { readonly hash: string; readonly node: CasNode }[]): Promise<void> {
    const own = new Set(nodes.map(node => node.hash)), named = nodes.flatMap(({ node }) => node.links.filter(link => this.#loose.has(link) && !own.has(link)))
    if (named.length > 0) await this.assertStored(named)
  }

  /** Why the last write of loose nodes failed, until one succeeds. */
  #looseFault: unknown = null

  /** Write loose nodes durably, coalescing a reducer's synchronous puts into one write. */
  #persistLoose(): void {
    if (this.#looseWrite !== null) return
    let next = (): void => {}
    this.#looseRound = new Promise(resolve => { next = resolve })
    this.#looseWrite = (async () => {
      await Promise.resolve()
      while (this.#loose.size > 0) {
        const taken = [...this.#loose]
        const items: WriteNode[] = []
        for (const [hash, item] of taken) for (const partition of item.partitions) items.push({ hash, ...item, partition })
        // Whoever writes something else meanwhile waits for one transaction, not for all
        for (const chunk of this.#writeChunks(items)) await this.#persistNodes(chunk)
        for (const [hash, item] of taken) {
          if (this.#loose.get(hash) === item) {
            this.#loose.delete(hash)
            this.#looseBytes -= item.encoded.byteLength
            if (this.#arrived.delete(hash)) this.#arrivedBytes -= item.encoded.byteLength
          }
          for (const partition of item.partitions) this.#touchCache(hash, item.encoded, partition, true)
        }
        this.#rebuildStaged()
        this.#looseFault = null
        const written = next
        this.#looseRound = new Promise(resolve => { next = resolve })
        written()
      }
    })().catch((error: unknown) => {
      // Still staged: the next write tries it again, and whoever names them learns it (`assertStored`). Said once, as nobody else may ask
      if (this.#looseFault === null) reportFault(new Error('CONTENT_NOT_STORED', { cause: error }))
      this.#looseFault = error
    }).finally(() => { this.#looseWrite = null })
  }

  /** Settles when nodes staged outside any batch are durable (or their write failed). */
  get looseSettled(): Promise<void> { return this.#looseWrite ?? Promise.resolve() }

  /** Synchronous put into staged RAM for deterministic reducer execution (committed on flushBatch()). */
  putSync(bytes: Uint8Array, links: readonly string[] = [], partition: CasPartition = 'private'): string {
    if (bytes.byteLength > this.#maxChunkBytes) throw new Error('CAS_CHUNK_TOO_LARGE')
    const { hash, node, encoded } = freshCasNode(bytes, links)
    this.#stage(hash, node, encoded, partition)
    return hash
  }

  /**
   * Async durable put. An explicit `staged` write joins an active replay batch instead;
   * without an active batch it remains durable. Ordinary concurrent callers are unaffected.
   * `brief`: another node will soon take the place of this one, so it is stored without compressing it.
   * `soon`: resolves once it can be read here, and it is stored right after (`stored`).
   */
  put(bytes: Uint8Array, links: readonly string[] = [], partition: CasPartition = 'private', options: CasPutOptions = {}): Promise<string> {
    return this.#put(bytes, links, partition, options)
  }
  async #put(bytes: Uint8Array, links: readonly string[], partition: CasPartition, options: CasPutOptions, publication?: PublicationData): Promise<string> {
    if (publication !== undefined && (!publication.active || publication.closing)) throw new Error('CAS_PUBLICATION_CLOSED')
    if (options.staged === true && this.#inBatch) {
      if (publication !== undefined) this.#assertStagedPublication(publication)
      return this.putSync(bytes, links, partition)
    }
    if (bytes.byteLength > this.#maxChunkBytes) throw new Error('CAS_CHUNK_TOO_LARGE')
    const soon = options.soon === true && publication === undefined
    // A `soon` write is readable as soon as it is called, so it cannot wait for its hash
    const { hash, node, encoded } = soon || publication !== undefined || bytes.byteLength < HASH_BESIDE_BYTES
      ? freshCasNode(bytes, links) : await freshCasNodeBeside(bytes, links)
    if (soon) {
      this.#stageLoose(hash, node, encoded, partition, options.brief === true ? encoded : undefined)
      this.#persistLoose()
      // A store that falls far behind slows down who writes, or memory would hold all that it hasn't taken
      while (this.#looseBytes > CAS_LOOSE_BYTES && this.#looseWrite !== null) await Promise.race([this.#looseWrite, this.#looseRound])
      return hash
    }
    if (this.#loose.size > 0) await this.#linksStored([{ hash, node }])
    await this.#persistOne({ hash, encoded, node, partition, ...(options.brief === true ? { body: encoded } : {}) }, publication)
    if (options.cache !== false) this.#touchCache(hash, encoded, partition, true)
    return hash
  }

  /** Stage a verified prepared node without repeating its canonical encoding or hash. */
  putPreparedSync(prepared: PreparedCasNode, partition: CasPartition = 'private'): string {
    const { encoded, node } = preparedData(prepared)
    if (node.bytes.byteLength > this.#maxChunkBytes) throw new Error('CAS_CHUNK_TOO_LARGE')
    this.#stage(prepared.hash, node, encoded, partition)
    return prepared.hash
  }

  /** Reusing host computation never skips the requested partition or durable-write semantics. */
  putPrepared(prepared: PreparedCasNode, partition: CasPartition = 'private', options: { readonly cache?: boolean; readonly staged?: boolean } = {}): Promise<string> {
    return this.#putPrepared(prepared, partition, options)
  }
  async #putPrepared(prepared: PreparedCasNode, partition: CasPartition, options: { readonly cache?: boolean; readonly staged?: boolean }, publication?: PublicationData): Promise<string> {
    const { encoded, node } = preparedData(prepared)
    if (publication !== undefined && (!publication.active || publication.closing)) throw new Error('CAS_PUBLICATION_CLOSED')
    if (options.staged === true && this.#inBatch) {
      if (publication !== undefined) this.#assertStagedPublication(publication)
      return this.putPreparedSync(prepared, partition)
    }
    if (node.bytes.byteLength > this.#maxChunkBytes) throw new Error('CAS_CHUNK_TOO_LARGE')
    const hash = prepared.hash
    if (this.#loose.size > 0) await this.#linksStored([{ hash, node }])
    await this.#persistOne({ hash, encoded, node, partition }, publication)
    if (options.cache !== false) this.#touchCache(hash, encoded, partition, true)
    return hash
  }

  /**
   * Verify-and-store in one pass: encodes and hashes `bytes` exactly once, rejects with
   * `CAS_HASH_MISMATCH` unless the node hash equals `expectedHash`, then persists it. Bulk content
   * (`cache: false`) is not kept in the synchronous LRU, so large transfers never evict reducer pages.
   */
  putVerified(
    expectedHash: string, bytes: Uint8Array, links: readonly string[] = [],
    partition: CasPartition = 'private', options: { readonly cache?: boolean } = {},
  ): Promise<void> { return this.#putVerified(expectedHash, bytes, links, partition, options) }
  async #putVerified(
    expectedHash: string, bytes: Uint8Array, links: readonly string[], partition: CasPartition,
    options: { readonly cache?: boolean }, publication?: PublicationData,
  ): Promise<void> {
    assertHashHex(expectedHash)
    if (bytes.byteLength > this.#maxChunkBytes) throw new Error('CAS_CHUNK_TOO_LARGE')
    const unique = links.length <= 1 ? (links.length === 1 ? [links[0]!] : []) : [...new Set(links)].sort()
    const encoded = encodeSortedCasNode(bytes, unique), at = 1 + headBytes(bytes.byteLength)
    const node: CasNode = { bytes: encoded.subarray(at, at + bytes.byteLength), links: unique }
    if (hashAgainstExpected(expectedHash, encoded, true) !== expectedHash) throw new Error('CAS_HASH_MISMATCH')
    await this.#persistOne({ hash: expectedHash, encoded, node, partition }, publication)
    if (options.cache !== false) this.#touchCache(expectedHash, encoded, partition, true)
  }

  /** Put raw pre-encoded canonical CAS node bytes (verifying digest matches expectedHash). */
  putRaw(expectedHash: string, encoded: Uint8Array, partition: CasPartition = 'private'): Promise<void> {
    return this.#putRaw(expectedHash, encoded, partition)
  }
  async #putRaw(expectedHash: string, encoded: Uint8Array, partition: CasPartition, publication?: PublicationData): Promise<void> {
    assertHashHex(expectedHash)
    if (encoded.byteLength > this.#maxChunkBytes + 65_536) throw new Error('CAS_CHUNK_TOO_LARGE')
    let captured = copyBytes(encoded)
    let actual = hashAgainstExpected(expectedHash, captured, true)
    if (actual !== expectedHash && isCompressedCasBody(captured)) {
      // A compressed transfer body: only its inflated canonical bytes are hashed and stored.
      const plain = this.#inflateTransferred(captured, { inflated: 0 })
      if (plain !== null) { captured = plain; actual = hashAgainstExpected(expectedHash, plain, true) }
    }
    if (actual !== expectedHash) throw new Error(`CAS_HASH_MISMATCH: expected ${expectedHash}, got ${actual}`)
    const node = checkedNodeView(captured)
    assertStrictlyAscendingLinks(node.links)
    await this.#persistNodes([{ hash: expectedHash, encoded: captured, node, partition, force: true }], publication)
    this.#touchCache(expectedHash, captured, partition, true)
  }

  /**
   * A compressed transfer body's canonical bytes, or null when it does not inflate within bounds
   * (the caller then treats the bytes as they are, which fails the hash check unless they are a
   * bare leaf that happens to start like a frame). `budget.inflated` totals one call's inflated
   * bytes against `CAS_TRANSFER_MAX_INFLATED_BYTES`, so a batch of small frames cannot expand
   * without bound.
   */
  #inflateTransferred(body: Uint8Array, budget: { inflated: number }): Uint8Array | null {
    let plain: Uint8Array
    try { plain = decodeCasBody(body, this.#maxChunkBytes + 65_536) } catch { return null }
    budget.inflated += plain.byteLength
    if (budget.inflated > CAS_TRANSFER_MAX_INFLATED_BYTES) throw new Error('CAS_TRANSFER_TOO_LARGE')
    return plain
  }

  /**
   * Batched put for peer/host CAS sync (single putMany per 128 chunks instead of N transactions).
   * Each item is a canonical node, its compressed transfer body (`encodeCasBody`), or a bare leaf;
   * whichever it is, the hash is checked over the canonical bytes before anything is stored.
   * `soon`: resolves once they can be read here, and they are stored right after (`stored`). Whoever brings more than
   * `CAS_ARRIVED_BYTES` waits for the store, and so does whoever comes after a write that failed.
   */
  putManyVerified(
    items: readonly { readonly hash: string; readonly bytes: Uint8Array; readonly partition: CasPartition }[],
    options: { readonly soon?: boolean } = {},
  ): Promise<number> { return this.#putManyVerified(items, undefined, options.soon === true) }
  async #putManyVerified(
    items: readonly { readonly hash: string; readonly bytes: Uint8Array; readonly partition: CasPartition }[],
    publication?: PublicationData,
    soon = false,
  ): Promise<number> {
    if (items.length === 0) return 0
    const maxPlain = this.#maxChunkBytes + 65_536
    const prepared = items.map(item => {
      assertHashHex(item.hash)
      if (item.bytes.byteLength > maxPlain) throw new Error('CAS_CHUNK_TOO_LARGE')
      return {
        hash: item.hash,
        partition: item.partition,
        frame: transferFrames.get(item.bytes),
        captured: copyBytes(item.bytes),
        inflated: null as Uint8Array | null,
      }
    })
    // Pre-inflate compressed frames concurrently in bounded budget windows (`decodeCasBodyAsync`),
    // enforcing the exact same CAS_TRANSFER_MAX_INFLATED_BYTES ceiling as `#inflateTransferred`.
    const budget = { inflated: 0 }
    const compressedIndices = prepared.flatMap((entry, idx) => (isCompressedCasBody(entry.captured) ? [idx] : []))
    for (let at = 0; at < compressedIndices.length;) {
      const window: number[] = []
      let reserved = 0
      for (; at < compressedIndices.length; at++) {
        const idx = compressedIndices[at]!
        const declared = Math.min(compressedCasBodyPlainLength(prepared[idx]!.captured) ?? 0, maxPlain)
        if (window.length > 0 && budget.inflated + reserved + declared > CAS_TRANSFER_MAX_INFLATED_BYTES) break
        window.push(idx)
        reserved += declared
      }
      const plains = await Promise.all(window.map(async idx => {
        try { return await decodeCasBodyAsync(prepared[idx]!.captured, maxPlain) } catch { return null }
      }))
      for (let i = 0; i < plains.length; i++) {
        const plain = plains[i]
        if (plain === null || plain === undefined) continue
        budget.inflated += plain.byteLength
        if (budget.inflated > CAS_TRANSFER_MAX_INFLATED_BYTES) throw new Error('CAS_TRANSFER_TOO_LARGE')
        prepared[window[i]!]!.inflated = plain
      }
    }
    // Batch-hash uncached candidates in parallel (WebCrypto in browsers / native in Node),
    // avoiding pure-JS single-threaded hashing and double-hashing of >128 KiB nodes.
    const toHash: Uint8Array[] = []
    const hashSlots: { readonly index: number; readonly kind: 'inflated' | 'raw' }[] = []
    const isKnown = (hash: string, bytes: Uint8Array): boolean => {
      const cached = this.#cache.get(hash)
      if (cached?.canonical === true && equalBytes(cached.encoded, bytes)) return true
      const known = verifiedNodes.get(hash)
      return known !== undefined && equalBytes(known, bytes)
    }
    for (let i = 0; i < prepared.length; i++) {
      const entry = prepared[i]!
      if (entry.inflated !== null) {
        if (!isKnown(entry.hash, entry.inflated)) {
          toHash.push(entry.inflated)
          hashSlots.push({ index: i, kind: 'inflated' })
        }
      } else if (entry.captured[0] === 0x82 && !isKnown(entry.hash, entry.captured)) {
        toHash.push(entry.captured)
        hashSlots.push({ index: i, kind: 'raw' })
      }
    }
    const inflatedHashes = new Map<number, string>()
    const rawHashes = new Map<number, string>()
    if (toHash.length > 0) {
      const computed = await hashEncodings(toHash, true)
      for (let i = 0; i < hashSlots.length; i++) {
        const slot = hashSlots[i]!
        if (slot.kind === 'inflated') inflatedHashes.set(slot.index, computed[i]!)
        else rawHashes.set(slot.index, computed[i]!)
      }
    }
    const stagedMeta: WriteNode[] = []
    for (let i = 0; i < prepared.length; i++) {
      const entry = prepared[i]!
      let { frame, captured } = entry
      if (entry.inflated !== null) {
        const inflatedMatch = inflatedHashes.has(i)
          ? inflatedHashes.get(i) === entry.hash
          : isKnown(entry.hash, entry.inflated) || hashAgainstExpected(entry.hash, entry.inflated, true) === entry.hash
        if (inflatedMatch) { frame = captured; captured = entry.inflated }
      }
      let encoded: Uint8Array
      let node: CasNode
      const cached = this.#cache.get(entry.hash)
      if (cached?.canonical === true && equalBytes(cached.encoded, captured)) {
        // Full byte equality reuses validated structure only. The fenced persistence path
        // below still rechecks the sweep epoch and requested partition independently.
        encoded = cached.encoded
        node = this.#nodeOf(cached)
      } else {
        // Canonical [bytes, links] starts with 0x82. Use that only to choose
        // which representation to check first. A leaf may start with any byte.
        const canonicalFirst = captured[0] === 0x82
        let canonical = false
        if (canonicalFirst) {
          if (captured === entry.inflated && entry.inflated !== null) canonical = true
          else if (rawHashes.has(i)) canonical = rawHashes.get(i) === entry.hash
          else canonical = hashAgainstExpected(entry.hash, captured, true) === entry.hash
        }
        const leaf = canonical ? null : encodeCasNode(captured)
        if (leaf !== null && hashAgainstExpected(entry.hash, leaf, true) === entry.hash) {
          if (captured.byteLength > this.#maxChunkBytes) throw new Error('CAS_CHUNK_TOO_LARGE')
          encoded = leaf
          node = { bytes: captured, links: [] }
        } else if (canonical || (!canonicalFirst && hashAgainstExpected(entry.hash, captured, true) === entry.hash)) {
          // A malformed node whose bytes match the supplied hash still gets
          // its precise decoder error, even with a noncanonical array header.
          if (captured.byteLength > maxPlain) throw new Error('CAS_CHUNK_TOO_LARGE')
          node = checkedNodeView(captured)
          assertStrictlyAscendingLinks(node.links)
          encoded = captured
        } else {
          throw new Error(`CAS_NODE_HASH_MISMATCH:${entry.hash}`)
        }
      }
      const body = frame !== undefined && compressedCasBodyPlainLength(frame) === encoded.byteLength ? { body: frame } : {}
      stagedMeta.push({ hash: entry.hash, encoded, node, partition: entry.partition, ...body })
    }
    if (soon && publication === undefined && this.#looseFault === null) return this.#arrive(stagedMeta)
    const written = await this.#persistNodes(stagedMeta, publication)
    for (const meta of stagedMeta) {
      this.#touchCache(meta.hash, meta.encoded, meta.partition, true)
    }
    return written
  }

  /** Checked nodes from elsewhere: here at once, and stored right after. */
  async #arrive(nodes: readonly WriteNode[]): Promise<number> {
    let fresh = 0
    for (const { hash, node, encoded, partition, body } of nodes) {
      if (this.#persisted(hash, partition) || isIn(this.#loose.get(hash), partition)) continue
      if (!this.#loose.has(hash)) { this.#arrived.add(hash); this.#arrivedBytes += encoded.byteLength }
      this.#stageLoose(hash, node, encoded, partition, body)
      fresh++
    }
    if (this.#loose.size > 0) this.#persistLoose()
    while (this.#arrivedBytes > CAS_ARRIVED_BYTES && this.#looseWrite !== null) await Promise.race([this.#looseWrite, this.#looseRound])
    return fresh
  }

  /** Fault a known-on-disk CAS node back into the synchronous RAM LRU (demand paging for >16 MiB DBs). */
  async ensureLoaded(hash: string, allowedPartition: CasPartition | 'any' = 'any', options: { readonly siblingsOf?: string; readonly prefetch?: boolean } = {}): Promise<boolean> {
    if (!HEX32.test(hash)) return false
    const held = this.getSyncView(hash, allowedPartition)
    if (held !== null) { this.#retain(hash, held, this.#partitionOf(hash, allowedPartition)); return true }
    // A synchronous read that missed memory: the reader waits for the store (and runs again)
    perfCount('cas.fault')
    const loaded = await this.get(hash, allowedPartition)
    if (loaded === null) return false
    this.#retain(hash, loaded, this.#partitionOf(hash, allowedPartition))
    if (options.prefetch !== false) {
      // A faulted leaf (an SQLite page) has no links; its parent's links are the pages a scan reads next.
      const parent = options.siblingsOf === undefined || !HEX32.test(options.siblingsOf) ? null : this.getSyncView(options.siblingsOf, allowedPartition)
      await this.#prefetchLinks([...loaded.links, ...(parent?.links ?? [])], allowedPartition)
    }
    return true
  }

  /**
   * Batched `ensureLoaded(..., { prefetch: false })`: faults all missing hashes via one store `getMany` per 128 keys.
   * With `maxBytes` the missing ones are read in order, in slices sized by the largest node so far, and
   * none after that many bytes: the rest answers false, and the first is always read.
   */
  async ensureLoadedMany(hashes: readonly string[], allowedPartition: CasPartition | 'any' = 'any', options: { readonly maxBytes?: number } = {}): Promise<boolean[]> {
    const out = new Array<boolean>(hashes.length).fill(false)
    const missingHashes: string[] = []
    const missingPositions = new Map<string, number[]>()
    for (let i = 0; i < hashes.length; i++) {
      const hash = hashes[i]!
      if (!HEX32.test(hash)) continue
      const held = this.getSyncView(hash, allowedPartition)
      if (held !== null) {
        this.#retain(hash, held, this.#partitionOf(hash, allowedPartition))
        out[i] = true
        continue
      }
      let positions = missingPositions.get(hash)
      if (positions === undefined) {
        positions = []
        missingPositions.set(hash, positions)
        missingHashes.push(hash)
      }
      positions.push(i)
    }
    if (missingHashes.length === 0) return out
    const maxBytes = options.maxBytes ?? Infinity
    let bytes = 0, largest = 1
    for (let at = 0, count = maxBytes === Infinity ? missingHashes.length : 1; at < missingHashes.length && (at === 0 || bytes < maxBytes);) {
      const slice = missingHashes.slice(at, at + count)
      perfCount('cas.fault', slice.length)
      const loaded = await this.getMany(slice, allowedPartition, { view: true })
      for (const [i, node] of loaded.entries()) {
        if (node === null) continue
        const hash = slice[i]!
        bytes += node.bytes.byteLength
        largest = Math.max(largest, node.bytes.byteLength)
        this.#retain(hash, node, this.#partitionOf(hash, allowedPartition))
        for (const pos of missingPositions.get(hash)!) out[pos] = true
      }
      at += slice.length
      count = Math.max(1, Math.min(count * 4, CAS_GET_MANY_CHUNK, Math.floor((maxBytes - bytes) / largest)))
    }
    return out
  }

  /** Whether the current readers keep `hash` until they are done, whatever else is read. */
  retains(hash: string): boolean { return this.#retained.has(hash) }

  /** The partition a node read under `allowedPartition` is held in. */
  #partitionOf(hash: string, allowedPartition: CasPartition | 'any'): CasPartition {
    return allowedPartition !== 'any' ? allowedPartition
      : this.#cache.get(hash)?.partitions.has('public') === true
        || this.#staged.get(hash)?.partitions.has('public') === true
        || this.#retained.get(hash)?.partitions.has('public') === true
        || this.#known.get(hash)?.has('public') === true
        ? 'public' : 'private'
  }

  /**
   * Load the whole graph under `root` into the nodes this store's readers retain, breadth first,
   * `CAS_NODES_AT_ONCE` at a time, for a reader holding `retainReads()` that would otherwise restart once per
   * missing node. Best effort: a node the store does not hold is skipped (a read that needs it
   * still faults on it). A graph past the retained bound is not held: loading stops at the bound
   * and releases what it added. Returns whether the whole graph is held. Loading changes what is in memory, never what a read returns.
   */
  async hydrateTree(root: string, allowedPartition: CasPartition | 'any' = 'any'): Promise<boolean> {
    if (!HEX32.test(root) || this.#retainers === 0) return false
    const seen = new Set<string>([root])
    // What this call added: a tree past the bound gives it back, so a partial tree does not
    // crowd out the nodes its reader faults on next.
    const added: string[] = []
    let level = [root]
    let complete = true
    while (level.length > 0) {
      const next: string[] = []
      for (let at = 0; at < level.length; at += CAS_NODES_AT_ONCE) {
        const batch = level.slice(at, at + CAS_NODES_AT_ONCE)
        // Read without caching: the retained set holds them, and the LRU keeps serving other readers.
        const nodes = await this.getMany(batch, allowedPartition, { cache: false, view: true })
        for (const [i, node] of nodes.entries()) {
          const hash = batch[i]!
          if (node === null) { complete = false; continue }
          const held = this.#retained.has(hash)
          if (!this.#retain(hash, node, this.#partitionOf(hash, allowedPartition))) {
            for (const hash of added) {
              const entry = this.#retained.get(hash)
              if (entry === undefined) continue
              this.#retained.delete(hash)
              this.#retainedBytes -= entry.node.bytes.byteLength
            }
            return false
          }
          if (!held) added.push(hash)
          for (const link of node.links) {
            if (seen.has(link) || !HEX32.test(link)) continue
            seen.add(link)
            next.push(link)
          }
        }
      }
      level = next
    }
    return complete
  }

  /**
   * Read ahead for a reader holding `retainReads({ wholeTrees: true })`: load what lies under `roots`
   * into the nodes it retains, breadth first, until `maxBytes` more are held. Read-ahead fills at most
   * half of the retained bound, so what the reader does ask for keeps the other half. Best effort:
   * a node the store does not hold is skipped, and counts against `maxBytes` as a small one, since the
   * store was asked: a call over much that is not held ends. Returns the bytes it added; `aheadRead`
   * says how many of all it ever added were then read.
   */
  async readAhead(roots: readonly string[], allowedPartition: CasPartition | 'any', maxBytes: number): Promise<number> {
    const before = this.#retainedBytes
    const end = Math.min(before + maxBytes, this.#retainLimit() / 2)
    const seen = new Set<string>()
    let level: readonly string[] = roots, missed = 0
    while (this.#retainers > 0 && level.length > 0) {
      const next: string[] = []
      for (let at = 0; at < level.length;) {
        const batch: string[] = []
        const room = Math.min(128, Math.ceil((end - this.#retainedBytes) / READ_AHEAD_MISS_BYTES) - missed)
        if (room <= 0 || this.#retainedBytes >= end) return this.#retainedBytes - before
        for (; at < level.length && batch.length < room; at++) {
          const hash = level[at]!
          if (seen.has(hash) || !HEX32.test(hash)) continue
          seen.add(hash)
          const retained = this.#retained.get(hash)
          const held = isIn(retained, allowedPartition) ? retained.node : this.getSyncView(hash, allowedPartition)
          if (held === null) batch.push(hash)
          else for (const link of held.links) next.push(link)
        }
        if (batch.length === 0) continue
        const nodes = await this.getMany(batch, allowedPartition, { cache: false, view: true })
        for (const [i, node] of nodes.entries()) {
          if (node === null) { missed += 1; continue }
          const known = this.#retained.has(batch[i]!)
          if (!this.#retain(batch[i]!, node, this.#partitionOf(batch[i]!, allowedPartition))) return this.#retainedBytes - before
          if (!known) this.#retained.get(batch[i]!)!.ahead = true
          for (const link of node.links) next.push(link)
        }
      }
      level = next
    }
    return this.#retainedBytes - before
  }

  /** Bytes that `readAhead` loaded and a reader then read, since this store was opened: how good its guesses are. */
  get aheadRead(): number { return this.#aheadRead }

  /**
   * Read a faulted node's descendants and requested siblings breadth first, bounded by node
   * count and half the cache byte capacity. Read-ahead may evict colder entries; active reader
   * working sets remain available through retainReads(). Every node checks its own scope grant.
   */
  async #prefetchLinks(links: readonly string[], allowedPartition: CasPartition | 'any'): Promise<void> {
    const queue = [...links]
    let head = 0
    const seen = new Set<string>()
    let budget = Math.min(FAULT_PREFETCH_NODES, Math.floor(this.#maxCacheEntries / 2))
    let bytesRead = 0
    while (head < queue.length && budget > 0 && bytesRead < this.#maxCacheBytes / 2) {
      const batch: { readonly hash: string; readonly partition: CasPartition }[] = []
      while (head < queue.length && batch.length < 128 && batch.length < budget) {
        const h = queue[head++]!
        if (seen.has(h) || !HEX32.test(h)) continue
        seen.add(h)
        const staged = this.#staged.get(h), cached = this.#cache.get(h)
        if (isIn(staged, allowedPartition) || isIn(cached, allowedPartition)) continue
        const parts = this.#known.get(h)
        if (parts === undefined && !this.#partial) continue
        // An unlisted node of a partial index: read it where a read of `allowedPartition` would.
        const partition: CasPartition | null = parts === undefined ? (allowedPartition === 'any' ? 'private' : allowedPartition)
          : allowedPartition === 'any' ? (parts.has('private') ? 'private' : 'public') : parts.has(allowedPartition) ? allowedPartition : null
        if (partition !== null) batch.push({ hash: h, partition })
      }
      if (batch.length === 0) continue
      budget -= batch.length
      perfCount('cas.prefetch.nodes', batch.length)
      const keys = batch.map(b => this.#key(b.partition, b.hash))
      const raws = this.#store.getMany !== undefined ? await this.#store.getMany(keys) : await Promise.all(keys.map(k => this.#store.get(k)))
      // The batch's bodies inflated at once, then hashed in one batch (`assertCasHashesMatch`)
      const read = await Promise.all(batch.map(async ({ hash, partition }, i) => {
        const stored = raws[i] ?? null
        let raw = stored === null ? null : await this.#readBodyAsync(stored, partition, hash)
        if (raw === null && allowedPartition === 'any') {
          partition = partition === 'public' ? 'private' : 'public'
          const other = await this.#store.get(this.#key(partition, hash))
          raw = other === null ? null : await this.#readBodyAsync(other, partition, hash)
        }
        return raw === null ? null : { hash, partition, raw }
      }))
      const held = read.filter(item => item !== null)
      await assertCasHashesMatch(held, true, this.#offload)
      for (const { hash, partition, raw } of held) {
        const node = checkedNodeView(raw)
        this.#learn(hash, partition, node)
        this.#touchCache(hash, raw, partition)
        // Read-ahead is a guess: it may fill only half the retained bound, so the nodes a reader
        // faults on next are still held when a tree is larger than the bound.
        if (this.#retainedBytes + node.bytes.byteLength <= this.#retainLimit() / 2) this.#retain(hash, node, partition)
        bytesRead += raw.byteLength + node.bytes.byteLength
        for (const link of node.links) queue.push(link)
      }
    }
  }

  /**
   * Keep every node demand-paged in from now until the returned release runs (several readers may
   * hold it at once), so a reader that restarts after each fault (a reducer or query invocation)
   * never loses the nodes it already faulted in. The last to release leaves them to the read cache.
   */
  retainReads(options: { readonly wholeTrees?: boolean } = {}): () => void {
    this.#retainers++
    const trees = options.wholeTrees === true
    if (trees) this.#treeReaders++
    let released = false
    return () => {
      if (released) return
      released = true
      if (trees) this.#treeReaders--
      if (--this.#retainers === 0 || this.#retainedBytes > this.#retainLimit()) this.#letGo()
    }
  }

  /**
   * Hold the retained nodes no longer. They are what was read last, so the read cache takes them as
   * its newest entries: a program run again finds its packages checked and in memory, not stored
   * and deflated. When they are more than the cache may hold, it takes the smallest, up to half its
   * bound, and keeps as much of what it held: a reader starts again for each node it misses, whatever
   * its size, so the many files of a library are worth more than the chunks of one large program.
   */
  #letGo(): void {
    if (this.#retainedEpoch === this.#sweepEpoch) {
      let kept = [...this.#retained]
      if (this.#retainedBytes > this.#maxCacheBytes) {
        let bytes = 0
        kept = kept.sort(([, a], [, b]) => a.node.bytes.byteLength - b.node.bytes.byteLength)
          .filter(([, { node }]) => (bytes += node.bytes.byteLength) <= this.#maxCacheBytes / 2)
      }
      for (const [hash, { node, partitions }] of kept) {
        const encoded = this.#cache.get(hash)?.encoded ?? encodeCasNode(node.bytes, node.links)
        for (const partition of partitions) this.#touchCache(hash, encoded, partition)
      }
    }
    this.#retained.clear()
    this.#retainedBytes = 0
  }

  /** The bound on retained bytes: `maxRetainedBytes` while a whole-tree reader runs, else `maxCacheBytes`. */
  #retainLimit(): number {
    return this.#treeReaders > 0 ? this.#maxRetainedBytes : this.#maxCacheBytes
  }

  /** Hold `node` for the current readers. False when it does not fit the retained bound. */
  #retain(hash: string, node: CasNode, partition: CasPartition): boolean {
    if (this.#retainers === 0) return false
    const held = this.#retained.get(hash)
    if (held !== undefined) { held.partitions.add(partition); return true }
    if (this.#retainedBytes + node.bytes.byteLength > this.#retainLimit()) return false
    if (this.#retained.size === 0) this.#retainedEpoch = this.#sweepEpoch
    this.#retained.set(hash, { node, partitions: new Set([partition]) })
    this.#retainedBytes += node.bytes.byteLength
    return true
  }

  /**
   * Zero-copy synchronous presence & partition check in staged/retained/LRU RAM tiers.
   * Refreshes LRU recency on hit so decoded-object caches can verify partition visibility
   * and residency without cloning the node's raw bytes.
   */
  hasLoadedSync(hash: string, allowedPartition: CasPartition | 'any' = 'any'): boolean {
    assertHashHex(hash)
    const staged = this.#staged.get(hash)
    if (isIn(staged, allowedPartition)) return true
    const retained = this.#retained.get(hash)
    if (isIn(retained, allowedPartition)) return true
    const cached = this.#cache.get(hash)
    if (isIn(cached, allowedPartition)) {
      this.#cache.delete(hash)
      this.#cache.set(hash, cached)
      return true
    }
    return false
  }

  /**
   * Zero-copy synchronous read from staged/retained/LRU RAM tiers (respecting partition visibility).
   * Callers MUST treat the returned `bytes` and `links` as strictly read-only.
   */
  getSyncView(hash: string, allowedPartition: CasPartition | 'any' = 'any'): CasNode | null {
    assertHashHex(hash)
    const staged = this.#staged.get(hash)
    if (isIn(staged, allowedPartition)) {
      return staged.node
    }
    const retained = this.#retained.get(hash)
    if (isIn(retained, allowedPartition)) {
      if (retained.ahead === true) {
        retained.ahead = false
        this.#aheadRead += retained.node.bytes.byteLength
      }
      return retained.node
    }
    const cached = this.#cache.get(hash)
    if (isIn(cached, allowedPartition)) {
      this.#cache.delete(hash)
      this.#cache.set(hash, cached)
      return this.#nodeOf(cached)
    }
    return this.#syncParent?.getSyncView(hash, allowedPartition) ?? null
  }

  /** Synchronous read from staged RAM + LRU cache (respecting partition visibility). */
  getSync(hash: string, allowedPartition: CasPartition | 'any' = 'any'): CasNode | null {
    const view = this.getSyncView(hash, allowedPartition)
    return view === null ? null : { bytes: copyBytes(view.bytes), links: [...view.links] }
  }

  // Share physical reads, never mutable buffers: the first caller owns the store's fresh buffer
  // directly (zero copy), and only a second concurrent caller on the same key copies it.
  readonly #reading = new Map<string, Promise<Uint8Array | null>>()
  #readStored(partition: CasPartition, hash: string): Promise<Uint8Array | null> {
    const key = this.#key(partition, hash)
    const pending = this.#reading.get(key)
    if (pending !== undefined) return pending.then(bytes => bytes === null ? null : copyBytes(bytes))
    const read = this.#store.get(key)
    this.#reading.set(key, read)
    const release = (): void => {
      if (this.#reading.get(key) === read) this.#reading.delete(key)
    }
    void read.then(release, release)
    return read
  }

  /** Async read checking RAM cache first, then BytesStore (respecting partition visibility). */
  async get(hash: string, allowedPartition: CasPartition | 'any' = 'any', options: { readonly cache?: boolean } = {}): Promise<CasNode | null> {
    const sync = this.getSync(hash, allowedPartition)
    if (sync !== null) return sync
    const partitions: readonly CasPartition[] = allowedPartition === 'any' ? ['public', 'private'] : [allowedPartition]
    for (const partition of partitions) {
      const epoch = this.#sweepEpoch
      const stored = await this.#readStored(partition, hash)
      if (epoch !== this.#sweepEpoch) return this.get(hash, allowedPartition, options)
      if (stored === null) continue
      const raw = await this.#readBodyAsync(stored, partition, hash)
      if (raw === null) continue
      await assertCasHashesMatch([{ hash, raw }], true, this.#offload)
      if (epoch !== this.#sweepEpoch) return this.get(hash, allowedPartition, options)
      const node = checkedNodeView(raw)
      this.#learn(hash, partition, node)
      if (options.cache !== false) this.#touchCache(hash, raw, partition)
      return { bytes: copyBytes(node.bytes), links: [...node.links] }
    }
    return null
  }

  /**
   * Batched async read checking RAM cache first, then reading misses from BytesStore in
   * `CAS_GET_MANY_CHUNK`-sized `getMany` transactions and verifying hashes in parallel via WebCrypto.
   * With `view: true`, callers MUST treat returned `bytes` and `links` as strictly read-only.
   */
  async getMany(
    hashes: readonly string[],
    allowedPartition: CasPartition | 'any' = 'any',
    options: { readonly cache?: boolean; readonly view?: boolean } = {},
  ): Promise<(CasNode | null)[]> {
    for (const hash of hashes) assertHashHex(hash)
    if (hashes.length === 0) return []
    const out = new Array<CasNode | null>(hashes.length).fill(null)
    const missingHashes: string[] = []
    const missingPositions = new Map<string, number[]>()
    for (let i = 0; i < hashes.length; i++) {
      const hash = hashes[i]!
      const hit = options.view === true ? this.getSyncView(hash, allowedPartition) : this.getSync(hash, allowedPartition)
      if (hit !== null) {
        out[i] = hit
        continue
      }
      let positions = missingPositions.get(hash)
      if (positions === undefined) {
        positions = []
        missingPositions.set(hash, positions)
        missingHashes.push(hash)
      }
      positions.push(i)
    }
    if (missingHashes.length === 0) return out
    const epoch = this.#sweepEpoch
    const partitions: readonly CasPartition[] = allowedPartition === 'any' ? ['public', 'private'] : [allowedPartition]
    const fetched: { readonly hash: string; readonly partition: CasPartition; readonly raw: Uint8Array }[] = []
    let remaining = missingHashes
    for (const partition of partitions) {
      if (remaining.length === 0) break
      const nextRemaining: string[] = []
      const raws = await this.#readBodies(remaining, partition, epoch, true)
      if (raws === null) return this.getMany(hashes, allowedPartition, options)
      for (const [i, hash] of remaining.entries()) {
        const raw = raws[i] ?? null
        if (raw === null) nextRemaining.push(hash)
        else fetched.push({ hash, partition, raw })
      }
      remaining = nextRemaining
    }
    if (fetched.length > 0) {
      await assertCasHashesMatch(fetched, true, this.#offload)
      if (epoch !== this.#sweepEpoch) return this.getMany(hashes, allowedPartition, options)
      for (const { hash, partition, raw } of fetched) {
        const node = checkedNodeView(raw)
        this.#learn(hash, partition, node)
        if (options.cache !== false) this.#touchCache(hash, raw, partition)
        for (const pos of missingPositions.get(hash)!) out[pos] = options.view === true ? node : { bytes: copyBytes(node.bytes), links: [...node.links] }
      }
    }
    return out
  }

  /** Get raw canonical node bytes for peer replication. */
  async getRaw(hash: string, allowedPartition: CasPartition | 'any' = 'any'): Promise<Uint8Array | null> {
    assertHashHex(hash)
    const staged = this.#staged.get(hash)
    if (isIn(staged, allowedPartition)) {
      return copyBytes(staged.encoded)
    }
    const cached = this.#cache.get(hash)
    if (isIn(cached, allowedPartition)) {
      return copyBytes(cached.encoded)
    }
    const partitions: readonly CasPartition[] = allowedPartition === 'any' ? ['public', 'private'] : [allowedPartition]
    for (const partition of partitions) {
      const epoch = this.#sweepEpoch
      const stored = await this.#readStored(partition, hash)
      if (epoch !== this.#sweepEpoch) return this.getRaw(hash, allowedPartition)
      if (stored === null) continue
      const raw = this.#storedRaw(hash, partition, stored)
      if (raw !== null) return raw
    }
    return null
  }

  /**
   * Batched `getRaw`: checks staged/RAM cache first, then fetches misses in single-transaction
   * `BytesStore.getMany` chunks and verifies hashes via WebCrypto.
   */
  getRawMany(requests: readonly { readonly hash: string; readonly partition: CasPartition | 'any' }[]): Promise<(Uint8Array | null)[]> {
    return this.#readMany(requests, false)
  }

  /** What the store has of `hashes` in `partition`, in their order, `opened` or as it is stored. Null where a sweep came between: to be read again. */
  async #readBodies(hashes: readonly string[], partition: CasPartition, epoch: bigint, opened: boolean): Promise<readonly (Uint8Array | null)[] | null> {
    const out = new Array<Uint8Array | null>(hashes.length).fill(null)
    let next = 0
    const read = async (): Promise<void> => {
      while (next < hashes.length && epoch === this.#sweepEpoch) {
        const at = next, chunk = hashes.slice(at, next += CAS_GET_MANY_CHUNK)
        const stored = await readBytesMany(this.#store, chunk.map(hash => this.#key(partition, hash)))
        if (epoch !== this.#sweepEpoch) return
        const bodies = opened ? await Promise.all(chunk.map(async (hash, i) => stored[i] ? this.#readBodyAsync(stored[i], partition, hash) : null)) : stored
        for (const [i, body] of bodies.entries()) out[at + i] = body ?? null
      }
    }
    await Promise.all(Array.from({ length: Math.min(CAS_READS_AT_ONCE, Math.ceil(hashes.length / CAS_GET_MANY_CHUNK)) }, read))
    return epoch === this.#sweepEpoch ? out : null
  }

  /** `asStored`: a public node that has to be read comes as it is stored, and unchecked (`getStoredMany`). */
  async #readMany(requests: readonly { readonly hash: string; readonly partition: CasPartition | 'any' }[], asStored: boolean): Promise<(Uint8Array | null)[]> {
    for (const req of requests) assertHashHex(req.hash)
    if (requests.length === 0) return []
    const out = new Array<Uint8Array | null>(requests.length).fill(null)
    const missingIndices: number[] = []
    for (let i = 0; i < requests.length; i++) {
      const { hash, partition } = requests[i]!
      const staged = this.#staged.get(hash)
      if (isIn(staged, partition)) {
        out[i] = copyBytes(staged.encoded)
        continue
      }
      const cached = this.#cache.get(hash)
      if (isIn(cached, partition)) {
        out[i] = copyBytes(cached.encoded)
        continue
      }
      missingIndices.push(i)
    }
    if (missingIndices.length === 0) return out
    const epoch = this.#sweepEpoch
    const fetched: { readonly hash: string; readonly partition: CasPartition; readonly raw: Uint8Array }[] = []
    const byPublic = new Map<string, Uint8Array>()
    const byPrivate = new Map<string, Uint8Array>()
    for (const [from, found] of [['public', byPublic], ['private', byPrivate]] as const) {
      const hashes = [...new Set(missingIndices.map(i => requests[i]!).filter(({ hash, partition }) => partition === from || (partition === 'any' && !byPublic.has(hash))).map(({ hash }) => hash))]
      const opened = from === 'private' || !asStored
      const raws = await this.#readBodies(hashes, from, epoch, opened)
      if (raws === null) return this.#readMany(requests, asStored)
      hashes.forEach((hash, i) => {
        const raw = raws[i]
        if (!raw) return
        found.set(hash, raw)
        if (opened) fetched.push({ hash, partition: from, raw })
      })
    }
    if (fetched.length > 0) {
      await assertCasHashesMatch(fetched, true, this.#offload)
      if (epoch !== this.#sweepEpoch) return this.#readMany(requests, asStored)
      for (const { hash, partition, raw } of fetched) {
        ;(partition === 'public' ? byPublic : byPrivate).set(hash, raw)
        this.#learn(hash, partition)
      }
    }
    const handed = new Set<Uint8Array>()
    for (const i of missingIndices) {
      const { hash, partition } = requests[i]!
      const raw = partition === 'public' ? byPublic.get(hash)
        : partition === 'private' ? byPrivate.get(hash)
          : (byPublic.get(hash) ?? byPrivate.get(hash))
      if (raw === undefined) continue
      if (handed.has(raw)) out[i] = copyBytes(raw)
      else { handed.add(raw); out[i] = raw }
    }
    return out
  }

  /**
   * `getRawMany` for another thread's store of this device, which inflates and checks what it is given as it checks its own:
   * a public node that has to be read comes as it is stored.
   */
  getStoredMany(requests: readonly { readonly hash: string; readonly partition: CasPartition }[]): Promise<(Uint8Array | null)[]> {
    return this.#readMany(requests, true)
  }

  /** The node `stored` holds under `hash` in `partition`, checked against its hash, or null when it holds none. */
  #storedRaw(hash: string, partition: CasPartition, stored: Uint8Array): Uint8Array | null {
    const raw = this.#readBody(stored, partition, hash)
    if (raw === null) return null
    if (hashAgainstExpected(hash, raw) !== hash) throw new Error(`CAS_CORRUPT: ${hash}`)
    this.#learn(hash, partition)
    return raw
  }

  /**
   * A public node for transfer: its stored compressed body (checked by inflating and hashing it)
   * when it is stored compressed, else its plain bytes as `getRaw` returns them. It compresses only a
   * small node of a store that packs its values itself (`packsValues`): elsewhere a body stored plain
   * did not save enough to be worth it.
   */
  async getTransferBody(hash: string, compression?: CasCompression): Promise<{ readonly body: Uint8Array; readonly plainByteLength: number } | null>
  /** With `links`: also the node's links, read from the bytes just checked (no second read of the node). */
  async getTransferBody(hash: string, compression: CasCompression, options: { readonly links: true }): Promise<{ readonly body: Uint8Array; readonly plainByteLength: number; readonly links: readonly string[] } | null>
  async getTransferBody(hash: string, compression: CasCompression = 'deflate-raw', options: { readonly links?: boolean } = {}): Promise<{ readonly body: Uint8Array; readonly plainByteLength: number; readonly links?: readonly string[] } | null> {
    assertHashHex(hash)
    const got = compression === 'none' ? await this.getRaw(hash, 'public') : await this.#getTransferPublic(hash)
    return transferOf(got, options.links === true)
  }

  /**
   * `getTransferBody` of each of `hashes`, their stored bodies read in one batch (the store's
   * `getMany`, which a host can serve in a few ranged reads; else TRANSFER_READS_PARALLEL reads at
   * a time). Each hash has its own outcome, the value `getTransferBody` gives or the error it
   * throws, so a node that fails affects no other. A batch read that fails is read again one key
   * at a time, so each key's failure stays its own.
   *
   * `unread`: a compressed body goes as the store has it, neither inflated nor hashed. For a
   * receiver that checks each node itself (`putManyVerified`), as a host does.
   */
  async getTransferBodies(hashes: readonly string[], compression: CasCompression, options: { readonly links?: boolean; readonly unread?: boolean } = {}): Promise<readonly TransferOutcome[]> {
    for (const hash of hashes) assertHashHex(hash)
    if (compression === 'none') return Promise.all(hashes.map(hash => settle(() => this.getTransferBody(hash, 'none', { links: true }), options)))
    // A small node this store holds in memory is read as `getRaw` reads it; the rest from the store
    const epoch = this.#sweepEpoch
    const read = [...new Set(hashes.filter(hash => !this.#transferHeld(hash)))]
    const keys = read.map(hash => this.#key('public', hash))
    const stored = new Map<string, Promise<Uint8Array | null>>()
    const batch = keys.length && this.#store.getMany !== undefined ? readBytesMany(this.#store, keys) : null
    if (batch !== null) {
      const all = batch.then(values => values, () => null)
      read.forEach((hash, index) => stored.set(hash, all.then(values => values === null ? this.#store.get(keys[index]!) : values[index] ?? null)))
    } else {
      let before: Promise<unknown> = Promise.resolve()
      for (let at = 0; at < read.length; at += TRANSFER_READS_PARALLEL) {
        const window = read.slice(at, at + TRANSFER_READS_PARALLEL)
        for (const hash of window) stored.set(hash, before.then(() => this.#readStored('public', hash)))
        before = Promise.allSettled(window.map(hash => stored.get(hash)!))
      }
    }
    for (const value of stored.values()) value.catch(() => {})
    const handed = new Set<Uint8Array>()
    const ownOut = (bytes: Uint8Array): Uint8Array => {
      if (handed.has(bytes)) return copyBytes(bytes)
      handed.add(bytes)
      return bytes
    }
    return Promise.all(hashes.map(hash => settle(async () => {
      const raw = await stored.get(hash)
      if (options.unread === true && options.links !== true && raw != null) {
        const plainByteLength = compressedCasBodyPlainLength(raw)
        if (plainByteLength !== null) return { body: ownOut(raw), plainByteLength }
        if (!isCompressedCasBody(raw)) {
          if (this.packsValues && this.#compression !== 'none' && raw.byteLength < NATIVE_STREAM_MIN_BYTES) {
            const body = await this.#encode(raw)
            return { body: body === raw ? ownOut(raw) : ownOut(body), plainByteLength: raw.byteLength }
          }
          return { body: ownOut(raw), plainByteLength: raw.byteLength }
        }
      }
      const got = raw === undefined || epoch !== this.#sweepEpoch
        ? await this.#getTransferPublic(hash) : await this.#transferFromStored(hash, raw)
      return transferOf(got, options.links === true)
    }, options)))
  }

  /** Whether a public read of `hash` for transfer comes from memory (`#getTransferPublic`'s first step). */
  #transferHeld(hash: string): boolean {
    const cached = this.#staged.get(hash)?.encoded ?? this.#cache.get(hash)?.encoded
    return cached !== undefined && cached.byteLength < CAS_COMPRESSION_MIN_BYTES
  }

  async #getTransferPublic(hash: string): Promise<Uint8Array | { readonly plain: Uint8Array; readonly body: Uint8Array } | null> {
    if (this.#transferHeld(hash)) return this.getRaw(hash, 'public')
    const epoch = this.#sweepEpoch
    const raw = await this.#readStored('public', hash)
    if (epoch !== this.#sweepEpoch) return this.#getTransferPublic(hash)
    return this.#transferFromStored(hash, raw)
  }

  /** The transfer form of what the store holds under `hash` (`stored`, just read), checked against its hash. */
  async #transferFromStored(hash: string, stored: Uint8Array | null): Promise<Uint8Array | { readonly plain: Uint8Array; readonly body: Uint8Array } | null> {
    // What was just read is checked as it is, never read again (a shared image's nodes are stored
    // plain: one read each, which a host pays for in storage round trips)
    if (stored === null) {
      const held = this.#staged.get(hash) ?? this.#cache.get(hash)
      if (held === undefined || !held.partitions.has('public')) return null
      const plain = copyBytes(held.encoded), body = this.#staged.get(hash)?.body ?? (this.#compressWrites ? await this.#encode(plain) : plain)
      return body === plain || !isCompressedCasBody(body) ? plain : { plain, body: copyBytes(body) }
    }
    if (!isCompressedCasBody(stored)) {
      const raw = this.#storedRaw(hash, 'public', stored)
      if (raw === null || !this.packsValues || this.#compression === 'none' || raw.byteLength >= NATIVE_STREAM_MIN_BYTES) return raw
      const body = await this.#encode(raw)
      return body === raw ? raw : { plain: raw, body }
    }
    const epoch = this.#sweepEpoch, plain = (await this.#readBodyAsync(stored, 'public', hash))!
    if (hashAgainstExpected(hash, plain) !== hash) throw new Error(`CAS_CORRUPT: ${hash}`)
    // The bytes are the node's whatever a sweep removed meanwhile; whether the store holds it is known only without one
    if (epoch === this.#sweepEpoch) {
      this.#knowPart(hash, 'public')
    }
    return { plain, body: stored }
  }

  hasSync(hash: string, allowedPartition: CasPartition | 'any' = 'any'): boolean {
    if (!HEX32.test(hash)) return false
    const staged = this.#staged.get(hash)
    if (isIn(staged, allowedPartition)) return true
    const cached = this.#cache.get(hash)
    if (isIn(cached, allowedPartition)) return true
    const known = this.#known.get(hash)
    if (known !== undefined && this.#readable(hash, known, allowedPartition)) return true
    return this.#syncParent?.hasSync(hash, allowedPartition) ?? false
  }

  /**
   * The public nodes `roots` reach, each as this store holds it: `{ hash, body }`, `body` its
   * stored body (a compressed frame, `encodeCasBody`, or its canonical bytes), in the order
   * reached, each once. Null when one is not held. For a local copy of this store's own content
   * (an OS image cache pack), never for proving anything to anyone.
   *
   * A checked trust shortcut: no node is hashed or decoded here. The store is local, and each node
   * in it was checked against its hash when it was written (`put` computes the hash; `putManyVerified`
   * and the transfer paths check it before storing), so hashing it again proves nothing a reader of
   * the copy can rely on. What this returns is a set of claims: whoever takes the bodies verifies
   * each against its hash as it imports it (`putManyVerified`), so a store damaged or altered at rest
   * gives a refused copy, never a wrong one. Links are read from each node's framing alone
   * (`trustedCasNodeLinks`). A full verified walk (`reachable` with `getTransferBodies`) hashes and
   * decodes every node: about 0.7 GB of SHA-256 and CBOR for a 225 MB OS image.
   */
  async exportOwnBodies(roots: Iterable<string>): Promise<{ readonly hash: string; readonly body: Uint8Array }[] | null> {
    const rootList = [...roots]
    const seen = new Set<string>()
    let frontier: string[] = []
    for (const hash of rootList) {
      assertHashHex(hash)
      if (!seen.has(hash)) { seen.add(hash); frontier.push(hash) }
    }
    const epoch = this.#sweepEpoch
    const out: { readonly hash: string; readonly body: Uint8Array }[] = []
    const reach = (links: readonly string[], next: string[]): void => {
      for (const link of links) if (!seen.has(link)) { seen.add(link); next.push(link) }
    }
    while (frontier.length > 0) {
      const next: string[] = []
      const unheld: string[] = []
      for (const hash of frontier) {
        // In memory: the canonical bytes, with links already known when staged
        const staged = this.#staged.get(hash)
        const cached = staged === undefined ? this.#cache.get(hash) : undefined
        const held = staged ?? cached
        if (held !== undefined && held.partitions.has('public')) {
          out.push({ hash, body: copyBytes(held.encoded) })
          reach(staged?.node.links ?? cached?.node?.links ?? trustedCasNodeLinks(held.encoded), next)
        } else unheld.push(hash)
      }
      for (let at = 0; at < unheld.length; at += CAS_NODES_AT_ONCE) {
        const chunk = unheld.slice(at, at + CAS_NODES_AT_ONCE)
        const stored = await this.#readBodies(chunk, 'public', epoch, false)
        // A sweep between reads may have removed what was read: start again, as reads do
        if (stored === null) return this.exportOwnBodies(rootList)
        for (const [i, body] of stored.entries()) {
          if (body === null) return null
          const plain = isCompressedCasBody(body) ? this.#readBody(body, 'public', chunk[i]!)! : body
          out.push({ hash: chunk[i]!, body: copyBytes(body) })
          reach(trustedCasNodeLinks(plain), next)
        }
      }
      frontier = next
    }
    return out
  }

  /** Walk all explicit DAG links reachable from rootHashes (in RAM or durable store). */
  async reachable(rootHashes: Iterable<string>): Promise<Set<string>> {
    const visited = new Set<string>()
    const queue: string[] = []
    for (const hash of rootHashes) {
      if (HEX32.test(hash) && !visited.has(hash)) { visited.add(hash); queue.push(hash) }
    }
    while (queue.length > 0) {
      const batch = queue.splice(0, CAS_NODES_AT_ONCE)
      const nodes = await this.getMany(batch, 'any', { cache: false, view: true })
      for (const node of nodes) {
        if (node === null) continue
        for (const link of node.links) {
          if (!visited.has(link)) { visited.add(link); queue.push(link) }
        }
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
      const batch = queue.splice(0, CAS_NODES_AT_ONCE)
      const nodes = await this.getMany(batch, 'any', { cache: false, view: true })
      for (const node of nodes) {
        if (node === null) continue
        for (const link of node.links) {
          if (!known.has(link) && !visited.has(link)) { visited.add(link); queue.push(link) }
        }
      }
    }
    return visited
  }

  /** Pin a CAS root hash locally so mark-and-sweep GC preserves it and its transitive links. */
  async pin(hash: string): Promise<void> {
    assertHashHex(hash)
    this.#pinned.add(hash)
    let pending = this.#pinOwners.get(hash)
    if (pending === undefined) {
      pending = this.retention.supported ? this.retention.createOwner({ label: 'pin', roots: [hash] }).then(result => result.owner) : Promise.resolve(null)
      this.#pinOwners.set(hash, pending)
    }
    try { await pending } catch (error) {
      if (this.#pinOwners.get(hash) === pending) { this.#pinOwners.delete(hash); this.#pinned.delete(hash) }
      throw error
    }
  }

  /** Release only this store instance's pin; independent pins and durable owners remain live. */
  async unpin(hash: string): Promise<void> {
    const pending = this.#pinOwners.get(hash)
    this.#pinOwners.delete(hash)
    this.#pinned.delete(hash)
    const owner = await pending
    if (owner != null) await this.retention.commit({ owners: [{ owner, release: true }] })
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
      /** Bound on the nodes' canonical (plain) bytes, whatever encoding they are returned in. */
      readonly maxBytes?: number
      /**
       * `deflate-raw`: return a public node as its stored compressed body when it has one, for a
       * receiver that inflates it (`putManyVerified`, `normalizeVerifiedCasNode`). Private nodes
       * and nodes held plain are always returned plain. Default `none`.
       */
      readonly compression?: CasCompression
    } = {},
  ): Promise<readonly { readonly hash: string; readonly bytes: Uint8Array; readonly partition: CasPartition }[]> {
    const allowed = options.allowedPartition ?? 'any'
    const compression = options.compression ?? 'none'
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
    let head = 0
    while (head < queue.length && out.length < maxNodes) {
      const current = queue[head++]!
      const partitions: readonly CasPartition[] = allowed === 'any' ? ['public', 'private'] : [allowed]
      let chosenPartition: CasPartition | null = null
      let raw: Uint8Array | null = null
      let body: Uint8Array | null = null
      for (const p of partitions) {
        const candidate = p === 'public' && compression !== 'none' ? await this.#getTransferPublic(current) : await this.getRaw(current, p)
        if (candidate !== null) {
          chosenPartition = p
          if (candidate instanceof Uint8Array) raw = body = candidate
          else ({ plain: raw, body } = candidate)
          break
        }
      }
      if (raw === null || body === null || chosenPartition === null) continue
      if (out.length > 0 && totalBytes + raw.byteLength > maxBytes) break
      out.push({ hash: current, bytes: body, partition: chosenPartition })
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

  #forgetCollected(nodes: readonly CasRetentionNode[]): void {
    for (const item of nodes) {
      if (item.partition === 'private') this.#privateGrants.delete(item.hash)
      const parts = this.#known.get(item.hash)
      if (parts !== undefined) {
        parts.delete(item.partition)
        if (parts.size === 0) { this.#known.delete(item.hash); this.#leaves.delete(item.hash) }
      }
      const cached = this.#cache.get(item.hash)
      if (cached !== undefined) {
        cached.partitions.delete(item.partition)
        if (cached.partitions.size === 0) this.#dropCached(item.hash)
      }
    }
  }

  /** Delete candidates only if no log, view, pin or unfinished publication retains their graph. */
  async deleteNodes(hashes: Iterable<string>, partition: CasPartition): Promise<number> {
    if (this.#inBatch) throw new Error('CAS_DELETE_DURING_BATCH')
    const selected = new Set([...hashes].filter(hash => HEX32.test(hash)))
    return (await this.#collect([], { hashes: selected, partition })).deleted
  }

  /** Collect unowned nodes across the whole shared namespace using an atomic mark/sweep fence. */
  async collectGarbage(rootHashes: Iterable<string>, options: { readonly spareRecent?: boolean } = {}): Promise<{ readonly kept: number; readonly deleted: number }> {
    if (this.#inBatch) throw new Error('CAS_GC_DURING_BATCH')
    const spared = options.spareRecent === true && this.#recent !== null ? this.#recent : new Set<string>()
    if (this.#recent !== null) this.#recent = new Set()
    return this.#collect([...rootHashes], undefined, spared)
  }

  async #collect(extraRoots: readonly string[], selection?: { readonly hashes: ReadonlySet<string>; readonly partition: CasPartition }, spared: Iterable<string> = []): Promise<{ readonly kept: number; readonly deleted: number }> {
    // A read/put emulation would race another tab's publication. Retain bytes on incapable stores.
    if (!this.retention.supported) return { kept: this.#known.size, deleted: 0 }
    if (this.#gcInProgress) throw new Error('CAS_GC_ALREADY_ACTIVE')
    this.#gcInProgress = true
    let guard: string | null = null, deleted = 0, kept = 0
    // Availability collection is trusted host work. Mark other logs' complete physical graphs
    // without granting their private nodes to the scoped reader that requested collection.
    const physical = this.#scope === null ? this : new ContentAddressedStore({
      store: this.#store, prefix: this.#prefix, maxCacheEntries: this.#maxCacheEntries,
      maxCacheBytes: this.#maxCacheBytes, maxChunkBytes: this.#maxChunkBytes,
    })
    try {
      await Promise.all(this.#pinOwners.values())
      guard = (await this.retention.createOwner({ label: 'collection', roots: [...new Set([...extraRoots, ...this.#pinned])] })).owner
      for (let attempt = 0; attempt < 128; attempt++) {
        const snapshot = await this.retention.snapshot()
        this.#observeRevision(snapshot.revision)
        if (physical !== this) physical.#observeRevision(snapshot.revision)
        if (snapshot.obsoleteOwners.length > 0) {
          // Retired publication chunks cannot be resurrected; bounded pruning keeps catalogue
          // scans proportional to active ownership, not the number of completed operations.
          const pruned = await this.retention.prune(snapshot.revision, snapshot.obsoleteOwners.slice(0, 127))
          if (pruned === null) continue
          attempt--
          continue
        }
        physical.#partial = true
        await physical.indexAll()
        const keep = await physical.reachable(snapshot.roots)
        kept = keep.size
        // What is whole and reachable stays whole: all it links is reachable too
        await this.loadWhole()
        const whole = [...this.#whole].filter(hash => keep.has(hash))
        // Preserve the existing diagnostic count: recent-only grace is not durable ownership.
        for (const hash of await physical.reachable(spared)) keep.add(hash)
        const candidates: CasRetentionNode[] = []
        for (const [hash, partitions] of physical.#known) {
          if (keep.has(hash) || this.#pinned.has(hash) || this.#staged.has(hash)) continue
          // Recent-write grace is a background collection policy, not an ownership claim.
          // Explicit discard still checks every durable owner, but must retire unowned bytes
          // immediately even when the session tracks writes for its next automatic GC round.
          if (selection === undefined && this.#recent?.has(hash) === true) continue
          if (selection !== undefined && !selection.hashes.has(hash)) continue
          for (const partition of partitions) if (selection === undefined || selection.partition === partition) candidates.push({ hash, partition })
        }
        let revision = snapshot.revision, retry = false
        for (let offset = 0; offset < candidates.length; offset += 127) {
          const chunk = candidates.slice(offset, offset + 127)
          const next = await this.retention.sweep(revision, chunk, { durability: 'relaxed' })
          if (next === null) { retry = true; break }
          this.#reading.clear()
          this.#swept(next.sweep)
          this.#forgetCollected(chunk)
          if (physical !== this) { physical.#reading.clear(); physical.#swept(next.sweep); physical.#forgetCollected(chunk) }
          deleted += chunk.length
          revision = next
        }
        if (!retry) {
          if (deleted > 0) {
            this.#wholeOf = this.#readCacheIdentity
            this.noteWhole(whole, this.#readCacheIdentity)
            await this.keepWhole(1).catch(() => {})
          }
          return { kept, deleted }
        }
      }
      // Some garbage may remain under sustained contention; every completed deletion was fenced.
      return { kept, deleted }
    } finally {
      try { if (guard !== null) await this.retention.commit({ owners: [{ owner: guard, release: true }] }) }
      finally { this.#gcInProgress = false }
    }
  }

  /** Hashes indexed so far (complete unless `partial`: call `indexAll` first for every persisted node). */
  listKnownHashes(partition?: CasPartition): readonly string[] {
    const out = new Set<string>()
    for (const [hash, parts] of this.#known) {
      if (this.#readable(hash, parts, partition ?? 'any')) out.add(hash)
    }
    for (const [hash, item] of this.#staged) {
      if (partition === undefined || item.partitions.has(partition)) out.add(hash)
    }
    return [...out].sort()
  }
}
