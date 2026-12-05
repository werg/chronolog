import { commandRequestKey, operationRequestIdentity, operationRequestIntent, type CommandRequestScope, isSigningPublicKeyHex, MLDSA65_PUBLIC_KEY_BYTES } from '@chronolog/protocol'
import {
  assertCanonicalCbor,
  bytesToHex,
  DEFAULT_DECODE_LIMITS,
  encodeCanonicalCbor,
  hexToBytes,
  type CborValue,
} from '@chronolog/canonical'
import type { ExecutionState, OperationCore } from '@chronolog/protocol'
import {
  casRef,
  computeCasHash,
  parseCasRef,
  type CasPartition,
  type ContentAddressedStore,
} from '@chronolog/records'

export interface ExecutionStamp {
  /** An origin starts a new state generation; signed order applies within that generation. */
  readonly generation: number
  readonly opId: string
  readonly author: string
  readonly authorTimestampMs: string
}

/** Minimal state needed for guards and selective origin projection, without signed operation bytes. */
export interface ExecutionReceipt {
  readonly outcome: 'accepted' | 'rejected'
  readonly code: string | null
  readonly stamp: ExecutionStamp
  readonly topics: readonly string[]
  readonly logId: string
  readonly operationId: string
  readonly requestKey: string
}

/** A leaf is indivisible; a history marker is retained only with its entire selected footprint. */
export interface ExecutionEffect {
  readonly kind: 'operation' | 'history'
  readonly topics: readonly string[]
}

/** Per-operation execution record. Presence of an entry in `ops` represents prefix coverage. */
export interface OpExecutionEntry {
  readonly receipt?: ExecutionReceipt
  readonly effect?: ExecutionEffect
}

/** A claimed request retains its first fact and complete intent; imported effects may stand alone. */
export type HandleExecutionEntry =
  | {
    readonly opId: string
    /** Semantic signed intent, excluding transport nonce/signature; retained for identical retries. */
    readonly payload: string
    readonly effect?: ExecutionEffect
  }
  | {
    readonly opId?: undefined
    readonly payload?: undefined
    readonly effect: ExecutionEffect
  }

export interface ExecutionPartitionDescriptor {
  readonly opsRoot: string | null
  readonly handlesRoot: string | null
  readonly topicHeads: Readonly<Record<string, string>>
  readonly authorHeads: Readonly<Record<string, ExecutionStamp>>
  readonly epochCounts: Readonly<Record<string, number>>
}

export interface ExecutionPartitionChanges {
  readonly ops?: Readonly<Record<string, OpExecutionEntry>>
  readonly handles?: Readonly<Record<string, HandleExecutionEntry>>
  readonly topicHeads?: Readonly<Record<string, string>>
  readonly authorHeads?: Readonly<Record<string, ExecutionStamp>>
  readonly epochCounts?: Readonly<Record<string, number>>
}

/** The synchronous reads a live view partition serves (`LiveExecutionPartition`, or its portable copy on a reducer worker). */
export interface ExecutionPartitionReader {
  opEntrySync(opId: string): OpExecutionEntry | undefined
  handleEntrySync(handle: string): HandleExecutionEntry | undefined
  topicHead(topic: string): string | null
  authorHead(author: string): ExecutionStamp | null
}

export type ExecutionViewPartition =
  | { readonly id: string; readonly root: string }
  | { readonly id: string; readonly live: ExecutionPartitionReader }

/**
 * A live partition as plain data, for a reducer running on another thread: the root of its last
 * stage plus the entries touched since (the kernel stages every few operations, so a handful).
 * Reads fall back to the root for every key not listed.
 */
export interface PortableExecutionPartition {
  readonly root: string | null
  readonly ops: readonly (readonly [string, OpExecutionEntry])[]
  readonly handles: readonly (readonly [string, HandleExecutionEntry])[]
  readonly topicHeads: readonly (readonly [string, string])[]
  readonly authorHeads: readonly (readonly [string, ExecutionStamp])[]
}

/** A `PortableExecutionPartition` read on the reducer worker (the root is read lazily, faulting like any CAS read). */
export class PortableExecutionReader implements ExecutionPartitionReader {
  readonly #cas: ContentAddressedStore
  readonly #id: string
  readonly #root: string | null
  readonly #ops: ReadonlyMap<string, OpExecutionEntry>
  readonly #handles: ReadonlyMap<string, HandleExecutionEntry>
  readonly #topicHeads: ReadonlyMap<string, string>
  readonly #authorHeads: ReadonlyMap<string, ExecutionStamp>
  #base: LiveExecutionPartition | null = null

  constructor(cas: ContentAddressedStore, id: string, portable: PortableExecutionPartition) {
    this.#cas = cas
    this.#id = id
    this.#root = portable.root
    this.#ops = new Map(portable.ops)
    this.#handles = new Map(portable.handles.map(([handle, entry]) => [
      handle, completeHandleEntry(entry.opId, entry.payload, entry.effect),
    ]))
    this.#topicHeads = new Map(portable.topicHeads)
    this.#authorHeads = new Map(portable.authorHeads)
  }

  #baseSync(): LiveExecutionPartition | null {
    if (this.#root === null) return null
    return this.#base ??= LiveExecutionPartition.loadSync(this.#cas, this.#root, this.#id)
  }

  opEntrySync(opId: string): OpExecutionEntry | undefined { return this.#ops.get(opId) ?? this.#baseSync()?.opEntrySync(opId) }
  handleEntrySync(handle: string): HandleExecutionEntry | undefined { return this.#handles.get(handle) ?? this.#baseSync()?.handleEntrySync(handle) }
  topicHead(topic: string): string | null { return this.#topicHeads.get(topic) ?? this.#baseSync()?.topicHead(topic) ?? null }
  authorHead(author: string): ExecutionStamp | null { return this.#authorHeads.get(author) ?? this.#baseSync()?.authorHead(author) ?? null }
}

/** An immutable visible state view: public first, followed by at most one private group. */
export interface ExecutionStateView {
  readonly partitions: readonly ExecutionViewPartition[]
}

export class ExecutionMissingDependencyError extends Error {
  readonly code = 'EXECUTION_MISSING_DEPENDENCY'
  constructor(readonly hash: string, readonly partition: CasPartition | 'any') {
    super(`EXECUTION_MISSING_DEPENDENCY: ${hash}`)
    this.name = 'ExecutionMissingDependencyError'
  }
}

const EXEC_TAG = 'chronolog-exec/v3'
const OPS_ROOT_TAG = 'chronolog-exec-ops/v2'
const OPS_BUCKET_TAG = 'chronolog-exec-ops-bucket/v2'
const HANDLES_ROOT_TAG = 'chronolog-exec-handles/v2'
const HANDLES_BUCKET_TAG = 'chronolog-exec-handles-bucket/v3'
const BUCKETS = 256
const HEX = /^[0-9a-f]{64}$/u
const DECIMAL = /^(?:0|[1-9][0-9]*)$/u
const MAX_INT64 = (1n << 63n) - 1n

const readPartitionOf = (id: string): CasPartition | 'any' => id === 'public' ? 'public' : 'any'
const writePartitionOf = (id: string): CasPartition => id === 'public' ? 'public' : 'private'
const invalid = (): never => { throw new Error('EXECUTION_STATE_INVALID') }

function bucketOf(key: string): number {
  let h = 0x811c9dc5
  for (let i = 0; i < key.length; i++) { h ^= key.charCodeAt(i); h = Math.imul(h, 0x01000193) }
  return (h >>> 0) % BUCKETS
}

function assertHex32(value: unknown): string {
  if (typeof value !== 'string' || !HEX.test(value)) return invalid()
  return value
}

function assertSigningKey(value: unknown): string {
  if (!(value instanceof Uint8Array) || value.byteLength !== MLDSA65_PUBLIC_KEY_BYTES) return invalid()
  return bytesToHex(value)
}

function assertBytes32(value: unknown): string {
  if (!(value instanceof Uint8Array) || value.byteLength !== 32) return invalid()
  return bytesToHex(value)
}

function assertNonNegSafeInt(value: unknown): number {
  if (typeof value === 'bigint') {
    if (value < 0n || value > BigInt(Number.MAX_SAFE_INTEGER)) return invalid()
    return Number(value)
  }
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) return invalid()
  return value
}

function assertBigIntTimestamp(value: unknown): string {
  if (typeof value !== 'bigint' || value < 0n || value > MAX_INT64) return invalid()
  return value.toString()
}

function assertSortedTopics(value: unknown): readonly string[] {
  if (!Array.isArray(value)) return invalid()
  const out: string[] = []
  for (let i = 0; i < value.length; i++) {
    const topic: unknown = value[i]
    if (typeof topic !== 'string' || (i > 0 && out[i - 1]! >= topic)) return invalid()
    out.push(topic)
  }
  return out
}

function encodeEffect(effect: ExecutionEffect): CborValue {
  if ((effect.kind !== 'operation' && effect.kind !== 'history') || !Array.isArray(effect.topics)) return invalid()
  const topics = [...new Set(effect.topics)].sort()
  return [effect.kind === 'operation' ? 0n : 1n, topics]
}

function decodeEffect(raw: unknown): ExecutionEffect {
  if (!Array.isArray(raw) || raw.length !== 2) return invalid()
  const kind = raw[0] === 0n ? 'operation' : raw[0] === 1n ? 'history' : invalid()
  return { kind, topics: assertSortedTopics(raw[1]) }
}

function encodeReceipt(opId: string, receipt: ExecutionReceipt): CborValue {
  if ((receipt.outcome !== 'accepted' && receipt.outcome !== 'rejected') ||
      (receipt.code !== null && typeof receipt.code !== 'string') ||
      receipt.stamp.opId !== opId || !isSigningPublicKeyHex(receipt.stamp.author) || !HEX.test(receipt.logId) || !HEX.test(receipt.requestKey) ||
      !Number.isSafeInteger(receipt.stamp.generation) || receipt.stamp.generation < 0 ||
      !DECIMAL.test(receipt.stamp.authorTimestampMs) || receipt.stamp.authorTimestampMs.length > 20) return invalid()
  const ts = BigInt(receipt.stamp.authorTimestampMs)
  if (ts > MAX_INT64) return invalid()
  const topics = assertSortedTopics(receipt.topics)
  return [
    receipt.outcome === 'accepted' ? 0n : 1n,
    receipt.code,
    BigInt(receipt.stamp.generation),
    hexToBytes(receipt.stamp.author),
    ts,
    [...topics],
    hexToBytes(receipt.logId),
    receipt.operationId,
    hexToBytes(receipt.requestKey),
  ]
}

function decodeReceipt(opId: string, raw: unknown): ExecutionReceipt {
  if (!Array.isArray(raw) || raw.length !== 9) return invalid()
  const outcome = raw[0] === 0n ? 'accepted' : raw[0] === 1n ? 'rejected' : invalid()
  const code = raw[1] === null ? null : typeof raw[1] === 'string' ? raw[1] : invalid()
  const generation = assertNonNegSafeInt(raw[2])
  const author = assertSigningKey(raw[3])
  const authorTimestampMs = assertBigIntTimestamp(raw[4])
  const topics = assertSortedTopics(raw[5])
  const logId = assertBytes32(raw[6])
  if (typeof raw[7] !== 'string') return invalid()
  return {
    outcome,
    code,
    stamp: { generation, opId, author, authorTimestampMs },
    topics,
    logId,
    operationId: raw[7],
    requestKey: assertBytes32(raw[8]),
  }
}

function encodeOpsBucket(entries: ReadonlyMap<string, OpExecutionEntry>): Uint8Array {
  const keys = [...entries.keys()].sort()
  const list: CborValue[] = keys.map(opId => {
    const entry = entries.get(opId)!
    return [
      hexToBytes(assertHex32(opId)),
      entry.receipt === undefined ? null : encodeReceipt(opId, entry.receipt),
      entry.effect === undefined ? null : encodeEffect(entry.effect),
    ]
  })
  return encodeCanonicalCbor([OPS_BUCKET_TAG, list])
}

function decodeOpsBucket(bytes: Uint8Array): Map<string, OpExecutionEntry> {
  const raw = assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
  if (!Array.isArray(raw) || raw.length !== 2 || raw[0] !== OPS_BUCKET_TAG || !Array.isArray(raw[1])) return invalid()
  const out = new Map<string, OpExecutionEntry>()
  let prev = ''
  for (const item of raw[1]) {
    if (!Array.isArray(item) || item.length !== 3) return invalid()
    const opId = assertBytes32(item[0])
    if (prev.length > 0 && prev >= opId) return invalid()
    prev = opId
    const receipt = item[1] === null ? undefined : decodeReceipt(opId, item[1])
    const effect = item[2] === null ? undefined : decodeEffect(item[2])
    out.set(opId, {
      ...(receipt === undefined ? {} : { receipt }),
      ...(effect === undefined ? {} : { effect }),
    })
  }
  return out
}

/** Keep persisted and live request bindings equally complete, including worker projections. */
function completeHandleEntry(
  opId: string | undefined,
  payload: string | undefined,
  effect: ExecutionEffect | undefined,
): HandleExecutionEntry {
  if (opId === undefined) {
    if (payload !== undefined || effect === undefined) return invalid()
    return { effect }
  }
  if (payload === undefined) return invalid()
  return { opId: assertHex32(opId), payload: assertHex32(payload), ...(effect === undefined ? {} : { effect }) }
}

function encodeHandlesBucket(entries: ReadonlyMap<string, HandleExecutionEntry>): Uint8Array {
  const keys = [...entries.keys()].sort()
  const list: CborValue[] = keys.map(handle => {
    const value = entries.get(handle)!
    const entry = completeHandleEntry(value.opId, value.payload, value.effect)
    return [
      hexToBytes(assertHex32(handle)),
      entry.opId === undefined ? null : hexToBytes(assertHex32(entry.opId)),
      entry.effect === undefined ? null : encodeEffect(entry.effect),
      entry.payload === undefined ? null : hexToBytes(assertHex32(entry.payload)),
    ]
  })
  return encodeCanonicalCbor([HANDLES_BUCKET_TAG, list])
}

function decodeHandlesBucket(bytes: Uint8Array): Map<string, HandleExecutionEntry> {
  const raw = assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
  if (!Array.isArray(raw) || raw.length !== 2 || raw[0] !== HANDLES_BUCKET_TAG || !Array.isArray(raw[1])) return invalid()
  const out = new Map<string, HandleExecutionEntry>()
  let prev = ''
  for (const item of raw[1]) {
    if (!Array.isArray(item) || item.length !== 4) return invalid()
    const handle = assertBytes32(item[0])
    if (prev.length > 0 && prev >= handle) return invalid()
    prev = handle
    const opId = item[1] === null ? undefined : assertBytes32(item[1])
    const effect = item[2] === null ? undefined : decodeEffect(item[2])
    const payload = item[3] === null ? undefined : assertBytes32(item[3])
    out.set(handle, completeHandleEntry(opId, payload, effect))
  }
  return out
}

function encodeBucketRoot(tag: string, hashes: readonly (string | null)[]): { readonly bytes: Uint8Array; readonly links: readonly string[] } {
  const pairs: CborValue[] = []
  const links: string[] = []
  for (let b = 0; b < BUCKETS; b++) {
    const hash = hashes[b]
    if (hash === null || hash === undefined) continue
    pairs.push([BigInt(b), hexToBytes(hash)])
    links.push(hash)
  }
  const sortedLinks = [...new Set(links)].sort()
  return { bytes: encodeCanonicalCbor([tag, pairs]), links: sortedLinks }
}

function decodeBucketRoot(tag: string, bytes: Uint8Array, nodeLinks: readonly string[]): (string | null)[] {
  const raw = assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
  if (!Array.isArray(raw) || raw.length !== 2 || raw[0] !== tag || !Array.isArray(raw[1])) return invalid()
  const hashes = new Array<string | null>(BUCKETS).fill(null)
  const expected: string[] = []
  let prev = -1
  for (const item of raw[1]) {
    if (!Array.isArray(item) || item.length !== 2) return invalid()
    const index = assertNonNegSafeInt(item[0])
    if (index >= BUCKETS || index <= prev) return invalid()
    prev = index
    const hash = assertBytes32(item[1])
    hashes[index] = hash
    expected.push(hash)
  }
  const sortedLinks = [...new Set(expected)].sort()
  if (nodeLinks.length !== sortedLinks.length || nodeLinks.some((l, i) => l !== sortedLinks[i])) return invalid()
  return hashes
}

function encodeDescriptor(desc: ExecutionPartitionDescriptor): { readonly bytes: Uint8Array; readonly links: readonly string[] } {
  const opsHash = desc.opsRoot === null ? null : parseCasRef(desc.opsRoot)
  const handlesHash = desc.handlesRoot === null ? null : parseCasRef(desc.handlesRoot)
  const topicPairs: CborValue[] = Object.keys(desc.topicHeads).sort().map(t => [t, hexToBytes(assertHex32(desc.topicHeads[t]))])
  const authorPairs: CborValue[] = Object.keys(desc.authorHeads).sort().map(author => {
    const s = desc.authorHeads[author]!
    if (s.author !== author || !isSigningPublicKeyHex(author) || !HEX.test(s.opId) ||
        !Number.isSafeInteger(s.generation) || s.generation < 0 || !DECIMAL.test(s.authorTimestampMs)) return invalid()
    const ts = BigInt(s.authorTimestampMs)
    if (ts > MAX_INT64) return invalid()
    return [hexToBytes(author), [BigInt(s.generation), hexToBytes(s.opId), ts]]
  })
  const epochPairs: CborValue[] = Object.keys(desc.epochCounts).sort().map(k => [k, BigInt(assertNonNegSafeInt(desc.epochCounts[k]))])
  const links = [...new Set([opsHash, handlesHash].filter((h): h is string => h !== null))].sort()
  const bytes = encodeCanonicalCbor([
    EXEC_TAG,
    opsHash === null ? null : hexToBytes(opsHash),
    handlesHash === null ? null : hexToBytes(handlesHash),
    topicPairs,
    authorPairs,
    epochPairs,
  ])
  return { bytes, links }
}

function decodeDescriptor(bytes: Uint8Array, nodeLinks: readonly string[]): ExecutionPartitionDescriptor {
  const raw = assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
  if (!Array.isArray(raw) || raw.length !== 6 || raw[0] !== EXEC_TAG) return invalid()
  const opsHash = raw[1] === null ? null : assertBytes32(raw[1])
  const handlesHash = raw[2] === null ? null : assertBytes32(raw[2])
  const expectedLinks = [...new Set([opsHash, handlesHash].filter((h): h is string => h !== null))].sort()
  if (nodeLinks.length !== expectedLinks.length || nodeLinks.some((l, i) => l !== expectedLinks[i])) return invalid()
  if (!Array.isArray(raw[3]) || !Array.isArray(raw[4]) || !Array.isArray(raw[5])) return invalid()
  const topicHeads: Record<string, string> = {}
  let prevTopic = ''
  for (const item of raw[3]) {
    if (!Array.isArray(item) || item.length !== 2 || typeof item[0] !== 'string') return invalid()
    if (prevTopic.length > 0 && prevTopic >= item[0]) return invalid()
    prevTopic = item[0]
    topicHeads[item[0]] = assertBytes32(item[1])
  }
  const authorHeads: Record<string, ExecutionStamp> = {}
  let prevAuthor = ''
  for (const item of raw[4]) {
    if (!Array.isArray(item) || item.length !== 2 || !Array.isArray(item[1]) || item[1].length !== 3) return invalid()
    const author = assertSigningKey(item[0])
    if (prevAuthor.length > 0 && prevAuthor >= author) return invalid()
    prevAuthor = author
    authorHeads[author] = {
      generation: assertNonNegSafeInt(item[1][0]),
      opId: assertBytes32(item[1][1]),
      author,
      authorTimestampMs: assertBigIntTimestamp(item[1][2]),
    }
  }
  const epochCounts: Record<string, number> = {}
  let prevEpoch = ''
  for (const item of raw[5]) {
    if (!Array.isArray(item) || item.length !== 2 || typeof item[0] !== 'string') return invalid()
    if (prevEpoch.length > 0 && prevEpoch >= item[0]) return invalid()
    prevEpoch = item[0]
    epochCounts[item[0]] = assertNonNegSafeInt(item[1])
  }
  return {
    opsRoot: opsHash === null ? null : casRef(opsHash),
    handlesRoot: handlesHash === null ? null : casRef(handlesHash),
    topicHeads,
    authorHeads,
    epochCounts,
  }
}

// Per-CAS WeakMap caches: automatically garbage-collected when the CAS closes; never process-global.
interface PerCasCache {
  readonly descriptors: Map<string, ExecutionPartitionDescriptor>
  readonly bucketRoots: Map<string, readonly (string | null)[]>
  readonly opsBuckets: Map<string, ReadonlyMap<string, OpExecutionEntry>>
  readonly handlesBuckets: Map<string, ReadonlyMap<string, HandleExecutionEntry>>
}
const casCaches = new WeakMap<ContentAddressedStore, PerCasCache>()
const MAX_CACHE = 1024

function cacheFor(cas: ContentAddressedStore): PerCasCache {
  let c = casCaches.get(cas)
  if (c === undefined) {
    c = { descriptors: new Map(), bucketRoots: new Map(), opsBuckets: new Map(), handlesBuckets: new Map() }
    casCaches.set(cas, c)
  }
  return c
}

function lruSet<V>(map: Map<string, V>, key: string, value: V): void {
  map.delete(key)
  map.set(key, value)
  if (map.size > MAX_CACHE) map.delete(map.keys().next().value!)
}

function readNodeSync(cas: ContentAddressedStore, hash: string, partition: CasPartition | 'any') {
  const node = cas.getSync(hash, partition)
  if (node === null) throw new ExecutionMissingDependencyError(hash, partition)
  return node
}

export function readExecutionPartitionSync(
  cas: ContentAddressedStore,
  ref: string,
  partition: CasPartition | 'any' = 'any',
): ExecutionPartitionDescriptor {
  const hash = parseCasRef(ref)
  const node = readNodeSync(cas, hash, partition)
  const cache = cacheFor(cas).descriptors
  const hit = cache.get(hash)
  if (hit !== undefined) return hit
  const decoded = decodeDescriptor(node.bytes, node.links)
  lruSet(cache, hash, decoded)
  return decoded
}

function readBucketRootSync(
  cas: ContentAddressedStore,
  ref: string,
  tag: string,
  partition: CasPartition | 'any',
): readonly (string | null)[] {
  const hash = parseCasRef(ref)
  const node = readNodeSync(cas, hash, partition)
  const cache = cacheFor(cas).bucketRoots
  const key = `${tag}:${hash}`
  const hit = cache.get(key)
  if (hit !== undefined) return hit
  const decoded = decodeBucketRoot(tag, node.bytes, node.links)
  lruSet(cache, key, decoded)
  return decoded
}

function readOpsBucketSync(
  cas: ContentAddressedStore,
  hash: string,
  partition: CasPartition | 'any',
): ReadonlyMap<string, OpExecutionEntry> {
  const node = readNodeSync(cas, hash, partition)
  const cache = cacheFor(cas).opsBuckets
  const hit = cache.get(hash)
  if (hit !== undefined) return hit
  const decoded = decodeOpsBucket(node.bytes)
  lruSet(cache, hash, decoded)
  return decoded
}

function readHandlesBucketSync(
  cas: ContentAddressedStore,
  hash: string,
  partition: CasPartition | 'any',
): ReadonlyMap<string, HandleExecutionEntry> {
  const node = readNodeSync(cas, hash, partition)
  const cache = cacheFor(cas).handlesBuckets
  const hit = cache.get(hash)
  if (hit !== undefined) return hit
  const decoded = decodeHandlesBucket(node.bytes)
  lruSet(cache, hash, decoded)
  return decoded
}

export interface ExecutionMark {
  readonly opsUndo: number
  readonly handlesUndo: number
  readonly topicUndo: number
  readonly authorUndo: number
  readonly epochUndo: number
}

/**
 * In-memory live execution partition over lazy 256-bucket CAS bases.
 * - Zero CAS writes, CBOR encodes, or SHA-256 calls during op replay.
 * - O(1) synchronous reads for topicHeads, authorHeads, epochCounts, and recent ops/handles.
 * - At most 1 single CAS bucket read on cold historical op/handle lookup.
 * - O(changed) mark/rewind for rejected or suspended ops.
 * - Commits ONLY dirty buckets once per batch / snapshot / checkpoint.
 */
export class LiveExecutionPartition {
  readonly #cas: ContentAddressedStore
  readonly #readPartition: CasPartition | 'any'
  readonly #opsBaseHashes: readonly (string | null)[]
  readonly #handlesBaseHashes: readonly (string | null)[]
  readonly #opsBase: (ReadonlyMap<string, OpExecutionEntry> | null)[]
  readonly #handlesBase: (ReadonlyMap<string, HandleExecutionEntry> | null)[]
  readonly #liveOps = new Map<string, OpExecutionEntry>()
  readonly #liveOpsByBucket: Set<string>[] = Array.from({ length: BUCKETS }, () => new Set<string>())
  readonly #liveHandles = new Map<string, HandleExecutionEntry>()
  readonly #liveHandlesByBucket: Set<string>[] = Array.from({ length: BUCKETS }, () => new Set<string>())
  readonly #topicHeads = new Map<string, string>()
  readonly #authorHeads = new Map<string, ExecutionStamp>()
  readonly #epochCounts = new Map<string, number>()

  readonly #opsUndo: { readonly key: string; readonly prev: OpExecutionEntry | undefined }[] = []
  readonly #handlesUndo: { readonly key: string; readonly prev: HandleExecutionEntry | undefined }[] = []
  readonly #topicUndo: { readonly key: string; readonly prev: string | undefined }[] = []
  readonly #authorUndo: { readonly key: string; readonly prev: ExecutionStamp | undefined }[] = []
  readonly #epochUndo: { readonly key: string; readonly prev: number | undefined }[] = []

  readonly #dirtyOps = new Set<number>()
  readonly #dirtyHandles = new Set<number>()
  #opsHashes: (string | null)[]
  #handlesHashes: (string | null)[]
  #durableOps: (string | null)[]
  #durableHandles: (string | null)[]
  #opsRootHash: string | null
  #handlesRootHash: string | null
  #cachedRootRef: string | null
  #registersDirty = false
  /** Root of the last stage (or of the load): its content is base plus live entries at that time. */
  #stagedRoot: string | null
  /** Keys set or rewound since `#stagedRoot` (what `portable()` lists). */
  #touchedOps = new Set<string>()
  #touchedHandles = new Set<string>()
  #touchedTopics = new Set<string>()
  #touchedAuthors = new Set<string>()
  /** Undo lengths at the last stage; a rewind below them leaves `#stagedRoot` describing a later state. */
  #stageMark: ExecutionMark = { opsUndo: 0, handlesUndo: 0, topicUndo: 0, authorUndo: 0, epochUndo: 0 }
  #stageStale = false

  private constructor(
    cas: ContentAddressedStore,
    readPartition: CasPartition | 'any',
    opsBaseHashes: readonly (string | null)[],
    handlesBaseHashes: readonly (string | null)[],
    opsBase: (ReadonlyMap<string, OpExecutionEntry> | null)[],
    handlesBase: (ReadonlyMap<string, HandleExecutionEntry> | null)[],
    opsRootHash: string | null,
    handlesRootHash: string | null,
    rootRef: string | null,
    topicHeads: Readonly<Record<string, string>>,
    authorHeads: Readonly<Record<string, ExecutionStamp>>,
    epochCounts: Readonly<Record<string, number>>,
  ) {
    this.#cas = cas
    this.#readPartition = readPartition
    this.#opsBaseHashes = opsBaseHashes
    this.#handlesBaseHashes = handlesBaseHashes
    this.#opsBase = opsBase
    this.#handlesBase = handlesBase
    this.#opsHashes = opsBaseHashes.slice()
    this.#handlesHashes = handlesBaseHashes.slice()
    this.#durableOps = opsBaseHashes.slice()
    this.#durableHandles = handlesBaseHashes.slice()
    this.#opsRootHash = opsRootHash
    this.#handlesRootHash = handlesRootHash
    this.#cachedRootRef = rootRef
    this.#stagedRoot = rootRef
    for (const [k, v] of Object.entries(topicHeads)) this.#topicHeads.set(k, v)
    for (const [k, v] of Object.entries(authorHeads)) this.#authorHeads.set(k, v)
    for (const [k, v] of Object.entries(epochCounts)) this.#epochCounts.set(k, v)
  }

  static empty(cas: ContentAddressedStore, partitionId: string): LiveExecutionPartition {
    const emptyHashes = new Array<string | null>(BUCKETS).fill(null)
    const emptyBase = new Array<null>(BUCKETS).fill(null)
    return new LiveExecutionPartition(cas, readPartitionOf(partitionId), emptyHashes, emptyHashes, emptyBase.slice(), emptyBase.slice(), null, null, null, {}, {}, {})
  }

  static loadSync(cas: ContentAddressedStore, rootRef: string, partitionId: string): LiveExecutionPartition {
    const rp = readPartitionOf(partitionId)
    const desc = readExecutionPartitionSync(cas, rootRef, rp)
    const opsBaseHashes = desc.opsRoot === null ? new Array<string | null>(BUCKETS).fill(null) : readBucketRootSync(cas, desc.opsRoot, OPS_ROOT_TAG, rp)
    const handlesBaseHashes = desc.handlesRoot === null ? new Array<string | null>(BUCKETS).fill(null) : readBucketRootSync(cas, desc.handlesRoot, HANDLES_ROOT_TAG, rp)
    return new LiveExecutionPartition(
      cas, rp, opsBaseHashes, handlesBaseHashes,
      new Array<ReadonlyMap<string, OpExecutionEntry> | null>(BUCKETS).fill(null),
      new Array<ReadonlyMap<string, HandleExecutionEntry> | null>(BUCKETS).fill(null),
      desc.opsRoot === null ? null : parseCasRef(desc.opsRoot),
      desc.handlesRoot === null ? null : parseCasRef(desc.handlesRoot),
      rootRef,
      desc.topicHeads, desc.authorHeads, desc.epochCounts,
    )
  }

  static async load(cas: ContentAddressedStore, rootRef: string, partitionId: string): Promise<LiveExecutionPartition> {
    return hydrateExecutionRead(cas, () => LiveExecutionPartition.loadSync(cas, rootRef, partitionId))
  }

  clone(): LiveExecutionPartition {
    const out = new LiveExecutionPartition(
      this.#cas, this.#readPartition,
      this.#opsBaseHashes, this.#handlesBaseHashes,
      this.#opsBase, this.#handlesBase,
      this.#opsRootHash, this.#handlesRootHash,
      this.#cachedRootRef,
      Object.fromEntries(this.#topicHeads),
      Object.fromEntries(this.#authorHeads),
      Object.fromEntries(this.#epochCounts),
    )
    out.#opsHashes = this.#opsHashes.slice()
    out.#handlesHashes = this.#handlesHashes.slice()
    out.#durableOps = this.#durableOps.slice()
    out.#durableHandles = this.#durableHandles.slice()
    out.#registersDirty = this.#registersDirty
    for (const [k, v] of this.#liveOps) { out.#liveOps.set(k, v); out.#liveOpsByBucket[bucketOf(k)]!.add(k) }
    for (const [k, v] of this.#liveHandles) { out.#liveHandles.set(k, v); out.#liveHandlesByBucket[bucketOf(k)]!.add(k) }
    for (const b of this.#dirtyOps) out.#dirtyOps.add(b)
    for (const b of this.#dirtyHandles) out.#dirtyHandles.add(b)
    out.#stagedRoot = this.#stagedRoot
    out.#touchedOps = new Set(this.#touchedOps)
    out.#touchedHandles = new Set(this.#touchedHandles)
    out.#touchedTopics = new Set(this.#touchedTopics)
    out.#touchedAuthors = new Set(this.#touchedAuthors)
    // The clone's undo log starts empty: it cannot rewind below its own start.
    out.#stageStale = this.#stageStale
    return out
  }

  mark(): ExecutionMark {
    return {
      opsUndo: this.#opsUndo.length,
      handlesUndo: this.#handlesUndo.length,
      topicUndo: this.#topicUndo.length,
      authorUndo: this.#authorUndo.length,
      epochUndo: this.#epochUndo.length,
    }
  }

  rewind(m: ExecutionMark): void {
    const s = this.#stageMark
    if (m.opsUndo < s.opsUndo || m.handlesUndo < s.handlesUndo || m.topicUndo < s.topicUndo || m.authorUndo < s.authorUndo) this.#stageStale = true
    for (let i = m.opsUndo; i < this.#opsUndo.length; i++) this.#touchedOps.add(this.#opsUndo[i]!.key)
    for (let i = m.handlesUndo; i < this.#handlesUndo.length; i++) this.#touchedHandles.add(this.#handlesUndo[i]!.key)
    for (let i = m.topicUndo; i < this.#topicUndo.length; i++) this.#touchedTopics.add(this.#topicUndo[i]!.key)
    for (let i = m.authorUndo; i < this.#authorUndo.length; i++) this.#touchedAuthors.add(this.#authorUndo[i]!.key)
    while (this.#opsUndo.length > m.opsUndo) {
      const { key, prev } = this.#opsUndo.pop()!
      const b = bucketOf(key)
      if (prev === undefined) { this.#liveOps.delete(key); this.#liveOpsByBucket[b]!.delete(key) }
      else this.#liveOps.set(key, prev)
      this.#dirtyOps.add(b)
      this.#cachedRootRef = null
    }
    while (this.#handlesUndo.length > m.handlesUndo) {
      const { key, prev } = this.#handlesUndo.pop()!
      const b = bucketOf(key)
      if (prev === undefined) { this.#liveHandles.delete(key); this.#liveHandlesByBucket[b]!.delete(key) }
      else this.#liveHandles.set(key, prev)
      this.#dirtyHandles.add(b)
      this.#cachedRootRef = null
    }
    while (this.#topicUndo.length > m.topicUndo) {
      const { key, prev } = this.#topicUndo.pop()!
      if (prev === undefined) this.#topicHeads.delete(key)
      else this.#topicHeads.set(key, prev)
      this.#registersDirty = true
      this.#cachedRootRef = null
    }
    while (this.#authorUndo.length > m.authorUndo) {
      const { key, prev } = this.#authorUndo.pop()!
      if (prev === undefined) this.#authorHeads.delete(key)
      else this.#authorHeads.set(key, prev)
      this.#registersDirty = true
      this.#cachedRootRef = null
    }
    while (this.#epochUndo.length > m.epochUndo) {
      const { key, prev } = this.#epochUndo.pop()!
      if (prev === undefined) this.#epochCounts.delete(key)
      else this.#epochCounts.set(key, prev)
      this.#registersDirty = true
      this.#cachedRootRef = null
    }
  }

  get isEmpty(): boolean {
    return this.#opsRootHash === null && this.#handlesRootHash === null &&
      this.#liveOps.size === 0 && this.#liveHandles.size === 0 &&
      this.#topicHeads.size === 0 && this.#authorHeads.size === 0 && this.#epochCounts.size === 0
  }

  topicHead(topic: string): string | null { return this.#topicHeads.get(topic) ?? null }
  authorHead(author: string): ExecutionStamp | null { return this.#authorHeads.get(author) ?? null }
  epochCount(key: string): number { return this.#epochCounts.get(key) ?? 0 }

  #baseOpsBucketSync(b: number): ReadonlyMap<string, OpExecutionEntry> | null {
    const hash = this.#opsBaseHashes[b]
    if (hash === null || hash === undefined) return null
    let bucket = this.#opsBase[b]
    if (bucket === null || bucket === undefined) {
      bucket = readOpsBucketSync(this.#cas, hash, this.#readPartition)
      this.#opsBase[b] = bucket
    }
    return bucket
  }

  #baseHandlesBucketSync(b: number): ReadonlyMap<string, HandleExecutionEntry> | null {
    const hash = this.#handlesBaseHashes[b]
    if (hash === null || hash === undefined) return null
    let bucket = this.#handlesBase[b]
    if (bucket === null || bucket === undefined) {
      bucket = readHandlesBucketSync(this.#cas, hash, this.#readPartition)
      this.#handlesBase[b] = bucket
    }
    return bucket
  }

  opEntrySync(opId: string): OpExecutionEntry | undefined {
    const live = this.#liveOps.get(opId)
    if (live !== undefined) return live
    return this.#baseOpsBucketSync(bucketOf(opId))?.get(opId)
  }

  handleEntrySync(handle: string): HandleExecutionEntry | undefined {
    const live = this.#liveHandles.get(handle)
    if (live !== undefined) return live
    return this.#baseHandlesBucketSync(bucketOf(handle))?.get(handle)
  }

  ensureOp(opId: string): Promise<OpExecutionEntry | undefined> {
    return hydrateExecutionRead(this.#cas, () => this.opEntrySync(opId))
  }

  ensureHandle(handle: string): Promise<HandleExecutionEntry | undefined> {
    return hydrateExecutionRead(this.#cas, () => this.handleEntrySync(handle))
  }

  setOp(opId: string, entry: OpExecutionEntry): void {
    const prev = this.#liveOps.get(opId)
    this.#opsUndo.push({ key: opId, prev })
    this.#liveOps.set(opId, entry)
    this.#touchedOps.add(opId)
    const b = bucketOf(opId)
    this.#liveOpsByBucket[b]!.add(opId)
    this.#dirtyOps.add(b)
    this.#cachedRootRef = null
  }

  setHandle(handle: string, entry: HandleExecutionEntry): void {
    const complete = completeHandleEntry(entry.opId, entry.payload, entry.effect)
    const prev = this.#liveHandles.get(handle)
    this.#handlesUndo.push({ key: handle, prev })
    this.#liveHandles.set(handle, complete)
    this.#touchedHandles.add(handle)
    const b = bucketOf(handle)
    this.#liveHandlesByBucket[b]!.add(handle)
    this.#dirtyHandles.add(b)
    this.#cachedRootRef = null
  }

  setTopicHead(topic: string, opId: string): void {
    this.#topicUndo.push({ key: topic, prev: this.#topicHeads.get(topic) })
    this.#topicHeads.set(topic, opId)
    this.#touchedTopics.add(topic)
    this.#registersDirty = true
    this.#cachedRootRef = null
  }

  setAuthorHead(author: string, stamp: ExecutionStamp): void {
    this.#authorUndo.push({ key: author, prev: this.#authorHeads.get(author) })
    this.#authorHeads.set(author, stamp)
    this.#touchedAuthors.add(author)
    this.#registersDirty = true
    this.#cachedRootRef = null
  }

  setEpochCount(key: string, count: number): void {
    this.#epochUndo.push({ key, prev: this.#epochCounts.get(key) })
    this.#epochCounts.set(key, count)
    this.#registersDirty = true
    this.#cachedRootRef = null
  }

  #mergedOpsBucketSync(b: number): Map<string, OpExecutionEntry> {
    const merged = new Map<string, OpExecutionEntry>(this.#baseOpsBucketSync(b) ?? undefined)
    for (const key of this.#liveOpsByBucket[b]!) merged.set(key, this.#liveOps.get(key)!)
    return merged
  }

  #mergedHandlesBucketSync(b: number): Map<string, HandleExecutionEntry> {
    const merged = new Map<string, HandleExecutionEntry>(this.#baseHandlesBucketSync(b) ?? undefined)
    for (const key of this.#liveHandlesByBucket[b]!) merged.set(key, this.#liveHandles.get(key)!)
    return merged
  }

  /** Stage only changed buckets + roots + descriptor into CAS (sync, inside replay batch). */
  stageSync(cas: ContentAddressedStore, writePartition: CasPartition): string {
    if (this.#cachedRootRef !== null && this.#dirtyOps.size === 0 && this.#dirtyHandles.size === 0 && !this.#registersDirty) {
      return this.#staged(this.#cachedRootRef)
    }
    const opsDirty = this.#dirtyOps.size > 0
    for (const b of this.#dirtyOps) {
      const merged = this.#mergedOpsBucketSync(b)
      if (merged.size === 0) { this.#opsHashes[b] = null; continue }
      const bytes = encodeOpsBucket(merged)
      const hash = cas.putSync(bytes, [], writePartition)
      this.#opsHashes[b] = hash
      lruSet(cacheFor(cas).opsBuckets, hash, merged)
    }
    this.#dirtyOps.clear()
    if (opsDirty) {
      const hasAny = this.#opsHashes.some(h => h !== null)
      if (!hasAny) {
        this.#opsRootHash = null
      } else {
        const { bytes, links } = encodeBucketRoot(OPS_ROOT_TAG, this.#opsHashes)
        this.#opsRootHash = cas.putSync(bytes, links, writePartition)
        lruSet(cacheFor(cas).bucketRoots, `${OPS_ROOT_TAG}:${this.#opsRootHash}`, this.#opsHashes.slice())
      }
    }

    const handlesDirty = this.#dirtyHandles.size > 0
    for (const b of this.#dirtyHandles) {
      const merged = this.#mergedHandlesBucketSync(b)
      if (merged.size === 0) { this.#handlesHashes[b] = null; continue }
      const bytes = encodeHandlesBucket(merged)
      const hash = cas.putSync(bytes, [], writePartition)
      this.#handlesHashes[b] = hash
      lruSet(cacheFor(cas).handlesBuckets, hash, merged)
    }
    this.#dirtyHandles.clear()
    if (handlesDirty) {
      const hasAny = this.#handlesHashes.some(h => h !== null)
      if (!hasAny) {
        this.#handlesRootHash = null
      } else {
        const { bytes, links } = encodeBucketRoot(HANDLES_ROOT_TAG, this.#handlesHashes)
        this.#handlesRootHash = cas.putSync(bytes, links, writePartition)
        lruSet(cacheFor(cas).bucketRoots, `${HANDLES_ROOT_TAG}:${this.#handlesRootHash}`, this.#handlesHashes.slice())
      }
    }

    const desc: ExecutionPartitionDescriptor = {
      opsRoot: this.#opsRootHash === null ? null : casRef(this.#opsRootHash),
      handlesRoot: this.#handlesRootHash === null ? null : casRef(this.#handlesRootHash),
      topicHeads: Object.fromEntries(this.#topicHeads),
      authorHeads: Object.fromEntries(this.#authorHeads),
      epochCounts: Object.fromEntries(this.#epochCounts),
    }
    const { bytes, links } = encodeDescriptor(desc)
    const hash = cas.putSync(bytes, links, writePartition)
    lruSet(cacheFor(cas).descriptors, hash, desc)
    this.#registersDirty = false
    this.#cachedRootRef = casRef(hash)
    return this.#staged(this.#cachedRootRef)
  }

  /** Record `rootRef` as the stage describing the current content. */
  #staged(rootRef: string): string {
    this.#stagedRoot = rootRef
    this.#touchedOps.clear()
    this.#touchedHandles.clear()
    this.#touchedTopics.clear()
    this.#touchedAuthors.clear()
    this.#stageMark = this.mark()
    this.#stageStale = false
    return rootRef
  }

  /**
   * This partition as plain data for a reducer on another thread (`PortableExecutionPartition`):
   * its last stage root plus every entry touched since. When a rewind went below that stage the
   * partition stages itself first (staging is a function of content alone: the kernel's own later
   * stage returns the same root).
   */
  portable(cas: ContentAddressedStore, partitionId: string): PortableExecutionPartition {
    if (this.#stageStale) this.stageSync(cas, writePartitionOf(partitionId))
    const ops: (readonly [string, OpExecutionEntry])[] = []
    for (const key of this.#touchedOps) { const v = this.#liveOps.get(key); if (v !== undefined) ops.push([key, v]) }
    const handles: (readonly [string, HandleExecutionEntry])[] = []
    for (const key of this.#touchedHandles) { const v = this.#liveHandles.get(key); if (v !== undefined) handles.push([key, v]) }
    const topicHeads: (readonly [string, string])[] = []
    for (const key of this.#touchedTopics) { const v = this.#topicHeads.get(key); if (v !== undefined) topicHeads.push([key, v]) }
    const authorHeads: (readonly [string, ExecutionStamp])[] = []
    for (const key of this.#touchedAuthors) { const v = this.#authorHeads.get(key); if (v !== undefined) authorHeads.push([key, v]) }
    return { root: this.#stagedRoot, ops, handles, topicHeads, authorHeads }
  }

  /** Persist every dirty/non-durable bucket, root, and descriptor durably into CAS. */
  async commitDurable(cas: ContentAddressedStore, writePartition: CasPartition): Promise<string> {
    const opsChanged = this.#dirtyOps.size > 0
    for (const b of this.#dirtyOps) {
      const merged = await hydrateExecutionRead(cas, () => this.#mergedOpsBucketSync(b))
      if (merged.size === 0) { this.#opsHashes[b] = null; continue }
      const bytes = encodeOpsBucket(merged)
      const hash = computeCasHash(bytes, [])
      this.#opsHashes[b] = hash
      if (this.#durableOps[b] !== hash) {
        await cas.put(bytes, [], writePartition)
        this.#durableOps[b] = hash
        lruSet(cacheFor(cas).opsBuckets, hash, merged)
      }
    }
    this.#dirtyOps.clear()
    for (let b = 0; b < BUCKETS; b++) {
      const h = this.#opsHashes[b]
      if (h !== null && h !== undefined && this.#durableOps[b] !== h) {
        const merged = await hydrateExecutionRead(cas, () => this.#mergedOpsBucketSync(b))
        await cas.put(encodeOpsBucket(merged), [], writePartition)
        this.#durableOps[b] = h
      }
    }
    if (opsChanged || (this.#opsRootHash !== null && !cas.hasSync(this.#opsRootHash, writePartition))) {
      const hasAny = this.#opsHashes.some(h => h !== null)
      if (!hasAny) {
        this.#opsRootHash = null
      } else {
        const { bytes, links } = encodeBucketRoot(OPS_ROOT_TAG, this.#opsHashes)
        this.#opsRootHash = await cas.put(bytes, links, writePartition)
        lruSet(cacheFor(cas).bucketRoots, `${OPS_ROOT_TAG}:${this.#opsRootHash}`, this.#opsHashes.slice())
      }
    }

    const handlesChanged = this.#dirtyHandles.size > 0
    for (const b of this.#dirtyHandles) {
      const merged = await hydrateExecutionRead(cas, () => this.#mergedHandlesBucketSync(b))
      if (merged.size === 0) { this.#handlesHashes[b] = null; continue }
      const bytes = encodeHandlesBucket(merged)
      const hash = computeCasHash(bytes, [])
      this.#handlesHashes[b] = hash
      if (this.#durableHandles[b] !== hash) {
        await cas.put(bytes, [], writePartition)
        this.#durableHandles[b] = hash
        lruSet(cacheFor(cas).handlesBuckets, hash, merged)
      }
    }
    this.#dirtyHandles.clear()
    for (let b = 0; b < BUCKETS; b++) {
      const h = this.#handlesHashes[b]
      if (h !== null && h !== undefined && this.#durableHandles[b] !== h) {
        const merged = await hydrateExecutionRead(cas, () => this.#mergedHandlesBucketSync(b))
        await cas.put(encodeHandlesBucket(merged), [], writePartition)
        this.#durableHandles[b] = h
      }
    }
    if (handlesChanged || (this.#handlesRootHash !== null && !cas.hasSync(this.#handlesRootHash, writePartition))) {
      const hasAny = this.#handlesHashes.some(h => h !== null)
      if (!hasAny) {
        this.#handlesRootHash = null
      } else {
        const { bytes, links } = encodeBucketRoot(HANDLES_ROOT_TAG, this.#handlesHashes)
        this.#handlesRootHash = await cas.put(bytes, links, writePartition)
        lruSet(cacheFor(cas).bucketRoots, `${HANDLES_ROOT_TAG}:${this.#handlesRootHash}`, this.#handlesHashes.slice())
      }
    }

    const desc: ExecutionPartitionDescriptor = {
      opsRoot: this.#opsRootHash === null ? null : casRef(this.#opsRootHash),
      handlesRoot: this.#handlesRootHash === null ? null : casRef(this.#handlesRootHash),
      topicHeads: Object.fromEntries(this.#topicHeads),
      authorHeads: Object.fromEntries(this.#authorHeads),
      epochCounts: Object.fromEntries(this.#epochCounts),
    }
    const { bytes, links } = encodeDescriptor(desc)
    const hash = await cas.put(bytes, links, writePartition)
    lruSet(cacheFor(cas).descriptors, hash, desc)
    this.#registersDirty = false
    this.#cachedRootRef = casRef(hash)
    return this.#staged(this.#cachedRootRef)
  }
}

/** Root-only visible view. Empty partitions require no CAS allocation or loading. */
export function executionView(state: ExecutionState, partition: string, privateLog: boolean): ExecutionStateView {
  const ids = privateLog && partition !== 'public' ? ['public', partition] : ['public']
  return { partitions: ids.flatMap(id => state[id] === undefined ? [] : [{ id, root: state[id] }]) }
}

/** Live in-memory view used during materialization (zero CAS reads for heads & live entries). */
export function liveExecutionView(
  partitions: ReadonlyMap<string, LiveExecutionPartition>,
  partition: string,
  privateLog: boolean,
): ExecutionStateView {
  const ids = privateLog && partition !== 'public' ? ['public', partition] : ['public']
  const out: ExecutionViewPartition[] = []
  for (const id of ids) {
    const live = partitions.get(id)
    if (live !== undefined && !live.isEmpty) out.push({ id, live })
  }
  return { partitions: out }
}

export function allExecutionView(state: ExecutionState): ExecutionStateView {
  return { partitions: Object.keys(state).sort().map(id => ({ id, root: state[id]! })) }
}

function readOpEntryFromPartitionSync(cas: ContentAddressedStore, item: ExecutionViewPartition, opId: string): OpExecutionEntry | undefined {
  if ('live' in item) return item.live.opEntrySync(opId)
  const rp = readPartitionOf(item.id)
  const desc = readExecutionPartitionSync(cas, item.root, rp)
  if (desc.opsRoot === null) return undefined
  const hashes = readBucketRootSync(cas, desc.opsRoot, OPS_ROOT_TAG, rp)
  const bucketHash = hashes[bucketOf(opId)]
  if (bucketHash === null || bucketHash === undefined) return undefined
  return readOpsBucketSync(cas, bucketHash, rp).get(opId)
}

function readHandleEntryFromPartitionSync(cas: ContentAddressedStore, item: ExecutionViewPartition, handle: string): HandleExecutionEntry | undefined {
  if ('live' in item) return item.live.handleEntrySync(handle)
  const rp = readPartitionOf(item.id)
  const desc = readExecutionPartitionSync(cas, item.root, rp)
  if (desc.handlesRoot === null) return undefined
  const hashes = readBucketRootSync(cas, desc.handlesRoot, HANDLES_ROOT_TAG, rp)
  const bucketHash = hashes[bucketOf(handle)]
  if (bucketHash === null || bucketHash === undefined) return undefined
  return readHandlesBucketSync(cas, bucketHash, rp).get(handle)
}

export function executionOpEntry(cas: ContentAddressedStore, view: ExecutionStateView | null, opId: string): OpExecutionEntry | undefined {
  const partitions = view?.partitions ?? []
  for (let i = partitions.length - 1; i >= 0; i--) {
    const found = readOpEntryFromPartitionSync(cas, partitions[i]!, opId)
    if (found !== undefined) return found
  }
  return undefined
}

export function executionHandleEntry(cas: ContentAddressedStore, view: ExecutionStateView | null, handle: string): HandleExecutionEntry | undefined {
  const partitions = view?.partitions ?? []
  for (let i = partitions.length - 1; i >= 0; i--) {
    const found = readHandleEntryFromPartitionSync(cas, partitions[i]!, handle)
    if (found !== undefined) return found
  }
  return undefined
}

/** Hydrate just the CAS bucket/descriptor a synchronous execution-state read requests (no bucket-tree prefetch). */
export async function hydrateExecutionRead<T>(cas: ContentAddressedStore, read: () => T): Promise<T> {
  const seen = new Set<string>()
  for (;;) {
    try { return read() } catch (error) {
      if (!(error instanceof ExecutionMissingDependencyError) || seen.has(error.hash) || (await cas.get(error.hash, error.partition)) === null) throw error
      seen.add(error.hash)
    }
  }
}

export function readExecutionReceipt(cas: ContentAddressedStore, view: ExecutionStateView | null, opId: string): Promise<ExecutionReceipt | null> {
  return hydrateExecutionRead(cas, () => executionReceipt(cas, view, opId))
}

export function readExecutionHandle(cas: ContentAddressedStore, view: ExecutionStateView | null, handle: string): Promise<HandleExecutionEntry | undefined> {
  return hydrateExecutionRead(cas, () => executionHandleEntry(cas, view, handle))
}

export function compareExecutionStamps(a: ExecutionStamp, b: ExecutionStamp): number {
  if (a.generation !== b.generation) return a.generation < b.generation ? -1 : 1
  const ta = BigInt(a.authorTimestampMs), tb = BigInt(b.authorTimestampMs)
  return ta < tb ? -1 : ta > tb ? 1 : a.author < b.author ? -1 : a.author > b.author ? 1 : a.opId < b.opId ? -1 : a.opId > b.opId ? 1 : 0
}

export function executionReceipt(cas: ContentAddressedStore, view: ExecutionStateView | null, opId: string): ExecutionReceipt | null {
  return executionOpEntry(cas, view, opId)?.receipt ?? null
}

export function executionTopicHead(cas: ContentAddressedStore, view: ExecutionStateView | null, topic: string): string | null {
  const partitions = view?.partitions ?? []
  for (let i = partitions.length - 1; i >= 0; i--) {
    const item = partitions[i]!
    const head = 'live' in item
      ? item.live.topicHead(topic)
      : readExecutionPartitionSync(cas, item.root, readPartitionOf(item.id)).topicHeads[topic] ?? null
    if (head !== null) return head
  }
  return null
}

/** Compare public and group-local registers without ever mutating a hidden group's state. */
export function executionAuthorHead(cas: ContentAddressedStore, view: ExecutionStateView | null, author: string): ExecutionStamp | null {
  let latest: ExecutionStamp | null = null
  for (const item of view?.partitions ?? []) {
    const head = 'live' in item
      ? item.live.authorHead(author)
      : readExecutionPartitionSync(cas, item.root, readPartitionOf(item.id)).authorHeads[author] ?? null
    if (head === null) continue
    if (latest === null || compareExecutionStamps(head, latest) > 0) latest = head
  }
  return latest
}

/** Canonical application request key shared with effect identities and retry indexes. */
export function executionHandle(logId: string, scope: CommandRequestScope, author: string, operationId: string): string {
  return commandRequestKey({ logId, topic: 'application', scope, author, commandId: operationId })
}

/** Re-signing/repacking a request does not change the application's logical intent. */
export function coreExecutionIntent(core: OperationCore): string {
  return operationRequestIntent(core)
}

export function coreExecutionHandle(core: OperationCore): string {
  return commandRequestKey(operationRequestIdentity(core))
}

export function executionEpochKey(logId: string, group: string, epoch: number): string {
  return `${logId}:${group}:${epoch}`
}

export function executionEpochCount(cas: ContentAddressedStore, state: ExecutionState, partition: string, key: string): number {
  const root = state[partition]
  if (root === undefined) return 0
  return readExecutionPartitionSync(cas, root, readPartitionOf(partition)).epochCounts[key] ?? 0
}

export function executionCovered(cas: ContentAddressedStore, view: ExecutionStateView | null, opId: string): boolean {
  return executionOpEntry(cas, view, opId) !== undefined
}

export function executionOpEffect(cas: ContentAddressedStore, view: ExecutionStateView | null, opId: string): ExecutionEffect | null {
  return executionOpEntry(cas, view, opId)?.effect ?? null
}

export function executionHandleEffect(cas: ContentAddressedStore, view: ExecutionStateView | null, handle: string): ExecutionEffect | null {
  return executionHandleEntry(cas, view, handle)?.effect ?? null
}

/** Write a complete execution partition descriptor (reusing existing bucket roots if supplied). */
export async function putExecutionPartition(
  cas: ContentAddressedStore,
  descriptor: ExecutionPartitionDescriptor,
  partition: CasPartition,
  options: { readonly staged?: boolean } = {},
): Promise<string> {
  const { bytes, links } = encodeDescriptor(descriptor)
  const hash = await cas.put(bytes, links, partition, options)
  lruSet(cacheFor(cas).descriptors, hash, descriptor)
  return casRef(hash)
}

/** Write a bucketed `ops` map into CAS; returns null if empty. */
export async function putExecutionOpsMap(
  cas: ContentAddressedStore,
  entries: ReadonlyMap<string, OpExecutionEntry>,
  partition: CasPartition,
  options: { readonly staged?: boolean } = {},
): Promise<string | null> {
  if (entries.size === 0) return null
  const byBucket = new Map<number, Map<string, OpExecutionEntry>>()
  for (const [opId, entry] of entries) {
    const b = bucketOf(opId)
    let bucket = byBucket.get(b)
    if (bucket === undefined) { bucket = new Map(); byBucket.set(b, bucket) }
    bucket.set(opId, entry)
  }
  const hashes = new Array<string | null>(BUCKETS).fill(null)
  for (const [b, bucket] of byBucket) {
    const hash = await cas.put(encodeOpsBucket(bucket), [], partition, options)
    hashes[b] = hash
    lruSet(cacheFor(cas).opsBuckets, hash, bucket)
  }
  const { bytes, links } = encodeBucketRoot(OPS_ROOT_TAG, hashes)
  const rootHash = await cas.put(bytes, links, partition, options)
  lruSet(cacheFor(cas).bucketRoots, `${OPS_ROOT_TAG}:${rootHash}`, hashes)
  return casRef(rootHash)
}

/** Write a bucketed `handles` map into CAS; returns null if empty. */
export async function putExecutionHandlesMap(
  cas: ContentAddressedStore,
  entries: ReadonlyMap<string, HandleExecutionEntry>,
  partition: CasPartition,
  options: { readonly staged?: boolean } = {},
): Promise<string | null> {
  if (entries.size === 0) return null
  const byBucket = new Map<number, Map<string, HandleExecutionEntry>>()
  for (const [handle, entry] of entries) {
    const b = bucketOf(handle)
    let bucket = byBucket.get(b)
    if (bucket === undefined) { bucket = new Map(); byBucket.set(b, bucket) }
    bucket.set(handle, entry)
  }
  const hashes = new Array<string | null>(BUCKETS).fill(null)
  for (const [b, bucket] of byBucket) {
    const hash = await cas.put(encodeHandlesBucket(bucket), [], partition, options)
    hashes[b] = hash
    lruSet(cacheFor(cas).handlesBuckets, hash, bucket)
  }
  const { bytes, links } = encodeBucketRoot(HANDLES_ROOT_TAG, hashes)
  const rootHash = await cas.put(bytes, links, partition, options)
  lruSet(cacheFor(cas).bucketRoots, `${HANDLES_ROOT_TAG}:${rootHash}`, hashes)
  return casRef(rootHash)
}

/** Apply execution-state changes to a persisted partition (for tests and branch tooling). */
export async function commitExecutionPartition(
  cas: ContentAddressedStore,
  state: ExecutionState,
  id: string,
  changes: ExecutionPartitionChanges,
  options: { readonly staged?: boolean } = {},
): Promise<ExecutionState> {
  const existing = state[id]
  const live = existing === undefined
    ? LiveExecutionPartition.empty(cas, id)
    : await LiveExecutionPartition.load(cas, existing, id)
  if (changes.ops !== undefined) {
    for (const [opId, entry] of Object.entries(changes.ops)) live.setOp(opId, entry)
  }
  if (changes.handles !== undefined) {
    for (const [handle, entry] of Object.entries(changes.handles)) live.setHandle(handle, entry)
  }
  if (changes.topicHeads !== undefined) {
    for (const [topic, opId] of Object.entries(changes.topicHeads)) live.setTopicHead(topic, opId)
  }
  if (changes.authorHeads !== undefined) {
    for (const [author, stamp] of Object.entries(changes.authorHeads)) live.setAuthorHead(author, stamp)
  }
  if (changes.epochCounts !== undefined) {
    for (const [key, count] of Object.entries(changes.epochCounts)) live.setEpochCount(key, count)
  }
  const partition = writePartitionOf(id)
  const nextRoot = options.staged === true
    ? await hydrateExecutionRead(cas, () => live.stageSync(cas, partition))
    : await live.commitDurable(cas, partition)
  return { ...state, [id]: nextRoot }
}

/** Enumerate all `ops` entries for tooling and selective branch projection. */
export async function readAllExecutionOps(
  cas: ContentAddressedStore,
  root: string,
  partition: CasPartition | 'any' = 'any',
): Promise<Map<string, OpExecutionEntry>> {
  const desc = await hydrateExecutionRead(cas, () => readExecutionPartitionSync(cas, root, partition))
  const out = new Map<string, OpExecutionEntry>()
  if (desc.opsRoot === null) return out
  const hashes = await hydrateExecutionRead(cas, () => readBucketRootSync(cas, desc.opsRoot!, OPS_ROOT_TAG, partition))
  for (const hash of hashes) {
    if (hash === null) continue
    const bucket = await hydrateExecutionRead(cas, () => readOpsBucketSync(cas, hash, partition))
    for (const [k, v] of bucket) out.set(k, v)
  }
  return out
}

/** Enumerate all `handles` entries for tooling and selective branch projection. */
export async function readAllExecutionHandles(
  cas: ContentAddressedStore,
  root: string,
  partition: CasPartition | 'any' = 'any',
): Promise<Map<string, HandleExecutionEntry>> {
  const desc = await hydrateExecutionRead(cas, () => readExecutionPartitionSync(cas, root, partition))
  const out = new Map<string, HandleExecutionEntry>()
  if (desc.handlesRoot === null) return out
  const hashes = await hydrateExecutionRead(cas, () => readBucketRootSync(cas, desc.handlesRoot!, HANDLES_ROOT_TAG, partition))
  for (const hash of hashes) {
    if (hash === null) continue
    const bucket = await hydrateExecutionRead(cas, () => readHandlesBucketSync(cas, hash, partition))
    for (const [k, v] of bucket) out.set(k, v)
  }
  return out
}
