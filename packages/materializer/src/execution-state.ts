import { commandRequestKey, operationRequestIdentity, operationRequestIntent, type RequestPartition, isSigningPublicKeyHex, MLDSA65_PUBLIC_KEY_BYTES } from '@chronolog/protocol'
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
  CasMap,
  CasMissingNodeError,
  casRef,
  collectingWriter,
  hydrateCasRead,
  parseCasRef,
  persistCasMapNodes,
  stagedWriter,
  type CasMapPendingNode,
  type CasMapWriter,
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

const EXEC_TAG = 'chronolog-exec/v4'
const HEX = /^[0-9a-f]{64}$/u
const DECIMAL = /^(?:0|[1-9][0-9]*)$/u
const MAX_INT64 = (1n << 63n) - 1n

const readPartitionOf = (id: string): CasPartition | 'any' => id === 'public' ? 'public' : 'any'
const writePartitionOf = (id: string): CasPartition => id === 'public' ? 'public' : 'private'
const invalid = (): never => { throw new Error('EXECUTION_STATE_INVALID') }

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

/** Op id -> receipt/effect (`chronolog-cas-map/v1`, kind `exec-op`). */
const OPS = new CasMap<OpExecutionEntry>({
  kind: 'exec-op',
  encode: (opId, entry) => [
    entry.receipt === undefined ? null : encodeReceipt(opId, entry.receipt),
    entry.effect === undefined ? null : encodeEffect(entry.effect),
  ],
  decode: (opId, item) => {
    if (!Array.isArray(item) || item.length !== 2) return invalid()
    const receipt = item[0] === null ? undefined : decodeReceipt(opId, item[0])
    const effect = item[1] === null ? undefined : decodeEffect(item[1])
    return { ...(receipt === undefined ? {} : { receipt }), ...(effect === undefined ? {} : { effect }) }
  },
})

/** Request handle -> binding/effect (`chronolog-cas-map/v1`, kind `exec-handle`). */
const HANDLES = new CasMap<HandleExecutionEntry>({
  kind: 'exec-handle',
  encode: (_handle, value) => {
    const entry = completeHandleEntry(value.opId, value.payload, value.effect)
    return [
      entry.opId === undefined ? null : hexToBytes(assertHex32(entry.opId)),
      entry.effect === undefined ? null : encodeEffect(entry.effect),
      entry.payload === undefined ? null : hexToBytes(assertHex32(entry.payload)),
    ]
  },
  decode: (_handle, item) => {
    if (!Array.isArray(item) || item.length !== 3) return invalid()
    const opId = item[0] === null ? undefined : assertBytes32(item[0])
    const effect = item[1] === null ? undefined : decodeEffect(item[1])
    const payload = item[2] === null ? undefined : assertBytes32(item[2])
    return completeHandleEntry(opId, payload, effect)
  },
})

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

// Decoded descriptors per CAS (collected with it, never process-global). Map nodes have their own cache in `CasMap`.
const descriptorCaches = new WeakMap<ContentAddressedStore, Map<string, ExecutionPartitionDescriptor>>()
const MAX_CACHE = 1024

function rememberDescriptor(cas: ContentAddressedStore, hash: string, desc: ExecutionPartitionDescriptor): void {
  let cache = descriptorCaches.get(cas)
  if (cache === undefined) { cache = new Map(); descriptorCaches.set(cas, cache) }
  cache.delete(hash)
  cache.set(hash, desc)
  if (cache.size > MAX_CACHE) cache.delete(cache.keys().next().value!)
}

export function readExecutionPartitionSync(
  cas: ContentAddressedStore,
  ref: string,
  partition: CasPartition | 'any' = 'any',
): ExecutionPartitionDescriptor {
  const hash = parseCasRef(ref)
  const cache = descriptorCaches.get(cas)
  if (cache !== undefined) {
    const hit = cache.get(hash)
    if (hit !== undefined && cas.hasLoadedSync(hash, partition)) return hit
  }
  const node = cas.getSync(hash, partition)
  if (node === null) throw new CasMissingNodeError(hash, partition)
  const decoded = decodeDescriptor(node.bytes, node.links)
  rememberDescriptor(cas, hash, decoded)
  return decoded
}

const rootHash = (ref: string | null): string | null => ref === null ? null : parseCasRef(ref)
const rootRef = (hash: string | null): string | null => hash === null ? null : casRef(hash)

export interface ExecutionMark {
  readonly opsUndo: number
  readonly handlesUndo: number
  readonly topicUndo: number
  readonly authorUndo: number
  readonly epochUndo: number
}

/** A map node staged (`putSync`) but not yet known durable. */
type PendingNodes = Map<string, CasMapPendingNode>

/**
 * In-memory live execution partition over lazy `chronolog-cas-map/v1` bases.
 * - Zero CAS writes, CBOR encodes, or SHA-256 calls during op replay.
 * - O(1) synchronous reads for topicHeads, authorHeads, epochCounts, and recent ops/handles.
 * - A cold historical op/handle lookup reads one map path (no sibling prefetch).
 * - O(changed) mark/rewind for rejected or suspended ops.
 * - Staging rewrites only the map paths of keys changed since the last stage.
 */
export class LiveExecutionPartition {
  readonly #cas: ContentAddressedStore
  readonly #readPartition: CasPartition | 'any'
  /** Map roots at load: every key without a live entry reads its value here. */
  readonly #baseOps: string | null
  readonly #baseHandles: string | null
  readonly #liveOps = new Map<string, OpExecutionEntry>()
  readonly #liveHandles = new Map<string, HandleExecutionEntry>()
  readonly #topicHeads = new Map<string, string>()
  readonly #authorHeads = new Map<string, ExecutionStamp>()
  readonly #epochCounts = new Map<string, number>()

  readonly #opsUndo: { readonly key: string; readonly prev: OpExecutionEntry | undefined }[] = []
  readonly #handlesUndo: { readonly key: string; readonly prev: HandleExecutionEntry | undefined }[] = []
  readonly #topicUndo: { readonly key: string; readonly prev: string | undefined }[] = []
  readonly #authorUndo: { readonly key: string; readonly prev: ExecutionStamp | undefined }[] = []
  readonly #epochUndo: { readonly key: string; readonly prev: number | undefined }[] = []

  /** Keys whose value changed since the map roots below were written. */
  #dirtyOps = new Set<string>()
  #dirtyHandles = new Set<string>()
  /** Map roots of the content as of the last stage (or load). */
  #opsRoot: string | null
  #handlesRoot: string | null
  #pending: PendingNodes = new Map()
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
    baseOps: string | null,
    baseHandles: string | null,
    root: string | null,
    topicHeads: Readonly<Record<string, string>> | ReadonlyMap<string, string>,
    authorHeads: Readonly<Record<string, ExecutionStamp>> | ReadonlyMap<string, ExecutionStamp>,
    epochCounts: Readonly<Record<string, number>> | ReadonlyMap<string, number>,
  ) {
    this.#cas = cas
    this.#readPartition = readPartition
    this.#baseOps = baseOps
    this.#baseHandles = baseHandles
    this.#opsRoot = baseOps
    this.#handlesRoot = baseHandles
    this.#cachedRootRef = root
    this.#stagedRoot = root
    if (topicHeads instanceof Map) for (const [k, v] of topicHeads as ReadonlyMap<string, string>) this.#topicHeads.set(k, v)
    else for (const [k, v] of Object.entries(topicHeads as Readonly<Record<string, string>>)) this.#topicHeads.set(k, v)
    if (authorHeads instanceof Map) for (const [k, v] of authorHeads as ReadonlyMap<string, ExecutionStamp>) this.#authorHeads.set(k, v)
    else for (const [k, v] of Object.entries(authorHeads as Readonly<Record<string, ExecutionStamp>>)) this.#authorHeads.set(k, v)
    if (epochCounts instanceof Map) for (const [k, v] of epochCounts as ReadonlyMap<string, number>) this.#epochCounts.set(k, v)
    else for (const [k, v] of Object.entries(epochCounts as Readonly<Record<string, number>>)) this.#epochCounts.set(k, v)
  }

  static empty(cas: ContentAddressedStore, partitionId: string): LiveExecutionPartition {
    return new LiveExecutionPartition(cas, readPartitionOf(partitionId), null, null, null, {}, {}, {})
  }

  static loadSync(cas: ContentAddressedStore, root: string, partitionId: string): LiveExecutionPartition {
    const rp = readPartitionOf(partitionId)
    const desc = readExecutionPartitionSync(cas, root, rp)
    return new LiveExecutionPartition(cas, rp, rootHash(desc.opsRoot), rootHash(desc.handlesRoot), root, desc.topicHeads, desc.authorHeads, desc.epochCounts)
  }

  static async load(cas: ContentAddressedStore, root: string, partitionId: string): Promise<LiveExecutionPartition> {
    return hydrateCasRead(cas, () => LiveExecutionPartition.loadSync(cas, root, partitionId))
  }

  clone(): LiveExecutionPartition {
    // When every live map change is already folded into `#opsRoot`/`#handlesRoot`, rebase the
    // clone directly on those CAS roots with empty live maps (O(registers) instead of O(history)).
    const cleanMaps = this.#dirtyOps.size === 0 && this.#dirtyHandles.size === 0 && !this.#stageStale
    const out = new LiveExecutionPartition(
      this.#cas,
      this.#readPartition,
      cleanMaps ? this.#opsRoot : this.#baseOps,
      cleanMaps ? this.#handlesRoot : this.#baseHandles,
      this.#cachedRootRef,
      this.#topicHeads,
      this.#authorHeads,
      this.#epochCounts,
    )
    if (!cleanMaps) {
      for (const [k, v] of this.#liveOps) out.#liveOps.set(k, v)
      for (const [k, v] of this.#liveHandles) out.#liveHandles.set(k, v)
      out.#dirtyOps = new Set(this.#dirtyOps)
      out.#dirtyHandles = new Set(this.#dirtyHandles)
      out.#opsRoot = this.#opsRoot
      out.#handlesRoot = this.#handlesRoot
    }
    out.#pending = new Map(this.#pending)
    out.#registersDirty = this.#registersDirty
    out.#stagedRoot = this.#stagedRoot
    if (this.#touchedOps.size > 0) out.#touchedOps = new Set(this.#touchedOps)
    if (this.#touchedHandles.size > 0) out.#touchedHandles = new Set(this.#touchedHandles)
    if (this.#touchedTopics.size > 0) out.#touchedTopics = new Set(this.#touchedTopics)
    if (this.#touchedAuthors.size > 0) out.#touchedAuthors = new Set(this.#touchedAuthors)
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
      if (prev === undefined) this.#liveOps.delete(key)
      else this.#liveOps.set(key, prev)
      this.#dirtyOps.add(key)
      this.#cachedRootRef = null
    }
    while (this.#handlesUndo.length > m.handlesUndo) {
      const { key, prev } = this.#handlesUndo.pop()!
      if (prev === undefined) this.#liveHandles.delete(key)
      else this.#liveHandles.set(key, prev)
      this.#dirtyHandles.add(key)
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
    return this.#opsRoot === null && this.#handlesRoot === null && this.#baseOps === null && this.#baseHandles === null &&
      this.#liveOps.size === 0 && this.#liveHandles.size === 0 &&
      this.#topicHeads.size === 0 && this.#authorHeads.size === 0 && this.#epochCounts.size === 0
  }

  topicHead(topic: string): string | null { return this.#topicHeads.get(topic) ?? null }
  authorHead(author: string): ExecutionStamp | null { return this.#authorHeads.get(author) ?? null }
  epochCount(key: string): number { return this.#epochCounts.get(key) ?? 0 }

  opEntrySync(opId: string): OpExecutionEntry | undefined {
    return this.#liveOps.get(opId) ?? OPS.getSync(this.#cas, this.#baseOps, opId, this.#readPartition)
  }

  handleEntrySync(handle: string): HandleExecutionEntry | undefined {
    return this.#liveHandles.get(handle) ?? HANDLES.getSync(this.#cas, this.#baseHandles, handle, this.#readPartition)
  }

  ensureOp(opId: string): Promise<OpExecutionEntry | undefined> {
    return hydrateCasRead(this.#cas, () => this.opEntrySync(opId))
  }

  ensureHandle(handle: string): Promise<HandleExecutionEntry | undefined> {
    return hydrateCasRead(this.#cas, () => this.handleEntrySync(handle))
  }

  setOp(opId: string, entry: OpExecutionEntry): void {
    this.#opsUndo.push({ key: opId, prev: this.#liveOps.get(opId) })
    this.#liveOps.set(opId, entry)
    this.#touchedOps.add(opId)
    this.#dirtyOps.add(opId)
    this.#cachedRootRef = null
  }

  setHandle(handle: string, entry: HandleExecutionEntry): void {
    const complete = completeHandleEntry(entry.opId, entry.payload, entry.effect)
    this.#handlesUndo.push({ key: handle, prev: this.#liveHandles.get(handle) })
    this.#liveHandles.set(handle, complete)
    this.#touchedHandles.add(handle)
    this.#dirtyHandles.add(handle)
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

  /**
   * Fold the keys changed since the last stage into both maps and encode the descriptor, writing
   * every new node through `writer`. Pure until it returns: a missing base node throws before any
   * field changes, so a hydrating retry starts over cleanly.
   */
  #writeSync(writer: CasMapWriter): { readonly ops: string | null; readonly handles: string | null; readonly desc: ExecutionPartitionDescriptor; readonly bytes: Uint8Array; readonly links: readonly string[] } {
    const rp = this.#readPartition
    const opChanges = [...this.#dirtyOps].map(key => [key, this.#liveOps.get(key) ?? OPS.getSync(this.#cas, this.#baseOps, key, rp)] as const)
    const handleChanges = [...this.#dirtyHandles].map(key => [key, this.#liveHandles.get(key) ?? HANDLES.getSync(this.#cas, this.#baseHandles, key, rp)] as const)
    const ops = OPS.updateSync(this.#cas, this.#opsRoot, opChanges, writer, rp)
    const handles = HANDLES.updateSync(this.#cas, this.#handlesRoot, handleChanges, writer, rp)
    const desc: ExecutionPartitionDescriptor = {
      opsRoot: rootRef(ops),
      handlesRoot: rootRef(handles),
      topicHeads: Object.fromEntries(this.#topicHeads),
      authorHeads: Object.fromEntries(this.#authorHeads),
      epochCounts: Object.fromEntries(this.#epochCounts),
    }
    return { ops, handles, desc, ...encodeDescriptor(desc) }
  }

  #adopt(ops: string | null, handles: string | null, descHash: string, desc: ExecutionPartitionDescriptor, cas: ContentAddressedStore): string {
    this.#opsRoot = ops
    this.#handlesRoot = handles
    this.#dirtyOps.clear()
    this.#dirtyHandles.clear()
    this.#registersDirty = false
    rememberDescriptor(cas, descHash, desc)
    this.#cachedRootRef = casRef(descHash)
    return this.#staged(this.#cachedRootRef)
  }

  /** Stage only changed map paths + the descriptor into CAS RAM (sync, inside a replay batch). */
  stageSync(cas: ContentAddressedStore, writePartition: CasPartition): string {
    if (this.#cachedRootRef !== null && this.#dirtyOps.size === 0 && this.#dirtyHandles.size === 0 && !this.#registersDirty) {
      return this.#staged(this.#cachedRootRef)
    }
    const written: CasMapPendingNode[] = []
    const staged = stagedWriter(cas, writePartition)
    const writer: CasMapWriter = {
      put: (bytes, links) => { const hash = staged.put(bytes, links); written.push({ hash, bytes, links: [...new Set(links)].sort() }); return hash },
    }
    const out = this.#writeSync(writer)
    for (const node of written) this.#pending.set(node.hash, node)
    const hash = cas.putSync(out.bytes, out.links, writePartition)
    return this.#adopt(out.ops, out.handles, hash, out.desc, cas)
  }

  /** Record `root` as the stage describing the current content. */
  #staged(root: string): string {
    this.#stagedRoot = root
    this.#touchedOps.clear()
    this.#touchedHandles.clear()
    this.#touchedTopics.clear()
    this.#touchedAuthors.clear()
    this.#stageMark = this.mark()
    this.#stageStale = false
    return root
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

  /**
   * Persist the current content durably: new map paths, every earlier staged node the current
   * roots still reach, and the descriptor, all through `cas` (a publication scope owns them).
   */
  async commitDurable(cas: ContentAddressedStore, writePartition: CasPartition): Promise<string> {
    const writer = collectingWriter()
    const out = await hydrateCasRead(this.#cas, () => this.#writeSync(writer))
    await persistCasMapNodes(cas, writer.nodes.values(), writePartition)
    // Staged-only nodes the new roots still reach (children before parents).
    const reached: CasMapPendingNode[] = []
    const visit = (hash: string | null): void => {
      if (hash === null) return
      const node = this.#pending.get(hash)
      if (node === undefined) return
      this.#pending.delete(hash)
      for (const link of node.links) visit(link)
      reached.push(node)
    }
    visit(out.ops)
    visit(out.handles)
    await persistCasMapNodes(cas, reached, writePartition)
    this.#pending.clear()
    const hash = await cas.put(out.bytes, out.links, writePartition)
    return this.#adopt(out.ops, out.handles, hash, out.desc, cas)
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
  return OPS.getSync(cas, rootHash(readExecutionPartitionSync(cas, item.root, rp).opsRoot), opId, rp)
}

function readHandleEntryFromPartitionSync(cas: ContentAddressedStore, item: ExecutionViewPartition, handle: string): HandleExecutionEntry | undefined {
  if ('live' in item) return item.live.handleEntrySync(handle)
  const rp = readPartitionOf(item.id)
  return HANDLES.getSync(cas, rootHash(readExecutionPartitionSync(cas, item.root, rp).handlesRoot), handle, rp)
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

export function readExecutionReceipt(cas: ContentAddressedStore, view: ExecutionStateView | null, opId: string): Promise<ExecutionReceipt | null> {
  return hydrateCasRead(cas, () => executionReceipt(cas, view, opId))
}

export function readExecutionHandle(cas: ContentAddressedStore, view: ExecutionStateView | null, handle: string): Promise<HandleExecutionEntry | undefined> {
  return hydrateCasRead(cas, () => executionHandleEntry(cas, view, handle))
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
export function executionHandle(logId: string, scope: RequestPartition, author: string, operationId: string): string {
  return commandRequestKey({ logId, topic: 'application', partition: scope, author, commandId: operationId })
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

/** Write a complete execution partition descriptor. */
export async function putExecutionPartition(
  cas: ContentAddressedStore,
  descriptor: ExecutionPartitionDescriptor,
  partition: CasPartition,
  options: { readonly staged?: boolean } = {},
): Promise<string> {
  const { bytes, links } = encodeDescriptor(descriptor)
  const hash = await cas.put(bytes, links, partition, options)
  rememberDescriptor(cas, hash, descriptor)
  return casRef(hash)
}

async function putMap<V>(map: CasMap<V>, cas: ContentAddressedStore, entries: ReadonlyMap<string, V>, partition: CasPartition, options: { readonly staged?: boolean }): Promise<string | null> {
  const writer = collectingWriter()
  const root = map.buildSync(entries, writer)
  await persistCasMapNodes(cas, writer.nodes.values(), partition, options)
  return rootRef(root)
}

/** Write an `ops` map into CAS; returns null if empty. */
export function putExecutionOpsMap(
  cas: ContentAddressedStore,
  entries: ReadonlyMap<string, OpExecutionEntry>,
  partition: CasPartition,
  options: { readonly staged?: boolean } = {},
): Promise<string | null> {
  return putMap(OPS, cas, entries, partition, options)
}

/** Write a `handles` map into CAS; returns null if empty. */
export function putExecutionHandlesMap(
  cas: ContentAddressedStore,
  entries: ReadonlyMap<string, HandleExecutionEntry>,
  partition: CasPartition,
  options: { readonly staged?: boolean } = {},
): Promise<string | null> {
  return putMap(HANDLES, cas, entries, partition, options)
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
    ? await hydrateCasRead(cas, () => live.stageSync(cas, partition))
    : await live.commitDurable(cas, partition)
  return { ...state, [id]: nextRoot }
}

/** Enumerate all `ops` entries for tooling and selective branch projection. */
export async function readAllExecutionOps(
  cas: ContentAddressedStore,
  root: string,
  partition: CasPartition | 'any' = 'any',
): Promise<Map<string, OpExecutionEntry>> {
  return hydrateCasRead(cas, () => new Map(OPS.entriesSync(cas, rootHash(readExecutionPartitionSync(cas, root, partition).opsRoot), partition)))
}

/** Enumerate all `handles` entries for tooling and selective branch projection. */
export async function readAllExecutionHandles(
  cas: ContentAddressedStore,
  root: string,
  partition: CasPartition | 'any' = 'any',
): Promise<Map<string, HandleExecutionEntry>> {
  return hydrateCasRead(cas, () => new Map(HANDLES.entriesSync(cas, rootHash(readExecutionPartitionSync(cas, root, partition).handlesRoot), partition)))
}
