import { MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES } from '@chronolog/protocol'
import {
  assertCanonicalCbor,
  bytesToHex,
  DEFAULT_DECODE_LIMITS,
  encodeCanonicalCbor,
  hexToBytes,
  type CborValue,
} from '@chronolog/canonical'
import { computeIncludedSetDigest, hasCheckpointCoverage, type AdmissionCheckpointPayload } from '@chronolog/authority'
import {
  compareOperationOrder,
  MAX_HISTORY_INCLUSION_DEPTH,
  MAX_HISTORY_INCLUSION_OPERATIONS,
  normalizeHistoryInclusion,
  verifyImportedOperation,
  verifySignedOperation,
  type HistoryInclusion,
  type OperationCore,
  type SignedOperation,
} from '@chronolog/protocol'
import {
  casRef,
  parseCasRef,
  putBlobDag,
  readBlobDag,
  type CasPartition,
  type ContentAddressedStore,
} from '@chronolog/records'
import type { KernelOperationInput } from './kernel.js'
import { MissingDependencyError } from './quickjs-sandbox.js'

const HASH = /^[0-9a-f]{64}$/u
const BUCKETS = 256
const MAX_INT64 = (1n << 63n) - 1n
const HISTORY_ROOT_TAG = 'chronolog-history/v3'
const HISTORY_BUCKET_TAG = 'chronolog-history-bucket/v3'
const HISTORY_BODY_TAG = 'chronolog-history-op/v3'
/** Operations in one `chronolog-history/v3` structure: one replay step's suffix (state-based chains). */
export const MAX_REPLAY_HISTORY_OPERATIONS = 1_000_000

export interface ReplayHistorySource {
  readonly signed: SignedOperation
  readonly group?: string
  readonly epoch?: number
}

export interface ReplayHistoryEntry extends KernelOperationInput { readonly signed: SignedOperation }

export interface ResolvedHistoryNode {
  readonly entry: ReplayHistoryEntry
  readonly children?: readonly ResolvedHistoryNode[]
}

export class HistoryInclusionError extends Error {
  constructor(readonly code: string) { super(code); this.name = 'HistoryInclusionError' }
}

export interface ReplayHistoryIndex {
  readonly count: number
  readonly buckets: readonly (string | null)[]
  readonly resources: readonly string[]
}

export interface ReplayHistoryHeader {
  readonly opId: string
  readonly sourceLogId: string
  readonly author: string
  readonly authorTimestampMs: bigint
  readonly visibility: 'public' | 'encrypted'
  readonly group?: string
  readonly epoch?: number
}

interface BucketHeaderEntry extends ReplayHistoryHeader {
  readonly bodyHash: string
}

function bucketOf(opId: string): number {
  let h = 0x811c9dc5
  for (let i = 0; i < opId.length; i++) { h ^= opId.charCodeAt(i); h = Math.imul(h, 0x01000193) }
  return (h >>> 0) % BUCKETS
}

function validContext(value: { readonly group?: unknown; readonly epoch?: unknown }): boolean {
  return (value.epoch === undefined || (typeof value.epoch === 'number' && Number.isSafeInteger(value.epoch) && value.epoch >= 0)) &&
    (value.group === undefined || value.group === 'default' || (typeof value.group === 'string' && HASH.test(value.group)))
}

function compareHeaders(a: ReplayHistoryHeader, b: ReplayHistoryHeader): number {
  return a.authorTimestampMs < b.authorTimestampMs ? -1 : a.authorTimestampMs > b.authorTimestampMs ? 1
    : a.author < b.author ? -1 : a.author > b.author ? 1 : a.opId < b.opId ? -1 : a.opId > b.opId ? 1 : 0
}

/** Canonical relative ordering and nested selection, shared by authoring and materialization. */
export async function resolveHistoryInclusion(cas: ContentAddressedStore, inclusion: HistoryInclusion, partition: CasPartition | 'any' = 'any'): Promise<{
  readonly roots: readonly ResolvedHistoryNode[]
  readonly leaves: readonly ReplayHistoryEntry[]
}> {
  const active = new Set<string>()
  const histories = new Map<string, readonly ReplayHistoryEntry[]>()
  const leaves: ReplayHistoryEntry[] = []
  let count = 0
  async function visit(raw: HistoryInclusion, depth: number): Promise<readonly ResolvedHistoryNode[]> {
    const value = normalizeHistoryInclusion(raw)
    if (depth >= MAX_HISTORY_INCLUSION_DEPTH) throw new HistoryInclusionError('history:depth_limit')
    if (active.has(value.historyRef)) throw new HistoryInclusionError('history:cycle')
    active.add(value.historyRef)
    try {
      let history = histories.get(value.historyRef)
      if (history === undefined) { history = await readReplayHistory(cas, value.historyRef, partition); histories.set(value.historyRef, history) }
      const selected = value.opIds === undefined ? null : new Set(value.opIds)
      const entries = selected === null ? history : history.filter(entry => selected.has(bytesToHex(entry.opId)))
      if (selected !== null && entries.length !== selected.size) throw new HistoryInclusionError('history:selection_missing')
      const nodes: ResolvedHistoryNode[] = []
      for (const entry of entries) {
        if (++count > MAX_HISTORY_INCLUSION_OPERATIONS) throw new HistoryInclusionError('history:operation_limit')
        if (entry.core.historyInclusion === undefined) {
          leaves.push(entry)
          nodes.push({ entry })
        } else {
          nodes.push({ entry, children: await visit(entry.core.historyInclusion, depth + 1) })
        }
      }
      return nodes
    } finally { active.delete(value.historyRef) }
  }
  return { roots: await visit(inclusion, 0), leaves }
}

/** Raw resources named by decoded signed payloads, including nested histories and original imports. */
export function replayHistoryResourceHashes(cores: readonly OperationCore[]): readonly string[] {
  const hashes = new Set<string>()
  const scan = (value: unknown): void => {
    if (typeof value === 'string' && /^cas:sha256-[0-9a-f]{64}$/u.test(value)) hashes.add(parseCasRef(value))
    else if (Array.isArray(value)) for (const child of value) scan(child)
    else if (value !== null && typeof value === 'object') {
      const record = value as Record<string, unknown>
      if (record.profile === 'authored-content-v1' && typeof record.applicationId === 'string' && HASH.test(record.applicationId) && typeof record.id === 'string' && HASH.test(record.id)) hashes.add(record.id)
      if (record.profile === 'chronolog-blob-v2' && typeof record.hash === 'string' && HASH.test(record.hash)) hashes.add(record.hash)
      for (const child of Object.values(value)) scan(child)
    }
  }
  for (const core of cores) {
    scan(core.updates)
    scan(core.historyInclusion)
    const original = verifyImportedOperation(core)
    if (original !== null) scan(original.core.updates)
  }
  return [...hashes].sort()
}

function encodeBucket(entries: ReadonlyMap<string, BucketHeaderEntry>): { readonly bytes: Uint8Array; readonly links: readonly string[] } {
  const keys = [...entries.keys()].sort()
  const rows: CborValue[] = []
  const links: string[] = []
  for (const opId of keys) {
    const e = entries.get(opId)!
    rows.push([
      hexToBytes(e.opId),
      hexToBytes(e.sourceLogId),
      hexToBytes(e.author),
      e.authorTimestampMs,
      e.visibility === 'public' ? 0n : 1n,
      e.group ?? null,
      e.epoch === undefined ? null : BigInt(e.epoch),
      hexToBytes(e.bodyHash),
    ])
    links.push(e.bodyHash)
  }
  return { bytes: encodeCanonicalCbor([HISTORY_BUCKET_TAG, rows]), links: [...new Set(links)].sort() }
}

async function readBucket(
  cas: ContentAddressedStore,
  hash: string,
  partition: CasPartition | 'any',
): Promise<Map<string, BucketHeaderEntry>> {
  const node = await cas.get(hash, partition)
  if (node === null) throw new MissingDependencyError(hash, 'cas')
  const raw = assertCanonicalCbor(node.bytes, DEFAULT_DECODE_LIMITS)
  if (!Array.isArray(raw) || raw.length !== 2 || raw[0] !== HISTORY_BUCKET_TAG || !Array.isArray(raw[1])) {
    throw new Error('REPLAY_HISTORY_INVALID')
  }
  const out = new Map<string, BucketHeaderEntry>()
  const bodyHashes: string[] = []
  let prev = ''
  for (const item of raw[1]) {
    if (!Array.isArray(item) || item.length !== 8 ||
        !(item[0] instanceof Uint8Array) || item[0].byteLength !== 32 ||
        !(item[1] instanceof Uint8Array) || item[1].byteLength !== 32 ||
        !(item[2] instanceof Uint8Array) || item[2].byteLength !== MLDSA65_PUBLIC_KEY_BYTES ||
        typeof item[3] !== 'bigint' || item[3] < 0n || item[3] > MAX_INT64 ||
        (item[4] !== 0n && item[4] !== 1n) ||
        !(item[7] instanceof Uint8Array) || item[7].byteLength !== 32) {
      throw new Error('REPLAY_HISTORY_INVALID')
    }
    const opId = bytesToHex(item[0])
    if (prev.length > 0 && prev >= opId) throw new Error('REPLAY_HISTORY_INVALID')
    prev = opId
    const visibility = item[4] === 0n ? 'public' as const : 'encrypted' as const
    if (partition === 'public' && visibility !== 'public') throw new Error('REPLAY_HISTORY_INVALID')
    const group = item[5] === null ? undefined : typeof item[5] === 'string' ? item[5] : undefined
    if (item[5] !== null && group === undefined) throw new Error('REPLAY_HISTORY_INVALID')
    let epoch: number | undefined
    if (item[6] !== null) {
      if (typeof item[6] !== 'bigint' || item[6] < 0n || item[6] > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('REPLAY_HISTORY_INVALID')
      epoch = Number(item[6])
    }
    if (!validContext({ group, epoch }) ||
        (visibility === 'public' ? group !== undefined || epoch !== undefined : group === undefined || epoch === undefined)) {
      throw new Error('REPLAY_HISTORY_INVALID')
    }
    const bodyHash = bytesToHex(item[7])
    bodyHashes.push(bodyHash)
    out.set(opId, {
      opId,
      sourceLogId: bytesToHex(item[1]),
      author: bytesToHex(item[2]),
      authorTimestampMs: item[3],
      visibility,
      ...(group === undefined ? {} : { group }),
      ...(epoch === undefined ? {} : { epoch }),
      bodyHash,
    })
  }
  const expectedLinks = [...new Set(bodyHashes)].sort()
  if (node.links.length !== expectedLinks.length || node.links.some((l, i) => l !== expectedLinks[i])) {
    throw new Error('REPLAY_HISTORY_INVALID')
  }
  return out
}

/** Read just the typed history root; bucket pages and signed operation bodies remain lazy. */
export async function readReplayHistoryIndex(
  cas: ContentAddressedStore,
  historyRef: string,
  partition: CasPartition | 'any' = 'any',
): Promise<ReplayHistoryIndex> {
  const rootHash = parseCasRef(historyRef)
  const root = await cas.get(rootHash, partition)
  if (root === null) throw new MissingDependencyError(rootHash, 'cas')
  const descriptor = assertCanonicalCbor(root.bytes, DEFAULT_DECODE_LIMITS)
  if (!Array.isArray(descriptor) || descriptor.length !== 4 || descriptor[0] !== HISTORY_ROOT_TAG ||
      typeof descriptor[1] !== 'bigint' || descriptor[1] < 0n || descriptor[1] > BigInt(MAX_REPLAY_HISTORY_OPERATIONS) ||
      !Array.isArray(descriptor[2]) || !Array.isArray(descriptor[3])) {
    throw new Error('REPLAY_HISTORY_INVALID')
  }
  const buckets = new Array<string | null>(BUCKETS).fill(null)
  const bucketHashes: string[] = []
  let prevBucket = -1
  for (const pair of descriptor[2]) {
    if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== 'bigint' ||
        pair[0] < 0n || pair[0] >= BigInt(BUCKETS) || Number(pair[0]) <= prevBucket ||
        !(pair[1] instanceof Uint8Array) || pair[1].byteLength !== 32) {
      throw new Error('REPLAY_HISTORY_INVALID')
    }
    prevBucket = Number(pair[0])
    const hash = bytesToHex(pair[1])
    buckets[prevBucket] = hash
    bucketHashes.push(hash)
  }
  const resources = descriptor[3].map(hash => {
    if (!(hash instanceof Uint8Array) || hash.byteLength !== 32) throw new Error('REPLAY_HISTORY_INVALID')
    return bytesToHex(hash)
  })
  if (resources.some((hash, index) => index > 0 && resources[index - 1]! >= hash)) {
    throw new Error('REPLAY_HISTORY_INVALID')
  }
  const links = [...new Set([...bucketHashes, ...resources])].sort()
  if (root.links.length !== links.length || root.links.some((hash, index) => hash !== links[index])) {
    throw new Error('REPLAY_HISTORY_INVALID')
  }
  return { count: Number(descriptor[1]), buckets, resources }
}

/** Metadata from a verified history, without fetching signed operation bodies. */
export async function readReplayHistoryHeaders(
  cas: ContentAddressedStore,
  historyRef: string,
  partition: CasPartition | 'any' = 'any',
): Promise<readonly ReplayHistoryHeader[]> {
  const index = await readReplayHistoryIndex(cas, historyRef, partition)
  const headers: ReplayHistoryHeader[] = []
  for (const hash of index.buckets) {
    if (hash === null) continue
    const bucket = await readBucket(cas, hash, partition)
    for (const item of bucket.values()) {
      headers.push({
        opId: item.opId,
        sourceLogId: item.sourceLogId,
        author: item.author,
        authorTimestampMs: item.authorTimestampMs,
        visibility: item.visibility,
        ...(item.group === undefined ? {} : { group: item.group }),
        ...(item.epoch === undefined ? {} : { epoch: item.epoch }),
      })
    }
  }
  if (headers.length !== index.count) throw new Error('REPLAY_HISTORY_COUNT_MISMATCH')
  return headers.sort(compareHeaders)
}

/**
 * Coverage membership: is `opId` in the history at `historyRef`? Reads the root and the one
 * bucket page the id hashes to; never a signed body. A history ref is the coverage of a replay
 * derivation (its cumulative `history` input) and of the snapshot that carries it.
 */
export async function replayHistoryHas(
  cas: ContentAddressedStore, historyRef: string, opId: string, partition: CasPartition | 'any' = 'any',
): Promise<boolean> {
  if (!HASH.test(opId)) return false
  const index = await readReplayHistoryIndex(cas, historyRef, partition)
  const hash = index.buckets[bucketOf(opId)]
  return hash !== null && hash !== undefined && (await readBucket(cas, hash, partition)).has(opId)
}

/** One op's header in a history (root + one bucket page), or null when it is not covered. */
export async function replayHistoryHeader(
  cas: ContentAddressedStore, historyRef: string, opId: string, partition: CasPartition | 'any' = 'any',
): Promise<ReplayHistoryHeader | null> {
  if (!HASH.test(opId)) return null
  const index = await readReplayHistoryIndex(cas, historyRef, partition)
  const hash = index.buckets[bucketOf(opId)]
  if (hash === null || hash === undefined) return null
  const item = (await readBucket(cas, hash, partition)).get(opId)
  return item === undefined ? null : {
    opId: item.opId, sourceLogId: item.sourceLogId, author: item.author, authorTimestampMs: item.authorTimestampMs, visibility: item.visibility,
    ...(item.group === undefined ? {} : { group: item.group }), ...(item.epoch === undefined ? {} : { epoch: item.epoch }),
  }
}

/** Every covered op id (sorted), from bucket headers only. */
export async function replayHistoryIds(cas: ContentAddressedStore, historyRef: string, partition: CasPartition | 'any' = 'any'): Promise<readonly string[]> {
  return (await readReplayHistoryHeaders(cas, historyRef, partition)).map(header => header.opId).sort()
}

/**
 * `chronolog-coverage/v1`: a covered op-id set without per-op headers, for state that holds no
 * history (a snapshot booted without a derivation). Canonical CBOR
 * `["chronolog-coverage/v1", count, digest bstr(32), ids bstr(32·count)]` with ids sorted
 * ascending and `digest = computeIncludedSetDigest(ids)` (the snapshot header's `ops` triple).
 * Coverage is either this blob or a `chronolog-history/v3` root; `readCoverageIds` reads both.
 */
export const COVERAGE_FORMAT = 'chronolog-coverage/v1'

/** Coverage is cumulative (a whole adopted state's ops): 256 MiB of ids, about 8M operations. */
const COVERAGE_DECODE_LIMITS = Object.freeze({ ...DEFAULT_DECODE_LIMITS, maxBytes: 256 * 1024 * 1024, maxBlobBytes: 256 * 1024 * 1024 })

export async function putCoverage(cas: ContentAddressedStore, opIds: readonly string[], partition: CasPartition = 'private'): Promise<string> {
  const ids = [...new Set(opIds)].sort()
  if (ids.some(id => !HASH.test(id))) throw new Error('COVERAGE_ID_INVALID')
  const packed = new Uint8Array(ids.length * 32)
  ids.forEach((id, index) => packed.set(hexToBytes(id), index * 32))
  return casRef((await putBlobDag(cas, encodeCanonicalCbor([COVERAGE_FORMAT, BigInt(ids.length), hexToBytes(computeIncludedSetDigest(ids)), packed]), partition)).hash)
}

/** Covered op ids (sorted) of a coverage ref: a `chronolog-coverage/v1` blob or a history root. */
export async function readCoverageIds(cas: ContentAddressedStore, ref: string, partition: CasPartition | 'any' = 'any'): Promise<readonly string[]> {
  const hash = parseCasRef(ref)
  const bytes = await readBlobDag(cas, hash, partition, { maxBytes: COVERAGE_DECODE_LIMITS.maxBytes }).catch((error: unknown) => {
    const missing = error instanceof Error ? /^CAS_BLOB_MISSING_NODE:([0-9a-f]{64})$/u.exec(error.message)?.[1] : undefined
    if (missing !== undefined) throw new MissingDependencyError(missing, 'cas')
    throw error
  })
  if (bytes === null) throw new MissingDependencyError(hash, 'cas')
  const raw = assertCanonicalCbor(bytes, COVERAGE_DECODE_LIMITS)
  if (raw instanceof Array && raw[0] === COVERAGE_FORMAT) {
    const items: readonly unknown[] = raw
    const count = items[1], digest = items[2], packed = items[3]
    if (raw.length !== 4 || typeof count !== 'bigint' || !(digest instanceof Uint8Array) || !(packed instanceof Uint8Array) ||
        packed.byteLength !== Number(count) * 32) throw new Error('COVERAGE_INVALID')
    const ids: string[] = []
    for (let i = 0; i < Number(count); i++) ids.push(bytesToHex(packed.subarray(i * 32, i * 32 + 32)))
    if (ids.some((id, index) => index > 0 && ids[index - 1]! >= id) || computeIncludedSetDigest(ids) !== bytesToHex(digest)) throw new Error('COVERAGE_INVALID')
    return ids
  }
  return replayHistoryIds(cas, ref, partition)
}

/**
 * The exact covered op ids (sorted) a checkpoint payload signs: its public `coverageRef`, checked
 * against `includedSetDigest`. Missing CAS nodes throw `MissingDependencyError`.
 */
export async function readCheckpointCoverage(cas: ContentAddressedStore, payload: AdmissionCheckpointPayload, logId: string): Promise<readonly string[]> {
  if (!hasCheckpointCoverage(payload) || payload.logId !== logId) throw new Error('CHECKPOINT_COVERAGE_INVALID')
  const ids = await readCoverageIds(cas, payload.coverageRef, 'public')
  if (computeIncludedSetDigest(ids) !== payload.includedSetDigest) throw new Error('CHECKPOINT_COVERAGE_INVALID')
  return ids
}

/** Store a canonical bucketed binary operation map, sharing complete signed bodies and resource edges. */
export function putReplayHistory(cas: ContentAddressedStore, entries: readonly ReplayHistorySource[], partition: CasPartition = 'private'): Promise<string> {
  return extendReplayHistory(cas, null, entries, partition)
}

/** Extend a history by updating only touched buckets, without reading untouched base buckets or old bodies. */
export async function extendReplayHistory(
  cas: ContentAddressedStore,
  baseHistoryRef: string | null,
  entries: readonly ReplayHistorySource[],
  partition: CasPartition = 'private',
): Promise<string> {
  if (entries.length > MAX_REPLAY_HISTORY_OPERATIONS) throw new Error('REPLAY_OPERATION_LIMIT')
  const allowed = partition === 'private' ? 'any' : 'public'
  const base = baseHistoryRef === null ? null : await readReplayHistoryIndex(cas, baseHistoryRef, allowed)
  const buckets = base === null ? new Array<string | null>(BUCKETS).fill(null) : base.buckets.slice()
  const loadedBuckets = new Map<number, Map<string, BucketHeaderEntry>>()
  const cores: OperationCore[] = []
  let added = 0

  for (const entry of entries) {
    if (!validContext(entry)) throw new Error('REPLAY_HISTORY_INVALID')
    const { core, opId } = await verifySignedOperation(entry.signed)
    if (partition === 'public' && core.visibility === 'encrypted') throw new Error('REPLAY_HISTORY_PRIVATE_OPERATION')
    const context = core.encryptionContext
    if ((entry.group !== undefined && entry.group !== context?.group) || (entry.epoch !== undefined && entry.epoch !== context?.epoch)) {
      throw new Error('REPLAY_HISTORY_CONTEXT_MISMATCH')
    }
    cores.push(core)
    const id = bytesToHex(opId)
    const bodyHash = await cas.put(encodeCanonicalCbor([HISTORY_BODY_TAG, entry.signed.coreBytes, entry.signed.signature]), [], partition)
    const record: BucketHeaderEntry = {
      opId: id,
      sourceLogId: bytesToHex(core.logId),
      author: bytesToHex(core.author),
      authorTimestampMs: core.authorTimestampMs,
      visibility: core.visibility,
      ...(context === undefined ? {} : { group: context.group, epoch: context.epoch }),
      bodyHash,
    }
    const b = bucketOf(id)
    let bucket = loadedBuckets.get(b)
    if (bucket === undefined) {
      bucket = buckets[b] === null ? new Map<string, BucketHeaderEntry>() : await readBucket(cas, buckets[b]!, allowed)
      loadedBuckets.set(b, bucket)
    }
    const existing = bucket.get(id)
    if (existing !== undefined) {
      if (existing.bodyHash !== record.bodyHash || existing.group !== record.group || existing.epoch !== record.epoch) {
        throw new Error('REPLAY_HISTORY_CONTEXT_CONFLICT')
      }
      continue
    }
    bucket.set(id, record)
    added++
  }

  const count = (base?.count ?? 0) + added
  if (count > MAX_REPLAY_HISTORY_OPERATIONS) throw new Error('REPLAY_OPERATION_LIMIT')
  for (const [b, bucket] of loadedBuckets) {
    const { bytes, links } = encodeBucket(bucket)
    buckets[b] = await cas.put(bytes, links, partition)
  }

  const bucketPairs: CborValue[] = []
  const bucketLinks: string[] = []
  for (let b = 0; b < BUCKETS; b++) {
    const h = buckets[b]
    if (h === null || h === undefined) continue
    bucketPairs.push([BigInt(b), hexToBytes(h)])
    bucketLinks.push(h)
  }
  const resources = [...new Set([...(base?.resources ?? []), ...replayHistoryResourceHashes(cores)])].sort()
  const rootHash = await cas.put(
    encodeCanonicalCbor([HISTORY_ROOT_TAG, BigInt(count), bucketPairs, resources.map(hexToBytes)]),
    [...bucketLinks, ...resources],
    partition,
  )
  return casRef(rootHash)
}

/** Read the complete logical history, verify original signatures, and derive its canonical order. */
export async function readReplayHistory(
  cas: ContentAddressedStore,
  historyRef: string,
  partition: CasPartition | 'any' = 'any',
  options: { readonly maxBytes?: number } = {},
): Promise<readonly ReplayHistoryEntry[]> {
  const index = await readReplayHistoryIndex(cas, historyRef, partition)
  const entries: ReplayHistoryEntry[] = []
  let bytesRead = 0
  for (const hash of index.buckets) {
    if (hash === null) continue
    const bucket = await readBucket(cas, hash, partition)
    for (const item of bucket.values()) {
      // A dishonest index cannot buy uncharged signature verifications with an understated count.
      if (entries.length >= index.count) throw new Error('REPLAY_HISTORY_COUNT_MISMATCH')
      const bodyNode = await cas.get(item.bodyHash, partition)
      if (bodyNode === null) throw new MissingDependencyError(item.bodyHash, 'cas')
      bytesRead += bodyNode.bytes.byteLength
      if (options.maxBytes !== undefined && bytesRead > options.maxBytes) throw new Error('REPLAY_HISTORY_BYTE_LIMIT')
      const raw = assertCanonicalCbor(bodyNode.bytes, DEFAULT_DECODE_LIMITS)
      if (!Array.isArray(raw) || raw.length !== 3 || raw[0] !== HISTORY_BODY_TAG ||
          !(raw[1] instanceof Uint8Array) || !(raw[2] instanceof Uint8Array) || raw[2].byteLength !== MLDSA65_SIGNATURE_BYTES) {
        throw new Error('REPLAY_HISTORY_INVALID')
      }
      const signed: SignedOperation = { coreBytes: raw[1].slice(), signature: raw[2].slice() }
      const { core, opId } = await verifySignedOperation(signed)
      if (partition === 'public' && core.visibility !== 'public') throw new Error('REPLAY_HISTORY_PRIVATE_OPERATION')
      if (bytesToHex(opId) !== item.opId || bytesToHex(core.logId) !== item.sourceLogId ||
          bytesToHex(core.author) !== item.author || core.authorTimestampMs !== item.authorTimestampMs ||
          core.visibility !== item.visibility || item.group !== core.encryptionContext?.group ||
          item.epoch !== core.encryptionContext?.epoch) {
        throw new Error('REPLAY_HISTORY_INVALID')
      }
      entries.push({
        core,
        opId,
        signed,
        ...(item.group === undefined ? {} : { group: item.group }),
        ...(item.epoch === undefined ? {} : { epoch: item.epoch }),
      })
    }
  }
  if (entries.length !== index.count) throw new Error('REPLAY_HISTORY_COUNT_MISMATCH')
  entries.sort((a, b) => compareOperationOrder({ ...a.core, opId: a.opId }, { ...b.core, opId: b.opId }))
  if (JSON.stringify(replayHistoryResourceHashes(entries.map(entry => entry.core))) !== JSON.stringify(index.resources)) {
    throw new Error('REPLAY_HISTORY_RESOURCE_MISMATCH')
  }
  return entries
}
