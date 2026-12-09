import { contentResourceHashes } from '@chronolog/records'
import { MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES } from '@chronolog/protocol'
import {
  assertCanonicalCbor,
  bytesToHex,
  compareBytes,
  DEFAULT_DECODE_LIMITS,
  encodeCanonicalCbor,
  hexToBytes,
} from '@chronolog/canonical'
import { computeIncludedSetDigest, hasCheckpointCoverage, type AdmissionCheckpointPayload } from '@chronolog/authority'
import {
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
  CasMap,
  CasMissingNodeError,
  casRef,
  collectingWriter,
  hydrateCasRead,
  parseCasRef,
  persistCasMapNodes,
  prepareCasNode,
  putBlobDag,
  readBlobDag,
  type CasPartition,
  type ContentAddressedStore,
  type PreparedCasNode,
} from '@chronolog/records'
import type { KernelOperationInput } from './kernel.js'
import { MissingDependencyError } from './quickjs-sandbox.js'

const HASH = /^[0-9a-f]{64}$/u
const MAX_INT64 = (1n << 63n) - 1n
const HISTORY_ROOT_TAG = 'chronolog-history/v4'
const HISTORY_BODY_TAG = 'chronolog-history-op/v3'
/** Operations in one `chronolog-history/v4` structure: one replay step's suffix (state-based chains). */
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
  /** `chronolog-cas-map/v1` root of the op headers (kind `history-op`), or null for an empty history. */
  readonly ops: string | null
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

interface HeaderEntry extends ReplayHistoryHeader {
  readonly bodyHash: string
}

const invalidHistory = (): never => { throw new Error('REPLAY_HISTORY_INVALID') }

/** Op id -> header + signed-body hash, in the shared CAS map. */
const HISTORY_OPS = new CasMap<HeaderEntry>({
  kind: 'history-op',
  encode: (_opId, e) => [
    hexToBytes(e.sourceLogId),
    hexToBytes(e.author),
    e.authorTimestampMs,
    e.visibility === 'public' ? 0n : 1n,
    e.group ?? null,
    e.epoch === undefined ? null : BigInt(e.epoch),
    hexToBytes(e.bodyHash),
  ],
  decode: (opId, item) => {
    if (!Array.isArray(item) || item.length !== 7 ||
        !(item[0] instanceof Uint8Array) || item[0].byteLength !== 32 ||
        !(item[1] instanceof Uint8Array) || item[1].byteLength !== MLDSA65_PUBLIC_KEY_BYTES ||
        typeof item[2] !== 'bigint' || item[2] < 0n || item[2] > MAX_INT64 ||
        (item[3] !== 0n && item[3] !== 1n) ||
        !(item[6] instanceof Uint8Array) || item[6].byteLength !== 32) return invalidHistory()
    const visibility = item[3] === 0n ? 'public' as const : 'encrypted' as const
    const group = item[4] === null ? undefined : typeof item[4] === 'string' ? item[4] : invalidHistory()
    let epoch: number | undefined
    if (item[5] !== null) {
      if (typeof item[5] !== 'bigint' || item[5] < 0n || item[5] > BigInt(Number.MAX_SAFE_INTEGER)) return invalidHistory()
      epoch = Number(item[5])
    }
    if (!validContext({ group, epoch }) ||
        (visibility === 'public' ? group !== undefined || epoch !== undefined : group === undefined || epoch === undefined)) return invalidHistory()
    return {
      opId,
      sourceLogId: bytesToHex(item[0]),
      author: bytesToHex(item[1]),
      authorTimestampMs: item[2],
      visibility,
      ...(group === undefined ? {} : { group }),
      ...(epoch === undefined ? {} : { epoch }),
      bodyHash: bytesToHex(item[6]),
    }
  },
  links: e => [e.bodyHash],
})

/** Run a synchronous map read, loading faulted nodes; a node nobody holds is a missing dependency. */
async function readOps<T>(cas: ContentAddressedStore, read: () => T): Promise<T> {
  try { return await hydrateCasRead(cas, read) } catch (error) {
    if (error instanceof CasMissingNodeError) throw new MissingDependencyError(error.hash, 'cas')
    throw error
  }
}

/** A public read never yields an encrypted operation's header. */
function visibleIn(partition: CasPartition | 'any', entry: HeaderEntry): HeaderEntry {
  if (partition === 'public' && entry.visibility !== 'public') return invalidHistory()
  return entry
}

function headerOf(item: HeaderEntry): ReplayHistoryHeader {
  return {
    opId: item.opId, sourceLogId: item.sourceLogId, author: item.author, authorTimestampMs: item.authorTimestampMs, visibility: item.visibility,
    ...(item.group === undefined ? {} : { group: item.group }), ...(item.epoch === undefined ? {} : { epoch: item.epoch }),
  }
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
  const values: unknown[] = []
  for (const core of cores) {
    values.push(core.updates, core.historyInclusion)
    const original = verifyImportedOperation(core)
    if (original !== null) values.push(original.core.updates)
  }
  return contentResourceHashes(values)
}

/** Read just the typed history root; op headers and signed bodies remain lazy. */
export async function readReplayHistoryIndex(
  cas: ContentAddressedStore,
  historyRef: string,
  partition: CasPartition | 'any' = 'any',
): Promise<ReplayHistoryIndex> {
  const rootHash = parseCasRef(historyRef)
  const root = await cas.get(rootHash, partition)
  if (root === null) throw new MissingDependencyError(rootHash, 'cas')
  const descriptor = assertCanonicalCbor(root.bytes, DEFAULT_DECODE_LIMITS)
  if (!Array.isArray(descriptor) || descriptor.length !== 3 || descriptor[0] !== HISTORY_ROOT_TAG ||
      !(descriptor[1] === null || (descriptor[1] instanceof Uint8Array && descriptor[1].byteLength === 32)) ||
      !Array.isArray(descriptor[2])) return invalidHistory()
  const opsRoot: unknown = descriptor[1]
  const ops = opsRoot instanceof Uint8Array ? bytesToHex(opsRoot) : null
  const resources = (descriptor[2] as readonly unknown[]).map(hash => {
    if (!(hash instanceof Uint8Array) || hash.byteLength !== 32) return invalidHistory()
    return bytesToHex(hash)
  })
  if (resources.some((hash, index) => index > 0 && resources[index - 1]! >= hash)) return invalidHistory()
  const links = [...new Set([...(ops === null ? [] : [ops]), ...resources])].sort()
  if (root.links.length !== links.length || root.links.some((hash, index) => hash !== links[index])) return invalidHistory()
  const count = await readOps(cas, () => HISTORY_OPS.countSync(cas, ops, partition))
  if (count > MAX_REPLAY_HISTORY_OPERATIONS) return invalidHistory()
  return { count, ops, resources }
}

async function readHeaderEntries(cas: ContentAddressedStore, index: ReplayHistoryIndex, partition: CasPartition | 'any'): Promise<readonly HeaderEntry[]> {
  let entries: [string, HeaderEntry][]
  try { entries = await HISTORY_OPS.entries(cas, index.ops, partition) } catch (error) {
    if (error instanceof CasMissingNodeError) throw new MissingDependencyError(error.hash, 'cas')
    throw error
  }
  if (entries.length !== index.count) throw new Error('REPLAY_HISTORY_COUNT_MISMATCH')
  return entries.map(([, entry]) => visibleIn(partition, entry))
}

/** Metadata from a verified history, without fetching signed operation bodies. */
export async function readReplayHistoryHeaders(
  cas: ContentAddressedStore,
  historyRef: string,
  partition: CasPartition | 'any' = 'any',
): Promise<readonly ReplayHistoryHeader[]> {
  const index = await readReplayHistoryIndex(cas, historyRef, partition)
  return (await readHeaderEntries(cas, index, partition)).map(headerOf).sort(compareHeaders)
}

/**
 * Coverage membership: is `opId` in the history at `historyRef`? Reads the root and the map path
 * the id hashes to; never a signed body. A history ref is the coverage of a replay derivation
 * (its cumulative `history` input) and of the snapshot that carries it.
 */
export async function replayHistoryHas(
  cas: ContentAddressedStore, historyRef: string, opId: string, partition: CasPartition | 'any' = 'any',
): Promise<boolean> {
  return (await replayHistoryHeader(cas, historyRef, opId, partition)) !== null
}

/** One op's header in a history (root + one map path), or null when it is not covered. */
export async function replayHistoryHeader(
  cas: ContentAddressedStore, historyRef: string, opId: string, partition: CasPartition | 'any' = 'any',
): Promise<ReplayHistoryHeader | null> {
  if (!HASH.test(opId)) return null
  const index = await readReplayHistoryIndex(cas, historyRef, partition)
  const item = await readOps(cas, () => HISTORY_OPS.getSync(cas, index.ops, opId, partition))
  return item === undefined ? null : headerOf(visibleIn(partition, item))
}

/** Every covered op id (sorted), from map headers only. */
export async function replayHistoryIds(cas: ContentAddressedStore, historyRef: string, partition: CasPartition | 'any' = 'any'): Promise<readonly string[]> {
  const index = await readReplayHistoryIndex(cas, historyRef, partition)
  return (await readHeaderEntries(cas, index, partition)).map(entry => entry.opId)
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

async function readCoverageWithDigest(
  cas: ContentAddressedStore,
  ref: string,
  partition: CasPartition | 'any' = 'any',
): Promise<{ readonly ids: readonly string[]; readonly digest: string | null }> {
  const hash = parseCasRef(ref)
  const bytes = await readBlobDag(cas, hash, partition, { maxBytes: COVERAGE_DECODE_LIMITS.maxBytes }).catch((error: unknown) => {
    if (error instanceof CasMissingNodeError) throw new MissingDependencyError(error.hash, 'cas')
    throw error
  })
  if (bytes === null) throw new MissingDependencyError(hash, 'cas')
  const raw = assertCanonicalCbor(bytes, COVERAGE_DECODE_LIMITS)
  if (raw instanceof Array && raw[0] === COVERAGE_FORMAT) {
    const items: readonly unknown[] = raw
    const count = items[1], digest = items[2], packed = items[3]
    if (raw.length !== 4 || typeof count !== 'bigint' || !(digest instanceof Uint8Array) || !(packed instanceof Uint8Array) ||
        packed.byteLength !== Number(count) * 32) throw new Error('COVERAGE_INVALID')
    const n = Number(count)
    const ids = new Array<string>(n)
    for (let i = 0; i < n; i++) {
      const id = bytesToHex(packed.subarray(i * 32, i * 32 + 32))
      if (i > 0 && ids[i - 1]! >= id) throw new Error('COVERAGE_INVALID')
      ids[i] = id
    }
    const computed = computeIncludedSetDigest(ids)
    if (computed !== bytesToHex(digest)) throw new Error('COVERAGE_INVALID')
    return { ids, digest: computed }
  }
  return { ids: await replayHistoryIds(cas, ref, partition), digest: null }
}

/** Covered op ids (sorted) of a coverage ref: a `chronolog-coverage/v1` blob or a history root. */
export async function readCoverageIds(cas: ContentAddressedStore, ref: string, partition: CasPartition | 'any' = 'any'): Promise<readonly string[]> {
  return (await readCoverageWithDigest(cas, ref, partition)).ids
}

/**
 * The exact covered op ids (sorted) a checkpoint payload signs: its public `coverageRef`, checked
 * against `includedSetDigest`. Missing CAS nodes throw `MissingDependencyError`.
 */
export async function readCheckpointCoverage(cas: ContentAddressedStore, payload: AdmissionCheckpointPayload, logId: string): Promise<readonly string[]> {
  if (!hasCheckpointCoverage(payload) || payload.logId !== logId) throw new Error('CHECKPOINT_COVERAGE_INVALID')
  const { ids, digest } = await readCoverageWithDigest(cas, payload.coverageRef, 'public')
  if ((digest ?? computeIncludedSetDigest(ids)) !== payload.includedSetDigest) throw new Error('CHECKPOINT_COVERAGE_INVALID')
  return ids
}

/** Store a canonical bucketed binary operation map, sharing complete signed bodies and resource edges. */
export function putReplayHistory(cas: ContentAddressedStore, entries: readonly ReplayHistorySource[], partition: CasPartition = 'private'): Promise<string> {
  return extendReplayHistory(cas, null, entries, partition)
}

/** Extend a history by rewriting only the touched map paths, without reading old signed bodies. */
export async function extendReplayHistory(
  cas: ContentAddressedStore,
  baseHistoryRef: string | null,
  entries: readonly ReplayHistorySource[],
  partition: CasPartition = 'private',
): Promise<string> {
  if (entries.length > MAX_REPLAY_HISTORY_OPERATIONS) throw new Error('REPLAY_OPERATION_LIMIT')
  const allowed = partition === 'private' ? 'any' : 'public'
  const base = baseHistoryRef === null ? null : await readReplayHistoryIndex(cas, baseHistoryRef, allowed)
  const cores: OperationCore[] = []
  const records = new Map<string, HeaderEntry>()
  const bodies = new Map<string, PreparedCasNode>()

  for (const entry of entries) {
    if (!validContext(entry)) return invalidHistory()
    const { core, opId } = await verifySignedOperation(entry.signed)
    if (partition === 'public' && core.visibility === 'encrypted') throw new Error('REPLAY_HISTORY_PRIVATE_OPERATION')
    const context = core.encryptionContext
    if ((entry.group !== undefined && entry.group !== context?.group) || (entry.epoch !== undefined && entry.epoch !== context?.epoch)) {
      throw new Error('REPLAY_HISTORY_CONTEXT_MISMATCH')
    }
    cores.push(core)
    const id = bytesToHex(opId)
    const prepared = prepareCasNode(encodeCanonicalCbor([HISTORY_BODY_TAG, entry.signed.coreBytes, entry.signed.signature]), [])
    const record: HeaderEntry = {
      opId: id,
      sourceLogId: bytesToHex(core.logId),
      author: bytesToHex(core.author),
      authorTimestampMs: core.authorTimestampMs,
      visibility: core.visibility,
      ...(context === undefined ? {} : { group: context.group, epoch: context.epoch }),
      bodyHash: prepared.hash,
    }
    const existing = records.get(id) ?? await readOps(cas, () => HISTORY_OPS.getSync(cas, base?.ops ?? null, id, allowed))
    if (existing !== undefined) {
      if (existing.bodyHash !== record.bodyHash || existing.group !== record.group || existing.epoch !== record.epoch) {
        throw new Error('REPLAY_HISTORY_CONTEXT_CONFLICT')
      }
      continue
    }
    records.set(id, record)
    bodies.set(record.bodyHash, prepared)
  }

  const count = (base?.count ?? 0) + records.size
  if (count > MAX_REPLAY_HISTORY_OPERATIONS) throw new Error('REPLAY_OPERATION_LIMIT')
  for (const [hash, prepared] of bodies) if (await cas.putPrepared(prepared, partition) !== hash) return invalidHistory()
  const writer = collectingWriter()
  const ops = await readOps(cas, () => HISTORY_OPS.updateSync(cas, base?.ops ?? null, records, writer, allowed))
  await persistCasMapNodes(cas, writer.nodes.values(), partition)
  const resources = [...new Set([...(base?.resources ?? []), ...replayHistoryResourceHashes(cores)])].sort()
  const rootHash = await cas.put(
    encodeCanonicalCbor([HISTORY_ROOT_TAG, ops === null ? null : hexToBytes(ops), resources.map(hexToBytes)]),
    [...(ops === null ? [] : [ops]), ...resources],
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
  for (const item of await readHeaderEntries(cas, index, partition)) {
    const bodyNode = await cas.get(item.bodyHash, partition)
    if (bodyNode === null) throw new MissingDependencyError(item.bodyHash, 'cas')
    bytesRead += bodyNode.bytes.byteLength
    if (options.maxBytes !== undefined && bytesRead > options.maxBytes) throw new Error('REPLAY_HISTORY_BYTE_LIMIT')
    const raw = assertCanonicalCbor(bodyNode.bytes, DEFAULT_DECODE_LIMITS)
    if (!Array.isArray(raw) || raw.length !== 3 || raw[0] !== HISTORY_BODY_TAG ||
        !(raw[1] instanceof Uint8Array) || !(raw[2] instanceof Uint8Array) || raw[2].byteLength !== MLDSA65_SIGNATURE_BYTES) {
      return invalidHistory()
    }
    const signed: SignedOperation = { coreBytes: raw[1].slice(), signature: raw[2].slice() }
    const { core, opId } = await verifySignedOperation(signed)
    if (partition === 'public' && core.visibility !== 'public') throw new Error('REPLAY_HISTORY_PRIVATE_OPERATION')
    if (bytesToHex(opId) !== item.opId || bytesToHex(core.logId) !== item.sourceLogId ||
        bytesToHex(core.author) !== item.author || core.authorTimestampMs !== item.authorTimestampMs ||
        core.visibility !== item.visibility || item.group !== core.encryptionContext?.group ||
        item.epoch !== core.encryptionContext?.epoch) {
      return invalidHistory()
    }
    entries.push({
      core,
      opId,
      signed,
      ...(item.group === undefined ? {} : { group: item.group }),
      ...(item.epoch === undefined ? {} : { epoch: item.epoch }),
    })
  }
  if (entries.length !== index.count) throw new Error('REPLAY_HISTORY_COUNT_MISMATCH')
  entries.sort((a, b) => {
    if (a.core.authorTimestampMs !== b.core.authorTimestampMs) return a.core.authorTimestampMs < b.core.authorTimestampMs ? -1 : 1
    return compareBytes(a.core.author, b.core.author) || compareBytes(a.opId, b.opId)
  })
  if (JSON.stringify(replayHistoryResourceHashes(entries.map(entry => entry.core))) !== JSON.stringify(index.resources)) {
    throw new Error('REPLAY_HISTORY_RESOURCE_MISMATCH')
  }
  return entries
}
