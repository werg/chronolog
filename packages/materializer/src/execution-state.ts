import { assertCanonicalCbor, bytesToHex, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import type { ExecutionState, OperationCore } from '@chronolog/protocol'
import {
  casRef, lookupSharedMapSync, parseCasRef, putSharedMap, readSharedMap, readSharedValueSync,
  SharedValueMissingDependencyError, updateSharedMap,
  type CasPartition, type ContentAddressedStore, type SharedJsonValue, type SharedValueInput, type SharedValueReadOptions,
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
}

/** A leaf is indivisible; a history marker is retained only with its entire selected footprint. */
export interface ExecutionEffect {
  readonly kind: 'operation' | 'history'
  readonly topics: readonly string[]
}

export const EXECUTION_MAP_NAMES = ['outcomes', 'handles', 'effects', 'topicHeads', 'authorHeads', 'epochCounts', 'coverage'] as const
export type ExecutionMapName = typeof EXECUTION_MAP_NAMES[number]
export type ExecutionPartition = Readonly<Record<ExecutionMapName, string>>
export type ExecutionChanges = Partial<Readonly<Record<ExecutionMapName, Readonly<Record<string, SharedValueInput | undefined>>>>>

/** An immutable visible state view: public first, followed by at most one private group. */
export interface ExecutionStateView {
  readonly partitions: readonly { readonly id: string; readonly root: string }[]
}

const FORMAT = 'chronolog-execution/v1'
const HEX = /^[0-9a-f]{64}$/u
const DECIMAL = /^(?:0|[1-9][0-9]*)$/u
const readPartition = (id: string): CasPartition | 'any' => id === 'public' ? 'public' : 'any'
const writePartition = (id: string): CasPartition => id === 'public' ? 'public' : 'private'
const invalid = (): never => { throw new Error('EXECUTION_STATE_INVALID') }
interface CachedDescriptor { readonly maps: ExecutionPartition; readonly links: readonly string[] }
// Each descriptor has exactly seven fixed-size hashes; the entry bound also bounds retained bytes.
const descriptorCaches = new WeakMap<ContentAddressedStore, Map<string, CachedDescriptor>>()
const MAX_CACHED_DESCRIPTORS = 4096

// Handles depend only on these immutable tuple strings, never a CAS view or mutable core object.
// Bound both the number of entries and their retained UTF-16 text; oversized direct API inputs
// still hash normally but cannot displace the working set of protocol-bounded operation IDs.
const MAX_CACHED_HANDLES = 4096
const MAX_HANDLE_CACHE_BYTES = 4 * 1024 * 1024
const MAX_HANDLE_ENTRY_BYTES = 4096
const handleCache = new Map<string, { readonly digest: string; readonly bytes: number }>()
let handleCacheBytes = 0

function rememberDescriptor(cas: ContentAddressedStore, hash: string, descriptor: CachedDescriptor): void {
  let cache = descriptorCaches.get(cas)
  if (cache === undefined) { cache = new Map(); descriptorCaches.set(cas, cache) }
  cache.delete(hash)
  cache.set(hash, descriptor)
  if (cache.size > MAX_CACHED_DESCRIPTORS) cache.delete(cache.keys().next().value!)
}

/** Validate only the descriptor, never hydrate its map entries. */
export function readExecutionPartitionSync(cas: ContentAddressedStore, ref: string, partition: CasPartition | 'any' = 'any', options: SharedValueReadOptions = {}): ExecutionPartition {
  const hash = parseCasRef(ref)
  const node = cas.getSync(hash, partition)
  if (node === null) throw new SharedValueMissingDependencyError(hash, partition)
  options.onRead?.(node.bytes.byteLength)
  let decoded = descriptorCaches.get(cas)?.get(hash)
  if (decoded === undefined) {
    const raw = assertCanonicalCbor(node.bytes, DEFAULT_DECODE_LIMITS)
    if (!Array.isArray(raw) || raw.length !== EXECUTION_MAP_NAMES.length + 1 || raw[0] !== FORMAT) return invalid()
    const refs: string[] = []
    for (const value of raw.slice(1)) {
      if (!(value instanceof Uint8Array) || value.byteLength !== 32) return invalid()
      refs.push(bytesToHex(value))
    }
    decoded = {
      maps: Object.freeze(Object.fromEntries(EXECUTION_MAP_NAMES.map((name, index) => [name, casRef(refs[index]!)]))) as ExecutionPartition,
      links: [...new Set(refs)].sort(),
    }
  }
  const { maps, links } = decoded
  if (node.links.length !== links.length || node.links.some((link, i) => link !== links[i])) return invalid()
  rememberDescriptor(cas, hash, decoded)
  return maps
}

/** A bounded descriptor with explicit CAS links; unchanged map roots remain shared. */
export async function putExecutionPartition(cas: ContentAddressedStore, maps: ExecutionPartition, partition: CasPartition, options: { readonly staged?: boolean } = {}): Promise<string> {
  const hashes = EXECUTION_MAP_NAMES.map(name => parseCasRef(maps[name]))
  const links = [...new Set(hashes)].sort()
  const hash = await cas.put(encodeCanonicalCbor([FORMAT, ...hashes.map(hexToBytes)]), links, partition, options)
  rememberDescriptor(cas, hash, {
    maps: Object.freeze(Object.fromEntries(EXECUTION_MAP_NAMES.map((name, index) => [name, casRef(hashes[index]!)]))) as ExecutionPartition,
    links,
  })
  return casRef(hash)
}

/** Root-only visible view. Empty partitions require no CAS allocation or loading. */
export function executionView(state: ExecutionState, partition: string, privateLog: boolean): ExecutionStateView {
  const ids = privateLog && partition !== 'public' ? ['public', partition] : ['public']
  return { partitions: ids.flatMap(id => state[id] === undefined ? [] : [{ id, root: state[id] }]) }
}

export function allExecutionView(state: ExecutionState): ExecutionStateView {
  return { partitions: Object.keys(state).sort().map(id => ({ id, root: state[id]! })) }
}

function mapValue(cas: ContentAddressedStore, view: ExecutionStateView | null, map: ExecutionMapName, key: string, options: SharedValueReadOptions): SharedJsonValue | undefined {
  const partitions = view?.partitions ?? []
  for (let i = partitions.length - 1; i >= 0; i--) {
    const item = partitions[i]!
    const partition = readPartition(item.id)
    const descriptor = readExecutionPartitionSync(cas, item.root, partition, options)
    const found = lookupSharedMapSync(cas, descriptor[map], key, partition, options)
    if (found !== undefined) return readSharedValueSync(cas, found.ref, partition, options)
  }
  return undefined
}

export function executionValue(cas: ContentAddressedStore, view: ExecutionStateView | null, map: ExecutionMapName, key: string, options: SharedValueReadOptions = {}): SharedJsonValue | undefined {
  return mapValue(cas, view, map, key, options)
}

/** Hydrate just the paths a synchronous state read requests; absence remains an explicit dependency. */
export async function hydrateExecutionRead<T>(cas: ContentAddressedStore, read: () => T): Promise<T> {
  for (;;) {
    try { return read() } catch (error) {
      if (!(error instanceof SharedValueMissingDependencyError) || !await cas.ensureLoaded(error.hash, error.partition)) throw error
    }
  }
}

export function readExecutionValue(cas: ContentAddressedStore, view: ExecutionStateView | null, map: ExecutionMapName, key: string): Promise<SharedJsonValue | undefined> {
  return hydrateExecutionRead(cas, () => executionValue(cas, view, map, key))
}

export function readExecutionReceipt(cas: ContentAddressedStore, view: ExecutionStateView | null, opId: string): Promise<ExecutionReceipt | null> {
  return hydrateExecutionRead(cas, () => executionReceipt(cas, view, opId))
}

function object(value: SharedJsonValue | undefined): Readonly<Record<string, SharedJsonValue>> {
  if (value === undefined || value === null || typeof value !== 'object' || Array.isArray(value)) return invalid()
  return value as Readonly<Record<string, SharedJsonValue>>
}

function stamp(value: SharedJsonValue | undefined): ExecutionStamp {
  const record = object(value)
  if (Object.keys(record).length !== 4 || typeof record.generation !== 'number' || !Number.isSafeInteger(record.generation) || record.generation < 0 ||
      typeof record.opId !== 'string' || !HEX.test(record.opId) ||
      typeof record.author !== 'string' || !HEX.test(record.author) || typeof record.authorTimestampMs !== 'string' ||
      !DECIMAL.test(record.authorTimestampMs) || record.authorTimestampMs.length > 20) return invalid()
  return { generation: record.generation, opId: record.opId, author: record.author, authorTimestampMs: record.authorTimestampMs }
}

export function compareExecutionStamps(a: ExecutionStamp, b: ExecutionStamp): number {
  if (a.generation !== b.generation) return a.generation < b.generation ? -1 : 1
  const ta = BigInt(a.authorTimestampMs), tb = BigInt(b.authorTimestampMs)
  return ta < tb ? -1 : ta > tb ? 1 : a.author < b.author ? -1 : a.author > b.author ? 1 : a.opId < b.opId ? -1 : a.opId > b.opId ? 1 : 0
}

export function executionReceipt(cas: ContentAddressedStore, view: ExecutionStateView | null, opId: string, options: SharedValueReadOptions = {}): ExecutionReceipt | null {
  const value = mapValue(cas, view, 'outcomes', opId, options)
  if (value === undefined) return null
  return parseExecutionReceipt(opId, value)
}

/** Validate already materialized metadata without another shared-map read. */
export function parseExecutionReceipt(opId: string, value: SharedJsonValue): ExecutionReceipt {
  const record = object(value)
  const topics = record.topics
  if (Object.keys(record).length !== 6 || (record.outcome !== 'accepted' && record.outcome !== 'rejected') ||
      (record.code !== null && typeof record.code !== 'string') || typeof record.logId !== 'string' || !HEX.test(record.logId) ||
      typeof record.operationId !== 'string' || !Array.isArray(topics) || topics.some((topic, i) =>
        typeof topic !== 'string' || (i > 0 && String(topics[i - 1]) >= topic))) return invalid()
  const order = stamp(record.stamp)
  if (order.opId !== opId) return invalid()
  return { outcome: record.outcome, code: record.code, stamp: order, topics: record.topics as readonly string[], logId: record.logId, operationId: record.operationId }
}

export function executionTopicHead(cas: ContentAddressedStore, view: ExecutionStateView | null, topic: string, options: SharedValueReadOptions = {}): string | null {
  const value = mapValue(cas, view, 'topicHeads', topic, options)
  if (value === undefined) return null
  if (typeof value !== 'string' || !HEX.test(value)) return invalid()
  return value
}

/** Compare public and group-local registers without ever mutating a hidden group's state. */
export function executionAuthorHead(cas: ContentAddressedStore, view: ExecutionStateView | null, author: string, options: SharedValueReadOptions = {}): ExecutionStamp | null {
  let latest: ExecutionStamp | null = null
  for (const item of view?.partitions ?? []) {
    const value = mapValue(cas, { partitions: [item] }, 'authorHeads', author, options)
    if (value === undefined) continue
    const head = stamp(value)
    if (head.author !== author) return invalid()
    if (latest === null || compareExecutionStamps(head, latest) > 0) latest = head
  }
  return latest
}

/** Fixed-size canonical key, preserving the immutable original log namespace. */
export function executionHandle(logId: string, visibility: 'public' | 'encrypted', author: string, operationId: string): string {
  const tuple = JSON.stringify([logId, visibility, author, operationId])
  const hit = handleCache.get(tuple)
  if (hit !== undefined) {
    handleCache.delete(tuple)
    handleCache.set(tuple, hit)
    return hit.digest
  }
  const digest = bytesToHex(sha256Sync(utf8(tuple)))
  const bytes = 256 + tuple.length * 2 // digest, key text, and bounded per-entry bookkeeping
  if (bytes <= MAX_HANDLE_ENTRY_BYTES) {
    while (handleCache.size >= MAX_CACHED_HANDLES || handleCacheBytes + bytes > MAX_HANDLE_CACHE_BYTES) {
      const oldest = handleCache.keys().next().value!
      handleCacheBytes -= handleCache.get(oldest)!.bytes
      handleCache.delete(oldest)
    }
    handleCache.set(tuple, { digest, bytes })
    handleCacheBytes += bytes
  }
  return digest
}

export function coreExecutionHandle(core: OperationCore): string {
  return executionHandle(bytesToHex(core.logId), core.visibility, bytesToHex(core.author), core.operationId)
}

export function executionEffectKeys(core: OperationCore, opId: string): readonly string[] {
  return [`op:${opId}`, `handle:${coreExecutionHandle(core)}`]
}

export function executionEpochKey(logId: string, group: string, epoch: number): string {
  return `${logId}:${group}:${epoch}`
}

export function executionEpochCount(cas: ContentAddressedStore, state: ExecutionState, partition: string, key: string): number {
  const root = state[partition]
  if (root === undefined) return 0
  const value = mapValue(cas, { partitions: [{ id: partition, root }] }, 'epochCounts', key, {})
  if (value === undefined) return 0
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) return invalid()
  return value
}

export function executionCovered(cas: ContentAddressedStore, state: ExecutionState, partition: string, opId: string): boolean {
  const view = executionView(state, partition, true)
  const value = mapValue(cas, view, 'coverage', opId, {})
  if (value === undefined) return false
  if (value !== true) return invalid()
  return true
}

/** Apply a small operation delta by path-copying changed maps; untouched partitions are shared. */
export async function commitExecutionPartition(cas: ContentAddressedStore, state: ExecutionState, id: string, changes: ExecutionChanges, options: { readonly staged?: boolean } = {}): Promise<ExecutionState> {
  const partition = writePartition(id)
  const previous = state[id]
  let maps: ExecutionPartition
  if (previous === undefined) {
    const empty = await putSharedMap(cas, {}, partition, options)
    maps = Object.fromEntries(EXECUTION_MAP_NAMES.map(name => [name, empty])) as unknown as ExecutionPartition
  } else maps = readExecutionPartitionSync(cas, previous, readPartition(id))
  const updated = { ...maps }
  for (const name of EXECUTION_MAP_NAMES) {
    const delta = changes[name]
    if (delta !== undefined && Object.keys(delta).length > 0) updated[name] = await updateSharedMap(cas, maps[name], delta, partition, options)
  }
  return { ...state, [id]: await putExecutionPartition(cas, updated, partition, options) }
}

/** Explicit enumeration for tooling and fork planning only; consensus lookups remain logarithmic. */
export async function readExecutionMap(cas: ContentAddressedStore, root: string, map: ExecutionMapName, partition: CasPartition | 'any' = 'any'): Promise<Record<string, SharedJsonValue>> {
  const hash = parseCasRef(root)
  await cas.get(hash, partition)
  const descriptor = readExecutionPartitionSync(cas, root, partition)
  return readSharedMap(cas, descriptor[map], partition)
}
