import {
  bytesToHex,
  encodeCanonicalCbor,
  hashDomainSync,
  type CborValue,
} from '@chronolog/canonical'
import {
  canonicalJson,
  controlFamilyGroupOf,
  encodeCanonicalJsonCbor,
  isControlTopic,
  selfIdentifiedGroupOf,
  type ExecutionState,
  type JsonValue,
} from '@chronolog/protocol'
import { jsonDigest } from './json-tree.js'
import { contentResourceHashes } from '@chronolog/records'
import type { EmittedKernelEvent, KernelMaterializedCache } from './materialized-cache.js'

/** Control/public partition name (`$*` topics, and all topics on non-private logs). */
export const PUBLIC_PARTITION = 'public'
/** Default encryption group for private topics without an explicit `$reducers.topics[t].group`. */
export const DEFAULT_GROUP = 'default'

/** Topic -> bound key group (`$reducers.topics[t].group`), memoized per immutable `$reducers` value. */
const groupBindingsMemo = new WeakMap<object, ReadonlyMap<string, string>>()

export function groupBindingsOf(reducersRaw: JsonValue | undefined): ReadonlyMap<string, string> {
  if (reducersRaw === null || reducersRaw === undefined || typeof reducersRaw !== 'object') return new Map()
  const hit = groupBindingsMemo.get(reducersRaw)
  if (hit !== undefined) return hit
  const out = new Map<string, string>()
  const topics = (reducersRaw as Readonly<Record<string, JsonValue>>).topics
  if (topics !== null && topics !== undefined && typeof topics === 'object' && !Array.isArray(topics)) {
    for (const [name, b] of Object.entries(topics as Readonly<Record<string, JsonValue>>)) {
      const group = b !== null && typeof b === 'object' && !Array.isArray(b) ? (b as Readonly<Record<string, JsonValue>>).group : undefined
      if (typeof group === 'string' && group.length > 0) out.set(name, group)
    }
  }
  groupBindingsMemo.set(reducersRaw, out)
  return out
}

/** Key group whose encrypted ops alone may write `topic` (from `$reducers`, self-identifying prefix, or `'default'`). */
export function groupOfTopic(topics: Readonly<Record<string, JsonValue>>, topic: string): string {
  return groupBindingsOf(topics.$reducers).get(topic) ?? selfIdentifiedGroupOf(topic) ?? DEFAULT_GROUP
}

export function extractCasHashes(value: JsonValue, out: Set<string>): void {
  for (const hash of contentResourceHashes([value])) out.add(hash)
}

export function extractReducerCasHashes(topics: Readonly<Record<string, JsonValue>>, out: Set<string>): void {
  if (topics.$reducers !== undefined) extractCasHashes(topics.$reducers, out)
  for (const [name, value] of Object.entries(topics)) {
    if (controlFamilyGroupOf('reducers', name) !== null && value !== undefined) extractCasHashes(value, out)
  }
}

/**
 * Content hash of one topic state: the Merkle hash of `json-tree.ts` (domain `topic`), memoized
 * per container so a new state costs only its new containers.
 */
export function topicHashOf(value: JsonValue): string {
  return jsonDigest(value).hash
}

/**
 * Partition of a topic: `public` for `$*` control topics (and for every topic of a non-private log),
 * otherwise the key group the topic is bound to. A partition's state is written only by operations
 * of the same partition, so its root depends only on public ops plus that partition's ops.
 */
export function partitionOfTopic(privateLog: boolean, topics: Readonly<Record<string, JsonValue>>, topic: string): string {
  if (!privateLog || isControlTopic(topic)) return PUBLIC_PARTITION
  return groupOfTopic(topics, topic)
}

/** Root of one partition: its id plus the content hashes of its topics. */
export function partitionStateRoot(partition: string, entries: readonly (readonly [string, string])[], executionRoot: string | undefined): string {
  const payload = encodeCanonicalCbor(['chronolog-state/v2', partition, new Map<string, CborValue>(entries.map(([name, hash]) => [name, hash])), executionRoot ?? null])
  return bytesToHex(hashDomainSync('partitionState', payload))
}

/**
 * Complete partition roots bind application topics and the explicit execution state needed by
 * the next transition. No consensus metadata is supplied by a historical operation index.
 */
export function partitionRootsOf(
  privateLog: boolean,
  topics: Readonly<Record<string, JsonValue>>,
  topicHashes: ReadonlyMap<string, string>,
  executionState: ExecutionState,
): Map<string, string> {
  const byPartition = new Map<string, [string, string][]>()
  for (const name of [...topicHashes.keys()].sort()) {
    const partition = partitionOfTopic(privateLog, topics, name)
    let list = byPartition.get(partition)
    if (list === undefined) { list = []; byPartition.set(partition, list) }
    list.push([name, topicHashes.get(name)!])
  }
  const out = new Map<string, string>()
  for (const partition of [...new Set([...byPartition.keys(), ...Object.keys(executionState)])].sort()) {
    out.set(partition, partitionStateRoot(partition, byPartition.get(partition) ?? [], executionState[partition]))
  }
  return out
}

/** Commitment over a per-partition map (`state` roots or `history` digests). */
export function combineRoots(domain: 'state' | 'history', roots: ReadonlyMap<string, string>): string {
  const names = [...roots.keys()].sort()
  const payload = encodeCanonicalCbor(new Map<string, CborValue>(names.map(name => [name, roots.get(name)!])))
  return bytesToHex(hashDomainSync(domain, payload))
}

export function stateRootFromHashes(privateLog: boolean, topics: Readonly<Record<string, JsonValue>>, topicHashes: ReadonlyMap<string, string>, executionState: ExecutionState): string {
  return combineRoots('state', partitionRootsOf(privateLog, topics, topicHashes, executionState))
}

export function computeTopicHashes(topics: Readonly<Record<string, JsonValue>>): Map<string, string> {
  const out = new Map<string, string>()
  for (const [name, value] of Object.entries(topics)) out.set(name, topicHashOf(value))
  return out
}

/** Commitment over every topic's content hash, grouped by partition (CRDT contract §4 `stateRoot`). */
export function computeStateRoot(topics: Readonly<Record<string, JsonValue>>, privateLog: boolean, executionState: ExecutionState = {}): string {
  return stateRootFromHashes(privateLog, topics, computeTopicHashes(topics), executionState)
}

/** Per-partition state roots of a topic map (CRDT contract §4 `partitionRoots`). */
export function computePartitionRoots(topics: Readonly<Record<string, JsonValue>>, privateLog: boolean, executionState: ExecutionState = {}): Record<string, string> {
  return Object.fromEntries(partitionRootsOf(privateLog, topics, computeTopicHashes(topics), executionState))
}

/** Combined state root over per-partition state roots (CRDT contract §4 `stateRoot`). */
export function combineStateRoots(roots: Readonly<Record<string, string>> | ReadonlyMap<string, string>): string {
  return combineRoots('state', roots instanceof Map ? roots : new Map(Object.entries(roots)))
}

/** Combined history digest over per-partition rolling digests (CRDT contract §4 `historyDigest`). */
export function combineHistoryDigests(digests: Readonly<Record<string, string>> | ReadonlyMap<string, string>): string {
  return combineRoots('history', digests instanceof Map ? digests : new Map(Object.entries(digests)))
}

export function advanceHistoryDigest(
  partition: string,
  prev: string,
  opId: string,
  outcome: 'accepted' | 'rejected',
  rejectionCode: string | null,
  events: readonly EmittedKernelEvent[],
): string {
  const eventsBytes = encodeCanonicalJsonCbor(
    events.map(e => ({ id: e.id, o: e.eventOrdinal, t: e.topic, p: e.payload })),
  )
  const payload = encodeCanonicalCbor([partition, prev, opId, outcome, rejectionCode ?? '', eventsBytes])
  return bytesToHex(hashDomainSync('partitionHistory', payload))
}

/** Evidence accumulates across epochs; only each individual record is a bounded JSON payload. */
export function sameBoundedJsonEntries(actual: unknown, expected: readonly JsonValue[]): boolean {
  if (!Array.isArray(actual) || actual.length !== expected.length || Reflect.ownKeys(actual).length !== actual.length + 1) return false
  for (let i = 0; i < expected.length; i++) {
    const entry = Object.getOwnPropertyDescriptor(actual, i)
    if (entry === undefined || !('value' in entry) || entry.enumerable !== true) return false
    try {
      if (canonicalJson(entry.value as JsonValue) !== canonicalJson(expected[i]!)) return false
    } catch { return false }
  }
  return true
}

export function topicNamesOf(reducersRaw: JsonValue | undefined): Set<string> {
  if (reducersRaw === null || reducersRaw === undefined || typeof reducersRaw !== 'object' || Array.isArray(reducersRaw)) return new Set()
  const topics = (reducersRaw as Readonly<Record<string, JsonValue>>).topics
  return topics !== null && topics !== undefined && typeof topics === 'object' && !Array.isArray(topics) ? new Set(Object.keys(topics)) : new Set()
}

export function validDigestMap(raw: unknown): raw is Readonly<Record<string, string>> {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return false
  return Object.values(raw as Record<string, unknown>).every(v => typeof v === 'string' && /^[0-9a-f]{64}$/u.test(v))
}

/** Availability roots declared by a complete local cache; no graph traversal or execution. */
export function materializedCacheRoots(cache: KernelMaterializedCache): ReadonlySet<string> {
  const roots = new Set<string>(cache.retainedRoots)
  for (const ref of cache.observationEvidence ?? []) roots.add(ref.slice(11))
  extractCasHashes(cache.topics, roots)
  for (const ref of Object.values(cache.executionState)) roots.add(ref.slice(11))
  for (const hash of cache.archive ?? []) roots.add(hash)
  for (const checkpoint of cache.checkpoints ?? []) roots.add(checkpoint.hash)
  return roots
}
