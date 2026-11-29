import { perfCount, perfTimeAsync } from '@chronolog/canonical'
import {
  bytesToHex,
  CanonicalError,
  decodeCanonicalCbor,
  DEFAULT_DECODE_LIMITS,
  encodeCanonicalCbor,
  hashDomainSync,
  hexToBytes,
  type CborValue,
} from '@chronolog/canonical'
import {
  assertValidReducersConfig,
  canonicalJson,
  compareOperationOrder,
  decodeLogGenesis,
  encodeCanonicalJsonCbor,
  encodeLogGenesis,
  genesisLogId,
  genesisLineage,
  verifyImportedOperation,
  verifyBranchOrigin,
  isControlTopic,
  normalizeJsonValue,
  PRIVATE_SEALS_PREFIX,
  operationIdDigest,
  ProtocolError,
  type LogGenesis,
  type JsonValue,
  type OperationAssumption,
  type OperationCore,
  type OperationVisibility,
  type ImportedOperation,
  type ReducersConfig,
} from '@chronolog/protocol'
import type { CasPartition, ContentAddressedStore } from '@chronolog/records'
import { jsonDigest } from './json-tree.js'
import { traceCasReads, type CasReadDependency } from './cas-read-trace.js'
import { branchBootstrapGroups, verifyBranchInitialTopics } from './branch-bootstrap.js'
import { HistoryInclusionError, replayHistoryResourceHashes, resolveHistoryInclusion, type ReplayHistoryEntry, type ResolvedHistoryNode } from './history.js'
import { resolveFuel, resolvedModuleRef } from './fuel-policy.js'
import { SortedInputIndex, type SortedInputEntry } from './sorted-inputs.js'
import { STANDARD_MODULE_IMPORTS, STANDARD_MODULE_SOURCES } from './std-modules.js'
import { ReducerStuckError, UNMETERED_FUEL } from './wasm-sandbox.js'
import type { EmittedKernelEvent, KernelMaterializedCache, KernelOperationOutcome } from './materialized-cache.js'
export type { EmittedKernelEvent, KernelMaterializedCache, KernelOperationOutcome } from './materialized-cache.js'
import {
  MissingDependencyError,
  QuickJsSandbox,
  type QuickJsSandboxOptions,
  type ReducerInvocationResult,
  type ReducerInvocationInput,
} from './quickjs-sandbox.js'

/** One `$admission` signal rule resolved for a single author (first topic match decides). */
export interface AuthorSignalRule {
  readonly topicPattern: string
  readonly effect: 'allow' | 'deny'
  readonly maxTtlMs: number
  readonly allowRelay: boolean
}

/** Canonical-order fields of an operation, known before its core is (see `KernelOperationInput.load`). */
export interface KernelOperationOrder {
  readonly logId: Uint8Array
  readonly authorTimestampMs: bigint
  readonly author: Uint8Array
  readonly visibility: OperationVisibility
}

export interface KernelOperationInput {
  readonly opId: Uint8Array
  /** The operation core. On a deferred input (`load` set), reading it before `load()` resolves throws. */
  readonly core: OperationCore
  /**
   * Deferred input: the caller knows the op's order fields (`order`) but materializes its core only
   * on demand. The kernel sorts, diffs and restores caches with `order` alone and awaits `load()`
   * before evaluating the op; a rejected `load()` suspends the op as a missing dependency.
   */
  readonly order?: KernelOperationOrder
  readonly load?: () => Promise<void>
  /** Caller already verified opId === operationIdDigest(core); skips O(N) CBOR+SHA-256 re-verification on every materialize(). */
  readonly verified?: boolean
  /** Cached signed encryption group, used while deferred operation bytes are not loaded. */
  readonly group?: string
  /** Cached signed epoch. Consensus always uses `core.encryptionContext`, never transport metadata. */
  readonly epoch?: number
}

export interface KernelRevision {
  /** Combined commitment over every held partition's state root (`partitionRoots`). */
  readonly stateRoot: string
  /** Combined commitment over every held partition's rolling history digest. */
  readonly historyDigest: string
  readonly digest: string
  readonly view: 'local' | 'final'
  readonly orderLength: number
  /**
   * Order position from which outcomes and events are held: ops before it were folded from a
   * snapshot frontier (state only). A replica whose history replays to the same state reaches the
   * same `digest` with `eventsFrom: 0`, so readers that depend on events compare both.
   */
  readonly eventsFrom: number
}

interface RecordedOpOutcome {
  readonly outcome: 'accepted' | 'rejected'
  readonly visibility: OperationVisibility
  /** Key group of an encrypted op on a private log (null otherwise); scopes outcome visibility. */
  readonly group: string | null
}

type ApplyStep =
  | { readonly kind: 'done'; readonly outcome: KernelOperationOutcome }
  | { readonly kind: 'missing'; readonly dependency: string }
  | { readonly kind: 'stuck'; readonly stuck: KernelStuckOp }

/**
 * An op whose unmetered invocation ran past the LOCAL watchdog (`unmeteredWatchdogMs`). It has no
 * outcome: materialization halts before it (later ops wait) until an administrator quarantines it
 * (`$reducers` `{ quarantine: opId }`, authored before it in canonical order), or an earlier op
 * changes the state it runs against.
 */
export interface KernelStuckOp {
  readonly opId: string
  /** The topic whose binding was running (`$admission` for authorize/verify). */
  readonly topic: string
  readonly method: string
  readonly authorTimestampMs: bigint
}

/** Thrown out of an evaluation when an unmetered invocation is stopped by the watchdog. */
export class KernelStuckError extends Error {
  constructor(readonly opId: string, readonly topic: string, readonly method: string, readonly authorTimestampMs: bigint) {
    super(`KERNEL_STUCK:${opId}:${topic}`)
    this.name = 'KernelStuckError'
  }
}

/** Outcome code of an op an administrator quarantined (`$reducers.quarantined`). */
export const QUARANTINED_CODE = 'quarantined'

const quarantineSets = new WeakMap<object, ReadonlySet<string>>()
function quarantinedOf(config: ReducersConfig): ReadonlySet<string> | null {
  const list = config.quarantined
  if (list === undefined || list.length === 0) return null
  let set = quarantineSets.get(list)
  if (set === undefined) { set = new Set(list); quarantineSets.set(list, set) }
  return set
}

type TopicBindingConfig = ReducersConfig['topics'][string]

interface AssumptionFailure {
  readonly code: string
  readonly detail: string
  readonly checkIndex: number
}

/** Everything one operation's evaluation may observe (see TopicKernel#opView). */
interface OpView {
  readonly visible: (topic: string) => boolean
  readonly filter: (topics: Readonly<Record<string, JsonValue>>) => Readonly<Record<string, JsonValue>>
  readonly topicLastOpIds: Readonly<Record<string, string>>
  readonly authorLastOpIds: Readonly<Record<string, string>>
  readonly opOutcome: (opId: string) => 'accepted' | 'rejected' | null
  /** Public op on a private log (`$*` only). */
  readonly publicOnly: boolean
}

interface OpContext {
  readonly core: OperationCore
  readonly opIdHex: string
  readonly authorHex: string
  readonly view: OpView
  /** CAS partition reducers of this op write to. */
  readonly casPartition: CasPartition
  /** Verified source proof used only inside atomic history evaluation; never re-signed. */
  readonly source?: ImportedOperation
  readonly capabilityView?: ReducerInvocationInput['capabilityView']
  readonly preAuthorized?: boolean
}

interface CommitCandidate {
  readonly kind: 'commit'
  readonly topics: Record<string, JsonValue>
  readonly hashes: ReadonlyMap<string, string>
  readonly events: readonly EmittedKernelEvent[]
  readonly importReceipts?: readonly string[]
}

type EvaluateResult = CommitCandidate | { readonly kind: 'rejected'; readonly code: string; readonly detail?: string }

/**
 * Interpret an authorize/verify result: null when allowed (including a module that does not export
 * the method), otherwise the rejection. `false` or `{ ok: false, code?, detail? }` deny.
 */
function decisionDenial(
  res: ReducerInvocationResult,
  method: 'authorize' | 'authorizeLogTarget' | 'verify',
  defaultCode: string,
): { readonly kind: 'rejected'; readonly code: string; readonly detail?: string } | null {
  if (!res.ok) {
    if (res.code === `vm:missing_method:${method}`) return null
    return { kind: 'rejected', code: res.code, ...(res.detail === undefined ? {} : { detail: res.detail }) }
  }
  if (res.value === false) return { kind: 'rejected', code: defaultCode }
  if (res.value !== null && typeof res.value === 'object' && !Array.isArray(res.value)) {
    const obj = res.value as Readonly<Record<string, JsonValue>>
    if (obj.ok === false) {
      return {
        kind: 'rejected',
        code: typeof obj.code === 'string' && obj.code.length > 0 ? obj.code : defaultCode,
        ...(typeof obj.detail === 'string' ? { detail: obj.detail } : {}),
      }
    }
  }
  return null
}

/** The public partition: `$*` control topics and public operations (every topic on non-private logs). */
export const PUBLIC_PARTITION = 'public'
const DEFAULT_GROUP = 'default'

/** Wall-clock budget of one uninterrupted replay slice (a scheduling hint only, never consensus input). */
const REPLAY_SLICE_MS = 20

/** Resolvers waiting for the shared yield channel (one message per waiting replay). */
const yieldWaiters: (() => void)[] = []
let yieldChannel: MessageChannel | null = null

/**
 * Let timers, I/O, messages and other tasks run: a plain FIFO macrotask (`setImmediate`, else a
 * `MessageChannel` message, else `setTimeout`). Never `scheduler.yield()`: its continuation is
 * prioritized over other queued tasks, so a worker's port messages (a tab's `readView`, queries)
 * would wait for the whole replay, such as a background snapshot verification.
 */
function yieldToEventLoop(): Promise<void> {
  const immediate = (globalThis as { setImmediate?: (fn: () => void) => unknown }).setImmediate
  if (typeof immediate === 'function') return new Promise(resolve => { immediate(resolve) })
  if (typeof MessageChannel === 'function') {
    return new Promise(resolve => {
      if (yieldChannel === null) {
        const channel = new MessageChannel()
        channel.port1.onmessage = () => {
          const waiter = yieldWaiters.shift()
          waiter?.()
        }
        yieldChannel = channel
      }
      yieldWaiters.push(resolve)
      yieldChannel.port2.postMessage(null)
    })
  }
  return new Promise(resolve => { setTimeout(resolve, 0) })
}

/** Topic -> bound key group (`$reducers.topics[t].group`), memoized per immutable `$reducers` value. */
const groupBindingsMemo = new WeakMap<object, ReadonlyMap<string, string>>()
function groupBindingsOf(reducersRaw: JsonValue | undefined): ReadonlyMap<string, string> {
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

/** Key group whose encrypted ops alone may write `topic` (from `$reducers`; `default` when unbound). */
function groupOfTopic(topics: Readonly<Record<string, JsonValue>>, topic: string): string {
  return groupBindingsOf(topics.$reducers).get(topic) ?? DEFAULT_GROUP
}

/** `$keys.groups[group]` record, or null. */
function keyGroupOf(topics: Readonly<Record<string, JsonValue>>, group: string): Readonly<Record<string, JsonValue>> | null {
  const keys = topics.$keys
  if (keys === null || keys === undefined || typeof keys !== 'object' || Array.isArray(keys)) return null
  const groups = (keys as Readonly<Record<string, JsonValue>>).groups
  if (groups === null || groups === undefined || typeof groups !== 'object' || Array.isArray(groups)) return null
  const g = (groups as Readonly<Record<string, JsonValue>>)[group]
  return g !== null && g !== undefined && typeof g === 'object' && !Array.isArray(g) ? (g as Readonly<Record<string, JsonValue>>) : null
}

/** `$keys.groups[group].policy.maxOpsPerEpoch` as a positive safe integer, or null when no budget is set. */
function maxOpsPerEpochOf(topics: Readonly<Record<string, JsonValue>>, group: string): number | null {
  const policy = keyGroupOf(topics, group)?.policy
  if (policy === null || policy === undefined || typeof policy !== 'object' || Array.isArray(policy)) return null
  const max = (policy as Readonly<Record<string, JsonValue>>).maxOpsPerEpoch
  return typeof max === 'number' && Number.isSafeInteger(max) && max >= 1 ? max : null
}

/** Private-log `authorLastOpIds` key: last op of `author` among ops of `group` (newer than its last public op). */
function groupAuthorKey(group: string, author: string): string {
  return `${group}:${author}`
}

/**
 * Cheap positional snapshot. Topic values are immutable (never mutated in place), so a snapshot
 * is a shallow copy of the topic record plus the lengths of the append-only seen/outcome logs.
 */
export interface KernelSnapshot {
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly topicHashes: ReadonlyMap<string, string>
  readonly topicLastOpIds: ReadonlyMap<string, string>
  readonly authorLastOpIds: ReadonlyMap<string, string>
  readonly publicAuthorLastOpIds: ReadonlyMap<string, string>
  readonly epochOpCounts: ReadonlyMap<string, number>
  readonly seenLength: number
  readonly historyDigests: ReadonlyMap<string, string>
  readonly stateRoot: string
  readonly orderLength: number
}

/** Append-only keyed log that can be truncated back to an earlier length (O(removed)). */
class AppendLog<V> {
  readonly keys: string[] = []
  readonly #map = new Map<string, { readonly value: V; readonly pos: number }>()
  get length(): number { return this.keys.length }
  has(key: string): boolean { return this.#map.has(key) }
  get(key: string): V | undefined { return this.#map.get(key)?.value }
  /** Value only if it was appended at a position below `limit`. */
  getBefore(key: string, limit: number): V | undefined {
    const entry = this.#map.get(key)
    return entry !== undefined && entry.pos < limit && this.keys[entry.pos] === key ? entry.value : undefined
  }
  /** Position of `key` if present below `limit`. */
  positionBefore(key: string, limit: number): number | undefined {
    const entry = this.#map.get(key)
    return entry !== undefined && entry.pos < limit && this.keys[entry.pos] === key ? entry.pos : undefined
  }
  add(key: string, value: V): void {
    if (this.#map.has(key)) return
    this.#map.set(key, { value, pos: this.keys.length }); this.keys.push(key)
  }
  truncate(length: number): void {
    while (this.keys.length > length) {
      const key = this.keys.pop()!
      const entry = this.#map.get(key)
      if (entry !== undefined && entry.pos >= length) this.#map.delete(key)
    }
  }
  clear(): void { this.keys.length = 0; this.#map.clear() }
  clone(length = this.keys.length): AppendLog<V> {
    const out = new AppendLog<V>()
    for (let i = 0; i < length; i++) out.add(this.keys[i]!, this.#map.get(this.keys[i]!)!.value)
    return out
  }
}

interface KernelMutableState {
  topics: Record<string, JsonValue>
  topicHashes: Map<string, string>
  seen: AppendLog<true>
  outcomes: AppendLog<RecordedOpOutcome>
  topicLastOpIds: Map<string, string>
  authorLastOpIds: Map<string, string>
  publicAuthorLastOpIds: Map<string, string>
  /** Private logs: `${group}:${epoch}` -> accepted encrypted ops (per-group `policy.maxOpsPerEpoch`). */
  epochOpCounts: Map<string, number>
  /** Rolling history digest per partition (see `partitionOfTopic`). */
  historyDigests: Map<string, string>
  stateRoot: string
}

export interface KernelMaterializeResult {
  readonly revision: KernelRevision
  readonly outcomes: readonly KernelOperationOutcome[]
  /** Outcomes before this index are unchanged (same objects) since the previous materialize. */
  readonly replayedFrom?: number
  readonly pendingDependencies: readonly string[]
  readonly skippedOpIds: readonly string[]
  /** The op materialization halted at because the local watchdog stopped it (no outcome). */
  readonly stuck?: KernelStuckOp
}

export interface TopicKernelOptions extends QuickJsSandboxOptions {
  readonly genesis: LogGenesis | Uint8Array
  readonly cas: ContentAddressedStore
  /** When true (e.g. blind Cloudflare Worker), only public-control operations are replayed. */
  readonly blindHostMode?: boolean
  /** Decrypted branch-origin partitions, verified against the immutable genesis commitments. */
  readonly branchInitialTopics?: Readonly<Record<string, JsonValue>>
  readonly snapshotInterval?: number
  readonly policyContextDigest?: string
  /**
   * Wall-clock length of one uninterrupted replay slice before yielding to the event loop
   * (default 20 ms). A scheduling hint only; background verifiers use a shorter one so reads that
   * arrive meanwhile wait at most that long.
   */
  readonly replaySliceMs?: number
  /**
   * Evaluations of public ops shared by the kernels of one replica (same CAS): on a private log a
   * public op sees only `$*` state, public CAS and public history, so its evaluation is a function
   * of the op and the public partition before it. The kernel that folds it first records it; the
   * others (the main kernel after the control kernel) replay the record instead of re-running
   * `$admission.authorize`, the reducers and `verify` in QuickJS.
   */
  readonly publicEvaluations?: PublicEvaluationStore
}

/** One recorded public-op evaluation: the `$*` topics it changed, or its rejection. */
export type PublicEvaluation =
  | { readonly kind: 'commit'; readonly changed: Readonly<Record<string, JsonValue>>; readonly removed: readonly string[]; readonly hashes: ReadonlyMap<string, string>; readonly events: readonly EmittedKernelEvent[]; readonly dependencies: readonly CasReadDependency[] }
  | { readonly kind: 'rejected'; readonly code: string; readonly detail?: string; readonly dependencies: readonly CasReadDependency[] }

/** Bounded store of public-op evaluations shared by a replica's kernels (`createPublicEvaluationStore`). */
export interface PublicEvaluationStore {
  get(key: string): PublicEvaluation | undefined
  set(key: string, value: PublicEvaluation): void
}

export function createPublicEvaluationStore(maxEntries = 2048): PublicEvaluationStore {
  const entries = new Map<string, PublicEvaluation>()
  return {
    get: key => entries.get(key),
    set(key, value) {
      if (entries.size >= maxEntries) entries.delete(entries.keys().next().value!)
      entries.set(key, value)
    },
  }
}

const ZERO_HASH = '0'.repeat(64)

/** Per-input memo: hex op id and whether this input object already passed id/log validation. */
const inputMeta = new WeakMap<KernelOperationInput, { readonly opIdHex: string; readonly logIdHex: string }>()
/** Order fields of an input: its declared `order` (deferred inputs) or its core. */
export function operationOrderOf(item: KernelOperationInput): KernelOperationOrder {
  return item.order ?? item.core
}

/** Canonical-order comparison of two kernel inputs (never loads a deferred core). */
export function compareInputOrder(a: KernelOperationInput, b: KernelOperationInput): number {
  const x = operationOrderOf(a), y = operationOrderOf(b)
  return compareOperationOrder(
    { authorTimestampMs: x.authorTimestampMs, author: x.author, opId: a.opId },
    { authorTimestampMs: y.authorTimestampMs, author: y.author, opId: b.opId },
  )
}

function metaOf(item: KernelOperationInput): { readonly opIdHex: string; readonly logIdHex: string } {
  let meta = inputMeta.get(item)
  if (meta === undefined) {
    const opIdHex = bytesToHex(item.opId)
    if (item.verified !== true && bytesToHex(operationIdDigest(item.core)) !== opIdHex) throw new Error('KERNEL_OP_ID_MISMATCH')
    meta = { opIdHex, logIdHex: bytesToHex(operationOrderOf(item).logId) }
    inputMeta.set(item, meta)
  }
  return meta
}

function seenOpKey(visibility: OperationVisibility, authorHex: string, operationId: string): string {
  return `${visibility}:${authorHex}:${operationId}`
}

/** Commit an idempotency key set as one CAS node (only at snapshot/checkpoint export, never per op). */
function hashSeenOpsSet(seen: Iterable<string>, cas: ContentAddressedStore, partition: CasPartition): string {
  const sorted = [...seen].sort()
  const bytes = encodeCanonicalCbor(sorted)
  return cas.putSync(bytes, [], partition)
}

/**
 * Content hash of one topic state: the Merkle hash of `json-tree.ts` (domain `topic`), memoized
 * per container so a new state costs only its new containers.
 */
function topicHashOf(value: JsonValue): string {
  return jsonDigest(value).hash
}

/**
 * Partition of a topic: `public` for `$*` control topics (and for every topic of a non-private log),
 * otherwise the key group the topic is bound to. A partition's state is written only by operations
 * of the same partition, so its root depends only on public ops plus that partition's ops.
 */
function partitionOfTopic(privateLog: boolean, topics: Readonly<Record<string, JsonValue>>, topic: string): string {
  if (!privateLog || isControlTopic(topic)) return PUBLIC_PARTITION
  return groupOfTopic(topics, topic)
}

/** Root of one partition: its id plus the content hashes of its topics. */
function partitionStateRoot(partition: string, entries: readonly (readonly [string, string])[]): string {
  const payload = encodeCanonicalCbor([partition, new Map<string, CborValue>(entries.map(([name, hash]) => [name, hash]))])
  return bytesToHex(hashDomainSync('partitionState', payload))
}

/**
 * Per-partition state roots of a topic map (CRDT contract §4). Idempotency (seen-op) state is a
 * deterministic function of the ordered history (committed by the history digests), so it is not
 * folded into the per-op state root; snapshots/checkpoints carry `seenOpsRoot` explicitly.
 */
function partitionRootsOf(
  privateLog: boolean,
  topics: Readonly<Record<string, JsonValue>>,
  topicHashes: ReadonlyMap<string, string>,
): Map<string, string> {
  const byPartition = new Map<string, [string, string][]>()
  for (const name of [...topicHashes.keys()].sort()) {
    const partition = partitionOfTopic(privateLog, topics, name)
    let list = byPartition.get(partition)
    if (list === undefined) { list = []; byPartition.set(partition, list) }
    list.push([name, topicHashes.get(name)!])
  }
  const out = new Map<string, string>()
  for (const partition of [...byPartition.keys()].sort()) out.set(partition, partitionStateRoot(partition, byPartition.get(partition)!))
  return out
}

/** Commitment over a per-partition map (`state` roots or `history` digests). */
function combineRoots(domain: 'state' | 'history', roots: ReadonlyMap<string, string>): string {
  const names = [...roots.keys()].sort()
  const payload = encodeCanonicalCbor(new Map<string, CborValue>(names.map(name => [name, roots.get(name)!])))
  return bytesToHex(hashDomainSync(domain, payload))
}

function stateRootFromHashes(privateLog: boolean, topics: Readonly<Record<string, JsonValue>>, topicHashes: ReadonlyMap<string, string>): string {
  return combineRoots('state', partitionRootsOf(privateLog, topics, topicHashes))
}

function computeTopicHashes(topics: Readonly<Record<string, JsonValue>>): Map<string, string> {
  const out = new Map<string, string>()
  for (const [name, value] of Object.entries(topics)) out.set(name, topicHashOf(value))
  return out
}

/** Commitment over every topic's content hash, grouped by partition (CRDT contract §4 `stateRoot`). */
export function computeStateRoot(topics: Readonly<Record<string, JsonValue>>, privateLog: boolean): string {
  return stateRootFromHashes(privateLog, topics, computeTopicHashes(topics))
}

/** Per-partition state roots of a topic map (CRDT contract §4 `partitionRoots`). */
export function computePartitionRoots(topics: Readonly<Record<string, JsonValue>>, privateLog: boolean): Record<string, string> {
  return Object.fromEntries(partitionRootsOf(privateLog, topics, computeTopicHashes(topics)))
}

/** Combined state root over per-partition state roots (CRDT contract §4 `stateRoot`). */
export function combineStateRoots(roots: Readonly<Record<string, string>> | ReadonlyMap<string, string>): string {
  return combineRoots('state', roots instanceof Map ? roots : new Map(Object.entries(roots)))
}

/** Combined history digest over per-partition rolling digests (CRDT contract §4 `historyDigest`). */
export function combineHistoryDigests(digests: Readonly<Record<string, string>> | ReadonlyMap<string, string>): string {
  return combineRoots('history', digests instanceof Map ? digests : new Map(Object.entries(digests)))
}

function advanceHistoryDigest(
  partition: string,
  prev: string,
  opId: string,
  outcome: 'accepted' | 'rejected',
  rejectionCode: string | null,
  events: readonly EmittedKernelEvent[],
): string {
  const eventsBytes = encodeCanonicalJsonCbor(
    events.map(e => ({ o: e.eventOrdinal, t: e.topic, p: e.payload })),
  )
  const payload = encodeCanonicalCbor([partition, prev, opId, outcome, rejectionCode ?? '', eventsBytes])
  return bytesToHex(hashDomainSync('partitionHistory', payload))
}

function computeRevisionDigest(
  historyDigest: string,
  stateRoot: string,
  view: 'local' | 'final',
  policyContextDigest: string,
): string {
  const payload = encodeCanonicalCbor([historyDigest, stateRoot, view, policyContextDigest])
  return bytesToHex(hashDomainSync('revision', payload))
}

function topicNamesOf(reducersRaw: JsonValue | undefined): Set<string> {
  if (reducersRaw === null || reducersRaw === undefined || typeof reducersRaw !== 'object' || Array.isArray(reducersRaw)) return new Set()
  const topics = (reducersRaw as Readonly<Record<string, JsonValue>>).topics
  return topics !== null && topics !== undefined && typeof topics === 'object' && !Array.isArray(topics) ? new Set(Object.keys(topics)) : new Set()
}

function validDigestMap(raw: unknown): raw is Readonly<Record<string, string>> {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return false
  return Object.values(raw as Record<string, unknown>).every(v => typeof v === 'string' && /^[0-9a-f]{64}$/u.test(v))
}

function filterPublicTopics(topics: Readonly<Record<string, JsonValue>>): Record<string, JsonValue> {
  const out: Record<string, JsonValue> = {}
  for (const [k, v] of Object.entries(topics)) {
    if (isControlTopic(k)) out[k] = v
  }
  return out
}

function extractCasHashes(value: JsonValue, out: Set<string>): void {
  if (typeof value === 'string') {
    if (/^[0-9a-f]{64}$/u.test(value)) out.add(value)
    else if (value.startsWith('cas:sha256-') && value.length === 75) out.add(value.slice(11))
    return
  }
  if (Array.isArray(value)) {
    for (const item of value as readonly JsonValue[]) extractCasHashes(item, out)
    return
  }
  if (value !== null && typeof value === 'object') {
    for (const v of Object.values(value)) extractCasHashes(v, out)
  }
}

function extractRequiredCasHashes(value: JsonValue, out: Set<string>, key?: string): void {
  if (typeof value === 'string') {
    if (value.startsWith('cas:sha256-') && value.length === 75) out.add(value.slice(11))
    else if (key === 'dbRoot' && /^[0-9a-f]{64}$/u.test(value)) out.add(value)
    return
  }
  if (Array.isArray(value)) {
    for (const item of value as readonly JsonValue[]) extractRequiredCasHashes(item, out)
    return
  }
  if (value !== null && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) extractRequiredCasHashes(v, out, k)
  }
}

interface NormalizedSeals {
  readonly reducers: Readonly<Record<string, true>>
  readonly paths: Readonly<Record<string, Readonly<Record<string, 'frozen' | 'append-only'>>>>
}

function normalizeSealsState(raw: JsonValue | undefined): NormalizedSeals {
  const reducers: Record<string, true> = {}
  const paths: Record<string, Record<string, 'frozen' | 'append-only'>> = {}
  if (raw !== null && raw !== undefined && typeof raw === 'object' && !Array.isArray(raw)) {
    const obj = raw as Readonly<Record<string, JsonValue>>
    if (obj.reducers && typeof obj.reducers === 'object' && !Array.isArray(obj.reducers)) {
      for (const [k, v] of Object.entries(obj.reducers)) {
        if (v === true && k.length > 0) reducers[k] = true
      }
    }
    if (obj.paths && typeof obj.paths === 'object' && !Array.isArray(obj.paths)) {
      for (const [topic, rules] of Object.entries(obj.paths)) {
        if (!rules || typeof rules !== 'object' || Array.isArray(rules)) continue
        const clean: Record<string, 'frozen' | 'append-only'> = {}
        for (const [p, mode] of Object.entries(rules)) {
          if (p.length > 0 && (mode === 'frozen' || mode === 'append-only')) clean[p] = mode
        }
        if (Object.keys(clean).length > 0) paths[topic] = clean
      }
    }
  }
  return { reducers, paths }
}

function checkSealsMonotonicity(beforeRaw: JsonValue | undefined, afterRaw: JsonValue | undefined): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly detail: string } {
  const before = normalizeSealsState(beforeRaw)
  const after = normalizeSealsState(afterRaw)
  for (const topic of Object.keys(before.reducers)) {
    if (after.reducers[topic] !== true) {
      return { ok: false, code: 'seal:cannot_weaken', detail: `reducer:${topic}` }
    }
  }
  for (const [topic, rules] of Object.entries(before.paths)) {
    const afterRules = after.paths[topic]
    for (const [path, mode] of Object.entries(rules)) {
      const nextMode = afterRules?.[path]
      if (nextMode === undefined || (mode === 'frozen' && nextMode !== 'frozen')) {
        return { ok: false, code: 'seal:cannot_weaken', detail: `${topic}.${path}` }
      }
    }
  }
  return { ok: true }
}

/** Canonical identity of a value: its Merkle content hash, memoized per container (O(new containers)). */
function canonicalValueTag(val: JsonValue | undefined): string {
  if (val === undefined) return 'U'
  return `V:${jsonDigest(val).hash}`
}

const reducersConfigs = new WeakMap<object, { readonly config: ReducersConfig } | { readonly error: unknown }>()

/**
 * `assertValidReducersConfig`, memoized per `$reducers` state object (kernel topic states are
 * immutable, so one validation serves every op until `$reducers` itself changes).
 */
function reducersConfigOf(raw: JsonValue | undefined): ReducersConfig {
  if (raw === null || typeof raw !== 'object') return assertValidReducersConfig(raw)
  let memo = reducersConfigs.get(raw)
  if (memo === undefined) {
    try { memo = { config: assertValidReducersConfig(raw) } } catch (error) { memo = { error } }
    reducersConfigs.set(raw, memo)
  }
  if ('error' in memo) throw memo.error
  return memo.config
}

function readTopicPath(root: JsonValue | undefined, path: string): JsonValue | undefined {
  if (path === '*' || path === '') return root
  let cur: JsonValue | undefined = root
  for (const seg of path.split('.')) {
    if (cur === null || cur === undefined || typeof cur !== 'object' || Array.isArray(cur)) return undefined
    const rec = cur as Readonly<Record<string, JsonValue>>
    if (!Object.hasOwn(rec, seg)) return undefined
    cur = rec[seg]
  }
  return cur
}

/**
 * Deterministic identity of a topic's reducer binding, used by `$seals.reducers` pinning and the
 * `$admission.verify` presence memo. It is a pure function of `$reducers` (never of local CAS
 * contents): the binding's module reference, export and config plus the log-wide runtime
 * (engine + builtins) and the FULL import map, which is everything module resolution can consult
 * (`chronolog/*` overrides, package fallbacks to top-level imports, transitive bare specifiers).
 * Consequently a sealed reducer also freezes the import map; new topics can still be added with
 * direct `cas:sha256-...` module references in `$reducers.topics`.
 */
function reducerBindingTag(reducersRaw: JsonValue | undefined, topic: string): string {
  if (reducersRaw === undefined) return 'NONE'
  let cfg: ReducersConfig
  try { cfg = reducersConfigOf(reducersRaw) } catch { return 'INVALID' }
  const b = cfg.topics[topic]
  if (b === undefined) return 'UNBOUND'
  return canonicalValueTag({
    module: b.module,
    export: b.export ?? 'default',
    config: b.config ?? null,
    runtime: { js: cfg.runtime.js, builtins: cfg.runtime.builtins },
    imports: cfg.imports,
  })
}

/** The binding's own resolved module reference, export and config (diagnostics only). */
function directBindingTag(reducersRaw: JsonValue | undefined, topic: string): string {
  if (reducersRaw === undefined) return 'NONE'
  let cfg: ReducersConfig
  try { cfg = reducersConfigOf(reducersRaw) } catch { return 'INVALID' }
  const b = cfg.topics[topic]
  if (b === undefined) return 'UNBOUND'
  return canonicalValueTag({ module: cfg.imports[b.module] ?? b.module, export: b.export ?? 'default', config: b.config ?? null })
}

function checkSealsEnforced(
  beforeSealsRaw: JsonValue | undefined,
  beforeTopics: Readonly<Record<string, JsonValue>>,
  afterTopics: Readonly<Record<string, JsonValue>>,
): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly detail: string } {
  const seals = normalizeSealsState(beforeSealsRaw)
  const lockedReducers = Object.keys(seals.reducers)
  if (lockedReducers.length > 0 && beforeTopics.$reducers !== afterTopics.$reducers) {
    const violated = lockedReducers
      .filter(topic => reducerBindingTag(beforeTopics.$reducers, topic) !== reducerBindingTag(afterTopics.$reducers, topic))
      .sort()
    if (violated.length > 0) {
      // Report the sealed topics whose own module/export/config changed; fall back to every sealed
      // topic invalidated only by a shared import-map or runtime change.
      const direct = violated.filter(topic => directBindingTag(beforeTopics.$reducers, topic) !== directBindingTag(afterTopics.$reducers, topic))
      return { ok: false, code: 'seal:reducer_locked', detail: (direct.length > 0 ? direct : violated).join(',') }
    }
  }
  for (const [topic, rules] of Object.entries(seals.paths)) {
    if (beforeTopics[topic] === afterTopics[topic]) continue
    for (const [path, mode] of Object.entries(rules)) {
      const bVal = readTopicPath(beforeTopics[topic], path)
      const aVal = readTopicPath(afterTopics[topic], path)
      if (mode === 'frozen') {
        if (canonicalValueTag(bVal) !== canonicalValueTag(aVal)) {
          return { ok: false, code: 'seal:path_frozen', detail: `${topic}.${path}` }
        }
      } else {
        // append-only
        if (bVal === undefined || bVal === null) continue
        if (Array.isArray(bVal)) {
          if (!Array.isArray(aVal) || aVal.length < bVal.length) {
            return { ok: false, code: 'seal:path_append_only', detail: `${topic}.${path}` }
          }
          const bArr = bVal as readonly JsonValue[]
          const aArr = aVal as readonly JsonValue[]
          for (let i = 0; i < bArr.length; i++) {
            if (canonicalValueTag(bArr[i]) !== canonicalValueTag(aArr[i])) {
              return { ok: false, code: 'seal:path_append_only', detail: `${topic}.${path}[${i}]` }
            }
          }
        } else if (typeof bVal === 'object') {
          if (aVal === null || aVal === undefined || typeof aVal !== 'object' || Array.isArray(aVal)) {
            return { ok: false, code: 'seal:path_append_only', detail: `${topic}.${path}` }
          }
          const aObj = aVal as Readonly<Record<string, JsonValue>>
          for (const [k, v] of Object.entries(bVal)) {
            if (!Object.hasOwn(aObj, k) || canonicalValueTag(v) !== canonicalValueTag(aObj[k])) {
              return { ok: false, code: 'seal:path_append_only', detail: `${topic}.${path}.${k}` }
            }
          }
        } else if (canonicalValueTag(bVal) !== canonicalValueTag(aVal)) {
          return { ok: false, code: 'seal:path_append_only', detail: `${topic}.${path}` }
        }
      }
    }
  }
  return { ok: true }
}

/**
 * Standard modules whose module graph never imports `chronolog:sqlite` (scanned from the sources:
 * a module qualifies when it does not import SQLite and every standard module it imports qualifies).
 */
const SQLITE_FREE_STD_REFS: ReadonlySet<string> = (() => {
  const imports = new Map<string, string[]>()
  for (const [spec, src] of Object.entries(STANDARD_MODULE_SOURCES)) {
    imports.set(spec, [...src.matchAll(/from\s+'(chronolog[/:][a-z-]+)'/gu)].map(m => m[1]!))
  }
  const free = new Map<string, boolean>()
  const isFree = (spec: string, seen: Set<string>): boolean => {
    if (free.has(spec)) return free.get(spec)!
    if (seen.has(spec)) return true
    seen.add(spec)
    const deps = imports.get(spec)
    const ok = deps !== undefined && deps.every(d => d === 'chronolog:crypto' || d === 'chronolog:cas' || (d.startsWith('chronolog/') && isFree(d, seen)))
    free.set(spec, ok)
    return ok
  }
  const out = new Set<string>()
  for (const spec of imports.keys()) if (isFree(spec, new Set())) out.add(STANDARD_MODULE_IMPORTS[spec]!)
  return out
})()
const SPEC_OF_STD_REF: ReadonlyMap<string, string> = new Map(Object.entries(STANDARD_MODULE_IMPORTS).map(([spec, ref]) => [ref, spec]))

const controlSqliteMemo = new WeakMap<object, boolean>()
/**
 * Whether a control (`$*`) binding of this `$reducers` state could load `chronolog:sqlite`: false
 * only when every control binding, and every standard module those import through this import
 * map, is a SQLite-free standard module.
 */
export function controlMayUseSqlite(reducersRaw: JsonValue | undefined): boolean {
  if (reducersRaw === null || reducersRaw === undefined || typeof reducersRaw !== 'object') return true
  const hit = controlSqliteMemo.get(reducersRaw)
  if (hit !== undefined) return hit
  let result = false
  try {
    const config = reducersConfigOf(reducersRaw)
    for (const [topic, binding] of Object.entries(config.topics)) {
      if (!isControlTopic(topic)) continue
      const ref = resolvedModuleRef(config, binding)
      if (!SQLITE_FREE_STD_REFS.has(ref)) { result = true; break }
      // Every standard module the graph imports must resolve, through this import map, to a
      // SQLite-free standard source as well.
      const todo = [SPEC_OF_STD_REF.get(ref)!]
      const seen = new Set<string>()
      while (todo.length > 0 && !result) {
        const spec = todo.pop()!
        if (seen.has(spec)) continue
        seen.add(spec)
        for (const m of STANDARD_MODULE_SOURCES[spec]!.matchAll(/from\s+'(chronolog\/[a-z-]+)'/gu)) {
          const depRef = config.imports[m[1]!] ?? ''
          if (!SQLITE_FREE_STD_REFS.has(depRef)) { result = true; break }
          todo.push(SPEC_OF_STD_REF.get(depRef)!)
        }
      }
      if (result) break
    }
  } catch {
    result = true
  }
  controlSqliteMemo.set(reducersRaw, result)
  return result
}

/**
 * Chronolog Topic Kernel & Suffix-Replay Engine.
 * - Flat timestamp-ordered operation set: (authorTimestampMs, author, opId)
 * - Strict two-way public/encrypted control partition (blind-host equivalent)
 * - Scoped idempotency (visibility, author, operationId) in authenticated seenOpsRoot
 * - Per-partition rolling history digests + state roots, combined into historyDigest/stateRoot + revision.digest
 * - Fresh QuickJSContext per call + uncatchable MissingDependency suspension
 * - Key groups: an encrypted op only observes `$*` and its own group's partition (`$reducers.topics[t].group`)
 * - Consensus calls are bounded by genesis `limits.maxFuel` only (no wall clock)
 */
export class TopicKernel {
  readonly genesis: LogGenesis
  readonly genesisBytes: Uint8Array
  readonly logId: Uint8Array
  readonly logIdHex: string
  readonly cas: ContentAddressedStore
  readonly sandbox: QuickJsSandbox
  readonly blindHostMode: boolean
  readonly #snapshotInterval: number
  readonly #policyContextDigest: string
  readonly #excludedOpIds: ReadonlySet<string>
  readonly #missingBranchGroups: ReadonlyMap<string, string>

  #order: KernelOperationInput[] = []
  readonly #sortedInputs = new SortedInputIndex<KernelOperationInput>(compareInputOrder)
  readonly #replaySliceMs: number
  #outcomes: KernelOperationOutcome[] = []
  #topics: Record<string, JsonValue>
  #topicHashes: Map<string, string>
  /** Live idempotency log; `#committedSeenLength` is its committed prefix. */
  #seen = new AppendLog<true>()
  #committedSeenLength = 0
  /** Live outcome log, positionally aligned with `#order` (+ any restored base). */
  #outcomeLog = new AppendLog<RecordedOpOutcome>()
  #seenRootCache: { readonly length: number; readonly root: string } | null = null
  /** Set when a materialize threw mid-replay: the live logs no longer match committed state. */
  #logsDirty = false
  #topicLastOpIds = new Map<string, string>()
  /**
   * Non-private logs: author -> last accepted op. Private logs: `${group}:${author}` -> last accepted
   * encrypted op of that group, present only while newer than the author's last public op.
   */
  #authorLastOpIds = new Map<string, string>()
  #publicAuthorLastOpIds = new Map<string, string>()
  /** `${logId}:${group}:${epoch}` -> accepted encrypted ops in that signed encryption domain. */
  #epochOpCounts = new Map<string, number>()
  /** Rolling history digest per partition; `historyDigest` is their combined commitment. */
  #historyDigests = new Map<string, string>()
  #stateRoot: string
  #pendingDependencies = new Set<string>()
  #skippedOpIds = new Set<string>()
  #snapshots = new Map<number, KernelSnapshot>()
  /** All $reducers module/package CAS hashes ever activated in the current replay window (prevents GC from dropping intermediate upgrades). */
  #historicalReducerRoots = new Set<string>()
  readonly #immutableInputRoots = new Set<string>()
  readonly #operationInputRoots = new Set<string>()
  readonly #operationReadDependencies = new Map<string, readonly CasReadDependency[]>()
  #activeReadDependencies: Map<string, CasReadDependency> | null = null
  readonly #tracedCas: ContentAddressedStore
  #admissionReadDependencies: readonly CasReadDependency[] = []
  /** Every key group ever seen (monotonic superset; only used to retire group-scoped author entries). */
  #groupNames = new Set<string>([DEFAULT_GROUP])
  #frontierOpIds = new Set<string>()
  #frontierOrderLength = 0
  #frontierMaxTimestampMs = 0n
  readonly #genesisSnapshot: KernelSnapshot
  #cacheRestores = 0
  /** describe() results per topic, keyed by binding + reducers config + topic content hash. */
  #describeCache = new Map<string, JsonValue | undefined>()
  /** query() results keyed by the exact state they can observe (see #queryScope). */
  #queryCache = new Map<string, JsonValue>()
  /** Memoize whether a resolved $admission binding exports `verify` so logs without verify pay zero overhead. */
  #admissionHasVerify = new Map<string, boolean>()
  readonly #publicEvaluations: PublicEvaluationStore | undefined

  constructor(options: TopicKernelOptions) {
    this.genesisBytes = options.genesis instanceof Uint8Array
      ? options.genesis.slice()
      : encodeLogGenesis(options.genesis)
    this.genesis = decodeLogGenesis(this.genesisBytes)
    this.logId = genesisLogId(this.genesisBytes)
    this.logIdHex = bytesToHex(this.logId)
    this.#excludedOpIds = new Set(genesisLineage(this.genesis).excludedOpIds)
    this.cas = options.cas
    this.#tracedCas = traceCasReads(this.cas, dependency => this.#activeReadDependencies?.set(`${dependency.partition}:${dependency.hash}`, dependency))
    this.blindHostMode = options.blindHostMode ?? false
    this.#snapshotInterval = options.snapshotInterval ?? 16
    this.#policyContextDigest = options.policyContextDigest ?? ZERO_HASH
    this.#publicEvaluations = options.publicEvaluations
    this.#replaySliceMs = options.replaySliceMs ?? REPLAY_SLICE_MS
    this.sandbox = new QuickJsSandbox(options)

    this.#topics = this.blindHostMode
      ? filterPublicTopics(structuredClone(this.genesis.initialTopics))
      : structuredClone(this.genesis.initialTopics)
    const seed = this.blindHostMode ? {} : verifyBranchInitialTopics(this.genesis, options.branchInitialTopics ?? {})
    Object.assign(this.#topics, seed)
    const missing = new Map<string, string>()
    extractCasHashes(this.#topics, this.#immutableInputRoots)
    for (const signed of this.genesis.branch?.origins ?? []) {
      const origin = verifyBranchOrigin(signed).core
      this.#immutableInputRoots.add(origin.sourceHistoryRef.slice(11))
      this.#immutableInputRoots.add(origin.sourceDerivation.drvRef.slice(11))
      this.#immutableInputRoots.add(origin.sourceDerivation.outputRef.slice(11))
    }
    const seededGroups = new Set(Object.keys(seed).map(topic => groupOfTopic(this.genesis.initialTopics, topic)))
    for (const [group, descriptor] of Object.entries(branchBootstrapGroups(this.genesis))) {
      if (!seededGroups.has(group)) missing.set(group, descriptor.ref.slice(11))
    }
    this.#missingBranchGroups = missing
    this.#topicHashes = computeTopicHashes(this.#topics)
    this.#stateRoot = stateRootFromHashes(this.genesis.privateLog, this.#topics, this.#topicHashes)
    if (this.#topics.$reducers !== undefined) extractCasHashes(this.#topics.$reducers, this.#historicalReducerRoots)
    this.#genesisSnapshot = this.#captureSnapshot(0)
    this.#snapshots.set(0, this.#genesisSnapshot)
  }

  /** Accepted source effects already represented by this state, preserved by the seen-set CAS. */
  get consumedSourceOpIds(): readonly string[] {
    const ids = new Set(this.#excludedOpIds)
    for (const key of this.#seen.keys.slice(0, this.#committedSeenLength)) {
      const match = /^import:(?:public|encrypted):([0-9a-f]{64})$/u.exec(key)
      if (match !== null) ids.add(match[1]!)
    }
    return [...ids].sort()
  }

  /** Accepted authored operations in one immutable signed encryption domain. */
  epochOperationCount(logId: string, group: string, epoch: number): number {
    return this.#epochOpCounts.get(`${logId}:${group}:${epoch}`) ?? 0
  }

  /** Complete read trace of this live replay, or null when a restored frontier omitted the trace. */
  replayDependencies(): readonly CasReadDependency[] | null {
    if (this.#cacheRestores > 0 || this.#frontierOrderLength > 0 || this.#pendingDependencies.size > 0 || this.#stuck !== null || this.#outcomes.length !== this.#order.length) return null
    const dependencies = new Map(this.#admissionReadDependencies.map(dependency => [`${dependency.partition}:${dependency.hash}`, dependency]))
    for (const input of this.#order) {
      const reads = this.#operationReadDependencies.get(metaOf(input).opIdHex)
      if (reads === undefined) return null
      for (const dependency of reads) dependencies.set(`${dependency.partition}:${dependency.hash}`, dependency)
    }
    return [...dependencies.values()]
  }

  #captureSnapshotFrom(state: KernelMutableState, orderLength: number): KernelSnapshot {
    return {
      topics: { ...state.topics },
      topicHashes: new Map(state.topicHashes),
      topicLastOpIds: new Map(state.topicLastOpIds),
      authorLastOpIds: new Map(state.authorLastOpIds),
      publicAuthorLastOpIds: new Map(state.publicAuthorLastOpIds),
      epochOpCounts: new Map(state.epochOpCounts),
      seenLength: state.seen.length,
      historyDigests: new Map(state.historyDigests),
      stateRoot: state.stateRoot,
      orderLength,
    }
  }

  #captureSnapshot(orderLength: number): KernelSnapshot {
    return {
      topics: { ...this.#topics },
      topicHashes: new Map(this.#topicHashes),
      topicLastOpIds: new Map(this.#topicLastOpIds),
      authorLastOpIds: new Map(this.#authorLastOpIds),
      publicAuthorLastOpIds: new Map(this.#publicAuthorLastOpIds),
      epochOpCounts: new Map(this.#epochOpCounts),
      seenLength: this.#committedSeenLength,
      historyDigests: new Map(this.#historyDigests),
      stateRoot: this.#stateRoot,
      orderLength,
    }
  }

  /** Reset live logs to a restored base: `seenKeys` consumed, no op outcomes yet. */
  #resetLogs(seenKeys: Iterable<string>): void {
    this.#seen.clear()
    for (const key of seenKeys) this.#seen.add(key, true)
    this.#committedSeenLength = this.#seen.length
    this.#outcomeLog.clear()
    this.#seenRootCache = null
    this.#logsDirty = false
  }

  get topics(): Readonly<Record<string, JsonValue>> {
    return structuredClone(this.#topics)
  }

  /** CAS root of the committed idempotency set; computed lazily (O(N log N)) and cached per commit. */
  get seenOpsRoot(): string {
    if (this.#seenRootCache === null || this.#seenRootCache.length !== this.#committedSeenLength) {
      const partition: CasPartition = this.genesis.privateLog && this.blindHostMode ? 'public' : 'private'
      const root = hashSeenOpsSet(this.#seen.keys.slice(0, this.#committedSeenLength), this.cas, partition)
      this.#seenRootCache = { length: this.#committedSeenLength, root }
    }
    return this.#seenRootCache.root
  }

  #disposed = false
  #mutating: Promise<void> = Promise.resolve()

  get disposed(): boolean { return this.#disposed }

  /**
   * Release this kernel's VM runtimes, snapshots, logs and caches. Idempotent. Committed revision
   * fields stay readable; materialize/query/describe throw SANDBOX_DISPOSED afterwards.
   */
  dispose(): void {
    if (this.#disposed) return
    this.#disposed = true
    this.sandbox.dispose()
    this.#snapshots.clear()
    this.#queryCache.clear()
    this.#describeCache.clear()
    this.#seen.clear()
    this.#outcomeLog.clear()
    this.#logsDirty = true
  }

  /** Durably persist the committed idempotency set node and return its root (call before exporting state). */
  async commitSeenOpsRoot(): Promise<string> {
    const partition: CasPartition = this.genesis.privateLog && this.blindHostMode ? 'public' : 'private'
    const length = this.#committedSeenLength
    const root = await this.cas.put(encodeCanonicalCbor([...this.#seen.keys.slice(0, length)].sort()), [], partition)
    if (this.#committedSeenLength === length) this.#seenRootCache = { length, root }
    return root
  }

  /** Content hash of a committed topic state (or undefined when absent). */
  topicHash(name: string): string | undefined {
    return this.#topicHashes.get(name)
  }

  /** Combined history digest over `historyDigests` (CRDT contract §4). */
  get historyDigest(): string {
    return combineHistoryDigests(this.#historyDigests)
  }

  /** Rolling history digest per partition this replica holds. */
  get historyDigests(): Readonly<Record<string, string>> {
    return Object.fromEntries([...this.#historyDigests].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
  }

  /**
   * State root and history digest per partition (`public`, `default`, or an opaque group id). Two
   * replicas that hold the same public ops and the same ops of partition `p` report identical
   * `partitionRoots()[p]`, whatever other groups either of them can decrypt.
   */
  partitionRoots(): Readonly<Record<string, { readonly stateRoot: string | null; readonly historyDigest: string | null }>> {
    const roots = partitionRootsOf(this.genesis.privateLog, this.#topics, this.#topicHashes)
    const out: Record<string, { readonly stateRoot: string | null; readonly historyDigest: string | null }> = {}
    for (const p of [...new Set([...roots.keys(), ...this.#historyDigests.keys()])].sort()) {
      out[p] = { stateRoot: roots.get(p) ?? null, historyDigest: this.#historyDigests.get(p) ?? null }
    }
    return out
  }

  snapshot(): {
    readonly topics: Readonly<Record<string, JsonValue>>
    readonly seenOpsRoot: string
    readonly historyDigest: string
    readonly historyDigests: Readonly<Record<string, string>>
    readonly stateRoot: string
  } {
    return {
      topics: structuredClone(this.#topics),
      seenOpsRoot: this.seenOpsRoot,
      historyDigest: this.historyDigest,
      historyDigests: this.historyDigests,
      stateRoot: this.#stateRoot,
    }
  }

  topic(name: string): JsonValue | null {
    return Object.hasOwn(this.#topics, name) ? structuredClone(this.#topics[name]!) : null
  }

  opOutcome(opId: string): 'accepted' | 'rejected' | null {
    const committed = this.#outcomes.length
    if (!this.#logsDirty) {
      const hit = this.#outcomeLog.getBefore(opId, committed)
      if (hit !== undefined) return hit.outcome
    }
    // Slow path (mid-replay or dirty logs): consult the committed outcome list.
    for (let i = committed - 1; i >= 0; i--) if (this.#outcomes[i]!.opId === opId) return this.#outcomes[i]!.outcome
    return null
  }

  topicLastOpId(topic: string): string | null {
    return this.#topicLastOpIds.get(topic) ?? null
  }

  /** Record group ids that appear in restored group-scoped author entries. */
  #seedGroupNames(): void {
    if (!this.genesis.privateLog) return
    for (const key of this.#authorLastOpIds.keys()) {
      const at = key.lastIndexOf(':')
      if (at > 0) this.#groupNames.add(key.slice(0, at))
    }
  }

  /**
   * Last accepted op of `author` as an operation authored now would observe it (`author_last_op`
   * assumptions): `publicOnly` for a public op; otherwise, on private logs, the view of an encrypted
   * op in `group` (default 'default'): its group's ops and all public ops.
   */
  authorLastOpId(author: string, options: { readonly publicOnly?: boolean; readonly group?: string } = {}): string | null {
    if (options.publicOnly === true) return this.#publicAuthorLastOpIds.get(author) ?? null
    if (!this.genesis.privateLog) return this.#authorLastOpIds.get(author) ?? null
    return this.#authorLastOpIds.get(groupAuthorKey(options.group ?? DEFAULT_GROUP, author)) ?? this.#publicAuthorLastOpIds.get(author) ?? null
  }

  get outcomes(): readonly KernelOperationOutcome[] {
    return this.#outcomes.slice()
  }

  /** Committed outcome for one op in O(1) (falls back to a scan mid-replay). */
  outcomeOf(opId: string): KernelOperationOutcome | undefined {
    if (!this.#logsDirty) {
      const pos = this.#outcomeLog.positionBefore(opId, this.#outcomes.length)
      if (pos !== undefined && this.#outcomes[pos]?.opId === opId) return this.#outcomes[pos]
    }
    return this.#outcomes.find(o => o.opId === opId)
  }

  /** Committed outcome list without copying (replaced, never mutated, on each commit). */
  get materializedOutcomes(): readonly KernelOperationOutcome[] {
    return this.#outcomes
  }

  get pendingDependencies(): readonly string[] {
    return [...new Set([...this.#pendingDependencies, ...(!this.blindHostMode ? [...this.#missingBranchGroups.values()].map(hash => `cas/${hash}`) : [])])].sort()
  }

  revision(view: 'local' | 'final' = 'local', policyContextDigest = this.#policyContextDigest): KernelRevision {
    const historyDigest = this.historyDigest
    return {
      stateRoot: this.#stateRoot,
      historyDigest,
      digest: computeRevisionDigest(historyDigest, this.#stateRoot, view, policyContextDigest),
      view,
      orderLength: this.#frontierOrderLength + this.#order.length,
      eventsFrom: this.#frontierOrderLength,
    }
  }

  get frontierOrderLength(): number {
    return this.#frontierOrderLength
  }

  get frontierMaxTimestampMs(): bigint {
    return this.#frontierMaxTimestampMs
  }

  /** Commitment to the effective genesis topics, including this replica's decrypted origin seed. */
  get initialStateRoot(): string { return this.#genesisSnapshot.stateRoot }

  hasFrontierOp(opId: string): boolean {
    return this.#frontierOpIds.has(opId)
  }

  /** Collect all CAS root hashes reachable from current state + retained suffix snapshots + historical $reducers (for local GC). */
  gcRoots(): Set<string> {
    const roots = new Set<string>([...this.#historicalReducerRoots, ...this.#immutableInputRoots, ...this.#operationInputRoots])
    for (const input of this.#order) for (const dependency of this.#operationReadDependencies.get(metaOf(input).opIdHex) ?? []) roots.add(dependency.hash)
    for (const dependency of this.#admissionReadDependencies) roots.add(dependency.hash)
    if (this.#seenRootCache !== null) roots.add(this.#seenRootCache.root)
    extractCasHashes(this.#topics, roots)
    for (const snap of this.#snapshots.values()) extractCasHashes(snap.topics, roots)
    return roots
  }

  get cacheRestores(): number {
    return this.#cacheRestores
  }

  /**
   * Export the committed state for instant cold open (local cache) or snapshot bootstrap.
   * `suffix: false` omits the replayable suffix (order ids, outcomes and events) and folds it
   * into the frontier, giving a bundle whose size is O(state + op count x 32 bytes).
   * Outcome/event objects are immutable and shared, not cloned.
   */
  exportMaterializedCache(options: { readonly suffix?: boolean } = {}): KernelMaterializedCache {
    const orderOpIds = this.#order.map(item => metaOf(item).opIdHex)
    const includeSuffix = options.suffix !== false
    let maxTs = this.#frontierMaxTimestampMs
    if (!includeSuffix) for (const o of this.#outcomes) if (o.authorTimestampMs > maxTs) maxTs = o.authorTimestampMs
    return {
      v: 2,
      logId: this.logIdHex,
      blindHostMode: this.blindHostMode,
      topics: this.#topics,
      seenOpsRoot: this.seenOpsRoot,
      historyDigest: this.historyDigest,
      historyDigests: this.historyDigests,
      stateRoot: this.#stateRoot,
      frontierOpIds: includeSuffix ? [...this.#frontierOpIds] : [...this.#frontierOpIds, ...orderOpIds],
      frontierMaxTimestampMs: maxTs,
      orderOpIds: includeSuffix ? orderOpIds : [],
      outcomes: includeSuffix ? this.#outcomes : [],
      topicLastOpIds: Object.fromEntries(this.#topicLastOpIds),
      authorLastOpIds: Object.fromEntries(this.#authorLastOpIds),
      publicAuthorLastOpIds: Object.fromEntries(this.#publicAuthorLastOpIds),
      epochOpCounts: Object.fromEntries(this.#epochOpCounts),
    }
  }

  /** Validate cache state against local CAS and decode its idempotency set (null on any miss). */
  async #loadCacheBase(cache: KernelMaterializedCache): Promise<string[] | null> {
    if (
      cache.v !== 2 ||
      cache.logId !== this.logIdHex ||
      cache.blindHostMode !== this.blindHostMode ||
      !Array.isArray(cache.orderOpIds) ||
      !Array.isArray(cache.frontierOpIds) ||
      !Array.isArray(cache.outcomes) ||
      cache.orderOpIds.length !== cache.outcomes.length
    ) {
      return null
    }
    if (computeStateRoot(cache.topics, this.genesis.privateLog) !== cache.stateRoot) return null
    if (!validDigestMap(cache.historyDigests) || combineHistoryDigests(cache.historyDigests) !== cache.historyDigest) return null
    const seenNode = await this.cas.get(cache.seenOpsRoot, 'any')
    if (seenNode === null) return null
    const neededCas = new Set<string>()
    extractRequiredCasHashes(cache.topics, neededCas)
    for (const hash of neededCas) {
      if (!this.cas.hasSync(hash, 'any') && await this.cas.get(hash, 'any') === null) return null
    }
    try {
      // The seen node is content-addressed (its hash was checked when it entered CAS), so a plain
      // decode suffices; no canonical re-encode round trip.
      const raw = decodeCanonicalCbor(seenNode.bytes, DEFAULT_DECODE_LIMITS)
      if (!Array.isArray(raw)) return null
      return raw.filter((v): v is string => typeof v === 'string')
    } catch {
      return null
    }
  }

  /**
   * Restore materialized state directly from a previously exported cache if:
   * - logId, blindHostMode, and recomputed stateRoot match exactly,
   * - seenOpsRoot and every CAS node hash referenced by topics exist locally, and
   * - every suffix op id in cache.orderOpIds is present in `inputs` (in canonical order).
   * O(N) id lookups; no re-sort. Inputs not in the cache are applied by the next materialize().
   * Returns true on cache hit, false on miss.
   */
  restoreMaterializedCache(
    cache: KernelMaterializedCache,
    inputs: readonly KernelOperationInput[],
  ): Promise<boolean> {
    return this.#exclusive(() => this.#restoreMaterializedCacheNow(cache, inputs))
  }

  async #restoreMaterializedCacheNow(
    cache: KernelMaterializedCache,
    inputs: readonly KernelOperationInput[],
  ): Promise<boolean> {
    if (cache.orderOpIds === undefined || (cache.orderOpIds.length === 0 && (cache.frontierOpIds?.length ?? 0) === 0)) return false
    const decodedSeen = await this.#loadCacheBase(cache)
    if (decodedSeen === null) return false

    const byId = new Map<string, KernelOperationInput>()
    for (const item of inputs) {
      const meta = metaOf(item)
      if (this.#excludedOpIds.has(meta.opIdHex)) continue
      if (this.blindHostMode && this.genesis.privateLog && operationOrderOf(item).visibility !== 'public') continue
      byId.set(meta.opIdHex, item)
    }
    const prefixLen = cache.orderOpIds.length
    const order: KernelOperationInput[] = new Array<KernelOperationInput>(prefixLen)
    for (let i = 0; i < prefixLen; i++) {
      const item = byId.get(cache.orderOpIds[i]!)
      if (item === undefined) return false
      if (i > 0 && compareInputOrder(order[i - 1]!, item) >= 0) return false
      order[i] = item
    }

    this.#order = order
    this.#outcomes = cache.outcomes.slice()
    this.#topics = this.blindHostMode ? filterPublicTopics(structuredClone(cache.topics)) : structuredClone(cache.topics)
    this.#topicHashes = computeTopicHashes(this.#topics)
    this.#resetLogs(decodedSeen)
    this.#seenRootCache = { length: this.#committedSeenLength, root: cache.seenOpsRoot }
    this.#topicLastOpIds = new Map(Object.entries(cache.topicLastOpIds ?? {}))
    this.#authorLastOpIds = new Map(Object.entries(cache.authorLastOpIds ?? {}))
    this.#publicAuthorLastOpIds = new Map(Object.entries(cache.publicAuthorLastOpIds ?? {}))
    this.#epochOpCounts = new Map(Object.entries(cache.epochOpCounts ?? {}))
    for (let i = 0; i < this.#outcomes.length; i++) {
      const o = this.#outcomes[i]!
      const group = this.genesis.privateLog && o.visibility === 'encrypted' ? (order[i]!.group ?? DEFAULT_GROUP) : null
      this.#outcomeLog.add(o.opId, { outcome: o.outcome, visibility: o.visibility, group })
    }
    this.#seedGroupNames()
    this.#frontierOpIds = new Set(cache.frontierOpIds)
    this.#frontierOrderLength = cache.frontierOpIds.length
    this.#frontierMaxTimestampMs = BigInt(cache.frontierMaxTimestampMs ?? 0n)
    this.#historyDigests = new Map(Object.entries(cache.historyDigests))
    this.#stateRoot = cache.stateRoot
    this.#pendingDependencies.clear()
    this.#skippedOpIds.clear()
    this.#snapshots.clear()
    // With a frontier the genesis snapshot is not a valid rewind base: the base is the frontier.
    if (this.#frontierOrderLength === 0) this.#snapshots.set(0, this.#genesisSnapshot)
    this.#snapshots.set(prefixLen, this.#captureSnapshot(prefixLen))
    this.#cacheRestores++
    return true
  }

  /**
   * Bootstrap kernel state directly from a verified admission checkpoint snapshot.
   * Restores topics, seenOpsRoot (consumed handles), and the per-partition rolling history digests
   * (which must combine to `historyDigest`) so subsequent suffix replay produces identical stateRoot
   * AND revision.digest.
   */
  async bootstrapFromCheckpoint(checkpoint: {
    readonly topics: Readonly<Record<string, JsonValue>>
    readonly seenOpsRoot: string
    readonly historyDigest: string
    readonly historyDigests: Readonly<Record<string, string>>
    readonly stateRoot: string
  }): Promise<void> {
    const seenNode = await this.cas.get(checkpoint.seenOpsRoot, 'any')
    if (seenNode === null) throw new MissingDependencyError(checkpoint.seenOpsRoot, 'cas')
    const decodedSeen = normalizeJsonValue(
      JSON.parse(JSON.stringify(
        // Decode CBOR array of strings stored in seenOpsRoot
        await import('@chronolog/canonical').then(m => m.assertCanonicalCbor(seenNode.bytes, m.DEFAULT_DECODE_LIMITS)),
      )),
    ) as string[]
    const computedStateRoot = computeStateRoot(checkpoint.topics, this.genesis.privateLog)
    if (computedStateRoot !== checkpoint.stateRoot) {
      throw new Error(`CHECKPOINT_STATE_ROOT_MISMATCH: expected ${checkpoint.stateRoot}, got ${computedStateRoot}`)
    }
    if (!validDigestMap(checkpoint.historyDigests) || combineHistoryDigests(checkpoint.historyDigests) !== checkpoint.historyDigest) {
      throw new Error('CHECKPOINT_HISTORY_DIGEST_MISMATCH')
    }
    this.#order = []
    this.#outcomes = []
    this.#topicLastOpIds.clear()
    this.#authorLastOpIds.clear()
    this.#publicAuthorLastOpIds.clear()
    this.#epochOpCounts.clear()
    this.#topics = this.blindHostMode ? filterPublicTopics(structuredClone(checkpoint.topics)) : structuredClone(checkpoint.topics)
    this.#topicHashes = computeTopicHashes(this.#topics)
    this.#resetLogs(decodedSeen)
    this.#seenRootCache = { length: this.#committedSeenLength, root: checkpoint.seenOpsRoot }
    this.#historyDigests = new Map(Object.entries(checkpoint.historyDigests))
    this.#stateRoot = checkpoint.stateRoot
    this.#snapshots.clear()
    this.#snapshots.set(0, this.#captureSnapshot(0))
    this.#historicalReducerRoots.clear()
    if (this.#topics.$reducers !== undefined) extractCasHashes(this.#topics.$reducers, this.#historicalReducerRoots)
  }

  /**
   * Bootstrap kernel state from a verified snapshot WITHOUT the historical operations: every op in
   * the cache (frontier and suffix) becomes frontier, so materialize(inputs) skips those ops and
   * applies only operations that are new. Trust: the caller has verified the snapshot's signer.
   */
  restoreSnapshotFrontier(cache: KernelMaterializedCache): Promise<boolean> {
    return this.#exclusive(() => this.#restoreSnapshotFrontierNow(cache))
  }

  async #restoreSnapshotFrontierNow(cache: KernelMaterializedCache): Promise<boolean> {
    const decodedSeen = await this.#loadCacheBase(cache)
    if (decodedSeen === null) return false
    let maxTs = BigInt(cache.frontierMaxTimestampMs ?? 0n)
    for (const o of cache.outcomes) if (o.authorTimestampMs > maxTs) maxTs = o.authorTimestampMs
    this.#order = []
    this.#outcomes = []
    this.#topicLastOpIds = new Map(Object.entries(cache.topicLastOpIds ?? {}))
    this.#authorLastOpIds = new Map(Object.entries(cache.authorLastOpIds ?? {}))
    this.#publicAuthorLastOpIds = new Map(Object.entries(cache.publicAuthorLastOpIds ?? {}))
    this.#epochOpCounts = new Map(Object.entries(cache.epochOpCounts ?? {}))
    this.#seedGroupNames()
    this.#topics = this.blindHostMode ? filterPublicTopics(structuredClone(cache.topics)) : structuredClone(cache.topics)
    this.#topicHashes = computeTopicHashes(this.#topics)
    this.#resetLogs(decodedSeen)
    this.#seenRootCache = { length: this.#committedSeenLength, root: cache.seenOpsRoot }
    this.#historyDigests = new Map(Object.entries(cache.historyDigests))
    this.#stateRoot = cache.stateRoot
    this.#frontierOpIds = new Set([...cache.frontierOpIds, ...cache.orderOpIds])
    this.#frontierOrderLength = this.#frontierOpIds.size
    this.#frontierMaxTimestampMs = maxTs
    this.#pendingDependencies.clear()
    this.#skippedOpIds.clear()
    this.#snapshots.clear()
    this.#snapshots.set(0, this.#captureSnapshot(0))
    this.#cacheRestores++
    return true
  }

  /**
   * Deterministically materialize an eligible operation set (arbitrary input order; sorted internally).
   * Rewinds only to the earliest snapshot before the first changed position (suffix replay).
   */
  async materialize(inputs: readonly KernelOperationInput[]): Promise<KernelMaterializeResult> {
    return this.#exclusive(() => perfTimeAsync('kernel.materialize', () => this.#materializeNow(inputs)))
  }

  /**
   * Run one state-mutating pass at a time: a replay yields to the event loop between ops, so a
   * second pass must not interleave with it on the shared idempotency and outcome logs.
   */
  #exclusive<T>(work: () => Promise<T>): Promise<T> {
    const run = this.#mutating.then(work)
    this.#mutating = run.then(() => undefined, () => undefined)
    return run
  }

  async #materializeNow(inputs: readonly KernelOperationInput[]): Promise<KernelMaterializeResult> {
    if (this.#disposed) throw new Error('SANDBOX_DISPOSED')
    // Filter for blindHostMode and logId, sort strictly by canonical comparator
    const entries: SortedInputEntry<KernelOperationInput>[] = []
    const seenIds = new Set<string>()
    for (const item of inputs) {
      const meta = metaOf(item)
      if (this.#excludedOpIds.has(meta.opIdHex)) continue
      if (this.blindHostMode && this.genesis.privateLog && operationOrderOf(item).visibility !== 'public') continue
      const opIdHex = meta.opIdHex
      if (this.#frontierOpIds.has(opIdHex)) continue
      if (seenIds.has(opIdHex)) continue
      seenIds.add(opIdHex)
      entries.push({ id: opIdHex, item })
    }
    // Canonical order, reusing the previous pass's order (exactly a full sort; sorted-inputs.ts).
    const eligible = this.#sortedInputs.update(entries)

    // Find first divergence point from current materialized prefix
    let diff = 0
    while (diff < this.#order.length && diff < eligible.length) {
      const prev = this.#order[diff]!, next = eligible[diff]!
      if (prev !== next && metaOf(prev).opIdHex !== metaOf(next).opIdHex) break
      diff++
    }
    // Fast path: identical eligible set and no pending dependencies — nothing to re-evaluate
    if (diff === eligible.length && this.#order.length === eligible.length && this.#pendingDependencies.size === 0) {
      return {
        revision: this.revision('local'),
        outcomes: this.#outcomes,
        replayedFrom: this.#outcomes.length,
        pendingDependencies: this.pendingDependencies,
        skippedOpIds: [...this.#skippedOpIds],
      }
    }
    // A previous run that stopped at a missing dependency simply left #order shorter; the divergence
    // scan above already resumes from that point. Only a replay that threw mid-way (dirty logs)
    // forces a rebuild from the base snapshot.
    if (this.#logsDirty) {
      diff = 0
      for (const idx of [...this.#snapshots.keys()]) if (idx !== 0) this.#snapshots.delete(idx)
    }

    // Find nearest cached snapshot <= diff (includes the rolling tip snapshot at this.#order.length!)
    let snapIndex = 0
    for (const idx of this.#snapshots.keys()) {
      if (idx <= diff && idx > snapIndex) snapIndex = idx
    }
    const snapshotAt = this.#snapshots.get(snapIndex)
    // A frontier (snapshot bootstrap) cannot be rewound: an op that would sort before ops folded
    // into it, or a rewind below the restored suffix base, needs a full replay by the caller.
    if (snapshotAt === undefined) throw new Error('KERNEL_FRONTIER_REWIND')
    if (this.#frontierOrderLength > 0) {
      for (let i = diff; i < eligible.length; i++) {
        if (operationOrderOf(eligible[i]!).authorTimestampMs <= this.#frontierMaxTimestampMs) throw new Error('KERNEL_FRONTIER_REWIND')
      }
    }
    const snap = snapshotAt
    // Rewind the live logs to the snapshot (O(rewound ops)); topic values are immutable so the
    // working topic record is a shallow copy.
    this.#seen.truncate(snap.seenLength)
    this.#outcomeLog.truncate(snapIndex)
    this.#logsDirty = true
    const work: KernelMutableState = {
      topics: { ...snap.topics },
      topicHashes: new Map(snap.topicHashes),
      seen: this.#seen,
      outcomes: this.#outcomeLog,
      topicLastOpIds: new Map(snap.topicLastOpIds),
      authorLastOpIds: new Map(snap.authorLastOpIds),
      publicAuthorLastOpIds: new Map(snap.publicAuthorLastOpIds),
      epochOpCounts: new Map(snap.epochOpCounts),
      historyDigests: new Map(snap.historyDigests),
      stateRoot: snap.stateRoot,
    }
    const nextSnapshots = new Map<number, KernelSnapshot>()
    for (const [idx, s] of this.#snapshots) {
      if (idx <= snapIndex && (idx === 0 || idx % this.#snapshotInterval === 0 || idx === snapIndex)) {
        nextSnapshots.set(idx, s)
      }
    }

    const nextOutcomes = this.#outcomes.slice(0, snapIndex)
    const nextOrder = this.#order.slice(0, snapIndex)
    const nextPendingDeps = new Set<string>()
    const nextSkippedOps = new Set<string>()
    let stuck: KernelStuckOp | null = null
    let stuckIndex = this.#stuckIndex

    this.cas.beginBatch()
    try {
      let sliceStart = performance.now()
      for (let i = snapIndex; i < eligible.length; i++) {
        // Long replays yield to the event loop (timers, sockets, other pages) every ~20 ms of
        // work. Nothing is committed until the pass ends and passes never interleave
        // (#exclusive), so yielding cannot change any outcome or the canonical order.
        if (performance.now() - sliceStart >= this.#replaySliceMs) {
          await yieldToEventLoop()
          if (this.#disposed) throw new Error('SANDBOX_DISPOSED')
          sliceStart = performance.now()
        }
        const entry = eligible[i]!
        const opIdHex = bytesToHex(entry.opId)
        const authorHex = bytesToHex(operationOrderOf(entry).author)

        // The op the watchdog stopped last time, against the same prefix: report it again at once
        // instead of hanging for another watchdog period.
        const known = this.#stuck
        if (known !== null && known.opId === opIdHex && i === this.#stuckIndex && diff >= i && this.#stuckRetry === false) {
          stuck = known
          nextSkippedOps.add(opIdHex)
          nextPendingDeps.add(`stuck/op:${opIdHex}`)
          break
        }
        const step = await this.#applyOne(work, entry, opIdHex, authorHex)
        if (step.kind === 'stuck') {
          stuck = step.stuck
          stuckIndex = i
          nextSkippedOps.add(opIdHex)
          // Reported as a dependency too, so every "replay complete?" check sees the halt.
          nextPendingDeps.add(`stuck/op:${opIdHex}`)
          break
        }
        if (step.kind === 'missing') {
          nextPendingDeps.add(step.dependency)
          nextSkippedOps.add(opIdHex)
          // Stop advancing past an unresolved dependency so later ops never execute against incomplete causal state
          break
        }
        nextOrder.push(entry)
        nextOutcomes.push(step.outcome)
        if (nextOrder.length % this.#snapshotInterval === 0) {
          nextSnapshots.set(nextOrder.length, this.#captureSnapshotFrom(work, nextOrder.length))
        }
      }
      // Always capture a rolling tip snapshot so the next monotonic append replays strictly 1 op (never 2..16).
      if (nextOrder.length > 0 && !nextSnapshots.has(nextOrder.length)) {
        // Evict the previous non-interval tip snapshot so memory stays bounded.
        for (const idx of [...nextSnapshots.keys()]) {
          if (idx > 0 && idx % this.#snapshotInterval !== 0) nextSnapshots.delete(idx)
        }
        nextSnapshots.set(nextOrder.length, this.#captureSnapshotFrom(work, nextOrder.length))
      }
      await this.cas.flushBatch()
      // Atomically commit all derived state once replay and CAS flush succeed so concurrent
      // readers never observe a rewound or partially materialized kernel.
      this.#topics = work.topics
      this.#topicHashes = work.topicHashes
      this.#topicLastOpIds = work.topicLastOpIds
      this.#authorLastOpIds = work.authorLastOpIds
      this.#publicAuthorLastOpIds = work.publicAuthorLastOpIds
      this.#epochOpCounts = work.epochOpCounts
      this.#historyDigests = work.historyDigests
      this.#stateRoot = work.stateRoot
      this.#order = nextOrder
      this.#outcomes = nextOutcomes
      this.#committedSeenLength = this.#seen.length
      this.#seenRootCache = null
      this.#logsDirty = false
      this.#pendingDependencies = nextPendingDeps
      this.#skippedOpIds = nextSkippedOps
      this.#snapshots = nextSnapshots
      this.#stuck = stuck
      this.#stuckIndex = stuck === null ? -1 : stuckIndex
      this.#stuckRetry = false
    } catch (err) {
      this.cas.rollbackBatch()
      throw err
    }

    return {
      revision: this.revision('local'),
      // Committed outcome arrays are never mutated in place, so callers may hold this reference.
      outcomes: this.#outcomes,
      replayedFrom: Math.min(snapIndex, this.#outcomes.length),
      pendingDependencies: this.pendingDependencies,
      skippedOpIds: [...this.#skippedOpIds],
      ...(this.#stuck === null ? {} : { stuck: this.#stuck }),
    }
  }

  #stuck: KernelStuckOp | null = null
  #stuckIndex = -1
  #stuckRetry = false

  /** The op materialization halted at because the local watchdog stopped it, or null. */
  get stuck(): KernelStuckOp | null { return this.#stuck }

  /** Run the stuck op again on the next `materialize()` (it is otherwise reported without re-running). */
  retryStuck(): void { this.#stuckRetry = true }

  /**
   * Apply one operation to `work`. A MissingDependencyError anywhere in evaluation suspends the op
   * (`kind: 'missing'`) and leaves `work` exactly as it was (including the idempotency log).
   */
  async #applyOne(
    work: KernelMutableState,
    entry: KernelOperationInput,
    opIdHex: string,
    authorHex: string,
  ): Promise<ApplyStep> {
    const seenMark = work.seen.length
    if (entry.load !== undefined) {
      try { await entry.load() } catch { return { kind: 'missing', dependency: `op/${opIdHex}` } }
    }
    const reads = new Map<string, CasReadDependency>()
    this.#activeReadDependencies = reads
    try {
      return await this.#applyOneInner(work, entry, opIdHex, authorHex)
    } catch (err) {
      if (err instanceof MissingDependencyError) {
        work.seen.truncate(seenMark)
        return { kind: 'missing', dependency: `${err.kind}/${err.hash}` }
      }
      if (err instanceof KernelStuckError) {
        work.seen.truncate(seenMark)
        return { kind: 'stuck', stuck: { opId: err.opId, topic: err.topic, method: err.method, authorTimestampMs: err.authorTimestampMs } }
      }
      throw err
    } finally {
      this.#operationReadDependencies.set(opIdHex, [...reads.values()])
      this.#activeReadDependencies = null
    }
  }

  async #applyOneInner(
    work: KernelMutableState,
    entry: KernelOperationInput,
    opIdHex: string,
    authorHex: string,
  ): Promise<ApplyStep> {
    const core = entry.core
    for (const hash of replayHistoryResourceHashes([core])) this.#operationInputRoots.add(hash)
    const privateLog = this.genesis.privateLog
    if (core.visibility === 'encrypted' && (core.encryptionContext === undefined || !Number.isSafeInteger(core.encryptionContext.epoch) || core.encryptionContext.epoch < 0)) {
      throw new ProtocolError('SCHEMA_INVALID', 'Missing signed encryption context')
    }
    const group = privateLog && core.visibility === 'encrypted' ? core.encryptionContext!.group : null
    if (group !== null) {
      const missing = this.#missingBranchGroups.get(group)
      if (missing !== undefined) return { kind: 'missing', dependency: `cas/${missing}` }
      this.#groupNames.add(group)
    }
    // Partition whose rolling history digest this op advances (CRDT contract §4).
    const partition = group ?? PUBLIC_PARTITION
    const advance = (outcome: 'accepted' | 'rejected', code: string | null, evs: readonly EmittedKernelEvent[]): void => {
      work.historyDigests.set(partition, advanceHistoryDigest(partition, work.historyDigests.get(partition) ?? ZERO_HASH, opIdHex, outcome, code, evs))
    }
    const reject = (
      code: string,
      detail?: string,
      extra?: { readonly conflictRecorded?: boolean; readonly events?: readonly EmittedKernelEvent[] },
    ): ApplyStep => {
      const evs = extra?.events ?? []
      work.outcomes.add(opIdHex, { outcome: 'rejected', visibility: core.visibility, group })
      advance('rejected', code, evs)
      return {
        kind: 'done',
        outcome: {
          opId: opIdHex,
          author: authorHex,
          operationId: core.operationId,
          authorTimestampMs: core.authorTimestampMs,
          visibility: core.visibility,
          outcome: 'rejected',
          rejectionCode: code,
          ...(detail === undefined ? {} : { rejectionDetail: detail }),
          ...(extra?.conflictRecorded === true ? { conflictRecorded: true } : {}),
          events: evs,
        },
      }
    }

    // Scoped idempotency (visibility, author, operationId). Every outcome other than this duplicate
    // rejection consumes the key, so the consumed set is a pure function of the ordered history.
    const sourceLogId = bytesToHex(core.logId)
    const localKey = seenOpKey(core.visibility, authorHex, core.operationId)
    const dedupKey = sourceLogId === this.logIdHex ? localKey : `source:${sourceLogId}:${localKey}`
    if (work.seen.has(dedupKey)) return reject('operation_conflict')
    work.seen.add(dedupKey, true)

    // Quarantined by an administrator (an earlier `$reducers` op): never evaluated.
    let quarantine: ReadonlySet<string> | null = null
    try { quarantine = quarantinedOf(reducersConfigOf(work.topics.$reducers)) } catch { /* evaluation reports it */ }
    if (quarantine?.has(opIdHex) === true) return reject(QUARANTINED_CODE)

    if (privateLog) {
      if (core.visibility === 'public') {
        if (core.updates.some(u => !isControlTopic(u.topic))) return reject('partition:public_op_private_topic')
      } else {
        if (core.updates.some(u => isControlTopic(u.topic))) return reject('partition:encrypted_op_control_topic')
        // Kernel-enforced key-group isolation (fail closed): every topic an encrypted op writes must be
        // bound (`$reducers.topics[t].group`, default 'default') to the exact group of its envelope.
        for (const u of core.updates) {
          const bound = groupOfTopic(work.topics, u.topic)
          if (bound !== group) return reject('group:mismatch', `Topic ${u.topic} belongs to another key group`)
        }
      }
    }
    if (core.updates.length > this.genesis.limits.maxUpdatesPerOp) return reject('limit:max_updates_per_op')

    // Per-group `policy.maxOpsPerEpoch`: accepted encrypted ops per (group, envelope epoch), counted
    // in canonical order. Every replica holding the group key sees the same ops, so the cut is identical.
    let epochKey: string | null = null
    if (group !== null) {
      const budget = maxOpsPerEpochOf(work.topics, group)
      epochKey = `${sourceLogId}:${group}:${core.encryptionContext!.epoch}`
      if (budget !== null) {
        if (epochKey === null) return reject('epoch_op_budget_exhausted', 'Encrypted operation input carries no envelope epoch')
        if ((work.epochOpCounts.get(epochKey) ?? 0) >= budget) {
          return reject('epoch_op_budget_exhausted', `Epoch ${String(core.encryptionContext!.epoch)} of its key group reached policy.maxOpsPerEpoch (${String(budget)})`)
        }
      }
    }

    const view = this.#opView(work, core.visibility, group)
    const op: OpContext = {
      core,
      opIdHex,
      authorHex,
      view,
      casPartition: privateLog && core.visibility === 'public' ? 'public' : 'private',
    }

    let imported: ReturnType<typeof verifyImportedOperation>
    try { imported = verifyImportedOperation(core) } catch { return reject('branch:invalid_provenance') }
    const ownReceipts = this.#effectReceipts(core, opIdHex)
    if (ownReceipts.some(key => work.seen.has(key)) ||
        (imported !== null && this.#excludedOpIds.has(bytesToHex(imported.opId)))) return reject('branch:already_imported')

    if (core.assumptions !== undefined && core.assumptions.checks.length > 0) {
      const failure = await this.#checkAssumptions(work, op)
      if (failure !== null) {
        const foreign = failure.code === 'partition:public_op_private_assumption' || failure.code === 'group:foreign_assumption'
        if (core.assumptions.onFailed === 'record_conflict' && !foreign) {
          const evaluated = await this.#evaluate(work, op, failure)
          if (evaluated.kind === 'commit') {
            this.#commitTopics(work, evaluated)
            for (const key of ownReceipts) work.seen.add(key, true)
            return reject(failure.code, failure.detail, { conflictRecorded: true, events: evaluated.events })
          }
        }
        return reject(failure.code, failure.detail)
      }
    }

    const evaluated = core.historyInclusion === undefined
      ? await this.#evaluatePublicShared(work, op)
      : await this.#evaluateHistoryInclusion(work, op, group)
    if (evaluated.kind === 'rejected') return reject(evaluated.code, evaluated.detail)
    this.#commitTopics(work, evaluated)
    for (const key of [...ownReceipts, ...evaluated.importReceipts ?? []]) work.seen.add(key, true)
    work.outcomes.add(opIdHex, { outcome: 'accepted', visibility: core.visibility, group })
    if (epochKey !== null) work.epochOpCounts.set(epochKey, (work.epochOpCounts.get(epochKey) ?? 0) + 1)
    for (const topic of core.historyInclusion === undefined ? core.updates.map(u => u.topic) : evaluated.hashes.keys()) work.topicLastOpIds.set(topic, opIdHex)
    if (!privateLog) {
      work.authorLastOpIds.set(authorHex, opIdHex)
    } else if (group !== null) {
      work.authorLastOpIds.set(groupAuthorKey(group, authorHex), opIdHex)
    } else {
      // A later public op supersedes every group-scoped entry of this author (see #opView).
      for (const name of this.#groupNames) work.authorLastOpIds.delete(groupAuthorKey(name, authorHex))
    }
    if (core.visibility === 'public') work.publicAuthorLastOpIds.set(authorHex, opIdHex)
    advance('accepted', null, evaluated.events)
    return {
      kind: 'done',
      outcome: {
        opId: opIdHex,
        author: authorHex,
        operationId: core.operationId,
        authorTimestampMs: core.authorTimestampMs,
        visibility: core.visibility,
        outcome: 'accepted',
        rejectionCode: null,
        events: evaluated.events,
      },
    }
  }

  /** Exact source hashes and source-scoped logical operation ids whose accepted effects are present. */
  #effectReceipts(core: OperationCore, opId: string): readonly string[] {
    const entries: ImportedOperation[] = [{ core, opId: hexToBytes(opId) }]
    const original = verifyImportedOperation(core)
    if (original !== null) entries.push(original)
    return entries.flatMap(entry => [
      `import:${entry.core.visibility}:${bytesToHex(entry.opId)}`,
      `import-id:${bytesToHex(entry.core.logId)}:${seenOpKey(entry.core.visibility, bytesToHex(entry.core.author), entry.core.operationId)}`,
    ])
  }

  /** A history is one candidate: permission is fixed before it, data/reducer/seal rules evolve within it. */
  async #evaluateHistoryInclusion(work: KernelMutableState, op: OpContext, group: string | null): Promise<EvaluateResult> {
    const denied = await this.#authorize(work, op)
    if (denied !== null) return denied
    let resolved: Awaited<ReturnType<typeof resolveHistoryInclusion>>
    try {
      resolved = await resolveHistoryInclusion(this.#tracedCas, op.core.historyInclusion!, op.casPartition === 'public' ? 'public' : 'any')
    } catch (error) {
      if (error instanceof MissingDependencyError) throw error
      if (error instanceof HistoryInclusionError) return { kind: 'rejected', code: error.code }
      if (error instanceof ProtocolError || error instanceof CanonicalError || (error instanceof Error && /^(?:REPLAY_|SHARED_VALUE_)/u.test(error.message))) return { kind: 'rejected', code: 'history:invalid' }
      throw error
    }
    const config = reducersConfigOf(work.topics.$reducers)
    const capabilityView: NonNullable<ReducerInvocationInput['capabilityView']> = {
      imports: config.imports, builtins: config.runtime.builtins, topicBindings: config.topics, topics: filterPublicTopics(work.topics),
    }
    const receipts = new Set<string>()
    const steps: OpContext[] = []
    const wrapper = (source: ReplayHistoryEntry): OpContext => ({
      ...op, source: { core: source.core, opId: source.opId }, capabilityView, preAuthorized: true,
      // This is an execution view of the outer signature, never a signed operation or a new fact.
      core: { ...op.core, updates: source.core.updates },
    })
    const visit = async (node: ResolvedHistoryNode): Promise<Extract<EvaluateResult, { kind: 'rejected' }> | null> => {
      const source = node.entry
      for (const hash of replayHistoryResourceHashes([source.core])) this.#operationInputRoots.add(hash)
      if (source.core.visibility !== op.core.visibility) return { kind: 'rejected', code: 'history:visibility_mismatch' }
      if (source.core.updates.length > this.genesis.limits.maxUpdatesPerOp) return { kind: 'rejected', code: 'limit:max_updates_per_op' }
      if (this.genesis.privateLog) {
        for (const update of source.core.updates) {
          if (op.core.visibility === 'public' && !isControlTopic(update.topic)) return { kind: 'rejected', code: 'partition:public_op_private_topic' }
          if (op.core.visibility === 'encrypted' && isControlTopic(update.topic)) return { kind: 'rejected', code: 'partition:encrypted_op_control_topic' }
          if (group !== null && groupOfTopic(work.topics, update.topic) !== group) return { kind: 'rejected', code: 'group:mismatch' }
        }
      }
      const sourceId = bytesToHex(source.opId)
      const keys = this.#effectReceipts(source.core, sourceId)
      const original = verifyImportedOperation(source.core)
      if (this.#excludedOpIds.has(sourceId) || (original !== null && this.#excludedOpIds.has(bytesToHex(original.opId))) ||
          keys.some(key => work.seen.has(key) || receipts.has(key))) return null
      const execution = wrapper(source)
      const refusal = await this.#authorize(work, execution)
      if (refusal !== null) return refusal
      for (const key of keys) receipts.add(key)
      if (node.children === undefined) steps.push(execution)
      else for (const child of node.children) { const failure = await visit(child); if (failure !== null) return failure }
      return null
    }
    for (const node of resolved.roots) { const refusal = await visit(node); if (refusal !== null) return refusal }

    const candidate: KernelMutableState = { ...work, topics: { ...work.topics }, topicHashes: new Map(work.topicHashes) }
    const hashes = new Map<string, string>()
    const events: EmittedKernelEvent[] = []
    for (const execution of steps) {
      const result = await this.#evaluate(candidate, execution, null)
      if (result.kind === 'rejected') return result
      candidate.topics = result.topics
      for (const [topic, hash] of result.hashes) { candidate.topicHashes.set(topic, hash); hashes.set(topic, hash) }
      for (const event of result.events) events.push({ ...event, eventOrdinal: events.length })
    }
    return { kind: 'commit', topics: candidate.topics, hashes, events, importReceipts: [...receipts] }
  }

  /**
   * `#evaluate` for an op without assumptions, through the replica's shared public-evaluation store
   * when the op is public on a private log. The key commits to everything such an op can observe:
   * the op, the `$*` topic hashes and the public history digest (public outcomes, last-op ids,
   * idempotency), plus the builtins and policy context the evaluation runs with.
   */
  async #evaluatePublicShared(work: KernelMutableState, op: OpContext): Promise<EvaluateResult> {
    const store = this.#publicEvaluations
    if (store === undefined || !this.genesis.privateLog || op.core.visibility !== 'public') return this.#evaluate(work, op, null)
    const controlHashes: string[] = []
    for (const [name, hash] of work.topicHashes) if (isControlTopic(name)) controlHashes.push(`${name}=${hash}`)
    controlHashes.sort()
    // The SQLite builtin is part of the key only when some control binding could load it (or the
    // op rebinds `$reducers`): a replica's control kernel (no SQLite) and its main kernel (SQLite),
    // and a kernel rebuilt once SQLite loads, then share every evaluation of the control history.
    const sqliteKey = op.core.updates.some(u => u.topic === '$reducers') || controlMayUseSqlite(work.topics.$reducers) ? this.sandbox.sqliteBuiltinId ?? '' : ''
    const key = [this.logIdHex, op.opIdHex, work.historyDigests.get(PUBLIC_PARTITION) ?? ZERO_HASH, sqliteKey, this.#policyContextDigest, ...controlHashes].join('\0')
    const hit = store.get(key)
    if (hit !== undefined) {
      perfCount('kernel.publicEvaluation.shared')
      for (const dependency of hit.dependencies) this.#activeReadDependencies?.set(`${dependency.partition}:${dependency.hash}`, dependency)
      if (hit.kind === 'rejected') return hit
      const topics: Record<string, JsonValue> = { ...work.topics, ...hit.changed }
      for (const name of hit.removed) delete topics[name]
      return { kind: 'commit', topics, hashes: hit.hashes, events: hit.events }
    }
    const evaluated = await this.#evaluate(work, op, null)
    const dependencies = [...this.#activeReadDependencies?.values() ?? []]
    if (evaluated.kind === 'rejected') {
      store.set(key, { ...evaluated, dependencies })
    } else {
      const changed: Record<string, JsonValue> = {}
      for (const [name, value] of Object.entries(evaluated.topics)) if (work.topics[name] !== value) changed[name] = value
      const removed = Object.keys(work.topics).filter(name => !Object.hasOwn(evaluated.topics, name))
      // Only `$*` topics can differ (the partition check above rejects anything else).
      if ([...Object.keys(changed), ...removed].every(isControlTopic)) {
        const hashes = new Map([...evaluated.hashes].filter(([name]) => isControlTopic(name)))
        store.set(key, { kind: 'commit', changed, removed, hashes, events: evaluated.events, dependencies })
      }
    }
    return evaluated
  }

  /** Install an evaluated candidate's topic states (and pin any new `$reducers` module hashes). */
  #commitTopics(work: KernelMutableState, candidate: CommitCandidate): void {
    if (candidate.topics.$reducers !== work.topics.$reducers && candidate.topics.$reducers !== undefined) {
      extractCasHashes(candidate.topics.$reducers, this.#historicalReducerRoots)
    }
    work.topics = candidate.topics
    for (const [name, hash] of candidate.hashes) work.topicHashes.set(name, hash)
    work.stateRoot = stateRootFromHashes(this.genesis.privateLog, work.topics, work.topicHashes)
  }

  /**
   * What an operation's evaluation may observe. Public ops on private logs see `$*` only; encrypted
   * ops see `$*` plus the topics, outcomes and last-op ids of their own key group's partition, so a
   * replica's result never depends on which other groups it can decrypt. Non-private logs see everything.
   */
  #opView(
    work: KernelMutableState,
    visibility: OperationVisibility,
    group: string | null,
  ): OpView {
    if (!this.genesis.privateLog) {
      return {
        visible: () => true,
        filter: topics => topics,
        topicLastOpIds: Object.fromEntries(work.topicLastOpIds),
        authorLastOpIds: Object.fromEntries(work.authorLastOpIds),
        opOutcome: opId => work.outcomes.get(opId)?.outcome ?? null,
        publicOnly: false,
      }
    }
    if (visibility === 'public' || group === null) {
      return {
        visible: isControlTopic,
        filter: filterPublicTopics,
        topicLastOpIds: Object.fromEntries([...work.topicLastOpIds].filter(([t]) => isControlTopic(t))),
        authorLastOpIds: Object.fromEntries(work.publicAuthorLastOpIds),
        opOutcome: opId => {
          const rec = work.outcomes.get(opId)
          return rec === undefined || rec.visibility !== 'public' ? null : rec.outcome
        },
        publicOnly: true,
      }
    }
    // Bindings come from the op's pre-state `$reducers` (only public ops change them).
    const topicsAtStart = work.topics
    const allVisible = group === DEFAULT_GROUP && groupBindingsOf(topicsAtStart.$reducers).size === 0
    const visible = (topic: string): boolean => isControlTopic(topic) || groupOfTopic(topicsAtStart, topic) === group
    const authorLastOpIds: Record<string, string> = Object.fromEntries(work.publicAuthorLastOpIds)
    const prefix = `${group}:`
    for (const [key, opId] of work.authorLastOpIds) {
      if (key.startsWith(prefix) && key.lastIndexOf(':') === prefix.length - 1) authorLastOpIds[key.slice(prefix.length)] = opId
    }
    return {
      visible,
      filter: allVisible ? topics => topics : topics => {
        const out: Record<string, JsonValue> = {}
        for (const [k, v] of Object.entries(topics)) if (visible(k)) out[k] = v
        return out
      },
      topicLastOpIds: Object.fromEntries([...work.topicLastOpIds].filter(([t]) => visible(t))),
      authorLastOpIds,
      opOutcome: opId => {
        const rec = work.outcomes.get(opId)
        return rec === undefined || (rec.visibility !== 'public' && rec.group !== group) ? null : rec.outcome
      },
      publicOnly: false,
    }
  }

  /** Shared `sandbox.invoke` plumbing for every consensus call made while applying `op`. */
  async #invokeFor(
    op: OpContext,
    config: ReducersConfig,
    binding: TopicBindingConfig,
    call: {
      readonly topic: string
      readonly method: 'reduce' | 'query' | 'onConflict' | 'authorize' | 'authorizeLogTarget' | 'verify'
      readonly state: JsonValue
      readonly payload: JsonValue
      readonly topics: Readonly<Record<string, JsonValue>>
      readonly casPartition: CasPartition
      readonly readOnly: boolean
      readonly controlTx?: boolean
      readonly conflict?: AssumptionFailure
    },
  ): Promise<ReducerInvocationResult> {
    const core = op.core
    const imported = op.source ?? verifyImportedOperation(core)
    const provenance = imported === null ? {} : { importedFrom: {
      logId: bytesToHex(imported.core.logId), opId: bytesToHex(imported.opId),
      author: bytesToHex(imported.core.author), authorTimestampMs: Number(imported.core.authorTimestampMs),
      operationId: imported.core.operationId, visibility: imported.core.visibility,
      ...(imported.core.encryptionContext === undefined ? {} : { encryptionContext: { ...imported.core.encryptionContext } }),
      ...(imported.core.historyInclusion === undefined ? {} : { historyInclusion: { ...imported.core.historyInclusion } }),
      updates: imported.core.updates.map(u => ({ topic: u.topic, input: u.input })),
    } }
    const history = core.historyInclusion === undefined ? {} : { historyInclusion: { ...core.historyInclusion } as JsonValue }
    try {
      return await this.sandbox.invoke({
      logId: this.logIdHex,
      imports: config.imports,
      builtins: config.runtime.builtins,
      topicBindings: config.topics,
      moduleSpecifier: binding.module,
      exportName: binding.export ?? 'default',
      method: call.method,
      state: call.state,
      payload: call.payload,
      tx: call.controlTx === true
        ? {
            opId: op.opIdHex,
            logId: bytesToHex(core.logId),
            ...provenance,
            ...history,
            author: op.authorHex,
            authorTimestampMs: Number(core.authorTimestampMs),
            operationId: core.operationId,
            visibility: core.visibility,
            updates: core.updates,
          }
        : { opId: op.opIdHex, logId: bytesToHex(core.logId), ...provenance, ...history, author: op.authorHex, authorTimestampMs: Number(core.authorTimestampMs), operationId: core.operationId },
      ...(op.capabilityView === undefined ? {} : { capabilityView: op.capabilityView }),
      ...(call.conflict === undefined ? {} : { conflict: call.conflict }),
      opOutcome: op.view.opOutcome,
      topicLastOpIds: op.view.topicLastOpIds,
      authorLastOpIds: op.view.authorLastOpIds,
      txVisibility: core.visibility,
      topics: call.topics,
      ...(binding.config === undefined ? {} : { config: binding.config }),
      cas: this.#tracedCas,
      casPartition: call.casPartition,
      readOnly: call.readOnly,
      maxMemoryBytes: this.genesis.limits.maxMemoryBytes,
      ...this.#fuelOf(config, binding),
    })
    } catch (err) {
      if (err instanceof ReducerStuckError) throw new KernelStuckError(op.opIdHex, call.topic, call.method, core.authorTimestampMs)
      throw err
    }
  }

  /**
   * Fuel of one top-level invocation of `binding` (`fuel-policy.ts`), shared by everything the
   * invocation calls, plus its `perfCounters()` label.
   */
  #fuelOf(config: ReducersConfig, binding: TopicBindingConfig): { readonly maxFuel: number; readonly unmetered?: true; readonly perfLabel: string } {
    const fuel = resolveFuel(config, binding, this.genesis.limits.maxFuel)
    const ref = resolvedModuleRef(config, binding)
    const perfLabel = `${ref.startsWith('cas:sha256-') ? ref.slice(11, 19) : ref}:${binding.export ?? 'default'}`
    return fuel.mode === 'metered' ? { maxFuel: fuel.max, perfLabel } : { maxFuel: UNMETERED_FUEL, unmetered: true, perfLabel }
  }

  /** Evaluate signed operation-level assumptions against the op's view; null when all hold. */
  async #checkAssumptions(work: KernelMutableState, op: OpContext): Promise<AssumptionFailure | null> {
    const checks = op.core.assumptions?.checks ?? []
    const foreign = (topic: string, what: string, checkIndex: number): AssumptionFailure => op.view.publicOnly
      ? { code: 'partition:public_op_private_assumption', detail: `Public op cannot ${what} private topic ${topic}`, checkIndex }
      : { code: 'group:foreign_assumption', detail: `Op cannot ${what} topic ${topic} of another key group`, checkIndex }
    for (let i = 0; i < checks.length; i++) {
      const chk: OperationAssumption = checks[i]!
      if (chk.kind === 'op_accepted' || chk.kind === 'op_rejected' || chk.kind === 'op_present') {
        const st = op.view.opOutcome(chk.opId)
        if (st === null) return { code: 'assumption:missing_op', detail: `Required op ${chk.opId} not present`, checkIndex: i }
        if (chk.kind === 'op_accepted' && st !== 'accepted') {
          return { code: 'assumption:dependency_rejected', detail: `Required op ${chk.opId} was rejected`, checkIndex: i }
        }
        if (chk.kind === 'op_rejected' && st !== 'rejected') {
          return { code: 'assumption:expected_rejected', detail: `Expected op ${chk.opId} to be rejected`, checkIndex: i }
        }
      } else if (chk.kind === 'author_last_op') {
        const targetAuthor = chk.author ?? op.authorHex
        const ids = op.view.authorLastOpIds
        const actual = Object.hasOwn(ids, targetAuthor) ? ids[targetAuthor]! : null
        if (actual !== chk.lastOpId) {
          return { code: 'assumption:author_history_mismatch', detail: `Author ${targetAuthor} lastOpId expected ${String(chk.lastOpId)}, got ${String(actual)}`, checkIndex: i }
        }
      } else if (chk.kind === 'topic_revision') {
        if (!op.view.visible(chk.topic)) return foreign(chk.topic, 'assume', i)
        const ids = op.view.topicLastOpIds
        const actual = Object.hasOwn(ids, chk.topic) ? ids[chk.topic]! : null
        if (actual !== chk.lastOpId) {
          return { code: 'assumption:topic_modified', detail: `Topic ${chk.topic} lastOpId expected ${String(chk.lastOpId)}, got ${String(actual)}`, checkIndex: i }
        }
      } else if (chk.kind === 'query_match') {
        if (!op.view.visible(chk.topic)) return foreign(chk.topic, 'query', i)
        let config: ReducersConfig
        try {
          config = reducersConfigOf(work.topics.$reducers)
        } catch (err) {
          return { code: 'reducers_config_invalid', detail: err instanceof Error ? err.message : String(err), checkIndex: i }
        }
        const binding = config.topics[chk.topic]
        const topicState: JsonValue = Object.hasOwn(work.topics, chk.topic) ? work.topics[chk.topic]! : null
        let actualValue: JsonValue = topicState
        if (binding !== undefined) {
          const qRes = await this.#invokeFor(op, config, binding, {
            topic: chk.topic,
            method: 'query',
            state: topicState,
            payload: chk.query,
            topics: op.view.filter(work.topics),
            casPartition: op.view.publicOnly || isControlTopic(chk.topic) ? 'public' : 'private',
            readOnly: true,
          })
          if (qRes.ok) actualValue = qRes.value
          else if (qRes.code !== 'vm:missing_method:query') {
            return { code: 'assumption:query_failed', detail: qRes.detail ?? qRes.code, checkIndex: i }
          }
        }
        if (canonicalJson(actualValue) !== canonicalJson(chk.expect)) {
          return { code: 'assumption:query_mismatch', detail: `Query assumption ${i} on ${chk.topic} did not match`, checkIndex: i }
        }
      }
    }
    return null
  }

  /** Global gates can be checked against a fixed pre-state before an atomic history evolves. */
  async #authorize(work: KernelMutableState, op: OpContext): Promise<Extract<EvaluateResult, { kind: 'rejected' }> | null> {
    const core = op.core
    let config: ReducersConfig
    try { config = reducersConfigOf(work.topics.$reducers) } catch (error) {
      return { kind: 'rejected', code: 'reducers_config_invalid', detail: error instanceof Error ? error.message : String(error) }
    }
    // 1. Global fail-closed $admission.authorize(state, tx, ctx) gate (monotonic attenuation: topic
    //    reducers can only tighten, never weaken global admission decisions).
    const admission = config.topics.$admission
    // Target authorization runs for EVERY operation, including admission-only transactions.
    // A missing target hook means exact-log isolation; cross-log admission is always explicit.
    if (admission !== undefined) {
      const target = await this.#invokeFor(op, config, admission, {
        topic: '$admission', method: 'authorizeLogTarget',
        state: Object.hasOwn(work.topics, '$admission') ? work.topics.$admission! : null,
        payload: null, topics: filterPublicTopics(work.topics), casPartition: 'public',
        readOnly: true, controlTx: true,
      })
      if (!target.ok && target.code === 'vm:missing_method:authorizeLogTarget') {
        if (bytesToHex(core.logId) !== this.logIdHex || (core.importedFrom !== undefined || op.source !== undefined)) return { kind: 'rejected', code: 'log_target_mismatch' }
      } else {
        const denied = decisionDenial(target, 'authorizeLogTarget', 'log_target_mismatch')
        if (denied !== null) return denied
        if (!target.ok || (target.value !== true && !(target.value !== null && typeof target.value === 'object' && !Array.isArray(target.value) && (target.value as Readonly<Record<string, JsonValue>>).ok === true))) {
          return { kind: 'rejected', code: 'log_target_mismatch' }
        }
      }
    } else if (bytesToHex(core.logId) !== this.logIdHex || (core.importedFrom !== undefined || op.source !== undefined)) {
      return { kind: 'rejected', code: 'log_target_mismatch' }
    }
    if (admission !== undefined && (core.historyInclusion !== undefined || core.updates.some(u => u.topic !== '$admission'))) {
      const authRes = await this.#invokeFor(op, config, admission, {
        topic: '$admission',
        method: 'authorize',
        state: Object.hasOwn(work.topics, '$admission') ? work.topics.$admission! : null,
        payload: null,
        topics: filterPublicTopics(work.topics),
        casPartition: 'public',
        readOnly: true,
        controlTx: true,
      })
      const denied = decisionDenial(authRes, 'authorize', 'admission_denied')
      if (denied !== null) return denied
    }

    return null
  }

  /**
   * The single candidate pipeline shared by normal application and `onConflict` recording:
   * `$admission.authorize` -> reduce (every update) or onConflict (primary update) -> `$reducers`
   * validation -> kernel `$seals` monotonicity + enforcement -> `$admission.verify`.
   * Returns the candidate topic states to commit, or the rejection.
   */
  async #evaluate(work: KernelMutableState, op: OpContext, conflict: AssumptionFailure | null): Promise<EvaluateResult> {
    const core = op.core
    const workingTopics: Record<string, JsonValue> = { ...work.topics }
    const workingHashes = new Map<string, string>()

    if (op.preAuthorized !== true) {
      const denial = await this.#authorize(work, op)
      if (denial !== null) return denial
    }

    // 2. Produce the candidate: every update through its reducer, or the primary update's onConflict.
    const events: EmittedKernelEvent[] = []
    const updates = conflict === null ? core.updates : core.updates.slice(0, 1)
    for (const update of updates) {
      let stepConfig: ReducersConfig
      try {
        stepConfig = reducersConfigOf(workingTopics.$reducers)
      } catch (err) {
        return { kind: 'rejected', code: 'reducers_config_invalid', detail: err instanceof Error ? err.message : String(err) }
      }
      const binding = stepConfig.topics[update.topic]
      if (binding === undefined) {
        // No reducer for $reducers means rules are permanently frozen; any other unbound topic rejects cleanly.
        return { kind: 'rejected', code: update.topic === '$reducers' ? 'reducers_frozen' : `no_reducer:${update.topic}` }
      }
      const res = await this.#invokeFor(op, stepConfig, binding, {
        topic: update.topic,
        method: conflict === null ? 'reduce' : 'onConflict',
        state: Object.hasOwn(workingTopics, update.topic) ? workingTopics[update.topic]! : null,
        payload: update.input,
        topics: op.view.filter(workingTopics),
        casPartition: op.casPartition,
        readOnly: false,
        ...(conflict === null ? {} : { conflict }),
      })
      if (!res.ok) return { kind: 'rejected', code: res.code, ...(res.detail === undefined ? {} : { detail: res.detail }) }
      const out = res.value
      if (out === null || typeof out !== 'object' || Array.isArray(out)) return { kind: 'rejected', code: 'vm:invalid_reducer_return' }
      const outRec = out as Readonly<Record<string, JsonValue>>
      if (typeof outRec.ok !== 'boolean') return { kind: 'rejected', code: 'vm:invalid_reducer_return' }
      if (!outRec.ok) {
        return {
          kind: 'rejected',
          code: typeof outRec.code === 'string' && outRec.code.length > 0 ? outRec.code : 'reducer:rejected',
          ...(typeof outRec.detail === 'string' ? { detail: outRec.detail } : {}),
        }
      }
      const nextTopicState: JsonValue = outRec.state === undefined ? null : outRec.state
      const digest = jsonDigest(nextTopicState)
      if (digest.bytes > this.genesis.limits.maxTopicStateBytes) return { kind: 'rejected', code: 'limit:max_topic_state_bytes' }
      if (update.topic === '$reducers') {
        try { reducersConfigOf(nextTopicState) } catch (err) {
          return { kind: 'rejected', code: 'reducers_config_invalid', detail: err instanceof Error ? err.message : String(err) }
        }
      }
      workingTopics[update.topic] = nextTopicState
      workingHashes.set(update.topic, digest.hash)
      if (Array.isArray(outRec.events)) {
        for (const rawEv of outRec.events as readonly JsonValue[]) {
          if (rawEv === null || typeof rawEv !== 'object' || Array.isArray(rawEv)) continue
          const ev = rawEv as Readonly<Record<string, JsonValue>>
          if (typeof ev.topic !== 'string') continue
          events.push({
            opId: op.opIdHex,
            eventOrdinal: events.length,
            topic: ev.topic,
            payload: ev.payload ?? null,
            author: op.authorHex,
            operationId: core.operationId,
            authorTimestampMs: core.authorTimestampMs,
          })
        }
      }
    }

    // 3. Kernel-enforced monotonic immutability ($seals): existing seals can never be removed or
    //    weakened, and every reducer pin and frozen/append-only path lock holds.
    const sealMono = checkSealsMonotonicity(work.topics.$seals, workingTopics.$seals)
    if (!sealMono.ok) return { kind: 'rejected', code: sealMono.code, detail: sealMono.detail }
    const sealCheck = checkSealsEnforced(work.topics.$seals, work.topics, workingTopics)
    if (!sealCheck.ok) return { kind: 'rejected', code: sealCheck.code, detail: sealCheck.detail }
    if (this.genesis.privateLog) {
      const privateCheck = this.#checkPrivatePartitionRules(work.topics, workingTopics, op)
      if (privateCheck !== null) return privateCheck
    }

    // 4. Optional flat semantic post-condition $admission.verify(before, after, tx, ctx), resolved
    //    from the post-state config; skipped in O(1) once a binding is known not to export verify.
    let postConfig: ReducersConfig | null = null
    try { postConfig = reducersConfigOf(workingTopics.$reducers) } catch { /* validated above */ }
    const postAdmission = postConfig?.topics.$admission
    if (postConfig !== null && postAdmission !== undefined) {
      const verifyKey = reducerBindingTag(workingTopics.$reducers, '$admission')
      if (this.#admissionHasVerify.get(verifyKey) !== false) {
        const visibleAfter = op.view.filter(workingTopics)
        const vRes = await this.#invokeFor(op, postConfig, postAdmission, {
          topic: '$admission',
          method: 'verify',
          state: Object.hasOwn(visibleAfter, '$admission') ? visibleAfter.$admission! : null,
          payload: { before: op.view.filter(work.topics), after: visibleAfter },
          topics: visibleAfter,
          casPartition: op.casPartition,
          readOnly: true,
          controlTx: true,
        })
        const missing = !vRes.ok && vRes.code === 'vm:missing_method:verify'
        this.#admissionHasVerify.set(verifyKey, !missing)
        const denied = decisionDenial(vRes, 'verify', 'verify:rejected')
        if (denied !== null) return denied
      }
    }
    return { kind: 'commit', topics: workingTopics, hashes: workingHashes, events }
  }

  /**
   * Private-log rules that keep private names out of public state and keep partitions stable:
   * - `$seals.paths` may only name `$*` topics; private path seals live in the group-scoped
   *   encrypted topic `chronolog.seals.<group>` and are enforced (monotonic + frozen/append-only)
   *   only inside that group's partition, for that group's topics.
   * - Topic group bindings (`$reducers.topics[t].group`) are immutable: a bound topic can never be
   *   unbound or moved to another group (its state stays in one partition forever), and
   *   `chronolog.seals.<g>` must be bound to group `<g>`.
   */
  #checkPrivatePartitionRules(
    before: Readonly<Record<string, JsonValue>>,
    after: Readonly<Record<string, JsonValue>>,
    op: OpContext,
  ): { readonly kind: 'rejected'; readonly code: string; readonly detail: string } | null {
    if (after.$seals !== before.$seals) {
      const leaked = Object.keys(normalizeSealsState(after.$seals).paths).find(t => !isControlTopic(t))
      if (leaked !== undefined) return { kind: 'rejected', code: 'seal:private_path_public', detail: leaked }
    }
    if (after.$reducers !== before.$reducers) {
      const prior = topicNamesOf(before.$reducers)
      const next = topicNamesOf(after.$reducers)
      for (const name of prior) {
        if (!next.has(name) || groupOfTopic(before, name) !== groupOfTopic(after, name)) {
          return { kind: 'rejected', code: 'reducers:group_binding_immutable', detail: name }
        }
      }
      for (const name of next) {
        if (name.startsWith(PRIVATE_SEALS_PREFIX) && groupOfTopic(after, name) !== name.slice(PRIVATE_SEALS_PREFIX.length)) {
          return { kind: 'rejected', code: 'reducers:private_seals_group_mismatch', detail: name }
        }
      }
    }
    const group = op.core.visibility === 'encrypted' ? groupOfTopic(before, op.core.updates[0]?.topic ?? '') : null
    if (group === null) return null
    const sealsTopic = PRIVATE_SEALS_PREFIX + group
    const mono = checkSealsMonotonicity(before[sealsTopic], after[sealsTopic])
    if (!mono.ok) return { kind: 'rejected', code: mono.code, detail: mono.detail }
    if (after[sealsTopic] !== before[sealsTopic]) {
      const foreign = Object.keys(normalizeSealsState(after[sealsTopic]).paths).find(t => isControlTopic(t) || groupOfTopic(after, t) !== group)
      if (foreign !== undefined) return { kind: 'rejected', code: 'seal:private_path_foreign_group', detail: foreign }
    }
    const enforced = checkSealsEnforced(before[sealsTopic], before, after)
    return enforced.ok ? null : { kind: 'rejected', code: enforced.code, detail: enforced.detail }
  }

  /** Execute a pure read-only query against a topic's query() export (or return raw topic state if no query export). */
  async query(topic: string, input: JsonValue = null, topicsOverride?: Readonly<Record<string, JsonValue>>): Promise<JsonValue> {
    const sourceTopics = topicsOverride ?? this.#topics
    const normalizedInput = normalizeJsonValue(input)
    let cacheKey: string | null = null
    if (topicsOverride === undefined) {
      cacheKey = `${topic}\0${this.#queryScope(topic)}\0${bytesToHex(encodeCanonicalJsonCbor(normalizedInput))}`
      const hit = this.#queryCache.get(cacheKey)
      if (hit !== undefined) {
        // Refresh LRU order and return a defensive clone so callers cannot mutate cached snapshots.
        this.#queryCache.delete(cacheKey)
        this.#queryCache.set(cacheKey, hit)
        return structuredClone(hit)
      }
    }
    const reducersConfig = reducersConfigOf(sourceTopics.$reducers)
    const binding = reducersConfig.topics[topic]
    const state = Object.hasOwn(sourceTopics, topic) ? sourceTopics[topic]! : null
    if (binding === undefined) return structuredClone(state)
    const isPublicOnly = this.genesis.privateLog && isControlTopic(topic)
    const casPartition: CasPartition = isPublicOnly ? 'public' : 'private'
    const visibleTopics = isPublicOnly
      ? filterPublicTopics(sourceTopics)
      : sourceTopics
    const visibleTopicLastOps: Record<string, string> = {}
    for (const [tName, lastId] of this.#topicLastOpIds) {
      if (isPublicOnly && !isControlTopic(tName)) continue
      visibleTopicLastOps[tName] = lastId
    }
    const visibleAuthorLastOps = Object.fromEntries(isPublicOnly ? this.#publicAuthorLastOpIds : this.#authorLastOpIds)
    const visibleOpOutcome = (opId: string): 'accepted' | 'rejected' | null => {
      const committed = this.#outcomes.length
      if (!this.#logsDirty) {
        const hit = this.#outcomeLog.getBefore(opId, committed)
        if (hit !== undefined) return (isPublicOnly && hit.visibility !== 'public') ? null : hit.outcome
      }
      for (let i = committed - 1; i >= 0; i--) {
        const o = this.#outcomes[i]!
        if (o.opId === opId) return (isPublicOnly && o.visibility !== 'public') ? null : o.outcome
      }
      return null
    }
    const historyRows = this.#outcomes
      .filter(o => !isPublicOnly || o.visibility === 'public')
      .map((o, idx) => ({
        seq: this.#frontierOrderLength + idx,
        opId: o.opId,
        author: o.author,
        operationId: o.operationId,
        authorTimestampMs: Number(o.authorTimestampMs),
        visibility: o.visibility,
        outcome: o.outcome,
        rejectionCode: o.rejectionCode,
      }))
    const res = await this.sandbox.invoke({
      logId: this.logIdHex,
      imports: reducersConfig.imports,
      builtins: reducersConfig.runtime.builtins,
      topicBindings: reducersConfig.topics,
      moduleSpecifier: binding.module,
      exportName: binding.export ?? 'default',
      method: 'query',
      state,
      payload: normalizedInput,
      opOutcome: visibleOpOutcome,
      topicLastOpIds: visibleTopicLastOps,
      authorLastOpIds: visibleAuthorLastOps,
      historyRows,
      topics: visibleTopics,
      ...(binding.config === undefined ? {} : { config: binding.config }),
      cas: this.cas,
      casPartition,
      readOnly: true,
      maxMemoryBytes: this.genesis.limits.maxMemoryBytes,
      ...this.#fuelOf(reducersConfig, binding),
      local: true,
    })
    if (!res.ok) {
      if (res.code === 'vm:missing_method:query') return structuredClone(state)
      throw new Error(`KERNEL_QUERY_FAILED:${res.code}:${res.detail ?? ''}`)
    }
    if (cacheKey !== null && this.#topics === sourceTopics) {
      this.#queryCache.set(cacheKey, res.value)
      if (this.#queryCache.size > 256) {
        const oldest = this.#queryCache.keys().next().value
        if (oldest !== undefined) this.#queryCache.delete(oldest)
      }
    }
    // Results share immutable subtrees with kernel state: callers always get a private copy.
    return structuredClone(res.value)
  }

  /**
   * Time-travel materialization: reconstructs the exact coherent state at a specific opId
   * or at/before a timestamp without mutating live kernel state.
   */
  materializeAt(
    target: { readonly opId: string } | { readonly atTimestampMs: bigint },
  ): Promise<{
    readonly revision: KernelRevision
    readonly topics: Readonly<Record<string, JsonValue>>
    readonly orderLength: number
    readonly targetOpId: string | null
  }> {
    return this.#exclusive(() => this.#materializeAtNow(target))
  }

  async #materializeAtNow(
    target: { readonly opId: string } | { readonly atTimestampMs: bigint },
  ): Promise<{
    readonly revision: KernelRevision
    readonly topics: Readonly<Record<string, JsonValue>>
    readonly orderLength: number
    readonly targetOpId: string | null
  }> {
    let targetLen = 0
    if ('opId' in target) {
      const idx = this.#order.findIndex(item => bytesToHex(item.opId) === target.opId)
      if (idx < 0) throw new Error(`TIME_TRAVEL_OP_NOT_FOUND:${target.opId}`)
      targetLen = idx + 1
    } else {
      for (let i = 0; i < this.#order.length; i++) {
        if (operationOrderOf(this.#order[i]!).authorTimestampMs <= target.atTimestampMs) {
          targetLen = i + 1
        } else {
          break
        }
      }
    }

    let snapIndex = 0
    for (const idx of this.#snapshots.keys()) {
      if (idx <= targetLen && idx > snapIndex) snapIndex = idx
    }
    const snap = this.#snapshots.get(snapIndex)
    if (snap === undefined) throw new Error('TIME_TRAVEL_BEFORE_FRONTIER')
    if (this.#logsDirty) throw new Error('KERNEL_REPLAY_IN_PROGRESS')
    const work: KernelMutableState = {
      topics: { ...snap.topics },
      topicHashes: new Map(snap.topicHashes),
      seen: this.#seen.clone(snap.seenLength),
      outcomes: this.#outcomeLog.clone(snapIndex),
      topicLastOpIds: new Map(snap.topicLastOpIds),
      authorLastOpIds: new Map(snap.authorLastOpIds),
      publicAuthorLastOpIds: new Map(snap.publicAuthorLastOpIds),
      epochOpCounts: new Map(snap.epochOpCounts),
      historyDigests: new Map(snap.historyDigests),
      stateRoot: snap.stateRoot,
    }

    this.cas.beginBatch()
    try {
      for (let i = snapIndex; i < targetLen; i++) {
        const entry = this.#order[i]!
        const opIdHex = bytesToHex(entry.opId)
        const authorHex = bytesToHex(operationOrderOf(entry).author)
        const step = await this.#applyOne(work, entry, opIdHex, authorHex)
        if (step.kind === 'stuck') throw new KernelStuckError(step.stuck.opId, step.stuck.topic, step.stuck.method, step.stuck.authorTimestampMs)
        if (step.kind === 'missing') {
          throw new MissingDependencyError(step.dependency.split('/')[1] ?? step.dependency, 'cas')
        }
      }
      // Keep ephemeral replay writes out of persisted CAS (rollbackBatch discards uncommitted staging)
      this.cas.rollbackBatch()
    } catch (err) {
      this.cas.rollbackBatch()
      throw err
    }

    const revision: KernelRevision = {
      stateRoot: work.stateRoot,
      historyDigest: combineHistoryDigests(work.historyDigests),
      digest: computeRevisionDigest(combineHistoryDigests(work.historyDigests), work.stateRoot, 'local', this.#policyContextDigest),
      view: 'local',
      orderLength: targetLen,
      eventsFrom: this.#frontierOrderLength,
    }
    return {
      revision,
      topics: structuredClone(work.topics),
      orderLength: targetLen,
      targetOpId: targetLen > 0 ? bytesToHex(this.#order[targetLen - 1]!.opId) : null,
    }
  }

  /** Execute a read-only query against a historical revision (by opId or timestamp). */
  async queryAt(
    topic: string,
    input: JsonValue,
    target: { readonly opId: string } | { readonly atTimestampMs: bigint },
  ): Promise<{
    readonly revision: KernelRevision
    readonly targetOpId: string | null
    readonly value: JsonValue
  }> {
    const snap = await this.materializeAt(target)
    const value = await this.query(topic, input, snap.topics)
    return { revision: snap.revision, targetOpId: snap.targetOpId, value }
  }

  /** Collect exported command/query descriptions across all bound topics (for MCP & scoped tools). */
  async describe(): Promise<Readonly<Record<string, JsonValue>>> {
    const reducersConfig = reducersConfigOf(this.#topics.$reducers)
    const out: Record<string, JsonValue> = {}
    const liveKeys = new Set<string>()
    for (const [topic, binding] of Object.entries(reducersConfig.topics)) {
      if (this.blindHostMode && this.genesis.privateLog && !isControlTopic(topic)) continue
      const key = `${topic}\0${this.#queryScope(topic)}`
      liveKeys.add(key)
      if (this.#describeCache.has(key)) {
        const hit = this.#describeCache.get(key)
        if (hit !== undefined) out[topic] = structuredClone(hit)
        continue
      }
      const state = Object.hasOwn(this.#topics, topic) ? this.#topics[topic]! : null
      const casPartition: CasPartition = (this.genesis.privateLog && isControlTopic(topic)) ? 'public' : 'private'
      const res = await this.sandbox.invoke({
        logId: this.logIdHex,
        imports: reducersConfig.imports,
        builtins: reducersConfig.runtime.builtins,
        topicBindings: reducersConfig.topics,
        moduleSpecifier: binding.module,
        exportName: binding.export ?? 'default',
        method: 'describe',
        state,
        payload: null,
        topics: this.blindHostMode ? filterPublicTopics(this.#topics) : this.#topics,
        ...(binding.config === undefined ? {} : { config: binding.config }),
        cas: this.cas,
        casPartition,
        readOnly: true,
        maxMemoryBytes: this.genesis.limits.maxMemoryBytes,
        ...this.#fuelOf(reducersConfig, binding),
        local: true,
      })
      if (res.ok) out[topic] = res.value
      this.#describeCache.set(key, res.ok ? structuredClone(res.value) : undefined)
    }
    for (const key of [...this.#describeCache.keys()]) if (!liveKeys.has(key)) this.#describeCache.delete(key)
    return out
  }

  /**
   * Cache scope for read-only calls on `topic`: everything such a call can observe. Control topics on
   * private logs can only observe control topics (partition rule), so app writes never invalidate them.
   */
  #queryScope(topic: string): string {
    if (this.genesis.privateLog && isControlTopic(topic)) {
      let scope = ''
      for (const [name, hash] of this.#topicHashes) if (isControlTopic(name)) scope += `${name}=${hash};`
      return scope
    }
    return this.#stateRoot
  }

  /**
   * Simulate an operation against the current materialized state without mutating
   * persisted CAS, kernel state, or outcomes (ephemeral dry-run).
   */
  async simulate(entry: KernelOperationInput): Promise<{
    readonly ok: boolean
    readonly outcome: 'accepted' | 'rejected'
    readonly rejectionCode: string | null
    readonly rejectionDetail?: string
    readonly events: readonly EmittedKernelEvent[]
    readonly changedTopics: readonly string[]
    readonly stateRoot: string
  }> {
    if (this.#logsDirty) throw new Error('KERNEL_REPLAY_IN_PROGRESS')
    const work: KernelMutableState = {
      topics: { ...this.#topics },
      topicHashes: new Map(this.#topicHashes),
      seen: this.#seen.clone(this.#committedSeenLength),
      outcomes: this.#outcomeLog.clone(this.#outcomes.length),
      topicLastOpIds: new Map(this.#topicLastOpIds),
      authorLastOpIds: new Map(this.#authorLastOpIds),
      publicAuthorLastOpIds: new Map(this.#publicAuthorLastOpIds),
      epochOpCounts: new Map(this.#epochOpCounts),
      historyDigests: new Map(this.#historyDigests),
      stateRoot: this.#stateRoot,
    }
    const opIdHex = bytesToHex(entry.opId)
    const authorHex = bytesToHex(entry.core.author)
    this.cas.beginBatch()
    try {
      const step = await this.#applyOne(work, entry, opIdHex, authorHex)
      if (step.kind === 'stuck') throw new KernelStuckError(step.stuck.opId, step.stuck.topic, step.stuck.method, step.stuck.authorTimestampMs)
      if (step.kind === 'missing') {
        throw new MissingDependencyError(step.dependency.split('/')[1] ?? step.dependency, 'cas')
      }
      const changedTopics: string[] = []
      for (const [name, hash] of work.topicHashes) {
        if (this.#topicHashes.get(name) !== hash) changedTopics.push(name)
      }
      changedTopics.sort()
      return {
        ok: step.outcome.outcome === 'accepted',
        outcome: step.outcome.outcome,
        rejectionCode: step.outcome.rejectionCode,
        ...(step.outcome.rejectionDetail === undefined ? {} : { rejectionDetail: step.outcome.rejectionDetail }),
        events: step.outcome.events,
        changedTopics,
        stateRoot: work.stateRoot,
      }
    } finally {
      this.cas.rollbackBatch()
    }
  }

  /**
   * Create a deterministic `AdmissionEvaluator` that invokes the log's state-defined
   * `$admission.admit(state, { logId, ops, evidence, pinnedFrontier }, ctx)` function
   * against public control state and available external evidence. Runs identically on
   * browsers, Node agents, and blind Cloudflare Worker hosts.
   */
  createAdmissionEvaluator(): (input: {
    readonly logId: string
    readonly ops: readonly { readonly opId: string; readonly author: string; readonly authorTimestampMs: bigint; readonly visibility: 'public' | 'encrypted' }[]
    readonly evidence: readonly unknown[]
    readonly pinnedFrontier?: { readonly closedThroughMs: bigint; readonly stateRoot: string; readonly historyDigest: string; readonly includedOpIds: readonly string[] } | null
  }) => Promise<{
    readonly closedThroughMs?: number | string | bigint | null
    readonly includedOpIds?: readonly string[]
    readonly excludedOpIds?: readonly string[]
    readonly verifiedEvidenceIndices?: readonly number[]
    readonly latestCheckpointIndex?: number | null
    readonly equivocations?: readonly { readonly signer: string; readonly scopeId?: string; readonly reason: string; readonly detail?: string }[]
  } | null> {
    const toJsonSafe = (value: unknown, depth = 0): JsonValue => {
      if (depth > 16 || value === null || value === undefined) return null
      if (typeof value === 'boolean' || typeof value === 'string') return value
      if (typeof value === 'number') return Number.isFinite(value) ? value : String(value)
      if (typeof value === 'bigint') return value <= BigInt(Number.MAX_SAFE_INTEGER) && value >= BigInt(Number.MIN_SAFE_INTEGER) ? Number(value) : value.toString()
      if (value instanceof Uint8Array) return bytesToHex(value)
      if (Array.isArray(value)) return value.map(item => toJsonSafe(item, depth + 1))
      if (typeof value === 'object') {
        const out: Record<string, JsonValue> = {}
        for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
          if (v !== undefined) out[k] = toJsonSafe(v, depth + 1)
        }
        return out
      }
      return null
    }
    return async (input) => {
      let reducersConfig: ReducersConfig
      try { reducersConfig = reducersConfigOf(this.#topics.$reducers) } catch { return null }
      const binding = reducersConfig.topics.$admission
      if (binding === undefined) return null
      const visibleControlTopics = filterPublicTopics(this.#topics)
      const payload = toJsonSafe(input)
      const reads = new Map<string, CasReadDependency>()
      const admissionCas = traceCasReads(this.cas, dependency => reads.set(`${dependency.partition}:${dependency.hash}`, dependency))
      try {
        const res = await this.sandbox.invoke({
          logId: this.logIdHex,
          imports: reducersConfig.imports,
          builtins: reducersConfig.runtime.builtins,
          topicBindings: reducersConfig.topics,
          moduleSpecifier: binding.module,
          exportName: binding.export ?? 'default',
          method: 'admit',
          state: visibleControlTopics.$admission ?? null,
          payload,
          topics: visibleControlTopics,
          ...(binding.config === undefined ? {} : { config: binding.config }),
          cas: admissionCas,
          casPartition: 'public',
          readOnly: true,
          maxMemoryBytes: this.genesis.limits.maxMemoryBytes,
          ...this.#fuelOf(reducersConfig, binding),
        })
        if (!res.ok || res.value === null || typeof res.value !== 'object' || Array.isArray(res.value)) return null
        return res.value as {
          readonly closedThroughMs?: number | string | bigint | null
          readonly includedOpIds?: readonly string[]
          readonly excludedOpIds?: readonly string[]
          readonly verifiedEvidenceIndices?: readonly number[]
          readonly latestCheckpointIndex?: number | null
          readonly equivocations?: readonly { readonly signer: string; readonly scopeId?: string; readonly reason: string; readonly detail?: string }[]
        }
      } catch {
        return null
      } finally {
        this.#admissionReadDependencies = [...reads.values()]
      }
    }
  }

  /**
   * The `$admission` signal rules that apply to `author` at the current stateRoot, in order
   * (`query('$admission', { kind: 'signals', author, atMs })`). The verifier picks the first rule
   * whose `topicPattern` matches a signal's topic; no match, or a failed query, denies.
   */
  async signalPolicy(author: string, atMs = 0): Promise<{ readonly rules: readonly AuthorSignalRule[] }> {
    const val = await this.query('$admission', { kind: 'signals', author, atMs }).catch(() => null)
    if (val !== null && typeof val === 'object' && !Array.isArray(val) && Array.isArray((val as Readonly<Record<string, JsonValue>>).rules)) {
      const rules: AuthorSignalRule[] = []
      for (const raw of (val as Readonly<Record<string, JsonValue>>).rules as readonly JsonValue[]) {
        // A malformed rule could be a deny: the whole policy fails closed rather than skipping it.
        if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return { rules: [] }
        const r = raw as Readonly<Record<string, JsonValue>>
        if (typeof r.topicPattern !== 'string' || (r.effect !== 'allow' && r.effect !== 'deny')) return { rules: [] }
        rules.push({ topicPattern: r.topicPattern, effect: r.effect, maxTtlMs: typeof r.maxTtlMs === 'number' ? r.maxTtlMs : 30_000, allowRelay: r.allowRelay !== false })
      }
      return { rules }
    }
    return { rules: [] }
  }
}
