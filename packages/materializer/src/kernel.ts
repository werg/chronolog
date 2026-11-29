import { perfCount, perfTimeAsync, utf8 } from '@chronolog/canonical'
import {
  bytesToHex,
  decodeCanonicalCbor,
  hexToBytes,
  DEFAULT_DECODE_LIMITS,
  encodeCanonicalCbor,
  hashDomainSync,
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
  isControlTopic,
  normalizeJsonValue,
  PRIVATE_SEALS_PREFIX,
  operationIdDigest,
  type LogGenesis,
  type JsonValue,
  type OperationAssumption,
  type OperationCore,
  type OperationVisibility,
  type ReducersConfig,
} from '@chronolog/protocol'
import { computeCasHash, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import { jsonDigest } from './json-tree.js'
import { resolveFuel, resolvedModuleRef } from './fuel-policy.js'
import { SortedInputIndex, type SortedInputEntry } from './sorted-inputs.js'
import { STANDARD_MODULE_IMPORTS, STANDARD_MODULE_SOURCES } from './std-modules.js'
import { ReducerStuckError, UNMETERED_FUEL } from './wasm-sandbox.js'
import { decodeOutcomePage, encodeOutcomePage, type EmittedKernelEvent, type KernelMaterializedCache, type KernelOperationOutcome } from './materialized-cache.js'
export type { EmittedKernelEvent, KernelMaterializedCache, KernelOperationOutcome } from './materialized-cache.js'
import {
  MissingDependencyError,
  QuickJsSandbox,
  type QuickJsSandboxOptions,
  type ReducerInvocationResult,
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
  /** Key group (`'default'` or opaque 64-hex id) whose envelope this encrypted operation came from. */
  readonly group?: string
  /**
   * Public envelope epoch of an encrypted operation on a private log. Required to enforce the
   * group's `policy.maxOpsPerEpoch`: when that budget is set, an encrypted op without it is rejected.
   */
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
}

interface CommitCandidate {
  readonly kind: 'commit'
  readonly topics: Record<string, JsonValue>
  readonly hashes: ReadonlyMap<string, string>
  readonly events: readonly EmittedKernelEvent[]
}

type EvaluateResult = CommitCandidate | { readonly kind: 'rejected'; readonly code: string; readonly detail?: string }

/**
 * Interpret an authorize/verify result: null when allowed (including a module that does not export
 * the method), otherwise the rejection. `false` or `{ ok: false, code?, detail? }` deny.
 */
function decisionDenial(
  res: ReducerInvocationResult,
  method: 'authorize' | 'verify',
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

/** Suffix length that triggers a fold, and the suffix kept after it (TopicKernelOptions.fold). */
const FOLD_HIGH = 1024
const FOLD_KEEP = 256
/** Outcomes per archive page, and the encoded size at which a page is cut early. */
const ARCHIVE_PAGE = 256
const ARCHIVE_PAGE_BYTES = 1024 * 1024

/** Folded ops between fold checkpoints (TopicKernelOptions.fold.checkpoint). */
const FOLD_CHECKPOINT = 1024
/**
 * Suffix snapshots are kept every `snapshotInterval` ops within this many ops of the tip; older
 * ones thin out exponentially (spacing doubles with each doubling of the distance), so a suffix of
 * S ops holds O(log S) rollback snapshots and the CAS state they pin, folded or not.
 */
const DENSE_SNAPSHOT_WINDOW = 128
/** Fold checkpoints kept at full density (the newest ones); older ones thin out exponentially. */
const DENSE_CHECKPOINTS = 2
const CHECKPOINT_TAG = 'chronolog-fold-checkpoint/v1'

/** Canonical order key of one op. */
interface OrderKey { readonly authorTimestampMs: bigint; readonly author: Uint8Array; readonly opId: Uint8Array }

/**
 * Folded state at an archive position: a late op that sorts before folded history rewinds to the
 * nearest checkpoint at or before it and replays only from there (not every held op).
 */
interface FoldCheckpoint {
  /** Archive length at the checkpoint (ops folded through `last`). */
  readonly pos: number
  readonly last: OrderKey
  /** frontierMaxTimestampMs at the checkpoint. */
  readonly maxTs: bigint
  /** State at the checkpoint, while held in memory (`seenLength` is then a live length of `#seen`). */
  readonly snapshot: KernelSnapshot | null
  /** CAS node (`CHECKPOINT_TAG`) once durably stored, or null. */
  hash: string | null
  /** Set when the checkpoint cannot be stored (a topic over the CAS chunk limit): memory only. */
  unstorable?: boolean
}

/** One encoded archive page; `bytes` is held until the page is durably stored. */
interface ArchivePage {
  readonly start: number
  readonly count: number
  readonly hash: string
  /** Full, or cut by size: never re-encoded. */
  readonly sealed: boolean
  readonly bytes: Uint8Array | null
}

/** Bucket count of the paged idempotency set (`SeenSet`). */
const SEEN_BUCKETS = 256
const SEEN_ROOT_TAG = 'chronolog-seen/v2'

/** FNV-1a bucket of an idempotency key: a deterministic partition only (buckets are hashed by CAS). */
function seenBucketOf(key: string): number {
  let h = 0x811c9dc5
  for (let i = 0; i < key.length; i++) { h ^= key.charCodeAt(i); h = Math.imul(h, 0x01000193) }
  return (h >>> 0) % SEEN_BUCKETS
}

let emptySeenBucketBytes: Uint8Array | undefined
/** Canonical encoding of an empty bucket, shared by every empty bucket (callers never mutate it). */
function emptySeenBucket(): Uint8Array {
  return emptySeenBucketBytes ??= encodeCanonicalCbor([])
}

/**
 * The idempotency set (`(visibility, author, operationId)` keys) with a paged commitment: keys fall
 * into SEEN_BUCKETS buckets, each a CAS node of its sorted keys, under one root node
 * `[SEEN_ROOT_TAG, bucketHashes]` that links them. The root is a function of the key SET alone
 * (identical on every replica holding the same set).
 *
 * A set restored from a root is lazy: its base buckets load on demand (`ensure`, one CAS read per
 * bucket an op touches), so a warm open reads the root only. Keys added since then form the live
 * log (application order), which `truncate` rewinds; base keys are never removed. A commit
 * re-encodes only the buckets changed since the last one.
 */
class SeenSet {
  /** Live keys (added since the base), in application order, with their positions. */
  readonly keys: string[] = []
  readonly #live = new Map<string, number>()
  /** Base keys per bucket (immutable once loaded; shared with clones); null until loaded. */
  readonly #base: (ReadonlySet<string> | null)[]
  /** Base bucket node hashes (of a decoded root), or null for a set built from keys. */
  readonly #baseHashes: readonly string[] | null
  readonly #cas: ContentAddressedStore | null
  /** Live keys per bucket; null on an untracked clone (time travel, simulation), which never commits. */
  readonly #liveByBucket: Set<string>[] | null
  readonly #dirty = new Set<number>()
  /** Node hash per bucket for the current keys (valid for buckets not in `#dirty`). */
  #hashes: string[] = []
  /** Bucket hashes known durable in CAS (see `commitDurable`). */
  #durable: string[] = []

  constructor(options: {
    readonly tracked?: boolean
    readonly cas?: ContentAddressedStore
    readonly baseHashes?: readonly string[]
    readonly baseKeys?: Iterable<string>
    readonly sharedBase?: (ReadonlySet<string> | null)[]
  } = {}) {
    const tracked = options.tracked ?? true
    this.#cas = options.cas ?? null
    this.#baseHashes = options.baseHashes ?? null
    this.#liveByBucket = tracked ? Array.from({ length: SEEN_BUCKETS }, () => new Set<string>()) : null
    if (options.sharedBase !== undefined) {
      this.#base = options.sharedBase
    } else if (this.#baseHashes !== null) {
      this.#base = new Array<ReadonlySet<string> | null>(SEEN_BUCKETS).fill(null)
      this.#hashes = this.#baseHashes.slice()
      this.#durable = this.#baseHashes.slice()
    } else {
      const base = Array.from({ length: SEEN_BUCKETS }, () => new Set<string>())
      for (const key of options.baseKeys ?? []) base[seenBucketOf(key)]!.add(key)
      this.#base = base
      if (tracked) for (let b = 0; b < SEEN_BUCKETS; b++) this.#dirty.add(b)
    }
  }

  /** Restored from a root or built from keys: positions start after keys a rewind cannot remove. */
  get hasBase(): boolean { return this.#baseHashes !== null || this.#base.some(b => b !== null && b.size > 0) }

  /** Live keys (base keys are not counted: positions are relative to the base). */
  get length(): number { return this.keys.length }

  /** Load the base bucket of `key` (no-op once loaded). Throws MissingDependencyError if its node is not held. */
  async ensure(key: string): Promise<void> {
    const b = seenBucketOf(key)
    if (this.#base[b] !== null) return
    const hash = this.#baseHashes![b]!
    const node = await this.#cas!.get(hash, 'any')
    if (node === null) throw new MissingDependencyError(hash, 'cas')
    const list = decodeCanonicalCbor(node.bytes, DEFAULT_DECODE_LIMITS)
    if (!Array.isArray(list)) throw new Error('SEEN_BUCKET_INVALID')
    this.#base[b] ??= new Set(list.filter((k): k is string => typeof k === 'string'))
  }

  #baseOf(b: number): ReadonlySet<string> {
    const base = this.#base[b]
    if (base === null || base === undefined) throw new Error('SEEN_BUCKET_NOT_LOADED')
    return base
  }

  /** Membership; the key's bucket must be loaded (`ensure`). */
  has(key: string): boolean {
    return this.#live.has(key) || this.#baseOf(seenBucketOf(key)).has(key)
  }

  add(key: string, _value?: true): void {
    if (this.has(key)) return
    this.#live.set(key, this.keys.length); this.keys.push(key)
    if (this.#liveByBucket !== null) { const b = seenBucketOf(key); this.#liveByBucket[b]!.add(key); this.#dirty.add(b) }
  }

  truncate(length: number): void {
    while (this.keys.length > length) {
      const key = this.keys.pop()!
      this.#live.delete(key)
      if (this.#liveByBucket !== null) { const b = seenBucketOf(key); this.#liveByBucket[b]!.delete(key); this.#dirty.add(b) }
    }
  }

  clear(): void { this.truncate(0) }

  /** Untracked copy of the base plus the first `length` live keys (base buckets are shared). */
  clone(length = this.keys.length): SeenSet {
    const out = new SeenSet({ tracked: false, ...(this.#cas === null ? {} : { cas: this.#cas }), ...(this.#baseHashes === null ? {} : { baseHashes: this.#baseHashes }), sharedBase: this.#base })
    for (let i = 0; i < length; i++) { const key = this.keys[i]!; out.#live.set(key, i); out.keys.push(key) }
    return out
  }

  /** Sorted keys of bucket `b` with only the first `length` live keys (every empty bucket shares one encoding). */
  #bucketBytes(b: number, length = this.keys.length): Uint8Array {
    const keys = [...this.#baseOf(b)]
    for (const key of this.#liveByBucket![b]!) if (this.#live.get(key)! < length) keys.push(key)
    return keys.length === 0 ? emptySeenBucket() : encodeCanonicalCbor(keys.sort())
  }

  /**
   * Bucket hashes for the base plus the first `length` live keys, staging changed nodes via `put`.
   * Empty buckets (most of them while the set is small: a fresh set dirties all SEEN_BUCKETS) share
   * one node, so it is staged and hashed once per call rather than once per bucket.
   */
  #hashesAt(length: number, put: (b: number, bytes: Uint8Array) => string): string[] {
    const empty = emptySeenBucket()
    let emptyHash: string | undefined
    const stage = (b: number, bytes: Uint8Array): string => {
      if (bytes !== empty) return put(b, bytes)
      return emptyHash ??= put(b, bytes)
    }
    for (const b of this.#dirty) this.#hashes[b] = stage(b, this.#bucketBytes(b))
    this.#dirty.clear()
    if (length === this.keys.length) return this.#hashes.slice()
    const out = this.#hashes.slice()
    const touched = new Set<number>()
    for (let i = length; i < this.keys.length; i++) touched.add(seenBucketOf(this.keys[i]!))
    for (const b of touched) out[b] = stage(b, this.#bucketBytes(b, length))
    return out
  }

  /**
   * Bucket node hashes this set relies on being stored: its base buckets (loaded lazily) and the
   * buckets `commitDurable` will not write again. GC must keep them.
   */
  heldHashes(): string[] {
    return [...new Set([...(this.#baseHashes ?? []), ...this.#durable])].filter(h => typeof h === 'string')
  }

  /** Root over the base plus the first `length` live keys, staging changed bucket nodes (putSync). Tracked sets only. */
  rootSync(cas: ContentAddressedStore, partition: CasPartition, length = this.keys.length): string {
    const hashes = this.#hashesAt(length, (_b, bytes) => cas.putSync(bytes, [], partition))
    return cas.putSync(encodeCanonicalCbor([SEEN_ROOT_TAG, hashes]), hashes, partition)
  }

  /** Root over the base plus the first `length` live keys, every bucket node it links durably stored. */
  async commitDurable(cas: ContentAddressedStore, partition: CasPartition, length = this.keys.length): Promise<string> {
    const pending = new Map<number, Uint8Array>()
    const hashes = this.#hashesAt(length, (b, bytes) => {
      const hash = computeCasHash(bytes, [])
      if (this.#durable[b] !== hash) pending.set(b, bytes)
      return hash
    })
    // Buckets with equal content (every empty bucket) are one node: store it once.
    const stored = new Set<string>()
    for (let b = 0; b < SEEN_BUCKETS; b++) {
      if (this.#durable[b] === hashes[b]) continue
      if (!stored.has(hashes[b]!)) {
        // Buckets not re-encoded in this commit were staged by an earlier rootSync.
        const bytes = pending.get(b) ?? this.#bucketBytes(b, length)
        await cas.put(bytes, [], partition)
        stored.add(hashes[b]!)
      }
      if (length === this.keys.length) this.#durable[b] = hashes[b]!
    }
    return cas.put(encodeCanonicalCbor([SEEN_ROOT_TAG, hashes]), hashes, partition)
  }
}

/**
 * Open an idempotency root lazily: only the root node is read; its bucket nodes must be held
 * (checked by key, not read) and load on first use. A single-node sorted key list (caches written
 * before the paged root) is decoded at once, so its root is recomputed in the paged form on the
 * next commit. Null when a node is missing or malformed.
 */
async function loadSeenOpsSet(cas: ContentAddressedStore, root: string): Promise<SeenSet | null> {
  const node = await cas.get(root, 'any')
  if (node === null) return null
  try {
    const raw = decodeCanonicalCbor(node.bytes, DEFAULT_DECODE_LIMITS)
    if (Array.isArray(raw) && raw.every(v => typeof v === 'string')) return new SeenSet({ cas, baseKeys: raw })
    if (!Array.isArray(raw) || raw.length !== 2 || raw[0] !== SEEN_ROOT_TAG || !Array.isArray(raw[1]) || raw[1].length !== SEEN_BUCKETS) return null
    const hashes = raw[1].filter((h): h is string => typeof h === 'string')
    if (hashes.length !== SEEN_BUCKETS) return null
    // A partial CAS index (warm open: nodes unlisted) would turn this presence check into 256
    // reads; buckets are content-addressed and read when an op first touches them anyway.
    if (!cas.partial) {
      for (const hash of new Set(hashes)) {
        if (!cas.hasSync(hash, 'any') && await cas.get(hash, 'any') === null) return null
      }
    }
    return new SeenSet({ cas, baseHashes: hashes })
  } catch {
    return null
  }
}

/** A planned rewind to a fold checkpoint (`#prepareUnfold`). */
interface Unfold {
  readonly cp: FoldCheckpoint
  readonly snapshot: KernelSnapshot
  readonly seen: SeenSet
  /** Archived outcomes after the checkpoint, replayed again. */
  readonly moved: readonly KernelOperationOutcome[]
  readonly eligible: KernelOperationInput[]
}

interface KernelMutableState {
  topics: Record<string, JsonValue>
  topicHashes: Map<string, string>
  seen: SeenSet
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

export interface KernelMaterializeOptions {
  /**
   * The caller holds every folded op it leaves out of `inputs` (they stay eligible): the kernel
   * then neither expects them among the inputs nor treats their absence as leaving the eligible
   * set, and asks for the inputs of the ones a rewind to a fold checkpoint replays again.
   */
  readonly folded?: (opId: string) => KernelOperationInput | undefined
}

export interface KernelMaterializeResult {
  readonly revision: KernelRevision
  readonly outcomes: readonly KernelOperationOutcome[]
  /** Outcomes before this index are unchanged (same objects) since the previous materialize. */
  readonly replayedFrom?: number
  /**
   * Outcomes this pass folded from the start of the previous suffix into the archive (default 0):
   * the previous `materializedOutcomes[i + folded]` is this pass's position `i`.
   */
  readonly folded?: number
  /**
   * Archived outcomes a rewind to a fold checkpoint returned to the suffix (a late op before
   * folded history), in canonical order: the suffix was replayed from the checkpoint.
   */
  readonly unfolded?: readonly KernelOperationOutcome[]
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
  readonly snapshotInterval?: number
  readonly policyContextDigest?: string
  /**
   * Wall-clock length of one uninterrupted replay slice before yielding to the event loop
   * (default 20 ms). A scheduling hint only; background verifiers use a shorter one so reads that
   * arrive meanwhile wait at most that long.
   */
  readonly replaySliceMs?: number
  /**
   * Suffix folding (local only; never changes outcomes or digests): once the replayable suffix
   * holds more than `high` ops, its settled prefix (all but about `keep` ops) folds into the
   * frontier; folded outcomes and events move to a paged archive. Every `checkpoint` folded ops
   * (default 1024) the folded state is kept as a fold checkpoint (stored in CAS with the archive):
   * an op that sorts before a folded op (or a folded op that leaves the eligible set) rewinds to
   * the nearest checkpoint before it and replays from there (`result.unfolded`); with no such
   * checkpoint it throws KERNEL_FRONTIER_REWIND (the caller replays every op). Time travel to
   * before the frontier throws TIME_TRAVEL_BEFORE_FRONTIER. `true` is `{ high: 1024, keep: 256 }`.
   * Default `false` (never folds); see also `enableFolding()`.
   */
  readonly fold?: { readonly high: number; readonly keep: number; readonly checkpoint?: number } | boolean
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
  | { readonly kind: 'commit'; readonly changed: Readonly<Record<string, JsonValue>>; readonly removed: readonly string[]; readonly hashes: ReadonlyMap<string, string>; readonly events: readonly EmittedKernelEvent[] }
  | { readonly kind: 'rejected'; readonly code: string; readonly detail?: string }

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

/** A decoded outcome archive of a materialized cache (`loadOutcomeArchive`). */
export interface LoadedOutcomeArchive {
  readonly outcomes: readonly KernelOperationOutcome[]
  readonly groups: readonly (string | null)[]
  /** Page hashes with their [start, start + count) ranges. */
  readonly pages: readonly { readonly start: number; readonly count: number; readonly hash: string }[]
}

/**
 * Decode a cache's outcome archive: every page must be held and decode, and its op ids must be
 * the last `archivedCount` frontier ids, in order. Null on any miss.
 */
export async function loadOutcomeArchive(cas: ContentAddressedStore, cache: KernelMaterializedCache): Promise<LoadedOutcomeArchive | null> {
  const count = cache.archivedCount ?? 0
  const hashes = cache.archive ?? []
  const adoptedCount = cache.frontierOpIds.length - count
  if (adoptedCount < 0 || (count > 0) !== (hashes.length > 0)) return null
  const outcomes: KernelOperationOutcome[] = []
  const groups: (string | null)[] = []
  const pages: { start: number; count: number; hash: string }[] = []
  for (const hash of hashes) {
    const node = await cas.get(hash, 'any')
    const page = node === null || node.links.length > 0 ? null : decodeOutcomePage(node.bytes)
    if (page === null) return null
    const start = outcomes.length
    for (let i = 0; i < page.outcomes.length; i++) {
      if (cache.frontierOpIds[adoptedCount + start + i] !== page.outcomes[i]!.opId) return null
      outcomes.push(page.outcomes[i]!)
      groups.push(page.groups[i] ?? null)
    }
    pages.push({ start, count: page.outcomes.length, hash })
  }
  return outcomes.length === count ? { outcomes, groups, pages } : null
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

  #order: KernelOperationInput[] = []
  readonly #sortedInputs = new SortedInputIndex<KernelOperationInput>(compareInputOrder)
  readonly #replaySliceMs: number
  #outcomes: KernelOperationOutcome[] = []
  #topics: Record<string, JsonValue>
  #topicHashes: Map<string, string>
  /** Live idempotency log; `#committedSeenLength` is its committed prefix. */
  #seen = new SeenSet()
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
  /** `${group}:${epoch}` -> accepted encrypted ops of that epoch (enforces the group's `policy.maxOpsPerEpoch`). */
  #epochOpCounts = new Map<string, number>()
  /** Rolling history digest per partition; `historyDigest` is their combined commitment. */
  #historyDigests = new Map<string, string>()
  #stateRoot: string
  #pendingDependencies = new Set<string>()
  #skippedOpIds = new Set<string>()
  #snapshots = new Map<number, KernelSnapshot>()
  /** All $reducers module/package CAS hashes ever activated in the current replay window (prevents GC from dropping intermediate upgrades). */
  #historicalReducerRoots = new Set<string>()
  /** Every key group ever seen (monotonic superset; only used to retire group-scoped author entries). */
  #groupNames = new Set<string>([DEFAULT_GROUP])
  #frontierOpIds = new Set<string>()
  #frontierOrderLength = 0
  #frontierMaxTimestampMs = 0n
  /** Canonical order key of the last op this kernel folded (null: no fold since the frontier was adopted). */
  #foldedLast: { readonly authorTimestampMs: bigint; readonly author: Uint8Array; readonly opId: Uint8Array } | null = null
  /** Max timestamp of an adopted snapshot frontier (ops with no outcomes); folded ops are ordered precisely. */
  #adoptedMaxTimestampMs = 0n
  /**
   * Outcomes this kernel folded out of its suffix, in canonical order: `#outcomeLog` positions
   * [0, length). Ops of an adopted snapshot frontier precede them and have no outcomes.
   */
  #archive: KernelOperationOutcome[] = []
  /** Key group of each archived outcome (null unless an encrypted op of a private log). */
  #archiveGroups: (string | null)[] = []
  /** Encoded archive pages [start, start + count) by CAS hash; only the last page may still grow. */
  #archivePages: ArchivePage[] = []
  /** Page hashes of the last durable archive commit (what a persisted cache names). */
  #committedPages: string[] = []
  /** Fold checkpoint hashes of the last durable commit (a persisted cache may name a since-thinned one). */
  #committedCheckpoints: string[] = []
  #foldHigh = 0
  #foldKeep = 0
  #foldCheckpoint = FOLD_CHECKPOINT
  /** Fold checkpoints in archive order (persisted ones first: restored or stored). */
  #checkpoints: FoldCheckpoint[] = []
  /** CAS node per topic content hash, for checkpoint topic values already stored. */
  readonly #topicNodes = new Map<string, string>()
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
    this.cas = options.cas
    this.blindHostMode = options.blindHostMode ?? false
    this.#snapshotInterval = options.snapshotInterval ?? 16
    this.#policyContextDigest = options.policyContextDigest ?? ZERO_HASH
    this.#publicEvaluations = options.publicEvaluations
    this.#replaySliceMs = options.replaySliceMs ?? REPLAY_SLICE_MS
    if (options.fold !== undefined && options.fold !== false) this.enableFolding(options.fold === true ? undefined : options.fold)
    this.sandbox = new QuickJsSandbox(options)

    this.#topics = this.blindHostMode
      ? filterPublicTopics(structuredClone(this.genesis.initialTopics))
      : structuredClone(this.genesis.initialTopics)
    this.#topicHashes = computeTopicHashes(this.#topics)
    this.#stateRoot = stateRootFromHashes(this.genesis.privateLog, this.#topics, this.#topicHashes)
    if (this.#topics.$reducers !== undefined) extractCasHashes(this.#topics.$reducers, this.#historicalReducerRoots)
    this.#genesisSnapshot = this.#captureSnapshot(0)
    this.#snapshots.set(0, this.#genesisSnapshot)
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

  /** Reset live logs to a restored base: `seen` consumed, no op outcomes yet. */
  #resetLogs(seen: SeenSet): void {
    this.#seen = seen
    this.#committedSeenLength = 0
    this.#outcomeLog.clear()
    this.#archive = []
    this.#archiveGroups = []
    this.#archivePages = []
    this.#checkpoints = []
    this.#unfoldFailed = false
    this.#foldedLast = null
    this.#seenRootCache = null
    this.#logsDirty = false
  }

  get topics(): Readonly<Record<string, JsonValue>> {
    return structuredClone(this.#topics)
  }

  get #seenPartition(): CasPartition {
    return this.genesis.privateLog && this.blindHostMode ? 'public' : 'private'
  }

  /** CAS root of the committed idempotency set (paged: O(changed buckets) per commit), cached per commit. */
  get seenOpsRoot(): string {
    if (this.#seenRootCache === null || this.#seenRootCache.length !== this.#committedSeenLength) {
      const partition = this.#seenPartition
      const root = this.#seen.rootSync(this.cas, partition, this.#committedSeenLength)
      this.#seenRootCache = { length: this.#committedSeenLength, root }
    }
    return this.#seenRootCache.root
  }

  /** Start folding the suffix (TopicKernelOptions.fold) from the next materialize on. */
  enableFolding(options: { readonly high: number; readonly keep: number; readonly checkpoint?: number } = { high: FOLD_HIGH, keep: FOLD_KEEP }): void {
    this.#foldHigh = Math.max(1, Math.floor(options.high))
    this.#foldKeep = Math.max(0, Math.min(this.#foldHigh, Math.floor(options.keep)))
    // A multiple of the snapshot interval, so a suffix snapshot is at every checkpoint position.
    this.#foldCheckpoint = Math.max(1, Math.ceil(Math.floor(options.checkpoint ?? FOLD_CHECKPOINT) / this.#snapshotInterval)) * this.#snapshotInterval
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
    const partition = this.#seenPartition
    const length = this.#committedSeenLength
    const root = await this.#seen.commitDurable(this.cas, partition, length)
    await this.#commitArchive()
    await this.#commitCheckpoints(partition)
    this.#committedCheckpoints = this.#checkpoints.flatMap(cp => cp.hash === null ? [] : [cp.hash])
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
    return this.outcomeOf(opId)?.outcome ?? null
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

  /** Every held outcome in canonical order: the archive (folded ops), then the suffix. */
  get outcomes(): readonly KernelOperationOutcome[] {
    return this.#archive.length === 0 ? this.#outcomes.slice() : [...this.#archive, ...this.#outcomes]
  }

  /** Committed outcome for one op, archived or in the suffix, in O(1) (falls back to a scan mid-replay). */
  outcomeOf(opId: string): KernelOperationOutcome | undefined {
    const base = this.#archive.length
    if (!this.#logsDirty) {
      const pos = this.#outcomeLog.positionBefore(opId, base + this.#outcomes.length)
      if (pos !== undefined) {
        const hit = pos < base ? this.#archive[pos] : this.#outcomes[pos - base]
        if (hit?.opId === opId) return hit
      }
      return undefined
    }
    return this.#outcomes.find(o => o.opId === opId) ?? this.#archive.find(o => o.opId === opId)
  }

  /**
   * Committed outcomes of the replayable suffix, without copying (replaced, never mutated, on each
   * commit). Folded ops' outcomes are in the archive (`outcomes`, `outcomeOf`).
   */
  get materializedOutcomes(): readonly KernelOperationOutcome[] {
    return this.#outcomes
  }

  /** Op ids of archived (folded) outcomes from position `from` on, in canonical order. */
  archivedOpIds(from = 0): string[] {
    return this.#archive.slice(Math.max(0, from)).map(o => o.opId)
  }

  /** Number of archived (folded) outcomes, which precede `materializedOutcomes`. */
  get archivedCount(): number {
    return this.#archive.length
  }

  get pendingDependencies(): readonly string[] {
    return [...this.#pendingDependencies].sort()
  }

  revision(view: 'local' | 'final' = 'local', policyContextDigest = this.#policyContextDigest): KernelRevision {
    const historyDigest = this.historyDigest
    return {
      stateRoot: this.#stateRoot,
      historyDigest,
      digest: computeRevisionDigest(historyDigest, this.#stateRoot, view, policyContextDigest),
      view,
      orderLength: this.#frontierOrderLength + this.#order.length,
      eventsFrom: this.#frontierOrderLength - this.#archive.length,
    }
  }

  get frontierOrderLength(): number {
    return this.#frontierOrderLength
  }

  get frontierMaxTimestampMs(): bigint {
    return this.#frontierMaxTimestampMs
  }

  hasFrontierOp(opId: string): boolean {
    return this.#frontierOpIds.has(opId)
  }

  /** Collect all CAS root hashes reachable from current state + retained suffix snapshots + historical $reducers (for local GC). */
  gcRoots(): Set<string> {
    const roots = new Set<string>(this.#historicalReducerRoots)
    if (this.#seenRootCache !== null) roots.add(this.#seenRootCache.root)
    // The idempotency buckets the set will not store again (`commitDurable` skips them), whether
    // or not a root naming them is cached right now.
    for (const hash of this.#seen.heldHashes()) roots.add(hash)
    extractCasHashes(this.#topics, roots)
    for (const snap of this.#snapshots.values()) extractCasHashes(snap.topics, roots)
    return roots
  }

  /**
   * CAS roots of the committed state alone: current topics, the committed idempotency root and
   * the `$reducers` code activated in the replay window. This is everything an importer of
   * `exportMaterializedCache({ suffix: false })` needs (snapshot bundles ship its closure), so a
   * bundle's size tracks the state, never the retained rollback snapshots or history length.
   */
  exportRoots(): Set<string> {
    const roots = new Set<string>(this.#historicalReducerRoots)
    roots.add(this.seenOpsRoot)
    extractCasHashes(this.#topics, roots)
    return roots
  }

  /**
   * CAS hashes of the outcome archive pages (local history, not state): GC keeps them, snapshot
   * bundles for peers never ship them.
   */
  archiveRoots(): string[] {
    // Pages of the last durable commit too: a persisted cache may still name a since-grown page.
    const roots = new Set([...this.#committedPages, ...this.#committedCheckpoints, ...this.#pageArchive().map(page => page.hash)])
    for (const cp of this.#checkpoints) {
      if (cp.hash !== null) roots.add(cp.hash)
      if (cp.snapshot !== null) extractCasHashes(cp.snapshot.topics, roots)
    }
    return [...roots]
  }

  get cacheRestores(): number {
    return this.#cacheRestores
  }

  /**
   * Cut the archive into pages, encoding only pages that are new or still growing (each page's
   * bytes are kept until `#commitArchive` stores them). Pages hold ARCHIVE_PAGE outcomes, fewer
   * when that would exceed ARCHIVE_PAGE_BYTES.
   */
  #pageArchive(): readonly ArchivePage[] {
    const pages = this.#archivePages
    const last = pages.at(-1)
    let start = last === undefined ? 0 : last.start + last.count
    // Only an open last page that the archive outgrew is re-encoded.
    if (last !== undefined && !last.sealed && start < this.#archive.length) { pages.pop(); start = last.start }
    while (start < this.#archive.length) {
      const remaining = this.#archive.length - start
      let count = Math.min(ARCHIVE_PAGE, remaining)
      let bytes = this.#encodePage(start, count)
      while (bytes.byteLength > ARCHIVE_PAGE_BYTES && count > 1) { count = Math.ceil(count / 2); bytes = this.#encodePage(start, count) }
      pages.push({ start, count, hash: computeCasHash(bytes, []), sealed: count === ARCHIVE_PAGE || count < remaining, bytes })
      start += count
    }
    return pages
  }

  #encodePage(start: number, count: number): Uint8Array {
    return encodeOutcomePage({ outcomes: this.#archive.slice(start, start + count), groups: this.#archiveGroups.slice(start, start + count) })
  }

  /** Durably store every archive page not yet stored (called by commitSeenOpsRoot). */
  async #commitArchive(): Promise<void> {
    const pages = this.#pageArchive()
    for (let i = 0; i < pages.length; i++) {
      const page = pages[i]!
      if (page.bytes === null) continue
      await this.cas.put(page.bytes, [], this.#seenPartition)
      if (this.#archivePages[i] === page) this.#archivePages[i] = { ...page, bytes: null }
    }
    this.#committedPages = pages.map(page => page.hash)
  }

  /**
   * Durably store every fold checkpoint not yet stored: one CAS node with the checkpoint's
   * bookkeeping and links to its idempotency root and its topic values (one node per topic
   * content, shared across checkpoints; each links the CAS hashes its value names, so GC keeps
   * the state a checkpoint rewinds to).
   */
  async #commitCheckpoints(partition: CasPartition): Promise<void> {
    for (const cp of this.#checkpoints) {
      if (cp.hash !== null || cp.unstorable === true || cp.snapshot === null) continue
      const snap = cp.snapshot
      try {
        const seenRoot = await this.#seen.commitDurable(this.cas, partition, snap.seenLength)
        const topics: Record<string, string> = {}
        for (const name of Object.keys(snap.topics).sort()) {
          const contentHash = snap.topicHashes.get(name) ?? topicHashOf(snap.topics[name]!)
          let node = this.#topicNodes.get(contentHash)
          if (node === undefined) {
            const refs = new Set<string>()
            extractCasHashes(snap.topics[name]!, refs)
            node = await this.cas.put(utf8(JSON.stringify(snap.topics[name])), [...refs].sort(), partition)
            this.#topicNodes.set(contentHash, node)
          }
          topics[name] = node
        }
        const sorted = (m: ReadonlyMap<string, string | number>): Record<string, string | number> => Object.fromEntries([...m].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
        const body = {
          tag: CHECKPOINT_TAG, pos: cp.pos,
          last: [cp.last.authorTimestampMs.toString(), bytesToHex(cp.last.author), bytesToHex(cp.last.opId)],
          maxTs: cp.maxTs.toString(), seenRoot, stateRoot: snap.stateRoot,
          historyDigests: sorted(snap.historyDigests), topicLastOpIds: sorted(snap.topicLastOpIds),
          authorLastOpIds: sorted(snap.authorLastOpIds), publicAuthorLastOpIds: sorted(snap.publicAuthorLastOpIds),
          epochOpCounts: sorted(snap.epochOpCounts), topics,
        }
        cp.hash = await this.cas.put(utf8(JSON.stringify(body)), [...new Set([seenRoot, ...Object.values(topics)])].sort(), partition)
      } catch (error) {
        if (!(error instanceof Error) || error.message !== 'CAS_CHUNK_TOO_LARGE') throw error
        cp.unstorable = true
      }
    }
  }

  /** Decode a stored fold checkpoint into a rewind base (its own lazy idempotency set); null on any miss. */
  async #loadCheckpoint(cp: FoldCheckpoint): Promise<{ readonly snapshot: KernelSnapshot; readonly seen: SeenSet } | null> {
    if (cp.hash === null) return null
    try {
      const node = await this.cas.get(cp.hash, 'any')
      if (node === null) return null
      const raw = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(node.bytes)) as {
        tag?: unknown; pos?: unknown; seenRoot?: unknown; stateRoot?: unknown; historyDigests?: Record<string, string>
        topicLastOpIds?: Record<string, string>; authorLastOpIds?: Record<string, string>; publicAuthorLastOpIds?: Record<string, string>
        epochOpCounts?: Record<string, number>; topics?: Record<string, string>
      }
      if (raw.tag !== CHECKPOINT_TAG || raw.pos !== cp.pos || typeof raw.seenRoot !== 'string' || typeof raw.stateRoot !== 'string' || raw.topics === undefined) return null
      const topics: Record<string, JsonValue> = {}
      for (const [name, hash] of Object.entries(raw.topics)) {
        const topicNode = await this.cas.get(hash, 'any')
        if (topicNode === null) return null
        topics[name] = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(topicNode.bytes)) as JsonValue
      }
      const topicHashes = computeTopicHashes(topics)
      const stateRoot = stateRootFromHashes(this.genesis.privateLog, topics, topicHashes)
      const historyDigests = new Map(Object.entries(raw.historyDigests ?? {}))
      if (stateRoot !== raw.stateRoot || !validDigestMap(Object.fromEntries(historyDigests))) return null
      const seen = await loadSeenOpsSet(this.cas, raw.seenRoot)
      if (seen === null) return null
      perfCount('kernel.unfold.stored')
      return {
        seen,
        snapshot: {
          topics, topicHashes,
          topicLastOpIds: new Map(Object.entries(raw.topicLastOpIds ?? {})),
          authorLastOpIds: new Map(Object.entries(raw.authorLastOpIds ?? {})),
          publicAuthorLastOpIds: new Map(Object.entries(raw.publicAuthorLastOpIds ?? {})),
          epochOpCounts: new Map(Object.entries(raw.epochOpCounts ?? {})),
          seenLength: 0, historyDigests, stateRoot, orderLength: 0,
        },
      }
    } catch {
      return null
    }
  }

  /**
   * Fold the first `k` suffix ops (k a multiple of the snapshot interval with a snapshot there)
   * into the frontier: their outcomes move to the archive, positions shift down by `k`. Local
   * bookkeeping only: state, digests and every outcome stay exactly as they were.
   */
  #foldPrefix(k: number): void {
    for (let i = 0; i < k; i++) {
      const o = this.#outcomes[i]!
      this.#archive.push(o)
      this.#archiveGroups.push(this.#outcomeLog.get(o.opId)?.group ?? null)
      this.#frontierOpIds.add(o.opId)
      if (o.authorTimestampMs > this.#frontierMaxTimestampMs) this.#frontierMaxTimestampMs = o.authorTimestampMs
      // A fold checkpoint at every multiple of the checkpoint interval (a suffix snapshot is there).
      const snap = this.#archive.length % this.#foldCheckpoint === 0 ? this.#snapshots.get(i + 1) : undefined
      if (snap !== undefined) {
        const order = operationOrderOf(this.#order[i]!)
        this.#checkpoints.push({
          pos: this.#archive.length, maxTs: this.#frontierMaxTimestampMs, snapshot: { ...snap, orderLength: 0 }, hash: null,
          last: { authorTimestampMs: order.authorTimestampMs, author: order.author, opId: this.#order[i]!.opId },
        })
      }
    }
    this.#thinCheckpoints()
    const last = this.#order[k - 1]!
    this.#foldedLast = { authorTimestampMs: operationOrderOf(last).authorTimestampMs, author: operationOrderOf(last).author, opId: last.opId }
    this.#frontierOrderLength += k
    this.#order = this.#order.slice(k)
    this.#outcomes = this.#outcomes.slice(k)
    const snapshots = new Map<number, KernelSnapshot>()
    for (const [idx, snap] of this.#snapshots) if (idx >= k) snapshots.set(idx - k, { ...snap, orderLength: idx - k })
    this.#snapshots = snapshots
    if (this.#stuckIndex >= 0) this.#stuckIndex -= k
  }

  /**
   * Keep the newest fold checkpoints and thin older ones exponentially: checkpoint n (its archive
   * position in checkpoint intervals) of age a >= DENSE_CHECKPOINTS behind the newest survives
   * while n is a multiple of 2^floor(log2 a), so H folded ops keep O(log H) checkpoints and the
   * CAS state they pin. A late op older than a dropped checkpoint rewinds to an earlier one (or,
   * before the first, replays every held op): slower, never different.
   */
  #thinCheckpoints(): void {
    const cps = this.#checkpoints
    if (cps.length <= DENSE_CHECKPOINTS) return
    const ordinal = (cp: FoldCheckpoint): number => Math.floor(cp.pos / this.#foldCheckpoint)
    const newest = ordinal(cps.at(-1)!)
    this.#checkpoints = cps.filter((cp, i) => {
      if (i >= cps.length - DENSE_CHECKPOINTS) return true
      const age = newest - ordinal(cp)
      if (age < DENSE_CHECKPOINTS) return true
      return ordinal(cp) % 2 ** Math.floor(Math.log2(age)) === 0
    })
  }

  /**
   * Whether suffix snapshot `idx` stays as a rollback point with the suffix at `tip` ops: the
   * base (`first`), the tip, every snapshot within DENSE_SNAPSHOT_WINDOW ops of the tip, the
   * positions a fold checkpoint is taken at, and older ones at a spacing that doubles with their
   * distance from the tip. Positions are archive positions (stable across folds), so the kept set
   * only ever shrinks as the tip moves on.
   */
  #keepSnapshot(idx: number, tip: number, first: number, base: number): boolean {
    if (idx === first || idx >= tip - DENSE_SNAPSHOT_WINDOW) return true
    const pos = base + idx
    if (this.#foldHigh > 0 && pos % this.#foldCheckpoint === 0) return true
    const spacing = this.#snapshotInterval * 2 ** (Math.floor(Math.log2((tip - idx) / DENSE_SNAPSHOT_WINDOW)) + 1)
    return pos % spacing === 0
  }

  /** Drop the suffix snapshots `#keepSnapshot` does not keep (`base`: archive length the indexes start at). */
  #thinSnapshots(snapshots: Map<number, KernelSnapshot>, tip: number, base: number): void {
    if (snapshots.size <= DENSE_SNAPSHOT_WINDOW / this.#snapshotInterval + 2) return
    let first = Number.POSITIVE_INFINITY
    for (const idx of snapshots.keys()) if (idx < first) first = idx
    for (const idx of [...snapshots.keys()]) if (!this.#keepSnapshot(idx, tip, first, base)) snapshots.delete(idx)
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
      ...(includeSuffix && this.#archive.length > 0 ? { archive: this.#pageArchive().map(p => p.hash), archivedCount: this.#archive.length } : {}),
      ...(includeSuffix && this.#checkpoints.some(c => c.hash !== null) ? {
        checkpoints: this.#checkpoints.filter(c => c.hash !== null).map(c => ({
          hash: c.hash!, pos: c.pos, maxTs: c.maxTs,
          last: { authorTimestampMs: c.last.authorTimestampMs, author: bytesToHex(c.last.author), opId: bytesToHex(c.last.opId) },
        })),
      } : {}),
      topicLastOpIds: Object.fromEntries(this.#topicLastOpIds),
      authorLastOpIds: Object.fromEntries(this.#authorLastOpIds),
      publicAuthorLastOpIds: Object.fromEntries(this.#publicAuthorLastOpIds),
      epochOpCounts: Object.fromEntries(this.#epochOpCounts),
    }
  }

  /** Validate cache state against local CAS and decode its idempotency set (null on any miss). */
  async #loadCacheBase(cache: KernelMaterializedCache): Promise<SeenSet | null> {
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
    const neededCas = new Set<string>()
    extractRequiredCasHashes(cache.topics, neededCas)
    for (const hash of neededCas) {
      if (!this.cas.hasSync(hash, 'any') && await this.cas.get(hash, 'any') === null) return null
    }
    // Seen nodes are content-addressed (hashes checked when they entered CAS): the root is read,
    // its buckets load on demand.
    return loadSeenOpsSet(this.cas, cache.seenOpsRoot)
  }

  /**
   * Restore materialized state directly from a previously exported cache if:
   * - logId, blindHostMode, and recomputed stateRoot match exactly,
   * - seenOpsRoot and every CAS node hash referenced by topics exist locally, and
   * - every suffix op id in cache.orderOpIds is present in `inputs` (in canonical order), and
   * - every outcome archive page is held (`preloaded`: already decoded by `loadOutcomeArchive`).
   * O(N) id lookups; no re-sort. Inputs not in the cache are applied by the next materialize().
   * Returns true on cache hit, false on miss.
   */
  restoreMaterializedCache(
    cache: KernelMaterializedCache,
    inputs: readonly KernelOperationInput[],
    preloaded?: LoadedOutcomeArchive,
  ): Promise<boolean> {
    return this.#exclusive(() => this.#restoreMaterializedCacheNow(cache, inputs, preloaded))
  }

  async #restoreMaterializedCacheNow(
    cache: KernelMaterializedCache,
    inputs: readonly KernelOperationInput[],
    preloaded: LoadedOutcomeArchive | undefined,
  ): Promise<boolean> {
    if (cache.orderOpIds === undefined || (cache.orderOpIds.length === 0 && (cache.frontierOpIds?.length ?? 0) === 0)) return false
    const decodedSeen = await this.#loadCacheBase(cache)
    if (decodedSeen === null) return false

    const byId = new Map<string, KernelOperationInput>()
    for (const item of inputs) {
      const meta = metaOf(item)
      if (meta.logIdHex !== this.logIdHex) continue
      if (this.blindHostMode && this.genesis.privateLog && operationOrderOf(item).visibility !== 'public') continue
      byId.set(meta.opIdHex, item)
    }
    const archived = preloaded ?? await loadOutcomeArchive(this.cas, cache)
    if (archived === null) return false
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
    this.#seenRootCache = null
    this.#topicLastOpIds = new Map(Object.entries(cache.topicLastOpIds ?? {}))
    this.#authorLastOpIds = new Map(Object.entries(cache.authorLastOpIds ?? {}))
    this.#publicAuthorLastOpIds = new Map(Object.entries(cache.publicAuthorLastOpIds ?? {}))
    this.#epochOpCounts = new Map(Object.entries(cache.epochOpCounts ?? {}))
    this.#archive = archived.outcomes.slice()
    this.#archiveGroups = archived.groups.slice()
    this.#archivePages = archived.pages.map((page, i) => ({ ...page, sealed: page.count === ARCHIVE_PAGE || i < archived.pages.length - 1, bytes: null }))
    for (let i = 0; i < this.#archive.length; i++) {
      this.#outcomeLog.add(this.#archive[i]!.opId, { outcome: this.#archive[i]!.outcome, visibility: this.#archive[i]!.visibility, group: this.#archiveGroups[i]! })
    }
    const lastArchived = this.#archive.at(-1)
    this.#foldedLast = lastArchived === undefined ? null : { authorTimestampMs: lastArchived.authorTimestampMs, author: hexToBytes(lastArchived.author), opId: hexToBytes(lastArchived.opId) }
    this.#checkpoints = (cache.checkpoints ?? []).filter(c => c.pos <= this.#archive.length).map(c => ({
      pos: c.pos, maxTs: c.maxTs, snapshot: null, hash: c.hash,
      last: { authorTimestampMs: c.last.authorTimestampMs, author: hexToBytes(c.last.author), opId: hexToBytes(c.last.opId) },
    }))
    for (let i = 0; i < this.#outcomes.length; i++) {
      const o = this.#outcomes[i]!
      const group = this.genesis.privateLog && o.visibility === 'encrypted' ? (order[i]!.group ?? DEFAULT_GROUP) : null
      this.#outcomeLog.add(o.opId, { outcome: o.outcome, visibility: o.visibility, group })
    }
    this.#seedGroupNames()
    this.#frontierOpIds = new Set(cache.frontierOpIds)
    this.#frontierOrderLength = cache.frontierOpIds.length
    this.#frontierMaxTimestampMs = BigInt(cache.frontierMaxTimestampMs ?? 0n)
    // The cache states only the overall frontier max: a safe bound for an adopted part.
    this.#adoptedMaxTimestampMs = cache.frontierOpIds.length > archived.outcomes.length ? BigInt(cache.frontierMaxTimestampMs ?? 0n) : 0n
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
    const decodedSeen = await loadSeenOpsSet(this.cas, checkpoint.seenOpsRoot)
    if (decodedSeen === null) throw new MissingDependencyError(checkpoint.seenOpsRoot, 'cas')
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
    this.#seenRootCache = null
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
    this.#seenRootCache = null
    this.#historyDigests = new Map(Object.entries(cache.historyDigests))
    this.#stateRoot = cache.stateRoot
    this.#frontierOpIds = new Set([...cache.frontierOpIds, ...cache.orderOpIds])
    this.#frontierOrderLength = this.#frontierOpIds.size
    this.#frontierMaxTimestampMs = maxTs
    this.#adoptedMaxTimestampMs = maxTs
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
  async materialize(inputs: readonly KernelOperationInput[], options: KernelMaterializeOptions = {}): Promise<KernelMaterializeResult> {
    return this.#exclusive(() => perfTimeAsync('kernel.materialize', () => this.#materializeNow(inputs, options.folded)))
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

  async #materializeNow(inputs: readonly KernelOperationInput[], heldFolded?: (opId: string) => KernelOperationInput | undefined): Promise<KernelMaterializeResult> {
    if (this.#disposed) throw new Error('SANDBOX_DISPOSED')
    // A pass that rewound into folded history failed mid-way: its live logs reach below the
    // frontier, so only a full replay by the caller is exact.
    if (this.#unfoldFailed) throw new Error('KERNEL_FRONTIER_REWIND')
    // Filter for blindHostMode and logId, sort strictly by canonical comparator
    const entries: SortedInputEntry<KernelOperationInput>[] = []
    const seenIds = new Set<string>()
    let archivedHeld = 0
    for (const item of inputs) {
      const meta = metaOf(item)
      if (meta.logIdHex !== this.logIdHex) continue
      if (this.blindHostMode && this.genesis.privateLog && operationOrderOf(item).visibility !== 'public') continue
      const opIdHex = meta.opIdHex
      if (seenIds.has(opIdHex)) continue
      seenIds.add(opIdHex)
      if (this.#frontierOpIds.has(opIdHex)) {
        if (this.#outcomeLog.positionBefore(opIdHex, this.#archive.length) !== undefined) archivedHeld++
        continue
      }
      entries.push({ id: opIdHex, item })
    }
    // A folded op left the eligible set (e.g. history admission now excludes it): rewind to a
    // fold checkpoint before it, as an unfolded kernel would have rewound to before it.
    let missingAt: number | null = null
    if (heldFolded === undefined && archivedHeld !== this.#archive.length) {
      const held = new Set<string>()
      for (const item of inputs) held.add(metaOf(item).opIdHex)
      missingAt = Math.max(0, this.#archive.findIndex(o => !held.has(o.opId)))
    }
    // Canonical order, reusing the previous pass's order (exactly a full sort; sorted-inputs.ts).
    let eligible = this.#sortedInputs.update(entries)

    // Find first divergence point from current materialized prefix
    let diff = 0
    while (diff < this.#order.length && diff < eligible.length) {
      const prev = this.#order[diff]!, next = eligible[diff]!
      if (prev !== next && metaOf(prev).opIdHex !== metaOf(next).opIdHex) break
      diff++
    }
    // Fold the settled prefix of a long suffix (unchanged by this pass: k <= diff; also
    // on an otherwise idle pass, so a full replay's long suffix folds on the next materialize) into the frontier.
    let folded = 0
    if (missingAt === null && !this.#logsDirty && this.#foldHigh > 0 && this.#order.length > this.#foldHigh) {
      // The latest interval-aligned snapshot at or below the bound (older snapshots are thinned).
      const bound = Math.min(diff, this.#order.length - this.#foldKeep)
      let k = 0
      for (const idx of this.#snapshots.keys()) if (idx > k && idx <= bound && idx % this.#snapshotInterval === 0) k = idx
      if (k > 0) {
        this.#foldPrefix(k)
        this.#sortedInputs.dropPrefix(k)
        folded = k
        diff -= k
        eligible = eligible.slice(k)
      }
    }
    // Fast path: identical eligible set and no pending dependencies — nothing to re-evaluate
    if (missingAt === null && diff === eligible.length && this.#order.length === eligible.length && this.#pendingDependencies.size === 0) {
      return {
        revision: this.revision('local'),
        outcomes: this.#outcomes,
        replayedFrom: this.#outcomes.length,
        ...(folded > 0 ? { folded } : {}),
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
    let snapshotAt = this.#snapshots.get(snapIndex)
    let unfold: Unfold | null = null
    if (this.#frontierOrderLength > 0 && (missingAt !== null || diff < eligible.length)) {
      // Folded ops are ordered precisely (eligible is sorted, so its first changed op decides):
      // an op that sorts before the last folded op rewinds to the nearest fold checkpoint
      // before it (a full replay by the caller when there is none); an adopted frontier is
      // known only by its max timestamp.
      const last = this.#foldedLast
      let firstKey: OrderKey | null = null
      if (diff < eligible.length) {
        const first = operationOrderOf(eligible[diff]!)
        firstKey = { authorTimestampMs: first.authorTimestampMs, author: first.author, opId: eligible[diff]!.opId }
      }
      const late = firstKey !== null && last !== null && compareOperationOrder(firstKey, last) <= 0
      if (late || missingAt !== null) {
        const cp = this.#checkpointBefore(missingAt ?? Number.POSITIVE_INFINITY, late ? firstKey : null)
        unfold = cp === null ? null : await this.#prepareUnfold(cp, inputs, entries, heldFolded)
        if (unfold === null) throw new Error('KERNEL_FRONTIER_REWIND')
        eligible = unfold.eligible
        diff = 0
        snapIndex = 0
        snapshotAt = unfold.snapshot
      }
      if (this.#frontierOrderLength > this.#archive.length) {
        for (let i = diff; i < eligible.length; i++) {
          if (operationOrderOf(eligible[i]!).authorTimestampMs <= this.#adoptedMaxTimestampMs) throw new Error('KERNEL_FRONTIER_REWIND')
        }
      }
    }
    // A rewind below the restored suffix base (its snapshots are not persisted) goes to the last
    // fold checkpoint; with none, a frontier cannot be rewound: the caller replays every op.
    if (snapshotAt === undefined && unfold === null && diff < eligible.length) {
      const first = operationOrderOf(eligible[diff]!)
      const cp = this.#checkpointBefore(Number.POSITIVE_INFINITY, { authorTimestampMs: first.authorTimestampMs, author: first.author, opId: eligible[diff]!.opId })
      unfold = cp === null ? null : await this.#prepareUnfold(cp, inputs, entries, heldFolded)
      if (unfold !== null) {
        eligible = unfold.eligible
        diff = 0
        snapIndex = 0
        snapshotAt = unfold.snapshot
      }
    }
    if (snapshotAt === undefined) throw new Error('KERNEL_FRONTIER_REWIND')
    const snap = snapshotAt
    // Rewind the live logs to the snapshot (O(rewound ops)); topic values are immutable so the
    // working topic record is a shallow copy. The genesis snapshot of a restored kernel predates
    // its idempotency base: it rewinds to an empty set.
    const seen = unfold?.seen ?? (snap === this.#genesisSnapshot && this.#seen.hasBase ? new SeenSet() : this.#seen)
    seen.truncate(snap.seenLength)
    this.#outcomeLog.truncate((unfold?.cp.pos ?? this.#archive.length) + snapIndex)
    this.#logsDirty = true
    const work: KernelMutableState = {
      topics: { ...snap.topics },
      topicHashes: new Map(snap.topicHashes),
      seen,
      outcomes: this.#outcomeLog,
      topicLastOpIds: new Map(snap.topicLastOpIds),
      authorLastOpIds: new Map(snap.authorLastOpIds),
      publicAuthorLastOpIds: new Map(snap.publicAuthorLastOpIds),
      epochOpCounts: new Map(snap.epochOpCounts),
      historyDigests: new Map(snap.historyDigests),
      stateRoot: snap.stateRoot,
    }
    const nextSnapshots = new Map<number, KernelSnapshot>()
    if (unfold !== null) nextSnapshots.set(0, { ...snap, orderLength: 0 })
    else {
      for (const [idx, s] of this.#snapshots) {
        if (idx <= snapIndex && (idx === 0 || idx % this.#snapshotInterval === 0 || idx === snapIndex)) {
          nextSnapshots.set(idx, s)
        }
      }
    }

    const nextOutcomes = unfold !== null ? [] : this.#outcomes.slice(0, snapIndex)
    const nextOrder = unfold !== null ? [] : this.#order.slice(0, snapIndex)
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
      this.#thinSnapshots(nextSnapshots, nextOrder.length, unfold?.cp.pos ?? this.#archive.length)
      await this.cas.flushBatch()
      // Atomically commit all derived state once replay and CAS flush succeed so concurrent
      // readers never observe a rewound or partially materialized kernel.
      if (unfold !== null) this.#commitUnfold(unfold)
      this.#seen = work.seen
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
      if (unfold !== null) this.#unfoldFailed = true
      throw err
    }

    return {
      revision: this.revision('local'),
      // Committed outcome arrays are never mutated in place, so callers may hold this reference.
      outcomes: this.#outcomes,
      replayedFrom: Math.min(snapIndex, this.#outcomes.length),
      ...(folded > 0 ? { folded } : {}),
      ...(unfold !== null ? { unfolded: unfold.moved } : {}),
      pendingDependencies: this.pendingDependencies,
      skippedOpIds: [...this.#skippedOpIds],
      ...(this.#stuck === null ? {} : { stuck: this.#stuck }),
    }
  }

  #unfoldFailed = false

  /** Latest fold checkpoint at or before archive position `pos` whose last op sorts before `key`. */
  #checkpointBefore(pos: number, key: OrderKey | null): FoldCheckpoint | null {
    for (let i = this.#checkpoints.length - 1; i >= 0; i--) {
      const cp = this.#checkpoints[i]!
      if (cp.pos <= pos && (key === null || compareOperationOrder(cp.last, key) < 0)) return cp
    }
    return null
  }

  /**
   * Plan a rewind to fold checkpoint `cp`: its state, its idempotency set (the live one, truncated,
   * when the checkpoint was taken by this kernel), the archived outcomes after it and the eligible
   * order with their ops back in it. Nothing is committed until the replay succeeds.
   */
  async #prepareUnfold(cp: FoldCheckpoint, inputs: readonly KernelOperationInput[], entries: readonly SortedInputEntry<KernelOperationInput>[], folded?: (opId: string) => KernelOperationInput | undefined): Promise<Unfold | null> {
    const state = cp.snapshot !== null ? { snapshot: cp.snapshot, seen: this.#seen } : await this.#loadCheckpoint(cp)
    if (state === null) return null
    const moved = this.#archive.slice(cp.pos)
    const wanted = new Set(moved.map(o => o.opId))
    const back: SortedInputEntry<KernelOperationInput>[] = []
    for (const item of inputs) {
      const id = metaOf(item).opIdHex
      if (wanted.delete(id)) back.push({ id, item })
    }
    // Folded ops the caller left out (held, see `KernelMaterializeOptions.folded`) come back by id.
    if (folded !== undefined) {
      for (const id of wanted) {
        const item = folded(id)
        if (item === undefined) return null
        back.push({ id, item })
      }
    }
    this.#sortedInputs.reset()
    perfCount('kernel.unfold')
    return { cp, snapshot: state.snapshot, seen: state.seen, moved, eligible: this.#sortedInputs.update([...back, ...entries]) }
  }

  /** Commit a rewind to a fold checkpoint: archived ops after it are suffix ops again. */
  #commitUnfold(unfold: Unfold): void {
    const { cp, moved } = unfold
    for (const o of moved) this.#frontierOpIds.delete(o.opId)
    this.#archive.length = cp.pos
    this.#archiveGroups.length = cp.pos
    this.#archivePages = this.#archivePages.filter(page => page.start + page.count <= cp.pos)
    this.#frontierOrderLength -= moved.length
    this.#frontierMaxTimestampMs = cp.maxTs
    this.#foldedLast = cp.last
    this.#checkpoints = this.#checkpoints.filter(c => c.pos <= cp.pos)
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
    }
  }

  async #applyOneInner(
    work: KernelMutableState,
    entry: KernelOperationInput,
    opIdHex: string,
    authorHex: string,
  ): Promise<ApplyStep> {
    const core = entry.core
    const privateLog = this.genesis.privateLog
    const group = privateLog && core.visibility === 'encrypted' ? (entry.group ?? DEFAULT_GROUP) : null
    if (group !== null) this.#groupNames.add(group)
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
    const dedupKey = seenOpKey(core.visibility, authorHex, core.operationId)
    await work.seen.ensure(dedupKey)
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
      if (entry.epoch !== undefined) epochKey = `${group}:${entry.epoch}`
      if (budget !== null) {
        if (epochKey === null) return reject('epoch_op_budget_exhausted', 'Encrypted operation input carries no envelope epoch')
        if ((work.epochOpCounts.get(epochKey) ?? 0) >= budget) {
          return reject('epoch_op_budget_exhausted', `Epoch ${String(entry.epoch)} of its key group reached policy.maxOpsPerEpoch (${String(budget)})`)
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

    if (core.assumptions !== undefined && core.assumptions.checks.length > 0) {
      const failure = await this.#checkAssumptions(work, op)
      if (failure !== null) {
        const foreign = failure.code === 'partition:public_op_private_assumption' || failure.code === 'group:foreign_assumption'
        if (core.assumptions.onFailed === 'record_conflict' && !foreign) {
          const evaluated = await this.#evaluate(work, op, failure)
          if (evaluated.kind === 'commit') {
            this.#commitTopics(work, evaluated)
            return reject(failure.code, failure.detail, { conflictRecorded: true, events: evaluated.events })
          }
        }
        return reject(failure.code, failure.detail)
      }
    }

    const evaluated = await this.#evaluatePublicShared(work, op)
    if (evaluated.kind === 'rejected') return reject(evaluated.code, evaluated.detail)
    this.#commitTopics(work, evaluated)
    work.outcomes.add(opIdHex, { outcome: 'accepted', visibility: core.visibility, group })
    if (epochKey !== null) work.epochOpCounts.set(epochKey, (work.epochOpCounts.get(epochKey) ?? 0) + 1)
    for (const u of core.updates) work.topicLastOpIds.set(u.topic, opIdHex)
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
    const key = [op.opIdHex, work.historyDigests.get(PUBLIC_PARTITION) ?? ZERO_HASH, sqliteKey, this.#policyContextDigest, ...controlHashes].join('\0')
    const hit = store.get(key)
    if (hit !== undefined) {
      perfCount('kernel.publicEvaluation.shared')
      if (hit.kind === 'rejected') return hit
      const topics: Record<string, JsonValue> = { ...work.topics, ...hit.changed }
      for (const name of hit.removed) delete topics[name]
      return { kind: 'commit', topics, hashes: hit.hashes, events: hit.events }
    }
    const evaluated = await this.#evaluate(work, op, null)
    if (evaluated.kind === 'rejected') {
      store.set(key, evaluated)
    } else {
      const changed: Record<string, JsonValue> = {}
      for (const [name, value] of Object.entries(evaluated.topics)) if (work.topics[name] !== value) changed[name] = value
      const removed = Object.keys(work.topics).filter(name => !Object.hasOwn(evaluated.topics, name))
      // Only `$*` topics can differ (the partition check above rejects anything else).
      if ([...Object.keys(changed), ...removed].every(isControlTopic)) {
        const hashes = new Map([...evaluated.hashes].filter(([name]) => isControlTopic(name)))
        store.set(key, { kind: 'commit', changed, removed, hashes, events: evaluated.events })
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
      readonly method: 'reduce' | 'query' | 'onConflict' | 'authorize' | 'verify'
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
            author: op.authorHex,
            authorTimestampMs: Number(core.authorTimestampMs),
            operationId: core.operationId,
            visibility: core.visibility,
            updates: core.updates,
          }
        : { opId: op.opIdHex, author: op.authorHex, authorTimestampMs: Number(core.authorTimestampMs), operationId: core.operationId },
      ...(call.conflict === undefined ? {} : { conflict: call.conflict }),
      opOutcome: op.view.opOutcome,
      topicLastOpIds: op.view.topicLastOpIds,
      authorLastOpIds: op.view.authorLastOpIds,
      txVisibility: core.visibility,
      topics: call.topics,
      ...(binding.config === undefined ? {} : { config: binding.config }),
      cas: this.cas,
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

  /**
   * The single candidate pipeline shared by normal application and `onConflict` recording:
   * `$admission.authorize` -> reduce (every update) or onConflict (primary update) -> `$reducers`
   * validation -> kernel `$seals` monotonicity + enforcement -> `$admission.verify`.
   * Returns the candidate topic states to commit, or the rejection.
   */
  async #evaluate(work: KernelMutableState, op: OpContext, conflict: AssumptionFailure | null): Promise<EvaluateResult> {
    const core = op.core
    let config: ReducersConfig
    try {
      config = reducersConfigOf(work.topics.$reducers)
    } catch (err) {
      return { kind: 'rejected', code: 'reducers_config_invalid', detail: err instanceof Error ? err.message : String(err) }
    }
    const workingTopics: Record<string, JsonValue> = { ...work.topics }
    const workingHashes = new Map<string, string>()

    // 1. Global fail-closed $admission.authorize(state, tx, ctx) gate (monotonic attenuation: topic
    //    reducers can only tighten, never weaken global admission decisions).
    const admission = config.topics.$admission
    if (admission !== undefined && core.updates.some(u => u.topic !== '$admission')) {
      const authRes = await this.#invokeFor(op, config, admission, {
        topic: '$admission',
        method: 'authorize',
        state: Object.hasOwn(workingTopics, '$admission') ? workingTopics.$admission! : null,
        payload: null,
        topics: filterPublicTopics(workingTopics),
        casPartition: 'public',
        readOnly: true,
        controlTx: true,
      })
      const denied = decisionDenial(authRes, 'authorize', 'admission_denied')
      if (denied !== null) return denied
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
      const o = this.outcomeOf(opId)
      return o === undefined || (isPublicOnly && o.visibility !== 'public') ? null : o.outcome
    }
    const eventsFrom = this.#frontierOrderLength - this.#archive.length
    const historyRows = this.outcomes
      .filter(o => !isPublicOnly || o.visibility === 'public')
      .map((o, idx) => ({
        seq: eventsFrom + idx,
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
    // Folded state has no rewind base: the caller replays every op on an unfolded kernel.
    if ('opId' in target ? this.#frontierOpIds.has(target.opId) : this.#frontierOrderLength > 0 && target.atTimestampMs < this.#frontierMaxTimestampMs) {
      throw new Error('TIME_TRAVEL_BEFORE_FRONTIER')
    }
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
      outcomes: this.#outcomeLog.clone(this.#archive.length + snapIndex),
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
      eventsFrom: this.#frontierOrderLength - this.#archive.length,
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
      outcomes: this.#outcomeLog.clone(this.#archive.length + this.#outcomes.length),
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
          cas: this.cas,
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
