import type { SettlementAdmission } from './settlement-admission.js'
import { consensusContractId, normalizeConsensusContract, settlementScopeKey, type ConsensusContract, type InputSettlement, type InputSettlementFrontier, type SettlementInput, type SettlementStatement } from '@chronolog/authority/settlement'
import { scopedInterpretationContext } from './interpretation-context.js'
import { invocationEffectIdentity, invocationEffectId } from './effect-identity.js'
import { contentResourceHashes } from './resource-refs.js'
import { STD_INTERPRETATION_SOURCE } from './std/interpretation.js'
import {
  canUseChronologicalIndex,
  compareOrderKey,
  deriveAppendBatch,
  deriveInterpretation,
  deriveOrderKey,
  describeKernelInterpretation,
  interpretationBinding,
  interpretationMode,
  isIncrementalInterpreter,
  kernelDefinitionId,
  usesChronologicalInterpretation,
  usesStandardSettlementOrder,
  type DerivedInterpretation,
  type InterpretationEnvironment,
  type KernelInterpretation,
  type OrderKeyTuple,
} from './interpretation-program.js'
import { interpretationCommitment, interpretationInputId, executionPlanId, topicRevisionId, type TopicRevision } from '@chronolog/protocol'
import { classifyRequestAttempt, operationRequestIdentity, type CommandRequestIdentity } from '@chronolog/protocol'
import { observationVerificationBudget } from './observation-limits.js'
import { verifiedKeyExposures, keyExposureValues, type KeyExposure } from './key-exposure.js'
import type { VerifiedObservationContext } from './observation-context.js'
import { hasCheckpointCoverage, type AdmissionCheckpointPayload, type AdmissionEvidence } from '@chronolog/authority'
import { perfCount, perfTimeAsync, utf8 } from '@chronolog/canonical'
import type { ReplayStepProof } from './replay-steps.js'
import type { ComputationResult } from '@chronolog/protocol'
import {
  bytesToHex,
  CanonicalError,
  encodeCanonicalCbor,
  hashDomainSync,
  hexToBytes,
  type CborValue,
} from '@chronolog/canonical'
import {
  assertValidPrivateReducersConfig,
  assertValidReducersConfig,
  canonicalJson,
  checkRuntimeManifestCompatibility,
  checkSealsMonotonicity,
  checkSpecScopeMonotonicity,
  claimId,
  compareOperationOrder,
  decodeLogGenesis,
  DEFAULT_RUNTIME_MANIFEST,
  encodeCanonicalJsonCbor,
  encodeLogGenesis,
  genesisLogId,
  verifyClaim,
  verifyImportedOperation,
  verifyBranchOrigin,
  isControlTopic,
  isApplicationTopic,
  isSigningPublicKeyHex,
  MAX_PRIVATE_REDUCER_CAS_NODES,
  MAX_PRIVATE_REDUCER_INLINE_BYTES,
  normalizeJsonValue,
  normalizeSealsState,
  PRIVATE_PUBLICATIONS_PREFIX,
  PRIVATE_REDUCERS_PREFIX,
  PRIVATE_SEALS_PREFIX,
  privatePublicationsTopic,
  privateReducersGroupOf,
  privateReducersTopic,
  privateSealsTopic,
  selfIdentifiedGroupOf,
  operationIdDigest,
  ProtocolError,
  type ExecutionState,
  type LogGenesis,
  type JsonValue,
  type NormalizedSpecSeal,
  type OperationAssumption,
  type OperationCore,
  type OperationVisibility,
  type ImportedOperation,
  type ReducersConfig,
  type RuntimeManifest,
  type SignedClaim,
} from '@chronolog/protocol'
import {
  computeCasHash,
  decodeCasNode,
  decodeDerivationNode,
  decodePackageNode,
  decodeVerifyResultNode,
  hashCasNode,
  isSaltedDerivationInput,
  parseCasRef,
  readBlobDag,
  type CasPartition,
  type ContentAddressedStore,
  type VerifyResultNode,
} from '@chronolog/records'
import { expectedPropHarnessEntry } from './prop-verify.js'
import { computeFrozenTopicsPure } from './topic-constraints.js'
import type { KernelTraceEvent } from './kernel-trace.js'
import { jsonDigest } from './json-tree.js'
const EMPTY_TOPIC_SCOPES: ReadonlyMap<string, ReadonlySet<string>> = new Map()
import { branchBootstrapGroups, verifyBranchInitialState, type BranchInitialState } from './branch-bootstrap.js'
import {
  allExecutionView,
  coreExecutionHandle,
  coreExecutionIntent,
  executionAuthorHead,
  executionCovered,
  executionEpochKey,
  executionHandleEffect,
  executionHandleEntry,
  ExecutionMissingDependencyError,
  executionOpEffect,
  executionReceipt,
  executionTopicHead,
  executionView,
  hydrateExecutionRead,
  LiveExecutionPartition,
  type ExecutionEffect,
  type ExecutionReceipt,
  type ExecutionStateView,
} from './execution-state.js'
import { HistoryInclusionError, readCheckpointCoverage, replayHistoryResourceHashes, resolveHistoryInclusion, type ReplayHistoryEntry, type ResolvedHistoryNode } from './history.js'
import { invocationFuel, resolveFuel, resolvedModuleRef } from './fuel-policy.js'
import { SortedInputIndex, type SortedInputEntry } from './sorted-inputs.js'
import { isBuiltinOnlyStandardModule, isStandardAdmissionModule, STANDARD_MODULE_IMPORTS, STANDARD_MODULE_SOURCES } from './std-modules.js'
import { ReducerStuckError } from './wasm-sandbox.js'
import { decodeOutcomePage, encodeOutcomePage, validRetainedRoots, type EmittedKernelEvent, type KernelMaterializedCache, type KernelOperationOutcome } from './materialized-cache.js'
export type { EmittedKernelEvent, KernelMaterializedCache, KernelOperationOutcome } from './materialized-cache.js'
import {
  MissingDependencyError,
  OperationalTimeoutError,
  UnsupportedReducerRuntimeError,
  type QuickJsSandboxOptions,
  type ReducerInvocationResult,
  type ReducerInvocationInput,
} from './quickjs-sandbox.js'
import type { ReducerHost, ReducerSandbox } from './reducer-host.js'
import { inProcessReducerHost } from './reducer-host-local.js'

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
  /** Complete computation identity is independent of evidence, local discovery and cache history. */
  readonly computation?: TopicRevision
  readonly complete?: boolean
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

/** One retained, coherent committed read. Results never borrow mutable live state. */
export interface KernelReadView {
  readonly revision: KernelRevision
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly executionState: ExecutionState
  readEvents(): readonly EmittedKernelEvent[]
  query(topic: string, input?: JsonValue, options?: { readonly consensus?: boolean }): Promise<JsonValue>
  queryRevision(topic: string): string
  binding(topic: string): { readonly binding: TopicBindingConfig; readonly moduleRef: string;
    readonly runtime: ReducersConfig['runtime']; readonly imports: Readonly<Record<string, string>>;
    readonly seals: JsonValue | null; readonly group: string | null; readonly publicOnly: boolean } | null
  release(): void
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

/** A deterministic query rejection retains its program-defined recovery code. */
export class KernelQueryError extends Error {
  constructor(readonly code: string, readonly detail?: string) {
    super(detail || code)
    this.name = 'KernelQueryError'
  }
}

/** An unmetered invocation was stopped by the local watchdog. */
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
  readonly executionState: ExecutionStateView
  /** Public op on a private log (`$*` only). */
  readonly publicOnly: boolean
}

interface OpContext {
  readonly core: OperationCore
  /** Canonical signed request, preserved when a history maps execution updates. */
  readonly authoredRequest: {
    readonly identity: CommandRequestIdentity
    readonly key: string
    readonly intent: string
  }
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

interface EffectUpdates {
  readonly ops: Map<string, ExecutionEffect>
  readonly handles: Map<string, ExecutionEffect>
}

interface OperationExecutionDelta {
  consumeHandle: boolean
  opEffects: Map<string, ExecutionEffect>
  handleEffects: Map<string, ExecutionEffect>
  topics: Set<string>
  revisions: readonly string[]
}

interface CommitCandidate {
  readonly kind: 'commit'
  readonly topics: Record<string, JsonValue>
  readonly hashes: ReadonlyMap<string, string>
  readonly events: readonly EmittedKernelEvent[]
  readonly importEffects?: EffectUpdates
}

type EvaluateResult = CommitCandidate | { readonly kind: 'rejected'; readonly code: string; readonly detail?: string }

/**
 * Interpret an authorize/verify result: null when allowed (including a module that does not export
 * the method), otherwise the rejection. `false` or `{ ok: false, code?, detail? }` deny.
 */
/** Budgets under which the standard module's local-op `authorizeLogTarget` provably succeeds. */
const STANDARD_TARGET_SKIP_MIN_FUEL = 10_000
const STANDARD_TARGET_SKIP_MIN_MEMORY = 8 * 1024 * 1024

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

/** Key group whose encrypted ops alone may write `topic` (from `$reducers`, self-identifying prefix, or `'default'`). */
function groupOfTopic(topics: Readonly<Record<string, JsonValue>>, topic: string): string {
  return groupBindingsOf(topics.$reducers).get(topic) ?? selfIdentifiedGroupOf(topic) ?? DEFAULT_GROUP
}

function extractReducerCasHashes(topics: Readonly<Record<string, JsonValue>>, out: Set<string>): void {
  if (topics.$reducers !== undefined) extractCasHashes(topics.$reducers, out)
  for (const [name, value] of Object.entries(topics)) {
    if (name.startsWith(PRIVATE_REDUCERS_PREFIX) && value !== undefined) extractCasHashes(value, out)
  }
}

/**
 * Resolve the effective `ReducersConfig` for an operation or query in `group` (`null` for public
 * control ops). On private logs, encrypted partitions merge public `$reducers` with the group's
 * encrypted `chronolog.reducers.<group>` topic and provide implicit bindings for
 * `chronolog.reducers.<group>` and `chronolog.seals.<group>` so private topics never leak into
 * public `$reducers`.
 */
const STD_INTERPRETATION_BYTES = utf8(STD_INTERPRETATION_SOURCE)
const effectiveReducersMemo = new WeakMap<object, Map<string, { readonly priv: JsonValue | undefined; readonly config: ReducersConfig }>>()

function isOpenScheduleState(admissionState: JsonValue | undefined): boolean {
  if (admissionState === null || admissionState === undefined || typeof admissionState !== 'object' || Array.isArray(admissionState)) return true
  const schedule = (admissionState as Readonly<Record<string, JsonValue>>).schedule
  if (schedule === undefined || schedule === null) return true
  if (!Array.isArray(schedule)) return false
  for (const entry of schedule) {
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) return false
    const policy = (entry as Readonly<Record<string, JsonValue>>).policy
    if (policy === null || typeof policy !== 'object' || Array.isArray(policy)) return false
    if ((policy as Readonly<Record<string, JsonValue>>).kind !== 'open') return false
  }
  return true
}

function effectiveReducersConfigOf(
  topics: Readonly<Record<string, JsonValue>>,
  group: string | null,
  privateLog: boolean,
): ReducersConfig {
  const pub = reducersConfigOf(topics.$reducers)
  if (!privateLog || group === null) return pub
  const privTopic = privateReducersTopic(group)
  const privRaw = Object.hasOwn(topics, privTopic) ? topics[privTopic] : undefined
  const pubKey = topics.$reducers as object
  let byGroup = effectiveReducersMemo.get(pubKey)
  const cached = byGroup?.get(group)
  if (cached !== undefined && cached.priv === privRaw) return cached.config
  const sealsTopic = privateSealsTopic(group)
  const pubsTopic = privatePublicationsTopic(group)
  const priv = privRaw !== undefined && privRaw !== null
    ? assertValidPrivateReducersConfig(privRaw, pub.imports, group)
    : null
  // Public entries win: a group's private import map only adds specifiers. Were it to shadow one,
  // a public (possibly `$seals`-pinned) topic bound to that specifier would run other code for the
  // group's encrypted ops than public `$reducers` (and every seal check) names.
  const mergedImports: Record<string, string> = priv !== null ? { ...priv.imports, ...pub.imports } : { ...pub.imports }
  const mergedTopics: Record<string, TopicBindingConfig> = { ...pub.topics }
  if (priv !== null) {
    for (const [name, binding] of Object.entries(priv.topics)) {
      if (!Object.hasOwn(pub.topics, name)) mergedTopics[name] = binding
    }
  }
  if (!Object.hasOwn(mergedTopics, privTopic) && Object.hasOwn(pub.imports, 'chronolog/admission')) {
    mergedTopics[privTopic] = {
      module: 'chronolog/admission',
      export: 'privateReducers',
      ...(group === DEFAULT_GROUP ? {} : { group }),
    }
  }
  if (!Object.hasOwn(mergedTopics, sealsTopic) && Object.hasOwn(pub.imports, 'chronolog/seals')) {
    mergedTopics[sealsTopic] = {
      module: 'chronolog/seals',
      export: 'privateSeals',
      ...(group === DEFAULT_GROUP ? {} : { group }),
    }
  }
  if (!Object.hasOwn(mergedTopics, pubsTopic) && Object.hasOwn(pub.imports, 'chronolog/publications')) {
    mergedTopics[pubsTopic] = {
      module: 'chronolog/publications',
      export: 'signedReleases',
      config: { contentGroup: group },
      ...(group === DEFAULT_GROUP ? {} : { group }),
    }
  }
  const unmetered = priv?.unmetered !== undefined
    ? [...new Set([...(pub.unmetered ?? []), ...priv.unmetered])].sort()
    : pub.unmetered
  const quarantined = priv?.quarantined !== undefined
    ? [...new Set([...(pub.quarantined ?? []), ...priv.quarantined])].sort()
    : pub.quarantined
  const config: ReducersConfig = {
    runtime: pub.runtime,
    imports: mergedImports,
    topics: mergedTopics,
    ...(pub.fuelPolicy !== undefined || priv?.fuelPolicy !== undefined ? { fuelPolicy: priv?.fuelPolicy ?? pub.fuelPolicy! } : {}),
    ...(unmetered !== undefined && unmetered.length > 0 ? { unmetered } : {}),
    ...(quarantined !== undefined && quarantined.length > 0 ? { quarantined } : {}),
    ...(pub.verifierFuel !== undefined ? { verifierFuel: pub.verifierFuel } : {}),
  }
  if (byGroup === undefined) {
    byGroup = new Map()
    effectiveReducersMemo.set(pubKey, byGroup)
  }
  byGroup.set(group, { priv: privRaw, config })
  return config
}

interface VerifiedPrivateCasNode {
  readonly hash: string
  readonly bytes: Uint8Array
  readonly links: readonly string[]
  readonly encoded?: boolean
}

const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/u
function decodeStrictBase64(value: string): Uint8Array | null {
  if (value.length % 4 !== 0 || !BASE64_RE.test(value)) return null
  try {
    const bin = atob(value)
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
    return out
  } catch {
    return null
  }
}

/**
 * Verify inline private reducer code carried inside an encrypted `chronolog.reducers.<group>` op:
 * - `modules`: `{ "cas:sha256-<hex>": "<utf8 source>" }`
 * - `casNodes`: `[{ hash, bytes: "<base64>", links?: string[] }]`
 * Every node's `computeCasHash(bytes, links)` must match its declared hash.
 */
function extractPrivateReducerCasNodes(
  input: JsonValue,
  maxBytes: number,
): { readonly ok: true; readonly nodes: readonly VerifiedPrivateCasNode[] } | { readonly ok: false; readonly code: string; readonly detail: string } {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) return { ok: true, nodes: [] }
  const obj = input as Readonly<Record<string, JsonValue>>
  const nodes: VerifiedPrivateCasNode[] = []
  let totalBytes = 0
  if (obj.modules !== undefined) {
    if (obj.modules === null || typeof obj.modules !== 'object' || Array.isArray(obj.modules)) {
      return { ok: false, code: 'private_reducers_invalid_module', detail: 'modules must be an object' }
    }
    for (const [ref, src] of Object.entries(obj.modules as Readonly<Record<string, JsonValue>>)) {
      if (!ref.startsWith('cas:sha256-') || ref.length !== 75 || !SPEC_HEX32_RE.test(ref.slice(11)) || typeof src !== 'string') {
        return { ok: false, code: 'private_reducers_invalid_module', detail: `invalid module entry ${ref}` }
      }
      const expected = ref.slice(11)
      const bytes = utf8(src)
      totalBytes += bytes.byteLength
      if (totalBytes > maxBytes) return { ok: false, code: 'private_reducers_module_limit', detail: 'exceeded max inline reducer bytes' }
      const actual = computeCasHash(bytes, [])
      if (actual !== expected) return { ok: false, code: 'private_reducers_invalid_module', detail: `hash mismatch for ${ref}` }
      nodes.push({ hash: expected, bytes, links: [] })
    }
  }
  if (obj.casNodes !== undefined) {
    if (!Array.isArray(obj.casNodes) || obj.casNodes.length > MAX_PRIVATE_REDUCER_CAS_NODES) {
      return { ok: false, code: 'private_reducers_invalid_module', detail: `casNodes must be an array of at most ${MAX_PRIVATE_REDUCER_CAS_NODES} entries` }
    }
    for (const raw of obj.casNodes as readonly JsonValue[]) {
      if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
        return { ok: false, code: 'private_reducers_invalid_module', detail: 'invalid casNode entry' }
      }
      const entry = raw as Readonly<Record<string, JsonValue>>
      if (typeof entry.hash !== 'string' || !SPEC_HEX32_RE.test(entry.hash) || typeof entry.bytes !== 'string') {
        return { ok: false, code: 'private_reducers_invalid_module', detail: 'invalid casNode hash or bytes' }
      }
      const linksRaw = entry.links === undefined ? [] : entry.links
      if (!Array.isArray(linksRaw) || !linksRaw.every((l): l is string => typeof l === 'string' && SPEC_HEX32_RE.test(l))) {
        return { ok: false, code: 'private_reducers_invalid_module', detail: 'invalid casNode links' }
      }
      const bytes = decodeStrictBase64(entry.bytes)
      if (bytes === null) return { ok: false, code: 'private_reducers_invalid_module', detail: `invalid base64 for ${entry.hash}` }
      totalBytes += bytes.byteLength
      if (totalBytes > maxBytes) return { ok: false, code: 'private_reducers_module_limit', detail: 'exceeded max inline reducer bytes' }
      if (entry.links === undefined) {
        // Encoded CAS node (as produced by collectSubgraph / putPackageDag): verify wire hash & decode cleanly.
        try {
          decodeCasNode(bytes)
        } catch {
          // Fallback: treat as raw leaf bytes with empty links.
          const leafActual = computeCasHash(bytes, [])
          if (leafActual !== entry.hash) return { ok: false, code: 'private_reducers_invalid_module', detail: `hash mismatch for ${entry.hash}` }
          nodes.push({ hash: entry.hash, bytes, links: [] })
          continue
        }
        const actual = hashCasNode(bytes)
        if (actual !== entry.hash) return { ok: false, code: 'private_reducers_invalid_module', detail: `hash mismatch for ${entry.hash}` }
        nodes.push({ hash: entry.hash, bytes, links: [], encoded: true })
      } else {
        const actual = computeCasHash(bytes, linksRaw)
        if (actual !== entry.hash) return { ok: false, code: 'private_reducers_invalid_module', detail: `hash mismatch for ${entry.hash}` }
        nodes.push({ hash: entry.hash, bytes, links: linksRaw })
      }
    }
  }
  return { ok: true, nodes }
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

/**
 * Cheap positional snapshot. Topic values are immutable (never mutated in place), so a snapshot
 * is a shallow copy of the topic record, execution roots and the audit suffix position.
 */
export interface KernelSnapshot {
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly topicHashes: ReadonlyMap<string, string>
  readonly executionState: ExecutionState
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
/** Order-key filler of a fold checkpoint known only by its max timestamp: sorts after every op at that time. */
const ORDER_KEY_MAX = new Uint8Array(32).fill(0xff)
/**
 * Suffix snapshots are kept every `snapshotInterval` ops within this many ops of the tip; older
 * ones thin out exponentially (spacing doubles with each doubling of the distance), so a suffix of
 * S ops holds O(log S) rollback snapshots and the CAS state they pin, folded or not.
 */
const DENSE_SNAPSHOT_WINDOW = 128
/** Fold checkpoints kept at full density (the newest ones); older ones thin out exponentially. */
const DENSE_CHECKPOINTS = 2
const CHECKPOINT_TAG = 'chronolog-fold-checkpoint/v2'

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
  /** Complete immutable state at the checkpoint, while held in memory. */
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

/** A planned rewind to a fold checkpoint (`#prepareUnfold`). */
interface Unfold {
  readonly cp: FoldCheckpoint
  readonly snapshot: KernelSnapshot
  /** Archived outcomes after the checkpoint, replayed again. */
  readonly moved: readonly KernelOperationOutcome[]
  readonly eligible: KernelOperationInput[]
}

interface KernelMutableState {
  topics: Record<string, JsonValue>
  topicHashes: Map<string, string>
  executionState: ExecutionState
  liveExecution: Map<string, LiveExecutionPartition>
  outcomes: AppendLog<RecordedOpOutcome>
  /** Rolling history digest per partition (see `partitionOfTopic`). */
  historyDigests: Map<string, string>
  stateRoot: string
}

/** Committed fields are replaced together, so a read can hold their references during replay. */
interface KernelReadState {
  readonly interpretationContext: JsonValue
  readonly interpretationContextId: string
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly topicHashes: ReadonlyMap<string, string>
  readonly executionState: ExecutionState
  readonly liveExecution: Map<string, LiveExecutionPartition>
  readonly stateRoot: string
}

export interface KernelMaterializeOptions {
  /**
   * The caller holds every folded op it leaves out of `inputs` (they stay eligible): the kernel
   * then neither expects them among the inputs nor treats their absence as leaving the eligible
   * set, and asks for the inputs of the ones a rewind to a fold checkpoint replays again.
   */
  readonly folded?: (opId: string) => KernelOperationInput | undefined
  /**
   * The caller cannot replay the ops of an adopted snapshot frontier (it does not hold them all):
   * an op that may sort before that frontier and that the frontier does not cover is parked
   * instead of throwing KERNEL_FRONTIER_REWIND. Parked ops are skipped (`skippedOpIds`) and
   * reported as `history/<opId>` pending dependencies until history or a newer checkpoint lets the
   * caller evaluate them exactly; every other op applies on top of the frontier as usual.
   */
  readonly parkBeforeFrontier?: boolean
  /** Height-ordered committed batches for `mode: 'append-only'` SMR interpreters. */
  readonly settlementBatches?: readonly { readonly height: number; readonly opIds: readonly string[] }[]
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
  readonly interpretationEnvironment?: InterpretationEnvironment
  readonly genesis: LogGenesis | Uint8Array
  readonly cas: ContentAddressedStore
  /** When true (e.g. blind Cloudflare Worker), only public-control operations are replayed. */
  readonly blindHostMode?: boolean
  /** Decrypted branch-origin partitions, verified against the immutable genesis commitments. */
  readonly branchInitialState?: BranchInitialState
  readonly snapshotInterval?: number
  readonly policyContextDigest?: string
  readonly observationContext?: VerifiedObservationContext
  readonly keyExposures?: readonly KeyExposure[]
  /** Optional override for the local supported reducer runtime manifest (defaults to `DEFAULT_RUNTIME_MANIFEST`). */
  readonly supportedRuntime?: RuntimeManifest
  /** Optional zero-overhead trace observer emitted on every applied operation outcome (for TLA+ trace validation). */
  readonly onKernelTrace?: (event: KernelTraceEvent) => void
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
function partitionStateRoot(partition: string, entries: readonly (readonly [string, string])[], executionRoot: string | undefined): string {
  const payload = encodeCanonicalCbor(['chronolog-state/v2', partition, new Map<string, CborValue>(entries.map(([name, hash]) => [name, hash])), executionRoot ?? null])
  return bytesToHex(hashDomainSync('partitionState', payload))
}

/**
 * Complete partition roots bind application topics and the explicit execution state needed by
 * the next transition. No consensus metadata is supplied by a historical operation index.
 */
function partitionRootsOf(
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
function combineRoots(domain: 'state' | 'history', roots: ReadonlyMap<string, string>): string {
  const names = [...roots.keys()].sort()
  const payload = encodeCanonicalCbor(new Map<string, CborValue>(names.map(name => [name, roots.get(name)!])))
  return bytesToHex(hashDomainSync(domain, payload))
}

function stateRootFromHashes(privateLog: boolean, topics: Readonly<Record<string, JsonValue>>, topicHashes: ReadonlyMap<string, string>, executionState: ExecutionState): string {
  return combineRoots('state', partitionRootsOf(privateLog, topics, topicHashes, executionState))
}

function computeTopicHashes(topics: Readonly<Record<string, JsonValue>>): Map<string, string> {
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

function advanceHistoryDigest(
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
function sameBoundedJsonEntries(actual: unknown, expected: readonly JsonValue[]): boolean {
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
  for (const hash of contentResourceHashes([value])) out.add(hash)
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

export type { NormalizedSpecSeal } from '@chronolog/protocol'

const SPEC_HEX32_RE = /^[0-9a-f]{64}$/u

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

/** A seal on $builders.topicPolicies also pins the defaults its existing entries inherit. */
function changedSealedUpgradePolicy(before: JsonValue | undefined, after: JsonValue | undefined): string | null {
  const prev = readTopicPath(before, 'topicPolicies')
  if (prev === null || typeof prev !== 'object' || Array.isArray(prev)) return null
  const next = readTopicPath(after, 'topicPolicies')
  if (Object.hasOwn(prev, '*') && next !== null && typeof next === 'object' && !Array.isArray(next)) {
    const shadowed = Object.keys(next).find(topic => !Object.hasOwn(prev, topic))
    if (shadowed !== undefined) return `topicPolicies.${shadowed}`
  }
  const defaults = [
    ['authorities', 'builders', []],
    ['auditors', 'auditors', []],
    ['threshold', 'threshold', 1],
    ['requireAudit', 'requireAudit', false],
    ['requireMountApproval', 'requireMountApproval', null],
    ['requireVerifiable', 'requireVerifiable.reducers', false],
  ] as const
  for (const [field, path, fallback] of defaults) {
    const priorValue = readTopicPath(before, path) ?? fallback
    const nextValue = readTopicPath(after, path) ?? fallback
    if (canonicalValueTag(priorValue) === canonicalValueTag(nextValue)) continue
    for (const policy of Object.values(prev)) {
      if (policy !== null && typeof policy === 'object' && !Array.isArray(policy) &&
          readTopicPath(policy, 'allowAdminBypass') !== true && !Object.hasOwn(policy, field)) return path
    }
  }
  return null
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
function reducerBindingTagOfConfig(cfg: ReducersConfig, topic: string): string {
  const b = cfg.topics[topic]
  if (b === undefined) return 'UNBOUND'
  if (b.closedImports === true) {
    return canonicalValueTag({
      module: b.module,
      export: b.export ?? 'default',
      config: b.config ?? null,
      runtime: { js: cfg.runtime.js, builtins: cfg.runtime.builtins },
      closedImports: true,
    })
  }
  const resolved = resolvedModuleRef(cfg, b)
  if (isBuiltinOnlyStandardModule(resolved)) {
    return canonicalValueTag({
      module: resolved,
      export: b.export ?? 'default',
      config: b.config ?? null,
      runtime: { js: cfg.runtime.js, builtins: cfg.runtime.builtins },
      builtinOnlyStd: true,
    })
  }
  return canonicalValueTag({
    module: b.module,
    export: b.export ?? 'default',
    config: b.config ?? null,
    runtime: { js: cfg.runtime.js, builtins: cfg.runtime.builtins },
    imports: cfg.imports,
  })
}

function reducerBindingTag(reducersRaw: JsonValue | undefined, topic: string): string {
  if (reducersRaw === undefined) return 'NONE'
  let cfg: ReducersConfig
  try { cfg = reducersConfigOf(reducersRaw) } catch { return 'INVALID' }
  return reducerBindingTagOfConfig(cfg, topic)
}

/**
 * Effective binding identity used by `$seals.specs` verification gates.
 * When `closedImports: true` is set on a direct `cas:sha256-…` binding, the QuickJS loader
 * forbids fallback to ambient `$reducers.imports`, so `imports` is excluded and unrelated topics
 * may edit `$reducers.imports` without invalidating this topic's spec seal.
 */
export function effectiveBindingIdentity(reducersRaw: JsonValue | undefined, topic: string): string {
  if (reducersRaw === undefined) return 'NONE'
  let cfg: ReducersConfig
  try { cfg = reducersConfigOf(reducersRaw) } catch { return 'INVALID' }
  const b = cfg.topics[topic]
  if (b === undefined) return 'UNBOUND'
  if (b.closedImports === true) {
    return canonicalValueTag({
      module: b.module,
      export: b.export ?? 'default',
      config: b.config ?? null,
      runtime: { js: cfg.runtime.js, builtins: cfg.runtime.builtins },
      closedImports: true,
    })
  }
  return reducerBindingTag(reducersRaw, topic)
}

function directBindingTagOfConfig(cfg: ReducersConfig, topic: string): string {
  const b = cfg.topics[topic]
  if (b === undefined) return 'UNBOUND'
  return canonicalValueTag({ module: cfg.imports[b.module] ?? b.module, export: b.export ?? 'default', config: b.config ?? null })
}

/** The binding's own resolved module reference, export and config (diagnostics only). */
function directBindingTag(reducersRaw: JsonValue | undefined, topic: string): string {
  if (reducersRaw === undefined) return 'NONE'
  let cfg: ReducersConfig
  try { cfg = reducersConfigOf(reducersRaw) } catch { return 'INVALID' }
  return directBindingTagOfConfig(cfg, topic)
}

function isParanoidAdmissionMode(admissionRaw: JsonValue | undefined): boolean {
  if (admissionRaw === null || admissionRaw === undefined || typeof admissionRaw !== 'object' || Array.isArray(admissionRaw)) return false
  const adm = (admissionRaw as Readonly<Record<string, JsonValue>>).admission
  if (adm === null || adm === undefined || typeof adm !== 'object' || Array.isArray(adm)) return false
  return (adm as Readonly<Record<string, JsonValue>>).mode === 'paranoid'
}

function collectAdmissionAdmins(admissionRaw: JsonValue | undefined): Set<string> {
  const admins = new Set<string>()
  if (admissionRaw === null || admissionRaw === undefined || typeof admissionRaw !== 'object' || Array.isArray(admissionRaw)) return admins
  const obj = admissionRaw as Readonly<Record<string, JsonValue>>
  const removedRaw = (obj.admission && typeof obj.admission === 'object' && !Array.isArray(obj.admission))
    ? (obj.admission as Readonly<Record<string, JsonValue>>).removed
    : undefined
  const removed = new Set<string>(Array.isArray(removedRaw) ? (removedRaw as readonly JsonValue[]).filter((x): x is string => typeof x === 'string') : [])
  const addIfAdmin = (pk: string, val: JsonValue): void => {
    if (!isSigningPublicKeyHex(pk) || removed.has(pk)) return
    if (val !== null && typeof val === 'object' && !Array.isArray(val) && (val as Readonly<Record<string, JsonValue>>).administrator === true) {
      admins.add(pk)
    }
  }
  const members = obj.members
  if (Array.isArray(members)) {
    for (const m of members as readonly JsonValue[]) {
      if (m !== null && typeof m === 'object' && !Array.isArray(m) && typeof (m as Readonly<Record<string, JsonValue>>).publicKey === 'string') {
        addIfAdmin((m as Readonly<Record<string, JsonValue>>).publicKey as string, m)
      }
    }
  } else if (members !== null && members !== undefined && typeof members === 'object') {
    for (const [k, v] of Object.entries(members as Readonly<Record<string, JsonValue>>)) {
      if (/^[0-9a-f]{2}$/u.test(k) && v !== null && typeof v === 'object' && !Array.isArray(v)) {
        for (const [pk, mv] of Object.entries(v as Readonly<Record<string, JsonValue>>)) if (pk.slice(0, 2) === k) addIfAdmin(pk, mv)
      } else if (/^[0-9a-f]$/u.test(k) && v !== null && typeof v === 'object' && !Array.isArray(v)) {
        for (const [k2, leaf] of Object.entries(v as Readonly<Record<string, JsonValue>>)) {
          if (!/^[0-9a-f]$/u.test(k2) || leaf === null || typeof leaf !== 'object' || Array.isArray(leaf)) continue
          for (const [pk, mv] of Object.entries(leaf)) if (pk.slice(0, 2) === k + k2) addIfAdmin(pk, mv)
        }
      } else if (isSigningPublicKeyHex(k)) {
        addIfAdmin(k, v)
      }
    }
  }
  return admins
}

/**
 * Determine the effective settled refutation status & vote snapshot of a `$builders.challenges`
 * entry. When a settled `'claim-refuted'` or `'both-refuted'` challenge is `reopen`ed, its status
 * becomes `'open'` while its prior verdict is preserved in `rounds[rounds.length - 1]`; that prior
 * refutation MUST remain in force until the reopened round settles to `'claim-upheld'` or `'faulted'`.
 */
interface EffectiveRefutation {
  readonly status: 'claim-refuted' | 'both-refuted'
  readonly votes: JsonValue | undefined
  readonly resolvedOutput: JsonValue | undefined
  readonly proof: JsonValue | undefined
}

function countPinnedVotes(
  votes: JsonValue | undefined,
  targetOutput: JsonValue | undefined,
  pinned: ReadonlySet<string>,
): number {
  if (votes === null || votes === undefined || typeof votes !== 'object' || Array.isArray(votes)) return 0
  let agree = 0
  for (const [voter, out] of Object.entries(votes as Readonly<Record<string, JsonValue>>)) {
    if (pinned.has(voter) && out === targetOutput) agree++
  }
  return agree
}

/**
 * Determine whether a `$builders.challenges` entry currently refutes a topic binding, accounting
 * for BOTH reopened pending appeals AND pinned-verifier governance (`seal.governance === 'sealed'`):
 *
 * - For non-sealed governance (`'builders'`), the latest settled round (or last settled round while
 *   reopened) governs.
 * - For `seal.governance === 'sealed'`, once a round refutes the claim via `>= seal.threshold`
 *   votes from `seal.verifierKeys` (or a one-step proof), a mutable `$builders` quorum CANNOT clear
 *   the refutation: a later `'claim-upheld'` round clears it ONLY if `>= seal.threshold` of
 *   `seal.verifierKeys` vote for `claimedOutput` (or prove it), and a `'faulted'` transition clears
 *   it ONLY when `fault === seal.engineRef`!
 */
function effectiveRefutationForSeal(
  challenge: Readonly<Record<string, JsonValue>>,
  seal: NormalizedSpecSeal | undefined,
  expectedFaultEngine?: string,
): EffectiveRefutation | null {
  const roundsRaw = Array.isArray(challenge.rounds) ? challenge.rounds as readonly JsonValue[] : []
  const allRounds: Readonly<Record<string, JsonValue>>[] = []
  for (const r of roundsRaw) {
    if (r !== null && r !== undefined && typeof r === 'object' && !Array.isArray(r)) {
      allRounds.push(r as Readonly<Record<string, JsonValue>>)
    }
  }
  allRounds.push(challenge)

  if (seal === undefined || seal.governance !== 'sealed') {
    if (challenge.status === 'claim-refuted' || challenge.status === 'both-refuted') {
      return { status: challenge.status, votes: challenge.votes, resolvedOutput: challenge.resolvedOutput, proof: challenge.proof }
    }
    if (challenge.status === 'open' && allRounds.length >= 2) {
      const prev = allRounds[allRounds.length - 2]!
      if (prev.status === 'claim-refuted' || prev.status === 'both-refuted') {
        return { status: prev.status, votes: prev.votes, resolvedOutput: prev.resolvedOutput, proof: challenge.proof }
      }
    }
    return null
  }

  const pinned = new Set(seal.verifierKeys ?? [])
  const threshold = seal.threshold ?? 1
  const claimedOutput = challenge.claimedOutput
  const faultEngine = expectedFaultEngine === undefined ? seal.engineRef : expectedFaultEngine
  let activeRefutation: EffectiveRefutation | null = null

  for (const r of allRounds) {
    const status = r.status
    const hasProof = r.proof !== undefined && r.proof !== null
    if (status === 'claim-refuted' || status === 'both-refuted') {
      if (hasProof || countPinnedVotes(r.votes, r.resolvedOutput, pinned) >= threshold) {
        activeRefutation = { status, votes: r.votes, resolvedOutput: r.resolvedOutput, proof: r.proof }
      }
    } else if (status === 'claim-upheld') {
      if (hasProof || countPinnedVotes(r.votes, claimedOutput, pinned) >= threshold) {
        activeRefutation = null
      }
    } else if (status === 'faulted') {
      if (faultEngine.length > 0 && r.fault === faultEngine) {
        activeRefutation = null
      }
    }
  }
  return activeRefutation
}

function isChallengeRefutingSeal(
  challenge: Readonly<Record<string, JsonValue>>,
  seal: NormalizedSpecSeal,
  expectedFaultEngine?: string,
): boolean {
  return effectiveRefutationForSeal(challenge, seal, expectedFaultEngine) !== null
}

export interface RefutedTopicBindingInfo {
  readonly topic: string
  readonly specId: string
  readonly drvRef: string
  readonly outputRef: string
  readonly challengeId: string
  readonly status: 'claim-refuted' | 'both-refuted'
  readonly frozen: boolean
}

/**
 * Pure-state inspection of active topic bindings whose verification claim is currently refuted in
 * `$builders.challenges` (`claim-refuted` or `both-refuted`, including while `reopen`ed awaiting a
 * new verdict or when mutable `$builders` governance attempted to clear a pinned-verifier refutation).
 */
export function findRefutedTopicBindings(topics: Readonly<Record<string, JsonValue>>, effective?: ReducersConfig): readonly RefutedTopicBindingInfo[] {
  const buildersRaw = topics.$builders
  if (buildersRaw === null || buildersRaw === undefined || typeof buildersRaw !== 'object' || Array.isArray(buildersRaw)) return []
  const challengesRaw = (buildersRaw as Readonly<Record<string, JsonValue>>).challenges
  if (challengesRaw === null || challengesRaw === undefined || typeof challengesRaw !== 'object' || Array.isArray(challengesRaw)) return []
  let cfg: ReducersConfig
  if (effective !== undefined) cfg = effective
  else { try { cfg = reducersConfigOf(topics.$reducers) } catch { return [] } }
  const seals = normalizeSealsState(topics.$seals)
  const paranoid = isParanoidAdmissionMode(topics.$admission)
  const out: RefutedTopicBindingInfo[] = []
  for (const [topic, binding] of Object.entries(cfg.topics)) {
    const topicSpecs = seals.specs[topic] ?? {}
    if (binding.verifications !== undefined) {
      for (const [specId, vref] of Object.entries(binding.verifications)) {
        const seal = topicSpecs[specId]
        for (const [cid, rawCh] of Object.entries(challengesRaw as Readonly<Record<string, JsonValue>>)) {
          if (rawCh === null || typeof rawCh !== 'object' || Array.isArray(rawCh)) continue
          const ch = rawCh as Readonly<Record<string, JsonValue>>
          if (ch.drvRef !== vref.drvRef || ch.claimedOutput !== vref.outputRef) continue
          const eff = effectiveRefutationForSeal(ch, seal)
          if (eff === null) continue
          const frozen = seal !== undefined && (seal.onRefuted === 'freeze' || paranoid)
          out.push({
            topic,
            specId,
            drvRef: vref.drvRef,
            outputRef: vref.outputRef,
            challengeId: cid,
            status: eff.status,
            frozen,
          })
        }
      }
    }
    // For `lean-cert` seals, a refuted required `kind: 'build'` claim `(binding.derivation, deployedModuleRef)`
    // ALSO refutes & freezes the topic (using `seal.buildEngineRef` for fault clearance, NOT `seal.engineRef`)!
    if (binding.derivation !== undefined) {
      const deployedModuleRef = resolvedModuleRef(cfg, binding)
      for (const [specId, seal] of Object.entries(topicSpecs)) {
        if (seal.kind !== 'lean-cert') continue
        const buildFaultEngine = seal.buildEngineRef ?? ''
        for (const [cid, rawCh] of Object.entries(challengesRaw as Readonly<Record<string, JsonValue>>)) {
          if (rawCh === null || typeof rawCh !== 'object' || Array.isArray(rawCh)) continue
          const ch = rawCh as Readonly<Record<string, JsonValue>>
          if (ch.drvRef !== binding.derivation || ch.claimedOutput !== deployedModuleRef) continue
          const eff = effectiveRefutationForSeal(ch, seal, buildFaultEngine)
          if (eff === null) continue
          const frozen = seal.onRefuted === 'freeze' || paranoid
          out.push({
            topic,
            specId,
            drvRef: binding.derivation,
            outputRef: deployedModuleRef,
            challengeId: cid,
            status: eff.status,
            frozen,
          })
        }
      }
    }
  }
  return out
}

function verifyResultMatchesSeal(
  res: VerifyResultNode,
  seal: NormalizedSpecSeal,
  expectedBindingId: string,
): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly detail: string } {
  if (res.kind === 'tla-trace' || res.kind !== seal.kind) {
    return { ok: false, code: 'seal:spec_kind_mismatch', detail: `${res.kind}!=${seal.kind}` }
  }
  if (res.engineRef !== seal.engineRef) {
    return { ok: false, code: 'seal:spec_engine_mismatch', detail: res.engineRef }
  }
  if (res.specRef !== seal.specRef) {
    return { ok: false, code: 'seal:spec_ref_mismatch', detail: res.specRef }
  }
  if (res.bindingIdentity !== expectedBindingId) {
    return { ok: false, code: 'seal:spec_binding_mismatch', detail: res.bindingIdentity ?? 'null' }
  }
  const okVerdict = seal.kind === 'prop-suite'
    ? res.verdict === 'passed-bounded'
    : seal.kind === 'external-audit'
      ? (res.verdict === 'proved' || res.verdict === 'passed-bounded')
      : res.verdict === 'proved'
  if (!okVerdict) {
    return { ok: false, code: 'seal:spec_verdict_failed', detail: res.verdict }
  }
  const obMap = new Map(res.obligations.map(o => [o.name, o.status]))
  for (const reqOb of seal.obligations) {
    const st = obMap.get(reqOb)
    if (st !== 'proved' && st !== 'passed-bounded') {
      return { ok: false, code: 'seal:spec_obligation_unmet', detail: reqOb }
    }
  }
  if (seal.scope !== undefined && !checkSpecScopeMonotonicity(seal.kind, seal.scope, res.scope)) {
    return { ok: false, code: 'seal:spec_scope_unmet', detail: seal.kind }
  }
  return { ok: true }
}

function checkSealsEnforced(
  beforeSealsRaw: JsonValue | undefined,
  beforeTopics: Readonly<Record<string, JsonValue>>,
  afterTopics: Readonly<Record<string, JsonValue>>,
  privateGroup: string | null = null,
): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly detail: string } {
  const seals = normalizeSealsState(beforeSealsRaw)
  const lockedReducers = Object.keys(seals.reducers)
  if (lockedReducers.length > 0) {
    const privTopic = privateGroup !== null ? privateReducersTopic(privateGroup) : null
    const reducersChanged = beforeTopics.$reducers !== afterTopics.$reducers
      || (privTopic !== null && beforeTopics[privTopic] !== afterTopics[privTopic])
    if (reducersChanged) {
      let beforeCfg: ReducersConfig | null = null
      let afterCfg: ReducersConfig | null = null
      try { beforeCfg = effectiveReducersConfigOf(beforeTopics, privateGroup, privateGroup !== null) } catch { beforeCfg = null }
      try { afterCfg = effectiveReducersConfigOf(afterTopics, privateGroup, privateGroup !== null) } catch { afterCfg = null }
      const tagBefore = (topic: string) => beforeCfg !== null ? reducerBindingTagOfConfig(beforeCfg, topic) : reducerBindingTag(beforeTopics.$reducers, topic)
      const tagAfter = (topic: string) => afterCfg !== null ? reducerBindingTagOfConfig(afterCfg, topic) : reducerBindingTag(afterTopics.$reducers, topic)
      const violated = lockedReducers
        .filter(topic => tagBefore(topic) !== tagAfter(topic))
        .sort()
      if (violated.length > 0) {
        const directBefore = (topic: string) => beforeCfg !== null ? directBindingTagOfConfig(beforeCfg, topic) : directBindingTag(beforeTopics.$reducers, topic)
        const directAfter = (topic: string) => afterCfg !== null ? directBindingTagOfConfig(afterCfg, topic) : directBindingTag(afterTopics.$reducers, topic)
        // Report the sealed topics whose own module/export/config changed; fall back to every sealed
        // topic invalidated only by a shared import-map or runtime change.
        const direct = violated.filter(topic => directBefore(topic) !== directAfter(topic))
        return { ok: false, code: 'seal:reducer_locked', detail: (direct.length > 0 ? direct : violated).join(',') }
      }
    }
  }
  for (const [topic, rules] of Object.entries(seals.paths)) {
    if (beforeTopics[topic] === afterTopics[topic]) continue
    for (const [path, mode] of Object.entries(rules)) {
      const bVal = readTopicPath(beforeTopics[topic], path)
      const aVal = readTopicPath(afterTopics[topic], path)
      if (topic === '$builders' && path === 'topicPolicies') {
        const changed = changedSealedUpgradePolicy(beforeTopics[topic], afterTopics[topic])
        if (changed !== null) return { ok: false, code: 'seal:upgrade_policy_locked', detail: `$builders.${changed}` }
      }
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
 * - Scoped idempotency, outcomes and guards in authenticated partitioned execution state
 * - Per-partition rolling history digests + state roots, combined into historyDigest/stateRoot + revision.digest
 * - Fresh QuickJSContext per call + uncatchable MissingDependency suspension
 * - Key groups: an encrypted op only observes `$*` and its own group's partition (`$reducers.topics[t].group`)
 * - Consensus calls are bounded by genesis `limits.maxFuel` only (no wall clock)
 */
/** In-process receipt minted only from a kernel's independently materialized state. */
export interface VerifiedKernelFrontier { readonly kind: 'chronolog-verified-kernel-frontier/v1' }
const verifiedKernelFrontiers = new WeakMap<VerifiedKernelFrontier, KernelMaterializedCache>()

/** Disposable presentation only: no kernel, signing, export or verified-frontier capability. */
export interface SpeculativeKernelView {
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly revision: KernelRevision
  readonly events: readonly EmittedKernelEvent[]
  query(topic: string, input?: JsonValue): Promise<JsonValue>
  release(): void
}

export class TopicKernel {
  /**
   * Render candidate application data using this replica's verified code and controls.
   * The disposable kernel never becomes a replay base or issues a verified receipt.
   */
  async speculativeView(candidate: KernelMaterializedCache, inputs: readonly KernelOperationInput[], control: TopicKernel = this): Promise<SpeculativeKernelView> {
    if (candidate.logId !== this.logIdHex || candidate.blindHostMode || this.blindHostMode) throw new Error('SNAPSHOT_PREVIEW_INVALID')
    const held = await this.pinState(() => this.#captureReadState())
    const controls = await control.pinState(() => control.#captureReadState()).catch(error => { held.release(); throw error })
    const { onKernelTrace: _trace, publicEvaluations: _memo, ...options } = this.#creationOptions
    const preview = new TopicKernel({ ...options, fold: false })
    try {
      const verified = { ...held.value.topics }
      for (const [name, value] of Object.entries(controls.value.topics)) if (isControlTopic(name)) verified[name] = value
      const allowed = (name: string): boolean => {
        if (!isApplicationTopic(name)) return false
        const group = this.genesis.privateLog ? groupOfTopic(verified, name) : null
        const binding = effectiveReducersConfigOf(verified, group, this.genesis.privateLog).topics[name]
        return binding !== undefined && binding.module !== 'chronolog/source'
      }
      const topics = { ...verified }
      for (const [name, value] of Object.entries(candidate.topics)) if (allowed(name)) topics[name] = value
      const executionState = { ...candidate.executionState }
      const verifiedExecution = { ...held.value.executionState, ...controls.value.executionState }
      if (this.genesis.privateLog && verifiedExecution.public !== undefined) executionState.public = verifiedExecution.public
      const seed: KernelMaterializedCache = { ...candidate, topics, executionState,
        stateRoot: computeStateRoot(topics, this.genesis.privateLog, executionState), outcomes: [], orderOpIds: [],
        frontierOpIds: [...candidate.frontierOpIds, ...candidate.orderOpIds], retainedRoots: [], archive: [], archivedCount: 0, checkpoints: [],
        keyExposures: this.keyExposures, observationEvidence: this.observationContext?.refs ?? [] }
      if (!await preview.#restoreSnapshotFrontierNow(seed)) throw new Error('SNAPSHOT_PREVIEW_INVALID')
      // Presentation uses verified interpretation context. Unverified candidate bytes cannot
      // manufacture authority, and arbitrary programs cannot select an unverified suffix.
      preview.#interpretationContext = controls.value.interpretationContext
      preview.#executingContext = controls.value.interpretationContext
      preview.#interpretationContextId = controls.value.interpretationContextId
      const covered = new Set(seed.frontierOpIds)
      const suffix: KernelOperationInput[] = []
      for (const input of inputs) {
        if (covered.has(bytesToHex(input.opId)) || operationOrderOf(input).authorTimestampMs <= seed.frontierMaxTimestampMs) continue
        await input.load?.()
        if (input.core.updates.length > 0 && input.core.updates.every(update => allowed(update.topic)) && input.core.historyInclusion === undefined) suffix.push(input)
      }
      if (suffix.length > 0 && usesChronologicalInterpretation(this.genesis)) await preview.materialize(suffix)
      let released = false
      return {
        topics: preview.topics,
        revision: preview.revision('local'),
        events: preview.outcomes.flatMap(outcome => outcome.outcome === 'accepted' ? outcome.events : []),
        query: (topic, input = null) => {
          if (released) return Promise.reject(new Error('READ_VIEW_RELEASED'))
          return allowed(topic) ? preview.query(topic, input) : preview.query(topic, input, verified, verifiedExecution)
        },
        release: () => { if (!released) { released = true; preview.dispose(); controls.release(); held.release() } },
      }
    } catch (error) { preview.dispose(); controls.release(); held.release(); throw error }
  }

  /**
   * Evaluate the conditional transition F(preState, inputs). The supplied pre-state remains
   * an unverified claim. This isolated sandbox never exposes a live kernel or a verified
   * frontier capability, so transition proofs cannot promote asserted state into log truth.
   */
  static async evaluateTransition(options: TopicKernelOptions, preState: KernelMaterializedCache, inputs: readonly KernelOperationInput[]): Promise<KernelMaterializedCache> {
    const kernel = new TopicKernel(options)
    try {
      if (!await kernel.#restoreSnapshotFrontierNow(preState)) throw new Error('REPLAY_TRANSITION_STATE_INVALID')
      const result = await kernel.materialize(inputs)
      if (result.pendingDependencies.length > 0) throw new Error(`REPLAY_TRANSITION_INCOMPLETE:${result.pendingDependencies.join(',')}`)
      if (kernel.stuck !== null) throw new Error('REPLAY_TRANSITION_STUCK')
      await kernel.commitExecutionState()
      return structuredClone(kernel.exportMaterializedCache({ suffix: false }))
    } finally { kernel.dispose() }
  }

  /** Conditional prefix replay under one exact, independently authenticated fact cut.
   * The pinned interpreter derives its context through the ordinary production sandbox.
   * Prefix checkpoints remain local capabilities; only a complete selected sequence is a
   * complete computation of this cut. Segmented verification owns this isolated lifetime. */
  static forFixedReplay(options: TopicKernelOptions, inputs: readonly KernelOperationInput[]): TopicKernel {
    const kernel = new TopicKernel({ ...options, fold: false })
    kernel.#fixedInterpretationInputs = [...inputs]
    return kernel
  }

  /** The pinned selection for this complete cut, never inferred from transport page order. */
  async fixedReplayCommandIds(): Promise<readonly string[]> {
    if (this.#fixedInterpretationInputs === null) throw new Error('INTERPRETATION_FIXED_INPUTS_REQUIRED')
    if (usesChronologicalInterpretation(this.genesis)) await this.cas.put(utf8(STD_INTERPRETATION_SOURCE), [], 'public')
    return [...(await this.#fixedPlan()).commands]
  }

  /** A fresh isolated prefix evaluator sharing only immutable interpretation results. */
  forkFixedReplay(): TopicKernel {
    const next = new TopicKernel({ ...this.#creationOptions, fold: false })
    next.#fixedInterpretationInputs = this.#fixedInterpretationInputs
    next.#fixedInterpretationResult = this.#fixedInterpretationResult
    return next
  }

  readonly genesis: LogGenesis
  readonly genesisBytes: Uint8Array
  readonly logId: Uint8Array
  readonly logIdHex: string
  readonly cas: ContentAddressedStore
  readonly sandbox: ReducerSandbox
  /** Where reducer calls and replay-step verdicts run (`options.reducerHost`, default in process). */
  readonly #reducerHost: ReducerHost
  /** Sandbox options a nested verification (`verify` inputs) runs with: engine settings only. */
  readonly #verifierSandboxOptions: QuickJsSandboxOptions
  /** Verdicts by request digest: a pure function of content-addressed inputs, so safe to share. */
  readonly #verdicts = new Map<string, JsonValue>()
  readonly #verifiedTopicSealCache = new Set<string>()
  readonly blindHostMode: boolean
  readonly #snapshotInterval: number
  readonly keyExposures: readonly KeyExposure[]
  readonly #keyExposureValues: Readonly<Record<string, JsonValue>>
  readonly observationContext: VerifiedObservationContext | undefined
  readonly #policyContextDigest: string
  readonly #missingBranchGroups: Map<string, string>

  readonly #partitionedInterpretation: boolean
  readonly #kernelDefinitionId: string
  #stdInterpretationStored = false
  readonly #interpretationEnvironment: InterpretationEnvironment
  #interpretationContext: JsonValue = {}
  #executingContext: JsonValue = {}
  #interpretationContextId = interpretationCommitment('context', {})
  #interpretationFailure: Error | null = null
  #interpretation: KernelInterpretation | null = null
  #lastInputIds: readonly string[] = []
  readonly #knownInputs = new Map<string, KernelOperationInput>()
  #order: KernelOperationInput[] = []
  readonly #sortedInputs: SortedInputIndex<KernelOperationInput>
  readonly #orderKeyMode: boolean
  readonly #appendOnlyMode: boolean
  readonly #orderKeys = new Map<string, OrderKeyTuple | null>()
  readonly #settledOrder: string[] = []
  readonly #settledSet = new Set<string>()
  #settledHeight = 0
  readonly #replaySliceMs: number
  #outcomes: KernelOperationOutcome[] = []
  #topics: Record<string, JsonValue>
  #topicHashes: Map<string, string>
  #executionState: ExecutionState
  #liveExecution = new Map<string, LiveExecutionPartition>()
  #basePublicExecutionRef = ''
  /** Live outcome log, positionally aligned with `#order` (+ any restored base). */
  #outcomeLog = new AppendLog<RecordedOpOutcome>()
  /** Set when a materialize threw mid-replay: the live logs no longer match committed state. */
  #logsDirty = false
  /** Rolling history digest per partition; `historyDigest` is their combined commitment. */
  #historyDigests = new Map<string, string>()
  #stateRoot: string
  #pendingDependencies = new Set<string>()
  #skippedOpIds = new Set<string>()
  /** Ops parked by the last pass because they may sort before an adopted frontier (`parkBeforeFrontier`). */
  #parked = new Set<string>()
  #snapshots = new Map<number, KernelSnapshot>()
  /** All $reducers module/package CAS hashes ever activated in the current replay window (prevents GC from dropping intermediate upgrades). */
  #historicalReducerRoots = new Set<string>()
  readonly #immutableInputRoots = new Set<string>()
  readonly #operationInputRoots = new Set<string>()
  /** Availability pins restored from this device's cache; never an input to execution. */
  #restoredRetainedRoots = new Set<string>()
  #frontierOpIds = new Set<string>()
  #frontierOrderLength = 0
  #frontierMaxTimestampMs = 0n
  #adoptedOrder: OrderKey | null = null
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
  #fixedInterpretationInputs: readonly KernelOperationInput[] | null = null
  #fixedInterpretationResult: DerivedInterpretation | null = null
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
  /** Memoize whether a resolved $admission binding exports `authorizeLogTarget`. */
  #admissionHasLogTarget = new Map<string, boolean>()
  readonly #publicEvaluations: PublicEvaluationStore | undefined
  readonly #supportedRuntime: RuntimeManifest

  readonly #verificationMaxFuel: number | undefined
  readonly #onKernelTrace: ((event: KernelTraceEvent) => void) | undefined
  readonly #creationOptions: TopicKernelOptions
  constructor(options: TopicKernelOptions) {
    this.#creationOptions = options
    this.genesisBytes = options.genesis instanceof Uint8Array
      ? options.genesis.slice()
      : encodeLogGenesis(options.genesis)
    this.genesis = decodeLogGenesis(this.genesisBytes)
    this.#interpretationEnvironment = this.genesis.executionEnvironment === 'on-log' ? {} : structuredClone(options.interpretationEnvironment ?? {})
    this.#interpretationContext = this.#interpretationEnvironment.views ?? {}
    this.#executingContext = this.#interpretationContext
    this.#interpretationContextId = interpretationCommitment('context', this.#interpretationContext)
    this.#partitionedInterpretation = this.genesis.privateLog && interpretationMode(this.genesis) === 'derive'
    this.#orderKeyMode = interpretationMode(this.genesis) === 'order-key' && !canUseChronologicalIndex(this.genesis)
    this.#appendOnlyMode = interpretationMode(this.genesis) === 'append-only'
    this.#sortedInputs = new SortedInputIndex<KernelOperationInput>((a, b) => this.#compareEligible(a, b))
    this.logId = genesisLogId(this.genesisBytes)
    this.logIdHex = bytesToHex(this.logId)
    this.#kernelDefinitionId = kernelDefinitionId(this.genesis, this.logIdHex)
    this.cas = options.cas
    this.blindHostMode = options.blindHostMode ?? false
    this.#snapshotInterval = options.snapshotInterval ?? 16
    this.observationContext = options.observationContext
    this.keyExposures = verifiedKeyExposures((options.keyExposures ?? []) as unknown as AdmissionEvidence[], this.logIdHex)
    this.#keyExposureValues = keyExposureValues(this.keyExposures)
    // Commit the full normalized evidence tree without encoding it as one 64 KiB message.
    this.#policyContextDigest = options.observationContext?.refs.length || this.keyExposures.length
      ? bytesToHex(hashDomainSync('revision', encodeCanonicalCbor(['evidence-context', options.policyContextDigest ?? ZERO_HASH, options.observationContext?.digest ?? null, jsonDigest(this.keyExposures as unknown as JsonValue).hash])))
      : options.policyContextDigest ?? ZERO_HASH
    this.#publicEvaluations = options.publicEvaluations
    this.#supportedRuntime = options.supportedRuntime ?? (
      options.sqliteDriver === undefined
        ? DEFAULT_RUNTIME_MANIFEST
        : {
            js: DEFAULT_RUNTIME_MANIFEST.js,
            builtins: { ...DEFAULT_RUNTIME_MANIFEST.builtins, 'chronolog:sqlite': options.sqliteDriver.builtinId },
          }
    )
    this.#replaySliceMs = options.replaySliceMs ?? REPLAY_SLICE_MS
    if (options.fold !== undefined && options.fold !== false) this.enableFolding(options.fold === true ? undefined : options.fold)
    this.#reducerHost = options.reducerHost ?? inProcessReducerHost
    this.sandbox = this.#reducerHost.sandbox(options)
    this.#verificationMaxFuel = options.verificationMaxFuel
    this.#onKernelTrace = options.onKernelTrace
    this.#verifierSandboxOptions = {
      ...(options.observationProofModules === undefined ? {} : { observationProofModules: options.observationProofModules }),
      ...(options.wasmModule === undefined ? {} : { wasmModule: options.wasmModule }),
      ...(options.sqliteDriver === undefined ? {} : { sqliteDriver: options.sqliteDriver }),
      ...(options.watchdogMs === undefined ? {} : { watchdogMs: options.watchdogMs }),
      ...(options.unmeteredWatchdogMs === undefined ? {} : { unmeteredWatchdogMs: options.unmeteredWatchdogMs }),
      ...(options.vmImages === undefined ? {} : { vmImages: options.vmImages }),
      ...(options.nestedQueryMemo === undefined ? {} : { nestedQueryMemo: options.nestedQueryMemo }),
    }

    this.#topics = this.blindHostMode && this.genesis.privateLog
      ? filterPublicTopics(structuredClone(this.genesis.initialTopics))
      : structuredClone(this.genesis.initialTopics)
    const seed = this.blindHostMode ? { topics: {}, executionState: {} } : verifyBranchInitialState(this.genesis, options.branchInitialState ?? { topics: {}, executionState: {} })
    Object.assign(this.#topics, seed.topics)
    this.#assertSupportedRuntime(reducersConfigOf(this.#topics.$reducers))
    this.#executionState = { ...this.genesis.executionState, ...seed.executionState }
    this.#basePublicExecutionRef = this.#executionState[PUBLIC_PARTITION] ?? ''
    for (const ref of Object.values(this.#executionState)) this.#immutableInputRoots.add(ref.slice(11))
    const missing = new Map<string, string>()
    extractCasHashes(this.#topics, this.#immutableInputRoots)
    this.#immutableInputRoots.add(interpretationBinding(this.genesis).module.slice(11))
    for (const signed of this.genesis.branch?.origins ?? []) {
      const origin = verifyBranchOrigin(signed).core
      this.#immutableInputRoots.add(origin.sourceHistoryRef.slice(11))
      this.#immutableInputRoots.add(origin.sourceDerivation.drvRef.slice(11))
      this.#immutableInputRoots.add(origin.sourceDerivation.outputRef.slice(11))
    }
    const seededGroups = new Set([
      ...Object.keys(seed.topics).map(topic => groupOfTopic(this.genesis.initialTopics, topic)),
      ...Object.keys(seed.executionState),
    ])
    for (const [group, descriptor] of Object.entries(branchBootstrapGroups(this.genesis))) {
      if (!seededGroups.has(group)) missing.set(group, descriptor.ref.slice(11))
    }
    this.#missingBranchGroups = missing
    this.#topicHashes = computeTopicHashes(this.#topics)
    this.#stateRoot = stateRootFromHashes(this.genesis.privateLog, this.#topics, this.#topicHashes, this.#executionState)
    extractReducerCasHashes(this.#topics, this.#historicalReducerRoots)
    this.#genesisSnapshot = this.#captureSnapshot(0)
    this.#snapshots.set(0, this.#genesisSnapshot)
    this.#interpretation = isIncrementalInterpreter(this.genesis) && !this.#orderKeyMode && !this.#appendOnlyMode
      ? this.#describeInterpretation([], [], this.#interpretationContext) : null
  }

  #compareEligible(a: KernelOperationInput, b: KernelOperationInput): number {
    if (this.#orderKeyMode) {
      const ka = this.#orderKeys.get(metaOf(a).opIdHex)
      const kb = this.#orderKeys.get(metaOf(b).opIdHex)
      if (ka !== undefined && ka !== null && kb !== undefined && kb !== null) {
        return compareOrderKey(ka, kb)
      }
    }
    return compareInputOrder(a, b)
  }

  /** Ensure this build supports the log's declared `$reducers.runtime` before executing any reducer. */
  #assertSupportedRuntime(cfg: ReducersConfig): void {
    const compat = checkRuntimeManifestCompatibility(cfg.runtime, this.#supportedRuntime)
    if (!compat.ok) {
      throw new UnsupportedReducerRuntimeError(compat.reason, compat.required, compat.supported)
    }
  }

  /** Immutable partition roots of all consensus execution metadata. */
  get executionState(): ExecutionState { return { ...this.#executionState } }

  /** Ensure live execution partition exists for `id` in `map`, lazily loading its descriptor if persisted. */
  #livePartition(map: Map<string, LiveExecutionPartition>, roots: ExecutionState, id: string): LiveExecutionPartition {
    let part = map.get(id)
    if (part === undefined) {
      const root = roots[id]
      part = root === undefined ? LiveExecutionPartition.empty(this.cas, id) : LiveExecutionPartition.loadSync(this.cas, root, id)
      map.set(id, part)
    }
    return part
  }

  /** Build an ExecutionStateView over `map` + lazy `roots` without eagerly loading descriptors. */
  #executionViewOf(map: Map<string, LiveExecutionPartition>, roots: ExecutionState, partition: string): ExecutionStateView {
    const ids = this.genesis.privateLog && partition !== PUBLIC_PARTITION ? [PUBLIC_PARTITION, partition] : [PUBLIC_PARTITION]
    const partitions: ExecutionStateView['partitions'][number][] = []
    for (const id of ids) {
      const live = map.get(id)
      const root = roots[id]
      if (live !== undefined) partitions.push({ id, live })
      else if (root !== undefined) partitions.push({ id, root })
    }
    return { partitions }
  }

  /** Stage all dirty live execution partitions into CAS once (hydrating cold buckets if needed). */
  async #syncExecutionState(work: KernelMutableState): Promise<void> {
    const next: Record<string, string> = { ...work.executionState }
    for (const [id, part] of work.liveExecution) {
      if (part.isEmpty) { delete next[id]; continue }
      const wp: CasPartition = id === PUBLIC_PARTITION ? 'public' : 'private'
      next[id] = await hydrateExecutionRead(this.cas, () => part.stageSync(this.cas, wp))
    }
    work.executionState = next
    work.stateRoot = stateRootFromHashes(this.genesis.privateLog, work.topics, work.topicHashes, work.executionState)
  }

  /** Persist all dirty execution-state buckets and descriptors durably to CAS. */
  async #commitExecutionNow(): Promise<ExecutionState> {
    const publication = await this.cas.beginPublication()
    const next: Record<string, string> = { ...this.#executionState }
    for (const [id, part] of this.#liveExecution) {
      if (part.isEmpty) { delete next[id]; continue }
      const wp: CasPartition = id === PUBLIC_PARTITION ? 'public' : 'private'
      next[id] = await part.commitDurable(publication.cas, wp)
    }
    const roots = this.#stateRoots(this.#topics, next, this.#snapshots.values())
    await publication.finish({ owners: this.#liveOwner === null ? [] : [{ owner: this.#liveOwner, roots: [...this.#withPendingViews(roots)] }] })
    this.#executionState = next
    this.#stateRoot = stateRootFromHashes(this.genesis.privateLog, this.#topics, this.#topicHashes, this.#executionState)
    return { ...this.#executionState }
  }

  /** Persist all execution-state buckets durably to CAS (before snapshot/checkpoint/branch export). */
  commitExecutionState(): Promise<ExecutionState> {
    return this.#exclusive(() => this.#commitExecutionNow())
  }

  /** Accepted or represented source effects, read from state without consulting old operations. */
  sourceConsumed(opId: string, options: { readonly visibility?: OperationVisibility; readonly group?: string } = {}): boolean {
    const partition = this.genesis.privateLog && options.visibility === 'encrypted' ? options.group ?? DEFAULT_GROUP : PUBLIC_PARTITION
    const view = this.#executionViewOf(this.#liveExecution, this.#executionState, partition)
    return executionCovered(this.cas, view, opId)
  }

  epochOperationCount(logId: string, group: string, epoch: number): number {
    const id = this.genesis.privateLog ? group : PUBLIC_PARTITION
    if (!this.#liveExecution.has(id) && this.#executionState[id] === undefined) return 0
    return this.#livePartition(this.#liveExecution, this.#executionState, id).epochCount(executionEpochKey(logId, group, epoch))
  }

  #captureSnapshotFrom(state: KernelMutableState, orderLength: number): KernelSnapshot {
    return {
      topics: { ...state.topics },
      topicHashes: new Map(state.topicHashes),
      executionState: { ...state.executionState },
      historyDigests: new Map(state.historyDigests),
      stateRoot: state.stateRoot,
      orderLength,
    }
  }

  #captureSnapshot(orderLength: number): KernelSnapshot {
    return {
      topics: { ...this.#topics },
      topicHashes: new Map(this.#topicHashes),
      executionState: { ...this.#executionState },
      historyDigests: new Map(this.#historyDigests),
      stateRoot: this.#stateRoot,
      orderLength,
    }
  }

  /** Audit suffix indexes are optional; execution receipts are always in committed state. */
  #resetLogs(): void {
    this.#outcomeLog.clear()
    this.#archive = []
    this.#archiveGroups = []
    this.#archivePages = []
    this.#checkpoints = []
    this.#unfoldFailed = false
    this.#foldedLast = null
    this.#adoptedMaxTimestampMs = 0n
    this.#sortedInputs.reset()
    this.#settledOrder.length = 0
    this.#settledSet.clear()
    this.#settledHeight = 0
    this.#logsDirty = false
  }

  /** Start folding the suffix (TopicKernelOptions.fold) from the next materialize on. */
  enableFolding(options: { readonly high: number; readonly keep: number; readonly checkpoint?: number } = { high: FOLD_HIGH, keep: FOLD_KEEP }): void {
    if (!isIncrementalInterpreter(this.genesis)) return
    this.#foldHigh = Math.max(1, Math.floor(options.high))
    this.#foldKeep = Math.max(0, Math.min(this.#foldHigh, Math.floor(options.keep)))
    this.#foldCheckpoint = Math.max(1, Math.ceil(Math.floor(options.checkpoint ?? FOLD_CHECKPOINT) / this.#snapshotInterval)) * this.#snapshotInterval
  }

  get #cachePartition(): CasPartition { return !this.genesis.privateLog || this.blindHostMode ? 'public' : 'private' }

  /** Durably store execution buckets, local audit pages and complete-state rewind checkpoints. */
  commitMaterializedCache(): Promise<void> {
    return this.#exclusive(async () => {
      await this.#commitExecutionNow()
      const publication = await this.cas.beginPublication()
      await this.#commitArchive(publication.cas)
      await this.#commitCheckpoints(this.#cachePartition, publication.cas)
      await publication.finish({ owners: this.#liveOwner === null ? [] : [{ owner: this.#liveOwner, roots: [...this.#withPendingViews(this.gcRoots())] }] })
    })
  }

  get topics(): Readonly<Record<string, JsonValue>> {
    return structuredClone(this.#topics)
  }

  #disposed = false
  #mutating: Promise<void> = Promise.resolve()
  #liveOwner: string | null = null
  #liveOwnerOpening: Promise<void> | null = null
  #retentionWrites: Promise<void> = Promise.resolve()
  readonly #viewReleases = new Set<() => void>()
  readonly #pendingViewRoots = new Set<ReadonlySet<string>>()

  get disposed(): boolean { return this.#disposed }

  /**
   * Release this kernel's VM runtimes, snapshots, logs and caches. Idempotent. Committed revision
   * fields stay readable; materialize/query/describe throw SANDBOX_DISPOSED afterwards.
   */
  /** Closing: reducer calls in flight on a worker reject, and so does every later call. */
  abortReducerCalls(): void { this.sandbox.abort?.() }

  dispose(): void {
    if (this.#disposed) return
    this.#disposed = true
    this.sandbox.dispose()
    this.#snapshots.clear()
    this.#queryCache.clear()
    this.#describeCache.clear()
    this.#outcomeLog.clear()
    this.#logsDirty = true
    for (const release of [...this.#viewReleases]) release()
    this.#retentionWrites = Promise.all([this.#mutating, this.#retentionWrites, this.#liveOwnerOpening]).then(async () => {
      if (this.#liveOwner !== null) {
        await this.cas.retention.commit({ owners: [{ owner: this.#liveOwner, release: true }] })
        this.#liveOwner = null
      }
    }).catch(() => undefined) // A failed retirement conservatively retains the graph.
  }

  /** Wait for queued availability changes; disposal never discards a durable cache or input owner. */
  get retentionSettled(): Promise<void> { return this.#mutating.then(() => this.#retentionWrites) }

  /**
   * Capture the last committed state immediately, even while replay is running. A live-owner
   * transition keeps the old graph until these pending captures have independent durable holds.
   */
  async pinState<T>(capture: () => T): Promise<{ readonly value: T; readonly release: () => void }> {
    if (this.#disposed) throw new Error('SANDBOX_DISPOSED')
    const roots = this.gcRoots()
    const value = capture()
    this.#pendingViewRoots.add(roots)
    try {
      await this.#ensureLiveOwner()
      const held = await this.#createViewOwner(roots)
      let released = false
      const release = (): void => {
        if (released) return
        released = true
        this.#viewReleases.delete(release)
        if (held !== null) this.#retentionWrites = this.#retentionWrites.then(async () => {
          await this.cas.retention.commit({ owners: [{ owner: held, release: true }] })
        }).catch(() => undefined)
      }
      this.#viewReleases.add(release)
      if (this.#disposed) { release(); throw new Error('SANDBOX_DISPOSED') }
      return { value, release }
    } finally {
      this.#pendingViewRoots.delete(roots)
      // Drop the temporary overlap only after publication. This queues behind any replay that
      // is still preparing its next live roots; the separate view owner now protects the graph.
      if (!this.#disposed) void this.#exclusive(() => this.#retainStateRoots(this.gcRoots())).catch(() => undefined)
    }
  }

  async #createViewOwner(roots: ReadonlySet<string>): Promise<string | null> {
    if (!this.cas.retention.supported) return null
    // Serialize only metadata allocation, independently of the reducer lane. Pending
    // captures remain part of the live owner's roots until this hold commits.
    return (await this.cas.retention.createOwner({label:`view/${this.logIdHex}`,roots:[...roots]})).owner
  }

  async #ensureLiveOwner(): Promise<void> {
    if (this.#liveOwner === null && this.cas.retention.supported) {
      this.#liveOwnerOpening ??= (async () => {
        this.#liveOwner = (await this.cas.retention.createOwner({ label: `kernel/${this.logIdHex}`, roots: [...this.#withPendingViews(this.gcRoots())] })).owner
      })()
      try { await this.#liveOwnerOpening } finally { this.#liveOwnerOpening = null }
    }
  }

  #withPendingViews(roots: ReadonlySet<string>): ReadonlySet<string> {
    const held = new Set(roots)
    for (const capture of this.#pendingViewRoots) for (const hash of capture) held.add(hash)
    return held
  }

  async #retainStateRoots(roots: ReadonlySet<string>): Promise<void> {
    if (this.#liveOwner !== null) await this.cas.retention.commit({ owners: [{ owner: this.#liveOwner, roots: [...this.#withPendingViews(roots)] }] })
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
    const roots = partitionRootsOf(this.genesis.privateLog, this.#topics, this.#topicHashes, this.#executionState)
    const out: Record<string, { readonly stateRoot: string | null; readonly historyDigest: string | null }> = {}
    for (const p of [...new Set([...roots.keys(), ...this.#historyDigests.keys()])].sort()) {
      out[p] = { stateRoot: roots.get(p) ?? null, historyDigest: this.#historyDigests.get(p) ?? null }
    }
    return out
  }

  snapshot(): {
    readonly topics: Readonly<Record<string, JsonValue>>
    readonly executionState: ExecutionState
    readonly historyDigest: string
    readonly historyDigests: Readonly<Record<string, string>>
    readonly stateRoot: string
  } {
    return {
      topics: structuredClone(this.#topics),
      executionState: this.executionState,
      historyDigest: this.historyDigest,
      historyDigests: this.historyDigests,
      stateRoot: this.#stateRoot,
    }
  }

  topic(name: string): JsonValue | null {
    return Object.hasOwn(this.#topics, name) ? structuredClone(this.#topics[name]!) : null
  }

  /** Names of the committed topics (no state copied). */
  topicNames(): string[] {
    return Object.keys(this.#topics)
  }

  #allLiveExecutionView(map = this.#liveExecution, roots = this.#executionState): ExecutionStateView {
    const partitions = Object.keys(roots).sort()
    const list = []
    for (const id of partitions) {
      const live = map.get(id)
      list.push(live !== undefined ? { id, live } : { id, root: roots[id]! })
    }
    return { partitions: list }
  }

  opOutcome(opId: string): 'accepted' | 'rejected' | null {
    return executionReceipt(this.cas, this.#allLiveExecutionView(), opId)?.outcome ?? null
  }

  topicLastOpId(topic: string): string | null {
    return executionTopicHead(this.cas, this.#allLiveExecutionView(), topic)
  }

  authorLastOpId(author: string, options: { readonly publicOnly?: boolean; readonly group?: string } = {}): string | null {
    const partition = options.publicOnly === true || !this.genesis.privateLog ? PUBLIC_PARTITION : options.group ?? DEFAULT_GROUP
    const ids = this.genesis.privateLog && partition !== PUBLIC_PARTITION ? [PUBLIC_PARTITION, partition] : [PUBLIC_PARTITION]
    const list = []
    for (const id of ids) {
      const live = this.#liveExecution.get(id)
      const root = this.#executionState[id]
      if (live !== undefined) list.push({ id, live })
      else if (root !== undefined) list.push({ id, root })
    }
    return executionAuthorHead(this.cas, { partitions: list }, author)?.opId ?? null
  }

  /** Every held outcome in canonical order: the archive (folded ops), then the suffix. */
  get outcomes(): readonly KernelOperationOutcome[] {
    return this.#archive.length === 0 ? this.#outcomes.slice() : [...this.#archive, ...this.#outcomes]
  }

  /** Audit outcome when retained, otherwise the minimal committed receipt without old event data. */
  outcomeOf(opId: string): KernelOperationOutcome | undefined {
    const base = this.#archive.length
    if (!this.#logsDirty) {
      const pos = this.#outcomeLog.positionBefore(opId, base + this.#outcomes.length)
      if (pos !== undefined) {
        const hit = pos < base ? this.#archive[pos] : this.#outcomes[pos - base]
        if (hit?.opId === opId) return hit
      }
    } else {
      const retained = this.#outcomes.find(o => o.opId === opId) ?? this.#archive.find(o => o.opId === opId)
      if (retained !== undefined) return retained
    }
    for (const item of [...allExecutionView(this.#executionState).partitions].reverse()) {
      const receipt = executionReceipt(this.cas, { partitions: [item] }, opId)
      if (receipt !== null) return {
        opId, logId: receipt.logId, author: receipt.stamp.author, operationId: receipt.operationId,
        authorTimestampMs: BigInt(receipt.stamp.authorTimestampMs), visibility: item.id === PUBLIC_PARTITION ? 'public' : 'encrypted',
        outcome: receipt.outcome, rejectionCode: receipt.code, events: [],
      }
    }
    return undefined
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

  readonly #admissionMissing = new Set<string>()
  readonly #settlementAdmissions = new Map<string, { readonly id: string; readonly verifier: Promise<SettlementAdmission> }>()

  /** Active epoch-0 consensus contracts keyed by `settlementScopeKey(scope)` from genesis and `$admission`. */
  activeConsensusContracts(): ReadonlyMap<string, ConsensusContract> {
    const visibleControlTopics = this.genesis.privateLog ? filterPublicTopics(this.#topics) : this.#topics
    return this.#activeConsensusContracts(visibleControlTopics)
  }

  /** Extract all active epoch-0 consensus contracts from genesis and live `$admission`, keyed by scope key. */
  #activeConsensusContracts(visibleControlTopics: Readonly<Record<string, JsonValue>>): Map<string, ConsensusContract> {
    const out = new Map<string, ConsensusContract>()
    const add = (raw: unknown): void => {
      if (raw === null || raw === undefined || typeof raw !== 'object' || Array.isArray(raw)) return
      try {
        const contract = normalizeConsensusContract(raw)
        if (contract.epoch !== 0) return
        if (this.genesis.privateLog && typeof contract.scope === 'object' && contract.scope.kind === 'topics') return
        const key = settlementScopeKey(contract.scope)
        if (!out.has(key)) out.set(key, contract)
      } catch { /* ignore malformed entry */ }
    }
    const collectFrom = (admission: unknown): void => {
      if (admission === null || admission === undefined || typeof admission !== 'object' || Array.isArray(admission)) return
      const rec = admission as Readonly<Record<string, JsonValue>>
      if (rec.consensus !== undefined && rec.consensus !== null) add(rec.consensus)
      if (rec.consensusScopes !== undefined && rec.consensusScopes !== null && typeof rec.consensusScopes === 'object' && !Array.isArray(rec.consensusScopes)) {
        for (const item of Object.values(rec.consensusScopes as Readonly<Record<string, JsonValue>>)) add(item)
      }
    }
    collectFrom(this.genesis.initialTopics.$admission)
    collectFrom(visibleControlTopics.$admission)
    return out
  }

  /** Map from topic name -> settled topic-scope set on public logs (empty map when no topic-scoped consensus is active). */
  #topicScopeMemo = new WeakMap<object, ReadonlyMap<string, ReadonlySet<string>>>()
  #topicSettlementScopes(topics: Readonly<Record<string, JsonValue>>): ReadonlyMap<string, ReadonlySet<string>> {
    if (this.genesis.privateLog) return EMPTY_TOPIC_SCOPES
    const admission = topics.$admission
    const initAdmission = this.genesis.initialTopics.$admission
    const cacheObj = (admission !== null && typeof admission === 'object')
      ? admission
      : (initAdmission !== null && typeof initAdmission === 'object' ? initAdmission : null)
    if (cacheObj !== null) {
      const hit = this.#topicScopeMemo.get(cacheObj)
      if (hit !== undefined) return hit
    }
    const contracts = this.#activeConsensusContracts(topics)
    let map: Map<string, ReadonlySet<string>> | null = null
    for (const contract of contracts.values()) {
      if (typeof contract.scope === 'object' && contract.scope.kind === 'topics') {
        map ??= new Map()
        const set = new Set(contract.scope.topics)
        for (const t of contract.scope.topics) map.set(t, set)
      }
    }
    const result: ReadonlyMap<string, ReadonlySet<string>> = map ?? EMPTY_TOPIC_SCOPES
    if (cacheObj !== null) this.#topicScopeMemo.set(cacheObj, result)
    return result
  }

  /** A prospective successor may verify readiness before it becomes the active authority. */
  verifySettlementReadiness(contract: ConsensusContract, statement: SettlementStatement, proof: JsonValue,
    previous: InputSettlementFrontier | null, delta: readonly SettlementInput[]): Promise<boolean> {
    return this.#verifySettlementProgram(contract, statement, proof, 'readiness', previous, delta)
  }
  async #verifySettlementProgram(contract: ConsensusContract, statement: SettlementStatement, proof: JsonValue,
    phase: 'commit' | 'readiness', previous: InputSettlementFrontier | null, delta: readonly SettlementInput[]): Promise<boolean> {
    const config = assertValidReducersConfig(this.genesis.initialTopics.$reducers)
    const result = await this.sandbox.invoke({ executionEnvironment: this.genesis.executionEnvironment, logId: this.logIdHex, imports: config.imports,
      builtins: config.runtime.builtins, moduleSpecifier: contract.verifier.module, exportName: contract.verifier.export,
      method: 'query', state: contract.config, payload: { phase, statement, proof, previous, delta } as unknown as JsonValue,
      topics: {}, executionState: null, publicOnly: true, closedImports: true,
      cas: this.cas, casPartition: 'public', readOnly: true,
      maxMemoryBytes: this.genesis.limits.maxMemoryBytes,
      ...invocationFuel(config, { ...contract.verifier, fuel: config.verifierFuel ?? 'inherit' },
        this.genesis.limits.maxFuel, 'settlement', this.#verificationMaxFuel) })
    return result.ok && result.value !== null && typeof result.value === 'object' && !Array.isArray(result.value) &&
      (result.value as Readonly<Record<string, JsonValue>>).valid === true
  }


  /** Pure certificate interpretation per active scope, loaded only when genesis or `$admission` activates consensus. */
  async #settlementVerifier(initial: ConsensusContract): Promise<SettlementAdmission> {
    const scopeKey = settlementScopeKey(initial.scope)
    const id = consensusContractId(initial)
    const existing = this.#settlementAdmissions.get(scopeKey)
    if (existing !== undefined && existing.id === id) return existing.verifier
    const verifier = import('./settlement-admission.js').then(({ SettlementAdmission }) =>
      new SettlementAdmission({ initial, logId: this.logIdHex, cas: this.cas,
        run: (contract, statement, proof, phase, previous, delta) => this.#verifySettlementProgram(contract, statement, proof, phase, previous, delta) }))
    this.#settlementAdmissions.set(scopeKey, { id, verifier })
    return verifier
  }

  /** Resolved checkpoint coverage by `coverageRef` and digest: immutable, so safe to reuse. */
  readonly #coverageMemo = new Map<string, readonly string[]>()

  async #checkpointCoverage(payload: AdmissionCheckpointPayload): Promise<readonly string[]> {
    const key = `${payload.coverageRef}:${payload.includedSetDigest}:${payload.logId}`
    const held = this.#coverageMemo.get(key)
    if (held !== undefined) {
      this.#coverageMemo.delete(key)
      this.#coverageMemo.set(key, held)
      return held
    }
    const ids = await readCheckpointCoverage(this.cas, payload, this.logIdHex)
    this.#coverageMemo.set(key, ids)
    if (this.#coverageMemo.size > 32) this.#coverageMemo.delete(this.#coverageMemo.keys().next().value!)
    return ids
  }

  get pendingDependencies(): readonly string[] {
    return [...new Set([
      ...this.#pendingDependencies,
      ...this.#admissionMissing,
      ...[...this.#parked].map(opId => `history/${opId}`),
      ...(!this.blindHostMode ? [...this.#missingBranchGroups.values()].map(hash => `cas/${hash}`) : []),
    ])].sort()
  }

  /** Ops skipped by the last pass: suspended on a dependency, or parked before an adopted frontier. */
  #skippedList(): string[] {
    return this.#parked.size === 0 ? [...this.#skippedOpIds] : [...new Set([...this.#skippedOpIds, ...this.#parked])]
  }

  /** True when an adopted snapshot frontier (ops this kernel never evaluated) is part of its state. */
  get hasAdoptedFrontier(): boolean {
    return this.#frontierOrderLength > this.#archive.length
  }

  /** Max author timestamp of the adopted snapshot frontier (0 without one): every adopted op is at or before it. */
  get adoptedFrontierMaxTimestampMs(): bigint { return this.hasAdoptedFrontier ? this.#adoptedMaxTimestampMs : 0n }

  /** Ops of the adopted snapshot frontier (not the ones this kernel folded itself). */
  adoptedFrontierOpIds(): string[] {
    if (!this.hasAdoptedFrontier) return []
    const archived = new Set(this.#archive.map(o => o.opId))
    return [...this.#frontierOpIds].filter(opId => !archived.has(opId))
  }

  /** True when `held` holds every op of the frontier (adopted and folded), so a full replay is exact. */
  frontierHeld(held: (opId: string) => boolean): boolean {
    for (const opId of this.#frontierOpIds) if (!held(opId)) return false
    return true
  }

  /**
   * The adopted snapshot frontier itself (its state, without the ops folded or applied after it) as
   * a cache `restoreSnapshotFrontier` takes: the base a rebuilt kernel re-applies later ops to when
   * this replica cannot replay the frontier's history. Null without an adopted frontier, or when
   * its state (fold checkpoint 0) is no longer available.
   */
  async adoptedFrontierCache(): Promise<KernelMaterializedCache | null> {
    if (!this.hasAdoptedFrontier) return null
    const cp = this.#checkpoints[0]
    if (cp === undefined || cp.pos !== 0) return null
    const snap = cp.snapshot ?? await this.#loadCheckpoint(cp)
    if (snap === null) return null
    const archived = new Set(this.#archive.map(o => o.opId))
    return {
      v: 5,
      logId: this.logIdHex,
      blindHostMode: this.blindHostMode,
      ...(this.observationContext?.refs.length ? { observationEvidence: this.observationContext.refs } : {}),
      ...(this.keyExposures.length ? {keyExposures:this.keyExposures} : {}),
      topics: snap.topics,
      executionState: { ...snap.executionState },
      retainedRoots: [],
      historyDigest: combineHistoryDigests(snap.historyDigests),
      historyDigests: Object.fromEntries(snap.historyDigests),
      stateRoot: snap.stateRoot,
      frontierOpIds: [...this.#frontierOpIds].filter(opId => !archived.has(opId)),
      frontierMaxTimestampMs: cp.maxTs,
      orderOpIds: [],
      outcomes: [],
    }
  }

  #describeInterpretation(facts: readonly string[], commands: readonly string[], context: JsonValue): KernelInterpretation {
    return describeKernelInterpretation({ genesis: this.genesis, logId: this.logIdHex,
      definition: this.#kernelDefinitionId,
      semanticBase: this.initialStateRoot, facts, commands, context,
      environment: this.#interpretationEnvironment, evidenceContext: this.#policyContextDigest,
      visibility: { privateLog: this.genesis.privateLog, blind: this.blindHostMode },
    })
  }

  /** Inspect the exact semantic computation. Returned values cannot mutate a live candidate. */
  get interpretation(): KernelInterpretation | null { return structuredClone(this.#interpretation) }

  revision(view: 'local' | 'final' = 'local', _policyContextDigest = this.#policyContextDigest): KernelRevision {
    const historyDigest = this.historyDigest
    const complete = this.#pendingDependencies.size === 0 && this.#stuck === null && this.#interpretation !== null && this.#interpretationFailure === null
    const computation: TopicRevision | undefined = !complete ? undefined : {
      format: 'chronolog-topic-revision/v1', logId: this.logIdHex, topic: this.#interpretation!.input.topic,
      definition: this.#interpretation!.input.definition, input: this.#interpretation!.inputId,
      plan: this.#interpretation!.planId, completeState: this.#stateRoot,
      outcomes: historyDigest, effectIntentions: interpretationCommitment('effects', { historyDigest }),
      visibility: { privateLog: this.genesis.privateLog, blind: this.blindHostMode },
    }
    return {
      stateRoot: this.#stateRoot, historyDigest,
      digest: computation === undefined
        ? interpretationCommitment('pending-materialization', { historyDigest, stateRoot: this.#stateRoot, context: this.#policyContextDigest })
        : topicRevisionId(computation),
      ...(computation === undefined ? {} : { computation }), complete, view,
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

  /** Commitment to the effective genesis topics, including this replica's decrypted origin seed. */
  get initialStateRoot(): string { return this.#genesisSnapshot.stateRoot }

  hasFrontierOp(opId: string): boolean {
    return this.#frontierOpIds.has(opId)
  }

  /** Resources that retained signed inputs can need again after a rewind or an independent replay. */
  #retainedRoots(): Set<string> {
    return new Set<string>([...this.#restoredRetainedRoots, ...this.#historicalReducerRoots, ...this.#operationInputRoots])
  }

  /** Immutable declared replay inputs: safe to union across concurrent writers of this log. */
  inputRoots(): ReadonlySet<string> {
    return new Set([...this.#immutableInputRoots, ...this.#historicalReducerRoots, ...this.#operationInputRoots,
      ...(this.observationContext?.refs ?? []).map(ref => ref.slice(11))])
  }

  /** Collect all CAS root hashes reachable from current state + retained suffix snapshots + historical $reducers (for local GC). */
  gcRoots(options: { readonly includeArchive?: boolean } = {}): Set<string> {
    return this.#stateRoots(this.#topics, this.#executionState, this.#snapshots.values(), options)
  }

  #stateRoots(topics: Readonly<Record<string, JsonValue>>, executionState: ExecutionState, snapshots: Iterable<KernelSnapshot>, options: { readonly includeArchive?: boolean } = {}): Set<string> {
    const roots = this.#retainedRoots()
    for (const ref of this.observationContext?.refs ?? []) roots.add(ref.slice(11))
    for (const root of this.#immutableInputRoots) roots.add(root)
    for (const ref of Object.values(executionState)) roots.add(ref.slice(11))
    extractCasHashes(topics, roots)
    for (const snap of snapshots) {
      extractCasHashes(snap.topics, roots)
      for (const ref of Object.values(snap.executionState)) roots.add(ref.slice(11))
    }
    if (options.includeArchive !== false) {
      for (const hash of this.archiveRoots()) roots.add(hash)
    }
    return roots
  }

  /**
   * CAS roots of the committed state: current topics and execution state, immutable inputs,
   * and reducer resources needed by retained operations. This is everything an importer of
   * `exportMaterializedCache({ suffix: false })` needs (snapshot bundles ship its closure), so a
   * bundle's size tracks the state, never the retained rollback snapshots or history length.
   */
  exportRoots(): Set<string> {
    const roots = this.#retainedRoots()
    for (const ref of this.observationContext?.refs ?? []) roots.add(ref.slice(11))
    for (const root of this.#immutableInputRoots) roots.add(root)
    for (const ref of Object.values(this.#executionState)) roots.add(ref.slice(11))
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
      if (cp.snapshot !== null) {
        extractCasHashes(cp.snapshot.topics, roots)
        for (const ref of Object.values(cp.snapshot.executionState)) roots.add(ref.slice(11))
      }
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

  /** Durably store every archive page not yet stored. */
  async #commitArchive(cas: ContentAddressedStore): Promise<void> {
    const pages = this.#pageArchive()
    for (let i = 0; i < pages.length; i++) {
      const page = pages[i]!
      if (page.bytes === null) continue
      await cas.put(page.bytes, [], this.#cachePartition)
      if (this.#archivePages[i] === page) this.#archivePages[i] = { ...page, bytes: null }
    }
    this.#committedPages = pages.map(page => page.hash)
  }

  /**
   * Durably store every fold checkpoint not yet stored: one CAS node with the checkpoint's
   * bookkeeping and links to its complete execution state and topic values (one node per topic
   * content, shared across checkpoints; each links the CAS hashes its value names, so GC keeps
   * the state a checkpoint rewinds to).
   */
  async #commitCheckpoints(partition: CasPartition, cas: ContentAddressedStore): Promise<void> {
    for (const cp of this.#checkpoints) {
      if (cp.hash !== null || cp.unstorable === true || cp.snapshot === null) continue
      const snap = cp.snapshot
      try {
        const topics: Record<string, string> = {}
        for (const name of Object.keys(snap.topics).sort()) {
          const contentHash = snap.topicHashes.get(name) ?? topicHashOf(snap.topics[name]!)
          const memoKey = `${typeof snap.topics[name]}:${contentHash}`
          let node = this.#topicNodes.get(memoKey)
          if (node === undefined) {
            const refs = new Set<string>()
            extractCasHashes(snap.topics[name]!, refs)
            node = await cas.put(utf8(JSON.stringify(snap.topics[name])), [...refs].sort(), partition)
            this.#topicNodes.set(memoKey, node)
          }
          topics[name] = node
        }
        const sorted = (m: ReadonlyMap<string, string | number>): Record<string, string | number> => Object.fromEntries([...m].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
        const body = {
          tag: CHECKPOINT_TAG, logId: this.logIdHex, pos: cp.pos,
          last: [cp.last.authorTimestampMs.toString(), bytesToHex(cp.last.author), bytesToHex(cp.last.opId)],
          maxTs: cp.maxTs.toString(), executionState: snap.executionState, stateRoot: snap.stateRoot,
          historyDigests: sorted(snap.historyDigests), topics,
        }
        cp.hash = await cas.put(utf8(JSON.stringify(body)), [...new Set([...Object.values(snap.executionState).map(ref => ref.slice(11)), ...Object.values(topics)])].sort(), partition)
      } catch (error) {
        if (!(error instanceof Error) || error.message !== 'CAS_CHUNK_TOO_LARGE') throw error
        cp.unstorable = true
      }
    }
    this.#committedCheckpoints = this.#checkpoints.flatMap(cp => cp.hash === null ? [] : [cp.hash])
  }

  /** Decode a complete-state rewind base, leaving its persistent execution maps lazy. */
  async #loadCheckpoint(cp: FoldCheckpoint): Promise<KernelSnapshot | null> {
    if (cp.hash === null) return null
    try {
      const allowed = this.#cachePartition === 'public' ? 'public' : 'any'
      const node = await this.cas.get(cp.hash, allowed)
      if (node === null) return null
      const raw = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(node.bytes)) as {
        tag?: unknown; logId?: unknown; pos?: unknown; last?: unknown; maxTs?: unknown; stateRoot?: unknown
        historyDigests?: Record<string, string>; executionState?: ExecutionState; topics?: Record<string, string>
      }
      if (raw.tag !== CHECKPOINT_TAG || raw.logId !== this.logIdHex || raw.pos !== cp.pos || typeof raw.stateRoot !== 'string' ||
          raw.topics === null || typeof raw.topics !== 'object' || Array.isArray(raw.topics) || raw.executionState === undefined ||
          !Array.isArray(raw.last) || raw.last.length !== 3 || raw.last[0] !== cp.last.authorTimestampMs.toString() ||
          raw.last[1] !== bytesToHex(cp.last.author) || raw.last[2] !== bytesToHex(cp.last.opId) || raw.maxTs !== cp.maxTs.toString()) return null
      const topics: Record<string, JsonValue> = {}
      for (const [name, hash] of Object.entries(raw.topics)) {
        const topicNode = await this.cas.get(hash, allowed)
        if (topicNode === null) return null
        topics[name] = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(topicNode.bytes)) as JsonValue
      }
      const topicHashes = computeTopicHashes(topics)
      const stateRoot = stateRootFromHashes(this.genesis.privateLog, topics, topicHashes, raw.executionState)
      const historyDigests = new Map(Object.entries(raw.historyDigests ?? {}))
      if (stateRoot !== raw.stateRoot || !validDigestMap(Object.fromEntries(historyDigests))) return null
      if (!await this.#loadCacheBase({
        v: 5, logId: this.logIdHex, blindHostMode: this.blindHostMode, topics, executionState: raw.executionState, retainedRoots: [],
        stateRoot, historyDigests: Object.fromEntries(historyDigests), historyDigest: combineHistoryDigests(historyDigests),
        frontierOpIds: [], frontierMaxTimestampMs: cp.maxTs, orderOpIds: [], outcomes: [],
      })) return null
      const links = [...new Set([...Object.values(raw.executionState).map(ref => ref.slice(11)), ...Object.values(raw.topics)])].sort()
      if (node.links.length !== links.length || node.links.some((hash, i) => hash !== links[i])) return null
      perfCount('kernel.unfold.stored')
      return { topics, topicHashes, executionState: { ...raw.executionState }, historyDigests, stateRoot, orderLength: 0 }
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
   * Keep the first and the newest fold checkpoints, and thin the rest exponentially: checkpoint n (its archive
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
      if (i === 0 || i >= cps.length - DENSE_CHECKPOINTS) return true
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
   * Exported state is detached: caller mutation cannot alter the verified live kernel.
   */
  exportMaterializedCache(options: { readonly suffix?: boolean } = {}): KernelMaterializedCache {
    const orderOpIds = this.#order.map(item => metaOf(item).opIdHex)
    const includeSuffix = options.suffix !== false
    let maxTs = this.#frontierMaxTimestampMs
    if (!includeSuffix) for (const o of this.#outcomes) if (o.authorTimestampMs > maxTs) maxTs = o.authorTimestampMs
    const lastInput = !includeSuffix ? this.#order.at(-1) : undefined
    const last = lastInput === undefined ? this.#foldedLast : { ...operationOrderOf(lastInput), opId: lastInput.opId }
    return structuredClone<KernelMaterializedCache>({
      v: 5,
      ...(this.#interpretation === null ? {} : { interpretation: this.#interpretation }),
      logId: this.logIdHex,
      blindHostMode: this.blindHostMode,
      ...(this.observationContext?.refs.length ? { observationEvidence: this.observationContext.refs } : {}),
      ...(this.keyExposures.length ? {keyExposures:this.keyExposures} : {}),
      topics: this.#topics,
      executionState: this.executionState,
      retainedRoots: includeSuffix ? [...this.#retainedRoots()].sort() : [],
      historyDigest: this.historyDigest,
      historyDigests: this.historyDigests,
      stateRoot: this.#stateRoot,
      frontierOpIds: includeSuffix ? [...this.#frontierOpIds] : [...this.#frontierOpIds, ...orderOpIds],
      frontierMaxTimestampMs: maxTs,
      ...(usesChronologicalInterpretation(this.genesis) && last !== null ? { frontierLast: { authorTimestampMs: last.authorTimestampMs, author: bytesToHex(last.author), opId: bytesToHex(last.opId) } } : {}),
      orderOpIds: includeSuffix ? orderOpIds : [],
      outcomes: includeSuffix ? this.#outcomes : [],
      ...(includeSuffix && this.#archive.length > 0 ? { archive: this.#pageArchive().map(page => page.hash), archivedCount: this.#archive.length } : {}),
      ...(includeSuffix && this.#checkpoints.some(cp => cp.hash !== null) ? {
        checkpoints: this.#checkpoints.filter(cp => cp.hash !== null).map(cp => ({
          hash: cp.hash!, pos: cp.pos, maxTs: cp.maxTs,
          last: { authorTimestampMs: cp.last.authorTimestampMs, author: bytesToHex(cp.last.author), opId: bytesToHex(cp.last.opId) },
        })),
      } : {}),
    })
  }

  /** Validate complete state commitments; code, data and execution-map dependencies fault on access. */
  async #loadCacheBase(cache: KernelMaterializedCache): Promise<boolean> {
    if (!sameBoundedJsonEntries(cache.keyExposures ?? [], this.keyExposures as unknown as readonly JsonValue[])) return false
    if (!sameBoundedJsonEntries(cache.observationEvidence ?? [], this.observationContext?.refs ?? [])) return false
    if (cache.v !== 5 || cache.logId !== this.logIdHex || cache.blindHostMode !== this.blindHostMode ||
        !validRetainedRoots(cache.retainedRoots) ||
        !Array.isArray(cache.orderOpIds) || !Array.isArray(cache.frontierOpIds) || !Array.isArray(cache.outcomes) ||
        cache.orderOpIds.length !== cache.outcomes.length || cache.outcomes.some((outcome: unknown) =>
          outcome === null || typeof outcome !== 'object' || !('logId' in outcome) || typeof outcome.logId !== 'string' || !/^[0-9a-f]{64}$/u.test(outcome.logId)) ||
        cache.executionState === null ||
        typeof cache.executionState !== 'object' || Array.isArray(cache.executionState) ||
        Object.entries(cache.executionState).some(([partition, ref]) =>
          (partition !== 'public' && partition !== 'default' && !/^[0-9a-f]{64}$/u.test(partition)) ||
          (this.blindHostMode && partition !== 'public') || typeof ref !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(ref))) return false
    if (cache.interpretation !== undefined) {
      try {
        const descriptor = cache.interpretation
        if (descriptor.inputId !== interpretationInputId(descriptor.input) || descriptor.planId !== executionPlanId(descriptor.plan) ||
            descriptor.plan.interpretation !== descriptor.inputId || descriptor.input.logId !== this.logIdHex ||
            descriptor.plan.semanticBase !== this.initialStateRoot ||
            descriptor.input.definition !== this.#describeInterpretation([], [], {}).input.definition) return false
      } catch { return false }
    }
    if (!usesChronologicalInterpretation(this.genesis) && this.#fixedInterpretationInputs !== null) {
      const plan = await this.#fixedPlan()
      if (plan.requirements.length > 0) return false
      const descriptor = cache.interpretation
      const held = new Set<string>(cache.frontierOpIds as readonly string[])
      for (const id of cache.orderOpIds as readonly string[]) held.add(id)
      if (descriptor === undefined || interpretationCommitment('context', descriptor.plan.context) !==
          interpretationCommitment('context', plan.context) ||
          plan.commands.slice(0, held.size).some(id => !held.has(id)) || held.size > plan.commands.length) return false
      const expectedFacts = [...new Set(this.#fixedInterpretationInputs.map(input => metaOf(input).opIdHex))].sort()
      if (descriptor.input.facts.length !== expectedFacts.length ||
          descriptor.input.facts.some((id, index) => id !== expectedFacts[index])) return false
    }
    if (computeStateRoot(cache.topics, this.genesis.privateLog, cache.executionState) !== cache.stateRoot ||
        !validDigestMap(cache.historyDigests) || combineHistoryDigests(cache.historyDigests) !== cache.historyDigest) return false
    return true
  }

  /** A verified complete partition resumes from its state, without its origin's plaintext seed. */
  #restoreBranchAvailability(): void {
    const held = new Set([
      ...Object.keys(this.#executionState),
      ...Object.keys(this.#topics).filter(topic => !isControlTopic(topic)).map(topic => groupOfTopic(this.#topics, topic)),
    ])
    for (const group of held) this.#missingBranchGroups.delete(group)
  }

  /**
   * Check a serialized cache against independently replayed original operations. Cache hashes,
   * seals and history-admission signatures authenticate bytes, never computed state.
   * The recomputed state remains authoritative even when the candidate cache is incorrect.
   */
  restoreMaterializedCache(cache: KernelMaterializedCache, inputs: readonly KernelOperationInput[]): Promise<boolean> {
    return this.#exclusive(async () => {
      if (cache.logId !== this.logIdHex || cache.blindHostMode !== this.blindHostMode) return false
      const byId = new Map(inputs.map(input => [metaOf(input).opIdHex, input]))
      const ids = [...cache.frontierOpIds, ...cache.orderOpIds]
      if (ids.some(id => !byId.has(id))) return false
      // A cache is not allowed to hide an input the caller supplied, including late earlier ops.
      const replay = await this.#interpretNow(inputs)
      if (replay.pendingDependencies.length > 0 || replay.stuck !== undefined) return false
      const matched = this.#stateRoot === cache.stateRoot && this.historyDigest === cache.historyDigest
      if (matched) this.#cacheRestores++
      return matched
    })
  }

  /** A non-serializable receipt for this kernel's independently computed current frontier. */
  exportVerifiedFrontier(): VerifiedKernelFrontier {
    if (this.#pendingDependencies.size > 0 || this.#stuck !== null || this.#interpretationFailure !== null) throw new Error('VERIFIED_FRONTIER_INCOMPLETE')
    const token: VerifiedKernelFrontier = Object.freeze({ kind: 'chronolog-verified-kernel-frontier/v1' })
    verifiedKernelFrontiers.set(token, structuredClone(this.exportMaterializedCache({ suffix: false })))
    return token
  }

  /** Restore only a receipt minted by a kernel in this process, never caller-asserted state. */
  restoreVerifiedFrontier(token: VerifiedKernelFrontier): Promise<boolean> {
    return this.#exclusive(async () => {
      const cache = verifiedKernelFrontiers.get(token)
      return cache === undefined ? false : this.#restoreSnapshotFrontierNow(cache)
    })
  }

  async #restoreSnapshotFrontierNow(cache: KernelMaterializedCache): Promise<boolean> {
    if (!await this.#loadCacheBase(cache)) return false
    await this.#retainStateRoots(new Set([...this.gcRoots(), ...this.#stateRoots(cache.topics, cache.executionState, [])]))
    let maxTs = BigInt(cache.frontierMaxTimestampMs ?? 0n)
    for (const o of cache.outcomes) if (o.authorTimestampMs > maxTs) maxTs = o.authorTimestampMs
    this.#assertSupportedRuntime(reducersConfigOf(cache.topics.$reducers))
    this.#order = []
    this.#outcomes = []
    this.#executionState = { ...cache.executionState }
    this.#liveExecution = new Map()
    this.#basePublicExecutionRef = this.#executionState[PUBLIC_PARTITION] ?? ''
    this.#topics = this.blindHostMode && this.genesis.privateLog ? filterPublicTopics(structuredClone(cache.topics)) : structuredClone(cache.topics)
    this.#topicHashes = computeTopicHashes(this.#topics)
    this.#restoreBranchAvailability()
    this.#resetLogs()
    this.#historyDigests = new Map(Object.entries(cache.historyDigests))
    this.#stateRoot = cache.stateRoot
    this.#historicalReducerRoots.clear()
    extractReducerCasHashes(this.#topics, this.#historicalReducerRoots)
    this.#frontierOpIds = new Set([...cache.frontierOpIds, ...cache.orderOpIds])
    this.#frontierOrderLength = this.#frontierOpIds.size
    this.#frontierMaxTimestampMs = maxTs
    this.#adoptedMaxTimestampMs = maxTs
    this.#adoptedOrder = cache.frontierLast === undefined ? null : { authorTimestampMs: cache.frontierLast.authorTimestampMs, author: hexToBytes(cache.frontierLast.author), opId: hexToBytes(cache.frontierLast.opId) }
    if (cache.interpretation !== undefined) {
      this.#interpretation = structuredClone(cache.interpretation)
      this.#interpretationContext = this.#interpretation.plan.context
      this.#executingContext = this.#interpretationContext
      this.#interpretationContextId = interpretationCommitment('context', this.#interpretationContext)
      this.#lastInputIds = this.#interpretation.input.facts
    }
    this.#pendingDependencies.clear()
    this.#interpretationFailure = null
    this.#skippedOpIds.clear()
    this.#parked.clear()
    this.#snapshots.clear()
    this.#snapshots.set(0, this.#captureSnapshot(0))
    // The adopted frontier is fold checkpoint 0 (stored with the next durable commit), so a late
    // op after it rewinds here once later ops are folded or the suffix base is not restored. It is
    // committed with its exact chronological boundary, including author and operation ID.
    this.#archive = []
    this.#archiveGroups = []
    this.#archivePages = []
    this.#committedPages = []
    this.#foldedLast = this.#adoptedOrder
    this.#checkpoints = [{ pos: 0, maxTs, snapshot: this.#captureSnapshot(0), hash: null, last: this.#adoptedOrder ?? { authorTimestampMs: maxTs, author: ORDER_KEY_MAX, opId: ORDER_KEY_MAX } }]
    this.#committedCheckpoints = []
    this.#cacheRestores++
    await this.#retainStateRoots(this.gcRoots()).catch(() => undefined)
    return true
  }

  /**
   * Deterministically materialize an eligible operation set (arbitrary input order; sorted internally).
   * Rewinds only to the earliest snapshot before the first changed position (suffix replay).
   */
  async materialize(inputs: readonly KernelOperationInput[], options: KernelMaterializeOptions = {}): Promise<KernelMaterializeResult> {
    return this.#exclusive(() => perfTimeAsync('kernel.materialize', () => this.#interpretNow(inputs, options)))
  }

  /** Derive one immutable plan from an explicitly fixed, authenticated cut. */
  async #fixedPlan(): Promise<DerivedInterpretation> {
    if (this.#fixedInterpretationResult !== null) return this.#fixedInterpretationResult
    if (this.#fixedInterpretationInputs === null) throw new Error('INTERPRETATION_FIXED_INPUTS_REQUIRED')
    const result = await deriveInterpretation({ genesis: this.genesis, logId: this.logIdHex,
      sandbox: this.sandbox, cas: this.cas, publicOnly: this.blindHostMode, facts: this.blindHostMode && this.genesis.privateLog ? this.#fixedInterpretationInputs.filter(input => operationOrderOf(input).visibility === 'public') : this.#fixedInterpretationInputs,
      environment: this.#interpretationEnvironment,
      ...(this.#verificationMaxFuel === undefined ? {} : { verificationMaxFuel: this.#verificationMaxFuel }),
      ...(this.observationContext === undefined ? {} : { observations: this.observationContext }) })
    this.#fixedInterpretationResult = result
    return result
  }

  /** One production interpretation entry point for replay, cache verification, and candidates. */
  async #interpretNow(inputs: readonly KernelOperationInput[], options: KernelMaterializeOptions = {}): Promise<KernelMaterializeResult> {
    const chronological = canUseChronologicalIndex(this.genesis)
    if ((chronological || usesStandardSettlementOrder(this.genesis)) && !this.#stdInterpretationStored) {
      await this.cas.put(STD_INTERPRETATION_BYTES, [], 'public')
      this.#stdInterpretationStored = true
    }
    let selection: readonly string[] | undefined
    let requirements: readonly string[] = []
    let context: JsonValue = this.#interpretationEnvironment.views ?? {}
    const originalInputs = this.#fixedInterpretationInputs ?? inputs
    if (this.#orderKeyMode) {
      try {
        for (const input of inputs) {
          if (this.blindHostMode && this.genesis.privateLog && operationOrderOf(input).visibility !== 'public') continue
          const id = metaOf(input).opIdHex
          if (!this.#orderKeys.has(id)) {
            const key = await deriveOrderKey({
              genesis: this.genesis,
              logId: this.logIdHex,
              sandbox: this.sandbox,
              cas: this.cas,
              fact: input,
              ...(this.#verificationMaxFuel === undefined ? {} : { verificationMaxFuel: this.#verificationMaxFuel }),
            })
            this.#orderKeys.set(id, key)
          }
        }
      } catch (error) {
        this.#interpretationFailure = error instanceof Error ? error : new Error('INTERPRETATION_FAILED', { cause: error })
        if (!(error instanceof MissingDependencyError)) throw error
        this.#pendingDependencies = new Set([`${error.kind}/${error.hash}`])
        return { revision: this.revision(), outcomes: this.#outcomes,
          pendingDependencies: this.pendingDependencies, skippedOpIds: [] }
      }
    } else if (this.#appendOnlyMode) {
      try {
        const byId = new Map<string, KernelOperationInput>()
        for (const input of inputs) {
          if (this.blindHostMode && this.genesis.privateLog && operationOrderOf(input).visibility !== 'public') continue
          byId.set(metaOf(input).opIdHex, input)
        }
        const batches = options.settlementBatches
        if (batches !== undefined && batches.length > 0) {
          const fuel = interpretationBinding(this.genesis).fuel
          const standardFast = usesStandardSettlementOrder(this.genesis) && (fuel === undefined || fuel === 'inherit' || fuel.mode !== 'metered')
          for (const batch of batches) {
            if (batch.height <= this.#settledHeight) continue
            const fresh: KernelOperationInput[] = []
            for (const id of batch.opIds) {
              if (this.#settledSet.has(id)) continue
              const item = byId.get(id)
              if (item !== undefined) fresh.push(item)
            }
            const orderedIds = standardFast
              ? [...fresh].sort(compareInputOrder).map(item => metaOf(item).opIdHex)
              : await deriveAppendBatch({
                genesis: this.genesis,
                logId: this.logIdHex,
                sandbox: this.sandbox,
                cas: this.cas,
                height: batch.height,
                facts: fresh,
                ...(this.#verificationMaxFuel === undefined ? {} : { verificationMaxFuel: this.#verificationMaxFuel }),
              })
            for (const id of orderedIds) {
              if (!this.#settledSet.has(id)) {
                this.#settledSet.add(id)
                this.#settledOrder.push(id)
              }
            }
            this.#settledHeight = batch.height
          }
        }
        // Build ordered selection: committed append-only prefix first (never reordered),
        // followed by any unsettled local tail in deterministic chronological order.
        const settledPresent: string[] = []
        const inPrefix = new Set<string>()
        for (const id of this.#settledOrder) {
          if (byId.has(id)) { settledPresent.push(id); inPrefix.add(id) }
        }
        const tail: KernelOperationInput[] = []
        for (const [id, item] of byId) if (!inPrefix.has(id)) tail.push(item)
        tail.sort(compareInputOrder)
        selection = [...settledPresent, ...tail.map(item => metaOf(item).opIdHex)]
      } catch (error) {
        this.#interpretationFailure = error instanceof Error ? error : new Error('INTERPRETATION_FAILED', { cause: error })
        if (!(error instanceof MissingDependencyError)) throw error
        this.#pendingDependencies = new Set([`${error.kind}/${error.hash}`])
        return { revision: this.revision(), outcomes: this.#outcomes,
          pendingDependencies: this.pendingDependencies, skippedOpIds: [] }
      }
    } else if (!chronological) {
      // A conditional prefix may reuse only a plan derived from its complete original cut.
      // General replay must retain omitted facts too; a physical fold is not that knowledge.
      if (this.#frontierOrderLength > 0 && this.#fixedInterpretationInputs === null) {
        throw new Error('INTERPRETATION_COMPLETE_INPUTS_REQUIRED')
      }
      try {
        const derived = this.#fixedInterpretationInputs !== null ? await this.#fixedPlan()
          : await deriveInterpretation({ genesis: this.genesis, logId: this.logIdHex,
            sandbox: this.sandbox, cas: this.cas, publicOnly: this.blindHostMode, facts: this.blindHostMode && this.genesis.privateLog ? originalInputs.filter(input => operationOrderOf(input).visibility === 'public') : originalInputs,
            environment: this.#interpretationEnvironment,
            ...(this.#verificationMaxFuel === undefined ? {} : { verificationMaxFuel: this.#verificationMaxFuel }),
            ...(this.observationContext === undefined ? {} : { observations: this.observationContext }) })
        selection = derived.commands
        context = derived.context
        requirements = derived.requirements
        if (this.#fixedInterpretationInputs !== null) {
          const selected = new Set(selection)
          const held = this.#frontierOpIds
          const incoming = new Set(inputs.map(input => metaOf(input).opIdHex).filter(id => selected.has(id) && !held.has(id)))
          if (selection.slice(0, held.size).some(id => !held.has(id)) ||
              selection.slice(held.size, held.size + incoming.size).some(id => !incoming.has(id))) {
            throw new Error('INTERPRETATION_PREFIX_REQUIRED')
          }
        }
      } catch (error) {
        this.#interpretationFailure = error instanceof Error ? error : new Error('INTERPRETATION_FAILED', { cause: error })
        if (!(error instanceof MissingDependencyError)) throw error
        this.#pendingDependencies = new Set([`${error.kind}/${error.hash}`])
        return { revision: this.revision(), outcomes: this.#outcomes,
          pendingDependencies: this.pendingDependencies, skippedOpIds: [] }
      }
    }
    for (const input of originalInputs) this.#knownInputs.set(metaOf(input).opIdHex, input)
    for (const id of this.#frontierOpIds) {
      const held = options.folded?.(id)
      if (held !== undefined) this.#knownInputs.set(id, held)
    }
    if (selection !== undefined) for (const input of originalInputs) {
      for (const hash of replayHistoryResourceHashes([input.core])) this.#operationInputRoots.add(hash)
    }
    extractCasHashes(context, this.#operationInputRoots)
    this.#executingContext = context
    const result = await this.#materializeNow(inputs, options.folded, options.parkBeforeFrontier === true, selection, requirements)
    const finalContextId = context === this.#interpretationContext ? this.#interpretationContextId : interpretationCommitment('context', context)
    if (this.#interpretationContextId === finalContextId) this.#interpretationFailure = null
    return result
  }

  /**
   * Run one state-mutating pass at a time: a replay yields to the event loop between ops, so a
   * second pass must not interleave with it on the shared idempotency and outcome logs.
   */
  #exclusive<T>(work: () => Promise<T>): Promise<T> {
    const run = this.#mutating.then(async () => {
      if (this.#disposed) throw new Error('SANDBOX_DISPOSED')
      await this.#ensureLiveOwner()
      if (this.#disposed) throw new Error('SANDBOX_DISPOSED')
      return work()
    })
    this.#mutating = run.then(() => undefined, () => undefined)
    return run
  }

  async #materializeNow(inputs: readonly KernelOperationInput[], heldFolded?: (opId: string) => KernelOperationInput | undefined, park = false, selection?: readonly string[], requirements: readonly string[] = []): Promise<KernelMaterializeResult> {
    if (this.#disposed) throw new Error('SANDBOX_DISPOSED')
    // A pass that rewound into folded history failed mid-way: its live logs reach below the
    // frontier, so only a full replay by the caller is exact.
    if (this.#unfoldFailed) throw new Error('KERNEL_FRONTIER_REWIND')
    const contextId = this.#executingContext === this.#interpretationContext
      ? this.#interpretationContextId
      : interpretationCommitment('context', this.#executingContext)
    const contextChanged = contextId !== this.#interpretationContextId
    if (contextChanged && this.#frontierOrderLength > 0) throw new Error('KERNEL_FRONTIER_REWIND')
    // Filter for blindHostMode and logId, sort strictly by canonical comparator
    const entries: SortedInputEntry<KernelOperationInput>[] = []
    const seenIds = new Set<string>()
    const selected = selection === undefined ? null : new Map(selection.map((id, index) => [id, index]))
    let archivedHeld = 0
    this.#parked = new Set()
    const parkAtOrBefore = park && this.hasAdoptedFrontier ? this.#adoptedMaxTimestampMs : -1n
    for (const item of inputs) {
      const meta = metaOf(item)
      if (this.blindHostMode && this.genesis.privateLog && operationOrderOf(item).visibility !== 'public') continue
      const opIdHex = meta.opIdHex
      if (seenIds.has(opIdHex)) continue
      seenIds.add(opIdHex)
      if (this.#frontierOpIds.has(opIdHex)) {
        if (this.#outcomeLog.positionBefore(opIdHex, this.#archive.length) !== undefined) archivedHeld++
        continue
      }
      const partition = this.genesis.privateLog && operationOrderOf(item).visibility === 'encrypted'
        ? item.load === undefined ? item.core.encryptionContext!.group : item.group ?? DEFAULT_GROUP
        : PUBLIC_PARTITION
      const baseline = this.#snapshots.get(0) ?? this.#genesisSnapshot
      let covered = false
      if (baseline.executionState[PUBLIC_PARTITION] !== undefined || baseline.executionState[partition] !== undefined) {
        try {
          const baseView = executionView(baseline.executionState, partition, this.genesis.privateLog)
          covered = await hydrateExecutionRead(this.cas, () => executionCovered(this.cas, baseView, opIdHex))
        } catch (error) {
          if (!(error instanceof ExecutionMissingDependencyError)) throw error
          this.#pendingDependencies = new Set([`cas/${error.hash}`])
          this.#skippedOpIds = new Set([opIdHex])
          return { revision: this.revision('local'), outcomes: this.#outcomes, replayedFrom: this.#outcomes.length, pendingDependencies: this.pendingDependencies, skippedOpIds: this.#skippedList() }
        }
      }
      if (covered) continue
      if (operationOrderOf(item).authorTimestampMs <= parkAtOrBefore) { this.#parked.add(opIdHex); continue }
      if (this.#orderKeyMode && this.#orderKeys.get(opIdHex) === null) continue
      if (selected === null || selected.has(opIdHex)) entries.push({ id: opIdHex, item })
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
    let eligible = selected === null ? this.#sortedInputs.update(entries)
      : [...entries].sort((a, b) => selected.get(a.id)! - selected.get(b.id)!).map(entry => entry.item)
    const retainedFacts = heldFolded === undefined
      ? [...this.#frontierOpIds].filter(id => seenIds.has(id) || this.#outcomeLog.positionBefore(id, this.#archive.length) === undefined)
      : [...this.#frontierOpIds]
    const facts = [...new Set([...retainedFacts, ...seenIds, ...(this.#fixedInterpretationInputs ?? []).map(input => metaOf(input).opIdHex)])]
    const commands = [...this.#frontierOpIds, ...eligible.map(entry => metaOf(entry).opIdHex)]
    // Find first divergence point from current materialized prefix
    let diff = 0
    while (diff < this.#order.length && diff < eligible.length) {
      const prev = this.#order[diff]!, next = eligible[diff]!
      if (prev !== next && metaOf(prev).opIdHex !== metaOf(next).opIdHex) break
      diff++
    }
    if (contextChanged) {
      diff = 0
      for (const index of [...this.#snapshots.keys()]) if (index !== 0) this.#snapshots.delete(index)
    }
    // Fold the settled prefix of a long suffix (unchanged by this pass: k <= diff; also
    // on an otherwise idle pass, so a full replay's long suffix folds on the next materialize) into the frontier.
    let folded = 0
    if (selected === null && missingAt === null && !this.#logsDirty && this.#foldHigh > 0 && this.#order.length > this.#foldHigh) {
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
    if (!contextChanged && missingAt === null && diff === eligible.length && this.#order.length === eligible.length && this.#pendingDependencies.size === 0) {
      if (this.#interpretation === null || this.#lastInputIds.length !== facts.length || !this.#lastInputIds.every((id, i) => id === facts[i])) {
        this.#interpretation = this.#describeInterpretation(facts, commands, this.#executingContext)
      }
      this.#lastInputIds = facts
      this.#pendingDependencies = new Set(requirements.map(id => `history/${id}`))
      return {
        revision: this.revision('local'),
        outcomes: this.#outcomes,
        replayedFrom: this.#outcomes.length,
        ...(folded > 0 ? { folded } : {}),
        pendingDependencies: this.pendingDependencies,
        skippedOpIds: this.#skippedList(),
      }
    }
    // Validate the complete cut before execution; reuse this immutable description when
    // execution reaches exactly the selected sequence, including ordinary rejections.
    const nextInterpretation = this.#describeInterpretation(facts, commands, this.#executingContext)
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
    if (selected === null && this.#frontierOrderLength > 0 && (missingAt !== null || diff < eligible.length)) {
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
          const entry = eligible[i]!
          const before = this.#adoptedOrder === null
            ? operationOrderOf(entry).authorTimestampMs <= this.#adoptedMaxTimestampMs
            : compareOperationOrder({ ...operationOrderOf(entry), opId: entry.opId }, this.#adoptedOrder) <= 0
          if (before) throw new Error('KERNEL_FRONTIER_REWIND')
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
    // working topic record is a shallow copy.
    this.#outcomeLog.truncate((unfold?.cp.pos ?? this.#archive.length) + snapIndex)
    this.#logsDirty = true
    const clonedLive = new Map<string, LiveExecutionPartition>()
    if (unfold === null && snapIndex === this.#order.length) {
      for (const [id, part] of this.#liveExecution) clonedLive.set(id, part.clone())
    }
    const work: KernelMutableState = {
      topics: { ...snap.topics },
      topicHashes: new Map(snap.topicHashes),
      executionState: { ...snap.executionState },
      liveExecution: clonedLive,
      outcomes: this.#outcomeLog,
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
    const nextPendingDeps = new Set(requirements.map(id => `history/${id}`))
    const nextSkippedOps = new Set<string>()
    let stuck: KernelStuckOp | null = null
    let stuckIndex = this.#stuckIndex

    const batch = this.cas.beginBatch()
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
        let step = await this.#applyOne(work, entry, opIdHex, authorHex)
        // State paths, like reducer modules, may exist on disk but have left the synchronous LRU.
        // Retrying the candidate after a local fault preserves atomicity and only suspends for
        // dependencies actually absent from the permitted CAS partition.
        const faulted = new Set<string>()
        while (step.kind === 'missing' && step.dependency.startsWith('cas/')) {
          if (faulted.has(step.dependency)) break
          faulted.add(step.dependency)
          const partition = !this.genesis.privateLog || operationOrderOf(entry).visibility === 'public' ? 'public' : 'any'
          if (!await this.cas.ensureLoaded(step.dependency.slice(4), partition)) break
          step = await this.#applyOne(work, entry, opIdHex, authorHex)
        }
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
          await this.#syncExecutionState(work)
          nextSnapshots.set(nextOrder.length, this.#captureSnapshotFrom(work, nextOrder.length))
        }
      }
      await this.#syncExecutionState(work)
      // Always capture a rolling tip snapshot so the next monotonic append replays strictly 1 op (never 2..16).
      if (nextOrder.length > 0 && !nextSnapshots.has(nextOrder.length)) {
        // Evict the previous non-interval tip snapshot so memory stays bounded.
        for (const idx of [...nextSnapshots.keys()]) {
          if (idx > 0 && idx % this.#snapshotInterval !== 0) nextSnapshots.delete(idx)
        }
        nextSnapshots.set(nextOrder.length, this.#captureSnapshotFrom(work, nextOrder.length))
      }
      this.#thinSnapshots(nextSnapshots, nextOrder.length, unfold?.cp.pos ?? this.#archive.length)
      const unfolding = new Set(unfold?.moved.map(outcome => outcome.opId) ?? [])
      const committedCommands = [
        ...[...this.#frontierOpIds].filter(id => !unfolding.has(id)),
        ...nextOrder.map(entry => metaOf(entry).opIdHex),
      ]
      // A partial replay or a rewind can change the executed prefix. Prepare its exact
      // descriptor before durability or publication; ordinary appends need no second hash.
      const committedInterpretation = commands.length === committedCommands.length &&
        commands.every((id, index) => id === committedCommands[index])
        ? nextInterpretation : this.#describeInterpretation(facts, committedCommands, this.#executingContext)
      await this.cas.flushBatch(batch, {
        ...(this.#liveOwner === null ? {} : { retention: {
          owner: this.#liveOwner,
          // Captures remain possible while flush awaits storage. Retain both committed states
          // until the fields below switch synchronously, then trim with pending captures intact.
          roots: [...new Set([...this.gcRoots(), ...this.#stateRoots(work.topics, work.executionState, nextSnapshots.values())])],
        } }),
      })
      // Atomically commit all derived state once replay and CAS flush succeed so concurrent
      // readers never observe a rewound or partially materialized kernel.
      if (unfold !== null) this.#commitUnfold(unfold)
      this.#topics = work.topics
      this.#topicHashes = work.topicHashes
      this.#executionState = work.executionState
      this.#liveExecution = work.liveExecution
      this.#historyDigests = work.historyDigests
      this.#stateRoot = work.stateRoot
      this.#interpretation = committedInterpretation
      this.#interpretationContext = this.#executingContext
      this.#interpretationContextId = contextId
      this.#lastInputIds = facts
      this.#order = nextOrder
      this.#outcomes = nextOutcomes
      this.#logsDirty = false
      this.#pendingDependencies = nextPendingDeps
      this.#skippedOpIds = nextSkippedOps
      this.#snapshots = nextSnapshots
      this.#stuck = stuck
      this.#stuckIndex = stuck === null ? -1 : stuckIndex
      this.#stuckRetry = false
      await this.#retainStateRoots(this.gcRoots()).catch(() => undefined)
    } catch (err) {
      this.cas.rollbackBatch(batch)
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
      skippedOpIds: this.#skippedList(),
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
   * Plan a rewind to fold checkpoint `cp`: its complete state, archived outcomes after it and eligible
   * order with their ops back in it. Nothing is committed until the replay succeeds.
   */
  async #prepareUnfold(cp: FoldCheckpoint, inputs: readonly KernelOperationInput[], entries: readonly SortedInputEntry<KernelOperationInput>[], folded?: (opId: string) => KernelOperationInput | undefined): Promise<Unfold | null> {
    const snapshot = cp.snapshot ?? await this.#loadCheckpoint(cp)
    if (snapshot === null) return null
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
        if (item === undefined || metaOf(item).opIdHex !== id) return null
        back.push({ id, item })
      }
    }
    this.#sortedInputs.reset()
    perfCount('kernel.unfold')
    return { cp, snapshot, moved, eligible: this.#sortedInputs.update([...back, ...entries]) }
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
    if (entry.load !== undefined) {
      try { await entry.load() } catch { return { kind: 'missing', dependency: `op/${opIdHex}` } }
    }
    const outcomeMark = work.outcomes.length
    const candidate: KernelMutableState = { ...work, topicHashes: new Map(work.topicHashes), historyDigests: new Map(work.historyDigests) }
    const delta: OperationExecutionDelta = {
      consumeHandle: false,
      opEffects: new Map(),
      handleEffects: new Map(),
      topics: new Set(entry.core.updates.map(update => update.topic)),
      revisions: [],
    }
    let mutatedPart: LiveExecutionPartition | null = null
    let execMark: ReturnType<LiveExecutionPartition['mark']> | null = null
    try {
      const step = await this.#applyOneInner(candidate, entry, opIdHex, authorHex, delta)
      if (step.kind !== 'done') { work.outcomes.truncate(outcomeMark); return step }
      const core = entry.core
      const partition = this.genesis.privateLog && core.visibility === 'encrypted' ? core.encryptionContext!.group : PUBLIC_PARTITION
      const part = this.#livePartition(candidate.liveExecution, candidate.executionState, partition)
      mutatedPart = part
      execMark = part.mark()
      const order = { generation: this.genesis.branch?.origins.length ?? 0, opId: opIdHex, author: authorHex, authorTimestampMs: core.authorTimestampMs.toString() }
      const ownHandle = coreExecutionHandle(core)
      const receipt: ExecutionReceipt = {
        outcome: step.outcome.outcome, code: step.outcome.rejectionCode, stamp: order,
        topics: [...delta.topics].sort(), logId: bytesToHex(core.logId), operationId: core.operationId, requestKey: ownHandle,
      }
      const ownOpEffect = delta.opEffects.get(opIdHex)
      part.setOp(opIdHex, { receipt, ...(ownOpEffect === undefined ? {} : { effect: ownOpEffect }) })
      for (const [id, effect] of delta.opEffects) {
        if (id === opIdHex) continue
        const prior = part.opEntrySync(id)
        part.setOp(id, { ...(prior?.receipt === undefined ? {} : { receipt: prior.receipt }), effect })
      }
      if (delta.consumeHandle) {
        const prior = part.handleEntrySync(ownHandle)
        const effect = delta.handleEffects.get(ownHandle) ?? prior?.effect
        part.setHandle(ownHandle, { opId: opIdHex, payload: coreExecutionIntent(core), ...(effect === undefined ? {} : { effect }) })
      }
      for (const [handle, effect] of delta.handleEffects) {
        if (delta.consumeHandle && handle === ownHandle) continue
        const prior = part.handleEntrySync(handle)
        part.setHandle(handle, prior?.opId === undefined ? { effect } : { ...prior, effect })
      }
      for (const topic of delta.revisions) part.setTopicHead(topic, opIdHex)
      if (step.outcome.outcome === 'accepted' && step.outcome.retryOf === undefined) {
        part.setAuthorHead(authorHex, order)
        if (this.genesis.privateLog && core.visibility === 'encrypted') {
          const epochKey = executionEpochKey(bytesToHex(core.logId), partition, core.encryptionContext!.epoch)
          part.setEpochCount(epochKey, part.epochCount(epochKey) + 1)
        }
      }
      Object.assign(work, candidate)
      if (this.#onKernelTrace !== undefined) {
        try {
          const topicsList = core.updates.map(u => u.topic)
          const paranoid = isParanoidAdmissionMode(candidate.topics.$admission)
          const frozenTopics = computeFrozenTopicsPure(candidate.topics)
          this.#onKernelTrace({
            action: step.outcome.outcome === 'rejected'
              ? (step.outcome.rejectionCode === 'verification_refuted' ? 'refutation-frozen' : 'apply-rejected')
              : (topicsList.includes('$seals') ? 'seal-updated' : 'apply-accepted'),
            opId: opIdHex,
            visibility: core.visibility,
            topics: topicsList,
            ...(step.outcome.rejectionCode === undefined || step.outcome.rejectionCode === null ? {} : { code: step.outcome.rejectionCode }),
            paranoid,
            frozenTopics,
          })
        } catch {
          // Diagnostic trace observers must never interrupt or roll back consensus replay.
        }
      }
      return step
    } catch (err) {
      if (mutatedPart !== null && execMark !== null) mutatedPart.rewind(execMark)
      work.outcomes.truncate(outcomeMark)
      if (err instanceof ExecutionMissingDependencyError) return { kind: 'missing', dependency: `cas/${err.hash}` }
      if (err instanceof MissingDependencyError) return { kind: 'missing', dependency: `${err.kind}/${err.hash}` }
      if (err instanceof KernelStuckError) return { kind: 'stuck', stuck: { opId: err.opId, topic: err.topic, method: err.method, authorTimestampMs: err.authorTimestampMs } }
      throw err
    }
  }

  async #applyOneInner(
    work: KernelMutableState,
    entry: KernelOperationInput,
    opIdHex: string,
    authorHex: string,
    delta: OperationExecutionDelta,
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
          logId: bytesToHex(core.logId),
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

    // Scoped idempotency (signed log, application owner, privacy scope, author, command ID). Every outcome other than this duplicate
    // rejection consumes the key, so the consumed set is a pure function of the ordered history.
    const sourceLogId = bytesToHex(core.logId)
    const stateView = this.#executionViewOf(work.liveExecution, work.executionState, partition)
    const previousRequest = executionHandleEntry(this.cas, stateView, coreExecutionHandle(core))
    if (previousRequest?.opId !== undefined) {
      if (classifyRequestAttempt(previousRequest, coreExecutionIntent(core)) === 'conflict') return reject('operation_conflict')
      const previous = executionReceipt(this.cas, stateView, previousRequest.opId)
      if (previous === null) throw new Error('EXECUTION_REQUEST_RECEIPT_MISSING')
      work.outcomes.add(opIdHex, { outcome: previous.outcome, visibility: core.visibility, group })
      advance(previous.outcome, previous.code, [])
      return { kind: 'done', outcome: { opId: opIdHex, logId: sourceLogId, author: authorHex,
        operationId: core.operationId, authorTimestampMs: core.authorTimestampMs, visibility: core.visibility,
        outcome: previous.outcome, rejectionCode: previous.code, retryOf: previousRequest.opId, events: [] } }
    }
    delta.consumeHandle = true

    // Quarantined by an administrator (an earlier `$reducers` or `chronolog.reducers.<group>` op): never evaluated.
    let quarantine: ReadonlySet<string> | null = null
    try { quarantine = quarantinedOf(effectiveReducersConfigOf(work.topics, group, privateLog)) } catch { /* evaluation reports it */ }
    if (quarantine?.has(opIdHex) === true) return reject(QUARANTINED_CODE)

    if (privateLog) {
      // Host passes are inert on private logs: a (blind) host must never be able to mint itself a
      // capability, so no op carrying an attestation reaches a reducer here.
      if (core.attestation !== undefined) return reject('attestation_private_log')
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
    if (!privateLog) {
      const topicScopes = this.#topicSettlementScopes(work.topics)
      if (topicScopes.size > 0 && core.updates.length > 1) {
        let settledScope: ReadonlySet<string> | null = null
        for (const u of core.updates) {
          const scope = topicScopes.get(u.topic) ?? null
          if (scope !== null) {
            if (settledScope !== null && settledScope !== scope) return reject('settlement:cross_scope_write', `Operation mixes disjoint settled topic scopes`)
            settledScope = scope
          }
        }
        if (settledScope !== null && core.updates.some(u => !settledScope.has(u.topic))) {
          return reject('settlement:cross_scope_write', `Operation targeting a settled topic scope cannot write outside that scope`)
        }
      }
    }
    if (core.updates.length > this.genesis.limits.maxUpdatesPerOp) return reject('limit:max_updates_per_op')

    // Per-group `policy.maxOpsPerEpoch`: accepted encrypted ops per signed (log, group, epoch), counted
    // in canonical order. Every replica holding the group key sees the same ops, so the cut is identical.
    if (group !== null) {
      const floor = keyGroupOf(work.topics, group)?.minimumWriteEpoch
      if (typeof floor === 'number' && core.encryptionContext!.epoch < floor) return reject('group_rotation_pending')
      const budget = maxOpsPerEpochOf(work.topics, group)
      const epochKey = executionEpochKey(sourceLogId, group, core.encryptionContext!.epoch)
      if (budget !== null) {
        const current = work.liveExecution.has(partition) || work.executionState[partition] !== undefined
          ? this.#livePartition(work.liveExecution, work.executionState, partition).epochCount(epochKey)
          : 0
        if (current >= budget) {
          return reject('epoch_op_budget_exhausted', `Epoch ${String(core.encryptionContext!.epoch)} of its key group reached policy.maxOpsPerEpoch (${String(budget)})`)
        }
      }
    }

    let opTopicScope: ReadonlySet<string> | null = null
    if (!privateLog) {
      const topicScopes = this.#topicSettlementScopes(work.topics)
      if (topicScopes.size > 0) {
        for (const u of core.updates) {
          const scope = topicScopes.get(u.topic)
          if (scope !== undefined) { opTopicScope = scope; break }
        }
      }
    }
    const view = this.#opView(work, core.visibility, group, opTopicScope)
    const op: OpContext = {
      core,
      authoredRequest: Object.freeze({
        identity: Object.freeze(operationRequestIdentity(core)),
        key: coreExecutionHandle(core),
        intent: coreExecutionIntent(core),
      }),
      opIdHex,
      authorHex,
      view,
      casPartition: !privateLog || core.visibility === 'public' ? 'public' : 'private',
    }

    try { verifyImportedOperation(core) } catch { return reject('branch:invalid_provenance') }
    const ownEffects = this.#effectUpdates(core, opIdHex)
    if (this.#hasExistingEffect(stateView, ownEffects)) return reject('branch:already_imported')

    if (core.assumptions !== undefined && core.assumptions.checks.length > 0) {
      const failure = await this.#checkAssumptions(work, op)
      if (failure !== null) {
        const foreign = failure.code === 'partition:public_op_private_assumption' || failure.code === 'group:foreign_assumption'
        if (core.assumptions.onFailed === 'record_conflict' && !foreign) {
          const evaluated = await this.#evaluate(work, op, failure)
          if (evaluated.kind === 'commit') {
            this.#commitTopics(work, evaluated)
            // Recording a business conflict is a successful alternative command outcome.
            // Application rejection never commits attempted state or new effect intentions.
            delta.revisions = [...evaluated.hashes.keys()]
            delta.topics = new Set(delta.revisions)
            this.#mergeEffects(delta, this.#effectUpdates(core, opIdHex, delta.revisions))
            work.outcomes.add(opIdHex, { outcome: 'accepted', visibility: core.visibility, group })
            advance('accepted', null, evaluated.events)
            return { kind: 'done', outcome: { opId: opIdHex, logId: sourceLogId, author: authorHex,
              operationId: core.operationId, authorTimestampMs: core.authorTimestampMs, visibility: core.visibility,
              outcome: 'accepted', rejectionCode: null, conflictRecorded: true, events: evaluated.events } }
          }
        }
        return reject(failure.code, failure.detail)
      }
    }

    const evaluated = core.historyInclusion === undefined
      ? await this.#evaluatePublicShared(work, op)
      : await this.#evaluateHistoryInclusion(work, op, group, delta)
    if (evaluated.kind === 'rejected') return reject(evaluated.code, evaluated.detail)
    this.#commitTopics(work, evaluated)
    this.#mergeEffects(delta, core.historyInclusion === undefined ? ownEffects : this.#effectUpdates(core, opIdHex, [...delta.topics]))
    if (evaluated.importEffects !== undefined) this.#mergeEffects(delta, evaluated.importEffects)
    delta.revisions = core.historyInclusion === undefined ? core.updates.map(update => update.topic) : [...evaluated.hashes.keys()]
    for (const topic of delta.revisions) delta.topics.add(topic)
    work.outcomes.add(opIdHex, { outcome: 'accepted', visibility: core.visibility, group })
    advance('accepted', null, evaluated.events)
    return {
      kind: 'done',
      outcome: {
        opId: opIdHex,
        logId: bytesToHex(core.logId),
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
  #effectUpdates(core: OperationCore, opId: string, topics?: readonly string[]): EffectUpdates {
    const entries: ImportedOperation[] = [{ core, opId: hexToBytes(opId) }]
    const original = verifyImportedOperation(core)
    if (original !== null) entries.push(original)
    const ops = new Map<string, ExecutionEffect>()
    const handles = new Map<string, ExecutionEffect>()
    for (const entry of entries) {
      const effect: ExecutionEffect = {
        kind: entry.core.historyInclusion === undefined ? 'operation' : 'history',
        topics: [...new Set(topics ?? entry.core.updates.map(update => update.topic))].sort(),
      }
      ops.set(bytesToHex(entry.opId), effect)
      handles.set(coreExecutionHandle(entry.core), effect)
    }
    return { ops, handles }
  }

  #hasExistingEffect(view: ExecutionStateView, updates: EffectUpdates, pending?: EffectUpdates): boolean {
    for (const id of updates.ops.keys()) {
      if (pending?.ops.has(id) === true || executionOpEffect(this.cas, view, id) !== null) return true
    }
    for (const handle of updates.handles.keys()) {
      if (pending?.handles.has(handle) === true || executionHandleEffect(this.cas, view, handle) !== null) return true
    }
    return false
  }

  #mergeEffects(target: OperationExecutionDelta, updates: EffectUpdates): void {
    for (const [id, effect] of updates.ops) target.opEffects.set(id, effect)
    for (const [handle, effect] of updates.handles) target.handleEffects.set(handle, effect)
  }

  /** A history is one candidate: permission is fixed before it, data/reducer/seal rules evolve within it. */
  async #evaluateHistoryInclusion(work: KernelMutableState, op: OpContext, group: string | null, delta: OperationExecutionDelta): Promise<EvaluateResult> {
    const denied = await this.#authorize(work, op)
    if (denied !== null) return denied
    let resolved: Awaited<ReturnType<typeof resolveHistoryInclusion>>
    try {
      resolved = await resolveHistoryInclusion(this.cas, op.core.historyInclusion!, op.casPartition === 'public' ? 'public' : 'any')
    } catch (error) {
      if (error instanceof MissingDependencyError) throw error
      if (error instanceof HistoryInclusionError) return { kind: 'rejected', code: error.code }
      if (error instanceof ProtocolError || error instanceof CanonicalError || (error instanceof Error && /^(?:REPLAY_|EXECUTION_)/u.test(error.message))) return { kind: 'rejected', code: 'history:invalid' }
      throw error
    }
    const config = reducersConfigOf(work.topics.$reducers)
    const capabilityView: NonNullable<ReducerInvocationInput['capabilityView']> = {
      imports: config.imports, builtins: config.runtime.builtins, topicBindings: config.topics,
      topics: this.genesis.privateLog ? filterPublicTopics(work.topics) : work.topics,
      executionState: this.#executionViewOf(work.liveExecution, work.executionState, PUBLIC_PARTITION),
      publicOnly: this.genesis.privateLog,
    }
    const pendingEffects: EffectUpdates = { ops: new Map(), handles: new Map() }
    const steps: OpContext[] = []
    const footprint = (node: ResolvedHistoryNode): readonly string[] => node.children === undefined
      ? node.entry.core.updates.map(update => update.topic)
      : node.children.flatMap(child => footprint(child))
    for (const leaf of resolved.leaves) for (const update of leaf.core.updates) delta.topics.add(update.topic)
    const wrapper = (source: ReplayHistoryEntry): OpContext => ({
      ...op, source: { core: source.core, opId: source.opId }, capabilityView, preAuthorized: true,
      // This is an execution view of the outer signature, never a signed operation or a new fact.
      core: { ...op.core, updates: source.core.updates },
    })
    const visit = async (node: ResolvedHistoryNode): Promise<Extract<EvaluateResult, { kind: 'rejected' }> | null> => {
      const source = node.entry
      for (const update of source.core.updates) delta.topics.add(update.topic)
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
      const effects = this.#effectUpdates(source.core, sourceId, footprint(node))
      if (this.#hasExistingEffect(op.view.executionState, effects, pendingEffects)) return null
      const execution = wrapper(source)
      const refusal = await this.#authorize(work, execution)
      if (refusal !== null) return refusal
      for (const [id, effect] of effects.ops) pendingEffects.ops.set(id, effect)
      for (const [handle, effect] of effects.handles) pendingEffects.handles.set(handle, effect)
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
    return { kind: 'commit', topics: candidate.topics, hashes, events, importEffects: pendingEffects }
  }

  /**
   * `#evaluate` for an op without assumptions, through the replica's shared public-evaluation store
   * when the op is public on a private log. The key commits to everything such an op can observe:
   * the op, the `$*` topic hashes and the public history/execution prefix,
   * plus the builtins and policy context the evaluation runs with.
   */
  async #evaluatePublicShared(work: KernelMutableState, op: OpContext): Promise<EvaluateResult> {
    const store = this.#publicEvaluations
    if (store === undefined || !this.genesis.privateLog || op.core.visibility !== 'public') return this.#evaluate(work, op, null)
    const controlHashes: string[] = []
    for (const [name, hash] of work.topicHashes) if (isControlTopic(name)) controlHashes.push(`${name}=${hash}`)
    controlHashes.sort()
    const sqliteKey = op.core.updates.some(u => u.topic === '$reducers') || controlMayUseSqlite(work.topics.$reducers) ? this.sandbox.sqliteBuiltinId ?? '' : ''
    const key = [this.logIdHex, op.opIdHex, this.#basePublicExecutionRef, work.historyDigests.get(PUBLIC_PARTITION) ?? ZERO_HASH, sqliteKey, this.#policyContextDigest, interpretationCommitment('context', this.#executingContext), ...controlHashes].join('\0')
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

  /** Install an evaluated candidate's topic states (and pin any new `$reducers` / `chronolog.reducers.*` module hashes). */
  #commitTopics(work: KernelMutableState, candidate: CommitCandidate): void {
    if (candidate.topics.$reducers !== work.topics.$reducers && candidate.topics.$reducers !== undefined) {
      extractCasHashes(candidate.topics.$reducers, this.#historicalReducerRoots)
    }
    for (const [name, value] of Object.entries(candidate.topics)) {
      if (name.startsWith(PRIVATE_REDUCERS_PREFIX) && value !== work.topics[name] && value !== undefined) {
        extractCasHashes(value, this.#historicalReducerRoots)
      }
    }
    work.topics = candidate.topics
    for (const [name, hash] of candidate.hashes) work.topicHashes.set(name, hash)
    work.stateRoot = stateRootFromHashes(this.genesis.privateLog, work.topics, work.topicHashes, work.executionState)
  }

  /**
   * What an operation's evaluation may observe. Public ops on private logs see `$*` only; encrypted
   * ops see `$*` plus the topics, outcomes and last-op ids of their own key group's partition, so a
   * replica's result never depends on which other groups it can decrypt. Non-private logs see everything.
   */
  #opView(work: KernelMutableState, visibility: OperationVisibility, group: string | null, topicScope: ReadonlySet<string> | null = null): OpView {
    const executionState = this.#executionViewOf(work.liveExecution, work.executionState, group ?? PUBLIC_PARTITION)
    if (!this.genesis.privateLog) {
      if (topicScope === null) return { visible: () => true, filter: topics => topics, executionState, publicOnly: false }
      const visible = (topic: string): boolean => isControlTopic(topic) || topicScope.has(topic)
      return {
        visible,
        filter: topics => Object.fromEntries(Object.entries(topics).filter(([topic]) => visible(topic))),
        executionState,
        publicOnly: false,
      }
    }
    if (visibility === 'public' || group === null) return { visible: isControlTopic, filter: filterPublicTopics, executionState, publicOnly: true }
    const topicsAtStart = work.topics
    const visible = (topic: string): boolean => isControlTopic(topic) || groupOfTopic(topicsAtStart, topic) === group
    const allVisible = Object.keys(topicsAtStart).every(visible)
    return {
      visible,
      filter: allVisible ? topics => topics : topics => Object.fromEntries(Object.entries(topics).filter(([topic]) => visible(topic))),
      executionState,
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
      readonly conflict?: AssumptionFailure
      readonly updateIndex?: number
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
    const attestation = core.attestation === undefined ? {} : { attestation: core.attestation }
    try {
      return await this.sandbox.invoke({
      interpretationContext: this.#partitionedInterpretation ? scopedInterpretationContext(this.#executingContext, call.casPartition === 'public' ? 'public' : core.encryptionContext!.group) : this.#executingContext,
      publicInterpretationContext: this.#partitionedInterpretation ? scopedInterpretationContext(this.#executingContext, 'public') : undefined,
      effectIdentity: invocationEffectIdentity(core, op.source?.core),
      executionEnvironment: this.genesis.executionEnvironment,
      observationValues: this.observationContext?.values,
      keyExposureValues: this.#keyExposureValues,
      logId: this.logIdHex,
      imports: config.imports,
      builtins: config.runtime.builtins,
      topicBindings: config.topics,
      moduleSpecifier: binding.module,
      ...(binding.closedImports === true ? { closedImports: true } : {}),
      exportName: binding.export ?? 'default',
      method: call.method,
      state: call.state,
      payload: call.payload,
      tx: {
        opId: op.opIdHex,
        logId: bytesToHex(core.logId),
        request: op.authoredRequest.identity,
        requestKey: op.authoredRequest.key,
        intent: op.authoredRequest.intent,
        ...provenance,
        ...history,
        ...attestation,
        author: op.authorHex,
        authorTimestampMs: Number(core.authorTimestampMs),
        operationId: core.operationId,
        visibility: core.visibility,
        updates: core.updates,
        ...(call.updateIndex === undefined ? {} : { updateIndex: call.updateIndex }),
      },
      ...(op.capabilityView === undefined ? {} : { capabilityView: op.capabilityView }),
      ...(call.conflict === undefined ? {} : { conflict: call.conflict }),
      executionState: op.view.executionState,
      publicOnly: this.genesis.privateLog && (op.view.publicOnly || call.casPartition === 'public'),
      txVisibility: core.visibility,
      topics: call.topics,
      ...(binding.config === undefined ? {} : { config: binding.config }),
      cas: this.cas,
      casPartition: call.casPartition,
      onCasRead: hash => { this.#operationInputRoots.add(hash) },
      readOnly: call.readOnly,
      maxMemoryBytes: this.genesis.limits.maxMemoryBytes,
      ...this.#fuelOf(config, binding, call.topic),
    })
    } catch (err) {
      if (err instanceof ReducerStuckError) throw new KernelStuckError(op.opIdHex, call.topic, call.method, core.authorTimestampMs)
      throw err
    }
  }

  /**
   * True when `$admission` is bound to the exact standard `chronolog/admission` module and `op` is
   * a local operation of this log (its signed logId is this log's, no imported original): the
   * module's `authorizeLogTarget` then returns `{ ok: true }` before reading state or policy
   * (`std/log-targets.ts`), so the kernel skips the VM call. Only under budgets that call cannot
   * exhaust (it costs a few fuel units: its phase-1 image plus the transfer of the op's views,
   * at most a few dozen for the largest op) is the skip taken, so a binding given a pathologically
   * small fuel or memory budget still fails there exactly as before.
   */
  #standardLocalTarget(config: ReducersConfig, admission: TopicBindingConfig, op: OpContext): boolean {
    if (op.source !== undefined || op.core.importedFrom !== undefined || bytesToHex(op.core.logId) !== this.logIdHex) return false
    if (!isStandardAdmissionModule(config.imports, admission.module, admission.export ?? 'default', admission.closedImports)) return false
    if (this.genesis.limits.maxMemoryBytes < STANDARD_TARGET_SKIP_MIN_MEMORY) return false
    const fuel = resolveFuel(config, admission, this.genesis.limits.maxFuel, '$admission')
    return fuel.mode === 'unmetered' || fuel.max >= STANDARD_TARGET_SKIP_MIN_FUEL
  }

  /**
   * Fuel of one top-level invocation of `binding` (`fuel-policy.ts`), shared by everything the
   * invocation calls, plus its `perfCounters()` label.
   */
  #fuelOf(config: ReducersConfig, binding: TopicBindingConfig, topic: string): { readonly maxFuel: number; readonly unmetered?: true; readonly perfLabel: string } {
    return invocationFuel(config, binding, this.genesis.limits.maxFuel, topic, this.#verificationMaxFuel)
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
        const st = executionReceipt(this.cas, op.view.executionState, chk.opId)?.outcome ?? null
        if (st === null) return { code: 'assumption:missing_op', detail: `Required op ${chk.opId} not present`, checkIndex: i }
        if (chk.kind === 'op_accepted' && st !== 'accepted') {
          return { code: 'assumption:dependency_rejected', detail: `Required op ${chk.opId} was rejected`, checkIndex: i }
        }
        if (chk.kind === 'op_rejected' && st !== 'rejected') {
          return { code: 'assumption:expected_rejected', detail: `Expected op ${chk.opId} to be rejected`, checkIndex: i }
        }
      } else if (chk.kind === 'author_last_op') {
        const targetAuthor = chk.author ?? op.authorHex
        const actual = executionAuthorHead(this.cas, op.view.executionState, targetAuthor)?.opId ?? null
        if (actual !== chk.lastOpId) {
          return { code: 'assumption:author_history_mismatch', detail: `Author ${targetAuthor} lastOpId expected ${String(chk.lastOpId)}, got ${String(actual)}`, checkIndex: i }
        }
      } else if (chk.kind === 'topic_revision') {
        if (!op.view.visible(chk.topic)) return foreign(chk.topic, 'assume', i)
        const actual = executionTopicHead(this.cas, op.view.executionState, chk.topic)
        if (actual !== chk.lastOpId) {
          return { code: 'assumption:topic_modified', detail: `Topic ${chk.topic} lastOpId expected ${String(chk.lastOpId)}, got ${String(actual)}`, checkIndex: i }
        }
      } else if (chk.kind === 'query_match') {
        if (!op.view.visible(chk.topic)) return foreign(chk.topic, 'query', i)
        // The config the op's own updates run under: a group's private binding answers its query.
        const opGroup = this.genesis.privateLog && op.core.visibility === 'encrypted'
          ? (op.core.encryptionContext?.group ?? DEFAULT_GROUP)
          : null
        let config: ReducersConfig
        try {
          config = effectiveReducersConfigOf(work.topics, opGroup, this.genesis.privateLog)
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
            casPartition: !this.genesis.privateLog || op.view.publicOnly || isControlTopic(chk.topic) ? 'public' : 'private',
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
      const targetKey = reducerBindingTag(work.topics.$reducers, '$admission')
      if (this.#standardLocalTarget(config, admission, op)) {
        // The standard module's authorizeLogTarget returns { ok: true } for this op (see below).
      } else if (this.#admissionHasLogTarget.get(targetKey) === false) {
        if (bytesToHex(core.logId) !== this.logIdHex || (core.importedFrom !== undefined || op.source !== undefined)) return { kind: 'rejected', code: 'log_target_mismatch' }
      } else {
        const target = await this.#invokeFor(op, config, admission, {
          topic: '$admission', method: 'authorizeLogTarget',
          state: Object.hasOwn(work.topics, '$admission') ? work.topics.$admission! : null,
          payload: null, topics: this.genesis.privateLog ? filterPublicTopics(work.topics) : work.topics, casPartition: 'public',
          readOnly: true,
        })
        const missing = !target.ok && target.code === 'vm:missing_method:authorizeLogTarget'
        this.#admissionHasLogTarget.set(targetKey, !missing)
        if (missing) {
          if (bytesToHex(core.logId) !== this.logIdHex || (core.importedFrom !== undefined || op.source !== undefined)) return { kind: 'rejected', code: 'log_target_mismatch' }
        } else {
          const denied = decisionDenial(target, 'authorizeLogTarget', 'log_target_mismatch')
          if (denied !== null) return denied
          if (!target.ok || (target.value !== true && !(target.value !== null && typeof target.value === 'object' && !Array.isArray(target.value) && (target.value as Readonly<Record<string, JsonValue>>).ok === true))) {
            return { kind: 'rejected', code: 'log_target_mismatch' }
          }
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
        topics: this.genesis.privateLog ? filterPublicTopics(work.topics) : work.topics,
        casPartition: 'public',
        readOnly: true,
      })
      const denied = decisionDenial(authRes, 'authorize', 'admission_denied')
      if (denied !== null) return denied
    }

    return null
  }

  /**
   * The kernel's verifier binding. An update input object carrying `verify` gets the kernel's
   * verdict as `verified` before its reducer runs; an author-supplied `verified` is always removed,
   * so a reducer can rely on it. `verify: { kind: 'replay-step', proof, derivation }` checks one
   * step of a replay claim's step commitment (`verifyReplayStep`). The verdict is a pure function of
   * content-addressed inputs (memoized by request); a missing input suspends the op like any CAS
   * dependency. Its budget is `$reducers.verifierFuel`. Private logs refuse it (the blind host
   * could not reach the same verdict), so their claims fall back to the quorum.
   */
  async #withVerdict(input: JsonValue, config: ReducersConfig): Promise<JsonValue> {
    if (input === null || typeof input !== 'object' || input instanceof Array) return input
    const obj = input
    if (!Object.hasOwn(obj, 'verify') && !Object.hasOwn(obj, 'verified')) return input
    const rest: Record<string, JsonValue> = {}
    for (const [k, v] of Object.entries(obj)) if (k !== 'verified') rest[k] = v
    const request = rest.verify
    if (request === undefined) return rest
    const verdict = await this.#verdict(request, config)
    return { ...rest, verified: verdict }
  }

  async #verdict(request: JsonValue, config: ReducersConfig): Promise<JsonValue> {
    const invalid = (reason: string): JsonValue => ({ status: 'proof-invalid', reason })
    if (request === null || typeof request !== 'object' || request instanceof Array) return invalid('verify_kind_unknown')
    const req = request
    if (req.kind === 'observation') {
      if (typeof req.certificate !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/.test(req.certificate)) return invalid('observation_reference_invalid')
      const fuel = config.verifierFuel ?? 'inherit'
      const budget = fuel === 'inherit' ? observationVerificationBudget(this.genesis.limits.maxFuel) : fuel.mode === 'unmetered' ? Number.MAX_SAFE_INTEGER : fuel.max
      const key = canonicalJson({ request, budget, memory: this.genesis.limits.maxMemoryBytes })
      const cached = this.#verdicts.get(key)
      if (cached !== undefined) return cached
      try {
        const { verifyPublicObservation } = await import('./observation-verifier.js')
        const verdict = await verifyPublicObservation({ ref: req.certificate, cas: this.cas, fuelBudget: budget, inline: true,
          maxMemoryBytes: this.genesis.limits.maxMemoryBytes, sandboxOptions: this.#verifierSandboxOptions })
        this.#verdicts.set(key, verdict)
        if (this.#verdicts.size > 256) this.#verdicts.delete(this.#verdicts.keys().next().value!)
        return verdict
      } catch (error) {
        if (error instanceof MissingDependencyError || error instanceof ExecutionMissingDependencyError || error instanceof OperationalTimeoutError || error instanceof UnsupportedReducerRuntimeError || error instanceof ReducerStuckError) throw error
        return invalid(error instanceof Error ? error.message : 'observation_invalid')
      }
    }
    if (req.kind !== 'replay-step') return invalid('verify_kind_unknown')
    if (this.genesis.privateLog) return invalid('private_log_unsupported')
    const fuel = config.verifierFuel ?? 'inherit'
    // Default: any valid step (MAX_STEP_OPS ops), so a default step commitment is always provable.
    const budget = fuel === 'inherit' ? 4096 * this.genesis.limits.maxFuel : fuel.mode === 'unmetered' ? Number.MAX_SAFE_INTEGER : fuel.max
    const key = canonicalJson({ request, budget })
    const memo = this.#verdicts.get(key)
    if (memo !== undefined) return memo
    const proof = req.proof as unknown as ReplayStepProof
    const derivation = req.derivation as unknown as ComputationResult
    let verdict: JsonValue
    try {
      verdict = await this.#reducerHost.verifyReplayStep({ cas: this.cas, proof, derivation, fuelBudget: budget, sandboxOptions: this.#verifierSandboxOptions })
    } catch (error) {
      if (error instanceof MissingDependencyError || error instanceof ExecutionMissingDependencyError) throw error
      verdict = invalid('proof_malformed')
    }
    this.#verdicts.set(key, verdict)
    if (this.#verdicts.size > 256) this.#verdicts.delete(this.#verdicts.keys().next().value!)
    return verdict
  }

  /**
   * Validate the content-addressed verification evidence (`drv`, harness/params, `VerifyResultNode`,
   * and Lean `buildDrv` source linkage) for a single active `(topic, specId)` binding.
   * Shared by BOTH `#checkSpecSealsInLoop` (on `$reducers`/`$seals` writes) AND
   * `#checkVerificationFrozen` (pre-execution guard catching unverified genesis/branch seals!).
   */
  async #validateSpecEvidence(
    cfg: ReducersConfig,
    topic: string,
    specId: string,
    seal: NormalizedSpecSeal,
    binding: TopicBindingConfig | undefined,
    bindingIdentity: string,
  ): Promise<
    | { readonly ok: true; readonly vref: { readonly drvRef: string; readonly outputRef: string }; readonly deployedModuleRef: string }
    | { readonly ok: false; readonly denial: EvaluateResult }
  > {
    if (binding === undefined) {
      return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_topic_unbound', detail: `${topic}:${specId}` } }
    }
    const vref = binding.verifications?.[specId]
    if (vref === undefined) {
      return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_verification_missing', detail: `${topic}:${specId}` } }
    }
    const deployedModuleRef = resolvedModuleRef(cfg, binding)

    const drvHash = parseCasRef(vref.drvRef)
    const drvNode = await this.cas.get(drvHash, 'public')
    if (drvNode === null) throw new MissingDependencyError(drvHash, 'cas')
    let drv: ReturnType<typeof decodeDerivationNode>
    try { drv = decodeDerivationNode(drvNode.bytes) } catch {
      return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_derivation_invalid', detail: `${topic}:${specId}` } }
    }
    if (seal.requireVerifiable && !drv.verifiable) {
      return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_not_verifiable', detail: `${topic}:${specId}` } }
    }
    if (seal.kind === 'prop-suite') {
      const harnessHash = parseCasRef(drv.fn)
      const harnessNode = await this.cas.get(harnessHash, 'public')
      if (harnessNode === null) throw new MissingDependencyError(harnessHash, 'cas')
      let harnessPkg: ReturnType<typeof decodePackageNode>
      try { harnessPkg = decodePackageNode(harnessNode.bytes) } catch {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_engine_mismatch', detail: `${topic}:${specId}:harness` } }
      }
      const hasSuite = seal.specRef !== deployedModuleRef
      if (harnessPkg.dependencies.__engine__ !== seal.engineRef) {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_engine_mismatch', detail: `${topic}:${specId}:engine_dep` } }
      }
      if (harnessPkg.dependencies.__target__ !== deployedModuleRef) {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_binding_mismatch', detail: `${topic}:${specId}:target_dep` } }
      }
      if (hasSuite ? harnessPkg.dependencies.__suite__ !== seal.specRef : harnessPkg.dependencies.__suite__ !== undefined) {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_ref_mismatch', detail: `${topic}:${specId}:suite_dep` } }
      }
      for (const [depSpec, depRef] of Object.entries(harnessPkg.dependencies)) {
        if (depSpec === '__engine__' || depSpec === '__target__' || depSpec === '__suite__') continue
        if (!depSpec.startsWith('chronolog/') || STANDARD_MODULE_IMPORTS[depSpec] !== depRef) {
          return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_engine_mismatch', detail: `${topic}:${specId}:unexpected_dep:${depSpec}` } }
        }
      }
      const entryPath = harnessPkg.exports['.']
      const entryFileRef = entryPath === undefined ? undefined : harnessPkg.files[entryPath]
      if (entryFileRef === undefined) {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_engine_mismatch', detail: `${topic}:${specId}:harness_entry` } }
      }
      const entryHash = parseCasRef(entryFileRef)
      const entryBytes = await readBlobDag(this.cas, entryHash, 'public')
      if (entryBytes === null) throw new MissingDependencyError(entryHash, 'cas')
      const expectedEntry = expectedPropHarnessEntry(hasSuite)
      if (new TextDecoder().decode(entryBytes) !== expectedEntry) {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_engine_mismatch', detail: `${topic}:${specId}:harness_source` } }
      }
      const targetIn = drv.inputs.find(i => i.name === 'target')
      if (targetIn === undefined || isSaltedDerivationInput(targetIn) || targetIn.ref !== deployedModuleRef) {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_binding_mismatch', detail: `${topic}:${specId}:target_input` } }
      }
      if (hasSuite) {
        const suiteIn = drv.inputs.find(i => i.name === 'suite')
        if (suiteIn === undefined || isSaltedDerivationInput(suiteIn) || suiteIn.ref !== seal.specRef) {
          return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_ref_mismatch', detail: `${topic}:${specId}:suite_input` } }
        }
      }
      const drvParams = drv.params
      const deployedExport = binding.export ?? 'default'
      if ((drvParams.exportName ?? 'default') !== deployedExport) {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_export_mismatch', detail: `${topic}:${specId}` } }
      }
      if (drvParams.engineRef !== seal.engineRef) {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_engine_mismatch', detail: `${topic}:${specId}:params_engine` } }
      }
      if (drvParams.publicTargetRef !== deployedModuleRef) {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_binding_mismatch', detail: `${topic}:${specId}:params_target` } }
      }
      if (drvParams.publicSpecRef !== seal.specRef) {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_ref_mismatch', detail: `${topic}:${specId}:params_spec` } }
      }
      if (canonicalValueTag((drvParams.config as JsonValue | undefined) ?? null) !== canonicalValueTag(binding.config ?? null)) {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_config_mismatch', detail: `${topic}:${specId}` } }
      }
    } else if (drv.fn !== seal.engineRef) {
      return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_engine_mismatch', detail: `${topic}:${specId}` } }
    }

    const outHash = parseCasRef(vref.outputRef)
    const outNode = await this.cas.get(outHash, 'public')
    if (outNode === null) throw new MissingDependencyError(outHash, 'cas')
    let res: VerifyResultNode
    try { res = decodeVerifyResultNode(outNode.bytes) } catch {
      return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_result_invalid', detail: `${topic}:${specId}` } }
    }
    const match = verifyResultMatchesSeal(res, seal, bindingIdentity)
    if (!match.ok) return { ok: false, denial: { kind: 'rejected', code: match.code, detail: `${topic}:${specId}:${match.detail}` } }

    if (seal.kind === 'lean-cert') {
      if (binding.derivation === undefined) {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_build_derivation_required', detail: `${topic}:${specId}` } }
      }
      const buildHash = parseCasRef(binding.derivation)
      const buildNode = await this.cas.get(buildHash, 'public')
      if (buildNode === null) throw new MissingDependencyError(buildHash, 'cas')
      let buildDrv: ReturnType<typeof decodeDerivationNode>
      try { buildDrv = decodeDerivationNode(buildNode.bytes) } catch {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_build_derivation_invalid', detail: `${topic}:${specId}` } }
      }
      if (!buildDrv.verifiable) {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_build_not_verifiable', detail: `${topic}:${specId}` } }
      }
      if (seal.buildEngineRef !== undefined && buildDrv.fn !== seal.buildEngineRef) {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_build_engine_mismatch', detail: `${topic}:${specId}` } }
      }
      const srcIn = buildDrv.inputs.find(i => i.name === 'src')
      const buildSrcCommitment = srcIn === undefined
        ? null
        : isSaltedDerivationInput(srcIn)
          ? `salted:sha256-${srcIn.salted}`
          : srcIn.ref
      if (buildSrcCommitment !== res.targetRef) {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_build_src_mismatch', detail: `${topic}:${specId}` } }
      }
      const deployedExport = binding.export ?? 'default'
      if (res.scope.exportName !== deployedExport) {
        return { ok: false, denial: { kind: 'rejected', code: 'seal:spec_export_mismatch', detail: `${topic}:${specId}` } }
      }
    }
    return { ok: true, vref, deployedModuleRef }
  }

  /**
   * Immediate in-loop `$seals.specs` enforcement whenever `$reducers` or `$seals` changes:
   * prevents an unverified binding from ever executing (even speculatively in a multi-update op)
   * and checks newly installed or tightened seals against the active binding immediately.
   */
  async #checkSpecSealsInLoop(
    beforeTopics: Readonly<Record<string, JsonValue>>,
    workingTopics: Readonly<Record<string, JsonValue>>,
    updateInput: JsonValue,
  ): Promise<EvaluateResult | null> {
    const beforeSeals = normalizeSealsState(beforeTopics.$seals)
    const afterSeals = normalizeSealsState(workingTopics.$seals)
    const mono = checkSealsMonotonicity(beforeTopics.$seals, workingTopics.$seals, workingTopics.$builders)
    if (!mono.ok) return { kind: 'rejected', code: mono.code, detail: mono.detail }

    const sealedTopics = Object.keys(afterSeals.specs).sort()
    if (sealedTopics.length === 0) return null

    let cfg: ReducersConfig
    try { cfg = reducersConfigOf(workingTopics.$reducers) } catch (err) {
      return { kind: 'rejected', code: 'reducers_config_invalid', detail: err instanceof Error ? err.message : String(err) }
    }

    const rawAtts = updateInput !== null && typeof updateInput === 'object' && !Array.isArray(updateInput) &&
      Array.isArray((updateInput as Readonly<Record<string, JsonValue>>).attestations)
      ? (updateInput as Readonly<Record<string, JsonValue>>).attestations as readonly JsonValue[]
      : []

    const buildersObj = (workingTopics.$builders !== null && workingTopics.$builders !== undefined &&
      typeof workingTopics.$builders === 'object' && !Array.isArray(workingTopics.$builders))
      ? workingTopics.$builders as Readonly<Record<string, JsonValue>>
      : {}
    const distrustedObj = (buildersObj.distrusted !== null && buildersObj.distrusted !== undefined &&
      typeof buildersObj.distrusted === 'object' && !Array.isArray(buildersObj.distrusted))
      ? buildersObj.distrusted as Readonly<Record<string, JsonValue>>
      : {}
    const challengesObj = (buildersObj.challenges !== null && buildersObj.challenges !== undefined &&
      typeof buildersObj.challenges === 'object' && !Array.isArray(buildersObj.challenges))
      ? buildersObj.challenges as Readonly<Record<string, JsonValue>>
      : {}
    const buildersEligible = new Set<string>(collectAdmissionAdmins(workingTopics.$admission))
    for (const role of ['builders', 'auditors', 'verifiers'] as const) {
      const list = buildersObj[role]
      if (Array.isArray(list)) {
        for (const pk of list) if (isSigningPublicKeyHex(pk)) buildersEligible.add(pk)
      }
    }
    const buildersThreshold = typeof buildersObj.threshold === 'number' && Number.isSafeInteger(buildersObj.threshold) && buildersObj.threshold >= 1
      ? buildersObj.threshold
      : 1

    let beforeCfg: ReducersConfig | null = null
    try { beforeCfg = reducersConfigOf(beforeTopics.$reducers) } catch { /* keep null */ }

    for (const topic of sealedTopics) {
      const topicSpecs = afterSeals.specs[topic]!
      const prevBindingId = effectiveBindingIdentity(beforeTopics.$reducers, topic)
      const nextBindingId = effectiveBindingIdentity(workingTopics.$reducers, topic)
      const prevBinding = beforeCfg?.topics[topic]
      const binding = cfg.topics[topic]

      for (const [specId, seal] of Object.entries(topicSpecs)) {
        const prevSeal = beforeSeals.specs[topic]?.[specId]
        const sealChanged = prevSeal === undefined || canonicalValueTag(prevSeal as unknown as JsonValue) !== canonicalValueTag(seal as unknown as JsonValue)
        const bindingChanged = prevBindingId !== nextBindingId
        const verificationsChanged = canonicalValueTag(prevBinding?.verifications?.[specId] as unknown as JsonValue | undefined) !==
          canonicalValueTag(binding?.verifications?.[specId] as unknown as JsonValue | undefined)
        const derivationChanged = prevBinding?.derivation !== binding?.derivation
        if (!sealChanged && !bindingChanged && !verificationsChanged && !derivationChanged) continue

        const ev = await this.#validateSpecEvidence(cfg, topic, specId, seal, binding, nextBindingId)
        if (!ev.ok) return ev.denial
        const { vref, deployedModuleRef } = ev

        // Verify eligible verifier attestations (respecting governance: 'sealed' vs 'builders').
        const eligible = seal.governance === 'sealed' ? new Set(seal.verifierKeys ?? []) : buildersEligible
        const threshold = seal.governance === 'sealed' ? (seal.threshold ?? 1) : (seal.threshold ?? buildersThreshold)

        if (seal.kind === 'lean-cert' && binding !== undefined && binding.derivation !== undefined) {
          const buildFaultEngine = seal.buildEngineRef ?? ''
          for (const rawCh of Object.values(challengesObj)) {
            if (rawCh === null || typeof rawCh !== 'object' || Array.isArray(rawCh)) continue
            const ch = rawCh as Readonly<Record<string, JsonValue>>
            if (ch.drvRef === binding.derivation && ch.claimedOutput === deployedModuleRef && isChallengeRefutingSeal(ch, seal, buildFaultEngine)) {
              return { kind: 'rejected', code: 'seal:spec_build_claim_refuted', detail: `${topic}:${specId}` }
            }
          }
          const buildSigners = new Set<string>()
          for (const rawAtt of rawAtts) {
            if (rawAtt === null || typeof rawAtt !== 'object' || Array.isArray(rawAtt)) continue
            const att = rawAtt as unknown as SignedClaim
            if (!verifyClaim(att)) continue
            if (att.payload.kind !== 'build' || att.payload.drvRef !== binding.derivation || att.payload.outputRef !== deployedModuleRef) continue
            if (!eligible.has(att.signer)) continue
            if (seal.governance !== 'sealed' && Object.hasOwn(distrustedObj, att.signer)) continue
            const cid = claimId(att)
            const ch = challengesObj[cid]
            if (ch !== null && ch !== undefined && typeof ch === 'object' && !Array.isArray(ch)) {
              if (isChallengeRefutingSeal(ch as Readonly<Record<string, JsonValue>>, seal, buildFaultEngine)) continue
            }
            buildSigners.add(att.signer)
          }
          if (buildSigners.size < threshold) {
            return {
              kind: 'rejected',
              code: 'seal:spec_build_attestation_unmet',
              detail: `${topic}:${specId}:need=${String(threshold)}:got=${String(buildSigners.size)}`,
            }
          }
        }

        // Reject immediately if ANY settled challenge already refuted this exact (drvRef, outputRef)
        // for this seal—preventing a second verifier from re-certifying a refuted output under a new claimId!
        for (const rawCh of Object.values(challengesObj)) {
          if (rawCh === null || typeof rawCh !== 'object' || Array.isArray(rawCh)) continue
          const ch = rawCh as Readonly<Record<string, JsonValue>>
          if (ch.drvRef === vref.drvRef && ch.claimedOutput === vref.outputRef && isChallengeRefutingSeal(ch, seal)) {
            return { kind: 'rejected', code: 'seal:spec_claim_refuted', detail: `${topic}:${specId}` }
          }
        }

        const signers = new Set<string>()
        for (const rawAtt of rawAtts) {
          if (rawAtt === null || typeof rawAtt !== 'object' || Array.isArray(rawAtt)) continue
          const att = rawAtt as unknown as SignedClaim
          if (!verifyClaim(att)) continue
          if (att.payload.kind !== 'verify' || att.payload.drvRef !== vref.drvRef || att.payload.outputRef !== vref.outputRef) continue
          if (!eligible.has(att.signer)) continue
          if (seal.governance !== 'sealed' && Object.hasOwn(distrustedObj, att.signer)) continue
          const cid = claimId(att)
          const ch = challengesObj[cid]
          if (ch !== null && ch !== undefined && typeof ch === 'object' && !Array.isArray(ch)) {
            if (isChallengeRefutingSeal(ch as Readonly<Record<string, JsonValue>>, seal)) continue
          }
          signers.add(att.signer)
        }
        if (signers.size < threshold) {
          return {
            kind: 'rejected',
            code: 'seal:spec_attestation_threshold_unmet',
            detail: `${topic}:${specId}:need=${String(threshold)}:got=${String(signers.size)}`,
          }
        }
      }
    }
    return null
  }

  /**
   * Pre-execution spec guard:
   * 1. Reject writes to any topic whose active binding has a currently refuted sealed-spec
   *    verification (or Lean build claim) under `onRefuted: 'freeze'` or `$admission.mode === 'paranoid'`.
   * 2. Verify that any active `$seals.specs[topic]` (including seals declared directly in raw or
   *    branch genesis!) has matching CAS verification evidence before executing the reducer
   *    (memoized per `(reducers, seals, topic)` so steady-state overhead is O(1)).
   */
  /**
   * `cfg`: the config the op's step runs under (`effectiveReducersConfigOf`: public `$reducers`
   * plus, for an encrypted op, its group's `chronolog.reducers.<group>`), so a binding that only a
   * group's private config declares is held to its verifications like a public one.
   */
  async #checkVerificationFrozen(workingTopics: Readonly<Record<string, JsonValue>>, topic: string, cfg: ReducersConfig, group: string | null): Promise<EvaluateResult | null> {
    if (isControlTopic(topic)) return null
    const refuted = findRefutedTopicBindings(workingTopics, cfg).find(r => r.topic === topic && r.frozen)
    if (refuted !== undefined) {
      return { kind: 'rejected', code: 'verification_refuted', detail: `${refuted.topic}:${refuted.specId}` }
    }
    const seals = normalizeSealsState(workingTopics.$seals)
    const topicSpecs = seals.specs[topic]
    if (topicSpecs === undefined) return null
    const privateRaw = group === null ? null : (workingTopics[privateReducersTopic(group)] ?? null)
    const cacheKey = canonicalValueTag([workingTopics.$reducers ?? null, privateRaw, workingTopics.$seals ?? null, topic])
    if (this.#verifiedTopicSealCache.has(cacheKey)) return null
    const binding = cfg.topics[topic]
    let publicBound = false
    try { publicBound = Object.hasOwn(reducersConfigOf(workingTopics.$reducers).topics, topic) } catch { /* private binding */ }
    const bindingId = publicBound ? effectiveBindingIdentity(workingTopics.$reducers, topic) : directBindingTagOfConfig(cfg, topic)
    for (const [specId, seal] of Object.entries(topicSpecs)) {
      const ev = await this.#validateSpecEvidence(cfg, topic, specId, seal, binding, bindingId)
      if (!ev.ok) return ev.denial
    }
    if (this.#verifiedTopicSealCache.size >= 512) {
      this.#verifiedTopicSealCache.delete(this.#verifiedTopicSealCache.values().next().value!)
    }
    this.#verifiedTopicSealCache.add(cacheKey)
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
    const opGroup = this.genesis.privateLog && core.visibility === 'encrypted'
      ? (core.encryptionContext?.group ?? DEFAULT_GROUP)
      : null
    for (const [updateIndex, update] of updates.entries()) {
      let stepConfig: ReducersConfig
      try {
        stepConfig = effectiveReducersConfigOf(workingTopics, opGroup, this.genesis.privateLog)
      } catch (err) {
        return { kind: 'rejected', code: 'reducers_config_invalid', detail: err instanceof Error ? err.message : String(err) }
      }
      const binding = stepConfig.topics[update.topic]
      if (binding === undefined) {
        // No reducer for $reducers means rules are permanently frozen; any other unbound topic rejects cleanly.
        return { kind: 'rejected', code: update.topic === '$reducers' ? 'reducers_frozen' : `no_reducer:${update.topic}` }
      }
      const frozenDenial = await this.#checkVerificationFrozen(workingTopics, update.topic, stepConfig, opGroup)
      if (frozenDenial !== null) return frozenDenial
      const res = await this.#invokeFor(op, stepConfig, binding, {
        topic: update.topic,
        method: conflict === null ? 'reduce' : 'onConflict',
        updateIndex,
        state: Object.hasOwn(workingTopics, update.topic) ? workingTopics[update.topic]! : null,
        payload: await this.#withVerdict(update.input, stepConfig),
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
        let nextCfg: ReducersConfig
        try { nextCfg = reducersConfigOf(nextTopicState) } catch (err) {
          return { kind: 'rejected', code: 'reducers_config_invalid', detail: err instanceof Error ? err.message : String(err) }
        }
        this.#assertSupportedRuntime(nextCfg)
      }
      const privGroup = this.genesis.privateLog ? privateReducersGroupOf(update.topic) : null
      if (privGroup !== null) {
        if (privGroup !== opGroup) {
          return { kind: 'rejected', code: 'reducers:private_reducers_group_mismatch', detail: update.topic }
        }
        let pubCfg: ReducersConfig
        try { pubCfg = reducersConfigOf(workingTopics.$reducers) } catch (err) {
          return { kind: 'rejected', code: 'reducers_config_invalid', detail: err instanceof Error ? err.message : String(err) }
        }
        let validatedPriv: ReturnType<typeof assertValidPrivateReducersConfig>
        try { validatedPriv = assertValidPrivateReducersConfig(nextTopicState, pubCfg.imports, privGroup) } catch (err) {
          return { kind: 'rejected', code: 'reducers_config_invalid', detail: err instanceof Error ? err.message : String(err) }
        }
        const shadowed = Object.keys(validatedPriv.topics).find(t => Object.hasOwn(pubCfg.topics, t))
        if (shadowed !== undefined) {
          return { kind: 'rejected', code: 'private_reducers_shadows_public', detail: shadowed }
        }
        const extracted = extractPrivateReducerCasNodes(update.input, MAX_PRIVATE_REDUCER_INLINE_BYTES)
        if (!extracted.ok) return { kind: 'rejected', code: extracted.code, detail: extracted.detail }
        const encodedBatch: { readonly hash: string; readonly bytes: Uint8Array; readonly partition: CasPartition }[] = []
        for (const node of extracted.nodes) {
          if (node.encoded === true) encodedBatch.push({ hash: node.hash, bytes: node.bytes, partition: 'private' })
          else await this.cas.put(node.bytes, node.links, 'private')
        }
        if (encodedBatch.length > 0) await this.cas.putManyVerified(encodedBatch)
      }
      if (update.topic === '$builders' && normalizeSealsState(workingTopics.$seals).paths.$builders?.topicPolicies !== undefined) {
        // A later $reducers update in this operation must never observe a temporary policy change.
        const sealed = checkSealsEnforced(workingTopics.$seals, workingTopics, { ...workingTopics, $builders: nextTopicState })
        if (!sealed.ok) return { kind: 'rejected', code: sealed.code, detail: sealed.detail }
      }
      workingTopics[update.topic] = nextTopicState
      workingHashes.set(update.topic, digest.hash)
      if (update.topic === '$reducers' || update.topic === '$seals') {
        const specDenial = await this.#checkSpecSealsInLoop(work.topics, workingTopics, update.input)
        if (specDenial !== null) return specDenial
      }
      if (Array.isArray(outRec.events)) {
        for (const [localOrdinal, rawEv] of (outRec.events as readonly JsonValue[]).entries()) {
          if (rawEv === null || typeof rawEv !== 'object' || Array.isArray(rawEv)) continue
          const ev = rawEv as Readonly<Record<string, JsonValue>>
          if (typeof ev.topic !== 'string') continue
          let id: string
          try {
            id = invocationEffectId(invocationEffectIdentity(core, op.source?.core), ev.slot === undefined ? `update/${updateIndex}/event/${localOrdinal}` : ev.slot, ev.generation === undefined ? 0 : ev.generation)
          } catch { return { kind: 'rejected', code: 'effect:identity_invalid' } }
          if (events.some(event => event.id === id)) return { kind: 'rejected', code: 'effect:duplicate_slot' }
          events.push({
            id,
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
    const sealMono = checkSealsMonotonicity(work.topics.$seals, workingTopics.$seals, workingTopics.$builders)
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
        // A topic that names its group (`g.<group>.*`, `chronolog.{reducers,seals,publications}.<group>`)
        // can only be bound to that group: rebinding it elsewhere would make its members' clients
        // encrypt its writes under another group's key.
        const named = selfIdentifiedGroupOf(name)
        if (named !== null && groupOfTopic(after, name) !== named) {
          return { kind: 'rejected', code: name.startsWith(PRIVATE_SEALS_PREFIX) ? 'reducers:private_seals_group_mismatch' : 'reducers:self_named_group_mismatch', detail: name }
        }
      }
    }
    const group = op.core.visibility === 'encrypted' ? (op.core.encryptionContext?.group ?? groupOfTopic(before, op.core.updates[0]?.topic ?? '')) : null
    if (group === null) return null
    const sealsTopic = PRIVATE_SEALS_PREFIX + group
    const mono = checkSealsMonotonicity(before[sealsTopic], after[sealsTopic])
    if (!mono.ok) return { kind: 'rejected', code: mono.code, detail: mono.detail }
    if (after[sealsTopic] !== before[sealsTopic]) {
      const normalized = normalizeSealsState(after[sealsTopic])
      const foreignPath = Object.keys(normalized.paths).find(t => isControlTopic(t) || groupOfTopic(after, t) !== group)
      if (foreignPath !== undefined) return { kind: 'rejected', code: 'seal:private_path_foreign_group', detail: foreignPath }
      const foreignReducer = Object.keys(normalized.reducers).find(t => isControlTopic(t) || groupOfTopic(after, t) !== group)
      if (foreignReducer !== undefined) return { kind: 'rejected', code: 'seal:private_reducer_foreign_group', detail: foreignReducer }
    }
    const enforced = checkSealsEnforced(before[sealsTopic], before, after, group)
    return enforced.ok ? null : { kind: 'rejected', code: enforced.code, detail: enforced.detail }
  }

  /** Revision token covering everything a query of this topic can observe. */
  queryRevision(topic: string): string { return this.#queryScope(topic, this.#captureReadState()) }

  /**
   * Capture state, interpreter context, retained history and caller metadata in one synchronous
   * read. Later queries reuse this exact capture even if the owner commits a newer revision.
   */
  async captureReadView<T>(capture: () => T): Promise<{ readonly view: KernelReadView; readonly value: T }> {
    const held = await this.pinState(() => ({
      state: this.#captureReadState(), outcomes: this.outcomes,
      eventsFrom: this.#frontierOrderLength - this.#archive.length,
      revision: this.revision(), value: capture(),
    }))
    let released = false
    const live = (): void => { if (released) throw new Error('READ_VIEW_RELEASED') }
    const view: KernelReadView = {
      revision: structuredClone(held.value.revision),
      // Public snapshots cannot mutate the references used by the query closure.
      topics: structuredClone(held.value.state.topics),
      executionState: { ...held.value.state.executionState },
      readEvents: () => { live(); return held.value.outcomes
        .filter(outcome => outcome.outcome === 'accepted').flatMap(outcome => outcome.events.map(event => structuredClone(event))) },
      query: (topic, input = null, options = {}) => {
        live(); return this.#queryNow(topic, input, held.value, undefined, undefined, options)
      },
      queryRevision: topic => { live(); return this.#queryScope(topic, held.value.state) },
      binding: topic => {
        live()
        const source = held.value.state.topics
        const group = this.genesis.privateLog && !isControlTopic(topic) ? groupOfTopic(source, topic) : null
        const config = effectiveReducersConfigOf(source, group, this.genesis.privateLog)
        const binding = config.topics[topic]
        if (binding === undefined) return null
        return structuredClone({ binding, moduleRef: resolvedModuleRef(config, binding), runtime: config.runtime,
          imports: config.imports, seals: source[group === null ? '$seals' : PRIVATE_SEALS_PREFIX + group] ?? null,
          group, publicOnly: this.genesis.privateLog && isControlTopic(topic) })
      },
      release: () => { if (!released) { released = true; held.release() } },
    }
    return { view, value: held.value.value }
  }

  /** Execute a pure read-only query against a topic's query() export (or return raw topic state if no query export). */
  async query(topic: string, input: JsonValue = null, topicsOverride?: Readonly<Record<string, JsonValue>>, executionOverride?: ExecutionState, options: {readonly consensus?:boolean} = {}): Promise<JsonValue> {
    const held = await this.pinState(() => ({
      state: this.#captureReadState(),
      outcomes: this.outcomes,
      eventsFrom: this.#frontierOrderLength - this.#archive.length,
    }))
    try { return await this.#queryNow(topic, input, held.value, topicsOverride, executionOverride, options) }
    finally { held.release() }
  }

  async #queryNow(topic: string, input: JsonValue, captured: { readonly state: KernelReadState; readonly outcomes: readonly KernelOperationOutcome[]; readonly eventsFrom: number }, topicsOverride?: Readonly<Record<string, JsonValue>>, executionOverride?: ExecutionState, options: {readonly consensus?:boolean} = {}): Promise<JsonValue> {
    const sourceTopics = topicsOverride ?? captured.state.topics
    const normalizedInput = normalizeJsonValue(input)
    const queryGroup = this.genesis.privateLog && !isControlTopic(topic) ? groupOfTopic(sourceTopics, topic) : null
    const reducersConfig = effectiveReducersConfigOf(sourceTopics, queryGroup, this.genesis.privateLog)
    const binding = reducersConfig.topics[topic]
    const state = Object.hasOwn(sourceTopics, topic) ? sourceTopics[topic]! : null
    if (binding === undefined) return structuredClone(state)
    const usesSqliteHistory = options.consensus !== true && this.sandbox.sqliteBuiltinId !== null && Object.hasOwn(reducersConfig.runtime.builtins, 'chronolog:sqlite')
    let cacheKey: string | null = null
    if (topicsOverride === undefined) {
      cacheKey = `${usesSqliteHistory ? `local:${captured.eventsFrom}:${captured.outcomes.length}` : 'consensus'}\0${topic}\0${this.#queryScope(topic, captured.state)}\0${bytesToHex(encodeCanonicalJsonCbor(normalizedInput))}`
      const hit = this.#queryCache.get(cacheKey)
      if (hit !== undefined) {
        // Refresh LRU order and return a defensive clone so callers cannot mutate cached snapshots.
        this.#queryCache.delete(cacheKey)
        this.#queryCache.set(cacheKey, hit)
        return structuredClone(hit)
      }
    }
    const isPublicOnly = this.genesis.privateLog && isControlTopic(topic)
    const casPartition: CasPartition = !this.genesis.privateLog || isPublicOnly ? 'public' : 'private'
    const queryTopicScope = !this.genesis.privateLog && !isControlTopic(topic) ? (this.#topicSettlementScopes(sourceTopics).get(topic) ?? null) : null
    const visibleTopics = isPublicOnly
      ? filterPublicTopics(sourceTopics)
      : queryTopicScope !== null
        ? Object.fromEntries(Object.entries(sourceTopics).filter(([t]) => isControlTopic(t) || queryTopicScope.has(t)))
        : sourceTopics
    const executionState = executionOverride !== undefined
      ? (isPublicOnly ? executionView(executionOverride, PUBLIC_PARTITION, this.genesis.privateLog) : allExecutionView(executionOverride))
      : (isPublicOnly ? this.#executionViewOf(captured.state.liveExecution, captured.state.executionState, PUBLIC_PARTITION) : this.#allLiveExecutionView(captured.state.liveExecution, captured.state.executionState))
    const historyRows = usesSqliteHistory
      ? () => captured.outcomes
        .filter(o => !isPublicOnly || o.visibility === 'public')
        .map((o, idx) => ({
          seq: captured.eventsFrom + idx,
          opId: o.opId,
          author: o.author,
          operationId: o.operationId,
          authorTimestampMs: Number(o.authorTimestampMs),
          visibility: o.visibility,
          outcome: o.outcome,
          rejectionCode: o.rejectionCode,
        }))
      : undefined
    const res = await this.sandbox.invoke({
      interpretationContext: this.#partitionedInterpretation ? scopedInterpretationContext(captured.state.interpretationContext, queryGroup ?? 'public') : captured.state.interpretationContext,
      publicInterpretationContext: this.#partitionedInterpretation ? scopedInterpretationContext(captured.state.interpretationContext, 'public') : undefined,
      executionEnvironment: this.genesis.executionEnvironment,
      observationValues: this.observationContext?.values,
      keyExposureValues: this.#keyExposureValues,
      logId: this.logIdHex,
      imports: reducersConfig.imports,
      builtins: reducersConfig.runtime.builtins,
      topicBindings: reducersConfig.topics,
      moduleSpecifier: binding.module,
      ...(binding.closedImports === true ? { closedImports: true } : {}),
      exportName: binding.export ?? 'default',
      method: 'query',
      state,
      payload: normalizedInput,
      executionState,
      publicOnly: isPublicOnly,
      ...(historyRows === undefined ? {} : { historyRows }),
      topics: visibleTopics,
      ...(binding.config === undefined ? {} : { config: binding.config }),
      cas: this.cas,
      casPartition,
      readOnly: true,
      maxMemoryBytes: this.genesis.limits.maxMemoryBytes,
      ...this.#fuelOf(reducersConfig, binding, topic),
      local: options.consensus !== true,
    })
    if (!res.ok) {
      if (res.code === 'vm:missing_method:query') return structuredClone(state)
      throw new KernelQueryError(res.code, res.detail)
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
    readonly executionState: ExecutionState
    readonly orderLength: number
    readonly targetOpId: string | null
  }> {
    return this.#exclusive(() => this.#materializeAtNow(target))
  }

  async #historicalCandidate(
    target: { readonly opId: string } | { readonly atTimestampMs: bigint },
    isolated = true,
  ): Promise<{ readonly kernel: TopicKernel; readonly targetOpId: string | null }> {
    if (this.#logsDirty) throw new Error('KERNEL_REPLAY_IN_PROGRESS')
    if ('opId' in target ? this.#frontierOpIds.has(target.opId) :
        this.#frontierOrderLength > 0 && target.atTimestampMs < this.#frontierMaxTimestampMs) {
      throw new Error('TIME_TRAVEL_BEFORE_FRONTIER')
    }
    const inputs: KernelOperationInput[] = []
    for (const id of this.#lastInputIds) {
      const input = this.#knownInputs.get(id)
      if (input === undefined) throw new Error('TIME_TRAVEL_BEFORE_FRONTIER')
      inputs.push(input)
    }
    // As-of names a fact cut through a signed authored-order boundary. The pinned program
    // derives that cut afresh; a prefix of today's selected sequence is not an older revision.
    inputs.sort(compareInputOrder)
    const boundary = 'opId' in target ? inputs.find(input => bytesToHex(input.opId) === target.opId) : null
    if ('opId' in target && boundary === undefined) throw new Error(`TIME_TRAVEL_OP_NOT_FOUND:${target.opId}`)
    const cut = inputs.filter(input => 'atTimestampMs' in target
      ? operationOrderOf(input).authorTimestampMs <= target.atTimestampMs
      : compareInputOrder(input, boundary!) <= 0)
    const { onKernelTrace: _trace, publicEvaluations: _memo, ...options } = this.#creationOptions
    const candidate = new TopicKernel({ ...options, cas: isolated ? this.cas.createOverlay() : this.cas, fold: false })
    try {
      const result = await candidate.materialize(cut)
      if (result.stuck !== undefined) throw new KernelStuckError(result.stuck.opId, result.stuck.topic, result.stuck.method, result.stuck.authorTimestampMs)
      if (result.pendingDependencies.length) {
        const dependency = result.pendingDependencies[0]!
        const [kind, hash] = dependency.split('/')
        throw new MissingDependencyError(hash ?? dependency, kind === 'op' || kind === 'module' || kind === 'sqlite' ? kind : 'cas')
      }
      return { kernel: candidate, targetOpId: cut.length === 0 ? null : bytesToHex(cut.at(-1)!.opId) }
    } catch (error) { candidate.dispose(); throw error }
  }

  async #materializeAtNow(
    target: { readonly opId: string } | { readonly atTimestampMs: bigint },
  ): Promise<{
    readonly revision: KernelRevision
    readonly topics: Readonly<Record<string, JsonValue>>
    readonly executionState: ExecutionState
    readonly orderLength: number
    readonly targetOpId: string | null
  }> {
    // Persist immutable content so returned execution roots remain usable by the caller.
    const { kernel, targetOpId } = await this.#historicalCandidate(target, false)
    try {
      return { revision: kernel.revision(), topics: structuredClone(kernel.#topics),
        executionState: kernel.executionState, orderLength: kernel.revision().orderLength, targetOpId }
    } finally { kernel.dispose() }
  }

  /** Execute a query inside the exact historical interpretation, including its derived context. */
  async queryAt(
    topic: string,
    input: JsonValue,
    target: { readonly opId: string } | { readonly atTimestampMs: bigint },
  ): Promise<{
    readonly revision: KernelRevision
    readonly targetOpId: string | null
    readonly value: JsonValue
  }> {
    return this.#exclusive(async () => {
      const { kernel, targetOpId } = await this.#historicalCandidate(target)
      try { return { revision: kernel.revision(), targetOpId, value: await kernel.query(topic, input) } }
      finally { kernel.dispose() }
    })
  }

  /** All currently bound topics across public `$reducers` and decrypted `chronolog.reducers.*` partitions. */
  allReducerTopics(): Readonly<Record<string, TopicBindingConfig>> {
    const pub = reducersConfigOf(this.#topics.$reducers)
    const out: Record<string, TopicBindingConfig> = { ...pub.topics }
    if (this.genesis.privateLog && !this.blindHostMode) {
      for (const [name, value] of Object.entries(this.#topics)) {
        const group = privateReducersGroupOf(name)
        if (group === null || value === null || value === undefined) continue
        try {
          const priv = assertValidPrivateReducersConfig(value, pub.imports, group)
          for (const [t, b] of Object.entries(priv.topics)) {
            if (!Object.hasOwn(out, t)) out[t] = b
          }
        } catch { /* ignore invalid private reducer entry */ }
      }
    }
    return out
  }

  /** Collect exported command/query descriptions across all bound topics (for MCP & scoped tools). */
  async describe(): Promise<Readonly<Record<string, JsonValue>>> {
    const held = await this.pinState(() => this.#captureReadState())
    try { return await this.#describeNow(held.value) }
    finally { held.release() }
  }

  async #describeNow(captured: KernelReadState): Promise<Readonly<Record<string, JsonValue>>> {
    const sourceTopics = captured.topics
    const pubConfig = reducersConfigOf(sourceTopics.$reducers)
    const entries: { readonly topic: string; readonly binding: TopicBindingConfig; readonly cfg: ReducersConfig }[] = []
    const seen = new Set<string>()
    for (const [topic, binding] of Object.entries(pubConfig.topics)) {
      seen.add(topic)
      entries.push({ topic, binding, cfg: pubConfig })
    }
    if (this.genesis.privateLog && !this.blindHostMode) {
      for (const name of Object.keys(sourceTopics)) {
        const group = privateReducersGroupOf(name)
        if (group === null) continue
        let cfg: ReducersConfig
        try { cfg = effectiveReducersConfigOf(sourceTopics, group, true) } catch { continue }
        for (const [topic, binding] of Object.entries(cfg.topics)) {
          if (seen.has(topic) || topic.startsWith(PRIVATE_REDUCERS_PREFIX) || topic.startsWith(PRIVATE_SEALS_PREFIX) || topic.startsWith(PRIVATE_PUBLICATIONS_PREFIX)) continue
          seen.add(topic)
          entries.push({ topic, binding, cfg })
        }
      }
    }
    const out: Record<string, JsonValue> = {}
    const liveKeys = new Set<string>()
    for (const { topic, binding, cfg: reducersConfig } of entries) {
      if (this.blindHostMode && this.genesis.privateLog && !isControlTopic(topic)) continue
      const key = `${topic}\0${this.#queryScope(topic, captured)}`
      liveKeys.add(key)
      if (this.#describeCache.has(key)) {
        const hit = this.#describeCache.get(key)
        if (hit !== undefined) out[topic] = structuredClone(hit)
        continue
      }
      const state = Object.hasOwn(sourceTopics, topic) ? sourceTopics[topic]! : null
      const publicOnly = this.genesis.privateLog && isControlTopic(topic)
      const casPartition: CasPartition = !this.genesis.privateLog || publicOnly ? 'public' : 'private'
      const res = await this.sandbox.invoke({
        publicInterpretationContext: this.#partitionedInterpretation ? scopedInterpretationContext(captured.interpretationContext, 'public') : undefined,
        interpretationContext: this.#partitionedInterpretation ? scopedInterpretationContext(captured.interpretationContext, publicOnly ? 'public' : groupOfTopic(sourceTopics, topic)) : captured.interpretationContext,
        executionEnvironment: this.genesis.executionEnvironment,
      observationValues: this.observationContext?.values,
        keyExposureValues: this.#keyExposureValues,
        logId: this.logIdHex,
        imports: reducersConfig.imports,
        builtins: reducersConfig.runtime.builtins,
        topicBindings: reducersConfig.topics,
        moduleSpecifier: binding.module,
        exportName: binding.export ?? 'default',
        method: 'describe',
        executionState: executionView(captured.executionState, casPartition === 'public' ? PUBLIC_PARTITION : partitionOfTopic(this.genesis.privateLog, sourceTopics, topic), this.genesis.privateLog),
        publicOnly,
        state,
        payload: null,
        topics: publicOnly ? filterPublicTopics(sourceTopics) : sourceTopics,
        ...(binding.config === undefined ? {} : { config: binding.config }),
        cas: this.cas,
        casPartition,
        readOnly: true,
        maxMemoryBytes: this.genesis.limits.maxMemoryBytes,
        ...this.#fuelOf(reducersConfig, binding, topic),
        local: true,
      })
      if (res.ok) out[topic] = res.value
      if (this.#topics === sourceTopics) this.#describeCache.set(key, res.ok ? structuredClone(res.value) : undefined)
    }
    if (this.#topics === sourceTopics) {
      for (const key of [...this.#describeCache.keys()]) if (!liveKeys.has(key)) this.#describeCache.delete(key)
    }
    return out
  }

  #captureReadState(): KernelReadState {
    if (this.#interpretationFailure !== null) throw this.#interpretationFailure
    return { topics: this.#topics, topicHashes: this.#topicHashes, executionState: this.#executionState,
      liveExecution: this.#liveExecution, stateRoot: this.#stateRoot, interpretationContext: this.#interpretationContext, interpretationContextId: this.#interpretationContextId }
  }

  /**
   * Cache scope for read-only calls on `topic`: everything such a call can observe. Control topics on
   * private logs can only observe control topics (partition rule), so app writes never invalidate them.
   */
  #isStandardAdmissionQuery(topics: Readonly<Record<string, JsonValue>>): boolean {
    if (this.observationContext !== undefined) return false
    try {
      const config = reducersConfigOf(topics.$reducers)
      const binding = config.topics.$admission
      return binding !== undefined && isStandardAdmissionModule(config.imports, binding.module, binding.export ?? 'default', binding.closedImports)
    } catch { return false }
  }

  #queryScope(topic: string, captured: KernelReadState): string {
    if ((this.genesis.privateLog && isControlTopic(topic)) || (topic === '$admission' && this.#isStandardAdmissionQuery(captured.topics))) {
      let scope = ''
      for (const [name, hash] of captured.topicHashes) if (isControlTopic(name)) scope += `${name}=${hash};`
      return `${scope}execution:${captured.executionState[PUBLIC_PARTITION] ?? ''}:context:${captured.interpretationContextId}`
    }
    return `${captured.stateRoot}:context:${captured.interpretationContextId}`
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
    readonly conflictRecorded?: true
    readonly events: readonly EmittedKernelEvent[]
    readonly changedTopics: readonly string[]
    readonly stateRoot: string
  }> {
    return this.#exclusive(() => this.#simulateNow(entry))
  }

  async #simulateNow(entry: KernelOperationInput): Promise<{
    readonly ok: boolean
    readonly outcome: 'accepted' | 'rejected'
    readonly rejectionCode: string | null
    readonly rejectionDetail?: string
    readonly conflictRecorded?: true
    readonly events: readonly EmittedKernelEvent[]
    readonly changedTopics: readonly string[]
    readonly stateRoot: string
  }> {
    if (this.#logsDirty) throw new Error('KERNEL_REPLAY_IN_PROGRESS')
    const { onKernelTrace: _trace, publicEvaluations: _memo, ...options } = this.#creationOptions
    const candidate = new TopicKernel({ ...options, cas: this.cas.createOverlay(), fold: false })
    try {
      const inputs: KernelOperationInput[] = []
      let complete = true
      for (const id of this.#lastInputIds) {
        const input = this.#knownInputs.get(id)
        if (input === undefined) { complete = false; break }
        inputs.push(input)
      }
      if (!complete) {
        if (!usesChronologicalInterpretation(this.genesis)) throw new Error('INTERPRETATION_COMPLETE_INPUTS_REQUIRED')
        if (!await candidate.restoreVerifiedFrontier(this.exportVerifiedFrontier())) throw new Error('SIMULATION_BASE_UNAVAILABLE')
        inputs.length = 0
      }
      inputs.push(entry)
      const result = await candidate.materialize(inputs)
      if (result.pendingDependencies.length > 0) {
        const dependency = result.pendingDependencies[0]!
        throw new MissingDependencyError(dependency.slice(dependency.indexOf('/') + 1), 'cas')
      }
      const outcome = result.outcomes.find(item => item.opId === bytesToHex(entry.opId))
      if (outcome === undefined) throw new Error('SIMULATION_COMMAND_UNSELECTED')
      const changedTopics = [...new Set([...this.#topicHashes.keys(), ...candidate.#topicHashes.keys()])]
        .filter(name => this.#topicHashes.get(name) !== candidate.#topicHashes.get(name)).sort()
      return {
        ok: outcome.outcome === 'accepted', outcome: outcome.outcome,
        rejectionCode: outcome.rejectionCode,
        ...(outcome.rejectionDetail === undefined ? {} : { rejectionDetail: outcome.rejectionDetail }),
        ...(outcome.conflictRecorded === true ? { conflictRecorded: true as const } : {}),
        events: outcome.events, changedTopics, stateRoot: candidate.#stateRoot,
      }
    } finally { candidate.dispose() }
  }

  /**
   * Create a deterministic `AdmissionEvaluator` that invokes the log's state-defined
   * `$admission.admit(state, { logId, ops, evidence, pinnedFrontier }, ctx)` function
   * against public control state and available external evidence. Runs identically on
   * browsers, Node agents, and blind Cloudflare Worker hosts.
   */
  createAdmissionEvaluator(): (input: {
    readonly logId: string
    readonly ops: readonly { readonly opId: string; readonly author: string; readonly authorTimestampMs: bigint; readonly visibility: 'public' | 'encrypted'; readonly group?: string; readonly topics?: readonly string[]; readonly envelopeDigests?: readonly string[] }[]
    readonly evidence: readonly unknown[]
    readonly pinnedFrontier?: { readonly closedThroughMs: bigint; readonly stateRoot: string; readonly historyDigest: string; readonly includedOpIds: readonly string[] } | null
  }) => Promise<{
    readonly settlement?: InputSettlement
    readonly settlements?: ReadonlyMap<string, InputSettlement>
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
      const visibleControlTopics = this.genesis.privateLog ? filterPublicTopics(this.#topics) : this.#topics
      this.#admissionMissing.clear()
      // Each checkpoint signs a public `coverageRef`; the module receives the resolved, digest-checked
      // ids by evidence index (`resolvedCoverage`). Missing coverage suspends just that evidence.
      let resolvedCoverage: Record<number, readonly string[]> | undefined
      for (const [index, evidence] of input.evidence.entries()) {
        const checkpoint = (evidence as { readonly payload?: unknown } | null)?.payload
        if (!hasCheckpointCoverage(checkpoint)) continue
        try {
          const ids = await this.#checkpointCoverage(checkpoint)
          resolvedCoverage ??= {}
          resolvedCoverage[index] = ids
        } catch (error) {
          const hash = error instanceof MissingDependencyError ? error.hash
            : error instanceof Error ? /^CAS_BLOB_MISSING_NODE:([0-9a-f]{64})$/u.exec(error.message)?.[1] : undefined
          if (hash !== undefined) this.#admissionMissing.add(`cas/${hash}`)
        }
      }
      const contracts = this.#activeConsensusContracts(visibleControlTopics)
      if (input.evidence.length === 0 && (input.pinnedFrontier === undefined || input.pinnedFrontier === null) &&
          contracts.size === 0 &&
          isStandardAdmissionModule(reducersConfig.imports, binding.module, binding.export ?? 'default', binding.closedImports) &&
          this.genesis.limits.maxMemoryBytes >= STANDARD_TARGET_SKIP_MIN_MEMORY &&
          isOpenScheduleState(visibleControlTopics.$admission)) {
        const fuel = resolveFuel(reducersConfig, binding, this.genesis.limits.maxFuel, '$admission')
        if (fuel.mode === 'unmetered' || fuel.max >= STANDARD_TARGET_SKIP_MIN_FUEL) {
          return {
            closedThroughMs: null,
            includedOpIds: [],
            excludedOpIds: [],
            verifiedEvidenceIndices: [],
            latestCheckpointIndex: null,
            equivocations: [],
          }
        }
      }
      let combinedRaw: (Awaited<ReturnType<SettlementAdmission['evaluate']>>['raw'] & { readonly settlementIds?: Readonly<Record<string, string>> }) | undefined
      let primarySettlement: InputSettlement | null = null
      const verifiedSettlements = new Map<string, InputSettlement>()
      if (contracts.size > 0) {
        const included = new Set<string>()
        const excluded = new Set<string>()
        const verifiedIndices = new Set<number>()
        const equivocations: { readonly signer: string; readonly scopeId?: string; readonly reason: string; readonly detail?: string }[] = []
        const settlementIds: Record<string, string> = {}
        let closedThroughMs: number | null = null
        for (const [scopeKey, contract] of contracts) {
          const verifier = await this.#settlementVerifier(contract)
          const evaluated = await verifier.evaluate(input.evidence, input.ops)
          for (const hash of verifier.missing) this.#admissionMissing.add('cas/' + hash)
          if (evaluated.settlement !== null) {
            verifiedSettlements.set(scopeKey, evaluated.settlement)
            settlementIds[scopeKey] = evaluated.settlement.frontier.id
            if (primarySettlement === null || scopeKey === 'log' || (scopeKey === 'public' && primarySettlement.scope !== 'log')) {
              primarySettlement = evaluated.settlement
            }
          }
          if (evaluated.raw.closedThroughMs !== null && evaluated.raw.closedThroughMs !== undefined) {
            const ms = Number(evaluated.raw.closedThroughMs)
            if (closedThroughMs === null || ms > closedThroughMs) closedThroughMs = ms
          }
          for (const id of evaluated.raw.includedOpIds ?? []) included.add(id)
          for (const id of evaluated.raw.excludedOpIds ?? []) excluded.add(id)
          for (const idx of evaluated.raw.verifiedEvidenceIndices ?? []) verifiedIndices.add(idx)
          for (const eq of evaluated.raw.equivocations ?? []) equivocations.push(eq)
        }
        for (const id of excluded) included.delete(id)
        combinedRaw = {
          closedThroughMs,
          includedOpIds: [...included],
          excludedOpIds: [...excluded],
          verifiedEvidenceIndices: [...verifiedIndices],
          latestCheckpointIndex: null,
          supersededEvidenceIndices: [],
          ...(primarySettlement === null ? {} : { settlementId: primarySettlement.frontier.id }),
          ...(Object.keys(settlementIds).length === 0 ? {} : { settlementIds }),
          equivocations,
        }
      }
      const withCoverage = resolvedCoverage === undefined ? input : { ...input, resolvedCoverage }
      const payload = toJsonSafe(combinedRaw === undefined ? withCoverage : { ...withCoverage, settlement: combinedRaw })
      const res = await this.sandbox.invoke({
      interpretationContext: this.#partitionedInterpretation ? scopedInterpretationContext(this.#executingContext, 'public') : this.#executingContext,
      executionEnvironment: this.genesis.executionEnvironment,
      observationValues: this.observationContext?.values,
      keyExposureValues: this.#keyExposureValues,
        logId: this.logIdHex,
        imports: reducersConfig.imports,
        builtins: reducersConfig.runtime.builtins,
        topicBindings: reducersConfig.topics,
        moduleSpecifier: binding.module,
        exportName: binding.export ?? 'default',
        method: 'admit',
        executionState: this.#executionViewOf(this.#liveExecution, this.#executionState, PUBLIC_PARTITION),
        publicOnly: this.genesis.privateLog,
        state: visibleControlTopics.$admission ?? null,
        payload,
        topics: visibleControlTopics,
        ...(binding.config === undefined ? {} : { config: binding.config }),
        cas: this.cas,
        casPartition: 'public',
        readOnly: true,
        maxMemoryBytes: this.genesis.limits.maxMemoryBytes,
        ...this.#fuelOf(reducersConfig, binding, '$admission'),
      })
      if (!res.ok || res.value === null || typeof res.value !== 'object' || Array.isArray(res.value)) return null
      const value = res.value as Readonly<Record<string, JsonValue>>
      // A sandbox cannot manufacture a verified coverage object. It must accept the exact
      // result of the genesis/epoch-pinned verifier before the host attaches that capability.
      const acceptedSettlements = new Map<string, InputSettlement>()
      const rawIds = value.settlementIds !== null && value.settlementIds !== undefined && typeof value.settlementIds === 'object' && !Array.isArray(value.settlementIds)
        ? value.settlementIds as Readonly<Record<string, JsonValue>> : null
      for (const [scopeKey, s] of verifiedSettlements) {
        if (rawIds?.[scopeKey] === s.frontier.id || (verifiedSettlements.size === 1 && value.settlementId === s.frontier.id)) {
          acceptedSettlements.set(scopeKey, s)
        }
      }
      const acceptedPrimary = primarySettlement !== null && value.settlementId === primarySettlement.frontier.id ? primarySettlement : undefined
      const evaluated = {
        ...value,
        ...(acceptedPrimary === undefined ? {} : { settlement: acceptedPrimary }),
        ...(acceptedSettlements.size === 0 ? {} : { settlements: acceptedSettlements }),
      }
      return evaluated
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
