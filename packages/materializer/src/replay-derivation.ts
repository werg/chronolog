import { bytesToHex, equalBytes, utf8 } from '@chronolog/canonical'
import { computeIncludedSetDigest, decodeRecord, encodeRecord, evaluateAdmission, hasReferencedCheckpointCoverage, hasReplayCheckpointCoverage, type AdmissionEvidence, type AdmissionInclusion, type PinnedFrontier, type ReferencedAdmissionCheckpointPayload, type ReplayAdmissionCheckpointPayload } from '@chronolog/authority'
import {
  canonicalJson, decodeLogGenesis, DEFAULT_RUNTIME_MANIFEST,
  encodeLogGenesis, genesisLogId, isControlTopic, verifySignedOperation,
  type ComputationResult, type JsonValue, type LogGenesis, type SignedOperation,
} from '@chronolog/protocol'
import {
  casRef, computeCasHash, decodeDerivationNode, derivationInputRefs, parseCasRef, putBlobDag,
  putDerivationNode, readBlobDag,
  type CasPartition, type ChronologDerivationNode, type ContentAddressedStore,
} from '@chronolog/records'
import { TopicKernel, compareInputOrder, combineHistoryDigests, computePartitionRoots, computeStateRoot, type KernelOperationInput } from './kernel.js'
import { verifyBranchInitialState, type BranchInitialState } from './branch-bootstrap.js'
import { executionCovered, executionView, hydrateExecutionRead } from './execution-state.js'
import { extendReplayHistory, putCoverage, putReplayHistory, readCoverageIds, readReplayHistory, readReplayHistoryHeaders, type ReplayHistoryHeader, type ReplayHistorySource } from './history.js'
import { decodeMaterializedCache, encodeMaterializedCache, type KernelMaterializedCache } from './materialized-cache.js'
import { MissingDependencyError, type QuickJsSandboxOptions } from './quickjs-sandbox.js'
import type { ClaimVerification } from './claim-verifier.js'

export const REPLAY_RUNTIME = 'chronolog/replay/v1'
const ENGINE_BYTES = utf8(canonicalJson({
  format: 'chronolog-replay-engine/v1',
  runtime: REPLAY_RUNTIME,
  operationOrder: ['authorTimestampMs', 'author', 'opId'],
  protocol: 'chronolog-op/v1',
  state: 'chronolog-state/v2',
  execution: 'chronolog-exec/v2',
  reducerRuntime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue,
}))
export const REPLAY_ENGINE_REF = casRef(computeCasHash(ENGINE_BYTES))
const HASH = /^[0-9a-f]{64}$/u
const MAX_OPERATIONS = 100_000
const MAX_REPLAY_BASE_DEPTH = 64

/**
 * Verification is caller-owned knowledge, never a declaration read from a CAS object. It is the
 * claim-verification vocabulary (`ClaimVerification`): a replay checkpoint is a `state` /
 * `control` derivation claim, accepted by replay or under the page's trust policy.
 */
export interface ReplayCheckpointBase {
  readonly computation: ComputationResult
  readonly verification: ClaimVerification
}

/**
 * A state-only base: a frontier state the caller accepts (a sealed snapshot it adopted, as a
 * claim) without its history. A step on it replays only later operations. Its derivation names
 * the state (`state` input: the frontier cache and its coverage) instead of `base` + cumulative
 * `history`, so a snapshot-booted replica checkpoints, forks and exports without any history.
 */
export interface ReplayStateBase {
  /** Frontier-only cache (no suffix: `orderOpIds` empty). */
  readonly cache: KernelMaterializedCache
  readonly verification: ClaimVerification
}

export interface ReplayDerivationOptions extends QuickJsSandboxOptions {
  /** Exact computations already verified or admitted by this evaluator's caller. */
  readonly trustedReplayBases?: readonly ComputationResult[]
}

interface ReplayContext {
  readonly format: 'chronolog-replay-context/v1'
  readonly scope: 'state' | 'control'
  readonly evidence: readonly AdmissionEvidence[]
  readonly pinnedFrontier: PinnedFrontier | null
}

interface ReplayOutput {
  readonly cache: KernelMaterializedCache
  /** Raw public replay used by admit(), before applying history-admission exclusions. */
  readonly policyCache: KernelMaterializedCache
  readonly excludedOpIds: readonly string[]
}

interface LoadedReplayBase extends ReplayOutput {
  readonly computation: ComputationResult
  readonly historyRef: string
  readonly headers: readonly ReplayHistoryHeader[]
  readonly context: ReplayContext
  /** Ops covered by the accepted state this chain started from (no headers held for them). */
  readonly stateIds: ReadonlySet<string>
  /** That state's `state` input ref, carried forward by every chained step. */
  readonly stateRef?: string
}

interface ReplayResult extends ReplayOutput {
  readonly partitions: ReturnType<TopicKernel['partitionRoots']>
  readonly roots: ReadonlySet<string>
}

export interface ReplayCheckpoint {
  readonly derivation: ComputationResult
  readonly historyRef: string
  readonly cache: KernelMaterializedCache
  readonly snapshot: Pick<KernelMaterializedCache, 'topics' | 'executionState' | 'historyDigest' | 'historyDigests' | 'stateRoot'>
  readonly partitions: ReturnType<TopicKernel['partitionRoots']>
  readonly opIds: readonly string[]
  /** Exact covered signed operations; branch genesis is a separate derivation input. */
  readonly inclusions: readonly AdmissionInclusion[]
}

/** Session-bound compiler input; the owner supplies genesis, CAS, signed facts and runtime. */
export interface ReplayCheckpointRequest {
  readonly inputs: readonly KernelOperationInput[]
  readonly scope: 'state' | 'control'
  readonly base?: ReplayCheckpointBase
  readonly stateBase?: ReplayStateBase
  readonly evidence?: readonly AdmissionEvidence[]
  readonly pinnedFrontier?: PinnedFrontier | null
  readonly throughMs?: bigint
  /** Reuse a settled live replay with the exact same history; otherwise the compiler replays. */
  readonly materialized?: TopicKernel
}

export type ReplayCheckpointCompiler = (request: ReplayCheckpointRequest) => Promise<ReplayCheckpoint>

export interface ReplayCheckpointOptions {
  readonly genesis: LogGenesis | Uint8Array
  readonly cas: ContentAddressedStore
  readonly inputs: readonly KernelOperationInput[]
  readonly signedOperation: (opId: string) => Promise<SignedOperation | null>
  readonly evidence?: readonly AdmissionEvidence[]
  readonly pinnedFrontier?: PinnedFrontier | null
  readonly scope?: 'state' | 'control'
  readonly branchInitialState?: BranchInitialState
  readonly sandboxOptions?: QuickJsSandboxOptions
  /** Resume only from a computation whose state was independently verified or admitted. */
  readonly base?: ReplayCheckpointBase
  /** Or resume from an accepted state without history (exclusive with `base`). */
  readonly stateBase?: ReplayStateBase
  readonly throughMs?: bigint
  readonly materialized?: TopicKernel
}

function computationKey(value: ComputationResult): string {
  if (value === null || typeof value !== 'object' || Object.keys(value).length !== 3 ||
      typeof value.drvRef !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(value.drvRef) ||
      typeof value.outputRef !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(value.outputRef) || value.runtime !== REPLAY_RUNTIME) {
    throw new Error('REPLAY_BASE_INVALID')
  }
  return `${value.drvRef}:${value.outputRef}:${value.runtime}`
}

function operationHeader(input: KernelOperationInput): ReplayHistoryHeader {
  return {
    opId: bytesToHex(input.opId), sourceLogId: bytesToHex(input.core.logId), author: bytesToHex(input.core.author),
    authorTimestampMs: input.core.authorTimestampMs, visibility: input.core.visibility,
    ...(input.core.encryptionContext === undefined ? {} : input.core.encryptionContext),
  }
}

function orderedHeaders(prefix: readonly ReplayHistoryHeader[], suffix: readonly KernelOperationInput[]): readonly ReplayHistoryHeader[] {
  return [...prefix, ...suffix.map(operationHeader)].sort((a, b) =>
    a.authorTimestampMs < b.authorTimestampMs ? -1 : a.authorTimestampMs > b.authorTimestampMs ? 1
      : a.author < b.author ? -1 : a.author > b.author ? 1 : a.opId < b.opId ? -1 : a.opId > b.opId ? 1 : 0)
}

function publicCache(genesis: LogGenesis, cache: KernelMaterializedCache, headers: readonly ReplayHistoryHeader[]): KernelMaterializedCache {
  if (!genesis.privateLog) return cache
  const topics = Object.fromEntries(Object.entries(cache.topics).filter(([topic]) => isControlTopic(topic)))
  const executionState = cache.executionState.public === undefined ? {} : { public: cache.executionState.public }
  const historyDigests = cache.historyDigests.public === undefined ? {} : { public: cache.historyDigests.public }
  const publicHeaders = new Map(headers.filter(header => header.visibility === 'public').map(header => [header.opId, header]))
  const frontierOpIds = cache.frontierOpIds.filter(id => publicHeaders.has(id))
  return {
    ...cache, blindHostMode: true, topics, executionState, stateRoot: computeStateRoot(topics, true, executionState),
    historyDigests, historyDigest: combineHistoryDigests(historyDigests), frontierOpIds,
    frontierMaxTimestampMs: frontierOpIds.reduce((max, id) => publicHeaders.get(id)!.authorTimestampMs > max ? publicHeaders.get(id)!.authorTimestampMs : max, 0n),
    orderOpIds: [], outcomes: [],
  }
}

async function read(cas: ContentAddressedStore, ref: string, partition: CasPartition | 'any', maxBytes = 256 * 1024 * 1024): Promise<Uint8Array> {
  const bytes = await readBlobDag(cas, parseCasRef(ref), partition === 'private' ? 'any' : partition, { maxBytes })
  if (bytes === null) throw new MissingDependencyError(parseCasRef(ref), 'cas')
  return bytes
}

async function blob(cas: ContentAddressedStore, bytes: Uint8Array, partition: CasPartition): Promise<string> {
  return casRef((await putBlobDag(cas, bytes, partition)).hash)
}

async function materialize(kernel: TopicKernel, inputs: readonly KernelOperationInput[], cas: ContentAddressedStore): Promise<void> {
  for (;;) {
    const result = await kernel.materialize(inputs)
    if (result.stuck !== undefined) throw new Error('REPLAY_REDUCER_STUCK')
    if (result.pendingDependencies.length === 0) return
    for (const dependency of result.pendingDependencies) {
      const hash = dependency.slice(dependency.indexOf('/') + 1)
      if (!HASH.test(hash) || !await cas.ensureLoaded(hash, kernel.blindHostMode ? 'public' : 'any')) throw new MissingDependencyError(hash, 'cas')
    }
  }
}

async function replay(
  genesis: LogGenesis, cas: ContentAddressedStore, inputs: readonly KernelOperationInput[], context: ReplayContext,
  sandboxOptions: QuickJsSandboxOptions = {}, branchInitialState?: BranchInitialState, base?: LoadedReplayBase,
): Promise<ReplayResult> {
  const opts = { ...sandboxOptions, genesis, cas, ...(branchInitialState === undefined ? {} : { branchInitialState }) }
  const probe = new TopicKernel({ ...opts, blindHostMode: genesis.privateLog || context.scope === 'control' })
  const kernel = genesis.privateLog || base !== undefined ? new TopicKernel({ ...opts, blindHostMode: context.scope === 'control' }) : probe
  try {
    if (base !== undefined) {
      if (!await probe.restoreSnapshotFrontier(base.policyCache) || !await kernel.restoreSnapshotFrontier(base.cache)) {
        throw new Error('REPLAY_BASE_STATE_INVALID')
      }
    }
    const publicOps = inputs.filter(i => i.core.visibility === 'public')
    await materialize(probe, publicOps, cas)
    await probe.commitExecutionState()
    const policyCache = probe.exportMaterializedCache({ suffix: false })
    const policyRoots = probe.gcRoots({ includeArchive: false })
    const headers = orderedHeaders(base?.headers ?? [], inputs)
    const decision = await evaluateAdmission({
      logId: bytesToHex(genesisLogId(genesis)), ops: headers, policyOps: headers.filter(header => header.visibility === 'public'),
      evidence: context.evidence, pinnedFrontier: context.pinnedFrontier, evaluator: probe.createAdmissionEvaluator(),
    })
    if (base !== undefined) {
      const excluded = new Set(base.excludedOpIds)
      if (base.headers.some(header => excluded.has(header.opId) !== decision.excludedOpIds.has(header.opId))) {
        throw new Error('REPLAY_BASE_ADMISSION_CHANGED')
      }
    }
    await materialize(kernel, inputs.filter(i => !decision.excludedOpIds.has(bytesToHex(i.opId))), cas)
    await kernel.commitExecutionState()
    return {
      cache: kernel.exportMaterializedCache({ suffix: false }), policyCache,
      excludedOpIds: headers.filter(header => decision.excludedOpIds.has(header.opId)).map(header => header.opId).sort(),
      partitions: kernel.partitionRoots(), roots: new Set([...policyRoots, ...kernel.gcRoots({ includeArchive: false })]),
    }
  } finally { probe.dispose(); if (kernel !== probe) kernel.dispose() }
}

async function reuseMaterialized(
  genesis: LogGenesis, inputs: readonly KernelOperationInput[], context: ReplayContext, cas: ContentAddressedStore, kernel: TopicKernel | undefined,
  branchInitialState?: BranchInitialState,
): Promise<ReplayResult | null> {
  if (kernel === undefined || kernel.logIdHex !== bytesToHex(genesisLogId(genesis)) || kernel.blindHostMode !== (context.scope === 'control') ||
      kernel.pendingDependencies.length > 0 || kernel.stuck !== null) return null
  const seed = context.scope === 'control' ? { topics: {}, executionState: {} } : verifyBranchInitialState(genesis, branchInitialState ?? { topics: {}, executionState: {} })
  const initial = genesis.privateLog && context.scope === 'control'
    ? Object.fromEntries(Object.entries(genesis.initialTopics).filter(([topic]) => isControlTopic(topic)))
    : { ...genesis.initialTopics, ...seed.topics }
  const initialExecution = { ...genesis.executionState, ...seed.executionState }
  if (kernel.initialStateRoot !== computeStateRoot(initial, genesis.privateLog, initialExecution)) return null
  const expected: string[] = []
  for (const input of inputs) {
    const partition = genesis.privateLog && input.core.visibility === 'encrypted' ? input.core.encryptionContext!.group : 'public'
    const view = executionView(initialExecution, partition, genesis.privateLog)
    if (!await hydrateExecutionRead(cas, () => executionCovered(cas, view, bytesToHex(input.opId)))) expected.push(bytesToHex(input.opId))
  }
  await kernel.commitExecutionState()
  const cache = kernel.exportMaterializedCache({ suffix: false })
  if (cache.frontierOpIds.length !== expected.length || cache.frontierOpIds.some((id, index) => id !== expected[index])) return null
  const refs = inputs.map(input => ({ opId: bytesToHex(input.opId), author: bytesToHex(input.core.author), authorTimestampMs: input.core.authorTimestampMs, visibility: input.core.visibility }))
  const decision = await evaluateAdmission({
    logId: kernel.logIdHex, ops: refs, policyOps: refs.filter(input => input.visibility === 'public'),
    evidence: context.evidence, pinnedFrontier: context.pinnedFrontier, evaluator: kernel.createAdmissionEvaluator(),
  })
  if (expected.some(id => decision.excludedOpIds.has(id))) return null
  return {
    cache, policyCache: publicCache(genesis, cache, inputs.map(operationHeader)),
    excludedOpIds: refs.filter(ref => decision.excludedOpIds.has(ref.opId)).map(ref => ref.opId).sort(),
    partitions: kernel.partitionRoots(), roots: kernel.gcRoots({ includeArchive: false }),
  }
}

async function storeOutput(cas: ContentAddressedStore, result: ReplayOutput, partition: CasPartition): Promise<string> {
  const { cache, policyCache, excludedOpIds } = result
  const cacheRef = await blob(cas, encodeMaterializedCache(cache), partition)
  const policyCacheRef = await blob(cas, encodeMaterializedCache(policyCache), 'public')
  const links = new Set<string>([parseCasRef(cacheRef), parseCasRef(policyCacheRef)])
  for (const state of [cache, policyCache]) {
    for (const ref of Object.values(state.executionState)) links.add(parseCasRef(ref))
  }
  return casRef(await cas.put(encodeRecord({
    format: 'chronolog-replay-output/v2', logId: cache.logId, cacheRef, policyCacheRef, excludedOpIds,
    stateRoot: cache.stateRoot, historyDigest: cache.historyDigest,
  }), [...links].sort(), partition))
}

interface ReplayOutputRecord {
  readonly format: string; readonly logId: string; readonly cacheRef: string; readonly policyCacheRef: string
  readonly stateRoot: string; readonly historyDigest: string; readonly excludedOpIds: readonly string[]
}

async function readReplayOutputRecord(cas: ContentAddressedStore, outputRef: string, partition: CasPartition | 'any'): Promise<ReplayOutputRecord> {
  const node = decodeRecord<ReplayOutputRecord>(await read(cas, outputRef, partition, 8 * 1024 * 1024))
  if (node.format !== 'chronolog-replay-output/v2' || Object.keys(node).length !== 7 || !HASH.test(node.logId) ||
      !Array.isArray(node.excludedOpIds) || node.excludedOpIds.length > MAX_OPERATIONS ||
      node.excludedOpIds.some((id, index) => typeof id !== 'string' || !HASH.test(id) || (index > 0 && node.excludedOpIds[index - 1]! >= id))) {
    throw new Error('REPLAY_OUTPUT_INVALID')
  }
  return node
}

async function readReplayOutput(cas: ContentAddressedStore, outputRef: string, partition: CasPartition | 'any'): Promise<ReplayOutput> {
  const node = await readReplayOutputRecord(cas, outputRef, partition)
  const cache = decodeMaterializedCache(await read(cas, node.cacheRef, partition))
  const policyCache = decodeMaterializedCache(await read(cas, node.policyCacheRef, 'public'))
  if (cache === null || cache.logId !== node.logId || cache.stateRoot !== node.stateRoot || cache.historyDigest !== node.historyDigest ||
      policyCache === null || policyCache.logId !== node.logId || Object.keys(policyCache.executionState).some(id => id !== 'public')) {
    throw new Error('REPLAY_OUTPUT_INVALID')
  }
  return { cache, policyCache, excludedOpIds: node.excludedOpIds }
}

export async function readReplayCheckpoint(cas: ContentAddressedStore, outputRef: string, partition: CasPartition | 'any' = 'any'): Promise<KernelMaterializedCache> {
  return (await readReplayOutput(cas, outputRef, partition)).cache
}

/** Raw public policy replay at the checkpoint, before its history-admission exclusions. */
export async function readReplayPolicyCheckpoint(cas: ContentAddressedStore, outputRef: string): Promise<KernelMaterializedCache> {
  return (await readReplayOutput(cas, outputRef, 'public')).policyCache
}

/** Resolve public signed coverage without opening signed operation bodies or a private partition. */
export async function readReplayAdmissionCoverage(
  cas: ContentAddressedStore,
  payload: ReplayAdmissionCheckpointPayload | ReferencedAdmissionCheckpointPayload,
  logId: string,
  privateLog: boolean,
): Promise<readonly string[]> {
  computationKey(payload.derivation)
  const closed = payload.closedThroughMs
  if (payload.logId !== logId || payload.inclusions !== undefined ||
      (typeof closed !== 'bigint' && !Number.isSafeInteger(closed))) throw new Error('REPLAY_COVERAGE_INVALID')
  if (hasReferencedCheckpointCoverage(payload)) {
    const ids = await readCoverageIds(cas, payload.coverageRef, 'public')
    if (computeIncludedSetDigest(ids) !== payload.includedSetDigest) throw new Error('REPLAY_COVERAGE_INVALID')
    return ids
  }
  const output = await readReplayOutputRecord(cas, payload.derivation.outputRef, 'public')
  if (output.logId !== logId || output.stateRoot !== payload.stateRoot || output.historyDigest !== payload.historyDigest) {
    throw new Error('REPLAY_COVERAGE_INVALID')
  }
  const cache = decodeMaterializedCache(await read(cas, output.cacheRef, 'public', 16 * 1024 * 1024))
  if (cache === null || cache.logId !== logId || cache.blindHostMode !== privateLog || cache.stateRoot !== payload.stateRoot ||
      cache.historyDigest !== payload.historyDigest || cache.orderOpIds.length !== 0 ||
      cache.frontierOpIds.length > MAX_OPERATIONS || cache.frontierMaxTimestampMs > BigInt(closed) ||
      computeIncludedSetDigest(cache.frontierOpIds) !== payload.includedSetDigest) throw new Error('REPLAY_COVERAGE_INVALID')
  return cache.frontierOpIds
}

async function loadHistory(cas: ContentAddressedStore, historyRef: string, scope: ReplayContext['scope'], partition: CasPartition): Promise<{
  readonly inputs: readonly KernelOperationInput[]; readonly signed: ReadonlyMap<string, SignedOperation>
}> {
  const history = await readReplayHistory(cas, historyRef, partition === 'private' ? 'any' : partition)
  if (scope === 'control' && history.some(item => item.core.visibility !== 'public')) throw new Error('REPLAY_CONTROL_PRIVATE_OPERATION')
  return { inputs: history, signed: new Map(history.map(item => [bytesToHex(item.opId), item.signed])) }
}

async function readContext(cas: ContentAddressedStore, ref: string, partition: CasPartition): Promise<ReplayContext> {
  const context = decodeRecord<ReplayContext>(await read(cas, ref, partition))
  if (context.format !== 'chronolog-replay-context/v1' || (context.scope !== 'state' && context.scope !== 'control') ||
      !Array.isArray(context.evidence) || !Object.hasOwn(context, 'pinnedFrontier') || Object.keys(context).length !== 4) {
    throw new Error('REPLAY_CONTEXT_INVALID')
  }
  return context
}

type ReplayInputs = Readonly<Record<'genesis' | 'operations' | 'history' | 'context' | 'resources', string>> & { readonly origin?: string; readonly base?: string; readonly state?: string }

/**
 * A replay derivation's named inputs. Replay nodes live in the partition of their inputs (the
 * encrypted partition for private state), so they never carry salted inputs.
 */
function validateReplayInputs(drv: ChronologDerivationNode): ReplayInputs {
  let inputs: Readonly<Record<string, string>>
  try { inputs = derivationInputRefs(drv) } catch { throw new Error('REPLAY_ENGINE_UNSUPPORTED') }
  if (drv.profile !== 'chronolog-replay-v1' || drv.fn !== REPLAY_ENGINE_REF || Object.keys(drv.params).length !== 0 || !drv.verifiable ||
      ['genesis', 'operations', 'history', 'context', 'resources'].some(key => typeof inputs[key] !== 'string') ||
      Object.keys(inputs).some(key => !['genesis', 'operations', 'history', 'context', 'resources', 'origin', 'base', 'state'].includes(key)) ||
      (inputs.origin !== undefined && (inputs.base !== undefined || inputs.state !== undefined)) ||
      (inputs.state !== undefined && inputs.base === undefined && inputs.history !== inputs.operations)) {
    throw new Error('REPLAY_ENGINE_UNSUPPORTED')
  }
  return inputs as ReplayInputs
}

async function loadReplayBase(
  cas: ContentAddressedStore, computation: ComputationResult, genesisBytes: Uint8Array, scope: ReplayContext['scope'], partition: CasPartition,
): Promise<LoadedReplayBase> {
  computationKey(computation)
  const drv = decodeDerivationNode(await read(cas, computation.drvRef, partition))
  const named = validateReplayInputs(drv)
  if (!equalBytes(await read(cas, named.genesis, partition), genesisBytes)) throw new Error('REPLAY_BASE_MISMATCH')
  const context = await readContext(cas, named.context, partition)
  if (context.scope !== scope) throw new Error('REPLAY_BASE_SCOPE_MISMATCH')
  const result = await readReplayOutput(cas, computation.outputRef, partition)
  const genesis = decodeLogGenesis(genesisBytes)
  const logId = bytesToHex(genesisLogId(genesis))
  if (result.cache.logId !== logId || result.cache.blindHostMode !== (scope === 'control') ||
      result.policyCache.logId !== logId || result.policyCache.blindHostMode !== (genesis.privateLog || scope === 'control') ||
      result.cache.orderOpIds.length !== 0 || result.policyCache.orderOpIds.length !== 0 ||
      computeStateRoot(result.cache.topics, genesis.privateLog, result.cache.executionState) !== result.cache.stateRoot ||
      computeStateRoot(result.policyCache.topics, genesis.privateLog, result.policyCache.executionState) !== result.policyCache.stateRoot ||
      (genesis.privateLog && Object.keys(result.policyCache.topics).some(topic => !isControlTopic(topic)))) {
    throw new Error('REPLAY_BASE_STATE_INVALID')
  }
  const historyRef = named.history
  const headers = await readReplayHistoryHeaders(cas, historyRef, partition === 'private' ? 'any' : partition)
  const byId = new Map(headers.map(header => [header.opId, header]))
  if (scope === 'control' && headers.some(header => header.visibility !== 'public')) throw new Error('REPLAY_CONTROL_PRIVATE_OPERATION')
  const covered = await coveredStateIds(cas, drv, partition)
  const stateIds = covered.ids
  if (result.excludedOpIds.some(id => !byId.has(id)) ||
      result.cache.frontierOpIds.some(id => !byId.has(id) && !stateIds.has(id)) ||
      result.policyCache.frontierOpIds.some(id => byId.get(id)?.visibility !== 'public' && !stateIds.has(id))) {
    throw new Error('REPLAY_BASE_HISTORY_MISMATCH')
  }
  return { ...result, computation, historyRef, headers, context, stateIds, ...(covered.ref === undefined ? {} : { stateRef: covered.ref }) }
}

/** The policy (public) cache of an accepted state: its public partition on a private log. */
function stateBasePolicyCache(genesis: LogGenesis, cache: KernelMaterializedCache, scope: ReplayContext['scope']): KernelMaterializedCache {
  if (!genesis.privateLog || scope === 'control') return cache
  const topics = Object.fromEntries(Object.entries(cache.topics).filter(([topic]) => isControlTopic(topic)))
  const executionState = cache.executionState.public === undefined ? {} : { public: cache.executionState.public }
  const historyDigests = cache.historyDigests.public === undefined ? {} : { public: cache.historyDigests.public }
  return {
    ...cache, blindHostMode: true, topics, executionState, stateRoot: computeStateRoot(topics, true, executionState),
    historyDigests, historyDigest: combineHistoryDigests(historyDigests), orderOpIds: [], outcomes: [],
  }
}

/** Store `cache` as a `chronolog-replay-state/v1` record (the `state` input format). */
export function putReplayState(cas: ContentAddressedStore, genesis: LogGenesis, cache: KernelMaterializedCache, scope: 'state' | 'control', partition: CasPartition): Promise<string> {
  return storeStateBase(cas, genesis, { cache, verification: 'admitted' }, scope, partition)
}

/** Read a `chronolog-replay-state/v1` record's cache (structure only; callers check its root). */
export async function readReplayState(cas: ContentAddressedStore, ref: string, partition: CasPartition | 'any' = 'any'): Promise<KernelMaterializedCache> {
  const node = decodeRecord<{ readonly format: string; readonly cacheRef: string; readonly stateRoot: string }>(await read(cas, ref, partition))
  const cache = node.format === 'chronolog-replay-state/v1' ? decodeMaterializedCache(await read(cas, node.cacheRef, partition)) : null
  if (cache === null || cache.stateRoot !== node.stateRoot) throw new Error('REPLAY_STATE_BASE_INVALID')
  return cache
}

async function storeStateBase(cas: ContentAddressedStore, genesis: LogGenesis, stateBase: ReplayStateBase, scope: ReplayContext['scope'], partition: CasPartition): Promise<string> {
  const cache = stateBase.cache
  if (cache.orderOpIds.length !== 0 || cache.logId !== bytesToHex(genesisLogId(genesis)) || cache.blindHostMode !== (scope === 'control') ||
      computeStateRoot(cache.topics, genesis.privateLog, cache.executionState) !== cache.stateRoot) throw new Error('REPLAY_STATE_BASE_INVALID')
  const cacheRef = await blob(cas, encodeMaterializedCache(cache), partition)
  const coverage = await putCoverage(cas, cache.frontierOpIds, partition)
  const links = new Set<string>([parseCasRef(cacheRef), parseCasRef(coverage), ...Object.values(cache.executionState).map(ref => parseCasRef(ref))])
  return casRef(await cas.put(encodeRecord({ format: 'chronolog-replay-state/v1', cacheRef, coverage, stateRoot: cache.stateRoot, historyDigest: cache.historyDigest }), [...links].sort(), partition))
}

/**
 * Ops covered by the accepted state a chain started from. Every step chained on a state-based
 * step carries its `state` input forward (next to `base`), so this reads one record, never the chain.
 */
async function coveredStateIds(cas: ContentAddressedStore, drv: ChronologDerivationNode, partition: CasPartition): Promise<{ readonly ids: ReadonlySet<string>; readonly ref?: string }> {
  const named = validateReplayInputs(drv)
  if (named.state === undefined) return { ids: new Set() }
  const node = decodeRecord<{ readonly coverage: string }>(await read(cas, named.state, partition))
  return { ids: new Set(await readCoverageIds(cas, node.coverage, partition === 'private' ? 'any' : partition)), ref: named.state }
}

/** Load a `state` input as a replay base: its cache, derived policy cache, and no prior headers. */
async function loadStateBase(
  cas: ContentAddressedStore, ref: string, genesis: LogGenesis, context: ReplayContext, partition: CasPartition, computation: ComputationResult,
): Promise<LoadedReplayBase> {
  const node = decodeRecord<{ readonly format: string; readonly cacheRef: string; readonly coverage: string; readonly stateRoot: string; readonly historyDigest: string }>(await read(cas, ref, partition))
  if (node.format !== 'chronolog-replay-state/v1' || Object.keys(node).length !== 5) throw new Error('REPLAY_STATE_BASE_INVALID')
  const cache = decodeMaterializedCache(await read(cas, node.cacheRef, partition))
  const covered = await readCoverageIds(cas, node.coverage, partition === 'private' ? 'any' : partition)
  const frontier = cache === null ? [] : [...cache.frontierOpIds].sort()
  if (cache === null || cache.orderOpIds.length !== 0 || cache.logId !== bytesToHex(genesisLogId(genesis)) || cache.blindHostMode !== (context.scope === 'control') ||
      cache.stateRoot !== node.stateRoot || cache.historyDigest !== node.historyDigest ||
      computeStateRoot(cache.topics, genesis.privateLog, cache.executionState) !== cache.stateRoot ||
      covered.length !== frontier.length || covered.some((id, index) => id !== frontier[index])) throw new Error('REPLAY_STATE_BASE_INVALID')
  return { cache, policyCache: stateBasePolicyCache(genesis, cache, context.scope), excludedOpIds: [], computation, historyRef: '', headers: [], context, stateIds: new Set(covered) }
}

async function storeBase(cas: ContentAddressedStore, computation: ComputationResult, partition: CasPartition): Promise<string> {
  computationKey(computation)
  return casRef(await cas.put(encodeRecord({ format: 'chronolog-replay-base/v1', computation }), [parseCasRef(computation.drvRef), parseCasRef(computation.outputRef)], partition))
}

async function readBase(cas: ContentAddressedStore, ref: string, partition: CasPartition): Promise<ComputationResult> {
  const hash = parseCasRef(ref)
  const node = await cas.get(hash, partition === 'private' ? 'any' : partition)
  if (node === null) throw new MissingDependencyError(hash, 'cas')
  const value = decodeRecord<{ readonly format: string; readonly computation: ComputationResult }>(node.bytes)
  if (value.format !== 'chronolog-replay-base/v1' || Object.keys(value).length !== 2) throw new Error('REPLAY_BASE_INVALID')
  computationKey(value.computation)
  const links = [...new Set([parseCasRef(value.computation.drvRef), parseCasRef(value.computation.outputRef)])].sort()
  if (node.links.length !== links.length || node.links.some((link, index) => link !== links[index])) throw new Error('REPLAY_BASE_INVALID')
  return value.computation
}

async function declaredOrigin(cas: ContentAddressedStore, drv: ChronologDerivationNode, partition: CasPartition): Promise<BranchInitialState | undefined> {
  const named = validateReplayInputs(drv)
  if (named.origin === undefined) return undefined
  if (partition !== 'private') throw new Error('REPLAY_PUBLIC_PRIVATE_ORIGIN')
  const origin = decodeRecord<BranchInitialState & { readonly format: string }>(await read(cas, named.origin, partition))
  if (origin.format !== 'chronolog-replay-origin/v2' || origin.topics === null || typeof origin.topics !== 'object' || origin.executionState === null ||
      typeof origin.executionState !== 'object' || Object.keys(origin).length !== 3) throw new Error('REPLAY_ORIGIN_INVALID')
  return { topics: origin.topics, executionState: origin.executionState }
}

async function inheritedOrigin(cas: ContentAddressedStore, computation: ComputationResult, partition: CasPartition): Promise<BranchInitialState | undefined> {
  let current = computation
  for (let depth = 0; depth < MAX_REPLAY_BASE_DEPTH; depth++) {
    const drv = decodeDerivationNode(await read(cas, current.drvRef, partition))
    const origin = await declaredOrigin(cas, drv, partition)
    const base = validateReplayInputs(drv).base
    if (origin !== undefined || base === undefined) return origin
    current = await readBase(cas, base, partition)
  }
  throw new Error('REPLAY_BASE_DEPTH_LIMIT')
}

/**
 * Compile a complete checkpoint from genesis, or compose a verified complete base with a suffix.
 * A late fact or changed prefix admission falls back to full replay only when its signed history
 * is locally available.
 */
export async function createReplayCheckpoint(options: ReplayCheckpointOptions): Promise<ReplayCheckpoint> {
  try { return await compileReplayCheckpoint(options) } catch (error) {
    if (options.base === undefined || !(error instanceof Error) ||
        !['KERNEL_FRONTIER_REWIND', 'REPLAY_BASE_ADMISSION_CHANGED', 'REPLAY_BASE_THROUGH_REWIND'].includes(error.message)) throw error
    const genesisBytes = options.genesis instanceof Uint8Array ? options.genesis : encodeLogGenesis(options.genesis)
    const genesis = decodeLogGenesis(genesisBytes)
    const scope = options.scope ?? 'state'
    const partition = genesis.privateLog && scope === 'state' ? 'private' : 'public'
    const base = await loadReplayBase(options.cas, options.base.computation, genesisBytes, scope, partition)
    const signed = new Map<string, SignedOperation>()
    const inputs: KernelOperationInput[] = []
    let prior: Awaited<ReturnType<typeof loadHistory>> | undefined
    try {
      for (const header of base.headers) {
        if (options.throughMs !== undefined && header.authorTimestampMs > options.throughMs) continue
        let source = await options.signedOperation(header.opId)
        if (source === null) {
          prior ??= await loadHistory(options.cas, base.historyRef, scope, partition)
          source = prior.signed.get(header.opId) ?? null
        }
        if (source === null) throw error
        const verified = await verifySignedOperation(source)
        if (bytesToHex(verified.opId) !== header.opId) throw new Error('REPLAY_OPERATION_ID_MISMATCH', { cause: error })
        signed.set(header.opId, source)
        inputs.push({ core: verified.core, opId: verified.opId, ...verified.core.encryptionContext })
      }
    } catch (missing) {
      if (missing instanceof MissingDependencyError || (missing instanceof Error && missing.message.startsWith('REPLAY_SIGNED_OPERATION_MISSING'))) throw error
      throw missing
    }
    const ids = new Set(base.headers.map(header => header.opId))
    inputs.push(...options.inputs.filter(input => !ids.has(bytesToHex(input.opId))))
    let origin = options.branchInitialState
    if (origin === undefined) {
      try { origin = await inheritedOrigin(options.cas, base.computation, partition) } catch (missing) {
        if (missing instanceof MissingDependencyError) throw error
        throw missing
      }
    }
    const { base: _base, ...fullOptions } = options
    return compileReplayCheckpoint({
      ...fullOptions, inputs,
      evidence: options.evidence ?? base.context.evidence,
      pinnedFrontier: options.pinnedFrontier === undefined ? base.context.pinnedFrontier : options.pinnedFrontier,
      ...(origin === undefined ? {} : { branchInitialState: origin }),
      signedOperation: async id => signed.get(id) ?? await options.signedOperation(id),
    })
  }
}

async function compileReplayCheckpoint(options: ReplayCheckpointOptions): Promise<ReplayCheckpoint> {
  const genesisBytes = options.genesis instanceof Uint8Array ? options.genesis : encodeLogGenesis(options.genesis)
  const genesis = decodeLogGenesis(genesisBytes)
  const scope = options.scope ?? 'state'
  const partition: CasPartition = genesis.privateLog && scope === 'state' ? 'private' : 'public'
  let base: LoadedReplayBase | undefined
  if (options.base !== undefined) {
    if (options.base === null || typeof options.base !== 'object' || Object.keys(options.base).length !== 2 ||
        !['replayed', 'admitted', 'administrator-trusted'].includes(options.base.verification)) throw new Error('REPLAY_BASE_UNVERIFIED')
    base = await loadReplayBase(options.cas, options.base.computation, genesisBytes, scope, partition)
    if (options.throughMs !== undefined && base.headers.some(header => header.authorTimestampMs > options.throughMs!)) throw new Error('REPLAY_BASE_THROUGH_REWIND')
  }
  let stateRef: string | undefined
  if (options.stateBase !== undefined) {
    if (base !== undefined || !['replayed', 'admitted', 'administrator-trusted'].includes(options.stateBase.verification)) throw new Error('REPLAY_BASE_UNVERIFIED')
    stateRef = await storeStateBase(options.cas, genesis, options.stateBase, scope, partition)
    base = await loadStateBase(options.cas, stateRef, genesis, { format: 'chronolog-replay-context/v1', scope, evidence: [], pinnedFrontier: null }, partition,
      { drvRef: stateRef, outputRef: stateRef, runtime: REPLAY_RUNTIME })
  }
  const priorIds = new Set([...(base?.headers.map(header => header.opId) ?? []), ...(base?.stateIds ?? [])])
  const history: ReplayHistorySource[] = [], verifiedInputs: KernelOperationInput[] = []
  const seen = new Set<string>()
  for (const original of options.inputs) {
    const opId = bytesToHex(original.opId)
    if (priorIds.has(opId) || seen.has(opId)) continue
    seen.add(opId)
    const signed = await options.signedOperation(opId)
    if (signed === null) throw new Error(`REPLAY_SIGNED_OPERATION_MISSING:${opId}`)
    const verified = await verifySignedOperation(signed)
    if (!equalBytes(verified.opId, original.opId)) throw new Error('REPLAY_OPERATION_ID_MISMATCH')
    if (scope === 'control' && verified.core.visibility !== 'public') throw new Error('REPLAY_CONTROL_PRIVATE_OPERATION')
    if (options.throughMs !== undefined && verified.core.authorTimestampMs > options.throughMs) continue
    const entry: ReplayHistorySource = { signed, ...verified.core.encryptionContext }
    history.push(entry)
    verifiedInputs.push({ core: verified.core, opId: verified.opId, ...verified.core.encryptionContext })
  }
  if ((base?.headers.length ?? 0) + verifiedInputs.length > MAX_OPERATIONS) throw new Error('REPLAY_OPERATION_LIMIT')
  verifiedInputs.sort(compareInputOrder)
  const context: ReplayContext = {
    format: 'chronolog-replay-context/v1', scope,
    evidence: options.evidence ?? base?.context.evidence ?? [],
    pinnedFrontier: options.pinnedFrontier === undefined ? base?.context.pinnedFrontier ?? null : options.pinnedFrontier,
  }
  if (base !== undefined && stateRef === undefined && verifiedInputs.length === 0 && equalBytes(encodeRecord(context), encodeRecord(base.context))) {
    const roots = computePartitionRoots(base.cache.topics, genesis.privateLog, base.cache.executionState)
    const partitions = Object.fromEntries([...new Set([...Object.keys(roots), ...Object.keys(base.cache.historyDigests)])].sort().map(id => [id, {
      stateRoot: roots[id] ?? null, historyDigest: base.cache.historyDigests[id] ?? null,
    }]))
    const covered = new Set(base.cache.frontierOpIds)
    return {
      derivation: base.computation, historyRef: base.historyRef,
      cache: base.cache, snapshot: base.cache, partitions, opIds: base.cache.frontierOpIds,
      inclusions: orderedHeaders(base.headers, []).filter(header => covered.has(header.opId)).map(header => ({
        opId: header.opId, author: header.author, authorTimestampMs: header.authorTimestampMs,
      })),
    }
  }
  const result = (base === undefined ? await reuseMaterialized(genesis, verifiedInputs, context, options.cas, options.materialized, options.branchInitialState) : null)
    ?? await replay(genesis, options.cas, verifiedInputs, context, options.sandboxOptions, base === undefined ? options.branchInitialState : undefined, base)
  const outputRef = await storeOutput(options.cas, result, partition)
  const operationsRef = await putReplayHistory(options.cas, history, partition)
  // A state-based step's history is its own suffix; its coverage is the state's plus that suffix.
  const historyRef = base === undefined || stateRef !== undefined ? operationsRef : await extendReplayHistory(options.cas, base.historyRef, history, partition)
  await options.cas.put(ENGINE_BYTES, [], partition)
  const resourceRoots = new Set(result.roots)
  for (const { payload } of context.evidence) {
    if (hasReferencedCheckpointCoverage(payload)) resourceRoots.add(parseCasRef(payload.coverageRef))
    else if (hasReplayCheckpointCoverage(payload)) resourceRoots.add(parseCasRef(payload.derivation.outputRef))
  }
  const resourceLinks = [...resourceRoots].filter(hash => options.cas.hasSync(hash, partition === 'public' ? 'public' : 'any')).sort()
  const resourcesRef = casRef(await options.cas.put(encodeRecord({ format: 'chronolog-replay-resources/v1', hashes: resourceLinks }), resourceLinks, partition))
  const namedInputs: Record<string, string> = {
    genesis: await blob(options.cas, genesisBytes, partition),
    operations: operationsRef,
    history: historyRef,
    context: await blob(options.cas, encodeRecord(context), partition),
    resources: resourcesRef,
  }
  if (stateRef !== undefined) namedInputs.state = stateRef
  else if (base !== undefined) {
    namedInputs.base = await storeBase(options.cas, base.computation, partition)
    if (base.stateRef !== undefined) namedInputs.state = base.stateRef
  }
  else if (options.branchInitialState !== undefined && (Object.keys(options.branchInitialState.topics).length > 0 || Object.keys(options.branchInitialState.executionState).length > 0)) {
    if (partition !== 'private') throw new Error('REPLAY_PUBLIC_PRIVATE_ORIGIN')
    namedInputs.origin = await blob(options.cas, encodeRecord({ format: 'chronolog-replay-origin/v2', ...options.branchInitialState }), partition)
  }
  const drv = await putDerivationNode(options.cas, {
    format: 'chronolog-drv/v2', profile: 'chronolog-replay-v1', fn: REPLAY_ENGINE_REF,
    inputs: Object.entries(namedInputs).map(([name, ref]) => ({ name, ref })), params: {},
    limits: { maxMemoryBytes: genesis.limits.maxMemoryBytes, maxFuel: genesis.limits.maxFuel }, verifiable: true,
  }, partition)
  const covered = new Set(result.cache.frontierOpIds)
  return {
    derivation: { drvRef: drv.ref, outputRef, runtime: REPLAY_RUNTIME }, historyRef,
    cache: result.cache, snapshot: result.cache, partitions: result.partitions,
    opIds: result.cache.frontierOpIds,
    inclusions: orderedHeaders(base?.headers ?? [], verifiedInputs).filter(header => covered.has(header.opId)).map(header => ({
      opId: header.opId, author: header.author, authorTimestampMs: header.authorTimestampMs,
    })),
  }
}

/** The registered deterministic runner; ancestor computations are recursively checked by default. */
export function runReplayDerivation(drv: ChronologDerivationNode, cas: ContentAddressedStore, partition: CasPartition, options: ReplayDerivationOptions = {}): Promise<string> {
  const { trustedReplayBases = [], ...sandboxOptions } = options
  const trusted = new Set(trustedReplayBases.map(computationKey))
  return evaluateReplayStep(drv, cas, partition, sandboxOptions, trusted, new Set())
}

async function evaluateReplayStep(
  drv: ChronologDerivationNode, cas: ContentAddressedStore, partition: CasPartition, sandboxOptions: QuickJsSandboxOptions,
  trusted: ReadonlySet<string>, active: Set<string>,
): Promise<string> {
  const named = validateReplayInputs(drv)
  if (!equalBytes(await read(cas, drv.fn, partition), ENGINE_BYTES)) throw new Error('REPLAY_ENGINE_MISMATCH')
  const genesisBytes = await read(cas, named.genesis, partition)
  const genesis = decodeLogGenesis(genesisBytes)
  if (drv.limits.maxMemoryBytes !== genesis.limits.maxMemoryBytes || drv.limits.maxFuel !== genesis.limits.maxFuel) throw new Error('REPLAY_LIMITS_MISMATCH')
  const context = await readContext(cas, named.context, partition)
  if (genesis.privateLog && context.scope === 'state' && partition !== 'private') throw new Error('REPLAY_PRIVATE_PARTITION_REQUIRED')
  let base: LoadedReplayBase | undefined
  if (named.state !== undefined && named.base === undefined) {
    base = await loadStateBase(cas, named.state, genesis, context, partition, { drvRef: named.state, outputRef: named.state, runtime: REPLAY_RUNTIME })
  } else if (named.base !== undefined) {
    const computation = await readBase(cas, named.base, partition)
    const key = computationKey(computation)
    if (active.has(key)) throw new Error('REPLAY_BASE_CYCLE')
    if (active.size >= MAX_REPLAY_BASE_DEPTH) throw new Error('REPLAY_BASE_DEPTH_LIMIT')
    if (!trusted.has(key)) {
      active.add(key)
      try {
        const prior = decodeDerivationNode(await read(cas, computation.drvRef, partition))
        const actual = await evaluateReplayStep(prior, cas, partition, sandboxOptions, trusted, active)
        if (actual !== parseCasRef(computation.outputRef)) throw new Error('REPLAY_BASE_OUTPUT_MISMATCH')
      } finally { active.delete(key) }
    }
    base = await loadReplayBase(cas, computation, genesisBytes, context.scope, partition)
    if (base.stateRef !== named.state) throw new Error('REPLAY_STATE_BASE_MISMATCH')
  }
  const { inputs, signed } = await loadHistory(cas, named.operations, context.scope, partition)
  const priorIds = new Set([...(base?.headers.map(header => header.opId) ?? []), ...(base?.stateIds ?? [])])
  if (inputs.some(input => priorIds.has(bytesToHex(input.opId)))) throw new Error('REPLAY_BASE_DUPLICATE_INPUT')
  const actualHistory = named.base === undefined ? named.operations : await extendReplayHistory(cas, base!.historyRef, inputs.map(input => ({
    signed: signed.get(bytesToHex(input.opId))!, ...input.core.encryptionContext,
  })), partition)
  if (actualHistory !== named.history) throw new Error('REPLAY_HISTORY_MISMATCH')
  const branchInitialState = await declaredOrigin(cas, drv, partition)
  const result = await replay(genesis, cas, inputs, context, sandboxOptions, branchInitialState, base)
  return parseCasRef(await storeOutput(cas, result, partition))
}

/** What a replay derivation starts from and replays (for step commitments and one-step proofs). */
export interface ReplayDerivationShape {
  readonly genesisBytes: Uint8Array
  readonly scope: 'state' | 'control'
  readonly partition: CasPartition
  /** `operations`: the ops this derivation replays (a v3 history root). */
  readonly operationsRef: string
  /** The pre-state: the genesis state (no base), a `state` input's cache, or a `base` output's cache. */
  readonly preState: KernelMaterializedCache | null
  /** Admission context is empty (no evidence, no pinned frontier). */
  readonly openContext: boolean
}

export async function readReplayDerivationShape(cas: ContentAddressedStore, drvRef: string): Promise<ReplayDerivationShape> {
  const drv = decodeDerivationNode(await read(cas, drvRef, 'any'))
  if (drv.profile !== 'chronolog-replay-v1') throw new Error('REPLAY_STEPS_NOT_REPLAY')
  const named = validateReplayInputs(drv)
  const genesisBytes = await read(cas, named.genesis, 'any')
  const genesis = decodeLogGenesis(genesisBytes)
  const context = await readContext(cas, named.context, 'private')
  const partition: CasPartition = genesis.privateLog && context.scope === 'state' ? 'private' : 'public'
  let preState: KernelMaterializedCache | null = null
  if (named.base !== undefined) {
    preState = (await readReplayOutput(cas, (await readBase(cas, named.base, partition)).outputRef, partition)).cache
  } else if (named.state !== undefined) {
    const node = decodeRecord<{ readonly cacheRef: string }>(await read(cas, named.state, partition))
    preState = decodeMaterializedCache(await read(cas, node.cacheRef, partition))
    if (preState === null) throw new Error('REPLAY_STATE_BASE_INVALID')
  }
  return {
    genesisBytes, scope: context.scope, partition, operationsRef: named.operations, preState,
    openContext: context.evidence.length === 0 && context.pinnedFrontier === null && named.origin === undefined,
  }
}
