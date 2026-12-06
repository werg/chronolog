import { sandboxOptionsOf } from './sandbox-options.js'
import { observationVerificationBudget } from './observation-limits.js'
import { verifiedKeyExposures } from './key-exposure.js'
import { ObservationContextTracker, type VerifiedObservationContext, observationEvidenceRefs } from './observation-context.js'
import { bytesToHex, equalBytes, utf8 } from '@chronolog/canonical'
import { decodeRecord, encodeRecord, evaluateAdmission, hasCheckpointCoverage, type AdmissionEvidence, type PinnedFrontier } from '@chronolog/authority'
import { type ReplayPartition,
  canonicalJson, decodeLogGenesis, DEFAULT_RUNTIME_MANIFEST,
  encodeLogGenesis, genesisLogId, isControlTopic, verifySignedOperation,
  type ComputationResult, type JsonValue, type LogGenesis, type SignedOperation,
} from '@chronolog/protocol'
import {
  casRef, computeCasHash, decodeDerivationNode, derivationInputRefs, parseCasRef, putBlobDag,
  putDerivationNode, readBlobDag,
  type CasPartition, type ChronologDerivationNode, type ContentAddressedStore, hydrateCasRead
} from '@chronolog/records'
import { TopicKernel, compareInputOrder, combineHistoryDigests, computePartitionRoots, computeStateRoot, type KernelOperationInput, type VerifiedKernelFrontier } from './kernel.js'
import { verifyForkInitialState, type ForkInitialState } from './fork-bootstrap.js'
import { executionCovered, executionView} from './execution-state.js'
import { extendReplayHistory, putReplayHistory, readReplayHistory, readReplayHistoryHeaders, type ReplayHistoryHeader, type ReplayHistorySource } from './history.js'
import { decodeMaterializedCache, encodeMaterializedCache, type KernelMaterializedCache } from './materialized-cache.js'
import { MissingDependencyError, type QuickJsSandboxOptions } from './quickjs-sandbox.js'

export const REPLAY_RUNTIME = 'chronolog/replay/v1'
const ENGINE_BYTES = utf8(canonicalJson({
  format: 'chronolog-replay-engine/v1',
  runtime: REPLAY_RUNTIME,
  operationOrder: ['authorTimestampMs', 'author', 'opId'],
  protocol: 'chronolog-op/v1',
  state: 'chronolog-state/v2',
  execution: 'chronolog-exec/v4',
  history: 'chronolog-history/v4',
  observations: 'chronolog-observation-context/v1',
  ancestry: 'independent-root-replay/v1',
  reducerRuntime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue,
}))
export const REPLAY_ENGINE_REF = casRef(computeCasHash(ENGINE_BYTES))
const HASH = /^[0-9a-f]{64}$/u
const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/u
/** Operations one replay step verifies and replays; a state-based step counts only its suffix. */
const MAX_OPERATIONS = 1_000_000
const MAX_REPLAY_BASE_DEPTH = 64

/** An ancestor computation which the evaluator independently replays before use. */
export interface ReplayCheckpointBase {
  readonly computation: ComputationResult
}

export interface ReplayDerivationOptions extends QuickJsSandboxOptions {
  readonly observationContext?: VerifiedObservationContext
}

interface ReplayContext {
  readonly format: 'chronolog-replay-context/v1'
  readonly partition: ReplayPartition
  readonly evidence: readonly AdmissionEvidence[]
  readonly pinnedFrontier: PinnedFrontier | null
}

interface ReplayOutput {
  readonly cache: KernelMaterializedCache
  /** Raw public replay used by admit(), before applying history-admission exclusions. */
  readonly policyCache: KernelMaterializedCache
  readonly excludedOpIds: readonly string[]
}

interface VerifiedReplayFrontiers {
  readonly state: VerifiedKernelFrontier
  readonly policy: VerifiedKernelFrontier
}
interface VerifiedReplayOutput { readonly hash: string; readonly frontiers: VerifiedReplayFrontiers }

interface LoadedReplayBase extends ReplayOutput {
  readonly frontiers?: VerifiedReplayFrontiers
  readonly computation: ComputationResult
  readonly historyRef: string
  readonly headers: readonly ReplayHistoryHeader[]
  readonly context: ReplayContext

}

interface ReplayResult extends ReplayOutput {
  readonly frontiers: VerifiedReplayFrontiers
  readonly partitions: ReturnType<TopicKernel['partitionRoots']>
  readonly roots: ReadonlySet<string>
}

export interface ReplayCheckpoint {
  readonly derivation: ComputationResult
  readonly historyRef: string
  readonly cache: KernelMaterializedCache
  readonly snapshot: Pick<KernelMaterializedCache, 'topics' | 'executionState' | 'historyDigest' | 'historyDigests' | 'stateRoot'>
  readonly partitions: ReturnType<TopicKernel['partitionRoots']>
  /** Exact covered op ids; fork genesis is a separate derivation input. */
  readonly opIds: readonly string[]
}

/** Session-bound compiler input; the owner supplies genesis, CAS, signed facts and runtime. */
export interface ReplayCheckpointRequest {
  readonly inputs: readonly KernelOperationInput[]
  readonly partition: ReplayPartition
  readonly base?: ReplayCheckpointBase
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
  readonly partition?: ReplayPartition
  readonly forkInitialState?: ForkInitialState
  readonly sandboxOptions?: QuickJsSandboxOptions
  /** Resume from a computation after independently verifying its complete ancestry. */
  readonly base?: ReplayCheckpointBase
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

async function read(cas: ContentAddressedStore, ref: string, casPartition: CasPartition | 'any', maxBytes = 256 * 1024 * 1024): Promise<Uint8Array> {
  const bytes = await readBlobDag(cas, parseCasRef(ref), casPartition === 'private' ? 'any' : casPartition, { maxBytes })
  if (bytes === null) throw new MissingDependencyError(parseCasRef(ref), 'cas')
  return bytes
}

async function blob(cas: ContentAddressedStore, bytes: Uint8Array, casPartition: CasPartition): Promise<string> {
  return casRef((await putBlobDag(cas, bytes, casPartition)).hash)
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
  sandboxOptions: QuickJsSandboxOptions = {}, forkInitialState?: ForkInitialState, base?: LoadedReplayBase, verifiedContext?: VerifiedObservationContext,
): Promise<ReplayResult> {
  const refs = observationEvidenceRefs(context.evidence, bytesToHex(genesisLogId(genesis)))
  if (verifiedContext !== undefined && JSON.stringify(verifiedContext.refs) !== JSON.stringify(refs)) throw new Error('REPLAY_OBSERVATION_CONTEXT_MISMATCH')
  const observationContext = verifiedContext ?? (refs.length === 0 ? undefined : await new ObservationContextTracker().update(refs, { cas, fuelBudget: observationVerificationBudget(genesis.limits.maxFuel), maxMemoryBytes: genesis.limits.maxMemoryBytes, sandboxOptions }, false))
  const opts = { ...sandboxOptionsOf(sandboxOptions), keyExposures: verifiedKeyExposures(context.evidence, bytesToHex(genesisLogId(genesis))), ...(observationContext === undefined ? {} : { observationContext }), genesis, cas, ...(forkInitialState === undefined ? {} : { forkInitialState }) }
  const probe = new TopicKernel({ ...opts, blindHostMode: genesis.privateLog || context.partition === 'public' })
  const kernel = genesis.privateLog || base !== undefined ? new TopicKernel({ ...opts, blindHostMode: context.partition === 'public' }) : probe
  try {
    if (base !== undefined) {
      if (base.frontiers === undefined || !await probe.restoreVerifiedFrontier(base.frontiers.policy) || !await kernel.restoreVerifiedFrontier(base.frontiers.state)) {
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
      frontiers: { state: kernel.exportVerifiedFrontier(), policy: probe.exportVerifiedFrontier() },
      excludedOpIds: headers.filter(header => decision.excludedOpIds.has(header.opId)).map(header => header.opId).sort(),
      partitions: kernel.partitionRoots(), roots: new Set([...policyRoots, ...kernel.gcRoots({ includeArchive: false })]),
    }
  } finally { probe.dispose(); if (kernel !== probe) kernel.dispose() }
}

async function reuseMaterialized(
  genesis: LogGenesis, inputs: readonly KernelOperationInput[], context: ReplayContext, cas: ContentAddressedStore, kernel: TopicKernel | undefined,
  forkInitialState?: ForkInitialState,
): Promise<ReplayResult | null> {
  if (genesis.privateLog && context.partition === 'log') return null
  if (kernel !== undefined && JSON.stringify(kernel.keyExposures) !== JSON.stringify(verifiedKeyExposures(context.evidence, bytesToHex(genesisLogId(genesis))))) return null
  if (kernel !== undefined && JSON.stringify(kernel.observationContext?.refs ?? []) !== JSON.stringify(observationEvidenceRefs(context.evidence, bytesToHex(genesisLogId(genesis))))) return null
  if (kernel === undefined || kernel.logIdHex !== bytesToHex(genesisLogId(genesis)) || kernel.blindHostMode !== (context.partition === 'public') ||
      kernel.pendingDependencies.length > 0 || kernel.stuck !== null) return null
  const seed = context.partition === 'public' ? { topics: {}, executionState: {} } : verifyForkInitialState(genesis, forkInitialState ?? { topics: {}, executionState: {} })
  const initial = genesis.privateLog && context.partition === 'public'
    ? Object.fromEntries(Object.entries(genesis.initialTopics).filter(([topic]) => isControlTopic(topic)))
    : { ...genesis.initialTopics, ...seed.topics }
  const initialExecution = { ...genesis.executionState, ...seed.executionState }
  if (kernel.initialStateRoot !== computeStateRoot(initial, genesis.privateLog, initialExecution)) return null
  const expected: string[] = []
  for (const input of inputs) {
    const executionPartition = genesis.privateLog && input.core.visibility === 'encrypted' ? input.core.encryptionContext!.group : 'public'
    const view = executionView(initialExecution, executionPartition, genesis.privateLog)
    if (!await hydrateCasRead(cas, () => executionCovered(cas, view, bytesToHex(input.opId)))) expected.push(bytesToHex(input.opId))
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
    frontiers: { state: kernel.exportVerifiedFrontier(), policy: kernel.exportVerifiedFrontier() },
    excludedOpIds: refs.filter(ref => decision.excludedOpIds.has(ref.opId)).map(ref => ref.opId).sort(),
    partitions: kernel.partitionRoots(), roots: kernel.gcRoots({ includeArchive: false }),
  }
}

/**
 * The one record of a replayed state (a cut): `chronolog-replay-state/v2` names the materialized
 * cache with its state root and history digest. Replay steps commit to one per chunk, and a
 * replay derivation's output names the one it ends in.
 */
async function storeCut(cas: ContentAddressedStore, cache: KernelMaterializedCache, casPartition: CasPartition): Promise<string> {
  const cacheRef = await blob(cas, encodeMaterializedCache(cache), casPartition)
  const links = new Set<string>([parseCasRef(cacheRef), ...Object.values(cache.executionState).map(ref => parseCasRef(ref))])
  return casRef(await cas.put(encodeRecord({ format: 'chronolog-replay-state/v2', cacheRef, stateRoot: cache.stateRoot, historyDigest: cache.historyDigest }), [...links].sort(), casPartition))
}

interface ReplayCutRecord { readonly format: string; readonly cacheRef: string; readonly stateRoot: string; readonly historyDigest: string }

async function readCutRecord(cas: ContentAddressedStore, ref: string, casPartition: CasPartition | 'any'): Promise<ReplayCutRecord> {
  const node = decodeRecord<ReplayCutRecord>(await read(cas, ref, casPartition))
  if (node.format !== 'chronolog-replay-state/v2' || Object.keys(node).length !== 4 || !CAS_REF.test(node.cacheRef) ||
      !HASH.test(node.stateRoot) || !HASH.test(node.historyDigest)) throw new Error('REPLAY_STATE_INVALID')
  return node
}

async function storeOutput(cas: ContentAddressedStore, result: ReplayResult, casPartition: CasPartition): Promise<string> {
  const { cache, policyCache, excludedOpIds } = result
  const state = await storeCut(cas, cache, casPartition)
  const policyCacheRef = await blob(cas, encodeMaterializedCache(policyCache), 'public')
  const links = new Set<string>([parseCasRef(state), parseCasRef(policyCacheRef), ...Object.values(policyCache.executionState).map(ref => parseCasRef(ref))])
  return casRef(await cas.put(encodeRecord({
    format: 'chronolog-replay-output/v3', logId: cache.logId, state, policyCacheRef, excludedOpIds,
  }), [...links].sort(), casPartition))
}

interface ReplayOutputRecord {
  readonly format: string; readonly logId: string; readonly state: string; readonly policyCacheRef: string
  readonly excludedOpIds: readonly string[]
}

async function readReplayOutputRecord(cas: ContentAddressedStore, outputRef: string, casPartition: CasPartition | 'any'): Promise<ReplayOutputRecord> {
  const node = decodeRecord<ReplayOutputRecord>(await read(cas, outputRef, casPartition))
  if (node.format !== 'chronolog-replay-output/v3' || Object.keys(node).length !== 5 || !HASH.test(node.logId) ||
      !CAS_REF.test(node.state) || !CAS_REF.test(node.policyCacheRef) ||
      !Array.isArray(node.excludedOpIds) || node.excludedOpIds.length > MAX_OPERATIONS ||
      node.excludedOpIds.some((id, index) => typeof id !== 'string' || !HASH.test(id) || (index > 0 && node.excludedOpIds[index - 1]! >= id))) {
    throw new Error('REPLAY_OUTPUT_INVALID')
  }
  return node
}

async function readReplayOutput(cas: ContentAddressedStore, outputRef: string, casPartition: CasPartition | 'any'): Promise<ReplayOutput> {
  const node = await readReplayOutputRecord(cas, outputRef, casPartition)
  const cache = await readReplayState(cas, node.state, casPartition)
  const policyCache = decodeMaterializedCache(await read(cas, node.policyCacheRef, 'public'))
  if (cache.logId !== node.logId ||
      policyCache === null || policyCache.logId !== node.logId || Object.keys(policyCache.executionState).some(id => id !== 'public')) {
    throw new Error('REPLAY_OUTPUT_INVALID')
  }
  return { cache, policyCache, excludedOpIds: node.excludedOpIds }
}

/** A replay derivation's output cut: its `chronolog-replay-state/v2` record, state root and history digest. */
export async function readReplayOutputCut(cas: ContentAddressedStore, outputRef: string, casPartition: CasPartition | 'any' = 'any'): Promise<{
  readonly state: string; readonly stateRoot: string; readonly historyDigest: string
}> {
  const { state } = await readReplayOutputRecord(cas, outputRef, casPartition)
  const cut = await readCutRecord(cas, state, casPartition)
  return { state, stateRoot: cut.stateRoot, historyDigest: cut.historyDigest }
}

export async function readReplayCheckpoint(cas: ContentAddressedStore, outputRef: string, casPartition: CasPartition | 'any' = 'any'): Promise<KernelMaterializedCache> {
  return (await readReplayOutput(cas, outputRef, casPartition)).cache
}

/** Raw public policy replay at the checkpoint, before its history-admission exclusions. */
export async function readReplayPolicyCheckpoint(cas: ContentAddressedStore, outputRef: string): Promise<KernelMaterializedCache> {
  return (await readReplayOutput(cas, outputRef, 'public')).policyCache
}

async function loadHistory(cas: ContentAddressedStore, historyRef: string, partition: ReplayContext['partition'], casPartition: CasPartition): Promise<{
  readonly inputs: readonly KernelOperationInput[]; readonly signed: ReadonlyMap<string, SignedOperation>
}> {
  const history = await readReplayHistory(cas, historyRef, casPartition === 'private' ? 'any' : casPartition)
  if (partition === 'public' && history.some(item => item.core.visibility !== 'public')) throw new Error('REPLAY_CONTROL_PRIVATE_OPERATION')
  return { inputs: history, signed: new Map(history.map(item => [bytesToHex(item.opId), item.signed])) }
}

async function readContext(cas: ContentAddressedStore, ref: string, casPartition: CasPartition, maxBytes?: number): Promise<ReplayContext> {
  const context = decodeRecord<ReplayContext>(await read(cas, ref, casPartition, maxBytes))
  if (context.format !== 'chronolog-replay-context/v1' || (context.partition !== 'log' && context.partition !== 'public') ||
      !Array.isArray(context.evidence) || !Object.hasOwn(context, 'pinnedFrontier') || Object.keys(context).length !== 4) {
    throw new Error('REPLAY_CONTEXT_INVALID')
  }
  return context
}

type ReplayInputs = Readonly<Record<'genesis' | 'operations' | 'history' | 'context' | 'resources', string>> & { readonly origin?: string; readonly base?: string; readonly state?: string }

/**
 * A replay derivation's named inputs. Replay nodes live in the CAS partition of their inputs (the
 * encrypted CAS partition for private state), so they never carry salted inputs.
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
  if (inputs.state !== undefined) throw new Error('REPLAY_STRICT_STATE_BASE_FORBIDDEN')
  return inputs as ReplayInputs
}

async function loadReplayBase(
  cas: ContentAddressedStore, computation: ComputationResult, genesisBytes: Uint8Array, partition: ReplayContext['partition'], casPartition: CasPartition, frontiers?: VerifiedReplayFrontiers,
): Promise<LoadedReplayBase> {
  computationKey(computation)
  const drv = decodeDerivationNode(await read(cas, computation.drvRef, casPartition))
  const named = validateReplayInputs(drv)
  if (!equalBytes(await read(cas, named.genesis, casPartition), genesisBytes)) throw new Error('REPLAY_BASE_MISMATCH')
  const context = await readContext(cas, named.context, casPartition)
  if (context.partition !== partition) throw new Error('REPLAY_BASE_PARTITION_MISMATCH')
  const result = await readReplayOutput(cas, computation.outputRef, casPartition)
  const genesis = decodeLogGenesis(genesisBytes)
  const logId = bytesToHex(genesisLogId(genesis))
  if (result.cache.logId !== logId || result.cache.blindHostMode !== (partition === 'public') ||
      result.policyCache.logId !== logId || result.policyCache.blindHostMode !== (genesis.privateLog || partition === 'public') ||
      result.cache.orderOpIds.length !== 0 || result.policyCache.orderOpIds.length !== 0 ||
      computeStateRoot(result.cache.topics, genesis.privateLog, result.cache.executionState) !== result.cache.stateRoot ||
      computeStateRoot(result.policyCache.topics, genesis.privateLog, result.policyCache.executionState) !== result.policyCache.stateRoot ||
      (genesis.privateLog && Object.keys(result.policyCache.topics).some(topic => !isControlTopic(topic)))) {
    throw new Error('REPLAY_BASE_STATE_INVALID')
  }
  const historyRef = named.history
  const headers = await readReplayHistoryHeaders(cas, historyRef, casPartition === 'private' ? 'any' : casPartition)
  const byId = new Map(headers.map(header => [header.opId, header]))
  if (partition === 'public' && headers.some(header => header.visibility !== 'public')) throw new Error('REPLAY_CONTROL_PRIVATE_OPERATION')
  if (result.excludedOpIds.some(id => !byId.has(id)) ||
      result.cache.frontierOpIds.some(id => !byId.has(id)) ||
      result.policyCache.frontierOpIds.some(id => byId.get(id)?.visibility !== 'public')) {
    throw new Error('REPLAY_BASE_HISTORY_MISMATCH')
  }
  return { ...result, computation, historyRef, headers, context, ...(frontiers === undefined ? {} : { frontiers }) }
}

/** Serialize an intermediate state for step comparison; this does not authenticate it. */
export async function putReplayState(cas: ContentAddressedStore, genesis: LogGenesis, cache: KernelMaterializedCache, partition: ReplayPartition, casPartition: CasPartition): Promise<string> {
  if (cache.orderOpIds.length !== 0 || cache.logId !== bytesToHex(genesisLogId(genesis)) || cache.blindHostMode !== (partition === 'public') ||
      computeStateRoot(cache.topics, genesis.privateLog, cache.executionState) !== cache.stateRoot) throw new Error('REPLAY_STATE_BASE_INVALID')
  return storeCut(cas, cache, casPartition)
}

/** Read a `chronolog-replay-state/v2` record's cache (structure only; callers check its root). */
export async function readReplayState(cas: ContentAddressedStore, ref: string, casPartition: CasPartition | 'any' = 'any'): Promise<KernelMaterializedCache> {
  const node = await readCutRecord(cas, ref, casPartition)
  const cache = decodeMaterializedCache(await read(cas, node.cacheRef, casPartition))
  if (cache === null || cache.stateRoot !== node.stateRoot || cache.historyDigest !== node.historyDigest) throw new Error('REPLAY_STATE_INVALID')
  return cache
}

async function storeBase(cas: ContentAddressedStore, computation: ComputationResult, casPartition: CasPartition): Promise<string> {
  computationKey(computation)
  return casRef(await cas.put(encodeRecord({ format: 'chronolog-replay-base/v1', computation }), [parseCasRef(computation.drvRef), parseCasRef(computation.outputRef)], casPartition))
}

async function readBase(cas: ContentAddressedStore, ref: string, casPartition: CasPartition): Promise<ComputationResult> {
  const hash = parseCasRef(ref)
  const node = await cas.get(hash, casPartition === 'private' ? 'any' : casPartition)
  if (node === null) throw new MissingDependencyError(hash, 'cas')
  const value = decodeRecord<{ readonly format: string; readonly computation: ComputationResult }>(node.bytes)
  if (value.format !== 'chronolog-replay-base/v1' || Object.keys(value).length !== 2) throw new Error('REPLAY_BASE_INVALID')
  computationKey(value.computation)
  const links = [...new Set([parseCasRef(value.computation.drvRef), parseCasRef(value.computation.outputRef)])].sort()
  if (node.links.length !== links.length || node.links.some((link, index) => link !== links[index])) throw new Error('REPLAY_BASE_INVALID')
  return value.computation
}

async function declaredOrigin(cas: ContentAddressedStore, drv: ChronologDerivationNode, casPartition: CasPartition): Promise<ForkInitialState | undefined> {
  const named = validateReplayInputs(drv)
  if (named.origin === undefined) return undefined
  if (casPartition !== 'private') throw new Error('REPLAY_PUBLIC_PRIVATE_ORIGIN')
  const origin = decodeRecord<ForkInitialState & { readonly format: string }>(await read(cas, named.origin, casPartition))
  if (origin.format !== 'chronolog-replay-origin/v2' || origin.topics === null || typeof origin.topics !== 'object' || origin.executionState === null ||
      typeof origin.executionState !== 'object' || Object.keys(origin).length !== 3) throw new Error('REPLAY_ORIGIN_INVALID')
  return { topics: origin.topics, executionState: origin.executionState }
}

async function inheritedOrigin(cas: ContentAddressedStore, computation: ComputationResult, casPartition: CasPartition): Promise<ForkInitialState | undefined> {
  let current = computation
  for (let depth = 0; depth < MAX_REPLAY_BASE_DEPTH; depth++) {
    const drv = decodeDerivationNode(await read(cas, current.drvRef, casPartition))
    const origin = await declaredOrigin(cas, drv, casPartition)
    const base = validateReplayInputs(drv).base
    if (origin !== undefined || base === undefined) return origin
    current = await readBase(cas, base, casPartition)
  }
  throw new Error('REPLAY_BASE_DEPTH_LIMIT')
}

/**
 * Compile a complete checkpoint from genesis, or compose a verified complete base with a suffix.
 * A late fact or changed prefix admission falls back to full replay only when its signed history
 * is locally available.
 */
export async function createReplayCheckpoint(options: ReplayCheckpointOptions): Promise<ReplayCheckpoint> {
  if (Object.hasOwn(options, 'stateBase')) throw new Error('REPLAY_STRICT_STATE_BASE_FORBIDDEN')
  try { return await compileReplayCheckpoint(options) } catch (error) {
    if (options.base === undefined || !(error instanceof Error) ||
        (!(error instanceof MissingDependencyError) && !['KERNEL_FRONTIER_REWIND', 'REPLAY_BASE_ADMISSION_CHANGED', 'REPLAY_BASE_THROUGH_REWIND', 'REPLAY_BASE_STATE_INVALID', 'REPLAY_BASE_DEPTH_LIMIT'].includes(error.message))) throw error
    const genesisBytes = options.genesis instanceof Uint8Array ? options.genesis : encodeLogGenesis(options.genesis)
    const genesis = decodeLogGenesis(genesisBytes)
    const partition = options.partition ?? 'log'
    const casPartition = genesis.privateLog && partition === 'log' ? 'private' : 'public'
    const base = await loadReplayBase(options.cas, options.base.computation, genesisBytes, partition, casPartition)
    const signed = new Map<string, SignedOperation>()
    const inputs: KernelOperationInput[] = []
    let prior: Awaited<ReturnType<typeof loadHistory>> | undefined
    try {
      for (const header of base.headers) {
        if (options.throughMs !== undefined && header.authorTimestampMs > options.throughMs) continue
        let source = await options.signedOperation(header.opId)
        if (source === null) {
          prior ??= await loadHistory(options.cas, base.historyRef, partition, casPartition)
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
    let origin = options.forkInitialState
    if (origin === undefined) {
      try { origin = await inheritedOrigin(options.cas, base.computation, casPartition) } catch (missing) {
        if (missing instanceof MissingDependencyError) throw error
        throw missing
      }
    }
    const { base: _base, ...fullOptions } = options
    return compileReplayCheckpoint({
      ...fullOptions, inputs,
      evidence: options.evidence ?? base.context.evidence,
      pinnedFrontier: options.pinnedFrontier === undefined ? base.context.pinnedFrontier : options.pinnedFrontier,
      ...(origin === undefined ? {} : { forkInitialState: origin }),
      signedOperation: async id => signed.get(id) ?? await options.signedOperation(id),
    })
  }
}

async function compileReplayCheckpoint(options: ReplayCheckpointOptions): Promise<ReplayCheckpoint> {
  const genesisBytes = options.genesis instanceof Uint8Array ? options.genesis : encodeLogGenesis(options.genesis)
  const genesis = decodeLogGenesis(genesisBytes)
  const partition = options.partition ?? 'log'
  const casPartition: CasPartition = genesis.privateLog && partition === 'log' ? 'private' : 'public'
  let base: LoadedReplayBase | undefined
  if (options.base !== undefined) {
    if (options.base === null || typeof options.base !== 'object' || Object.keys(options.base).length !== 1) throw new Error('REPLAY_BASE_INVALID')
    const prior = decodeDerivationNode(await read(options.cas, options.base.computation.drvRef, casPartition))
    const actual = await evaluateReplayStep(prior, options.cas, casPartition, options.sandboxOptions ?? {}, new Set())
    if (actual.hash !== parseCasRef(options.base.computation.outputRef)) throw new Error('REPLAY_BASE_OUTPUT_MISMATCH')
    base = await loadReplayBase(options.cas, options.base.computation, genesisBytes, partition, casPartition, actual.frontiers)
    if (options.throughMs !== undefined && base.headers.some(header => header.authorTimestampMs > options.throughMs!)) throw new Error('REPLAY_BASE_THROUGH_REWIND')
  }
  const priorIds = new Set(base?.headers.map(header => header.opId) ?? [])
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
    if (partition === 'public' && verified.core.visibility !== 'public') throw new Error('REPLAY_CONTROL_PRIVATE_OPERATION')
    if (options.throughMs !== undefined && verified.core.authorTimestampMs > options.throughMs) continue
    const entry: ReplayHistorySource = { signed, ...verified.core.encryptionContext }
    history.push(entry)
    verifiedInputs.push({ core: verified.core, opId: verified.opId, ...verified.core.encryptionContext })
  }
  if (verifiedInputs.length > MAX_OPERATIONS) throw new Error('REPLAY_OPERATION_LIMIT')
  verifiedInputs.sort(compareInputOrder)
  const context: ReplayContext = {
    format: 'chronolog-replay-context/v1', partition,
    evidence: options.evidence ?? base?.context.evidence ?? [],
    pinnedFrontier: options.pinnedFrontier === undefined ? base?.context.pinnedFrontier ?? null : options.pinnedFrontier,
  }
  if (base !== undefined && verifiedInputs.length === 0 && equalBytes(encodeRecord(context), encodeRecord(base.context))) {
    const roots = computePartitionRoots(base.cache.topics, genesis.privateLog, base.cache.executionState)
    const partitions = Object.fromEntries([...new Set([...Object.keys(roots), ...Object.keys(base.cache.historyDigests)])].sort().map(id => [id, {
      stateRoot: roots[id] ?? null, historyDigest: base.cache.historyDigests[id] ?? null,
    }]))
    return {
      derivation: base.computation, historyRef: base.historyRef,
      cache: base.cache, snapshot: base.cache, partitions, opIds: base.cache.frontierOpIds,
    }
  }
  const result = (base === undefined ? await reuseMaterialized(genesis, verifiedInputs, context, options.cas, options.materialized, options.forkInitialState) : null)
    ?? await replay(genesis, options.cas, verifiedInputs, context, options.sandboxOptions, base === undefined ? options.forkInitialState : undefined, base)
  const outputRef = await storeOutput(options.cas, result, casPartition)
  const operationsRef = await putReplayHistory(options.cas, history, casPartition)
  // A state-based step's history is its own suffix; its coverage is the state's plus that suffix.
  const historyRef = base === undefined ? operationsRef : await extendReplayHistory(options.cas, base.historyRef, history, casPartition)
  await options.cas.put(ENGINE_BYTES, [], casPartition)
  const resourceRoots = new Set(result.roots)
  for (const ref of observationEvidenceRefs(context.evidence, bytesToHex(genesisLogId(genesis)))) resourceRoots.add(parseCasRef(ref))
  for (const { payload } of context.evidence) if (hasCheckpointCoverage(payload)) resourceRoots.add(parseCasRef(payload.coverageRef))
  const resourceLinks = [...resourceRoots].filter(hash => options.cas.hasSync(hash, casPartition === 'public' ? 'public' : 'any')).sort()
  const resourcesRef = casRef(await options.cas.put(encodeRecord({ format: 'chronolog-replay-resources/v1', hashes: resourceLinks }), resourceLinks, casPartition))
  const namedInputs: Record<string, string> = {
    genesis: await blob(options.cas, genesisBytes, casPartition),
    operations: operationsRef,
    history: historyRef,
    context: await blob(options.cas, encodeRecord(context), casPartition),
    resources: resourcesRef,
  }
  if (base !== undefined) namedInputs.base = await storeBase(options.cas, base.computation, casPartition)
  else if (options.forkInitialState !== undefined && (Object.keys(options.forkInitialState.topics).length > 0 || Object.keys(options.forkInitialState.executionState).length > 0)) {
    if (casPartition !== 'private') throw new Error('REPLAY_PUBLIC_PRIVATE_ORIGIN')
    namedInputs.origin = await blob(options.cas, encodeRecord({ format: 'chronolog-replay-origin/v2', ...options.forkInitialState }), casPartition)
  }
  const drv = await putDerivationNode(options.cas, {
    format: 'chronolog-drv/v2', profile: 'chronolog-replay-v1', fn: REPLAY_ENGINE_REF,
    inputs: Object.entries(namedInputs).map(([name, ref]) => ({ name, ref })), params: {},
    limits: { maxMemoryBytes: genesis.limits.maxMemoryBytes, maxFuel: genesis.limits.maxFuel }, verifiable: true,
  }, casPartition)
  return {
    derivation: { drvRef: drv.ref, outputRef, runtime: REPLAY_RUNTIME }, historyRef,
    cache: result.cache, snapshot: result.cache, partitions: result.partitions,
    /** Exact covered op ids (the frontier); a checkpoint stores them with `putCoverage`. */
    opIds: result.cache.frontierOpIds,
  }
}

/** The registered deterministic runner; ancestor computations are recursively checked by default. */
export function runReplayDerivation(drv: ChronologDerivationNode, cas: ContentAddressedStore, casPartition: CasPartition, options: ReplayDerivationOptions = {}): Promise<string> {
  const { observationContext, ...sandboxOptions } = options
  return evaluateReplayStep(drv, cas, casPartition, sandboxOptions, new Set(), observationContext).then(result => result.hash)
}

async function evaluateReplayStep(
  drv: ChronologDerivationNode, cas: ContentAddressedStore, casPartition: CasPartition, sandboxOptions: QuickJsSandboxOptions,
  active: Set<string>, observationContext?: VerifiedObservationContext,
): Promise<VerifiedReplayOutput> {
  const named = validateReplayInputs(drv)
  if (named.state !== undefined) throw new Error('REPLAY_STRICT_STATE_BASE_FORBIDDEN')
  if (!equalBytes(await read(cas, drv.fn, casPartition), ENGINE_BYTES)) throw new Error('REPLAY_ENGINE_MISMATCH')
  const genesisBytes = await read(cas, named.genesis, casPartition)
  const genesis = decodeLogGenesis(genesisBytes)
  // A fork origin authenticates a genesis rewrite, but this runner does not independently
  // verify its source computation. Neither a signed origin nor its state hash supplies that proof.
  if (genesis.fork !== undefined || named.origin !== undefined) throw new Error('REPLAY_STRICT_FORK_PROVENANCE_UNSUPPORTED')
  if (drv.limits.maxMemoryBytes !== genesis.limits.maxMemoryBytes || drv.limits.maxFuel !== genesis.limits.maxFuel) throw new Error('REPLAY_LIMITS_MISMATCH')
  const context = await readContext(cas, named.context, casPartition)
  if (genesis.privateLog && context.partition === 'log' && casPartition !== 'private') throw new Error('REPLAY_PRIVATE_PARTITION_REQUIRED')
  let base: LoadedReplayBase | undefined
  if (named.base !== undefined) {
    const computation = await readBase(cas, named.base, casPartition)
    const key = computationKey(computation)
    if (active.has(key)) throw new Error('REPLAY_BASE_CYCLE')
    if (active.size >= MAX_REPLAY_BASE_DEPTH) throw new Error('REPLAY_BASE_DEPTH_LIMIT')
    active.add(key)
    try {
      const prior = decodeDerivationNode(await read(cas, computation.drvRef, casPartition))
      const actual = await evaluateReplayStep(prior, cas, casPartition, sandboxOptions, active)
      if (actual.hash !== parseCasRef(computation.outputRef)) throw new Error('REPLAY_BASE_OUTPUT_MISMATCH')
      base = await loadReplayBase(cas, computation, genesisBytes, context.partition, casPartition, actual.frontiers)
    } finally { active.delete(key) }
  }
  const { inputs, signed } = await loadHistory(cas, named.operations, context.partition, casPartition)
  const priorIds = new Set(base?.headers.map(header => header.opId) ?? [])
  if (inputs.some(input => priorIds.has(bytesToHex(input.opId)))) throw new Error('REPLAY_BASE_DUPLICATE_INPUT')
  const actualHistory = named.base === undefined ? named.operations : await extendReplayHistory(cas, base!.historyRef, inputs.map(input => ({
    signed: signed.get(bytesToHex(input.opId))!, ...input.core.encryptionContext,
  })), casPartition)
  if (actualHistory !== named.history) throw new Error('REPLAY_HISTORY_MISMATCH')
  const forkInitialState = await declaredOrigin(cas, drv, casPartition)
  const result = await replay(genesis, cas, inputs, context, sandboxOptions, forkInitialState, base, observationContext)
  return { hash: parseCasRef(await storeOutput(cas, result, casPartition)), frontiers: result.frontiers }
}

/** What a replay derivation starts from and replays (for step commitments and one-step proofs). */
export interface ReplayDerivationShape {
  readonly genesisBytes: Uint8Array
  readonly partition: ReplayPartition
  readonly casPartition: CasPartition
  /** `operations`: the ops this derivation replays (a v3 history root). */
  readonly operationsRef: string
  readonly base?: ComputationResult
  /** Claimed transition pre-state, not an independently verified log-state boundary. */
  readonly preState: KernelMaterializedCache | null
  /** Admission context is empty (no evidence, no pinned frontier). */
  readonly openContext: boolean
  readonly observationOnlyContext: boolean
  readonly observationRefs: readonly string[]
}

export async function readReplayDerivationShape(cas: ContentAddressedStore, drvRef: string, options: { readonly publicMetadataLimit?: number } = {}): Promise<ReplayDerivationShape> {
  const metadataPartition = options.publicMetadataLimit === undefined ? 'any' : 'public'
  const drv = decodeDerivationNode(await read(cas, drvRef, metadataPartition, options.publicMetadataLimit))
  if (drv.profile !== 'chronolog-replay-v1') throw new Error('REPLAY_STEPS_NOT_REPLAY')
  const named = validateReplayInputs(drv)
  if (options.publicMetadataLimit !== undefined && (named.base !== undefined || named.state !== undefined || named.origin !== undefined)) throw new Error('OBSERVATION_KERNEL_ANCESTRY_UNSUPPORTED')
  const genesisBytes = await read(cas, named.genesis, metadataPartition, options.publicMetadataLimit)
  const genesis = decodeLogGenesis(genesisBytes)
  const context = await readContext(cas, named.context, options.publicMetadataLimit === undefined ? 'private' : 'public', options.publicMetadataLimit)
  const casPartition: CasPartition = genesis.privateLog && context.partition === 'log' ? 'private' : 'public'
  let preState: KernelMaterializedCache | null = null
  const base = named.base === undefined ? undefined : await readBase(cas, named.base, casPartition)
  if (base !== undefined) {
    preState = (await readReplayOutput(cas, base.outputRef, casPartition)).cache
  }
  return {
    genesisBytes, partition: context.partition, casPartition, operationsRef: named.operations, preState, ...(base === undefined ? {} : { base }),
    observationRefs: observationEvidenceRefs(context.evidence, bytesToHex(genesisLogId(genesis))),
    observationOnlyContext: context.pinnedFrontier === null && named.origin === undefined && context.evidence.every(e => observationEvidenceRefs([e], bytesToHex(genesisLogId(genesis))).length === 1),
    openContext: context.evidence.length === 0 && context.pinnedFrontier === null && named.origin === undefined,
  }
}
