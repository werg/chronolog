import { bytesToHex, equalBytes, utf8 } from '@chronolog/canonical'
import { decodeRecord, encodeRecord, evaluateAdmission, type AdmissionEvidence, type AdmissionInclusion, type PinnedFrontier } from '@chronolog/authority'
import {
  canonicalJson, decodeLogGenesis, DEFAULT_RUNTIME_MANIFEST,
  encodeLogGenesis, genesisLogId, isControlTopic, verifySignedOperation,
  type ComputationResult, type JsonValue, type LogGenesis, type SignedOperation,
} from '@chronolog/protocol'
import {
  casRef, computeCasHash, ContentAddressedStore, decodeDerivationNode, MemoryBytesStore, parseCasRef, putBlobDag,
  putDerivationNode, readBlobDag,
  type CasNode, type CasPartition, type ChronologDerivationNode,
} from '@chronolog/records'
import { TopicKernel, compareInputOrder, combineHistoryDigests, computePartitionRoots, computeStateRoot, type KernelOperationInput } from './kernel.js'
import { verifyBranchInitialState, type BranchInitialState } from './branch-bootstrap.js'
import { executionCovered, hydrateExecutionRead } from './execution-state.js'
import { extendReplayHistory, putReplayHistory, readReplayHistory, readReplayHistoryHeaders, type ReplayHistoryHeader, type ReplayHistorySource } from './history.js'
import { decodeMaterializedCache, encodeMaterializedCache, type KernelMaterializedCache } from './materialized-cache.js'
import { MissingDependencyError, type QuickJsSandboxOptions } from './quickjs-sandbox.js'
import { REPLAY_IMPLEMENTATION_SHA256 } from './replay-engine.generated.js'

export const REPLAY_RUNTIME = 'chronolog/replay/v1'
const ENGINE_BYTES = utf8(canonicalJson({
  format: 'chronolog-replay-engine/v1', runtime: REPLAY_RUNTIME,
  implementationSha256: REPLAY_IMPLEMENTATION_SHA256,
  operationOrder: ['authorTimestampMs', 'author', 'opId'],
  protocol: 'chronolog-op/v1', state: 'chronolog-state/v2',
  reducerRuntime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue,
}))
export const REPLAY_ENGINE_REF = casRef(computeCasHash(ENGINE_BYTES))
const HASH = /^[0-9a-f]{64}$/u
const MAX_OPERATIONS = 100_000
const PAGE_SIZE = 256
const MAX_REPLAY_BASE_DEPTH = 64

/** Verification is caller-owned knowledge, never a declaration read from a CAS object. */
export interface ReplayCheckpointBase {
  readonly computation: ComputationResult
  readonly verification: 'replayed' | 'admitted' | 'administrator-trusted'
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

interface Dependency { readonly hash: string; readonly partition: CasPartition }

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
}

interface ReplayResult extends ReplayOutput {
  readonly partitions: ReturnType<TopicKernel['partitionRoots']>
  readonly roots: ReadonlySet<string>
}

function computationKey(value: ComputationResult): string {
  if (value === null || typeof value !== 'object' || Object.keys(value).length !== 3 ||
      typeof value.drvRef !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(value.drvRef) ||
      typeof value.outputRef !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(value.outputRef) || value.runtime !== REPLAY_RUNTIME) throw new Error('REPLAY_BASE_INVALID')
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

/**
 * Replay in its own output store. The compiler records actual reads; an evaluator is confined
 * to that declared set. Unrelated CAS contents can affect neither its inputs nor its output.
 */
class ReplayCas extends ContentAddressedStore {
  readonly dependencies = new Map<string, Dependency>()
  constructor(readonly source: ContentAddressedStore, readonly allowed?: Set<string>) {
    super({ store: new MemoryBytesStore(), maxCacheEntries: 100_000, maxCacheBytes: 256 * 1024 * 1024 })
  }
  #record(hash: string, allowedPartition: CasPartition | 'any'): void {
    const partition = allowedPartition === 'any'
      ? (this.source.hasSync(hash, 'public') ? 'public' : 'private') : allowedPartition
    const key = `${partition}:${hash}`
    if (this.allowed !== undefined && !this.allowed.has(key)) throw new Error(`REPLAY_UNDECLARED_DEPENDENCY:${hash}`)
    this.dependencies.set(key, { hash, partition })
    // A declared immutable node grants access to its committed children as they
    // are visited, without eagerly hydrating an entire execution-state map.
    if (this.allowed !== undefined) {
      for (const child of this.source.getSync(hash, partition)?.links ?? []) {
        this.allowed.add(`public:${child}`)
        if (partition === 'private') this.allowed.add(`private:${child}`)
      }
    }
  }
  override getSync(hash: string, partition: CasPartition | 'any' = 'any'): CasNode | null {
    const own = super.getSync(hash, partition)
    if (own !== null) return own
    const value = this.source.getSync(hash, partition)
    if (value !== null) this.#record(hash, partition)
    return value
  }
  override async get(hash: string, partition: CasPartition | 'any' = 'any', options: { readonly cache?: boolean } = {}): Promise<CasNode | null> {
    const own = await super.get(hash, partition, options)
    if (own !== null) return own
    const value = await this.source.get(hash, partition, options)
    if (value !== null) this.#record(hash, partition)
    return value
  }
  override hasSync(hash: string, partition: CasPartition | 'any' = 'any'): boolean {
    if (super.hasSync(hash, partition)) return true
    const present = this.source.hasSync(hash, partition)
    if (present) this.#record(hash, partition)
    return present
  }
  override async getRaw(hash: string, partition: CasPartition | 'any' = 'any'): Promise<Uint8Array | null> {
    const own = await super.getRaw(hash, partition)
    if (own !== null) return own
    const value = await this.source.getRaw(hash, partition)
    if (value !== null) this.#record(hash, partition)
    return value
  }
}

async function read(cas: ContentAddressedStore, ref: string, partition: CasPartition | 'any'): Promise<Uint8Array> {
  const bytes = await readBlobDag(cas, parseCasRef(ref), partition === 'private' ? 'any' : partition, { maxBytes: 256 * 1024 * 1024 })
  if (bytes === null) throw new MissingDependencyError(parseCasRef(ref), 'cas')
  return bytes
}

async function blob(cas: ContentAddressedStore, bytes: Uint8Array, partition: CasPartition): Promise<string> {
  return casRef((await putBlobDag(cas, bytes, partition)).hash)
}

async function paged<T>(cas: ContentAddressedStore, format: string, entries: readonly T[], links: (entry: T) => readonly string[], partition: CasPartition): Promise<string> {
  const pages: string[] = []
  for (let i = 0; i < entries.length; i += PAGE_SIZE) {
    const slice = entries.slice(i, i + PAGE_SIZE)
    pages.push(await cas.put(encodeRecord({ format: `${format}/page`, entries: slice }), [...new Set(slice.flatMap(links))].sort(), partition))
  }
  return casRef(await cas.put(encodeRecord({ format, count: entries.length, pages }), pages, partition))
}

async function unpage<T>(cas: ContentAddressedStore, ref: string, format: string, partition: CasPartition, limit = MAX_OPERATIONS): Promise<T[]> {
  const root = decodeRecord<{ readonly format: string; readonly count: number; readonly pages: readonly string[] }>(await read(cas, ref, partition))
  if (root.format !== format || !Number.isSafeInteger(root.count) || root.count < 0 || root.count > limit ||
      !Array.isArray(root.pages) || root.pages.length !== Math.ceil(root.count / PAGE_SIZE)) throw new Error('REPLAY_MANIFEST_INVALID')
  const entries: T[] = []
  for (const hash of root.pages) {
    if (typeof hash !== 'string' || !HASH.test(hash)) throw new Error('REPLAY_MANIFEST_INVALID')
    const page = decodeRecord<{ readonly format: string; readonly entries: readonly T[] }>(await read(cas, casRef(hash), partition))
    if (page.format !== `${format}/page` || !Array.isArray(page.entries) || page.entries.length !== Math.min(PAGE_SIZE, root.count - entries.length)) throw new Error('REPLAY_MANIFEST_INVALID')
    entries.push(...page.entries as readonly T[])
  }
  return entries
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
  genesis: LogGenesis, cas: ReplayCas, inputs: readonly KernelOperationInput[], context: ReplayContext,
  sandboxOptions: QuickJsSandboxOptions = {}, branchInitialState?: BranchInitialState, base?: LoadedReplayBase,
): Promise<ReplayResult> {
  const opts = { ...sandboxOptions, genesis, cas, ...(branchInitialState === undefined ? {} : { branchInitialState }) }
  const probe = new TopicKernel({ ...opts, blindHostMode: genesis.privateLog || context.scope === 'control' })
  const kernel = genesis.privateLog || base !== undefined ? new TopicKernel({ ...opts, blindHostMode: context.scope === 'control' }) : probe
  try {
    if (base !== undefined) {
      if (!await probe.restoreSnapshotFrontier(base.policyCache) || !await kernel.restoreSnapshotFrontier(base.cache)) throw new Error('REPLAY_BASE_STATE_INVALID')
    }
    const publicOps = inputs.filter(i => i.core.visibility === 'public')
    await materialize(probe, publicOps, cas)
    const policyCache = probe.exportMaterializedCache({ suffix: false })
    const policyRoots = probe.gcRoots()
    const headers = orderedHeaders(base?.headers ?? [], inputs)
    const decision = await evaluateAdmission({
      logId: bytesToHex(genesisLogId(genesis)), ops: headers, policyOps: headers.filter(header => header.visibility === 'public'),
      evidence: context.evidence, pinnedFrontier: context.pinnedFrontier, evaluator: probe.createAdmissionEvaluator(),
    })
    if (base !== undefined) {
      const excluded = new Set(base.excludedOpIds)
      if (base.headers.some(header => excluded.has(header.opId) !== decision.excludedOpIds.has(header.opId))) throw new Error('REPLAY_BASE_ADMISSION_CHANGED')
    }
    await materialize(kernel, inputs.filter(i => !decision.excludedOpIds.has(bytesToHex(i.opId))), cas)
    return {
      cache: kernel.exportMaterializedCache({ suffix: false }), policyCache,
      excludedOpIds: headers.filter(header => decision.excludedOpIds.has(header.opId)).map(header => header.opId).sort(),
      partitions: kernel.partitionRoots(), roots: new Set([...policyRoots, ...kernel.gcRoots()]),
    }
  } finally { probe.dispose(); if (kernel !== probe) kernel.dispose() }
}

async function reuseMaterialized(
  genesis: LogGenesis, inputs: readonly KernelOperationInput[], context: ReplayContext, cas: ReplayCas, kernel: TopicKernel | undefined,
  branchInitialState?: BranchInitialState,
): Promise<Awaited<ReturnType<typeof replay>> | null> {
  if (kernel === undefined || kernel.logIdHex !== bytesToHex(genesisLogId(genesis)) || kernel.blindHostMode !== (context.scope === 'control') || kernel.replayDependencies() === null) return null
  const seed = context.scope === 'control' ? { topics: {}, executionState: {} } : verifyBranchInitialState(genesis, branchInitialState ?? { topics: {}, executionState: {} })
  const initial = genesis.privateLog && context.scope === 'control' ? Object.fromEntries(Object.entries(genesis.initialTopics).filter(([topic]) => isControlTopic(topic)))
    : { ...genesis.initialTopics, ...seed.topics }
  const initialExecution = { ...genesis.executionState, ...seed.executionState }
  if (kernel.initialStateRoot !== computeStateRoot(initial, genesis.privateLog, initialExecution)) return null
  const expected: string[] = []
  for (const input of inputs) {
    const partition = genesis.privateLog && input.core.visibility === 'encrypted' ? input.core.encryptionContext!.group : 'public'
    if (!await hydrateExecutionRead(cas, () => executionCovered(cas, initialExecution, partition, bytesToHex(input.opId)))) expected.push(bytesToHex(input.opId))
  }
  const cache = kernel.exportMaterializedCache({ suffix: false })
  if (cache.frontierOpIds.length !== expected.length || cache.frontierOpIds.some((id, index) => id !== expected[index])) return null
  const refs = inputs.map(input => ({ opId: bytesToHex(input.opId), author: bytesToHex(input.core.author), authorTimestampMs: input.core.authorTimestampMs, visibility: input.core.visibility }))
  const decision = await evaluateAdmission({ logId: kernel.logIdHex, ops: refs, policyOps: refs.filter(input => input.visibility === 'public'), evidence: context.evidence, pinnedFrontier: context.pinnedFrontier, evaluator: kernel.createAdmissionEvaluator() })
  if (expected.some(id => decision.excludedOpIds.has(id))) return null
  const dependencies = kernel.replayDependencies()
  if (dependencies === null) return null
  for (const dependency of dependencies) {
    if (await cas.get(dependency.hash, dependency.partition) === null) throw new MissingDependencyError(dependency.hash, 'cas')
  }
  const current = kernel.exportMaterializedCache({ suffix: false })
  if (current.stateRoot !== cache.stateRoot || current.historyDigest !== cache.historyDigest || current.frontierOpIds.length !== expected.length || current.frontierOpIds.some((id, index) => id !== expected[index])) return null
  return {
    cache: current, policyCache: publicCache(genesis, current, inputs.map(operationHeader)),
    excludedOpIds: refs.filter(ref => decision.excludedOpIds.has(ref.opId)).map(ref => ref.opId).sort(),
    partitions: kernel.partitionRoots(), roots: kernel.gcRoots(),
  }
}

async function persistOutputs(target: ContentAddressedStore, replayCas: ReplayCas, destination: CasPartition): Promise<void> {
  for (const partition of ['public', 'private'] as const) {
    for (const hash of replayCas.listKnownHashes(partition)) {
      const raw = await replayCas.getRaw(hash, partition)
      if (raw === null) continue
      if (destination === 'public' && partition === 'private') throw new Error('REPLAY_PUBLIC_PRIVATE_OUTPUT')
      await target.putRaw(hash, raw, partition)
    }
  }
}

async function output(cas: ContentAddressedStore, result: ReplayOutput, available: ReadonlySet<string>, partition: CasPartition): Promise<string> {
  const { cache, policyCache, excludedOpIds } = result
  const cacheRef = await blob(cas, encodeMaterializedCache(cache), partition)
  const policyCacheRef = await blob(cas, encodeMaterializedCache(policyCache), 'public')
  const roots = new Set<string>()
  const collect = (value: JsonValue): void => {
    if (typeof value === 'string') {
      if (HASH.test(value)) roots.add(value)
      else if (/^cas:sha256-[0-9a-f]{64}$/u.test(value)) roots.add(value.slice(11))
    } else if (Array.isArray(value)) for (const item of value as readonly JsonValue[]) collect(item)
    else if (value !== null && typeof value === 'object') for (const item of Object.values(value)) collect(item)
  }
  for (const state of [cache, policyCache]) {
    for (const value of Object.values(state.topics)) collect(value)
    for (const ref of Object.values(state.executionState)) roots.add(parseCasRef(ref))
  }
  return casRef(await cas.put(encodeRecord({
    format: 'chronolog-replay-output/v2', logId: cache.logId, cacheRef, policyCacheRef, excludedOpIds,
    stateRoot: cache.stateRoot, historyDigest: cache.historyDigest,
  }), [...new Set([parseCasRef(cacheRef), parseCasRef(policyCacheRef), ...[...roots].filter(hash => available.has(hash))])].sort(), partition))
}

async function readReplayOutput(cas: ContentAddressedStore, outputRef: string, partition: CasPartition | 'any'): Promise<ReplayOutput> {
  const node = decodeRecord<{
    readonly format: string; readonly logId: string; readonly cacheRef: string; readonly policyCacheRef: string;
    readonly stateRoot: string; readonly historyDigest: string; readonly excludedOpIds: readonly string[];
  }>(await read(cas, outputRef, partition))
  if (node.format !== 'chronolog-replay-output/v2' || Object.keys(node).length !== 7 || !HASH.test(node.logId) ||
      !Array.isArray(node.excludedOpIds) || node.excludedOpIds.length > MAX_OPERATIONS ||
      node.excludedOpIds.some((id, index) => typeof id !== 'string' || !HASH.test(id) || (index > 0 && node.excludedOpIds[index - 1]! >= id))) throw new Error('REPLAY_OUTPUT_INVALID')
  const cache = decodeMaterializedCache(await read(cas, node.cacheRef, partition))
  const policyCache = decodeMaterializedCache(await read(cas, node.policyCacheRef, 'public'))
  if (cache === null || cache.logId !== node.logId || cache.stateRoot !== node.stateRoot || cache.historyDigest !== node.historyDigest ||
      policyCache === null || policyCache.logId !== node.logId || Object.keys(policyCache.executionState).some(id => id !== 'public')) throw new Error('REPLAY_OUTPUT_INVALID')
  return { cache, policyCache, excludedOpIds: node.excludedOpIds }
}

export async function readReplayCheckpoint(cas: ContentAddressedStore, outputRef: string, partition: CasPartition | 'any' = 'any'): Promise<KernelMaterializedCache> {
  return (await readReplayOutput(cas, outputRef, partition)).cache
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
  readonly evidence?: readonly AdmissionEvidence[]
  readonly pinnedFrontier?: PinnedFrontier | null
  readonly throughMs?: bigint
  /** Reuse a settled live replay with the exact same history; otherwise the compiler replays. */
  readonly materialized?: TopicKernel
}

export type ReplayCheckpointCompiler = (request: ReplayCheckpointRequest) => Promise<ReplayCheckpoint>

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
      !Array.isArray(context.evidence) || !Object.hasOwn(context, 'pinnedFrontier') || Object.keys(context).length !== 4) throw new Error('REPLAY_CONTEXT_INVALID')
  return context
}

function validateReplayInputs(drv: ChronologDerivationNode): void {
  if (drv.profile !== 'chronolog-replay-v1' || drv.builder !== REPLAY_ENGINE_REF || Object.keys(drv.args).length !== 0 ||
      ['genesis', 'operations', 'history', 'context', 'dependencies'].some(key => typeof drv.inputs[key] !== 'string') ||
      Object.keys(drv.inputs).some(key => !['genesis', 'operations', 'history', 'context', 'dependencies', 'origin', 'base'].includes(key)) ||
      (drv.inputs.base !== undefined && drv.inputs.origin !== undefined)) throw new Error('REPLAY_ENGINE_UNSUPPORTED')
}

async function loadReplayBase(
  cas: ContentAddressedStore, computation: ComputationResult, genesisBytes: Uint8Array, scope: ReplayContext['scope'], partition: CasPartition,
): Promise<LoadedReplayBase> {
  computationKey(computation)
  const drv = decodeDerivationNode(await read(cas, computation.drvRef, partition))
  validateReplayInputs(drv)
  if (!equalBytes(await read(cas, drv.inputs.genesis!, partition), genesisBytes)) throw new Error('REPLAY_BASE_MISMATCH')
  const context = await readContext(cas, drv.inputs.context!, partition)
  if (context.scope !== scope) throw new Error('REPLAY_BASE_SCOPE_MISMATCH')
  const result = await readReplayOutput(cas, computation.outputRef, partition)
  const genesis = decodeLogGenesis(genesisBytes)
  const logId = bytesToHex(genesisLogId(genesis))
  if (result.cache.logId !== logId || result.cache.blindHostMode !== (scope === 'control') ||
      result.policyCache.logId !== logId || result.policyCache.blindHostMode !== (genesis.privateLog || scope === 'control') ||
      result.cache.orderOpIds.length !== 0 || result.policyCache.orderOpIds.length !== 0 ||
      computeStateRoot(result.cache.topics, genesis.privateLog, result.cache.executionState) !== result.cache.stateRoot ||
      computeStateRoot(result.policyCache.topics, genesis.privateLog, result.policyCache.executionState) !== result.policyCache.stateRoot ||
      (genesis.privateLog && Object.keys(result.policyCache.topics).some(topic => !isControlTopic(topic)))) throw new Error('REPLAY_BASE_STATE_INVALID')
  const historyRef = drv.inputs.history!
  const headers = await readReplayHistoryHeaders(cas, historyRef, partition === 'private' ? 'any' : partition)
  const byId = new Map(headers.map(header => [header.opId, header]))
  if (scope === 'control' && headers.some(header => header.visibility !== 'public')) throw new Error('REPLAY_CONTROL_PRIVATE_OPERATION')
  if (result.excludedOpIds.some(id => !byId.has(id)) ||
      result.cache.frontierOpIds.some(id => !byId.has(id)) ||
      result.policyCache.frontierOpIds.some(id => byId.get(id)?.visibility !== 'public')) throw new Error('REPLAY_BASE_HISTORY_MISMATCH')
  return { ...result, computation, historyRef, headers, context }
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
  readonly throughMs?: bigint
  readonly materialized?: TopicKernel
}

async function declaredOrigin(cas: ContentAddressedStore, drv: ChronologDerivationNode, partition: CasPartition): Promise<BranchInitialState | undefined> {
  if (drv.inputs.origin === undefined) return undefined
  if (partition !== 'private') throw new Error('REPLAY_PUBLIC_PRIVATE_ORIGIN')
  const origin = decodeRecord<BranchInitialState & { readonly format: string }>(await read(cas, drv.inputs.origin, partition))
  if (origin.format !== 'chronolog-replay-origin/v2' || origin.topics === null || typeof origin.topics !== 'object' || origin.executionState === null ||
      typeof origin.executionState !== 'object' || Object.keys(origin).length !== 3) throw new Error('REPLAY_ORIGIN_INVALID')
  return { topics: origin.topics, executionState: origin.executionState }
}

async function inheritedOrigin(cas: ContentAddressedStore, computation: ComputationResult, partition: CasPartition): Promise<BranchInitialState | undefined> {
  let current = computation
  for (let depth = 0; depth < MAX_REPLAY_BASE_DEPTH; depth++) {
    const drv = decodeDerivationNode(await read(cas, current.drvRef, partition))
    const origin = await declaredOrigin(cas, drv, partition)
    if (origin !== undefined || drv.inputs.base === undefined) return origin
    current = await readBase(cas, drv.inputs.base, partition)
  }
  throw new Error('REPLAY_BASE_DEPTH_LIMIT')
}

/**
 * Compile a complete checkpoint from genesis, or compose a verified complete base with a suffix.
 * A late fact or changed prefix admission falls back to full replay only when its signed history
 * is locally available. An unavailable audit history never becomes authority for a guessed state.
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
  const priorIds = new Set(base?.headers.map(header => header.opId) ?? [])
  const history: ReplayHistorySource[] = [], verifiedInputs: KernelOperationInput[] = []
  const seen = new Set<string>()
  for (const original of options.inputs) {
    const opId = bytesToHex(original.opId)
    // Do this before reading a deferred core or requesting its already compacted signature.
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
  // A verified computation already represents this exact state and admission context. Reusing it
  // keeps repeated exports stable, without growing an empty base chain or requiring old op bodies.
  if (base !== undefined && verifiedInputs.length === 0 && equalBytes(encodeRecord(context), encodeRecord(base.context))) {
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
  const tracked = new ReplayCas(options.cas)
  const result = (base === undefined ? await reuseMaterialized(genesis, verifiedInputs, context, tracked, options.materialized, options.branchInitialState) : null)
    ?? await replay(genesis, tracked, verifiedInputs, context, options.sandboxOptions, base === undefined ? options.branchInitialState : undefined, base)
  // Retained state roots are explicit dependencies even when no reducer reads their bytes.
  for (const hash of [...result.roots].sort()) await tracked.get(hash, partition === 'public' ? 'public' : 'any')
  const dependencies = [...tracked.dependencies.values()]
    .sort((a, b) => `${a.partition}:${a.hash}` < `${b.partition}:${b.hash}` ? -1 : 1)
  if (partition === 'public' && dependencies.some(d => d.partition !== 'public')) throw new Error('REPLAY_PUBLIC_PRIVATE_DEPENDENCY')
  const available = new Set([...dependencies.map(d => d.hash), ...tracked.listKnownHashes('public'), ...tracked.listKnownHashes('private')])
  await persistOutputs(options.cas, tracked, partition)
  const outputRef = await output(options.cas, result, available, partition)
  const operationsRef = await putReplayHistory(options.cas, history, partition)
  const historyRef = base === undefined ? operationsRef : await extendReplayHistory(options.cas, base.historyRef, history, partition)
  const dependencyRef = await paged(options.cas, 'chronolog-replay-dependencies/v1', dependencies, d => [d.hash], partition)
  await options.cas.put(ENGINE_BYTES, [], partition)
  const namedInputs: Record<string, string> = {
    genesis: await blob(options.cas, genesisBytes, partition), operations: operationsRef, history: historyRef,
    context: await blob(options.cas, encodeRecord(context), partition), dependencies: dependencyRef,
  }
  if (base !== undefined) namedInputs.base = await storeBase(options.cas, base.computation, partition)
  else if (options.branchInitialState !== undefined && (Object.keys(options.branchInitialState.topics).length > 0 || Object.keys(options.branchInitialState.executionState).length > 0)) {
    if (partition !== 'private') throw new Error('REPLAY_PUBLIC_PRIVATE_ORIGIN')
    namedInputs.origin = await blob(options.cas, encodeRecord({ format: 'chronolog-replay-origin/v2', ...options.branchInitialState }), partition)
  }
  const drv = await putDerivationNode(options.cas, {
    format: 'chronolog-drv/v1', profile: 'chronolog-replay-v1', builder: REPLAY_ENGINE_REF,
    inputs: namedInputs, args: {}, limits: { maxMemoryBytes: genesis.limits.maxMemoryBytes, maxFuel: genesis.limits.maxFuel },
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
  validateReplayInputs(drv)
  if (!equalBytes(await read(cas, drv.builder, partition), ENGINE_BYTES)) throw new Error('REPLAY_ENGINE_MISMATCH')
  const genesisBytes = await read(cas, drv.inputs.genesis!, partition)
  const genesis = decodeLogGenesis(genesisBytes)
  if (drv.limits.maxMemoryBytes !== genesis.limits.maxMemoryBytes || drv.limits.maxFuel !== genesis.limits.maxFuel) throw new Error('REPLAY_LIMITS_MISMATCH')
  const context = await readContext(cas, drv.inputs.context!, partition)
  if (genesis.privateLog && context.scope === 'state' && partition !== 'private') throw new Error('REPLAY_PRIVATE_PARTITION_REQUIRED')
  let base: LoadedReplayBase | undefined
  if (drv.inputs.base !== undefined) {
    const computation = await readBase(cas, drv.inputs.base, partition)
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
  }
  const { inputs, signed } = await loadHistory(cas, drv.inputs.operations!, context.scope, partition)
  const priorIds = new Set(base?.headers.map(header => header.opId) ?? [])
  if (inputs.some(input => priorIds.has(bytesToHex(input.opId)))) throw new Error('REPLAY_BASE_DUPLICATE_INPUT')
  const actualHistory = base === undefined ? drv.inputs.operations! : await extendReplayHistory(cas, base.historyRef, inputs.map(input => ({
    signed: signed.get(bytesToHex(input.opId))!, ...input.core.encryptionContext,
  })), partition)
  if (actualHistory !== drv.inputs.history) throw new Error('REPLAY_HISTORY_MISMATCH')
  const dependencies = await unpage<Dependency>(cas, drv.inputs.dependencies!, 'chronolog-replay-dependencies/v1', partition)
  const allowed = new Set<string>()
  for (const dep of dependencies) {
    if (!HASH.test(dep.hash) || (dep.partition !== 'public' && dep.partition !== 'private') || (partition === 'public' && dep.partition !== 'public')) throw new Error('REPLAY_DEPENDENCIES_INVALID')
    allowed.add(`${dep.partition}:${dep.hash}`)
  }
  const branchInitialState = await declaredOrigin(cas, drv, partition)
  const local = new ReplayCas(cas, allowed)
  const result = await replay(genesis, local, inputs, context, sandboxOptions, branchInitialState, base)
  const available = new Set([...dependencies.map(d => d.hash), ...local.listKnownHashes('public'), ...local.listKnownHashes('private')])
  await persistOutputs(cas, local, partition)
  return parseCasRef(await output(cas, result, available, partition))
}
