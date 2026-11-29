import { bytesToHex, equalBytes, utf8 } from '@chronolog/canonical'
import { decodeRecord, encodeRecord, evaluateAdmission, type AdmissionEvidence, type AdmissionInclusion, type PinnedFrontier } from '@chronolog/authority'
import {
  canonicalJson, decodeLogGenesis, DEFAULT_RUNTIME_MANIFEST,
  encodeLogGenesis, genesisLineage, genesisLogId, isControlTopic, verifySignedOperation,
  type ComputationResult, type JsonValue, type LogGenesis, type SignedOperation,
} from '@chronolog/protocol'
import {
  casRef, computeCasHash, ContentAddressedStore, decodeDerivationNode, MemoryBytesStore, parseCasRef, putBlobDag,
  putDerivationNode, readBlobDag,
  type CasNode, type CasPartition, type ChronologDerivationNode,
} from '@chronolog/records'
import { TopicKernel, compareInputOrder, computeStateRoot, type KernelOperationInput } from './kernel.js'
import { verifyBranchInitialTopics } from './branch-bootstrap.js'
import { putReplayHistory, readReplayHistory, type ReplayHistorySource } from './history.js'
import { decodeMaterializedCache, encodeMaterializedCache, type KernelMaterializedCache } from './materialized-cache.js'
import { MissingDependencyError, type QuickJsSandboxOptions } from './quickjs-sandbox.js'

export const REPLAY_RUNTIME = 'chronolog/replay/v1'
const ENGINE_BYTES = utf8(canonicalJson({
  format: 'chronolog-replay-engine/v1', runtime: REPLAY_RUNTIME,
  operationOrder: ['authorTimestampMs', 'author', 'opId'],
  protocol: 'chronolog-op/v1', state: 'chronolog/state/v4',
  reducerRuntime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue,
}))
export const REPLAY_ENGINE_REF = casRef(computeCasHash(ENGINE_BYTES))
const HASH = /^[0-9a-f]{64}$/u
const MAX_OPERATIONS = 100_000
const PAGE_SIZE = 256

interface ReplayContext {
  readonly format: 'chronolog-replay-context/v1'
  readonly scope: 'state' | 'control'
  readonly evidence: readonly AdmissionEvidence[]
  readonly pinnedFrontier: PinnedFrontier | null
}

interface Dependency { readonly hash: string; readonly partition: CasPartition }

/**
 * Replay in its own output store. The compiler records actual reads; an evaluator is confined
 * to that declared set. Unrelated CAS contents can affect neither its inputs nor its output.
 */
class ReplayCas extends ContentAddressedStore {
  readonly dependencies = new Map<string, Dependency>()
  constructor(readonly source: ContentAddressedStore, readonly allowed?: ReadonlySet<string>) {
    super({ store: new MemoryBytesStore(), maxCacheEntries: 100_000, maxCacheBytes: 256 * 1024 * 1024 })
  }
  #record(hash: string, allowedPartition: CasPartition | 'any'): void {
    const partition = allowedPartition === 'any'
      ? (this.source.hasSync(hash, 'public') ? 'public' : 'private') : allowedPartition
    const key = `${partition}:${hash}`
    if (this.allowed !== undefined && !this.allowed.has(key)) throw new Error(`REPLAY_UNDECLARED_DEPENDENCY:${hash}`)
    this.dependencies.set(key, { hash, partition })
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
  const bytes = await readBlobDag(cas, parseCasRef(ref), partition, { maxBytes: 256 * 1024 * 1024 })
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
  sandboxOptions: QuickJsSandboxOptions = {}, branchInitialTopics?: Readonly<Record<string, JsonValue>>,
): Promise<{ readonly cache: KernelMaterializedCache; readonly partitions: ReturnType<TopicKernel['partitionRoots']>; readonly roots: ReadonlySet<string>; readonly consumedSourceOpIds: readonly string[] }> {
  const opts = { ...sandboxOptions, genesis, cas, ...(branchInitialTopics === undefined ? {} : { branchInitialTopics }) }
  const probe = new TopicKernel({ ...opts, blindHostMode: genesis.privateLog })
  const kernel = genesis.privateLog ? new TopicKernel({ ...opts, blindHostMode: context.scope === 'control' }) : probe
  try {
    const publicOps = inputs.filter(i => i.core.visibility === 'public')
    await materialize(probe, publicOps, cas)
    const refs = (ops: readonly KernelOperationInput[]) => ops.map(i => ({
      opId: bytesToHex(i.opId), author: bytesToHex(i.core.author),
      authorTimestampMs: i.core.authorTimestampMs, visibility: i.core.visibility,
    }))
    const decision = await evaluateAdmission({
      logId: bytesToHex(genesisLogId(genesis)), ops: refs(inputs), policyOps: refs(publicOps),
      evidence: context.evidence, pinnedFrontier: context.pinnedFrontier, evaluator: probe.createAdmissionEvaluator(),
    })
    await materialize(kernel, inputs.filter(i => !decision.excludedOpIds.has(bytesToHex(i.opId))), cas)
    await kernel.commitSeenOpsRoot()
    return { cache: kernel.exportMaterializedCache({ suffix: false }), partitions: kernel.partitionRoots(), roots: kernel.gcRoots(), consumedSourceOpIds: kernel.consumedSourceOpIds }
  } finally { probe.dispose(); if (kernel !== probe) kernel.dispose() }
}

async function reuseMaterialized(
  genesis: LogGenesis, inputs: readonly KernelOperationInput[], context: ReplayContext, cas: ReplayCas, kernel: TopicKernel | undefined,
  branchInitialTopics?: Readonly<Record<string, JsonValue>>,
): Promise<Awaited<ReturnType<typeof replay>> | null> {
  if (kernel === undefined || kernel.logIdHex !== bytesToHex(genesisLogId(genesis)) || kernel.blindHostMode !== (context.scope === 'control') || kernel.replayDependencies() === null) return null
  const initial = context.scope === 'control' ? Object.fromEntries(Object.entries(genesis.initialTopics).filter(([topic]) => isControlTopic(topic)))
    : { ...genesis.initialTopics, ...verifyBranchInitialTopics(genesis, branchInitialTopics ?? {}) }
  if (kernel.initialStateRoot !== computeStateRoot(initial, genesis.privateLog)) return null
  const excluded = new Set(genesisLineage(genesis).excludedOpIds)
  const expected = inputs.filter(input => !excluded.has(bytesToHex(input.opId))).map(input => bytesToHex(input.opId))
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
  await kernel.commitSeenOpsRoot()
  const current = kernel.exportMaterializedCache({ suffix: false })
  if (current.stateRoot !== cache.stateRoot || current.historyDigest !== cache.historyDigest || current.frontierOpIds.length !== expected.length || current.frontierOpIds.some((id, index) => id !== expected[index])) return null
  return { cache: current, partitions: kernel.partitionRoots(), roots: kernel.gcRoots(), consumedSourceOpIds: kernel.consumedSourceOpIds }
}

async function persistOutputs(target: ContentAddressedStore, replayCas: ReplayCas, destination: CasPartition): Promise<void> {
  for (const partition of ['public', 'private'] as const) {
    for (const hash of replayCas.listKnownHashes(partition)) {
      const raw = await replayCas.getRaw(hash, partition)
      if (raw !== null) await target.putRaw(hash, raw, destination)
    }
  }
}

async function output(cas: ContentAddressedStore, cache: KernelMaterializedCache, available: ReadonlySet<string>, partition: CasPartition): Promise<string> {
  const cacheRef = await blob(cas, encodeMaterializedCache(cache), partition)
  const roots = new Set<string>()
  const collect = (value: JsonValue): void => {
    if (typeof value === 'string') {
      if (HASH.test(value)) roots.add(value)
      else if (/^cas:sha256-[0-9a-f]{64}$/u.test(value)) roots.add(value.slice(11))
    } else if (Array.isArray(value)) for (const item of value as readonly JsonValue[]) collect(item)
    else if (value !== null && typeof value === 'object') for (const item of Object.values(value)) collect(item)
  }
  for (const value of Object.values(cache.topics)) collect(value)
  return casRef(await cas.put(encodeRecord({
    format: 'chronolog-replay-output/v1', logId: cache.logId, cacheRef,
    stateRoot: cache.stateRoot, historyDigest: cache.historyDigest, seenOpsRoot: cache.seenOpsRoot,
  }), [...new Set([parseCasRef(cacheRef), cache.seenOpsRoot, ...[...roots].filter(hash => available.has(hash))])].sort(), partition))
}

export async function readReplayCheckpoint(cas: ContentAddressedStore, outputRef: string, partition: CasPartition | 'any' = 'any'): Promise<KernelMaterializedCache> {
  const node = decodeRecord<{ readonly format: string; readonly logId: string; readonly cacheRef: string; readonly stateRoot: string; readonly historyDigest: string; readonly seenOpsRoot: string }>(await read(cas, outputRef, partition))
  if (node.format !== 'chronolog-replay-output/v1') throw new Error('REPLAY_OUTPUT_INVALID')
  const cache = decodeMaterializedCache(await read(cas, node.cacheRef, partition))
  if (cache === null || cache.logId !== node.logId || cache.stateRoot !== node.stateRoot || cache.historyDigest !== node.historyDigest || cache.seenOpsRoot !== node.seenOpsRoot) throw new Error('REPLAY_OUTPUT_INVALID')
  return cache
}

export interface ReplayCheckpoint {
  readonly derivation: ComputationResult
  readonly historyRef: string
  readonly cache: KernelMaterializedCache
  readonly snapshot: Pick<KernelMaterializedCache, 'topics' | 'seenOpsRoot' | 'historyDigest' | 'historyDigests' | 'stateRoot'>
  readonly partitions: ReturnType<TopicKernel['partitionRoots']>
  readonly opIds: readonly string[]
  /** Exact covered signed operations; branch genesis is a separate derivation input. */
  readonly inclusions: readonly AdmissionInclusion[]
  readonly consumedSourceOpIds: readonly string[]
}

/** Session-bound compiler input; the owner supplies genesis, CAS, signed facts and runtime. */
export interface ReplayCheckpointRequest {
  readonly inputs: readonly KernelOperationInput[]
  readonly scope: 'state' | 'control'
  readonly base?: ComputationResult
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
  const history = await readReplayHistory(cas, historyRef, partition)
  if (scope === 'control' && history.some(item => item.core.visibility !== 'public')) throw new Error('REPLAY_CONTROL_PRIVATE_OPERATION')
  return { inputs: history, signed: new Map(history.map(item => [bytesToHex(item.opId), item.signed])) }
}

/** Compile a state checkpoint as the same input → output CAS computation used by builds. */
export async function createReplayCheckpoint(options: {
  readonly genesis: LogGenesis | Uint8Array
  readonly cas: ContentAddressedStore
  readonly inputs: readonly KernelOperationInput[]
  readonly signedOperation: (opId: string) => Promise<SignedOperation | null>
  readonly evidence?: readonly AdmissionEvidence[]
  readonly pinnedFrontier?: PinnedFrontier | null
  readonly scope?: 'state' | 'control'
  readonly branchInitialTopics?: Readonly<Record<string, JsonValue>>
  readonly sandboxOptions?: QuickJsSandboxOptions
  /** Reuse exact signed history from an adopted checkpoint after ordinary fact compaction. */
  readonly base?: ComputationResult
  readonly throughMs?: bigint
  readonly materialized?: TopicKernel
}): Promise<ReplayCheckpoint> {
  const genesisBytes = options.genesis instanceof Uint8Array ? options.genesis : encodeLogGenesis(options.genesis)
  const genesis = decodeLogGenesis(genesisBytes)
  const scope = options.scope ?? 'state'
  const partition: CasPartition = genesis.privateLog && scope === 'state' ? 'private' : 'public'
  let prior: Awaited<ReturnType<typeof loadHistory>> | undefined
  let priorContext: ReplayContext | undefined
  if (options.base !== undefined) {
    const priorDrv = decodeDerivationNode(await read(options.cas, options.base.drvRef, partition))
    if (options.base.runtime !== REPLAY_RUNTIME || priorDrv.profile !== 'chronolog-replay-v1' || priorDrv.builder !== REPLAY_ENGINE_REF ||
        !equalBytes(await read(options.cas, priorDrv.inputs.genesis!, partition), genesisBytes)) throw new Error('REPLAY_BASE_MISMATCH')
    priorContext = decodeRecord<ReplayContext>(await read(options.cas, priorDrv.inputs.context!, partition))
    if (priorContext.scope !== scope) throw new Error('REPLAY_BASE_SCOPE_MISMATCH')
    prior = await loadHistory(options.cas, priorDrv.inputs.history!, scope, partition)
  }
  const merged = new Map((prior?.inputs ?? []).map(i => [bytesToHex(i.opId), i]))
  for (const i of options.inputs) merged.set(bytesToHex(i.opId), i)
  const inputs = [...merged.values()].filter(i => options.throughMs === undefined || i.core.authorTimestampMs <= options.throughMs).sort(compareInputOrder)
  if (inputs.length > MAX_OPERATIONS) throw new Error('REPLAY_OPERATION_LIMIT')
  const history: ReplayHistorySource[] = [], verifiedInputs: KernelOperationInput[] = []
  const seen = new Set<string>()
  for (const original of inputs) {
    const opId = bytesToHex(original.opId)
    if (seen.has(opId)) throw new Error('REPLAY_DUPLICATE_OPERATION')
    seen.add(opId)
    const signed = await options.signedOperation(opId) ?? prior?.signed.get(opId) ?? null
    if (signed === null) throw new Error(`REPLAY_SIGNED_OPERATION_MISSING:${opId}`)
    const verified = await verifySignedOperation(signed)
    if (!equalBytes(verified.opId, original.opId)) throw new Error('REPLAY_OPERATION_ID_MISMATCH')
    if (scope === 'control' && verified.core.visibility !== 'public') throw new Error('REPLAY_CONTROL_PRIVATE_OPERATION')
    const entry: ReplayHistorySource = {
      signed,
      ...(verified.core.encryptionContext === undefined ? {} : { ...verified.core.encryptionContext }),
    }
    history.push(entry)
    verifiedInputs.push({ core: verified.core, opId: verified.opId, ...(entry.group === undefined ? {} : { group: entry.group }), ...(entry.epoch === undefined ? {} : { epoch: entry.epoch }) })
  }
  verifiedInputs.sort(compareInputOrder)
  const context: ReplayContext = {
    format: 'chronolog-replay-context/v1', scope,
    evidence: options.evidence ?? priorContext?.evidence ?? [],
    pinnedFrontier: options.pinnedFrontier === undefined ? priorContext?.pinnedFrontier ?? null : options.pinnedFrontier,
  }
  const tracked = new ReplayCas(options.cas)
  const result = await reuseMaterialized(genesis, verifiedInputs, context, tracked, options.materialized, options.branchInitialTopics)
    ?? await replay(genesis, tracked, verifiedInputs, context, options.sandboxOptions, options.branchInitialTopics)
  // A state can retain an attachment or origin resource without reading its bytes during replay.
  // Declare those available roots too, so the output graph never depends on undeclared local CAS
  // contents. A public control checkpoint only declares resources readable from public CAS.
  for (const hash of [...result.roots].sort()) await tracked.get(hash, partition === 'public' && genesis.privateLog ? 'public' : 'any')
  const normalized = [...tracked.dependencies.values()].map(d => !genesis.privateLog ? { ...d, partition: 'public' as const } : d)
  const dependencies = [...new Map(normalized.map(d => [`${d.partition}:${d.hash}`, d])).values()]
    .sort((a, b) => `${a.partition}:${a.hash}` < `${b.partition}:${b.hash}` ? -1 : 1)
  if (partition === 'public' && dependencies.some(d => d.partition !== 'public')) throw new Error('REPLAY_PUBLIC_PRIVATE_DEPENDENCY')
  if (!genesis.privateLog) {
    // On a public log all reachable application data is public, even when an ordinary kernel's
    // local writes used its private working partition. Private-log checkpoints never promote it.
    for (const hash of await options.cas.reachable([...dependencies.map(d => d.hash), ...result.roots])) {
      const raw = await options.cas.getRaw(hash, 'any')
      if (raw !== null) await options.cas.putRaw(hash, raw, 'public')
    }
  }
  const available = new Set([...dependencies.map(d => d.hash), ...tracked.listKnownHashes('public'), ...tracked.listKnownHashes('private')])
  await persistOutputs(options.cas, tracked, partition)
  const outputRef = await output(options.cas, result.cache, available, partition)
  const historyRef = await putReplayHistory(options.cas, history, partition)
  const dependencyRef = await paged(options.cas, 'chronolog-replay-dependencies/v1', dependencies, d => [d.hash], partition)
  await options.cas.put(ENGINE_BYTES, [], partition)
  const namedInputs: Record<string, string> = {
    genesis: await blob(options.cas, genesisBytes, partition), history: historyRef,
    context: await blob(options.cas, encodeRecord(context), partition), dependencies: dependencyRef,
  }
  if (options.branchInitialTopics !== undefined && Object.keys(options.branchInitialTopics).length > 0) {
    if (partition !== 'private') throw new Error('REPLAY_PUBLIC_PRIVATE_ORIGIN')
    namedInputs.origin = await blob(options.cas, encodeRecord({
      format: 'chronolog-replay-origin/v1', topics: options.branchInitialTopics,
    }), partition)
  }
  const drv = await putDerivationNode(options.cas, {
    format: 'chronolog-drv/v1', profile: 'chronolog-replay-v1', builder: REPLAY_ENGINE_REF,
    inputs: namedInputs, args: {}, limits: { maxMemoryBytes: genesis.limits.maxMemoryBytes, maxFuel: genesis.limits.maxFuel },
  }, partition)
  const covered = new Set([...result.cache.frontierOpIds, ...result.cache.orderOpIds])
  return {
    derivation: { drvRef: drv.ref, outputRef, runtime: REPLAY_RUNTIME }, historyRef,
    cache: result.cache, snapshot: result.cache, partitions: result.partitions,
    opIds: [...result.cache.frontierOpIds, ...result.cache.orderOpIds],
    inclusions: verifiedInputs.filter(i => covered.has(bytesToHex(i.opId))).map(i => ({
      opId: bytesToHex(i.opId), author: bytesToHex(i.core.author), authorTimestampMs: i.core.authorTimestampMs,
    })),
    consumedSourceOpIds: result.consumedSourceOpIds,
  }
}

/** The registered deterministic runner for the hash-pinned Chronolog replay engine. */
export async function runReplayDerivation(drv: ChronologDerivationNode, cas: ContentAddressedStore, partition: CasPartition, sandboxOptions?: QuickJsSandboxOptions): Promise<string> {
  if (drv.profile !== 'chronolog-replay-v1' || drv.builder !== REPLAY_ENGINE_REF || Object.keys(drv.args).length !== 0 ||
    Object.keys(drv.inputs).some(k => !['genesis', 'history', 'context', 'dependencies', 'origin'].includes(k))) throw new Error('REPLAY_ENGINE_UNSUPPORTED')
  const builder = await read(cas, drv.builder, partition)
  if (!equalBytes(builder, ENGINE_BYTES)) throw new Error('REPLAY_ENGINE_MISMATCH')
  const genesis = decodeLogGenesis(await read(cas, drv.inputs.genesis!, partition))
  if (drv.limits.maxMemoryBytes !== genesis.limits.maxMemoryBytes || drv.limits.maxFuel !== genesis.limits.maxFuel) throw new Error('REPLAY_LIMITS_MISMATCH')
  const context = decodeRecord<ReplayContext>(await read(cas, drv.inputs.context!, partition))
  if (context.format !== 'chronolog-replay-context/v1' || (context.scope !== 'state' && context.scope !== 'control') ||
      !Array.isArray(context.evidence) || !Object.hasOwn(context, 'pinnedFrontier')) throw new Error('REPLAY_CONTEXT_INVALID')
  if (genesis.privateLog && context.scope === 'state' && partition !== 'private') throw new Error('REPLAY_PRIVATE_PARTITION_REQUIRED')
  const { inputs } = await loadHistory(cas, drv.inputs.history!, context.scope, partition)
  const dependencies = await unpage<Dependency>(cas, drv.inputs.dependencies!, 'chronolog-replay-dependencies/v1', partition)
  const allowed = new Set<string>()
  for (const dep of dependencies) {
    if (!HASH.test(dep.hash) || (dep.partition !== 'public' && dep.partition !== 'private') || (partition === 'public' && dep.partition !== 'public')) throw new Error('REPLAY_DEPENDENCIES_INVALID')
    allowed.add(`${dep.partition}:${dep.hash}`)
  }
  // A declared immutable CAS root declares its committed graph, including package files,
  // blob chunks and database pages; every read is still confined to the stated partition.
  const queue = [...dependencies]
  for (let cursor = 0; cursor < queue.length; cursor++) {
    if (queue.length > 1_000_000) throw new Error('REPLAY_DEPENDENCY_LIMIT')
    const dependency = queue[cursor]!
    const node = await cas.get(dependency.hash, dependency.partition)
    if (node === null) continue
    for (const hash of node.links) {
      const childPartition = dependency.partition === 'public' || cas.hasSync(hash, 'public') ? 'public' : 'private'
      const key = `${childPartition}:${hash}`
      if (!allowed.has(key)) { allowed.add(key); queue.push({ hash, partition: childPartition }) }
    }
  }
  let branchInitialTopics: Readonly<Record<string, JsonValue>> | undefined
  if (drv.inputs.origin !== undefined) {
    if (partition !== 'private') throw new Error('REPLAY_PUBLIC_PRIVATE_ORIGIN')
    const origin = decodeRecord<{ readonly format: string; readonly topics: Readonly<Record<string, JsonValue>> }>(await read(cas, drv.inputs.origin, partition))
    if (origin.format !== 'chronolog-replay-origin/v1' || origin.topics === null || typeof origin.topics !== 'object' || Object.keys(origin).length !== 2) throw new Error('REPLAY_ORIGIN_INVALID')
    branchInitialTopics = origin.topics
  }
  const local = new ReplayCas(cas, allowed)
  const result = await replay(genesis, local, inputs, context, sandboxOptions, branchInitialTopics)
  const available = new Set([...dependencies.map(d => d.hash), ...local.listKnownHashes('public'), ...local.listKnownHashes('private')])
  await persistOutputs(cas, local, partition)
  return parseCasRef(await output(cas, result.cache, available, partition))
}
