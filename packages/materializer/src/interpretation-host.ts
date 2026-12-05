import { sandboxOptionsOf } from './sandbox-options.js'
import { assertCanonicalCbor, bytesToHex, DEFAULT_DECODE_LIMITS, equalBytes, hexToBytes, utf8 } from '@chronolog/canonical'
import {
  canonicalInterpretationBytes, cborToJson, decodeLogGenesis, decodeSignedOperation, encodeLogGenesis,
  encodeSignedOperation, executionPlanId, genesisLogId, interpretationInputId, INTERPRETATION_LIMITS, isVerifiedRevision, operationIdDigest,
  topicRevisionId, verifyReplayedRevision, verifySignedOperation,
  type DecisionCertificate, type JsonValue, type SignedOperation, type TopicRevision, type VerifiedRevision, type VerifiedEpochHandoff, type RevisionVerificationResult,
} from '@chronolog/protocol'
import { decodeCasNode, putBlobDag, readBlobDag, type ContentAddressedStore, type CasPartition } from '@chronolog/records'
import { combineHistoryDigests, computeStateRoot, TopicKernel, type TopicKernelOptions, type KernelOperationInput } from './kernel.js'
import { decodeMaterializedCache, encodeMaterializedCache } from './materialized-cache.js'
import { replayHistoryResourceHashes } from './history.js'
import { contentResourceHashes } from './resource-refs.js'
import { VerifiedObservationContext } from './observation-context.js'
import type { RevisionFrontierStore, RevisionAdoptionResult } from './revision-adoption.js'
import { MissingDependencyError, OperationalTimeoutError, UnsupportedInterpretationScopeError, UnsupportedReducerRuntimeError } from './sandbox-errors.js'

/** Evidence is supplied as original CAS references and independently verified at preparation. */
export type InterpretationKernelOptions = Omit<TopicKernelOptions, 'observationContext'>

export interface PreparedInterpretationAdoptionOptions {
  readonly frontier: RevisionFrontierStore
  readonly expectedFrontier: string | null
  readonly accepted?: VerifiedRevision
  readonly inheritedAssumptions?: readonly string[]
  readonly handoff?: VerifiedEpochHandoff
}
export interface PreparedInterpretationCheckpointOptions {
  readonly frontier: RevisionFrontierStore
  readonly expectedFrontier: string | null
  readonly accepted: VerifiedRevision
  readonly certificate: DecisionCertificate
}

export interface InterpretationStorageBudget {
  readonly maxNodes: number
  readonly maxBytes: number
}
const DEFAULT_BUDGET = Object.freeze({ maxNodes: 65_536, maxBytes: 64 * 1024 * 1024 })
const HEX = /^[0-9a-f]{64}$/u
const isList = (value: unknown): value is readonly unknown[] => Array.isArray(value)
const isHash = (value: unknown): value is string => typeof value === 'string' && HEX.test(value)

/** Values and signed evidence, never serialized verification receipts or verdict booleans. */
export interface InterpretationReplayInputs {
  readonly environment: NonNullable<TopicKernelOptions['interpretationEnvironment']>
  readonly branchInitialState: NonNullable<TopicKernelOptions['branchInitialState']> | null
  readonly policyContextDigest: string | null
  readonly keyExposures: NonNullable<TopicKernelOptions['keyExposures']>
  readonly observationRefs: readonly string[] | null
  readonly blindHostMode: boolean
}
/** Non-authoritative transport data; it may contain decrypted originals and private branch state. */
export interface InterpretationProposal {
  readonly format: 'chronolog-interpretation-proposal/v1'
  readonly revision: TopicRevision
  /** Canonical signed-operation CBOR as lowercase hex, ordered by authenticated operation identity. */
  readonly facts: readonly string[]
  readonly replay: InterpretationReplayInputs
}
interface ContinuationManifest {
  readonly format: 'chronolog-interpretation-continuation/v1'
  readonly revision: TopicRevision
  readonly genesis: string
  readonly cache: string
  readonly facts: readonly { readonly id: string; readonly blob: string }[]
  readonly replay: InterpretationReplayInputs
}
interface ContinuationRoot {
  readonly format: 'chronolog-interpretation-continuation-root/v1'
  readonly manifest: string
  readonly dependencies: string
}

type PreparationFailure =
  | { readonly kind: 'missing'; readonly requirements: readonly string[] }
  | { readonly kind: 'unsupported'; readonly reason: string }
  | { readonly kind: 'invalid'; readonly reason: string }
export type PrepareInterpretationResult = { readonly kind: 'prepared'; readonly candidate: PreparedInterpretation } | PreparationFailure
class HostFailure extends Error {
  constructor(readonly result: PreparationFailure) { super(result.kind); this.name = 'InterpretationHostFailure' }
}
const invalid = (reason: string): never => { throw new HostFailure({ kind: 'invalid', reason }) }
const exhausted = (): never => { throw new HostFailure({ kind: 'unsupported', reason: 'storage-budget' }) }
function failure(error: unknown): PreparationFailure | null {
  if (error instanceof HostFailure) return error.result
  if (error instanceof MissingDependencyError) return { kind: 'missing', requirements: [`${error.kind}/${error.hash}`] }
  if (error instanceof UnsupportedInterpretationScopeError) return { kind: 'unsupported', reason: error.reason }
  if (error instanceof UnsupportedReducerRuntimeError) return { kind: 'unsupported', reason: 'execution-runtime' }
  if (error instanceof OperationalTimeoutError || error instanceof Error && (error.name === 'ReducerStuckError' || error.message === 'REPLAY_REDUCER_STUCK'))
    return { kind: 'unsupported', reason: 'execution-runtime-stopped' }
  if (error instanceof Error && new Set([
    'OBSERVATION_KERNEL_BUDGET_EXCEEDED', 'OBSERVATION_KERNEL_UNBOUNDED_FUEL',
    'OBSERVATION_KERNEL_COMPOSITION_UNSUPPORTED', 'OBSERVATION_BRANCH_UNSUPPORTED',
    'OBSERVATION_EXPOSURE_DEPENDENCY_UNSUPPORTED',
  ]).has(error.message)) return { kind: 'unsupported', reason: 'observation-replay-capability' }
  if (error instanceof Error && (error.message === 'CAS_BLOB_READ_LIMIT_EXCEEDED' || error.message === 'INTERPRETATION_PROPOSAL_BUDGET'))
    return { kind: 'unsupported', reason: 'storage-budget' }
  if (error instanceof Error && /^CAS_BLOB_MISSING_NODE:[0-9a-f]{64}$/u.test(error.message))
    return { kind: 'missing', requirements: [`cas/${error.message.slice('CAS_BLOB_MISSING_NODE:'.length)}`] }
  return null
}
function budgetOf(value: InterpretationStorageBudget | undefined): InterpretationStorageBudget {
  if (value !== undefined && (value === null || typeof value !== 'object' || Array.isArray(value))) invalid('storage-budget')
  const budget = value ?? DEFAULT_BUDGET
  if (!Number.isSafeInteger(budget.maxNodes) || budget.maxNodes < 1 || budget.maxNodes > 1_000_000 ||
      !Number.isSafeInteger(budget.maxBytes) || budget.maxBytes < 1 || budget.maxBytes > 1024 * 1024 * 1024) invalid('storage-budget')
  return { maxNodes: budget.maxNodes, maxBytes: budget.maxBytes }
}
function fields(value: unknown, names: readonly string[], reason: string): asserts value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== names.length ||
      Object.keys(value).some(key => !names.includes(key))) invalid(reason)
}
function decode<T>(bytes: Uint8Array, budget: InterpretationStorageBudget): T {
  try {
    // The writer uses canonical CBOR, not JSON text. Match its bounded canonical profile.
    return cborToJson(assertCanonicalCbor(bytes, { ...DEFAULT_DECODE_LIMITS, maxBytes: budget.maxBytes,
      maxTextBytes: budget.maxBytes,
      maxBlobBytes: budget.maxBytes }), INTERPRETATION_LIMITS) as T
  } catch { return invalid('continuation-encoding') }
}

/** A bounded complete walk. Deduplicate on enqueue, so repeated edges cannot grow the work queue. */
async function closure(cas: ContentAddressedStore, roots: readonly string[], budget: InterpretationStorageBudget) {
  const seen = new Set<string>(), queue: string[] = []
  const nodes: { hash: string; bytes: Uint8Array; partition: CasPartition }[] = []
  const enqueue = (hash: string) => {
    if (!isHash(hash)) invalid('continuation-dependency')
    if (seen.has(hash)) return
    if (seen.size >= budget.maxNodes) exhausted()
    seen.add(hash); queue.push(hash)
  }
  roots.forEach(enqueue)
  let total = 0
  for (let cursor = 0; cursor < queue.length; cursor++) {
    const hash = queue[cursor]!
    let partition: CasPartition = 'public', bytes = await cas.getRaw(hash, partition)
    if (bytes === null) { partition = 'private'; bytes = await cas.getRaw(hash, partition) }
    if (bytes === null) throw new MissingDependencyError(hash)
    total += bytes.byteLength
    if (total > budget.maxBytes) exhausted()
    nodes.push({ hash, bytes, partition })
    let links: readonly string[]
    try { links = decodeCasNode(bytes).links } catch { return invalid('continuation-node') }
    links.forEach(enqueue)
  }
  return nodes
}
async function dependencyTree(cas: ContentAddressedStore, roots: readonly string[]): Promise<string> {
  let level = [...new Set(roots)].sort()
  if (!level.length) return cas.put(utf8('chronolog-continuation-dependencies/v1'), [], 'private')
  while (level.length > 1) {
    const next: string[] = []
    for (let index = 0; index < level.length; index += 64)
      next.push(await cas.put(utf8('chronolog-continuation-dependencies/v1'), level.slice(index, index + 64), 'private'))
    level = next
  }
  return level[0]!
}
function replayInputs(options: InterpretationKernelOptions, observationRefs: readonly string[] | undefined): InterpretationReplayInputs {
  const value: InterpretationReplayInputs = {
    environment: options.interpretationEnvironment ?? {}, branchInitialState: options.branchInitialState ?? null,
    policyContextDigest: options.policyContextDigest ?? null, keyExposures: options.keyExposures ?? [],
    observationRefs: observationRefs === undefined ? null : [...new Set(observationRefs)].sort(), blindHostMode: options.blindHostMode ?? false,
  }
  canonicalInterpretationBytes(value)
  return structuredClone(value)
}
function validateReplay(value: InterpretationReplayInputs): void {
  fields(value, ['environment', 'branchInitialState', 'policyContextDigest', 'keyExposures', 'observationRefs', 'blindHostMode'], 'continuation-replay')
  if (value.observationRefs !== null && (!Array.isArray(value.observationRefs) || value.observationRefs.some((ref, index) =>
      typeof ref !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(ref) || index > 0 && value.observationRefs![index - 1]! >= ref)) ||
      !Array.isArray(value.keyExposures) || typeof value.blindHostMode !== 'boolean' ||
      value.policyContextDigest !== null && !isHash(value.policyContextDigest) ||
      value.environment === null || typeof value.environment !== 'object' || Array.isArray(value.environment) ||
      Object.keys(value.environment).some(key => key !== 'views' && key !== 'proposalContext') ||
      value.environment.views !== undefined && (value.environment.views === null || typeof value.environment.views !== 'object' || Array.isArray(value.environment.views))) invalid('continuation-replay')
  if (value.branchInitialState !== null) {
    fields(value.branchInitialState, ['topics', 'executionState'], 'continuation-replay')
    for (const map of [value.branchInitialState.topics, value.branchInitialState.executionState])
      if (map === null || typeof map !== 'object' || Array.isArray(map)) invalid('continuation-replay')
  }
}

/**
 * Isolated production computation over authenticated original inputs. Preparation alone grants no
 * authority. Verification mints a process-local receipt; adoption fences durable local authority.
 * Inputs are original signed bodies, already decrypted by the caller when applicable; their signed
 * encryptionContext binds group and epoch. This host does not fetch/decrypt transport envelopes.
 */
export class PreparedInterpretation {
  readonly #kernel: TopicKernel
  readonly #destination: ContentAddressedStore
  readonly #facts: readonly { readonly id: string; readonly operation: SignedOperation }[]
  readonly #budget: InterpretationStorageBudget
  readonly #replay: InterpretationReplayInputs
  readonly #options: InterpretationKernelOptions
  readonly #resourceRoots: readonly string[]
  #closed = false
  #checkpointing: Promise<string> | null = null

  private constructor(kernel: TopicKernel, destination: ContentAddressedStore,
    facts: readonly { readonly id: string; readonly operation: SignedOperation }[], budget: InterpretationStorageBudget,
    replay: InterpretationReplayInputs, inputs: readonly KernelOperationInput[], options: InterpretationKernelOptions) {
    this.#kernel = kernel; this.#destination = destination; this.#facts = facts; this.#budget = budget; this.#replay = replay; this.#options = options
    // Unselected facts may become relevant to a future interpretation: retain their resources too.
    this.#resourceRoots = [...new Set([
      ...replayHistoryResourceHashes(inputs.map(input => input.core)), ...contentResourceHashes([replay]),
    ])].sort()
  }

  static async prepare(options: {
    readonly kernel: InterpretationKernelOptions
    readonly facts: readonly SignedOperation[]
    readonly observationRefs?: readonly string[]
    readonly budget?: InterpretationStorageBudget
  }): Promise<PrepareInterpretationResult> {
    let kernel: TopicKernel | undefined
    try {
      if (options === null || typeof options !== 'object' || options.kernel === null || typeof options.kernel !== 'object') invalid('preparation-inputs')
      const budget = budgetOf(options.budget)
      if (options.observationRefs !== undefined) {
        if (!Array.isArray(options.observationRefs)) invalid('observation-references')
        if (options.observationRefs.length > budget.maxNodes) exhausted()
      }
      if (Object.hasOwn(options.kernel, 'observationContext')) return { kind: 'invalid', reason: 'observation-references-required' }
      if (!isList(options.facts)) return { kind: 'invalid', reason: 'signed-inputs' }
      if (options.facts.length > budget.maxNodes) return { kind: 'unsupported', reason: 'input-budget' }
      // Capture every mutable input before the first async signature verification.
      let genesis: Uint8Array, replay: InterpretationReplayInputs, supplied: SignedOperation[]
      try {
        genesis = options.kernel.genesis instanceof Uint8Array ? new Uint8Array(options.kernel.genesis) : encodeLogGenesis(options.kernel.genesis)
        decodeLogGenesis(genesis)
        replay = replayInputs(options.kernel, options.observationRefs)
        validateReplay(replay)
        let bytes = genesis.byteLength + canonicalInterpretationBytes(replay).byteLength
        if (bytes > budget.maxBytes) exhausted()
        supplied = options.facts.map(value => {
          if (!(value?.coreBytes instanceof Uint8Array) || !(value.signature instanceof Uint8Array)) invalid('invalid-signed-input')
          bytes += value.coreBytes.byteLength + value.signature.byteLength
          if (bytes > budget.maxBytes) exhausted()
          return { coreBytes: new Uint8Array(value.coreBytes), signature: new Uint8Array(value.signature) }
        })
      } catch (error) { return failure(error) ?? { kind: 'invalid', reason: 'preparation-inputs' } }
      const destination = options.kernel.cas
      if (destination.scope !== null && destination.scope !== bytesToHex(genesisLogId(genesis))) return { kind: 'invalid', reason: 'storage-scope' }
      const { onKernelTrace: _trace, publicEvaluations: _memo, onObservationRead: _read,
        interpretationEnvironment: _environment, branchInitialState: _branch, policyContextDigest: _policy, keyExposures: _keys,
        ...kernelOptions } = options.kernel
      const inputs: KernelOperationInput[] = []
      const facts: { id: string; operation: SignedOperation }[] = [], seen = new Set<string>()
      for (const operation of supplied) {
        let verified: Awaited<ReturnType<typeof verifySignedOperation>>
        try { verified = await verifySignedOperation(operation) }
        catch { return { kind: 'invalid', reason: 'invalid-signed-input' } }
        const id = bytesToHex(verified.opId)
        if (seen.has(id)) continue
        seen.add(id); facts.push({ id, operation }); inputs.push({ ...verified, verified: true })
      }
      const decodedGenesis = decodeLogGenesis(genesis), candidateCas = destination.createOverlay()
      const observationContext = replay.observationRefs === null ? undefined : await VerifiedObservationContext.verify(replay.observationRefs, {
        cas: candidateCas, fuelBudget: kernelOptions.verificationMaxFuel ?? decodedGenesis.limits.maxFuel,
        maxMemoryBytes: decodedGenesis.limits.maxMemoryBytes, sandboxOptions: sandboxOptionsOf(kernelOptions),
      })
      const nextOptions: InterpretationKernelOptions = { ...kernelOptions, genesis, interpretationEnvironment: replay.environment,
        ...(replay.branchInitialState === null ? {} : { branchInitialState: replay.branchInitialState }),
        ...(replay.policyContextDigest === null ? {} : { policyContextDigest: replay.policyContextDigest }),
        blindHostMode: replay.blindHostMode, keyExposures: replay.keyExposures, cas: destination, fold: false }
      kernel = new TopicKernel({ ...nextOptions, ...(observationContext === undefined ? {} : { observationContext }), cas: candidateCas })
      const result = await kernel.materialize(inputs)
      if (result.pendingDependencies.length) { kernel.dispose(); return { kind: 'missing', requirements: result.pendingDependencies } }
      if (result.stuck !== undefined) { kernel.dispose(); return { kind: 'unsupported', reason: 'execution-runtime-stopped' } }
      if (!kernel.revision().complete) { kernel.dispose(); return { kind: 'invalid', reason: 'incomplete-interpretation' } }
      return { kind: 'prepared', candidate: new PreparedInterpretation(kernel, destination,
        facts.sort((a, b) => a.id < b.id ? -1 : 1), budget, replay, inputs, nextOptions) }
    } catch (error) {
      kernel?.dispose()
      const classified = failure(error)
      if (classified !== null) return classified
      if (error instanceof Error && (error.message.startsWith('INTERPRETATION_') || error.message.startsWith('OBSERVATION_') || error.message.startsWith('BRANCH_') ||
          error.name === 'ProtocolError' || error.name === 'CanonicalError')) return { kind: 'invalid', reason: error.message }
      throw error // Storage faults and unexpected runtime failures remain observable and retryable.
    }
  }

  #open(): void { if (this.#closed) throw new Error('INTERPRETATION_CANDIDATE_CLOSED') }
  get revision(): TopicRevision { this.#open(); return this.#kernel.revision().computation! }
  get interpretation() { this.#open(); return this.#kernel.interpretation! }
  /** Content required to continue this cut, excluding checkpoint packaging and transport receipts. */
  get resourceRoots(): readonly string[] {
    this.#open()
    return Object.freeze([...new Set([...this.#kernel.exportRoots(), ...this.#resourceRoots])].sort())
  }
  query(topic: string, input: JsonValue = null): Promise<JsonValue> { this.#open(); return this.#kernel.query(topic, input) }

  /** Reinterpret the complete retained cut with new originals and an optional replacement environment. */
  extend(options: { readonly facts: readonly SignedOperation[]; readonly interpretationEnvironment?: TopicKernelOptions['interpretationEnvironment'] }): Promise<PrepareInterpretationResult> {
    this.#open()
    if (!isList(options.facts)) return Promise.resolve({ kind: 'invalid', reason: 'signed-inputs' })
    if (options.facts.length > this.#budget.maxNodes - this.#facts.length) return Promise.resolve({ kind: 'unsupported', reason: 'input-budget' })
    return PreparedInterpretation.prepare({ kernel: { ...this.#options,
      ...(options.interpretationEnvironment === undefined ? {} : { interpretationEnvironment: options.interpretationEnvironment }),
    }, facts: [...this.#facts.map(fact => fact.operation), ...options.facts],
      ...(this.#replay.observationRefs === null ? {} : { observationRefs: this.#replay.observationRefs }), budget: this.#budget })
  }

  /**
   * Export the exact original computation inputs, without a receipt or authority claim. Callers
   * must preserve their confidentiality; a public genesis never makes decrypted inputs public.
   */
  exportProposal(): InterpretationProposal {
    this.#open()
    const facts: string[] = []
    let size = canonicalInterpretationBytes(this.#replay).byteLength
    for (const fact of this.#facts) {
      const bytes = encodeSignedOperation(fact.operation)
      size += bytes.byteLength * 2
      if (size > this.#budget.maxBytes) throw new Error('INTERPRETATION_PROPOSAL_BUDGET')
      facts.push(bytesToHex(bytes))
    }
    const proposal: InterpretationProposal = { format: 'chronolog-interpretation-proposal/v1',
      revision: structuredClone(this.revision), facts, replay: structuredClone(this.#replay) }
    if (canonicalInterpretationBytes(proposal).byteLength > this.#budget.maxBytes) throw new Error('INTERPRETATION_PROPOSAL_BUDGET')
    const freeze = (value: unknown): void => {
      if (value !== null && typeof value === 'object') { Object.values(value).forEach(freeze); Object.freeze(value) }
    }
    freeze(proposal)
    return proposal
  }

  /** Compare receiver-derived production output; never execute a submitted plan on trust. */
  verify(expected: TopicRevision = this.revision, inheritedAssumptions: readonly string[] = []): Promise<RevisionVerificationResult> {
    this.#open()
    const actual = this.revision
    return verifyReplayedRevision({ revision: expected, trustAnchor: this.#kernel.logIdHex, inheritedAssumptions,
      derive: async (input, definition) => {
        if (input !== actual.input || definition !== actual.definition) throw new Error('INTERPRETATION_BINDING_MISMATCH')
        return actual
      },
    })
  }

  #checkpoint(): Promise<string> {
    this.#checkpointing ??= this.#buildCheckpoint().catch(error => { this.#checkpointing = null; throw error })
    return this.#checkpointing
  }
  async #buildCheckpoint(): Promise<string> {
    const cas = this.#kernel.cas, roots = new Set(this.resourceRoots)
    // Local continuation includes decrypted originals and dependency views. Never publish it
    // merely because genesis was public; keep it within the destination's exact private scope.
    if (roots.size > this.#budget.maxNodes) exhausted()
    let stagedBytes = 0
    const put = async (bytes: Uint8Array) => {
      stagedBytes += bytes.byteLength
      if (stagedBytes > this.#budget.maxBytes) exhausted()
      const blob = await putBlobDag(cas, bytes, 'private'); roots.add(blob.hash)
      if (roots.size > this.#budget.maxNodes) exhausted()
      return blob.hash
    }
    const genesis = await put(this.#kernel.genesisBytes)
    const cache = await put(encodeMaterializedCache(this.#kernel.exportMaterializedCache({ suffix: false })))
    const facts: { id: string; blob: string }[] = []
    for (const fact of this.#facts) facts.push({ id: fact.id, blob: await put(encodeSignedOperation(fact.operation)) })
    const manifest: ContinuationManifest = { format: 'chronolog-interpretation-continuation/v1', revision: this.revision,
      genesis, cache, facts, replay: this.#replay }
    const blob = await put(canonicalInterpretationBytes(manifest))
    const dependencies = await dependencyTree(cas, [...roots])
    return cas.put(canonicalInterpretationBytes({ format: 'chronolog-interpretation-continuation-root/v1', manifest: blob, dependencies }), [blob, dependencies], 'private')
  }

  /** Publish content under a durable retention owner before any caller can advertise its root. */
  async #publish(root: string): Promise<void> {
    const nodes = await closure(this.#kernel.cas, [root], this.#budget)
    const publication = await this.#destination.beginPublication()
    await publication.cas.putManyVerified(nodes)
    await this.#destination.pin(root)
    await publication.finish()
    // Pins survive stale races and lost acknowledgments. A frontier-aware retention reconciler
    // owns reclamation; candidate disposal cannot know whether another adopter references a root.
  }

  /**
   * Publish a private proposal with its complete original-input and computed-state closure.
   * This makes bytes available; it neither installs a frontier nor creates verification evidence.
   */
  async publishProposal(): Promise<{ readonly kind: 'published'; readonly root: string; readonly revision: TopicRevision } | PreparationFailure> {
    this.#open()
    const revision = this.revision
    try {
      const continuation = await this.#checkpoint(), cas = this.#kernel.cas
      const proposal = await putBlobDag(cas, canonicalInterpretationBytes(this.exportProposal()), 'private')
      const root = await cas.put(canonicalInterpretationBytes({ format: 'chronolog-interpretation-proposal-root/v1',
        proposal: proposal.hash, continuation }), [proposal.hash, continuation], 'private')
      await this.#publish(root)
      return { kind: 'published', root, revision }
    } catch (error) {
      const classified = failure(error)
      if (classified !== null) return classified
      throw error
    }
  }

  adopt(options: PreparedInterpretationAdoptionOptions): Promise<RevisionAdoptionResult | Exclude<RevisionVerificationResult, { readonly kind: 'verified' }>> {
    return this.#adopt(options, null)
  }

  /** A qualified fixed-epoch snapshot publishes exactly the same complete continuation as a successor. */
  adoptCheckpoint(options: PreparedInterpretationCheckpointOptions): Promise<RevisionAdoptionResult | Exclude<RevisionVerificationResult, { readonly kind: 'verified' }>> {
    return this.#adopt(options, options.certificate)
  }

  async #adopt(options: PreparedInterpretationAdoptionOptions, certificate: DecisionCertificate | null): Promise<RevisionAdoptionResult | Exclude<RevisionVerificationResult, { readonly kind: 'verified' }>> {
    this.#open()
    const { frontier, expectedFrontier, accepted, handoff } = options
    const verification = accepted === undefined
      ? await this.verify(this.revision, [...options.inheritedAssumptions ?? []])
      : isVerifiedRevision(accepted) && accepted.id === topicRevisionId(this.revision)
        ? { kind: 'verified' as const, accepted }
        : { kind: 'invalid' as const, reason: 'candidate-evidence-mismatch' }
    if (verification.kind !== 'verified') return verification
    try {
      if (certificate !== null) {
        const current = await frontier.read()
        if ((current?.acceptance ?? null) !== expectedFrontier) return { kind: 'stale', frontier: current?.acceptance ?? null }
        if (current !== null) {
          if (current.continuation === undefined) return { kind: 'unavailable', requirements: ['continuation/' + current.id] }
          const base = await restorePreparedInterpretation({ kernel: this.#options, continuation: current.continuation, expected: current.revision, budget: this.#budget })
          if (base.kind === 'missing') return { kind: 'unavailable', requirements: base.requirements }
          if (base.kind !== 'prepared') return base
          try {
            const facts = new Set(this.#facts.map(fact => fact.id))
            if (base.candidate.#facts.some(fact => !facts.has(fact.id))) return { kind: 'invalid', reason: 'proposal-cut-regression' }
          } finally { base.candidate.dispose() }
        }
      }
      const publication = { expectedFrontier, accepted: verification.accepted,
        stateReady: async () => {
          const root = await this.#checkpoint()
          await this.#publish(root)
          return { kind: 'ready' as const, continuation: root }
        },
      }
      return certificate === null
        ? await frontier.adopt({ ...publication, ...(handoff === undefined ? {} : { handoff }) })
        : await frontier.adoptCheckpoint({ ...publication, certificate })
    } catch (error) {
      const classified = failure(error)
      if (classified?.kind === 'missing') return { kind: 'unavailable', requirements: classified.requirements }
      if (classified !== null) return classified
      throw error
    }
  }

  dispose(): void { if (!this.#closed) { this.#closed = true; this.#kernel.dispose() } }
}

/** Restart validates all retained inputs and replays the production interpreter. Cache bytes are hints. */
export async function restorePreparedInterpretation(options: {
  readonly kernel: InterpretationKernelOptions
  readonly continuation: string
  readonly expected: TopicRevision
  readonly budget?: InterpretationStorageBudget
}): Promise<PrepareInterpretationResult> {
  let candidate: PreparedInterpretation | undefined
  try {
    if (options === null || typeof options !== 'object' || options.kernel === null || typeof options.kernel !== 'object') invalid('preparation-inputs')
    const budget = budgetOf(options.budget), kernelOptions = { ...options.kernel }, cas = kernelOptions.cas, continuation = options.continuation
    if (!isHash(continuation)) invalid('continuation-reference')
    let expected: TopicRevision, suppliedGenesis: Uint8Array
    try {
      expected = structuredClone(options.expected); topicRevisionId(expected)
      suppliedGenesis = kernelOptions.genesis instanceof Uint8Array ? new Uint8Array(kernelOptions.genesis) : encodeLogGenesis(kernelOptions.genesis)
      decodeLogGenesis(suppliedGenesis)
    } catch { return invalid('expected-revision') }
    if (cas.scope !== null && cas.scope !== bytesToHex(genesisLogId(suppliedGenesis))) invalid('storage-scope')
    const nodes = await closure(cas, [continuation], budget), available = new Set(nodes.map(node => node.hash))
    const node = await cas.get(continuation)
    if (node === null) throw new MissingDependencyError(continuation)
    const root = decode<ContinuationRoot>(node.bytes, budget)
    fields(root, ['format', 'manifest', 'dependencies'], 'continuation-format')
    if (root.format !== 'chronolog-interpretation-continuation-root/v1' || !isHash(root.manifest) || !isHash(root.dependencies) ||
        node.links.join(',') !== [...new Set([root.manifest, root.dependencies])].sort().join(',')) invalid('continuation-format')
    const read = async (hash: string) => {
      // A present but unlinked blob is not part of this retained continuation.
      if (!isHash(hash) || !available.has(hash)) return invalid('continuation-unlinked-input')
      const bytes = await readBlobDag(cas, hash, 'any', { maxBytes: budget.maxBytes })
      if (bytes === null) throw new MissingDependencyError(hash)
      return bytes
    }
    const manifest = decode<ContinuationManifest>(await read(root.manifest), budget)
    fields(manifest, ['format', 'revision', 'genesis', 'cache', 'facts', 'replay'], 'continuation-format')
    if (manifest.format !== 'chronolog-interpretation-continuation/v1' || topicRevisionId(manifest.revision) !== topicRevisionId(expected) ||
        !Array.isArray(manifest.facts) || manifest.facts.length > budget.maxNodes) invalid('continuation-binding')
    validateReplay(manifest.replay)
    const genesis = await read(manifest.genesis)
    if (!equalBytes(genesis, suppliedGenesis) || bytesToHex(genesisLogId(genesis)) !== manifest.revision.logId ||
        manifest.replay.blindHostMode !== (kernelOptions.blindHostMode ?? false)) invalid('continuation-genesis')
    const decodedGenesis = decodeLogGenesis(genesis), cache = decodeMaterializedCache(await read(manifest.cache))
    if (cache === null || cache.interpretation === undefined) return invalid('continuation-cache')
    if (cache.logId !== manifest.revision.logId || cache.blindHostMode !== manifest.replay.blindHostMode ||
        cache.stateRoot !== manifest.revision.completeState || cache.historyDigest !== manifest.revision.outcomes ||
        computeStateRoot(cache.topics, decodedGenesis.privateLog, cache.executionState) !== cache.stateRoot ||
        combineHistoryDigests(cache.historyDigests) !== cache.historyDigest ||
        interpretationInputId(cache.interpretation.input) !== manifest.revision.input ||
        executionPlanId(cache.interpretation.plan) !== manifest.revision.plan) invalid('continuation-cache')
    const facts: SignedOperation[] = [], inputs: KernelOperationInput[] = []
    let previous = ''
    for (const fact of manifest.facts) {
      fields(fact, ['id', 'blob'], 'continuation-fact')
      if (!isHash(fact.id) || !isHash(fact.blob) || fact.id <= previous) invalid('continuation-fact')
      previous = fact.id
      const bytes = await read(fact.blob)
      try {
        const operation = decodeSignedOperation(bytes), verified = await verifySignedOperation(operation)
        if (bytesToHex(verified.opId) !== fact.id) invalid('continuation-fact-binding')
        facts.push(operation); inputs.push({ ...verified, verified: true })
      } catch (error) { return failure(error) ?? { kind: 'invalid', reason: 'continuation-fact-binding' } }
    }
    if (cache.interpretation.input.facts.join(',') !== manifest.facts.map(fact => fact.id).join(',')) invalid('continuation-facts')
    const replay = manifest.replay
    const retainedResources = [...cache.retainedRoots, ...replayHistoryResourceHashes(inputs.map(input => input.core)), ...contentResourceHashes([replay])]
    if (retainedResources.some(hash => !available.has(hash))) return invalid('continuation-unlinked-input')
    const result = await prepareReplay({ ...kernelOptions, genesis }, replay, facts, budget)
    if (result.kind !== 'prepared') return result
    candidate = result.candidate
    if (candidate.resourceRoots.some(hash => !available.has(hash))) {
      candidate.dispose(); return { kind: 'invalid', reason: 'continuation-unlinked-input' }
    }
    const verified = await candidate.verify(expected)
    if (verified.kind !== 'verified') { candidate.dispose(); return { kind: 'invalid', reason: 'continuation-replay-mismatch' } }
    return result
  } catch (error) {
    candidate?.dispose()
    const classified = failure(error)
    if (classified !== null) return classified
    if (error instanceof Error && (error.message.startsWith('CAS_BLOB_') || error.message.startsWith('CAS_CORRUPT') ||
        error.message.startsWith('INTERPRETATION_') || error.message.startsWith('OBSERVATION_') || error.name === 'ProtocolError' || error.name === 'CanonicalError'))
      return { kind: 'invalid', reason: 'continuation-invalid' }
    throw error
  }
}


function prepareReplay(kernel: InterpretationKernelOptions, replay: InterpretationReplayInputs,
  facts: readonly SignedOperation[], budget: InterpretationStorageBudget): Promise<PrepareInterpretationResult> {
  const { branchInitialState: _branch, policyContextDigest: _policy, ...options } = kernel
  return PreparedInterpretation.prepare({ kernel: { ...options,
    interpretationEnvironment: replay.environment, keyExposures: replay.keyExposures, blindHostMode: replay.blindHostMode,
    ...(replay.branchInitialState === null ? {} : { branchInitialState: replay.branchInitialState }),
    ...(replay.policyContextDigest === null ? {} : { policyContextDigest: replay.policyContextDigest }),
  }, facts, ...(replay.observationRefs === null ? {} : { observationRefs: replay.observationRefs }), budget })
}

/** Reconstruct an untrusted proposal through the same authenticated production computation. */
export async function prepareInterpretationProposal(options: {
  readonly kernel: InterpretationKernelOptions
  readonly proposal: InterpretationProposal
  readonly budget?: InterpretationStorageBudget
}): Promise<PrepareInterpretationResult> {
  let candidate: PreparedInterpretation | undefined
  try {
    if (options === null || typeof options !== 'object' || options.kernel === null || typeof options.kernel !== 'object') invalid('preparation-inputs')
    const budget = budgetOf(options.budget), kernel = { ...options.kernel }
    let proposal: InterpretationProposal, facts: SignedOperation[]
    try {
      // Encoding validates the JSON profile and snapshots the complete capsule before any await.
      const bytes = canonicalInterpretationBytes(options.proposal)
      if (bytes.byteLength > budget.maxBytes) exhausted()
      proposal = decode<InterpretationProposal>(bytes, budget)
      fields(proposal, ['format', 'revision', 'facts', 'replay'], 'proposal-format')
      if (proposal.format !== 'chronolog-interpretation-proposal/v1') invalid('proposal-format')
      topicRevisionId(proposal.revision)
      validateReplay(proposal.replay)
      if (proposal.replay.blindHostMode !== (kernel.blindHostMode ?? false)) invalid('proposal-visibility')
      if (!Array.isArray(proposal.facts)) invalid('proposal-facts')
      if (proposal.facts.length > budget.maxNodes) exhausted()
      let previous = ''
      facts = proposal.facts.map(value => {
        if (typeof value !== 'string' || value.length % 2 !== 0 || !/^[0-9a-f]+$/u.test(value)) invalid('proposal-facts')
        const operation = decodeSignedOperation(hexToBytes(value)), id = bytesToHex(operationIdDigest(operation.coreBytes))
        if (id <= previous) invalid('proposal-fact-order')
        previous = id
        return operation
      })
    } catch (error) { return failure(error) ?? { kind: 'invalid', reason: 'proposal-inputs' } }
    const result = await prepareReplay(kernel, proposal.replay, facts, budget)
    if (result.kind !== 'prepared') return result
    candidate = result.candidate
    const verified = await candidate.verify(proposal.revision)
    if (verified.kind !== 'verified') { candidate.dispose(); return { kind: 'invalid', reason: 'proposal-replay-mismatch' } }
    return result
  } catch (error) {
    candidate?.dispose()
    const classified = failure(error)
    if (classified !== null) return classified
    throw error
  }
}


/** Validate a retained private proposal, then independently replay its complete original cut. */
export async function preparePublishedInterpretationProposal(options: {
  readonly kernel: InterpretationKernelOptions
  readonly root: string
  readonly budget?: InterpretationStorageBudget
}): Promise<PrepareInterpretationResult> {
  let candidate: PreparedInterpretation | undefined
  try {
    const budget = budgetOf(options.budget), rootHash = options.root
    if (!isHash(rootHash)) invalid('proposal-reference')
    const kernel = { ...options.kernel, genesis: options.kernel.genesis instanceof Uint8Array
      ? new Uint8Array(options.kernel.genesis) : encodeLogGenesis(options.kernel.genesis) }
    const cas = kernel.cas
    await closure(cas, [rootHash], budget)
    const node = await cas.get(rootHash)
    if (node === null) throw new MissingDependencyError(rootHash)
    const root = decode<{ format: string; proposal: string; continuation: string }>(node.bytes, budget)
    fields(root, ['format', 'proposal', 'continuation'], 'proposal-format')
    if (root.format !== 'chronolog-interpretation-proposal-root/v1' || !isHash(root.proposal) || !isHash(root.continuation) ||
        node.links.join(',') !== [...new Set([root.proposal, root.continuation])].sort().join(',')) invalid('proposal-format')
    const bytes = await readBlobDag(cas, root.proposal, 'any', { maxBytes: budget.maxBytes })
    if (bytes === null) throw new MissingDependencyError(root.proposal)
    const proposal = decode<InterpretationProposal>(bytes, budget)
    fields(proposal, ['format', 'revision', 'facts', 'replay'], 'proposal-format')
    if (proposal.format !== 'chronolog-interpretation-proposal/v1') invalid('proposal-format')
    const result = await restorePreparedInterpretation({ kernel, continuation: root.continuation, expected: proposal.revision, budget })
    if (result.kind !== 'prepared') return result
    candidate = result.candidate
    // The capsule and continuation must describe exactly the same original signed bytes and
    // replay inputs. Matching only an asserted state or a serialized `verified` flag is insufficient.
    if (!equalBytes(bytes, canonicalInterpretationBytes(candidate.exportProposal()))) {
      candidate.dispose(); return { kind: 'invalid', reason: 'proposal-continuation-mismatch' }
    }
    return result
  } catch (error) {
    candidate?.dispose()
    const classified = failure(error)
    if (classified !== null) return classified
    if (error instanceof Error && (error.message.startsWith('CAS_BLOB_') || error.message.startsWith('CAS_CORRUPT') ||
        error.message.startsWith('INTERPRETATION_') || error.name === 'ProtocolError' || error.name === 'CanonicalError'))
      return { kind: 'invalid', reason: 'proposal-invalid' }
    throw error
  }
}
