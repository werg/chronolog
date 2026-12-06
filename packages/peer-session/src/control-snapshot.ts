/** Public control snapshots are distribution candidates, never authority over computed state.
 * Their original signed operations must be independently replayed before any state is used. */
import type { AdmissionEvidence, SigningIdentity } from '@chronolog/authority'
import type { KernelMaterializedCache, KernelOperationInput, ReplayCheckpointBase, ReplayCheckpointCompiler, TopicKernel } from '@chronolog/materializer'
import type { ComputationResult, SignedClaim } from '@chronolog/protocol'
import { snapshotIndependentEvidence } from './snapshot-evidence.js'
import type { DerivationVerification } from './derivation-verification.js'
import { parseCasRef, type BytesStore, type ContentAddressedStore } from '@chronolog/records'
import { StoredSnapshotBundle } from './snapshot-bundle-store.js'
import { holdOwnedRead, snapshotRoots } from './cas-ownership.js'
import type { ReplicaKernels } from './replica-kernels.js'
import type { SessionContent } from './session-content.js'
import { compareInputs } from './session-model.js'
import type { SnapshotRejection } from './snapshot.js'
import { encodeSnapshotBundle, openSnapshotBundle, snapshotCoverage, type OpenedSnapshotBundle } from './snapshot-codec.js'

export interface ControlSnapshotsOptions {
  readonly logId: string
  readonly importEvidence?: (evidence: readonly AdmissionEvidence[]) => Promise<void>
  readonly requireOriginalHistory: (ids: readonly string[]) => void
  readonly holdsOperation?: (id: string) => boolean
  readonly identity: SigningIdentity
  readonly cas: ContentAddressedStore
  readonly store: BytesStore
  readonly pendingBundleKey: string
  /** Store key of this device's own control frontier, persisted with the local cache (`CONTROL_CACHE_KEY`). */
  readonly cacheKey: string
  readonly invalidateLocalCache: () => Promise<void>
  readonly kernels: ReplicaKernels
  readonly content: SessionContent
  readonly replayCheckpoint: ReplayCheckpointCompiler
  readonly inputs: () => ReadonlyMap<string, KernelOperationInput>
  /** Report a disproved bundle (`status.snapshotRejections`). */
  readonly reject: (rejection: SnapshotRejection) => void
  /** Verification mode and distrusted signers (see `SessionSnapshotsOptions.derivations`). */
  readonly derivations?: DerivationVerification
}

export const PENDING_CONTROL_SNAPSHOT_KEY = 'pending-control-snapshot'
/** This device's own control frontier (a control bundle it sealed), restored on open. */
export const CONTROL_CACHE_KEY = 'control-cache'

interface Frontier {
  readonly sealer: string
  /** Roots of the control (blind) state the bundle claims. */
  readonly stateRoot: string
  readonly historyDigest: string
  readonly frontierMaxTimestampMs: bigint
  readonly opIds: readonly string[]
  /** The sealer's derivation claim, when the bundle carried one. */
  readonly claim: SignedClaim | null
}

/** A provisional or trusted control frontier ready to be replayed, with its covered public ops. */
export interface ControlSettlement {
  readonly pending: Frontier
  readonly inputs: readonly KernelOperationInput[]
}

/** How this replica holds an adopted control bundle (`status.controlSnapshot`). */
export type ControlSnapshotState = 'pending-verification'

const VERIFY_SLICE_MS = 4
const rejectionKey = (sealer: string, stateRoot: string, historyDigest: string): string => `${sealer}\0${stateRoot}\0${historyDigest}`

export class ControlSnapshots {
  readonly #o: ControlSnapshotsOptions
  #provisional: Frontier | null = null
  /** The main kernel restored from a control bundle, while its frontier is still that bundle's. */
  #mainAnchor: { readonly kernel: TopicKernel; readonly restores: number } | null = null
  readonly #rejectedBundles = new Set<string>()
  #adopted = 0
  #replayBase: { readonly computation: ComputationResult } | null = null
  readonly #storedBundle: StoredSnapshotBundle
  #pendingBundle: Uint8Array | null = null
  /** Op ids the persisted own control frontier covers (what compaction may drop). */
  #persistedCover: ReadonlySet<string> = new Set()
  #persistedRoot = ''

  constructor(options: ControlSnapshotsOptions) {
    this.#o = options
    this.#storedBundle = new StoredSnapshotBundle(options.store, options.pendingBundleKey, options.cas)
  }

  restagePendingBundle(bytes: Uint8Array): void {
    if (bytes.length === 0) return
    this.#storedBundle.restaged()
    this.#pendingBundle = bytes.slice()
  }

  /** Restore before the control admission pass; its original signer and current policy are rechecked. */
  async restorePending(): Promise<void> {
    if (this.#pendingBundle === null) return
    this.#pendingBundle = null
    const held = await holdOwnedRead(this.#o.cas, `pending-control/${this.#o.logId}`, async () => {
      const bytes = await this.#o.store.get(this.#o.pendingBundleKey)
      const opened = bytes === null ? null : await openSnapshotBundle(bytes, this.#o.logId, true, () => undefined)
      return { value: { bytes, opened }, roots: opened === null ? [] : snapshotRoots(opened.cache, opened.header.derivation) }
    })
    try {
      const { bytes, opened } = held.value
      if (bytes === null) return
      if (opened === null || opened.header.partition !== 'public' || !await this.#adoptOpened(bytes, opened)) this.#storedBundle.save(null)
    } finally { await held.release() }
  }

  get pendingBundleWrites(): Promise<void> { return this.#storedBundle.writes }

  #invalidateComputation(): void { this.#replayBase = null }

  get provisional(): boolean { return this.#provisional !== null }
  get state(): ControlSnapshotState | null { return this.#provisional !== null ? 'pending-verification' : null }
  /** Control bundles this replica adopted (provisional or trusted). */
  get adopted(): number { return this.#adopted }
  get replayBase(): ComputationResult | null { return this.#replayBase?.computation ?? null }
  get checkpointBase(): ReplayCheckpointBase | null { return this.#replayBase }

  /** True while the main kernel's frontier is a control bundle's (it holds no application state yet). */
  get mainIsControlOnly(): boolean {
    const main = this.#o.kernels.main
    return this.#mainAnchor !== null && this.#mainAnchor.kernel === main && main.cacheRestores === this.#mainAnchor.restores
  }

  /** The main kernel was replaced: a provisional bundle state is gone with it (the control kernel never held it). */
  mainReplaced(): void {
    if (this.#provisional !== null) {
      this.#storedBundle.save(null)
      this.#invalidateComputation()
    }
    this.#provisional = null
    this.#mainAnchor = null
  }

  /** The control kernel dropped its frontier (an op sorted before it): nothing rests on a trusted bundle any more. */
  controlReset(): void {
    this.#invalidateComputation()
    this.#storedBundle.save(null)
    void this.dropOwn().catch(() => undefined)
  }

  /** True when the persisted own control frontier covers `opId` (a compacted public op can be dropped). */
  persistedCovers(opId: string): boolean { return this.#persistedCover.has(opId) }


  async persistOwn(): Promise<void> {
    const control = this.#o.kernels.control
    if (control === null) return
    if (control.pendingDependencies.length > 0) return
    if (control.materializedOutcomes.length + control.frontierOrderLength === 0) return
    const root = control.revision('local').digest
    if (root === this.#persistedRoot) return
    await control.commitExecutionState()
    const cache = control.exportMaterializedCache({ suffix: false })
    const bytes = await encodeSnapshotBundle({
      logId: this.#o.logId,
      partition: 'public',
      cache,
      casNodes: [],
      partitions: control.partitionRoots(),
      envelopes: snapshotCoverage([]),
      evidence: snapshotIndependentEvidence(cache),
      sealer: this.#o.identity,
    })
    await this.#o.store.put(this.#o.cacheKey, bytes, { durability: 'relaxed' })
    this.#persistedCover = new Set(cache.frontierOpIds)
    this.#persistedRoot = root
  }

  /** Forget the persisted own control frontier (its state no longer stands). */
  async dropOwn(): Promise<void> {
    this.#persistedCover = new Set()
    this.#persistedRoot = ''
    if (this.#o.store.delete !== undefined) await this.#o.store.delete(this.#o.cacheKey, { durability: 'relaxed' })
    else await this.#o.store.put(this.#o.cacheKey, new Uint8Array(0), { durability: 'relaxed' })
  }

  /** Restore the control kernel from this device's own persisted control frontier (on open). */
  async hydrateOwn(bytes: Uint8Array): Promise<void> {
    let control = this.#o.kernels.control
    if (control === null || bytes.length === 0) return
    if (control.frontierOrderLength > 0 || control.materializedOutcomes.length > 0) return
    const opened = await openSnapshotBundle(bytes, this.#o.logId, true, () => undefined, { ownStore: true })
    if (opened === null || opened.header.partition !== 'public' || opened.header.sealer !== this.#o.identity.publicKey) return
    this.#o.requireOriginalHistory([...opened.cache.frontierOpIds, ...opened.cache.orderOpIds])
    await this.#importEvidence(opened)
    control = this.#o.kernels.control
    if (control === null || !this.#historyHeld(opened.cache) ||
        !await this.#o.kernels.restoreCache('control', opened.cache, [...this.#o.inputs().values()])) return
    // Provisioning may replace the owner; only its independent replay establishes this digest.
    control = this.#o.kernels.control
    if (control === null) return
    this.#persistedCover = new Set(opened.cache.frontierOpIds)
    this.#persistedRoot = control.revision('local').digest
  }

  /**
   * Export this replica's control state as a control bundle sealed by this device: the control
   * kernel's state with every public op it folded as the frontier, plus the CAS nodes it needs
   * (the idempotency node always; reachable public nodes unless `includeReachableCas: false`).
   * Null when there is no verified control state to share: a provisional bundle in use, missing
   * dependencies, history admission that excludes public ops, or fewer than `minOps` ops.
   */
  async export(options: { readonly includeReachableCas?: boolean; readonly minOps?: number; readonly includeDerivation?: boolean; readonly excludesPublicOps: boolean }): Promise<Uint8Array | null> {
    const control = this.#o.kernels.control
    if (control === null || options.excludesPublicOps) return null
    if (control.pendingDependencies.length > 0) return null
    const total = control.materializedOutcomes.length + control.frontierOrderLength
    if (total < Math.max(1, options.minOps ?? 1)) return null
    let derivation: ComputationResult | null = null
    if (options.includeDerivation === true) {
      const base = this.checkpointBase
      const checkpoint = await this.#o.replayCheckpoint({
        inputs: [...this.#o.inputs().values()],
        partition: 'public',
        materialized: control,
        ...(base !== null ? { base } : {}),
      })
      if (checkpoint.snapshot.stateRoot !== control.revision('local').stateRoot || checkpoint.snapshot.historyDigest !== control.revision('local').historyDigest) return null
      this.#replayBase = { computation: checkpoint.derivation }
      derivation = checkpoint.derivation
    }
    await control.commitExecutionState()
    const cache = control.exportMaterializedCache({ suffix: false })
    let casNodes: { readonly hash: string; readonly bytes: Uint8Array; readonly partition: 'public' }[]
    if (options.includeReachableCas === false) {
      casNodes = []
      if (derivation !== null) {
        const hash = parseCasRef(derivation.outputRef)
        const bytes = await this.#o.cas.getRaw(hash, 'public')
        if (bytes !== null) casNodes.push({ hash, bytes, partition: 'public' })
      }
      for (const ref of Object.values(cache.executionState)) {
        const hash = parseCasRef(ref)
        const bytes = await this.#o.cas.getRaw(hash, 'public')
        if (bytes !== null) casNodes.push({ hash, bytes, partition: 'public' })
      }
    } else {
      const roots = control.exportRoots()
      if (derivation !== null) {
        roots.add(parseCasRef(derivation.drvRef))
        roots.add(parseCasRef(derivation.outputRef))
      }
      casNodes = (await this.#o.content.exportReachable(roots)).filter((node): node is { readonly hash: string; readonly bytes: Uint8Array; readonly partition: 'public' } => node.partition === 'public')
    }
    return encodeSnapshotBundle({
      logId: this.#o.logId,
      partition: 'public',
      cache,
      ...(derivation === null ? {} : { derivation }),
      casNodes,
      partitions: control.partitionRoots(),
      envelopes: snapshotCoverage([]),
      evidence: snapshotIndependentEvidence(cache),
      sealer: this.#o.identity,
    })
  }


  async adopt(bytes: Uint8Array): Promise<boolean> {
    if (this.#o.kernels.control === null) return false
    const opened = await openSnapshotBundle(bytes, this.#o.logId, true, () => undefined)
    if (opened === null || opened.header.partition !== 'public') return false
    return this.#adoptOpened(bytes, opened)
  }

  async #adoptOpened(bytes: Uint8Array, opened: OpenedSnapshotBundle): Promise<boolean> {
    if (this.#o.kernels.control === null) return false
    await this.#importEvidence(opened)
    const {header, cache} = opened
    if (this.#rejectedBundles.has(rejectionKey(header.sealer, cache.stateRoot, cache.historyDigest))) return false
    if (opened.casNodes.length > 0) await this.#o.cas.putManyVerified(opened.casNodes)
    this.#provisional = {sealer:header.sealer, stateRoot:cache.stateRoot, historyDigest:cache.historyDigest,
      frontierMaxTimestampMs:BigInt(cache.frontierMaxTimestampMs ?? 0n),
      opIds:[...cache.frontierOpIds,...cache.orderOpIds], claim:header.claim}
    this.#replayBase = null
    this.#storedBundle.save(bytes, snapshotRoots(cache, header.derivation))
    await this.#storedBundle.writes
    this.#adopted++
    return true
  }

  #historyHeld(cache: KernelMaterializedCache): boolean {
    return [...cache.frontierOpIds, ...cache.orderOpIds].every(id => this.#o.holdsOperation?.(id) === true)
  }

  async #importEvidence(opened: NonNullable<Awaited<ReturnType<typeof openSnapshotBundle>>>): Promise<void> {
    const evidence = [...snapshotIndependentEvidence(opened.cache), ...opened.header.evidence]
    if (evidence.length === 0) return
    await this.#o.cas.putManyVerified(opened.casNodes.filter(node => node.partition === 'public'))
    await this.#o.importEvidence?.(evidence)
  }

  /** The background verification of a provisional bundle, once every covered public op is held. */
  settlement(publicInputs: ReadonlyMap<string, KernelOperationInput>): ControlSettlement | null {
    return this.#job(this.#provisional, publicInputs)
  }

  /** The audit of a trusted bundle, once every covered public op is held. */
  auditJob(publicInputs: ReadonlyMap<string, KernelOperationInput>): ControlSettlement | null {
    return this.#job(this.#provisional, publicInputs)
  }

  #job(pending: Frontier | null, all: ReadonlyMap<string, KernelOperationInput>): ControlSettlement | null {
    if (pending === null || all.size < pending.opIds.length) return null
    const inputs: KernelOperationInput[] = []
    for (const id of pending.opIds) {
      const input = all.get(id)
      if (input === undefined) return null
      inputs.push(input)
    }
    inputs.sort(compareInputs)
    return { pending, inputs }
  }

  /** Replay exactly the covered public ops on a fresh blind kernel (off the serial lane). Null when a dependency is missing. */
  async replay(job: ControlSettlement): Promise<TopicKernel | null> {
    const verifier = this.#o.kernels.newKernel({ blind: true, replaySliceMs: VERIFY_SLICE_MS })
    try {
      const result = await verifier.materialize(job.inputs)
      if (result.pendingDependencies.length > 0 || result.stuck !== undefined) { verifier.dispose(); return null }
      return verifier
    } catch (error) {
      verifier.dispose()
      throw error
    }
  }

  /** Record candidate verification without replacing independently replayed live kernels. */
  commit(job: ControlSettlement, verifier: TopicKernel): boolean {
    if (this.#provisional !== job.pending) { verifier.dispose(); return false }
    const rev = verifier.revision('local')
    const forged = rev.stateRoot !== job.pending.stateRoot || rev.historyDigest !== job.pending.historyDigest
    if (!forged) this.#invalidateComputation() // Matching state does not verify policy metadata or the exact derivation inputs.
    this.#storedBundle.save(null)
    this.#provisional = null
    verifier.dispose()
    if (forged) {
      this.#replayBase = null
      this.#rejectedBundles.add(rejectionKey(job.pending.sealer, job.pending.stateRoot, job.pending.historyDigest))
      this.#mainAnchor = null
      this.#o.reject({
        kind: 'snapshot_rejected',
        partition: 'public',
        sealer: job.pending.sealer,
        frontier: {
          opCount: job.pending.opIds.length,
          maxTimestampMs: job.pending.frontierMaxTimestampMs.toString(),
          stateRoot: job.pending.stateRoot,
          historyDigest: job.pending.historyDigest,
        },
        reason: 'replay_mismatch',
        trusted: false,
        ...(job.pending.claim === null ? {} : { claim: job.pending.claim }),
      })
    }
    return true
  }
}
