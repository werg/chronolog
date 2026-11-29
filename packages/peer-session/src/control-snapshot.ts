/**
 * Control snapshots of a private log: a sealed bundle (snapshot-codec.ts, `scope: 'control'`) of
 * the public control partition (`$admission`, `$keys`, `$reducers`, `$seals`, `$publications`, …)
 * as this replica's blind control replay holds it, so a never-opened device need not replay the
 * whole public control log before it can render the page or be admitted.
 *
 * The bundle is public: the control partition is public on private logs and blind hosts hold it.
 * Its seal binds the sealer and the covered op set; it confers no trust by itself. Trust is decided
 * from this replica's OWN verified control state (on a never-opened device: genesis) under the
 * stricter of its own `$admission.snapshotTrust` and the one the bundle claims (a bundle can make
 * the policy stricter, never looser):
 *
 * - `administrators` and a sealer that is an administrator in that own state: trusted. Both the
 *   control kernel and the main kernel start from the bundle; no replay. `audit()` replays the
 *   covered ops on demand.
 * - `verify` (or a sealer that is not such an administrator): provisional. Only the main kernel
 *   starts from the bundle, so reads (`session.topic('$*')`, views, the page's publications) are
 *   served at once. The control kernel stays at the replica's own verified state, and everything
 *   that decides access comes from it: the roster (`isReader`, `admission.roster()`), lockbox
 *   opening, key rotation and rewrap, the admission decision. So while provisional, a device
 *   never opens a key from, authors for, or reports itself admitted by the bundle's state; the
 *   state is neither persisted nor re-exported. Once every covered op is held, a background replay
 *   on a fresh blind kernel settles it: matching roots make that kernel the control kernel; a
 *   mismatch discards the bundle (main kernel rebuilt from the held ops), reports
 *   `{ kind: 'snapshot_rejected', scope: 'control', … }` and never adopts it again.
 * - `none`: never adopted.
 *
 * Ops newer than the frontier fold on top as usual; an op that sorts at or before the frontier and
 * is not covered drops the frontier and the replica replays every op it holds.
 */
import type { SigningIdentity } from '@chronolog/authority'
import { combineHistoryDigests, computeStateRoot, type KernelMaterializedCache, type KernelOperationInput, type ReplayCheckpointBase, type ReplayCheckpointCompiler, type TopicKernel } from '@chronolog/materializer'
import { isControlTopic, type ComputationResult } from '@chronolog/protocol'
import { parseCasRef, type BytesStore, type ContentAddressedStore } from '@chronolog/records'
import { StoredSnapshotBundle } from './snapshot-bundle-store.js'
import { holdOwnedRead, inputOwnership, snapshotRoots } from './cas-ownership.js'
import type { ReplicaKernels } from './replica-kernels.js'
import type { SessionContent } from './session-content.js'
import { compareInputs } from './session-model.js'
import { stillAdministrator, type SnapshotRejection, type SnapshotTrustMode } from './snapshot.js'
import { encodeSnapshotBundle, openSnapshotBundle, snapshotCoverage, type OpenedSnapshotBundle } from './snapshot-codec.js'

export interface ControlSnapshotsOptions {
  readonly logId: string
  readonly identity: SigningIdentity
  readonly cas: ContentAddressedStore
  readonly store: BytesStore
  readonly pendingBundleKey: string
  readonly invalidateLocalCache: () => Promise<void>
  readonly kernels: ReplicaKernels
  readonly content: SessionContent
  readonly replayCheckpoint: ReplayCheckpointCompiler
  readonly inputs: () => ReadonlyMap<string, KernelOperationInput>
  /** Report a disproved bundle (`status.snapshotRejections`). */
  readonly reject: (rejection: SnapshotRejection) => void
}

export const PENDING_CONTROL_SNAPSHOT_KEY = 'pending-control-snapshot'

interface Frontier {
  readonly sealer: string
  /** Roots of the control (blind) state the bundle claims. */
  readonly stateRoot: string
  readonly historyDigest: string
  readonly frontierMaxTimestampMs: bigint
  readonly opIds: readonly string[]
}

/** A provisional or trusted control frontier ready to be replayed, with its covered public ops. */
export interface ControlSettlement {
  readonly pending: Frontier
  readonly inputs: readonly KernelOperationInput[]
}

/** How this replica holds an adopted control bundle (`status.controlSnapshot`). */
export type ControlSnapshotState = 'provisional' | 'trusted'

const VERIFY_SLICE_MS = 4
const STRICTNESS: Readonly<Record<SnapshotTrustMode, number>> = { administrators: 0, verify: 1, none: 2 }
const rejectionKey = (sealer: string, stateRoot: string, historyDigest: string): string => `${sealer}\0${stateRoot}\0${historyDigest}`

async function trustMode(kernel: TopicKernel): Promise<SnapshotTrustMode> {
  try {
    const mode = await kernel.query('$admission', { kind: 'snapshotTrust' })
    return mode === 'administrators' || mode === 'none' ? mode : 'verify'
  } catch {
    return 'verify'
  }
}

export class ControlSnapshots {
  readonly #o: ControlSnapshotsOptions
  #provisional: Frontier | null = null
  #trusted: Frontier | null = null
  /** The main kernel restored from a control bundle, while its frontier is still that bundle's. */
  #mainAnchor: { readonly kernel: TopicKernel; readonly restores: number } | null = null
  readonly #rejectedBundles = new Set<string>()
  #adopted = 0
  #replayBase: { readonly computation: ComputationResult; readonly verification: ReplayCheckpointBase['verification'] | null } | null = null
  readonly #storedBundle: StoredSnapshotBundle
  #pendingBundle: Uint8Array | null = null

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
      if (opened === null || opened.header.scope !== 'control' || !await this.#adoptOpened(bytes, opened)) this.#storedBundle.save(null)
    } finally { await held.release() }
  }

  get pendingBundleWrites(): Promise<void> { return this.#storedBundle.writes }

  #invalidateComputation(): void {
    if (this.#replayBase !== null) this.#replayBase = { ...this.#replayBase, verification: null }
  }

  get provisional(): boolean { return this.#provisional !== null }
  get trusted(): boolean { return this.#trusted !== null }
  get state(): ControlSnapshotState | null { return this.#provisional !== null ? 'provisional' : this.#trusted !== null ? 'trusted' : null }
  /** Control bundles this replica adopted (provisional or trusted). */
  get adopted(): number { return this.#adopted }
  get replayBase(): ComputationResult | null { return this.#replayBase?.computation ?? null }
  get checkpointBase(): ReplayCheckpointBase | null {
    const base = this.#replayBase
    return base === null || base.verification === null || this.#provisional !== null
      ? null : { computation: base.computation, verification: base.verification }
  }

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
    this.#trusted = null
    this.#invalidateComputation()
    this.#storedBundle.save(null)
  }

  /**
   * Export this replica's control state as a control bundle sealed by this device: the control
   * kernel's state with every public op it folded as the frontier, plus the CAS nodes it needs
   * (the idempotency node always; reachable public nodes unless `includeReachableCas: false`).
   * Null when there is no verified control state to share: a provisional bundle in use, missing
   * dependencies, history admission that excludes public ops, or fewer than `minOps` ops.
   */
  async export(options: { readonly includeReachableCas?: boolean; readonly minOps?: number; readonly excludesPublicOps: boolean }): Promise<Uint8Array | null> {
    const control = this.#o.kernels.control
    if (control === null || this.#provisional !== null || this.#trusted !== null || options.excludesPublicOps) return null
    if (control.pendingDependencies.length > 0) return null
    const total = control.materializedOutcomes.length + control.frontierOrderLength
    if (total < Math.max(1, options.minOps ?? 1)) return null
    const base = this.checkpointBase
    const checkpoint = await this.#o.replayCheckpoint({
      inputs: [...this.#o.inputs().values()].filter(i => i.core.visibility === 'public'), scope: 'control',
      materialized: control,
      ...(base === null ? {} : { base }),
    })
    const { cache, derivation } = checkpoint
    const current = control.snapshot()
    if (cache.stateRoot !== current.stateRoot || cache.historyDigest !== current.historyDigest) throw new Error('CONTROL_SNAPSHOT_REPLAY_MISMATCH')
    this.#replayBase = { computation: derivation, verification: base?.verification ?? 'replayed' }
    const roots = new Set([parseCasRef(derivation.drvRef), parseCasRef(derivation.outputRef)])
    const casNodes = options.includeReachableCas === false
      ? [{ hash: parseCasRef(derivation.outputRef), bytes: (await this.#o.cas.getRaw(parseCasRef(derivation.outputRef), 'public'))!, partition: 'public' as const }]
      : (await this.#o.content.exportReachable(roots)).filter(node => node.partition === 'public')
    return encodeSnapshotBundle({
      logId: this.#o.logId,
      scope: 'control',
      cache,
      derivation,
      casNodes,
      partitions: checkpoint.partitions,
      envelopes: snapshotCoverage([]),
      evidence: [],
      sealer: this.#o.identity,
    })
  }

  /**
   * Adopt a control bundle on a replica that holds no history yet (the caller checks that). False
   * when it does not open, is for another log, was disproved before, `snapshotTrust` is `none`, or
   * its state cannot be restored here (a CAS node it names is missing).
   */
  async adopt(bytes: Uint8Array): Promise<boolean> {
    if (this.#o.kernels.control === null) return false
    const opened = await openSnapshotBundle(bytes, this.#o.logId, true, () => undefined)
    if (opened === null || opened.header.scope !== 'control') return false
    return this.#adoptOpened(bytes, opened)
  }

  async #adoptOpened(bytes: Uint8Array, opened: OpenedSnapshotBundle): Promise<boolean> {
    const kernels = this.#o.kernels
    const control = kernels.control
    if (control === null) return false
    const { header, cache } = opened
    if (this.#rejectedBundles.has(rejectionKey(header.sealer, cache.stateRoot, cache.historyDigest))) return false
    // Trust from this replica's own verified control state (genesis on a never-opened device).
    const ownMode = await trustMode(control)
    if (ownMode === 'none') return false
    const sealedHere = header.sealer === this.#o.identity.publicKey
    // An administrator in this replica's own current control state (never removed since).
    const adminSealer = ownMode === 'administrators' && await stillAdministrator(control, header.sealer)
    const publication = await this.#o.cas.beginPublication([...snapshotRoots(cache, header.derivation)])
    let restored = false
    try {
      if (opened.casNodes.length > 0) await publication.cas.putManyVerified(opened.casNodes)
      // Load SQLite first when the reducers need it, so the restored main kernel is not replaced.
      await kernels.upgradeForSqlite(cache.topics.$reducers)
      const main = kernels.main
      const mainCache = this.#mainCache(main, cache)
      if (mainCache === null || !await main.restoreSnapshotFrontier(mainCache)) { await publication.abort(); return false }
      restored = true
      // A bundle can only make the policy stricter: an honest bundle that turned trust down is obeyed.
      const claimed = await trustMode(main)
      const mode: SnapshotTrustMode = STRICTNESS[claimed] > STRICTNESS[ownMode] ? claimed : ownMode
      const frontier: Frontier = {
        sealer: header.sealer,
        stateRoot: cache.stateRoot,
        historyDigest: cache.historyDigest,
        frontierMaxTimestampMs: BigInt(cache.frontierMaxTimestampMs ?? 0n),
        opIds: header.ops.ids,
      }
      if (mode === 'none' && !sealedHere) {
        kernels.replace(kernels.newKernel())
        await publication.abort()
        return false
      }
      const trusted = sealedHere || (mode === 'administrators' && adminSealer)
      if (trusted && !await control.restoreSnapshotFrontier(cache)) {
        kernels.replace(kernels.newKernel())
        await publication.abort()
        return false
      }
      this.#mainAnchor = { kernel: main, restores: main.cacheRestores }
      this.#replayBase = header.derivation === null ? null : {
        computation: header.derivation, verification: !trusted ? null : sealedHere ? 'admitted' : 'administrator-trusted',
      }
      this.#provisional = trusted ? null : frontier
      this.#trusted = trusted && !sealedHere ? frontier : null
      if (!sealedHere) await this.#o.invalidateLocalCache()
      this.#storedBundle.save(sealedHere ? null : bytes, snapshotRoots(cache, header.derivation))
      await this.#storedBundle.writes
      await publication.finish({ owners: sealedHere && header.derivation !== null
        ? inputOwnership(this.#o.logId, [header.derivation.drvRef, header.derivation.outputRef]) : [] })
      this.#adopted++
      return true
    } catch (error) { if (!restored) await publication.abort(); throw error }
  }

  /**
   * The main kernel's cache for a control bundle: the replica's genesis state of every other
   * partition (it holds no op of them yet) with the bundle's public partition.
   */
  #mainCache(main: TopicKernel, cache: KernelMaterializedCache): KernelMaterializedCache | null {
    if (main.frontierOrderLength > 0 || main.materializedOutcomes.length > 0) return null
    const base = main.exportMaterializedCache()
    const topics = { ...Object.fromEntries(Object.entries(base.topics).filter(([t]) => !isControlTopic(t))), ...cache.topics }
    const historyDigests = { ...base.historyDigests, ...cache.historyDigests }
    const executionState = { ...base.executionState, ...cache.executionState }
    return {
      ...cache,
      blindHostMode: false,
      topics,
      historyDigests,
      executionState,
      stateRoot: computeStateRoot(topics, true, executionState),
      historyDigest: combineHistoryDigests(historyDigests),
    }
  }

  /**
   * Re-judge a trusted control bundle against the current control state: when its sealer is no
   * longer an administrator (removed) or `snapshotTrust` is no longer `administrators`, the control
   * state must come from this replica's own replay again. True when it was dropped: the caller
   * replaces the control and main kernels (both rest on the bundle's state) and replays every held op.
   */
  async recheckTrusted(): Promise<boolean> {
    const trusted = this.#trusted
    const control = this.#o.kernels.control
    if (trusted === null || control === null) return false
    if (await trustMode(control) === 'administrators' && await stillAdministrator(control, trusted.sealer)) return false
    if (this.#trusted !== trusted) return false
    this.#trusted = null
    this.#mainAnchor = null
    this.#invalidateComputation()
    this.#storedBundle.save(null)
    return true
  }

  /** The background verification of a provisional bundle, once every covered public op is held. */
  settlement(publicInputs: ReadonlyMap<string, KernelOperationInput>): ControlSettlement | null {
    return this.#job(this.#provisional, publicInputs)
  }

  /** The audit of a trusted bundle, once every covered public op is held. */
  auditJob(publicInputs: ReadonlyMap<string, KernelOperationInput>): ControlSettlement | null {
    return this.#job(this.#trusted, publicInputs)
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
      if (result.pendingDependencies.length > 0) { verifier.dispose(); return null }
      return verifier
    } catch (error) {
      verifier.dispose()
      throw error
    }
  }

  /**
   * Commit a replay (on the serial lane): the verifier becomes the control kernel either way. A
   * mismatch discards the bundle: the main kernel is rebuilt from the held ops and the bundle is
   * reported and never adopted again. Returns false (verifier disposed) when the frontier is no
   * longer the one replayed, or when an audit confirmed a trusted bundle (nothing changes).
   */
  commit(job: ControlSettlement, verifier: TopicKernel): boolean {
    const audit = this.#trusted === job.pending
    if (!audit && this.#provisional !== job.pending) { verifier.dispose(); return false }
    const rev = verifier.revision('local')
    const forged = rev.stateRoot !== job.pending.stateRoot || rev.historyDigest !== job.pending.historyDigest
    if (!forged) this.#invalidateComputation() // Matching state does not verify policy metadata or the exact derivation inputs.
    this.#storedBundle.save(null)
    if (audit && !forged) {
      this.#trusted = null
      verifier.dispose()
      return false
    }
    this.#provisional = null
    this.#trusted = null
    this.#o.kernels.replaceControl(verifier)
    if (forged) {
      this.#replayBase = null
      this.#rejectedBundles.add(rejectionKey(job.pending.sealer, job.pending.stateRoot, job.pending.historyDigest))
      this.#mainAnchor = null
      this.#o.kernels.replace(this.#o.kernels.newKernel())
      this.#o.reject({
        kind: 'snapshot_rejected',
        scope: 'control',
        sealer: job.pending.sealer,
        frontier: {
          opCount: job.pending.opIds.length,
          maxTimestampMs: job.pending.frontierMaxTimestampMs.toString(),
          stateRoot: job.pending.stateRoot,
          historyDigest: job.pending.historyDigest,
        },
        reason: 'replay_mismatch',
        trusted: audit,
      })
    }
    return true
  }
}

