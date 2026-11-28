/**
 * Snapshot module of an `ApplicationSession`: the one adoption path for snapshot bundles
 * (snapshot-codec.ts) — peer `snapshot` messages, host-cached `materializedSnapshot`, checkpoint
 * bootstrap and the replica's own sealed materialized cache — plus bundle export.
 *
 * Trust has two states, decided from the bundle alone:
 * - verified: the bundle was sealed by this device (its own cache, a host-cached bundle it
 *   produced, a checkpoint the caller handed it), or its embedded checkpoint evidence is verified
 *   by the log's `$admission` policy and attests exactly the bundle's frontier;
 * - provisional: anything else. The state serves reads at once but is never persisted,
 *   re-exported or used for control decisions until replaying the covered ops reproduces it (or
 *   replaces it). That replay runs in the background once every covered op is held
 *   (`settlement` / `replayProvisional` / `commitSettlement`), never ahead of a read.
 */
import { compareOperationOrder } from '@chronolog/protocol'
import {
  evaluateAdmission,
  evidenceDigest,
  type AdmissionCheckpointPayload,
  type AdmissionDecision,
  type AdmissionEvidence,
  type SigningIdentity,
} from '@chronolog/authority'
import type { KernelMaterializedCache, KernelOperationInput, TopicKernel } from '@chronolog/materializer'
import type { BytesStore, ContentAddressedStore } from '@chronolog/records'
import type { FactStore } from './fact-store.js'
import type { SessionContent } from './session-content.js'
import type { CheckpointBootstrapSnapshot, SessionCasNode } from './session-model.js'
import {
  checkpointInclusionRefs,
  encodeSnapshotBundle,
  openSnapshotBundle,
  snapshotCoverage,
  snapshotEvidence,
  type OpenedSnapshotBundle,
  type SnapshotBundleHeader,
} from './snapshot-codec.js'

export interface SessionSnapshotsOptions {
  readonly logId: string
  readonly privateLog: boolean
  readonly blindHostMode: boolean
  readonly identity: SigningIdentity
  readonly cas: ContentAddressedStore
  readonly store: BytesStore
  /** Store key of the sealed local cache (`v2/<logId>/materialized-cache`). */
  readonly cacheKey: string
  readonly facts: FactStore
  readonly content: SessionContent
  readonly kernel: () => TopicKernel
  /** Swap the main kernel (disposes the previous one, drops the final kernel). */
  readonly replaceKernel: (next: TopicKernel) => void
  readonly newKernel: (options?: { readonly blind?: boolean }) => TopicKernel
  readonly upgradeKernelForSqlite: (reducers: unknown) => Promise<void>
  /** Private full replica: the blind kernel folding every public op this replica verified. */
  readonly controlKernel: () => TopicKernel | null
  readonly admission: () => AdmissionDecision
  readonly defaultKey: (epoch: number) => Uint8Array | undefined
  readonly currentDefaultEpoch: () => number
  readonly hasDefaultKeys: () => boolean
  /** Non-default key-group bindings exist (their topics must never be sealed under the default key). */
  readonly hasGroupBindings: () => boolean
}

interface Provisional {
  readonly stateRoot: string
  readonly historyDigest: string
  readonly opIds: readonly string[]
}

/** A provisional frontier ready to be verified, with the covered ops in canonical order. */
export interface SnapshotSettlement {
  readonly pending: Provisional
  readonly inputs: readonly KernelOperationInput[]
}

export class SessionSnapshots {
  readonly #o: SessionSnapshotsOptions
  /** Host-cached bundle bytes waiting for the default key (`materializedSnapshot`). */
  #pendingBytes: Uint8Array | null = null
  #pendingBundle: OpenedSnapshotBundle | null = null
  /** The replica's own sealed cache, waiting for the ops of its suffix. */
  #pendingCache: KernelMaterializedCache | null = null
  #provisional: Provisional | null = null
  #rejected = 0
  #cacheHits = 0
  #lastPersistedDigest = ''
  /** State at the latest verified checkpoint (computed once per checkpoint, for export). */
  #attested: { readonly key: string; readonly cache: KernelMaterializedCache; readonly roots: ReadonlySet<string>; readonly partitions: SnapshotBundleHeader['partitions'] } | null = null

  constructor(options: SessionSnapshotsOptions) { this.#o = options }

  get provisional(): boolean { return this.#provisional !== null }
  get rejected(): number { return this.#rejected }
  get cacheHits(): number { return this.#cacheHits }
  get lastPersistedDigest(): string { return this.#lastPersistedDigest }

  /** Forget the provisional frontier (the kernel it rested on was replaced). */
  dropProvisional(): void { this.#provisional = null }

  stageBytes(bytes: Uint8Array): void { this.#pendingBytes = bytes.slice() }

  async #open(bytes: Uint8Array, ownStore = false): Promise<OpenedSnapshotBundle | null> {
    if (this.#o.privateLog && this.#o.blindHostMode && !ownStore) return null
    const opened = await openSnapshotBundle(bytes, this.#o.logId, this.#o.privateLog, epoch => this.#o.defaultKey(epoch), { ownStore })
    if (opened === null || opened.cache.blindHostMode !== this.#o.blindHostMode) return null
    // A plaintext private-log bundle is only ever this device's own local cache.
    if (this.#o.privateLog && opened.header.sealing === 'plain' && opened.header.sealer !== this.#o.identity.publicKey) return null
    return opened
  }

  /** Stage a peer bundle for adoption by the next materialization; false when it does not open. */
  async stage(bytes: Uint8Array): Promise<boolean> {
    const opened = await this.#open(bytes)
    if (opened === null) return false
    this.#pendingBundle = opened
    return true
  }

  /**
   * Load the persisted local cache. It is used only when this device sealed it; its suffix op ids
   * were verified by this replica before they were folded in (frontier ids never become trusted).
   */
  async hydrateLocalCache(bytes: Uint8Array): Promise<void> {
    const opened = await this.#open(bytes, true)
    if (opened === null || opened.header.sealer !== this.#o.identity.publicKey) return
    if (opened.casNodes.length > 0) await this.#o.cas.putManyVerified(opened.casNodes)
    this.#pendingCache = opened.cache
    this.#o.facts.trust(opened.cache.orderOpIds)
  }

  /** Is the bundle verified (sealed here, or attested by embedded evidence the log's policy verifies)? */
  async #verified(header: SnapshotBundleHeader): Promise<boolean> {
    if (header.sealer === this.#o.identity.publicKey) return true
    const target = header.evidence.at(-1)
    if (target === undefined) return false
    // The policy is the replica's own: its control kernel (public ops it verified itself) on a
    // private log, the genesis-pinned `$admission` state otherwise. Never state from the bundle.
    const own = this.#o.controlKernel()
    const kernel = own ?? this.#o.newKernel()
    try {
      const decision = await evaluateAdmission({
        logId: this.#o.logId,
        ops: checkpointInclusionRefs(target),
        evidence: header.evidence,
        evaluator: kernel.createAdmissionEvaluator(),
      })
      return await snapshotEvidence(header, decision.verifiedEvidence) !== null
    } catch {
      return false
    } finally {
      if (own === null) kernel.dispose()
    }
  }

  /**
   * Adopt a bundle's state as this replica's frontier (only when it is ahead of what the replica
   * materialized, unless `force`). The covered ops are not replayed; a provisional bundle is
   * verified by a background replay once they are all held.
   */
  async adopt(
    bundle: { readonly cache: KernelMaterializedCache; readonly casNodes: OpenedSnapshotBundle['casNodes']; readonly header?: SnapshotBundleHeader },
    options: { readonly force?: boolean } = {},
  ): Promise<boolean> {
    const { cache, casNodes, header } = bundle
    const opIds = [...cache.frontierOpIds, ...cache.orderOpIds]
    if (options.force !== true && opIds.length <= this.#o.kernel().revision('local').orderLength) return false
    if (casNodes.length > 0) await this.#o.cas.putManyVerified(casNodes)
    await this.#o.upgradeKernelForSqlite(cache.topics.$reducers)
    // No header: checkpoint state the caller vouched for, sealed here.
    const verified = header === undefined || await this.#verified(header)
    if (!await this.#o.kernel().restoreSnapshotFrontier(cache)) return false
    this.#cacheHits++
    this.#provisional = verified ? null : { stateRoot: cache.stateRoot, historyDigest: cache.historyDigest, opIds }
    return true
  }

  /**
   * Adopt checkpoint state the caller vouches for (`admission.bootstrapFromCheckpoint`): it goes
   * through the same adoption path as a bundle sealed by this device.
   */
  async adoptCheckpoint(snapshot: CheckpointBootstrapSnapshot, frontier: { readonly includedOpIds: readonly string[]; readonly closedThroughMs: bigint }): Promise<boolean> {
    const cache: KernelMaterializedCache = {
      v: 2,
      logId: this.#o.logId,
      blindHostMode: this.#o.blindHostMode,
      topics: snapshot.topics,
      seenOpsRoot: snapshot.seenOpsRoot,
      historyDigest: snapshot.historyDigest,
      historyDigests: snapshot.historyDigests,
      stateRoot: snapshot.stateRoot,
      frontierOpIds: frontier.includedOpIds,
      frontierMaxTimestampMs: frontier.closedThroughMs,
      orderOpIds: [],
      outcomes: [],
      topicLastOpIds: {},
    }
    return this.adopt({ cache, casNodes: [] }, { force: true })
  }

  /**
   * Run during materialization, before the main kernel folds `eligible`: open a host-cached
   * bundle once the key is held, adopt a staged bundle, and restore the local cache.
   */
  async beforeMaterialize(all: ReadonlyMap<string, KernelOperationInput>, eligible: readonly KernelOperationInput[]): Promise<void> {
    if (this.#pendingBytes !== null) {
      const opened = await this.#open(this.#pendingBytes)
      if (opened !== null) {
        this.#pendingBundle = opened
        this.#pendingBytes = null
      } else if (this.#o.hasDefaultKeys() || !this.#o.privateLog) {
        this.#pendingBytes = null
      }
    }
    if (this.#pendingBundle !== null) {
      const bundle = this.#pendingBundle
      this.#pendingBundle = null
      await this.adopt(bundle)
    }
    if (this.#pendingCache !== null && (eligible.length > 0 || this.#pendingCache.frontierOpIds.length > 0)) {
      const cached = this.#pendingCache
      this.#pendingCache = null
      await this.#o.upgradeKernelForSqlite(cached.topics.$reducers)
      if (await this.#o.kernel().restoreMaterializedCache(cached, eligible)) {
        this.#cacheHits++
        // The stored cache already describes this revision; do not rewrite it unless it changes.
        this.#lastPersistedDigest = this.#o.kernel().revision('local').digest
      }
    }
  }

  /**
   * The settlement a provisional frontier is ready for: every op it covers is held. Null otherwise.
   * Settlement never blocks reads: the adopted state serves them while `replayProvisional` runs.
   */
  settlement(all: ReadonlyMap<string, KernelOperationInput>): SnapshotSettlement | null {
    const pending = this.#provisional
    if (pending === null || all.size < pending.opIds.length) return null
    const inputs: KernelOperationInput[] = []
    for (const id of pending.opIds) {
      const input = all.get(id)
      if (input === undefined) return null
      inputs.push(input)
    }
    return { pending, inputs }
  }

  /**
   * Replay exactly the covered ops on a fresh kernel (off the session's serial lane). Null when a
   * dependency is still missing; the caller commits the result with `commitSettlement`.
   */
  async replayProvisional(job: SnapshotSettlement): Promise<TopicKernel | null> {
    const verifier = this.#o.newKernel()
    try {
      const replay = await verifier.materialize(job.inputs)
      if (replay.pendingDependencies.length > 0) { verifier.dispose(); return null }
      return verifier
    } catch (error) {
      verifier.dispose()
      throw error
    }
  }

  /**
   * Swap in the replayed kernel when the frontier it verified is still the provisional one; it
   * becomes the main kernel either way. A replay that does not reproduce the bundle's stateRoot and
   * historyDigest means the bundle was forged; its state is gone. False (verifier disposed) when
   * the frontier was replaced meanwhile.
   */
  commitSettlement(job: SnapshotSettlement, verifier: TopicKernel): boolean {
    if (this.#provisional !== job.pending) { verifier.dispose(); return false }
    const rev = verifier.revision('local')
    if (rev.stateRoot !== job.pending.stateRoot || rev.historyDigest !== job.pending.historyDigest) this.#rejected++
    this.#o.replaceKernel(verifier)
    return true
  }

  /** Seal the main kernel's state (with its suffix) as the local cache. */
  async persistLocal(revisionDigest: string): Promise<void> {
    const kernel = this.#o.kernel()
    if (
      this.#provisional !== null || // unverified snapshot state is never persisted
      kernel.pendingDependencies.length > 0 ||
      (kernel.materializedOutcomes.length === 0 && kernel.frontierOrderLength === 0) ||
      revisionDigest === this.#lastPersistedDigest
    ) {
      return
    }
    try {
      await kernel.commitSeenOpsRoot()
      const cache = kernel.exportMaterializedCache()
      const bytes = await encodeSnapshotBundle({
        logId: this.#o.logId,
        cache,
        casNodes: [],
        partitions: kernel.partitionRoots(),
        envelopes: snapshotCoverage(this.#o.facts.envelopeDigestsOf([...cache.frontierOpIds, ...cache.orderOpIds])),
        evidence: [],
        sealer: this.#o.identity,
      })
      await this.#o.store.put(this.#o.cacheKey, bytes, { durability: 'relaxed' })
      this.#o.facts.trust(cache.orderOpIds)
      this.#lastPersistedDigest = revisionDigest
    } catch { /* best-effort cache persistence */ }
  }

  /**
   * State at the latest verified admission checkpoint whose ops this replica holds, computed on a
   * fresh kernel once per checkpoint (or taken from the main kernel when it is exactly there).
   */
  async #attestedFrontier(): Promise<{ readonly evidence: readonly AdmissionEvidence[]; readonly cache: KernelMaterializedCache; readonly roots: ReadonlySet<string>; readonly partitions: SnapshotBundleHeader['partitions'] } | null> {
    const verified = this.#o.admission().verifiedEvidence
    let target: AdmissionEvidence | null = null
    let targetClosed = -1n
    for (const ev of verified) {
      const p = ev.payload as Partial<AdmissionCheckpointPayload> | null
      if (p === null || typeof p !== 'object' || !Array.isArray(p.inclusions) || typeof p.stateRoot !== 'string') continue
      const closed = BigInt(p.closedThroughMs ?? -1n)
      if (closed > targetClosed) { target = ev; targetClosed = closed }
    }
    if (target === null) return null
    const payload = target.payload as AdmissionCheckpointPayload
    // The evidence chain a verifier needs for monotonic policy handoff: every verified record up to
    // the target, oldest first, the target last.
    const closedOf = (ev: AdmissionEvidence): bigint => BigInt((ev.payload as Partial<AdmissionCheckpointPayload> | null)?.closedThroughMs ?? -1n)
    const chain = verified.filter(ev => ev !== target && closedOf(ev) <= targetClosed)
    chain.sort((a, b) => (closedOf(a) < closedOf(b) ? -1 : closedOf(a) > closedOf(b) ? 1 : 0))
    chain.push(target)
    const key = await evidenceDigest(target)
    if (this.#attested?.key !== key) {
      const kernel = this.#o.kernel()
      const covered = new Set(payload.inclusions.map(i => i.opId))
      const main = kernel.exportMaterializedCache({ suffix: false })
      if (main.stateRoot === payload.stateRoot && main.historyDigest === payload.historyDigest && main.frontierOpIds.length === covered.size && main.frontierOpIds.every(id => covered.has(id))) {
        await kernel.commitSeenOpsRoot()
        this.#attested = { key, cache: kernel.exportMaterializedCache({ suffix: false }), roots: kernel.gcRoots(), partitions: kernel.partitionRoots() }
      } else {
        const all = this.#o.facts.kernelInputs(this.#o.blindHostMode)
        const inputs: KernelOperationInput[] = []
        for (const id of covered) {
          const input = all.get(id)
          if (input === undefined) return null
          inputs.push(input)
        }
        inputs.sort((a, b) => compareOperationOrder(
          { authorTimestampMs: a.core.authorTimestampMs, author: a.core.author, opId: a.opId },
          { authorTimestampMs: b.core.authorTimestampMs, author: b.core.author, opId: b.opId },
        ))
        const temp = this.#o.newKernel()
        try {
          const res = await temp.materialize(inputs)
          if (res.pendingDependencies.length > 0) return null
          const seen = await temp.commitSeenOpsRoot()
          const rev = temp.revision('local')
          if (rev.stateRoot !== payload.stateRoot || rev.historyDigest !== payload.historyDigest || seen !== payload.seenOpsRoot) return null
          this.#attested = { key, cache: temp.exportMaterializedCache({ suffix: false }), roots: temp.gcRoots(), partitions: temp.partitionRoots() }
        } finally {
          temp.dispose()
        }
      }
    }
    const attested = this.#attested
    return { evidence: chain, cache: attested.cache, roots: attested.roots, partitions: attested.partitions }
  }

  /**
   * Export a bundle for peers and hosts: the state at the latest verified checkpoint (attested by
   * its embedded evidence) when there is one, otherwise the current frontier (provisional for
   * receivers). Private logs seal the body under the current default epoch key.
   */
  async export(options: { readonly includeReachableCas?: boolean; readonly minOps?: number }): Promise<Uint8Array | null> {
    const kernel = this.#o.kernel()
    const totalOps = kernel.materializedOutcomes.length + kernel.frontierOrderLength
    if (
      totalOps < (options.minOps ?? 1) ||
      kernel.pendingDependencies.length > 0 ||
      // Never relay state this replica has not verified itself.
      this.#provisional !== null ||
      // Topics of other key groups would leak to every default-key holder (bundles are sealed
      // under the default epoch key only).
      this.#o.hasGroupBindings()
    ) {
      return null
    }
    let encryption: { readonly epoch: number; readonly key: Uint8Array } | undefined
    if (this.#o.privateLog) {
      if (this.#o.blindHostMode) return null
      const epoch = this.#o.currentDefaultEpoch()
      const key = epoch >= 0 ? this.#o.defaultKey(epoch) : undefined
      if (key === undefined) return null
      encryption = { epoch, key }
    }
    const attested = await this.#attestedFrontier()
    let cache: KernelMaterializedCache, roots: Set<string>, partitions: SnapshotBundleHeader['partitions'], evidence: readonly AdmissionEvidence[]
    if (attested !== null) {
      ;({ cache, partitions, evidence } = attested)
      roots = new Set(attested.roots)
    } else {
      await kernel.commitSeenOpsRoot()
      cache = kernel.exportMaterializedCache({ suffix: false })
      roots = kernel.gcRoots()
      partitions = kernel.partitionRoots()
      evidence = []
    }
    roots.add(cache.seenOpsRoot)
    const casNodes: SessionCasNode[] = options.includeReachableCas === false ? [] : await this.#o.content.exportReachable(roots)
    return encodeSnapshotBundle({
      logId: this.#o.logId,
      cache,
      casNodes,
      partitions,
      envelopes: snapshotCoverage(this.#o.privateLog ? this.#o.facts.envelopeDigestsOf(cache.frontierOpIds) : []),
      evidence,
      sealer: this.#o.identity,
      ...(encryption === undefined ? {} : { encryption }),
    })
  }
}
