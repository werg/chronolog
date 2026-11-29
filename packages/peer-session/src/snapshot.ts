/**
 * Snapshot module of an `ApplicationSession`: the one adoption path for snapshot bundles
 * (snapshot-codec.ts) — peer `snapshot` messages, host-cached `materializedSnapshot`, checkpoint
 * bootstrap and the replica's own sealed materialized cache — plus bundle export.
 *
 * Trust is decided from the bundle header and this replica's own `$admission` (its control replay,
 * never state from the bundle or the host), under the log's `snapshotTrust` policy:
 * - verified: the bundle was sealed by this device (its own cache, a host-cached bundle it
 *   produced, a checkpoint the caller handed it), or its embedded checkpoint evidence is verified
 *   by the log's `$admission` policy and attests exactly the bundle's frontier;
 * - trusted (`snapshotTrust: 'administrators'`): sealed by a member who was an administrator at the
 *   bundle's frontier. Used like a verified bundle: reads, export and control decisions need no
 *   replay of the ops it covers. Once every covered op is held, the same background replay as for
 *   a provisional bundle audits it and, when it reproduces the bundle, becomes the main kernel: a
 *   restored frontier has no outcomes or events for the ops it covers, so without that replay a
 *   view over events would lack them for good;
 * - provisional (`verify`, the default): anything else. The state serves reads at once but is
 *   never persisted, re-exported or used for control decisions until replaying the covered ops
 *   reproduces it (or replaces it). That replay runs in the background once every covered op is
 *   held (`settlement` / `replayProvisional` / `commitSettlement`), never ahead of a read.
 * Under `snapshotTrust: 'none'` another device's bundle is never adopted. A bundle a replay
 * disproved is discarded, reported (`SnapshotRejection`) and never adopted again.
 */
import {
  evaluateAdmission,
  evidenceDigest,
  type AdmissionCheckpointPayload,
  type AdmissionDecision,
  type AdmissionEvidence,
  type SigningIdentity,
} from '@chronolog/authority'
import { encodeMaterializedCache, loadOutcomeArchive, type KernelMaterializedCache, type LoadedOutcomeArchive, type KernelOperationInput, type TopicKernel } from '@chronolog/materializer'
import { compareInputs } from './session-model.js'
import { standardModuleHashes } from './standard-modules.js'
import { writeBytesMany, type BytesStore, type ContentAddressedStore } from '@chronolog/records'
import type { FactStore } from './fact-store.js'
import type { SessionContent } from './session-content.js'
import type { CheckpointBootstrapSnapshot, SessionCasNode } from './session-model.js'
import {
  checkpointInclusionRefs,
  encodeSnapshotBundle,
  openSnapshotBundle,
  snapshotCoverage,
  CoverageTracker,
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
  /** Store key of the envelope heads written with it (`v2/<logId>/fact-heads`). */
  readonly headsKey: string
  /**
   * Store key of the bundle the state provisionally rests on (`v2/<logId>/provisional-snapshot`):
   * written when a peer's bundle is adopted provisionally, removed once it settles, is rejected or
   * is replaced, and re-staged on open, so a reload during a first visit re-adopts it.
   */
  readonly provisionalKey: string
  readonly facts: FactStore
  readonly content: SessionContent
  readonly kernel: () => TopicKernel
  /** Swap the main kernel (disposes the previous one, drops the final kernel). */
  readonly replaceKernel: (next: TopicKernel) => void
  readonly newKernel: (options?: { readonly blind?: boolean; readonly replaySliceMs?: number }) => TopicKernel
  readonly upgradeKernelForSqlite: (reducers: unknown) => Promise<void>
  /** Private full replica: the blind kernel folding every public op this replica verified. */
  readonly controlKernel: () => TopicKernel | null
  /** A forged bundle was detected and discarded. */
  readonly onRejected: (rejection: SnapshotRejection) => void
  readonly admission: () => AdmissionDecision
  readonly defaultKey: (epoch: number) => Uint8Array | undefined
  readonly currentDefaultEpoch: () => number
  readonly hasDefaultKeys: () => boolean
  /** Non-default key-group bindings exist (their topics must never be sealed under the default key). */
  readonly hasGroupBindings: () => boolean
  /** The main kernel serves a provisional control bundle's state (never persisted or re-exported). */
  readonly controlProvisional: () => boolean
  /** The main kernel's frontier is a control bundle's only: an application bundle may replace it. */
  readonly mainIsControlOnly: () => boolean
}

interface Provisional {
  readonly sealer: string
  readonly stateRoot: string
  readonly historyDigest: string
  readonly frontierMaxTimestampMs: bigint
  readonly opIds: readonly string[]
  /** Envelope digests the bundle's header covers (private logs; empty without a header). */
  readonly envelopeDigests: readonly string[]
}

/** A provisional (or trusted, when audited) frontier ready to be verified, with its covered ops. */
export interface SnapshotSettlement {
  readonly pending: Provisional
  readonly inputs: readonly KernelOperationInput[]
}

/** `$admission.snapshotTrust` (CRDT contract §4). */
/** Replay slice (ms) of a background snapshot verifier (see `TopicKernelOptions.replaySliceMs`). */
const VERIFY_SLICE_MS = 4

export type SnapshotTrustMode = 'verify' | 'administrators' | 'none'

/** A bundle whose state the replay of its covered ops did not reproduce (`snapshot_rejected`). */
export interface SnapshotRejection {
  readonly kind: 'snapshot_rejected'
  /** `state` (an application snapshot) or `control` (a control bundle, control-snapshot.ts). */
  readonly scope: 'state' | 'control'
  /** Device that sealed the bundle (its header's `sealer`). */
  readonly sealer: string
  readonly frontier: { readonly opCount: number; readonly maxTimestampMs: string; readonly stateRoot: string; readonly historyDigest: string }
  readonly reason: 'replay_mismatch'
  /** Whether the bundle had been trusted without replay (`administrators`) and was caught by an audit. */
  readonly trusted: boolean
}

const rejectionKey = (sealer: string, stateRoot: string, historyDigest: string): string => `${sealer}\0${stateRoot}\0${historyDigest}`

/** A bundle waiting for the next materialization: its bytes, and the opened bundle once the key is held. */
interface PendingBundle {
  readonly bytes: Uint8Array
  opened: OpenedSnapshotBundle | null
  /** Re-staged from this replica's store (`provisionalKey`): dropped from the store when unusable. */
  readonly stored: boolean
}

/** Store key (under `v2/<logId>/`) of the bundle a provisional state rests on. */
export const PROVISIONAL_SNAPSHOT_KEY = 'provisional-snapshot'

/**
 * Is `sealer` an administrator in `kernel`'s current `$admission` state, and not a removed member?
 * (CRDT contract §7: a bundle is trusted without replay only while its sealer still is one.)
 */
export async function stillAdministrator(kernel: TopicKernel, sealer: string): Promise<boolean> {
  try {
    if (await kernel.query('$admission', { kind: 'can', capability: 'administrator', actor: sealer }) !== true) return false
  } catch {
    return false
  }
  const state = kernel.topic('$admission')
  const admission = state !== null && typeof state === 'object' && !Array.isArray(state) ? (state as { readonly admission?: unknown }).admission : undefined
  const removed = admission !== null && typeof admission === 'object' && !Array.isArray(admission) ? (admission as { readonly removed?: unknown }).removed : undefined
  return !(Array.isArray(removed) && removed.includes(sealer))
}

/** `session.snapshotDelta()`: what a bundle of the current state adds to one exported earlier. */
export interface SnapshotDelta {
  /** State root of the state a bundle would export now. */
  readonly stateRoot: string
  /** Whether the earlier state was known (false: every page counted). */
  readonly known: boolean
  /** CAS pages (nodes) and their bytes reachable now but not from the earlier state. */
  readonly pages: number
  readonly bytes: number
  /** Encoded size of the frontier itself (topics and order ids), shipped with every bundle. */
  readonly stateBytes: number
}

const EMPTY_SET: ReadonlySet<string> = new Set()

export class SessionSnapshots {
  readonly #o: SessionSnapshotsOptions
  /** Bundles to adopt (host-cached, peer-supplied, re-staged), in arrival order; opened when the key is held. */
  #pending: PendingBundle[] = []
  /** Serializes writes and removals of the stored provisional bundle. */
  #provisionalWrites: Promise<void> = Promise.resolve()
  #provisionalStored = false
  /** The replica's own sealed cache, waiting for the ops of its suffix. */
  #pendingCache: KernelMaterializedCache | null = null
  #pendingArchive: LoadedOutcomeArchive | null = null
  /** Covered op and envelope sets of the local cache, tracked across persists (incremental digests). */
  readonly #opsCoverage = new CoverageTracker()
  readonly #envelopesCoverage = new CoverageTracker()
  #provisional: Provisional | null = null
  /** Frontier trusted without replay (`administrators`); `audit()` can still verify it. */
  #trusted: Provisional | null = null
  /** Bundles (sealer, roots) a replay disproved: never adopted again. */
  readonly #rejectedBundles = new Set<string>()
  readonly #rejections: SnapshotRejection[] = []
  #rejected = 0
  #cacheHits = 0
  #lastPersistedDigest = ''
  /** State at the latest verified checkpoint (computed once per checkpoint, for export). */
  #attested: { readonly key: string; readonly cache: KernelMaterializedCache; readonly roots: ReadonlySet<string>; readonly partitions: SnapshotBundleHeader['partitions'] } | null = null

  constructor(options: SessionSnapshotsOptions) { this.#o = options }

  get provisional(): boolean { return this.#provisional !== null }
  /** True while the state rests on a bundle trusted without replay (`snapshotTrust: 'administrators'`). */
  get trusted(): boolean { return this.#trusted !== null }
  get rejected(): number { return this.#rejected }
  /**
   * Envelope digests the unsettled (provisional or trusted) frontier's bundle covers. A sync link
   * counts them as held: a host that stored the same checkpoint keeps them only as tombstones.
   */
  get coveredEnvelopeDigests(): readonly string[] { return (this.#provisional ?? this.#trusted)?.envelopeDigests ?? [] }
  /** The latest rejections (at most 8), oldest first. */
  get rejections(): readonly SnapshotRejection[] { return this.#rejections }
  get cacheHits(): number { return this.#cacheHits }
  get lastPersistedDigest(): string { return this.#lastPersistedDigest }

  /** Forget the provisional / trusted frontier (the kernel it rested on was replaced). */
  dropProvisional(): void {
    if (this.#provisional !== null || this.#trusted !== null) this.#storeProvisional(null)
    this.#provisional = null
    this.#trusted = null
  }

  /** Stage bundle bytes (host-cached `materializedSnapshot`), opened once the default key is held. */
  stageBytes(bytes: Uint8Array): void { this.#pending.push({ bytes: bytes.slice(), opened: null, stored: false }) }

  /** Re-stage the bundle a previous session rested on, provisional or trusted (`provisionalKey`). */
  restageProvisional(bytes: Uint8Array): void {
    if (bytes.length === 0) return
    this.#provisionalStored = true
    this.#pending.push({ bytes: bytes.slice(), opened: null, stored: true })
  }

  /** Writes (bytes) or removes (null) the stored provisional bundle, in call order, best effort. */
  #storeProvisional(bytes: Uint8Array | null): void {
    if (bytes === null && !this.#provisionalStored) return
    this.#provisionalStored = bytes !== null
    const store = this.#o.store
    const key = this.#o.provisionalKey
    this.#provisionalWrites = this.#provisionalWrites.then(async () => {
      if (bytes !== null) await store.put(key, bytes, { durability: 'relaxed' })
      else if (store.delete !== undefined) await store.delete(key, { durability: 'relaxed' })
      else await store.put(key, new Uint8Array(0), { durability: 'relaxed' })
    }).catch(() => undefined)
  }

  /** Settles once every queued write or removal of the stored provisional bundle has run. */
  get provisionalWrites(): Promise<void> { return this.#provisionalWrites }

  async #open(bytes: Uint8Array, ownStore = false): Promise<OpenedSnapshotBundle | null> {
    if (this.#o.privateLog && this.#o.blindHostMode && !ownStore) return null
    const opened = await openSnapshotBundle(bytes, this.#o.logId, this.#o.privateLog, epoch => this.#o.defaultKey(epoch), { ownStore })
    if (opened === null || opened.header.scope !== 'state' || opened.cache.blindHostMode !== this.#o.blindHostMode) return null
    // A plaintext private-log bundle is only ever this device's own local cache.
    if (this.#o.privateLog && opened.header.sealing === 'plain' && opened.header.sealer !== this.#o.identity.publicKey) return null
    return opened
  }

  /** Stage a peer bundle for adoption by the next materialization; false when it does not open. */
  async stage(bytes: Uint8Array): Promise<boolean> {
    const opened = await this.#open(bytes)
    if (opened === null) return false
    this.#pending.push({ bytes: bytes.slice(), opened, stored: false })
    return true
  }

  /**
   * Load the persisted local cache. It is used only when this device sealed it; its suffix op ids
   * were verified by this replica before they were folded in (frontier ids never become trusted).
   */
  /** Outcomes of the hydrated (not yet restored) local cache: the order fields of every op it folded. */
  get pendingLocalOutcomes(): KernelMaterializedCache['outcomes'] {
    if (this.#pendingCache === null) return []
    const archived = this.#pendingArchive?.outcomes ?? []
    return archived.length === 0 ? this.#pendingCache.outcomes : [...archived, ...this.#pendingCache.outcomes]
  }

  async hydrateLocalCache(bytes: Uint8Array): Promise<void> {
    const opened = await this.#open(bytes, true)
    if (opened === null || opened.header.sealer !== this.#o.identity.publicKey) return
    if (opened.casNodes.length > 0) await this.#o.cas.putManyVerified(opened.casNodes)
    // Folded outcomes live in CAS pages; a cache whose archive is not held cannot be restored.
    const archive = (opened.cache.archivedCount ?? 0) > 0 ? await loadOutcomeArchive(this.#o.cas, opened.cache) : null
    if ((opened.cache.archivedCount ?? 0) > 0 && archive === null) return
    this.#pendingCache = opened.cache
    this.#pendingArchive = archive
    this.#o.facts.trust(opened.cache.orderOpIds)
    // Archived ops were suffix ops this replica verified before it folded them.
    if (archive !== null) this.#o.facts.trust(archive.outcomes.map(o => o.opId))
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
    options: { readonly force?: boolean; readonly bytes?: Uint8Array } = {},
  ): Promise<boolean> {
    const { cache, casNodes, header } = bundle
    const opIds = [...cache.frontierOpIds, ...cache.orderOpIds]
    if (options.force !== true && !this.#o.mainIsControlOnly() && opIds.length <= this.#o.kernel().revision('local').orderLength) return false
    if (header !== undefined && this.#rejectedBundles.has(rejectionKey(header.sealer, cache.stateRoot, cache.historyDigest))) return false
    // Trust comes from this replica's own state (its control replay, or what it materialized
    // itself before this adoption), never from the bundle or the host.
    let trust: 'verified' | 'trusted' | 'provisional' = 'verified'
    if (header !== undefined && !await this.#verified(header)) {
      const policy = await this.#trustPolicy()
      if (policy === 'none') return false
      // An administrator at the frontier who is still one now: a removed admin can seal a bundle
      // claiming an old frontier, which a cold replica holds no op to contradict.
      trust = policy === 'administrators' &&
        await this.#wasAdministrator(header.sealer, BigInt(cache.frontierMaxTimestampMs ?? 0n)) &&
        await stillAdministrator(this.#ownKernel(), header.sealer)
        ? 'trusted'
        : 'provisional'
    }
    if (casNodes.length > 0) await this.#o.cas.putManyVerified(casNodes)
    await this.#o.upgradeKernelForSqlite(cache.topics.$reducers)
    if (!await this.#o.kernel().restoreSnapshotFrontier(cache)) return false
    this.#cacheHits++
    const frontier: Provisional = {
      sealer: header?.sealer ?? this.#o.identity.publicKey,
      stateRoot: cache.stateRoot,
      historyDigest: cache.historyDigest,
      frontierMaxTimestampMs: BigInt(cache.frontierMaxTimestampMs ?? 0n),
      opIds,
      envelopeDigests: header?.envelopes.ids ?? [],
    }
    this.#provisional = trust === 'provisional' ? frontier : null
    this.#trusted = trust === 'trusted' ? frontier : null
    // A provisional or trusted state survives a reload: its bundle is re-staged on open until it
    // settles (the local cache never seals it: a trusted frontier still owes the covered ops'
    // outcomes and events, which only its settlement replay produces).
    this.#storeProvisional(trust !== 'verified' && options.bytes !== undefined ? options.bytes : null)
    return true
  }

  /** The kernel holding state this replica verified itself (read before a bundle is restored). */
  #ownKernel(): TopicKernel {
    return this.#o.controlKernel() ?? this.#o.kernel()
  }

  async #trustPolicy(): Promise<SnapshotTrustMode> {
    try {
      const mode = await this.#ownKernel().query('$admission', { kind: 'snapshotTrust' })
      return mode === 'administrators' || mode === 'none' ? mode : 'verify'
    } catch {
      return 'verify'
    }
  }

  /**
   * Re-judge a frontier trusted without replay against the current control state: when its sealer
   * is no longer an administrator (removed) or `snapshotTrust` is no longer `administrators`, it
   * becomes provisional and the background replay verifies it. True when it was downgraded.
   */
  async recheckTrusted(): Promise<boolean> {
    const trusted = this.#trusted
    if (trusted === null) return false
    if (await this.#trustPolicy() === 'administrators' && await stillAdministrator(this.#ownKernel(), trusted.sealer)) return false
    if (this.#trusted !== trusted) return false
    this.#trusted = null
    this.#provisional = trusted
    return true
  }

  /** Was `sealer` an administrator at the bundle's frontier (by this replica's own `$admission`)? */
  async #wasAdministrator(sealer: string, atMs: bigint): Promise<boolean> {
    const kernel = this.#ownKernel()
    const input = { kind: 'can', capability: 'administrator', actor: sealer, atMs: Number(atMs) }
    try {
      return (await kernel.queryAt('$admission', input, { atTimestampMs: atMs })).value === true
    } catch {
      // History before a restored frontier is not replayable: judge by current state (a member
      // removed since is then not trusted, which only costs a replay).
      try { return await kernel.query('$admission', input) === true } catch { return false }
    }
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
    const pending = this.#pending
    this.#pending = []
    const keyHeld = this.#o.hasDefaultKeys() || !this.#o.privateLog
    for (const entry of pending) {
      entry.opened ??= await this.#open(entry.bytes)
      if (entry.opened === null) {
        // Not openable yet: wait for the default key; with the key held it never will be.
        if (!keyHeld) this.#pending.push(entry)
        else if (entry.stored && this.#provisional === null && this.#trusted === null) this.#storeProvisional(null)
        continue
      }
      const adopted = await this.adopt(entry.opened, { bytes: entry.bytes })
      // A re-staged bundle this replica is already past (or rejected) is no longer needed.
      if (!adopted && entry.stored && this.#provisional === null && this.#trusted === null) this.#storeProvisional(null)
    }
    if (this.#pendingCache !== null && (eligible.length > 0 || this.#pendingCache.frontierOpIds.length > 0)) {
      const cached = this.#pendingCache, archive = this.#pendingArchive
      this.#pendingCache = null
      this.#pendingArchive = null
      await this.#o.upgradeKernelForSqlite(cached.topics.$reducers)
      if (await this.#o.kernel().restoreMaterializedCache(cached, eligible, archive ?? undefined)) {
        this.#cacheHits++
        // The stored cache already describes this revision; do not rewrite it unless it changes.
        this.#lastPersistedDigest = this.#o.kernel().revision('local').digest
      }
    }
  }

  /**
   * The settlement a provisional or trusted frontier is ready for: every op it covers is held. Null
   * otherwise. Settlement never blocks reads: the adopted state serves them while
   * `replayProvisional` runs. A trusted frontier is settled too (an audit): its restored state
   * carries no outcomes or events for the covered ops, which only that replay produces.
   */
  settlement(all: ReadonlyMap<string, KernelOperationInput>): SnapshotSettlement | null {
    return this.#job(this.#provisional ?? this.#trusted, all)
  }

  /** The audit of a frontier trusted without replay, once its covered ops are held. Null otherwise. */
  auditJob(all: ReadonlyMap<string, KernelOperationInput>): SnapshotSettlement | null {
    return this.#job(this.#trusted, all)
  }

  #job(pending: Provisional | null, all: ReadonlyMap<string, KernelOperationInput>): SnapshotSettlement | null {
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
    // Short slices: reads of the adopted state that arrive meanwhile wait at most one slice.
    const verifier = this.#o.newKernel({ replaySliceMs: VERIFY_SLICE_MS })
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
    const audit = this.#trusted === job.pending
    if (!audit && this.#provisional !== job.pending) { verifier.dispose(); return false }
    const rev = verifier.revision('local')
    const forged = rev.stateRoot !== job.pending.stateRoot || rev.historyDigest !== job.pending.historyDigest
    if (forged) this.#reject(job.pending, audit)
    this.#storeProvisional(null)
    // Confirmed or not, the replayed kernel becomes the main one: it holds the same state plus the
    // outcomes and events of every covered op, which the restored frontier lacks (readers see
    // `eventsFrom` drop to 0). A forged bundle's state is gone.
    if (audit) this.#trusted = null
    this.#o.replaceKernel(verifier)
    return true
  }

  #reject(pending: Provisional, trusted: boolean): void {
    this.#rejectedBundles.add(rejectionKey(pending.sealer, pending.stateRoot, pending.historyDigest))
    this.record({
      kind: 'snapshot_rejected',
      scope: 'state',
      sealer: pending.sealer,
      frontier: { opCount: pending.opIds.length, maxTimestampMs: pending.frontierMaxTimestampMs.toString(), stateRoot: pending.stateRoot, historyDigest: pending.historyDigest },
      reason: 'replay_mismatch',
      trusted,
    })
  }

  /** Report a disproved bundle (state or control) in `rejections` and to the observer. */
  record(rejection: SnapshotRejection): void {
    this.#rejected++
    this.#rejections.push(rejection)
    if (this.#rejections.length > 8) this.#rejections.shift()
    try { this.#o.onRejected(rejection) } catch { /* observer */ }
  }

  /** Seal the main kernel's state (with its suffix) as the local cache. */
  async persistLocal(revisionDigest: string): Promise<void> {
    const kernel = this.#o.kernel()
    if (
      this.#provisional !== null || this.#o.controlProvisional() || // unverified snapshot state is never persisted
      this.#trusted !== null || // nor a trusted one before its settlement (its bundle is re-staged instead)
      kernel.pendingDependencies.length > 0 ||
      (kernel.materializedOutcomes.length === 0 && kernel.frontierOrderLength === 0) ||
      revisionDigest === this.#lastPersistedDigest
    ) {
      return
    }
    try {
      await kernel.commitSeenOpsRoot()
      const cache = kernel.exportMaterializedCache()
      const opIds = [...cache.frontierOpIds, ...cache.orderOpIds]
      const bytes = await encodeSnapshotBundle({
        logId: this.#o.logId,
        cache,
        casNodes: [],
        partitions: kernel.partitionRoots(),
        ops: this.#opsCoverage.coverage(opIds),
        envelopes: this.#envelopesCoverage.coverage(this.#o.facts.envelopeDigestsOf(opIds)),
        evidence: [],
        sealer: this.#o.identity,
      })
      // The heads let the next warm open hold the envelopes this cache folded from their keys alone.
      await writeBytesMany(this.#o.store, [
        { key: this.#o.cacheKey, value: bytes },
        ...(this.#o.privateLog ? [{ key: this.#o.headsKey, value: this.#o.facts.factHeads() }] : []),
      ], { durability: 'relaxed' })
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
        this.#attested = { key, cache: kernel.exportMaterializedCache({ suffix: false }), roots: kernel.exportRoots(), partitions: kernel.partitionRoots() }
      } else {
        const all = this.#o.facts.kernelInputs(this.#o.blindHostMode)
        const inputs: KernelOperationInput[] = []
        for (const id of covered) {
          const input = all.get(id)
          if (input === undefined) return null
          inputs.push(input)
        }
        inputs.sort(compareInputs)
        const temp = this.#o.newKernel()
        try {
          const res = await temp.materialize(inputs)
          if (res.pendingDependencies.length > 0) return null
          const seen = await temp.commitSeenOpsRoot()
          const rev = temp.revision('local')
          if (rev.stateRoot !== payload.stateRoot || rev.historyDigest !== payload.historyDigest || seen !== payload.seenOpsRoot) return null
          this.#attested = { key, cache: temp.exportMaterializedCache({ suffix: false }), roots: temp.exportRoots(), partitions: temp.partitionRoots() }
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
  /** The state a bundle exports: the latest verified checkpoint's, else the main kernel's frontier. */
  async #exportFrontier(): Promise<{ readonly cache: KernelMaterializedCache; readonly roots: Set<string>; readonly partitions: SnapshotBundleHeader['partitions']; readonly evidence: readonly AdmissionEvidence[] }> {
    const attested = await this.#attestedFrontier()
    if (attested !== null) {
      const roots = new Set(attested.roots)
      roots.add(attested.cache.seenOpsRoot)
      return { cache: attested.cache, roots, partitions: attested.partitions, evidence: attested.evidence }
    }
    const kernel = this.#o.kernel()
    await kernel.commitSeenOpsRoot()
    const cache = kernel.exportMaterializedCache({ suffix: false })
    // The state's own closure, never the kernel's rollback snapshots (gcRoots): a bundle's size
    // tracks the state, not how long this replica has been running.
    const roots = kernel.exportRoots()
    roots.add(cache.seenOpsRoot)
    return { cache, roots, partitions: kernel.partitionRoots(), evidence: [] }
  }

  /** CAS roots of the last few exported states, by state root (their reachable sets once computed). */
  readonly #exported = new Map<string, { readonly roots: readonly string[]; reachable: Set<string> | null }>()

  #rememberExport(stateRoot: string, roots: ReadonlySet<string>): void {
    this.#exported.delete(stateRoot)
    this.#exported.set(stateRoot, { roots: [...roots], reachable: null })
    while (this.#exported.size > 4) this.#exported.delete(this.#exported.keys().next().value!)
  }

  /**
   * The cost of a bundle of the current exportable state given one exported earlier (C2): the CAS
   * pages (nodes) and bytes reachable now that the state at `sinceStateRoot` did not reach, found
   * by a Merkle diff that never descends into a shared subtree, plus `stateBytes`, the encoded
   * frontier itself. `known: false` (all pages counted) when `sinceStateRoot` is not one of this
   * session's last four exports or is null. Null when there is nothing this replica may export.
   */
  async delta(sinceStateRoot: string | null): Promise<SnapshotDelta | null> {
    const kernel = this.#o.kernel()
    if (
      kernel.materializedOutcomes.length + kernel.frontierOrderLength < 1 ||
      kernel.pendingDependencies.length > 0 ||
      this.#provisional !== null || this.#o.controlProvisional() || this.#o.hasGroupBindings()
    ) return null
    const { cache, roots } = await this.#exportFrontier()
    const since = sinceStateRoot === null ? undefined : this.#exported.get(sinceStateRoot)
    let known: ReadonlySet<string> = EMPTY_SET
    if (since !== undefined) known = since.reachable ??= await this.#o.cas.reachable(since.roots)
    const changed = await this.#o.cas.reachableExcept(roots, known)
    const std = standardModuleHashes()
    let pages = 0
    let bytes = 0
    for (const hash of changed) {
      if (std.has(hash)) continue
      const raw = await this.#o.cas.getRaw(hash, 'public') ?? await this.#o.cas.getRaw(hash, 'private')
      if (raw === null) continue
      pages++
      bytes += raw.byteLength
    }
    return { stateRoot: cache.stateRoot, known: since !== undefined, pages, bytes, stateBytes: encodeMaterializedCache(cache).byteLength }
  }

  async export(options: { readonly includeReachableCas?: boolean; readonly minOps?: number }): Promise<Uint8Array | null> {
    const kernel = this.#o.kernel()
    const totalOps = kernel.materializedOutcomes.length + kernel.frontierOrderLength
    if (
      totalOps < (options.minOps ?? 1) ||
      kernel.pendingDependencies.length > 0 ||
      // Never relay state this replica has not verified itself.
      this.#provisional !== null || this.#o.controlProvisional() ||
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
    const { cache, roots, partitions, evidence } = await this.#exportFrontier()
    this.#rememberExport(cache.stateRoot, roots)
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
