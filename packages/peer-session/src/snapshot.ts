/** Snapshot bundles are untrusted computation candidates. Only replayed original facts
 * may change readable state; seals and history-admission evidence never prove execution. */
import {
  decodeRecord,
  encodeRecord,
  hasCheckpointCoverage,
  type AdmissionDecision,
  type AdmissionEvidence,
  type SigningIdentity,
} from '@chronolog/authority'
import { encodeMaterializedCache, readCoverageIds, readReplayCheckpoint, type KernelMaterializedCache, type KernelOperationInput, type ReplayCheckpointBase, type ReplayCheckpointCompiler, type TopicKernel } from '@chronolog/materializer'
import { DEFAULT_KEY_GROUP, selfIdentifiedGroupOf, type ComputationResult, type SignedClaim } from '@chronolog/protocol'
import { snapshotIndependentEvidence } from './snapshot-evidence.js'
import type { DerivationVerification } from './derivation-verification.js'
import { parseCasRef, type BytesStore, type ContentAddressedStore } from '@chronolog/records'
import { holdOwnedRead, replaceOwnedRecord, snapshotRoots } from './cas-ownership.js'
import { standardModuleHashes } from './standard-modules.js'
import type { FactStore } from './fact-store.js'
import { StoredSnapshotBundle } from './snapshot-bundle-store.js'
import type { SessionContent } from './session-content.js'
import type { CheckpointBootstrapSnapshot, SessionCasNode } from './session-model.js'
import {
  encodeSnapshotBundle,
  openSnapshotBundle,
  snapshotCoverage,
  CoverageTracker,
  type OpenedSnapshotBundle,
  type SnapshotBundleHeader,
} from './snapshot-codec.js'

/** True when a materialized cache carries any non-default envelope key group or subgroup topic state. */
function cacheHasNonDefaultGroupData(cache: KernelMaterializedCache): boolean {
  for (const name of Object.keys(cache.topics)) {
    const g = selfIdentifiedGroupOf(name)
    if (g !== null && g !== DEFAULT_KEY_GROUP) return true
  }
  const reducers = cache.topics.$reducers as { readonly topics?: Record<string, { readonly group?: unknown }> } | undefined
  for (const binding of Object.values(reducers?.topics ?? {})) {
    if (typeof binding?.group === 'string' && binding.group !== DEFAULT_KEY_GROUP) return true
  }
  const keys = cache.topics.$keys as { readonly groups?: Record<string, unknown> } | undefined
  for (const id of Object.keys(keys?.groups ?? {})) {
    if (id !== DEFAULT_KEY_GROUP) return true
  }
  return false
}

export interface SessionSnapshotsOptions {
  readonly logId: string
  readonly privateLog: boolean
  readonly blindHostMode: boolean
  readonly presentLocalCache?: boolean
  readonly identity: SigningIdentity
  readonly cas: ContentAddressedStore
  readonly store: BytesStore
  /** Store key of the sealed local cache (`v2/<logId>/materialized-cache`). */
  readonly cacheKey: string
  /** Store key of the envelope heads written with it (`v2/<logId>/fact-heads`). */
  readonly headsKey: string

  readonly pendingBundleKey: string
  /**
   * Store key of the adopted frontier's record (`v2/<logId>/adopted-base`): its coverage (a
   * `chronolog-coverage/v1` ref), state root and state-base verification, written with the local
   * cache so a reopened snapshot-booted replica keeps both.
   */
  readonly adoptedBaseKey: string
  /** Store key of the disproved `(sealer, stateRoot, historyDigest)` set (`v2/<logId>/rejected-snapshots`). */
  readonly rejectedBundlesKey?: string
  /** Optional zero-overhead trace hook emitting structured snapshot-trust transitions for TLA+ validation. */
  readonly onTrace?: (event: SnapshotTraceEvent) => void
  readonly requireOriginalHistory: (ids: readonly string[]) => void
  readonly facts: FactStore
  /** Refresh independently verified context after importing snapshot evidence. */
  readonly refreshEvidenceContext?: () => Promise<void>
  readonly content: SessionContent
  readonly kernel: () => TopicKernel
  readonly replayCheckpoint: ReplayCheckpointCompiler
  /** Swap the main kernel (disposes the previous one, drops the final kernel). */
  readonly replaceKernel: (next: TopicKernel) => void
  readonly newKernel: (options?: { readonly blind?: boolean; readonly replaySliceMs?: number }) => TopicKernel
  readonly upgradeKernelForSqlite: (reducers: unknown) => Promise<void>
  /** Private full replica: the blind kernel folding every public op this replica verified. */
  readonly controlKernel: () => TopicKernel | null
  /** A forged bundle was detected and discarded. */
  readonly onRejected: (rejection: SnapshotRejection) => void
  readonly onPresentationChanged?: () => void
  readonly admission: () => AdmissionDecision
  readonly defaultKey: (epoch: number) => Uint8Array | undefined
  readonly currentDefaultEpoch: () => number
  readonly hasDefaultKeys: () => boolean
  /** Non-default key-group bindings exist (their topics must never be sealed under the default key). */
  readonly hasGroupBindings: () => boolean
  /** The main kernel's frontier is a control bundle's only: an application bundle may replace it. */
  readonly mainIsControlOnly: () => boolean
  /**
   * This client's verification mode and distrusted signers. A bundle sealed (or a checkpoint
   * signed) by a distrusted key, or any foreign bundle under `full`, is adopted only provisionally
   * and verified by replay; a disproved bundle distrusts its sealer.
   */
  readonly derivations?: DerivationVerification
}

interface Provisional {
  readonly sealer: string
  readonly stateRoot: string
  readonly historyDigest: string
  readonly frontierMaxTimestampMs: bigint
  readonly opIds: readonly string[]
  /** Envelope digests the bundle's header covers (private logs; empty without a header). */
  readonly envelopeDigests: readonly string[]
  /** The sealer's derivation claim, when the bundle carried one. */
  readonly claim: SignedClaim | null
}

/** A provisional (or trusted, when audited) frontier ready to be verified, with its covered ops. */
export interface SnapshotSettlement {
  readonly pending: Provisional
  readonly inputs: readonly KernelOperationInput[]
}


/** Replay slice (ms) of a background snapshot verifier (see `TopicKernelOptions.replaySliceMs`). */
const VERIFY_SLICE_MS = 4


/** A bundle whose state the replay of its covered ops did not reproduce (`snapshot_rejected`). */
export interface SnapshotRejection {
  readonly kind: 'snapshot_rejected'
  /** `state` (an application snapshot) or `control` (a control bundle, control-snapshot.ts). */
  readonly scope: 'state' | 'control'
  /** Device that sealed the bundle (its header's `sealer`). */
  readonly sealer: string
  readonly frontier: { readonly opCount: number; readonly maxTimestampMs: string; readonly stateRoot: string; readonly historyDigest: string }
  readonly reason: 'replay_mismatch'

  readonly trusted: boolean
  /**
   * The sealer's signed `state` / `control` claim, when the bundle carried a derivation: evidence
   * for a `$builders` challenge (`createDerivationChallenge(claim, recomputedOutput, me)`, where
   * `recomputedOutput` is `evaluateDerivation(claim.payload.drvRef)`), so the log can sanction the
   * sealer for everyone.
   */
  readonly claim?: SignedClaim
}

export interface SnapshotTraceEvent {
  readonly action: 'adopt' | 'downgrade' | 'settle' | 'reject' | 'seal-local-cache' | 'drop-provisional'
  readonly kind: 'none' | 'provisional' | 'admin-trusted' | 'replayed' | 'verified'
  readonly sealer: string | null
  readonly stateRoot?: string
  readonly historyDigest?: string
  readonly forged?: boolean
}

const rejectionKey = (sealer: string, stateRoot: string, historyDigest: string): string => `${sealer}\0${stateRoot}\0${historyDigest}`

/** A bundle waiting for the next materialization: its bytes, and the opened bundle once the key is held. */
interface PendingBundle {
  readonly bytes: Uint8Array
  opened: OpenedSnapshotBundle | null
  /** Re-staged from this replica's store (`pendingBundleKey`): dropped from the store when unusable. */
  readonly stored: boolean
}

/** Store key (under `v2/<logId>/`) of the bundle a provisional state rests on. */
/** The adopted frontier's coverage and state base, persisted with the local cache. */
export const ADOPTED_BASE_KEY = 'adopted-base'
export const PENDING_SNAPSHOT_KEY = 'pending-snapshot'
export const REJECTED_SNAPSHOTS_KEY = 'rejected-snapshots'
const MAX_PERSISTED_REJECTED_BUNDLES = 512
const EMPTY: ReadonlySet<string> = new Set()
const EMPTY_SET = EMPTY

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

export class SessionSnapshots {
  readonly #o: SessionSnapshotsOptions
  /** Bundles to adopt (host-cached, peer-supplied, re-staged), in arrival order; opened when the key is held. */
  #pending: PendingBundle[] = []
  /** Serializes writes and removals of the stored provisional bundle. */
  readonly #storedBundle: StoredSnapshotBundle
  /** The replica's own sealed cache, waiting for the ops of its suffix. */
  #pendingCache: KernelMaterializedCache | null = null
  #pendingCacheRelease: (() => Promise<void>) | null = null
  #coverageOwner: string | null = null
  /** Covered op and envelope sets of the local cache, tracked across persists (incremental digests). */
  readonly #opsCoverage = new CoverageTracker()
  readonly #envelopesCoverage = new CoverageTracker()
  #provisional: Provisional | null = null
  #candidate: KernelMaterializedCache | null = null

  /** Bundles (sealer, roots) a replay disproved: never adopted again. */
  readonly #rejectedBundles = new Set<string>()
  readonly #rejections: SnapshotRejection[] = []
  #rejected = 0
  #cacheHits = 0
  #lastPersistedDigest = ''
  /** Frontier op ids of the persisted local cache: ops a reopen never needs again. */
  #persistedFrontier: ReadonlySet<string> = new Set()
  /**
   * Ops the adopted frontier covers that the log's history admission now excludes (a newer
   * checkpoint left them out), while their history is not held: a bundle covering none of them
   * replaces the frontier even when it is not ahead of it.
   */
  #excludedFrontier: ReadonlySet<string> | null = null
  #replayBase: { readonly computation: ComputationResult } | null = null

  /**
   * The adopted frontier's coverage: its op ids, stored as a `chronolog-coverage/v1` blob. Valid
   * while the main kernel still rests on that frontier (checked by its adopted op count).
   */
  #coverage: { readonly ref: string; readonly ids: ReadonlySet<string>; readonly stateRoot: string } | null = null
  /** The persisted state base, waiting for the local cache restore (`beforeMaterialize`). */
  #coverageMemo: { readonly kernel: TopicKernel; readonly restores: number; readonly valid: boolean } | null = null
  /** State at the latest verified checkpoint (computed once per checkpoint, for export). */

  constructor(options: SessionSnapshotsOptions) {
    this.#o = options
    this.#storedBundle = new StoredSnapshotBundle(options.store, options.pendingBundleKey, options.cas)
  }

  get provisional(): boolean { return this.#provisional !== null || (this.#o.presentLocalCache === true && this.#pendingCache !== null) }
  /** Presentation input only; never returned as a verified frontier or checkpoint. */
  get candidate(): KernelMaterializedCache | null { return this.#candidate ?? (this.#o.presentLocalCache === true ? this.#pendingCache : null) }

  get rejected(): number { return this.#rejected }
  /**
   * Envelope digests the unsettled (provisional or trusted) frontier's bundle covers. A sync link
   * counts them as held: a host that stored the same checkpoint keeps them only as tombstones.
   */
  get coveredEnvelopeDigests(): readonly string[] { return [] }
  /** The latest rejections (at most 8), oldest first. */
  get rejections(): readonly SnapshotRejection[] { return this.#rejections }
  get cacheHits(): number { return this.#cacheHits }
  get lastPersistedDigest(): string { return this.#lastPersistedDigest }
  /** Frontier ops a newer checkpoint excludes, waiting for a bundle without them (empty when none). */
  get excludedFrontierOps(): readonly string[] { return this.#excludedFrontier === null ? [] : [...this.#excludedFrontier].sort() }
  /** Record (or clear, with an empty list) frontier ops the admission decision excludes. */
  markExcludedFrontier(opIds: readonly string[]): void { this.#excludedFrontier = opIds.length === 0 ? null : new Set(opIds) }
  /**
   * The adopted frontier's coverage ref (`chronolog-coverage/v1`, read with `readCoverageIds`),
   * while the main kernel rests on it; null otherwise. Survives a reopen.
   */
  get adoptedCoverageRef(): string | null { return this.#coverageValid() ? this.#coverage!.ref : null }

  /**
   * Op ids the adopted frontier covers, once it is settled (verified): sync counts them as held,
   * never asking for their history. Empty while provisional or trusted (their audit needs it).
   */
  coveredOps(): ReadonlySet<string> {
    return this.#coverageValid() ? this.#coverage!.ids : EMPTY
  }

  #coverageValid(): boolean {
    const coverage = this.#coverage
    if (coverage === null) return false
    const kernel = this.#o.kernel()
    const memo = this.#coverageMemo
    if (memo !== null && memo.kernel === kernel && memo.restores === kernel.cacheRestores) return memo.valid
    const adopted = kernel.adoptedFrontierOpIds()
    const valid = adopted.length === coverage.ids.size && adopted.every(id => coverage.ids.has(id))
    this.#coverageMemo = { kernel, restores: kernel.cacheRestores, valid }
    return valid
  }

  async #retainCoverage(ref: string): Promise<void> {
    const retention = this.#o.cas.retention
    if (!retention.supported) return
    const roots = [parseCasRef(ref)]
    if (this.#coverageOwner === null) this.#coverageOwner = (await retention.createOwner({ label: `coverage/${this.#o.logId}`, roots })).owner
    else await retention.commit({ owners: [{ owner: this.#coverageOwner, roots, mode: 'replace' }] })
  }

  /** Load the persisted adopted-frontier record (coverage and state base). */
  async hydrateAdoptedBase(bytes: Uint8Array): Promise<void> {
    try {
      const record = decodeRecord<{ readonly coverage: string; readonly stateRoot: string; readonly verification?: unknown }>(bytes)
      if (typeof record?.coverage !== 'string' || typeof record.stateRoot !== 'string') return
      await this.#retainCoverage(record.coverage)
      const ids = await readCoverageIds(this.#o.cas, record.coverage)
      this.#coverage = { ref: record.coverage, ids: new Set(ids), stateRoot: record.stateRoot }
      this.#coverageMemo = null
    } catch { /* a missing or corrupt record: no coverage, no state base */ }
  }

  /** Hydrate persisted disproved `(sealer, stateRoot, historyDigest)` keys so reload never re-adopts them. */
  hydrateRejectedBundles(bytes: Uint8Array): void {
    try {
      const parsed = JSON.parse(new TextDecoder().decode(bytes)) as unknown
      if (!Array.isArray(parsed)) return
      for (const entry of parsed) {
        if (typeof entry === 'string' && entry.length > 0 && this.#rejectedBundles.size < MAX_PERSISTED_REJECTED_BUNDLES) {
          this.#rejectedBundles.add(entry)
        }
      }
    } catch { /* ignore corrupt rejection cache */ }
  }

  #persistRejectedBundles(): void {
    if (this.#o.rejectedBundlesKey === undefined) return
    const list = [...this.#rejectedBundles].slice(-MAX_PERSISTED_REJECTED_BUNDLES)
    const bytes = new TextEncoder().encode(JSON.stringify(list))
    void this.#o.store.put(this.#o.rejectedBundlesKey, bytes, { durability: 'relaxed' }).catch(() => undefined)
  }

  /** CAS roots the adopted frontier's coverage keeps alive. */
  get coverageRoots(): readonly string[] { return this.#coverage === null ? [] : [parseCasRef(this.#coverage.ref)] }

  /** True when the persisted local cache's frontier covers `opId` (a reopen restores it without the op). */
  persistedFrontierHas(opId: string): boolean { return this.#persistedFrontier.has(opId) && this.#o.facts.holdsOp(opId) }
  /** Audit provenance is retained even while its state is provisional. */
  get replayBase(): ComputationResult | null { return this.#replayBase?.computation ?? null }
  /** Only an established trust decision may seed another computation or signature. */
  get checkpointBase(): ReplayCheckpointBase | null { return this.#replayBase }

  /** Emit a diagnostic trace event without ever letting an observer interrupt settlement or replay. */
  #emitTrace(event: SnapshotTraceEvent): void {
    const fn = this.#o.onTrace
    if (fn === undefined) return
    try { fn(event) } catch { /* diagnostic observer must never interfere with session state */ }
  }

  /** Forget the provisional / trusted frontier (the kernel it rested on was replaced). */
  dropProvisional(): void {
    const had = this.#provisional !== null
    if (had) this.#storedBundle.save(null)
    this.#provisional = null
    this.#candidate = null
    if (had) this.#o.onPresentationChanged?.()
    this.#invalidateComputation()
    if (had) this.#emitTrace({ action: 'drop-provisional', kind: 'none', sealer: null })
  }

  /** Stage bundle bytes (host-cached `materializedSnapshot`), opened once the default key is held. */
  stageBytes(bytes: Uint8Array): void { this.#pending.push({ bytes: bytes.slice(), opened: null, stored: false }) }


  restagePendingBundle(bytes: Uint8Array): void {
    if (bytes.length === 0) return
    this.#storedBundle.restaged()
    this.#pending.push({ bytes: bytes.slice(), opened: null, stored: true })
  }

  /** Settles after every queued write or removal of a pending signed bundle. */
  get pendingBundleWrites(): Promise<void> { return this.#storedBundle.writes }

  async close(): Promise<void> {
    await this.#storedBundle.writes
    await this.#pendingCacheRelease?.()
    this.#pendingCacheRelease = null
    if (this.#coverageOwner !== null) {
      await this.#o.cas.retention.commit({ owners: [{ owner: this.#coverageOwner, release: true }] })
      this.#coverageOwner = null
    }
  }

  /** An externally trusted state must not become an unconditional own cache on reload. */
  async invalidateLocalCache(): Promise<void> {
    this.#pendingCache = null
    this.#lastPersistedDigest = ''
    await this.#pendingCacheRelease?.()
    this.#pendingCacheRelease = null
    await replaceOwnedRecord({ cas: this.#o.cas, store: this.#o.store, key: this.#o.cacheKey,
      expected: await this.#o.store.get(this.#o.cacheKey), writes: [{ key: this.#o.cacheKey, value: null }], roots: [] })
  }

  #invalidateComputation(): void { this.#replayBase = null }

  async #open(bytes: Uint8Array, ownStore = false): Promise<OpenedSnapshotBundle | null> {
    if (this.#o.privateLog && this.#o.blindHostMode && !ownStore) return null
    const opened = await openSnapshotBundle(bytes, this.#o.logId, this.#o.privateLog, epoch => this.#o.defaultKey(epoch), { ownStore })
    if (opened === null || opened.header.scope !== 'state' || opened.cache.blindHostMode !== this.#o.blindHostMode) return null
    // A plaintext private-log bundle is only ever this device's own local cache.
    if (this.#o.privateLog && opened.header.sealing === 'plain' && opened.header.sealer !== this.#o.identity.publicKey) return null
    return opened
  }

  /** Decoding inside an ownership fence must not mutate the revision it is checking. */
  async #ingestIndependentEvidence(opened: OpenedSnapshotBundle, cas = this.#o.cas): Promise<void> {
    const evidence = [...snapshotIndependentEvidence(opened.cache), ...opened.header.evidence]
    if (evidence.length > 0) {
      await cas.putManyVerified(opened.casNodes.filter(node => node.partition === 'public'))
      await this.#o.facts.ingest({ publicOps: [], encryptedEnvelopes: [], casNodes: [], retentions: [], evidence }, undefined, () => false)
      await this.#o.refreshEvidenceContext?.()
    }
  }

  /** Stage a peer bundle for adoption by the next materialization; false when it does not open. */
  async stage(bytes: Uint8Array): Promise<boolean> {
    const opened = await this.#open(bytes)
    if (opened === null) return false
    if (this.#rejectedBundles.has(rejectionKey(opened.header.sealer, opened.cache.stateRoot, opened.cache.historyDigest))) return false
    await this.#ingestIndependentEvidence(opened)
    this.#pending.push({ bytes: bytes.slice(), opened, stored: false })
    return true
  }

  /**
   * Load the persisted local cache. It is used only when this device sealed it; its suffix op ids
   * were verified by this replica before they were folded in. Adopted snapshot frontier ids do
   * not become trusted facts; only this replica's suffix and local outcome archive do.
   */
  /** Outcomes of the hydrated (not yet restored) local cache: the order fields of every op it folded. */
  get pendingLocalOutcomes(): KernelMaterializedCache['outcomes'] { return [] }

  async hydrateLocalCache(): Promise<void> {
    const held = await holdOwnedRead(this.#o.cas, `cache-read/${this.#o.logId}`, async () => {
      // A sibling may have replaced the entry that triggered this read. Acquire the current
      // pointer and roots in one generation, before looking up any archive or state nodes.
      const bytes = await this.#o.store.get(this.#o.cacheKey)
      const opened = bytes === null ? null : await this.#open(bytes, true)
      const own = opened !== null && opened.header.sealer === this.#o.identity.publicKey ? opened : null
      return { value: own, roots: own === null ? [] : snapshotRoots(own.cache, own.replayBase) }
    })
    const opened = held.value
    if (opened === null) { await held.release(); return }
    const publication = await this.#o.cas.beginPublication()
    try {
      if (opened.casNodes.length > 0) await publication.cas.putManyVerified(opened.casNodes)
      await this.#ingestIndependentEvidence(opened, publication.cas)
      // Folded outcomes live in CAS pages; a cache whose archive is not held cannot be restored.
      await this.#pendingCacheRelease?.()
      this.#pendingCacheRelease = held.release
      this.#o.requireOriginalHistory([...opened.cache.frontierOpIds, ...opened.cache.orderOpIds])
      this.#pendingCache = opened.cache
      // This authenticated local cache is never persisted from provisional state.
      this.#replayBase = null
      // Archived ops were suffix ops this replica verified before it folded them.
      await publication.finish()
      // The local cache remains an assertion on a new process. It may immediately supply a
      // presentation, but never replaces the authoritative kernel before original replay.
      if (this.#o.presentLocalCache === true) this.#o.onPresentationChanged?.()
    } catch (error) {
      this.#pendingCache = null
      this.#pendingCacheRelease = null
      await publication.abort()
      await held.release()
      throw error
    }
  }

  /** Stage a claimed frontier for presentation; original replay alone establishes computation. */
  async adopt(
    bundle: { readonly cache: KernelMaterializedCache; readonly casNodes: OpenedSnapshotBundle['casNodes']; readonly header?: SnapshotBundleHeader; readonly replayBase?: ComputationResult | null },
    options: { readonly force?: boolean; readonly bytes?: Uint8Array } = {},
  ): Promise<boolean> {
    const {cache, header} = bundle
    if (header !== undefined && header.sealer !== this.#o.identity.publicKey && cacheHasNonDefaultGroupData(cache)) return false
    const opIds = [...cache.frontierOpIds, ...cache.orderOpIds]
    if (header !== undefined && this.#rejectedBundles.has(rejectionKey(header.sealer, cache.stateRoot, cache.historyDigest))) return false
    if (bundle.casNodes.length > 0) await this.#o.cas.putManyVerified(bundle.casNodes)
    this.#provisional = {
      sealer: header?.sealer ?? this.#o.identity.publicKey,
      stateRoot: cache.stateRoot, historyDigest: cache.historyDigest,
      frontierMaxTimestampMs: BigInt(cache.frontierMaxTimestampMs ?? 0n),
      opIds, envelopeDigests: [], claim: header?.claim ?? null,
    }
    this.#replayBase = null
    if (options.bytes !== undefined) this.#storedBundle.save(options.bytes, snapshotRoots(cache, bundle.replayBase ?? null))
    await this.#storedBundle.writes
    this.#candidate = cache
    this.#o.onPresentationChanged?.()
    this.#emitTrace({action:'adopt', kind:'provisional', sealer:this.#provisional.sealer})
    return true
  }


  async adoptCheckpoint(snapshot: CheckpointBootstrapSnapshot, frontier: { readonly includedOpIds: readonly string[]; readonly closedThroughMs: bigint }): Promise<boolean> {
    // Load the actual derivation output: fabricating a cache from topic values loses the
    // last-operation indexes, source receipts, signed epoch budgets and exact history coverage.
    const cache = await readReplayCheckpoint(this.#o.cas, snapshot.derivation.outputRef, this.#o.privateLog && !this.#o.blindHostMode ? 'private' : 'public')
    const coverage = [...cache.frontierOpIds, ...cache.orderOpIds].sort()
    if (cache.logId !== this.#o.logId || cache.blindHostMode !== this.#o.blindHostMode ||
        cache.stateRoot !== snapshot.stateRoot || cache.historyDigest !== snapshot.historyDigest ||
        coverage.length !== frontier.includedOpIds.length || coverage.some((id, index) => id !== frontier.includedOpIds[index]) ||
        cache.frontierMaxTimestampMs > frontier.closedThroughMs) return false
    const all = this.#o.facts.allKernelInputs(this.#o.blindHostMode)
    if (coverage.some(id => !all.has(id))) return false
    const verifier = this.#o.newKernel({replaySliceMs:VERIFY_SLICE_MS})
    try {
      const replay = await verifier.materialize(coverage.map(id => all.get(id)!))
      if (replay.pendingDependencies.length > 0 || replay.stuck !== undefined ||
          replay.revision.stateRoot !== cache.stateRoot || replay.revision.historyDigest !== cache.historyDigest) return false
      this.#o.replaceKernel(verifier)
      return true
    } finally { if (this.#o.kernel() !== verifier) verifier.dispose() }

  }

  /**
   * Run during materialization, before the main kernel folds `eligible`: open a host-cached
   * bundle once the key is held, adopt a staged bundle, and restore the local cache.
   */
  async preparePresentation(): Promise<void> {
    const pending = this.#pending
    this.#pending = []
    const keyHeld = this.#o.hasDefaultKeys() || !this.#o.privateLog
    for (const pendingEntry of pending) {
      let entry = pendingEntry
      let release: (() => Promise<void>) | undefined
      try {
        if (entry.stored) {
          const held = await holdOwnedRead<PendingBundle | null>(this.#o.cas, `pending-state/${this.#o.logId}`, async () => {
            const bytes = await this.#o.store.get(this.#o.pendingBundleKey)
            const opened = bytes === null ? null : await this.#open(bytes)
            return { value: bytes === null ? null : { bytes, opened, stored: true },
              roots: opened === null ? [] : snapshotRoots(opened.cache, opened.header.derivation) }
          })
          release = held.release
          if (held.value === null) continue
          entry = held.value
        } else entry.opened ??= await this.#open(entry.bytes)
        if (entry.opened === null) {
          // Not openable yet: wait for the default key; with the key held it never will be.
          if (!keyHeld) this.#pending.push(entry)
          else if (entry.stored && this.#provisional === null) this.#storedBundle.save(null)
          continue
        }
        await this.#ingestIndependentEvidence(entry.opened)
        const adopted = await this.adopt(entry.opened, { bytes: entry.bytes })
        // A re-staged bundle this replica is already past (or rejected) is no longer needed.
        if (!adopted && entry.stored && this.#provisional === null) this.#storedBundle.save(null)
      } finally { await release?.() }
    }
  }

  async beforeMaterialize(_all: ReadonlyMap<string, KernelOperationInput>, eligible: readonly KernelOperationInput[]): Promise<void> {
    await this.preparePresentation()
    if (this.#pendingCache !== null && (eligible.length > 0 || this.#pendingCache.frontierOpIds.length > 0)) {
      const cached = this.#pendingCache
      await this.#o.upgradeKernelForSqlite(cached.topics.$reducers)
      if ([...cached.frontierOpIds, ...cached.orderOpIds].every(id => this.#o.facts.holdsOp(id)) &&
          await this.#o.kernel().restoreMaterializedCache(cached, eligible)) {
        this.#cacheHits++
        // The stored cache already describes this revision; do not rewrite it unless it changes.
        this.#lastPersistedDigest = this.#o.kernel().revision('local').digest
      }
      this.#pendingCache = null
      await this.#pendingCacheRelease?.()
      this.#pendingCacheRelease = null
      if (this.#o.presentLocalCache === true) this.#o.onPresentationChanged?.()
    }
  }

  /**
   * The settlement a provisional or trusted frontier is ready for: every op it covers is held. Null
   * otherwise. Settlement never installs candidate state in the live kernel. Optional UI
   * presentation uses a separate disposable projection while independent replay runs.
   */
  settlement(all: ReadonlyMap<string, KernelOperationInput>): SnapshotSettlement | null {
    return this.#job(this.#provisional, all)
  }

  /** The audit of a frontier trusted without replay, once its covered ops are held. Null otherwise. */
  auditJob(all: ReadonlyMap<string, KernelOperationInput>): SnapshotSettlement | null {
    return this.#job(this.#provisional, all)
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
      if (replay.pendingDependencies.length > 0 || replay.stuck !== undefined) { verifier.dispose(); return null }
      return verifier
    } catch (error) {
      verifier.dispose()
      throw error
    }
  }

  /**
   * Record verification of the same candidate, without changing readable state. The live
   * kernel already replays held originals and may be ahead of this candidate's prefix.
   */
  commitSettlement(job: SnapshotSettlement, verifier: TopicKernel): boolean {
    if (this.#provisional !== job.pending) { verifier.dispose(); return false }
    const rev = verifier.revision('local')
    const forged = rev.stateRoot !== job.pending.stateRoot || rev.historyDigest !== job.pending.historyDigest
    if (forged) this.#reject(job.pending, false)
    else this.#invalidateComputation() // State-only replay does not verify the derivation's policy cache or history inputs.
    this.#storedBundle.save(null)
    this.#provisional = null
    this.#candidate = null
    this.#o.onPresentationChanged?.()
    // Never install this prefix: a read could observe it before the live suffix is replayed,
    // with no final change notification when that suffix restores the previous revision.
    verifier.dispose()
    if (forged) {
      this.#emitTrace({ action: 'reject', kind: 'replayed', sealer: job.pending.sealer, stateRoot: job.pending.stateRoot, historyDigest: job.pending.historyDigest, forged: true })
    } else {
      this.#emitTrace({ action: 'settle', kind: 'replayed', sealer: null, stateRoot: rev.stateRoot, historyDigest: rev.historyDigest, forged: false })
    }
    return true
  }

  #reject(pending: Provisional, trusted: boolean): void {
    this.#replayBase = null
    this.#rejectedBundles.add(rejectionKey(pending.sealer, pending.stateRoot, pending.historyDigest))
    this.#persistRejectedBundles()
    this.record({
      kind: 'snapshot_rejected',
      scope: 'state',
      sealer: pending.sealer,
      frontier: { opCount: pending.opIds.length, maxTimestampMs: pending.frontierMaxTimestampMs.toString(), stateRoot: pending.stateRoot, historyDigest: pending.historyDigest },
      reason: 'replay_mismatch',
      trusted,
      ...(pending.claim === null ? {} : { claim: pending.claim }),
    })
  }

  /** Report a disproved bundle (state or control) in `rejections` and to the observer. */
  record(rejection: SnapshotRejection): void {
    // The sealer signed state that replay disproved: never trust its seals or claims again here.
    this.#o.derivations?.distrust(rejection.sealer, `snapshot_${rejection.reason}:${rejection.scope}`)
    this.#rejected++
    this.#rejections.push(rejection)
    if (this.#rejections.length > 8) this.#rejections.shift()
    try { this.#o.onRejected(rejection) } catch { /* observer */ }
  }

  /** Seal the main kernel's state (with its suffix) as the local cache. */
  async persistLocal(revisionDigest: string): Promise<void> {
    const kernel = this.#o.kernel()
    if (
      // Ops parked before an adopted frontier (`history/<opId>`) stay parked after a reopen: the
      // frontier must survive it, so they do not block the device's own cache.
      kernel.pendingDependencies.length > 0 ||
      (kernel.materializedOutcomes.length === 0 && kernel.frontierOrderLength === 0) ||
      revisionDigest === this.#lastPersistedDigest
    ) {
      return
    }
    try {
      const expected = await this.#o.store.get(this.#o.cacheKey)
      await kernel.commitMaterializedCache()
      const cache = kernel.exportMaterializedCache()
      const opIds = [...cache.frontierOpIds, ...cache.orderOpIds]
      const bytes = await encodeSnapshotBundle({
        logId: this.#o.logId,
        cache,
        casNodes: [],
        partitions: kernel.partitionRoots(),
        ops: this.#opsCoverage.coverage(opIds),
        envelopes: this.#envelopesCoverage.coverage(this.#o.facts.envelopeDigestsOf(opIds)),
        evidence: snapshotIndependentEvidence(cache),
        replayBase: this.checkpointBase?.computation ?? null,
        sealer: this.#o.identity,
      })
      // The heads let the next warm open hold the envelopes this cache folded from their keys alone.
      const coverage = this.#coverageValid() ? this.#coverage : null
      if (!await replaceOwnedRecord({ cas: this.#o.cas, store: this.#o.store, key: this.#o.cacheKey, expected, writes: [
        { key: this.#o.cacheKey, value: bytes },
        ...(coverage === null ? [] : [{ key: this.#o.adoptedBaseKey, value: encodeRecord({ coverage: coverage.ref, stateRoot: coverage.stateRoot, verification: null }) }]),
        ...(this.#o.privateLog ? [{ key: this.#o.headsKey, value: this.#o.facts.factHeads() }] : []),
      ], roots: [...snapshotRoots(cache, this.checkpointBase?.computation ?? null), ...(coverage === null ? [] : [parseCasRef(coverage.ref)])] })) return
      this.#o.facts.trust(cache.orderOpIds)
      this.#lastPersistedDigest = revisionDigest
      this.#persistedFrontier = new Set()
    } catch { /* best-effort cache persistence */ }
  }

  /**
   * Export a bundle for peers and hosts: the state at the latest verified checkpoint (attested by
   * its embedded evidence) when there is one, otherwise the current frontier (provisional for
   * receivers). Private logs seal the body under the current default epoch key.
   */
  /** The state a bundle exports: the latest verified checkpoint's, else the main kernel's frontier (O(state) unless `includeDerivation` is requested). */
  async #exportFrontier(includeDerivation = false): Promise<{ readonly cache: KernelMaterializedCache; readonly roots: Set<string>; readonly partitions: SnapshotBundleHeader['partitions']; readonly evidence: readonly AdmissionEvidence[]; readonly derivation: ComputationResult | null } | null> {
    const kernel = this.#o.kernel()
    if (includeDerivation) {
      const base = this.checkpointBase
      const checkpoint = await this.#o.replayCheckpoint({
        inputs: [...this.#o.facts.allKernelInputs(this.#o.blindHostMode).values()],
        scope: 'state',
        materialized: kernel,
        ...(base !== null ? { base } : {}),
      })
      const cache = await readReplayCheckpoint(this.#o.cas, checkpoint.derivation.outputRef, this.#o.privateLog && !this.#o.blindHostMode ? 'private' : 'public')
      if (cache.stateRoot !== kernel.revision('local').stateRoot || cache.historyDigest !== kernel.revision('local').historyDigest) return null
      this.#replayBase = { computation: checkpoint.derivation }
      const roots = new Set([parseCasRef(checkpoint.derivation.drvRef), parseCasRef(checkpoint.derivation.outputRef)])
      for (const root of Object.values(cache.executionState)) roots.add(parseCasRef(root))
      return { cache, roots, partitions: kernel.partitionRoots(), evidence: [...snapshotIndependentEvidence(cache), ...this.#o.admission().verifiedEvidence], derivation: checkpoint.derivation }
    }
    await kernel.commitExecutionState()
    const cache = kernel.exportMaterializedCache({ suffix: false })
    return { cache, roots: kernel.exportRoots(), partitions: kernel.partitionRoots(), evidence: [...snapshotIndependentEvidence(cache), ...this.#o.admission().verifiedEvidence], derivation: null }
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
      this.#o.hasGroupBindings()
    ) return null
    const frontier = await this.#exportFrontier()
    if (frontier === null) return null
    const { cache, roots } = frontier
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

  async export(options: { readonly includeReachableCas?: boolean; readonly minOps?: number; readonly includeDerivation?: boolean }): Promise<Uint8Array | null> {
    const kernel = this.#o.kernel()
    const totalOps = kernel.materializedOutcomes.length + kernel.frontierOrderLength
    if (
      totalOps < (options.minOps ?? 1) ||
      kernel.pendingDependencies.length > 0 ||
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
    const frontier = await this.#exportFrontier(options.includeDerivation === true)
    if (frontier === null) return null
    const { cache, roots, partitions, evidence, derivation } = frontier
    for (const {payload} of evidence) if (hasCheckpointCoverage(payload)) roots.add(parseCasRef(payload.coverageRef))
    this.#rememberExport(cache.stateRoot, roots)
    let casNodes: SessionCasNode[]
    if (options.includeReachableCas === false) {
      const coverage = evidence.flatMap(({ payload }) =>
        hasCheckpointCoverage(payload) ? [parseCasRef(payload.coverageRef)] : [])
      casNodes = coverage.length > 0 ? await this.#o.content.exportReachable(coverage) : []
      if (derivation !== null) {
        const hash = parseCasRef(derivation.outputRef)
        const partition = this.#o.privateLog && !this.#o.blindHostMode ? 'private' as const : 'public' as const
        const bytes = await this.#o.cas.getRaw(hash, partition)
        if (bytes !== null) casNodes.push({ hash, bytes, partition })
      }
      for (const [id, ref] of Object.entries(cache.executionState)) {
        const hash = parseCasRef(ref)
        const partition = id === 'public' ? 'public' as const : 'private' as const
        const bytes = await this.#o.cas.getRaw(hash, partition)
        if (bytes !== null) casNodes.push({ hash, bytes, partition })
      }
    } else {
      casNodes = await this.#o.content.exportReachable(roots)
    }
    return encodeSnapshotBundle({
      logId: this.#o.logId,
      cache,
      ...(derivation === null ? {} : { derivation }),
      casNodes,
      partitions,
      envelopes: snapshotCoverage(this.#o.privateLog ? this.#o.facts.envelopeDigestsOf(cache.frontierOpIds) : []),
      evidence,
      sealer: this.#o.identity,
      ...(encryption === undefined ? {} : { encryption }),
    })
  }
}
