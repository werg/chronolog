import { bytesToHex, hexToBytes, perfCount, perfTimeAsync, sha256Sync, utf8 } from '@chronolog/canonical'
import type { KeyBoxSuite, KeyTreeSuite } from '@chronolog/crypto'
import {
  computeCasHash,
  ContentAddressedStore,
  decodeDerivationNode,
  parseCasRef,
  type BytesStore,
  type BytesStoreEntry,
  type CasPartition,
  type CasPublication,
  type PutPackageInput,
} from '@chronolog/records'
import {
  assertValidReducersConfig,
  canonicalJson,
  compareOperationOrder,
  decodeSignedOperation,
  encodeSignedOperation,
  encodeEncryptedEnvelope,
  verifyBranchOrigin,
  verifySignedOperation,
  decodeLogGenesis,
  encodeLogGenesis,
  genesisLogId,
  isControlTopic,
  normalizeJsonValue,
  type JsonValue,
  type ExecutionState,
  type LogGenesis,
  type TopicUpdate,
} from '@chronolog/protocol'
import {
  check,
  type AdmissionEvidence,
  type ApplicationDescription,
} from '@chronolog/authority'
import {
  STANDARD_MODULE_SOURCES,
  allExecutionView,
  executionAuthorHead,
  executionHandle,
  executionReceipt,
  executionTopicHead,
  executionValue,
  executionView,
  hydrateExecutionRead,
  computeStateRoot,
  createReplayCheckpoint,
  collectReducerModuleImports,
  readReplayHistory,
  putReplayHistory,
  resolveHistoryInclusion,
  type ReplayHistoryEntry,
  type ReplayCheckpointCompiler,
  type ReplayCheckpoint,
  type AuthorSignalRule,
  type DerivationEvalResult,
  type KernelOperationOrder,
  type QuickJsSandboxOptions,
  type TopicKernel,
  type WasiDerivationRunner,
} from '@chronolog/materializer'
import type { SignalChannel } from '@chronolog/signals'
import { openSqlBranch, type SqlBranch } from './sql-extensions.js'
import { createBranchGenesis, inspectBranch, type BranchInfo, type BranchCheckpoint, type CreatedLogBranch, type ForkOptions, type LogTargetPolicy } from './branches.js'
import { projectBranchExecutionState } from './branch-execution.js'
import { STANDARD_MODULE_IMPORTS } from '@chronolog/materializer/std-modules'
import { ApplicationContent } from './content.js'
import type { ApplicationDevice } from './device.js'
import { describeApplication, type ApplicationDefinition } from './definition.js'
import type { FactIdSet } from './reconcile.js'
import { standardModuleHashes, standardModulesDigest } from './standard-modules.js'
import { DEFAULT_KEY_GROUP } from './key-store.js'
import { createLogGenesis, type KeysPolicy } from './genesis.js'
import { branchDataNodes } from './branch-cas.js'
import { inputOwnership, inputRetentionDigest, retainDeclaredInputs } from './cas-ownership.js'
import { planBranchGroupRecipients } from './branch-recipients.js'
import { decodeFactHeads, FACT_HEADS_KEY, FactStore } from './fact-store.js'
import { FACT_PACK_OPS, FACT_PACKS_KEY } from './fact-packs.js'
import { prewarmReducerSignatures } from './signature-prewarm.js'
import { KeyGroups, opFields, type EffectiveKeysPolicy } from './key-groups.js'
import { keyedMapEntries, keyedMapGet, type KeyedMap } from './keyed-map.js'
import { SocialRecovery } from './social-recovery.js'
import { OperationAuthor } from './authoring.js'
import { AdmissionRosterView, memberUpdate, readPrivateSeals, readSeals, SessionAdmission, submitSeals } from './admission.js'
import { SessionContent } from './session-content.js'
import { PENDING_SNAPSHOT_KEY, SessionSnapshots, type SnapshotDelta, type SnapshotRejection } from './snapshot.js'
import { ControlSnapshots, PENDING_CONTROL_SNAPSHOT_KEY, type ControlSnapshotState } from './control-snapshot.js'
import { readStoreKeysOrEntries, StoreChangeFeed, syncStoreChanges, type StoredItem } from './store-sync.js'
import { ReplicaKernels } from './replica-kernels.js'
import { createSessionSignals, onPageHidden } from './lifetime.js'
import { createReadView, describeReducers, kernelEvents, revisedOutcomes, routeNamed, sameReadableRevision, sliceEvents, toApplicationEvent, toMaterializedRevision, waitUntil } from './session-views.js'
import {
  applicationPeerDiagnostics,
  applicationPeerLinks,
  connectApplicationPeer,
  onApplicationPeerLink,
  type ApplicationPeerConnectOptions,
  type ApplicationPeerDiagnostics,
  type ApplicationPeerLink,
} from './network.js'
import {
  ApplicationOperation,
  type ApplicationSubmission,
  type MaterializedOperation,
  type OperationInspection,
  type RetentionEvidence,
} from './operation.js'
import {
  FACTS_SOURCE_STORE,
  type ApplicationChange,
  type ApplicationEventBatch,
  type ApplicationEventOptions,
  type ApplicationReadView,
  type CommandOptions,
  type MaterializedRevision,
  type RevisionBasis,
  type SessionKeyState,
  type SessionStatus,
  type WaitOptions,
} from './session-types.js'
import type {
  EnvelopeHead,
  FactScope,
  FactsDelta,
  GroupMemberKeys,
  GroupSealedBox,
  GuardianMember,
  KeysTopicState,
  MemberRecord,
  SealedRecipientBox,
  SealsTopicState,
  SessionCasNode,
  SessionFacts,
  SimulationResult,
} from './session-model.js'

export type {
  AdmissionMultisigInfo,
  AdmissionRoster,
  AdmissionScheduleEntry,
  CheckpointBootstrapSnapshot,
  FactScope,
  FactsDelta,
  GroupMemberKeys,
  GroupSealedBox,
  GuardianMember,
  GuardiansConfig,
  KeyGroupEpoch,
  KeyGroupState,
  KeysTopicState,
  MemberRecord,
  RecoveryRequestRecord,
  SealedRecipientBox,
  SealsTopicState,
  SessionCasNode,
  SessionFacts,
  SimulationResult,
} from './session-model.js'

type OpOptions = { readonly operationId?: string; readonly authorTimestampMs?: bigint }

export interface OpenApplicationSessionOptions<D extends ApplicationDefinition = ApplicationDefinition> extends QuickJsSandboxOptions {
  readonly device: ApplicationDevice
  readonly store: BytesStore
  readonly genesis?: LogGenesis | Uint8Array
  readonly logId?: string
  /** Optional host-level application scope ID (defaults to `logId`). */
  readonly applicationId?: string
  readonly casNodes?: readonly SessionCasNode[]
  readonly epochKeys?: ReadonlyMap<number, Uint8Array>
  /** Fresh branch bootstrap keys by group (epoch zero). */
  readonly groupEpochKeys?: Readonly<Record<string, Uint8Array>>
  readonly definition?: D
  readonly blindHostMode?: boolean
  readonly sqliteWasmModule?: WebAssembly.Module
  readonly sqliteWasmLoader?: () => Promise<WebAssembly.Module>
  /** A provenance-bearing snapshot bundle to start from, typically one this device sealed earlier. */
  readonly materializedSnapshot?: Uint8Array
  /** Ask peers for a snapshot bundle when this replica has no history yet (default true). */
  readonly snapshotBootstrap?: boolean
  readonly maxOperations?: number
  /**
   * Suffix folding of the main kernel (default `{ high: 1024, keep: 256 }`): once the replayable
   * suffix exceeds `high` ops, all but about `keep` fold into the frontier and their outcomes and
   * events move to a paged CAS archive. Reducer replay is bounded by the suffix; warm opens still
   * load historical coverage and archived outcome metadata, without decoding old signed bodies. A late op that
   * sorts before folded history rewinds to the nearest fold checkpoint before it (one every
   * `checkpoint` folded ops, default 1024, stored in CAS) and replays from there; before the first
   * checkpoint it replays every held op. Private logs: the envelopes of folded settled ops move
   * into journal fact packs of `pack` ops (default 256), so a warm open lists and reads none of them.
   * Local only; never changes state or digests.
   */
  readonly fold?: { readonly high: number; readonly keep: number; readonly checkpoint?: number; readonly pack?: number }
  /** Optional read-only untrusted HTTP CAS mirror URLs (GET <mirror>/cas/sha256-<hex>). */
  readonly casMirrors?: readonly string[]
  readonly release: () => void | Promise<void>
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false
  return true
}

/**
 * ApplicationSession: one replica of one log, and the public facade over its modules:
 * - `FactStore` (fact-store.ts): ops, envelopes, evidence, retention, `local-pending`, trusted ids
 * - `KeyGroups` (key-groups.ts) on `KeyStore`: key groups, lockboxes, rotation, sealing, `groups`
 * - `SessionAdmission` / `AdmissionRosterView` (admission.ts): roster, history admission, `admission`
 * - `SessionSnapshots` (snapshot.ts): snapshot bundle adoption, the sealed local cache, export
 * - `SessionContent` (session-content.ts): CAS, mirrors, releases, packages, derivations
 * - `StoreChangeFeed` (store-sync.ts): multi-tab store sync
 * The session owns the kernels and the materialization loop that ties them together.
 */
const SIGNAL_POLICY_CACHE_MS = 30_000
const SIGNAL_POLICY_CACHE_AUTHORS = 512

export class ApplicationSession<D extends ApplicationDefinition = ApplicationDefinition> {
  readonly applicationId: string
  readonly logId: string
  readonly genesis: LogGenesis
  readonly genesisBytes: Uint8Array
  readonly device: ApplicationDevice
  readonly identity: { readonly publicKey: string }
  readonly definition?: D
  readonly cas: ContentAddressedStore
  readonly content: ApplicationContent
  readonly signals: SignalChannel

  readonly #store: BytesStore
  readonly #prefix: string
  readonly #lifetime = new AbortController()
  readonly #release: () => void | Promise<void>
  readonly #blindHostMode: boolean
  readonly #snapshotBootstrap: boolean
  readonly #sandboxOptions: QuickJsSandboxOptions

  readonly #replayCheckpoint: ReplayCheckpointCompiler
  readonly #retainedInputs = new Set<string>()
  readonly #facts: FactStore
  readonly #keyGroups: KeyGroups
  readonly #roster: AdmissionRosterView
  readonly #admission: SessionAdmission
  readonly #recovery: SocialRecovery
  readonly #author: OperationAuthor
  readonly #casApi: SessionContent
  readonly #snapshots: SessionSnapshots
  readonly #controlSnapshots: ControlSnapshots
  readonly #storeFeed: StoreChangeFeed

  readonly #kernels: ReplicaKernels
  get #kernel(): TopicKernel { return this.#kernels.main }

  readonly #statusListeners = new Set<(status: SessionStatus) => void>()
  readonly #changeListeners = new Set<(change: ApplicationChange) => void>()
  /** Background verification of a provisional snapshot frontier (`#maybeSettleSnapshot`). */
  #settling: Promise<void> | null = null
  /** Background verification of a provisional control bundle (`#maybeSettleControl`). */
  #settlingControl: Promise<void> | null = null

  #connectedPeers = 0
  #connectionRevision = 0
  #materializationError: string | null = null
  #lastLocalRevision: MaterializedRevision
  #lastFinalRevision: MaterializedRevision | null = null
  /** Signal rules resolved per author, valid for one stateRoot and at most SIGNAL_POLICY_CACHE_MS (member expiry). */
  #cachedSignalPolicy: { stateRoot: string; byAuthor: Map<string, { readonly atMs: number; readonly rules: readonly AuthorSignalRule[] }> } | null = null
  #cachedDescription: { stateRoot: string; value: ApplicationDescription } | null = null
  #validationDescription: { readonly key: string; readonly value: ApplicationDescription | null } | null = null
  #visibilityCleanup: (() => void) | undefined
  #cachePersistTimer: ReturnType<typeof setTimeout> | undefined
  #closed = false
  #closing?: Promise<void>
  #tail: Promise<unknown> = Promise.resolve()
  #writeTail: Promise<unknown> = Promise.resolve()
  #materializeDirty = false
  #materializePromise: Promise<void> | null = null

  private constructor(
    options: OpenApplicationSessionOptions<D>,
    genesisBytes: Uint8Array,
    cas: ContentAddressedStore,
    initialSeq: number,
  ) {
    this.genesisBytes = genesisBytes.slice()
    this.genesis = decodeLogGenesis(this.genesisBytes)
    this.logId = bytesToHex(genesisLogId(this.genesisBytes))
    this.applicationId = options.applicationId ?? this.logId
    this.device = options.device
    this.identity = Object.freeze({ publicKey: options.device.identity.publicKey })
    if (options.definition !== undefined) this.definition = options.definition
    this.cas = cas
    this.#store = options.store
    this.#prefix = `v2/${this.logId}`
    this.#release = options.release
    this.#blindHostMode = options.blindHostMode ?? false
    this.#snapshotBootstrap = options.snapshotBootstrap ?? true
    this.#visibilityCleanup = onPageHidden(() => { void this.flushMaterializedCache().catch(() => undefined) })
    const sandboxOptions: QuickJsSandboxOptions = {
      ...(options.wasmModule === undefined ? {} : { wasmModule: options.wasmModule }),
      ...(options.sqliteDriver === undefined ? {} : { sqliteDriver: options.sqliteDriver }),
    }
    this.#sandboxOptions = sandboxOptions
    this.#kernels = new ReplicaKernels({
      genesisBytes: this.genesisBytes,
      privateLog: this.genesis.privateLog,
      cas,
      blindHostMode: this.#blindHostMode,
      sandboxOptions,
      ...(options.fold === undefined ? {} : { fold: options.fold }),
      ...(options.sqliteDriver === undefined ? {} : { sqliteDriver: options.sqliteDriver }),
      ...(options.sqliteWasmModule === undefined ? {} : { sqliteWasmModule: options.sqliteWasmModule }),
      ...(options.sqliteWasmLoader === undefined ? {} : { sqliteWasmLoader: options.sqliteWasmLoader }),
      onReplace: () => { this.#snapshots.dropProvisional(); this.#controlSnapshots.mainReplaced() },
    })
    this.#lastLocalRevision = toMaterializedRevision(this.#kernel.revision('local'))

    const privateLog = this.genesis.privateLog
    const submit = (input: ApplicationSubmission): Promise<ApplicationOperation> => this.submit(input)
    const flush = (): Promise<void> => this.#flushPendingMaterialization()
    this.#facts = new FactStore({
      store: this.#store,
      prefix: this.#prefix,
      logId: this.logId,
      applicationId: this.applicationId,
      identity: this.device.identity,
      storageId: this.device.storageId,
      maxOperations: options.maxOperations ?? 50_000,
      // Private full replicas compact only settled encrypted envelopes; public facts remain
      // individual control inputs. FactStore requires the store's atomic publication capability.
      packOps: options.fold?.pack ?? FACT_PACK_OPS,
    })
    this.#roster = new AdmissionRosterView(privateLog)
    this.#keyGroups = new KeyGroups({
      logId: this.logId,
      privateLog,
      blindHostMode: this.#blindHostMode,
      sealedKeyScopes: ((this.genesis.initialTopics.$branches as Readonly<Record<string, JsonValue>> | undefined)?.sealedKeyScopes ?? {}) as unknown as Readonly<Record<string, KeysTopicState>>,
      device: this.device,
      store: this.#store,
      prefix: this.#prefix,
      cas,
      facts: this.#facts,
      kernel: () => this.#kernel,
      controlView: () => this.#controlView(),
      roster: () => this.#roster.roster(),
      member: pk => this.#roster.member(pk),
      isAdministrator: pk => this.#roster.isAdministrator(pk),
      isWriter: pk => this.#roster.isWriter(pk),
      submit,
      flush,
    })
    this.content = new ApplicationContent({
      store: this.#store,
      cas,
      identity: this.device.identity,
      storageId: this.device.storageId,
      authority: {
        applicationId: this.applicationId,
        isReader: pk => this.isReader(pk),
        currentEpoch: () => Math.max(0, this.currentEpoch()),
        epochKey: epoch => this.#keyGroups.groupKey(DEFAULT_KEY_GROUP, epoch) ?? null,
        inheritedScope: applicationId => {
          const scopes = (this.genesis.initialTopics.$branches as Readonly<Record<string, JsonValue>> | undefined)?.contentScopes as Readonly<Record<string, JsonValue>> | undefined
          const sourceLogId = scopes?.[applicationId]
          return typeof sourceLogId === 'string' && /^[0-9a-f]{64}$/u.test(sourceLogId)
            ? { epochKey: (epoch: number) => this.#keyGroups.contentKey(sourceLogId, epoch) ?? null } : null
        },
      },
    })
    this.#casApi = new SessionContent({
      cas,
      logId: this.logId,
      store: this.#store,
      prefix: this.#prefix,
      privateLog,
      casMirrors: (options.casMirrors ?? []).map(u => u.replace(/\/+$/u, '')),
      content: this.content,
      isSelfReader: () => this.isReader(this.identity.publicKey),
      topic: name => this.topic(name),
      sandbox: () => this.#kernel.sandbox,
      submit,
    })
    this.#replayCheckpoint = async request => {
      const publication = await this.cas.beginPublication()
      try {
        const checkpoint = await createReplayCheckpoint({
          genesis: this.genesisBytes, cas: publication.cas, inputs: request.inputs,
          signedOperation: opId => this.#facts.signedOperation(opId), scope: request.scope,
          evidence: request.evidence ?? this.#facts.evidenceList(),
          pinnedFrontier: request.pinnedFrontier === undefined ? this.#admission.pinnedFrontier : request.pinnedFrontier,
          ...(request.base === undefined ? {} : { base: request.base }),
          ...(request.throughMs === undefined ? {} : { throughMs: request.throughMs }),
          ...(request.materialized === undefined ? {} : { materialized: request.materialized }),
          ...(request.scope === 'control' ? {} : { branchInitialState: this.#kernels.branchInitialState }),
          sandboxOptions: { ...sandboxOptions, ...(this.#kernels.sqliteDriver === undefined ? {} : { sqliteDriver: this.#kernels.sqliteDriver }) },
        })
        await publication.finish({ owners: inputOwnership(this.logId, [checkpoint.historyRef, checkpoint.derivation.drvRef, checkpoint.derivation.outputRef]) })
        return checkpoint
      } catch (error) { await publication.abort(); throw error }
    }
    this.#admission = new SessionAdmission({
      logId: this.logId,
      roster: () => this.#roster.roster(),
      identity: this.device.identity,
      store: this.#store,
      prefix: this.#prefix,
      kernel: () => this.#kernel,
      replayCheckpoint: this.#replayCheckpoint,
      replayBase: () => this.genesis.privateLog ? this.#controlSnapshots.checkpointBase : this.#snapshots.checkpointBase,
      inputs: () => this.#facts.allKernelInputs(this.#blindHostMode),
      retained: opId => this.#facts.isRetained(opId),
      addEvidence: (evidence, extra) => this.#facts.addEvidence(evidence, extra),
      mergeEvidence: evidence => this.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [], retentions: [], evidence }),
      adoptCheckpoint: async (snapshot, frontier) => {
        check(await this.#snapshots.adoptCheckpoint(snapshot, frontier), 'CHECKPOINT_SNAPSHOT_INVALID')
        const cache = this.#kernel.exportMaterializedCache({ suffix: false })
        await this.#kernels.control?.restoreSnapshotFrontier({ ...cache, blindHostMode: true })
      },
      submit,
      serial: work => this.#serial(work),
      rematerialize: () => this.#rematerialize(),
      emitFacts: () => this.#facts.emit(),
    })
    this.#author = new OperationAuthor({
      logId: this.logId, privateLog, device: this.device, facts: this.#facts, keyGroups: this.#keyGroups,
      cas: this.cas, executionState: () => this.#kernel.executionState,
      originFloorMs: this.genesis.branch === undefined ? 0n : verifyBranchOrigin(this.genesis.branch.origins.at(-1)!).core.authorTimestampMs + 1n,
    })
    this.#recovery = new SocialRecovery({
      logId: this.logId,
      privateLog,
      device: this.device,
      keyGroups: this.#keyGroups,
      query: (topic, input) => this.#kernel.query(topic, input),
      submit,
      serial: work => this.#serial(work),
      rematerialize: () => this.#rematerialize(),
    })
    this.#snapshots = new SessionSnapshots({
      replayCheckpoint: this.#replayCheckpoint,
      logId: this.logId,
      privateLog,
      blindHostMode: this.#blindHostMode,
      identity: this.device.identity,
      cas,
      store: this.#store,
      cacheKey: `${this.#prefix}/materialized-cache`,
      headsKey: `${this.#prefix}/${FACT_HEADS_KEY}`,
      pendingBundleKey: `${this.#prefix}/${PENDING_SNAPSHOT_KEY}`,
      facts: this.#facts,
      content: this.#casApi,
      kernel: () => this.#kernel,
      replaceKernel: next => this.#kernels.replace(next),
      newKernel: opts => this.#kernels.newKernel(opts),
      upgradeKernelForSqlite: reducers => this.#kernels.upgradeForSqlite(reducers as JsonValue | undefined),
      controlKernel: () => this.#kernels.control,
      onRejected: () => { this.#emitBasisChange(); this.#emitStatus() },
      admission: () => this.#admission.decision,
      defaultKey: epoch => this.#keyGroups.groupKey(DEFAULT_KEY_GROUP, epoch),
      currentDefaultEpoch: () => this.currentEpoch(),
      hasDefaultKeys: () => this.#keyGroups.heldDefaultEpochs > 0,
      hasGroupBindings: () => this.#keyGroups.groupBindings(this.#kernel).size > 0,
      controlProvisional: () => this.#controlSnapshots.provisional,
      controlTrusted: () => this.#controlSnapshots.trusted,
      mainIsControlOnly: () => this.#controlSnapshots.mainIsControlOnly,
    })
    this.#controlSnapshots = new ControlSnapshots({
      replayCheckpoint: this.#replayCheckpoint,
      inputs: () => this.#facts.kernelInputs(true),
      logId: this.logId,
      identity: this.device.identity,
      cas,
      store: this.#store,
      pendingBundleKey: `${this.#prefix}/${PENDING_CONTROL_SNAPSHOT_KEY}`,
      invalidateLocalCache: () => this.#snapshots.invalidateLocalCache(),
      kernels: this.#kernels,
      content: this.#casApi,
      reject: rejection => this.#snapshots.record(rejection),
    })
    if (options.materializedSnapshot !== undefined) this.#snapshots.stageBytes(options.materializedSnapshot)
    this.#storeFeed = new StoreChangeFeed(this.#store, `${this.#prefix}/`, initialSeq, [`${this.#prefix}/materialized-cache`, `${this.#prefix}/${FACT_HEADS_KEY}`, `${this.#prefix}/${PENDING_SNAPSHOT_KEY}`, `${this.#prefix}/${PENDING_CONTROL_SNAPSHOT_KEY}`])

    this.signals = createSessionSignals(this.applicationId, this.device.identity, author => this.#resolveSignalPolicy(author))
  }

  static async open<D extends ApplicationDefinition = ApplicationDefinition>(
    options: OpenApplicationSessionOptions<D>,
  ): Promise<ApplicationSession<D>> {
    const initialSeq = (await options.store.latestChangeSeq?.()) ?? 0
    let stored: readonly StoredItem[] | null = null
    const initialWrites: { readonly key: string; readonly value: Uint8Array }[] = []

    // Private CAS grants are bound to the verified log identity before any stored nodes are
    // indexed or supplied nodes imported. The host-facing applicationId is only an alias.
    let genesisBytes: Uint8Array | null
    let storedGenesisKey: string | undefined
    if (options.genesis !== undefined) {
      genesisBytes = options.genesis instanceof Uint8Array ? options.genesis.slice() : encodeLogGenesis(options.genesis)
    } else {
      if (options.logId !== undefined) storedGenesisKey = `v2/${options.logId}/genesis`
      else {
        stored = await readStoreKeysOrEntries(options.store)
        storedGenesisKey = stored.find(item => item.key.startsWith('v2/') && item.key.endsWith('/genesis'))?.key
      }
      const item = stored?.find(entry => entry.key === storedGenesisKey)
      genesisBytes = storedGenesisKey === undefined ? null : item?.value ?? await options.store.get(storedGenesisKey)
    }
    if (genesisBytes === null) throw new Error('SESSION_GENESIS_NOT_FOUND')
    const knownLogId = bytesToHex(genesisLogId(genesisBytes))
    const genesisKey = `v2/${knownLogId}/genesis`
    if ((options.logId !== undefined && options.logId !== knownLogId) ||
      (storedGenesisKey !== undefined && storedGenesisKey !== genesisKey)) throw new Error('SESSION_CHAIN_ID_MISMATCH')
    if (options.genesis !== undefined) {
      const existing = await options.store.get(genesisKey)
      if (existing !== null && !sameBytes(existing, genesisBytes)) throw new Error('SESSION_GENESIS_MISMATCH')
      if (existing === null) initialWrites.push({ key: genesisKey, value: genesisBytes })
    }
    const cas = new ContentAddressedStore({ store: options.store, scope: knownLogId })

    // Warm open reads keys, not history: CAS nodes are indexed from their keys (read on first
    // use), and facts the sealed local cache folded are held from their keys too (see #hydrate).
    // A store that cannot list keys is scanned once with its values.
    // A device that has opened this log before (its sealed local cache is listed under the log's
    // prefix) lists only the log's keys: CAS nodes stay unlisted and are read on first use
    // (`markPartial`), so the listing does not grow with the CAS.
    if (stored === null && options.store.keys !== undefined) {
      const logKeys = await options.store.keys(`v2/${knownLogId}/`)
      if (logKeys.includes(`v2/${knownLogId}/materialized-cache`)) {
        stored = logKeys.map(key => ({ key }))
        cas.markPartial()
      }
    }
    stored ??= await readStoreKeysOrEntries(options.store)
    perfCount('session.open.listed', stored.length)
    const logItems: StoredItem[] = []
    for (const item of stored) {
      if (item.value === undefined ? cas.indexPersistedKey(item.key) : cas.indexPersistedEntry(item as BytesStoreEntry, { verifyHash: false })) continue
      logItems.push(item)
    }

    const publication = await cas.beginPublication()
    let openedSession: ApplicationSession<D> | undefined
    try {
      if (options.casNodes !== undefined && options.casNodes.length > 0) {
        await publication.cas.putManyVerified(options.casNodes)
      }
      // The audited standard modules are part of every replica; peers never ship them (sync v3).
      // A marker key names the set seeded, so a warm open (CAS unlisted) need not probe each node.
      const standardMarker = `v2/${knownLogId}/standard-modules/${standardModulesDigest()}`
      if (!stored.some(item => item.key === standardMarker)) {
        const missingStandard = Object.values(STANDARD_MODULE_SOURCES)
          .map(src => utf8(src))
          .filter(bytes => !cas.hasSync(computeCasHash(bytes, []), 'public'))
        for (const bytes of missingStandard) await publication.cas.put(bytes, [], 'public')
        initialWrites.push({ key: standardMarker, value: new Uint8Array([1]) })
      }

      const session = new ApplicationSession<D>(options, genesisBytes, cas, initialSeq)
      openedSession = session
      const roots = new Set([...standardModuleHashes(), ...session.#kernel.inputRoots(), ...(options.casNodes ?? []).map(node => node.hash)])
      if (cas.retention.supported) {
        // Input ownership only grows. One bounded receipt records the last complete initial
        // set, avoiding a reread of every ownership bucket on an unchanged warm open. A changed
        // set must finish all durable unions before its receipt is published. Concurrent opens
        // may replace this hint, but cannot remove each other's already retained inputs.
        const receiptKey = `v2/${knownLogId}/retained-initial-inputs`
        const receipt = inputRetentionDigest(roots)
        const prior = stored.find(item => item.key === receiptKey)
        const priorBytes = prior === undefined ? null : prior.value ?? await options.store.get(receiptKey)
        if (priorBytes === null || !sameBytes(priorBytes, receipt)) {
          await retainDeclaredInputs(cas, session.logId, roots)
          initialWrites.push({ key: receiptKey, value: receipt })
        }
      }
      await publication.finish({ writes: initialWrites })
      for (const root of roots) session.#retainedInputs.add(root)
      if (options.epochKeys !== undefined) {
        for (const [epoch, key] of options.epochKeys) await session.installEpochKey(epoch, key)
      }
      for (const [group, key] of Object.entries(options.groupEpochKeys ?? {})) await session.installEpochKey(0, key, group)
      await session.#hydrate(logItems)
      session.#facts.clearDelta() // facts loaded from local storage are not news to any peer
      await session.#rematerialize()
      await session.#facts.settleLocalPending(pk => session.isMember(pk))
      return session
    } catch (error) {
      if (openedSession !== undefined) {
        openedSession.#closed = true
        openedSession.#lifetime.abort(new Error('SESSION_OPEN_FAILED'))
        if (openedSession.#cachePersistTimer !== undefined) clearTimeout(openedSession.#cachePersistTimer)
        openedSession.#kernels.dispose()
        await openedSession.#kernels.retentionSettled
        await openedSession.content.close()
      }
      await publication.abort()
      throw error
    }
  }

  get signal(): AbortSignal { return this.#lifetime.signal }

  #computeKeyState(): SessionKeyState {
    if (!this.genesis.privateLog || this.#blindHostMode) return 'public'
    const epoch = this.currentEpoch()
    if (epoch < 0) return 'ready'
    if (this.hasEpochKey(epoch)) return 'ready'
    const entry = this.keysState().groups[DEFAULT_KEY_GROUP]?.epochs?.[String(epoch)]
    const hasAccess = keyedMapGet(entry?.boxes, this.identity.publicKey) !== undefined ||
      (Array.isArray(entry?.activeMembers) && entry.activeMembers.includes(this.identity.publicKey))
    return hasAccess ? 'pending-unseal' : 'missing-lockbox'
  }

  get status(): SessionStatus {
    const pendingOps = this.#kernel.pendingDependencies.length + this.#facts.undecryptedCount + (this.#materializeDirty ? 1 : 0)
    const keyState = this.#computeKeyState()
    const pk = this.identity.publicKey
    const canAuthorControl = !this.#closed && !this.#blindHostMode && (this.isAdministrator(pk) || this.#roster.isPublisher(pk))
    const canAuthorData = !this.#closed && !this.#blindHostMode && this.isWriter(pk) && (keyState === 'public' || keyState === 'ready')
    const awaitingKeys = this.genesis.privateLog && !this.#blindHostMode && this.isReader(pk) && this.currentEpoch() >= 0 && !this.hasEpochKey(this.currentEpoch())
    return Object.freeze({
      ...(this.#kernel.pendingDependencies.length > 0 ? { pendingDependencies: this.#kernel.pendingDependencies } : {}),
      ...(this.#kernel.stuck === null ? {} : { stuck: { ...this.#kernel.stuck, authorTimestampMs: this.#kernel.stuck.authorTimestampMs.toString() } }),
      canAuthor: canAuthorData || canAuthorControl,
      canAuthorData,
      canAuthorControl,
      keyState,
      phase: this.#closed ? 'closed' : awaitingKeys ? 'awaiting-keys' : 'ready',
      database: this.#closed ? 'closed' : this.#materializationError !== null ? 'failed' : 'ready',
      connectedPeers: this.#connectedPeers,
      connectionRevision: this.#connectionRevision,
      pendingOperations: pendingOps,
      materializationError: this.#materializationError,
      ...(this.#snapshots.rejections.length > 0 ? { snapshotRejections: this.#snapshots.rejections } : {}),
      snapshotTrusted: this.#snapshots.trusted,
      ...(this.#snapshots.provisional ? { snapshot: 'provisional' as const } : this.#snapshots.trusted ? { snapshot: 'trusted' as const } : {}),
      ...(this.#controlSnapshots.state === null ? {} : { controlSnapshot: this.#controlSnapshots.state }),
      ...(this.#statusExtensions.size > 0 ? { extensions: Object.freeze(Object.fromEntries(this.#statusExtensions)) } : {}),
    })
  }

  readonly #statusExtensions = new Map<string, JsonValue>()

  /**
   * Set (or with `undefined`, remove) an owner-defined `status.extensions[name]` and notify status
   * listeners (and so every attached tab). For owner state that belongs with the session status.
   */
  setStatusExtension(name: string, value: JsonValue | undefined): void {
    if (typeof name !== 'string' || name.length === 0 || name.length > 64) throw new Error('STATUS_EXTENSION_NAME_INVALID')
    if (value === undefined) {
      if (!this.#statusExtensions.delete(name)) return
    } else {
      this.#statusExtensions.set(name, normalizeJsonValue(value))
    }
    this.#emitStatus()
  }

  // ---- roster ----

  member(publicKey: string): MemberRecord | null { return this.#roster.member(publicKey) }
  isBlockedAuthor(publicKey: string): boolean { return this.#roster.isBlockedAuthor(publicKey) }
  isMember(publicKey: string): boolean { return this.#roster.isMember(publicKey) }
  isReader(publicKey: string): boolean { return this.#roster.isReader(publicKey) }
  isWriter(publicKey: string): boolean { return this.#roster.isWriter(publicKey) }
  isAdministrator(publicKey: string): boolean { return this.#roster.isAdministrator(publicKey) }

  /** Query any standard or custom capability (including `scope:<name>`) against the log's `$admission` reducer. */
  async can(capability: string, actor = this.identity.publicKey): Promise<boolean> {
    const res = await this.#kernel.query('$admission', { kind: 'can', capability, actor }).catch(() => null)
    return res === true
  }

  // ---- seals ----

  /** Read the log's kernel-enforced monotonic `$seals` table (locked reducers and frozen/append-only JSON paths). */
  seals(): SealsTopicState { return readSeals(this.#kernel) }

  /**
   * Irreversibly add reducer hash locks and/or JSON path locks. Reducer pins and `$*` path seals go
   * to public `$seals`. On a private log, path seals of application topics never reach public state:
   * they go to the encrypted `chronolog.seals.<group>` topic of the topic's key group (bound on first
   * use), where the kernel enforces them inside that group's partition. A path seal also pins the
   * topic's reducer (public, the topic name is already public in `$reducers`) unless
   * `allowMutableReducer`. Returns the last submitted operation.
   */
  seal(options: {
    readonly reducers?: readonly string[]
    readonly paths?: readonly { readonly topic: string; readonly path: string; readonly mode?: 'frozen' | 'append-only'; readonly allowMutableReducer?: boolean }[]
  } & OpOptions): Promise<ApplicationOperation> {
    return submitSeals({
      privateLog: this.genesis.privateLog,
      kernel: this.#kernel,
      topicGroup: topic => this.#keyGroups.topicGroup(topic),
      submit: input => this.submit(input),
    }, options)
  }

  /** Private path seals of one key group (`chronolog.seals.<group>`, encrypted); `{}` when none. Public ones are in `seals()`. */
  privateSeals(group: string = DEFAULT_KEY_GROUP): Readonly<Record<string, Readonly<Record<string, 'frozen' | 'append-only'>>>> {
    return readPrivateSeals(this.#kernel, group)
  }

  /**
   * State root and rolling history digest of every partition this replica holds: `public` (`$*`
   * and public ops), `default`, and each key group whose ops it decrypts. Replicas agree on every
   * partition they share, whatever other groups they hold (CRDT contract §4).
   */
  partitionRoots(): Readonly<Record<string, { readonly stateRoot: string | null; readonly historyDigest: string | null }>> {
    return this.#kernel.partitionRoots()
  }

  // ---- key groups ----

  /** The public envelope-group registry `$keys` (`groups`, recovery vault). */
  keysState(): KeysTopicState { return this.#keyGroups.keysState() }

  /** Effective policy (and distribution) of envelope key group `group` (default: the log's default key). */
  keysPolicy(group: string = DEFAULT_KEY_GROUP): EffectiveKeysPolicy { return this.#keyGroups.keysPolicy(group) }

  /** Current epoch of envelope key group `group` (default: the log's default key). */
  currentEpoch(group: string = DEFAULT_KEY_GROUP): number { return this.#keyGroups.currentEpoch(group) }

  epochKey(epoch: number, group: string = DEFAULT_KEY_GROUP): Uint8Array | null {
    return this.#keyGroups.groupKey(group, epoch)?.slice() ?? null
  }

  hasEpochKey(epoch: number, group: string = DEFAULT_KEY_GROUP): boolean {
    return this.#keyGroups.groupKey(group, epoch) !== undefined
  }

  /** Default-group epoch keys this replica holds (on-log commitment matches). */
  exportEpochKeys(): ReadonlyMap<number, Uint8Array> { return this.#keyGroups.exportEpochKeys() }

  /** Install a key for `(group, epoch)` (default group unless given; `registry` for private groups). */
  installEpochKey(epoch: number, key: Uint8Array, group: string = DEFAULT_KEY_GROUP, registry?: string): Promise<void> {
    return this.#keyGroups.installEpochKey(epoch, key, group, registry)
  }

  /**
   * Zero every symmetric secret this session holds in memory (every key group's epoch keys, TreeKEM
   * node seeds). `purgeStore: true` also deletes their persisted copies (ephemeral hosts); a
   * durable device keeps them so it can reopen. `close()` calls this without `purgeStore`.
   */
  wipeSecrets(options: { readonly purgeStore?: boolean } = {}): Promise<void> {
    return this.#keyGroups.wipe(options.purgeStore === true)
  }

  /**
   * Heal any admitted reader missing HPKE lockboxes in `$keys` for epochs we hold (concurrent
   * admission + rotation, multisig approvals, late wrapKey addition). As an administrator for
   * every reader, otherwise only for members this identity admitted (`admittedBy`).
   */
  backfillMissingEpochBoxes(options: { readonly minEpoch?: number } = {}): Promise<number> {
    return this.#keyGroups.backfillMissingEpochBoxes(options.minEpoch ?? 0)
  }

  /**
   * Rotate an envelope key group (`group`, default: the log's default key) to a fresh epoch,
   * flat or Key-Tagged TreeKEM per the group's distribution (or `mode` / a tree `suite`).
   * `excludeMembers` drops recipients; `members` replaces a non-default group's recipient set.
   */
  rotateEpoch(options: {
    readonly group?: string
    readonly excludeMembers?: readonly string[]
    readonly members?: readonly GroupMemberKeys[]
    readonly newEpochKey?: Uint8Array
    readonly suite?: KeyBoxSuite | KeyTreeSuite
    readonly mode?: 'flat' | 'tree'
  } & OpOptions = {}): Promise<{ readonly epoch: number; readonly treeRef?: string; readonly copathBoxes?: number; readonly operation: ApplicationOperation }> {
    return this.#keyGroups.rotateEpoch(options)
  }

  /**
   * Sub-linear O(log N) Key-Tagged TreeKEM epoch rotation over structural-sharing public CAS DAG.
   * Safe under Chronolog's flat leaderless undo-do-redo order (decoupled epoch roots +
   * `targetPubKeyHash`-tagged copath boxes + deterministic `keysNeedsRotation()` healing).
   */
  async rotateTreeEpoch(options: {
    readonly group?: string
    readonly excludeMembers?: readonly string[]
    readonly suite?: KeyTreeSuite
  } & OpOptions = {}): Promise<{ readonly epoch: number; readonly treeRef: string; readonly copathBoxes: number; readonly operation: ApplicationOperation }> {
    const res = await this.#keyGroups.rotateEpoch({ ...options, mode: 'tree' })
    check(res.treeRef !== undefined, 'TREE_EPOCH_MEMBERS_REQUIRED')
    return { epoch: res.epoch, treeRef: res.treeRef, copathBoxes: res.copathBoxes ?? 0, operation: res.operation }
  }

  /**
   * Whether any envelope key group's latest epoch still holds a removed member, or reached its
   * `policy.maxOpsPerEpoch`. Top-level counts describe the default group; `groups` covers every group.
   */
  keysNeedsRotation(): ReturnType<KeyGroups['keysNeedsRotation']> { return this.#keyGroups.keysNeedsRotation() }

  /** Update one envelope key group's policy (`minSuite`, padding, author hiding, `rotateOnRemove`, `maxOpsPerEpoch`) and/or distribution. */
  setKeysPolicy(policy: KeysPolicy, options: { readonly group?: string } & OpOptions = {}): Promise<ApplicationOperation> {
    const { distribution, ...rest } = policy
    return this.submit({
      visibility: 'public',
      awaitMaterialized: true,
      ...opFields(options),
      updates: [{
        topic: '$keys',
        input: {
          action: 'setPolicy',
          ...(options.group === undefined ? {} : { group: options.group }),
          policy: rest as unknown as JsonValue,
          ...(distribution === undefined ? {} : { distribution }),
        },
      }],
    })
  }

  /**
   * Quarantine an op (administrators): `$reducers` `{ quarantine: opId }`, authored 1 ms before the
   * op so every replica reaches it first and records the op's outcome as `rejected` /
   * `quarantined` without evaluating it. Meant for an op the local watchdog reports as
   * `status.stuck`; any other op needs its `authorTimestampMs` passed explicitly.
   */
  quarantine(opId: string, options: { readonly opTimestampMs?: bigint } & Omit<OpOptions, 'authorTimestampMs'> = {}): Promise<ApplicationOperation> {
    const stuck = this.#kernel.stuck
    const ts = options.opTimestampMs ?? (stuck?.opId === opId ? stuck.authorTimestampMs : undefined)
    if (ts === undefined) throw new Error('QUARANTINE_TIMESTAMP_REQUIRED')
    return this.submit({
      visibility: 'public',
      awaitMaterialized: false,
      ...opFields({ ...options, authorTimestampMs: ts - 1n }),
      updates: [{ topic: '$reducers', input: { quarantine: opId } }],
    })
  }

  /** Self-service member wrap-key rotation (X25519 `wrapKey` and/or hybrid PQ X-Wing `pqWrapKey`). */
  rotateWrapKey(options: { readonly wrapKey?: string; readonly pqWrapKey?: string } & OpOptions = {}): Promise<ApplicationOperation> {
    const wrapKey = options.wrapKey ?? this.device.wrapKey.publicKey
    const pqWrapKey = options.pqWrapKey ?? this.device.pqWrapKey?.publicKey
    return this.submit({
      visibility: 'public',
      awaitMaterialized: true,
      ...opFields(options),
      updates: [{ topic: '$admission', input: { action: 'rotateWrapKey', wrapKey, ...(pqWrapKey === undefined ? {} : { pqWrapKey }) } }],
    })
  }

  /**
   * Selective per-recipient encryption: encrypts a JSON value or raw bytes to a chosen subset of
   * members (by publicKey resolved from `$admission`, or explicit wrapKey/pqWrapKey), upgrading to
   * hybrid PQ X-Wing for recipients with `pqWrapKey`.
   */
  sealFor(
    recipients: readonly (string | { readonly publicKey: string; readonly wrapKey?: string; readonly pqWrapKey?: string })[],
    payload: JsonValue | Uint8Array,
  ): Promise<SealedRecipientBox> {
    return this.#keyGroups.sealFor(recipients, payload)
  }

  /**
   * Decode a selective-recipient box (`chronolog-sealed/v1` from `sealFor()`) or a key-group box
   * (`chronolog-group-box/v1` from `groups.seal()`), given as an object or serialized JSON.
   */
  unseal<T = JsonValue>(box: SealedRecipientBox | GroupSealedBox | string): Promise<T> {
    return this.#keyGroups.unseal<T>(box)
  }

  /** Key groups (`chronolog/groups`): the one model for every key this log distributes (see key-groups.ts). */
  get groups(): KeyGroups['api'] { return this.#keyGroups.api }

  // ---- social recovery ----

  /** Configure threshold social recovery ("trusted backup contacts"; see social-recovery.ts). */
  setupSocialRecovery(options: { readonly guardians: readonly GuardianMember[]; readonly threshold: number } & OpOptions): Promise<ApplicationOperation> {
    return this.#recovery.setup(options)
  }

  /** Fresh device requests recovery from configured guardians with a short human-readable match code. */
  requestSocialRecovery(options: { readonly requestId?: string; readonly label?: string; readonly verificationCode?: string } & OpOptions = {}): ReturnType<SocialRecovery['request']> {
    return this.#recovery.request(options)
  }

  /** Guardian approves a pending recovery request and re-seals their Shamir share to the recovering device. */
  approveSocialRecovery(requestId: string, options: OpOptions = {}): Promise<ApplicationOperation> {
    return this.#recovery.approve(requestId, options)
  }

  /** On the recovering device once threshold guardians approved: restore every key group's keys. */
  completeSocialRecovery(): Promise<{ readonly restoredEpochs: number; readonly restoredGroups: number }> {
    return this.#recovery.complete()
  }

  // ---- multi-tab store sync ----

  /** Incrementally pull facts written by a sibling tab/PWA into the shared multi-tab BytesStore. */
  async syncFromStore(): Promise<boolean> {
    if (this.#closed || !this.#storeFeed.supported) return false
    return this.#serial(async () => {
      const changed = await syncStoreChanges(this.#storeFeed, this.#store, {
        holds: key => this.#holdsStoreKey(key),
        indexCas: entry => { this.cas.indexPersistedEntry(entry, { verifyHash: false }) },
        ingest: entry => this.#ingestStoreEntry(entry, FACTS_SOURCE_STORE),
      })
      if (changed) {
        await this.#rematerialize()
        this.#facts.emit()
      }
      return changed
    })
  }

  /** True when the fact a store key holds is already in memory (own writes seen in the change feed). */
  #holdsStoreKey(key: string): boolean {
    if (key.startsWith('cas/')) {
      const rest = key.slice('cas/'.length)
      if (rest.startsWith('pub/')) return this.cas.hasSync(rest.slice(4), 'public')
      if (rest.startsWith('priv/')) return this.cas.hasSync(rest.slice(5), 'private')
      return false
    }
    return this.#facts.holdsStoreKey(key.slice(this.#prefix.length + 1))
  }

  /**
   * Load this log's persisted facts on open. The sealed local cache and `fact-heads` are read
   * first; then every public op and envelope whose op the cache folded is held from its key alone
   * (read on demand: export, a late earlier op, a rebuild), so a warm open reads the cache, key
   * material, pending own ops, archived outcomes, receipts and what arrived after the cache,
   * without decoding the old signed history bodies.
   * Envelopes without a head (stores written before `fact-heads`) are read, and the heads are
   * written once so the next open skips them.
   */
  async #hydrate(items: readonly StoredItem[]): Promise<void> {
    const prefix = `${this.#prefix}/`
    const byKey = new Map<string, Uint8Array | undefined>()
    for (const i of items) if (i.value !== undefined) byKey.set(i.key, i.value)
    const read = async (keys: readonly string[]): Promise<BytesStoreEntry[]> => {
      const out: BytesStoreEntry[] = []
      const missing = keys.filter(k => byKey.get(k) === undefined)
      for (const k of keys) { const v = byKey.get(k); if (v !== undefined) out.push({ key: k, value: v }) }
      for (let i = 0; i < missing.length; i += 128) {
        const batch = missing.slice(i, i + 128)
        const values = this.#store.getMany !== undefined ? await this.#store.getMany(batch) : await Promise.all(batch.map(k => this.#store.get(k)))
        batch.forEach((key, j) => { const value = values[j]; if (value !== null && value !== undefined) out.push({ key, value }) })
      }
      return out.sort((a, b) => a.key < b.key ? -1 : a.key > b.key ? 1 : 0)
    }
    const cacheKey = `${prefix}materialized-cache`
    const headsKey = `${prefix}${FACT_HEADS_KEY}`
    const logKeys = items.filter(i => i.key.startsWith(prefix)).map(i => i.key)
    if (!logKeys.includes(cacheKey)) {
      // No sealed local cache (a never-opened device, or a cache-less store): nothing can be held
      // unread, so there is no warm-open probe; read whatever this log has (nothing, when cold).
      perfCount('session.open.cold')
      for (const entry of await read(logKeys)) await this.#ingestStoreEntry(entry)
      return
    }
    perfCount('session.open.warm')
    const packsKey = `${prefix}${FACT_PACKS_KEY}`
    let heads = new Map<string, EnvelopeHead>()
    for (const entry of await read(items.filter(i => i.key === cacheKey || i.key === headsKey || i.key === packsKey).map(i => i.key))) {
      if (entry.key === cacheKey) await this.#ingestStoreEntry(entry)
      else if (entry.key === packsKey) this.#facts.adoptPacks(entry.value, { defer: true })
      else { try { heads = decodeFactHeads(entry.value) } catch { /* rebuilt below */ } }
    }
    const logIds = new Map<string, Uint8Array>([[this.logId, hexToBytes(this.logId)]])
    const covered = new Map<string, { readonly order: KernelOperationOrder; readonly operationId: string }>()
    const authors = new Map<string, Uint8Array>()
    for (const o of this.#snapshots.pendingLocalOutcomes) {
      let author = authors.get(o.author)
      if (author === undefined) {
        if (!/^[0-9a-f]{64}$/u.test(o.author)) continue
        author = hexToBytes(o.author)
        authors.set(o.author, author)
      }
      let logId = logIds.get(o.logId)
      if (logId === undefined) {
        if (!/^[0-9a-f]{64}$/u.test(o.logId)) continue
        logId = hexToBytes(o.logId)
        logIds.set(o.logId, logId)
      }
      covered.set(o.opId, { order: { logId, authorTimestampMs: o.authorTimestampMs, author, visibility: o.visibility }, operationId: o.operationId })
    }
    const eager: string[] = []
    let headless = 0
    for (const { key } of items) {
      if (!key.startsWith(prefix) || key === cacheKey || key === headsKey || key === packsKey) continue
      const rest = key.slice(prefix.length)
      if (rest.startsWith('standard-modules/')) continue
      if (rest.startsWith('public-op/')) {
        const opId = rest.slice('public-op/'.length)
        const held = covered.get(opId)
        if (held !== undefined && held.order.visibility === 'public') { this.#facts.holdStoredPublicOp(opId, held); continue }
      } else if (rest.startsWith('enc-env/')) {
        const digest = rest.slice('enc-env/'.length)
        const head = heads.get(digest)
        const held = head === undefined ? undefined : covered.get(head.opId)
        if (head !== undefined && held !== undefined && held.order.visibility === 'encrypted') { this.#facts.holdStoredEnvelope(digest, head, held); continue }
        if (head === undefined) headless++
      }
      eager.push(key)
    }
    for (const entry of await read(eager)) await this.#ingestStoreEntry(entry)
    // Envelopes read above whose ops the cache folded stay encrypted until a replay needs them.
    this.#facts.deferCovered(covered)
    // A sibling can publish earlier packed facts after this cache was sealed. Checking only the
    // last packed operation would miss them; register exactly the uncovered metadata as inputs.
    this.#facts.unpackUncovered(opId => covered.has(opId))
    if (headless > 0) {
      try { await this.#store.put(headsKey, this.#facts.factHeads(), { durability: 'relaxed' }) } catch { /* rebuilt next time */ }
    }

  }

  /** Index one persisted entry of this log; `source` tags facts a sibling tab wrote (FACTS_SOURCE_STORE). */
  async #ingestStoreEntry(entry: BytesStoreEntry, source?: string): Promise<boolean> {
    const prefix = `${this.#prefix}/`
    if (!entry.key.startsWith(prefix)) return false
    const rest = entry.key.slice(prefix.length)
    if (this.#keyGroups.isKeyEntry(rest)) return this.#keyGroups.hydrate(rest, entry.value)
    if (rest === 'materialized-cache') { await this.#snapshots.hydrateLocalCache(); return false }
    if (rest === PENDING_SNAPSHOT_KEY) { this.#snapshots.restagePendingBundle(entry.value); return false }
    if (rest === PENDING_CONTROL_SNAPSHOT_KEY) { this.#controlSnapshots.restagePendingBundle(entry.value); return false }
    if (this.#admission.hydrate(rest, entry.value)) return this.#admission.pinnedFrontier !== null
    return this.#facts.ingestStoreEntry(rest, entry.value, source)
  }

  // ---- reads ----

  topic(name: string): JsonValue | null {
    return this.#kernel.topic(name)
  }

  revision(view: 'local' | 'final' = 'local'): MaterializedRevision {
    if (view === 'final') {
      return this.#lastFinalRevision ?? toMaterializedRevision(this.#kernel.revision('final'), this.#basis())
    }
    return this.#lastLocalRevision
  }

  async retryMaterialization(): Promise<void> {
    await this.#serial(() => this.#rematerialize())
  }

  // ---- lanes & materialization scheduling ----

  #serial<T>(work: () => Promise<T>): Promise<T> {
    const task = this.#tail.then(() => {
      if (this.#closed) throw new Error('SESSION_CLOSED')
      return work()
    })
    this.#tail = task.catch(() => undefined)
    return task
  }

  #writeLane<T>(work: () => Promise<T>): Promise<T> {
    const task = this.#writeTail.then(() => {
      if (this.#closed) throw new Error('SESSION_CLOSED')
      return work()
    })
    this.#writeTail = task.catch(() => undefined)
    return task
  }

  #scheduleMaterialize(): Promise<void> {
    this.#materializeDirty = true
    if (this.#materializePromise !== null) return this.#materializePromise
    this.#materializePromise = this.#serial(async () => {
      try {
        while (this.#materializeDirty && !this.#closed) {
          this.#materializeDirty = false
          await this.#rematerialize()
        }
      } finally {
        this.#materializePromise = null
        if (this.#materializeDirty && !this.#closed) {
          void this.#scheduleMaterialize().catch(() => undefined)
        }
      }
    })
    return this.#materializePromise
  }

  async #flushPendingMaterialization(): Promise<void> {
    if (this.#closed) return
    if (this.#materializePromise !== null) {
      await this.#materializePromise
    } else if (this.#materializeDirty) {
      await this.#scheduleMaterialize()
    }
  }

  /**
   * Persist the sealed local cache soon: immediately (next task) when none has been written for
   * this replica yet, so a reload right after the first materialization already opens warm;
   * otherwise debounced. Also flushed on close and when the page is hidden.
   */
  #scheduleCachePersist(): void {
    if (this.#closed || this.#cachePersistTimer !== undefined) return
    const delay = this.#snapshots.lastPersistedDigest === '' ? 0 : 1_500
    this.#cachePersistTimer = setTimeout(() => {
      this.#cachePersistTimer = undefined
      void this.#serial(() => this.#persistLocal()).catch(() => undefined)
    }, delay)
    this.#cachePersistTimer.unref?.()
  }

  /** Write the materialized cache now (hosts call this on visibility change / before unload). */
  flushMaterializedCache(): Promise<void> {
    if (this.#closed) return Promise.resolve()
    if (this.#cachePersistTimer !== undefined) { clearTimeout(this.#cachePersistTimer); this.#cachePersistTimer = undefined }
    return this.#serial(() => this.#persistLocal())
  }

  /** Archive position below which folded ops were considered for fact packs (see `#packFolded`). */
  #packedThrough: number | null = null

  /** Persist the sealed local cache, then pack the envelopes it folded. */
  async #persistLocal(): Promise<void> {
    // Packed ops a rewind put back into the suffix are stored individually again first, so the
    // cache persisted next finds every suffix op under its own key on the next open.
    await this.#facts.storeUnpacked()
    await this.#snapshots.persistLocal(this.#lastLocalRevision.digest)
    await this.#packFolded()
  }

  /** False while packed ops are inputs again (`#rematerializeNow`): packing waits. */
  #packedMode = true

  /**
   * Move settled encrypted envelopes into journal packs. On first open, scan archived ids:
   * concurrent overlapping packs need not represent a contiguous prefix or a fixed pack size.
   */
  async #packFolded(): Promise<void> {
    if (this.#closed || !this.#packedMode || !this.genesis.privateLog || this.#blindHostMode) return
    const archived = this.#kernel.archivedCount
    this.#packedThrough ??= 0
    if (this.#packedThrough > archived) this.#packedThrough = archived
    await this.#facts.dropRefolded(opId => this.#kernel.hasFrontierOp(opId))
    if (archived - this.#packedThrough < this.#facts.packOps) return
    const result = await this.#facts.packFolded(this.#kernel.archivedOpIds(this.#packedThrough))
    this.#packedThrough += result.consumed
    if (result.changed) {
      this.#packedThrough = 0
      await this.#rematerialize()
      this.#facts.emit()
    }
  }

  // ---- observers ----

  #emitStatus(): void {
    const snap = this.status
    for (const listener of this.#statusListeners) {
      try { listener(snap) } catch { /* isolate observer */ }
    }
  }

  /**
   * What reads and access decisions rest on now (`MaterializedRevision.basis`). Settling,
   * rejecting or re-judging a snapshot bundle changes it without changing the digest, while
   * membership and keys can change (the control view moves from this replica's own control
   * replay to the main kernel), so it is part of the readable revision.
   */
  #basis(): RevisionBasis {
    const state = this.#snapshots.provisional ? 'provisional' : this.#snapshots.trusted ? 'trusted' : 'replayed'
    const control = this.#controlSnapshots.state ?? 'replayed'
    const prev = this.#lastLocalRevision.basis
    return prev.state === state && prev.control === control ? prev : Object.freeze({ state, control })
  }

  /** Report a basis change that left the digest as it was as a new readable revision (onChange). */
  #emitBasisChange(): void {
    const basis = this.#basis()
    if (basis === this.#lastLocalRevision.basis) return
    this.#lastLocalRevision = Object.freeze({ ...this.#lastLocalRevision, basis })
    this.#emitChange({ kind: 'materialized', revision: this.#lastLocalRevision, revisedOpIds: [] })
  }

  #emitChange(change: ApplicationChange): void {
    for (const listener of this.#changeListeners) {
      try { listener(change) } catch { /* isolate observer */ }
    }
  }

  onStatus(listener: (status: SessionStatus) => void): () => void {
    this.#statusListeners.add(listener)
    try { listener(this.status) } catch { /* isolate observer */ }
    return () => { this.#statusListeners.delete(listener) }
  }

  onChange(listener: (change: ApplicationChange) => void): () => void {
    this.#changeListeners.add(listener)
    return () => { this.#changeListeners.delete(listener) }
  }

  onFacts(listener: (delta: FactsDelta) => void): () => void {
    return this.#facts.onFacts(listener)
  }

  async *changes(options: { readonly signal?: AbortSignal } = {}): AsyncIterable<ApplicationChange> {
    const signal = options.signal === undefined ? this.#lifetime.signal : AbortSignal.any([this.#lifetime.signal, options.signal])
    const queue: ApplicationChange[] = []
    let wake: (() => void) | undefined
    const stop = this.onChange(value => { queue.splice(0, queue.length, value); wake?.() })
    const abort = (): void => { wake?.() }
    signal.addEventListener('abort', abort)
    try {
      while (!signal.aborted) {
        if (queue.length === 0) await new Promise<void>(resolve => { wake = resolve })
        while (queue.length > 0 && !signal.aborted) yield queue.shift()!
      }
    } finally {
      stop()
      signal.removeEventListener('abort', abort)
    }
  }

  setConnectedPeers(count: number): void {
    this.#connectedPeers = count
    this.#connectionRevision++
    this.#emitStatus()
  }

  /** Kernel whose `$*` state drives control decisions (own control kernel while a snapshot is provisional). */
  #controlView(): TopicKernel {
    return this.#kernels.controlView(this.#snapshots.provisional || this.#controlSnapshots.provisional)
  }

  // ---- snapshots ----

  /** True while the local state rests on an unverified snapshot frontier (first paint only). */
  get snapshotProvisional(): boolean { return this.#snapshots.provisional }

  /** True while the local state rests on a bundle trusted without replay (`snapshotTrust: 'administrators'`). */
  get snapshotTrusted(): boolean { return this.#snapshots.trusted }

  /** The latest `snapshot_rejected` reports (also in `status.snapshotRejections`). */
  get snapshotRejections(): readonly SnapshotRejection[] { return this.#snapshots.rejections }

  /**
   * Audit a bundle trusted without replay (`snapshotTrust: 'administrators'`): replay the ops it
   * covers on a separate kernel (reads keep being served) and compare. A forged bundle is
   * discarded and reported like a failed verification, and live views re-derive.
   */
  async auditSnapshot(): Promise<'confirmed' | 'rejected' | 'incomplete' | 'none'> {
    await this.#flushPendingMaterialization()
    // A trusted frontier settles in the background too; a running settlement decides the outcome.
    const rejectedBefore = this.#snapshots.rejected, trustedBefore = this.#snapshots.trusted
    try { await this.#settling } catch { /* the background settlement failed: audit here */ }
    if (this.#snapshots.rejected > rejectedBefore) return 'rejected'
    if (trustedBefore && !this.#snapshots.trusted && !this.#snapshots.provisional) return 'confirmed'
    if (this.#controlSnapshots.trusted) return this.#auditControlSnapshot()
    if (!this.#snapshots.trusted) return 'none'
    const job = this.#snapshots.auditJob(this.#facts.allKernelInputs(this.#blindHostMode))
    if (job === null) return 'incomplete'
    const verifier = await this.#snapshots.replayProvisional(job)
    if (verifier === null) return 'incomplete'
    const before = this.#snapshots.rejected
    await this.#serial(async () => {
      if (this.#snapshots.commitSettlement(job, verifier)) {
        // Audit replay runs outside the mutation lane. The previous frontier may have refolded
        // its lazy pack reads meanwhile; the new kernel's full suffix needs those inputs again.
        this.#facts.unpackAll()
        await this.#rematerialize()
      }
    })
    if (this.#snapshots.rejected > before) return 'rejected'
    return this.#snapshots.trusted ? 'incomplete' : 'confirmed'
  }

  /** Snapshots this replica adopted provisionally and then rejected because replay disagreed. */
  get rejectedSnapshots(): number { return this.#snapshots.rejected }

  /** Number of times this session skipped full replay by restoring its local cache or a snapshot bundle. */
  get materializedCacheHits(): number { return this.#snapshots.cacheHits }

  /**
   * Give up on a provisional snapshot that cannot be confirmed yet (call after reconciliation with
   * peers completed): drop the frontier and replay every op this replica holds.
   */
  async settleProvisionalSnapshot(): Promise<boolean> {
    try { await this.#settling } catch { /* the background settlement failed: settle here */ }
    try { await this.#settlingControl } catch { /* the background settlement failed: settle here */ }
    return this.#serial(async () => {
      if (this.#controlSnapshots.provisional) {
        // The control bundle could not be verified yet: drop its state and replay what is held.
        this.#kernels.replace(this.#kernels.newKernel())
        await this.#rematerialize()
        return true
      }
      if (!this.#snapshots.provisional) return false
      await this.#rematerialize()
      if (!this.#snapshots.provisional) return false
      this.#kernels.replace(this.#kernels.newKernel())
      await this.#rematerialize()
      return true
    })
  }

  /**
   * Export a snapshot bundle (v6, see snapshot-codec.ts) signed by this device: the state at the
   * latest verified admission checkpoint (with the evidence embedded) when there is one, otherwise
   * the current frontier, plus the CAS nodes reachable from it (standard modules excluded). On
   * private logs the body is AEAD-encrypted under the current default epoch key; the header (roots,
   * coverage, evidence) stays readable to blind hosts.
   */
  /**
   * What a bundle of the current state would add to one this session exported earlier (C2): the
   * changed CAS pages and bytes since `sinceStateRoot` (a Merkle diff that skips shared subtrees),
   * and the frontier's own encoded size. Lets a checkpoint writer price an upload by what changed.
   */
  async snapshotDelta(sinceStateRoot: string | null = null): Promise<SnapshotDelta | null> {
    await this.#flushPendingMaterialization()
    return this.#serial(() => this.#snapshots.delta(sinceStateRoot))
  }

  async exportMaterializedSnapshot(options: { readonly includeReachableCas?: boolean; readonly minOps?: number } = {}): Promise<Uint8Array | null> {
    await this.#flushPendingMaterialization()
    return this.#serial(() => this.#snapshots.export(options))
  }

  /**
   * True when this replica has no materialized history yet (no ops and no snapshot frontier) and
   * would benefit from adopting a peer's snapshot instead of replaying everything.
   */
  wantsSnapshotBootstrap(): boolean {
    if (!this.#snapshotBootstrap || this.#closed || this.#blindHostMode) return false
    if ((this.#kernel.frontierOrderLength > 0 && !this.#controlSnapshots.mainIsControlOnly) || this.#facts.localPendingCount > 0) return false
    return this.genesis.privateLog ? this.#facts.envelopeCount === 0 : this.#facts.publicOpCount === 0
  }

  /**
   * Stage and apply a snapshot bundle; true when it was adopted. False when it does not open
   * (malformed, other log, key missing), is not ahead of the local state, was disproved before, or
   * the log's `snapshotTrust` is `none`.
   */
  // ---- control snapshots (control-snapshot.ts) ----

  /** How the control state rests on an adopted control bundle, or null (`status.controlSnapshot`). */
  get controlSnapshot(): ControlSnapshotState | null { return this.#controlSnapshots.state }

  /**
   * Export this replica's public control state as a control bundle sealed by this device (private
   * full replicas): no replay, the control kernel already holds it. Null when there is nothing
   * verified to share (a provisional control bundle in use, missing dependencies, history
   * admission that excludes public ops) or fewer than `minOps` control ops.
   */
  async exportControlSnapshot(options: { readonly includeReachableCas?: boolean; readonly minOps?: number } = {}): Promise<Uint8Array | null> {
    await this.#flushPendingMaterialization()
    return this.#serial(() => this.#controlSnapshots.export({
      ...options,
      excludesPublicOps: this.#admission.pinnedFrontier !== null || this.#admission.decision.excludedOpIds.size > 0,
    }))
  }

  /**
   * True when this replica holds no history yet (no op, no snapshot) on a private log, so a
   * control bundle would spare it the control log's replay. Import it before merging ops.
   */
  wantsControlSnapshot(): boolean {
    if (!this.#snapshotBootstrap || this.#closed || this.#blindHostMode || !this.genesis.privateLog || this.#kernels.control === null) return false
    if (this.#kernel.frontierOrderLength > 0 || this.#kernel.materializedOutcomes.length > 0) return false
    return this.#facts.publicOpCount === 0 && this.#facts.envelopeCount === 0 && this.#facts.localPendingCount === 0
  }

  /**
   * Adopt a control bundle (another member's `exportControlSnapshot`) on a replica that holds no
   * history yet; true when adopted. Trust follows `$admission.snapshotTrust` as this replica
   * verified it itself (control-snapshot.ts): trusted for an administrator's bundle under
   * `administrators`, provisional otherwise (reads only, verified by a background replay), never
   * under `none`. Then merge the ops: only those newer than the bundle fold.
   */
  importControlSnapshot(bytes: Uint8Array): Promise<boolean> {
    return this.#serial(async () => {
      if (!this.wantsControlSnapshot()) return false
      if (!await this.#controlSnapshots.adopt(bytes)) return false
      await this.#rematerialize()
      return true
    })
  }

  /** Verify a provisional control bundle in the background once every covered public op is held. */
  #maybeSettleControl(): void {
    if (this.#settlingControl !== null || this.#closed || !this.#controlSnapshots.provisional) return
    const job = this.#controlSnapshots.settlement(this.#facts.kernelInputs(true))
    if (job === null) return
    const settling = (async () => {
      const verifier = await this.#controlSnapshots.replay(job)
      if (verifier === null) return
      try {
        await this.#serial(async () => {
          if (this.#controlSnapshots.commit(job, verifier)) await this.#rematerialize()
        })
      } catch (error) {
        if (!verifier.disposed && verifier !== this.#kernels.control) verifier.dispose()
        throw error
      }
    })()
    this.#settlingControl = settling
    void settling.catch(() => undefined).finally(() => {
      if (this.#settlingControl === settling) this.#settlingControl = null
      // Ops that arrived during the replay may complete a later settlement.
      if (!this.#closed && this.#controlSnapshots.provisional) this.#maybeSettleControl()
    })
  }

  async #auditControlSnapshot(): Promise<'confirmed' | 'rejected' | 'incomplete'> {
    const job = this.#controlSnapshots.auditJob(this.#facts.kernelInputs(true))
    if (job === null) return 'incomplete'
    const verifier = await this.#controlSnapshots.replay(job)
    if (verifier === null) return 'incomplete'
    const before = this.#snapshots.rejected
    await this.#serial(async () => {
      if (this.#controlSnapshots.commit(job, verifier)) await this.#rematerialize()
    })
    if (this.#snapshots.rejected > before) return 'rejected'
    return this.#controlSnapshots.trusted ? 'incomplete' : 'confirmed'
  }

  importMaterializedSnapshot(bytes: Uint8Array): Promise<boolean> {
    return this.#serial(async () => {
      if (!await this.#snapshots.stage(bytes)) return false
      const hits = this.#snapshots.cacheHits
      await this.#rematerialize()
      return this.#snapshots.cacheHits > hits
    })
  }

  // ---- materialization ----

  /**
   * Audit a provisional or administrator-trusted frontier once every covered signed op is held:
   * the replay runs on its own kernel off the serial lane (reads and merges keep being served
   * from the adopted state), then the verified kernel is swapped in and the suffix folded on it.
   */
  #maybeSettleSnapshot(): void {
    if (this.#settling !== null || this.#closed || (!this.#snapshots.provisional && !this.#snapshots.trusted)) return
    // A local folded cache may have packed the covered prefix. Audit needs those signed inputs
    // too; enumerating their lazy loaders does not decrypt bodies until the verifier reads them.
    const job = this.#snapshots.settlement(this.#facts.allKernelInputs(this.#blindHostMode))
    if (job === null) return
    const settling = (async () => {
      const verifier = await this.#snapshots.replayProvisional(job)
      if (verifier === null) return
      try {
        await this.#serial(async () => {
          if (this.#snapshots.commitSettlement(job, verifier)) {
            this.#facts.unpackAll()
            await this.#rematerialize()
          }
        })
      } catch (error) {
        if (!verifier.disposed && verifier !== this.#kernel) verifier.dispose()
        throw error
      }
    })()
    this.#settling = settling
    void settling.catch(() => undefined).finally(() => { if (this.#settling === settling) this.#settling = null })
  }

  async #rematerialize(): Promise<void> {
    return perfTimeAsync('session.rematerialize', async () => {
      try { await this.#rematerializeNow() } finally { await this.#retainInputs() }
    })
  }

  async #retainInputs(): Promise<void> {
    if (!this.cas.retention.supported) return
    const added = new Set<string>()
    for (const kernel of this.#kernels.all()) for (const root of kernel.inputRoots()) if (!this.#retainedInputs.has(root)) added.add(root)
    if (added.size === 0) return
    await retainDeclaredInputs(this.cas, this.logId, added)
    for (const root of added) this.#retainedInputs.add(root)
  }

  async #rematerializeNow(): Promise<void> {
    const prevRevision = this.#lastLocalRevision
    const prevFinalDigest = this.#lastFinalRevision?.digest ?? null
    const prevKernel = this.#kernel
    const prevOutcomeList = this.#kernel.materializedOutcomes
    const prevRestores = this.#kernel.cacheRestores

    try {
      await this.#controlSnapshots.restorePending()
      const { control, all: heldInputs, rewrapped } = await this.#kernels.admitHistory({
        logId: this.logId,
        facts: this.#facts,
        keyGroups: this.#keyGroups,
        admission: this.#admission,
        roster: this.#roster,
        pullMissing: () => this.#casApi.pullMissingFromMirrors(this.missingCasDependencies()),
        hasMirrors: this.#casApi.hasMirrors,
        holdControl: this.#controlSnapshots.provisional,
        onControlReset: () => this.#controlSnapshots.controlReset(),
      })
      const decision = this.#admission.decision
      // Packed ops (fact packs) are not inputs while the main kernel has folded them all and every
      // op is eligible: the kernel is told they are held (`folded`) and asks for the few a rewind
      // replays. Otherwise (a history policy, a provisional snapshot to settle, a cache older than
      // the packs) every op is an input again.
      let allByOpId = heldInputs
      let eligibleLocal = [...allByOpId].filter(([opId]) => !decision.excludedOpIds.has(opId)).map(([, input]) => input)
      const lastPacked = this.#facts.lastPackedOpId
      let packedFolded = lastPacked === null
      // Every op is an input again (packed ones unpacked): a kernel that replays them all.
      const everyOp = (): void => {
        if (packedFolded && lastPacked !== null) this.#facts.unpackAll()
        packedFolded = false
        allByOpId = this.#facts.kernelInputs(this.#blindHostMode)
        eligibleLocal = [...allByOpId].filter(([opId]) => !decision.excludedOpIds.has(opId)).map(([, input]) => input)
      }

      if (await this.#kernels.ensureSqlite(control.topic('$reducers'), control.topic('$mounts')) && this.#kernels.sqliteDriver !== undefined) {
        this.#kernels.replace(this.#kernels.newKernel())
      }
      // Snapshot bundles (host-cached, peer-supplied, checkpoint) and the sealed local cache.
      await this.#snapshots.beforeMaterialize(allByOpId, eligibleLocal)
      // Packed ops (fact packs) are not inputs while the main kernel has folded every one of them
      // or holds it again unpacked (a rewind replayed it), and every op is eligible: the kernel
      // is told they are held (`folded`) and asks for those a rewind replays. Otherwise (a history
      // policy, a provisional snapshot to settle, a cache older than the packs) every op is an
      // input again.
      if (lastPacked !== null) {
        packedFolded = decision.excludedOpIds.size === 0 && decision.closedThroughMs === null && !this.#snapshots.provisional &&
          (this.#kernel.hasFrontierOp(lastPacked) || this.#facts.isUnpackedOp(lastPacked))
        if (!packedFolded) { packedFolded = true; everyOp() }
      }
      this.#packedMode = packedFolded
      const folded = lastPacked === null || !packedFolded ? undefined : { folded: (opId: string) => this.#facts.packedInput(opId) }

      let localResult: Awaited<ReturnType<TopicKernel['materialize']>>
      try {
        localResult = await this.#kernel.materialize(eligibleLocal, folded)
      } catch (error) {
        if (!(error instanceof Error) || error.message !== 'KERNEL_FRONTIER_REWIND') throw error
        // An op sorts before state folded into a snapshot frontier: drop the frontier and replay
        // every op this replica holds (deterministic order wins over bootstrap speed).
        this.#kernels.replace(this.#kernels.newKernel())
        everyOp()
        localResult = await this.#kernel.materialize(eligibleLocal)
      }
      const foldedNow = this.#kernel.frontierOrderLength > 0 ? folded : undefined
      if (localResult.pendingDependencies.length > 0 && this.#casApi.hasMirrors) {
        if (await this.#casApi.pullMissingFromMirrors(this.missingCasDependencies()) > 0) localResult = await this.#kernel.materialize(eligibleLocal, foldedNow)
      }
      if (await this.#kernels.needsRebuild(this.#kernel.topic('$reducers'))) {
        const nextKernel = this.#kernels.newKernel()
        everyOp()
        localResult = await nextKernel.materialize(eligibleLocal)
        this.#kernels.replace(nextKernel)
      }
      // While a snapshot is provisional, roles come from this replica's own control replay.
      await this.#roster.refresh(this.#controlView())
      // Keys of private groups live in encrypted registry topics, so they open only after the main
      // fold; envelopes they unlock decrypt in the next pass, which must therefore run.
      const unlockedPrivate = await this.#keyGroups.unsealAvailable(this.#kernel)
      this.#lastLocalRevision = toMaterializedRevision(localResult.revision, this.#basis())

      // Debounce local cache persistence (off the critical write path; flushed on close).
      if (
        localResult.pendingDependencies.length === 0 &&
        (eligibleLocal.length > 0 || this.#kernel.frontierOrderLength > 0) &&
        localResult.revision.digest !== this.#snapshots.lastPersistedDigest
      ) {
        this.#scheduleCachePersist()
      }

      const finalKernel = await this.#kernels.materializeFinal(allByOpId.values(), decision)
      this.#lastFinalRevision = finalKernel === null ? null : toMaterializedRevision(finalKernel.revision('final'), this.#basis())
      if (this.#cachedSignalPolicy !== null && this.#cachedSignalPolicy.stateRoot !== this.#lastLocalRevision.stateRoot) {
        this.#cachedSignalPolicy = null
      }
      this.#materializationError = null
      const revised = revisedOutcomes(localResult, allByOpId, prevOutcomeList, this.#kernel === prevKernel && this.#kernel.cacheRestores === prevRestores)
      // Event coverage is part of what readers see: a frontier whose history replays to the same
      // state (same digest, eventsFrom -> 0) is news for every view over events (tendriller#166).
      if (!sameReadableRevision(this.#lastLocalRevision, prevRevision)) {
        this.#emitChange({ kind: localResult.pendingDependencies.length > 0 ? 'dependency' : 'materialized', revision: this.#lastLocalRevision, ...revised })
      }
      if (this.#lastFinalRevision !== null && this.#lastFinalRevision.digest !== prevFinalDigest) {
        this.#emitChange({ kind: 'finalized', revision: this.#lastFinalRevision, revisedOpIds: [] })
      }
      // A bundle trusted without replay stays trusted only while its sealer is still an
      // administrator (and the policy still trusts administrators): a removed sealer's state is
      // verified by replay again (app bundle: provisional; control bundle: replayed from held ops).
      if (await this.#snapshots.recheckTrusted()) this.#emitStatus()
      if (await this.#controlSnapshots.recheckTrusted()) {
        this.#kernels.resetControl()
        this.#kernels.replace(this.#kernels.newKernel())
        this.#controlSnapshots.controlReset()
        void this.#scheduleMaterialize().catch(() => undefined)
      }
      // A trust change after the pass (a sealer no longer an administrator) is a new basis too.
      this.#emitBasisChange()
      this.#emitStatus()
      if (rewrapped) this.#facts.emit()
      if (unlockedPrivate && this.#facts.undecryptedCount > 0) void this.#scheduleMaterialize().catch(() => undefined)
      this.#maybeSettleSnapshot()
      this.#maybeSettleControl()
    } catch (error) {
      this.#materializationError = error instanceof Error ? error.message : String(error)
      this.#emitStatus()
      throw error
    }
  }

  async #resolveSignalPolicy(author: string): Promise<{ readonly rules: readonly AuthorSignalRule[] }> {
    const stateRoot = this.#lastLocalRevision.stateRoot
    if (this.#cachedSignalPolicy === null || this.#cachedSignalPolicy.stateRoot !== stateRoot) {
      this.#cachedSignalPolicy = { stateRoot, byAuthor: new Map() }
    }
    const cache = this.#cachedSignalPolicy.byAuthor
    const now = Date.now()
    const hit = cache.get(author)
    if (hit !== undefined && now - hit.atMs < SIGNAL_POLICY_CACHE_MS) return hit
    const policy = await this.#kernel.signalPolicy(author, now)
    if (cache.size >= SIGNAL_POLICY_CACHE_AUTHORS) cache.clear()
    const entry = { atMs: now, rules: policy.rules }
    cache.set(author, entry)
    return entry
  }

  // ---- authoring ----

  /** Author locally and durably before network delivery (fast local-append lane; materializes in background unless awaitMaterialized is true). */
  async submit(input: ApplicationSubmission): Promise<ApplicationOperation> {
    const op = await this.#writeLane(async () => {
      check(!this.#blindHostMode, 'SESSION_BLIND_HOST_CANNOT_AUTHOR')
      const authored = await this.#author.author(input)
      if (authored.created) {
        this.#facts.emit()
        void this.#scheduleMaterialize().catch(() => undefined)
      }
      return new ApplicationOperation(authored.opId, authored.operationId, this, this.#facts.lookup(authored.opId) !== null)
    })
    if (input.awaitMaterialized === true) await this.#flushPendingMaterialization()
    return op
  }

  /**
   * Ephemerally dry-run an operation against the current materialized state without signing,
   * persisting, emitting facts, or mutating kernel/CAS state.
   */
  async simulate(input: ApplicationSubmission): Promise<SimulationResult> {
    await this.#flushPendingMaterialization()
    const res = await this.#kernel.simulate(await this.#author.simulationInput(input))
    return {
      ok: res.ok,
      outcome: res.outcome,
      rejectionCode: res.rejectionCode,
      ...(res.rejectionDetail === undefined ? {} : { rejectionDetail: res.rejectionDetail }),
      events: res.events.map(toApplicationEvent),
      changedTopics: res.changedTopics,
      stateRoot: res.stateRoot,
    }
  }

  /** Execute a named command (via local ApplicationDefinition if present, else direct topic dispatch). */
  async command(name: string, input: unknown = {}, options: CommandOptions = {}): Promise<ApplicationOperation> {
    if (this.definition !== undefined && Object.hasOwn(this.definition.commands, name)) {
      return this.submit({ ...options, updates: this.definition.commands[name]!.prepare(input as never) })
    }
    const route = await routeNamed(this.#kernel, name, input, 'action', () => this.#describeForValidation())
    if (route === null) throw new Error(`APPLICATION_COMMAND_UNKNOWN:${name}`)
    return this.submit({ ...options, updates: [{ topic: route.topic, input: route.body }] })
  }

  /** Execute a named query (via local ApplicationDefinition if present, else reducer query()). */
  async query(name: string, input: unknown = null, _options?: { readonly signal?: AbortSignal }): Promise<{
    readonly applicationId: string
    readonly revision: MaterializedRevision
    readonly value: unknown
  }> {
    await this.#flushPendingMaterialization()
    if (this.definition !== undefined && Object.hasOwn(this.definition.queries, name)) {
      const view = await this.readView()
      try {
        const value = await this.definition.queries[name]!.read(view as never, input as never)
        return { applicationId: this.applicationId, revision: view.revision, value }
      } finally {
        view.release()
      }
    }
    const route = await routeNamed(this.#kernel, name, input, 'query', () => this.#describeForValidation())
    if (route === null) throw new Error(`APPLICATION_QUERY_UNKNOWN:${name}`)
    const value = await this.#kernel.query(route.topic, route.body)
    return { applicationId: this.applicationId, revision: this.#lastLocalRevision, value }
  }

  /**
   * Command/query name validation only needs the reducer surface, which changes with `$reducers`,
   * not with every application write; cache it per `$reducers` content hash.
   */
  async #describeForValidation(): Promise<ApplicationDescription | null> {
    const key = this.#kernel.topicHash('$reducers') ?? ''
    if (this.#validationDescription !== null && this.#validationDescription.key === key) return this.#validationDescription.value
    const value = await this.describe().catch(() => null)
    this.#validationDescription = { key, value }
    return value
  }

  /** Describe available commands and queries (from local definition or in-chain reducer describe() exports). */
  async describe(): Promise<ApplicationDescription> {
    await this.#flushPendingMaterialization()
    if (this.definition !== undefined) return describeApplication(this.definition)
    const stateRoot = this.#lastLocalRevision.stateRoot
    if (this.#cachedDescription !== null && this.#cachedDescription.stateRoot === stateRoot) {
      return structuredClone(this.#cachedDescription.value)
    }
    const description = await describeReducers(this.#kernel, this.logId)
    this.#cachedDescription = { stateRoot, value: structuredClone(description) }
    return description
  }

  opOutcome(opId: string): Promise<'accepted' | 'rejected' | null> {
    const view = allExecutionView(this.#kernel.executionState)
    return hydrateExecutionRead(this.cas, () => executionReceipt(this.cas, view, opId)?.outcome ?? null)
  }

  topicLastOpId(topic: string): Promise<string | null> {
    const view = allExecutionView(this.#kernel.executionState)
    return hydrateExecutionRead(this.cas, () => executionTopicHead(this.cas, view, topic))
  }

  /**
   * Last accepted op of `author` (default: this identity) as an op authored now would observe it in
   * an `author_last_op` assumption: `publicOnly` for a public op on a private log, else the view of
   * an encrypted op of key group `group` (default 'default').
   */
  authorLastOpId(author?: string, options: { readonly publicOnly?: boolean; readonly group?: string } = {}): Promise<string | null> {
    const partition = options.publicOnly === true || !this.genesis.privateLog ? 'public' : options.group ?? DEFAULT_KEY_GROUP
    const view = executionView(this.#kernel.executionState, partition, this.genesis.privateLog)
    return hydrateExecutionRead(this.cas, () => executionAuthorHead(this.cas, view, author ?? this.identity.publicKey)?.opId ?? null)
  }

  /**
   * Plain-language admission lifecycle status for UI badges (Pending -> Confirmed -> Needs attention):
   * - 'equivocated': witness/notary equivocation detected (see admission.equivocations())
   * - 'finalized': op is included in a verified $admission checkpoint or pinned frontier
   * - 'excluded': closed-time frontier passed op's timestamp without including it
   * - 'synced': op has retention evidence from at least one peer/host
   * - 'local': authored/stored locally, awaiting sync or admission checkpoint
   */
  admissionStatus(opId: string): 'equivocated' | 'finalized' | 'excluded' | 'synced' | 'local' {
    return this.#admission.opStatus(opId)
  }

  /**
   * Time-travel query: run any topic query against a historical opId or timestamp
   * without mutating live session state.
   */
  async queryAsOf(
    topic: string,
    input: JsonValue = null,
    target: { readonly opId: string } | { readonly atTimestampMs: bigint },
  ): Promise<{
    readonly applicationId: string
    readonly revision: MaterializedRevision
    readonly targetOpId: string | null
    readonly value: JsonValue
  }> {
    await this.#flushPendingMaterialization()
    let res: Awaited<ReturnType<TopicKernel['queryAt']>>
    try {
      res = await this.#kernel.queryAt(topic, input, target)
    } catch (error) {
      if (!(error instanceof Error) || error.message !== 'TIME_TRAVEL_BEFORE_FRONTIER') throw error
      // The target is in folded history: replay every held op on a temporary unfolded kernel.
      const excluded = this.#admission.decision.excludedOpIds
      const held = this.#facts.allKernelInputs(this.#blindHostMode)
      // A checkpoint-only replica may hold complete current state without the earlier signed
      // facts. It cannot reconstruct a historical view from a partial prefix.
      if (this.#kernel.exportMaterializedCache({ suffix: false }).frontierOpIds.some(opId => !held.has(opId) || excluded.has(opId))) throw error
      const inputs = [...held].filter(([opId]) => !excluded.has(opId)).map(([, op]) => op)
      const temp = this.#kernels.newKernel()
      try {
        await temp.materialize(inputs)
        res = await temp.queryAt(topic, input, target)
      } finally {
        temp.dispose()
      }
    }
    return {
      applicationId: this.applicationId,
      revision: toMaterializedRevision(res.revision, this.#basis()),
      targetOpId: res.targetOpId,
      value: res.value,
    }
  }

  /**
   * Open a zero-copy O(1) SQLite branch over the current dbRoot of a chronolog/sql topic.
   * Run speculative queries/mutations, compute exact row-level diffs, and optionally export a guarded proposal.
   */
  async forkSql(topic: string): Promise<SqlBranch> {
    await this.#flushPendingMaterialization()
    const driver = await this.#kernels.loadSqlite()
    const kernel = this.#kernel
    const releaseKernel = this.#kernels.retain(kernel)
    let releaseGraph: (() => void) | undefined
    try {
      const held = await kernel.pinState(() => kernel.topic(topic) as { readonly dbRoot?: unknown } | null)
      releaseGraph = held.release
      const baseRoot = held.value !== null && typeof held.value.dbRoot === 'string' ? held.value.dbRoot : null
      const branch = openSqlBranch({ topic, baseRoot, cas: this.cas,
        partition: !this.genesis.privateLog || isControlTopic(topic) ? 'public' : 'private', driver, actor: this.identity.publicKey })
      return { ...branch, close: () => { try { branch.close() } finally { held.release(); releaseKernel() } } }
    } catch (error) { releaseGraph?.(); releaseKernel(); throw error }
  }

  #finalityGuard(view: 'local' | 'final'): void {
    if (view === 'final' && !this.#admission.hasActivePolicy()) {
      throw Object.assign(new Error('FINALITY_UNSUPPORTED'), { code: 'FINALITY_UNSUPPORTED' })
    }
  }

  /** Capture a coherent read snapshot for reactive views, queries, and event pagination. */
  /**
   * A read view pinned to a committed revision. By default it first waits for any pending or
   * in-flight materialization (`settled: true`); `settled: false` captures the last committed
   * revision at once (e.g. a restored cache or adopted snapshot while the first pass still runs),
   * for rendering before the replica settles. Either way the view is internally consistent: the
   * kernel commits a pass atomically, and `onChange` reports the revision that follows.
   */
  async readView(options: { readonly view?: 'local' | 'final'; readonly settled?: boolean } = {}): Promise<ApplicationReadView> {
    if (options.settled !== false) await this.#flushPendingMaterialization()
    const viewKind = options.view ?? 'local'
    this.#finalityGuard(viewKind)
    const kernel = viewKind === 'final' ? this.#kernels.final : this.#kernel
    // The view pins its kernel: a swap while the view is held (snapshot settlement, SQLite upgrade)
    // must not dispose the kernel its queries run on.
    if (kernel === null) return createReadView(this.applicationId, null, this.revision(viewKind))
    const releaseKernel = this.#kernels.retain(kernel)
    let releaseGraph: (() => void) | undefined
    try {
      const held = await kernel.pinState(() => createReadView(this.applicationId, kernel,
        toMaterializedRevision(kernel.revision(viewKind), this.#basis()), () => { releaseGraph?.(); releaseKernel() }))
      releaseGraph = held.release
      return held.value
    } catch (error) { releaseKernel(); throw error }
  }

  readEvents(options: ApplicationEventOptions & { readonly view?: 'local' | 'final' } = {}): ApplicationEventBatch {
    const viewKind = options.view ?? 'local'
    this.#finalityGuard(viewKind)
    const kernel = viewKind === 'final' ? this.#kernels.final : this.#kernel
    const revision = kernel === null ? this.revision(viewKind) : toMaterializedRevision(kernel.revision(viewKind), this.#basis())
    return sliceEvents(kernelEvents(kernel), revision, options)
  }

  // ---- high-level control helpers ----

  /** Verified identity and origin of this log, available without disclosing private state. */
  branchInfo(): BranchInfo { return inspectBranch(this.genesis) }

  /** Exact held history, including the original inputs of an adopted derivation checkpoint. */
  async #sourceHistory(): Promise<readonly ReplayHistoryEntry[]> {
    const history = new Map<string, ReplayHistoryEntry>()
    const base = this.#snapshots.replayBase
    if (base !== null) {
      const node = await this.cas.get(parseCasRef(base.drvRef), this.genesis.privateLog ? 'private' : 'any')
      check(node !== null, 'BRANCH_HISTORY_UNAVAILABLE')
      const drv = decodeDerivationNode(node.bytes)
      check(drv.profile === 'chronolog-replay-v1' && typeof drv.inputs.history === 'string', 'BRANCH_HISTORY_INVALID')
      for (const input of await readReplayHistory(this.cas, drv.inputs.history)) history.set(bytesToHex(input.opId), input)
    }
    for (const id of this.#facts.allKernelInputs(false).keys()) {
      const signed = await this.#facts.signedOperation(id)
      check(signed !== null, `BRANCH_OPERATION_UNAVAILABLE:${id}`)
      const verified = await verifySignedOperation(signed)
      history.set(id, { ...verified, signed, ...(verified.core.encryptionContext ?? {}) })
    }
    return [...history.values()].sort((a, b) => compareOperationOrder({ ...a.core, opId: a.opId }, { ...b.core, opId: b.opId }))
  }

  /** Derive a checkpoint from exact signed history using the same computation format as builds. */
  async checkpoint(): Promise<ReplayCheckpoint> {
    await this.#flushPendingMaterialization()
    return this.#serial(async () => {
      check(!this.#blindHostMode && this.isReader(this.identity.publicKey), 'CHECKPOINT_READER_REQUIRED')
      check(!this.#snapshots.provisional && !this.#controlSnapshots.provisional && this.#kernel.pendingDependencies.length === 0 && this.#facts.undecryptedCount === 0, 'CHECKPOINT_SOURCE_INCOMPLETE')
      const current = this.#kernel.snapshot()
      const checkpoint = await this.#replayCheckpoint({
        scope: 'state', inputs: [...this.#facts.allKernelInputs(false).values()], materialized: this.#kernel,
        ...(this.#snapshots.checkpointBase === null ? {} : { base: this.#snapshots.checkpointBase }),
      })
      check(checkpoint.snapshot.stateRoot === current.stateRoot && checkpoint.snapshot.historyDigest === current.historyDigest, 'CHECKPOINT_SOURCE_REPLAY_MISMATCH')
      return checkpoint
    })
  }

  /** Derive source state, apply the origin rewrite, and create a separately governed child. */
  async fork(options: ForkOptions = {}): Promise<CreatedLogBranch> {
    await this.#flushPendingMaterialization()
    return this.#serial(async () => {
      check(!this.#blindHostMode && this.isReader(this.identity.publicKey), 'BRANCH_READER_REQUIRED')
      check(!this.#snapshots.provisional && !this.#controlSnapshots.provisional && this.#kernel.pendingDependencies.length === 0 && this.#facts.undecryptedCount === 0, 'BRANCH_SOURCE_INCOMPLETE')
      const snapshot = this.#kernel.snapshot()
      check(options.expectedStateRoot === undefined || snapshot.stateRoot === options.expectedStateRoot, 'BRANCH_SOURCE_CHANGED')
      const mode = options.mode ?? 'closed'
      const checkpoint = await this.#replayCheckpoint({
        scope: 'state', inputs: [...this.#facts.allKernelInputs(false).values()], materialized: this.#kernel,
        ...(this.#snapshots.checkpointBase === null ? {} : { base: this.#snapshots.checkpointBase }),
      })
      check(checkpoint.snapshot.stateRoot === snapshot.stateRoot && checkpoint.snapshot.historyDigest === snapshot.historyDigest, 'BRANCH_SOURCE_REPLAY_MISMATCH')
      const sourceCheckpoint: BranchCheckpoint = { historyRef: checkpoint.historyRef, derivation: { ...checkpoint.derivation } }
      const sourceConfig = assertValidReducersConfig(snapshot.topics.$reducers)
      const creator = {
        publicKey: this.identity.publicKey, wrapKey: this.device.wrapKey.publicKey,
        ...(this.device.pqWrapKey === undefined ? {} : { pqWrapKey: this.device.pqWrapKey.publicKey }),
        reader: true, writer: true, administrator: true, publisher: true,
      }
      const fresh = options.origin === undefined ? await createLogGenesis({ creator, privateLog: this.genesis.privateLog, enableBranches: true }) : null
      const origin = fresh?.genesis ?? (options.origin instanceof Uint8Array ? decodeLogGenesis(options.origin) : options.origin!)
      check(mode !== 'open' || origin.privateLog === this.genesis.privateLog, 'BRANCH_FOLLOW_PARTITION_MISMATCH')
      const publication = await this.cas.beginPublication((options.resourceRoots ?? []).map(parseCasRef))
      try {
        if (fresh !== null) await publication.cas.putManyVerified(fresh.casNodes)
        if (options.casNodes !== undefined) await publication.cas.putManyVerified(options.casNodes)
        const originConfig = assertValidReducersConfig(origin.initialTopics.$reducers)
        const selected = options.topics ?? Object.keys(sourceConfig.topics).filter(topic => !isControlTopic(topic) && (fresh !== null || originConfig.topics[topic] !== undefined))
        check(selected.length === new Set(selected).size && selected.every(topic => !isControlTopic(topic) && sourceConfig.topics[topic] !== undefined), 'BRANCH_TOPIC_SELECTION_INVALID')
        const topics: Record<string, JsonValue> = structuredClone(origin.initialTopics)
        if (fresh !== null) {
          topics.$reducers = {
            ...originConfig, imports: { ...sourceConfig.imports, ...originConfig.imports },
            topics: { ...originConfig.topics, ...Object.fromEntries(selected.map(topic => [topic, sourceConfig.topics[topic]!])) },
          } as unknown as JsonValue
          const sourceKeys = snapshot.topics.$keys as unknown as KeysTopicState | undefined
          const keys = topics.$keys as unknown as KeysTopicState
          const groups: Record<string, JsonValue> = { ...keys.groups } as unknown as Record<string, JsonValue>
          for (const topic of selected) {
            const group = sourceConfig.topics[topic]!.group ?? 'default'
            if (groups[group] === undefined) {
              const source = sourceKeys?.groups[group]
              groups[group] = { distribution: source?.distribution ?? 'flat', policy: { ...source?.policy }, currentEpoch: -1, epochs: {} }
            }
          }
          topics.$keys = { groups }
        }
        for (const topic of selected) {
          check(assertValidReducersConfig(topics.$reducers).topics[topic] !== undefined, `BRANCH_DESTINATION_REDUCER_REQUIRED:${topic}`)
          if (snapshot.topics[topic] !== undefined) topics[topic] = snapshot.topics[topic]!
        }
        Object.assign(topics, structuredClone(options.rewrite ?? {}))
        for (const topic of options.removeTopics ?? []) delete topics[topic]
        const registry = this.genesis.initialTopics.$branches as Readonly<Record<string, JsonValue>> | undefined
        const sealedKeyScopes: JsonValue = {
          ...((registry?.sealedKeyScopes ?? {}) as Readonly<Record<string, JsonValue>>),
          ...(this.genesis.privateLog ? { [this.logId]: await this.#keyGroups.retainedReadScope() as unknown as JsonValue } : {}),
        }
        let config = assertValidReducersConfig(topics.$reducers)
        if (options.removeTopics !== undefined) {
          config = { ...config, topics: Object.fromEntries(Object.entries(config.topics).filter(([topic]) => !options.removeTopics!.includes(topic))) }
        }
        const closure = await collectReducerModuleImports(config, Object.keys(config.topics), this.cas, this.#sandboxOptions)
        topics.$reducers = { ...config, imports: closure.imports } as unknown as JsonValue
        const admission = topics.$admission as Readonly<Record<string, JsonValue>> | undefined
        if (options.mode !== undefined) {
          check(config.topics.$admission?.module === 'chronolog/admission', 'BRANCH_CUSTOM_ADMISSION_REQUIRES_TARGET_POLICY')
          topics.$admission = { ...admission, logTargets: {
            sources: mode === 'open' ? [{ logId: this.logId, topics: selected.filter(topic => config.topics[topic] !== undefined) }] : [],
            ...(config.topics.$branches === undefined ? {} : { registryTopic: '$branches' }),
          } }
        }
        if (origin.privateLog) {
          const members = keyedMapEntries(admission?.members as unknown as KeyedMap<MemberRecord> | undefined)
          const standardAdmission = config.topics.$admission?.module === 'chronolog/admission'
          const readers = [...new Set([
            ...members.filter(([, member]) => member.reader === true).map(([publicKey]) => publicKey),
            ...(Array.isArray(admission?.admins) ? admission.admins.filter((key): key is string => typeof key === 'string') : []),
            ...(Array.isArray(admission?.signers) ? admission.signers.filter((key): key is string => typeof key === 'string') : []),
            // Custom reducers define their own roster schema. Explicit provisioning audiences
            // are checked against their actual reader capabilities during initialization.
            ...(standardAdmission ? [] : Object.values(options.groupRecipients ?? {}).flat()),
          ])]
          const keys = topics.$keys as unknown as KeysTopicState
          const groups = { ...keys?.groups }
          for (const [topic, binding] of Object.entries(config.topics)) {
            if (isControlTopic(topic)) continue
            const group = binding.group ?? 'default'
            groups[group] ??= { currentEpoch: -1, epochs: {} }
          }
          groups.default ??= { currentEpoch: -1, epochs: {} }
          const recipients = planBranchGroupRecipients({
            groupIds: Object.keys(groups), childReaders: readers,
            ...(readers.includes(this.identity.publicKey) ? { creator: this.identity.publicKey } : {}),
            sourceKeys: snapshot.topics.$keys as unknown as KeysTopicState,
            ...(options.groupRecipients === undefined ? {} : { overrides: options.groupRecipients }),
          })
          topics.$keys = { ...keys, groups: Object.fromEntries(Object.entries(groups).map(([group, state]) => [group, { ...state, members: recipients[group] ?? [] }])) } as unknown as JsonValue
        }
        // Audit provenance commits source history; transferring its private cache would reveal
        // omitted/deleted source data. Provision only selected state, code and retained keyboxes.
        check(options.execution === undefined || options.execution === 'project' || options.execution === 'reset', 'BRANCH_EXECUTION_POLICY_INVALID')
        const copied = selected.filter(topic => config.topics[topic] !== undefined)
        const projectedExecution = await projectBranchExecutionState(publication.cas, {
          source: this.#kernel.executionState, sourceTopics: snapshot.topics, sourcePrivate: this.genesis.privateLog,
          destinationTopics: topics, destinationPrivate: origin.privateLog, topics: copied,
          guardTopics: copied.filter(topic => !Object.hasOwn(options.rewrite ?? {}, topic)),
          guards: options.execution ?? 'project',
        })
        // An explicitly supplied ordinary origin may define its own control execution seed.
        const executionState = { ...projectedExecution, ...origin.executionState }
        const selectedNodes = await branchDataNodes(this.cas, { ...topics, retainedKeyScopes: sealedKeyScopes }, [
          ...closure.roots, ...Object.values(executionState).map(parseCasRef), ...(options.resourceRoots ?? []).map(parseCasRef),
        ])
        const casNodes = origin.privateLog ? selectedNodes : selectedNodes.map(node => ({ ...node, partition: 'public' as const }))
        const maxTimestamp = this.#kernel.exportMaterializedCache({ suffix: false }).frontierMaxTimestampMs
        const parentOrigin = this.genesis.branch?.origins.at(-1)
        const originTimestamp = parentOrigin === undefined ? 0n : verifyBranchOrigin(parentOrigin).core.authorTimestampMs
        const minimum = (originTimestamp > maxTimestamp ? originTimestamp : maxTimestamp) + 1n
        const timestamp = options.authorTimestampMs ?? (BigInt(Date.now()) > minimum ? BigInt(Date.now()) : minimum)
        check(timestamp >= minimum, 'BRANCH_ORIGIN_PRECEDES_SOURCE')
        const branch = await createBranchGenesis({
          parent: this.genesis, identity: this.device.identity, initialTopics: topics, privateLog: origin.privateLog, limits: origin.limits,
          executionState,
          sourceStateRoot: snapshot.stateRoot, sourceHistoryDigest: snapshot.historyDigest, sourceCheckpoint,
          sealedKeyScopes, contentScopes: { ...((registry?.contentScopes ?? {}) as Readonly<Record<string, string>>), [this.applicationId]: this.logId },
          casNodes,
          mode, authorTimestampMs: timestamp,
          ...(options.removeTopics === undefined ? {} : { removeTopics: options.removeTopics }),
          ...(options.label === undefined ? {} : { label: options.label }),
          ...(options.epoch0Key === undefined ? {} : { epoch0Key: options.epoch0Key }),
        })
        // The returned origin contains every provisioned CAS byte. The source checkpoint has its
        // own durable audit owner; intermediate projection nodes need no permanent source pin.
        await publication.finish()
        return branch
      } catch (error) { await publication.abort(); throw error }
    })
  }

  /** Relay original signatures into this log; encrypted transport uses this log's current keys. */
  async followOperations(operations: readonly Uint8Array[]): Promise<void> {
    check(operations.length <= 100_000, 'BRANCH_HISTORY_LIMIT')
    await this.#flushPendingMaterialization()
    const publicOps: Uint8Array[] = [], encryptedEnvelopes: Uint8Array[] = []
    for (const bytes of operations) {
      const signed = decodeSignedOperation(bytes)
      const { core, opId } = await verifySignedOperation(signed)
      if (core.visibility === 'public') { publicOps.push(bytes.slice()); continue }
      check(this.genesis.privateLog && this.isReader(this.identity.publicKey), 'BRANCH_READER_REQUIRED')
      const group = core.encryptionContext!.group
      const epoch = this.#keyGroups.currentEpoch(group)
      const epochKey = this.#keyGroups.groupKey(group, epoch)
      check(epoch >= 0 && epochKey !== undefined, 'EPOCH_KEY_REQUIRED')
      encryptedEnvelopes.push(encodeEncryptedEnvelope(await this.#keyGroups.encryptOperationEnvelope({
        epochKey, epoch, group, opBytes: bytes, logIdBytes: core.logId, opIdBytes: opId, authorBytes: core.author,
      })))
    }
    await this.mergeFacts({ publicOps, encryptedEnvelopes, casNodes: [], evidence: [], retentions: [] })
  }

  /** Install fresh keys and provision each group to its explicitly planned destination audience. */
  async initializeBranchKeys(keys: Readonly<Record<string, Uint8Array>>, options: OpOptions = {}): Promise<readonly MaterializedOperation[]> {
    check(this.genesis.branch !== undefined, 'BRANCH_REQUIRED')
    for (const [group, key] of Object.entries(keys)) await this.installEpochKey(0, key, group)
    await this.retryMaterialization()
    const results: MaterializedOperation[] = []
    for (const [group, key] of Object.entries(keys).sort(([a], [b]) => a.localeCompare(b))) {
      if ((this.#keyGroups.keysState().groups[group]?.currentEpoch ?? -1) >= 0) continue
      const planned = this.#keyGroups.keysState().groups[group]?.members ?? []
      const members = this.#keyGroups.memberKeys(planned.filter(publicKey => this.isReader(publicKey)))
      const rotation = await this.#keyGroups.buildRotationUpdate(group, { newEpochKey: key, members })
      const op = await this.submit({
        visibility: 'public', awaitMaterialized: true, updates: [rotation.update],
        ...opFields(options), ...(options.operationId === undefined ? {} : { operationId: `${options.operationId}:${group}` }),
      })
      const outcome = await op.materialized()
      results.push(outcome)
      check(outcome.outcome === 'accepted', `BRANCH_KEY_INITIALIZATION_FAILED:${outcome.rejectionCode ?? 'unknown'}`)
    }
    return results
  }

  /** Explicitly enable the standard cooperative registry and target policy on an existing log. */
  async enableBranches(options: OpOptions = {}): Promise<ApplicationOperation> {
    await this.#flushPendingMaterialization()
    const config = assertValidReducersConfig(this.topic('$reducers'))
    const admission = config.topics.$admission
    check(admission?.module === 'chronolog/admission' && ['attestedAdmission', 'openAdmission', 'multisigAdmission'].includes(admission.export ?? ''), 'BRANCH_CUSTOM_ADMISSION_REQUIRES_TARGET_HOOK')
    const state = this.topic('$admission') as Readonly<Record<string, JsonValue>>
    const prior = state.logTargets !== null && typeof state.logTargets === 'object' && !Array.isArray(state.logTargets)
      ? state.logTargets as Readonly<Record<string, JsonValue>> : {}
    return this.submit({
      visibility: 'public', awaitMaterialized: true, ...opFields(options),
      updates: [
        { topic: '$reducers', input: { imports: { 'chronolog/admission': STANDARD_MODULE_IMPORTS['chronolog/admission']!, 'chronolog/branches': STANDARD_MODULE_IMPORTS['chronolog/branches']! }, topics: { $branches: { module: 'chronolog/branches', export: 'registeredBranches' } } } },
        { topic: '$admission', input: { action: 'setLogTargets', policy: { ...prior, sources: prior.sources ?? [], registryTopic: '$branches' } } },
      ],
    })
  }

  setLogTargets(policy: LogTargetPolicy, options: OpOptions = {}): Promise<ApplicationOperation> {
    return this.submit({ visibility: 'public', awaitMaterialized: true, ...opFields(options), updates: [{ topic: '$admission', input: { action: 'setLogTargets', policy: policy as unknown as JsonValue } }] })
  }

  /** A verified child origin becomes a parent-community notice; this grants no merge permission. */
  registerBranch(input: { readonly genesisBytes: Uint8Array; readonly label?: string }, options: OpOptions = {}): Promise<ApplicationOperation> {
    const info = inspectBranch(input.genesisBytes)
    check(info.parentLogId === this.logId && info.originHash !== undefined, 'BRANCH_PARENT_MISMATCH')
    return this.submit({ visibility: 'public', awaitMaterialized: true, ...opFields(options), updates: [{ topic: '$branches', input: {
      action: 'register', logId: info.logId, parentLogId: info.parentLogId, originHash: info.originHash,
      ...(input.label === undefined ? {} : { label: input.label }),
    } }] })
  }

  setBranchStatus(input: { readonly logId: string; readonly action: 'include' | 'close' | 'select'; readonly opIds?: readonly string[] }, options: OpOptions = {}): Promise<ApplicationOperation> {
    return this.submit({ visibility: 'public', awaitMaterialized: true, ...opFields(options), updates: [{ topic: '$branches', input }] })
  }

  /** Export immutable signed originals, in canonical order, without shipping unrelated history. */
  async exportBranchOperations(options: { readonly opIds?: readonly string[]; readonly includeControl?: boolean } = {}): Promise<readonly Uint8Array[]> {
    await this.#flushPendingMaterialization()
    check(this.isReader(this.identity.publicKey) && !this.#blindHostMode, 'BRANCH_READER_REQUIRED')
    const requested = options.opIds === undefined ? null : new Set(options.opIds)
    const out: Uint8Array[] = []
    for (const input of await this.#sourceHistory()) {
      const id = bytesToHex(input.opId)
      if (requested !== null && !requested.has(id)) continue
      if (await this.opOutcome(id) !== 'accepted') continue
      if (bytesToHex(input.core.logId) !== this.logId || input.core.importedFrom !== undefined) continue
      if (options.includeControl !== true) {
        if (input.core.updates.some(u => isControlTopic(u.topic))) continue
        if (input.core.historyInclusion !== undefined) {
          const included = await resolveHistoryInclusion(this.cas, input.core.historyInclusion)
          if (included.leaves.some(entry => entry.core.updates.some(update => isControlTopic(update.topic)))) continue
        }
      }
      out.push(encodeSignedOperation(input.signed))
      requested?.delete(id)
    }
    check(requested === null || requested.size === 0, `BRANCH_OPERATION_NOT_EXPORTABLE:${[...(requested ?? [])].join(',')}`)
    return out
  }

  /** A selectively shareable history root with exactly its reachable CAS dependencies. */
  async exportBranchHistory(options: { readonly opIds?: readonly string[]; readonly includeControl?: boolean } = {}): Promise<{
    readonly historyRef: string; readonly opIds: readonly string[]; readonly casNodes: readonly SessionCasNode[];
  }> {
    const operations = await this.exportBranchOperations(options)
    const entries = await Promise.all(operations.map(async bytes => {
      const signed = decodeSignedOperation(bytes)
      return { signed, ...await verifySignedOperation(signed) }
    }))
    const publication = await this.cas.beginPublication()
    try {
      const historyRef = await putReplayHistory(publication.cas, entries, entries.some(entry => entry.core.visibility === 'encrypted') ? 'private' : 'public')
      const casNodes: SessionCasNode[] = []
      for (const hash of await this.cas.reachable([parseCasRef(historyRef)])) {
        const publicBytes = await this.cas.getRaw(hash, 'public')
        const bytes = publicBytes ?? await this.cas.getRaw(hash, 'private')
        check(bytes !== null, `BRANCH_HISTORY_DEPENDENCY_MISSING:${hash}`)
        casNodes.push({ hash, bytes, partition: publicBytes === null ? 'private' : 'public' })
      }
      await publication.finish({ owners: inputOwnership(this.logId, [historyRef]) })
      return { historyRef, opIds: entries.map(entry => bytesToHex(entry.opId)), casNodes }
    } catch (error) { await publication.abort(); throw error }
  }

  /** Apply one original operation now, preserving its proof and checking destination policy. */
  async cherryPick(bytes: Uint8Array, options: OpOptions = {}): Promise<ApplicationOperation> {
    const signed = decodeSignedOperation(bytes)
    const original = await verifySignedOperation(signed)
    check(original.core.importedFrom === undefined, 'BRANCH_NESTED_IMPORT_REQUIRES_ORIGINAL')
    await this.#flushPendingMaterialization()
    return this.submit({
      ...opFields(options), operationId: options.operationId ?? `cherry-pick:${bytesToHex(original.opId)}`,
      visibility: original.core.visibility, updates: original.core.updates, importedFrom: signed, awaitMaterialized: true,
      assumptions: { checks: [
        { kind: 'topic_revision', topic: '$admission', lastOpId: await this.topicLastOpId('$admission') },
        { kind: 'topic_revision', topic: '$branches', lastOpId: await this.topicLastOpId('$branches') },
      ] },
    })
  }

  /** Apply a selected history atomically at this operation's destination position. */
  async #historySubmission(input: { readonly historyRef: string; readonly opIds?: readonly string[] }, options: OpOptions = {}): Promise<ApplicationSubmission> {
    await this.#flushPendingMaterialization()
    const inclusion = { historyRef: input.historyRef, ...(input.opIds === undefined ? {} : { opIds: [...new Set(input.opIds)].sort() }) }
    const resolved = await resolveHistoryInclusion(this.cas, inclusion)
    check(resolved.leaves.length > 0, 'BRANCH_HISTORY_EMPTY')
    const visibility = resolved.leaves[0]!.core.visibility
    check(resolved.leaves.every(entry => entry.core.visibility === visibility), 'OPERATION_CROSS_PARTITION_FORBIDDEN')
    check(this.genesis.privateLog || visibility === 'public', 'PUBLIC_LOG_PRIVATE_HISTORY_FORBIDDEN')
    const groups = new Set(resolved.leaves.flatMap(entry => entry.core.updates.map(update => this.#keyGroups.topicGroup(update.topic))))
    if (visibility === 'encrypted') check(groups.size === 1, 'OPERATION_CROSS_GROUP_FORBIDDEN')
    return {
      ...opFields(options), visibility, updates: [], historyInclusion: inclusion, awaitMaterialized: true,
      ...(visibility === 'encrypted' ? { keyGroup: [...groups][0]! } : {}),
      assumptions: { checks: [
        { kind: 'topic_revision', topic: '$admission', lastOpId: await this.topicLastOpId('$admission') },
        { kind: 'topic_revision', topic: '$branches', lastOpId: await this.topicLastOpId('$branches') },
      ] },
    }
  }

  async includeHistory(input: { readonly historyRef: string; readonly opIds?: readonly string[] }, options: OpOptions = {}): Promise<ApplicationOperation> {
    const publication = await this.cas.beginPublication([parseCasRef(input.historyRef)])
    let submitting = false
    try {
      const submission = await this.#historySubmission(input, options)
      submitting = true
      const operation = await this.submit(submission)
      await publication.finish()
      return operation
    } catch (error) { if (!submitting) await publication.abort(); throw error }
  }

  async #prepareBranchMerge(input: { readonly operations: readonly Uint8Array[]; readonly opIds?: readonly string[] }) {
    check(input.operations.length <= 10_000, 'BRANCH_MERGE_LIMIT')
    const selected = input.opIds === undefined ? null : new Set(input.opIds)
    const unique = new Set<string>()
    const candidates = []
    for (const bytes of input.operations) {
      const signed = decodeSignedOperation(bytes)
      const verified = await verifySignedOperation(signed)
      const id = bytesToHex(verified.opId)
      if (selected !== null && !selected.has(id)) continue
      if (unique.has(id)) continue
      unique.add(id)
      candidates.push({ signed, ...verified, id })
    }
    check(selected === null || [...selected].every(id => unique.has(id)), 'BRANCH_SELECTION_MISSING')
    check(candidates.length > 0, 'BRANCH_HISTORY_EMPTY')
    candidates.sort((a, b) => compareOperationOrder({ ...a.core, opId: a.opId }, { ...b.core, opId: b.opId }))
    const partition = candidates.some(entry => entry.core.visibility === 'encrypted') ? 'private' : 'public'
    const publication = await this.cas.beginPublication()
    try {
      const historyRef = await putReplayHistory(publication.cas, candidates, partition)
      await publication.finish({ owners: inputOwnership(this.logId, [historyRef]) })
      return { historyRef, candidates }
    } catch (error) { await publication.abort(); throw error }
  }

  /** Preview the exact atomic inclusion using the destination's real reducers and policy. */
  async previewBranchMerge(input: { readonly operations: readonly Uint8Array[]; readonly opIds?: readonly string[] }, options: OpOptions = {}): Promise<{
    readonly historyRef: string; readonly sourceOpIds: readonly string[]; readonly before: MaterializedRevision; readonly simulation: SimulationResult;
  }> {
    const { historyRef, candidates } = await this.#prepareBranchMerge(input)
    const submission = await this.#historySubmission({ historyRef }, options)
    const before = this.revision()
    return { historyRef, sourceOpIds: candidates.map(candidate => candidate.id), before, simulation: await this.simulate(submission) }
  }

  /** Construct a shared history value and merge its selection in one atomic destination operation. */
  async mergeBranch(input: { readonly operations: readonly Uint8Array[]; readonly opIds?: readonly string[] }, options: OpOptions = {}): Promise<readonly { readonly sourceOpId: string; readonly opId: string; readonly outcome: 'accepted' | 'rejected'; readonly rejectionCode: string | null }[]> {
    const { historyRef, candidates } = await this.#prepareBranchMerge(input)
    const op = await this.includeHistory({ historyRef }, { ...options, operationId: options.operationId ?? `merge:${crypto.randomUUID()}` })
    const result = await op.materialized()
    return candidates.map(candidate => ({ sourceOpId: candidate.id, opId: op.id, outcome: result.outcome, rejectionCode: result.rejectionCode }))
  }

  async admitMember(options: {
    readonly publicKey: string
    readonly wrapKey?: string
    readonly pqWrapKey?: string
    readonly label?: string
    readonly subject?: string
    readonly scopes?: readonly string[]
    readonly expiresAtMs?: number
    readonly reader?: boolean
    readonly writer?: boolean
    readonly administrator?: boolean
    readonly publisher?: boolean
    readonly attestation?: { readonly payload: JsonValue; readonly signature: string }
    readonly minEpoch?: number
  } & OpOptions): Promise<ApplicationOperation> {
    const updates: TopicUpdate[] = [memberUpdate(options)]
    let publications: readonly CasPublication[] = []
    if (this.genesis.privateLog && (options.reader ?? true) && (options.wrapKey || options.pqWrapKey)) {
      const prepared = await this.#keyGroups.admissionKeyUpdates({
        publicKey: options.publicKey,
        ...(options.wrapKey ? { wrapKey: options.wrapKey } : {}),
        ...(options.pqWrapKey ? { pqWrapKey: options.pqWrapKey } : {}),
      }, options.minEpoch ?? 0)
      updates.push(...prepared.updates)
      publications = prepared.publications
    }
    const operation = await this.submit({ visibility: 'public', awaitMaterialized: true, updates, ...opFields(options) })
    for (const publication of publications) await publication.finish()
    return operation
  }

  async removeMember(publicKey: string, options: { readonly rotateEpoch?: boolean } & OpOptions = {}): Promise<ApplicationOperation> {
    await this.#flushPendingMaterialization()
    // `$admission` only lets a reader lose access after an EARLIER update of the same op rotated
    // every key group (with `rotateOnRemove`) whose latest epoch it holds, so rotations go first.
    const prepared = await this.#keyGroups.removalRotations(publicKey, options.rotateEpoch)
    const updates = [...prepared.updates, { topic: '$admission', input: { action: 'removeMember', publicKey } }]
    const operation = await this.submit({ visibility: 'public', awaitMaterialized: true, updates, ...opFields(options) })
    for (const publication of prepared.publications) await publication.finish()
    return operation
  }

  publishRelease(options: Parameters<SessionContent['publishRelease']>[0]): Promise<ApplicationOperation> {
    return this.#casApi.publishRelease(options)
  }

  rollbackRelease(options: Parameters<SessionContent['rollbackRelease']>[0]): Promise<ApplicationOperation> {
    return this.#casApi.rollbackRelease(options)
  }

  scheduleAdmissionPolicy(options: { readonly effectiveAfterMs: bigint | number; readonly policy: JsonValue } & OpOptions): Promise<ApplicationOperation> {
    return this.#admission.scheduleAdmissionPolicy(options)
  }

  updateReducers(options: Parameters<SessionContent['updateReducers']>[0]): Promise<ApplicationOperation> {
    return this.#casApi.updateReducers(options)
  }

  /** History admission & checkpoints (see admission.ts). */
  get admission(): SessionAdmission['api'] { return this.#admission.api }

  // ---- operation inspection & waiting ----

  async inspectOperation(idOrOperationId: string): Promise<OperationInspection> {
    const found = this.#facts.lookup(idOrOperationId)
    let opIdHex = found?.opId ?? idOrOperationId
    const core = found?.core ?? null
    // A held op whose envelope stays encrypted until a replay needs it (warm open): the cached
    // order fields and operation id describe it, and it is stored like any other.
    const deferred = core === null ? found?.deferred : undefined
    const stored = core !== null || deferred !== undefined
    // A cold receipt is not an absent receipt. Load only its requested state paths, retrying
    // if materialization changes the revision while those paths are being read.
    let revision: MaterializedRevision
    let outcome: ReturnType<TopicKernel['outcomeOf']>
    do {
      revision = this.#lastLocalRevision
      const kernel = this.#kernel
      outcome = await hydrateExecutionRead(this.cas, () => {
        opIdHex = found?.opId ?? idOrOperationId
        const direct = kernel.outcomeOf(opIdHex)
        if (direct !== undefined || found !== null) return direct
        const view = allExecutionView(kernel.executionState)
        for (const visibility of ['public', 'encrypted'] as const) {
          if (visibility === 'encrypted' && !this.genesis.privateLog) continue
          const handle = executionHandle(this.logId, visibility, this.identity.publicKey, idOrOperationId)
          const settled = executionValue(this.cas, view, 'handles', handle)
          if (typeof settled === 'string') {
            opIdHex = settled
            return kernel.outcomeOf(settled)
          }
        }
        return undefined
      })
    } while (revision !== this.#lastLocalRevision)
    const materialized: MaterializedOperation | null = outcome === undefined ? null : {
      opId: opIdHex,
      revision,
      outcome: outcome.outcome,
      rejectionCode: outcome.rejectionCode,
      ...(outcome.rejectionDetail === undefined ? {} : { rejectionDetail: outcome.rejectionDetail }),
    }
    let pending: 'dependency' | 'key' | null = null
    if (materialized === null) {
      if (this.#kernel.pendingDependencies.length > 0) pending = 'dependency'
      else if (!stored) pending = 'key'
    }
    const decision = this.#admission.decision
    return {
      applicationId: this.applicationId,
      author: core !== null ? bytesToHex(core.author) : deferred !== undefined ? bytesToHex(deferred.order.author) : outcome?.author ?? '',
      authorTimestampMs: core !== null ? core.authorTimestampMs.toString() : deferred !== undefined ? deferred.order.authorTimestampMs.toString() : outcome?.authorTimestampMs.toString() ?? null,
      opId: opIdHex,
      operationId: core !== null ? core.operationId : deferred !== undefined && deferred.operationId !== '' ? deferred.operationId : outcome?.operationId ?? idOrOperationId,
      visibility: core !== null ? core.visibility : deferred !== undefined ? deferred.order.visibility : outcome?.visibility ?? 'encrypted',
      stored,
      pending,
      materialized,
      retained: this.#facts.remoteRetentions(opIdHex),
      finalized: decision.includedOpIds.has(opIdHex),
      excluded: decision.excludedOpIds.has(opIdHex),
    }
  }

  async waitOperation(
    id: string,
    fact: 'materialized' | 'retained' | 'finalized',
    options: WaitOptions = {},
  ): Promise<OperationInspection> {
    if (fact === 'finalized') this.#finalityGuard('final')
    const checkDone = async (): Promise<OperationInspection | null> => {
      const info = await this.inspectOperation(id)
      if (fact === 'materialized' && info.materialized !== null) return info
      if (fact === 'retained' && info.retained.length > 0) return info
      if (fact === 'finalized' && info.finalized && info.materialized !== null) return info
      return null
    }
    const immediate = await checkDone()
    if (immediate !== null) return immediate

    const signal = options.signal === undefined ? this.#lifetime.signal : AbortSignal.any([this.#lifetime.signal, options.signal])
    return waitUntil(checkDone, listener => {
      const stops = [this.onChange(listener), this.onStatus(listener), this.onFacts(listener)]
      return () => { for (const stop of stops) stop() }
    }, { signal, timeoutMs: options.timeoutMs ?? 30_000, timeoutCode: `OPERATION_WAIT_TIMEOUT:${fact}` })
  }

  readonly operations = {
    get: async (idOrOperationId: string): Promise<ApplicationOperation | null> => {
      const info = await this.inspectOperation(idOrOperationId)
      return info.stored || info.materialized !== null ? new ApplicationOperation(info.opId, info.operationId, this, info.stored) : null
    },
    retry: async (idOrOperationId: string): Promise<ApplicationOperation> => {
      const existing = await this.operations.get(idOrOperationId)
      check(existing !== null, 'OPERATION_UNKNOWN')
      this.#facts.emit()
      return existing
    },
  }

  // ---- retention ----

  async retain(opId: string, subject: { readonly author: string; readonly envelopeDigest: string }): Promise<RetentionEvidence> {
    const [evidence] = await this.retainMany([{ opId, author: subject.author, envelopeDigest: subject.envelopeDigest }])
    check(evidence !== undefined, 'RETENTION_OP_NOT_HELD')
    return evidence
  }

  /**
   * Sign ONE retention receipt covering every newly retained item (sync v3), instead of one
   * signature, store write and gossip fact per operation. Never signs for ops this replica does not hold.
   */
  retainMany(
    items: readonly { readonly opId: string; readonly author?: string; readonly envelopeDigest?: string }[],
  ): Promise<readonly RetentionEvidence[]> {
    return this.#facts.retainMany(items.map(item => item.opId))
  }

  /**
   * Return `opId`s authored by `authorPublicKey` that this replica holds durably
   * (public ops and/or encrypted envelopes) and has not yet signed its own retention receipt for.
   * Used after P2P sync reconciliation to attest operations received out-of-band (e.g. host mailbox)
   * without re-signing or resending receipts on unchanged reconnects.
   */
  unreceiptedOpIdsByAuthor(authorPublicKey: string, includePrivate: boolean): string[] {
    return this.#facts.unreceiptedOpIdsByAuthor(authorPublicKey, includePrivate)
  }

  // ---- facts export & merge (P2P + blind host sync) ----

  readCasPayload(hash: string, partition: CasPartition | 'any' = 'any'): ReturnType<SessionContent['readCasPayload']> {
    return this.#casApi.readCasPayload(hash, partition)
  }

  async exportFacts(options: { readonly includePrivateCas?: boolean; readonly includeGenesis?: boolean } = {}): Promise<SessionFacts> {
    const includePrivate = options.includePrivateCas ?? (!this.#blindHostMode && this.isReader(this.identity.publicKey))
    return {
      ...(options.includeGenesis ? { genesisBytes: this.genesisBytes.slice() } : {}),
      publicOps: await this.#facts.publicOpsRaw(),
      encryptedEnvelopes: await this.#facts.envelopesRaw(),
      casNodes: await this.#casApi.exportKnown(includePrivate ? ['public', 'private'] : ['public']),
      retentions: this.#facts.retentionList(),
      evidence: this.#facts.evidenceList(),
    }
  }

  /** Reconciliation id set for a sync-v3 scope (live view; do not mutate). */
  factIds(scope: FactScope): FactIdSet {
    return this.#facts.ids(scope)
  }

  /** Raw facts for the given ids of one scope (unknown ids are skipped). */
  exportFactsById(scope: FactScope, ids: readonly string[]): Promise<SessionFacts> {
    return this.#facts.exportById(scope, ids)
  }

  /** CAS nodes by hash for an on-demand peer pull; walks explicit CasNode.links when subgraph=true. */
  exportCasNodes(
    hashes: readonly string[],
    includePrivate: boolean,
    options: { readonly subgraph?: boolean; readonly maxNodes?: number; readonly maxBytes?: number } = {},
  ): Promise<SessionCasNode[]> {
    return this.#casApi.exportCasNodes(hashes, includePrivate, options)
  }

  /**
   * Install a content-addressed `chronolog-pkg/v1` package (or pre-packed bundle / existing CAS ref)
   * into this log's `$reducers` topic in one ergonomic call.
   */
  installPackage(
    pkg:
      | string
      | (PutPackageInput & { readonly partition?: CasPartition })
      | { readonly ref: string; readonly casNodes: readonly SessionCasNode[] },
    options: Parameters<SessionContent['installPackage']>[1],
  ): Promise<{ readonly pkgRef: string; readonly operation: ApplicationOperation }> {
    return this.#casApi.installPackage(pkg, options)
  }

  /**
   * Pin a verified snapshot of an external Chronolog log into `$mounts` so reducers can query it
   * deterministically via `ctx.mount(name)` and `ctx.mountQuery(name, topic, input)`.
   */
  async mountLog(
    name: string,
    source: ApplicationSession | {
      readonly logId: string
      readonly privateLog: boolean
      readonly stateRoot: string
      readonly topics: Readonly<Record<string, JsonValue>>
      readonly executionState: ExecutionState
      readonly casNodes?: readonly SessionCasNode[]
      readonly trustedSigners?: readonly string[]
      readonly signer?: string
      readonly signature?: string
    },
    options: { readonly trustedSigners?: readonly string[] } & OpOptions = {},
  ): Promise<ApplicationOperation> {
    let logId: string, privateLog: boolean, stateRoot: string, topics: Readonly<Record<string, JsonValue>>, executionState: ExecutionState
    let casNodes: readonly SessionCasNode[]
    let signer: string | undefined, signature: string | undefined
    if (source instanceof ApplicationSession) {
      await source.#flushPendingMaterialization()
      const snap = source.#kernel.snapshot()
      logId = source.logId
      privateLog = source.genesis.privateLog
      topics = privateLog ? Object.fromEntries(Object.entries(snap.topics).filter(([topic]) => isControlTopic(topic))) : snap.topics
      executionState = snap.executionState.public === undefined ? {} : { public: snap.executionState.public }
      stateRoot = computeStateRoot(topics, privateLog, executionState)
      // Mounts are public control state. A private source contributes only its public partition.
      const exported = await source.exportFacts({ includePrivateCas: false })
      casNodes = exported.casNodes.map(n => ({ hash: n.hash, bytes: n.bytes, partition: 'public' as const }))
      const msg = utf8(`chronolog/mount/v2:${canonicalJson({ logId, privateLog, stateRoot, topics, executionState })}`)
      signer = source.device.identity.publicKey
      signature = bytesToHex(new Uint8Array(await crypto.subtle.sign('Ed25519', source.device.identity.privateKey, new Uint8Array(msg))))
    } else {
      ;({ logId, privateLog, stateRoot, topics, executionState } = source)
      casNodes = source.casNodes ?? []
      signer = source.signer
      signature = source.signature
    }
    check(Object.keys(executionState).every(partition => partition === 'public'), 'MOUNT_PRIVATE_EXECUTION_FORBIDDEN')
    check(!privateLog || Object.keys(topics).every(isControlTopic), 'MOUNT_PRIVATE_TOPICS_FORBIDDEN')
    check(computeStateRoot(topics, privateLog, executionState) === stateRoot, 'MOUNT_STATE_ROOT_MISMATCH')
    const publication = await this.cas.beginPublication()
    let submitting = false
    try {
      if (casNodes.length > 0) await publication.cas.putManyVerified(casNodes)
      const payload: Record<string, JsonValue> = {
        action: 'update',
        name,
        logId,
        privateLog,
        stateRoot,
        topics,
        executionState,
        casRoots: [...new Set(casNodes.map(n => n.hash))].sort(),
        ...(options.trustedSigners !== undefined ? { trustedSigners: [...options.trustedSigners] } : {}),
        ...(signer !== undefined && signature !== undefined ? { signer, signature } : {}),
      }
      submitting = true
      const operation = await this.submit({ visibility: 'public', awaitMaterialized: true, ...opFields(options), updates: [{ topic: '$mounts', input: payload }] })
      await publication.finish()
      return operation
    } catch (error) { if (!submitting) await publication.abort(); throw error }
  }

  /**
   * Evaluate (or retrieve from local memo cache or trusted `$builders` derivation mirror)
   * a content-addressed `chronolog-drv/v1` derivation.
   */
  evaluateDerivation(
    drvRefOrHash: string,
    options: {
      readonly partition?: CasPartition
      readonly skipMemo?: boolean
      readonly skipMirror?: boolean
      readonly mirrors?: readonly string[]
      readonly trustedBuilders?: readonly string[]
      readonly threshold?: number
      readonly wasiRunners?: Readonly<Record<string, WasiDerivationRunner>>
    } = {},
  ): Promise<DerivationEvalResult & { readonly attestedBy?: readonly string[] }> {
    return this.#casApi.evaluateDerivation(drvRefOrHash, options)
  }

  /** CAS hashes replay or TreeKEM key unsealing is blocked on (modules, reducer-read nodes, SQLite pages, key-tree DAG nodes). */
  missingCasDependencies(): string[] {
    const out = new Set<string>([...this.#keyGroups.missingTreeHashes(), ...this.#kernels.branchMissingCas])
    for (const kernel of this.#kernels.all()) {
      for (const dep of kernel.pendingDependencies) {
        const hash = dep.slice(dep.indexOf('/') + 1)
        if (/^[0-9a-f]{64}$/u.test(hash)) out.add(hash)
      }
    }
    return [...out]
  }

  async exportPublicControlFacts(): Promise<{
    readonly publicOps: readonly Uint8Array[]
    readonly casNodes: readonly SessionCasNode[]
    readonly evidence: readonly AdmissionEvidence[]
  }> {
    return {
      publicOps: await this.#facts.publicOpsRaw(),
      casNodes: await this.#casApi.exportKnown(['public'], { skipStandard: true }),
      evidence: this.#facts.evidenceList(),
    }
  }

  mergeFacts(facts: SessionFacts, options: { readonly source?: string } = {}): Promise<void> {
    return this.#serial(() => this.#mergeFactsNow(facts, options.source))
  }

  async #mergeFactsNow(facts: SessionFacts, source: string | undefined): Promise<void> {
    if (facts.genesisBytes !== undefined) check(sameBytes(facts.genesisBytes, this.genesisBytes), 'FACTS_GENESIS_MISMATCH')
    const publication = facts.casNodes !== undefined && facts.casNodes.length > 0 ? await this.cas.beginPublication() : null
    let persistenceStarted = false
    try {
      const addedCas = publication === null ? 0 : await publication.cas.putManyVerified(facts.casNodes)
      const result = await this.#facts.ingest(facts, source, pk => this.isMember(pk), () => { persistenceStarted = true })
      if (result.materialize || addedCas > 0) {
        // The attestations and checkpoint signatures the reducers will check, verified in parallel now.
        await prewarmReducerSignatures(facts.publicOps ?? [], facts.evidence ?? [], this.#hostKeys())
        await this.#rematerialize()
      }
      else if (result.changed) this.#emitStatus()
      if (result.retainedOpIds.length > 0) await this.#facts.settleLocalPending(pk => this.isMember(pk), result.retainedOpIds)
      if (result.changed || addedCas > 0) this.#facts.emit()
      await publication?.finish()
    } catch (error) {
      // Validation errors published no facts, so discard their temporary graph. Once a journal
      // write starts, an I/O failure may have persisted a prefix: leave the explicit publication
      // owner for recovery instead of guessing whether those signed facts still need its nodes.
      if (!persistenceStarted) await publication?.abort()
      throw error
    }
  }

  /** Host attestation keys the `$admission` state names (candidates for `prewarmReducerSignatures`). */
  #hostKeys(): string[] {
    const state = this.#kernel.topic('$admission') as { readonly admission?: { readonly hostKey?: unknown } } | null
    const key = state?.admission?.hostKey
    return typeof key === 'string' ? [key] : []
  }

  async collectGarbage(): Promise<{ readonly kept: number; readonly deleted: number }> {
    await this.#flushPendingMaterialization()
    return this.#serial(async () => {
      if (this.#materializeDirty) await this.#rematerialize()
      // Replace this writer's obsolete cache before collection. Its durable record must never
      // point at pages that GC removed merely because the live state advanced.
      await this.#persistLocal()
      await this.#kernels.retentionSettled
      const roots = new Set<string>(standardModuleHashes())
      for (const root of this.#kernels.gcRoots()) roots.add(root)
      for (const base of [this.#snapshots.replayBase, this.#controlSnapshots.replayBase]) {
        if (base !== null) { roots.add(parseCasRef(base.drvRef)); roots.add(parseCasRef(base.outputRef)) }
      }
      return this.cas.collectGarbage(roots)
    })
  }

  connectPeer(options: ApplicationPeerConnectOptions): Promise<ApplicationPeerLink> {
    return connectApplicationPeer(this, options)
  }

  diagnostics(): readonly ApplicationPeerDiagnostics[] {
    return applicationPeerDiagnostics(this)
  }

  peerLinks(): readonly ApplicationPeerLink[] {
    return applicationPeerLinks(this)
  }

  onPeerLink(listener: (event: { readonly type: 'connected' | 'disconnected'; readonly link: ApplicationPeerLink }) => void): () => void {
    return onApplicationPeerLink(this, listener)
  }

  close(): Promise<void> {
    return this.#closing ??= (async () => {
      if (this.#cachePersistTimer !== undefined) {
        clearTimeout(this.#cachePersistTimer)
        this.#cachePersistTimer = undefined
      }
      try { await this.#writeTail } catch { /* ignore on close */ }
      try { await this.#flushPendingMaterialization() } catch { /* ignore on close */ }
      try { await this.#settling } catch { /* ignore on close */ }
      try { await this.#settlingControl } catch { /* ignore on close */ }
      try { await this.#tail } catch { /* ignore on close */ }
      if (!this.#closed) {
        try { await this.#persistLocal() } catch { /* ignore on close */ }
      }
      await Promise.all([this.#snapshots.pendingBundleWrites, this.#controlSnapshots.pendingBundleWrites])
      await this.#snapshots.close()
      this.#visibilityCleanup?.()
      this.#closed = true
      this.#lifetime.abort(new Error('SESSION_CLOSED'))
      this.#emitStatus()
      this.#kernels.dispose()
      await this.#kernels.retentionSettled
      await this.wipeSecrets()
      await this.content.close()
      await this.#release()
    })()
  }
}

export { sha256Sync }
