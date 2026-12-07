import { normalizePartition, partitionKey, type Partition } from '@chronolog/authority/settlement'
import type { SettledReadViewResult } from './settled-view.js'
import { interpretationMode, isPrefixStableInterpreter } from '../../materializer/src/interpretation-program.js'
import type { CreateExecutionWitnessResult, ExecutionWitnessBudget, ExecutionWitnessQuery } from '../../materializer/src/execution-witness.js'
import type { InterpretationStorageBudget, PrepareInterpretationResult } from '../../materializer/src/interpretation-host.js'
import { admissionOpRef } from './control-plane.js'
import { observeOperation } from './operation-observer.js'
import { createCasMirrorClient, type CasMirrorClient } from './cas-mirror.js'
import { SessionAuthority } from './authority.js'
import { SessionOutbox } from './outbox.js'
import { isSigningPublicKeyHex } from '@chronolog/protocol'
import { signMLDSA65 } from '@chronolog/protocol'
import { bytesToHex, hexToBytes, perfCount, perfTimeAsync, sha256Sync, utf8 } from '@chronolog/canonical'
import { casMirrorContentSource } from './content-mirror.js'
import type { KeyBoxSuite, KeyTreeSuite } from '@chronolog/crypto'
import {
  createPqMlsGroup as createKernelPqMlsGroup,
  type CostSchedule,
  type FeePolicyHook,
  type MlsGroupState,
  type ThreeWayMergeConflict,
  type UsageVector,
} from '@chronolog/kernel'
import {
  evaluatePresetWithWasmJet,
  type DatalogTuple,
  type StandardPresetName,
  type WasmJetPresetOptions,
} from '@chronolog/datalog'
import type { ProllyKeyMode, ProllyProof } from '@chronolog/prolly'
import {
  computeCasHash,
  ContentAddressedStore,
  decodeDerivationNode,
  parseCasRef,
  tryParseCasRef,
  type BytesStore,
  type BytesStoreEntry,
  type CasPartition,
  type CasPublication,
  type PutPackageInput,
  hydrateCasRead,
} from '@chronolog/records'
import {
  requestPartition,
  canonicalJson,
  CHRONOLOG_VERSION,
  compareSemver,
  isValidSemver,
  verifyForkOrigin,
  decodeLogGenesis,
  encodeLogGenesis,
  genesisLogId,
  isControlTopic,
  isApplicationTopic,
  normalizeJsonValue,
  normalizeReceiveBridge,
  normalizeReceivePermit,
  signClaim,
  type JsonValue,
  type ExecutionState,
  type LogGenesis,
  type SignedClaim,
  type SignedOperation,
  type TopicUpdate,
} from '@chronolog/protocol'
import {
  check,
  decodeRecord,
  encodeRecord,
  hasCheckpointCoverage,
  type AdmissionDecision,
  type AdmissionEvidence,
  type ApplicationDescription,
} from '@chronolog/authority'
import {
  STANDARD_MODULE_SOURCES,
  allExecutionView,
  executionAuthorHead,
  executionHandle,
  executionHandleEntry,
  executionReceipt,
  executionTopicHead,
  executionView,
  computeStateRoot,
  createReplayCheckpoint,
  verifiedKeyExposures,
  findRefutedTopicBindings,
  type ReplayCheckpointCompiler,
  type ReplayCheckpoint,
  type AuthorSignalRule,
  type DerivationEvalResult,
  type DerivationSaltKeys,
  type KernelOperationOrder,
  type QuickJsSandboxOptions,
  type ReducerHost,
  type TopicKernel,
  type WasiDerivationRunner,
} from '@chronolog/materializer'
import type { SignalChannel } from '@chronolog/signals'
import { openSqlBranch, type SqlBranch } from './sql-extensions.js'
import type { ForkInfo, CreatedLogFork, ForkOptions, LogTargetPolicy } from './forks.js'
import { SessionForks } from './session-forks.js'
import { ApplicationContent } from './content.js'
import type { ApplicationDevice } from './device.js'
import { applicationCommand, applicationQuery, describeApplication, type ApplicationDefinition } from './definition.js'
import { FactIdSet } from './reconcile.js'
import { standardModuleHashes, standardModulesDigest } from './standard-modules.js'
import { DEFAULT_KEY_GROUP } from './key-store.js'
import type { KeysPolicy } from './genesis.js'
import { inputOwnership, inputRetentionDigest, retainDeclaredInputs } from './cas-ownership.js'
import { decodeFactHeads, FACT_HEADS_KEY, FactStore } from './fact-store.js'
import { FACT_PACK_OPS, FACT_PACKS_KEY } from './fact-packs.js'

/** `autoGc` default: CAS bytes written between automatic collections. */
const AUTO_GC_BYTES = 32 * 1024 * 1024
/** Delivered envelope digests `settleDelivered` notes before it settles them in one write. */
const SETTLE_BATCH = 4096
import { prewarmReducerSignatures } from './signature-prewarm.js'
import { KeyGroups, opFields, type EffectiveKeysPolicy, type KeyGroupTraceEvent, type InvitationCapsule, type PrepareInvitationInput, type ReceiveBridgeCapsule, type DeviceBridgeCapsule, type ReceiveBridgeView } from './key-groups.js'
import type { KernelSettlementBatch, KernelTraceEvent } from '@chronolog/materializer'
import { keyedMapGet } from '@chronolog/protocol'
import { SocialRecovery } from './social-recovery.js'
import { OperationAuthor } from './authoring.js'
import { AdmissionRosterView, memberUpdate, readPrivateSeals, readSeals, SessionAdmission, submitSeals } from './admission.js'
import { SessionContent } from './session-content.js'
import { DerivationVerification } from './derivation-verification.js'
import { SessionObservations, type ObservationPacket } from './observations.js'
import { ADOPTED_BASE_KEY, PENDING_SNAPSHOT_KEY, REJECTED_SNAPSHOTS_KEY, SessionSnapshots, type SnapshotDelta, type SnapshotRejection, type SnapshotTraceEvent } from './snapshot.js'
import { CONTROL_CACHE_KEY, ControlSnapshots, PENDING_CONTROL_SNAPSHOT_KEY, type ControlSnapshotState } from './control-snapshot.js'
import { readStoreKeysOrEntries, StoreChangeFeed, syncStoreChanges, type StoredItem } from './store-sync.js'
import { ReplicaKernels } from './replica-kernels.js'
import { createSessionSignals, onPageHidden } from './lifetime.js'
import { createReadView, createSpeculativeReadView, describeReducers, kernelEvents, revisedOutcomes, routeNamed, sameReadableRevision, sliceEvents, toApplicationEvent, toMaterializedRevision, waitUntil } from './session-views.js'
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
  type TopicVerificationAuditMismatch,
  type TopicVerificationAuditSkip,
  type WaitOptions,
} from './session-types.js'
import { resolveTopicName } from './topic-names.js'
import type { PolicyMember } from './group-policy.js'
import type {
  EnvelopeHead,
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

/** Control topics that decide who may author: an op is stamped after their newest accepted op. */
const AUTHORITY_TOPICS = ['$admission', '$keys'] as const

/** A read stops waiting for materialization once one reducer call has run this long (`#settleForRead`). */
const LONG_CALL_READ_MS = 250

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
  /** Flow-rule visible labels (`new Set(['public'])` for a zero-key host). */
  readonly visibleLabels?: ReadonlySet<string>
  readonly blindHostMode?: boolean
  /** Optional sovereign on-log CostSchedule parameterizing the native FuelMeter jet. */
  readonly costSchedule?: CostSchedule
  /** Optional sovereign pre/post FeePolicyHook for smart-contract / prepaid gas charging. */
  readonly feePolicy?: FeePolicyHook
  readonly sqliteWasmModule?: WebAssembly.Module
  readonly sqliteWasmLoader?: () => Promise<WebAssembly.Module>
  /** A provenance-bearing snapshot bundle to start from, typically one this device sealed earlier. */
  readonly materializedSnapshot?: Uint8Array
  /** Allow UI owners to return a pending snapshot session before application replay completes. */
  readonly backgroundReplay?: boolean
  /** Optional zero-overhead trace observer for snapshot-verification transitions (used by TLA+ trace validation). */
  readonly onSnapshotTrace?: (event: SnapshotTraceEvent) => void
  /** Optional zero-overhead trace observer for key-group epoch/rewrap transitions (used by TLA+ trace validation). */
  readonly onKeyGroupTrace?: (event: KeyGroupTraceEvent) => void
  /** Optional zero-overhead trace observer for kernel operation transitions (used by TLA+ trace validation). */
  readonly onKernelTrace?: (event: KernelTraceEvent) => void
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
  /**
   * Automatic local CAS garbage collection (default on): once the CAS has written `afterBytes`
   * (default 32 MiB, or the live node count x 4 KiB when larger) since the last collection, the
   * session runs `collectGarbage()` right after persisting its local cache, so superseded state
   * pages (every op writes new SQLite pages) do not pile up in the store between explicit
   * collections. `false` leaves collection to the caller.
   */
  readonly autoGc?: false | { readonly afterBytes?: number }
  /** Optional read-only untrusted HTTP CAS mirror URLs (GET <mirror>/cas/sha256-<hex>). */
  readonly casMirrors?: readonly (string | CasMirrorClient)[]
  /** Pinned WASI runners used for independent verification of `wasi-cas-v1` verifications. */
  readonly verificationWasiRunners?: Readonly<Record<string, WasiDerivationRunner>>
  /** Override this client's SemVer used for advisory `$admission.minClientVersion` checks (defaults to `CHRONOLOG_VERSION`). */
  readonly clientVersion?: string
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

const EMPTY_IDS: ReadonlySet<string> = new Set()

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
  readonly forks: SessionForks
  readonly observations: SessionObservations
  readonly authority: SessionAuthority
  readonly outbox: SessionOutbox

  readonly #store: BytesStore
  readonly #prefix: string
  readonly #lifetime = new AbortController()
  readonly #release: () => void | Promise<void>
  readonly #blindHostMode: boolean
  readonly #snapshotBootstrap: boolean
  readonly #clientVersion: string
  readonly #sandboxOptions: QuickJsSandboxOptions
  /** Automatic CAS GC (`autoGc`): bytes written that trigger a collection, or null when off. */
  readonly #autoGcBytes: number | null
  /** `cas.bytesWritten` at the last collection, and the live node count it kept. */
  #gcMark = { written: 0, kept: 0 }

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
  /**
   * Derivation trust: this client's verification mode, the signers it distrusts after refuting
   * their claims or snapshots itself, and the log's sanctions (`$builders.distrusted`), including
   * a refuted host notary, which owners should surface.
   */
  readonly derivations: DerivationVerification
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
  /** Background re-derivation of active `$reducers.topics[*].verifications` (`#maybeAuditVerifications`). */
  #auditingVerifications: Promise<void> | null = null
  #auditVerificationsDirty = false
  readonly #verificationWasiRunners: Readonly<Record<string, WasiDerivationRunner>> | undefined
  readonly #auditedVerificationKeys = new Set<string>()
  readonly #verificationAuditMismatches = new Map<string, TopicVerificationAuditMismatch>()
  readonly #verificationAuditSkipped = new Map<string, TopicVerificationAuditSkip>()

  #connectedPeers = 0
  #connectionRevision = 0
  #materializationError: string | null = null
  #lastLocalRevision: MaterializedRevision
  /** The main kernel last found parking ops before its adopted frontier, and the fact count then (skip the rewind probe until facts change). */
  #parkFor: TopicKernel | null = null
  #parkFacts = -1
  #lastFinalRevision: MaterializedRevision | null = null
  #finalDecision: AdmissionDecision | null = null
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
  /**
   * Excludes fact ingestion from serial tasks, except while a rematerialization waits on its
   * kernels (`#whileMaterializing`): links keep storing and acknowledging operations while a long
   * reducer call runs, and the next pass folds them (docs/KERNEL_WORKER.md).
   */
  readonly #factsLock = new FactsLock()
  /** Where reducer calls run (`options.reducerHost`); reads ask it whether a long call is running. */
  readonly #reducerHost: ReducerHost | undefined
  /** True while a serial task holds `#factsLock` (only serial tasks rematerialize after open). */
  #serialHoldsFacts = false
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
    this.#blindHostMode = options.blindHostMode ?? (options.visibleLabels !== undefined && options.visibleLabels.size === 1 && options.visibleLabels.has('public'))
    this.#snapshotBootstrap = options.snapshotBootstrap ?? true
    const clientVersion = options.clientVersion ?? CHRONOLOG_VERSION
    if (!isValidSemver(clientVersion)) throw new Error('INVALID_CLIENT_VERSION')
    this.#clientVersion = clientVersion
    this.#autoGcBytes = options.autoGc === false ? null : Math.max(1, options.autoGc?.afterBytes ?? AUTO_GC_BYTES)
    if (this.#autoGcBytes !== null) cas.trackRecentWrites()
    this.#visibilityCleanup = onPageHidden(() => { void this.flushMaterializedCache().catch(() => undefined) })
    const sandboxOptions: QuickJsSandboxOptions = {
      ...(options.observationProofModules === undefined ? {} : { observationProofModules: options.observationProofModules }),
      ...(options.wasmModule === undefined ? {} : { wasmModule: options.wasmModule }),
      ...(options.sqliteDriver === undefined ? {} : { sqliteDriver: options.sqliteDriver }),
      // Reducer calls off this thread when the embedder supplies a worker host (docs/KERNEL_WORKER.md).
      ...(options.reducerHost === undefined ? {} : { reducerHost: options.reducerHost }),
    }
    this.#reducerHost = options.reducerHost
    this.#sandboxOptions = sandboxOptions
    this.#kernels = new ReplicaKernels({
      genesisBytes: this.genesisBytes,
      privateLog: this.genesis.privateLog,
      cas,
      ...(options.visibleLabels === undefined ? {} : { visibleLabels: options.visibleLabels }),
      blindHostMode: this.#blindHostMode,
      ...(options.costSchedule === undefined ? {} : { costSchedule: options.costSchedule }),
      ...(options.feePolicy === undefined ? {} : { feePolicy: options.feePolicy }),
      sandboxOptions,
      ...(options.fold === undefined ? {} : { fold: options.fold }),
      ...(options.sqliteDriver === undefined ? {} : { sqliteDriver: options.sqliteDriver }),
      ...(options.sqliteWasmModule === undefined ? {} : { sqliteWasmModule: options.sqliteWasmModule }),
      ...(options.sqliteWasmLoader === undefined ? {} : { sqliteWasmLoader: options.sqliteWasmLoader }),
      ...(options.onKernelTrace === undefined ? {} : { onKernelTrace: options.onKernelTrace }),
      onReplace: () => { this.#controlSnapshots.mainReplaced() },
    })
    this.#lastLocalRevision = toMaterializedRevision(this.#kernel.revision('local'))

    const privateLog = this.genesis.privateLog
    const submit = (input: ApplicationSubmission): Promise<ApplicationOperation> => this.submit(input)
    const flush = (): Promise<void> => this.#flushPendingMaterialization()
    const initialAdmission = this.genesis.initialTopics.$admission
    const needsPrivateExactAuth = (raw: unknown): boolean => {
      if (raw === null || raw === undefined || typeof raw !== 'object' || Array.isArray(raw)) return false
      const s = (raw as Readonly<Record<string, JsonValue>>).scope
      return s === 'log' || (s !== null && typeof s === 'object' && !Array.isArray(s) && (s as Readonly<Record<string, JsonValue>>).kind === 'group')
    }
    const initialAdmRec = initialAdmission !== null && typeof initialAdmission === 'object' && !Array.isArray(initialAdmission)
      ? initialAdmission as Readonly<Record<string, JsonValue>> : null
    const initialScopesRec = initialAdmRec?.consensusPartitions !== null && typeof initialAdmRec?.consensusPartitions === 'object' && !Array.isArray(initialAdmRec?.consensusPartitions)
      ? initialAdmRec.consensusPartitions as Readonly<Record<string, JsonValue>> : null
    const requireExactEnvelopeAuthentication = privateLog &&
      initialScopesRec !== null && Object.values(initialScopesRec).some(needsPrivateExactAuth)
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
      requireExactEnvelopeAuthentication,
    })
    this.#roster = new AdmissionRosterView(privateLog)
    this.#keyGroups = new KeyGroups({
      logId: this.logId,
      privateLog,
      blindHostMode: this.#blindHostMode,
      sealedKeyScopes: ((this.genesis.initialTopics.$forks as Readonly<Record<string, JsonValue>> | undefined)?.sealedKeyScopes ?? {}) as unknown as Readonly<Record<string, KeysTopicState>>,
      device: this.device,
      ...(options.onKeyGroupTrace === undefined ? {} : { onTrace: options.onKeyGroupTrace }),
      store: this.#store,
      prefix: this.#prefix,
      cas,
      facts: this.#facts,
      kernel: () => this.#kernel,
      retainKernel: kernel => this.#kernels.retain(kernel),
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
        currentEpoch: group => Math.max(0, this.#keyGroups.writableEpoch(group)),
        ensureReleaseEpoch: group => this.#keyGroups.ensureReleaseEpoch(group),
        releaseKey: (group, epoch, id) => this.#keyGroups.releaseKey(group, epoch, id),
        epochKey: (epoch, group) => this.#keyGroups.groupKey(group ?? DEFAULT_KEY_GROUP, epoch) ?? null,
        inheritedScope: applicationId => {
          const scopes = (this.genesis.initialTopics.$forks as Readonly<Record<string, JsonValue>> | undefined)?.contentScopes as Readonly<Record<string, JsonValue>> | undefined
          const sourceLogId = scopes?.[applicationId]
          return typeof sourceLogId === 'string' && /^[0-9a-f]{64}$/u.test(sourceLogId)
            ? { epochKey: (epoch: number) => this.#keyGroups.contentKey(sourceLogId, epoch) ?? null } : null
        },
      },
    })
    // Private content held by a CAS mirror (a host retaining a group's release) reads without a peer.
    const casMirrors = (options.casMirrors ?? []).map(mirror =>
      typeof mirror === 'string' ? createCasMirrorClient(mirror) : mirror)
    if (casMirrors.length > 0) this.content.attachSource('cas-mirror', casMirrorContentSource(casMirrors))
    this.#casApi = new SessionContent({
      cas,
      logId: this.logId,
      store: this.#store,
      prefix: this.#prefix,
      privateLog,
      casMirrors,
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
          signedOperation: opId => this.#facts.signedOperation(opId), partition: request.partition,
          evidence: request.evidence ?? this.#facts.evidenceList(),
          pinnedFrontier: request.pinnedFrontier === undefined ? this.#admission.pinnedFrontier : request.pinnedFrontier,
          ...(request.base === undefined ? {} : { base: request.base }),
          ...(request.throughMs === undefined ? {} : { throughMs: request.throughMs }),
          ...(request.materialized === undefined ? {} : { materialized: request.materialized }),
          ...(request.partition === 'public' ? {} : { forkInitialState: this.#kernels.forkInitialState }),
          sandboxOptions: await this.#kernels.replaySandboxOptions(),
        })
        await publication.finish({ owners: inputOwnership(this.logId, [checkpoint.historyRef, checkpoint.derivation.drvRef, checkpoint.derivation.outputRef]) })
        return checkpoint
      } catch (error) { await publication.abort(); throw error }
    }
    this.observations = new SessionObservations({
      store:this.#store,
      logId: this.logId, session: this, evidence: () => this.#facts.evidenceList(),
      genesis: this.genesis, cas: this.cas,
      sandboxOptions: () => this.#kernels.replaySandboxOptions(),
      publicOperations: () => this.#facts.publicOpsRaw(),
      requiredCoverage: () => {
        const kernel = this.genesis.privateLog ? (this.#kernels.control ?? this.#kernel) : this.#kernel
        const cache = kernel.exportMaterializedCache({ suffix: false })
        return [...cache.frontierOpIds, ...cache.orderOpIds]
      },
      flush,
    })
    this.authority = new SessionAuthority(this)
    this.outbox = new SessionOutbox({ session: this, cas: this.cas, genesis: this.genesis, store: this.#store, prefix: this.#prefix,
      sandboxOptions: () => this.#kernels.replaySandboxOptions(),
      signedOperation: id => this.#facts.signedOperation(id), context: () => this.#kernel.observationContext, flush })
    this.#admission = new SessionAdmission({
      cas: this.cas,
      settlementInputs: scope => this.#facts.settlementInputs(scope),
      hasSettlementInput: input => this.#facts.holdsSettlementInput(input),
      logId: this.logId,
      roster: () => this.#roster.roster(),
      identity: this.device.identity,
      store: this.#store,
      prefix: this.#prefix,
      kernel: () => this.#kernel,
      controlKernel: () => this.#kernels.control ?? this.#kernel,
      onExactEnvelopeAuth: async () => {
        if (!this.genesis.privateLog) return
        this.#facts.enableExactEnvelopeAuthentication()
        await this.#store.put(`${this.#prefix}/consensus-exact-auth`, new Uint8Array([1]))
      },
      replayCheckpoint: this.#replayCheckpoint,
      replayBase: () => this.genesis.privateLog ? this.#controlSnapshots.checkpointBase : this.#snapshots.checkpointBase,
      inputs: () => this.#facts.allKernelInputs(this.#blindHostMode),
      retained: opId => this.#facts.isRetained(opId),
      addEvidence: (evidence, extra) => this.#facts.addEvidence(evidence, extra),
      mergeEvidence: evidence => this.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [], retentions: [], evidence }),
      adoptCheckpoint: async (snapshot, frontier) => {
        check(await this.#snapshots.adoptCheckpoint(snapshot, frontier), 'CHECKPOINT_SNAPSHOT_INVALID')

      },
      submit,
      serial: work => this.#serial(work),
      rematerialize: () => this.#rematerialize(),
      emitFacts: () => this.#facts.emit(),
    })
    this.#author = new OperationAuthor({
      logId: this.logId, privateLog, device: this.device, facts: this.#facts, keyGroups: this.#keyGroups,
      cas: this.cas, executionState: () => this.#kernel.executionState,
      originFloorMs: this.genesis.fork === undefined ? 0n : verifyForkOrigin(this.genesis.fork.origins.at(-1)!).core.authorTimestampMs + 1n,
      frontierFloorMs: () => { const ts = this.#kernel.frontierMaxTimestampMs; return ts > 0n ? ts + 1n : 0n },
      authorityOpIds: () => {
        const kernel = this.#kernel
        return hydrateCasRead(this.cas, () => AUTHORITY_TOPICS.map(topic => kernel.topicLastOpId(topic)).filter((id): id is string => id !== null))
      },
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
    this.#verificationWasiRunners = options.verificationWasiRunners
    this.derivations = new DerivationVerification({
      buildersState: () => (this.#kernels.control ?? this.#kernel).topic('$builders'),
    })
    this.#snapshots = new SessionSnapshots({
      presentLocalCache: options.backgroundReplay === true,
      derivations: this.derivations,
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
      adoptedBaseKey: `${this.#prefix}/${ADOPTED_BASE_KEY}`,
      rejectedBundlesKey: `${this.#prefix}/${REJECTED_SNAPSHOTS_KEY}`,
      ...(options.onSnapshotTrace === undefined ? {} : { onTrace: options.onSnapshotTrace }),
      facts: this.#facts,
      requireOriginalHistory: ids => { for (const id of ids) this.#kernels.observationHistoryMissing.add(id) },
      refreshEvidenceContext: () => this.#refreshEvidenceContext(),
      content: this.#casApi,
      kernel: () => this.#kernel,
      replaceKernel: next => this.#kernels.replace(next),
      newKernel: opts => this.#kernels.newKernel(opts),
      restoreCache: (cache, inputs, options) => this.#kernels.restoreCache('main', cache, inputs, options),
      controlKernel: () => this.#kernels.control,
      onRejected: () => { this.#emitBasisChange(); this.#emitStatus() },
      onPresentationChanged: () => {
        this.#emitChange({kind:'dependency',revision:this.#lastLocalRevision,revisedOpIds:[]})
        this.#emitStatus()
      },
      admission: () => this.#admission.decision,
      defaultKey: epoch => this.#keyGroups.groupKey(DEFAULT_KEY_GROUP, epoch),
      currentDefaultEpoch: () => this.currentEpoch(),
      hasDefaultKeys: () => this.#keyGroups.heldDefaultEpochs > 0,
      hasGroupBindings: () => this.#keyGroups.hasNonDefaultGroups(this.#kernel),
      mainIsControlOnly: () => this.#controlSnapshots.mainIsControlOnly,
    })
    this.#controlSnapshots = new ControlSnapshots({
      importEvidence: async evidence => {
        await this.#facts.ingest({ publicOps: [], encryptedEnvelopes: [], casNodes: [], retentions: [], evidence }, undefined, () => false)
        await this.#refreshEvidenceContext()
      },
      requireOriginalHistory: ids => { for (const id of ids) this.#kernels.observationHistoryMissing.add(id) },
      holdsOperation: id => this.#facts.holdsOp(id),
      replayCheckpoint: this.#replayCheckpoint,
      inputs: () => this.#facts.kernelInputs(true),
      logId: this.logId,
      identity: this.device.identity,
      cas,
      store: this.#store,
      pendingBundleKey: `${this.#prefix}/${PENDING_CONTROL_SNAPSHOT_KEY}`,
      cacheKey: `${this.#prefix}/${CONTROL_CACHE_KEY}`,
      invalidateLocalCache: () => this.#snapshots.invalidateLocalCache(),
      kernels: this.#kernels,
      content: this.#casApi,
      reject: rejection => this.#snapshots.record(rejection),
      derivations: this.derivations,
    })
    if (options.materializedSnapshot !== undefined) this.#snapshots.stageBytes(options.materializedSnapshot)
    this.#storeFeed = new StoreChangeFeed(this.#store, `${this.#prefix}/`, initialSeq, [`${this.#prefix}/materialized-cache`, `${this.#prefix}/${FACT_HEADS_KEY}`, `${this.#prefix}/${PENDING_SNAPSHOT_KEY}`, `${this.#prefix}/${PENDING_CONTROL_SNAPSHOT_KEY}`, `${this.#prefix}/${CONTROL_CACHE_KEY}`, `${this.#prefix}/${ADOPTED_BASE_KEY}`, `${this.#prefix}/${REJECTED_SNAPSHOTS_KEY}`])

    this.forks = new SessionForks({
      logId: this.logId,
      applicationId: this.applicationId,
      genesis: this.genesis,
      blindHostMode: this.#blindHostMode,
      device: this.device,
      cas,
      facts: this.#facts,
      keyGroups: this.#keyGroups,
      snapshots: this.#snapshots,
      controlSnapshots: this.#controlSnapshots,
      sandboxOptions: this.#sandboxOptions,
      sqliteDriver: () => this.#kernels.sqliteDriver,
      kernel: () => this.#kernel,
      isReader: pk => this.isReader(pk),
      topic: name => this.topic(name),
      revision: () => this.revision(),
      opOutcome: opId => this.opOutcome(opId),
      topicLastOpId: topic => this.topicLastOpId(topic),
      flushPending: () => this.#flushPendingMaterialization(),
      serial: work => this.#serial(work),
      replayCheckpoint: this.#replayCheckpoint,
      submit,
      simulate: submission => this.simulate(submission),
      mergeFacts: payload => this.mergeFacts(payload),
      installEpochKey: (epoch, key, group) => this.installEpochKey(epoch, key, group),
      retryMaterialization: () => this.retryMaterialization(),
    })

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
      // These records are checked by open itself; neither is a fact to hydrate or replay.
      if (item.key === genesisKey || item.key === `v2/${knownLogId}/retained-initial-inputs`) continue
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
      let background = options.backgroundReplay === true && !session.#blindHostMode
      if (background && !session.genesis.privateLog) {
        // Public operations may atomically mix control and application changes. If any held
        // operation can change policy, full replay must discover it before choosing the mode.
        for (const input of session.#facts.allKernelInputs(false).values()) {
          await input.load?.()
          if (input.core.historyInclusion !== undefined || input.core.updates.some(update => isControlTopic(update.topic))) { background = false; break }
        }
      }
      if (background) {
        // Establish control from original facts before returning a presentation session.
        // Code and permissions remain verified even though application replay is asynchronous.
        await session.#refreshEvidenceContext()
        await session.#kernels.admitHistory({logId:session.logId,facts:session.#facts,keyGroups:session.#keyGroups,
          admission:session.#admission,roster:session.#roster,
          pullMissing:()=>session.#casApi.pullMissingFromMirrors(session.missingCasDependencies()),hasMirrors:session.#casApi.hasMirrors})
        await session.#snapshots.preparePresentation()
        if (await session.#kernels.ensureSqlite()) session.#kernels.rebuildMain()
        if (session.#canPresentSnapshot()) {
          void session.#scheduleMaterialize().then(() => session.#facts.settleLocalPending(pk => session.isMember(pk))).catch(() => undefined)
          return session
        }
      }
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
        await openedSession.#snapshots.close()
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

  /** Last `#excludedFrontierOps` answer, by the decision and main kernel revision it was computed for. */
  #excludedMemo: { readonly decision: AdmissionDecision; readonly kernel: TopicKernel; readonly restores: number; readonly ops: readonly string[] } | null = null

  /**
   * Ops of the main kernel's frontier that history admission now excludes. Held ops come from the
   * decision itself; adopted ones (never held) are judged against the newest verified checkpoint:
   * once the whole adopted frontier is at or before its `closedThroughMs`, an adopted op it does
   * not include is excluded.
   */
  #excludedFrontierOps(decision: AdmissionDecision): readonly string[] {
    const kernel = this.#kernel
    if (!kernel.hasAdoptedFrontier) return []
    const memo = this.#excludedMemo
    if (memo !== null && memo.decision === decision && memo.kernel === kernel && memo.restores === kernel.cacheRestores) return memo.ops
    const out = new Set<string>()
    for (const opId of decision.excludedOpIds) if (kernel.hasFrontierOp(opId)) out.add(opId)
    // The evaluator's own rule: at or before the closed frontier, an op outside the included set
    // (the union of verified coverage and any pinned frontier) is excluded.
    const closed = decision.closedThroughMs
    if (closed !== null && kernel.adoptedFrontierMaxTimestampMs <= closed) {
      for (const opId of kernel.adoptedFrontierOpIds()) if (!decision.includedOpIds.has(opId)) out.add(opId)
    }
    const ops = [...out].sort()
    this.#excludedMemo = { decision, kernel, restores: kernel.cacheRestores, ops }
    return ops
  }

  get status(): SessionStatus {
    const keyState = this.#computeKeyState()
    const pk = this.identity.publicKey
    const canAuthorControl = !this.#closed && !this.#blindHostMode && (this.isAdministrator(pk) || this.#roster.isPublisher(pk))
    const canAuthorData = !this.#closed && !this.#blindHostMode && this.isWriter(pk) && (keyState === 'public' || keyState === 'ready')
    const defaultEpoch = this.currentEpoch()
    const awaitingKeys = this.genesis.privateLog && !this.#blindHostMode && this.isReader(pk) && defaultEpoch >= 0 && !this.hasEpochKey(defaultEpoch)
    // Only count undecrypted envelopes this device is actually waiting to decrypt (held key not
    // yet applied, on-log lockbox/TreeKEM membership waiting to unseal, or current default epoch
    // while awaiting initial keys). Envelopes from unheld subset key groups, `from-join` pre-join
    // epochs, or forged ciphertexts that already failed every held key are NOT pending catch-up.
    const keysGroups = this.#facts.undecryptedCount > 0 ? this.keysState().groups : null
    const pendingUndecrypted = keysGroups === null ? 0 : this.#facts.countUndecrypted((group, epoch, triedKeys) => {
      if (this.#blindHostMode) return false
      const candidates = this.#keyGroups.candidates(group, epoch)
      if (candidates.length > 0) return candidates.length > triedKeys
      if (awaitingKeys && group === DEFAULT_KEY_GROUP && epoch === defaultEpoch) return true
      const entry = keysGroups[group]?.epochs?.[String(epoch)]
      if (entry === undefined) return false
      return keyedMapGet(entry.boxes, pk) !== undefined ||
        (Array.isArray(entry.activeMembers) && entry.activeMembers.includes(pk))
    })
    const blockingDeps = this.#kernel.pendingDependencies.filter(dep => !dep.startsWith('history/') && !dep.startsWith('excluded/')).length
    const pendingOps = blockingDeps + pendingUndecrypted + (this.#materializeDirty ? 1 : 0)
    // Frontier ops a newer checkpoint excludes wait for a bundle without them (`excluded/<opId>`).
    const excludedFrontier = [...this.#snapshots.excludedFrontierOps.map(opId => `excluded/${opId}`), ...[...this.#kernels.observationHistoryMissing].map(id => `history/${id}`)]
    const pendingDependencies = excludedFrontier.length === 0 ? this.#kernel.pendingDependencies : [...this.#kernel.pendingDependencies, ...excludedFrontier]
    const refutedBindings = findRefutedTopicBindings(this.#controlView().topics)
    const verificationAuditMismatches = [...this.#verificationAuditMismatches.values()]
    const verificationAuditSkipped = [...this.#verificationAuditSkipped.values()]
    const minClientVersion = this.minClientVersion()
    const clientUpgradeRecommended = minClientVersion !== null && compareSemver(this.#clientVersion, minClientVersion) < 0
      ? Object.freeze({ current: this.#clientVersion, minimum: minClientVersion })
      : undefined
    return Object.freeze({
      ...(pendingDependencies.length > 0 ? { pendingDependencies } : {}),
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
      ...(minClientVersion === null ? {} : { minClientVersion }),
      ...(clientUpgradeRecommended === undefined ? {} : { clientUpgradeRecommended }),
      ...(refutedBindings.length > 0 ? { refutedBindings } : {}),
      ...(verificationAuditMismatches.length > 0 ? { verificationAuditMismatches } : {}),
      ...(verificationAuditSkipped.length > 0 ? { verificationAuditSkipped } : {}),
      ...(this.#snapshots.provisional ? { snapshot: 'pending-verification' as const } : {}),
      ...(this.#canPresentSnapshot() ? { presentation: 'provisional' as const } : {}),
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

  member(publicKey: string): MemberRecord | null { return this.#kernels.observationHistoryMissing.size > 0 ? null : this.#roster.member(publicKey) }
  isBlockedAuthor(publicKey: string): boolean { return this.#roster.isBlockedAuthor(publicKey) }
  isMember(publicKey: string): boolean { return this.#kernels.observationHistoryMissing.size === 0 && this.#roster.isMember(publicKey) }
  isReader(publicKey: string): boolean { return this.#kernels.observationHistoryMissing.size === 0 && this.#roster.isReader(publicKey) }
  isWriter(publicKey: string): boolean { return this.#kernels.observationHistoryMissing.size === 0 && this.#roster.isWriter(publicKey) }
  isAdministrator(publicKey: string): boolean { return this.#kernels.observationHistoryMissing.size === 0 && this.#roster.isAdministrator(publicKey) }

  /** Query any standard or custom capability (including `scope:<name>`) against the log's `$admission` reducer. */
  async can(capability: string, actor = this.identity.publicKey): Promise<boolean> {
    if (this.#kernels.observationHistoryMissing.size > 0) return false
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
    const resolve = (t: string): string => resolveTopicName(this.#kernel, t)
    options = {
      ...options,
      ...(options.reducers === undefined ? {} : { reducers: options.reducers.map(resolve) }),
      ...(options.paths === undefined ? {} : { paths: options.paths.map(p => ({ ...p, topic: resolve(p.topic) })) }),
    }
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
   * Heal any admitted reader missing the current epoch's lockbox in `$keys` (concurrent admission +
   * rotation, multisig approvals, late wrapKey addition); the key chain opens every older epoch.
   * As an administrator for every reader, otherwise only for members this identity admitted
   * (`admittedBy`).
   */
  backfillMissingEpochBoxes(options: OpOptions = {}): Promise<number> {
    return this.#keyGroups.backfillMissingEpochBoxes(options)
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
  recordKeyExposures(): Promise<void> { return this.#keyGroups.recordKnownExposures() }

  /** Exact-recipient key delivery permission, without admitting the invited device. */
  async prepareInvitation(input:PrepareInvitationInput & {readonly authority?:ObservationPacket}):Promise<InvitationCapsule> {
    if(input.authority!==undefined)await this.observations.receive(input.authority)
    return this.#keyGroups.prepareInvitation(input)
  }

  /** Verify/decrypt locally, then self-admit under the independent native source policy. */
  async acceptInvitation(capsule:InvitationCapsule,authority?:ObservationPacket):Promise<ApplicationOperation> {
    if(authority!==undefined)await this.observations.receive(authority)
    await this.#keyGroups.openInvitation(capsule)
    const operation=await this.#keyGroups.retainInvitationBoxes(capsule)
    const outcome=await operation.materialized()
    check(outcome.outcome==='accepted','INVITATION_ADMISSION_REJECTED:'+outcome.rejectionCode)
    return operation
  }

  /** Ends pending key receipt permission; independently admitted membership is separate. */
  revokeInvitation(id:string):Promise<ApplicationOperation> {
    return this.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'$admission',input:{action:'revokeReceivePermit',id}}]})
  }

  async prepareReceiveBridge(input:{readonly id:string;readonly source:string;readonly sourceGroup:string;readonly packet:ObservationPacket;readonly groups?:readonly string[]}):Promise<ReceiveBridgeCapsule> {
    const projection = input.sourceGroup === 'recovery' ? {kind:'query',topic:'$admission',input:{kind:'recoveryRecipient'}} :
      {kind:'query',topic:'$keys',input:{kind:'currentEpoch',group:input.sourceGroup}}
    check(input.packet.certificate.source===input.source && canonicalJson(input.packet.certificate.projection as unknown as JsonValue)===canonicalJson(projection),'RECEIVE_BRIDGE_SOURCE_MISMATCH')
    await this.observations.receive(input.packet)
    await this.observations.reconcile()
    const bridge=normalizeReceiveBridge({id:input.id,source:input.source,sourceRecipient:input.packet.certificate.result.value,groups:[...new Set(input.groups??['default'])].sort()})
    await this.#keyGroups.prepareReceiveBridge(bridge)
    return this.exportReceiveBridge(bridge.id)
  }

  /** Owner-process only. Never exports the inbox private key through the Worker API. */
  unlockRecoveryInbox(enrollment:string, publicKey:string, secret:Uint8Array):void {
    this.#keyGroups.unlockRecoveryInbox(enrollment,publicKey,secret)
  }
  lockRecoveryInbox():void { this.#keyGroups.lockRecoveryInbox() }

  async exportReceiveBridge(id:string):Promise<ReceiveBridgeCapsule> {
    check(/^[0-9a-f]{64}$/u.test(id),'RECEIVE_BRIDGE_INVALID')
    const packet=await this.observations.prepare({kind:'query',topic:'$keys',input:{kind:'receiveBridge',id}})
    try {
      const view=packet.certificate.result.value as unknown as ReceiveBridgeView|null
      return {format:'chronolog-receive-bridge/v1',packet,chains:view===null?{}:this.#keyGroups.receiveBridgeChains(view)}
    } catch (error) {
      // The recipient cannot acknowledge a transfer that never left this session.
      if (packet.transfer) await this.observations.releasePrepared(packet.transfer)
      throw error
    }
  }

  /** Target replay authenticates ciphertext; current local authority controls its recipient. */
  async openReceiveBridge(input:{readonly target:string;readonly capsule:ReceiveBridgeCapsule;readonly device:{readonly publicKey:string;readonly wrapKey:string;readonly generation:string}}):Promise<DeviceBridgeCapsule> {
    const {capsule,target,device}=input
    check(capsule?.format==='chronolog-receive-bridge/v1' && capsule.packet.certificate.source===target,'RECEIVE_BRIDGE_TARGET_MISMATCH')
    const verified=await this.observations.verify(capsule.packet),view=verified.certificate.result.value as unknown as ReceiveBridgeView
    const bridge=normalizeReceiveBridge(view?.bridge)
    check(verified.certificate.result.present===true && canonicalJson(verified.certificate.projection as unknown as JsonValue)===canonicalJson({kind:'query',topic:'$keys',input:{kind:'receiveBridge',id:bridge.id}}),'RECEIVE_BRIDGE_PROJECTION_MISMATCH')
    check(bridge.source===this.logId && view.live===true,'RECEIVE_BRIDGE_UNAVAILABLE')
    const query={kind:'authorized' as const,...device,target,capability:view.capability}
    check(await this.authority.query(query)===true,'RECEIVE_BRIDGE_DEVICE_UNAUTHORIZED')
    const keys=await this.#keyGroups.rewrapReceiveBridge(target,view,capsule.chains,device)
    return {...keys,authority:await this.authority.prepare(query)}
  }

  async acceptReceiveBridge(capsule:DeviceBridgeCapsule):Promise<ApplicationOperation> {
    const permit=normalizeReceivePermit(capsule.permit)
    check(Array.isArray(capsule.exposures) && capsule.exposures.length>=permit.epochs.length && capsule.exposures.length<=4096,'RECEIVE_BRIDGE_EXPOSURE_LIMIT')
    check(capsule.authority.certificate.source===permit.source,'RECEIVE_BRIDGE_SOURCE_MISMATCH')
    await this.observations.receive(capsule.authority)
    await this.observations.reconcile()
    const exposures=verifiedKeyExposures(capsule.exposures,this.logId)
    check(exposures.length>=permit.epochs.length && exposures.every(x=>x.payload.recipient.publicKey===permit.publicKey && x.payload.recipient.wrapKey===permit.wrapKey) && permit.epochs.every(e=>exposures.some(x=>x.payload.group===e.group && x.payload.keyCommitment===e.keyCommitment && x.payload.mailboxVerifyKey===e.mailboxVerifyKey)),'RECEIVE_BRIDGE_EXPOSURE_MISSING')
    await this.mergeFacts({publicOps:[],encryptedEnvelopes:[],casNodes:[],retentions:[],evidence:capsule.exposures})
    await this.#keyGroups.openReceiveBridge(capsule,exposures)
    const operation=await this.#keyGroups.retainInvitationBoxes({format:'chronolog-invitation-capsule/v1',logId:this.logId,permit,boxes:capsule.boxes})
    check((await operation.materialized()).outcome==='accepted','RECEIVE_BRIDGE_ADMISSION_REJECTED')
    return operation
  }

  revokeReceiveBridge(id:string):Promise<ApplicationOperation> {
    return this.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'$keys',input:{action:'revokeReceiveBridge',id}}]})
  }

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

  /** Advisory minimum Chronolog outer-shell SemVer declared on `$admission.minClientVersion`, or null when unset. */
  minClientVersion(): string | null {
    const adm = this.#controlView().topics.$admission as { readonly minClientVersion?: unknown } | undefined
    const v = adm && typeof adm === 'object' ? adm.minClientVersion : undefined
    return isValidSemver(v) ? v : null
  }

  /** Set (or with `null`, clear) the advisory minimum Chronolog outer-shell SemVer on `$admission`. */
  setMinClientVersion(version: string | null, options: OpOptions = {}): Promise<ApplicationOperation> {
    if (version !== null && !isValidSemver(version)) throw new Error('INVALID_CLIENT_VERSION')
    return this.submit({
      visibility: 'public',
      awaitMaterialized: true,
      ...opFields(options),
      updates: [{ topic: '$admission', input: { action: 'setMinClientVersion', version } }],
    })
  }

  /** Self-service member wrap-key rotation (post-quantum ML-KEM-768 `wrapKey`). */
  rotateWrapKey(options: { readonly wrapKey?: string; } & OpOptions = {}): Promise<ApplicationOperation> {
    const wrapKey = options.wrapKey ?? this.device.wrapKey.publicKey
    return this.submit({
      visibility: 'public',
      awaitMaterialized: true,
      ...opFields(options),
      updates: [{ topic: '$admission', input: { action: 'rotateWrapKey', wrapKey, } }],
    })
  }

  /**
   * Selective per-recipient encryption: encrypts a JSON value or raw bytes to a chosen subset of
   * members (by publicKey resolved from `$admission`, or explicit ML-KEM-768 wrapKey).
   */
  sealFor(
    recipients: readonly (string | { readonly publicKey: string; readonly wrapKey?: string; })[],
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
  #publicGroups: KeyGroups['api'] | undefined
  get groups(): KeyGroups['api'] {
    return this.#publicGroups ??= {
      ...this.#keyGroups.api,
      installKey: (group, epoch, key, options) => {
        const ownedKey = new Uint8Array(key), registry = options?.registry
        return this.#serial(async () => {
          try {
            await this.#keyGroups.installEpochKey(epoch, ownedKey, group, registry)
            await this.#rematerialize()
          } finally { ownedKey.fill(0) }
        })
      },
    }
  }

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
      return syncStoreChanges(this.#storeFeed, this.#store, {
        holds: key => this.#holdsStoreKey(key),
        indexCas: entry => { this.cas.indexPersistedEntry(entry, { verifyHash: false }) },
        ingest: entry => this.#ingestStoreEntry(entry, FACTS_SOURCE_STORE),
        materialize: async () => {
          await this.#rematerialize()
          this.#facts.emit()
        },
      })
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
    if (this.genesis.privateLog && logKeys.includes(`${prefix}consensus-exact-auth`)) {
      this.#facts.enableExactEnvelopeAuthentication()
    }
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
    // The cache reader acquires the current pointer and its graph under a retention revision.
    // Do not fetch a stale copy here first: it cannot be reused across that ownership fence.
    await this.#snapshots.hydrateLocalCache()
    for (const entry of await read(items.filter(i => i.key === headsKey || i.key === packsKey).map(i => i.key))) {
      if (entry.key === packsKey) this.#facts.adoptPacks(entry.value, { defer: true })
      else { try { heads = decodeFactHeads(entry.value) } catch { /* rebuilt below */ } }
    }
    const logIds = new Map<string, Uint8Array>([[this.logId, hexToBytes(this.logId)]])
    const covered = new Map<string, { readonly order: KernelOperationOrder; readonly operationId: string }>()
    const authors = new Map<string, Uint8Array>()
    for (const o of this.#snapshots.pendingLocalOutcomes) {
      let author = authors.get(o.author)
      if (author === undefined) {
        if (!isSigningPublicKeyHex(o.author)) continue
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
        if (!this.#facts.requireExactEnvelopeAuthentication && head !== undefined && held !== undefined && held.order.visibility === 'encrypted') {
          this.#facts.holdStoredEnvelope(digest, head, held)
          continue
        }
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
    if (rest === 'observation-history') {
      const ids = decodeRecord<unknown>(entry.value)
      if (Array.isArray(ids) && ids.every(id => typeof id === 'string' && /^[0-9a-f]{64}$/u.test(id))) {
        for (const id of ids) this.#kernels.observationHistoryMissing.add(id as string)
        this.#observationHistoryKey = JSON.stringify([...this.#kernels.observationHistoryMissing].sort())
      }
      return false
    }
    if (rest === 'materialized-cache') { await this.#snapshots.hydrateLocalCache(); return false }
    if (rest === PENDING_SNAPSHOT_KEY) { this.#snapshots.restagePendingBundle(entry.value); return false }
    if (rest === PENDING_CONTROL_SNAPSHOT_KEY) { this.#controlSnapshots.restagePendingBundle(entry.value); return false }
    if (rest === CONTROL_CACHE_KEY) { await this.#controlSnapshots.hydrateOwn(entry.value); return false }
    if (rest === ADOPTED_BASE_KEY) { await this.#snapshots.hydrateAdoptedBase(entry.value); return false }
    if (rest === REJECTED_SNAPSHOTS_KEY) { this.#snapshots.hydrateRejectedBundles(entry.value); return false }
    if (this.#admission.hydrate(rest, entry.value)) return this.#admission.pinnedFrontier !== null
    return this.#facts.ingestStoreEntry(rest, entry.value, source)
  }

  // ---- reads ----

  /** A topic's state; a key-group topic also answers to its plain name (`topic-names.ts`). */
  topic(name: string): JsonValue | null {
    if (this.#kernels.observationHistoryMissing.size > 0) return null
    return this.#kernel.topic(resolveTopicName(this.#kernel, name))
  }

  /** The stored name of an application topic as this replica resolves it (`journal` -> `g.<group>.journal`). */
  resolveTopic(name: string): string {
    return resolveTopicName(this.#kernel, name)
  }

  /** Plain topic names resolved to their key-group topics (`TOPIC_AMBIGUOUS` when two held groups define one). */
  #resolveUpdates<T extends { readonly updates: readonly TopicUpdate[] }>(input: T): T {
    const topics = this.#kernel
    let changed = false
    const updates = input.updates.map(u => {
      const topic = resolveTopicName(topics, u.topic)
      if (topic === u.topic) return u
      changed = true
      return { ...u, topic }
    })
    return changed ? { ...input, updates } : input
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
    const task = this.#tail.then(async () => {
      if (this.#closed) throw new Error('SESSION_CLOSED')
      await this.#factsLock.acquire()
      this.#serialHoldsFacts = true
      try {
        return await work()
      } finally {
        this.#serialHoldsFacts = false
        this.#factsLock.release()
      }
    })
    this.#tail = task.catch(() => undefined)
    return task
  }

  /**
   * Run kernel materialization with fact ingestion allowed meanwhile: kernels read only the inputs
   * they were given (and held facts, which ingestion only adds to), so ingestion cannot change
   * this pass; what it adds is folded by the next one.
   */
  async #whileMaterializing<T>(work: () => Promise<T>): Promise<T> {
    if (!this.#serialHoldsFacts) return work()
    this.#serialHoldsFacts = false
    this.#factsLock.release()
    try {
      return await work()
    } finally {
      await this.#factsLock.acquire()
      this.#serialHoldsFacts = true
    }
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

  /**
   * For reads: wait for pending materialization as `#flushPendingMaterialization` does, unless a
   * single reducer call has been running for `LONG_CALL_READ_MS` on a reducer worker. Then the read
   * answers from the last committed state (coherent: the kernel commits a pass atomically), so a
   * long call never blocks queries (docs/KERNEL_WORKER.md).
   */
  async #settleForRead(): Promise<void> {
    this.#assertObservationHistory()
    const host = this.#reducerHost
    if (host?.callRunningFor === undefined || (this.#materializePromise === null && !this.#materializeDirty)) {
      await this.#flushPendingMaterialization()
      this.#assertObservationHistory()
      return
    }
    let timer: ReturnType<typeof setTimeout> | undefined
    const long = new Promise<void>(resolve => {
      const check = (): void => {
        const running = host.callRunningFor?.() ?? null
        if (running !== null && running >= LONG_CALL_READ_MS) { resolve(); return }
        timer = setTimeout(check, running === null ? LONG_CALL_READ_MS : Math.max(10, LONG_CALL_READ_MS - running))
      }
      check()
    })
    try {
      await Promise.race([this.#flushPendingMaterialization(), long])
      this.#assertObservationHistory()
    } finally {
      clearTimeout(timer)
    }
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
    if (this.#kernels.observationHistoryMissing.size > 0) return
    // Packed ops a rewind put back into the suffix are stored individually again first, so the
    // cache persisted next finds every suffix op under its own key on the next open.
    await this.#facts.storeUnpacked()
    await this.#snapshots.persistLocal(this.#lastLocalRevision.digest)
    await this.#controlSnapshots.persistOwn().catch(() => undefined)
    await this.#packFolded()
    await this.#autoCollect()
  }

  /**
   * `autoGc`: collect once the CAS wrote more than the threshold (or the live set's size at the
   * last collection, at 4 KiB a node) since the last one, so the store holds O(live state) CAS
   * whatever the op count. Runs inside `#serial` right after the cache persisted, so the persisted
   * cache names exactly the state the GC roots keep.
   */
  async #autoCollect(): Promise<void> {
    if (this.#autoGcBytes === null || this.#closed || this.#settling !== null || this.#settlingControl !== null) return
    const since = this.cas.bytesWritten - this.#gcMark.written
    if (since < Math.max(this.#autoGcBytes, this.#gcMark.kept * 4096)) return
    // Nodes written since the last collection are spared (pulled dependencies of a pending op, a
    // package or key tree an op is about to name): they are collected next time if still unused.
    try { await this.#collectNow({ spareRecent: true }) } catch { /* best effort: an explicit collection may be running */ }
  }

  async #collectNow(options: { readonly spareRecent?: boolean } = {}): Promise<{ readonly kept: number; readonly deleted: number }> {
    const roots = new Set<string>([...standardModuleHashes(), ...this.#facts.packHashes])
    for (const root of this.#kernels.gcRoots()) roots.add(root)
    for (const root of this.#snapshots.coverageRoots) roots.add(root)
    for (const base of [this.#snapshots.replayBase, this.#controlSnapshots.replayBase]) {
      if (base !== null) { roots.add(parseCasRef(base.drvRef)); roots.add(parseCasRef(base.outputRef)) }
    }
    // Admission re-reads every verified checkpoint's coverage; the next frontier closes from the
    // latest checkpoint's output. Older derivations (and the history they reach) may go.
    const decision = this.#admission.decision
    for (const { payload } of decision.verifiedEvidence) if (hasCheckpointCoverage(payload)) roots.add(parseCasRef(payload.coverageRef))
    const latest = decision.latestCheckpoint?.payload
    if (hasCheckpointCoverage(latest)) roots.add(parseCasRef(latest.derivation.outputRef))
    const written = this.cas.bytesWritten
    const result = await this.cas.collectGarbage(roots, options)
    this.#gcMark = { written, kept: result.kept }
    return result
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

  #emittingStatus = false
  #statusAgain = false

  /**
   * Hand every status listener the current status. Re-entry safe: a listener that changes the
   * status synchronously (`setStatusExtension`) does not start a nested notice, which would hand
   * the listeners after it the newer status and then the older outer one. It marks the running
   * notice stale instead, and the notice runs again with a fresh status, so the last status every
   * listener received is the latest. Passes are capped, so a listener that changes the status on
   * every notice cannot loop forever.
   */
  #emitStatus(): void {
    if (this.#emittingStatus) { this.#statusAgain = true; return }
    this.#emittingStatus = true
    try {
      for (let pass = 0; pass < 32; pass++) {
        this.#statusAgain = false
        const snap = this.status
        for (const listener of [...this.#statusListeners]) {
          try { listener(snap) } catch { /* isolate observer */ }
        }
        if (!this.#statusAgain) break
      }
    } finally {
      this.#emittingStatus = false
      this.#statusAgain = false
    }
  }

  /**
   * What reads and access decisions rest on now (`MaterializedRevision.basis`). Settling,
   * rejecting or re-judging a snapshot bundle changes it without changing the digest, while
   * membership and keys can change (the control view moves from this replica's own control
   * replay to the main kernel), so it is part of the readable revision.
   */
  #basis(): RevisionBasis {
    const state = 'replayed' as const
    const control = 'replayed' as const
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

  /** True while a received snapshot awaits independent replay. Only presentation may use it. */
  get snapshotProvisional(): boolean { return this.#snapshots.provisional }

  #canPresentSnapshot(): boolean {
    if (this.#closed || this.#blindHostMode || this.#snapshots?.candidate == null) return false
    const topic = this.#controlView().topic('$admission')
    const policy = topic !== null && typeof topic === 'object' && !Array.isArray(topic) && 'admission' in topic ? topic.admission : topic
    const mode = policy !== null && typeof policy === 'object' && 'mode' in policy ? policy.mode : null
    if (mode === 'paranoid' || mode === 'strict') return false
    return !this.genesis.privateLog || this.isReader(this.identity.publicKey) && this.hasEpochKey(this.currentEpoch())
  }

  /** The latest `snapshot_rejected` reports (also in `status.snapshotRejections`). */
  get snapshotRejections(): readonly SnapshotRejection[] { return this.#snapshots.rejections }

  /** Mismatches discovered locally when re-deriving active `$reducers.topics[*].verifications` entries. */
  get verificationAuditMismatches(): readonly TopicVerificationAuditMismatch[] {
    return [...this.#verificationAuditMismatches.values()]
  }

  /** Active `$reducers.topics[*].verifications` entries that auditing could not run (e.g. missing WASI runner or salt key). */
  get verificationAuditSkipped(): readonly TopicVerificationAuditSkip[] {
    return [...this.#verificationAuditSkipped.values()]
  }

  /**
   * Locally re-derive active `$reducers.topics[*].verifications` derivations (off the consensus
   * fast path). Every verifiable entry is independently recomputed.
   * Uses the session's own epoch keys for salted inputs and any configured `verificationWasiRunners`
   * by default, reporting any entries that could not be audited in `verificationAuditSkipped`.
   */
  async auditTopicVerifications(options: {
    readonly wasiRunners?: Readonly<Record<string, WasiDerivationRunner>>
    readonly saltKeys?: DerivationSaltKeys
    readonly onlyUnseen?: boolean
  } = {}): Promise<readonly TopicVerificationAuditMismatch[]> {
    if (this.#closed) return []
    const reducers = this.#controlView().topics.$reducers as {
      readonly topics?: Readonly<Record<string, { readonly verifications?: Readonly<Record<string, { readonly drvRef?: string; readonly outputRef?: string }>> }>>
    } | undefined
    const topics = reducers?.topics
    if (topics === undefined || topics === null || typeof topics !== 'object') return []
    const wasiRunners = options.wasiRunners ?? this.#verificationWasiRunners
    const saltKeys: DerivationSaltKeys = options.saltKeys ?? ((group, epoch) => this.#keyGroups.groupKey(group, epoch))
    const mismatches: TopicVerificationAuditMismatch[] = []
    let changed = false
    const recordSkip = (key: string, skip: TopicVerificationAuditSkip): void => {
      const prev = this.#verificationAuditSkipped.get(key)
      if (prev === undefined || prev.reason !== skip.reason) {
        this.#verificationAuditSkipped.set(key, skip)
        changed = true
      }
    }
    const clearSkip = (key: string): void => {
      if (this.#verificationAuditSkipped.delete(key)) changed = true
    }

    for (const [topic, binding] of Object.entries(topics)) {
      const verifs = binding?.verifications
      if (verifs === undefined || verifs === null || typeof verifs !== 'object') continue
      for (const [specId, vref] of Object.entries(verifs)) {
        if (typeof vref?.drvRef !== 'string' || typeof vref?.outputRef !== 'string') continue
        const key = `${topic}\0${specId}\0${vref.drvRef}\0${vref.outputRef}`
        if (options.onlyUnseen === true && this.#auditedVerificationKeys.has(key)) continue
        const drvHash = tryParseCasRef(vref.drvRef)
        if (drvHash === null) continue
        const drvNode = await this.cas.get(drvHash, 'public')
        if (drvNode === null) {
          recordSkip(key, { topic, specId, drvRef: vref.drvRef, reason: 'missing_dependency' })
          continue
        }
        let drv: ReturnType<typeof decodeDerivationNode>
        try { drv = decodeDerivationNode(drvNode.bytes) } catch { continue }
        if (!drv.verifiable) continue
        if (drv.profile === 'wasi-cas-v1' && wasiRunners?.[drv.fn] === undefined && wasiRunners?.['*'] === undefined) {
          recordSkip(key, { topic, specId, drvRef: vref.drvRef, reason: 'wasi_runner_missing' })
          continue
        }
        try {
          const ev = await this.evaluateDerivation(vref.drvRef, {
            skipMemo: true,
            ...(wasiRunners === undefined ? {} : { wasiRunners }),
            saltKeys,
          })
          this.#auditedVerificationKeys.add(key)
          clearSkip(key)
          if (ev.outputRef !== vref.outputRef) {
            const mismatch: TopicVerificationAuditMismatch = {
              topic,
              specId,
              drvRef: vref.drvRef,
              expectedOutputRef: vref.outputRef,
              actualOutputRef: ev.outputRef,
            }
            mismatches.push(mismatch)
            if (!this.#verificationAuditMismatches.has(key)) {
              this.#verificationAuditMismatches.set(key, mismatch)
              changed = true
            }
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err)
          const reason: TopicVerificationAuditSkip['reason'] = msg.includes('DRV_SALT_KEY')
            ? 'salt_key_missing'
            : (msg.includes('MISSING_DEPENDENCY') || msg.includes('_MISSING:'))
              ? 'missing_dependency'
              : 'error'
          recordSkip(key, { topic, specId, drvRef: vref.drvRef, reason })
        }
      }
    }
    if (changed) this.#emitStatus()
    return mismatches
  }

  #maybeAuditVerifications(): void {
    if (this.#closed || this.#blindHostMode) return
    if (this.#auditingVerifications !== null) {
      this.#auditVerificationsDirty = true
      return
    }
    this.#auditVerificationsDirty = false
    const running = this.auditTopicVerifications({ onlyUnseen: true }).then(() => undefined, () => undefined)
    this.#auditingVerifications = running
    void running.finally(() => {
      if (this.#auditingVerifications === running) {
        this.#auditingVerifications = null
        if (this.#auditVerificationsDirty && !this.#closed) {
          this.#auditVerificationsDirty = false
          this.#maybeAuditVerifications()
        }
      }
    })
  }

  /** Sign a `kind: 'verify'` `chronolog-attestation/v1` claim with this device's identity key. */
  async signVerificationClaim(
    drvRef: string,
    outputRef: string,
    runtime = 'chronolog-verify/v1',
  ): Promise<SignedClaim<'verify'>> {
    return signClaim({
      kind: 'verify',
      drvRef,
      outputRef,
      runtime,
    }, this.device.identity.publicKey, this.device.identity.privateKey)
  }

  /**
   * Independently replay a pending snapshot candidate's covered original operations on a separate
   * kernel and compare. A mismatching candidate is discarded and reported; verified live state
   * remains derived from this replica's original facts.
   */
  async auditSnapshot(): Promise<'confirmed' | 'rejected' | 'incomplete' | 'none'> {
    await this.#flushPendingMaterialization()
    // A pending candidate may already be replaying in the background; that settlement decides the outcome.
    const rejectedBefore = this.#snapshots.rejected, pendingBefore = this.#snapshots.provisional
    try { await this.#settling } catch { /* the background settlement failed: audit here */ }
    if (this.#snapshots.rejected > rejectedBefore) return 'rejected'
    if (pendingBefore && !this.#snapshots.provisional) return 'confirmed'
    if (this.#controlSnapshots.provisional) return this.#auditControlSnapshot()
    if (!this.#snapshots.provisional) return 'none'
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
    return this.#snapshots.provisional ? 'incomplete' : 'confirmed'
  }

  /** Snapshot candidates this replica rejected because independent replay disagreed. */
  get rejectedSnapshots(): number { return this.#snapshots.rejected }

  /** Number of local materialized caches accepted after checking retained original facts. */
  get materializedCacheHits(): number { return this.#snapshots.cacheHits }

  /**
   * Retry independent verification of a pending snapshot after reconciling missing inputs.
   * Re-materialize held facts without replacing the live kernel with candidate state.
   */
  async settleProvisionalSnapshot(): Promise<boolean> {
    try { await this.#settling } catch { /* the background settlement failed: settle here */ }
    try { await this.#settlingControl } catch { /* the background settlement failed: settle here */ }
    const decided = await this.#serial(async (): Promise<boolean | null> => {
      if (this.#controlSnapshots.provisional) {
        // A pending candidate has never supplied live state. Retry from held facts without
        // resetting the independently replayed kernel while concurrent reads are served.
        await this.#rematerialize()
        return true
      }
      if (!this.#snapshots.provisional) return false
      await this.#rematerialize()
      return null
    })
    if (decided !== null) return decided
    // Materialization may have started candidate verification once every covered original is held.
    // Let that independent replay finish before deciding whether another materialization is needed.
    try { await this.#settling } catch { /* the background settlement failed: settle here */ }
    return this.#serial(async () => {
      if (!this.#snapshots.provisional) return false
      await this.#rematerialize()
      return true
    })
  }

  /**
   * What a bundle of the current state would add to one this session exported earlier (C2): the
   * changed CAS pages and bytes since `sinceStateRoot` (a Merkle diff that skips shared subtrees),
   * and the frontier's own encoded size. Lets a checkpoint writer price an upload by what changed.
   */
  async snapshotDelta(sinceStateRoot: string | null = null): Promise<SnapshotDelta | null> {
    await this.#flushPendingMaterialization()
    return this.#serial(() => this.#snapshots.delta(sinceStateRoot))
  }

  /**
   * Export this replica's independently replayed state as a signed v6 snapshot candidate, with
   * reachable CAS nodes unless omitted and an optional replay derivation. Private bodies are
   * encrypted under the current default epoch key; headers remain readable to blind hosts.
   * Receivers independently replay original facts before treating the candidate as verified state.
   */
  async exportMaterializedSnapshot(options: { readonly includeReachableCas?: boolean; readonly minOps?: number; readonly includeDerivation?: boolean } = {}): Promise<Uint8Array | null> {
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

  // ---- control snapshots (control-snapshot.ts) ----

  /** Pending public-control snapshot verification, or null (`status.controlSnapshot`). */
  get controlSnapshot(): ControlSnapshotState | null { return this.#controlSnapshots.state }

  /**
   * Export this replica's public control state as a control bundle sealed by this device (private
   * full replicas): no replay, the control kernel already holds it. Null when there is nothing
   * verified to share (a provisional control bundle in use, missing dependencies, history
   * admission that excludes public ops) or fewer than `minOps` control ops.
   */
  async exportControlSnapshot(options: { readonly includeReachableCas?: boolean; readonly minOps?: number; readonly includeDerivation?: boolean } = {}): Promise<Uint8Array | null> {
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
   * Stage a control snapshot candidate. True means its envelope was accepted for verification;
   * it never supplies reads or permissions until the original public operations replay.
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
    return this.#controlSnapshots.provisional ? 'incomplete' : 'confirmed'
  }

  /**
   * Durably stage a snapshot candidate and schedule independent original-fact replay. True means
   * the candidate was accepted for verification, not that it supplies verified state or permissions.
   */
  importMaterializedSnapshot(bytes: Uint8Array): Promise<boolean> {
    return this.#serial(async () => {
      if (!await this.#snapshots.stage(bytes)) return false
      await this.#snapshots.preparePresentation()
      // Import acknowledges a durable candidate. Replay is independent of first presentation.
      void this.#scheduleMaterialize().catch(() => undefined)
      return true
    })
  }

  // ---- materialization ----

  /**
   * Verify a snapshot candidate once every covered signed operation is held. Its isolated
   * prefix replay never replaces the live kernel, which may already contain later operations.
   */
  #maybeSettleSnapshot(): void {
    if (this.#settling !== null || this.#closed || !this.#snapshots.provisional) return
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

  #observationHistoryKey = '[]'

  async #refreshEvidenceContext(): Promise<void> {
    await this.#kernels.refreshObservations(this.logId, this.#facts)
    const missing = [...this.#kernels.observationHistoryMissing].sort()
    const key = JSON.stringify(missing)
    if (key !== this.#observationHistoryKey) {
      await this.#store.put(`${this.#prefix}/observation-history`, encodeRecord(missing), { durability: 'strict' })
      this.#observationHistoryKey = key
    }
    if (missing.length > 0) this.#roster.clear()
  }

  #assertObservationHistory(): void {
    check(this.#kernels.observationHistoryMissing.size === 0, 'REPLAY_HISTORY_UNAVAILABLE')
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
    const factCountAtStart = this.#facts.publicOpCount + this.#facts.envelopeCount

    try {
      await this.#refreshEvidenceContext()
      if (this.#kernels.observationHistoryMissing.size > 0) {
        this.#materializationError = 'REPLAY_HISTORY_UNAVAILABLE'
        this.#lastLocalRevision = toMaterializedRevision(this.#kernel.revision('local'), this.#basis())
        this.#lastFinalRevision = null
        this.#finalDecision = null
        this.#emitChange({ kind: 'dependency', revision: this.#lastLocalRevision, revisedOpIds: [] })
        this.#emitStatus()
        return
      }
      await this.#controlSnapshots.restorePending()
      const { control, all: heldInputs, rewrapped } = await this.#kernels.admitHistory({
        logId: this.logId,
        facts: this.#facts,
        keyGroups: this.#keyGroups,
        admission: this.#admission,
        roster: this.#roster,
        pullMissing: () => this.#casApi.pullMissingFromMirrors(this.missingCasDependencies()),
        hasMirrors: this.#casApi.hasMirrors,
        onControlReset: () => this.#controlSnapshots.controlReset(),
        whileMaterializing: work => this.#whileMaterializing(work),
      })
      const decision = this.#admission.decision
      if (this.genesis.privateLog && !this.#facts.requireExactEnvelopeAuthentication &&
          this.#admission.consensusPartitions().some(s => s.contract.partition === 'log' || (typeof s.contract.partition === 'object' && s.contract.partition.kind === 'group'))) {
        this.#facts.enableExactEnvelopeAuthentication()
        await this.#store.put(`${this.#prefix}/consensus-exact-auth`, new Uint8Array([1]))
      }
      // A newer checkpoint excludes ops the adopted frontier covers. With their history held the
      // exact replay drops them; otherwise the frontier waits for a bundle without them.
      const excludedAdopted = this.#excludedFrontierOps(decision)
      if (excludedAdopted.length > 0 && this.#kernel.frontierHeld(opId => this.#facts.holdsOp(opId))) {
        this.#kernels.replace(this.#kernels.newKernel())
        this.#snapshots.markExcludedFrontier([])
      } else {
        this.#snapshots.markExcludedFrontier(excludedAdopted)
      }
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

      const held = (opId: string): boolean => this.#facts.holdsOp(opId)
      if (await this.#kernels.ensureSqlite(control.topic('$reducers'), control.topic('$mounts')) && this.#kernels.sqliteDriver !== undefined) {
        this.#kernels.rebuildMain()
      }
      const settlementBatchesOpt = (): { readonly settlementBatches?: readonly KernelSettlementBatch[] } => {
        if (interpretationMode(this.genesis) !== 'append-only') return {}
        const active = decision.settlements
        if (active === undefined || active.size === 0) return {}
        const batches = this.#facts.resolveSettlementBatches(active, this.#blindHostMode)
        return batches === undefined ? {} : { settlementBatches: batches }
      }
      const appendBatches = settlementBatchesOpt()
      // Snapshot bundles (host-cached, peer-supplied, checkpoint) and the sealed local cache.
      await this.#snapshots.beforeMaterialize(allByOpId, eligibleLocal, appendBatches.settlementBatches === undefined ? undefined : appendBatches)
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
      const rewind = (error: unknown): boolean => error instanceof Error && error.message === 'KERNEL_FRONTIER_REWIND'
      // Parking: the kernel rests on an adopted snapshot frontier whose history this replica does
      // not hold, so ops that may sort before it wait as `history/<opId>` dependencies.
      let park = this.#parkFor === this.#kernel && this.#parkFacts === this.#facts.publicOpCount + this.#facts.envelopeCount
      const parkOptions = (): { readonly parkBeforeFrontier?: true; readonly settlementBatches?: readonly KernelSettlementBatch[] } =>
        ({ ...(park ? { parkBeforeFrontier: true } : {}), ...appendBatches })
      const materialize = async (options?: Parameters<TopicKernel['materialize']>[1]): Promise<Awaited<ReturnType<TopicKernel['materialize']>>> => {
        let replayOptions = options === undefined && appendBatches.settlementBatches !== undefined ? appendBatches : options
        return this.#kernels.withSupportedRuntime(
          () => this.#whileMaterializing(() => this.#kernel.materialize(eligibleLocal, replayOptions)),
          () => {
            this.#kernels.rebuildMain()
            park = false
            everyOp()
            this.#packedMode = packedFolded
            replayOptions = parkOptions()
          },
        )
      }
      try {
        localResult = await materialize({ ...folded, ...parkOptions() })
      } catch (error) {
        if (!rewind(error)) throw error
        if (this.#kernel.hasAdoptedFrontier && !this.#kernel.frontierHeld(held)) {
          // An op sorts before an adopted snapshot frontier this replica cannot replay: keep the
          // frontier (the trusted checkpoint) and park the op until history or a newer checkpoint
          // arrives, instead of rebuilding from genesis plus the few ops held.
          park = true
          try {
            localResult = await materialize({ ...folded, parkBeforeFrontier: true, ...appendBatches })
          } catch (again) {
            if (!rewind(again)) throw again
            this.#kernels.rebuildMain()
            everyOp()
            localResult = await materialize({ parkBeforeFrontier: true, ...appendBatches })
          }
        } else {
          // An op sorts before state folded into a snapshot frontier: drop the frontier and replay
          // every op this replica holds (deterministic order wins over bootstrap speed).
          park = false
          this.#kernels.replace(this.#kernels.newKernel())
          everyOp()
          localResult = await materialize()
        }
      }
      const foldedNow = this.#kernel.frontierOrderLength > 0 ? folded : undefined
      if (localResult.pendingDependencies.some(dep => !dep.startsWith('history/')) && this.#casApi.hasMirrors) {
        if (await this.#casApi.pullMissingFromMirrors(this.missingCasDependencies()) > 0) localResult = await materialize({ ...foldedNow, ...parkOptions() })
      }
      if (await this.#kernels.needsRebuild(this.#kernel.topic('$reducers'))) {
        // Rebuild with the prepared runtime and independently replay every original fact.
        const rebuilt = this.#kernels.newKernel()
        everyOp()
        localResult = await this.#whileMaterializing(() => rebuilt.materialize(eligibleLocal, appendBatches))
        this.#kernels.replace(rebuilt)
        park = false
      }
      this.#parkFor = park && localResult.skippedOpIds.length > 0 ? this.#kernel : null
      // Facts ingested while the kernel ran are not part of this pass.
      this.#parkFacts = factCountAtStart
      // While a snapshot is provisional, roles come from this replica's own control replay.
      await this.#roster.refresh(this.#controlView())
      // Keys of private groups live in encrypted registry topics, so they open only after the main
      // fold; envelopes they unlock decrypt in the next pass, which must therefore run.
      const unlockedPrivate = await this.#keyGroups.unsealAvailable(this.#kernel)
      this.#lastLocalRevision = toMaterializedRevision(localResult.revision, this.#basis())

      // Debounce local cache persistence (off the critical write path; flushed on close).
      if (
        localResult.pendingDependencies.every(dep => dep.startsWith('history/')) &&
        (eligibleLocal.length > 0 || this.#kernel.frontierOrderLength > 0) &&
        localResult.revision.digest !== this.#snapshots.lastPersistedDigest
      ) {
        this.#scheduleCachePersist()
      }

      const finalKernel = await this.#whileMaterializing(() => this.#kernels.materializeFinal(allByOpId.values(), decision, this.#facts))
      this.#finalDecision = finalKernel === null && (decision.settlements === undefined || decision.settlements.size === 0) ? null : decision
      this.#lastFinalRevision = finalKernel === null ? null : toMaterializedRevision(finalKernel.revision('final'), this.#basis())
      if (this.#cachedSignalPolicy !== null && this.#cachedSignalPolicy.stateRoot !== this.#lastLocalRevision.digest) {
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
      this.#emitBasisChange()
      this.#emitStatus()
      if (rewrapped) this.#facts.emit()
      if (unlockedPrivate && this.#facts.undecryptedCount > 0) void this.#scheduleMaterialize().catch(() => undefined)
      this.#maybeSettleSnapshot()
      this.#maybeSettleControl()
      this.#maybeAuditVerifications()
      this.observations.maintain(this.#kernel.observationContext)
    } catch (error) {
      this.#materializationError = error instanceof Error ? error.message : String(error)
      this.#emitStatus()
      throw error
    }
  }

  async #resolveSignalPolicy(author: string): Promise<{ readonly rules: readonly AuthorSignalRule[] }> {
    if (this.#kernels.observationHistoryMissing.size > 0) return { rules: [] }
    const stateRoot = this.#lastLocalRevision.digest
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

  /** Author a deliberate new submission durably before delivery; materialization never rewrites intent. */
  async submit(input: ApplicationSubmission): Promise<ApplicationOperation> {
    this.#assertObservationHistory()
    input = this.#resolveUpdates(input)
    const encrypted=this.genesis.privateLog && (input.visibility==='encrypted' || (input.visibility===undefined && input.updates.some(u=>!isControlTopic(u.topic))))
    if (encrypted && this.#facts.evidenceList().some(e=>e.kind==='key-exposure')) {
      const debt=await this.#keyGroups.keysNeedsRotation()
      const groups=new Set(input.historyInclusion ? [input.keyGroup ?? DEFAULT_KEY_GROUP] : input.updates.map(u=>this.#keyGroups.topicGroup(u.topic)))
      for(const group of debt.staleGroups) {
        if(!groups.has(group) || !this.#keyGroups.keysPolicy(group).rotateOnRemove)continue
        check(this.isAdministrator(this.device.identity.publicKey),'KEY_ROTATION_REQUIRED')
        const repair=await this.#keyGroups.rotateEpoch({group})
        check((await repair.operation.materialized()).outcome==='accepted','KEY_ROTATION_REQUIRED')
      }
    }
    const op = await this.#writeLane(async () => {
      check(!this.#blindHostMode, 'SESSION_BLIND_HOST_CANNOT_AUTHOR')
      const authored = await this.#author.author(input)
      if (authored.created) {
        this.#facts.emit()
        if (this.#canPresentSnapshot()) this.#emitChange({kind:'dependency',revision:this.#lastLocalRevision,revisedOpIds:[]})
        void this.#scheduleMaterialize().catch(() => undefined)
      }
      return new ApplicationOperation(authored.opId, authored.operationId, this, this.#facts.lookupFact(authored.opId) !== null)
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
    this.#assertObservationHistory()
    const res = await this.#kernel.simulate(await this.#author.simulationInput(this.#resolveUpdates(input)))
    return {
      ok: res.ok,
      outcome: res.outcome,
      rejectionCode: res.rejectionCode,
      ...(res.rejectionDetail === undefined ? {} : { rejectionDetail: res.rejectionDetail }),
      ...(res.conflictRecorded === true ? { conflictRecorded: true } : {}),
      events: res.events.map(toApplicationEvent),
      changedTopics: res.changedTopics,
      stateRoot: res.stateRoot,
    }
  }

  /** Invoke the pinned topic program through a declared command or its on-log description. */
  async command(name: string, input: unknown = {}, options: CommandOptions = {}): Promise<ApplicationOperation> {
    if (this.definition !== undefined && Object.hasOwn(this.definition.commands, name)) {
      return this.submit({ ...options, updates: [applicationCommand(this.definition.commands[name]!, input)] })
    }
    const route = await routeNamed(this.#kernel, name, input, 'command', () => this.#describeForValidation())
    if (route === null) throw new Error(`APPLICATION_COMMAND_UNKNOWN:${name}`)
    return this.submit({ ...options, updates: [{ topic: route.topic, input: route.body }] })
  }

  /** Invoke the pinned query program at one immutable revision. */
  async query(name: string, input: unknown = null, options?: { readonly signal?: AbortSignal; readonly provisional?: boolean }): Promise<{
    readonly applicationId: string
    readonly revision: MaterializedRevision
    readonly value: unknown
  }> {
    const presentation = options?.provisional === true && this.#canPresentSnapshot()
    if (!presentation) await this.#settleForRead()
    if (this.definition !== undefined && Object.hasOwn(this.definition.queries, name)) {
      const view = await this.readView({ settled: false, provisional: presentation })
      try {
        const route = applicationQuery(this.definition.queries[name]!, input)
        const value = await view.query(route.topic, route.input)
        return { applicationId: this.applicationId, revision: view.revision, value }
      } finally {
        view.release()
      }
    }
    const route = await routeNamed(this.#kernel, name, input, 'query', () => this.#describeForValidation())
    if (route === null) throw new Error(`APPLICATION_QUERY_UNKNOWN:${name}`)
    if (presentation && isApplicationTopic(route.topic)) {
      const view = await this.readView({ provisional: true })
      try { return { applicationId: this.applicationId, revision: view.revision, value: await view.query(route.topic, route.body) } }
      finally { view.release() }
    }
    const value = await this.#kernel.query(route.topic, route.body)
    return { applicationId: this.applicationId, revision: this.#lastLocalRevision, value }
  }

  /**
   * Command/query name validation only needs the reducer surface, which changes with `$reducers`,
   * not with every application write; cache it per `$reducers` content hash.
   */
  async #describeForValidation(): Promise<ApplicationDescription | null> {
    const kernel = this.#kernel
    const key = ['$reducers', ...kernel.topicNames().filter(name => name.startsWith('chronolog.reducers.')).sort()]
      .map(name => kernel.topicHash(name) ?? '').join(':')
    if (this.#validationDescription !== null && this.#validationDescription.key === key) return this.#validationDescription.value
    // Routing needs verified code, not completed application replay. In particular a new edit
    // must not queue behind a background snapshot check merely to discover its command name.
    const value = await describeReducers(kernel, this.logId)
    this.#validationDescription = { key, value }
    return value
  }

  /** Describe available commands and queries (from local definition or in-chain reducer describe() exports). */
  async describe(): Promise<ApplicationDescription> {
    await this.#settleForRead()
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
    return hydrateCasRead(this.cas, () => executionReceipt(this.cas, view, opId)?.outcome ?? null)
  }

  topicLastOpId(topic: string): Promise<string | null> {
    const view = allExecutionView(this.#kernel.executionState)
    return hydrateCasRead(this.cas, () => executionTopicHead(this.cas, view, topic))
  }

  /**
   * Last accepted op of `author` (default: this identity) as an op authored now would observe it in
   * an `author_last_op` assumption: `publicOnly` for a public op on a private log, else the view of
   * an encrypted op of key group `group` (default 'default').
   */
  authorLastOpId(author?: string, options: { readonly publicOnly?: boolean; readonly group?: string } = {}): Promise<string | null> {
    const partition = options.publicOnly === true || !this.genesis.privateLog ? 'public' : options.group ?? DEFAULT_KEY_GROUP
    const view = executionView(this.#kernel.executionState, partition, this.genesis.privateLog)
    return hydrateCasRead(this.cas, () => executionAuthorHead(this.cas, view, author ?? this.identity.publicKey)?.opId ?? null)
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
   * Explicit owner-only replay capture for witnesses and irreversible-effect approval. It resolves
   * original signed facts, including private/packed originals, and may expose decrypted data to
   * the caller. It neither adopts a revision nor releases an effect. Ordinary reads do no work here.
   */
  async prepareInterpretation(options: { readonly budget?: InterpretationStorageBudget } = {}): Promise<PrepareInterpretationResult> {
    const captured = await this.#captureInterpretationInputs(true)
    if (captured.kind !== 'captured') return captured
    try {
      const { PreparedInterpretation } = await import('../../materializer/src/interpretation-host.js')
      return await PreparedInterpretation.prepare({ ...captured.capture, facts: captured.facts, ...options })
    } finally { captured.release() }
  }

  /**
   * Produce complete-query evidence from one verified live view without replaying the source.
   * This explicit export can disclose private originals and resources. A receiver must verify
   * it against its intended revision and query; possession alone grants no authority.
   */
  async createWitness(options: { readonly queries?: readonly ExecutionWitnessQuery[]; readonly budget?: ExecutionWitnessBudget } = {}): Promise<CreateExecutionWitnessResult> {
    // Own caller data before asynchronous capture, just as a submitted command owns its input.
    const requests = structuredClone(options)
    const captured = await this.#captureInterpretationInputs()
    if (captured.kind !== 'captured') return captured
    try {
      const [{ captureInterpretationProposal }, { captureExecutionWitness }] = await Promise.all([
        import('../../materializer/src/interpretation-host.js'), import('../../materializer/src/execution-witness.js'),
      ])
      const revision = captured.view.revision.computation
      if (revision === undefined) return { kind: 'invalid', reason: 'incomplete-interpretation' }
      const proposal = captureInterpretationProposal({ ...captured.capture, revision, facts: captured.facts, ...(requests.budget === undefined ? {} : { budget: requests.budget }) })
      return await captureExecutionWitness({ source: captured.view, cas: this.cas, proposal,
        roots: captured.roots, ...requests })
    } catch (error) {
      if (error instanceof Error && error.message === 'INTERPRETATION_PROPOSAL_BUDGET')
        return { kind: 'unsupported', reason: 'witness-budget' }
      throw error
    } finally { captured.release() }
  }

  /** Exact authored cut and replay configuration shared by explicit owner exports. */
  async #captureInterpretationInputs(prepareReplayRuntime = false) {
    await this.#flushPendingMaterialization()
    this.#assertObservationHistory()
    if (prepareReplayRuntime) await this.#kernels.replaySandboxOptions()
    const kernel = this.#kernel, releaseKernel = this.#kernels.retain(kernel)
    let releaseView: (() => void) | undefined
    let released = false
    const release = (): void => { if (!released) { released = true; releaseView?.(); releaseKernel() } }
    try {
      const held = await kernel.captureReadView(() => ({
        // The committed interpreter input, not a possibly newer pending fact-store cut.
        ids: kernel.interpretation?.input.facts ?? [],
        capture: this.#kernels.captureInterpretationOptions(), roots: [...kernel.exportRoots()],
      }))
      releaseView = () => held.view.release()
      if (!held.view.revision.complete) { release(); return { kind: 'invalid' as const, reason: 'incomplete-interpretation' } }
      const facts: SignedOperation[] = []
      for (const id of held.value.ids) {
        const fact = await this.#facts.signedOperation(id)
        if (fact === null) { release(); return { kind: 'missing' as const, requirements: ['history/' + id] } }
        facts.push(fact)
      }
      return { kind: 'captured' as const, ...held.value, facts, view: held.view, release }
    } catch (error) { release(); throw error }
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
    this.#assertObservationHistory()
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
    this.#assertObservationHistory()
    const driver = await this.#kernels.loadSqlite()
    const kernel = this.#kernel
    const releaseKernel = this.#kernels.retain(kernel)
    let releaseGraph: (() => void) | undefined
    try {
      const held = await kernel.pinState(() => kernel.topic(topic) as { readonly dbRoot?: unknown } | null)
      releaseGraph = held.release
      const baseRoot = held.value !== null && typeof held.value.dbRoot === 'string' ? held.value.dbRoot : null
      const branch = openSqlBranch({ topic, baseRoot, cas: this.cas,
        partition: this.genesis.privateLog && isControlTopic(topic) ? 'public' : 'private', driver, actor: this.identity.publicKey })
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
  async readView(options: { readonly view?: 'local' | 'final'; readonly settled?: boolean; readonly provisional?: boolean } = {}): Promise<ApplicationReadView> {
    if (options.provisional === true && options.view !== 'final' && this.#canPresentSnapshot()) {
      const candidate = this.#snapshots.candidate!
      const inputs = [...this.#facts.kernelInputs(this.#blindHostMode)].filter(([id]) => !this.#admission.decision.excludedOpIds.has(id)).map(([,input]) => input)
      const preview = await this.#kernel.speculativeView(candidate, inputs, this.#controlView())
      // Policy or candidate may have changed while the disposable view opened.
      if (this.#snapshots.candidate === candidate && this.#canPresentSnapshot()) {
        const release = (): void => preview.release()
        this.signal.addEventListener('abort', release, {once:true})
        return createSpeculativeReadView(this.applicationId, {...preview,release:()=>{this.signal.removeEventListener('abort',release);preview.release()}})
      }
      preview.release()
    }
    this.#assertObservationHistory()
    if (options.settled !== false) await this.#settleForRead()
    const viewKind = options.view ?? 'local'
    this.#finalityGuard(viewKind)
    const kernel = viewKind === 'final' ? this.#kernels.final : this.#kernel
    // The view pins its kernel: a swap while the view is held (snapshot settlement, SQLite upgrade)
    // must not dispose the kernel its queries run on.
    if (kernel === null) return createReadView(this.applicationId, null, null, this.revision(viewKind))
    const releaseKernel = this.#kernels.retain(kernel)
    try {
      const held = await kernel.captureReadView(() => this.#basis())
      return createReadView(this.applicationId, held.view, kernel.cas,
        toMaterializedRevision({ ...held.view.revision, view: viewKind }, held.value),
        () => { held.view.release(); releaseKernel() })
    } catch (error) { releaseKernel(); throw error }
  }

  /** A verified common admission frontier and its exact final computation, retained together (optionally for one partition scope). */
  async settledReadView(options: { readonly partition?: Partition } = {}): Promise<SettledReadViewResult> {
    this.#assertObservationHistory()
    await this.#flushPendingMaterialization()
    const targetScope = options.partition === undefined ? undefined : normalizePartition(options.partition)
    const targetKey = targetScope === undefined
      ? (() => {
        const active = this.#admission.consensus()
        return active === null ? null : partitionKey(active.contract.partition)
      })()
      : partitionKey(targetScope)
    const kernel = (targetKey !== null ? this.#kernels.finalForScope(targetKey) : null) ?? this.#kernels.final
    if (kernel === null) return { kind: this.#admission.hasActivePolicy() ? 'pending' : 'unsupported', reason: 'SETTLEMENT_FRONTIER_UNAVAILABLE' }
    const releaseKernel = this.#kernels.retain(kernel)
    let released = false, releaseView: (() => void) | undefined
    const release = (): void => { if (!released) { released = true; releaseView?.(); releaseKernel() } }
    try {
      const held = await kernel.captureReadView(() => {
        const decision = this.#finalDecision
        const settlement = targetKey === null ? undefined : decision?.settlements?.get(targetKey)
        const includedOpIds = new Set<string>()
        if (settlement !== undefined) {
          if (decision?.settlements === undefined || decision.settlements.size <= 1) {
            for (const id of decision?.includedOpIds ?? []) includedOpIds.add(id)
          } else {
            const envIndex = settlement.partition === 'log' || (typeof settlement.partition === 'object' && settlement.partition.kind === 'group')
              ? this.#facts.settlementEnvelopes() : null
            for (const input of this.#facts.allKernelInputs(this.#blindHostMode).values()) {
              const base = admissionOpRef(input)
              const digests = envIndex !== null && base.visibility === 'encrypted' ? (envIndex.get(base.opId) ?? []) : undefined
              const group = base.group ?? (digests !== undefined && digests.length > 0 ? this.#facts.envelopeGroup(digests[0]!) ?? undefined : undefined)
              if (settlement.classify({ ...base, ...(group === undefined ? {} : { group }), ...(digests === undefined ? {} : { envelopeDigests: digests }) }) === 'included') {
                includedOpIds.add(base.opId)
              }
            }
          }
        }
        return { settlement, inputsAvailable: settlement !== undefined && this.#facts.hasCompleteSettlement(settlement),
          includedOpIds, basis: this.#basis() }
      })
      releaseView = () => held.view.release()
      const settlement = held.value.settlement
      if (settlement === undefined || !held.view.revision.complete) { release(); return { kind: 'pending', reason: 'SETTLEMENT_FRONTIER_UNAVAILABLE' } }
      if (!held.value.inputsAvailable) { release(); return { kind: 'pending', reason: 'SETTLEMENT_INPUTS_UNAVAILABLE' } }
      const privateScopeOk = !kernel.genesis.privateLog || settlement.partition === 'log' || (typeof settlement.partition === 'object' && settlement.partition.kind === 'group')
      const stability = isPrefixStableInterpreter(kernel.genesis) && kernel.genesis.executionEnvironment === 'on-log' && privateScopeOk ? 'prefix' : 'membership'
      const view = createReadView(this.applicationId, held.view, kernel.cas,
        toMaterializedRevision({ ...held.view.revision, view: 'final' }, held.value.basis), release, { consensus: true })
      const { createSettledReadView } = await import('./settled-view.js')
      return { kind: 'settled', capture: createSettledReadView({ view, settlement: settlement.frontier, stability,
        includedOpIds: held.value.includedOpIds,
        binding: topic => held.view.binding(resolveTopicName(held.view.topics, topic)),
      }) }
    } catch (error) { release(); throw error }
  }

  /** Capture a coherent read view, run `fn`, and release retained GC pins automatically. */
  async withReadView<T>(
    fn: (view: ApplicationReadView) => Promise<T> | T,
    options: { readonly view?: 'local' | 'final'; readonly settled?: boolean; readonly provisional?: boolean } = {},
  ): Promise<T> {
    const view = await this.readView(options)
    try { return await fn(view) } finally { view.release() }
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
  forkInfo(): ForkInfo { return this.forks.info() }

  /** Derive a checkpoint from exact signed history using the same computation format as builds. */
  checkpoint(): Promise<ReplayCheckpoint> { return this.forks.checkpoint() }

  /** Derive source state, apply the origin rewrite, and create a separately governed child. */
  fork(options: ForkOptions = {}): Promise<CreatedLogFork> { return this.forks.fork(options) }

  /** Relay original signatures into this log; encrypted transport uses this log's current keys. */
  followOperations(operations: readonly Uint8Array[]): Promise<void> { return this.forks.followOperations(operations) }

  /** Install fresh keys and provision each group to its explicitly planned destination audience. */
  initializeForkKeys(keys: Readonly<Record<string, Uint8Array>>, options: OpOptions = {}): Promise<readonly MaterializedOperation[]> {
    return this.forks.initializeKeys(keys, options)
  }

  /** Explicitly enable the standard cooperative registry and target policy on an existing log. */
  enableForks(options: OpOptions = {}): Promise<ApplicationOperation> { return this.forks.enable(options) }

  setLogTargets(policy: LogTargetPolicy, options: OpOptions = {}): Promise<ApplicationOperation> {
    return this.forks.setLogTargets(policy, options)
  }

  /** A verified child origin becomes a parent-community notice; this grants no merge permission. */
  registerFork(input: { readonly genesisBytes: Uint8Array; readonly label?: string }, options: OpOptions = {}): Promise<ApplicationOperation> {
    return this.forks.register(input, options)
  }

  setForkStatus(input: { readonly logId: string; readonly action: 'include' | 'close' | 'select'; readonly opIds?: readonly string[] }, options: OpOptions = {}): Promise<ApplicationOperation> {
    return this.forks.setStatus(input, options)
  }

  /** Export immutable signed originals, in canonical order, without shipping unrelated history. */
  exportForkOperations(options: { readonly opIds?: readonly string[]; readonly includeControl?: boolean } = {}): Promise<readonly Uint8Array[]> {
    return this.forks.exportOperations(options)
  }

  /** A selectively shareable history root with exactly its reachable CAS dependencies. */
  exportForkHistory(options: { readonly opIds?: readonly string[]; readonly includeControl?: boolean } = {}): Promise<{
    readonly historyRef: string; readonly opIds: readonly string[]; readonly casNodes: readonly SessionCasNode[];
  }> {
    return this.forks.exportHistory(options)
  }

  /** Apply one original operation now, preserving its proof and checking destination policy. */
  cherryPick(bytes: Uint8Array, options: OpOptions = {}): Promise<ApplicationOperation> {
    return this.forks.cherryPick(bytes, options)
  }

  includeHistory(input: { readonly historyRef: string; readonly opIds?: readonly string[] }, options: OpOptions = {}): Promise<ApplicationOperation> {
    return this.forks.includeHistory(input, options)
  }

  /** Preview the exact atomic inclusion using the destination's real reducers and policy. */
  previewForkMerge(input: { readonly operations: readonly Uint8Array[]; readonly opIds?: readonly string[] }, options: OpOptions = {}): Promise<{
    readonly historyRef: string; readonly sourceOpIds: readonly string[]; readonly before: MaterializedRevision; readonly simulation: SimulationResult;
  }> {
    return this.forks.previewMerge(input, options)
  }

  /** Construct a shared history value and merge its selection in one atomic destination operation. */
  mergeFork(input: { readonly operations: readonly Uint8Array[]; readonly opIds?: readonly string[] }, options: OpOptions = {}): Promise<readonly { readonly sourceOpId: string; readonly opId: string; readonly outcome: 'accepted' | 'rejected'; readonly rejectionCode: string | null }[]> {
    return this.forks.merge(input, options)
  }

  async admitMember(options: {
    readonly publicKey: string
    readonly wrapKey?: string
    readonly label?: string
    readonly subject?: string
    readonly scopes?: readonly string[]
    readonly expiresAtMs?: number
    readonly reader?: boolean
    readonly writer?: boolean
    readonly administrator?: boolean
    readonly publisher?: boolean
    readonly observation?: MemberRecord['observation']
    readonly attestation?: { readonly payload: JsonValue; readonly signature: string }
    /** Admission is governed by the target's pinned source policy and verified scoped grant (direct or bounded N-hop delegation). */
    readonly observed?: {
      readonly source: string
      readonly generation: string
      readonly capability?: string
      readonly delegate?: { readonly source: string; readonly generation: string; readonly capability?: string }
      readonly delegates?: readonly { readonly source: string; readonly generation: string; readonly capability?: string }[]
    }
    /** Override the default group's `history` policy for this admission. */
    readonly history?: 'visible' | 'from-join'
  } & OpOptions): Promise<ApplicationOperation> {
    if ((options.observation !== undefined || options.observed !== undefined ||
      options.subject === 'keyring' && options.scopes?.includes('keyring:recovery')) && this.genesis.privateLog) {
      await this.recordKeyExposures()
      let groups = this.topic('$keys') as { groups?: Record<string, { currentEpoch: number; epochs: Record<string, { mailboxVerifyKey?: string }> }> } | null
      if ((groups?.groups?.default?.currentEpoch ?? -1) < 0) {
        const initial = await this.rotateEpoch()
        check((await initial.operation.materialized()).outcome === 'accepted', 'OBSERVATION_KEY_MIGRATION_REQUIRED')
        groups = this.topic('$keys') as typeof groups
      }
      for (const [group, state] of Object.entries(groups?.groups ?? {})) {
        if (state.currentEpoch >= 0 && !state.epochs[String(state.currentEpoch)]?.mailboxVerifyKey) {
          const repair = await this.rotateEpoch({ group })
          check((await repair.operation.materialized()).outcome === 'accepted', 'OBSERVATION_KEY_MIGRATION_REQUIRED')
        }
      }
    }
    const updates: TopicUpdate[] = [options.observed === undefined ? memberUpdate(options) : {topic:'$admission',input:{action:'admitObserved',...options.observed,member:{publicKey:options.publicKey,wrapKey:options.wrapKey ?? null}}}]
    // A joining device can hold a recovery or invitation key before it is a member.
    // The operation authorizer checks $keys against pre-admission rights. Record the
    // observed admission first, then that reader can retain its receipt independently.
    if (options.observed && options.publicKey === this.identity.publicKey && !this.isReader(this.identity.publicKey)) {
      return this.submit({visibility:'public', awaitMaterialized:true, updates, ...opFields(options)})
    }
    const unlinkedGroups: string[] = []
    const publications: CasPublication[] = []
    try {
      if (this.genesis.privateLog && (options.reader ?? true) && options.wrapKey) {
        const effectiveDefaultHistory = options.history ?? this.#keyGroups.keysPolicy().history ?? 'visible'
        const defaultUpdates = await this.#keyGroups.admissionKeyUpdates({
          publicKey: options.publicKey,
          ...(options.wrapKey ? { wrapKey: options.wrapKey } : {}),
        }, options.history)
        updates.push(...defaultUpdates.updates)
        publications.push(...defaultUpdates.publications)
        if (effectiveDefaultHistory === 'from-join' && defaultUpdates.updates.length > 0) unlinkedGroups.push(DEFAULT_KEY_GROUP)
        // Every held key group whose member policy selects the newcomer (`group-policy.ts`).
        type CapRule = { accountId?: string; writer?: boolean; administrator?: boolean; publisher?: boolean; scopes?: readonly string[] }
        const rawSourcePolicy = options.observed === undefined ? undefined : (this.topic('$admission') as {
          admission?: {
            observationSources?: Record<string, CapRule & { capability?: string; capabilities?: Record<string, CapRule> }>
          }
        } | null)?.admission?.observationSources?.[options.observed.source]
        const requestedCap = options.observed?.capability ?? rawSourcePolicy?.capability ?? 'member'
        const sourcePolicy = rawSourcePolicy?.capabilities?.[requestedCap] ?? rawSourcePolicy
        const policyGrants = await this.#keyGroups.policyGrantUpdates({
          ...policyMemberOf(options),
          ...(sourcePolicy?.accountId ? { accountId: sourcePolicy.accountId } : {}),
          ...(sourcePolicy?.writer !== undefined ? { writer: sourcePolicy.writer } : {}),
          ...(sourcePolicy?.administrator !== undefined ? { administrator: sourcePolicy.administrator } : {}),
          ...(sourcePolicy?.publisher !== undefined ? { publisher: sourcePolicy.publisher } : {}),
          ...(sourcePolicy?.scopes !== undefined ? { scopes: sourcePolicy.scopes } : {}),
        })
        updates.push(...policyGrants.updates)
        publications.push(...policyGrants.publications)
        unlinkedGroups.push(...policyGrants.unlinkedGroups)
      }
    } catch (error) {
      await Promise.all(publications.map(publication => publication.abort()))
      throw error
    }
    const op = await this.submit({ visibility: 'public', awaitMaterialized: true, updates, ...opFields(options) })
    for (const publication of publications) await publication.finish()
    if (unlinkedGroups.length > 0 && (await op.materialized()).outcome === 'accepted') {
      for (const group of unlinkedGroups) {
        await this.#keyGroups.reanchorGroupMetadata(group, op.id)
      }
    }
    return op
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

  /** Update encrypted application reducers in `chronolog.reducers.<group>` (private logs). */
  updatePrivateReducers(options: Parameters<SessionContent['updatePrivateReducers']>[0]): Promise<ApplicationOperation> {
    return this.#casApi.updatePrivateReducers(options)
  }

  /** Read decrypted private application reducers for `group` (`chronolog.reducers.<group>`), or null. */
  privateReducers(group: string = DEFAULT_KEY_GROUP): JsonValue | null {
    return this.#kernel.topic(`chronolog.reducers.${group}`)
  }

  /** History admission & checkpoints (see admission.ts). */
  get admission(): SessionAdmission['api'] { return this.#admission.api }

  // ---- operation inspection & waiting ----

  async inspectOperation(idOrOperationId: string): Promise<OperationInspection> {
    const exact = this.#facts.lookupFact(idOrOperationId)
    let found = exact
    let opIdHex = exact?.opId ?? idOrOperationId
    // Cold receipts and scoped aliases are read at one captured revision. Exact historical
    // fact IDs take precedence over a caller-chosen request ID with the same spelling.
    let revision: MaterializedRevision
    let outcome: ReturnType<TopicKernel['outcomeOf']>
    do {
      revision = this.#lastLocalRevision
      const kernel = this.#kernel
      outcome = await hydrateCasRead(this.cas, () => {
        found = exact
        opIdHex = exact?.opId ?? idOrOperationId
        const direct = kernel.outcomeOf(opIdHex)
        if (direct !== undefined || exact !== null) return direct
        const requests = this.#facts.ownRequests(idOrOperationId)
        const view = allExecutionView(kernel.executionState)
        const scopes = new Set(requests.keys())
        for (const partition of view.partitions) scopes.add(partition.id === 'public' ? 'public' : requestPartition('encrypted', partition.id))
        for (const scope of scopes) {
          const handle = executionHandle(this.logId, scope, this.identity.publicKey, idOrOperationId)
          const settled = executionHandleEntry(this.cas, view, handle)?.opId
          // Several signed nonce attempts in one scope denote one request. The consumed handle
          // chooses its canonical original; another scope is a genuinely distinct request.
          if (settled !== undefined) requests.set(scope, new Set([settled]))
        }
        check(requests.size <= 1, 'OPERATION_ID_AMBIGUOUS')
        const attempts = requests.values().next().value
        check(attempts === undefined || attempts.size <= 1, 'OPERATION_ID_AMBIGUOUS')
        const match = attempts?.values().next().value
        if (match === undefined) return undefined
        opIdHex = match
        found = this.#facts.lookupFact(match)
        return kernel.outcomeOf(match)
      })
    } while (revision !== this.#lastLocalRevision)
    const core = found?.core ?? null
    // Held folded envelopes expose their cached identity without eagerly decrypting history.
    const deferred = core === null ? found?.deferred : undefined
    const stored = core !== null || deferred !== undefined
    const materialized: MaterializedOperation | null = outcome === undefined ? null : {
      opId: opIdHex,
      revision,
      outcome: outcome.outcome,
      rejectionCode: outcome.rejectionCode,
      ...(outcome.rejectionDetail === undefined ? {} : { rejectionDetail: outcome.rejectionDetail }),
      ...(outcome.conflictRecorded === true ? { conflictRecorded: true } : {}),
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
    subscribe: (options: { readonly operationId: string; readonly signal?: AbortSignal }): AsyncIterable<OperationInspection> => observeOperation(this, options),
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
   * Settle own encrypted ops whose current envelope a host or peer has stored (`delivered`, by
   * envelope digest, e.g. sync-v3 `HttpSyncReconcileResult.delivered`): their `local-pending`
   * records go, so a later key rotation does not rewrap them. A blind host never signs retention
   * receipts, so without this an op that only ever reached the host would be rewrapped, and pushed
   * again, on every rotation. An envelope sealed under a key that lost a concurrent rotation stays
   * pending (it is rewrapped as before). Noting costs no write and never waits for the session's
   * queue: the records are dropped by the next rotation's rewrap pass, or in bulk once
   * `SETTLE_BATCH` digests are noted. Noted digests live in RAM, so after a restart an unsettled op
   * is rewrapped once more. Resolves with how many digests are noted and not yet settled.
   */
  settleDelivered(delivered: Iterable<string>): Promise<number> {
    if (!this.genesis.privateLog) return Promise.resolve(0)
    const noted = this.#facts.noteDelivered(delivered)
    if (noted < SETTLE_BATCH) return Promise.resolve(noted)
    return this.#serial(async () => {
      await this.#facts.settleDelivered(pending => !this.#keyGroups.sealedUnderOnLogKey(pending))
      return 0
    })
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

  /** Reconciliation id set for a sync-v3 partition (live view; do not mutate). */
  factIds(partition: CasPartition): FactIdSet {
    return this.#facts.ids(partition)
  }

  /**
   * Fact ids of `partition` an adopted snapshot that has not settled yet covers and this replica does
   * not hold (private partition: envelope digests; public partition: none). Sync links count them as held.
   */
  snapshotCoveredFactIds(partition: CasPartition): readonly string[] {
    if (partition !== 'private') return []
    const held = this.#facts.ids('private')
    return this.#snapshots.coveredEnvelopeDigests.filter(id => !held.has(id))
  }

  /**
   * The adopted snapshot frontier's coverage ref (`chronolog-coverage/v1`; read it with
   * `readCoverageIds(session.cas, ref)`), while the state rests on that frontier. Null otherwise.
   * It survives a reopen.
   */
  get adoptedCoverageRef(): string | null { return this.#snapshots.adoptedCoverageRef }

  /**
   * Fact ids of `partition` a settled adopted frontier covers and this replica does not hold. Sync
   * links count them as held and never ask for them: the state already includes them. Public
   * partition only (op ids): the main kernel's frontier, or on a private log the control kernel's.
   */
  coveredFactIds(partition: CasPartition): ReadonlySet<string> {
    if (partition !== 'public') return EMPTY_IDS
    if (!this.genesis.privateLog || this.#blindHostMode) return this.#snapshots.coveredOps()
    const control = this.#kernels.control
    if (control === null || !control.hasAdoptedFrontier || this.#controlSnapshots.provisional) return EMPTY_IDS
    const memo = this.#controlCoveredMemo
    if (memo !== null && memo.kernel === control && memo.restores === control.cacheRestores) return memo.ids
    const ids = new Set(control.adoptedFrontierOpIds())
    this.#controlCoveredMemo = { kernel: control, restores: control.cacheRestores, ids }
    return ids
  }

  #controlCoveredMemo: { readonly kernel: TopicKernel; readonly restores: number; readonly ids: ReadonlySet<string> } | null = null
  #syncView: { readonly partition: CasPartition; readonly base: FactIdSet; readonly size: number; readonly covered: ReadonlySet<string>; readonly view: FactIdSet } | null = null

  /**
   * The ids a peer reconciliation compares: held facts plus the ones a settled adopted frontier
   * covers (`coveredFactIds`), so peers never send this replica history its state already has.
   */
  syncFactIds(partition: CasPartition): FactIdSet {
    const base = this.#facts.ids(partition)
    const covered = this.coveredFactIds(partition)
    if (covered.size === 0) return base
    const memo = this.#syncView
    if (memo !== null && memo.partition === partition && memo.base === base && memo.size === base.size && memo.covered === covered) return memo.view
    const view = new FactIdSet()
    for (const id of base.ids('')) view.add(id)
    for (const id of covered) view.add(id)
    this.#syncView = { partition, base, size: base.size, covered, view }
    return view
  }

  /** Raw facts for the given ids of one partition (unknown ids are skipped). */
  exportFactsById(partition: CasPartition, ids: readonly string[]): Promise<SessionFacts> {
    return this.#facts.exportById(partition, ids)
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
      signature = bytesToHex(new Uint8Array(await signMLDSA65(source.device.identity.privateKey, new Uint8Array(new Uint8Array(msg)))))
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
   * Independently evaluate a content-addressed derivation, or reuse a computation
   * memo verified in this process under the same runtime.
   */
  evaluateDerivation(
    drvRefOrHash: string,
    options: {
      readonly partition?: CasPartition
      readonly skipMemo?: boolean
      readonly wasiRunners?: Readonly<Record<string, WasiDerivationRunner>>
      readonly saltKeys?: DerivationSaltKeys
    } = {},
  ): Promise<DerivationEvalResult> {
    return this.#casApi.evaluateDerivation(drvRefOrHash, options)
  }

  /** CAS hashes replay or TreeKEM key unsealing is blocked on (modules, reducer-read nodes, SQLite pages, key-tree DAG nodes). */
  missingCasDependencies(): string[] {
    const out = new Set<string>([...this.#keyGroups.missingTreeHashes(), ...this.#kernels.branchMissingCas, ...this.#kernels.observationMissing])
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

  /** Store `facts` durably and resolve once this session has materialized them. */
  async mergeFacts(facts: SessionFacts, options: { readonly source?: string } = {}): Promise<void> {
    await (await this.#ingestFacts(facts, options.source, false)).materialized
  }

  /**
   * Store `facts` durably and resolve then; materialization follows in the background
   * (`materialized`). A link stores and acknowledges operations this way while a long reducer call
   * runs (the facts are announced to other links at once; outcomes follow when the kernel reaches them).
   */
  async ingestFacts(facts: SessionFacts, options: { readonly source?: string } = {}): Promise<{ readonly materialized: Promise<void> }> {
    const ingested = await this.#ingestFacts(facts, options.source, true)
    void ingested.materialized.catch(() => undefined)
    return ingested
  }

  async #ingestFacts(facts: SessionFacts, source: string | undefined, announceNow: boolean): Promise<{ readonly materialized: Promise<void> }> {
    if (this.#closed) throw new Error('SESSION_CLOSED')
    const ingested = await this.#factsLock.run(async () => {
      if (this.#closed) throw new Error('SESSION_CLOSED')
      if (facts.genesisBytes !== undefined) check(sameBytes(facts.genesisBytes, this.genesisBytes), 'FACTS_GENESIS_MISMATCH')
      const publication = facts.casNodes !== undefined && facts.casNodes.length > 0 ? await this.cas.beginPublication() : null
      let persistenceStarted = false
      try {
      const addedCas = publication === null ? 0 : await publication.cas.putManyVerified(facts.casNodes)
      const result = await this.#facts.ingest(facts, source, pk => this.isMember(pk), () => { persistenceStarted = true })
      const materialize = result.materialize || addedCas > 0
      // The attestations and checkpoint signatures the reducers will check, verified in parallel now.
      if (materialize) await prewarmReducerSignatures(facts.publicOps ?? [], facts.evidence ?? [], this.#hostKeys())
      const announce = result.changed || addedCas > 0
      if (announce && announceNow) this.#facts.emit()
      return { materialize, changed: result.changed, announce, retained: result.retainedOpIds, publication }
      } catch (error) {
        if (!persistenceStarted) await publication?.abort()
        throw error
      }
    })
    const materialized = (async () => {
      if (ingested.materialize) await this.#scheduleMaterialize()
      else if (ingested.changed) this.#emitStatus()
      if (ingested.retained.length > 0) await this.#factsLock.run(() => this.#facts.settleLocalPending(pk => this.isMember(pk), ingested.retained))
      if (ingested.announce) this.#facts.emit()
      await ingested.publication?.finish()
    })()
    return { materialized }
  }

  /** Host attestation keys the `$admission` state names (candidates for `prewarmReducerSignatures`). */
  #hostKeys(): string[] {
    const state = this.#kernel.topic('$admission') as { readonly admission?: { readonly hostKey?: unknown } } | null
    const key = state?.admission?.hostKey
    return typeof key === 'string' ? [key] : []
  }

  async collectGarbage(): Promise<{ readonly kept: number; readonly deleted: number }> {
    await this.#flushPendingMaterialization()
    // Independent verifiers may still be writing a CAS batch after live replay committed.
    // Wait outside the serial lane: their commit needs that lane too.
    await this.#settling?.catch(() => undefined)
    await this.#settlingControl?.catch(() => undefined)
    return this.#serial(async () => {
      if (this.#materializeDirty) await this.#rematerialize()
      await this.#persistLocal()
      await this.#kernels.retentionSettled
      return this.#collectNow()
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
      // A long reducer call running on a worker is abandoned, not awaited: the passes below settle
      // with the last committed state (docs/KERNEL_WORKER.md).
      this.#kernels.abortReducerCalls()
      if (this.#cachePersistTimer !== undefined) {
        clearTimeout(this.#cachePersistTimer)
        this.#cachePersistTimer = undefined
      }
      try { await this.#writeTail } catch { /* ignore on close */ }
      try { await this.#flushPendingMaterialization() } catch { /* ignore on close */ }
      try { await this.#settling } catch { /* ignore on close */ }
      try { await this.#settlingControl } catch { /* ignore on close */ }
      try { await this.#auditingVerifications } catch { /* ignore on close */ }
      try { await this.#tail } catch { /* ignore on close */ }
      if (!this.#closed) {
        try { await this.#persistLocal() } catch { /* ignore on close */ }
      }
      await Promise.all([this.#snapshots.pendingBundleWrites, this.#controlSnapshots.pendingBundleWrites])
      await this.#snapshots.close()
      this.#visibilityCleanup?.()
      this.#closed = true
      await this.observations.close()
      await this.outbox.close()
      this.lockRecoveryInbox()
      this.#lifetime.abort(new Error('SESSION_CLOSED'))
      this.#emitStatus()
      this.#kernels.dispose()
      await this.#kernels.retentionSettled
      await this.wipeSecrets()
      await this.content.close()
      await this.#release()
    })()
  }

  /**
   * Exact deterministic sovereign UsageVector accumulated for `opId` across all metered
   * QuickJS, WASM, and SQLite-CAS invocations (preserved even on `vm:fuel_exhausted` rollback).
   */
  operationUsage(opId: string): UsageVector | undefined {
    return this.#kernel.operationUsage(opId)
  }

  /**
   * Project a live object-valued topic into a canonical, history-independent Prolly lookup view
   * stored in this session's CAS (`hash-keyed` for zero-leak exact-match proofs, or `order-keyed` for range proofs).
   */
  projectTopicToProllyView(
    topic: string,
    options?: { readonly mode?: ProllyKeyMode; readonly domain?: string; readonly partition?: CasPartition },
  ): Promise<{
    readonly rootHash: string
    readonly mode: ProllyKeyMode
    readonly domain: string
    readonly prove: (key: string) => Promise<ProllyProof>
    readonly verify: (proof: ProllyProof) => boolean
  }> {
    return this.#kernel.projectTopicToProllyView(topic, options)
  }

  /** Dolt-style 3-way row merge over object-valued topic maps (`base`, `ours`, `theirs`). */
  mergeTopicRowsThreeWay(
    base: Readonly<Record<string, JsonValue>>,
    ours: Readonly<Record<string, JsonValue>>,
    theirs: Readonly<Record<string, JsonValue>>,
  ): { readonly merged: ReadonlyMap<string, JsonValue>; readonly conflicts: readonly ThreeWayMergeConflict<JsonValue>[] } {
    return this.#kernel.mergeTopicRowsThreeWay(base, ours, theirs)
  }

  /** Evaluate any of the 7 standard Datalog authority presets via deterministic Rust `authority-jet.wasm`. */
  async evaluateAuthorityPreset(
    presetName: StandardPresetName,
    baseFacts: Readonly<Record<string, readonly DatalogTuple[]>>,
    options?: WasmJetPresetOptions,
  ) {
    return evaluatePresetWithWasmJet(presetName, baseFacts, options)
  }

  /**
   * Create a 2027-ready pure post-quantum MLS group (`MLS_256_MLKEM768_AES256GCM_SHA256_MLDSA65`)
   * scoped to this log and install its epoch-0 group secret into this session's KeyStore.
   */
  async createPqMlsGroup(options: {
    readonly group?: string
    readonly creatorIdentityKey: Uint8Array
    readonly creatorSigningSeed: Uint8Array
    readonly creatorCredential: string
    readonly kemSeed?: Uint8Array
    readonly initialEntropy?: Uint8Array
  }): Promise<{ readonly state: MlsGroupState; readonly kemSeed: Uint8Array }> {
    const groupId = options.group ?? DEFAULT_KEY_GROUP
    const created = createKernelPqMlsGroup({
      groupId: `${this.logId}:${groupId}`,
      creatorIdentityKey: options.creatorIdentityKey,
      creatorSigningSeed: options.creatorSigningSeed,
      creatorCredential: options.creatorCredential,
      ...(options.kemSeed === undefined ? {} : { kemSeed: options.kemSeed }),
      ...(options.initialEntropy === undefined ? {} : { initialEntropy: options.initialEntropy }),
    })
    await this.installEpochKey(created.state.epoch, created.state.applicationSecret, groupId)
    return created
  }
}

export { sha256Sync }

/** A FIFO async mutex (release hands the lock to the next waiter). */
class FactsLock {
  #held = false
  readonly #waiters: (() => void)[] = []

  acquire(): Promise<void> {
    if (!this.#held) { this.#held = true; return Promise.resolve() }
    return new Promise(resolve => { this.#waiters.push(resolve) })
  }

  release(): void {
    const next = this.#waiters.shift()
    if (next !== undefined) next()
    else this.#held = false
  }

  async run<T>(work: () => Promise<T>): Promise<T> {
    await this.acquire()
    try { return await work() } finally { this.release() }
  }
}

/** The admission a policy evaluates: the new member's roles, subject and host attestation. */
function policyMemberOf(options: {
  readonly publicKey: string
  readonly wrapKey?: string
  readonly label?: string
  readonly subject?: string
  readonly reader?: boolean
  readonly writer?: boolean
  readonly administrator?: boolean
  readonly attestation?: { readonly payload: JsonValue; readonly signature: string }
}): PolicyMember & { readonly publicKey: string } {
  const payload = options.attestation?.payload
  const p = payload !== null && typeof payload === 'object' && !Array.isArray(payload) ? payload as Record<string, JsonValue> : null
  const accountId = typeof p?.accountId === 'string' ? p.accountId : undefined
  const attestedSubject = typeof p?.subject === 'string' && p.subject.length > 0 ? p.subject : 'device'
  return {
    publicKey: options.publicKey,
    ...(options.wrapKey ? { wrapKey: options.wrapKey } : {}),
    ...(options.label === undefined ? {} : { label: options.label }),
    ...(options.subject === undefined ? {} : { subject: options.subject }),
    reader: options.reader ?? true,
    writer: options.writer === true,
    administrator: options.administrator === true,
    ...(accountId === undefined ? {} : { attested: { accountId, subject: attestedSubject, attestation: { payload: p as never } } }),
  }
}
