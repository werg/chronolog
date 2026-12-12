import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { epochKeyCommitment } from '@chronolog/crypto'
import type { IncrementalDatalogViews, ReferenceResult, RelationDeltaListener } from '@chronolog/datalog'
import {
  computeFactId,
  DomainFoldEngine,
  FoldInterruptedError,
  encodeKernelCbor,
  isEvidenceAssertionPart,
  verifySignedFact,
  type ApplyBatchParams,
  type ApplyBatchResult,
  type AuthorityOracle,
  type CommandOutcomeRecord,
  type CrossLogLink,
  type DomainProgram,
  type EncryptedFactEnvelope,
  type FactAssumption,
  type FactTarget,
  type ForeignImportCutRef,
  type NegentropyItem,
  type DomainSettlementStatement,
  type DomainFoldHeads,
  type SignedFact,
  type FoldInterruption,
  type FactPart,
  type UnsignedFact,
} from '@chronolog/kernel'
import type { ContentAddressedStore } from '@chronolog/records'
import { contentResourceHashes, decodeCasNode, plainCasTransferBody } from '@chronolog/records'
import type { AuthorityRegisters } from './datalog-authority.js'
import {
  AUTHORITY_DOMAIN,
  type BindRegister,
  createAuthorityFact,
  signHostRequest,
  type JoinAttestation,
  isBindConfig,
  credentialOf,
  credentialPart,
  guestNamePart,
  type DelegationGrant,
  type DelegationViewChanges,
  type SequencerChain,
  type SequencerTakeover,
  type AuthorityAssertion,
  type AuthorityRole,
  type HostRequestAction,
  type SignedHostRequest,
} from './datalog-authority.js'
import type { LogAuthorityView } from './log-authority-view.js'
import { bindingDerivations, isDeterministicSandboxCode, ModulePrograms, type ModuleProgram } from './log-programs.js'
import { LogSessionStore } from './log-session-store.js'
import type {
  DerivationClaimIndex,
  DerivationTable,
  DerivationAnswer,
} from '@chronolog/materializer/derivation-table'
import { captureLogDeriveOptions } from './log-derive-options.js'
import type { SessionBranchEngine } from './log-branch.js'
import { encodeLogWire } from './log-wire.js'
import { fetchBoundedContent, type ContentFetchLimits } from './content-fetch.js'
import {
  type LogSessionBranchesAccess,
  openCandidate,
  openBranch,
  simulateCommand,
  replaySettledPrefix,
  fork,
  copyFoldHeads,
} from './log-session-branches.js'
import {
  type LogSessionDerivationsAccess,
  ingestClaims,
  claimAllowed,
  canIAttest,
  ensureDerivations,
  attestDerivations,
  publishAttestations,
  verifyForRelease,
  type DerivationModule,
} from './log-session-derivations.js'
import {
  type LogSessionSyncAccess,
  walkChain,
  ingestChainedPage,
  linkEmptyTail,
  tipAt,
  followSuccessor,
  syncWithHostOnce,
  settlingStatements,
} from './log-session-sync.js'
import {
  type LogSessionAuthorityAccess,
  pullAuthorityNow,
  newAuthorityView,
  bootFromHost,
  selfAdmit,
} from './log-session-authority.js'
import { type LogSessionRecoveryAccess, exportHistory, restoreHost } from './log-session-recovery.js'
import {
  type LogSessionForeignAccess,
  subscribeToForeignExport,
  processForeignExportPush,
  publishDelegationView,
  importExportedView,
  isForeignKeyIncludedAtCut,
  fetchFamilyFacts,
  importFamilyFacts,
} from './log-session-foreign.js'
import { type LogSessionCheckpointsAccess, exportCheckpoint, installCheckpoints } from './log-session-checkpoints.js'
import {
  type LogSessionAuthoringAccess,
  authorCommand,
  commitAuthored,
  wrapFactForEpoch,
  publishDeclaredContent,
  declarations,
} from './log-session-authoring.js'
import { type LogSessionNoticesAccess, subscribeNotices, pollAndVerifyNotices } from './log-session-notices.js'
import { type LogSessionReconcileAccess, reconcileWithPeer, reconcileWithHost } from './log-session-reconcile.js'
import { type LogSessionPersistenceAccess, restore, syncFromStore } from './log-session-persistence.js'
import {
  type LogPrincipalIdentity,
  type GroupLockbox,
  sealGroupLockbox,
  openGroupLockbox,
  createPseudonym,
  type NotificationViewSpec,
  decryptFactFromGroup,
} from './log-session-identity.js'
import { familyRootOf, targetMatchesLog, computeGenesisLogId, verifyGroupEpochProof } from './log-session-genesis.js'
import type {
  TrustAxesConfig,
  DomainSpec,
  LogChangeSource,
  DomainLogGenesis,
  StoredLogEntry,
  BootCheckpoint,
  BootResponse,
  NoticeSubscription,
  PublishedExportView,
  TransferredCasNode,
  RelayedSignal,
  AuthorityFactResult,
  LogSessionSnapshot,
  FoldedCut,
  CandidateProgram,
  CandidateSimulationOptions,
  DomainCandidate,
  FoldedCommand,
  DerivationEvidence,
  LogSessionOptions,
  SessionSyncResult,
  ChainTip,
  StatementDivergence,
  LogDivergence,
  ChainWalk,
  ProcessedNoticeReport,
  ForeignExportSubscription,
  ForeignImportActivationResult,
  SessionForkOptions,
  SessionForkResult,
  PendingOutboxItem,
  SettledCommand,
  FinalCut,
  SettledCommandRecord,
  InvalidLogEntry,
} from './log-session-types.js'
import {
  lockboxChunks,
  MAX_LOCKBOX_PRESENCE,
  lockboxRecipientDigest,
  LOG_BATCH_BYTES,
  LOG_SERVICE_CONTENT_BATCH_BYTES,
  LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES,
  errorMessage,
} from './log-session-wire-limits.js'
import type { LogCheckpointBundle, LogCheckpointBase } from './log-session-checkpoint-format.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { LogHistoryRequest, LogHistoryExport } from './log-session-history.js'

export {
  type AuthorityChange,
  type TrustAxesConfig,
  type DomainSpec,
  type ForkOriginMetadata,
  type LogChangeSource,
  type DomainLogGenesis,
  type CreateDomainLogOptions,
  type StoredLogEntry,
  type BootRequest,
  type BootCheckpoint,
  type BootResponse,
  type NoticeSubscription,
  type DeliveredNotice,
  type PublishedExportView,
  type ExportedViewPage,
  type ExportedViewLookupBundle,
  type SubmitEntryResult,
  type AdoptionStep,
  type RestoreStep,
  type RestoreProgress,
  type RestorePage,
  type LogExportPage,
  type TransferredCasNode,
  type RelayedSignal,
  type LogServiceInfo,
  type OpenLogParams,
  type AuthorityFactResult,
  type LogSessionSnapshot,
  type FoldedCut,
  type CandidateState,
  type CandidateProgram,
  type DomainCandidate,
  type FoldedCommand,
  type DerivationEvidence,
  type LogSessionOptions,
  type SessionSyncResult,
  type ChainTip,
  type StatementDivergence,
  type LogDivergence,
  type ProcessedNoticeReport,
  type ForeignExportSubscription,
  type ForeignImportActivationResult,
  type SessionForkOptions,
  type SessionForkResult,
  type SettledCommand,
  type FinalCut,
  type InvalidLogEntry,
} from './log-session-types.js'
export {
  type LogPrincipalIdentity,
  createLogIdentity,
  deriveLogPrincipal,
  type BootAuthProof,
  createBootAuthProof,
  verifyBootAuthProof,
  generateEpochKey,
  type GroupLockbox,
  sealGroupLockbox,
  openGroupLockbox,
  createPseudonym,
  pseudonymHash,
  deriveNotifyKey,
  computeOpaqueNoticeTag,
  type NotificationViewSpec,
  createNotificationView,
  buildSignedOuterNoticeHeader,
  encryptFactForGroup,
  decryptFactFromGroup,
} from './log-session-identity.js'
export {
  familyRootOf,
  type GroupEpochSpec,
  groupEpoch,
  computeGenesisLogId,
  verifyGroupEpochProof,
  verifyAuthorityBinding,
} from './log-session-genesis.js'
export {
  type TokenBucketQuotaState,
  createTokenBucketQuotaProgram,
} from './log-session-quota.js'
export {
  DEFAULT_DELEGATION_VIEW,
  MAX_LOCKBOX_PRESENCE,
  lockboxRecipientDigest,
  MAX_EXPORTED_VIEW_READ,
  EXPORTED_VIEW_PAGE_BYTES,
  RESTORE_PAGE_STATEMENTS,
  RESTORE_PAGE_ENTRIES,
  HANDOVER_FREEZE_MS,
  HANDOVER_MAX_FREEZE_MS,
  HANDOVER_PAGE_BYTES,
  DEFAULT_INGRESS_WINDOW_MS,
  MAX_FORK_RETAINED_ROOTS,
  REQUEST_FRESHNESS_MS,
  PULL_PAGE_ENTRIES,
  BOOT_DELTA_ENTRIES,
  SUBMIT_BATCH_ENTRIES,
  LOG_BATCH_BYTES,
  LOG_SERVICE_CONTENT_BATCH_BYTES,
  LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES,
  LOG_CHANGED_SIGNAL,
} from './log-session-wire-limits.js'
export {
  checkpointDerivation,
  LOG_CHECKPOINT_FORMAT,
  type LogCheckpointHeader,
  type LogCheckpointBundle,
  type LogCheckpointBase,
  encodeCheckpointHeader,
  checkpointStateRoot,
  encodeCheckpointBundle,
  decodeCheckpointBundle,
  signCheckpointClaim,
} from './log-session-checkpoint-format.js'
export {
  LogService,
  SIGNAL_RING_SIZE,
  SIGNAL_TTL_MS,
  SIGNAL_MAX_BYTES,
  SIGNAL_MAX_WAIT_MS,
  LOG_SERVICE_METHODS,
  type LogServiceMethod,
  type LogServiceApi,
} from './log-service-runtime.js'
export {
  createLog,
  publishCheckpointClaim,
  admitPrincipal,
  rotateGroupEpoch,
  removeMemberAndRotateGroup,
  reportBadNotice,
  confirmBadNotice,
  addGroupPseudonyms,
  activateForeignImport,
} from './log-session-authority-commands.js'
export {
  type LogHistorySource,
  restoreLog,
  transferLog,
  createTakeover,
  signTakeover,
} from './log-session-transfer.js'
export {
  LOG_HISTORY_FORMAT,
  LOG_HISTORY_MAX_STATEMENTS,
  LOG_HISTORY_MAX_FACTS,
  type LogHistoryRequest,
  type LogHistoryRun,
  type LogHistoryFact,
  type LogHistoryExport,
  type VerifiedLogEntry,
  type VerifiedLogFact,
  type VerifiedLogHistory,
  verifyLogHistory,
} from './log-session-history.js'
export type { ContentFetchLimits } from './content-fetch.js'

function compareFactOrder(a: SignedFact, b: SignedFact): number {
  const ta = a.authorTime ?? 0
  const tb = b.authorTime ?? 0
  if (ta !== tb) return ta - tb
  const aa = bytesToHex(a.author)
  const ab = bytesToHex(b.author)
  if (aa !== ab) return aa < ab ? -1 : 1
  const ia = computeFactId(a)
  const ib = computeFactId(b)
  return ia < ib ? -1 : ia > ib ? 1 : 0
}

const MAX_INVALID_ENTRY_DIAGNOSTICS = 64

export class LogSession {
  readonly logId: string
  readonly identity: LogPrincipalIdentity
  /** The service this session syncs with; after a handover, the successor it followed. */
  get host(): LogServiceApi | null {
    return this.#host
  }

  #host: LogServiceApi | null
  readonly #resolveService: ((endpoint: string) => LogServiceApi) | null
  readonly #now: () => number
  /**
   * The trust axes this session acts under: each is the stronger of what the log's genesis sets
   * (learned at boot) and what this session was opened with. A device never weakens a log's choice.
   */
  get trustAxes(): TrustAxesConfig {
    const g = this.#genesisAxes
    if (g === null) return this.#localAxes
    const rank = (v: string) => ['default', 'intermediate', 'hardened'].indexOf(v)
    const harder = <T extends string>(a: T, b: T): T => (rank(b) > rank(a) ? b : a)
    return {
      admission: harder(this.#localAxes.admission, g.admission),
      dataPath: harder(this.#localAxes.dataPath, g.dataPath),
      metadata: harder(this.#localAxes.metadata, g.metadata),
    }
  }

  readonly #localAxes: TrustAxesConfig
  #genesisAxes: TrustAxesConfig | null = null

  readonly #domainSpecs = new Map<string, DomainSpec>()
  readonly #engines = new Map<string, DomainFoldEngine>()
  readonly #viewEngines = new Map<string, IncrementalDatalogViews>()
  readonly #pinnedSnapshots = new Map<number, { readonly stateRoot: string; readonly importedViewRoots: Readonly<Record<string, string>> }>()
  #nextSnapshotPinId = 1
  /** Each domain's settled prefix, applied once: a sync applies only the records it added. */
  readonly #settledEngines = new Map<string, { readonly engine: DomainFoldEngine; applied: number }>()
  readonly #initialBindings: Array<{ domain: string; topic: string; programHash: string; initialState: unknown }> = []
  readonly #programs = new Map<string, DomainProgram>()
  readonly #groupKeys = new Map<string, Map<number, Uint8Array>>() // group -> epoch -> key
  readonly #pseudonymSeeds = new Map<string, Uint8Array>() // `${group}@${epoch}` -> this member's pseudonym seed
  readonly #cursors = new Map<string, number>() // domain -> last sequenced position
  /** Per domain (the authority under `AUTHORITY_DOMAIN`), the last statement whose chain this session checked. */
  readonly #chainTips = new Map<string, ChainTip>()
  /** Signed conflicts with a verified chain: the domains they name stop advancing. */
  readonly #divergence = new Map<string, StatementDivergence>()
  readonly #knownFacts = new Map<string, Map<string, SignedFact>>() // domain -> factId -> SignedFact
  /** Execution claims in the facts this session knows, by derivation (`chronolog:derive`). */
  #derivationClaims: DerivationClaimIndex | null = null
  /** Claim-carrying facts indexed by factId so replica claim filtering can verify guest credentials and withdrawals. */
  readonly #claimFacts = new Map<string, { readonly fact: SignedFact; readonly timeMs: number }>()
  /** Facts seen before the derivation module loaded (`#ensureDerivations` indexes them then). */
  #claimBacklog: SignedFact[] | null = null
  #derivations: DerivationModule | null = null

  /** Index a fact's execution claims (kept until the derivation module loads). */
  #ingestClaims(fact: SignedFact, timeMs?: number): void {
    ingestClaims(this.#derivationAccess, fact, timeMs)
  }

  /** Whether an indexed claim is authorized by the log's per-log `derivation_deciders` policy. */
  #claimAllowed(claim: { readonly signerHex: string; readonly factId: string }): boolean {
    return claimAllowed(this.#derivationAccess, claim)
  }

  /** Whether this session's signer is permitted by the log's `derivation_deciders` policy to publish execution claims. */
  #canIAttest(fact: Pick<SignedFact, 'author' | 'parts' | 'target'>, timeMs: number): boolean {
    return canIAttest(this.#derivationAccess, fact, timeMs)
  }

  /** Load `chronolog:derive` (once), and index the claims seen so far. */
  #ensureDerivations(): Promise<void> {
    return ensureDerivations(this.#derivationAccess)
  }
  /** Derivation answers this session's folds learned, by execution key: how each is known (executed or claimed). */
  readonly #derivationAnswers = new Map<string, DerivationAnswer>()
  /** Only the exact preflight fact may contribute evidence. Simulations share the binding and its table. */
  readonly #derivationUses = new Map<string, { factId: string; answers: Map<string, DerivationAnswer> }>()
  readonly #overturnedDomains = new Set<string>()
  /** Executed answers an attesting session has yet to publish claims for (`publishAttestations`). */
  readonly #pendingAttestations = new Map<string, { readonly domain: string; readonly answer: DerivationAnswer; readonly intentId?: string }>()
  /** Fact ids authored with `attest: 'deferred'` whose executed answers should be published when folded. */
  readonly #deferredAttestFacts = new Set<string>()
  /** Non-zero while folding an unpublished local branch (cache answers, never queue parent attestations). */
  #suppressPendingAttestations = 0
  /** Each domain's derivation tables (one per granted binding). */
  readonly #derivationTables = new Map<string, Set<DerivationTable>>()
  /** What claims this session saw contradicted: disputes, equivocations, overturned answers. */
  readonly #derivationEvidence: DerivationEvidence[] = []

  /** Claims this session found contradicted (the evidence a challenge carries), oldest first. */
  get derivationEvidence(): readonly DerivationEvidence[] {
    return [...this.#derivationEvidence]
  }
  readonly #invalidEntries: InvalidLogEntry[] = []
  readonly #settledHistory = new Map<string, SettledCommandRecord[]>() // domain -> ordered settled commands with exact links
  readonly #settledFactIds = new Map<string, Set<string>>() // domain -> O(1) settled factId set
  /**
   * Per domain, what the live engine folded: the first `settledCount` records of `settled`, then
   * `provisional` in fold order. Never changed in place (a snapshot keeps it): a settled record
   * inserted inside that prefix copies the history array first.
   */
  readonly #liveFold = new Map<string, Omit<FoldedCut, 'engine'>>()
  readonly #pendingOutbox: PendingOutboxItem[] = []
  readonly #notificationViews = new Map<string, NotificationViewSpec>()
  #activeNotificationView: NotificationViewSpec | null = null
  readonly #subscriptionsByGroup = new Map<string, { subscriptionId: string; selectors: readonly string[]; layer1Wakeups: boolean }>()
  readonly #foreignSubscriptions = new Map<string, ForeignExportSubscription>()
  /** Verified foreign lookup results indexed by `${alias}@${sourceHeight}:${keyHex}` -> boolean. */
  readonly #verifiedForeignLookups = new Map<string, boolean>()
  readonly #latestForeignCut = new Map<string, ForeignImportCutRef>()
  #rewrappedTotal = 0
  #online = true
  #lastBootResponse: BootResponse | null = null
  #authorityChecker: ((principalHex: string, action: string, resource: string, foreignImports?: Readonly<Record<string, ForeignImportCutRef>>) => boolean) | null = null
  /** This session's own fold of the log's authority domain (from the host), once it has the genesis. */
  #authorityView: LogAuthorityView | null = null
  #takeovers: readonly SequencerTakeover[] = []
  readonly #modulePrograms: ModulePrograms | null
  readonly #deriveOptions: NonNullable<LogSessionOptions['modules']>['derive']
  readonly #store: LogSessionStore | null
  readonly #onBindings: (() => void) | undefined

  constructor(options: LogSessionOptions) {
    this.logId = options.logId
    this.identity = options.identity
    this.#host = options.host ?? null
    this.#resolveService = options.resolveService ?? null
    this.#onBindings = options.onBindings
    this.#now = options.now ?? Date.now
    this.#store = options.store === undefined ? null : new LogSessionStore(options.store, options.logId)
    const modules = options.modules === undefined ? undefined : { ...options.modules }
    const derive = this.#deriveOptions = captureLogDeriveOptions(modules?.derive)
    if (modules !== undefined) this.#claimBacklog = []
    this.#modulePrograms = modules === undefined ? null : new ModulePrograms({
      logId: options.logId,
      cas: modules.cas,
      sandbox: modules.sandbox,
      ...(modules.maxMemoryBytes !== undefined ? { maxMemoryBytes: modules.maxMemoryBytes } : {}),
      deriveHost: binding => {
        const descriptors = bindingDerivations(binding)
        if (descriptors === null) return undefined
        const claims = this.#derivationClaims!
        const evidence = (e: DerivationEvidence) => { this.#derivationEvidence.push(e) }
        const table = new this.#derivations!.DerivationTable({
          cas: modules.cas,
          // Outputs, read sets and checkpoints are stored and published as plain content: a private
          // domain's would leak, so its derivations are refused until they are sealed
          ...(this.#domainSpecs.get(binding.domain)?.label !== 'public' ? { refuse: "DERIVE_PRIVATE_DOMAIN_UNSUPPORTED: derivations aren't available in private domains yet" } : {}),
          sandbox: modules.sandbox,
          allowed: new Set(descriptors),
          policy: derive?.policy ?? { mode: 'execute' },
          ...(derive?.continuationRunners === undefined ? {} : { continuationRunners: derive.continuationRunners }),
          ...(derive?.maxContinuationReplaySteps === undefined ? {} : { maxContinuationReplaySteps: derive.maxContinuationReplaySteps }),
          claims: drvHash => claims.claims(drvHash).filter(c => this.#claimAllowed(c)),
          fetchClaimNodes: async hashes => { await this.fetchContent(hashes, undefined, { links: false }) },
          logId: this.logId,
          isDeterministicCode: isDeterministicSandboxCode,
          onAnswer: a => {
            this.#derivationAnswers.set(a.keys.execKey, a)
            // Queue executions even if a later part interrupts preflight. Publication deduplicates
            // against the signed fact once authoring completes.
            if ((derive?.attest === true || derive?.attest === 'deferred') && a.basis === 'executed' && this.#suppressPendingAttestations === 0) {
              this.#pendingAttestations.set(JSON.stringify([binding.domain, a.keys.execKey]), { domain: binding.domain, answer: a })
            }
          },
          onUse: (a, factId) => {
            const collector = this.#derivationUses.get(binding.domain)
            if (collector !== undefined && collector.factId === factId) collector.answers.set(a.keys.execKey, a)
            if (a.basis === 'executed' && this.#suppressPendingAttestations === 0 && factId !== undefined) {
              const key = JSON.stringify([binding.domain, a.keys.execKey])
              const shouldQueue = derive?.attest === true || derive?.attest === 'deferred' || this.#deferredAttestFacts.has(factId)
              if (shouldQueue) {
                this.#pendingAttestations.set(key, { domain: binding.domain, answer: a, intentId: factId })
                this.#deferredAttestFacts.delete(factId)
              }
            }
          },
          onDispute: d => evidence({ kind: 'dispute', domain: binding.domain, topic: binding.topic, drvHash: d.drvHash, outputs: d.outputs }),
          onEquivocation: (signerHex, drvHash, readsRoot) => evidence({ kind: 'equivocation', domain: binding.domain, topic: binding.topic, drvHash, signerHex, readsRoot }),
          onOverturn: o => {
            // Verification can stop on the next answer. Invalidate now, before that await.
            this.#settledEngines.delete(binding.domain)
            this.#overturnedDomains.add(binding.domain)
            evidence({ kind: 'overturn', domain: binding.domain, topic: binding.topic, drvHash: o.drvHash, claimedOutputRoot: o.claimedOutputRoot, executedOutputRoot: o.executedOutputRoot, claimers: o.claimers })
          },
        })
        let tables = this.#derivationTables.get(binding.domain)
        if (tables === undefined) this.#derivationTables.set(binding.domain, tables = new Set())
        tables.add(table)
        return table
      },
    })
    this.#localAxes = {
      admission: options.trustAxes?.admission ?? 'default',
      dataPath: options.trustAxes?.dataPath ?? 'default',
      metadata: options.hideMetadata ? 'hardened' : (options.trustAxes?.metadata ?? 'default'),
    }

    for (const spec of options.domains) {
      this.#domainSpecs.set(spec.domain, spec)
      const engine = new DomainFoldEngine({
        domain: spec.domain,
        label: spec.label,
        isDefaultDomain: spec.isDefaultDomain,
        topics: spec.topics,
      })
      for (const prog of options.programs ?? []) {
        this.#programs.set(prog.hash, prog)
        engine.registerProgram(prog)
      }
      this.#engines.set(spec.domain, engine)
      this.#cursors.set(spec.domain, 0)
      this.#knownFacts.set(spec.domain, new Map())
      this.#settledHistory.set(spec.domain, [])
      this.#settledFactIds.set(spec.domain, new Set())
    }

    for (const b of options.initialBindings ?? []) {
      const eng = this.#engines.get(b.domain)
      if (eng) {
        eng.bindInitial(b.topic, b.programHash, b.initialState ?? {})
        this.#initialBindings.push({
          domain: b.domain,
          topic: b.topic,
          programHash: b.programHash,
          initialState: structuredClone(b.initialState ?? {}),
        })
      }
    }
  }

  /** A session that first restores what its store holds (facts, outbox, authority, keys). */
  static async open(options: LogSessionOptions): Promise<LogSession> {
    const session = new LogSession(options)
    await session.#restore()
    return session
  }

  #restore(): Promise<void> {
    return restore(this.#persistenceAccess)
  }

  readonly #changeListeners = new Set<(domains: readonly string[], source: LogChangeSource) => void>()
  #changeSource: LogChangeSource = 'local'

  /**
   * Call `listener` with the domains whose state changed and where the change came from (`store`:
   * taken from the device store another session wrote); returns the unsubscribe.
   */
  onChange(listener: (domains: readonly string[], source: LogChangeSource) => void): () => void {
    this.#changeListeners.add(listener)
    return () => this.#changeListeners.delete(listener)
  }

  #notifyChange(domains: readonly string[]): void {
    const source = this.#changeSource
    for (const l of this.#changeListeners) {
      try {
        l(domains, source)
      } catch {
        // A listener's failure is its own
      }
    }
  }

  /** The domain a topic folds in: its on-log binding's, else the domain that lists it. */
  domainOfTopic(topic: string): string | undefined {
    const bound = this.#authorityView?.latest().registers.bindings.get(topic)
    if (bound !== undefined && this.#domainSpecs.has(bound.domain)) return bound.domain
    for (const [name, spec] of this.#domainSpecs) if (spec.topics.includes(topic)) return name
    for (const [name, engine] of this.#engines) if (engine.topics.has(topic)) return name
    return undefined
  }

  /** Domains of this session, with their labels. */
  get domains(): readonly DomainSpec[] {
    return [...this.#domainSpecs.values()]
  }

  /** Facts authored here and not yet settled by the host. */
  get pendingCount(): number {
    return this.#pendingOutbox.length
  }

  /**
   * A domain's settled commands in settled order, after `after` (a `(height, position)` place),
   * at most `limit`: who wrote each, when, its command parts (decrypted, for a private domain this
   * session holds the key of) and each part's outcome in the settled fold (absent until folded).
   */
  settledCommands(
    domain: string,
    { after, limit = 100 }: { readonly after?: { readonly height: number; readonly position: number }; readonly limit?: number } = {},
  ): readonly SettledCommand[] {
    const history = this.#settledHistory.get(domain)
    if (history === undefined) return []
    const out: SettledCommand[] = []
    for (let i = 0; i < history.length && out.length < limit; i++) {
      const rec = history[i]!
      if (after !== undefined && (rec.height < after.height || (rec.height === after.height && rec.position <= after.position))) continue
      out.push(this.#describeSettled(domain, history, i))
    }
    return out
  }

  /**
   * The settled command facts of a public domain that target this log's fork family (REDESIGN §8.5),
   * in settled order and exactly as their authors signed them: what another log of the family imports
   * (`importFamilyFacts`) to follow this log or to merge from it. Facts this device verified on pull.
   */
  familyFacts(
    domain: string,
    { after, limit = 100 }: { readonly after?: { readonly height: number; readonly position: number }; readonly limit?: number } = {},
  ): readonly { readonly height: number; readonly position: number; readonly factId: string; readonly fact: SignedFact }[] {
    const spec = this.#domainSpecs.get(domain)
    if (spec === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    if (spec.label !== 'public') throw new Error(`FAMILY_IMPORT_PRIVATE_DOMAIN:${domain}`)
    const history = this.#settledHistory.get(domain) ?? []
    const out: { height: number; position: number; factId: string; fact: SignedFact }[] = []
    for (const rec of history) {
      if (out.length >= limit) break
      if (after !== undefined && (rec.height < after.height || (rec.height === after.height && rec.position <= after.position))) continue
      if (rec.fact.target.kind !== 'family') continue
      out.push({ height: rec.height, position: rec.position, factId: rec.factId, fact: rec.fact })
    }
    return out
  }

  /**
   * `familyFacts`, reaching before the domain's checkpoint when the session started from one: the
   * settled facts the checkpoint stands in for are fetched from the service (a page at a time),
   * each in a statement the sequencer signed that commits to it, each fact's signature checked. They
   * are returned, not folded or kept. After the checkpoint, the local history answers.
   */
  fetchFamilyFacts(
    domain: string,
    options: { readonly after?: { readonly height: number; readonly position: number }; readonly limit?: number } = {},
  ): Promise<readonly { readonly height: number; readonly position: number; readonly factId: string; readonly fact: SignedFact }[]> {
    return fetchFamilyFacts(this.#foreignAccess, domain, options)
  }

  /**
   * Admit command facts of another log of this log's fork family, with their original signatures
   * (a union merge, REDESIGN §8.5): following a parent, or merging from a copy. The facts keep their
   * authors and author times; this log's rules alone decide each one, as for a write of its own, so
   * an author this log does not let write is refused. Only `family`-targeted public command facts
   * of this family qualify. A fact this log already holds is admitted once (`known`).
   */
  importFamilyFacts(
    domain: string,
    facts: readonly SignedFact[],
  ): Promise<readonly ({ readonly factId: string; readonly ok: true; readonly known: boolean } | { readonly factId: string; readonly ok: false; readonly code: string; readonly reason: string })[]> {
    return importFamilyFacts(this.#foreignAccess, domain, facts)
  }

  #describeSettled(domain: string, history: readonly SettledCommandRecord[], i: number): SettledCommand {
    const rec = history[i]!
    const engine = this.#settledEngines.get(domain)
    const folded = engine === undefined ? 0 : engine.applied
    const credential = credentialOf(rec.fact)
    return {
      domain,
      height: rec.height,
      position: rec.position,
      factId: rec.factId,
      authorHex: bytesToHex(rec.fact.author),
      authorTimeMs: rec.fact.authorTime,
      statementTimeMs: rec.statementTimeMs,
      ...(credential !== null ? { credentialAccount: credential.accountId } : {}),
      ...(this.#authorityView?.withdrawn(rec.factId, Number.MAX_SAFE_INTEGER) === true ? { withdrawn: true as const } : {}),
      // Evidence (a guest's credential) is no part of what the fact asks
      parts: rec.fact.parts.flatMap((part, partIndex) => {
        if (isEvidenceAssertionPart(part)) return []
        const outcome = i < folded ? engine!.engine.getOutcome(rec.factId, partIndex) : undefined
        const settled = outcome === undefined ? {} : { outcome: outcome.status, ...(outcome.reason !== undefined ? { reason: outcome.reason } : {}) }
        return [part.kind === 'command'
          ? { kind: 'command' as const, topic: part.topic, command: part.command, input: part.input, ...settled }
          : { kind: part.kind, topic: (part as { topic?: string }).topic ?? '', ...settled }]
      }),
    }
  }

  /** One settled fact as `settledCommands` describes it, or undefined if it is not settled here. */
  settledCommand(domain: string, factId: string): SettledCommand | undefined {
    const history = this.#settledHistory.get(domain)
    if (history === undefined || this.#settledFactIds.get(domain)?.has(factId) !== true) return undefined
    const index = history.findIndex(rec => rec.factId === factId)
    return index < 0 ? undefined : this.#describeSettled(domain, history, index)
  }

  /**
   * The commands a snapshot's domain state folded, in fold order: its settled prefix (from the
   * domain's checkpoint, when it started from one), then the provisional facts on top. Each part
   * carries its outcome in that state. Facts this device cannot read are not folded, so not listed.
   */
  foldedCommands(snapshot: LogSessionSnapshot, domain: string): readonly FoldedCommand[] {
    const captured = snapshot.domains.get(domain)
    if (captured === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    const { settled, settledCount, provisional, engine } = captured.folded
    const describe = (factId: string, fact: SignedFact, settlement?: FoldedCommand['settlement']): FoldedCommand => ({
      domain,
      factId,
      authorHex: bytesToHex(fact.author),
      authorTimeMs: fact.authorTime,
      operationId: fact.commandId ?? factId,
      ...(settlement !== undefined ? { settlement } : {}),
      parts: fact.parts.map((part, partIndex) => {
        const outcome = engine.getOutcome(factId, partIndex)
        const folded = outcome === undefined ? {} : { outcome: outcome.status, ...(outcome.reason !== undefined ? { reason: outcome.reason } : {}) }
        return part.kind === 'command'
          ? { kind: 'command' as const, topic: part.topic, command: part.command, input: part.input, ...folded }
          : { kind: part.kind, topic: (part as { topic?: string }).topic ?? '', ...folded }
      }),
    })
    const out: FoldedCommand[] = []
    for (let i = 0; i < settledCount; i++) {
      const rec = settled[i]!
      out.push(describe(rec.factId, rec.fact, { height: rec.height, position: rec.position, statementTimeMs: rec.statementTimeMs }))
    }
    for (const fact of provisional) out.push(describe(computeFactId(fact), fact))
    return out
  }

  /** Whether a fact is settled (sequenced by the host and verified here). */
  isSettled(domain: string, factId: string): boolean {
    return this.#settledFactIds.get(domain)?.has(factId) ?? false
  }

  /**
   * Whether a fact's settled outcome is final: it is settled, every fact the service settled before
   * it has been pulled (its position is inside the contiguous prefix the domain's cursor covers), and
   * the settled fold has applied it. A fact can be settled before that (its own settlement arrives
   * with the submit response while an earlier peer write has not been pulled yet); its outcome in the
   * settled fold can then still change when the earlier write lands and the fold re-sorts.
   */
  isFinal(domain: string, factId: string): boolean {
    if (!this.isSettled(domain, factId)) return false
    const cursor = this.#cursors.get(domain) ?? 0
    const history = this.#settledHistory.get(domain) ?? []
    const applied = this.#settledEngines.get(domain)?.applied ?? 0
    // Recent writes sit at the end of the settled history: search backwards
    for (let i = Math.min(applied, history.length) - 1; i >= 0; i--) {
      const rec = history[i]!
      if (rec.factId === factId) return rec.position <= cursor
    }
    return false
  }

  /** Under the domain lock, independently execute every claim before releasing a result.
   * A corrected prefix can reach new requests, so check the rebuilt fold as well. */
  #verifyForRelease(domain: string): Promise<boolean> {
    return verifyForRelease(this.#derivationAccess, domain)
  }

  /**
   * Ask a topic's program against the domain's final state: the settled fold, when every fact it
   * folded is final (`isFinal`), so every replica holding that prefix answers alike and no later
   * fact can change the answer's cut. `cut` is the last folded entry (else the checkpoint the fold
   * started from); `binding` is the program that answered. `pending` while the fold holds a fact
   * past the pulled prefix, or the topic has no program there.
   */
  async queryFinal(domain: string, topic: string, input: unknown): Promise<
    | { readonly kind: 'final'; readonly value: unknown; readonly binding: BindRegister; readonly cut: FinalCut }
    | { readonly kind: 'pending'; readonly reason: 'not-folded' | 'prefix-incomplete' | 'topic-not-bound' | 'unverified-claims' }
  > {
    return this.#withDomainLock(domain, async () => {
      // A final read is what leaves the replica (effects are released from it): nothing in it may
      // rest on a claim this replica has not run. Run them; a contradicted one is folded again.
      if (!await this.#verifyForRelease(domain)) return { kind: 'pending', reason: 'unverified-claims' } as const
      let base = this.#settledEngines.get(domain)
      if (base === undefined) {
        if (!this.#domainSpecs.has(domain) || (this.#settledHistory.get(domain)?.length ?? 0) > 0) return { kind: 'pending', reason: 'not-folded' } as const
        // A domain with no settled fact yet: its final prefix is empty (or its checkpoint)
        base = { engine: await this.#baseEngine(domain), applied: 0 }
        this.#settledEngines.set(domain, base)
      }
      const last = base.applied > 0 ? this.#settledHistory.get(domain)![base.applied - 1]! : undefined
      if (last !== undefined && last.position > (this.#cursors.get(domain) ?? 0)) return { kind: 'pending', reason: 'prefix-incomplete' } as const
      const hash = base.engine.getBinding(topic)
      // A topic bound since the fold's last fact has no fact of its program yet: its initial state
      const latest = this.#authorityView?.latest().registers.bindings.get(topic)
      const program = hash !== undefined ? this.#modulePrograms?.get(hash, domain)
        : latest !== undefined && latest.domain === domain && this.#modulePrograms !== null ? await this.#programFor(latest) : undefined
      if (program === undefined) return { kind: 'pending', reason: 'topic-not-bound' } as const
      const read = this.#programReadContext(base.engine)
      const state = hash !== undefined ? base.engine.getTopicState(topic) : structuredClone(latest!.initialState)
      if (hash === undefined) {
        read.topics[topic] = state
        read.topicPrograms.set(topic, program.hash)
      }
      const value = await program.query(state, input, read)
      const cp = this.#checkpointBases.get(domain)
      const cut: FinalCut = last !== undefined
        ? { height: last.height, position: last.position, statementTimeMs: last.statementTimeMs }
        : { height: cp?.height ?? 0, position: cp?.position ?? 0, statementTimeMs: null }
      return { kind: 'final', value, binding: program.binding, cut } as const
    })
  }

  /** Resolve once the session's local writes are durable. */
  async flush(): Promise<void> {
    await this.#store?.flush()
  }

  /** Move a domain's cursor (the authority's included) and the chain tip it reached, together. */
  #setCursor(domain: string, position: number, tip: ChainTip | null = this.#chainTips.get(domain) ?? null): void {
    // Both only move on: a pull that ran alongside a later one never takes either back
    const current = domain === AUTHORITY_DOMAIN ? this.#authorityCursor : (this.#cursors.get(domain) ?? 0)
    if (position < current) return
    const held = this.#chainTips.get(domain) ?? null
    if (held !== null && (tip === null || tip.height < held.height)) tip = held
    if (tip !== null) this.#chainTips.set(domain, tip)
    if (domain === AUTHORITY_DOMAIN) {
      this.#authorityCursor = position
      this.#store?.putAuthorityCursor(position, tip)
      return
    }
    this.#cursors.set(domain, position)
    this.#store?.putCursor(domain, position, tip)
  }

  /**
   * Where this session's reading of the log stands against the sequencer's word: signed statements
   * that conflict with ones it verified (those domains stop advancing), and settled authority facts
   * its own replay refused. Empty while the log is consistent; a missing or late answer never adds
   * to it (a gap is re-pulled, and reported in a sync's `rejected` while it lasts).
   */
  get divergence(): LogDivergence {
    return {
      statements: [...this.#divergence.values()],
      authority: this.#authorityView === null ? [] : [...this.#authorityView.diverged],
    }
  }

  /** The last statement of a domain's chain this session verified (`authority` for the authority domain). */
  chainTipOf(domain: string): ChainTip | undefined {
    return this.#chainTips.get(domain)
  }

  #noteDivergence(d: StatementDivergence): void {
    if (this.#divergence.has(d.domain)) return
    this.#divergence.set(d.domain, d)
    this.#notifyChange(d.domain === AUTHORITY_DOMAIN ? [...this.#domainSpecs.keys()] : [d.domain])
  }

  #divergedRejection(domain: string): { factId: string; code: string; reason: string } {
    const d = this.#divergence.get(domain)!
    return { factId: `domain:${domain}`, code: 'DOMAIN_DIVERGED', reason: `${d.kind} at height ${d.height}: ${d.verifiedHash} vs ${d.conflictingHash}` }
  }

  /**
   * Check a page's statements against `domain`'s verified chain: from the last statement verified,
   * each next height must name its predecessor's hash and settle the positions that follow on (or
   * none). Statements the page leaves out between are fetched by height (with `fill`). Entries of a
   * statement that does not link are not taken; a signed conflict marks the domain diverged.
   */
  #walkChain(
    domain: string,
    cursor: number,
    entries: readonly StoredLogEntry[],
    statements: readonly DomainSettlementStatement[],
    takeovers: readonly SequencerTakeover[],
    fill: boolean,
  ): Promise<ChainWalk> {
    return walkChain(this.#syncAccess, domain, cursor, entries, statements, takeovers, fill)
  }

  /**
   * Take a page's entries past `cursor` that the walk settled, in position order and without a
   * gap, up to the first one this device holds no key for yet; then move the cursor, and the chain
   * tip with it, to where it got. Entries past the verified chain wait for the next pull.
   */
  #ingestChainedPage(
    domain: string,
    cursor: number,
    entries: readonly StoredLogEntry[],
    walk: ChainWalk,
  ): Promise<{ readonly reached: number; readonly lockedAt?: number; readonly newCount: number; readonly touched: boolean }> {
    return ingestChainedPage(this.#syncAccess, domain, cursor, entries, walk)
  }

  /** Domains (`authority` included) whose kept history starts at height 0 (`LogSessionStore`). */
  readonly #historyComplete = new Set<string>()

  /**
   * Keep the verified history a cursor move takes in: the linked statements up to `reached` past
   * the current tip, and the entries taken. Call before the tip moves.
   */
  #keepHistory(
    domain: string,
    linked: readonly DomainSettlementStatement[],
    reached: number,
    entries: readonly { readonly entry: StoredLogEntry; readonly byReference: boolean }[],
  ): void {
    const store = this.#store
    if (store === null) return
    for (const { entry, byReference } of entries) store.putHistoryEntry(domain, entry, byReference)
    const from = this.#chainTips.get(domain)?.height ?? -1
    for (const st of linked) {
      if (st.to > reached) break
      if (st.height <= from) continue
      store.putHistoryStatement(domain, st)
      if (st.height === 0 && !this.#historyComplete.has(domain)) {
        this.#historyComplete.add(domain)
        store.markHistoryComplete(domain)
      }
    }
  }

  /**
   * Link statements past a domain's verified tip that settle no entry (a domain's height 0 before
   * its first write, an exported view, an authority link height), up to `tipHeight`: fetched by
   * height, each in the sequencer chain, naming its predecessor and settling nothing. A pull never
   * carries them (it pages entries), and a replica that restores its service needs them.
   */
  #linkEmptyTail(domain: string, tipHeight: number, takeovers: readonly SequencerTakeover[]): Promise<void> {
    return linkEmptyTail(this.#syncAccess, domain, tipHeight, takeovers)
  }

  /** The chain tip a cursor at `reached` stands on: the last linked statement that settles nothing past it. */
  #tipAt(domain: string, linked: readonly DomainSettlementStatement[], reached: number): ChainTip | null {
    return tipAt(this.#syncAccess, domain, linked, reached)
  }

  setOnline(online: boolean): void {
    this.#online = online
  }

  get online(): boolean {
    return this.#online
  }

  get rewrappedTotal(): number {
    return this.#rewrappedTotal
  }

  get lastBootResponse(): BootResponse | null {
    return this.#lastBootResponse
  }

  /** Optional custom authority predicate (e.g., gating commands on imported foreign cuts at exact committed height). */
  setAuthorityChecker(
    checker: (
      principalHex: string,
      action: string,
      resource: string,
      foreignImports?: Readonly<Record<string, ForeignImportCutRef>>,
    ) => boolean,
  ): void {
    this.#authorityChecker = checker
    // Settled commands were decided by the old checker: replay them under the new one
    this.#settledEngines.clear()
  }

  getEngine(domain: string): DomainFoldEngine {
    const eng = this.#engines.get(domain)
    if (!eng) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    return eng
  }
  /** The log's authority as this session folded it from the host (null before the first sync). */
  get authority(): LogAuthorityView | null {
    return this.#authorityView
  }

  /**
   * The authority height this device has verified: its verified chain tip, which counts heights
   * that settled no fact (a write after a quiet spell links a fresh one), so never below the view's
   * last fact. A domain fact linking a height at or below it folds settled.
   */
  #authorityReached(): number {
    return Math.max(this.#authorityView?.height ?? 0, this.#chainTips.get(AUTHORITY_DOMAIN)?.height ?? 0)
  }

  #authorityCursor = 0
  #chainFor: { readonly takeovers: readonly SequencerTakeover[]; readonly chain: SequencerChain } | null = null

  #ensureAuthorityView(genesis: DomainLogGenesis): LogAuthorityView {
    if (this.#authorityView === null) {
      this.#authorityView = this.#newAuthorityView(genesis)
      // Folds made without the log's authority are redone under it
      this.#settledEngines.clear()
    }
    return this.#authorityView
  }

  /** An authority view of this log: from the genesis, or from a verified `base` (a checkpoint's). */
  #newAuthorityView(
    genesis: DomainLogGenesis,
    base?: { readonly height: number; readonly registers: AuthorityRegisters; readonly evaluation: ReferenceResult },
  ): LogAuthorityView {
    return newAuthorityView(this.#authorityAccess, genesis, base)
  }

  /** Pull the authority domain's new facts and fold them; returns how many were new. One pull at a time. */
  #pullAuthority(): Promise<number> {
    const run = this.#authorityPull.then(() => this.#pullAuthorityNow())
    this.#authorityPull = run.then(() => undefined, () => undefined)
    return run
  }

  #authorityPull: Promise<void> = Promise.resolve()

  #pullAuthorityNow(): Promise<number> {
    return pullAuthorityNow(this.#authorityAccess)
  }

  /** Domains whose unread history the service dropped (`HISTORY_PRUNED`): they start again from a checkpoint. */
  readonly #prunedBehind = new Set<string>()

  /** Domains this device fell behind the service's kept history on: install a newer checkpoint with `rebase`. */
  prunedBehind(): readonly string[] {
    return [...this.#prunedBehind]
  }

  /** Domains whose checkpoint base was made before the log's latest withdrawal (`#foldWithoutWithdrawn`). */
  readonly #checkpointStale = new Set<string>()

  /** Whether `domain` started from a checkpoint that still holds facts the log withdrew since. */
  checkpointStale(domain: string): boolean {
    return this.#checkpointStale.has(domain)
  }

  /** Bind topics the authority bound since: their programs and initial states are readable at once. */
  async #applyNewBindings(): Promise<void> {
    if (this.#authorityView === null || this.#modulePrograms === null) return
    const changed: string[] = []
    for (const [domain, engine] of this.#engines) {
      const before = new Map([...engine.topics].map(t => [t, engine.getBinding(t)]))
      await this.#syncBindings(engine, domain, Number.MAX_SAFE_INTEGER)
      if ([...engine.topics].some(t => engine.getBinding(t) !== before.get(t))) changed.push(domain)
    }
    if (changed.length > 0) this.#notifyChange(changed)
  }

  /**
   * Bring an engine's bindings to the log's on-log bindings at authority height `height`: each
   * topic bound in this domain runs its pinned module (fetched from the host when absent).
   */
  async #syncBindings(engine: DomainFoldEngine, domain: string, height: number): Promise<void> {
    if (this.#authorityView === null || this.#modulePrograms === null) return
    for (const b of this.#authorityView.bindings(height).values()) {
      if (b.domain !== domain || engine.getBinding(b.topic) === b.programHash) continue
      const program = await this.#programFor(b)
      if (!engine.hasProgram(program.hash)) engine.registerProgram(program)
      engine.rebind(b.topic, program.hash, b.initialState)
    }
  }

  async #programFor(b: BindRegister): Promise<ModuleProgram> {
    const programs = this.#modulePrograms!
    if (bindingDerivations(b) !== null) await this.#ensureDerivations()
    const missing = await programs.missing(b)
    if (missing.length > 0) await this.fetchContent(missing)
    return programs.forBinding(b)
  }

  /** The log's on-log bindings as this session's authority view holds them now (empty before it has one). */
  bindings(): readonly BindRegister[] {
    return this.#authorityView === null ? [] : [...this.#authorityView.bindings(Number.MAX_SAFE_INTEGER).values()]
  }

  /** The program a topic of a domain runs now, when it is bound on-log to a module. */
  programOf(domain: string, topic: string): ModuleProgram | undefined {
    const hash = this.#engines.get(domain)?.getBinding(topic)
    return hash === undefined ? undefined : this.#modulePrograms?.get(hash, domain)
  }

  /** Register an incremental Datalog/Prolly view engine for `domain` (readable by ephemeral topics via `ctx.importLocalView`, never by durable reducers). */
  registerViewEngine(domain: string, views: IncrementalDatalogViews): void {
    this.#viewEngines.set(domain, views)
  }

  getViewEngine(domain: string): IncrementalDatalogViews | undefined {
    return this.#viewEngines.get(domain)
  }

  subscribeView(domain: string, relation: string, listener: RelationDeltaListener): () => void {
    const views = this.#viewEngines.get(domain)
    if (views === undefined) throw new Error(`SESSION_UNKNOWN_VIEW_DOMAIN:${domain}`)
    return views.subscribe(relation, listener)
  }

  #computeCommitmentParts(): {
    readonly rootEntries: readonly (readonly [string, string])[]
    readonly bindingEntries: readonly (readonly [string, string, string])[]
    readonly authorityRoot: string | null
    readonly bindingsRoot: string
    readonly importedViewRoots: Readonly<Record<string, string>>
    readonly stateRoot: string
  } {
    const rootEntries: Array<[string, string]> = []
    const bindingEntries: Array<[string, string, string]> = []
    for (const [domain, engine] of [...this.#engines.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      rootEntries.push([domain, engine.computeStateRoot()])
      for (const topic of [...engine.topics].sort()) {
        const hash = engine.getBinding(topic)
        if (hash !== undefined) bindingEntries.push([domain, topic, hash])
      }
    }
    const bindingsRoot = bytesToHex(sha256Sync(encodeKernelCbor(['chronolog/bindings/v1', bindingEntries])))
    const rawGrants = this.#authorityView !== null ? this.#authorityView.grants(Number.MAX_SAFE_INTEGER) : undefined
    const authorityRoot = rawGrants === undefined
      ? null
      : bytesToHex(sha256Sync(encodeKernelCbor([
          'chronolog/authority-cut/v1',
          Object.entries(rawGrants)
            .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
            .map(([p, caps]) => [p, [...caps].sort()]),
        ])))
    const viewRootEntries: Array<[string, string]> = []
    const importedViewRoots: Record<string, string> = {}
    for (const [domain, views] of [...this.#viewEngines.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      for (const rel of [...views.analyzed.relations.keys()].sort()) {
        const r = views.rootOf(rel)
        if (r !== null) {
          const k = `${domain}:${rel}`
          importedViewRoots[k] = r
          viewRootEntries.push([k, r])
        }
      }
    }
    const stateRoot = bytesToHex(sha256Sync(encodeKernelCbor([
      'chronolog/session-state/v2',
      rootEntries,
      authorityRoot,
      bindingsRoot,
      viewRootEntries,
    ])))
    return {
      rootEntries,
      bindingEntries,
      authorityRoot,
      bindingsRoot,
      importedViewRoots: Object.freeze(importedViewRoots),
      stateRoot,
    }
  }

  // ── Checkpoints: a domain's settled state as data, so a reader starts from it, not from height 0 ──

  /** Domains whose settled fold starts from a checkpoint instead of the genesis (`installCheckpoints`). */
  readonly #checkpointBases = new Map<string, LogCheckpointBase>()

  /** Where a domain's settled fold starts: its checkpoint, if it booted from one. */
  checkpointBaseOf(domain: string): { readonly height: number; readonly position: number; readonly withdrawn: number } | undefined {
    const b = this.#checkpointBases.get(domain)
    return b === undefined ? undefined : { height: b.height, position: b.position, withdrawn: b.withdrawn ?? 0 }
  }

  /**
   * The domain's settled state at its verified chain tip, as a checkpoint bundle: the state, the
   * content it references (SQLite pages and the like), and the authority registers at the height
   * the tip links, so a reader needs no history before it. `null` while settled facts wait to be
   * folded or the tip is not yet reached. `stateRoot` is what a claim signs.
   */
  exportCheckpoint(domain: string): Promise<LogCheckpointBundle | null> {
    return exportCheckpoint(this.#checkpointsAccess, domain)
  }

  /**
   * Start empty domains from checkpoints instead of their history. Each bundle must hash to its
   * claim's output root, the claim must name the domain's statement the bundle stands at, that
   * statement and the authority statement it links must be signed in the sequencer chain, and the
   * bundle's authority registers must rebuild the authority root that statement signs: so the
   * reader takes only the sequencer's word (as it does for order) plus the claimer's for the fold.
   * `trust` decides whose claims count; the default takes a claimer that held one of
   * `trustedRoles` (owner or admin) in those verified registers. The authority starts from the
   * lowest checkpoint's height, so every domain's later facts fold under heights it can answer.
   * Returns the domains installed and why others were not (they replay from the genesis instead).
   */
  installCheckpoints(
    candidates: readonly { readonly checkpoint: BootCheckpoint; readonly bundle: Uint8Array }[],
    options?: {
      readonly trustedRoles?: readonly AuthorityRole[]
      /**
       * Domains to start again from the checkpoint though they hold history: ones the service's
       * kept history moved past (`prunedBehind`). The checkpoint must reach past the domain's cursor;
       * the history before it is left behind (and this device no longer restores the service).
       */
      readonly rebase?: ReadonlySet<string>
    },
  ): Promise<{ readonly installed: readonly string[]; readonly refused: readonly { readonly domain: string; readonly reason: string }[] }> {
    return installCheckpoints(this.#checkpointsAccess, candidates, options)
  }

  /** Number of currently pinned immutable snapshots (prevents premature CAS GC while handles are open). */
  get pinnedSnapshotCount(): number {
    return this.#pinnedSnapshots.size
  }

  /** Release a pinned snapshot handle once the caller is done reading from it. */
  releaseSnapshot(pinId: number): boolean {
    return this.#pinnedSnapshots.delete(pinId)
  }

  /** Canonical SHA-256 state commitment across all domains, authority cut, bindings, and local Prolly views. */
  computeStateRoot(): string {
    return this.#computeCommitmentParts().stateRoot
  }

  /**
   * Capture an immutable, GC-pinned point-in-time snapshot of all active domains, dynamic + genesis topics,
   * topic bindings, authority grants, and registered local Prolly view roots.
   */
  captureSnapshot(): LogSessionSnapshot {
    const domains = new Map<string, LogSessionSnapshot['domains'] extends ReadonlyMap<string, infer D> ? D : never>()
    const topicToDomain = new Map<string, string>()
    for (const [domain, engine] of [...this.#engines.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      const states = new Map<string, unknown>()
      const programs = new Map<string, ModuleProgram | undefined>()
      for (const [topic, value] of engine.topicStates()) {
        states.set(topic, value === undefined ? undefined : structuredClone(value))
        programs.set(topic, this.programOf(domain, topic))
        topicToDomain.set(topic, domain)
      }
      const lastOps = new Map<string, string>()
      for (const topic of states.keys()) {
        const lastOp = engine.getTopicLastOp(topic)
        if (lastOp !== null) lastOps.set(topic, lastOp)
      }
      const domainRoot = engine.computeStateRoot()
      // What this state folded: references to records never changed in place
      const folded: FoldedCut = { ...(this.#liveFold.get(domain) ?? { settled: [], settledCount: 0, provisional: [] }), engine }
      domains.set(domain, { label: engine.label, stateRoot: domainRoot, states, programs, lastOps, foldHeads: copyFoldHeads(engine.foldHeads()), folded })
    }
    const rawGrants = this.#authorityView !== null ? this.#authorityView.grants(Number.MAX_SAFE_INTEGER) : undefined
    const authorityGrants = rawGrants === undefined
      ? undefined
      : Object.freeze(Object.fromEntries(Object.entries(rawGrants).map(([k, v]) => [k, Object.freeze([...v])])))
    const parts = this.#computeCommitmentParts()
    const pinId = this.#nextSnapshotPinId++
    this.#pinnedSnapshots.set(pinId, { stateRoot: parts.stateRoot, importedViewRoots: parts.importedViewRoots })
    return {
      pinId,
      stateRoot: parts.stateRoot,
      authorityRoot: parts.authorityRoot,
      bindingsRoot: parts.bindingsRoot,
      importedViewRoots: parts.importedViewRoots,
      pendingCount: this.pendingCount,
      topicToDomain,
      domains,
      authorityGrants,
    }
  }

  /** Execute a topic's `query(state, input, ctx)` strictly against a captured `LogSessionSnapshot`. */
  async queryAtSnapshot(snapshot: LogSessionSnapshot, domain: string, topic: string, input: unknown): Promise<unknown> {
    const captured = snapshot.domains.get(domain)
    if (!captured) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    const program = captured.programs.get(topic)
    if (program === undefined) throw new Error(`SESSION_TOPIC_NOT_QUERYABLE:${topic}`)
    const topics: Record<string, unknown> = {}
    for (const [t, v] of captured.states) topics[t] = v === undefined ? undefined : structuredClone(v)
    // The programs the snapshot captured, so nested reads run the programs bound at the capture
    const topicPrograms = new Map<string, string>()
    for (const [t, p] of captured.programs) if (p !== undefined) topicPrograms.set(t, p.hash)
    const state = captured.states.get(topic)
    return program.query(state === undefined ? undefined : structuredClone(state), input, {
      topics,
      topicPrograms,
      label: captured.label,
      authorityGrants: snapshot.authorityGrants,
      foldHeads: captured.foldHeads,
    })
  }

  /** Read a topic through its program's `query(state, input, ctx)`. */
  async query(domain: string, topic: string, input: unknown): Promise<unknown> {
    const engine = this.#engines.get(domain)
    if (!engine) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    return this.#queryEngine(engine, topic, input)
  }

  /**
   * Fetch public content of the log (and everything it links) into the module store. Throws
   * `CONTENT_MISSING` when the host does not hold a node. With explicit limits, validates the
   * entire reachable graph, including cached roots with missing descendants, and checks each
   * fetched batch before storing or following it. Limits do not establish retention ownership.
   */
  async fetchContent(hashes: readonly string[], limits?: ContentFetchLimits, progress?: {
    /** Bytes of the nodes each answer brought (a prefetch's progress). */
    readonly onBytes?: (bytes: number) => void
    /** Stop between local reads and host requests when a prefetch is cancelled. */
    readonly signal?: AbortSignal
    /** `false`: fetch the named nodes alone, not what they link (pages of a working set). */
    readonly links?: false
  }): Promise<number> {
    const cas = this.#modulePrograms?.options.cas
    if (limits !== undefined) {
      if (cas === undefined) throw new Error('CONTENT_FETCH_UNAVAILABLE')
      const host = this.host
      return fetchBoundedContent(cas, hashes, limits, host === null ? undefined : requested => host.getContent(this.logId, requested, { encodings: ['deflate-raw'] }))
    }
    return cas === undefined ? 0 : this.#fetchContentInto(cas, hashes, progress)
  }

  async #fetchContentInto(cas: ContentAddressedStore, hashes: readonly string[], progress?: {
    readonly onBytes?: (bytes: number) => void
    readonly signal?: AbortSignal
    readonly links?: false
  }): Promise<number> {
    const host = this.host
    if (host === null) return 0
    const want = [...new Set(hashes)]
    const seen = new Set<string>()
    let fetched = 0
    while (want.length > 0) {
      progress?.signal?.throwIfAborted()
      const todo: string[] = []
      for (const h of want.splice(0, 4096)) {
        if (seen.has(h)) continue
        seen.add(h)
        const node = await cas.get(h, 'public')
        progress?.signal?.throwIfAborted()
        if (node === null) todo.push(h)
        else if (progress?.links !== false) for (const link of node.links) if (!seen.has(link)) want.push(link)
      }
      if (todo.length === 0) continue
      // Split large missing-hash sets into deterministic 24-hash slices (~1.7 KiB wire JSON,
      // well under the 2048-byte GET /getContent limit) and fetch up to 6 slices in parallel
      // so every chunk hits edge/CDN immutable caches with zero Durable Object reads.
      todo.sort()
      const FETCH_SLICE_HASHES = 24
      const FETCH_CONCURRENCY = 6
      const slices: string[][] = []
      for (let i = 0; i < todo.length; i += FETCH_SLICE_HASHES) slices.push(todo.slice(i, i + FETCH_SLICE_HASHES))
      const results = new Array<Awaited<ReturnType<typeof host.getContent>>>(slices.length)
      let cursor = 0
      const workers = Array.from({ length: Math.min(FETCH_CONCURRENCY, slices.length) }, async () => {
        while (cursor < slices.length) {
          progress?.signal?.throwIfAborted()
          const index = cursor++
          results[index] = await host.getContent(this.logId, slices[index]!, { encodings: ['deflate-raw'] })
        }
      })
      await Promise.all(workers)
      const nodes: { hash: string; bytes: Uint8Array; partition: 'public' }[] = []
      const answered = new Set<string>()
      for (const got of results) {
        if (got.absent.length > 0) throw new Error(`CONTENT_MISSING:${got.absent[0]}`)
        const inflate = { inflated: 0 }
        for (const n of got.nodes) {
          if (answered.has(n.hash)) continue
          answered.add(n.hash)
          nodes.push({ hash: n.hash, bytes: plainCasTransferBody(n.hash, n.encoded, cas.maxChunkBytes + 65_536, inflate), partition: 'public' as const })
        }
      }
      if (nodes.length > 0) {
        await cas.putManyVerified(nodes)
        // Plain bytes, as a builtin's expected size counts them
        progress?.onBytes?.(nodes.reduce((n, node) => n + node.bytes.byteLength, 0))
      }
      fetched += nodes.length
      if (progress?.links !== false) for (const n of nodes) for (const link of decodeCasNode(n.bytes).links) if (!seen.has(link)) want.push(link)
      // An answer stops at its byte budget: ask again for the rest
      for (const h of todo) if (!answered.has(h)) { seen.delete(h); want.push(h) }
    }
    return fetched
  }

  /** Put public content (each root and everything it links) on the host for the log. */
  async publishContent(roots: readonly string[]): Promise<number> {
    const cas = this.#modulePrograms?.options.cas
    if (cas === undefined) throw new Error('SESSION_NO_MODULE_STORE')
    if (!this.host) throw new Error('SESSION_NO_HOST')
    // Only what the host does not hold yet: a machine's next state shares all but a few pages
    // with the one it already took, so the walk stops at every subtree it took before
    const hashes = [...(await cas.reachableExcept(roots, this.#hostHolds))]
    let batch: TransferredCasNode[] = []
    let bytes = 0, plainBytes = 0
    let sent = 0
    const guestCred = !this.#authorityAllowsMe('write') && this.#guestCredential !== null
      ? { accountId: this.#guestCredential.accountId, ...this.#guestCredential.attestation }
      : undefined
    const flush = async (last: boolean) => {
      if (batch.length === 0 && !last) return
      await this.#withHostClock(() => this.host!.putContent(this.#request('put_content', this.logId, {
        nodes: batch,
        roots: last ? [...roots] : [],
        ...(guestCred !== undefined ? { credential: guestCred } : {}),
      })))
      sent += batch.length
      batch = []
      bytes = 0; plainBytes = 0
    }
    for (const hash of hashes) {
      // A node stored compressed goes as its compressed body: a batch is bounded by the bytes
      // sent and, more loosely, by the plain bytes they stand for (as the service checks).
      const got = await cas.getTransferBody(hash)
      if (got === null) throw new Error(`CONTENT_NOT_PUBLIC:${hash}`)
      if (batch.length > 0 && (bytes + got.body.byteLength > LOG_SERVICE_CONTENT_BATCH_BYTES ||
        plainBytes + got.plainByteLength > LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES || batch.length >= 4096)) await flush(false)
      batch.push({ hash, encoded: got.body, partition: 'public' })
      bytes += got.body.byteLength
      plainBytes += got.plainByteLength
    }
    await flush(true)
    // Closed under links: each node sent links only to nodes sent with it or held before
    for (const hash of hashes) this.#hostHolds.add(hash)
    return sent
  }

  /**
   * Bind a topic to a pinned module on-log: puts the module and its imports on the host, then
   * settles a `bind` authority fact (needs `bind`).
   */
  async bindTopic(params: {
    readonly domain: string
    readonly topic: string
    readonly module: string
    readonly exportName?: string
    readonly imports?: Readonly<Record<string, string>>
    readonly builtins?: Readonly<Record<string, string>>
    readonly initialState?: unknown
    /** The program's `ctx.config`: a JSON value signed into the binding and part of its program hash. */
    readonly config?: unknown
  }): Promise<AuthorityFactResult> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    if (params.config !== undefined && params.config !== null && !isBindConfig(params.config)) {
      throw Object.assign(new Error('BIND_CONFIG_INVALID'), { code: 'BIND_CONFIG_INVALID' })
    }
    const imports = params.imports ?? {}
    // The binding declares what it names: the service settles it only once it holds all of it
    await this.publishContent(contentResourceHashes([params.module, imports, params.config ?? null, params.initialState ?? null]))
    return this.submitAuthority([{
      relation: 'bind',
      topic: params.topic,
      domain: params.domain,
      module: params.module,
      exportName: params.exportName ?? 'default',
      imports,
      builtins: params.builtins ?? {},
      initialState: params.initialState ?? null,
      ...(params.config === undefined || params.config === null ? {} : { config: params.config }),
    }])
  }

  /** Fetch and open this device's lockbox for each key group's current epoch it lacks; returns how many opened. */
  /** Relay a live signal through the log service to the log's other readers (or one, `to`). */
  async sendSignal(topic: string, payload: unknown, options: { readonly to?: string | null } = {}): Promise<{ readonly ring: string; readonly seq: number }> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    return this.#withHostClock(() => this.host!.sendSignal(this.#request('signal', this.logId, { topic, payload, to: options.to ?? null })))
  }

  /** A pushed signal stream when the service connection has one (see `LogServiceApi.watchSignals`). */
  get canWatchSignals(): boolean {
    return typeof this.host?.watchSignals === 'function'
  }

  watchSignals(
    params: { readonly ring?: string | null; readonly after?: number },
    onSignals: (batch: { readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }) => void,
    signal: AbortSignal,
  ): Promise<void> {
    if (this.host?.watchSignals === undefined) return Promise.reject(new Error('SIGNAL_WATCH_UNAVAILABLE'))
    return this.#withHostClock(() => this.host!.watchSignals!(this.#request('signal_poll', this.logId, { ring: params.ring ?? null, after: params.after ?? 0 }), onSignals, signal))
  }

  /** Signals relayed since `after` in `ring` (waiting up to `waitMs` for one). */
  async pollSignals(params: { readonly ring?: string | null; readonly after?: number; readonly waitMs?: number } = {}) {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    return this.#withHostClock(() => this.host!.pollSignals(this.#request('signal_poll', this.logId, { ring: params.ring ?? null, after: params.after ?? 0, waitMs: params.waitMs ?? 0 })))
  }

  async fetchGroupKeys(): Promise<number> {
    const at = this.#authorityView?.latest()
    if (at === undefined || !this.host) return 0
    let opened = 0
    for (const [group, g] of at.registers.groups) {
      if (this.getGroupKey(group, g.currentEpoch)?.epoch === g.currentEpoch) continue
      if ((await this.#obtainGroupKey(group, g.currentEpoch)) !== null) opened += 1
    }
    return opened
  }

  /**
   * Take the group keys sealed to another principal whose private keys this device holds (a
   * passkey keyring): open each of that principal's lockboxes, keep only keys the log names for
   * their epoch, and store copies sealed to this device. Returns how many epoch keys it gained.
   */
  async adoptGroupKeys(from: LogPrincipalIdentity): Promise<number> {
    const at = this.#authorityView?.latest()
    if (at === undefined || !this.host) return 0
    let gained = 0
    const mine: GroupLockbox[] = []
    // Every lockbox of `from` in one request, rather than one per group epoch
    const held = new Map((await this.listLockboxes(from.publicKeyHex, from)).map(lb => [`${lb.group}@${lb.epoch}`, lb]))
    for (const [group, g] of at.registers.groups) {
      for (let epoch = 1; epoch <= g.currentEpoch; epoch++) {
        if (this.getGroupKey(group, epoch) !== null) continue
        const lb = held.get(`${group}@${epoch}`)
        if (lb === undefined || lb.recipientHex !== from.publicKeyHex) continue
        let epochKey: Uint8Array
        try {
          epochKey = (await openGroupLockbox({ logId: this.logId, lockbox: lb, identity: from })).epochKey
        } catch {
          continue
        }
        if ((await this.#onLogGroupEpoch(group, epoch)).keyCommitment !== epochKeyCommitment(epochKey)) continue
        this.setGroupKey(group, epoch, epochKey)
        mine.push(await sealGroupLockbox({
          logId: this.logId, group, epoch, epochKey,
          recipientPublicKeyHex: this.identity.publicKeyHex, recipientWrapPublicKey: this.identity.wrapPublicKey,
        }))
        gained += 1
      }
    }
    // Copies for this device, so it reopens them from the host like any member (best effort: the keys are held)
    await this.storeLockboxes(mine).catch(() => {})
    return gained
  }

  /** Settle authority assertions signed by another principal whose keys this device holds (a keyring publishing its wrap key). */
  async submitAuthorityAs(author: LogPrincipalIdentity, assertions: readonly AuthorityAssertion[]): Promise<AuthorityFactResult> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const fact = createAuthorityFact({ logId: this.logId, author, authorTimeMs: this.#hostNow(), assertions })
    const res = await this.host.submitAuthorityFact(this.logId, fact)
    if (res.ok) await this.#pullAuthority()
    return res
  }

  /** Store lockboxes of started epochs on the host (members sealing keys for other members). */
  async storeLockboxes(lockboxes: readonly GroupLockbox[]): Promise<void> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    // In requests of at most LOG_BATCH_BYTES: a rotation at 1,000 members seals megabytes of them
    for (const chunk of lockboxChunks(lockboxes, LOG_BATCH_BYTES)) await this.#storeLockboxChunk(chunk)
  }

  async #storeLockboxChunk(lockboxes: readonly GroupLockbox[]): Promise<void> {
    const res = await this.#withHostClock(() => this.host!.storeLockboxes(this.logId, this.#request('store_lockboxes', this.logId, { lockboxes })))
    if (!res.ok) throw new Error(`LOCKBOXES_REJECTED:${res.reason}`)
  }

  /**
   * Whether this device holds the log's whole verified history (every domain's chain from height
   * 0, the authority's included, none diverged or waiting for a key), so it can give a service that
   * lost the log its history back (`restoreHost`). Needs a device store, which keeps the history.
   */
  get canRestoreHost(): boolean {
    return this.#unrestorable() === null
  }

  #unrestorable(): string | null {
    if (this.#store === null) return 'no device store keeps the history'
    if (this.#genesis === null) return 'the genesis is not held'
    for (const domain of [AUTHORITY_DOMAIN, ...this.#domainSpecs.keys()]) {
      if (!this.#historyComplete.has(domain) || !this.#chainTips.has(domain)) return `${domain}: the history is not held from height 0`
      if (this.#divergence.has(domain)) return `${domain}: diverged`
      if (this.#locked.has(domain)) return `${domain}: waiting for a key`
    }
    return null
  }

  /**
   * The history this device verified and keeps (`LogSessionStore`), for anyone to check against
   * the log's sequencer without it (`verifyLogHistory`). `{ domain, fromHeight, toHeight }`: the
   * domain's statements in that range (from height 0, at most `LOG_HISTORY_MAX_STATEMENTS`) with
   * every entry they settle; `{ factIds }`: those facts (at most `LOG_HISTORY_MAX_FACTS`), each
   * signed by its author (the plaintext of a sealed one, as this device reads it: the export
   * discloses it), with the statement that settles it and that statement's entries once this
   * device holds it, or none while the write is on its way. The authority's chain from height 0
   * through the height those statements link (through its tip when an entry's body was withdrawn)
   * comes with them when this device holds it from height 0, so a verifier replays who held which
   * role. Fails with `LOG_HISTORY_NOT_HELD` for history this device does not keep.
   */
  exportHistory(request: LogHistoryRequest): Promise<LogHistoryExport> {
    return exportHistory(this.#recoveryAccess, request)
  }

  /**
   * Give the log back to its service when the service lost it (answers `LOG_NOT_FOUND`: its store
   * was lost or the log deleted) but kept its sequencer identity: push the history this device
   * verified (`restoreLog`; this device must hold it whole, `canRestoreHost`, and be an admin of
   * the log), then store this device's own lockboxes again (for every group epoch key it holds).
   * The service does not get back what the history does not carry: other members' lockboxes (an
   * admitter seals them again), subscriptions, exported views, checkpoint claims and content.
   * Statements the service signed after this device's last sync are lost with it, so restore from
   * the replica that synced last. A service that holds the log answers `restored: false`.
   */
  restoreHost(): Promise<{ readonly restored: boolean; readonly statements: number; readonly entries: number; readonly lockboxes: number }> {
    return restoreHost(this.#recoveryAccess)
  }

  /** Settle authority assertions signed by this session's identity, then fold them in. */
  async submitAuthority(assertions: readonly AuthorityAssertion[], options?: { readonly lockboxes?: readonly GroupLockbox[] }): Promise<AuthorityFactResult> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const fact = createAuthorityFact({ logId: this.logId, author: this.identity, authorTimeMs: this.#hostNow(), assertions })
    // A request stays within LOG_BATCH_BYTES: the fact takes the lockboxes that fit, the rest follow it
    const [first = [], ...rest] = lockboxChunks(options?.lockboxes ?? [], LOG_BATCH_BYTES - encodeLogWire(fact).length)
    const res = await this.host.submitAuthorityFact(this.logId, fact, first.length > 0 ? { lockboxes: first } : undefined)
    if (res.ok) {
      for (const chunk of rest) await this.#storeLockboxChunk(chunk)
      await this.#pullAuthority()
    }
    return res
  }


  /** A group epoch's on-log entry, proven against an authority root the log's sequencer signed. */
  async #onLogGroupEpoch(group: string, epoch: number): Promise<{ readonly keyCommitment: string; readonly pseudonyms: readonly string[] }> {
    if (!this.host) throw new Error('SESSION_NO_HOST')
    const genesis = await this.host.genesisOf(this.logId)
    if (genesis.logId !== this.logId || computeGenesisLogId(genesis) !== this.logId) throw new Error('GROUP_EPOCH_PROOF_UNBOUND')
    return verifyGroupEpochProof(genesis, group, epoch, await this.host.proveGroupEpoch(this.logId, group, epoch))
  }

  /**
   * The key of `group`'s epoch `epoch`: the one held, else this device's lockbox from the host,
   * opened and checked against the log. `null` when there is none this device can open (a missing
   * or stale lockbox is not an error: a member that holds the key seals a new one).
   */
  async #obtainGroupKey(group: string, epoch: number): Promise<Uint8Array | null> {
    const held = this.getGroupKey(group, epoch)
    if (held !== null) return held.key
    if (!this.host) return null
    const lb = await this.fetchLockbox(group, epoch, this.identity.publicKeyHex)
    if (lb === null) return null
    try {
      return await this.#openLockbox(lb, group, epoch)
    } catch (err) {
      this.#lockboxFailures.set(`${group}@${epoch}`, errorMessage(err))
      return null
    }
  }

  /** Lockboxes this device found but could not open, by `group@epoch`, with why. */
  get lockboxFailures(): ReadonlyMap<string, string> {
    return this.#lockboxFailures
  }

  readonly #lockboxFailures = new Map<string, string>()

  /**
   * Open a lockbox for `group`'s epoch `epoch` and keep what it holds only if the log named it for
   * that epoch: the key must match the on-log commitment, and a pseudonym must be on the epoch's list.
   */
  async #openLockbox(lb: GroupLockbox, group: string, epoch: number): Promise<Uint8Array> {
    if (lb.group !== group || lb.epoch !== epoch) throw new Error(`LOCKBOX_MISMATCH:${group}@${epoch}`)
    const { epochKey, pseudonymSeed } = await openGroupLockbox({ logId: this.logId, lockbox: lb, identity: this.identity })
    const onLog = await this.#onLogGroupEpoch(group, epoch)
    if (onLog.keyCommitment !== epochKeyCommitment(epochKey)) throw new Error(`GROUP_KEY_NOT_ON_LOG:${group}@${epoch}`)
    if (pseudonymSeed !== undefined) {
      if (!onLog.pseudonyms.includes(createPseudonym(pseudonymSeed).hash)) {
        throw new Error(`GROUP_PSEUDONYM_NOT_ON_LOG:${group}@${epoch}`)
      }
      this.#pseudonymSeeds.set(`${group}@${epoch}`, pseudonymSeed)
    }
    this.setGroupKey(group, epoch, epochKey)
    return epochKey
  }

  /** Hold `key` for `group`'s epoch `epoch` (unchecked: for keys obtained outside a lockbox), with this member's pseudonym seed if it has one. */
  setGroupKey(group: string, epoch: number, key: Uint8Array, pseudonymSeed?: Uint8Array): void {
    if (pseudonymSeed !== undefined) this.#pseudonymSeeds.set(`${group}@${epoch}`, Uint8Array.from(pseudonymSeed))
    let byEpoch = this.#groupKeys.get(group)
    if (!byEpoch) {
      byEpoch = new Map()
      this.#groupKeys.set(group, byEpoch)
    }
    byEpoch.set(epoch, Uint8Array.from(key))
    this.#store?.putGroupKey(group, epoch, key, this.#pseudonymSeeds.get(`${group}@${epoch}`))
  }

  readonly #locked = new Map<string, { readonly group: string; readonly epoch: number }>()

  readonly #interrupted = new Map<string, FoldInterruption>()

  /**
   * Domains whose fold stopped before a fact on a fault of this device rather than of the log
   * (`FoldInterruptedError`): a content node the fact's program reads that could not be fetched
   * (`reason: 'missing-content'`, `missing` names it), or a host fault (a crashed sandbox, a failed
   * fetch). The fact has no outcome here and nothing after it is folded; the domain shows what came
   * before it, and every sync (and the next open) tries again. Never a refusal of the fact: a
   * device that lacks something never decides a fact differently from one that does not.
   */
  get interruptedFolds(): ReadonlyMap<string, FoldInterruption> {
    return this.#interrupted
  }

  #setInterruption(domain: string, err: FoldInterruptedError | null): void {
    if (err === null) {
      this.#interrupted.delete(domain)
      return
    }
    this.#interrupted.set(domain, {
      reason: err.reason,
      missing: err.missing,
      ...(err.factId !== undefined ? { factId: err.factId } : {}),
      message: err.message,
    })
  }

  /**
   * `engine.applyBatch`, fetching from the log's content what a fact's program needs as the fold
   * asks for it (an interruption naming `missing` content) and going on from that fact. Rejects
   * with the interruption (`folded` counting from the first fact of `params`) on a host fault, or
   * when the content cannot be fetched: a hash in `tried` (already fetched for in this pass) is not
   * asked for again.
   */
  async #fold(engine: DomainFoldEngine, params: ApplyBatchParams, tried = new Set<string>(), fetchMissing = (hashes: readonly string[]) => this.fetchContent(hashes)): Promise<ApplyBatchResult> {
    const outcomes: CommandOutcomeRecord[] = []
    let done = 0
    let fuel = params.statementFuelUsed ?? 0
    for (;;) {
      try {
        const res = await engine.applyBatch({ ...params, facts: params.facts.slice(done), statementFuelUsed: fuel })
        return { outcomes: [...outcomes, ...res.outcomes], statementFuelUsed: res.statementFuelUsed }
      } catch (err) {
        if (!(err instanceof FoldInterruptedError)) throw err
        const folded = err.folded ?? { facts: 0, outcomes: [], statementFuelUsed: fuel }
        outcomes.push(...folded.outcomes)
        done += folded.facts
        fuel = folded.statementFuelUsed
        const fresh = err.reason === 'missing-content' ? err.missing.filter(h => !tried.has(h)) : []
        if (fresh.length > 0) {
          for (const h of fresh) tried.add(h)
          if (await fetchMissing(fresh).then(() => true, () => false)) continue
        }
        throw new FoldInterruptedError({
          reason: err.reason,
          missing: err.missing,
          ...(err.factId !== undefined ? { factId: err.factId } : {}),
          ...(err.detail !== undefined ? { detail: err.detail } : {}),
          folded: { facts: done, outcomes, statementFuelUsed: fuel },
          cause: err,
        })
      }
    }
  }

  /**
   * Domains whose reading stopped at a fact this device holds no key for yet, with the key it
   * waits for. A member that holds the key seals it to this device; until then the domain shows
   * what came before that fact.
   */
  get awaitingKeys(): ReadonlyMap<string, { readonly group: string; readonly epoch: number }> {
    return this.#locked
  }

  getGroupKey(group: string, epoch?: number): { readonly epoch: number; readonly key: Uint8Array } | null {
    const byEpoch = this.#groupKeys.get(group)
    if (!byEpoch || byEpoch.size === 0) return null
    if (epoch !== undefined) {
      const k = byEpoch.get(epoch)
      return k ? { epoch, key: k } : null
    }
    const maxEpoch = Math.max(...byEpoch.keys())
    return { epoch: maxEpoch, key: byEpoch.get(maxEpoch)! }
  }

  registerNotificationView(view: NotificationViewSpec, options?: { readonly active?: boolean }): void {
    this.#notificationViews.set(view.viewHash, view)
    if (options?.active === true || this.#activeNotificationView === null) {
      this.#activeNotificationView = view
    }
  }

  /** 1-RTT Boot against the host service (unauthenticated brand-new device OR returning authenticated principal). */
  bootFromHost(options?: {
    readonly authenticated?: boolean
    readonly trustedClaimers?: ReadonlySet<string>
    /** `false`: replay from the genesis; the boot answer offers no checkpoints. */
    readonly checkpoints?: boolean
    /**
     * Runs once the boot answer is in and lockboxes are open, before the authority is pulled: the
     * place to start empty domains from the answer's checkpoints (`installCheckpoints`), so
     * neither the authority nor the domains are replayed from the genesis.
     */
    readonly beforeCatchUp?: (response: BootResponse) => Promise<void>
  }): Promise<{
    readonly response: BootResponse
    readonly principalProofVerified: boolean
    readonly unwrappedLockboxCount: number
  }> {
    return bootFromHost(this.#authorityAccess, options)
  }

  /**
   * RTT #2 self-admission for a brand-new device after unauthenticated RTT #1 boot: the device
   * signs a `join` fact carrying the issuer's attestation; the log decides its role.
   */
  selfAdmit(params: (
    | {
        readonly accountId: string
        readonly attestation: {
          readonly issuerHex: string
          readonly issuedAtMs: number
          readonly expiresAtMs: number
          readonly signatureHex: string
        }
      }
    /**
     * Join with an invitation: the invite key's signature over this log, the invite and this device.
     * An invite bound to an account also needs that account's attested join, sent in the same fact.
     */
    | {
        readonly invite: { readonly inviteId: string; readonly signatureHex: string }
        readonly accountId?: string
        readonly attestation?: JoinAttestation
      }
    /** Join an open log with one of its open roles. */
    | { readonly openRole: AuthorityRole }
  ) & {
    readonly lockboxes?: readonly GroupLockbox[]
    /** The name the device's person confirmed (`validDisplayName`): it rides with the join (`display_name`). */
    readonly displayName?: string
  }): Promise<{
    readonly ok: boolean
    readonly principalProofVerified: boolean
    readonly unwrappedLockboxCount: number
    readonly reason?: string
  }> {
    return selfAdmit(this.#authorityAccess, params)
  }

  /** For a copy of this log: the family root, when this log is itself a copy (else the copy's parent is the root). */
  async #familyRootIfCopy(): Promise<{ readonly familyRootLogId?: string }> {
    const root = familyRootOf(await this.#logGenesis())
    return root === this.logId ? {} : { familyRootLogId: root }
  }

  /** The fork family this log belongs to (`familyRootOf` its genesis). */
  async familyRootLogId(): Promise<string> {
    return familyRootOf(await this.#logGenesis())
  }

  /** Sign a service request as this session's principal. */
  #genesis: DomainLogGenesis | null = null

  /** The log's genesis, checked against its id (from the boot, else read once from the service). */
  async #logGenesis(): Promise<DomainLogGenesis> {
    if (this.#genesis !== null) return this.#genesis
    const genesis = this.#lastBootResponse?.genesis ?? (await this.host!.genesisOf(this.logId))
    if (genesis.logId !== this.logId || computeGenesisLogId(genesis) !== this.logId) throw new Error('SESSION_GENESIS_MISMATCH')
    this.#genesis = genesis
    this.#store?.putGenesis(genesis)
    return genesis
  }

  /**
   * The statements of a page that settle its entries: each signed by the sequencer of its epoch
   * (following the log's takeovers), and its delta root recomputed from the page's entries in its
   * range. Entries without such a statement are not taken as settled.
   */
  #settlingStatements(
    domain: string,
    entries: readonly StoredLogEntry[],
    statements: readonly DomainSettlementStatement[],
    takeovers: readonly SequencerTakeover[],
  ): Promise<Map<number, DomainSettlementStatement>> {
    return settlingStatements(this.#syncAccess, domain, entries, statements, takeovers)
  }

  /** How far the service's clock is ahead of this device's: requests are signed in its time. */
  #skewMs = 0

  #hostNow(): number {
    return this.#now() + this.#skewMs
  }

  /** This device's clock corrected to the service's (learned at boot and on stale requests). */
  serviceNowMs(): number {
    return this.#hostNow()
  }

  /**
   * Run a call that signs requests in the service's time. A device whose clock is off signs
   * requests the service finds stale: then take the service's time once and run it again (it signs
   * anew, with a fresh nonce). Every signed request to this session's service goes through here.
   */
  async #withHostClock<T>(call: () => Promise<T>): Promise<T> {
    try {
      return await call()
    } catch (err) {
      if (!(err instanceof Error) || !/\b(?:REQUEST_STALE|SIGNAL_REQUEST_STALE|BOOT_AUTH_PROOF_STALE)\b/u.test(err.message) || !this.host) throw err
      await this.#syncClock()
      return call()
    }
  }

  /**
   * `recipientHex`'s lockbox for a group epoch, asked as `signer` (this device by default): the
   * request is signed, so logs that hide metadata answer it for the recipient or a key courier.
   */
  fetchLockbox(group: string, epoch: number, recipientHex: string, signer: LogPrincipalIdentity = this.identity): Promise<GroupLockbox | null> {
    if (!this.host) return Promise.resolve(null)
    return this.#withHostClock(() => this.host!.fetchLockbox(this.logId, group, epoch, recipientHex, {
      reader: signHostRequest({ action: 'fetch_lockbox', logId: this.logId, body: { group, epoch, recipientHex }, issuedAtMs: this.#hostNow(), signer }),
    }))
  }

  /** Every lockbox sealed to `recipientHex`, asked as `signer` (this device by default). */
  listLockboxes(recipientHex: string, signer: LogPrincipalIdentity = this.identity): Promise<readonly GroupLockbox[]> {
    if (!this.host) return Promise.resolve([])
    return this.#withHostClock(() => this.host!.listLockboxes(this.logId, signHostRequest({
      action: 'list_lockboxes', logId: this.logId, body: { recipientHex }, issuedAtMs: this.#hostNow(), signer,
    })))
  }

  /**
   * Of `wanted` (group epochs and their recipients' device keys), the `group@epoch:recipientHex`
   * that already hold a lockbox, asked in as few requests as `MAX_LOCKBOX_PRESENCE` allows.
   */
  async lockboxPresence(wanted: readonly { readonly group: string; readonly epoch: number; readonly recipientHex: string }[]): Promise<Set<string>> {
    const held = new Set<string>()
    if (!this.host) return held
    for (let i = 0; i < wanted.length; i += MAX_LOCKBOX_PRESENCE) {
      const epochs = new Map<string, { group: string; epoch: number; recipients: string[]; readonly keys: Map<string, string> }>()
      for (const w of wanted.slice(i, i + MAX_LOCKBOX_PRESENCE)) {
        const id = `${w.group}@${w.epoch}`
        let e = epochs.get(id)
        if (e === undefined) epochs.set(id, (e = { group: w.group, epoch: w.epoch, recipients: [], keys: new Map() }))
        const digest = lockboxRecipientDigest(w.recipientHex)
        e.recipients.push(digest)
        e.keys.set(digest, w.recipientHex)
      }
      const asked = [...epochs.values()]
      const body = { epochs: asked.map(({ group, epoch, recipients }) => ({ group, epoch, recipients })) }
      const present = await this.#withHostClock(() => this.host!.lockboxPresence(this.logId, signHostRequest({
        action: 'lockbox_presence', logId: this.logId, body, issuedAtMs: this.#hostNow(), signer: this.identity,
      })))
      for (const [j, e] of asked.entries()) {
        for (const d of present[j] ?? []) {
          const recipientHex = e.keys.get(d)
          if (recipientHex !== undefined) held.add(`${e.group}@${e.epoch}:${recipientHex}`)
        }
      }
    }
    return held
  }

  /** Learn the service's clock (after a request was refused as stale). */
  async #syncClock(): Promise<void> {
    if (!this.host) return
    const sentAt = this.#now()
    const info = await this.host.info()
    this.#skewMs = info.nowMs - Math.round((sentAt + this.#now()) / 2)
  }

  #request<B>(action: HostRequestAction, logId: string, body: B): SignedHostRequest<B> {
    return signHostRequest({ action, logId, body, issuedAtMs: this.#hostNow(), signer: this.identity })
  }

  /** Whether the log's latest authority lets this device `action` on the log. */
  #authorityAllowsMe(action: string): boolean {
    return this.#authorityView?.can(this.identity.publicKeyHex, action, this.logId, Number.MAX_SAFE_INTEGER) ?? false
  }

  #guestCredential: { readonly accountId: string; readonly attestation: JoinAttestation; readonly displayName?: string } | null = null

  /** Credential/name assertions attached when this device writes as a guest (`guest_writes`). */
  #guestCredentialParts(spec: DomainSpec): readonly FactPart[] {
    const asGuest = spec.label === 'public' && this.#authorityView !== null && !this.#authorityAllowsMe('write') &&
      this.#authorityView.latest().registers.guestWrites !== null
    return asGuest && this.#guestCredential !== null ? [
      credentialPart(this.#guestCredential.accountId, this.#guestCredential.attestation),
      // The name it writes under, unless it stays anonymous
      ...(this.#guestCredential.displayName !== undefined ? [guestNamePart(this.#guestCredential.displayName)] : []),
    ] : []
  }

  /**
   * Write as a guest under this sign-in (`guest_writes` of `signed-in`): facts this device writes
   * while it holds no write carry the credential (`credentialPart`), and the name the guest writes
   * under when it keeps one (`guestNamePart`). `null` writes as anyone.
   */
  setGuestCredential(credential: { readonly accountId: string; readonly attestation: JoinAttestation; readonly displayName?: string } | null): void {
    this.#guestCredential = credential
  }

  #makeAuthorityOracle(foreignImports?: Readonly<Record<string, ForeignImportCutRef>>): AuthorityOracle {
    return {
      can: (principalHex, action, resource, position) => {
        if (this.#authorityChecker) {
          return this.#authorityChecker(principalHex, action, resource, foreignImports)
        }
        // The log's own authority at the statement's linked height. A session that has not read
        // the authority yet (simulation, offline peers reconciling directly) decides nothing: what
        // it folds then is provisional, and is folded again under the authority once it syncs
        // (settled facts always fold under the authority their statements link)
        if (this.#authorityView === null) return true
        return this.#authorityView.can(principalHex, action, resource, position)
      },
      isSealed: (capability, resource, position) =>
        this.#authorityView !== null && this.#authorityView.isSealed(capability, resource, position),
      ...(this.#authorityView !== null ? {
        grants: (position: number) => this.#authorityView!.grants(position),
        guest: (fact: SignedFact, topic: string, position: number, timeMs: number) => this.#authorityView!.guest(fact, topic, position, timeMs),
        account: (principalHex: string, position: number) => this.#authorityView!.account(principalHex, position),
        // A withdrawn fact never happened: the latest withdrawals apply wherever it stands
        withdrawn: (factId: string) => this.#authorityView!.withdrawn(factId, Number.MAX_SAFE_INTEGER),
      } : {}),
      fuelBudget: () => ({ mode: 'metered', max: 1_000_000 }),
    }
  }

  /**
   * Offline-first authoring (§1.1, §4.8):
   * Signs an ML-DSA-65 fact immediately with zero network I/O, evaluates locally in
   * `DomainFoldEngine` (provisional), and queues for sync on reconnect.
   */
  authorCommand(params: {
    readonly domain: string
    readonly topic: string
    readonly command: string
    readonly input: unknown
    readonly authorTimeMs?: number
    readonly gasLimit?: number
    readonly maxFeePerGas?: number
    readonly target?: FactTarget
    readonly crossLinks?: readonly CrossLogLink[]
    readonly authoredEpoch?: number
    readonly authoredView?: NotificationViewSpec
    readonly overrideNoticeTags?: readonly string[]
    /** More commands of the same domain in the same fact (one atomic write). */
    readonly more?: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
    /** The request's command id (`COMMAND_ID_RE`), signed into the fact: a retry of it keeps it. */
    readonly commandId?: string
    /** Topics' last writes the fact assumes (`UnsignedFact.assumes`): refused whole once one moved. */
    readonly assumes?: readonly FactAssumption[]
    /**
     * Content ids the write declares beyond what its parts name (`UnsignedFact.content`). A sealed
     * write declares the private content references its parts carry by itself (`#declarations`).
     */
    readonly content?: readonly string[]
    /**
     * Attest the write's derivations (`chronolog:derive`):
     * - `true`: fold it once before signing, run every derivation it asks for, and carry a signed
     *   execution claim for each in the fact itself.
     * - `'deferred'`: shared-machine fast path — sign and enqueue the intent to the sequencer
     *   immediately without blocking on local computation; once settled in global order, execute
     *   once against settled state (or adopt a faster peer's claim) and publish the claim
     *   asynchronously via `publishAttestations()`. Falls back to normal local fold when offline.
     */
    readonly attest?: boolean | 'deferred'
  }): Promise<{
    readonly fact: SignedFact
    readonly factId: string
    readonly provisionalOutcome: CommandOutcomeRecord | undefined
    /** Every part's outcome, in order. */
    readonly provisionalOutcomes: readonly CommandOutcomeRecord[]
  }> {
    return authorCommand(this.#authoringAccess, params)
  }

  // Keep the nonce of an explicit, exact simulation so a matching authoring preflight asks
  // the existing derivation tables for the same intent. Never reserve or consume a command id.
  readonly #simulatedNonces = new Map<string, Uint8Array>()

  /** Sign, fold, store and queue one authored fact (`authorCommand`, `publishAttestations`). */
  #commitAuthored(domain: string, unsigned: UnsignedFact, options: {
    readonly nowMs: number
    readonly attest: boolean | 'deferred'
    readonly currentEpoch?: number
    readonly authoredView?: NotificationViewSpec
    readonly overrideNoticeTags?: readonly string[]
    /** Content ids declared beyond what the parts carry (`#declarations`). */
    readonly content?: readonly string[]
  }): Promise<{
    readonly fact: SignedFact
    readonly factId: string
    readonly provisionalOutcome: CommandOutcomeRecord | undefined
    readonly provisionalOutcomes: readonly CommandOutcomeRecord[]
  }> {
    return commitAuthored(this.#authoringAccess, domain, unsigned, options)
  }

  /**
   * Under the caller's domain lock, fold `fact` on a copy of live state, recording only
   * requests actually executed here. An answer taken from another writer is theirs.
   */
  #attestDerivations(domain: string, fact: SignedFact, nowMs: number): Promise<Map<string, DerivationAnswer>> {
    return attestDerivations(this.#derivationAccess, domain, fact, nowMs)
  }

  /**
   * What a write would do, without making it: the fact is signed as `authorCommand` signs it and
   * folded into a candidate of the domain at this device's local cut (`openCandidate`), never
   * stored, sent or shown to the live engine. Returns each part's outcome and the touched topics'
   * state after it.
   */
  simulateCommand(params: CandidateSimulationOptions & {
    readonly domain: string
    readonly parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
  }): Promise<{ readonly outcomes: readonly CommandOutcomeRecord[]; readonly topicStates: Readonly<Record<string, unknown>> }> {
    return simulateCommand(this.#branchesAccess, params)
  }

  /**
   * An isolated candidate of a domain: a copy of this device's local cut (settled facts, then
   * pending ones) that writes fold onto apart from the live state. Each `simulate` signs its parts
   * as `authorCommand` would and folds them onto a fresh copy of the candidate's base, through the
   * same engine and programs as the log; nothing is stored, sent or shown to the live engine. The
   * base stays as it was when the candidate opened, whatever the log does meanwhile.
   */
  openCandidate(domain: string, options: { readonly programs?: Readonly<Record<string, CandidateProgram>> } = {}): Promise<DomainCandidate> {
    return openCandidate(this.#branchesAccess, domain, options)
  }

  /**
   * Open a stateful local in-memory branch over `domain`'s real `DomainFoldEngine`.
   * Runs real bindings, derivations (`chronolog:derive`), and `applyFrom` without mutating or
   * publishing to the parent log, and can reset/rebase onto the parent log's latest state.
   */
  openBranch(domain: string, options: { readonly scratchpad?: boolean } = {}): Promise<SessionBranchEngine> {
    return openBranch(this.#branchesAccess, domain, options)
  }

  /** A topic's `query(state, input, ctx)` against `engine`'s state, through the program the engine binds. */
  async #queryEngine(engine: DomainFoldEngine, topic: string, input: unknown, programs = this.#modulePrograms): Promise<unknown> {
    const hash = engine.getBinding(topic)
    const program = hash === undefined ? undefined : programs?.get(hash, engine.domain)
    if (program === undefined) throw new Error(`SESSION_TOPIC_NOT_QUERYABLE:${topic}`)
    return program.query(engine.getTopicState(topic), input, this.#programReadContext(engine))
  }

  /**
   * What a read hands a topic's program besides its state: the domain's topics, the program each
   * topic runs and the latest grants, the surfaces a write's fold context hands it
   * (`ProgramReadContext`), so nested reads and SQL `chronolog_*` functions answer alike.
   */
  #programReadContext(engine: DomainFoldEngine): { label: string; topics: Record<string, unknown>; topicPrograms: Map<string, string>; authorityGrants: Readonly<Record<string, readonly string[]>> | undefined; foldHeads: DomainFoldHeads } {
    const topics: Record<string, unknown> = {}
    for (const [t, v] of engine.topicStates()) topics[t] = v
    return {
      label: engine.label,
      topics,
      topicPrograms: new Map(engine.topicPrograms()),
      authorityGrants: this.#authorityView?.grants(Number.MAX_SAFE_INTEGER),
      foldHeads: copyFoldHeads(engine.foldHeads()),
    }
  }

  /** The fact id of `topic`'s last accepted write in the local state; `null` while none changed it. */
  topicLastOp(topic: string): string | null {
    const domain = this.domainOfTopic(topic)
    return domain === undefined ? null : (this.#engines.get(domain)?.getTopicLastOp(topic) ?? null)
  }

  /**
   * Synchronize with host:
   *  1. Flush pending offline outbox (with automatic honest-offline-writer rewrap retry on
   *     `EPOCH_ROTATION_REQUIRED`!).
   *  2. Pull sequenced catch-up entries via `pullAfter`, decrypt, and converge local fold state.
   * Pass `afterBoot` only when continuing the same sync immediately after `bootFromHost`.
   */
  async syncWithHost(afterBoot?: BootResponse): Promise<SessionSyncResult> {
    let first = await this.#syncWithHostOnce(afterBoot === this.#lastBootResponse ? afterBoot : undefined)
    // Handed over: follow the log to its new sequencer and sync there
    if (first.rejected.some(r => r.code === 'LOG_HANDED_OVER') && (await this.followSuccessor())) first = await this.#syncWithHostOnce()
    // What the fold ran for others, attested and sent in the same sync
    if (this.#pendingAttestations.size > 0 && (await this.publishAttestations()) > 0) {
      const next = await this.#syncWithHostOnce()
      return { ...next, pulledCount: first.pulledCount + next.pulledCount, pushedCount: first.pushedCount + next.pushedCount, rewrappedCount: first.rewrappedCount + next.rewrappedCount, rejected: [...first.rejected, ...next.rejected] }
    }
    return first
  }

  /**
   * Sign and queue an execution claim for each derivation this device executed while folding and
   * has not claimed yet (`modules.derive.attest`): one claims-only fact per domain. Returns how
   * many claims it queued.
   */
  publishAttestations(): Promise<number> {
    return publishAttestations(this.#derivationAccess)
  }

  /**
   * Move to the service a handover named, when the log's takeover chain (checked from its genesis)
   * moved past the current service and its latest takeover names an endpoint whose service is that
   * sequencer. Needs `resolveService`. Returns whether the session moved.
   */
  followSuccessor(): Promise<boolean> {
    return followSuccessor(this.#syncAccess)
  }

  #syncWithHostOnce(afterBoot?: BootResponse): Promise<SessionSyncResult> {
    return syncWithHostOnce(this.#syncAccess, afterBoot)
  }

  #wrapFactForEpoch(
    item: PendingOutboxItem,
    group: string,
    epoch: number,
    epochKey: Uint8Array,
  ): Promise<EncryptedFactEnvelope> {
    return wrapFactForEpoch(this.#authoringAccess, item, group, epoch, epochKey)
  }

  #pseudonymFor(group: string, epoch: number): Uint8Array {
    const seed = this.#pseudonymSeeds.get(`${group}@${epoch}`)
    if (seed === undefined) throw new Error(`HIDDEN_WRITE_NEEDS_PSEUDONYM:${group}@${epoch}`)
    return seed
  }

  /**
   * Put the content facts declare (`declaredContent`) on the log before they go out, when
   * this device holds it: the service refuses a fact whose declared content it lacks
   * (`CONTENT_UNAVAILABLE`). Content this device lacks, or may not put, is left for the service to judge.
   */
  #publishDeclaredContent(facts: readonly SignedFact[]): Promise<void> {
    return publishDeclaredContent(this.#authoringAccess, facts)
  }

  /**
   * What a write declares (`UnsignedFact.content`) beyond its parts: `extra`, and for a sealed
   * write the private content references its parts carry (`sealedPartContent`: encrypted manifest
   * roots, which the service stores and cannot read from the sealed parts). A sealed write never
   * declares a `cas:` reference by itself, since it may name plaintext: name one in `extra`.
   */
  #declarations(fact: Pick<UnsignedFact, 'label' | 'parts'>, extra: readonly string[] = []): readonly string[] {
    return declarations(this.#authoringAccess, fact, extra)
  }

  /**
   * Content this session put on the host (`publishContent`), closed under links: a node in it has
   * its whole subgraph in it. Later publications send only what lies outside it.
   */
  readonly #hostHolds = new Set<string>()

  /** Why the service refused this device's write `factId` for good, if it did. */
  refusalOf(factId: string): { readonly domain: string; readonly code: string; readonly reason?: string } | undefined {
    return this.#refusedWrites.get(factId)
  }

  readonly #refusedWrites = new Map<string, { readonly domain: string; readonly code: string; readonly reason?: string }>()

  /** Settled entries this session skipped because they could not be read, newest last (bounded). */
  invalidEntries(): readonly InvalidLogEntry[] {
    return this.#invalidEntries.slice()
  }

  #noteInvalidEntry(domain: string, entry: StoredLogEntry, reason: string): void {
    this.#invalidEntries.push({ domain, position: entry.position, statementHeight: entry.statementHeight, reason })
    if (this.#invalidEntries.length > MAX_INVALID_ENTRY_DIAGNOSTICS) this.#invalidEntries.shift()
  }

  async #ingestStoredEntry(
    domain: string,
    entry: StoredLogEntry,
    statement?: DomainSettlementStatement,
    deferRebuild = false,
  ): Promise<'new' | 'known' | 'locked' | 'invalid' | 'withdrawn'> {
    const known = this.#knownFacts.get(domain)!
    let fact: SignedFact | null = null
    if (entry.publicFact === undefined && entry.encryptedEnvelope === undefined) {
      // A withdrawn fact's entry, its body dropped: nothing to fold. A body missing otherwise is the service's fault
      if (this.#authorityView?.withdrawn(entry.factId, Number.MAX_SAFE_INTEGER) === true) return 'withdrawn'
      this.#noteInvalidEntry(domain, entry, 'ENTRY_BODY_MISSING: the log did not withdraw this fact')
      return 'invalid'
    }
    if (entry.publicFact !== undefined) {
      if (!targetMatchesLog(entry.publicFact.target, this.#genesis ?? { logId: this.logId }) || !verifySignedFact(entry.publicFact)) return 'invalid'
      fact = entry.publicFact
    } else if (entry.encryptedEnvelope !== undefined) {
      const env = entry.encryptedEnvelope
      if (!targetMatchesLog(env.target, this.#genesis ?? { logId: this.logId })) return 'invalid'
      const key = await this.#obtainGroupKey(env.label, env.epoch)
      // No key for it yet: the caller keeps its place and reads it again once a key arrives
      if (key === null) return 'locked'
      try {
        fact = await decryptFactFromGroup(env, key)
      } catch (err) {
        // Holding the epoch key and still failing means the entry itself is bad (junk ciphertext, a
        // forged inner fact): skip it, so one writer cannot stop every reader at this position
        this.#noteInvalidEntry(domain, entry, errorMessage(err))
        return 'invalid'
      }
    }
    if (!fact) return 'invalid'
    // Always the id this device computes: a host-supplied id could overwrite another known fact
    const factId = computeFactId(fact)
    const isNew = !known.has(factId)
    known.set(factId, fact)
    this.#ingestClaims(fact, statement?.time)
    if (isNew) this.#store?.putFact(domain, factId, fact)
    if (statement !== undefined) {
      this.#recordSettledCommand(domain, fact, statement, factId, entry.position)
    }
    if (!deferRebuild) {
      await this.#rebuildDomainEngine(domain)
    }
    return isNew ? 'new' : 'known'
  }

  #recordSettledCommand(
    domain: string,
    fact: SignedFact,
    statement: DomainSettlementStatement,
    knownFactId?: string,
    position?: number,
  ): void {
    const history = this.#settledHistory.get(domain)!
    const idSet = this.#settledFactIds.get(domain)!
    const factId = knownFactId ?? computeFactId(fact)
    if (idSet.has(factId)) return
    idSet.add(factId)
    this.#store?.putSettlement(domain, factId, {
      height: statement.height,
      position: position ?? statement.to,
      statementTimeMs: statement.time,
      links: statement.links,
    })
    // A fact the domain's checkpoint already holds the effect of: settled, never folded again
    const cp = this.#checkpointBases.get(domain)
    if (cp !== undefined && statement.height <= cp.height) return
    // A statement settles a batch: within it, entries go in position order. A record arriving out
    // of order is inserted in place; only one landing before what the settled engine already folded
    // makes it fold again from the start
    const at = position ?? statement.to
    const rec = { height: statement.height, position: at, factId, fact, statementTimeMs: statement.time, links: statement.links }
    const before = (r: SettledCommandRecord) => r.height < rec.height || (r.height === rec.height && r.position < at)
    let lo = history.length
    if (lo > 0 && !before(history[lo - 1]!)) {
      lo = 0
      let hi = history.length
      while (lo < hi) {
        const mid = (lo + hi) >>> 1
        if (before(history[mid]!)) lo = mid + 1
        else hi = mid
      }
    }
    const live = this.#liveFold.get(domain)
    if (live !== undefined && live.settled === history && lo < live.settledCount) {
      // The live fold (and snapshots of it) hold this array: they keep the order they folded
      const copy = history.slice()
      copy.splice(lo, 0, rec)
      this.#settledHistory.set(domain, copy)
    } else {
      history.splice(lo, 0, rec)
    }
    const base = this.#settledEngines.get(domain)
    if (base !== undefined && lo < base.applied) this.#settledEngines.delete(domain)
  }

  /**
   * The engine a domain's settled fold starts from: its checkpoint's state when it booted from
   * one (with the programs its bindings name), else the genesis bindings.
   */
  async #baseEngine(domain: string): Promise<DomainFoldEngine> {
    const engine = this.#freshEngine(domain)
    const cp = this.#checkpointBases.get(domain)
    if (cp === undefined) return engine
    if (this.#authorityView !== null && this.#modulePrograms !== null) {
      for (const b of this.#authorityView.bindings(cp.authorityHeight).values()) {
        if (b.domain !== domain) continue
        const program = await this.#programFor(b)
        if (!engine.hasProgram(program.hash)) engine.registerProgram(program)
      }
    }
    engine.importState(cp.state)
    return engine
  }

  /** An engine with the domain's programs and initial bindings, nothing applied. */
  #freshEngine(domain: string): DomainFoldEngine {
    const spec = this.#domainSpecs.get(domain)!
    const engine = new DomainFoldEngine({
      domain: spec.domain,
      label: spec.label,
      isDefaultDomain: spec.isDefaultDomain,
      topics: spec.topics,
    })
    for (const prog of this.#programs.values()) engine.registerProgram(prog)
    for (const b of this.#initialBindings) {
      if (b.domain === domain) {
        engine.bindInitial(b.topic, b.programHash, b.initialState)
      }
    }
    return engine
  }

  /**
   * The domain's state: its settled commands in order, then its provisional facts. The settled
   * prefix is kept and only extended (from scratch only when a record lands before its end, or the
   * authority checker changed); provisional facts go on a copy of it.
   */
  /**
   * Run `fn` alone among this domain's engine changes. A rebuild reads how far the settled engine
   * got, awaits, then records how far it got: two at once (a sibling tab's notice during a host
   * sync) would both apply the same settled facts, and an author applying to an engine a rebuild is
   * about to replace would vanish from view.
   */
  #withDomainLock<T>(domain: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.#domainLocks.get(domain) ?? Promise.resolve()
    const run = prev.then(fn, fn)
    const settledRun = run.then(() => undefined, () => undefined)
    this.#domainLocks.set(domain, settledRun)
    void settledRun.then(() => {
      if (this.#domainLocks.get(domain) === settledRun) this.#domainLocks.delete(domain)
    })
    return run
  }

  readonly #domainLocks = new Map<string, Promise<void>>()

  #rebuildDomainEngine(domain: string): Promise<void> {
    return this.#withDomainLock(domain, () => this.#rebuildDomainEngineNow(domain))
  }

  async #rebuildDomainEngineNow(domain: string): Promise<void> {
    let base = this.#settledEngines.get(domain)
    if (base === undefined) {
      base = { engine: await this.#baseEngine(domain), applied: 0 }
      this.#settledEngines.set(domain, base)
    }
    const settled = this.#settledHistory.get(domain) ?? []
    const settledIds = this.#settledFactIds.get(domain) ?? new Set<string>()
    // Content fetched for in this pass (asked for once, whichever fold needs it)
    const tried = new Set<string>()
    // Where the fold stopped on a fault of this device: the settled fold goes no further than the
    // fact before it, and stays there until a later pass gets past it
    let interruption: FoldInterruptedError | null = null
    let applied = base.applied
    for (let i = base.applied; i < settled.length; i++) {
      const rec = settled[i]!
      // A command folds under the authority its statement links: wait for the authority to get there
      if (this.#authorityView !== null && rec.links.authorityHeight > this.#authorityReached()) break
      await this.#syncBindings(base.engine, domain, rec.links.authorityHeight)
      // Replay each settled command strictly against its exact committed `links.foreignImports` cut!
      try {
        await this.#fold(base.engine, {
          facts: [rec.fact],
          authorityPosition: rec.links.authorityHeight,
          authority: this.#makeAuthorityOracle(rec.links.foreignImports),
          statementTimeMs: rec.statementTimeMs,
          isSettled: true,
          height: rec.height,
        }, tried)
      } catch (err) {
        if (!(err instanceof FoldInterruptedError)) throw err
        interruption = err
        break
      }
      applied = i + 1
    }
    base.applied = applied
    const engine = base.engine.clone()
    await this.#syncBindings(engine, domain, Number.MAX_SAFE_INTEGER)

    // Apply any remaining provisional (unsequenced / P2P) facts in canonical authored order
    const known = this.#knownFacts.get(domain)!
    const provisional: SignedFact[] = []
    for (const [id, f] of known.entries()) {
      if (!settledIds.has(id)) provisional.push(f)
    }
    // Settled commands still waiting for their authority height go on as provisional
    for (let i = applied; i < settled.length; i++) provisional.push(settled[i]!.fact)
    if (provisional.length > 0) {
      provisional.sort(compareFactOrder)
      const latestForeign = Object.fromEntries(this.#latestForeignCut.entries())
      try {
        await this.#fold(engine, {
          facts: provisional,
          authorityPosition: Number.MAX_SAFE_INTEGER,
          authority: this.#makeAuthorityOracle(latestForeign),
          statementTimeMs: provisional[provisional.length - 1]!.authorTime ?? 0,
          isSettled: false,
        }, tried)
      } catch (err) {
        if (!(err instanceof FoldInterruptedError)) throw err
        // The facts after it wait with it (no outcome), in the order they fold in
        interruption ??= err
      }
    }
    this.#setInterruption(domain, interruption)
    this.#engines.set(domain, engine)
    this.#liveFold.set(domain, { settled, settledCount: applied, provisional })
    this.#notifyChange([domain])
  }

  // --- Content-Intrinsic P2P Negentropy Reconciliation (§11.1) ---

  exportNegentropyItems(domain: string): readonly NegentropyItem[] {
    const known = this.#knownFacts.get(domain)
    if (!known) return []
    const hideTime = this.trustAxes.metadata === 'hardened'
    return [...known.entries()].map(([factId, fact]) => ({
      timestamp: hideTime ? 0 : (fact.authorTime ?? 0),
      id: factId,
    }))
  }

  getKnownFactsByIds(domain: string, factIds: readonly string[]): readonly SignedFact[] {
    const known = this.#knownFacts.get(domain)
    if (!known) return []
    const out: SignedFact[] = []
    for (const id of factIds) {
      const f = known.get(id)
      if (f) out.push(f)
    }
    return out
  }

  async ingestPeerFacts(domain: string, facts: readonly SignedFact[]): Promise<number> {
    const known = this.#knownFacts.get(domain)
    if (!known) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    let added = 0
    for (const f of facts) {
      if (!verifySignedFact(f)) continue
      const id = computeFactId(f)
      if (!known.has(id)) {
        known.set(id, f)
        this.#ingestClaims(f)
        this.#store?.putFact(domain, id, f)
        added += 1
      }
    }
    if (added > 0) await this.#rebuildDomainEngine(domain)
    return added
  }

  /**
   * Take what other sessions over the same store wrote (a browser profile's sibling tabs): their
   * facts, group keys and settlements. Their outbox stays theirs to send. Returns the domains that
   * changed, and notifies change listeners about them.
   */
  syncFromStore(): Promise<readonly string[]> {
    return syncFromStore(this.#persistenceAccess)
  }

  /** Multi-round content-intrinsic Negentropy reconciliation directly between two peers (§11.1). */
  reconcileWithPeer(
    peer: LogSession,
    domain: string,
  ): Promise<{ readonly rounds: number; readonly sentToPeer: number; readonly receivedFromPeer: number; readonly complete: boolean }> {
    return reconcileWithPeer(this.#reconcileAccess, peer, domain)
  }

  /** Reconcile unsequenced set with `LogService.reconcileUnsequenced` using content-intrinsic keys. */
  reconcileWithHost(
    domain: string,
  ): Promise<{ readonly rounds: number; readonly downloaded: number; readonly hostMissingIds: readonly string[]; readonly complete: boolean }> {
    return reconcileWithHost(this.#reconcileAccess, domain)
  }

  // --- Notifications: Subscribe, Epoch-Rotation Re-Register, View-Pinned Verification (§9) ---

  subscribeNotices(params: {
    readonly group: string
    readonly selectors: readonly string[]
    readonly layer1Wakeups?: boolean
  }): Promise<NoticeSubscription> {
    return subscribeNotices(this.#noticesAccess, params)
  }

  pollAndVerifyNotices(options?: { readonly domain?: string; readonly confirmExisting?: boolean }): Promise<ProcessedNoticeReport> {
    return pollAndVerifyNotices(this.#noticesAccess, options)
  }

  // --- Cross-Log Export/Import Push Delivery with Exact Committed Dependency Cuts (§8.2) ---

  subscribeToForeignExport(params: {
    readonly sourceHost: LogServiceApi
    readonly sourceLogId: string
    readonly sourceDomain: string
    readonly viewName: string
    readonly localAlias: string
    readonly trustedClaimers?: ReadonlySet<string>
  }): Promise<ForeignExportSubscription> {
    return subscribeToForeignExport(this.#foreignAccess, params)
  }

  /**
   * Process a push wakeup from a subscribed source log export:
   *  - Consumes push wakeup from `sourceHost` (or reads latest settled cut),
   *  - Fetches selective-disclosure `ProllyProof` for `lookupKey`,
   *  - Verifies claim signature + pure-JS `verifyProllyProof`,
   *  - Commits ordered activation into target log's `links.foreignImports[localAlias]`.
   */
  processForeignExportPush(
    localAlias: string,
    lookupKey: Uint8Array,
    options?: { readonly expectedValue?: Uint8Array },
  ): Promise<ForeignImportActivationResult> {
    return processForeignExportPush(this.#foreignAccess, localAlias, lookupKey, options)
  }

  /**
   * Publish this log's delegation view (`chronolog-delegation-view/v1`, needs `bind`): the accounts
   * and device keys that hold roles on logs delegating to it (`delegate`). Each publication is a new
   * cut: `grants`, the full set, replaces the last one; or `{ set, removed }` changes the latest one
   * (O(changed) for the service, and for the logs that follow it).
   */
  publishDelegationView(
    grants: readonly DelegationGrant[] | Pick<DelegationViewChanges, 'set' | 'removed'>,
    options: { readonly viewName?: string; readonly domain?: string } = {},
  ): Promise<PublishedExportView> {
    return publishDelegationView(this.#foreignAccess, grants, options)
  }

  /**
   * Import view `viewName` of `sourceLogId` (served by `sourceHost`) under `alias`, or move a declared
   * import to the source's latest cut (or `atHeight`). A new alias is declared (needs `bind`, the
   * source genesis checked against its id); a declared one is relayed (needs `read`). A delegation
   * view brings what changed in its grants since the cut held (`readDelegationImport`, in as many
   * facts as that takes), so a delegation (`delegate`) can give roles from it.
   */
  importExportedView(params: {
    readonly sourceHost: LogServiceApi
    readonly alias: string
    readonly sourceLogId?: string
    readonly viewName?: string
    readonly atHeight?: number
  }): Promise<{ readonly height: number; readonly statementHash: string; readonly grants: number | null }> {
    return importExportedView(this.#foreignAccess, params)
  }

  /** Query whether `lookupKey` was verified included at a specific committed foreign cut! */
  isForeignKeyIncludedAtCut(
    localAlias: string,
    foreignImports: Readonly<Record<string, ForeignImportCutRef>> | undefined,
    lookupKey: Uint8Array,
  ): boolean {
    return isForeignKeyIncludedAtCut(this.#foreignAccess, localAlias, foreignImports, lookupKey)
  }

  /**
   * Replay the settled prefix up to `maxHeight` strictly against each settled height's
   * exact committed `links.foreignImports` cut (§4.4, §8.2).
   * Guarantees a later source revocation NEVER retroactively rewrites an earlier settled prefix!
   */
  replaySettledPrefix(
    domain: string,
    maxHeight?: number,
  ): Promise<{
    readonly outcomes: readonly CommandOutcomeRecord[]
    readonly stateRoot: string
    readonly topicStates: Readonly<Record<string, unknown>>
  }> {
    return replaySettledPrefix(this.#branchesAccess, domain, maxHeight)
  }

  // --- Unified Fork Primitive (§8.4): `local` provisional cut AND `settled` full-history / clean-fork ---

  fork(options: SessionForkOptions): Promise<SessionForkResult> {
    return fork(this.#branchesAccess, options)
  }

  // These private views give each operation only the state and callbacks it needs.
  // Mutable references (such as the current service after handover) stay live across awaits.
  #branchesAccessView?: LogSessionBranchesAccess

  get #branchesAccess(): LogSessionBranchesAccess {
    if (this.#branchesAccessView !== undefined) return this.#branchesAccessView
    const session = this
    return this.#branchesAccessView = {
      domainSpecs: this.#domainSpecs,
      syncBindings: (...args) => this.#syncBindings(...args),
      engines: this.#engines,
      domainOfTopic: (...args) => this.domainOfTopic(...args),
      modulePrograms: this.#modulePrograms,
      programFor: (...args) => this.#programFor(...args),
      queryEngine: (...args) => this.#queryEngine(...args),
      now: this.#now,
      getGroupKey: (...args) => this.getGroupKey(...args),
      identity: this.identity,
      authorityAllowsMe: (...args) => this.#authorityAllowsMe(...args),
      get authorityView() { return session.#authorityView },
      logId: this.logId,
      guestCredentialParts: (...args) => this.#guestCredentialParts(...args),
      declarations: (...args) => this.#declarations(...args),
      simulatedNonces: this.#simulatedNonces,
      get suppressPendingAttestations() { return session.#suppressPendingAttestations },
      set suppressPendingAttestations(value) { session.#suppressPendingAttestations = value },
      fold: (...args) => this.#fold(...args),
      makeAuthorityOracle: (...args) => this.#makeAuthorityOracle(...args),
      latestForeignCut: this.#latestForeignCut,
      ensureDerivations: (...args) => this.#ensureDerivations(...args),
      deriveOptions: this.#deriveOptions,
      get derivations() { return session.#derivations },
      fetchContentInto: (...args) => this.#fetchContentInto(...args),
      openCandidate: (...args) => this.openCandidate(...args),
      programs: this.#programs,
      initialBindings: this.#initialBindings,
      settledHistory: this.#settledHistory,
      authorityReached: (...args) => this.#authorityReached(...args),
      replaySettledPrefix: (...args) => this.replaySettledPrefix(...args),
      groupKeys: this.#groupKeys,
      onLogGroupEpoch: (...args) => this.#onLogGroupEpoch(...args),
      pseudonymSeeds: this.#pseudonymSeeds,
      get host() { return session.host },
      familyRootIfCopy: (...args) => this.#familyRootIfCopy(...args),
    }
  }

  #derivationAccessView?: LogSessionDerivationsAccess

  get #derivationAccess(): LogSessionDerivationsAccess {
    if (this.#derivationAccessView !== undefined) return this.#derivationAccessView
    const session = this
    return this.#derivationAccessView = {
      claimFacts: this.#claimFacts,
      now: this.#now,
      get derivationClaims() { return session.#derivationClaims },
      set derivationClaims(value) { session.#derivationClaims = value },
      get claimBacklog() { return session.#claimBacklog },
      set claimBacklog(value) { session.#claimBacklog = value },
      get authorityView() { return session.#authorityView },
      identity: this.identity,
      get derivations() { return session.#derivations },
      set derivations(value) { session.#derivations = value },
      engines: this.#engines,
      syncBindings: (...args) => this.#syncBindings(...args),
      derivationUses: this.#derivationUses,
      fold: (...args) => this.#fold(...args),
      makeAuthorityOracle: (...args) => this.#makeAuthorityOracle(...args),
      latestForeignCut: this.#latestForeignCut,
      pendingAttestations: this.#pendingAttestations,
      domainSpecs: this.#domainSpecs,
      getGroupKey: (...args) => this.getGroupKey(...args),
      guestCredentialParts: (...args) => this.#guestCredentialParts(...args),
      logId: this.logId,
      commitAuthored: (...args) => this.#commitAuthored(...args),
      derivationTables: this.#derivationTables,
      overturnedDomains: this.#overturnedDomains,
      rebuildDomainEngineNow: (...args) => this.#rebuildDomainEngineNow(...args),
    }
  }

  #syncAccessView?: LogSessionSyncAccess

  get #syncAccess(): LogSessionSyncAccess {
    if (this.#syncAccessView !== undefined) return this.#syncAccessView
    const session = this
    return this.#syncAccessView = {
      divergences: this.#divergence,
      logGenesis: (...args) => this.#logGenesis(...args),
      now: this.#now,
      chainTips: this.#chainTips,
      noteDivergence: (...args) => this.#noteDivergence(...args),
      logId: this.logId,
      get host() { return session.host },
      domainSpecs: this.#domainSpecs,
      request: (...args) => this.#request(...args),
      ingestStoredEntry: (...args) => this.#ingestStoredEntry(...args),
      locked: this.#locked,
      get authorityCursor() { return session.#authorityCursor },
      cursors: this.#cursors,
      keepHistory: (...args) => this.#keepHistory(...args),
      setCursor: (...args) => this.#setCursor(...args),
      get service() { return session.#host },
      set service(value) { session.#host = value },
      resolveService: this.#resolveService,
      hostNow: (...args) => this.#hostNow(...args),
      get skewMs() { return session.#skewMs },
      set skewMs(value) { session.#skewMs = value },
      get online() { return session.#online },
      pendingOutbox: this.#pendingOutbox,
      refusedWrites: this.#refusedWrites,
      knownFacts: this.#knownFacts,
      store: this.#store,
      recordSettledCommand: (...args) => this.#recordSettledCommand(...args),
      getGroupKey: (...args) => this.getGroupKey(...args),
      wrapFactForEpoch: (...args) => this.#wrapFactForEpoch(...args),
      publishDeclaredContent: (...args) => this.#publishDeclaredContent(...args),
      obtainGroupKey: (...args) => this.#obtainGroupKey(...args),
      pullAuthority: (...args) => this.#pullAuthority(...args),
      get authorityView() { return session.#authorityView },
      authorityAllowsMe: (...args) => this.#authorityAllowsMe(...args),
      get rewrappedTotal() { return session.#rewrappedTotal },
      set rewrappedTotal(value) { session.#rewrappedTotal = value },
      rebuildDomainEngine: (...args) => this.#rebuildDomainEngine(...args),
      divergedRejection: (...args) => this.#divergedRejection(...args),
      withHostClock: (...args) => this.#withHostClock(...args),
      prunedDomains: this.#prunedBehind,
      authorityReached: (...args) => this.#authorityReached(...args),
      interrupted: this.#interrupted,
    }
  }

  #authorityAccessView?: LogSessionAuthorityAccess

  get #authorityAccess(): LogSessionAuthorityAccess {
    if (this.#authorityAccessView !== undefined) return this.#authorityAccessView
    const session = this
    return this.#authorityAccessView = {
      get host() { return session.host },
      ensureAuthorityView: (...args) => this.#ensureAuthorityView(...args),
      logGenesis: (...args) => this.#logGenesis(...args),
      divergences: this.#divergence,
      get authorityCursor() { return session.#authorityCursor },
      chainTips: this.#chainTips,
      logId: this.logId,
      get takeovers() { return session.#takeovers },
      set takeovers(value) { session.#takeovers = value },
      store: this.#store,
      walkChain: (...args) => this.#walkChain(...args),
      tipAt: (...args) => this.#tipAt(...args),
      keepHistory: (...args) => this.#keepHistory(...args),
      setCursor: (...args) => this.#setCursor(...args),
      linkEmptyTail: (...args) => this.#linkEmptyTail(...args),
      onBindings: this.#onBindings,
      applyNewBindings: (...args) => this.#applyNewBindings(...args),
      get authorityView() { return session.#authorityView },
      domainSpecs: this.#domainSpecs,
      settledHistory: this.#settledHistory,
      knownFacts: this.#knownFacts,
      checkpointBases: this.#checkpointBases,
      staleCheckpoints: this.#checkpointStale,
      settledEngines: this.#settledEngines,
      rebuildDomainEngine: (...args) => this.#rebuildDomainEngine(...args),
      get chainFor() { return session.#chainFor },
      set chainFor(value) { session.#chainFor = value },
      now: this.#now,
      cursors: this.#cursors,
      identity: this.identity,
      hostNow: (...args) => this.#hostNow(...args),
      withHostClock: (...args) => this.#withHostClock(...args),
      get lastBootResponse() { return session.#lastBootResponse },
      set lastBootResponse(value) { session.#lastBootResponse = value },
      get genesisAxes() { return session.#genesisAxes },
      set genesisAxes(value) { session.#genesisAxes = value },
      get skewMs() { return session.#skewMs },
      set skewMs(value) { session.#skewMs = value },
      openLockbox: (...args) => this.#openLockbox(...args),
      pullAuthority: (...args) => this.#pullAuthority(...args),
      ingestChainedPage: (...args) => this.#ingestChainedPage(...args),
    }
  }

  #recoveryAccessView?: LogSessionRecoveryAccess

  get #recoveryAccess(): LogSessionRecoveryAccess {
    if (this.#recoveryAccessView !== undefined) return this.#recoveryAccessView
    const session = this
    return this.#recoveryAccessView = {
      store: this.#store,
      get genesis() { return session.#genesis },
      get host() { return session.host },
      logGenesis: (...args) => this.#logGenesis(...args),
      domainSpecs: this.#domainSpecs,
      settledHistory: this.#settledHistory,
      knownFacts: this.#knownFacts,
      chainTips: this.#chainTips,
      historyComplete: this.#historyComplete,
      get takeovers() { return session.#takeovers },
      logId: this.logId,
      unrestorable: (...args) => this.#unrestorable(...args),
      syncClock: (...args) => this.#syncClock(...args),
      withHostClock: (...args) => this.#withHostClock(...args),
      identity: this.identity,
      hostNow: (...args) => this.#hostNow(...args),
      get authorityView() { return session.#authorityView },
      groupKeys: this.#groupKeys,
      pseudonymSeeds: this.#pseudonymSeeds,
      storeLockboxes: (...args) => this.storeLockboxes(...args),
    }
  }

  #foreignAccessView?: LogSessionForeignAccess

  get #foreignAccess(): LogSessionForeignAccess {
    if (this.#foreignAccessView !== undefined) return this.#foreignAccessView
    const session = this
    return this.#foreignAccessView = {
      request: (...args) => this.#request(...args),
      foreignSubscriptions: this.#foreignSubscriptions,
      get host() { return session.host },
      now: this.#now,
      verifiedForeignLookups: this.#verifiedForeignLookups,
      latestForeignCut: this.#latestForeignCut,
      get authority() { return session.authority },
      logId: this.logId,
      identity: this.identity,
      domainSpecs: this.#domainSpecs,
      withHostClock: (...args) => this.#withHostClock(...args),
      submitAuthority: (...args) => this.submitAuthority(...args),
      checkpointBases: this.#checkpointBases,
      familyFacts: (...args) => this.familyFacts(...args),
      settlingStatements: (...args) => this.#settlingStatements(...args),
      get genesis() { return session.#genesis },
      logGenesis: (...args) => this.#logGenesis(...args),
      knownFacts: this.#knownFacts,
      syncWithHost: (...args) => this.syncWithHost(...args),
    }
  }

  #checkpointsAccessView?: LogSessionCheckpointsAccess

  get #checkpointsAccess(): LogSessionCheckpointsAccess {
    if (this.#checkpointsAccessView !== undefined) return this.#checkpointsAccessView
    const session = this
    return this.#checkpointsAccessView = {
      domainSpecs: this.#domainSpecs,
      get authorityView() { return session.#authorityView },
      set authorityView(value) { session.#authorityView = value },
      rebuildDomainEngine: (...args) => this.#rebuildDomainEngine(...args),
      withDomainLock: (...args) => this.#withDomainLock(...args),
      verifyForRelease: (...args) => this.#verifyForRelease(...args),
      settledEngines: this.#settledEngines,
      settledHistory: this.#settledHistory,
      chainTips: this.#chainTips,
      cursors: this.#cursors,
      authorityReached: (...args) => this.#authorityReached(...args),
      staleCheckpoints: this.#checkpointStale,
      logId: this.logId,
      modulePrograms: this.#modulePrograms,
      get host() { return session.host },
      logGenesis: (...args) => this.#logGenesis(...args),
      get takeovers() { return session.#takeovers },
      now: this.#now,
      request: (...args) => this.#request(...args),
      get authorityCursor() { return session.#authorityCursor },
      newAuthorityView: (...args) => this.#newAuthorityView(...args),
      onBindings: this.#onBindings,
      store: this.#store,
      setCursor: (...args) => this.#setCursor(...args),
      checkpointBases: this.#checkpointBases,
      historyComplete: this.#historyComplete,
      prunedDomains: this.#prunedBehind,
      notifyChange: (...args) => this.#notifyChange(...args),
    }
  }

  #authoringAccessView?: LogSessionAuthoringAccess

  get #authoringAccess(): LogSessionAuthoringAccess {
    if (this.#authoringAccessView !== undefined) return this.#authoringAccessView
    const session = this
    return this.#authoringAccessView = {
      domainSpecs: this.#domainSpecs,
      now: this.#now,
      getGroupKey: (...args) => this.getGroupKey(...args),
      get authorityView() { return session.#authorityView },
      authorityAllowsMe: (...args) => this.#authorityAllowsMe(...args),
      guestCredentialParts: (...args) => this.#guestCredentialParts(...args),
      identity: this.identity,
      logId: this.logId,
      get service() { return session.#host },
      get online() { return session.#online },
      simulatedNonces: this.#simulatedNonces,
      withDomainLock: (...args) => this.#withDomainLock(...args),
      canIAttest: (...args) => this.#canIAttest(...args),
      attestDerivations: (...args) => this.#attestDerivations(...args),
      knownFacts: this.#knownFacts,
      ingestClaims: (...args) => this.#ingestClaims(...args),
      deferredAttestFacts: this.#deferredAttestFacts,
      engines: this.#engines,
      latestForeignCut: this.#latestForeignCut,
      syncBindings: (...args) => this.#syncBindings(...args),
      interrupted: this.#interrupted,
      fold: (...args) => this.#fold(...args),
      makeAuthorityOracle: (...args) => this.#makeAuthorityOracle(...args),
      setInterruption: (...args) => this.#setInterruption(...args),
      liveFold: this.#liveFold,
      get activeNotificationView() { return session.#activeNotificationView },
      store: this.#store,
      rebuildDomainEngine: (...args) => this.#rebuildDomainEngine(...args),
      pendingOutbox: this.#pendingOutbox,
      notifyChange: (...args) => this.#notifyChange(...args),
      get trustAxes() { return session.trustAxes },
      pseudonymFor: (...args) => this.#pseudonymFor(...args),
      modulePrograms: this.#modulePrograms,
      hostHolds: this.#hostHolds,
      publishContent: (...args) => this.publishContent(...args),
    }
  }

  #noticesAccessView?: LogSessionNoticesAccess

  get #noticesAccess(): LogSessionNoticesAccess {
    if (this.#noticesAccessView !== undefined) return this.#noticesAccessView
    const session = this
    return this.#noticesAccessView = {
      get host() { return session.host },
      getGroupKey: (...args) => this.getGroupKey(...args),
      get trustAxes() { return session.trustAxes },
      subscriptionsByGroup: this.#subscriptionsByGroup,
      withHostClock: (...args) => this.#withHostClock(...args),
      request: (...args) => this.#request(...args),
      logId: this.logId,
      identity: this.identity,
      obtainGroupKey: (...args) => this.#obtainGroupKey(...args),
      notificationViews: this.#notificationViews,
      domainSpecs: this.#domainSpecs,
    }
  }

  #reconcileAccessView?: LogSessionReconcileAccess

  get #reconcileAccess(): LogSessionReconcileAccess {
    if (this.#reconcileAccessView !== undefined) return this.#reconcileAccessView
    const session = this
    return this.#reconcileAccessView = {
      exportNegentropyItems: (...args) => this.exportNegentropyItems(...args),
      getKnownFactsByIds: (...args) => this.getKnownFactsByIds(...args),
      ingestPeerFacts: (...args) => this.ingestPeerFacts(...args),
      get host() { return session.host },
      withHostClock: (...args) => this.#withHostClock(...args),
      logId: this.logId,
      request: (...args) => this.#request(...args),
      ingestStoredEntry: (...args) => this.#ingestStoredEntry(...args),
      rebuildDomainEngine: (...args) => this.#rebuildDomainEngine(...args),
    }
  }

  #persistenceAccessView?: LogSessionPersistenceAccess

  get #persistenceAccess(): LogSessionPersistenceAccess {
    if (this.#persistenceAccessView !== undefined) return this.#persistenceAccessView
    const session = this
    return this.#persistenceAccessView = {
      store: this.#store,
      logId: this.logId,
      get genesis() { return session.#genesis },
      set genesis(value) { session.#genesis = value },
      get takeovers() { return session.#takeovers },
      set takeovers(value) { session.#takeovers = value },
      pseudonymSeeds: this.#pseudonymSeeds,
      groupKeys: this.#groupKeys,
      now: this.#now,
      get authorityView() { return session.#authorityView },
      set authorityView(value) { session.#authorityView = value },
      newAuthorityView: (...args) => this.#newAuthorityView(...args),
      domainSpecs: this.#domainSpecs,
      checkpointBases: this.#checkpointBases,
      ensureAuthorityView: (...args) => this.#ensureAuthorityView(...args),
      get authorityCursor() { return session.#authorityCursor },
      set authorityCursor(value) { session.#authorityCursor = value },
      staleCheckpoints: this.#checkpointStale,
      knownFacts: this.#knownFacts,
      settledHistory: this.#settledHistory,
      settledFactIds: this.#settledFactIds,
      ingestClaims: (...args) => this.#ingestClaims(...args),
      cursors: this.#cursors,
      chainTips: this.#chainTips,
      historyComplete: this.#historyComplete,
      pendingOutbox: this.#pendingOutbox,
      rebuildDomainEngine: (...args) => this.#rebuildDomainEngine(...args),
      setGroupKey: (...args) => this.setGroupKey(...args),
      get changeSource() { return session.#changeSource },
      set changeSource(value) { session.#changeSource = value },
      notifyChange: (...args) => this.#notifyChange(...args),
    }
  }
}
