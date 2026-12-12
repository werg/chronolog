import type { CleanForkReconstructionResult, LadderCheckpoint } from '@chronolog/derivations'
import type { DomainFoldEngine } from '@chronolog/kernel'
import type {
  CommandOutcomeRecord,
  CommittedDependencyLinks,
  DomainOrderMode,
  DomainProgram,
  EncryptedFactEnvelope,
  FactAssumption,
  FactLabel,
  FactTarget,
  ForkBaseCut,
  ForkDescriptor,
  ForkLifetime,
  ForkScope,
  OuterNoticeHeader,
  DomainSettlementStatement,
  DomainFoldHeads,
  SignedFact,
} from '@chronolog/kernel'
import type { SqliteBuiltinDriver, ReducerSandbox } from '@chronolog/materializer'
import type { ProllyKeyMode, ProllyProof } from '@chronolog/prolly'
import type { ContentAddressedStore } from '@chronolog/records'
import type { BytesStore, BytesStoreEntry } from '@chronolog/records'
import type { AuthorityRegisters } from './datalog-authority.js'
import type {
  BindRegister,
  SequencerTakeover,
  SequencerTakeoverClause,
  AuthorityAssertion,
  AuthorityRejection,
  AuthorityRole,
} from './datalog-authority.js'
import type { ModuleProgram } from './log-programs.js'
import type { DerivationTableOptions, DerivePolicy } from '@chronolog/materializer/derivation-table'
import type {
  LogPrincipalIdentity,
  BootAuthProof,
  GroupLockbox,
  NotificationViewSpec,
} from './log-session-identity.js'
import type { GroupEpochSpec } from './log-session-genesis.js'
import type { LogServiceApi } from './log-service-runtime.js'

/** One settled authority fact, as `LogService.authorityListener` sees it. */
export interface AuthorityChange {
  readonly before: AuthorityRegisters
  readonly after: AuthorityRegisters
  readonly factId: string
  readonly height: number
}

export interface TrustAxesConfig {
  readonly admission: 'default' | 'intermediate' | 'hardened'
  readonly dataPath: 'default' | 'hardened'
  readonly metadata: 'default' | 'hardened'
}

export interface DomainSpec {
  readonly domain: string
  readonly label: FactLabel
  readonly isDefaultDomain: boolean
  readonly topics: readonly string[]
  readonly order: DomainOrderMode
  readonly watermarkLagMs?: number
}

export interface ForkOriginMetadata {
  readonly parentLogId: string
  /** The root of the fork family (`familyRootOf` of the parent); absent when the parent is the root. */
  readonly familyRootLogId?: string
  readonly parentHeight: number
  readonly bootstrapDerivationHash: string
  readonly forkMode: 'full-history' | 'clean-fork'
  readonly inheritedGroups?: readonly string[]
}

/** Where a session's change came from: its own work (writes, sync), or another session's store writes. */
export type LogChangeSource = 'local' | 'store'

export interface DomainLogGenesis {
  readonly v: 1
  /** Hash of every other genesis field (`computeGenesisLogId`): the log id commits to them all. */
  readonly logId: string
  readonly nonce: string
  /** Sequencer of the authority domain's first contract; its statements carry the can root. */
  readonly sequencerPublicKeyHex: string
  readonly creatorPublicKeyHex: string
  readonly createdAtMs: number
  readonly admissionPreset: 'attestedAdmission' | 'openAdmission'
  readonly trustAxes: TrustAxesConfig
  readonly domains: readonly DomainSpec[]
  readonly badNoticeThreshold: number
  readonly trustedIssuers: readonly string[]
  readonly creatorAccountId?: string
  readonly defaultSelfAdmitRole: AuthorityRole
  readonly openRoles: readonly AuthorityRole[]
  readonly maxAttestationSkewMs: number
  /** Most writes per principal per tumbling window of `windowMs` (default `DEFAULT_INGRESS_WINDOW_MS`). */
  readonly ingressRateLimit?: { readonly maxPerWindow: number; readonly windowMs?: number }
  readonly origin?: ForkOriginMetadata
  /** Who may hand the log to another sequencer (`createTakeover`); without one, no one can. */
  readonly takeover?: SequencerTakeoverClause
}

export interface CreateDomainLogOptions {
  readonly creator: LogPrincipalIdentity
  readonly createdAtMs?: number
  readonly admissionPreset?: 'attestedAdmission' | 'openAdmission'
  readonly trustAxes?: Partial<TrustAxesConfig>
  readonly domains?: readonly DomainSpec[]
  readonly badNoticeThreshold?: number
  readonly trustedIssuers?: readonly string[]
  readonly defaultSelfAdmitRole?: AuthorityRole
  /** Roles anyone may join with: none on an attested log, writer and reader on an open one, unless named. */
  readonly openRoles?: readonly AuthorityRole[]
  readonly maxAttestationSkewMs?: number
  /** Most writes per principal per tumbling window of `windowMs` (default `DEFAULT_INGRESS_WINDOW_MS`). */
  readonly ingressRateLimit?: { readonly maxPerWindow: number; readonly windowMs?: number }
  readonly origin?: ForkOriginMetadata
  /** Who may hand the log to another sequencer (`createTakeover`); without one, no one can. */
  readonly takeover?: SequencerTakeoverClause
  /** Key groups the creator starts, each at its first epoch (`groupEpoch`). */
  readonly initialGroups?: readonly GroupEpochSpec[]
  readonly initialLockboxes?: readonly GroupLockbox[]
  /**
   * Authority assertions the creator states in its first fact, before its group epochs: who holds
   * each key group (`group_policy`), say, so no group is ever without its policy.
   */
  readonly initialAuthority?: readonly AuthorityAssertion[]
}

export interface StoredLogEntry {
  readonly position: number
  readonly domain: string
  readonly label: FactLabel
  readonly factId: string
  /** Content-intrinsic authorTime (or 0 when hidden under Hardened Metadata). */
  readonly authorTime: number
  readonly statementHeight: number
  /**
   * The fact, public or sealed. Neither: the log withdrew it (`withdraw`) and the service dropped
   * its body; its position, id, label and author time stay, so its statement's delta still verifies.
   */
  readonly publicFact?: SignedFact
  readonly encryptedEnvelope?: EncryptedFactEnvelope
}

export interface BootRequest {
  readonly logId: string
  readonly authProof?: BootAuthProof
  readonly trustedClaimers?: ReadonlySet<string>
  readonly knownPositions?: Readonly<Record<string, number>>
  /** `false`: the reader replays from the genesis, so the answer offers no checkpoints (and its delta starts where the reader stands). */
  readonly checkpoints?: boolean
}

/** Optional signed evidence saves two lookups; older boot answers supply just the ladder entry. */
export interface BootCheckpoint extends LadderCheckpoint {
  readonly statement?: DomainSettlementStatement
  readonly authorityStatement?: DomainSettlementStatement
}

export interface BootResponse {
  readonly authenticated: boolean
  readonly principalHex: string | null
  readonly genesis: DomainLogGenesis
  /** The log's sequencer takeovers: with the genesis, who signs each epoch's statements. */
  readonly takeovers: readonly SequencerTakeover[]
  readonly authorityStatement: DomainSettlementStatement
  readonly authorityRoot: string
  readonly authorityClaim: SignedFact
  readonly principalProof: ProllyProof | null
  readonly domainStatements: Readonly<Record<string, DomainSettlementStatement>>
  readonly bestCheckpoints: Readonly<Record<string, BootCheckpoint | null>>
  readonly deltaEntries: Readonly<Record<string, readonly StoredLogEntry[]>>
  /** The statements that settle each domain's `deltaEntries`. */
  readonly deltaStatements: Readonly<Record<string, readonly DomainSettlementStatement[]>>
  /** The position each domain's `deltaEntries` follow (a checkpoint's end, or the caller's known position). */
  readonly deltaAfter: Readonly<Record<string, number>>
  /** The service's clock when it answered, so a device with a wrong clock signs requests it accepts. */
  readonly nowMs: number
  readonly groupEpochs: Readonly<Record<string, { readonly currentEpoch: number; readonly minWriteEpoch: number }>>
  readonly lockboxes: readonly GroupLockbox[]
  /**
   * Heavy builtins the hosting service expects this log's page to use (`chronolog:sqlite`,
   * `chronolog:machine`): the client prefetches their code at low priority (`BuiltinRuntime`).
   * A hint, never a grant: what programs may use is what their bindings say.
   */
  readonly prefetch?: readonly string[]
}

export interface NoticeSubscription {
  readonly subscriptionId: string
  readonly logId: string
  readonly subscriberHex: string
  readonly group: string
  readonly opaqueTags: readonly string[]
  readonly layer1Wakeups: boolean
}

export type DeliveredNotice =
  | {
      readonly layer: 1
      readonly kind: 'position' | 'epoch_rotation'
      readonly logId: string
      readonly group: string
      readonly position: number
      readonly newEpoch?: number
      /** Set on delivery: acknowledge it by this (`LogService.ackNotices`). */
      readonly id?: string
    }
  | {
      readonly layer: 2
      readonly kind: 'opaque_tag'
      readonly logId: string
      readonly group: string
      readonly epoch: number
      readonly factHash: string
      readonly viewHash: string
      readonly senderHex: string
      readonly matchedTags: readonly string[]
      readonly position: number
      /** Set on delivery: acknowledge it by this (`LogService.ackNotices`). */
      readonly id?: string
    }

export interface PublishedExportView {
  readonly logId: string
  readonly domain: string
  readonly viewName: string
  readonly height: number
  readonly statementHash: string
  readonly viewRoot: string
  readonly keyMode: ProllyKeyMode
  readonly claim: SignedFact
  /** The source statement that settles this cut, signed by the source sequencer. */
  readonly statement: DomainSettlementStatement
}

/**
 * A page of an `order-keyed` exported view at a cut (`LogService.readExportedView`): its entries,
 * or with `since` the entries that changed since the cut at that height (`value` null: removed).
 */
export interface ExportedViewPage extends PublishedExportView {
  /** In key order, after the page's `after` key. */
  readonly entries: readonly { readonly key: Uint8Array; readonly value: Uint8Array | null }[]
  /** The key the next page starts after (pass it as `after`, with `atHeight` this cut's height); null on the last page. */
  readonly next: Uint8Array | null
  /** The source log's sequencer takeovers, for checking who signed `statement`. */
  readonly takeovers: readonly SequencerTakeover[]
}

export interface ExportedViewLookupBundle {
  readonly logId: string
  readonly domain: string
  readonly viewName: string
  readonly height: number
  readonly statementHash: string
  readonly viewRoot: string
  readonly claim: SignedFact
  readonly proof: ProllyProof
  /** The source statement that settles this cut, signed by the source sequencer. */
  readonly statement: DomainSettlementStatement
  /** The source log's sequencer takeovers, for checking who signed `statement`. */
  readonly takeovers: readonly SequencerTakeover[]
}

export type SubmitEntryResult =
  | {
      readonly ok: true
      readonly entry: StoredLogEntry
      readonly statement: DomainSettlementStatement
    }
  | {
      readonly ok: false
      readonly code: 'EPOCH_ROTATION_REQUIRED'
      readonly group: string
      readonly minWriteEpoch: number
      readonly receivedEpoch: number
    }
  | {
      readonly ok: false
      readonly code: 'INGRESS_RATE_LIMITED'
      readonly principalHex: string
      readonly bucket: bigint
      readonly expiredTuples: number
    }
  | {
      readonly ok: false
      readonly code: 'UNAUTHORIZED' | 'PRINCIPAL_SUSPENDED' | 'INVALID_SIGNATURE' | 'UNKNOWN_DOMAIN' | 'UNKNOWN_LOG' | 'CONTENT_UNAVAILABLE'
      readonly reason: string
    }

/** The step of a handover an `adopt_log` request authorizes (so one step's request cannot run another). */
export type AdoptionStep = 'begin' | 'records' | 'cas' | 'complete' | 'abort'

/** The step of a restore a `restore_log` request authorizes (so one step's request cannot run another). */
export type RestoreStep = 'begin' | 'records' | 'complete' | 'abort'

/**
 * How far a restore has staged each domain (the authority's under `authority`): the height of its
 * last staged statement (-1 before any) and the last position that statement settled.
 */
export type RestoreProgress = Readonly<Record<string, { readonly height: number; readonly to: number }>>

/**
 * One page of a domain's history for `LogService.restoreRecords`: consecutive statements going on
 * from the staged ones, and every entry they settle, exactly as `pullAfter` served them.
 */
export interface RestorePage {
  readonly domain: string
  readonly statements: readonly DomainSettlementStatement[]
  readonly entries: readonly StoredLogEntry[]
}

/**
 * One page of a log being handed to a successor (`LogService.exportLog`). Every page names the
 * same anchor: the first page freezes the log there, so the pages together are the log as of it.
 */
export interface LogExportPage {
  readonly genesis: DomainLogGenesis
  /** Takeovers the log has been through so far. */
  readonly takeovers: readonly SequencerTakeover[]
  /** The outgoing sequencer's latest authority statement, which a new takeover goes on from. */
  readonly anchor: DomainSettlementStatement
  /** Each domain's latest statement, which a new takeover names (`context.domainTips`). */
  readonly domainTips: Readonly<Record<string, { readonly height: number; readonly statementHash: string }>>
  /** Roots the log retains: the successor fetches the CAS nodes under them (`exportCasNodes`). */
  readonly roots: readonly string[]
  /** This page's records, keyed relative to the log, in key order. */
  readonly records: readonly BytesStoreEntry[]
  /** The key to ask for the next page after, or `null` on the last page. */
  readonly next: string | null
  /** On the last page: notices queued for subscribers and not yet delivered, oldest first. */
  readonly notices: readonly { readonly subscriberHex: string; readonly notice: DeliveredNotice }[]
}

/** A CAS node in transit between services. */
export interface TransferredCasNode {
  readonly hash: string
  readonly encoded: Uint8Array
  readonly partition: 'public' | 'private'
}

/** A fact admitted to a batch, waiting for its position and the batch's statement. */
export interface PendingEntry {
  readonly pendingIndex: number
  readonly factId: string
  readonly label: FactLabel
  readonly authorTime: number
  readonly senderHex: string
  readonly outerNoticeHeader: OuterNoticeHeader | undefined
  readonly publicFact?: SignedFact
  readonly encryptedEnvelope?: EncryptedFactEnvelope
}

/** A relayed signal as a reader receives it. */
export interface RelayedSignal {
  readonly seq: number
  /** The sender's device key (hex): the signer of its send request. */
  readonly from: string
  readonly to: string | null
  readonly topic: string
  readonly payload: unknown
  readonly sentAtMs: number
}

/** What a client needs from a service to build a genesis: its sequencer key and its clock. */
export interface LogServiceInfo {
  readonly sequencerPublicKeyHex: string
  readonly nowMs: number
}

/** A genesis the creator built (`createLog`), with the signed authority facts that settle with it. */
export interface OpenLogParams {
  readonly genesis: DomainLogGenesis
  /** The creator's authority facts (say, `group_epoch` for its first key groups), settled in order. */
  readonly facts?: readonly SignedFact[]
  /** Lockboxes of the epochs those facts start; kept with the last fact. */
  readonly lockboxes?: readonly GroupLockbox[]
  /** Roots a fork keeps so they outlive its parent log (at most `MAX_FORK_RETAINED_ROOTS`). */
  readonly retain?: readonly string[]
}

export type AuthorityFactResult =
  | {
      readonly ok: true
      readonly authorityHeight: number
      readonly authorityRoot: string
      /** The authority statement that settled the fact. */
      readonly authorityStatement: DomainSettlementStatement
      readonly factId: string
      /** Layer-1 `epoch_rotation` wakeups sent to subscribers of groups the fact rotated. */
      readonly epochWakeups: number
    }
  | { readonly ok: false; readonly code: AuthorityRejection | 'DUPLICATE_FACT' | 'LOCKBOX_REJECTED' | 'CONTENT_UNAVAILABLE'; readonly reason: string }

export interface LogSessionSnapshot {
  readonly pinId: number
  readonly stateRoot: string
  readonly authorityRoot: string | null
  readonly bindingsRoot: string
  readonly importedViewRoots: Readonly<Record<string, string>>
  readonly pendingCount: number
  readonly topicToDomain: ReadonlyMap<string, string>
  readonly domains: ReadonlyMap<string, {
    readonly label: string
    readonly stateRoot: string
    readonly states: ReadonlyMap<string, unknown>
    readonly programs: ReadonlyMap<string, ModuleProgram | undefined>
    /** Each written topic's last accepted write (fact id), as `UnsignedFact.assumes` names it. */
    readonly lastOps: ReadonlyMap<string, string>
    /** The fold's topic and author heads at the capture, as programs read them. */
    readonly foldHeads: DomainFoldHeads
    /** The commands this state folded, in fold order (`LogSession.foldedCommands`). */
    readonly folded: FoldedCut
  }>
  readonly authorityGrants: Readonly<Record<string, readonly string[]>> | undefined
}

/** What one domain's captured state folded: immutable references, read lazily. */
export interface FoldedCut {
  /** The settled records; the state folded the first `settledCount`. */
  readonly settled: readonly SettledCommandRecord[]
  readonly settledCount: number
  /** The provisional facts folded after them, in fold order. */
  readonly provisional: readonly SignedFact[]
  /** The engine holding their outcomes (outcomes of folded facts never change in it). */
  readonly engine: DomainFoldEngine
}

/** A domain state an isolated candidate reads (`LogSession.openCandidate`). */
export interface CandidateState {
  topicState(topic: string): unknown
  /** The fact id of `topic`'s last accepted write; `null` while none changed it. */
  topicLastOp(topic: string): string | null
  /** The topic's `query(state, input, ctx)` against this state. */
  query(topic: string, input: unknown): Promise<unknown>
}

/** A program a candidate runs a topic under instead of its binding's (`LogSession.openCandidate`). */
export type CandidateProgram = Pick<BindRegister, 'module' | 'exportName' | 'imports' | 'builtins' | 'config'>

export interface CandidateSimulationOptions {
  readonly authorTimeMs?: number
  readonly commandId?: string
  readonly target?: FactTarget
  readonly assumes?: readonly FactAssumption[]
}

/** An isolated candidate of one domain (`LogSession.openCandidate`): its base state, and what writes do to it. */
export interface DomainCandidate extends CandidateState {
  readonly domain: string
  /** Fold `parts` as one write signed here onto a fresh copy of the base: the outcome and the state after it. */
  simulate(
    parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[],
    options?: CandidateSimulationOptions,
  ): Promise<CandidateState & { readonly factId: string; readonly outcomes: readonly CommandOutcomeRecord[] }>
}

/** A command a state folded (`LogSession.foldedCommands`): settled, or provisional (no `settlement`). */
export interface FoldedCommand {
  readonly domain: string
  readonly factId: string
  readonly authorHex: string
  readonly authorTimeMs: number | null
  /** The request it carries: the fact's signed command id, else its fact id. */
  readonly operationId: string
  /** Where the service settled it; absent while provisional. */
  readonly settlement?: { readonly height: number; readonly position: number; readonly statementTimeMs: number }
  readonly parts: SettledCommand['parts']
}

/** Claims a session found contradicted (`LogSession.derivationEvidence`). */
export type DerivationEvidence =
  | { readonly kind: 'dispute'; readonly domain: string; readonly topic: string; readonly drvHash: string; readonly outputs: readonly { readonly outputRoot: string; readonly readsRoot: string; readonly signers: readonly string[] }[] }
  | { readonly kind: 'equivocation'; readonly domain: string; readonly topic: string; readonly drvHash: string; readonly signerHex: string; readonly readsRoot: string }
  | { readonly kind: 'overturn'; readonly domain: string; readonly topic: string; readonly drvHash: string; readonly claimedOutputRoot: string; readonly executedOutputRoot: string; readonly claimers: readonly string[] }

export interface LogSessionOptions {
  readonly logId: string
  readonly identity: LogPrincipalIdentity
  readonly host?: LogServiceApi
  /**
   * Connect to a service by the endpoint a takeover names (say, `url => connectLogService(url)`).
   * With it the session follows a handed-over log to its new sequencer by itself; without it, the
   * session keeps reading from the old service, which serves the chain but takes no writes.
   */
  readonly resolveService?: (endpoint: string) => LogServiceApi
  readonly domains: readonly DomainSpec[]
  readonly programs?: readonly DomainProgram[]
  readonly initialBindings?: readonly { readonly domain: string; readonly topic: string; readonly programHash: string; readonly initialState?: unknown }[]
  readonly trustAxes?: Partial<TrustAxesConfig>
  readonly hideMetadata?: boolean
  /** This device's wall clock (author times, request and boot-proof issue times); defaults to `Date.now`. */
  readonly now?: () => number
  /**
   * Run topics bound on-log (`bind` assertions) to pinned modules: the content store holding (and
   * receiving) their code, and the reducer sandbox that runs it. Without them, only `programs`
   * given here run.
   */
  readonly modules?: {
    readonly cas: ContentAddressedStore
    readonly sandbox: ReducerSandbox
    readonly maxMemoryBytes?: number
    /**
     * Whom this replica believes about derivation outputs (`chronolog:derive`, granted to a binding
     * whose config names the descriptors it may run as `derive: { descriptors: [...] }`). Without
     * it every derivation runs here.
     */
    readonly derive?: {
      readonly policy: DerivePolicy
      /** Locally installed implementations keyed by exact public continuation descriptor. */
      readonly continuationRunners?: NonNullable<DerivationTableOptions['continuationRunners']>
      /** Locally reexecute at most this many missing continuation predecessors per request (0–255, default 0). */
      readonly maxContinuationReplaySteps?: number
      /**
       * Attest what this device runs for others:
       * - `true`: attach inline execution claims on authored facts (blocking preflight) AND publish
       *   claims for any derivations executed while folding (`publishAttestations`).
       * - `'deferred'`: fast path for shared machines — enqueue authored command intents immediately
       *   without waiting for local execution, then publish execution claims asynchronously via
       *   `publishAttestations()` once settled and folded in global order.
       */
      readonly attest?: boolean | 'deferred'
    }
  }
  /**
   * The log's bindings changed (`bindings()`): called after the authority is pulled or a checkpoint
   * installed, before the domains fold under the new bindings.
   */
  readonly onBindings?: () => void
  /**
   * The device's local store: the session keeps its facts, settlements, cursors, outbox, authority
   * and keys there, and `LogSession.open` restores them, so it authors offline and survives reloads.
   */
  readonly store?: BytesStore
}

export interface SessionSyncResult {
  readonly pulledCount: number
  readonly pushedCount: number
  readonly rewrappedCount: number
  readonly rejected: readonly { readonly factId: string; readonly code: string; readonly reason?: string }[]
}

/**
 * A domain's settlement chain as a session checked it: the last statement it linked (each
 * statement names its predecessor's hash, and positions follow on without a gap).
 */
export interface ChainTip {
  readonly height: number
  readonly hash: string
  /** The last position the statement (or one before it) settled. */
  readonly to: number
  readonly statement: DomainSettlementStatement
}

/**
 * Evidence that the log's sequencer signed two histories of one domain: a statement that conflicts
 * with one this session verified. Only signed statements in the log's sequencer chain count, so a
 * missing or garbled answer never makes one.
 */
export interface StatementDivergence {
  readonly domain: string
  readonly height: number
  /**
   * `conflict`: two statements at one height; `predecessor`: the next statement names another
   * predecessor; `positions`: it settles positions that do not follow on; `orphaned`: a takeover
   * voided the statement this session verified last.
   */
  readonly kind: 'conflict' | 'predecessor' | 'positions' | 'orphaned'
  /** The hash of the statement this session verified at (or just below) `height`. */
  readonly verifiedHash: string
  /** The hash of the conflicting statement (the voided one's own for `orphaned`). */
  readonly conflictingHash: string
}

/** What `LogSession.divergence` reports: signed statement conflicts, and authority facts this session's replay refused. */
export interface LogDivergence {
  readonly statements: readonly StatementDivergence[]
  readonly authority: readonly { readonly factId: string; readonly height: number; readonly code: string }[]
}

/** How a page's statements extend a domain's verified chain. */
export interface ChainWalk {
  /** Statements that extend the chain, in height order. */
  readonly linked: readonly DomainSettlementStatement[]
  /** Those among them that settle entries of the page, by height. */
  readonly settling: ReadonlyMap<number, DomainSettlementStatement>
  /** Why the walk stopped before the page's last entry, if it did. */
  readonly stop: null | { readonly kind: 'gap' | 'invalid' | 'diverged'; readonly reason: string }
}

export interface ProcessedNoticeReport {
  readonly epochRotationsHandled: number
  readonly acceptedNotices: readonly { readonly factHash: string; readonly viewHash: string; readonly matchedTags: readonly string[] }[]
  readonly flaggedBadNotices: readonly { readonly factHash: string; readonly senderHex: string; readonly viewHash: string }[]
  readonly layer1Positions: readonly number[]
  /** Notices whose processing failed: they stay queued on the service and come again next poll. */
  readonly failedNotices: readonly { readonly id: string | null; readonly reason: string }[]
}

export interface ForeignExportSubscription {
  readonly sourceHost: LogServiceApi
  readonly sourceLogId: string
  readonly sourceDomain: string
  readonly viewName: string
  readonly localAlias: string
  readonly trustedClaimers?: ReadonlySet<string>
  readonly subscriptionId: string
  /** The source genesis, checked against the source log id; its sequencer signs every cut. */
  readonly sourceGenesis: DomainLogGenesis
}

export interface ForeignImportActivationResult {
  readonly localAlias: string
  readonly sourceHeight: number
  readonly sourceViewRoot: string
  readonly keyIncluded: boolean
  readonly targetAuthorityHeight: number
  readonly targetStatementHash: string
}

export interface SessionForkOptions {
  readonly scope: ForkScope
  readonly lifetime: ForkLifetime
  readonly baseCut: ForkBaseCut
  readonly following: 'none' | 'all' | { readonly domain: string }
  /** Only for `baseCut: 'settled'`: O(1) full-history inherited-epoch fork vs. disclosure-scoped clean-fork reconstruction. */
  readonly forkMode?: 'full-history' | 'clean-fork'
  /** Domain to fork (defaults to the first domain). */
  readonly domain?: string
  /** Optional SQLite-CAS inputs for `forkMode: 'clean-fork'` disclosure-scoped reconstruction via `@chronolog/derivations`. */
  readonly cleanForkSql?: {
    readonly driver: SqliteBuiltinDriver
    readonly cas: ContentAddressedStore
    readonly sourceDbRoot: string
    readonly permittedTables?: ReadonlySet<string>
    readonly permittedContentRefs?: ReadonlySet<string>
  }
}

export interface SessionForkResult {
  readonly descriptor: ForkDescriptor
  readonly engine: DomainFoldEngine
  readonly childLogId?: string
  readonly childGenesis?: DomainLogGenesis
  readonly inheritedGroupKeys?: ReadonlyMap<string, ReadonlyMap<number, Uint8Array>>
  /** This member's pseudonym seeds for the inherited epochs, by `${group}@${epoch}` (pass to `setGroupKey`). */
  readonly inheritedPseudonymSeeds?: ReadonlyMap<string, Uint8Array>
  readonly cleanForkResult?: CleanForkReconstructionResult
}

export interface PendingOutboxItem {
  readonly domain: string
  readonly fact: SignedFact
  readonly factId: string
  /** Optional explicit epoch override (used to simulate offline authoring before a rotation). */
  readonly authoredEpoch?: number
  /** Optional explicit notice view used at authoring time (preserves older viewHash offline!). */
  readonly authoredView?: NotificationViewSpec
  /** Optional override tags (for testing forged/bad notice detection). */
  readonly overrideNoticeTags?: readonly string[]
  /** Its key in the session's store, when it has one. */
  readonly seq?: number
}

export interface SettledCommand {
  readonly domain: string
  readonly height: number
  readonly position: number
  readonly factId: string
  readonly authorHex: string
  readonly authorTimeMs: number | null
  readonly statementTimeMs: number
  /**
   * The account a guest write's sign-in credential names, as the fact carries it (whether it held is
   * the fold's call: see the parts' outcomes). Absent on a fact without one.
   */
  readonly credentialAccount?: string
  /** The log withdrew it (`withdraw`): it never happened, and no part folds. */
  readonly withdrawn?: true
  readonly parts: readonly {
    readonly kind: string
    readonly topic: string
    readonly command?: string
    readonly input?: unknown
    /** Its outcome in the settled fold; absent until the fold reached it. */
    readonly outcome?: 'accepted' | 'rejected' | 'fuel_exhausted'
    readonly reason?: string
  }[]
}

/** A domain's final prefix (`LogSession.queryFinal`): its last folded entry, or the checkpoint the fold started from (no time). */
export interface FinalCut {
  readonly height: number
  readonly position: number
  readonly statementTimeMs: number | null
}

export interface SettledCommandRecord {
  readonly height: number
  /** The entry's position: a statement settles a batch, in position order. */
  readonly position: number
  readonly factId: string
  readonly fact: SignedFact
  readonly statementTimeMs: number
  readonly links: CommittedDependencyLinks
}

/** A settled entry a session skipped because it could not be read (bad ciphertext, forged inner fact). */
export interface InvalidLogEntry {
  readonly domain: string
  readonly position: number
  readonly statementHeight: number
  readonly reason: string
}
