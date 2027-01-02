/**
 * The application session over a log service: what apps and pages call (`topic`, `query`,
 * `submit`, `command`, `onChange`, `status`, roles) on a `LogSession` that keeps the device's
 * state, folds pinned programs bound on-log, and syncs with the page's log service in the
 * background. Writes are local first: `submit` resolves once the write is durable on the device
 * and folded provisionally; `finalized()` resolves when the log service has settled it.
 */
import { createBuiltinRuntime, instantiateSqliteBuiltin } from './builtin-providers.js'
import type { GivenUp } from './contact-clock.js'
import { domainsOf } from './domain-records.js'
import { DueWork } from './due-work.js'
import type { EffectSink, LogEffectDeliveryPass } from './effect-delivery.js'
import type { IdleHandle } from './idle-prefetch.js'
import type { LogAuthorityWriterCalls } from './log-application-authority.js'
import type { LogBesideCalls } from './log-application-beside.js'
import type { LogCheckpointPublishingCalls } from './log-application-checkpoint-publishing.js'
import type { LogCheckpointStarts, LogCheckpointStartsCalls } from './log-application-checkpoint-starts.js'
import type { LogCirclesCalls } from './log-application-circles.js'
import { contentCode, type LogContent } from './log-application-content.js'
import type { LogDevicesCalls } from './log-application-devices.js'
import type { LogDraftDesk, LogDraftDeskCalls } from './log-application-drafts.js'
import type { LogEnteringCalls } from './log-application-entering.js'
import type { LogFamilyFactsCalls } from './log-application-family.js'
import type { LogGroupKeysCalls } from './log-application-group-keys.js'
import type { LogHostDeskCalls } from './log-application-hosts.js'
import type { LogOperations, LogOperationsCalls } from './log-application-operations.js'
import { assertOpenLogApplicationOptions, type OpenLogApplicationOptions } from './log-application-options.js'
import type { LogPageSettingsCalls } from './log-application-page-settings.js'
import { LogSignalStream } from './log-application-signal-stream.js'
import { passOn } from './log-session-calls.js'
import { applicationEvents, applicationParts, type ApplicationParts } from './log-application-parts.js'
import type { LogPeers, LogPeersCalls } from './log-application-peers.js'
import type { LogRecoveryDeskCalls } from './log-application-recovery.js'
import type { LogRemovalsCalls } from './log-application-removals.js'
import type { LogRightsCalls } from './log-application-rights.js'
import type { LogRulesCalls } from './log-application-rules.js'
import type { LogShowingCalls } from './log-application-showing.js'
import type { LogLiveSignalsCalls } from './log-application-signals.js'
import type { LogApplicationStatus, LogStatusFeedCalls } from './log-application-status.js'
import type { LogSyncCalls } from './log-application-sync.js'
import type { LogHistoryPage } from './log-application-view-types.js'
import { readEvidenceDigest, type LogViewsCalls } from './log-application-views.js'
import type { LogVotingCalls } from './log-application-voting.js'
import type { LogWithdrawalsCalls } from './log-application-withdrawals.js'
import type { LogOperation, LogRef, ProveBalanceRefInput, ProveOutboxRefInput, ShowZkInput } from './log-application-write-types.js'
import type { LogWritesCalls } from './log-application-writes.js'
import type { LogBranch, LogBranchOptions, PersistedBranchSummary } from './log-branch.js'
import type { ContentProgress } from './log-content-progress.js'
import { captureLogDeriveOptions } from './log-derive-options.js'
import type { LogPreview, PreviewAttachment } from './log-previews.js'
import type { DomainFinality, FactStatus, ShownWithKeys } from './log-session-types.js'
import { LogSession, familyRootOf, type DomainLogGenesis, type FactAttestation, type LogHistoryExport, type LogHistoryRequest, type LogPrincipalIdentity } from './log-session.js'
import type { LogSqlBranch } from './log-sql-branch.js'
import type { LogTopicInterestsApi } from './log-topic-affinity.js'
import { unknownTopic } from './operation-error.js'
import type { PrivateStep, PrivateStepMade } from './private-steps.js'
import { resolveDefaultReducerHost } from './reducer-host-registry.js'
import type { SharedBranchParent } from './shared-branch.js'
import type { ShowRowsOptions } from './show-rows.js'
import type { Place } from '@chronolog/authority'
import { preloadRights } from '@chronolog/authority/rights'
import { ROOT_TOPIC, type KeyHex, type PrincipalId } from '@chronolog/canonical'
import { isComputeRunner, type VerifierJetRegistry, type WriteResult } from '@chronolog/kernel'
import type { ReducerSandbox } from '@chronolog/materializer'
import type { BuiltinRuntime } from '@chronolog/materializer/builtin-runtime'
import type { DerivationAttestation } from '@chronolog/materializer/derivation-table'
import type { ReducerHost } from '@chronolog/materializer/reducer-host'
import { preloadMLDSA65 } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { preloadStateTree } from '@chronolog/state-tree'

export type { FollowedRelease } from './log-application-beside.js'
export { AUTHORITY_CHECKPOINT_VOTES, CHECKPOINT_RENEW_MS, CHECKPOINT_TAIL_BOUND, CHECKPOINT_TAIL_FUEL, CHECKPOINT_VOTES, DEFAULT_CHECKPOINT_EVERY, DEFAULT_CHECKPOINT_QUIET_MS } from './log-application-checkpoint-publishing.js'
export { DEFAULT_CHECKPOINT_SERVICE_WAIT_MS } from './log-application-checkpoint-starts.js'
export type { OpenedCell } from './log-application-circles.js'
export type { LogContent, LogContentGetOptions, LogContentPutOptions } from './log-application-content.js'
export type { KeyringEnrollment, LogInvitation, RemovalOptions, Removed } from './log-application-devices.js'
export type { OpenLogApplicationOptions } from './log-application-options.js'
export type { LogSource, LogSourceRule } from './log-application-page-settings.js'
export type { LogPeersApi } from './log-application-peers.js'
export { DEFAULT_RECOVERY_DELAY_MS } from './log-application-recovery.js'
export type { LogGuardians, LogGuardiansSetup, LogRecoveryRequest } from './log-application-recovery.js'
export type { OwnRemoval } from './log-application-removals.js'
export type { GivenPower, LeftStanding, LentPower, LogGiven, LogMember, SeatOfPerson } from './log-application-rights.js'
export type { LogAgent } from './log-application-removals.js'
export { asksRules } from './log-application-rules.js'
export type { DecidedOptions, LogProposal, LogProposalResult, LogRuled, ProposeOptions, RuleAsksError } from './log-application-rules.js'
export type { AskingWhy, Fix, Missing, WhoCan, Why, WhyLine } from './log-application-why.js'
export { SIGNAL_STREAM_BLOCKED_MS, SIGNAL_STREAM_PATIENT, SIGNAL_STREAM_RETRY_MAX_MS, SIGNAL_STREAM_RETRY_MS, SIGNAL_STREAM_STABLE_MS } from './log-application-signal-stream.js'
export type { LogPresenceApi, LogSignalsApi } from './log-application-signals.js'
export type { LogApplicationStatus } from './log-application-status.js'
export type { HostCheckResult, HostFault, HostFaultKind, LogHost } from './log-hosts.js'
export type { LogHostsOptions } from './log-host-choice.js'
export { CHECK_AFTER_MS } from './log-application-sync.js'
export type { LogNetworkApi } from './log-application-sync.js'
export type { LogChange, LogEvent, LogEvents, LogHistoryCommand, LogHistoryPage, LogMomentView, LogPlaceView, LogReadEventsOptions, LogReadView, LogReadViewQuery, LogReadViewQueryResult, LogRevision, ReadTopicSource, ReadViewOptions, SnapshotHandle } from './log-application-view-types.js'
export { readEvidenceDigest } from './log-application-views.js'
export { SERVICE_SILENT_MS } from './log-application-voting.js'
export type { LogAnswer, LogAsking, LogMaterialized, LogOperation, LogOperationInspection, LogRef, LogSimulation, LogSubmission, LogTopicUpdate, LogTrial, NamedStates, ProveBalanceRefInput, ProveOutboxRefInput, RefusedRevision, ShowZkInput } from './log-application-write-types.js'
export { MAX_READ_VIEW_QUERY_MANY } from './read-view-limits.js'
export type { AskingRight } from './asked-right.js'
export type { LogSignal, LogSignalSendOptions, LogSignalDiagnostics, LogPresenceEntry, LogPresenceMember, LogSignalSiblings, LogSignalSiblingsFactory } from './log-signals.js'
export { LOG_PRESENCE_TOPIC, LOG_RTC_SIGNAL_TOPIC, LOG_ALL_TOPICS, MAX_PRESENCE_STATE_BYTES } from './log-signal-constants.js'
export type { LogPeerInfo, LogPeerLinkConnection, LogPeersIce, LogPeersOptions } from './log-peer-mesh.js'

/** How long a closing page waits for its host to answer what is under way. */
const CLOSE_WAIT_MS = 2_000

/** A log with more entries under those is not read again from the start for it, unless the page says so. */
export const CHECK_ENTRIES = 5_000

const sharedBranches = () => import(/*! @chronolog-lazy */ './shared-branch.js')

const privateSteps = () => import(/*! @chronolog-lazy */ './private-steps.js')

/** What the session's parts answer, each documented where it is made. */
type ApplicationCalls = LogPeersCalls & LogViewsCalls & LogOperationsCalls & LogWritesCalls & LogDraftDeskCalls & LogLiveSignalsCalls & LogGroupKeysCalls & LogCirclesCalls & LogCheckpointStartsCalls & LogCheckpointPublishingCalls & LogShowingCalls & LogSyncCalls & LogVotingCalls & LogHostDeskCalls & LogBesideCalls & LogAuthorityWriterCalls & LogRightsCalls & LogRemovalsCalls & LogPageSettingsCalls & LogRulesCalls & LogDevicesCalls & LogEnteringCalls & LogRecoveryDeskCalls & LogWithdrawalsCalls & LogFamilyFactsCalls & LogStatusFeedCalls
// eslint-disable-next-line @typescript-eslint/no-unsafe-declaration-merging, @typescript-eslint/no-empty-object-type -- see the class
export interface LogApplicationSession extends ApplicationCalls {}

/**
 * The application session. What it does is in its parts (`log-application-*.ts`, put together in
 * `log-application-parts.ts`), each with its own state; here are the calls that lead to them
 * (documented where they are made), and what goes straight to the log session.
 *
 * No `#private` members: a caller may wrap the session in a `Proxy` or `Object.create`, and its calls
 * have to work through the wrapper.
 */
// eslint-disable-next-line @typescript-eslint/no-unsafe-declaration-merging -- `passOn` takes every name of `ApplicationCalls`
export class LogApplicationSession {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly cas: ContentAddressedStore
  /**
   * The heavy builtins this session's programs load on demand, with their load state and progress
   * (`state()`, `progress('chronolog:sqlite')`, `subscribe()`): "Loading SQLite (1 of 2 MB)"
   * instead of a page that looks frozen.
   */
  readonly builtins: BuiltinRuntime
  /** Aborts when the session closes. */
  readonly signal: AbortSignal
  /** Content by reference (`LogContent`). */
  readonly content: LogContent

  private readonly parts: ApplicationParts
  private readonly options: OpenLogApplicationOptions
  private readonly sandbox: ReducerSandbox
  private readonly ownedReducerHost: ReducerHost | null
  private readonly lifetime = new AbortController()
  private readonly localBranches = new Set<LogBranch>()
  private readonly unsubscribe: () => void

  static {
    passOn<ApplicationCalls, LogApplicationSession, ApplicationParts>(this.prototype, session => session.parts, pass => pass
      .of<LogPeersCalls>(parts => parts.peers, { canPeerLink: 1 })
      .of<LogViewsCalls>(parts => parts.views, { revision: 0, readView: 1, readViewAt: 1, query: 1, queryOptional: 1, onChange: 1, sqlJoin: 1, sqlJoinCacheStats: 1 })
      .of<LogOperationsCalls>(parts => parts.operations, { whenFinal: 1 })
      .of<LogWritesCalls>(parts => parts.writes, { submit: 1, refusals: 1, acknowledgeRefusal: 1, onRefusal: 1, recheckOwnWrites: 1, simulate: 1, write: 1 })
      .of<LogDraftDeskCalls>(parts => parts.drafts, { draft: 1 })
      .of<LogLiveSignalsCalls>(parts => parts.signals, { signals: 0, presence: 0 })
      .of<LogGroupKeysCalls>(parts => parts.groups, { holdsGroup: 1, groupOfTopic: 1 })
      .of<LogCirclesCalls>(parts => parts.circles, { circles: 1, startCircle: 1, changeCircle: 1, shareCircleHistory: 1, sealFor: 1, openSealed: 1 })
      .of<LogCheckpointStartsCalls>(parts => parts.starts, { keepPastCheckpoints: 1 })
      .of<LogCheckpointPublishingCalls>(parts => parts.publishing, { pictureGaps: 0, checkpointedCount: 1, setFirstQueries: 1, publishCheckpoint: 1 })
      .of<LogShowingCalls>(parts => parts.showing, { show: 1, showBinding: 1 })
      .of<LogSyncCalls>(parts => parts.sync, { setOnline: 1, network: 0, sync: 1, caughtUp: 1 })
      .of<LogVotingCalls>(parts => parts.voting, { validate: 1 })
      .of<LogHostDeskCalls>(parts => parts.hosts, { hosts: 0, addHost: 1, removeHost: 1, hostStates: 1, copySize: 1, deleteLog: 1, checkHosts: 1, onHostFault: 1 })
      .of<LogBesideCalls>(parts => parts.beside, { followedReleases: 1, releaseNotices: 1 })
      .of<LogAuthorityWriterCalls>(parts => parts.authority, { bindTopic: 1, setReducer: 1, rebindTopic: 1 })
      .of<LogRightsCalls>(parts => parts.rights, { can: 1, only: 1, rights: 1, needOf: 1, isMember: 1, members: 1, keyrings: 1, removedKeyrings: 1, setDisplayName: 1, powers: 1, give: 1, lend: 1, delegate: 1, end: 1, words: 1, defineWords: 1, groups: 1, fillGroup: 1, groupMembers: 1, addGroupMember: 1, removeGroupMember: 1, audiences: 1, declareAudience: 1, banned: 1, ban: 1, admit: 1, newSeat: 1, invites: 1 })
      .of<LogRemovalsCalls>(parts => parts.removals, { agents: 1, agent: 1, rekey: 1, wasRemoved: 1, removalStands: 1, revokeKeyring: 1, ownChanges: 1, dismissChange: 1 })
      .of<LogPageSettingsCalls>(parts => parts.settings, { approvesNewcomers: 0, approveNewcomers: 1, historyRetention: 1, setHistoryRetention: 1, guestLimits: 1, setGuestLimits: 1, guestAllowance: 1, askFirst: 1, sources: 1, setSource: 1, publishRelease: 1, unpublishRelease: 1, setRoute: 1, releases: 1, routes: 1 })
      .of<LogRulesCalls>(parts => parts.rules, { rule: 1, endRule: 1, rules: 1, whoDecides: 1, why: 1, whoCan: 1, begin: 1, decided: 1, proposals: 1, propose: 1, voice: 1, stop: 1, voterOf: 1, carryOut: 1, withdrawProposal: 1 })
      .of<LogDevicesCalls>(parts => parts.devices, { joinRequests: 1, answerJoin: 1, confirmDevice: 1, compareDevice: 1, deviceDiffers: 1, deviceNumbers: 1, takenOver: 1, takeBack: 1, whoSigns: 1, signersWaiting: 1, changeSigners: 1, goOnWithout: 1, answerSigners: 1, letSign: 1, removeDevice: 1, removePerson: 1, enrollKeyring: 1, createInvite: 1, approvalObject: 1 })
      .of<LogEnteringCalls>(parts => parts.entering, { writeAsGuest: 1, joining: 0, approveJoinWith: 1, approvalByProposal: 1, unlockWith: 1, join: 1 })
      .of<LogRecoveryDeskCalls>(parts => parts.recovery, { guardians: 0, setGuardians: 1, recoveryRequests: 1, requestRecovery: 1, recoveryNumbers: 1, cancelRecovery: 1, completeRecovery: 1 })
      .of<LogWithdrawalsCalls>(parts => parts.withdrawals, { withdraw: 1, hide: 1, withdrawBy: 1 })
      .of<LogFamilyFactsCalls>(parts => parts.family, { familyFacts: 1, fetchFamilyFacts: 1, importFamilyFacts: 1 })
      .of<LogStatusFeedCalls>(parts => parts.status, { onStatus: 1 }))
  }

  private constructor(
    session: LogSession,
    options: OpenLogApplicationOptions,
    cas: ContentAddressedStore,
    builtins: BuiltinRuntime,
    sandbox: ReducerSandbox,
    ownedReducerHost: ReducerHost | null,
  ) {
    session.checkEntries = options.checkpoints?.checkEntries ?? CHECK_ENTRIES
    this.session = session
    this.genesis = options.genesis
    this.identity = options.identity
    this.cas = cas
    this.builtins = builtins
    this.signal = this.lifetime.signal
    this.options = options
    this.sandbox = sandbox
    this.ownedReducerHost = ownedReducerHost
    this.parts = applicationParts({
      app: this, session, cas, builtins, options,
      genesis: options.genesis,
      identity: options.identity,
      store: options.store,
      life: { closed: false, signal: this.signal },
      clock: options.now ?? Date.now,
      due: new DueWork(),
      intervalMs: options.syncIntervalMs ?? 2_000,
      hints: null,
    })
    this.content = this.parts.content.api_
    this.unsubscribe = applicationEvents(this.parts)
  }

  /** Open the application session: restore the device state, then boot and sync in the background. */
  static async open(options: OpenLogApplicationOptions): Promise<LogApplicationSession> {
    assertOpenLogApplicationOptions(options)
    const derive = captureLogDeriveOptions(options.derive)
    const cas = options.cas ?? new ContentAddressedStore({ store: options.store })
    // A reopened device's store holds the content of its earlier sessions, unlisted (opening does
    // not scan it): a read that faults on one node then reads its neighbours ahead from the store
    // too, so a query over a large state restarts per batch of nodes, not per node
    if (options.cas === undefined) cas.markPartial()
    // Beside those that follow, and nothing waits for it (`LogPeers`)
    if (options.peers !== undefined) import('./log-peer-mesh.js').catch(() => undefined)
    // Loaded on open: the package's passive entries never pull in the reducer runtime.
    // bench/checks/page-size.check.ts counts these (`ON_OPEN`)
    const [, , { LogBuiltinHints: Hints }] = await Promise.all([
      import('@chronolog/materializer/reducer-host-local'),
      Promise.all([preloadMLDSA65(), preloadStateTree(), preloadRights()]),
      import('./log-builtin-hints.js'),
    ])
    const builtins = options.builtins ?? createBuiltinRuntime()
    // `reducer-host-local` (loaded above) registers the in-process endpoint a worker host falls back to
    if (options.processWorkers !== undefined) cas.setOffload(options.processWorkers.casOffload())
    const ownedReducerHost = options.reducerHost === undefined && options.processWorkers !== undefined
      ? (await import('@chronolog/materializer/reducer-host')).createWorkerReducerHost({ processWorkers: options.processWorkers })
      : null
    const reducerHost = options.reducerHost ?? ownedReducerHost ?? await resolveDefaultReducerHost()
    // The one worker pool also runs compute tasks (signature checks of a catch-up) where it has workers
    const computePool = isComputeRunner(reducerHost) && reducerHost.cap > 0 ? reducerHost : null
    const sandbox = reducerHost.sandbox({ builtins, loadSqliteBuiltin: instantiateSqliteBuiltin })
    let parts: ApplicationParts | null = null
    const idle = options.idlePrefetch
    const idlePrefetch = options.prefetch === false || idle === false ? false : {
      ...idle,
      onError(error: unknown) {
        parts?.status.prefetchFailed_(error)
        idle?.onError?.(error)
      },
    }
    const session = await LogSession.open({
      onBindings: () => parts?.hints?.bindingsChanged(),
      logId: options.genesis.logId,
      // Checked against the log id: the authority starts from it before any boot, so a device that
      // cannot reach the service knows the log's owners and links its readers (`peers`)
      genesis: options.genesis,
      ...(options.begins !== undefined ? { begins: options.begins } : {}),
      identity: options.identity,
      ...(options.orderingKey !== undefined ? { orderingKey: options.orderingKey } : {}),
      ...(options.gatherMs !== undefined ? { gatherMs: options.gatherMs } : {}),
      ...(options.validates !== undefined ? { validates: options.validates } : {}),
      ...(options.tagsFrom !== undefined ? { tagsFrom: options.tagsFrom } : {}),
      ...(options.engine !== undefined ? { engine: options.engine } : {}),
      ...(options.host !== undefined ? { host: options.host } : {}),
      modules: { cas, sandbox, ...(derive !== undefined ? { derive } : {}) },
      store: options.store,
      ...(options.signing !== undefined ? { signing: options.signing } : {}),
      // Working sets can be enabled independently of speculative builtin downloads.
      ...(options.residentTopics && { residentTopics: options.residentTopics }),
      ...(options.topicAffinity !== undefined ? { topicAffinity: options.topicAffinity } : {}),
      idlePrefetch,
      ...(options.now !== undefined ? { now: options.now } : {}),
      ...(computePool !== null ? { computePool } : {}),
      // Finality asks the session's registry first; opted out of the process default, an empty one
      // of its own (the standard verifier jets still answer, from the finality runtime's registry)
      ...(options.finalityJets !== undefined ? { finalityJets: options.finalityJets } : {}),
    })
    if (options.lockboxes !== undefined) await session.ingestPeerLockboxes(options.lockboxes)
    const app = new LogApplicationSession(session, options, cas, builtins, sandbox, ownedReducerHost)
    parts = app.parts
    // Before it asks for anything: a call that nobody watches waits as long as the connection lets it
    await parts.hosts.choose_()
    // It may be about to join: what that takes comes beside the rest
    if (options.host != null && session.authority?.latest().registers.wrapKeys.has(session.identity.id) !== true) void import('./log-entrance.js').catch(() => undefined)
    parts.hints = new Hints({
      logId: options.genesis.logId, session, builtins, cas, store: options.store, now: parts.clock,
      ...(options.prefetch !== undefined ? { prefetch: options.prefetch } : {}),
    })
    await parts.hints.open()
    // Writes earlier sessions left unsettled are followed again: a refusal while closed is reported now
    await Promise.all([parts.writes.load_(), parts.groups.loadPending_()])
    void parts.drafts.takeUp_().catch(() => undefined)
    // Before any pull or link: an empty domain starts from its checkpoint
    parts.starts.holdEmptyDomains_()
    parts.starts.watchPeerCheckpoints_()
    // Restored state is readable at once; the host catches it up in the background
    if (parts.intervalMs > 0) parts.sync.watchTab_()
    if (options.deferSync !== true) parts.sync.kick_(0)
    session.tagRelay = parts.signals.tagRelay_
    session.claimPeers = parts.signals.claimPeers_
    parts.voting.listen_()
    const { life, sync } = parts
    session.onClaimed(() => { if (!life.closed) sync.publicationDue_() })
    // A host that pushes keeps a stream open: notices of new facts replace the sync timer
    if (session.canWatchSignals && parts.intervalMs > 0) parts.stream.watchChanges_()
    if (options.peers !== undefined) parts.peers.start_(options.peers)
    // A page that loses its connection later can still store content. Nothing waits for this
    contentCode().catch(() => undefined)
    return app
  }

  /** The wait before the next signal stream after `failures` failed or dropped ones in a row (`SIGNAL_STREAM_RETRY_*`). */
  static signalStreamRetryMs(failures: number, random?: () => number): number { return LogSignalStream.signalStreamRetryMs_(failures, random) }

  async close(): Promise<void> {
    const { life, drafts, signals, operations, ...parts } = this.parts
    if (life.closed) return
    // What is still open is a write like any other. One that can't be made so soon stays in the store for the next session
    const ended = drafts.endAll_()
    if (ended !== undefined) {
      let waited: ReturnType<typeof setTimeout> | undefined
      await Promise.race([ended, new Promise(resolve => { waited = setTimeout(resolve, CLOSE_WAIT_MS) })])
      clearTimeout(waited)
      if (life.closed) return
    }
    life.closed = true
    parts.sync.leaveTab_()
    parts.hints?.close()
    await this.session.showVotes().catch(() => undefined)
    // A host gets what is on its way to it. For one that says nothing a closing page doesn't wait: what it lacks is kept and sent next time
    const patience = setTimeout(() => this.session.leaveHost(), CLOSE_WAIT_MS)
    // The last one there claims now, not once the time for that has come. Who is there it knows only until it leaves
    await this.session.publishAttestations({ leaving: true }).catch(() => 0)
    // Tell the others this device left (bounded: a closing page does not wait on the network)
    const leaving = signals.engine_?.presence.leave()
    if (leaving !== undefined) await Promise.race([leaving, new Promise(resolve => setTimeout(resolve, 500))])
    await parts.peers.close_()
    this.lifetime.abort(new Error('SESSION_CLOSED'))
    await Promise.all([...this.localBranches].map(branch => branch.close()))
    parts.stream.drop_()
    parts.voting.close_()
    parts.due.end()
    parts.views.close_()
    parts.beside.close_()
    await parts.sync.finish_()
    clearTimeout(patience)
    await parts.starts.installing_
    this.unsubscribe()
    await parts.writes.settled_()
    operations.wakeFinal_()
    operations.wakeFolded_()
    // The log session ends with the page: its writes made durable, its foreign subscriptions ended
    // at their services, and every later call on it refused (`LogSession.close`)
    await this.session.close()
    await parts.content.close_()
    this.sandbox.dispose()
    await this.ownedReducerHost?.close()
    parts.status.emit_()
  }

  /** The standard finality verifier jets this session's decisions use (`LogSession.finalityJetDiagnostics`). */
  finalityJetDiagnostics(): ReturnType<VerifierJetRegistry['diagnostics']> | null {
    return this.session.finalityJetDiagnostics()
  }

  get logId(): string {
    return this.genesis.logId
  }

  get publicKeyHex(): KeyHex {
    return this.identity.publicKeyHex
  }

  /** The id of this device's key: how the log, and everybody on it, names it. */
  get id(): PrincipalId {
    return this.identity.id
  }

  /** The application's id: its log's. */
  get applicationId(): string {
    return this.genesis.logId
  }

  /** A topic's current state (settled order, then this device's and peers' pending writes). */
  topic<T = unknown>(name: string): T | undefined {
    return structuredClone(this.session.getEngine(this.session.readDomainOf(name) ?? name).getTopicState(name)) as T | undefined
  }

  /** What `topic`'s newest commands returned as their `result`, oldest first (`LogSession.results`). */
  results<T = unknown>(topic: string, options: { readonly limit?: number } = {}): Promise<readonly WriteResult<T>[]> {
    return this.session.results(topic, options) as Promise<readonly WriteResult<T>[]>
  }

  /** The fact id of `topic`'s last accepted write in the current state (`null`: none yet), for `LogSubmission.expects`. */
  topicLastOpId(topic: string): string | null {
    if (!this.session.hasTopic(topic)) throw unknownTopic(topic)
    return this.session.topicLastOp(topic)
  }

  /** Whether `topic` is bound or present in this log's current state. */
  hasTopic(topic: string): boolean {
    return this.session.hasTopic(topic)
  }

  /** What this session paid since it opened (`LogSession.costs`, docs/LAZY_REPLICAS.md). */
  costs(): ReturnType<LogSession['costs']> {
    return this.session.costs()
  }

  /**
   * Fetch content this page will likely need while the session is idle, at the lowest priority and
   * within its budget (`LogSession.prefetch`, docs/LAZY_MEMORY.md#idle-prefetch): references, or a
   * topic's next resumes and latest content. Only what the device holds changes.
   */
  prefetch(target: readonly string[] | { readonly topic: string }, options?: { readonly priority?: 'idle' | 'explicit' | 'active' }): IdleHandle {
    return this.session.prefetch(target, options)
  }

  /**
   * Pre-spawn the session's WASI run-lane Worker (when configured via `derive.runLane`) without
   * running a command or acquiring a domain lock. Returns `true` when a warmable run lane was warmed.
   */
  async warmCompute(): Promise<boolean> {
    const lane = this.options.derive?.runLane as { warm?(): Promise<void> | void } | undefined
    if (typeof lane?.warm !== 'function') return false
    await lane.warm()
    return true
  }

  /**
   * Prefetch a WASI derivation descriptor's minimal cold-start set (program closure + image root
   * + `/pkg/*` root manifests + optional VFS drive directory index) while idle.
   */
  prefetchWasiDescriptor(target: Parameters<LogSession['prefetchWasiDescriptor']>[0]): IdleHandle {
    return this.session.prefetchWasiDescriptor(target)
  }

  /**
   * Hear how far each cold content read is: `{ ref, received, total?, done }` (`ContentProgress`),
   * for "Downloading 12 MB of 40 MB" while a package or blob streams in. `total` only when known.
   * Throttled; display only (`LogSession.onContentProgress`). Returns the unsubscribe.
   */
  onContentProgress(listener: (progress: ContentProgress) => void): () => void {
    return this.session.onContentProgress(listener)
  }

  /**
   * How the derivation answers behind a result were obtained: for one fact (`{ factId }`, a badge
   * on what it folded to: `LogSession.factAttestation`, null when this session did not fold it), or
   * counted over a topic, a domain or the whole log (`LogSession.attestation`).
   */
  attestation(target: { readonly factId: string }): FactAttestation | null
  attestation(target?: string | { readonly topic?: string; readonly domain?: string }): DerivationAttestation
  attestation(target?: string | { readonly topic?: string; readonly domain?: string; readonly factId?: string }): DerivationAttestation | FactAttestation | null {
    if (typeof target === 'object' && target.factId !== undefined) return this.session.factAttestation(target.factId)
    if (typeof target === 'string') return this.session.attestation({ topic: target })
    return this.session.attestation(target === undefined ? {} : { ...(target.topic === undefined ? {} : { topic: target.topic }), ...(target.domain === undefined ? {} : { domain: target.domain }) })
  }

  /** Claims this session found contradicted (`LogSession.derivationEvidence`), oldest first. */
  get derivationEvidence(): LogSession['derivationEvidence'] {
    return this.session.derivationEvidence
  }

  /**
   * Previews writes carry (`LogSubmission.preview`): `list(topic, { author })`, the `latest` one,
   * and `read(preview)` for its bytes, fetched alone and only then. Call `read` when the preview
   * shows (a visible summary); a hidden one costs nothing.
   */
  readonly previews = {
    list: (topic: string, options: { readonly author?: string } = {}): readonly LogPreview[] =>
      this.session.previews({ topic, ...(options.author !== undefined ? { authorHex: options.author } : {}) }),
    latest: (topic: string, options: { readonly author?: string } = {}): LogPreview | null =>
      this.previews.list(topic, options).at(-1) ?? null,
    read: (preview: PreviewAttachment): Promise<Uint8Array | null> => this.session.readPreview(preview),
  }

  /**
   * What the user needs now (`LogSession.demand`): `demand.observe({ topic })` while a window shows
   * it, `lease.act()` while the user interacts (steps waiting for a claim run now), `release()` when
   * it closes, and `demand.verify({ topic })` for the user's Verify.
   */
  get demand(): LogSession['demand'] {
    return this.session.demand
  }

  /** Per-topic interest groups for fast peer exchange and sparing background sync. */
  get interests(): LogTopicInterestsApi {
    return this.session.interests
  }

  /** Branch hash and Merkle proof for `prefix` and everything below it (`LogSession.proveBranch`). */
  proveBranch(...args: Parameters<LogSession['proveBranch']>): ReturnType<LogSession['proveBranch']> {
    return this.session.proveBranch(...args)
  }

  /** Who checks the laws that are asked at a place, and how many of them may lie (`LogSession.lawPolicy`). */
  lawPolicy(at?: Place): ReturnType<LogSession['lawPolicy']> { return this.session.lawPolicy(at) }

  /** The `ShownRecord` for `(program, law)`, or null if never shown (`LogSession.shownLaw`). */
  shownLaw(...args: Parameters<LogSession['shownLaw']>): ReturnType<LogSession['shownLaw']> { return this.session.shownLaw(...args) }

  /** Whether `program` is currently shown to keep `law` (`LogSession.isLawShown`). */
  isLawShown(...args: Parameters<LogSession['isLawShown']>): boolean { return this.session.isLawShown(...args) }

  /** Enumerate authority `shown` law rows (`LogSession.shownLaws`). */
  shownLaws(...args: Parameters<LogSession['shownLaws']>): ReturnType<LogSession['shownLaws']> { return this.session.shownLaws(...args) }

  /** Enumerate phase-1 anti-copying law commitments (`LogSession.lawCommits`). */
  lawCommits(...args: Parameters<LogSession['lawCommits']>): ReturnType<LogSession['lawCommits']> { return this.session.lawCommits(...args) }

  /** Compute binding program identity `(program, bound)` before binding (`LogSession.programToBind`). */
  programToBind(...args: Parameters<LogSession['programToBind']>): ReturnType<LogSession['programToBind']> { return this.session.programToBind(...args) }

  /** Set or clear enrolled law checkers and liar bound `L` (`LogSession.setLawPolicy`). */
  setLawPolicy(...args: Parameters<LogSession['setLawPolicy']>): ReturnType<LogSession['setLawPolicy']> { return this.session.setLawPolicy(...args) }

  /** Phase-1 anti-copying commitment by an enrolled checker (`LogSession.commitLawCheck`). */
  commitLawCheck(...args: Parameters<LogSession['commitLawCheck']>): ReturnType<LogSession['commitLawCheck']> { return this.session.commitLawCheck(...args) }

  /** Unified letting-in call for apps, contracts, and lemmas (`LogSession.showLaw`). */
  showLaw(...args: Parameters<LogSession['showLaw']>): ReturnType<LogSession['showLaw']> { return this.session.showLaw(...args) }

  /** Permanently convict `(program, law)` (`LogSession.convictLaw`). */
  convictLaw(...args: Parameters<LogSession['convictLaw']>): ReturnType<LogSession['convictLaw']> { return this.session.convictLaw(...args) }

  /** What was final here in the domain of `name` and is so no more, until `acknowledgeGivenUp` (`LogSession.givenUp`): the app tells its person. */
  givenUp(name?: string): ReturnType<LogSession['givenUp']> { return this.session.givenUp(name) }

  acknowledgeGivenUp(name?: string, factIds?: readonly string[]): void { this.session.acknowledgeGivenUp(name, factIds) }

  onGivenUp(listener: (entries: readonly GivenUp[]) => void): () => void { return this.session.onGivenUp(listener) }

  /** How often the voters left out this device's write `factId`, and which of them did so every time (`LogSession.leftOut`). */
  leftOut(factId: string, name = ROOT_TOPIC): ReturnType<LogSession['leftOut']> { return this.session.leftOut(name, factId) }

  /** The question this device's person has to answer before the domain of `name` goes on (`LogSession.ordererToFollow`); null while there is none. */
  ordererToFollow(name?: string): ReturnType<LogSession['ordererToFollow']> { return this.session.ordererToFollow(name) }

  followOrderer(name?: string): Promise<void> { return this.session.followOrderer(name) }

  /**
   * A step of a topic whose state only its owner can read (`chronolog/private-state`, docs/PRIVATE_STATE.md): runs the topic's program here, and answers once
   * the write that shows what it says is stored. The proof is made meanwhile, on `derive.runLane` if there is one, and moves the state when it is there (`proven`).
   */
  async privateStep(step: PrivateStep): Promise<PrivateStepMade> {
    if (this.parts.life.closed) throw new Error('SESSION_CLOSED')
    return (await privateSteps()).privateStep(this, this.options.derive?.runLane, step)
  }

  /**
   * A SQL branch of `topic` (a `chronolog/sql` topic, or a program speaking its `exec` and `sql`
   * envelopes): an isolated candidate of the topic's database as this device holds it now, to run
   * statements on, diff, turn into a reviewable proposal, or merge as one write (`LogSqlBranch`).
   */
  async forkSql(topic: string): Promise<LogSqlBranch<LogOperation>> {
    if (this.parts.life.closed) throw new Error('SESSION_CLOSED')
    if (!this.session.hasTopic(topic)) throw unknownTopic(topic)
    return (await import('./log-sql-branch.js')).sqlBranchOf(this, topic)
  }

  /**
   * The log's commands in authored order, read a page at a time: `cursor` is the previous page's
   * `next` (omit it to start at the beginning), `topics` keeps commands that touch one of them.
   * Each command carries its author, times, parts (decrypted where this device holds the key),
   * each part's outcome in the fold, and `final`. By default the page shows what the app shows:
   * final commands and, after them in authored order, the provisional ones with their current
   * outcomes (which a later-arriving earlier-authored write can still change; a command that
   * arrives behind a cursor is not on later pages, so a UI rereads from its last final place).
   * `final: true` lists final commands only, whose outcomes never change. Facts this device cannot
   * read yet are not listed until it can.
   *
   * `tail: true` gives the last `limit` matching commands instead, with `next` past everything held
   * now and `more` when older ones exist: a chat shows its tail, then on each change reads
   * `history({ topics, cursor: next })` for only what is new. Both cost the commands they return
   * and the ones the filter skips on the way, never the history before the cursor.
   */
  async history(options: { readonly topics?: readonly string[]; readonly cursor?: string; readonly limit?: number; readonly final?: boolean; readonly tail?: boolean } = {}): Promise<LogHistoryPage> {
    const { topics, limit = 50 } = options
    // Taken now: what the caller changes while the code loads changes nothing
    const wanted = topics === undefined || topics.length === 0 ? null : new Set(topics)
    const asked = { cursor: options.cursor, max: Math.max(1, Math.min(256, Math.floor(limit))), finalOnly: options.final ?? false, tail: options.tail ?? false }
    return (await import('./log-history.js')).historyPage(this, wanted, asked)
  }

  /** The finality here of the domain that `name` is in (docs/FINALITY.md); by default the root's. */
  finality(name?: string): DomainFinality {
    return this.session.finality(name)
  }

  /**
   * Ask a topic's program against its domain's final state (`LogSession.queryFinal`): every replica
   * holding that prefix answers alike and no later fact changes the answer; `pending` until then.
   */
  queryFinal(topic: string, input: unknown = null): ReturnType<LogSession['queryFinal']> {
    return this.session.queryFinal(topic, input)
  }

  /** A fact's standing here: final, accepted (inclusion certain), provisional, refused or unknown; by default in the root's domain. */
  factStatus(factId: string, name = ROOT_TOPIC): FactStatus {
    return this.session.factStatus(name, factId)
  }

  /** Whether the effect a fact has here stays (`LogSession.lasts`); by default in the root's domain. */
  lasts(factId: string, name = ROOT_TOPIC): boolean {
    return this.session.lasts(name, factId)
  }

  /** Export the locally held entries, votes and signed facts. A sealed fact requested by id is disclosed as plaintext. */
  exportHistory(request: LogHistoryRequest): Promise<LogHistoryExport> {
    return this.session.exportHistory(request)
  }

  /**
   * High-level builder for a `Shape::Balance` (`kind=5`) ZK `LogRef`: proves that the private
   * 16-byte fixed-width balance at `[...input.path, input.key]` in `input.domain` is `>= input.least`
   * without revealing `input.key` or the exact balance. Returns `null` if no signed root covers it yet.
   */
  async proveBalanceRef(input: ProveBalanceRefInput): Promise<LogRef | null> {
    return (await import('./log-refs.js')).proveBalanceRef(this, input)
  }

  /**
   * High-level builder for a `Shape::MapMessage` (`kind=4`) ZK `LogRef`: proves membership of a
   * private outbox row (`out/<receiver>/<rowId>`) and binds its dual-blind nullifier `mark` to
   * `(taker, [log, domain], ['out', receiver])` so it collides identically with open `applyOutbox`.
   */
  async proveOutboxRef(input: ProveOutboxRefInput): Promise<LogRef | null> {
    return (await import('./log-refs.js')).proveOutboxRef(this, input)
  }

  /**
   * Build a zero-knowledge `ShownWithKeys` anchored at `input.anchorPath` under the newest signed state
   * of the domain of `name`, automatically extracting `anchorWitness` and private `anchorSalt` (`docs/CROSS_DOMAIN.md §4`).
   */
  async showZk(name: string, input: ShowZkInput, options?: ShowRowsOptions): Promise<ShownWithKeys | null> {
    return (await import('./log-refs.js')).showZk(this, this.session.domainOf(name), input, options)
  }

  /** The root log of this log's fork family (itself unless it is a copy). */
  get familyRootLogId(): string {
    return familyRootOf(this.genesis)
  }

  /** Take what sibling sessions over the same device store wrote (other tabs of a profile). */
  async syncFromStore(): Promise<void> {
    await this.session.syncFromStore()
  }

  /**
   * One bounded delivery pass of the log's final releases to `sink` (`deliverLogEffects`), with
   * delivery records and the sink's cursor in this session's store: run it after syncs, and again
   * after a crash, to resume.
   */
  async deliverEffects(options: {
    readonly sink: EffectSink
    readonly topic?: string
    readonly signal?: AbortSignal
    readonly maxEffects?: number
    readonly dispatchTimeoutMs?: number
    readonly now?: () => number
  }): Promise<LogEffectDeliveryPass> {
    return (await import('./effect-delivery.js')).deliverLogEffects(this, this.parts.store, options)
  }

  /**
   * Open a live branch over this log's real fold engine — local (in-memory, zero host RTT) or
   * shared (a child log participants join via `joinBranch`). Runs the log's real bindings,
   * derivations (`chronolog:derive`), `applyFrom`, and claim policy; nothing touches the parent
   * log until `branch.publish()` promotes entries back.
   */
  async branch(options: LogBranchOptions = {}): Promise<LogBranch> {
    if (this.parts.life.closed) throw new Error('SESSION_CLOSED')
    return (await import('./local-branch.js')).branchOf(this, options, {
      store: this.parts.store, opened: this.localBranches, closed: () => this.parts.life.closed,
      shared: async (domain, at) => (await sharedBranches()).openSharedBranch(this.sharedBranchParent(), domain, at),
      checkExpectations: (domain, expects) => this.parts.writes.checkExpectations_(domain, expects),
      // Nothing on a branch is final
      view: ({ snapshot, cas, query, needOf }, last) => this.parts.views.placeView_(snapshot, {
        digest: `${this.logId.slice(0, 16)}:${snapshot.stateRoot.slice(0, 16)}:branch:${last}`, stateRoot: snapshot.stateRoot, evidence: readEvidenceDigest([]),
      }, { cas, query, needOf, finalThroughMs: () => null }),
    })
  }

  /** List locally persisted private branches stored in this device's `BytesStore` for this log. */
  async listPersistedBranches(): Promise<readonly PersistedBranchSummary[]> {
    if (this.parts.life.closed) throw new Error('SESSION_CLOSED')
    return (await import('./branch-journal.js')).BranchJournal.list(this.parts.store, this.logId)
  }

  /** Join an existing shared branch created by `app.branch({ shared: true })`. */
  async joinBranch(genesis: DomainLogGenesis, options: { readonly topic?: string } = {}): Promise<LogBranch> {
    if (this.parts.life.closed) throw new Error('SESSION_CLOSED')
    const domain = domainsOf(genesis).of(options.topic ?? ROOT_TOPIC)
    return (await sharedBranches()).joinSharedBranch(this.sharedBranchParent(), domain, genesis)
  }

  private sharedBranchParent(): SharedBranchParent {
    const options = this.options
    return {
      app: this, closed: () => this.parts.life.closed,
      open: genesis => LogApplicationSession.open({ ...options, genesis, store: new MemoryBytesStore(), cas: this.cas, builtins: this.builtins, syncIntervalMs: options.syncIntervalMs ?? 0 }),
    }
  }

  // log-application-peers.ts
  /** Links to other devices (`LogPeersApi`); null without the `peers` option. */
  get peers(): LogPeers['api_'] { return this.parts.peers.api_ }

  // log-application-operations.ts
  get operations(): LogOperations['api_'] { return this.parts.operations.api_ }

  // log-application-drafts.ts
  get drafts(): LogDraftDesk['api_'] { return this.parts.drafts.api_ }

  // log-application-checkpoint-starts.ts
  get checkpointNotes(): LogCheckpointStarts['notes_'] { return this.parts.starts.notes_ }
  hearFrom(there: LogApplicationSession): () => void { return this.parts.beside.hearFrom_(there.parts.beside) }

  // log-application-status.ts
  get status(): LogApplicationStatus { return this.parts.status.current_ }
}
