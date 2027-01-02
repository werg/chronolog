/**
 * The application session over a log service: what apps and pages call (`topic`, `query`,
 * `submit`, `command`, `onChange`, `status`, roles) on a `LogSession` that keeps the device's
 * state, folds pinned programs bound on-log, and syncs with the page's log service in the
 * background. Writes are local first: `submit` resolves once the write is durable on the device
 * and folded provisionally; `finalized()` resolves when the log service has settled it.
 */
import type { ApprovalByProposal } from './approval-by-proposal.js'
import type { ApprovalObject } from './approval.js'
import type { AskingRight } from './asked-right.js'
import type { AudienceQuestion } from './authority-seats.js'
import { createBuiltinRuntime, instantiateSqliteBuiltin } from './builtin-providers.js'
import type { LogCircle, SealedCell } from './circles.js'
import type { GivenUp } from './contact-clock.js'
import type { AuthorityAssertion, BranchPolicy, GrantRegister, GroupMemberRegister, HistoryRetention, InviteRegister, ReleaseRegister, RemovedKeyring } from './datalog-authority.js'
import type { TakenOver } from './device-confirm.js'
import { domainsOf } from './domain-records.js'
import { DueWork } from './due-work.js'
import type { RemovalStands } from './early-word.js'
import type { EffectSink, LogEffectDeliveryPass } from './effect-delivery.js'
import type { IdleHandle } from './idle-prefetch.js'
import type { LogAuthorityWriter, LogAuthorityWriterCalls } from './log-application-authority.js'
import type { FollowedRelease, LogBesideCalls } from './log-application-beside.js'
import type { LogCheckpointPublishing, LogCheckpointPublishingCalls } from './log-application-checkpoint-publishing.js'
import type { LogCheckpointStarts, LogCheckpointStartsCalls } from './log-application-checkpoint-starts.js'
import type { LogCircles, LogCirclesCalls, OpenedCell } from './log-application-circles.js'
import { contentCode, type LogContent } from './log-application-content.js'
import type { LogDevices, LogDevicesCalls, RemovalOptions, Removed } from './log-application-devices.js'
import type { LogDraftDesk, LogDraftDeskCalls } from './log-application-drafts.js'
import type { LogEntering, LogEnteringCalls } from './log-application-entering.js'
import type { LogFamilyFacts, LogFamilyFactsCalls } from './log-application-family.js'
import type { LogGroupKeysCalls } from './log-application-group-keys.js'
import type { LogHostDesk, LogHostDeskCalls } from './log-application-hosts.js'
import type { LogOperations, LogOperationsCalls } from './log-application-operations.js'
import { assertOpenLogApplicationOptions, type OpenLogApplicationOptions } from './log-application-options.js'
import type { LogPageSettings, LogPageSettingsCalls, LogSource } from './log-application-page-settings.js'
import { applicationEvents, applicationParts, type ApplicationParts } from './log-application-parts.js'
import type { LogPeers, LogPeersCalls } from './log-application-peers.js'
import type { LogGuardians, LogGuardiansSetup, LogRecoveryDesk, LogRecoveryDeskCalls, LogRecoveryRequest } from './log-application-recovery.js'
import type { LogRemovals, LogRemovalsCalls, OwnRemoval } from './log-application-removals.js'
import type { LogMember, LogRights, LogRightsCalls, SeatOfPerson } from './log-application-rights.js'
import type { DecidedOptions, LogProposalResult, LogRuled, LogRules, LogRulesCalls, ProposeOptions } from './log-application-rules.js'
import type { LogShowingCalls } from './log-application-showing.js'
import type { LogLiveSignalsCalls, LogPresenceApi, LogSignalsApi } from './log-application-signals.js'
import type { LogApplicationStatus, LogStatusFeedCalls } from './log-application-status.js'
import type { LogNetworkApi, LogSyncCalls } from './log-application-sync.js'
import type { LogChange, LogHistoryPage, LogMomentView, LogRevision } from './log-application-view-types.js'
import { readEvidenceDigest, type LogViews, type LogViewsCalls } from './log-application-views.js'
import type { LogVotingCalls } from './log-application-voting.js'
import type { LogWithdrawals, LogWithdrawalsCalls } from './log-application-withdrawals.js'
import type { LogAnswer, LogAsking, LogOperation, LogRef, LogSubmission, ProveBalanceRefInput, ProveOutboxRefInput, ShowZkInput } from './log-application-write-types.js'
import type { LogWrites, LogWritesCalls } from './log-application-writes.js'
import type { Approver } from './log-approver.js'
import type { LogBranch, LogBranchOptions, PersistedBranchSummary } from './log-branch.js'
import type { ContentProgress } from './log-content-progress.js'
import { captureLogDeriveOptions } from './log-derive-options.js'
import type { LogJoin } from './log-entrance.js'
import type { HostState } from './log-host-list.js'
import type { LogHost } from './log-hosts.js'
import type { LogRefusal } from './log-own-writes.js'
import type { LogPreview, PreviewAttachment } from './log-previews.js'
import type { RecoveryNumber } from './log-recovery.js'
import type { CopySize } from './log-service-runtime.js'
import type { RuleParams, WhoDecides } from './log-session-rules.js'
import type { DomainFinality, FactStatus, LogMomentTarget, OwnChange, ShownWithKeys } from './log-session-types.js'
import { LogSession, familyRootOf, type BootCheckpoint, type DomainLogGenesis, type FactAttestation, type LogHistoryExport, type LogHistoryRequest, type LogPrincipalIdentity } from './log-session.js'
import type { LogSqlBranch } from './log-sql-branch.js'
import type { LogTopicInterestsApi } from './log-topic-affinity.js'
import { unknownTopic } from './operation-error.js'
import type { PictureQuestion } from './picture.js'
import type { PrivateStep, PrivateStepMade } from './private-steps.js'
import { resolveDefaultReducerHost } from './reducer-host-registry.js'
import type { AskedFirst } from './session-approvals.js'
import type { SharedBranchParent } from './shared-branch.js'
import type { ShowRow, ShowRowsOptions } from './show-rows.js'
import type { ShownBinding } from './shown-binding.js'
import type { OwnersKey, SignersAnswer, SignersWaiting, WhoSigns } from './signer-steps.js'
import type { SqlJoinCacheStats, SqlJoinResult, SqlJoinSources } from './sql-join.js'
import type { Held, Place, RoleDefinition, RowId, RuleRow, Says } from '@chronolog/authority'
import { preloadRights } from '@chronolog/authority/rights'
import { ROOT_TOPIC, type KeyHex, type PrincipalId } from '@chronolog/canonical'
import { isComputeRunner, type VerifierJetRegistry, type WriteResult } from '@chronolog/kernel'
import type { ReducerSandbox } from '@chronolog/materializer'
import type { BuiltinRuntime } from '@chronolog/materializer/builtin-runtime'
import type { DerivationAttestation } from '@chronolog/materializer/derivation-table'
import type { ReducerHost } from '@chronolog/materializer/reducer-host'
import { preloadMLDSA65, type JsonValue } from '@chronolog/protocol'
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
export type { LogMember, SeatOfPerson } from './log-application-rights.js'
export { asksRules } from './log-application-rules.js'
export type { DecidedOptions, LogProposal, LogProposalResult, LogRuled, ProposeOptions, RuleAsksError } from './log-application-rules.js'
export { SIGNAL_STREAM_BLOCKED_MS, SIGNAL_STREAM_PATIENT, SIGNAL_STREAM_RETRY_MAX_MS, SIGNAL_STREAM_RETRY_MS, SIGNAL_STREAM_STABLE_MS } from './log-application-signal-stream.js'
export type { LogPresenceApi, LogSignalsApi } from './log-application-signals.js'
export type { LogApplicationStatus } from './log-application-status.js'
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

/**
 * The application session. What it does is in its parts (`log-application-*.ts`, put together in
 * `log-application-parts.ts`), each with its own state; here are the calls that lead to them
 * (documented where they are made), and what goes straight to the log session.
 */
export class LogApplicationSession implements LogPeersCalls, LogViewsCalls, LogOperationsCalls, LogWritesCalls, LogDraftDeskCalls, LogLiveSignalsCalls, LogGroupKeysCalls, LogCirclesCalls, LogCheckpointStartsCalls, LogCheckpointPublishingCalls, LogShowingCalls, LogSyncCalls, LogVotingCalls, LogHostDeskCalls, LogBesideCalls, LogAuthorityWriterCalls, LogRightsCalls, LogRemovalsCalls, LogPageSettingsCalls, LogRulesCalls, LogDevicesCalls, LogEnteringCalls, LogRecoveryDeskCalls, LogWithdrawalsCalls, LogFamilyFactsCalls, LogStatusFeedCalls {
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

  readonly #parts: ApplicationParts
  readonly #options: OpenLogApplicationOptions
  readonly #sandbox: ReducerSandbox
  readonly #ownedReducerHost: ReducerHost | null
  readonly #lifetime = new AbortController()
  readonly #localBranches = new Set<LogBranch>()
  readonly #unsubscribe: () => void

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
    this.signal = this.#lifetime.signal
    this.#options = options
    this.#sandbox = sandbox
    this.#ownedReducerHost = ownedReducerHost
    this.#parts = applicationParts({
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
    this.content = this.#parts.content.api
    this.#unsubscribe = applicationEvents(this.#parts)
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
        parts?.status.prefetchFailed(error)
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
    parts = app.#parts
    // Before it asks for anything: a call that nobody watches waits as long as the connection lets it
    await parts.hosts.choose()
    // It may be about to join: what that takes comes beside the rest
    if (options.host != null && session.authority?.latest().registers.wrapKeys.has(session.identity.id) !== true) void import('./log-entrance.js').catch(() => undefined)
    parts.hints = new Hints({
      logId: options.genesis.logId, session, builtins, cas, store: options.store, now: parts.clock,
      ...(options.prefetch !== undefined ? { prefetch: options.prefetch } : {}),
    })
    await parts.hints.open()
    // Writes earlier sessions left unsettled are followed again: a refusal while closed is reported now
    await Promise.all([parts.writes.load(), parts.groups.loadPending()])
    void parts.drafts.takeUp().catch(() => undefined)
    // Before any pull or link: an empty domain starts from its checkpoint
    parts.starts.holdEmptyDomains()
    parts.starts.watchPeerCheckpoints()
    // Restored state is readable at once; the host catches it up in the background
    if (parts.intervalMs > 0) parts.sync.watchTab()
    if (options.deferSync !== true) parts.sync.kick(0)
    session.tagRelay = parts.signals.tagRelay
    session.claimPeers = parts.signals.claimPeers
    parts.voting.listen()
    const { life, sync } = parts
    session.onClaimed(() => { if (!life.closed) sync.publicationDue() })
    // A host that pushes keeps a stream open: notices of new facts replace the sync timer
    if (session.canWatchSignals && parts.intervalMs > 0) parts.stream.watchChanges()
    if (options.peers !== undefined) parts.peers.start(options.peers)
    // A page that loses its connection later can still store content. Nothing waits for this
    contentCode().catch(() => undefined)
    return app
  }

  async close(): Promise<void> {
    const { life, drafts, signals, operations, ...parts } = this.#parts
    if (life.closed) return
    // What is still open is a write like any other. One that can't be made so soon stays in the store for the next session
    const ended = drafts.endAll()
    if (ended !== undefined) {
      let waited: ReturnType<typeof setTimeout> | undefined
      await Promise.race([ended, new Promise(resolve => { waited = setTimeout(resolve, CLOSE_WAIT_MS) })])
      clearTimeout(waited)
      if (life.closed) return
    }
    life.closed = true
    parts.sync.leaveTab()
    parts.hints?.close()
    await this.session.showVotes().catch(() => undefined)
    // A host gets what is on its way to it. For one that says nothing a closing page doesn't wait: what it lacks is kept and sent next time
    const patience = setTimeout(() => this.session.leaveHost(), CLOSE_WAIT_MS)
    // The last one there claims now, not once the time for that has come. Who is there it knows only until it leaves
    await this.session.publishAttestations({ leaving: true }).catch(() => 0)
    // Tell the others this device left (bounded: a closing page does not wait on the network)
    const leaving = signals.engine?.presence.leave()
    if (leaving !== undefined) await Promise.race([leaving, new Promise(resolve => setTimeout(resolve, 500))])
    await parts.peers.close()
    this.#lifetime.abort(new Error('SESSION_CLOSED'))
    await Promise.all([...this.#localBranches].map(branch => branch.close()))
    parts.stream.drop()
    parts.voting.close()
    parts.due.end()
    parts.views.close()
    parts.beside.close()
    await parts.sync.finish()
    clearTimeout(patience)
    await parts.starts.installing
    this.#unsubscribe()
    await parts.writes.settled()
    operations.wakeFinal()
    operations.wakeFolded()
    // The log session ends with the page: its writes made durable, its foreign subscriptions ended
    // at their services, and every later call on it refused (`LogSession.close`)
    await this.session.close()
    await parts.content.close()
    this.#sandbox.dispose()
    await this.#ownedReducerHost?.close()
    parts.status.emit()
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
    const lane = this.#options.derive?.runLane as { warm?(): Promise<void> | void } | undefined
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
  shownLaw(program: string, law: string): ReturnType<LogSession['shownLaw']> { return this.session.shownLaw(program, law) }

  /** Whether `program` is currently shown to keep `law` (`LogSession.isLawShown`). */
  isLawShown(program: string, law: string): boolean { return this.session.isLawShown(program, law) }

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
    if (this.#parts.life.closed) throw new Error('SESSION_CLOSED')
    return (await privateSteps()).privateStep(this, this.#options.derive?.runLane, step)
  }

  /**
   * A SQL branch of `topic` (a `chronolog/sql` topic, or a program speaking its `exec` and `sql`
   * envelopes): an isolated candidate of the topic's database as this device holds it now, to run
   * statements on, diff, turn into a reviewable proposal, or merge as one write (`LogSqlBranch`).
   */
  async forkSql(topic: string): Promise<LogSqlBranch<LogOperation>> {
    if (this.#parts.life.closed) throw new Error('SESSION_CLOSED')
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
    return (await import('./effect-delivery.js')).deliverLogEffects(this, this.#parts.store, options)
  }

  /**
   * Open a live branch over this log's real fold engine — local (in-memory, zero host RTT) or
   * shared (a child log participants join via `joinBranch`). Runs the log's real bindings,
   * derivations (`chronolog:derive`), `applyFrom`, and claim policy; nothing touches the parent
   * log until `branch.publish()` promotes entries back.
   */
  async branch(options: LogBranchOptions = {}): Promise<LogBranch> {
    if (this.#parts.life.closed) throw new Error('SESSION_CLOSED')
    return (await import('./local-branch.js')).branchOf(this, options, {
      store: this.#parts.store, opened: this.#localBranches, closed: () => this.#parts.life.closed,
      shared: async (domain, at) => (await sharedBranches()).openSharedBranch(this.#sharedBranchParent(), domain, at),
      checkExpectations: (domain, expects) => this.#parts.writes.checkExpectations(domain, expects),
      // Nothing on a branch is final
      view: ({ snapshot, cas, query, needOf }, last) => this.#parts.views.placeView(snapshot, {
        digest: `${this.logId.slice(0, 16)}:${snapshot.stateRoot.slice(0, 16)}:branch:${last}`, stateRoot: snapshot.stateRoot, evidence: readEvidenceDigest([]),
      }, { cas, query, needOf, finalThroughMs: () => null }),
    })
  }

  /** List locally persisted private branches stored in this device's `BytesStore` for this log. */
  async listPersistedBranches(): Promise<readonly PersistedBranchSummary[]> {
    if (this.#parts.life.closed) throw new Error('SESSION_CLOSED')
    return (await import('./branch-journal.js')).BranchJournal.list(this.#parts.store, this.logId)
  }

  /** Join an existing shared branch created by `app.branch({ shared: true })`. */
  async joinBranch(genesis: DomainLogGenesis, options: { readonly topic?: string } = {}): Promise<LogBranch> {
    if (this.#parts.life.closed) throw new Error('SESSION_CLOSED')
    const domain = domainsOf(genesis).of(options.topic ?? ROOT_TOPIC)
    return (await sharedBranches()).joinSharedBranch(this.#sharedBranchParent(), domain, genesis)
  }

  #sharedBranchParent(): SharedBranchParent {
    const options = this.#options
    return {
      app: this, closed: () => this.#parts.life.closed,
      open: genesis => LogApplicationSession.open({ ...options, genesis, store: new MemoryBytesStore(), cas: this.cas, builtins: this.builtins, syncIntervalMs: options.syncIntervalMs ?? 0 }),
    }
  }

  // log-application-peers.ts
  /** Links to other devices (`LogPeersApi`); null without the `peers` option. */
  get peers(): LogPeers['api'] { return this.#parts.peers.api }
  canPeerLink(principalHex?: string): boolean { return this.#parts.peers.canPeerLink(principalHex) }

  // log-application-views.ts
  get revision(): LogRevision { return this.#parts.views.revision }
  readView(...args: Parameters<LogViews['readView']>): ReturnType<LogViews['readView']> { return this.#parts.views.readView(...args) }
  readViewAt(target: LogMomentTarget): Promise<LogMomentView> { return this.#parts.views.readViewAt(target) }
  query<T = unknown>(topic: string, input: unknown): Promise<T> { return this.#parts.views.query<T>(topic, input) }
  queryOptional<T = unknown>(topic: string, input?: unknown): Promise<T | undefined> { return this.#parts.views.queryOptional<T>(topic, input) }
  onChange(listener: (change: LogChange) => void, options?: { readonly topics?: readonly string[] }): () => void { return this.#parts.views.onChange(listener, options) }
  sqlJoin<T = Record<string, unknown>>(sources: SqlJoinSources, sql: string, params?: readonly JsonValue[]): Promise<SqlJoinResult<T>> { return this.#parts.views.sqlJoin<T>(sources, sql, params) }
  sqlJoinCacheStats(): SqlJoinCacheStats { return this.#parts.views.sqlJoinCacheStats() }

  // log-application-operations.ts
  get operations(): LogOperations['api'] { return this.#parts.operations.api }
  whenFinal(name?: string, options?: { readonly signal?: AbortSignal }): Promise<DomainFinality> { return this.#parts.operations.whenFinal(name, options) }

  // log-application-writes.ts
  submit(submission: LogAsking): Promise<LogOperation | LogAnswer>
  submit(submission: LogSubmission): Promise<LogOperation>
  submit(submission: LogSubmission | LogAsking): Promise<LogOperation | LogAnswer> { return this.#parts.writes.submit(submission) }
  refusals(): Promise<readonly LogRefusal[]> { return this.#parts.writes.refusals() }
  acknowledgeRefusal(operationId: string): Promise<void> { return this.#parts.writes.acknowledgeRefusal(operationId) }
  onRefusal(listener: (refusal: LogRefusal) => void): () => void { return this.#parts.writes.onRefusal(listener) }
  recheckOwnWrites(): Promise<void> { return this.#parts.writes.recheckOwnWrites() }
  simulate(...args: Parameters<LogWrites['simulate']>): ReturnType<LogWrites['simulate']> { return this.#parts.writes.simulate(...args) }
  write(...args: Parameters<LogWrites['write']>): ReturnType<LogWrites['write']> { return this.#parts.writes.write(...args) }

  // log-application-drafts.ts
  get drafts(): LogDraftDesk['api'] { return this.#parts.drafts.api }
  draft(...args: Parameters<LogDraftDesk['draft']>): ReturnType<LogDraftDesk['draft']> { return this.#parts.drafts.draft(...args) }

  // log-application-signals.ts
  get signals(): LogSignalsApi { return this.#parts.signals.signals }
  get presence(): LogPresenceApi { return this.#parts.signals.presence }

  // log-application-group-keys.ts
  holdsGroup(group: string, principalHex?: string): boolean { return this.#parts.groups.holdsGroup(group, principalHex) }
  groupOfTopic(topic: string): string | null { return this.#parts.groups.groupOfTopic(topic) }

  // log-application-circles.ts
  circles(): readonly LogCircle[] { return this.#parts.circles.circles() }
  startCircle(...args: Parameters<LogCircles['startCircle']>): ReturnType<LogCircles['startCircle']> { return this.#parts.circles.startCircle(...args) }
  changeCircle(...args: Parameters<LogCircles['changeCircle']>): ReturnType<LogCircles['changeCircle']> { return this.#parts.circles.changeCircle(...args) }
  shareCircleHistory(id: string, member: string): Promise<void> { return this.#parts.circles.shareCircleHistory(id, member) }
  sealFor(circle: string, value: JsonValue, place: readonly string[]): Promise<SealedCell> { return this.#parts.circles.sealFor(circle, value, place) }
  openSealed(cell: unknown, place: readonly string[]): Promise<OpenedCell> { return this.#parts.circles.openSealed(cell, place) }

  // log-application-checkpoint-starts.ts
  get checkpointNotes(): LogCheckpointStarts['notes'] { return this.#parts.starts.notes }
  keepPastCheckpoints(...args: Parameters<LogCheckpointStarts['keepPastCheckpoints']>): ReturnType<LogCheckpointStarts['keepPastCheckpoints']> { return this.#parts.starts.keepPastCheckpoints(...args) }

  // log-application-checkpoint-publishing.ts
  get pictureGaps(): LogCheckpointPublishing['pictureGaps'] { return this.#parts.publishing.pictureGaps }
  checkpointedCount(...args: Parameters<LogCheckpointPublishing['checkpointedCount']>): ReturnType<LogCheckpointPublishing['checkpointedCount']> { return this.#parts.publishing.checkpointedCount(...args) }
  setFirstQueries(questions: readonly PictureQuestion[]): void { return this.#parts.publishing.setFirstQueries(questions) }
  publishCheckpoint(name?: string): Promise<readonly BootCheckpoint[]> { return this.#parts.publishing.publishCheckpoint(name) }

  // log-application-showing.ts
  show(name: string, rows: readonly ShowRow[], options?: ShowRowsOptions): Promise<ShownWithKeys | null> { return this.#parts.showing.show(name, rows, options) }
  showBinding(topic: string): Promise<ShownBinding | null> { return this.#parts.showing.showBinding(topic) }

  // log-application-sync.ts
  setOnline(online: boolean): void { return this.#parts.sync.setOnline(online) }
  get network(): LogNetworkApi { return this.#parts.sync.network }
  sync(): Promise<void> { return this.#parts.sync.sync() }
  caughtUp(): Promise<void> { return this.#parts.sync.caughtUp() }

  // log-application-voting.ts
  validate(on: boolean): void { return this.#parts.voting.validate(on) }

  // log-application-hosts.ts
  get hosts(): readonly LogHost[] | null { return this.#parts.hosts.hosts }
  addHost(...args: Parameters<LogHostDesk['addHost']>): ReturnType<LogHostDesk['addHost']> { return this.#parts.hosts.addHost(...args) }
  removeHost(address: string): Promise<LogProposalResult | null> { return this.#parts.hosts.removeHost(address) }
  hostStates(): Promise<readonly HostState[]> { return this.#parts.hosts.hostStates() }
  copySize(): Promise<CopySize> { return this.#parts.hosts.copySize() }
  deleteLog(): Promise<readonly { readonly address: string; readonly error: string }[]> { return this.#parts.hosts.deleteLog() }

  // log-application-beside.ts
  followedReleases(): readonly FollowedRelease[] { return this.#parts.beside.followedReleases() }
  releaseNotices(): Promise<readonly FollowedRelease[]> { return this.#parts.beside.releaseNotices() }
  hearFrom(there: LogApplicationSession): () => void { return this.#parts.beside.hearFrom(there.#parts.beside) }

  // log-application-authority.ts
  bindTopic(params: Parameters<LogSession['bindTopic']>[0]): Promise<void> { return this.#parts.authority.bindTopic(params) }
  setReducer(...args: Parameters<LogAuthorityWriter['setReducer']>): ReturnType<LogAuthorityWriter['setReducer']> { return this.#parts.authority.setReducer(...args) }
  rebindTopic(params: Parameters<LogSession['rebindTopic']>[0]): Promise<{ readonly submitted: boolean; readonly programHash: string }> { return this.#parts.authority.rebindTopic(params) }

  // log-application-rights.ts
  can(word: string, asking?: AskingRight): boolean { return this.#parts.rights.can(word, asking) }
  rights(asking?: AskingRight): readonly string[] { return this.#parts.rights.rights(asking) }
  needOf(topic: string, command: string): Promise<string | null> { return this.#parts.rights.needOf(topic, command) }
  isMember(principalHex?: string): boolean { return this.#parts.rights.isMember(principalHex) }
  members(): readonly LogMember[] { return this.#parts.rights.members() }
  keyrings(options?: { readonly scope?: string; readonly accountId?: string }): readonly LogMember[] { return this.#parts.rights.keyrings(options) }
  removedKeyrings(accountId: string): readonly (RemovedKeyring & { readonly keyringHex: PrincipalId })[] { return this.#parts.rights.removedKeyrings(accountId) }
  setDisplayName(displayName: string | null): Promise<void> { return this.#parts.rights.setDisplayName(displayName) }
  grants(): readonly GrantRegister[] { return this.#parts.rights.grants() }
  grant(...args: Parameters<LogRights['grant']>): ReturnType<LogRights['grant']> { return this.#parts.rights.grant(...args) }
  revokeGrant(...args: Parameters<LogRights['revokeGrant']>): ReturnType<LogRights['revokeGrant']> { return this.#parts.rights.revokeGrant(...args) }
  roles(): readonly RoleDefinition[] { return this.#parts.rights.roles() }
  defineRole(...args: Parameters<LogRights['defineRole']>): ReturnType<LogRights['defineRole']> { return this.#parts.rights.defineRole(...args) }
  groupMembers(): readonly GroupMemberRegister[] { return this.#parts.rights.groupMembers() }
  addGroupMember(group: string, member: string, options?: { readonly untilMs?: number }): Promise<void> { return this.#parts.rights.addGroupMember(group, member, options) }
  removeGroupMember(group: string, member: string): Promise<void> { return this.#parts.rights.removeGroupMember(group, member) }
  get openRole(): string | null { return this.#parts.rights.openRole }
  setOpenRole(role: string | null): Promise<void> { return this.#parts.rights.setOpenRole(role) }
  audiences(): ReadonlyMap<string, AudienceQuestion> { return this.#parts.rights.audiences() }
  declareAudience(name: string, question: AudienceQuestion | null): Promise<void> { return this.#parts.rights.declareAudience(name, question) }
  banned(): ReadonlySet<string> { return this.#parts.rights.banned() }
  ban(...args: Parameters<LogRights['ban']>): ReturnType<LogRights['ban']> { return this.#parts.rights.ban(...args) }
  get defaultRole(): string | null { return this.#parts.rights.defaultRole }
  setDefaultRole(role: string | null): Promise<void> { return this.#parts.rights.setDefaultRole(role) }
  declineJoin(principalHex: string): Promise<void> { return this.#parts.rights.declineJoin(principalHex) }
  admitMember(...args: Parameters<LogRights['admitMember']>): ReturnType<LogRights['admitMember']> { return this.#parts.rights.admitMember(...args) }
  admitLimited(...args: Parameters<LogRights['admitLimited']>): ReturnType<LogRights['admitLimited']> { return this.#parts.rights.admitLimited(...args) }
  newSeat(person: string): Promise<void> { return this.#parts.rights.newSeat(person) }
  revokeInvite(inviteId: string): Promise<void> { return this.#parts.rights.revokeInvite(inviteId) }
  invites(): readonly (InviteRegister & { readonly inviteId: string })[] { return this.#parts.rights.invites() }

  // log-application-removals.ts
  jobs(...args: Parameters<LogRemovals['jobs']>): ReturnType<LogRemovals['jobs']> { return this.#parts.removals.jobs(...args) }
  setResponsible(job: string, person: string | null): Promise<void> { return this.#parts.removals.setResponsible(job, person) }
  acceptJob(job: string, offer: { readonly keyHex: string; readonly signatureHex: string }): Promise<void> { return this.#parts.removals.acceptJob(job, offer) }
  wasRemoved(): OwnRemoval | null { return this.#parts.removals.wasRemoved() }
  removalStands(principalHex: string): Promise<RemovalStands> { return this.#parts.removals.removalStands(principalHex) }
  revokeKeyring(principalHex: string): Promise<void> { return this.#parts.removals.revokeKeyring(principalHex) }
  ownChanges(): readonly OwnChange[] { return this.#parts.removals.ownChanges() }
  dismissChange(id: string): Promise<void> { return this.#parts.removals.dismissChange(id) }

  // log-application-page-settings.ts
  get approvesNewcomers(): 'unnamed' | 'every' | null { return this.#parts.settings.approvesNewcomers }
  approveNewcomers(which: 'unnamed' | 'every' | null, options?: DecidedOptions): Promise<LogProposalResult | null> { return this.#parts.settings.approveNewcomers(which, options) }
  historyRetention(at?: Place): Required<HistoryRetention> { return this.#parts.settings.historyRetention(at) }
  setHistoryRetention(...args: Parameters<LogPageSettings['setHistoryRetention']>): ReturnType<LogPageSettings['setHistoryRetention']> { return this.#parts.settings.setHistoryRetention(...args) }
  guestLimits(...args: Parameters<LogPageSettings['guestLimits']>): ReturnType<LogPageSettings['guestLimits']> { return this.#parts.settings.guestLimits(...args) }
  setGuestLimits(...args: Parameters<LogPageSettings['setGuestLimits']>): ReturnType<LogPageSettings['setGuestLimits']> { return this.#parts.settings.setGuestLimits(...args) }
  guestAllowance(name?: string): { readonly left: number; readonly again: number } | null { return this.#parts.settings.guestAllowance(name) }
  askFirst(on: Place | readonly Place[], ask: AskedFirst | null, options?: DecidedOptions): Promise<LogProposalResult | null> { return this.#parts.settings.askFirst(on, ask, options) }
  sources(): readonly LogSource[] { return this.#parts.settings.sources() }
  setSource(...args: Parameters<LogPageSettings['setSource']>): ReturnType<LogPageSettings['setSource']> { return this.#parts.settings.setSource(...args) }
  get issuers(): readonly string[] { return this.#parts.settings.issuers }
  setIssuers(...args: Parameters<LogPageSettings['setIssuers']>): ReturnType<LogPageSettings['setIssuers']> { return this.#parts.settings.setIssuers(...args) }
  publishRelease(...args: Parameters<LogPageSettings['publishRelease']>): ReturnType<LogPageSettings['publishRelease']> { return this.#parts.settings.publishRelease(...args) }
  unpublishRelease(branch: string, options?: { readonly approved?: Approver }): Promise<void> { return this.#parts.settings.unpublishRelease(branch, options) }
  setRoute(key: string, branch: string | null, options?: { readonly approved?: Approver }): Promise<void> { return this.#parts.settings.setRoute(key, branch, options) }
  setBranchPolicy(branch: string, policy: BranchPolicy | null): Promise<void> { return this.#parts.settings.setBranchPolicy(branch, policy) }
  branchPolicies(): Readonly<Record<string, BranchPolicy>> { return this.#parts.settings.branchPolicies() }
  releases(): Readonly<Record<string, ReleaseRegister>> { return this.#parts.settings.releases() }
  routes(): Readonly<Record<string, string>> { return this.#parts.settings.routes() }

  // log-application-rules.ts
  rule(rule: RuleParams, options?: DecidedOptions): Promise<LogRuled> { return this.#parts.rules.rule(rule, options) }
  endRule(id: RowId, options?: DecidedOptions): Promise<LogProposalResult | null> { return this.#parts.rules.endRule(id, options) }
  rules(at?: Place): readonly RuleRow[] { return this.#parts.rules.rules(at) }
  whoDecides(held: Held, at?: Place): Promise<WhoDecides> { return this.#parts.rules.whoDecides(held, at) }
  begin(...args: Parameters<LogRules['begin']>): ReturnType<LogRules['begin']> { return this.#parts.rules.begin(...args) }
  decided(...args: Parameters<LogRules['decided']>): ReturnType<LogRules['decided']> { return this.#parts.rules.decided(...args) }
  proposals(...args: Parameters<LogRules['proposals']>): ReturnType<LogRules['proposals']> { return this.#parts.rules.proposals(...args) }
  propose(assertions: readonly AuthorityAssertion[], options?: ProposeOptions): Promise<LogProposalResult> { return this.#parts.rules.propose(assertions, options) }
  voice(proposalId: string, says: Says | 'stop', options?: { readonly approved?: Approver }): Promise<LogProposalResult> { return this.#parts.rules.voice(proposalId, says, options) }
  stop(proposalId: string, options?: { readonly approved?: Approver }): Promise<LogProposalResult> { return this.#parts.rules.stop(proposalId, options) }
  voterOf(at?: Place, person?: string): string { return this.#parts.rules.voterOf(at, person) }
  carryOut(proposalId: string, shown?: ShownWithKeys): Promise<LogProposalResult> { return this.#parts.rules.carryOut(proposalId, shown) }
  withdrawProposal(proposalId: string): Promise<void> { return this.#parts.rules.withdrawProposal(proposalId) }

  // log-application-devices.ts
  joinRequests(...args: Parameters<LogDevices['joinRequests']>): ReturnType<LogDevices['joinRequests']> { return this.#parts.devices.joinRequests(...args) }
  approveJoin(principalHex: string, role?: string): Promise<void> { return this.#parts.devices.approveJoin(principalHex, role) }
  confirmDevice(...args: Parameters<LogDevices['confirmDevice']>): ReturnType<LogDevices['confirmDevice']> { return this.#parts.devices.confirmDevice(...args) }
  compareDevice(principalHex: string): Promise<string> { return this.#parts.devices.compareDevice(principalHex) }
  deviceDiffers(principalHex: string): Promise<void> { return this.#parts.devices.deviceDiffers(principalHex) }
  deviceNumbers(...args: Parameters<LogDevices['deviceNumbers']>): ReturnType<LogDevices['deviceNumbers']> { return this.#parts.devices.deviceNumbers(...args) }
  takenOver(): readonly TakenOver[] { return this.#parts.devices.takenOver() }
  takeBack(): Promise<void> { return this.#parts.devices.takeBack() }
  whoSigns(): WhoSigns { return this.#parts.devices.whoSigns() }
  signersWaiting(): readonly SignersWaiting[] { return this.#parts.devices.signersWaiting() }
  changeSigners(...args: Parameters<LogDevices['changeSigners']>): ReturnType<LogDevices['changeSigners']> { return this.#parts.devices.changeSigners(...args) }
  goOnWithout(options?: { readonly with?: readonly OwnersKey[] }): Promise<SignersAnswer | null> { return this.#parts.devices.goOnWithout(options) }
  answerSigners(...args: Parameters<LogDevices['answerSigners']>): ReturnType<LogDevices['answerSigners']> { return this.#parts.devices.answerSigners(...args) }
  letSign(device?: string, options?: { readonly proofs?: readonly OwnersKey[] }): Promise<SignersAnswer> { return this.#parts.devices.letSign(device, options) }
  removeDevice(principalHex: string, options?: RemovalOptions): Promise<Removed> { return this.#parts.devices.removeDevice(principalHex, options) }
  removePerson(person: string | SeatOfPerson, options?: RemovalOptions): Promise<Removed> { return this.#parts.devices.removePerson(person, options) }
  enrollKeyring(...args: Parameters<LogDevices['enrollKeyring']>): ReturnType<LogDevices['enrollKeyring']> { return this.#parts.devices.enrollKeyring(...args) }
  createInvite(...args: Parameters<LogDevices['createInvite']>): ReturnType<LogDevices['createInvite']> { return this.#parts.devices.createInvite(...args) }
  approvalObject(what: ApprovalObject): Promise<Uint8Array | null> { return this.#parts.devices.approvalObject(what) }

  // log-application-entering.ts
  writeAsGuest(...args: Parameters<LogEntering['writeAsGuest']>): ReturnType<LogEntering['writeAsGuest']> { return this.#parts.entering.writeAsGuest(...args) }
  get joining(): Promise<void> | undefined { return this.#parts.entering.joining }
  approveJoinWith(keyring: LogPrincipalIdentity): Promise<{ readonly applied: boolean }> { return this.#parts.entering.approveJoinWith(keyring) }
  approvalByProposal(principalHex?: string): ApprovalByProposal | null { return this.#parts.entering.approvalByProposal(principalHex) }
  unlockWith(keyring: LogPrincipalIdentity): Promise<number> { return this.#parts.entering.unlockWith(keyring) }
  join(how: LogJoin): Promise<void> { return this.#parts.entering.join(how) }

  // log-application-recovery.ts
  get guardians(): LogGuardians | null { return this.#parts.recovery.guardians }
  setGuardians(setup: LogGuardiansSetup | null): Promise<LogProposalResult | null> { return this.#parts.recovery.setGuardians(setup) }
  recoveryRequests(): readonly LogRecoveryRequest[] { return this.#parts.recovery.recoveryRequests() }
  requestRecovery(...args: Parameters<LogRecoveryDesk['requestRecovery']>): ReturnType<LogRecoveryDesk['requestRecovery']> { return this.#parts.recovery.requestRecovery(...args) }
  recoveryNumbers(): Promise<readonly RecoveryNumber[]> { return this.#parts.recovery.recoveryNumbers() }
  cancelRecovery(requestDeviceHex: string): Promise<void> { return this.#parts.recovery.cancelRecovery(requestDeviceHex) }
  completeRecovery(...args: Parameters<LogRecoveryDesk['completeRecovery']>): ReturnType<LogRecoveryDesk['completeRecovery']> { return this.#parts.recovery.completeRecovery(...args) }

  // log-application-withdrawals.ts
  withdraw(factIds: readonly string[], options?: { readonly topic?: string }): Promise<void> { return this.#parts.withdrawals.withdraw(factIds, options) }
  hide(factIds: readonly string[], options?: { readonly topic?: string }): Promise<void> { return this.#parts.withdrawals.hide(factIds, options) }
  withdrawBy(...args: Parameters<LogWithdrawals['withdrawBy']>): ReturnType<LogWithdrawals['withdrawBy']> { return this.#parts.withdrawals.withdrawBy(...args) }

  // log-application-family.ts
  familyFacts(...args: Parameters<LogFamilyFacts['familyFacts']>): ReturnType<LogFamilyFacts['familyFacts']> { return this.#parts.family.familyFacts(...args) }
  fetchFamilyFacts(...args: Parameters<LogFamilyFacts['fetchFamilyFacts']>): ReturnType<LogFamilyFacts['fetchFamilyFacts']> { return this.#parts.family.fetchFamilyFacts(...args) }
  importFamilyFacts(...args: Parameters<LogFamilyFacts['importFamilyFacts']>): ReturnType<LogFamilyFacts['importFamilyFacts']> { return this.#parts.family.importFamilyFacts(...args) }

  // log-application-status.ts
  get status(): LogApplicationStatus { return this.#parts.status.current }
  onStatus(listener: (status: LogApplicationStatus) => void): () => void { return this.#parts.status.onStatus(listener) }
}
