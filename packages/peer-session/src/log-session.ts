import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { preloadMLDSA65 } from '@chronolog/protocol/primitives'
import { preloadRights } from '@chronolog/authority/rights'
import { preloadStateTree } from '@chronolog/state-tree'
import type { SessionCostSnapshot } from './log-costs.js'
import { authoring, contentProbe, ordering } from './log-session-later.js'
import { sessionParts, type SessionParts } from './log-session-parts.js'
import type { LogSessionOptions } from './log-session-types.js'
import type { EndsNamed, Place } from '@chronolog/authority'
import type { PrincipalId, StepName } from '@chronolog/canonical'
import type { CommandOutcomeRecord, DomainFoldEngine, EntryRequest, EntryStatement, FoldInterruption, LogEntry, OutboxRow, VerifierJetRegistry, WriteResult } from '@chronolog/kernel'
import type { NegentropyItem } from '@chronolog/kernel/negentropy'
import type { BatchHeld } from '@chronolog/materializer/batch-program'
import type { DerivationAnswer, DerivationAttestation, ProgramBuilds, SettledAnswer, WasmContinuationCompileOptions } from '@chronolog/materializer/derivation-table'
import type { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import type { JsonValue } from '@chronolog/protocol'
import type { Path, Use } from '@chronolog/state-tree'
import type { RootAnswer } from '@chronolog/state-tree/signers'
import type { HostWatch } from './at-host.js'
import type { LogStanding } from './authority-standing.js'
import type { TakeChanges } from './batch-config.js'
import type { ClaimAsk, ClaimPeers } from './claims-needed.js'
import type { GivenUp } from './contact-clock.js'
import type { BlobReference } from './content-bytes.js'
import type { ContentFetchLimits } from './content-limits.js'
import type { AuthorityAssertion, AuthorityRegisters, BindRegister, JoinAttestation, SignedInGuest, WithdrawnRequest, WithdrawnSealings } from './datalog-authority.js'
import type { ExportCacheStats } from './domain-exports.js'
import type { StateRef } from './domain-tree.js'
import type { RemovalStands } from './early-word.js'
import type { TakeOptions, WholeEntry } from './entry-log.js'
import type { DomainDecisionRecord } from './finality-runtime.js'
import type { IdleHandle } from './idle-prefetch.js'
import type { SetReducerInput } from './introduced-topics.js'
import type { Law, LawClaim, LawPolicy, ShownRecord } from './laws.js'
import type { LiveKept } from './live-topic-run.js'
import type { Approver } from './log-approver.js'
import type { LogAuthorityView } from './log-authority-view.js'
import type { SessionBranchEngine } from './log-branch.js'
import type { ContentProgress } from './log-content-progress.js'
import type { DemandTarget, LogDemand } from './log-demand.js'
import type { DomainWithDrafts, DraftSays } from './log-drafts.js'
import type { LogEntrance, LogJoin } from './log-entrance.js'
import type { KeyOf, LogKeys, WholeKey } from './log-keys.js'
import type { LogPreview, PreviewAttachment } from './log-previews.js'
import type { LogProgram } from './log-programs.js'
import type { ResultNode } from './log-result-nodes.js'
import type { ContentAnswer, LogReader, LogServiceApi } from './log-service-runtime.js'
import type { SessionAsksCalls } from './log-session-asks.js'
import type { authorCommand as AuthorCommandFn, AuthoredWrite } from './log-session-authoring.js'
import type { SessionAuthorityCalls } from './log-session-authority-state.js'
import type { KeepBundle, SessionBasesCalls } from './log-session-bases.js'
import type { SessionBatchReadsCalls } from './log-session-batch-reads.js'
import type { BindTopicParams, SessionBindsCalls, SetReducerParams } from './log-session-binds.js'
import type { SessionOpenBranchOptions } from './log-session-branches.js'
import type { SessionChangesCalls, SubmitAuthorityOptions } from './log-session-changes.js'
import type { SessionCheckingCalls } from './log-session-checking.js'
import type { LogCheckpointBundle } from './log-session-checkpoint-format.js'
import type { SessionClaimsCalls } from './log-session-claims.js'
import type { SessionCommandsCalls } from './log-session-commands.js'
import type { CommitteeLink, SessionCommitteesCalls } from './log-session-committees.js'
import type { SessionContentCalls } from './log-session-content.js'
import type { SessionCopiesCalls } from './log-session-copies.js'
import type { SessionDecisionsCalls } from './log-session-decisions.js'
import type { SessionDomainsCalls } from './log-session-domains.js'
import type { FamilyEntry, FamilyImportResult } from './log-session-family.js'
import type { SessionFinalReadsCalls } from './log-session-final-reads.js'
import type { SessionFoldSavingCalls } from './log-session-fold-saving.js'
import type { SessionFoldWorkCalls } from './log-session-fold-work.js'
import type { SessionGivenUpCalls } from './log-session-given-up.js'
import type { SessionGuestsCalls } from './log-session-guests.js'
import type { LogHistoryExport, LogHistoryRequest } from './log-session-history.js'
import type { SessionHostCalls } from './log-session-host.js'
import type { GroupLockbox, LogPrincipalIdentity, OrderingKey } from './log-session-identity.js'
import type { SessionIdleCalls } from './log-session-idle.js'
import type { SessionJudgingCalls } from './log-session-judging.js'
import type { SessionKeyringCalls } from './log-session-keyring.js'
import type { SessionBatchLanesCalls } from './log-session-lanes.js'
import type { SessionLawsCalls } from './log-session-laws.js'
import type { SessionLifeCalls } from './log-session-life.js'
import type { SequenceHost } from './log-session-ordering.js'
import type { SessionOutboxCalls } from './log-session-outbox.js'
import type { SessionOwnBasesCalls } from './log-session-own-bases.js'
import type { SessionOwnWritesCalls } from './log-session-own-writes.js'
import type { SessionPastCalls } from './log-session-past.js'
import type { BodyPeer, PeerEarlier, SessionPeerAccessCalls } from './log-session-peer-access.js'
import type { SessionPresence } from './log-session-presence.js'
import type { SessionProgramsCalls } from './log-session-programs.js'
import type { SessionPublishingCalls } from './log-session-publishing.js'
import type { SessionReadsCalls } from './log-session-reads.js'
import type { SessionRefoldingCalls } from './log-session-refolding.js'
import type { SessionRewritingCalls } from './log-session-rewriting.js'
import type { SessionRootsCalls } from './log-session-roots.js'
import type { SessionSeatsCalls } from './log-session-seats.js'
import type { SessionStandingCalls } from './log-session-standing.js'
import type { SessionStatusCalls } from './log-session-status.js'
import type { FactAttestation, SessionStepsCalls } from './log-session-steps.js'
import type { LogCheckpointBase } from './log-session-store.js'
import type { SessionSyncingCalls } from './log-session-syncing.js'
import type { SessionTablesCalls } from './log-session-tables.js'
import type { SessionTags, TagRelay } from './log-session-tags.js'
import type { SessionTimesCalls } from './log-session-times.js'
import type { AppStateCut, AuthorityFactResult, BatchBindRefused, BatchBoundBelow, BatchFinalState, BatchPayloadBound, BindTopicResult, BootCheckpoint, BootRequest, BootResponse, CandidateOptions, CandidateSimulationOptions, CheckpointParts, CommandSimulation, DerivationEvidence, DomainCandidate, DomainFinality, DomainPrivacy, DomainReadEvidence, DomainRecord, FactStatus, FinalCut, FoldedCommand, ForkBase, GivenEntry, InvalidLogEntry, LateChange, LogChangeSource, LogCheckpoint, LogMomentSnapshot, LogMomentTarget, LogSessionSnapshot, OwnChange, PeerFactEvent, PeerIngestResult, RebindTopicResult, RelayedSignal, SessionForkOptions, SessionForkResult, SessionSyncResult, SettledCommand, ShownWithKeys, StateSnapshot, TransferredCasNode } from './log-session-types.js'
import type { SessionVotingCalls } from './log-session-voting.js'
import type { EntryOffer } from './log-session-wire-limits.js'
import type { SessionWritingCalls } from './log-session-writing.js'
import type { TopicAffinityController } from './log-topic-affinity.js'
import type { OwnVote } from './own-votes.js'
import type { BranchBase } from './past-reads.js'
import type { PictureQuestion } from './picture.js'
import type { PublicName } from './public-name.js'
import type { SeatSecrets } from './seat-secrets.js'
import type { SaidWithRows } from './seats-between-logs.js'
import type { ChainEnd } from './sequence-runtime.js'
import type { SequenceCertificate } from './settled-sequence.js'
import type { ShowRow, ShowRowsOptions, SignedState } from './show-rows.js'
import type { NamedRight } from './shown-rights.js'
import type { ShownStep, WrongRoot } from './signed-root.js'

export {
  type AuthorityChange,
  type DomainRecord,
  type LogSettings,
  type TopicOptions,
  type TopicSettings,
  type DomainPrivacy,
  type OrderingLane,
  type VerifierBinding,
  type ForkOriginMetadata,
  type LogChangeSource,
  type DomainLogGenesis,
  type CreateDomainLogOptions,
  type StoredLogEntry,
  type PeerFactEvent,
  type PeerIngestResult,
  type LogMoment,
  type LogMomentCost,
  type LogMomentPending,
  type LogMomentTarget,
  type LogMomentSnapshot,
  type BootRequest,
  type BootCheckpoint,
  type BootResponse,
  type SubmitEntryResult,
  type CopyStep,
  type CopyPage,
  type TransferredCasNode,
  type RelayedSignal,
  type LogServiceInfo,
  type OpenLogParams,
  type AuthorityFactResult,
  type RuleAsks,
  type StartingEpochKey,
  type RebindTopicResult,
  type BatchBindRefused,
  type BatchFinalState,
  type BatchBoundBelow,
  type BatchPayloadBound,
  type BindTopicResult,
  type LogSessionSnapshot,
  type StateSnapshot,
  type FoldedCut,
  type DomainReadEvidence,
  type CandidateState,
  type CandidateOptions,
  type CandidateProgram,
  type DomainCandidate,
  type FoldedCommand,
  type DerivationEvidence,
  type LogSessionOptions,
  type IdlePrefetchOptions,
  type VerificationPolicy,
  type VerifySetting,
  type SessionSyncResult,
  type SessionForkOptions,
  type SessionForkResult,
  type ForkBase,
  type SettledCommand,
  type FinalCut,
  type InvalidLogEntry,
  type ImportedCommand,
} from './log-session-types.js'
export {
  type LogPrincipalIdentity,
  type OrderingKey,
  createLogIdentity,
  deriveLogPrincipal,
  generateEpochKey,
  type GroupLockbox,
  sealGroupLockbox,
  openGroupLockbox,
  createPseudonym,
  pseudonymHash,
} from './log-session-identity.js'
export type { FamilyImportResult } from './log-session-family.js'
export {
  familyRootOf,
  familyAdmission,
  type GroupEpochSpec,
  groupEpoch,
  domainRecordOf,
  finalityOf,
  metadataHiddenAt,
  type PrivacySource,
} from './log-session-genesis.js'
export { genesisBytes, genesisLogId, isGenesisOf, readGenesis } from './genesis-parts.js'
export {
  DEFAULT_DOMAIN_PRIVACY,
  DEFAULT_FACT_FUEL,
  MAX_FACT_FUEL,
  GENESIS_POSITION,
  anchorBinding,
  domainLabel,
  domainsOf,
} from './domain-records.js'
export {
  MAX_LOCKBOX_PRESENCE,
  COPY_PAGE_ENTRIES,
  DEFAULT_INGRESS_WINDOW_MS,
  REQUEST_FRESHNESS_MS,
  PULL_PAGE_ENTRIES,
  BOOT_DELTA_ENTRIES,
  SUBMIT_BATCH_ENTRIES,
  LOG_BATCH_BYTES,
  LOG_SERVICE_CONTENT_BATCH_BYTES,
  LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES,
  LOG_CHANGED_SIGNAL,
  ENTRY_OFFER_SIGNAL,
  type EntryOffer,
  NOTICE_MAX_ENTRIES,
  NOTICE_TAG_HEX,
  lockboxTag,
  noticeTag,
  noticeForGuest,
  type LogChangeNotice,
  LOG_SERVICE_METHODS,
  type LogServiceMethod,
} from './log-session-wire-limits.js'
export {
  LOG_CHECKPOINT_FORMAT,
  type LogCheckpointBundle,
  type CheckpointHints,
  type LogCheckpointBase,
  encodeCheckpointBundle,
  checkpointPartsOf,
  decodeCheckpointBundle,
} from './log-session-checkpoint-format.js'
export { type LogSigners, type NamedRoot, rootNamed, type ShownEntry, type ShownStep, showRoot, type WrongRoot } from './signed-root.js'
export type {
  LogServiceApi,
  LogServiceOptions,
  LogAuthorityCache,
  CopySize,
} from './log-service-runtime.js'
export {
  createLog,
  buildLogGenesis,
  admitPrincipal,
  rotateGroupEpoch,
  removeDeviceAndRotateGroup,
  addGroupPseudonyms,
  } from './log-session-authority-commands.js'
export {
  LOG_HISTORY_MAX_ENTRIES,
  LOG_HISTORY_FORMAT,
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
export type { BindTopicParams, SetReducerParams } from './log-session-binds.js'
export { withApproval, type SubmitAuthorityOptions } from './log-session-changes.js'
export type { FoldBasis, FoldRowsOptions, LiveRun } from './log-session-live-folds.js'
export type { PeerEarlier } from './log-session-peer-access.js'
export type { FactAttestation } from './log-session-steps.js'

/**
 * One log on this device. What it does is in its parts (`log-session-*.ts`, put together in `log-session-parts.ts`), each with
 * its own state; here are the calls that lead to them, documented where they are made.
 */
export class LogSession implements SessionHostCalls, SessionStandingCalls, SessionGuestsCalls, SessionClaimsCalls, SessionTablesCalls, SessionStepsCalls, SessionIdleCalls, SessionContentCalls, SessionPublishingCalls, SessionProgramsCalls, SessionReadsCalls, SessionBatchReadsCalls, SessionFinalReadsCalls, SessionCommandsCalls, SessionLawsCalls, SessionBindsCalls, SessionKeyringCalls, SessionChangesCalls, SessionCopiesCalls, SessionOutboxCalls, SessionAuthorityCalls, SessionSeatsCalls, SessionBasesCalls, SessionRootsCalls, SessionCheckingCalls, SessionJudgingCalls, SessionBatchLanesCalls, SessionCommitteesCalls, SessionGivenUpCalls, SessionDecisionsCalls, SessionStatusCalls, SessionVotingCalls, SessionAsksCalls, SessionOwnWritesCalls, SessionRewritingCalls, SessionTimesCalls, SessionFoldWorkCalls, SessionFoldSavingCalls, SessionOwnBasesCalls, SessionRefoldingCalls, SessionPastCalls, SessionPeerAccessCalls, SessionSyncingCalls, SessionWritingCalls, SessionDomainsCalls, SessionLifeCalls {
  readonly #parts: SessionParts

  constructor(options: LogSessionOptions) {
    this.#parts = sessionParts(options)
  }

  /** A session that first restores what its store holds (entries, outbox, authority, keys). */
  static async open(options: LogSessionOptions): Promise<LogSession> {
    // Both compile asynchronously here, never on the first check
    await Promise.all([preloadMLDSA65(), preloadStateTree(), preloadRights(), ...options.orderingKey === undefined ? [] : [ordering()]])
    const session = new LogSession(options), { orderingKey, lanes, life, keys, standing, judging, members } = session.#parts
    if (orderingKey !== null) await lanes.ordering()
    if (lanes.ordersCode !== null) await lanes.readyOrders()
    await life.restore()
    keys.keepOwn()
    // A page that loses its connection right after can still write. Nothing waits for this
    Promise.all([authoring(), contentProbe()]).catch(() => undefined)
    const { begins } = standing
    if (begins !== null) await judging.takeEntries(AUTHORITY_DOMAIN, begins, 'peer', { keys: begins.flatMap(({ keys: given }) => given) })
    // What was final before is so from the start
    await members.loaded()
    return session
  }

  /** What this session paid since it opened: content fetched, guest runs, steps by basis, folds. */
  costs(): SessionCostSnapshot { return this.#parts.meter.snapshot() }

  get logId(): string { return this.#parts.logId }
  get identity(): LogPrincipalIdentity { return this.#parts.identity }
  get orderingKey(): OrderingKey | null { return this.#parts.orderingKey }
  get host(): LogServiceApi | null { return this.#parts.host.host }
  get hosts(): readonly string[] { return this.#parts.host.hosts }
  useHost(host: LogServiceApi): void { this.#parts.host.useHost(host) }
  leaveHost(): void { this.#parts.host.leaveHost() }
  watchHost(watch: HostWatch): void { this.#parts.host.watchHost(watch) }
  get foregroundBusy(): boolean { return this.#parts.idle.foregroundBusy }
  get demand(): LogDemand { return this.#parts.claims.demand }
  holdFact(factId: string): Promise<void> { return this.#parts.earlier.holdFact(factId) }
  privacyAt(domain: string, position: number): DomainPrivacy | undefined { return this.#parts.domains.privacyAt(domain, position) }
  get seatSecrets(): SeatSecrets { return this.#parts.seatSecrets }
  get keys(): LogKeys { return this.#parts.keys }
  fetchForTopic(topic: string, nodes: readonly string[]): Promise<void> { return this.#parts.claims.fetchForTopic(topic, nodes) }
  programBuilds(topic: string): Promise<ProgramBuilds> { return this.#parts.claims.programBuilds(topic) }
  buildContinuation(topic: string, source: Uint8Array, compile: WasmContinuationCompileOptions) { return this.#parts.claims.buildContinuation(topic, source, compile) }
  derivationAnswers(): readonly SettledAnswer[] { return this.#parts.tables.derivationAnswers() }
  pendingDerivations(name?: string): readonly string[] { return this.#parts.steps.pendingDerivations(name) }
  resolvePending(name: string, drvHashes?: readonly string[]): Promise<number> { return this.#parts.steps.resolvePending(name, drvHashes) }
  get claimPeers(): ClaimPeers | null { return this.#parts.claims.claimPeers }
  set claimPeers(value) { this.#parts.claims.claimPeers = value }
  claimsAsked(by: PrincipalId, ask: ClaimAsk): void { this.#parts.claims.claimsAsked(by, ask) }
  claimPeersChanged(): void { this.#parts.claims.claimPeersChanged() }
  tailFuel(domain: string, entries: number): number { return this.#parts.claims.tailFuel(domain, entries) }
  onContentProgress(listener: (progress: ContentProgress) => void): () => void { return this.#parts.content.onContentProgress(listener) }
  attestation(target?: { readonly domain?: string; readonly topic?: string }): DerivationAttestation { return this.#parts.steps.attestation(target) }
  factAttestation(factId: string): FactAttestation | null { return this.#parts.steps.factAttestation(factId) }
  verify(target?: DemandTarget): Promise<{ readonly verified: number; readonly overturned: number; readonly fuel: number }> { return this.#parts.steps.verify(target) }
  previews(filter?: { readonly domain?: string; readonly topic?: string; readonly authorHex?: string }): readonly LogPreview[] { return this.#parts.reads.previews(filter) }
  readPreview(preview: PreviewAttachment): Promise<Uint8Array | null> { return this.#parts.reads.readPreview(preview) }
  derivationOutputs(): readonly { readonly drvHash: string; readonly outputRoot: string; readonly readsRoot: string; readonly basis: DerivationAnswer['basis'] }[] { return this.#parts.steps.derivationOutputs() }
  get derivationEvidence(): readonly DerivationEvidence[] { return this.#parts.tables.derivationEvidence }
  get online(): boolean { return this.#parts.host.online }
  get interests(): TopicAffinityController { return this.#parts.interests }
  setPrivateContentBridge(bridge: {
    readonly get: (ref: JsonValue) => Promise<Uint8Array | null>
  } | null): void { this.#parts.tables.setPrivateContentBridge(bridge) }
  onDomain(listener: (domain: string) => void): () => void { return this.#parts.domains.onDomain(listener) }
  onChange(listener: (domains: readonly string[], source: LogChangeSource) => void): () => void { return this.#parts.life.onChange(listener) }
  topicNames(): string[] { return this.#parts.reads.topicNames() }
  mirrorsTopic(name: string): boolean { return this.#parts.programs.mirrorsTopic(name) }
  domainOf(name: string): string { return this.#parts.domains.domainOf(name) }
  readDomainOf(name: string): string | undefined { return this.#parts.reads.readDomainOf(name) }
  domainOfAll(topics: readonly string[]): string { return this.#parts.domains.domainOfAll(topics) }
  get readRules(): boolean { return this.#parts.domains.readRules }
  hasTopic(name: string): boolean { return this.#parts.reads.hasTopic(name) }
  get domains(): readonly DomainRecord[] { return this.#parts.domains.domains }
  get pendingCount(): number { return this.#parts.outbox.pendingCount }
  get writesAwaitingKeys(): readonly { readonly group: string; readonly epoch: string }[] { return this.#parts.outbox.writesAwaitingKeys }
  finalCommands(name: string, options?: {
      readonly after?: { readonly authorTimeMs: number; readonly factId: string }
      readonly before?: { readonly authorTimeMs: number; readonly factId: string }
      readonly limit?: number
      readonly last?: boolean
    }): readonly SettledCommand[] { return this.#parts.commands.finalCommands(name, options) }
  familyFacts(name: string, options?: { readonly after?: { readonly authorTimeMs: number; readonly factId: string }; readonly limit?: number }): readonly FamilyEntry[] { return this.#parts.commands.familyFacts(name, options) }
  fetchFamilyFacts(name: string, options?: { readonly after?: { readonly authorTimeMs: number; readonly factId: string }; readonly limit?: number }): Promise<readonly FamilyEntry[]> { return this.#parts.commands.fetchFamilyFacts(name, options) }
  importFamilyFacts(name: string, entries: readonly GivenEntry[], options?: {
      /**
       * Admit, as this role, each author that does not write here as a member (a copy following its
       * parent's writers; needs `admit`), authored now and so before the imports that follow it.
       */
      readonly admitAuthors?: string
    }): Promise<readonly FamilyImportResult[]> { return this.#parts.commands.importFamilyFacts(name, entries, options) }
  provisionalCommands(name: string, options?: { readonly after?: { readonly authorTimeMs: number; readonly factId: string } }): readonly SettledCommand[] { return this.#parts.commands.provisionalCommands(name, options) }
  finalCommand(name: string, factId: string): SettledCommand | undefined { return this.#parts.commands.finalCommand(name, factId) }
  foldedCommands(snapshot: LogSessionSnapshot, domain: string): readonly FoldedCommand[] { return this.#parts.commands.foldedCommands(snapshot, domain) }
  settledOutcome(name: string, factId: string, part: number): CommandOutcomeRecord | undefined { return this.#parts.commands.settledOutcome(name, factId, part) }
  queryFinal(topic: string, input: unknown): Promise<
    | { readonly kind: 'final'; readonly value: unknown; readonly binding: BindRegister; readonly cut: FinalCut }
    | { readonly kind: 'pending'; readonly reason: 'not-folded' | 'prefix-incomplete' | 'topic-not-bound' | 'unverified-claims' }
  > { return this.#parts.final.queryFinal(topic, input) }
  flush(): Promise<void> { return this.#parts.life.flush() }
  get closed(): boolean { return this.#parts.life.closed }
  close(): Promise<void> { return this.#parts.life.close() }
  setOnline(online: boolean): void { this.#parts.host.setOnline(online) }
  get lastBootResponse(): BootResponse | null { return this.#parts.host.lastBootResponse }
  getEngine(name?: string): DomainFoldEngine { return this.#parts.reads.getEngine(name) }
  settledEngine(name?: string): DomainFoldEngine | undefined { return this.#parts.reads.settledEngine(name) }
  get authority(): LogAuthorityView | null { return this.#parts.authority.authority }
  onAuthorityHistory(listener: () => void): () => void { return this.#parts.authority.onAuthorityHistory(listener) }
  ownWritesSettled(): Promise<void> { return this.#parts.authority.ownWritesSettled() }
  signedAhead(response: BootResponse): readonly string[] { return this.#parts.commands.signedAhead(response) }
  prunedBehind(): readonly string[] { return this.#parts.commands.prunedBehind() }
  lacksContent(domain: string): boolean { return this.#parts.bases.lacksContent(domain) }
  hiddenPast(domain: string, height: number, throughMs: number): boolean { return this.#parts.judging.hiddenPast(domain, height, throughMs) }
  entriesToForget(): readonly { readonly domain: string; readonly ids: readonly string[]; readonly height?: number }[] { return this.#parts.judging.entriesToForget() }
  settlesBatches(domain: string): boolean { return this.#parts.judging.settlesBatches(domain) }
  heldAs(factId: string): { readonly domain: string; readonly ids: readonly string[] } | undefined { return this.#parts.judging.heldAs(factId) }
  withdrawnSealings(domain: string, ids: readonly string[]): readonly WithdrawnSealings[] { return this.#parts.judging.withdrawnSealings(domain, ids) }
  withdrawnRequests(domain: string, ids: readonly string[]): Promise<readonly WithdrawnRequest[]> { return this.#parts.judging.withdrawnRequests(domain, ids) }
  settledHeight(domain: string, ids: readonly string[]): number | undefined { return this.#parts.commands.settledHeight(domain, ids) }
  heldEntries(domain: string): readonly WholeEntry[] | null { return this.#parts.commands.heldEntries(domain) }
  checkpointStale(domain: string): boolean { return this.#parts.bases.checkpointStale(domain) }
  arrived(domains: Iterable<string>, signal?: AbortSignal): Promise<void> { return this.#parts.bases.arrived(domains, signal) }
  bindingsAwaitCheckpoint(domain: string): boolean { return this.#parts.programs.bindingsAwaitCheckpoint(domain) }
  bindings(): readonly BindRegister[] { return this.#parts.programs.bindings() }
  programOf(topic: string): LogProgram | undefined { return this.#parts.programs.programOf(topic) }
  checkpointBaseOf(domain: string) { return this.#parts.bases.checkpointBaseOf(domain) }
  startsAfter(domain: string): number { return this.#parts.bases.startsAfter(domain) }
  votesBehindCut(domain: string, afterMs: number, cut: number, limit: number): number { return this.#parts.bases.votesBehindCut(domain, afterMs, cut, limit) }
  firstFactAfter(domain: string, afterMs: number): number | null { return this.#parts.commands.firstFactAfter(domain, afterMs) }
  exportCheckpoint(name: string, options?: { readonly throughMs?: number; readonly firstQueries?: readonly PictureQuestion[] }): Promise<LogCheckpointBundle | null> { return this.#parts.bases.exportCheckpoint(name, options) }
  showRows(checkpoint: Pick<BootCheckpoint, 'domain' | 'votes'>, hints: SignedState, rows: readonly ShowRow[], options?: ShowRowsOptions): Promise<ShownWithKeys> { return this.#parts.seats.showRows(checkpoint, hints, rows, options) }
  signEarly(proof?: LogPrincipalIdentity, gone?: readonly PrincipalId[]): Promise<boolean> { return this.#parts.seats.signEarly(proof, gone) }
  askForRemoval(approver: Approver, gone: readonly PrincipalId[], says: readonly AuthorityAssertion[], by: PrincipalId | null): Promise<{ readonly vote: () => Promise<void>; readonly fact: () => Promise<AuthorityFactResult | null> }> { return this.#parts.seats.askForRemoval(approver, gone, says, by) }
  removalStands(gone: readonly PrincipalId[]): Promise<RemovalStands> { return this.#parts.seats.removalStands(gone) }
  get rightsMark(): string { return this.#parts.seats.rightsMark }
  signRights(waitMs?: number): Promise<number | null> { return this.#parts.seats.signRights(waitMs) }
  seatFor(source: string, audiences: readonly string[], whole?: boolean): Promise<SaidWithRows | null> { return this.#parts.seats.seatFor(source, audiences, whole) }
  get owesSeat(): boolean { return this.#parts.seats.owesSeat }
  tellFollowed(): Promise<void> { return this.#parts.seats.tellFollowed() }
  newsFor(here: AuthorityRegisters, device?: PrincipalId): Promise<readonly SaidWithRows[]> { return this.#parts.seats.newsFor(here, device) }
  hearFrom(there: Pick<LogSession, 'newsFor' | 'tellFollowed' | 'logId'>): Promise<number> { return this.#parts.seats.hearFrom(there) }
  signedRoot(checkpoint: BootCheckpoint, steps?: readonly ShownStep[]): Promise<RootAnswer> { return this.#parts.bases.signedRoot(checkpoint, steps) }
  installCheckpoints(candidates: readonly { readonly checkpoint: BootCheckpoint; readonly bundle: Uint8Array }[], options?: {
      /**
       * Domains to start again from the checkpoint though they hold history: ones the service's kept history moved past
       * (`prunedBehind`), whose history here goes, and ones that lack much under it (`signedAhead`), whose history stays in the store.
       */
      readonly rebase?: ReadonlySet<string>
      /** The answer that offered them: what came after them is shown together with them. */
      readonly response?: BootResponse
    }): Promise<{ readonly installed: readonly string[]; readonly refused: readonly { readonly domain: string; readonly reason: string }[] }> { return this.#parts.bases.installCheckpoints(candidates, options) }
  addPastCheckpoints(candidates: readonly { readonly checkpoint: BootCheckpoint; readonly bundle: Uint8Array }[]): Promise<{ readonly kept: readonly string[]; readonly refused: readonly { readonly domain: string; readonly reason: string }[] }> { return this.#parts.bases.addPastCheckpoints(candidates) }
  pastCheckpointsOf(domain: string): readonly LogCheckpointBase[] { return this.#parts.bases.pastCheckpointsOf(domain) }
  computeStateRoot(): string { return this.#parts.roots.computeStateRoot() }
  captureSnapshot(): LogSessionSnapshot { return this.#parts.reads.captureSnapshot() }
  queryAtSnapshot(snapshot: StateSnapshot, topic: string, input: unknown): Promise<unknown> { return this.#parts.reads.queryAtSnapshot(snapshot, topic, input) }
  needOf(topic: string, command: string): Promise<string | null> { return this.#parts.reads.needOf(topic, command) }
  needAtSnapshot(snapshot: StateSnapshot, topic: string, command: string): Promise<string | null> { return this.#parts.reads.needAtSnapshot(snapshot, topic, command) }
  boundOf(topic: string, payload: Uint8Array): Promise<BatchPayloadBound | null> { return this.#parts.batches.boundOf(topic, payload) }
  boundBelow(topic: string, ask: { readonly module: string; readonly config: Uint8Array; readonly input: Uint8Array }): Promise<BatchBoundBelow | null> { return this.#parts.batches.boundBelow(topic, ask) }
  batchTopics(template: string, at?: 'live' | 'final'): Promise<readonly string[]> { return this.#parts.batches.batchTopics(template, at) }
  changes(topic: string, name: string, from: LogSessionSnapshot | StateRef | null, to: LogSessionSnapshot | StateRef, take: TakeChanges, options?: { readonly below?: boolean }): Promise<void> { return this.#parts.batches.changes(topic, name, from, to, take, options) }
  finalState(name?: string): Promise<BatchFinalState> { return this.#parts.batches.finalState(name) }
  prove(name: string, path: Path, at: 'final' | StateRef, options?: { readonly neighbours?: boolean }): Promise<{ readonly root: Uint8Array; readonly cut?: FinalCut; readonly witness: Uint8Array; readonly path?: Path }> { return this.#parts.batches.prove(name, path, at, options) }
  proveBranch(prefix: string, path: Path | null, at: 'final' | StateRef, options?: { readonly neighbours?: boolean }): Promise<{ readonly domainRoot: Uint8Array; readonly branchRoot: Uint8Array | null; readonly cut?: FinalCut; readonly path: Path; readonly witness: Uint8Array }> { return this.#parts.batches.proveBranch(prefix, path, at, options) }
  held(topic: string, atMs?: number, at?: 'live' | 'final'): Promise<BatchHeld | null> { return this.#parts.batches.held(topic, atMs, at) }
  lawPolicy(at?: Place): LawPolicy | null { return this.#parts.laws.lawPolicy(at) }
  shownLaw(program: string, law: string): ShownRecord | null { return this.#parts.laws.shownLaw(program, law) }
  isLawShown(program: string, law: string): boolean { return this.#parts.laws.isLawShown(program, law) }
  shownLaws(filter?: { readonly program?: string; readonly law?: string; readonly standingOnly?: boolean }): readonly ShownRecord[] { return this.#parts.laws.shownLaws(filter) }
  lawCommits(filter?: { readonly program?: string; readonly law?: string }): readonly { readonly shownKey: string; readonly checker: string; readonly commit: string }[] { return this.#parts.laws.lawCommits(filter) }
  setLawPolicy(policy: LawPolicy | null, options?: SubmitAuthorityOptions & { readonly at?: Place }): Promise<AuthorityFactResult | BatchBindRefused> { return this.#parts.laws.setLawPolicy(policy, options) }
  commitLawCheck(params: { readonly program: string; readonly law: string; readonly proof: string; readonly marks: string }, options?: SubmitAuthorityOptions): Promise<AuthorityFactResult | BatchBindRefused> { return this.#parts.laws.commitLawCheck(params, options) }
  showLaw(params: | {
          readonly program: string
          readonly law: string
          readonly lawSpec: Law
          readonly by: 'proof'
          readonly from: string
          /** Where `program` is what a topic is bound to: what that is the hash of (`programToBind`). */
          readonly bound?: Uint8Array
          readonly partition?: 'public' | 'private'
        }
      | {
          readonly program: string
          readonly law: string
          readonly by: 'claims'
          readonly from: string
          readonly marks: string
          readonly output?: string
          readonly claims: readonly LawClaim[]
        }
      | {
          readonly program: string
          readonly law: string
          readonly by: 'lemma'
          readonly from: string
        }, options?: SubmitAuthorityOptions): Promise<ShownRecord> { return this.#parts.laws.showLaw(params, options) }
  convictLaw(params: {
      readonly program: string
      readonly law: string
      readonly proof: string
      readonly reason: string
      readonly refuters: readonly PrincipalId[]
      readonly signatures: readonly string[]
    }, options?: SubmitAuthorityOptions): Promise<ShownRecord> { return this.#parts.laws.convictLaw(params, options) }
  asBound<T extends Omit<BindTopicParams, 'domain' | 'topic'>>(domain: string, program: T): Promise<T> { return this.#parts.programs.asBound<T>(domain, program) }
  query(topic: string, input: unknown): Promise<unknown> { return this.#parts.reads.query(topic, input) }
  prefetch(target: readonly string[] | { readonly topic: string }, options?: { readonly priority?: 'idle' | 'explicit' | 'active' }): IdleHandle { return this.#parts.idle.prefetch(target, options) }
  prefetchWasiDescriptor(target: {
    readonly descriptorRef: string
    readonly checkpointRoot?: string | null
    readonly ramRoot?: string | null
    readonly driveRoot?: string | null
    readonly driveDirs?: readonly string[]
    readonly priority?: 'idle' | 'explicit' | 'active'
  }): IdleHandle { return this.#parts.idle.prefetchWasiDescriptor(target) }
  fetchContent(hashes: readonly string[], limits?: ContentFetchLimits, progress?: {
    /** Bytes of the nodes each answer brought (a prefetch's progress). */
    readonly onBytes?: (bytes: number) => void
    /** Stop between local reads and host requests when a prefetch is cancelled. */
    readonly signal?: AbortSignal
    /** `false`: fetch the named nodes alone, not what they link (pages of a working set). */
    readonly links?: false
    /** Control server-side closure expansion (`'adaptive'` probes headers and stops on warm CoW deltas). */
    readonly closure?: false | 'adaptive'
    /** The data bytes of the one root, when its reference declares them (`ContentProgress.total`). */
    readonly total?: number
    /** Somebody says that this content is public. Without that, in a log with private domains, only what the log itself says so of is asked for by name. */
    readonly isPublic?: boolean
    /** Cap a single closure fetch to this many encoded bytes and stop after one round. */
    readonly maxBytes?: number
  }): Promise<number> { return this.#parts.content.fetchContent(hashes, limits, progress) }
  imageNamed(hash: string): Promise<void> { return this.#parts.content.imageNamed(hash) }
  peerContentNode(hash: string): Promise<Uint8Array | null> { return this.#parts.content.peerContentNode(hash) }
  readContentRange(ref: string, offset: number, length: number, localOnly?: boolean, isPublic?: boolean): Promise<Uint8Array> { return this.#parts.content.readContentRange(ref, offset, length, localOnly, isPublic) }
  requestContent(hashes: readonly string[]): Promise<ContentAnswer> { return this.#parts.content.requestContent(hashes) }
  askable(hashes: readonly string[]): Promise<readonly PublicName[]> { return this.#parts.content.askable(hashes) }
  contentAbsent(hash: string): boolean { return this.#parts.content.contentAbsent(hash) }
  noteHostHolds(hashes: Iterable<string>): void { this.#parts.publishing.noteHostHolds(hashes) }
  publishContent(roots: readonly string[]): Promise<number> { return this.#parts.publishing.publishContent(roots) }
  publishState(name: string, top: string): Promise<number> { return this.#parts.publishing.publishState(name, top) }
  get hostLacks(): readonly string[] { return this.#parts.publishing.hostLacks }
  askNamed(): Promise<void> { return this.#parts.publishing.askNamed() }
  bindTopic(params: BindTopicParams): Promise<BindTopicResult> { return this.#parts.binds.bindTopic(params) }
  setReducer(params: SetReducerParams): Promise<AuthoredWrite> { return this.#parts.binds.setReducer(params) }
  reducerCommand(options: SetReducerParams): Promise<{ readonly topic: string; readonly command: string; readonly input: SetReducerInput; readonly content: readonly string[] }> { return this.#parts.binds.reducerCommand(options) }
  bindTopics(list: readonly BindTopicParams[]): Promise<BindTopicResult[]> { return this.#parts.binds.bindTopics(list) }
  rebindTopic(params: BindTopicParams): Promise<RebindTopicResult> { return this.#parts.binds.rebindTopic(params) }
  programToBind(options: Omit<BindTopicParams, 'topic'> & { readonly domain?: string }): { readonly program: string; readonly bound: Uint8Array } { return this.#parts.binds.programToBind(options) }
  refusedPrograms(name?: string): readonly { readonly binding: BindRegister; readonly runs: string; readonly reason: string }[] { return this.#parts.binds.refusedPrograms(name) }
  relaySignalFrame(frame: Uint8Array, to?: string | null, withKey?: boolean): Promise<{ readonly ring: string; readonly seq: number }> { return this.#parts.host.relaySignalFrame(frame, to, withKey) }
  get canWatchSignals(): boolean { return this.#parts.host.canWatchSignals }
  watchSignals(params: { readonly ring?: string | null; readonly after?: number }, onSignals: (batch: { readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }) => void, signal: AbortSignal): Promise<void> { return this.#parts.host.watchSignals(params, onSignals, signal) }
  fetchGroupKeys(): Promise<number> { return this.#parts.keyring.fetchGroupKeys() }
  adoptGroupKeys(from?: LogPrincipalIdentity): Promise<number> { return this.#parts.keyring.adoptGroupKeys(from) }
  submitAuthorityAs(author: LogPrincipalIdentity | Approver, assertions: readonly AuthorityAssertion[]): Promise<AuthorityFactResult> { return this.#parts.changes.submitAuthorityAs(author, assertions) }
  showRight(use: Use, placeMs?: number): { readonly root: Uint8Array; readonly right: NamedRight } | null { return this.#parts.seats.showRight(use, placeMs) }
  storeLockboxes(lockboxes: readonly GroupLockbox[]): Promise<void> { return this.#parts.keyring.storeLockboxes(lockboxes) }
  get canRestoreHost(): boolean { return this.#parts.copies.canRestoreHost }
  get holdsHistory(): boolean { return this.#parts.copies.holdsHistory }
  exportHistory(request: LogHistoryRequest): Promise<LogHistoryExport> { return this.#parts.copies.exportHistory(request) }
  restoreHost(): Promise<{ readonly restored: boolean; readonly entries: number; readonly lockboxes: number }> { return this.#parts.copies.restoreHost() }
  get hostRestored(): string | null { return this.#parts.copies.hostRestored }
  get owesRestored(): boolean { return this.#parts.copies.owesRestored }
  get onlyHere(): number { return this.#parts.copies.onlyHere }
  get onlyHereMoved(): boolean { return this.#parts.copies.onlyHereMoved }
  addToRestored(): Promise<void> { return this.#parts.copies.addToRestored() }
  submitAuthority(assertions: readonly AuthorityAssertion[], options?: SubmitAuthorityOptions): Promise<AuthorityFactResult | BatchBindRefused> { return this.#parts.changes.submitAuthority(assertions, options) }
  get renewChanges(): (() => Promise<void>) | null { return this.#parts.changes.renewChanges }
  set renewChanges(value) { this.#parts.changes.renewChanges = value }
  publishTogether(options?: { readonly content?: readonly string[] }): Promise<number> { return this.#parts.outbox.publishTogether(options) }
  ownChanges(): readonly OwnChange[] { return this.#parts.changes.ownChanges() }
  lateChanges(): readonly LateChange[] { return this.#parts.changes.lateChanges() }
  refuseChange(id: string, refusal?: { readonly code: string; readonly reason?: string }): Promise<void> { return this.#parts.changes.refuseChange(id, refusal) }
  dismissChange(id: string): Promise<void> { return this.#parts.changes.dismissChange(id) }
  takeBackChange(id: string): Promise<boolean> { return this.#parts.changes.takeBackChange(id) }
  changeSent(id: string, signal?: AbortSignal): Promise<boolean> { return this.#parts.changes.changeSent(id, signal) }
  get lockboxFailures(): ReadonlyMap<string, string> { return this.#parts.keyring.lockboxFailures }
  setGroupKey(group: string, key: Uint8Array, pseudonymSeed?: Uint8Array): void { this.#parts.keyring.setGroupKey(group, key, pseudonymSeed) }
  get interruptedFolds(): ReadonlyMap<string, FoldInterruption> { return this.#parts.work.interruptedFolds }
  onInterrupted(listener: () => void): () => void { return this.#parts.work.onInterrupted(listener) }
  retryFold(name?: string): Promise<void> { return this.#parts.work.retryFold(name) }
  privateDomains(): readonly string[] { return this.#parts.work.privateDomains() }
  get awaitingKeys(): ReadonlyMap<string, { readonly group: string; readonly epoch: string }> { return this.#parts.judging.awaitingKeys }
  getGroupKey(group: string, epoch?: string): { readonly epoch: string; readonly key: Uint8Array } | null { return this.#parts.keyring.getGroupKey(group, epoch) }
  prepareBootRequest(options?: {
    readonly authenticated?: boolean
    readonly checkpoints?: boolean
    readonly pictures?: boolean
  }): Promise<BootRequest | undefined> { return this.#parts.standing.prepareBootRequest(options) }
  bootFromHost(options?: {
    readonly authenticated?: boolean
    /** `false`: replay from the genesis; the boot answer offers no checkpoints. */
    readonly checkpoints?: boolean
    /** Bring the pictures beside the checkpoints along (`BootRequest.pictures`). */
    readonly pictures?: boolean
    /** Optional hook invoked right after `boot()` answers (before `pullAuthority`) to install an authority checkpoint. */
    readonly beforeAuthorityCatchUp?: (response: BootResponse) => Promise<void>
    /**
     * Runs once the boot answer is in and lockboxes are open, before the authority is pulled: the
     * place to start empty domains from the answer's checkpoints (`installCheckpoints`), so
     * neither the authority nor the domains are replayed from the genesis. It may go on installing
     * them after it returns (`installing`): see `catchUpFromBoot`.
     */
    readonly beforeCatchUp?: (response: BootResponse) => Promise<void | { readonly installing: Promise<void> }>
    /** Optional boot response already fetched (e.g. piggybacked on `selfAdmit`). */
    readonly preloadedBoot?: BootResponse
  }): Promise<{
    readonly response: BootResponse
    readonly unwrappedLockboxCount: number
  }> { return this.#parts.standing.bootFromHost(options) }
  catchUpFromBoot(response: BootResponse, domain: string): Promise<void> { return this.#parts.standing.catchUpFromBoot(response, domain) }
  selfAdmit(how: LogJoin & { readonly lockboxes?: readonly GroupLockbox[] }): Promise<{ readonly unwrappedLockboxCount: number }> { return this.#parts.standing.selfAdmit(how) }
  entrance(): Promise<LogEntrance> { return this.#parts.standing.entrance() }
  get outside(): LogStanding | null { return this.#parts.standing.outside }
  lastReadBy(who: PrincipalId): readonly string[] { return this.#parts.standing.lastReadBy(who) }
  standing(): Promise<LogStanding> { return this.#parts.standing.standing() }
  takeStanding(standing: LogStanding | null): void { this.#parts.standing.takeStanding(standing) }
  familyRootLogId(): Promise<string> { return this.#parts.standing.familyRootLogId() }
  nowMs(): number { return this.#parts.host.nowMs() }
  nextAuthorTime(name?: string): number { return this.#parts.times.nextAuthorTime(name) }
  fetchLockbox(group: string, epoch: string | null, recipientHex: string, signer?: LogPrincipalIdentity): Promise<GroupLockbox | null> { return this.#parts.keyring.fetchLockbox(group, epoch, recipientHex, signer) }
  boxesCame(): void { this.#parts.keyring.boxesCame() }
  listLockboxes(recipientHex: string, signer?: LogPrincipalIdentity): Promise<readonly GroupLockbox[]> { return this.#parts.keyring.listLockboxes(recipientHex, signer) }
  lockboxPresence(wanted: readonly { readonly group: string; readonly epoch: string; readonly recipientHex: PrincipalId }[]): Promise<Set<string>> { return this.#parts.keyring.lockboxPresence(wanted) }
  askForKeys(ask: (ids: readonly PrincipalId[]) => void): () => void { return this.#parts.keyring.askForKeys(ask) }
  onKeys(listener: () => void): () => void { return this.#parts.keyring.onKeys(listener) }
  wantKeys(ids: readonly string[], heard?: boolean): Promise<void> { return this.#parts.keyring.wantKeys(ids, heard) }
  takeKeys(answer: readonly WholeKey[]): void { this.#parts.keyring.takeKeys(answer) }
  reader(domain: string): LogReader { return this.#parts.host.reader(domain) }
  showsRightsTo(who: string): boolean { return this.#parts.standing.showsRightsTo(who) }
  setGuestCredential(credential: { readonly accountId: string; readonly attestation: JoinAttestation; readonly displayName?: string } | null): void { this.#parts.guests.setGuestCredential(credential) }
  takeBack(factId: string): Promise<boolean> { return this.#parts.rewriting.takeBack(factId) }
  guestAllowance(name?: string): { readonly left: number; readonly again: number } | null { return this.#parts.guests.guestAllowance(name) }
  signedInGuest(authorHex: string): SignedInGuest | undefined { return this.#parts.guests.signedInGuest(authorHex) }
  get signedInGuestsVersion(): number { return this.#parts.guests.signedInGuestsVersion }
  requestNamed(name: string, ends: number | null): EntryRequest { return this.#parts.guests.requestNamed(name, ends) }
  authorCommand(params: Omit<Parameters<typeof AuthorCommandFn>[1], 'domain'>): Promise<AuthoredWrite> { return this.#parts.writing.authorCommand(params) }
  authorSource(name: string, options: { readonly shown: ShownWithKeys; readonly authorTimeMs?: number }): Promise<AuthoredWrite> { return this.#parts.writing.authorSource(name, options) }
  simulateCommand(params: CandidateSimulationOptions & {
    readonly states?: readonly string[]
    readonly parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
  }): Promise<CommandSimulation> { return this.#parts.writing.simulateCommand(params) }
  withDrafts(domain: string, drafts: readonly { readonly by: PrincipalId; readonly says: DraftSays }[]): Promise<DomainWithDrafts> { return this.#parts.writing.withDrafts(domain, drafts) }
  guestNotes(domain: string): readonly EntryStatement[] { return this.#parts.guests.guestNotes(domain) }
  onWritten(listener: (author: PrincipalId, request: string, atMs: number) => void): void { this.#parts.life.onWritten(listener) }
  readOrWrite<T>(params: CandidateSimulationOptions & {
    readonly parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
    readonly request: EntryRequest
    readonly authorTimeMs: number
  }, write: (sent: () => void) => Promise<T>): Promise<{ readonly read: CommandSimulation } | { readonly written: T }> { return this.#parts.writing.readOrWrite<T>(params, write) }
  openCandidate(name?: string, options?: CandidateOptions): Promise<DomainCandidate> { return this.#parts.writing.openCandidate(name, options) }
  openBranch(name?: string, options?: SessionOpenBranchOptions): Promise<SessionBranchEngine> { return this.#parts.writing.openBranch(name, options) }
  results(topic: string, options?: { readonly limit?: number }): Promise<readonly WriteResult[]> { return this.#parts.reads.results(topic, options) }
  topicLastOp(topic: string): string | null { return this.#parts.reads.topicLastOp(topic) }
  syncWithHost(afterBoot?: BootResponse, options?: { readonly told?: boolean; readonly keepBoxless?: boolean }): Promise<SessionSyncResult> { return this.#parts.sync.syncWithHost(afterBoot, options) }
  onClaimed(listener: () => void): () => void { return this.#parts.claims.onClaimed(listener) }
  publishAttestations(options?: { readonly leaving?: boolean }): Promise<number> { return this.#parts.claims.publishAttestations(options) }
  publishPending(): Promise<SessionSyncResult> { return this.#parts.outbox.publishPending() }
  ownEntryFor(request: string): Promise<{ readonly domain: string; readonly entry: LogEntry } | null> { return this.#parts.own.ownEntryFor(request) }
  takenBack(name?: string): { readonly withdrawn: ReadonlySet<string>; readonly hidden: ReadonlySet<string> } { return this.#parts.own.takenBack(name) }
  refusalOf(factId: string): { readonly domain: string; readonly code: string; readonly reason?: string } | undefined { return this.#parts.own.refusalOf(factId) }
  invalidEntries(): readonly InvalidLogEntry[] { return this.#parts.judging.invalidEntries() }
  finalityJetDiagnostics(): ReturnType<VerifierJetRegistry['diagnostics']> | null { return this.#parts.decisions.finalityJetDiagnostics() }
  attachBodyPeer(peer: BodyPeer): () => void { return this.#parts.peers.attachBodyPeer(peer) }
  checkpointPeers(): readonly Required<Pick<BodyPeer, 'fetchCheckpoint' | 'settled'>>[] { return this.#parts.peers.checkpointPeers() }
  onPeerSource(listener: () => void): () => void { return this.#parts.peers.onPeerSource(listener) }
  notePeerCheckpoint(checkpoint: LogCheckpoint): void { this.#parts.peers.notePeerCheckpoint(checkpoint) }
  peerCheckpoint(domain: string, maxBytes: number): Promise<{ readonly checkpoint: LogCheckpoint; readonly keys: readonly WholeKey[]; readonly nodes: readonly TransferredCasNode[] } | null> { return this.#parts.peers.peerCheckpoint(domain, maxBytes) }
  passKeys(keys: readonly WholeKey[]): void { this.#parts.judging.passKeys(keys) }
  fetchCheckpointParts(options: CheckpointParts): Promise<void> { return this.#parts.bases.fetchCheckpointParts(options) }
  takeCheckpointContent(nodes: readonly TransferredCasNode[]): Promise<void> { return this.#parts.programs.takeCheckpointContent(nodes) }
  get owesInterpreter(): boolean { return this.#parts.publishing.owesInterpreter }
  get owesBuiltins(): boolean { return this.#parts.publishing.owesBuiltins }
  carryInterpreter(): Promise<void> { return this.#parts.publishing.carryInterpreter() }
  carryBuiltins(options?: { readonly getWasmBytes?: () => Promise<Uint8Array | null>; readonly force?: boolean }): Promise<void> { return this.#parts.publishing.carryBuiltins(options) }
  peerProgramBody(ref: string): Promise<Uint8Array | null> { return this.#parts.programs.peerProgramBody(ref) }
  finalityRecord(name?: string): DomainDecisionRecord & { readonly stateRoots: readonly (string | null)[] } { return this.#parts.decisions.finalityRecord(name) }
  factFuel(name?: string): number { return this.#parts.programs.factFuel(name) }
  mayLack(domains?: Iterable<string>): void { this.#parts.sync.mayLack(domains) }
  holdsTag(tag: string): boolean { return this.#parts.judging.holdsTag(tag) }
  get votesTaken(): number { return this.#parts.reads.votesTaken }
  outboxOnceMarkNames(sourceDomain: string, receiverKey: string, row: OutboxRow, targetTopic: string): readonly string[] { return this.#parts.programs.outboxOnceMarkNames(sourceDomain, receiverKey, row, targetTopic) }
  endsWithout(gone: ReadonlySet<string>, options?: { readonly silent?: boolean; readonly rules?: boolean }): Promise<EndsNamed> { return this.#parts.decisions.endsWithout(gone, options) }
  get rewritesDue(): number { return this.#parts.own.rewritesDue }
  settleOwnWrites(name: string, throughMs: number): Promise<boolean> { return this.#parts.own.settleOwnWrites(name, throughMs) }
  settlesOwnWrites(domain: string): boolean { return this.#parts.own.settlesOwnWrites(domain) }
  get settlingOwnWrites(): boolean { return this.#parts.own.settlingOwnWrites }
  get ownWritesDueAt(): number | null { return this.#parts.own.ownWritesDueAt }
  settlingOnly(domains: ReadonlySet<string>): void { this.#parts.own.settlingOnly(domains) }
  waitsFor(factId: string): { readonly reason: 'guest-limit'; readonly againMs: number } | { readonly reason: 'sign-in' | 'right-ended' | 'voters' } | null { return this.#parts.own.waitsFor(factId) }
  get waitingCount(): number { return this.#parts.own.waitingCount }
  withdrawal(name: string, factId: string): 'none' | 'open' | 'final' { return this.#parts.own.withdrawal(name, factId) }
  writeLateAgain(before?: { readonly domain: string; readonly throughMs: number }): Promise<number> { return this.#parts.rewriting.writeLateAgain(before) }
  leftOut(name: string, factId: string): { readonly times: number; readonly by: readonly PrincipalId[] } { return this.#parts.own.leftOut(name, factId) }
  revisedWrite(factId: string): string | undefined { return this.#parts.own.revisedWrite(factId) }
  requeuePending(factId: string): boolean { return this.#parts.rewriting.requeuePending(factId) }
  knownFact(name: string, factId: string): LogEntry | undefined { return this.#parts.commands.knownFact(name, factId) }
  factStatus(name: string, factId: string, votesOnly?: boolean): FactStatus { return this.#parts.status.factStatus(name, factId, votesOnly) }
  lasts(name: string, factId: string): boolean { return this.#parts.status.lasts(name, factId) }
  unfinalFacts(name?: string): number { return this.#parts.status.unfinalFacts(name) }
  settled(name?: string): boolean { return this.#parts.status.settled(name) }
  holdsFacts(name?: string): boolean { return this.#parts.status.holdsFacts(name) }
  readEvidence(name?: string): DomainReadEvidence { return this.#parts.status.readEvidence(name) }
  readEvidenceAll(): readonly DomainReadEvidence[] { return this.#parts.status.readEvidenceAll() }
  finality(name?: string): DomainFinality { return this.#parts.status.finality(name) }
  sequenceCertificates(name?: string): readonly SequenceCertificate[] { return this.#parts.lanes.sequenceCertificates(name) }
  certificateReach(domain: string): ChainEnd { return this.#parts.lanes.certificateReach(domain) }
  certificatesLacked(domain: string, theirs: ChainEnd, asked: number): ChainEnd | null { return this.#parts.lanes.certificatesLacked(domain, theirs, asked) }
  certificatesAfter(domain: string, from: ChainEnd): readonly { readonly digest: string; readonly certificate: SequenceCertificate }[] { return this.#parts.lanes.certificatesAfter(domain, from) }
  onSequenceLane(name?: string): boolean { return this.#parts.lanes.onSequenceLane(name) }
  ingestCertificates(certificates: readonly SequenceCertificate[], from?: object): Promise<{ readonly accepted: readonly string[]; readonly rejected: number }> { return this.#parts.lanes.ingestCertificates(certificates, from) }
  get validates(): boolean { return this.#parts.givenUp.validates }
  set validates(value) { this.#parts.givenUp.validates = value }
  heardFrom(): void { this.#parts.givenUp.heardFrom() }
  givenUp(name?: string): readonly (GivenUp & { readonly status: FactStatus; readonly again?: string })[] { return this.#parts.givenUp.givenUp(name) }
  ownEntry(name: string, factId: string): LogEntry | null { return this.#parts.givenUp.ownEntry(name, factId) }
  acknowledgeGivenUp(name?: string, factIds?: readonly string[]): void { this.#parts.givenUp.acknowledgeGivenUp(name, factIds) }
  onGivenUp(listener: (entries: readonly GivenUp[]) => void): () => void { return this.#parts.givenUp.onGivenUp(listener) }
  ordererToFollow(name?: string): { readonly height: number; readonly step: StepName; readonly earlier: boolean; readonly entries: readonly { readonly factId: string; readonly finalMs: number }[] } | null { return this.#parts.givenUp.ordererToFollow(name) }
  followOrderer(name?: string): Promise<void> { return this.#parts.givenUp.followOrderer(name) }
  settledFor(domain: string, factId: string): number | null { return this.#parts.givenUp.settledFor(domain, factId) }
  sequenceHost(name?: string): Promise<SequenceHost> { return this.#parts.lanes.sequenceHost(name) }
  publishBatches(): Promise<readonly SequenceCertificate[]> { return this.#parts.lanes.publishBatches() }
  attachAppState(name: string, compute: (at: AppStateCut, format: string) => string | null | Promise<string | null>): { readonly again: () => void; readonly detach: () => void } { return this.#parts.lanes.attachAppState(name, compute) }
  onSequence(listener: (domain: string, why: 'decided' | 'content') => void): () => void { return this.#parts.lanes.onSequence(listener) }
  attachCommittee(domain: string, receive: (frame: Uint8Array, from: object) => void): { readonly send: (frame: Uint8Array, to?: unknown) => void; readonly detach: () => void } { return this.#parts.committees.attachCommittee(domain, receive) }
  get tagLinks() { return this.#parts.peers.tagLinks }
  get tagRelay(): TagRelay | null { return this.#parts.peers.tagRelay }
  set tagRelay(value) { this.#parts.peers.tagRelay = value }
  get tags(): SessionTags | null { return this.#parts.voting.tags }
  attachCommitteeLink(link: CommitteeLink): () => void { return this.#parts.committees.attachCommitteeLink(link) }
  receiveCommitteeFrame(domain: string, frame: Uint8Array, from: object): void { this.#parts.committees.receiveCommitteeFrame(domain, frame, from) }
  get signing(): ProtocolStepJournal | null { return this.#parts.lanes.signing }
  pullCertificates(): Promise<void> { return this.#parts.lanes.pullCertificates() }
  owedCertificate(domain: string): { readonly head: string; readonly member: number } | null { return this.#parts.lanes.owedCertificate(domain) }
  onEvidence(listener: (domains: readonly string[], from?: object) => void): () => void { return this.#parts.refolding.onEvidence(listener) }
  get signsFinality(): boolean { return this.#parts.voting.signsFinality }
  get hereLinks(): Pick<SessionPresence, 'take' | 'tell'> | null { return this.#parts.voting.hereLinks }
  votesOnDomain(name: string, id?: PrincipalId): boolean { return this.#parts.voting.votesOnDomain(name, id) }
  publishVotes(): Promise<readonly (OwnVote & { readonly domain: string })[]> { return this.#parts.voting.publishVotes() }
  showVotes(): Promise<void> { return this.#parts.voting.showVotes() }
  nextVoteDueAt(): number | null { return this.#parts.voting.nextVoteDueAt() }
  askConfirm(name: string, factId: string): boolean { return this.#parts.voting.askConfirm(name, factId) }
  askClosing(name: string, factId: string): void { this.#parts.asks.askClosing(name, factId) }
  askTopicClosing(topic: string): void { this.#parts.asks.askTopicClosing(topic) }
  onAsk(listener: (domain: string, throughMs: number, own: boolean) => void): () => void { return this.#parts.asks.onAsk(listener) }
  heardAsk(domain: string, throughMs: number, by: PrincipalId | null): boolean { return this.#parts.asks.heardAsk(domain, throughMs, by) }
  signCheckpoint(options: LogCheckpointBase, bundle?: LogCheckpoint['bundle'], picture?: BlobReference): Promise<LogCheckpoint | null> { return this.#parts.bases.signCheckpoint(options, bundle, picture) }
  publishCheckpoint(options: Pick<LogCheckpointBundle, 'base'>, bundle?: LogCheckpoint['bundle'], picture?: BlobReference): Promise<LogCheckpoint | null> { return this.#parts.bases.publishCheckpoint(options, bundle, picture) }
  finishCheckpoints(strict?: boolean): Promise<readonly LogCheckpoint[]> { return this.#parts.bases.finishCheckpoints(strict) }
  owesStart(domain: string): boolean { return this.#parts.bases.owesStart(domain) }
  keepsBundles(keep: KeepBundle): void { this.#parts.bases.keepsBundles(keep) }
  makesPictures(make: (domain: string, throughMs: number) => Promise<BlobReference | undefined>): void { this.#parts.bases.makesPictures(make) }
  get wrongRoots(): readonly WrongRoot[] { return this.#parts.roots.wrongRoots }
  onWrongRoot(listener: (wrong: WrongRoot) => void): () => void { return this.#parts.roots.onWrongRoot(listener) }
  get rootsCompared(): number { return this.#parts.roots.rootsCompared }
  get checkEntries() { return this.#parts.checking.checkEntries }
  set checkEntries(value) { this.#parts.checking.checkEntries = value }
  entriesUnchecked(): number { return this.#parts.checking.entriesUnchecked() }
  checkBases(): Promise<void> { return this.#parts.checking.checkBases() }
  makeRoom(): Promise<void> { return this.#parts.checking.makeRoom() }
  exportCacheStats(): ExportCacheStats { return this.#parts.roots.exportCacheStats() }
  readExport(topic: string, exportName: string): Promise<unknown> { return this.#parts.roots.readExport(topic, exportName) }
  voteRoot(domain: string, root: { readonly through: number; readonly authority: number; readonly root: Uint8Array; readonly picture?: Uint8Array }): Promise<OwnVote | null> { return this.#parts.roots.voteRoot(domain, root) }
  get votingError(): string | null { return this.#parts.voting.votingError }
  noteSent(copies: readonly string[], atMs?: number): void { this.#parts.times.noteSent(copies, atMs) }
  noteVoterClock(by: PrincipalId | null, copy: string, atMs: number): void { this.#parts.times.noteVoterClock(by, copy, atMs) }
  clockApart(domain: string, copies: readonly string[], author: PrincipalId): { readonly copy: string; readonly at: number } | null { return this.#parts.times.clockApart(domain, copies, author) }
  get unsavedFolds(): ReadonlyMap<string, string> { return this.#parts.saving.unsavedFolds }
  onUnsavedFold(listener: () => void): () => void { return this.#parts.saving.onUnsavedFold(listener) }
  lacksEarlier(domain: string): boolean { return this.#parts.earlier.lacksEarlier(domain) }
  holdEarlier(name?: string): Promise<void> { return this.#parts.earlier.holdEarlier(name) }
  snapshotAt(target: LogMomentTarget): Promise<LogMomentSnapshot> { return this.#parts.past.snapshotAt(target) }
  branchBaseAt(name: string, target: { readonly factId: string }): Promise<BranchBase> { return this.#parts.past.branchBaseAt(name, target) }
  exportNegentropyItems(domain: string): readonly NegentropyItem[] { return this.#parts.peers.exportNegentropyItems(domain) }
  onPeerFacts(listener: (event: PeerFactEvent) => void): () => void { return this.#parts.peers.onPeerFacts(listener) }
  onPeerKeys(listener: (keys: readonly { readonly group: string; readonly epoch: string }[]) => void): () => void { return this.#parts.keyring.onPeerKeys(listener) }
  ingestPeerLockboxes(lockboxes: readonly GroupLockbox[]): Promise<{ readonly opened: number; readonly rejected: number }> { return this.#parts.keyring.ingestPeerLockboxes(lockboxes) }
  holdForCheckpoint(domain: string, held: boolean): void { this.#parts.bases.holdForCheckpoint(domain, held) }
  heldForCheckpoint(domain: string): boolean { return this.#parts.bases.heldForCheckpoint(domain) }
  peerDomains(): DomainRecord[] { return this.#parts.peers.peerDomains() }
  peerDomain(domain: string): DomainRecord | undefined { return this.#parts.peers.peerDomain(domain) }
  peerSpan(domain: string, set: 'f' | 'v'): { readonly need: number; readonly reach: number } { return this.#parts.peers.peerSpan(domain, set) }
  get keyOf(): KeyOf { return this.#parts.keyOf }
  takeOffers(opened?: boolean): Promise<void> { return this.#parts.voting.takeOffers(opened) }
  ingestOffer(offer: EntryOffer): Promise<void> { return this.#parts.voting.ingestOffer(offer) }
  votersCame(): boolean { return this.#parts.voting.votersCame() }
  offersDue(): boolean { return this.#parts.voting.offersDue() }
  giveVote(domain: string, entry: Uint8Array): Promise<void> { return this.#parts.voting.giveVote(domain, entry) }
  votesOn(domain: string): readonly LogEntry[] { return this.#parts.voting.votesOn(domain) }
  forgetVotes(domain: string, copies: readonly string[]): void { this.#parts.voting.forgetVotes(domain, copies) }
  onVotes(listener: (domain: string, votes: readonly LogEntry[]) => void): () => void { return this.#parts.voting.onVotes(listener) }
  peerMisses(domain: string, set: 'f' | 'v', copies: readonly string[]): string[] { return this.#parts.peers.peerMisses(domain, set, copies) }
  get peerAsked() { return this.#parts.peers.peerAsked }
  cameByLinks(domain: string, set: 'f' | 'v', copies: readonly string[], peer: PrincipalId | undefined): boolean { return this.#parts.peers.cameByLinks(domain, set, copies, peer) }
  peerVoteItems(domain: string, fromMs?: number): NegentropyItem[] { return this.#parts.peers.peerVoteItems(domain, fromMs) }
  signersKeys(entries: readonly Uint8Array[]): WholeKey[] { return this.#parts.peers.signersKeys(entries) }
  peerVotesBefore(domain: string): string[] { return this.#parts.peers.peerVotesBefore(domain) }
  votesAfter(domain: string, copies: readonly string[]): string[] { return this.#parts.peers.votesAfter(domain, copies) }
  peerVotesSigning(domain: string, copies: readonly string[]): string[] { return this.#parts.peers.peerVotesSigning(domain, copies) }
  peerVotes(domain: string, copies: readonly string[], asks?: PrincipalId): Uint8Array[] { return this.#parts.peers.peerVotes(domain, copies, asks) }
  ingestPeerVotes(domain: string, votes: readonly Uint8Array[], options?: TakeOptions): Promise<PeerIngestResult> { return this.#parts.peers.ingestPeerVotes(domain, votes, options) }
  peerListedAgain(domain: string): string[] { return this.#parts.peers.peerListedAgain(domain) }
  peerEarlier(domain: string, fromMs: number): Promise<PeerEarlier | null> { return this.#parts.peers.peerEarlier(domain, fromMs) }
  peerItems(domain: string, fromMs?: number): NegentropyItem[] { return this.#parts.peers.peerItems(domain, fromMs) }
  isOwnEntry(domain: string, copy: string): boolean { return this.#parts.peers.isOwnEntry(domain, copy) }
  peerResults(domain: string, copies: readonly string[], budget: number, skip?: ReadonlySet<string>): ResultNode[] { return this.#parts.peers.peerResults(domain, copies, budget, skip) }
  peerEntries(domain: string, copies: readonly string[]): Promise<{ readonly entries: readonly { readonly copy: string; readonly entry: Uint8Array }[]; readonly keys: readonly WholeKey[]; readonly keptBack: ReadonlySet<string> }> { return this.#parts.peers.peerEntries(domain, copies) }
  ingestPeerEntries(domain: string, entries: readonly Uint8Array[], options?: TakeOptions): Promise<PeerIngestResult> { return this.#parts.peers.ingestPeerEntries(domain, entries, options) }
  foldsHeld(): Promise<void> { return this.#parts.refolding.foldsHeld() }
  peerEntryTopics(domain: string, copy: string): readonly string[] | null { return this.#parts.peers.peerEntryTopics(domain, copy) }
  keepLive(topic: string, kept: LiveKept): void { this.#parts.life.keepLive(topic, kept) }
  keptLive(topic: string): Promise<LiveKept | undefined> { return this.#parts.life.keptLive(topic) }
  flushDeferredFolds(domain?: string): Promise<void> { return this.#parts.refolding.flushDeferredFolds(domain) }
  syncFromStore(): Promise<readonly string[]> { return this.#parts.life.syncFromStore() }
  fork(options: SessionForkOptions): Promise<SessionForkResult> { return this.#parts.writing.fork(options) }
  foldForkBase(base: ForkBase): Promise<{ readonly kind: 'folded'; readonly engine: DomainFoldEngine } | { readonly kind: 'missing' }> { return this.#parts.writing.foldForkBase(base) }
}
