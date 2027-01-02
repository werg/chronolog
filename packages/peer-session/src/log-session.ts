import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { preloadMLDSA65 } from '@chronolog/protocol/primitives'
import { preloadRights } from '@chronolog/authority/rights'
import { preloadStateTree } from '@chronolog/state-tree'
import type { SessionCostSnapshot } from './log-costs.js'
import { authoring, contentProbe, ordering } from './log-session-later.js'
import { sessionParts, type SessionParts } from './log-session-parts.js'
import type { LogSessionOptions } from './log-session-types.js'
import type { KeyOf, LogKeys } from './log-keys.js'
import type { SessionAsksCalls } from './log-session-asks.js'
import type { SessionAuthorityCalls } from './log-session-authority-state.js'
import type { SessionBasesCalls } from './log-session-bases.js'
import type { SessionBatchReadsCalls } from './log-session-batch-reads.js'
import type { SessionBindsCalls } from './log-session-binds.js'
import { passOn } from './log-session-calls.js'
import type { SessionChangesCalls } from './log-session-changes.js'
import type { SessionCheckingCalls } from './log-session-checking.js'
import type { SessionClaimsCalls } from './log-session-claims.js'
import type { SessionCommandsCalls } from './log-session-commands.js'
import type { SessionCommitteesCalls } from './log-session-committees.js'
import type { SessionContentCalls } from './log-session-content.js'
import type { SessionCopiesCalls } from './log-session-copies.js'
import type { SessionDecisionsCalls } from './log-session-decisions.js'
import type { SessionDomainsCalls } from './log-session-domains.js'
import type { SessionFinalReadsCalls } from './log-session-final-reads.js'
import type { SessionFoldSavingCalls } from './log-session-fold-saving.js'
import type { SessionFoldWorkCalls } from './log-session-fold-work.js'
import type { SessionGivenUpCalls } from './log-session-given-up.js'
import type { SessionGuestsCalls } from './log-session-guests.js'
import type { SessionHostCalls } from './log-session-host.js'
import type { LogPrincipalIdentity, OrderingKey } from './log-session-identity.js'
import type { SessionIdleCalls } from './log-session-idle.js'
import type { SessionJudgingCalls } from './log-session-judging.js'
import type { SessionKeyringCalls } from './log-session-keyring.js'
import type { SessionBatchLanesCalls } from './log-session-lanes.js'
import type { SessionLawsCalls } from './log-session-laws.js'
import type { SessionLifeCalls } from './log-session-life.js'
import type { SessionOutboxCalls } from './log-session-outbox.js'
import type { SessionOwnBasesCalls } from './log-session-own-bases.js'
import type { SessionOwnWritesCalls } from './log-session-own-writes.js'
import type { SessionPastCalls } from './log-session-past.js'
import type { SessionPeerAccessCalls } from './log-session-peer-access.js'
import type { SessionProgramsCalls } from './log-session-programs.js'
import type { SessionPublishingCalls } from './log-session-publishing.js'
import type { SessionReadsCalls } from './log-session-reads.js'
import type { SessionRefoldingCalls } from './log-session-refolding.js'
import type { SessionRewritingCalls } from './log-session-rewriting.js'
import type { SessionRootsCalls } from './log-session-roots.js'
import type { SessionSeatsCalls } from './log-session-seats.js'
import type { SessionStandingCalls } from './log-session-standing.js'
import type { SessionStatusCalls } from './log-session-status.js'
import type { SessionStepsCalls } from './log-session-steps.js'
import type { SessionSyncingCalls } from './log-session-syncing.js'
import type { SessionTablesCalls } from './log-session-tables.js'
import type { SessionTimesCalls } from './log-session-times.js'
import type { SessionVotingCalls } from './log-session-voting.js'
import type { SessionWritingCalls } from './log-session-writing.js'
import type { TopicAffinityController } from './log-topic-affinity.js'
import type { SeatSecrets } from './seat-secrets.js'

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

/** What the session's parts answer, each documented where it is made. */
type SessionCalls = SessionHostCalls & SessionStandingCalls & SessionGuestsCalls & SessionClaimsCalls & SessionTablesCalls & SessionStepsCalls & SessionIdleCalls & SessionContentCalls & SessionPublishingCalls & SessionProgramsCalls & SessionReadsCalls & SessionBatchReadsCalls & SessionFinalReadsCalls & SessionCommandsCalls & SessionLawsCalls & SessionBindsCalls & SessionKeyringCalls & SessionChangesCalls & SessionCopiesCalls & SessionOutboxCalls & SessionAuthorityCalls & SessionSeatsCalls & SessionBasesCalls & SessionRootsCalls & SessionCheckingCalls & SessionJudgingCalls & SessionBatchLanesCalls & SessionCommitteesCalls & SessionGivenUpCalls & SessionDecisionsCalls & SessionStatusCalls & SessionVotingCalls & SessionAsksCalls & SessionOwnWritesCalls & SessionRewritingCalls & SessionTimesCalls & SessionFoldWorkCalls & SessionFoldSavingCalls & SessionOwnBasesCalls & SessionRefoldingCalls & SessionPastCalls & SessionPeerAccessCalls & SessionSyncingCalls & SessionWritingCalls & SessionDomainsCalls & SessionLifeCalls
// eslint-disable-next-line @typescript-eslint/no-unsafe-declaration-merging, @typescript-eslint/no-empty-object-type -- see the class
export interface LogSession extends SessionCalls {}

/**
 * One log on this device. What it does is in its parts (`log-session-*.ts`, put together in `log-session-parts.ts`), each with
 * its own state; here are the calls that lead to them, documented where they are made.
 */
// eslint-disable-next-line @typescript-eslint/no-unsafe-declaration-merging -- `passOn` takes every name of `SessionCalls`
export class LogSession {
  readonly #parts: SessionParts

  static {
    passOn<SessionCalls, LogSession, SessionParts>(this.prototype, session => session.#parts, pass => pass
      .of<SessionClaimsCalls>(parts => parts.claims, { computeSpeed: 0, demand: 0, fetchForTopic: 1, programBuilds: 1, buildContinuation: 1, claimPeers: 0, claimsAsked: 1, claimPeersChanged: 1, tailFuel: 1, onClaimed: 1, publishAttestations: 1 })
      .of<SessionStepsCalls>(parts => parts.steps, { checkProofs: 1, pendingDerivations: 1, resolvePending: 1, attestation: 1, factAttestation: 1, verify: 1, derivationOutputs: 1 })
      .of<SessionTablesCalls>(parts => parts.tables, { privateContentBridge: 0, derivationAnswers: 1, derivationEvidence: 0, setPrivateContentBridge: 1 })
      .of<SessionJudgingCalls>(parts => parts.judging, { contentGone: 1, hiddenThrough: 1, hiddenPast: 1, entriesToForget: 1, settlesBatches: 1, heldAs: 1, withdrawnSealings: 1, withdrawnRequests: 1, awaitingKeys: 0, invalidEntries: 1, passKeys: 1, holdsTag: 1 })
      .of<SessionProgramsCalls>(parts => parts.programs, { takeStandardPrograms: 1, privateOutboxMarks: 1, mirrorsTopic: 1, bindingsAwaitCheckpoint: 1, bindings: 1, programOf: 1, asBound: 1, takeCheckpointContent: 1, peerProgramBody: 1, factFuel: 1, outboxOnceMarkNames: 1 })
      .of<SessionOwnWritesCalls>(parts => parts.own, { hasOwnUndecided: 1, ownEntryFor: 1, takenBack: 1, refusalOf: 1, rewritesDue: 0, settleOwnWrites: 1, settlesOwnWrites: 1, settlingOwnWrites: 0, ownWritesDueAt: 0, settlingOnly: 1, waitsFor: 1, waitingCount: 0, withdrawal: 1, leftOut: 1, revisedWrite: 1 })
      .of<SessionBatchLanesCalls>(parts => parts.lanes, { pushCertificates: 1, sequenceCertificates: 1, certificateReach: 1, certificatesLacked: 1, certificatesAfter: 1, onSequenceLane: 1, ingestCertificates: 1, sequenceHost: 1, publishBatches: 1, attachAppState: 1, onSequence: 1, signing: 0, pullCertificates: 1, owedCertificate: 1 })
      .of<SessionVotingCalls>(parts => parts.voting, { agreeing: 1, sealVote: 1, tags: 0, signsFinality: 0, hereLinks: 0, votesOnDomain: 1, publishVotes: 1, showVotes: 1, nextVoteDueAt: 1, askConfirm: 1, votingError: 0, takeOffers: 1, ingestOffer: 1, votersCame: 1, offersDue: 1, giveVote: 1, votesOn: 1, forgetVotes: 1, onVotes: 1 })
      .of<SessionPeerAccessCalls>(parts => parts.peers, { linkNewsAt: 0, attachBodyPeer: 1, checkpointPeers: 1, onPeerSource: 1, heldCheckpoint: 1, notePeerCheckpoint: 1, peerCheckpoint: 1, tagLinks: 0, tagRelay: 0, exportNegentropyItems: 1, onPeerFacts: 1, peerDomains: 1, peerDomain: 1, peerSpan: 1, peerMisses: 1, peerAsked: 0, cameByLinks: 1, peerVoteItems: 1, signersKeys: 1, peerVotesBefore: 1, votesAfter: 1, peerVotesSigning: 1, peerVotes: 1, ingestPeerVotes: 1, peerListedAgain: 1, peerEarlier: 1, peerItems: 1, isOwnEntry: 1, peerResults: 1, peerEntries: 1, ingestPeerEntries: 1, peerEntryTopics: 1 })
      .of<SessionSyncingCalls>(parts => parts.sync, { rewrappedTotal: 0, syncWithHost: 1, mayLack: 1 })
      .of<SessionHostCalls>(parts => parts.host, { host: 0, hosts: 0, useHost: 1, leaveHost: 1, watchHost: 1, online: 0, setOnline: 1, lastBootResponse: 0, relaySignalFrame: 1, canWatchSignals: 0, watchSignals: 1, nowMs: 1, reader: 1, hostCursor: 1, takeHostSubmitError: 1, setHostFaultListener: 1 })
      .of<SessionIdleCalls>(parts => parts.idle, { foregroundBusy: 0, prefetch: 1, prefetchWasiDescriptor: 1 })
      .of<SessionOwnBasesCalls>(parts => parts.earlier, { holdFact: 1, lacksEarlier: 1, holdEarlier: 1 })
      .of<SessionDomainsCalls>(parts => parts.domains, { privacyAt: 1, onDomain: 1, domainOf: 1, domainOfAll: 1, readRules: 0, domains: 0 })
      .of<SessionContentCalls>(parts => parts.content, { onContentProgress: 1, fetchContent: 1, imageNamed: 1, peerContentNode: 1, readContentRange: 1, requestContent: 1, askable: 1, contentAbsent: 1 })
      .of<SessionReadsCalls>(parts => parts.reads, { previews: 1, readPreview: 1, topicNames: 1, readDomainOf: 1, hasTopic: 1, getEngine: 1, settledEngine: 1, captureSnapshot: 1, queryAtSnapshot: 1, needOf: 1, needAtSnapshot: 1, query: 1, results: 1, topicLastOp: 1, votesTaken: 0 })
      .of<SessionLifeCalls>(parts => parts.life, { onChange: 1, flush: 1, closed: 0, close: 1, onWritten: 1, keepLive: 1, keptLive: 1, syncFromStore: 1 })
      .of<SessionOutboxCalls>(parts => parts.outbox, { pendingCount: 0, writesAwaitingKeys: 0, publishTogether: 1, publishPending: 1 })
      .of<SessionCommandsCalls>(parts => parts.commands, { finalCommands: 1, familyFacts: 1, fetchFamilyFacts: 1, importFamilyFacts: 1, provisionalCommands: 1, finalCommand: 1, foldedCommands: 1, settledOutcome: 1, signedAhead: 1, prunedBehind: 1, settledHeight: 1, heldEntries: 1, firstFactAfter: 1, knownFact: 1 })
      .of<SessionFinalReadsCalls>(parts => parts.final, { queryFinal: 1 })
      .of<SessionAuthorityCalls>(parts => parts.authority, { authority: 0, onAuthorityHistory: 1, ownWritesSettled: 1 })
      .of<SessionBasesCalls>(parts => parts.bases, { lacksContent: 1, checkpointStale: 1, arrived: 1, checkpointBaseOf: 1, startsAfter: 1, votesBehindCut: 1, exportCheckpoint: 1, signedRoot: 1, installCheckpoints: 1, addPastCheckpoints: 1, pastCheckpointsOf: 1, fetchCheckpointParts: 1, signCheckpoint: 1, publishCheckpoint: 1, finishCheckpoints: 1, owesStart: 1, keepsBundles: 1, makesPictures: 1, holdForCheckpoint: 1, heldForCheckpoint: 1 })
      .of<SessionSeatsCalls>(parts => parts.seats, { showRows: 1, signEarly: 1, askForRemoval: 1, removalStands: 1, rightsMark: 0, signRights: 1, seatFor: 1, owesSeat: 0, tellFollowed: 1, newsFor: 1, hearFrom: 1, showRight: 1 })
      .of<SessionRootsCalls>(parts => parts.roots, { computeStateRoot: 1, wrongRoots: 0, onWrongRoot: 1, rootsCompared: 0, exportCacheStats: 1, readExport: 1, voteRoot: 1 })
      .of<SessionBatchReadsCalls>(parts => parts.batches, { boundOf: 1, boundBelow: 1, batchTopics: 1, changes: 1, finalState: 1, prove: 1, proveBranch: 1, held: 1 })
      .of<SessionLawsCalls>(parts => parts.laws, { lawPolicy: 1, shownLaw: 1, isLawShown: 1, shownLaws: 1, lawCommits: 1, setLawPolicy: 1, commitLawCheck: 1, showLaw: 1, convictLaw: 1 })
      .of<SessionPublishingCalls>(parts => parts.publishing, { noteHostHolds: 1, publishContent: 1, publishState: 1, hostLacks: 0, askNamed: 1, owesInterpreter: 0, owesBuiltins: 0, carryInterpreter: 1, carryBuiltins: 1 })
      .of<SessionBindsCalls>(parts => parts.binds, { bindTopic: 1, setReducer: 1, reducerCommand: 1, bindTopics: 1, rebindTopic: 1, programToBind: 1, refusedPrograms: 1 })
      .of<SessionKeyringCalls>(parts => parts.keyring, { fetchGroupKeys: 1, adoptGroupKeys: 1, storeLockboxes: 1, lockboxFailures: 0, setGroupKey: 1, getGroupKey: 1, fetchLockbox: 1, boxesCame: 1, listLockboxes: 1, lockboxPresence: 1, askForKeys: 1, onKeys: 1, wantKeys: 1, takeKeys: 1, onPeerKeys: 1, ingestPeerLockboxes: 1 })
      .of<SessionChangesCalls>(parts => parts.changes, { submitAuthorityAs: 1, submitAuthority: 1, renewChanges: 0, ownChanges: 1, lateChanges: 1, refuseChange: 1, dismissChange: 1, takeBackChange: 1, changeSent: 1 })
      .of<SessionCopiesCalls>(parts => parts.copies, { canRestoreHost: 0, holdsHistory: 0, exportHistory: 1, restoreHost: 1, hostRestored: 0, owesRestored: 0, onlyHere: 0, onlyHereMoved: 0, addToRestored: 1 })
      .of<SessionFoldWorkCalls>(parts => parts.work, { interruptedFolds: 0, onInterrupted: 1, retryFold: 1, privateDomains: 1 })
      .of<SessionStandingCalls>(parts => parts.standing, { prepareBootRequest: 1, bootFromHost: 1, catchUpFromBoot: 1, selfAdmit: 1, entrance: 1, outside: 0, lastReadBy: 1, standing: 1, takeStanding: 1, familyRootLogId: 1, showsRightsTo: 1 })
      .of<SessionTimesCalls>(parts => parts.times, { nextAuthorTime: 1, noteSent: 1, noteVoterClock: 1, clockApart: 1 })
      .of<SessionGuestsCalls>(parts => parts.guests, { setGuestCredential: 1, guestAllowance: 1, signedInGuest: 1, signedInGuestsVersion: 0, requestNamed: 1, guestNotes: 1 })
      .of<SessionRewritingCalls>(parts => parts.rewriting, { takeBack: 1, writeLateAgain: 1, requeuePending: 1 })
      .of<SessionWritingCalls>(parts => parts.writing, { authorCommand: 1, authorSource: 1, simulateCommand: 1, withDrafts: 1, readOrWrite: 1, openCandidate: 1, openBranch: 1, fork: 1, foldForkBase: 1 })
      .of<SessionDecisionsCalls>(parts => parts.decisions, { finalityJetDiagnostics: 1, finalityRecord: 1, endsWithout: 1 })
      .of<SessionStatusCalls>(parts => parts.status, { factStatus: 1, lasts: 1, unfinalFacts: 1, settled: 1, holdsFacts: 1, readEvidence: 1, readEvidenceAll: 1, finality: 1 })
      .of<SessionGivenUpCalls>(parts => parts.givenUp, { validates: 0, heardFrom: 1, givenUp: 1, ownEntry: 1, acknowledgeGivenUp: 1, onGivenUp: 1, ordererToFollow: 1, followOrderer: 1, settledFor: 1 })
      .of<SessionCommitteesCalls>(parts => parts.committees, { attachCommittee: 1, attachCommitteeLink: 1, receiveCommitteeFrame: 1 })
      .of<SessionRefoldingCalls>(parts => parts.refolding, { onEvidence: 1, foldsHeld: 1, flushDeferredFolds: 1 })
      .of<SessionAsksCalls>(parts => parts.asks, { askClosing: 1, askTopicClosing: 1, onAsk: 1, heardAsk: 1 })
      .of<SessionCheckingCalls>(parts => parts.checking, { checkEntries: 0, entriesUnchecked: 1, checkBases: 1, makeRoom: 1 })
      .of<SessionFoldSavingCalls>(parts => parts.saving, { unsavedFolds: 0, onUnsavedFold: 1 })
      .of<SessionPastCalls>(parts => parts.past, { snapshotAt: 1, branchBaseAt: 1 }))
  }

  constructor(options: LogSessionOptions) {
    this.#parts = sessionParts(options)
  }

  /** A session that first restores what its store holds (entries, outbox, authority, keys). */
  static async open(options: LogSessionOptions): Promise<LogSession> {
    // Both compile asynchronously here, never on the first check
    await Promise.all([preloadMLDSA65(), preloadStateTree(), preloadRights(), ...options.orderingKey === undefined ? [] : [ordering()]])
    const session = new LogSession(options), { orderingKey, lanes, life, keys, standing, judging, members } = session.#parts
    if (orderingKey !== null) await lanes.ordering_()
    if (lanes.ordersCode_ !== null) await lanes.readyOrders_()
    await life.restore_()
    keys.keepOwn()
    // A page that loses its connection right after can still write. Nothing waits for this
    Promise.all([authoring(), contentProbe()]).catch(() => undefined)
    const { begins_: begins } = standing
    if (begins !== null) await judging.takeEntries_(AUTHORITY_DOMAIN, begins, 'peer', { keys: begins.flatMap(({ keys: given }) => given) })
    // What was final before is so from the start
    await members.loaded()
    return session
  }

  /** What this session paid since it opened: content fetched, guest runs, steps by basis, folds. */
  costs(): SessionCostSnapshot { return this.#parts.meter.snapshot() }
  get logId(): string { return this.#parts.logId }
  get identity(): LogPrincipalIdentity { return this.#parts.identity }
  get orderingKey(): OrderingKey | null { return this.#parts.orderingKey }
  get seatSecrets(): SeatSecrets { return this.#parts.seatSecrets }
  get keys(): LogKeys { return this.#parts.keys }
  get interests(): TopicAffinityController { return this.#parts.interests }
  get keyOf(): KeyOf { return this.#parts.keyOf }
}
