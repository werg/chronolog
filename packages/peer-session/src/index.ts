// Heavy builtins load lazily: providers, the device runtime, their state and progress
export { createBuiltinRuntime, fetchWasmModule, instantiateSqliteBuiltin, sqliteProvider, SQLITE_PROVIDER_ID, type CreateBuiltinRuntimeOptions, type SqliteProviderSource } from './builtin-providers.js'
export { BuiltinRuntime, PROVIDED_BUILTINS, isProvidedBuiltin, type BuiltinProvider, type BuiltinProgress, type BuiltinLoadContext, type RuntimeLoadState, type RuntimeLoadPhase, type RuntimeLoadReason, type ProvidedBuiltin } from '@chronolog/materializer/builtin-runtime'
export {
  getDefaultVerifierJetRegistry, VerifierJetRegistry, setDefaultVerifierJetRegistry,
  type JetDivergenceRecord, type VerifierJetRegistryDiagnostics, type VerifierJetRegistryOptions,
} from '@chronolog/kernel'
export * from './definition.js'
export * from '@chronolog/authority'
// The fact kernel, Prolly trees and Datalog, from this one entry (the portable authority codec carries none of them).
export * from '@chronolog/prolly'
export * from '@chronolog/kernel'

/**
 * Process-wide Chronolog performance counters (`vm.*` invocations and verify memo hits,
 * `session.open.*`, `kernel.*` timings, `envelope.decrypt`, ...) for diagnostics and benches.
 * Read them in the realm that runs the session (its Worker).
 */
export { perfCounters, resetPerfCounters, type KeyHex, type PrincipalId } from '@chronolog/canonical'
export {
  bytesToHex,
  canonicalJson,
  hexToBytes,
  normalizeJsonValue,
  DEFAULT_RUNTIME_MANIFEST,
  DEFAULT_GENESIS_LIMITS,
  CHRONOLOG_VERSION,
  CHRONOLOG_PROTOCOL,
  PROTOCOL_MISMATCH_CLOSE,
  protocolMismatch,
  CHRONOLOG_RUNTIME_INFO,
  isValidSemver,
  parseSemver,
  compareSemver,
  checkRuntimeManifestCompatibility,
} from '@chronolog/protocol'
export type { OwnVote } from './own-votes.js'
export type {
  ChronologRuntimeInfo,
  ParsedSemver,
  RuntimeCompatibilityResult,
  EventPayload,
  JsonValue,
  RuntimeManifest,
  TopicUpdate,
} from '@chronolog/protocol'
export { preloadProcesses } from './log-session-derivations.js'
export { STANDARD_MODULE_IMPORTS, standardModulesIn, standardProgramSource } from '@chronolog/materializer/std-modules'
export { createWorkerReducerHost, WorkerReducerHost, HOST_READS, type HostRead, type HostReadContext, type HostReadKind, type HostReadPayloads, type HostReadReply, type ReducerHost, type ReducerPoolStats, type ReducerSandbox, type ReducerWorkerEndpoint, type WorkerReducerHostOptions } from '@chronolog/materializer/reducer-host'
export { defaultReducerHost, setDefaultReducerHost } from './reducer-host-default.js'
export type { FramedPeerConnection, PeerLiveLane } from '@chronolog/records'
export * from './live-view.js'
export { openPictures, pictureView, picturesInOrder, takePictures, PICTURE_FORMAT, PICTURE_MAX_BYTES, type Picture, type PictureAnswer, type PictureGap, type PictureQuestion, type PictureSet } from './picture.js'
export * from './view-store.js'
export { provideQuickJsWasm } from '../../materializer/src/quickjs-source.js'
export { votesTopics, votesBinding } from './votes-binding.js'
export * from './tools.js'
export type * from './content.js'
export {
  createWrapKeyPair,
  importWrapPrivateKey,
  KEY_BOX_SUITE_MLKEM,
  type WrapKeyPair,
  type KeyBoxSuite,
} from './wrap-keys.js'
export type { MerkleDbDiff } from '@chronolog/records'
export { verifyMLDSA65Sync } from '@chronolog/crypto'

export {
  MemoryBytesStore,
  computeCasHash,
  casRef,
  parseCasRef,
  tryParseCasRef,
  computeBlobDagHash,
  sha1Bytes,
  sha1Hex,
  contentListNodes,
  contentResourceHashes,
  openContentList,
  readBlobDag,
  gitBlobHash,
  gitBlobHashBytes,
  gitTreeHashFromFiles,
  encodeGitCommitPayload,
  computeGitCommitSha1,
  type BytesStore,
  type CasPartition,
  type PutPackageInput,
  type ChronologPackageNode,
  type ChronologTreeNode,
  type ChronologDerivationNode,
  type GitFileMode,
  type GitSpecialFileMode,
  type GitIdentity,
  type GitCommitHashInput,
} from '@chronolog/records'

/** workerd compiles no wasm at run time: import this package's `mldsa65.wasm` and install it before any signature. */
export { installMLDSA65Module, preloadMLDSA65 } from '@chronolog/protocol'
export { stateRootOf, type StateRef } from './domain-tree.js'
export { installStateTree, preloadStateTree } from '@chronolog/state-tree'
/**
 * Install every static `WebAssembly.Module` a host that cannot compile WebAssembly at run time
 * (such as Cloudflare Workers) needs in one call, replacing separate `installMLDSA65Module`,
 * `installStateTree`, `installRights`, and `provideQuickJsWasm` calls.
 */
export function installWorkerdWasm(modules: {
  readonly mldsa65?: WebAssembly.Module
  readonly stateTree?: WebAssembly.Module
  readonly rights?: WebAssembly.Module
  readonly quickjs?: WebAssembly.Module | (() => WebAssembly.Module | Promise<WebAssembly.Module>)
}): void {
  if (modules.mldsa65 !== undefined) installMLDSA65ModuleForWorkerd(modules.mldsa65)
  if (modules.stateTree !== undefined) installStateTreeForWorkerd(modules.stateTree)
  if (modules.rights !== undefined) installRightsForWorkerd(modules.rights)
  if (modules.quickjs !== undefined) {
    const qjs = modules.quickjs
    provideQuickJsWasmForWorkerd(typeof qjs === 'function' ? () => Promise.resolve(qjs()) : () => Promise.resolve(qjs))
  }
}
import { installMLDSA65Module as installMLDSA65ModuleForWorkerd } from '@chronolog/protocol'
import { installStateTree as installStateTreeForWorkerd } from '@chronolog/state-tree'
import { installRights as installRightsForWorkerd } from '@chronolog/authority/rights'
import { provideQuickJsWasm as provideQuickJsWasmForWorkerd } from '../../materializer/src/quickjs-source.js'
/** The module that says who may do what (`rights.wasm`): installed the same way. */
export { installRights, preloadRights } from '@chronolog/authority/rights'
export { SIGNING_ALGORITHM, SIGNING_CONTEXT, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, MLDSA65_SEED_BYTES, isSigningPublicKeyHex, isSignatureHex, generateSigningKeyPair, importSigningPrivateKey, exportSigningPrivateKey, importSigningPublicKey, signingPublicKey, destroySigningPrivateKey, signMLDSA65, verifyMLDSA65, signMLDSA65Sync, mldsa65PublicKeyFromSeedSync, type SigningPrivateKey, type SigningKeyPair } from '@chronolog/protocol'

export { MLKEM_PUBLIC_KEY_BYTES, MLKEM_SEED_BYTES, MLKEM_ENCAPSULATED_KEY_BYTES, generateMlKemKeyPair, mlkemPublicKeyFromSeed, hpkeSealBase, hpkeOpenBase } from '@chronolog/crypto'
export * from './application-binding.js'

// Page logs: the service, sessions, programs, the authority view and index, the session store and applications
export * from './log-session.js'
export {
  LAW_CHECKER_FORMAT,
  MAX_BIND_LAWS,
  MAX_LAW_ARG_BYTES,
  MAX_LAW_ARGS,
  MAX_LAW_ASK_BYTES,
  MAX_LAW_CHECKER_STEPS,
  MAX_LAW_CHECKERS,
  MAX_LAW_REASON_BYTES,
  isLaw,
  isLawChecker,
  isLawShown,
  lawClaimMessage,
  lawCommit,
  lawId,
  lawProofKey,
  lawRefuteMessage,
  lemmaProgramId,
  putLawChecker,
  readLawChecker,
  shownId,
  signLawClaim,
  signLawRefutation,
  verifyLawClaim,
  verifyLawRefutation,
  type Law,
  type LawChecker,
  type LawCheckerStep,
  type LawClaim,
  type LawConviction,
  type LawPolicy,
  type LawProofCheck,
  type LawProofCheckInput,
  type LawProofCheckResult,
  type ShownRecord,
} from './laws.js'
export {
  LogService,
  SIGNAL_RING_SIZE,
  SIGNAL_TTL_MS,
  createLogAuthorityCache,
  contentOfLog,
} from './log-service-runtime.js'
export { publicNames, type PublicName } from './public-name.js'
export { restoreLog, type LogHistorySource } from './log-restore.js'
export { BATCH_LIMITS, BatchInterfaceUnknownError, batchConfig, putGenesis, type BatchBindingConfig, type BatchQuery, type PlaceBelow, type TakeChanges } from './batch-config.js'
export type { BatchAdopted, BatchAdoptStep, BatchBefore, BatchBound, BatchChanges, BatchContext, BatchHeld, BatchLimits, BatchPlace, BatchPlaceToGoOn, BatchRefused, BatchRow, BatchStarted } from '@chronolog/materializer/batch-program'
export * from './log-programs.js'
export * from './log-authority-view.js'
export * from './authority-index.js'
export * from './log-session-store.js'
export * from './log-application.js'
export { InlineGroups, type Filling, type SaidEnough, type SaidRule, type SaidWay, type SaidWho } from './inline-groups.js'
export { agree, approvedFirst, onlyHere, ruleStatement, ruleStatements, ruleWarnings, type DecidingWay, type PeopleThere, type RuleParams, type WhoDecides } from './log-session-rules.js'
export { approvalByProposal, type ApprovalByProposal } from './approval-by-proposal.js'
export type { AskedFirst } from './session-approvals.js'
export type { AlsoSigns, ApprovalAsk, ApprovedEntry, ApprovedSigner, Approver } from './log-approver.js'
export { circlesLeftWithoutKeeper, isSealedCell, type Circle, type Circles, type CircleAssertion, type LogCircle, type SealedCell } from './circles.js'
export { DEFAULT_REBASE_ON, MAX_REBASES, type LogRefusal } from './log-own-writes.js'
export { overBudget, type SessionCostName, type SessionCostSnapshot, type SessionCosts } from './log-costs.js'
export { DEFAULT_IDLE_PREFETCH_BUDGET, IDLE_PRIORITIES, MAX_IDLE_ALLOWANCE, type IdleHandle, type IdlePrefetchBudget, type IdlePriority } from './idle-prefetch.js'
export {
  TopicAffinityController,
  peerInterestsMatch,
  DEFAULT_BACKGROUND_FLUSH_MS,
  DEFAULT_BACKGROUND_FOLD_MS,
  MAX_INTEREST_TOPICS,
  MAX_INTEREST_TOPIC_CHARS,
  type TopicAffinityMode,
  type TopicAffinityOptions,
  type LogTopicInterestsApi,
} from './log-topic-affinity.js'
export {
  createTopicGroup,
  createOrderedSignalLane,
  topicPresenceViewers,
  type CreateTopicGroupOptions,
  type OrderedSignalLane,
  type OrderedSignalLaneOptions,
  type TopicGroup,
  type TopicGroupInterestsSurface,
  type TopicGroupPresenceSurface,
  type TopicGroupSession,
  type TopicGroupSignalFrame,
  type TopicGroupSignals,
  type TopicGroupSignalsSurface,
} from './log-topic-group.js'
export { LogDemand, type DemandHooks, type DemandLease, type DemandTarget, type VerifyResult } from './log-demand.js'
export { PREVIEW_MAX_BYTES, previewsOf, type LogPreview, type PreviewAttachment } from './log-previews.js'
export { CONTENT_PROGRESS_INTERVAL_MS, type ContentProgress } from './log-content-progress.js'
export { LogSignals, LogPresence, linkDigestOf, signalMember, signalMemberDevice, type LogSignalsHost, type LogSignalRoute, type LogPresenceMember } from './log-signals.js'
export { signLogSignalFrame, verifyLogSignalFrame, decodeLogSignalFrame, LogSignalFrameError, LogSignalAuthorUnknownError, LOG_SIGNAL_FRAME_DOMAIN, LOG_SIGNAL_MAX_FRAME_BYTES, LOG_SIGNAL_MAX_TTL_MS, type LogSignalFrame, type LogSignalBody } from './log-signal-frame.js'
export type { PeerFactStats } from './log-peer-facts.js'
import type { reconcilePeerSessions as reconcileSessions } from './log-peer-facts.js'
/** Give two sessions what each of them lacks of the other's, without a service: once both have the same. */
export const reconcilePeerSessions = async (...sessions: Parameters<typeof reconcileSessions>): ReturnType<typeof reconcileSessions> => (await import('./log-peer-facts.js')).reconcilePeerSessions(...sessions)
export * from './log-branch.js'
export * from './live-topic.js'
// Types: the code loads with its first use, the ways in from `@chronolog/peer-session/entrance`
export type * from './log-sql-branch.js'
export type * from './semantic.js'
export type { LogJoin } from './log-entrance.js'
export type { RecoveryNumber } from './log-recovery.js'
export type { RecoveryGuardianSpec } from './recovery-shares.js'
export { seatSecretsIn } from './seat-secrets.js'
export { standingOf, type LogStanding, type StandingGuard, type StandingRecovery } from './authority-standing.js'
export type {
  EffectReleasePage,
  EffectReleaseRequest,
  EffectReleaseResult,
  EffectSettlement,
  EffectSource,
  LogEffectReader,
  LogSessionEffects,
  SessionEffectsOptions,
  VerifiedEffectRelease,
} from './effect-release.js'
export type {
  LogEffectDeliveryPass,
  EffectDeliveryRecord,
  EffectDispatchRequest,
  EffectLookup,
  EffectReceipt,
  EffectSink,
  EffectSinkContract,
} from './effect-delivery.js'
export type { Stated } from './authority-acting.js'
export {
  approverKey, authorityPrincipals, capable, confirmersOf, endsOf, entersNamed, epochReaderExpired, groupAdmits, guestLimitsOf,
  historyRetentionOf, isAgentAccount, isHostedAccount, isJoined, isMember, keyringKind, mayAgree, mayRestore, membersOf, opensWrites, orderingKeys,
  ordersDomain, pageRoleOf, rulesOf, seatDevices, signsAs, stopsVoting, validatesFor, voterName, votersFrom, waitsToEnter, type Confirmers,
} from './authority-asked.js'
export {
  acceptedBy, acceptMessage, agentKeyOf, canDecideDerivation, credentialNote, credentialOf, guestContentStanding, guestMaySignal, guestNameNote, guestStanding, introducing,
  isBannedSigner, joinAttestationMessage, laterSignedInGuest, pageOpensTo, signedInAs, signedInGuestMaySignal, signedInGuestOf,
  signInviteRedeem, signJoinAttestation, visitorOf, vouches, type GuestEntry, type SignedInGuest,
} from './authority-credentials.js'
export { AGENT_ACCOUNT } from './asked-right.js'
export { inviteToken, lettingIn, readInviteToken, type Gift } from './authority-lets-in.js'
export {
  applyAuthorityEntry, assertionOf, createAuthorityEntry, holdsOrder, isReadRefused, mayRemove, needsMore, replayAuthority, said, setsMore, setsOrder,
  signHostRequest, turnsPage, verifyHostRequestSignature, type AuthoredEntry, type FoldsOnto, type HostRequestAction, type SignedHostRequest,
} from './authority-fold.js'
export { beginsUnder, builtinRefusal, interpreterRefusal, registryAt } from './authority-names.js'
export {
  admissionKey, admissionOf, ASKED_ANEW_MS, AuthorityRegisters, cameInThrough, displayNameKey, domainFactKey, domainFinalityAt, domainPrivacyAt, domainSourceKey, domainUsesAt,
  earlierBindings, epochsByNumber, factsNamedIn, founderPower, genesisGroupsProblem, genesisPowersProblem, genesisRulesProblem, givesWord, groupMemberKey, inviteAccountDigest, lawCommitsAt,
  lawPolicyAt, lawShownAt, MAX_BALLOTS, MAX_JOIN_REQUESTS_PER_ACCOUNT, MAX_PROPOSAL_TTL_MS, MAX_PROPOSALS, MAX_PROPOSALS_BELOW,
  MAX_PROPOSALS_PER_ACCOUNT, MAX_RECOVERY_REQUESTS, memberIndex, oldestFirst, PROPOSAL_TTL_MS, proposalIdOf, RECOVERY_REQUEST_TTL_MS,
  recoveryShareCount, sealsAt, shownAt, withheldFrom, type AdmissionRegister, type AgentRegister, type AuthorityApplyResult, type AuthorityRegistersRecord, type AuthorityRejected,
  type AuthorityRejection, type BindRegister, type DeputyRegister, type FillRegister, type FinalitySegment, type GroupEpochRegister,
  type GroupMemberRegister, type InviteRegister, type JoinRequest, type KeyRegister, type KeyringOwner, type LogGuardiansRegister, type PrivacySegment,
  type ProposalBallot, type ProposalRegister, type RecoveryExchange, type RecoveryRequestRegister, type ReleaseRegister, type RemovedKey,
  type RemovedKeyring, type ReturnRegister, type RulesOrder, type SegmentMade, type SettingsOfTopic, type StopRegister, type Takeover, type UsesSegment,
  type WordsRegister,
} from './authority-registers.js'
export { authorityStateOf, type AuthorityState } from './authority-rights.js'
export {
  DEFAULT_HISTORY_RETENTION, type AdmittedAs, type AgentKey, type AgentSignIn, type AuthorityAssertion, type AuthorityGenesis, type GenesisGroup, type HistoryRetention,
  type JoinAttestation, type JoinAttestationBody, type LogGuardian, type LogGuardiansConfig, type ReleaseFile, type Removed, type SealedRecoveryShare,
  type SignersRule, type WithdrawnRequest, type WithdrawnSealings,
} from './authority-statements.js'
export {
  canonicalOrgGroups, DEFAULT_GUEST_LIMITS, deviceSubjectOf, isBindConfig, isKeyringScope, isProposable, isStringRecord, MAX_ATTESTED_GROUPS,
  MAX_BIND_TOPICS, parseGuestLimits, parseHistoryRetention, principalOfSubject, SIGN_INS, validDisplayName, validOrgGroups,
} from './authority-values.js'
export type { RegistryKind, RegistrySegment } from './program-registry.js'
export { AUTHORITY_DOMAIN } from '@chronolog/canonical'
export { can, capsOf, holdersOf, holdsWithin, lacksOf, onlyOf, viaOf, withinUntil } from './authority-rights.js'
export { bindingProgramHash, programBytes, releaseBytes, releaseDigest } from './named-bytes.js'
export * from './program-registry.js'
export * from './negentropy-index.js'
export * from '@chronolog/derivations'

export {

  evaluateLogAuthority, compareAuthored,
} from './log-entries.js'
export * from './log-anchors.js'
// The `settled-sequence` lane: policies, batches and certificates (docs/SOVEREIGN_DOMAINS.md §2, §3)
export { sequencerPolicy, bftPolicy, crashQuorumPolicy, isSequencePolicy, sequencePolicyProblem, sequenceMembers, sequenceQuorum, sequenceGenesis, sequenceGenesisHead,
  sequenceBatchDigest, sequenceHeader, sequenceHeaderDigest, sequenceHeaderProblem, sequenceIdsRoot, proveBatchId, batchIdAt, headerNamesIds, encodeSequenceHeader, sequenceCommitteeId, sequenceId, certificateProblem, certificateSigners, signSequencerCertificate, bftVoteMessage, crashCommitMessage, encodeQuorumProof,
  packCertificate, unpackCertificate, MAX_BATCH_FACTS, MAX_CERTIFICATE_BYTES, MAX_SEQUENCE_MEMBERS,
  type BatchState, type SequencePolicy, type SequenceKind, type SequenceMember, type SequenceBatch, type SequenceHeader, type SequenceCertificate, type SequenceChain, type PackedCertificate, type MemberSignature } from './settled-sequence.js'
export { AuthorityRoots, authorityRoot, programsRoot } from './authority-roots.js'
export { idOfKey, keysBeside, type KeyOf, type WholeKey, wholeKeys } from './log-keys.js'
export type { TakeOptions, WholeEntry } from './entry-log.js'
export type { AudienceRegister, CohortRegister, SeatRegister } from './authority-seats.js'
export { checkNamedRight } from './check-named-right.js'
export { signRight, type NamedRight } from './shown-rights.js'
export { applySigners, genesisSigners, type GenesisSigners, type SignersAssertion } from './authority-signers.js'
export { SeatSecrets, type SeatSecret } from './seat-secrets.js'
export type { GivenUp } from './contact-clock.js'
export type { HeaderCheck, SequenceConflict, SequenceWait } from './sequence-runtime.js'
import type { checkSequenceHeader as checkHeader } from './sequence-runtime.js'
/** Whether a proof certifies a batch's header, from these bytes alone (docs/SOVEREIGN_DOMAINS.md §7). */
export const checkSequenceHeader = async (...args: Parameters<typeof checkHeader>): ReturnType<typeof checkHeader> => (await import('./sequence-runtime.js')).checkSequenceHeader(...args)
// How an authority fact names a policy (the `order` of `settings`)
export { finalityBinding } from './domain-records.js'
// The votes of this device's key on a domain, one chain

export { instantiateLocalMigrationDerivation, type LocalMigrationDerivation, type MigrationProgramSpec } from './binding-sync.js'
export type { FollowedLine, SaidRelease } from './release-lines.js'
export {
  ACK_OUTBOX,
  APPLY_OUTBOX,
  outboxPurposeContext,
  outboxReceiverKey,
  parseOutboxReceiverKey,
  type OutboxEmission,
  type OutboxRow,
  type OutboxTarget,
} from '@chronolog/kernel'
// A session does all of this itself (messages between domains, `readExport`, `sqlJoin`), and loads it when it is first needed
export type { OutboxAckResult, OutboxCourierResult } from './outbox-courier.js'
export type { OutboxScheduleInfo } from './outbox-pending.js'
export type { ExportCacheStats } from './domain-exports.js'
export type { SqlJoinCacheStats, SqlJoinResult, SqlJoinSources } from './sql-join.js'
