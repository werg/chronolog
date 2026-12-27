// Heavy builtins load lazily: providers, the device runtime, their state and progress
export { createBuiltinRuntime, fetchWasmModule, sqliteProvider, SQLITE_PROVIDER_ID, type CreateBuiltinRuntimeOptions, type SqliteProviderSource } from './builtin-providers.js'
export { BuiltinRuntime, PROVIDED_BUILTINS, isProvidedBuiltin, type BuiltinProvider, type BuiltinProgress, type BuiltinLoadContext, type BuiltinContent, type BuiltinUse, type BuiltinTopicUse, type RuntimeLoadState, type RuntimeLoadPhase, type RuntimeLoadReason, type ProvidedBuiltin, type MachineBuiltinDriver } from '@chronolog/materializer/builtin-runtime'
export {
  detectHostJetAbi, getDefaultJetRegistry, JET_MANIFEST_FORMAT, JetRegistry, parseJetManifest, setDefaultJetRegistry,
  type ChronologJet, type JetAbi, type JetDivergenceRecord, type JetManifest, type JetOutcome, type JetRegistryDiagnostics, type JetRegistryOptions, type QuarantinedJetInfo,
} from '@chronolog/kernel'
export * from './definition.js'
export * from './device.js'
export * from '@chronolog/authority'
// The fact kernel, Prolly trees and Datalog, from this one entry (the portable authority codec carries none of them).
export * from '@chronolog/prolly'
export * from '@chronolog/datalog'
export * from '@chronolog/kernel'

/**
 * Process-wide Chronolog performance counters (`vm.*` invocations and verify memo hits,
 * `session.open.*`, `kernel.*` timings, `envelope.decrypt`, ...) for diagnostics and benches.
 * Read them in the realm that runs the session (its Worker).
 */
export { perfCounters, resetPerfCounters, type KeyHex, type PrincipalId } from '@chronolog/canonical'
export {
  bytesToHex,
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
export * from './view-store.js'
export { VOTES_TOPICS, votesBinding } from './votes-binding.js'
export * from './event-forwarder.js'
export * from './checkpoint.js'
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
export { SIGNING_ALGORITHM, SIGNING_CONTEXT, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, MLDSA65_SEED_BYTES, isSigningPublicKeyHex, isSignatureHex, generateSigningKeyPair, importSigningPrivateKey, exportSigningPrivateKey, importSigningPublicKey, signingPublicKey, destroySigningPrivateKey, signMLDSA65, verifyMLDSA65, signMLDSA65Sync, mldsa65PublicKeyFromSeedSync, type SigningPrivateKey, type SigningKeyPair } from '@chronolog/protocol'

export { MLKEM_PUBLIC_KEY_BYTES, MLKEM_SEED_BYTES, MLKEM_ENCAPSULATED_KEY_BYTES, generateMlKemKeyPair, mlkemPublicKeyFromSeed, hpkeSealBase, hpkeOpenBase } from '@chronolog/crypto'
export * from './application-binding.js'

// Page logs: the service, sessions, programs, the authority view and index, the session store and applications
export * from './log-session.js'
export { publicNames, type PublicName } from './public-name.js'
export { restoreLog, type LogHistorySource } from './log-restore.js'
export { BATCH_LIMITS, BatchInterfaceUnknownError, batchConfig, putGenesis, type BatchBindingConfig, type BatchQuery } from './batch-config.js'
export type { BatchAdopted, BatchAdoptStep, BatchBefore, BatchBound, BatchChanges, BatchContext, BatchLimits, BatchPlace, BatchPlaceToGoOn, BatchRefused, BatchRow, BatchStarted } from '@chronolog/materializer/batch-program'
export * from './log-programs.js'
export * from './log-authority-view.js'
export * from './authority-index.js'
export * from './log-session-store.js'
export * from './log-application.js'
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
export type { LogJoin } from './log-entrance.js'
export type { RecoveryNumber } from './log-recovery.js'
export type { RecoveryGuardianSpec } from './recovery-shares.js'
export { seatSecretsIn } from './seat-secrets.js'
export { standingOf, type LogStanding, type StandingGuard, type StandingRecovery } from './authority-standing.js'
export {
  createSessionEffects,
  readSessionEffects,
  type EffectReleasePage,
  type EffectReleaseRequest,
  type EffectReleaseResult,
  type EffectSettlement,
  type EffectSource,
  type LogEffectReader,
  type LogSessionEffects,
  type SessionEffectsOptions,
  type VerifiedEffectRelease,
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
export * from './datalog-authority.js'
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
export type { AudienceQuestion, AudienceRegister, CohortRegister, SeatRegister } from './authority-seats.js'
export { checkNamedRight } from './check-named-right.js'
export { signRight, type NamedRight } from './shown-rights.js'
export { applySigners, genesisSigners, type GenesisSigners, type SignersAssertion } from './authority-signers.js'
export { SeatSecrets, type SeatSecret } from './seat-secrets.js'
export type { GivenUp } from './contact-clock.js'
export type { HeaderCheck, SequenceConflict, SequenceWait } from './sequence-runtime.js'
import type { checkSequenceHeader as checkHeader } from './sequence-runtime.js'
/** Whether a proof certifies a batch's header, from these bytes alone (docs/SOVEREIGN_DOMAINS.md §7). */
export const checkSequenceHeader = async (...args: Parameters<typeof checkHeader>): ReturnType<typeof checkHeader> => (await import('./sequence-runtime.js')).checkSequenceHeader(...args)
export {
  DEFAULT_MAX_ZK_PROOF_BYTES, DEFAULT_OPTIMISTIC_TIMING, MAX_ZK_PROOF_BYTES, OPTIMISTIC_FINALITY_PROFILE, PQ_STARK_PROOF_SYSTEMS, ZK_VALIDITY_FINALITY_PROFILE,
  OptimisticFinalityVerifier, ZkValidityFinalityVerifier, isOptimisticPolicy, isSovereignFinalityPolicy, isZkValidityPolicy,
  optimisticAssertionDigest, optimisticDisputeMessage, optimisticGenesisHead, optimisticPolicy, optimisticPolicyProblem, optimisticProposers,
  resolveZkValidityRegistryEntry, signOptimisticAssertion, signOptimisticDispute, sovereignFinalityBinding, sovereignFinalityPolicyProblem,
  verifyOptimisticAssertion, verifyOptimisticDispute, zkValidityPolicy, zkValidityPolicyProblem, zkValidityPublicInputsCommitment,
  type OptimisticAssertion, type OptimisticAssertionBody, type OptimisticDispute, type OptimisticDisputeBody, type OptimisticFaultKind,
  type OptimisticFinalitySnapshot, type OptimisticPolicy, type OptimisticPolicyOptions, type PqStarkProofSystem,
  type SovereignFinalityBinding, type SovereignFinalityPolicy, type SovereignMember,
  type ZkStarkProofChecker, type ZkValidityFinalitySnapshot, type ZkValidityPolicy, type ZkValidityPolicyOptions,
  type ZkValidityProof, type ZkValidityPublicInputs,
} from './finality-sovereign.js'
export {
  BACKUP_RESTORE_EQUIVOCATION_WARNING, IndexedDbStepJournal, MemoryStrictStepJournal, SeatKeyVault, StrictIndexedDbBytesStore, StrictMemoryBytesStore,
  acquireSingleTabSeatLock, checkPersistentSeatStorage, createMemorySeatLockProvider, seatLockName,
  type AcquireSingleTabSeatLockOptions, type IndexedDbStepJournalOpenOptions, type MemoryStrictStepJournalOpenOptions, type PersistentSeatStorageReport,
  type ProtocolStepJournalLike, type SeatKeyVaultOpenOptions, type SeatLockProvider, type SeatStorageManagerLike, type SeatStorageWarning,
  type SeatTabLockResult, type StrictIdbDatabaseLike, type StrictIdbFactoryLike, type StrictIdbObjectStoreLike, type StrictIdbOpenRequestLike,
  type StrictIdbRequestLike, type StrictIdbTransactionLike,
} from './browser-seat.js'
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
// A session does all of this itself (`deliverOutbox`, `ackOutbox`, `readExport`, `sqlJoin`), and loads it when it is first needed
export type { OutboxAckResult, OutboxCourierResult } from './outbox-courier.js'
export type { OutboxCourierOptions, OutboxScheduleInfo } from './outbox-pending.js'
export type { ExportCacheStats } from './domain-exports.js'
export type { SqlJoinCacheStats, SqlJoinResult, SqlJoinSources } from './sql-join.js'
