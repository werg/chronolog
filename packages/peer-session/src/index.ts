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
export { perfCounters, resetPerfCounters } from '@chronolog/canonical'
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
export {
  splitSecret,
  combineShares,
  verifyMLDSA65Sync,
  type ShamirShare,
} from '@chronolog/crypto'

export {
  MemoryBytesStore,
  computeCasHash,
  casRef,
  parseCasRef,
  tryParseCasRef,
  computeBlobDagHash,
  sha1Bytes,
  sha1Hex,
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
export { BATCH_LIMITS, BatchInterfaceUnknownError, batchConfig, putGenesis, type BatchBindingConfig, type BatchQuery } from './batch-config.js'
export type { BatchBound, BatchChanges, BatchLimits, BatchRow } from '@chronolog/materializer/batch-program'
// Offline finality certificates (`chronolog-finality-certificate/v3`); the segment type is renamed
// beside the authority's `FinalitySegment` register entry
export { FINALITY_CERTIFICATE_FORMAT, validateFinalityCertificate, encodeFinalityCertificate, decodeFinalityCertificate, putFinalityCertificate,
  finalityCertificateRef, readFinalityCertificate, putDecidedSet, readDecidedSet, putHeldFacts, readHeldFacts, anchorQuorumBinding,
  verifyFinalityCertificate, createFinalityCertificate, createSequenceFinalityCertificate, certifyDomain, finalityExclusionCommitment,
  type FinalityCut, type FinalitySegment as FinalityCertificateSegment, type FinalityCertificate, type FinalityHeldFact, type FinalityQuotaPeer, type FinalityVerdict } from './finality-certificate.js'
export * from './log-programs.js'
export * from './log-authority-view.js'
export * from './authority-index.js'
export * from './log-session-store.js'
export * from './log-application.js'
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
export { LogPeerMesh, overlayDistances, DEFAULT_MAX_GROUP_NEIGHBOURS, DEFAULT_MAX_LINKS, DEFAULT_DIAL_CONCURRENCY, type LogPeerMeshHost } from './log-peer-mesh.js'
export { reconcilePeerSessions, PeerFactLink, decodePeerFactMessage, encodePeerFactMessage, type PeerFactMessage, type PeerFactStats, type PeerFactLinkOptions } from './log-peer-facts.js'
export * from './log-branch.js'
export * from './log-sql-branch.js'
export * from './log-recovery.js'
export * from './log-entrance.js'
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
export {
  createEffectDeliverySupervisor,
  createTransactionalEffectSink,
  type LogEffectDeliveryPass,
  type EffectDeliveryRecord,
  type EffectDispatchRequest,
  type EffectLookup,
  type EffectReceipt,
  type EffectSink,
  type EffectSinkContract,
} from './effect-delivery.js'
export * from './datalog-authority.js'
export * from './program-registry.js'
export * from './delegation-import.js'
export * from './negentropy-index.js'
export * from '@chronolog/derivations'

export * from './release-track.js'
export * from './release-observation.js'
export * from './channel-follower.js'
export {

  type ExportedViewCut, type ExportedViewCutAuth, type ExportedViewCutQuorumAuth, type ExportedViewCutObservationAuth,
  type QuorumState, type QuorumRotationCert,
  signExportedViewCut, verifyExportedViewCut,
  canonicalQuorumState, signQuorumRotationCert, verifyQuorumRotationCert, verifyQuorumRotationChain,
  signExportedViewCutQuorum, createExportedViewCutObservation, verifyExportedViewCutQuorum, isWellFormedObservationCut,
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
export { checkNamedRight, signRight, type NamedRight } from './shown-rights.js'
export { applySigners, genesisSigners, type GenesisSigners, type SignersAssertion } from './authority-signers.js'
export { SeatSecrets, type SeatSecret } from './seat-secrets.js'
export type { GivenUp } from './contact-clock.js'
export { checkSequenceHeader, type HeaderCheck, type SequenceConflict, type SequenceWait } from './sequence-runtime.js'
// How an authority fact names a policy (`domain_finality`'s `verifier`)
export { finalityBinding } from './domain-records.js'
// The votes of this device's key on a domain, one chain
export { OwnVotes, type OwnVote, type OwnVotesHost, type OwnVotesOptions, type SayVote } from './own-votes.js'
// A member of a `bft-qc` or `crash-quorum` committee (docs/CONSENSUS_ENGINES.md): the driver loads when a device takes its seat
export { ProtocolStepJournal, type LastSigned, type SigningPlace } from '@chronolog/materializer/protocol-step-journal'
export { joinCommittee, createCommitteeEngine, type CommitteeKind, type CommitteeMember, type CommitteeMemberOptions } from './sequence-member.js'
export type { AppStateMismatch, CommitteeClock, CommitteeTiming, CommitteeWaiting, MemberEquivocation, SequenceCommitteeStatus } from './sequence-committee.js'
export { PageObservations, PageOutbox, PageFollower, PAGE_OUTBOX_TOPIC, PAGE_OUTBOX_PROGRAM, pageConsentProjection, type PageExport, type PageConnection, type PageObservationState } from './log-observations.js'

export { instantiateLocalMigrationDerivation, type LocalMigrationDerivation } from './release-migration.js'
