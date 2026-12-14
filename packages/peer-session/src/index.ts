import type { ApplicationDefinition } from './definition.js'
import type { CreateApplicationSessionOptions } from './runtime.js'
import type { ApplicationSession } from './session.js'
import type { queryFederatedSql as QueryFederatedSqlFn } from './sql-extensions.js'
import type { dryRunReducerUpgrade as DryRunReducerUpgradeFn } from './blind-host.js'

/** Passive import; actual storage and execution modules load only on explicit local open. */
export async function createApplicationSession<const D extends ApplicationDefinition = ApplicationDefinition>(
  options: CreateApplicationSessionOptions<D>,
): Promise<ApplicationSession<D>> {
  return (await import('./runtime.js')).createApplicationSession(options)
}

export type { CreateApplicationSessionOptions } from './runtime.js'
export type {
  ApplicationSession,
  SessionFacts,
  SessionCasNode,
  AdmissionScheduleEntry,
  SealsTopicState,
  SimulationResult,
  MemberRecord,
  GuardianMember,
  GuardiansConfig,
  RecoveryRequestRecord,
  KeyGroupState,
  KeyGroupEpoch,
  GroupMemberKeys,
  AdmissionMultisigInfo,
  AdmissionRoster,
  KeysTopicState,
  SealedRecipientBox,
  GroupSealedBox,
  CheckpointBootstrapSnapshot,
} from './session.js'
export type * from './session-types.js'
export { ObservationInputsRequiredError } from './observation-errors.js'
export type { SessionObservations, ObservationPacket, ObservationVerificationStep } from './observations.js'
export type { ObservationCertificate, ObservationProjection, VerifiedObservation } from '@chronolog/materializer'
export type { SnapshotDelta, SnapshotRejection, SnapshotTraceEvent } from './snapshot.js'
export type { KeyGroupTraceEvent, GroupVisibility, VisibleMember, InvitationCapsule, PrepareInvitationInput, ReceiveBridgeCapsule, DeviceBridgeCapsule } from './key-groups.js'
export { resolveTopicName, plainTopicName, groupsBindingName } from './topic-names.js'
export {
  MEMBER_POLICY_BINDING,
  MEMBER_POLICY_TOPIC_NAME,
  isAgentMember,
  isMemberSelector,
  isOwnerMember,
  matchesPolicy,
  memberAccount,
  memberPolicyOf,
  memberPolicyTopic,
  ownerAccountsOf,
  policyHolders,
  type MemberPolicy,
  type PolicyMember,
} from './group-policy.js'
export {
  assertSnapshotFsmInvariants,
  stepSnapshotFsm,
  type SnapshotFsmAction,
  type SnapshotFsmState,
} from './snapshot-fsm.js'
// Heavy builtins load lazily: providers, the device runtime, their state and progress
export { createBuiltinRuntime, fetchWasmModule, sqliteProvider, SQLITE_PROVIDER_ID, type CreateBuiltinRuntimeOptions, type SqliteProviderSource } from './builtin-providers.js'
export { BuiltinRuntime, PROVIDED_BUILTINS, isProvidedBuiltin, type BuiltinProvider, type BuiltinProgress, type BuiltinLoadContext, type BuiltinContent, type BuiltinUse, type BuiltinTopicUse, type RuntimeLoadState, type RuntimeLoadPhase, type RuntimeLoadReason, type ProvidedBuiltin, type MachineBuiltinDriver } from '@chronolog/materializer/builtin-runtime'
export {
  detectHostJetAbi, getDefaultJetRegistry, JET_MANIFEST_FORMAT, JetRegistry, parseJetManifest, setDefaultJetRegistry,
  type ChronologJet, type JetAbi, type JetDivergenceRecord, type JetManifest, type JetOutcome, type JetRegistryDiagnostics, type JetRegistryOptions, type QuarantinedJetInfo,
} from '@chronolog/kernel'
// Runtime derivation helpers live in './kernel' (they load the materializer); the passive index re-exports types only.
export type { DerivationVerification, DerivationSanction, DerivationVerificationOptions, PublicationDerivationInput } from './derivation-verification.js'
export type * from './operation.js'
export * from './operation-plan.js'
export * from './genesis.js'
export * from './forks.js'
export * from './sealed-boxes.js'
export * from './definition.js'
export * from './device.js'
export * from '@chronolog/authority'
// The fact kernel, Prolly trees and Datalog, from this one entry (the portable authority codec carries none of them).
export * from '@chronolog/prolly'
export * from '@chronolog/datalog'
export * from '@chronolog/kernel'

// Explicitly disambiguate shared fuel & crypto-size symbols across @chronolog/protocol, @chronolog/kernel, and @chronolog/datalog.
export { DEFAULT_COST_SCHEDULE, computeTotalFuel } from '@chronolog/kernel'
export type { CostSchedule, UsageVector } from '@chronolog/kernel'
export {
  DEFAULT_COST_SCHEDULE as DATALOG_DEFAULT_COST_SCHEDULE,
  computeTotalFuel as computeDatalogFuel,
} from '@chronolog/datalog'
/**
 * Process-wide Chronolog performance counters (`vm.*` invocations and verify memo hits,
 * `session.open.*`, `kernel.*` timings, `envelope.decrypt`, ...) for diagnostics and benches.
 * Read them in the realm that runs the session (its Worker).
 */
export { perfCounters, resetPerfCounters } from '@chronolog/canonical'
export { keyedMapEntries, keyedMapGet, keyedMapKeys, keyedMapPut, keyedMapDelete, keyedMapFrom, type KeyedMap } from '@chronolog/protocol'
export { INLINE_LOCKBOX_BYTES, LOCKBOX_BUCKET_FORMAT, LOCKBOX_GRANT_FORMAT, LOCKBOX_SET_FORMAT, readLockboxFromSet, resolveGrantedBox } from './lockbox-set.js'
export {
  bytesToHex,
  hexToBytes,
  encodeLogGenesis,
  decodeLogGenesis,
  genesisLogId,
  encodeSignedOperation,
  decodeSignedOperation,
  signOperationCore,
  verifySignedOperation,
  encodeEncryptedEnvelope,
  decodeEncryptedEnvelope,
  encryptedEnvelopeDigest,
  envelopeAad,
  envelopeMailboxSigningBytes,
  ANONYMOUS_AUTHOR,
  operationIdDigest,
  compareOperationOrder,
  isControlTopic,
  isApplicationTopic,
  DEFAULT_KEY_GROUP,
  CONTROL_FAMILIES,
  controlFamilyTopic,
  controlFamilyOf,
  controlFamilyGroupOf,
  type ControlFamily,
  privateGroupTopic,
  selfIdentifiedGroupOf,
  normalizeJsonValue,
  DEFAULT_RUNTIME_MANIFEST,
  DEFAULT_GENESIS_LIMITS,
  FUEL_POLICY_VERSION,
  MAX_CONTROL_OP_BYTES,
  CHRONOLOG_VERSION,
  CHRONOLOG_PROTOCOL_VERSIONS,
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
  TopicUpgradePolicy,
  EventPayload,
  FuelPolicy,
  LogGenesis,
  JsonValue,
  OperationAssumption,
  OperationAssumptionsConfig,
  OperationAttestation,
  OperationCore,
  OperationVisibility,
  ReducersConfig,
  RuntimeManifest,
  SignedOperation,
  EncryptedOperationEnvelope,
  TopicBinding,
  TopicUpdate,
} from '@chronolog/protocol'
export { STANDARD_MODULE_SOURCES, STANDARD_MODULE_IMPORTS } from '@chronolog/materializer/std-modules'
export { createWorkerReducerHost, WorkerReducerHost, type ReducerHost, type ReducerLane, type ReducerSandbox, type ReducerWorkerEndpoint, type WorkerReducerHostOptions } from '@chronolog/materializer/reducer-host'
export type { ApplicationPeerLink, ApplicationPeerConnectOptions, ApplicationPeerDiagnostics, ApplicationPeerLinkStats, ApplicationPeerLiveDiagnostics } from './network.js'
export type { FramedPeerConnection, PeerLiveLane } from '@chronolog/records'
export * from './live-view.js'
export * from './view-store.js'
export * from './event-forwarder.js'
export * from './checkpoint.js'
export * from './tools.js'
export * from './ergonomics.js'
export * from './guarded-tx.js'
export type * from './content.js'
export { createApplicationBackend } from './application-backend.js'
export { connectHttpSync, httpSyncFactId, HTTP_SYNC_SOURCE, stageHttpSyncFacts, type HttpSyncLink, type HttpSyncLinkOptions, type HttpSyncLinkResult } from './http-sync-link.js'
export { createApplicationOwner } from './session-owner.js'
export type * from './owner-types.js'
export {
  createWrapKeyPair,
  importWrapPrivateKey,
  KEY_BOX_SUITE_MLKEM,
  type WrapKeyPair,
  type KeyBoxSuite,
} from './wrap-keys.js'
export * from './multi-session.js'
export type {
  FederatedSqlSource,
  SqlBranch,
  SqlBranchDiff,
  SqlBranchProposal,
  TableRowDiff,
} from './sql-extensions.js'
export type { MerkleDbDiff } from '@chronolog/records'
export {
  splitSecret,
  combineShares,
  deriveEpochMailboxKeyPair,
  verifyMLDSA65Sync,
  KEY_TREE_SUITE_MLKEM,
  buildTreeEpochUpdate,
  openTreeEpoch,
  writeKeyTreeToCas,
  readKeyTreeFromCas,
  type KeyTreeSuite,
  type KeyTreeEpochPayload,
  type KeyTreeDagRootNode,
  type KeyTreeSubtreeNode,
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
export type {
  DryRunReducerUpgradeOptions,
  DryRunReducerUpgradeResult,
} from './blind-host.js'

/** Lazy passive wrapper so importing @chronolog/peer-session never eagerly pulls QuickJS. */
export async function dryRunReducerUpgrade(
  ...args: Parameters<typeof DryRunReducerUpgradeFn>
): ReturnType<typeof DryRunReducerUpgradeFn> {
  return (await import('./blind-host.js')).dryRunReducerUpgrade(...args)
}

/** Lazy passive wrapper so importing @chronolog/peer-session never eagerly pulls sqlite-cas WASM. */
export async function queryFederatedSql(
  ...args: Parameters<typeof QueryFederatedSqlFn>
): ReturnType<typeof QueryFederatedSqlFn> {
  return (await import('./sql-extensions.js')).queryFederatedSql(...args)
}

/** workerd compiles no wasm at run time: import this package's `mldsa65.wasm` and install it before any signature. */
export { installMLDSA65Module } from '@chronolog/protocol'
export { SIGNING_ALGORITHM, SIGNING_CONTEXT, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, MLDSA65_SEED_BYTES, isSigningPublicKeyHex, isSignatureHex, generateSigningKeyPair, importSigningPrivateKey, exportSigningPrivateKey, importSigningPublicKey, signingPublicKey, destroySigningPrivateKey, signMLDSA65, verifyMLDSA65, signMLDSA65Sync, mldsa65PublicKeyFromSeedSync, type SigningPrivateKey, type SigningKeyPair } from '@chronolog/protocol'

export { MLKEM_PUBLIC_KEY_BYTES, MLKEM_SEED_BYTES, MLKEM_ENCAPSULATED_KEY_BYTES, generateMlKemKeyPair, mlkemPublicKeyFromSeed, hpkeSealBase, hpkeOpenBase } from '@chronolog/crypto'
export { followObservation } from './sharing.js'

export type { SessionOutbox, OutboxMessageInput } from './outbox.js'
export { sealOutboxBatch, openOutboxMessage } from '@chronolog/crypto'

export type {SessionAuthority} from './authority.js'
export {
  AUTHORITY_PROGRAM_REF, AUTHORITY_INTERPRETATION_REF, OUTBOX_PROGRAM_REF,
  authorityCommandId, authorityPolicyOf, outboxPolicyOf,
  normalizeAuthorityCommand, normalizeAuthorityQuery, normalizeAuthorityPolicy, normalizeOutboxPolicy,
  type AuthorityCommand, type AuthorityQuery, type AuthorityPolicy,
} from '@chronolog/protocol'
export {
  createCrossLogWatcher,
  type CrossLogWatchMode,
  type CrossLogWatchPhase,
  type CrossLogHint,
  type CrossLogCheckResult,
  type CrossLogSourceSpec,
  type CrossLogSourceState,
  type CrossLogWatcherOptions,
  type CrossLogWatcher,
} from './cross-log.js'


export * from './application-binding.js'

// Unified LogService, LogSession, Datalog authority registers, and Derivations (Prolly/Datalog/Kernel re-exported via @chronolog/authority).
export * from './log-session.js'
export * from './log-programs.js'
export * from './log-authority-view.js'
export * from './authority-index.js'
export * from './log-session-store.js'
export * from './log-application.js'
export { overBudget, type SessionCostName, type SessionCostSnapshot, type SessionCosts } from './log-costs.js'
export { LogDemand, type DemandHooks, type DemandLease, type DemandTarget, type VerifyResult } from './log-demand.js'
export { PREVIEW_MAX_BYTES, previewsOf, type LogPreview, type PreviewAttachment } from './log-previews.js'
export { CONTENT_PROGRESS_INTERVAL_MS, type ContentProgress } from './log-content-progress.js'
export { LogSignals, LogPresence, linkDigestOf, signalMember, signalMemberDevice, type LogSignalsHost, type LogSignalRoute, type LogPresenceMember } from './log-signals.js'
export { signLogSignalFrame, verifyLogSignalFrame, signalRecipientDigest, LogSignalFrameError, LOG_SIGNAL_FRAME_DOMAIN, LOG_SIGNAL_MAX_FRAME_BYTES, LOG_SIGNAL_MAX_TTL_MS, type LogSignalFrame, type LogSignalBody } from './log-signal-frame.js'
export { LogPeerMesh, overlayDistances, DEFAULT_MAX_GROUP_NEIGHBOURS, DEFAULT_MAX_LINKS, DEFAULT_DIAL_CONCURRENCY, type LogPeerMeshHost } from './log-peer-mesh.js'
export { reconcilePeerSessions, PeerFactLink, PEER_FACT_PROTOCOL_VERSION, decodePeerFactMessage, encodePeerFactMessage, type PeerFactMessage, type PeerFactStats, type PeerFactLinkOptions } from './log-peer-facts.js'
export * from './log-branch.js'
export * from './log-sql-branch.js'
export * from './log-recovery.js'
export {
  createSessionEffects,
  type EffectReleasePage,
  type EffectReleaseRequest,
  type EffectReleaseResult,
  type EffectSettlement,
  type EffectSource,
  type LogSessionEffects,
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
export * from './delegation-import.js'
export * from './notification-rules.js'
export * from './negentropy-index.js'
export * from '@chronolog/derivations'

export { type LogCheckpointClaim, signCheckpointClaim, verifyCheckpointClaim, type ExportedViewCut, signExportedViewCut, verifyExportedViewCut, evaluateLogAuthority, compareAuthored } from './log-entries.js'
export * from './log-anchors.js'
export { PageObservations, PageOutbox, PageFollower, PAGE_OUTBOX_TOPIC, PAGE_OUTBOX_PROGRAM, pageConsentProjection, type PageExport, type PageConnection, type PageObservationState } from './log-observations.js'
