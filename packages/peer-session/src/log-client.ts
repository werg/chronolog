/**
 * Lean browser & Worker client entrypoint for Chronolog page logs (`@chronolog/peer-session/log-client`).
 * Exports `connectLogService`, `LogApplicationSession`, `LogSession`, storage, builtins, worker
 * helpers and authority/signing primitives with ZERO static references to server-side hosting
 * (`LogService`, `createLogServiceHandler`, `ObjectLog`, `HostCopies`) or main-thread UI views
 * (`live-view`, `view-store`, `application-binding`, `tools`).
 */
export { connectLogService, LOG_SIGNAL_PROTOCOL, type ConnectLogServiceOptions } from './log-service-client.js'
export { CONTENT_GET_MAX_HASHES, decodeCompactBlobQuery, decodeCompactContentQuery, encodeCompactBlobQuery, encodeCompactContentQuery, LOG_WIRE_TYPE, type CompactBlobEncoding, type CompactBlobMediaType } from './log-service-requests.js'
export { perfCounters, resetPerfCounters, bytesToHex, hexToBytes, AUTHORITY_DOMAIN, type KeyHex, type PrincipalId } from '@chronolog/canonical'
export { CHRONOLOG_PROTOCOL } from '@chronolog/protocol'
export { publicNames, type PublicName } from './public-name.js'
export { createWrapKeyPair } from './wrap-keys.js'
export {
  casRef,
  contentListNodes,
  contentResourceHashes,
  encodeGitCommitPayload,
  openContentList,
  parseCasRef,
  readBlobDag,
  sha1Bytes,
  type GitIdentity,
} from '@chronolog/records'
export { undominated } from '@chronolog/authority'
export { admitKeyringAs, assertionOf, authorityStateOf, cameInThrough, inviteIdOf, pageRoleOf, type ApprovalRule } from './datalog-authority.js'
export type { Approver } from './log-approver.js'
export {
  createTopicGroup,
  createOrderedSignalLane,
  topicPresenceViewers,
  type CreateTopicGroupOptions,
  type OrderedSignalLane,
  type OrderedSignalLaneOptions,
  type TopicGroup,
  type TopicGroupSession,
  type TopicGroupSignals,
} from './log-topic-group.js'
export type { LogTopicInterestsApi, TopicAffinityMode, TopicAffinityOptions } from './log-topic-affinity.js'
export {
  LOG_SERVICE_METHODS,
  LOG_SERVICE_CONTENT_BATCH_BYTES,
  LOG_CHANGED_SIGNAL,
  COPY_PAGE_ENTRIES,
  LOG_CHECKPOINT_FORMAT,
  encodeCheckpointBundle,
  checkpointPartsOf,
  decodeCheckpointBundle,
  addGroupPseudonyms,
  admitPrincipal,
  createLog,
  createLogIdentity,
  deriveLogPrincipal,
  familyRootOf,
  buildLogGenesis,
  removeDeviceAndRotateGroup,
  rotateGroupEpoch,
  LogSession,
  createPseudonym,
  generateEpochKey,
  groupEpoch,
  sealGroupLockbox,
  type CheckpointHints,
  type LogCheckpointBundle,
  type LogCheckpointBase,
  type CopyPage,
  type CopyStep,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
  type LogServiceApi,
  type LogServiceMethod,
  type RelayedSignal,
  type TransferredCasNode,
  type SettledCommand,
} from './log-session.js'
export type { ShownWithKeys } from './log-session-types.js'
export type { LogHost } from './log-hosts.js'
export { ModulePrograms, createModuleProgram, DEFAULT_PROGRAM_BUILTINS, isDeterministicSandboxCode, startPrograms, type ModuleProgram, type NamedProgram } from './log-programs.js'
export { type GuestLimits, FoldInterruptedError, ProgramRejectedError, type FoldInterruption, type FoldInterruptionReason, decodeAnyEntry, decodeEntry, readEntry } from '@chronolog/kernel'
export { LogAuthorityView, type AuthorityAt } from './log-authority-view.js'
export { LogSessionStore } from './log-session-store.js'
export { LogApplicationSession, DEFAULT_CHECKPOINT_EVERY, DEFAULT_RECOVERY_DELAY_MS, type LogGuardians, type LogGuardiansSetup, type LogRecoveryRequest, type LogApplicationStatus, type LogHistoryCommand, type LogHistoryPage, type LogSimulation, type LogTrial, type LogAnswer, type LogAsking, type LogContent, type LogContentGetOptions, type LogInvitation, type LogMember, type KeyringEnrollment, type LogOperation, type LogSubmission, type OpenLogApplicationOptions } from './log-application.js'
export {
  capable,
  membersOf,
  isMember,
  deviceSubjectOf,
  opensWrites,
  groupAdmits,
  parseBranchPolicy,
  type BranchPolicy,
  type AuthorityAssertion,
  DEFAULT_GUEST_LIMITS,
  canDecideDerivation,
  credentialOf,
  guestLimitsOf,
  guestStanding,
  parseGuestLimits,
  DEFAULT_HISTORY_RETENTION,
  historyRetentionOf,
  parseHistoryRetention,
  type HistoryRetention,
  signHostRequest,
  type SignedHostRequest,
  createAuthorityEntry,
} from './datalog-authority.js'
export { domainsOf } from './domain-records.js'
export { principalOfSubject } from './authority-values.js'
export { decodeLogValue, decodeLogWire, encodeLogValue, encodeLogWire } from './log-wire.js'
export { LOG_OWNER_PROTOCOL, connectLogApplication, serveLogApplication, type ConnectLogApplicationOptions, type LogOwnerAccess, type LogOwnerPort, type RemoteLogApplication, type RemoteLogBranch, type RemoteLogOperation } from './log-owner.js'
export { preloadProcesses } from './log-session-derivations.js'
export { seedStandardModules, STANDARD_MODULE_IMPORTS, standardModulesIn, standardProgramStanding, type StandardProgramHost, type StandardProgramStanding } from '@chronolog/materializer/std-modules'
export { ContentAddressedStore, MemoryBytesStore, type BytesStore } from '@chronolog/records'
export { IndexedDbBytesStore } from '@chronolog/records/indexeddb-browser'
export { createBuiltinRuntime, fetchWasmModule, sqliteProvider, SQLITE_PROVIDER_ID, type CreateBuiltinRuntimeOptions, type SqliteProviderSource } from './builtin-providers.js'
export { machineProvider, machineImageContent, type MachineProviderOptions } from './machine-provider.js'
export { BuiltinRuntime, PROVIDED_BUILTINS, isProvidedBuiltin, type BuiltinProvider, type BuiltinProgress, type BuiltinLoadContext, type BuiltinContent, type BuiltinUse, type BuiltinTopicUse, type RuntimeLoadState, type RuntimeLoadPhase, type RuntimeLoadReason, type ProvidedBuiltin, type MachineBuiltinDriver } from '@chronolog/materializer/builtin-runtime'
export { evaluateLogAuthority } from './log-entries.js'
export { DEFAULT_SETTLEMENT, notaryPolicy, sharedPolicy, committeePolicy, type SettlementPolicy } from './log-anchors.js'
export { installStateTree, preloadStateTree } from '@chronolog/state-tree'
export { installMLDSA65Module, preloadMLDSA65, destroySigningPrivateKey } from '@chronolog/protocol'
export { hpkeSealBase, hpkeOpenBase } from '@chronolog/crypto'
export { createSigningIdentity, exportSigningIdentity } from '@chronolog/authority/codec'
export { createBrowserWasiRunLane, isReducerWorkerScope, REDUCER_WORKER_NAME_PREFIX } from './reducer-host-browser.js'
export { serveTabWorkerOwner, type TabWorkerOwnedSession, type ServeTabWorkerOwnerOptions, type TabWorkerConfiguration, type TabWorkerOpenContext, type TabWorkerOwnerHandle, type TabWorkerScope, type TabWorkerServices } from './worker-tab-owner.js'
export { browserProfileDatabases, persistentStorageState, requestPersistentStorage, wipeBrowserProfile } from './browser-profile.js'
export type { TopicOptions } from './log-session-types.js'
