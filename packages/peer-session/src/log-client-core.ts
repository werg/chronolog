/**
 * Shared lean client exports for `@chronolog/peer-session/worker` (passive: no eager IndexedDB)
 * and `@chronolog/peer-session/log-client` (adds `IndexedDbBytesStore`). Zero static references to
 * server-side hosting (`LogService`, `createLogServiceHandler`, `ObjectLog`, `HostCopies`) or
 * main-thread UI views (`live-view`, `view-store`, `application-binding`, `tools`).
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
export { pageRoleOf } from './authority-asked.js'
export { assertionOf } from './authority-fold.js'
export { authorityStateOf } from './authority-rights.js'
export { cameInThrough } from './authority-registers.js'
export { lettingIn, type Gift } from './authority-lets-in.js'
export { agentKeyOf } from './authority-credentials.js'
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
export type { HostCheckResult, HostFault, HostFaultKind, LogHost } from './log-hosts.js'
export type { LogHostsOptions } from './log-host-choice.js'
export { ModulePrograms, createModuleProgram, DEFAULT_PROGRAM_BUILTINS, isDeterministicSandboxCode, startPrograms, type ModuleProgram, type NamedProgram } from './log-programs.js'
export { type GuestLimits, FoldInterruptedError, ProgramRejectedError, type FoldInterruption, type FoldInterruptionReason, decodeAnyEntry, decodeEntry, readEntry } from '@chronolog/kernel'
export { LogAuthorityView, type AuthorityAt } from './log-authority-view.js'
export { LogSessionStore } from './log-session-store.js'
export { LogApplicationSession, DEFAULT_CHECKPOINT_EVERY, DEFAULT_RECOVERY_DELAY_MS, type LogGuardians, type LogGuardiansSetup, type LogRecoveryRequest, type LogApplicationStatus, type LogHistoryCommand, type LogHistoryPage, type LogSimulation, type LogTrial, type LogAnswer, type LogAsking, type AskingRight, type LogContent, type LogContentGetOptions, type LogInvitation, type LogMember, type KeyringEnrollment, type LogOperation, type LogSubmission, type OpenLogApplicationOptions, asksRules, type RuleAsksError, type LogRuled, type DecidedOptions, type ProposeOptions, type LogProposal, type LogProposalResult, type AskingWhy, type Fix, type Missing, type WhoCan, type Why, type WhyLine } from './log-application.js'
export { InlineGroups, type Filling, type SaidEnough, type SaidRule, type SaidWay, type SaidWho } from './inline-groups.js'
export { agree, approvedFirst, onlyHere, ruleStatement, ruleStatements, ruleWarnings, type DecidingWay, type PeopleThere, type RuleParams, type WhoDecides } from './log-session-rules.js'
export type { AskedFirst } from './session-approvals.js'
export { capable, membersOf, isMember, opensWrites, groupAdmits, guestLimitsOf, historyRetentionOf } from './authority-asked.js'
export { deviceSubjectOf, DEFAULT_GUEST_LIMITS, parseGuestLimits, parseHistoryRetention } from './authority-values.js'
export { type AuthorityAssertion, DEFAULT_HISTORY_RETENTION, type HistoryRetention } from './authority-statements.js'
export { canDecideDerivation, credentialOf, guestStanding } from './authority-credentials.js'
export { signHostRequest, type SignedHostRequest, createAuthorityEntry } from './authority-fold.js'
export { domainsOf } from './domain-records.js'
export { principalOfSubject } from './authority-values.js'
export { decodeLogValue, decodeLogWire, encodeLogValue, encodeLogWire } from './log-wire.js'
export { LOG_OWNER_PROTOCOL, type LogOwnerAccess, type LogOwnerPort } from './log-owner-protocol.js'
export { serveLogApplication } from './log-owner-server.js'
export type { ConnectLogApplicationOptions, RemoteLogApplication, RemoteLogBranch, RemoteLogOperation } from './log-owner-client.js'
export { preloadProcesses } from './log-session-derivations.js'
export { seedStandardModules, STANDARD_MODULE_IMPORTS, standardModulesIn, standardProgramStanding, type StandardProgramHost, type StandardProgramStanding } from '@chronolog/materializer/std-modules'
export { ContentAddressedStore, MemoryBytesStore, type BytesStore } from '@chronolog/records'
export { createBuiltinRuntime, fetchWasmModule, sqliteProvider, SQLITE_PROVIDER_ID, type CreateBuiltinRuntimeOptions, type SqliteProviderSource } from './builtin-providers.js'
export { BuiltinRuntime, PROVIDED_BUILTINS, isProvidedBuiltin, type BuiltinProvider, type BuiltinProgress, type BuiltinLoadContext, type RuntimeLoadState, type RuntimeLoadPhase, type RuntimeLoadReason, type ProvidedBuiltin } from '@chronolog/materializer/builtin-runtime'
export { evaluateLogAuthority } from './log-entries.js'
export { DEFAULT_SETTLEMENT, notaryPolicy, sharedPolicy, committeePolicy, type SettlementPolicy } from './log-anchors.js'
export { installStateTree, preloadStateTree } from '@chronolog/state-tree'
export { installRights, preloadRights } from '@chronolog/authority/rights'
export { can, lacksOf } from './authority-rights.js'
export { installMLDSA65Module, preloadMLDSA65, destroySigningPrivateKey } from '@chronolog/protocol'
export { hpkeSealBase, hpkeOpenBase } from '@chronolog/crypto'
export { createSigningIdentity, exportSigningIdentity } from '@chronolog/authority/codec'
export { createBrowserWasiRunLane, isReducerWorkerScope, REDUCER_WORKER_NAME_PREFIX } from './reducer-worker-scope.js'
export { serveTabWorkerOwner, type TabWorkerOwnedSession, type ServeTabWorkerOwnerOptions, type TabWorkerConfiguration, type TabWorkerOpenContext, type TabWorkerOwnerHandle, type TabWorkerScope, type TabWorkerServices } from './worker-tab-owner.js'
export { browserProfileDatabases, persistentStorageState, profilePictures, requestPersistentStorage, wipeBrowserProfile, type PictureStore } from './browser-profile.js'
export { openPictures, pictureView, picturesInOrder, takePictures, PICTURE_FORMAT, PICTURE_MAX_BYTES, type Picture, type PictureAnswer, type PictureGap, type PictureQuestion, type PictureSet } from './picture.js'
export { provideQuickJsWasm } from '../../materializer/src/quickjs-source.js'
export type { TopicOptions } from './log-session-types.js'
