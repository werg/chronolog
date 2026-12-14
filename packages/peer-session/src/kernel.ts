export { machineProvider, machineImageContent, type MachineProviderOptions } from './machine-provider.js'
export {
  QuickJsSandbox,
  WasmSandbox,
  instrumentWasmModule,
  WASM_FUEL_GLOBAL_EXPORT,
  WASM_DEPTH_GLOBAL_EXPORT,
  executeWasiProcV3,
  type WasiProcV3Instantiate,
  type WasiProcV3JetInput,
  MissingDependencyError,
  OperationalTimeoutError,
  STANDARD_MODULE_SOURCES,
  STANDARD_MODULE_IMPORTS,
  seedStandardModules,
  seedStandardPackages,
  evaluateDerivation,
  verifyDerivationOutput,
  verifyReducerPackage,
  putPropQjsEngine,
  expectedPropHarnessEntry,
  CHRONOLOG_PROP_QJS_SOURCE,
  createBytesStoreDerivationMemo,
  createWasiCasRunner,
  putWasiProcV3Descriptor,
  readWasiProcV3Descriptor,
  putWasmContinuationProgram,
  WASI_PROC_V3_DESCRIPTOR_FORMAT,
  WASI_PROC_V3_PROFILE,
  DerivationNotVerifiableError,
  saltDerivationInput,
  openSaltedDerivationInput,
  resolveDerivationInputs,
  derivationInputs,
  setVmImageBudget,
  vmImageBudget,
  DEFAULT_VM_IMAGE_BUDGET_BYTES,
  type QuickJsSandboxOptions,
  type SqliteBuiltinDriver,
  type DerivationEvalResult,
  type DerivationMemoCache,
  type DerivationSaltKeys,
  type DerivationInputSpec,
} from '@chronolog/materializer'
export { branchAdmissionFromMembers, evaluateBranchRead, resolveBranchForPrincipal, type BranchAdmission, type ResolvedBranch, type BranchReadPrincipal, type BranchPolicyRead, type BranchPolicyLike, type BranchStateLike, type BranchAdmissionMemberLike } from '@chronolog/protocol'
// Keyed control maps ($admission members, $keys epoch boxes) in every stored form: flat, one
// bucket level, or two levels beyond 128 buckets. Hosts read control state with these.
export { keyedMapEntries, keyedMapGet, keyedMapKeys, keyedMapPut, keyedMapDelete, keyedMapFrom, type KeyedMap } from '@chronolog/protocol'
export {
  ContentAddressedStore,
  MemoryBytesStore,
  computeCasHash,
  encodeCasNode,
  decodeCasNode,
  decodeEncBlobManifest,
  hashCasNode,
  casRef,
  parseCasRef,
  tryParseCasRef,
  computeBlobDagHash,
  putBlobDag,
  readBlobDag,
  putPackageDag,
  decodePackageNode,
  encodePackageNode,
  putTreeDag,
  decodeTreeNode,
  encodeTreeNode,
  putDerivationNode,
  decodeDerivationNode,
  encodeDerivationNode,
  derivationInput,
  derivationInputRefs,
  isSaltedDerivationInput,
  sha1Bytes,
  sha1Hex,
  gitBlobHash,
  gitBlobHashBytes,
  gitTreeHashFromFiles,
  encodeGitCommitPayload,
  computeGitCommitSha1,
  type BytesStore,
  type CasNode,
  type CasEncryptedBlobManifest,
  type CasPartition,
  type ChronologPackageNode,
  type ChronologTreeNode,
  type ChronologDerivationNode,
  type DerivationInput,
  type PutPackageInput,
  type GitFileMode,
  type GitSpecialFileMode,
  type GitIdentity,
  type GitCommitHashInput,
} from '@chronolog/records'
export {
  signClaim,
  verifyClaim,
  replayClaimKind,
  claimId,
  createDerivationChallenge,
  CLAIM_FORMAT,
  CHRONOLOG_VERSION,
  CHRONOLOG_PROTOCOL_VERSIONS,
  CHRONOLOG_RUNTIME_INFO,
  isValidSemver,
  parseSemver,
  compareSemver,
  checkRuntimeManifestCompatibility,
  type ChronologRuntimeInfo,
  type ParsedSemver,
  type RuntimeCompatibilityResult,
  type TopicUpgradePolicy,
  type SignedClaim,
  type ClaimPayload,
  type ClaimKind,
  type DerivationChallenge,
  type JsonValue,
} from '@chronolog/protocol'
export {
  verifyMLDSA65Sync,
  deriveEpochMailboxKeyPair,
} from '@chronolog/crypto'
export { UnsupportedReducerRuntimeError } from '@chronolog/materializer'

/** Load a replay-capable SQLite driver through the existing platform loader, or use a supplied static WASM module. */
export async function createReplaySqliteDriver(wasmModule?: WebAssembly.Module) {
  const { createSqliteCasDriver } = await import('chronolog-db')
  return createSqliteCasDriver(wasmModule === undefined ? {} : { wasmModule })
}

export { FuelMeter, FuelExhaustedError } from '@chronolog/materializer'

export {
  detectHostJetAbi,
  getDefaultJetRegistry,
  JET_MANIFEST_FORMAT,
  JetRegistry,
  parseJetManifest,
  setDefaultJetRegistry,
  type ChronologJet,
  type JetAbi,
  type JetDivergenceRecord,
  type JetManifest,
  type JetOutcome,
  type JetRegistryDiagnostics,
  type JetRegistryOptions,
  type QuarantinedJetInfo,
} from '@chronolog/materializer'
export { contentResourceHashes } from '@chronolog/records'
export { collectControlReferencedCasHashes } from './control-cas-refs.js'
export { collectReducerModuleImports, type ReducerModuleImports } from '@chronolog/materializer'
export { createSequenceProofVerifier, sequenceSnapshotCommitment, createSequenceRecordsGenesis, SEQUENCE_VERIFIER_SHA256, SEQUENCE_METERED_VERIFIER_SHA256, SEQUENCE_IMAGE_ID, SEQUENCE_AUTH_IMAGE_ID } from '@chronolog/materializer'
export type { SequenceScalar, SequenceExpression, SequenceProgram, SequenceProof, SequenceProofBundle, SequenceProofLimits, SequenceAuthentication, SequenceProjection, SequenceRequirement } from '@chronolog/materializer'
