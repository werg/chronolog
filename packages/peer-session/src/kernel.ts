export { machineProvider, machineImageContent, type MachineProviderOptions } from './machine-provider.js'
export {
  QuickJsSandbox,
  WasmSandbox,
  instrumentWasmModule,
  lowerWasmExceptions,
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
  putWasiImage,
  readWasiImage,
  wasiProcV3Packages,
  WASI_IMAGE_FORMAT,
  putWasmContinuationProgram,
  compileWasmContinuation,
  compileWasmContinuationSync,
  WASM_COMPILE_BUDGET,
  wasmCompileCost,
  type WasmCompileCost,
  loadWasmContinuationCompiler,
  WASM_CONTINUATION_SIGNAL_EXPORT,
  WASM_CONTINUATION_COMPILER,
  type WasmContinuationCompileOptions,
  type WasmContinuationProgram,
  type ContinuationProfile,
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
// Keyed control maps ($keys epoch boxes) in every stored form: flat, one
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
  const { createSqliteCasDriver } = await import(/*! @chronolog-lazy */ 'chronolog-db')
  return createSqliteCasDriver(wasmModule === undefined ? {} : { wasmModule })
}

export { FuelMeter, FuelExhaustedError } from '@chronolog/materializer'
/** The key a build of a program is stored and claimed under (`ProgramBuilds.find`, `built` and `claims`). */
export {
  buildKey,
  BUILD_FORMAT_PREFIX,
  wasiProcV3Build,
  wasiProcV3BuildKey,
  WASI_PROC_V3_BUILD_FORMAT,
  type BuildSpec,
  type ProgramBuilds,
  type ProgramBuildClaim,
  type WasiProcV3Lowering,
} from '@chronolog/materializer'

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
// A node's stored and transferred body: its canonical bytes, or a compressed frame of them. Hosts
// that keep content at rest as frames (a shared image store) write and check them with these.
export { encodeCasBody, decodeCasBody, isCompressedCasBody, compressedCasBodyPlainLength, CAS_COMPRESSION_MIN_BYTES } from '@chronolog/records'
export { collectControlReferencedCasHashes } from './control-cas-refs.js'
export { collectReducerModuleImports, type ReducerModuleImports } from '@chronolog/materializer'
export { SEQUENCE_VERIFIER_SHA256, SEQUENCE_METERED_VERIFIER_SHA256, verifyPageSequenceProof, readPageSequenceJournal, pageSnapshotCommitment } from '@chronolog/materializer'
export type { SequenceScalar, SequenceExpression, SequenceProof, SequenceProofLimits, PageSequenceProgram, PageSequenceProofBundle, PageBatchAuthentication } from '@chronolog/materializer'
