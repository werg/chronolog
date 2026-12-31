/** Explicit proof/witness entry; importing the ordinary peer session does not collect evidence. */
export { installProcessProofVerifier, processProofVerifier, type ProcessProofVerifier, type ProvedRun, type ProvedSliceChain } from '../../materializer/src/process-proof-verifier.js'
export { installWasmPasses } from '../../materializer/src/wasm-passes.js'
export { parseModuleRoots, type ModuleRoots } from '../../materializer/src/module-roots.js'
export { WASM_NATIVE_CHECKER_CAS_REF, WASM_NATIVE_CHECKER_METERED_SHA256, WASM_NATIVE_CHECKER_SHA256 } from '../../materializer/src/wasm-native-checker-artifact.js'
/** What a program outside of a log needs to believe or produce a run of a process: verifying, running, bundling, and proving. */
export {
  putWasiProcessProof, runWasiProcessForProof, showWasiProcessRun, verifyHandedWasiProcessProofSync, verifyWasiProcessProof, wasiProcessProofBundle,
  type PutWasiProcessProof, type VerifiedHandedRun, type VerifyWasiProcessProofOptions, type WasiProcessProof, type WasiProcessRun, type WasiProcessVerdict,
} from '../../materializer/src/wasi-process-proof.js'
export { wasiProcessFuel, wasiProcessOutput, type OpenFields } from '../../materializer/src/wasi-process-statement.js'
export { checkWasmNative, proveWasmNative, wasmNativeAsk, type WasmNativeProved } from '../../materializer/src/wasm-native-prover.js'
export { slicesHold } from '../../materializer/src/job-slices.js'
export type { HandedRun, RunField } from '@chronolog/canonical'
