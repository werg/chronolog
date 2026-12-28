/** Explicit proof/witness entry; importing the ordinary peer session does not collect evidence. */
export { installProcessProofVerifier } from '../../materializer/src/process-proof-verifier.js'
export { installWasmPasses } from '../../materializer/src/wasm-passes.js'
export { parseModuleRoots, type ModuleRoots } from '../../materializer/src/module-roots.js'
export { WASM_NATIVE_CHECKER_CAS_REF, WASM_NATIVE_CHECKER_METERED_SHA256, WASM_NATIVE_CHECKER_SHA256 } from '../../materializer/src/wasm-native-checker-artifact.js'
/** What a program outside of a log needs to believe a run of a process that somebody else made: the check itself, and what the open fields say. */
export { verifyWasiProcessProof, type VerifyWasiProcessProofOptions, type WasiProcessProof, type WasiProcessVerdict } from '../../materializer/src/wasi-process-proof.js'
export { wasiProcessFuel, wasiProcessOutput, type OpenFields } from '../../materializer/src/wasi-process-statement.js'
