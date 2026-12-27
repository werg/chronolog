/** Explicit proof/witness entry; importing the ordinary peer session does not collect evidence. */
export type { ReceiptProof, ReceiptLimits } from '../../materializer/src/receipt-runtime.js'
export { installReceiptVerifierModule, type WasiProcessProofProfile } from '../../materializer/src/wasi-process-verifier.js'
export { RECEIPT_VERIFIER_CAS_REF, RECEIPT_VERIFIER_SHA256 } from '../../materializer/src/receipt-verifier-artifact.js'
export { SP1_RECEIPT_VERIFIER_CAS_REF, SP1_RECEIPT_VERIFIER_SHA256 } from '../../materializer/src/sp1-receipt-verifier-artifact.js'
export { WASM_NATIVE_CHECKER_CAS_REF, WASM_NATIVE_CHECKER_SHA256 } from '../../materializer/src/wasm-native-checker-artifact.js'
/** What a program outside of a log needs to believe a run of a process that somebody else made: the check itself, and what the open fields say. */
export { verifyWasiProcessProof, type VerifyWasiProcessProofOptions, type WasiProcessProof, type WasiProcessVerdict } from '../../materializer/src/wasi-process-proof.js'
export { wasiProcessFuel, wasiProcessOutput, type OpenFields } from '../../materializer/src/wasi-process-statement.js'
