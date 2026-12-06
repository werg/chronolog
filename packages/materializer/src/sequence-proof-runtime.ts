import { SEQUENCE_VERIFIER_SHA256, SEQUENCE_METERED_VERIFIER_SHA256 } from './sequence-proof-artifact.js'
import { createPinnedReceiptVerifier } from './receipt-runtime.js'

/** Fixed sequence image/profile; publishers cannot supply another verifier or trust root. */
export function createSequenceReceiptVerifier(wasm: Uint8Array | undefined, options: {
  readonly precompiledModules?: Readonly<Record<string, WebAssembly.Module>>
} = {}) {
  return createPinnedReceiptVerifier(wasm, {
    verifierSha256: SEQUENCE_VERIFIER_SHA256, meteredSha256: SEQUENCE_METERED_VERIFIER_SHA256,
    builtin: 'chronolog:sequence-proof', errorPrefix: 'SEQUENCE_PROOF',
  }, options)
}
