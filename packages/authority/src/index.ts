export * from './codec.js'
export * from './definition.js'
export * from './admission.js'
export * from './model.js'
export * from './rules.js'
export * from './evaluator.js'

/** workerd compiles no wasm at run time: import this package's `mldsa65.wasm` and install it before any signature. */
export { installMLDSA65Module } from '@chronolog/protocol'
export { SIGNING_ALGORITHM, SIGNING_CONTEXT, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, MLDSA65_SEED_BYTES, isSigningPublicKeyHex, isSignatureHex, generateSigningKeyPair, importSigningPrivateKey, exportSigningPrivateKey, importSigningPublicKey, signingPublicKey, destroySigningPrivateKey, signMLDSA65, verifyMLDSA65, signMLDSA65Sync, mldsa65PublicKeyFromSeedSync, type SigningPrivateKey, type SigningKeyPair } from '@chronolog/protocol'

export * from './interpretation.js'

// Unified Prolly tree, Datalog authority, and kernel codecs/fuel/crypto-suite exports.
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

import { CryptoSuiteRegistry } from '@chronolog/kernel'

/**
 * Create a Cloudflare Worker execution-tier crypto suite registry that bundles only
 * static PQ jets (ML-DSA-65 + TreeKEM) and fails loudly with `UnsupportedSuiteOnWorkerError`
 * on unrecognized or dynamic WASM suites.
 */
export function createWorkerCryptoSuiteRegistry(): CryptoSuiteRegistry {
  return new CryptoSuiteRegistry('worker')
}
