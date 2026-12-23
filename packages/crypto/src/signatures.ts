import { hmac } from '@noble/hashes/hmac.js'
import { sha256 } from '@noble/hashes/sha2.js'

/** One signature implementation for protocol, sessions and deterministic reducers. */
export { HostFaultError, hostFaultIn, throwHostFault, verifyMLDSA65Sync, signMLDSA65Sync, mldsa65PublicKeyFromSeedSync } from '@chronolog/protocol'
/** Signature receipts between tiers one host controls (a compute worker and its session). */
export { acceptMLDSA65Receipts, collectMLDSA65Receipts, MLDSA65_VERIFY_MEMO_ENTRIES } from '@chronolog/protocol/primitives'

/** Synchronous HMAC-SHA256 for pure deterministic QuickJS reducers. */
export function hmacSha256Sync(key: Uint8Array, message: Uint8Array): Uint8Array {
  return Uint8Array.from(hmac(sha256, key, message))
}
