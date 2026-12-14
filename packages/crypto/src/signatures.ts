import { shake256 } from '@noble/hashes/sha3'
import { hkdf } from '@noble/hashes/hkdf'
import { hmac } from '@noble/hashes/hmac'
import { sha256 } from '@noble/hashes/sha256'
import { mldsa65PublicKeyFromSeedSync, verifyMLDSA65MuSync, protocolInvariant, utf8, SIGNING_CONTEXT, concatBytes } from '@chronolog/protocol'

/** One signature implementation for protocol, sessions and deterministic reducers. */
export { verifyMLDSA65Sync, signMLDSA65Sync, mldsa65PublicKeyFromSeedSync } from '@chronolog/protocol'
/** Signature receipts between tiers one host controls (a compute worker and its session). */
export { acceptMLDSA65Receipts, collectMLDSA65Receipts, MLDSA65_VERIFY_MEMO_ENTRIES } from '@chronolog/protocol/primitives'

/** Synchronous HMAC-SHA256 for pure deterministic QuickJS reducers. */
export function hmacSha256Sync(key: Uint8Array, message: Uint8Array): Uint8Array {
  return Uint8Array.from(hmac(sha256, key, message))
}

const MAILBOX_SIGNER_INFO = utf8('chronolog/mailbox-signer/ML-DSA-65/v1')

/**
 * Deterministically derive an epoch's non-decrypting anonymous mailbox authentication keypair
 * from `epochKey`. Publishing `publicKey` in `$keys.epochs[epoch].mailboxVerifyKey` lets blind
 * hosts reject non-member mailbox spam while hiding writer identity (`author` = all zeros) and
 * leaking zero bits of `epochKey`.
 */
export function deriveEpochMailboxKeyPair(epochKey: Uint8Array): {
  readonly seed: Uint8Array
  readonly publicKey: Uint8Array
} {
  protocolInvariant(epochKey.length === 32, 'INVALID_KEY', 'Epoch key must be 32 bytes')
  const seed = Uint8Array.from(hkdf(sha256, epochKey, new Uint8Array(0), MAILBOX_SIGNER_INFO, 32))
  const publicKey = mldsa65PublicKeyFromSeedSync(seed)
  return { seed, publicKey }
}

/** FIPS 204 message representative for Chronolog's fixed external context.
 * Publishing this with a signature reveals signer/linkability. A proof must bind it to the
 * exact canonical private operation before it can establish operation authentication. */
export function mldsa65Representative(publicKey: Uint8Array, message: Uint8Array): Uint8Array {
  const context = utf8(SIGNING_CONTEXT)
  const tr = mldsa65PublicKeyBinding(publicKey)
  return shake256(concatBytes(tr, Uint8Array.of(0, context.length), context, Uint8Array.from(message)), { dkLen: 64 })
}

/** SHAKE256 to 64 bytes: the ML-DSA statement entries' hash (`tr`, `SHAKE256(sig)`, chunk digests). */
export function shake256x64(...parts: readonly Uint8Array[]): Uint8Array {
  return shake256(concatBytes(...parts), { dkLen: 64 })
}

/** FIPS 204 tr: the public-key binding included in the message representative. */
export function mldsa65PublicKeyBinding(publicKey: Uint8Array): Uint8Array {
  protocolInvariant(publicKey instanceof Uint8Array && publicKey.length === 1952, 'INVALID_KEY', 'Invalid ML-DSA-65 public key')
  return shake256(Uint8Array.from(publicKey), { dkLen: 64 })
}

/** Verifies only a 64-byte representative, not its association with any operation or context.
 * Accept as operation evidence only alongside an independently verified preimage binding. */
export function verifyMLDSA65Representative(publicKey: Uint8Array, mu: Uint8Array, signature: Uint8Array): boolean {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== 1952 || !(mu instanceof Uint8Array) || mu.length !== 64 ||
      !(signature instanceof Uint8Array) || signature.length !== 3309) return false
  return verifyMLDSA65MuSync(publicKey, mu, signature)
}
