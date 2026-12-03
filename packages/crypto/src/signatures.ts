import { p256 } from '@noble/curves/nist.js'
import { hkdf } from '@noble/hashes/hkdf'
import { hmac } from '@noble/hashes/hmac'
import { sha256 } from '@noble/hashes/sha256'
import { mldsa65PublicKeyFromSeedSync, protocolInvariant, utf8 } from '@chronolog/protocol'

/** One signature implementation for protocol, sessions and deterministic reducers. */
export { verifyMLDSA65Sync, signMLDSA65Sync, mldsa65PublicKeyFromSeedSync } from '@chronolog/protocol'

/** Synchronous HMAC-SHA256 for pure deterministic QuickJS reducers. */
export function hmacSha256Sync(key: Uint8Array, message: Uint8Array): Uint8Array {
  return Uint8Array.from(hmac(sha256, key, message))
}

/** Wire format of an ECDSA P-256 signature: ASN.1 DER (WebAuthn / ES256 attestations) or 64-byte IEEE P1363 `r || s`. */
export type P256SignatureFormat = 'der' | 'compact'

/**
 * Synchronous ECDSA P-256 (ES256 / WebAuthn passkey) verification with an explicit signature format.
 * Accepts 33-byte compressed or 65-byte uncompressed SEC1 public keys. `compact` requires exactly
 * 64 bytes; `der` requires a strictly parsed ASN.1 DER `SEQUENCE { r, s }` (8..72 bytes).
 *
 * High-S signatures are accepted because WebAuthn authenticators are not required to normalize S.
 * ECDSA signatures are therefore malleable: never use P-256 signature bytes as an identifier or
 * deduplication key.
 */
export function verifyP256Sync(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  format: P256SignatureFormat,
): boolean {
  if (publicKey.length !== 33 && publicKey.length !== 65) return false
  if (format === 'compact') {
    if (signature.length !== 64) return false
  } else if (format === 'der') {
    if (signature.length < 8 || signature.length > 72 || signature[0] !== 0x30) return false
  } else {
    return false
  }
  try {
    return p256.verify(signature, message, publicKey, { format, lowS: false })
  } catch {
    return false
  }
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
