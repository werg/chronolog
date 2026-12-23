/** Classical standards interoperability only; never Chronolog protocol identity. */
import { p256 } from '@noble/curves/nist.js'
import { throwHostFault } from '@chronolog/protocol'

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
  } catch (error) {
    throwHostFault(error)
    return false
  }
}
