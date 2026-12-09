import { hkdf } from '@noble/hashes/hkdf'
import { sha256 } from '@noble/hashes/sha256'

/**
 * RFC 5869 HKDF-SHA256 (synchronous): `length` bytes from `ikm`, `salt` (empty: the RFC's zero
 * salt) and `info`. The same bytes WebCrypto's `HKDF` with SHA-256 derives.
 */
export function hkdfSha256(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  return Uint8Array.from(hkdf(sha256, ikm, salt, info, length))
}
