import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js'
import { protocolInvariant } from '@chronolog/protocol'
import { hpkeOpenBase, hpkeSealBase, type HpkeCiphertext } from './hpke.js'

export const KEY_BOX_SUITE_XWING = 'hpke-xwing-aes256gcm' as const
export type KeyBoxSuite = typeof KEY_BOX_SUITE_XWING

export const XWING_PUBLIC_KEY_BYTES = 1216
export const XWING_SECRET_KEY_BYTES = 32
export const XWING_ENCAPSULATED_KEY_BYTES = 1120

export interface XWingKeyPair {
  readonly publicKey: Uint8Array
  readonly secretKey: Uint8Array
}

/** Generate a hybrid post-quantum X-Wing (ML-KEM-768 + X25519) keypair with a 32-byte compact seed. */
export function generateXWingKeyPair(seed?: Uint8Array): XWingKeyPair {
  if (seed !== undefined) {
    protocolInvariant(seed.length === XWING_SECRET_KEY_BYTES, 'INVALID_KEY', 'X-Wing seed must be 32 bytes')
  }
  const pair = ml_kem768_x25519.keygen(seed?.slice())
  try {
    return { publicKey: Uint8Array.from(pair.publicKey), secretKey: Uint8Array.from(pair.secretKey) }
  } finally { pair.secretKey.fill(0) }
}

/** Deterministically derive the 1216-byte X-Wing public key from a 32-byte secret seed. */
export function xwingPublicKeyFromSeed(secretKey: Uint8Array): Uint8Array {
  protocolInvariant(secretKey.length === XWING_SECRET_KEY_BYTES, 'INVALID_KEY', 'X-Wing secret key must be 32 bytes')
  const pair = ml_kem768_x25519.keygen(secretKey.slice())
  try { return Uint8Array.from(pair.publicKey) }
  finally { pair.secretKey.fill(0) }
}

/** RFC 9180 HPKE `SealBase` to an X-Wing (ML-KEM-768 + X25519) hybrid post-quantum recipient public key. */
export async function xwingSealBase(
  recipientPublicKey: Uint8Array,
  plaintext: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
): Promise<HpkeCiphertext> {
  return hpkeSealBase(recipientPublicKey, plaintext, info, aad)
}

/** RFC 9180 HPKE `OpenBase` of an X-Wing (ML-KEM-768 + X25519) ciphertext using the recipient's 32-byte seed. */
export async function xwingOpenBase(
  recipientSecretKey: Uint8Array,
  encapsulatedKey: Uint8Array,
  ciphertext: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  return hpkeOpenBase(recipientSecretKey, xwingPublicKeyFromSeed(recipientSecretKey), encapsulatedKey, ciphertext, info, aad)
}
