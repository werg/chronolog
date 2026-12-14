import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'
import { protocolInvariant,utf8 } from '@chronolog/protocol'
import {hkdf} from '@noble/hashes/hkdf'
import {sha256} from '@noble/hashes/sha256'
import { hpkeOpenBase, hpkeSealBase, type HpkeCiphertext } from './hpke.js'

export const KEY_BOX_SUITE_MLKEM = 'hpke-mlkem768-aes256gcm' as const
export type KeyBoxSuite = typeof KEY_BOX_SUITE_MLKEM

export const MLKEM_PUBLIC_KEY_BYTES = 1184
/** Stored compact key material is the FIPS 203 d || z seed, not the expanded decapsulation key. */
export const MLKEM_SEED_BYTES = 64
export const MLKEM_ENCAPSULATED_KEY_BYTES = 1088

export interface MlKemKeyPair {
  readonly publicKey: Uint8Array
  readonly secretKey: Uint8Array
}

/** Shared inbox key for exactly one key-group epoch. Never reuse the epoch key as a KEM seed. */
export function deriveEpochRecipientKeyPair(epochKey:Uint8Array,context:{readonly scopeLogId:string;readonly group:string;readonly epoch:number}):MlKemKeyPair {
  protocolInvariant(epochKey.length===32 && /^[0-9a-f]{64}$/u.test(context.scopeLogId) &&
    (context.group==='default' || /^[0-9a-f]{64}$/u.test(context.group)) && Number.isSafeInteger(context.epoch) && context.epoch>=0,
  'INVALID_KEY','Invalid group recipient context')
  const seed=hkdf(sha256,epochKey,sha256(utf8(JSON.stringify([context.scopeLogId,context.group,context.epoch]))),utf8('chronolog/group-recipient/mlkem768/v1'),MLKEM_SEED_BYTES)
  try {return generateMlKemKeyPair(seed)} finally {seed.fill(0)}
}

/** Generate a pure FIPS 203 ML-KEM-768 keypair, retaining only its 64-byte seed. */
export function generateMlKemKeyPair(seed?: Uint8Array): MlKemKeyPair {
  if (seed !== undefined) protocolInvariant(seed.length === MLKEM_SEED_BYTES, 'INVALID_KEY', 'ML-KEM-768 seed must be 64 bytes')
  const owned = seed?.slice() ?? globalThis.crypto.getRandomValues(new Uint8Array(MLKEM_SEED_BYTES))
  let pair: ReturnType<typeof ml_kem768.keygen> | undefined
  try {
    pair = ml_kem768.keygen(owned)
    return { publicKey: Uint8Array.from(pair.publicKey), secretKey: owned.slice() }
  } finally { pair?.secretKey.fill(0); owned.fill(0) }
}

/** Deterministically derive the 1184-byte ML-KEM-768 public key from a 64-byte seed. */
export function mlkemPublicKeyFromSeed(secretKey: Uint8Array): Uint8Array {
  protocolInvariant(secretKey.length === MLKEM_SEED_BYTES, 'INVALID_KEY', 'ML-KEM-768 seed must be 64 bytes')
  const owned = secretKey.slice()
  let pair: ReturnType<typeof ml_kem768.keygen> | undefined
  try { pair = ml_kem768.keygen(owned); return Uint8Array.from(pair.publicKey) }
  finally { pair?.secretKey.fill(0); owned.fill(0) }
}

/** RFC 9180 base key schedule with the registered ML-KEM-768 KEM (0x0041). */
export async function mlkemSealBase(
  recipientPublicKey: Uint8Array,
  plaintext: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
): Promise<HpkeCiphertext> {
  return hpkeSealBase(recipientPublicKey, plaintext, info, aad)
}

/** Open a pure ML-KEM-768 HPKE ciphertext using the recipient's 64-byte seed. */
export async function mlkemOpenBase(
  recipientSecretKey: Uint8Array,
  encapsulatedKey: Uint8Array,
  ciphertext: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  return hpkeOpenBase(recipientSecretKey, mlkemPublicKeyFromSeed(recipientSecretKey), encapsulatedKey, ciphertext, info, aad)
}

/**
 * FIPS 203 ML-KEM-768 encapsulation to a 1184-byte public key: the 1088-byte ciphertext and the
 * 32-byte shared secret (the caller erases it after deriving its keys).
 */
export function mlkemEncapsulate(publicKey: Uint8Array): { readonly ciphertext: Uint8Array; readonly sharedSecret: Uint8Array } {
  protocolInvariant(publicKey instanceof Uint8Array && publicKey.length === MLKEM_PUBLIC_KEY_BYTES, 'INVALID_KEY', 'ML-KEM-768 public key must be 1184 bytes')
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey)
  return { ciphertext: Uint8Array.from(cipherText), sharedSecret: Uint8Array.from(sharedSecret) }
}

/** FIPS 203 ML-KEM-768 decapsulation with the 64-byte seed `generateMlKemKeyPair` keeps. */
export function mlkemDecapsulate(secretKey: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  protocolInvariant(secretKey.length === MLKEM_SEED_BYTES, 'INVALID_KEY', 'ML-KEM-768 seed must be 64 bytes')
  protocolInvariant(ciphertext instanceof Uint8Array && ciphertext.length === MLKEM_ENCAPSULATED_KEY_BYTES, 'INVALID_KEY', 'ML-KEM-768 ciphertext must be 1088 bytes')
  const owned = secretKey.slice()
  let pair: ReturnType<typeof ml_kem768.keygen> | undefined
  try {
    pair = ml_kem768.keygen(owned)
    return Uint8Array.from(ml_kem768.decapsulate(ciphertext, pair.secretKey))
  } finally { pair?.secretKey.fill(0); owned.fill(0) }
}
