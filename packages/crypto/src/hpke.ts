import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'
import { ProtocolError, concatBytes, equalBytes, protocolInvariant, utf8 } from '@chronolog/protocol'

export const HPKE_SUITE = 'ML-KEM-768/HKDF-SHA256/AES-256-GCM' as const

const KEM_ID = Uint8Array.of(0x00, 0x41)
const KDF_ID = Uint8Array.of(0x00, 0x01)
const AEAD_ID = Uint8Array.of(0x00, 0x02)
const HPKE_SUITE_ID = concatBytes(utf8('HPKE'), KEM_ID, KDF_ID, AEAD_ID)
const HPKE_VERSION = utf8('HPKE-v1')
const HASH_SIZE = 32

function source(value: Uint8Array): ArrayBuffer {
  // A Node Buffer may be a small view into a larger shared allocation.
  return Uint8Array.from(value).buffer
}

function i2osp(value: number, length: number): Uint8Array {
  protocolInvariant(Number.isSafeInteger(value) && value >= 0 && value < 2 ** (8 * length), 'INTEGER_OUT_OF_RANGE', 'Integer does not fit HPKE field')
  const result = new Uint8Array(length)
  let remainder = value
  for (let index = length - 1; index >= 0; index -= 1) {
    result[index] = remainder & 0xff
    remainder = Math.floor(remainder / 256)
  }
  return result
}

async function hmac(keyBytes: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const key = await globalThis.crypto.subtle.importKey(
    'raw', source(keyBytes), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  )
  return new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', key, source(data)))
}

async function hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Promise<Uint8Array> {
  return hmac(salt.length === 0 ? new Uint8Array(HASH_SIZE) : salt, ikm)
}

async function hkdfExpand(prk: Uint8Array, info: Uint8Array, length: number): Promise<Uint8Array> {
  protocolInvariant(length <= 255 * HASH_SIZE, 'INTEGER_OUT_OF_RANGE', 'HKDF output is too long')
  let previous: Uint8Array = new Uint8Array()
  const blocks: Uint8Array[] = []
  for (let counter = 1; blocks.reduce((sum, block) => sum + block.length, 0) < length; counter += 1) {
    previous = await hmac(prk, concatBytes(previous, info, Uint8Array.of(counter)))
    blocks.push(previous)
  }
  return concatBytes(...blocks).slice(0, length)
}

async function labeledExtract(
  suiteId: Uint8Array,
  salt: Uint8Array,
  label: string,
  ikm: Uint8Array,
): Promise<Uint8Array> {
  return hkdfExtract(salt, concatBytes(HPKE_VERSION, suiteId, utf8(label), ikm))
}

async function labeledExpand(
  suiteId: Uint8Array,
  prk: Uint8Array,
  label: string,
  info: Uint8Array,
  length: number,
): Promise<Uint8Array> {
  return hkdfExpand(prk, concatBytes(i2osp(length, 2), HPKE_VERSION, suiteId, utf8(label), info), length)
}

export interface HpkeCiphertext {
  readonly encapsulatedKey: Uint8Array
  readonly ciphertext: Uint8Array
}

export interface HpkeKeySchedule { readonly key: Uint8Array; readonly nonce: Uint8Array; readonly exporterSecret: Uint8Array }

/**
 * RFC 9180 §5.1 `KeySchedule` for `mode_base` (no PSK) with HKDF-SHA256 and AES-256-GCM
 * (`Nk = 32`, `Nn = 12`). `hpkeSuiteId` is `"HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)`.
 */
export async function hpkeBaseKeySchedule(
  hpkeSuiteId: Uint8Array,
  sharedSecret: Uint8Array,
  info: Uint8Array,
): Promise<HpkeKeySchedule> {
  const pskIdHash = await labeledExtract(hpkeSuiteId, new Uint8Array(), 'psk_id_hash', new Uint8Array())
  const infoHash = await labeledExtract(hpkeSuiteId, new Uint8Array(), 'info_hash', info)
  const keyScheduleContext = concatBytes(Uint8Array.of(0), pskIdHash, infoHash)
  const secret = await labeledExtract(hpkeSuiteId, sharedSecret, 'secret', new Uint8Array())
  let key: Uint8Array | undefined
  let nonce: Uint8Array | undefined
  try {
    key = await labeledExpand(hpkeSuiteId, secret, 'key', keyScheduleContext, 32)
    nonce = await labeledExpand(hpkeSuiteId, secret, 'base_nonce', keyScheduleContext, 12)
    const exporterSecret = await labeledExpand(hpkeSuiteId, secret, 'exp', keyScheduleContext, HASH_SIZE)
    return { key, nonce, exporterSecret }
  } catch (error) {
    key?.fill(0)
    nonce?.fill(0)
    throw error
  } finally {
    secret.fill(0)
  }
}

function keySchedule(sharedSecret: Uint8Array, info: Uint8Array): Promise<HpkeKeySchedule> {
  return hpkeBaseKeySchedule(HPKE_SUITE_ID, sharedSecret, info)
}

async function aesGcmSeal(keyBytes: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  const key = await globalThis.crypto.subtle.importKey('raw', source(keyBytes), 'AES-GCM', false, ['encrypt'])
  return new Uint8Array(await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: source(nonce), additionalData: source(aad), tagLength: 128 }, key, source(plaintext),
  ))
}

async function aesGcmOpen(keyBytes: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  try {
    const key = await globalThis.crypto.subtle.importKey('raw', source(keyBytes), 'AES-GCM', false, ['decrypt'])
    return new Uint8Array(await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: source(nonce), additionalData: source(aad), tagLength: 128 }, key, source(ciphertext),
    ))
  } catch {
    throw new ProtocolError('INVALID_SIGNATURE', 'HPKE ciphertext authentication failed')
  }
}

/** ML-KEM-768 is the sole KEM: neither endpoint can negotiate a classical-only downgrade. */
async function senderContext(recipientPublicKeyBytes: Uint8Array, info: Uint8Array): Promise<{ encapsulatedKey: Uint8Array; context: HpkeKeySchedule }> {
  protocolInvariant(recipientPublicKeyBytes.length === 1184, 'INVALID_KEY', 'ML-KEM-768 public key must contain 1184 bytes')
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(recipientPublicKeyBytes)
  try { return { encapsulatedKey: Uint8Array.from(cipherText), context: await keySchedule(sharedSecret, info) } }
  finally { sharedSecret.fill(0) }
}

async function recipientContext(
  recipientPrivateKey: Uint8Array, recipientPublicKeyBytes: Uint8Array, encapsulatedKey: Uint8Array, info: Uint8Array,
): Promise<HpkeKeySchedule> {
  protocolInvariant(recipientPrivateKey.length === 64 && recipientPublicKeyBytes.length === 1184 && encapsulatedKey.length === 1088,
    'INVALID_KEY', 'Invalid ML-KEM-768 seed, public key, or encapsulation length')
  const owned = recipientPrivateKey.slice()
  let pair: ReturnType<typeof ml_kem768.keygen> | undefined
  try {
    pair = ml_kem768.keygen(owned)
    protocolInvariant(equalBytes(pair.publicKey, recipientPublicKeyBytes), 'INVALID_KEY', 'ML-KEM-768 key pair does not match')
    const sharedSecret = ml_kem768.decapsulate(encapsulatedKey, pair.secretKey)
    try { return await keySchedule(sharedSecret, info) }
    finally { sharedSecret.fill(0) }
  } finally { pair?.secretKey.fill(0); owned.fill(0) }
}

function clearContext(context: HpkeKeySchedule): void {
  context.key.fill(0); context.nonce.fill(0); context.exporterSecret.fill(0)
}

export async function hpkeSealBase(
  recipientPublicKeyBytes: Uint8Array,
  plaintext: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
): Promise<HpkeCiphertext> {
  const { encapsulatedKey, context } = await senderContext(recipientPublicKeyBytes, info)
  try { return { encapsulatedKey, ciphertext: await aesGcmSeal(context.key, context.nonce, plaintext, aad) } }
  finally { clearContext(context) }
}

export async function hpkeOpenBase(
  recipientPrivateKey: Uint8Array,
  recipientPublicKeyBytes: Uint8Array,
  encapsulatedKey: Uint8Array,
  ciphertext: Uint8Array,
  info: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  const context = await recipientContext(recipientPrivateKey, recipientPublicKeyBytes, encapsulatedKey, info)
  try { return await aesGcmOpen(context.key, context.nonce, ciphertext, aad) }
  finally { clearContext(context) }
}

/** RFC 9180 §6.2: application keys use the exporter, never the HPKE traffic key. */
export async function hpkeSendExportBase(
  recipientPublicKeyBytes: Uint8Array, info: Uint8Array, exporterContext: Uint8Array, length: number,
): Promise<{ readonly encapsulatedKey: Uint8Array; readonly exportedSecret: Uint8Array }> {
  const { encapsulatedKey, context } = await senderContext(recipientPublicKeyBytes, info)
  try {
    return { encapsulatedKey, exportedSecret: await labeledExpand(HPKE_SUITE_ID, context.exporterSecret, 'sec', exporterContext, length) }
  } finally { clearContext(context) }
}

/** The caller authenticates the encapsulation and its complete application context. */
export async function hpkeReceiveExportBase(
  recipientPrivateKey: Uint8Array, recipientPublicKeyBytes: Uint8Array, encapsulatedKey: Uint8Array,
  info: Uint8Array, exporterContext: Uint8Array, length: number,
): Promise<Uint8Array> {
  const context = await recipientContext(recipientPrivateKey, recipientPublicKeyBytes, encapsulatedKey, info)
  try { return await labeledExpand(HPKE_SUITE_ID, context.exporterSecret, 'sec', exporterContext, length) }
  finally { clearContext(context) }
}
