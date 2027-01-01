import { hkdfSha256, hmacSha256Sync, hpkeBaseKeySchedule, mlkemDecapsulate, mlkemEncapsulate, MLKEM_ENCAPSULATED_KEY_BYTES, type HpkeKeySchedule } from '@chronolog/crypto'
import { concatBytes, utf8 } from './bytes.js'
import { RelayError, relayCheck } from './problem.js'
import { sizeClass } from './rules.js'

/**
 * The envelope of Oblivious HTTP (RFC 9458 §4.3, §4.4), byte for byte, with the one suite ML-KEM-768, HKDF-SHA256,
 * AES-256-GCM. HPKE's registry has ML-KEM-768 as 0x0041 (draft-ietf-hpke-pq-05 §3); RFC 9458 takes any KEM of that registry.
 */
export const REQUEST_TYPE = 'message/ohttp-req'
export const RESPONSE_TYPE = 'message/ohttp-res'
const SUITE = Uint8Array.of(0x00, 0x41, 0x00, 0x01, 0x00, 0x02)
const HPKE_SUITE = concatBytes(utf8('HPKE'), SUITE)
const HEADER_BYTES = 1 + SUITE.length
const TAG_BYTES = 16
const SECRET_BYTES = 32

export const REQUEST_OVERHEAD = HEADER_BYTES + MLKEM_ENCAPSULATED_KEY_BYTES + TAG_BYTES
export const RESPONSE_OVERHEAD = SECRET_BYTES + TAG_BYTES

/** Sizes are powers of two from here up, so a size tells at most which of a dozen classes a message is in. */
export const SMALLEST_CLASS = 4 * 1024
export const LARGEST_CLASS = 4 * 1024 * 1024

export function pad(message: Uint8Array, largest: number = LARGEST_CLASS): Uint8Array {
  const size = sizeClass(message.length, SMALLEST_CLASS, largest)
  relayCheck(size > 0, 'RELAY_TOO_LARGE', `${message.length} bytes do not fit the largest size class, ${largest}`)
  const out = new Uint8Array(size)
  out.set(message)
  return out
}

/** A relay passes on only what is padded: whoever forgets it would stand out. */
export function isSealedRequestSize(length: number, largest: number = LARGEST_CLASS): boolean {
  const size = length - REQUEST_OVERHEAD
  return size > 0 && sizeClass(size, SMALLEST_CLASS, largest) === size
}

const raw = (bytes: Uint8Array): ArrayBuffer => Uint8Array.from(bytes).buffer
async function seal(key: Uint8Array, nonce: Uint8Array, message: Uint8Array): Promise<Uint8Array> {
  const held = await crypto.subtle.importKey('raw', raw(key), 'AES-GCM', false, ['encrypt'])
  return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: raw(nonce) }, held, raw(message)))
}
async function open(key: Uint8Array, nonce: Uint8Array, sealed: Uint8Array): Promise<Uint8Array> {
  const held = await crypto.subtle.importKey('raw', raw(key), 'AES-GCM', false, ['decrypt'])
  try { return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw(nonce) }, held, raw(sealed))) }
  catch (error) {
    if (error instanceof Error && error.name === 'OperationError') throw new RelayError('RELAY_ENVELOPE_INVALID', 'it was not sealed to this key, or was changed')
    throw error
  }
}

const requestInfo = (header: Uint8Array): Uint8Array => concatBytes(utf8('message/bhttp request'), Uint8Array.of(0), header)
/** HPKE's `Export` (RFC 9180 §5.3) of 32 bytes: one block of LabeledExpand, so one HMAC. */
const responseSecret = ({ exporterSecret }: HpkeKeySchedule): Uint8Array =>
  hmacSha256Sync(exporterSecret, concatBytes(Uint8Array.of(0, SECRET_BYTES), utf8('HPKE-v1'), HPKE_SUITE, utf8('sec'), utf8('message/bhttp response'), Uint8Array.of(1)))
const forget = ({ key, nonce, exporterSecret }: HpkeKeySchedule): void => { key.fill(0); nonce.fill(0); exporterSecret.fill(0) }

function responseKeys(secret: Uint8Array, encapsulated: Uint8Array, responseNonce: Uint8Array): { readonly key: Uint8Array; readonly nonce: Uint8Array } {
  const salt = concatBytes(encapsulated, responseNonce)
  return { key: hkdfSha256(secret, salt, utf8('key'), 32), nonce: hkdfSha256(secret, salt, utf8('nonce'), 12) }
}

export interface SealedRequest {
  readonly sealed: Uint8Array
  /** Opens the one answer to this request. */
  readonly openResponse: (sealed: Uint8Array) => Promise<Uint8Array>
}

export async function sealRequest(publicKey: Uint8Array, keyId: number, message: Uint8Array): Promise<SealedRequest> {
  const header = concatBytes(Uint8Array.of(keyId), SUITE)
  const { ciphertext: encapsulated, sharedSecret } = mlkemEncapsulate(publicKey)
  const context = await hpkeBaseKeySchedule(HPKE_SUITE, sharedSecret, requestInfo(header))
  sharedSecret.fill(0)
  const secret = responseSecret(context)
  try {
    return {
      sealed: concatBytes(header, encapsulated, await seal(context.key, context.nonce, message)),
      openResponse: sealed => {
        const { key, nonce } = responseKeys(secret, encapsulated, sealed.slice(0, SECRET_BYTES))
        return open(key, nonce, sealed.slice(SECRET_BYTES))
      },
    }
  } finally { forget(context) }
}

export interface OpenedRequest {
  readonly message: Uint8Array
  /** New for every request (RFC 9458 §6.5): a request with one that was there before is a repetition. */
  readonly encapsulated: Uint8Array
  readonly sealResponse: (message: Uint8Array) => Promise<Uint8Array>
}

/** The key that a sealed request names, or null if it is none of ours by its form. */
export function requestKeyId(sealed: Uint8Array): number | null {
  return sealed.length >= REQUEST_OVERHEAD && SUITE.every((byte, at) => sealed[1 + at] === byte) ? sealed[0]! : null
}

export async function openRequest(secretKey: Uint8Array, sealed: Uint8Array): Promise<OpenedRequest> {
  relayCheck(requestKeyId(sealed) !== null, 'RELAY_ENVELOPE_INVALID', 'not a sealed request of this suite')
  const header = sealed.slice(0, HEADER_BYTES), encapsulated = sealed.slice(HEADER_BYTES, HEADER_BYTES + MLKEM_ENCAPSULATED_KEY_BYTES)
  const shared = mlkemDecapsulate(secretKey, encapsulated)
  const context = await hpkeBaseKeySchedule(HPKE_SUITE, shared, requestInfo(header))
  shared.fill(0)
  const secret = responseSecret(context)
  try {
    return {
      message: await open(context.key, context.nonce, sealed.subarray(HEADER_BYTES + encapsulated.length)),
      encapsulated,
      sealResponse: async message => {
        // A nonce of its own for every answer, so that the answer to a repeated request never uses a key twice
        const responseNonce = crypto.getRandomValues(new Uint8Array(SECRET_BYTES))
        const { key, nonce } = responseKeys(secret, encapsulated, responseNonce)
        return concatBytes(responseNonce, await seal(key, nonce, message))
      },
    }
  } finally { forget(context) }
}
