import { gcm } from '@noble/ciphers/aes.js'

/**
 * AES-256-GCM in the calling thread (128-bit tag): the same bytes WebCrypto's `AES-GCM` gives,
 * without its round trip through a worker pool. For small records on a latency path (a link's live
 * lane); bulk data stays on WebCrypto.
 */
export function aes256GcmSealSync(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Uint8Array {
  return gcm(key, nonce, aad).encrypt(plaintext)
}

/** Open what `aes256GcmSealSync` (or WebCrypto) sealed; throws when the record does not authenticate. */
export function aes256GcmOpenSync(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, sealed: Uint8Array): Uint8Array {
  return gcm(key, nonce, aad).decrypt(sealed)
}
