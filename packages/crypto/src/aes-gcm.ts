import { HostFaultError, ProtocolError, hostFaultIn } from '@chronolog/protocol'

export function source(value: Uint8Array): ArrayBuffer {
  // A Node Buffer may be a small view into a larger shared allocation.
  return Uint8Array.from(value).buffer
}

const TAG_BYTES = 16

/**
 * Open an AES-256-GCM ciphertext. `INVALID_SIGNATURE` (with the text `refused`) is what the ciphertext itself brings about, on every device: it
 * is no bytes, too short for its tag, or not authentic (`OperationError`). Anything else, a mistake in this call included, says nothing about it
 * and is a `HostFaultError`.
 */
export async function aesGcmOpen(keyBytes: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array, refused: string): Promise<Uint8Array> {
  if (keyBytes.length !== 32 || nonce.length !== 12) throw new HostFaultError(`decryption: a key of ${keyBytes.length} bytes and a nonce of ${nonce.length}`)
  if (!(ciphertext instanceof Uint8Array)) throw new ProtocolError('INVALID_SIGNATURE', refused)
  try {
    // A view whose buffer was handed to another thread looks empty as well, and only that one throws here
    if (ciphertext.length === 0) void new Uint8Array(ciphertext.buffer)
    if (ciphertext.length < TAG_BYTES) throw new ProtocolError('INVALID_SIGNATURE', refused)
    const key = await globalThis.crypto.subtle.importKey('raw', source(keyBytes), 'AES-GCM', false, ['decrypt'])
    return new Uint8Array(await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: source(nonce), additionalData: source(aad), tagLength: 8 * TAG_BYTES }, key, source(ciphertext),
    ))
  } catch (error) {
    if (error instanceof ProtocolError) throw error
    if (error instanceof Error && error.name === 'OperationError') throw new ProtocolError('INVALID_SIGNATURE', refused)
    throw hostFaultIn(error) ?? new HostFaultError(`decryption: ${String(error)}`, { cause: error })
  }
}
