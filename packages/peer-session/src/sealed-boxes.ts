import { hexToBytes, utf8 } from '@chronolog/canonical'
import { decryptEpochPayload } from '@chronolog/crypto'
import { check } from '@chronolog/authority'
import type { JsonValue } from '@chronolog/protocol'
import type { ApplicationDevice } from './device.js'
import { hpkeOpenEpochKey } from './genesis.js'
import type { SealedRecipientBox } from './session-model.js'

/**
 * Open an explicitly addressed box using a device's retained wrap keys. No log,
 * replica, admission policy or plaintext key transfer is needed to receive it.
 * The original log scope is authenticated by both HPKE and the payload AEAD.
 */
export async function unsealRecipientBox<T = JsonValue>(
  device: Pick<ApplicationDevice, 'identity' | 'wrapKey' | 'pqWrapKey'>,
  box: SealedRecipientBox | string,
): Promise<T> {
  const parsed: unknown = typeof box === 'string' ? JSON.parse(box) : box
  check(parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed), 'SEALED_BOX_INVALID')
  const sb = parsed as SealedRecipientBox
  check(sb.format === 'chronolog-sealed/v1' && (sb.encoding === 'json' || sb.encoding === 'bytes'), 'SEALED_BOX_INVALID')
  check(typeof sb.logId === 'string' && /^[0-9a-f]{64}$/u.test(sb.logId), 'SEALED_BOX_SCOPE_INVALID')
  check(sb.boxes !== null && typeof sb.boxes === 'object', 'SEALED_BOX_INVALID')
  const myBox = sb.boxes[device.identity.publicKey]
  check(myBox !== undefined, 'SEALED_BOX_NOT_A_RECIPIENT')
  const dek = await hpkeOpenEpochKey(device.wrapKey.privateKey, device.wrapKey.publicKey, myBox, `${sb.logId}:sealed`, 0, device.pqWrapKey?.secretKey)
  try {
    const plaintext = await decryptEpochPayload(dek, {
      epoch: 0n, nonce: hexToBytes(sb.nonce), ciphertext: hexToBytes(sb.ciphertext),
    }, utf8(`chronolog-sealed/v1:${sb.logId}:${sb.encoding}`))
    return sb.encoding === 'bytes' ? plaintext as unknown as T : JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext)) as T
  } finally { dek.fill(0) }
}
