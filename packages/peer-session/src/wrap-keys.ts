import { generateXWingKeyPair, KEY_BOX_SUITE_XWING, XWING_SECRET_KEY_BYTES, type KeyBoxSuite } from '@chronolog/crypto'
import { bytesToHex } from '@chronolog/authority'
import { protocolInvariant } from '@chronolog/protocol'

export { KEY_BOX_SUITE_XWING, type KeyBoxSuite }

/** X-Wing public key and its compact 32-byte private seed. */
export interface WrapKeyPair { readonly publicKey: string; readonly privateKey: Uint8Array }

/** Generate the sole application wrap-key type: X-Wing (ML-KEM-768 + X25519). */
export async function createWrapKeyPair(seed?: Uint8Array): Promise<WrapKeyPair> {
  const pair = generateXWingKeyPair(seed)
  return { publicKey: bytesToHex(pair.publicKey), privateKey: pair.secretKey }
}

/** Validate and copy a compact X-Wing private seed. Never accepts PKCS#8 or classical keys. */
export async function importWrapPrivateKey(seed: Uint8Array): Promise<Uint8Array> {
  protocolInvariant(seed.length === XWING_SECRET_KEY_BYTES, 'INVALID_KEY', 'X-Wing seed must be 32 bytes')
  return seed.slice()
}
