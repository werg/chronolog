import { generateMlKemKeyPair, KEY_BOX_SUITE_MLKEM, MLKEM_SEED_BYTES, type KeyBoxSuite } from '@chronolog/crypto'
import { bytesToHex } from '@chronolog/authority'
import { protocolInvariant } from '@chronolog/protocol'

export { KEY_BOX_SUITE_MLKEM, type KeyBoxSuite }

/** ML-KEM-768 public key and its compact 64-byte private seed. */
export interface WrapKeyPair { readonly publicKey: string; readonly privateKey: Uint8Array }

/** Generate the sole application wrap-key type: pure ML-KEM-768. */
export async function createWrapKeyPair(seed?: Uint8Array): Promise<WrapKeyPair> {
  const pair = generateMlKemKeyPair(seed)
  return { publicKey: bytesToHex(pair.publicKey), privateKey: pair.secretKey }
}

/** Validate and copy a compact ML-KEM-768 private seed. Never accepts PKCS#8 or classical keys. */
export async function importWrapPrivateKey(seed: Uint8Array): Promise<Uint8Array> {
  protocolInvariant(seed.length === MLKEM_SEED_BYTES, 'INVALID_KEY', 'ML-KEM-768 seed must be 64 bytes')
  return seed.slice()
}
