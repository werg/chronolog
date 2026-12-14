/**
 * ML-DSA-65 and the portable signed-record codec, apart from the page log: the entry a tab, a CLI
 * or a host that only signs or verifies loads (the root entry carries the whole session). One wasm
 * module serves every entry of this package; workerd installs it once (`installMLDSA65Module`).
 */
export {
  installMLDSA65Module,
  SIGNING_ALGORITHM, SIGNING_CONTEXT, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, MLDSA65_SEED_BYTES,
  isSigningPublicKeyHex, isSignatureHex,
  generateSigningKeyPair, importSigningPrivateKey, exportSigningPrivateKey, importSigningPublicKey, signingPublicKey, destroySigningPrivateKey,
  signMLDSA65, verifyMLDSA65, signMLDSA65Sync, verifyMLDSA65Sync, mldsa65PublicKeyFromSeedSync,
  type SigningPrivateKey, type SigningKeyPair,
} from '@chronolog/protocol'
export { signRecord, verifyRecord, recordDigest, createSigningIdentity, exportSigningIdentity, importSigningIdentity, type Signed, type SigningIdentity } from '@chronolog/authority/codec'
