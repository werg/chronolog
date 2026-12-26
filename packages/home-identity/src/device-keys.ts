/**
 * Centralized single-seed Device Identity with unlinkable per-facet ML-DSA-65 key derivation.
 *
 * A physical device holds ONE 32-byte master seed. From it:
 *   - Home & Named identity uses a stable ML-DSA-65 signing key + ML-KEM-768 wrap key.
 *   - Every (facet, place, season) derives a mathematically unlinkable ML-DSA-65 signing key via HKDF-SHA256.
 *
 * Result: one device key to enroll/manage/revoke in Home, zero cross-facet public-key correlation on the wire,
 * and NO separate long-lived pseudonym keypair.
 */
import { bytesToHex, concatBytes, encodeCanonicalCbor, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  generateMlKemKeyPair,
  hkdfSha256,
  mldsa65PublicKeyFromSeedSync,
  mlkemOpenBase,
  mlkemSealBase,
  signMLDSA65Sync,
  verifyMLDSA65Sync,
  type MlKemKeyPair,
} from '@chronolog/crypto'

export interface MlDsaKeyPair {
  readonly seed: Uint8Array
  readonly publicKey: Uint8Array
  /** Chronolog principalId = SHA-256("chronolog/principal/v2" || CBOR(["ml-dsa-65", pubkey])) */
  readonly keyId: Uint8Array
  readonly keyIdHex: string
}

export interface DeviceIdentity {
  readonly deviceId: string
  readonly label: string
  readonly masterSeed: Uint8Array
  readonly homeSigning: MlDsaKeyPair
  readonly wrapKey: MlKemKeyPair
  readonly wrapPublicKeyHex: string
}

export interface FacetDeviceContext {
  /** Random 32-byte facet salt stored in Home's encrypted facet box (isolates facets). */
  readonly facetSalt: Uint8Array
  /** Relying party / Place identifier (e.g. "space:<uuid>", "log:<hex>", "site:https://..."). */
  readonly place: string
  /** Season identifier (e.g. ISO week or monotonic season number). */
  readonly season: string
}

export interface SealedEnvelope {
  readonly encapsulatedKeyHex: string
  readonly ciphertextHex: string
}

const PRINCIPAL_PREFIX = /* @__PURE__ */ utf8('chronolog/principal/v2')
const HOME_SIGN_INFO = /* @__PURE__ */ utf8('chronolog/home-device/sign/v1')
const HOME_WRAP_INFO = /* @__PURE__ */ utf8('chronolog/home-device/wrap/v1')
const FACET_KEY_INFO = /* @__PURE__ */ utf8('chronolog/facet-device-key/v1')
const DELEGATION_SEAL_INFO = /* @__PURE__ */ utf8('chronolog/facet-delegation-seal/v1')

/** Compute Chronolog's normative 32-byte principalId for an ML-DSA-65 public key. */
export function mldsaKeyId(publicKey: Uint8Array): Uint8Array {
  return sha256Sync(concatBytes(PRINCIPAL_PREFIX, encodeCanonicalCbor(['ml-dsa-65', publicKey])))
}

/** Construct an ML-DSA-65 keypair and its Chronolog keyId from a 32-byte seed. */
export function mldsaKeyPairFromSeed(seed: Uint8Array): MlDsaKeyPair {
  if (seed.length !== 32) throw new Error('HOME_DEVICE: ML-DSA-65 seed must be 32 bytes')
  const publicKey = mldsa65PublicKeyFromSeedSync(seed)
  const keyId = mldsaKeyId(publicKey)
  return {
    seed: seed.slice(),
    publicKey,
    keyId,
    keyIdHex: bytesToHex(keyId),
  }
}

/** Generate a fresh single-seed DeviceIdentity (or reconstruct deterministically from a 32-byte masterSeed). */
export function createDeviceIdentity(label: string, masterSeed?: Uint8Array): DeviceIdentity {
  const seed = masterSeed ? masterSeed.slice() : globalThis.crypto.getRandomValues(new Uint8Array(32))
  if (seed.length !== 32) throw new Error('HOME_DEVICE: masterSeed must be 32 bytes')
  const signSeed = hkdfSha256(seed, new Uint8Array(0), HOME_SIGN_INFO, 32)
  const wrapSeed = hkdfSha256(seed, new Uint8Array(0), HOME_WRAP_INFO, 64)
  const homeSigning = mldsaKeyPairFromSeed(signSeed)
  const wrapKey = generateMlKemKeyPair(wrapSeed)
  return {
    deviceId: `dev_${homeSigning.keyIdHex.slice(0, 24)}`,
    label,
    masterSeed: seed,
    homeSigning,
    wrapKey,
    wrapPublicKeyHex: bytesToHex(wrapKey.publicKey),
  }
}

/**
 * Derive an unlinkable ML-DSA-65 signing keypair for a specific (device, facet, place, season).
 *
 * Two different facets or two different places on the SAME device produce computationally
 * indistinguishable, completely independent ML-DSA-65 public keys, while remaining deterministic
 * from the device's single master seed.
 */
export function deriveFacetDeviceKey(masterSeed: Uint8Array, ctx: FacetDeviceContext): MlDsaKeyPair {
  if (masterSeed.length !== 32) throw new Error('HOME_DEVICE: masterSeed must be 32 bytes')
  if (ctx.facetSalt.length !== 32) throw new Error('HOME_DEVICE: facetSalt must be 32 bytes')
  const salt = sha256Sync(concatBytes(ctx.facetSalt, encodeCanonicalCbor([ctx.place, ctx.season])))
  const derivedSeed = hkdfSha256(masterSeed, salt, FACET_KEY_INFO, 32)
  return mldsaKeyPairFromSeed(derivedSeed)
}

/** Sign arbitrary canonical bytes with an ML-DSA-65 keypair. */
export function signBytes(key: MlDsaKeyPair, domain: string, payload: Uint8Array): Uint8Array {
  const msg = concatBytes(utf8(domain), payload)
  return signMLDSA65Sync(key.seed, msg)
}

/** Verify an ML-DSA-65 signature over domain-separated bytes. */
export function verifyBytes(publicKey: Uint8Array, domain: string, payload: Uint8Array, signature: Uint8Array): boolean {
  try {
    const msg = concatBytes(utf8(domain), payload)
    return verifyMLDSA65Sync(publicKey, msg, signature)
  } catch {
    return false
  }
}

/** Seal a JSON payload to a recipient device's ML-KEM-768 wrap public key (HPKE base mode). */
export async function sealForDevice(
  recipientWrapPublicKey: Uint8Array,
  aadLabel: string,
  payload: unknown,
): Promise<SealedEnvelope> {
  const plaintext = utf8(JSON.stringify(payload))
  const sealed = await mlkemSealBase(recipientWrapPublicKey, plaintext, DELEGATION_SEAL_INFO, utf8(aadLabel))
  return {
    encapsulatedKeyHex: bytesToHex(sealed.encapsulatedKey),
    ciphertextHex: bytesToHex(sealed.ciphertext),
  }
}

/** Open an HPKE-sealed JSON payload using a device's ML-KEM-768 wrap secret seed. */
export async function openForDevice<T>(
  device: Pick<DeviceIdentity, 'wrapKey'>,
  aadLabel: string,
  envelope: SealedEnvelope,
): Promise<T> {
  const plaintext = await mlkemOpenBase(
    device.wrapKey.secretKey,
    hexToBytes(envelope.encapsulatedKeyHex),
    hexToBytes(envelope.ciphertextHex),
    DELEGATION_SEAL_INFO,
    utf8(aadLabel),
  )
  return JSON.parse(new TextDecoder().decode(plaintext)) as T
}
