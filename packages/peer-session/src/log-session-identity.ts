import { bytesToHex, concatBytes, equalBytes, perfTimeAsync, principalIdHexSync, principalOf, sha256Sync, utf8, type KeyHex, type PrincipalId } from '@chronolog/canonical'
import {
  decryptEpochPayload,
  encryptEpochPayload,
  epochKeyCommitment,
  generateMlKemKeyPair,
  hkdfSha256,
  KEY_BOX_SUITE_MLKEM,
  mldsa65PublicKeyFromSeedSync,
  mlkemOpenBase,
  mlkemSealBase,
  signMLDSA65Sync,
} from '@chronolog/crypto'
import {
  decodeKernelCbor,
  encodeKernelCbor,
} from '@chronolog/kernel'

/**
 * A principal's keys (a device's, a keyring's, a service's): its ML-DSA-65 signing key and its
 * ML-KEM-768 wrap key. It names no account: a log learns a device's account from its sign-in
 * (`join`, a guest write's credential) and its creator's from `createLog({ creatorAccountId })`.
 */
export interface LogPrincipalIdentity {
  readonly publicKey: Uint8Array
  readonly publicKeyHex: KeyHex
  /** The id of the signing key: how the log, and everybody on it, names this principal. */
  readonly id: PrincipalId
  readonly signingSeed: Uint8Array
  readonly wrapPublicKey: Uint8Array
  readonly wrapSecretKey: Uint8Array
}

/**
 * What a session signs batches and committee votes with (`LogSession.orderingKey`): the signing half
 * of a principal made for this alone (`createLogIdentity`).
 */
export type OrderingKey = Pick<LogPrincipalIdentity, 'publicKeyHex' | 'signingSeed'>

export function createLogIdentity(options?: {
  readonly signingSeed?: Uint8Array
  readonly wrapSeed?: Uint8Array
}): LogPrincipalIdentity {
  const signingSeed = options?.signingSeed
    ? Uint8Array.from(options.signingSeed)
    : globalThis.crypto.getRandomValues(new Uint8Array(32))
  const publicKey = mldsa65PublicKeyFromSeedSync(signingSeed)
  const kem = generateMlKemKeyPair(options?.wrapSeed)
  return {
    publicKey,
    publicKeyHex: bytesToHex(publicKey) as KeyHex,
    id: principalIdHexSync(publicKey),
    signingSeed,
    wrapPublicKey: kem.publicKey,
    wrapSecretKey: kem.secretKey,
  }
}

/**
 * A principal whose keys all derive from one secret of at least 32 bytes (a keyring: a passkey's
 * PRF output, a recovery secret): `seed = HKDF-SHA256(secret, salt, info)`, then its ML-DSA-65
 * signing seed `HKDF(seed, '', info + '/ML-DSA-65')` and its 64-byte ML-KEM-768 seed
 * `HKDF(seed, '', info + '/ML-KEM-768')`. Whoever holds the secret derives the same principal;
 * another `info` or `salt` (a log id, say) gives an unrelated one. The caller zeroes `secret`.
 */
export function deriveLogPrincipal(
  secret: Uint8Array,
  info: string,
  options: { readonly salt?: Uint8Array } = {},
): LogPrincipalIdentity {
  if (!(secret instanceof Uint8Array) || secret.byteLength < 32) throw new Error('PRINCIPAL_SECRET_INVALID: a principal secret has at least 32 bytes')
  if (info.length === 0) throw new Error('PRINCIPAL_INFO_INVALID: name what the principal is for')
  const seed = hkdfSha256(secret, options.salt ?? new Uint8Array(0), utf8(info), 32)
  const signingSeed = hkdfSha256(seed, new Uint8Array(0), utf8(`${info}/ML-DSA-65`), 32)
  const wrapSeed = hkdfSha256(seed, new Uint8Array(0), utf8(`${info}/ML-KEM-768`), 64)
  try {
    return createLogIdentity({ signingSeed, wrapSeed })
  } finally {
    seed.fill(0)
    signingSeed.fill(0)
    wrapSeed.fill(0)
  }
}

export function generateEpochKey(): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(32))
}

export interface GroupLockbox {
  readonly suite: typeof KEY_BOX_SUITE_MLKEM
  readonly group: string
  readonly epoch: number
  /** The id of the recipient's key. */
  readonly recipientHex: PrincipalId
  readonly keyCommitment: string
  readonly encapsulatedKey: Uint8Array
  readonly ciphertext: Uint8Array
}

export async function sealGroupLockbox(params: {
  readonly logId: string
  readonly group: string
  readonly epoch: number
  readonly epochKey: Uint8Array
  /** The recipient's key, or its id. */
  readonly recipientHex: string
  readonly recipientWrapPublicKey: Uint8Array
  /** The recipient's hidden-sender pseudonym seed for this epoch (`createPseudonym().seed`). */
  readonly pseudonymSeed?: Uint8Array
}): Promise<GroupLockbox> {
  const commitment = epochKeyCommitment(params.epochKey), recipientHex = principalOf(params.recipientHex)
  if (params.pseudonymSeed !== undefined && params.pseudonymSeed.length !== 32) throw new Error('PSEUDONYM_SEED_INVALID')
  const info = utf8(`chronolog/lockbox/v4:${KEY_BOX_SUITE_MLKEM}:${params.logId}:${params.group}:${params.epoch}`)
  const aad = encodeKernelCbor({
    suite: KEY_BOX_SUITE_MLKEM,
    logId: params.logId,
    group: params.group,
    epoch: params.epoch,
    recipientHex,
    keyCommitment: commitment,
  })
  const plaintext =
    params.pseudonymSeed === undefined ? params.epochKey : concatBytes(params.epochKey, params.pseudonymSeed)
  const sealed = await mlkemSealBase(params.recipientWrapPublicKey, plaintext, info, aad)
  return {
    suite: KEY_BOX_SUITE_MLKEM,
    group: params.group,
    epoch: params.epoch,
    recipientHex,
    keyCommitment: commitment,
    encapsulatedKey: sealed.encapsulatedKey,
    ciphertext: sealed.ciphertext,
  }
}

/** Open a lockbox: the epoch key, and the recipient's pseudonym seed if one was sealed with it. */
export async function openGroupLockbox(params: {
  readonly logId: string
  readonly lockbox: GroupLockbox
  readonly identity: LogPrincipalIdentity
}): Promise<{ readonly epochKey: Uint8Array; readonly pseudonymSeed?: Uint8Array }> {
  if (params.lockbox.recipientHex !== params.identity.id) {
    throw new Error('LOCKBOX_RECIPIENT_MISMATCH')
  }
  // The suite is bound into the sealed box: a box relabelled to another suite opens under none
  if (params.lockbox.suite !== KEY_BOX_SUITE_MLKEM) throw new Error('LOCKBOX_SUITE_UNSUPPORTED')
  const info = utf8(`chronolog/lockbox/v4:${params.lockbox.suite}:${params.logId}:${params.lockbox.group}:${params.lockbox.epoch}`)
  const aad = encodeKernelCbor({
    suite: params.lockbox.suite,
    logId: params.logId,
    group: params.lockbox.group,
    epoch: params.lockbox.epoch,
    recipientHex: params.lockbox.recipientHex,
    keyCommitment: params.lockbox.keyCommitment,
  })
  const opened = await perfTimeAsync('decrypt.lockbox', () => mlkemOpenBase(
    params.identity.wrapSecretKey,
    params.lockbox.encapsulatedKey,
    params.lockbox.ciphertext,
    info,
    aad,
  ))
  if (opened.length !== 32 && opened.length !== 64) throw new Error('LOCKBOX_COMMITMENT_MISMATCH')
  const epochKey = opened.slice(0, 32)
  if (epochKeyCommitment(epochKey) !== params.lockbox.keyCommitment) throw new Error('LOCKBOX_COMMITMENT_MISMATCH')
  return opened.length === 64 ? { epochKey, pseudonymSeed: opened.slice(32) } : { epochKey }
}

/** A hidden-sender pseudonym for one group epoch: its signing seed, public key, and the hash the log lists. */
export function createPseudonym(seed: Uint8Array = globalThis.crypto.getRandomValues(new Uint8Array(32))): {
  readonly seed: Uint8Array
  readonly publicKey: Uint8Array
  readonly hash: string
} {
  const publicKey = mldsa65PublicKeyFromSeedSync(seed)
  return { seed, publicKey, hash: pseudonymHash(publicKey) }
}

/** The hash under which a log lists a pseudonym public key. */
export function pseudonymHash(publicKey: Uint8Array): string {
  return bytesToHex(sha256Sync(concatBytes(utf8('chronolog/pseudonym/v3:'), publicKey)))
}
