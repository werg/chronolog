import { bytesToHex, equalBytes, perfTimeAsync, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  decryptEpochPayload,
  encryptEpochPayload,
  epochKeyCommitment,
  generateMlKemKeyPair,
  hkdfSha256,
  hmacSha256Sync,
  KEY_BOX_SUITE_MLKEM,
  mldsa65PublicKeyFromSeedSync,
  mlkemOpenBase,
  mlkemSealBase,
  signMLDSA65Sync,
  verifyMLDSA65Sync,
} from '@chronolog/crypto'
import {
  computeFactId,
  decodeKernelCbor,
  decodeSignedFact,
  encodeEnvelopeOuterPayload,
  encodeKernelCbor,
  encodeSignedFact,
  signOuterNoticeHeader,
  verifySignedFact,
  type EncryptedFactEnvelope,
  type OuterNoticeHeader,
  type SignedFact,
} from '@chronolog/kernel'

/**
 * A principal's keys (a device's, a keyring's, a service's): its ML-DSA-65 signing key and its
 * ML-KEM-768 wrap key. It names no account: a log learns a device's account from its sign-in
 * (`join`, a guest write's credential) and its creator's from `createLog({ creatorAccountId })`.
 */
export interface LogPrincipalIdentity {
  readonly publicKey: Uint8Array
  readonly publicKeyHex: string
  readonly signingSeed: Uint8Array
  readonly wrapPublicKey: Uint8Array
  readonly wrapSecretKey: Uint8Array
}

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
    publicKeyHex: bytesToHex(publicKey),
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

export interface BootAuthProof {
  readonly principal: Uint8Array
  readonly nonce: string
  readonly issuedAtMs: number
  readonly signature: Uint8Array
}

const BOOT_AUTH_DOMAIN = utf8('chronolog/boot-auth/v3')

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length)
  out.set(a, 0)
  out.set(b, a.length)
  return out
}

export function createBootAuthProof(
  identity: LogPrincipalIdentity,
  logId: string,
  nonce: string,
  issuedAtMs: number,
): BootAuthProof {
  const body = encodeKernelCbor({
    logId,
    principal: identity.publicKey,
    nonce,
    issuedAtMs,
  })
  const signature = signMLDSA65Sync(identity.signingSeed, concatBytes(BOOT_AUTH_DOMAIN, body))
  return {
    principal: identity.publicKey,
    nonce,
    issuedAtMs,
    signature,
  }
}

export function verifyBootAuthProof(logId: string, proof: BootAuthProof): boolean {
  try {
    const body = encodeKernelCbor({
      logId,
      principal: proof.principal,
      nonce: proof.nonce,
      issuedAtMs: proof.issuedAtMs,
    })
    return verifyMLDSA65Sync(proof.principal, concatBytes(BOOT_AUTH_DOMAIN, body), proof.signature)
  } catch {
    return false
  }
}

export function generateEpochKey(): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(32))
}

export interface GroupLockbox {
  readonly suite: typeof KEY_BOX_SUITE_MLKEM
  readonly group: string
  readonly epoch: number
  readonly recipientHex: string
  readonly keyCommitment: string
  readonly encapsulatedKey: Uint8Array
  readonly ciphertext: Uint8Array
}

export async function sealGroupLockbox(params: {
  readonly logId: string
  readonly group: string
  readonly epoch: number
  readonly epochKey: Uint8Array
  readonly recipientPublicKeyHex: string
  readonly recipientWrapPublicKey: Uint8Array
  /** The recipient's hidden-sender pseudonym seed for this epoch (`createPseudonym().seed`). */
  readonly pseudonymSeed?: Uint8Array
}): Promise<GroupLockbox> {
  const commitment = epochKeyCommitment(params.epochKey)
  if (params.pseudonymSeed !== undefined && params.pseudonymSeed.length !== 32) throw new Error('PSEUDONYM_SEED_INVALID')
  const info = utf8(`chronolog/lockbox/v4:${KEY_BOX_SUITE_MLKEM}:${params.logId}:${params.group}:${params.epoch}`)
  const aad = encodeKernelCbor({
    suite: KEY_BOX_SUITE_MLKEM,
    logId: params.logId,
    group: params.group,
    epoch: params.epoch,
    recipientHex: params.recipientPublicKeyHex,
    keyCommitment: commitment,
  })
  const plaintext =
    params.pseudonymSeed === undefined ? params.epochKey : concatBytes(params.epochKey, params.pseudonymSeed)
  const sealed = await mlkemSealBase(params.recipientWrapPublicKey, plaintext, info, aad)
  return {
    suite: KEY_BOX_SUITE_MLKEM,
    group: params.group,
    epoch: params.epoch,
    recipientHex: params.recipientPublicKeyHex,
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
  if (params.lockbox.recipientHex !== params.identity.publicKeyHex) {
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

/**
 * The id of the notice subscription a device holds for `group` (`registerSubscription` with
 * `device`): the same on every reopen of that device, different for another device of the signer.
 */
export function deviceSubscriptionId(subscriberHex: string, logId: string, group: string, device: string): string {
  return `sub-${bytesToHex(sha256Sync(utf8(`device-subscription:${subscriberHex}:${logId}:${group}:${device}`))).slice(0, 32)}`
}

export function deriveNotifyKey(epochKey: Uint8Array, group: string, epoch: number): Uint8Array {
  return hmacSha256Sync(epochKey, utf8(`chronolog/notify-key/v1:${group}:${epoch}`))
}

export function computeOpaqueNoticeTag(notifyKey: Uint8Array, selector: string): string {
  return bytesToHex(hmacSha256Sync(notifyKey, utf8(selector)))
}

export interface NotificationViewSpec {
  readonly viewHash: string
  readonly version: string
  extractSelectors(fact: SignedFact): readonly string[]
}

export function createNotificationView(
  version: string,
  extractSelectors: (fact: SignedFact) => readonly string[],
): NotificationViewSpec {
  const viewHash = bytesToHex(sha256Sync(utf8(`chronolog/notify-view/v1:${version}`)))
  return { viewHash, version, extractSelectors }
}

export function buildSignedOuterNoticeHeader(params: {
  readonly fact: SignedFact
  readonly group: string
  readonly epoch: number
  readonly epochKey: Uint8Array
  readonly view: NotificationViewSpec
  readonly signer: LogPrincipalIdentity
  readonly overrideTags?: readonly string[]
}): OuterNoticeHeader {
  const factHash = computeFactId(params.fact)
  const tags = params.overrideTags
    ? [...params.overrideTags]
    : (() => {
        const notifyKey = deriveNotifyKey(params.epochKey, params.group, params.epoch)
        const selectors = params.view.extractSelectors(params.fact)
        return [...new Set(selectors.map(s => computeOpaqueNoticeTag(notifyKey, s)))].sort()
      })()
  return signOuterNoticeHeader(
    {
      v: 1,
      factHash,
      group: params.group,
      epoch: params.epoch,
      viewHash: params.view.viewHash,
      tags,
      signer: params.signer.publicKey,
    },
    params.signer.signingSeed,
  )
}

export async function encryptFactForGroup(params: {
  readonly fact: SignedFact
  /** The author's signing seed, for the outer signature of a named-author envelope. */
  readonly authorSigningSeed?: Uint8Array
  readonly groupKey: Uint8Array
  readonly epoch: number
  /**
   * Seal the author time and the author (signed by the sender's pseudonym instead): what a domain
   * whose privacy seals author times (`metadataHiddenAt`) sends.
   */
  readonly sealMetadata?: boolean
  /** The sender's pseudonym seed for this epoch; signs a hidden-author envelope. */
  readonly pseudonymSeed?: Uint8Array
  readonly paddingBucketBytes?: number
  readonly outerNoticeHeader?: OuterNoticeHeader
}): Promise<EncryptedFactEnvelope> {
  const plaintext = encodeSignedFact(params.fact)
  const aad = encodeKernelCbor({
    target: params.fact.target,
    label: params.fact.label,
    epoch: params.epoch,
  })
  const enc = await encryptEpochPayload(
    params.groupKey,
    BigInt(params.epoch),
    plaintext,
    aad,
    undefined,
    params.paddingBucketBytes !== undefined ? { paddingBucketBytes: params.paddingBucketBytes } : {},
  )
  const packedCiphertext = encodeKernelCbor({
    nonce: enc.nonce,
    ciphertext: enc.ciphertext,
  })
  const hide = params.sealMetadata === true
  const unsigned: EncryptedFactEnvelope = {
    v: 1,
    format: 'chronolog-enc-fact/v1',
    target: params.fact.target,
    label: params.fact.label,
    epoch: params.epoch,
    author: hide ? null : params.fact.author,
    authorTime: hide ? null : params.fact.authorTime,
    ciphertext: packedCiphertext,
    ...(!hide && params.outerNoticeHeader !== undefined ? { outerNoticeHeader: params.outerNoticeHeader } : {}),
    // What the sealed fact declares, in clear: the service holds it before it settles the envelope
    ...(params.fact.content !== undefined ? { content: params.fact.content } : {}),
  }
  const outer = encodeEnvelopeOuterPayload(unsigned)
  if (hide) {
    if (params.pseudonymSeed === undefined) {
      throw new Error('ENVELOPE_PSEUDONYM_REQUIRED: a hidden-author envelope is signed by the sender pseudonym')
    }
    return {
      ...unsigned,
      mailboxKey: mldsa65PublicKeyFromSeedSync(params.pseudonymSeed),
      mailboxTag: signMLDSA65Sync(params.pseudonymSeed, outer),
    }
  }
  if (params.authorSigningSeed === undefined) {
    throw new Error('ENVELOPE_AUTHOR_SEED_REQUIRED: a named-author envelope carries the author signature')
  }
  return { ...unsigned, authorSignature: signMLDSA65Sync(params.authorSigningSeed, outer) }
}

/**
 * Open an envelope with its group's epoch key and check the fact inside: its signature, label,
 * author and target. `signatureChecked`: the envelope comes from this device's own store, which
 * holds only envelopes whose inner fact it verified (the other checks still run).
 */
export async function decryptFactFromGroup(
  envelope: EncryptedFactEnvelope,
  groupKey: Uint8Array,
  options: { readonly signatureChecked?: boolean } = {},
): Promise<SignedFact> {
  const decoded = decodeKernelCbor(envelope.ciphertext) as Record<string, unknown>
  const nonce = decoded['nonce']
  const ciphertext = decoded['ciphertext']
  if (!(nonce instanceof Uint8Array) || !(ciphertext instanceof Uint8Array)) {
    throw new Error('ENCRYPTED_ENVELOPE_CORRUPT')
  }
  const aad = encodeKernelCbor({
    target: envelope.target,
    label: envelope.label,
    epoch: envelope.epoch,
  })
  const plaintext = await perfTimeAsync('decrypt.fact', () => decryptEpochPayload(
    groupKey,
    { epoch: BigInt(envelope.epoch), nonce, ciphertext },
    aad,
  ))
  const fact = decodeSignedFact(plaintext)
  if (options.signatureChecked !== true && !verifySignedFact(fact)) {
    throw new Error('DECRYPTED_FACT_INVALID_SIGNATURE')
  }
  if (fact.label !== envelope.label) {
    throw new Error('DECRYPTED_FACT_LABEL_MISMATCH')
  }
  if (envelope.author !== null && !equalBytes(fact.author, envelope.author)) {
    throw new Error('DECRYPTED_FACT_AUTHOR_MISMATCH')
  }
  if (!equalBytes(encodeKernelCbor(fact.target), encodeKernelCbor(envelope.target))) {
    throw new Error('DECRYPTED_FACT_TARGET_MISMATCH')
  }
  // The service checked the envelope's declarations: the fold reads the fact's, so they are one list
  if (!equalBytes(encodeKernelCbor(fact.content ?? null), encodeKernelCbor(envelope.content ?? null))) {
    throw new Error('DECRYPTED_FACT_CONTENT_MISMATCH')
  }
  if (envelope.outerNoticeHeader !== undefined) {
    if (envelope.outerNoticeHeader.group !== envelope.label) {
      throw new Error('DECRYPTED_FACT_NOTICE_GROUP_MISMATCH')
    }
    if (envelope.outerNoticeHeader.factHash !== computeFactId(fact)) {
      throw new Error('DECRYPTED_FACT_NOTICE_HASH_MISMATCH')
    }
  }
  return fact
}
