/**
 * Threshold guardian recovery ("trusted contacts") of a page log: the cryptography around the
 * authority's `guardians`, `recovery_request`, `recovery_share`, `cancel_recovery` and `recover`
 * assertions (see `LogGuardiansConfig`). A recovery secret derives the recovery keyring
 * (`deriveRecoveryKeyring`); it is split with Shamir's scheme (`splitSecret`) and each share sealed
 * to one guardian's ML-KEM-768 wrap key (HPKE, bound to the log, the keyring, the share index and
 * the recipient), committed on-log so a recovering device checks every share it opens.
 */
import { bytesToHex, hexToBytes, sha256Sync, principalOf, utf8 } from '@chronolog/canonical'
import { combineShares, mlkemOpenBase, mlkemSealBase, splitSecret } from '@chronolog/crypto'
import { encodeKernelCbor } from '@chronolog/kernel'
import type { LogGuardian, LogGuardiansConfig, SealedRecoveryShare } from './datalog-authority.js'
import { deriveLogPrincipal, type LogPrincipalIdentity } from './log-session.js'

/** The HKDF `info` the recovery keyring derives under (salted with the log id). */
export const RECOVERY_KEYRING_INFO = 'chronolog/recovery-keyring/v1'

const SHARE_BYTES = 32

/** The recovery keyring of `logId` that `secret` (32 bytes) derives: the same on every device holding the secret. */
export function deriveRecoveryKeyring(secret: Uint8Array, logId: string): LogPrincipalIdentity {
  return deriveLogPrincipal(secret, RECOVERY_KEYRING_INFO, { salt: hexToBytes(logId) })
}

/**
 * The six-digit code a recovering device shows and its guardians compare out of band before
 * answering: a function of the log and the device key only, so every guardian computes the same
 * code with nothing stored.
 */
export function recoveryMatchCode(logId: string, device: string): string {
  const digest = sha256Sync(utf8(`chronolog/recovery-code/v1\u0000${logId}\u0000${principalOf(device)}`))
  const n = ((digest[0]! << 24) >>> 0) + (digest[1]! << 16) + (digest[2]! << 8) + digest[3]!
  return String(n % 1_000_000).padStart(6, '0')
}

/** The on-log commitment to one share: the recovering device accepts only shares that match it. */
export function recoveryShareCommitment(logId: string, keyringHex: string, shareIndex: number, share: Uint8Array): string {
  return bytesToHex(sha256Sync(encodeKernelCbor(['chronolog/recovery-share-commitment/v1', logId, principalOf(keyringHex), shareIndex, share])))
}

const shareInfo = (logId: string): Uint8Array => utf8(`chronolog/recovery-share/v1:${logId}`)
const shareAad = (logId: string, keyringHex: string, shareIndex: number, recipientHex: string): Uint8Array =>
  encodeKernelCbor({ logId, keyringHex: principalOf(keyringHex), shareIndex, recipientHex: principalOf(recipientHex) })

/** Seal share `shareIndex` of `keyringHex`'s secret to one recipient (a guardian, or the device it recovers). */
export async function sealRecoveryShare(params: {
  readonly logId: string
  readonly keyringHex: string
  readonly shareIndex: number
  readonly share: Uint8Array
  readonly recipientHex: string
  readonly recipientWrapPublicKey: Uint8Array
}): Promise<SealedRecoveryShare> {
  if (params.share.length !== SHARE_BYTES) throw new Error('RECOVERY_SHARE_INVALID')
  const sealed = await mlkemSealBase(
    params.recipientWrapPublicKey, params.share, shareInfo(params.logId),
    shareAad(params.logId, params.keyringHex, params.shareIndex, params.recipientHex),
  )
  return { encapsulatedKeyHex: bytesToHex(sealed.encapsulatedKey), ciphertextHex: bytesToHex(sealed.ciphertext) }
}

/** Open a share sealed to `recipient` (throws when it is not theirs, or was sealed for another keyring or index). */
export async function openRecoveryShare(params: {
  readonly logId: string
  readonly keyringHex: string
  readonly shareIndex: number
  readonly sealed: SealedRecoveryShare
  readonly recipient: LogPrincipalIdentity
}): Promise<Uint8Array> {
  const share = await mlkemOpenBase(
    params.recipient.wrapSecretKey, hexToBytes(params.sealed.encapsulatedKeyHex), hexToBytes(params.sealed.ciphertextHex),
    shareInfo(params.logId), shareAad(params.logId, params.keyringHex, params.shareIndex, params.recipient.publicKeyHex),
  )
  if (share.length !== SHARE_BYTES) throw new Error('RECOVERY_SHARE_INVALID')
  return share
}

/** A guardian as whoever sets the guardians names it: its signing key, or that key's id, and its wrap public key. */
export interface RecoveryGuardianSpec {
  readonly publicKeyHex: string
  /** ML-KEM-768 public key, bytes or hex. */
  readonly wrapPublicKey: Uint8Array | string
  readonly label?: string
}

/**
 * A fresh guardian set for `logId`: a new recovery secret, the keyring it derives, and each
 * guardian's share sealed to it and committed. The secret never leaves this call.
 */
export async function createGuardians(params: {
  readonly logId: string
  readonly guardians: readonly RecoveryGuardianSpec[]
  readonly threshold: number
  readonly delayMs: number
}): Promise<LogGuardiansConfig> {
  const n = params.guardians.length
  if (n === 0) throw Object.assign(new Error('RECOVERY_GUARDIANS_REQUIRED'), { code: 'RECOVERY_GUARDIANS_REQUIRED' })
  if (!Number.isSafeInteger(params.threshold) || params.threshold < 1 || params.threshold > n) {
    throw Object.assign(new Error('RECOVERY_THRESHOLD_INVALID: 1 <= threshold <= guardians'), { code: 'RECOVERY_THRESHOLD_INVALID' })
  }
  const secret = globalThis.crypto.getRandomValues(new Uint8Array(32))
  try {
    const keyring = deriveRecoveryKeyring(secret, params.logId)
    const shares = splitSecret(secret, params.threshold, n)
    const guardians: LogGuardian[] = []
    for (const [i, g] of params.guardians.entries()) {
      const share = shares[i]!
      const wrap = typeof g.wrapPublicKey === 'string' ? hexToBytes(g.wrapPublicKey) : g.wrapPublicKey
      guardians.push({
        principalHex: principalOf(g.publicKeyHex),
        wrapKeyHex: bytesToHex(wrap),
        shareIndex: share.index,
        shareCommitment: recoveryShareCommitment(params.logId, keyring.publicKeyHex, share.index, share.bytes),
        sealedShare: await sealRecoveryShare({
          logId: params.logId, keyringHex: keyring.publicKeyHex, shareIndex: share.index, share: share.bytes,
          recipientHex: g.publicKeyHex, recipientWrapPublicKey: wrap,
        }),
        ...(g.label !== undefined ? { label: g.label } : {}),
      })
      share.bytes.fill(0)
    }
    return {
      threshold: params.threshold, keyringHex: keyring.id, keyringWrapKeyHex: bytesToHex(keyring.wrapPublicKey),
      delayMs: params.delayMs, guardians,
    }
  } finally {
    secret.fill(0)
  }
}

/**
 * Rebuild the recovery keyring from the shares guardians resealed to `recipient`: open each,
 * keep those matching their on-log commitment, combine `threshold` of them and check the keyring
 * they derive is the guardians'. Throws `RECOVERY_SHARES_BELOW_THRESHOLD` with too few good shares.
 */
export async function rebuildRecoveryKeyring(params: {
  readonly logId: string
  readonly guardians: LogGuardiansConfig
  readonly shares: Readonly<Record<string, SealedRecoveryShare>>
  readonly recipient: LogPrincipalIdentity
}): Promise<LogPrincipalIdentity> {
  const { guardians: g } = params
  const good: { index: number; bytes: Uint8Array }[] = []
  for (const guardian of g.guardians) {
    const sealed = params.shares[guardian.principalHex]
    if (sealed === undefined) continue
    let share: Uint8Array
    try {
      share = await openRecoveryShare({ logId: params.logId, keyringHex: g.keyringHex, shareIndex: guardian.shareIndex, sealed, recipient: params.recipient })
    } catch {
      continue
    }
    if (recoveryShareCommitment(params.logId, g.keyringHex, guardian.shareIndex, share) !== guardian.shareCommitment) continue
    good.push({ index: guardian.shareIndex, bytes: share })
    if (good.length === g.threshold) break
  }
  if (good.length < g.threshold) {
    throw Object.assign(new Error(`RECOVERY_SHARES_BELOW_THRESHOLD: ${good.length} of ${g.threshold} guardians' shares`), { code: 'RECOVERY_SHARES_BELOW_THRESHOLD' })
  }
  const secret = combineShares(good)
  try {
    const keyring = deriveRecoveryKeyring(secret, params.logId)
    if (keyring.id !== g.keyringHex) throw Object.assign(new Error('RECOVERY_KEYRING_MISMATCH'), { code: 'RECOVERY_KEYRING_MISMATCH' })
    return keyring
  } finally {
    secret.fill(0)
    for (const s of good) s.bytes.fill(0)
  }
}
