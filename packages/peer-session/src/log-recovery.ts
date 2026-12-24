/**
 * Threshold guardian recovery ("trusted contacts") of a page log: the cryptography around the
 * authority's `guardians`, `recovery_request`, `recovery_share`, `cancel_recovery` and `recover`
 * assertions, and `recovery_number` for the numbers people compare (see `LogGuardiansConfig`). A recovery secret derives the recovery keyring
 * (`deriveRecoveryKeyring`); it is split with Shamir's scheme (`splitSecret`) and each share sealed
 * to one guardian's ML-KEM-768 wrap key (HPKE, bound to the log, the keyring, the share index and
 * the recipient), committed on-log so a recovering device checks every share it opens.
 */
import { bytesToHex, hexToBytes, sha256Sync, principalOf, utf8 } from '@chronolog/canonical'
import { combineShares, mlkemOpenBase, mlkemSealBase, splitSecret } from '@chronolog/crypto'
import { decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import type { BytesStore } from '@chronolog/records'
import type { StandingGuard, StandingRecovery } from './authority-standing.js'
import type { LogGuardian, LogGuardiansConfig, SealedRecoveryShare } from './datalog-authority.js'
import { deriveLogPrincipal, type LogPrincipalIdentity } from './log-session.js'
import { NumberAnswerer, NumberAsker, NumberError, type KeptAsker, type NumberAttempts } from './short-number.js'

/** The HKDF `info` the recovery keyring derives under (salted with the log id). */
export const RECOVERY_KEYRING_INFO = 'chronolog/recovery-keyring/v1'

const SHARE_BYTES = 32

/** The recovery keyring of `logId` that `secret` (32 bytes) derives: the same on every device holding the secret. */
export function deriveRecoveryKeyring(secret: Uint8Array, logId: string): LogPrincipalIdentity {
  return deriveLogPrincipal(secret, RECOVERY_KEYRING_INFO, { salt: hexToBytes(logId) })
}

/** So many commitments a request carries: one for each guardian there can be, by its share's index, since a device that lost everything doesn't know how many there are. */
export const RECOVERY_COMMITMENTS = 16

/** What the numbers of a log's recovery are for (`NumberAttempts.topic`). */
export const recoveryTopic = (logId: string): string => `chronolog/recovery/${logId}`
/** What the number says of the device that asks: its key, and the one its shares are sealed to. */
const deviceSays = (device: string, wrapKeyHex: string): Uint8Array => encodeKernelCbor([hexToBytes(device), hexToBytes(wrapKeyHex)])
/** What it says of the guardian: who it is, and which secret it holds a share of. */
const guardianSays = (guardian: string, keyringHex: string, shareIndex: number): Uint8Array => encodeKernelCbor([hexToBytes(guardian), hexToBytes(keyringHex), shareIndex])

/** What a device that asks shows as a picture or a link, for a guardian who has the device in front of them: the whole hash of its keys, which nobody finds twice. */
export function recoveryCode(logId: string, device: string, wrapKeyHex: string): string {
  return bytesToHex(sha256Sync(encodeKernelCbor(['chronolog/recovery-code', logId, deviceSays(principalOf(device), wrapKeyHex)])))
}

/** The number a guardian and the device that asks compare. */
export interface RecoveryNumber {
  readonly principalHex: string
  readonly label?: string
  /** Null: another answer came than the one this device opened to. Somebody may be in between, and the request is better made anew. */
  readonly number: string | null
  /** Whether this guardian has handed on its share. */
  readonly shared: boolean
}

/**
 * The numbers of the device that asks, one exchange (`short-number.ts`) for each guardian: `recovery_request` carries the commitments, a guardian
 * answers its own with `recovery_number`, and the device opens with another. Its values stay in its store, with the answer each was opened to.
 */
export class RecoveryNumbers {
  readonly #o: { readonly store: BytesStore; readonly logId: string; readonly identity: LogPrincipalIdentity }
  readonly #key: string
  constructor(options: { readonly store: BytesStore; readonly logId: string; readonly identity: LogPrincipalIdentity }) {
    this.#o = options
    this.#key = `la/${options.logId}/recovery-numbers`
  }

  #asker(kept?: KeptAsker): NumberAsker {
    const { logId, identity } = this.#o
    return new NumberAsker(recoveryTopic(logId), deviceSays(identity.id, bytesToHex(identity.wrapPublicKey)), kept)
  }
  async #load(): Promise<NumberAsker[] | null> {
    const bytes = await this.#o.store.get(this.#key)
    return bytes == null || bytes.length === 0 ? null : (decodeKernelCbor(bytes) as [Uint8Array, Uint8Array | null][]).map(([value, openedTo]) => this.#asker({ value, openedTo }))
  }
  async #keep(askers: readonly NumberAsker[]): Promise<void> {
    await this.#o.store.put(this.#key, encodeKernelCbor(askers.map(({ kept }) => [kept.value, kept.openedTo])))
  }

  /** Whether one of them was opened: then they serve the request they were made for and no other. */
  async opened(): Promise<boolean> { return (await this.#load())?.some(asker => asker.kept.openedTo !== null) ?? false }

  /** The commitments for a request: those kept, for one that is made again, unless they are to be new. */
  async commitments(anew: boolean): Promise<readonly string[]> {
    let askers = anew ? null : await this.#load()
    if (askers === null) await this.#keep(askers = Array.from({ length: RECOVERY_COMMITMENTS }, () => this.#asker()))
    return askers.map(asker => bytesToHex(asker.commitment))
  }

  /** The numbers of the guardians that answered, and what the log is to hear of them. */
  async open({ keyringHex, numbers }: Pick<StandingRecovery, 'keyringHex' | 'numbers'>): Promise<{ readonly shown: readonly RecoveryNumber[]; readonly say: readonly { readonly guardianHex: string; readonly valueHex: string }[] }> {
    const askers = await this.#load(), shown: RecoveryNumber[] = [], say: { guardianHex: string; valueHex: string }[] = []
    for (const { principalHex, shareIndex, label, valueHex, opened, shared } of numbers) {
      const asker = askers?.[shareIndex - 1]
      let number: string | null = null
      try {
        const open = asker?.open({ commitment: asker.commitment, says: guardianSays(principalHex, keyringHex, shareIndex), value: hexToBytes(valueHex) })
        if (open !== undefined && !opened) say.push({ guardianHex: principalHex, valueHex: bytesToHex(open.opening.value) })
        number = open?.number ?? null
      } catch (err) { if (!(err instanceof NumberError)) throw err }
      shown.push({ principalHex, ...(label !== undefined ? { label } : {}), number, shared })
    }
    // Kept before anybody hears of it
    if (askers !== null && shown.length > 0) await this.#keep(askers)
    return { shown, say }
  }
}

export interface RecoveryAnswer {
  /** Answers, or takes up again what was answered. */
  readonly begin: (attempts: NumberAttempts) => NumberAnswerer
  /** The number, once the device has opened: throws if it opens to other keys than it asked with. */
  readonly numberOf: (openingHex: string) => string
}

/** A guardian's side of the exchange with one device that asks. The value follows from its own key, so any device that holds the key goes on with it. */
export function answerRecoveryNumber(params: {
  readonly logId: string
  readonly guardian: LogPrincipalIdentity
  readonly guards: Pick<StandingGuard, 'keyringHex' | 'shareIndex'>
  readonly request: Pick<StandingGuard['requests'][number], 'principalHex' | 'wrapKeyHex' | 'commitmentHex'>
}): RecoveryAnswer {
  const { logId, guardian, guards, request } = params, topic = recoveryTopic(logId)
  const says = guardianSays(guardian.id, guards.keyringHex, guards.shareIndex), asked = { commitment: hexToBytes(request.commitmentHex) }
  return {
    begin: attempts => attempts.answer(says, asked, guardian.wrapSecretKey),
    numberOf: openingHex => new NumberAnswerer(topic, says, asked, guardian.wrapSecretKey)
      .check({ says: deviceSays(request.principalHex, request.wrapKeyHex), value: hexToBytes(openingHex) }).number,
  }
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
 * Rebuild the recovery keyring from the shares guardians resealed to `recipient` (`LogStanding.recovery`): open each,
 * keep those matching their on-log commitment, combine `threshold` of them and check the keyring
 * they derive is the guardians'. Throws `RECOVERY_SHARES_BELOW_THRESHOLD` with too few good shares.
 */
export async function rebuildRecoveryKeyring(params: {
  readonly logId: string
  readonly recovery: Pick<StandingRecovery, 'keyringHex' | 'threshold' | 'shares'>
  readonly recipient: LogPrincipalIdentity
}): Promise<LogPrincipalIdentity> {
  const { recovery: g } = params
  const good: { index: number; bytes: Uint8Array }[] = []
  for (const { shareIndex, shareCommitment, sealed } of g.shares) {
    let share: Uint8Array
    try {
      share = await openRecoveryShare({ logId: params.logId, keyringHex: g.keyringHex, shareIndex, sealed, recipient: params.recipient })
    } catch {
      continue
    }
    if (recoveryShareCommitment(params.logId, g.keyringHex, shareIndex, share) !== shareCommitment) continue
    good.push({ index: shareIndex, bytes: share })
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
