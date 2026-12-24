/**
 * The numbers people compare when guardians ("trusted contacts") recover a device onto a page log, carried by the authority's `recovery_request` and
 * `recovery_number`. What the guardians hold is in `recovery-shares.ts`.
 */
import { bytesToHex, hexToBytes, sha256Sync, principalOf } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import type { BytesStore } from '@chronolog/records'
import type { StandingGuard, StandingRecovery } from './authority-standing.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import { NumberAnswerer, NumberAsker, NumberError, type KeptAsker, type NumberAttempts } from './short-number.js'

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
