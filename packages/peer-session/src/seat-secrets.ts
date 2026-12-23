/**
 * The two secrets a person's devices hold for one log (`memberCommitment`, docs/AUTHORITY_MODEL.md §12):
 * made by the first device, handed to the person's others in lockboxes, and the changing one made
 * anew when a device leaves. Nobody has to ask for any of it.
 *
 * A box is an ordinary lockbox of the group `seat:<commitment>`, sealed only to devices of the same
 * person and to the keyrings that person keeps, which hold their pages' keys the same way.
 */
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { memberCommitment } from '@chronolog/crypto'
import { personOf } from './authority-members.js'
import { SEAT_GROUP, type SeatRegister } from './authority-seats.js'
import { deviceSubjectOf, seatDevices, type AuthorityRegisters } from './datalog-authority.js'
import { openGroupLockbox, sealGroupLockbox, type GroupLockbox, type LogPrincipalIdentity } from './log-session-identity.js'
import type { LogSessionStore } from './log-session-store.js'

export interface SeatSecret {
  /** Made anew when a device of the person leaves. */
  readonly secret: Uint8Array
  /** Made once. */
  readonly stays: Uint8Array
}

/** Secrets this device holds, and whom it gave them to (`wrap key's start`), so that it seals once. */
export interface HeldSeatSecret extends SeatSecret {
  readonly commitmentHex: string
  readonly sealed: readonly string[]
}

const commitmentOf = ({ secret, stays }: SeatSecret): string => bytesToHex(memberCommitment(secret, stays))

/** The person `principalHex` acts for and their seat, where it is a device on the page. */
export function seatOf(regs: AuthorityRegisters, principalHex: string): { readonly who: string; readonly seat: SeatRegister } | null {
  const device = deviceSubjectOf(principalHex), who = personOf(regs, device), seat = regs.seats.get(who)
  return seat !== undefined && seatDevices(regs, who).includes(device) ? { who, seat } : null
}

/** The keys that may hold a person's secrets: their devices, and the keyrings they keep themselves (`central` is the service's). */
export function seatRecipients(regs: AuthorityRegisters, who: string): ReadonlySet<string> {
  const out = new Set(seatDevices(regs, who).map(d => regs.devices.get(d)!))
  if (who.startsWith('acct:')) for (const [hex, { accountId }] of regs.keyringOwners) {
    if (accountId === who.slice(5) && regs.keyringScopes.get(hex) !== 'central' && !regs.revoked.has(hex)) out.add(hex)
  }
  return out
}

/** Why a box with a person's secrets is not taken from `senderHex`, or null: only between that person's keys, and only of the last secret. */
export function seatBoxProblem(regs: AuthorityRegisters, senderHex: string, box: GroupLockbox): string | null {
  const person = seatOf(regs, senderHex), last = person?.seat.last
  if (last === undefined || box.group !== SEAT_GROUP + bytesToHex(last) || box.epoch !== 1) return 'LOCKBOX_SEAT_UNKNOWN'
  return seatRecipients(regs, person!.who).has(box.recipientHex) ? null : 'LOCKBOX_UNAUTHORIZED_RECIPIENT'
}

export interface SeatSecretsHost {
  readonly logId: string
  readonly identity: LogPrincipalIdentity
  readonly store: Pick<LogSessionStore, 'putSeatSecret' | 'deleteSeatSecret'> | null
  readonly registers: () => AuthorityRegisters | undefined
  /** Settle this device's `seat_secret`. */
  readonly submit: (commitmentHex: string) => Promise<boolean>
  /** This device's box of `group`, from the service. */
  readonly fetch: (group: string) => Promise<GroupLockbox | null>
  /** Have the service keep boxes; false where there is none. */
  readonly keep: (boxes: readonly GroupLockbox[]) => Promise<boolean>
}

/** Hand boxes to linked devices; which were reached. */
export type OverLinks = (boxes: readonly GroupLockbox[]) => ReadonlySet<string>

export class SeatSecrets {
  readonly #host: SeatSecretsHost
  readonly #held = new Map<string, HeldSeatSecret>()
  /** The commitment whose box the service was asked for and did not have. */
  #asked: string | null = null
  /** Made here and not on the log yet: a try that failed goes again with the same. */
  #made: string | null = null
  #running: Promise<void> | null = null

  constructor(host: SeatSecretsHost) { this.#host = host }

  /** Those this device's store has: its own of before, and what another tab wrote. */
  restore(held: Iterable<HeldSeatSecret>): void { for (const s of held) this.#held.set(s.commitmentHex, s) }

  /** What this device shows rights with, where its person's secret counts and it holds it. */
  get current(): SeatSecret | null {
    const seat = this.#seat()
    return seat === undefined || seat.secretSince === 0 ? null : this.#last(seat) ?? null
  }

  /** Whether the person has a secret this device waits for. */
  get waits(): boolean {
    const seat = this.#seat()
    return seat !== undefined && seat.secretSince > 0 && this.#last(seat) === undefined
  }

  /** New secrets, kept before anybody hears of them: a join that got through is never without them. Returns their commitment. */
  make(): string {
    if (this.#made !== null) return this.#made
    const seat = this.#seat(), stays = seat === undefined ? undefined : this.#last(seat)?.stays
    const made = { secret: random(), stays: stays ?? random() }
    return this.#made = this.#hold({ ...made, commitmentHex: commitmentOf(made), sealed: [] })
  }

  /**
   * New secrets because the person says so: no device or keyring is left that could hand on the old ones (`waits`).
   * Never unasked: a mark made with the old lasting one is not recognised as this person's any more. It takes a right from nobody, so
   * lost devices are to be removed as well.
   */
  async renew(): Promise<boolean> {
    await this.#running
    if (this.#seat()?.secretSince !== 0) this.#made = null
    if (!(await this.#host.submit(this.make()))) return false
    this.#made = null
    return true
  }

  /** Whether `group` is this person's last secret on the log. */
  names(group: string): boolean {
    const last = this.#seat()?.last
    return last !== undefined && group === SEAT_GROUP + bytesToHex(last)
  }

  /** Take what a box holds, if the log names it as this person's last. */
  async open(box: GroupLockbox, identity: LogPrincipalIdentity = this.#host.identity): Promise<Uint8Array> {
    const { epochKey: secret, pseudonymSeed: stays } = await openGroupLockbox({ logId: this.#host.logId, lockbox: box, identity })
    const last = this.#seat()?.last
    if (stays === undefined || last === undefined || !this.names(box.group) || commitmentOf({ secret, stays }) !== bytesToHex(last)) {
      throw new Error(`SEAT_SECRET_NOT_ON_LOG:${box.group}`)
    }
    if (!this.#held.has(bytesToHex(last))) this.#hold({ secret, stays, commitmentHex: bytesToHex(last), sealed: [] })
    return secret
  }

  /** The service has new boxes: ask it again. */
  boxesCame(): void { this.#asked = null }
  /** The service lost its boxes: seal them again. */
  sealAgain(): void { for (const s of this.#held.values()) this.#hold({ ...s, sealed: [] }) }

  /** Bring this device's part up to date: take the secret, make it where none counts, hand it on. */
  tend(overLinks: OverLinks): Promise<void> {
    return this.#running ??= this.#tend(overLinks).finally(() => { this.#running = null })
  }

  async #tend(overLinks: OverLinks): Promise<void> {
    const before = this.#seat()
    if (before === undefined) return
    if (before.secretSince > 0) this.#made = null
    const wanted = before.last === undefined ? null : bytesToHex(before.last)
    if (wanted !== null && !this.#held.has(wanted) && this.#asked !== wanted) {
      this.#asked = wanted
      const box = await this.#host.fetch(SEAT_GROUP + wanted)
      if (box !== null) await this.open(box).catch(() => undefined)
    }
    // A device left, or the person never had one. The one that stays goes along, where a device still has it
    if (this.#seat()?.secretSince === 0) {
      if (!(await this.#host.submit(this.make()))) return
      this.#made = null
    }
    const regs = this.#host.registers(), me = this.#host.identity.publicKeyHex
    const person = regs === undefined ? null : seatOf(regs, me)
    const held = person === null || person.seat.secretSince === 0 ? undefined : this.#last(person.seat)
    if (regs === undefined || person === null || held === undefined) return
    for (const hex of [...this.#held.keys()]) if (hex !== held.commitmentHex) { this.#held.delete(hex); this.#host.store?.deleteSeatSecret(hex) }
    const boxes: GroupLockbox[] = [], marks = new Map<string, string>()
    for (const hex of seatRecipients(regs, person.who)) {
      const wrapKeyHex = regs.wrapKeys.get(hex), mark = wrapKeyHex?.slice(0, 32)
      if (hex === me || wrapKeyHex === undefined || held.sealed.includes(mark!)) continue
      marks.set(hex, mark!)
      boxes.push(await sealGroupLockbox({
        logId: this.#host.logId, group: SEAT_GROUP + held.commitmentHex, epoch: 1, epochKey: held.secret, pseudonymSeed: held.stays,
        recipientPublicKeyHex: hex, recipientWrapPublicKey: hexToBytes(wrapKeyHex),
      }))
    }
    if (boxes.length === 0) return
    const linked = overLinks(boxes), given = await this.#host.keep(boxes) ? new Set(marks.keys()) : linked
    if (given.size > 0) this.#hold({ ...held, sealed: [...held.sealed, ...[...marks].flatMap(([hex, mark]) => (given.has(hex) ? [mark] : []))] })
  }

  #seat(): SeatRegister | undefined {
    const regs = this.#host.registers()
    return regs === undefined ? undefined : seatOf(regs, this.#host.identity.publicKeyHex)?.seat
  }
  #last(seat: SeatRegister): HeldSeatSecret | undefined { return seat.last === undefined ? undefined : this.#held.get(bytesToHex(seat.last)) }
  #hold(held: HeldSeatSecret): string {
    this.#held.set(held.commitmentHex, held)
    this.#host.store?.putSeatSecret(held)
    return held.commitmentHex
  }
}

const random = (): Uint8Array => globalThis.crypto.getRandomValues(new Uint8Array(32))
