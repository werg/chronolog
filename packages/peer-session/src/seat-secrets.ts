/**
 * The two secrets a person's devices hold for one log (`memberCommitment`, docs/AUTHORITY_MODEL.md §2.10):
 * made by the first device and handed to the person's others in lockboxes. The changing one is made
 * anew when a device leaves; the lasting one never is. Nobody has to ask for any of it.
 *
 * Each has a box of its own, an ordinary lockbox of the group `seat:<its digest>`. The changing one goes to the
 * person's devices and the keyrings they keep, so a new device shows rights with no other one there. The lasting one
 * goes to devices only, and to a keyring only if the person picks it (`keepLastingWith`): the log cannot tell a passkey's
 * from one that others can open, and whoever has this secret finds all that the person ever did without their name.
 */
import { accountSubject } from '@chronolog/authority'
import { bytesToHex, hexToBytes, principalOf, type PrincipalId } from '@chronolog/canonical'
import { memberChanging, memberLasting } from '@chronolog/crypto'
import { personOf } from './authority-members.js'
import { SEAT_GROUP, type SeatRegister } from './authority-seats.js'
import type { BytesStore } from '@chronolog/records'
import { keyringKind, seatDevices } from './authority-asked.js'
import { deviceSubjectOf, principalOfSubject } from './authority-values.js'
import type { AuthorityRegisters } from './authority-registers.js'
import { openGroupLockbox, sealGroupLockbox, type GroupLockbox, type LogPrincipalIdentity } from './log-session-identity.js'
import { LogSessionStore } from './log-session-store.js'

export interface SeatSecret {
  /** Made anew when a device of the person leaves. */
  readonly secret: Uint8Array
  /** Made once; null where no device or keyring that holds it was there yet. */
  readonly stays: Uint8Array | null
}

/** One secret this device holds, and whom it gave it to (`wrap key's start`), so that it seals once. */
export interface HeldSeatSecret {
  readonly digestHex: string
  readonly secret: Uint8Array
  readonly sealed: readonly string[]
  /** The keyrings the person picked for the lasting one. */
  readonly keyrings?: readonly string[]
}

/** The digests of new secrets as a fact names them (`seat_secret`). */
export interface NewSeatSecret {
  readonly changingHex: string
  readonly lastingHex: string | null
}

/** The person `principalHex` acts for and their seat, where it is a device on the page. */
export function seatOf(regs: AuthorityRegisters, principalHex: string): { readonly who: string; readonly seat: SeatRegister } | null {
  const device = deviceSubjectOf(principalHex), who = personOf(regs, device), seat = regs.seats.get(who)
  return seat !== undefined && seatDevices(regs, who).includes(device) ? { who, seat } : null
}

const devicesOf = (regs: AuthorityRegisters, who: string): PrincipalId[] => seatDevices(regs, who).map(principalOfSubject)

/** The keyrings a person keeps themselves (`central` is the service's). */
function keyringsOf(regs: AuthorityRegisters, who: string): PrincipalId[] {
  return !who.startsWith('acct:') ? [] : [...regs.keyringOwners].flatMap(([hex, { accountId }]) =>
    (accountId === who.slice(5) && keyringKind(regs, hex) !== 'central' && !regs.revoked.has(hex) ? [hex] : []))
}

const isDigest = (group: string, digest: Uint8Array | undefined): boolean => digest !== undefined && group === SEAT_GROUP + bytesToHex(digest)

/** Why a box with a person's secret is not taken from `senderHex`, or null: only between that person's keys, and only of a secret their seat names. */
export function seatBoxProblem(regs: AuthorityRegisters, senderHex: string, box: GroupLockbox): string | null {
  const person = seatOf(regs, senderHex)
  if (person === null || !(isDigest(box.group, person.seat.changing) || isDigest(box.group, person.seat.lasting))) return 'LOCKBOX_SEAT_UNKNOWN'
  return [...devicesOf(regs, person.who), ...keyringsOf(regs, person.who)].includes(box.recipientHex) ? null : 'LOCKBOX_UNAUTHORIZED_RECIPIENT'
}

/** Whether the seat of the person this box is for still names what is in it. */
export function seatNames(regs: AuthorityRegisters, { group, recipientHex }: GroupLockbox): boolean {
  const account = regs.keyringOwners.get(recipientHex)?.accountId
  const seat = regs.seats.get(account !== undefined ? accountSubject(account) : personOf(regs, deviceSubjectOf(recipientHex)))
  return isDigest(group, seat?.changing) || isDigest(group, seat?.lasting)
}

export interface SeatSecretsHost {
  readonly logId: string
  readonly identity: LogPrincipalIdentity
  readonly store: Pick<LogSessionStore, 'putSeatSecret' | 'deleteSeatSecret'> | null
  readonly registers: () => AuthorityRegisters | undefined
  /** Settle this device's `seat_secret`. */
  readonly submit: (digests: NewSeatSecret) => Promise<boolean>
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
  /** Digests whose box the service was asked for and did not have. */
  readonly #asked = new Set<string>()
  /** Made here and not on the log yet: a try that failed goes again with the same. */
  #made: { readonly changingHex: string; readonly lastingHex?: string } | null = null
  #running: Promise<unknown> | null = null

  constructor(host: SeatSecretsHost) { this.#host = host }

  /** Those this device's store has: its own of before, and what another tab wrote. */
  restore(held: Iterable<HeldSeatSecret>): void { for (const s of held) this.#held.set(s.digestHex, s) }

  /** What this device shows rights with, where its person's secret counts and it holds it. */
  get current(): SeatSecret | null {
    const seat = this.#seat(), changing = this.#of(seat?.changing)
    return changing === undefined ? null : { secret: changing.secret, stays: this.#of(seat?.lasting)?.secret ?? null }
  }

  /** Whether the person has a secret this device waits for. */
  get waits(): boolean {
    const changing = this.#seat()?.changing
    return changing !== undefined && this.#of(changing) === undefined
  }

  /** New secrets, kept before anybody hears of them: a join that got through is never without them. Returns their digests, the lasting one's where the seat has none. */
  make(): NewSeatSecret {
    this.#made ??= { changingHex: this.#hold(memberChanging) }
    if (this.#seat()?.lasting !== undefined) return { changingHex: this.#made.changingHex, lastingHex: null }
    const lastingHex = this.#made.lastingHex ?? this.#hold(memberLasting)
    this.#made = { ...this.#made, lastingHex }
    return { changingHex: this.#made.changingHex, lastingHex }
  }

  /**
   * A new changing secret because the person says so: no device or keyring is left that could hand on the old one (`waits`).
   * It takes a right from nobody, so lost devices are to be removed as well. The lasting one can't be replaced: without it nothing is done
   * for good any more, until somebody who admits people gives a new seat (`newSeat`).
   */
  async renew(): Promise<boolean> {
    while (this.#running !== null) await this.#running
    return this.#alone(async () => {
      if (this.#seat()?.changing !== undefined) this.#made = null
      if (!(await this.#host.submit(this.make()))) return false
      this.#made = null
      return true
    })
  }

  /**
   * Seal the lasting secret for these keyrings too, and for no other from now on (none: devices only). Only for one that nobody else can open,
   * such as that of a passkey or of a code the person keeps: never helpers' or that of another log. What was sealed before stays readable to its keyring.
   */
  async keepLastingWith(keyrings: readonly string[]): Promise<void> {
    while (this.#running !== null) await this.#running
    const regs = this.#host.registers(), person = regs === undefined ? null : seatOf(regs, this.#host.identity.id), lasting = this.#of(person?.seat.lasting)
    if (regs === undefined || person === null || lasting === undefined) throw new Error('SEAT_SECRET_MISSING: this device does not hold the lasting secret')
    const own = keyringsOf(regs, person.who)
    const picked = keyrings.map(principalOf)
    if (!picked.every(hex => own.includes(hex))) throw new Error('SEAT_SECRET_KEYRING: only a keyring of this person')
    this.#keep({ ...lasting, keyrings: picked })
  }

  /** The groups of this person's secrets that the log names. */
  groups(): string[] {
    const seat = this.#seat()
    return [seat?.changing, seat?.lasting].flatMap(digest => (digest === undefined ? [] : [SEAT_GROUP + bytesToHex(digest)]))
  }

  /** Whether `group` is one of this person's secrets on the log. */
  names(group: string): boolean {
    const seat = this.#seat()
    return isDigest(group, seat?.changing) || isDigest(group, seat?.lasting)
  }

  /** Take what a box holds, if the log names it as this person's. */
  async open(box: GroupLockbox, identity: LogPrincipalIdentity = this.#host.identity): Promise<Uint8Array> {
    const { epochKey: secret } = await openGroupLockbox({ logId: this.#host.logId, lockbox: box, identity })
    const digestHex = bytesToHex((isDigest(box.group, this.#seat()?.lasting) ? memberLasting : memberChanging)(secret))
    if (!this.names(box.group) || box.group !== SEAT_GROUP + digestHex) throw new Error(`SEAT_SECRET_NOT_ON_LOG:${box.group}`)
    if (!this.#held.has(digestHex)) this.#keep({ digestHex, secret, sealed: [] })
    return secret
  }

  /** The service has new boxes: ask it again. */
  boxesCame(): void { this.#asked.clear() }
  /** The service lost its boxes: seal them again. */
  sealAgain(): void { for (const s of this.#held.values()) this.#keep({ ...s, sealed: [] }) }

  /** Bring this device's part up to date: take the secrets, make one where none counts, hand them on. */
  async tend(overLinks: OverLinks): Promise<void> { await (this.#running ?? this.#alone(() => this.#tend(overLinks))) }

  #alone<T>(run: () => Promise<T>): Promise<T> {
    const running = run().finally(() => { if (this.#running === running) this.#running = null })
    this.#running = running
    return running
  }

  async #tend(overLinks: OverLinks): Promise<void> {
    const before = this.#seat()
    if (before === undefined) return
    if (before.changing !== undefined) this.#made = null
    await Promise.all([before.changing, before.lasting].map(async digest => {
      const hex = digest === undefined ? undefined : bytesToHex(digest)
      if (hex === undefined || this.#held.has(hex) || this.#asked.has(hex)) return
      this.#asked.add(hex)
      const box = await this.#host.fetch(SEAT_GROUP + hex)
      if (box !== null) await this.open(box).catch(() => undefined)
    }))
    // A device left, or the person never had one
    if (this.#seat()?.changing === undefined) {
      if (!(await this.#host.submit(this.make()))) return
      this.#made = null
    }
    const regs = this.#host.registers(), me = this.#host.identity.id
    const person = regs === undefined ? null : seatOf(regs, me)
    if (regs === undefined || person === null || person.seat.changing === undefined) return
    const [changing, lasting] = [this.#of(person.seat.changing), this.#of(person.seat.lasting)]
    for (const hex of [...this.#held.keys()]) if (hex !== changing?.digestHex && hex !== lasting?.digestHex) { this.#held.delete(hex); this.#host.store?.deleteSeatSecret(hex) }
    const devices = devicesOf(regs, person.who), keyrings = keyringsOf(regs, person.who), boxes: GroupLockbox[] = [], given: { held: HeldSeatSecret; to: string; mark: string }[] = []
    for (const [held, to] of [[changing, [...devices, ...keyrings]], [lasting, [...devices, ...keyrings.filter(k => lasting?.keyrings?.includes(k) === true)]]] as const) {
      for (const hex of held === undefined ? [] : to) {
        const wrapKeyHex = regs.wrapKeys.get(hex), mark = wrapKeyHex?.slice(0, 32)
        if (hex === me || wrapKeyHex === undefined || held!.sealed.includes(mark!)) continue
        given.push({ held: held!, to: hex, mark: mark! })
        boxes.push(await sealGroupLockbox({
          logId: this.#host.logId, group: SEAT_GROUP + held!.digestHex, epochKey: held!.secret, recipientHex: hex, recipientWrapPublicKey: hexToBytes(wrapKeyHex),
        }))
      }
    }
    if (boxes.length === 0) return
    const linked = overLinks(boxes), kept = await this.#host.keep(boxes)
    for (const held of [changing, lasting]) {
      const marks = given.filter(g => g.held === held && (kept || linked.has(g.to))).map(g => g.mark)
      if (held !== undefined && marks.length > 0) this.#keep({ ...held, sealed: [...held.sealed, ...marks] })
    }
  }

  #seat(): SeatRegister | undefined {
    const regs = this.#host.registers()
    return regs === undefined ? undefined : seatOf(regs, this.#host.identity.id)?.seat
  }
  #of(digest: Uint8Array | undefined): HeldSeatSecret | undefined { return digest === undefined ? undefined : this.#held.get(bytesToHex(digest)) }
  #hold(digestOf: (secret: Uint8Array) => Uint8Array): string {
    const secret = globalThis.crypto.getRandomValues(new Uint8Array(32)), digestHex = bytesToHex(digestOf(secret))
    this.#keep({ digestHex, secret, sealed: [] })
    return digestHex
  }
  #keep(held: HeldSeatSecret): void {
    this.#held.set(held.digestHex, held)
    this.#host.store?.putSeatSecret(held)
  }
}

/** The secrets of a device that joins before it opens the log (`LogEntrance`): kept in its store, where its session finds them. */
export function seatSecretsIn(store: BytesStore, logId: string, identity: LogPrincipalIdentity): { make(): Promise<NewSeatSecret> } {
  const kept = new LogSessionStore(store, logId)
  const secrets = new SeatSecrets({ logId, identity, store: kept, registers: () => undefined, submit: () => Promise.resolve(false), fetch: () => Promise.resolve(null), keep: () => Promise.resolve(false) })
  return { make: async () => { const made = secrets.make(); await kept.flush(); return made } }
}
