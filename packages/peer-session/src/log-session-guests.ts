import { hexToBytes, principalOf, ROOT_TOPIC } from '@chronolog/canonical'
import { type EntryRequest, type EntryStatement, type LogEntry, requestId } from '@chronolog/kernel'
import { credentialNote, type credentialOf, guestContentStanding, guestNameNote, laterSignedInGuest, pageOpensTo, type SignedInGuest, signedInGuestOf } from './authority-credentials.js'
import { guestLimitsOf, isJoined, opensWrites } from './authority-asked.js'
import type { JoinAttestation } from './authority-statements.js'
import { domainLabel } from './domain-records.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionDomains } from './log-session-domains.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionRewriting } from './log-session-rewriting.js'
import type { SessionTimes } from './log-session-times.js'
import type { DomainRecord } from './log-session-types.js'

/** What `SessionGuests` uses of the session. */
export interface SessionGuestsParts extends Pick<SessionBase, 'genesis' | 'identity' | 'logId'> {
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly own: Pick<SessionOwnWrites, 'ownUndecided_'>
  readonly rewriting: Pick<SessionRewriting, 'scheduleRequeue_'>
  readonly times: Pick<SessionTimes, 'nextTime_'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'engines_' | 'specs_'>
}

/** Who writes without a place in the rules: this device's credential as a guest, and what guests may still write. */
export class SessionGuests {
  readonly #parts: SessionGuestsParts

  constructor(parts: SessionGuestsParts) {
    this.#parts = parts
  }

  /**
   * Whether it lets this device write anything in `domain`, or anywhere: somebody may hold `write` for one topic alone. One that has
   * not joined writes what a power of `@anyone` opens as a guest (`guestStanding`).
   */
  mayWriteIn_(domain?: string): boolean {
    const view = this.#parts.authority.view_
    return view !== null && isJoined(view.latest().registers, this.#parts.identity.id) && view.writes(this.#parts.identity.id, domain)
  }

  guestCredential_: { readonly accountId: string; readonly attestation: JoinAttestation; readonly displayName?: string } | null = null

  /** What a guest's entry says of its sign-in and its name, attached when this device writes as a guest (`opensWrites`). */
  guestCredentialNotes_(spec: DomainRecord): readonly EntryStatement[] {
    const asGuest = domainLabel(spec) === 'public' && this.#parts.authority.view_ !== null && !this.mayWriteIn_(spec.domain) &&
      opensWrites(this.#parts.authority.view_.latest().registers)
    return asGuest && this.guestCredential_ !== null ? [
      credentialNote(this.guestCredential_.accountId, this.guestCredential_.attestation),
      // The name it writes under, unless it stays anonymous
      ...(this.guestCredential_.displayName !== undefined ? [guestNameNote(this.guestCredential_.displayName)] : []),
    ] : []
  }

  /**
   * Write as a guest under this sign-in (a power with `write` for a group of whoever signs in): entries this device writes
   * while it holds no write carry the credential (`credentialNote`), and the name the guest writes
   * under when it keeps one (`guestNameNote`). `null` writes as anyone.
   */
  setGuestCredential(credential: { readonly accountId: string; readonly attestation: JoinAttestation; readonly displayName?: string } | null): void {
    this.guestCredential_ = credential
    // What waited for it goes now
    if (this.#parts.own.ownUndecided_.size > 0) this.#parts.rewriting.scheduleRequeue_()
  }

  /** How many entries this device can still write as a guest in `domain`, as it holds the domain, and when the next window begins; null where it is none. */
  guestAllowance(name = ROOT_TOPIC): { readonly left: number; readonly again: number } | null {
    const domain = this.#parts.domains.domainOf(name)
    const allowance = this.allowance_(domain, this.guestCredential_ === null ? null : { accountId: this.guestCredential_.accountId, ...this.guestCredential_.attestation })
    return allowance === 'none' ? null : allowance
  }

  /** The same under `credential`; null for whoever isn't counted, 'none' for whoever may write nothing (as far as this device knows). */
  allowance_(domain: string, credential: ReturnType<typeof credentialOf>): { readonly left: number; readonly again: number } | 'none' | null {
    const view = this.#parts.authority.view_, engine = this.#parts.domains.engines_.get(domain), at = this.#parts.times.nextTime_(domain), key = this.#parts.identity.id
    if (view === null || engine === undefined) return 'none'
    const { registers } = view.latest(), genesis = authorityGenesisOf(this.#parts.genesis)
    if (isJoined(registers, key)) return null
    const guest = guestContentStanding(genesis, registers, key, credential, at)
    if (guest === undefined) return 'none'
    if (pageOpensTo(genesis, registers, key, guest.account, at)) return null
    return engine.ahead.guestLeft(at, { key, account: guest.account }, guestLimitsOf(registers, domain))
  }

  readonly #signedInGuests = new Map<string, SignedInGuest>()
  #signedInGuestsVersion = 0

  /** A guest entry folded here with standing under an account: its author signed in, for its credential's window. */
  noteSignedInGuest_(entry: LogEntry): void {
    const signedIn = signedInGuestOf(entry)
    if (signedIn === null) return
    const author = entry.by
    const held = this.#signedInGuests.get(author)
    const next = laterSignedInGuest(held, signedIn)
    if (next === held) return
    this.#signedInGuests.set(author, next)
    this.#signedInGuestsVersion++
  }

  /**
   * The latest sign-in the guest entries of `authorHex` this device folded carried, checked by the
   * fold (`guestStanding`), or undefined: what lets a signed-in guest use signals
   * (`signedInGuestMaySignal`).
   */
  signedInGuest(authorHex: string): SignedInGuest | undefined {
    return this.#signedInGuests.get(principalOf(authorHex))
  }

  /** Changes when a guest's sign-in becomes known or lasts longer (signals held for an unknown sender are looked at again). */
  get signedInGuestsVersion(): number {
    return this.#signedInGuestsVersion
  }

  /** The request of this person that is called `name`, on each of their devices the same: the domain counts it once (docs/ENTRY_FORMAT.md §3). */
  requestNamed(name: string, ends: number | null): EntryRequest {
    const person = this.#parts.authority.view_?.account(this.#parts.identity.id, Number.MAX_SAFE_INTEGER) ?? this.guestCredential_?.accountId ?? hexToBytes(this.#parts.identity.id)
    return { id: requestId(hexToBytes(this.#parts.logId), person, name, ends), ends }
  }

  /** What entries of this device in `domain` say of it as a guest now. */
  guestNotes(domain: string): readonly EntryStatement[] { return this.guestCredentialNotes_(this.#parts.domains.specs_.get(domain)!) }
}

/** What `LogSession` hands on to `SessionGuests`. */
export type SessionGuestsCalls = Pick<SessionGuests, 'setGuestCredential' | 'guestAllowance' | 'signedInGuest' | 'signedInGuestsVersion' | 'requestNamed' | 'guestNotes'>
