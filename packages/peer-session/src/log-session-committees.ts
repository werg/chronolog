import type { SessionLife } from './log-session-life.js'

/** A source of program bodies: a peer link (`PeerFactLink.fetchBody`). */
/** A peer link as committee drivers use it (`LogSession.attachCommittee`), and for entries that were let go too soon. */
export interface CommitteeLink {
  /** Ask the peer for these copies of entries. */
  askEntries(domain: string, copies: readonly string[]): void
  sendCommitteeFrame(domain: string, frame: Uint8Array): void
  /** Tell the peer the domains whose committee frames this device takes. */
  sendSeats(domains: readonly string[]): void
}

/** What `SessionCommittees` uses of the session. */
export interface SessionCommitteesParts {
  readonly life: Pick<SessionLife, 'assertOpen_'>
}

/** Committees over peer links. */
export class SessionCommittees {
  readonly #parts: SessionCommitteesParts

  constructor(parts: SessionCommitteesParts) {
    this.#parts = parts
  }

  /** The committee drivers of this device, by domain (`attachCommittee`). */
  readonly #committees = new Map<string, (frame: Uint8Array, from: object) => void>()
  readonly committeeLinks_ = new Set<CommitteeLink>()

  /** Carry `domain`'s committee frames over the peer links: `receive` gets the peers', and the answer sends. One driver a domain. */
  attachCommittee(domain: string, receive: (frame: Uint8Array, from: object) => void): { readonly send: (frame: Uint8Array, to?: unknown) => void; readonly detach: () => void } {
    this.#parts.life.assertOpen_()
    if (this.#committees.has(domain)) throw new Error(`COMMITTEE_ATTACHED: ${domain}`)
    this.#committees.set(domain, receive)
    this.#sendSeats()
    return {
      send: (frame, to) => { for (const link of this.committeeLinks_) if (to === undefined || to === link) link.sendCommitteeFrame(domain, frame) },
      detach: () => {
        if (this.#committees.get(domain) !== receive) return
        this.#committees.delete(domain)
        this.#sendSeats()
      },
    }
  }

  /** A peer link that carries committee frames; the returned function detaches it. */
  attachCommitteeLink(link: CommitteeLink): () => void {
    this.committeeLinks_.add(link)
    if (this.#committees.size > 0) link.sendSeats([...this.#committees.keys()])
    return () => { this.committeeLinks_.delete(link) }
  }

  #sendSeats(): void {
    for (const link of this.committeeLinks_) link.sendSeats([...this.#committees.keys()])
  }

  /** A committee frame a link brought; dropped where this device runs no driver of the domain. */
  receiveCommitteeFrame(domain: string, frame: Uint8Array, from: object): void {
    this.#committees.get(domain)?.(frame, from)
  }
}

/** What `LogSession` hands on to `SessionCommittees`. */
export type SessionCommitteesCalls = Pick<SessionCommittees, 'attachCommittee' | 'attachCommitteeLink' | 'receiveCommitteeFrame'>
