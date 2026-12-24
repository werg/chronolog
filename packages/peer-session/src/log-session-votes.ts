/**
 * The votes of a session (docs/FINALITY.md): the books that count them, one for each domain, and this
 * device's own chain where it is a voter. What to say is the session's business (`LogSession.publishVotes`).
 */
import { bytesToHex, hexToBytes, NO_STEP, type StepName } from '@chronolog/canonical'
import { entryId, MAX_SIGNS, type AgreementStep, type EntrySealing, type LogEntry } from '@chronolog/kernel'
import type { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { MemoryBytesStore, type BytesStore } from '@chronolog/records'
import type { CommitteeClock } from './clock.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import type { OwnVotes, OwnVote, OwnVotesHost, SayVote } from './own-votes.js'
import type { AgreeingVote } from './vote-agreements.js'
import { agreeingOf, VoteBook, voteOf } from './vote-book.js'
import type { VoteEvidence } from './vote-decision.js'

/** So long a session leaves the voting to another one that took the journal over (another tab), before it looks whether anything it owes is still undone. */
export const VOTES_LEFT_MS = 30_000

export interface SessionVotesHost {
  readonly logId: string
  readonly identity: LogPrincipalIdentity
  /** Where the journal of what `identity` signed lies. Without one it lasts as long as the session. */
  readonly store: BytesStore | null
  readonly clock: CommitteeClock
  /** The votes on a domain held here. */
  votesOn(domain: string): readonly LogEntry[]
  give(domain: string, entry: Uint8Array, id: string): Promise<void>
  /** Whether no signature stands for a vote held here yet. */
  onlyTagged(domain: string, copy: string): boolean
  /** Whether a vote that only names what comes next may go out by tag now (`OwnVotesHost.tags`). */
  byTag(domain: string): boolean
  /** Null where this device can't read the domain. It then votes openly: it only knows what everybody may see. */
  seal(domain: string, contents: Uint8Array, id: Uint8Array): Promise<EntrySealing | null>
  under(domain: string): StepName
  /** For the program that decides. */
  evidence(domain: string, e: VoteEvidence): void
}

export class SessionVotes {
  readonly #host: SessionVotesHost
  readonly #books = new Map<string, VoteBook>()
  readonly #own = new Map<string, Promise<OwnVotes>>()
  readonly #agreeing = new Map<string, { readonly ids: Set<string>; readonly votes: AgreeingVote[] }>()
  #journal: Promise<ProtocolStepJournal> | null = null
  /** Another session has the journal: until then it votes and this one doesn't. */
  #leftUntil = Number.NEGATIVE_INFINITY
  /** Grows with each vote taken that can change a decision. */
  #taken = 0
  #error: string | null = null
  readonly self: string

  constructor(host: SessionVotesHost, self: string) {
    this.#host = host
    this.self = self
  }

  book(domain: string): VoteBook { return this.#books.get(domain) ?? this.startAt(domain) }
  /** The book of `domain`, if anybody has voted there. */
  held(domain: string): VoteBook | undefined { return this.#books.get(domain) }
  forget(domain: string): void { this.#books.delete(domain) }
  /** The votes on `domain` with a step on a closing, in the order they came. */
  agreeing(domain: string): readonly AgreeingVote[] { return this.#agreeing.get(domain)?.votes ?? [] }

  /** Count these, whose signatures were right. Whether any decision could change. */
  take(domain: string, entries: readonly LogEntry[]): boolean {
    let shown = false
    const book = this.book(domain), before = book.version, agreeing = this.#agreeing.get(domain) ?? { ids: new Set<string>(), votes: [] }, known = agreeing.votes.length
    for (const entry of entries) {
      const steps = agreeing.ids.has(entry.id) ? null : agreeingOf({ ...entry, id: hexToBytes(entry.id) })
      if (steps !== null) { agreeing.ids.add(entry.id); agreeing.votes.push(steps) }
      const vote = voteOf({ ...entry, id: hexToBytes(entry.id) })
      if (vote === null) continue
      if (this.#host.onlyTagged(domain, entry.copy)) book.addTagged(vote)
      else { book.add(vote); shown = book.shown(vote.id) || shown }
    }
    if (agreeing.votes.length > known) this.#agreeing.set(domain, agreeing)
    else if (book.version === before && !shown) return false
    this.#taken++
    return true
  }

  /** Count anew: only votes dated after `throughMs`, the date of the state the domain starts from. Those before it still say how each voter's chain goes on. */
  startAt(domain: string, throughMs?: number): VoteBook {
    const book = new VoteBook({ onEvidence: e => { this.#host.evidence(domain, e) }, ...(throughMs !== undefined ? { from: throughMs } : {}) })
    this.#books.set(domain, book)
    return book
  }

  /** Why this device votes no more, for good: its key is in use elsewhere, or its journal is an old copy or can't be used. */
  get error(): string | null { return this.#error }

  get taken(): number { return this.#taken }
  /** Until when another session votes for this key. */
  get leftUntil(): number { return this.#leftUntil }

  /** Whether this session may vote now. */
  get votes(): boolean { return this.#error === null && this.#host.clock.now() >= this.#leftUntil }

  /** One vote on `domain` with what `say` gives, durable and on its way; null when it had nothing to say, another session votes for this key, this key votes no more (`error`), or the clock is behind its last vote. */
  async vote(domain: string, say: SayVote, bare = false): Promise<OwnVote | null> {
    if (!this.votes) return null
    try {
      return await (await this.#ownVotes(domain)).vote(say, bare)
    } catch (err) {
      const why = err instanceof Error ? err.message : String(err)
      if (/^CONSENSUS_(FENCED|JOURNAL_RECOVERY_REQUIRED)/u.test(why)) {
        // Safe either way: whoever opens the journal next goes on from what was signed last
        this.#leftUntil = this.#host.clock.now() + VOTES_LEFT_MS
        this.#journal = null
        this.#own.clear()
        return null
      }
      if (!/^CONSENSUS_/u.test(why)) throw err
      this.#error = why
      return null
    }
  }

  /** What this session said on these domains and no signature stands for yet, to be named by a vote on the authority (`Vote.signs`); `signed` once that is given. */
  async unsigned(domains: readonly string[]): Promise<{ readonly copies: readonly Uint8Array[]; readonly signed: () => void }> {
    const own = await Promise.all(domains.flatMap(domain => this.#own.get(domain) ?? [])), all = own.flatMap(votes => votes.unsigned).slice(0, MAX_SIGNS)
    return { copies: all.map(({ copy }) => copy), signed: () => { for (const votes of own) votes.signed(all) } }
  }
  /** Have a signature stand for all that this session said on `domain` so far (`OwnVotes.show`). */
  async show(domain: string): Promise<void> {
    if (this.votes && (this.#own.has(domain) || this.isBare(domain))) await (await this.#ownVotes(domain)).show()
  }
  /** Whether no signature stands for the last vote of this key on `domain` yet. */
  isBare(domain: string): boolean { const book = this.held(domain), tip = book?.tip(this.self); return tip !== undefined && book!.onlyTagged(tip.id) }

  /** Give these steps on a closing in one vote; its id, or null where this key can't vote now. They answer for themselves, whatever the log's last step is. */
  async agree(domain: string, agreements: readonly AgreementStep[]): Promise<string | null> {
    return (await this.vote(domain, () => ({ under: NO_STEP, agreements })))?.id ?? null
  }

  /** The journal of all this key signs in this log. */
  journal(): Promise<ProtocolStepJournal> {
    this.#journal ??= this.#openJournal()
    return this.#journal.catch((err: unknown) => { this.#journal = null; throw err })
  }

  #ownVotes(domain: string): Promise<OwnVotes> {
    let own = this.#own.get(domain)
    if (own === undefined) {
      this.#own.set(domain, own = this.#open(domain))
      own.catch(() => { if (this.#own.get(domain) === own) this.#own.delete(domain) })
    }
    return own
  }

  async #open(domain: string): Promise<OwnVotes> {
    const { logId, identity, clock } = this.#host
    // Whoever never votes never loads them
    const [journal, code] = await Promise.all([this.journal(), import('./own-votes.js')])
    return code.OwnVotes.open({ logId, domain, key: identity, journal, host: this.#ownHost(domain), clock })
  }

  /**
   * The journal of this key in this log. Where there is none, the key is new here, or its journal is gone: then the
   * votes held of it end it (`OwnVotes`), and the session votes only once it has asked for them.
   */
  async #openJournal(): Promise<ProtocolStepJournal> {
    const { store, logId, identity } = this.#host
    const { ProtocolStepJournal } = await import('@chronolog/materializer/protocol-step-journal')
    return ProtocolStepJournal.openOrBegin({ store: store ?? new MemoryBytesStore(), logId, signer: identity.publicKeyHex, owner: bytesToHex(crypto.getRandomValues(new Uint8Array(16))) })
  }

  #mine(domain: string): readonly OwnVote[] {
    return this.#host.votesOn(domain).flatMap(({ id, head }) => (head.at !== null && bytesToHex(head.by) === this.self ? [{ id, atMs: head.at }] : []))
  }

  #ownHost(domain: string): OwnVotesHost {
    const host = this.#host
    return {
      heldFrom: atMs => this.#mine(domain).filter(v => v.atMs >= atMs),
      forked: () => this.book(domain).forks.some(f => f.by === this.self),
      give: ({ entry, id }) => this.#host.give(domain, entry, id),
      seal: (contents, head, root) => host.seal(domain, contents, entryId(head, root)),
      under: () => this.#host.under(domain),
      tags: () => this.#host.byTag(domain),
    }
  }

  /** What is being written is finished first. */
  async close(): Promise<void> {
    await Promise.all([...this.#own.values()].map(own => own.then(votes => votes.close(), () => undefined)))
  }
}
