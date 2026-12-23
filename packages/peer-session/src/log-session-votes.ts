/**
 * The votes of a session (docs/FINALITY.md): the books that count them, one for each domain, and this
 * device's own chain where it is a voter. What to say is the session's business (`LogSession.publishVotes`).
 */
import { bytesToHex, type StepName } from '@chronolog/canonical'
import { entryId, type EntrySealing } from '@chronolog/kernel'
import { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { MemoryBytesStore, type BytesStore } from '@chronolog/records'
import type { CommitteeClock } from './agreement.js'
import type { LogEntry } from './entry-log.js'
import type { LogSessionIdentity } from './log-session-identity.js'
import { OwnVotes, type OwnVote, type OwnVotesHost, type SayVote } from './own-votes.js'
import { VoteBook, voteOf, type VoteStart } from './vote-book.js'
import type { VoteEvidence } from './vote-decision.js'

/** So long a session leaves the voting to another one that took the journal over (another tab), before it looks whether anything it owes is still undone. */
export const VOTES_LEFT_MS = 30_000

export interface SessionVotesHost {
  readonly logId: string
  readonly identity: LogSessionIdentity
  /** Where the journal of what `identity` signed lies. Without one it lasts as long as the session. */
  readonly store: BytesStore | null
  readonly clock: CommitteeClock
  /** All domains that can have votes. */
  domains(): Iterable<string>
  /** The votes on a domain held here. */
  votesOn(domain: string): readonly LogEntry[]
  give(domain: string, entry: Uint8Array): Promise<void>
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

  book(domain: string): VoteBook {
    let book = this.#books.get(domain)
    if (book === undefined) this.#books.set(domain, book = new VoteBook(e => { this.#host.evidence(domain, e) }))
    return book
  }
  /** The book of `domain`, if anybody has voted there. */
  held(domain: string): VoteBook | undefined { return this.#books.get(domain) }
  forget(domain: string): void { this.#books.delete(domain) }

  /** Count these, whose signatures were right. Whether any decision could change. */
  take(domain: string, entries: readonly Pick<LogEntry, 'id' | 'head' | 'parts'>[]): boolean {
    const book = this.book(domain), before = book.version
    for (const entry of entries) {
      const vote = voteOf(entry)
      if (vote !== null) book.add(vote)
    }
    if (book.version === before) return false
    this.#taken++
    return true
  }

  /** The domain starts at a checkpoint: each voter's chain begins at the vote it names. */
  startAt(domain: string, { voteHeads = [], voteForks = [] }: VoteStart = {}): void {
    for (const head of voteHeads) this.book(domain).startAt(head)
    for (const fork of voteForks) this.book(domain).addFork(fork)
  }

  /** Why this device votes no more, for good: its key is in use elsewhere, or its journal is an old copy or can't be used. */
  get error(): string | null { return this.#error }

  get taken(): number { return this.#taken }
  /** Until when another session votes for this key. */
  get leftUntil(): number { return this.#leftUntil }

  /** Whether this session may vote now. */
  get votes(): boolean { return this.#error === null && this.#host.clock.now() >= this.#leftUntil }

  /** One vote on `domain` with what `say` gives, durable and on its way; null when it had nothing to say, or another session votes for this key. */
  async vote(domain: string, say: SayVote): Promise<OwnVote | null> {
    if (!this.votes) return null
    try {
      return await (await this.#ownVotes(domain)).vote(say)
    } catch (err) {
      const why = err instanceof Error ? err.message : String(err)
      if (/^CONSENSUS_(FENCED|JOURNAL_RECOVERY_REQUIRED)/u.test(why)) {
        // Safe either way: whoever opens the journal next goes on from what was signed last
        this.#leftUntil = this.#host.clock.now() + VOTES_LEFT_MS
        this.#journal = null
        this.#own.clear()
        return null
      }
      if (/^CONSENSUS_/u.test(why)) this.#error = why
      throw err
    }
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
    this.#journal ??= this.#openJournal()
    const journal = await this.#journal.catch((err: unknown) => { this.#journal = null; throw err })
    return OwnVotes.open({ logId, domain, key: identity, journal, host: this.#ownHost(domain), clock })
  }

  /**
   * The journal of this key in this log. Where there is none, the key is new here, or what it signed is lost: then
   * the votes held are taken for all it ever gave, and the session votes only once it has asked for them.
   */
  async #openJournal(): Promise<ProtocolStepJournal> {
    const who = { store: this.#host.store ?? new MemoryBytesStore(), logId: this.#host.logId, signer: this.#host.identity.publicKeyHex, owner: bytesToHex(crypto.getRandomValues(new Uint8Array(16))) }
    try {
      return await ProtocolStepJournal.open(who)
    } catch (err) {
      if (!(err instanceof Error) || err.message !== 'CONSENSUS_SAFETY_STATE_MISSING') throw err
      return ProtocolStepJournal.open({ ...who, create: [...this.#host.domains()].some(domain => this.#mine(domain).length > 0) ? 'lost' : true, fromLog: true })
    }
  }

  #mine(domain: string): readonly OwnVote[] {
    return this.#host.votesOn(domain).flatMap(({ id, head }) => (head.at !== null && bytesToHex(head.by) === this.self ? [{ id, atMs: head.at }] : []))
  }

  #ownHost(domain: string): OwnVotesHost {
    const { seal } = this.#host
    return {
      heldFrom: atMs => this.#mine(domain).filter(v => v.atMs >= atMs),
      tip: () => { const tip = this.book(domain).tip(this.self); return tip === undefined ? null : { id: tip.id, atMs: tip.atMs } },
      forked: () => this.book(domain).forks.some(f => f.by === this.self),
      give: ({ entry }) => this.#host.give(domain, entry),
      seal: (contents, head, root) => seal(domain, contents, entryId(head, root)),
      under: () => this.#host.under(domain),
    }
  }

  /** What is being written is finished first. */
  async close(): Promise<void> {
    await Promise.all([...this.#own.values()].map(own => own.then(votes => votes.close(), () => undefined)))
  }
}
