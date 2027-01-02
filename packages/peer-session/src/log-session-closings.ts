/**
 * Closings in a session (vote-closings.ts): what they add to the decisions of its domains, and its own
 * voice in them, where a policy reckons with voters that lie.
 */
import { bytesToHex } from '@chronolog/canonical'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import type { CommitteeClock } from './clock.js'
import type { FactDecision, DomainDecisions, HeldFact } from './log-anchors.js'
import type { Settled } from './log-session-members.js'
import type { SessionVotes } from './log-session-votes.js'
import type { VoteBook } from './vote-book.js'
import { Closings, ClosingVoter, type ClosingsHeld } from './vote-closings.js'

export interface SessionClosingsHost {
  readonly votes: SessionVotes
  readonly clock: CommitteeClock
  /** What voters agree by; null: this device lists and closes, and leaves the agreeing to others. */
  readonly engine: (() => Promise<ProtocolEngineFactory>) | null
  /** Whether this device may vote yet. */
  mayVote(): boolean
  /** This device gave a vote on a closing: count it. */
  given(): void
}

export interface HeldNow extends ClosingsHeld {
  /** The date of a fact, by its id. */
  readonly dateOf: (id: string) => number | undefined
}

interface Line {
  readonly domain: string
  readonly closings: Closings
  readonly voter: ClosingVoter | null
  /** What was decided of each fact when a closing began to count. */
  readonly settled: Map<string, FactDecision>
  held: ClosingsHeld | null
}

export class SessionClosings {
  readonly #host: SessionClosingsHost
  readonly #lines = new Map<string, Line>()
  #closed = false

  constructor(host: SessionClosingsHost) { this.#host = host }

  /**
   * Decide `name`, a domain or one stretch of it, by votes and closings in turn: `decide` goes by votes from where the
   * closings that count so far end, and `held` says what this device has then. `said`: a time that is over, of which only these votes say something.
   */
  decide(domain: string, name: string, decide: (settled: Settled | null) => DomainDecisions, held: (finalThroughMs: number | null) => HeldNow, said?: VoteBook): DomainDecisions {
    const line = this.#line(domain, name, said !== undefined)
    const { closings } = line, all = this.#host.votes.agreeing_(domain)
    closings.read(said === undefined ? all : all.filter(({ id }) => said.countsHere(bytesToHex(id))))
    // What nobody showed in time is out, whenever it comes
    const of = (fact: HeldFact) => (line.settled.get(fact.id) ?? closings.of(fact.copies, fact.t)) === 'accepted' ? 'accepted' : 'refused'
    for (;;) {
      const decided = decide(closings.throughMs === Number.NEGATIVE_INFINITY ? null : { throughMs: closings.throughMs, of })
      const now = line.held = held(decided.finalThroughMs)
      const next = closings.next(now)
      if (next === null) return decided
      // Its span begins where the domain was final. What was decided up to there stays
      for (const [id, decision] of decided.decisions) if (now.dateOf(id)! <= next.closing.span.afterMs) line.settled.set(id, decision)
    }
  }

  #line(domain: string, name: string, over: boolean): Line {
    const known = this.#lines.get(name)
    if (known !== undefined) return known
    const { votes, clock, engine } = this.#host, closings = new Closings()
    const line: Line = {
      domain, closings, settled: new Map(), held: null,
      voter: engine === null || over ? null : new ClosingVoter({ domain, self: votes.self_, clock, closings, held: () => line.held, journal: () => votes.journal_(), engine, vote: agreements => votes.agree_(domain, agreements), given: () => { this.#host.given() } }),
    }
    this.#lines.set(name, line)
    return line
  }

  /** `name` is decided anew, from the first vote on. */
  restart(name: string): void {
    const line = this.#lines.get(name)
    line?.closings.restart()
    line?.settled.clear()
  }

  /** The votes on `domain` that whoever starts it at `throughMs` needs to know the closing before. */
  shows(domain: string, throughMs: number): readonly string[] {
    return [...this.#lines.values()].flatMap(line => line.domain === domain ? line.closings.shows(throughMs, line.held?.startedAt) : [])
  }

  /** Take part where a closing is due or asked for. */
  async look(): Promise<void> {
    if (this.#closed || !this.#host.mayVote()) return
    for (const { voter } of [...this.#lines.values()]) await voter?.look()
  }

  /** Resolves when its voice in them has said what there is to say by now. */
  async settled(): Promise<void> { for (const { voter } of [...this.#lines.values()]) await voter?.settled() }

  /** When this device has to look again if nothing comes, or null. */
  dueAt(): number | null {
    const due = [...this.#lines.values()].flatMap(line => line.voter?.dueAt() ?? [])
    return due.length === 0 ? null : Math.min(...due)
  }

  /** Why this device takes no part in agreeing on closings, or null. */
  get error(): string | null { return [...this.#lines.values()].find(line => line.voter?.error != null)?.voter?.error ?? null }

  close(): void {
    this.#closed = true
    for (const { voter } of this.#lines.values()) voter?.close()
  }
}
