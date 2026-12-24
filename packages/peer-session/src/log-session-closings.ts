/**
 * Closings in a session (vote-closings.ts): what they add to the decisions of its domains, and its own
 * voice in them. Their code is loaded once a domain has votes whose policy reckons with voters that lie;
 * until then its decisions go by votes alone, which never say anything else.
 */
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import type { CommitteeClock } from './committee-clock.js'
import type { FactDecision, DomainDecisions, HeldFact } from './log-anchors.js'
import type { SessionVotes } from './log-session-votes.js'
import type * as VoteClosings from './vote-closings.js'
import type { Closings, ClosingsHeld, ClosingVoter } from './vote-closings.js'

type Module = typeof VoteClosings
/** Once one session has needed it, all have it. */
let code: Module | null = null

export interface SessionClosingsHost {
  readonly votes: SessionVotes
  readonly clock: CommitteeClock
  /** What voters agree by; null: this device lists and closes, and leaves the agreeing to others. */
  readonly engine: (() => Promise<ProtocolEngineFactory>) | null
  /** Whether this device may vote yet. */
  mayVote(): boolean
  /** The code is there: decide these again. */
  ready(domains: readonly string[]): Promise<void>
  /** This device gave a vote on a closing: count it. */
  given(): void
}

/** What settles the times before those that votes decide now. */
export interface Settled {
  readonly throughMs: number
  of(fact: HeldFact): 'accepted' | 'refused'
}

/** What `decided` says by votes, with what `settled` says of the facts before them (`over`). */
export function withSettled(decided: DomainDecisions, settled: Settled, over: readonly HeldFact[]): DomainDecisions {
  return {
    ...decided, decisions: new Map([...decided.decisions, ...over.map(fact => [fact.id, settled.of(fact)] as const)]),
    finalThroughMs: Math.max(decided.finalThroughMs ?? Number.NEGATIVE_INFINITY, settled.throughMs),
  }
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
  readonly #waiting = new Set<string>()
  #loading: Promise<void> | null = null
  #closed = false

  constructor(host: SessionClosingsHost) { this.#host = host }

  /**
   * Decide `name`, a domain or one stretch of it, by votes and closings in turn: `decide` goes by votes from where the
   * closings that count so far end, and `held` says what this device has then.
   */
  decide(domain: string, name: string, decide: (settled: Settled | null) => DomainDecisions, held: (finalThroughMs: number | null) => HeldNow): DomainDecisions {
    const line = this.#line(domain, name)
    if (line === null) return decide(null)
    const { closings } = line
    closings.read(this.#host.votes.agreeing(domain))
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

  #line(domain: string, name: string): Line | null {
    const known = this.#lines.get(name)
    if (known !== undefined) return known
    if (code === null) { this.#load(domain); return null }
    const { Closings, ClosingVoter } = code, { votes, clock, engine } = this.#host, closings = new Closings()
    const line: Line = {
      domain, closings, settled: new Map(), held: null,
      voter: engine === null ? null : new ClosingVoter({ domain, self: votes.self, clock, closings, held: () => line.held, journal: () => votes.journal(), engine, vote: agreements => votes.agree(domain, agreements), given: () => { this.#host.given() } }),
    }
    this.#lines.set(name, line)
    return line
  }

  #load(domain: string): void {
    this.#waiting.add(domain)
    this.#loading ??= import(/*! @chronolog-lazy */ './vote-closings.js').then(module => {
      code = module
      if (this.#closed) return
      const waiting = [...this.#waiting]
      this.#waiting.clear()
      return this.#host.ready(waiting)
    }).catch(() => { this.#loading = null })
  }

  /** Resolves once what was asked for so far is decided with closings, if the code they need can be had. */
  loaded(): Promise<void> { return this.#loading ?? Promise.resolve() }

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
