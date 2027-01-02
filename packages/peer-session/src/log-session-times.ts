import { type PrincipalId, ROOT_TOPIC, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { LogEntry } from '@chronolog/kernel'
import { type ResolvedSettlement, type SignerSegment, voteWeight } from './log-anchors.js'
import type { WritingDate } from './log-session-authoring.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionDecisions } from './log-session-decisions.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionVoting } from './log-session-voting.js'
import { voteWeights } from './vote-decision.js'
import { CLOCK_NOISE_MS } from './vote-due.js'

/** Copies whose sending is remembered: what a voter says about its clock comes a moment later. */
const MAX_SENT_TIMES = 256

/** By so much a write that comes too late for no known reason is dated ahead first; twice that the next time. */
const MIN_MARGIN_MS = 1_000

/** The service's clock as its first answer tells it is off by what the answer took: only one further away than this says something about the clock here. */
const FAR_CLOCK_MS = 5_000

/** What `SessionTimes` uses of the session. */
export interface SessionTimesParts extends Pick<SessionBase, 'entries' | 'genesis' | 'identity' | 'now' | 'votes'> {
  readonly host: Pick<SessionHost, 'at_'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly decisions: Pick<SessionDecisions, 'settlement_'>
  readonly voting: Pick<SessionVoting, 'knownSince_' | 'votingPolicy_'>
  readonly domains: Pick<SessionDomains, 'domainOf'>
}

/** The times this device signs its entries with. */
export class SessionTimes {
  readonly #parts: SessionTimesParts

  constructor(parts: SessionTimesParts) {
    this.#parts = parts
  }

  /** The author time for a new entry of `domain`: this device's clock, kept above all that voters have closed and its last write. */
  nextAuthorTime(name = ROOT_TOPIC): number {
    const domain = this.#parts.domains.domainOf(name)
    return this.authorNow_(domain)
  }

  /** The author time this device signs a new fact of `domain` with: its clock, kept above all that voters have closed and its last write. */
  /** An explicit author time must not precede the genesis: every replica would refuse the fact (`before_genesis`). */
  assertAfterGenesis_(authorTimeMs: number): void {
    if (authorTimeMs < this.#parts.genesis.createdAtMs) {
      throw new Error(`AUTHOR_TIME_BEFORE_GENESIS: ${authorTimeMs} precedes the log's creation at ${this.#parts.genesis.createdAtMs}`)
    }
  }

  /**
   * An explicit author time must not precede the on-log binding of a topic the write commands: every
   * replica would refuse the command (`TOPIC_UNBOUND_AT_TIME`), so the caller hears it now.
   */
  assertBoundAt_(domain: string, topics: readonly string[], authorTimeMs: number): void {
    const bound = this.#parts.authority.view_?.boundSince(domain)
    for (const topic of topics) {
      const since = bound?.get(topic)
      if (since !== undefined && authorTimeMs < since) {
        throw Object.assign(new Error(`AUTHOR_TIME_BEFORE_BINDING: ${authorTimeMs} precedes the binding of ${topic} at ${since}`), { code: 'AUTHOR_TIME_BEFORE_BINDING' })
      }
    }
  }

  /** `late`: the entry of a write that came too late, and is dated anew now. */
  authorNow_(domain: string, late?: LogEntry): number {
    return this.#lastAuthored = this.nextTime_(domain, late)
  }

  nextTime_(domain: string, late?: LogEntry): number {
    const newest = this.#parts.votes.held_(domain)?.newestClosed() ?? Number.NEGATIVE_INFINITY
    // After every authority entry this device holds too: a write right after its author's admission
    // (or a key rotation) sorts after it, whatever the clocks
    // and never before the genesis, whatever this device's clock says (an entry dated before it is refused)
    return Math.max(this.#parts.now() + this.#lead(domain, late), Number.isFinite(newest) ? newest + 1 : 0, this.#lastAuthored + 1, this.#newestAuthorityTime() + 1, this.#newestHeldTime(domain) + 1, this.#parts.genesis?.createdAtMs ?? 0)
  }

  /**
   * By voter, how far its clock was ahead of this device's when an entry of this device reached it, counted from when that was sent (`noteVoterClock`).
   * `null`: the service's, which goes for a voter that said nothing yet. One that agrees with the dates says nothing.
   */
  readonly #voterOffsets = new Map<PrincipalId | null, number>()
  /** By domain, how much further ahead this device dates, since its entries came too late all the same. Less with each write that is taken. */
  readonly #margins = new Map<string, number>()
  /** When the last copies first went out from here. */
  readonly #sentAt = new Map<string, number>()
  noteSent(copies: readonly string[], atMs = this.#parts.now()): void {
    for (const copy of copies.slice(-MAX_SENT_TIMES)) {
      const before = this.#sentAt.get(copy)
      if (before !== undefined && before <= atMs) continue
      if (this.#sentAt.size >= MAX_SENT_TIMES) this.#sentAt.delete(this.#sentAt.keys().next().value!)
      this.#sentAt.set(copy, atMs)
    }
  }

  /**
   * How far off its clock this device dates its entries of `domain`, so that they reach the voters when their clocks say the same: a slow line, a
   * clock that is behind and one that is ahead are one thing here. It suits as many voters as an entry needs, so one
   * whose clock is wrong moves nobody's dates.
   */
  #lead(domain: string, late?: LogEntry): number {
    const policy = this.#parts.decisions.settlement_(domain)
    if (policy === null) return 0
    // Until a voter says something, a clock that is far from the service's is a first guess
    const guess = Math.abs(this.#parts.host.at_.skewMs) > FAR_CLOCK_MS ? this.#parts.host.at_.skewMs : 0
    const voters = this.#voterOffsets.size === 0 && guess === 0 ? undefined : this.#votersNow(domain, policy), margin = this.#margins.get(domain) ?? 0
    let lead = 0
    if (voters !== undefined) {
      const service = this.#voterOffsets.get(null) ?? guess, need = voteWeights(policy, voters).accept
      const offsets = voters.signers.map((by, i) => ({ ms: by === this.#parts.identity.id ? 0 : this.#voterOffsets.get(by) ?? service, weight: voteWeight(voters, i) })).sort((a, b) => a.ms - b.ms)
      let weight = 0
      lead = Math.min(policy.maxFutureSkewMs, offsets.find(o => (weight += o.weight) >= need)?.ms ?? 0)
    }
    const sentMs = late === undefined ? undefined : this.#sentAt.get(late.copy)
    // It came too late though it was dated by all that is known now: a voter gets it by somebody else, and says nothing about it
    if (sentMs === undefined || lead + margin > late!.head.at! - sentMs + CLOCK_NOISE_MS) return Math.round(lead + margin)
    const more = Math.min(policy.maxFutureSkewMs, Math.max(MIN_MARGIN_MS, 2 * margin))
    this.#margins.set(domain, more)
    return Math.round(Math.min(policy.maxFutureSkewMs, lead + more))
  }

  /** A write of this device was taken: a margin that was too large comes down again. */
  easeMargin_(domain: string): void {
    const ms = (this.#margins.get(domain) ?? 0) * 0.7
    if (ms <= CLOCK_NOISE_MS) this.#margins.delete(domain)
    else this.#margins.set(domain, ms)
  }

  /** Who votes on `domain` under `policy` as of the latest authority held. */
  #votersNow(domain: string, policy: ResolvedSettlement): SignerSegment | undefined {
    const view = this.#parts.authority.view_
    return view?.signerSegments(domain, policy, view.startsAtMs === Number.NEGATIVE_INFINITY ? view.startsAtMs : view.startsAtMs + 1).at(-1)
  }

  /** The voter `by` (null: a service without a vote) had `atMs` on its clock when this copy came, which went out from here. A little off is as good as right: voters wait longer for what is on its way. */
  noteVoterClock(by: PrincipalId | null, copy: string, atMs: number): void {
    const sentMs = this.#sentAt.get(copy)
    if (sentMs === undefined) return
    const ms = atMs - sentMs
    this.#voterOffsets.set(by, Math.abs(ms) <= CLOCK_NOISE_MS ? 0 : ms)
  }

  /** What this voter tells `author`, who sent it these copies, where its date and this clock are apart: the newest one, and when it came. Null where they agree, or this device has no vote there. */
  clockApart(domain: string, copies: readonly string[], author: PrincipalId): { readonly copy: string; readonly at: number } | null {
    if (this.#parts.voting.votingPolicy_(domain) === null) return null
    let out: { readonly copy: string; readonly at: number } | null = null, newest = Number.NEGATIVE_INFINITY
    for (const copy of copies) {
      const entry = this.#parts.entries.entry(domain, copy), at = this.#parts.voting.knownSince_.get(domain)?.get(copy)
      if (entry?.by !== author || at === undefined || entry.head.at! <= newest) continue
      newest = entry.head.at!
      out = Math.abs(at - newest) > CLOCK_NOISE_MS ? { copy, at } : null
    }
    return out
  }

  #lastAuthored = 0

  /** Whatever is signed from now on is dated after `atMs`. */
  noteAuthored_(atMs: number): void { this.#lastAuthored = atMs }
  #newestAuthority = { version: -1, t: 0 }

  /** Per domain, the dates of this device's writes being written now (`commitAuthored`), and until when no vote of this device closes past them. */
  readonly #writing = new Map<string, Set<{ at: number; untilMs: number }>>()

  /**
   * This device's writes being written now and the peer entries being ingested, each settled when
   * it is stored or failed: `close` waits for them before it tears anything down.
   */
  readonly running_ = new Set<Promise<void>>()

  /** Count an operation as running from its call on; the returned function ends it. */
  startRunning_(): () => void {
    let done!: () => void
    const running = new Promise<void>(resolve => { done = resolve })
    this.running_.add(running)
    return () => {
      this.running_.delete(running)
      done()
    }
  }

  startWriting_(domain: string, at: number, untilMs = Number.POSITIVE_INFINITY): WritingDate {
    let all = this.#writing.get(domain)
    if (all === undefined) this.#writing.set(domain, all = new Set())
    const dates = all, one = { at, untilMs }, ended = this.startRunning_()
    dates.add(one)
    return {
      still: () => one.untilMs > this.#parts.now(),
      keep: () => {
        if (one.untilMs <= this.#parts.now()) return false
        one.untilMs = Number.POSITIVE_INFINITY
        return true
      },
      take: date => { one.at = date; one.untilMs = Number.POSITIVE_INFINITY },
      free: () => { one.untilMs = Number.NEGATIVE_INFINITY },
      end: () => {
        dates.delete(one)
        if (dates.size === 0 && this.#writing.get(domain) === dates) this.#writing.delete(domain)
        ended()
      },
    }
  }

  /** The dates of this device's writes of `domain` still being written that no vote of its own may close past. */
  writingNow_(domain: string): readonly { readonly at: number; readonly untilMs: number }[] {
    return [...this.#writing.get(domain) ?? []].filter(({ untilMs }) => untilMs > this.#parts.now())
  }

  /** The newest author time among the domain's entries this device holds: its writes sort after what it saw. */
  #newestHeldTime(domain: string): number {
    if (domain === AUTHORITY_DOMAIN) return 0
    let t = 0
    for (const f of this.#parts.entries.known.get(domain)?.values() ?? []) if (f.head.at! > t) t = f.head.at!
    return t
  }

  #newestAuthorityTime(): number {
    const view = this.#parts.authority.view_
    if (view === null) return 0
    if (this.#newestAuthority.version !== view.version) {
      let t = 0
      for (const f of view.entries().values()) if (f.head.at! > t) t = f.head.at!
      this.#newestAuthority = { version: view.version, t }
    }
    return this.#newestAuthority.t
  }
}

/** What `LogSession` hands on to `SessionTimes`. */
export type SessionTimesCalls = Pick<SessionTimes, 'nextAuthorTime' | 'noteSent' | 'noteVoterClock' | 'clockApart'>
