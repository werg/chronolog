import type { PrincipalId } from '@chronolog/canonical'
import type { LogEntry } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { opensWrites } from './authority-asked.js'
import { domainLabel } from './domain-records.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionClaims } from './log-session-claims.js'
import type { SessionDecisions } from './log-session-decisions.js'
import { commandTopics } from './log-session-derivations.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionOutbox } from './log-session-outbox.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionStatus } from './log-session-status.js'
import { AskBudget, DEADLINES_EACH, type Rush, rushed } from './vote-due.js'

/** Entries remembered that somebody waits for. */
/** How long after a deadline a device waits for the voters to close it, before it asks them. */
const DEADLINE_PATIENCE_MS = 2_000

/** What nobody has closed yet a device asks for again at least this often. */
const ASK_AGAIN_MAX_MS = 600_000

const MAX_ASKED = 256

/** What `SessionAsks` uses of the session. */
export interface SessionAsksParts extends Pick<SessionBase, 'entries' | 'identity' | 'logId' | 'members' | 'now'> {
  readonly host: Pick<SessionHost, 'host' | 'online' | 'request_' | 'withHostClock_'>
  readonly claims: Pick<SessionClaims, 'due_'>
  readonly outbox: Pick<SessionOutbox, 'pendingOutbox_'>
  readonly authority: Pick<SessionAuthority, 'ownWritesSettled' | 'view_'>
  readonly decisions: Pick<SessionDecisions, 'byDomain_' | 'byTopic_' | 'held_' | 'settlement_'>
  readonly status: Pick<SessionStatus, 'factStatus'>
  readonly own: Pick<SessionOwnWrites, 'copiesOf_' | 'ownUndecided_' | 'patience_'>
  readonly folding: Pick<SessionFolding, 'heldRows_'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'engines_' | 'specs_'>
  readonly life: Pick<SessionLife, 'closing_'>
}

/** Asking voters to close soon, and heeding those who ask this device. */
export class SessionAsks {
  readonly #parts: SessionAsksParts

  constructor(parts: SessionAsksParts) {
    this.#parts = parts
  }

  /** The times that somebody waits for to be closed (`askClosing`), by domain, and when this device heard it. */
  readonly asks_ = new Map<string, { readonly throughMs: number; readonly heardMs: number; readonly own: boolean }[]>()
  /** Those that a vote may still answer. Later each is asked anew by whoever still waits. */
  #asksOf(domain: string) {
    const lastsMs = 2 * this.#parts.own.patience_(domain)
    return (this.asks_.get(domain) ?? []).filter(a => a.heardMs + lastsMs >= this.#parts.now())
  }
  readonly askBudget_ = new AskBudget()
  /** By domain, how long somebody has waited there without a pause. */
  readonly rushes_ = new Map<string, Rush>()

  /**
   * Somebody here waits for the entry `factId` to be final: those who vote are asked to close its date soon, however busy the domain is (`onAsk`). That only
   * makes it faster. An ask that is lost, or one too many, leaves the entry to their next vote, and is said again (`askThrough`).
   */
  askClosing(name: string, factId: string): void {
    const domain = this.#parts.domains.domainOf(name)
    const known = this.#parts.decisions.held_(domain)?.get(factId)
    if (known === undefined || this.#parts.status.factStatus(domain, factId) === 'final') return
    // A service that closed its date before it has it would shut it out
    const waits = this.#parts.host.host !== null && this.#parts.outbox.pendingOutbox_.some(item => item.factId === factId)
    if (waits) this.asksWaiting_.set(known.copy, factId)
    this.askThrough_(domain, factId, known.head.at!, !waits)
  }

  /** Entries this device waits for that the service doesn't have yet, by copy: it asks as soon as they are there. */
  readonly asksWaiting_ = new Map<string, string>()

  /** By domain, the latest time this device asked for that nobody has closed yet, and when it asks for it again. `sent`: the service has it. */
  readonly #unanswered = new Map<string, { readonly throughMs: number; readonly waitMs: number; readonly againMs: number; sent: boolean }>()

  /**
   * Ask all who vote on `domain` to close `at` soon, the date of the entry `factId` or a deadline, whether they have anything of that date or not. As long as nobody
   * does this device asks again by itself, each time after twice as long: they may never have heard of it.
   */
  askThrough_(domain: string, factId: string | null, at: number, service = true): void {
    const now = this.#parts.now()
    let ask = this.#unanswered.get(domain)
    const before = ask !== undefined && (ask.throughMs === at || (ask.throughMs > at && ask.throughMs <= now)) ? ask : undefined
    if (before === undefined || now >= before.againMs) {
      // Of one that hides its date the others hear only that it lies before now
      const hidden = factId !== null && domain !== AUTHORITY_DOMAIN && this.#parts.own.copiesOf_(domain, [factId]).some(copy => this.#parts.entries.row(domain, copy)?.at === 0)
      const throughMs = before?.throughMs ?? (hidden ? Math.max(at, now) : at)
      if (!this.heardAsk(domain, throughMs, this.#parts.identity.id)) return
      const waitMs = before === undefined ? 2 * this.#parts.own.patience_(domain) + 1 : Math.min(2 * before.waitMs, ASK_AGAIN_MAX_MS)
      this.#unanswered.set(domain, ask = { throughMs, waitMs, againMs: now + waitMs, sent: false })
      this.#wakeForAsks(ask.againMs)
    }
    if (ask === undefined || ask.sent || !service || this.#parts.host.host === null || !this.#parts.host.online) return
    const asked = ask
    asked.sent = true
    // One the service didn't hear is said again when this device next looks
    void this.#askHost(domain, [asked.throughMs]).catch(() => { asked.sent = false })
  }

  /** Tell the service which times are to be closed: those that have come soon, the others once they have. */
  async #askHost(domain: string, times: readonly number[]): Promise<void> {
    if (domain === AUTHORITY_DOMAIN) await this.#parts.authority.ownWritesSettled()
    if (this.#parts.life.closing_ !== null) return
    await this.#parts.host.withHostClock_(() => this.#parts.host.host!.askClosing(this.#parts.logId, this.#parts.host.request_('ask_closing', this.#parts.logId, { domain, times })))
  }

  /** This device's writes whose deadlines the service was told, or that set none. */
  readonly #deadlinesTold = new WeakSet<LogEntry>()
  /** Whether a service votes on `domain`, or on the authority, which no domain is final past. */
  #serviceVotes(domain: string): boolean {
    const devices = this.#parts.authority.view_?.latest().registers.devices
    return this.#parts.host.host !== null && devices !== undefined && [domain, AUTHORITY_DOMAIN].some(d => this.#parts.decisions.settlement_(d)?.keys.some(key => !devices.has(key)) === true)
  }

  /**
   * Tell the service the deadlines that this device's own writes set (`Deadlines`): it can't read them itself where a domain is private, and has to close the domain past
   * each when perhaps nobody is there any more. They go with the write. Those that didn't arrive go again with the next sync, until the write is final.
   */
  tellDeadlines_(domain: string): void {
    const engine = this.#parts.domains.engines_.get(domain)?.ahead, own = this.#parts.own.ownUndecided_.get(domain)
    if (engine === undefined || own === undefined || !this.#parts.host.online || this.#parts.decisions.byTopic_(domain) || !this.#serviceVotes(domain)) return
    const entries: LogEntry[] = [], times = new Set<number>()
    for (const id of own) {
      const entry = this.#parts.entries.known.get(domain)?.get(id)
      if (entry === undefined || this.#deadlinesTold.has(entry) || engine.getOutcome(id, 0)?.status !== 'accepted') continue
      this.#deadlinesTold.add(entry)
      const set = commandTopics(entry).flatMap((_, i) => engine.getOutcome(id, i)?.deadlines?.set ?? []).filter(t => t > this.#parts.now())
      if (set.length > 0) entries.push(entry)
      for (const t of set) times.add(t)
    }
    const all = [...times].sort((a, b) => a - b)
    for (let i = 0; i < all.length; i += DEADLINES_EACH) void this.#askHost(domain, all.slice(i, i + DEADLINES_EACH)).catch(() => { for (const entry of entries) this.#deadlinesTold.delete(entry) })
  }

  /** By domain, the last deadline this device asked for once it had passed. */
  readonly #deadlinesAsked = new Map<string, number>()
  /**
   * Ask again for what nobody has closed yet. Where a deadline has passed and nobody closed the domain past it in the seconds after, this device asks for it too: the voters
   * may not have heard of it, or can't read the domain. Then it looks again after the next one.
   */
  lookAtAsks_(): void {
    const now = this.#parts.now(), final = (domain: string) => this.#parts.decisions.byDomain_.get(domain)?.finalThroughMs ?? Number.NEGATIVE_INFINITY
    for (const [domain, { throughMs, againMs }] of this.#unanswered) {
      if (throughMs <= final(domain) || this.#parts.decisions.byTopic_(domain)) this.#unanswered.delete(domain)
      else if (againMs <= now) this.askThrough_(domain, null, throughMs)
      else this.#wakeForAsks(againMs)
    }
    for (const domain of this.#parts.domains.specs_.keys()) {
      const times = this.#parts.domains.engines_.get(domain)?.ahead.deadlines ?? []
      if (times.length === 0 || this.#parts.decisions.settlement_(domain) === null || this.#parts.decisions.byTopic_(domain)) continue
      const passed = times.findLast(t => t + DEADLINE_PATIENCE_MS <= now), coming = times.find(t => t + DEADLINE_PATIENCE_MS > now)
      // Not all who have the page open at the same moment
      if (coming !== undefined) this.#wakeForAsks(coming + DEADLINE_PATIENCE_MS, DEADLINE_PATIENCE_MS * Math.random())
      if (passed === undefined || passed <= Math.max(this.#deadlinesAsked.get(domain) ?? Number.NEGATIVE_INFINITY, final(domain))) continue
      this.#deadlinesAsked.set(domain, passed)
      this.askThrough_(domain, null, passed)
    }
  }

  /** Look at `at`, or a moment later. */
  #wakeForAsks(at: number, laterMs = 0): void {
    const name = `ask ${at}`
    if (!this.#parts.claims.due_.has(name)) this.#parts.claims.due_.in(name, at + laterMs - this.#parts.now(), () => { this.lookAtAsks_() })
  }

  /** `askClosing` for the newest entry of `topic` that isn't final yet: who acts on a program's final state waits for that one. */
  askTopicClosing(topic: string): void {
    const domain = this.#parts.domains.domainOf(topic)
    const rows = this.#parts.folding.heldRows_(domain).rows
    for (let i = rows.length; i-- > 0;) {
      const row = rows[i]!, at = this.#parts.status.factStatus(domain, row.id)
      if (at === 'final') return
      if (at !== 'refused' && commandTopics(row.entry).includes(topic)) { this.askClosing(domain, row.id); return }
    }
  }

  readonly #askListeners = new Set<(domain: string, throughMs: number, own: boolean) => void>()
  /** Hears which times somebody waits for to be closed. `own`: this device, which then asks the others who vote, over links and at the service. */
  onAsk(listener: (domain: string, throughMs: number, own: boolean) => void): () => void {
    this.#askListeners.add(listener)
    return () => { this.#askListeners.delete(listener) }
  }

  /**
   * `by` waits until `throughMs` is closed, or somebody the service has checked (null). Counts only for who may write in the domain, so often
   * (`AskBudget`), and for no later time than an entry could have now. The authority also for who only reads: whoever orders a domain waits for it.
   * Whoever asks hears nothing back. Returns whether it counts.
   */
  heardAsk(domain: string, throughMs: number, by: PrincipalId | null): boolean {
    if (this.#parts.life.closing_ !== null || (domain !== AUTHORITY_DOMAIN && !this.#parts.domains.specs_.has(domain))) return false
    const policy = this.#parts.decisions.settlement_(domain), now = this.#parts.now(), own = by === this.#parts.identity.id
    if (policy === null || throughMs > now + policy.maxFutureSkewMs) return false
    const asks = this.#asksOf(domain)
    this.asks_.set(domain, asks)
    if (asks.some(a => (a.own || !own) && (a.throughMs === throughMs || (a.throughMs > throughMs && a.throughMs <= now)))) return false
    if (by !== null) {
      const registers = this.#parts.authority.view_?.latest().registers
      if (registers === undefined || !(this.#parts.authority.view_!.can(by, domain === AUTHORITY_DOMAIN ? 'read' : 'write', this.#parts.logId, now) || (domainLabel(this.#parts.domains.specs_.get(domain)) === 'public' && opensWrites(registers)))) return false
      // The others count what this device asks, and it votes on its own as often as it likes
      if (!own && !this.askBudget_.take(domain, registers.accountOf(by) ?? by, policy.intervalMs, now)) return false
    }
    if (asks.length >= MAX_ASKED) asks.shift()
    asks.push({ throughMs, heardMs: now, own })
    this.rushes_.set(domain, rushed(this.rushes_.get(domain), now, policy))
    void this.#parts.members.on?.tags.asked(domain, by).catch(() => undefined)
    for (const listener of this.#askListeners) listener(domain, throughMs, own)
    return true
  }
}

/** What `LogSession` hands on to `SessionAsks`. */
export type SessionAsksCalls = Pick<SessionAsks, 'askClosing' | 'askTopicClosing' | 'onAsk' | 'heardAsk'>
