import type { LogEntry } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { AuthorityRegisters } from './authority-registers.js'
import { votedOn } from './entry-log.js'
import { keysChanged } from './layered-map.js'
import type { DomainDecisions } from './log-anchors.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionClaims } from './log-session-claims.js'
import type { SessionDecisions } from './log-session-decisions.js'
import { commandTopics } from './log-session-derivations.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFoldWork } from './log-session-fold-work.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionOutbox } from './log-session-outbox.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionRoots } from './log-session-roots.js'
import type { SessionRulesDecided } from './log-session-rules-decided.js'
import type { SessionTimes } from './log-session-times.js'

/** What `SessionRefolding` uses of the session. */
export interface SessionRefoldingParts extends Pick<SessionBase, 'entries' | 'interests' | 'members' | 'votes'> {
  readonly claims: Pick<SessionClaims, 'due_'>
  readonly programs: Pick<SessionPrograms, 'bindingsAfterCheckpoint_'>
  readonly outbox: Pick<SessionOutbox, 'pendingOutbox_'>
  readonly authority: Pick<SessionAuthority, 'lacksHistory_' | 'view_'>
  readonly bases: Pick<SessionBases, 'awaited_' | 'votesForCheckpoint_'>
  readonly roots: Pick<SessionRoots, 'compareSoon_'>
  readonly judging: Pick<SessionJudging, 'heedRotation_'>
  readonly lanes: Pick<SessionBatchLanes, 'laneSegments_'>
  readonly decisions: Pick<SessionDecisions, 'authorityFinal_' | 'byDomain_' | 'byTopic_'>
  readonly rules: Pick<SessionRulesDecided, 'decideAuthority_'>
  readonly times: Pick<SessionTimes, 'startRunning_'>
  readonly work: Pick<SessionFoldWork, 'interrupted_'>
  readonly folding: Pick<SessionFolding, 'domainLocks_' | 'rebuildDomainEngine_'>
  readonly live: Pick<SessionLiveFolds, 'runs_'>
  readonly domains: Pick<SessionDomains, 'specs_'>
  readonly life: Pick<SessionLife, 'assertOpen_' | 'closing_' | 'notifyChange_'>
}

/** When domains are decided and folded again: after votes, and after facts that could wait. */
export class SessionRefolding {
  readonly #parts: SessionRefoldingParts

  constructor(parts: SessionRefoldingParts) {
    this.#parts = parts
  }

  readonly deferredFoldDomains_ = new Set<string>()

  /** Domains whose votes may decide something else since they were last folded. */
  readonly votesMoved_ = new Set<string>()

  /** Fold these again, and what the votes taken since moved. */
  async refoldVoted_(...also: readonly string[]): Promise<void> {
    const moved = [...this.votesMoved_]
    this.votesMoved_.clear()
    if (moved.length > 0) this.emitEvidence_(moved)
    await this.refold_([...also, ...moved])
  }

  /** Fold again the domains whose decisions may have moved (all application domains when the authority's did). */
  async refold_(changed: Iterable<string>): Promise<void> {
    const set = new Set(changed)
    if (set.size === 0) return
    const domains = set.has(AUTHORITY_DOMAIN) ? [...this.#parts.domains.specs_.keys()] : [...set].filter(d => d !== AUTHORITY_DOMAIN)
    if (set.has(AUTHORITY_DOMAIN)) {
      const before = this.#parts.decisions.byDomain_.get(AUTHORITY_DOMAIN)?.finalThroughMs
      this.#parts.rules.decideAuthority_()
      if (this.#parts.decisions.byDomain_.get(AUTHORITY_DOMAIN)?.finalThroughMs !== before) this.#parts.life.notifyChange_([AUTHORITY_DOMAIN])
    }
    const rights = set.has(AUTHORITY_DOMAIN)
    if (rights) this.wakeTouched_()
    for (const d of domains) {
      if (!this.#parts.domains.specs_.has(d)) continue
      if (rights) this.#parts.judging.heedRotation_(d)
      await this.#parts.entries.takeWaiting(d, rights)
      if (rights && !set.has(d) && this.resting_.get(d) === this.cameTo_(d)) continue
      await this.#parts.folding.rebuildDomainEngine_(d)
    }
    // Somebody may have asked for a closing, or answered
    void this.#parts.members.on?.closings.look().catch(() => undefined)
    void this.#parts.members.on?.places.look().catch(() => undefined)
    for (const d of set) this.#parts.members.on?.tags.notifyConfirm(d)
    if (set.has(AUTHORITY_DOMAIN)) for (const d of domains) this.#parts.members.on?.tags.notifyConfirm(d)
  }

  /** Domains where nothing is open, so a change of the rules alone moves nothing there: a log can have ten thousand of them. */
  readonly resting_ = new Map<string, string>()
  /** The rules that they rest under. */
  #restUnder: AuthorityRegisters | null = null
  /** What came of `domain` to this device: once more is here, it doesn't rest. */
  cameTo_(domain: string): string { return `${this.#parts.entries.known.get(domain)?.size}/${this.#parts.votes.book_(domain).version}` }
  /** `domain` is folded, and rests if nothing there waits for anything: every entry held is final, its signers' word counts in full, and nobody orders it here. */
  rest_(domain: string, rows: number, finalCount: number, decided: DomainDecisions | null): void {
    const through = decided?.finalThroughMs ?? null
    if (rows === finalCount && !this.#parts.work.interrupted_.has(domain) && !this.#parts.decisions.byTopic_(domain) && this.#parts.lanes.laneSegments_(domain) === null && !this.#parts.programs.bindingsAfterCheckpoint_.has(domain) && this.#parts.authority.lacksHistory_(domain) === null &&
      (through === null ? this.#parts.votes.book_(domain).version === 0 : through < this.#parts.decisions.authorityFinal_())) this.resting_.set(domain, this.cameTo_(domain))
  }

  /** Those rest no more that the rules say something else about since: their own settings and programs, or an entry of theirs that was withdrawn or hidden. */
  wakeTouched_(): void {
    const was = this.#restUnder, is = this.#parts.authority.view_?.latest().registers ?? null
    if (was === is || is === null) return
    this.#restUnder = is
    if (was === null || was.withdrawn.size !== is.withdrawn.size || was.hidden.size !== is.hidden.size || [...keysChanged(was.domainSources, is.domainSources)].length > 0) { this.resting_.clear(); return }
    for (const field of ['domainFinality', 'domainPrivacy', 'domainUses'] as const) for (const domain of keysChanged(was[field], is[field])) if (was[field].get(domain) !== is[field].get(domain)) this.resting_.delete(domain)
    for (const topic of keysChanged(was.bindings, is.bindings)) for (const bound of [was.bindings.get(topic), is.bindings.get(topic)]) if (bound !== undefined && was.bindings.get(topic) !== is.bindings.get(topic)) this.resting_.delete(bound.domain)
  }

  readonly evidenceListeners_ = new Set<(domains: readonly string[], from?: object) => void>()

  /**
   * Call `listener` when this device takes or gives votes that count, or certificates (the peer fabric
   * passes these on), with the link they came by when a link brought them.
   */
  onEvidence(listener: (domains: readonly string[], from?: object) => void): () => void {
    this.#parts.life.assertOpen_()
    this.evidenceListeners_.add(listener)
    return () => this.evidenceListeners_.delete(listener)
  }

  emitEvidence_(domains: readonly string[], from?: object): void {
    for (const l of this.evidenceListeners_) {
      try { l(domains, from) } catch { /* A listener's failure is its own */ }
    }
  }

  /** Run `run`, counted as running (`startRunning`) from this call until it settles. */
  async whileRunning_<T>(run: () => Promise<T>): Promise<T> {
    const ended = this.#parts.times.startRunning_()
    try {
      return await run()
    } finally {
      ended()
    }
  }

  /** By domain, how many operations are taking entries into it and have not folded them yet (the authority domain: into any). */
  readonly #taking = new Map<string, number>()

  async whileTaking_<T>(domain: string, take: () => Promise<T>): Promise<T> {
    this.#taking.set(domain, (this.#taking.get(domain) ?? 0) + 1)
    try {
      return await take()
    } finally {
      const left = this.#taking.get(domain)! - 1
      if (left === 0) this.#taking.delete(domain)
      else this.#taking.set(domain, left)
    }
  }

  /**
   * Resolves once every entry this device holds now is folded and shown, whoever brought it; those
   * that come meanwhile are not waited for. A fold that cannot go on (content nobody gives, a key or
   * a derivation missing) ends the wait too: `interruptedFolds` says what it stopped at. Free where
   * nothing is being taken or folded.
   */
  async foldsHeld(): Promise<void> {
    if (this.#parts.life.closing_ !== null) return
    const any = this.#taking.has(AUTHORITY_DOMAIN)
    const behind = [...this.#parts.domains.specs_.keys()].filter(d => !this.#parts.bases.awaited_.has(d) &&
      (any || this.#taking.has(d) || this.#parts.live.runs_.has(d) || this.#parts.folding.domainLocks_.has(d) || this.deferredFoldDomains_.has(d)))
    await Promise.all(behind.map(d => {
      this.deferredFoldDomains_.delete(d)
      return this.#parts.folding.rebuildDomainEngine_(d, 'held')
    }))
  }

  /** Schedule a coalesced sparing background fold for a domain whose new peer entries are outside active topic interests. */
  scheduleDeferredFold_(domain: string): void {
    this.deferredFoldDomains_.add(domain)
    this.#parts.claims.due_.in('deferred', this.#parts.interests.backgroundFoldMs, () => { void this.flushDeferredFolds().catch(() => undefined) })
  }

  /** Fold any peer entries deferred under focused topic affinity (immediately before queries, views, sync, or focus changes). */
  async flushDeferredFolds(domain?: string): Promise<void> {
    if (this.#parts.life.closing_ !== null || this.deferredFoldDomains_.size === 0) return
    const targets = domain !== undefined
      ? (this.deferredFoldDomains_.has(domain) ? [domain] : [])
      : [...this.deferredFoldDomains_]
    if (targets.length === 0) return
    for (const d of targets) this.deferredFoldDomains_.delete(d)
    if (this.deferredFoldDomains_.size === 0) this.#parts.claims.due_.drop('deferred')
    for (const d of targets) {
      if (this.#parts.domains.specs_.has(d)) await this.#parts.folding.rebuildDomainEngine_(d)
    }
  }

  /** Whether a peer batch in `domain` only touches non-interested topics and can wait for the sparing background fold. */
  shouldDeferPeerFold_(domain: string, added: readonly string[]): boolean {
    if (this.#parts.interests.mode !== 'focused' || domain === AUTHORITY_DOMAIN || added.length === 0) return false
    if (this.#parts.outbox.pendingOutbox_.some(item => item.domain === domain)) return false
    let sawCommand = false
    for (const copy of added) {
      const entry = this.#parts.entries.entry(domain, copy)
      if (entry === undefined) return false
      const topics = commandTopics(entry)
      if (topics.length === 0) continue
      sawCommand = true
      if (this.#parts.interests.matchesTopics(topics)) return false
    }
    return sawCommand
  }

  /** Votes that came in: whoever decides by them looks again. */
  takenVotes_(domain: string, votes: readonly LogEntry[]): void {
    const on = votedOn(domain)!
    if (this.#parts.votes.take_(on, votes)) { this.votesMoved_.add(on); this.#parts.roots.compareSoon_(); this.#parts.bases.votesForCheckpoint_(on) }
  }
}

/** What `LogSession` hands on to `SessionRefolding`. */
export type SessionRefoldingCalls = Pick<SessionRefolding, 'onEvidence' | 'foldsHeld' | 'flushDeferredFolds'>
