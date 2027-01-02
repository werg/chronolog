import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { FinalitySegment } from './authority-registers.js'
import type { DomainDecisions, HeldFact, ResolvedSettlement, SignerSegment } from './log-anchors.js'
import type { LogAuthorityView } from './log-authority-view.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionChanges } from './log-session-changes.js'
import type { HeldNow } from './log-session-closings.js'
import type { SessionDecisions } from './log-session-decisions.js'
import { endsIn, lasting, laterOf, nameOfEnd, openAfter, refusedIn, upTo } from './log-session-ends.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import { type Settled, withSettled } from './log-session-members.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionRewriting } from './log-session-rewriting.js'
import type { OrderedRules } from './ordered-rules.js'
import type { VoteBook } from './vote-book.js'

/** What `SessionRulesDecided` uses of the session. */
export interface SessionRulesDecidedParts extends Pick<SessionBase, 'genesis' | 'identity' | 'members' | 'votes'> {
  readonly programs: Pick<SessionPrograms, 'registryOf_'>
  readonly changes: Pick<SessionChanges, 'settleChanges_' | 'settleStartedKeys_'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly bases: Pick<SessionBases, 'checkpointBases_'>
  readonly lanes: Pick<SessionBatchLanes, 'inLane_' | 'judgeWaiting_' | 'onceOrdered_' | 'rules_' | 'rulesOrdered_' | 'sequenceMoved_'>
  readonly decisions: Pick<SessionDecisions, 'byDomain_' | 'closes_' | 'decideEnds_' | 'endsMoved_' | 'finalityBindings_' | 'heldForClosings_' | 'ratchet_' | 'stretches_' | 'verifiers_'>
  readonly own: Pick<SessionOwnWrites, 'withdrawal'>
  readonly rewriting: Pick<SessionRewriting, 'scheduleRequeue_' | 'withdrawalOpen_'>
  readonly live: Pick<SessionLiveFolds, 'dropFolds_'>
}

/** Deciding the authority's own entries. */
export class SessionRulesDecided {
  readonly #parts: SessionRulesDecidedParts

  constructor(parts: SessionRulesDecidedParts) {
    this.#parts = parts
  }

  /** What the rules held here, and the votes on them, were when they were decided last. */
  rulesDecided_ = ''
  rulesNow_(): string { return `${this.#parts.authority.view_?.version}/${this.#parts.votes.held_(AUTHORITY_DOMAIN)?.version}` }

  decideAuthority_(): DomainDecisions | null {
    const view = this.#parts.authority.view_
    if (view === null || this.#parts.decisions.finalityBindings_(AUTHORITY_DOMAIN).length === 0) return null
    if (this.#parts.lanes.rulesOrdered_()) return this.#parts.lanes.rules_ === null ? this.#parts.lanes.onceOrdered_(AUTHORITY_DOMAIN) : this.#decideOrderedRules(view, this.#parts.lanes.rules_)
    const book = this.#parts.votes.book_(AUTHORITY_DOMAIN)
    const base = this.#parts.bases.checkpointBases_.get(AUTHORITY_DOMAIN), floor = base?.throughMs ?? Number.NEGATIVE_INFINITY
    const facts: HeldFact[] = [...view.entries()]
      .filter(([, entry]) => entry.head.at! > floor)
      .map(([id, entry]) => ({ id, copies: [id], t: entry.head.at! }))
    // Read each round: a refused rotation or step takes its segment with it
    const bindingsNow = () => lasting(this.#parts.decisions.finalityBindings_(AUTHORITY_DOMAIN)), endsNow = () => endsIn(this.#parts.decisions.finalityBindings_(AUTHORITY_DOMAIN))
    const segmentsOf = (policy: ResolvedSettlement, there = endsNow()) => view.signerSegments(AUTHORITY_DOMAIN, policy, base === undefined ? Number.NEGATIVE_INFINITY : base.throughMs + 1, there)
    const input = (bindings: readonly FinalitySegment[], votes: VoteBook, facts: readonly HeldFact[], settled: Settled | null) => {
      const over = settled === null ? [] : facts.filter(f => f.t <= settled.throughMs), from = Math.max(floor, settled?.throughMs ?? Number.NEGATIVE_INFINITY)
      return { over, of: {
        resolve: this.#parts.programs.registryOf_(AUTHORITY_DOMAIN),
        bindings, isAuthority: true, authorityFinal: Number.POSITIVE_INFINITY, held: facts, seed: () => votes.evidence(), segmentsOf, commit: false,
        ...(Number.isFinite(from) ? { floor: from } : {}),
        ...(over.length > 0 ? { excluded: new Set(over.map(f => f.id)) } : {}),
        genesisMs: this.#parts.genesis.createdAtMs,
      } }
    }
    const heldFor = (bindings: readonly FinalitySegment[], votes: VoteBook, facts: readonly HeldFact[], finalThroughMs: number | null): HeldNow => ({
      ...this.#parts.decisions.heldForClosings_(facts, base?.throughMs), votes, stretches: this.#parts.decisions.stretches_(AUTHORITY_DOMAIN, bindings, segmentsOf), signersKnownThrough: Number.POSITIVE_INFINITY, finalThroughMs,
      untilIf: (from, span, taken) => this.#authorityUntil(view, segmentsOf, from, facts.filter(f => f.t > span.afterMs && f.t <= span.throughMs && !taken.includes(f.id)).map(f => f.id)),
    })
    const endsSettled = () => {
      const bindings = bindingsNow(), ends = endsNow()
      this.#parts.decisions.endsMoved_(AUTHORITY_DOMAIN, AUTHORITY_DOMAIN, ends)
      return this.#parts.decisions.decideEnds_(AUTHORITY_DOMAIN, AUTHORITY_DOMAIN, bindings, ends, floor, segmentsOf, (name, end, said, before) => {
        const those = upTo(bindings, end), there = facts.filter(f => f.t <= end.throughMs)
        const votes = (settled: Settled | null): DomainDecisions => {
          const all = laterOf(before, settled), { over, of } = input(those, said, there, all), trial = this.#parts.decisions.verifiers_.decide(name, of)
          return all === null ? trial : withSettled(trial, all, over)
        }
        return (this.#parts.decisions.closes_(those) ? this.#parts.members.for(AUTHORITY_DOMAIN) : null)?.closings.decide(AUTHORITY_DOMAIN, name, votes, finalThroughMs => heldFor(those, said, there, finalThroughMs), said) ?? votes(null)
      })
    }
    const byVotes = (settled: Settled | null): DomainDecisions => {
      // Each round is a trial: a refused entry leaving the fold changes the signer sets after it, so
      // only the last round's decisions are applied
      let last: { readonly over: readonly HeldFact[]; readonly settled: Settled | null } = { over: [], settled: null }
      for (let round = 0; round < 8; round++) {
        const ends = endsSettled(), all = laterOf(ends.settled, settled)
        if (ends.open) {
          const decided = openAfter(ends.settled, facts)
          if (view.exclude(refusedIn(decided))) { this.#parts.live.dropFolds_(); continue }
          return decided
        }
        const { over, of } = input(bindingsNow(), book, facts, all), trial = this.#parts.decisions.verifiers_.decide(AUTHORITY_DOMAIN, of)
        last = { over, settled: all }
        if (!view.exclude(refusedIn(all === null ? trial : withSettled(trial, all, over)))) break
        this.#parts.live.dropFolds_()
      }
      const committed = this.#parts.decisions.verifiers_.commit(AUTHORITY_DOMAIN, facts)
      return last.settled === null ? committed : withSettled(committed, last.settled, last.over)
    }
    // Only the fixpoint's cut counts towards the ratchet
    const decided = () => (this.#parts.decisions.closes_(bindingsNow()) ? this.#parts.members.for(AUTHORITY_DOMAIN) : null)?.closings.decide(AUTHORITY_DOMAIN, AUTHORITY_DOMAIN, byVotes, finalThroughMs => heldFor(bindingsNow(), book, facts, finalThroughMs)) ?? byVotes(null)
    this.#letStepsIn(view, book)
    let committed = decided()
    // The votes that came with a step may refuse it only now
    if (this.#letStepsIn(view, book)) committed = decided()
    const finalThroughMs = base !== undefined && (committed.finalThroughMs === null || committed.finalThroughMs < base.throughMs)
      ? base.throughMs : committed.finalThroughMs
    return this.#rulesAre({ ...committed, finalThroughMs })
  }

  /** The rules are decided this far. */
  #rulesAre(decided: DomainDecisions): DomainDecisions {
    // Once, after the last round: a trial round's exclusions are not the fold
    this.#parts.changes.settleStartedKeys_()
    const result = this.#parts.decisions.ratchet_(AUTHORITY_DOMAIN, decided)
    this.#parts.decisions.byDomain_.set(AUTHORITY_DOMAIN, result)
    this.rulesDecided_ = this.rulesNow_()
    this.#parts.changes.settleChanges_()
    if ([...this.#parts.rewriting.withdrawalOpen_].some(([id, domain]) => this.#parts.own.withdrawal(domain, id) !== 'open')) this.#parts.rewriting.scheduleRequeue_()
    return result
  }

  /** The rules as far as whoever orders them has placed their changes (`OrderedRules`). */
  #decideOrderedRules(view: LogAuthorityView, rules: OrderedRules): DomainDecisions | null {
    const { refolds } = view, record = rules.decide(this.#parts.lanes.inLane_(AUTHORITY_DOMAIN), this.#parts.identity.id)
    // A change counts from another place than was thought
    if (view.refolds !== refolds) this.#parts.live.dropFolds_()
    this.#parts.lanes.judgeWaiting_(AUTHORITY_DOMAIN)
    const decided = this.#rulesAre(record)
    this.#parts.lanes.sequenceMoved_(AUTHORITY_DOMAIN)
    return decided
  }

  /** Which steps that were refused as late were looked at, and by which votes and entries. */
  #stepsLookedAt = ''
  /**
   * Whoever votes after a step that names where the authority goes on decides about that step too. Those before it may have closed its time without it, and
   * a stolen key certainly would. So one that they refused counts, with all it rests on, until its own voters say otherwise. Whether it is in now.
   */
  #letStepsIn(view: LogAuthorityView, book: VoteBook): boolean {
    const { excluded } = view
    if (excluded.size === 0) return false
    const entries = view.entries(), steps = [...excluded].filter(id => entries.get(id)?.says.some(a => a.relation === 'signers_ask' || a.relation === 'signers_say') === true)
    const key = steps.length === 0 ? '' : `${steps.sort().join()}/${book.version}/${view.size}`
    if (key === this.#stepsLookedAt) return false
    this.#stepsLookedAt = key
    if (steps.length === 0) return false
    const names = () => endsIn(this.#parts.decisions.finalityBindings_(AUTHORITY_DOMAIN)).map(end => nameOfEnd('', end)).join(), before = names()
    view.exclude(new Set())
    if (names() === before) { view.exclude(excluded); return false }
    this.#parts.live.dropFolds_()
    return true
  }

  /** Through which time those have the say who vote on the authority from `from` on, with these facts out as well. */
  #authorityUntil(view: LogAuthorityView, segmentsOf: (policy: ResolvedSettlement) => readonly SignerSegment[], from: number, out: readonly string[]): number {
    const before = view.excluded
    view.exclude(new Set([...before, ...out]))
    try { return this.#parts.decisions.stretches_(AUTHORITY_DOMAIN, this.#parts.decisions.finalityBindings_(AUTHORITY_DOMAIN), segmentsOf).find(s => s.from === from)?.untilMs ?? from - 1 } finally { view.exclude(before) }
  }
}
