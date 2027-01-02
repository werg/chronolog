import { type PrincipalId, ROOT_TOPIC } from '@chronolog/canonical'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { type FactDecision, staticSignerSegments } from './log-anchors.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionDecisions } from './log-session-decisions.js'
import type { SessionDomains } from './log-session-domains.js'
import { endsIn } from './log-session-ends.js'
import type { SessionFoldWork } from './log-session-fold-work.js'
import { NOTHING_FOLDED, type SessionFolding } from './log-session-folding.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { DomainFinality, DomainReadEvidence, FactStatus, FoldedCut } from './log-session-types.js'

/** What `SessionStatus` uses of the session. */
export interface SessionStatusParts extends Pick<SessionBase, 'entries' | 'members' | 'votes'> {
  readonly host: Pick<SessionHost, 'at_'>
  readonly authority: Pick<SessionAuthority, 'lacksHistory_' | 'view_'>
  readonly bases: Pick<SessionBases, 'checkpointBases_'>
  readonly lanes: Pick<SessionBatchLanes, 'certifiesBlind_' | 'lacksAppState_' | 'laneRecord_' | 'start_'>
  readonly decisions: Pick<SessionDecisions, 'byTopic_' | 'finalityBindings_' | 'held_' | 'sequencePolicy_' | 'settlement_' | 'workedOut_'>
  readonly own: Pick<SessionOwnWrites, 'hasOwnUndecided' | 'withdrawal'>
  readonly work: Pick<SessionFoldWork, 'interrupted_'>
  readonly folding: Pick<SessionFolding, 'settledFactIds_' | 'shownFolds_'>
  readonly live: Pick<SessionLiveFolds, 'foldMoves_'>
  readonly earlier: Pick<SessionOwnBases, 'publishedBase_'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'engines_'>
}

/** Where a fact and a domain stand: final, refused, or still open, and the evidence of it. */
export class SessionStatus {
  readonly #parts: SessionStatusParts

  constructor(parts: SessionStatusParts) {
    this.#parts = parts
  }

  /** An entry's standing here: final, accepted (inclusion certain), provisional, refused (`refusalOf` says why) or unknown. */
  factStatus(name: string, factId: string, votesOnly = false): FactStatus {
    const domain = this.#parts.domains.domainOf(name)
    if (this.#parts.folding.settledFactIds_.get(domain)?.has(factId) === true) return 'final'
    if (this.#parts.own.withdrawal(domain, factId) === 'final') return 'refused'
    const known = this.#parts.decisions.held_(domain)?.has(factId) === true
    const decided = this.#parts.decisions.workedOut_(domain), decision = decided?.decisions.get(factId)
    if (decision === 'refused') return 'refused'
    if (!known) return 'unknown'
    if (domain === AUTHORITY_DOMAIN) {
      const entry = this.#parts.authority.view_!.entries().get(factId)!
      const through = decided?.finalThroughMs ?? null
      if (decision === 'accepted' && through !== null && entry.head.at! <= through) return 'final'
    }
    // Voted for, but the fold here stopped before it: its outcome isn't known, and nothing shows it
    const base: FactStatus = decision === 'accepted' && !(this.#parts.work.interrupted_.has(domain) && this.#parts.domains.engines_.get(domain)?.ahead.getOutcome(factId, 0) === undefined) ? 'accepted' : 'provisional'
    const tag = votesOnly ? undefined : this.#parts.members.on?.tags.confirmed(domain, factId)
    return tag === 'final' || tag === 'refused' ? tag : tag === 'accepted' && base === 'provisional' ? 'accepted' : base
  }

  /**
   * Whether the effect an entry has here stays, so that an app may say it is done. What is final lasts. In a domain that settles each topic by itself an
   * entry often lasts long before that, about one exchange after it was written (`SessionPlaces.lasting`). Elsewhere `accepted` says only that it counts.
   */
  lasts(name: string, factId: string): boolean {
    const domain = this.#parts.domains.domainOf(name)
    const status = this.factStatus(domain, factId)
    if (status !== 'accepted') return status === 'final'
    return this.#parts.decisions.byTopic_(domain) && this.#parts.members.on?.places.lasting(domain, factId, this.#parts.live.foldMoves_.get(domain)?.count ?? 0, id => {
      const engine = this.#parts.domains.engines_.get(domain)?.ahead, entry = this.#parts.entries.known.get(domain)?.get(id)
      return engine !== undefined && entry !== undefined && entry.commands.every((_, i) => engine.getOutcome(id, i)?.status === 'accepted')
    }) === true
  }

  /** How many entries this device holds in `domain` that are neither final nor refused. */
  unfinalFacts(name = ROOT_TOPIC): number {
    const domain = this.#parts.domains.domainOf(name)
    let n = 0
    const ids = this.#parts.decisions.held_(domain)?.keys() ?? []
    for (const id of ids) {
      const status = this.factStatus(domain, id)
      if (status !== 'final' && status !== 'refused') n++
    }
    return n
  }

  /**
   * Whether nothing this device holds of `domain` is open: every entry is final or refused, everything shows it,
   * and no write of this device waits to go out or to be written anew.
   */
  settled(name = ROOT_TOPIC): boolean {
    const domain = this.#parts.domains.domainOf(name)
    return this.unfinalFacts(domain) === 0 && !this.#parts.own.hasOwnUndecided(domain)
  }

  /** Whether this device holds any entry of `domain` (the authority domain included). */
  holdsFacts(name = ROOT_TOPIC): boolean {
    const domain = this.#parts.domains.domainOf(name)
    return ((domain === AUTHORITY_DOMAIN ? this.#parts.authority.view_ : this.#parts.entries.known.get(domain))?.size ?? 0) > 0
  }

  /**
   * What a read of `domain` rests on now (`LogReadView.evidenceForDomain`): the live fold's final
   * and provisional entries, the decisions and the checkpoint base. Reports what `factStatus` and
   * `finality` report: `final` is `finality(domain).finalCount`, `refused` its `refused`.
   */
  readEvidence(name = ROOT_TOPIC): DomainReadEvidence {
    const domain = this.#parts.domains.domainOf(name)
    return this.evidenceOf_(domain, this.#parts.folding.shownFolds_.get(domain) ?? NOTHING_FOLDED, this.#refusedCount(domain))
  }

  /** `readEvidence` of each domain a snapshot shows (`captureSnapshot`), in domain order. */
  readEvidenceAll(): readonly DomainReadEvidence[] {
    return [...this.#parts.domains.engines_.keys()].sort().map(d => this.readEvidence(d))
  }

  // A state this device folded itself is no other's word: only a published one is trusted
  evidenceOf_(domain: string, folded: Pick<FoldedCut, 'settledCount' | 'provisional' | 'decided'>, refused: number): DomainReadEvidence {
    const base = this.#parts.earlier.publishedBase_(domain)
    const provisional = folded.provisional.length
    return {
      domain,
      ordering: {
        state: provisional > 0 ? 'provisional' : 'final',
        finalThroughMs: folded.decided?.finalThroughMs ?? null,
        final: (this.#parts.bases.checkpointBases_.get(domain)?.log.count ?? 0) + folded.settledCount,
        provisional,
        refused,
        ...(cut => cut === undefined || cut.height === 0 ? {} : { sequence: { height: cut.height, head: cut.head } })(this.#parts.lanes.laneRecord_(domain)?.chain),
      },
      computation: base === undefined ? { kind: 'local-replay' }
        : { kind: 'checkpoint-trusted', throughMs: base.throughMs, stateRoot: base.stateRoot, entryCount: base.log.count },
      availability: this.#parts.host.at_.prunedBehind.has(domain) ? { kind: 'pruned' }
        : base === undefined ? { kind: 'history-complete' } : { kind: 'checkpoint', throughMs: base.throughMs },
    }
  }

  /** Refused entries per decision record: a record is never changed in place, so each is counted once. */
  readonly #refusedCounts = new WeakMap<ReadonlyMap<string, FactDecision>, number>()

  #refusedCount(domain: string): number {
    const decisions = this.#parts.decisions.workedOut_(domain)?.decisions
    if (decisions === undefined) return 0
    let n = this.#refusedCounts.get(decisions)
    if (n === undefined) {
      n = 0
      for (const d of decisions.values()) if (d === 'refused') n++
      this.#refusedCounts.set(decisions, n)
    }
    return n
  }

  /**
   * Each domain's read evidence as last announced: a fold that moves it announces a change even when
   * the state did not change. Provisional entries come and go with the state, which announces itself.
   */
  readonly #evidenceAnnounced = new Map<string, string>()

  evidenceMoved_(domain: string): boolean {
    const { ordering: { finalThroughMs, final, refused, sequence }, computation, availability } = this.readEvidence(domain)
    const key = JSON.stringify([finalThroughMs, final, refused, computation, availability, sequence?.head ?? this.#parts.lanes.start_(domain)?.atMs, sequence !== undefined && this.#parts.lanes.laneRecord_(domain)?.waiting?.kind === 'back'])
    if (this.#evidenceAnnounced.get(domain) === key) return false
    this.#evidenceAnnounced.set(domain, key)
    return true
  }

  /** A domain's finality as this replica sees it. */
  finality(name = ROOT_TOPIC): DomainFinality {
    const domain = this.#parts.domains.domainOf(name)
    const policy = this.#parts.decisions.settlement_(domain)
    const decided = this.#parts.decisions.workedOut_(domain)
    const view = this.#parts.authority.view_
    const at = (decided?.finalThroughMs ?? Number.NEGATIVE_INFINITY) + 1
    // Undecided yet, or decided behind where the authority starts here: who signs now
    const segments = policy === null ? [] : view?.signerSegments(policy, Number.POSITIVE_INFINITY, endsIn(this.#parts.decisions.finalityBindings_(domain))) ?? staticSignerSegments(policy)
    let signers: readonly PrincipalId[] = []
    for (const s of segments) if (s.from <= at) signers = s.signers
    const start = this.#parts.lanes.start_(domain)
    return {
      domain,
      policy,
      finalThroughMs: decided?.finalThroughMs ?? start?.throughMs ?? null,
      finalCount: domain === AUTHORITY_DOMAIN
        ? (this.#parts.bases.checkpointBases_.get(AUTHORITY_DOMAIN)?.authority?.entryCount ?? 0) + [...(decided?.decisions ?? [])].filter(([, d]) => d === 'accepted').length
        : (this.#parts.bases.checkpointBases_.get(domain)?.log.count ?? 0) + (this.#parts.folding.settledFactIds_.get(domain)?.size ?? 0),
      signers,
      waitingOn: decided?.waitingOn ?? signers,
      ...(domain !== AUTHORITY_DOMAIN && this.#parts.authority.lacksHistory_(domain) !== null ? { lacking: 'authority-history' as const } : {}),
      refused: this.#refusedCount(domain),
      forks: this.#parts.votes.held_(domain)?.forks ?? [],
      ...(lane => lane === undefined ? {} : { sequence: {
        height: lane.chain.height, head: lane.chain.head, policy: lane.policy ?? this.#parts.decisions.sequencePolicy_(domain),
        atMs: lane.chain.height === 0 ? start?.atMs ?? null : lane.chain.atMs, authorityMs: lane.chain.height === 0 ? start?.atMs ?? null : lane.chain.authorityMs,
        waiting: this.#parts.lanes.certifiesBlind_(domain) ? { kind: 'key' } : this.#parts.lanes.lacksAppState_(domain, lane) ?? lane.waiting, conflicts: lane.conflicts,
      } })(this.#parts.lanes.laneRecord_(domain)),
    }
  }
}

/** What `LogSession` hands on to `SessionStatus`. */
export type SessionStatusCalls = Pick<SessionStatus, 'factStatus' | 'lasts' | 'unfinalFacts' | 'settled' | 'holdsFacts' | 'readEvidence' | 'readEvidenceAll' | 'finality'>
