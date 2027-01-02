import type { EndsNamed } from '@chronolog/authority'
import { NO_STEP, perfCount, ROOT_TOPIC, templateOf, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { LEAST_NOTICE_MS, type LogEntry, type VerifierJetRegistry } from '@chronolog/kernel'
import { isBatch } from './batch-config.js'
import { takesOver } from './binding-sync.js'
import { type BindRegister, factsNamedIn, type FinalitySegment } from './authority-registers.js'
import { settlesTopics } from './domain-records.js'
import { ANCHOR_QUORUM_PROGRAM } from './finality-anchor-quorum.js'
import type { DomainDecisionRecord } from './finality-runtime.js'
import type { LaneSegment } from './lane-records.js'
import { type DomainDecisions, type HeldFact, reckonsWithLiars, type ResolvedSettlement, settlementOf, type SignerSegment, staticSignerSegments, type Stretch, stretchesOf, voteWeight } from './log-anchors.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { HeldNow } from './log-session-closings.js'
import { commandsOf, commandTopics } from './log-session-derivations.js'
import type { SessionDomains } from './log-session-domains.js'
import { type EndSaid, endsIn, lasting, laterOf, nameOfEnd, NO_VERIFIER, openAfter, upTo } from './log-session-ends.js'
import { SessionFinality } from './log-session-finality.js'
import type { SessionFoldSaving } from './log-session-fold-saving.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionGivenUp } from './log-session-given-up.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import { type Settled, withSettled } from './log-session-members.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { UsedEntry } from './log-session-places.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionRefolding } from './log-session-refolding.js'
import type { SessionRulesDecided } from './log-session-rules-decided.js'
import type { SessionSyncing } from './log-session-syncing.js'
import type { VerifierBinding } from './log-session-types.js'
import type { SessionVoting } from './log-session-voting.js'
import { holdsFromMs, votersFixedMs, VOTING_PERIODS } from './periods.js'
import { BATCH_INTERPRETER_REF } from './program-registry.js'
import { isSequencePolicy, type SequencePolicy } from './settled-sequence.js'
import { VoteBook } from './vote-book.js'
import { voteWeights } from './vote-decision.js'
import type { VotePace } from './vote-due.js'

/** Where several write a topic, a voter waits so long past an entry's date before it names it: an earlier one may still be on its way. */
const SHARED_TOPIC_WAIT_MS = 300

/** What `SessionDecisions` uses of the session. */
export interface SessionDecisionsParts extends Pick<SessionBase, 'entries' | 'finalityJets' | 'genesis' | 'logId' | 'members' | 'modulePrograms' | 'now' | 'store' | 'votes'> {
  readonly host: Pick<SessionHost, 'host'>
  readonly programs: Pick<SessionPrograms, 'bindingsAt_' | 'loadProgramBody_' | 'programFor_' | 'registryOf_'>
  readonly authority: Pick<SessionAuthority, 'lacksHistory_' | 'view_'>
  readonly bases: Pick<SessionBases, 'checkpointBases_'>
  readonly judging: Pick<SessionJudging, 'voidEntries_'>
  readonly lanes: Pick<SessionBatchLanes, 'decideLanes_' | 'laneRecord_' | 'laneRuntime_' | 'laneSegments_' | 'onceOrdered_' | 'rulesOrdered_'>
  readonly givenUp: Pick<SessionGivenUp, 'noteGivenUp_' | 'tellGivenUp_'>
  readonly rules: Pick<SessionRulesDecided, 'decideAuthority_' | 'rulesDecided_' | 'rulesNow_'>
  readonly voting: Pick<SessionVoting, 'heldTimes_' | 'votesOn'>
  readonly own: Pick<SessionOwnWrites, 'copiesOf_' | 'origins_'>
  readonly folding: Pick<SessionFolding, 'settledFactIds_' | 'settledHistory_' | 'shownFolds_' | 'withDomainLock_'>
  readonly live: Pick<SessionLiveFolds, 'dropFolds_'>
  readonly saving: Pick<SessionFoldSaving, 'foldSnapshots_'>
  readonly earlier: Pick<SessionOwnBases, 'foldAnew_' | 'startedOwn_'>
  readonly refolding: Pick<SessionRefolding, 'refold_'>
  readonly sync: Pick<SessionSyncing, 'hiddenDates_' | 'pullDomain_'>
  readonly domains: Pick<SessionDomains, 'allDomains_' | 'domainOf' | 'engines_' | 'specOf_'>
  readonly life: Pick<SessionLife, 'closing_' | 'whileOpen_'>
}

/** What is final in each domain: the votes' decisions, and where a step has a domain go on. */
export class SessionDecisions {
  readonly #parts: SessionDecisionsParts

  constructor(parts: SessionDecisionsParts) {
    this.#parts = parts
  }

  /** The entries this device holds of `domain`, by id: the rules' stand in their fold. */
  held_(domain: string): ReadonlyMap<string, LogEntry> | undefined { return domain === AUTHORITY_DOMAIN ? this.#parts.authority.view_?.entries() : this.#parts.entries.known.get(domain) }

  /** Per domain, what its votes decide by now (`decideVotes`): decided entries never change. Folding, voting and writing go by it; readers go by `workedOut`. */
  readonly byDomain_ = new Map<string, DomainDecisions>()

  /** What this device has worked out of `domain`: decided, and in everything it shows. The authority's registers are read with each decision. */
  workedOut_(domain: string): DomainDecisions | null {
    return (domain === AUTHORITY_DOMAIN ? this.byDomain_.get(domain) : this.#parts.folding.shownFolds_.get(domain)?.decided) ?? null
  }

  /** `domain` starts from a state through `throughMs` (none: from the genesis): of the votes held, and of all that come, those dated later count. */
  startVotes_(domain: string, throughMs: number | undefined): void {
    this.#parts.votes.startAt_(domain, throughMs)
    this.#parts.votes.take_(domain, this.#parts.voting.votesOn(domain))
    this.forgetDecided_(domain)
  }

  /** The finality verifier runtime: per domain and binding segment, the verifier state and decision record. */
  #verifierRuntime: SessionFinality | null = null

  /**
   * The finality runtime's own standard verifier jets: their hits, audits and divergences (null
   * before its first decision, or with `finalityJets: null`). They answer from a registry of their
   * own, never the shared one.
   */
  finalityJetDiagnostics(): ReturnType<VerifierJetRegistry['diagnostics']> | null {
    return this.#verifierRuntime?.runtime.standardJets?.diagnostics() ?? null
  }

  get verifiers_(): SessionFinality {
    return this.#verifierRuntime ??= new SessionFinality({
      ...(this.#parts.finalityJets !== undefined ? { jets: this.#parts.finalityJets } : {}),
      // A program the sandbox needed has loaded: decide its domain again (nothing waited for it)
      onProgramReady: domain => { if (this.#parts.life.closing_ === null) void this.#parts.refolding.refold_([domain]).catch(() => undefined) },
      loadBody: ref => this.#parts.programs.loadProgramBody_(ref),
    })
  }

  /** The binding segments of `domain` (`followSettings`; the genesis seeds the first). */
  finalityBindings_(domain: string): readonly FinalitySegment[] {
    const segments = this.#parts.authority.view_?.latest().registers.domainFinality?.get(domain)
    if (segments !== undefined && segments.length > 0) return segments
    const binding = this.#parts.domains.specOf_(domain)?.finality
    return binding === undefined ? [] : [{ from: Number.NEGATIVE_INFINITY, verifier: binding, by: { step: NO_STEP } }]
  }

  /** The decision record of `domain`: per binding segment its cut, decided ids and binding, and the verifier state roots. */
  finalityRecord(name = ROOT_TOPIC): DomainDecisionRecord & { readonly stateRoots: readonly (string | null)[] } {
    const domain = this.#parts.domains.domainOf(name)
    const record = this.verifiers_.record(domain)
    return { ...record, stateRoots: record.segments.map((_, i) => this.verifiers_.runtime.verifierState(domain, i)?.root ?? null) }
  }

  /**
   * The finality policy in force for `domain`: its latest binding in the rules (the
   * genesis seeds it). Step 3 judges evidence by each segment's own binding instead.
   */
  settlement_(domain: string): ResolvedSettlement | null {
    const binding = this.#finalityNow(domain)
    return binding === undefined ? null : settlementOf(binding)
  }

  #finalityNow(domain: string): VerifierBinding | undefined {
    return this.#parts.authority.view_?.finalityAt(domain, Number.MAX_SAFE_INTEGER) ?? this.#parts.domains.specOf_(domain)?.finality
  }

  /** The sequence policy in force for `domain` by its latest binding; null in authored order. */
  sequencePolicy_(domain: string): SequencePolicy | null {
    const policy = this.finalityBindings_(domain).at(-1)?.verifier.policy
    return isSequencePolicy(policy) ? policy : null
  }

  // --- Finality (docs/FINALITY.md) ---

  /**
   * Decide the authority domain's entries (to a fixpoint: a refused authority entry leaves the fold,
   * which can change later signer sets), then `domain`'s. Decided entries keep their decision.
   */
  decide_(domain: string): DomainDecisions | null {
    if (domain === AUTHORITY_DOMAIN) return this.#parts.rules.decideAuthority_()
    // Each of many domains asks: nothing came since the rules were decided last
    if (this.#parts.rules.rulesDecided_ !== this.#parts.rules.rulesNow_()) this.#parts.rules.decideAuthority_()
    if (this.finalityBindings_(domain).length === 0) return null
    if (this.#parts.authority.lacksHistory_(domain) !== null) {
      // Nothing past the base is final or refused by an authority of a later time; what was decided before stays
      const undecided: DomainDecisions = this.byDomain_.get(domain) ?? { decisions: new Map(), finalThroughMs: this.#parts.bases.checkpointBases_.get(domain)?.throughMs ?? null, waitingOn: [] }
      this.byDomain_.set(domain, undecided)
      return undecided
    }
    const segments = this.#parts.lanes.laneSegments_(domain)
    if (segments !== null) return this.#parts.lanes.laneRuntime_ === null ? this.#parts.lanes.onceOrdered_(domain) : this.#parts.lanes.decideLanes_(domain, segments)
    const raw = this.byTopic_(domain) ? this.#decideByTopic(domain) : this.decideRaw_(domain)
    if (raw === null) return null
    const out = this.ratchet_(domain, raw)
    this.byDomain_.set(domain, out)
    this.tellWereFinal_(domain, out)
    return out
  }

  /** The authority domain's final cut: final through the genesis from the start (no authority entry is dated before it). */
  authorityFinal_(): number {
    return Math.max(this.byDomain_.get(AUTHORITY_DOMAIN)?.finalThroughMs ?? Number.NEGATIVE_INFINITY, this.#parts.genesis.createdAtMs - 1)
  }

  /** The vote book's version each later authored-order segment of a lane domain was last seeded from. */
  readonly #segmentSeeds = new Map<string, number>()

  /**
   * `domain`'s decisions over the entries it holds. `segment`: only that authored-order segment of a domain with others,
   * over the entries dated in it.
   */
  decideRaw_(domain: string, segment?: LaneSegment): DomainDecisions | null {
    // Past a segment's end no vote decides: the binding there is none
    const authorityFinal = this.authorityFinal_(), given: readonly FinalitySegment[] = segment?.bindings ?? this.finalityBindings_(domain)
    // Where a step goes on counts once the step is final
    const begun = given.filter(b => b.goesOn === undefined || b.goesOn.atMs <= authorityFinal), ends = endsIn(begun), those = lasting(begun)
    const bindings = segment === undefined || !Number.isFinite(segment.until) ? those : [...those, { from: segment.until + 1, verifier: NO_VERIFIER, by: { step: NO_STEP } }]
    if (bindings.length === 0) return null
    const view = this.#parts.authority.view_
    // The authority is final through the genesis from the start: an authority entry dated before it
    // is refused (`before_genesis`), so no rotation can govern an entry there, and the verifier may
    // refuse an entry dated before the genesis at once, before any authority entry is final
    const facts: HeldFact[] = [], gone: HeldFact[] = []
    const base = this.#parts.bases.checkpointBases_.get(domain)
    // Only where the withdrawal is final: one that may still be refused moves no cut
    const taken = view === null || view.latest().registers.withdrawn.size === 0 ? null : view.atTime(authorityFinal).registers
    const elsewhere = new Set(taken === null ? [] : [...factsNamedIn(taken.withdrawn, domain), ...factsNamedIn(taken.withdrawnCopies, domain)])
    for (const [id, entry] of this.#parts.entries.known.get(domain) ?? []) {
      const t = entry.head.at!
      if (base && t <= base.throughMs) continue
      if (elsewhere.has(id)) {
        const copies = this.#parts.own.copiesOf_(domain, [id])
        for (const copy of copies) elsewhere.add(copy)
        gone.push({ id, copies, t })
        continue
      }
      if (segment !== undefined && (t < segment.from || t > segment.until)) continue
      facts.push({ id, copies: this.#parts.own.copiesOf_(domain, [id]), t, whole: this.#parts.own.origins_.has(id) })
    }
    // Listed without their dates, so the list alone doesn't show that these lie behind the base
    if (base) for (const [copy, t] of this.#parts.sync.hiddenDates_.get(domain) ?? []) if (t <= base.throughMs) elsewhere.add(copy)
    // What is in such a copy is no entry, for every reader alike: whoever listed it could not know
    for (const copy of this.#parts.judging.voidEntries_.get(domain) ?? []) elsewhere.add(copy)
    const book = this.#parts.votes.book_(domain)
    // A segment after another lane's has a verifier instance of its own, seeded from the one book
    const instance = segment === undefined || !Number.isFinite(segment.from) ? domain : `${domain}\0${segment.from}`
    const floors = [...(base ? [base.throughMs] : []), ...(segment !== undefined && Number.isFinite(segment.from) ? [segment.from - 1] : [])]
    const segmentsOf = (policy: ResolvedSettlement, there = ends) => view?.signerSegments(domain, policy, floors.length > 0 ? Math.max(...floors) + 1 : Number.NEGATIVE_INFINITY, there) ?? staticSignerSegments(policy)
    const held = [...facts, ...gone]
    // A withdrawn entry has no effect, and a replica that lacks it never gets it; one that nobody can read is none. So their listings hold
    // nothing, at whatever time they name (one it may be sealed under names none): on every replica,
    // whether it holds the entry or not, it counts as decided under each binding
    if (elsewhere.size > 0) {
      const after = Math.max(...floors, this.#parts.genesis.createdAtMs - 1) + 1
      bindings.forEach((b, i) => {
        const t = Math.max(b.from, after)
        if (i + 1 < bindings.length && t >= bindings[i + 1]!.from) return
        for (const id of elsewhere) facts.push({ id, copies: [id], t })
      })
    }
    if (instance !== domain && this.#segmentSeeds.get(instance) !== book.version) {
      this.forgetDecided_(instance)
      this.#segmentSeeds.set(instance, book.version)
    }
    this.endsMoved_(domain, instance, ends)
    const outside = elsewhere.size > 0 ? elsewhere : null, floor = Math.max(...floors)
    const byVotes = (name: string, bindings: readonly FinalitySegment[], book: VoteBook, facts: readonly HeldFact[]) => (settled: Settled | null): DomainDecisions => {
      const over = settled === null ? [] : facts.filter(f => f.t <= settled.throughMs && outside?.has(f.id) !== true), from = Math.max(floor, settled?.throughMs ?? Number.NEGATIVE_INFINITY)
      const result = this.verifiers_.decide(name, {
        resolve: this.#parts.programs.registryOf_(domain),
        bindings, isAuthority: false, authorityFinal, held: facts, seed: () => book.evidence(),
        segmentsOf,
        ...(Number.isFinite(from) ? { floor: from } : {}),
        genesisMs: this.#parts.genesis.createdAtMs,
        ...(outside !== null || over.length > 0 ? { excluded: new Set([...outside ?? [], ...over.map(f => f.id)]) } : {}),
      })
      return settled === null ? result : withSettled(result, settled, over)
    }
    const decide = (name: string, bindings: readonly FinalitySegment[], book: VoteBook, facts: readonly HeldFact[], before: Settled | null, said?: VoteBook): DomainDecisions => {
      const votes = byVotes(name, bindings, book, facts), since = (settled: Settled | null) => votes(laterOf(before, settled))
      return (this.closes_(bindings) ? this.#parts.members.for(domain) : null)?.closings.decide(domain, name, since, finalThroughMs => ({
        ...this.heldForClosings_(held, base?.throughMs), votes: book, stretches: this.stretches_(domain, bindings, segmentsOf), signersKnownThrough: authorityFinal, finalThroughMs, withdrawn: copy => elsewhere.has(copy),
      }), said) ?? since(null)
    }
    const over = this.decideEnds_(domain, instance, bindings, ends, floor, segmentsOf, (name, end, said, before) => decide(name, upTo(bindings, end), said, facts.filter(f => f.t <= end.throughMs), before, said))
    const result = over.open ? openAfter(over.settled, facts) : decide(instance, bindings, book, facts, over.settled)
    const finalThroughMs = base !== undefined && (result.finalThroughMs === null || result.finalThroughMs < base.throughMs) ? base.throughMs : result.finalThroughMs
    return { ...result, finalThroughMs }
  }

  /** By a domain, or a stretch of it, where steps went on when it was last decided, and the names under which the time up to each is decided. */
  readonly #endsKnown = new Map<string, { readonly ends: readonly EndSaid[]; readonly names: readonly string[] }>()
  /** By a book and the votes that a step names: what they say. It is the same whatever comes later. */
  readonly #endsSaid = new WeakMap<VoteBook, Map<string, VoteBook>>()
  /** By the name of an end, what the time up to it is decided by: its votes, and those of whoever left before. */
  readonly #endsBooks = new Map<string, ReturnType<VoteBook['only']> & { readonly said: VoteBook }>()

  /**
   * What the votes that steps named decide, each up to where the domain goes on after it. `open`: some of them are missing, or they don't reach that time.
   * Then nothing after it is final.
   */
  decideEnds_(domain: string, instance: string, bindings: readonly FinalitySegment[], ends: readonly EndSaid[], floor: number, segmentsOf: (policy: ResolvedSettlement, ends: readonly EndSaid[]) => readonly SignerSegment[], decide: (name: string, end: EndSaid, said: VoteBook, before: Settled | null) => DomainDecisions): { readonly settled: Settled | null; readonly open: boolean } {
    let settled: Settled | null = null
    for (const [i, end] of ends.entries()) {
      const { throughMs } = end
      if (throughMs <= Math.max(floor, settled?.throughMs ?? Number.NEGATIVE_INFINITY)) continue
      // Nothing was closed since the log began
      if (throughMs < this.#parts.genesis.createdAtMs) { settled = { throughMs, of: () => 'refused' }; continue }
      const said = this.saidBy_(domain, end.votes), policy = settlementOf(bindings.findLast(b => b.from <= throughMs + 1)?.verifier ?? NO_VERIFIER)
      if (!(said instanceof VoteBook) || policy === null) return { settled, open: true }
      // Those who would have the say next say no more than these votes
      const voters = segmentsOf(policy, ends.slice(0, i)).findLast(s => s.from <= throughMs + 1)?.signers ?? [], name = nameOfEnd(instance, end), had = this.#endsBooks.get(name)
      const by = this.#parts.votes.book_(domain).only(said, new Set(voters))
      if (had?.said !== said || had.mark !== by.mark) {
        this.forgetDecided_(name)
        this.#endsBooks.set(name, { ...by, said })
      }
      const { decisions, finalThroughMs } = decide(name, end, this.#endsBooks.get(name)!.book, settled)
      if (finalThroughMs === null || finalThroughMs < throughMs) return { settled, open: true }
      settled = { throughMs, of: fact => (decisions.get(fact.id) === 'accepted' ? 'accepted' : 'refused') }
    }
    return { settled, open: false }
  }

  /** What these votes on `domain` say with those before them, or which of them are missing. */
  saidBy_(domain: string, votes: readonly string[]): ReturnType<VoteBook['asOf']> {
    const book = this.#parts.votes.book_(domain), known = this.#endsSaid.get(book) ?? new Map<string, VoteBook>(), key = votes.join()
    const said = known.get(key) ?? book.asOf(votes)
    if (said instanceof VoteBook) this.#endsSaid.set(book, known.set(key, said))
    return said
  }

  /**
   * A step named another place where `domain` goes on, or one was gone back over: what was decided after the first that differs is decided anew. What was final
   * here only by votes that count no more goes back, and whoever looks at it is told (`givenUp`).
   */
  endsMoved_(domain: string, instance: string, ends: readonly EndSaid[]): void {
    const known = this.#endsKnown.get(instance), names = ends.map(end => nameOfEnd(instance, end)), first = names.findIndex((name, i) => name !== known?.names[i])
    if (first < 0 && names.length === (known?.names.length ?? 0)) return
    this.#endsKnown.set(instance, { ends, names })
    const at = first < 0 ? names.length : first, afterMs = Math.min(...[ends[at], known?.ends[at]].map(end => end?.throughMs ?? Number.POSITIVE_INFINITY))
    this.forgetDecided_(instance)
    for (const name of known?.names ?? []) if (!names.includes(name)) { this.forgetDecided_(name); this.#endsBooks.delete(name) }
    if ((this.cutReached_.get(domain) ?? Number.NEGATIVE_INFINITY) <= afterMs) return
    this.goesBack_(domain, afterMs, (ends[at] ?? known!.ends[at])!.atMs)
  }

  /** What was final of `domain` past `afterMs` is so no more, by a step of `atMs`. */
  goesBack_(domain: string, afterMs: number, atMs: number): void {
    perfCount('session.ends.wentBack')
    this.cutReached_.delete(domain)
    this.byDomain_.delete(domain)
    const were = (this.#parts.folding.settledHistory_.get(domain) ?? []).flatMap(({ factId, entry }) => (entry.head.at! > afterMs && this.#parts.folding.settledFactIds_.get(domain)?.has(factId) === true ? [factId] : []))
    for (const id of were) this.#parts.folding.settledFactIds_.get(domain)!.delete(id)
    this.#wereFinal.set(domain, [...this.#wereFinal.get(domain) ?? [], ...were])
    // The folds show it as final: what stays is folded again
    this.#parts.live.dropFolds_(domain)
    this.#parts.saving.foldSnapshots_.delete(domain)
    this.#parts.store?.dropFoldSnapshot(domain)
    const own = this.#parts.earlier.startedOwn_.get(domain), base = this.#parts.bases.checkpointBases_.get(domain)
    // A state of its own fold that rests on it goes too. The entries before it are in this device's store
    if (own !== undefined && base !== undefined && base.throughMs > afterMs && base.positionMs < atMs) void this.#parts.life.whileOpen_(() => this.#parts.folding.withDomainLock_(domain, () => this.#parts.earlier.foldAnew_(domain))).catch(() => undefined)
  }

  /** By domain, what was final until a step named votes that don't decide it, in its order: looked at once the domain is decided again (`tellWereFinal`). */
  readonly #wereFinal = new Map<string, readonly string[]>()

  /** What was final and isn't accepted any more is noted for this device's person, and its own writes among it are written again. */
  tellWereFinal_(domain: string, { decisions }: DomainDecisions): void {
    const were = this.#wereFinal.get(domain)
    if (were === undefined) return
    this.#wereFinal.delete(domain)
    const order = were.filter(id => decisions.get(id) !== 'accepted')
    if (order.length === 0) return
    // Votes say nothing of when: it was final no earlier than its date
    const known = this.#parts.entries.known.get(domain), entries = this.#parts.givenUp.noteGivenUp_(domain, order.map(id => ({ height: 0, order: [id], since: { contactMs: 0, atMs: known?.get(id)?.head.at ?? this.#parts.now() } })))
    this.#parts.store?.putGivenUp(domain, [], entries)
    queueMicrotask(() => { this.#parts.givenUp.tellGivenUp_(entries) })
  }

  /**
   * Where each domain goes on once `gone` vote no more, for the step that lets them go (`SignerChange`): those whose voters are too few without them to close the time
   * up to the step. It is the time that is final here now, with the last vote that this device has of everybody who voted there. Asks the service first.
   * `silent`: only if the log has waited for one of them longer than for a voter who is there. The step comes days later, and what voters who are there
   * close until then would be decided once more. `rules`: the step replaces whoever orders these, so it names their last batch here.
   */
  async endsWithout(gone: ReadonlySet<string>, { silent = false, rules = false }: { readonly silent?: boolean; readonly rules?: boolean } = {}): Promise<EndsNamed> {
    const out: Record<string, [number, string[]]> = {}, domains = this.#parts.domains.allDomains_(), replaced = rules && this.#parts.lanes.rulesOrdered_()
    const few = () => domains.filter(domain => this.#endWithout(domain, gone) !== null)
    if (this.#parts.host.host !== null && (replaced || few().length > 0)) for (const domain of [AUTHORITY_DOMAIN, ...few().filter(d => d !== AUTHORITY_DOMAIN)]) await this.#parts.sync.pullDomain_(domain).catch(() => undefined)
    if (replaced && (!silent || this.#parts.authority.view_!.unplaced().some(({ entry }) => entry.head.at! < this.#staleBy(this.sequencePolicy_(AUTHORITY_DOMAIN)!)))) {
      const { chain } = this.#parts.lanes.laneRecord_(AUTHORITY_DOMAIN)!
      out[AUTHORITY_DOMAIN] = [Math.max(chain.atMs, 0), [chain.head]]
    }
    if (silent && !few().some(domain => this.#waitsFor(domain, gone))) return out
    for (const domain of domains) {
      const end = this.#endWithout(domain, gone)
      if (end !== null) out[domain] = end
    }
    return out
  }

  /** What came before then waits for longer than whoever closes or orders takes. */
  #staleBy({ intervalMs, quietMs }: VotePace): number { return this.#parts.now() - intervalMs - quietMs }

  #waitsFor(domain: string, voters: ReadonlySet<string>): boolean {
    const policy = this.settlement_(domain), { waitingOn = [], finalThroughMs = null } = this.decide_(domain) ?? {}
    if (policy === null || !waitingOn.some(by => voters.has(by))) return false
    const from = finalThroughMs ?? Number.NEGATIVE_INFINITY, until = this.#staleBy(policy)
    for (const { t } of this.#parts.voting.heldTimes_(domain)) if (t > from && t < until) return true
    return false
  }

  #endWithout(domain: string, gone: ReadonlySet<string>): [number, string[]] | null {
    const view = this.#parts.authority.view_, bindings = this.finalityBindings_(domain), last = bindings.at(-1), policy = last === undefined ? null : settlementOf(last.verifier), book = this.#parts.votes.held_(domain)
    // An order goes on from its last batch, and voters who settle topics by themselves, or vote while they are there, need nobody to say where
    if (view === null || policy === null || policy.holders.length === 0 || policy.oneLiarIn !== null || this.byTopic_(domain)) return null
    const throughMs = Math.max(this.decide_(domain)?.finalThroughMs ?? Number.NEGATIVE_INFINITY, this.#parts.genesis.createdAtMs - 1, last!.from - 1), next = Math.max(throughMs, view.startsAtMs) + 1
    const segments = view.signerSegments(domain, policy, next, endsIn(bindings)), now = segments.at(-1)!.signers.filter(by => !gone.has(by)), first = segments.findLastIndex(s => s.from <= next)
    if (now.length === 0) return null
    const enough = segments.slice(first).every(seg => {
      const { accept, refuse } = voteWeights(policy, seg)
      return seg.signers.reduce((w, by, i) => w + (now.includes(by) ? voteWeight(seg, i) : 0), 0) >= Math.max(accept, refuse)
    })
    return enough ? null : [throughMs, segments[first]!.signers.flatMap(by => book?.tip(by)?.id ?? []).sort()]
  }

  /** Whether voters settle each topic of `domain` by itself: what its first policy says, for good. */
  byTopic_(domain: string): boolean {
    const first = this.finalityBindings_(domain)[0]
    return first !== undefined && settlesTopics(first.verifier)
  }

  #decideByTopic(domain: string): DomainDecisions {
    const base = this.#parts.bases.checkpointBases_.get(domain), bindings = this.finalityBindings_(domain), known = this.#parts.entries.known.get(domain), view = this.#parts.authority.view_
    const policyAt = (ms: number): ResolvedSettlement | null => { const b = bindings.findLast(({ from }) => from <= ms); return b === undefined ? null : settlementOf(b.verifier) }
    const { closingEveryMs, quietMs, maxFutureSkewMs } = settlementOf(bindings[0]!.verifier)!, facts: HeldFact[] = []
    for (const [id, entry] of known ?? []) if (base === undefined || entry.head.at! > base.throughMs) facts.push({ id, copies: this.#parts.own.copiesOf_(domain, [id]), t: entry.head.at! })
    // Nothing is decided until the code for it is here
    return this.#parts.members.for(domain)?.places.decide(domain, {
      genesisMs: this.#parts.genesis.createdAtMs, startsMs: base === undefined ? this.#parts.genesis.createdAtMs : base.throughMs + 1, times: { everyMs: closingEveryMs!, waitMs: quietMs, aheadMs: maxFutureSkewMs },
      authorityFinalMs: this.authorityFinal_(), facts,
      votersAt: ms => {
        const policy = policyAt(ms)
        // By their roles nobody can tell who voted before the state this device's authority starts from: then it goes on with the next period
        if (policy === null || policy.closingEveryMs === null || (policy.holders.length > 0 && view !== null && ms <= view.startsAtMs)) return null
        if (policy.oneLiarIn !== null && view !== null) return ms < view.startsAtMs ? null : { policy, ...view.presentVoters(domain, policy, holdsFromMs(VOTING_PERIODS, ms), ms) }
        const voters = (view?.signerSegments(domain, policy, ms) ?? staticSignerSegments(policy)).findLast(s => s.from <= ms)
        return voters === undefined ? null : { policy, groups: [voters], seed: '' }
      },
      entryOf: id => { const entry = known?.get(id); return entry === undefined ? undefined : this.#topicEntry(domain, entry) },
      mayComeNext: ({ id }, { last }) => {
        const entry = known?.get(id), before = known?.get(last.id)
        if (entry === undefined || view === null) return null
        const used = this.#topicEntry(domain, entry)
        if (used === undefined) return null
        // Of an entry for batch programs they alone say who may write it (`programsDecide`)
        if (!view.latest().registers.programsDecide(domain, commandTopics(entry)) && !view.can(entry.by, 'write', this.#parts.logId, entry.head.at!)) return false
        // Where others write too, an earlier one may still be on its way
        return { waitMs: before === undefined || before.by === entry.by ? 0 : SHARED_TOPIC_WAIT_MS }
      },
    }) ?? { decisions: new Map(), finalThroughMs: null, waitingOn: [] }
  }

  readonly #topicEntries = new WeakMap<LogEntry, { readonly under: string; readonly entry: UsedEntry }>()
  /** Programs that are being loaded because an entry needs one to say what it uses. */
  readonly #loadingToRead = new Set<string>()
  /** `entry` with the topics it uses, or undefined while the program that says so isn't here. */
  #topicEntry(domain: string, entry: LogEntry): UsedEntry | undefined {
    const atMs = entry.head.at!, commands = commandsOf(entry), topics = [...new Set(commands.map(c => c.topic))], bindings = [...this.#parts.programs.bindingsAt_(atMs).values()].filter(b => b.domain === domain)
    const bindsOne = (b: BindRegister, topic: string): boolean => b.topics.includes(topic) || b.topics.includes(templateOf(topic, domain) ?? topic)
    // Only a batch program says itself what an entry uses. One that couldn't take over from the one before leaves that one running
    const runs = bindings.filter(b => takesOver(b) && topics.some(topic => bindsOne(b, topic))).map(b => this.#runsInstead(domain, b) ?? b).find(b => b.interpreterRef === BATCH_INTERPRETER_REF), under = runs === undefined ? '' : `${runs.programHash}/${runs.sinceMs}`
    const known = this.#topicEntries.get(entry)
    if (known?.under === under) return known.entry
    let made: UsedEntry
    // The log's rights judge it as of its own date, and a program that is the first there may have come later than another: only a final authority can tell
    if (runs === undefined) made = { id: entry.id, atMs, writes: topics.sort(), adds: [], reads: [], awaits: [], ruledMs: atMs }
    else {
      const program = this.#parts.modulePrograms?.get(runs.programHash, domain)
      const asked = commands.filter(c => bindsOne(runs, c.topic)), [command] = asked, beside = topics.filter(topic => !bindsOne(runs, topic)).sort()
      if (!isBatch(program) || !program.loaded) { this.#loadToRead(domain, runs); return undefined }
      const alone = asked.length === 1 && command!.input instanceof Uint8Array ? program.bound([command!.input])[0] : null, uses = alone?.uses.some(u => u.name === command!.topic) === true ? alone.uses : []
      const writes = uses.filter(u => u.how === 'write'), turns = [...new Set(writes.map(u => u.turn ?? 0))].sort((a, b) => a - b).map(turn => writes.filter(u => (u.turn ?? 0) === turn).map(u => u.name))
      // What it writes for other programs comes with the last of these, and the log's rights judge that
      turns.push([...turns.pop() ?? [], ...beside])
      made = {
        id: entry.id, atMs, writes: [...writes.map(u => u.name), ...beside], ...turns.length > 1 ? { turns } : {}, adds: uses.filter(u => u.how === 'add').map(u => u.name),
        reads: uses.filter(u => u.how === 'read').map(u => u.name), awaits: uses.filter(u => u.how === 'read' ? u.fixed !== true : u.how === 'write' && u.spends !== true).map(u => ({ topic: u.name, throughMs: u.row === true ? atMs - LEAST_NOTICE_MS : atMs })), ruledMs: beside.length === 0 && (runs.sinceMs <= votersFixedMs(VOTING_PERIODS, this.#parts.genesis.createdAtMs, atMs) || runs.revision > 0) ? Number.NEGATIVE_INFINITY : atMs,
      }
    }
    this.#topicEntries.set(entry, { under, entry: made })
    return made
  }

  /** What still runs where the program of `bound` couldn't take over. */
  #runsInstead(domain: string, bound: BindRegister): BindRegister | undefined {
    const engine = this.#parts.domains.engines_.get(domain), at = engine?.followed.get(bound.topics[0]!)
    if (engine === undefined || at?.revision !== bound.revision || at.refused === null) return undefined
    const runs = bound.topics.map(topic => engine.getBinding(topic)).find(hash => hash !== undefined)
    return bound.earlier?.findLast(b => b.programHash === runs)
  }

  #loadToRead(domain: string, binding: BindRegister): void {
    const key = `${domain}/${binding.programHash}`
    if (this.#loadingToRead.has(key) || this.#parts.modulePrograms === null) return
    this.#loadingToRead.add(key)
    void this.#parts.life.whileOpen_(async () => {
      const program = await this.#parts.programs.programFor_(binding)
      if (isBatch(program)) await program.ready()
      await this.#parts.refolding.refold_([domain])
    }).catch(() => undefined).finally(() => { this.#loadingToRead.delete(key) })
  }

  /** The highest cut each domain reached in this session (`ratchet`). */
  readonly cutReached_ = new Map<string, number>()

  /**
   * A domain's cut never moves back. Every entry at or before a cut once reached was decided and
   * held, and decisions never change, so a cut reached stays final (specs/tla/VerifierFinality.tla
   * checks that the cut itself is monotone, CutMonotone; this keeps a fold from ever going back should a view
   * of the votes still compute a lower one).
   */
  ratchet_(domain: string, decided: DomainDecisions): DomainDecisions {
    const reached = this.cutReached_.get(domain)
    if (reached !== undefined && (decided.finalThroughMs === null || decided.finalThroughMs < reached)) return { ...decided, finalThroughMs: reached }
    if (decided.finalThroughMs !== null) this.cutReached_.set(domain, decided.finalThroughMs)
    return decided
  }

  /** Forget what was decided under `name`: it is decided again from the first vote on. */
  forgetDecided_(name: string): void {
    this.verifiers_.forget(name)
    this.#parts.members.on?.closings.restart(name)
    this.#parts.members.on?.places.restart(name)
  }

  /** Whether some policy here reckons with voters that lie. Only then can votes leave something open that a closing settles. */
  closes_(bindings: readonly { readonly verifier: VerifierBinding }[]): boolean {
    return bindings.some(b => reckonsWithLiars(settlementOf(b.verifier)))
  }

  /** The stretches of time with the same voters under the same policy, as far as the standard program decides them. */
  stretches_(domain: string, bindings: readonly { readonly from: number; readonly verifier: VerifierBinding }[], segmentsOf: (policy: ResolvedSettlement) => readonly SignerSegment[]): Stretch[] {
    const standard = bindings.map(({ from, verifier }) => ({ from, policy: this.#parts.programs.registryOf_(domain)(verifier.verifier, from)?.ref === ANCHOR_QUORUM_PROGRAM.ref ? settlementOf(verifier) : null }))
    return stretchesOf(standard, segmentsOf, this.#parts.genesis.createdAtMs)
  }

  heldForClosings_(facts: readonly HeldFact[], startedAt: number | undefined): Pick<HeldNow, 'genesisMs' | 'timeOf' | 'dateOf' | 'startedAt'> {
    let byCopy: Map<string, number> | null = null, byId: Map<string, number> | null = null
    return {
      genesisMs: this.#parts.genesis.createdAtMs, ...(startedAt !== undefined ? { startedAt } : {}),
      timeOf: copy => (byCopy ??= new Map(facts.flatMap(f => f.copies.map(c => [c, f.t] as const)))).get(copy),
      dateOf: id => (byId ??= new Map(facts.map(f => [f.id, f.t]))).get(id),
    }
  }
}

/** What `LogSession` hands on to `SessionDecisions`. */
export type SessionDecisionsCalls = Pick<SessionDecisions, 'finalityJetDiagnostics' | 'finalityRecord' | 'endsWithout'>
