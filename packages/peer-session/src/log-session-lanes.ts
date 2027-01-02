import { reportFault, ROOT_TOPIC, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { epochsByNumber } from './authority-registers.js'
import { isReadRefused } from './authority-fold.js'
import { domainLabel, hasOrder } from './domain-records.js'
import { signerKeys } from './entry-log.js'
import type { VerifierHeldFact } from './finality-call.js'
import { awaitsBatch, batchPlace, type LaneRecord, type LaneSegment, laneSegments } from './lane-records.js'
import { DEFAULT_SETTLEMENT, type DomainDecisions, reckonsWithLiars, staticSignerSegments } from './log-anchors.js'
import type { LogAuthorityView } from './log-authority-view.js'
import type { SessionAsks } from './log-session-asks.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { LogBase } from './log-session-checkpoint-format.js'
import type { SessionDecisions } from './log-session-decisions.js'
import type { SessionDomains } from './log-session-domains.js'
import type { FoldPlace } from './log-session-fold-snapshot.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionGivenUp } from './log-session-given-up.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionKeyring } from './log-session-keyring.js'
import type { LaneInput, SessionLanes } from './log-session-lane.js'
import { ordering } from './log-session-later.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { HostedState, LogSessionOrderingAccess, SequenceHost, SessionOrdering } from './log-session-ordering.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPeerAccess } from './log-session-peer-access.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionPublishing } from './log-session-publishing.js'
import type { SessionRefolding } from './log-session-refolding.js'
import type { SessionSending } from './log-session-sending.js'
import type { SessionStatus } from './log-session-status.js'
import type { StoredCertificate } from './log-session-store.js'
import type { SessionTimes } from './log-session-times.js'
import type { AppStateCut, CertificatePage, GivenEntry } from './log-session-types.js'
import type { SessionVoting } from './log-session-voting.js'
import { LOG_BATCH_BYTES, MAX_WANTED, PUT_CERTIFICATES_BATCH, PUT_CERTIFICATES_BYTES, SUBMIT_BATCH_ENTRIES } from './log-session-wire-limits.js'
import type { OrderedRules } from './ordered-rules.js'
import type { ChainEnd, HeldCertificate, SequenceBinding, SequenceWait, SettledBatch } from './sequence-runtime.js'
import { certificateProblem, packCertificate, sequenceBatchDigest, type SequenceCertificate, sequenceGenesisHead, sequenceMembers, type SequencePolicy, unpackCertificate } from './settled-sequence.js'

/** The most certificates dated ahead of this device's clock it keeps until they are due. */
const MAX_FUTURE_CERTIFICATES = 256

/** What `SessionBatchLanes` uses of the session. */
export interface SessionBatchLanesParts extends Pick<SessionBase, 'authorityRoots' | 'entries' | 'genesis' | 'identity' | 'keyOf' | 'logId' | 'now' | 'options' | 'orderingKey' | 'store'> {
  readonly host: Pick<SessionHost, 'at_' | 'host' | 'online' | 'reader' | 'withHostClock_'>
  readonly publishing: Pick<SessionPublishing, 'contentHere_' | 'declaredContent_'>
  readonly programs: Pick<SessionPrograms, 'loadProgramBody_' | 'registryOf_'>
  readonly keyring: Pick<SessionKeyring, 'getGroupKey' | 'keyHeldSince_'>
  readonly authority: Pick<SessionAuthority, 'ensureAuthorityView_' | 'view_'>
  readonly bases: Pick<SessionBases, 'checkpointBases_'>
  readonly judging: Pick<SessionJudging, 'namedBy_' | 'noteVoidEntry_' | 'voidEntries_'>
  readonly givenUp: Pick<SessionGivenUp, 'batchesGivenUp_' | 'contactClock_' | 'gatherMs_' | 'startOver_' | 'startingOver_' | 'timeLeft_'>
  readonly decisions: Pick<SessionDecisions, 'authorityFinal_' | 'byDomain_' | 'decideRaw_' | 'finalityBindings_' | 'ratchet_' | 'sequencePolicy_' | 'settlement_' | 'tellWereFinal_'>
  readonly status: Pick<SessionStatus, 'evidenceMoved_'>
  readonly voting: Pick<SessionVoting, 'anybodyWrites_' | 'askAgain_' | 'pageTurns_' | 'rulesDueAt_' | 'trials_' | 'trialsHere_'>
  readonly asks: Pick<SessionAsks, 'askClosing' | 'askThrough_'>
  readonly times: Pick<SessionTimes, 'writingNow_'>
  readonly folding: Pick<SessionFolding, 'settledEngines_' | 'settledHistory_'>
  readonly live: Pick<SessionLiveFolds, 'sameBindings_'>
  readonly refolding: Pick<SessionRefolding, 'emitEvidence_' | 'refold_'>
  readonly peers: Pick<SessionPeerAccess, 'linkNewsAt'>
  readonly sending: Pick<SessionSending, 'submitEntries_'>
  readonly domains: Pick<SessionDomains, 'allDomains_' | 'domainOf' | 'heedDomains_' | 'specs_'>
  readonly life: Pick<SessionLife, 'assertOpen_' | 'closing_' | 'notifyChange_'>
}

/** Domains whose entries somebody orders in batches: certificates, this device's own ordering, application states. */
export class SessionBatchLanes {
  readonly #parts: SessionBatchLanesParts

  constructor(parts: SessionBatchLanesParts) {
    this.#parts = parts
    this.signing = parts.options.signing ?? null
    if (this.signing === null) return
    if (parts.orderingKey === null) throw new Error('ORDERING_KEY_MISSING: the journal is of what `orderingKey` signed')
    if (!this.signing.isOf(parts.logId, parts.orderingKey.publicKeyHex)) throw new Error('CONSENSUS_JOURNAL_IDENTITY: the journal is of another key or log')
  }

  /** Start `domain`'s heights where its state's chain stands. */
  startLane_(domain: string, { log: { chain, settled }, since, positionMs }: LogBase): void {
    if (chain === null) return
    this.lanes_.startAt(domain, { chain, settled, ...(since !== undefined ? { since } : {}) })
    this.lanePositions_.set(domain, { at: positionMs, ms: chain.atMs })
  }

  laneRuntime_: SessionLanes | null = null

  /** The rules where somebody orders them (`readyOrders`). */
  rules_: OrderedRules | null = null
  /** Whether somebody orders the rules here: they do from the start of the log, or never. */
  rulesOrdered_(): boolean { return hasOrder(this.#parts.decisions.finalityBindings_(AUTHORITY_DOMAIN)) }
  /** The authority starts from this state. */
  startAuthority_(base: Parameters<LogAuthorityView['installBase']>[0]): void {
    // Kept here or signed by others: judged as if this device had folded every entry itself
    this.#parts.authority.ensureAuthorityView_().installBase(base)
    this.#parts.domains.heedDomains_()
    const { order } = base.registers
    if (order === null) return
    const { recent, ...chain } = order
    this.lanes_.startAt(AUTHORITY_DOMAIN, { chain: { ...chain, throughMs: chain.atMs }, settled: new Map(recent) })
    this.rules_?.startOver()
  }

  /** Whether `domain` is one of the log's whose batches this device takes. */
  #hasBatches(domain: string): boolean { return domain === AUTHORITY_DOMAIN ? this.rulesOrdered_() : this.#parts.domains.specs_.has(domain) }

  ordersCode_: Promise<void> | null = null
  /** The code for batches is here: it comes with the log's first order, before the entry that brings it is folded. */
  readyOrders_(): Promise<void> {
    return this.ordersCode_ ??= Promise.all([import('./log-session-lane.js'), this.rulesOrdered_() ? import('./ordered-rules.js') : null]).then(([{ SessionLanes }, rules]) => {
      this.laneRuntime_ = new SessionLanes({
        logId: this.#parts.logId,
        loadBody: ref => this.#parts.programs.loadProgramBody_(ref),
        onReady: domain => { if (this.#parts.life.closing_ === null) void this.#parts.refolding.refold_([domain]).catch(() => undefined) },
        onSettled: (domain, batch) => { this.#parts.store?.putSettledBatch(domain, batch) },
        onGivenUp: (domain, batches, end) => { this.#parts.givenUp.batchesGivenUp_(domain, batches, end.atMs) },
        onStartOver: domain => { if (!this.#parts.givenUp.startingOver_.has(domain)) void this.#parts.givenUp.startOver_(domain).catch(() => undefined) },
        since: () => this.#parts.givenUp.contactClock_.since(this.#parts.now()),
      })
      if (rules !== null) this.rules_ = new rules.OrderedRules(this.#parts.logId, this.#parts.authority.ensureAuthorityView_(), this.laneRuntime_)
    })
  }

  /** A session that wasn't opened (`open`) decides once that code is here. */
  onceOrdered_(domain: string): DomainDecisions | null {
    void this.readyOrders_().then(() => (this.#parts.life.closing_ === null ? this.#parts.refolding.refold_([domain]) : undefined)).catch(reportFault)
    return this.#parts.decisions.byDomain_.get(domain) ?? null
  }

  get lanes_(): SessionLanes {
    if (this.laneRuntime_ === null) throw new Error('ORDERS_NOT_LOADED')
    return this.laneRuntime_
  }

  /** `domain`'s lane segments as the authority states them; null for a domain never on the `settled-sequence` lane. */
  laneSegments_(domain: string): readonly LaneSegment[] | null {
    const bindings = this.#parts.decisions.finalityBindings_(domain)
    return !hasOrder(bindings) ? null : domain === AUTHORITY_DOMAIN && this.rules_ !== null ? [this.rules_.segment()] : laneSegments(bindings)
  }

  /** The lane record of `domain` as last decided; undefined for a domain never on the `settled-sequence` lane. */
  laneRecord_(domain: string): LaneRecord | undefined {
    return this.laneRuntime_ === null || this.laneSegments_(domain) === null ? undefined : this.laneRuntime_.record(domain)
  }

  /** Where the bindings of `domain`'s final prefix are read: its cut, or on the lane the authority cut of its last batch. */
  finalPosition_(domain: string, throughMs: number): number {
    const lane = this.laneRecord_(domain)
    return lane === undefined ? throughMs : Math.max(throughMs, lane.chain.authorityMs, this.lanePositions_.get(domain)?.at ?? throughMs)
  }

  /** When the topics of `domain` last got a program or an initial state from the rules, or when it began after the log did, by the authority's final cut; null while neither is so. */
  #boundSince(domain: string): number | null {
    const final = this.#parts.decisions.authorityFinal_()
    if (this.#parts.authority.view_ === null || !Number.isFinite(final)) return null
    const registers = this.#parts.authority.view_.registersAt(final), began = registers.domainFinality.get(domain)?.[0]?.from
    let since: number | null = began === undefined || began < this.#parts.genesis.createdAtMs ? null : began
    for (const b of registers.bindings.values()) if (b.domain === domain) since = Math.max(since ?? b.sinceMs, b.sinceMs)
    return since
  }

  /**
   * Where a domain the `settled-sequence` lane orders from the start stands before its first batch,
   * as after a batch at the time its bindings are from (`#boundSince`): nobody signs that, it follows from
   * the authority's final entries. Null once a batch settled, and while this device knows of one it has
   * not settled: like every height, 0 is the last only as far as is known here. A device with a
   * service asks it first.
   */
  start_(domain: string): { readonly atMs: number; readonly authorityMs: number; readonly throughMs: number } | null {
    const lane = this.laneRecord_(domain)
    if (lane === undefined || lane.policy === null || lane.chain.height > 0 || lane.finalThroughMs !== null || lane.waiting?.kind !== 'certificate') return null
    if (this.#parts.host.host !== null && this.#parts.host.online && !this.#parts.host.at_.certificates.has(domain)) return null
    if (this.#parts.host.at_.tips.get(domain) != null || this.sequenceCertificates(domain).length > 0 || this.lanes_.runtime.holdsUnjudged(domain)) return null
    const atMs = this.#boundSince(domain)
    return atMs === null ? null : { atMs, authorityMs: this.#parts.decisions.authorityFinal_(), throughMs: atMs - lane.policy.windowMs - 1 }
  }

  /** Where a lane domain's final prefix stands: what is folded past it is there at least. */
  readonly lanePositions_ = new Map<string, FoldPlace>()

  /** The bindings certificates held back were last judged under, by domain. */
  readonly #judgedUnder = new Map<string, string>()

  /** Decide a domain that is or was on the `settled-sequence` lane: its segments in turn, in one record. */
  decideLanes_(domain: string, segments: readonly LaneSegment[]): DomainDecisions {
    const base = this.#parts.bases.checkpointBases_.get(domain), ceiling = this.#parts.decisions.authorityFinal_()
    const held: VerifierHeldFact[] = []
    // What the log withdrew before the domain had an order is no entry for any replica, held or not
    const withdrawn = (id: string) => this.#parts.authority.view_?.withdrawn(domain, id, ceiling) === true
    for (const [id, entry] of this.#parts.entries.known.get(domain) ?? []) {
      const t = entry.head.at!
      if ((base === undefined || t > base.throughMs) && !withdrawn(id)) held.push({ id, aliases: this.#parts.entries.outerIds(domain, id), t })
    }
    const inLane = this.inLane_(domain), record = this.lanes_.decide(domain, {
      ...inLane, segments, held, ceiling,
      isVoid: id => inLane.isVoid(id) || withdrawn(id),
      mayGiveUp: batch => this.#parts.givenUp.timeLeft_(batch) > 0,
      ...(base !== undefined ? { base } : {}),
      authored: segment => this.#parts.decisions.decideRaw_(domain, segment),
    })
    this.judgeWaiting_(domain)
    const out = this.#parts.decisions.ratchet_(domain, record)
    this.#parts.decisions.byDomain_.set(domain, out)
    this.#parts.decisions.tellWereFinal_(domain, out)
    if (this.appStates_.has(domain)) queueMicrotask(() => { this.askAppState_(domain) })
    this.sequenceMoved_(domain)
    return out
  }

  /** What every order goes by here, that of the rules too. */
  inLane_(domain: string): Pick<LaneInput, 'resolve' | 'isVoid' | 'certifies' | 'genesisMs'> {
    const voided = this.#parts.judging.voidEntries_.get(domain)
    return { resolve: this.#parts.programs.registryOf_(domain), isVoid: id => voided?.has(id) === true, certifies: policy => this.#seatIn(policy) >= 0, genesisMs: this.#parts.genesis.createdAtMs }
  }

  /** The bindings of every order that `domain` had. */
  laneBindings_(domain: string): readonly SequenceBinding[] { return this.lanes_.bindings(this.laneSegments_(domain) ?? [], this.#parts.programs.registryOf_(domain)) }

  /** Members a rotation named since certify what waited for them. */
  judgeWaiting_(domain: string): void {
    if (!this.lanes_.runtime.holdsUnjudged(domain)) return
    const bindings = this.laneBindings_(domain), key = bindings.map(this.lanes_.refOf).join()
    if (this.#judgedUnder.get(domain) === key) return
    this.#judgedUnder.set(domain, key)
    void this.lanes_.runtime.rejudge(domain, bindings).then(kept => {
      for (const c of kept) this.#keepCertificate(c)
      if (kept.length === 0 || this.#parts.life.closing_ !== null) return
      this.#parts.refolding.emitEvidence_([domain])
      return this.#parts.refolding.refold_([domain])
    }).catch(() => undefined)
  }

  /** Tell who orders `domain` here, or votes on it, to look again. */
  sequenceMoved_(domain: string, why: 'decided' | 'content' = 'decided'): void {
    if (this.#sequenceListeners.size > 0) queueMicrotask(() => {
      for (const listener of [...this.#sequenceListeners]) {
        try { listener(domain, why) } catch { /* A listener's failure is its own */ }
      }
    })
  }

  // --- Certificates of the `settled-sequence` lane ---

  /** The certificates this device holds for `domain`, by height. */
  sequenceCertificates(name = ROOT_TOPIC): readonly SequenceCertificate[] {
    const domain = this.#parts.domains.domainOf(name)
    return this.laneRuntime_?.runtime.certificates(domain) ?? []
  }

  /** How far the certificates held for `domain` reach without a gap: what a replica tells another to get the ones after. */
  certificateReach(domain: string): ChainEnd {
    return this.laneRuntime_?.runtime.reach(domain) ?? { height: 0, head: sequenceGenesisHead(this.#parts.logId, domain) }
  }

  /** What to name to a replica whose certificates reach `theirs`, to get the rest of its chain, once it was asked past `asked` (`SequenceRuntime.lacks`); null if nothing of it is missing here. */
  certificatesLacked(domain: string, theirs: ChainEnd, asked: number): ChainEnd | null {
    const runtime = this.laneRuntime_?.runtime, below = runtime?.lacks(domain, theirs, asked) ?? null
    return below === null ? null : runtime!.settledAt(domain, below)
  }

  /** The certificates a replica whose chain reaches `from` lacks, with those that contradict one another. */
  certificatesAfter(domain: string, from: ChainEnd): readonly { readonly digest: string; readonly certificate: SequenceCertificate }[] {
    return this.laneRuntime_?.runtime.after(domain, from) ?? []
  }

  /** Whether `domain` is, or was, on the `settled-sequence` lane (its certificates are reconciled). */
  onSequenceLane(name = ROOT_TOPIC): boolean {
    const domain = this.#parts.domains.domainOf(name)
    return this.laneSegments_(domain) !== null
  }

  /**
   * Take certificates from any source: a sequencer or a committee driver of this device, a peer, the
   * service, a file. Each is judged by its domain's verifier and never trusted for where it came
   * from; what they settle is decided and folded. `accepted` are the batch digests held now,
   * `rejected` counts those no verifier would ever take; one no binding known here certifies is
   * neither (a rotation this device has not read may name its members).
   */
  async ingestCertificates(certificates: readonly SequenceCertificate[], from?: object): Promise<{ readonly accepted: readonly string[]; readonly rejected: number }> {
    this.#parts.life.assertOpen_()
    const accepted: string[] = []
    let rejected = 0
    const changed = new Set<string>()
    for (const c of certificates) {
      if (certificateProblem(c) !== null || c.logId !== this.#parts.logId || !this.#hasBatches(c.domain)) { rejected++; continue }
      if (c.batch.atMs > this.#parts.now() + (this.#parts.decisions.sequencePolicy_(c.domain)?.maxFutureSkewMs ?? DEFAULT_SETTLEMENT.maxFutureSkewMs)) {
        if (this.futureCertificates_.length < MAX_FUTURE_CERTIFICATES) this.futureCertificates_.push(c)
        continue
      }
      await this.readyOrders_()
      const result = await this.lanes_.runtime.take(c, this.laneBindings_(c.domain))
      if (result === 'invalid') { rejected++; continue }
      if (result === 'unjudged') continue
      accepted.push(sequenceBatchDigest(c.logId, c.domain, c.batch))
      if (result === 'known') continue
      this.#keepCertificate(c)
      changed.add(c.domain)
    }
    if (changed.size > 0) {
      this.#parts.refolding.emitEvidence_([...changed], from)
      this.#parts.voting.trialsHere_?.decided(changed)
      await this.#parts.refolding.refold_(changed)
      for (const domain of changed) this.#parts.voting.askAgain_(domain)
      this.#parts.voting.trialsHere_?.offersMeetBatch(changed)
      if (from !== undefined) this.#parts.peers.linkNewsAt = Date.now()
    }
    return { accepted, rejected }
  }

  // --- Making batches ---

  #orderingLoad: Promise<SessionOrdering> | null = null
  /** How this device orders and votes on batches, once loaded. */
  #orderingHere: SessionOrdering | null = null
  ordering_(): Promise<SessionOrdering> {
    return this.#orderingLoad ??= ordering().then(({ SessionOrdering }) => this.#orderingHere = new SessionOrdering(this.#orderingAccess))
  }

  /** This device's side of `domain` for a committee driver (`joinCommittee`). */
  async sequenceHost(name = ROOT_TOPIC): Promise<SequenceHost> {
    const domain = this.#parts.domains.domainOf(name)
    const here = await this.ordering_()
    this.#parts.life.assertOpen_()
    return here.sequenceHost(domain)
  }

  /**
   * Settle what is due in the domains this device sequences, one batch each. A batch is on this
   * device's disk before anyone else sees it, and with a service none is signed before the service's
   * certificates were read: a device whose store was lost goes on after the last height it used.
   */
  async publishBatches(): Promise<readonly SequenceCertificate[]> {
    this.#parts.life.assertOpen_()
    return this.#parts.orderingKey === null ? [] : (await this.ordering_()).publishBatches()
  }

  /** Ask the host for `domain`'s state (`attachAppState`), unless it is known. */
  askAppState_(domain: string): void {
    this.ordering_().then(here => this.#parts.life.closing_ === null ? here.askAppState(domain) : undefined).catch(reportFault)
  }

  /** When this device next owes a batch as a sequencer (its clock), or null. */
  nextBatchDueAt_(): number | null {
    if (this.#parts.orderingKey === null || !this.#parts.domains.allDomains_().some(domain => this.sequences_(domain) !== null)) return null
    // Whoever comes to publish loads what knows it
    return this.#orderingHere === null ? this.#parts.now() : this.#orderingHere.nextBatchDueAt()
  }

  /** The epoch of `group` with this number, as the log is now. */
  epochNumbered_(group: string, number: number): string | undefined { return epochsByNumber(this.#parts.authority.view_?.latest().registers.groups.get(group)).get(number) }

  /** This device's name among those who vote on `domain` or order it now, and all of them in one order. */
  signersNow_(domain: string): readonly [string, readonly string[]] {
    const order = this.#parts.decisions.sequencePolicy_(domain), policy = this.#parts.decisions.settlement_(domain)
    if (order !== null) return [this.#parts.orderingKey?.publicKeyHex ?? '', sequenceMembers(order).map(m => m.key).sort()]
    if (policy === null) return ['', []]
    const segments = this.#parts.authority.view_?.signerSegments(domain, policy, Number.POSITIVE_INFINITY) ?? staticSignerSegments(policy)
    return [this.#parts.identity.id, [...segments.at(-1)?.signers ?? []].sort()]
  }

  /** Whether the policy of `domain` reckons with voters or orderers who lie: then each holds content itself. */
  liesReckoned_(domain: string): boolean {
    const order = this.#parts.decisions.sequencePolicy_(domain)
    return order !== null ? order.kind === 'bft-qc' : reckonsWithLiars(this.#parts.decisions.settlement_(domain))
  }

  /** The application's state by domain. */
  readonly appStates_ = new Map<string, HostedState>()

  /**
   * Supply `domain`'s application state to the batches this device certifies, where the domain's
   * policy asks for it (`SequencePolicy.stateBefore`). `compute` is asked for each settled height (0:
   * nothing settled yet) once the final fold stands there, with the format the policy names, and
   * answers the 32-byte root (hex) of the state after that height: the next batch carries it as the
   * state before it. Until it does, this device neither proposes nor votes. The answer
   * - is a function of the final state alone, the same on every member and after a restart or a start
   *   from a checkpoint, never of how a device got there;
   * - is for the height asked about: `queryFinal` names the one it answered at (`cut.sequence`).
   *   Where the chain has moved on answer null; the next height is asked for by itself.
   * - of a private domain is made with the group key `at.stateKey` names.
   *
   * A batch without entries leaves the state as it is: the host is not asked again, and where it has to
   * be (after a restart) another answer than the chain names is an error (`APP_STATE_CHANGED`).
   *
   * After a null for any other reason call `again` once there is an answer. One host a domain.
   */
  attachAppState(name: string, compute: (at: AppStateCut, format: string) => string | null | Promise<string | null>): { readonly again: () => void; readonly detach: () => void } {
    const domain = this.#parts.domains.domainOf(name)
    this.#parts.life.assertOpen_()
    if (this.appStates_.has(domain)) throw new Error(`APP_STATE_ATTACHED: ${domain}`)
    const entry = { compute, known: null, first: null, asking: false, again: false, error: null as string | null }
    this.appStates_.set(domain, entry)
    const again = () => { this.askAppState_(domain) }
    again()
    return { again, detach: () => { if (this.appStates_.get(domain) === entry) this.appStates_.delete(domain) } }
  }

  /** The root the next batch must name because the last one settled nothing: the one that batch names. Null after entries, in another format, or where the last batch is not held. */
  #quietRoot(domain: string, format: string | undefined): string | null {
    const last = this.lanes_.runtime.lastBatch(domain)
    return last?.ids.length === 0 && last.stateBefore !== undefined && last.stateBefore.format === format ? last.stateBefore.root : null
  }

  #appStateAt(domain: string, head: string, format: string): string | null {
    const known = this.appStates_.get(domain)?.known
    return known?.head === head && known.format === format ? known.root : null
  }

  /** Why `domain` stands still here when it is only because this device, which certifies it, does not know the application's state; else null. */
  lacksAppState_(domain: string, lane: LaneRecord): SequenceWait | null {
    if (!awaitsBatch(lane.waiting) || lane.policy?.stateBefore === undefined || this.#appStateAt(domain, lane.chain.head, lane.policy.stateBefore) !== null) return null
    if (this.#seatIn(lane.policy) < 0) return null
    const error = this.appStates_.get(domain)?.error ?? null
    return { kind: 'app-state', ...(error !== null ? { error } : {}) }
  }

  readonly #sequenceListeners = new Set<(domain: string, why: 'decided' | 'content') => void>()

  /** Call `listener` whenever a `settled-sequence` domain was decided again: its chain moved, or entries or an authority cut came (a driver's `poke`). `content`: in any domain, what an entry declares is here now, so this device may order it or vote for it. */
  onSequence(listener: (domain: string, why: 'decided' | 'content') => void): () => void {
    this.#parts.life.assertOpen_()
    this.#sequenceListeners.add(listener)
    return () => { this.#sequenceListeners.delete(listener) }
  }

  /** This session's place among the members of `policy`; -1 without one. */
  #seatIn(policy: SequencePolicy): number {
    return this.#parts.orderingKey === null ? -1 : sequenceMembers(policy).findIndex(m => m.key === this.#parts.orderingKey!.publicKeyHex)
  }

  /**
   * Whether this session certifies batches of `domain`, alone or with others: the next one, or those
   * after a change the chain has not passed yet.
   */
  certifies_(domain: string): boolean {
    return [this.laneRecord_(domain)?.policy, this.#parts.decisions.sequencePolicy_(domain)].some(policy => policy != null && this.#seatIn(policy) >= 0)
  }

  /**
   * Whether this device certifies the batches of a private domain whose key it does not hold. It
   * can neither read the entries' times nor tell an entry from junk, so it orders nothing, and says so
   * (`SequenceWait` `key`) instead of closing windows over entries it cannot see.
   */
  certifiesBlind_(domain: string): boolean {
    const label = domainLabel(this.#parts.domains.specs_.get(domain))
    return label !== undefined && label !== 'public' && this.#parts.keyring.getGroupKey(label) === null && this.certifies_(domain)
  }

  /** Whether this device is the sequencer of `domain`'s next batch, by the binding in force at its height. */
  sequences_(domain: string): SequencePolicy | null {
    const policy = this.laneRecord_(domain)?.policy
    return policy?.kind === 'sequencer' && this.#seatIn(policy) === 0 ? policy : null
  }

  /** What `orderingKey` signed, where the host keeps a journal (`LogSessionOptions.signing`). */
  readonly signing: ProtocolStepJournal | null

  /** Places (`batchPlace`) this device signed a batch at, before the batch is judged and held like any other. */
  readonly #signedBatches = new Set<string>()

  /** Read the certificates of `domain` the service holds past this device's. */
  async pullCertificatesOf_(domain: string): Promise<void> {
    const host = this.#parts.host.host
    if (host === null || this.laneSegments_(domain) === null) return
    await this.readyOrders_()
    for (let asked: number | null = this.certificateReach(domain).height; asked !== null;) {
      const from: number = asked
      const page: CertificatePage = await this.#parts.host.withHostClock_(() => host.certificatesAfter(this.#parts.logId, domain, from, this.#parts.host.reader(domain)))
      const certificates = [...page.evidence, ...page.certificates].flatMap(c => {
        try { return [unpackCertificate(this.#parts.logId, domain, c)] } catch { return [] }
      })
      // First, so that what it brings doesn't count as something the service lacks (`owedCertificate`)
      this.#parts.host.at_.tips.set(domain, page.tip)
      await this.ingestCertificates(certificates)
      if (!page.more) await this.giveWanted_(domain, page.wants)
      // A page may end between two certificates of one height
      const last = page.certificates.at(-1)?.height ?? from
      asked = page.more && last > from ? Math.max(from + 1, last - 1) : this.lanes_.runtime.lacks(domain, page.tip, from)
    }
    this.#parts.host.at_.certificates.add(domain)
    if (this.start_(domain) !== null && this.#parts.status.evidenceMoved_(domain)) this.#parts.life.notifyChange_([domain])
  }

  /** Read the service's certificates of every domain on the lane not read since this session opened (a boot answer carries none). */
  async pullCertificates(): Promise<void> {
    for (const domain of this.#parts.domains.allDomains_()) {
      if (this.#parts.host.at_.certificates.has(domain) || this.laneSegments_(domain) === null) continue
      try { await this.pullCertificatesOf_(domain) } catch (err) { if (!isReadRefused(err)) throw err }
    }
  }

  /**
   * The newest batch of `domain` that this device certifies with others and the service
   * lacks as far as it knows, and this device's place among the members; else null.
   */
  owedCertificate(domain: string): { readonly head: string; readonly member: number } | null {
    const served = this.#parts.host.at_.tips.get(domain), lane = this.laneRecord_(domain)
    if (served === undefined || lane?.policy == null || this.lanes_.runtime.owes(domain, served) === null) return null
    const member = this.#seatIn(lane.policy)
    return member < 0 ? null : { head: lane.chain.head, member }
  }

  /** Give the service the certificates it lacks (it stores and relays them; one that lost its store gets them back). */
  async pushCertificates(): Promise<void> {
    const host = this.#parts.host.host
    if (host === null || this.laneRuntime_ === null) return
    const { runtime } = this.lanes_
    const put = async (domain: string, certificates: readonly HeldCertificate[]): Promise<{ readonly whole: boolean; readonly lacks: number | null }> => {
      let lacks: number | null = null
      for (let at = 0, page = certificates.slice(0, 0); at < certificates.length; at += page.length) {
        let bytes = 0
        page = certificates.slice(at, at + PUT_CERTIFICATES_BATCH).filter(({ certificate: c }, i) => (bytes += c.proof.length + 32 * c.batch.ids.length) <= PUT_CERTIFICATES_BYTES || i === 0)
        const answer = await this.#parts.host.withHostClock_(() => host.putCertificates(this.#parts.logId, domain, page.map(c => packCertificate(c.certificate))))
        if (answer.accepted < page.length) return { whole: false, lacks }
        for (const c of page) this.#served.add(c.digest)
        if (answer.lacks !== null) lacks = Math.min(lacks ?? answer.lacks, answer.lacks)
        await this.giveWanted_(domain, answer.wants)
      }
      return { whole: true, lacks }
    }
    for (const [domain, tip] of this.#parts.host.at_.tips) {
      for (const c of runtime.evidence(domain)) if (!this.#served.has(c.digest)) { await put(domain, [c]); this.#served.add(c.digest) }
      // Down from the end of the chain, twice as deep each time, until the service holds what the lowest of them goes on from
      for (let from = runtime.owes(domain, tip); from !== null;) {
        const chain = runtime.chain(domain, from), end = chain.at(-1), owed = chain.filter(c => !this.#served.has(c.digest))
        if (end === undefined || owed.length === 0) break
        const { whole, lacks } = await put(domain, owed)
        if (!whole) break
        const { height } = end.certificate.batch
        this.#parts.host.at_.tips.set(domain, { height, head: end.digest })
        from = lacks === null || lacks > from ? null : Math.max(0, lacks - 1 - 2 * (height - lacks))
      }
    }
  }

  /** Give the service what a batch or a vote that counts names and it doesn't hold, whoever wrote it. What no other device names isn't given, however it asks. */
  async giveWanted_(domain: string, wants: readonly string[]): Promise<void> {
    for (let asked = wants; asked.length > 0;) {
      if (await this.#giveNamedEntries(domain, asked) === 0 || asked.length < MAX_WANTED || this.laneSegments_(domain) === null) return
      // An answer names so many at most: there may be more
      const { height } = this.#parts.host.at_.tips.get(domain) ?? { height: 0 }
      asked = (await this.#parts.host.withHostClock_(() => this.#parts.host.host!.certificatesAfter(this.#parts.logId, domain, height, this.#parts.host.reader(domain)))).wants
    }
  }

  /** Those of `ids` that are here and named, given to the service; how many it took. */
  async #giveNamedEntries(domain: string, ids: readonly string[]): Promise<number> {
    let taken = 0
    const rows = ids.filter(id => this.#parts.judging.namedBy_(domain, id) === 'log').flatMap(id => this.#parts.entries.rows(domain, id).slice(0, 1)).filter(row => row.entry !== undefined)
    let some: GivenEntry[] = [], bytes = 0
    const give = async () => { if (some.length > 0) taken += (await this.#parts.sending.submitEntries_(domain, some)).filter(r => r.ok).length; some = []; bytes = 0 }
    for (const row of rows) {
      if (some.length >= SUBMIT_BATCH_ENTRIES || (some.length > 0 && bytes + row.entry!.length > LOG_BATCH_BYTES)) await give()
      some.push({ entry: row.entry!, keys: signerKeys([row.entry!], this.#parts.keyOf) })
      bytes += row.entry!.length
    }
    await give()
    return taken
  }

  /** The certificates the service was given since this session opened. */
  readonly #served = new Set<string>()

  /** Certificates dated past this device's clock, taken once due. */
  readonly futureCertificates_: SequenceCertificate[] = []

  /** Keep a certificate judged here, with the bindings it is valid under, so a reopen judges it no more. */
  #keepCertificate(c: SequenceCertificate): void {
    this.#parts.store?.putCertificate({ certificate: c, digest: sequenceBatchDigest(c.logId, c.domain, c.batch), by: this.lanes_.runtime.validUnder(c) })
  }

  /** What this device's own store kept of the lane, judged when it was taken. */
  restoreLanes_(certificates: readonly StoredCertificate[], batches: ReadonlyMap<string, readonly SettledBatch[]>, voided: ReadonlyMap<string, readonly string[]>): Set<string> {
    const changed = new Set<string>()
    for (const [domain, ids] of voided) for (const id of ids) this.#parts.judging.noteVoidEntry_(domain, id)
    for (const { certificate, by } of certificates) {
      if (!this.#hasBatches(certificate.domain)) continue
      this.lanes_.runtime.restoreCertificate(certificate, by)
      // Stored unjudged is this device's own, signed just before it stopped
      if (by.length === 0) this.#signedBatches.add(batchPlace(certificate.domain, certificate.batch))
      changed.add(certificate.domain)
    }
    for (const [domain, settled] of batches) if (settled.length > 0 && this.#hasBatches(domain)) this.lanes_.runtime.restore(domain, settled)
    return changed
  }

  get #orderingAccess(): LogSessionOrderingAccess {
    const parts = this.#parts
    const session = this
    return {
      logId: parts.logId,
      orderingKey: parts.orderingKey,
      signing: this.signing,
      gatherMs: parts.givenUp.gatherMs_,
      now: () => parts.now(),
      get host() { return parts.host.host },
      get at() { return parts.host.at_ },
      store: parts.store,
      get closing() { return parts.life.closing_ },
      genesis: parts.genesis,
      get authorityView() { return parts.authority.view_ },
      authorityRoots: parts.authorityRoots,
      authorityFinal: () => parts.decisions.authorityFinal_(),
      decisions: parts.decisions.byDomain_,
      domainSpecs: parts.domains.specs_,
      domainOf: name => parts.domains.domainOf(name),
      entries: parts.entries,
      voidEntries: parts.judging.voidEntries_,
      checkpointBases: parts.bases.checkpointBases_,
      contentHere: (domain, entry) => parts.publishing.contentHere_(domain, entry),
      heedProposed: (domain, missing, by) => { if (parts.voting.anybodyWrites_(domain)) parts.voting.trials_().then(here => { here.heedProposed(domain, missing, by) }).catch(reportFault) },
      declaredContent: parts.publishing.declaredContent_,
      get lanes() { return session.lanes_ },
      laneRecord: domain => this.laneRecord_(domain),
      laneSegments: domain => this.laneSegments_(domain),
      boundSince: domain => this.#boundSince(domain),
      sameBindings: (domain, a, b) => parts.live.sameBindings_(domain, a, b),
      laneBindings: domain => this.laneBindings_(domain),
      rulesPace: () => parts.decisions.sequencePolicy_(AUTHORITY_DOMAIN) ?? parts.decisions.settlement_(AUTHORITY_DOMAIN),
      rulesDueAt: () => parts.voting.rulesDueAt_(),
      orders: () => parts.domains.allDomains_(),
      pageTurns: () => parts.voting.pageTurns_(),
      writingNow: domain => parts.times.writingNow_(domain),
      seatIn: policy => this.#seatIn(policy),
      certifiesBlind: domain => this.certifiesBlind_(domain),
      sequences: domain => this.sequences_(domain),
      askClosing: (domain, factId) => { parts.asks.askClosing(domain, factId) },
      askThrough: (domain, factId, at) => { parts.asks.askThrough_(domain, factId, at) },
      settledHistory: parts.folding.settledHistory_,
      settledEngines: parts.folding.settledEngines_,
      appStates: this.appStates_,
      appStateAt: (domain, head, format) => this.#appStateAt(domain, head, format),
      quietRoot: (domain, format) => this.#quietRoot(domain, format),
      getGroupKey: (group, epoch) => parts.keyring.getGroupKey(group, epoch),
      epochNumbered: (group, number) => this.epochNumbered_(group, number),
      keyHeldSince: parts.keyring.keyHeldSince_,
      signedBatches: this.#signedBatches,
      sequenceCertificates: domain => this.sequenceCertificates(domain),
      ingestCertificates: (certificates, from) => this.ingestCertificates(certificates, from),
      pullCertificates: domain => this.pullCertificatesOf_(domain),
    }
  }
}

/** What `LogSession` hands on to `SessionBatchLanes`. */
export type SessionBatchLanesCalls = Pick<SessionBatchLanes, 'sequenceCertificates' | 'certificateReach' | 'certificatesLacked' | 'certificatesAfter' | 'onSequenceLane' | 'ingestCertificates' | 'sequenceHost' | 'publishBatches' | 'attachAppState' | 'onSequence' | 'signing' | 'pullCertificates' | 'owedCertificate' | 'pushCertificates'>
