import { perfCount } from '@chronolog/canonical'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { type ResolvedSettlement, settlementOf } from './log-anchors.js'
import { LogAuthorityView } from './log-authority-view.js'
import type { LogReader } from './log-service-runtime.js'
import { foldWithoutWithdrawn, pullAuthorityNow } from './log-session-authority.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionChecking } from './log-session-checking.js'
import type { SessionDecisions } from './log-session-decisions.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFoldSaving } from './log-session-fold-saving.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionKeyring } from './log-session-keyring.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLaws } from './log-session-laws.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionRoots } from './log-session-roots.js'
import type { SessionStanding } from './log-session-standing.js'
import type { ServiceCursor } from './log-session-store.js'
import type { SessionSyncing } from './log-session-syncing.js'
import type { PullAfterResponse, SubmitEntryResult } from './log-session-types.js'
import type { SessionVoting } from './log-session-voting.js'
import { errorMessage } from './log-session-wire-limits.js'

/** The authority's history before the state this device started from: loaded with the first need for it. */
const authorityHistory = () => import('./authority-history.js')

/** What `SessionAuthority` uses of the session. */
export interface SessionAuthorityParts extends Pick<SessionBase, 'entries' | 'genesis' | 'store'> {
  readonly host: Pick<SessionHost, 'at' | 'host' | 'online' | 'reader'>
  readonly standing: Pick<SessionStanding, 'authorityAccess'>
  readonly laws: Pick<SessionLaws, 'shownCheck'>
  readonly keyring: Pick<SessionKeyring, 'openHeldPeerLockboxes'>
  readonly bases: Pick<SessionBases, 'awaited' | 'checkpointBases'>
  readonly roots: Pick<SessionRoots, 'noteWrongRoot'>
  readonly checking: Pick<SessionChecking, 'historyAccess'>
  readonly judging: Pick<SessionJudging, 'lookAgain'>
  readonly lanes: Pick<SessionBatchLanes, 'lanePositions' | 'lanes' | 'pullCertificatesOf'>
  readonly decisions: Pick<SessionDecisions, 'byDomain' | 'cutReached' | 'finalityBindings' | 'startVotes'>
  readonly voting: Pick<SessionVoting, 'noteKnown'>
  readonly folding: Pick<SessionFolding, 'rebuildDomainEngine' | 'shownFolds'>
  readonly live: Pick<SessionLiveFolds, 'dropFolds'>
  readonly saving: Pick<SessionFoldSaving, 'foldSnapshots'>
  readonly earlier: Pick<SessionOwnBases, 'holdEarlier' | 'startedOwn'>
  readonly sync: Pick<SessionSyncing, 'pullDomain' | 'withOwn'>
  readonly domains: Pick<SessionDomains, 'specs'>
  readonly life: Pick<SessionLife, 'notifyChange'>
}

/** The authority as this device knows it: its view, its pulls and its history. */
export class SessionAuthority {
  readonly #parts: SessionAuthorityParts

  constructor(parts: SessionAuthorityParts) {
    this.#parts = parts
  }

  /** This session's own fold of the log's authority domain (from the host), once it has the genesis. */
  view: LogAuthorityView | null = null

  /** The log's authority as this session folded it from the host (null before the first sync). */
  get authority(): LogAuthorityView | null {
    return this.view
  }

  ensureAuthorityView(): LogAuthorityView {
    if (this.view === null) {
      this.view = new LogAuthorityView(this.#parts.genesis, id => { this.#parts.voting.noteKnown(AUTHORITY_DOMAIN, id) }, () => this.#parts.laws.shownCheck ?? undefined)
      // Folds made without the log's authority are redone under it
      this.#parts.live.dropFolds()
    }
    return this.view
  }

  /** Pull the authority domain's new entries and fold them; returns how many were new. One pull at a time. */
  pullAuthority(reply?: { readonly from: ServiceCursor; readonly page: PullAfterResponse }, told = false): Promise<number> {
    const asks = !told || !this.#parts.host.at.atEnd.has(AUTHORITY_DOMAIN)
    // Folded again after the pull has ended: a fold may have to wait for the next one
    return this.#pullAuthorityFacts(reply, told).then(async ({ added, withdrew }) => {
      if (asks) await this.#parts.lanes.pullCertificatesOf(AUTHORITY_DOMAIN)
      if (withdrew) await foldWithoutWithdrawn(this.#parts.standing.authorityAccess)
      // Boxes a link or the join's answer brought before the epoch they key was here
      await this.#parts.keyring.openHeldPeerLockboxes()
      // Some may have waited for the one who signed them to be known
      if (added > 0) await this.#parts.judging.lookAgain()
      return added
    })
  }

  #pullAuthorityFacts(reply?: { readonly from: ServiceCursor; readonly page: PullAfterResponse }, told = false): ReturnType<typeof pullAuthorityNow> {
    const run = this.authorityPull.then(() => {
      const current = this.#authorityPosition()
      // A pull that ran while the request was in flight may have advanced either cursor.
      const page = reply !== undefined && reply.from.entries === current.entries && reply.from.votes === current.votes
        ? reply.page : undefined
      return pullAuthorityNow(this.#parts.standing.authorityAccess, page, told)
    })
    this.authorityPull = run.then(() => undefined, () => undefined)
    return run
  }

  authorityPull: Promise<void> = Promise.resolve()

  // --- Starting the authority from a root its signers signed ---
  //
  // A device may start the authority from a checkpoint (`installCheckpoints`): the registers under a root that enough of
  // the log's signers signed, by the lists the genesis and the steps since come to. That is checked first and settles it, so
  // a cold boot reads no authority history.
  //
  // The registers at the cut answer for no time before it. A domain that starts earlier here (an
  // older checkpoint, or none) is folded once that history is held (`coverAuthority`), never before.
  // One this device shows already goes on without it and takes writes: entries dated before the cut
  // wait, and nothing more of it turns final (`lacksHistory`). A history that comes to other registers shows that those
  // who signed lied: every state under them goes, and all is folded from the start (`wrongRoots`).

  /** The read of the authority's history before its base under way, if any, and the replay it may end in (`loadAuthorityHistory`). */
  authorityHistory: Promise<void> | null = null
  /** The read alone: ends when the history is stored, or was not to be had. Waits for no domain. */
  #authorityRead: Promise<boolean> | null = null
  /** The last try to read it failed: a domain that can go on without it does not wait for another. */
  authorityReadFailed = false
  readonly historyListeners = new Set<() => void>()
  /** Call `listener` when the authority's history before its checkpoint is here: what couldn't be judged without it can now. */
  onAuthorityHistory(listener: () => void): () => void {
    this.historyListeners.add(listener)
    return () => { this.historyListeners.delete(listener) }
  }

  /** The authority being replayed from its history, until it is whole again (`#replayFromHistory`). */
  authorityReplay: Promise<unknown> | null = null
  /** Domains whose history is being read again after the authority's was: not folded until it is here. */
  readonly rereading = new Set<string>()
  /** Whether this device shows something of `domain`: folded in this session, or kept since an earlier one. */
  shows(domain: string): boolean {
    const shown = this.#parts.folding.shownFolds.get(domain)
    return this.#parts.saving.foldSnapshots.has(domain) || (shown !== undefined && shown.settled.length + shown.provisional.length > 0)
  }

  /**
   * What `domain` lacks the authority's history before its checkpoint for: `fold`, to show anything
   * of it, or `finality`: it folds what is dated after that checkpoint, older entries wait
   * (`waitsThrough`), and none of it is decided.
   */
  lacksHistory(domain: string): 'fold' | 'finality' | null {
    const from = this.view?.startsAtMs ?? Number.NEGATIVE_INFINITY
    if (from === Number.NEGATIVE_INFINITY) return null
    const base = this.#parts.bases.checkpointBases.get(domain)
    if (base !== undefined) return base.throughMs < from ? 'fold' : null
    for (const entry of this.#parts.entries.known.get(domain)?.values() ?? []) if (entry.head.at! <= from) return this.shows(domain) ? 'finality' : 'fold'
    // Decided from its first statement on, by whoever held a signer's role then, or was there
    const byState = (policy: ResolvedSettlement | null): boolean => policy !== null && (policy.roles.length > 0 || policy.oneLiarIn !== null)
    return !this.#parts.bases.awaited.has(domain) && this.#parts.decisions.finalityBindings(domain).some(b => byState(settlementOf(b.verifier))) ? 'finality' : null
  }

  /** Entries of `domain` dated at or before this time wait for the authority's history: they are held, and not folded. */
  waitsThrough(domain: string): number {
    return this.#parts.bases.checkpointBases.has(domain) || this.lacksHistory(domain) !== 'finality' ? Number.NEGATIVE_INFINITY : this.view!.startsAtMs
  }

  /**
   * Have the authority answer from `fromMs` on, and for all of `domains`: its history is loaded
   * where its checkpoint is newer. Throws `AUTHORITY_HISTORY_UNAVAILABLE` when nobody gives it.
   */
  async coverAuthority(domains: Iterable<string> = this.#parts.domains.specs.keys(), fromMs = Number.POSITIVE_INFINITY): Promise<void> {
    await this.authorityReplay
    if (fromMs >= (this.view?.startsAtMs ?? Number.NEGATIVE_INFINITY) && [...domains].every(d => this.lacksHistory(d) === null)) return
    try { await this.loadAuthorityHistory() }
    catch (cause) { throw new Error(`AUTHORITY_HISTORY_UNAVAILABLE: ${errorMessage(cause)}`, { cause }) }
  }

  /** Load the authority's history through its base (one load at a time) and check that it makes the base. */
  loadAuthorityHistory(): Promise<void> {
    if (this.authorityHistory !== null) return this.authorityHistory
    const read = this.#authorityRead = authorityHistory().then(({ loadHistory }) => loadHistory(this.#parts.checking.historyAccess))
    void read.then(() => { this.authorityReadFailed = false }, () => { this.authorityReadFailed = true })
    const run: Promise<void> = this.authorityHistory = read.then(wrong => {
      if (!wrong) return undefined
      const { cut, stateRoot, signedBy } = this.#parts.bases.checkpointBases.get(AUTHORITY_DOMAIN)!
      this.#parts.roots.noteWrongRoot({ domain: AUTHORITY_DOMAIN, ...cut, stateRoot, signedBy: signedBy ?? [] })
      return this.#replayFromHistory()
    })
      .finally(() => { if (this.authorityHistory === run) this.authorityHistory = null })
    return run
  }

  /**
   * Before `domain` stores its first entries from before the authority's checkpoint: the history that
   * judges them. Writes go to the store in order, so whatever a reopened device finds of the domain
   * it can fold, wherever the store stopped (full, or the device switched off).
   */
  async storeHistoryFirst(domain: string, times: Iterable<number>): Promise<void> {
    const from = this.view?.startsAtMs ?? Number.NEGATIVE_INFINITY
    if (from === Number.NEGATIVE_INFINITY || this.#parts.store === null || !this.#parts.host.online || domain === AUTHORITY_DOMAIN || this.#parts.bases.checkpointBases.has(domain)) return
    if (![...times].some(t => t <= from) || [...this.#parts.entries.known.get(domain)?.values() ?? []].some(f => f.head.at! <= from)) return
    this.loadAuthorityHistory().catch(() => undefined)
    // Without it they are stored all the same, and wait
    await this.#authorityRead?.catch(() => undefined)
  }

  /**
   * Drop every checkpoint base (the authority's, and each domain's, trusted under it) and read
   * the history again: the authority from the genesis, each domain from the start the service
   * still keeps, then fold every domain again. Entries held past the cuts stay held.
   */
  async #replayFromHistory(): Promise<void> {
    perfCount('session.checkpoint.authority.wrong')
    for (const domain of [...this.#parts.earlier.startedOwn.keys()]) await this.#parts.earlier.holdEarlier(domain)
    const domains = [...this.#parts.bases.checkpointBases.keys()]
    // First of all, and of domains without a base too: their entries were judged by its registers
    this.#parts.live.dropFolds()
    this.#parts.saving.foldSnapshots.clear()
    for (const domain of this.#parts.domains.specs.keys()) this.#parts.store?.dropFoldSnapshot(domain)
    for (const domain of domains) this.dropBase(domain)
    // The authority entries held past the cut were checked when taken; the rest come with the pull
    const held = this.#parts.entries.of(AUTHORITY_DOMAIN)
    this.view = null
    this.ensureAuthorityView().ingest(held)
    const replay = this.#pullAuthorityFacts()
    const over = this.authorityReplay = replay.catch(() => undefined).then(() => { if (this.authorityReplay === over) this.authorityReplay = null })
    if ((await replay).withdrew) await foldWithoutWithdrawn(this.#parts.standing.authorityAccess)
    for (const domain of domains) if (domain !== AUTHORITY_DOMAIN && this.#parts.domains.specs.has(domain)) await this.#parts.sync.pullDomain(domain)
    for (const domain of this.#parts.domains.specs.keys()) await this.#parts.folding.rebuildDomainEngine(domain)
    this.#parts.life.notifyChange([...this.#parts.domains.specs.keys()])
  }

  /** Read `domain` from its start again, and no more from the checkpoint it started at. */
  dropBase(domain: string): void {
    if (domain !== AUTHORITY_DOMAIN && this.#parts.host.host !== null) this.rereading.add(domain)
    if ((this.#parts.bases.checkpointBases.get(domain)?.log.chain ?? null) !== null) {
      this.#parts.lanes.lanes.startAt(domain, null)
      this.#parts.lanes.lanePositions.delete(domain)
    }
    this.#parts.bases.checkpointBases.delete(domain)
    this.#parts.host.at.cursors.delete(domain)
    this.#parts.host.at.voteCursors.delete(domain)
    this.#parts.decisions.startVotes(domain, undefined)
    this.#parts.decisions.cutReached.delete(domain)
    this.#parts.decisions.byDomain.delete(domain)
    this.#parts.store?.dropCheckpointBase(domain)
  }

  /** This device's authority submissions under way, each until the pull that brings it back in ended. */
  readonly #authorityWrites = new Set<Promise<unknown>>()

  trackAuthorityWrite<T>(write: Promise<T>): Promise<T> {
    const settled = write.then(() => undefined, () => undefined)
    this.#authorityWrites.add(settled)
    void settled.then(() => { this.#authorityWrites.delete(settled) })
    return write
  }

  /**
   * Resolves once this device's authority submissions and authority pulls under way have ended:
   * the entries they bring in are then held (`holdsTag`). A change notice can arrive while its own
   * write is still coming back; this says when to look again.
   */
  async ownWritesSettled(): Promise<void> {
    await Promise.all([...this.#authorityWrites])
    await this.authorityPull
  }

  authorityCursor(): ServiceCursor & LogReader {
    return { ...this.#authorityPosition(), ...this.#parts.host.reader(AUTHORITY_DOMAIN) }
  }

  #authorityPosition(): ServiceCursor {
    return { entries: this.#parts.host.at.cursors.get(AUTHORITY_DOMAIN) ?? '', votes: this.#parts.host.at.voteCursors.get(AUTHORITY_DOMAIN) ?? '' }
  }

  pullAfterAuthorityWrite(from: ServiceCursor, result: Extract<SubmitEntryResult, { ok: true }>): Promise<number> {
    const page = result.page === undefined ? undefined : this.#parts.sync.withOwn(AUTHORITY_DOMAIN, result.page, [])
    // A complete page must cover the write it came back with. Without one (the host could not read it), pull.
    return this.pullAuthority(page !== undefined && (page.more || page.entries.some(({ copy }) => copy === result.entry.copy))
      ? { from, page } : undefined)
  }
}

/** What `LogSession` hands on to `SessionAuthority`. */
export type SessionAuthorityCalls = Pick<SessionAuthority, 'authority' | 'onAuthorityHistory' | 'ownWritesSettled'>
