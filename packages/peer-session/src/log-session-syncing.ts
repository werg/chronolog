import { perfCount } from '@chronolog/canonical'
import { throwHostFault } from '@chronolog/crypto'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { votesDomain } from './entry-log.js'
import { checkPullProgress } from './log-entries.js'
import type { SessionAsks } from './log-session-asks.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionClaims } from './log-session-claims.js'
import type { SessionCopies } from './log-session-copies.js'
import type { SessionDecisions } from './log-session-decisions.js'
import type { SessionDomains } from './log-session-domains.js'
import { endsIn } from './log-session-ends.js'
import type { SessionFoldSaving } from './log-session-fold-saving.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionGuests } from './log-session-guests.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionIdle } from './log-session-idle.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionKeyring } from './log-session-keyring.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import { authoring } from './log-session-later.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionOutbox } from './log-session-outbox.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPublishing } from './log-session-publishing.js'
import { entriesNamed, type LogSessionReconcileAccess } from './log-session-reconcile.js'
import type { SessionRefolding } from './log-session-refolding.js'
import type { SessionSending } from './log-session-sending.js'
import type { SessionStanding } from './log-session-standing.js'
import type { SessionStatus } from './log-session-status.js'
import type { ServiceCursor } from './log-session-store.js'
import { type LogSessionSyncAccess, syncWithHostOnce } from './log-session-sync.js'
import type { BootResponse, DomainReached, LogCheckpoint, PullAfterResponse, SessionSyncResult, StoredLogEntry } from './log-session-types.js'
import type { SessionVoting } from './log-session-voting.js'
import { PULL_HAVE_MAX, PULL_PAGE_ENTRIES } from './log-session-wire-limits.js'
import type { SessionWriting } from './log-session-writing.js'
import { rootNamed } from './signed-root.js'
import { VoteBook } from './vote-book.js'

/** The entries of one request of the own reading (`checkBases`). */
const OWN_READING_ENTRIES = 256

/** What `SessionSyncing` uses of the session. */
export interface SessionSyncingParts extends Pick<SessionBase, 'entries' | 'keyOf' | 'logId' | 'now' | 'piece' | 'store' | 'votes'> {
  readonly host: Pick<SessionHost, 'at' | 'host' | 'online' | 'otherHost' | 'readRequest' | 'reader' | 'withHostClock'>
  readonly standing: Pick<SessionStanding, 'authorityAllowsMe' | 'outside' | 'refreshAuthority'>
  readonly guests: Pick<SessionGuests, 'mayWriteIn'>
  readonly claims: Pick<SessionClaims, 'claimsDue' | 'resolveDuePending'>
  readonly idle: Pick<SessionIdle, 'requested'>
  readonly publishing: Pick<SessionPublishing, 'prepareInlineDeclaredContent' | 'publishDeclaredContent' | 'publishResults'>
  readonly keyring: Pick<SessionKeyring, 'forgetBoxes' | 'getGroupKey' | 'obtainGroupKey'>
  readonly copies: Pick<SessionCopies, 'reaches'>
  readonly outbox: Pick<SessionOutbox, 'handOut' | 'pendingCount' | 'pendingOutbox' | 'publishPending'>
  readonly authority: Pick<SessionAuthority, 'rereading' | 'view'>
  readonly bases: Pick<SessionBases, 'awaited' | 'checkpointBases'>
  readonly judging: Pick<SessionJudging, 'keysComing' | 'lookAgain' | 'takeEntries' | 'takeVotes'>
  readonly lanes: Pick<SessionBatchLanes, 'giveWanted' | 'laneSegments' | 'publishBatches' | 'pullCertificates' | 'pullCertificatesOf' | 'pushCertificates'>
  readonly decisions: Pick<SessionDecisions, 'finalityBindings' | 'saidBy'>
  readonly status: Pick<SessionStatus, 'finality'>
  readonly voting: Pick<SessionVoting, 'blindOn' | 'publishVotes' | 'sendVotes' | 'trials' | 'trialsHere'>
  readonly asks: Pick<SessionAsks, 'lookAtAsks' | 'tellDeadlines'>
  readonly own: Pick<SessionOwnWrites, 'agedAt' | 'copiesOf' | 'heldBackWrites' | 'isOrdered' | 'keepRefusal' | 'ownUndecided'>
  readonly folding: Pick<SessionFolding, 'rebuildDomainEngine'>
  readonly saving: Pick<SessionFoldSaving, 'saveFoldsWhole'>
  readonly earlier: Pick<SessionOwnBases, 'publishedBase'>
  readonly refolding: Pick<SessionRefolding, 'flushDeferredFolds' | 'votesMoved'>
  readonly sending: Pick<SessionSending, 'submitEntries'>
  readonly writing: Pick<SessionWriting, 'authoringAccess'>
  readonly domains: Pick<SessionDomains, 'allDomains' | 'specs'>
  readonly life: Pick<SessionLife, 'assertOpen'>
}

/** Syncing with the host: what is pulled, and from where. */
export class SessionSyncing {
  readonly #parts: SessionSyncingParts

  constructor(parts: SessionSyncingParts) {
    this.#parts = parts
  }

  /**
   * Synchronize with host:
   *  1. Flush pending offline outbox (with automatic honest-offline-writer rewrap retry on
   *     `EPOCH_ROTATION_REQUIRED`!).
   *  2. Pull sequenced catch-up entries via `pullAfter`, decrypt, and converge local fold state.
   * Pass `afterBoot` only when continuing the same sync immediately after `bootFromHost`.
   * `told`: whoever calls says by `mayLack` where the service may have something new, by its notices (`LogChangeNotice`) or because it can't tell.
   * Only there it is asked for entries; the rest of a sync is done for every domain.
   */
  async syncWithHost(afterBoot?: BootResponse, { told = false, keepBoxless = false }: { readonly told?: boolean; readonly keepBoxless?: boolean } = {}): Promise<SessionSyncResult> {
    this.#parts.life.assertOpen()
    if (afterBoot === undefined && !keepBoxless) this.#parts.keyring.forgetBoxes()
    return this.#parts.idle.requested(async () => {
      const first = await this.#syncWithHostOnce(afterBoot === this.#parts.host.at.lastBoot ? afterBoot : undefined, told)
      for (const domain of this.#parts.own.ownUndecided.keys()) this.#parts.asks.tellDeadlines(domain)
      this.#parts.asks.lookAtAsks()
      // Steps that waited long enough for a claim run here now
      await this.#parts.claims.resolveDuePending()
      // Those that could not be signed before
      this.#parts.claims.claimsDue()
      this.#timesCaughtUp += 1
      if (this.#namesUnmade.size === 0) return first
      for (const domain of new Set(this.#parts.outbox.pendingOutbox.flatMap(item => this.#namesUnmade.has(item.factId) ? [item.domain] : []))) await this.#parts.refolding.flushDeferredFolds(domain)
      const again = await this.#parts.outbox.publishPending()
      this.#namesUnmade.clear()
      return { ...first, pushedCount: first.pushedCount + again.pushedCount, rewrappedCount: first.rewrappedCount + again.rewrappedCount, rejected: [...first.rejected, ...again.rejected] }
    })
  }

  /** How often this device caught up with the service. */
  #timesCaughtUp = 0
  /** Writes that name content which nobody within reach has, and how often this device had caught up when the service said so. */
  readonly #namesUnmade = new Map<string, number>()

  /**
   * Whether the write `factId`, which the service refused for content that nobody within reach has, stays in the outbox. What a run makes goes out with no
   * entry, and whoever hears of the run makes it too. So this device catches up first, and the write goes once more: then it has the content, or nobody will.
   */
  #mayStillMake(factId: string): boolean {
    const at = this.#namesUnmade.get(factId)
    if (at !== undefined && at < this.#timesCaughtUp) { this.#namesUnmade.delete(factId); return false }
    this.#namesUnmade.set(factId, this.#timesCaughtUp)
    return true
  }

  async #syncWithHostOnce(afterBoot: BootResponse | undefined, told: boolean): Promise<SessionSyncResult> {
    const caughtUp = this.#parts.outbox.pendingCount === 0 ? afterBoot : undefined
    const published = await this.#parts.outbox.publishPending()
    if (told && caughtUp === undefined) await this.askNews()
    return syncWithHostOnce(this.syncAccess, published, caughtUp, told)
  }

  /** One page of `domain` from the service, after these cursors. What this device handed in itself comes back as a row alone, and gets its bytes here. */
  async pull(domain: string, from: Pick<ServiceCursor, 'entries' | 'votes'>): Promise<PullAfterResponse> {
    const own = this.#parts.host.at.handedIn.get(domain), have = [...own?.keys() ?? []].slice(0, PULL_HAVE_MAX)
    const page = await this.#parts.host.withHostClock(() => this.#parts.host.host!.pullAfter(this.#parts.logId, domain, from.entries, { limit: this.#parts.piece === null ? PULL_PAGE_ENTRIES : OWN_READING_ENTRIES, votesAfter: from.votes, ...(have.length > 0 ? { have } : {}), ...this.#parts.host.reader(domain) }))
    return this.withOwn(domain, page, have)
  }

  /** `page` with the bytes of the entries this device handed in. `asked`: the pull went to the end with these, so whatever of them didn't come lies before it. */
  withOwn(domain: string, page: PullAfterResponse, asked: readonly string[]): PullAfterResponse {
    const own = this.#parts.host.at.handedIn.get(domain)
    if (own === undefined) return page
    const whole = (rows: readonly StoredLogEntry[]) => rows.map(row => {
      const entry = own.get(row.copy)
      own.delete(row.copy)
      if (row.entry !== undefined || row.pruned !== undefined || entry === undefined) return row
      return { ...row, entry }
    })
    const filled = { ...page, entries: whole(page.entries), votes: whole(page.votes) }
    if (!page.more) for (const copy of asked) own.delete(copy)
    if (own.size === 0) this.#parts.host.at.handedIn.delete(domain)
    return filled
  }

  /** The service may have something of these domains that this device hasn't; without `domains`, of any. */
  mayLack(domains?: Iterable<string>): void {
    if (domains === undefined) { this.#parts.host.at.atEnd.clear(); this.#parts.host.at.unsure = true }
    else for (const domain of domains) this.#parts.host.at.atEnd.delete(domain)
  }

  /** Where nothing says which domains have something new at the service (`mayLack`), ask it, in one request for all that this device read there before and hasn't just asked for. */
  async askNews(): Promise<void> {
    const at = this.#parts.host.at, host = this.#parts.host.host
    // Again where it can't tell once more by the time of the answer, as when its stream has just opened. Whether a service still has the log only
    // from a copy each pull says
    while (at.unsure && host !== null && at.restored === null) {
      at.unsure = false
      const reached: Record<string, DomainReached> = {}
      let read: string | undefined
      for (const [domain, entries] of at.cursors) {
        const tip = at.tips.get(domain)
        // Where this device handed something in there is something past its cursor: that is read without asking
        if (at.atEnd.has(domain) || at.handedIn.has(domain) || this.#parts.bases.awaited.has(domain) || (tip === undefined && this.#parts.lanes.laneSegments(domain) !== null)) continue
        reached[domain] = { entries, votes: at.voteCursors.get(domain) ?? '', ...(tip == null ? {} : { head: tip.head }) }
        if (this.#parts.host.reader(domain).reader !== undefined) read = domain
        // What is said of it from here on counts, the answer may be older
        at.atEnd.add(domain)
      }
      if (Object.keys(reached).length === 0) return
      // Without an answer each domain is asked, and says why
      try { for (const domain of await this.#parts.host.withHostClock(() => host.newsSince(this.#parts.logId, reached, read === undefined ? {} : this.#parts.host.reader(read)))) at.atEnd.delete(domain) } catch (error) {
        throwHostFault(error)
        at.atEnd.clear()
      }
    }
  }

  /** Pull one domain's new entries and votes from the service, then fold. `told`: it is asked only if it may have any (`syncWithHost`). */
  async pullDomain(domain: string, initialPage?: PullAfterResponse, told = false): Promise<number> {
    // Held for its checkpoint: the next boot reads it, from the checkpoint (`holdForCheckpoint`)
    if (this.#parts.bases.awaited.has(domain)) return 0
    // An entry here waits for the group's key: ask for it, in case somebody sealed it to this device since
    if (this.#parts.entries.unread(domain) !== undefined) await this.#parts.judging.lookAgain(true)
    let cursor: string = this.#parts.host.at.cursors.get(domain) ?? ''
    let votesAfter = this.#parts.host.at.voteCursors.get(domain) ?? ''
    let added = 0, atEnd = false
    const asks = !told || !this.#parts.host.at.atEnd.has(domain)
    // What is said of it from here on counts, the answer may be older
    this.#parts.host.at.atEnd.add(domain)
    if (asks) try { for (;;) {
      const response = initialPage ?? await this.pull(domain, { entries: cursor, votes: votesAfter })
      initialPage = undefined
      checkPullProgress(response, cursor, votesAfter)
      this.#parts.host.at.restored = response.restored ?? null
      if (response.since !== undefined && !this.#parts.copies.reaches(domain, response.since) && !this.#parts.voting.blindOn(domain)) break
      const page = await this.#parts.judging.takeEntries(domain, response.entries, 'service', { keys: response.keys })
      perfCount('session.pull.pages')
      perfCount('session.pull.entries', response.entries.length)
      added += page.added.length
      // After the entries: the authority's name who signs
      await this.#parts.judging.takeVotes(domain, response.votes, 'service', { keys: response.keys })
      votesAfter = response.nextVotes
      this.#parts.host.at.voteCursors.set(domain, votesAfter)
      if (page.stopped) break
      cursor = response.next
      this.#parts.host.at.cursors.set(domain, cursor)
      this.#parts.store?.putServiceCursor(domain, { entries: cursor, votes: votesAfter, ...this.#parts.host.otherHost })
      if (response.wants !== undefined) await this.#parts.lanes.giveWanted(domain, response.wants)
      if (!response.more) { atEnd = true; break }
      if (this.#parts.piece !== null) {
        // The own reading goes on from here next time
        await this.#parts.folding.rebuildDomainEngine(domain)
        await this.#parts.saving.saveFoldsWhole()
        if (this.#parts.store !== null && --this.#parts.piece.pages <= 0) return added
      }
    } } finally { if (!atEnd) this.#parts.host.at.atEnd.delete(domain) }
    await this.#askListed(domain)
    // Any change of the rules can name the last votes of a domain; votes that came can only name more of their own
    await this.#askNamed(domain === AUTHORITY_DOMAIN ? this.#parts.domains.allDomains() : [domain])
    this.#parts.host.at.pulledVotes = true
    this.#parts.refolding.votesMoved.delete(domain)
    this.#parts.authority.rereading.delete(domain)
    await this.#parts.judging.keysComing
    if (domain !== AUTHORITY_DOMAIN) {
      await this.#parts.folding.rebuildDomainEngine(domain, 'others')
      if (asks) await this.#parts.lanes.pullCertificatesOf(domain)
    }
    return added
  }

  /** The dates of copies that don't show them, in domains that started from a signed state. */
  readonly hiddenDates = new Map<string, Map<string, number>>()
  /** The copies asked for by `#askListed`, by domain. */
  readonly #askedListed = new Map<string, Set<string>>()

  /**
   * In a domain that started from a signed state votes may list copies with a hidden date that came before it, and that no page
   * brings any more. Only the entry shows its date: settled there, or still to be decided. Without it, it would hold back the cut.
   */
  async #askListed(domain: string): Promise<void> {
    const book = this.#parts.votes.held(domain)
    if (book === undefined || !this.#parts.bases.checkpointBases.has(domain)) return
    const asked = this.#askedListed.get(domain) ?? new Set<string>(), here = new Set([...this.#parts.entries.known.get(domain)?.keys() ?? []].flatMap(id => this.#parts.own.copiesOf(domain, [id])))
    const names = [...book.listed()].flatMap(([copy, times]) => (times.has(null) && !here.has(copy) && !asked.has(copy) ? [copy] : []))
    if (names.length === 0) return
    const { entries, keys } = await entriesNamed(this.#reconcileAccess, domain, names)
    await this.#parts.judging.takeEntries(domain, entries.filter(e => e.entry !== undefined), 'service', { keys })
    for (const copy of names) asked.add(copy)
    this.#askedListed.set(domain, asked)
  }

  /** Ask the service for votes that a step named and this device lacks: as long as one is missing nothing after them is final here (`decideEnds`). */
  async #askNamed(domains: readonly string[]): Promise<void> {
    for (const domain of domains) for (const { throughMs, votes } of endsIn(this.#parts.decisions.finalityBindings(domain))) {
      if (throughMs <= (this.#parts.bases.checkpointBases.get(domain)?.throughMs ?? Number.NEGATIVE_INFINITY)) continue
      const asked = new Set<string>()
      for (;;) {
        const said = this.#parts.decisions.saidBy(domain, votes), names = said === 'invalid' || said instanceof VoteBook ? [] : said.missing.filter(id => !asked.has(id))
        if (names.length === 0) break
        for (const id of names) asked.add(id)
        const { entries, keys } = await entriesNamed(this.#reconcileAccess, votesDomain(domain), names)
        await this.#parts.judging.takeVotes(domain, entries, 'service', { keys })
      }
    }
  }

  /** The entries and votes a boot answer carried for `domain` and where they end: the pull goes on from there. */
  async takeBootDelta(domain: string, response: BootResponse, from: 'cursor' | LogCheckpoint | null): Promise<void> {
    // Past a checkpoint only from that checkpoint's installed state, or where all up to its cut is final here: one refused, or another state at the same cut, never moves the cursor
    if (from !== 'cursor' && from !== null && from.throughMs > (this.#parts.host.at.cursors.has(domain) ? this.#parts.status.finality(domain).finalThroughMs ?? Number.NEGATIVE_INFINITY : Number.NEGATIVE_INFINITY)) {
      const base = this.#parts.earlier.publishedBase(domain)
      if (base === undefined || base.stateRoot !== rootNamed(from.votes)?.stateRoot || from.throughMs > base.throughMs) return
    }
    const cursor = response.cursors[domain], votes = response.votes[domain], nextVotes = response.voteCursors[domain]
    const page = await this.#parts.judging.takeEntries(domain, response.deltaEntries[domain] ?? [], 'service', { keys: response.keys })
    // None where the answer went on from this device's cursor: the pull brings them
    if (from !== 'cursor' && votes !== undefined && typeof nextVotes === 'string') {
      await this.#parts.judging.takeVotes(domain, votes, 'service', { keys: response.keys })
      this.#parts.host.at.voteCursors.set(domain, nextVotes)
    }
    if (page.stopped || typeof cursor !== 'string') return
    this.#parts.host.at.cursors.set(domain, cursor)
    this.#parts.store?.putServiceCursor(domain, { entries: cursor, votes: this.#parts.host.at.voteCursors.get(domain) ?? '', ...this.#parts.host.otherHost })
  }

  /** The votes on `domain` the service holds past those read, without its entries. */
  async pullVotes(domain: string): Promise<void> {
    if (this.#parts.host.host === null) return
    const entries = this.#parts.host.at.cursors.get(domain) ?? ''
    for (;;) {
      const votesAfter = this.#parts.host.at.voteCursors.get(domain) ?? ''
      const page = await this.pull(domain, { entries, votes: votesAfter })
      await this.#parts.judging.takeVotes(domain, page.votes, 'service', { keys: page.keys })
      if (page.nextVotes === votesAfter) return
      this.#parts.host.at.voteCursors.set(domain, page.nextVotes)
    }
  }

  #syncAccessView?: LogSessionSyncAccess

  get syncAccess(): LogSessionSyncAccess {
    if (this.#syncAccessView !== undefined) return this.#syncAccessView
    const parts = this.#parts
    return this.#syncAccessView = {
      ingestEntries: (domain, entries, keys = []) => parts.judging.takeEntries(domain, entries, 'service', { keys }),
      submitEntries: (domain, items, content) => parts.sending.submitEntries(domain, items, content === undefined ? {} : { content }),
      pullDomain: (domain, told) => this.pullDomain(domain, undefined, told),
      publishVotes: () => parts.voting.publishVotes(),
      pullCertificates: () => parts.lanes.pullCertificates(),
      publishBatches: () => parts.lanes.publishBatches(),
      pushCertificates: () => parts.lanes.pushCertificates(),
      sendVotes: () => parts.voting.sendVotes(),
      logId: parts.logId,
      get host() { return parts.host.host },
      domainSpecs: parts.domains.specs,
      get online() { return parts.host.online },
      pendingOutbox: parts.outbox.pendingOutbox,
      heldBackWrites: domain => parts.own.heldBackWrites(domain),
      mayStillMake: factId => this.#mayStillMake(factId),
      noteOffered: async (domain, id) => { (await parts.voting.trials()).noteOffered(domain, id) },
      withVoters: (domain, id) => parts.voting.trialsHere?.withVoters(domain, id) === true,
      handOut: (domain, factIds) => parts.outbox.handOut(domain, factIds),
      agedAt: (item, at) => parts.own.agedAt(item, at),
      isOrdered: (domain, factId) => parts.own.isOrdered(domain, factId),
      now: () => parts.now(),
      keepRefusal: (...args) => parts.own.keepRefusal(...args),
      entries: parts.entries,
      store: parts.store,
      getGroupKey: (...args) => parts.keyring.getGroupKey(...args),
      keyOf: parts.keyOf,
      sealForNow: items => authoring.now !== null
        ? authoring.now.sealForNow(parts.writing.authoringAccess, items)
        : authoring().then(m => m.sealForNow(parts.writing.authoringAccess, items)),
      publishDeclaredContent: (...args) => parts.publishing.publishDeclaredContent(...args),
      prepareInlineDeclaredContent: (domain, entries) => parts.publishing.prepareInlineDeclaredContent(domain, entries),
      publishResults: (domain, entries) => { parts.publishing.publishResults(domain, entries) },
      noteHostHolds: hashes => { for (const h of hashes) parts.host.at.holds.add(h) },
      clearHostHolds: () => { parts.host.at.holds.clear() },
      obtainGroupKey: (...args) => parts.keyring.obtainGroupKey(...args),
      refreshAuthority: told => parts.standing.refreshAuthority(told),
      get outside() { return parts.standing.outside },
      get authorityView() { return parts.authority.view },
      authorityAllowsMe: (...args) => parts.standing.authorityAllowsMe(...args),
      mayWriteIn: (...args) => parts.guests.mayWriteIn(...args),

      rebuildDomainEngine: (...args) => parts.folding.rebuildDomainEngine(...args),
    }
  }

  #reconcileAccessView?: LogSessionReconcileAccess

  get #reconcileAccess(): LogSessionReconcileAccess {
    if (this.#reconcileAccessView !== undefined) return this.#reconcileAccessView
    const parts = this.#parts
    return this.#reconcileAccessView = {
      get host() { return parts.host.host },
      withHostClock: (...args) => parts.host.withHostClock(...args),
      logId: parts.logId,
      readRequest: () => parts.host.readRequest(),
    }
  }
}

/** What `LogSession` hands on to `SessionSyncing`. */
export type SessionSyncingCalls = Pick<SessionSyncing, 'syncWithHost' | 'mayLack'>
