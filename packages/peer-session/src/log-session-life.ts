import type { PrincipalId } from '@chronolog/canonical'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { votesDomain } from './entry-log.js'
import type { LiveKept } from './live-topic-run.js'
import type { SessionBranchEngine } from './log-branch.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionChecking } from './log-session-checking.js'
import type { SessionClaims } from './log-session-claims.js'
import type { SessionCopies } from './log-session-copies.js'
import type { SessionDecisions } from './log-session-decisions.js'
import { commandTopics } from './log-session-derivations.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFoldSaving } from './log-session-fold-saving.js'
import type { SessionFoldWork } from './log-session-fold-work.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionGivenUp } from './log-session-given-up.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionIdle } from './log-session-idle.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionKeyring } from './log-session-keyring.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLaws } from './log-session-laws.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionOutbox } from './log-session-outbox.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPeerAccess } from './log-session-peer-access.js'
import { type LogSessionPersistenceAccess, restore, syncFromStore, takeOutbox } from './log-session-persistence.js'
import type { SessionPublishing } from './log-session-publishing.js'
import type { SessionRefolding } from './log-session-refolding.js'
import type { SessionRewriting } from './log-session-rewriting.js'
import type { SessionStanding } from './log-session-standing.js'
import type { SessionTables } from './log-session-tables.js'
import type { SessionTimes } from './log-session-times.js'
import type { LogChangeSource } from './log-session-types.js'

/** What every entry point of a closed `LogSession` throws (`LogSession.close`). */
export const sessionClosed = (): Error => Object.assign(new Error('SESSION_CLOSED'), { code: 'SESSION_CLOSED' })

/** What `SessionLife` uses of the session. */
export interface SessionLifeParts extends Pick<SessionBase, 'authorityRoots' | 'entries' | 'identity' | 'keys' | 'logId' | 'members' | 'modulePrograms' | 'seatSecrets' | 'states' | 'store'> {
  readonly host: Pick<SessionHost, 'at_' | 'host' | 'online' | 'otherHost_'>
  readonly standing: Pick<SessionStanding, 'begins_'>
  readonly claims: Pick<SessionClaims, 'derivations_' | 'due_' | 'ownBuilds_'>
  readonly tables: Pick<SessionTables, 'answers_' | 'derivationTables_' | 'disproved_' | 'latestAnswers_'>
  readonly idle: Pick<SessionIdle, 'prefetcher_'>
  readonly publishing: Pick<SessionPublishing, 'codeThere_' | 'declaredContent_'>
  readonly laws: Pick<SessionLaws, 'readyFor_'>
  readonly keyring: Pick<SessionKeyring, 'groupKeys_' | 'pendingLockboxStores_' | 'pseudonymSeeds_' | 'setGroupKey'>
  readonly copies: Pick<SessionCopies, 'restoreAdded_'>
  readonly outbox: Pick<SessionOutbox, 'pendingOutbox_' | 'publishPending' | 'writers_'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly bases: Pick<SessionBases, 'arriving_' | 'checkpointBases_' | 'keepPastCheckpoint_'>
  readonly checking: Pick<SessionChecking, 'checking_' | 'setAside_'>
  readonly judging: Pick<SessionJudging, 'takeEntries_'>
  readonly lanes: Pick<SessionBatchLanes, 'readyOrders_' | 'restoreLanes_' | 'startAuthority_' | 'startLane_'>
  readonly givenUp: Pick<SessionGivenUp, 'restoreOrderChanges_'>
  readonly decisions: Pick<SessionDecisions, 'startVotes_'>
  readonly own: Pick<SessionOwnWrites, 'noteOwnWrite_' | 'noteUnsent_' | 'takeMoved_'>
  readonly rewriting: Pick<SessionRewriting, 'restoreRefusal_'>
  readonly times: Pick<SessionTimes, 'running_'>
  readonly work: Pick<SessionFoldWork, 'retries_'>
  readonly folding: Pick<SessionFolding, 'domainLocks_' | 'rebuildDomainEngine_' | 'settledEngines_' | 'shownFolds_'>
  readonly live: Pick<SessionLiveFolds, 'dropFolds_' | 'runs_'>
  readonly saving: Pick<SessionFoldSaving, 'foldSnapshots_' | 'foldingAnew_' | 'saveFoldsWhole_'>
  readonly earlier: Pick<SessionOwnBases, 'holdEarlier' | 'ownBaseHolds_' | 'publishedBase_' | 'startedOwn_'>
  readonly refolding: Pick<SessionRefolding, 'deferredFoldDomains_' | 'evidenceListeners_' | 'votesMoved_' | 'whileTaking_'>
  readonly peers: Pick<SessionPeerAccess, 'peerCheckpoints_' | 'peerFactListeners_'>
  readonly domains: Pick<SessionDomains, 'engines_' | 'specs_'>
}

/** The session's own life: open, changed, flushed, closed. */
export class SessionLife {
  readonly #parts: SessionLifeParts

  constructor(parts: SessionLifeParts) {
    this.#parts = parts
  }

  restore_(): Promise<void> {
    return restore(this.persistenceAccess_)
  }

  readonly #changeListeners = new Set<(domains: readonly string[], source: LogChangeSource) => void>()
  #changeSource: LogChangeSource = 'local'

  /**
   * Call `listener` with the domains whose state changed and where the change came from (`store`:
   * taken from the device store another session wrote); returns the unsubscribe.
   */
  onChange(listener: (domains: readonly string[], source: LogChangeSource) => void): () => void {
    this.assertOpen_()
    this.#changeListeners.add(listener)
    return () => this.#changeListeners.delete(listener)
  }

  notifyChange_(domains: readonly string[]): void {
    const source = this.#changeSource
    for (const l of this.#changeListeners) {
      try {
        l(domains, source)
      } catch {
        // A listener's failure is its own
      }
    }
  }

  /** Resolve once the session's local writes are durable. */
  async flush(): Promise<void> {
    this.assertOpen_()
    await this.#parts.saving.saveFoldsWhole_()
    // One that goes on is saved once it ends. Where others follow without a pause the last isn't waited for
    for (let i = 0; i < 3 && this.#parts.saving.foldingAnew_.size + this.#parts.live.runs_.size > 0; i++) {
      await Promise.all([...this.#parts.saving.foldingAnew_.values(), ...[...this.#parts.live.runs_.values()].map(run => run.over)])
      await this.#parts.saving.saveFoldsWhole_()
    }
    await this.#parts.store?.flush()
  }

  closing_: Promise<void> | null = null
  /** Branches `openBranch` handed out and not closed yet: `close` closes them. */
  readonly openBranches_ = new Set<SessionBranchEngine>()

  /** Whether `close` was called: every entry point then throws `SESSION_CLOSED`. */
  get closed(): boolean {
    return this.closing_ !== null
  }

  assertOpen_(): void {
    if (this.closing_ !== null) throw sessionClosed()
  }

  /** `run()`, or a rejection once closed: for entry points that answer a promise without being `async`. */
  whileOpen_<T>(run: () => Promise<T>): Promise<T> {
    return this.closing_ !== null ? Promise.reject(sessionClosed()) : run()
  }

  /**
   * Release what the session holds. It takes no new calls (each then throws `SESSION_CLOSED`), lets
   * the operations already running on a domain finish, ends its foreign export subscriptions at
   * their source services (when online; a source that does not answer within
   * `CLOSE_UNSUBSCRIBE_MS` keeps its own), closes the branches it opened, drops its listeners,
   * derivation tables and engines, then flushes its device store and closes it (the store's bytes
   * stay for `LogSession.open`). It leaves no timer. Calling it again answers the first call's promise.
   */
  close(): Promise<void> {
    if (this.closing_ !== null) return this.closing_
    this.#parts.outbox.writers_?.stopWatching()
    this.#parts.idle.prefetcher_?.close()
    this.#parts.publishing.declaredContent_.close()
    this.#parts.work.retries_.close()
    this.#parts.claims.due_.end()
    void this.#parts.checking.checking_?.close()
    this.#parts.refolding.deferredFoldDomains_.clear()
    if (this.#parts.claims.derivations_ !== null) {
      this.#parts.claims.derivations_.clearWarmContinuationInstances?.()
    }
    this.#parts.members.close()
    for (const { end } of [...this.#parts.bases.arriving_.values()]) end()
    this.closing_ = (async () => {
      // A write or peer ingest started before close is running from its call on (`startRunning`),
      // though it takes its domain's lock only later: a write once it is signed, with the turn's
      // other writes (`signAuthored`), an ingest once its entries are checked. Wait for every one,
      // then for whatever else holds a domain
      while (this.#parts.times.running_.size > 0) await Promise.all([...this.#parts.times.running_])
      while (this.#parts.folding.domainLocks_.size > 0 || this.#parts.live.runs_.size > 0) {
        await Promise.all([...this.#parts.folding.domainLocks_.values(), ...[...this.#parts.live.runs_.values()].map(r => r.over)])
      }
      if (this.#parts.keyring.pendingLockboxStores_.size > 0) await Promise.all([...this.#parts.keyring.pendingLockboxStores_])
      // This device's own folds are kept with its writes (`SessionFoldSaving.#saveFolds`), so a reopen folds only what is new
      await this.#parts.saving.saveFoldsWhole_()
      // What was shown and is still being stored: the caller closes the store after this. Where it fails, that is said (`reportFault`), and the next page computes it again
      await this.#parts.modulePrograms?.options.cas.stored()
      for (const branch of [...this.openBranches_]) branch.close()
      this.openBranches_.clear()
      this.#parts.authorityRoots.close()
      this.#changeListeners.clear()
      this.#parts.refolding.evidenceListeners_.clear()
      this.#parts.peers.peerFactListeners_.clear()
      this.#parts.tables.derivationTables_.clear()
      this.#parts.tables.answers_.clear()
      this.#parts.tables.latestAnswers_.clear()
      this.#parts.domains.engines_.clear()
      this.#parts.folding.settledEngines_.clear()
      this.#parts.folding.shownFolds_.clear()
      this.#parts.states.close()
      try { await this.#parts.store?.close() } finally { this.#parts.outbox.writers_?.release() }
    })()
    return this.closing_
  }

  written_: ((author: PrincipalId, request: string, atMs: number) => void) | null = null

  /** Tells `listener` of each entry that comes to be held here, by whom and for which request it is. */
  onWritten(listener: (author: PrincipalId, request: string, atMs: number) => void): void { this.written_ = listener }

  /** What this device played live on `topic` that the log doesn't have yet, kept beside the log (`openLiveTopic`). */
  keepLive(topic: string, kept: LiveKept): void { if (this.closing_ === null) this.#parts.store?.putLive(topic, kept) }
  async keptLive(topic: string): Promise<LiveKept | undefined> { return this.#parts.store?.live(topic) }

  /**
   * Take what other sessions over the same store wrote (a browser profile's sibling tabs): their
   * entries, group keys and settlements. Their outbox stays theirs to send while they are open; one
   * of the others sends what a closed one leaves. Returns the domains that changed, and notifies
   * change listeners about them.
   */
  syncFromStore(): Promise<readonly string[]> {
    const cas = this.#parts.modulePrograms?.options.cas
    if (cas !== undefined) void this.#parts.work.retries_.look(async hash => await cas.get(hash, 'any', { cache: false }) !== null).catch(() => undefined)
    // It may bring entries of every domain, as a change of the authority does
    return this.whileOpen_(() => this.#parts.refolding.whileTaking_(AUTHORITY_DOMAIN, () => syncFromStore(this.persistenceAccess_)))
  }

  async takeOutbox_(writer: string): Promise<void> {
    const took = await this.whileOpen_(() => this.#parts.refolding.whileTaking_(AUTHORITY_DOMAIN, () => takeOutbox(this.persistenceAccess_, writer)))
    // Offline, or refused for now: the writes stay queued for the next sync
    if (took && this.#parts.host.online && this.#parts.host.host !== null) await this.#parts.outbox.publishPending().catch(() => {})
  }

  #persistenceAccessView?: LogSessionPersistenceAccess

  get persistenceAccess_(): LogSessionPersistenceAccess {
    if (this.#persistenceAccessView !== undefined) return this.#persistenceAccessView
    const parts = this.#parts
    const session = this
    return this.#persistenceAccessView = {
      readyFor: (entries, registers) => parts.laws.readyFor_(entries, registers),
      states: parts.states, checkpointBases: parts.bases.checkpointBases_, get serviceCursors() { return parts.host.at_.cursors }, get voteCursors() { return parts.host.at_.voteCursors },
      addedToRestored: added => { parts.copies.restoreAdded_(added) },
      interpreterThere: there => { parts.publishing.codeThere_({ interpreter: there }) },
      builtinsThere: there => { parts.publishing.codeThere_({ builtins: there }) },
      get otherHost() { return parts.host.otherHost_.host },
      readElsewhere: () => { parts.host.at_.unmet = true },
      takeStoredVotes: async (domain, votes) => { if (votes.length > 0) await parts.entries.take(votesDomain(domain), votes, 'store') },
      peerCheckpoints: parts.peers.peerCheckpoints_,
      foldSnapshots: parts.saving.foldSnapshots_,
      ownBuilds: parts.claims.ownBuilds_,
      keepPastCheckpoint: base => parts.bases.keepPastCheckpoint_(base),
      takeStoredAuthority: async (entries, made = []) => {
        const gone = parts.entries.heedStore(AUTHORITY_DOMAIN, made, entries), { added } = await parts.judging.takeEntries_(AUTHORITY_DOMAIN, entries, 'store')
        parts.entries.forget(AUTHORITY_DOMAIN, gone)
        for (const id of gone) parts.authority.view_?.forget(id)
        return added.length + gone.length
      },
      changesMade: () => parts.entries.mine(AUTHORITY_DOMAIN),
      setAside: parts.checking.setAside_,
      startFromOwn: (domain, base, record, published) => {
        parts.bases.checkpointBases_.set(domain, base)
        const own = { record, base }
        parts.earlier.startedOwn_.set(domain, { own, published })
      },
      publishedBase: domain => parts.earlier.publishedBase_(domain),
      ownBaseHolds: domain => parts.earlier.ownBaseHolds_(domain),
      holdEarlier: domain => parts.earlier.holdEarlier(domain),
      restoreOrderChanges: (...args) => { parts.givenUp.restoreOrderChanges_(...args) },
      restoreLanes: (...args) => parts.lanes.restoreLanes_(...args), readyOrders: () => parts.lanes.readyOrders_(),
      startLane: (domain, base) => parts.lanes.startLane_(domain, base),
      startVotes: (domain, throughMs) => parts.decisions.startVotes_(domain, throughMs),
      takeVotesMoved: () => { const moved = [...parts.refolding.votesMoved_]; parts.refolding.votesMoved_.clear(); return moved },
      store: parts.store,
      logId: parts.logId,
      get begins() { return parts.standing.begins_ },
      set begins(value) { parts.standing.begins_ = value },
      startAuthority: base => { parts.lanes.startAuthority_(base) },
      pseudonymSeeds: parts.keyring.pseudonymSeeds_,
      groupKeys: parts.keyring.groupKeys_,
      seatSecrets: parts.seatSecrets,
      keys: parts.keys,
      domainSpecs: parts.domains.specs_,
      entries: parts.entries,
      restoreRefusal: item => parts.rewriting.restoreRefusal_(item),
      noteUnsent: outbox => parts.own.noteUnsent_(outbox),
      takeMoved: (moved, loaded) => parts.own.takeMoved_(moved, loaded),
      restoreOwnWrite: (domain, entry, origin) => {
        if (commandTopics(entry).length > 0 && entry.by === parts.identity.id) parts.own.noteOwnWrite_(domain, entry.id, origin)
      },
      pendingOutbox: parts.outbox.pendingOutbox_,
      watchWriter: writer => parts.outbox.writers_?.watch(writer),
      disproved: parts.tables.disproved_,
      rebuildDomainEngine: (...args) => parts.folding.rebuildDomainEngine_(...args),
      // As an overturn here does: the kept folds took the claim now disproved
      dropFolds: domain => { parts.live.dropFolds_(domain); parts.saving.foldSnapshots_.delete(domain) },
      setGroupKey: (...args) => parts.keyring.setGroupKey(...args),
      get changeSource() { return session.#changeSource },
      set changeSource(value) { session.#changeSource = value },
      notifyChange: (...args) => this.notifyChange_(...args),
    }
  }
}

/** What `LogSession` hands on to `SessionLife`. */
export type SessionLifeCalls = Pick<SessionLife, 'onChange' | 'flush' | 'closed' | 'close' | 'onWritten' | 'keepLive' | 'keptLive' | 'syncFromStore'>
