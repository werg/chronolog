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
  readonly host: Pick<SessionHost, 'at' | 'host' | 'online' | 'otherHost'>
  readonly standing: Pick<SessionStanding, 'begins'>
  readonly claims: Pick<SessionClaims, 'derivations' | 'due' | 'ownBuilds'>
  readonly tables: Pick<SessionTables, 'answers' | 'derivationTables' | 'disproved' | 'latestAnswers'>
  readonly idle: Pick<SessionIdle, 'prefetcher'>
  readonly publishing: Pick<SessionPublishing, 'codeThere' | 'declaredContent'>
  readonly laws: Pick<SessionLaws, 'readyFor'>
  readonly keyring: Pick<SessionKeyring, 'groupKeys' | 'pendingLockboxStores' | 'pseudonymSeeds' | 'setGroupKey'>
  readonly copies: Pick<SessionCopies, 'restoreAdded'>
  readonly outbox: Pick<SessionOutbox, 'pendingOutbox' | 'publishPending' | 'writers'>
  readonly authority: Pick<SessionAuthority, 'view'>
  readonly bases: Pick<SessionBases, 'arriving' | 'checkpointBases' | 'keepPastCheckpoint'>
  readonly checking: Pick<SessionChecking, 'checking' | 'setAside'>
  readonly judging: Pick<SessionJudging, 'takeEntries'>
  readonly lanes: Pick<SessionBatchLanes, 'readyOrders' | 'restoreLanes' | 'startAuthority' | 'startLane'>
  readonly givenUp: Pick<SessionGivenUp, 'restoreOrderChanges'>
  readonly decisions: Pick<SessionDecisions, 'startVotes'>
  readonly own: Pick<SessionOwnWrites, 'noteOwnWrite' | 'noteUnsent' | 'takeMoved'>
  readonly rewriting: Pick<SessionRewriting, 'restoreRefusal'>
  readonly times: Pick<SessionTimes, 'running'>
  readonly work: Pick<SessionFoldWork, 'retries'>
  readonly folding: Pick<SessionFolding, 'domainLocks' | 'rebuildDomainEngine' | 'settledEngines' | 'shownFolds'>
  readonly live: Pick<SessionLiveFolds, 'dropFolds' | 'runs'>
  readonly saving: Pick<SessionFoldSaving, 'foldSnapshots' | 'foldingAnew' | 'saveFoldsWhole'>
  readonly earlier: Pick<SessionOwnBases, 'holdEarlier' | 'ownBaseHolds' | 'publishedBase' | 'startedOwn'>
  readonly refolding: Pick<SessionRefolding, 'deferredFoldDomains' | 'evidenceListeners' | 'votesMoved' | 'whileTaking'>
  readonly peers: Pick<SessionPeerAccess, 'peerCheckpoints' | 'peerFactListeners'>
  readonly domains: Pick<SessionDomains, 'engines' | 'specs'>
}

/** The session's own life: open, changed, flushed, closed. */
export class SessionLife {
  readonly #parts: SessionLifeParts

  constructor(parts: SessionLifeParts) {
    this.#parts = parts
  }

  restore(): Promise<void> {
    return restore(this.persistenceAccess)
  }

  readonly #changeListeners = new Set<(domains: readonly string[], source: LogChangeSource) => void>()
  #changeSource: LogChangeSource = 'local'

  /**
   * Call `listener` with the domains whose state changed and where the change came from (`store`:
   * taken from the device store another session wrote); returns the unsubscribe.
   */
  onChange(listener: (domains: readonly string[], source: LogChangeSource) => void): () => void {
    this.assertOpen()
    this.#changeListeners.add(listener)
    return () => this.#changeListeners.delete(listener)
  }

  notifyChange(domains: readonly string[]): void {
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
    this.assertOpen()
    await this.#parts.saving.saveFoldsWhole()
    // One that goes on is saved once it ends. Where others follow without a pause the last isn't waited for
    for (let i = 0; i < 3 && this.#parts.saving.foldingAnew.size + this.#parts.live.runs.size > 0; i++) {
      await Promise.all([...this.#parts.saving.foldingAnew.values(), ...[...this.#parts.live.runs.values()].map(run => run.over)])
      await this.#parts.saving.saveFoldsWhole()
    }
    await this.#parts.store?.flush()
  }

  closing: Promise<void> | null = null
  /** Branches `openBranch` handed out and not closed yet: `close` closes them. */
  readonly openBranches = new Set<SessionBranchEngine>()

  /** Whether `close` was called: every entry point then throws `SESSION_CLOSED`. */
  get closed(): boolean {
    return this.closing !== null
  }

  assertOpen(): void {
    if (this.closing !== null) throw sessionClosed()
  }

  /** `run()`, or a rejection once closed: for entry points that answer a promise without being `async`. */
  whileOpen<T>(run: () => Promise<T>): Promise<T> {
    return this.closing !== null ? Promise.reject(sessionClosed()) : run()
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
    if (this.closing !== null) return this.closing
    this.#parts.outbox.writers?.stopWatching()
    this.#parts.idle.prefetcher?.close()
    this.#parts.publishing.declaredContent.close()
    this.#parts.work.retries.close()
    this.#parts.claims.due.end()
    void this.#parts.checking.checking?.close()
    this.#parts.refolding.deferredFoldDomains.clear()
    if (this.#parts.claims.derivations !== null) {
      this.#parts.claims.derivations.clearWarmContinuationInstances?.()
    }
    this.#parts.members.close()
    for (const { end } of [...this.#parts.bases.arriving.values()]) end()
    this.closing = (async () => {
      // A write or peer ingest started before close is running from its call on (`startRunning`),
      // though it takes its domain's lock only later: a write once it is signed, with the turn's
      // other writes (`signAuthored`), an ingest once its entries are checked. Wait for every one,
      // then for whatever else holds a domain
      while (this.#parts.times.running.size > 0) await Promise.all([...this.#parts.times.running])
      while (this.#parts.folding.domainLocks.size > 0 || this.#parts.live.runs.size > 0) {
        await Promise.all([...this.#parts.folding.domainLocks.values(), ...[...this.#parts.live.runs.values()].map(r => r.over)])
      }
      if (this.#parts.keyring.pendingLockboxStores.size > 0) await Promise.all([...this.#parts.keyring.pendingLockboxStores])
      // This device's own folds are kept with its writes (`SessionFoldSaving.#saveFolds`), so a reopen folds only what is new
      await this.#parts.saving.saveFoldsWhole()
      // What was shown and is still being stored: the caller closes the store after this. Where it fails, that is said (`reportFault`), and the next page computes it again
      await this.#parts.modulePrograms?.options.cas.stored()
      for (const branch of [...this.openBranches]) branch.close()
      this.openBranches.clear()
      this.#parts.authorityRoots.close()
      this.#changeListeners.clear()
      this.#parts.refolding.evidenceListeners.clear()
      this.#parts.peers.peerFactListeners.clear()
      this.#parts.tables.derivationTables.clear()
      this.#parts.tables.answers.clear()
      this.#parts.tables.latestAnswers.clear()
      this.#parts.domains.engines.clear()
      this.#parts.folding.settledEngines.clear()
      this.#parts.folding.shownFolds.clear()
      this.#parts.states.close()
      try { await this.#parts.store?.close() } finally { this.#parts.outbox.writers?.release() }
    })()
    return this.closing
  }

  written: ((author: PrincipalId, request: string, atMs: number) => void) | null = null

  /** Tells `listener` of each entry that comes to be held here, by whom and for which request it is. */
  onWritten(listener: (author: PrincipalId, request: string, atMs: number) => void): void { this.written = listener }

  /** What this device played live on `topic` that the log doesn't have yet, kept beside the log (`openLiveTopic`). */
  keepLive(topic: string, kept: LiveKept): void { if (this.closing === null) this.#parts.store?.putLive(topic, kept) }
  async keptLive(topic: string): Promise<LiveKept | undefined> { return this.#parts.store?.live(topic) }

  /**
   * Take what other sessions over the same store wrote (a browser profile's sibling tabs): their
   * entries, group keys and settlements. Their outbox stays theirs to send while they are open; one
   * of the others sends what a closed one leaves. Returns the domains that changed, and notifies
   * change listeners about them.
   */
  syncFromStore(): Promise<readonly string[]> {
    const cas = this.#parts.modulePrograms?.options.cas
    if (cas !== undefined) void this.#parts.work.retries.look(async hash => await cas.get(hash, 'any', { cache: false }) !== null).catch(() => undefined)
    // It may bring entries of every domain, as a change of the authority does
    return this.whileOpen(() => this.#parts.refolding.whileTaking(AUTHORITY_DOMAIN, () => syncFromStore(this.persistenceAccess)))
  }

  async takeOutbox(writer: string): Promise<void> {
    const took = await this.whileOpen(() => this.#parts.refolding.whileTaking(AUTHORITY_DOMAIN, () => takeOutbox(this.persistenceAccess, writer)))
    // Offline, or refused for now: the writes stay queued for the next sync
    if (took && this.#parts.host.online && this.#parts.host.host !== null) await this.#parts.outbox.publishPending().catch(() => {})
  }

  #persistenceAccessView?: LogSessionPersistenceAccess

  get persistenceAccess(): LogSessionPersistenceAccess {
    if (this.#persistenceAccessView !== undefined) return this.#persistenceAccessView
    const parts = this.#parts
    const session = this
    return this.#persistenceAccessView = {
      readyFor: (entries, registers) => parts.laws.readyFor(entries, registers),
      states: parts.states, checkpointBases: parts.bases.checkpointBases, get serviceCursors() { return parts.host.at.cursors }, get voteCursors() { return parts.host.at.voteCursors },
      addedToRestored: added => { parts.copies.restoreAdded(added) },
      interpreterThere: there => { parts.publishing.codeThere({ interpreter: there }) },
      builtinsThere: there => { parts.publishing.codeThere({ builtins: there }) },
      get otherHost() { return parts.host.otherHost.host },
      readElsewhere: () => { parts.host.at.unmet = true },
      takeStoredVotes: async (domain, votes) => { if (votes.length > 0) await parts.entries.take(votesDomain(domain), votes, 'store') },
      peerCheckpoints: parts.peers.peerCheckpoints,
      foldSnapshots: parts.saving.foldSnapshots,
      ownBuilds: parts.claims.ownBuilds,
      keepPastCheckpoint: base => parts.bases.keepPastCheckpoint(base),
      takeStoredAuthority: async (entries, made = []) => {
        const gone = parts.entries.heedStore(AUTHORITY_DOMAIN, made, entries), { added } = await parts.judging.takeEntries(AUTHORITY_DOMAIN, entries, 'store')
        parts.entries.forget(AUTHORITY_DOMAIN, gone)
        for (const id of gone) parts.authority.view?.forget(id)
        return added.length + gone.length
      },
      changesMade: () => parts.entries.mine(AUTHORITY_DOMAIN),
      setAside: parts.checking.setAside,
      startFromOwn: (domain, base, record, published) => {
        parts.bases.checkpointBases.set(domain, base)
        const own = { record, base }
        parts.earlier.startedOwn.set(domain, { own, published })
      },
      publishedBase: domain => parts.earlier.publishedBase(domain),
      ownBaseHolds: domain => parts.earlier.ownBaseHolds(domain),
      holdEarlier: domain => parts.earlier.holdEarlier(domain),
      restoreOrderChanges: (...args) => { parts.givenUp.restoreOrderChanges(...args) },
      restoreLanes: (...args) => parts.lanes.restoreLanes(...args), readyOrders: () => parts.lanes.readyOrders(),
      startLane: (domain, base) => parts.lanes.startLane(domain, base),
      startVotes: (domain, throughMs) => parts.decisions.startVotes(domain, throughMs),
      takeVotesMoved: () => { const moved = [...parts.refolding.votesMoved]; parts.refolding.votesMoved.clear(); return moved },
      store: parts.store,
      logId: parts.logId,
      get begins() { return parts.standing.begins },
      set begins(value) { parts.standing.begins = value },
      startAuthority: base => { parts.lanes.startAuthority(base) },
      pseudonymSeeds: parts.keyring.pseudonymSeeds,
      groupKeys: parts.keyring.groupKeys,
      seatSecrets: parts.seatSecrets,
      keys: parts.keys,
      domainSpecs: parts.domains.specs,
      entries: parts.entries,
      restoreRefusal: item => parts.rewriting.restoreRefusal(item),
      noteUnsent: outbox => parts.own.noteUnsent(outbox),
      takeMoved: (moved, loaded) => parts.own.takeMoved(moved, loaded),
      restoreOwnWrite: (domain, entry, origin) => {
        if (commandTopics(entry).length > 0 && entry.by === parts.identity.id) parts.own.noteOwnWrite(domain, entry.id, origin)
      },
      pendingOutbox: parts.outbox.pendingOutbox,
      watchWriter: writer => parts.outbox.writers?.watch(writer),
      disproved: parts.tables.disproved,
      rebuildDomainEngine: (...args) => parts.folding.rebuildDomainEngine(...args),
      // As an overturn here does: the kept folds took the claim now disproved
      dropFolds: domain => { parts.live.dropFolds(domain); parts.saving.foldSnapshots.delete(domain) },
      setGroupKey: (...args) => parts.keyring.setGroupKey(...args),
      get changeSource() { return session.#changeSource },
      set changeSource(value) { session.#changeSource = value },
      notifyChange: (...args) => this.notifyChange(...args),
    }
  }
}

/** What `LogSession` hands on to `SessionLife`. */
export type SessionLifeCalls = Pick<SessionLife, 'onChange' | 'flush' | 'closed' | 'close' | 'onWritten' | 'keepLive' | 'keptLive' | 'syncFromStore'>
