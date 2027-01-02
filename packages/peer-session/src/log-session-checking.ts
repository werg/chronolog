import type { SessionPeerAccess } from './log-session-peer-access.js'
import { perfCount } from '@chronolog/canonical'
import type { AuthorityHistoryAccess } from './authority-history.js'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import { checkpointBaseRecord, type LogBase, unsigned } from './log-session-checkpoint-format.js'
import type { SessionCopies } from './log-session-copies.js'
import type { SessionDecisions } from './log-session-decisions.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFoldSaving } from './log-session-fold-saving.js'
import type { SessionFoldWork } from './log-session-fold-work.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionIdle } from './log-session-idle.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionKeyring } from './log-session-keyring.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLaws } from './log-session-laws.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionOutbox } from './log-session-outbox.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionRoots } from './log-session-roots.js'
import type { SessionStatus } from './log-session-status.js'
import { loadAfter, type LogCheckpointBase } from './log-session-store.js'
import type { SessionSyncing } from './log-session-syncing.js'
import type { OwnReadingAccess } from './own-reading.js'

/** What `SessionChecking` uses of the session. */
export interface SessionCheckingParts extends Pick<SessionBase, 'another' | 'bytes' | 'entries' | 'finalityJets' | 'genesis' | 'identity' | 'keyOf' | 'keys' | 'logId' | 'members' | 'modulePrograms' | 'now' | 'store'> {
  readonly peers: Pick<SessionPeerAccess, 'peerDomains' | 'signersKeys'>
  readonly host: Pick<SessionHost, 'firstHost' | 'host' | 'online' | 'otherHost'>
  readonly idle: Pick<SessionIdle, 'foregroundBusy' | 'savesData' | 'storageFree'>
  readonly laws: Pick<SessionLaws, 'readyFor'>
  readonly keyring: Pick<SessionKeyring, 'groupKeys' | 'setGroupKey'>
  readonly copies: Pick<SessionCopies, 'mayRestore'>
  readonly outbox: Pick<SessionOutbox, 'pendingOutbox'>
  readonly authority: Pick<SessionAuthority, 'historyListeners' | 'lacksHistory' | 'loadAuthorityHistory' | 'pullAuthority' | 'view'>
  readonly bases: Pick<SessionBases, 'checkpointBases' | 'holdForCheckpoint' | 'keepPastCheckpoint'>
  readonly roots: Pick<SessionRoots, 'noteWrongRoot' | 'rowsWithExports' | 'stateAsOf'>
  readonly judging: Pick<SessionJudging, 'prewarm'>
  readonly lanes: Pick<SessionBatchLanes, 'startLane'>
  readonly decisions: Pick<SessionDecisions, 'startVotes'>
  readonly status: Pick<SessionStatus, 'finality'>
  readonly work: Pick<SessionFoldWork, 'interrupted'>
  readonly folding: Pick<SessionFolding, 'rebuildDomainEngine' | 'rebuildDomainEngineNow' | 'settledHistory' | 'withDomainLock'>
  readonly live: Pick<SessionLiveFolds, 'dropFolds'>
  readonly saving: Pick<SessionFoldSaving, 'captureFold' | 'foldSaved' | 'foldSnapshots' | 'saveFoldsWhole'>
  readonly earlier: Pick<SessionOwnBases, 'holding' | 'makeOwnBase' | 'ownBaseHolds' | 'ownBases' | 'publishedBase' | 'startedOwn'>
  readonly sync: Pick<SessionSyncing, 'pull' | 'pullDomain'>
  readonly domains: Pick<SessionDomains, 'specOf' | 'specs'>
  readonly life: Pick<SessionLife, 'close' | 'closing' | 'flush' | 'notifyChange' | 'restore' | 'whileOpen'>
}

/** Checking by the entries what this device took on others' signatures. */
export class SessionChecking {
  readonly #parts: SessionCheckingParts

  constructor(parts: SessionCheckingParts) {
    this.#parts = parts
  }

  /** The states taken on others' signatures that were looked at (`checkBases`). */
  readonly #basesSeen = new WeakSet<LogCheckpointBase>()
  /** The session that reads the log over again (`checkBases`). */
  checking: Pick<SessionLife, 'close'> | null = null
  readonly historySeen = { undecidedAtMs: Number.NEGATIVE_INFINITY }

  get historyAccess(): AuthorityHistoryAccess {
    const parts = this.#parts
    return {
      get host() { return parts.host.host }, logId: parts.logId, keyOf: parts.keyOf, keys: parts.keys, signersKeys: entries => parts.peers.signersKeys(entries),
      genesis: parts.genesis, seen: this.historySeen, bases: parts.bases.checkpointBases, domains: parts.domains.specs, entries: parts.entries, store: parts.store,
      view: () => parts.authority.view,
      rights: () => parts.domains.specOf(AUTHORITY_DOMAIN)!,
      online: () => parts.host.online,
      closing: () => parts.life.closing !== null,
      pull: from => parts.sync.pull(AUTHORITY_DOMAIN, from),
      prewarm: (checks, priority) => parts.judging.prewarm(checks, priority),
      readyFor: entries => parts.laws.readyFor(entries),
      lacksHistory: domain => parts.authority.lacksHistory(domain),
      interrupted: domain => parts.work.interrupted.has(domain),
      historyRead: lacked => {
        for (const listener of [...parts.authority.historyListeners]) {
          try { listener() } catch { /* a listener's failure is its own */ }
        }
        // What they went on without is here: what waited is folded in, and they are decided. Nothing
        // waits for this here: whoever holds a domain may be waiting for the history
        if (lacked.length > 0) void Promise.all(lacked.map(d => parts.folding.rebuildDomainEngine(d))).then(() => { parts.life.notifyChange(lacked) }).catch(() => undefined)
      },
      alone: () => {
        const modules = parts.modulePrograms?.options
        const alone = parts.another({
          logId: parts.logId, identity: parts.identity, host: parts.host.host, genesis: parts.genesis, now: parts.now, idlePrefetch: false,
          ...(modules !== undefined ? { modules: { cas: modules.cas, sandbox: modules.sandbox } } : {}),
          ...(parts.finalityJets !== undefined ? { finalityJets: parts.finalityJets } : {}),
        }, { rulesAlone: true })
        return {
          take: (entries, options) => alone.judging.takeEntries(AUTHORITY_DOMAIN, entries, 'peer', options),
          takeVotes: (entries, options) => alone.judging.takeVotes(AUTHORITY_DOMAIN, entries, 'peer', options),
          pull: () => alone.authority.pullAuthority(),
          view: () => alone.authority.ensureAuthorityView(),
          decided: () => alone.decisions.decide(AUTHORITY_DOMAIN),
          close: () => alone.life.close(),
        }
      },
    }
  }

  /** Up to how many entries it reads to check a state (`checkBases`). Under more, the signatures stand. */
  checkEntries = Number.POSITIVE_INFINITY
  /** The domains whose own reading goes on behind the state they show, and how many entries it had when that state came (`LogSessionStore.setAside`). */
  readonly setAside = new Map<string, number>()

  /**
   * The states taken on others' signatures alone that this device means to check, and how many entries it has to read for each. Of the authority a device that
   * governs the log reads all, however much it is: it would be the one to give a new host the log.
   */
  #unchecked(): { readonly domain: string; readonly base: LogBase; readonly entries: number }[] {
    return [...this.#parts.bases.checkpointBases].flatMap(([domain, base]) => {
      const entries = Math.max(1, (base.authority?.entryCount ?? base.log.count) - (this.setAside.get(domain) ?? 0))
      const checks = entries <= this.checkEntries || (domain === AUTHORITY_DOMAIN && this.checkEntries > 0 && this.#parts.store !== null && this.#parts.copies.mayRestore())
      return base.signedBy === undefined || this.#basesSeen.has(base) || !checks ? [] : [{ domain, base, entries }]
    })
  }

  /** How many entries `checkBases` would read, or 0 with nothing left to check. */
  entriesUnchecked(): number { return this.#unchecked().reduce((sum, { entries }) => sum + entries, 0) }

  /** Keep how far this device's own reading of `domain` has got, before a state through `throughMs` that others signed takes its place. */
  setAsideFor(domain: string, throughMs: number): void {
    const start = this.#parts.bases.checkpointBases.get(domain), published = this.#parts.earlier.publishedBase(domain)
    if (this.#parts.store === null || this.setAside.has(domain)) return
    // It started from such a state itself, and hasn't checked that one yet: the own reading begins with the log
    if (published?.signedBy !== undefined && !this.#basesSeen.has(published) && published.log.count <= this.checkEntries) return
    const { finalCount } = this.#parts.status.finality(domain)
    this.setAside.set(domain, finalCount)
    this.#parts.store.setAside(domain, start && loadAfter(start), throughMs, finalCount)
  }

  /**
   * Check the states that this device took on others' signatures, by the entries: a session of its own goes on where this device's own reading
   * stood (from the log's start where there was none), a piece at a time and only while nothing else goes on. What it reads stays in the store,
   * so it goes on from there after the app was closed. A state that comes out as it was signed is from then on this device's own word, and
   * the entries under it are here for whoever asks (`holdEarlier`). If another comes out, those who signed lied (`wrongRoots`), and this
   * device goes on from what the entries give. No verdict where the service doesn't have all of the entries any more, or a key
   * is missing here: then the signatures are all there is. Nothing waits for this, and it looks once at each.
   */
  async checkBases(): Promise<void> {
    const states = this.#unchecked()
    if (this.checking !== null || this.#parts.host.host === null || states.length === 0) return
    perfCount('session.base.checked', states.length)
    // The authority's own history shows it, also where the votes that decided it are not given
    const authority = states.find(({ domain }) => domain === AUTHORITY_DOMAIN)
    if (authority !== undefined) {
      await this.#parts.authority.loadAuthorityHistory()
      if (this.#parts.bases.checkpointBases.get(AUTHORITY_DOMAIN) !== authority.base) return
      const own = unsigned(authority.base)
      this.#parts.bases.checkpointBases.set(AUTHORITY_DOMAIN, own)
      this.#parts.store?.putCheckpointBase(AUTHORITY_DOMAIN, checkpointBaseRecord(own))
    }
    // Each piece in a session of its own: however long the history is, no more of it is in memory at once
    const { readOn } = await import('./own-reading.js')
    while (this.checking === null && this.#parts.life.closing === null && await readOn(this.ownReading)) { /* The next piece */ }
  }

  /** Where the device has little room left, the entries go that it keeps for others alone (`leaveHistory`). */
  async makeRoom(): Promise<void> {
    if (this.#parts.store !== null && this.#parts.earlier.startedOwn.size > 0) await this.#parts.life.whileOpen(async () => (await import('./own-reading.js')).makeRoom(this.ownReading))
  }

  /** What own-reading.ts works on, which only loads when there is something to check. */
  readonly ownReading: OwnReadingAccess = {
    setAside: this.setAside, basesSeen: this.#basesSeen,
    host: () => this.#parts.host.host,
    logId: () => this.#parts.logId,
    peerDomains: () => this.#parts.peers.peerDomains(),
    holdForCheckpoint: domain => { this.#parts.bases.holdForCheckpoint(domain, true) },
    setGroupKey: (...args) => { this.#parts.keyring.setGroupKey(...args) },
    flush: () => this.#parts.life.flush(),
    close: () => this.#parts.life.close(),
    unchecked: () => this.#unchecked(),
    own: () => ({ bytes: this.#parts.bytes, store: this.#parts.store, checkpointBases: this.#parts.bases.checkpointBases, startedOwn: this.#parts.earlier.startedOwn, ownBases: this.#parts.earlier.ownBases, groupKeys: this.#parts.keyring.groupKeys, settledHistory: this.#parts.folding.settledHistory, closing: this.#parts.life.closing !== null, holding: this.#parts.earlier.holding }),
    open: (host, store, piece) => {
      const modules = this.#parts.modulePrograms?.options
      const { otherHost, firstHost } = this.#parts.host, moved = otherHost.host !== undefined
      const alone = this.#parts.another({
        logId: this.#parts.logId, identity: this.#parts.identity, host: moved ? firstHost : host, genesis: this.#parts.genesis, now: this.#parts.now, idlePrefetch: false,
        ...(store === undefined ? {} : { store }), ...(modules === undefined ? {} : { modules: { cas: modules.cas, sandbox: modules.sandbox } }), ...(this.#parts.finalityJets === undefined ? {} : { finalityJets: this.#parts.finalityJets }),
      // Its places in the store say which host they are of, like this one's
      }, { piece, ...(moved ? { readAt: host } : {}) })
      this.checking = alone.life
      return alone.checking.ownReading
    },
    closed: () => { this.checking = null },
    start: async () => { await this.#parts.life.restore(); await this.#parts.members.loaded() },
    pull: async domain => { await (domain === undefined ? this.#parts.authority.pullAuthority() : this.#parts.sync.pullDomain(domain)) },
    waits: () => this.#parts.life.closing !== null ? 'closed' : this.#parts.idle.savesData() ? 'saves data' : this.#parts.idle.foregroundBusy || this.#parts.outbox.pendingOutbox.length > 0,
    storageFree: () => this.#parts.idle.storageFree(),
    locked: (domain, run) => this.#parts.folding.withDomainLock(domain, run),
    ownBaseHolds: domain => this.#parts.earlier.ownBaseHolds(domain),
    stateAsOf: (...args) => this.#parts.roots.stateAsOf(...args),
    rowsWithExports: (...args) => this.#parts.roots.rowsWithExports(...args),
    makeOwnBase: (...args) => this.#parts.earlier.makeOwnBase(...args),
    noteWrongRoot: wrong => { this.#parts.roots.noteWrongRoot(wrong) },
    keepPast: base => { this.#parts.bases.keepPastCheckpoint(base) },
    refold: async (domain, base) => {
      this.#parts.live.dropFolds(domain)
      this.#parts.saving.foldSnapshots.delete(domain)
      this.#parts.store?.dropFoldSnapshot(domain)
      this.#parts.decisions.startVotes(domain, base.throughMs)
      this.#parts.lanes.startLane(domain, base)
      await this.#parts.folding.rebuildDomainEngineNow(domain)
    },
    saveFold: async domain => { this.#parts.saving.foldSaved.delete(domain); this.#parts.saving.captureFold(domain); await this.#parts.saving.saveFoldsWhole() },
  }
}

/** What `LogSession` hands on to `SessionChecking`. */
export type SessionCheckingCalls = Pick<SessionChecking, 'checkEntries' | 'entriesUnchecked' | 'checkBases' | 'makeRoom'>
