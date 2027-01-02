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
  readonly host: Pick<SessionHost, 'firstHost_' | 'host' | 'online' | 'otherHost_'>
  readonly idle: Pick<SessionIdle, 'foregroundBusy' | 'savesData_' | 'storageFree_'>
  readonly laws: Pick<SessionLaws, 'readyFor_'>
  readonly keyring: Pick<SessionKeyring, 'groupKeys_' | 'setGroupKey'>
  readonly copies: Pick<SessionCopies, 'mayRestore_'>
  readonly outbox: Pick<SessionOutbox, 'pendingOutbox_'>
  readonly authority: Pick<SessionAuthority, 'historyListeners_' | 'lacksHistory_' | 'loadAuthorityHistory_' | 'pullAuthority_' | 'view_'>
  readonly bases: Pick<SessionBases, 'checkpointBases_' | 'holdForCheckpoint' | 'keepPastCheckpoint_'>
  readonly roots: Pick<SessionRoots, 'noteWrongRoot_' | 'rowsWithExports_' | 'stateAsOf_'>
  readonly judging: Pick<SessionJudging, 'prewarm_'>
  readonly lanes: Pick<SessionBatchLanes, 'startLane_'>
  readonly decisions: Pick<SessionDecisions, 'startVotes_'>
  readonly status: Pick<SessionStatus, 'finality'>
  readonly work: Pick<SessionFoldWork, 'interrupted_'>
  readonly folding: Pick<SessionFolding, 'rebuildDomainEngine_' | 'rebuildDomainEngineNow_' | 'settledHistory_' | 'withDomainLock_'>
  readonly live: Pick<SessionLiveFolds, 'dropFolds_'>
  readonly saving: Pick<SessionFoldSaving, 'captureFold_' | 'foldSaved_' | 'foldSnapshots_' | 'saveFoldsWhole_'>
  readonly earlier: Pick<SessionOwnBases, 'holding_' | 'makeOwnBase_' | 'ownBaseHolds_' | 'ownBases_' | 'publishedBase_' | 'startedOwn_'>
  readonly sync: Pick<SessionSyncing, 'pull_' | 'pullDomain_'>
  readonly domains: Pick<SessionDomains, 'specOf_' | 'specs_'>
  readonly life: Pick<SessionLife, 'close' | 'closing_' | 'flush' | 'notifyChange_' | 'restore_' | 'whileOpen_'>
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
  checking_: Pick<SessionLife, 'close'> | null = null
  readonly historySeen_ = { undecidedAtMs: Number.NEGATIVE_INFINITY }

  get historyAccess_(): AuthorityHistoryAccess {
    const parts = this.#parts
    return {
      get host() { return parts.host.host }, logId: parts.logId, keyOf: parts.keyOf, keys: parts.keys, signersKeys: entries => parts.peers.signersKeys(entries),
      genesis: parts.genesis, seen: this.historySeen_, bases: parts.bases.checkpointBases_, domains: parts.domains.specs_, entries: parts.entries, store: parts.store,
      view: () => parts.authority.view_,
      rights: () => parts.domains.specOf_(AUTHORITY_DOMAIN)!,
      online: () => parts.host.online,
      closing: () => parts.life.closing_ !== null,
      pull: from => parts.sync.pull_(AUTHORITY_DOMAIN, from),
      prewarm: (checks, priority) => parts.judging.prewarm_(checks, priority),
      readyFor: entries => parts.laws.readyFor_(entries),
      lacksHistory: domain => parts.authority.lacksHistory_(domain),
      interrupted: domain => parts.work.interrupted_.has(domain),
      historyRead: lacked => {
        for (const listener of [...parts.authority.historyListeners_]) {
          try { listener() } catch { /* a listener's failure is its own */ }
        }
        // What they went on without is here: what waited is folded in, and they are decided. Nothing
        // waits for this here: whoever holds a domain may be waiting for the history
        if (lacked.length > 0) void Promise.all(lacked.map(d => parts.folding.rebuildDomainEngine_(d))).then(() => { parts.life.notifyChange_(lacked) }).catch(() => undefined)
      },
      alone: () => {
        const modules = parts.modulePrograms?.options
        const alone = parts.another({
          logId: parts.logId, identity: parts.identity, host: parts.host.host, genesis: parts.genesis, now: parts.now, idlePrefetch: false,
          ...(modules !== undefined ? { modules: { cas: modules.cas, sandbox: modules.sandbox } } : {}),
          ...(parts.finalityJets !== undefined ? { finalityJets: parts.finalityJets } : {}),
        }, { rulesAlone: true })
        return {
          take: (entries, options) => alone.judging.takeEntries_(AUTHORITY_DOMAIN, entries, 'peer', options),
          takeVotes: (entries, options) => alone.judging.takeVotes_(AUTHORITY_DOMAIN, entries, 'peer', options),
          pull: () => alone.authority.pullAuthority_(),
          view: () => alone.authority.ensureAuthorityView_(),
          decided: () => alone.decisions.decide_(AUTHORITY_DOMAIN),
          close: () => alone.life.close(),
        }
      },
    }
  }

  /** Up to how many entries it reads to check a state (`checkBases`). Under more, the signatures stand. */
  checkEntries = Number.POSITIVE_INFINITY
  /** The domains whose own reading goes on behind the state they show, and how many entries it had when that state came (`LogSessionStore.setAside`). */
  readonly setAside_ = new Map<string, number>()

  /**
   * The states taken on others' signatures alone that this device means to check, and how many entries it has to read for each. Of the authority a device that
   * governs the log reads all, however much it is: it would be the one to give a new host the log.
   */
  #unchecked(): { readonly domain: string; readonly base: LogBase; readonly entries: number }[] {
    return [...this.#parts.bases.checkpointBases_].flatMap(([domain, base]) => {
      const entries = Math.max(1, (base.authority?.entryCount ?? base.log.count) - (this.setAside_.get(domain) ?? 0))
      const checks = entries <= this.checkEntries || (domain === AUTHORITY_DOMAIN && this.checkEntries > 0 && this.#parts.store !== null && this.#parts.copies.mayRestore_())
      return base.signedBy === undefined || this.#basesSeen.has(base) || !checks ? [] : [{ domain, base, entries }]
    })
  }

  /** How many entries `checkBases` would read, or 0 with nothing left to check. */
  entriesUnchecked(): number { return this.#unchecked().reduce((sum, { entries }) => sum + entries, 0) }

  /** Keep how far this device's own reading of `domain` has got, before a state through `throughMs` that others signed takes its place. */
  setAsideFor_(domain: string, throughMs: number): void {
    const start = this.#parts.bases.checkpointBases_.get(domain), published = this.#parts.earlier.publishedBase_(domain)
    if (this.#parts.store === null || this.setAside_.has(domain)) return
    // It started from such a state itself, and hasn't checked that one yet: the own reading begins with the log
    if (published?.signedBy !== undefined && !this.#basesSeen.has(published) && published.log.count <= this.checkEntries) return
    const { finalCount } = this.#parts.status.finality(domain)
    this.setAside_.set(domain, finalCount)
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
    if (this.checking_ !== null || this.#parts.host.host === null || states.length === 0) return
    perfCount('session.base.checked', states.length)
    // The authority's own history shows it, also where the votes that decided it are not given
    const authority = states.find(({ domain }) => domain === AUTHORITY_DOMAIN)
    if (authority !== undefined) {
      await this.#parts.authority.loadAuthorityHistory_()
      if (this.#parts.bases.checkpointBases_.get(AUTHORITY_DOMAIN) !== authority.base) return
      const own = unsigned(authority.base)
      this.#parts.bases.checkpointBases_.set(AUTHORITY_DOMAIN, own)
      this.#parts.store?.putCheckpointBase(AUTHORITY_DOMAIN, checkpointBaseRecord(own))
    }
    // Each piece in a session of its own: however long the history is, no more of it is in memory at once
    const { readOn } = await import('./own-reading.js')
    while (this.checking_ === null && this.#parts.life.closing_ === null && await readOn(this.ownReading_)) { /* The next piece */ }
  }

  /** Where the device has little room left, the entries go that it keeps for others alone (`leaveHistory`). */
  async makeRoom(): Promise<void> {
    if (this.#parts.store !== null && this.#parts.earlier.startedOwn_.size > 0) await this.#parts.life.whileOpen_(async () => (await import('./own-reading.js')).makeRoom(this.ownReading_))
  }

  /** What own-reading.ts works on, which only loads when there is something to check. */
  readonly ownReading_: OwnReadingAccess = {
    setAside: this.setAside_, basesSeen: this.#basesSeen,
    host: () => this.#parts.host.host,
    logId: () => this.#parts.logId,
    peerDomains: () => this.#parts.peers.peerDomains(),
    holdForCheckpoint: domain => { this.#parts.bases.holdForCheckpoint(domain, true) },
    setGroupKey: (...args) => { this.#parts.keyring.setGroupKey(...args) },
    flush: () => this.#parts.life.flush(),
    close: () => this.#parts.life.close(),
    unchecked: () => this.#unchecked(),
    own: () => ({ bytes: this.#parts.bytes, store: this.#parts.store, checkpointBases: this.#parts.bases.checkpointBases_, startedOwn: this.#parts.earlier.startedOwn_, ownBases: this.#parts.earlier.ownBases_, groupKeys: this.#parts.keyring.groupKeys_, settledHistory: this.#parts.folding.settledHistory_, closing: this.#parts.life.closing_ !== null, holding: this.#parts.earlier.holding_ }),
    open: (host, store, piece) => {
      const modules = this.#parts.modulePrograms?.options
      const { otherHost_: otherHost, firstHost_: firstHost } = this.#parts.host, moved = otherHost.host !== undefined
      const alone = this.#parts.another({
        logId: this.#parts.logId, identity: this.#parts.identity, host: moved ? firstHost : host, genesis: this.#parts.genesis, now: this.#parts.now, idlePrefetch: false,
        ...(store === undefined ? {} : { store }), ...(modules === undefined ? {} : { modules: { cas: modules.cas, sandbox: modules.sandbox } }), ...(this.#parts.finalityJets === undefined ? {} : { finalityJets: this.#parts.finalityJets }),
      // Its places in the store say which host they are of, like this one's
      }, { piece, ...(moved ? { readAt: host } : {}) })
      this.checking_ = alone.life
      return alone.checking.ownReading_
    },
    closed: () => { this.checking_ = null },
    start: async () => { await this.#parts.life.restore_(); await this.#parts.members.loaded() },
    pull: async domain => { await (domain === undefined ? this.#parts.authority.pullAuthority_() : this.#parts.sync.pullDomain_(domain)) },
    waits: () => this.#parts.life.closing_ !== null ? 'closed' : this.#parts.idle.savesData_() ? 'saves data' : this.#parts.idle.foregroundBusy || this.#parts.outbox.pendingOutbox_.length > 0,
    storageFree: () => this.#parts.idle.storageFree_(),
    locked: (domain, run) => this.#parts.folding.withDomainLock_(domain, run),
    ownBaseHolds: domain => this.#parts.earlier.ownBaseHolds_(domain),
    stateAsOf: (...args) => this.#parts.roots.stateAsOf_(...args),
    rowsWithExports: (...args) => this.#parts.roots.rowsWithExports_(...args),
    makeOwnBase: (...args) => this.#parts.earlier.makeOwnBase_(...args),
    noteWrongRoot: wrong => { this.#parts.roots.noteWrongRoot_(wrong) },
    keepPast: base => { this.#parts.bases.keepPastCheckpoint_(base) },
    refold: async (domain, base) => {
      this.#parts.live.dropFolds_(domain)
      this.#parts.saving.foldSnapshots_.delete(domain)
      this.#parts.store?.dropFoldSnapshot(domain)
      this.#parts.decisions.startVotes_(domain, base.throughMs)
      this.#parts.lanes.startLane_(domain, base)
      await this.#parts.folding.rebuildDomainEngineNow_(domain)
    },
    saveFold: async domain => { this.#parts.saving.foldSaved_.delete(domain); this.#parts.saving.captureFold_(domain); await this.#parts.saving.saveFoldsWhole_() },
  }
}

/** What `LogSession` hands on to `SessionChecking`. */
export type SessionCheckingCalls = Pick<SessionChecking, 'checkEntries' | 'entriesUnchecked' | 'checkBases' | 'makeRoom'>
