import { throwHostFault } from '@chronolog/crypto'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { mayRestore } from './authority-asked.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionDecisions } from './log-session-decisions.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFolding } from './log-session-folding.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import type { LogHistoryExport, LogHistoryRequest } from './log-session-history.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionKeyring } from './log-session-keyring.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import { recovery } from './log-session-later.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionOutbox } from './log-session-outbox.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPublishing } from './log-session-publishing.js'
import type { LogSessionRecoveryAccess } from './log-session-recovery.js'
import type { SessionStanding } from './log-session-standing.js'
import type { AddedToRestored } from './log-session-store.js'

/** What `SessionCopies` uses of the session. */
export interface SessionCopiesParts extends Pick<SessionBase, 'entries' | 'genesis' | 'identity' | 'keyOf' | 'logId' | 'modulePrograms' | 'store'> {
  readonly host: Pick<SessionHost, 'at_' | 'host' | 'hostNow_' | 'otherHost_' | 'readRequest_' | 'request_' | 'syncClock_' | 'withHostClock_'>
  readonly standing: Pick<SessionStanding, 'toldOutside_'>
  readonly publishing: Pick<SessionPublishing, 'mayLackCode_' | 'publishContent'>
  readonly keyring: Pick<SessionKeyring, 'groupKeys_' | 'pseudonymSeeds_' | 'storeLockboxes'>
  readonly outbox: Pick<SessionOutbox, 'handOut_'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly bases: Pick<SessionBases, 'awaited_' | 'checkpointBases_' | 'finishCheckpoints' | 'keepBundle_' | 'madeCheckpoints_'>
  readonly judging: Pick<SessionJudging, 'contentGone' | 'takeEntries_' | 'takeVotes_'>
  readonly lanes: Pick<SessionBatchLanes, 'pullCertificatesOf_'>
  readonly decisions: Pick<SessionDecisions, 'decide_'>
  readonly folding: Pick<SessionFolding, 'rebuildDomainEngine_'>
  readonly earlier: Pick<SessionOwnBases, 'holdFact' | 'publishedBase_'>
  readonly domains: Pick<SessionDomains, 'allDomains_' | 'specs_'>
  readonly life: Pick<SessionLife, 'whileOpen_'>
}

/** Giving the log to a host that lacks it, and taking along what only this device has. */
export class SessionCopies {
  readonly #parts: SessionCopiesParts

  constructor(parts: SessionCopiesParts) {
    this.#parts = parts
  }

  /**
   * Whether this device can give its service back a log it lost: it holds the authority from the genesis, by which it may (`mayRestore`),
   * and of each other domain everything, or everything since the signed state it started from. Nothing proves that it is complete.
   */
  get canRestoreHost(): boolean {
    return this.#unrestorable() === null && this.mayRestore_()
  }

  /** Whether the log's whole history lies in this device's store, as far as it knows of any. */
  get holdsHistory(): boolean { return this.#unrestorable() === null && [...this.#parts.domains.specs_.keys()].every(domain => this.#since(domain) === -1) }

  mayRestore_(): boolean {
    const view = this.#parts.authority.view_
    return view !== null && mayRestore(authorityGenesisOf(this.#parts.genesis), view.latest().registers, this.#parts.identity.id, this.#parts.host.hostNow_())
  }

  /** From when on this device has all of `domain` (`CopiesCompared.since`): later than this, or from the beginning (-1). Null where its history has a gap. */
  #since(domain: string): number | null {
    return this.#parts.host.at_.prunedBehind.has(domain) ? null : domain === AUTHORITY_DOMAIN && this.#rightsWhole ? -1 : this.#parts.earlier.publishedBase_(domain)?.throughMs ?? -1
  }

  /** A host has `domain` only from `since` on. Whether this device has all that counts before; if not, it starts again from a checkpoint (`prunedBehind`). */
  reaches_(domain: string, since: number): boolean {
    if (since <= Math.max(this.#parts.bases.checkpointBases_.get(domain)?.throughMs ?? -1, this.#parts.decisions.decide_(domain)?.finalThroughMs ?? -1)) return true
    this.#parts.host.at_.prunedBehind.add(domain)
    return false
  }

  #unrestorable(): string | null {
    if (this.#parts.store === null) return 'no device store keeps the history'
    for (const domain of this.#parts.domains.allDomains_()) {
      if (this.#parts.host.at_.prunedBehind.has(domain)) return `${domain}: behind what its host keeps`
      if (domain === AUTHORITY_DOMAIN && !this.#rightsWhole) return `${domain}: its history isn't here`
      if (this.#parts.entries.unread(domain) !== undefined) return `${domain}: waiting for a key`
    }
    return null
  }

  /** Export the locally held signed entries and notary receipts, by time range or entry id. Sealed entries named by id disclose their plaintext. */
  exportHistory(request: LogHistoryRequest): Promise<LogHistoryExport> {
    return this.#parts.life.whileOpen_(async () => (await recovery()).exportHistory(this.recoveryAccess_, request))
  }

  /** Restore the locally held verified entries onto a service with the genesis notary key. Checkpoints, other recipients’ lockboxes and exported views are not reconstructed. */
  restoreHost(): Promise<{ readonly restored: boolean; readonly entries: number; readonly lockboxes: number }> {
    return this.#parts.life.whileOpen_(async () => (await recovery()).restoreHost(this.recoveryAccess_))
  }

  #added: AddedToRestored | null = null

  restoreAdded_(added: AddedToRestored | null): void { this.#added = added }

  /** The service got this log back from a device and signs nothing in it, so nothing new becomes final: the name of its store (`StoredLogMeta.store`), or null. */
  get hostRestored(): string | null { return this.#parts.standing.toldOutside_ === null ? this.#parts.host.at_.restored : this.#parts.standing.toldOutside_.restored ?? null }

  /** Whether this device still has to compare what it holds with the restored log its service has (`addToRestored`). */
  get owesRestored(): boolean { return this.#parts.host.at_.owed !== null || this.#owesCopy }
  get #owesCopy(): boolean { return this.hostRestored !== null && this.#parts.store !== null && this.#added?.store !== this.hostRestored }

  /** Of the entries held here, how many the service lost with its log and isn't known to have again. */
  get onlyHere(): number { return this.#added?.onlyHere ?? 0 }

  /** Whether the service stored entries since this device last counted what it lacks: those may be among them, new to this device or not. */
  get onlyHereMoved(): boolean { return this.onlyHere > 0 && this.#countedAt !== this.#cursorsNow() }

  #countedAt = ''
  #cursorsNow(): string { return JSON.stringify([...this.#parts.host.at_.cursors]) }

  /**
   * Give a log that its service got back from another copy (`hostRestored`) what this device has beyond it. One that
   * governs the log gives all it holds, whoever wrote it, also where that copy doesn't know this device yet; any other
   * member its own entries. `onlyHere` says what the service lacks still.
   */
  addToRestored(): Promise<void> {
    return this.#parts.life.whileOpen_(async () => {
      const store = this.hostRestored
      if (store === null && this.#parts.host.at_.owed === null) return
      if (this.#parts.host.at_.met && this.#parts.host.at_.owed === null) { this.#noteAdded({ store: store!, onlyHere: 0 }); return }
      if (!await (await recovery()).addToRestored(this.recoveryAccess_)) return
      this.#parts.host.at_.owed = null
      this.#noteAdded({ store: store ?? '', onlyHere: this.onlyHere })
    })
  }

  #noteAdded(added: AddedToRestored): void {
    this.#added = added
    this.#countedAt = this.#cursorsNow()
    this.#parts.store?.putAddedToRestored(added)
  }

  /** Whether all of the authority is here, the votes on it too: its history is read with them, and shows that the state is right (`checkBases`). Only then can this device give the log to a host that has nothing of it. */
  get #rightsWhole(): boolean { return this.#parts.bases.checkpointBases_.get(AUTHORITY_DOMAIN)?.signedBy === undefined }

  #recoveryAccessView?: LogSessionRecoveryAccess

  get recoveryAccess_(): LogSessionRecoveryAccess {
    if (this.#recoveryAccessView !== undefined) return this.#recoveryAccessView
    const parts = this.#parts
    return this.#recoveryAccessView = {
      store: parts.store,
      cas: parts.modulePrograms?.options.cas,
      get hostHolds() { return parts.host.at_.holds },
      publishContent: roots => parts.publishing.publishContent(roots),
      holdFact: id => parts.earlier.holdFact(id),
      genesis: parts.genesis,
      get host() { return parts.host.host },
      domainSpecs: parts.domains.specs_,
      entries: parts.entries,
      logId: parts.logId,
      keyOf: parts.keyOf,
      handOut: (...args) => parts.outbox.handOut_(...args),
      unrestorable: (...args) => this.#unrestorable(...args),
      mayRestore: () => this.mayRestore_(),
      since: domain => this.#since(domain),
      heldForCheckpoint: domain => parts.bases.awaited_.has(domain),
      reaches: (domain, since) => this.reaches_(domain, since),
      publishedBase: domain => parts.earlier.publishedBase_(domain),
      startless: domain => parts.host.at_.startless.has(domain),
      keepBundle: async (domain, bytes) => await parts.bases.keepBundle_?.(domain, bytes) ?? null,
      offerCheckpoint: async (said, state) => {
        parts.bases.madeCheckpoints_.set(said.domain, { said, state, whole: true })
        await parts.bases.finishCheckpoints().catch((error: unknown) => { throwHostFault(error) })
      },
      owe: owed => {
        parts.host.at_.owed = Object.keys(owed.since).length > 0 || [...owed.lacked.values()].some(names => names.size > 0) ? owed : null
        // One that lacks entries may lack that too
        if (parts.host.at_.owed !== null) parts.publishing.mayLackCode_()
      },
      owed: () => parts.host.at_.owed,
      takeFrom: async (domain, next, entries, votes) => {
        const { stopped } = entries === null ? { stopped: false } : await parts.judging.takeEntries_(domain, entries.entries, 'service', { keys: entries.keys })
        if (votes !== null) await parts.judging.takeVotes_(domain, votes.entries, 'service', { keys: votes.keys })
        // One that stopped waits for a key, and is read from the start again
        if (stopped) return
        parts.host.at_.cursors.set(domain, next)
        parts.host.at_.voteCursors.set(domain, next)
        parts.store?.putServiceCursor(domain, { entries: next, votes: next, ...parts.host.otherHost_ })
        if (entries === null && votes === null) return
        if (domain !== AUTHORITY_DOMAIN) await parts.folding.rebuildDomainEngine_(domain, 'others')
        await parts.lanes.pullCertificatesOf_(domain)
      },
      reads: () => parts.standing.toldOutside_ === null,
      // Not done yet: it names no store, so the next sync compares again
      noteOnlyHere: count => this.#noteAdded({ store: '', onlyHere: count }),
      syncClock: (...args) => parts.host.syncClock_(...args),
      withHostClock: (...args) => parts.host.withHostClock_(...args),
      request: (action, logId, body) => parts.host.request_(action, logId, body),
      readRequest: () => parts.host.readRequest_(),
      identity: parts.identity,
      hostNow: (...args) => parts.host.hostNow_(...args),
      groupKeys: parts.keyring.groupKeys_,
      pseudonymSeeds: parts.keyring.pseudonymSeeds_,
      storeLockboxes: (...args) => parts.keyring.storeLockboxes(...args),
      contentGone: (...args) => parts.judging.contentGone(...args),
    }
  }
}

/** What `LogSession` hands on to `SessionCopies`. */
export type SessionCopiesCalls = Pick<SessionCopies, 'canRestoreHost' | 'holdsHistory' | 'exportHistory' | 'restoreHost' | 'hostRestored' | 'owesRestored' | 'onlyHere' | 'onlyHereMoved' | 'addToRestored'>
