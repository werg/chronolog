import type { LogStanding } from './authority-standing.js'
import { opensWrites } from './authority-asked.js'
import type { ConfirmNeeds } from './device-confirm.js'
import type { LogCheckpointStarts } from './log-application-checkpoint-starts.js'
import type { LogContentStore } from './log-application-content.js'
import type { LogDevices } from './log-application-devices.js'
import type { LogGroupKeys } from './log-application-group-keys.js'
import type { LogHostDesk } from './log-application-hosts.js'
import type { LogKeyDelivery } from './log-application-key-delivery.js'
import type { LogLife } from './log-application-life.js'
import type { LogOperations } from './log-application-operations.js'
import type { LogOutbox } from './log-application-outbox.js'
import type { LogPeers } from './log-application-peers.js'
import type { LogSignalStream } from './log-application-signal-stream.js'
import type { LogLiveSignals } from './log-application-signals.js'
import type { LogSync } from './log-application-sync.js'
import type { LogApplicationSession } from './log-application.js'
import type { HostFault } from './log-hosts.js'
import type { LogPrincipalIdentity, LogSession } from './log-session.js'
import { hasPendingOutbox } from './outbox-pending.js'
import type { WrongRoot } from './signed-root.js'
import { ANYONE } from '@chronolog/authority'
import type { FoldInterruption } from '@chronolog/kernel'

export interface LogApplicationStatus {
  readonly phase: 'ready' | 'closed'
  /** The fold's state is readable (always, once open). */
  readonly database: 'ready'
  /** Whether this session syncs with the service (false while offline or paused). */
  readonly online: boolean
  /**
   * `paused` after `app.network.pause()` (no links, no signal stream, no sync), `offline` after
   * `setOnline(false)` (no sync with the service), else `online`.
   */
  readonly network: 'online' | 'offline' | 'paused'
  /** Peer links open now (0 without the `peers` option, and while paused). */
  readonly links: number
  /** Whether the service's signal stream is open (signals, presence and change notices arrive on it). */
  readonly signalStream: boolean
  /** Writes of this device the log does not have yet: not sent, or refused as late or past a guest limit and about to be written again. */
  readonly pendingOperations: number
  /** Intra-log outbox courier diagnostics (pending deliveries, rows ready for ack GC, and last courier error). */
  readonly outbox: { readonly pending: number; readonly ackDue: number; readonly lastError: string | null }
  readonly lastSyncAtMs: number | null
  readonly syncError: string | null
  /**
   * What the log says of this device where it does not let it read: whether it waits to be let in, was removed, or is
   * nobody the log knows. Null while it reads, and before the service was asked.
   */
  readonly standing: LogStanding | null
  /**
   * What this device still needs to do all that its person may (docs/AUTHORITY_MODEL.md §2.15): so far only a sign-in says whose it is, so it reads and
   * writes, and lets nobody in, removes nobody and sets nothing. Null: nothing, or it isn't known yet, for a
   * moment after the device came in. `confirmDevice` does it.
   */
  readonly confirm: ConfirmNeeds | null
  /** Last failed content upload while local roots are still waiting for publication. */
  readonly contentPublishError?: string
  /** Last failed idle job. A demand read can retry the same content. */
  readonly lastPrefetchError?: string
  readonly canAuthor: boolean
  /**
   * This device waits for a group key (`missingKeys` is not empty): it stopped reading at a fact it
   * holds no key for (`LogSession.awaitingKeys`), holds nothing yet of a domain it may read but has
   * no key for (the domain waits for the key to start from its checkpoint), lacks the current
   * epoch's key of a group it is entitled to (`holdsGroup`), or holds writes of its own that cannot
   * go out until a key comes (`LogSession.writesAwaitingKeys`). A member that holds the key seals
   * it to this device. Until then the state shows what came before, and those writes stay queued.
   */
  readonly awaitingKeys: boolean
  /**
   * The group keys this device waits for, each group and epoch once, sorted:
   * of facts it stopped reading at, of the current epoch of each group it is entitled to, and of
   * its own unsettled writes. Empty while it holds every key it needs.
   */
  readonly missingKeys: readonly { readonly group: string; readonly epoch: string }[]
  /**
   * Domains this device may read whose data is not here yet: a new device starts them from their checkpoint, which it reads beside
   * `sync()`. Until then `topic()` and views show them as if nobody had written, so show that they load and not that they are empty. Who asks for one
   * (`query`, `simulate`, a branch, what a write came to, a view with `topics`) gets the answer when the checkpoint is here. A domain
   * without its key is under `missingKeys` instead. `caughtUp()` waits for them.
   */
  readonly arriving: readonly string[]
  /**
   * The group keys this device owes members and could not deliver yet (`missingKeys` on the other
   * side): the service holds no lockbox of them, or did not answer. It looks again whenever the log or
   * the keys it holds change, and keeps trying while any is owed. Empty once each is delivered, on a
   * device that may not deliver keys, and until it first asked the service.
   */
  readonly owedKeys: readonly { readonly group: string; readonly epoch: string; readonly principalHex: string }[]
  /**
   * Domains whose fold stopped before a fact on a fault of this device (`LogSession.interruptedFolds`):
   * waiting for content it could not fetch (`reason: 'missing-content'`, `missing` names it), after
   * a host fault, or on a step of another device nobody has claimed yet (`derivation-pending`,
   * `derivation` names it: show it as pending). The state shows what came before that fact; it goes
   * on by itself, and `operations.retry` or a sync tries at once. Empty while nothing waits.
   */
  readonly interruptedFolds: readonly (FoldInterruption & { readonly domain: string })[]
  /**
   * Domains whose fold this device couldn't save, and why (`LogSession.unsavedFolds`): the log is all here and shown right, and opens slower until a save succeeds. A fault to report, not something people can do anything about.
   */
  readonly unsavedFolds: readonly { readonly domain: string; readonly reason: string }[]
  /**
   * States that enough of the log's signers signed and that this device's own reading of the log contradicts (`LogSession.wrongRoots`).
   * Somebody who signs for the log lied or lost their key: this has to be shown to people.
   */
  readonly wrongRoots: readonly WrongRoot[]
  /**
   * Content that programs of this device name, as an image, and that the service lacks (`LogSession.hostLacks`): no other device can run them, and
   * those that try wait until it comes. Worth telling whoever set up the page: `session.publishContent` puts it there.
   */
  readonly hostLacks: readonly string[]

  /**
   * The service answered that it does not hold the log (`LOG_NOT_FOUND`: its store was lost, or the
   * log deleted). A device that has enough of it (`canRestoreHost`) gives it back with
   * `addHost()`.
   */
  readonly hostMissing: boolean
  /**
   * The service got this log back from a device's copy after it lost it. It signs nothing in it, so what is written since isn't
   * final. A device that holds more than that copy adds it by itself as it syncs (`LogSession.addToRestored`).
   */
  readonly hostRestored: boolean
  /** While the service has a log that was given back: how many entries held here it isn't known to have. Until they are there, only this device has them. */
  readonly onlyHere: number
  /**
   * How many changes of the page's authority made on this device aren't in force for everybody yet, or have no effect (`ownChanges`):
   * somebody removed, say, whom others still let in.
   */
  readonly ownChanges: number
  /**
   * The service answered that the log is gone for good (`LOG_GONE`: the page it belonged to was
   * deleted). This session asks no more, on no timer and with no signal stream, until someone asks
   * it to: `sync()`, a write, `operations.retry`, `setOnline(true)` or `network.resume()`. What the
   * device holds stays readable.
   */
  readonly hostGone: boolean
  /** This device can give the log back to the service (`LogSession.canRestoreHost`). */
  readonly canRestoreHost: boolean
  /** Address of the host this session currently talks to, or null without a host. */
  readonly activeHost: string | null
  /** Verified faults observed from hosts of this log (wrong roots, withholding, invalid responses, stalling). */
  readonly hostFaults: readonly HostFault[]
}

/** What `LogStatusFeed` works with. */
export interface LogStatusFeedParts {
  readonly app: LogApplicationSession
  readonly session: LogSession
  readonly identity: LogPrincipalIdentity
  readonly life: LogLife
  readonly content: Pick<LogContentStore, 'error_'>
  readonly delivery: Pick<LogKeyDelivery, 'owed_'>
  readonly devices: Pick<LogDevices, 'confirmNeeds_'>
  readonly groups: Pick<LogGroupKeys, 'missingKeys_'>
  readonly hosts: Pick<LogHostDesk, 'activeHost_' | 'hostFaults_'>
  readonly operations: Pick<LogOperations, 'wakeFolded_'>
  readonly outbox: Pick<LogOutbox, 'lastError_'>
  readonly peers: Pick<LogPeers, 'authorityChanged_' | 'linkCount_'>
  readonly signals: Pick<LogLiveSignals, 'engine_'>
  readonly starts: Pick<LogCheckpointStarts, 'readable_'>
  readonly stream: Pick<LogSignalStream, 'pushed_'>
  readonly sync: Pick<LogSync, 'error_' | 'hostGone_' | 'lastSyncAtMs_' | 'paused_'>
}

/** The state of the session as an application shows it, and who hears of it. */
export class LogStatusFeed {
  readonly #parts: LogStatusFeedParts
  readonly #session: LogSession

  constructor(parts: LogStatusFeedParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  readonly #statusListeners = new Set<(status: LogApplicationStatus) => void>()

  #lastPrefetchError: string | null = null

  get current_(): LogApplicationStatus {
    const missingKeys = this.#parts.groups.missingKeys_()
    const outboxPlan = this.#parts.life.closed ? null : hasPendingOutbox(this.#parts.app)
    return {
      phase: this.#parts.life.closed ? 'closed' : 'ready',
      database: 'ready',
      online: this.#session.online,
      network: this.#parts.sync.paused_ ? 'paused' : this.#session.online ? 'online' : 'offline',
      links: this.#parts.peers.linkCount_,
      signalStream: this.#parts.stream.pushed_ && !this.#parts.sync.paused_,
      pendingOperations: this.#session.pendingCount + this.#session.rewritesDue,
      outbox: { pending: outboxPlan?.pendingCount ?? 0, ackDue: outboxPlan?.ackCount ?? 0, lastError: this.#parts.outbox.lastError_ },
      lastSyncAtMs: this.#parts.sync.lastSyncAtMs_,
      syncError: this.#parts.sync.error_,
      standing: this.#session.outside,
      confirm: this.#parts.devices.confirmNeeds_(),
      ...(this.#parts.content.error_ !== null && { contentPublishError: this.#parts.content.error_ }),
      ...(this.#lastPrefetchError !== null && { lastPrefetchError: this.#lastPrefetchError }),
      canAuthor: this.#session.outside === null && (this.#session.authority === null || this.#session.authority.writes(this.#parts.identity.id) || (!this.#session.authority.latest().registers.banned.has(this.#parts.identity.id) && opensWrites(this.#session.authority.latest().registers, ANYONE))),
      awaitingKeys: missingKeys.length > 0,
      missingKeys,
      arriving: this.#session.peerDomains().map(spec => spec.domain).filter(domain => this.#session.heldForCheckpoint(domain) && this.#parts.starts.readable_(domain)).sort(),
      owedKeys: this.#parts.delivery.owed_.map(({ group, epoch, member }) => ({ group, epoch, principalHex: member.principalHex })),
      interruptedFolds: [...this.#session.interruptedFolds].map(([domain, i]) => ({ domain, ...i })),
      unsavedFolds: [...this.#session.unsavedFolds].map(([domain, reason]) => ({ domain, reason })),
      wrongRoots: [...this.#session.wrongRoots],
      hostLacks: this.#session.hostLacks,
      hostMissing: this.#parts.sync.error_?.startsWith('LOG_NOT_FOUND') === true,
      hostRestored: this.#session.hostRestored !== null,
      onlyHere: this.#session.onlyHere,
      ownChanges: this.#session.ownChanges().length,
      hostGone: this.#parts.sync.hostGone_,
      canRestoreHost: this.#session.canRestoreHost,
      activeHost: this.#parts.hosts.activeHost_,
      hostFaults: [...this.#parts.hosts.hostFaults_],
    }
  }

  onStatus(listener: (status: LogApplicationStatus) => void): () => void {
    this.#statusListeners.add(listener)
    return () => this.#statusListeners.delete(listener)
  }

  emit_(): void {
    const status = this.current_
    for (const l of this.#statusListeners) l(status)
    this.#parts.operations.wakeFolded_()
    // Who may signal and who is a reader follow the authority this sync may have advanced
    const authority = (this.#session.authority?.size ?? 0) + this.#session.signedInGuestsVersion
    if (authority !== this.#authoritySeen) {
      this.#authoritySeen = authority
      this.#parts.signals.engine_?.authorityChanged()
      this.#parts.peers.authorityChanged_()
    }
  }

  #authoritySeen = -1

  /** An idle job failed. */
  prefetchFailed_(error: unknown): void {
    const message = error instanceof Error ? error.message : String(error)
    if (this.#parts.life.closed || this.#lastPrefetchError === message) return
    this.#lastPrefetchError = message
    this.emit_()
  }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogStatusFeedCalls = Pick<LogStatusFeed, 'onStatus'>
