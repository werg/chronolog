import type { DueWork } from './due-work.js'
import type { LogBoot } from './log-application-boot.js'
import type { LogChangeNotices } from './log-application-change-notices.js'
import type { LogHostDesk } from './log-application-hosts.js'
import type { LogLife } from './log-application-life.js'
import type { LogLiveSignals } from './log-application-signals.js'
import type { LogStatusFeed } from './log-application-status.js'
import type { LogSync } from './log-application-sync.js'
import type { GivenEntry } from './log-session-types.js'
import { ENTRY_OFFER_SIGNAL, LOG_CHANGED_SIGNAL, NOTICE_MAX_ENTRIES, type EntryOffer, type LogSession, type RelayedSignal } from './log-session.js'
import { LOG_VOTES_TOPIC } from './log-signal-constants.js'
import { throwHostFault, AUTHORITY_DOMAIN } from '@chronolog/canonical'

/**
 * The signal stream is a session's only channel to the relay. When it drops, or will not open, the
 * session opens another after `SIGNAL_STREAM_RETRY_MS`, doubling with each failure in a row up to
 * `SIGNAL_STREAM_RETRY_MAX_MS` (a quarter more at random, so members part from a shared outage at
 * different times). After `SIGNAL_STREAM_PATIENT` failures (about two minutes) the stream is likely
 * blocked where this device is, not briefly down: the wait goes on doubling, up to
 * `SIGNAL_STREAM_BLOCKED_MS`. Its links carry signals among members meanwhile.
 */
export const SIGNAL_STREAM_RETRY_MS = 250

export const SIGNAL_STREAM_RETRY_MAX_MS = 4_000

export const SIGNAL_STREAM_PATIENT = 32

export const SIGNAL_STREAM_BLOCKED_MS = 60_000

/** A stream open at least this long ended normally; one that closed sooner counts as a failed attempt (a server that keeps closing them). */
export const SIGNAL_STREAM_STABLE_MS = 30_000

/** The service tells everybody of a write, its author too. Where that takes longer, the stream is dead and doesn't show it. */
const OWN_NOTICE_MS = 10_000

/** What `LogSignalStream` works with. */
export interface LogSignalStreamParts {
  readonly session: LogSession
  readonly life: LogLife
  readonly due: DueWork
  readonly boot: Pick<LogBoot, 'needed_'>
  readonly hosts: Pick<LogHostDesk, 'wentOn_'>
  readonly notices: Pick<LogChangeNotices, 'heard_'>
  readonly signals: Pick<LogLiveSignals, 'engine_' | 'tagRelay_'>
  readonly status: Pick<LogStatusFeed, 'emit_' | 'onStatus'>
  readonly sync: Pick<LogSync, 'error_' | 'failed_' | 'hostGone_' | 'kick_' | 'moved_' | 'noteError_' | 'noteRetryAfter_' | 'paused_' | 'poll_' | 'retryAt_' | 'tabHidden_'>
}

/** The signal stream from the service: what the relay passes on, and its notices of changes. One is opened again after another for as long as somebody needs it. */
export class LogSignalStream {
  readonly #parts: LogSignalStreamParts
  readonly #session: LogSession

  constructor(parts: LogSignalStreamParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /** When its stream last brought something. */
  #heardAt = Number.NEGATIVE_INFINITY

  #signalLoopRunning = false

  #signalWatchStop: AbortController | null = null

  /** Whether the service last answered that it speaks another protocol. A slow sync asks again, and streams open once one goes through. */
  #serviceDiffers(): boolean {
    return this.#parts.sync.error_?.startsWith('PROTOCOL_MISMATCH') === true
  }

  /** Whether the relay loop has something to deliver to (signals, presence or change notices) over a connection that carries signals. */
  wanted_(): boolean {
    return !this.#parts.sync.paused_ && !this.#parts.sync.hostGone_ && !this.#serviceDiffers() && this.#session.canWatchSignals && ((this.#parts.signals.engine_?.listening ?? false) || this.#changeWatch)
  }

  /**
   * The service pushes this session notices of new facts (`$log`) over its open signal stream:
   * syncs follow them instead of a timer. Set while the stream is connected.
   */
  #pushed = false
  get pushed_() { return this.#pushed }

  /** Whether this session keeps a pushed stream open for change notices (its host offers one). */
  #changeWatch = false

  start_(): void {
    if (this.#signalLoopRunning || this.#parts.life.closed) return
    this.#signalLoopRunning = true
    void this.#runSignalLoop()
  }

  #setPushed(pushed: boolean): void {
    if (this.#pushed === pushed) return
    this.#pushed = pushed
    if (!this.#parts.life.closed) this.#parts.status.emit_()
    // Connected: catch up on what settled before the stream opened. Dropped: resume the timer.
    if (pushed) { this.#session.mayLack(); this.#parts.sync.kick_(0) }
    else this.#parts.sync.poll_()
  }

  /** The wait before the next signal stream after `failures` failed or dropped ones in a row (`SIGNAL_STREAM_RETRY_*`). */
  static signalStreamRetryMs_(failures: number, random = Math.random): number {
    const wait = failures <= SIGNAL_STREAM_PATIENT
      ? Math.min(SIGNAL_STREAM_RETRY_MAX_MS, SIGNAL_STREAM_RETRY_MS * 2 ** Math.min(failures, 16))
      : Math.min(SIGNAL_STREAM_BLOCKED_MS, SIGNAL_STREAM_RETRY_MAX_MS * 2 ** Math.min(failures - SIGNAL_STREAM_PATIENT, 16))
    return wait * (1 + random() / 4)
  }

  /** Ends the wait before the next stream, while the loop waits: the tab was shown. */
  #signalRetryNow: (() => void) | null = null

  /** A power can wake a denied listener early. Keep a timer: the host can lift a suspension without an authority fact. */
  async #waitForSignalRetry(delayMs: number, deniedAt?: number): Promise<void> {
    if (this.#parts.life.closed || !this.wanted_()) return
    const stop = new AbortController()
    this.#signalWatchStop = stop
    await new Promise<void>(resolve => {
      const done = () => {
        this.#signalRetryNow = null
        clearTimeout(timer)
        unsubscribe?.()
        resolve()
      }
      const timer = setTimeout(done, delayMs)
      this.#signalRetryNow = done
      const check = () => {
        if ((this.#session.authority?.size ?? 0) !== deniedAt) done()
      }
      const unsubscribe = deniedAt === undefined ? null : this.#parts.status.onStatus(check)
      stop.signal.addEventListener('abort', done, { once: true })
      if (unsubscribe !== null) check() // Authority may have advanced during the failed request.
    })
    this.#signalWatchStop = null
  }

  async #runSignalLoop(): Promise<void> {
    let ring: string | null = null
    let after = 0
    // Streams that failed or dropped in a row (the next one waits `signalStreamRetryMs`), and
    // refusals in a row (a listener the relay refused waits longer, or for an authority change)
    let streamFailures = 0
    let refusals = 0
    /** Whether a stream of this loop opened yet. */
    let reached = false
    let delivering: Promise<void> = Promise.resolve()
    const deliver = (signals: readonly RelayedSignal[]) => {
      delivering = delivering.then(async () => {
        for (const relayed of signals) try {
          // The service's notice that the log settled new facts (no participant can send a `$` topic)
          if (relayed.topic === LOG_CHANGED_SIGNAL) {
            const batch = relayed.publicBatch
            // Use the ordinary verified peer ingestion path. A lost, damaged or
            // incomplete hint leaves missing tags and triggers normal catch-up.
            if (batch && !this.#parts.life.closed && !this.#parts.sync.paused_ && this.#session.online && !this.#parts.boot.needed_ &&
              batch.domain !== AUTHORITY_DOMAIN &&
              Array.isArray(batch.entries) && batch.entries.length > 0 && batch.entries.length <= NOTICE_MAX_ENTRIES) {
              const entries: readonly GivenEntry[] = batch.entries
              try {
                await this.#session.ingestPeerEntries(batch.domain, entries.map(e => e.entry), { keys: entries.flatMap(e => e.keys), ...(batch.results === undefined ? {} : { results: batch.results }) })
              } catch { this.#parts.sync.moved_() }
            }
            this.#parts.notices.heard_(relayed.payload)
            continue
          }
          if (relayed.topic === ENTRY_OFFER_SIGNAL) {
            if (!this.#parts.life.closed && !this.#parts.sync.paused_) await this.#session.ingestOffer(relayed.payload as EntryOffer).catch(() => undefined)
            continue
          }
          if (relayed.topic === LOG_VOTES_TOPIC) {
            // Nobody waits for it, and what isn't right in it is dropped
            void this.#parts.signals.tagRelay_.take(relayed.payload).catch(() => undefined)
            continue
          }
          // A signed frame: verified whoever relayed it (`relayed.from` is not trusted)
          await this.#parts.signals.engine_?.receiveRelayed(relayed.payload)
        } catch (error) {
          throwHostFault(error)
          // One that can't be taken doesn't end the hearing of those after it
          this.#session.mayLack()
          if (!this.#parts.life.closed) this.#parts.sync.moved_()
        }
      })
    }
    while (!this.#parts.life.closed && this.wanted_()) {
      if (this.#parts.sync.retryAt_ > Date.now()) {
        await this.#waitForSignalRetry(Math.min(2_147_483_647, this.#parts.sync.retryAt_ - Date.now()))
        continue
      }
      const authorityCount = this.#session.authority?.size ?? 0
      const requestedAt = Date.now()
      const streamHost = this.#session.host
      // Pushed by the service until the stream ends; then another, from the cursor
      const stop = new AbortController()
      this.#signalWatchStop = stop
      let refused = false
      let openedAt = 0
      try {
        await this.#session.watchSignals({ ring, after }, batch => {
          // Ended on this side: what still arrives comes again from the cursor
          if (stop.signal.aborted) return
          if (openedAt === 0) {
            openedAt = Date.now()
            void this.#session.takeOffers(true).catch(() => undefined)
            if (this.#session.votersCame()) this.#parts.sync.moved_()
          }
          ring = batch.ring
          after = batch.cursor
          this.#heardAt = Date.now()
          // The first batch answers the stream's signed request: it is open. Back after a drop,
          // this device announces itself again (the others may have let its presence lapse)
          if (!this.#pushed && reached) this.#parts.signals.engine_?.presence.announce()
          reached = true
          refusals = 0
          this.#setPushed(true)
          deliver(batch.signals)
        }, stop.signal)
      } catch (err) {
        if (/^LOG_GONE\b/u.test((err as Error | null)?.message ?? '')) {
          if (await this.#parts.hosts.wentOn_(streamHost, err)) continue
          this.#parts.sync.failed_(err)
        } else this.#parts.sync.noteRetryAfter_(err, requestedAt)
        refused = (err as Error | null)?.message === 'SIGNAL_UNAUTHORIZED'
        if ((err as { readonly code?: unknown } | null)?.code === 'PROTOCOL_MISMATCH') { this.#parts.sync.noteError_((err as Error).message); this.#parts.status.emit_() }
      } finally {
        this.#signalWatchStop = null
        this.#setPushed(false)
      }
      if (this.#parts.life.closed) break
      // Only a stream that lived counts as healthy: one closed right after it opened backs off like a failure
      if (openedAt !== 0 && Date.now() - openedAt >= SIGNAL_STREAM_STABLE_MS) streamFailures = 0
      // Refused: later, or when the authority changes. Ended, dropped or never opened (offline, a
      // proxy refusing upgrades): soon again, never a slower path
      if (refused) await this.#waitForSignalRetry(Math.min(60_000, 10_000 * 2 ** Math.min(refusals++, 5)), authorityCount)
      // (A hidden tab that hears nothing syncs every five minutes, and tries a stream no more often)
      else await this.#waitForSignalRetry(streamFailures > SIGNAL_STREAM_PATIENT && this.#parts.sync.tabHidden_
        ? 300_000 : LogSignalStream.signalStreamRetryMs_(streamFailures++))
    }
    await delivering
    this.#signalLoopRunning = false
  }

  /** Keep a stream open for the service's change notices: they replace the sync timer. */
  watchChanges_(): void {
    this.#changeWatch = true
    this.start_()
  }

  /** End the open stream, or the wait for the next one. */
  drop_(): void { this.#signalWatchStop?.abort() }

  /** The tab was shown: don't wait any longer with the next stream. */
  retryNow_(): void { this.#signalRetryNow?.() }

  /** This device wrote. Another stream finds out what this one kept back. A voter mustn't close a time over it. */
  expectOwnNotice_(): void {
    const from = Date.now(), stream = this.#signalWatchStop
    if (this.#pushed) this.#parts.due.in('own notice', OWN_NOTICE_MS, () => { if (this.#heardAt < from && this.#session.pendingCount === 0) stream?.abort() })
  }
}
