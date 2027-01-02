import { backoffMs } from './backoff.js'
import type { DueWork } from './due-work.js'
import type { LogBeside } from './log-application-beside.js'
import type { LogBoot } from './log-application-boot.js'
import { CHANGE_SYNC_LINKED_MS } from './log-application-change-notices.js'
import type { LogCheckpointPublishing } from './log-application-checkpoint-publishing.js'
import type { LogCheckpointStarts } from './log-application-checkpoint-starts.js'
import type { LogCircles } from './log-application-circles.js'
import type { LogContentStore } from './log-application-content.js'
import type { LogDevices } from './log-application-devices.js'
import type { LogEntering } from './log-application-entering.js'
import { KEY_WORK_PATIENCE_MS, within, type LogGroupKeys } from './log-application-group-keys.js'
import type { LogHostDesk } from './log-application-hosts.js'
import type { LogKeyDelivery } from './log-application-key-delivery.js'
import type { LogLife } from './log-application-life.js'
import type { LogOperations } from './log-application-operations.js'
import type { OpenLogApplicationOptions } from './log-application-options.js'
import type { LogOutbox } from './log-application-outbox.js'
import type { LogPeers } from './log-application-peers.js'
import type { LogRemovals } from './log-application-removals.js'
import type { LogRights } from './log-application-rights.js'
import type { LogSignalStream } from './log-application-signal-stream.js'
import type { LogLiveSignals } from './log-application-signals.js'
import type { LogStatusFeed } from './log-application-status.js'
import type { LogVoting } from './log-application-voting.js'
import type { LogWithdrawals } from './log-application-withdrawals.js'
import type { BootResponse, LogSession } from './log-session.js'
import { errorMessage } from './log-session-wire-limits.js'
import type { BuiltinRuntime } from '@chronolog/materializer/builtin-runtime'

/**
 * `app.network`: take this session off the network and back. While paused it holds no peer links
 * and dials no one, keeps no signal stream, syncs nothing with the service, and sends its signals
 * and presence to its sibling sessions on this machine alone; writes stay queued
 * (`status.pendingOperations`) and the state stays readable. `resume` links, announces and syncs
 * again. `status.network` says which it is.
 */
export interface LogNetworkApi {
  /** Resolves once every peer link closed. */
  pause(): Promise<void>
  resume(): void
  readonly paused: boolean
}

/** How many syncs in a row come one interval apart while something waits, before they back off. */
const WAIT_PROMPT_TRIES = 5

/** So long after it opened a device begins to check the states it took on others' signatures. */
export const CHECK_AFTER_MS = 10_000

/** What `LogSync` works with. */
export interface LogSyncParts {
  readonly session: LogSession
  readonly options: Pick<OpenLogApplicationOptions, 'checkpoints'>
  readonly life: LogLife
  readonly clock: () => number
  readonly due: DueWork
  readonly intervalMs: number
  readonly beside: Pick<LogBeside, 'hearFirst_' | 'hearSoon_'>
  readonly boot: Pick<LogBoot, 'done_' | 'needed_' | 'reusable_' | 'run_' | 'takeBoxless_'>
  readonly builtins: BuiltinRuntime
  readonly circles: Pick<LogCircles, 'lookAgain_'>
  readonly content: Pick<LogContentStore, 'publishWaiting_'>
  readonly delivery: Pick<LogKeyDelivery, 'deliver_' | 'ensureWrapKey_' | 'lookLater_' | 'noteAsked_' | 'owed_' | 'syncDelivers_'>
  readonly devices: Pick<LogDevices, 'askToSign_' | 'deviceActsComing_' | 'loadNeeds_' | 'tendSigners_'>
  readonly entering: Pick<LogEntering, 'joinsUnderWay_'>
  readonly groups: Pick<LogGroupKeys, 'missingKeys_' | 'rotateStale_'>
  readonly hosts: Pick<LogHostDesk, 'addToRestored_' | 'checkSoon_' | 'settle_' | 'wentOn_'>
  readonly operations: Pick<LogOperations, 'awaitedDomains_' | 'awaitingFinality_' | 'wakeFinal_'>
  readonly outbox: Pick<LogOutbox, 'schedule_'>
  readonly peers: Pick<LogPeers, 'pause_' | 'resume_'>
  readonly publishing: Pick<LogCheckpointPublishing, 'publishDue_' | 'scheduleDue_' | 'signRights_'>
  readonly removals: Pick<LogRemovals, 'renewChanges_'>
  readonly rights: Pick<LogRights, 'can' | 'isMember'>
  readonly signals: Pick<LogLiveSignals, 'engine_'>
  readonly starts: Pick<LogCheckpointStarts, 'due_' | 'finishedElsewhere_' | 'historyLost_' | 'installing_' | 'readable_' | 'rebaseFromPeers_' | 'startFrom_' | 'startFromBoot_' | 'takes_' | 'trust_'>
  readonly status: Pick<LogStatusFeed, 'emit_'>
  readonly stream: Pick<LogSignalStream, 'drop_' | 'expectOwnNotice_' | 'pushed_' | 'retryNow_' | 'start_' | 'wanted_'>
  readonly voting: Pick<LogVoting, 'noteAnswer_' | 'noteSilent_' | 'onLinks_' | 'quietMs_' | 'scheduleDue_'>
  readonly withdrawals: Pick<LogWithdrawals, 'forget_'>
}

/** The sync with the log's service: one cycle at a time, when the next one comes, and whether the device is on the network. */
export class LogSync {
  readonly #parts: LogSyncParts
  readonly #session: LogSession

  constructor(parts: LogSyncParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  #syncing: Promise<void> | null = null
  get running_(): Promise<void> | null { return this.#syncing }

  #syncAgain = false
  get wantsMore_() { return this.#syncAgain }

  /** Another cycle is asked for by something that whoever waits for a sync waits for too (`kick`): not only by a write since (`wrote`). */
  #unfinished = false

  /** The cycles that began, and whether the newest goes on with the work of the one before. */
  #cycles = 0

  #goesOn = false

  #lastSyncAtMs: number | null = null
  get lastSyncAtMs_(): number | null { return this.#lastSyncAtMs }

  /** How many syncs the service answered; how many of them in a row left the same waiting (`#waitingFor`). */
  #synced = 0
  get synced_() { return this.#synced }

  #broughtNothing = 0

  #lastWaited = ''

  #syncError: string | null = null
  get error_(): string | null { return this.#syncError }

  readonly #visibilityDocument = typeof globalThis.document?.addEventListener === 'function' ? globalThis.document : null

  #idleStreak = 0

  #retryAt = 0
  get retryAt_() { return this.#retryAt }

  /**
   * Whether those this device can ask were asked often enough and brought nothing, at least once since it had synced `since` times:
   * who waits is told then what is missing. Asked is the service (`#heardAll`).
   */
  askedInVain_(since: number): boolean { return this.#synced > since && this.#broughtNothing >= WAIT_PROMPT_TRIES }

  /** A sync that was answered ended: whether it left the same waiting as the one before. */
  #heardAll(): void {
    const waits = `${this.#waitingFor()}${this.#syncError ?? ''}`
    this.#synced++
    this.#broughtNothing = waits === this.#lastWaited ? this.#broughtNothing + 1 : 0
    this.#lastWaited = waits
  }

  /** Who waits until the cycle under way has read the log, while it is still at that (`readOn`). */
  #reading: { readonly done: Promise<void>; readonly end: () => void } | null = null

  /**
   * Read the log as it is for this device now. What the cycle tends to after that (keys for others, a place among the signers) holds up
   * nobody: whoever just came in can read and write before it. How it went is in the status, as for `sync`. A cycle that
   * was under way already serves as well if it read what this device waits for (`has`): the page's first one often does.
   */
  async readOn_(has: () => boolean): Promise<void> {
    await this.#askAnew()
    const before = this.#syncing
    if (before !== null) await this.#reading?.done
    if (before === null || !has()) {
      if (before !== null) { this.#syncAgain = true; await before }
      void (this.#syncing ?? this.cycle_())
      await this.#reading?.done
    }
    await this.#session.foldsHeld()
  }

  /** Somebody asks for the log now, whatever the last answers were. */
  async #askAnew(): Promise<void> {
    this.#session.mayLack()
    this.#parts.circles.lookAgain_()
    await this.#session.flushDeferredFolds()
    this.#hostGone = false
    this.#waitStreak = 0
  }

  /** The service doesn't let this device read the log. Where that is news, and the log was given back, it syncs once more, to add what it holds. */
  #heardOutside(known: boolean): void {
    this.#syncError = null
    if (!known && this.#session.owesRestored) this.kick_(0)
  }

  /** Sync with the service (true) or not (false); while the network is paused, takes effect on `resume`. */
  setOnline(online: boolean): void {
    this.#wantOnline = online
    this.#session.setOnline(online && !this.#paused)
    this.#parts.status.emit_()
    if (online && !this.#paused) this.askNow_()
  }

  #wantOnline = true

  #paused = false
  get paused_() { return this.#paused }

  #networkApi: LogNetworkApi | null = null

  get network(): LogNetworkApi {
    if (this.#networkApi !== null) return this.#networkApi
    const app = this
    return this.#networkApi = {
      pause: () => app.#pauseNetwork(),
      resume: () => { app.#resumeNetwork() },
      get paused() { return app.#paused },
    }
  }

  async #pauseNetwork(): Promise<void> {
    if (this.#paused || this.#parts.life.closed) return
    this.#paused = true
    this.#session.setOnline(false)
    this.#parts.due.drop('sync')
    this.#parts.signals.engine_?.setPaused(true)
    // Ends the open signal stream (or its retry wait); the loop does not start again while paused
    this.#parts.stream.drop_()
    this.#parts.status.emit_()
    await this.#parts.peers.pause_()
    this.#parts.status.emit_()
  }

  #resumeNetwork(): void {
    if (!this.#paused || this.#parts.life.closed) return
    this.#paused = false
    this.#session.setOnline(this.#wantOnline)
    this.#parts.signals.engine_?.setPaused(false)
    this.#parts.peers.resume_()
    if (this.#wantOnline) this.askNow_()
    if (this.#parts.stream.wanted_()) this.#parts.stream.start_()
    this.#parts.status.emit_()
  }

  /**
   * Sync with the log service now: push the outbox, pull the authority and every domain this device
   * holds. What the device holds by then is folded, what a link brought meanwhile included, and
   * queries show it. A fold that lacks something stops there and is not waited for further:
   * `status` says what is missing. A domain held for its checkpoint is not waited for: its
   * checkpoint is read and installed in the background, and its data arrives from it (`caughtUp`
   * waits for that too, and `status.arriving` names it until then).
   */
  async sync(): Promise<void> {
    await this.#askAnew()
    this.#allKeysAsked = true
    // The first cycle of an opening page serves as well while it still reads and nothing was written here since. Once it has read
    // (a join ends there already), what this device did since is not in what it hands on.
    if (this.#syncing !== null && this.#bootCycleRunning && this.#reading !== null && this.#session.pendingCount === 0) {
      while (this.#syncing !== null) await this.#syncing
    } else {
      // One cycle that began after this, and what it leaves to the next. Not those that only new writes and other callers ask for:
      // where somebody writes all the time there is always one more
      const enough = this.#cycles + 1
      await this.cycle_()
      while (this.#syncing !== null && (this.#cycles <= enough || this.#goesOn)) await this.#syncing
    }
    await this.#session.foldsHeld()
    await this.#parts.devices.deviceActsComing_
  }

  /**
   * Sync, then wait for the checkpoints read in the background and the pulls after them: every
   * domain this device reads then holds what the log held, and shows it (`sync`). A domain it
   * cannot read yet stays held.
   */
  async caughtUp(): Promise<void> {
    await this.sync()
    while (this.#parts.starts.installing_ !== null) {
      await this.#parts.starts.installing_
      // The install's finally block already requests the next cycle, even on failure.
      // Drain that cycle and any queued work without scheduling another full pull.
      while (this.#syncing !== null) await this.#syncing
    }
    await this.#session.foldsHeld()
  }

  #bootCycleRunning = false

  /** Somebody asked for the sync (`sync`): it delivers every key this device owes, whoever else could. */
  #allKeysAsked = false

  /** Run a sync cycle now, or once more after the one running. */
  cycle_(): Promise<void> {
    if (this.#parts.life.closed) return Promise.resolve()
    if (this.#syncing !== null) {
      this.#syncAgain = true
      return this.#syncing
    }
    this.#parts.due.drop('sync')
    this.#cycles++
    this.#goesOn = this.#unfinished
    this.#unfinished = false
    const boot = this.#parts.boot.needed_ || this.#parts.starts.due_()
    this.#bootCycleRunning = boot && this.#parts.boot.needed_
    let end!: () => void
    const reading = this.#reading = { done: new Promise<void>(resolve => { end = resolve }), end }
    this.#syncing = this.#runSync(boot).finally(async () => {
      end()
      if (this.#reading === reading) this.#reading = null
      // What is written from here on goes out with the next cycle
      this.#cycleEnds = true
      await this.#foregroundPush
      this.#cycleEnds = false
      this.#bootCycleRunning = false
      this.#syncing = null
      if (this.#parts.life.closed) return
      if (this.#hostGone) { this.#syncAgain = this.#unfinished = false; return }
      this.#parts.voting.scheduleDue_()
      this.#parts.publishing.scheduleDue_()
      if (this.#parts.stream.pushed_) void this.#session.takeOffers().catch(() => undefined)
      if (this.#syncAgain) {
        this.#syncAgain = false
        void this.cycle_()
      } else if (this.#parts.operations.awaitingFinality_ > 0 && this.#syncError === null && this.#session.online && this.#parts.voting.quietMs_() !== null) {
        // Finality comes with voters' closings, a moment after the last entry: a notice that is lost
        // must not hold up who waits. Share one timer
        // across callers and stop when the last one settles.
        const delay = Math.min(5_000, this.#parts.voting.quietMs_()! + 50)
        this.#session.mayLack(this.#parts.operations.awaitedDomains_())
        this.kick_(this.#parts.intervalMs > 0 && !this.#parts.stream.pushed_ ? Math.min(delay, this.#parts.intervalMs) : delay)
      } else if (this.#parts.intervalMs > 0 && !this.#parts.stream.pushed_) {
        this.kick_(this.#fallbackDelay())
      } else if (this.#parts.intervalMs > 0 && this.#waiting()) {
        // While the service pushes notices of new facts, a notice (or the stream's reconnect) syncs.
        // A session still waiting (unsent writes, a key it lacks, a failed sync) keeps a timer, since
        // what unblocks it need not come with a notice; it backs off while nothing changes.
        this.kick_(this.#waitDelay())
      } else if (this.#parts.intervalMs === 0 && this.#parts.operations.awaitingFinality_ > 0 && this.#session.online) {
        // Without a timer, someone awaiting a final outcome would otherwise wait for an unrelated
        // write or sync after a failed pass: keep syncing, backing off, until it lands.
        this.kick_(backoffMs(Math.min(this.#waitStreak++, 7), { baseMs: 50, maxMs: 5_000, jitter: 0 }))
      } else {
        this.#waitStreak = 0
      }
    })
    return this.#syncing
  }

  /**
   * Whether the last sync left work undone: writes not yet settled, an error, a missing key or one it owes, a domain
   * behind the service's kept history or a checkpoint waiting for this device's own writes, or a fold
   * waiting for content or a fault.
   */
  #waiting(): boolean {
    return this.#syncError !== null || this.#session.outside?.waits === true || this.#session.pendingCount > this.#session.waitingCount || this.#parts.groups.missingKeys_().length > 0 || this.#parts.delivery.owed_.length > 0 || this.#session.settlingOwnWrites ||
      (this.#parts.starts.trust_ !== 'none' && this.#session.prunedBehind().some(d => this.#parts.starts.readable_(d))) ||
      // A step left pending for a late claim is no work undone: the claim, or the user, moves it
      [...this.#session.interruptedFolds.values()].some(i => i.reason !== 'derivation-pending')
  }

  /** What a session that syncs still lacks: when it is another thing than before, something moved. */
  #waitingFor(): string {
    return JSON.stringify([this.#parts.groups.missingKeys_(), this.#parts.delivery.owed_.map(t => t.id), this.#session.settlingOwnWrites, this.#session.prunedBehind(), [...this.#session.interruptedFolds].map(([domain, i]) => [domain, i.reason, i.factId])])
  }

  /** Syncs in a row that left something waiting and moved nothing (`#waitDelay`). */
  #waitStreak = 0

  /**
   * The wait before the next sync while something waits: the first `WAIT_PROMPT_TRIES` come one
   * interval apart, so writes go out soon after a short outage, then each waits twice as long, up
   * to a minute (five in a hidden tab with nothing to send). What moves it starts it over: a
   * notice, a write, a key, a state that changed, the network or the tab coming back. A checkpoint
   * that waits for this device's own writes is taken when that wait ends, however long the next one is.
   */
  #waitDelay(): number {
    const quiet = this.tabHidden_ && this.#session.pendingCount + this.#session.rewritesDue === 0 && this.#parts.operations.awaitingFinality_ === 0
    const delay = backoffMs(Math.max(0, Math.min(this.#waitStreak++, 30) - WAIT_PROMPT_TRIES + 1), { baseMs: this.#parts.intervalMs, maxMs: quiet ? 300_000 : 60_000, jitter: 0 })
    const due = (this.#session.ownWritesDueAt ?? 0) - this.#parts.clock()
    return due > 0 ? Math.min(delay, due) : delay
  }

  /** When this device last asked the service for all domains. */
  #lookedAt = Number.NEGATIVE_INFINITY

  /** The service said the log is gone (`LogApplicationStatus.hostGone`): nothing is asked until someone asks. */
  #hostGone = false
  get hostGone_() { return this.#hostGone }

  /** Somebody wrote: sync now, or once more. Whoever waits for a sync asked for before doesn't wait for it. */
  wrote_(): void {
    this.#waitStreak = 0
    if (this.#syncing !== null && !this.#parts.life.closed && !this.#hostGone) { this.#idleStreak = 0; this.#syncAgain = true } else this.kick_(0)
  }

  /** Something may have moved what waits: sync now, and try again soon if it did not. */
  moved_(): void {
    this.#waitStreak = 0
    this.kick_(0)
  }

  /** The page or its user asks for the service: also one that said the log is gone is asked again. */
  askNow_(): void {
    this.#hostGone = false
    this.#session.mayLack()
    this.moved_()
  }

  failed_(err: unknown): void {
    this.noteRetryAfter_(err)
    this.#syncError = err instanceof Error ? err.message : String(err)
    if (!/^LOG_GONE\b/u.test(this.#syncError)) return
    this.#hostGone = true
    this.#parts.due.drop('sync')
    this.#parts.stream.drop_()
    this.#parts.operations.wakeFinal_()
  }

  /** What a wait for the service ends with once the log is gone: the service's own words. */
  goneError_(): Error {
    return new Error(this.#syncError !== null && /^LOG_GONE\b/u.test(this.#syncError) ? this.#syncError : 'LOG_GONE')
  }

  #fallbackDelay(): number {
    if (this.#waiting()) { this.#idleStreak = 0; return this.#waitDelay() }
    this.#waitStreak = 0
    if (this.tabHidden_) return 300_000
    return backoffMs(Math.min(this.#idleStreak++, 30), { baseMs: this.#parts.intervalMs, maxMs: 60_000, jitter: 0 })
  }

  readonly #visibilityChanged = (): void => {
    if (this.#visibilityDocument?.visibilityState === 'visible') { this.#session.mayLack(); this.moved_(); this.#parts.stream.retryNow_() }
    else {
      // A hidden page may be ended at any moment
      void this.#session.showVotes().catch(() => undefined)
      if (!this.#parts.stream.pushed_ && !this.#waiting() && this.#parts.due.has('sync')) {
        this.#parts.due.drop('sync')
        this.kick_(this.#fallbackDelay())
      }
    }
  }

  /** Hold requests until a refusal's Retry-After has passed, counted from when the refused request was sent (`from`). */
  noteRetryAfter_(err: unknown, from = Date.now()): void {
    const ms = (err as { retryAfterMs?: unknown } | null)?.retryAfterMs
    if (typeof ms === 'number' && Number.isFinite(ms) && ms > 0) this.#retryAt = Math.max(this.#retryAt, from + ms)
  }

  #foregroundPush: Promise<void> | null = null

  #pushAgain = false

  /** The cycle waits for the writes that are going out, and for none after them. */
  #cycleEnds = false

  /** A slow read must not hold up an accepted write. Keep the normal follow-up
   * cycle for catch-up, key changes and settlement. Only new writes wake a
   * second batch, so a failed submission cannot spin on its own. */
  publicationDue_(): void {
    this.#hostGone = false
    this.wrote_()
    this.#parts.stream.expectOwnNotice_()
    if (this.#syncing === null || this.#parts.life.closed || this.#paused || !this.#wantOnline || this.#parts.boot.needed_ || this.#retryAt > Date.now()) return
    if (this.#cycleEnds) { this.#syncAgain = true; return }
    if (this.#foregroundPush !== null) {
      this.#pushAgain = true
      return
    }
    const { host } = this.#session
    this.#foregroundPush = this.#session.publishPending().then(async result => {
      const submitErr = this.#session.takeHostSubmitError()
      if (submitErr !== null && await this.#parts.hosts.wentOn_(host, submitErr)) return
      const first = result.rejected[0]
      if (first) this.#syncError = first.code
    }).catch(async (err: unknown) => {
      if (!await this.#parts.hosts.wentOn_(host, err)) this.failed_(err)
    }).finally(() => {
      this.#foregroundPush = null
      if (this.#pushAgain) {
        this.#pushAgain = false
        if (this.#session.pendingCount > 0 && !this.#hostGone) this.publicationDue_()
      }
      if (!this.#parts.life.closed) this.#parts.status.emit_()
    })
  }

  /** Sync after `delayMs` (sooner if one is already due sooner). */
  kick_(delayMs: number, deferredAt?: number): void {
    if (this.#parts.life.closed || this.#hostGone) return
    if (delayMs === 0) this.#idleStreak = 0
    if (this.#syncing !== null) {
      if (delayMs === 0) this.#syncAgain = this.#unfinished = true
      return
    }
    if (delayMs > 0 && this.#parts.due.has('sync')) return
    this.#parts.due.drop('sync')
    this.#parts.due.in('sync', Math.max(delayMs, this.#retryAt - Date.now()), () => {
      // Only a routine poll may yield. Pushes, reconnects, unsent writes,
      // explicit sync and settlement deadlines must keep making progress.
      if (delayMs > 0 && this.#session.foregroundBusy && !this.#waiting() && !this.#parts.operations.awaitingFinality_) {
        const since = deferredAt ?? Date.now()
        if (Date.now() - since < 250) { this.kick_(25, since); return }
      }
      void this.cycle_()
    }, { awaited: true })
  }

  #checking = false

  /** Whether it was looked once whether the device has room for the history (`LogSession.makeRoom`). */
  #roomMade = false

  /** Give the log its interpreter and heavy builtins if it lacks them (`LogSession.carryInterpreter`, `LogSession.carryBuiltins`), and check the states taken on others' signatures (`LogSession.checkBases`), in a while and beside everything else. One that fails is tried again after a later sync. */
  #checkSoon(): void {
    this.#parts.hosts.checkSoon_()
    const checkAfterMs = this.#parts.options.checkpoints?.checkAfterMs ?? CHECK_AFTER_MS
    if (this.#checking || this.#parts.life.closed || (this.#roomMade && this.#session.entriesUnchecked() === 0 && !this.#session.owesInterpreter && !this.#session.owesBuiltins)) return
    const check = async (): Promise<void> => {
      if (this.#parts.life.closed) return
      this.#roomMade = true
      await this.#session.makeRoom()
      if (this.#session.online) {
        await this.#session.carryInterpreter()
        await this.#session.carryBuiltins({ getWasmBytes: () => this.#parts.builtins.bytes('chronolog:sqlite') })
        await this.#session.checkBases()
      }
    }
    this.#checking = true
    this.#parts.due.in('check', checkAfterMs, () => {
      void check().catch(() => undefined).finally(() => { this.#checking = false; if (!this.#parts.life.closed) this.#parts.status.emit_() })
    })
  }

  async #runSync(boot: boolean): Promise<void> {
    // Manual syncs, queued writes and reconnect kicks must respect the same deadline as timers.
    while (!this.#parts.life.closed && this.#retryAt > Date.now()) {
      await new Promise<void>(resolve => {
        const done = () => { clearTimeout(timer); this.#parts.life.signal.removeEventListener('abort', done); resolve() }
        const timer = setTimeout(done, Math.min(2_147_483_647, this.#retryAt - Date.now()))
        this.#parts.life.signal.addEventListener('abort', done, { once: true })
      })
    }
    if (this.#parts.life.closed) return
    const asked = this.#allKeysAsked
    this.#allKeysAsked = false
    if (!this.#session.online) { this.#parts.voting.noteSilent_(); await this.#parts.voting.onLinks_(!asked); return }
    const known = this.#session.outside !== null, { host } = this.#session
    let adding = false, answered = false, lookedMs = Date.now()
    this.#parts.delivery.syncDelivers_(true)
    // One that opens the session delivers everything too: nobody else saw this change just now
    const inTurnOnly = !asked && !this.#parts.boot.needed_
    try {
      // Known to be outside: its standing says when that is over, and costs less than a boot that is refused
      if (this.#session.outside !== null && !(await this.#session.standing()).reads) {
        // A restored log may not know this device yet, though it governs: its entries show that
        adding = this.#session.owesRestored
        if (adding) await this.#parts.hosts.addToRestored_()
        adding = false
        if (!(await this.#session.standing()).reads) {
          if (await this.#parts.hosts.wentOn_(host, new Error('LOG_PRIVATE'))) return
          this.#syncError = null
          return
        }
      }
      // Only this pass can reuse the boot answer. Notices during it schedule a fresh pass;
      // explicit syncs and timer polls must still discover writes without a notice.
      let afterBoot: BootResponse | undefined
      let reusedBoot = false
      if (boot) {
        const reused = !this.#parts.boot.needed_ ? this.#parts.boot.reusable_() : null
        if (reused !== null) {
          reusedBoot = true
          // Install checkpoints / first-page deltas from the recent boot without re-fetching `/boot`,
          // leaving `afterBoot` undefined so `syncWithHost` below still pulls any entries written since.
          const due = this.#session.peerDomains().map(spec => spec.domain)
            .filter(domain => this.#session.heldForCheckpoint(domain) && this.#parts.starts.takes_(domain))
          const res = await this.#parts.starts.startFromBoot_(reused)
          if (res?.installing === undefined) {
            await Promise.all(due.filter(domain => !this.#session.heldForCheckpoint(domain)).map(domain => this.#session.catchUpFromBoot(reused, domain)))
          }
        } else {
          const { response } = await this.#parts.boot.run_()
          afterBoot = response
          this.#parts.boot.done_()
        }
      }
      const waited = this.#waitingFor()
      await this.#parts.beside.hearFirst_()
      // The stream tells of every change. But a connection can be dead without anybody noticing: now and then all is looked at
      if (asked || !this.#parts.stream.pushed_ || Date.now() - this.#lookedAt >= CHANGE_SYNC_LINKED_MS) { this.#session.mayLack(); this.#lookedAt = Date.now() }
      // The notice of a box can be lost like any other: while a key is missing the timer asks for it again
      const boxless = this.#parts.boot.takeBoxless_(), keepBoxless = reusedBoot || boxless || (this.#parts.stream.pushed_ && !asked && this.#parts.groups.missingKeys_().length === 0)
      let res = await this.#session.syncWithHost(afterBoot, { told: true, keepBoxless })
      const submitErr = this.#session.takeHostSubmitError()
      if (submitErr !== null && await this.#parts.hosts.wentOn_(host, submitErr)) return
      if (this.#session.outside !== null) {
        if (await this.#parts.hosts.wentOn_(host, new Error('LOG_PRIVATE'))) return
        this.#heardOutside(known)
        return
      }
      // The service no longer keeps history some domain had not read (its retention): start those
      // domains again from the newest checkpoint, then go on from there. So with those that lack content,
      // and those at a step this device can't finish that others did
      const behind = [...new Set([...this.#session.prunedBehind(), ...this.#session.domains.flatMap(({ domain }) => this.#session.lacksContent(domain) ? [domain] : []), ...await this.#parts.starts.finishedElsewhere_()])]
      if (behind.length > 0 && this.#parts.starts.trust_ !== 'none') {
        const { response } = await this.#session.bootFromHost({ beforeCatchUp: answer => this.#parts.starts.startFrom_(answer, new Set(behind)) })
        res = await this.#session.syncWithHost(response, { told: true })
        if (this.#parts.starts.historyLost_() !== null && this.#session.checkpointPeers().length > 0) {
          await this.#parts.starts.rebaseFromPeers_(new Set(this.#session.prunedBehind()))
        }
      }
      const lost = this.#parts.starts.historyLost_()
      if (lost !== null && await this.#parts.hosts.wentOn_(host, new Error(lost))) return
      this.#session.settlingOnly(new Set(behind))
      this.#reading?.end()
      this.#reading = null
      await this.#parts.hosts.addToRestored_()
      if (this.#parts.rights.can('govern')) for (const { domain, ids, height } of this.#session.entriesToForget()) await this.#parts.withdrawals.forget_(domain, ids, height)
      await this.#session.finishCheckpoints()
      await this.#parts.publishing.publishDue_()
      this.#parts.outbox.schedule_()
      await this.#parts.removals.renewChanges_()
      await this.#parts.publishing.signRights_()
      await this.#parts.delivery.ensureWrapKey_()
      lookedMs = Date.now()
      // Writes the service kept back under an expired epoch (`EPOCH_EXPIRED`) go out under the new one at once
      if (await this.#parts.groups.rotateStale_(inTurnOnly && this.#session.pendingCount === 0) && this.#session.pendingCount > 0) this.kick_(0)
      const delivery = this.#parts.delivery.deliver_(null, inTurnOnly)
      this.#parts.delivery.syncDelivers_(false)
      // Keys that do not go out hold up nothing else this sync does
      let undelivered: unknown = null
      await within(KEY_WORK_PATIENCE_MS, delivery).catch((err: unknown) => {
        if ((err as { status?: unknown } | null)?.status === 429) throw err
        undelivered = err ?? new Error('KEYS_NOT_DELIVERED')
      })
      // What waited (put offline, or refused) goes in few requests, not one per root
      await this.#parts.content.publishWaiting_()
      await this.#session.askNamed()
      // Keys that arrived let the next pass read and send what waited for them. A device that is no
      // member yet has none sealed to it, and one joining gets its first keys in the join's answer:
      // neither asks for any (the join's own sync asks for what the answer did not bring)
      this.#parts.delivery.noteAsked_()
      if (this.#parts.rights.isMember() && this.#parts.entering.joinsUnderWay_ === 0 && (await this.#session.fetchGroupKeys()) > 0) { this.#waitStreak = 0; this.kick_(0) }
      await this.#parts.devices.askToSign_()
      await this.#parts.devices.tendSigners_()
      this.#parts.devices.loadNeeds_()
      this.#lastSyncAtMs = Date.now()
      this.#checkSoon()
      this.#parts.voting.noteAnswer_()
      if (res.pulledCount + res.pushedCount > 0 || this.#waitingFor() !== waited) this.#waitStreak = 0
      answered = true
      await this.#parts.hosts.settle_()
      this.#syncError = res.rejected.length > 0
        ? `${res.rejected[0]!.code}${res.rejected[0]!.reason !== undefined ? `: ${res.rejected[0]!.reason}` : ''}`
        : (this.#parts.starts.historyLost_() ?? (submitErr === null ? null : errorMessage(submitErr)))
      // A loop that ended because the log was gone, or the service spoke another protocol
      if (this.#parts.stream.wanted_()) this.#parts.stream.start_()
      if (undelivered !== null) this.failed_(undelivered)
    } catch (err) {
      if (await this.#parts.hosts.wentOn_(host, err)) return
      // Refused because it does not read the log is no fault: `status.standing` says it
      if (this.#session.outside === null || adding) { this.failed_(err); this.#parts.voting.noteSilent_(); await this.#parts.voting.onLinks_(!asked) }
      else this.#heardOutside(known)
      // It answered: what a program needs is nowhere
      answered = this.#syncError?.startsWith('CONTENT_MISSING:') === true
    } finally {
      this.#parts.delivery.syncDelivers_(false)
      // What this pass brought and left for a later turn (what failed keeps the timer, `#waiting`)
      if (inTurnOnly) this.#parts.delivery.lookLater_(lookedMs)
      if (answered) this.#heardAll()
      this.#parts.operations.wakeFinal_()
      this.#parts.beside.hearSoon_()
      this.#parts.status.emit_()
    }
  }

  /**
   * The state moved by a write here, a link's facts or another tab's. A sync says itself what it brought: one that
   * folds a stopped domain again to the same place changes nothing.
   */
  stateMoved_(): void {
    this.#idleStreak = 0
    if (this.#syncing === null) this.#waitStreak = 0
  }

  /** The service answered otherwise than it should. */
  noteError_(message: string | null): void { this.#syncError = message }

  /** No stream brings notices: the timer goes on. */
  poll_(): void {
    if (this.#parts.intervalMs > 0 && !this.#parts.stream.pushed_ && this.#syncing === null && !this.#parts.due.has('sync')) this.kick_(this.#fallbackDelay())
  }

  get tabHidden_(): boolean { return this.#visibilityDocument?.visibilityState === 'hidden' }
  watchTab_(): void { this.#visibilityDocument?.addEventListener('visibilitychange', this.#visibilityChanged) }
  leaveTab_(): void { this.#visibilityDocument?.removeEventListener('visibilitychange', this.#visibilityChanged) }

  /** The session closed: wait for the cycle under way, then send what is left. */
  async finish_(): Promise<void> {
    while (this.#syncing !== null) await this.#syncing.catch(() => undefined)
    if (this.#session.pendingCount > 0 && this.#session.online && !this.#parts.boot.needed_ && this.#retryAt <= Date.now()) await this.#session.publishPending().catch(() => undefined)
  }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogSyncCalls = Pick<LogSync, 'setOnline' | 'network' | 'sync' | 'caughtUp'>
