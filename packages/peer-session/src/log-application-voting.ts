import { backoffMs } from './backoff.js'
import type { DueWork } from './due-work.js'
import type { LogCheckpointPublishing } from './log-application-checkpoint-publishing.js'
import type { LogGroupKeys } from './log-application-group-keys.js'
import type { LogKeyDelivery } from './log-application-key-delivery.js'
import type { LogLife } from './log-application-life.js'
import type { LogPeers } from './log-application-peers.js'
import type { LogRemovals } from './log-application-removals.js'
import type { LogSignalStream } from './log-application-signal-stream.js'
import type { LogStatusFeed } from './log-application-status.js'
import type { LogSync } from './log-application-sync.js'
import type { LogSession } from './log-session.js'

/** A service that has given no answer for so long, whatever was tried, is one that those who sign go on without. One that restarts is back before. */
export const SERVICE_SILENT_MS = 30_000

/** What `LogVoting` works with. */
export interface LogVotingParts {
  readonly session: LogSession
  readonly life: LogLife
  readonly clock: () => number
  readonly due: DueWork
  readonly intervalMs: number
  readonly delivery: Pick<LogKeyDelivery, 'deliverNow_' | 'ensureWrapKey_' | 'lookLater_'>
  readonly groups: Pick<LogGroupKeys, 'rotateStale_'>
  readonly peers: Pick<LogPeers, 'linkCount_'>
  readonly publishing: Pick<LogCheckpointPublishing, 'scheduleDue_'>
  readonly removals: Pick<LogRemovals, 'renewChanges_'>
  readonly status: Pick<LogStatusFeed, 'emit_'>
  readonly stream: Pick<LogSignalStream, 'pushed_'>
  readonly sync: Pick<LogSync, 'error_' | 'failed_' | 'kick_' | 'moved_' | 'running_'>
}

/** When this device gives its votes and batches: through the service, and over links where that gives no answer. */
export class LogVoting {
  readonly #parts: LogVotingParts
  readonly #session: LogSession

  constructor(parts: LogVotingParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /** Consecutive wakes that found the vote already overdue (backs the timer off). */
  #voteOverdue = 0

  /** Whether this device votes from the next period on, where members vote while they are there (`LogSession.validates`). An app decides it by its battery and connection, say. */
  validate(on: boolean): void {
    this.#session.validates = on
    this.scheduleDue_()
  }

  /**
   * A signer's votes fall due with time alone (a closing one once a window passes),
   * and no write or notice need come then: one debounced timer syncs when the next is due
   * (`LogSession.nextVoteDueAt`). One already overdue retries backing off, so a vote that
   * cannot be signed never spins syncs.
   */
  scheduleDue_(): void {
    const due = this.#session.signsFinality ? this.#session.nextVoteDueAt() : null
    if (due === null) {
      this.#parts.due.drop('votes')
      this.#voteOverdue = 0
      return
    }
    const alone = this.#silentSinceMs !== null || !this.#session.online, wait = Math.max(due - this.#session.nowMs(), alone ? this.#aloneIn() : 0)
    const delay = wait > 0
      ? (this.#voteOverdue = 0, wait + 50)
      : backoffMs(Math.min(this.#voteOverdue++, 6), { baseMs: 1_000, maxMs: 60_000, jitter: 0 })
    this.#parts.due.in('votes', delay, () => { void this.#giveVotes() })
  }

  /** Give the votes that are due now. A device that the service tells of every change has nothing to ask it before: the votes go out by themselves. Any other syncs, which gives them too. */
  async #giveVotes(): Promise<void> {
    if (this.#parts.life.closed) return
    if (this.#silentSinceMs !== null && this.#aloneIn() <= 0) { await this.#voteOnLinks(); this.scheduleDue_(); return }
    if (!this.#parts.stream.pushed_ || !this.#session.online || this.#parts.sync.running_ !== null || this.#parts.sync.error_ !== null || this.#session.outside !== null) { this.#parts.sync.kick_(0); return }
    await this.#publishVotes()
    if (this.#parts.life.closed) return
    this.#parts.status.emit_()
    this.scheduleDue_()
    this.#parts.publishing.scheduleDue_()
  }

  #lookingAtVotes = false

  /** Entries came, by whichever way: a voter lists and closes them soon. */
  entriesCame_(): void {
    if (this.#lookingAtVotes || this.#parts.intervalMs === 0) return
    this.#lookingAtVotes = true
    queueMicrotask(() => {
      this.#lookingAtVotes = false
      if (!this.#parts.life.closed && this.#session.signsFinality) this.scheduleDue_()
    })
  }

  #detachAsk: (() => void) | null = null

  #detachSequence: (() => void) | null = null

  /** The batch of each domain this device last set out to give the service. */
  readonly #given = new Map<string, string>()

  /**
   * A batch this device certified reaches everybody else through the service, and one that settles no
   * entry (it closes a window) comes with nothing else to sync. One member after another looks whether
   * the service still lacks it, so usually the first one alone gives it. Once for each batch: a
   * certificate the service refuses waits for the next sync.
   */
  #giveCertificate(domain: string): void {
    const owed = this.#session.owedCertificate(domain)
    if (this.#parts.life.closed || owed === null || this.#given.get(domain) === owed.head) return
    this.#given.set(domain, owed.head)
    this.#parts.due.in(`batch ${owed.head}`, Math.min(owed.member, 10) * 100, () => {
      // The sync under way may give it
      void (this.#parts.sync.running_ ?? Promise.resolve()).then(() => { if (!this.#parts.life.closed && this.#session.owedCertificate(domain) !== null) this.#parts.sync.kick_(0) }, () => undefined)
    })
  }

  /** How soon the log's voters answer whoever waits for an entry (null: nothing here is ever final). */
  quietMs_(): number | null {
    let out: number | null = null
    for (const d of this.#session.peerDomains().map(x => x.domain)) {
      const { policy, sequence } = this.#session.finality(d)
      const quiet = policy?.quietMs ?? sequence?.policy?.windowMs
      if (quiet !== undefined) out = Math.min(out ?? quiet, quiet)
    }
    return out
  }

  /** Since when the service has given no answer, by the first of the tries that failed since the last one it gave; null: it answers. */
  #silentSinceMs: number | null = null

  noteSilent_(): void { this.#silentSinceMs ??= this.#parts.clock() }

  /**
   * In how many ms those who sign may go on without the service. Others may have given it entries that this device hasn't got:
   * whoever closed their time after one failed request would shut them out. A log that has no service waits for none.
   */
  #aloneIn(): number { return this.#session.host !== null ? (this.#silentSinceMs ?? this.#parts.clock()) + SERVICE_SILENT_MS - this.#parts.clock() : 0 }

  /** What a sync does beside asking the service, where that gives no answer. Those linked to this device have it at once; with nobody linked it all waits for the service. */
  async onLinks_(inTurnOnly: boolean): Promise<void> {
    if (this.#parts.life.closed || this.#session.authority === null || this.#parts.peers.linkCount_ === 0) return
    try {
      await this.#parts.removals.renewChanges_()
      await this.#parts.delivery.ensureWrapKey_()
      const lookedMs = Date.now()
      await this.#parts.groups.rotateStale_(inTurnOnly)
      await this.#parts.delivery.deliverNow_(null, false, inTurnOnly)
      if (inTurnOnly) this.#parts.delivery.lookLater_(lookedMs)
    } catch (err) { if (!this.#parts.life.closed) this.#parts.sync.failed_(err) }
    await this.#voteOnLinks()
  }

  /**
   * Without the service the log becomes final by the votes that go from device to device. A device that hears
   * from nobody gives none: it would close a time in which others wrote what it doesn't know.
   */
  async #voteOnLinks(): Promise<void> {
    if (!this.#parts.life.closed && this.#session.signsFinality && this.#aloneIn() <= 0) await this.#publishVotes()
  }

  async #publishVotes(): Promise<void> {
    try { await this.#session.publishVotes(); await this.#session.publishBatches() } catch (err) { if (!this.#parts.life.closed) this.#parts.sync.failed_(err) }
  }

  /** Hear who waits for a closing, and of the batches that this device takes part in. */
  listen_(): void {
    const life = this.#parts.life
    this.#detachAsk = this.#session.onAsk(() => { if (!life.closed) this.scheduleDue_() })
    if (this.#parts.intervalMs > 0) this.#detachSequence = this.#session.onSequence((domain, why) => {
      this.#giveCertificate(domain)
      if (why === 'content' && !life.closed) this.scheduleDue_()
      if (!life.closed && this.#session.offersDue()) this.#parts.sync.moved_()
    })
  }

  close_(): void {
    this.#detachAsk?.()
    this.#detachSequence?.()
  }

  /** Whether the service gave no answer to the last try. */
  get silent_(): boolean { return this.#silentSinceMs !== null }
  noteAnswer_(): void { this.#silentSinceMs = null }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogVotingCalls = Pick<LogVoting, 'validate'>
