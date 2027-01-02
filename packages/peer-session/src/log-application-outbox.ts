import type { DueWork } from './due-work.js'
import type { LogLife } from './log-application-life.js'
import type { LogStatusFeed } from './log-application-status.js'
import type { LogApplicationSession } from './log-application.js'
import { hasPendingOutbox } from './outbox-pending.js'

/** When outbox rows are looked at again that could not go. */
const OUTBOX_AGAIN_MS = 30_000

/** What `LogOutbox` works with. */
export interface LogOutboxParts {
  readonly app: LogApplicationSession
  readonly life: LogLife
  readonly due: DueWork
  readonly status: Pick<LogStatusFeed, 'emit_'>
}

/** Messages between domains of this log: delivered and acknowledged after a sync (`outbox-courier.ts`). */
export class LogOutbox {
  readonly #parts: LogOutboxParts

  constructor(parts: LogOutboxParts) {
    this.#parts = parts
  }

  #outboxRunning = false

  #lastOutboxError: string | null = null
  get lastError_(): string | null { return this.#lastOutboxError }

  /** Schedule stampede-free intra-log outbox delivery & lazy GC ack (0 work when `out` is empty). */
  schedule_(): void {
    if (this.#parts.life.closed || this.#outboxRunning) return
    const plan = hasPendingOutbox(this.#parts.app)
    if (!plan.ownDue && plan.otherDelayMs === null && !plan.ackDue) return
    this.#parts.due.in('outbox', plan.ownDue ? 0 : (plan.otherDelayMs ?? 150), () => { void this.#runOutboxPass() })
  }

  async #runOutboxPass(): Promise<void> {
    if (this.#parts.life.closed || this.#outboxRunning) return
    this.#outboxRunning = true
    const prevErr = this.#lastOutboxError
    let moved = false
    try {
      const plan = hasPendingOutbox(this.#parts.app)
      const { ackDeliveredOutbox, deliverPendingOutbox } = await import('./outbox-courier.js')
      if (plan.ownDue || plan.otherDelayMs !== null) moved = (await deliverPendingOutbox(this.#parts.app, { onlyOwn: plan.ownDue })).delivered > 0
      if (plan.ackDue) moved = (await ackDeliveredOutbox(this.#parts.app)).acked > 0 || moved
      this.#lastOutboxError = null
    } catch (err) {
      this.#lastOutboxError = err instanceof Error ? err.message : String(err)
    } finally {
      this.#outboxRunning = false
      if (this.#lastOutboxError !== prevErr) this.#parts.status.emit_()
      // Nothing went: no signed state shows the rows yet, or it failed. The next sync looks again, or this does where none comes
      if (moved) this.schedule_()
      else this.#parts.due.in('outbox', OUTBOX_AGAIN_MS, () => { this.schedule_() })
    }
  }
}
