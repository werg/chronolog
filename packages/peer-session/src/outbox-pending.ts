/**
 * Whether a session has outbox rows to deliver or to take back, and when. Every session asks after each
 * change; what delivers them (`outbox-courier.ts`) loads with the first row.
 */
import { blake3Sync, utf8 } from '@chronolog/canonical'
import { parseOutboxReceiverKey } from '@chronolog/kernel'
import type { LogApplicationSession } from './log-application.js'

export interface OutboxScheduleInfo {
  /** At least one pending row was authored by this device (author-first 0 ms fast path). */
  readonly ownDue: boolean
  /** Earliest deterministic jitter delay (ms) for pending rows authored by other devices, or null. */
  readonly otherDelayMs: number | null
  /** At least one delivered row has a final `once` mark in the receiver and can be pruned via `ackOutbox`. */
  readonly ackDue: boolean
  /** Total undelivered settled sibling-domain outbox rows readable by this device. */
  readonly pendingCount: number
  /** Total delivered settled sibling-domain outbox rows ready to prune via `ackOutbox`. */
  readonly ackCount: number
}

/** How long this device leaves another's row to its author, 1 to 4 s: for each device and row another time, so that not all deliver it at once. */
function courierJitterMs(deviceId: string, rowId: string): number {
  const h = blake3Sync(utf8(`${deviceId}\0${rowId}`))
  const v = ((h[0]! << 8) | h[1]!) / 65_535
  return Math.round(1_000 + v * 3_000)
}

/**
 * O(1)-idle check for pending intra-log outbox deliveries and lazy acks.
 * When every settled domain has an empty `out` map, allocates nothing and returns all-idle.
 */
export function hasPendingOutbox(app: LogApplicationSession): OutboxScheduleInfo {
  let ownDue = false
  let otherDelayMs: number | null = null
  let ackDue = false
  let pendingCount = 0
  let ackCount = 0

  for (const spec of app.session.domains) {
    const sourceDomain = spec.domain
    const sourceEngine = app.session.settledEngine(sourceDomain)
    if (sourceEngine === undefined) continue
    const outMap = sourceEngine.outboxRows()
    if (outMap.size === 0) continue

    for (const [receiverKey, rowsById] of outMap) {
      if (rowsById.size === 0) continue
      const target = parseOutboxReceiverKey(receiverKey)
      if (target === null || target.logId !== undefined) continue
      if (app.session.peerDomain(target.domain) === undefined) continue
      const targetEngine = app.session.getEngine(target.domain)
      const targetMarks = targetEngine.onceMarks()
      const settledMarks = app.session.settledEngine(target.domain)?.onceMarks()

      for (const row of rowsById.values()) {
        const mNames = app.session.outboxOnceMarkNames(sourceDomain, receiverKey, row, target.topic)
        const deliveredMark = mNames.find(m => targetMarks.peek(m) !== null)
        if (deliveredMark !== undefined) {
          if (settledMarks?.peek(deliveredMark) != null) {
            ackDue = true
            ackCount++
          }
          continue
        }
        pendingCount++
        if (row.author === app.id) {
          ownDue = true
        } else {
          const d = courierJitterMs(app.id, row.id)
          if (otherDelayMs === null || d < otherDelayMs) otherDelayMs = d
        }
      }
    }
  }
  return { ownDue, otherDelayMs, ackDue, pendingCount, ackCount }
}
