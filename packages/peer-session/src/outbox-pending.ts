/**
 * Whether a session has outbox rows to deliver or to take back, and when. Every session asks after each
 * change; what delivers them (`outbox-courier.ts`) loads with the first row.
 */
import { domainsOf } from './domain-records.js'
import { blake3Sync, utf8 } from '@chronolog/canonical'
import { parseOutboxReceiverKey } from '@chronolog/kernel'
import type { LogApplicationSession } from './log-application.js'

export interface OutboxCourierOptions {
  /** Minimum jitter (ms) for non-author fallback couriers (default 1000). */
  readonly minJitterMs?: number
  /** Maximum jitter (ms) for non-author fallback couriers (default 4000). */
  readonly maxJitterMs?: number
  /** Whether to automatically prune delivered rows via `ackOutbox` once final (default true). */
  readonly ack?: boolean
}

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

/** Deterministic per-(device, row) jitter in `[minMs, maxMs]` to prevent multi-member stampedes. */
export function courierJitterMs(deviceId: string, rowId: string, minMs = 1_000, maxMs = 4_000): number {
  if (maxMs <= minMs) return minMs
  const h = blake3Sync(utf8(`${deviceId}\0${rowId}`))
  const v = ((h[0]! << 8) | h[1]!) / 65_535
  return Math.round(minMs + v * (maxMs - minMs))
}

/**
 * O(1)-idle check for pending intra-log outbox deliveries and lazy acks.
 * When every settled domain has an empty `out` map, allocates nothing and returns all-idle.
 */
export function hasPendingOutbox(app: LogApplicationSession, options: OutboxCourierOptions = {}): OutboxScheduleInfo {
  const minMs = options.minJitterMs ?? 1_000
  const maxMs = options.maxJitterMs ?? 4_000
  const wantAck = options.ack !== false
  let ownDue = false
  let otherDelayMs: number | null = null
  let ackDue = false
  let pendingCount = 0
  let ackCount = 0

  for (const spec of domainsOf(app.genesis).records) {
    const sourceDomain = spec.domain
    const sourceEngine = app.session.settledEngine(sourceDomain)
    if (sourceEngine === undefined) continue
    const outMap = sourceEngine.outboxRows()
    if (outMap.size === 0) continue

    for (const [receiverKey, rowsById] of outMap) {
      if (rowsById.size === 0) continue
      const target = parseOutboxReceiverKey(receiverKey)
      if (target === null || target.logId !== undefined) continue
      if (domainsOf(app.genesis).get(target.domain) === undefined) continue
      const targetEngine = app.session.getEngine(target.domain)
      const targetMarks = targetEngine.onceMarks()
      const targetSettled = wantAck ? app.session.settledEngine(target.domain) : undefined
      const settledMarks = targetSettled?.onceMarks()

      for (const row of rowsById.values()) {
        const mNames = app.session.outboxOnceMarkNames(sourceDomain, receiverKey, row, target.topic)
        const deliveredMark = mNames.find(m => targetMarks.peek(m) !== null)
        if (deliveredMark !== undefined) {
          if (wantAck && settledMarks?.peek(deliveredMark) != null) {
            ackDue = true
            ackCount++
          }
          continue
        }
        pendingCount++
        if (row.author === app.id) {
          ownDue = true
        } else {
          const d = courierJitterMs(app.id, row.id, minMs, maxMs)
          if (otherDelayMs === null || d < otherDelayMs) otherDelayMs = d
        }
      }
    }
  }
  return { ownDue, otherDelayMs, ackDue, pendingCount, ackCount }
}
