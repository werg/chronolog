/**
 * Stampede-free intra-log & cross-log outbox auto-delivery courier and lazy GC ack (`docs/CROSS_DOMAIN.md §2.3`).
 *
 * - Zero idle cost: skips domains whose `out` map is empty.
 * - Author-first + deterministic hash-seeded jitter: the originating device delivers immediately
 *   once a signed root covers its outbox row; other dual-key members wait on deterministic jitter
 *   and cancel as soon as the receiver's `once` mark arrives.
 * - Batching: packs up to `MAX_OUTBOX_DELIVER_BATCH` (16) pending rows per `(sourceDomain, target)`
 *   into one `applyOutbox` entry (one Merkle witness, one ML-DSA-65 signature).
 * - Cross-log: `deliverCrossLogOutbox` / `ackCrossLogOutbox` drain `out/<logId:domain:topic>/*`
 *   when two logs are linked via `hearFrom()`.
 * - Lazy GC: `ackDeliveredOutbox` / `ackCrossLogOutbox` prove the receiver's `once` mark back to
 *   the sender via `ackOutbox`, pruning delivered rows so `out` stays small (< 1,000 open rows).
 */
import { blake3Sync, bytesToHex, utf8 } from '@chronolog/canonical'
import { ACK_OUTBOX, APPLY_OUTBOX, MAX_OUTBOX_DELIVER_BATCH, MAX_OUTBOX_PER_PART, MAX_SHOWN_ROWS, markPath, parseOutboxReceiverKey, type OutboxRow } from '@chronolog/kernel'
import { preloadStateTree } from '@chronolog/state-tree'
import type { LogApplicationSession } from './log-application.js'
import type { ShowRow } from './show-rows.js'

const MAX_OUTBOX_ACK_BATCH = Math.min(MAX_OUTBOX_PER_PART, MAX_SHOWN_ROWS)

export interface OutboxCourierResult {
  /** Number of outbox rows delivered across domains or logs. */
  readonly delivered: number
  /** Number of delivery entries submitted (batched). */
  readonly batches: number
}

export interface OutboxAckResult {
  /** Number of delivered outbox rows pruned via verified `ackOutbox`. */
  readonly acked: number
}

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

  for (const spec of app.genesis.domains) {
    const sourceDomain = spec.domain
    const sourceEngine = app.session.settledEngine(sourceDomain)
    if (sourceEngine === undefined) continue
    const outMap = sourceEngine.outboxRows()
    if (outMap.size === 0) continue

    for (const [receiverKey, rowsById] of outMap) {
      if (rowsById.size === 0) continue
      const target = parseOutboxReceiverKey(receiverKey)
      if (target === null || target.logId !== undefined) continue
      if (!app.genesis.domains.some(d => d.domain === target.domain)) continue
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

/**
 * Deliver all pending sibling-domain outbox rows readable and writable by `app`.
 * Respects `onlyOwn` (author-first fast path) or delivers all undelivered rows in batches.
 */
export async function deliverPendingOutbox(
  app: LogApplicationSession,
  options: { readonly onlyOwn?: boolean; readonly maxBatch?: number } = {},
): Promise<OutboxCourierResult> {
  const maxBatch = Math.max(1, Math.min(MAX_OUTBOX_DELIVER_BATCH, options.maxBatch ?? MAX_OUTBOX_DELIVER_BATCH))
  let delivered = 0
  let batches = 0

  await preloadStateTree()
  for (const spec of app.genesis.domains) {
    const sourceDomain = spec.domain
    const sourceEngine = app.session.settledEngine(sourceDomain)
    if (sourceEngine === undefined) continue
    const outMap = sourceEngine.outboxRows()
    if (outMap.size === 0) continue

    for (const [receiverKey, rowsById] of outMap) {
      if (rowsById.size === 0) continue
      const target = parseOutboxReceiverKey(receiverKey)
      // Intra-log sibling delivery only (`logId === undefined`)
      if (target === null || target.logId !== undefined) continue
      if (!app.genesis.domains.some(d => d.domain === target.domain)) continue
      const targetEngine = app.session.getEngine(target.domain)
      const targetMarks = targetEngine.onceMarks()

      const pending: OutboxRow[] = []
      for (const row of rowsById.values()) {
        if (options.onlyOwn === true && row.author !== app.id) continue
        const mNames = app.session.outboxOnceMarkNames(sourceDomain, receiverKey, row, target.topic)
        if (mNames.some(m => targetMarks.peek(m) !== null)) continue
        pending.push(row)
      }
      if (pending.length === 0) continue

      for (let i = 0; i < pending.length; i += maxBatch) {
        const chunk = pending.slice(i, i + maxBatch)
        const showRows: ShowRow[] = []
        for (const row of chunk) {
          showRows.push({ path: ['out', receiverKey, row.id], taker: ['topic', target.topic] })
          showRows.push({ path: ['out', receiverKey, row.id, 'source'], taker: null })
          showRows.push({ path: ['out', receiverKey, row.id, 'head'], taker: null })
        }
        const shown = await app.show(sourceDomain, showRows, { self: true })
        if (shown === null) break
        const items = chunk.map(r => ({ id: r.id, source: r.source, payload: r.payload, entry: r.entry }))
        const op = await app.submit({
          updates: [{ topic: target.topic, command: APPLY_OUTBOX, input: { items } }],
          shown,
        })
        const res = await op.materialized()
        if (res.outcome === 'accepted') {
          delivered += chunk.length
          batches++
        }
      }
    }
  }
  return { delivered, batches }
}

/**
 * Prune delivered sibling-domain outbox rows from their sending domains by showing the receiving
 * domain's final `once` mark back via `ackOutbox`.
 */
export async function ackDeliveredOutbox(app: LogApplicationSession): Promise<OutboxAckResult> {
  let acked = 0
  await preloadStateTree()
  for (const spec of app.genesis.domains) {
    const sourceDomain = spec.domain
    const sourceEngine = app.session.settledEngine(sourceDomain)
    if (sourceEngine === undefined) continue
    const outMap = sourceEngine.outboxRows()
    if (outMap.size === 0) continue

    for (const [receiverKey, rowsById] of outMap) {
      if (rowsById.size === 0) continue
      const target = parseOutboxReceiverKey(receiverKey)
      if (target === null || target.logId !== undefined) continue
      const targetSettled = app.session.settledEngine(target.domain)
      if (targetSettled === undefined) continue
      const targetMarks = targetSettled.onceMarks()

      const bySourceTopic = new Map<string, Array<{ readonly row: OutboxRow; readonly markName: string }>>()
      for (const row of rowsById.values()) {
        const mName = app.session.outboxOnceMarkNames(sourceDomain, receiverKey, row, target.topic).find(m => targetMarks.peek(m) !== null)
        if (mName === undefined) continue
        const list = bySourceTopic.get(row.source) ?? []
        list.push({ row, markName: mName })
        bySourceTopic.set(row.source, list)
      }

      for (const [sourceTopic, entries] of bySourceTopic) {
        for (let i = 0; i < entries.length; i += MAX_OUTBOX_ACK_BATCH) {
          const chunk = entries.slice(i, i + MAX_OUTBOX_ACK_BATCH)
          const showRows: ShowRow[] = chunk.map(({ markName: mName }) => ({ path: ['once', ...markPath(mName)], taker: null }))
          const shown = await app.show(target.domain, showRows, { self: true })
          if (shown === null) break
          const op = await app.submit({
            updates: [{ topic: sourceTopic, command: ACK_OUTBOX, input: { items: chunk.map(({ row }) => ({ receiver: receiverKey, id: row.id })) } }],
            shown,
          })
          const res = await op.materialized()
          if (res.outcome === 'accepted') acked += chunk.length
        }
      }
    }
  }
  return { acked }
}

/** Find a named source on `app`'s authority registers matching `(sourceLogId, sourceDomain)`. */
function findSourceName(app: LogApplicationSession, targetDomain: string, sourceLogId: string, sourceDomain: string): string | undefined {
  const regs = app.session.authority?.latest().registers
  if (regs === undefined) return undefined
  const suffix = `/${targetDomain}`
  for (const [key, rule] of regs.domainSources) {
    if (!key.endsWith(suffix)) continue
    const of = rule['of']
    if (Array.isArray(of) && of.length === 2) {
      const rawLog: unknown = of[0]
      const logHex = rawLog instanceof Uint8Array ? bytesToHex(rawLog) : rawLog
      if (logHex === sourceLogId && of[1] === sourceDomain) {
        return key.slice(0, -suffix.length)
      }
    }
  }
  return undefined
}

/**
 * Deliver pending cross-log outbox rows emitted by `fromApp` targeting `toApp` (`out/<toLogId:domain:topic>/*`).
 * Uses a named `source` if `toApp` registered one for `(fromApp.logId, sourceDomain)`, otherwise self-introducing `[logId, domain]`.
 */
export async function deliverCrossLogOutbox(
  fromApp: LogApplicationSession,
  toApp: LogApplicationSession,
  options: { readonly maxBatch?: number } = {},
): Promise<OutboxCourierResult> {
  if (fromApp.logId === toApp.logId) return { delivered: 0, batches: 0 }
  const maxBatch = Math.max(1, Math.min(MAX_OUTBOX_DELIVER_BATCH, options.maxBatch ?? MAX_OUTBOX_DELIVER_BATCH))
  let delivered = 0
  let batches = 0

  await preloadStateTree()
  for (const spec of fromApp.genesis.domains) {
    const sourceDomain = spec.domain
    const sourceEngine = fromApp.session.settledEngine(sourceDomain)
    if (sourceEngine === undefined) continue
    const outMap = sourceEngine.outboxRows()
    if (outMap.size === 0) continue

    for (const [receiverKey, rowsById] of outMap) {
      if (rowsById.size === 0) continue
      const target = parseOutboxReceiverKey(receiverKey)
      if (target === null || target.logId !== toApp.logId) continue
      if (!toApp.genesis.domains.some(d => d.domain === target.domain)) continue
      const targetEngine = toApp.session.getEngine(target.domain)
      const targetMarks = targetEngine.onceMarks()

      const pending: OutboxRow[] = []
      for (const row of rowsById.values()) {
        const mNames = fromApp.session.outboxOnceMarkNames(sourceDomain, receiverKey, row, target.topic)
        if (mNames.some(m => targetMarks.peek(m) !== null)) continue
        pending.push(row)
      }
      if (pending.length === 0) continue

      const asName = findSourceName(toApp, target.domain, fromApp.logId, sourceDomain)
      for (let i = 0; i < pending.length; i += maxBatch) {
        const chunk = pending.slice(i, i + maxBatch)
        const showRows: ShowRow[] = []
        for (const row of chunk) {
          showRows.push({ path: ['out', receiverKey, row.id], taker: ['topic', target.topic] })
          showRows.push({ path: ['out', receiverKey, row.id, 'source'], taker: null })
          showRows.push({ path: ['out', receiverKey, row.id, 'head'], taker: null })
        }
        const shown = await fromApp.show(sourceDomain, showRows, asName !== undefined ? { as: asName } : undefined)
        if (shown === null) break
        const items = chunk.map(r => ({ id: r.id, source: r.source, payload: r.payload, entry: r.entry }))
        const op = await toApp.submit({
          updates: [{ topic: target.topic, command: APPLY_OUTBOX, input: { items } }],
          shown,
        })
        const res = await op.materialized()
        if (res.outcome === 'accepted') {
          delivered += chunk.length
          batches++
        }
      }
    }
  }
  return { delivered, batches }
}

/**
 * Prune delivered cross-log outbox rows from `fromApp` by showing `toApp`'s final `once` marks back via `ackOutbox`.
 */
export async function ackCrossLogOutbox(fromApp: LogApplicationSession, toApp: LogApplicationSession): Promise<OutboxAckResult> {
  if (fromApp.logId === toApp.logId) return { acked: 0 }
  let acked = 0
  await preloadStateTree()
  for (const spec of fromApp.genesis.domains) {
    const sourceDomain = spec.domain
    const sourceEngine = fromApp.session.settledEngine(sourceDomain)
    if (sourceEngine === undefined) continue
    const outMap = sourceEngine.outboxRows()
    if (outMap.size === 0) continue

    for (const [receiverKey, rowsById] of outMap) {
      if (rowsById.size === 0) continue
      const target = parseOutboxReceiverKey(receiverKey)
      if (target === null || target.logId !== toApp.logId) continue
      const targetSettled = toApp.session.settledEngine(target.domain)
      if (targetSettled === undefined) continue
      const targetMarks = targetSettled.onceMarks()

      const bySourceTopic = new Map<string, Array<{ readonly row: OutboxRow; readonly markName: string }>>()
      for (const row of rowsById.values()) {
        const mName = fromApp.session.outboxOnceMarkNames(sourceDomain, receiverKey, row, target.topic).find(m => targetMarks.peek(m) !== null)
        if (mName === undefined) continue
        const list = bySourceTopic.get(row.source) ?? []
        list.push({ row, markName: mName })
        bySourceTopic.set(row.source, list)
      }

      const asName = findSourceName(fromApp, sourceDomain, toApp.logId, target.domain)
      for (const [sourceTopic, entries] of bySourceTopic) {
        for (let i = 0; i < entries.length; i += MAX_OUTBOX_ACK_BATCH) {
          const chunk = entries.slice(i, i + MAX_OUTBOX_ACK_BATCH)
          const showRows: ShowRow[] = chunk.map(({ markName: mName }) => ({ path: ['once', ...markPath(mName)], taker: null }))
          const shown = await toApp.show(target.domain, showRows, asName !== undefined ? { as: asName } : undefined)
          if (shown === null) break
          const op = await fromApp.submit({
            updates: [{ topic: sourceTopic, command: ACK_OUTBOX, input: { items: chunk.map(({ row }) => ({ receiver: receiverKey, id: row.id })) } }],
            shown,
          })
          const res = await op.materialized()
          if (res.outcome === 'accepted') acked += chunk.length
        }
      }
    }
  }
  return { acked }
}
