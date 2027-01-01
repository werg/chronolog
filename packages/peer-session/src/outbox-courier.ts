/**
 * Stampede-free intra-log & cross-log outbox auto-delivery courier and lazy GC ack (`docs/CROSS_DOMAIN.md §2.3`).
 *
 * - Author-first + deterministic hash-seeded jitter (`outbox-pending.ts`): the originating device delivers immediately
 *   once a signed root covers its outbox row; other dual-key members wait on deterministic jitter
 *   and cancel as soon as the receiver's `once` mark arrives.
 * - Batching: packs up to `MAX_OUTBOX_DELIVER_BATCH` (16) pending rows per `(sourceDomain, target)`
 *   into one `applyOutbox` entry (one Merkle witness, one ML-DSA-65 signature).
 * - Nothing is written that would be refused: each entry is tried here first. Of a batch that the receiver refuses, the rows that it takes go
 *   without the others, which rest (`letRest`).
 * - Cross-log: the same two functions, from a log to one that is linked to it via `hearFrom()` (`to`).
 * - Lazy GC: `ackDeliveredOutbox` proves the receiver's `once` mark back to the sender via `ackOutbox`, pruning
 *   delivered rows so `out` stays small (< 1,000 open rows). Rows whose end is past are never delivered, and go without a mark.
 */
import { bytesToHex } from '@chronolog/canonical'
import { ACK_OUTBOX, APPLY_OUTBOX, MAX_OUTBOX_DELIVER_BATCH, MAX_OUTBOX_PER_PART, MAX_SHOWN_ROWS, markPath, TopicPageMiss, type OnceMarks, type OutboxRow } from '@chronolog/kernel'
import { preloadStateTree } from '@chronolog/state-tree'
import type { LogApplicationSession } from './log-application.js'
import { expiredGroups, letRest, markNamesOf, outboxGroups, rests, type OutboxGroup } from './outbox-pending.js'
import type { ShowRow } from './show-rows.js'

const MAX_OUTBOX_ACK_BATCH = Math.min(MAX_OUTBOX_PER_PART, MAX_SHOWN_ROWS)

export interface OutboxCourierResult {
  /** Number of outbox rows delivered across domains or logs. */
  readonly delivered: number
  /** Number of delivery entries submitted (batched). */
  readonly batches: number
}

export interface OutboxAckResult {
  /** Number of delivered and expired outbox rows pruned via verified `ackOutbox`. */
  readonly acked: number
}

/** The mark of `row` among `marks` of its receiver, which has it then; undefined while it was not delivered. */
async function deliveredMark(from: LogApplicationSession, group: OutboxGroup, row: OutboxRow, marks: OnceMarks): Promise<string | undefined> {
  for (const name of markNamesOf(from, group, row)) for (;;) {
    try { if (marks.get(name) !== null) return name; break } catch (error) {
      if (!(error instanceof TopicPageMiss)) throw error
      await error.page.hydrate()
    }
  }
  return undefined
}

/** One entry of `writer` that carries rows `shown` of `reader`, whose `domain` they stand in. */
interface Carried {
  readonly writer: LogApplicationSession
  readonly reader: LogApplicationSession
  readonly domain: string
  /** The domain that is written. */
  readonly into: string
  readonly topic: string
  readonly command: string
}

/**
 * Write `items` in one entry, or in several where `writer` would refuse some of them: `refused` hears of each of those. Returns how many rows went,
 * and in how many entries. None go while no signed state shows them; items without rows need none.
 */
async function carry<T>({ writer, reader, domain, into, topic, command }: Carried, items: readonly T[], rowsOf: (item: T) => readonly ShowRow[], inputOf: (item: T) => unknown, refused: (item: T) => void): Promise<{ rows: number; entries: number }> {
  if (items.length === 0) return { rows: 0, entries: 0 }
  const as = writer === reader ? undefined : findSourceName(writer, into, reader.logId, domain), rows = items.flatMap(rowsOf)
  const shown = rows.length === 0 ? undefined : await reader.show(domain, rows, writer === reader ? { self: true } : as === undefined ? undefined : { as })
  if (shown === null) return { rows: 0, entries: 0 }
  const evidence = shown === undefined ? {} : { shown }, update = { topic, command, input: { items: items.map(inputOf) } }
  if ((await writer.session.simulateCommand({ parts: [update], ...evidence })).outcomes.some(({ status }) => status !== 'accepted')) {
    if (items.length === 1) { refused(items[0]!); return { rows: 0, entries: 0 } }
    const half = items.length >> 1, went = { rows: 0, entries: 0 }
    for (const part of [items.slice(0, half), items.slice(half)]) {
      const { rows, entries } = await carry({ writer, reader, domain, into, topic, command }, part, rowsOf, inputOf, refused)
      went.rows += rows
      went.entries += entries
    }
    return went
  }
  const { outcome } = await (await writer.submit({ updates: [update], ...evidence })).materialized()
  if (outcome === 'accepted') return { rows: items.length, entries: 1 }
  // It changed meanwhile, or the service refuses this device
  items.forEach(refused)
  return { rows: 0, entries: 0 }
}

/**
 * Deliver the pending outbox rows of `from` for topics of `to`, by default its own other domains, that this device may read and write.
 * `onlyOwn`: those that this device wrote (author-first fast path).
 */
export async function deliverPendingOutbox(
  from: LogApplicationSession,
  { to = from, onlyOwn = false, maxBatch: most = MAX_OUTBOX_DELIVER_BATCH }: { readonly to?: LogApplicationSession; readonly onlyOwn?: boolean; readonly maxBatch?: number } = {},
): Promise<OutboxCourierResult> {
  const maxBatch = Math.max(1, Math.min(MAX_OUTBOX_DELIVER_BATCH, most))
  let delivered = 0, batches = 0
  await preloadStateTree()
  for (const group of outboxGroups(from, to)) {
    const { sourceDomain, receiverKey, target } = group, marks = to.session.getEngine(target.domain).onceMarks()
    const pending: OutboxRow[] = []
    for (const row of group.rows) {
      if ((onlyOwn && row.author !== from.id) || rests(to, 'deliver', from, group, row, target.topic)) continue
      if (await deliveredMark(from, group, row, marks) === undefined) pending.push(row)
    }
    for (let i = 0; i < pending.length; i += maxBatch) {
      const { rows, entries } = await carry(
        { writer: to, reader: from, domain: sourceDomain, into: target.domain, topic: target.topic, command: APPLY_OUTBOX }, pending.slice(i, i + maxBatch),
        ({ id }) => [
          { path: ['out', receiverKey, id], taker: ['topic', target.topic] },
          { path: ['out', receiverKey, id, 'source'], taker: null },
          { path: ['out', receiverKey, id, 'head'], taker: null },
        ],
        ({ id, source, payload, entry }) => ({ id, source, payload, entry }),
        row => { letRest(to, 'deliver', from, group, row, target.topic) },
      )
      delivered += rows
      batches += entries
    }
  }
  return { delivered, batches }
}

/**
 * Prune the rows of `from` that topics of `to` have, by showing the final `once` marks of these back via `ackOutbox`. With its own domains, also those rows that
 * nobody can take any more.
 */
export async function ackDeliveredOutbox(from: LogApplicationSession, { to = from }: { readonly to?: LogApplicationSession } = {}): Promise<OutboxAckResult> {
  let acked = 0
  await preloadStateTree()
  for (const group of outboxGroups(from, to)) {
    const { sourceDomain, receiverKey, target } = group, marks = to.session.settledEngine(target.domain)?.onceMarks()
    if (marks === undefined) continue
    const bySource = new Map<string, { readonly row: OutboxRow; readonly mark: string }[]>()
    for (const row of group.rows) {
      if (rests(from, 'ack', from, group, row, row.source)) continue
      const mark = await deliveredMark(from, group, row, marks)
      if (mark === undefined) continue
      const list = bySource.get(row.source)
      if (list === undefined) bySource.set(row.source, [{ row, mark }])
      else list.push({ row, mark })
    }
    for (const [topic, delivered] of bySource) for (let i = 0; i < delivered.length; i += MAX_OUTBOX_ACK_BATCH) {
      acked += (await carry(
        { writer: from, reader: to, domain: target.domain, into: sourceDomain, topic, command: ACK_OUTBOX }, delivered.slice(i, i + MAX_OUTBOX_ACK_BATCH),
        ({ mark }) => [{ path: ['once', ...markPath(mark)], taker: null }],
        ({ row }) => ({ receiver: receiverKey, id: row.id }),
        ({ row }) => { letRest(from, 'ack', from, group, row, topic) },
      )).rows
    }
  }
  if (from === to) for (const group of expiredGroups(from)) {
    const bySource = new Map<string, OutboxRow[]>()
    for (const row of group.rows) {
      if (rests(from, 'ack', from, group, row, row.source)) continue
      const list = bySource.get(row.source)
      if (list === undefined) bySource.set(row.source, [row])
      else list.push(row)
    }
    for (const [topic, over] of bySource) for (let i = 0; i < over.length; i += MAX_OUTBOX_PER_PART) {
      acked += (await carry(
        { writer: from, reader: from, domain: group.sourceDomain, into: group.sourceDomain, topic, command: ACK_OUTBOX }, over.slice(i, i + MAX_OUTBOX_PER_PART),
        () => [],
        ({ id }) => ({ receiver: group.receiverKey, id }),
        row => { letRest(from, 'ack', from, group, row, topic) },
      )).rows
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
