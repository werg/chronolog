/**
 * Whether a session has outbox rows to deliver or to take back, and when. Every session asks after each
 * change; what delivers them (`outbox-courier.ts`) loads with the first row.
 */
import { blake3Sync, takeOldest, utf8 } from '@chronolog/canonical'
import { parseOutboxReceiverKey, type OutboxRow, type OutboxTarget } from '@chronolog/kernel'
import type { LogApplicationSession } from './log-application.js'

export interface OutboxScheduleInfo {
  /** At least one pending row was authored by this device (author-first 0 ms fast path). */
  readonly ownDue: boolean
  /** Earliest deterministic jitter delay (ms) for pending rows authored by other devices, or null. */
  readonly otherDelayMs: number | null
  /** At least one row can be pruned via `ackOutbox`: it has a final `once` mark in the receiver, or its end is past. */
  readonly ackDue: boolean
  /** Total undelivered settled sibling-domain outbox rows readable by this device, those that rest among them. */
  readonly pendingCount: number
  /** Total settled outbox rows, delivered or expired, ready to prune via `ackOutbox`. */
  readonly ackCount: number
}

/** The open rows that one domain of `from` has for one topic. */
export interface OutboxGroup {
  readonly sourceDomain: string
  readonly receiverKey: string
  readonly target: OutboxTarget
  readonly rows: readonly OutboxRow[]
}

/** Whether the end of `row` is past: nobody can take it any more, and `ackOutbox` needs no mark for it. */
const expired = ({ ends }: OutboxRow): boolean => ends !== null && ends < Date.now()

/** The final outbox rows of each domain of `from` by receiver, without those that an entry not yet final took out. */
function* openRows(from: LogApplicationSession): Generator<OutboxGroup> {
  for (const { domain: sourceDomain } of from.session.domains) {
    const outMap = from.session.settledEngine(sourceDomain)?.outboxRows()
    if (outMap === undefined || outMap.size === 0) continue
    const live = from.session.getEngine(sourceDomain).outboxRows()
    for (const [receiverKey, rowsById] of outMap) {
      const target = parseOutboxReceiverKey(receiverKey), rows = [...rowsById.values()].filter(({ id }) => live.get(receiverKey)?.has(id) === true)
      if (target !== null && rows.length > 0) yield { sourceDomain, receiverKey, target, rows }
    }
  }
}

/**
 * The expired rows of `from`, whoever they were for: also a log that isn't linked, or a domain that this device can't read. A session takes its own out, and no
 * other does.
 */
export const expiredGroups = (from: LogApplicationSession): readonly OutboxGroup[] =>
  [...openRows(from)].map(group => ({ ...group, rows: group.rows.filter(expired) })).filter(({ rows }) => rows.length > 0)

/** The final outbox rows of `from` that topics of `to` can still take or have taken. `to` is the same session for messages between domains of one log. */
export function outboxGroups(from: LogApplicationSession, to: LogApplicationSession): readonly OutboxGroup[] {
  const out: OutboxGroup[] = []
  for (const group of openRows(from)) {
    const { target } = group, rows = group.rows.filter(row => !expired(row))
    if (rows.length > 0 && target.logId === (from === to ? undefined : to.logId) && to.session.peerDomain(target.domain) !== undefined) out.push({ ...group, rows })
  }
  return out
}

/** The names that the mark of `row` can have at its receiver, which has the row once one of them stands there. */
export const markNamesOf = (from: LogApplicationSession, { sourceDomain, receiverKey, target }: OutboxGroup, row: OutboxRow): readonly string[] =>
  from.session.outboxOnceMarkNames(sourceDomain, receiverKey, row, target.topic)

/** For how long a row rests that its receiver refuses, at first. Each refusal doubles it. */
const REST_MS = 60_000
const LONGEST_REST_MS = 3_600_000
/** How many of them a session remembers. */
const RESTING_KEPT = 4096

/**
 * Rows that the topic which has to take them, or take them back, refuses as it is now: its program takes none from there, this device may not write
 * there, or they came too late. Such a row stays in `out`, so each session would try it again with every change. It rests instead, until its time is
 * over or the topic runs another program. By the session that would write.
 */
const resting = new WeakMap<LogApplicationSession, Map<string, { readonly program: string | undefined; readonly untilMs: number; readonly restMs: number }>>()

const restKey = (kind: 'deliver' | 'ack', from: string, { sourceDomain, receiverKey }: OutboxGroup, id: string): string => JSON.stringify([kind, from, sourceDomain, receiverKey, id])
const programOf = (writer: LogApplicationSession, topic: string): string | undefined => writer.session.getEngine(topic).programAt(topic)

export function rests(writer: LogApplicationSession, kind: 'deliver' | 'ack', from: LogApplicationSession, group: OutboxGroup, { id }: OutboxRow, topic: string): boolean {
  const rest = resting.get(writer)?.get(restKey(kind, from.logId, group, id))
  return rest !== undefined && rest.untilMs > Date.now() && rest.program === programOf(writer, topic)
}

/** `topic` of `writer` refused `row`. */
export function letRest(writer: LogApplicationSession, kind: 'deliver' | 'ack', from: LogApplicationSession, group: OutboxGroup, { id }: OutboxRow, topic: string): void {
  let all = resting.get(writer)
  if (all === undefined) resting.set(writer, all = new Map<string, { readonly program: string | undefined; readonly untilMs: number; readonly restMs: number }>())
  const key = restKey(kind, from.logId, group, id), program = programOf(writer, topic), before = all.get(key)
  const restMs = before === undefined || before.program !== program ? REST_MS : Math.min(LONGEST_REST_MS, before.restMs * 2)
  if (before === undefined && all.size >= RESTING_KEPT) takeOldest(all)
  all.set(key, { program, untilMs: Date.now() + restMs, restMs })
}

/** How long this device leaves another's row to its author, 1 to 4 s: for each device and row another time, so that not all deliver it at once. */
function courierJitterMs(deviceId: string, rowId: string): number {
  const h = blake3Sync(utf8(`${deviceId}\0${rowId}`))
  const v = ((h[0]! << 8) | h[1]!) / 65_535
  return Math.round(1_000 + v * 3_000)
}

/** Check for pending intra-log outbox deliveries and lazy acks. It reads nothing where every settled domain has an empty `out` map. */
export function hasPendingOutbox(app: LogApplicationSession): OutboxScheduleInfo {
  let ownDue = false
  let otherDelayMs: number | null = null
  let ackDue = false
  let pendingCount = 0
  let ackCount = 0

  for (const group of outboxGroups(app, app)) {
    const { target } = group, marks = app.session.getEngine(target.domain).onceMarks(), settled = app.session.settledEngine(target.domain)?.onceMarks()
    for (const row of group.rows) {
      // A mark that is still in storage counts as none here: the courier loads it
      const mark = markNamesOf(app, group, row).find(name => typeof marks.peek(name) === 'string')
      if (mark !== undefined) {
        if (settled === undefined || settled.peek(mark) === null) continue
        ackCount++
        ackDue ||= !rests(app, 'ack', app, group, row, row.source)
        continue
      }
      pendingCount++
      if (rests(app, 'deliver', app, group, row, target.topic)) continue
      if (row.author === app.id) ownDue = true
      else otherDelayMs = Math.min(otherDelayMs ?? Infinity, courierJitterMs(app.id, row.id))
    }
  }
  for (const group of expiredGroups(app)) for (const row of group.rows) {
    ackCount++
    ackDue ||= !rests(app, 'ack', app, group, row, row.source)
  }
  return { ownDue, otherDelayMs, ackDue, pendingCount, ackCount }
}
