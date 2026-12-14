import { compareEntryKeys } from '@chronolog/canonical'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
import { awaitOwnedTask } from './lifetime.js'
import type { LogApplicationSession, LogReadView, LogEvent, LogEvents, LogOperationInspection, LogRevision } from './log-application.js'
import { rejectionCodeOf } from './log-application.js'

export type EventForwarderSession = Pick<LogApplicationSession, 'applicationId' | 'signal' | 'onChange' | 'onStatus' | 'readView'>

/** A private durable exporter checkpoint, not an application ordering cursor or a UI draft store. */
export interface EventForwarderCheckpoint { load(): string | undefined | Promise<string | undefined>; save(state: string): void | Promise<void> }
export type EventDeliveryObservation = Pick<LogOperationInspection, 'stored' | 'materialized' | 'retained' | 'finalized' | 'excluded'>
export interface EventProjection { readonly name: string; readonly payload: unknown }
export type EventDeliveryProjection<Projected extends EventProjection> = Projected & { readonly observation: EventDeliveryObservation; readonly change: 'upsert' | 'retract' }
export interface EventForwarderOptions<Projected extends EventProjection> {
  readonly session: EventForwarderSession
  readonly topics?: readonly string[]
  readonly limit?: number
  /** Change this local exporter label when projection meaning changes. It never freezes database schema. */
  readonly scope?: string
  readonly maxEvents?: number
  readonly maxBytes?: number
  readonly checkpoint: EventForwarderCheckpoint
  readonly project: (event: LogEvent, batch: LogEvents, context: { readonly view: LogReadView; readonly observation: EventDeliveryObservation }) => Projected | null | undefined | Promise<Projected | null | undefined>
  readonly deliver: (projected: EventDeliveryProjection<Projected>, event: LogEvent, batch: LogEvents, signal: AbortSignal) => void | Promise<void>
  readonly signal?: AbortSignal
}
interface Entry<Projected> { readonly event: LogEvent; readonly projected: Projected; readonly observation: EventDeliveryObservation; readonly revision: LogRevision; readonly present: boolean; readonly acknowledged: boolean }
interface Checkpoint<Projected> { readonly format: 'log-event-outbox-v1'; readonly scope: string; readonly entries: Readonly<Record<string, Entry<Projected>>> }
function check(condition: unknown, code: string): asserts condition { if (!condition) throw Object.assign(new Error(code), { code }) }
/**
 * Reconciles effective snapshots by stable event ID. A projection can withdraw an earlier export.
 * Only a verified captured fold can produce a delivery. The pending ledger is durable BEFORE
 * external delivery, so lost replies retry the same identity. Delivery must be idempotent; this helper
 * does not promise exactly-once external effects or turn finality into a retention promise.
 */
export async function forwardSessionEvents<Projected extends EventProjection>(options: EventForwarderOptions<Projected>): Promise<void> {
  const { session, checkpoint, project, deliver } = options, limit = options.limit ?? 32, maxEvents = options.maxEvents ?? 10_000, maxBytes = options.maxBytes ?? 8 * 1024 * 1024
  check(Number.isSafeInteger(limit) && limit >= 1 && limit <= 256 && Number.isSafeInteger(maxEvents) && maxEvents >= 1 && maxEvents <= 100_000 && Number.isSafeInteger(maxBytes) && maxBytes >= 1024 && maxBytes <= 32 * 1024 * 1024, 'EVENT_FORWARDER_LIMIT_INVALID')
  const topics = options.topics === undefined ? undefined : [...new Set(options.topics)].sort()
  check(topics === undefined || topics.length <= 128 && topics.every(topic => typeof topic === 'string' && topic.length > 0 && topic.length <= 128), 'EVENT_FORWARDER_TOPICS_INVALID')
  const scope = JSON.stringify([session.applicationId, options.scope ?? 'default', topics ?? null]), owner = new AbortController(), signal = AbortSignal.any([owner.signal, session.signal, ...(options.signal === undefined ? [] : [options.signal])])
  const serialize = (value: unknown): string => {
    const encoded = encodeLogWire(value)
    check(new TextEncoder().encode(encoded).length <= maxBytes, 'EVENT_FORWARDER_CHECKPOINT_LIMIT')
    return encoded
  }
  let entries = new Map<string, Entry<Projected>>(), dirty = true, wake: (() => void) | undefined
  const invalidate = (): void => { dirty = true; wake?.() }
  let stopStatus: (() => void) | undefined, stopChange: (() => void) | undefined
  const save = async (): Promise<void> => { check(entries.size <= maxEvents * 2, 'EVENT_FORWARDER_ENTRY_LIMIT'); const state: Checkpoint<Projected> = { format: 'log-event-outbox-v1', scope, entries: Object.fromEntries([...entries].sort(compareEntryKeys)) }; await awaitOwnedTask(signal, () => checkpoint.save(serialize(state))) }
  // A peer's writes have no local authoring receipt. Observe the same fold as the event.
  const observation = (event: LogEvent, revision: LogRevision, present: boolean): EventDeliveryObservation => ({
    stored: true, retained: [], excluded: false, finalized: present && event.final,
    materialized: present ? { opId: event.opId, revision, outcome: event.outcome === 'accepted' ? 'accepted' : 'rejected',
      rejectionCode: rejectionCodeOf(event.reason ?? undefined) ?? null } : null,
  })
  try {
    const raw = await awaitOwnedTask(signal, () => checkpoint.load())
    if (raw !== undefined) {
      check(typeof raw === 'string' && new TextEncoder().encode(raw).length <= maxBytes, 'EVENT_FORWARDER_CHECKPOINT_LIMIT')
      let parsed: Checkpoint<Projected>
      try { parsed = decodeLogWire(raw) as Checkpoint<Projected> } catch { throw Object.assign(new Error('EVENT_FORWARDER_CHECKPOINT_INVALID'), { code: 'EVENT_FORWARDER_CHECKPOINT_INVALID' }) }
      check(parsed.format === 'log-event-outbox-v1' && parsed.scope === scope && parsed.entries !== null && typeof parsed.entries === 'object' && !Array.isArray(parsed.entries), 'EVENT_FORWARDER_CHECKPOINT_SCOPE_INVALID')
      entries = new Map<string, Entry<Projected>>(Object.entries(parsed.entries)); check(entries.size <= maxEvents * 2, 'EVENT_FORWARDER_ENTRY_LIMIT'); serialize(parsed)
      for (const [id, entry] of entries) check(entry.event?.id === id && typeof entry.event.opId === 'string' && entry.projected !== null && typeof entry.projected === 'object' && typeof entry.present === 'boolean' && typeof entry.acknowledged === 'boolean', 'EVENT_FORWARDER_CHECKPOINT_INVALID')
    }
    stopStatus = session.onStatus(invalidate)
    stopChange = session.onChange(invalidate)
    for (;;) {
      if (!dirty) { const waiting = new Promise<void>(resolve => { wake = resolve }); await awaitOwnedTask(signal, () => waiting) }
      signal.throwIfAborted(); if (!dirty) continue; dirty = false
      const desired = new Map<string, Entry<Projected>>(), opening = session.readView()
      const observed = new Set<string>()
      let view: LogReadView
      try { view = await awaitOwnedTask(signal, () => opening) }
      catch (error) { void opening.then(late => late.release()).catch(() => undefined); throw error }
      let batch: LogEvents = { revision: view.revision, events: [], cursor: '', hasMore: false }
      try {
        check(view.revision.basis.state !== 'provisional', 'EVENT_FORWARDER_UNVERIFIED_READ')
        check(view.applicationId === session.applicationId, 'EVENT_FORWARDER_READ_SCOPE_INVALID')
        let cursor: string | undefined, count = 0
        for (;;) {
          batch = await awaitOwnedTask(signal, () => view.readEvents({ ...(cursor === undefined ? {} : { cursor }), ...(topics === undefined ? {} : { topics }), limit }))
          check(batch.revision.digest === view.revision.digest, 'EVENT_FORWARDER_READ_INCOHERENT')
          check(batch.revision.basis.state !== 'provisional', 'EVENT_FORWARDER_UNVERIFIED_READ')
          for (const event of batch.events) {
            check(++count <= maxEvents && !observed.has(event.id), 'EVENT_FORWARDER_ENTRY_LIMIT')
            observed.add(event.id)
            const facts = observation(event, view.revision, true), projected = await awaitOwnedTask(signal, () => project(structuredClone(event), batch, { view, observation: structuredClone(facts) }))
            if (projected !== null && projected !== undefined) { check(typeof projected.name === 'string' && projected.name.length > 0 && projected.name.length <= 128, 'EVENT_FORWARDER_PROJECTION_INVALID'); serialize(projected); desired.set(event.id, { event: structuredClone(event), projected: structuredClone(projected), observation: facts, revision: view.revision, present: true, acknowledged: false }) }
          }
          if (!batch.hasMore) break
          check(batch.cursor !== null && batch.cursor !== cursor, 'EVENT_FORWARDER_CURSOR_STALLED'); cursor = batch.cursor
        }
      } finally { view.release() }
      // A newer input arrived while deriving. No stale export has started, so simply rederive.
      if (dirty) continue
      for (const [id, prior] of [...entries]) {
        if (dirty) break
        if (desired.has(id)) continue
        // Checkpoint boot can omit a settled prefix. Its absence is no retraction.
        if (!observed.has(id) && prior.observation.finalized) {
          if (!prior.acknowledged) throw new Error('EVENT_FORWARDER_HISTORY_REQUIRED')
          continue
        }
        const facts = observation(prior.event, batch.revision, false), entry: Entry<Projected> = { ...prior, observation: facts, revision: batch.revision, present: false, acknowledged: false }
        entries.set(id, entry); await save()
        await awaitOwnedTask(signal, () => deliver({ ...structuredClone(entry.projected), observation: structuredClone(facts), change: 'retract' }, structuredClone(entry.event), batch, signal))
        entries.delete(id); await save()
      }
      for (const [id, desiredEntry] of desired) {
        if (dirty) break
        const prior = entries.get(id)
        const stableKey = (entry: Entry<Projected>): string => serialize({
          event: entry.event,
          projected: entry.projected,
          present: entry.present,
          observation: {
            stored: entry.observation.stored,
            outcome: entry.observation.materialized?.outcome ?? null,
            rejectionCode: entry.observation.materialized?.rejectionCode ?? null,
            retained: entry.observation.retained,
            finalized: entry.observation.finalized,
            excluded: entry.observation.excluded,
          },
        })
        if (prior?.acknowledged === true && prior.present && stableKey(prior) === stableKey(desiredEntry)) continue
        entries.set(id, desiredEntry); await save()
        await awaitOwnedTask(signal, () => deliver({ ...structuredClone(desiredEntry.projected), observation: structuredClone(desiredEntry.observation), change: 'upsert' }, structuredClone(desiredEntry.event), batch, signal))
        entries.set(id, { ...desiredEntry, acknowledged: true }); await save()
      }
    }
  } finally {
    stopChange?.()
    stopStatus?.()
    owner.abort(new Error('EVENT_FORWARDER_CLOSED'))
  }
}
