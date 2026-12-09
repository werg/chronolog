import { EffectReleaseError } from '../../protocol/src/effect-errors.js'
import { canonicalJson, interpretationCommitment, type JsonValue } from '@chronolog/protocol'
import type { BytesStore } from '@chronolog/records'
import {
  effectPayloadDigest, effectReleaseKey, effectReleaseId, normalizeEffectOwner, normalizeEffectReleaseRecord,
  type EffectOwner, type EffectReleaseRecord,
} from '../../protocol/src/effect-values.js'
import { createSessionEffects, isVerifiedEffectRelease, type LogSessionEffects, type VerifiedEffectRelease } from './effect-release.js'
import type { ApplicationSession } from './session.js'
import type { LogApplicationSession } from './log-application.js'
import { awaitOwnedTask } from './lifetime.js'

export interface EffectSinkContract {
  readonly format: 'chronolog-effect-sink/v1'
  readonly id: string
  readonly destination: string
  /** A finite window starts at the sender's first attempted dispatch, never at its latest retry. */
  readonly deduplication: 'durable' | 'none' | { readonly retentionMs: number; readonly rejectsExpiredRequests: true }
}
export interface EffectReceipt {
  readonly format: 'chronolog-effect-receipt/v1'
  readonly releaseId: string
  readonly effectId: string
  readonly payloadDigest: string
  readonly result: JsonValue
}
export interface EffectDispatchRequest {
  readonly releaseId: string
  readonly effectId: string
  readonly idempotencyKey: string
  readonly payload: JsonValue
  readonly fence: number
  /** Finite-deduplication sinks MUST reject a request after this time before mutating business state. */
  readonly validUntilMs: number | null
  readonly signal: AbortSignal
}
export type EffectLookup = { readonly kind: 'found'; readonly receipt: EffectReceipt } |
  { readonly kind: 'absent' | 'unknown' }
export interface EffectSink {
  readonly contract: EffectSinkContract
  dispatch(request: EffectDispatchRequest): Promise<EffectReceipt>
  lookup(request: EffectDispatchRequest): Promise<EffectLookup>
}
export interface EffectDeliveryRecord {
  readonly format: 'chronolog-effect-delivery/v1'
  readonly releaseId: string
  readonly effectId: string
  readonly sink: string
  readonly status: 'ready' | 'dispatching' | 'outcomeUnknown' | 'completed'
  readonly attempts: number
  readonly firstAttemptAtMs: number | null
  readonly leaseUntilMs: number
  readonly receipt: EffectReceipt | null
  readonly release: EffectReleaseRecord
}
const encoder = new TextEncoder(), decoder = new TextDecoder('utf-8', { fatal: true })
const limits = { maxBytes: 1024 * 1024, maxNodes: 100_000, maxDepth: 32 }
const encode = (value: unknown): Uint8Array => encoder.encode(canonicalJson(value as JsonValue, limits))
function decode<T>(bytes: Uint8Array): T {
  if (bytes.length > limits.maxBytes) throw new EffectReleaseError('EFFECT_DELIVERY_CORRUPT')
  const value: unknown = JSON.parse(decoder.decode(bytes)); encode(value); return value as T
}
function checkedContract(contract: EffectSinkContract): EffectSinkContract {
  if (contract.format !== 'chronolog-effect-sink/v1' || Object.keys(contract).length !== 4 ||
      typeof contract.id !== 'string' || contract.id.length < 1 || contract.id.length > 256 ||
      typeof contract.destination !== 'string' || contract.destination.length < 1 || contract.destination.length > 256)
    throw new EffectReleaseError('EFFECT_SINK_INVALID')
  const dedupe = contract.deduplication
  if (dedupe !== 'durable' && dedupe !== 'none' &&
      (dedupe === null || typeof dedupe !== 'object' || Object.keys(dedupe).length !== 2 || dedupe.rejectsExpiredRequests !== true ||
        !Number.isSafeInteger(dedupe.retentionMs) || dedupe.retentionMs < 1)) throw new EffectReleaseError('EFFECT_SINK_INVALID')
  return Object.freeze(structuredClone(contract))
}
function receiptMatches(receipt: EffectReceipt, release: VerifiedEffectRelease): void {
  if (receipt.format !== 'chronolog-effect-receipt/v1' || Object.keys(receipt).length !== 5 ||
    receipt.releaseId !== release.id || receipt.effectId !== release.record.effectId ||
    receipt.payloadDigest !== release.record.payloadDigest) throw new EffectReleaseError('EFFECT_RECEIPT_MISMATCH')
  encode(receipt)
}

/**
 * One opt-in delivery path. The source's settled on-log release authorizes an intention; the sink's
 * explicit cooperation contract determines whether an uncertain dispatch can safely be retried.
 * No operation-inclusion flag, wall-clock delay or caller authorization callback mints a release.
 */
export function createEffectDeliverySupervisor(options: {
  readonly store: BytesStore
  readonly owner: EffectOwner
  readonly sink: EffectSink
  readonly now?: () => number
  readonly dispatchTimeoutMs?: number
}) {
  if (options.store?.conditionalBatch === undefined) throw new EffectReleaseError('EFFECT_ATOMIC_STORE_REQUIRED')
  const store = options.store, owner = normalizeEffectOwner(options.owner), sink = options.sink
  if (typeof sink?.dispatch !== 'function' || typeof sink.lookup !== 'function') throw new EffectReleaseError('EFFECT_SINK_INVALID')
  const contract = checkedContract(sink.contract), sinkId = interpretationCommitment('effect-sink-contract', contract)
  const timeoutMs = options.dispatchTimeoutMs ?? 30_000, now = options.now ?? Date.now
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 300_000) throw new EffectReleaseError('EFFECT_TIMEOUT_INVALID')
  // One record space per (owner, destination): an effect has one destination, so sinks of other
  // destinations share a store without meeting, and a changed contract for this one is refused
  const prefix = 'chronolog-effect-delivery:' + interpretationCommitment('effect-delivery-owner',
    { owner: owner as unknown as JsonValue, destination: contract.destination }) + ':'
  const keyOf = (effectId: string) => { effectReleaseKey(owner, effectId); return prefix + effectId }
  const parse = (effectId: string, bytes: Uint8Array): EffectDeliveryRecord => {
    effectReleaseKey(owner, effectId)
    const record = decode<EffectDeliveryRecord>(bytes)
    const retained = normalizeEffectReleaseRecord(record.release)
    if (retained.effectId !== effectId || retained.owner.logId !== owner.logId || effectReleaseId(retained) !== record.releaseId) throw new EffectReleaseError('EFFECT_DELIVERY_CORRUPT')
    if (record.sink !== sinkId) throw new EffectReleaseError('EFFECT_SINK_CONTRACT_CHANGED')
    if (record.format !== 'chronolog-effect-delivery/v1' || Object.keys(record).length !== 10 ||
      record.effectId !== effectId ||
      !['ready', 'dispatching', 'outcomeUnknown', 'completed'].includes(record.status) ||
      !Number.isSafeInteger(record.attempts) || record.attempts < 0 ||
      !Number.isSafeInteger(record.leaseUntilMs) || record.leaseUntilMs < 0 ||
      (record.firstAttemptAtMs !== null && (!Number.isSafeInteger(record.firstAttemptAtMs) || record.firstAttemptAtMs < 0)) ||
      (record.status === 'completed') !== (record.receipt !== null)) throw new EffectReleaseError('EFFECT_DELIVERY_CORRUPT')
    return record
  }
  const read = async (effectId: string) => {
    const bytes = await store.get(keyOf(effectId))
    if (bytes === null) return { bytes, record: null }
    return { bytes, record: parse(effectId, bytes) }
  }
  const update = async (effectId: string, change: (record: EffectDeliveryRecord | null) => EffectDeliveryRecord) => {
    for (let attempt = 0; attempt < 32; attempt++) {
      const current = await read(effectId), next = change(current.record)
      if (next === current.record) return next
      if (await store.conditionalBatch!({ key: keyOf(effectId), expected: current.bytes },
        [{ key: keyOf(effectId), value: encode(next) }], { durability: 'strict' })) return next
    }
    throw new EffectReleaseError('EFFECT_DELIVERY_CONTENDED')
  }
  const finish = async (release: VerifiedEffectRelease, receipt: EffectReceipt) => {
    receiptMatches(receipt, release)
    return update(release.record.effectId, previous => {
      if (previous === null || previous.releaseId !== release.id) throw new EffectReleaseError('EFFECT_RELEASE_CONFLICT')
      return previous.status === 'completed' ? previous : { ...previous, status: 'completed', receipt, leaseUntilMs: 0 }
    })
  }
  const execute = async (request: { readonly release: VerifiedEffectRelease; readonly signal?: AbortSignal }): Promise<EffectDeliveryRecord> => {
    if (!isVerifiedEffectRelease(request.release)) throw new EffectReleaseError('EFFECT_RELEASE_NOT_VERIFIED')
    const release = request.release, statement = release.record, payload = structuredClone(statement.payload)
    if (statement.owner.logId !== owner.logId || statement.destination !== contract.destination || effectPayloadDigest(payload) !== statement.payloadDigest) throw new EffectReleaseError('EFFECT_PAYLOAD_MISMATCH')
    request.signal?.throwIfAborted()
    const effectId = statement.effectId
    let record = await update(effectId, previous => {
      if (previous !== null) {
        if (previous.releaseId !== release.id) throw new EffectReleaseError('EFFECT_RELEASE_CONFLICT')
        return previous
      }
      return { format: 'chronolog-effect-delivery/v1', releaseId: release.id, effectId, sink: sinkId,
        status: 'ready', attempts: 0, firstAttemptAtMs: null, leaseUntilMs: 0, receipt: null, release: structuredClone(statement) }
    })
    if (record.status === 'completed') { receiptMatches(record.receipt!, release); return record }
    const clock = now()
    if (!Number.isSafeInteger(clock) || clock < 0) throw new EffectReleaseError('EFFECT_CLOCK_INVALID')
    if (record.status === 'dispatching' && record.leaseUntilMs > clock) return record
    const signal = AbortSignal.any([AbortSignal.timeout(timeoutMs), ...(request.signal === undefined ? [] : [request.signal])])
    const dispatchRequest = (fence: number): EffectDispatchRequest => ({
      releaseId: release.id, effectId,
      idempotencyKey: effectReleaseKey(statement.owner, effectId), payload, fence, signal,
      validUntilMs: typeof contract.deduplication === 'object'
        ? (record.firstAttemptAtMs ?? clock) + contract.deduplication.retentionMs : null,
    })
    if (record.attempts > 0) {
      let found: EffectLookup = { kind: 'unknown' }
      try { found = await awaitOwnedTask(signal, () => sink.lookup(dispatchRequest(record.attempts))) }
      catch { /* An uncertain lookup cannot erase a retained dispatch or authorize another identity. */ }
      if (found.kind === 'found') return finish(release, found.receipt)
      const afterLookup = now()
      if (!Number.isSafeInteger(afterLookup) || afterLookup < 0) throw new EffectReleaseError('EFFECT_CLOCK_INVALID')
      const window = contract.deduplication
      if (window === 'none' || (window !== 'durable' && afterLookup - record.firstAttemptAtMs! >= window.retentionMs))
        return update(effectId, previous => previous!.status === 'completed' ? previous! :
          { ...previous!, status: 'outcomeUnknown', leaseUntilMs: 0 })
    }
    signal.throwIfAborted()
    const dispatchClock = now()
    if (!Number.isSafeInteger(dispatchClock) || dispatchClock < 0) throw new EffectReleaseError('EFFECT_CLOCK_INVALID')
    let acquired = false
    record = await update(effectId, previous => {
      acquired = false
      if (previous === null || previous.releaseId !== release.id) throw new EffectReleaseError('EFFECT_RELEASE_CONFLICT')
      if (previous.status === 'completed' || previous.status === 'dispatching' && previous.leaseUntilMs > dispatchClock) return previous
      acquired = true
      return { ...previous, status: 'dispatching', attempts: previous.attempts + 1,
        firstAttemptAtMs: previous.firstAttemptAtMs ?? dispatchClock, leaseUntilMs: dispatchClock + timeoutMs }
    })
    if (!acquired) return record
    try {
      const receipt = await awaitOwnedTask(signal, () => sink.dispatch(dispatchRequest(record.attempts)))
      return await finish(release, receipt)
    } catch (error) {
      const latest = await update(effectId, previous => {
        if (previous === null) throw new EffectReleaseError('EFFECT_DELIVERY_CORRUPT')
        return previous.status === 'completed' || previous.attempts !== record.attempts ? previous :
          { ...previous, status: 'outcomeUnknown', leaseUntilMs: 0 }
      })
      if (latest.status === 'completed') return latest
      if (error instanceof Error && error.message === 'EFFECT_RECEIPT_MISMATCH') throw error
      return latest
    }
  }
  return Object.freeze({
    execute,
    inspect: async (effectId: string): Promise<EffectDeliveryRecord | null> => (await read(effectId)).record,
    /** Bounded inspection page for operator reconciliation; records and receipts are never evicted. */
    async list(options: { readonly after?: string; readonly limit?: number; readonly status?: EffectDeliveryRecord['status'] } = {}) {
      const limit = options.limit ?? 100, after = options.after ?? ''
      if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1000 ||
        (after !== '' && !/^[0-9a-f]{64}$/u.test(after)) ||
        (options.status !== undefined && !['ready', 'dispatching', 'outcomeUnknown', 'completed'].includes(options.status))) throw new EffectReleaseError('EFFECT_LIST_INVALID')
      const entries = store.iteratePrefix?.(prefix) ?? store.iterateEntries?.()
      if (entries === undefined) throw new EffectReleaseError('EFFECT_JOURNAL_ENUMERATION_REQUIRED')
      const records: EffectDeliveryRecord[] = []
      let scanned = 0, next = after
      for await (const entry of entries) {
        if (!entry.key.startsWith(prefix) || entry.key.slice(prefix.length) <= after) continue
        if (scanned === limit) return { records, next, hasMore: true }
        next = entry.key.slice(prefix.length); scanned++
        const record = parse(next, entry.value)
        if (options.status === undefined || record.status === options.status) records.push(record)
      }
      return { records, next, hasMore: false }
    },
    /** Explicit bounded reconciliation pass; it never creates timers, a daemon or a second dispatch path. */
    async reconcile(requests: AsyncIterable<{ readonly release: VerifiedEffectRelease }>,
      options: { readonly signal: AbortSignal; readonly maxEffects?: number }) {
      const max = options.maxEffects ?? 256
      if (!Number.isSafeInteger(max) || max < 1 || max > 4096) throw new EffectReleaseError('EFFECT_RECONCILE_LIMIT')
      const results: EffectDeliveryRecord[] = [], iterator = requests[Symbol.asyncIterator]()
      let complete = false
      try {
        while (results.length < max) {
          const next = await awaitOwnedTask(options.signal, () => iterator.next())
          if (next.done) { complete = true; break }
          results.push(await execute({ ...next.value, signal: options.signal }))
        }
        return results
      } finally {
        if (!complete && iterator.return !== undefined) {
          // Invoke cleanup even after cancellation, but never let an uncooperative
          // source retain this caller or replace the original failure.
          try {
            const closing = Promise.resolve(iterator.return()).catch(() => undefined)
            await awaitOwnedTask(AbortSignal.any([options.signal, AbortSignal.timeout(timeoutMs)]), () => closing)
          } catch { /* The owning source is responsible for terminating its underlying I/O. */ }
        }
      }
    },
  })
}

/**
 * A cooperating recipient: business state and permanent duplicate receipt commit in ONE strict
 * transaction. transition is pure; putting an HTTP call inside it would void this contract.
 */
export function createTransactionalEffectSink(options: {
  readonly store: BytesStore
  readonly session: ApplicationSession | LogApplicationSession
  readonly topic?: string
  readonly destination: string
  readonly initialState: JsonValue
  readonly transition: (state: JsonValue, payload: JsonValue) => { readonly state: JsonValue; readonly result: JsonValue }
}): EffectSink & { readState(): Promise<JsonValue> } {
  const topic = options.topic ?? 'effects'
  const source = 'domains' in options.session.genesis
    ? createSessionEffects(options.session as LogApplicationSession, { topic })
    : createSessionEffects(options.session as ApplicationSession, { topic })
  const store = options.store
  if (store.conditionalBatch === undefined) throw new EffectReleaseError('EFFECT_ATOMIC_STORE_REQUIRED')
  if (typeof options.destination !== 'string' || options.destination.length < 1 || options.destination.length > 256) throw new EffectReleaseError('EFFECT_DESTINATION_INVALID')
  const scope = interpretationCommitment('effect-recipient', { owner: source.owner, destination: options.destination })
  const stateKey = 'chronolog-effect-recipient:' + scope
  const initialState = structuredClone(options.initialState); encode(initialState)
  type ReceiverState = { readonly format: 'chronolog-effect-recipient/v1'; readonly revision: number; readonly state: JsonValue }
  const state = async () => {
    const bytes = await store.get(stateKey)
    const value = bytes === null ? { format: 'chronolog-effect-recipient/v1' as const, revision: 0, state: initialState } : decode<ReceiverState>(bytes)
    if (value.format !== 'chronolog-effect-recipient/v1' || Object.keys(value).length !== 3 ||
      !Number.isSafeInteger(value.revision) || value.revision < 0) throw new EffectReleaseError('EFFECT_RECIPIENT_CORRUPT')
    return { bytes, value }
  }
  const check = async (request: EffectDispatchRequest) => {
    request.signal.throwIfAborted()
    const result = await source.release(request.effectId)
    if (result.kind !== 'released') throw new EffectReleaseError('EFFECT_RELEASE_UNAVAILABLE', result.reason)
    const release = result.release, statement = release.record
    if (statement.destination !== options.destination || release.id !== request.releaseId ||
      statement.effectId !== request.effectId || effectPayloadDigest(request.payload) !== statement.payloadDigest ||
      request.idempotencyKey !== effectReleaseKey(statement.owner, statement.effectId)) throw new EffectReleaseError('EFFECT_PAYLOAD_MISMATCH')
    return release
  }
  const receiptKey = (request: EffectDispatchRequest) => stateKey + ':receipt:' + request.idempotencyKey
  const lookup = async (request: EffectDispatchRequest): Promise<EffectLookup> => {
    const release = await check(request), bytes = await store.get(receiptKey(request))
    if (bytes === null) return { kind: 'absent' }
    const receipt = decode<EffectReceipt>(bytes); receiptMatches(receipt, release)
    return { kind: 'found', receipt }
  }
  return Object.freeze({
    contract: Object.freeze({ format: 'chronolog-effect-sink/v1' as const, id: scope,
      destination: options.destination, deduplication: 'durable' as const }),
    lookup,
    async dispatch(request: EffectDispatchRequest) {
      const release = await check(request), payload = structuredClone(request.payload)
      const rKey = receiptKey(request)
      for (let attempt = 0; attempt < 32; attempt++) {
        const current = await state()
        const existingBytes = await store.get(rKey)
        if (existingBytes !== null) {
          const existing = decode<EffectReceipt>(existingBytes)
          receiptMatches(existing, release)
          return existing
        }
        request.signal.throwIfAborted()
        const next = options.transition(structuredClone(current.value.state), structuredClone(payload))
        const receipt: EffectReceipt = { format: 'chronolog-effect-receipt/v1', releaseId: release.id,
          effectId: request.effectId, payloadDigest: release.record.payloadDigest, result: next.result }
        const value: ReceiverState = { format: 'chronolog-effect-recipient/v1', revision: current.value.revision + 1, state: next.state }
        if (!Number.isSafeInteger(value.revision)) throw new EffectReleaseError('EFFECT_RECIPIENT_REVISION_LIMIT')
        if (await store.conditionalBatch!({ key: stateKey, expected: current.bytes },
          [{ key: stateKey, value: encode(value) }, { key: rKey, value: encode(receipt) }],
          { durability: 'strict' })) return receipt
      }
      throw new EffectReleaseError('EFFECT_RECIPIENT_CONTENDED')
    },
    readState: async () => structuredClone((await state()).value.state),
  })
}

/** What one `deliverLogEffects` pass did. */
export interface LogEffectDeliveryPass {
  /** The delivery records this pass executed, in order. */
  readonly records: readonly EffectDeliveryRecord[]
  /** Why new releases could not be read yet (the log's final prefix lags), else null. */
  readonly pending: string | null
  /** `maxEffects` stopped the pass before it ran out of work. */
  readonly more: boolean
}

/**
 * One bounded delivery pass for a page log's effects (`LogApplicationSession.deliverEffects`):
 * first every delivery a crash or a timeout left unfinished in `store` (re-verified against the
 * log, so a record never authorizes itself), then the log's final releases to the sink's
 * destination after this sink's durable cursor, in the order the effects program recorded them.
 * The cursor moves past a page only once each of its releases has a durable delivery record, so a
 * crash at any point resumes without skipping one, and the supervisor's record and the sink's
 * idempotency key keep a resumed or repeated pass from dispatching an effect twice.
 */
export async function deliverLogEffects(options: {
  readonly effects: LogSessionEffects
  readonly store: BytesStore
  readonly sink: EffectSink
  readonly signal?: AbortSignal
  readonly maxEffects?: number
  readonly now?: () => number
  readonly dispatchTimeoutMs?: number
}): Promise<LogEffectDeliveryPass> {
  const max = options.maxEffects ?? 256
  if (!Number.isSafeInteger(max) || max < 1 || max > 4096) throw new EffectReleaseError('EFFECT_RECONCILE_LIMIT')
  const { effects, store, sink, signal } = options
  const supervisor = createEffectDeliverySupervisor({ store, owner: effects.owner, sink,
    ...(options.now !== undefined ? { now: options.now } : {}),
    ...(options.dispatchTimeoutMs !== undefined ? { dispatchTimeoutMs: options.dispatchTimeoutMs } : {}) })
  const contract = checkedContract(sink.contract)
  const cursorKey = 'chronolog-effect-cursor:' + interpretationCommitment('effect-delivery-cursor',
    { owner: normalizeEffectOwner(effects.owner) as unknown as JsonValue, topic: effects.topic, sink: interpretationCommitment('effect-sink-contract', contract) })
  const records: EffectDeliveryRecord[] = []
  const execute = async (release: VerifiedEffectRelease) => {
    records.push(await supervisor.execute({ release, ...(signal !== undefined ? { signal } : {}) }))
  }
  // 1. Unfinished deliveries; an unknown outcome at a sink without deduplication waits for an operator
  let after: string | undefined
  for (;;) {
    const page = await supervisor.list({ ...(after !== undefined ? { after } : {}), limit: 256 })
    for (const record of page.records) {
      if (record.status === 'completed' || (record.status === 'outcomeUnknown' && contract.deduplication === 'none')) continue
      if (records.length >= max) return { records, pending: null, more: true }
      signal?.throwIfAborted()
      const result = await effects.release(record.effectId)
      if (result.kind === 'released') await execute(result.release)
    }
    if (!page.hasMore) break
    after = page.next
  }
  // 2. New final releases after the cursor
  const stored = await store.get(cursorKey)
  let cursor = stored === null ? 0 : decode<number>(stored)
  if (!Number.isSafeInteger(cursor) || cursor < 0) throw new EffectReleaseError('EFFECT_DELIVERY_CORRUPT')
  for (;;) {
    if (records.length >= max) return { records, pending: null, more: true }
    signal?.throwIfAborted()
    const page = await effects.releases({ after: cursor, limit: Math.min(64, max - records.length) })
    if (page.kind !== 'final') return { records, pending: page.reason, more: false }
    for (const release of page.releases) if (release.record.destination === contract.destination) await execute(release)
    if (page.next > cursor) {
      cursor = page.next
      await store.put(cursorKey, encode(cursor), { durability: 'strict' })
    }
    if (!page.more) return { records, pending: null, more: false }
  }
}
