import type { ApplicationReadView, MaterializedRevision, SessionStatus } from './session-types.js'
import { createIndexedDbSnapshotStorage, type LiveViewSnapshotStorage } from './browser-profile.js'
/**
 * What a live view reads of a revision: its identity (`digest`, and `eventsFrom` where events
 * replay), and whether the state it names is provisional (never persisted). A v2
 * `MaterializedRevision` and a page log's `LogRevision` are both one.
 */
export interface ReactiveRevision {
  readonly digest: string
  readonly eventsFrom?: number
  readonly basis?: { readonly state: string; readonly control?: unknown }
}
/** What a live view reads of a session status (`SessionStatus`, `LogApplicationStatus`). */
export interface ReactiveStatus { readonly phase: string; readonly database?: string; readonly presentation?: unknown }
/** What a live view reads of a change notice (`ApplicationChange`, `LogChange`). */
export interface ReactiveChange { readonly kind: string; readonly changedTopics?: readonly string[]; readonly changedTables?: readonly string[] }
export interface LiveViewSnapshot<Value, Revision extends ReactiveRevision = MaterializedRevision> { readonly revision: Revision; readonly value: Value; readonly stale?: boolean }
export interface LiveView<Value, Revision extends ReactiveRevision = MaterializedRevision, Status extends ReactiveStatus = SessionStatus> { readonly snapshot: LiveViewSnapshot<Value, Revision> | null; readonly status: Status | null; readonly error: unknown; ready(options?: { readonly signal?: AbortSignal; readonly timeoutMs?: number }): Promise<LiveViewSnapshot<Value, Revision>>; refresh(): Promise<LiveViewSnapshot<Value, Revision>>; subscribe(listener: (value: LiveViewSnapshot<Value, Revision>) => void): () => void
  /**
   * Stop rederiving on changes while nobody looks (a hidden panel, a scrolled-away feed): changes
   * only mark the view stale. `ready()` and `refresh()` still read. `resume()` rederives once if
   * anything changed meanwhile.
   */
  pause(): void
  resume(): void
  readonly paused: boolean
  close(): void }
export interface ReactiveReadView<Revision extends ReactiveRevision = ReactiveRevision> { readonly revision: Revision; release(): void | Promise<void> }
/** A session a live view follows: a v2 `ApplicationSession`, a page log's `LogApplicationSession`, or a client of either. */
export interface ReactiveSession<View extends ReactiveReadView = ApplicationReadView, Status extends ReactiveStatus = SessionStatus> { readView(options?: { readonly provisional?: boolean }): Promise<View>; onChange(listener: (change: ReactiveChange) => void): () => void; onStatus(listener: (value: Status) => void): () => void }
export type { LiveViewSnapshotStorage } from './browser-profile.js'

/** Serialized snapshots above this size are not persisted. */
const MAX_PERSISTED_SNAPSHOT_CHARS = 512 * 1024

function parsePersistedSnapshot<Value, Revision extends ReactiveRevision>(raw: string | null): LiveViewSnapshot<Value, Revision> | null {
  try {
    if (!raw) return null
    const parsed = JSON.parse(raw) as { readonly revision?: Revision; readonly value?: Value }
    if (!parsed || typeof parsed !== 'object' || !parsed.revision || typeof parsed.revision.digest !== 'string') return null
    if (parsed.revision.basis?.state === 'provisional') return null
    return { revision: parsed.revision, value: parsed.value as Value, stale: true }
  } catch {
    return null
  }
}

function serializeSnapshot<Value, Revision extends ReactiveRevision>(snap: LiveViewSnapshot<Value, Revision>): string | null {
  try {
    const serialized = JSON.stringify({ revision: snap.revision, value: snap.value })
    return serialized.length <= MAX_PERSISTED_SNAPSHOT_CHARS ? serialized : null
  } catch { return null /* non-JSON value: not persisted */ }
}

/**
 * Invalidation rederives a coherent captured snapshot. With `persistKey`, the last derived
 * snapshot is stored and painted (marked `stale: true`) before the first real read finishes:
 * the stored read starts at creation and is emitted only if no derivation has landed yet.
 */
export function createLiveView<Value, View extends ReactiveReadView = ApplicationReadView, Status extends ReactiveStatus = SessionStatus>(
  session: ReactiveSession<View, Status>,
  derive: (view: View) => Value | Promise<Value>,
  options: {
    readonly signal?: AbortSignal
    readonly onError?: (error: unknown) => void
    readonly onStatus?: (status: Status) => void
    /** Optional topic filter: skip re-derivation when a forward materialization only touched unrelated topics. */
    readonly watchTopics?: readonly string[]
    /** Optional SQL table filter: skip re-derivation when a forward SQL update only touched unrelated tables. */
    readonly watchTables?: readonly string[]
    /** Storage key for instant stale-while-revalidate paint before the Worker and WASM boot. */
    readonly persistKey?: string
    /**
     * Browser profile whose `chronolog-views:<profileId>` IndexedDB database holds the snapshot
     * (removed by `wipeBrowserProfile`). Required with `persistKey` unless `storage` is given.
     */
    readonly profileId?: string
    /** Caller-supplied sync or async snapshot storage; replaces the IndexedDB default. */
    readonly storage?: LiveViewSnapshotStorage
  } = {},
): LiveView<Value, View['revision'], Status> {
  type Snapshot = LiveViewSnapshot<Value, View['revision']>
  const persistKey = options.persistKey
  let persistStorage: LiveViewSnapshotStorage | undefined
  if (persistKey !== undefined) {
    if (options.storage !== undefined) persistStorage = options.storage
    else if (options.profileId === undefined) throw new Error('LIVE_VIEW_PROFILE_REQUIRED')
    else if (typeof indexedDB !== 'undefined') persistStorage = createIndexedDbSnapshotStorage(options.profileId)
  }
  let snapshot: Snapshot | null = null
  /** A derivation has landed: a stored snapshot read must never overwrite it. */
  let derived = false
  let writes: Promise<void> = Promise.resolve()
  const persist = (snap: Snapshot): void => {
    if (persistKey === undefined || persistStorage === undefined || snap.revision.basis?.state === 'provisional') return
    const serialized = serializeSnapshot(snap)
    if (serialized === null) return
    const storage = persistStorage
    // Chain writes so an older snapshot never lands after a newer one.
    writes = writes.then(() => storage.setItem(persistKey, serialized)).catch(() => { /* quota: best effort */ })
  }
  let status: Status | null = null, error: unknown = null, closed = false, dirty = false, running = false, paused = false, missed = false
  const listeners = new Set<(snapshot: Snapshot) => void>(), waiters = new Set<{ resolve(value: Snapshot): void; reject(error: unknown): void }>()
  let stopChange: () => void = () => {}, stopStatus: () => void = () => {}
  const notify = (fn: () => void): void => { try { fn() } catch { /* Observers do not control the session. */ } }
  const run = async (): Promise<void> => {
    if (closed || running) return; running = true
    try {
      while (dirty && !closed) {
        dirty = false
        let view: View | undefined
        try {
          view = await session.readView({ provisional: true }); const value = await derive(view)
          if (closed) return
          // Publish every completed derive even when newer facts arrived meanwhile: it is coherent
          // at its own revision, and dropping it would starve first paint under a steady fact
          // stream. Derives run one at a time, so a later publish is always of a newer read; the
          // loop then derives the newer state.
          // A rederive of the revision already delivered changes nothing for observers.
          // Same digest is not enough: a frontier's history replaying to the same state fills in
          // events a derive may read (`eventsFrom`), and a settled snapshot can change membership
          // and keys (`basis`), so either is a new readable revision.
          const prev = snapshot?.revision, next = view.revision
          const repeat = snapshot !== null && snapshot.stale !== true && prev !== undefined && prev.digest === next.digest &&
            prev.eventsFrom === next.eventsFrom && prev.basis?.state === next.basis?.state && prev.basis?.control === next.basis?.control
          error = null; derived = true
          if (!repeat) {
            snapshot = { revision: view.revision, value }
            persist(snapshot)
            for (const listener of listeners) notify(() => listener(snapshot!))
          }
          for (const waiter of waiters) waiter.resolve(snapshot!); waiters.clear()
        } catch (failure) { error = failure; notify(() => options.onError?.(failure)); for (const waiter of waiters) waiter.reject(failure); waiters.clear() }
        finally {
          try { await view?.release() }
          catch (failure) { if (!closed) { error = failure; notify(() => options.onError?.(failure)) } }
        }
      }
    } finally { running = false; if (dirty && !closed) void run() }
  }
  const invalidate = (): void => { dirty = true; missed = false; void run() }
  /** A change: rederive now, or when resumed. */
  const changed = (): void => { if (paused) missed = true; else invalidate() }
  const close = (): void => { if (closed) return; closed = true; stopChange(); stopStatus(); options.signal?.removeEventListener('abort', close); for (const waiter of waiters) waiter.reject(new Error('LIVE_VIEW_CLOSED')); waiters.clear(); listeners.clear() }
  const ready = (input: { readonly signal?: AbortSignal; readonly timeoutMs?: number } = {}): Promise<Snapshot> => {
    if (closed) return Promise.reject(new Error('LIVE_VIEW_CLOSED')); if (input.signal?.aborted) return Promise.reject(input.signal.reason); if (snapshot !== null && snapshot.stale !== true) return Promise.resolve(snapshot)
    const timeoutMs = input.timeoutMs ?? 30_000
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120_000) return Promise.reject(new Error('LIVE_VIEW_WAIT_LIMIT'))
    return new Promise((resolve, reject) => {
      const done = (): void => { clearTimeout(timer); input.signal?.removeEventListener('abort', abort); waiters.delete(waiter) }
      const abort = (): void => { done(); reject(input.signal?.reason) }
      const waiter = { resolve(value: Snapshot) { done(); resolve(value) }, reject(failure: unknown) { done(); reject(failure) } }
      const timer = setTimeout(() => { done(); reject(new Error('LIVE_VIEW_TIMEOUT')) }, timeoutMs); waiters.add(waiter); input.signal?.addEventListener('abort', abort, { once: true }); invalidate()
    })
  }
  const watchTopics = options.watchTopics !== undefined && options.watchTopics.length > 0 ? new Set(options.watchTopics) : null
  const watchTables = options.watchTables !== undefined && options.watchTables.length > 0 ? new Set(options.watchTables) : null
  stopChange = session.onChange((change) => {
    if (snapshot !== null && snapshot.stale !== true && change.kind === 'materialized') {
      if (watchTopics !== null && change.changedTopics !== undefined && change.changedTopics.length > 0) {
        if (!change.changedTopics.some(t => watchTopics.has(t))) return
      }
      if (watchTables !== null && change.changedTables !== undefined && change.changedTables.length > 0) {
        if (!change.changedTables.some(t => watchTables.has(t))) return
      }
    }
    changed()
  })
  stopStatus = session.onStatus(value => { const prevDb = status?.database, prevPresentation = status?.presentation; status = value; notify(() => options.onStatus?.(value)); if (value.phase === 'closed') close(); else if ((value.database === 'ready' && prevDb !== 'ready') || value.presentation !== prevPresentation) changed() })
  options.signal?.addEventListener('abort', close, { once: true }); if (options.signal?.aborted) close(); else invalidate()
  if (persistKey !== undefined && persistStorage !== undefined && !closed) {
    const paint = (raw: string | null): void => {
      const stale = parsePersistedSnapshot<Value, View['revision']>(raw)
      if (stale === null || closed || derived || snapshot !== null) return
      snapshot = stale
      for (const listener of listeners) notify(() => listener(stale))
    }
    try {
      const pending = persistStorage.getItem(persistKey)
      // A synchronous store paints before createLiveView returns; an async one as soon as it resolves.
      if (typeof pending === 'string' || pending === null) paint(pending)
      else void Promise.resolve(pending).then(paint, () => { /* unreadable: no warm paint */ })
    } catch { /* unreadable: no warm paint */ }
  }
  const pause = (): void => { paused = true }
  const resume = (): void => { if (!paused) return; paused = false; if (missed) invalidate() }
  return { get snapshot() { return snapshot }, get status() { return status }, get error() { return error }, get paused() { return paused }, pause, resume, ready, refresh() { snapshot = null; return ready() }, subscribe(listener) { if (closed) throw new Error('LIVE_VIEW_CLOSED'); listeners.add(listener); if (snapshot !== null) notify(() => listener(snapshot!)); return () => { listeners.delete(listener) } }, close }
}
