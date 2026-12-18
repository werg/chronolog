import { MAX_READ_VIEW_QUERY_MANY } from './read-view-limits.js'
import type { LogApplicationStatus, LogReadView, LogReadViewQuery, LogReadViewQueryResult, LogRevision } from './log-application.js'
import { createIndexedDbSnapshotStorage, type LiveViewSnapshotStorage } from './browser-profile.js'

export interface ReactiveRevision {
  readonly digest: string
  readonly eventsFrom?: number
  readonly basis?: { readonly state: string; readonly control?: unknown }
}
export interface ReactiveStatus { readonly phase: string; readonly database?: string; readonly presentation?: unknown }
/** What a live view reads of a change notice (`ApplicationChange`, `LogChange`). */
export interface ReactiveChange { readonly kind: string; readonly changedTopics?: readonly string[]; readonly changedTables?: readonly string[] }
export interface LiveViewSnapshot<Value, Revision extends ReactiveRevision = LogRevision> { readonly revision: Revision; readonly value: Value; readonly stale?: boolean }
export interface LiveView<Value, Revision extends ReactiveRevision = LogRevision, Status extends ReactiveStatus = LogApplicationStatus> { readonly snapshot: LiveViewSnapshot<Value, Revision> | null; readonly status: Status | null; readonly error: unknown; ready(options?: { readonly signal?: AbortSignal; readonly timeoutMs?: number }): Promise<LiveViewSnapshot<Value, Revision>>; refresh(): Promise<LiveViewSnapshot<Value, Revision>>; subscribe(listener: (value: LiveViewSnapshot<Value, Revision>) => void): () => void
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
/** A session a live view follows: a page log's `LogApplicationSession` or a client of one. */
export interface ReactiveSession<View extends ReactiveReadView = LogReadView, Status extends ReactiveStatus = LogApplicationStatus> { readView(options?: { readonly provisional?: boolean }): Promise<View>; onChange(listener: (change: ReactiveChange) => void): () => void; onStatus(listener: (value: Status) => void): () => void }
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
export function createLiveView<Value, View extends ReactiveReadView = LogReadView, Status extends ReactiveStatus = LogApplicationStatus>(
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
    /**
     * Automatically pause re-derivation while the browser document is hidden and perform one
     * coalesced catch-up when it becomes visible again. Defaults to `false`.
     */
    readonly pauseWhenHidden?: boolean
    /** Optional document/visibility source for `pauseWhenHidden` (defaults to `globalThis.document`). */
    readonly visibilityDocument?: {
      readonly hidden?: boolean
      addEventListener(type: 'visibilitychange', listener: () => void): void
      removeEventListener(type: 'visibilitychange', listener: () => void): void
    } | null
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
  let status: Status | null = null, error: unknown = null, closed = false, dirty = false, running = false, manualPaused = false, hiddenPaused = false, missed = false
  const isPaused = (): boolean => manualPaused || hiddenPaused
  const listeners = new Set<(snapshot: Snapshot) => void>(), waiters = new Set<{ resolve(value: Snapshot): void; reject(error: unknown): void }>()
  let stopChange: () => void = () => {}, stopStatus: () => void = () => {}, stopVisibility: () => void = () => {}
  const notify = (fn: () => void): void => { try { fn() } catch { /* Observers do not control the session. */ } }
  // An explicit refresh may change a local selection without changing the log.
  // Only a read started after that request can satisfy it.
  let refreshGeneration = 0
  const run = async (): Promise<void> => {
    if (closed || running) return; running = true
    try {
      while (dirty && !closed) {
        dirty = false
        const generation = refreshGeneration
        let view: View | undefined
        try {
          view = await session.readView(); const value = await derive(view)
          if (closed) return
          if (generation !== refreshGeneration) continue
          // Publish every completed derive even when newer facts arrived meanwhile: it is coherent
          // at its own revision, and dropping it would starve first paint under a steady fact
          // stream. Derives run one at a time, so a later publish is always of a newer read; the
          // loop then derives the newer state.
          // A rederive of the revision already delivered changes nothing for observers.
          // Event coverage and evidence can advance independently of the state root.
          const prev = snapshot?.revision, next = view.revision
          const repeat = snapshot !== null && snapshot.stale !== true && prev !== undefined && prev.digest === next.digest &&
            prev.eventsFrom === next.eventsFrom && prev.basis?.state === next.basis?.state && prev.basis?.control === next.basis?.control
          error = null; derived = true
          if (!repeat) {
            snapshot = { revision: view.revision, value }
            persist(snapshot)
            const delivered = snapshot
            for (const listener of listeners) notify(() => listener(delivered))
          }
          if (generation !== refreshGeneration) continue
          for (const waiter of waiters) waiter.resolve(snapshot!); waiters.clear()
        } catch (failure) {
          if (generation !== refreshGeneration) continue
          error = failure
          for (const waiter of waiters) waiter.reject(failure); waiters.clear()
          notify(() => options.onError?.(failure))
        }
        finally {
          try { await view?.release() }
          catch (failure) { if (!closed) { error = failure; notify(() => options.onError?.(failure)) } }
        }
      }
    } finally { running = false; if (dirty && !closed) void run() }
  }
  const invalidate = (): void => { dirty = true; missed = false; void run() }
  /** A change: rederive now, or when resumed. */
  const changed = (): void => { if (isPaused()) missed = true; else invalidate() }
  const close = (): void => { if (closed) return; closed = true; stopChange(); stopStatus(); stopVisibility(); options.signal?.removeEventListener('abort', close); for (const waiter of waiters) waiter.reject(new Error('LIVE_VIEW_CLOSED')); waiters.clear(); listeners.clear() }
  const ready = (input: { readonly signal?: AbortSignal; readonly timeoutMs?: number } = {}): Promise<Snapshot> => {
    if (closed) return Promise.reject(new Error('LIVE_VIEW_CLOSED')); if (input.signal?.aborted) return Promise.reject(input.signal.reason); if (snapshot !== null && snapshot.stale !== true) return Promise.resolve(snapshot)
    const timeoutMs = input.timeoutMs ?? 30_000
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120_000) return Promise.reject(new Error('LIVE_VIEW_WAIT_LIMIT'))
    return new Promise((resolve, reject) => {
      const done = (): void => { clearTimeout(timer); input.signal?.removeEventListener('abort', abort); waiters.delete(waiter) }
      const abort = (): void => { done(); reject(input.signal?.reason) }
      const waiter = { resolve(value: Snapshot) { done(); resolve(value) }, reject(failure: unknown) { done(); reject(failure) } }
      const timer = setTimeout(() => { done(); reject(new Error('LIVE_VIEW_TIMEOUT')) }, timeoutMs); waiters.add(waiter); input.signal?.addEventListener('abort', abort, { once: true }); if (!running) invalidate()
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
  if (options.pauseWhenHidden === true) {
    const doc = options.visibilityDocument !== undefined
      ? options.visibilityDocument
      : (typeof globalThis.document?.addEventListener === 'function' ? globalThis.document : null)
    if (doc !== null) {
      hiddenPaused = Boolean(doc.hidden)
      const onVisibility = (): void => {
        if (closed) return
        hiddenPaused = Boolean(doc.hidden)
        if (!isPaused() && missed) invalidate()
      }
      doc.addEventListener('visibilitychange', onVisibility)
      stopVisibility = () => { doc.removeEventListener('visibilitychange', onVisibility) }
    }
  }
  options.signal?.addEventListener('abort', close, { once: true }); if (options.signal?.aborted) close(); else if (isPaused()) missed = true; else invalidate()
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
  const pause = (): void => { manualPaused = true }
  const resume = (): void => { if (!manualPaused) return; manualPaused = false; if (!isPaused() && missed) invalidate() }
  return { get snapshot() { return snapshot }, get status() { return status }, get error() { return error }, get paused() { return isPaused() }, pause, resume, ready, refresh() { refreshGeneration++; snapshot = null; invalidate(); return ready() }, subscribe(listener) { if (closed) throw new Error('LIVE_VIEW_CLOSED'); listeners.add(listener); if (snapshot !== null) notify(() => listener(snapshot!)); return () => { listeners.delete(listener) } }, close }
}

/** Minimal read-view surface needed by `createTopicReader`. */
export interface TopicReaderView extends ReactiveReadView {
  readonly stateRoot: string
  readonly authorityRoot: string | null
  readonly bindingsRoot: string
  readonly topics: readonly string[]
  topicLastOpId(topic: string): string | null
  topicStateRoot?(topic: string): string | null
  query<T = unknown>(topic: string, input?: unknown): Promise<T>
  queryMany?(requests: readonly LogReadViewQuery[]): Promise<readonly LogReadViewQueryResult[]>
}

/** One declarative topic query entry for `createTopicReader`. */
export interface TopicQuerySpec<Value = unknown> {
  /** Topic name to query on the pinned read view. */
  readonly topic: string
  /** Immutable query input passed to `view.query(topic, input)` / `view.queryMany`. */
  readonly input?: unknown
  /** Unique cache and output map key. Change it when projection semantics change. Defaults to `topic`. */
  readonly key?: string
  /** Optional projection applied once on cache miss before storing and returning the value. */
  readonly project?: (raw: unknown) => Value
  /** Optional fallback value or handler when the topic is missing or the query rejects. */
  readonly fallback?: Value | ((error: unknown) => Value)
  /** Set false to retry rejected queries on the next derive, even at the same root.
   * Known absence of an optional topic remains cacheable. */
  readonly cacheFallback?: boolean
  /** When `true`, skip querying if the topic is absent from `view.topics` and return `fallback`. */
  readonly optional?: boolean
}

export interface TopicReaderStats {
  /** Number of times `derive` short-circuited on an unchanged `stateRoot` + `localKey`. */
  rootHits: number
  /** Number of per-topic query specs satisfied from the cache without calling the Worker/engine. */
  hits: number
  /** Number of per-topic query specs executed via `queryMany` / `query`. */
  misses: number
}

export interface TopicReaderAssembleInfo {
  /** Spec keys whose cached value changed, was added, or was removed since the previous derive. */
  readonly changedKeys: ReadonlySet<string>
  /** Topics associated with any changed, added, or removed spec key since the previous derive. */
  readonly changedTopics: ReadonlySet<string>
}

export interface TopicReader<Snapshot, View extends TopicReaderView = LogReadView> {
  /** Derive a coherent snapshot from `view`, querying only topics whose revision moved. */
  derive(view: View): Promise<Snapshot>
  /** Drop all cached topic projections and the last snapshot. */
  clear(): void
  readonly stats: TopicReaderStats
}

// Query inputs are immutable. Rebuilt JSON literals should hit just like a shared
// reference. For other objects or unusually deep inputs, conservatively re-query.
function sameQueryInput(a: unknown, b: unknown, depth = 0, budget?: { left: number }): boolean {
  if (Object.is(a, b)) return true
  if (depth >= 16 || !a || !b || typeof a !== 'object' || typeof b !== 'object') return false
  // Bound work even for shared subtrees or cyclic non-JSON inputs.
  budget ??= { left: 256 }
  if (Array.isArray(a)) {
    if (!Array.isArray(b) || a.length !== b.length || (budget.left -= a.length) < 0) return false
    for (let i = 0; i < a.length; i++) {
      if (!sameQueryInput(a[i], b[i], depth + 1, budget)) return false
    }
    return true
  }
  if (Object.getPrototypeOf(a) !== Object.prototype || Object.getPrototypeOf(b) !== Object.prototype) return false
  const keys = Object.keys(a)
  if ((budget.left -= keys.length) < 0 || keys.length !== Object.keys(b).length) return false
  for (const key of keys) {
    if (!Object.hasOwn(b, key) ||
        !sameQueryInput((a as Record<string, unknown>)[key], (b as Record<string, unknown>)[key], depth + 1, budget)) return false
  }
  return true
}

/**
 * Incremental, topic-scoped snapshot reader for multi-topic `createLiveView` derivations.
 *
 * - Short-circuits immediately (`0` queries) when `(stateRoot, authorityRoot, bindingsRoot, localKey)`
 *   matches the previous cut.
 * - Caches topic-local queries by topic, input, bindings, authority and last operation.
 *   Include local selector changes in `localKey` so they bypass the root shortcut.
 * - Executes all cache misses in bounded `view.queryMany(...)` batches (falling back to
 *   parallel `view.query(...)` on custom/mock views without `queryMany`).
 * - Prunes entries whose keys are no longer requested so closed windows/topics never leak.
 */
export function createTopicReader<Snapshot, View extends TopicReaderView = TopicReaderView>(options: {
  readonly queries: (view: View) => readonly TopicQuerySpec[]
  /**
   * Optional second-stage queries computed from the first-stage values (e.g., an index topic
   * pointing to dynamically opened entity topics). Executed through the same per-topic revision
   * cache and bounded `view.queryMany(...)` batching before `assemble`.
   */
  readonly followUp?: (view: View, values: ReadonlyMap<string, unknown>) => readonly TopicQuerySpec[]
  readonly assemble: (view: View, values: ReadonlyMap<string, unknown>, info: TopicReaderAssembleInfo) => Snapshot | Promise<Snapshot>
  readonly localKey?: () => string
}): TopicReader<Snapshot, View> {
  type Cached = { rev: string; input: unknown; value: unknown; topic: string }
  let cache = new Map<string, Cached>()
  let lastKeys = new Map<string, { rev: string; topic: string }>()
  let generation = 0
  let lastRootKey: string | null = null
  let lastSnapshot: Snapshot | undefined
  let hasLastSnapshot = false
  const stats: TopicReaderStats = { rootHits: 0, hits: 0, misses: 0 }

  const resolveFallback = (spec: TopicQuerySpec, error: unknown): unknown => {
    if (typeof spec.fallback === 'function') return (spec.fallback as (err: unknown) => unknown)(error)
    return spec.fallback
  }

  const derive = async (view: View): Promise<Snapshot> => {
    const local = options.localKey ? options.localKey() : ''
    const rootKey = `${view.stateRoot}\0${view.authorityRoot ?? ''}\0${view.bindingsRoot}\0${local}`
    if (hasLastSnapshot && rootKey === lastRootKey) {
      stats.rootHits++
      return lastSnapshot as Snapshot
    }

    const current = ++generation
    const topicSet = new Set(view.topics)
    const values = new Map<string, unknown>()
    const nextKeys = new Map<string, { rev: string; topic: string }>()
    const staged = new Map<string, Cached>()
    const changedKeys = new Set<string>()
    const changedTopics = new Set<string>()
    let retry = false

    const runSpecs = async (specs: readonly TopicQuerySpec[]): Promise<void> => {
      const misses: Array<{ readonly key: string; readonly rev: string; readonly spec: TopicQuerySpec }> = []
      for (const spec of specs) {
        const key = spec.key ?? spec.topic
        const present = topicSet.has(spec.topic)
        const revision = `${view.bindingsRoot}\0${view.authorityRoot ?? ''}\0${spec.topic}`
        if (!present && spec.optional === true) {
          const rev = `missing\0${revision}`
          nextKeys.set(key, { rev, topic: spec.topic })
          const cached = cache.get(key)
          if (cached !== undefined && cached.rev === rev && sameQueryInput(cached.input, spec.input)) {
            stats.hits++
            staged.set(key, cached)
            values.set(key, cached.value)
            if (lastKeys.get(key)?.rev !== rev) { changedKeys.add(key); changedTopics.add(spec.topic) }
          } else {
            const val = Object.hasOwn(spec, 'fallback') ? resolveFallback(spec, new Error(`UNKNOWN_TOPIC:${spec.topic}`)) : undefined
            staged.set(key, { rev, input: spec.input, value: val, topic: spec.topic })
            values.set(key, val)
            changedKeys.add(key)
            changedTopics.add(spec.topic)
          }
          continue
        }
        const topicRev = present
          ? (typeof view.topicStateRoot === 'function'
            ? (view.topicStateRoot(spec.topic) ?? view.topicLastOpId(spec.topic) ?? '')
            : (view.topicLastOpId(spec.topic) ?? ''))
          : 'missing'
        const rev = `${revision}\0${topicRev}`
        nextKeys.set(key, { rev, topic: spec.topic })
        const cached = cache.get(key)
        if (cached !== undefined && cached.rev === rev && sameQueryInput(cached.input, spec.input)) {
          stats.hits++
          staged.set(key, cached)
          values.set(key, cached.value)
          if (lastKeys.get(key)?.rev !== rev) { changedKeys.add(key); changedTopics.add(spec.topic) }
        } else {
          // Reserve insertion order even when later specs hit the cache.
          values.set(key, undefined)
          misses.push({ key, rev, spec })
        }
      }

      // Project each bounded batch before fetching the next. Large raw responses
      // (for example process histories) can then be collected as we go.
      for (let offset = 0; offset < misses.length; offset += MAX_READ_VIEW_QUERY_MANY) {
        const batch = misses.length <= MAX_READ_VIEW_QUERY_MANY
          ? misses : misses.slice(offset, offset + MAX_READ_VIEW_QUERY_MANY)
        stats.misses += batch.length
        let results: readonly LogReadViewQueryResult[]
        if (typeof view.queryMany === 'function') {
          results = await view.queryMany(batch.map(m => ({ topic: m.spec.topic, input: m.spec.input })))
        } else {
          results = await Promise.all(batch.map(async (m): Promise<LogReadViewQueryResult> => {
            try {
              return { ok: true, value: await view.query(m.spec.topic, m.spec.input) }
            } catch (err) {
              const code = typeof (err as { code?: unknown } | null)?.code === 'string'
                ? (err as { code: string }).code
                : 'READ_VIEW_QUERY_ERROR'
              return { ok: false, code, message: err instanceof Error ? err.message : String(err) }
            }
          }))
        }
        if (results.length !== batch.length) throw new Error('READ_VIEW_QUERY_COUNT_MISMATCH')
        for (let i = 0; i < batch.length; i++) {
          const { key, rev, spec } = batch[i]!
          const res = results[i]!
          let val: unknown
          if (res.ok) {
            val = spec.project ? spec.project(res.value) : res.value
          } else if (Object.hasOwn(spec, 'fallback')) {
            val = resolveFallback(spec, Object.assign(new Error(res.message), { code: res.code }))
          } else {
            throw Object.assign(new Error(res.message), { code: res.code })
          }
          if (!res.ok && spec.cacheFallback === false) retry = true
          else staged.set(key, { rev, input: spec.input, value: val, topic: spec.topic })
          values.set(key, val)
          changedKeys.add(key)
          changedTopics.add(spec.topic)
        }
      }
    }

    await runSpecs(options.queries(view))
    if (options.followUp !== undefined) {
      const followUpSpecs = options.followUp(view, values)
      if (followUpSpecs.length > 0) await runSpecs(followUpSpecs)
    }

    for (const [key, prev] of lastKeys) {
      if (!nextKeys.has(key)) {
        changedKeys.add(key)
        changedTopics.add(prev.topic)
      }
    }

    // A failed follow-up or assembly must leave the last delivered snapshot
    // and its change baseline intact. Retry only uncached fallback keys.
    const assembled = await options.assemble(view, values, { changedKeys, changedTopics })
    if (current !== generation) return assembled
    cache = staged
    lastKeys = nextKeys
    if (retry) {
      hasLastSnapshot = false
      lastSnapshot = undefined
      return assembled
    }
    lastRootKey = rootKey
    lastSnapshot = assembled
    hasLastSnapshot = true
    return assembled
  }

  return {
    derive,
    clear(): void {
      generation++
      cache.clear()
      lastKeys = new Map()
      lastRootKey = null
      lastSnapshot = undefined
      hasLastSnapshot = false
    },
    stats,
  }
}
