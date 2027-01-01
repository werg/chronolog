import type { EntryExpectation } from '@chronolog/kernel'
import { unknownTopic } from './operation-error.js'
import { MAX_READ_VIEW_QUERY_MANY } from './read-view-limits.js'
import type { LogApplicationStatus, LogReadView, LogReadViewQuery, LogReadViewQueryResult, LogRevision, ReadTopicSource } from './log-application.js'
import type { askedOf, Picture, PictureQuestion, PictureSet, pictureView, takePictures } from './picture.js'

export interface ReactiveRevision {
  readonly digest: string
  readonly eventsFrom?: number
  /** What the state rests on (`LogRevision.evidence`): a change of it is a new revision, even at the same digest. */
  readonly evidence?: string
}
export interface ReactiveStatus { readonly phase: string; readonly database?: string; readonly presentation?: unknown; readonly pendingOperations?: number }
/** What a live view reads of a change notice (`ApplicationChange`, `LogChange`). */
export interface ReactiveChange { readonly kind: string; readonly changedTopics?: readonly string[]; readonly changedTables?: readonly string[] }
export interface LiveViewSnapshot<Value, Revision extends ReactiveRevision = LogRevision> {
  readonly revision: Revision
  readonly value: Value
  /** Drawn from a picture, before the log is open: the live state follows. */
  readonly stale?: boolean
  readonly picture?: {
    /** Whose picture (`PictureSet.by`). */
    readonly by: string
    /** Up to when it has everything final: a time of the log. */
    readonly throughMs: number | null
    /** For a write somebody makes from it (`LogSubmission.expects`): refused if one of its topics has moved on. */
    readonly expects: readonly EntryExpectation[]
  }
}
/** The pictures a page draws from first (`openPictures`), with all a live view does with them: a page without any loads no code for them. */
export interface PagePictures {
  /** The sets to try, best first. */
  readonly sets: Promise<readonly PictureSet[]>
  readonly view: typeof pictureView
  readonly asked: typeof askedOf
  readonly take: typeof takePictures
  /** Keep this device's own for the next opening. */
  keep(own: { readonly pictures: readonly Picture[]; readonly unsent: boolean }): Promise<void>
}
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
export interface ReactiveSession<View extends ReactiveReadView = LogReadView, Status extends ReactiveStatus = LogApplicationStatus> { readView(): Promise<View>; onChange(listener: (change: ReactiveChange) => void): () => void; onStatus(listener: (value: Status) => void): () => void
  /** Told what the page asked first, so that a checkpoint this device publishes brings those answers (`LogApplicationSession.setFirstQueries`). */
  setFirstQueries?(questions: readonly PictureQuestion[]): void | Promise<void> }

/** How long the state rests before this device's own pictures are taken again; not at all while it has unsent writes. */
const PICTURE_REST_MS = 500

/**
 * Invalidation rederives a coherent captured snapshot. With `pictures`, `derive` first runs on a
 * picture, and what it gives is delivered with `stale: true` until the live state is read. If the
 * picture lacks one answer, nothing is delivered early. `session` may be one that is still opening:
 * the picture is drawn meanwhile, which is what it is for.
 */
export function createLiveView<Value, View extends ReactiveReadView = LogReadView, Status extends ReactiveStatus = LogApplicationStatus>(
  session: ReactiveSession<View, Status> | PromiseLike<ReactiveSession<View, Status>>,
  derive: (view: View) => Value | Promise<Value>,
  options: {
    readonly signal?: AbortSignal
    readonly onError?: (error: unknown) => void
    readonly onStatus?: (status: Status) => void
    /** Optional topic filter: skip re-derivation when a forward materialization only touched unrelated topics. */
    readonly watchTopics?: readonly string[]
    /** Optional SQL table filter: skip re-derivation when a forward SQL update only touched unrelated tables. */
    readonly watchTables?: readonly string[]
    /**
     * What to draw from before the log is open (`openPictures`), for the view a page shows first.
     * `derive` must then ask queries and topic states only: a picture knows no events, rights or
     * list of topics.
     */
    readonly pictures?: PagePictures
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
  const pictures = options.pictures
  const opening = typeof (session as { readonly then?: unknown }).then === 'function'
  /** The session once it is here. */
  let source = opening ? null : session as ReactiveSession<View, Status>
  let snapshot: Snapshot | null = null
  /** A complete live derivation (with every requested topic readable) has finished: pictures are no longer drawn. */
  let liveSettled = false
  let painting: Promise<void> = Promise.resolve()
  /** What the first live derivation asked: the questions of this device's next opening. */
  let first: { readonly questions: readonly PictureQuestion[]; readonly without: readonly string[] } | null = null
  let resting: ReturnType<typeof setTimeout> | undefined
  let kept: Promise<void> = Promise.resolve()
  const paint = async (from: PagePictures, sets: readonly PictureSet[]): Promise<void> => {
    for (const { by, pictures: list } of sets) {
      if (liveSettled || closed) return
      if (snapshot !== null && snapshot.stale !== true && list.every(p => p.answers.length === 0)) continue
      const { view, missed } = from.view(list)
      let value: Value
      try { value = await derive(view as unknown as View) } catch { continue }
      if (missed() !== null) continue
      if (liveSettled || closed) return
      const through = list.map(p => p.throughMs)
      const delivered: Snapshot = {
        revision: view.revision, value, stale: true,
        picture: {
          by,
          throughMs: through.includes(null) ? null : Math.min(...through as number[]),
          expects: [...new Map(list.flatMap(p => p.answers).map(({ topic, lastOpId }) => [topic, { topic, entry: lastOpId }])).values()],
        },
      }
      snapshot = delivered
      for (const listener of listeners) notify(() => listener(delivered))
      return
    }
  }
  /** Take this device's own pictures of the newest state, one after another. */
  const take = (): void => {
    kept = kept.then(async () => {
      if (closed || first === null || pictures === undefined || source === null) return
      const unsent = (status?.pendingOperations ?? 0) > 0
      const view = await source.readView()
      try {
        const own = await pictures.take(view as unknown as LogReadView, first.questions, first.without)
        if (own.gaps.length === 0) await pictures.keep({ pictures: own.pictures, unsent })
      } finally { await view.release() }
    }).catch(() => { /* No picture: the next opening waits for the live state */ })
  }
  const rest = (): void => {
    if (pictures === undefined || first === null) return
    clearTimeout(resting)
    if ((status?.pendingOperations ?? 0) > 0) take()
    else resting = setTimeout(take, PICTURE_REST_MS)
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
    if (closed || running || source === null) return; running = true
    try {
      while (dirty && !closed) {
        dirty = false
        const generation = refreshGeneration
        let view: View | undefined
        try {
          view = await source.readView()
          const questions = pictures !== undefined && (first === null || first.without.length > 0) ? pictures.asked(view as unknown as LogReadView) : null
          const value = await derive(questions === null ? view : questions.view as unknown as View)
          if (closed) return
          const nextAsked = questions === null ? null : questions.asked()
          const missingCount = questions === null ? 0 : (questions.missing?.().length ?? nextAsked?.without.length ?? 0)
          if (missingCount === 0 && !liveSettled) { liveSettled = true; await painting }
          if (questions !== null) {
            // Capture on the first answerable render, and upgrade if a subsequent render resolves topics that were previously absent (`without`).
            if (nextAsked !== null && (first === null || nextAsked.questions.length > first.questions.length || nextAsked.without.length < first.without.length)) {
              first = nextAsked
              const asked = first.questions, from = source
              void (async () => from.setFirstQueries?.(asked))().catch(() => { /* Only the next new device waits longer */ })
            }
          }
          if (generation !== refreshGeneration) continue
          // Publish every completed derive even when newer facts arrived meanwhile: it is coherent
          // at its own revision, and dropping it would starve first paint under a steady fact
          // stream. Derives run one at a time, so a later publish is always of a newer read; the
          // loop then derives the newer state.
          // A rederive of the revision already delivered changes nothing for observers.
          // Event coverage and evidence can advance independently of the state root.
          const prev = snapshot?.revision, next = view.revision
          const repeat = snapshot !== null && snapshot.stale !== true && prev !== undefined && prev.digest === next.digest &&
            prev.eventsFrom === next.eventsFrom && prev.evidence === next.evidence
          error = null
          if (!repeat) {
            snapshot = { revision: view.revision, value }
            rest()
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
  const close = (): void => { if (closed) return; closed = true; clearTimeout(resting); stopChange(); stopStatus(); stopVisibility(); options.signal?.removeEventListener('abort', close); for (const waiter of waiters) waiter.reject(new Error('LIVE_VIEW_CLOSED')); waiters.clear(); listeners.clear() }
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
  const follow = (from: ReactiveSession<View, Status>): void => {
    stopChange = from.onChange((change) => {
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
    stopStatus = from.onStatus(value => {
      const prevDb = status?.database, prevPresentation = status?.presentation, prevPending = status?.pendingOperations ?? 0
      status = value
      notify(() => options.onStatus?.(value))
      if (value.phase === 'closed') close()
      else {
        if ((value.database === 'ready' && prevDb !== 'ready') || value.presentation !== prevPresentation) changed()
        // When pending local writes finish settling, refresh the kept picture so `unsent: true` clears even if the state digest didn't change.
        if (prevPending > 0 && (value.pendingOperations ?? 0) === 0 && snapshot !== null && snapshot.stale !== true) rest()
      }
    })
  }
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
  if (source !== null) follow(source)
  options.signal?.addEventListener('abort', close, { once: true }); if (options.signal?.aborted) close(); else if (isPaused()) missed = true; else invalidate()
  if (opening) void Promise.resolve(session as PromiseLike<ReactiveSession<View, Status>>).then(opened => {
    if (closed) return
    source = opened
    follow(opened)
    changed()
  }, (failure: unknown) => {
    if (closed) return
    error = failure
    for (const waiter of waiters) waiter.reject(failure); waiters.clear()
    notify(() => options.onError?.(failure))
  })
  if (pictures !== undefined && !closed) void pictures.sets.then(sets => { if (!liveSettled && !closed) painting = paint(pictures, sets) }, () => { /* unreadable: no early paint */ })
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
  topicSource(topic: string): Pick<ReadTopicSource, 'stateRoot' | 'lastOpId'> | null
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
  /** When `true`, return `fallback` without a query while the log has no such topic. */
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
        const source = view.topicSource(spec.topic), present = source !== null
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
            const val = Object.hasOwn(spec, 'fallback') ? resolveFallback(spec, unknownTopic(spec.topic)) : undefined
            staged.set(key, { rev, input: spec.input, value: val, topic: spec.topic })
            values.set(key, val)
            changedKeys.add(key)
            changedTopics.add(spec.topic)
          }
          continue
        }
        const topicRev = source === null ? 'missing' : source.stateRoot ?? source.lastOpId ?? ''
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
