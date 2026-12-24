/**
 * Idle prefetch (docs/LAZY_MEMORY.md#idle-prefetch): while a session has nothing else to do, fetch
 * the content it will likely need, at full speed. Prefetching changes only what the device's store
 * holds, never what any fold, run, key or claim computes.
 *
 * What makes it safe is that anything else comes first: the job in flight stops before its next
 * request and goes back in its queue. A demand read also cancels the request it waits on; a sync or
 * a fold lets that one end, so a slow download is not begun again at every sync. No job starts while
 * the session is busy or the page is hidden. The only other limits are a storage ceiling and
 * the user's data-saver signal, which turns off everything but the fill of an image this session
 * resumed.
 */

/** What one session may fetch in the background. */
export interface IdlePrefetchBudget {
  /**
   * Bytes in all since the session opened (a storage-safety ceiling), lowered to the store's free
   * space where the device reports it (`navigator.storage.estimate()`). Past it nothing more comes.
   */
  readonly totalBytes: number
}

/** The most one image fill (`IdleJob.allowance`) fetches: 256 MiB. */
export const MAX_IDLE_ALLOWANCE = 256 * 1024 * 1024

/**
 * The most a reference in a recent fact brings of what it links: a program or a document, and the
 * start of anything larger, such as a source tree somebody installed, whose readers read parts.
 */
export const IDLE_CONTENT_LIMIT = 4 * 1024 * 1024

/** 1 GiB per session; no rate: idle prefetch runs at whatever the link gives while nothing else needs it. */
export const DEFAULT_IDLE_PREFETCH_BUDGET: IdlePrefetchBudget = Object.freeze({ totalBytes: 1024 * 1024 * 1024 })

/**
 * Who goes first, highest first: what a page asked for (`prefetch`), the recorded working sets of
 * processes and machines the replica follows (their next resume), the rest of an image a run
 * resumed without advice, the programs and packages of followed processes, and the content recent
 * facts name.
 */
export const IDLE_PRIORITIES = ['active', 'explicit', 'advice', 'image', 'programs', 'content'] as const
export type IdlePriority = typeof IDLE_PRIORITIES[number]

/** How a job fetches: nodes by hash, with what they link unless `links` is false. Throws once preempted. */
export type IdleFetch = (hashes: readonly string[], options?: { readonly links?: false; readonly closure?: false | 'adaptive' }) => Promise<void>

export interface IdleJob {
  /** One job per key: enqueuing a key already queued keeps the first (and the higher priority). */
  readonly key: string
  readonly priority: IdlePriority
  /** Fetch through `fetch` only. Run again from the start after a preemption: held nodes cost nothing. */
  readonly run: (fetch: IdleFetch) => Promise<void>
  /**
   * The fill of an image this session resumed, whose next steps read it: at most this many bytes
   * (and `MAX_IDLE_ALLOWANCE`). Not speculative, so it runs with data saver on too. Every other job
   * is speculative.
   */
  readonly allowance?: number
  /**
   * The most bytes a speculative job fetches in all, over every time it runs. Nobody asked for its
   * content, and a reference does not say how much it links.
   */
  readonly limit?: number
  /**
   * The bytes the store already holds of what this job fetches, up to `limit`: asked once, before
   * the job first runs, and counted towards `limit`. So a page opened many times takes no more.
   */
  readonly held?: (signal: AbortSignal) => Promise<number>
}

export interface IdleHandle {
  /** Owner-side cleanup when a queued request no longer owns cancellation. */
  onRelease?(listener: () => void): void
  /** Drop the job (stopping it if it runs). */
  cancel(): void
}

export interface IdlePrefetcherOptions {
  readonly onError?: (error: unknown) => void
  /**
   * The underlying fetch: cancels its request once `signal` aborts, and sends no further one once
   * `yielded` does; reports the plain bytes of what it stored.
   */
  readonly fetch: (hashes: readonly string[], options: { readonly links?: false; readonly closure?: false | 'adaptive'; readonly priority: IdlePriority; readonly signal: AbortSignal; readonly yielded: AbortSignal; readonly onBytes: (bytes: number) => void }) => Promise<unknown>
  /** Whether anything else is going on that should hold back a job of `priority`. */
  readonly busy: (priority: IdlePriority) => boolean
  /** Whether the user asks to save data (read at every step and request): no speculative job runs then. */
  readonly saveData: () => boolean
  readonly budget?: Partial<IdlePrefetchBudget>
  /** The store's free bytes, read once before the first job (default: `navigator.storage.estimate()`). */
  readonly storageFree?: () => Promise<number | undefined>
  /** Runs `work` when the device is idle (default: `requestIdleCallback`, else a macrotask). */
  readonly schedule?: (work: () => void) => void
  /** Runs `work` after `ms` (default `setTimeout`). */
  readonly later?: (work: () => void, ms: number) => void
  /** Plain bytes each request brought. */
  readonly onBytes?: (bytes: number) => void
  /** A job stopped because the session needed the network or the fold. */
  readonly onPreempt?: () => void
}

/** Thrown into a job's fetch: it stops and goes back in its queue. */
class IdleStop extends Error {
  constructor(readonly reason: 'preempted' | 'limit' | 'closed' | 'cancelled') {
    super(`IDLE_PREFETCH_${reason.toUpperCase()}`)
  }
}

interface Queued {
  release?: () => void
  readonly job: IdleJob
  readonly rank: number
  readonly order: number
}

function defaultSchedule(work: () => void): void {
  const idle = (globalThis as { requestIdleCallback?: (cb: () => void, options?: { timeout: number }) => unknown }).requestIdleCallback
  if (typeof idle === 'function') idle(work, { timeout: 5000 })
  else setTimeout(work, 0)
}

/** How long a busy session waits before it looks again. */
const BUSY_RETRY_MS = 150

export class IdlePrefetcher {
  readonly #options: IdlePrefetcherOptions
  readonly #schedule: (work: () => void) => void
  readonly #later: (work: () => void, ms: number) => void
  readonly #queue = new Map<string, Queued>()
  #order = 0
  /** The ceiling: `totalBytes`, or the store's free space if less (known before the first job). */
  #ceiling: number
  #ceilingRead = false
  #estimating = false
  #spent = 0
  /** Bytes each job with a limit of its own fetched, by key. */
  readonly #ownSpent = new Map<string, number>()
  /** `controller` stops the job and its request; `yielding` stops it before its next request. */
  #current: { rank: number; readonly key: string; readonly controller: AbortController; readonly yielding: AbortController } | null = null
  #pending = false
  #closed = false

  constructor(options: IdlePrefetcherOptions) {
    this.#options = options
    const budget = { ...DEFAULT_IDLE_PREFETCH_BUDGET, ...options.budget }
    if (!(budget.totalBytes >= 0)) throw new Error('IDLE_PREFETCH_BUDGET_INVALID')
    this.#ceiling = budget.totalBytes
    this.#schedule = options.schedule ?? defaultSchedule
    this.#later = options.later ?? ((work, ms) => { setTimeout(work, ms) })
  }

  /** Bytes fetched in the background since the session opened. */
  get spent(): number {
    return this.#spent
  }

  /** Jobs waiting or running. */
  get queued(): readonly string[] {
    return [...this.#queue.keys()]
  }

  enqueue(job: IdleJob, options: { readonly replace?: boolean } = {}): IdleHandle {
    if (this.#closed) return { cancel: () => {}, onRelease: listener => listener() }
    const rank = IDLE_PRIORITIES.indexOf(job.priority)
    if (rank < 0) throw new Error('IDLE_PREFETCH_PRIORITY_INVALID')
    const known = this.#queue.get(job.key)
    // A duplicate is only a hint. It owns neither the existing job nor its cancellation.
    if (known && !options.replace && rank >= known.rank) {
      this.poke()
      return { cancel: () => {}, onRelease: listener => listener() }
    }
    if (options.replace && this.#current?.key === job.key) this.#current.controller.abort(new IdleStop('cancelled'))
    const promoting = known !== undefined && !options.replace
    if (promoting && this.#current?.key === job.key && !this.#current.controller.signal.aborted) {
      this.#current.rank = rank
    } else if (this.#current && rank < this.#current.rank && this.#allowed(job)) {
      this.preempt()
    }
    known?.release?.()
    const owner: Queued = { job: promoting ? known.job : job, rank, order: promoting ? known.order : this.#order++ }
    this.#queue.set(job.key, owner)
    const cancel = (): void => {
      if (this.#queue.get(job.key) !== owner) return
      this.#queue.delete(job.key)
      owner.release?.()
      if (this.#current?.key === job.key) this.#current.controller.abort(new IdleStop('cancelled'))
    }
    this.poke()
    return { cancel, onRelease: listener => {
      if (this.#queue.get(job.key) === owner) owner.release = listener
      else listener()
    } }
  }

  /**
   * Something else needs the network or the fold: stop the job in flight before its next request.
   * Where someone waits for content (`cancel`), the request in flight ends too. A sync or a fold
   * lets it go on (`finish`): a pack starts again from its root, and one that takes longer than the
   * time between two syncs would never arrive.
   */
  preempt(scope: 'all' | 'speculative' = 'all', request: 'cancel' | 'finish' = 'cancel'): void {
    const current = this.#current
    if (current === null || current.controller.signal.aborted) return
    // Routine folds/queries (`speculative`) never abort user-initiated `active`/`explicit` prefetches.
    if (scope === 'speculative' && current.rank <= 1) return
    const stop = new IdleStop('preempted')
    if (request === 'cancel') current.controller.abort(stop)
    if (current.yielding.signal.aborted) return
    current.yielding.abort(stop)
    this.#options.onPreempt?.()
  }

  /** Look again soon (the session went idle, or a job came). */
  poke(): void {
    if (this.#pending || this.#estimating || this.#current !== null || this.#closed || this.#queue.size === 0) return
    this.#pending = true
    this.#schedule(() => {
      this.#pending = false
      void this.#step().catch(error => this.#report(error))
    })
  }

  close(): void {
    this.#closed = true
    for (const q of this.#queue.values()) q.release?.()
    this.#queue.clear()
    this.#current?.controller.abort(new IdleStop('closed'))
  }

  /** Whether `job` may ever fetch more: under the ceiling and its own limit. */
  #within(job: IdleJob): boolean {
    if (this.#spent >= this.#ceiling) return false
    const most = job.allowance !== undefined ? Math.min(job.allowance, MAX_IDLE_ALLOWANCE) : job.limit
    return most === undefined || (this.#ownSpent.get(job.key) ?? 0) < most
  }

  /** Whether `job` may fetch now: within its limits, and speculative work only without data saver. */
  #allowed(job: IdleJob): boolean {
    return this.#within(job) && (job.allowance !== undefined || !this.#options.saveData())
  }

  #report(error: unknown): void {
    try {
      if (this.#options.onError) this.#options.onError(error)
      else console.warn('Idle prefetch failed', error)
    } catch (observerError) {
      console.warn('Idle prefetch error handler failed', observerError, error)
    }
  }

  async #step(): Promise<void> {
    if (this.#closed || this.#current !== null) return
    if (!this.#ceilingRead) {
      this.#estimating = true
      try {
        const free = await (this.#options.storageFree ?? storageFree)()
        if (free !== undefined) this.#ceiling = Math.min(this.#ceiling, free)
      } catch (error) {
        this.#report(error)
      } finally {
        this.#estimating = false
        this.#ceilingRead = true
      }
      if (this.#closed || this.#current !== null) return
    }
    // Past a limit for good: dropped. Held back by data saver: kept for when it is off
    for (const [key, q] of this.#queue) if (!this.#within(q.job)) { this.#queue.delete(key); q.release?.() }
    let next: Queued | undefined
    let heldByBusy = false
    for (const q of this.#queue.values()) {
      if (!this.#allowed(q.job)) continue
      if (this.#options.busy(q.job.priority)) { heldByBusy = true; continue }
      if (next === undefined || q.rank < next.rank || (q.rank === next.rank && q.order < next.order)) next = q
    }
    if (next === undefined) {
      if (heldByBusy) this.#later(() => this.poke(), BUSY_RETRY_MS)
      return
    }
    const job = next.job
    const controller = new AbortController(), yielding = new AbortController()
    this.#current = { key: job.key, controller, yielding, rank: next.rank }
    const signal = controller.signal, yielded = yielding.signal
    const going = new Set<Promise<unknown>>()
    const goOn = (): void => {
      if (signal.aborted) throw signal.reason
      if (yielded.aborted) throw yielded.reason
    }
    const get: IdleFetch = async (hashes, options = {}) => {
      goOn()
      // Before each request: the session is still idle for this priority (limits stop a job as its bytes come)
      if (!this.#allowed(job)) { controller.abort(new IdleStop('limit')); throw signal.reason }
      if (this.#options.busy(job.priority)) { controller.abort(new IdleStop('preempted')); this.#options.onPreempt?.(); throw signal.reason }
      const request = this.#options.fetch(hashes, {
        ...(options.links === false ? { links: false } : {}),
        ...(options.closure !== undefined ? { closure: options.closure } : {}),
        priority: job.priority,
        signal,
        yielded,
        onBytes: bytes => {
          this.#spent += bytes
          if (job.allowance !== undefined || job.limit !== undefined) this.#ownSpent.set(job.key, (this.#ownSpent.get(job.key) ?? 0) + bytes)
          this.#options.onBytes?.(bytes)
          // Past a limit, or data saver turned on: stop at the next request, not after the whole job
          if (!this.#allowed(job)) controller.abort(new IdleStop('limit'))
        },
      })
      going.add(request)
      try { await request } finally { going.delete(request) }
      goOn()
    }
    // A job may start a request and read its store before it waits for it. A stop in between is no
    // unhandled rejection: the job still gets it where it waits
    const fetch: IdleFetch = (hashes, options) => {
      const got = get(hashes, options)
      got.catch(() => {})
      return got
    }
    try {
      if (job.held !== undefined && !this.#ownSpent.has(job.key)) {
        const held = await job.held(signal)
        goOn()
        this.#ownSpent.set(job.key, held)
        if (!this.#within(job)) controller.abort(new IdleStop('limit'))
      }
      if (!signal.aborted) await job.run(fetch)
    } catch (error) {
      if (!(signal.aborted && signal.reason instanceof IdleStop) && !(error instanceof IdleStop)) this.#report(error)
      // Asked to yield, the job's other requests in flight end too
      if (error === yielded.reason) await Promise.allSettled(going)
      // A rejected parallel task can leave siblings issuing requests.
      if (!signal.aborted) controller.abort(error)
    } finally {
      this.#current = null
    }
    // Stopped, even by a job that swallowed the stop: it runs again later, from the start
    const stop = signal.aborted && signal.reason instanceof IdleStop ? signal.reason.reason : yielded.aborted ? 'preempted' : null
    const queued = this.#queue.get(job.key)
    if (stop === null && queued?.job === job) {
      this.#queue.delete(job.key)
      queued.release?.()
    }
    if (stop === 'preempted') {
      if (this.#options.busy(job.priority)) this.#later(() => this.poke(), BUSY_RETRY_MS)
      else this.poke()
      return
    }
    this.poke()
  }
}

/** The `cas:sha256-…` references and declared content ids in `value` (at most `limit`). */
export function contentRefsIn(value: unknown, limit: number): string[] {
  const out = new Set<string>()
  const visit = (v: unknown, depth: number): void => {
    if (out.size >= limit || depth > 16) return
    if (typeof v === 'string') {
      for (const m of v.matchAll(/cas:sha256-([0-9a-f]{64})/gu)) {
        if (out.size >= limit) return
        out.add(m[1]!)
      }
    } else if (Array.isArray(v)) {
      for (const item of v) visit(item, depth + 1)
    } else if (v !== null && typeof v === 'object' && !(v instanceof Uint8Array)) {
      for (const item of Object.values(v)) visit(item, depth + 1)
    }
  }
  visit(value, 0)
  return [...out]
}

/** Whether the user asks to save data (`navigator.connection.saveData`): their explicit signal only, never the link's type or speed. */
export function deviceSavesData(): boolean {
  const connection = (globalThis as { navigator?: { connection?: { saveData?: unknown } } }).navigator?.connection
  return connection?.saveData === true
}

/** The bytes the device's storage has free (`navigator.storage.estimate()`), or undefined where it does not say. */
export async function storageFree(): Promise<number | undefined> {
  const storage = (globalThis as { navigator?: { storage?: { estimate?: () => Promise<{ quota?: number; usage?: number }> } } }).navigator?.storage
  if (typeof storage?.estimate !== 'function') return undefined
  const { quota, usage } = await storage.estimate()
  return typeof quota === 'number' ? Math.max(0, quota - (usage ?? 0)) : undefined
}

/** Whether the page is visible: hidden pages are throttled, and their prefetch waits. Visible without a document (a worker). */
export function pageVisible(): boolean {
  const doc = (globalThis as { document?: { visibilityState?: unknown } }).document
  return doc === undefined || doc.visibilityState !== 'hidden'
}
