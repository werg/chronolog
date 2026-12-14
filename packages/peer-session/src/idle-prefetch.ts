/**
 * Idle prefetch (docs/LAZY_MEMORY.md#idle-prefetch): while a session has nothing else to do, fetch
 * content it will likely need, at the lowest priority and within a declared budget. Prefetching
 * changes only what the device's store holds, never what any fold, run, key or claim computes.
 *
 * Anything else comes first: a demand read or a fold preempts the job in flight at once (it stops
 * before its next request and goes back in its queue), and no job starts while the session is busy,
 * the page is hidden, the user saves data or prefetching is off.
 */

/** What one session may fetch in the background. */
export interface IdlePrefetchBudget {
  /** Bytes per minute, refilled continuously (a token bucket of one minute's bytes). */
  readonly bytesPerMinute: number
  /** Bytes in all since the session opened; past this the session prefetches nothing more. */
  readonly totalBytes: number
}

/** Conservative: 4 MiB a minute, 32 MiB in all. */
export const DEFAULT_IDLE_PREFETCH_BUDGET: IdlePrefetchBudget = Object.freeze({ bytesPerMinute: 4 * 1024 * 1024, totalBytes: 32 * 1024 * 1024 })

/**
 * Who goes first, highest first: what a page asked for (`prefetch`), the recorded working sets of
 * processes and machines the replica follows (their next resume), the rest of an image a run
 * resumed without advice, the programs and packages of followed processes, and the content recent
 * facts name.
 */
export const IDLE_PRIORITIES = ['explicit', 'advice', 'image', 'programs', 'content'] as const
export type IdlePriority = typeof IDLE_PRIORITIES[number]

/** How a job fetches: nodes by hash, with what they link unless `links` is false. Throws once preempted. */
export type IdleFetch = (hashes: readonly string[], options?: { readonly links?: false }) => Promise<void>

export interface IdleJob {
  /** One job per key: enqueuing a key already queued keeps the first (and the higher priority). */
  readonly key: string
  readonly priority: IdlePriority
  /** Fetch through `fetch` only. Run again from the start after a preemption: held nodes cost nothing. */
  readonly run: (fetch: IdleFetch) => Promise<void>
}

export interface IdleHandle {
  /** Drop the job (stopping it if it runs). */
  cancel(): void
}

export interface IdlePrefetcherOptions {
  /** The underlying fetch: stops between requests once `signal` aborts; reports the plain bytes of what it stored. */
  readonly fetch: (hashes: readonly string[], options: { readonly links?: false; readonly signal: AbortSignal; readonly onBytes: (bytes: number) => void }) => Promise<unknown>
  /** Whether anything else is going on (a demand read, a fold, a hidden page): no job starts then. */
  readonly busy: () => boolean
  /** Whether the user asks to save data (read at every step). */
  readonly saveData: () => boolean
  readonly budget?: Partial<IdlePrefetchBudget>
  /** Runs `work` when the device is idle (default: `requestIdleCallback`, else a macrotask). */
  readonly schedule?: (work: () => void) => void
  /** Runs `work` after `ms` (default `setTimeout`). */
  readonly later?: (work: () => void, ms: number) => void
  readonly now?: () => number
  /** Plain bytes each request brought. */
  readonly onBytes?: (bytes: number) => void
  /** A job stopped because the session needed the network or the fold. */
  readonly onPreempt?: () => void
}

/** Thrown into a job's fetch: it stops and goes back in its queue. */
class IdleStop extends Error {
  constructor(readonly reason: 'preempted' | 'budget' | 'closed' | 'cancelled') {
    super(`IDLE_PREFETCH_${reason.toUpperCase()}`)
  }
}

interface Queued {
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
const BUSY_RETRY_MS = 1000

export class IdlePrefetcher {
  readonly #options: IdlePrefetcherOptions
  readonly #budget: IdlePrefetchBudget
  readonly #schedule: (work: () => void) => void
  readonly #later: (work: () => void, ms: number) => void
  readonly #now: () => number
  readonly #queue = new Map<string, Queued>()
  #order = 0
  #tokens: number
  #refilledAt: number
  #spent = 0
  #current: { readonly key: string; readonly controller: AbortController } | null = null
  #pending = false
  #closed = false

  constructor(options: IdlePrefetcherOptions) {
    this.#options = options
    const budget = { ...DEFAULT_IDLE_PREFETCH_BUDGET, ...options.budget }
    if (!(budget.bytesPerMinute >= 0) || !(budget.totalBytes >= 0)) throw new Error('IDLE_PREFETCH_BUDGET_INVALID')
    this.#budget = budget
    this.#schedule = options.schedule ?? defaultSchedule
    this.#later = options.later ?? ((work, ms) => { setTimeout(work, ms) })
    this.#now = options.now ?? Date.now
    this.#tokens = budget.bytesPerMinute
    this.#refilledAt = this.#now()
  }

  /** Bytes fetched in the background since the session opened. */
  get spent(): number {
    return this.#spent
  }

  /** Jobs waiting or running. */
  get queued(): readonly string[] {
    return [...this.#queue.keys()]
  }

  enqueue(job: IdleJob): IdleHandle {
    const cancel = (): void => {
      this.#queue.delete(job.key)
      if (this.#current?.key === job.key) this.#current.controller.abort(new IdleStop('cancelled'))
    }
    if (this.#closed) return { cancel: () => {} }
    const rank = IDLE_PRIORITIES.indexOf(job.priority)
    if (rank < 0) throw new Error('IDLE_PREFETCH_PRIORITY_INVALID')
    const known = this.#queue.get(job.key)
    if (known === undefined || rank < known.rank) this.#queue.set(job.key, { job, rank, order: known?.order ?? this.#order++ })
    this.poke()
    return { cancel }
  }

  /** Something else needs the network or the fold: stop the job in flight before its next request. */
  preempt(): void {
    const current = this.#current
    if (current === null || current.controller.signal.aborted) return
    current.controller.abort(new IdleStop('preempted'))
    this.#options.onPreempt?.()
  }

  /** Look again soon (the session went idle, or a job came). */
  poke(): void {
    if (this.#pending || this.#current !== null || this.#closed || this.#queue.size === 0) return
    this.#pending = true
    this.#schedule(() => {
      this.#pending = false
      void this.#step()
    })
  }

  close(): void {
    this.#closed = true
    this.#queue.clear()
    this.#current?.controller.abort(new IdleStop('closed'))
  }

  #refill(): void {
    const now = this.#now()
    const elapsed = Math.max(0, now - this.#refilledAt)
    this.#refilledAt = now
    this.#tokens = Math.min(this.#budget.bytesPerMinute, this.#tokens + elapsed * this.#budget.bytesPerMinute / 60_000)
  }

  /** Milliseconds until the bucket holds a byte again, or null once the total is spent. */
  #wait(): number | null {
    if (this.#spent >= this.#budget.totalBytes) return null
    this.#refill()
    if (this.#tokens > 0) return 0
    return this.#budget.bytesPerMinute > 0 ? Math.ceil((1 - this.#tokens) * 60_000 / this.#budget.bytesPerMinute) : null
  }

  async #step(): Promise<void> {
    if (this.#closed || this.#current !== null) return
    // Data saver is read at each step: turning it on stops prefetch at once
    if (this.#options.saveData()) return
    const wait = this.#wait()
    if (wait === null) { this.#queue.clear(); return }
    if (wait > 0) { this.#later(() => this.poke(), wait); return }
    if (this.#options.busy()) { this.#later(() => this.poke(), BUSY_RETRY_MS); return }
    let next: Queued | undefined
    for (const q of this.#queue.values()) if (next === undefined || q.rank < next.rank || (q.rank === next.rank && q.order < next.order)) next = q
    if (next === undefined) return
    const controller = new AbortController()
    this.#current = { key: next.job.key, controller }
    const signal = controller.signal
    const fetch: IdleFetch = async (hashes, options = {}) => {
      if (signal.aborted) throw signal.reason
      if (this.#options.saveData()) { controller.abort(new IdleStop('budget')); throw signal.reason }
      // Before each request: the session is still idle (the budget stops a job as its bytes come)
      if (this.#options.busy()) { controller.abort(new IdleStop('preempted')); this.#options.onPreempt?.(); throw signal.reason }
      await this.#options.fetch(hashes, {
        ...(options.links === false ? { links: false } : {}),
        signal,
        onBytes: bytes => {
          this.#spent += bytes
          this.#tokens -= bytes
          this.#options.onBytes?.(bytes)
          // Past the budget: stop at the next request, not after the whole job
          if (this.#tokens <= 0 || this.#spent >= this.#budget.totalBytes) controller.abort(new IdleStop('budget'))
        },
      })
      if (signal.aborted) throw signal.reason
    }
    try {
      await next.job.run(fetch)
    } catch {
      // Failed (dropped: content nobody holds is not retried) or stopped, as the signal says
    } finally {
      this.#current = null
    }
    // Stopped, even by a job that swallowed the stop: it runs again later, from the start
    const stop = signal.aborted && signal.reason instanceof IdleStop ? signal.reason.reason : null
    if (stop !== 'preempted' && stop !== 'budget' && this.#queue.get(next.job.key)?.job === next.job) this.#queue.delete(next.job.key)
    if (stop === 'budget' && !this.#options.saveData()) {
      const wait = this.#wait()
      if (wait === null) this.#queue.clear()
      else this.#later(() => this.poke(), Math.max(wait, 1))
      return
    }
    if (stop === 'preempted') {
      this.#later(() => this.poke(), BUSY_RETRY_MS)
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

/** Whether the device asks to save data: its setting, or a 2G connection (as `defaultSaveData` of the builtin runtime). */
export function deviceSavesData(): boolean {
  const connection = (globalThis as { navigator?: { connection?: { saveData?: unknown; effectiveType?: unknown } } }).navigator?.connection
  return connection?.saveData === true || connection?.effectiveType === '2g' || connection?.effectiveType === 'slow-2g'
}

/** Whether the page is visible: hidden pages are throttled, and their prefetch waits. Visible without a document (a worker). */
export function pageVisible(): boolean {
  const doc = (globalThis as { document?: { visibilityState?: unknown } }).document
  return doc === undefined || doc.visibilityState !== 'hidden'
}
