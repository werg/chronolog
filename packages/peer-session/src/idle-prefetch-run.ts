/** Running idle prefetch's jobs (idle-prefetch.ts, docs/LAZY_MEMORY.md#idle-prefetch). */
import { MAX_IDLE_ALLOWANCE, reportIdleFailure, storageFree, type IdleFetch, type IdleJob, type IdlePrefetcherOptions, type QueuedIdleJob } from './idle-prefetch.js'

/** Thrown into a job's fetch: it stops and goes back in its queue. */
class IdleStop extends Error {
  constructor(readonly reason: 'preempted' | 'limit' | 'closed' | 'cancelled') {
    super(`IDLE_PREFETCH_${reason.toUpperCase()}`)
  }
}

function defaultSchedule(work: () => void): void {
  const idle = (globalThis as { requestIdleCallback?: (cb: () => void, options?: { timeout: number }) => unknown }).requestIdleCallback
  if (typeof idle === 'function') idle(work, { timeout: 5000 })
  else setTimeout(work, 0)
}

/** How long a busy session waits before it looks again. */
const BUSY_RETRY_MS = 150

/** One job of a session's queue at a time, in the order idle-prefetch.ts says. Loaded with the first job. */
export class IdleRun {
  readonly #options: IdlePrefetcherOptions
  readonly #schedule: (work: () => void) => void
  readonly #later: (work: () => void, ms: number) => void
  readonly #queue: Map<string, QueuedIdleJob>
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

  constructor(options: IdlePrefetcherOptions, queue: Map<string, QueuedIdleJob>, totalBytes: number) {
    this.#options = options
    this.#queue = queue
    this.#ceiling = totalBytes
    this.#schedule = options.schedule ?? defaultSchedule
    this.#later = options.later ?? ((work, ms) => { setTimeout(work, ms) })
  }

  get spent(): number {
    return this.#spent
  }

  /** The job of `key` was dropped or replaced: it stops if it runs. */
  drop(key: string): void {
    if (this.#current?.key === key) this.#current.controller.abort(new IdleStop('cancelled'))
  }

  /** The job of `key` now goes at `rank`; false if it is not running. */
  promote(key: string, rank: number): boolean {
    if (this.#current?.key !== key || this.#current.controller.signal.aborted) return false
    this.#current.rank = rank
    return true
  }

  /** `job` came at `rank`: it stops one of a lower priority. */
  outranked(job: IdleJob, rank: number): void {
    if (this.#current && rank < this.#current.rank && this.#allowed(job)) this.preempt()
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
      void this.#step().catch(error => reportIdleFailure(this.#options, error))
    })
  }

  close(): void {
    this.#closed = true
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

  async #step(): Promise<void> {
    if (this.#closed || this.#current !== null) return
    if (!this.#ceilingRead) {
      this.#estimating = true
      try {
        const free = await (this.#options.storageFree ?? storageFree)()
        if (free !== undefined) this.#ceiling = Math.min(this.#ceiling, free)
      } catch (error) {
        reportIdleFailure(this.#options, error)
      } finally {
        this.#estimating = false
        this.#ceilingRead = true
      }
      if (this.#closed || this.#current !== null) return
    }
    // Past a limit for good: dropped. Held back by data saver: kept for when it is off
    for (const [key, q] of this.#queue) if (!this.#within(q.job)) { this.#queue.delete(key); q.release?.() }
    let next: QueuedIdleJob | undefined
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
      if (!(signal.aborted && signal.reason instanceof IdleStop) && !(error instanceof IdleStop)) reportIdleFailure(this.#options, error)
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
