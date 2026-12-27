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

import type * as IdleRunning from './idle-prefetch-run.js'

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

/** A job in its queue: its owner releases it once, when it goes. */
export interface QueuedIdleJob {
  release?: () => void
  readonly job: IdleJob
  readonly rank: number
  readonly order: number
}

export function reportIdleFailure(options: Pick<IdlePrefetcherOptions, 'onError'>, error: unknown): void {
  try {
    if (options.onError) options.onError(error)
    else console.warn('Idle prefetch failed', error)
  } catch (observerError) {
    console.warn('Idle prefetch error handler failed', observerError, error)
  }
}

/** What runs the jobs, loaded with the first one. */
type IdleRunModule = typeof IdleRunning

/** The queue of jobs. What runs them (idle-prefetch-run.ts) loads with the first. */
export class IdlePrefetcher {
  readonly #options: IdlePrefetcherOptions
  readonly #load: () => Promise<IdleRunModule>
  readonly #queue = new Map<string, QueuedIdleJob>()
  readonly #totalBytes: number
  #order = 0
  #run: InstanceType<IdleRunModule['IdleRun']> | null = null
  #loading = false
  #closed = false

  constructor(options: IdlePrefetcherOptions, load: () => Promise<IdleRunModule> = () => import('./idle-prefetch-run.js')) {
    this.#options = options
    this.#load = load
    const budget = { ...DEFAULT_IDLE_PREFETCH_BUDGET, ...options.budget }
    if (!(budget.totalBytes >= 0)) throw new Error('IDLE_PREFETCH_BUDGET_INVALID')
    this.#totalBytes = budget.totalBytes
  }

  /** Bytes fetched in the background since the session opened. */
  get spent(): number {
    return this.#run?.spent ?? 0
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
    if (options.replace) this.#run?.drop(job.key)
    const promoting = known !== undefined && !options.replace
    if (!(promoting && this.#run?.promote(job.key, rank))) this.#run?.outranked(job, rank)
    known?.release?.()
    const owner: QueuedIdleJob = { job: promoting ? known.job : job, rank, order: promoting ? known.order : this.#order++ }
    this.#queue.set(job.key, owner)
    const cancel = (): void => {
      if (this.#queue.get(job.key) !== owner) return
      this.#queue.delete(job.key)
      owner.release?.()
      this.#run?.drop(job.key)
    }
    this.poke()
    return { cancel, onRelease: listener => {
      if (this.#queue.get(job.key) === owner) owner.release = listener
      else listener()
    } }
  }

  /** `IdleRun.preempt`; before it is loaded nothing is in flight. */
  preempt(scope: 'all' | 'speculative' = 'all', request: 'cancel' | 'finish' = 'cancel'): void {
    this.#run?.preempt(scope, request)
  }

  /** Look again soon (the session went idle, or a job came). */
  poke(): void {
    if (this.#closed || this.#queue.size === 0) return
    if (this.#run !== null) { this.#run.poke(); return }
    if (this.#loading) return
    this.#loading = true
    void this.#load().then(({ IdleRun }) => {
      this.#loading = false
      if (this.#closed) return
      this.#run = new IdleRun(this.#options, this.#queue, this.#totalBytes)
      this.#run.poke()
    }).catch(error => {
      this.#loading = false
      if (this.#closed) return
      reportIdleFailure(this.#options, error)
      // Their owners may wait for the release; the next job asks for the code again
      this.#releaseAll()
    })
  }

  close(): void {
    this.#closed = true
    this.#releaseAll()
    this.#run?.close()
  }

  #releaseAll(): void {
    const waiting = [...this.#queue.values()]
    this.#queue.clear()
    for (const q of waiting) q.release?.()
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
