/**
 * Progress of a cold content read: a page shows "Downloading 12 MB of 40 MB" while a lazily loaded
 * package or blob streams in (`LogSession.onContentProgress`, `app.onContentProgress`).
 *
 * Progress is local display only. Nothing hashed, folded, signed or replayed sees it, and it
 * changes nothing that is fetched or when.
 */
export interface ContentProgress {
  /** The content being read (`cas:sha256-…`): a blob, or a tree a run reads whole (a package). */
  readonly ref: string
  /**
   * Data bytes of it this device holds so far (its leaf nodes, as stored), counting those it held
   * before the read: a read that resumes starts where the last one stopped.
   */
  readonly received: number
  /**
   * Data bytes it has in all, only when the read knows it exactly (a public blob reference that
   * declares its size). Never estimated: absent for a package tree.
   */
  readonly total?: number
  /** The last report for this read: it completed (`received === total` when `total` is known) or stopped. */
  readonly done: boolean
}

/** Reports of one read come at most this often, besides its last. */
export const CONTENT_PROGRESS_INTERVAL_MS = 100

/** The listeners of a session, each read's reports throttled. */
export class ContentProgressEmitter {
  readonly #listeners = new Set<(progress: ContentProgress) => void>()
  /** When each read in flight last reported. */
  readonly #last = new Map<string, number>()
  readonly #now: () => number

  constructor(now: () => number = () => Date.now()) {
    this.#now = now
  }

  on(listener: (progress: ContentProgress) => void): () => void {
    this.#listeners.add(listener)
    return () => { this.#listeners.delete(listener) }
  }

  /** Whether anyone listens: a read tracks nothing otherwise. */
  get active(): boolean {
    return this.#listeners.size > 0
  }

  report(progress: ContentProgress): void {
    if (this.#listeners.size === 0) return
    const now = this.#now()
    if (progress.done) {
      this.#last.delete(progress.ref)
    } else {
      const last = this.#last.get(progress.ref)
      if (last !== undefined && now - last < CONTENT_PROGRESS_INTERVAL_MS) return
      this.#last.set(progress.ref, now)
    }
    const frozen = Object.freeze({ ...progress })
    for (const listener of this.#listeners) {
      try { listener(frozen) } catch { /* a listener's fault is its own */ }
    }
  }
}

/**
 * The progress of reading some roots, by root: bytes are attributed to the root a node was
 * reached from. A root reports only once something of it had to be fetched.
 */
export class ContentReadProgress {
  readonly #emitter: ContentProgressEmitter
  readonly #rootOf = new Map<string, string>()
  readonly #received = new Map<string, number>()
  readonly #cold = new Set<string>()
  readonly #total: number | undefined

  constructor(emitter: ContentProgressEmitter, roots: readonly string[], total?: number) {
    this.#emitter = emitter
    for (const root of roots) {
      this.#rootOf.set(root, root)
      this.#received.set(root, 0)
    }
    // A size names one read
    this.#total = roots.length === 1 ? total : undefined
  }

  /** A node of the read, held or `fetched`: its data bytes (a leaf's) count for its root, and its links are its root's. */
  node(hash: string, bytes: number, links: readonly string[], fetched: boolean): void {
    const root = this.#rootOf.get(hash)
    if (root === undefined) return
    for (const link of links) if (!this.#rootOf.has(link)) this.#rootOf.set(link, root)
    if (links.length === 0) this.#received.set(root, (this.#received.get(root) ?? 0) + bytes)
    if (fetched) this.#cold.add(root)
  }

  /** Tell the listeners how far each root that needed fetching is (throttled), or that the read ended. */
  flush(done = false, completed = false): void {
    for (const root of this.#cold) {
      const received = this.#received.get(root) ?? 0
      const total = this.#total
      this.#emitter.report({
        ref: `cas:sha256-${root}`,
        // All of it is held: identical chunks of a blob are one node, so the sum can stop short
        received: done && completed && total !== undefined ? total : received,
        ...(total !== undefined ? { total } : {}),
        done,
      })
    }
  }
}
