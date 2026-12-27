/**
 * One request that several wait for. Whoever comes later hears first what it told so far. Each may leave (`signal`), and the
 * request ends once all of them left: nobody loses it because somebody else needs it no more. Its failure is told to all.
 */
export class SharedRequest<T, E = never> {
  readonly #stop = new AbortController()
  readonly #told: E[] = []
  readonly #waiting = new Set<(event: E) => void>()
  readonly #done: Promise<T>

  constructor(work: (signal: AbortSignal, tell: (event: E) => void) => Promise<T>) {
    this.#done = work(this.#stop.signal, event => {
      this.#told.push(event)
      for (const hear of [...this.#waiting]) hear(event)
    })
  }

  /** Whether everybody left: nobody can join it any more. */
  get left(): boolean { return this.#stop.signal.aborted }

  join(signal?: AbortSignal, hear?: (event: E) => void): Promise<T> {
    return new Promise((resolve, reject) => {
      const over = (): void => { this.#waiting.delete(tell); signal?.removeEventListener('abort', gone) }
      const leave = (why: unknown): void => {
        over()
        reject(why instanceof Error ? why : new DOMException('The operation was aborted.', 'AbortError'))
        if (this.#waiting.size === 0) this.#stop.abort(why)
      }
      const gone = (): void => { leave(signal!.reason) }
      const tell = (event: E): void => { try { hear?.(event) } catch (error) { leave(error) } }
      this.#waiting.add(tell)
      this.#done.then(value => { over(); resolve(value) }, (error: unknown) => { over(); reject(error instanceof Error ? error : new Error(String(error))) })
      if (signal?.aborted === true) return gone()
      signal?.addEventListener('abort', gone, { once: true })
      for (const event of [...this.#told]) { if (this.#waiting.has(tell)) tell(event) }
    })
  }
}
