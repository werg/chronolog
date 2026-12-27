/** A timer waits no longer than this: whoever works later looks again. */
const LONGEST_MS = 2 ** 31 - 1

/** What a session does once its time has come, by name: under one name one thing waits, and all of it ends with the session. */
export class DueWork {
  readonly #waiting = new Map<string, { readonly atMs: number; readonly timer: ReturnType<typeof setTimeout> }>()
  #ended = false

  /** Whether something waits under `name`. */
  has(name: string): boolean { return this.#waiting.has(name) }

  /**
   * Do `work` in `ms`. What waits under `name` for a time before that stays, and any other gives way. A process may end without
   * having done it, unless `awaited`.
   */
  in(name: string, ms: number, work: () => void, { awaited = false }: { readonly awaited?: boolean } = {}): void {
    const atMs = Date.now() + ms, before = this.#waiting.get(name)
    if (this.#ended || (before !== undefined && before.atMs <= atMs)) return
    if (before !== undefined) clearTimeout(before.timer)
    const timer = setTimeout(() => { this.#waiting.delete(name); work() }, Math.min(LONGEST_MS, Math.max(0, ms)))
    if (!awaited) (timer as { unref?: () => void }).unref?.()
    this.#waiting.set(name, { atMs, timer })
  }

  drop(name: string): void {
    clearTimeout(this.#waiting.get(name)?.timer)
    this.#waiting.delete(name)
  }

  clear(): void { for (const name of [...this.#waiting.keys()]) this.drop(name) }

  /** Nothing that waits is done any more, nor what comes later. */
  end(): void {
    this.#ended = true
    this.clear()
  }
}
