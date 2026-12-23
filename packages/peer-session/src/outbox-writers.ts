// SPDX-License-Identifier: MIT
/**
 * Who sends the unsent writes of a device store that several sessions share (a browser profile's
 * tabs). Each session holds a Web Lock named after it for as long as it lives, and its writes carry
 * that name (`StoredOutboxItem.writer`). The others ask for the same lock: the browser gives it to
 * one of them when the session is gone, closed or crashed, and that one sends what is left. It keeps
 * the lock, so its own end passes both on. Nothing polls. Without Web Locks writes carry no name,
 * and the next session to open the store sends them.
 */
export type WriterLocks = Pick<LockManager, 'request'>

export function platformLocks(): WriterLocks | null {
  return typeof navigator !== 'undefined' && typeof navigator.locks?.request === 'function' ? navigator.locks : null
}

const lockName = (writer: string): string => `chronolog:outbox:${writer}`

export class OutboxWriters {
  /** This session's name in the store. */
  readonly id = crypto.randomUUID()
  readonly #locks: WriterLocks
  readonly #gone: (writer: string) => Promise<void>
  readonly #asked = new Set<string>([this.id])
  readonly #waiting = new AbortController()
  readonly #ended: Promise<void>
  #end!: () => void

  /** `gone` runs once for a watched writer whose session is over, unless another session got it first. */
  constructor(locks: WriterLocks, gone: (writer: string) => Promise<void>) {
    this.#locks = locks
    this.#gone = gone
    this.#ended = new Promise(resolve => { this.#end = resolve })
    void locks.request(lockName(this.id), () => this.#ended).catch(() => {})
  }

  watch(writer: string): void {
    if (this.#waiting.signal.aborted || this.#asked.has(writer)) return
    this.#asked.add(writer)
    void this.#locks.request(lockName(writer), { signal: this.#waiting.signal }, async () => {
      if (this.#waiting.signal.aborted) return
      await this.#gone(writer)
      await this.#ended
    }).catch(() => { this.#asked.delete(writer) })
  }

  /** Stop waiting for others: from here on this session takes nothing over. */
  stopWatching(): void { this.#waiting.abort() }

  /** Let the other sessions have what this one leaves unsent. Call it once the store is written. */
  release(): void { this.stopWatching(); this.#end() }
}
