import { equalBytes } from '@chronolog/canonical'
import { BYTES_STORE_CONDITIONAL_BATCH_LIMIT, type BytesStore, type BytesStoreCondition, type BytesStoreEntry, type BytesStoreMutation } from './bytes-store.js'

/**
 * A disposable copy-on-write store. Reads fall through; no mutation reaches its parent.
 * It is intended for immutable content candidates, never durable signing or delivery journals.
 */
export class OverlayBytesStore implements BytesStore {
  readonly #base: BytesStore
  readonly #changes = new Map<string, Uint8Array | null>()
  #tail: Promise<void> = Promise.resolve()
  constructor(base: BytesStore) { this.#base = base }

  #exclusive<T>(work: () => Promise<T>): Promise<T> {
    const result = this.#tail.then(work)
    this.#tail = result.then(() => undefined, () => undefined)
    return result
  }
  async #read(key: string): Promise<Uint8Array | null> {
    return this.#changes.has(key) ? this.#changes.get(key)?.slice() ?? null : this.#base.get(key)
  }
  async get(key: string): Promise<Uint8Array | null> { await this.#tail; return this.#read(key) }
  put(key: string, value: Uint8Array): Promise<void> {
    const bytes = Uint8Array.from(value)
    return this.#exclusive(async () => { this.#changes.set(key, bytes) })
  }
  delete(key: string): Promise<void> { return this.#exclusive(async () => { this.#changes.set(key, null) }) }
  putMany(entries: readonly BytesStoreEntry[]): Promise<void> {
    const copy = entries.map(({ key, value }) => ({ key, value: Uint8Array.from(value) }))
    return this.#exclusive(async () => { for (const entry of copy) this.#changes.set(entry.key, entry.value) })
  }
  conditionalBatch(condition: BytesStoreCondition, mutations: readonly BytesStoreMutation[]): Promise<boolean> {
    if (mutations.length > BYTES_STORE_CONDITIONAL_BATCH_LIMIT) return Promise.reject(new Error('BYTES_STORE_BATCH_LIMIT'))
    const expected = condition.expected === null ? null : Uint8Array.from(condition.expected)
    const changes = mutations.map(({ key, value }) => ({ key, value: value === null ? null : Uint8Array.from(value) }))
    if (new Set(changes.map(item => item.key)).size !== changes.length) return Promise.reject(new Error('BYTES_STORE_DUPLICATE_KEY'))
    return this.#exclusive(async () => {
      const current = await this.#read(condition.key)
      if (expected === null ? current !== null : current === null || !equalBytes(expected, current)) return false
      for (const { key, value } of changes) this.#changes.set(key, value)
      return true
    })
  }
  compareAndSwap(key: string, expected: Uint8Array | null, next: Uint8Array): Promise<boolean> {
    return this.conditionalBatch({ key, expected }, [{ key, value: next }])
  }
  /** Snapshot staged writes for a caller-owned atomic publication boundary. */
  async mutations(): Promise<readonly BytesStoreMutation[]> {
    await this.#tail
    return [...this.#changes].map(([key, value]) => ({ key, value: value === null ? null : Uint8Array.from(value) }))
  }
  async keys(prefix = ''): Promise<readonly string[]> {
    await this.#tail
    const base = this.#base.keys !== undefined ? await this.#base.keys(prefix)
      : this.#base.entries !== undefined ? (await this.#base.entries()).map(entry => entry.key).filter(key => key.startsWith(prefix))
        : []
    const keys = new Set(base)
    for (const [key, value] of this.#changes) if (key.startsWith(prefix)) {
      if (value === null) keys.delete(key)
      else keys.add(key)
    }
    return [...keys].sort()
  }
  async entries(): Promise<readonly BytesStoreEntry[]> {
    const entries: BytesStoreEntry[] = []
    for (const key of await this.keys()) {
      const value = await this.get(key)
      if (value !== null) entries.push({ key, value })
    }
    return entries
  }
}
