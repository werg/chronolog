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

const EMPTY_TOMBSTONE = new Uint8Array(0)

/**
 * A durable copy-on-write overlay backed by a reserved key prefix inside `base`.
 * Reads check local overlay mutations first and fall through to `base`; writes and
 * tombstones persist durably under `prefix` without ever touching `base`'s own keys.
 * Calling `clear()` removes all persisted overlay keys under `prefix`.
 */
export class PersistentOverlayBytesStore implements BytesStore {
  readonly #base: BytesStore
  readonly #prefix: string
  readonly #valPrefix: string
  readonly #tombPrefix: string
  #tail: Promise<void> = Promise.resolve()

  constructor(base: BytesStore, prefix: string) {
    if (!prefix || !prefix.endsWith('/')) throw new Error('PERSISTENT_OVERLAY_INVALID_PREFIX')
    this.#base = base
    this.#prefix = prefix
    this.#valPrefix = `${prefix}v/`
    this.#tombPrefix = `${prefix}t/`
  }

  get prefix(): string { return this.#prefix }

  #exclusive<T>(work: () => Promise<T>): Promise<T> {
    const result = this.#tail.then(work)
    this.#tail = result.then(() => undefined, () => undefined)
    return result
  }

  #vKey(key: string): string { return `${this.#valPrefix}${key}` }
  #tKey(key: string): string { return `${this.#tombPrefix}${key}` }

  async #read(key: string): Promise<Uint8Array | null> {
    const tomb = await this.#base.get(this.#tKey(key))
    if (tomb !== null) return null
    const local = await this.#base.get(this.#vKey(key))
    if (local !== null) return local
    return this.#base.get(key)
  }

  async get(key: string): Promise<Uint8Array | null> {
    await this.#tail
    return this.#read(key)
  }

  put(key: string, value: Uint8Array): Promise<void> {
    const bytes = Uint8Array.from(value)
    return this.#exclusive(async () => {
      await this.#base.put(this.#vKey(key), bytes)
      await this.#base.delete?.(this.#tKey(key))
    })
  }

  delete(key: string): Promise<void> {
    return this.#exclusive(async () => {
      await this.#base.put(this.#tKey(key), EMPTY_TOMBSTONE)
      await this.#base.delete?.(this.#vKey(key))
    })
  }

  putMany(entries: readonly BytesStoreEntry[]): Promise<void> {
    const copy = entries.map(({ key, value }) => ({ key, value: Uint8Array.from(value) }))
    return this.#exclusive(async () => {
      if (copy.length === 0) return
      if (this.#base.putMany !== undefined) {
        await this.#base.putMany(copy.map(e => ({ key: this.#vKey(e.key), value: e.value })))
      } else {
        for (const e of copy) await this.#base.put(this.#vKey(e.key), e.value)
      }
      for (const e of copy) await this.#base.delete?.(this.#tKey(e.key))
    })
  }

  conditionalBatch(condition: BytesStoreCondition, mutations: readonly BytesStoreMutation[]): Promise<boolean> {
    if (mutations.length > BYTES_STORE_CONDITIONAL_BATCH_LIMIT) return Promise.reject(new Error('BYTES_STORE_BATCH_LIMIT'))
    const expected = condition.expected === null ? null : Uint8Array.from(condition.expected)
    const changes = mutations.map(({ key, value }) => ({ key, value: value === null ? null : Uint8Array.from(value) }))
    if (new Set(changes.map(item => item.key)).size !== changes.length) return Promise.reject(new Error('BYTES_STORE_DUPLICATE_KEY'))
    return this.#exclusive(async () => {
      const current = await this.#read(condition.key)
      if (expected === null ? current !== null : current === null || !equalBytes(expected, current)) return false
      for (const { key, value } of changes) {
        if (value === null) {
          await this.#base.put(this.#tKey(key), EMPTY_TOMBSTONE)
          await this.#base.delete?.(this.#vKey(key))
        } else {
          await this.#base.put(this.#vKey(key), value)
          await this.#base.delete?.(this.#tKey(key))
        }
      }
      return true
    })
  }

  compareAndSwap(key: string, expected: Uint8Array | null, next: Uint8Array): Promise<boolean> {
    return this.conditionalBatch({ key, expected }, [{ key, value: next }])
  }

  async #listBaseKeys(prefix: string): Promise<readonly string[]> {
    if (this.#base.keys !== undefined) return this.#base.keys(prefix)
    if (this.#base.entries !== undefined) {
      return (await this.#base.entries()).map(entry => entry.key).filter(key => key.startsWith(prefix))
    }
    return []
  }

  /** Logical keys written into this durable overlay (matching `prefix`). */
  async overlayKeys(prefix = ''): Promise<readonly string[]> {
    await this.#tail
    const raw = await this.#listBaseKeys(`${this.#valPrefix}${prefix}`)
    return raw.map(k => k.slice(this.#valPrefix.length)).sort()
  }

  /** Snapshot durable overlay entries (values + tombstones) for explicit promotion. */
  async mutations(): Promise<readonly BytesStoreMutation[]> {
    await this.#tail
    const out: BytesStoreMutation[] = []
    for (const rawKey of await this.#listBaseKeys(this.#valPrefix)) {
      const val = await this.#base.get(rawKey)
      if (val !== null) out.push({ key: rawKey.slice(this.#valPrefix.length), value: Uint8Array.from(val) })
    }
    for (const rawKey of await this.#listBaseKeys(this.#tombPrefix)) {
      out.push({ key: rawKey.slice(this.#tombPrefix.length), value: null })
    }
    return out
  }

  /** Delete every persisted overlay value and tombstone under `prefix`. */
  clear(): Promise<void> {
    return this.#exclusive(async () => {
      const all = await this.#listBaseKeys(this.#prefix)
      for (const rawKey of all) await this.#base.delete?.(rawKey)
    })
  }

  async keys(prefix = ''): Promise<readonly string[]> {
    await this.#tail
    const [baseKeys, localValKeys, localTombKeys] = await Promise.all([
      this.#listBaseKeys(prefix),
      this.#listBaseKeys(`${this.#valPrefix}${prefix}`),
      this.#listBaseKeys(`${this.#tombPrefix}${prefix}`),
    ])
    const keys = new Set<string>()
    for (const k of baseKeys) {
      if (!k.startsWith(this.#prefix)) keys.add(k)
    }
    for (const k of localValKeys) keys.add(k.slice(this.#valPrefix.length))
    for (const k of localTombKeys) keys.delete(k.slice(this.#tombPrefix.length))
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
