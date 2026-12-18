import { equalBytes } from '@chronolog/canonical'
import { readBytesMany, writeBytesMany, deleteBytesMany, BYTES_STORE_CONDITIONAL_BATCH_LIMIT, type BytesStore, type BytesStoreCondition, type BytesStoreEntry, type BytesStoreMutation } from './bytes-store.js'

/** Both overlays serialize mutations and expose the same snapshot operations.
 * Only their representation of local changes and atomic commit differ. */
abstract class OverlayBase {
  #tail: Promise<void> = Promise.resolve()
  protected get settled(): Promise<void> { return this.#tail }
  protected exclusive<T>(work: () => Promise<T>): Promise<T> {
    const result = this.#tail.then(work)
    this.#tail = result.then(() => undefined, () => undefined)
    return result
  }

  abstract getMany(keys: readonly string[]): Promise<readonly (Uint8Array | null)[]>
  abstract keys(prefix?: string): Promise<readonly string[]>
  abstract mutations(prefix?: string): Promise<readonly BytesStoreMutation[]>
  abstract clear(): Promise<void>

  async overlayKeys(prefix = ''): Promise<readonly string[]> {
    return (await this.mutations(prefix)).filter(m => m.value !== null).map(m => m.key)
  }

  async entries(): Promise<readonly BytesStoreEntry[]> {
    const keys = await this.keys()
    const result: BytesStoreEntry[] = []
    for (let i = 0; i < keys.length; i += 64) {
      const batch = keys.slice(i, i + 64)
      const values = await this.getMany(batch)
      batch.forEach((key, j) => {
        const value = values[j]
        if (value != null) result.push({ key, value })
      })
    }
    return result
  }
}

/**
 * A disposable copy-on-write store. Reads fall through; no mutation reaches its parent.
 * It is intended for immutable content candidates, never durable signing or delivery journals.
 */
export class OverlayBytesStore extends OverlayBase implements BytesStore {
  readonly #base: BytesStore
  readonly #changes = new Map<string, Uint8Array | null>()
  constructor(base: BytesStore) { super(); this.#base = base }

  async #read(key: string): Promise<Uint8Array | null> {
    return this.#changes.has(key) ? this.#changes.get(key)?.slice() ?? null : this.#base.get(key)
  }
  async getMany(keys: readonly string[]): Promise<readonly (Uint8Array | null)[]> {
    await this.settled
    const missing: number[] = []
    const values: (Uint8Array | null)[] = keys.map((key, index) => {
      const row = this.#changes.get(key)
      if (row === undefined) missing.push(index)
      return row?.slice() ?? null
    })
    if (missing.length) {
      const inherited = await readBytesMany(this.#base, missing.map(index => keys[index]!))
      missing.forEach((index, i) => { values[index] = inherited[i] ?? null })
    }
    return values
  }
  async get(key: string): Promise<Uint8Array | null> { await this.settled; return this.#read(key) }
  clear(): Promise<void> { return this.exclusive(async () => { this.#changes.clear() }) }
  put(key: string, value: Uint8Array): Promise<void> {
    const bytes = Uint8Array.from(value)
    return this.exclusive(async () => { this.#changes.set(key, bytes) })
  }
  delete(key: string): Promise<void> { return this.exclusive(async () => { this.#changes.set(key, null) }) }
  putMany(entries: readonly BytesStoreEntry[]): Promise<void> {
    const copy = entries.map(({ key, value }) => ({ key, value: Uint8Array.from(value) }))
    return this.exclusive(async () => { for (const entry of copy) this.#changes.set(entry.key, entry.value) })
  }
  conditionalBatch(condition: BytesStoreCondition, mutations: readonly BytesStoreMutation[]): Promise<boolean> {
    if (mutations.length > BYTES_STORE_CONDITIONAL_BATCH_LIMIT) return Promise.reject(new Error('BYTES_STORE_BATCH_LIMIT'))
    const expected = condition.expected === null ? null : Uint8Array.from(condition.expected)
    const changes = mutations.map(({ key, value }) => ({ key, value: value === null ? null : Uint8Array.from(value) }))
    if (new Set(changes.map(item => item.key)).size !== changes.length) return Promise.reject(new Error('BYTES_STORE_DUPLICATE_KEY'))
    return this.exclusive(async () => {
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
  async mutations(prefix = ''): Promise<readonly BytesStoreMutation[]> {
    await this.settled
    return [...this.#changes].filter(([key]) => key.startsWith(prefix)).map(([key, value]) => ({ key, value: value === null ? null : Uint8Array.from(value) }))
  }
  async keys(prefix = ''): Promise<readonly string[]> {
    await this.settled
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
}

const EMPTY_TOMBSTONE = new Uint8Array(0)

/**
 * A durable copy-on-write overlay backed by a reserved key prefix inside `base`.
 * Reads check local overlay mutations first and fall through to `base`; writes and
 * tombstones persist durably under `prefix` without ever touching `base`'s own keys.
 * Calling `clear()` removes all persisted overlay keys under `prefix`.
 */
export class PersistentOverlayBytesStore extends OverlayBase implements BytesStore {
  readonly #base: BytesStore
  readonly #prefix: string
  #oldKeys: Promise<Set<string>> | undefined

  readonly conditionalBatch?: NonNullable<BytesStore['conditionalBatch']>
  readonly compareAndSwap?: NonNullable<BytesStore['compareAndSwap']>

  constructor(base: BytesStore, prefix: string) {
    super()
    if (!prefix || !prefix.endsWith('/')) throw new Error('PERSISTENT_OVERLAY_INVALID_PREFIX')
    this.#base = base
    this.#prefix = prefix
    if (base.conditionalBatch) {
      this.conditionalBatch = this.#conditionalBatch.bind(this)
      this.compareAndSwap = (key, expected, value) => this.#conditionalBatch({ key, expected }, [{ key, value }])
    }
  }

  get prefix(): string { return this.#prefix }

  // One physical record per change, including deletions. An empty record
  // hides the base. The leading byte distinguishes an empty value from deletion.
  #key(key: string): string { return this.#prefix + 'm/' + key }
  #encode(value: Uint8Array | null): Uint8Array {
    if (value === null) return EMPTY_TOMBSTONE
    const bytes = new Uint8Array(value.length + 1)
    bytes[0] = 1
    bytes.set(value, 1)
    return bytes
  }
  #decode(value: Uint8Array): Uint8Array | null {
    if (!value.length) return null
    if (value[0] !== 1) throw new Error('PERSISTENT_OVERLAY_CORRUPT')
    return value.subarray(1)
  }

  // Older saves split the tombstone and value into two records. Never
  // overwrite or discard them on open. New records take precedence.
  async #prior(keys: readonly string[]): Promise<(Uint8Array | null | undefined)[]> {
    if (this.#base.keys) {
      this.#oldKeys ??= Promise.all(['v/', 't/'].map(kind => this.#listBaseKeys(this.#prefix + kind)))
        .then(rows => new Set(rows.flat().map(k => k.slice(this.#prefix.length + 2))))
        .catch(error => { this.#oldKeys = undefined; throw error })
      const old = await this.#oldKeys
      if (!old.size || !keys.some(k => old.has(k))) return keys.map(() => undefined)
    }
    const pairs = await readBytesMany(this.#base, keys.flatMap(k => [this.#prefix + 't/' + k, this.#prefix + 'v/' + k]))
    return keys.map((_, i) => pairs[2 * i] != null ? null : pairs[2 * i + 1] ?? undefined)
  }

  async #readMany(keys: readonly string[], inherit: boolean): Promise<(Uint8Array | null)[]> {
    const local = await readBytesMany(this.#base, keys.map(k => this.#key(k)))
    const missing: number[] = []
    const result: (Uint8Array | null)[] = keys.map((_, i) => {
      const row = local[i]
      if (row != null) return this.#decode(row)
      missing.push(i)
      return null
    })
    if (!missing.length) return result
    const prior = await this.#prior(missing.map(i => keys[i]!))
    const parents: number[] = []
    missing.forEach((i, j) => {
      const value = prior[j]
      if (value !== undefined) result[i] = value
      else if (inherit) parents.push(i)
    })
    if (parents.length) {
      const values = await readBytesMany(this.#base, parents.map(i => keys[i]!))
      parents.forEach((i, j) => { result[i] = values[j] ?? null })
    }
    return result
  }

  async getMany(keys: readonly string[]): Promise<readonly (Uint8Array | null)[]> {
    await this.settled
    return this.#readMany(keys, true)
  }
  async get(key: string): Promise<Uint8Array | null> { return (await this.getMany([key]))[0]! }
  put(key: string, value: Uint8Array): Promise<void> { return this.putMany([{ key, value }]) }
  delete(key: string): Promise<void> {
    return this.exclusive(() => this.#base.put(this.#key(key), EMPTY_TOMBSTONE))
  }
  putMany(entries: readonly BytesStoreEntry[]): Promise<void> {
    const writes = entries.map(({ key, value }) => ({ key: this.#key(key), value: this.#encode(value) }))
    return this.exclusive(() => writeBytesMany(this.#base, writes))
  }

  #conditionalBatch(condition: BytesStoreCondition, mutations: readonly BytesStoreMutation[]): Promise<boolean> {
    if (mutations.length > BYTES_STORE_CONDITIONAL_BATCH_LIMIT) return Promise.reject(new Error('BYTES_STORE_BATCH_LIMIT'))
    const key = condition.key
    const expected = condition.expected === null ? null : Uint8Array.from(condition.expected)
    const changes = mutations.map(m => ({ key: this.#key(m.key), value: this.#encode(m.value) }))
    if (new Set(changes.map(item => item.key)).size !== changes.length) return Promise.reject(new Error('BYTES_STORE_DUPLICATE_KEY'))
    return this.exclusive(async () => {
      if (!this.#base.conditionalBatch) throw new Error('PERSISTENT_OVERLAY_ATOMIC_STORE_REQUIRED')
      const physical = this.#key(key)
      const row = await this.#base.get(physical)
      const prior = row === null ? (await this.#prior([key]))[0] : this.#decode(row)
      const current = prior === undefined ? await this.#base.get(key) : prior
      if (expected === null ? current !== null : current === null || !equalBytes(expected, current)) return false
      return this.#base.conditionalBatch({ key: physical, expected: row }, changes)
    })
  }
  async #listBaseKeys(prefix: string): Promise<readonly string[]> {
    if (this.#base.keys) return this.#base.keys(prefix)
    if (this.#base.entries) return (await this.#base.entries()).map(e => e.key).filter(k => k.startsWith(prefix))
    if (this.#base.iteratePrefix) {
      const keys: string[] = []
      for await (const entry of this.#base.iteratePrefix(prefix)) keys.push(entry.key)
      return keys
    }
    throw new Error('PERSISTENT_OVERLAY_LIST_UNSUPPORTED')
  }

  async mutations(prefix = ''): Promise<readonly BytesStoreMutation[]> {
    return this.exclusive(async () => {
      const raw = await this.#listBaseKeys(this.#prefix)
      const keys = [...new Set(raw.map(k => k.slice(this.#prefix.length))
        .filter(k => /^[mvt]\//u.test(k) && k.slice(2).startsWith(prefix)).map(k => k.slice(2)))].sort()
      const out: BytesStoreMutation[] = []
      for (let i = 0; i < keys.length; i += 64) {
        const batch = keys.slice(i, i + 64)
        const values = await this.#readMany(batch, false)
        batch.forEach((key, j) => out.push({ key, value: values[j]! }))
      }
      return out
    })
  }

  clear(): Promise<void> {
    return this.exclusive(async () => {
      if (!this.#base.delete && !this.#base.deleteMany) throw new Error('PERSISTENT_OVERLAY_DELETE_UNSUPPORTED')
      const keys = await this.#listBaseKeys(this.#prefix)
      this.#oldKeys = undefined
      for (let i = 0; i < keys.length; i += 128) await deleteBytesMany(this.#base, keys.slice(i, i + 128))
    })
  }

  async keys(prefix = ''): Promise<readonly string[]> {
    const changes = await this.mutations(prefix)
    const keys = new Set((await this.#listBaseKeys(prefix)).filter(k => !k.startsWith(this.#prefix)))
    for (const { key, value } of changes) {
      if (value === null) keys.delete(key)
      else keys.add(key)
    }
    return [...keys].sort()
  }
}
