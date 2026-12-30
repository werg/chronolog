import { equalBytes } from '@chronolog/canonical'

/**
 * The single local byte-storage contract for identity, controls, journals and projections.
 * Each put atomically replaces one key and resolves after the requested persistence boundary.
 * Shared stores may have multiple writers; conditional publication requires atomic store capabilities.
 * Ownership: what a read returns nobody else holds, and what is handed to a write is not changed
 * afterwards (neither by the caller nor by the store).
 */
export interface BytesStoreEntry {
  readonly key: string
  readonly value: Uint8Array
}

/** A null value deletes the key. Conditional batches reject duplicate mutation keys. */
export interface BytesStoreMutation {
  readonly key: string
  readonly value: Uint8Array | null
}

export interface BytesStoreCondition {
  readonly key: string
  readonly expected: Uint8Array | null
}

/** The most keys one `getMany`, or entries one `putMany`, takes in the stores that bound them. */
export const BYTES_STORE_BATCH_LIMIT = 128

/** Includes application data and every bookkeeping mutation in one transaction. */
export const BYTES_STORE_CONDITIONAL_BATCH_LIMIT = 128

export interface BytesStoreWriteOptions {
  readonly durability?: 'strict' | 'relaxed'
}

export interface BytesStoreChange {
  readonly seq: number
  readonly key: string
  readonly deleted: boolean
}

export interface BytesStore {
  /** The most mutations a `conditionalBatch` under a condition takes, where that is more than BYTES_STORE_CONDITIONAL_BATCH_LIMIT: each transaction is a wait of its own. */
  readonly conditionalBatchLimit?: number
  /** The engine below compresses what it writes, and deflating a small value first costs more than it saves there. */
  readonly packsValues?: boolean
  get(key: string): Promise<Uint8Array | null>
  put(key: string, bytes: Uint8Array, options?: BytesStoreWriteOptions): Promise<void>
  /**
   * Atomically replace one key only if its current bytes exactly equal `expected` (null means
   * absent, not an empty value). Neither buffer may be modified afterwards. True resolves after the
   * requested persistence boundary; false changes neither data nor the delta changelog.
   * This comparison must cover every writer sharing the store, not just one object or tab.
   */
  compareAndSwap?(key: string, expected: Uint8Array | null, next: Uint8Array, options?: BytesStoreWriteOptions): Promise<boolean>
  /**
   * Atomically check one exact value and apply at most BYTES_STORE_CONDITIONAL_BATCH_LIMIT
   * (`conditionalBatchLimit`) unique mutations. Callers must not mutate handed-in buffers afterwards.
   * False changes no data, usage or changelog. The check and all writes/deletes share one transaction
   * across every writer. Without a condition (null) it applies the mutations, however many.
   */
  conditionalBatch?(condition: BytesStoreCondition | null, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean>
  /** Optional durable, idempotent local eviction. */
  delete?(key: string, options?: BytesStoreWriteOptions): Promise<void>
  /** Optional batched eviction. */
  deleteMany?(keys: readonly string[], options?: BytesStoreWriteOptions): Promise<void>
  /** Optional bounded atomic multi-key write, committing all entries together. */
  putMany?(entries: readonly BytesStoreEntry[], options?: BytesStoreWriteOptions): Promise<void>
  /** Optional bounded-key batch, preserving input order. */
  getMany?(keys: readonly string[]): Promise<readonly (Uint8Array | null)[]>
  /** Optional deterministic snapshot enumeration for atomic encrypted device checkpoints. */
  entries?(): Promise<readonly BytesStoreEntry[]>
  /** Bounded-memory, deterministic snapshot. Release the iterator when abandoning a read. */
  iterateEntries?(): AsyncIterable<BytesStoreEntry>
  /**
   * Optional prefix-scoped scan in key order (uses IDBKeyRange in IndexedDB). With `after`, it
   * starts past that key. `before` is exclusive; `limit` bounds the row count. Stores may
   * ignore these hints, so consumers must also enforce any bounds they depend on.
   */
  iteratePrefix?(prefix: string, options?: { readonly after?: string; readonly before?: string; readonly limit?: number }): AsyncIterable<BytesStoreEntry>
  /**
   * Optional keys-only listing, sorted, of every key starting with `prefix` (all keys when omitted),
   * without reading values: what a warm open scans before reading only the values it needs.
   */
  keys?(prefix?: string): Promise<readonly string[]>
  /** Stage a stream and atomically publish only after it completes; false leaves an existing store untouched. */
  putStreamIfEmpty?(entries: AsyncIterable<BytesStoreEntry>): Promise<boolean>
  /** Atomically initialize an empty store; false leaves an existing store untouched. */
  putAllIfEmpty?(entries: readonly BytesStoreEntry[]): Promise<boolean>
}

// Keep the ordered keys in small sorted blocks. Seeking a tail never enumerates
// the whole store, and inserting a late key only shifts one block of strings.
class OrderedKeys {
  readonly #blocks: string[][] = []
  #position(key: string): [number, number] {
    let lo = 0, hi = this.#blocks.length
    while (lo < hi) {
      const mid = (lo + hi) >>> 1
      if (this.#blocks[mid]![0]! <= key) lo = mid + 1
      else hi = mid
    }
    const index = Math.max(0, lo - 1), block = this.#blocks[index]
    lo = 0
    hi = block?.length ?? 0
    while (lo < hi) {
      const mid = (lo + hi) >>> 1
      if (block![mid]! < key) lo = mid + 1
      else hi = mid
    }
    return [index, lo]
  }

  update(key: string, deleted: boolean): void {
    const [i, at] = this.#position(key), block = this.#blocks[i]
    if (!block) {
      if (!deleted) this.#blocks.push([key])
    } else if (deleted) {
      block.splice(at, 1)
      if (block.length === 0) this.#blocks.splice(i, 1)
    } else if (block[at] !== key) {
      block.splice(at, 0, key)
      if (block.length > 256) this.#blocks.splice(i + 1, 0, block.splice(128))
    }
  }

  *range(prefix: string, { after, before, limit = Infinity }: { after?: string; before?: string; limit?: number } = {}): Iterable<string> {
    let [i, at] = this.#position(after !== undefined && after > prefix ? after : prefix)
    for (; i < this.#blocks.length; i++, at = 0) {
      const block = this.#blocks[i]!
      for (; at < block.length; at++) {
        const key = block[at]!
        if (key === after) continue
        if (!key.startsWith(prefix) || (before !== undefined && key >= before) || limit-- <= 0) return
        yield key
      }
    }
  }
}

/** Independent ephemeral storage for disposable peers and tests; not a durability claim. */
export class MemoryBytesStore implements BytesStore {
  readonly conditionalBatchLimit: number = 2048
  readonly #ordered = new OrderedKeys()
  readonly #values = new Map<string, Uint8Array>()
  readonly #changelog: BytesStoreChange[] = []
  #seq = 0
  #changelogFloor = 0
  readonly #quotaBytes: number
  readonly #maxValueBytes: number
  #usedBytes = 0
  constructor(options: { readonly quotaBytes?: number; readonly maxValueBytes?: number } = {}) {
    for (const limit of [options.quotaBytes, options.maxValueBytes]) {
      if (limit !== undefined && (!Number.isSafeInteger(limit) || limit < 1)) throw new Error('BYTES_STORE_QUOTA_INVALID')
    }
    this.#quotaBytes = options.quotaBytes ?? Infinity
    this.#maxValueBytes = options.maxValueBytes ?? Infinity
  }
  #recordChange(key: string, deleted: boolean, existed: boolean): void {
    if (deleted || !existed) this.#ordered.update(key, deleted)
    this.#changelog.push({ seq: ++this.#seq, key, deleted })
    if (this.#changelog.length > 16_384) {
      const removed = this.#changelog.splice(0, this.#changelog.length - 8_192)
      if (removed.length > 0) this.#changelogFloor = removed[removed.length - 1]!.seq
    }
  }
  async get(key: string): Promise<Uint8Array | null> {
    const value = this.#values.get(key)
    return value === undefined ? null : new Uint8Array(value)
  }
  async put(key: string, bytes: Uint8Array): Promise<void> {
    if (!(bytes instanceof Uint8Array) || bytes.byteLength > this.#maxValueBytes) throw new Error('BYTES_STORE_VALUE_TOO_LARGE')
    const prior = this.#values.get(key)
    const used = this.#usedBytes - (prior?.byteLength ?? 0) + bytes.byteLength
    if (used > this.#quotaBytes) throw new Error('BYTES_STORE_QUOTA_EXCEEDED')
    this.#values.set(key, bytes); this.#usedBytes = used
    this.#recordChange(key, false, prior !== undefined)
  }
  compareAndSwap(key: string, expected: Uint8Array | null, next: Uint8Array, options?: BytesStoreWriteOptions): Promise<boolean> {
    if (!(next instanceof Uint8Array)) return Promise.reject(new Error('BYTES_STORE_VALUE_TOO_LARGE'))
    return this.conditionalBatch({ key, expected }, [{ key, value: next }], options)
  }
  async conditionalBatch(condition: BytesStoreCondition | null, changes: readonly BytesStoreMutation[], _options?: BytesStoreWriteOptions): Promise<boolean> {
    const expected = condition?.expected ?? null
    if (expected !== null && !(expected instanceof Uint8Array)) throw new Error('BYTES_STORE_COMPARE_INVALID')
    if (condition !== null && changes.length > this.conditionalBatchLimit) throw new Error('BYTES_STORE_BATCH_LIMIT')
    const staged = new Map<string, Uint8Array | null>()
    for (const { key, value } of changes) {
      if (staged.has(key)) throw new Error('BYTES_STORE_DUPLICATE_KEY')
      if (value !== null && (!(value instanceof Uint8Array) || value.length > this.#maxValueBytes)) throw new Error('BYTES_STORE_VALUE_TOO_LARGE')
      staged.set(key, value)
    }
    // No asynchronous boundary separates the comparison from publication.
    if (condition !== null) {
      const current = this.#values.get(condition.key)
      if (expected === null ? current !== undefined : current === undefined || !equalBytes(expected, current)) return false
    }
    let used = this.#usedBytes
    for (const [key, value] of staged) used = used - (this.#values.get(key)?.length ?? 0) + (value?.length ?? 0)
    if (used > this.#quotaBytes) throw new Error('BYTES_STORE_QUOTA_EXCEEDED')
    for (const [key, value] of staged) {
      if (value !== null) {
        const existed = this.#values.has(key)
        this.#values.set(key, value)
        this.#recordChange(key, false, existed)
      } else if (this.#values.delete(key)) this.#recordChange(key, true, true)
    }
    this.#usedBytes = used
    return true
  }
  async putMany(entries: readonly BytesStoreEntry[]): Promise<void> {
    if (entries.length === 0) return
    const staged = new Map<string, Uint8Array>()
    for (const entry of entries) {
      if (!(entry.value instanceof Uint8Array) || entry.value.byteLength > this.#maxValueBytes) throw new Error('BYTES_STORE_VALUE_TOO_LARGE')
      staged.set(entry.key, entry.value)
    }
    let used = this.#usedBytes
    for (const [key, value] of staged) used = used - (this.#values.get(key)?.byteLength ?? 0) + value.byteLength
    if (used > this.#quotaBytes) throw new Error('BYTES_STORE_QUOTA_EXCEEDED')
    for (const [key, value] of staged) {
      const existed = this.#values.has(key)
      this.#values.set(key, value)
      this.#recordChange(key, false, existed)
    }
    this.#usedBytes = used
  }
  async delete(key: string): Promise<void> {
    if (this.#values.has(key)) {
      this.#usedBytes -= this.#values.get(key)?.byteLength ?? 0
      this.#values.delete(key)
      this.#recordChange(key, true, true)
    }
  }
  async deleteMany(keys: readonly string[]): Promise<void> {
    for (const key of keys) {
      if (this.#values.has(key)) {
        this.#usedBytes -= this.#values.get(key)?.byteLength ?? 0
        this.#values.delete(key)
        this.#recordChange(key, true, true)
      }
    }
  }
  async putAllIfEmpty(entries: readonly BytesStoreEntry[]): Promise<boolean> {
    const captured = entries.map(entry => ({ key: entry.key, value: entry.value }))
    if (new Set(captured.map(entry => entry.key)).size !== captured.length) throw new Error('BYTES_STORE_DUPLICATE_KEY')
    if (captured.some(entry => entry.value.byteLength > this.#maxValueBytes)) throw new Error('BYTES_STORE_VALUE_TOO_LARGE')
    const bytes = captured.reduce((sum, entry) => sum + entry.value.byteLength, 0)
    if (bytes > this.#quotaBytes) throw new Error('BYTES_STORE_QUOTA_EXCEEDED')
    if (this.#values.size !== 0) return false
    for (const entry of captured) {
      this.#values.set(entry.key, entry.value)
      this.#recordChange(entry.key, false, false)
    }
    this.#usedBytes = bytes
    return true
  }
  iterateEntries(): AsyncIterable<BytesStoreEntry> { return this.iteratePrefix('') }
  async keys(prefix = ''): Promise<readonly string[]> { return [...this.#ordered.range(prefix)] }
  async *iteratePrefix(prefix: string, options?: { readonly after?: string; readonly before?: string; readonly limit?: number }): AsyncIterable<BytesStoreEntry> {
    // Capture references synchronously. Stored values are replaced, never mutated.
    const snapshot = Array.from(this.#ordered.range(prefix, options), key => ({ key, value: this.#values.get(key)! }))
    for (const { key, value } of snapshot) yield { key, value: new Uint8Array(value) }
  }
  async latestChangeSeq(): Promise<number> { return this.#seq }
  async readChangesSince(afterSeq: number): Promise<{ readonly latestSeq: number; readonly changes: readonly BytesStoreChange[]; readonly reset?: boolean }> {
    if (afterSeq < this.#changelogFloor) {
      return { latestSeq: this.#seq, changes: [], reset: true }
    }
    return {
      latestSeq: this.#seq,
      changes: this.#changelog.filter(c => c.seq > afterSeq),
    }
  }
  async putStreamIfEmpty(entries: AsyncIterable<BytesStoreEntry>): Promise<boolean> {
    if (this.#values.size !== 0) return false
    const staged = new Map<string, Uint8Array>()
    let bytes = 0
    for await (const entry of entries) {
      if (staged.has(entry.key)) throw new Error('BYTES_STORE_DUPLICATE_KEY')
      if (!(entry.value instanceof Uint8Array) || entry.value.byteLength > this.#maxValueBytes) throw new Error('BYTES_STORE_VALUE_TOO_LARGE')
      bytes += entry.value.length
      if (bytes > this.#quotaBytes) throw new Error('BYTES_STORE_QUOTA_EXCEEDED')
      staged.set(entry.key, entry.value)
    }
    if (this.#values.size !== 0) return false
    for (const [key, value] of staged) {
      this.#values.set(key, value)
      this.#recordChange(key, false, false)
    }
    this.#usedBytes = bytes
    return true
  }
  async entries(): Promise<readonly BytesStoreEntry[]> {
    return Array.from(this.#ordered.range(''), key => ({ key, value: new Uint8Array(this.#values.get(key)!) }))
  }
}

/** The values of `keys`, in their order: any number of them, read in as many batches as the store takes. Past one batch they are not one snapshot. */
export async function readBytesMany(store: BytesStore, keys: readonly string[]): Promise<readonly (Uint8Array | null)[]> {
  if (store.getMany === undefined) return Promise.all(keys.map(key => store.get(key)))
  if (keys.length <= BYTES_STORE_BATCH_LIMIT) return store.getMany(keys)
  const values: (Uint8Array | null)[] = []
  for (let at = 0; at < keys.length; at += BYTES_STORE_BATCH_LIMIT) values.push(...await store.getMany(keys.slice(at, at + BYTES_STORE_BATCH_LIMIT)))
  return values
}

/** Coalesced atomic write when supported by the store, otherwise sequential durable puts in order. */
export async function writeBytesMany(
  store: BytesStore,
  entries: readonly BytesStoreEntry[],
  options?: BytesStoreWriteOptions,
): Promise<void> {
  if (entries.length === 0) return
  if (entries.length === 1) { await store.put(entries[0]!.key, entries[0]!.value, options); return }
  if (store.putMany !== undefined) { await store.putMany(entries, options); return }
  for (const entry of entries) await store.put(entry.key, entry.value, options)
}

/** Coalesced batched eviction when supported by the store, otherwise sequential deletes. */
export async function deleteBytesMany(
  store: BytesStore,
  keys: readonly string[],
  options?: BytesStoreWriteOptions,
): Promise<void> {
  if (keys.length === 0) return
  if (store.deleteMany !== undefined) { await store.deleteMany(keys, options); return }
  if (store.delete === undefined) return
  for (const key of keys) await store.delete(key, options)
}
