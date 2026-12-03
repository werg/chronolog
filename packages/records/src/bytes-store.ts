/**
 * The single local byte-storage contract for identity, controls, journals and projections.
 * Each put atomically replaces one key and resolves after the requested persistence boundary.
 * Shared stores may have multiple writers; conditional publication requires atomic store capabilities.
 * Reads and writes must not expose mutable internal byte buffers.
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
  /**
   * Trusted maintenance capability: writers from before scoped CAS/retention are
   * excluded from this physical store for this handle's lifetime. This permits
   * automatic migration of authenticated legacy records; it grants no access to
   * arbitrary bytes. Atomic batches or an instance-local queue alone are not a
   * fence against old code. Custom adapters may expose true only while enforcing
   * equivalent ownership across every process/tab sharing their backing store.
   * Opening migrated storage with a pre-migration runtime is unsupported.
   */
  readonly legacyCasUpgradeSafe?: true
  get(key: string): Promise<Uint8Array | null>
  put(key: string, bytes: Uint8Array, options?: BytesStoreWriteOptions): Promise<void>
  /**
   * Atomically replace one key only if its current bytes exactly equal `expected` (null means
   * absent, not an empty value). Capture both buffers at invocation. True resolves after the
   * requested persistence boundary; false changes neither data nor the delta changelog.
   * This comparison must cover every writer sharing the store, not just one object or tab.
   */
  compareAndSwap?(key: string, expected: Uint8Array | null, next: Uint8Array, options?: BytesStoreWriteOptions): Promise<boolean>
  /**
   * Atomically check one exact value and apply at most BYTES_STORE_CONDITIONAL_BATCH_LIMIT
   * unique mutations. Capture every input before enqueueing. False changes no data, usage or
   * changelog. The check and all writes/deletes share one transaction across every writer.
   */
  conditionalBatch?(condition: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean>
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
  /** Optional prefix-scoped scan (uses IDBKeyRange in IndexedDB). */
  iteratePrefix?(prefix: string): AsyncIterable<BytesStoreEntry>
  /**
   * Optional keys-only listing, sorted, of every key starting with `prefix` (all keys when omitted),
   * without reading values: what a warm open scans before reading only the values it needs.
   */
  keys?(prefix?: string): Promise<readonly string[]>
  /** Optional multi-tab delta changelog cursor. */
  latestChangeSeq?(): Promise<number>
  /** `reset: true`: the changelog was pruned below `afterSeq`; rescan the whole store, then resume at `latestSeq`. */
  readChangesSince?(afterSeq: number): Promise<{ readonly latestSeq: number; readonly changes: readonly BytesStoreChange[]; readonly reset?: boolean }>
  /** Stage a stream and atomically publish only after it completes; false leaves an existing store untouched. */
  putStreamIfEmpty?(entries: AsyncIterable<BytesStoreEntry>): Promise<boolean>
  /** Atomically initialize an empty store; false leaves an existing store untouched. */
  putAllIfEmpty?(entries: readonly BytesStoreEntry[]): Promise<boolean>
}

/** Independent ephemeral storage for disposable peers and tests; not a durability claim. */
export class MemoryBytesStore implements BytesStore {
  readonly legacyCasUpgradeSafe = true as const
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
  #recordChange(key: string, deleted: boolean): void {
    this.#changelog.push({ seq: ++this.#seq, key, deleted })
    if (this.#changelog.length > 16_384) {
      const removed = this.#changelog.splice(0, this.#changelog.length - 8_192)
      if (removed.length > 0) this.#changelogFloor = removed[removed.length - 1]!.seq
    }
  }
  async get(key: string): Promise<Uint8Array | null> { return this.#values.get(key)?.slice() ?? null }
  async put(key: string, bytes: Uint8Array): Promise<void> {
    if (!(bytes instanceof Uint8Array) || bytes.byteLength > this.#maxValueBytes) throw new Error('BYTES_STORE_VALUE_TOO_LARGE')
    const used = this.#usedBytes - (this.#values.get(key)?.byteLength ?? 0) + bytes.byteLength
    if (used > this.#quotaBytes) throw new Error('BYTES_STORE_QUOTA_EXCEEDED')
    this.#values.set(key, Uint8Array.from(bytes)); this.#usedBytes = used
    this.#recordChange(key, false)
  }
  compareAndSwap(key: string, expected: Uint8Array | null, next: Uint8Array, options?: BytesStoreWriteOptions): Promise<boolean> {
    if (!(next instanceof Uint8Array)) return Promise.reject(new Error('BYTES_STORE_VALUE_TOO_LARGE'))
    return this.conditionalBatch({ key, expected }, [{ key, value: next }], options)
  }
  async conditionalBatch(condition: BytesStoreCondition, changes: readonly BytesStoreMutation[], _options?: BytesStoreWriteOptions): Promise<boolean> {
    if (condition.expected !== null && !(condition.expected instanceof Uint8Array)) throw new Error('BYTES_STORE_COMPARE_INVALID')
    if (changes.length > BYTES_STORE_CONDITIONAL_BATCH_LIMIT) throw new Error('BYTES_STORE_BATCH_LIMIT')
    const before = condition.expected === null ? null : Uint8Array.from(condition.expected)
    const staged = new Map<string, Uint8Array | null>()
    for (const { key, value } of changes) {
      if (staged.has(key)) throw new Error('BYTES_STORE_DUPLICATE_KEY')
      if (value !== null && (!(value instanceof Uint8Array) || value.length > this.#maxValueBytes)) throw new Error('BYTES_STORE_VALUE_TOO_LARGE')
      staged.set(key, value === null ? null : Uint8Array.from(value))
    }
    // No asynchronous boundary separates the comparison from publication.
    const current = this.#values.get(condition.key)
    if (before === null ? current !== undefined : current === undefined ||
      before.length !== current.length || !before.every((byte, index) => byte === current[index])) return false
    let used = this.#usedBytes
    for (const [key, value] of staged) used = used - (this.#values.get(key)?.length ?? 0) + (value?.length ?? 0)
    if (used > this.#quotaBytes) throw new Error('BYTES_STORE_QUOTA_EXCEEDED')
    for (const [key, value] of staged) {
      if (value !== null) { this.#values.set(key, value); this.#recordChange(key, false) }
      else if (this.#values.delete(key)) this.#recordChange(key, true)
    }
    this.#usedBytes = used
    return true
  }
  async putMany(entries: readonly BytesStoreEntry[]): Promise<void> {
    if (entries.length === 0) return
    const staged = new Map<string, Uint8Array>()
    for (const entry of entries) {
      if (!(entry.value instanceof Uint8Array) || entry.value.byteLength > this.#maxValueBytes) throw new Error('BYTES_STORE_VALUE_TOO_LARGE')
      staged.set(entry.key, Uint8Array.from(entry.value))
    }
    let used = this.#usedBytes
    for (const [key, value] of staged) used = used - (this.#values.get(key)?.byteLength ?? 0) + value.byteLength
    if (used > this.#quotaBytes) throw new Error('BYTES_STORE_QUOTA_EXCEEDED')
    for (const [key, value] of staged) {
      this.#values.set(key, value)
      this.#recordChange(key, false)
    }
    this.#usedBytes = used
  }
  async delete(key: string): Promise<void> {
    if (this.#values.has(key)) {
      this.#usedBytes -= this.#values.get(key)?.byteLength ?? 0
      this.#values.delete(key)
      this.#recordChange(key, true)
    }
  }
  async deleteMany(keys: readonly string[]): Promise<void> {
    for (const key of keys) {
      if (this.#values.has(key)) {
        this.#usedBytes -= this.#values.get(key)?.byteLength ?? 0
        this.#values.delete(key)
        this.#recordChange(key, true)
      }
    }
  }
  async putAllIfEmpty(entries: readonly BytesStoreEntry[]): Promise<boolean> {
    const captured = entries.map(entry => ({ key: entry.key, value: Uint8Array.from(entry.value) }))
    if (new Set(captured.map(entry => entry.key)).size !== captured.length) throw new Error('BYTES_STORE_DUPLICATE_KEY')
    if (captured.some(entry => entry.value.byteLength > this.#maxValueBytes)) throw new Error('BYTES_STORE_VALUE_TOO_LARGE')
    const bytes = captured.reduce((sum, entry) => sum + entry.value.byteLength, 0)
    if (bytes > this.#quotaBytes) throw new Error('BYTES_STORE_QUOTA_EXCEEDED')
    if (this.#values.size !== 0) return false
    for (const entry of captured) {
      this.#values.set(entry.key, entry.value)
      this.#recordChange(entry.key, false)
    }
    this.#usedBytes = bytes
    return true
  }
  async *iterateEntries(): AsyncIterable<BytesStoreEntry> {
    const snapshot = [...this.#values].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
    for (const [key, value] of snapshot) yield { key, value: value.slice() }
  }
  async keys(prefix = ''): Promise<readonly string[]> {
    return [...this.#values.keys()].filter(k => k.startsWith(prefix)).sort((a, b) => a < b ? -1 : a > b ? 1 : 0)
  }
  async *iteratePrefix(prefix: string): AsyncIterable<BytesStoreEntry> {
    const snapshot = [...this.#values]
      .filter(([k]) => k.startsWith(prefix))
      .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
    for (const [key, value] of snapshot) yield { key, value: value.slice() }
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
      staged.set(entry.key, Uint8Array.from(entry.value))
    }
    if (this.#values.size !== 0) return false
    for (const [key, value] of staged) {
      this.#values.set(key, value)
      this.#recordChange(key, false)
    }
    this.#usedBytes = bytes
    return true
  }
  async entries(): Promise<readonly BytesStoreEntry[]> {
    return [...this.#values.entries()]
      .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
      .map(([key, value]) => ({ key, value: value.slice() }))
  }
}

/** Bounded prefetch for owners reopening an authenticated journal. */
export async function readBytesMany(store: BytesStore, keys: readonly string[]): Promise<readonly (Uint8Array | null)[]> {
  return store.getMany === undefined ? Promise.all(keys.map(key => store.get(key))) : store.getMany(keys)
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
