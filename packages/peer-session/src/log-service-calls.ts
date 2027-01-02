import type { ServiceStore } from './log-service-options.js'
import { decodeRecord, encodeRecord, LogStoreKeys } from './log-session-storage.js'
import { preloadRights } from '@chronolog/authority/rights'
import { compareBytes, perfCount, perfMax } from '@chronolog/canonical'
import { type BytesStore, type BytesStoreEntry, ContentAddressedStore, readBytesMany } from '@chronolog/records'

/** What the other parts of the service do as a call ends. */
export interface CallEnds {
  /** What it wrote is stored. Nothing that listens undoes that. */
  stored(): void
  /** Nothing of it is stored: what it changed in memory goes. */
  failed(): void
  /** After either. */
  over(): void
}

/** The calls of a service, one after the other, and its store as a call sees it: what one writes is stored together when it returns, or not at all. */
export class ServiceCallQueue {
  readonly #store: ServiceStore
  /** The store's content, for the host to read. The service itself reads and writes it within a call (`callCas_`). */
  cas: ContentAddressedStore
  callCas_: ContentAddressedStore
  /** The store as a call sees it: what it writes is committed with everything else it does. */
  readonly #callStore: BytesStore = {
    get: async key => this.#tx?.get(key) ?? this.#store.get(key),
    getMany: async keys => {
      const own = keys.map(key => this.#tx?.get(key) ?? null)
      const read = keys.filter((_, i) => own[i] === null)
      const stored = read.length === 0 ? [] : await readBytesMany(this.#store, read)
      let at = 0
      return own.map(value => value ?? stored[at++] ?? null)
    },
    put: async (key, value) => { this.#writes().set(key, Uint8Array.from(value)) },
    putMany: async entries => { for (const { key, value } of entries) this.#writes().set(key, Uint8Array.from(value)) },
  }
  /** This call deleted content or failed: `callCas_` starts anew, or it would take a node sent again as stored. */
  #contentChanged = false
  /** The writes of the call in progress, committed together when it returns. */
  #tx: Map<string, Uint8Array | null> | null = null
  #queue: Promise<unknown> = Promise.resolve()
  #seq: number | null = null
  #rightsReady = false
  /** Set once the other parts are there. */
  ends_: CallEnds | null = null

  constructor(store: ServiceStore) {
    this.#store = store
    this.cas = new ContentAddressedStore({ store })
    this.callCas_ = new ContentAddressedStore({ store: this.#callStore })
  }

  /**
   * Run one call alone and commit its writes together. A call that throws writes nothing, and the
   * logs it touched are loaded again from the store.
   */
  run_<T>(fn: () => Promise<T> | T): Promise<T> {
    const queued = performance.now()
    const next = this.#queue.then(async () => {
      if (!this.#rightsReady) { await preloadRights(); this.#rightsReady = true }
      const started = performance.now()
      perfMax('service.queue.wait.maxMs', started - queued)
      this.#tx = new Map()
      try {
        const out = await fn()
        const tx = this.#tx
        this.#tx = null
        // One step, whatever the size: the store has all of the call or nothing
        if (tx.size > 0) await this.#store.conditionalBatch(null, [...tx].map(([key, value]) => ({ key, value })))
        this.ends_?.stored()
        return out
      } catch (err) {
        this.#tx = null
        this.#contentChanged = true
        this.#seq = null
        this.ends_?.failed()
        throw err
      } finally {
        this.ends_?.over()
        if (this.#contentChanged) {
          this.cas = new ContentAddressedStore({ store: this.#store })
          this.callCas_ = new ContentAddressedStore({ store: this.#callStore })
        }
        this.#contentChanged = false
        // How long this run held the queue every other request waits behind (docs/PERFORMANCE.md)
        const held = performance.now() - started
        perfCount('service.queue.runs')
        perfCount('service.queue.hold.ms', held)
        perfMax('service.queue.hold.maxMs', held)
      }
    })
    this.#queue = next.catch(() => undefined)
    return next
  }

  /** Content was deleted: after this call `callCas_` starts anew. */
  startContentAnew_(): void { this.#contentChanged = true }

  /** Whether the call in progress wrote this. */
  wrote_(key: string): boolean { return this.#tx?.has(key) === true }

  /** The last storage position given out. */
  async lastSeq_(): Promise<number> {
    return this.#seq ?? (await this.get_<number>(LogStoreKeys.seq)) ?? 0
  }

  /** The same for what reads beside the calls (`awaitCommitted_`). */
  async committedSeq_(): Promise<number> {
    return this.#seq ?? (await this.getCommitted_<number>(LogStoreKeys.seq)) ?? 0
  }

  /** The store as a call sees it, also for what writes under a condition: all in the call's own step. */
  conditionalStore_(): BytesStore {
    return {
      ...this.#callStore,
      keys: prefix => this.keysUnder_(prefix ?? ''),
      conditionalBatch: async (condition, changes) => {
        const held = condition === null ? null : await this.getBytes_(condition.key), expected = condition?.expected ?? null
        if (held === null ? expected !== null : expected === null || compareBytes(held, expected) !== 0) return false
        for (const { key, value } of changes) this.#writes().set(key, value)
        return true
      },
    }
  }

  #writes(): Map<string, Uint8Array | null> {
    if (this.#tx === null) throw new Error('LOG_SERVICE_NO_CALL: a write outside a service call')
    return this.#tx
  }

  put_(key: string, value: unknown): void {
    this.#writes().set(key, encodeRecord(value))
  }

  del_(key: string): void {
    this.#writes().set(key, null)
  }

  async getBytes_(key: string): Promise<Uint8Array | null> {
    const pending = this.#tx?.get(key)
    if (pending !== undefined) return pending
    return this.#store.get(key)
  }

  async get_<T>(key: string): Promise<T | null> {
    const bytes = await this.getBytes_(key)
    return bytes === null ? null : decodeRecord<T>(bytes)
  }

  async getMany_<T>(keys: readonly string[]): Promise<(T | null)[]> {
    const tx = this.#tx
    const fromStore = keys.filter(k => !tx?.has(k))
    const stored = fromStore.length === 0 ? [] : await readBytesMany(this.#store, fromStore)
    const byKey = new Map(fromStore.map((k, i) => [k, stored[i] ?? null]))
    return keys.map(k => {
      const bytes = tx?.has(k) ? tx.get(k)! : byKey.get(k)!
      return bytes === null ? null : decodeRecord<T>(bytes)
    })
  }

  /** The records under `prefix`, in key order, with the call's own writes applied. */
  async scan_(prefix: string): Promise<BytesStoreEntry[]> {
    const out = new Map<string, Uint8Array>()
    for await (const e of this.#store.iteratePrefix(prefix)) out.set(e.key, e.value)
    for (const [key, value] of this.#tx ?? []) {
      if (!key.startsWith(prefix)) continue
      if (value === null) out.delete(key)
      else out.set(key, value)
    }
    return [...out.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([key, value]) => ({ key, value }))
  }

  /** The next storage position. */
  async nextSeq_(): Promise<number> {
    if (this.#seq === null) this.#seq = (await this.get_<number>(LogStoreKeys.seq)) ?? 0
    this.#seq += 1
    this.put_(LogStoreKeys.seq, this.#seq)
    return this.#seq
  }

  /** The keys under `prefix`, in order, with the call's own writes applied: no values are read where the store can list keys. */
  async keysUnder_(prefix: string): Promise<string[]> {
    if (!this.#store.keys) return (await this.scan_(prefix)).map(e => e.key)
    const out = new Set(await this.#store.keys(prefix))
    for (const [key, value] of this.#tx ?? []) {
      if (!key.startsWith(prefix)) continue
      if (value === null) out.delete(key)
      else out.add(key)
    }
    return [...out].sort()
  }

  /** Wait for any in-flight write to commit so read-only calls stay linearizable without serializing against each other. */
  async awaitCommitted_(): Promise<void> {
    await this.#queue
  }

  async getCommitted_<T>(key: string, store = this.#store): Promise<T | null> {
    const bytes = await store.get(key)
    return bytes === null ? null : decodeRecord<T>(bytes)
  }
}

/** What of it is called on a `LogService`. */
export type ServiceCallQueueCalls = Pick<ServiceCallQueue, 'cas'>
