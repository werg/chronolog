import { bytesToHex, equalBytes, hashDomainSync, utf8 } from '@chronolog/canonical'
import { BYTES_STORE_CONDITIONAL_BATCH_LIMIT, type BytesStore, type BytesStoreEntry, type BytesStoreMutation } from './bytes-store.js'
import { OverlayBytesStore } from './overlay-store.js'

export interface AtomicDomainRevision {
  readonly domain: string
  readonly sequence: string
}
export type AtomicDomainCommit<T> =
  | { readonly kind: 'committed'; readonly revision: AtomicDomainRevision; readonly value: T }
  | { readonly kind: 'stale'; readonly revision: AtomicDomainRevision }

/**
 * An explicitly selected, shared local decision domain. Every mutable key is owned by this
 * namespace by default; explicit shared keyspace publishes existing owner namespaces under one fence. Ordinary stores never pay this cost.
 * The backing store must provide its documented cross-writer conditionalBatch guarantee.
 */
export class AtomicStoreDomain {
  readonly id: string
  readonly #store: BytesStore
  readonly #prefix: string
  readonly #head: string
  readonly #dataPrefix: string
  constructor(store: BytesStore, name: string, options: { readonly keyspace?: 'isolated' | 'shared' } = {}) {
    if (store.conditionalBatch === undefined) throw new Error('ATOMIC_DOMAIN_STORE_REQUIRED')
    if (name.length === 0 || name.length > 256) throw new Error('ATOMIC_DOMAIN_NAME_INVALID')
    this.id = bytesToHex(hashDomainSync('interpretation', utf8('chronolog/atomic-store-domain/v1:' + name)))
    this.#store = store
    this.#prefix = `chronolog-domain:${this.id}:`
    this.#head = `${this.#prefix}revision`
    this.#dataPrefix = options.keyspace === 'shared' ? '' : `${this.#prefix}data:`
  }
  #revision(bytes: Uint8Array | null): AtomicDomainRevision {
    const sequence = bytes === null ? '0' : new TextDecoder('utf-8', { fatal: true }).decode(bytes)
    if (!/^(0|[1-9][0-9]{0,255})$/u.test(sequence)) throw new Error('ATOMIC_DOMAIN_REVISION_CORRUPT')
    return Object.freeze({ domain: this.id, sequence })
  }
  #base(): BytesStore {
    const prefix = this.#dataPrefix
    const store = this.#store
    const keys = async (starts = '') => {
      if (store.keys !== undefined) return (await store.keys(prefix + starts)).map(key => key.slice(prefix.length))
      if (store.iteratePrefix !== undefined) {
        const result: string[] = []
        for await (const entry of store.iteratePrefix(prefix + starts)) result.push(entry.key.slice(prefix.length))
        return result.sort()
      }
      throw new Error('ATOMIC_DOMAIN_ENUMERATION_REQUIRED')
    }
    const readonly = async (): Promise<never> => { throw new Error('ATOMIC_DOMAIN_READ_ONLY') }
    return { get: key => store.get(prefix + key), keys, put: readonly, conditionalBatch: readonly,
      entries: async () => {
        const result: BytesStoreEntry[] = []
        for (const key of await keys()) {
          const value = await store.get(prefix + key)
          if (value !== null) result.push({ key, value })
        }
        return result
      } }
  }
  /** The callback may stage local state only. It must not publish messages or sign externally. */
  async transact<T>(operation: (store: BytesStore, revision: AtomicDomainRevision) => Promise<T>): Promise<AtomicDomainCommit<T>> {
    const before = await this.#store.get(this.#head)
    const revision = this.#revision(before)
    const overlay = new OverlayBytesStore(this.#base())
    let active = true
    const check = () => { if (!active) throw new Error('ATOMIC_DOMAIN_TRANSACTION_CLOSED') }
    const scoped: BytesStore = {
      get: key => { check(); return overlay.get(key) },
      put: (key, value) => { check(); return overlay.put(key, value) },
      delete: key => { check(); return overlay.delete(key) },
      putMany: entries => { check(); return overlay.putMany(entries) },
      keys: prefix => { check(); return overlay.keys(prefix) },
      entries: () => { check(); return overlay.entries() },
      compareAndSwap: (key, expected, next) => { check(); return overlay.compareAndSwap(key, expected, next) },
      conditionalBatch: (condition, changes) => { check(); return overlay.conditionalBatch(condition, changes) },
    }
    let value: T
    try { value = await operation(scoped, revision) } finally { active = false }
    const changes = await overlay.mutations()
    if (changes.length + 1 > BYTES_STORE_CONDITIONAL_BATCH_LIMIT) throw new Error('ATOMIC_DOMAIN_BATCH_LIMIT')
    const sequence = (BigInt(revision.sequence) + 1n).toString()
    const mutations: BytesStoreMutation[] = changes.map(change => ({ key: this.#dataPrefix + change.key, value: change.value }))
    mutations.push({ key: this.#head, value: utf8(sequence) })
    if (!await this.#store.conditionalBatch!({ key: this.#head, expected: before }, mutations, { durability: 'strict' })) {
      return { kind: 'stale', revision: this.#revision(await this.#store.get(this.#head)) }
    }
    return { kind: 'committed', revision: Object.freeze({ domain: this.id, sequence }), value }
  }
  /** Retry a read-only capture if another writer publishes during it; never return a mixed cut. */
  async read<T>(capture: (store: BytesStore) => Promise<T>, attempts = 16, discard?: (value: T) => void | Promise<void>): Promise<{ readonly revision: AtomicDomainRevision; readonly value: T }> {
    if (!Number.isSafeInteger(attempts) || attempts < 1 || attempts > 1024) throw new Error('ATOMIC_DOMAIN_READ_BUDGET')
    for (let attempt = 0; attempt < attempts; attempt++) {
      const before = await this.#store.get(this.#head)
      const value = await capture(this.#base())
      const after = await this.#store.get(this.#head)
      if (before === null ? after === null : after !== null && equalBytes(before, after)) return { revision: this.#revision(before), value }
      await discard?.(value)
    }
    throw new Error('ATOMIC_DOMAIN_READ_CONTENDED')
  }
}
