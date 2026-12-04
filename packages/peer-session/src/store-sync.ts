/**
 * Multi-tab store sync: tabs/PWAs sharing one BytesStore pick up each other's writes through the
 * store's change feed. `StoreChangeFeed` owns the feed cursor and reports which keys of this log
 * (and of the shared CAS) changed; the session decides what to ingest.
 */
import type { BytesStore, BytesStoreEntry } from '@chronolog/records'

/** A store key with its value when the scan read it (keys-only scans leave `value` unset). */
export interface StoredItem {
  readonly key: string
  readonly value?: Uint8Array
}

/** Every key of a store (values unread) when it can list keys, else every entry (one pass). */
export async function readStoreKeysOrEntries(store: BytesStore): Promise<readonly StoredItem[]> {
  if (store.keys !== undefined) return (await store.keys()).map(key => ({ key }))
  return readAllStoreEntries(store)
}

/** Every entry of a store (single pass; empty when the store cannot enumerate). */
export async function readAllStoreEntries(store: BytesStore): Promise<readonly BytesStoreEntry[]> {
  if (store.iterateEntries !== undefined) {
    const entries: BytesStoreEntry[] = []
    for await (const entry of store.iterateEntries()) entries.push(entry)
    return entries
  }
  if (store.entries !== undefined) return store.entries()
  return []
}

/** What changed since the last drain: either changed keys, or every entry after a changelog reset. */
export type StoreChanges =
  | { readonly kind: 'keys'; readonly keys: readonly string[] }
  | { readonly kind: 'rescan'; readonly entries: readonly BytesStoreEntry[] }

export class StoreChangeFeed {
  readonly #store: BytesStore
  readonly #prefix: string
  readonly #ignore: ReadonlySet<string>
  #lastSeq: number
  pendingMaterialization = false

  /**
   * @param prefix log key prefix with trailing slash (`v2/<logId>/`)
   * @param ignore keys under the prefix that are never synced (this replica's own caches)
   */
  constructor(store: BytesStore, prefix: string, initialSeq: number, ignore: readonly string[] = []) {
    this.#store = store
    this.#prefix = prefix
    this.#ignore = new Set(ignore)
    this.#lastSeq = initialSeq
  }

  get supported(): boolean { return this.#store.readChangesSince !== undefined }

  /** True for keys this feed reports: shared CAS nodes and this log's fact entries. */
  relevant(key: string): boolean {
    return key.startsWith('cas/') || (key.startsWith(this.#prefix) && !this.#ignore.has(key))
  }

  /**
   * Drain the change feed. Stores may page it (IndexedDB returns at most 4096 changes per call).
   * Acknowledge the cursor only after the caller applies the complete batch. This
   * replica's own writes are in the feed too (callers skip keys they already hold). When the store
   * pruned its changelog below the cursor, every entry is returned for a rescan.
   */
  async drain(): Promise<StoreChanges & { acknowledge(): void }> {
    const store = this.#store
    let cursor = this.#lastSeq
    const acknowledge = (): void => { this.#lastSeq = cursor }
    if (store.readChangesSince === undefined) return { kind: 'keys', keys: [], acknowledge }
    const keys = new Set<string>()
    for (;;) {
      const { latestSeq, changes, reset } = await store.readChangesSince(cursor)
      if (reset === true) {
        const entries = await readAllStoreEntries(this.#store)
        cursor = latestSeq
        return { acknowledge, kind: 'rescan', entries: entries.filter(entry => this.relevant(entry.key)) }
      }
      let next = cursor
      for (const ch of changes) {
        if (ch.seq > next) next = ch.seq
        if (!ch.deleted && this.relevant(ch.key)) keys.add(ch.key)
      }
      if (changes.length === 0) next = Math.max(next, latestSeq)
      if (next <= cursor) break
      cursor = next
      if (changes.length === 0) break
    }
    return { acknowledge, kind: 'keys', keys: [...keys] }
  }
}

/**
 * Ingest what changed in the shared store: CAS nodes are indexed, this log's entries ingested.
 * Returns true only for entries newly indexed here (sibling writes), never for own or known ones.
 */
export async function syncStoreChanges(feed: StoreChangeFeed, store: BytesStore, deps: {
  readonly holds: (key: string) => boolean
  readonly indexCas: (entry: BytesStoreEntry) => void
  readonly ingest: (entry: BytesStoreEntry) => Promise<boolean>
  readonly materialize: () => Promise<void>
}): Promise<boolean> {
  const changes = await feed.drain()
  const ingest = async (entry: BytesStoreEntry): Promise<void> => {
    if (deps.holds(entry.key)) return
    if (entry.key.startsWith('cas/')) {
      deps.indexCas(entry)
      if (deps.holds(entry.key)) feed.pendingMaterialization = true
    } else if (await deps.ingest(entry)) {
      feed.pendingMaterialization = true
    }
  }
  if (changes.kind === 'rescan') {
    for (const entry of changes.entries) await ingest(entry)
  } else {
    for (const key of changes.keys) {
      if (deps.holds(key)) continue
      const value = await store.get(key)
      if (value !== null) await ingest({ key, value })
    }
  }
  const changed = feed.pendingMaterialization
  if (changed) await deps.materialize()
  changes.acknowledge()
  feed.pendingMaterialization = false
  return changed
}
