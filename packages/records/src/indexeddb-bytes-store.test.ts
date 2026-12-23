import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { IndexedDbBytesStore } from './indexeddb-bytes-store.js'
import { casBodyEncoding } from './cas-body-encoding.js'
import { ContentAddressedStore, PUBLIC_CAS_STORE_PREFIX } from './cas.js'

// Minimal in-memory IndexedDB covering exactly the surface IndexedDbBytesStore
// uses (fake-indexeddb is not a workspace dependency). Transactions run one at
// a time, requests execute asynchronously in FIFO order, and abort restores the
// scoped stores, which is enough to model several tabs sharing one database.

type Key = number | string
const compare = (a: Key, b: Key): number =>
  typeof a !== typeof b ? (typeof a === 'number' ? -1 : 1) : a < b ? -1 : a > b ? 1 : 0

class FakeKeyRange {
  constructor(readonly lower?: Key, readonly upper?: Key, readonly lowerOpen = false, readonly upperOpen = false) {}
  includes(key: Key): boolean {
    if (this.lower !== undefined) { const c = compare(key, this.lower); if (c < 0 || (c === 0 && this.lowerOpen)) return false }
    if (this.upper !== undefined) { const c = compare(key, this.upper); if (c > 0 || (c === 0 && this.upperOpen)) return false }
    return true
  }
  static bound(l: Key, u: Key, lo = false, uo = false) { return new FakeKeyRange(l, u, lo, uo) }
  static lowerBound(l: Key, open = false) { return new FakeKeyRange(l, undefined, open) }
  static upperBound(u: Key, open = false) { return new FakeKeyRange(undefined, u, false, open) }
}

interface StoreData { rows: Map<Key, unknown>; autoIncrement: boolean; next: number }
interface DbData { version: number; stores: Map<string, StoreData> }
const databases = new Map<string, DbData>()
let lock: Promise<void> = Promise.resolve()

class FakeRequest {
  result: unknown; error: unknown = null
  onsuccess: (() => void) | null = null
  onerror: (() => void) | null = null
}

class FakeTransaction {
  readonly #queue: Array<() => void> = []
  #aborted = false
  error: unknown = null
  oncomplete: (() => void) | null = null
  onabort: (() => void) | null = null
  onerror: (() => void) | null = null
  constructor(readonly db: DbData, readonly names: readonly string[]) {
    lock = lock.then(() => new Promise<void>(release => { setTimeout(() => { this.#run(release) }, 0) }))
  }
  #run(release: () => void): void {
    const snapshot = new Map(this.names.map(name => {
      const store = this.db.stores.get(name)!
      return [name, { rows: new Map(store.rows), next: store.next }] as const
    }))
    while (this.#queue.length > 0 && !this.#aborted) this.#queue.shift()!()
    if (this.#aborted) {
      for (const [name, saved] of snapshot) Object.assign(this.db.stores.get(name)!, saved)
      this.onabort?.()
    } else this.oncomplete?.()
    release()
  }
  request(exec: () => unknown): FakeRequest {
    const request = new FakeRequest()
    this.#queue.push(() => {
      try { request.result = exec(); request.onsuccess?.() }
      catch (error) { request.error = error; this.error = error; this.abort() }
    })
    return request
  }
  requeue(step: () => void): void { this.#queue.push(step) }
  abort(): void { this.#aborted = true; this.error ??= new DOMException('aborted', 'AbortError') }
  objectStore(name: string): FakeObjectStore {
    if (!this.names.includes(name)) throw new DOMException(name, 'NotFoundError')
    return new FakeObjectStore(this, this.db.stores.get(name)!)
  }
}

class FakeObjectStore {
  constructor(readonly tx: FakeTransaction, readonly data: StoreData) {}
  get(key: Key) { return this.tx.request(() => this.data.rows.get(key)) }
  count() { return this.tx.request(() => this.data.rows.size) }
  clear() { return this.tx.request(() => { this.data.rows.clear() }) }
  put(value: unknown, key: Key) {
    return this.tx.request(() => {
      this.data.rows.set(key, structuredClone(value))
      if (this.data.autoIncrement && typeof key === 'number') this.data.next = Math.max(this.data.next, key + 1)
      return key
    })
  }
  add(value: unknown, key?: Key) {
    return this.tx.request(() => {
      const k = key ?? this.data.next++
      if (this.data.rows.has(k)) throw new DOMException('exists', 'ConstraintError')
      this.data.rows.set(k, structuredClone(value))
      return k
    })
  }
  delete(target: Key | FakeKeyRange) {
    return this.tx.request(() => {
      for (const key of [...this.data.rows.keys()]) {
        if (target instanceof FakeKeyRange ? target.includes(key) : key === target) this.data.rows.delete(key)
      }
    })
  }
  getAllKeys(range?: FakeKeyRange | null) {
    return this.tx.request(() => [...this.data.rows.keys()].filter(key => (range ?? new FakeKeyRange()).includes(key)).sort(compare))
  }
  openCursor(range?: FakeKeyRange | null, direction: 'next' | 'prev' = 'next') { return this.#cursor(range, direction) }
  openKeyCursor(range?: FakeKeyRange | null, direction: 'next' | 'prev' = 'next') { return this.#cursor(range, direction) }
  #cursor(range: FakeKeyRange | null | undefined, direction: 'next' | 'prev'): FakeRequest {
    let current: Key | undefined
    const advance = (): unknown => {
      const keys = [...this.data.rows.keys()]
        .filter(key => (range ?? new FakeKeyRange()).includes(key))
        .filter(key => current === undefined || (direction === 'next' ? compare(key, current) > 0 : compare(key, current) < 0))
        .sort((a, b) => direction === 'next' ? compare(a, b) : compare(b, a))
      if (keys.length === 0) return null
      current = keys[0]!
      const key = current
      return {
        key, value: this.data.rows.get(key),
        continue: () => { this.tx.requeue(() => { request.result = advance(); request.onsuccess?.() }) },
        delete: () => this.tx.request(() => { this.data.rows.delete(key) }),
      }
    }
    const request = this.tx.request(advance)
    return request
  }
}

class FakeDatabase {
  onversionchange: (() => void) | null = null
  constructor(readonly data: DbData) {}
  get objectStoreNames() { return { contains: (name: string) => this.data.stores.has(name) } }
  createObjectStore(name: string, options: { autoIncrement?: boolean } = {}) {
    this.data.stores.set(name, { rows: new Map(), autoIncrement: options.autoIncrement === true, next: 1 })
  }
  transaction(names: string | readonly string[]) {
    const list = typeof names === 'string' ? [names] : [...names]
    for (const name of list) if (!this.data.stores.has(name)) throw new DOMException(name, 'NotFoundError')
    return new FakeTransaction(this.data, list)
  }
  close(): void { /* nothing to release */ }
}

const fakeIndexedDb = {
  open(name: string, version: number) {
    const request = Object.assign(new FakeRequest(), {
      onupgradeneeded: null as ((event: { oldVersion: number }) => void) | null,
      onblocked: null as (() => void) | null,
      transaction: null as { abort(): void } | null,
    })
    setTimeout(() => {
      const existing = databases.get(name)
      const data: DbData = existing ?? { version: 0, stores: new Map() }
      request.result = new FakeDatabase(data)
      if (version > data.version) {
        let aborted = false
        request.transaction = { abort: () => { aborted = true } }
        request.onupgradeneeded?.({ oldVersion: data.version })
        if (aborted) { request.error = new DOMException('aborted', 'AbortError'); request.onerror?.(); return }
        data.version = version
        databases.set(name, data)
      }
      request.onsuccess?.()
    }, 0)
    return request
  },
}

const changelogRows = (name: string): number => databases.get('chronolog-data:' + name)!.stores.get('changelog')!.rows.size

describe('IndexedDbBytesStore', () => {
  let now = 1_000_000
  beforeEach(() => {
    databases.clear()
    vi.stubGlobal('indexedDB', fakeIndexedDb)
    vi.stubGlobal('IDBKeyRange', FakeKeyRange)
    vi.spyOn(Date, 'now').mockImplementation(() => now)
  })
  afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks() })

  const bytes = (n: number) => Uint8Array.of(n)
  const gate = () => {
    let resolve!: () => void
    const promise = new Promise<void>(ready => { resolve = ready })
    return { resolve, promise }
  }

  // Web Locks as browsers grant them: shared holders together, an exclusive holder alone, in request order
  const fakeLocks = () => {
    const held = new Map<string, { mode: 'shared' | 'exclusive'; count: number }>()
    const waiting: { name: string; mode: 'shared' | 'exclusive'; grant: () => void }[] = []
    const pump = () => {
      for (let i = 0; i < waiting.length; i++) {
        const w = waiting[i]!
        if (waiting.slice(0, i).some(x => x.name === w.name)) continue
        const h = held.get(w.name)
        if (h !== undefined && (h.mode === 'exclusive' || w.mode === 'exclusive')) continue
        waiting.splice(i--, 1)
        held.set(w.name, { mode: w.mode, count: (h?.count ?? 0) + 1 })
        w.grant()
      }
    }
    const requests = { shared: 0, exclusive: 0 }
    return {
      requests,
      request<T>(name: string, ...args: [(() => Promise<T>)] | [{ mode?: 'shared' | 'exclusive' }, () => Promise<T>]): Promise<T> {
        const [options, callback] = args.length === 1 ? [{}, args[0]] : args
        const mode = options.mode ?? 'exclusive'
        requests[mode]++
        return new Promise<void>(grant => { waiting.push({ name, mode, grant }); pump() }).then(async () => {
          try { return await callback() } finally {
            const h = held.get(name)!
            if (--h.count === 0) held.delete(name)
            pump()
          }
        })
      },
    }
  }
  const casKey = (c: string, partition = 'pub') => `cas/${partition}/` + c.repeat(64)

  it('serves cached content bodies without a transaction and empties the cache on any write, from any handle, or an abort', async () => {
    const locks = fakeLocks()
    vi.stubGlobal('navigator', { locks })
    const a = await IndexedDbBytesStore.open('hot'), b = await IndexedDbBytesStore.open('hot')
    const key = casKey('a')
    const transactions = vi.spyOn(FakeDatabase.prototype, 'transaction')
    try {
      await a.put(key, bytes(1))
      const first = await a.get(key)
      // A caller's copy: changing it changes nothing cached
      first!.fill(9)
      transactions.mockClear()
      expect(await a.get(key)).toEqual(bytes(1))
      expect(transactions).not.toHaveBeenCalled()
      // Another handle (another tab) writes: the next lease sees the new change seq
      await b.putMany([{ key, value: bytes(2) }, { key: 'head', value: bytes(3) }])
      expect(await a.get(key)).toEqual(bytes(2))
      const append = vi.spyOn(FakeObjectStore.prototype, 'add').mockImplementation(function (this: FakeObjectStore) {
        return this.tx.request(() => { throw new Error('forced-abort') })
      })
      await expect(b.put(key, bytes(4))).rejects.toThrow('forced-abort')
      append.mockRestore()
      expect(await a.get(key)).toEqual(bytes(2))
      await b.conditionalBatch({ key: 'head', expected: bytes(3) }, [{ key, value: bytes(5) }], { durability: 'strict' })
      expect(await a.get(key)).toEqual(bytes(5))
      await b.deleteMany([key])
      expect(await a.get(key)).toBeNull()
      await a.put(key, bytes(6))
      expect(await a.get(key)).toEqual(bytes(6))
      await a.delete(key)
      expect(await a.get(key)).toBeNull()
      // Every write took the exclusive lock (the reader's lease excludes it)
      expect(locks.requests.exclusive).toBeGreaterThanOrEqual(7)
    } finally { await a.close(); await b.close() }
  })

  it('caches content-addressed bodies only: any other key is read from the database every time', async () => {
    vi.stubGlobal('navigator', { locks: fakeLocks() })
    const store = await IndexedDbBytesStore.open('meta')
    try {
      await store.putMany([{ key: 'head', value: bytes(1) }, { key: casKey('b', 'priv'), value: bytes(2) }])
      const reads = vi.spyOn(FakeObjectStore.prototype, 'get')
      for (let i = 0; i < 3; i++) {
        expect(await store.get('head')).toEqual(bytes(1))
        expect(await store.get(casKey('b', 'priv'))).toEqual(bytes(2))
      }
      const keys = reads.mock.calls.map(([key]) => key).filter(key => key !== 'floor')
      expect(keys.filter(key => key === 'head')).toHaveLength(3)
      expect(keys.filter(key => key === casKey('b', 'priv'))).toHaveLength(1)
    } finally { await store.close() }
  })

  it('a content store over the cache still checks every body against its hash', async () => {
    vi.stubGlobal('navigator', { locks: fakeLocks() })
    const store = await IndexedDbBytesStore.open('checked')
    try {
      const hash = await new ContentAddressedStore({ store }).put(new TextEncoder().encode('checked body'), [], 'public')
      const other = await new ContentAddressedStore({ store }).put(new TextEncoder().encode('another body'), [], 'public')
      const reader = () => new ContentAddressedStore({ store }).get(hash, 'public')
      expect(new TextDecoder().decode((await reader())!.bytes)).toBe('checked body')
      expect(new TextDecoder().decode((await reader())!.bytes)).toBe('checked body')
      // Another body under this hash's key: the cache is emptied by the write, and the content store refuses it
      await store.put(`${PUBLIC_CAS_STORE_PREFIX}${hash}`, (await store.get(`${PUBLIC_CAS_STORE_PREFIX}${other}`))!)
      await expect(reader()).rejects.toThrow(/CAS_CORRUPT/u)
    } finally { await store.close() }
  })

  it('evicts the least recently read body and fences a cache-disabled writer after changelog pruning', async () => {
    vi.stubGlobal('navigator', { locks: fakeLocks() })
    // Room for two bodies of one byte under a 72-character key (1 + 144 + 64 bytes each), not three
    const reader = await IndexedDbBytesStore.open('eviction', { readCacheBytes: 2 * 209 })
    const writer = await IndexedDbBytesStore.open('eviction', { readCacheBytes: 0 })
    const [a, b, c] = ['a', 'b', 'c'].map(x => casKey(x)) as [string, string, string]
    try {
      await writer.putMany([a, b, c].map(key => ({ key, value: bytes(1) })))
      const reads = vi.spyOn(FakeObjectStore.prototype, 'get')
      for (const key of [a, b, a, c, a, b]) expect(await reader.get(key)).toEqual(bytes(1))
      expect(reads.mock.calls.filter(([key]) => key !== 'floor')).toEqual([[a], [b], [c], [b]])
      await writer.put(a, bytes(2))
      await writer.readChangesSince(4)
      expect(changelogRows('eviction')).toBe(0)
      expect(await reader.get(a)).toEqual(bytes(2))
      expect((await reader.readChangesSince(0)).reset).toBe(true)
      expect(await reader.get(a)).toEqual(bytes(2))
    } finally { await reader.close(); await writer.close() }
  })

  it('initializes an empty store from just one of two concurrent restore streams', async () => {
    const a = await IndexedDbBytesStore.open('restore'), b = await IndexedDbBytesStore.open('restore')
    const stagedA = gate(), finishA = gate()
    const stagedB = gate(), finishB = gate()
    const restoreA = a.putStreamIfEmpty((async function* () {
      yield { key: 'first', value: bytes(1) }
      stagedA.resolve()
      await finishA.promise
      yield { key: 'last-a', value: bytes(2) }
    })())
    await stagedA.promise
    const restoreB = b.putStreamIfEmpty((async function* () {
      yield { key: 'first', value: bytes(3) }
      stagedB.resolve()
      await finishB.promise
      yield { key: 'last-b', value: bytes(4) }
    })())
    try {
      await stagedB.promise
      finishA.resolve()
      expect(await restoreA).toBe(true)
      finishB.resolve()
      expect(await restoreB).toBe(false)
      expect(await b.entries()).toEqual([{ key: 'first', value: bytes(1) }, { key: 'last-a', value: bytes(2) }])
    } finally {
      finishA.resolve()
      finishB.resolve()
      await Promise.allSettled([restoreA, restoreB])
      await a.close(); await b.close()
    }
  })

  it('compares and publishes one value and changelog entry atomically across connections', async () => {
    const a = await IndexedDbBytesStore.open('cas'), b = await IndexedDbBytesStore.open('cas')
    try {
      expect(await a.compareAndSwap('index', new Uint8Array(), bytes(1))).toBe(false)
      const initialized = await Promise.all([a.compareAndSwap('index', null, bytes(1)), b.compareAndSwap('index', null, bytes(2))])
      expect(initialized.filter(Boolean)).toHaveLength(1)
      const current = bytes(initialized.indexOf(true) + 1)
      expect(await a.get('index')).toEqual(current)
      expect(await b.latestChangeSeq()).toBe(1)
      const swapped = await Promise.all([a.compareAndSwap('index', current, bytes(3)), b.compareAndSwap('index', current, bytes(4))])
      expect(swapped.filter(Boolean)).toHaveLength(1)
      expect(await b.get('index')).toEqual(bytes(swapped.indexOf(true) + 3))
      expect(await a.readChangesSince(0)).toEqual({ latestSeq: 2, reset: false, changes: [
        { seq: 1, key: 'index', deleted: false }, { seq: 2, key: 'index', deleted: false },
      ] })
      expect(changelogRows('cas')).toBe(2)
    } finally { await a.close(); await b.close() }
  })

  it('captures queued comparison buffers, distinguishes empty values, and honors write durability', async () => {
    const store = await IndexedDbBytesStore.open('cas-capture')
    const transactions = vi.spyOn(FakeDatabase.prototype, 'transaction')
    try {
      const expected = Buffer.from([1, 2]), next = Buffer.from([3, 4])
      const writing = store.put('index', expected)
      const swapping = store.compareAndSwap('index', expected, next, { durability: 'strict' })
      expected.fill(8); next.fill(9)
      await writing
      expect(await swapping).toBe(true)
      expect(transactions).toHaveBeenCalledWith(['values', 'changelog'], 'readwrite', { durability: 'strict' })
      const result = await store.get('index')
      expect(result).toEqual(Uint8Array.of(3, 4))
      result!.fill(0)
      expect(await store.get('index')).toEqual(Uint8Array.of(3, 4))
      expect(await store.compareAndSwap('index', Uint8Array.of(3, 4), new Uint8Array())).toBe(true)
      const seq = await store.latestChangeSeq()
      expect(await store.compareAndSwap('index', null, bytes(5))).toBe(false)
      expect(await store.compareAndSwap('index', bytes(0), bytes(5))).toBe(false)
      expect(await store.latestChangeSeq()).toBe(seq)
      expect(await store.get('index')).toEqual(new Uint8Array())
      expect(await store.compareAndSwap('index', new Uint8Array(), bytes(6))).toBe(true)
    } finally { await store.close() }
  })

  it('aborts a corrupt comparison without overwriting the value or publishing a change', async () => {
    const store = await IndexedDbBytesStore.open('cas-corrupt')
    try {
      await store.put('index', bytes(1))
      const table = databases.get('chronolog-data:cas-corrupt')!.stores.get('values')!
      const corrupt = Uint8Array.of(255, 0)
      table.rows.set('index', corrupt)
      await expect(store.compareAndSwap('index', null, bytes(2))).rejects.toThrow('INDEXEDDB_VALUE_CORRUPT')
      expect(table.rows.get('index')).toEqual(corrupt)
      expect(await store.latestChangeSeq()).toBe(1)
      expect(changelogRows('cas-corrupt')).toBe(1)
    } finally { await store.close() }
  })

  it('rolls back the value if its changelog write fails', async () => {
    const store = await IndexedDbBytesStore.open('cas-abort')
    try {
      await store.put('index', bytes(1))
      const append = vi.spyOn(FakeObjectStore.prototype, 'add').mockImplementation(function (this: FakeObjectStore) {
        return this.tx.request(() => { throw new Error('change-write-failed') })
      })
      await expect(store.compareAndSwap('index', bytes(1), bytes(2))).rejects.toThrow('change-write-failed')
      append.mockRestore()
      expect(await store.get('index')).toEqual(bytes(1))
      expect(await store.latestChangeSeq()).toBe(1)
      expect(await store.compareAndSwap('index', bytes(1), bytes(3))).toBe(true)
      expect(await store.latestChangeSeq()).toBe(2)
    } finally { await store.close() }
  })

  it('atomically publishes bounded mixed mutations across connections and rolls back the entire batch', async () => {
    const a = await IndexedDbBytesStore.open('conditional'), b = await IndexedDbBytesStore.open('conditional')
    try {
      await a.put('old', bytes(7))
      const winners = await Promise.all([a, b].map((store, index) => store.conditionalBatch(
        { key: 'revision', expected: null }, [
          { key: 'revision', value: bytes(index) }, { key: 'old', value: null }, { key: 'winner/' + index, value: bytes(index) },
        ], { durability: 'strict' },
      )))
      expect(winners.filter(Boolean)).toHaveLength(1)
      const winner = winners.indexOf(true), before = await a.entries(), seq = await a.latestChangeSeq()
      expect(await b.get('old')).toBeNull()
      expect((await b.keys()).filter(key => key.startsWith('winner/'))).toEqual(['winner/' + winner])
      expect(await b.conditionalBatch({ key: 'revision', expected: null }, [{ key: 'wrong', value: bytes(3) }])).toBe(false)
      expect(await b.latestChangeSeq()).toBe(seq)
      const append = vi.spyOn(FakeObjectStore.prototype, 'add').mockImplementation(function (this: FakeObjectStore) {
        return this.tx.request(() => { throw new Error('batch-change-failed') })
      })
      await expect(a.conditionalBatch({ key: 'revision', expected: bytes(winner) }, [
        { key: 'revision', value: bytes(9) }, { key: 'winner/' + winner, value: null }, { key: 'wrong', value: bytes(3) },
      ])).rejects.toThrow('batch-change-failed')
      append.mockRestore()
      expect(await b.entries()).toEqual(before); expect(await b.latestChangeSeq()).toBe(seq)
      await expect(a.conditionalBatch({ key: 'revision', expected: bytes(winner) }, [
        { key: 'same', value: null }, { key: 'same', value: bytes(4) },
      ])).rejects.toThrow('BYTES_STORE_DUPLICATE_KEY')
      await expect(a.conditionalBatch({ key: 'revision', expected: bytes(winner) },
        Array.from({ length: 129 }, (_, index) => ({ key: String(index), value: null })),
      )).rejects.toThrow('BYTES_STORE_BATCH_LIMIT')
      expect(await b.entries()).toEqual(before)
    } finally { await a.close(); await b.close() }
  })

  it('captures mixed batch arguments before queued transactions', async () => {
    const store = await IndexedDbBytesStore.open('batch-capture')
    try {
      const expected = Buffer.from([1]), next = Buffer.from([2]), check = { key: 'revision', expected }
      const item = { key: 'captured', value: next }
      const writing = store.put('revision', expected)
      const committing = store.conditionalBatch(check, [item])
      expected.fill(9); next.fill(9); check.key = 'wrong'; item.key = 'wrong'
      await writing
      expect(await committing).toBe(true)
      expect(await store.get('captured')).toEqual(bytes(2)); expect(await store.get('wrong')).toBeNull()
    } finally { await store.close() }
  })

  it('lists keys by prefix without reading values', async () => {
    const store = await IndexedDbBytesStore.open('keys')
    for (const key of ['b/2', 'a/1', 'b/1', 'c', 'b']) await store.put(key, bytes(1))
    expect(await store.keys()).toEqual(['a/1', 'b', 'b/1', 'b/2', 'c'])
    expect(await store.keys('b/')).toEqual(['b/1', 'b/2'])
    expect(await store.keys('z')).toEqual([])
  })

  it('prunes entries every live tab acknowledged and keeps the latest seq', async () => {
    const a = await IndexedDbBytesStore.open('acked'), b = await IndexedDbBytesStore.open('acked')
    expect((await b.readChangesSince(0)).changes).toEqual([])
    await a.putMany([{ key: 'k1', value: bytes(1) }, { key: 'k2', value: bytes(2) }, { key: 'k3', value: bytes(3) }])
    const first = await a.readChangesSince(0)
    expect(first).toMatchObject({ latestSeq: 3, reset: false })
    expect(first.changes.map(change => change.key)).toEqual(['k1', 'k2', 'k3'])
    await a.readChangesSince(3)
    // b still acknowledges only seq 0, so nothing may be pruned yet.
    expect(changelogRows('acked')).toBe(3)
    const caughtUp = await b.readChangesSince(0)
    expect(caughtUp.changes.map(change => change.seq)).toEqual([1, 2, 3])
    await b.readChangesSince(3)
    expect(changelogRows('acked')).toBe(0)
    // A fully pruned changelog must not report seq 0 (which would replay as a reset).
    expect(await a.latestChangeSeq()).toBe(3)
    await a.put('k4', bytes(4))
    expect(await b.readChangesSince(3)).toEqual({ latestSeq: 4, changes: [{ seq: 4, key: 'k4', deleted: false }], reset: false })
    await a.close(); await b.close()
  })

  it('bounds retention and resets a reader whose cursor fell below the floor', async () => {
    const a = await IndexedDbBytesStore.open('window', { changelogWindow: 2 })
    const b = await IndexedDbBytesStore.open('window', { changelogWindow: 2 })
    await b.readChangesSince(0)
    for (let i = 1; i <= 5; i++) await a.put('k' + String(i), bytes(i))
    await a.readChangesSince(0)
    expect(changelogRows('window')).toBe(2)
    expect(await b.readChangesSince(0)).toEqual({ latestSeq: 5, changes: [], reset: true })
    expect(await b.readChangesSince(5)).toEqual({ latestSeq: 5, changes: [], reset: false })
    await a.close(); await b.close()
  })

  it('releases a closed tab cursor and evicts a cursor past its TTL', async () => {
    const a = await IndexedDbBytesStore.open('ttl', { cursorTtlMs: 1000 })
    const closed = await IndexedDbBytesStore.open('ttl', { cursorTtlMs: 1000 })
    const frozen = await IndexedDbBytesStore.open('ttl', { cursorTtlMs: 1000 })
    await closed.readChangesSince(0); await frozen.readChangesSince(0)
    await closed.close()
    for (let i = 1; i <= 3; i++) await a.put('k' + String(i), bytes(i))
    await a.readChangesSince(0); await a.readChangesSince(3)
    expect(changelogRows('ttl')).toBe(3)
    now += 1001
    await a.readChangesSince(3)
    expect(changelogRows('ttl')).toBe(0)
    expect(await frozen.readChangesSince(0)).toMatchObject({ latestSeq: 3, reset: true })
    await a.close(); await frozen.close()
  })

  it('rejects invalid cursors and retention options', async () => {
    const store = await IndexedDbBytesStore.open('invalid')
    await expect(store.readChangesSince(-1)).rejects.toThrow('BYTES_STORE_SEQ_INVALID')
    await expect(IndexedDbBytesStore.open('invalid', { changelogWindow: 0 })).rejects.toThrow('INDEXEDDB_STORE_OPTIONS_INVALID')
    await store.close()
  })

  it('preserves cached CAS bodies across non-CAS writes and serves them from getMany', async () => {
    vi.stubGlobal('navigator', { locks: fakeLocks() })
    const store = await IndexedDbBytesStore.open('cas-survives-non-cas')
    const key = casKey('c')
    try {
      await store.put(key, bytes(42))
      expect(await store.get(key)).toEqual(bytes(42))
      // Non-CAS writes (e.g. facts, outbox, cursors) must not evict the immutable CAS body cache.
      await store.put('ls/log1/f/os/fact1', bytes(7))
      await store.putMany([{ key: 'la/log1/own/op1', value: bytes(8) }])
      const reads = vi.spyOn(FakeObjectStore.prototype, 'get')
      expect(await store.get(key)).toEqual(bytes(42))
      expect(await store.getMany([key, 'ls/log1/f/os/fact1'])).toEqual([bytes(42), bytes(7)])
      const tableKeys = reads.mock.calls.map(([k]) => k).filter(k => k !== 'floor')
      expect(tableKeys).toEqual(['ls/log1/f/os/fact1'])
    } finally { await store.close() }
  })

  it('applies a batch without a condition, any number of changes at once, all or none', async () => {
    const store = await IndexedDbBytesStore.open('batch-without-condition')
    try {
      await store.put('old', Uint8Array.of(9))
      const rows = Array.from({ length: 300 }, (_, i) => ({ key: 'row/' + String(i).padStart(3, '0'), value: Uint8Array.of(i) }))
      await expect(store.conditionalBatch(null, [...rows, rows[0]!])).rejects.toThrow('BYTES_STORE_DUPLICATE_KEY')
      expect(await store.keys()).toEqual(['old'])
      expect(await store.conditionalBatch(null, [{ key: 'old', value: null }, ...rows])).toBe(true)
      expect(await store.keys()).toEqual(rows.map(row => row.key))
      expect(await store.get('row/299')).toEqual(Uint8Array.of(299))
      // The same number with a condition is refused, as in every store
      await expect(store.conditionalBatch({ key: 'old', expected: null }, rows)).rejects.toThrow('BYTES_STORE_BATCH_LIMIT')
    } finally { await store.close() }
  })

  it('holds compressed CAS bodies and reads them back, also synchronously after a fault', async () => {
    const store = await IndexedDbBytesStore.open('cas-compressed')
    const page = new Uint8Array(4096); page[17] = 1; page[4000] = 2
    const hash = await new ContentAddressedStore({ store }).put(page, [], 'public')
    const stored = (await store.get(`${PUBLIC_CAS_STORE_PREFIX}${hash}`))!
    expect(casBodyEncoding(stored)).toBe('deflate-raw')
    expect(stored.byteLength).toBeLessThan(128)
    const reader = new ContentAddressedStore({ store })
    reader.markPartial()
    expect(await reader.ensureLoaded(hash, 'public')).toBe(true)
    expect(reader.getSync(hash, 'public')!.bytes).toEqual(page)
    await store.close()
  })
})
