import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { IndexedDbBytesStore } from './indexeddb-bytes-store.js'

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

interface StoreData { rows: Map<Key, unknown>; next?: number }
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
  /** While a test keeps one: of every request, whether it was asked only once another's answer had come. */
  static asked: { waited: boolean; stores: number }[] | undefined
  #answering = false
  constructor(readonly db: DbData, readonly names: readonly string[]) {
    lock = lock.then(() => new Promise<void>(release => { setTimeout(() => { this.#run(release) }, 0) }))
  }
  #run(release: () => void): void {
    const snapshot = new Map(this.names.map(name => {
      const store = this.db.stores.get(name)!
      return [name, { rows: new Map(store.rows), ...(store.next === undefined ? {} : { next: store.next }) }] as const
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
    FakeTransaction.asked?.push({ waited: this.#answering, stores: this.names.length })
    this.#queue.push(() => {
      try {
        request.result = exec()
        this.#answering = true
        try { request.onsuccess?.() } finally { this.#answering = false }
      }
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

const throwNoKey = (): never => { throw new DOMException('no key', 'DataError') }

class FakeObjectStore {
  constructor(readonly tx: FakeTransaction, readonly data: StoreData) {}
  get(key: Key) { return this.tx.request(() => this.data.rows.get(key)) }
  count() { return this.tx.request(() => this.data.rows.size) }
  clear() { return this.tx.request(() => { this.data.rows.clear() }) }
  put(value: unknown, given?: Key) {
    return this.tx.request(() => {
      // Without a key: a store that numbers its records
      const key: Key = given ?? this.data.next ?? throwNoKey()
      if (given === undefined) this.data.next = (key as number) + 1
      this.data.rows.set(key, structuredClone(value))
      return key
    })
  }
  getAll(range?: FakeKeyRange | null) {
    return this.tx.request(() => [...this.data.rows.keys()].filter(key => (range ?? new FakeKeyRange()).includes(key)).sort(compare).map(key => structuredClone(this.data.rows.get(key))))
  }
  add(value: unknown, key: Key) {
    return this.tx.request(() => {
      if (this.data.rows.has(key)) throw new DOMException('exists', 'ConstraintError')
      this.data.rows.set(key, structuredClone(value))
      return key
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
  openCursor(range?: FakeKeyRange | null): FakeRequest {
    let current: Key | undefined
    const advance = (): unknown => {
      const keys = [...this.data.rows.keys()]
        .filter(key => (range ?? new FakeKeyRange()).includes(key))
        .filter(key => current === undefined || compare(key, current) > 0)
        .sort(compare)
      if (keys.length === 0) return null
      current = keys[0]!
      return {
        key: current, value: this.data.rows.get(current),
        continue: () => { this.tx.requeue(() => { request.result = advance(); request.onsuccess?.() }) },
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
  createObjectStore(name: string, options?: { autoIncrement?: boolean }) { this.data.stores.set(name, { rows: new Map(), ...(options?.autoIncrement === true ? { next: 1 } : {}) }) }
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

/** From here on storing anything under `at` fails; the rest of its transaction must go with it. */
const failPutAt = (at: string, message: string) => {
  const put = Object.getOwnPropertyDescriptor(FakeObjectStore.prototype, 'put')!.value as (this: FakeObjectStore, value: unknown, key?: Key) => FakeRequest
  return vi.spyOn(FakeObjectStore.prototype, 'put').mockImplementation(function (this: FakeObjectStore, value, key) {
    return key === at ? this.tx.request(() => { throw new Error(message) }) : put.call(this, value, key)
  })
}

describe('IndexedDbBytesStore', () => {
  beforeEach(() => {
    databases.clear()
    vi.stubGlobal('indexedDB', fakeIndexedDb)
    vi.stubGlobal('IDBKeyRange', FakeKeyRange)
  })
  afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks() })

  const bytes = (n: number) => Uint8Array.of(n)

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
      // Another handle (another tab) writes: the next lease sees that bodies were written
      await b.putMany([{ key, value: bytes(2) }, { key: 'head', value: bytes(3) }])
      expect(await a.get(key)).toEqual(bytes(2))
      // The body is put by then, and goes with the rest
      const failing = failPutAt('cas-generation', 'forced-abort')
      await expect(b.put(key, bytes(4))).rejects.toThrow('forced-abort')
      failing.mockRestore()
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

  it('evicts the least recently read body and sees what a handle without a cache writes', async () => {
    vi.stubGlobal('navigator', { locks: fakeLocks() })
    // Room for two bodies of one byte under a 72-character key (1 + 144 + 64 bytes each), not three
    const reader = await IndexedDbBytesStore.open('eviction', { readCacheBytes: 2 * 209 })
    const writer = await IndexedDbBytesStore.open('eviction', { readCacheBytes: 0 })
    const [a, b, c] = ['a', 'b', 'c'].map(x => casKey(x)) as [string, string, string]
    try {
      await writer.putMany([a, b, c].map(key => ({ key, value: bytes(1) })))
      const reads = vi.spyOn(FakeObjectStore.prototype, 'get')
      for (const key of [a, b, a, c, a, b]) expect(await reader.get(key)).toEqual(bytes(1))
      expect(reads.mock.calls.filter(([key]) => key !== 'cas-generation' && key !== 'pack-removals')).toEqual([[a], [b], [c], [b]])
      await writer.put(a, bytes(2))
      expect(await reader.get(a)).toEqual(bytes(2))
    } finally { await reader.close(); await writer.close() }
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
      const winner = winners.indexOf(true), before = await a.entries()
      expect(await b.get('old')).toBeNull()
      expect((await b.keys()).filter(key => key.startsWith('winner/'))).toEqual(['winner/' + winner])
      expect(await b.conditionalBatch({ key: 'revision', expected: null }, [{ key: 'wrong', value: bytes(3) }])).toBe(false)
      expect(await b.entries()).toEqual(before)
      const failing = failPutAt('wrong', 'batch-change-failed')
      await expect(a.conditionalBatch({ key: 'revision', expected: bytes(winner) }, [
        { key: 'revision', value: bytes(9) }, { key: 'winner/' + winner, value: null }, { key: 'wrong', value: bytes(3) },
      ])).rejects.toThrow('batch-change-failed')
      failing.mockRestore()
      expect(await b.entries()).toEqual(before)
      await expect(a.conditionalBatch({ key: 'revision', expected: bytes(winner) }, [
        { key: 'same', value: null }, { key: 'same', value: bytes(4) },
      ])).rejects.toThrow('BYTES_STORE_DUPLICATE_KEY')
      await expect(a.conditionalBatch({ key: 'revision', expected: bytes(winner) },
        Array.from({ length: a.conditionalBatchLimit + 1 }, (_, index) => ({ key: String(index), value: null })),
      )).rejects.toThrow('BYTES_STORE_BATCH_LIMIT')
      expect(await b.entries()).toEqual(before)
    } finally { await a.close(); await b.close() }
  })

  const body = (i: number) => ({ key: 'cas/pub/' + String(i).padStart(64, '0'), value: Uint8Array.of(i & 255, i >> 8) })

  it('stores bodies that come many at a time joined: two records for each 16, and one more for the whole write', async () => {
    const store = await IndexedDbBytesStore.open('nothing-beside')
    const puts = vi.spyOn(FakeObjectStore.prototype, 'put'), adds = vi.spyOn(FakeObjectStore.prototype, 'add')
    try {
      await store.conditionalBatch(null, Array.from({ length: 1000 }, (_, i) => body(i)))
      expect(puts.mock.calls.length + adds.mock.calls.length).toBe(2 * 63 + 1)
      puts.mockClear()
      // A few are records of their own, and so is what is no body
      await store.putMany(Array.from({ length: 7 }, (_, i) => body(1000 + i)))
      await store.put('head', bytes(1))
      expect(puts.mock.calls.length + adds.mock.calls.length).toBe(7 + 1 + 1)
      expect((await store.keys('cas/')).length).toBe(1007)
      expect(await store.get(body(999).key)).toEqual(body(999).value)
      expect(await store.getMany([body(5).key, 'head', body(1003).key, body(2000).key])).toEqual([body(5).value, bytes(1), body(1003).value, null])
    } finally { await store.close() }
  })

  it('finds joined bodies from another handle, after it opens again, and in scans', async () => {
    const a = await IndexedDbBytesStore.open('packed'), b = await IndexedDbBytesStore.open('packed')
    const many = Array.from({ length: 300 }, (_, i) => body(i))
    try {
      // The other handle has read the index before there was anything in it
      expect(await b.get(body(0).key)).toBeNull()
      await a.put('aaa', bytes(1))
      await a.conditionalBatch(null, many)
      await a.put('zzz', bytes(2))
      expect(await b.get(body(250).key)).toEqual(body(250).value)
      const all = [{ key: 'aaa', value: bytes(1) }, ...many, { key: 'zzz', value: bytes(2) }]
      expect(await b.entries()).toEqual(all)
      const scanned = []
      for await (const entry of b.iteratePrefix('cas/pub/', { after: body(297).key })) scanned.push(entry)
      expect(scanned).toEqual(many.slice(298))
      await a.close()
      const c = await IndexedDbBytesStore.open('packed')
      try { expect(await c.getMany([body(7).key, body(299).key])).toEqual([body(7).value, body(299).value]) }
      finally { await c.close() }
    } finally { await a.close(); await b.close() }
  })

  it('asks for all of a read at once: the pack index only after a write of bodies it has not seen', async () => {
    const a = await IndexedDbBytesStore.open('one-go', { readCacheBytes: 0 }), b = await IndexedDbBytesStore.open('one-go', { readCacheBytes: 0 })
    const many = Array.from({ length: 16 }, (_, i) => body(i))
    /** Of `work`'s requests: how many there were, how many waited for an answer, and the stores their transactions covered. */
    const asking = async (work: () => Promise<unknown>) => {
      const asked = FakeTransaction.asked = [] as NonNullable<typeof FakeTransaction.asked>
      try { await work() } finally { FakeTransaction.asked = undefined }
      return { requests: asked.length, waited: asked.filter(request => request.waited).length, stores: [...new Set(asked.map(request => request.stores))] }
    }
    try {
      await a.conditionalBatch(null, [...many, { key: 'head', value: bytes(1) }])
      // What is no body lies in no pack: one store, the value and nothing beside
      expect(await asking(() => b.get('head'))).toEqual({ requests: 1, waited: 0, stores: [1] })
      expect(await asking(() => b.getMany(['head', 'none']))).toEqual({ requests: 2, waited: 0, stores: [1] })
      expect(await asking(() => b.put('head', bytes(2)))).toEqual({ requests: 1, waited: 0, stores: [1] })
      expect(await asking(() => b.keys('ls/'))).toEqual({ requests: 1, waited: 0, stores: [1] })
      // A body in a pack this handle has not heard of: the index is read first
      expect((await asking(async () => expect(await b.get(body(3).key)).toEqual(body(3).value))).waited).toBeGreaterThan(0)
      // Since then nothing was written: how often bodies were written, and the pack is at hand
      expect(await asking(async () => expect(await b.get(body(4).key)).toEqual(body(4).value))).toEqual({ requests: 1, waited: 0, stores: [4] })
      expect(await asking(async () => expect(await b.getMany([body(5).key, 'head'])).toEqual([body(5).value, bytes(2)]))).toEqual({ requests: 2, waited: 0, stores: [4] })
      // Another handle's write of a body is seen by the next read
      await a.put(body(4).key, bytes(42))
      expect((await asking(async () => expect(await b.get(body(4).key)).toEqual(bytes(42)))).waited).toBeGreaterThan(0)
      // Its own writes leave a handle's index as it is
      await b.put(body(5).key, bytes(43))
      expect(await asking(async () => expect(await b.getMany([body(5).key, body(6).key])).toEqual([bytes(43), body(6).value]))).toEqual({ requests: 2, waited: 0, stores: [4] })
    } finally { await a.close(); await b.close() }
  })

  it('takes a key out of its pack when it is written again or deleted, in every handle, and drops an empty pack', async () => {
    const a = await IndexedDbBytesStore.open('unpacked'), b = await IndexedDbBytesStore.open('unpacked')
    const many = Array.from({ length: 16 }, (_, i) => body(i))
    const packsNow = () => databases.get('chronolog-data:unpacked')!.stores.get('packs')!.rows.size
    try {
      await a.conditionalBatch(null, many)
      expect(await b.get(body(3).key)).toEqual(body(3).value)
      expect(packsNow()).toBe(1)
      // Written again: the later value is read, by both
      await a.put(body(3).key, bytes(42))
      expect(await b.get(body(3).key)).toEqual(bytes(42))
      expect(await a.get(body(4).key)).toEqual(body(4).value)
      await a.deleteMany([body(4).key, body(3).key])
      expect(await b.getMany([body(3).key, body(4).key, body(5).key])).toEqual([null, null, body(5).value])
      expect((await b.keys('cas/')).length).toBe(14)
      await b.deleteMany(many.map(entry => entry.key))
      expect(await a.keys()).toEqual([])
      expect(packsNow()).toBe(0)
    } finally { await a.close(); await b.close() }
  })

  it('writes nothing of a batch with joined bodies when a part of it fails, or its condition does not hold', async () => {
    const store = await IndexedDbBytesStore.open('packed-or-nothing')
    const many = Array.from({ length: 16 }, (_, i) => body(i))
    try {
      expect(await store.conditionalBatch({ key: 'head', expected: bytes(9) }, many)).toBe(false)
      expect(await store.keys()).toEqual([])
      const failing = failPutAt('head', 'forced-abort')
      await expect(store.putMany([...many, { key: 'head', value: bytes(1) }])).rejects.toThrow('forced-abort')
      failing.mockRestore()
      expect(await store.keys()).toEqual([])
      expect(await store.get(body(1).key)).toBeNull()
      expect(await store.conditionalBatch({ key: 'head', expected: null }, [...many, { key: 'head', value: bytes(1) }])).toBe(true)
      expect((await store.keys()).length).toBe(17)
    } finally { await store.close() }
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
      const tableKeys = reads.mock.calls.map(([k]) => k).filter(k => k !== 'cas-generation' && k !== 'pack-removals')
      expect(tableKeys).toEqual(['ls/log1/f/os/fact1'])
    } finally { await store.close() }
  })

  it('reads begin without waiting for each other, after the writes asked for before them, and closing waits for them', async () => {
    const store = await IndexedDbBytesStore.open('side-by-side'), keys = ['a', 'b', 'c'].map(c => casKey(c))
    const begun = vi.spyOn(FakeDatabase.prototype, 'transaction')
    const written = store.putMany(keys.map((key, i) => ({ key, value: bytes(i) })))
    const reads = keys.map(key => store.getMany([key]))
    await written
    // Nothing answered yet
    await Promise.resolve().then(() => undefined)
    expect(begun.mock.calls.length).toBe(1 + keys.length)
    const closed = store.close()
    expect(await Promise.all(reads)).toEqual([[bytes(0)], [bytes(1)], [bytes(2)]])
    await closed
    await expect(store.getMany(keys)).rejects.toThrow('INDEXEDDB_STORE_CLOSED')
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
      // With a condition there is a limit, as in every store
      const many = Array.from({ length: store.conditionalBatchLimit + 1 }, (_, i) => ({ key: `more/${i}`, value: null }))
      await expect(store.conditionalBatch({ key: 'old', expected: null }, many)).rejects.toThrow('BYTES_STORE_BATCH_LIMIT')
    } finally { await store.close() }
  })

  it('serializes writes after in-flight concurrent getMany reads and serves cached getMany hits under Web Locks', async () => {
    const locks = fakeLocks()
    vi.stubGlobal('navigator', { locks })
    const store = await IndexedDbBytesStore.open('rw-barrier-and-cache')
    try {
      const keys = ['a', 'b', 'c', 'd'].map(c => casKey(c))
      await store.putMany(keys.map((key, i) => ({ key, value: bytes(i + 1) })))
      // Concurrent getMany followed immediately by a repacking write must never race on #places/#synced
      const r1 = store.getMany(keys.slice(0, 2))
      const r2 = store.getMany(keys.slice(2, 4))
      const w = store.putMany(keys.map((key, i) => ({ key, value: bytes(i + 10) })))
      expect(await Promise.all([r1, r2])).toEqual([[bytes(1), bytes(2)], [bytes(3), bytes(4)]])
      await w
      // Cold getMany populates the 32 MiB cache under a shared lease; immediate repeat hits cache with 0 transactions
      expect(await store.getMany(keys)).toEqual([bytes(10), bytes(11), bytes(12), bytes(13)])
      const txSpy = vi.spyOn(FakeDatabase.prototype, 'transaction')
      expect(await store.getMany(keys)).toEqual([bytes(10), bytes(11), bytes(12), bytes(13)])
      expect(txSpy).not.toHaveBeenCalled()
      // Across a fresh macrotask lease, getMany validates casGen alone and serves cached bodies without re-reading them
      await new Promise(resolve => setTimeout(resolve, 10))
      const gets = vi.spyOn(FakeObjectStore.prototype, 'get')
      expect(await store.getMany(keys)).toEqual([bytes(10), bytes(11), bytes(12), bytes(13)])
      expect(gets.mock.calls.filter(([k]) => k !== 'cas-generation' && k !== 'pack-removals')).toEqual([])
      // Concurrent get() and getMany() share the lease and still observe writes from another handle
      const other = await IndexedDbBytesStore.open('rw-barrier-and-cache')
      try {
        await other.put(keys[0]!, bytes(99))
        await new Promise(resolve => setTimeout(resolve, 10))
        const [single, batch] = await Promise.all([store.get(keys[0]!), store.getMany(keys)])
        expect(single).toEqual(bytes(99))
        expect(batch).toEqual([bytes(99), bytes(11), bytes(12), bytes(13)])
      } finally { await other.close() }
    } finally { await store.close() }
  })

})
