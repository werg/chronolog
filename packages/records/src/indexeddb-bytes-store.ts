import { takeOldest } from '@chronolog/canonical'
import type { BytesStore, BytesStoreCondition, BytesStoreEntry, BytesStoreMutation, BytesStoreWriteOptions } from './bytes-store.js'
import {
  assertRecordKey,
  decodeRecordValueSync,
  encodeRecordValueSync,
  MAX_RECORD_ENVELOPE_BYTES,
  MAX_RECORD_VALUE_BYTES,
} from './record-envelope.js'

const TABLE = 'values'
const META = 'changelog-meta'
/**
 * Content bodies that are written many at a time lie joined in `PACKS`, a few under each number, with one record in
 * `PACK_INDEX` under the same number that says which key has which part. The numbers only grow. An engine under IndexedDB
 * (LevelDB in Chrome) writes records under scattered keys again and again as it sorts them: the 111,000 bodies of one
 * start of a large program, each under its hash, took Chromium 33 to 56 s to store, and 10 to 18 s in packs of 16.
 * A key is found through an index this handle keeps in memory. Larger packs did not store faster, and reading keys that
 * lie in many of them loads that much more. Only content bodies are joined, and every write of one is counted
 * (`cas-generation`): a transaction that asks for none leaves the packs alone, and one that does asks for its values at
 * once, reading the index first only where the count has moved. A page's start makes hundreds of reads one after the
 * other, and each request that waits for another's answer is one more turn of a busy thread.
 */
const PACKS = 'packs'
const PACK_INDEX = 'pack-index'
/** Under it in `META`: how many writes took keys out of packs, which tells a tab to read the whole index again. */
const REMOVALS_KEY = 'pack-removals'
const EVERY = [TABLE, PACKS, PACK_INDEX, META]
/** Fewer bodies than this in one write, or one that is larger, is a record of its own. */
const PACK_MIN_ENTRIES = 8
const PACKED_VALUE_MAX_BYTES = 128 * 1024
const PACK_MAX_ENTRIES = 16
const PACK_MAX_BYTES = 1024 * 1024
/** Bytes of packs kept from reads: what is read together was mostly written together. */
const PACK_CACHE_BYTES = 8 * 1024 * 1024
/** Under it in `META`: how many writes touched content bodies, which tells a tab that its read cache may be behind. */
const GENERATION_KEY = 'cas-generation'
const VERSION = 2
const DEFAULT_READ_CACHE_BYTES = 32 * 1024 * 1024
/**
 * The read cache holds content-addressed bodies only: the content store checks each body against
 * its hash on read, so the cache spares a transaction, never a check.
 */
const CAS_BODY_KEY = /^cas\/(?:pub|priv)\/[0-9a-f]{64}$/u
/** Whether keys that begin with `prefix` can be ones of content bodies, which may lie in packs. */
const reachesBodies = (prefix: string): boolean => 'cas/'.startsWith(prefix) || prefix.startsWith('cas/')

/** What a pack's record in the index holds: its keys, and for the i-th of them the bytes from `at[2i]` to `at[2i+1]`. */
interface PackEntry { readonly keys: readonly string[]; readonly at: Uint32Array }
interface Place { readonly pack: number; readonly from: number; readonly to: number }

/** A change ready to be written: a record of its own (`raw`), or a part of a pack. */
interface Prepared {
  readonly keys: readonly string[]
  readonly own: readonly { readonly key: string; readonly raw: Uint8Array | null }[]
  readonly packs: readonly { readonly entry: PackEntry; readonly data: Uint8Array }[]
}

function prepare(changes: readonly BytesStoreMutation[]): Prepared {
  const keys: string[] = [], seen = new Set<string>(), own: Prepared['own'][number][] = [], joinable: BytesStoreEntry[] = []
  for (const { key, value } of changes) {
    assertRecordKey(key)
    if (value !== null && (!(value instanceof Uint8Array) || value.length > MAX_RECORD_VALUE_BYTES)) throw new Error('BYTES_STORE_VALUE_LIMIT')
    if (seen.has(key)) throw new Error('BYTES_STORE_DUPLICATE_KEY')
    seen.add(key)
    keys.push(key)
    if (value !== null && value.length <= PACKED_VALUE_MAX_BYTES && CAS_BODY_KEY.test(key)) joinable.push({ key, value })
    else own.push({ key, raw: value === null ? null : encodeRecordValueSync(key, value) })
  }
  const packs: Prepared['packs'][number][] = []
  if (joinable.length < PACK_MIN_ENTRIES) {
    for (const { key, value } of joinable) own.push({ key, raw: encodeRecordValueSync(key, value) })
    return { keys, own, packs }
  }
  for (let from = 0; from < joinable.length;) {
    let to = from, bytes = 0
    while (to < joinable.length && to - from < PACK_MAX_ENTRIES && (to === from || bytes + joinable[to]!.value.length <= PACK_MAX_BYTES)) bytes += joinable[to++]!.value.length
    const data = new Uint8Array(bytes), at = new Uint32Array((to - from) * 2), names: string[] = []
    for (let i = 0, offset = 0; i < to - from; i++) {
      const { key, value } = joinable[from + i]!
      data.set(value, offset)
      at[i * 2] = offset
      at[i * 2 + 1] = offset += value.length
      names.push(key)
    }
    packs.push({ entry: { keys: names, at }, data })
    from = to
  }
  return { keys, own, packs }
}

const generationOf = (value: unknown): number => typeof value === 'number' ? value : 0

/** Whether `key` is a content body's, which may lie in a pack. */
const isBody = (key: string): boolean => CAS_BODY_KEY.test(key)
const samePlace = (a: Place | undefined, b: Place | undefined): boolean => a?.pack === b?.pack && a?.from === b?.from && a?.to === b?.to

export interface IndexedDbBytesStoreOpenOptions {
  /** Fail with APPLICATION_DATA_STORAGE_MISSING instead of creating a fresh database. */
  readonly create?: boolean
  /**
   * Bytes of content-addressed bodies (`cas/pub/<hash>`, `cas/priv/<hash>`) this handle keeps from its
   * reads, key overhead included (default 32 MiB); 0 turns the cache off. A cached body is served
   * while this handle holds the store's shared lock, whose taking reads how often bodies were written:
   * any such write since (another tab's too: every writer takes the exclusive lock) empties it.
   */
  readonly readCacheBytes?: number
}

/**
 * Multi-tab ACID IndexedDB BytesStore with configurable durability. A write stores its values and nothing about
 * them: a page on a new device keeps thousands of content nodes before it can show or send anything, and a row
 * beside each would double what it waits for.
 */
export class IndexedDbBytesStore implements BytesStore {
  readonly conditionalBatchLimit = 2048
  readonly packsValues = true
  readonly #database: IDBDatabase
  readonly #locks = globalThis.navigator?.locks
  readonly #lockName: string
  readonly #readCacheBytes: number
  readonly #cache = new Map<string, Uint8Array>()
  #cacheSize = 0
  #cacheGen = -1
  #releaseLease: (() => void) | undefined
  /** Where each packed key lies, as far as the index has been read: up to pack `#indexed`, after `#removals` removals. */
  readonly #places = new Map<string, Place>()
  /** The `cas-generation` at which `#places` was last as the index; -1 before it was read. */
  #synced = -1
  #indexed = 0
  #removals = 0
  readonly #packCache = new Map<number, Uint8Array>()
  #packCacheSize = 0
  #pending: Promise<void> = Promise.resolve()
  #closing: Promise<void> | undefined
  #closed = false
  #invalid: Error | undefined

  private constructor(database: IDBDatabase, name: string, readCacheBytes: number) {
    this.#database = database
    this.#lockName = 'chronolog-data:' + name
    this.#readCacheBytes = readCacheBytes
    database.onversionchange = () => {
      this.#invalid = new Error('INDEXEDDB_STORE_VERSION_CHANGED')
      this.#releaseLease?.()
      this.#clearCache()
      database.close()
    }
  }

  static open(name: string, { create = true, readCacheBytes = DEFAULT_READ_CACHE_BYTES }: IndexedDbBytesStoreOpenOptions = {}): Promise<IndexedDbBytesStore> {
    if (typeof indexedDB === 'undefined') return Promise.reject(new Error('BROWSER_STORAGE_BACKEND_UNSUPPORTED'))
    if (!Number.isSafeInteger(readCacheBytes) || readCacheBytes < 0)
      return Promise.reject(new Error('INDEXEDDB_STORE_OPTIONS_INVALID'))
    return new Promise((resolve, reject) => {
      let blocked = false, missing = false
      const request = indexedDB.open('chronolog-data:' + name, VERSION)
      request.onupgradeneeded = event => {
        if (blocked) { request.transaction?.abort(); return }
        if (!create && event.oldVersion === 0) {
          missing = true
          request.transaction?.abort()
          return
        }
        for (const name of [TABLE, META, PACKS, PACK_INDEX]) {
          if (!request.result.objectStoreNames.contains(name)) request.result.createObjectStore(name, name === PACKS ? { autoIncrement: true } : undefined)
        }
      }
      request.onerror = () => {
        reject(missing ? new Error('APPLICATION_DATA_STORAGE_MISSING') : request.error ?? new Error('INDEXEDDB_STORE_OPEN_FAILED'))
      }
      request.onblocked = () => { blocked = true; reject(new Error('INDEXEDDB_STORE_BLOCKED')) }
      request.onsuccess = () => {
        if (blocked) request.result.close()
        else resolve(new IndexedDbBytesStore(request.result, name, readCacheBytes))
      }
    })
  }

  /** Whether a read of `key` may be cached: a content-addressed body, with the cache on. */
  #cacheable(key: string): boolean {
    return this.#readCacheBytes > 0 && isBody(key)
  }

  #clearCache(): void {
    this.#cache.clear()
    this.#cacheSize = 0
    this.#cacheGen = -1
  }

  #cacheValue(key: string, value: Uint8Array): void {
    const size = value.length + key.length * 2 + 64
    if (size > this.#readCacheBytes) return
    while (this.#cacheSize + size > this.#readCacheBytes) {
      const [oldest, dropped] = takeOldest(this.#cache)!
      this.#cacheSize -= dropped.length + oldest.length * 2 + 64
    }
    this.#cache.set(key, value)
    this.#cacheSize += size
  }

  /**
   * Ask how often bodies had been written and, where that is not what it was when this was called, read what the index
   * has that this handle doesn't. `then` gets the count, and whether the index was read: what `#places` said when this
   * was called no longer holds in `tx` then.
   */
  #sync(tx: IDBTransaction, then: (generation: number, moved: boolean) => void): void {
    const synced = this.#synced, written = tx.objectStore(META).get(GENERATION_KEY)
    written.onsuccess = () => {
      const generation = generationOf(written.result)
      if (generation === synced) { then(generation, false); return }
      const removals = tx.objectStore(META).get(REMOVALS_KEY)
      removals.onsuccess = () => {
        const count = generationOf(removals.result), again = count > this.#removals
        const index = tx.objectStore(PACK_INDEX), range = IDBKeyRange.lowerBound(again ? 0 : this.#indexed, true)
        const numbers = index.getAllKeys(range), entries = index.getAll(range)
        entries.onsuccess = () => {
          // In one go: nothing else looks between forgetting and learning
          if (again && count > this.#removals) { this.#places.clear(); this.#indexed = 0; this.#removals = count }
          const found = entries.result as PackEntry[]
          for (let i = 0; i < found.length; i++) this.#learn(numbers.result[i] as number, found[i]!)
          if (generation > this.#synced) this.#synced = generation
          then(generation, true)
        }
      }
    }
  }

  #learn(pack: number, { keys, at }: PackEntry): void {
    for (let i = 0; i < keys.length; i++) {
      // A later pack has the key's later value
      if ((this.#places.get(keys[i]!)?.pack ?? 0) <= pack) this.#places.set(keys[i]!, { pack, from: at[i * 2]!, to: at[i * 2 + 1]! })
    }
    if (pack > this.#indexed) this.#indexed = pack
  }

  #keepPack(pack: number, data: Uint8Array): void {
    if (this.#packCache.has(pack) || data.length > PACK_CACHE_BYTES) return
    while (this.#packCacheSize + data.length > PACK_CACHE_BYTES) this.#packCacheSize -= takeOldest(this.#packCache)![1].length
    this.#packCache.set(pack, data)
    this.#packCacheSize += data.length
  }

  /** Ask for the values of `keys` in `tx`, where `#places` says they lie. The answer, a copy of each, is there once their requests are. */
  #lookup(tx: IDBTransaction, keys: readonly string[]): () => (Uint8Array | null)[] {
    const packs = new Map<number, () => unknown>()
    const reads = keys.map((key): () => Uint8Array | null => {
      const place = this.#places.get(key)
      if (place === undefined) {
        const request = tx.objectStore(TABLE).get(key)
        return () => {
          const raw: unknown = request.result
          if (raw === undefined) return null
          if (!(raw instanceof Uint8Array) || raw.length > MAX_RECORD_ENVELOPE_BYTES) throw new Error('INDEXEDDB_VALUE_CORRUPT')
          return decodeRecordValueSync(key, raw, 'INDEXEDDB_VALUE_CORRUPT')
        }
      }
      let pack = packs.get(place.pack)
      if (pack === undefined) {
        const cached = this.#packCache.get(place.pack)
        if (cached !== undefined) pack = () => cached
        else {
          const request = tx.objectStore(PACKS).get(place.pack)
          pack = () => request.result as unknown
        }
        packs.set(place.pack, pack)
      }
      const read = pack
      return () => {
        const data = read()
        if (!(data instanceof Uint8Array) || place.to > data.length) throw new Error('INDEXEDDB_VALUE_CORRUPT')
        this.#keepPack(place.pack, data)
        return data.slice(place.from, place.to)
      }
    })
    return () => reads.map(read => read())
  }

  /** The values of `keys`, and, where `bodies` are asked about, how often bodies had been written when they were read. */
  #readKeys(keys: readonly string[], bodies = keys.some(isBody)): Promise<{ casGen: number; values: (Uint8Array | null)[] }> {
    return this.#readTx(bodies ? EVERY : [TABLE], tx => {
      let casGen = 0, values: (() => (Uint8Array | null)[]) | undefined, places: readonly (Place | undefined)[] = []
      if (bodies && this.#synced === -1) {
        // Cold handle: load PACK_INDEX before reading so packed keys are not queried twice in one transaction.
        this.#sync(tx, generation => {
          casGen = generation
          values = this.#lookup(tx, keys)
        })
        return () => ({ casGen, values: values!() })
      }
      if (bodies) this.#sync(tx, (generation, moved) => {
        casGen = generation
        if (moved && keys.some((key, i) => !samePlace(this.#places.get(key), places[i]))) values = this.#lookup(tx, keys)
      })
      // Asked for at once, where the index last had them. The count is answered first: where a key lies elsewhere by now, it is asked for again
      places = keys.map(key => this.#places.get(key))
      values = this.#lookup(tx, keys)
      return () => ({ casGen, values: values!() })
    })
  }

  /** `lease`: the one it was read under. What another tab may have changed since isn't kept. */
  #keepRead(key: string, value: Uint8Array | null, lease = this.#releaseLease): Uint8Array | null {
    if (value === null || lease === undefined || lease !== this.#releaseLease || !this.#cacheable(key)) return value
    this.#cacheValue(key, value)
    return new Uint8Array(value)
  }

  async get(key: string): Promise<Uint8Array | null> {
    assertRecordKey(key)
    return this.#beside(async () => {
      const cacheable = this.#readCacheBytes > 0 && this.#cacheable(key)
      const maybeLease = cacheable && this.#locks ? this.#acquireLease() : undefined
      const lease = typeof maybeLease === 'function' || maybeLease === undefined ? maybeLease : await maybeLease
      if (cacheable && lease !== undefined) {
        this.#leaseUsers++
        clearTimeout(this.#leaseTimer)
        this.#leaseTimer = undefined
        try {
          if (!this.#leaseValidated) {
            // Outside a lease, notifications alone cannot prove that a different tab hasn't modified a CAS key.
            // Read the CAS generation counter in the same transaction as a cold miss; non-CAS writes
            // (facts, outbox, cursors) never bump casGen, so the immutable CAS body cache stays hot.
            const hit = this.#cache.has(key)
            const { casGen, values } = await this.#readKeys(hit ? [] : [key], true)
            if (lease === this.#releaseLease) {
              if (casGen !== this.#cacheGen) this.#clearCache()
              this.#cacheGen = casGen
              this.#leaseValidated = true
            }
            if (!hit) return this.#keepRead(key, values[0]!, lease)
          }
          const cached = this.#cache.get(key)
          if (cached !== undefined) {
            this.#cache.delete(key)
            this.#cache.set(key, cached)
            return cached.slice()
          }
          return this.#keepRead(key, (await this.#readKeys([key])).values[0]!, lease)
        } finally {
          this.#leaseUsers--
          this.#armLeaseRelease(lease)
        }
      }
      const cached = cacheable ? this.#cache.get(key) : undefined
      if (cached !== undefined) {
        this.#cache.delete(key)
        this.#cache.set(key, cached)
        return cached.slice()
      }
      return (await this.#readKeys([key])).values[0]!
    })
  }

  #leaseOpening: Promise<(() => void) | undefined> | undefined
  /** Whether `#cacheGen` was already validated under the current shared lease. */
  #leaseValidated = false
  #leaseUsers = 0
  #leaseTimer: ReturnType<typeof setTimeout> | undefined

  #armLeaseRelease(stop: () => void): void {
    if (this.#releaseLease !== stop || this.#leaseUsers > 0) return
    clearTimeout(this.#leaseTimer)
    this.#leaseTimer = setTimeout(stop, 0)
  }

  #acquireLease(): (() => void) | Promise<(() => void) | undefined> | undefined {
    if (this.#releaseLease !== undefined) return this.#releaseLease
    const locks = this.#locks
    if (!locks) return undefined
    if (this.#leaseOpening !== undefined) return this.#leaseOpening
    const box: { p?: Promise<(() => void) | undefined> } = {}
    const opening = new Promise<(() => void) | undefined>((resolve, reject) => {
      void locks.request(this.#lockName, { mode: 'shared' }, async () => {
        let release!: () => void
        const held = new Promise<void>(r => { release = r })
        const stop = (): void => {
          if (this.#releaseLease === stop) {
            clearTimeout(this.#leaseTimer)
            this.#leaseTimer = undefined
            this.#releaseLease = undefined
            this.#leaseValidated = false
          }
          release()
        }
        this.#releaseLease = stop
        this.#leaseValidated = false
        if (this.#leaseOpening === box.p) this.#leaseOpening = undefined
        resolve(stop)
        await held
        clearTimeout(this.#leaseTimer)
      }).catch(error => {
        if (this.#leaseOpening === box.p) this.#leaseOpening = undefined
        reject(error)
      })
    })
    box.p = opening
    if (this.#releaseLease !== undefined) return this.#releaseLease
    this.#leaseOpening = opening
    return opening
  }

  getMany(keys: readonly string[]): Promise<readonly (Uint8Array | null)[]> {
    const captured = [...keys]
    if (captured.length > 128) return Promise.reject(new Error('BYTES_STORE_BATCH_LIMIT'))
    for (const key of captured) assertRecordKey(key)
    if (captured.length === 0) return Promise.resolve([])
    return this.#beside(async () => {
      const hasCacheable = this.#readCacheBytes > 0 && captured.some(k => this.#cacheable(k))
      const maybeLease = hasCacheable && this.#locks ? this.#acquireLease() : undefined
      const lease = typeof maybeLease === 'function' || maybeLease === undefined ? maybeLease : await maybeLease
      if (hasCacheable && lease !== undefined) {
        this.#leaseUsers++
        clearTimeout(this.#leaseTimer)
        this.#leaseTimer = undefined
        try {
          if (this.#leaseValidated) {
            const missingIndices: number[] = []
            const out: (Uint8Array | null)[] = Array.from({ length: captured.length }, () => null)
            for (let i = 0; i < captured.length; i++) {
              const key = captured[i]!
              const cached = this.#cacheable(key) ? this.#cache.get(key) : undefined
              if (cached !== undefined) {
                this.#cache.delete(key)
                this.#cache.set(key, cached)
                out[i] = new Uint8Array(cached)
              } else {
                missingIndices.push(i)
              }
            }
            if (missingIndices.length === 0) return out
            const { values } = await this.#readKeys(missingIndices.map(i => captured[i]!))
            for (let j = 0; j < missingIndices.length; j++) {
              const idx = missingIndices[j]!
              out[idx] = this.#keepRead(captured[idx]!, values[j]!, lease)
            }
            return out
          }
          // First read under a fresh lease: validate casGen alongside uncached misses only,
          // serving cache hits straight from RAM when casGen has not advanced.
          const cachedIndices: number[] = []
          const missingIndices: number[] = []
          for (let i = 0; i < captured.length; i++) {
            const key = captured[i]!
            if (this.#cacheable(key) && this.#cache.has(key)) cachedIndices.push(i)
            else missingIndices.push(i)
          }
          const { casGen, values: missingValues } = await this.#readKeys(missingIndices.map(i => captured[i]!), true)
          const valid = casGen === this.#cacheGen
          if (lease === this.#releaseLease) {
            if (!valid) this.#clearCache()
            this.#cacheGen = casGen
            this.#leaseValidated = true
          }
          const out: (Uint8Array | null)[] = Array.from({ length: captured.length }, () => null)
          for (let j = 0; j < missingIndices.length; j++) {
            const idx = missingIndices[j]!
            out[idx] = this.#keepRead(captured[idx]!, missingValues[j]!, lease)
          }
          if (cachedIndices.length > 0) {
            const refetchIndices: number[] = []
            for (const idx of cachedIndices) {
              const key = captured[idx]!
              const cached = valid ? this.#cache.get(key) : undefined
              if (cached !== undefined) {
                this.#cache.delete(key)
                this.#cache.set(key, cached)
                out[idx] = new Uint8Array(cached)
              } else {
                refetchIndices.push(idx)
              }
            }
            if (refetchIndices.length > 0) {
              const { values } = await this.#readKeys(refetchIndices.map(i => captured[i]!))
              for (let j = 0; j < refetchIndices.length; j++) {
                const idx = refetchIndices[j]!
                out[idx] = this.#keepRead(captured[idx]!, values[j]!, lease)
              }
            }
          }
          return out
        } finally {
          this.#leaseUsers--
          this.#armLeaseRelease(lease)
        }
      }
      return (await this.#readKeys(captured)).values
    })
  }

  /**
   * Write `prepared` in one transaction, under `condition` if there is one: a key that lies in a pack is taken out of it
   * first, so that the latest write is the one a read finds.
   */
  #write(prepared: Prepared, durability: 'strict' | 'relaxed', condition?: BytesStoreCondition): Promise<boolean> {
    const touchesCas = prepared.keys.some(isBody), bodies = touchesCas || (condition !== undefined && isBody(condition.key))
    let failure: unknown, applied = false, removals = -1, generation = -1
    const added: { pack: number; entry: PackEntry }[] = [], removed: string[] = []
    return this.#writeTx(bodies ? EVERY : [TABLE], durability, tx => {
      const table = tx.objectStore(TABLE)
      const apply = (): void => {
        applied = true
        const out = new Map<number, Set<string>>()
        for (const key of prepared.keys) {
          const place = this.#places.get(key)
          if (place === undefined) continue
          let keys = out.get(place.pack)
          if (keys === undefined) out.set(place.pack, keys = new Set())
          keys.add(key)
          removed.push(key)
        }
        for (const [pack, gone] of out) {
          const index = tx.objectStore(PACK_INDEX), request = index.get(pack)
          request.onsuccess = () => {
            const { keys, at } = request.result as PackEntry, kept = keys.flatMap((key, i) => gone.has(key) ? [] : [i])
            if (kept.length === 0) { index.delete(pack); tx.objectStore(PACKS).delete(pack); return }
            index.put({ keys: kept.map(i => keys[i]!), at: Uint32Array.from(kept.flatMap(i => [at[i * 2]!, at[i * 2 + 1]!])) }, pack)
          }
        }
        if (out.size > 0) {
          const meta = tx.objectStore(META), count = meta.get(REMOVALS_KEY)
          count.onsuccess = () => { removals = generationOf(count.result) + 1; meta.put(removals, REMOVALS_KEY) }
        }
        for (const { key, raw } of prepared.own) {
          if (raw === null) table.delete(key)
          else table.put(raw, key)
        }
        for (const { entry, data } of prepared.packs) {
          for (const key of entry.keys) table.delete(key)
          const request = tx.objectStore(PACKS).put(data)
          request.onsuccess = () => {
            added.push({ pack: request.result as number, entry })
            tx.objectStore(PACK_INDEX).put(entry, request.result)
          }
        }
        if (touchesCas) tx.objectStore(META).put(generation + 1, GENERATION_KEY)
      }
      const begin = (): void => {
        if (condition === undefined) { apply(); return }
        const { key, expected } = condition, current = this.#lookup(tx, [key])
        // Behind the value's own request: requests are answered in the order they were made
        const behind = table.count(key)
        behind.onsuccess = () => {
          try {
            const value = current()[0]!
            if (expected === null ? value !== null : value === null || expected.length !== value.length ||
              !expected.every((byte, index) => byte === value[index])) return
            apply()
          } catch (error) {
            failure = error
            tx.abort()
          }
        }
      }
      if (bodies) this.#sync(tx, at => { generation = at; begin() })
      else begin()
      return () => applied
    }).then(done => {
      // What this write did to the index, once it is there to be read. Where another write removed keys meanwhile, all is read again
      for (const key of removed) this.#places.delete(key)
      if (removals === this.#removals + 1) this.#removals = removals
      for (const { pack, entry } of added) this.#learn(pack, entry)
      // This write is in the index as this handle has it: its own count does not make it read the index again
      if (done && touchesCas && this.#synced === generation) this.#synced = generation + 1
      return done
    }, error => { throw failure ?? error })
  }

  async put(key: string, input: Uint8Array, options?: BytesStoreWriteOptions): Promise<void> {
    const prepared = prepare([{ key, value: input }])
    return this.#enqueue(async () => { await this.#write(prepared, options?.durability ?? 'relaxed') })
  }

  compareAndSwap(key: string, expected: Uint8Array | null, next: Uint8Array, options?: BytesStoreWriteOptions): Promise<boolean> {
    if (!(next instanceof Uint8Array)) return Promise.reject(new Error('BYTES_STORE_VALUE_TOO_LARGE'))
    return this.conditionalBatch({ key, expected }, [{ key, value: next }], options)
  }

  async conditionalBatch(condition: BytesStoreCondition | null, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
    const key = condition?.key, expected = condition?.expected ?? null
    if (key !== undefined) assertRecordKey(key)
    if (expected !== null && !(expected instanceof Uint8Array)) throw new Error('BYTES_STORE_COMPARE_INVALID')
    if (condition !== null && changes.length > this.conditionalBatchLimit) throw new Error('BYTES_STORE_BATCH_LIMIT')
    const prepared = prepare(changes), before = condition === null ? undefined : { key: condition.key, expected }
    return this.#enqueue(() => this.#write(prepared, options?.durability ?? 'relaxed', before))
  }

  async putMany(entries: readonly BytesStoreEntry[], options?: BytesStoreWriteOptions): Promise<void> {
    if (entries.length === 0) return
    if (entries.length > 128) return Promise.reject(new Error('BYTES_STORE_BATCH_LIMIT'))
    // The last value given for a key is the one that is stored
    const prepared = prepare([...new Map(entries.map(entry => [entry.key, entry])).values()])
    return this.#enqueue(async () => { await this.#write(prepared, options?.durability ?? 'relaxed') })
  }

  async delete(key: string, options?: BytesStoreWriteOptions): Promise<void> {
    const prepared = prepare([{ key, value: null }])
    return this.#enqueue(async () => { await this.#write(prepared, options?.durability ?? 'relaxed') })
  }

  async deleteMany(keys: readonly string[], options?: BytesStoreWriteOptions): Promise<void> {
    if (keys.length === 0) return
    const unique = [...new Set(keys)]
    for (const key of unique) assertRecordKey(key)
    const durability = options?.durability ?? 'relaxed'
    return this.#enqueue(async () => {
      for (let i = 0; i < unique.length; i += 128) await this.#write(prepare(unique.slice(i, i + 128).map(key => ({ key, value: null }))), durability)
    })
  }

  /** Sorted keys starting with `prefix` (`getAllKeys` over the key range: values are never read). */
  keys(prefix = ''): Promise<readonly string[]> {
    return this.#enqueue(() => this.#listKeys(prefix))
  }

  #listKeys(prefix: string): Promise<string[]> {
    const bodies = reachesBodies(prefix)
    return this.#readTx(bodies ? EVERY : [TABLE], tx => {
      const table = tx.objectStore(TABLE)
      const request = prefix.length === 0 ? table.getAllKeys() : table.getAllKeys(IDBKeyRange.bound(prefix, prefix + '\uffff', false, true))
      let packed: string[] = []
      if (bodies) this.#sync(tx, () => { packed = [...this.#places.keys()].filter(key => key.startsWith(prefix)) })
      return () => {
        const own = (request.result as unknown[]).filter((key): key is string => typeof key === 'string')
        return packed.length === 0 ? own : [...new Set([...own, ...packed])].sort((a, b) => a < b ? -1 : a > b ? 1 : 0)
      }
    })
  }

  async *iteratePrefix(prefix: string, options?: { readonly after?: string }): AsyncIterable<BytesStoreEntry> {
    const upper = prefix + '\uffff'
    let after: string | undefined = options?.after !== undefined && options.after >= prefix ? options.after : undefined
    if (after !== undefined && after >= upper) return
    if (reachesBodies(prefix)) {
      // Some of them lie in packs: take the keys first, then their values
      const keys = (await this.keys(prefix)).filter(key => after === undefined || key > after)
      for (let i = 0; i < keys.length; i += 128) {
        const chunk = keys.slice(i, i + 128), { values } = await this.#enqueue(() => this.#readKeys(chunk))
        for (let j = 0; j < chunk.length; j++) if (values[j] !== null) yield { key: chunk[j]!, value: values[j]! }
      }
      return
    }
    for (;;) {
      const items = await this.#enqueue(() => this.#readTable(after === undefined
        ? IDBKeyRange.bound(prefix, upper, false, true)
        : IDBKeyRange.bound(after, upper, true, true)))
      if (items.length === 0) break
      for (const entry of items) {
        after = entry.key
        yield { key: entry.key, value: decodeRecordValueSync(entry.key, entry.value, 'INDEXEDDB_VALUE_CORRUPT') }
      }
    }
  }

  /** The next records of their own in `range`, as they are stored: no more than 1,024 or 8 MiB. */
  #readTable(range: IDBKeyRange | undefined): Promise<{ key: string; value: Uint8Array }[]> {
    return this.#readTx(TABLE, table => {
      const entries: { key: string; value: Uint8Array }[] = []
      let failure: Error | undefined, bytes = 0
      const request = table.openCursor(range)
      request.onsuccess = () => {
        const cursor = request.result
        if (cursor === null) return
        const key = cursor.key, raw: unknown = cursor.value
        if (typeof key !== 'string' || !(raw instanceof Uint8Array) || raw.length > MAX_RECORD_ENVELOPE_BYTES) {
          failure = new Error('INDEXEDDB_VALUE_CORRUPT'); return
        }
        entries.push({ key, value: raw }); bytes += raw.length
        if (entries.length < 1024 && bytes < 8 * 1024 * 1024) cursor.continue()
      }
      return () => { if (failure !== undefined) throw failure; return entries }
    })
  }

  async *iterateEntries(): AsyncIterable<BytesStoreEntry> {
    let release!: () => void, started!: () => void
    const held = new Promise<void>(resolve => { release = resolve }), ready = new Promise<void>(resolve => { started = resolve })
    const owner = this.#enqueue(async () => { started(); await held })
    await Promise.race([ready, owner])
    try {
      // The packed keys, in order, go out between the records of their own
      await this.#readTx(EVERY, tx => { this.#sync(tx, () => undefined); return () => undefined })
      const packed = [...this.#places.keys()].sort((a, b) => a < b ? -1 : a > b ? 1 : 0), shadowed = new Set<string>()
      let next = 0
      const packedBefore = async function* (this: IndexedDbBytesStore, end: string | undefined): AsyncIterable<BytesStoreEntry> {
        while (next < packed.length && (end === undefined || packed[next]! <= end)) {
          const chunk: string[] = []
          while (chunk.length < 128 && next < packed.length && (end === undefined || packed[next]! <= end)) {
            if (packed[next] === end) shadowed.add(packed[next]!)
            chunk.push(packed[next++]!)
          }
          const { values } = await this.#readKeys(chunk)
          for (let i = 0; i < chunk.length; i++) if (values[i] !== null) yield { key: chunk[i]!, value: values[i]! }
        }
      }.bind(this)
      let after: string | undefined
      for (;;) {
        const items = await this.#readTable(after === undefined ? undefined : IDBKeyRange.lowerBound(after, true))
        if (items.length === 0) break
        for (const entry of items) {
          after = entry.key
          yield* packedBefore(entry.key)
          if (!shadowed.delete(entry.key)) yield { key: entry.key, value: decodeRecordValueSync(entry.key, entry.value, 'INDEXEDDB_VALUE_CORRUPT') }
        }
      }
      yield* packedBefore(undefined)
    } finally { release(); await owner }
  }

  async entries(): Promise<readonly BytesStoreEntry[]> {
    const entries: BytesStoreEntry[] = []
    for await (const entry of this.iterateEntries()) entries.push(entry)
    return entries.sort((a, b) => a.key < b.key ? -1 : a.key > b.key ? 1 : 0)
  }

  close(): Promise<void> {
    if (this.#closing !== undefined) return this.#closing
    this.#closed = true
    this.#closing = this.#pending.then(() => Promise.allSettled(this.#reading)).then(async () => {
      this.#releaseLease?.()
      this.#clearCache()
      this.#places.clear()
      this.#packCache.clear()
      this.#database.close()
    })
    return this.#closing
  }

  #enqueue<T>(work: () => Promise<T>): Promise<T> {
    // Capture only reads that were already started before this task was enqueued;
    // reads enqueued after this task wait on `this.#pending` instead.
    const priorReads = this.#reading.size > 0 ? [...this.#reading] : null
    const task = this.#afterPending(priorReads === null ? work : async () => {
      await Promise.allSettled(priorReads)
      return work()
    })
    this.#pending = task.then(() => undefined, () => undefined)
    return task
  }

  #afterPending<T>(work: () => Promise<T>): Promise<T> {
    if (this.#closed) return Promise.reject(new Error('INDEXEDDB_STORE_CLOSED'))
    if (this.#invalid !== undefined) return Promise.reject(this.#invalid)
    return this.#pending.then(() => {
      if (this.#invalid !== undefined) throw this.#invalid
      return work()
    })
  }

  /** The reads under way that nothing waits for but `close`. */
  readonly #reading = new Set<Promise<unknown>>()
  /** Read after what was asked before, and side by side with other reads: a thread that is busy gets to each answer late, and thousands of nodes come in many. */
  #beside<T>(read: () => Promise<T>): Promise<T> {
    const task = this.#afterPending(read), over = (): void => { this.#reading.delete(task) }
    this.#reading.add(task)
    task.then(over, over)
    return task
  }

  #readTx<T>(storeName: string, enqueue: (table: IDBObjectStore) => () => T): Promise<T>
  #readTx<T>(storeNames: readonly string[], enqueue: (tx: IDBTransaction) => () => T): Promise<T>
  #readTx<T>(storeNames: string | readonly string[], enqueue: ((table: IDBObjectStore) => () => T) | ((tx: IDBTransaction) => () => T)): Promise<T> {
    return new Promise((resolve, reject) => {
      let transaction: IDBTransaction
      try { transaction = this.#database.transaction(typeof storeNames === 'string' ? storeNames : [...storeNames], 'readonly') }
      catch (error) { reject(error); return }
      let value: () => T
      try {
        value = typeof storeNames === 'string'
          ? (enqueue as (table: IDBObjectStore) => () => T)(transaction.objectStore(storeNames))
          : (enqueue as (tx: IDBTransaction) => () => T)(transaction)
      }
      catch (error) {
        try { transaction.abort() } catch { /* Preserve the original request failure. */ }
        reject(error); return
      }
      transaction.oncomplete = () => { try { resolve(value()) } catch (error) { reject(error) } }
      transaction.onabort = () => { reject(transaction.error ?? new Error('INDEXEDDB_TRANSACTION_ABORTED')) }
      transaction.onerror = () => { /* The abort event carries the transaction failure. */ }
    })
  }

  #writeTx<T>(storeNames: readonly string[], durability: 'strict' | 'relaxed', enqueue: (tx: IDBTransaction) => () => T): Promise<T> {
    const write = () => this.#commitTx(storeNames, durability, enqueue)
    const locks = this.#locks
    if (!locks || !storeNames.includes(TABLE)) return write()
    // Every writer of values holds the exclusive lock: no tab serves its cache across this commit
    this.#releaseLease?.()
    return new Promise<T>((resolve, reject) => {
      locks.request(this.#lockName, () => write().then(resolve, reject)).catch(reject)
    })
  }

  #commitTx<T>(storeNames: readonly string[], durability: 'strict' | 'relaxed', enqueue: (tx: IDBTransaction) => () => T): Promise<T> {
    return new Promise((resolve, reject) => {
      let transaction: IDBTransaction
      try { transaction = this.#database.transaction([...storeNames], 'readwrite', { durability }) }
      catch (error) { reject(error); return }
      let value: () => T
      try { value = enqueue(transaction) }
      catch (error) {
        try { transaction.abort() } catch { /* Preserve the original request failure. */ }
        reject(error); return
      }
      transaction.oncomplete = () => { try { resolve(value()) } catch (error) { reject(error) } }
      transaction.onabort = () => { reject(transaction.error ?? new Error('INDEXEDDB_TRANSACTION_ABORTED')) }
      transaction.onerror = () => { /* The abort event carries the transaction failure. */ }
    })
  }
}

/** Scratch-only conformance probe; never opens the device's actual database. */
export async function probeIndexedDbBytesStore(): Promise<boolean> {
  if (typeof indexedDB === 'undefined') return false
  const name = 'probe-' + crypto.randomUUID()
  let store: IndexedDbBytesStore | undefined
  try {
    store = await IndexedDbBytesStore.open(name)
    await store.put('probe', Uint8Array.of(0, 255))
    await store.close()
    store = undefined
    const reopened = await IndexedDbBytesStore.open(name)
    store = reopened
    const bytes = await reopened.get('probe')
    if (bytes?.length !== 2 || bytes[0] !== 0 || bytes[1] !== 255) throw new Error('INDEXEDDB_PROBE_FAILED')
    return true
  } finally {
    await store?.close()
    await new Promise<void>((resolve, reject) => {
      const request = indexedDB.deleteDatabase('chronolog-data:' + name)
      request.onsuccess = () => { resolve() }
      request.onerror = () => { reject(request.error ?? new Error('INDEXEDDB_PROBE_CLEANUP_FAILED')) }
      request.onblocked = () => { reject(new Error('INDEXEDDB_PROBE_CLEANUP_BLOCKED')) }
    })
  }
}
