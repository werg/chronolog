import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from './bytes-store.js'
import { ContentAddressedStore, computeCasHash } from './cas.js'

describe('ContentAddressedStore', () => {
  it('stores and verifies explicit-link DAG nodes with public/private partition isolation', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })

    const leafPub = await cas.put(new TextEncoder().encode('public-module'), [], 'public')
    const leafPriv = await cas.put(new TextEncoder().encode('private-page'), [], 'private')
    const rootPriv = await cas.put(new TextEncoder().encode('root'), [leafPub, leafPriv], 'private')

    expect(leafPub).toBe(computeCasHash(new TextEncoder().encode('public-module')))
    expect(cas.getSync(leafPub, 'public')?.bytes).toEqual(new TextEncoder().encode('public-module'))
    expect(cas.getSync(leafPriv, 'public')).toBeNull()
    expect(await cas.get(leafPriv, 'public')).toBeNull()
    expect(cas.getSync(leafPriv, 'private')?.bytes).toEqual(new TextEncoder().encode('private-page'))
    expect(cas.getSync(rootPriv, 'any')?.links).toEqual([leafPub, leafPriv].sort())
  })

  it('indexes persisted keys without values and pages a faulted tree in with its descendants', async () => {
    const store = new MemoryBytesStore()
    const writer = new ContentAddressedStore({ store })
    const enc = (s: string) => new TextEncoder().encode(s)
    const leaves = await Promise.all(Array.from({ length: 40 }, (_, i) => writer.put(enc(`page-${i}`), [], 'private')))
    const mids = await Promise.all([0, 1, 2, 3].map(i => writer.put(enc(`mid-${i}`), leaves.slice(i * 10, i * 10 + 10), 'private')))
    const root = await writer.put(enc('root'), mids, 'private')
    const pub = await writer.put(enc('module'), [], 'public')

    let reads = 0
    const counting = { ...store, get: async (k: string) => { reads++; return store.get(k) }, keys: (p?: string) => store.keys(p), put: store.put.bind(store) }
    const cas = new ContentAddressedStore({ store: counting })
    for (const key of await store.keys('cas/')) expect(cas.indexPersistedKey(key)).toBe(true)
    expect(cas.indexPersistedKey('v2/log/genesis')).toBe(false)
    expect(reads).toBe(0)
    // Known (on disk) but not in RAM: a synchronous reader faults, then the fault brings the subtree.
    expect(cas.hasSync(root, 'private')).toBe(true)
    expect(cas.hasSync(pub, 'public')).toBe(true)
    expect(cas.hasSync(pub, 'private')).toBe(false)
    expect(cas.getSync(root, 'private')).toBeNull()
    expect(await cas.ensureLoaded(root, 'private')).toBe(true)
    for (const h of [root, ...mids, ...leaves]) expect(cas.getSync(h, 'private')?.bytes).toBeDefined()
    expect(cas.getSync(leaves[7]!, 'private')?.bytes).toEqual(enc('page-7'))
    // Partition isolation holds for prefetched nodes too.
    expect(await cas.ensureLoaded(pub, 'private')).toBe(false)
    expect(await cas.ensureLoaded(pub, 'public')).toBe(true)
  })

  it('persists a node staged while the only open batch is flushing, whatever other batches do', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const first = cas.beginBatch()
    cas.putSync(new Uint8Array([1]), [], 'private')
    const flushing = cas.flushBatch(first)
    // A session's provisional fold writes while the only open batch is flushing
    const loose = cas.putSync(new Uint8Array([2]), [], 'private')
    await flushing
    expect(cas.getSync(loose, 'private')?.bytes).toEqual(new Uint8Array([2]))
    // An unrelated batch that copied it and rolls back does not drop it
    cas.rollbackBatch(cas.beginBatch())
    expect(cas.getSync(loose, 'private')?.bytes).toEqual(new Uint8Array([2]))
    await cas.looseSettled
    const reloaded = new ContentAddressedStore({ store })
    await reloaded.preload()
    expect((await reloaded.get(loose, 'private'))?.bytes).toEqual(new Uint8Array([2]))
  })

  it('stages async puts only by explicit request, preserving concurrent ordinary write durability', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const batch = cas.beginBatch()
    const staged = await cas.put(new Uint8Array([1]), [], 'private', { staged: true })
    const durable = await cas.put(new Uint8Array([2]), [], 'public')
    const reader = new ContentAddressedStore({ store })
    expect(await reader.get(staged, 'any')).toBeNull()
    expect((await reader.get(durable, 'public'))?.bytes).toEqual(new Uint8Array([2]))
    expect(cas.getSync(staged, 'private')?.bytes).toEqual(new Uint8Array([1]))
    expect(cas.getSync(staged, 'public')).toBeNull()
    cas.rollbackBatch(batch)
    expect(await cas.get(staged, 'any')).toBeNull()
    expect((await cas.get(durable, 'public'))?.bytes).toEqual(new Uint8Array([2]))
    // The same opt-in outside a batch persists before returning.
    const outside = await cas.put(new Uint8Array([3]), [], 'private', { staged: true })
    expect((await reader.get(outside, 'private'))?.bytes).toEqual(new Uint8Array([3]))
  })

  it('bounds the in-memory read cache by bytes, evicting least recently used nodes to the store', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore(), maxCacheBytes: 200_000 })
    const hashes: string[] = []
    for (let i = 0; i < 20; i++) hashes.push(await cas.put(new Uint8Array(30_000).fill(i), [], 'private'))
    expect(cas.cacheBytes).toBeLessThanOrEqual(200_000)
    expect(cas.cacheBytes).toBeGreaterThan(0)
    // The oldest node left RAM but not the store: sync reads miss, async reads reload it.
    expect(cas.getSync(hashes[0]!)).toBeNull()
    expect(cas.hasSync(hashes[0]!)).toBe(true)
    expect((await cas.get(hashes[0]!))?.bytes[0]).toBe(0)
    expect(cas.getSync(hashes[19]!)?.bytes[0]).toBe(19)
    expect(cas.cacheBytes).toBeLessThanOrEqual(200_000)
  })

  it('stores what a large write was given when it was called, whatever the caller writes into its buffer after', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const buffer = new Uint8Array(200_000).fill(7), expected = computeCasHash(buffer.slice())
    const written = cas.put(buffer, [], 'private')
    buffer.fill(9)
    expect(await written).toBe(expected)
    expect((await cas.get(expected, 'private'))?.bytes).toEqual(new Uint8Array(200_000).fill(7))
  })

  it('counts bytes written; spareRecent GC keeps nodes written since the previous collection for one more round', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    cas.trackRecentWrites()
    const enc = (text: string): Uint8Array => new TextEncoder().encode(text)
    const live = await cas.put(enc('live'))
    const old = await cas.put(enc('old garbage'))
    expect(cas.bytesWritten).toBeGreaterThan(0)
    // Everything was written since tracking began: a spareRecent collection keeps it all...
    expect(await cas.collectGarbage([live], { spareRecent: true })).toEqual({ kept: 1, deleted: 0 })
    const fresh = await cas.put(enc('pulled before its op commits'))
    // ...and the next one deletes only what was already unreferenced at the previous one.
    expect((await cas.collectGarbage([live], { spareRecent: true })).deleted).toBe(1)
    expect(await cas.get(old)).toBeNull()
    expect(await cas.get(fresh)).not.toBeNull()
    // A plain collection deletes every unreferenced node.
    expect((await cas.collectGarbage([live])).deleted).toBe(1)
    expect(await cas.get(live)).not.toBeNull()
  })

  it('explicit deletion ignores recent-write grace while respecting durable graph owners', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    cas.trackRecentWrites()
    const unowned = await cas.put(new TextEncoder().encode('discard now'), [], 'public')
    const leaf = await cas.put(new TextEncoder().encode('held child'), [], 'public')
    const root = await cas.put(new TextEncoder().encode('held root'), [leaf], 'public')
    const owner = await cas.retention.createOwner({ label: 'other-log', roots: [root] })
    expect(await cas.deleteNodes([unowned, leaf, root], 'public')).toBe(1)
    expect(await cas.get(unowned, 'public')).toBeNull()
    expect(await cas.get(leaf, 'public')).not.toBeNull()
    expect(await cas.get(root, 'public')).not.toBeNull()
    await cas.retention.commit({ owners: [{ owner: owner.owner, release: true }] })
    expect(await cas.deleteNodes([leaf, root], 'public')).toBe(2)
    expect(await cas.get(root, 'public')).toBeNull()
  })
})

describe('trees that are here whole', () => {
  const count = (store: MemoryBytesStore) => {
    const read: string[] = [], get = store.get.bind(store)
    store.get = key => { if (key.startsWith('cas/pub/')) read.push(key); return get(key) }
    return read
  }
  const tree = async (cas: ContentAddressedStore, seed: number) => {
    const leaves: string[] = []
    for (let i = 0; i < 20; i++) leaves.push(await cas.put(Uint8Array.of(seed, i), [], 'public'))
    const mid = await cas.put(Uint8Array.of(seed, 100), leaves.slice(0, 10), 'public')
    return { leaves, mid, root: await cas.put(Uint8Array.of(seed, 200), [mid, ...leaves.slice(10)], 'public') }
  }

  it('are known as they are stored from the leaves up, also to the next page, which reads none of their nodes', async () => {
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store }), { root, mid } = await tree(cas, 1)
    expect([cas.isWhole(root), cas.isWhole(mid)]).toEqual([true, true])
    // One whose link isn't here isn't
    expect(cas.isWhole(await cas.put(Uint8Array.of(9), [root, 'ab'.repeat(32)], 'public'))).toBe(false)
    await cas.keepWhole(1)
    const next = new ContentAddressedStore({ store }), read = count(store)
    expect(next.isWhole(root)).toBe(false)
    await next.loadWhole()
    expect([next.isWhole(root), next.isWhole(mid), read]).toEqual([true, true, []])
  })

  it('are looked at again after a deletion elsewhere, and those that a collection found reachable stay known', async () => {
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store }), kept = await tree(cas, 1), lost = await tree(cas, 2)
    await cas.keepWhole(1)
    await cas.retention.commit({ owners: [{ owner: 'app', roots: [kept.root] }] })
    const other = new ContentAddressedStore({ store })
    expect(await other.deleteNodes([lost.leaves[0]!], 'public')).toBe(1)
    await cas.observeSweeps()
    expect(cas.isWhole(lost.root)).toBe(false)
    const next = new ContentAddressedStore({ store })
    await next.loadWhole()
    expect([next.isWhole(kept.root), next.isWhole(lost.root), next.isWhole(lost.mid)]).toEqual([true, false, false])
  })

  it('say nothing of a batch that was given up', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), batch = cas.beginBatch(), since = cas.readCacheIdentity
    const leaf = cas.putSync(Uint8Array.of(1), [], 'public'), root = cas.putSync(Uint8Array.of(2), [leaf], 'public')
    cas.noteWhole([root], since)
    expect(cas.isWhole(root)).toBe(true)
    cas.rollbackBatch(batch)
    cas.noteWhole([root], since)
    expect(cas.isWhole(root)).toBe(false)
  })
})

describe('immutable CAS read budgets and visibility', () => {
  it('uses one store read for concurrent cold callers and returns isolated bytes', async () => {
    const store = new MemoryBytesStore()
    const hash = await new ContentAddressedStore({ store }).put(new Uint8Array([9]), [], 'public')
    const get = store.get.bind(store)
    let reads = 0
    store.get = async key => { reads++; return get(key) }
    const reopened = new ContentAddressedStore({ store })
    const [first, second, raw] = await Promise.all([reopened.get(hash, 'public'), reopened.get(hash, 'public'), reopened.getRaw(hash, 'public')])
    expect(reads).toBe(1)
    first!.bytes[0] = 4
    raw!.fill(0)
    expect(second!.bytes[0]).toBe(9)
    expect(reopened.getSync(hash, 'public')!.bytes[0]).toBe(9)
    expect(await reopened.get(hash, 'private')).toBeNull()
  })

  it('shares failures only while pending and retries after a storage fault', async () => {
    const store = new MemoryBytesStore()
    const hash = await new ContentAddressedStore({ store }).put(new Uint8Array([1]), [], 'public')
    const cas = new ContentAddressedStore({ store })
    const get = store.get.bind(store)
    let reads = 0
    store.get = async key => { if (++reads === 1) throw Error('offline'); return get(key) }
    const results = await Promise.allSettled([cas.get(hash, 'public'), cas.getRaw(hash, 'public')])
    expect(results.map(r => r.status)).toEqual(['rejected', 'rejected'])
    expect((await cas.get(hash, 'public'))?.bytes[0]).toBe(1)
    expect(reads).toBe(2)
  })

  it('agrees with a reopened reader after rollback, filtered publication and collection', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const rollback = cas.beginBatch()
    const gone = cas.putSync(new Uint8Array([1]), [], 'public')
    expect(await cas.getRaw(gone, 'public')).not.toBeNull()
    cas.rollbackBatch(rollback)
    const batch = cas.beginBatch()
    const keep = cas.putSync(new Uint8Array([2]), [], 'public')
    const skip = cas.putSync(new Uint8Array([3]), [], 'public')
    expect(await cas.getRaw(skip, 'public')).not.toBeNull()
    await cas.flushBatch(batch, { keepHashes: new Set([keep]) })
    const compare = async (expected: (number | null)[]) => {
      for (const reader of [cas, new ContentAddressedStore({ store })]) {
        expect(await Promise.all([gone, keep, skip].map(async h => (await reader.get(h, 'public'))?.bytes[0] ?? null))).toEqual(expected)
      }
    }
    await compare([null, 2, null])
    await cas.collectGarbage([])
    await compare([null, null, null])
  })

  it('batches cold reads through store.getMany in <=128-key chunks for getMany, getRawMany, and ensureLoadedMany', async () => {
    const backing = new MemoryBytesStore()
    const writer = new ContentAddressedStore({ store: backing })
    const pubHashes: string[] = []
    for (let i = 0; i < 140; i++) {
      pubHashes.push(await writer.put(new Uint8Array([i & 0xff, (i >> 8) & 0xff]), [], 'public'))
    }
    const privHash = await writer.put(new Uint8Array([0xfe, 0xed]), [], 'private')

    const batchSizes: number[] = []
    let singleGets = 0
    const spyStore: typeof backing = Object.assign(Object.create(Object.getPrototypeOf(backing)), backing, {
      get: async (key: string) => { singleGets++; return backing.get(key) },
      getMany: async (keys: readonly string[]) => {
        if (keys.length > 128) throw new Error('BYTES_STORE_BATCH_LIMIT')
        batchSizes.push(keys.length)
        return Promise.all(keys.map(k => backing.get(k)))
      },
    })

    // 1. getMany chunks 140 cold hashes into [128, 12] with zero single get() calls.
    const reader1 = new ContentAddressedStore({ store: spyStore, maxCacheBytes: 1024 * 1024 })
    const nodes = await reader1.getMany(pubHashes, 'public', { cache: false })
    expect(nodes.length).toBe(140)
    expect(nodes[0]?.bytes).toEqual(new Uint8Array([0, 0]))
    expect(nodes[139]?.bytes).toEqual(new Uint8Array([139, 0]))
    expect(singleGets).toBe(0)
    expect(batchSizes).toEqual([128, 12])

    // 2. getRawMany respects partitions and batches cold misses via store.getMany.
    batchSizes.length = 0
    const reader2 = new ContentAddressedStore({ store: spyStore })
    const raws = await reader2.getRawMany([
      { hash: pubHashes[0]!, partition: 'public' },
      { hash: privHash, partition: 'public' },
      { hash: privHash, partition: 'any' },
      { hash: pubHashes[1]!, partition: 'any' },
    ])
    expect(raws[0]).not.toBeNull()
    expect(raws[1]).toBeNull()
    expect(raws[2]).not.toBeNull()
    expect(raws[3]).not.toBeNull()
    expect(singleGets).toBe(0)
    expect(batchSizes).toEqual([3, 1])

    // 3. ensureLoadedMany faults all missing nodes in batched store.getMany calls and retains them.
    batchSizes.length = 0
    const reader3 = new ContentAddressedStore({ store: spyStore })
    const release = reader3.retainReads()
    try {
      const ok = await reader3.ensureLoadedMany([pubHashes[5]!, pubHashes[6]!, 'not-a-hash'], 'public')
      expect(ok).toEqual([true, true, false])
      expect(reader3.getSyncView(pubHashes[5]!, 'public')?.bytes).toEqual(new Uint8Array([5, 0]))
      expect(reader3.getSyncView(pubHashes[6]!, 'public')?.bytes).toEqual(new Uint8Array([6, 0]))
      expect(singleGets).toBe(0)
      expect(batchSizes).toEqual([2])
    } finally {
      release()
    }

    // 4. Corrupt stored bytes still throw CAS_CORRUPT on batched reads.
    await backing.put(`cas/pub/${pubHashes[10]!}`, new Uint8Array([1, 2, 3, 4]))
    const reader4 = new ContentAddressedStore({ store: spyStore })
    await expect(reader4.getMany([pubHashes[9]!, pubHashes[10]!], 'public')).rejects.toThrow(`CAS_CORRUPT: ${pubHashes[10]!}`)
    await expect(reader4.getRawMany([{ hash: pubHashes[10]!, partition: 'public' }])).rejects.toThrow(`CAS_CORRUPT: ${pubHashes[10]!}`)
  })
})

describe('ContentAddressedStore.hydrateTree retained bound', () => {
  // A Python image with pip and the numpy/OpenBLAS wheels is past 128 MiB. A WASI run restarts on
  // every node it misses, so a tree it cannot hold whole made `%pip install numpy` fault per node
  // until it ran out of attempts (WASI_PROC_V3_MAX_ATTEMPTS_EXCEEDED).
  const MiB = 1024 * 1024
  const tree = async (cas: ContentAddressedStore): Promise<{ root: string; leaves: string[] }> => {
    const leaves: string[] = []
    for (let i = 0; i < 80; i++) {
      const bytes = new Uint8Array(2 * MiB).fill(i + 1)
      leaves.push(await cas.put(bytes, [], 'public'))
    }
    return { root: await cas.put(new TextEncoder().encode('image'), leaves, 'public'), leaves }
  }

  it('holds a whole 160 MiB tree under the default bound, and refuses it past an explicit smaller one', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const { root, leaves } = await tree(cas)
    const release = cas.retainReads({ wholeTrees: true })
    try {
      expect(await cas.hydrateTree(root, 'public')).toBe(true)
      expect(leaves.every(leaf => cas.hasLoadedSync(leaf, 'public'))).toBe(true)
    } finally { release() }

    const bounded = new ContentAddressedStore({ store: new MemoryBytesStore(), maxRetainedBytes: 128 * MiB })
    const small = await tree(bounded)
    const releaseBounded = bounded.retainReads({ wholeTrees: true })
    try {
      expect(await bounded.hydrateTree(small.root, 'public')).toBe(false)
    } finally { releaseBounded() }
  })

  it('reads ahead up to the bytes asked for, and never past half of the bound', async () => {
    const store = new MemoryBytesStore(), full = new ContentAddressedStore({ store })
    const { root, leaves } = await tree(full)
    const cas = new ContentAddressedStore({ store, maxCacheBytes: MiB, maxRetainedBytes: 64 * MiB })
    expect(await cas.readAhead([root], 'public', 8 * MiB), 'nobody reads').toBe(0)
    const release = cas.retainReads({ wholeTrees: true })
    try {
      const absent = 'ab'.repeat(32)
      const first = await cas.readAhead([absent, leaves[0]!, leaves[0]!], 'public', 8 * MiB)
      expect(first).toBe(2 * MiB)
      expect(cas.hasLoadedSync(leaves[0]!, 'public')).toBe(true)
      expect(await cas.readAhead([absent], 'public', 8 * MiB)).toBe(0)
      await cas.readAhead([root], 'public', 1024 * MiB)
      // The other half stays free for what the reader asks for
      expect(await cas.readAhead([root], 'public', 1024 * MiB)).toBe(0)
      expect(await cas.ensureLoaded(leaves[79]!, 'public', { prefetch: false })).toBe(true)
      expect(cas.hasLoadedSync(leaves[79]!, 'public')).toBe(true)
    } finally { release() }
  })

  it('asks the store for no more than the bytes pay for where it holds nothing', async () => {
    const store = new MemoryBytesStore(), asked: string[] = [], get = store.get.bind(store)
    store.get = key => { asked.push(key); return get(key) }
    const cas = new ContentAddressedStore({ store, maxCacheBytes: MiB, maxRetainedBytes: 64 * MiB })
    // A library of files that this device never fetched
    const absent = Array.from({ length: 4096 }, (_, i) => i.toString(16).padStart(64, '0'))
    const release = cas.retainReads({ wholeTrees: true })
    try {
      expect(await cas.readAhead(absent, 'public', 256 * 1024)).toBe(0)
      // 256 KiB pays for 256 such lookups, each one a key of the store
      expect(new Set(asked).size).toBe(256)
    } finally { release() }
  })

  /** A tree of `count` leaves of `size` bytes in a new store, and a reader that counts what it reads of it. */
  const stored = async (count: number, size: number, options: { readonly maxCacheBytes?: number } = {}) => {
    const store = new MemoryBytesStore()
    const writer = new ContentAddressedStore({ store })
    const leaves: string[] = []
    for (let i = 0; i < count; i++) leaves.push(await writer.put(new Uint8Array(size).fill(i + 1), [], 'public'))
    const root = await writer.put(new TextEncoder().encode('package'), leaves, 'public')
    let reads = 0
    const counting = new Proxy(store, { get(target, key) {
      const value: unknown = Reflect.get(target, key, target)
      if (typeof value !== 'function') return value
      return (...args: unknown[]) => {
        if (key === 'get') reads++
        if (key === 'getMany') reads += (args[0] as readonly string[]).length
        return Reflect.apply(value, target, args) as unknown
      }
    } })
    const reader = new ContentAddressedStore({ store: counting, ...options })
    const run = async (): Promise<number> => {
      const before = reads
      const release = reader.retainReads({ wholeTrees: true })
      try {
        expect(await reader.hydrateTree(root, 'public')).toBe(true)
        expect(leaves.map(leaf => reader.getSync(leaf, 'public')?.bytes[0])).toEqual(leaves.map((_, i) => i + 1))
      } finally { release() }
      return reads - before
    }
    return { reader, leaves, run, store }
  }

  it('a second run of a program finds the tree the first one read in memory, within the cache bound', async () => {
    const { reader, run } = await stored(40, MiB)
    expect(await run()).toBe(41)
    expect(await run()).toBe(0)
    expect(reader.cacheBytes).toBeLessThanOrEqual(64 * MiB)
  })

  it('of a tree larger than the cache, the smallest nodes stay in memory, and half of what the cache held', async () => {
    const { reader, run, store } = await stored(40, MiB, { maxCacheBytes: 8 * MiB })
    const writer = new ContentAddressedStore({ store })
    const put = async (count: number, size: number, fill: number) => Promise.all(Array.from({ length: count }, (_, i) => writer.put(new Uint8Array(size).fill(fill + i), [], 'public')))
    const small = await put(20, 1024, 100), before = await put(3, MiB, 200)
    await reader.getMany(before, 'public')
    const release = reader.retainReads({ wholeTrees: true })
    await run()
    await reader.ensureLoadedMany(small, 'public')
    release()
    expect(small.every(hash => reader.hasLoadedSync(hash, 'public'))).toBe(true)
    expect(before.every(hash => reader.hasLoadedSync(hash, 'public'))).toBe(true)
    // The root and three of the forty large leaves are in memory: the rest is read again
    expect(await run()).toBe(37)
    expect(reader.cacheBytes).toBeLessThanOrEqual(8 * MiB)
  })

  it('a store that is slow to answer is asked for four batches at once, and their nodes come in the order asked for', async () => {
    const store = new MemoryBytesStore(), writer = new ContentAddressedStore({ store })
    const hashes = await Promise.all(Array.from({ length: 1000 }, (_, i) => writer.put(new TextEncoder().encode(`node ${i}`), [], 'public')))
    let under = 0, most = 0, batches = 0
    const slow = Object.assign(Object.create(store) as MemoryBytesStore, { getMany: async (keys: readonly string[]) => {
      most = Math.max(most, under += 1)
      // The first to be asked is the last to answer
      await new Promise(resolve => setTimeout(resolve, 20 - 2 * batches++))
      under -= 1
      return Promise.all(keys.map(key => store.get(key)))
    } })
    const text = (nodes: readonly ({ readonly bytes: Uint8Array } | null)[]) => nodes.map(node => node === null ? null : new TextDecoder().decode(node.bytes))
    const absent = 'f'.repeat(64), asked = [...hashes.slice(0, 500), absent, ...hashes.slice(500)]
    const wanted = [...Array.from({ length: 500 }, (_, i) => `node ${i}`), null, ...Array.from({ length: 500 }, (_, i) => `node ${500 + i}`)]
    expect(text(await new ContentAddressedStore({ store: slow }).getMany(asked, 'public'))).toEqual(wanted)
    expect([batches, most]).toEqual([8, 4])
    batches = 0
    const stored = await new ContentAddressedStore({ store: slow }).getStoredMany(asked.map(hash => ({ hash, partition: 'public' as const })))
    expect(stored.map(body => body !== null)).toEqual(wanted.map(node => node !== null))
    expect([batches, most]).toEqual([8, 4])
  })

  it('content deleted while a reader held it is not in the cache after it', async () => {
    const { reader, leaves, run } = await stored(4, 1024)
    const release = reader.retainReads({ wholeTrees: true })
    await run()
    await reader.deleteNodes([leaves[1]!], 'public')
    release()
    expect(reader.hasLoadedSync(leaves[1]!, 'public')).toBe(false)
    expect(await reader.get(leaves[1]!, 'public')).toBeNull()
  })
})
