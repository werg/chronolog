import { afterEach, describe, expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import {
  clearObjectStoreCaches,
  createLog,
  createLogIdentity,
  ObjectLog,
  LogService,
  openLogServiceHost,
  signHostRequest,
  type ObjectLogOptions,
  type ObjectLogSnapshot,
  type ObjectStorageBucket,
  type ObjectStoragePutOptions,
} from './log-service.js'
import { LogApplicationSession } from './log-application.js'
import { computeCasHash, encodeCasNode, MemoryBytesStore } from '@chronolog/records'
import { notaryPolicy } from './log-anchors.js'

/** A bucket in memory. `ranges: false`: it answers with whole objects. */
function createMemoryBucket(ranges = true) {
  const objects = new Map<string, { bytes: Uint8Array; etag: string; uploaded: Date }>()
  let seq = 0
  let getCount = 0
  let putCount = 0
  const getKeys: string[] = []
  const bucket: ObjectStorageBucket = {
    async get(key, options) {
      getCount++
      getKeys.push(key)
      const hit = objects.get(key)
      if (!hit) return null
      const copy = options?.range && ranges ? hit.bytes.slice(options.range.offset, options.range.offset + options.range.length) : hit.bytes.slice()
      return {
        etag: hit.etag,
        async arrayBuffer() { return copy.buffer.slice(copy.byteOffset, copy.byteOffset + copy.byteLength) },
        async text() { return new TextDecoder().decode(copy) },
        async json<T>() { return JSON.parse(new TextDecoder().decode(copy)) as T },
      }
    },
    async put(key, value, options?: ObjectStoragePutOptions) {
      putCount++
      const existing = objects.get(key)
      if (options?.onlyIf?.etagMatches !== undefined && existing?.etag !== options.onlyIf.etagMatches) return null
      if (options?.onlyIf?.etagDoesNotMatch === '*' && existing !== undefined) return null
      const bytes = typeof value === 'string'
        ? utf8(value)
        : value instanceof Uint8Array
          ? value.slice()
          : new Uint8Array(value.slice(0))
      const etag = `e${++seq}`
      objects.set(key, { bytes, etag, uploaded: new Date() })
      return { etag }
    },
    async delete(keys) {
      for (const k of Array.isArray(keys) ? keys : [keys]) objects.delete(k)
    },
    async list(options) {
      const prefix = options?.prefix ?? ''
      const matched = [...objects.entries()]
        .filter(([k]) => k.startsWith(prefix))
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([key, v]) => ({ key, uploaded: v.uploaded, size: v.bytes.length }))
      return { objects: matched, truncated: false }
    },
  }
  return {
    bucket,
    /** The same bucket as another process has it. */
    process: (): ObjectStorageBucket => ({ ...bucket }),
    objects,
    counts: () => ({ getCount, putCount, getKeys: [...getKeys] }),
    resetCounts: () => { getCount = 0; putCount = 0; getKeys.length = 0 },
  }
}

/** One request of a process that shares nothing between requests. */
const transact = <T>(bucket: ObjectStorageBucket, prefix: string, fn: (snapshot: ObjectLogSnapshot) => Promise<T>, options?: ObjectLogOptions) => new ObjectLog(bucket, prefix, options).transact(fn)
const open = (bucket: ObjectStorageBucket, prefix: string) => new ObjectLog(bucket, prefix).snapshot()
const storeOf = (bucket: ObjectStorageBucket, prefix: string, options?: ObjectLogOptions) => new ObjectLog(bucket, prefix, options).store
const sweep = (bucket: ObjectStorageBucket, prefix: string, { readerGraceMs, ...options }: { now?: number; all?: boolean; readerGraceMs?: number } = {}) =>
  new ObjectLog(bucket, prefix, readerGraceMs === undefined ? {} : { readerGraceMs }).sweep(options)
const manifestOf = (prefix: string) => `${prefix}log-store/manifest`
const all = async (bucket: ObjectStorageBucket, prefix: string) => {
  const out = new Map<string, string>()
  for await (const { key, value } of (await open(bucket, prefix)).store.iteratePrefix!('')) out.set(key, shape(value))
  return out
}
const shape = (value: Uint8Array) => `${value.length} of ${value[0]}, ${value.at(-1)}`
const shapes = (model: ReadonlyMap<string, Uint8Array>) => new Map([...model].sort(([a], [b]) => a < b ? -1 : 1).map(([key, value]) => [key, shape(value)]))
/** Whether two values hold the same bytes (`toEqual` looks at each byte by itself). */
const same = (a: Uint8Array | null, b: Uint8Array) => a !== null && Buffer.compare(a, b) === 0
const later = (hours: number) => ({ now: Date.now() + hours * 3_600_000 })
/** Sweep until nothing is left to delete. */
const sweepAll = async (bucket: ObjectStorageBucket, prefix: string) => {
  for (let hours = 2; hours < 10; hours += 2) await sweep(bucket, prefix, { ...later(hours), all: true })
}

let ticking: ReturnType<typeof setInterval> | undefined
/** Let waits pass faster than the work beside them. */
const quickly = (times = 100) => {
  const every = setInterval
  vi.useFakeTimers()
  ticking = every(() => { void vi.advanceTimersByTimeAsync(times) }, 1)
}
afterEach(() => {
  vi.useRealTimers()
  clearInterval(ticking)
})

describe('object-bytes-store', () => {
  it('commits a small write, its content included, with one put, and folds the tail when it is full', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket()
    const prefix = 'logs/one-put/'
    const facts = new Map<string, Uint8Array>()
    const write = async (i: number) => {
      const key = `fact/${String(i).padStart(6, '0')}`, value = new Uint8Array(5_000).fill(i)
      facts.set(key, value)
      await transact(mem.bucket, prefix, async s => {
        await s.store.put(key, value)
        await s.store.put('head', utf8(String(i)))
        await s.store.put(`cas/public/${i}`, utf8(`note ${i}`))
      })
    }
    await write(0)
    expect(mem.counts().putCount).toBe(1)
    for (let i = 1; i < 100; i++) await write(i)
    expect(mem.counts().putCount).toBeLessThan(125)

    clearObjectStoreCaches()
    const snap = await open(mem.bucket, prefix)
    expect(await snap.store.keys!('fact/')).toEqual([...facts.keys()])
    for (const [key, value] of facts) expect(await snap.store.get(key)).toEqual(value)
    for (let i = 0; i < 100; i++) expect(await snap.store.get(`cas/public/${i}`)).toEqual(utf8(`note ${i}`))
    expect(await snap.lastKey('fact/')).toBe('fact/000099')
    // A write that repeats the newest changes costs nothing
    for (const expected of [1, 0]) {
      mem.resetCounts()
      await transact(mem.bucket, prefix, s => s.store.put('head', utf8('100')))
      expect(mem.counts().putCount).toBe(expected)
    }
  })

  it('reads one leaf for a scan that stops, and writes sparse inserts and scattered changes as one object', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket()
    const prefix = 'logs/sparse/', options = { tailBytes: 0 }
    const db = storeOf(mem.bucket, prefix, options)
    const rows = Array.from({ length: 480 }, (_, i) => ({ key: 'a/' + String(i).padStart(3, '0'), value: new Uint8Array(1024).fill(i) }))
    await db.putMany!(rows)
    clearObjectStoreCaches()
    mem.resetCounts()
    for await (const row of storeOf(mem.bucket, prefix, options).iteratePrefix!('a/', { after: 'a/001' })) {
      expect(row).toEqual(rows[2])
      break
    }
    expect(mem.counts().getKeys.filter(key => key.includes('/p/')).length).toBeLessThanOrEqual(2)

    const packs = () => [...mem.objects].filter(([key]) => key.includes('/p/'))
    const written = async (changes: { key: string; value: Uint8Array }[]) => {
      const before = new Set(packs().map(([key]) => key))
      await db.putMany!(changes)
      return packs().filter(([key]) => !before.has(key)).map(([, o]) => o.bytes.byteLength)
    }
    // Rows between existing ones: one small object, whatever the size of their neighbours
    const inserted = await written(rows.filter((_, i) => i % 17 === 0).map(r => ({ key: r.key + 'x', value: Uint8Array.of(1) })))
    expect(inserted).toHaveLength(1)
    expect(inserted[0]).toBeLessThan(4096)
    // New values of far apart rows: their leaves, in one object
    const changed = await written(rows.filter((_, i) => i % 96 === 0).map(r => ({ key: r.key, value: Uint8Array.of(42) })))
    expect(changed).toHaveLength(1)
    expect(await db.get('a/017x')).toEqual(Uint8Array.of(1))
    expect(await db.get('a/096')).toEqual(Uint8Array.of(42))
    expect(await db.get('a/097')).toEqual(rows[97]!.value)
  })

  it.each<[string, { tails: number[]; ranges?: boolean; busy?: boolean }]>([
    ['every commit folds', { tails: [0] }],
    ['a small tail', { tails: [2_000] }],
    ['the default tail', { tails: [64 * 1024] }],
    ['tails of changing size', { tails: [0, 2_000, 9_000] }],
    ['a bucket without ranges', { tails: [2_000, 0], ranges: false }],
    ['a bucket that answers 429 at every put first', { tails: [2_000], busy: true }],
  ])('reads what a plain map holds, through folds, two processes, lost races, reopening and sweeps: %s', async (_name, { tails, ranges = true, busy = false }) => {
    let seed = 7
    const rnd = (n: number) => { seed = Math.imul(seed ^ (seed >>> 15), 0x2c1b3c6d) + 0x9e3779b9 | 0; return (seed >>> 0) % n }
    clearObjectStoreCaches()
    const mem = createMemoryBucket(ranges), prefix = 'logs/model/'
    if (busy) {
      quickly()
      const put = mem.bucket.put.bind(mem.bucket), refused = new Set<string>()
      mem.bucket.put = async (key, value, options) => {
        const id = key + (typeof value === 'string' ? value : '')
        if (!refused.delete(id)) { refused.add(id); throw new Error('put: Reduce your concurrent request rate for the same object. (10058)') }
        return put(key, value, options)
      }
    }
    const logs = (bucket: ObjectStorageBucket) => tails.map(tailBytes => new ObjectLog(bucket, prefix, { tailBytes, readerGraceMs: 0 }))
    const start = () => { const bucket = mem.process(); return { bucket, logs: logs(bucket) } }
    const processes = [start(), start()]
    const model = new Map<string, Uint8Array>()
    const change = () => {
      const content = rnd(3) === 0, key = `${content ? 'cas' : 'ab'[rnd(2)]}/${String(rnd(150)).padStart(3, '0')}`
      // Content is named by what it is: one key, one value
      const size = content ? [10, 700, 70_000][Number(key.slice(4)) % 3]! : [0, 30, 900, 66_000][rnd(4)]!
      return { key, value: rnd(4) === 0 ? null : new Uint8Array(size).fill(content ? Number(key.slice(4)) : rnd(256)) }
    }
    for (let step = 0; step < (busy ? 40 : 150); step++) {
      // Commits at the same time touch their own keys, so their order does not matter
      const claimed = new Set<string>()
      const own = Array.from({ length: 1 + rnd(4) }, () => Array.from({ length: 1 + rnd(step % 25 === 0 ? 200 : 6) }, change)).map(batch => {
        const mine = new Map(batch.filter(c => !claimed.has(c.key)).map(c => [c.key, c]))
        for (const key of mine.keys()) claimed.add(key)
        return [...mine.values()]
      })
      await Promise.all(own.map((batch, i) => processes[i % 2]!.logs[step % tails.length]!.transact(async ({ store }) => {
        for (const c of batch) await (c.value ? store.put(c.key, c.value) : store.delete!(c.key))
      })))
      for (const c of own.flat()) {
        if (c.value) model.set(c.key, c.value)
        else model.delete(c.key)
      }
      if (step % 10 === 5) processes[rnd(2)] = start()
      if (step % 30 === 29) await processes[rnd(2)]!.logs[0]!.sweep(later(2))
      if (step % 4) continue
      const { store, size, lastKey } = await processes[rnd(2)]!.logs[0]!.snapshot().then(snapshot => ({ store: snapshot.store, size: () => snapshot.size(), lastKey: (p: string) => snapshot.lastKey(p) }))
      for (const p of ['', 'a/', 'cas/']) {
        const want = [...model].filter(([k]) => k.startsWith(p)).sort(([a], [b]) => a < b ? -1 : 1)
        expect(await store.keys!(p)).toEqual(want.map(([k]) => k))
        const got = []
        for await (const e of store.iteratePrefix!(p)) got.push([e.key, shape(e.value)])
        expect(got).toEqual(want.map(([k, v]) => [k, shape(v)]))
      }
      const page = []
      for await (const e of store.iteratePrefix!('', { after: 'a/030', before: 'b/120', limit: 5 })) page.push(e.key)
      expect(page).toEqual([...model.keys()].sort().filter(k => k > 'a/030' && k < 'b/120').slice(0, 5))
      expect(await store.getMany!(['a/001', 'cas/002', 'none'])).toEqual([model.get('a/001') ?? null, model.get('cas/002') ?? null, null])
      expect(await lastKey('a/')).toBe([...model.keys()].filter(k => k.startsWith('a/')).sort().at(-1) ?? null)
      expect(await size()).toBe([...model.values()].reduce((sum, v) => sum + v.length, 0))
    }
    if (busy) return
    // What no manifest names goes in the end
    await sweepAll(mem.process(), prefix)
    expect(await all(mem.process(), prefix)).toEqual(shapes(model))
    const large = [...model.values()].filter(v => v.length > 65_536).length
    expect([...mem.objects.keys()].filter(k => k.includes('/b/')).length).toBe(large)
  }, 60_000)

  it('a process that ends at any put leaves the log as it was or as the commit makes it, and nothing for good', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket(), prefix = 'logs/crash/'
    const body = (n: number) => new Uint8Array(66_000).fill(n)
    const before = new Map<string, Uint8Array>(Array.from({ length: 300 }, (_, i) => [`k/${String(i).padStart(3, '0')}`, i % 50 ? new Uint8Array(900).fill(i) : body(i)]))
    await transact(mem.bucket, prefix, s => s.store.putMany!([...before].map(([key, value]) => ({ key, value }))))
    const after = new Map(before)
    for (let i = 0; i < 300; i += 25) after.set(`k/${String(i).padStart(3, '0')}`, body(200 + i / 25))
    after.delete('k/001')
    after.set('new', body(9))
    const first = new Map(mem.objects)
    for (const arrives of [false, true]) {
      for (let puts = 0, ended = true; ended; puts++) {
        mem.objects.clear()
        for (const [key, value] of first) mem.objects.set(key, value)
        const dying = mem.process(), put = dying.put.bind(dying)
        let count = 0, manifest = false
        ended = false
        dying.put = async (key, ...rest) => {
          if (ended) throw new Error('ended')
          if (count++ === puts) {
            ended = true
            if (arrives) { await put(key, ...rest); manifest = key === manifestOf(prefix) }
            throw new Error('ended')
          }
          return put(key, ...rest)
        }
        const get = dying.get.bind(dying)
        dying.get = async (...args) => { if (ended) throw new Error('ended'); return get(...args) }
        await transact(dying, prefix, async ({ store }) => {
          for (const [key, value] of after) if (before.get(key) !== value) await store.put(key, value)
          await store.delete!('k/001')
        }).catch(() => undefined)
        const model = new Map(!ended || manifest ? after : before)
        expect(await all(mem.process(), prefix)).toEqual(shapes(model))
        // The next process carries on
        await transact(mem.process(), prefix, s => s.store.put('next', body(1)))
        await sweepAll(mem.process(), prefix)
        expect(await all(mem.process(), prefix)).toEqual(shapes(model.set('next', body(1))))
        const large = [...model.values()].filter(v => v.length > 65_536).length
        expect([...mem.objects.keys()].filter(k => k.includes('/b/')).length).toBe(large)
        expect([...mem.objects.keys()].filter(k => k.includes('/p/')).length).toBeLessThanOrEqual(3)
        if (!ended) expect(puts).toBeGreaterThan(12)
      }
    }
  }, 60_000)

  it.each<[string, (bucket: ObjectStorageBucket, head: string) => void, 'kept' | 'replaced']>([
    ['ends before its manifest is written', (bucket, head) => {
      const put = bucket.put.bind(bucket)
      bucket.put = async (key, ...rest) => { if (key === head) throw new Error('timeout'); return put(key, ...rest) }
    }, 'kept'],
    ['loses every time', (bucket, head) => {
      const put = bucket.put.bind(bucket)
      bucket.put = async (key, ...rest) => key === head ? null : put(key, ...rest)
    }, 'kept'],
    ['hears of a timeout after its manifest arrived', (bucket, head) => {
      const put = bucket.put.bind(bucket)
      bucket.put = async (key, ...rest) => { const done = await put(key, ...rest); if (key === head) throw new Error('timeout'); return done }
    }, 'replaced'],
    ['hears of a conflict with its own manifest', (bucket, head) => {
      const put = bucket.put.bind(bucket)
      bucket.put = async (key, ...rest) => key === head ? (await put(key, ...rest), null) : put(key, ...rest)
    }, 'replaced'],
    ['hears of a conflict with a manifest that follows its own', (bucket, head) => {
      const put = bucket.put.bind(bucket)
      bucket.put = async (key, ...rest) => {
        if (key !== head) return put(key, ...rest)
        await put(key, ...rest)
        bucket.put = put
        await transact({ ...bucket }, head.slice(0, -'log-store/manifest'.length), s => s.store.put('next', utf8('1')))
        return null
      }
    }, 'replaced'],
  ])('nothing the manifest in force names is ever deleted: a commit that %s', async (_name, fault, live) => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket(), prefix = 'logs/records/', log = new ObjectLog(mem.bucket, prefix, { patienceMs: 5 })
    // Retired names stay in the manifest up to 1,024: the commit under test passes that
    const names = Array.from({ length: 1020 }, (_, i) => `k/${i}`)
    const body = (n: number) => new Uint8Array(66_000).fill(n)
    const model = new Map(Array.from({ length: 6 }, (_, i): [string, Uint8Array] => [`live/${i}`, body(i + 1)]))
    await log.transact(s => s.store.putMany!([...model, ...names.map((k): [string, Uint8Array] => [k, body(0)])].map(([key, value]) => ({ key, value }))))
    await log.transact(s => s.store.deleteMany!(names))
    const calls = { ...mem.bucket }
    const replaced = [...model.keys()].map((key, i) => ({ key, value: body(100 + i) }))
    // Somebody reads the old content all the while: they opened the log before the commit
    const reader = (await open(mem.process(), prefix)).store, old = [...model]
    const readsOld = async () => { for (const [key, value] of old) expect(same(await reader.get(key), value), key).toBe(true) }
    fault(mem.bucket, manifestOf(prefix))
    await log.transact(s => s.store.putMany!(replaced)).catch(() => undefined)
    Object.assign(mem.bucket, calls)
    if (live === 'replaced') for (const { key, value } of replaced) model.set(key, value)
    const reads = async () => {
      const { store } = await open(mem.process(), prefix)
      for (const [key, value] of model) expect(same(await store.get(key), value), key).toBe(true)
      expect((await store.keys!('live/')).length).toBe(model.size)
    }
    await reads()
    // Commits and a sweep within the grace leave them what they read
    await transact(mem.process(), prefix, s => s.store.put('small', utf8('grace')), { tailBytes: 0 })
    await sweep(mem.process(), prefix, { all: true })
    clearObjectStoreCaches()
    await readsOld()
    await reads()
    for (let round = 0; round < 3; round++) {
      await log.transact(async s => {
        await s.store.put('small', utf8(String(round)))
        if (round === 1) await s.store.putMany!(names.map(key => ({ key, value: body(0) })))
        if (round === 2) await s.store.deleteMany!(names)
      })
      await log.sweep({ ...later(2 + round), all: round === 2 })
      await reads()
    }
    await sweepAll(mem.bucket, prefix)
    await reads()
    expect([...mem.objects.keys()].filter(k => k.includes('/b/')).length).toBe(6)
  }, 60_000)

  it.each([700, 70_000])('content that another process needs meanwhile is not deleted, and one that holds an old belief writes it again (%i bytes)', async size => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket(), prefix = 'logs/moved/', content = new Uint8Array(size).fill(7)
    const sweeper = mem.process(), writer = mem.process()
    /** Delete `cas/x` unless a record names it. */
    const sweep = (meanwhile: () => Promise<void>) => transact(sweeper, prefix, async ({ store }) => {
      if ((await store.keys!('needs/')).length === 0) await store.delete!('cas/x')
      await meanwhile()
    })
    /** Name `cas/x`, writing it only if the store lacks it. */
    const name = (record: string, meanwhile: () => Promise<void> = async () => undefined) => transact(writer, prefix, async ({ store }) => {
      if (await store.get('cas/x') === null) await store.put('cas/x', content)
      await store.put(`needs/${record}`, utf8('1'))
      await meanwhile()
    })
    const once = (fn: () => Promise<unknown>) => { let done = false; return async () => { if (!done) { done = true; await fn() } } }
    const read = async () => (await open(mem.process(), prefix)).store.get('cas/x')

    await transact(writer, prefix, s => s.store.put('cas/x', content), { tailBytes: 0 })
    // The sweep has decided, then a record names it
    await sweep(once(() => name('a')))
    expect(same(await read(), content)).toBe(true)
    await transact(writer, prefix, s => s.store.delete!('needs/a'))
    // The writer has seen it stored, then the sweep takes it
    await name('b', once(() => sweep(async () => undefined)))
    expect(same(await read(), content)).toBe(true)
    // Once nothing names it, it is gone for every process, whatever it read before
    await transact(writer, prefix, s => s.store.delete!('needs/b'))
    await sweep(async () => undefined)
    for (const bucket of [sweeper, writer]) expect(await (await open(bucket, prefix)).store.get('cas/x')).toBeNull()
    await sweepAll(sweeper, prefix)
    expect([...mem.objects.keys()].filter(k => k.includes('/b/'))).toEqual([])
  })

  it('commits that arrive together share a put, those of two processes lose no write, and one that throws takes back only its own', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket(), prefix = 'logs/lane/', processes = [0, 1].map(() => new ObjectLog(mem.process(), prefix))
    const count = (log: ObjectLog) => log.transact(async ({ store }) => {
      const held = await store.get('n')
      await store.put('n', utf8(String(Number(held === null ? 0 : new TextDecoder().decode(held)) + 1)))
    })
    await Promise.all(Array.from({ length: 200 }, () => count(processes[0]!)))
    expect(mem.counts().putCount).toBe(1)
    const refused = processes[0]!.transact(async ({ store }) => { await store.put('bad', utf8('1')); throw new Error('no') })
    await Promise.all([expect(refused).rejects.toThrow('no'), ...Array.from({ length: 200 }, (_, i) => count(processes[i % 2]!))])
    const { store } = await open(mem.process(), prefix)
    expect(new TextDecoder().decode((await store.get('n'))!)).toBe('400')
    expect(await store.get('bad')).toBeNull()
  })

  it.each([2, 5])('%i processes on a bucket that takes one put of an object a second: a thousand writes in ten seconds land in a few puts', async count => {
    clearObjectStoreCaches()
    quickly(10)
    const mem = createMemoryBucket(), prefix = 'logs/busy/'
    const put = mem.bucket.put.bind(mem.bucket), last = new Map<string, number>()
    let refused = 0
    mem.bucket.put = async (key, ...rest) => {
      if (Date.now() - (last.get(key) ?? -Infinity) < 1000) { refused++; throw Object.assign(new Error('Too Many Requests'), { status: 429 }) }
      last.set(key, Date.now())
      return put(key, ...rest)
    }
    const processes = Array.from({ length: count }, () => new ObjectLog(mem.process(), prefix)), began = Date.now()
    const writes = Array.from({ length: 1000 }, async (_, i) => {
      await new Promise(resolve => { setTimeout(resolve, i * 10) })
      await processes[i % count]!.transact(s => s.store.put(`w/${i}`, new Uint8Array(300).fill(i)))
    })
    await Promise.all(writes)
    expect(refused).toBeGreaterThan(0)
    expect((await (await open(mem.process(), prefix)).store.keys!('w/')).length).toBe(1000)
    // Written over ten seconds, stored a few seconds after
    expect(Date.now() - began).toBeLessThan(25_000)
  }, 60_000)

  it('writes what changed, however much the log holds', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket(), prefix = 'logs/large/'
    const key = (i: number) => `cas/${(Math.imul(i, 0x9e3779b1) >>> 0).toString(16).padStart(8, '0')}${'0'.repeat(56)}`
    const costs: number[] = []
    for (const [from, to] of [[0, 1_000], [1_000, 60_000]] as const) {
      for (let i = from; i < to; i += 5_000) {
        await transact(mem.bucket, prefix, s => s.store.putMany!(Array.from({ length: Math.min(5_000, to - i) }, (_, j) => ({ key: key(i + j), value: new Uint8Array(20).fill(i + j) }))))
      }
      const held = new Set(mem.objects.keys())
      await transact(mem.bucket, prefix, s => s.store.put(key(1_000_000 + from), new Uint8Array(20)), { tailBytes: 0 })
      costs.push([...mem.objects].filter(([name]) => !held.has(name) || name.endsWith('manifest')).reduce((sum, [, o]) => sum + o.bytes.length, 0))
    }
    // The manifest, one node and the row
    expect(costs[1]!).toBeLessThan(110_000)
    const { store } = await open(mem.process(), prefix)
    expect((await store.keys!('')).length).toBe(60_002)
    expect(await store.get(key(31_234))).toEqual(new Uint8Array(20).fill(31_234))
  }, 60_000)

  it.each(['one store', 'a store for content', 'an object store'])('a sweep leaves no word of content it deleted, in any log (%s)', async kind => {
    const owner = createLogIdentity(), identity = createLogIdentity()
    const bucket = createMemoryBucket().bucket
    const store = kind === 'an object store' ? storeOf(bucket, 'p') : new MemoryBytesStore()
    const casStore = kind === 'a store for content' ? new MemoryBytesStore() : store
    const open = (sweepContent = false) => { clearObjectStoreCaches(); return openLogServiceHost({ identity, store, casStore, sweepContent }) }
    const node = (bytes: Uint8Array, links: string[] = []) => ({ hash: computeCasHash(bytes, links), encoded: encodeCasNode(bytes, links), partition: 'public' as const })
    const leaf = node(new Uint8Array(20_000).fill(9)), parent = node(Uint8Array.of(1), [leaf.hash]), kept = node(Uint8Array.of(2))
    const host = open(true)
    const put = (h: typeof host, logId: string, nodes: typeof leaf[], roots: string[]) => h.putContent(signHostRequest({ action: 'put_content', logId, signer: owner, issuedAtMs: Date.now(), body: { nodes, roots } }))
    const a = (await createLog(host, { creator: owner })).logId, b = (await createLog(host, { creator: owner })).logId
    await put(host, a, [leaf, kept], [kept.hash])
    await put(host, b, [leaf], [])
    // Off unless the host switches it on
    expect(await open().service.sweepUnretainedRoots()).toEqual({ sweptNodes: 0, retainedNodes: 0 })
    expect((await open().getContent(a, [leaf.hash])).absent).toEqual([])
    expect(await host.service.sweepUnretainedRoots()).toMatchObject({ sweptNodes: 1 })
    for (const service of [host, open()]) for (const logId of [a, b]) {
      expect(await service.service.holdsContent(logId, [leaf.hash, kept.hash])).toEqual({ held: logId === a ? [kept.hash] : [] })
      expect((await service.getContent(logId, [leaf.hash])).absent).toEqual([leaf.hash])
      await expect(put(service, logId, [parent], [parent.hash])).rejects.toThrow(`CONTENT_UNAVAILABLE:${leaf.hash}`)
    }
    // Sent again to the service that swept it, it is stored again
    await put(host, a, [leaf, parent], [parent.hash])
    const read = await open().getContent(a, [parent.hash, leaf.hash, kept.hash])
    expect(read.absent).toEqual([])
    expect(read.nodes.find(n => n.hash === leaf.hash)!.encoded).toEqual(leaf.encoded)
  })

  it.each([false, true])('deleting a log takes nothing from another in the same store, and says what it left (object store: %s)', async objects => {
    clearObjectStoreCaches()
    const owner = createLogIdentity(), identity = createLogIdentity(), bucket = createMemoryBucket().bucket
    const memory = new MemoryBytesStore()
    const open = () => openLogServiceHost({ identity, store: objects ? storeOf(bucket, 'p') : memory })
    const host = open(), other = objects ? open() : host
    const a = (await createLog(host, { creator: owner })).logId, b = (await createLog(host, { creator: owner })).logId
    const node = (bytes: Uint8Array, links: string[] = []) => ({ hash: computeCasHash(bytes, links), encoded: encodeCasNode(bytes, links), partition: 'public' as const })
    const request = { signer: owner, issuedAtMs: Date.now() }
    const put = (logId: string, nodes: ReturnType<typeof node>[], roots: string[]) =>
      other.putContent(signHostRequest({ ...request, action: 'put_content', logId, body: { nodes, roots } }))
    const drop = (logId: string) => host.deleteLog(signHostRequest({ ...request, action: 'delete_log', logId, body: {} }))
    const leaves = Array.from({ length: 6 }, (_, i) => node(new Uint8Array(i % 2 ? 20_000 : 20).fill(i)))
    const parent = node(Uint8Array.of(1), leaves.map(l => l.hash).sort())
    await put(a, leaves.slice(0, 2), [leaves[0]!.hash])
    // Uploaded to `b` in batches: no root names the first ones yet
    await put(b, leaves.slice(0, 3), [])
    const [deleted] = await Promise.all([drop(a), ...leaves.slice(3).map(leaf => put(b, [leaf], []))])
    expect(deleted).toMatchObject({ deletedLogId: a, sweptNodes: 0, contentLeft: true })
    await put(b, [parent], [parent.hash])
    clearObjectStoreCaches()
    const read = await open().getContent(b, [parent.hash, ...leaves.map(l => l.hash)])
    expect(read.absent).toEqual([])
    for (const n of [parent, ...leaves]) expect(read.nodes.find(got => got.hash === n.hash)!.encoded).toEqual(n.encoded)
    // The last log of the store takes its content with it
    expect(await drop(b)).toMatchObject({ sweptNodes: 7, contentLeft: false })
    expect(await open().service.hasCasNode(leaves[1]!.hash)).toBe(false)
  })

  it('a service that finds content missing says so from then on, and holds it again once it is sent', async () => {
    const owner = createLogIdentity(), identity = createLogIdentity(), store = new MemoryBytesStore(), casStore = new MemoryBytesStore()
    const open = () => openLogServiceHost({ identity, store, casStore })
    const node = (bytes: Uint8Array, links: string[] = []) => ({ hash: computeCasHash(bytes, links), encoded: encodeCasNode(bytes, links), partition: 'public' as const })
    const leaf = node(Uint8Array.of(9)), parent = node(Uint8Array.of(1), [leaf.hash])
    const { logId } = await createLog(open(), { creator: owner })
    const put = (nodes: typeof leaf[]) => open().putContent(signHostRequest({ action: 'put_content', logId, signer: owner, issuedAtMs: Date.now(), body: { nodes, roots: [parent.hash] } }))
    const held = async () => (await open().service.holdsContent(logId, [leaf.hash, parent.hash])).held
    await put([leaf, parent])
    expect(await held()).toEqual([leaf.hash, parent.hash])

    // A store that fails says nothing about what it holds
    const get = casStore.get.bind(casStore)
    casStore.get = async key => { if (key === `cas/pub/${leaf.hash}`) throw new Error('unavailable'); return get(key) }
    await expect(open().getContent(logId, [leaf.hash])).rejects.toThrow('unavailable')
    expect(await held()).toEqual([leaf.hash, parent.hash])
    casStore.get = get

    await casStore.delete(`cas/pub/${leaf.hash}`)
    expect((await open().getContent(logId, [leaf.hash])).absent).toEqual([leaf.hash])
    expect(await held()).toEqual([])
    await expect(put([])).rejects.toThrow(`CONTENT_UNAVAILABLE:${leaf.hash}`)
    await put([leaf])
    expect(await held()).toEqual([leaf.hash, parent.hash])
    expect((await open().getContent(logId, [parent.hash, leaf.hash])).absent).toEqual([])
  })

  it('enforces maxBytes by what the log then holds, a write that replaces counted once', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket(), prefix = 'logs/limit/', options = { maxBytes: 40_000 }
    const put = (key: string, size: number) => transact(mem.bucket, prefix, s => s.store.put(key, new Uint8Array(size).fill(size)), options)
    await put('a', 30_000)
    await put('a', 35_000)
    const [small, big] = await Promise.allSettled([put('b', 1_000), put('c', 6_000)])
    expect(small.status).toBe('fulfilled')
    expect(big).toMatchObject({ status: 'rejected', reason: { code: 'OBJECT_STORE_LIMIT' } })
    expect(await (await open(mem.bucket, prefix)).size()).toBe(36_000)
    // Over a limit lowered since, a log can still shrink
    await transact(mem.bucket, prefix, s => s.store.delete!('b'), { maxBytes: 100 })
  })

  it('what a log dropped is in no object after two sweeps, and churn leaves neither waste nor crumbs', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket(), prefix = 'logs/dropped/'
    let seed = 3
    const rnd = (n: number) => { seed = seed * 48271 % 2147483647; return seed % n }
    const secret = (i: number) => utf8(`secret-${String(i).padStart(5, '0')}!`.repeat(1 + i % 40))
    const live = new Set<number>()
    for (let round = 0, next = 0; round < 60; round++) {
      const drop = [...live].filter(() => rnd(live.size < 1_000 ? 40 : 12) === 0), add = Array.from({ length: 60 }, () => next++)
      await transact(mem.bucket, prefix, async ({ store }) => {
        await store.putMany!(add.map(i => ({ key: `c/${Math.imul(i, 0x9e3779b1) >>> 0}`, value: secret(i) })))
        await store.deleteMany!(drop.map(i => `c/${Math.imul(i, 0x9e3779b1) >>> 0}`))
      })
      for (const i of add) live.add(i)
      for (const i of drop) live.delete(i)
      if (round % 20 !== 19) continue
      const sweeps = []
      for (let hours = 2 * round, done = false; !done; hours++) sweeps.push({ done } = await sweep(mem.process(), prefix, later(hours)))
      expect(sweeps.length).toBeLessThanOrEqual(3)
    }
    const stored = [...mem.objects.values()].map(o => Buffer.from(o.bytes).toString())
    const found = new Set(stored.flatMap(text => [...text.matchAll(/"data":"([^"]+)"/g)].map(m => Number(Buffer.from(m[1]!, 'base64').toString().slice(7, 12)))))
    expect([...found].sort((a, b) => a - b)).toEqual([...live].sort((a, b) => a - b))
    const rows = [...live].reduce((sum, i) => sum + secret(i).length * 4 / 3 + 60, 0)
    expect(stored.reduce((sum, text) => sum + text.length, 0)).toBeLessThan(1.5 * rows)
    expect((await (await open(mem.process(), prefix)).store.keys!('c/')).length).toBe(live.size)
  }, 60_000)

  it('keeps what a commit retired for readers of an older manifest, then deletes it', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket(), prefix = 'logs/grace/'
    await transact(mem.bucket, prefix, s => s.store.put('blob', new Uint8Array(70_000).fill(1)))
    const reader = await open(mem.process(), prefix)
    await transact(mem.bucket, prefix, s => s.store.put('blob', new Uint8Array(70_000).fill(2)))
    expect(await sweep(mem.bucket, prefix, { now: Date.now(), readerGraceMs: 60_000 })).toMatchObject({ deleted: 0 })
    expect(await reader.store.get('blob')).toEqual(new Uint8Array(70_000).fill(1))
    expect(await sweep(mem.bucket, prefix, { now: Date.now() + 120_000, readerGraceMs: 60_000 })).toMatchObject({ deleted: 1 })
    // Nothing left to do: one read
    mem.resetCounts()
    expect(await sweep(mem.bucket, prefix, later(1))).toMatchObject({ deleted: 0 })
    expect(mem.counts()).toMatchObject({ getCount: 1, putCount: 0 })
  })

  it('hosts a full LogService + LogApplicationSession over ObjectBytesStore across reopen', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket()
    const prefix = 'logs/service-1/'
    const hostIdentity = createLogIdentity()
    const alice = createLogIdentity()

    const openService = () => new LogService({
      identity: hostIdentity,
      store: storeOf(mem.bucket, prefix),
    })

    const host1 = openService()
    const genesis = await createLog(host1, {
      finality: notaryPolicy(hostIdentity.publicKeyHex, { slackMs: 20, intervalMs: 0 }),
      creator: alice, creatorAccountId: 'alice',
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }],
    })
    const writer = await LogApplicationSession.open({
      genesis,
      identity: alice,
      host: host1,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
    })
    try {
      await writer.sync()
      const modHash = await writer.cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] }; }, query(s) { return s ?? []; } };'), [], 'public')
      expect((await writer.session.bindTopic({ domain: 'app', topic: 'notes', module: `cas:sha256-${modHash}` })).ok).toBe(true)
      const ref = await writer.content.put(utf8('hello object store'), { domain: 'app' })
      const op = await writer.write('notes', 'add', { text: 'persisted', ref })
      expect((await op.finalized()).outcome).toBe('accepted')
    } finally {
      await writer.close()
    }

    // Reopen service from cold isolate caches against the same bucket
    clearObjectStoreCaches()
    const host2 = openService()
    const reader = await LogApplicationSession.open({
      genesis,
      identity: createLogIdentity(),
      host: host2,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
    })
    try {
      await reader.sync()
      const notes = await reader.query<{ text: string; ref: Parameters<typeof reader.content.get>[0] }[]>('notes', null)
      expect(notes).toHaveLength(1)
      expect(notes[0]!.text).toBe('persisted')
      expect(await reader.content.get(notes[0]!.ref)).toEqual(utf8('hello object store'))
    } finally {
      await reader.close()
    }
  })

  it('stores a batch of small content in O(1) puts, and reads what lies together together', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket(), prefix = 'logs/batch/'
    const key = (i: number) => `log/l1/c/${String(i).padStart(64, '0')}`
    await transact(mem.bucket, prefix, s => s.store.putMany!(Array.from({ length: 400 }, (_, i) => ({ key: key(i), value: new Uint8Array(500).fill(i) }))))
    expect(mem.counts().putCount).toBe(2)
    mem.resetCounts()
    const { store } = await open(mem.process(), prefix)
    const got = await store.getMany!(Array.from({ length: 420 }, (_, i) => key(i)))
    expect(got.map(v => v === null)).toEqual(Array.from({ length: 420 }, (_, i) => i >= 400))
    expect(mem.counts().getCount).toBeLessThanOrEqual(5)
  })

  it('a read-only store opens one snapshot at its first read and rejects writes', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket(), prefix = 'logs/ro-snap/'
    await transact(mem.bucket, prefix, s => s.store.putMany!([{ key: 'cas/pub/a', value: utf8('alpha') }, { key: 'cas/pub/b', value: utf8('beta') }]))
    mem.resetCounts()
    const ro = new ObjectLog(mem.process(), prefix).readOnly()
    expect(await ro.get('cas/pub/a')).toEqual(utf8('alpha'))
    expect(await ro.getMany!(['cas/pub/a', 'cas/pub/b'])).toEqual([utf8('alpha'), utf8('beta')])
    expect(mem.counts().getKeys).toEqual([manifestOf(prefix)])
    await expect(ro.put('cas/pub/c', utf8('gamma'))).rejects.toThrow('OBJECT_LOG_STORE_READ_ONLY')
  })
})
