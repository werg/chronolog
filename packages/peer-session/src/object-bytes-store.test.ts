import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import {
  clearObjectStoreCaches,
  createLog,
  createLogIdentity,
  createObjectLogStore,
  LogService,
  openLogServiceHost,
  openObjectLogSnapshot,
  signHostRequest,
  sweepObjectLogGarbage,
  transactObjectLogStore,
  type ObjectStorageBucket,
  type ObjectStoragePutOptions,
} from './log-service.js'
import { LogApplicationSession } from './log-application.js'
import { computeCasHash, encodeCasNode, MemoryBytesStore } from '@chronolog/records'
import { notaryPolicy } from './log-anchors.js'

function createMemoryBucket() {
  const objects = new Map<string, { bytes: Uint8Array; etag: string; uploaded: Date }>()
  let seq = 0
  let getCount = 0
  let putCount = 0
  const getKeys: string[] = []
  const bucket: ObjectStorageBucket = {
    async get(key) {
      getCount++
      getKeys.push(key)
      const hit = objects.get(key)
      if (!hit) return null
      const copy = hit.bytes.slice()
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
        .map(([key, v]) => ({ key, uploaded: v.uploaded }))
      return { objects: matched, truncated: false }
    },
  }
  return {
    bucket,
    objects,
    counts: () => ({ getCount, putCount, getKeys: [...getKeys] }),
    resetCounts: () => { getCount = 0; putCount = 0; getKeys.length = 0 },
  }
}

describe('object-bytes-store', () => {
  it('commits a small write, its content included, with one put, and folds the tail when it is full', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket()
    const prefix = 'logs/one-put/'
    const facts = new Map<string, Uint8Array>()
    const write = async (i: number) => {
      const key = `fact/${String(i).padStart(6, '0')}`, value = new Uint8Array(5_000).fill(i)
      facts.set(key, value)
      await transactObjectLogStore(mem.bucket, prefix, async s => {
        await s.store.put(key, value)
        await s.store.put('head', utf8(String(i)))
        await s.casStore.put(`cas/public/${i}`, utf8(`note ${i}`))
      })
    }
    await write(0)
    expect(mem.counts().putCount).toBe(1)
    for (let i = 1; i < 100; i++) await write(i)
    expect(mem.counts().putCount).toBeLessThan(160)

    clearObjectStoreCaches()
    const snap = await openObjectLogSnapshot(mem.bucket, prefix)
    expect(await snap.store.keys!('fact/')).toEqual([...facts.keys()])
    for (const [key, value] of facts) expect(await snap.store.get(key)).toEqual(value)
    for (let i = 0; i < 100; i++) expect(await snap.casStore.get(`cas/public/${i}`)).toEqual(utf8(`note ${i}`))
    expect(await snap.lastKey('fact/')).toBe('fact/000099')
    // A write that changes nothing costs nothing
    mem.resetCounts()
    await transactObjectLogStore(mem.bucket, prefix, s => s.store.put('head', utf8('99')))
    expect(mem.counts().putCount).toBe(0)
  })

  it('reads one leaf for a scan that stops, and writes sparse inserts and scattered changes as one object', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket()
    const prefix = 'logs/sparse/', options = { tailBytes: 0 }
    const db = createObjectLogStore(mem.bucket, prefix, 'store', options)
    const rows = Array.from({ length: 480 }, (_, i) => ({ key: 'a/' + String(i).padStart(3, '0'), value: new Uint8Array(1024).fill(i) }))
    await db.putMany!(rows)
    clearObjectStoreCaches()
    mem.resetCounts()
    for await (const row of createObjectLogStore(mem.bucket, prefix, 'store', options).iteratePrefix!('a/', { after: 'a/001' })) {
      expect(row).toEqual(rows[2])
      break
    }
    expect(mem.counts().getKeys.filter(key => key.includes('/index/')).length).toBeLessThanOrEqual(2)

    const packs = () => [...mem.objects].filter(([key]) => key.includes('/index/'))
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

  it('reads what a plain map holds, through folds, lost races, reopening, sweeps and a change of tail size', async () => {
    let seed = 7
    const rnd = (n: number) => { seed = Math.imul(seed ^ (seed >>> 15), 0x2c1b3c6d) + 0x9e3779b9 | 0; return (seed >>> 0) % n }
    const shape = (value: Uint8Array) => `${value.length} of ${value[0]}, ${value.at(-1)}`
    for (const [run, sizes] of [[0], [2_000], [64 * 1024], [2_000, 0], [0, 2_000, 9_000]].entries()) {
      clearObjectStoreCaches()
      const mem = createMemoryBucket()
      const prefix = `logs/model-${run}/`
      const model = { store: new Map<string, Uint8Array>(), casStore: new Map<string, Uint8Array>() }
      const change = (part: 'store' | 'casStore') => {
        const key = `${'ab'[rnd(2)]}/${String(rnd(60)).padStart(3, '0')}`
        // Content is named by what it is: one key, one value
        const size = part === 'casStore' ? [10, 700, 14_000][Number(key.slice(2)) % 3]! : [0, 30, 900, 13_000][rnd(4)]!
        return { part, key, value: rnd(4) === 0 ? null : new Uint8Array(size).fill(part === 'casStore' ? Number(key.slice(2)) : rnd(256)) }
      }
      for (let step = 0; step < 120; step++) {
        const options = { tailBytes: sizes[step % sizes.length]!, readerGraceMs: 0 }
        const batches = Array.from({ length: rnd(5) === 0 ? 3 : 1 }, () => Array.from({ length: 1 + rnd(6) }, () => change(rnd(3) ? 'store' : 'casStore')))
        // Concurrent commits touch their own keys, so their order does not matter
        const claimed = new Set<string>()
        const own = batches.map(batch => {
          const mine = new Map(batch.filter(c => !claimed.has(c.part + c.key)).map(c => [c.part + c.key, c]))
          for (const id of mine.keys()) claimed.add(id)
          return [...mine.values()]
        })
        await Promise.all(own.map(batch => transactObjectLogStore(mem.bucket, prefix, async s => {
          for (const c of batch) await (c.value ? s[c.part].put(c.key, c.value) : s[c.part].delete!(c.key))
        }, options)))
        for (const c of own.flat()) {
          if (c.value) model[c.part].set(c.key, c.value)
          else model[c.part].delete(c.key)
        }
        if (step % 10 === 5) clearObjectStoreCaches()
        if (step % 30 === 29) await sweepObjectLogGarbage(mem.bucket, prefix, { now: Date.now() + 1, readerGraceMs: 0 })
        if (step % 4) continue
        const snap = await openObjectLogSnapshot(mem.bucket, prefix, options)
        for (const part of ['store', 'casStore'] as const) {
          for (const p of ['', 'a/', 'b/']) {
            const want = [...model[part]].filter(([k]) => k.startsWith(p)).sort(([a], [b]) => a < b ? -1 : 1)
            expect(await snap[part].keys!(p)).toEqual(want.map(([k]) => k))
            const got = []
            for await (const e of snap[part].iteratePrefix!(p)) got.push([e.key, shape(e.value)])
            expect(got).toEqual(want.map(([k, v]) => [k, shape(v)]))
          }
          const after = [...model[part].keys()].sort().filter(k => k > 'a/030' && k < 'b/020').slice(0, 5)
          const page = []
          for await (const e of snap[part].iteratePrefix!('', { after: 'a/030', before: 'b/020', limit: 5 })) page.push(e.key)
          expect(page).toEqual(after)
        }
        expect(await snap.lastKey('a/')).toBe([...model.store.keys()].filter(k => k.startsWith('a/')).sort().at(-1) ?? null)
      }
    }
  })

  it('carries on a log written before the tail, whose garbage and direct content are objects of their own', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket()
    const prefix = 'logs/before/'
    const base = `${prefix}log-store/`
    const b64 = (text: string) => btoa(text)
    await mem.bucket.put(`${base}index/one`, JSON.stringify([[['l:a', { data: b64('1') }], ['l:b', { object: `${base}body`, size: 13_000 }]]]))
    await mem.bucket.put(`${base}body`, new Uint8Array(13_000).fill(3))
    await mem.bucket.put(`${base}old`, new Uint8Array(1))
    await mem.bucket.put(`${base}retired/r1`, JSON.stringify([[`${base}old`, 0, 'l:b'], [`${base}body`, 0, 'l:b'], [`${base}index/one`, 0]]))
    await mem.bucket.put(`${prefix}log-cas-kv/cas/x`, utf8('direct'))
    await mem.bucket.put(`${base}manifest`, JSON.stringify({ leaves: [['l:a', 'index/one', 0]], bytes: 13_001 }))

    await transactObjectLogStore(mem.bucket, prefix, s => s.store.put('c', utf8('2')))
    const snap = await openObjectLogSnapshot(mem.bucket, prefix)
    expect(await snap.store.keys!('')).toEqual(['a', 'b', 'c'])
    expect(await snap.store.get('b')).toEqual(new Uint8Array(13_000).fill(3))
    expect(await snap.casStore.get('cas/x')).toEqual(utf8('direct'))
    // The record also names a body and a pack that are still used: they stay
    expect(await sweepObjectLogGarbage(mem.bucket, prefix, { now: Date.now() + 3_600_000 })).toBe(1)
    expect(mem.objects.has(`${base}old`)).toBe(false)
    expect(mem.objects.has(`${base}body`)).toBe(true)
    // Swept once, the log is never listed again
    mem.bucket.list = () => { throw new Error('listed') }
    expect(await sweepObjectLogGarbage(mem.bucket, prefix)).toBe(0)
  })

  it.each<[string, (bucket: ObjectStorageBucket, head: string) => void, 'kept' | 'replaced']>([
    ['ends before its manifest is written', (bucket, head) => {
      const put = bucket.put.bind(bucket)
      bucket.put = async (key, ...rest) => { if (key === head) throw new Error('timeout'); return put(key, ...rest) }
    }, 'kept'],
    ['loses, and what it wrote cannot be deleted', (bucket, head) => {
      const put = bucket.put.bind(bucket)
      bucket.put = async (key, ...rest) => key === head ? null : put(key, ...rest)
      bucket.delete = async () => { throw new Error('unavailable') }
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
        await transactObjectLogStore(bucket, head.slice(0, -'log-store/manifest'.length), s => s.store.put('next', utf8('1')))
        return null
      }
    }, 'replaced'],
  ])('a record of what may be deleted names only what a manifest in force has retired: a commit that %s', async (_name, fault, live) => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket()
    const prefix = 'logs/records/'
    // Retired names stay in the manifest up to 1,024: the commit under test passes that
    const names = Array.from({ length: 1020 }, (_, i) => `k/${i}`)
    const body = (n: number) => new Uint8Array(12_300).fill(n)
    const model = new Map(Array.from({ length: 6 }, (_, i): [string, Uint8Array] => [`live/${i}`, body(i + 1)]))
    await transactObjectLogStore(mem.bucket, prefix, s => s.store.putMany!([...model, ...names.map((k): [string, Uint8Array] => [k, body(0)])].map(([key, value]) => ({ key, value }))))
    await transactObjectLogStore(mem.bucket, prefix, s => s.store.deleteMany!(names))

    const calls = { ...mem.bucket }
    const commit = await openObjectLogSnapshot(mem.bucket, prefix)
    const replaced = [...model.keys()].map((key, i) => ({ key, value: body(100 + i) }))
    await commit.store.putMany!(replaced)
    fault(mem.bucket, `${prefix}log-store/manifest`)
    await commit.commit().catch(() => undefined)
    Object.assign(mem.bucket, calls)
    if (live === 'replaced') for (const { key, value } of replaced) model.set(key, value)

    const reads = async () => {
      clearObjectStoreCaches()
      const { store } = await openObjectLogSnapshot(mem.bucket, prefix)
      for (const [key, value] of model) expect(await store.get(key), key).toEqual(value)
      expect((await store.keys!('live/')).length).toBe(model.size)
    }
    await reads()
    // Commits and sweeps go on; each value the manifest in force names is there, byte for byte
    for (let round = 0; round < 3; round++) {
      await transactObjectLogStore(mem.bucket, prefix, async s => {
        await s.store.put('small', utf8(String(round)))
        if (round === 1) await s.store.putMany!(names.map(key => ({ key, value: body(0) })))
        if (round === 2) await s.store.deleteMany!(names)
      })
      await sweepObjectLogGarbage(mem.bucket, prefix, { now: Date.now() + 3_600_000 })
      await reads()
    }
  })

  it.each([700, 14_000])('leaves content alone when the log has moved on since the delete was decided (%i bytes)', async size => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket()
    const prefix = 'logs/moved/'
    const content = new Uint8Array(size).fill(7)
    await transactObjectLogStore(mem.bucket, prefix, s => s.casStore.put('cas/x', content), { tailBytes: 0 })
    const sweep = await openObjectLogSnapshot(mem.bucket, prefix)
    await sweep.casStore.delete!('cas/x')
    await sweep.store.put('swept', utf8('1'))
    await transactObjectLogStore(mem.bucket, prefix, s => s.store.put('needs/x', utf8('1')))
    expect(await sweep.commit()).toBe(false)
    clearObjectStoreCaches()
    expect(await (await openObjectLogSnapshot(mem.bucket, prefix)).casStore.get('cas/x')).toEqual(content)
  })

  it.each(['one store', 'a store for content'])('a sweep leaves no word of content it deleted, in any log (%s)', async kind => {
    const owner = createLogIdentity(), identity = createLogIdentity()
    const store = new MemoryBytesStore(), casStore = kind === 'one store' ? store : new MemoryBytesStore()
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
    const open = () => openLogServiceHost({ identity, ...(objects ? { store: createObjectLogStore(bucket, 'p'), casStore: createObjectLogStore(bucket, 'p', 'casStore') } : { store: memory }) })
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
    // The last log of the store takes its content with it. An object store keeps all content, and serves none of a deleted log
    expect(await drop(b)).toMatchObject(objects ? { sweptNodes: 0, contentLeft: true } : { sweptNodes: 7, contentLeft: false })
    expect(await open().service.hasCasNode(leaves[1]!.hash)).toBe(objects)
    await expect(open().getContent(b, [leaves[1]!.hash])).rejects.toThrow()
    if (!objects) return
    // Nor does a sweep that the host asks for delete any
    const c = (await createLog(host, { creator: owner })).logId
    await put(c, [leaves[1]!], [])
    const sweeping = openLogServiceHost({ identity, store: createObjectLogStore(bucket, 'p'), casStore: createObjectLogStore(bucket, 'p', 'casStore'), sweepContent: true })
    expect(await sweeping.service.sweepUnretainedRoots()).toEqual({ sweptNodes: 0, retainedNodes: 0 })
    expect((await open().getContent(c, [leaves[1]!.hash])).absent).toEqual([])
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

  it('enforces maxBytes storage limits and sweeps retired packs past readerGraceMs', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket()
    const prefix = 'logs/t2/'

    await expect(
      transactObjectLogStore(mem.bucket, prefix, async s => {
        await s.store.put('big', new Uint8Array(256))
      }, { maxBytes: 128 }),
    ).rejects.toMatchObject({ code: 'OBJECT_STORE_LIMIT' })

    // Overwrite an external-body value (> INLINE_BYTES) so GC records the retired body
    await transactObjectLogStore(mem.bucket, prefix, async s => {
      await s.store.put('blob', new Uint8Array(16_000).fill(1))
    })
    await transactObjectLogStore(mem.bucket, prefix, async s => {
      await s.store.put('blob', new Uint8Array(16_000).fill(2))
    })
    expect(await sweepObjectLogGarbage(mem.bucket, prefix, { now: Date.now(), readerGraceMs: 60_000 })).toBe(0)
    expect(await sweepObjectLogGarbage(mem.bucket, prefix, { now: Date.now() + 120_000, readerGraceMs: 60_000 })).toBeGreaterThan(0)
  })

  it('hosts a full LogService + LogApplicationSession over ObjectBytesStore across reopen', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket()
    const prefix = 'logs/service-1/'
    const hostIdentity = createLogIdentity()
    const alice = createLogIdentity()

    const openService = () => new LogService({
      identity: hostIdentity,
      store: createObjectLogStore(mem.bucket, prefix, 'store'),
      casStore: createObjectLogStore(mem.bucket, prefix, 'casStore'),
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

  it('stores a batch of small content in O(1) puts and deduplicates manifest refresh on concurrent misses', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket()
    const prefix = 'logs/pack-interactive/'

    // 40 keys (~20 CAS nodes + 20 completeness markers): one manifest instead of 40 objects
    const batch = Array.from({ length: 40 }, (_, i) => ({
      key: i < 20 ? `cas/public/${String(i).padStart(64, '0')}` : `log/l1/c/${String(i - 20).padStart(64, '0')}`,
      value: i < 20 ? utf8(`node-body-${i}`) : utf8('2'),
    }))
    mem.resetCounts()
    await transactObjectLogStore(mem.bucket, prefix, async s => {
      await s.casStore.putMany!(batch)
    })
    expect(mem.counts().putCount).toBeLessThanOrEqual(3)

    // Cold isolate read of all 20 markers reads only manifest + 1 leaf pack (not 20 separate GETs)
    clearObjectStoreCaches()
    mem.resetCounts()
    const coldSnap = await openObjectLogSnapshot(mem.bucket, prefix)
    const got = await coldSnap.casStore.getMany!(batch.slice(20).map(e => e.key))
    expect(got.every(v => v !== null)).toBe(true)
    expect(mem.counts().getCount).toBeLessThanOrEqual(4)

    // Warm isolate: 20 concurrent absent-key misses trigger ZERO direct log-cas-kv 404 probes
    // and at most 1 packed-manifest refresh GET (deduplicated)
    mem.resetCounts()
    const warmSnap = await openObjectLogSnapshot(mem.bucket, prefix)
    const missingKeys = Array.from({ length: 20 }, (_, i) => `log/l1/c/${String(900 + i).padStart(64, '0')}`)
    const misses = await warmSnap.casStore.getMany!(missingKeys)
    expect(misses.every(v => v === null)).toBe(true)
    expect(mem.counts().getKeys.filter(k => k.includes('log-cas-kv/')).length).toBe(0)
    const manifestGets = mem.counts().getKeys.filter(k => k === `${prefix}log-cas-store/manifest`).length
    expect(manifestGets).toBeLessThanOrEqual(1)
    expect(mem.counts().getCount).toBeLessThanOrEqual(2)
  })

  it('createReadOnlyObjectLogStore lazily opens one snapshot across calls and rejects writes', async () => {
    const { createReadOnlyObjectLogStore } = await import('./object-bytes-store.js')
    clearObjectStoreCaches()
    const mem = createMemoryBucket()
    const prefix = 'logs/ro-snap/'
    await transactObjectLogStore(mem.bucket, prefix, async s => {
      await s.casStore.put('cas/pub/a', utf8('alpha'))
      await s.casStore.put('cas/pub/b', utf8('beta'))
    })
    clearObjectStoreCaches()
    mem.resetCounts()
    const ro = createReadOnlyObjectLogStore(mem.bucket, prefix, 'casStore')
    expect(await ro.get('cas/pub/a')).toEqual(utf8('alpha'))
    expect(await ro.getMany!(['cas/pub/a', 'cas/pub/b'])).toEqual([utf8('alpha'), utf8('beta')])
    // Manifest opened at most once across both calls
    const manifestGets = mem.counts().getKeys.filter(k => k === `${prefix}log-store/manifest`).length
    expect(manifestGets).toBeLessThanOrEqual(1)
    await expect(ro.put('cas/pub/c', utf8('gamma'))).rejects.toThrow('OBJECT_LOG_STORE_READ_ONLY')
  })
})
