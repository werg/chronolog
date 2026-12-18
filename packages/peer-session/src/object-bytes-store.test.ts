import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import {
  clearObjectStoreCaches,
  createLog,
  createLogIdentity,
  createObjectLogStore,
  LogService,
  openObjectLogSnapshot,
  sweepObjectLogGarbage,
  transactObjectLogStore,
  type ObjectStorageBucket,
  type ObjectStoragePutOptions,
} from './log-service.js'
import { LogApplicationSession } from './log-application.js'
import { MemoryBytesStore } from '@chronolog/records'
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
  it('routes bulk CAS batches into Bloom-indexed packs and keeps small CoW deltas direct', async () => {
    clearObjectStoreCaches()
    const mem = createMemoryBucket()
    const prefix = 'logs/t1/'

    // Bulk batch (> casPackThreshold=4) packs into log-cas-store/manifest with a Bloom filter
    const bulk = Array.from({ length: 12 }, (_, i) => ({ key: `bulk-${i}`, value: utf8(`payload-${i}`) }))
    await transactObjectLogStore(mem.bucket, prefix, async s => {
      await s.casStore.putMany!(bulk)
    }, { casPackThreshold: 4 })
    expect(mem.objects.has(`${prefix}log-cas-store/manifest`)).toBe(true)
    expect(mem.objects.has(`${prefix}log-cas-kv/bulk-0`)).toBe(false)

    // Small interactive CoW delta (<= casPackThreshold) writes directly to log-cas-kv/ without rewriting packs
    const packManifestBefore = mem.objects.get(`${prefix}log-cas-store/manifest`)!.etag
    await transactObjectLogStore(mem.bucket, prefix, async s => {
      await s.casStore.put('delta-1', utf8('cow-page'))
    }, { casPackThreshold: 4 })
    expect(mem.objects.get(`${prefix}log-cas-store/manifest`)!.etag).toBe(packManifestBefore)
    expect(mem.objects.has(`${prefix}log-cas-kv/delta-1`)).toBe(true)

    // Cold isolate reads: Bloom filter skips packed index packs for direct keys and avoids 404 probes for packed keys
    clearObjectStoreCaches()
    mem.resetCounts()
    const snap = await openObjectLogSnapshot(mem.bucket, prefix)
    expect(await snap.casStore.get('bulk-7')).toEqual(utf8('payload-7'))
    expect(mem.counts().getKeys.some(k => k.includes('log-cas-kv/bulk-7'))).toBe(false)

    mem.resetCounts()
    expect(await snap.casStore.get('delta-1')).toEqual(utf8('cow-page'))
    expect(mem.counts().getKeys.some(k => k.includes('log-cas-store/index/'))).toBe(false)
    expect(mem.counts().getKeys).toContain(`${prefix}log-cas-kv/delta-1`)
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
    const hostIdentity = createLogIdentity({ accountId: 'host' })
    const alice = createLogIdentity({ accountId: 'alice' })

    const openService = () => new LogService({
      identity: hostIdentity,
      store: createObjectLogStore(mem.bucket, prefix, 'store'),
      casStore: createObjectLogStore(mem.bucket, prefix, 'casStore'),
    })

    const host1 = openService()
    const genesis = await createLog(host1, {
      finality: notaryPolicy(hostIdentity.publicKeyHex, { slackMs: 20, intervalMs: 0 }),
      creator: alice,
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
      identity: createLogIdentity({ accountId: 'bob' }),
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
})
