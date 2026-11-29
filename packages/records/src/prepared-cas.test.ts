import { describe, expect, it } from 'vitest'
import { encodeCanonicalCbor, perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from './bytes-store.js'
import { ContentAddressedStore, computeCasHash, hashCasNode, prepareCasNode, type PreparedCasNode } from './cas.js'
import { putSharedValue, readSharedValue, sharedRef } from './shared-values.js'

describe('prepared canonical CAS nodes', () => {
  it.each(['Uint8Array', 'Buffer'])('copies %s inputs, preserves canonical hashes and refuses forged handles or oversized nodes', async kind => {
    const bytes = kind === 'Buffer' ? Buffer.from('prepared immutable payload') : utf8('prepared immutable payload')
    const original = Uint8Array.from(bytes)
    const links = ['b'.repeat(64), 'a'.repeat(64), 'b'.repeat(64)]
    const prepared = prepareCasNode(bytes, links)
    const expected = computeCasHash(original, links)
    bytes.fill(0)
    links.splice(0)
    expect(prepared.hash).toBe(expected)
    expect(Object.isFrozen(prepared)).toBe(true)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    expect(await cas.putPrepared(prepared, 'public')).toBe(expected)
    expect(cas.getSync(expected, 'public')).toEqual({ bytes: original, links: ['a'.repeat(64), 'b'.repeat(64)] })
    // A mutable returned cache view cannot alter the opaque reusable encoding.
    cas.getSync(expected, 'public')!.bytes.fill(0)
    const another = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await another.putPrepared(prepared, 'private')
    expect(another.getSync(expected, 'private')?.bytes).toEqual(original)
    const forged = { hash: prepared.hash, byteLength: prepared.byteLength } as PreparedCasNode
    await expect(cas.putPrepared(forged)).rejects.toThrow('CAS_PREPARED_NODE_INVALID')
    expect(() => cas.putPreparedSync(forged)).toThrow('CAS_PREPARED_NODE_INVALID')
    const small = new ContentAddressedStore({ store: new MemoryBytesStore(), maxChunkBytes: 1 })
    await expect(small.putPrepared(prepared)).rejects.toThrow('CAS_CHUNK_TOO_LARGE')
    expect(() => small.putPreparedSync(prepared)).toThrow('CAS_CHUNK_TOO_LARGE')
  })

  it('honors partition writes and durability on every reuse, including concurrent replay rollback', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const prepared = prepareCasNode(utf8('same canonical bytes'))
    const batch = cas.beginBatch()
    await cas.putPrepared(prepared, 'private', { staged: true })
    expect(cas.getSync(prepared.hash, 'public')).toBeNull()
    expect(await store.keys('cas/')).toEqual([])
    await cas.putPrepared(prepared, 'public')
    cas.rollbackBatch(batch)
    const reopened = new ContentAddressedStore({ store })
    await reopened.preload()
    expect(reopened.getSync(prepared.hash, 'public')?.bytes).toEqual(utf8('same canonical bytes'))
    expect(reopened.getSync(prepared.hash, 'private')).toBeNull()
    // Opting into staging outside a batch remains a durable operation.
    await reopened.putPrepared(prepared, 'private', { staged: true })
    expect([...(await store.keys('cas/'))].sort()).toEqual([`cas/priv/${prepared.hash}`, `cas/pub/${prepared.hash}`])
  })

  it('persists a second partition added while another batch is flushing the same hash', async () => {
    const store = new MemoryBytesStore()
    let entered!: () => void, resume!: () => void
    const flushing = new Promise<void>(resolve => { entered = resolve })
    const hold = new Promise<void>(resolve => { resume = resolve })
    let firstWrite = true
    const pauseFirstWrite = async (): Promise<void> => {
      if (firstWrite) { firstWrite = false; entered(); await hold }
    }
    const cas = new ContentAddressedStore({ store: {
      get: store.get.bind(store),
      put: async (key, bytes) => { await pauseFirstWrite(); await store.put(key, bytes) },
      putMany: async entries => { await pauseFirstWrite(); await store.putMany(entries) },
    } })
    const prepared = prepareCasNode(utf8('shared between concurrent batches'))
    const firstBatch = cas.beginBatch()
    const secondBatch = cas.beginBatch()
    await cas.putPrepared(prepared, 'private', { staged: true })
    const firstFlush = cas.flushBatch(firstBatch)
    await flushing
    await cas.putPrepared(prepared, 'public', { staged: true })
    resume()
    await firstFlush
    await cas.flushBatch(secondBatch)
    const reopened = new ContentAddressedStore({ store })
    expect((await reopened.get(prepared.hash, 'private'))?.bytes).toEqual(utf8('shared between concurrent batches'))
    expect((await reopened.get(prepared.hash, 'public'))?.bytes).toEqual(utf8('shared between concurrent batches'))
  })

  it.each([false, true])('keeps prepared memo buffers private across the external store boundary (staged=%s)', async staged => {
    const store = new MemoryBytesStore()
    const prepared = prepareCasNode(utf8('immutable across store writes'))
    const cas = new ContentAddressedStore({ store: {
      get: store.get.bind(store),
      put: async (key, bytes) => { await store.put(key, bytes); bytes.fill(0) },
      putMany: async entries => { await store.putMany(entries); for (const entry of entries) entry.value.fill(0) },
    } })
    const batch = staged ? cas.beginBatch() : undefined
    await cas.putPrepared(prepared, 'public', { staged })
    if (batch !== undefined) {
      await cas.putPrepared(prepareCasNode(utf8('another node exercises putMany')), 'public', { staged: true })
      await cas.flushBatch(batch)
    }
    expect(hashCasNode((await cas.getRaw(prepared.hash, 'public'))!)).toBe(prepared.hash)
    const other = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await other.putPrepared(prepared, 'private')
    expect(hashCasNode((await other.getRaw(prepared.hash, 'private'))!)).toBe(prepared.hash)
  })
})

describe('memoized shared-value writes', () => {
  it('reuses encoding and hashing without changing scalar roots or write limits', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const value = { accepted: true, code: null, count: 17, topics: ['memoized-writer-fixture'] }
    const first = await putSharedValue(cas, value, 'public')
    resetPerfCounters()
    expect(await putSharedValue(cas, value, 'public')).toBe(first)
    expect(perfCounters()['cbor.encode'] ?? 0).toBe(0)
    expect(perfCounters().sha256Sync ?? 0).toBe(0)
    expect(await readSharedValue(cas, first, 'public')).toEqual(value)
    const scalar = await putSharedValue(cas, '17', 'public')
    expect(scalar).toBe(`cas:sha256-${computeCasHash(encodeCanonicalCbor(['chronolog-shared/v2', 'string', '17']))}`)
    expect(await putSharedValue(cas, 17, 'public')).not.toBe(scalar)
    await expect(putSharedValue(cas, value, 'public', { maxNodes: 1 })).rejects.toThrow('SHARED_VALUE_NODES_EXCEEDED')
    await expect(putSharedValue(cas, value, 'public', { maxDepth: 1 })).rejects.toThrow('SHARED_VALUE_DEPTH_EXCEEDED')
    await expect(putSharedValue(cas, '17', 'public', { maxBytes: 1 })).rejects.toThrow('SHARED_VALUE_BYTES_EXCEEDED')
  })

  it('persists warm nodes in a new store and never turns a private reference into a public one', async () => {
    const value = { note: 'reusable scoped value', count: 9 }
    const first = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const ref = await putSharedValue(first, value, 'private')
    await expect(putSharedValue(first, sharedRef(ref), 'public')).rejects.toThrow('SHARED_VALUE_MISSING_DEPENDENCY')
    const store = new MemoryBytesStore()
    const second = new ContentAddressedStore({ store })
    const batch = second.beginBatch()
    expect(await putSharedValue(second, value, 'private', { staged: true })).toBe(ref)
    second.rollbackBatch(batch)
    expect(await store.keys('cas/')).toEqual([])
    expect(await putSharedValue(second, value, 'public')).toBe(ref)
    const reopened = new ContentAddressedStore({ store })
    expect(await readSharedValue(reopened, ref, 'public')).toEqual(value)
    await expect(readSharedValue(reopened, ref, 'private')).rejects.toThrow('SHARED_VALUE_MISSING_DEPENDENCY')
    await second.collectGarbage([])
    expect(await store.keys('cas/')).toEqual([])
    expect(await putSharedValue(second, value, 'public')).toBe(ref)
    expect(await readSharedValue(new ContentAddressedStore({ store }), ref, 'public')).toEqual(value)
  })
})
