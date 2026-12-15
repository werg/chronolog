import { describe, expect, it } from 'vitest'
import { bytesToHex, encodeCanonicalCbor, hashDomainSync, hexToBytes, perfCounters, utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from './bytes-store.js'
import { ContentAddressedStore, computeCasHash, encodeCasNode, hashCasNode } from './cas.js'

describe('exact-byte CAS verification reuse', () => {
  it('checks a bare leaf once, reuses verified bytes and refuses a changed payload', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const bytes = utf8('plain leaf for warm page imports')
    const hash = bytesToHex(hashDomainSync('cas', encodeCasNode(bytes)))
    const cold = perfCounters().sha256Sync ?? 0
    expect(await cas.putManyVerified([{ hash, bytes, partition: 'private' }])).toBe(1)
    expect((perfCounters().sha256Sync ?? 0) - cold).toBe(1)
    const before = perfCounters().sha256Sync ?? 0
    const independent = new ContentAddressedStore({ store: new MemoryBytesStore() })
    expect(await independent.putManyVerified([{ hash, bytes, partition: 'private' }])).toBe(1)
    expect((perfCounters().sha256Sync ?? 0) - before).toBe(0)
    expect(await store.get(`cas/priv/${hash}`)).toEqual(encodeCasNode(bytes))
    bytes[0] = 0
    await expect(cas.putManyVerified([{ hash, bytes, partition: 'public' }])).rejects.toThrow('CAS_NODE_HASH_MISMATCH')
    expect(await cas.get(hash, 'public')).toBeNull()
    // A bare leaf can itself contain a complete encoded node.
    const nested = encodeCasNode(bytes)
    const outer = computeCasHash(nested)
    await cas.putManyVerified([{ hash: outer, bytes: nested, partition: 'public' }])
    expect((await cas.get(outer, 'public'))?.bytes).toEqual(nested)
  })

  it('reuses already validated canonical structure without skipping a new partition write', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const encoded = encodeCasNode(utf8('same canonical structure, separate durable partition'))
    const hash = hashCasNode(encoded)
    await cas.putManyVerified([{ hash, bytes: encoded, partition: 'private' }])
    const before = perfCounters()
    expect(await cas.putManyVerified([{ hash, bytes: encoded, partition: 'public' }])).toBe(1)
    expect(perfCounters()['cbor.encode'] ?? 0).toBe(before['cbor.encode'] ?? 0)
    expect(perfCounters()['cbor.decode'] ?? 0).toBe(before['cbor.decode'] ?? 0)
    expect(await cas.getRaw(hash, 'public')).toEqual(encoded)

    // Merely indexing an exact hash is not proof that its links are in canonical order.
    const unsorted = encodeCanonicalCbor([utf8('indexed noncanonical link order'), [hexToBytes('22'.repeat(32)), hexToBytes('11'.repeat(32))]])
    const invalid = hashCasNode(unsorted)
    cas.indexPersistedEntry({ key: `cas/pub/${invalid}`, value: unsorted })
    expect(cas.getSync(invalid, 'public')).not.toBeNull()
    await expect(cas.putManyVerified([{ hash: invalid, bytes: unsorted, partition: 'public' }])).rejects.toThrow('CAS_NODE_NOT_CANONICAL')
  })

  it('reuses verified bytes across stores without granting presence, visibility or durability', async () => {
    const encoded = encodeCasNode(utf8('same logical node in independent stores'))
    const hash = hashCasNode(encoded)
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    expect(cas.hasSync(hash)).toBe(false)
    expect(await cas.get(hash)).toBeNull()
    const before = perfCounters().sha256Sync ?? 0
    expect(await cas.putManyVerified([{ hash, bytes: encoded.slice(), partition: 'private' }])).toBe(1)
    expect(perfCounters().sha256Sync ?? 0).toBe(before)
    expect(await cas.get(hash, 'public')).toBeNull()
    const reopened = new ContentAddressedStore({ store })
    expect(await reopened.getRaw(hash, 'private')).toEqual(encoded)
    expect(perfCounters().sha256Sync ?? 0).toBe(before)
    expect(await reopened.get(hash, 'public')).toBeNull()
    expect(await store.get(`cas/priv/${hash}`)).toEqual(encoded)
  })

  it.each([false, true])('repairs corrupt public bytes despite indexed presence (previouslyWritten=%s)', async previouslyWritten => {
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
    const raw = encodeCasNode(utf8('verified replacement bytes')), hash = hashCasNode(raw)
    await cas.retention.commit({})
    if (previouslyWritten) await cas.putRaw(hash, raw, 'public')
    await store.put(`cas/pub/${hash}`, encodeCasNode(utf8('corrupt persisted content')))
    cas.indexPersistedKey(`cas/pub/${hash}`)
    await cas.putRaw(hash, raw, 'public')
    expect(await store.get(`cas/pub/${hash}`)).toEqual(raw)
    expect(await new ContentAddressedStore({ store }).getRaw(hash, 'public')).toEqual(raw)
  })

  it('captures verified bytes and rejects changed ingress or corrupted storage', async () => {
    const encoded = encodeCasNode(utf8('immutable verification evidence'))
    const original = encoded.slice()
    const hash = hashCasNode(encoded)
    encoded[encoded.length - 1] = encoded[encoded.length - 1]! ^ 1
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    await expect(cas.putManyVerified([{ hash, bytes: encoded, partition: 'private' }])).rejects.toThrow('CAS_NODE_HASH_MISMATCH')
    expect(await store.get(`cas/priv/${hash}`)).toBeNull()
    await store.put(`cas/priv/${hash}`, encoded)
    await expect(cas.getRaw(hash, 'private')).rejects.toThrow('CAS_CORRUPT')
    await expect(cas.get(hash, 'private')).rejects.toThrow('CAS_CORRUPT')
    expect(cas.hasSync(hash, 'private')).toBe(false)
    await store.put(`cas/priv/${hash}`, original)
    expect(await cas.getRaw(hash, 'private')).toEqual(original)
  })

  it('copies Node Buffer inputs whose slice method aliases their storage', async () => {
    const encoded = Buffer.from(encodeCasNode(utf8('independent Buffer verification evidence')))
    const original = Uint8Array.from(encoded)
    const hash = hashCasNode(encoded)
    encoded[encoded.length - 2] = encoded[encoded.length - 2]! ^ 1 // Keep canonical CBOR while changing the payload.
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await expect(cas.putRaw(hash, encoded, 'private')).rejects.toThrow('CAS_HASH_MISMATCH')
    expect(cas.hasSync(hash)).toBe(false)
    await cas.putRaw(hash, original, 'private')
    expect(await cas.getRaw(hash, 'private')).toEqual(original)
  })

  it.each(['put', 'putVerified', 'putRaw', 'putManyVerified'])('captures %s inputs before asynchronous persistence', async method => {
    const payload = Buffer.from('captured before persistence yields'), original = Uint8Array.from(payload)
    const links = ['31'.repeat(32)], expectedLinks = [...links]
    const raw = Buffer.from(encodeCasNode(payload, links)), expectedRaw = Uint8Array.from(raw)
    const hash = computeCasHash(payload, links)
    const store = new MemoryBytesStore()
    let entered!: () => void, release!: () => void
    const started = new Promise<void>(resolve => { entered = resolve })
    const hold = new Promise<void>(resolve => { release = resolve })
    const cas = new ContentAddressedStore({ store: {
      get: key => store.get(key),
      put: async (key, bytes) => { entered(); await hold; await store.put(key, bytes) },
    } })
    const pending = method === 'put' ? cas.put(payload, links)
      : method === 'putVerified' ? cas.putVerified(hash, payload, links)
        : method === 'putRaw' ? cas.putRaw(hash, raw)
          : cas.putManyVerified([{ hash, bytes: raw, partition: 'private' }])
    await started
    payload.fill(0); raw.fill(0); links.splice(0)
    release()
    await pending
    expect(cas.getSync(hash, 'private')).toEqual({ bytes: original, links: expectedLinks })
    expect(await cas.getRaw(hash, 'private')).toEqual(expectedRaw)
    expect(await new ContentAddressedStore({ store }).get(hash, 'private')).toEqual({ bytes: original, links: expectedLinks })
  })

  it('owns staged Buffer data and persisted entries, and returns independent raw views', async () => {
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
    const payload = Buffer.from('staged Buffer stays owned'), original = Uint8Array.from(payload)
    const batch = cas.beginBatch()
    const hash = cas.putSync(payload)
    payload.fill(0)
    expect(cas.getSync(hash)?.bytes).toEqual(original)
    await cas.flushBatch(batch)
    const encoded = (await store.get(`cas/priv/${hash}`))!
    const indexed = Buffer.from(encoded)
    const cold = new ContentAddressedStore({ store })
    cold.indexPersistedEntry({ key: `cas/priv/${hash}`, value: indexed })
    indexed.fill(0)
    expect(await cold.getRaw(hash)).toEqual(encoded)
    const bufferStore = new ContentAddressedStore({ store: {
      get: async key => { const bytes = await store.get(key); return bytes === null ? null : Buffer.from(bytes) },
      put: (key, bytes) => store.put(key, bytes),
    } })
    expect((await bufferStore.get(hash))?.bytes).toEqual(original)
    const returned = (await bufferStore.getRaw(hash))!
    returned.fill(0)
    expect(await bufferStore.getRaw(hash)).toEqual(encoded)
  })

  it('still validates canonical structure after an exact hash match', async () => {
    const hashA = '11'.repeat(32), hashB = '22'.repeat(32)
    const unsorted = encodeCanonicalCbor([utf8('unordered links'), [hexToBytes(hashB), hexToBytes(hashA)]])
    const hash = hashCasNode(unsorted)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await expect(cas.putRaw(hash, unsorted, 'public')).rejects.toThrow('CAS_NODE_NOT_CANONICAL')
    await expect(cas.putManyVerified([{ hash, bytes: unsorted, partition: 'public' }])).rejects.toThrow('CAS_NODE_NOT_CANONICAL')
    expect(cas.hasSync(hash)).toBe(false)
  })

  it('does not publish cached verification as a successful failed write', async () => {
    const encoded = encodeCasNode(utf8('hash computation is not persistence'))
    const hash = hashCasNode(encoded)
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store: {
      get: key => store.get(key), put: async () => { throw new Error('storage unavailable') },
    } })
    await expect(cas.putRaw(hash, encoded, 'private')).rejects.toThrow('storage unavailable')
    expect(cas.hasSync(hash)).toBe(false)
    expect(cas.getSync(hash)).toBeNull()
    expect(await store.get(`cas/priv/${hash}`)).toBeNull()
  })

  it('leaves large content outside the bounded verification memo', async () => {
    const encoded = encodeCasNode(new Uint8Array(131_072).fill(31))
    const hash = hashCasNode(encoded)
    const store = new MemoryBytesStore()
    await store.put(`cas/priv/${hash}`, encoded)
    const cas = new ContentAddressedStore({ store })
    const before = perfCounters().sha256Sync ?? 0
    expect(await cas.getRaw(hash)).toEqual(encoded)
    expect(perfCounters().sha256Sync ?? 0).toBe(before + 1)
  })
})
