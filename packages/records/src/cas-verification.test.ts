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

  it('still validates canonical structure after an exact hash match', async () => {
    const hashA = '11'.repeat(32), hashB = '22'.repeat(32)
    const unsorted = encodeCanonicalCbor([utf8('unordered links'), [hexToBytes(hashB), hexToBytes(hashA)]])
    const hash = hashCasNode(unsorted)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await expect(cas.putRaw(hash, unsorted, 'public')).rejects.toThrow('CAS_NODE_NOT_CANONICAL')
    await expect(cas.putManyVerified([{ hash, bytes: unsorted, partition: 'public' }])).rejects.toThrow('CAS_NODE_NOT_CANONICAL')
    expect(cas.hasSync(hash)).toBe(false)
    // Merely indexing an exact hash is not proof that its links are in canonical order.
    cas.indexPersistedEntry({ key: `cas/pub/${hash}`, value: unsorted })
    await expect(cas.putManyVerified([{ hash, bytes: unsorted, partition: 'public' }])).rejects.toThrow('CAS_NODE_NOT_CANONICAL')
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
})
