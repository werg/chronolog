import { describe, expect, it } from 'vitest'
import { assertCanonicalCbor, bytesToHex, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hashDomainSync, hexToBytes, perfCounters, utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from './bytes-store.js'
import { ContentAddressedStore, computeCasHash, decodeCasNode, encodeCasNode, hashCasNode } from './cas.js'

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

  // The store, its cache and the memo of verified bytes share one buffer for a node: what they give away and what they are given must not be it
  it('hands out nodes that may be changed, and keeps its own as they were', async () => {
    const store = new MemoryBytesStore(), writer = new ContentAddressedStore({ store })
    const texts = ['short', 'compressible '.repeat(400)], hashes: string[] = []
    for (const text of texts) for (const partition of ['public', 'private'] as const) {
      const encoded = encodeCasNode(utf8(`${partition} ${text}`)), hash = computeCasHash(utf8(`${partition} ${text}`))
      hashes.push(hash)
      if (text === 'short') await writer.putRaw(hash, encoded, partition)
      else await writer.putManyVerified([{ hash, bytes: encoded, partition }])
      encoded.fill(0) // what was given
    }
    const reads: readonly ((cas: ContentAddressedStore, hash: string) => Promise<Uint8Array>)[] = [
      async (cas, hash) => (await cas.get(hash))!.bytes,
      async (cas, hash) => (await cas.get(hash, 'any', { cache: false }))!.bytes,
      async (cas, hash) => (await cas.getMany([hash]))[0]!.bytes,
      async (cas, hash) => (await cas.getMany([hash], 'any', { cache: false }))[0]!.bytes,
      async (cas, hash) => (await cas.getRaw(hash))!,
      async (cas, hash) => (await cas.getRawMany([{ hash, partition: 'any' }]))[0]!,
    ]
    for (const cas of [writer, new ContentAddressedStore({ store })]) {
      for (const hash of hashes) for (const read of reads) (await read(cas, hash)).fill(0)
      for (const hash of hashes) {
        const { bytes } = (await cas.get(hash))!
        expect(computeCasHash(bytes)).toBe(hash)
        expect(hashCasNode((await cas.getRaw(hash))!)).toBe(hash)
        expect((await new ContentAddressedStore({ store }).get(hash))!.bytes).toEqual(bytes)
      }
    }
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

describe('a node\'s encoding', () => {
  const link = (i: number) => bytesToHex(hashDomainSync('cas', utf8(String(i))))
  const written = (data: Uint8Array, links: readonly string[]) => encodeCanonicalCbor([data, links.map(hexToBytes)])
  /** What the general decoder makes of `encoded`: the node, or the error it names. */
  const general = (encoded: Uint8Array) => {
    try {
      const value = assertCanonicalCbor(encoded, DEFAULT_DECODE_LIMITS)
      if (!Array.isArray(value) || value.length !== 2 || !(value[0] instanceof Uint8Array) || !Array.isArray(value[1])) return 'CAS_NODE_INVALID'
      if (value[1].some(item => !(item instanceof Uint8Array) || item.length !== 32)) return 'CAS_NODE_LINK_INVALID'
      return { bytes: value[0], links: (value[1] as Uint8Array[]).map(bytesToHex) }
    } catch (error) { return (error as Error).message }
  }
  const decoded = (encoded: Uint8Array) => { try { return decodeCasNode(encoded) } catch (error) { return (error as Error).message } }

  it('is canonical CBOR at every length of a head, and read back as written', () => {
    for (const size of [0, 1, 23, 24, 255, 256, 4096, 65_535, 65_536, 70_000]) {
      for (const count of [0, 1, 23, 24, 300]) {
        const data = Uint8Array.from({ length: size }, (_, i) => i * 7), links = Array.from({ length: count }, (_, i) => link(i)).sort()
        const encoded = encodeCasNode(data, links)
        expect(encoded).toEqual(written(data, links))
        expect(decodeCasNode(encoded)).toEqual({ bytes: data, links })
      }
    }
  })

  it('is refused, with the same error, wherever canonical CBOR of a node is changed, cut, extended or written longer', () => {
    const samples = [encodeCasNode(utf8('ab')), encodeCasNode(new Uint8Array(30), [link(1)]), encodeCasNode(new Uint8Array(300), [link(1), link(2)].sort())]
    let refused = 0
    const check = (encoded: Uint8Array) => { const want = general(encoded); expect(decoded(encoded)).toEqual(want); if (typeof want === 'string') refused++ }
    for (const sample of samples) {
      const heads = [...sample.keys()].filter(i => i < 6 || i > sample.length - 72)
      for (const i of heads) for (const value of [0, 1, 0x18, 0x20, 0x40, 0x57, 0x58, 0x59, 0x5b, 0x5f, 0x80, 0x82, 0x83, 0x98, 0x9f, 0xff]) check(sample.map((b, at) => at === i ? value : b))
      for (let i = 0; i < sample.length; i += 1 + (sample.length >> 6)) check(sample.slice(0, i))
      check(Uint8Array.of(...sample, 0))
    }
    // Heads longer than they need be: of the array, the data, the list and a link
    const body = utf8('ab'), id = hexToBytes(link(1))
    for (const [array, data, list, name] of [[[0x98, 2], [0x42], [0x81], [0x58, 32]], [[0x82], [0x58, 2], [0x81], [0x58, 32]], [[0x82], [0x59, 0, 2], [0x81], [0x58, 32]], [[0x82], [0x42], [0x98, 1], [0x58, 32]], [[0x82], [0x42], [0x81], [0x59, 0, 32]]] as const) {
      const longer = Uint8Array.of(...array, ...data, ...body, ...list, ...name, ...id)
      expect(general(longer)).toMatch(/shortest/u)
      check(longer)
    }
    expect(refused).toBeGreaterThan(300)
  })
})
