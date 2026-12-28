import { deflateSync } from 'fflate'
import { describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import {
  casBodyEncoding,
  decodeCasBody,
  encodeCasBody,
  inflateRawBounded,
  isCompressedCasBody,
} from './cas-body-encoding.js'
import { casNodeHashMatches, ContentAddressedStore, encodeCasNode, hashCasNode, hashCasNodes, inflateCasTransferFrame, plainCasTransferBodies, plainCasTransferBody, PUBLIC_CAS_STORE_PREFIX } from './cas.js'
import { MemoryBytesStore } from './bytes-store.js'
import { plainPrivateCasValue } from './private-cas-envelope.js'

const SCOPE = 'ab'.repeat(32)

/** A deterministic 4 KiB "RAM page": mostly zero with a little structure, like guest memory. */
function ramPage(seed: number): Uint8Array {
  const page = new Uint8Array(4096)
  for (let i = 0; i < 48; i++) page[(seed * 131 + i * 89) % 4096] = (seed + i) & 0xff
  return page
}
function textPage(seed: number): Uint8Array {
  return new TextEncoder().encode(`export function f${seed}(x) { return x + ${seed} }\n`.repeat(80))
}
function randomBytes(length: number, seed: number): Uint8Array {
  const out = new Uint8Array(length)
  let x = seed * 2654435761 >>> 0 || 1
  for (let i = 0; i < length; i++) { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; out[i] = x & 0xff }
  return out
}
function frame(plainLength: number, deflated: Uint8Array): Uint8Array {
  const out = new Uint8Array(8 + deflated.byteLength)
  out.set([0x43, 0x5a, 0x42, 0x01])
  new DataView(out.buffer).setUint32(4, plainLength)
  out.set(deflated, 8)
  return out
}

describe('CAS body encoding', () => {
  it('rejects corrupt, truncated, oversized and over-long streams without allocating past the bound', () => {
    const page = encodeCasNode(ramPage(2))
    const body = encodeCasBody(page)
    const flipped = body.slice(); flipped[12] = flipped[12]! ^ 0xff
    expect(() => decodeCasBody(flipped, 1 << 20)).toThrow(/CAS_BODY_INVALID/u)
    expect(() => decodeCasBody(body.subarray(0, body.byteLength - 4), 1 << 20)).toThrow(/CAS_BODY_INVALID/u)
    expect(() => decodeCasBody(body, page.byteLength - 1)).toThrow(/declared length out of bounds/u)
    expect(() => decodeCasBody(Uint8Array.of(1, 2, 3), 1 << 20)).toThrow(/unknown encoding/u)
    // A bomb: 16 MiB of zeros declared as 4 KiB. The output buffer is the declared size plus one.
    const bomb = frame(4096, deflateSync(new Uint8Array(16 * 1024 * 1024), { level: 1 }))
    expect(bomb.byteLength).toBeLessThan(32 * 1024)
    expect(() => decodeCasBody(bomb, 1 << 20)).toThrow(/length mismatch/u)
    // A bomb that declares its true size is refused by the bound before inflating.
    expect(() => decodeCasBody(frame(64 * 1024 * 1024, deflateSync(new Uint8Array(16))), 4 * 1024 * 1024)).toThrow(/out of bounds/u)
    // A stream that inflates exactly to its declared length but is not a CAS node.
    expect(() => decodeCasBody(frame(1024, deflateSync(new Uint8Array(1024))), 1 << 20)).toThrow(/length mismatch/u)
  })
})

describe('CAS at-rest compression', () => {
  it('stores compressed bodies, reads them sync and async, and keeps every hash', async () => {
    const store = new MemoryBytesStore()
    const writer = new ContentAddressedStore({ store })
    const plainWriter = new ContentAddressedStore({ store, compression: 'none' })
    const pages = [ramPage(3), textPage(4), randomBytes(4096, 5)]
    const hashes = [] as string[]
    for (const page of pages) hashes.push(await writer.put(page, [], 'public'))
    const plain = await plainWriter.put(ramPage(6), [], 'public')
    for (const [index, page] of pages.entries()) expect(hashes[index]).toBe(hashCasNode(encodeCasNode(page)))

    const stored = await Promise.all([...hashes, plain].map(hash => store.get(`${PUBLIC_CAS_STORE_PREFIX}${hash}`)))
    expect(stored.map(value => casBodyEncoding(value!))).toEqual(['deflate-raw', 'deflate-raw', 'identity', 'identity'])

    // A fresh reader over the same store: both encodings read, sync after a fault.
    const reader = new ContentAddressedStore({ store })
    reader.markPartial()
    for (const [index, hash] of [...hashes, plain].entries()) {
      expect(reader.getSync(hash)).toBeNull()
      expect(await reader.ensureLoaded(hash, 'public')).toBe(true)
      expect(reader.getSync(hash, 'public')!.bytes).toEqual(index < 3 ? pages[index] : ramPage(6))
      expect(await reader.getRaw(hash, 'public')).toEqual(encodeCasNode(index < 3 ? pages[index]! : ramPage(6)))
    }
    const preloaded = new ContentAddressedStore({ store })
    await preloaded.preload()
    expect(preloaded.getSync(hashes[0]!)!.bytes).toEqual(pages[0])
  })

  it('a store that packs its values gets the pages of a memory as they are, in few transactions, and whoever asks gets them compressed', async () => {
    class Packs extends MemoryBytesStore {
      readonly packsValues = true
      override readonly conditionalBatchLimit: number = 2048
      batches = 0
      override async conditionalBatch(...[condition, changes, options]: Parameters<MemoryBytesStore['conditionalBatch']>): Promise<boolean> {
        if (changes.length > this.conditionalBatchLimit) throw new Error('BYTES_STORE_BATCH_LIMIT')
        this.batches += 1
        for (let at = 0; at < changes.length; at += 100) if (!await super.conditionalBatch(at === 0 ? condition : null, changes.slice(at, at + 100), options)) return false
        return true
      }
    }
    const store = new Packs(), cas = new ContentAddressedStore({ store })
    const pages = Array.from({ length: 5000 }, (_, i) => { const page = ramPage(i); page.set([i & 0xff, i >> 8], 100); return page })
    resetPerfCounters()
    const batch = cas.beginBatch(), hashes = pages.map(page => cas.putSync(page, [], 'public'))
    const large = cas.putSync(new Uint8Array(20_000).fill(7), [], 'public')
    await cas.flushBatch(batch)
    // 8 MiB or 2046 nodes each, and three for the hold on them
    expect(store.batches).toBeLessThanOrEqual(3 + 3)
    expect(perfCounters()['cas.deflate']).toBe(1)
    expect(casBodyEncoding((await store.get(`${PUBLIC_CAS_STORE_PREFIX}${hashes[0]!}`))!)).toBe('identity')
    expect(casBodyEncoding((await store.get(`${PUBLIC_CAS_STORE_PREFIX}${large}`))!)).toBe('deflate-raw')
    const cold = new ContentAddressedStore({ store })
    for (const unread of [false, true]) {
      const [got] = await cold.getTransferBodies([hashes[3]!], 'deflate-raw', { unread })
      const { body, plainByteLength } = (got as { value: { body: Uint8Array; plainByteLength: number } }).value
      expect([isCompressedCasBody(body), plainByteLength]).toEqual([true, encodeCasNode(pages[3]!).byteLength])
      expect(casNodeHashMatches(hashes[3]!, decodeCasBody(body, 1 << 20))).toBe(true)
    }
    expect((await cold.getTransferBody(hashes[3]!, 'none'))!.body).toEqual(encodeCasNode(pages[3]!))
    expect((await cold.getMany(hashes.slice(0, 200), 'public')).map(node => node!.bytes)).toEqual(pages.slice(0, 200))
  })

  it('reports a corrupt compressed body as CAS corruption', async () => {
    const store = new MemoryBytesStore()
    const writer = new ContentAddressedStore({ store })
    const hash = await writer.put(ramPage(7), [], 'public')
    const key = `${PUBLIC_CAS_STORE_PREFIX}${hash}`
    const body = (await store.get(key))!
    const corrupt = body.slice(); corrupt[corrupt.byteLength - 2] = corrupt[corrupt.byteLength - 2]! ^ 0x55
    await store.put(key, corrupt)
    await expect(new ContentAddressedStore({ store }).get(hash, 'public')).rejects.toThrow(`CAS_CORRUPT: ${hash}`)
    // A well-formed frame of other bytes is caught by the hash check.
    await store.put(key, encodeCasBody(encodeCasNode(ramPage(8))))
    await expect(new ContentAddressedStore({ store }).get(hash, 'public')).rejects.toThrow(`CAS_CORRUPT: ${hash}`)
  })

  it('compresses private bodies inside their grant envelope, and checkpoints export them plain', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store, scope: SCOPE })
    const hash = await cas.put(textPage(9), [], 'private')
    const cipher = await cas.put(randomBytes(8192, 10), [], 'private')
    const value = (await store.get(`cas/priv/${hash}`))!
    expect(value.byteLength).toBeLessThan(encodeCasNode(textPage(9)).byteLength / 4)
    const plain = plainPrivateCasValue(value)
    expect(plain.byteLength).toBeGreaterThan(encodeCasNode(textPage(9)).byteLength)
    expect(plainPrivateCasValue(plain)).toBe(plain)
    const cipherValue = (await store.get(`cas/priv/${cipher}`))!
    expect(plainPrivateCasValue(cipherValue)).toBe(cipherValue)
    // A plain envelope (as a checkpoint restores it) reads the same node.
    await store.put(`cas/priv/${hash}`, plain)
    const reader = new ContentAddressedStore({ store, scope: SCOPE })
    await reader.preload()
    expect((await reader.get(hash, 'private'))!.bytes).toEqual(textPage(9))
  })
})

describe('CAS transfer bodies', () => {
  it('serves stored frames, accepts them from a peer, and rejects tampered ones', async () => {
    const source = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const leaf = await source.put(ramPage(11), [], 'public')
    const root = await source.put(textPage(12), [leaf], 'public')
    const sent = await source.collectSubgraph([root], { allowedPartition: 'public', compression: 'deflate-raw' })
    expect(sent.map(node => isCompressedCasBody(node.bytes))).toEqual([true, true])
    const plain = await source.collectSubgraph([root], { allowedPartition: 'public' })
    expect(plain.map(node => isCompressedCasBody(node.bytes))).toEqual([false, false])
    const transfer = await source.getTransferBody(leaf)
    expect(isCompressedCasBody(transfer!.body)).toBe(true)
    expect(transfer!.plainByteLength).toBe(encodeCasNode(ramPage(11)).byteLength)
    expect((await source.getTransferBody(leaf, 'none'))!.body).toEqual(encodeCasNode(ramPage(11)))

    for (const compression of ['deflate-raw', 'none'] as const) {
      const sink = new ContentAddressedStore({ store: new MemoryBytesStore(), compression })
      expect(await sink.putManyVerified(sent)).toBe(2)
      expect((await sink.get(root, 'public'))!.links).toEqual([leaf])
      const raw = new ContentAddressedStore({ store: new MemoryBytesStore(), compression })
      await raw.putRaw(leaf, transfer!.body, 'public')
      expect((await raw.get(leaf))!.bytes).toEqual(ramPage(11))
    }

    const tampered = sent[0]!.bytes.slice(); tampered[tampered.byteLength - 3] = tampered[tampered.byteLength - 3]! ^ 0x01
    const sink = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await expect(sink.putManyVerified([{ ...sent[0]!, bytes: tampered }])).rejects.toThrow(/HASH_MISMATCH/u)
    const other = encodeCasBody(encodeCasNode(ramPage(13)))
    await expect(sink.putManyVerified([{ hash: leaf, bytes: other, partition: 'public' }])).rejects.toThrow(/HASH_MISMATCH/u)
    await expect(sink.putRaw(leaf, other, 'public')).rejects.toThrow(/HASH_MISMATCH/u)
  })

  it('keeps a frame it received as it came instead of compressing the node again, and still checks the node', async () => {
    const plain = encodeCasNode(textPage(21), [])
    const hash = hashCasNode(plain)
    // Another host's encoder (fflate at level 1): a frame this store would never write itself
    const foreign = frame(plain.byteLength, deflateSync(plain, { level: 1 }))
    expect(foreign).not.toEqual(encodeCasBody(plain))
    const stored = async (bytes: (store: ContentAddressedStore) => Uint8Array, compression: 'deflate-raw' | 'none' = 'deflate-raw') => {
      const store = new MemoryBytesStore()
      const cas = new ContentAddressedStore({ store, compression })
      expect(await cas.putManyVerified([{ hash, bytes: bytes(cas), partition: 'public' }])).toBe(1)
      expect((await cas.get(hash, 'public'))!.bytes).toEqual(textPage(21))
      const reopened = new ContentAddressedStore({ store, compression })
      expect((await reopened.get(hash, 'public'))!.bytes).toEqual(textPage(21))
      return (await store.get(`cas/pub/${hash}`))!
    }
    // The frame itself, the plain bytes a fetch inflated from it, or a transfer's checked plain bytes
    expect(await stored(() => foreign.slice())).toEqual(foreign)
    expect(await stored(() => inflateCasTransferFrame(foreign.slice(), 1 << 20))).toEqual(foreign)
    expect(await stored(() => plainCasTransferBody(hash, foreign, 1 << 20))).toEqual(foreign)
    // Plain bytes no frame stands for are compressed by the store, as before; a store that keeps
    // bodies plain keeps them plain whatever came.
    expect(await stored(() => plain.slice())).toEqual(encodeCasBody(plain))
    expect(await stored(() => inflateCasTransferFrame(foreign.slice(), 1 << 20), 'none')).toEqual(plain)
    // A frame that inflates to other bytes than the name is refused, never stored.
    const other = frame(encodeCasNode(textPage(22), []).byteLength, deflateSync(encodeCasNode(textPage(22), []), { level: 1 }))
    const store = new MemoryBytesStore()
    await expect(new ContentAddressedStore({ store }).putManyVerified([{ hash, bytes: other, partition: 'public' }])).rejects.toThrow(/HASH_MISMATCH/u)
    await expect(new ContentAddressedStore({ store }).putManyVerified([{ hash, bytes: inflateCasTransferFrame(other, 1 << 20), partition: 'public' }])).rejects.toThrow(/HASH_MISMATCH/u)
    expect(await store.get(`cas/pub/${hash}`)).toBeNull()
  })
})

describe('inflateRawBounded (guest-visible inflate)', () => {
  it('gives the same answer on every host, including for streams native zlib would refuse', () => {
    const text = new TextEncoder().encode('chronolog '.repeat(200))
    expect(inflateRawBounded(deflateSync(text), 1 << 20)).toEqual(text)
    // A stored block whose NLEN is not ~LEN: native zlib throws "invalid stored block lengths",
    // fflate inflates it. The result must not depend on whether node:zlib is reachable.
    const badNlen = Uint8Array.of(0x01, 0x03, 0x00, 0x00, 0x00, 0x61, 0x62, 0x63)
    expect(inflateRawBounded(badNlen, 1 << 20)).toEqual(Uint8Array.of(0x61, 0x62, 0x63))
    // An empty stream is refused everywhere (fflate alone would return zero bytes, zlib throws).
    expect(() => inflateRawBounded(new Uint8Array(0), 1 << 20)).toThrow(/INFLATE_EMPTY_INPUT/u)
  })

  it('never allocates past its bound', () => {
    const zeros = new Uint8Array(4 * 1024 * 1024)
    const bomb = deflateSync(zeros, { level: 9 })
    expect(bomb.byteLength).toBeLessThan(8 * 1024)
    expect(() => inflateRawBounded(bomb, 1 << 20)).toThrow(/INFLATE_MAX_BYTES_EXCEEDED/u)
    // Exactly at the bound is accepted; one byte under it is not.
    expect(inflateRawBounded(bomb, zeros.byteLength).byteLength).toBe(zeros.byteLength)
    expect(() => inflateRawBounded(bomb, zeros.byteLength - 1)).toThrow(/INFLATE_MAX_BYTES_EXCEEDED/u)
    // The output buffer is sized by what the input can expand to, not by the cap.
    const small = deflateSync(Uint8Array.of(1, 2, 3))
    expect(inflateRawBounded(small, 1 << 30).buffer.byteLength).toBeLessThanOrEqual(small.byteLength * 1032 + 1)
  })

  it('reports a stored block that overruns the bound as INFLATE_MAX_BYTES_EXCEEDED', () => {
    // A valid final stored block holding "abc" (LEN 3, NLEN ~3). Copying it into a buffer shorter
    // than LEN must give the documented limit error, not the decoder's own RangeError.
    const stored = Uint8Array.of(0x01, 0x03, 0x00, 0xfc, 0xff, 0x61, 0x62, 0x63)
    for (const maxBytes of [0, 1, 2]) {
      expect(() => inflateRawBounded(stored, maxBytes)).toThrow(/^INFLATE_MAX_BYTES_EXCEEDED$/u)
    }
    expect(inflateRawBounded(stored, 3)).toEqual(Uint8Array.of(0x61, 0x62, 0x63))
    // The same block after a non-final Huffman block of 64 zeros and an empty stored block (node:zlib
    // deflateRaw with Z_SYNC_FLUSH): the copy starts at or past the end of the buffer.
    const chained = Uint8Array.of(0x62, 0x60, 0xa0, 0x0c, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, ...stored)
    expect(inflateRawBounded(chained, 67)).toEqual(Uint8Array.of(...new Uint8Array(64), 0x61, 0x62, 0x63))
    for (const maxBytes of [0, 1, 63, 64, 65, 66]) {
      expect(() => inflateRawBounded(chained, maxBytes)).toThrow(/^INFLATE_MAX_BYTES_EXCEEDED$/u)
    }
  })

  it('hashes and inflates many transferred nodes in one batch to what each alone gives, and stores them without hashing again', async () => {
    resetPerfCounters()
    const nodes = Array.from({ length: 24 }, (_, i) => encodeCasNode(utf8(`batched node ${i} `.repeat(40 + i * 30)), []))
    const hashes = nodes.map(node => hashCasNode(node))
    for (const webCrypto of [true, false]) expect(await hashCasNodes(nodes, { webCrypto })).toEqual(hashes)
    // A plain node, a frame of it, a frame of another node, a bare leaf, a frame that does not inflate
    const leaf = utf8('a bare leaf, named by computeCasHash(bytes, [])')
    const truncated = encodeCasBody(nodes[2]!, 'deflate-raw').slice(0, 12)
    const items = [
      { hash: hashes[0]!, body: nodes[0]! },
      { hash: hashes[1]!, body: encodeCasBody(nodes[1]!, 'deflate-raw') },
      { hash: hashes[3]!, body: encodeCasBody(nodes[4]!, 'deflate-raw') },
      { hash: hashCasNode(encodeCasNode(leaf, [])), body: leaf },
      { hash: hashes[2]!, body: truncated },
    ]
    const alone = items.map(({ hash, body }) => plainCasTransferBody(hash, body, 1 << 20))
    const batched = await plainCasTransferBodies(items, 1 << 20)
    expect(batched).toEqual(alone)
    // A frame that inflates to its node gives the node; one that inflates to another node stays as it came
    expect(batched[1]).toEqual(nodes[1])
    expect(batched[2]).toBe(items[2]!.body)
    expect(casNodeHashMatches(hashes[1]!, batched[1]!)).toBe(true)
    expect(casNodeHashMatches(hashes[3]!, nodes[4]!)).toBe(false)
    // Once hashed in a batch, the store compares each node with what was hashed, and hashes none of them again
    const fresh = Array.from({ length: 8 }, (_, i) => encodeCasNode(utf8(`stored after a batch ${i} `.repeat(60)), []))
    const named = await hashCasNodes(fresh, { webCrypto: true })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore(), maxCacheBytes: 1 })
    resetPerfCounters()
    await cas.putManyVerified(fresh.map((bytes, i) => ({ hash: named[i]!, bytes, partition: 'public' as const })))
    expect(perfCounters().sha256Sync ?? 0).toBe(0)
    for (const [i, hash] of named.entries()) expect(await cas.getRaw(hash, 'public')).toEqual(fresh[i])
  })
})
