import { rm } from 'node:fs/promises'
import { ownedTempDir } from '../../../tools/lib/owned-temp.mjs'
import { join } from 'node:path'
import { deflateSync } from 'fflate'
import { describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import {
  CAS_COMPRESSION_MIN_BYTES,
  casBodyEncoding,
  decodeCasBody,
  encodeCasBody,
  inflateRawBounded,
  isCompressedCasBody,
} from './cas-body-encoding.js'
import { casNodeHashMatches, ContentAddressedStore, encodeCasNode, hashCasNode, hashCasNodes, inflateCasTransferFrame, plainCasTransferBodies, plainCasTransferBody, PUBLIC_CAS_STORE_PREFIX } from './cas.js'
import { MemoryBytesStore, type BytesStore } from './bytes-store.js'
import { NativeBytesStore } from './native.js'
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
function utf8Small(text: string): Uint8Array { return new TextEncoder().encode(text) }
function frame(plainLength: number, deflated: Uint8Array): Uint8Array {
  const out = new Uint8Array(8 + deflated.byteLength)
  out.set([0x43, 0x5a, 0x42, 0x01])
  new DataView(out.buffer).setUint32(4, plainLength)
  out.set(deflated, 8)
  return out
}

describe('CAS body encoding', () => {
  it('round-trips compressible nodes and keeps small or incompressible ones plain', () => {
    const page = encodeCasNode(ramPage(1))
    const body = encodeCasBody(page)
    expect(casBodyEncoding(body)).toBe('deflate-raw')
    expect(body.byteLength).toBeLessThan(page.byteLength / 8)
    expect(decodeCasBody(body, 1 << 20)).toEqual(page)
    expect(encodeCasBody(page, 'none')).toBe(page)

    const small = encodeCasNode(new Uint8Array(CAS_COMPRESSION_MIN_BYTES - 16))
    expect(encodeCasBody(small)).toBe(small)
    const noise = encodeCasNode(randomBytes(4096, 7))
    expect(encodeCasBody(noise)).toBe(noise)
    // Large incompressible bodies stop after one 4 KiB sample.
    const cipher = encodeCasNode(randomBytes(256 * 1024, 9))
    expect(encodeCasBody(cipher)).toBe(cipher)
    expect(decodeCasBody(cipher, 1 << 20)).toBe(cipher)
  })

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

async function withStores(run: (name: string, open: () => Promise<BytesStore>) => Promise<void>): Promise<void> {
  const memory = new MemoryBytesStore()
  await run('memory', async () => memory)
  const directory = ownedTempDir('chronolog-cas-compress-')
  let native: NativeBytesStore | undefined
  try {
    await run('native', async () => {
      await native?.close()
      native = await NativeBytesStore.open(join(directory, 'cas.sqlite'))
      return native
    })
  } finally {
    await native?.close()
    await rm(directory, { recursive: true, force: true })
  }
}

describe('CAS at-rest compression', () => {
  it('stores compressed bodies, reads them sync and async, and keeps every hash', async () => {
    await withStores(async (_name, open) => {
      const store = await open()
      const writer = new ContentAddressedStore({ store })
      const plainWriter = new ContentAddressedStore({ store, compression: 'none' })
      const pages = [ramPage(3), textPage(4), randomBytes(4096, 5)]
      const hashes = [] as string[]
      for (const page of pages) hashes.push(await writer.put(page, [], 'public'))
      const legacy = await plainWriter.put(ramPage(6), [], 'public')
      for (const [index, page] of pages.entries()) expect(hashes[index]).toBe(hashCasNode(encodeCasNode(page)))

      const stored = await Promise.all([...hashes, legacy].map(hash => store.get(`${PUBLIC_CAS_STORE_PREFIX}${hash}`)))
      expect(stored.map(value => casBodyEncoding(value!))).toEqual(['deflate-raw', 'deflate-raw', 'identity', 'identity'])
      expect(stored[0]!.byteLength).toBeLessThan(512)

      // A fresh reader over the same store: both encodings read, sync after a fault.
      const reader = new ContentAddressedStore({ store: await open() })
      reader.markPartial()
      for (const [index, hash] of [...hashes, legacy].entries()) {
        expect(reader.getSync(hash)).toBeNull()
        expect(await reader.ensureLoaded(hash, 'public')).toBe(true)
        expect(reader.getSync(hash, 'public')!.bytes).toEqual(index < 3 ? pages[index] : ramPage(6))
        expect(await reader.getRaw(hash, 'public')).toEqual(encodeCasNode(index < 3 ? pages[index]! : ramPage(6)))
      }
      const preloaded = new ContentAddressedStore({ store: await open() })
      await preloaded.preload()
      expect(preloaded.getSync(hashes[0]!)!.bytes).toEqual(pages[0])
    })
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

  it('a disposable overlay deflates none of its own writes, keeps what it received as it came, and sends both readably', async () => {
    const parent = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const plain = encodeCasNode(textPage(41), [])
    const received = encodeCasNode(textPage(42), [])
    const foreign = frame(received.byteLength, deflateSync(received, { level: 1 }))
    const overlays = { lean: parent.createOverlay({ readThrough: true, compressWrites: false }), default: parent.createOverlay() }
    for (const [kind, overlay] of Object.entries(overlays)) {
      const own = await overlay.put(textPage(41), [], 'public')
      expect(own).toBe(hashCasNode(plain))
      await overlay.putManyVerified([{ hash: hashCasNode(received), bytes: foreign.slice(), partition: 'public' }])
      // Its own write: plain in the lean overlay, compressed by the store's default otherwise
      expect((await overlay.getTransferBody(own))!.body).toEqual(kind === 'lean' ? plain : encodeCasBody(plain))
      expect((await overlay.getTransferBody(hashCasNode(received)))!.body).toEqual(foreign)
      for (const [hash, page] of [[own, textPage(41)], [hashCasNode(received), textPage(42)]] as const) {
        expect((await overlay.get(hash, 'public'))!.bytes).toEqual(page)
        expect(await parent.get(hash, 'public')).toBeNull()
        // Shared onwards, either body is taken and stored by a compressing store as usual
        const peer = new ContentAddressedStore({ store: new MemoryBytesStore() })
        expect(await peer.putManyVerified([{ hash, bytes: (await overlay.getTransferBody(hash))!.body, partition: 'public' }])).toBe(1)
        expect((await peer.get(hash, 'public'))!.bytes).toEqual(page)
      }
    }
    // An overlay of a lean overlay is lean too; the parent store itself still compresses
    const nested = overlays.lean.createOverlay()
    expect((await nested.getTransferBody(await nested.put(textPage(43), [], 'public')))!.body[0]).toBe(0x82)
    expect((await parent.getTransferBody(await parent.put(textPage(44), [], 'public')))!.body[0]).not.toBe(0x82)
  })

  it('answers a node\'s links with its transfer body, from the one read that checks it', async () => {
    const source = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const leaf = await source.put(ramPage(31), [], 'public')
    const small = await source.put(utf8Small('small'), [], 'public')
    const root = await source.put(textPage(32), [leaf, small].sort(), 'public')
    for (const compression of ['deflate-raw', 'none'] as const) {
      expect((await source.getTransferBody(root, compression, { links: true }))!.links).toEqual([leaf, small].sort())
      expect((await source.getTransferBody(leaf, compression, { links: true }))!.links).toEqual([])
      expect(await source.getTransferBody(root, compression)).not.toHaveProperty('links')
    }
  })

  it('bounds the bytes one transfer may inflate', () => {
    const page = encodeCasNode(new Uint8Array(1 << 20))
    const body = encodeCasBody(page)
    const hash = hashCasNode(page)
    const budget = { inflated: 0, max: 3 << 20 }
    for (let i = 0; i < 2; i++) expect(Buffer.compare(plainCasTransferBody(hash, body, 4 << 20, budget), page)).toBe(0)
    expect(() => plainCasTransferBody(hash, body, 4 << 20, budget)).toThrow('CAS_TRANSFER_TOO_LARGE')
    // A frame that does not stand for the hash is passed through for the caller's check to refuse.
    expect(plainCasTransferBody('00'.repeat(32), body, 4 << 20)).toBe(body)
    // Bare leaves that only look like frames still verify as leaves.
    const lookalike = frame(4, Uint8Array.of(1, 2, 3, 4))
    expect(plainCasTransferBody(hash, lookalike, 4 << 20)).toBe(lookalike)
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

  it('keeps corrupt streams corrupt whatever the bound', () => {
    // A reserved block type and a stored block cut short throw the decoder's own coded error at
    // every bound, never the limit error.
    for (const corrupt of [Uint8Array.of(0x07, 0x00), Uint8Array.of(0x01, 0x03, 0x00, 0xfc, 0xff, 0x61, 0x62)]) {
      for (const maxBytes of [0, 1, 2, 1 << 20]) {
        let thrown: unknown
        try {
          inflateRawBounded(corrupt, maxBytes)
        } catch (error) {
          thrown = error
        }
        expect(thrown).toBeInstanceOf(Error)
        expect((thrown as Error).message).not.toMatch(/INFLATE_MAX_BYTES_EXCEEDED/u)
        expect(typeof (thrown as { code?: unknown }).code).toBe('number')
      }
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
    // Past the budget for inflated bytes it throws, as one at a time
    const over = { inflated: 0, max: nodes[1]!.byteLength - 1 }
    await expect(plainCasTransferBodies(items, 1 << 20, over)).rejects.toThrow('CAS_TRANSFER_TOO_LARGE')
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
