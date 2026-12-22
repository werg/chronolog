import { describe, expect, it } from 'vitest'
import { equalBytes, perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import {
  CAS_COMPRESSION_MIN_BYTES, ContentAddressedStore, encodeCasBody, encodeCasNode, hashCasNode, isCompressedCasBody, MemoryBytesStore,
  plainCasTransferBodies, putBlobDag, readBlobDagSync,
} from './index.js'

// A node fetched compressed is inflated once: the bytes checked against its hash as it arrives
// are the bytes a reader then loads, while the store's cache holds them. And a transfer's inflate
// budget counts what was inflated, never what a corrupt frame claims.

/** About 3 MB that deflate shrinks, in 64 KiB leaves. */
const TEXT = utf8(Array.from({ length: 150_000 }, (_, i) => `row ${i}: ${(i * 7919) % 1013}\n`).join(''))
const MAX = 4 * 1024 * 1024 + 65_536

describe('a fetched CAS node', () => {
  it('is inflated once, to be checked, and loaded from those bytes', async () => {
    const writer = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const blob = await putBlobDag(writer, TEXT, 'public')
    const hashes = [...await writer.reachable([blob.hash])]
    const items = await Promise.all(hashes.map(async hash => ({ hash, body: encodeCasBody((await writer.getRaw(hash, 'public'))!) })))
    const frames = items.filter(item => isCompressedCasBody(item.body)).length
    expect(frames).toBeGreaterThan(30)

    // A cache that holds the fetch once, not twice over
    const reader = new ContentAddressedStore({ store: new MemoryBytesStore(), maxCacheBytes: 4 * 1024 * 1024 })
    reader.markPartial()
    resetPerfCounters()
    const plains = await plainCasTransferBodies(items, MAX)
    await reader.putManyVerified(items.map((item, i) => ({ hash: item.hash, bytes: plains[i]!, partition: 'public' as const })))
    const release = reader.retainReads({ wholeTrees: true })
    expect(await reader.hydrateTree(blob.hash, 'public')).toBe(true)
    expect(equalBytes(readBlobDagSync(reader, blob.hash, 'public', () => { throw new Error('not loaded') }), TEXT)).toBe(true)
    release()
    expect(perfCounters()['cas.inflate']).toBe(frames)
  })
})

describe("a transfer's inflate budget", () => {
  /** A frame of about `n` plain bytes. */
  const frame = (seed: number, n = 100_000) => {
    const node = encodeCasNode(utf8(`${seed}:`.padEnd(n, 'abcdefgh')), [])
    return { hash: hashCasNode(node), body: encodeCasBody(node), plain: node }
  }

  it('counts the bytes inflated: a corrupt frame that claims a large length counts nothing', async () => {
    const good = [1, 2, 3, 4, 5].map(seed => frame(seed))
    const corrupt = new Uint8Array(64)
    corrupt.set([0x43, 0x5a, 0x42, 0x01])
    new DataView(corrupt.buffer).setUint32(4, 1024 * 1024)
    corrupt.fill(0xff, 8)
    const budget = { inflated: 0, max: 600_000 }
    const inflating = plainCasTransferBodies([{ hash: 'a'.repeat(64), body: corrupt }, ...good], MAX, budget)
    await expect(inflating, 'the claimed length does not pass the budget').resolves.toHaveLength(6)
    const out = await inflating
    expect(out.slice(1).every((plain, i) => equalBytes(plain, good[i]!.plain))).toBe(true)
    expect(out[0]).toBe(corrupt)
    expect(budget.inflated).toBe(good.reduce((n, item) => n + item.plain.byteLength, 0))
  })

  it('throws once what it inflated passes the budget, and inflates no further than the budget allows at once', async () => {
    const items = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10].map(seed => frame(seed))
    resetPerfCounters()
    await expect(plainCasTransferBodies(items, MAX, { inflated: 0, max: 250_000 })).rejects.toThrow('CAS_TRANSFER_TOO_LARGE')
    expect(perfCounters()['cas.inflate']).toBe(3)
    // A plain (uncompressed) body is not inflated and not counted
    const small = encodeCasNode(utf8('x'.repeat(CAS_COMPRESSION_MIN_BYTES - 100)), [])
    const budget = { inflated: 0 }
    expect(await plainCasTransferBodies([{ hash: hashCasNode(small), body: small }], MAX, budget)).toEqual([small])
    expect(budget.inflated).toBe(0)
  })
})
