import { describe, expect, it, vi } from 'vitest'
import { encodeCanonicalCbor, type CborMapKey, type CborValue } from '@chronolog/canonical'
import { CAS_BLOB_CHUNK_BYTES, CAS_BLOB_FANOUT, ContentAddressedStore, MemoryBytesStore, putBlobDag, readBlobDag } from './index.js'

const branchBytes = (bytes: number, children: readonly (readonly [string, number])[]) => encodeCanonicalCbor(new Map<CborMapKey, CborValue>([
  ['format', 'chronolog-blob/v1'], ['bytes', BigInt(bytes)],
  ['children', children.map(([hash, size]) => [hash, BigInt(size)])],
]))

describe('bounded canonical blob reads', () => {
  it('accepts empty leaves, chunk boundaries and the canonical last singleton branch', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    for (const size of [0, CAS_BLOB_CHUNK_BYTES, CAS_BLOB_CHUNK_BYTES + 1, CAS_BLOB_CHUNK_BYTES * CAS_BLOB_FANOUT + 1]) {
      const bytes = new Uint8Array(size)
      if (size > 0) bytes[size - 1] = 37
      const blob = await putBlobDag(cas, bytes)
      expect(await readBlobDag(cas, blob.hash, 'public', { canonical: true, maxBytes: size })).toEqual(bytes)
      if (size > 0) {
        await expect(readBlobDag(cas, blob.hash, 'public', { canonical: true, maxBytes: size - 1 }))
          .rejects.toThrow('CAS_BLOB_READ_LIMIT_EXCEEDED')
      }
    }
  }, 60_000)

  it('accepts a bounded large raw leaf and requires an explicit finite limit', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const bytes = new Uint8Array(CAS_BLOB_CHUNK_BYTES + 1)
    const hash = await cas.put(bytes, [], 'public')
    expect(await readBlobDag(cas, hash, 'public', { canonical: true, maxBytes: bytes.length })).toEqual(bytes)
    for (const maxBytes of [undefined, -1, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
      await expect(readBlobDag(cas, hash, 'public', { canonical: true, ...(maxBytes === undefined ? {} : { maxBytes }) }))
        .rejects.toThrow('CAS_BLOB_READ_LIMIT_REQUIRED')
    }
  })

  it('rejects repeated zero-byte branches before following any child', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    let hash = await cas.put(new Uint8Array(), [], 'public')
    for (let depth = 0; depth < 8; depth++) {
      const children = Array.from({ length: 64 }, () => [hash, 0] as const)
      hash = await cas.put(branchBytes(0, children), [hash], 'public')
    }
    const reads = vi.spyOn(cas, 'get')
    await expect(readBlobDag(cas, hash, 'public', { canonical: true, maxBytes: 65_536 }))
      .rejects.toThrow('CAS_BLOB_CANONICAL_INVALID')
    expect(reads).toHaveBeenCalledOnce()
  })

  it('rejects a child absent from explicit links even when its bytes are already resident', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const first = await cas.put(new Uint8Array(65_536), [], 'public')
    const last = await cas.put(Uint8Array.of(7), [], 'public')
    const wrongLink = await cas.put(Uint8Array.of(9), [], 'public')
    const hash = await cas.put(branchBytes(65_537, [[first, 65_536], [last, 1]]), [wrongLink], 'public')
    const reads = vi.spyOn(cas, 'get')
    await expect(readBlobDag(cas, hash, 'public', { canonical: true, maxBytes: 65_537 }))
      .rejects.toThrow('CAS_BLOB_CANONICAL_INVALID')
    expect(reads).toHaveBeenCalledOnce()
  })

  it('rejects false leaf lengths and attacker-chosen extra nesting', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const first = await cas.put(new Uint8Array(65_536), [], 'public')
    const last = await cas.put(Uint8Array.of(7), [], 'public')
    const wrongLeaf = await cas.put(branchBytes(65_538, [[first, 65_536], [last, 2]]), [first, last], 'public')
    await expect(readBlobDag(cas, wrongLeaf, 'public', { canonical: true, maxBytes: 65_538 }))
      .rejects.toThrow('CAS_BLOB_CANONICAL_INVALID')
    const nested = await cas.put(branchBytes(65_536, [[first, 65_536]]), [first], 'public')
    const wrongDepth = await cas.put(branchBytes(65_537, [[nested, 65_536], [last, 1]]), [nested, last], 'public')
    await expect(readBlobDag(cas, wrongDepth, 'public', { canonical: true, maxBytes: 65_537 }))
      .rejects.toThrow('CAS_BLOB_CANONICAL_INVALID')
  })
})
