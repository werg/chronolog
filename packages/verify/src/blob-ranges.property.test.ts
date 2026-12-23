import * as fc from 'fast-check'
import { expect, it, vi } from 'vitest'
import {
  CAS_BLOB_CHUNK_BYTES as chunk,
  CAS_BLOB_FANOUT as fanout,
  ContentAddressedStore,
  MemoryBytesStore,
  openBlobDagSync,
  putBlobDag,
} from '@chronolog/records'

const missing = (hash: string): never => { throw new Error('missing:' + hash) }

it('matches byte slices across leaf, fanout, short final chunk and EOF boundaries', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore(), compression: 'none' })
  for (const size of [0, 79, chunk, chunk + 1, fanout * chunk + 31]) {
    const bytes = new Uint8Array(size)
    for (let i = 0; i < size; i++) bytes[i] = (i ^ (i >>> 16)) & 255
    const { hash } = await putBlobDag(cas, bytes, 'private')
    expect(() => openBlobDagSync(cas, hash, 'public', missing)).toThrow('missing:' + hash)
    const file = openBlobDagSync(cas, hash, 'private', missing)
    expect(file.byteLength).toBe(size)
    const offset = fc.oneof(fc.integer({ min: 0, max: size + 64 }),
      fc.constantFrom(0, chunk - 1, fanout * chunk - 1, size, size + 1))
    await fc.assert(fc.asyncProperty(offset, fc.integer({ min: 0, max: 2048 }), async (start, length) => {
      const result = new Uint8Array(length + 2).fill(123)
      const expected = bytes.subarray(start, start + length)
      expect(file.readInto(start, result.subarray(1, length + 1))).toBe(expected.length)
      expect(result[0]).toBe(123)
      expect(result[1 + expected.length]).toBe(123)
      expect(result.subarray(1, 1 + expected.length)).toEqual(expected)
    }), { numRuns: 24 })
  }
})

it('reads only intersecting branches and reuses the decoded path for sequential reads', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore(), compression: 'none' })
  const bytes = new Uint8Array(fanout * chunk + 31)
  bytes.fill(42, fanout * chunk)
  const { hash } = await putBlobDag(cas, bytes)
  const gets = vi.spyOn(cas, 'getSyncView')
  const file = openBlobDagSync(cas, hash, 'public', missing)
  expect(gets).toHaveBeenCalledTimes(1)
  const result = new Uint8Array(32)
  expect(file.readInto(fanout * chunk, result)).toBe(31)
  expect(gets).toHaveBeenCalledTimes(3)
  expect(result).toEqual(new Uint8Array(32).fill(42, 0, 31))
  expect(file.readInto(fanout * chunk + 1, result)).toBe(30)
  expect(gets).toHaveBeenCalledTimes(4)
  expect(file.readInto(fanout * chunk - 1, result)).toBe(32)
  expect(result).toEqual(new Uint8Array(32).fill(42, 1))
  expect(() => file.readInto(-1, result)).toThrow('CAS_BLOB_OFFSET_INVALID')
  gets.mockRestore()
})
