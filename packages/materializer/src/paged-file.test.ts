import { describe, expect, it } from 'vitest'
import { casRef, computeBlobDagHash, ContentAddressedStore, MemoryBytesStore, openBlobDagSync, putBlobDag } from '@chronolog/records'
import { PagedFile } from './paged-file.js'

const fill = (size: number, byte: number): Uint8Array => new Uint8Array(size).fill(byte)

describe('the blob root of a file', () => {
  const store = { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), partition: 'public', onMissingCas: (hash: string): never => { throw new Error(hash) } } as const

  it('is what a stored file is named by, and is of the new bytes once it was changed', async () => {
    const bytes = fill(200_000, 7), { hash } = await putBlobDag(store.cas, bytes, 'public')
    const file = PagedFile.over(openBlobDagSync(store.cas, hash, 'public', store.onMissingCas), store)
    expect(file.knownRoot).toBe(hash)
    file.write(150_000, Uint8Array.of(1, 2, 3))
    expect(file.knownRoot).toBeUndefined()
    bytes.set([1, 2, 3], 150_000)
    expect(file.blobRoot(file.bytes())).toBe(computeBlobDagHash(bytes))
    expect(file.staged().ref).toBe(casRef(computeBlobDagHash(bytes)))
    file.truncate(150_001)
    expect(file.knownRoot).toBeUndefined()
    expect(file.blobRoot(file.bytes())).toBe(computeBlobDagHash(bytes.slice(0, 150_001)))
  })

  it('that a snapshot computed holds for the file until either is changed, and then for the other alone', () => {
    const file = PagedFile.over(fill(1000, 1), store), first = file.snapshot(), root = computeBlobDagHash(fill(1000, 1))
    expect(file.knownRoot).toBeUndefined()
    first.blobRoot(first.bytes())
    expect(file.knownRoot).toBe(root)
    const second = file.snapshot()
    file.write(0, Uint8Array.of(2))
    expect([file.knownRoot, second.knownRoot]).toEqual([undefined, root])
    file.blobRoot(file.bytes())
    expect([first.knownRoot, second.knownRoot]).toEqual([root, root])
  })
})
