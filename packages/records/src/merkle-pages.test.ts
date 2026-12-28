import { describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from './bytes-store.js'
import { ContentAddressedStore } from './cas.js'
import {
  createScopedCas,
  diffMerklePageRoots,
  MERKLE_PAGE_SIZE,
  MerklePageFile,
  prefetchMerklePages,
  readMerklePageFile,
  reconstructMerklePageTree,
  tryDecodeMerklePageManifest,
} from './merkle-pages.js'

class MissingCasError extends Error {
  constructor(readonly hash: string, readonly parent?: string) {
    super(`MISSING_CAS:${hash}`)
  }
}

function makeCas(): ContentAddressedStore {
  return new ContentAddressedStore({ store: new MemoryBytesStore() })
}

const throwMissing = (hash: string, parent?: string): never => {
  throw new MissingCasError(hash, parent)
}

describe('MerklePageFile (Phase 1 storage foundation)', () => {
  it('clears all deleted pages across consecutive uncommitted truncations and partial-tail zeroing', () => {
    const cas = makeCas()
    const file = new MerklePageFile({ dbRoot: null, cas, partition: 'private', onMissingCas: throwMissing })
    file.writeFrom(0, new Uint8Array(4 * MERKLE_PAGE_SIZE).fill(0xaa))
    const root1 = file.commit()

    const f2 = new MerklePageFile({ dbRoot: root1, cas, partition: 'private', onMissingCas: throwMissing })
    f2.truncate(3 * MERKLE_PAGE_SIZE)
    f2.truncate(MERKLE_PAGE_SIZE + 100) // partial tail inside page 1 + drops page 2 & 3
    const root2 = f2.commit()

    const f3 = new MerklePageFile({ dbRoot: root2, cas, partition: 'private', onMissingCas: throwMissing })
    f3.truncate(4 * MERKLE_PAGE_SIZE)
    const root3 = f3.commit()

    const f4 = new MerklePageFile({ dbRoot: root3, cas, partition: 'private', onMissingCas: throwMissing })
    expect(f4.readRange(MERKLE_PAGE_SIZE, 100).every(b => b === 0xaa)).toBe(true)
    expect(f4.readRange(MERKLE_PAGE_SIZE + 100, MERKLE_PAGE_SIZE - 100).every(b => b === 0)).toBe(true)
    expect(f4.readRange(2 * MERKLE_PAGE_SIZE, 2 * MERKLE_PAGE_SIZE).every(b => b === 0)).toBe(true)
  })

  it('handles sparse holes, multi-level tree depth growth & shrink (70 pages -> 1 page -> 70 pages), and 64 KiB pageSize', () => {
    const cas = makeCas()
    const pageSize = 65536
    const file = new MerklePageFile({
      dbRoot: null,
      cas,
      partition: 'private',
      pageSize,
      maxCachedPages: 4, // exercise bounded LRU eviction
      onMissingCas: throwMissing,
    })

    // Write page 0 and page 68 (depth 2, sparse holes in pages 1..67)
    file.writeFrom(0, new Uint8Array([1, 2, 3, 4]))
    file.writeFrom(68 * pageSize + 10, new Uint8Array([9, 8, 7]))
    const rootDeep = file.commit()

    const reader = new MerklePageFile({ dbRoot: rootDeep, cas, partition: 'private', pageSize, maxCachedPages: 2, onMissingCas: throwMissing })
    expect(reader.byteLength).toBe(68 * pageSize + 13)
    expect(reader.readRange(30 * pageSize, 64).every(b => b === 0)).toBe(true)
    expect([...reader.readRange(68 * pageSize + 10, 3)]).toEqual([9, 8, 7])

    // Shrink across depth 2 -> depth 0 (1 page)
    reader.truncate(pageSize)
    const rootShallow = reader.commit()
    const diffShrink = diffMerklePageRoots(cas, rootDeep, rootShallow, 'any')
    expect(diffShrink.removedPages).toEqual([68])
    expect(diffShrink.modifiedPages).toEqual([])

    // Re-extend to 70 pages: page 68 must stay zero!
    const grown = new MerklePageFile({ dbRoot: rootShallow, cas, partition: 'private', pageSize, onMissingCas: throwMissing })
    grown.truncate(70 * pageSize)
    const rootRegrown = grown.commit()
    const check = new MerklePageFile({ dbRoot: rootRegrown, cas, partition: 'private', pageSize, onMissingCas: throwMissing })
    expect(check.readRange(68 * pageSize + 10, 3).every(b => b === 0)).toBe(true)
    expect([...check.readRange(0, 4)]).toEqual([1, 2, 3, 4])
  })

  it('isolates clone() mutations and enforces createScopedCas partition boundaries', () => {
    const cas = makeCas()
    const overlay = cas.createOverlay({ readThrough: true })
    const f1 = new MerklePageFile({ dbRoot: null, cas: overlay, partition: 'private', onMissingCas: throwMissing })
    f1.writeFrom(0, new Uint8Array([10, 20, 30]))

    const f2 = f1.clone()
    f2.writeFrom(0, new Uint8Array([99, 98, 97]))
    expect([...f1.readRange(0, 3)]).toEqual([10, 20, 30])
    expect([...f2.readRange(0, 3)]).toEqual([99, 98, 97])

    // Scoped CAS prevents public-only reader from reading private nodes via 'any'
    const privHash = cas.putSync(new Uint8Array([7, 7, 7]), [], 'private')
    const pubHash = cas.putSync(new Uint8Array([1, 1, 1]), [], 'public')
    const publicOnlyCas = createScopedCas(cas, { readPartitions: ['public'], writePartition: 'public' })

    expect(publicOnlyCas.getSync(pubHash, 'any')?.bytes).toEqual(new Uint8Array([1, 1, 1]))
    expect(publicOnlyCas.getSync(privHash, 'any')).toBeNull()
    expect(() => publicOnlyCas.getSync(privHash, 'private')).toThrow('CAS_READ_PARTITION_FORBIDDEN')
    expect(() => publicOnlyCas.putSync(new Uint8Array([2]), [], 'private')).toThrow('CAS_WRITE_PARTITION_FORBIDDEN')
  })

  it('shrinks a huge sparse file in time proportional to its tree depth, not its size', () => {
    const cas = makeCas()
    const file = new MerklePageFile({ dbRoot: null, cas, partition: 'public', onMissingCas: throwMissing })
    file.writeFrom(0, utf8('head'))
    file.truncate(2 ** 47)
    file.writeFrom(2 ** 47 - 4, utf8('tail'))
    const big = file.commit()
    const started = Date.now()
    const reopened = new MerklePageFile({ dbRoot: big, cas, partition: 'public', onMissingCas: throwMissing })
    reopened.truncate(2 * MERKLE_PAGE_SIZE)
    reopened.truncate(0)
    reopened.truncate(2 ** 40)
    reopened.truncate(MERKLE_PAGE_SIZE)
    reopened.commit()
    expect(Date.now() - started).toBeLessThan(2_000)
  })

  it('commits a truncated file to the same root as the same bytes written fresh', () => {
    const cas = makeCas()
    const pages = (n: number, fill: number) => new Uint8Array(n * MERKLE_PAGE_SIZE).fill(fill)
    const file = new MerklePageFile({ dbRoot: null, cas, partition: 'public', onMissingCas: throwMissing })
    file.writeFrom(0, pages(70, 1))
    const base = file.commit()
    const edited = new MerklePageFile({ dbRoot: base, cas, partition: 'public', onMissingCas: throwMissing })
    edited.truncate(65 * MERKLE_PAGE_SIZE + 10)
    edited.truncate(3 * MERKLE_PAGE_SIZE)
    // Re-extending reads zeros, never the cut base pages
    edited.truncate(66 * MERKLE_PAGE_SIZE)
    expect(edited.readRange(4 * MERKLE_PAGE_SIZE, 4)).toEqual(new Uint8Array(4))
    edited.writeFrom(65 * MERKLE_PAGE_SIZE, pages(1, 2))
    const fresh = new MerklePageFile({ dbRoot: null, cas, partition: 'public', onMissingCas: throwMissing })
    fresh.writeFrom(0, pages(3, 1))
    fresh.truncate(65 * MERKLE_PAGE_SIZE)
    fresh.writeFrom(65 * MERKLE_PAGE_SIZE, pages(1, 2))
    expect(edited.commit()).toBe(fresh.commit())
  })

  it('refuses to diff a root it does not hold instead of calling it empty', () => {
    const cas = makeCas()
    expect(() => diffMerklePageRoots(cas, 'a'.repeat(64), 'a'.repeat(64))).toThrow('MERKLE_PAGE_MISSING_ROOT')
  })

  it('commits an all-zero page as a hole, so the root is a pure function of the bytes', () => {
    const cas = makeCas()
    const sparse = new MerklePageFile({ dbRoot: null, cas, partition: 'public', onMissingCas: throwMissing })
    sparse.truncate(2 * MERKLE_PAGE_SIZE)
    sparse.writeFrom(2 * MERKLE_PAGE_SIZE, utf8('x'))
    const zeros = new MerklePageFile({ dbRoot: null, cas, partition: 'public', onMissingCas: throwMissing })
    zeros.writeFrom(0, new Uint8Array(2 * MERKLE_PAGE_SIZE))
    zeros.writeFrom(2 * MERKLE_PAGE_SIZE, utf8('x'))
    expect(zeros.commit()).toBe(sparse.commit())

    // Overwriting a page's content with zeros turns it back into a hole
    const edited = new MerklePageFile({ dbRoot: sparse.commit(), cas, partition: 'public', onMissingCas: throwMissing })
    edited.writeFrom(0, utf8('data'))
    const withData = edited.commit()
    expect(withData).not.toBe(sparse.commit())
    const cleared = new MerklePageFile({ dbRoot: withData, cas, partition: 'public', onMissingCas: throwMissing })
    cleared.writeFrom(0, new Uint8Array(4))
    expect(cleared.commit()).toBe(sparse.commit())

    // A whole file of zeros has no tree at all
    const allZero = new MerklePageFile({ dbRoot: null, cas, partition: 'public', onMissingCas: throwMissing })
    allZero.writeFrom(0, new Uint8Array(70 * MERKLE_PAGE_SIZE))
    const hole = new MerklePageFile({ dbRoot: null, cas, partition: 'public', onMissingCas: throwMissing })
    hole.truncate(70 * MERKLE_PAGE_SIZE)
    expect(allZero.commit()).toBe(hole.commit())
  })

  it('refuses negative or fractional offsets and sizes', () => {
    const file = new MerklePageFile({ dbRoot: null, cas: makeCas(), partition: 'public', onMissingCas: throwMissing })
    expect(() => file.readRange(-1, 10)).toThrow('MERKLE_PAGE_INVALID_OFFSET')
    expect(() => file.writeFrom(1.5, new Uint8Array(2))).toThrow('MERKLE_PAGE_INVALID_OFFSET')
    expect(() => file.truncate(-5)).toThrow('MERKLE_PAGE_INVALID_SIZE')
  })

  it('rejects manifests whose depth does not match their length', () => {
    const cas = makeCas()
    const manifest = (m: Record<string, unknown>) => cas.putSync(utf8(JSON.stringify({ v: 1, pageSize: 4096, treeRoot: null, ...m })), [], 'public')
    const open = (root: string) => new MerklePageFile({ dbRoot: root, cas, partition: 'public', onMissingCas: throwMissing })
    // 65 pages need depth 2; depth 1 would wrap page 64 onto page 0
    expect(() => open(manifest({ byteLength: 65 * 4096, depth: 1 }))).toThrow('MERKLE_PAGE_MANIFEST_INVALID')
    expect(() => open(manifest({ byteLength: 4096, depth: 1 }))).toThrow('MERKLE_PAGE_MANIFEST_INVALID')
    expect(() => open(manifest({ byteLength: 0, depth: 0, treeRoot: 'a'.repeat(64) }))).toThrow('MERKLE_PAGE_MANIFEST_INVALID')
    expect(() => open(manifest({ byteLength: 0, depth: 0, pageSize: 1234 }))).toThrow('MERKLE_PAGE_MANIFEST_INVALID')
    expect(open(manifest({ byteLength: 65 * 4096, depth: 2 })).byteLength).toBe(65 * 4096)
  })
})

it('compares a resident page without copying it, including dirty bytes and the EOF boundary', () => {
  const file = new MerklePageFile({ dbRoot: null, cas: makeCas(), partition: 'public', onMissingCas: throwMissing })
  const data = new Uint8Array(MERKLE_PAGE_SIZE).fill(42)
  file.writeFrom(0, data)
  file.writeFrom(data.length, data.subarray(0, 3))
  const root = file.commit()
  expect(file.matchesPage(0, data)).toBe(true)
  expect(file.matchesPage(1, data.subarray(0, 3))).toBe(true)
  expect(file.matchesPage(1, data)).toBe(false)
  expect(file.commit()).toBe(root)
  file.writeFrom(1, new Uint8Array([9]))
  expect(file.matchesPage(0, data)).toBe(false)
})

it('reconstructMerklePageTree matches MerklePageFile.commit bit-for-bit across depth 0/1/2, sparse holes, duplicate pages, and CoW commits', async () => {
  // Multi-level file (depth 2: > 64 pages) with sparse zero holes, duplicate pages, and non-page-aligned tail
  const fullCas = makeCas()
  const file = new MerklePageFile({ dbRoot: null, cas: fullCas, partition: 'public', onMissingCas: throwMissing })
  const dupPage = new Uint8Array(MERKLE_PAGE_SIZE).fill(0x5a)
  file.writeFrom(0, dupPage) // page 0
  file.writeFrom(3 * MERKLE_PAGE_SIZE, dupPage) // page 3 (duplicate leaf hash)
  const uniquePage = new Uint8Array(MERKLE_PAGE_SIZE)
  for (let i = 0; i < uniquePage.length; i++) uniquePage[i] = (i * 17 + 3) & 0xff
  file.writeFrom(70 * MERKLE_PAGE_SIZE, uniquePage) // page 70 (second depth-1 subtree)
  file.writeFrom(130 * MERKLE_PAGE_SIZE, new Uint8Array([1, 2, 3, 4, 5])) // page 130 (partial non-aligned tail)
  const expectedRoot = file.commit()
  const flatImage = file.readRange(0, file.byteLength)

  // Manifest detection
  const rootNode = (await fullCas.get(expectedRoot, 'public'))!
  const decodedManifest = tryDecodeMerklePageManifest(rootNode.bytes, rootNode.links)
  expect(decodedManifest).not.toBeNull()
  expect(decodedManifest!.byteLength).toBe(file.byteLength)
  expect(decodedManifest!.depth).toBe(2)
  expect(tryDecodeMerklePageManifest(utf8('{"not":"a manifest"}'), [])).toBeNull()

  // Reconstruct tree from flat bytes
  const tree = await reconstructMerklePageTree(flatImage, MERKLE_PAGE_SIZE)
  expect(tree.rootHash).toBe(expectedRoot)
  expect(tree.manifest).toEqual(decodedManifest)
  // Structure nodes only (manifest + interior nodes, no leaves)
  expect(tree.structureNodes.length).toBeLessThan(tree.allHashes.length)

  // Put ONLY structure nodes into a fresh CAS and verify CoW commit produces exact same next root
  const structCas = makeCas()
  await structCas.putManyVerified(tree.structureNodes.map(n => ({ hash: n.hash, bytes: n.encoded, partition: 'public' as const })))

  const patch = new Uint8Array(MERKLE_PAGE_SIZE).fill(0xee)
  const fullCopy = new MerklePageFile({ dbRoot: expectedRoot, cas: fullCas, partition: 'public', onMissingCas: throwMissing })
  fullCopy.writeFrom(2 * MERKLE_PAGE_SIZE, patch)
  const expectedNextRoot = fullCopy.commit()

  const leafMap = new Map(tree.leafPages)
  const readLeaf = (hash: string): Uint8Array | null => {
    const idx = leafMap.get(hash)
    if (idx === undefined) return null
    const start = idx * MERKLE_PAGE_SIZE
    const end = Math.min(start + MERKLE_PAGE_SIZE, flatImage.byteLength)
    if (end - start === MERKLE_PAGE_SIZE) return flatImage.subarray(start, end)
    const padded = new Uint8Array(MERKLE_PAGE_SIZE)
    padded.set(flatImage.subarray(start, end), 0)
    return padded
  }
  const structFile = new MerklePageFile({
    dbRoot: expectedRoot,
    cas: structCas,
    partition: 'public',
    onMissingCas: throwMissing,
    readLeaf,
  })
  structFile.writeFrom(2 * MERKLE_PAGE_SIZE, patch)
  const actualNextRoot = structFile.commit()
  expect(actualNextRoot).toBe(expectedNextRoot)

  // Unchanged leaves from the parent root remain readable on the CoW child via readLeaf
  const childRead = new MerklePageFile({
    dbRoot: actualNextRoot,
    cas: structCas,
    partition: 'public',
    onMissingCas: throwMissing,
    readLeaf,
  })
  expect(childRead.readRange(70 * MERKLE_PAGE_SIZE, MERKLE_PAGE_SIZE)).toEqual(uniquePage)
  expect(childRead.readRange(2 * MERKLE_PAGE_SIZE, MERKLE_PAGE_SIZE)).toEqual(patch)
  expect(childRead.readRange(130 * MERKLE_PAGE_SIZE, 5)).toEqual(new Uint8Array([1, 2, 3, 4, 5]))
})

it('compares a page that the store no longer holds in memory by its hash, without asking for it', async () => {
  const store = new MemoryBytesStore(), writer = new ContentAddressedStore({ store }), batch = writer.beginBatch()
  const first = new MerklePageFile({ dbRoot: null, cas: writer, partition: 'public', onMissingCas: throwMissing })
  const page = (n: number) => new Uint8Array(MERKLE_PAGE_SIZE).fill(n), COUNT = 200
  for (let i = 0; i < COUNT; i++) first.writeFrom(i * MERKLE_PAGE_SIZE, page(i))
  const root = first.commit(), read = new Set<string>()
  await writer.flushBatch(batch)
  const counted = { get: async (key: string) => { read.add(key); return store.get(key) }, put: (key: string, value: Uint8Array) => store.put(key, value) }
  const cas = new ContentAddressedStore({ store: counted })
  await prefetchMerklePages(cas, root, Array.from({ length: COUNT }, (_, i) => i), { partition: 'public', leaves: false, fetch: hashes => cas.ensureLoadedMany(hashes, 'public') })
  // The manifest, the root and its four children
  expect(read.size).toBe(6)
  const file = new MerklePageFile({ dbRoot: root, cas, partition: 'public', onMissingCas: throwMissing })
  for (let i = 0; i < COUNT; i++) expect([file.matchesPage(i, page(i)), file.matchesPage(i, page(i + 1))]).toEqual([true, false])
  expect(read.size).toBe(6)
  expect(() => file.readRange(MERKLE_PAGE_SIZE, 1)).toThrow()
})

it('replaces whole pages with one hash each, to the root that writing the changed ones gives', async () => {
  const COUNT = 80, store = new MemoryBytesStore(), writer = new ContentAddressedStore({ store }), batch = writer.beginBatch()
  const page = (n: number): Uint8Array => { const bytes = new Uint8Array(MERKLE_PAGE_SIZE); new DataView(bytes.buffer).setUint32(8, n); return bytes }
  const before = Array.from({ length: COUNT }, (_, i) => page(i % 7 === 0 ? 0 : i)), after = before.map((bytes, i) => i % 5 === 0 ? page(1000 + i) : i === 13 ? page(0) : bytes)
  const first = new MerklePageFile({ dbRoot: null, cas: writer, partition: 'public', onMissingCas: throwMissing })
  before.forEach((bytes, i) => { first.writeFrom(i * MERKLE_PAGE_SIZE, bytes) })
  const root = first.commit()
  await writer.flushBatch(batch)

  const plain = new MerklePageFile({ dbRoot: root, cas: writer, partition: 'public', onMissingCas: throwMissing })
  after.forEach((bytes, i) => { if (bytes !== before[i]) plain.writeFrom(i * MERKLE_PAGE_SIZE, bytes) })
  const expected = plain.commit()

  // A device that holds the tree and not the pages
  const cas = new ContentAddressedStore({ store })
  await prefetchMerklePages(cas, root, before.map((_, i) => i), { partition: 'public', leaves: false, fetch: hashes => cas.ensureLoadedMany(hashes, 'public') })
  const file = new MerklePageFile({ dbRoot: root, cas, partition: 'public', onMissingCas: throwMissing })
  resetPerfCounters()
  const given = after.map(bytes => bytes.slice())
  const changed = given.flatMap((bytes, i) => file.replacePage(i, bytes) ? [i] : [])
  expect(changed).toEqual(after.flatMap((bytes, i) => bytes !== before[i] ? [i] : []))
  given.forEach(bytes => bytes.fill(9))
  // The pages that are not zeros, the two nodes over them, the root and the manifest: each once
  const root2 = file.commit()
  expect(perfCounters()['cas.hash']).toBe(after.filter(bytes => bytes.some(byte => byte !== 0)).length + 4)
  expect(root2).toBe(expected)
  // What is replaced and then written to, or cut off, is as if written at first
  const both = [new MerklePageFile({ dbRoot: root, cas, partition: 'public', onMissingCas: throwMissing }), new MerklePageFile({ dbRoot: root, cas, partition: 'public', onMissingCas: throwMissing })] as const
  expect(both[0].replacePage(1, page(500))).toBe(true)
  expect(both[0].replacePage(79, page(501))).toBe(true)
  both[1].writeFrom(MERKLE_PAGE_SIZE, page(500))
  for (const one of both) {
    one.writeFrom(MERKLE_PAGE_SIZE + 3, new Uint8Array([7]))
    one.truncate(70 * MERKLE_PAGE_SIZE + 9)
  }
  expect(both[0].commit()).toBe(both[1].commit())
})

it('waits five times for the 612 nodes of a file, however it is read whole', async () => {
  const store = new MemoryBytesStore(), writer = new ContentAddressedStore({ store }), batch = writer.beginBatch()
  const file = new MerklePageFile({ dbRoot: null, cas: writer, partition: 'public', onMissingCas: throwMissing })
  const bytes = new Uint8Array(600 * MERKLE_PAGE_SIZE)
  for (let i = 0; i < 600; i++) new DataView(bytes.buffer).setUint32(i * MERKLE_PAGE_SIZE, i + 1)
  file.writeFrom(0, bytes)
  const root = file.commit()
  await writer.flushBatch(batch)
  let under = 0, waits = 0, asked = 0
  const slow = Object.assign(Object.create(store) as MemoryBytesStore, { getMany: async (keys: readonly string[]) => {
    if (under++ === 0) waits += 1
    asked += keys.length
    await new Promise(resolve => setTimeout(resolve, 5))
    under -= 1
    return Promise.all(keys.map(key => store.get(key)))
  } })
  const ways: Record<string, (cas: ContentAddressedStore) => Promise<unknown>> = {
    readMerklePageFile: async cas => (await readMerklePageFile(cas, root, ['public']))?.bytes,
    hydrateTree: async cas => { const release = cas.retainReads(); try { return await cas.hydrateTree(root, 'public') } finally { release() } },
    reachable: async cas => (await cas.reachable([root])).size,
  }
  const seen: Record<string, unknown> = {}
  for (const [name, read] of Object.entries(ways)) {
    waits = asked = 0
    const got = await read(new ContentAddressedStore({ store: slow }))
    seen[name] = [got instanceof Uint8Array ? Buffer.compare(got, bytes) : got, asked, waits]
  }
  // The manifest, its root, ten nodes, then 512 pages and 88. A manifest is asked for alone, by whichever way
  expect(seen).toEqual({ readMerklePageFile: [0, 612, 5], hydrateTree: [true, 612, 5], reachable: [612, 612, 5] })
})
