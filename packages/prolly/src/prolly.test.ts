import { describe, expect, it } from 'vitest'
import {
  bytesToHex,
  compareBytes,
  concatBytes,
  encodeCanonicalCbor,
  equalBytes,
  hexToBytes,
  perfCounters,
  sha256Sync,
  utf8,
  type CborValue,
} from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import type { CasNode, CasPartition } from '@chronolog/records'
import {
  buildProllyTree,
  createEmptyProllyTree,
  decodeProllyNode,
  deleteProllyEntry,
  diffProllyTreeHashes,
  diffProllyTrees,
  encodeProllyKey,
  getProllyEntry,
  getProllyRootInfo,
  getProllyValueHash,
  hasProllyEntry,
  isProllyMissingNodeError,
  mutateProllyTree,
  ProllyMissingNodeError,
  prollyTreeRoot,
  prollyValueLinks,
  rangeProllyEntries,
  setProllyEntry,
  validateChunkerConfig,
} from './index.js'
import { createEmptyProllyTreeSync, getProllyEntrySync, getProllyRootInfoSync, mutateProllyTreeSync, prollyChangedKeysSync, prollyLeafEntriesSync, prollyRangeNodesSync, rangeProllyEntriesSync } from './sync.js'
import type {
  ProllyChunkerConfig,
  ProllyEntry,
  ProllyKeyMode,
  ProllyMutation,
} from './index.js'

function createTestCas(): ContentAddressedStore {
  return new ContentAddressedStore({ store: new MemoryBytesStore() })
}

/** Deterministic xorshift32 PRNG for reproducible property tests. */
function makeRng(seed: number): () => number {
  let state = seed >>> 0
  return () => {
    state ^= state << 13
    state ^= state >>> 17
    state ^= state << 5
    return (state >>> 0) / 0x1_0000_0000
  }
}

function shuffle<T>(items: readonly T[], rng: () => number): T[] {
  const out = [...items]
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1))
    const tmp = out[i]!
    out[i] = out[j]!
    out[j] = tmp
  }
  return out
}

const SMALL_CHUNKER: ProllyChunkerConfig = { targetSize: 4, minSize: 2, maxSize: 6 }

describe('@chronolog/prolly', () => {
  it('refuses chunkers whose nodes may hold one entry: every level must shrink', () => {
    expect(() => validateChunkerConfig({ targetSize: 4, minSize: 1, maxSize: 8 })).toThrow(/minSize must be an integer in \[2, targetSize\]/u)
    expect(validateChunkerConfig({ targetSize: 4, minSize: 2, maxSize: 8 }).minSize).toBe(2)
  })

  describe('domain separation', () => {
    it('separates roots by keyMode and domain', async () => {
      const cas = createTestCas()
      const entries: ProllyEntry[] = [
        { key: utf8('alice'), value: utf8('admin') },
        { key: utf8('bob'), value: utf8('writer') },
      ]
      const rHashDefault = await buildProllyTree(cas, entries, { keyMode: 'hash-keyed' })
      const rHashRevoke = await buildProllyTree(cas, entries, { keyMode: 'hash-keyed', domain: 'revoke' })
      const rHashGrant = await buildProllyTree(cas, entries, { keyMode: 'hash-keyed', domain: 'grant' })
      const rOrder = await buildProllyTree(cas, entries, { keyMode: 'order-keyed' })

      expect(new Set([rHashDefault, rHashRevoke, rHashGrant, rOrder]).size).toBe(4)
    })
  })

  describe('strict history- and order-independence (property tests)', () => {
    for (const keyMode of ['hash-keyed', 'order-keyed'] as const satisfies readonly ProllyKeyMode[]) {
      it(`produces bit-identical roots for any insertion permutation (${keyMode})`, async () => {
        const cas = createTestCas()
        const rng = makeRng(keyMode === 'hash-keyed' ? 0x1234_5678 : 0x8765_4321)
        const entries: ProllyEntry[] = Array.from({ length: 160 }, (_, i) => ({
          key: encodeProllyKey(['row', String(i).padStart(4, '0')]),
          value: utf8(`value-${i}`),
        }))

        const baseline = await buildProllyTree(cas, entries, {
          keyMode,
          domain: keyMode === 'hash-keyed' ? 'test-rel' : '',
          chunker: SMALL_CHUNKER,
        })
        const info = await getProllyRootInfo(cas, baseline)
        expect(info.count).toBe(160)
        expect(info.height).toBeGreaterThanOrEqual(2)

        for (let trial = 0; trial < 8; trial++) {
          const permuted = shuffle(entries, rng)
          const root = await buildProllyTree(cas, permuted, {
            keyMode,
            domain: keyMode === 'hash-keyed' ? 'test-rel' : '',
            chunker: SMALL_CHUNKER,
          })
          expect(root).toBe(baseline)
        }
      })

      it(`matches from-scratch rebuild after arbitrary incremental inserts, updates, deletes, and batching (${keyMode})`, async () => {
        const cas = createTestCas()
        const rng = makeRng(keyMode === 'hash-keyed' ? 0xdead_beef : 0xfeed_face)
        const domain = keyMode === 'hash-keyed' ? 'prop' : ''

        let root = await createEmptyProllyTree(cas, {
          keyMode,
          domain,
          chunker: SMALL_CHUNKER,
        })
        const truth = new Map<string, ProllyEntry>()

        const keyPool = Array.from({ length: 120 }, (_, i) =>
          utf8(`k-${String(i).padStart(3, '0')}`),
        )

        // 40 rounds of random mixed batches (sizes 1..15) covering inserts, updates, deletes, and missing deletes
        for (let round = 0; round < 40; round++) {
          const batchSize = 1 + Math.floor(rng() * 15)
          const mutations: ProllyMutation[] = []
          for (let m = 0; m < batchSize; m++) {
            const key = keyPool[Math.floor(rng() * keyPool.length)]!
            const hex = bytesToHex(key)
            if (rng() < 0.35) {
              mutations.push({ type: 'delete', key })
              truth.delete(hex)
            } else {
              const value = utf8(`v-r${round}-m${m}-${Math.floor(rng() * 1000)}`)
              mutations.push({ type: 'set', key, value })
              truth.set(hex, { key, value })
            }
          }

          const previous = root
          root = await mutateProllyTree(cas, root, mutations)
          expect(mutateProllyTreeSync(cas, previous, mutations)).toBe(root)
          const expected = await buildProllyTree(cas, truth.values(), {
            keyMode,
            domain,
            chunker: SMALL_CHUNKER,
          })
          expect(root).toBe(expected)

          const info = await getProllyRootInfo(cas, root)
          expect(info.count).toBe(truth.size)
        }

        // Verify every present and absent key via getProllyEntry
        for (const key of keyPool) {
          const hex = bytesToHex(key)
          const expected = truth.get(hex)
          const got = await getProllyEntry(cas, root, key)
          if (expected === undefined) {
            expect(got).toBeNull()
            expect(await hasProllyEntry(cas, root, key)).toBe(false)
          } else {
            expect(got).not.toBeNull()
            expect(equalBytes(got!, expected.value)).toBe(true)
            expect(await hasProllyEntry(cas, root, key)).toBe(true)
          }
        }

        // Delete every remaining key one by one until completely empty (testing height collapse!)
        const remainingKeys = shuffle([...truth.values()].map(e => e.key), rng)
        for (const key of remainingKeys) {
          root = await deleteProllyEntry(cas, root, key)
          truth.delete(bytesToHex(key))
        }
        const emptyRoot = await createEmptyProllyTree(cas, {
          keyMode,
          domain,
          chunker: SMALL_CHUNKER,
        })
        expect(root).toBe(emptyRoot)
        expect((await getProllyRootInfo(cas, root)).count).toBe(0)
        expect((await getProllyRootInfo(cas, root)).height).toBe(0)
      })
    }
  })

  describe('order-keyed range queries', () => {
    it('returns sorted ranges with inclusive/exclusive bounds and limits', async () => {
      const cas = createTestCas()
      const entries: ProllyEntry[] = Array.from({ length: 50 }, (_, i) => ({
        key: utf8(`key-${String(i).padStart(2, '0')}`),
        value: utf8(`val-${i}`),
      }))
      const root = await buildProllyTree(cas, entries, {
        keyMode: 'order-keyed',
        chunker: SMALL_CHUNKER,
      })

      const full = await rangeProllyEntries(cas, root)
      expect(full).toHaveLength(50)
      for (let i = 1; i < full.length; i++) {
        expect(compareBytes(full[i - 1]!.key, full[i]!.key)).toBeLessThan(0)
      }

      expect(rangeProllyEntriesSync(cas, root, { start: utf8('key-10'), end: utf8('key-20') }))
        .toEqual(await rangeProllyEntries(cas, root, { start: utf8('key-10'), end: utf8('key-20') }))

      // [key-10, key-20)
      const halfOpen = await rangeProllyEntries(cas, root, {
        start: utf8('key-10'),
        end: utf8('key-20'),
      })
      expect(halfOpen.map(e => new TextDecoder().decode(e.key))).toEqual(
        Array.from({ length: 10 }, (_, i) => `key-${10 + i}`),
      )

      // (key-10, key-13]
      const openClosed = await rangeProllyEntries(cas, root, {
        start: utf8('key-10'),
        startInclusive: false,
        end: utf8('key-13'),
        endInclusive: true,
      })
      expect(openClosed.map(e => new TextDecoder().decode(e.key))).toEqual([
        'key-11',
        'key-12',
        'key-13',
      ])

      // With limit
      const limited = await rangeProllyEntries(cas, root, {
        start: utf8('key-05'),
        limit: 4,
      })
      expect(limited.map(e => new TextDecoder().decode(e.key))).toEqual([
        'key-05',
        'key-06',
        'key-07',
        'key-08',
      ])

      // Empty range
      const empty = await rangeProllyEntries(cas, root, {
        start: utf8('key-90'),
        end: utf8('key-99'),
      })
      expect(empty).toEqual([])
    })

    it('rejects bounded range queries on hash-keyed trees', async () => {
      const cas = createTestCas()
      const root = await buildProllyTree(
        cas,
        [{ key: utf8('a'), value: utf8('1') }],
        { keyMode: 'hash-keyed' },
      )
      await expect(
        rangeProllyEntries(cas, root, { start: utf8('a') }),
      ).rejects.toThrow('PROLLY_RANGE_REQUIRES_ORDER_KEYED')

      // Unbounded full scan works on hash-keyed trees (yielding 32-byte key hashes)
      const all = await rangeProllyEntries(cas, root)
      expect(all).toHaveLength(1)
      expect(all[0]!.key.length).toBe(32)
    })
  })

  describe('O(diff) diffing', () => {
    it('computes exact added/removed/changed sets across arbitrary mutations and height changes', async () => {
      const cas = createTestCas()
      const entriesA: ProllyEntry[] = Array.from({ length: 100 }, (_, i) => ({
        key: utf8(`row-${String(i).padStart(4, '0')}`),
        value: utf8(`valA-${i}`),
      }))
      const rootA = await buildProllyTree(cas, entriesA, {
        keyMode: 'order-keyed',
        chunker: SMALL_CHUNKER,
      })

      // Identical roots -> empty diff
      expect(await diffProllyTrees(cas, rootA, rootA)).toEqual({ added: [], removed: [], changed: [] })

      // Apply additions, removals, and updates
      const mutations: ProllyMutation[] = [
        { type: 'delete', key: utf8('row-0000') },
        { type: 'delete', key: utf8('row-0001') },
        { type: 'delete', key: utf8('row-0050') },
        { type: 'delete', key: utf8('row-0099') },
        { type: 'set', key: utf8('row-0010'), value: utf8('valB-10') },
        { type: 'set', key: utf8('row-0075'), value: utf8('valB-75') },
        { type: 'set', key: utf8('row-0025-new'), value: utf8('brand-new-1') },
        { type: 'set', key: utf8('row-0200'), value: utf8('brand-new-2') },
      ]
      const rootB = await mutateProllyTree(cas, rootA, mutations)
      const diff = await diffProllyTrees(cas, rootA, rootB)

      expect(diff.added.map(x => [new TextDecoder().decode(x.key), new TextDecoder().decode(x.value)])).toEqual([
        ['row-0025-new', 'brand-new-1'],
        ['row-0200', 'brand-new-2'],
      ])
      expect(diff.removed.map(x => new TextDecoder().decode(x.key))).toEqual([
        'row-0000',
        'row-0001',
        'row-0050',
        'row-0099',
      ])
      expect(
        diff.changed.map(x => [
          new TextDecoder().decode(x.key),
          new TextDecoder().decode(x.oldValue),
          new TextDecoder().decode(x.newValue),
        ]),
      ).toEqual([
        ['row-0010', 'valA-10', 'valB-10'],
        ['row-0075', 'valA-75', 'valB-75'],
      ])

      // Different heights: 100 entries (height >= 2) vs 3 entries (height 0)
      const rootTiny = await buildProllyTree(
        cas,
        entriesA.slice(0, 3),
        { keyMode: 'order-keyed', chunker: SMALL_CHUNKER },
      )
      const diffShrink = await diffProllyTrees(cas, rootA, rootTiny)
      expect(diffShrink.added).toHaveLength(0)
      expect(diffShrink.changed).toHaveLength(0)
      expect(diffShrink.removed).toHaveLength(97)

      const diffGrow = await diffProllyTrees(cas, rootTiny, rootA)
      expect(diffGrow.added).toHaveLength(97)
      expect(diffGrow.changed).toHaveLength(0)
      expect(diffGrow.removed).toHaveLength(0)

      // Empty vs non-empty
      const emptyRoot = await createEmptyProllyTree(cas, {
        keyMode: 'order-keyed',
        chunker: SMALL_CHUNKER,
      })
      const diffFromEmpty = await diffProllyTrees(cas, emptyRoot, rootTiny)
      expect(diffFromEmpty.added).toHaveLength(3)
      expect(diffFromEmpty.removed).toHaveLength(0)
    })

    it('skips identical subtrees in O(1), reading only O(log N) nodes on a 1,000-entry tree', async () => {
      const cas = createTestCas()
      const chunker: ProllyChunkerConfig = { targetSize: 8, minSize: 2, maxSize: 16 }
      const entries: ProllyEntry[] = Array.from({ length: 1000 }, (_, i) => ({
        key: utf8(`rec-${String(i).padStart(5, '0')}`),
        value: utf8(`payload-${i}`),
      }))
      const rootA = await buildProllyTree(cas, entries, { keyMode: 'order-keyed', chunker })
      const rootB = await setProllyEntry(cas, rootA, utf8('rec-00500'), utf8('payload-500-updated'))

      // Count total prolly nodes in tree A (excluding value blobs)
      const reachableA = await cas.reachable([rootA])
      expect(reachableA.size).toBeGreaterThan(1050) // 1000 values + >50 prolly nodes

      // Instrument store.get to count exact CAS reads during diffProllyTreeHashes
      let reads = 0
      const origGet = cas.get.bind(cas)
      const spyStore = Object.create(cas) as ContentAddressedStore
      spyStore.get = (
        hash: string,
        allowedPartition?: CasPartition | 'any',
        options?: { readonly cache?: boolean },
      ): Promise<CasNode | null> => {
        reads += 1
        return origGet(hash, allowedPartition, options)
      }

      const hashDiff = await diffProllyTreeHashes(spyStore, rootA, rootB)
      expect(hashDiff.added).toHaveLength(0)
      expect(hashDiff.removed).toHaveLength(0)
      expect(hashDiff.changed).toHaveLength(1)
      expect(equalBytes(hashDiff.changed[0]!.key, utf8('rec-00500'))).toBe(true)

      // 1,000-entry tree has >120 leaves + branches; O(log N) diff must touch < 20 CAS nodes!
      expect(reads).toBeLessThan(20)
    })
  })

  it('rejects a diff across incompatible trees', async () => {
    const cas = createTestCas()
    const rootA = await buildProllyTree(cas, [], { keyMode: 'hash-keyed', domain: 'd1' })
    const rootB = await buildProllyTree(cas, [], { keyMode: 'hash-keyed', domain: 'd2' })
    await expect(diffProllyTrees(cas, rootA, rootB)).rejects.toThrow('PROLLY_DIFF_INCOMPATIBLE')
  })

  describe('CAS closure & sync integration', () => {
    it('stores all tree nodes as chronolog-prolly-node/v1 so cas.reachable([root]) covers the full closure', async () => {
      const casA = createTestCas()
      const entries: ProllyEntry[] = Array.from({ length: 65 }, (_, i) => ({
        key: utf8(`doc-${String(i).padStart(3, '0')}`),
        value: utf8(`body-${i}`),
      }))
      const root = await buildProllyTree(casA, entries, {
        keyMode: 'hash-keyed',
        domain: 'docs',
        chunker: SMALL_CHUNKER,
        partition: 'public',
      })

      const reachable = await casA.reachable([root])
      expect(reachable.has(root)).toBe(true)

      // Every value blob must be in cas.reachable([root])
      for (const entry of entries) {
        const vh = await getProllyValueHash(casA, root, entry.key)
        expect(vh).not.toBeNull()
        expect(reachable.has(vh!)).toBe(true)
      }

      // Every non-value node in the closure is a valid `chronolog-prolly-node/v1` node
      let prollyNodeCount = 0
      for (const hash of reachable) {
        const node = await casA.get(hash)
        expect(node).not.toBeNull()
        if (node!.links.length > 0 || hash === root) {
          const decoded = decodeProllyNode(node!.bytes)
          expect(['root', 'branch', 'leaf']).toContain(decoded.kind)
          prollyNodeCount += 1
        }
      }
      expect(prollyNodeCount).toBeGreaterThan(10)

      // Replicate ONLY casA.collectSubgraph([root]) into a fresh cold CAS store casB
      const subgraph = await casA.collectSubgraph([root], { maxNodes: 512 })
      expect(subgraph.length).toBe(reachable.size)

      const casB = createTestCas()
      await casB.putManyVerified(subgraph)

      // Cold peer casB can read every entry!
      for (const entry of entries) {
        const val = await getProllyEntry(casB, root, entry.key)
        expect(val).not.toBeNull()
        expect(equalBytes(val!, entry.value)).toBe(true)
      }
    })

    it('works in private CAS partition as well', async () => {
      const cas = createTestCas()
      const root = await buildProllyTree(
        cas,
        [
          { key: utf8('secret-1'), value: utf8('alpha') },
          { key: utf8('secret-2'), value: utf8('beta') },
        ],
        { keyMode: 'hash-keyed', partition: 'private' },
      )
      await expect(
        getProllyEntry(cas, root, utf8('secret-1'), { partition: 'public' }),
      ).rejects.toThrow('PROLLY_NODE_MISSING')
      const val = await getProllyEntry(cas, root, utf8('secret-1'), { partition: 'private' })
      expect(equalBytes(val!, utf8('alpha'))).toBe(true)
    })
  })
})

describe('prolly values that name CAS references', () => {
  it('links nested binary CasRefs and ASCII references once across builds, edits and proofs', async () => {
    const cas = createTestCas()
    const a = await cas.put(utf8('first'), [], 'public')
    const b = await cas.put(utf8('second'), [], 'public')
    const c = await cas.put(utf8('third'), [], 'public')
    const value = encodeCanonicalCbor(new Map<string, CborValue>([
      ['nested', [[['cas', hexToBytes(a)]], new Map<string, CborValue>([['ref', ['cas', hexToBytes(b)]]])]],
      ['text', [`cas:sha256-${b}`, `cas:sha256-${c}`]],
      ['ignored', [['cas', new Uint8Array(31)], ['cas', new Uint8Array(32), null], ['other', new Uint8Array(32)]]],
    ]))
    expect(prollyValueLinks(value)).toEqual([a, b, c].sort())
    const key = utf8('entry')
    const root = await buildProllyTree(cas, [{ key, value }])
    const empty = await createEmptyProllyTree(cas)
    expect(await setProllyEntry(cas, empty, key, value)).toBe(root)
    expect(mutateProllyTreeSync(cas, empty, [{ type: 'set', key, value }])).toBe(root)
    expect((await cas.reachable([root])).has(a)).toBe(true)
  })

  it('ignores raw, malformed, noncanonical and too-deep binary envelopes', () => {
    let ref: CborValue = ['cas', new Uint8Array(32)]
    const encoded = encodeCanonicalCbor(ref)
    expect(prollyValueLinks(encoded)).toEqual(['0'.repeat(64)])
    expect(prollyValueLinks(utf8('["cas","text"]'))).toEqual([])
    expect(prollyValueLinks(concatBytes(encoded, Uint8Array.of(0)))).toEqual([])
    expect(prollyValueLinks(concatBytes(Uint8Array.of(0x98, 2), encoded.slice(1)))).toEqual([])
    for (let i = 0; i < 32; i++) ref = [ref]
    expect(prollyValueLinks(encodeCanonicalCbor(ref))).toEqual([])
  })
})

describe('missing prolly nodes', () => {
  it('identifies missing nodes and value blobs on async, sync and proof paths', async () => {
    const full = createTestCas()
    const key = utf8('k')
    const root = await buildProllyTree(full, [{ key, value: utf8('v') }])
    const valueHash = (await getProllyValueHash(full, root, key))!
    const sparse = createTestCas()
    for (const [hash, kind] of [[root, 'node'], [valueHash, 'value']] as const) {
      const expected = { code: 'PROLLY_NODE_MISSING', hash, kind, message: `PROLLY_NODE_MISSING: ${hash}` }
      await expect(getProllyEntry(sparse, root, key)).rejects.toMatchObject(expected)
      await expect(getProllyEntry(sparse, root, key)).rejects.toBeInstanceOf(ProllyMissingNodeError)
      expect(() => getProllyEntrySync(sparse, root, key)).toThrowError(expect.objectContaining(expected))
      if (kind === 'node') {
        const nodes = await full.collectSubgraph([root])
        await sparse.putManyVerified(nodes.filter(n => n.hash !== valueHash))
      }
    }
    expect(isProllyMissingNodeError(new Error('PROLLY_NODE_MISSING'))).toBe(false)
  })
})

describe('prollyTreeRoot', () => {
  it('computes the root buildProllyTree stores, in memory, for every key mode, domain and size', async () => {
    const rng = makeRng(0xd31e)
    for (const keyMode of ['hash-keyed', 'order-keyed'] as const) {
      for (const size of [0, 1, 7, 300, 2_000]) {
        const entries: ProllyEntry[] = Array.from({ length: size }, (_, i) => ({
          key: utf8(`k${Math.floor(rng() * 1e9)}:${i}`),
          value: utf8(i % 5 === 0 ? `cas:sha256-${'a'.repeat(64)}` : `v${i}`),
        }))
        const options = { keyMode, domain: 'export:delegation' }
        expect(prollyTreeRoot(shuffle(entries, rng), options), `${keyMode} ${size}`).toBe(await buildProllyTree(createTestCas(), entries, options))
      }
    }
  })

  it('changes to the same tree whether a store still knows its nodes or decodes their bytes, and hashes only what is new', () => {
    const cas = createTestCas(), rng = makeRng(77), key = (n: number) => utf8(`${sha(n)}/table`), sha = (n: number) => bytesToHex(sha256Sync(utf8(String(n))))
    let root = createEmptyProllyTreeSync(cas, { keyMode: 'order-keyed' }), next = 0
    const count = (run: () => string): { readonly root: string; readonly hashes: number } => {
      const before = perfCounters().sha256Sync ?? 0, made = run()
      return { root: made, hashes: (perfCounters().sha256Sync ?? 0) - before }
    }
    const known: number[] = [], decoded: number[] = []
    for (let round = 0; round < 60; round++) {
      const mutations = Array.from({ length: 50 }, (): ProllyMutation => rng() < 0.1 ? { type: 'delete', key: key(Math.floor(rng() * next)) } : { type: 'set', key: key(next++), value: utf8(`1 cas:sha256-${sha(next)}`) })
      // Another store for the same nodes: it has none of them decoded
      const fresh = { getSync: cas.getSync.bind(cas), putSync: cas.putSync.bind(cas) } as unknown as ContentAddressedStore
      const other = count(() => mutateProllyTreeSync(fresh, root, mutations)), own = count(() => mutateProllyTreeSync(cas, root, mutations))
      expect(own.root).toBe(other.root)
      root = own.root; known.push(own.hashes); decoded.push(other.hashes)
    }
    const late = (all: readonly number[]) => all.slice(-10).reduce((a, b) => a + b)
    expect(late(known) * 2).toBeLessThan(late(decoded))
  })
})

describe('the nodes and leaves of a range', () => {
  const root = (cas: ContentAddressedStore, changes: readonly ProllyMutation[], from = createEmptyProllyTreeSync(cas, { keyMode: 'order-keyed' })) => mutateProllyTreeSync(cas, from, changes)
  const set = (key: string, value = key): ProllyMutation => ({ type: 'set', key: utf8(key), value: utf8(value) })
  const all = ['a', 'b', 'c'].flatMap(dir => Array.from({ length: 4000 }, (_, i) => `${dir}/${String(i).padStart(4, '0')}`)), range = { start: utf8('b/'), end: utf8('b0') }

  it('are the same where nothing in it or at its edges changed, and others where something did', () => {
    const cas = createTestCas(), tree = root(cas, all.map(key => set(key))), nodes = prollyRangeNodesSync(cas, tree, range), leaves = prollyRangeNodesSync(cas, tree, { ...range, leaves: true })
    expect(nodes.length).toBeLessThan(leaves.length)
    const keys = prollyLeafEntriesSync(cas, leaves).flat().map(({ storageKey }) => new TextDecoder().decode(storageKey)).filter(key => key.startsWith('b/'))
    expect(keys).toEqual(all.filter(key => key.startsWith('b/')))
    for (const elsewhere of [set('a/1000', 'x'), set('c/3000', 'x')]) expect(prollyRangeNodesSync(cas, root(cas, [elsewhere], tree), range)).toEqual(nodes)
    for (const inside of [set('b/2000', 'x'), set('b/20005'), { type: 'delete', key: utf8('b/0000') }] as const) {
      const changed = root(cas, [inside], tree)
      expect(prollyRangeNodesSync(cas, changed, range)).not.toEqual(nodes)
      expect(prollyRangeNodesSync(cas, changed, { ...range, leaves: true }).filter(leaf => !leaves.includes(leaf)).length).toBeLessThan(4)
    }
    expect(prollyRangeNodesSync(cas, root(cas, []), range)).toEqual([])
  })

  it('name all that a level lacks at once', () => {
    const cas = createTestCas(), tree = root(cas, all.map(key => set(key))), leaves = prollyRangeNodesSync(cas, tree, { ...range, leaves: true }), empty = createTestCas()
    const lacks: string[][] = []
    expect(() => prollyLeafEntriesSync(empty, leaves, { onMissingCas: hashes => { lacks.push([...hashes]); throw new Error('lacks') } })).toThrow('lacks')
    expect(lacks).toEqual([[...leaves]])
  })
})

describe('the keys at which two trees differ', () => {
  const text = (keys: readonly Uint8Array[]): string[] => keys.map(key => new TextDecoder().decode(key))
  it('are those of a comparison entry by entry, in any range, up to a limit and from or to nothing', () => {
    const cas = createTestCas(), rng = makeRng(0xc4a), empty = createEmptyProllyTreeSync(cas, { keyMode: 'order-keyed' }), key = () => `k${String(Math.floor(rng() * 4000)).padStart(4, '0')}`
    for (let round = 0; round < 60; round++) {
      const was = new Map<string, string>(Array.from({ length: Math.floor(rng() * 3000) }, () => [key(), 'a'])), now = new Map(was)
      for (let i = Math.floor(rng() ** 3 * 2000); i > 0; i--) if (rng() < 0.5) now.delete(key()); else now.set(key(), rng() < 0.3 ? 'a' : `b${i}`)
      const tree = (of: ReadonlyMap<string, string>) => mutateProllyTreeSync(cas, empty, [...of].map(([k, v]) => ({ type: 'set', key: utf8(k), value: utf8(v) })))
      const [from, to] = [was.size === 0 ? null : tree(was), tree(now)], [start, end] = [key(), key()].sort() as [string, string]
      const all = [...new Set([...was.keys(), ...now.keys()])].filter(k => was.get(k) !== now.get(k)).sort(), within = all.filter(k => k >= start && k < end)
      expect(text(prollyChangedKeysSync(cas, from, to))).toEqual(all)
      expect(text(prollyChangedKeysSync(cas, to, from))).toEqual(all)
      expect(text(prollyChangedKeysSync(cas, from, to, { start: utf8(start), end: utf8(end) }))).toEqual(within)
      expect(text(prollyChangedKeysSync(cas, from, to, { start: utf8(start), end: utf8(end), limit: 3 }))).toEqual(within.slice(0, 3))
    }
  })

  it('are found by the nodes that differ, of which a limit leaves the rest unread', () => {
    const cas = createTestCas(), key = (i: number) => utf8(`k${String(i).padStart(6, '0')}`), empty = createEmptyProllyTreeSync(cas, { keyMode: 'order-keyed' })
    const from = mutateProllyTreeSync(cas, empty, Array.from({ length: 50_000 }, (_, i): ProllyMutation => ({ type: 'set', key: key(i), value: utf8(`v${i}`) })))
    const change = (...at: number[]) => mutateProllyTreeSync(cas, from, at.map((i): ProllyMutation => ({ type: 'set', key: key(i), value: utf8('x') })))
    const reads = (to: string, options = {}): readonly [found: number, nodes: number] => {
      const read = new Set<string>(), counting = { getSync: (hash: string, partition: CasPartition | 'any') => { read.add(hash); return cas.getSync(hash, partition) } } as unknown as ContentAddressedStore
      return [prollyChangedKeysSync(counting, from, to, options).length, read.size]
    }
    const one = change(25_000), [found, nodes] = reads(one)
    expect(found).toBe(1)
    // Two headers, and on each side one node of each level
    expect(nodes).toBe(2 + 2 * (getProllyRootInfoSync(cas, one).height + 1))
    expect(reads(one, { start: key(0), end: key(10_000) })[1]).toBeLessThanOrEqual(nodes)
    const many = change(...Array.from({ length: 500 }, (_, i) => i * 100))
    expect(reads(many)[0]).toBe(500)
    expect(reads(many, { limit: 1 })[1]).toBeLessThan(20)
  })

  it('say of which tree a node is missing', () => {
    const cas = createTestCas(), empty = createEmptyProllyTreeSync(cas, { keyMode: 'order-keyed' }), here = mutateProllyTreeSync(cas, empty, [{ type: 'set', key: utf8('a'), value: utf8('b') }])
    const missing = (from: string, to: string) => { let side = ''; expect(() => prollyChangedKeysSync(cas, from, to, { onMissingCas: (_, of) => { side = of; throw new Error('missing') } })).toThrow('missing'); return side }
    expect([missing('ab'.repeat(32), here), missing(here, 'ab'.repeat(32))]).toEqual(['from', 'to'])
  })
})
