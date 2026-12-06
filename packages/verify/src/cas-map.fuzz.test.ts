import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { bytesToHex, encodeCanonicalCbor, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  CAS_MAP_FORMAT,
  CAS_MAP_LEAF_MAX,
  CasMap,
  CasMissingNodeError,
  collectingWriter,
  ContentAddressedStore,
  hydrateCasRead,
  MemoryBytesStore,
  persistCasMapNodes,
  stagedWriter,
} from '@chronolog/records'

interface LinkedEntry {
  readonly seq: number
  readonly blobHash: string
}

const linkedMap = new CasMap<LinkedEntry>({
  kind: 'fuzz-linked',
  encode: (_key, value) => [BigInt(value.seq), hexToBytes(value.blobHash)],
  decode: (_key, raw) => {
    if (!Array.isArray(raw) || raw.length !== 2 || typeof raw[0] !== 'bigint' || !(raw[1] instanceof Uint8Array) || raw[1].byteLength !== 32) {
      throw new Error('CAS_MAP_INVALID')
    }
    return { seq: Number(raw[0]), blobHash: bytesToHex(raw[1]) }
  },
  links: value => [value.blobHash],
})

const keyPool = Array.from({ length: 700 }, (_, i) => bytesToHex(sha256Sync(utf8(`fuzz-key-${i}`))))

describe('CasMap stateful HAMT fuzz & adversarial invariants', () => {
  it('matches reference Map, canonical root, codec.links, cold hydration, and GC across arbitrary grow/shrink/duplicate batches', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.array(
          fc.oneof(
            fc.record({
              kind: fc.constant('batch' as const),
              useCollector: fc.boolean(),
              ops: fc.array(
                fc.record({
                  keyIdx: fc.integer({ min: 0, max: 140 }),
                  del: fc.boolean(),
                  seq: fc.integer({ min: 0, max: 10_000 }),
                }),
                { minLength: 1, maxLength: 18 },
              ),
            }),
            fc.record({ kind: fc.constant('growBig' as const), count: fc.integer({ min: 40, max: 90 }), offset: fc.integer({ min: 0, max: 550 }) }),
            fc.record({ kind: fc.constant('shrinkTo' as const), keep: fc.integer({ min: 0, max: 35 }), useCollector: fc.boolean() }),
          ),
          { minLength: 3, maxLength: 12 },
        ),
        async steps => {
          const store = new MemoryBytesStore()
          const cas = new ContentAddressedStore({ store })
          const ref = new Map<string, LinkedEntry>()
          let root: string | null = null
          let blobSeq = 0

          const putBlob = async (seq: number): Promise<string> =>
            cas.put(utf8(`blob-${seq}-${blobSeq++}`), [], 'private')

          for (const step of steps) {
            const changes: [string, LinkedEntry | undefined][] = []
            let useCollector: boolean
            if (step.kind === 'batch') {
              useCollector = step.useCollector
              for (const op of step.ops) {
                const k = keyPool[op.keyIdx]!
                if (op.del) {
                  changes.push([k, undefined])
                  ref.delete(k)
                } else {
                  const blobHash = await putBlob(op.seq)
                  const val = { seq: op.seq, blobHash }
                  changes.push([k, val])
                  ref.set(k, val)
                }
              }
            } else if (step.kind === 'growBig') {
              useCollector = false
              for (let i = 0; i < step.count; i++) {
                const k = keyPool[step.offset + i]!
                const blobHash = await putBlob(i)
                const val = { seq: i, blobHash }
                changes.push([k, val])
                ref.set(k, val)
              }
            } else {
              useCollector = step.useCollector
              const existing = [...ref.keys()]
              for (let i = step.keep; i < existing.length; i++) {
                const k = existing[i]!
                changes.push([k, undefined])
                ref.delete(k)
              }
            }

            if (useCollector) {
              // Fresh collector per retry attempt so aborted faults never leak tentative nodes.
              let committedNodes: ReturnType<typeof collectingWriter>['nodes'] | null = null
              root = await hydrateCasRead(cas, () => {
                const w = collectingWriter()
                const next = linkedMap.updateSync(cas, root, changes, w, 'private')
                committedNodes = w.nodes
                return next
              })
              await persistCasMapNodes(cas, committedNodes!.values(), 'private')
            } else {
              const staged = stagedWriter(cas, 'private')
              const batch = cas.beginBatch()
              root = await hydrateCasRead(cas, () => linkedMap.updateSync(cas, root, changes, staged, 'private'))
              await cas.flushBatch(batch)
            }

            // Canonical root must match fresh buildSync from scratch.
            const canonical = linkedMap.buildSync(ref.entries(), collectingWriter())
            expect(root).toBe(canonical)
            expect(await hydrateCasRead(cas, () => linkedMap.countSync(cas, root, 'private'))).toBe(ref.size)
          }

          // Cold reopen over the same durable store + GC reachability check.
          if (root !== null) {
            await cas.collectGarbage(new Set([root]))
          }
          const cold = new ContentAddressedStore({ store })
          const entries = await hydrateCasRead(cold, () => linkedMap.entriesSync(cold, root, 'private'))
          const expected = [...ref.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
          expect(entries).toEqual(expected)
          for (const [k, v] of expected.slice(0, 15)) {
            expect(await hydrateCasRead(cold, () => linkedMap.getSync(cold, root, k, 'private'))).toEqual(v)
            expect(await cold.get(v.blobHash, 'private')).not.toBeNull()
            // Strict partition isolation: private-only map nodes remain invisible to 'public' even after decode.
            expect(() => linkedMap.getSync(cold, root, k, 'public')).toThrow(CasMissingNodeError)
          }
        },
      ),
      { numRuns: 20, seed: 0xCA5F022 },
    )
  })

  it('hydrates cleanly under aggressive LRU RAM eviction (re-faulting on evicted nodes)', async () => {
    const store = new MemoryBytesStore()
    const writerCas = new ContentAddressedStore({ store })
    const w = collectingWriter()
    const entries: [string, LinkedEntry][] = []
    for (let i = 0; i < 200; i++) {
      const blobHash = await writerCas.put(utf8(`evict-${i}`), [], 'private')
      entries.push([keyPool[i]!, { seq: i, blobHash }])
    }
    const root = linkedMap.buildSync(entries, w)!
    await persistCasMapNodes(writerCas, w.nodes.values(), 'private')

    // Tiny RAM cache (only 4 entries) forces eviction mid-traversal.
    const tinyCas = new ContentAddressedStore({ store, maxCacheEntries: 4 })
    const got = await hydrateCasRead(tinyCas, () => linkedMap.entriesSync(tinyCas, root, 'private'))
    expect(got.length).toBe(200)
    expect(await hydrateCasRead(tinyCas, () => linkedMap.getSync(tinyCas, root, keyPool[123]!, 'private'))).toEqual(entries[123]![1])
  })

  it('rejects malformed or forged CBOR map nodes across leaves, branches, links, and counts', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const blob = await cas.put(utf8('b'), [], 'private')
    const blobOther = await cas.put(utf8('other'), [], 'private')
    const w = stagedWriter(cas, 'private')
    const leaf = linkedMap.buildSync([[keyPool[0]!, { seq: 1, blobHash: blob }]], w)!

    // 1. Missing/extra leaf links
    const badLeafLinks = cas.putSync(
      encodeCanonicalCbor([CAS_MAP_FORMAT, 'fuzz-linked', 0n, [[hexToBytes(keyPool[0]!), [1n, hexToBytes(blob)]]]]),
      [blobOther],
      'private',
    )
    expect(() => linkedMap.getSync(cas, badLeafLinks, keyPool[0]!, 'private')).toThrow('CAS_MAP_INVALID')

    // 2. Unsorted leaf keys
    const [kLow, kHigh] = keyPool[0]! < keyPool[1]! ? [keyPool[0]!, keyPool[1]!] : [keyPool[1]!, keyPool[0]!]
    const unsortedLeaf = cas.putSync(
      encodeCanonicalCbor([CAS_MAP_FORMAT, 'fuzz-linked', 0n, [[hexToBytes(kHigh), [1n, hexToBytes(blob)]], [hexToBytes(kLow), [2n, hexToBytes(blob)]]]]),
      [blob],
      'private',
    )
    expect(() => linkedMap.entriesSync(cas, unsortedLeaf, 'private')).toThrow('CAS_MAP_INVALID')

    // 3. Branch with count <= CAS_MAP_LEAF_MAX (non-canonical: must be collapsed to leaf)
    const smallBranch = cas.putSync(
      encodeCanonicalCbor([CAS_MAP_FORMAT, 'fuzz-linked', 1n, [[0n, hexToBytes(leaf), BigInt(CAS_MAP_LEAF_MAX)]]]),
      [leaf],
      'private',
    )
    expect(() => linkedMap.countSync(cas, smallBranch, 'private')).toThrow('CAS_MAP_INVALID')

    // 4. Unsorted branch nibbles
    const unsortedBranch = cas.putSync(
      encodeCanonicalCbor([CAS_MAP_FORMAT, 'fuzz-linked', 1n, [[2n, hexToBytes(leaf), 20n], [1n, hexToBytes(leaf), 20n]]]),
      [leaf],
      'private',
    )
    expect(() => linkedMap.countSync(cas, unsortedBranch, 'private')).toThrow('CAS_MAP_INVALID')

    // 5. Invalid key hex rejected on updateSync/buildSync
    expect(() => linkedMap.buildSync([['not-a-hex-key', { seq: 1, blobHash: blob }]], w)).toThrow('CAS_MAP_INVALID')
    expect(() => linkedMap.updateSync(cas, leaf, [['not-a-hex-key', undefined]], w, 'private')).toThrow('CAS_MAP_INVALID')
  })
})
