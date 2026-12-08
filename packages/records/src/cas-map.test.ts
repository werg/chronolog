import { describe, expect, it } from 'vitest'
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
} from './index.js'

const key = (n: number) => bytesToHex(sha256Sync(utf8(`k${n}`)))
const numbers = new CasMap<number>({
  kind: 'test-numbers',
  encode: (_key, value) => BigInt(value),
  decode: (_key, raw) => { if (typeof raw !== 'bigint') throw new Error('bad'); return Number(raw) },
})
const fresh = () => new ContentAddressedStore({ store: new MemoryBytesStore() })

describe('CasMap', () => {
  it('is canonical: equal key sets give equal roots in any insertion order and update history', () => {
    const cas = fresh()
    const w = stagedWriter(cas, 'private')
    const entries = Array.from({ length: 700 }, (_, i) => [key(i), i] as const)
    const built = numbers.buildSync(entries, w)
    const reversed = numbers.buildSync([...entries].reverse(), w)
    expect(reversed).toBe(built)
    let incremental: string | null = null
    for (let i = 0; i < entries.length; i += 37) incremental = numbers.updateSync(cas, incremental, entries.slice(i, i + 37), w)
    expect(incremental).toBe(built)
    // Grow then shrink back: branches fold back into the same leaves.
    const grown = numbers.updateSync(cas, built, Array.from({ length: 300 }, (_, i) => [key(10_000 + i), i] as const), w)
    const shrunk = numbers.updateSync(cas, grown, Array.from({ length: 300 }, (_, i) => [key(10_000 + i), undefined] as const), w)
    expect(shrunk).toBe(built)
  })

  it('reads, counts and iterates in key order', () => {
    const cas = fresh()
    const w = stagedWriter(cas, 'private')
    const entries = Array.from({ length: 500 }, (_, i) => [key(i), i] as const)
    const root = numbers.buildSync(entries, w)
    expect(numbers.countSync(cas, root)).toBe(500)
    for (const [k, v] of entries) expect(numbers.getSync(cas, root, k)).toBe(v)
    expect(numbers.getSync(cas, root, key(9999))).toBeUndefined()
    const listed = numbers.entriesSync(cas, root)
    expect(listed.map(([k]) => k)).toEqual(entries.map(([k]) => k).sort())
    const emptied = numbers.updateSync(cas, root, entries.map(([k]) => [k, undefined] as const), w)
    expect(emptied).toBeNull()
  })

  it('small maps are one leaf node', () => {
    const w = collectingWriter()
    numbers.buildSync(Array.from({ length: CAS_MAP_LEAF_MAX }, (_, i) => [key(i), i] as const), w)
    expect(w.nodes.size).toBe(1)
  })

  it('faults on a missing node and hydrates from the durable store', async () => {
    const cas = fresh()
    const w = collectingWriter()
    const root = numbers.buildSync(Array.from({ length: 200 }, (_, i) => [key(i), i] as const), w)!
    await persistCasMapNodes(cas, w.nodes.values(), 'private')
    const other = fresh()
    expect(() => numbers.getSync(other, root, key(5))).toThrow(CasMissingNodeError)
    expect(await hydrateCasRead(cas, () => numbers.getSync(cas, root, key(5)))).toBe(5)
  })

  it('rejects a node that misplaces a key or understates its count', () => {
    const cas = fresh()
    const w = stagedWriter(cas, 'private')
    // A forged branch whose single child claims fewer entries than it holds.
    const leaf = numbers.buildSync([[key(1), 1]], w)!
    const forged = cas.putSync(encodeCanonicalCbor([CAS_MAP_FORMAT, 'test-numbers', 1n, [[0n, hexToBytes(leaf), 40n]]]), [leaf])
    expect(() => numbers.entriesSync(cas, forged)).toThrow('CAS_MAP_INVALID')
    // A leaf placed under the wrong nibble.
    const position = bytesToHex(sha256Sync(new Uint8Array([...utf8('chronolog-cas-map/v1 position'), ...hexToBytes(key(1))])))
    const wrong = (parseInt(position[0]!, 16) + 1) % 16
    const big = numbers.buildSync(Array.from({ length: 33 }, (_, i) => [key(100 + i), i] as const), w)!
    const misplaced = cas.putSync(encodeCanonicalCbor([CAS_MAP_FORMAT, 'test-numbers', 1n, [[BigInt(wrong), hexToBytes(leaf), 1n], [BigInt((wrong + 1) % 16), hexToBytes(big), 33n]].sort((a, b) => Number(a[0]) - Number(b[0]))]), [leaf, big])
    expect(() => numbers.entriesSync(cas, misplaced)).toThrow('CAS_MAP_INVALID')
  })

  it('binds the kind into every node', () => {
    const cas = fresh()
    const root = numbers.buildSync([[key(1), 1]], stagedWriter(cas, 'private'))
    const other = new CasMap<number>({ ...numbers.codec, kind: 'other-numbers' })
    expect(() => other.getSync(cas, root, key(1))).toThrow('CAS_MAP_INVALID')
  })

  it('enforces CAS partition boundaries even after decoding a node into RAM cache', () => {
    const cas = fresh()
    const root = numbers.buildSync([[key(1), 42]], stagedWriter(cas, 'private'))!
    expect(numbers.getSync(cas, root, key(1), 'private')).toBe(42)
    expect(() => numbers.getSync(cas, root, key(1), 'public')).toThrow(CasMissingNodeError)
    expect(() => numbers.countSync(cas, root, 'public')).toThrow(CasMissingNodeError)
    expect(() => numbers.entriesSync(cas, root, 'public')).toThrow(CasMissingNodeError)
  })

  it('shrinks branches back into a single leaf with collectingWriter and zero orphan nodes', async () => {
    const cas = fresh()
    const wInit = collectingWriter()
    const initial = Array.from({ length: 400 }, (_, i) => [key(i), i] as const)
    const root = numbers.buildSync(initial, wInit)!
    await persistCasMapNodes(cas, wInit.nodes.values(), 'private')

    const wShrink = collectingWriter()
    const shrunk = await hydrateCasRead(cas, () => numbers.updateSync(
      cas,
      root,
      initial.slice(20).map(([k]) => [k, undefined] as const),
      wShrink,
      'private',
    ))
    const expected = numbers.buildSync(initial.slice(0, 20), collectingWriter())
    expect(shrunk).toBe(expected)
    expect(wShrink.nodes.size).toBe(1)
    await persistCasMapNodes(cas, wShrink.nodes.values(), 'private')
    expect(await hydrateCasRead(cas, () => numbers.entriesSync(cas, shrunk, 'private'))).toEqual(
      [...initial.slice(0, 20)].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)),
    )
  })

  it('reads a cold map of thousands of entries in one pass, loading each node once', async () => {
    const store = new MemoryBytesStore()
    const writer = new ContentAddressedStore({ store })
    const w = collectingWriter()
    const entries = Array.from({ length: 5000 }, (_, i) => [key(i), i] as const)
    const root = numbers.buildSync(entries, w)!
    await persistCasMapNodes(writer, w.nodes.values(), 'private')

    const cold = new ContentAddressedStore({ store })
    const loads = new Map<string, number>()
    const ensureLoaded = cold.ensureLoaded.bind(cold)
    cold.ensureLoaded = async (hash, partition, options) => {
      loads.set(hash, (loads.get(hash) ?? 0) + 1)
      return ensureLoaded(hash, partition, options)
    }
    const started = performance.now()
    const listed = await numbers.entries(cold, root, 'private')
    const elapsedMs = performance.now() - started
    expect(listed).toEqual([...entries].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)))
    expect(loads.size).toBe(w.nodes.size)
    expect([...loads.values()].every(n => n === 1)).toBe(true)
    expect(elapsedMs).toBeLessThan(5_000)
  })
})
