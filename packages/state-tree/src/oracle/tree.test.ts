import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { type Digest, digestBytes, digestOf } from './blake3.js'
import { comparePlaces, keyBytes, placeOf, rootKey, turn } from './layout.js'
import { EMPTY_LIST, type List, type ListChange, listGet, listRoot, listWith } from './list.js'
import { type Hashed, type MapChange, mapGet, type MapNode, mapRoot, mapWith } from './map.js'
import { anyValue, modelDigest, modelList, modelKey, modelMap } from './model.test-support.js'
import { plainBytes, plainOf, treeOf } from './tree.js'
import { type CborValue, encodeCanonicalCbor } from '@chronolog/canonical'
import { encodeValue } from '../value.js'

const hex = (d: Digest | Uint8Array): string => Buffer.from(d instanceof Int32Array ? digestBytes(d) : d).toString('hex')
const item = (n: number): Hashed => ({ digest: placeOf(n) })

/** Places that share long starts, so that deep parts, moving leaves and empty siblings are common. */
const place = fc.tuple(fc.constantFrom(0, 1, 255), fc.constantFrom(0, 128, 255), fc.nat(255), fc.constantFrom(0, 1)).map(([a, b, c, d]) => {
  const bytes = new Uint8Array(32).fill(a)
  bytes[1] = b
  bytes[2] = c
  bytes[31] = d
  return digestOf(bytes)
})

const stateKey = Uint8Array.from({ length: 32 }, (_, i) => i)

describe('a map', () => {
  it('has a root that depends on its entries alone, whatever the order and the grouping of changes', async () => {
    await fc.assert(fc.asyncProperty(fc.array(fc.array(fc.tuple(place, fc.option(fc.nat(5))), { maxLength: 12 }), { maxLength: 8 }), async rounds => {
      let tree: MapNode<Hashed> | null = null
      const model = new Map<string, [Digest, number]>()
      for (const round of rounds) {
        const changes = [...new Map(round.map(([p, v]) => [hex(p), [p, v] as const])).values()]
        const next: { root: MapNode<Hashed> | null; added: number } = mapWith(tree, changes.map(([p, v]): MapChange<Hashed> => ({ place: p, value: v === null ? null : item(v) })))
        const before = model.size
        for (const [p, v] of changes) { if (v === null) model.delete(hex(p)); else model.set(hex(p), [p, v]) }
        tree = next.root
        const entries = [...model.values()]
        expect(hex(mapRoot(tree))).toBe(hex(modelMap(entries.map(([p, v]) => [digestBytes(p), digestBytes(item(v).digest)]))))
        expect(next.added).toBe(entries.length - before)
        for (const [p, v] of changes) expect(mapGet(tree, p)?.digest).toEqual(v === null ? undefined : item(v).digest)
        // One entry at a time, from the other end
        let single: MapNode<Hashed> | null = null
        for (const [p, v] of entries.reverse()) single = mapWith(single, [{ place: p, value: item(v) }]).root
        expect(hex(mapRoot(single))).toBe(hex(mapRoot(tree)))
      }
    }), { numRuns: 60 })
  })

  it('shares what a change does not touch, refuses one entry changed twice, and has no depth of its own to run out of', () => {
    const places = Array.from({ length: 200 }, (_, i) => placeOf(i))
    const tree = mapWith<Hashed>(null, places.map((p, i) => ({ place: p, value: item(i) }))).root!
    const next = mapWith(tree, [{ place: places[0]!, value: item(999) }]).root!
    if (tree.type !== 'inner' || next.type !== 'inner') throw new Error('unreachable')
    expect([next.left === tree.left, next.right === tree.right].filter(Boolean)).toHaveLength(1)
    expect(mapWith(tree, [{ place: placeOf('unknown'), value: null }]).root).toBe(tree)
    expect(() => mapWith(tree, [{ place: places[1]!, value: null }, { place: places[1]!, value: item(1) }])).toThrow('STATE_TREE_EDIT')
    // Two places that differ in their last bit alone
    const a = new Uint8Array(32)
    const b = Uint8Array.from({ length: 32 }, (_, i) => (i === 31 ? 1 : 0))
    const deep = mapWith<Hashed>(null, [{ place: digestOf(a), value: item(1) }, { place: digestOf(b), value: item(2) }]).root
    expect(hex(mapRoot(deep))).toBe(hex(modelMap([[a, digestBytes(item(1).digest)], [b, digestBytes(item(2).digest)]])))
    expect(hex(mapRoot(mapWith(deep, [{ place: digestOf(b), value: null }]).root))).toBe(hex(modelMap([[a, digestBytes(item(1).digest)]])))
  })

  it('orders places by their bytes and turns by their bits, highest first', async () => {
    await fc.assert(fc.asyncProperty(fc.uint8Array({ minLength: 32, maxLength: 32 }), fc.uint8Array({ minLength: 32, maxLength: 32 }), fc.nat(31), async (x, y, same) => {
      y.set(x.subarray(0, same))
      expect(Math.sign(comparePlaces(digestOf(x), digestOf(y)))).toBe(Math.sign(Buffer.compare(x, y)))
      const bits = [...x].map(b => b.toString(2).padStart(8, '0')).join('')
      expect(Array.from({ length: 256 }, (_, d) => turn(digestOf(x), d)).join('')).toBe(bits)
    }))
  })
})

describe('a list', () => {
  it('has a root that depends on its items alone, however it grew, shrank and changed', async () => {
    await fc.assert(fc.asyncProperty(fc.array(fc.tuple(fc.nat(40), fc.array(fc.tuple(fc.nat(40), fc.nat(9)), { maxLength: 6 })), { maxLength: 10 }), async rounds => {
      let list = EMPTY_LIST as List<Hashed>
      let model: number[] = []
      for (const [count, edits] of rounds) {
        const next = Array.from({ length: count }, (_, i) => model[i] ?? i)
        const changed = new Set(next.map((_, i) => i).filter(i => i >= model.length))
        for (const [i, v] of edits) if (i < count) { next[i] = v; changed.add(i) }
        model = next
        list = listWith(list, count, [...changed].reverse().map((i): ListChange<Hashed> => ({ index: i, value: item(model[i]!) })))
        expect(hex(listRoot(list))).toBe(hex(modelList(model.map(n => digestBytes(item(n).digest)))))
        expect(Array.from({ length: count + 1 }, (_, i) => listGet(list, i)?.digest)).toEqual([...model.map(n => item(n).digest), undefined])
      }
    }), { numRuns: 300 })
  })

  it('refuses gaps, items past the end and one item changed twice', () => {
    const list = listWith(EMPTY_LIST as List<Hashed>, 2, [{ index: 0, value: item(0) }, { index: 1, value: item(1) }])
    expect(() => listWith(list, 4, [{ index: 3, value: item(3) }])).toThrow('STATE_TREE_GAP')
    expect(() => listWith(list, 4, [{ index: 0, value: item(3) }, { index: 3, value: item(3) }])).toThrow('STATE_TREE_GAP')
    expect(() => listWith(list, 2, [{ index: 2, value: item(3) }])).toThrow('STATE_TREE_INDEX')
    expect(() => listWith(list, 2, [{ index: 1, value: item(3) }, { index: 1, value: item(3) }])).toThrow('STATE_TREE_EDIT')
  })
})

describe('the tree of a value', () => {
  it('is the one the plain model builds, public and private', async () => {
    await fc.assert(fc.asyncProperty(anyValue, async value => {
      expect(hex(treeOf(value).digest)).toBe(hex(modelDigest(value)))
      expect(hex(treeOf(value, rootKey(stateKey)).digest)).toBe(hex(modelDigest(value, modelKey(stateKey))))
    }), { numRuns: 400 })
  })

  it('writes plain values as the host does, and reads back only those', async () => {
    await fc.assert(fc.asyncProperty(anyValue, async value => {
      const plain = value === null || typeof value !== 'object' || value instanceof Uint8Array
      const bytes = encodeValue(value)
      const short = !(typeof value === 'string' && Buffer.byteLength(value) > 4096)
      if (plain) expect(hex(plainBytes(value))).toBe(hex(bytes))
      expect(plainOf(bytes)).toEqual(plain && short ? (Object.is(value, -0) ? 0 : value) : undefined)
    }), { numRuns: 400 })
    // A number, and numbers in forms that are not the one
    expect(plainOf(encodeValue(1.5))).toBe(1.5)
    for (const bytes of ['fb3ff0000000000000', 'fb7ff0000000000000', 'fb7ff8000000000000', 'fa3fc00000', '1801', 'f97e00', 'a0', '80', '0000', '']) {
      expect(plainOf(Buffer.from(bytes, 'hex')), bytes).toBeUndefined()
    }
  })

  it('keeps keys of different kinds apart, and refuses keys two of which would be one', () => {
    expect(new Set([1, '1', Uint8Array.of(0x31), ''].map(k => hex(placeOf(k)))).size).toBe(4)
    expect(hex(placeOf(5))).toBe(hex(placeOf(5n)))
    expect(hex(placeOf('\u00e9'))).not.toBe(hex(placeOf('e\u0301')))
    for (const bad of ['\ud800', 'a\udc00', 1.5, Number.NaN, 2 ** 60, 1n << 63n, null, undefined, true, ['a'], { a: 1 }]) {
      expect(() => keyBytes(bad as string), typeof bad).toThrow('STATE_TREE_KEY')
    }
    expect(() => treeOf('\ud800')).toThrow('STATE_TREE_KEY')
    expect(() => treeOf(Number.POSITIVE_INFINITY)).toThrow('STATE_TREE_VALUE')
    expect(() => treeOf(() => 1)).toThrow('STATE_TREE_VALUE')
    for (const none of [new Date(1), new Set([1]), new (class Point { x = 1 })(), /a/u, new Error('no')]) expect(() => treeOf({ v: none })).toThrow('STATE_TREE_VALUE')
    expect(() => treeOf(2n ** 8192n)).toThrow('STATE_TREE_VALUE')
    expect(plainOf(plainBytes(2n ** 8192n - 1n))).toBe(2n ** 8192n - 1n)
  })

  it('goes 256 steps deep and no deeper, as the kernel\'s encoder does', () => {
    const nested = (depth: number, inner: unknown): unknown => { let v = inner; for (let i = 0; i < depth; i++) v = [v]; return v }
    for (const [depth, inner, ok] of [[256, 'a', true], [256, [], true], [256, 'x'.repeat(5000), true], [257, 'a', false], [256, ['a'], false], [256, new Map([['a', 'b']]), false]] as const) {
      const value = nested(depth, inner)
      for (const run of [() => treeOf(value), () => encodeCanonicalCbor(value as CborValue)]) {
        if (ok) expect(run).not.toThrow()
        else expect(run).toThrow()
      }
    }
  })
})
