import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { keysChanged, LayeredMap, LayeredSet } from '../../peer-session/src/layered-map.js'

type Step = { kind: 'set'; key: number; value: number } | { kind: 'delete'; key: number } | { kind: 'copy' } | { kind: 'back' } | { kind: 'clear' }
const key = fc.nat({ max: 60 })
const step: fc.Arbitrary<Step> = fc.oneof(
  { arbitrary: fc.record({ kind: fc.constant('set' as const), key, value: fc.nat({ max: 9 }) }), weight: 12 },
  { arbitrary: fc.record({ kind: fc.constant('delete' as const), key }), weight: 8 },
  { arbitrary: fc.constant({ kind: 'copy' as const }), weight: 5 },
  { arbitrary: fc.constant({ kind: 'back' as const }), weight: 1 },
  { arbitrary: fc.constant({ kind: 'clear' as const }), weight: 1 },
)

describe('layered maps and sets', () => {
  it('are maps and sets in every way that can be read, over copies of copies, and leave what they were made from alone', async () => {
    await fc.assert(fc.asyncProperty(fc.array(fc.tuple(key, key), { maxLength: 60 }), fc.array(step, { maxLength: 200 }), async (first, steps) => {
      const versions: { map: LayeredMap<number, number>; plain: Map<number, number>; set: LayeredSet<number>; plainSet: Set<number>; touched: Set<number> }[] =
        [{ map: new LayeredMap(first), plain: new Map(first), set: new LayeredSet(first.map(e => e[0])), plainSet: new Set(first.map(e => e[0])), touched: new Set() }]
      for (const s of steps) {
        const now = versions.at(-1)!
        if (s.kind === 'copy') versions.push({ map: new LayeredMap(now.map), plain: new Map(now.plain), set: new LayeredSet(now.set), plainSet: new Set(now.plainSet), touched: new Set() })
        else if (s.kind === 'back') { if (versions.length > 1) versions.pop() }
        else if (s.kind === 'clear') { for (const k of now.plain.keys()) now.touched.add(k); for (const m of [now.map, now.plain, now.set, now.plainSet]) m.clear() }
        else if (s.kind === 'set') { now.map.set(s.key, s.value); now.plain.set(s.key, s.value); now.set.add(s.key); now.plainSet.add(s.key); now.touched.add(s.key) }
        else {
          if (now.plain.has(s.key)) now.touched.add(s.key)
          expect(now.map.delete(s.key)).toBe(now.plain.delete(s.key))
          expect(now.set.delete(s.key)).toBe(now.plainSet.delete(s.key))
        }
      }
      // Every version still reads as it did when it was copied, in the same order
      for (const [i, { map, plain, set, plainSet, touched }] of versions.entries()) {
        expect([...map]).toEqual([...plain])
        expect([[...map.keys()], [...map.values()], [...map.entries()]]).toEqual([[...plain.keys()], [...plain.values()], [...plain.entries()]])
        expect([[...set], [...set.keys()], [...set.entries()]]).toEqual([[...plainSet], [...plainSet.keys()], [...plainSet.entries()]])
        expect([map.size, set.size]).toEqual([plain.size, plainSet.size])
        const [seen, others]: [unknown[], unknown[]] = [[], []]
        map.forEach((v, k) => seen.push([k, v])); set.forEach(v => seen.push(v))
        plain.forEach((v, k) => others.push([k, v])); plainSet.forEach(v => others.push(v))
        expect(seen).toEqual(others)
        for (let k = 0; k <= 60; k++) expect([map.has(k), map.get(k), set.has(k)]).toEqual([plain.has(k), plain.get(k), plainSet.has(k)])
        const before = versions[i - 1]
        if (before !== undefined) {
          expect([...keysChanged(before.map, map)].sort()).toEqual([...touched].sort())
          expect([...keysChanged(before.set, set)].every(k => touched.has(k))).toBe(true)
          // One that changed after it was copied, or that is no copy, is compared whole
          before.map.set(-1, 0)
          expect([...keysChanged(before.map, map)].sort()).toEqual([...new Set([...before.map.keys(), ...map.keys()])].sort())
        }
      }
    }), { numRuns: 300 })
  })

  it('copy one changed member of 100,000 without copying the others', () => {
    let map = new LayeredMap(Array.from({ length: 100_000 }, (_, i) => [i, i] as const)), before = map
    const began = performance.now()
    for (let i = 0; i < 10_000; i++) { before = map; map = new LayeredMap(map); map.set(i * 7, -1) }
    const layered = performance.now() - began
    expect([map.size, map.get(7), map.get(8), [...keysChanged(before, map)]]).toEqual([100_000, -1, 8, [69_993]])
    const plain = new Map(map), from = performance.now()
    for (let i = 0; i < 100; i++) new Map(plain)
    // As many copies as whole ones would take at least ten times as long
    expect(layered).toBeLessThan((performance.now() - from) * 100 / 10)
  })
})
