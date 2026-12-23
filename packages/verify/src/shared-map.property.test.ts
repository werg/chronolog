import fc from 'fast-check'
import { expect, it } from 'vitest'
import { SharedMap } from '@chronolog/kernel'

const byKey = (a: readonly [string, unknown], b: readonly [string, unknown]) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0

it('holds what a Map holds, in the order of its keys, and no copy sees another\'s changes', () => {
  const key = fc.oneof(fc.constantFrom('a', 'b', 'ab', 'a/1', 'a/2', '', '\ud800', '\uffff', '__proto__'), fc.string({ maxLength: 3 }))
  const step = fc.oneof(
    fc.record({ do: fc.constant('set' as const), at: fc.nat(3), key, value: fc.nat(5) }),
    fc.record({ do: fc.constant('delete' as const), at: fc.nat(3), key }),
    fc.record({ do: fc.constant('copy' as const), at: fc.nat(3), to: fc.nat(3) }),
  )
  fc.assert(fc.property(fc.array(step, { maxLength: 120 }), steps => {
    const maps = [0, 1, 2, 3].map(() => ({ own: new SharedMap<number>(), other: new Map<string, number>() }))
    for (const s of steps) {
      const m = maps[s.at]!
      if (s.do === 'set') { m.own.set(s.key, s.value); m.other.set(s.key, s.value) }
      else if (s.do === 'delete') expect(m.own.delete(s.key)).toBe(m.other.delete(s.key))
      else maps[s.to] = { own: m.own.copy(), other: new Map(m.other) }
      for (const { own, other } of maps) {
        expect([...own]).toEqual([...other].sort(byKey))
        expect(own.size).toBe(other.size)
        for (const k of other.keys()) expect([own.has(k), own.get(k)]).toEqual([true, other.get(k)])
      }
    }
  }), { numRuns: 200 })
})

it('names what changed since an earlier copy, and the keys with a prefix, as going through all of it would', () => {
  const key = fc.oneof(fc.constantFrom('', '\ud800', '\uffff', 'a/', 'a/\uffff'), fc.string({ unit: fc.constantFrom('a', 'b', '/', '0'), maxLength: 4 }))
  const step = fc.tuple(key, fc.option(fc.nat(3), { nil: null }))
  const apply = (map: SharedMap<number>, steps: readonly (readonly [string, number | null])[]) => { for (const [k, v] of steps) if (v === null) map.delete(k); else map.set(k, v) }
  fc.assert(fc.property(fc.array(step, { maxLength: 80 }), fc.array(step, { maxLength: 20 }), fc.boolean(), key, (first, then, related, prefix) => {
    const before = new SharedMap<number>()
    apply(before, first)
    // Changed from a copy, or made on its own: the answer is the same, only the work differs
    const now = related ? before.copy() : new SharedMap([...before].reverse())
    apply(now, then)
    const differs = [...new Set([...before.keys(), ...now.keys()])].filter(k => before.get(k) !== now.get(k) || before.has(k) !== now.has(k)).sort()
    expect([...now.changedSince(before)]).toEqual(differs)
    expect([...before.changedSince(now)]).toEqual(differs)
    expect([...now.keysWith(prefix)]).toEqual([...now.keys()].filter(k => k.startsWith(prefix)))
  }), { numRuns: 500 })
})
