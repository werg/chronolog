import { describe, expect, it } from 'vitest'
import { canonicalJson as canonicalJsonProtocol, type JsonValue } from '@chronolog/protocol'
import { keyedMapDelete, keyedMapFrom, keyedMapGet, keyedMapKeys, keyedMapPut } from '@chronolog/protocol'

// These are topic states with hundreds of full public keys, not 16 KiB event payloads.
const canonicalJson = (value: JsonValue) => canonicalJsonProtocol(value, { maxBytes: 4 * 1024 * 1024, maxNodes: 1_000_000, maxDepth: 64 })

type Map_ = Record<string, unknown>
interface Km {
  kmGet(map: unknown, pk: string): unknown
  kmKeys(map: unknown): string[]
  kmPut(map: unknown, pk: string, v: unknown): Map_
  kmDelete(map: unknown, pk: string): Map_
  kmFrom(pairs: Array<[string, unknown]>): Map_
}
// The std programs bundle this very module.
const km = { kmGet: keyedMapGet, kmKeys: keyedMapKeys, kmPut: keyedMapPut, kmDelete: keyedMapDelete, kmFrom: keyedMapFrom } as unknown as Km

/** Deterministic PRNG (mulberry32). */
function rng(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

/** Keys crowded into few buckets, so buckets fill up and empty out. */
function keyPool(rand: () => number, n: number): string[] {
  const out = new Set<string>()
  while (out.size < n) {
    const bucket = ['00', '0a', '7f', 'ff'][Math.floor(rand() * 4)]!
    let rest = ''
    for (let i = 0; i < 3902; i++) rest += Math.floor(rand() * 16).toString(16)
    out.add(bucket + rest)
  }
  return [...out]
}

/**
 * Canonical form: one level of 2-digit buckets while there are at most 128, else 1-digit nodes of
 * 1-digit buckets; none empty, each key under its own digits.
 */
function checkShape(map: Map_): void {
  const buckets: Array<[string, Map_]> = []
  const roots = Object.keys(map)
  if (roots.length > 0 && roots[0]!.length === 1) {
    for (const [a, node] of Object.entries(map)) {
      expect(a).toMatch(/^[0-9a-f]$/)
      expect(Object.keys(node as Map_).length).toBeGreaterThan(0)
      for (const [b, bucket] of Object.entries(node as Map_)) {
        expect(b).toMatch(/^[0-9a-f]$/)
        buckets.push([a + b, bucket as Map_])
      }
    }
    expect(buckets.length).toBeGreaterThan(128)
  } else {
    for (const [ab, bucket] of Object.entries(map)) {
      expect(ab).toMatch(/^[0-9a-f]{2}$/)
      buckets.push([ab, bucket as Map_])
    }
    expect(buckets.length).toBeLessThanOrEqual(128)
  }
  for (const [ab, bucket] of buckets) {
    const keys = Object.keys(bucket)
    expect(keys.length).toBeGreaterThan(0)
    for (const pk of keys) expect(pk.slice(0, 2)).toBe(ab)
  }
}

describe('bucketed keyed maps (std keyed-map)', () => {
  it('match a reference map under random puts and deletes, with a shape that is a pure function of the key set', () => {
    for (let seed = 1; seed <= 20; seed++) {
      const rand = rng(seed)
      const pool = keyPool(rand, 24)
      const ref = new Map<string, number>()
      let map: Map_ = {}
      for (let step = 0; step < 200; step++) {
        const pk = pool[Math.floor(rand() * pool.length)]!
        if (rand() < 0.4) { map = km.kmDelete(map, pk); ref.delete(pk) } else { const v = step; map = km.kmPut(map, pk, v); ref.set(pk, v) }
        checkShape(map)
        expect(km.kmGet(map, pk)).toBe(ref.get(pk))
      }
      const sorted = [...ref.keys()].sort()
      expect(km.kmKeys(map)).toEqual(sorted)
      for (const pk of pool) expect(km.kmGet(map, pk)).toBe(ref.get(pk))
      // Same set, built in one go, in any insertion order: canonically identical.
      expect(canonicalJson(map as JsonValue)).toBe(canonicalJson(km.kmFrom(sorted.reverse().map(pk => [pk, ref.get(pk)!])) as JsonValue))
    }
  })

  it('split into two levels beyond 128 buckets and merge back below, as a pure function of the key set', () => {
    for (const seed of [1, 2]) {
      const rand = rng(1000 + seed)
      // Two keys per bucket prefix: the bucket count moves only when a bucket's first key comes or
      // its last key goes, so puts and deletes inside a bucket never change the level.
      const key = (prefix: number) => { let rest = ''; for (let i = 0; i < 3902; i++) rest += Math.floor(rand() * 16).toString(16); return prefix.toString(16).padStart(2, '0') + rest }
      const pool = Array.from({ length: 256 }, (_, i) => [key(i), key(i)] as const)
      const ref = new Map<string, number>()
      // Start just below the threshold, built in one go.
      for (let i = 0; i < 120; i++) ref.set(pool[i]![0], i)
      let map: Map_ = km.kmFrom([...ref.entries()])
      let step = 0
      const apply = (pk: string, del: boolean) => {
        step++
        if (del) { map = km.kmDelete(map, pk); ref.delete(pk) } else { map = km.kmPut(map, pk, step); ref.set(pk, step) }
        checkShape(map)
        expect(km.kmGet(map, pk)).toBe(ref.get(pk))
        expect(canonicalJson(map as JsonValue)).toBe(canonicalJson(km.kmFrom([...ref.entries()]) as JsonValue))
      }
      const buckets = () => new Set([...ref.keys()].map(pk => pk.slice(0, 2))).size
      // Walk the bucket count 120 -> 136 -> 120 -> 136 -> 120, crossing 128 both ways twice, with
      // a second key added to and removed from a random bucket on the way.
      for (const target of [136, 120, 136, 120]) {
        while (buckets() !== target) {
          const [first, second] = pool[Math.floor(rand() * pool.length)]!
          const present = ref.has(first) || ref.has(second)
          if (buckets() < target && !present) apply(first, false)
          else if (buckets() > target && present) { if (ref.has(second)) apply(second, true); if (ref.has(first)) apply(first, true) }
          else if (present && rand() < 0.3) apply(ref.has(second) ? first : second, false)
        }
      }
      expect(step).toBeGreaterThan(64)
      for (const [first, second] of pool) for (const pk of [first, second]) expect(km.kmGet(map, pk)).toBe(ref.get(pk))
    }
  })

  it('read the two-level form, and a map mixing every form', () => {
    const rand = rng(98)
    const pool = keyPool(rand, 8)
    const twoLevel: Map_ = {}
    for (const [i, pk] of pool.entries()) {
      const node = (twoLevel[pk[0]!] ?? {}) as Map_
      twoLevel[pk[0]!] = { ...node, [pk[1]!]: { ...(node[pk[1]!] as Map_ | undefined), [pk]: i } }
    }
    for (const [i, pk] of pool.entries()) expect(km.kmGet(twoLevel, pk)).toBe(i)
    expect(km.kmKeys(twoLevel)).toEqual([...pool].sort())
    const mixed = { ...twoLevel, [pool[1]!]: 'flat', ...km.kmPut({}, pool[2]!, 'one-level') }
    expect(km.kmGet(mixed, pool[2]!)).toBe('one-level')
    expect(km.kmGet(mixed, pool[3]!)).toBe(3)
    // The first write stores the canonical form of the merged entries.
    const next = km.kmDelete(mixed, pool[0]!)
    checkShape(next)
    expect(km.kmKeys(next)).toEqual(pool.slice(1).sort())
  })

  it('read the flat form of older states and store the bucketed form on the first write', () => {
    const rand = rng(99)
    const pool = keyPool(rand, 6)
    const flat = Object.fromEntries(pool.map((pk, i) => [pk, i]))
    for (const [i, pk] of pool.entries()) expect(km.kmGet(flat, pk)).toBe(i)
    expect(km.kmKeys(flat)).toEqual([...pool].sort())
    const extra = 'ab'.repeat(1952)
    const next = km.kmPut(flat, extra, 'x')
    checkShape(next)
    expect(km.kmKeys(next)).toEqual([...pool, extra].sort())
    expect(canonicalJson(next as JsonValue)).toBe(canonicalJson(km.kmFrom([...pool.map((pk, i): [string, unknown] => [pk, i]), [extra, 'x']]) as JsonValue))
    expect(km.kmGet(km.kmDelete(flat, pool[0]!), pool[0]!)).toBeUndefined()
    // Non-key junk never reads as a record.
    expect(km.kmKeys({ zz: { a: 1 }, ab: { ['cd'.repeat(32)]: 1 }, nope: 2 })).toEqual([])
  })
})
