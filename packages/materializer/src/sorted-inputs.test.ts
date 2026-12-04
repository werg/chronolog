import { describe, expect, it } from 'vitest'
import { SortedInputIndex } from './sorted-inputs.js'

/** Deterministic PRNG (mulberry32) so a failure reproduces from its seed. */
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

interface Op { readonly id: string; readonly ts: number; readonly author: number; readonly version: number }
const compare = (a: Op, b: Op): number => a.ts - b.ts || a.author - b.author || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)

describe('SortedInputIndex (running canonical order)', () => {
  it('equals a full re-sort under random out-of-order arrivals, removals and replacements', () => {
    for (let seed = 1; seed <= 30; seed++) {
      const r = rng(seed)
      const index = new SortedInputIndex<Op>(compare)
      const held = new Map<string, Op>()
      let next = 0
      for (let pass = 0; pass < 60; pass++) {
        const roll = r()
        // Mostly appends near the tip, sometimes late earlier ops, big batches, removals, replacements.
        const adds = roll < 0.05 ? 40 + Math.floor(r() * 60) : Math.floor(r() * 4)
        for (let i = 0; i < adds; i++) {
          const late = r() < 0.3
          const ts = late ? Math.floor(r() * (next + 1)) : next + Math.floor(r() * 3)
          const id = `op${seed}-${next++}`
          held.set(id, { id, ts, author: Math.floor(r() * 3), version: 0 })
        }
        if (r() < 0.08 && held.size > 0) held.delete([...held.keys()][Math.floor(r() * held.size)]!)
        if (r() < 0.2 && held.size > 0) {
          // The same op id held as a different object (e.g. a deferred input loaded).
          const id = [...held.keys()][Math.floor(r() * held.size)]!
          const prev = held.get(id)!
          held.set(id, { ...prev, version: prev.version + 1 })
        }
        // Arrival order of the eligible set is arbitrary (a Map in insertion order, shuffled here).
        const entries = [...held.values()].map(item => ({ id: item.id, item }))
        for (let i = entries.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [entries[i], entries[j]] = [entries[j]!, entries[i]!] }
        const got = index.update(entries)
        const want = [...held.values()].sort(compare)
        expect(got.map(o => `${o.id}@${o.version}`).join(' ')).toBe(want.map(o => `${o.id}@${o.version}`).join(' '))
        // Every returned item is the caller's current object, never a stale one.
        expect(got.every(o => o === held.get(o.id))).toBe(true)
      }
    }
  })

  it('sorts in full after reset or when the previous order no longer applies', () => {
    const index = new SortedInputIndex<Op>(compare)
    const mk = (id: string, ts: number): Op => ({ id, ts, author: 0, version: 0 })
    expect(index.update([mk('b', 2), mk('a', 1)].map(item => ({ id: item.id, item }))).map(o => o.id)).toEqual(['a', 'b'])
    index.reset()
    expect(index.update([mk('c', 0), mk('b', 2)].map(item => ({ id: item.id, item }))).map(o => o.id)).toEqual(['c', 'b'])
  })
})
