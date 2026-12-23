import { describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { SharedMap, SharedSet } from './shared-map.js'

describe('SharedMap', () => {
  it('stays shallow whatever the order of its keys, also when most are taken out again', () => {
    for (const order of [(i: number) => i, (i: number) => 9_999 - i, (i: number) => (i * 7_919) % 10_000]) {
      const map = new SharedMap<number>()
      const depth = () => {
        // A read compares with each key on its way down
        let most = 0
        for (const probe of [0, 1, 4_999, 5_000, 9_998, 9_999]) {
          let compared = 0
          const key = { toString: () => String(probe).padStart(5, '0'), [Symbol.toPrimitive]: () => { compared++; return String(probe).padStart(5, '0') } }
          map.has(key as unknown as string)
          most = Math.max(most, compared)
        }
        return most
      }
      for (let i = 0; i < 10_000; i++) map.set(String(order(i)).padStart(5, '0'), i)
      expect(depth()).toBeLessThan(30)
      for (let i = 0; i < 9_900; i++) map.delete(String(order(i)).padStart(5, '0'))
      expect(map.size).toBe(100)
      expect(depth()).toBeLessThan(16)
    }
  })

  it('counts what walks over all of it, and nothing else', () => {
    const map = new SharedMap(Array.from({ length: 50 }, (_, i) => [`k${i}`, i] as const)), set = new SharedSet(map.keys())
    resetPerfCounters()
    map.copy().set('k1', 0).get('k2')
    set.copy().add('new').has('k3')
    expect(perfCounters()['kernel.shared-map.visited']).toBeUndefined()
    const later = map.copy().set('k1', 0).set('new', 1)
    later.delete('k7')
    expect([...later.changedSince(map)]).toEqual(['k1', 'k7', 'new'])
    expect([...map.keysWith('k4')].length).toBe(11)
    expect(perfCounters()['kernel.shared-map.visited']).toBe(14)
    resetPerfCounters()
    expect([...map.keys()].length + [...set].length).toBe(100)
    expect(perfCounters()['kernel.shared-map.visited']).toBe(100)
  })
})
