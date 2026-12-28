import { expect, it } from 'vitest'
import { takeOldest } from './oldest.js'

it('takes entries in the order they were last set, through touches, clearing and running empty', () => {
  const map = new Map<string, number>([['a', 1], ['b', 2], ['c', 3]])
  expect(takeOldest(map)).toEqual(['a', 1])
  // Set again: newest
  map.delete('b'); map.set('b', 4)
  map.set('d', 5)
  expect(takeOldest(map)).toEqual(['c', 3])
  expect(takeOldest(map)).toEqual(['b', 4])
  expect(takeOldest(map)).toEqual(['d', 5])
  expect(takeOldest(map)).toBeUndefined()
  map.set('e', 6)
  expect(takeOldest(map)).toEqual(['e', 6])
  map.set('f', 7); map.set('g', 8)
  expect(takeOldest(map)).toEqual(['f', 7])
  map.clear()
  map.set('h', 9)
  expect(takeOldest(map)).toEqual(['h', 9])
  expect(map.size).toBe(0)
})

it('keeps the order over many evictions, with the table rebuilt on the way', () => {
  const map = new Map<number, number>()
  const taken: number[] = []
  for (let i = 0; i < 20_000; i++) {
    map.set(i, i)
    if (map.size > 1_000) taken.push(takeOldest(map)![0])
  }
  expect(taken).toEqual(Array.from({ length: 19_000 }, (_, i) => i))
  expect([...map.keys()][0]).toBe(19_000)
})
