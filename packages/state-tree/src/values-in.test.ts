import { describe, expect, it } from 'vitest'
import { keyOf, stateParts, valuesIn } from './index.js'

const keys = { all: new Map([[1, keyOf(new Uint8Array(32).fill(7))]]), write: 1 }
let seed = 1
const next = (n: number): number => { seed = (seed * 48271) % 2147483647; return seed % n }
/** A value of some shape, with texts that are told apart, some of them long. */
const some = (depth: number, name: () => unknown): unknown => {
  switch (depth === 0 ? next(3) : next(6)) {
    case 0: return name()
    case 1: return next(1000) - 500
    case 2: return next(3) === 0 ? 'x'.repeat(next(9000)) : null
    case 3: return Array.from({ length: next(12) }, () => some(depth - 1, name))
    case 4: return new Map(Array.from({ length: next(6) }, (_, i) => [i, some(depth - 1, name)]))
    default: return Object.fromEntries(Array.from({ length: next(60) }, (_, i) => [`${i} ${'k'.repeat(next(40))}`, some(depth - 1, name)]))
  }
}
const texts = (value: unknown, out: string[] = []): string[] => {
  if (typeof value === 'string') { if (value.startsWith('name ')) out.push(value) } else if (value !== null && typeof value === 'object') for (const one of value instanceof Map ? value.values() : Object.values(value)) texts(one, out)
  return out
}

describe.each([['public', undefined], ['private', keys]] as const)('what stands in the parts of a %s state', (_name, of) => {
  it('is all that stands in the state, each value once, and a small map whole', () => {
    for (let round = 0; round < 40; round++) {
      let n = 0
      const pairs: unknown[] = []
      const value = { a: some(4, () => { const name = `name ${round}-${n++}`; return next(2) === 0 ? name : (pairs.push(name), { pair: name, with: 'y'.repeat(next(900)) }) }), b: ['name end', { of: {} }] }
      const parts = stateParts(of), tree = parts.of(value), made = parts.write(tree)
      if ('found' in made) throw new Error('nothing was lacking')
      const read = made.map(part => valuesIn(part.bytes, of !== undefined))
      expect(texts(read).sort()).toEqual(texts(value).sort())
      const whole = new Set<unknown>(), visit = (one: unknown): void => {
        if (one === null || typeof one !== 'object') return
        if ('pair' in one && 'with' in one) whole.add(one.pair)
        for (const inside of Object.values(one)) visit(inside)
      }
      visit(read)
      expect([...whole].sort()).toEqual(pairs.sort())
      parts.release(tree); parts.close()
    }
  })
})
