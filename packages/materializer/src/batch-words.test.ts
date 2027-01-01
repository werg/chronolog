import { WASM_INSTRUCTIONS_PER_FUEL } from '@chronolog/kernel'
import { expect, it } from 'vitest'
import { metered } from './batch-words.js'

const MOST = 100
/** A speaker with so much fuel, which ends the call when it is asked for more. */
function speaker(fuel: number) {
  const own = {
    left: fuel * WASM_INSTRUCTIONS_PER_FUEL,
    pay(units: number) {
      if (units > own.left) { own.left = 0; throw new Error('work') }
      own.left -= units
    },
    fuel: () => own.left / WASM_INSTRUCTIONS_PER_FUEL,
  }
  return own
}

it('work of no known price costs what it took', () => {
  const of = speaker(1_000)
  expect(metered(of, MOST, work => { work.charge(30); return 'done' })).toBe('done')
  expect(of.fuel()).toBe(970)
})

it('work beyond the most that it may take is refused for everybody, and paid for', () => {
  const of = speaker(1_000)
  expect(metered(of, MOST, work => { work.charge(60); work.charge(60); return 'done' })).toBeNull()
  expect(of.fuel()).toBe(900)
})

it('whoever has less than the work takes ends there, and is given no answer', () => {
  for (const fuel of [0, 0.5, 20]) {
    const of = speaker(fuel)
    expect(() => metered(of, MOST, work => { work.charge(30); return 'done' })).toThrow('work')
    expect(of.left).toBe(0)
  }
})

it('a fault in the work is no answer either', () => {
  expect(() => metered(speaker(1_000), MOST, () => { throw new Error('fault') })).toThrow('fault')
})
