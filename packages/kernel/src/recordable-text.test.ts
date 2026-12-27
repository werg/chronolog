import { describe, expect, it } from 'vitest'
import { STATE_MAX_DEPTH, STATE_NAME_MAX_BYTES, storable, TextKeysMergedError, wellFormedText } from './recordable-text.js'

it('a state is storable within the limits of the state tree', () => {
  const nested = (levels: number): unknown => Array.from({ length: levels }).reduce<unknown>(inner => [inner], 1)
  for (const fine of [null, 1.5, 'x', undefined, { a: [new Uint8Array(3), { b: false }] }, nested(STATE_MAX_DEPTH), { ['n'.repeat(STATE_NAME_MAX_BYTES)]: 1 }]) expect(storable(fine)).toBe(true)
  for (const not of [Number.NaN, Infinity, [1, -Infinity], () => 1, new Date(), nested(STATE_MAX_DEPTH + 1), { ['n'.repeat(STATE_NAME_MAX_BYTES + 1)]: 1 }, { ['é'.repeat(STATE_NAME_MAX_BYTES / 2 + 1)]: 1 }, 'x'.repeat(64 * 1024 * 1024 + 1)]) expect(storable(not)).toBe(false)
  // One that is known already counts at every depth it stands at, and one that holds itself has no end
  const known = nested(STATE_MAX_DEPTH - 1), round: unknown[] = []
  round.push(round)
  expect([storable(known), storable([known]), storable([[known]]), storable([known, [known]]), storable(round), storable({ round })]).toEqual([true, true, false, false, false, false])
})

describe('wellFormedText', () => {
  it('puts U+FFFD for each half of a character, in keys too, and leaves everything else alone', () => {
    expect(wellFormedText('a\ud83d')).toBe('a\ufffd')
    expect(wellFormedText('\ude00\ud83d\ud83d\ude00')).toBe('\ufffd\ufffd\u{1f600}')
    expect(wellFormedText({ '\ud83d': [1, { t: 'x\ude00' }], b: null })).toEqual({ '\ufffd': [1, { t: 'x\ufffd' }], b: null })
    const bytes = new Uint8Array([1])
    const fine = { '\ufeffk': ['\ufeff', '\0', '\ufffe', '\u{1f600}', 1.5, true, bytes], n: { __proto__: null, a: 1 } }
    expect(wellFormedText(fine)).toBe(fine)
  })

  it('refuses two keys that become the same', () => {
    expect(() => wellFormedText({ 'a\ud83d': 1, 'a\ude00': 2 })).toThrow(TextKeysMergedError)
    expect(() => wellFormedText([{ '\ud83d': 1, '\ufffd': 2 }])).toThrow(TextKeysMergedError)
  })
})
