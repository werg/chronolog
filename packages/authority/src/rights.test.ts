/** What is said to the module of rights and what it answers, byte for byte, and that what is worked out beside it here is what it works out itself. */
import { describe, expect, it } from 'vitest'
import {
  BY_KIND, countedAt, ENTER, keyParty, JOINED, maskOf, NOT_HELD, packRow, packRules, partyKey, placeKey, Rights, rulesKey, runtimeWord, SAYS, type Power, type RightsRows, type RowMore, type RowRule,
} from './rights.js'
import { NEVER } from './model.js'

const id = (n: number): string => n.toString(16).padStart(2, '0').repeat(32), bytes = (text: string): number[] => [...text].map(c => c.charCodeAt(0))
const WRITE = runtimeWord('write')!, GOVERN = runtimeWord('govern')!
const row = (text: string): Uint8Array => Uint8Array.from([0x59, text.length >> 8, text.length & 255, ...bytes(text)])
const rule = (more: Partial<RowRule> & Pick<RowRule, 'id' | 'ways'>): RowRule => ({ words: 1 << WRITE, apps: [], to: 0, fixed: false, ...more })
const key = keyParty(id(1)), author = key.slice(1)
/** One key with these powers, and rules. */
const rights = (may: readonly Power[], rules: Readonly<Record<string, readonly RowRule[]>> = {}): Rights => {
  const rows = new Map([[partyKey(key), row(packRow({ flags: JOINED, sets: [], may }))], ...Object.entries(rules).map(([at, all]) => [rulesKey(placeKey(at)), row(packRules(all))] as const)])
  const kept: RightsRows = { get: k => rows.get(k), list: group => [...rows.keys()].filter(k => k.startsWith(group)).map(k => k.slice(group.length)).sort() }
  return new Rights(kept)
}
const power = (place: string, caps: readonly string[], until = NEVER): Power => ({ words: maskOf(caps), app: 0, until, place: placeKey(place) })
/** An `agree` that says no more than whom it counts, and how many of them it takes. */
const plain: RowMore = { least: 0, leastParts: 0, keys: 0, says: 0 }
const two = [2, 2, 0, [[0, 18]], [], plain] as const

describe('a row of rules', () => {
  // The bytes of `a_rule_has_one_form` (rust/core/rights/src/tests.rs)
  const one = rule({ id: id(7), words: 1 << GOVERN, apps: [40], to: 5, fixed: true, ways: [[0], [2, 2, 3, [[0, 18], [1, GOVERN]], [[1, WRITE]], { least: 1, leastParts: 4, keys: BY_KIND.code | BY_KIND.passkey, says: SAYS.notAuthor | SAYS.ofVoices }], [1], [4]] }), all = rule({ id: id(8), words: 1 << ENTER, apps: 'all', ways: [] })
  const text = [2, ...Array<number>(32).fill(7), 1, 64, 0, 0, 0, 5, 0, 0, 0, 1, 40, 0, 0, 0, 4, 0, 2, 2, 0, 3, 0, 1, 0, 4, 0, 5, 34, 2, 0, 18, 0, 0, 0, 1, 6, 0, 0, 0, 1, 1, 1, 0, 0, 0, 1, 4, ...Array<number>(32).fill(8), 2, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0]
  it('has one form, in whatever order they come', () => {
    expect(bytes(packRules([one, all]))).toEqual(text)
    expect(bytes(packRules([all, one]))).toEqual(text)
  })
  it('says the highest number for one that is too large for it, and refuses more ways than it holds', () => {
    expect(bytes(packRules([rule({ id: id(1), ways: [[2, 1_000_000, 0, [], [], { ...plain, least: 70_000 }]] })])).slice(-12)).toEqual([255, 255, 0, 0, 255, 255, 0, 0, 0, 0, 0, 0])
    expect(() => packRules([rule({ id: id(1), ways: Array.from({ length: 256 }, () => [0] as const) })])).toThrow(RangeError)
    expect(() => packRules([rule({ id: id(1), ways: [[2, 1, 0, [], Array.from({ length: 256 }, (_, n) => [0, n] as const), plain]] })])).toThrow(RangeError)
  })
})

describe('places', () => {
  it('of who counts are those that the module writes', () => {
    for (const ways of [
      [[1], [2, 1, 0, [[0, 18]], [], plain]], [[1], [2, 1, 0, [[1, WRITE]], [], plain]], [[1], [2, 1, 0, [[0, 18], [1, WRITE]], [[0, 20]], plain], [2, 1, 2, [[0, 19]], [[1, GOVERN], [0, 18]], plain]],
    ] as const) for (const at of ['games/a', 'gämes', 'games/*']) {
      const place = placeKey(at), rules = [rule({ id: id(9), ways })]
      const made = rights([power('/', ['read', 'write', 'admit', 'govern'])]).change({ author, along: [], at: 5, facts: [], edits: [[rulesKey(place), packRules(rules)]], met: [] })
      expect([made.refused, made.asks]).toEqual([null, []])
      expect(made.wrote.map(([k]) => k).filter(k => k.startsWith('\x03')).sort()).toEqual([...countedAt(place, rules)].map(group => group + place).sort())
    }
  })
  it('that govern themselves count nobody by what was given above', () => {
    const counts = rule({ id: id(1), ways: [[2, 1, 0, [[1, WRITE]], [], plain]] }), governs = rule({ id: id(2), words: 1 << GOVERN, ways: [[0]] })
    expect(countedAt('a', [counts]).size).toBe(3)
    expect([...countedAt('a', [counts, governs])]).toEqual([`\x03\x05${String.fromCharCode(WRITE, 0, 0, 0)}a\0`])
    // A rule about whom `govern` is given to is none about governing
    expect(countedAt('a', [counts, { ...governs, to: 18 }]).size).toBe(3)
  })
})

describe('what somebody may do', () => {
  it('takes the rules that aren\'t met, also where a name has more bytes than characters', () => {
    const r = rights([power('/', ['write'], 90)], { gämes: [rule({ id: id(3), ways: [two] })] }), may = (place: string, met: readonly string[], from?: string) => r.may(key, WRITE, placeKey(place), 5, met, from)
    expect(may('other', [])).toEqual({ until: 90, asks: [] })
    for (const from of [undefined, 'gämes']) {
      expect(may('gämes/a', [], from)).toEqual({ until: NOT_HELD, asks: [id(3)] })
      expect(may('gämes/a', [id(4)], from)).toEqual({ until: NOT_HELD, asks: [id(3)] })
      // What enough have agreed to has no end
      expect(may('gämes/a', [id(3)], from)).toEqual({ until: NEVER, asks: [] })
    }
  })
  it('takes those about its acts too, and nobody\'s agreement opens what is sealed', () => {
    const r = rights([power('/', ['govern', 'write'])], { '/': [rule({ id: id(3), words: 0, apps: [40], ways: [two] }), rule({ id: id(4), ways: [] })] })
    const may = (word: number, acts?: readonly number[]) => r.may(key, word, '/', 5, [], undefined, acts)
    expect(may(GOVERN)).toEqual({ until: NEVER, asks: [] })
    expect(may(GOVERN, [41])).toEqual({ until: NEVER, asks: [] })
    expect(may(GOVERN, [41, 40])).toEqual({ until: NOT_HELD, asks: [id(3)] })
    expect(may(WRITE)).toEqual({ until: NOT_HELD, asks: [] })
  })
})

describe('which rules are asked', () => {
  it('are those from the nearest place that governs itself down, for a power from above it those above too, and a seal always', () => {
    const r = rights([], {
      '/': [rule({ id: id(1), words: 1 << GOVERN, ways: [two] }), rule({ id: id(2), ways: [] })],
      gämes: [rule({ id: id(3), words: 1 << GOVERN, ways: [[0]] }), rule({ id: id(4), words: 0, apps: [40], ways: [[0]] })],
    }), at = placeKey('gämes/a')
    expect([r.asks(GOVERN, at), r.asks(GOVERN, at, [], '/'), r.asks(GOVERN, at, [40])]).toEqual([[id(3)], [id(1), id(3)], [id(3), id(4)]])
    expect([r.asks(WRITE, at), r.asks(GOVERN, 'other'), r.asks(ENTER, '/')]).toEqual([[id(2)], [id(1)], []])
  })
})

describe('a change', () => {
  const writes = (r: Rights, at: string, now: readonly RowRule[], met: readonly string[] = []) => r.gained({ author, along: [], at: 5, facts: [], edits: [[rulesKey(placeKey(at)), packRules(now)]], met })
  it('that leaves out those above is not for the place alone to make', () => {
    const r = rights([power('a', ['govern', 'write'])])
    expect(writes(r, 'a', [rule({ id: id(5), ways: [[0]] })])).toEqual({ refused: { why: 'above', party: null, word: GOVERN, place: 'a' }, asks: [] })
    expect(writes(r, 'a', [rule({ id: id(5), ways: [[0], [1]] })])).toEqual({ refused: null, asks: [] })
    expect(writes(r, 'b', [rule({ id: id(5), ways: [[0], [1]] })]).refused?.why).toBe('door')
  })
  it('asks for the rules it takes, and is its author\'s once they are met', () => {
    const r = rights([power('/', ['govern', 'write'])], { '/': [rule({ id: id(3), words: 1 << GOVERN, ways: [two] })] }), now = [rule({ id: id(5), ways: [[0], [1]] })]
    expect(writes(r, 'a', now)).toEqual({ refused: null, asks: [id(3)] })
    expect(writes(r, 'a', now, [id(3)])).toEqual({ refused: null, asks: [] })
  })
})
