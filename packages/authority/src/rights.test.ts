/** What is said to the module of rights and what it answers, byte for byte, and that what is worked out beside it here is what it works out itself. */
import { describe, expect, it } from 'vitest'
import {
  ACTS, BY_KIND, countedAt, EVERY, keyParty, JOINED, LEND, maskOf, NO_ROW, NOT_HELD, packPower, packRow, packRules, packTopic, partyKey, placeKey, powerKey, Rights, rulesKey, runtimeWord, SAYS, setParty, takeUse,
  type Counter, type Party, type RightsRows, type RowMore, type RowPower, type RowRule,
} from './rights.js'
import { NEVER } from './model.js'
import { COUNTED } from './power.js'

const id = (n: number): string => n.toString(16).padStart(2, '0').repeat(32), bytes = (text: string): number[] => [...text].map(c => c.charCodeAt(0))
const WRITE = runtimeWord('write')!, GOVERN = runtimeWord('govern')!, ENTER = runtimeWord('enter')!
const row = (text: string): Uint8Array => Uint8Array.from([0x59, text.length >> 8, text.length & 255, ...bytes(text)])
const rule = (more: Partial<RowRule> & Pick<RowRule, 'id' | 'ways'>): RowRule => ({ words: 1 << WRITE, apps: [], to: 0, fixed: false, ...more })
const key = keyParty(id(1)), author = key.slice(1)
/** The id of the nth power of `rights`. */
const nth = (n: number): string => id(0x40 + n)
/** Keys with these powers, and rules. */
const rights = (powers: readonly RowPower[], rules: Readonly<Record<string, readonly RowRule[]>> = {}): Rights => {
  const of = (who: Party): string[] => powers.flatMap((p, n) => (p.who === who ? [nth(n)] : []))
  const rows = new Map([...new Set([key, ...powers.map(p => p.who)])].map(who => [partyKey(who), row(packRow({ ...NO_ROW, flags: JOINED, may: of(who) }))] as const))
  for (const [n, p] of powers.entries()) rows.set(powerKey(nth(n)), row(packPower(p)))
  for (const [k, v] of Object.entries(rules).map(([at, all]) => [rulesKey(placeKey(at)), row(packRules(all))] as const)) rows.set(k, v)
  const kept: RightsRows = { get: k => rows.get(k), list: group => [...rows.keys()].filter(k => k.startsWith(group)).map(k => k.slice(group.length)).sort() }
  return new Rights(kept)
}
const power = (place: string, caps: readonly string[], until = NEVER, more: Partial<RowPower> = {}): RowPower =>
  ({ who: key, all: false, role: false, words: maskOf(caps), apps: [], except: { words: 0, apps: [] }, until, place: placeKey(place), lends: 8, ends: false, tied: false, laws: [], only: [], ...more })
/** An `agree` that says no more than whom it counts, and how many of them it takes. */
const plain: RowMore = { least: 0, leastParts: 0, keys: 0, says: 0 }
const two = [2, 2, 0, [[0, 18]], [], plain] as const

describe('a row of rules', () => {
  // The bytes of `a_rule_has_one_form` (rust/core/rights/src/tests.rs)
  const one = rule({ id: id(7), words: 1 << GOVERN, apps: [40], to: 5, fixed: true, ways: [[0], [2, 2, 3, [[0, 18], [1, GOVERN]], [[1, WRITE]], { least: 1, leastParts: 4, keys: BY_KIND.code | BY_KIND.passkey, says: SAYS.notAuthor | SAYS.ofVoices }], [1], [4]] }), all = rule({ id: id(8), words: 1 << ENTER, apps: 'all', ways: [] })
  const text = [2, ...Array<number>(32).fill(7), 1, 128, 0, 0, 0, 5, 0, 0, 0, 1, 40, 0, 0, 0, 4, 0, 2, 2, 0, 3, 0, 1, 0, 4, 0, 5, 34, 2, 0, 18, 0, 0, 0, 1, 7, 0, 0, 0, 1, 1, 1, 0, 0, 0, 1, 4, ...Array<number>(32).fill(8), 2, 0, 32, 0, 0, 0, 0, 0, 0, 0, 0]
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

describe('the other rows', () => {
  const ids = (...all: number[]): number[] => [all.length, 0, ...all.flatMap(n => Array<number>(32).fill(n))]
  it('of somebody has one form, with their powers by id', () => {
    const one = { flags: JOINED | ACTS, whose: String.fromCharCode(...Array<number>(32).fill(5)), in: [['games', null], ['/', id(6)]], sets: [[20, 7], [18, NEVER]], may: [id(9), id(3)] } as const
    const end = [...new Uint8Array(new BigInt64Array([BigInt(NEVER)]).buffer)]
    expect(bytes(packRow(one))).toEqual([
      8, 2, 1, ...Array<number>(32).fill(5), 2, 0, 1, 0, 47, ...Array<number>(32).fill(6), 5, 0, ...bytes('games'), ...Array<number>(32).fill(0),
      2, 0, 18, 0, 0, 0, ...end, 20, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, ...ids(3, 9),
    ])
    expect(packRow({ ...one, in: [...one.in].reverse(), sets: [...one.sets].reverse(), may: [...one.may].reverse() })).toBe(packRow(one))
  })
  it('of powers have one form', () => {
    const given = power('/', ['read'], 9, { who: setParty(18), all: true, role: true, apps: [41, 40], except: { words: 1 << WRITE, apps: [50] }, lends: 0, laws: [id(8), id(7)], only: [{ of: 'path', any: ['a'] }] })
    expect(bytes(packPower(given))).toEqual([1, 18, 0, 0, 0, 33, 0, 9, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 40, 0, 0, 0, 41, 0, 0, 0, 2, 0, 0, 0, 1, 0, 50, 0, 0, 0, 1, 0, 47, ...ids(7, 8), 1, 0, 4, 0, ...bytes('path'), 3, 0, 1, 0, 97])
    const lent = power('a', ['write'], 9, { lender: keyParty(id(2)), from: id(4), tied: true, lends: 3 }), head = [3, ...Array<number>(32).fill(1)], words = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 97]
    expect(bytes(packPower(lent))).toEqual([...head, 12, 3, 9, 0, 0, 0, 0, 0, 0, 0, ...words, 3, ...Array<number>(32).fill(2), ...Array<number>(32).fill(4), 0, 0, 0, 0])
    const { from: _, ...mine } = lent
    expect(bytes(packPower(mine))).toEqual([...head, 10, 3, 9, 0, 0, 0, 0, 0, 0, 0, ...words, 3, ...Array<number>(32).fill(2), 0, 0, 0, 0])
    expect(() => packPower({ ...power('a', ['write']), from: id(4) })).toThrow(RangeError)
    // What counts uses has no kind, and stands after the narrowings, with the id under which they are counted
    const counted = packPower({ ...power('a', ['write'], 9), only: [{ n: 3, per: 60_000, each: 'person', id: id(6) }, { of: 'path', any: ['a'] }] })
    const u64 = (n: number): number[] => [n & 255, n >>> 8, 0, 0, 0, 0, 0, 0]
    expect(bytes(counted).slice(-(2 + 11 + 53))).toEqual([2, 0, 4, 0, ...bytes('path'), 3, 0, 1, 0, 97, 0, 0, 49, 0, ...u64(3), ...u64(60_000), 2, ...Array<number>(32).fill(6)])
  })
  it('of topics have one form', () => {
    expect(bytes(packTopic({ own: true, sets: false, owner: key, words: [[41, LEND.never], [40, LEND.any]] }))).toEqual([9, 3, ...Array<number>(32).fill(1), 2, 0, 40, 0, 0, 0, 0, 41, 0, 0, 0, 2])
    expect(bytes(packTopic({ own: false, sets: true, words: [] }))).toEqual([2, 0, 0])
  })
})

describe('places', () => {
  it('of who counts are those that the module writes', () => {
    for (const ways of [
      [[1], [2, 1, 0, [[0, 18]], [], plain]], [[1], [2, 1, 0, [[1, WRITE]], [], plain]], [[1], [2, 1, 0, [[0, 18], [1, WRITE]], [[0, 20]], plain], [2, 1, 2, [[0, 19]], [[1, GOVERN], [0, 18]], plain]],
      [[1], [2, 1, 0, [[1, 40]], [], plain]],
    ] as const) for (const at of ['games/a', 'gämes', 'games/*']) {
      const place = placeKey(at), rules = [rule({ id: id(9), ways })]
      const made = rights([power('/', ['read', 'write', 'admit', 'govern'])]).change({ author, by: [], along: [], at: 5, facts: [], edits: [[rulesKey(place), packRules(rules)]], met: [] })
      expect([made.refused, made.asks]).toEqual([null, []])
      expect(made.wrote.map(([k]) => k).filter(k => k.startsWith('\x03')).sort()).toEqual([...countedAt(place, rules)].map(group => group + place).sort())
    }
  })
  it('that govern themselves count nobody by what was given above', () => {
    const counts = rule({ id: id(1), ways: [[2, 1, 0, [[1, WRITE]], [], plain]] }), governs = rule({ id: id(2), words: 1 << GOVERN, ways: [[0]] })
    expect(countedAt('a', [counts]).size).toBe(3)
    expect([...countedAt('a', [counts, governs])]).toEqual([`\x03\x05${String.fromCharCode(WRITE, 0, 0, 0)}a\0`])
    // A word of an app counts whoever has `*`, too
    expect([...countedAt('a', [rule({ id: id(1), ways: [[2, 1, 0, [[1, 40]], [], plain]] }), governs])]).toEqual([40, EVERY].map(w => `\x03\x05${String.fromCharCode(w, 0, 0, 0)}a\0`))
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

describe('a loan', () => {
  const other = keyParty(id(2)), lent = power('games', ['write'], 80, { who: other, lender: key, laws: [id(9)] })
  it('is a line with the power that it comes from, and goes with it', () => {
    const r = rights([power('/', ['write'], 90), lent])
    expect(r.via(other, WRITE, 'games/a', 5)).toEqual([{ id: nth(1), links: [nth(0), nth(1)], until: 80, first: '/', loans: 1, tied: false, head: key, laws: [id(9)], only: [] }])
    expect([r.until(other, WRITE, 'games'), r.until(other, WRITE, 'other'), r.given(other, WRITE)]).toEqual([80, NOT_HELD, [{ place: 'games', until: 80, first: '/' }]])
    // Lent for everywhere by somebody who has it in one place: there, and not where the loan stands
    expect(rights([power('games', ['write'], 90), { ...lent, place: placeKey('/') }]).given(other, WRITE)).toEqual([{ place: 'games', until: 80, first: 'games' }])
    expect(rights([power('/', ['read'], 90), lent]).until(other, WRITE, 'games')).toBe(NOT_HELD)
  })
  it('from one power is worth nothing by another', () => {
    const by = (from: number) => rights([power('/', ['write'], 90), { ...lent, from: nth(from) }, power('/', ['read'])]).until(other, WRITE, 'games')
    expect([by(0), by(2)]).toEqual([80, NOT_HELD])
  })
  it('counts only where somebody goes by it, if they name powers', () => {
    const r = rights([power('/', ['write'], 90), lent, power('/', ['read'], NEVER, { who: other })])
    expect([r.until(other, WRITE, 'games', [nth(1)]), r.until(other, WRITE, 'games', [nth(2)]), r.until(other, runtimeWord('read')!, '/', [nth(1)])]).toEqual([80, NOT_HELD, NOT_HELD])
  })
})

describe('a narrowed power', () => {
  const other = keyParty(id(2)), path = { of: 'path', any: ['docs', 'gämes'] }, run = { of: 'command', any: ['run'] }, lent = power('/', ['write'], 80, { who: other, lender: key, only: [run] })
  const r = rights([power('/', ['write'], 90, { only: [path] }), lent])
  it('counts where its kinds are read, and nowhere else', () => {
    expect([[], ['command'], ['path'], ['command', 'path']].map(reads => [r.until(key, WRITE, 'a', [], reads), r.until(other, WRITE, 'a', [], reads)])).toEqual([[NOT_HELD, NOT_HELD], [NOT_HELD, NOT_HELD], [90, NOT_HELD], [90, 80]])
    expect([r.may(key, WRITE, 'a', 5, []).until, r.holders(WRITE, 'a', 5).size, r.given(key, WRITE), r.named(key, 5)]).toEqual([NOT_HELD, 0, [], false])
    // Also what hangs on it further down is found
    const low = rights([power('/', ['write'], 90, { only: [path] }), { ...lent, place: placeKey('gämes') }])
    expect([low.given(other, WRITE), low.given(other, WRITE, [], ['command', 'path']).map(({ place, until }) => [place, until])]).toEqual([[], [[placeKey('gämes'), 80]]])
    expect([r.words(key, 'a').has(WRITE), r.words(key, 'a', [], ['path']).get(WRITE)]).toEqual([false, 90])
  })
  it('is told with the whole line', () => {
    expect([r.via(other, WRITE, 'a', 5), r.via(other, WRITE, 'a', 5, [], ['path', 'command']).map(({ only }) => only)]).toEqual([[], [[run, path]]])
    expect(rights([power('/', ['write'], 90, { only: [path] }), power('/', ['write'], 90, { only: [run] })]).via(key, WRITE, 'a', 5, [], ['path', 'command']).map(({ only }) => only)).toEqual([[path], [run]])
  })
})

describe('a power that counts its uses', () => {
  const other = keyParty(id(2)), all = { n: 10, id: id(7) }, few = { n: 2, id: nth(1) }, minute = { n: 3, per: 60_000, each: 'person', id: nth(1) } as const
  const r = rights([power('/', ['write'], 90, { only: [all] }), power('games', ['write'], 80, { who: other, lender: key, only: [few, minute] })])
  it('counts for whoever takes them, and for nobody else', () => {
    expect([r.until(key, WRITE, 'a'), r.may(key, WRITE, 'a', 5, []).until, r.holders(WRITE, 'a', 5).size, r.via(key, WRITE, 'a', 5, [], ['path']), r.given(key, WRITE), r.words(key, 'a').has(WRITE)]).toEqual([NOT_HELD, NOT_HELD, 0, [], [], false])
    expect(r.given(other, WRITE, [], [COUNTED]).map(({ place, until }) => [place, until])).toEqual([['games', 80]])
  })
  it('is told with every count of its line, and under which id each is kept', () => {
    const [line] = r.via(other, WRITE, 'games/a', 5, [], [COUNTED])
    expect(line!.only).toHaveLength(3)
    expect(line!.only).toEqual(expect.arrayContaining([all, few, minute]))
  })
  it('comes after one that uses nothing up, however soon that ends', () => {
    const both = rights([power('/', ['write'], NEVER, { only: [all] }), power('/', ['write'], 6)])
    expect(both.via(key, WRITE, 'a', 5, [], [COUNTED]).map(({ id: last }) => last)).toEqual([nth(1), nth(0)])
  })
  it('is used once from every counter, or from none', () => {
    const line = (a: Counter, b: Counter) => [{ uses: few, counter: a }, { uses: minute, counter: b }]
    expect(takeUse(line({ period: 0, used: 1 }, { period: 4, used: 3 }), 5 * 60_000)).toEqual({ counters: [{ period: 0, used: 2 }, { period: 5, used: 1 }] })
    expect(takeUse(line({ period: 0, used: 1 }, { period: 5, used: 3 }), 5 * 60_000)).toEqual({ again: 6 * 60_000 })
    expect(takeUse(line({ period: 0, used: 2 }, { period: 5, used: 3 }), 5 * 60_000)).toEqual({ again: null })
    expect(takeUse([], 5)).toEqual({ counters: [] })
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
  const writes = (r: Rights, at: string, now: readonly RowRule[], met: readonly string[] = [], by: readonly string[] = []) => r.gained({ author, by, along: [], at: 5, facts: [], edits: [[rulesKey(placeKey(at)), packRules(now)]], met })
  it('that leaves out those above is not for the place alone to make', () => {
    const r = rights([power('a', ['govern', 'write'])])
    expect(writes(r, 'a', [rule({ id: id(5), ways: [[0]] })])).toEqual({ refused: { why: 'above', party: null, word: GOVERN, place: 'a' }, asks: [], used: [] })
    expect(writes(r, 'a', [rule({ id: id(5), ways: [[0], [1]] })])).toEqual({ refused: null, asks: [], used: [nth(0)] })
    expect(writes(r, 'b', [rule({ id: id(5), ways: [[0], [1]] })]).refused?.why).toBe('door')
  })
  it('asks for the rules it takes, and is its author\'s once they are met', () => {
    const r = rights([power('/', ['govern', 'write'])], { '/': [rule({ id: id(3), words: 1 << GOVERN, ways: [two] })] }), now = [rule({ id: id(5), ways: [[0], [1]] })]
    expect(writes(r, 'a', now)).toMatchObject({ refused: null, asks: [id(3)] })
    expect(writes(r, 'a', now, [id(3)])).toMatchObject({ refused: null, asks: [] })
  })
  it('is made only by the powers that its author names', () => {
    const r = rights([power('a', ['govern', 'write']), power('/', ['read'])]), now = [rule({ id: id(5), ways: [[0], [1]] })]
    expect(writes(r, 'a', now, [], [nth(0)])).toEqual({ refused: null, asks: [], used: [nth(0)] })
    expect(writes(r, 'a', now, [], [nth(1)]).refused?.why).toBe('door')
  })
})
