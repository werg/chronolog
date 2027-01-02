import { describe, expect, it } from 'vitest'
import { closesMs, decide, fewest, MAX_VOTE_MS, readDecidingRule, tally, voiceShard, type DecidingRule, type Says } from './deciding.js'

const HOUR = 3_600_000
const said = (...voices: (readonly [string, Says])[]) => new Map(voices)
const asks = (rule: DecidingRule, voices: ReadonlyMap<string, Says>, { people = 10, nowMs = HOUR }: { people?: number; nowMs?: number } = {}) =>
  decide(rule, { people, openedMs: 0, nowMs, voices })
const some = (yes: number, no = 0, abstain = 0) => new Map([...Array(yes).fill('yes'), ...Array(no).fill('no'), ...Array(abstain).fill('abstain')].map((w: Says, i) => [`v${i}`, w] as const))

describe('enough of them', () => {
  it('a fixed number passes as soon as so many say yes, and is never refused before its end', () => {
    expect([some(1), some(2), some(2, 5)].map(v => asks({ need: 2 }, v))).toEqual(['open', 'passed', 'passed'])
  })

  it('a part of all is more than that part, whoever stays away', () => {
    expect([6, 7].map(n => asks({ need: [2, 3] }, some(n), { people: 10 }))).toEqual(['open', 'passed'])
    // Exactly two thirds are not more than two thirds
    expect([6, 7].map(n => asks({ need: [2, 3] }, some(n), { people: 9 }))).toEqual(['open', 'passed'])
    expect(asks({ need: [1, 2] }, some(1), { people: 1 })).toBe('passed')
  })

  it('a part of those who took part, with at least so many of them, is decided at the end and not before', () => {
    const rule: DecidingRule = { need: [1, 2], of: 'voices', least: 4, voteMs: HOUR }
    expect([closesMs(rule, 5), closesMs({ need: 1 }, 5)]).toEqual([HOUR + 5, null])
    expect(asks(rule, some(9), { nowMs: HOUR - 1 })).toBe('open')
    expect([some(3), some(3, 1), some(2, 2), some(2, 1, 1), some(0, 0, 9)].map(v => asks(rule, v))).toEqual(['refused', 'passed', 'refused', 'passed', 'refused'])
    expect([2, 3].map(n => asks({ ...rule, least: [1, 4] }, some(n)))).toEqual(['refused', 'passed'])
  })

  it("whoever names another gets that one's word, along a chain, and a circle says nothing", () => {
    const voices = said(['a', 'yes'], ['b', { for: 'a' }], ['c', { for: 'b' }], ['d', { for: 'e' }], ['e', { for: 'd' }], ['f', { for: 'nobody' }], ['g', { for: 'd' }], ['h', 'no'], ['i', { for: 'h' }], ['j', 'abstain'])
    expect(tally(voices)).toEqual({ yes: 3, no: 2, abstain: 1 })
    // In whatever order they come
    expect(tally(new Map([...voices].reverse()))).toEqual({ yes: 3, no: 2, abstain: 1 })
    const long = new Map<string, Says>(Array.from({ length: 50_000 }, (_, i) => [`v${i}`, i === 49_999 ? 'yes' : { for: `v${i + 1}` }]))
    expect(tally(long).yes).toBe(50_000)
  })

  it('says how few people are too few', () => {
    expect(fewest({ need: 3 }, 9)).toBe(3)
    expect(fewest({ need: [2, 3] }, 9)).toBe(7)
    expect(fewest({ need: [1, 2], of: 'voices', least: [1, 5], voteMs: HOUR }, 11)).toBe(3)
    for (let people = 1; people < 30; people++) for (const need of [[1, 2], [2, 3], [3, 4]] as const) {
      const n = fewest({ need }, people)
      expect([asks({ need }, some(n), { people }), asks({ need }, some(n - 1), { people })]).toEqual(['passed', 'open'])
    }
  })

  it('reads a rule in one form only', () => {
    const whole = { need: [1, 2], of: 'voices', least: [1, 10], voteMs: MAX_VOTE_MS }
    expect(readDecidingRule(whole)).toEqual(whole)
    for (const bad of [
      null, 3, [], {}, { need: 0 }, { need: 1.5 }, { need: [1, 1] }, { need: [0, 2] }, { need: [1, 2, 3] }, { need: [1, 1001] }, { need: '2' }, { need: 2, more: 1 },
      { need: 2, of: 'voices', voteMs: HOUR }, { need: [1, 2], of: 'voices' }, { need: 1, least: 2 }, { need: 1, voteMs: 61_000 }, { need: 1, voteMs: String(HOUR) }, { need: 1, voteMs: MAX_VOTE_MS + 60_000 },
    ]) expect(readDecidingRule(bad), JSON.stringify(bad)).toBe(null)
  })

  it('spreads many voices over more topics', () => {
    expect([voiceShard('abc', 64), voiceShard('abc', 4096), voiceShard('abc', 4097)]).toEqual(['a', 'a', 'ab'])
  })
})
