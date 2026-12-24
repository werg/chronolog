import { describe, expect, it } from 'vitest'
import { AskBudget, askedPause, closesThrough, type OpenDate, rushed, voteDueAt } from './vote-due.js'

const PACE = { quietMs: 500, intervalMs: 10_000 }, NONE = Number.NEGATIVE_INFINITY
const at = (t: number, more: Partial<OpenDate> = {}): OpenDate => ({ t, knownMs: t + 40, unlisted: true, ...more })

describe('when a voter votes, and how far it closes', () => {
  it('owes nothing where nothing is open', () => {
    expect(voteDueAt(PACE, [], null, 1_000)).toBeNull()
    expect(voteDueAt(PACE, [], 1, 1_000)).toBeNull()
    expect(closesThrough(PACE, [], 1_000)).toBe(NONE)
  })

  it('one vote half a second after the last entry it heard of, which lists and closes', () => {
    const open = [at(1_000), at(1_300)]
    expect(voteDueAt(PACE, open, null, 1_400)).toBe(1_840)
    expect(closesThrough(PACE, open, 1_840)).toBe(1_300)
    // It closes nothing that it hasn't known for so long
    expect(closesThrough(PACE, open, 1_839)).toBe(1_000)
    expect(closesThrough(PACE, open, 1_500)).toBe(NONE)
  })

  it('while entries keep coming it votes every ten seconds, past what it has known for half a second', () => {
    const open = Array.from({ length: 60 }, (_, i) => at(1_000 + 200 * i))
    expect(voteDueAt(PACE, open, null, 13_000)).toBe(11_040)
    expect(closesThrough(PACE, open, 11_040)).toBe(10_400)
    // Soon after a vote it waits, unless somebody asks
    expect(voteDueAt(PACE, [at(12_000)], 11_000, 12_050)).toBe(21_000)
    expect(voteDueAt(PACE, [at(12_000, { asked: true })], 11_000, 12_060)).toBe(12_540)
  })

  it('what is dated ahead, and a deadline to come, wait their turn and hold up nothing', () => {
    const later = at(60_000, { knownMs: 60_000, unlisted: false })
    expect(voteDueAt(PACE, [later], null, 1_100)).toBe(60_500)
    expect(voteDueAt(PACE, [at(1_000), later], null, 1_100)).toBe(1_540)
    expect(closesThrough(PACE, [at(1_000), later], 1_540)).toBe(1_000)
    expect(closesThrough(PACE, [later], 60_500)).toBe(60_000)
  })

  it('a time to come that somebody waits for is closed half a second after it, whenever it voted last', () => {
    const call = at(12_000, { knownMs: 12_000, unlisted: false, asked: true })
    expect(voteDueAt(PACE, [call], 11_000, 11_500)).toBe(12_500)
    expect(voteDueAt(PACE, [at(11_400), call], 11_000, 11_500)).toBe(12_500)
  })

  it('says when it votes, also where something dated ahead has come by then and puts it off', () => {
    const open = [at(1_000), at(1_020, { knownMs: 1_020 })]
    // At 1,540 the second is known for less than half a second
    expect(voteDueAt(PACE, open, null, 1_010)).toBe(voteDueAt(PACE, open, null, 1_030))
  })

  it('whoever waits for an entry is answered half a second after it, however much others write', () => {
    const open = [at(5_000, { asked: true }), ...Array.from({ length: 20 }, (_, i) => at(5_100 + 100 * i, { unlisted: false }))]
    expect(voteDueAt(PACE, open, 4_900, 5_200)).toBe(5_540)
    expect(closesThrough(PACE, open, 5_540)).toBe(5_000)
    // Not a second time within half a second, and the others wait for nothing more
    expect(voteDueAt(PACE, open.slice(1), 5_540, 5_600)).toBe(15_540)
    expect(voteDueAt(PACE, [at(5_600, { asked: true })], 5_900, 6_000)).toBe(6_400)
    // Whoever asks on and on doesn't put it off
    expect(voteDueAt(PACE, open.map(o => ({ ...o, asked: true })), 4_900, 7_200)).toBe(5_540)
  })

  it('where somebody waits in a domain all the time the pause between two votes grows over minutes, and is short again after one without', () => {
    const paused = (ms: number) => voteDueAt(PACE, [at(1_000, { asked: true, pauseMs: askedPause(PACE, { fromMs: 0, lastMs: ms }) })], 1_400, 1_500)! - 1_400
    expect([0, 60_000, 150_000, 300_000, 3_600_000].map(paused)).toEqual([500, 500, 1_000, 2_000, 2_000])
    // Whoever waits elsewhere isn't held up by that
    expect(voteDueAt(PACE, [at(1_000, { asked: true, pauseMs: 2_000 }), at(1_100, { asked: true, pauseMs: 500 })], 1_400, 1_500)).toBe(1_900)
    const from = rushed(undefined, 1_000, PACE)
    expect([from, rushed(from, 10_999, PACE), rushed(from, 11_000, PACE)]).toEqual([{ fromMs: 1_000, lastMs: 1_000 }, { fromMs: 1_000, lastMs: 10_999 }, { fromMs: 11_000, lastMs: 11_000 }])
  })

  it('each entry that comes lets somebody ask once', () => {
    const budget = new AskBudget(), ask = (domain: string, n: number): number => Array.from({ length: n }, () => budget.take(domain, 'a', 10_000, 1_000)).filter(Boolean).length
    budget.came('d', 30)
    // Those of one domain are for that domain alone, and one's own eight come after them
    expect([ask('d', 30), ask('e', 10), ask('d', 10)]).toEqual([30, 8, 0])
    budget.came('d')
    expect(ask('d', 10)).toBe(1)
    // A history that comes in at once is no stock for later
    budget.came('d', 100_000)
    expect(ask('d', 1_000)).toBe(256)
  })

  it('beyond that one person has it vote sooner eight times at once, and once more each interval', () => {
    const budget = new AskBudget(), take = (by: string, nowMs: number): boolean => budget.take('d', by, 10_000, nowMs)
    expect(Array.from({ length: 10 }, () => take('a', 1_000))).toEqual([...Array.from({ length: 8 }, () => true), false, false])
    expect([take('b', 1_000), take('a', 10_000), take('a', 11_000), take('a', 11_001)]).toEqual([true, false, true, false])
    // Without a pause for an hour: one more vote each interval
    let given = 0
    for (let t = 0; t < 3_600_000; t += 100) if (take('c', t)) given++
    expect(given).toBeLessThanOrEqual(8 + 360)
  })

  it('an entry whose content is on its way holds back the closing for `intervalMs` at most, and nothing else', () => {
    const open = [at(1_000), at(1_100, { unlisted: false, holdsMs: 11_140 }), at(1_200)]
    expect(closesThrough(PACE, open, 1_740)).toBe(1_099)
    expect(closesThrough(PACE, open, 11_140)).toBe(1_200)
    // What waits behind it asks for no vote of its own, or a voter would wake for nothing
    expect(voteDueAt(PACE, open.map(o => ({ ...o, unlisted: false })).slice(1), 1_140, 1_800)).toBe(11_140)
    // Then it is as if it never had been held back: no sooner than `intervalMs` after the last vote
    expect(voteDueAt(PACE, open.map(o => ({ ...o, unlisted: false })).slice(1), 1_740, 1_800)).toBe(11_740)
    // What this device is still writing holds it back until it is written
    expect(voteDueAt(PACE, [at(1_000, { unlisted: false, holdsMs: Number.POSITIVE_INFINITY })], null, 9_000)).toBeNull()
  })

  it('with no interval it lists at once and closes later: what it says first others have sooner', () => {
    const pace = { quietMs: 500, intervalMs: 0 }
    expect(voteDueAt(pace, [at(1_000)], null, 1_040)).toBe(1_040)
    expect(closesThrough(pace, [at(1_000)], 1_040)).toBe(NONE)
    expect(voteDueAt(pace, [at(1_000, { unlisted: false })], 1_040, 1_050)).toBe(1_540)
  })
})
