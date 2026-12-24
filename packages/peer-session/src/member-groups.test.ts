import { describe, expect, it } from 'vitest'
import { afterOpening, before, CHAIN, DRAW_MS, drawGroups, groupCount, groupOfTopic, mayDraw, nextSeed, OPENERS, openersAt, opens, ownNumber, seedOf, type Draws } from './member-groups.js'
import { VOTING_PERIODS } from './periods.js'
import { placeWeight } from './topic-histories.js'

const seed = (n: number) => n.toString(16).padStart(64, '0')
const names = (n: number) => Array.from({ length: n }, (_, i) => 'm' + String(i).padStart(5, '0'))
const POLICY = { quorum: 'majority', equivocators: null } as const

describe('members drawn into groups', () => {
  it('are one group while they are few, and several as soon as each is large enough', () => {
    const at = (present: number, liars: number) => { const count = groupCount(present, liars); return [count, Math.floor(present / count)] }
    expect([[3, 0], [20, 2], [100, 10], [600, 100]].map(([n, l]) => at(n!, l!)[0])).toEqual([1, 1, 1, 1])
    // One in ten lies
    expect(at(1_000, 100)).toEqual([2, 500])
    expect(at(10_000, 1_000)[0]).toBeGreaterThanOrEqual(15)
    // One in twenty lies, and 600 of 1,000 are there
    expect(at(600, 50)).toEqual([2, 300])
    // Every group that is drawn could be drawn again and again
    expect(at(2_000, 0)[1]).toBe(6)
  })
  it('have nobody twice and nobody left out, and the honest of each group are enough', () => {
    const present = names(2_000), groups = drawGroups(seed(1), { from: 5, signers: present, liars: 100 })
    expect(groups.length).toBeGreaterThan(5)
    expect(groups.flatMap(g => g.signers).sort()).toEqual(present)
    for (const g of groups) {
      expect(g.from).toBe(5)
      expect(placeWeight(POLICY, g)).toBeLessThanOrEqual(g.signers.length - g.liars!)
    }
    expect(drawGroups(seed(1), { from: 5, signers: [...present].reverse(), liars: 100 })).toEqual(groups)
    expect(drawGroups(seed(2), { from: 5, signers: present, liars: 100 })).not.toEqual(groups)
  })
  it('never had more liars than reckoned with in 300 draws, and share the topics out evenly', () => {
    const present = names(1_000), liars = new Set(present.slice(0, 50)), load = new Map<number, number>()
    for (let s = 1; s <= 300; s++) for (const g of drawGroups(seed(s), { from: 0, signers: present, liars: 50 })) expect(g.signers.filter(m => liars.has(m)).length).toBeLessThanOrEqual(g.liars!)
    for (let t = 0; t < 4_000; t++) { const g = groupOfTopic(seed(1), 'account/' + t, 4); load.set(g, (load.get(g) ?? 0) + 1) }
    expect(load.size).toBe(4)
    for (const n of load.values()) expect(Math.abs(n - 1_000)).toBeLessThan(150)
  })
  it('take each number of a chain once, fixed since enrolling', () => {
    const last = seed(9), chain = [last]
    for (let i = 0; i < 5; i++) chain.unshift(before(chain[0]!))
    expect(opens(chain[0]!, chain[1]!, 1)).toBe(true)
    // A member that was away for periods goes on where the others are
    expect(opens(chain[1]!, chain[4]!, 3)).toBe(true)
    expect(opens(chain[1]!, chain[4]!, 2)).toBe(false)
    expect(opens(chain[0]!, seed(8), 1)).toBe(false)
  })
  it('get the same seed in whatever order the numbers arrive, and another for each number kept back', () => {
    const opened = names(OPENERS).map((o, i) => [o, seed(100 + i)] as const)
    expect(nextSeed(seed(3), new Map(opened))).toBe(nextSeed(seed(3), new Map([...opened].reverse())))
    const seeds = new Set<string>()
    for (let kept = 0; kept < 2 ** OPENERS; kept++) seeds.add(nextSeed(seed(3), new Map(opened.filter((_, i) => (kept >> i & 1) === 0))))
    expect(seeds.size).toBe(2 ** OPENERS)
  })

  describe('by numbers that a few of them say each period', () => {
    const HOUR = VOTING_PERIODS.periodMs, P = 490_000 * HOUR, LOG = seed(77), who = names(40), voters = { signers: who, liars: 2 }, secret = (m: string) => new Uint8Array(32).fill(1 + who.indexOf(m))
    const fixed = (from: number) => from - VOTING_PERIODS.noticeMs, none: Draws = { chains: new Map(), draw: null }
    const say = (draws: Draws, m: string, from: number, ms: number, first = from): Draws | string => afterOpening(draws, m, { from, number: ownNumber(secret(m), LOG, { first, from }, VOTING_PERIODS) }, voters, ms, VOTING_PERIODS)
    const must = (draws: Draws | string): Draws => { if (typeof draws === 'string') throw new Error(draws); return draws }
    const begun = (members = who, first = P, draws = none) => members.reduce((d, m) => must(say(d, m, first, fixed(first) - 1_000)), draws)
    const drawn = (draws: Draws, from: number, but: readonly string[] = []) => openersAt(draws, voters, from, VOTING_PERIODS).filter(m => !but.includes(m)).reduce((d, m) => must(say(d, m, from, fixed(from) + 5_000, d.chains.get(m)!.first)), draws)

    it('has a seed from the fourth period in a row on, and none again after one in which nobody said anything', () => {
      expect(groupCount(40, 2)).toBeGreaterThan(1)
      let draws = begun()
      const seeds: (string | undefined)[] = [], openers: string[] = []
      for (let i = 1; i <= 6; i++) {
        expect(mayDraw(draws, { ...voters, from: P + i * HOUR }, VOTING_PERIODS)).toBe(i > 3)
        openers.push(openersAt(draws, voters, P + i * HOUR, VOTING_PERIODS).join())
        draws = drawn(draws, P + i * HOUR)
        seeds.push(seedOf(draws, P + i * HOUR))
      }
      expect(seeds.map(s => s !== undefined)).toEqual([false, false, false, true, true, true])
      expect([new Set(seeds.slice(3)).size, new Set(openers).size, openers[0]!.split(',').length]).toEqual([3, 6, OPENERS])
      expect(seedOf(draws, P + 7 * HOUR)).toBeUndefined()
      // The seventh is left out
      expect(mayDraw(draws, { ...voters, from: P + 8 * HOUR }, VOTING_PERIODS)).toBe(false)
      expect(seedOf(drawn(draws, P + 8 * HOUR), P + 8 * HOUR)).toBeUndefined()
      expect(openersAt(draws, { ...voters, signers: who.slice(0, 8), liars: 1 }, P + 7 * HOUR, VOTING_PERIODS)).toEqual([])
    })
    it('nobody who began after a seed was known has a part in what it draws', () => {
      const early = who.slice(0, 20)
      let draws = begun(early)
      draws = drawn(draws, P + HOUR)
      // Between the first seed and the second draw all others begin
      draws = begun(who.slice(20), P + 2 * HOUR, draws)
      expect(openersAt(draws, voters, P + 2 * HOUR, VOTING_PERIODS).every(m => early.includes(m))).toBe(true)
      draws = drawn(draws, P + 2 * HOUR)
      let later = 0
      for (let i = 3; i < 8; i++) { later += openersAt(draws, voters, P + i * HOUR, VOTING_PERIODS).filter(m => !early.includes(m)).length; draws = drawn(draws, P + i * HOUR) }
      expect(later).toBeGreaterThan(0)
      // Too few to draw from
      expect(openersAt(begun(who.slice(0, OPENERS - 1)), voters, P + HOUR, VOTING_PERIODS)).toEqual([])
    })
    it('takes only the next number of a chain, once, from those drawn, and in time', () => {
      const from = P + HOUR, at = fixed(from), draws = begun(), [m, n] = openersAt(draws, voters, from, VOTING_PERIODS) as [string, string], other = who.find(o => !openersAt(draws, voters, from, VOTING_PERIODS).includes(o))!
      expect([say(draws, other, from, at + 5_000, P), say(draws, m, from, at, P), say(draws, m, from, at + DRAW_MS + 1, P), say(draws, m, from + HOUR, at + 5_000, P)].map(is => typeof is)).toEqual(['string', 'string', 'string', 'string'])
      expect(typeof afterOpening(draws, m, { from, number: seed(5) }, voters, at + 5_000, VOTING_PERIODS)).toBe('string')
      expect(typeof afterOpening(draws, m, { from, number: ownNumber(secret(n), LOG, { first: P, from }, VOTING_PERIODS) }, voters, at + 5_000, VOTING_PERIODS)).toBe('string')
      const once = must(say(draws, m, from, at + DRAW_MS, P))
      expect(typeof say(once, m, from, at + 6_000, P)).toBe('string')
      expect(once.draw?.opened.map(([o]) => o)).toEqual([m])
      // A chain begins once, and again when it is used up
      expect(typeof say(draws, m, P + HOUR, at - 1_000)).toBe('string')
      expect(typeof say(draws, m, P + (CHAIN + 1) * HOUR, fixed(P + (CHAIN + 1) * HOUR) - 1_000)).toBe('object')
    })
  })
})
