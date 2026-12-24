import { describe, expect, it } from 'vitest'
import { groupCount } from './group-size.js'
import { AGED, afterOpening, before, CHAIN, FIRST_OPENERS, mayDraw, nextSeed, OPENERS, openersAt, opens, seedOf, type Draws } from './member-draw.js'
import { DRAW_MS } from './periods.js'
import { drawGroups, groupOfTopic, ownNumber } from './member-groups.js'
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
    // A few hundred decide together, and with less liars far fewer are enough for two groups
    expect([[468, 46], [469, 46], [114, 5], [115, 5], [40, 1], [59, 1]].map(([n, l]) => at(n!, l!)[0])).toEqual([1, 2, 1, 2, 1, 1])
    expect([[5_000, 500], [5_000, 250], [50_000, 5_000]].map(([n, l]) => at(n!, l!))).toEqual([[9, 555], [24, 208], [74, 675]])
  })
  it('have nobody twice and nobody left out, and the honest of each group are enough', () => {
    const present = names(2_000), voters = { from: 5, signers: present, liars: 100 }, groups = drawGroups(seed(1), voters)
    expect(groups.length).toBeGreaterThan(5)
    expect(groups.flatMap(g => g.signers).sort()).toEqual(present)
    for (const g of groups) {
      expect(g.from).toBe(5)
      expect(placeWeight(POLICY, g)).toBeLessThanOrEqual(g.signers.length - g.liars!)
    }
    expect(drawGroups(seed(1), { from: 5, signers: [...present].reverse(), liars: 100 })).toEqual(groups)
    expect(drawGroups(seed(2), voters)).not.toEqual(groups)
    // Whoever stays away moves nobody else
    const away = new Set(present.slice(100, 110)), less = drawGroups(seed(1), { ...voters, signers: present.filter(m => !away.has(m)) })
    expect(less.map(g => g.signers)).toEqual(groups.map(g => g.signers.filter(m => !away.has(m))))
    // Another key doesn't bring a person into another group
    const keys = present.map((_, i) => `key${(i * 7_919) % 2_000}`), again = drawGroups(seed(1), { ...voters, signers: keys, people: present })
    expect(again.map(g => g.signers.map(key => present[keys.indexOf(key)]!).sort())).toEqual(groups.map(g => g.signers))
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
    const HOUR = VOTING_PERIODS.periodMs, P = 490_000 * HOUR, LOG = seed(77), who = names(200), voters = { signers: who, liars: 5 }, secret = (m: string) => new Uint8Array(32).fill(1 + who.indexOf(m))
    const fixed = (from: number) => from - VOTING_PERIODS.noticeMs, none: Draws = { chains: new Map(), draw: null }
    /** Each chain here is short: what comes of a number needs no year of them. */
    const numbers = new Map<string, string>()
    const numberOf = (m: string, first: number, from: number): string => {
      const key = `${m}/${first}/${from}`, known = numbers.get(key)
      if (known !== undefined) return known
      const number = from >= first + 24 * HOUR ? seed(1 + who.indexOf(m) + first / HOUR) : before(numberOf(m, first, from + HOUR))
      numbers.set(key, number)
      return number
    }
    const say = (draws: Draws, m: string, from: number, ms: number, first = from, by: Parameters<typeof afterOpening>[3] = voters): Draws | string => afterOpening(draws, m, { from, number: numberOf(m, first, from) }, by, ms, VOTING_PERIODS)
    const must = (draws: Draws | string): Draws => { if (typeof draws === 'string') throw new Error(draws); return draws }
    const begun = (members = who, first = P, draws = none) => members.reduce((d, m) => must(say(d, m, first, fixed(first) - 1_000)), draws)
    const drawn = (draws: Draws, from: number, but: readonly string[] = [], by: Parameters<typeof afterOpening>[3] = voters) =>
      openersAt(draws, by, from, VOTING_PERIODS).filter(m => !but.includes(m)).reduce((d, m) => must(say(d, m, from, fixed(from) + 5_000, d.chains.get(m)!.first, by)), draws)

    it('has a seed once three more came before it, and none again after one in which nobody said anything', () => {
      expect(groupCount(200, 5)).toBeGreaterThan(1)
      let draws = begun()
      const seeds: (string | undefined)[] = [], openers: (readonly string[])[] = []
      for (let i = 1; i <= 8; i++) {
        expect(mayDraw(draws, { ...voters, from: P + i * HOUR }, VOTING_PERIODS)).toBe(i > 5)
        openers.push(openersAt(draws, voters, P + i * HOUR, VOTING_PERIODS))
        draws = drawn(draws, P + i * HOUR)
        seeds.push(seedOf(draws, P + i * HOUR))
      }
      expect(seeds.map(s => s !== undefined)).toEqual([false, false, false, false, false, true, true, true])
      // Nobody while the chains are new, and many for the first of the row
      expect(openers.map(o => o.length)).toEqual([0, 0, FIRST_OPENERS, OPENERS, OPENERS, OPENERS, OPENERS, OPENERS])
      expect([new Set(seeds.slice(5)).size, new Set(openers.map(o => o.join())).size]).toEqual([3, 7])
      expect(seedOf(draws, P + 9 * HOUR)).toBeUndefined()
      // The ninth is left out
      expect(mayDraw(draws, { ...voters, from: P + 10 * HOUR }, VOTING_PERIODS)).toBe(false)
      expect(openersAt(draws, voters, P + 10 * HOUR, VOTING_PERIODS)).toHaveLength(FIRST_OPENERS)
      expect(seedOf(drawn(draws, P + 10 * HOUR), P + 10 * HOUR)).toBeUndefined()
      expect(openersAt(draws, { ...voters, signers: who.slice(0, 100) }, P + 9 * HOUR, VOTING_PERIODS)).toEqual([])
    })
    it('nobody has a part in it before their chain is there for three periods', () => {
      const early = who.slice(0, 100)
      let draws = begun(early)
      for (let i = 1; i <= 3; i++) draws = drawn(draws, P + i * HOUR)
      draws = begun(who.slice(100), P + 4 * HOUR, draws)
      const later: number[] = []
      for (let i = 4; i < 20; i++) { later.push(openersAt(draws, voters, P + i * HOUR, VOTING_PERIODS).filter(m => !early.includes(m)).length); draws = drawn(draws, P + i * HOUR) }
      expect(later.slice(0, AGED)).toEqual([0, 0, 0])
      expect(later.slice(AGED).reduce((a, b) => a + b)).toBeGreaterThan(20)
      // Too few to draw from
      expect(openersAt(begun(who.slice(0, OPENERS - 1)), voters, P + 9 * HOUR, VOTING_PERIODS)).toEqual([])
    })
    it('goes by people: no key that somebody makes puts them among the openers', () => {
      const draws = drawn(begun(), P + 3 * HOUR), from = P + 4 * HOUR, eight = openersAt(draws, voters, from, VOTING_PERIODS), other = who.find(m => !eight.includes(m))!
      for (let i = 0; i < 100; i++) {
        const key = `other key ${i}`, signers = who.map(m => m === other ? key : m), chains = new Map([...draws.chains, [key, draws.chains.get(other)!]])
        expect(openersAt({ ...draws, chains }, { ...voters, signers, people: who }, from, VOTING_PERIODS)).toEqual(eight)
      }
    })
    it('comes back to chance by itself after all openers lied, though liars always pick the seed that is best for them', () => {
      // One in ten lies. All who open lie to begin with; then they always pick the seed that has the most of them among the next
      const liars = new Set(who.slice(0, 20)), lie = (openers: readonly string[]) => openers.filter(m => liars.has(m)).length, honest: number[] = []
      for (let run = 0; run < 12; run++) {
        let draws = begun(), from = P + 3 * HOUR
        draws = { ...draws, draw: { from, base: seed(run), row: 9, opened: [...liars].slice(run, run + OPENERS).sort().map(m => [m, numberOf(m, P, from)] as const) } }
        for (let hour = 0; hour < 5; hour++) {
          const last = draws.draw!, theirs = last.opened.filter(([m]) => liars.has(m))
          let best = draws, most = -1
          for (let kept = 0; kept < 2 ** theirs.length; kept++) {
            const opened = last.opened.filter(([m]) => !theirs.some(([l], i) => l === m && (kept >> i & 1) === 1)), now = { ...draws, draw: { ...last, opened } }
            const n = opened.length === 0 ? -1 : lie(openersAt(now, voters, from + HOUR, VOTING_PERIODS))
            if (n > most) { most = n; best = now }
          }
          from += HOUR
          draws = drawn(best, from)
          honest.push(OPENERS - most)
        }
      }
      // In each hour somebody honest opens, so nobody knows the seed any more before the voters are fixed
      expect(Math.min(...honest)).toBeGreaterThan(0)
    })
    it('takes only the next number of a chain, once, from those drawn, and in time', () => {
      const from = P + 4 * HOUR, at = fixed(from), draws = drawn(begun(), P + 3 * HOUR), [m, n] = openersAt(draws, voters, from, VOTING_PERIODS) as [string, string], other = who.find(o => !openersAt(draws, voters, from, VOTING_PERIODS).includes(o))!
      expect([say(draws, other, from, at + 5_000, P), say(draws, m, from, at, P), say(draws, m, from, at + DRAW_MS + 1, P), say(draws, m, from + HOUR, at + 5_000, P)].map(is => typeof is)).toEqual(['string', 'string', 'string', 'string'])
      expect(typeof afterOpening(draws, m, { from, number: seed(5) }, voters, at + 5_000, VOTING_PERIODS)).toBe('string')
      expect(typeof afterOpening(draws, m, { from, number: numberOf(n, P, from) }, voters, at + 5_000, VOTING_PERIODS)).toBe('string')
      const once = must(say(draws, m, from, at + DRAW_MS, P))
      expect(typeof say(once, m, from, at + 6_000, P)).toBe('string')
      expect(once.draw?.opened.map(([o]) => o)).toEqual([m])
      // A chain begins once, and again when it is used up
      expect(typeof say(draws, m, P + HOUR, fixed(P + HOUR) - 1_000)).toBe('string')
      expect(typeof say(draws, m, P + (CHAIN + 1) * HOUR, fixed(P + (CHAIN + 1) * HOUR) - 1_000)).toBe('object')
    })
    it('works a number out of the key and nothing else, however far it is in the chain', () => {
      const own = (from: number, first = P) => ownNumber(secret(who[0]!), LOG, { first, from }, VOTING_PERIODS)
      expect([opens(own(P), own(P + 5 * HOUR), 5), opens(own(P), own(P + 5 * HOUR), 4), own(P + HOUR, P + HOUR) === own(P + HOUR)]).toEqual([true, false, false])
    })
  })
})
