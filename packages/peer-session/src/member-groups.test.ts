import { describe, expect, it } from 'vitest'
import { before, drawGroups, groupCount, groupOfTopic, nextSeed, OPENERS, openersOf, opens } from './member-groups.js'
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
    const openers = openersOf(seed(3), names(50))
    expect(new Set(openers).size).toBe(OPENERS)
    const opened = openers.map((o, i) => [o, seed(100 + i)] as const)
    expect(nextSeed(seed(3), new Map(opened))).toBe(nextSeed(seed(3), new Map([...opened].reverse())))
    const seeds = new Set<string>()
    for (let kept = 0; kept < 2 ** OPENERS; kept++) seeds.add(nextSeed(seed(3), new Map(opened.filter((_, i) => (kept >> i & 1) === 0))))
    expect(seeds.size).toBe(2 ** OPENERS)
  })
})
