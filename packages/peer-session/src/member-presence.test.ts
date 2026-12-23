import { describe, expect, it } from 'vitest'
import { acceptWeight, refuseWeight } from './log-anchors.js'
import { liarsAmong, presentSegments, type PresenceList, type PresencePolicy } from './member-presence.js'

const POLICY: PresencePolicy = { startMs: 1_000, periodMs: 100, settleMs: 30, oneLiarIn: 10, newForMs: 1_000 }
const names = (n: number, prefix = 'm') => Array.from({ length: n }, (_, i) => prefix + String(i).padStart(3, '0'))
const all = names(20)
const run = (lists: readonly PresenceList[], finalThroughMs: number | null, o: { first?: readonly string[]; enrolled?: readonly string[]; policy?: PresencePolicy } = {}) =>
  presentSegments({ policy: o.policy ?? POLICY, first: o.first ?? all, enrolledAt: () => new Map((o.enrolled ?? all).map((m, i) => [m, m.startsWith('z') ? 1_000 + i : 0])), lists, finalThroughMs })
/** Everybody in `by` lists everybody in `answered`, in the period that begins at `at`. */
const lists = (by: readonly string[], answered: readonly string[], atMs = 1_010): PresenceList[] => by.map(b => ({ by: b, atMs, answered }))
const last = (p: ReturnType<typeof run>) => p.segments.at(-1)!.signers

describe('members who validate while present', () => {
  it('settles a period only once the lists for it are final', () => {
    expect(run(lists(all, all), null)).toMatchObject({ knownThrough: 1_099, segments: [{ signers: all, liars: 2 }] })
    expect(run(lists(all, all), 1_069).segments).toHaveLength(1)
    expect(run(lists(all, all), 1_070)).toMatchObject({ knownThrough: 1_199, segments: [{}, { from: 1_100, signers: all, liars: 2 }], carriedOver: [] })
  })
  it('drops whoever answered nobody, and takes in an enrolled member who answers', () => {
    const newcomer = 'z', enrolled = [...all, newcomer]
    const p = run(lists(all, [...all.slice(1), newcomer]), 1_070, { enrolled })
    expect(last(p)).toEqual([...all.slice(1), newcomer])
  })
  it('lets the liars alone neither bring somebody in nor keep somebody out', () => {
    const liars = all.slice(0, 2), honest = all.slice(2), lazy = honest[0]!, unloved = honest[1]!
    const p = run([...lists(liars, all.filter(m => m !== unloved)), ...lists(honest, all.filter(m => m !== lazy))], 1_070)
    expect(last(p)).not.toContain(lazy)
    expect(last(p)).toContain(unloved)
  })
  it('counts one word a member, none for itself, and none of those who are not present', () => {
    const [a, b] = all as [string, string]
    const others = lists(all.slice(2), all.slice(2)), outsider = 'z'
    const more = [...lists([a], [a, b]), ...lists([a], [a, b], 1_011), ...lists([b], [a]), ...lists([outsider], [a, b])]
    const p = run([...others, ...more], 1_070, { enrolled: [...all, outsider] })
    expect(last(p)).toEqual(all.slice(2))
  })
  it('takes no list that comes too late for the period', () => {
    const p = run([...lists(all, all.slice(0, 10)), ...lists(all, all, 1_071)], 1_099)
    expect(last(p)).toEqual(all.slice(0, 10))
  })
  it('goes on with those of the period before when too few would be present, less whoever was put out', () => {
    const enrolled = all.slice(1)
    // 19 enrolled: one may lie, so more than three must be there
    expect(run(lists(all, all.slice(1, 4)), 1_070, { enrolled })).toMatchObject({ carriedOver: [1_100], segments: [{}, { signers: enrolled }] })
    expect(last(run(lists(all, all.slice(1, 5)), 1_070, { enrolled }))).toEqual(all.slice(1, 5))
    expect(run([], 1_270).carriedOver).toEqual([1_100, 1_200, 1_300])
  })
  it('takes a stopped member out of the next period and counts it until then, however many are stopped', () => {
    const stop = (n: number) => presentSegments({ policy: POLICY, first: all, enrolledAt: () => new Map(all.map(m => [m, 0])), stoppedAt: () => new Set(all.slice(0, n)), lists: lists(all, all), finalThroughMs: 1_070 })
    expect(stop(1).segments.at(-1)).toEqual({ from: 1_100, signers: all.slice(1), liars: 2 })
    expect(last(stop(13))).toEqual(all.slice(13))
    // Six would not be enough where two may lie: the twenty go on, and those left decide nothing alone
    expect(stop(14)).toMatchObject({ carriedOver: [1_100], segments: [{}, { signers: all, liars: 2 }] })
  })
  it('lets no more new members validate at once than may lie, the oldest first', () => {
    const flood = names(60, 'z'), enrolled = [...all, ...flood], p = run(lists(all, enrolled), 1_070, { enrolled })
    // 80 enrolled: eight may lie
    expect(last(p)).toEqual([...all, ...flood.slice(0, 8)])
    const later = presentSegments({ policy: { ...POLICY, newForMs: 20 }, first: all, enrolledAt: () => new Map(enrolled.map(m => [m, 1_000])), lists: lists(all, enrolled), finalThroughMs: 1_070 })
    expect(last(later)).toHaveLength(80)
  })
  it('works for one machine alone, which has nobody to answer', () => {
    const p = run([], 1_170, { first: ['a'], enrolled: ['a'] })
    expect(p.segments.map(s => s.signers)).toEqual([['a'], ['a'], ['a']])
    expect(acceptWeight({ quorum: 'majority', equivocators: null }, p.segments[1]!)).toBe(1)
  })
  it('never changes a settled period when more becomes final, whatever order the lists come in', () => {
    let seed = 7
    const rnd = () => { seed = (Math.imul(seed, 1_103_515_245) + 12_345) >>> 0; return (seed >>> 8) / 2 ** 24 }
    for (let round = 0; round < 200; round++) {
      const given = Array.from({ length: 60 }, (): PresenceList => ({ by: all[Math.floor(rnd() * 20)]!, atMs: 1_000 + Math.floor(rnd() * 400), answered: all.filter(() => rnd() < 0.7) }))
      const whole = run(given, 1_400), finalThroughMs = 1_000 + Math.floor(rnd() * 400)
      const early = run(given.filter(l => l.atMs <= finalThroughMs).reverse(), finalThroughMs)
      expect(whole.segments.slice(0, early.segments.length)).toEqual(early.segments)
      // Two groups that decide always share more than may lie, and the honest ones alone can decide
      for (const seg of whole.segments) {
        const n = seg.signers.length, liars = seg.liars ?? 0
        const accept = acceptWeight({ quorum: 'majority', equivocators: null }, seg), refuse = refuseWeight({ quorum: 'majority', equivocators: null }, seg)
        expect(accept + refuse - n).toBeGreaterThan(liars)
        expect(accept).toBeLessThanOrEqual(n - liars)
        expect(refuse).toBeLessThanOrEqual(n - liars)
      }
    }
  })
  it('refuses a policy in which a third or more may lie, or that leaves no time to settle', () => {
    expect(() => run([], 0, { policy: { ...POLICY, oneLiarIn: 3 } })).toThrow('PRESENCE_POLICY_INVALID')
    expect(() => run([], 0, { policy: { ...POLICY, settleMs: 100 } })).toThrow('PRESENCE_POLICY_INVALID')
    expect([1, 3, 4, 19, 20, 100].map(n => liarsAmong(POLICY, n))).toEqual([0, 0, 1, 1, 2, 10])
  })
})
