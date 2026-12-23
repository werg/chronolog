import { describe, expect, it } from 'vitest'
import {
  AnchorBook, AnchorChains, closesAfterMs, decideDomain, listersNeeded, mayList, mostLiars, signAnchorStatement,
  type AnchorCover, type EdgePolicy, type FactDecision, type SignerSegment,
} from './log-anchors.js'
import { createLogIdentity } from './log-session-identity.js'

const id = (n: number) => n.toString(16).padStart(64, '0')
const random = (seed: number) => () => { seed = (Math.imul(seed ^ (seed >>> 15), 0x2c1b3c6d) + 0x9e3779b9) | 0; return ((seed ^ (seed >>> 13)) >>> 0) / 2 ** 32 }

interface Word { readonly signer: string; readonly atMs: number; readonly lists: boolean }
interface Setting { readonly honest: number; readonly liars: number; readonly reckoned: number; readonly stepMs?: number; readonly late?: boolean }

/**
 * One fact, dated 0, that reaches the signers around the end of its window. Honest signers sign every
 * few ms by their own clock and hand on every listing they know; the liars list it when they like and
 * show that to whom they like. Four people then look: each holds the honest chains, and of every liar
 * the chain it was shown.
 */
function run(seed: number, o: Setting): FactDecision[] {
  const rnd = random(seed), SLACK = 100, DELAY = 10, SKEW = 4, TICK = 3
  const honest = Array.from({ length: o.honest }, (_, i) => 'h' + i), liars = Array.from({ length: o.liars }, (_, i) => 'x' + i)
  const seg: SignerSegment = { from: Number.NEGATIVE_INFINITY, signers: [...honest, ...liars] }, n = seg.signers.length
  const policy: EdgePolicy = { quorum: Math.floor((n + o.reckoned) / 2) + 1, equivocators: o.reckoned, slackMs: SLACK, ...(o.stepMs === undefined ? {} : { stepMs: o.stepMs }) }
  const end = closesAfterMs(policy, seg)
  const clock = honest.map(() => Math.floor(rnd() * SKEW)), phase = honest.map(() => Math.floor(rnd() * TICK))
  // The author shows it to some around the end of the window, to others never
  const seen = honest.map(() => rnd() < 0.5 ? SLACK - 8 + Math.floor(rnd() * 16) : Number.POSITIVE_INFINITY)
  const known = honest.map(() => new Set<string>()), listedAt = honest.map((): number | null => null)
  const post: { readonly at: number; readonly to: number; readonly who: readonly string[] }[] = []
  for (const x of liars) for (let to = 0; to < honest.length; to++) if (rnd() < 0.5) post.push({ at: SLACK - 10 + Math.floor(rnd() * (end - SLACK + 20)), to, who: [x] })
  const chains: Word[][] = honest.map(() => []), done = honest.map(() => false)
  for (let now = SLACK - 20; done.some(d => !d); now++) {
    for (const p of post) if (p.at === now) { for (const w of p.who) known[p.to]!.add(w); seen[p.to] = Math.min(seen[p.to]!, now) }
    honest.forEach((me, i) => {
      if (done[i] || (now + phase[i]!) % TICK !== 0) return
      const atMs = now + clock[i]!
      const lists = listedAt[i] === null && seen[i]! <= now && mayList(policy, seg, me, 0, atMs, known[i]!)
      if (lists) {
        listedAt[i] = atMs
        known[i]!.add(me)
        for (let to = 0; to < honest.length; to++) if (to !== i) post.push({ at: now + 1 + Math.floor(rnd() * (o.late ? 200 : DELAY)), to, who: [...known[i]!] })
      }
      chains[i]!.push({ signer: me, atMs, lists })
      if (atMs >= end) done[i] = true
    })
  }
  return Array.from({ length: 4 }, () => {
    const book = new AnchorChains()
    const show = (words: readonly Word[]) => words.forEach((w, seq) => book.absorb({ kind: 'statement', signer: w.signer, seq, atMs: w.atMs, covers: w.lists ? [[id(1), 0]] as AnchorCover[] : [] }))
    chains.forEach(show)
    for (const x of liars) if (rnd() < 0.9) show([{ signer: x, atMs: SLACK - 1, lists: rnd() < 0.5 }, { signer: x, atMs: end + 1, lists: false }])
    return decideDomain({ book, policy, facts: [{ id: id(1), aliases: [id(1)], t: 0 }], segments: [seg], signersKnownThrough: Number.POSITIVE_INFINITY }).decisions.get(id(1))!
  })
}
const RUNS = 3_000
const tally = (o: Setting) => {
  let undecided = 0, two = 0, accepted = 0
  for (let seed = 1; seed <= RUNS; seed++) {
    const seen = new Set(run(seed, o))
    if (seen.has('undecided')) undecided++
    if (seen.has('accepted') && seen.has('refused')) two++
    if (seen.has('accepted')) accepted++
  }
  return { undecided, two, accepted }
}

describe('the edge of a window', () => {
  // Word takes at most 10, clocks differ by at most 3, and a signer waits at most 3 to sign
  const STEP = 17
  it.each([{ honest: 3, liars: 1, reckoned: 1 }, { honest: 5, liars: 2, reckoned: 2 }, { honest: 9, liars: 1, reckoned: 1 }])('decides every fact, the same for everybody: $honest honest, $liars lying', o => {
    const r = tally({ ...o, stepMs: STEP })
    expect(r).toMatchObject({ undecided: 0, two: 0 })
    // Both results come about, or the runs show nothing
    expect(r.accepted).toBeGreaterThan(RUNS / 20)
    expect(r.accepted).toBeLessThan(RUNS)
  })
  it('leaves facts undecided without the steps, never two results', () => {
    const r = tally({ honest: 5, liars: 2, reckoned: 2 })
    expect(r.two).toBe(0)
    expect(r.undecided).toBeGreaterThan(RUNS / 20)
  })
  it('never gives two results when messages are later than a step', () => {
    expect(tally({ honest: 5, liars: 2, reckoned: 2, stepMs: STEP, late: true }).two).toBe(0)
  })

  it('needs one listing more in each step, and never more than in the last', () => {
    const seg: SignerSegment = { from: 0, signers: ['a', 'b', 'c', 'd', 'e', 'f', 'g'] }, policy: EdgePolicy = { quorum: 5, equivocators: 2, slackMs: 100, stepMs: 10 }
    expect(closesAfterMs(policy, seg)).toBe(130)
    expect([1_100, 1_101, 1_110, 1_111, 1_130, 9_000].map(at => listersNeeded(policy, seg, 1_000, at))).toEqual([0, 1, 1, 2, 3, 3])
    expect(mayList(policy, seg, 'a', 1_000, 1_115, ['a', 'b'])).toBe(false)
    expect(mayList(policy, seg, 'a', 1_000, 1_115, ['b', 'c'])).toBe(true)
    expect(mayList(policy, seg, 'a', 1_000, 1_115, ['b', 'stranger'])).toBe(false)
    expect(closesAfterMs(policy, { from: 0, signers: ['a'] })).toBe(100)
  })
  it('counts liars by head, not by weight', () => {
    const seg: SignerSegment = { from: 0, signers: ['a', 'b', 'c', 'd'], weights: [1, 1, 5, 6] }
    expect(mostLiars({ quorum: 9, equivocators: 4 }, seg)).toBe(2)
    expect(mostLiars({ quorum: 9, equivocators: 7 }, seg)).toBe(3)
  })

  it('keeps a listing of a signer that shows another chain', () => {
    const liar = createLogIdentity(), logId = id(7), book = new AnchorBook(logId, 'd'), key = { publicKey: liar.publicKey, signingSeed: liar.signingSeed }
    const sign = (atMs: number, covers: AnchorCover[]) => signAnchorStatement(key, { logId, domain: 'd', seq: 0, prev: null, atMs, covers })
    expect(book.add(sign(5, []))).toBe('added')
    const listing = sign(6, [[id(1), 0]])
    expect(book.add(listing)).toBe('equivocation')
    expect(book.listedBy(liar.publicKeyHex, [id(1)])).toBe(false)
    expect([...book.listers(id(1))]).toEqual([[liar.publicKeyHex, listing]])
    book.forgetListers([id(1)])
    expect(book.listers(id(1)).size).toBe(0)
  })
})
