import { describe, expect, it } from 'vitest'
import { AnchorBook, AnchorChains, decideDomain, mostLiars, signAnchorStatement, type AnchorCover, type FactDecision, type SignerSegment } from './log-anchors.js'
import { createLogIdentity } from './log-session-identity.js'
import { closesThrough, listersNeeded, mayList, nextRounds } from './window-rounds.js'

const id = (n: number) => n.toString(16).padStart(64, '0')
const random = (seed: number) => () => { seed = (Math.imul(seed ^ (seed >>> 15), 0x2c1b3c6d) + 0x9e3779b9) | 0; return ((seed ^ (seed >>> 13)) >>> 0) / 2 ** 32 }

interface Setting {
  readonly honest: number
  readonly liars: number
  /** Signers that never say anything. */
  readonly gone?: number
  readonly reckoned: number
  /** Word takes up to so long. */
  readonly delay?: number
  /** Each pair of signers loses its connection at some time, for longer than all rounds together. */
  readonly breaks?: boolean
  /** Wrong: a signer goes on without having heard the others. */
  readonly alone?: boolean
}
const END = 100, ROUND = 14

/**
 * One fact whose window ends at 100 and that reaches the signers around then, some of them never. Honest
 * signers go by the rounds and hand on every listing they know; the liars show a listing when and to
 * whom they like, and say they are in any round. Four people then look: each holds the honest chains,
 * and of every liar the chain it was shown.
 */
function run(seed: number, o: Setting): FactDecision[] {
  const rnd = random(seed), names = (n: number, p: string) => Array.from({ length: n }, (_, i) => p + i)
  const honest = names(o.honest, 'h'), liars = names(o.liars, 'x'), signers = [...honest, ...liars, ...names(o.gone ?? 0, 'z')]
  const seg: SignerSegment = { from: Number.NEGATIVE_INFINITY, signers }, n = signers.length
  const policy = { quorum: Math.floor((n + o.reckoned) / 2) + 1, equivocators: o.reckoned }
  const clock = honest.map(() => Math.floor(rnd() * 4)), delay = o.delay ?? 10
  const seen = honest.map(() => rnd() < 0.4 ? END - 10 + Math.floor(rnd() * 25) : Number.POSITIVE_INFINITY)
  const known = honest.map(() => new Set<string>()), heard = honest.map(() => new Map<string, readonly number[]>())
  const reached = honest.map((): readonly number[] => []), started = honest.map(() => 0), lists = honest.map(() => false), closed = honest.map(() => false)
  const down = new Map<string, readonly [number, number]>()
  if (o.breaks) for (let a = 0; a < o.honest; a++) for (let b = a + 1; b < o.honest; b++) { const from = END - 40 + Math.floor(rnd() * 60); down.set(`${a}-${b}`, [from, from + Math.floor(rnd() * 500)]) }
  interface Letter { readonly at: number; readonly to: number; readonly who: readonly string[]; readonly from: string; readonly said: readonly number[] }
  const post = new Map<number, Letter[]>()
  const send = (l: Letter) => { const due = post.get(l.at); if (due === undefined) post.set(l.at, [l]); else due.push(l) }
  for (const x of liars) for (let to = 0; to < o.honest; to++) if (rnd() < 0.7) send({ at: END - 10 + Math.floor(rnd() * 120), to, who: rnd() < 0.7 ? [x] : [], from: x, said: Array.from({ length: 1 + Math.floor(rnd() * 40) }, () => END + Math.floor(rnd() * 20)) })
  for (let now = END - 45; closed.includes(false) && now < 4_000; now++) {
    const letters = post.get(now) ?? []
    for (const p of letters) {
      for (const w of p.who) known[p.to]!.add(w)
      if (p.who.length > 0) seen[p.to] = Math.min(seen[p.to]!, now)
      if (p.said.length > (heard[p.to]!.get(p.from)?.length ?? 0)) heard[p.to]!.set(p.from, p.said)
    }
    honest.forEach((me, i) => {
      const nowMs = now + clock[i]!
      // Nothing can have changed for it
      if (reached[i]!.length > 0 && nowMs < started[i]! + ROUND && !letters.some(p => p.to === i)) return
      const to = nextRounds({ policy: o.alone ? { quorum: 1, equivocators: 0 } : policy, segment: seg, me, reached: reached[i]!, startedMs: started[i]!, nowMs, roundMs: ROUND, leadMs: 5, heard: heard[i]! })
      if (to.length === 0) return
      reached[i] = [...reached[i]!, ...to]
      started[i] = nowMs
      if (!closed[i] && !lists[i] && seen[i]! <= now && mayList(seg, me, reached[i], END, known[i]!)) { lists[i] = true; known[i]!.add(me) }
      if (closesThrough(policy, seg, reached[i]) >= END) closed[i] = true
      honest.forEach((_, j) => {
        if (j === i) return
        const off = down.get(i < j ? `${i}-${j}` : `${j}-${i}`), sent = off !== undefined && now >= off[0] && now < off[1] ? off[1] : now
        send({ at: sent + 1 + Math.floor(rnd() * delay), to: j, who: [...known[i]!], from: me, said: reached[i]! })
      })
    })
  }
  return Array.from({ length: 4 }, () => {
    const book = new AnchorChains()
    const show = (signer: string, listed: boolean) => book.absorb({ kind: 'statement', signer, seq: 0, atMs: END, covers: listed ? [[id(1), 0]] as AnchorCover[] : [] })
    honest.forEach((me, i) => { if (closed[i] || lists[i]) show(me, lists[i]!) })
    for (const x of liars) if (rnd() < 0.9) show(x, rnd() < 0.5)
    return decideDomain({ book, policy: { ...policy, slackMs: END }, facts: [{ id: id(1), aliases: [id(1)], t: 0 }], segments: [seg], signersKnownThrough: Number.POSITIVE_INFINITY }).decisions.get(id(1))!
  })
}
const RUNS = 1_500
const tally = async (o: Setting, runs = RUNS) => {
  let undecided = 0, two = 0, accepted = 0
  for (let seed = 1; seed <= runs; seed++) {
    // Lets the test runner speak in between
    if (seed % 50 === 0) await new Promise(resolve => setImmediate(resolve))
    const seen = new Set(run(seed, o))
    if (seen.has('undecided')) undecided++
    if (seen.has('accepted') && seen.has('refused')) two++
    if (seen.has('accepted')) accepted++
  }
  return { undecided, two, accepted }
}

describe('closing a window in rounds', () => {
  it.each<Setting>([{ honest: 3, liars: 1, reckoned: 1 }, { honest: 5, liars: 2, reckoned: 2 }, { honest: 7, liars: 1, reckoned: 1 }])('decides every fact, the same for everybody: $honest honest, $liars lying', async o => {
    const r = await tally(o)
    expect(r).toMatchObject({ undecided: 0, two: 0 })
    // Both results come about, or the runs show nothing
    expect(r.accepted).toBeGreaterThan(RUNS / 20)
    expect(r.accepted).toBeLessThan(RUNS)
  })
  it.each<Setting>([
    { honest: 2, gone: 1, liars: 0, reckoned: 0 }, { honest: 3, gone: 1, liars: 0, reckoned: 0 }, { honest: 3, gone: 1, liars: 0, reckoned: 1 }, { honest: 5, gone: 2, liars: 0, reckoned: 2 },
  ])('gets over broken connections with just enough signers left: $honest there, $gone gone, $reckoned reckoned with', async o => {
    expect(await tally({ ...o, breaks: true }, 500)).toMatchObject({ undecided: 0, two: 0 })
  })
  it('leaves facts undecided if signers go on without hearing each other', async () => {
    const r = await tally({ honest: 2, gone: 1, liars: 0, reckoned: 0, breaks: true, alone: true }, 500)
    expect(r.undecided).toBeGreaterThan(25)
  })
  it('never gives two results, however late messages are and whatever breaks', async () => {
    expect((await tally({ honest: 5, liars: 2, reckoned: 2, delay: 120, breaks: true }, 500)).two).toBe(0)
  })

  it('needs one listing more every two rounds after the window, and closes after the last', () => {
    const seg: SignerSegment = { from: 0, signers: ['a', 'b', 'c', 'd'] }, policy = { quorum: 3, equivocators: 1 }
    const reached = [90, 101, 110, 120, 130]
    expect([1, 2, 3, 4, 5].map(n => listersNeeded(reached.slice(0, n), 100))).toEqual([0, 1, 1, 2, 2])
    expect(closesThrough(policy, seg, reached.slice(0, 4))).toBe(90)
    expect(closesThrough(policy, seg, reached)).toBe(101)
    expect(mayList(seg, 'a', reached, 100, ['a', 'b'])).toBe(false)
    expect(mayList(seg, 'a', reached, 100, ['b', 'c'])).toBe(true)
    expect(mayList(seg, 'a', reached, 100, ['b', 'stranger'])).toBe(false)
    expect(closesThrough(policy, { from: 0, signers: ['a'] }, [90, 101])).toBe(101)
  })
  it('goes to its present clock in one round after days of quiet', () => {
    const base = { policy: { quorum: 2, equivocators: 0 }, segment: { from: 0, signers: ['a', 'b', 'c'] }, me: 'a', reached: [1_000], startedMs: 1_000, nowMs: 9_000_000, roundMs: 14, leadMs: 5 }
    expect(nextRounds({ ...base, heard: new Map() })).toEqual([])
    expect(nextRounds({ ...base, heard: new Map([['b', [1_002]]]) })).toEqual([9_000_000])
    expect(nextRounds({ ...base, heard: new Map([['b', [9_000_004]]]) })).toEqual([9_000_004])
    expect(nextRounds({ ...base, heard: new Map([['b', [9_999_999]]]) })).toEqual([9_000_000])
  })
  it('enters the round of the others after being away, whatever a liar says of those it missed', () => {
    const rounds = (offset: number, n = 500) => Array.from({ length: n }, (_, k) => 1_000 + 20 * k + offset)
    const base = { policy: { quorum: 3, equivocators: 1 }, segment: { from: 0, signers: ['a', 'b', 'c', 'x'] }, me: 'a', reached: [1_000, 1_020], startedMs: 1_020, nowMs: 11_000, roundMs: 14, leadMs: 5 }
    for (const lie of [-900, 0, 900]) {
      const got = nextRounds({ ...base, heard: new Map([['b', rounds(1)], ['c', rounds(3)], ['x', rounds(lie, 900)]]) })
      expect(got).toHaveLength(498)
      got.forEach((t, k) => { expect(t).toBeGreaterThanOrEqual(1_000 + 20 * (k + 2)); expect(t).toBeLessThanOrEqual(1_000 + 20 * (k + 2) + 3) })
    }
    // One other alone leads nowhere
    expect(nextRounds({ ...base, heard: new Map([['x', rounds(0, 900)]]) })).toEqual([])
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
