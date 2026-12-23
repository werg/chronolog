import { bytesToHex, hexToBytes, NO_STEP, sha256Sync, utf8, type StepName } from '@chronolog/canonical'
import { voteParts, type EntryPart, type Vote as VoteParts } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { withStops } from './log-anchors.js'
import { decideVotes, VoteChains, type HeldCopy, type Listing, type VoteEvidence, type VoteQuestion } from './vote-decision.js'
import { MAX_LISTED, provesLie, settledVotesAt, validVote, validVoteHeads, VoteBook, voteHeadsAt, voteOf, type Vote, type VoteHead } from './vote-book.js'

const id = (n: number) => n.toString(16).padStart(64, '0')
const [alice, bob, carol] = [id(0xa), id(0xb), id(0xc)]
/** Voters here close `SLACK` before their own time, as one that signs by the clock does. */
const SLACK = 10
const idOf = (v: Omit<Vote, 'id'>) => bytesToHex(sha256Sync(utf8(JSON.stringify([v.by, v.after, v.atMs, v.under, v.lists, v.also, v.closed, v.root]))))
const vote = (by: string, after: Vote | null, atMs: number, lists: readonly Listing[] = [], closed: number | null = atMs < SLACK ? null : atMs - SLACK, also: readonly Vote[] = [], more: Partial<Pick<Vote, 'under' | 'root'>> = {}): Vote => {
  const v = { by, after: after?.id ?? null, atMs, lists: [...lists].sort((a, b) => (a[0] < b[0] ? -1 : 1)), also: also.map(a => a.id).sort(), closed, under: NO_STEP, root: null, ...more }
  return { id: idOf(v), ...v }
}
/** A voter's history, vote by vote. */
function history(by: string) {
  const out: Vote[] = []
  return { out, next: (atMs: number, lists?: readonly Listing[], closed?: number | null, also?: readonly Vote[]) => { const v = vote(by, out.at(-1) ?? null, atMs, lists, closed, also); out.push(v); return v } }
}
const headAt = (v: Vote, carried: readonly Listing[] = []): VoteHead => ({ by: v.by, id: v.id, atMs: v.atMs, closed: v.closed, carried })
const filled = (votes: Iterable<Vote>, book = new VoteBook()) => { for (const v of votes) book.add(v); return book }

const fact = (n: number, t: number): HeldCopy => ({ id: id(n), t })
const one = (signers: readonly string[]) => [{ from: Number.NEGATIVE_INFINITY, signers }]
/** Decided over a book, and over the deciding program's state fed what the book says: both alike. */
function decide(q: Omit<VoteQuestion, 'votes'> & { readonly votes: VoteBook }): ReturnType<typeof decideVotes> {
  const r = decideVotes(q)
  expect(decideVotes({ ...q, votes: VoteChains.of(q.votes.evidence()) })).toEqual(r)
  return r
}

function random(seed: number) {
  const rand = () => { seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296 }
  const int = (n: number) => Math.floor(rand() * n)
  return { rand, int, shuffled: <T>(list: readonly T[]): T[] => list.map(x => [rand(), x] as const).sort((a, b) => a[0] - b[0]).map(x => x[1]) }
}

describe('a voter\'s history', () => {
  it('links votes in whatever order they come; two after the same one end it there, with the proof', () => {
    const a = history(alice), [v0, v1, v2] = [a.next(10, [[id(1), 1]]), a.next(20), a.next(30, [[id(2), 25]])]
    const fed: VoteEvidence[] = [], book = new VoteBook(e => fed.push(e))
    expect([book.add(v2), book.add(v2), book.add(v0)]).toEqual(['waiting', 'known', 'added'])
    expect(book.tip(alice)?.atMs).toBe(10)
    expect([book.add(v1), book.add(v1)]).toEqual(['added', 'known'])
    expect(book.tip(alice)).toEqual(v2)
    expect(book.listedBy(alice, id(2))).toBe(true)
    const other = vote(alice, v0, 21, [[id(3), 15]])
    expect(book.add(other)).toBe('fork')
    expect(book.forks).toEqual([{ by: alice, a: v1, b: other }])
    expect(book.tip(alice)?.atMs).toBe(10)
    expect(book.listedBy(alice, id(2))).toBe(false)
    // Nobody else's history is touched, and an empty one says nothing
    expect(book.add(vote(bob, null, 5))).toBe('added')
    expect(book.closedThrough(carol)).toBe(Number.NEGATIVE_INFINITY)
    expect(VoteChains.of(fed).chain(alice)).toEqual(VoteChains.of(book.evidence()).chain(alice))
  })

  it('a vote dated no later than the one it follows ends the history too, also when an honest one follows the same vote', () => {
    const a = history(alice), [v0, v1] = [a.next(10), a.next(20)], back = vote(alice, v0, 10)
    for (const order of [[v0, back, v1], [v0, v1, back], [back, v1, v0], [v1, back, v0]]) {
      const book = filled(order)
      expect(book.tip(alice)).toEqual(v0)
      expect(book.forks[0]!.by).toBe(alice)
    }
  })

  it('every order of arrival ends in the same votes, lies included', () => {
    const { rand, int, shuffled } = random(7)
    let lied = 0
    for (let round = 0; round < 400; round++) {
      const votes: Vote[] = []
      for (const by of [alice, bob]) {
        const own: Vote[] = []
        for (let i = 0; i < 8; i++) {
          const honest = rand() < 0.85, before = own.length === 0 ? null : honest ? own.at(-1)! : own[int(own.length)]!
          own.push(vote(by, before, (before?.atMs ?? 0) + (rand() < 0.95 ? 1 + int(9) : -int(3)) + (before === null ? 5 : 0), rand() < 0.5 ? [[id(1 + int(6)), rand() < 0.8 ? int(40) : null]] : []))
        }
        votes.push(...own)
      }
      // Some also take over what another voter lists, or name a vote nobody sees
      const c = history(carol)
      for (let i = 0; i < 6; i++) c.next(8 * (i + 1), rand() < 0.3 ? [[id(1 + int(6)), int(40)]] : [], undefined, rand() < 0.03 ? [vote(alice, null, 1)] : rand() < 0.5 ? [votes[int(votes.length)]!] : [])
      votes.push(...c.out)
      const state = (book: VoteBook) => [alice, bob, carol].map(by => [book.tip(by)?.id, book.forks.some(f => f.by === by), [1, 2, 3, 4, 5, 6].map(n => [book.vote(by, id(n), 20), book.vetoesThrough(by, id(n))])])
      const wanted = filled(votes)
      if (wanted.forks.length > 0) lied++
      for (let k = 0; k < 4; k++) expect(state(filled(shuffled(votes)))).toEqual(state(wanted))
      // Some come without a signature, some of those again with one: what no signature stands for might as well not be there
      const signed = new Set(votes.filter(() => rand() < 0.5)), stands = new Set(signed)
      for (const v of signed) for (let w = votes.find(x => x.id === v.after); w !== undefined; w = votes.find(x => x.id === w.after)) stands.add(w)
      const only = state(filled(votes.filter(v => stands.has(v))))
      for (let k = 0; k < 4; k++) {
        const book = new VoteBook()
        for (const [v, right] of shuffled([...votes.filter(v => !signed.has(v) || rand() < 0.3).map(v => [v, false] as const), ...[...signed].map(v => [v, true] as const)])) book.add(v, right)
        expect(state(book)).toEqual(only)
      }
    }
    expect(lied).toBeGreaterThan(50)
  })

  it('a signature stands for every vote before it, in whatever order they come; without one a vote says nothing', () => {
    const a = history(alice), [v0, v1, v2] = [a.next(10, [[id(1), 5]]), a.next(20, [[id(2), 15]], 15), a.next(30, [], 25)]
    const says = (book: VoteBook) => [book.tip(alice)?.id, book.closedThrough(alice), book.listedBy(alice, id(1)), book.listedBy(alice, id(2))]
    for (const order of orders([v0, v1])) {
      const book = new VoteBook()
      for (const v of order) expect(book.add(v, false)).toBe('unsigned')
      expect(says(book)).toEqual([undefined, Number.NEGATIVE_INFINITY, false, false])
      // Nor does a second history without a signature end the first
      expect(book.add(vote(alice, null, 11), false)).toBe('unsigned')
      expect(book.add(v2)).toBe('added')
      expect([says(book), book.forks]).toEqual([[v2.id, 25, true, true], []])
    }
    for (const order of orders([v0, v1])) {
      const book = filled([v2])
      for (const v of order) book.add(v, false)
      expect(says(book)).toEqual([v2.id, 25, true, true])
    }
    // Somebody else's vote after it does not stand for it, and its own signature does, also when it comes later
    const book = new VoteBook()
    book.add(v0, false)
    book.add(vote(bob, v0, 40))
    book.add(vote(bob, null, 41, [], null, [v0]))
    expect([says(book)[0], book.tip(bob)]).toEqual([undefined, undefined])
    expect(book.add(v0)).toBe('added')
    expect([says(book)[0], book.tip(bob)?.atMs]).toEqual([v0.id, 41])
  })

  it('refuses what is not a vote', () => {
    const good = vote(alice, null, 10, [[id(1), 5], [id(2), null]])
    expect(validVote(good)).toBe(true)
    const bad: Partial<Record<keyof Vote, unknown>>[] = [
      { id: 'x' }, { by: 7 }, { after: 'x' }, { after: good.id }, { atMs: -1 }, { atMs: 1.5 }, { atMs: 1e15 }, { closed: -1 }, { closed: undefined }, { lists: null }, { lists: [[id(2), 1], [id(1), 1]] }, { lists: [[id(1), 1], [id(1), 1]] },
      { lists: [[id(1), -1]] }, { lists: [[id(1)]] }, { also: undefined }, { also: ['x'] }, { also: [good.id] }, { also: [id(2), id(1)] }, { also: [id(1), id(1)] },
      { under: undefined }, { under: { number: -1, hash: id(1) } }, { under: { number: 1, hash: 'x' } }, { root: undefined }, { root: { through: 5, authority: null, root: id(1) } }, { root: { through: 5, authority: 5, root: 'x' } },
    ]
    for (const b of bad) expect(new VoteBook().add({ ...good, ...b } as Vote)).toBe('invalid')
  })

  it('a listing counts up to the vote that closes the entry\'s time, and not after it; a vote that closes nothing changes nothing', () => {
    const a = history(alice)
    a.next(100, [], 50); a.next(199, [[id(1), 100]], null); a.next(200, [[id(2), 100]], 100); a.next(201, [], 60); a.next(300, [[id(3), 100], [id(4), 250], [id(5), 999]], 200)
    const book = filled(a.out)
    expect([1, 2, 3, 6].map(n => book.vote(alice, id(n), 100))).toEqual(['accept', 'accept', 'veto', 'veto'])
    // Not closed yet: listed is listed, and not listed says nothing. Another time than the entry's is no listing
    expect([4, 6, 5].map(n => book.vote(alice, id(n), 250))).toEqual(['accept', null, null])
    expect(filled(a.out.slice(0, 4)).closedThrough(alice)).toBe(100)
    expect(book.closedThrough(bob)).toBe(Number.NEGATIVE_INFINITY)
  })
})

const orders = <T>(list: readonly T[]): T[][] => list.length < 2 ? [[...list]] : list.flatMap((x, i) => orders([...list.slice(0, i), ...list.slice(i + 1)]).map(rest => [x, ...rest]))

describe('listings taken over from another vote', () => {
  const X = id(1), Y = id(2), T = 100
  it('count as its own once that vote is here; until then it waits whole, and never says no', () => {
    const v = vote(alice, null, 50, [[X, T]], null), w = vote(bob, null, 60, [[Y, T]], T + 50, [v]), w2 = vote(bob, w, 70, [[id(3), T], [id(4), T + 99]], T + 60)
    for (const order of orders([v, w, w2])) {
      const book = new VoteBook()
      for (const next of order) {
        book.add(next)
        expect(book.vote(bob, X, T)).not.toBe('veto')
        if (!order.slice(0, order.indexOf(next) + 1).includes(v)) expect([book.closedThrough(bob), book.vote(bob, Y, T)]).toEqual([Number.NEGATIVE_INFINITY, null])
      }
      expect([X, Y, id(3), id(4)].map((i, n) => book.vote(bob, i, n === 3 ? T + 99 : T))).toEqual(['accept', 'accept', 'veto', 'accept'])
      expect(book.closedThrough(bob)).toBe(T + 60)
      expect(VoteChains.of(book.evidence()).vote(bob, X, T)).toBe('accept')
    }
  })

  it('what a vote closed keeps out what its voter lists later, whether a vote it names is here or not', () => {
    const v = vote(alice, null, 50, [[X, T]], null), w = vote(bob, null, 60, [], T, [v]), w2 = vote(bob, w, 70, [[X, T], [Y, T]], T)
    for (const order of orders([v, w, w2])) {
      const book = new VoteBook()
      for (const next of order) { book.add(next); expect(book.vote(bob, Y, T)).not.toBe('accept') }
      // X came in through the named one
      expect([book.vote(bob, X, T), book.vote(bob, Y, T)]).toEqual(['accept', 'veto'])
    }
  })

  it('only that vote\'s own listings, not what it took over itself', () => {
    const u = vote(alice, null, 40, [[X, T]], null), v = vote(carol, null, 50, [[Y, T]], null, [u]), w = vote(bob, null, 60, [], T, [v])
    for (const order of orders([u, v, w])) {
      const book = filled(order)
      expect([book.vote(carol, X, T), book.vote(bob, X, T), book.vote(bob, Y, T)]).toEqual(['accept', 'veto', 'accept'])
    }
  })

  it('whoever signed the vote named, also somebody who has no say here', () => {
    const v = vote(carol, null, 50, [[X, T]], T), w = vote(bob, null, 60, [], T, [v])
    for (const order of orders([v, w])) {
      const q = { votes: filled(order), policy: { quorum: 'all', equivocators: null }, segments: one([bob]), signersKnownThrough: Number.POSITIVE_INFINITY, facts: [fact(1, T)] } as const
      expect(decide(q)).toMatchObject({ finalThroughMs: T, waitingOn: [bob] })
      expect(decide(q).decisions.get(X)).toBe('accepted')
    }
  })

  it('a second history shows although the first names a vote that never comes', () => {
    const w = vote(bob, null, 60, [[X, T]], T, [vote(alice, null, 1)]), other = vote(bob, null, 61)
    for (const order of [[w, other], [other, w]]) {
      const book = filled(order)
      expect(book.forks).toHaveLength(1)
      expect(book.tip(bob)).toBeUndefined()
    }
  })

  it('with too many of them it says nothing, also when that shows only later', () => {
    const many = (from: number, n: number): Listing[] => Array.from({ length: n }, (_, i) => [id(1_000 + from + i), T])
    const v = vote(alice, null, 50, many(0, MAX_LISTED), null)
    for (const [own, fits] of [[many(0, 1), false], [[], true]] as const) {
      const w = vote(bob, null, 60, own, T, [v])
      for (const order of orders([v, w])) {
        const book = filled(order), first = id(1_000), next = id(1_001)
        expect([book.closedThrough(bob), book.vote(bob, first, T), book.vote(bob, next, T)]).toEqual(fits ? [T, 'accept', 'accept'] : [Number.NEGATIVE_INFINITY, null, null])
        // It has its place, and its voter goes on
        expect(book.add(vote(bob, w, 70, [], T - 1))).toBe('added')
        expect(book.closedThrough(bob)).toBe(fits ? T : T - 1)
      }
    }
  })

  it('a vote from before a head is kept as long as another names it', () => {
    const a = history(alice), v = a.next(50, [[X, T]], null), w = vote(bob, null, 60, [], T, [v]), book = new VoteBook()
    book.startAt(headAt(a.next(400, [], 90)))
    expect(book.add(v)).toBe('known')
    book.settle()
    // It went, so Bob's vote waits until it comes again, and then it stays
    book.add(w)
    expect(book.vote(bob, X, T)).toBeNull()
    book.add(v)
    book.settle()
    expect([book.vote(bob, X, T), book.closedThrough(bob), book.add(v)]).toEqual(['accept', T, 'known'])
  })
})

describe('from a checkpoint', () => {
  it('a history begun at a head links on from it without the vote itself, and takes what is behind as known', () => {
    const a = history(alice), v = [a.next(10, [[id(1), 5]]), a.next(20, [[id(2), 25]]), a.next(30), a.next(40, [[id(3), 35]])] as const
    const begun = (...votes: Vote[]) => { const book = new VoteBook(); expect(book.startAt(headAt(v[2], [[id(2), 25]]))).toBe(true); return filled(votes, book) }
    expect(begun().tip(alice)?.atMs).toBe(30)
    for (const order of [[v[3], v[2]], [v[0], v[2], v[1], v[3]]]) {
      const book = begun(...order)
      expect(book.tip(alice)).toEqual(v[3])
      expect(book.vote(alice, id(2), 25)).toBe('accept')
      expect(book.evidence()[0]).toEqual({ kind: 'vote', by: alice, place: 0, closed: 20, lists: [[id(2), 25]] })
      expect([book.add(v[0]), book.add(v[1]), book.add(v[2]), book.forks.length]).toEqual(['known', 'known', 'known', 0])
    }
    // Two votes after the head, and one dated before it: whatever the order, the head still counts
    const rival = vote(alice, v[2], 41), back = vote(alice, v[3], 25), next = vote(alice, v[3], 50)
    for (const order of [[v[3], rival], [rival, v[3]]]) expect(begun(...order).tip(alice)).toMatchObject({ id: v[2].id })
    const ended = begun()
    expect(ended.addFork({ by: alice, a: v[3], b: back })).toBe(true)
    expect(filled([next], ended).tip(alice)).toEqual(v[3])
    // Shown to have lied before the head, nothing of it counts, and no later checkpoint brings it back
    for (const lie of [{ a: v[2], b: vote(alice, v[1], 45) }, { a: v[1], b: vote(alice, v[1], 20) }, { a: v[0], b: vote(alice, null, 60) }]) {
      const book = begun(v[3])
      expect(book.addFork({ by: alice, ...lie })).toBe(true)
      expect(book.tip(alice)).toBeUndefined()
      expect(book.startAt(headAt(v[3]))).toBe(false)
    }
  })

  it('begins again at a later head with what it holds from there on', () => {
    const a = history(alice)
    for (const at of [10, 20, 30, 40]) a.next(at)
    const late = vote(alice, vote(alice, a.out[3]!, 50), 60), book = filled([...a.out, late])
    expect(book.startAt(headAt(a.out[2]!))).toBe(true)
    expect(book.histories().map(c => c.votes.map(v => v.id))).toEqual([a.out.slice(2).map(v => v.id)])
    book.add(vote(alice, a.out[3]!, 50))
    expect(book.tip(alice)).toEqual(late)
  })

  it('who starts from a checkpoint counts the same as who wrote it, about liars too (random histories)', () => {
    const { rand, int, shuffled } = random(99), voters = [alice, bob, carol], floor = 40
    let lies = 0
    for (let round = 0; round < 500; round++) {
      const dated = Array.from({ length: 12 }, () => 1 + int(80)), votes = voters.flatMap(by => {
        const own: Vote[] = []
        for (let i = 0; i < 10; i++) {
          const before = own.length === 0 ? null : rand() < 0.93 ? own.at(-1)! : own[int(own.length)]!, n = int(12)
          own.push(vote(by, before, (before?.atMs ?? 1) + (rand() < 0.97 ? 1 + int(12) : -int(2)), rand() < 0.6 ? [[id(1 + n), rand() < 0.9 ? dated[n]! : null]] : []))
        }
        return own
      })
      const cut = votes.filter(v => v.atMs <= floor + SLACK), writer = filled(shuffled(cut)), placed = new Map(dated.map((t, n) => [id(1 + n), t]))
      writer.settle()
      const heads = voteHeadsAt(writer, floor, i => placed.get(i)), begun = new VoteBook()
      for (const h of heads) expect(begun.startAt(h)).toBe(true)
      for (const f of writer.forks) expect(begun.addFork(f)).toBe(true)
      expect(begun.forks.map(f => f.by).sort()).toEqual(writer.forks.map(f => f.by).sort())
      lies += writer.forks.length
      // And on from there, whatever comes in whatever order, old votes included
      filled(shuffled(votes), writer)
      filled(shuffled(votes), begun)
      for (const by of voters) {
        const known = writer.forks.find(f => f.by === by)
        // A lie from before a head shows only to who holds what came before it
        if (known !== undefined && !begun.forks.some(f => f.by === by)) continue
        expect(begun.closedThrough(by) > floor ? begun.closedThrough(by) : 0).toBe(writer.closedThrough(by) > floor ? writer.closedThrough(by) : 0)
        for (const [i, t] of placed) if (t > floor) expect(begun.vote(by, i, t)).toBe(writer.vote(by, i, t))
      }
    }
    expect(lies).toBeGreaterThan(50)
  })

  it('needs no vote dated up to the cut, as long as voters name none dated up to what they close', () => {
    // Whoever names an older one makes everybody wait who began later: that one went with the checkpoint
    const run = (keeps: boolean) => {
      const { rand, int, shuffled } = random(0x51ed), voters = [alice, bob, carol]
      let differ = 0, named = 0, past = 0
      for (let round = 0; round < 400; round++) {
        const chains = voters.map(history), all: Vote[] = [], dated = Array.from({ length: 12 }, () => 1 + int(100))
        for (let at = 5; at < 130; at += 1 + int(6)) {
          const h = chains[int(3)]!, before = h.out.at(-1)
          if (before !== undefined && before.atMs >= at) continue
          const closed = Math.max(before?.closed ?? 0, at - SLACK - int(20), 0), also = all.filter(v => v.by !== h.out[0]?.by && (keeps ? v.atMs > closed : true) && rand() < 0.15), n = int(12)
          all.push(h.next(at, dated[n]! > closed && rand() < 0.7 ? [[id(1 + n), dated[n]!]] : [], closed, also))
        }
        const floor = 20 + int(80), placed = new Map(dated.map((t, n) => [id(1 + n), t])), whole = filled(all), begun = new VoteBook()
        for (const h of voteHeadsAt(whole, floor, i => placed.get(i))) begun.startAt(h)
        filled(shuffled(all.filter(v => v.atMs > floor)), begun)
        named += all.filter(v => v.also.length > 0 && v.closed! > floor).length
        for (const by of voters) for (const [i, t] of placed) if (t > floor) { past++; if (begun.vote(by, i, t) !== whole.vote(by, i, t)) differ++ }
      }
      expect([named > 1_000, past > 1_000]).toEqual([true, true])
      return differ
    }
    expect(run(true)).toBe(0)
    expect(run(false)).toBeGreaterThan(50)
  })

  it('names each voter\'s last vote by the cut that counts, with the earlier listings it does not settle', () => {
    const [a, b] = [history(alice), history(bob)]
    a.next(10, [[id(1), 5], [id(2), 40], [id(7), null]]); a.next(60); a.next(70, [[id(2), 55]])
    b.next(70, [[id(2), 55]])
    const placed = new Map([[id(1), 5], [id(2), 55]]), book = filled([...a.out, ...b.out])
    const heads = voteHeadsAt(book, 50, i => placed.get(i))
    expect(heads).toEqual([headAt(a.out[1]!, [[id(2), 40], [id(7), null]])])
    expect(validVoteHeads(heads, 50)).toBe(true)
    // It must not close anything past the cut
    expect(validVoteHeads(heads, 49)).toBe(false)
    for (const bad of [[{ ...heads[0]!, carried: [...heads[0]!.carried].reverse() }], [heads[0], heads[0]], [{ ...heads[0]!, id: undefined }], [null], {}]) expect(validVoteHeads(bad, 50)).toBe(false)
    expect(book.countBetween(0, 50, 10)).toBe(1)
    // One that lied after its first vote
    book.add(vote(alice, a.out[0]!, 61))
    expect(voteHeadsAt(book, 50, i => placed.get(i))).toEqual([headAt(a.out[0]!, [[id(2), 40], [id(7), null]])])
    const [lie] = book.forks
    expect([provesLie(lie!), provesLie({ ...lie!, by: bob }), provesLie({ by: alice, a: a.out[0]!, b: a.out[1]! }), provesLie({ ...lie!, b: lie!.a })]).toEqual([true, false, false, false])
  })

  it('decides every fact past the cut as with the whole history (random histories: skewed, late, hidden, mistimed)', () => {
    const { rand, int, shuffled } = random(0x9e3779b9), voters = [alice, bob, carol], floor = 50
    let compared = 0, carried = 0, cuts = 0, tails = 0
    for (let round = 0; round < 2000; round++) {
      const facts = Array.from({ length: 10 }, (_, i) => ({ n: 100 + i, t: 1 + int(100) }))
      // Some past the cut are listed and held by nobody here
      const unheld = new Set(facts.filter(f => f.t > floor && rand() < 0.1).map(f => f.n))
      const votes = voters.flatMap(by => {
        const h = history(by)
        for (let k = 3 + int(7), at = 1 + int(10); k > 0; k--) {
          at += 1 + int(20)
          const lists = new Map<string, number | null>()
          for (const f of facts) if (rand() < 0.4) { const r = rand(); lists.set(id(f.n), r < 0.9 ? f.t : r < 0.95 ? null : 1 + int(100)) }
          if (rand() < 0.03) lists.set(id(900 + int(5)), rand() < 0.5 ? null : 1 + int(100))
          h.next(at, [...lists], rand() < 0.2 ? null : undefined)
        }
        return h.out
      })
      const all = filled(votes), held = facts.filter(f => !unheld.has(f.n)).map(f => fact(f.n, f.t)), placed = new Map(held.map(f => [f.id, f.t]))
      const heads = voteHeadsAt(all, floor, i => placed.get(i)), from = new VoteBook()
      carried += heads.reduce((n, h) => n + h.carried.length, 0)
      for (const h of heads) from.startAt(h)
      filled(shuffled(votes), from)
      for (const by of voters) {
        expect(from.closedThrough(by)).toBe(all.closedThrough(by))
        for (const f of facts.filter(x => x.t > floor)) expect(from.vote(by, id(f.n), f.t)).toBe(all.vote(by, id(f.n), f.t))
      }
      const input = { policy: { quorum: 'majority', equivocators: null } as const, segments: one(voters), signersKnownThrough: Number.POSITIVE_INFINITY }
      const tail = new Set(settledVotesAt(all, heads, held.filter(f => f.t <= floor)) ?? [])
      const whole = decide({ ...input, votes: all, facts: held }), past = held.filter(f => f.t > floor)
      const begun = decide({ ...input, votes: from, facts: past, floor, decidedElsewhere: tail })
      for (const f of past) { expect(begun.decisions.get(f.id)).toBe(whole.decisions.get(f.id)); compared++ }
      // The cut is compared unless a voter lists a settled fact again past its head, with a hidden or a wrong time, that it could no longer list
      const listsSettled = (named: boolean) => votes.some(v => {
        const head = heads.find(h => h.by === v.by)
        return (head === undefined || v.atMs > head.atMs) && v.lists.some(([i, t]) => (placed.get(i) ?? floor + 1) <= floor && (t === null || t > floor) && tail.has(i) === named)
      })
      if (!listsSettled(false) && whole.finalThroughMs !== null && whole.finalThroughMs >= floor) {
        expect(begun.finalThroughMs).toBe(whole.finalThroughMs)
        cuts++
        if (listsSettled(true)) tails++
      }
    }
    expect(compared).toBeGreaterThan(500)
    expect(carried).toBeGreaterThan(50)
    expect(cuts).toBeGreaterThan(50)
    expect(tails).toBeGreaterThan(10)
  })
})

it('one voter of four that keeps two histories, reckoned with, never makes two replicas decide a fact two ways', () => {
  const voters = [alice, bob, carol, id(0xd)], four = { quorum: 3, equivocators: 1 }
  const honest = voters.slice(1).map(by => { const h = history(by); h.next(50, [[id(1), 40]]); h.next(200); return h.out }).flat()
  const says = [vote(alice, null, 50, [[id(1), 40]]), vote(alice, null, 50)], input = { policy: four, segments: one(voters), signersKnownThrough: Number.POSITIVE_INFINITY, facts: [fact(1, 40)] }
  const told = says.map(first => decide({ ...input, votes: filled([...honest, first, vote(alice, first, 200)]) }).decisions.get(id(1)))
  expect(told).toEqual(['accepted', 'undecided'])
  // Of four, one of whom may lie, all four settle it by themselves. Three need a closing.
  // Once both histories meet, it counts for neither
  expect(filled([...honest, ...says]).forks).toHaveLength(1)
})

it('a stopped voter says nothing from then on, and as many votes are needed as before', () => {
  const voters = Array.from({ length: 6 }, (_, i) => id(0xa0 + i)), T = 60, stop = (n: number, untilMs?: number) => voters.slice(0, n).map(signer => ({ signer, fromMs: 50, ...(untilMs === undefined ? {} : { untilMs }) }))
  /** Everybody lists the facts at 40 and 60 but those in `without`, and closes both times. */
  const outcome = (stops: Parameters<typeof withStops>[1], without: readonly number[] = []) => {
    const votes = voters.flatMap((by, i) => { const h = history(by); h.next(70, without.includes(i) ? [] : [[id(1), 40], [id(2), T]], null); h.next(200, [], 150); return h.out })
    const r = decide({ votes: filled(votes), policy: { quorum: 'majority', equivocators: null }, segments: withStops(one(voters), stops), signersKnownThrough: Number.POSITIVE_INFINITY, facts: [fact(1, 40), fact(2, T)] })
    return [r.decisions.get(id(1)), r.decisions.get(id(2)), r.finalThroughMs, r.waitingOn.includes(voters[0]!)]
  }
  // Everybody is waited for past 150, but nobody who was stopped
  expect(outcome([])).toEqual(['accepted', 'accepted', 150, true])
  // Four of six are needed. Five are left, so one of them may be missing, and two may not
  expect(outcome(stop(1), [5])).toEqual(['accepted', 'accepted', 150, false])
  expect(outcome(stop(1), [4, 5])).toEqual(['accepted', 'undecided', 59, false])
  // Nor is it out: that takes three
  expect(outcome(stop(1), [3, 4, 5])).toEqual(['refused', 'refused', 150, false])
  // With three stopped nothing is decided any more, what was before the stop is, and it goes on when they are back
  expect(outcome(stop(3))).toEqual(['accepted', 'undecided', 59, false])
  expect(outcome(stop(4))).toEqual(['accepted', 'undecided', 49, false])
  expect(outcome(stop(3, T))).toEqual(['accepted', 'accepted', 150, true])
})

it('after a removal nothing is final before the voters until then have closed all of their time', () => {
  // The stolen device counts until 50, and of the four before it one may lie
  const [a, b, c, stolen] = [alice, bob, carol, id(0xd)] as const, before = [a, b, c, stolen], after = [a, b, c]
  const input = { policy: { quorum: 'majority', equivocators: 1 } as const, segments: [{ from: Number.NEGATIVE_INFINITY, signers: before }, { from: 50, signers: after }], signersKnownThrough: Number.POSITIVE_INFINITY, facts: [fact(1, 60)] }
  const says = (closes: number) => after.map(by => { const h = history(by); h.next(100, [[id(1), 60]], 45); h.next(200, [], closes); return h.out }).flat()
  // The three close far past it. That settles their own time, but of the time before it takes all four
  const without = decide({ ...input, votes: filled(says(150)) })
  expect([without.decisions.get(id(1)), without.finalThroughMs]).toEqual(['accepted', null])
  // What settles the old stretch, here a closing of it, lets the rest be final
  expect(decide({ ...input, votes: filled(says(150)), floor: 48 }).finalThroughMs).toBe(48)
  expect(decide({ ...input, votes: filled(says(150)), floor: 49 }).finalThroughMs).toBe(150)
  const alone = history(stolen)
  alone.next(100, [], 49)
  expect(decide({ ...input, votes: filled([...says(150), ...alone.out]) }).finalThroughMs).toBe(150)
})

describe('the roots signers give', () => {
  const [step, rival]: StepName[] = [{ number: 4, hash: id(0x4a) }, { number: 4, hash: id(0x4b) }] as const, R = id(0xf1), Q = id(0xf2), weighing = (...weights: (readonly [string, number])[]) => new Map(weights.map(([by, weight]) => [by, { weight }])), signers = weighing([alice, 1], [bob, 1], [carol, 1])
  const gives = (by: string, through: number | null, root: string, { after = null, under = step, authority = through }: { readonly after?: Vote | null; readonly under?: StepName; readonly authority?: number | null } = {}) =>
    vote(by, after, (after?.atMs ?? 300) + 1, [], null, [], { under, root: { through, authority, root } })
  const latest = (book: VoteBook, enough = 2, under = step) => { const r = book.latestRoot({ under, signers, enough }); return r === null ? null : [r.through, r.root, r.votes.length] }

  it('the latest cut counts that enough of them give the same root, by weight and under one step', () => {
    const a = gives(alice, 100, R), a2 = gives(alice, 200, Q, { after: a }), b = gives(bob, 100, R), c = gives(carol, 200, Q, { authority: 199 })
    for (const order of orders([a, a2, b, c])) {
      const book = filled(order)
      expect([latest(book), latest(book, 1), latest(book, 3)]).toEqual([[100, R, 2], [200, Q, 1], null])
      // Another state of the authority is another root, and so is another step. The name of a step is its number and its hash
      book.add(gives(bob, 200, Q, { after: b, under: rival }))
      expect([latest(book), latest(book, 1, rival)]).toEqual([[100, R, 2], [200, Q, 1]])
      expect(book.latestRoot({ under: step, signers: weighing([alice, 2], [bob, 1]), enough: 2 })).toEqual({ through: 200, authority: 200, root: Q, votes: [a2.id] })
      expect(book.latestRoot({ under: step, signers: new Map(), enough: 1 })).toBeNull()
      // No more votes than it takes, those of the heaviest first
      expect(book.latestRoot({ under: step, signers: weighing([alice, 1], [bob, 5], [carol, 1]), enough: 5 })).toMatchObject({ through: 100, votes: [b.id] })
    }
  })

  it('a root with a cut counts without the votes before it, once somebody signed for it; an early one never does', () => {
    const before = vote(bob, null, 10), b = gives(bob, 100, R, { after: before }), after = vote(bob, b, 400), book = filled([gives(alice, 100, R)])
    expect([book.add(b, false), latest(book)]).toEqual(['unsigned', null])
    expect([book.add(after), latest(book), book.tip(bob)]).toEqual(['waiting', [100, R, 2], undefined])
    const early = filled([gives(alice, null, R), gives(bob, null, R)])
    expect([latest(early), latest(early, 1), early.twoRoots, early.tip(alice)?.root?.root]).toEqual([null, null, [], R])
  })

  it('of a signer that gives one cut two roots under one step neither counts, and its votes show it', () => {
    const a = gives(alice, 100, R), other = gives(alice, 100, Q, { after: a }), later = gives(alice, 200, R, { after: other })
    for (const order of orders([a, other, later])) {
      const book = filled([gives(bob, 100, R), gives(carol, 100, R), gives(bob, 200, R, { after: gives(bob, 100, R) }), ...order])
      expect(latest(book)).toEqual([200, R, 2])
      expect(latest(book, 3)).toBeNull()
      expect(book.twoRoots.map(t => [t.by, [t.a, t.b].sort()])).toEqual([[alice, [a.id, other.id].sort()]])
      // What it lists goes on counting, and a lie in its history takes no root away
      expect([book.tip(alice)?.id, book.forks]).toEqual([later.id, []])
      book.add(vote(bob, null, 5))
      expect(latest(book)).toEqual([200, R, 2])
    }
    // Under two steps, for two states of the authority and once more it is no lie
    const book = filled([a, gives(alice, 100, Q, { under: rival }), gives(alice, 100, Q, { authority: 99 }), gives(alice, 100, R, { after: a })])
    expect([book.twoRoots, latest(book, 1), latest(book, 1, rival)]).toEqual([[], [100, R, 1], [100, Q, 1]])
  })

  it('a signer counts until its right ends, by the date of its vote and by the cut', () => {
    const a = gives(alice, 100, R), again = gives(alice, 100, R, { after: a }), book = filled([again, a, gives(bob, 100, R), gives(carol, 100, R)])
    const by = (untilMs: number, enough = 3) => book.latestRoot({ under: step, signers: new Map([[alice, { weight: 5, untilMs }], [bob, { weight: 1 }], [carol, { weight: 2 }]]), enough })?.votes.length ?? null
    // Its first vote with that root is dated 301, and without it the two others are still enough
    expect([by(302), by(301), by(302, 6), by(301, 6)]).toEqual([1, 2, 2, null])
    const late = filled([gives(alice, 400, R)])
    expect([400, 401].map(untilMs => late.latestRoot({ under: step, signers: new Map([[alice, { weight: 1, untilMs }]]), enough: 1 })?.through ?? null)).toEqual([null, 400])
  })

  it('goes on under a later step, and forgets what a device no longer needs', () => {
    const a = gives(alice, 100, R), a2 = gives(alice, 200, R, { after: a, under: { number: 3, hash: id(0x3a) } }), book = filled([a, a2, gives(bob, 100, R)])
    expect([book.tip(alice)?.id, latest(book)]).toEqual([a2.id, [100, R, 2]])
    book.forgetRoots(100)
    expect(latest(book)).toEqual([100, R, 2])
    book.forgetRoots(101)
    expect([latest(book), latest(book, 1, { number: 3, hash: id(0x3a) })]).toEqual([null, [200, R, 1]])
  })
})

describe('an entry as a vote', () => {
  const bytes = hexToBytes, head = { log: bytes(id(9)), domain: 'votes/notes', by: bytes(alice), at: 200 }, entry = (parts: readonly EntryPart[], at: number | null = 200) => voteOf({ id: bytes(id(0xe)), head: { ...head, at }, parts })
  const said: Partial<VoteParts> = { under: { number: 2, hash: id(0x2a) }, list: [{ copy: bytes(id(3)), at: 5 }, { copy: bytes(id(1)), at: 9 }, { copy: bytes(id(2)), at: null }], also: [bytes(id(7)), bytes(id(8))], closed: 150, root: { through: 140, authority: 130, root: bytes(id(0xf)) } }
  const parts = voteParts(said)

  it('says what its parts do', () => {
    const v = entry([['after', bytes(id(6))], ...parts])
    expect(v).toEqual({ id: id(0xe), by: alice, after: id(6), atMs: 200, under: said.under, lists: [[id(1), 9], [id(2), null], [id(3), 5]], also: [id(7), id(8)], closed: 150, root: { through: 140, authority: 130, root: id(0xf) } })
    expect(validVote(v!)).toBe(true)
    expect(entry([], null)).toBeNull()
  })

  it('with one wrong part it only keeps its place, but a root with a cut counts', () => {
    const wrong = entry([...parts, ['seen', []]])!, empty = { lists: [], also: [], closed: null }
    expect(wrong).toMatchObject({ ...empty, after: null, under: said.under, root: { through: 140, root: id(0xf) } })
    expect(entry([...voteParts({ ...said, root: { through: null, authority: 130, root: bytes(id(0xf)) } }), ['seen', []]])).toMatchObject({ ...empty, root: null })
    // Without the step nobody can tell what the root is under
    expect(entry(parts.filter(([name]) => name !== 'under'))).toMatchObject({ ...empty, under: NO_STEP, root: null })
    const book = new VoteBook()
    expect([book.add(wrong), book.add(vote(alice, wrong, 201, [], 190)), book.closedThrough(alice)]).toEqual(['added', 'added', 190])
  })
})
