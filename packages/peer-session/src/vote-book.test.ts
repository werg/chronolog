import { bytesToHex, hexToBytes, NO_STEP, sha256Sync, utf8, type StepName } from '@chronolog/canonical'
import { voteParts, type EntryPart, type Vote as VoteParts } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { withStops } from './log-anchors.js'
import { decideVotes, VoteChains, type HeldCopy, type Listing, type VoteEvidence, type VoteQuestion } from './vote-decision.js'
import { MAX_LISTED, validVote, VoteBook, voteOf, type Vote } from './vote-book.js'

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
    const fed: VoteEvidence[] = [], book = new VoteBook({ onEvidence: e => fed.push(e) })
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
    const a = history(alice), [v0, v1, v2] = [a.next(10), a.next(20), a.next(30)], back = vote(alice, v1, 15)
    // From the date it went back to
    for (const order of orders([v0, v1, v2, back])) {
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
      const state = (book: VoteBook) => [alice, bob, carol].map(by => [book.tip(by)?.id, book.forks.some(f => f.by === by), [1, 2, 3, 4, 5, 6].map(n => [book.vote(by, id(n), 20), book.vetoesThrough(by, id(n), Number.NEGATIVE_INFINITY), book.vetoesThrough(by, id(n), 20)])])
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
    a.next(100, [], 50); a.next(199, [[id(1), 100]], null); a.next(200, [[id(2), 100]], 100); a.next(201, [], 60); a.next(300, [[id(3), 100], [id(4), 250], [id(5), 299]], 200)
    const book = filled(a.out)
    expect([1, 2, 3, 6].map(n => book.vote(alice, id(n), 100))).toEqual(['accept', 'accept', 'veto', 'veto'])
    // Not closed yet: listed is listed, and not listed says nothing. Another time than the entry's is no listing
    expect([4, 6, 5].map(n => book.vote(alice, id(n), 250))).toEqual(['accept', null, null])
    expect(filled(a.out.slice(0, 4)).closedThrough(alice)).toBe(100)
    expect(book.closedThrough(bob)).toBe(Number.NEGATIVE_INFINITY)
  })

  it('a vote says nothing about what is dated later than itself, not by a millisecond', () => {
    const a = history(alice), X = id(1), H = id(2)
    a.next(100, [[X, 101], [H, null]], 50)
    const at = (book: VoteBook) => [VoteChains.of(book.evidence()), book].map(b => [b.vote(alice, X, 101), b.vote(alice, H, 101), b.vote(alice, H, 100), b.listed().get(X), b.vetoesThrough(alice, H, 101)])
    const once = filled(a.out)
    expect(at(once)).toEqual(Array(2).fill([null, null, 'accept', undefined, 50]))
    // Its own listing counts again once its date allows it, until it has closed that time
    a.next(101, [[X, 101], [H, null]], null)
    expect(at(filled(a.out))).toEqual(Array(2).fill(['accept', 'accept', 'accept', new Set([101]), 50]))
    const late = history(alice)
    late.next(100, [[X, 101], [H, null]], 50); late.next(200, [], 150)
    expect(at(filled(late.out))).toEqual(Array(2).fill(['veto', 'veto', 'accept', undefined, 150]))
  })
})

const orders = <T>(list: readonly T[]): T[][] => list.length < 2 ? [[...list]] : list.flatMap((x, i) => orders([...list.slice(0, i), ...list.slice(i + 1)]).map(rest => [x, ...rest]))

describe('listings taken over from another vote', () => {
  const X = id(1), Y = id(2), T = 30
  it('count as its own once that vote is here; until then it waits whole, and never says no', () => {
    const v = vote(alice, null, 50, [[X, T]], null), w = vote(bob, null, 60, [[Y, T]], T + 20, [v]), w2 = vote(bob, w, 70, [[id(3), T], [id(4), T + 39]], T + 30)
    for (const order of orders([v, w, w2])) {
      const book = new VoteBook()
      for (const next of order) {
        book.add(next)
        expect(book.vote(bob, X, T)).not.toBe('veto')
        if (!order.slice(0, order.indexOf(next) + 1).includes(v)) expect([book.closedThrough(bob), book.vote(bob, Y, T)]).toEqual([Number.NEGATIVE_INFINITY, null])
      }
      expect([X, Y, id(3), id(4)].map((i, n) => book.vote(bob, i, n === 3 ? T + 39 : T))).toEqual(['accept', 'accept', 'veto', 'accept'])
      expect(book.closedThrough(bob)).toBe(T + 30)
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
})

describe('a book that starts at a cut', () => {
  it('needs of each voter the last vote dated up to it, those that prove a lie and those that later ones name', () => {
    const [a, b, c] = [history(alice), history(bob), history(carol)]
    const [, a2, a3] = [a.next(10), a.next(30), a.next(60)], [b1] = [b.next(20, [[id(1), 5]]), b.next(40)], [c1, c2] = [c.next(15), c.next(35)]
    c.next(55, [], null, [b1])
    const rival = vote(carol, c1, 36), all = [...a.out, ...b.out, ...c.out, rival], whole = filled(all)
    expect(whole.startAt(50)).toEqual([a2.id, b1.id, b.out[1]!.id, c2.id, rival.id].sort())
    // A book that started itself names the same to the next one
    const votes = new Map(all.map(v => [v.id, v])), later = all.filter(v => v.atMs > 50), given = whole.startAt(50).map(i => votes.get(i)!)
    for (const order of [[...given, ...later], [...later, ...given]]) {
      const begun = filled(order, new VoteBook({ from: 50 }))
      // Bob's last vote before the cut is where Bob goes on
      expect([begun.tip(alice), begun.tip(bob), begun.tip(carol), begun.forks.map(f => f.by)]).toEqual([a3, b.out[1], undefined, [carol]])
      expect([begun.newestClosed(), begun.closedThrough(bob)]).toEqual([50, Number.NEGATIVE_INFINITY])
      expect(begun.startAt(50)).toEqual(whole.startAt(50))
      expect(begun.wanted()).toEqual([])
    }
  })

  it('misses a vote that was kept back, or given an older one in its place, and says which', () => {
    const a = history(alice), [, v1, v2, v3] = [a.next(10), a.next(20), a.next(60, [], 55), a.next(70, [], 65)]
    for (const given of [[], [a.out[0]!]]) {
      const book = filled([...given, v3, v2], new VoteBook({ from: 50 }))
      expect([book.tip(alice), book.wanted()]).toEqual([given[0], [v1.id]])
      book.add(v1)
      expect([book.tip(alice), book.wanted()]).toEqual([v3, []])
    }
    const named = filled([v1, vote(bob, null, 60, [], null, [a.out[0]!])], new VoteBook({ from: 50 }))
    expect(named.wanted()).toEqual([a.out[0]!.id])
  })

  it('two votes past it that follow different ones from before it, or an older one than there is, are a lie', () => {
    const a = history(alice), [v0, v1, v2] = [a.next(10), a.next(20), a.next(60)]
    for (const lie of [vote(alice, v0, 61), vote(alice, null, 61), vote(alice, v1, 61), vote(alice, v2, 45), vote(alice, v0, 20, [], null)]) for (const order of orders([v0, v1, v2, lie])) {
      expect((filled(order, new VoteBook({ from: 50 })).tip(alice)?.atMs ?? 0) <= 50).toBe(true)
    }
    expect(filled(a.out, new VoteBook({ from: 50 })).tip(alice)).toEqual(v2)
  })

  it('decides everything past it as the whole history does, liars, hidden dates and clocks that differ included (random histories, any cut, any order)', () => {
    const { rand, int, shuffled } = random(0x9e3779b9), voters = [alice, bob, carol, id(0xd)]
    let compared = 0, lies = 0, cuts = 0, spared = 0, ahead = 0
    for (let round = 0; round < 3000; round++) {
      const facts = Array.from({ length: 10 }, (_, i) => ({ n: 100 + i, t: 1 + int(120) })), all: Vote[] = [], own = new Map(voters.map(by => [by, [] as Vote[]]))
      const honest = rand() < 0.6
      for (let k = 0, at = 1 + int(10); k < 24; k++, at += 1 + int(8)) {
        const by = voters[int(4)]!, mine = own.get(by)!, before = mine.length === 0 ? null : honest || rand() < 0.9 ? mine.at(-1)! : mine[int(mine.length)]!
        // Each voter's clock differs from the others'
        const date = Math.max(1, before === null ? 1 : before.atMs + 1, at + voters.indexOf(by) * 3), dated = honest || rand() < 0.95 ? date : 1 + int(date)
        const lists = new Map<string, number | null>()
        for (const f of facts) if (rand() < 0.25) { const r = rand(); lists.set(id(f.n), r < 0.85 ? f.t : r < 0.95 ? null : 1 + int(120)) }
        ahead += [...lists.values()].filter(t => t !== null && t > dated).length
        // Nobody names a vote that its own chain would wait for in vain
        const v = vote(by, before, dated, [...lists], rand() < 0.2 ? null : undefined, all.filter(() => rand() < 0.04))
        if (all.some(w => w.id === v.id)) continue
        mine.push(v)
        all.push(v)
      }
      const F = 10 + int(100), whole = filled(shuffled(all)), votes = new Map(all.map(v => [v.id, v])), needed = whole.startAt(F)
      const begun = filled(shuffled([...needed.map(i => votes.get(i)!), ...all.filter(v => v.atMs > F)]), new VoteBook({ from: F }))
      spared += all.filter(v => v.atMs <= F).length - needed.length
      lies += whole.forks.length
      expect(begun.wanted()).toEqual([])
      const past = facts.filter(f => f.t > F).map(f => fact(f.n, f.t))
      for (const by of voters) {
        expect(Math.max(begun.closedThrough(by), F)).toBe(Math.max(whole.closedThrough(by), F))
        for (const f of past) { compared++; expect(begun.vote(by, f.id, f.t)).toBe(whole.vote(by, f.id, f.t)) }
      }
      // A few past the cut are held by nobody here. What is dated up to it is held in the one book, and asked for in the other where a listing hides its date
      const held = past.filter(() => rand() < 0.9), old = new Set(facts.filter(f => f.t <= F).map(f => id(f.n)))
      const input = { policy: { quorum: 'majority', equivocators: null } as const, segments: one(voters), signersKnownThrough: Number.POSITIVE_INFINITY, floor: F, facts: held, decidedElsewhere: old }
      const r = decide({ ...input, votes: whole })
      expect(decide({ ...input, votes: begun })).toEqual(r)
      if ((r.finalThroughMs ?? 0) > F) cuts++
    }
    expect([compared > 50_000, lies > 500, cuts > 500, spared > 5_000, ahead > 1_000]).toEqual(Array(5).fill(true))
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
