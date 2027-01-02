import { describe, expect, it } from 'vitest'
import { resolveSettlement } from './log-anchors.js'
import { mayLie, voteWeights, type Listing } from './vote-decision.js'
import { VoteBook, type Vote } from './vote-book.js'
import { alice, bob, carol, decide, fact, history as closing, id, one } from './vote-history.fixture.js'

const policy = (quorum: 'majority' | 'all' | 'any' | number) => resolveSettlement({ signers: { holders: ['anchor'] }, quorum })!
/** The votes of one that closes 100 before its own time. */
const history = (by: string) => {
  const h = closing(by)
  return { out: h.out, next: (atMs: number, lists: readonly Listing[] = []): Vote => h.next(atMs, lists, atMs < 100 ? null : atMs - 100) }
}

describe('what votes decide', () => {
  it('what accepts and what refuses together weigh more than all and three times what may lie, and both can be reached', () => {
    for (let w = 1; w <= 60; w++) for (let states = 0; states <= 20; states++) for (const quorum of ['any', 'majority', 'all', Math.ceil(w / 3)] as const) {
      // One heavy voter and light ones: only the sum counts
      const heavy = Math.ceil(w / 4), seg = { from: 0, signers: Array.from({ length: w - heavy + 1 }, (_, i) => id(i)), weights: [heavy, ...Array.from({ length: w - heavy }, () => 1)] }
      const by = { quorum, equivocators: states } as const, e = mayLie(by, seg), { accept, refuse } = voteWeights(by, seg)
      expect(e).toBe(Math.min(states, Math.floor((w - 1) / 3)))
      expect(accept + refuse).toBeGreaterThan(w + 3 * e)
      expect(refuse).toBeLessThanOrEqual(w)
      expect(accept).toBeLessThanOrEqual(w)
      // Of `away` no vote is held, and `e` may have said something else to others. One of the two is still impossible for everybody
      let both = 0
      for (let away = 0; away <= e; away++) for (let yes = 0; yes <= w - away; yes++) if (yes + away + e >= accept && w - yes + e >= refuse) both++
      expect(both).toBe(0)
    }
  })

  it('a majority accepts, a majority refuses, and the cut stops before an undecided fact', () => {
    const book = new VoteBook()
    const [a, b, c] = [history(alice), history(bob), history(carol)]
    // Fact 1 (t=10) listed in time by alice and bob; fact 2 (t=20) only by carol; fact 3 (t=300) by alice only
    for (const s of [a.next(50, [[id(1), 10]]), a.next(200, []), a.next(310, [[id(3), 300]])]) book.add(s)
    for (const s of [b.next(60, [[id(1), 10]]), b.next(210, [])]) book.add(s)
    for (const s of [c.next(70, [[id(2), 20]]), c.next(220, [])]) book.add(s)
    const signers = [alice, bob, carol]
    const result = decide({ votes: book, policy: policy('majority'), facts: [fact(1, 10), fact(2, 20), fact(3, 300)], segments: one(signers), signersKnownThrough: Number.POSITIVE_INFINITY })
    expect(result.decisions.get(id(1))).toBe('accepted')
    expect(result.decisions.get(id(2))).toBe('refused')
    expect(result.decisions.get(id(3))).toBe('undecided')
    // Two of three (alice 310, carol 220) closed windows through 220 - 100; fact 3 is later
    expect(result.finalThroughMs).toBe(120)
    expect([...result.waitingOn].sort()).toEqual([bob, carol].sort())

    // One accept and one veto of three, the third silent: undecided, and the cut stops before it
    const split = new VoteBook()
    const [a2, b2] = [history(alice), history(bob)]
    for (const s of [a2.next(50, [[id(5), 10]]), a2.next(400, [])]) split.add(s)
    for (const s of [b2.next(60, []), b2.next(210, [])]) split.add(s)
    const r2 = decide({ votes: split, policy: policy('majority'), facts: [fact(5, 10)], segments: one(signers), signersKnownThrough: Number.POSITIVE_INFINITY })
    expect(r2.decisions.get(id(5))).toBe('undecided')
    expect(r2.finalThroughMs).toBe(9)
  })

  it('an entry listed but not held blocks the cut at its time; a hidden time blocks it entirely', () => {
    const book = new VoteBook()
    const a = history(alice)
    for (const s of [a.next(50, [[id(1), 10], [id(9), 30]]), a.next(500, [])]) book.add(s)
    const base = { votes: book, policy: policy(1), segments: one([alice]), signersKnownThrough: Number.POSITIVE_INFINITY }
    expect(decide({ ...base, facts: [fact(1, 10)] }).finalThroughMs).toBe(29)
    expect(decide({ ...base, facts: [fact(1, 10), fact(9, 30)] }).finalThroughMs).toBe(400)
    const hidden = new VoteBook()
    const h = history(bob)
    for (const s of [h.next(50, [[id(7), null]]), h.next(500, [])]) hidden.add(s)
    expect(decide({ ...base, votes: hidden, segments: one([bob]), facts: [] }).finalThroughMs).toBeNull()
  })

  it('one equivocating signer of four, declared, cannot have two replicas decide a fact two ways: the other replica leaves it undecided', () => {
    const dave = id(0xd)
    const signers = [alice, bob, carol, dave]
    // Alice, bob and carol list fact 1 in its window; dave signs two first votes: one listing it
    // (shown to replica 1), one passing the window without it (replica 2)
    const honest = [history(alice).next(50, [[id(1), 10]]), history(bob).next(60, [[id(1), 10]]), history(carol).next(60, [[id(1), 10]])]
    const forks = [history(dave).next(70, [[id(1), 10]]), history(dave).next(300, [])]
    const outcome = (fork: Vote) => {
      const book = new VoteBook()
      for (const st of [...honest, fork]) book.add(st)
      return decide({ votes: book, policy: resolveSettlement({ signers: { holders: ['anchor'] }, quietMs: 100, equivocators: 1 })!, facts: [fact(1, 10)], segments: one(signers), signersKnownThrough: Number.POSITIVE_INFINITY })
    }
    // One of four may lie, so the first votes accept or refuse only where all four agree
    expect(outcome(forks[0]!).decisions.get(id(1))).toBe('accepted')
    const other = outcome(forks[1]!)
    expect(other.decisions.get(id(1))).toBe('undecided')
    // Undecided, it holds the cut before it (a pending fact, never a refusal)
    expect(other.finalThroughMs ?? Number.NEGATIVE_INFINITY).toBeLessThan(10)
  })

  it('weighted signers: a fact is accepted at weight q, not one below it, and refused by weight, not by members; an unknown or repeated signer adds nothing', () => {
    const dave = id(0xd), erin = id(0xe)
    // Dave weighs 3, alice, bob and carol 1 each: W = 6, q = 4, no equivocators, so refusing takes 6 - 4 + 1 = 3
    const p = { quorum: 4, equivocators: 0 }, signers = [alice, bob, carol, dave].sort()
    const segments = [{ from: Number.NEGATIVE_INFINITY, signers, weights: signers.map(x => x === dave ? 3 : 1) }]
    const book = new VoteBook()
    const [d, a, b, c, e] = [history(dave), history(alice), history(bob), history(carol), history(erin)]
    // Fact 1 (t=10): dave alone, listed twice, and erin, who is no signer. Fact 2 (t=20): dave and alice.
    // Fact 3 (t=30): alice, bob and carol, three members of four but weight 3
    for (const st of [d.next(50, [[id(1), 10], [id(2), 20]]), d.next(90, [[id(1), 10]]), d.next(200, [])]) book.add(st)
    for (const st of [a.next(60, [[id(2), 20], [id(3), 30]]), a.next(210, [])]) book.add(st)
    for (const st of [b.next(70, [[id(3), 30]]), b.next(220, [])]) book.add(st)
    for (const st of [c.next(80, [[id(3), 30]]), c.next(230, [])]) book.add(st)
    book.add(e.next(55, [[id(1), 10]]))
    const r = decide({ votes: book, policy: p, facts: [fact(1, 10), fact(2, 20), fact(3, 30)], segments, signersKnownThrough: Number.POSITIVE_INFINITY })
    // 3 accepting (q - 1) against alice, bob and carol's 3 vetoes: refused
    expect(r.decisions.get(id(1))).toBe('refused')
    // 3 + 1 = q: accepted
    expect(r.decisions.get(id(2))).toBe('accepted')
    // Three members accept but weigh 3 < q; dave's veto weighs the refusal quorum alone
    expect(r.decisions.get(id(3))).toBe('refused')
    // Alice, bob and carol (weight 3, the refusal quorum) closed their windows through 210 - 100
    expect(r.finalThroughMs).toBe(110)

    // The cut passes a time once signers weighing the refusal quorum closed its window: a light
    // signer alone does not seal it, the heavy one does
    const light = new VoteBook()
    light.add(history(carol).next(300, []))
    expect(decide({ votes: light, policy: p, facts: [], segments, signersKnownThrough: Number.POSITIVE_INFINITY }).finalThroughMs).toBeNull()
    const heavy = new VoteBook()
    heavy.add(history(dave).next(300, []))
    expect(decide({ votes: heavy, policy: p, facts: [], segments, signersKnownThrough: Number.POSITIVE_INFINITY }).finalThroughMs).toBe(200)
  })

  it('a late minority listing of a fact the others refused, which this replica never held, leaves the cut where it was', () => {
    const book = new VoteBook()
    const [a, b, c] = [history(alice), history(bob), history(carol)]
    const signers = [alice, bob, carol]
    for (const st of [a.next(50, [[id(1), 10]]), a.next(500, [])]) book.add(st)
    for (const st of [b.next(60, [[id(1), 10]]), b.next(510, [])]) book.add(st)
    const base = { votes: book, policy: policy('majority'), facts: [fact(1, 10)], segments: one(signers), signersKnownThrough: Number.POSITIVE_INFINITY }
    const before = decide(base).finalThroughMs
    expect(before).toBe(400)
    // Carol's first vote lists fact 9 (t = 30) at her deadline: she accepts it, alice and bob
    // vetoed it. Her vote closes windows through 410; the listing holds nothing back
    book.add(c.next(520, [[id(9), 30]]))
    expect(decide(base).decisions.get(id(9))).toBeUndefined()
    expect(decide(base).finalThroughMs).toBe(410)
    // A listing of a fact not refused yet (t = 405: alice's window is still open) holds the cut until fetched
    const open = new VoteBook()
    for (const st of [...a.out, ...b.out]) open.add(st)
    open.add(history(carol).next(520, [[id(8), 405]]))
    expect(decide({ ...base, votes: open }).finalThroughMs).toBe(404)
  })

  it('an entry listed with a hidden time holds the cut only past the times at which it is refused whatever its time', () => {
    const [a, b, c] = [history(alice), history(bob), history(carol)]
    const signers = [alice, bob, carol]
    const book = new VoteBook()
    for (const st of [a.next(50, [[id(1), 10]]), a.next(500, []), b.next(60, [[id(1), 10]]), b.next(510, [])]) book.add(st)
    const base = { votes: book, policy: policy('majority'), facts: [fact(1, 10)], segments: one(signers), signersKnownThrough: Number.POSITIVE_INFINITY }
    expect(decide(base).finalThroughMs).toBe(400)
    // Carol lists a hidden entry late: alice and bob vetoed every time through 400, so the cut stays
    book.add(c.next(520, [[id(9), null]]))
    expect(decide(base).finalThroughMs).toBe(400)
    // Bob lists one after his vote at 300: it may be accepted from 201 on, so the cut holds at 200
    const b2 = history(bob)
    const other = new VoteBook()
    for (const st of [...a.out, b2.next(60, [[id(1), 10]]), b2.next(300, []), b2.next(510, [[id(8), null]])]) other.add(st)
    expect(decide({ ...base, votes: other }).finalThroughMs).toBe(200)
  })

  it('an entry listed in its window and not held still blocks the cut after the window closes', () => {
    const book = new VoteBook()
    const a = history(alice)
    for (const s of [a.next(50, [[id(1), 10]]), a.next(500, [[id(9), 450]]), a.next(600, [])]) book.add(s)
    const base = { policy: policy(1), segments: one([alice]), signersKnownThrough: Number.POSITIVE_INFINITY }
    expect(decide({ ...base, votes: book, facts: [fact(1, 10)] }).finalThroughMs).toBe(449)
    expect(decide({ ...base, votes: book, facts: [fact(1, 10), fact(9, 450)] }).finalThroughMs).toBe(500)
  })

  it('a fact dated before the genesis is refused whatever its votes, and a listing of one holds nothing; the nearest fact at the genesis is voted on', () => {
    const book = new VoteBook()
    const a = history(alice)
    // Alice lists both in their windows: by votes alone both would be accepted
    for (const s of [a.next(1_050, [[id(1), 999], [id(2), 1_000]]), a.next(1_500, [[id(9), 998]])]) book.add(s)
    const base = { votes: book, policy: policy(1), segments: one([alice]), signersKnownThrough: Number.POSITIVE_INFINITY, genesisMs: 1_000 }
    const r = decide({ ...base, facts: [fact(1, 999), fact(2, 1_000)] })
    expect([...r.decisions]).toEqual([[id(1), 'refused'], [id(2), 'accepted']])
    // Fact 9, listed (and accepted by its votes) but dated before the genesis and not held, holds nothing
    expect(r.finalThroughMs).toBe(1_400)
    const { genesisMs: _, ...noGenesis } = base
    expect(decide({ ...noGenesis, facts: [fact(1, 999), fact(2, 1_000)] }).decisions.get(id(1))).toBe('accepted')
    expect(decide({ ...noGenesis, facts: [fact(1, 999), fact(2, 1_000)] }).finalThroughMs).toBe(997)
  })

  it('signer sets change by segment, and an application domain decides only where its signer sets are known', () => {
    const book = new VoteBook()
    const [a, b] = [history(alice), history(bob)]
    for (const s of [a.next(50, [[id(1), 10]]), a.next(155, [[id(2), 150]]), a.next(400, [])]) book.add(s)
    for (const s of [b.next(160, [[id(2), 150]]), b.next(400, [])]) book.add(s)
    // Alice alone before 100, alice and bob from 100 (bob admitted at 99)
    const segments = [{ from: Number.NEGATIVE_INFINITY, signers: [alice] }, { from: 100, signers: [alice, bob] }]
    const r = decide({ votes: book, policy: policy('all'), facts: [fact(1, 10), fact(2, 150)], segments, signersKnownThrough: Number.POSITIVE_INFINITY })
    expect(r.decisions.get(id(2))).toBe('accepted')
    expect(r.finalThroughMs).toBe(300)
    const unknown = decide({ votes: book, policy: policy('all'), facts: [fact(1, 10), fact(2, 150)], segments, signersKnownThrough: 120 })
    expect(unknown.decisions.get(id(2))).toBe('undecided')
    expect(unknown.finalThroughMs).toBe(120)
  })

  it('a self-determined domain decides a fact only once every earlier time is final', () => {
    const book = new VoteBook()
    const a = history(alice)
    for (const s of [a.next(20, [[id(1), 10], [id(2), 15]])]) book.add(s)
    const base = { votes: book, policy: policy(1), segments: one([alice]), signersKnownThrough: Number.POSITIVE_INFINITY, selfDetermined: true }
    // Nothing sealed yet: fact 1 needs every time before it final
    expect(decide({ ...base, facts: [fact(1, 10), fact(2, 15)] }).decisions.get(id(1))).toBe('undecided')
    book.add(a.next(120, []))
    const r = decide({ ...base, facts: [fact(1, 10), fact(2, 15)] })
    expect([r.decisions.get(id(1)), r.decisions.get(id(2))]).toEqual(['accepted', 'accepted'])
    expect(r.finalThroughMs).toBe(20)
  })
})
