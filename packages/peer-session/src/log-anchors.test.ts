import { perfCounters } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { AnchorBook, AnchorChains, anchorStatementHash, decideDomain as decideChains, quorumOf, refuseAtOf, resolveSettlement, settlementPolicyProblem, signAnchorStatement, verifyAnchorStatement, type AnchorCover, type AnchorEvidence, type AnchorStatement, type HeldFact } from './log-anchors.js'
import { createLogIdentity } from './log-session-identity.js'

const logId = 'a'.repeat(64)
const domain = 'notes'
const id = (n: number) => n.toString(16).padStart(64, '0')
const [alice, bob, carol] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]

/** A signer's chain built statement by statement. */
function chain(signer: typeof alice) {
  const out: AnchorStatement[] = []
  return {
    out,
    next(atMs: number, covers: readonly AnchorCover[] = []): AnchorStatement {
      const prev = out.at(-1)
      const s = signAnchorStatement(signer, { logId, domain, seq: out.length, prev: prev === undefined ? null : anchorStatementHash(prev), atMs, covers })
      out.push(s)
      return s
    },
  }
}

const policy = (quorum: 'majority' | 'all' | 'any' | number, slackMs = 100) => resolveSettlement({ signers: { roles: ['admin'] }, quorum, slackMs })!
const fact = (n: number, t: number): HeldFact => ({ id: id(n), aliases: [id(n)], t })
const one = (signers: readonly string[]) => [{ from: Number.NEGATIVE_INFINITY, signers }]
const votes = (book: AnchorBook) => AnchorChains.of(book.evidence())
/** Decide every held fact over the verifier state a book's evidence gives (no earlier cut). */
const decideDomain = ({ book, facts, ...rest }: Omit<Parameters<typeof decideChains>[0], 'chains' | 'held'> & { readonly book: AnchorBook; readonly facts: readonly HeldFact[] }) =>
  decideChains({ ...rest, chains: votes(book), held: facts })

describe('anchor statements', () => {
  it('sign and verify, and reject altered fields', () => {
    const s = signAnchorStatement(alice, { logId, domain, seq: 0, prev: null, atMs: 10, covers: [[id(2), 5], [id(1), null]] })
    expect(s.covers.map(c => c[0])).toEqual([id(1), id(2)])
    expect(verifyAnchorStatement(s)).toBe(true)
    expect(verifyAnchorStatement({ ...s, atMs: 11 })).toBe(false)
    expect(verifyAnchorStatement({ ...s, covers: [[id(1), null]] })).toBe(false)
    expect(verifyAnchorStatement({ ...s, signer: bob.publicKeyHex })).toBe(false)
  })

  it('chain per signer: link, hold past a gap, record equivocation and ignore the fork', () => {
    const book = new AnchorBook(logId, domain)
    const a = chain(alice)
    const [s0, s1, s2] = [a.next(10, [[id(1), 1]]), a.next(20), a.next(30, [[id(2), 25]])]
    expect(book.add(s2)).toBe('waiting')
    expect(book.add(s0)).toBe('added')
    expect(book.latestAtMs(alice.publicKeyHex)).toBe(10)
    expect(book.add(s1)).toBe('added')
    expect(book.latestAtMs(alice.publicKeyHex)).toBe(30)
    expect(book.add(s1)).toBe('known')
    // Another statement at seq 1
    const other = signAnchorStatement(alice, { logId, domain, seq: 1, prev: anchorStatementHash(s0), atMs: 21, covers: [[id(3), 15]] })
    expect(book.add(other)).toBe('equivocation')
    expect(book.equivocations).toHaveLength(1)
    // Only seq 0 counts now
    expect(book.latestAtMs(alice.publicKeyHex)).toBe(10)
    expect(book.listedBy(alice.publicKeyHex, [id(2)])).toBe(false)
    expect(book.add({ ...s0, logId: 'b'.repeat(64) })).toBe('invalid')
    // Well formed but signed by someone else: not taken
    const bobs = signAnchorStatement(bob, { logId, domain, seq: 0, prev: null, atMs: 10, covers: [] })
    expect(book.add({ ...bobs, signature: s0.signature })).toBe('invalid')
  })

  it('a copy of a held statement is known without a signature check; a copy with other signature bytes, or a stranger\'s forgery, changes nothing', () => {
    const book = new AnchorBook(logId, domain)
    const a = chain(alice)
    const [s0, s1] = [a.next(10, [[id(1), 1]]), a.next(20)]
    const waiting = a.next(40)
    expect(book.add(s0)).toBe('added')
    expect(book.add(waiting)).toBe('waiting')
    const checks = () => perfCounters()['mldsa65.verify:chronolog/anchor/v1'] ?? 0
    const memo = () => perfCounters()['mldsa65.memo:chronolog/anchor/v1'] ?? 0
    const before = checks() + memo()
    expect(book.add({ ...s0 })).toBe('known')
    expect(book.add({ ...waiting })).toBe('known')
    expect(checks() + memo()).toBe(before)
    // The same body with altered signature bytes is checked, and refused
    const forged = s0.signature.slice(); forged[7]! ^= 1
    expect(book.add({ ...s0, signature: forged })).toBe('invalid')
    expect(book.equivocations).toHaveLength(0)
    // A forged statement of a signer the book does not know leaves no trace of that signer
    const bobs = signAnchorStatement(bob, { logId, domain, seq: 0, prev: null, atMs: 10, covers: [] })
    expect(book.add({ ...bobs, atMs: 11 })).toBe('invalid')
    expect(book.signers()).toEqual([alice.publicKeyHex])
    expect(book.add(s1)).toBe('added')
    expect(book.latestAtMs(alice.publicKeyHex)).toBe(40)
  })

  it('a vote is acceptance when listed by the first statement past the window, a veto otherwise', () => {
    const book = new AnchorBook(logId, domain)
    const a = chain(alice)
    for (const s of [a.next(50, [[id(1), 40]]), a.next(150), a.next(260, [[id(2), 100]])]) book.add(s)
    expect(votes(book).vote(alice.publicKeyHex, [id(1)], 40, 100)).toBe('accept')
    // Listed at seq 2, but the window of t=100 closed at seq 2 (260 >= 200): listed at the deadline counts
    expect(votes(book).vote(alice.publicKeyHex, [id(2)], 100, 100)).toBe('accept')
    // A fact dated 30 was not listed by seq 1 (150 >= 130)
    expect(votes(book).vote(alice.publicKeyHex, [id(3)], 30, 100)).toBe('veto')
    // Listed with another time: the listing does not count
    expect(votes(book).vote(alice.publicKeyHex, [id(1)], 41, 100)).toBe('veto')
    // No deadline yet for t=200 and not listed
    expect(votes(book).vote(alice.publicKeyHex, [id(4)], 200, 100)).toBe(null)
    // Listed after its deadline: still a veto
    book.add(a.next(300, [[id(3), 30]]))
    expect(votes(book).vote(alice.publicKeyHex, [id(3)], 30, 100)).toBe('veto')
  })
})

describe('decisions and the final cut', () => {
  it('quorums intersect', () => {
    for (let n = 1; n <= 7; n++) for (const q of ['majority', 'all', 'any', 2] as const) {
      const accept = quorumOf(q, n)
      expect(accept + (n - accept + 1)).toBeGreaterThan(n)
    }
    expect(settlementPolicyProblem({ signers: {} })).toMatch(/at least one/u)
    expect(resolveSettlement('none')).toBeNull()
  })

  it('a majority accepts, a majority refuses, and the cut stops before an undecided fact', () => {
    const book = new AnchorBook(logId, domain)
    const [a, b, c] = [chain(alice), chain(bob), chain(carol)]
    // Fact 1 (t=10) listed in time by alice and bob; fact 2 (t=20) only by carol; fact 3 (t=300) by alice only
    for (const s of [a.next(50, [[id(1), 10]]), a.next(200), a.next(310, [[id(3), 300]])]) book.add(s)
    for (const s of [b.next(60, [[id(1), 10]]), b.next(210)]) book.add(s)
    for (const s of [c.next(70, [[id(2), 20]]), c.next(220)]) book.add(s)
    const signers = [alice.publicKeyHex, bob.publicKeyHex, carol.publicKeyHex]
    const result = decideDomain({ book, policy: policy('majority'), facts: [fact(1, 10), fact(2, 20), fact(3, 300)], segments: one(signers), signersKnownThrough: Number.POSITIVE_INFINITY })
    expect(result.decisions.get(id(1))).toBe('accepted')
    expect(result.decisions.get(id(2))).toBe('refused')
    expect(result.decisions.get(id(3))).toBe('undecided')
    // Two of three (alice 310, carol 220) closed windows through 220 - 100; fact 3 is later
    expect(result.finalThroughMs).toBe(120)
    expect([...result.waitingOn].sort()).toEqual([bob.publicKeyHex, carol.publicKeyHex].sort())

    // One accept and one veto of three, the third silent: undecided, and the cut stops before it
    const split = new AnchorBook(logId, domain)
    const [a2, b2] = [chain(alice), chain(bob)]
    for (const s of [a2.next(50, [[id(5), 10]]), a2.next(400)]) split.add(s)
    for (const s of [b2.next(60), b2.next(210)]) split.add(s)
    const r2 = decideDomain({ book: split, policy: policy('majority'), facts: [fact(5, 10)], segments: one(signers), signersKnownThrough: Number.POSITIVE_INFINITY })
    expect(r2.decisions.get(id(5))).toBe('undecided')
    expect(r2.finalThroughMs).toBe(9)
  })

  it('an entry listed but not held blocks the cut at its time; a hidden time blocks it entirely', () => {
    const book = new AnchorBook(logId, domain)
    const a = chain(alice)
    for (const s of [a.next(50, [[id(1), 10], [id(9), 30]]), a.next(500)]) book.add(s)
    const base = { book, policy: policy(1), segments: one([alice.publicKeyHex]), signersKnownThrough: Number.POSITIVE_INFINITY }
    expect(decideDomain({ ...base, facts: [fact(1, 10)] }).finalThroughMs).toBe(29)
    expect(decideDomain({ ...base, facts: [fact(1, 10), fact(9, 30)] }).finalThroughMs).toBe(400)
    const hidden = new AnchorBook(logId, domain)
    const h = chain(bob)
    for (const s of [h.next(50, [[id(7), null]]), h.next(500)]) hidden.add(s)
    expect(decideDomain({ ...base, book: hidden, segments: one([bob.publicKeyHex]), facts: [] }).finalThroughMs).toBeNull()
  })

  it('regression: a late listing of an entry not held never moves the cut back', () => {
    const book = new AnchorBook(logId, domain)
    const a = chain(alice)
    for (const s of [a.next(50, [[id(1), 10]]), a.next(500)]) book.add(s)
    const base = { policy: policy(1), segments: one([alice.publicKeyHex]), signersKnownThrough: Number.POSITIVE_INFINITY, held: [fact(1, 10)] }
    const chains = votes(book)
    const first = decideChains({ ...base, chains })
    expect(first.finalThroughMs).toBe(400)
    chains.cut = first.finalThroughMs
    // The signer lists an id dated 30 after its window closed (its deadline for 30 was the statement at 500): a veto
    const late = a.next(600, [[id(9), 30]])
    expect(book.add(late)).toBe('added')
    chains.absorb({ kind: 'statement', signer: late.signer, seq: late.seq, atMs: late.atMs, covers: late.covers })
    const after = decideChains({ ...base, chains })
    expect(after.finalThroughMs).toBe(500)
    // Without any earlier cut the same evidence gives the same answer: the refused listing does not block
    expect(decideChains({ ...base, chains: votes(book) }).finalThroughMs).toBe(500)
  })

  it('an entry listed in its window and not held still blocks the cut after the window closes', () => {
    const book = new AnchorBook(logId, domain)
    const a = chain(alice)
    for (const s of [a.next(50, [[id(1), 10]]), a.next(500, [[id(9), 450]]), a.next(600)]) book.add(s)
    const base = { policy: policy(1), segments: one([alice.publicKeyHex]), signersKnownThrough: Number.POSITIVE_INFINITY }
    expect(decideDomain({ ...base, book, facts: [fact(1, 10)] }).finalThroughMs).toBe(449)
    expect(decideDomain({ ...base, book, facts: [fact(1, 10), fact(9, 450)] }).finalThroughMs).toBe(500)
  })

  it('the cut ratchets: a fork that shortens a sealing chain does not move it back', () => {
    const evidence: AnchorEvidence[] = [
      { kind: 'statement', signer: 'a', seq: 0, atMs: 50, covers: [[id(1), 10]] },
      { kind: 'statement', signer: 'a', seq: 1, atMs: 500, covers: [] },
    ]
    const chains = AnchorChains.of(evidence)
    const base = { policy: policy(1), segments: one(['a']), signersKnownThrough: Number.POSITIVE_INFINITY, held: [fact(1, 10)] }
    chains.cut = decideChains({ ...base, chains }).finalThroughMs
    expect(chains.cut).toBe(400)
    const undo = chains.absorb({ kind: 'fork', signer: 'a', seq: 1 })
    expect(chains.latestAtMs('a')).toBe(50)
    expect(decideChains({ ...base, chains }).finalThroughMs).toBe(400)
    // Without the earlier cut, the shortened chain seals less
    expect(decideChains({ ...base, chains: AnchorChains.of([...evidence, { kind: 'fork', signer: 'a', seq: 1 }]) }).finalThroughMs).toBe(-50)
    undo!()
    expect(chains.latestAtMs('a')).toBe(500)
  })

  it('regression: one equivocating signer of four cannot have a fact accepted on one replica and refused on another', () => {
    const t = 10
    const signer = (s: string, listed: boolean): AnchorEvidence[] => [
      { kind: 'statement', signer: s, seq: 0, atMs: 50, covers: listed ? [[id(1), t]] : [] },
      { kind: 'statement', signer: s, seq: 1, atMs: 200, covers: [] },
    ]
    const base = { policy: policy('majority'), held: [fact(1, t)], segments: one(['a', 'b', 'c', 'd']), signersKnownThrough: Number.POSITIVE_INFINITY }
    // d signed two statements at seq 0: replica x holds the one listing the fact, replica y the other
    const x = AnchorChains.of([...signer('a', true), ...signer('b', true), ...signer('c', false), ...signer('d', true)])
    const y = AnchorChains.of([...signer('a', true), ...signer('b', true), ...signer('c', false), ...signer('d', false)])
    expect(decideChains({ ...base, chains: x }).decisions.get(id(1))).toBe('accepted')
    // Two vetoes of four used to refuse (n - q + 1 = 2): now refusing takes n + f - q + 1 = 3
    expect(decideChains({ ...base, chains: y }).decisions.get(id(1))).toBe('undecided')
    const z = AnchorChains.of([...signer('a', true), ...signer('b', false), ...signer('c', false), ...signer('d', false)])
    expect(decideChains({ ...base, chains: z }).decisions.get(id(1))).toBe('refused')
    // The quorums intersect beyond f equivocators, and honest signers can reach both
    for (let n = 1; n <= 9; n++) for (let q = 1; q <= n; q++) {
      const f = Math.min(n - q, Math.floor((q - 1) / 2))
      expect(q + refuseAtOf(q, n)).toBeGreaterThan(n + f)
      expect(Math.max(q, refuseAtOf(q, n))).toBeLessThanOrEqual(n - f)
    }
    expect([refuseAtOf(1, 1), refuseAtOf(2, 3), refuseAtOf(3, 4), refuseAtOf(3, 5)]).toEqual([1, 2, 3, 4])
  })

  it('decides only the proposal; with nothing final, waits on signers behind the first held fact; reports where facts are quiet', () => {
    const book = new AnchorBook(logId, domain)
    const a = chain(alice)
    for (const s of [a.next(50, [[id(1), 10]]), a.next(500)]) book.add(s)
    const r = decideChains({ policy: policy(1), segments: one([alice.publicKeyHex]), signersKnownThrough: Number.POSITIVE_INFINITY, chains: votes(book), held: [fact(1, 10), fact(2, 20)], proposal: new Set([id(2)]) })
    expect([...r.decisions]).toEqual([[id(2), 'refused']])
    expect(r.finalThroughMs).toBe(400)
    expect(r.quietAboveMs).toBe(400)
    const none = decideChains({ policy: policy('any'), segments: one([alice.publicKeyHex, bob.publicKeyHex]), signersKnownThrough: Number.POSITIVE_INFINITY, chains: votes(book), held: [fact(3, 450)] })
    expect(none.finalThroughMs).toBeNull()
    expect([...none.waitingOn].sort()).toEqual([alice.publicKeyHex, bob.publicKeyHex].sort())
    // Nothing held and nothing sealed: every signer is waited on
    expect(decideChains({ policy: policy('any'), segments: one([alice.publicKeyHex, bob.publicKeyHex]), signersKnownThrough: Number.POSITIVE_INFINITY, chains: new AnchorChains(), held: [] }).waitingOn).toEqual([alice.publicKeyHex, bob.publicKeyHex])
  })

  it('signer sets change by segment, and an application domain decides only where its signer sets are known', () => {
    const book = new AnchorBook(logId, domain)
    const [a, b] = [chain(alice), chain(bob)]
    for (const s of [a.next(50, [[id(1), 10], [id(2), 150]]), a.next(400)]) book.add(s)
    for (const s of [b.next(160, [[id(2), 150]]), b.next(400)]) book.add(s)
    // Alice alone before 100, alice and bob from 100 (bob admitted at 99)
    const segments = [{ from: Number.NEGATIVE_INFINITY, signers: [alice.publicKeyHex] }, { from: 100, signers: [alice.publicKeyHex, bob.publicKeyHex] }]
    const r = decideDomain({ book, policy: policy('all'), facts: [fact(1, 10), fact(2, 150)], segments, signersKnownThrough: Number.POSITIVE_INFINITY })
    expect(r.decisions.get(id(2))).toBe('accepted')
    expect(r.finalThroughMs).toBe(300)
    const unknown = decideDomain({ book, policy: policy('all'), facts: [fact(1, 10), fact(2, 150)], segments, signersKnownThrough: 120 })
    expect(unknown.decisions.get(id(2))).toBe('undecided')
    expect(unknown.finalThroughMs).toBe(120)
  })

  it('a self-determined domain decides a fact only once every earlier time is final', () => {
    const book = new AnchorBook(logId, domain)
    const a = chain(alice)
    for (const s of [a.next(20, [[id(1), 10], [id(2), 15]])]) book.add(s)
    const base = { book, policy: policy(1), segments: one([alice.publicKeyHex]), signersKnownThrough: Number.POSITIVE_INFINITY, selfDetermined: true }
    // Nothing sealed yet: fact 1 needs every time before it final
    expect(decideDomain({ ...base, facts: [fact(1, 10), fact(2, 15)] }).decisions.get(id(1))).toBe('undecided')
    book.add(a.next(120))
    const r = decideDomain({ ...base, facts: [fact(1, 10), fact(2, 15)] })
    expect([r.decisions.get(id(1)), r.decisions.get(id(2))]).toEqual(['accepted', 'accepted'])
    expect(r.finalThroughMs).toBe(20)
  })
})
