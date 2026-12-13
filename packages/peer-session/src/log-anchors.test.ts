import { perfCounters } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { AnchorBook, anchorStatementHash, decideDomain, quorumOf, resolveSettlement, settlementPolicyProblem, signAnchorStatement, verifyAnchorStatement, type AnchorCover, type AnchorStatement, type HeldFact } from './log-anchors.js'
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
    expect(book.vote(alice.publicKeyHex, [id(1)], 40, 100)).toBe('accept')
    // Listed at seq 2, but the window of t=100 closed at seq 2 (260 >= 200): listed at the deadline counts
    expect(book.vote(alice.publicKeyHex, [id(2)], 100, 100)).toBe('accept')
    // A fact dated 30 was not listed by seq 1 (150 >= 130)
    expect(book.vote(alice.publicKeyHex, [id(3)], 30, 100)).toBe('veto')
    // Listed with another time: the listing does not count
    expect(book.vote(alice.publicKeyHex, [id(1)], 41, 100)).toBe('veto')
    // No deadline yet for t=200 and not listed
    expect(book.vote(alice.publicKeyHex, [id(4)], 200, 100)).toBe(null)
    // Listed after its deadline: still a veto
    book.add(a.next(300, [[id(3), 30]]))
    expect(book.vote(alice.publicKeyHex, [id(3)], 30, 100)).toBe('veto')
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
