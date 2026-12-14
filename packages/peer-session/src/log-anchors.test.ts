import { perfCounters } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { AnchorBook, AnchorChains, anchorStatementHash, committeePolicy, decideDomain as decideBook, equivocatorsOf, quorumOf, refuseQuorumOf, resolveSettlement, settlementPolicyProblem, signAnchorStatement, verifyAnchorStatement, type AnchorCover, type AnchorStatement, type HeldFact } from './log-anchors.js'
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

/**
 * `decideDomain` over a book, checked against the same call over the finality verifier's state fed
 * the book's evidence (`AnchorChains`, what the anchor-quorum jet decides on): both answer alike.
 */
function decideDomain(input: Parameters<typeof decideBook>[0] & { readonly book: AnchorBook }): ReturnType<typeof decideBook> {
  const r = decideBook(input)
  const chains = decideBook({ ...input, book: AnchorChains.of(input.book.evidence()) })
  expect({ ...chains, decisions: [...chains.decisions] }).toEqual({ ...r, decisions: [...r.decisions] })
  return r
}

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
  it('an accepting and a refusing quorum share more signers than the policy tolerates equivocating', () => {
    for (let n = 1; n <= 9; n++) for (const q of ['majority', 'all', 'any', 2] as const) for (const declared of [undefined, 0, 1, 2]) {
      const p = resolveSettlement({ signers: { roles: ['admin'] }, quorum: q, ...(declared !== undefined ? { equivocators: declared } : {}) })!
      const e = equivocatorsOf(p, n)
      expect(quorumOf(q, n) + refuseQuorumOf(p, n)).toBeGreaterThan(n + e)
      // A fact nobody listed can still be refused
      expect(refuseQuorumOf(p, n)).toBeLessThanOrEqual(n)
    }
    // None unless declared, and never q or more (a fact nobody listed must stay refusable)
    expect([1, 3, 4, 7].map(n => equivocatorsOf(resolveSettlement({ signers: { roles: ['admin'] } })!, n))).toEqual([0, 0, 0, 0])
    expect([1, 3, 4, 7].map(n => equivocatorsOf(resolveSettlement({ signers: { roles: ['admin'] }, equivocators: 2 })!, n))).toEqual([0, 1, 2, 2])
    expect(settlementPolicyProblem({ signers: { roles: ['admin'] }, equivocators: -1 })).toMatch(/equivocators/u)
    // A committee declares floor((n - 1) / 3), as validators do, unless told otherwise
    const keys = (n: number) => Array.from({ length: n }, (_, i) => String(i))
    expect([3, 4, 7].map(n => (committeePolicy(keys(n), 'majority') as { equivocators?: number }).equivocators)).toEqual([0, 1, 2])
    expect((committeePolicy(keys(4), 'majority', { equivocators: 0 }) as { equivocators?: number }).equivocators).toBe(0)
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

  it('one equivocating signer of four, declared, cannot have two replicas decide a fact two ways: the other replica leaves it undecided', () => {
    const dave = createLogIdentity()
    const signers = [alice.publicKeyHex, bob.publicKeyHex, carol.publicKeyHex, dave.publicKeyHex]
    // Alice and bob list fact 1 in its window, carol passes the window without it; dave signs two
    // first statements: one listing it (shown to replica 1), one passing the window without it (replica 2)
    const honest = [chain(alice).next(50, [[id(1), 10]]), chain(bob).next(60, [[id(1), 10]]), chain(carol).next(200)]
    const forks = [chain(dave).next(70, [[id(1), 10]]), chain(dave).next(300)]
    const decide = (fork: AnchorStatement) => {
      const book = new AnchorBook(logId, domain)
      for (const st of [...honest, fork]) book.add(st)
      return decideDomain({ book, policy: resolveSettlement({ signers: { roles: ['admin'] }, slackMs: 100, equivocators: 1 })!, facts: [fact(1, 10)], segments: one(signers), signersKnownThrough: Number.POSITIVE_INFINITY })
    }
    // q = 3 of 4, one equivocator declared: refusing takes 3 vetoes, not 2
    expect(decide(forks[0]!).decisions.get(id(1))).toBe('accepted')
    const other = decide(forks[1]!)
    expect(other.decisions.get(id(1))).toBe('undecided')
    // Undecided, it holds the cut before it (a pending fact, never a refusal)
    expect(other.finalThroughMs).toBeLessThan(10)
  })

  it('a late minority listing of a fact the others refused, which this replica never held, leaves the cut where it was', () => {
    const book = new AnchorBook(logId, domain)
    const [a, b, c] = [chain(alice), chain(bob), chain(carol)]
    const signers = [alice.publicKeyHex, bob.publicKeyHex, carol.publicKeyHex]
    for (const st of [a.next(50, [[id(1), 10]]), a.next(500)]) book.add(st)
    for (const st of [b.next(60, [[id(1), 10]]), b.next(510)]) book.add(st)
    const base = { book, policy: policy('majority'), facts: [fact(1, 10)], segments: one(signers), signersKnownThrough: Number.POSITIVE_INFINITY }
    const before = decideDomain(base).finalThroughMs
    expect(before).toBe(400)
    // Carol's first statement lists fact 9 (t = 30) at her deadline: she accepts it, alice and bob
    // vetoed it. Her statement closes windows through 410; the listing holds nothing back
    book.add(c.next(520, [[id(9), 30]]))
    expect(decideDomain(base).decisions.get(id(9))).toBeUndefined()
    expect(decideDomain(base).finalThroughMs).toBe(410)
    // A listing of a fact not refused yet (t = 405: alice's window is still open) holds the cut until fetched
    const open = new AnchorBook(logId, domain)
    for (const st of [...a.out, ...b.out]) open.add(st)
    open.add(chain(carol).next(520, [[id(8), 405]]))
    expect(decideDomain({ ...base, book: open }).finalThroughMs).toBe(404)
  })

  it('an entry listed with a hidden time holds the cut only past the times at which it is refused whatever its time', () => {
    const [a, b, c] = [chain(alice), chain(bob), chain(carol)]
    const signers = [alice.publicKeyHex, bob.publicKeyHex, carol.publicKeyHex]
    const book = new AnchorBook(logId, domain)
    for (const st of [a.next(50, [[id(1), 10]]), a.next(500), b.next(60, [[id(1), 10]]), b.next(510)]) book.add(st)
    const base = { book, policy: policy('majority'), facts: [fact(1, 10)], segments: one(signers), signersKnownThrough: Number.POSITIVE_INFINITY }
    expect(decideDomain(base).finalThroughMs).toBe(400)
    // Carol lists a hidden entry late: alice and bob vetoed every time through 400, so the cut stays
    book.add(c.next(520, [[id(9), null]]))
    expect(decideDomain(base).finalThroughMs).toBe(400)
    // Bob lists one after his statement at 300: it may be accepted from 201 on, so the cut holds at 200
    const b2 = chain(bob)
    const other = new AnchorBook(logId, domain)
    for (const st of [...a.out, b2.next(60, [[id(1), 10]]), b2.next(300), b2.next(510, [[id(8), null]])]) other.add(st)
    expect(decideDomain({ ...base, book: other }).finalThroughMs).toBe(200)
  })

  it('an entry listed in its window and not held still blocks the cut after the window closes', () => {
    const book = new AnchorBook(logId, domain)
    const a = chain(alice)
    for (const s of [a.next(50, [[id(1), 10]]), a.next(500, [[id(9), 450]]), a.next(600)]) book.add(s)
    const base = { policy: policy(1), segments: one([alice.publicKeyHex]), signersKnownThrough: Number.POSITIVE_INFINITY }
    expect(decideDomain({ ...base, book, facts: [fact(1, 10)] }).finalThroughMs).toBe(449)
    expect(decideDomain({ ...base, book, facts: [fact(1, 10), fact(9, 450)] }).finalThroughMs).toBe(500)
  })

  it('a fact dated before the genesis is refused whatever its votes, and a listing of one holds nothing; the nearest fact at the genesis is voted on', () => {
    const book = new AnchorBook(logId, domain)
    const a = chain(alice)
    // Alice lists both in their windows: by votes alone both would be accepted
    for (const s of [a.next(1_050, [[id(1), 999], [id(2), 1_000]]), a.next(1_500, [[id(9), 998]])]) book.add(s)
    const base = { book, policy: policy(1), segments: one([alice.publicKeyHex]), signersKnownThrough: Number.POSITIVE_INFINITY, genesisMs: 1_000 }
    const r = decideDomain({ ...base, facts: [fact(1, 999), fact(2, 1_000)] })
    expect([...r.decisions]).toEqual([[id(1), 'refused'], [id(2), 'accepted']])
    // Fact 9, listed (and accepted by its votes) but dated before the genesis and not held, holds nothing
    expect(r.finalThroughMs).toBe(1_400)
    const { genesisMs: _, ...noGenesis } = base
    expect(decideDomain({ ...noGenesis, facts: [fact(1, 999), fact(2, 1_000)] }).decisions.get(id(1))).toBe('accepted')
    expect(decideDomain({ ...noGenesis, facts: [fact(1, 999), fact(2, 1_000)] }).finalThroughMs).toBe(997)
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
