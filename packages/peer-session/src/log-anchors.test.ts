import { perfCounters } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { AnchorBook, AnchorChains, anchorCoverAt, anchorHeader, anchorHeadsAt, anchorStatementHash, settledTailAt, validAnchorHeads, validSettledTail, committeePolicy, decideDomain as decideBook, equivocatorsOf, MAX_ANCHOR_COVERS, MAX_SETTLEMENT_WEIGHT, proveAnchorCover, quorumOf, refuseQuorumOf, resolveSettlement, settlementPolicyProblem, signAnchorStatement, staticSignerSegments, verifyAnchorHeader, verifyAnchorStatement, type AnchorCover, type AnchorStatement, type HeldFact } from './log-anchors.js'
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

  it('a header and one path show an entry of a full statement without its list', () => {
    const covers: AnchorCover[] = Array.from({ length: MAX_ANCHOR_COVERS }, (_, i) => [id(i + 1), i % 3 === 0 ? null : 1_000_000_000_000 + i])
    const s = signAnchorStatement(alice, { logId, domain, seq: 0, prev: null, atMs: 10, covers }), header = anchorHeader(s)
    expect(verifyAnchorHeader(header)).toBe(true)
    for (const at of [0, 1, 2_047, MAX_ANCHOR_COVERS - 1]) {
      const proof = proveAnchorCover(s, at)
      expect(proof.length).toBeLessThan(600)
      expect(anchorCoverAt(header, at, proof)).toEqual(covers[at])
      expect(anchorCoverAt(header, at + 1, proof)).toBeNull()
      expect(anchorCoverAt(anchorHeader(signAnchorStatement(alice, { ...s, covers: covers.slice(1) })), at, proof)).toBeNull()
    }
    expect(verifyAnchorHeader({ ...header, covers: id(1) })).toBe(false)
    expect(verifyAnchorHeader({ ...header, covers: s.covers as never })).toBe(false)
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

  it('hands out each statement held once to a reader that goes on from where it was, and after a restart the new chain', () => {
    const book = new AnchorBook(logId, domain), a = chain(alice), b = chain(bob)
    const s = [a.next(10), a.next(20), a.next(30), a.next(40)], hashes = s.map(anchorStatementHash)
    let at = 0
    const read = () => { const since = book.heldSince(at); at = since.at; return since.hashes }
    book.add(s[0]!)
    book.add(s[2]!)
    expect(read()).toEqual([hashes[0], hashes[2]])
    // The one that waited is linked now, and is not new
    book.add(s[1]!)
    book.add(s[1]!)
    expect(read()).toEqual([hashes[1]])
    expect(read()).toEqual([])
    const other = anchorStatementHash(b.next(15))
    book.add(b.out[0]!)
    book.add(s[3]!)
    expect(read()).toEqual([other, hashes[3]])
    expect([...book.held().keys()].sort()).toEqual(book.statements().map(anchorStatementHash).sort())
    // From a later checkpoint only what is past its head is held, whoever asks
    expect(book.restartAt({ signer: alice.publicKeyHex, seq: 2, atMs: s[2]!.atMs, hash: hashes[2]!, carried: [] })).toBe(true)
    expect([...book.held().keys()].sort()).toEqual([other, hashes[2]!, hashes[3]!].sort())
    expect([...book.heldSince(0).hashes].sort()).toEqual([...book.held().keys()].sort())
    // However often a later checkpoint takes the place of one, nothing is kept of statements no longer held
    const more = Array.from({ length: 40 }, () => a.next(100)), before = book.heldSince(0).at
    for (const m of more) {
      book.add(m)
      expect(book.restartAt({ signer: alice.publicKeyHex, seq: m.seq, atMs: m.atMs, hash: anchorStatementHash(m), carried: [] })).toBe(true)
      expect([...book.heldSince(0).hashes].sort()).toEqual([other, anchorStatementHash(m)].sort())
    }
    // One that went on from before hears of what is held now
    expect(book.heldSince(before).hashes).toEqual([anchorStatementHash(more.at(-1)!)])
    // A statement that does not link is not held
    const backwards = signAnchorStatement(alice, { logId, domain, seq: more.at(-1)!.seq + 1, prev: anchorStatementHash(more.at(-1)!), atMs: 5, covers: [] })
    expect(book.add(backwards)).toBe('invalid')
    expect(book.held().has(anchorStatementHash(backwards))).toBe(false)
  })

  it('a copy of a held statement is known without a signature check; a copy with other signature bytes, or a stranger\'s forgery, changes nothing', () => {
    const book = new AnchorBook(logId, domain)
    const a = chain(alice)
    const [s0, s1] = [a.next(10, [[id(1), 1]]), a.next(20)]
    const waiting = a.next(40)
    expect(book.add(s0)).toBe('added')
    expect(book.add(waiting)).toBe('waiting')
    const checks = () => perfCounters()['mldsa65.verify:chronolog/anchor/v2'] ?? 0
    const memo = () => perfCounters()['mldsa65.memo:chronolog/anchor/v2'] ?? 0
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

  it('a weighted committee: keys weigh 1 or { key, weight } of at least 2, distinct, at most MAX_SETTLEMENT_WEIGHT together', () => {
    const [k1, k2, k3, k4] = [alice, bob, carol, createLogIdentity()].map(x => x.publicKeyHex)
    // A weight of 1 is written as the bare key; the committee tolerates floor((W - 1) / 3) of weight
    const p = committeePolicy([{ key: k1!, weight: 4 }, { key: k2!, weight: 1 }, k3!, k4!], 'majority')
    expect(p).toMatchObject({ signers: { keys: [{ key: k1, weight: 4 }, k2, k3, k4] }, equivocators: 2 })
    expect(settlementPolicyProblem(p)).toBeNull()
    const resolved = resolveSettlement(p)!
    expect(resolved.keys).toEqual([k1, k2, k3, k4])
    expect([...resolved.weights]).toEqual([[k1, 4], [k2, 1], [k3, 1], [k4, 1]])
    expect(staticSignerSegments(resolved)).toEqual([{ from: Number.NEGATIVE_INFINITY, signers: [k1, k2, k3, k4].sort(), weights: [k1, k2, k3, k4].sort().map(k => (k === k1 ? 4 : 1)) }])
    // The majority of W = 7 is 4: the heavy key alone
    expect(quorumOf('majority', 7)).toBe(4)
    const bad = (keys: readonly unknown[]) => settlementPolicyProblem({ signers: { keys: keys as never }, quorum: 1 })
    for (const weight of [1, 0, -2, 2.5, '2', Number.MAX_SAFE_INTEGER + 2]) expect(bad([{ key: k1, weight }])).toEqual(expect.stringMatching(/weight of at least 2/u))
    expect(bad([{ key: k1, weight: 2, extra: 1 }])).toEqual(expect.stringMatching(/weight of at least 2/u))
    expect(bad([{ key: 'ab', weight: 2 }])).toEqual(expect.stringMatching(/public keys/u))
    // The same key twice, bare and weighted, is one signer named twice
    expect(bad([k1, { key: k1, weight: 2 }])).toEqual(expect.stringMatching(/distinct/u))
    expect(bad([{ key: k1, weight: MAX_SETTLEMENT_WEIGHT - 1 }, k2])).toBeNull()
    expect(bad([{ key: k1, weight: MAX_SETTLEMENT_WEIGHT }, k2])).toEqual(expect.stringMatching(/at most/u))
    // Unweighted policies are unchanged: bare keys, each 1
    expect(staticSignerSegments(resolveSettlement(committeePolicy([k2!, k1!], 1))!)).toEqual([{ from: Number.NEGATIVE_INFINITY, signers: [k1, k2].sort() }])
  })

  it('weighted signers: a fact is accepted at weight q, not one below it, and refused by weight, not by members; an unknown or repeated signer adds nothing', () => {
    const dave = createLogIdentity(), erin = createLogIdentity()
    // Dave weighs 3, alice, bob and carol 1 each: W = 6, q = 4, no equivocators, so refusing takes 6 - 4 + 1 = 3
    const p = resolveSettlement(committeePolicy([{ key: dave.publicKeyHex, weight: 3 }, alice.publicKeyHex, bob.publicKeyHex, carol.publicKeyHex], 4, { equivocators: 0, slackMs: 100 }))!
    expect(refuseQuorumOf(p, 6)).toBe(3)
    const segments = staticSignerSegments(p)
    const book = new AnchorBook(logId, domain)
    const [d, a, b, c, e] = [chain(dave), chain(alice), chain(bob), chain(carol), chain(erin)]
    // Fact 1 (t=10): dave alone, listed twice, and erin, who is no signer. Fact 2 (t=20): dave and alice.
    // Fact 3 (t=30): alice, bob and carol, three members of four but weight 3
    for (const st of [d.next(50, [[id(1), 10], [id(2), 20]]), d.next(90, [[id(1), 10]]), d.next(200)]) book.add(st)
    for (const st of [a.next(60, [[id(2), 20], [id(3), 30]]), a.next(210)]) book.add(st)
    for (const st of [b.next(70, [[id(3), 30]]), b.next(220)]) book.add(st)
    for (const st of [c.next(80, [[id(3), 30]]), c.next(230)]) book.add(st)
    book.add(e.next(55, [[id(1), 10]]))
    const r = decideDomain({ book, policy: p, facts: [fact(1, 10), fact(2, 20), fact(3, 30)], segments, signersKnownThrough: Number.POSITIVE_INFINITY })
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
    const light = new AnchorBook(logId, domain)
    light.add(chain(carol).next(300))
    expect(decideDomain({ book: light, policy: p, facts: [], segments, signersKnownThrough: Number.POSITIVE_INFINITY }).finalThroughMs).toBeNull()
    const heavy = new AnchorBook(logId, domain)
    heavy.add(chain(dave).next(300))
    expect(decideDomain({ book: heavy, policy: p, facts: [], segments, signersKnownThrough: Number.POSITIVE_INFINITY }).finalThroughMs).toBe(200)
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

describe('chains started at a checkpoint\'s heads (docs/FINALITY.md "Statements from a checkpoint")', () => {
  it('a chain started at a named head takes that statement alone there, links on from it, and takes what is behind it as known without reading it', () => {
    const a = chain(alice)
    const s = [a.next(10, [[id(1), 5]]), a.next(20, [[id(2), 15]]), a.next(30), a.next(40, [[id(3), 35]])]
    const book = new AnchorBook(logId, domain)
    expect(book.startAt({ signer: alice.publicKeyHex, seq: 2, atMs: s[2]!.atMs, hash: anchorStatementHash(s[2]!), carried: [[id(2), 15]] })).toBe(true)
    // Started once: a chain held goes on as it is
    expect(book.startAt({ signer: alice.publicKeyHex, seq: 1, atMs: s[1]!.atMs, hash: anchorStatementHash(s[1]!), carried: [] })).toBe(false)
    // A forged head: another statement the signer signed at the head's position (what a service
    // could hand out to hide what came before), and one whose predecessor is not the named head
    const forged = signAnchorStatement(alice, { logId, domain, seq: 2, prev: anchorStatementHash(s[1]!), atMs: 30, covers: [[id(9), 29]] })
    expect(book.add(forged)).toBe('invalid')
    const stranger = signAnchorStatement(alice, { logId, domain, seq: 3, prev: anchorStatementHash(forged), atMs: 40, covers: [] })
    expect(book.add(stranger)).toBe('waiting')
    expect(book.behind(s[0]!)).toBe(true)
    expect(book.add(s[0]!)).toBe('known')
    expect(book.add({ ...s[1]!, signature: new Uint8Array(3309) })).toBe('known')
    expect(book.add(s[2]!)).toBe('added')
    // The statement held past the gap was signed over the forged head: the signer forked there,
    // and nothing of its chain counts
    expect(book.equivocations.map(e => e.seq)).toEqual([2])
    expect(book.tip(alice.publicKeyHex)).toBeUndefined()
    // The carried listing counts as the head's; the verifier is fed positions from the chain's start
    expect(book.evidence()).toEqual([
      { kind: 'statement', signer: alice.publicKeyHex, seq: 0, atMs: 30, covers: [[id(2), 15]] },
      { kind: 'fork', signer: alice.publicKeyHex, seq: 0 },
    ])
    const clean = new AnchorBook(logId, domain)
    clean.startAt({ signer: alice.publicKeyHex, seq: 2, atMs: s[2]!.atMs, hash: anchorStatementHash(s[2]!), carried: [[id(2), 15]] })
    for (const x of [s[3]!, s[2]!]) clean.add(x)
    expect(clean.tip(alice.publicKeyHex)?.seq).toBe(3)
    expect(clean.vote(alice.publicKeyHex, [id(2)], 15, 100)).toBe('accept')
    expect(clean.statements().map(x => x.seq)).toEqual([2, 3])
  })

  it('the heads are each signer\'s last statement at or before the cut, carrying the earlier listings the checkpoint does not settle; a forked chain is named nowhere', () => {
    const [a, b] = [chain(alice), chain(bob)]
    // alice lists fact 1 (at 5, settled), fact 2 early under a time behind the cut though it is
    // dated past it, and an id nobody holds
    a.next(10, [[id(1), 5], [id(2), 40], [id(7), null]]); a.next(45); a.next(60, [[id(2), 55]])
    b.next(60, [[id(2), 55]])
    const book = new AnchorBook(logId, domain)
    for (const x of [...a.out, ...b.out]) book.add(x)
    const placed = new Map([[id(1), 5], [id(2), 55]])
    const heads = anchorHeadsAt(book, 50, i => placed.get(i))
    expect(heads).toEqual([{ signer: alice.publicKeyHex, seq: 1, atMs: a.out[1]!.atMs, hash: anchorStatementHash(a.out[1]!), carried: [[id(2), 40], [id(7), null]] }])
    expect(validAnchorHeads(heads)).toBe(true)
    expect(validAnchorHeads([{ ...heads[0]!, carried: [...heads[0]!.carried].reverse() }])).toBe(false)
    expect(validAnchorHeads([heads[0], heads[0]])).toBe(false)
    const forked = new AnchorBook(logId, domain)
    for (const x of a.out) forked.add(x)
    forked.add(signAnchorStatement(alice, { logId, domain, seq: 2, prev: anchorStatementHash(a.out[1]!), atMs: 61, covers: [] }))
    expect(anchorHeadsAt(forked, 50, i => placed.get(i))).toEqual([])
  })

  it('a replica holding each chain from the heads decides every fact past the cut as one holding the whole history (random histories, skewed, late, hidden and mistimed listings)', () => {
    let seed = 0x9e3779b9
    const rand = () => { seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296 }
    const int = (n: number) => Math.floor(rand() * n)
    const signers = [alice, bob, carol]
    const keys = signers.map(x => x.publicKeyHex)
    const slack = 10, floor = 50
    let compared = 0, carriedSeen = 0, cutsCompared = 0, tailCompared = 0
    for (let round = 0; round < 1000; round++) {
      const facts = Array.from({ length: 10 }, (_, i) => ({ n: 100 + i, t: 1 + int(100) }))
      // Some facts past the cut are listed but held by no replica here
      const unheld = new Set(facts.filter(f => f.t > floor && rand() < 0.1).map(f => f.n))
      const chains = keys.map(signer => {
        const out: AnchorStatement[] = []
        let at = 1 + int(10)
        const count = 3 + int(7)
        for (let k = 0; k < count; k++) {
          at += int(20)
          const covers = new Map<string, number | null>()
          for (const f of facts) {
            if (rand() >= 0.4) continue
            const r = rand()
            covers.set(id(f.n), r < 0.9 ? f.t : r < 0.95 ? null : 1 + int(100))
          }
          if (rand() < 0.03) covers.set(id(900 + int(5)), rand() < 0.5 ? null : 1 + int(100))
          const prev = out.at(-1)
          out.push({ v: 1, logId, domain, signer, seq: k, prev: prev === undefined ? null : anchorStatementHash(prev), atMs: at,
            covers: [...covers].sort((x, y) => (x[0] < y[0] ? -1 : 1)), signature: new Uint8Array(0) })
        }
        return out
      })
      const all = new AnchorBook(logId, domain)
      for (const c of chains) for (const st of c) all.add(st, true)
      const placed = new Map(facts.filter(f => !unheld.has(f.n)).map(f => [id(f.n), f.t]))
      const heads = anchorHeadsAt(all, floor, i => placed.get(i))
      carriedSeen += heads.reduce((n, h) => n + h.carried.length, 0)
      const from = new AnchorBook(logId, domain)
      for (const h of heads) expect(from.startAt(h)).toBe(true)
      // Delivered in any order, those behind the heads included
      const delivered = chains.flat().sort(() => rand() - 0.5)
      for (const st of delivered) {
        const r = from.add(st, true)
        const head = heads.find(h => h.signer === st.signer)
        if (head !== undefined && st.seq < head.seq) expect(r).toBe('known')
      }
      const held = facts.filter(f => !unheld.has(f.n)).map(f => fact(f.n, f.t))
      const past = held.filter(f => f.t > floor)
      for (const signer of keys) {
        expect(from.latestAtMs(signer)).toBe(all.latestAtMs(signer))
        for (const f of facts.filter(x => x.t > floor)) expect(from.vote(signer, [id(f.n)], f.t, slack)).toBe(all.vote(signer, [id(f.n)], f.t, slack))
      }
      const input = { policy: policy('majority', slack), segments: one(keys), signersKnownThrough: Number.POSITIVE_INFINITY }
      // The whole history, every fact held; and the replica that started from the checkpoint
      const whole = decideDomain({ ...input, book: all, facts: held })
      // The facts the checkpoint settles that a named signer may list past its head (the session
      // holds them as decided: `LogCheckpointHeader.settled`)
      const tail = new Set(settledTailAt(all, heads, slack, [...placed].filter(([, t]) => t <= floor).map(([i, t]) => ({ aliases: [i], t }))) ?? [])
      const started = decideDomain({ ...input, book: from, facts: past, floor, decidedElsewhere: tail })
      for (const f of past) { expect(started.decisions.get(f.id)).toBe(whole.decisions.get(f.id)); compared++ }
      // A checkpoint through the floor exists only where the whole history is final through it. A
      // statement past the heads listing a fact the checkpoint settled, not in its tail, under a
      // hidden time or one past the floor holds a replica that started there (only a signer listing
      // a fact twice, or one it could no longer list, does that): the cut is compared where none does
      const listsSettled = (covered: boolean) => chains.flat().some(st => {
        const head = heads.find(h => h.signer === st.signer)
        return (head === undefined || st.seq >= head.seq) && st.covers.some(([i, t]) => { const p = placed.get(i); return p !== undefined && p <= floor && (t === null || t > floor) && tail.has(i) === covered })
      })
      if (!listsSettled(false) && whole.finalThroughMs !== null && whole.finalThroughMs >= floor) {
        expect(started.finalThroughMs).toBe(whole.finalThroughMs)
        cutsCompared++
        if (listsSettled(true)) tailCompared++
      }
    }
    // The histories exercised what the heads are for
    expect(compared).toBeGreaterThan(500)
    expect(carriedSeen).toBeGreaterThan(50)
    expect(cutsCompared).toBeGreaterThan(50)
    expect(tailCompared).toBeGreaterThan(10)
  })

  it('a settled fact listed past the heads under a hidden time holds a reader that started from a checkpoint no longer: the checkpoint names it, and the reader decides as one holding it (one signer, a committee, any quorum)', () => {
    const slack = 100, floor = 300
    const check = (n: number, quorum: 'majority' | 'all' | 'any') => {
      const ids = [alice, bob, carol].slice(0, n)
      const cs = ids.map(s => chain(s))
      for (const c of cs) { c.next(100); c.next(200) }
      // F (290) is listed hidden by the others before their heads, by the first after its head
      // (its last statement, at 300, is before 290 + slack: it may still list it)
      cs[0]!.next(300)
      for (const c of cs.slice(1)) { c.next(295, [[id(1), null]]); c.next(300) }
      cs[0]!.next(350, [[id(1), null]])
      for (const at of [500, 650, 1000, 5000, 50000]) for (const c of cs) c.next(at, at === 650 ? [[id(2), null]] : [])
      const all = new AnchorBook(logId, domain)
      for (const c of cs) for (const s of c.out) all.add(s)
      const whole0 = { policy: policy(quorum, slack), segments: one(ids.map(s => s.publicKeyHex)), signersKnownThrough: Number.POSITIVE_INFINITY }
      const input = { ...whole0, floor }
      const g = [fact(2, 600)]
      const whole = decideDomain({ ...whole0, book: all, facts: [fact(1, 290), ...g] })
      const heads = anchorHeadsAt(all, floor, i => (i === id(1) ? 290 : undefined))
      const tail = settledTailAt(all, heads, slack, [{ aliases: [id(1)], t: 290 }])!
      expect(validSettledTail(tail)).toBe(true)
      expect(tail).toEqual([id(1)])
      const from = new AnchorBook(logId, domain)
      for (const h of heads) from.startAt(h)
      for (const c of cs) for (const s of c.out) from.add(s)
      const started = decideDomain({ ...input, book: from, facts: g, decidedElsewhere: new Set(tail) })
      expect(started.finalThroughMs).toBe(whole.finalThroughMs)
      expect(started.decisions.get(id(2))).toBe('accepted')
      // Without the tail, the listing holds the cut at the floor where the first signer's refusal is needed
      const without = decideDomain({ ...input, book: from, facts: g })
      return without.finalThroughMs
    }
    expect(check(1, 'all')).toBe(300)
    expect(check(3, 'any')).toBe(300)
    expect(check(3, 'majority')).toBe(49_900)
    expect(check(3, 'all')).toBe(49_900)
    // A fact every named signer listed by its head, or dated before a head's time less the slack, is not named
    const c = chain(alice)
    c.next(100, [[id(1), null]]); c.next(300)
    const book = new AnchorBook(logId, domain)
    for (const s of c.out) book.add(s)
    const heads = anchorHeadsAt(book, 300, () => 50)
    expect(settledTailAt(book, heads, 100, [{ aliases: [id(1)], t: 250 }, { aliases: [id(3)], t: 150 }, { aliases: [id(4), id(5)], t: 260 }])).toEqual([id(4), id(5)])
    expect(validSettledTail([id(2), id(1)])).toBe(false)
  })
})
