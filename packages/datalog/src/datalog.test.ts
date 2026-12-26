import { encodeCanonicalCbor } from '@chronolog/canonical'
import { describe, expect, it, vi } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'

import { DatalogEnginePoisonedError, DatalogParseError, IncrementalDatalogViews, MAX_PARSE_DEPTH, SafetyError, StratificationError, analyzeProgram, answerCan, commitAuthorityToProlly, compareValues, decodeValue, delegationWorkloadFacts, delegationWorkloadProgram, encodeValue, evaluateProgram, parseProgram, proveAuthorityCan, vBool, vBytes, vFloat, vInt, vNull, vRecord, vString, valuesEqual, verifyAuthorityCanProof, encodeTuple } from './index.js'
import type { DatalogValue, DelegationWorkloadInput } from './index.js'

describe('@chronolog/datalog values', () => {
  it('encodes equal values to equal bytes and orders all kinds totally', () => {
    const recA = vRecord({ a: vInt(1), b: vString('x') })
    const recB = vRecord({ b: vString('x'), a: vInt(1) })
    expect(encodeValue(recA)).toEqual(encodeValue(recB))
    // -0.0 normalizes to +0.0, NaN canonicalizes
    expect(encodeValue(vFloat(-0))).toEqual(encodeValue(vFloat(0)))
    expect(valuesEqual(vFloat(Number.NaN), vFloat(Number.NaN))).toBe(true)

    const ordered: DatalogValue[] = [
      vNull(),
      vBool(false),
      vBool(true),
      vInt(-100n),
      vInt(0n),
      vInt(10n ** 20n),
      vFloat(-3.5),
      vFloat(0),
      vFloat(Number.POSITIVE_INFINITY),
      vFloat(Number.NaN),
      vString(''),
      vString('alpha'),
      vString('beta'),
      vBytes('00'),
      vBytes('deadbeef'),
      recA,
      vRecord({ a: vInt(2), b: vString('x') }),
    ]
    ordered.forEach((val, i) => {
      expect(valuesEqual(decodeValue(encodeValue(val)), val)).toBe(true)
      if (i > 0) {
        expect(compareValues(ordered[i - 1]!, val)).toBe(-1)
        expect(compareValues(val, ordered[i - 1]!)).toBe(1)
      }
    })
  })
  it('writes numbers of any size as canonical CBOR does', () => {
    for (const n of [0n, 23n, 24n, 0xffn, 0x100n, 0xffffn, 0x1_0000n, 0xffff_ffffn, 0x1_0000_0000n, 1_800_000_000_000n, BigInt(Number.MAX_SAFE_INTEGER), 0xffff_ffff_ffff_ffffn, 0x1_0000_0000_0000_0000n, -1n, -(2n ** 40n)]) {
      expect([n, encodeTuple([vInt(n)])]).toEqual([n, encodeCanonicalCbor([[2n, n]])])
      expect(encodeValue(vInt(n))).toEqual(encodeCanonicalCbor([2n, n]))
    }
  })

})

describe('@chronolog/datalog refusals', () => {
  it('rejects recursion through negation, aggregation, and rank', () => {
    expect(() =>
      analyzeProgram(parseProgram('p(X) :- base(X), not p(X).')),
    ).toThrow(StratificationError)

    expect(() =>
      analyzeProgram(parseProgram('a(X) :- base(X), not b(X). b(X) :- base(X), a(X).')),
    ).toThrow(StratificationError)

    expect(() =>
      analyzeProgram(
        parseProgram('p(X) :- base(X), count(Y : p(Y)) >= 0.'),
      ),
    ).toThrow(StratificationError)

    expect(() =>
      analyzeProgram(
        parseProgram('p(X, R) :- p(X, _), rank(X, X, R).'),
      ),
    ).toThrow(StratificationError)
  })

  it('rejects unsafe heads, unsafe negations, non-ground facts, and arity mismatches', () => {
    expect(() => analyzeProgram(parseProgram('p(X, Y) :- a(X).'))).toThrow(SafetyError)
    expect(() => analyzeProgram(parseProgram('p(_) :- a(X).'))).toThrow(SafetyError)
    expect(() => analyzeProgram(parseProgram('p(X) :- a(X), not b(X, Y).'))).toThrow(SafetyError)
    expect(() => analyzeProgram(parseProgram('base(X).'))).toThrow(SafetyError)
    expect(() => analyzeProgram(parseProgram('a(1). a(1, 2).'))).toThrow(SafetyError)
  })

  it('refuses recursion that derives values outside the active domain, and keeps bounded recursion', () => {
    const code = (source: string): string | null => {
      try {
        analyzeProgram(parseProgram(source))
        return null
      } catch (err) {
        return err instanceof SafetyError ? err.code : String(err)
      }
    }
    // Arithmetic, a binding and a constructed value each feed the cycle: refused
    expect(code('m(X) :- n(X). m(Y) :- m(X), Y = X + 1, Y < 100.')).toBe('UNBOUNDED_RECURSION')
    expect(code('m(X) :- n(X). m(X + 1) :- m(X), X < 100.')).toBe('UNBOUNDED_RECURSION')
    expect(code('a(X) :- n(X). b(Y) :- a(X), Y = concat(X, "x"). a(Y) :- b(Y).')).toBe('UNBOUNDED_RECURSION')
    // The same arithmetic outside any cycle is bounded
    expect(code('m(Y) :- n(X), Y = X + 1.')).toBeNull()
    // Transitive closure over held values is bounded
    expect(code('reach(X, Y) :- edge(X, Y). reach(X, Z) :- reach(X, Y), edge(Y, Z).')).toBeNull()
    expect(code('r("root"). r(Y) :- r(X), edge(X, Y).')).toBeNull()
  })

  it('caps parser nesting at MAX_PARSE_DEPTH on every platform', () => {
    const nested = (n: number) => `relation v(X) base; relation p(Y) derived; p(Y) :- v(X), Y = ${'('.repeat(n)}X${')'.repeat(n)}.`
    expect(() => parseProgram(nested(MAX_PARSE_DEPTH - 10))).not.toThrow()
    expect(() => parseProgram(nested(5000))).toThrow(DatalogParseError)
    expect(() => parseProgram(`relation v(X) base; relation p(Y) derived; p(Y) :- v(X), Y = X${' + 1'.repeat(100_000)}.`)).toThrow(DatalogParseError)
  })

  it('forbids writing a derived relation directly', () => {
    const views = new IncrementalDatalogViews(`relation v(X) base; relation p(X) derived; p(X) :- v(X).`, {})
    expect(() => views.applyDeltaSync({ inserts: { p: [[vString('x')]] } })).toThrow('DATALOG_DERIVED_RELATION_WRITE_FORBIDDEN:p')
  })
})

describe('@chronolog/datalog Reference Interpreter', () => {
  it('evaluates count, sum, min, max (including empty-group semantics)', () => {
    const src = `
      group("g1").
      group("g2").
      item("g1", "a", 10).
      item("g1", "b", 25).
      item("g1", "c", 10).

      cnt(G, N) :- group(G), N = count(K : item(G, K, _)).
      tot(G, S) :- group(G), S = sum(V : item(G, K, V)).
      lo(G, M) :- group(G), M = min(V : item(G, _, V)).
      hi(G, M) :- group(G), M = max(V : item(G, _, V)).
    `
    const res = evaluateProgram(src)
    // g1 has 3 items with values 10, 25, 10 -> count=3, sum=45 (both 10s summed!), min=10, max=25
    expect(res.contains('cnt', [vString('g1'), vInt(3)])).toBe(true)
    expect(res.contains('tot', [vString('g1'), vInt(45)])).toBe(true)
    expect(res.contains('lo', [vString('g1'), vInt(10)])).toBe(true)
    expect(res.contains('hi', [vString('g1'), vInt(25)])).toBe(true)

    // Empty group g2 -> count=0, sum=0, min/max produce no tuple
    expect(res.contains('cnt', [vString('g2'), vInt(0)])).toBe(true)
    expect(res.contains('tot', [vString('g2'), vInt(0)])).toBe(true)
    expect(res.query('lo')).toHaveLength(1)
    expect(res.query('hi')).toHaveLength(1)
  })

  it('evaluates deterministic ordered rank with composite tie-breaking', () => {
    const src = `
      claim("inv1", "dev-c", 200, "f3").
      claim("inv1", "dev-a", 100, "f2").
      claim("inv1", "dev-b", 100, "f1").
      claim("inv2", "dev-z", 50, "f9").

      winner(Inv, Dev, R) :-
        claim(Inv, Dev, Pos, FactId),
        rank(Inv, (Pos, FactId), R),
        R <= 2.
    `
    const res = evaluateProgram(src)
    // For inv1: (100, f1) is rank 1 (dev-b), (100, f2) is rank 2 (dev-a), (200, f3) is rank 3 (excluded)
    expect(res.contains('winner', [vString('inv1'), vString('dev-b'), vInt(1)])).toBe(true)
    expect(res.contains('winner', [vString('inv1'), vString('dev-a'), vInt(2)])).toBe(true)
    expect(res.contains('winner', [vString('inv1'), vString('dev-c'), vInt(3)])).toBe(false)
    expect(res.contains('winner', [vString('inv2'), vString('dev-z'), vInt(1)])).toBe(true)
  })
})

describe('authority proofs', () => {
  it('proves allow and deny to a thin client, and rejects a wrong root or a dropped absence obligation', async () => {
    const analyzed = delegationWorkloadProgram()
    const input: DelegationWorkloadInput = {
      evalPos: 20n,
      grants: [
        { hash: 'g1', issuer: 'root', subject: 'alice', cap: 'admin', resource: 'doc1', from: 1n, until: 100n },
        { hash: 'g2', issuer: 'alice', subject: 'bob', cap: 'delegate', resource: 'doc1', from: 2n, until: 100n },
        { hash: 'g3', issuer: 'root', subject: 'mallory', cap: 'write', resource: 'doc1', from: 1n, until: 100n },
      ],
      revokes: [{ grantHash: 'g3', from: 5n }],
      implies: [{ parentCap: 'admin', childCap: 'write' }],
    }
    const facts = delegationWorkloadFacts(input)
    const refRes = evaluateProgram(analyzed, { facts })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const commit = await commitAuthorityToProlly(cas, analyzed, refRes)

    // Positive proof with supporting base fact inclusions + hash-keyed absence proofs for `active_revoke`
    const allowProof = await proveAuthorityCan(
      cas,
      analyzed,
      commit,
      { principal: vString('bob'), action: vString('write'), resource: vString('doc1') },
      { evaluator: { queryCan: (...asked) => answerCan(refRes, ...asked) } },
    )
    expect(allowProof.allowed).toBe(true)
    expect(allowProof.supportingFactProofs.length).toBeGreaterThanOrEqual(3)
    expect(allowProof.negatedAtomProofs.length).toBe(2) // g1 and g2 absent from active_revoke

    const verified = verifyAuthorityCanProof(commit.authorityRoot, allowProof)
    expect(verified.valid).toBe(true)
    expect(verified.allowed).toBe(true)
    expect(verified.verifiedNegatedAtoms).toBe(2)

    // Negative proof (mallory was revoked)
    const denyProof = await proveAuthorityCan(
      cas,
      analyzed,
      commit,
      { principal: vString('mallory'), action: vString('write'), resource: vString('doc1') },
    )
    expect(denyProof.allowed).toBe(false)
    expect(denyProof.canLookupProof.kind).toBe('absence')
    const vDeny = verifyAuthorityCanProof(commit.authorityRoot, denyProof)
    expect(vDeny.valid).toBe(true)
    expect(vDeny.allowed).toBe(false)

    // Tamper detection: wrong authorityRoot must fail verification
    const fakeRoot = '0'.repeat(64)
    expect(verifyAuthorityCanProof(fakeRoot, allowProof).valid).toBe(false)

    // Tamper detection: dropping a negated absence obligation must fail verification
    const tampered = { ...allowProof, negatedAtomProofs: allowProof.negatedAtomProofs.slice(0, 1) }
    expect(verifyAuthorityCanProof(commit.authorityRoot, tampered).valid).toBe(false)
  })
})

it('keeps view roots equal to a fresh build\'s after retractions, and poisons itself when a commit fails', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const src = 'relation v(X) base proof_key(order-keyed: X);'
  const views = new IncrementalDatalogViews(src, { cas }), fresh = new IncrementalDatalogViews(src, { cas })
  const row = (x: string) => [vString(x)]
  await views.applyDelta({ inserts: { v: [row('a'), row('b')] } })
  await views.applyDelta({ retractions: { v: [row('b')] }, inserts: { v: [row('c')] } })
  await fresh.applyDelta({ inserts: { v: [row('a'), row('c')] } })
  expect(views.rootOf('v')).not.toBeNull()
  expect(views.rootOf('v')).toBe(fresh.rootOf('v'))
  vi.spyOn(cas, 'put').mockRejectedValue(new Error('disk full'))
  await expect(views.applyDelta({ inserts: { v: [row('d')] } })).rejects.toThrow('disk full')
  expect(() => views.toReferenceResult()).toThrow(DatalogEnginePoisonedError)
})
