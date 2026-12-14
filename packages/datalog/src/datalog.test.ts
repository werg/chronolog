import { describe, expect, it } from 'vitest'

import {
  ATTESTED_ADMISSION_RULES,
  DEFAULT_COST_SCHEDULE,
  DatalogParseError,
  FUEL_AND_NOTIFICATIONS_RULES,
  FuelExhaustedError,
  IngressProfileError,
  MULTISIG_ADMISSION_RULES,
  OPEN_ADMISSION_RULES,
  PARANOID_AXES_RULES,
  PUBLISHING_AND_BUILDERS_RULES,
  SETTLEMENT_AND_HISTORY_RULES,
  STANDARD_PRESETS,
  SafetyError,
  StratificationError,
  analyzeProgram,
  compareOrderedValues,
  compareValues,
  computeBucket,
  computeHashKeyHex,
  decodeTuple,
  decodeValue,
  encodeTuple,
  encodeValue,
  evaluateProgram,
  fromJs,
  getRecordField,
  parseProgram,
  vBool,
  vBytes,
  vFloat,
  vInt,
  vNull,
  vRecord,
  vString,
  valuesEqual,
} from './index.js'
import type { DatalogValue, StandardPresetName } from './index.js'

describe('@chronolog/datalog values', () => {
  it('round-trips all 7 value kinds through canonical CBOR and preserves deterministic total order', () => {
    const recA = vRecord({ a: vInt(1), b: vString('x') })
    const recB = vRecord({ b: vString('x'), a: vInt(1) })
    const recC = vRecord({ a: vInt(2), b: vString('x') })

    expect(valuesEqual(recA, recB)).toBe(true)
    expect(encodeValue(recA)).toEqual(encodeValue(recB))
    expect(compareValues(recA, recC)).toBe(-1)
    expect(getRecordField(recA, 'b')).toEqual(vString('x'))
    expect(getRecordField(recA, 'missing')).toBeUndefined()

    // -0.0 normalizes to +0.0, NaN canonicalizes deterministically
    expect(valuesEqual(vFloat(-0), vFloat(0))).toBe(true)
    expect(encodeValue(vFloat(-0))).toEqual(encodeValue(vFloat(0)))
    expect(valuesEqual(vFloat(Number.NaN), vFloat(Number.NaN))).toBe(true)
    expect(compareValues(vFloat(Number.POSITIVE_INFINITY), vFloat(Number.NaN))).toBe(-1)
    expect(compareOrderedValues(vFloat(Number.NaN), vFloat(1))).toBeNull()
    expect(compareOrderedValues(vInt(1), vFloat(1))).toBeNull()

    const ordered: DatalogValue[] = [
      vNull(),
      vBool(false),
      vBool(true),
      vInt(-100n),
      vInt(0n),
      vInt(10n ** 20n),
      vFloat(-3.5),
      vFloat(0),
      vFloat(3.5),
      vFloat(Number.NaN),
      vString(''),
      vString('alpha'),
      vString('beta'),
      vBytes('00'),
      vBytes('deadbeef'),
      recA,
      recC,
    ]

    for (let i = 0; i < ordered.length; i += 1) {
      const val = ordered[i]!
      const encoded = encodeValue(val)
      const decoded = decodeValue(encoded)
      expect(valuesEqual(decoded, val)).toBe(true)
      if (i > 0) {
        expect(compareValues(ordered[i - 1]!, val)).toBe(-1)
        expect(compareValues(val, ordered[i - 1]!)).toBe(1)
      }
      expect(compareValues(val, val)).toBe(0)
    }

    const tupleEncoded = encodeTuple([vString('alice'), vInt(42), recA])
    const tupleDecoded = decodeTuple(tupleEncoded)
    expect(tupleDecoded).toHaveLength(3)
    expect(valuesEqual(tupleDecoded[2]!, recA)).toBe(true)
  })

  it('computes mathematical floor buckets and domain-separated hash keys', () => {
    expect(computeBucket(0n, 60_000n)).toBe(0n)
    expect(computeBucket(59_999n, 60_000n)).toBe(0n)
    expect(computeBucket(60_000n, 60_000n)).toBe(1n)
    expect(computeBucket(-1n, 60_000n)).toBe(-1n)
    expect(computeBucket(-60_000n, 60_000n)).toBe(-1n)
    expect(computeBucket(-60_001n, 60_000n)).toBe(-2n)

    const h1 = computeHashKeyHex('chronolog/prolly/rel/revoke/v1', [vString('grant-1')])
    const h2 = computeHashKeyHex('chronolog/prolly/rel/revoke/v1', [vString('grant-2')])
    const h3 = computeHashKeyHex('chronolog/prolly/rel/other/v1', [vString('grant-1')])
    expect(h1).toHaveLength(64)
    expect(h1).not.toBe(h2)
    expect(h1).not.toBe(h3)
  })
})

describe('@chronolog/datalog parser', () => {
  it('parses declarations, facts, rules (:- and <-), aggregates, rank, bucket, records, imported/view, and checks', () => {
    const src = `
      // Line comment
      /* Block comment */
      relation revoke(GrantHash, Revoker) base proof_key(hash-keyed: GrantHash) ingress;
      relation release(Branch, Tree, Height) base proof_key(order-keyed: Branch, Height) enforcement(service);
      relation events(User, EvId, Ts) base window(Ts, 60000);

      fact_hex(hex:deadbeef, { subject: "device", level: 2 }, -42, 3.14, true, false, null).

      @ingress
      ok(User, Bucket) <-
        events(User, _, Ts),
        Bucket = bucket(Ts, 60000),
        imported("team-home", member(User)),
        view("ledger", outcome(User, 0, accepted, _)),
        not revoke(User, _).

      check "has_ok" if ok(_, _);
      reject "no_bad" if bad(_);
    `
    const prog = parseProgram(src)
    expect(prog.declarations).toHaveLength(3)
    expect(prog.declarations[0]?.proofKey?.mode).toBe('hash-keyed')
    expect(prog.declarations[1]?.proofKey?.mode).toBe('order-keyed')
    expect(prog.declarations[1]?.enforcement).toBe('service')
    expect(prog.declarations[2]?.window?.windowMs).toBe(60_000n)
    expect(prog.facts).toHaveLength(1)
    expect(prog.rules).toHaveLength(1)
    expect(prog.checks).toHaveLength(2)
  })

  it('reports syntax errors with source spans', () => {
    expect(() => parseProgram('foo(X) :- bar(X')).toThrow(DatalogParseError)
    expect(() => parseProgram('/* unterminated')).toThrow(DatalogParseError)
    expect(() => parseProgram('a(hex:abc).')).toThrow(DatalogParseError)
  })
})

describe('@chronolog/datalog stratifier and ingress-profile classifier', () => {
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

  it('refuses recursion that derives values outside the active domain, and keeps bounded recursion and every standard preset', () => {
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
    for (const [name, source] of Object.entries(STANDARD_PRESETS)) expect(code(source), name).toBeNull()
  })

  it('rejects scanning Cartesian joins, unkeyed NOT EXISTS, scanning aggregates, sliding windows, and predicate programs in ingress profile', () => {
    // 1. Cartesian product scan
    expect(() =>
      analyzeProgram(
        parseProgram(`
          relation bad(X, Y) derived ingress;
          bad(X, Y) :- a(X), b(Y).
        `),
        { enforceIngressProfile: true },
      ),
    ).toThrow(IngressProfileError)

    // 2. Inequality-only cross-join scan
    expect(() =>
      analyzeProgram(
        parseProgram(`
          relation bad(X, Y) derived ingress;
          bad(X, Y) :- a(X), b(Y), X < Y.
        `),
        { enforceIngressProfile: true },
      ),
    ).toThrow(IngressProfileError)

    // 3. Negation leaving proof_key column as wildcard
    expect(() =>
      analyzeProgram(
        parseProgram(`
          relation revoke(Issuer, GrantHash) base proof_key(hash-keyed: GrantHash);
          relation ok(Issuer) derived ingress;
          ok(Issuer) :- grant(Issuer, _), not revoke(Issuer, _).
        `),
        { enforceIngressProfile: true },
      ),
    ).toThrow(IngressProfileError)

    // 4. Negation using wildcard without any declared proof_key
    expect(() =>
      analyzeProgram(
        parseProgram(`
          relation ok(X) derived ingress;
          ok(X) :- a(X), not b(X, _).
        `),
        { enforceIngressProfile: true },
      ),
    ).toThrow(IngressProfileError)

    // 5. Exact-key projected NOT EXISTS with proof_key PASSES!
    const validNeg = analyzeProgram(
      parseProgram(`
        relation revoke(Issuer, GrantHash) base proof_key(hash-keyed: GrantHash);
        relation ok(GrantHash) derived ingress;
        ok(GrantHash) :- grant(_, GrantHash), not revoke(_, GrantHash).
      `),
      { enforceIngressProfile: true },
    )
    expect(validNeg.ingressValid).toBe(true)

    // 6. Unanchored global scanning aggregate
    expect(() =>
      analyzeProgram(
        parseProgram(`
          relation ok(X) derived ingress;
          ok(X) :- a(X), count(Y : b(Y)) >= 1.
        `),
        { enforceIngressProfile: true },
      ),
    ).toThrow(IngressProfileError)

    // 7. Sliding time-range aggregate without tumbling bucket(...)
    expect(() =>
      analyzeProgram(
        parseProgram(`
          relation config(K, V) base proof_key(hash-keyed: K);
          relation ok(P) derived ingress;
          ok(P) :- user(P), config("now", Now), count(E : ev(P, E, T), T >= Now - 60000) < 5.
        `),
        { enforceIngressProfile: true },
      ),
    ).toThrow(IngressProfileError)

    // 8. External predicate(...) in strict ingress profile rejected unless opted-in
    const predProg = parseProgram(`
      relation ok(X) derived ingress;
      ok(X) :- a(X), predicate("sha256:prog1", X).
    `)
    expect(() => analyzeProgram(predProg, { enforceIngressProfile: true })).toThrow(IngressProfileError)
    expect(
      analyzeProgram(predProg, {
        enforceIngressProfile: true,
        allowPredicateProgramsInIngress: true,
      }).ingressValid,
    ).toBe(true)
  })

  it('validates ALL 7 standard presets pass stratification and strict ingress-profile classification', () => {
    for (const [name, src] of Object.entries(STANDARD_PRESETS) as [StandardPresetName, string][]) {
      const analyzed = analyzeProgram(parseProgram(src), { enforceIngressProfile: true })
      expect(analyzed.ingressValid, `preset ${name} failed ingress validation`).toBe(true)
      expect(analyzed.ingressViolations, `preset ${name} had violations`).toEqual([])
      expect(analyzed.strata.length).toBeGreaterThan(0)
    }
  })
})

describe('@chronolog/datalog Reference Interpreter core semantics', () => {
  it('evaluates recursive transitive closure (including cycles), negation, and retraction parity', () => {
    const src = `
      relation revoked(Node) base proof_key(hash-keyed: Node);
      edge("a", "b").
      edge("b", "c").
      edge("c", "a"). // cycle
      edge("c", "d").

      reach(X, Y) :- edge(X, Y), not revoked(X), not revoked(Y).
      reach(X, Z) :- reach(X, Y), edge(Y, Z), not revoked(Z).
    `
    const r1 = evaluateProgram(src)
    expect(r1.contains('reach', [vString('a'), vString('d')])).toBe(true)
    expect(r1.contains('reach', [vString('a'), vString('a')])).toBe(true)

    // Retract node "b" -> transitive reach("a", "d") disappears!
    const r2 = evaluateProgram(src, {
      facts: { revoked: [[vString('b')]] },
    })
    expect(r2.contains('reach', [vString('a'), vString('d')])).toBe(false)
    expect(r2.contains('reach', [vString('c'), vString('d')])).toBe(true)
  })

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

  it('garbage-collects expired tumbling-window buckets deterministically', () => {
    const src = `
      relation req(User, ReqId, Time) base window(Time, 60000);
      req("alice", "r1", 10000).
      req("alice", "r2", 20000).
      req("alice", "r3", 125000).

      active_req(User, ReqId, B) :- req(User, ReqId, T), B = bucket(T, 60000).
    `
    const res = evaluateProgram(src, { currentTime: 130_000n })
    expect(res.gcStats.expiredTuples).toBe(2)
    expect(res.gcStats.activeBuckets.req).toBe(2n)
    expect(res.query('req')).toHaveLength(1)
    expect(res.contains('active_req', [vString('alice'), vString('r3'), vInt(2)])).toBe(true)
  })

  it('supports cross-log imported(...) and domain view(...) relations and Biscuit checks', () => {
    const src = `
      project_doc("doc-1").
      can(P, write, Doc) :-
        imported("team-home", member(P)),
        view("source-repo", outcome(P, 0, accepted, _)),
        project_doc(Doc).

      check "alice_can_write" if can("alice", "write", "doc-1");
      check all can(P, "write", _), P != "mallory";
      reject "mallory_denied" if can("mallory", "write", _);
    `
    const res = evaluateProgram(src, {
      imported: [
        { source: vString('team-home'), predicate: 'member', tuple: [vString('alice')] },
      ],
      views: [
        {
          domain: vString('source-repo'),
          predicate: 'outcome',
          tuple: [vString('alice'), vInt(0), vString('accepted'), vInt(10)],
        },
      ],
    })
    expect(res.allChecksPassed).toBe(true)
    const ans = res.queryCan(vString('alice'), vString('write'), vString('doc-1'))
    expect(ans.allowed).toBe(true)
    expect(ans.provenance?.supportingFacts.some(f => f.kind === 'imported')).toBe(true)
    expect(ans.provenance?.supportingFacts.some(f => f.kind === 'view')).toBe(true)
  })

  it('tracks logical UsageVector deterministically and throws FuelExhaustedError on tight fuel cap', () => {
    const src = `
      e(1, 2). e(2, 3). e(3, 4). e(4, 5). e(5, 6).
      p(X, Y) :- e(X, Y).
      p(X, Z) :- p(X, Y), e(Y, Z).
    `
    const full1 = evaluateProgram(src)
    const full2 = evaluateProgram(src)
    expect(full1.usage).toEqual(full2.usage)
    expect(full1.totalFuel).toBe(full2.totalFuel)
    expect(full1.totalFuel).toBeGreaterThan(0)

    // Tight cap strictly below full1.totalFuel must throw FuelExhaustedError!
    let caught: unknown
    try {
      evaluateProgram(src, {
        maxFuel: Math.floor(full1.totalFuel / 2),
        costSchedule: DEFAULT_COST_SCHEDULE,
      })
    } catch (err) {
      caught = err
    }
    expect(caught).toBeInstanceOf(FuelExhaustedError)
    const fuelErr = caught as FuelExhaustedError
    expect(fuelErr.code).toBe('vm:fuel_exhausted')
    expect(fuelErr.fuelUsed).toBeGreaterThan(fuelErr.maxFuel)
  })

  it('reconstructs minimal deterministic on-demand provenance with hash-keyed negated obligations', () => {
    const src = `
      relation revoke(GrantHash, Revoker) base proof_key(hash-keyed: GrantHash);
      direct("alice", "doc").
      step1("alice", "m1").
      step2("m1", "m2").
      step3("m2", "doc").

      can(P, "read", R) :- direct(P, R), not revoke("g-direct", _).
      can(P, "read", R) :- step1(P, A), step2(A, B), step3(B, R), not revoke("g-long", _).
    `
    const res = evaluateProgram(src)
    const ans = res.queryCan(vString('alice'), vString('read'), vString('doc'))
    expect(ans.allowed).toBe(true)
    expect(ans.enforcement).toBe('cryptographic')
    expect(ans.provenance).not.toBeNull()
    // Minimal proof picks the 1-fact direct path over the 3-fact indirect path!
    expect(ans.provenance!.supportingFacts).toHaveLength(1)
    expect(ans.provenance!.supportingFacts[0]?.relation).toBe('direct')
    expect(ans.provenance!.negatedAtoms).toHaveLength(1)
    expect(ans.provenance!.negatedAtoms[0]?.keyMode).toBe('hash-keyed')
    expect(ans.provenance!.negatedAtoms[0]?.hashedKeyHex).toBe(
      computeHashKeyHex('chronolog/prolly/rel/revoke/v1', [vString('g-direct')]),
    )

    // Repeat call produces identical deterministic proof
    const ans2 = res.queryCan(vString('alice'), vString('read'), vString('doc'))
    expect(ans2.provenance).toEqual(ans.provenance)
  })

  it('marks predicate(...) hook invocations as usedPredicateProgram = true', () => {
    const src = `
      item("doc-secret").
      can("alice", "read", R) :- item(R), predicate("sha256:custom-policy", "alice", R).
    `
    const res = evaluateProgram(src, {
      hooks: {
        predicate: (prog, inputs) =>
          valuesEqual(prog, vString('sha256:custom-policy')) &&
          valuesEqual(inputs[0]!, vString('alice')),
      },
    })
    expect(res.usedPredicateProgram).toBe(true)
    const ans = res.queryCan(vString('alice'), vString('read'), vString('doc-secret'))
    expect(ans.allowed).toBe(true)
    expect(ans.usedPredicateProgram).toBe(true)
  })

  it('supports dot field access, nested CBOR records, and non-linear recursive semi-naive fixpoint', () => {
    const src = `
      profile("alice", { subject: "device", meta: { tier: 2 } }).
      profile("bot", { subject: "agent", meta: { tier: 2 } }).

      eligible(P) :-
        profile(P, Rec),
        Rec.subject == "device",
        Rec.meta.tier >= 2,
        field(Rec, "subject") == "device".

      e(1, 2). e(2, 3). e(3, 4). e(4, 5).
      reach(X, Y) :- e(X, Y).
      reach(X, Z) :- reach(X, Y), reach(Y, Z).
    `
    const res = evaluateProgram(src)
    expect(res.contains('eligible', [vString('alice')])).toBe(true)
    expect(res.contains('eligible', [vString('bot')])).toBe(false)
    expect(res.contains('reach', [vInt(1), vInt(5)])).toBe(true)
    expect(res.query('reach')).toHaveLength(10) // C(5, 2) = 10 pairs
  })

  it('supports scoped rank(:), order-keyed negated proof obligations, and provenance through aggregates & multi-hop delegation revocation', () => {
    const src = `
      relation revoke(GrantHash) base proof_key(hash-keyed: GrantHash);
      relation release_lock(Branch, Height) base proof_key(order-keyed: Branch, Height);

      // Multi-hop delegation chain
      deleg("g1", "owner", "mgr").
      deleg("g2", "mgr", "lead").
      deleg("g3", "lead", "dev").

      active_deleg(A, B) :- deleg(G, A, B), not revoke(G).
      trusts(A, B) :- active_deleg(A, B).
      trusts(A, C) :- trusts(A, B), active_deleg(B, C).

      // Order-keyed negation
      branch("main", 5).
      unlocked(B, H) :- branch(B, H), not release_lock(B, H).

      // Scoped rank
      bid("item1", "u2", 200).
      bid("item1", "u1", 100).
      top_bid(Item, User, R) :-
        rank(Item, Price, R : bid(Item, User, Price)),
        R == 1.
    `
    const before = evaluateProgram(src)
    expect(before.contains('trusts', [vString('owner'), vString('dev')])).toBe(true)

    const delegProof = before.prove('trusts', [vString('owner'), vString('dev')])
    expect(delegProof).not.toBeNull()
    expect(delegProof!.supportingFacts).toHaveLength(3)
    expect(delegProof!.negatedAtoms).toHaveLength(3)
    expect(delegProof!.negatedAtoms.every(n => n.keyMode === 'hash-keyed' && n.hashedKeyHex !== undefined)).toBe(true)

    // Order-keyed negation omits hashedKeyHex and preserves exact canonical key values
    const lockProof = before.prove('unlocked', [vString('main'), vInt(5)])
    expect(lockProof).not.toBeNull()
    expect(lockProof!.negatedAtoms).toHaveLength(1)
    expect(lockProof!.negatedAtoms[0]?.keyMode).toBe('order-keyed')
    expect(lockProof!.negatedAtoms[0]?.hashedKeyHex).toBeUndefined()
    expect(lockProof!.negatedAtoms[0]?.keyValues).toEqual([vString('main'), vInt(5)])

    // Scoped rank winner & provenance
    expect(before.contains('top_bid', [vString('item1'), vString('u1'), vInt(1)])).toBe(true)
    const rankProof = before.prove('top_bid', [vString('item1'), vString('u1'), vInt(1)])
    expect(rankProof?.supportingFacts).toHaveLength(1)

    // Revoking middle link g2 retracts trusts("owner", "lead") and trusts("owner", "dev")
    const after = evaluateProgram(src, { facts: { revoke: [[vString('g2')]] } })
    expect(after.contains('trusts', [vString('owner'), vString('mgr')])).toBe(true)
    expect(after.contains('trusts', [vString('owner'), vString('lead')])).toBe(false)
    expect(after.contains('trusts', [vString('owner'), vString('dev')])).toBe(false)
  })
})

describe('Standard Presets end-to-end validation', () => {
  it('Preset 1: attestedAdmission checks the issuer of every invite, grant and revocation', () => {
    const logId = vString('log:issuers')
    const grant = (hash: string, issuer: string, subject: string, action: string) =>
      [vString(hash), vString(issuer), vString(subject), vString(action), logId, vInt(0), vInt(5000), logId]
    const res = evaluateProgram(ATTESTED_ADMISSION_RULES, {
      enforceIngressProfile: true,
      facts: {
        config: [
          [vString('log_id'), logId],
          [vString('authority_time'), vInt(1000)],
        ],
        resource_item: [[logId]],
        admitted: [
          [vString('dev-owner'), vString('owner')],
          [vString('dev-admin'), vString('admin')],
          [vString('dev-writer'), vString('writer')],
        ],
        invite: [
          // A writer may not invite anyone; an admin may invite a writer but not an admin.
          [vString('inv-writer'), vString('dev-writer'), vString('writer'), vInt(5), vInt(5000), logId],
          [vString('inv-admin-w'), vString('dev-admin'), vString('writer'), vInt(5), vInt(5000), logId],
          [vString('inv-admin-a'), vString('dev-admin'), vString('admin'), vInt(5), vInt(5000), logId],
          [vString('inv-owner-a'), vString('dev-owner'), vString('admin'), vInt(5), vInt(5000), logId],
        ],
        invite_redemption: [
          [vString('inv-writer'), vString('dev-x1'), vInt(10), vString('f1')],
          [vString('inv-admin-w'), vString('dev-x2'), vInt(11), vString('f2')],
          [vString('inv-admin-a'), vString('dev-x3'), vInt(12), vString('f3')],
          [vString('inv-owner-a'), vString('dev-x4'), vInt(13), vString('f4')],
        ],
        grant: [
          // Self-issued escalation, attenuated delegation, and an owner grant revoked by a stranger.
          grant('g-self', 'dev-writer', 'dev-writer', 'admit'),
          grant('g-attenuated', 'dev-writer', 'dev-guest', 'write'),
          grant('g-owner', 'dev-owner', 'dev-guest', 'bind'),
          grant('g-revoked', 'dev-owner', 'dev-guest', 'scope:deploy'),
        ],
        revoke: [
          [vString('g-owner'), vString('dev-writer'), vInt(900)],
          [vString('g-revoked'), vString('dev-owner'), vInt(900)],
        ],
      },
    })
    const can = (who: string, action: string) => res.queryCan(vString(who), vString(action), logId).allowed

    expect(can('dev-x1', 'read')).toBe(false)
    expect(can('dev-x2', 'write')).toBe(true)
    expect(can('dev-x3', 'admit')).toBe(false)
    expect(can('dev-x4', 'admit')).toBe(true)

    expect(can('dev-writer', 'admit')).toBe(false)
    expect(can('dev-guest', 'write')).toBe(true)
    expect(can('dev-guest', 'bind')).toBe(true)
    expect(can('dev-guest', 'scope:deploy')).toBe(false)
  })

  it('Preset 1: attestedAdmission (self-admission freshness, roles/scopes/expiry, ranked invites, guardians, rotation-on-removal, subject:device downgrade guard)', () => {
    const logId = vString('log:demo')
    const validAttestPayload = fromJs({ subject: 'device', account: 'acct:alice', nonce: 'n1' })
    const agentAttestRec = fromJs({ subject: 'agent', account: 'acct:alice' })
    const deviceAttestRec = fromJs({ subject: 'device', account: 'acct:alice' })

    const res = evaluateProgram(ATTESTED_ADMISSION_RULES, {
      enforceIngressProfile: true,
      hooks: {
        attests: (issuer, payload) =>
          valuesEqual(issuer, vString('oauth:google')) && valuesEqual(payload, validAttestPayload),
        suiteCheck: (suite, args) =>
          valuesEqual(suite, vString('sha256:pq-mls-v1')) &&
          valuesEqual(args[0]!, vString('mls_exclude')) &&
          valuesEqual(args[1]!, vString('grp:mls')) &&
          valuesEqual(args[2]!, vInt(2)),
      },
      facts: {
        config: [
          [vString('log_id'), logId],
          [vString('clock_mode'), vString('sequenced')],
          [vString('authority_time'), vInt(1000)],
          [vString('max_attestation_skew'), vInt(300)],
          [vString('downgrade_axis'), vString('admission')],
        ],
        trusted_issuer: [[vString('oauth:google')]],
        owner_account: [[vString('acct:alice')]],
        account_role: [
          [vString('acct:alice'), vString('owner')],
          [vString('acct:bob'), vString('writer')],
        ],
        resource_item: [[logId]],
        trust_axis_target: [[vString('admission')]],
        // Self-admission: dev-alice fresh & valid, dev-stale expired, dev-wrong-log wrong target
        join_attestation: [
          [vString('dev-alice'), vString('acct:alice'), vString('oauth:google'), validAttestPayload, vInt(900), vInt(1500), logId],
          [vString('dev-stale'), vString('acct:alice'), vString('oauth:google'), validAttestPayload, vInt(500), vInt(950), logId],
          [vString('dev-wrong-log'), vString('acct:alice'), vString('oauth:google'), validAttestPayload, vInt(900), vInt(1500), vString('log:other')],
        ],
        // Admin agent + owner device attestations for downgrade guard
        device_attestation_record: [
          [vString('dev-alice'), vString('acct:alice'), deviceAttestRec],
          [vString('dev-agent'), vString('acct:alice'), agentAttestRec],
        ],
        // Explicit grants & scopes: dev-agent gets admin role via invite, plus active & revoked scopes
        scope_grant: [
          [vString('sg-ok'), vString('dev-alice'), vString('dev-bob-rec'), vString('scope:deploy'), logId, vInt(500), vInt(2000), logId],
          [vString('sg-rev'), vString('dev-alice'), vString('dev-bob-rec'), vString('scope:delete'), logId, vInt(500), vInt(2000), logId],
        ],
        revoke: [[vString('sg-rev'), vString('dev-alice'), vInt(990)]],
        // Ranked invite (maxUses = 2): dev-agent & dev-inv1 admitted, dev-inv2 exceeds maxUses!
        invite: [
          [vString('inv-1'), vString('dev-alice'), vString('admin'), vInt(2), vInt(2000), logId],
        ],
        invite_redemption: [
          [vString('inv-1'), vString('dev-agent'), vInt(100), vString('f1')],
          [vString('inv-1'), vString('dev-inv1'), vInt(110), vString('f2')],
          [vString('inv-1'), vString('dev-inv2'), vInt(120), vString('f3')],
        ],
        // Guardians & 2-of-3 social recovery for acct:bob
        guardian: [
          [vString('acct:bob'), vString('g1')],
          [vString('acct:bob'), vString('g2')],
          [vString('acct:bob'), vString('g3')],
        ],
        recovery_threshold: [[vString('acct:bob'), vInt(2)]],
        recovery_request: [
          [vString('dev-bob-rec'), vString('acct:bob'), logId],
          [vString('dev-bob-fail'), vString('acct:bob'), logId],
        ],
        recovery_approval: [
          [vString('acct:bob'), vString('dev-bob-rec'), vString('g1')],
          [vString('acct:bob'), vString('dev-bob-rec'), vString('g2')],
          [vString('acct:bob'), vString('dev-bob-fail'), vString('g1')],
        ],
        // Rotation-on-removal: grp:treekem rotated excluding dev-gone; grp:unrotated still blocked; grp:mls cleared via suite_check
        member_removed: [
          [vString('grp:treekem'), vString('dev-gone'), vInt(1)],
          [vString('grp:unrotated'), vString('dev-gone'), vInt(1)],
          [vString('grp:mls'), vString('dev-gone'), vInt(1)],
        ],
        group_epoch_rotated: [
          [vString('grp:treekem'), vInt(2), vString('treekem'), vString('ok')],
          [vString('grp:mls'), vInt(2), vString('sha256:pq-mls-v1'), vString('mls-commit-2')],
        ],
        group_write_attempt: [
          [vString('grp:treekem'), vInt(1)],
          [vString('grp:unrotated'), vInt(1)],
          [vString('grp:mls'), vInt(1)],
        ],
      },
    })

    // Self-admission & freshness & logTargets
    expect(res.queryCan(vString('dev-alice'), vString('admin'), logId).allowed).toBe(true)
    expect(res.queryCan(vString('dev-alice'), vString('write'), logId).allowed).toBe(true) // via role_implies!
    expect(res.queryCan(vString('dev-stale'), vString('read'), logId).allowed).toBe(false)
    expect(res.queryCan(vString('dev-wrong-log'), vString('read'), logId).allowed).toBe(false)

    // Ranked invites (maxUses = 2)
    expect(res.contains('invite_admitted', [vString('dev-agent'), vString('admin'), vString('inv-1'), vInt(1)])).toBe(true)
    expect(res.contains('invite_admitted', [vString('dev-inv1'), vString('admin'), vString('inv-1'), vInt(2)])).toBe(true)
    expect(res.queryCan(vString('dev-inv2'), vString('read'), logId).allowed).toBe(false)

    // Guardians & scopes & revocations
    expect(res.queryCan(vString('dev-bob-rec'), vString('write'), logId).allowed).toBe(true)
    expect(res.queryCan(vString('dev-bob-fail'), vString('write'), logId).allowed).toBe(false)
    expect(res.queryCan(vString('dev-bob-rec'), vString('scope:deploy'), logId).allowed).toBe(true)
    expect(res.queryCan(vString('dev-bob-rec'), vString('scope:delete'), logId).allowed).toBe(false)

    // Rotation-on-removal
    expect(res.contains('group_epoch_valid', [vString('grp:treekem'), vInt(1)])).toBe(true)
    expect(res.contains('group_write_blocked', [vString('grp:unrotated'), vInt(1)])).toBe(true)
    expect(res.contains('group_epoch_valid', [vString('grp:mls'), vInt(1)])).toBe(true)

    // Paranoid subject:'device' downgrade guard: owner device allowed, admin agent denied!
    const devDowngrade = res.queryCan(vString('dev-alice'), vString('downgrade_axis'), vString('admission'))
    expect(devDowngrade.allowed).toBe(true)
    expect(devDowngrade.provenance?.verifiedHooks.some(h => h.name === 'attests')).toBe(true)
    expect(res.queryCan(vString('dev-agent'), vString('downgrade_axis'), vString('admission')).allowed).toBe(false)

    // Under author clock (no sequencer), self-admission is disabled!
    const authorClockRes = evaluateProgram(ATTESTED_ADMISSION_RULES, {
      hooks: { attests: () => true },
      facts: {
        config: [
          [vString('log_id'), logId],
          [vString('clock_mode'), vString('authored')],
          [vString('authority_time'), vInt(1000)],
          [vString('max_attestation_skew'), vInt(300)],
        ],
        trusted_issuer: [[vString('oauth:google')]],
        account_role: [[vString('acct:alice'), vString('owner')]],
        resource_item: [[logId]],
        join_attestation: [
          [vString('dev-alice'), vString('acct:alice'), vString('oauth:google'), validAttestPayload, vInt(900), vInt(1500), logId],
        ],
      },
    })
    expect(authorClockRes.queryCan(vString('dev-alice'), vString('read'), logId).allowed).toBe(false)
  })

  it('Preset 2: openAdmission (zero-OAuth join, revocation, and seals)', () => {
    const logId = vString('log:public')
    const res = evaluateProgram(OPEN_ADMISSION_RULES, {
      enforceIngressProfile: true,
      facts: {
        config: [[vString('log_id'), logId]],
        open_role: [[vString('writer')]],
        open_join: [
          [vString('anon-1'), vString('writer'), vInt(1), logId],
          [vString('anon-banned'), vString('writer'), vInt(2), logId],
          [vString('anon-admin'), vString('admin'), vInt(3), logId],
        ],
        admitted: [[vString('owner-1'), vString('owner')]],
        revoked_device: [[vString('anon-banned')]],
        grant: [
          [vString('g-bind'), vString('owner-1'), vString('owner-1'), vString('bind'), logId, logId],
          [vString('g-self'), vString('anon-1'), vString('anon-1'), vString('admit'), logId, logId],
          [vString('g-write'), vString('owner-1'), vString('guest'), vString('write'), logId, logId],
        ],
        revoke: [[vString('g-write'), vString('anon-1')]],
        seal: [[vString('bind'), logId]],
      },
    })
    // The owner holds every role-implied capability; open joiners cannot grant themselves more,
    // and only a grant's issuer or an owner can revoke it.
    expect(res.queryCan(vString('owner-1'), vString('admit'), logId).allowed).toBe(true)
    expect(res.queryCan(vString('anon-1'), vString('read'), logId).allowed).toBe(true)
    expect(res.queryCan(vString('anon-1'), vString('admit'), logId).allowed).toBe(false)
    expect(res.queryCan(vString('guest'), vString('write'), logId).allowed).toBe(true)
    expect(res.queryCan(vString('anon-1'), vString('write'), logId).allowed).toBe(true)
    expect(res.queryCan(vString('anon-banned'), vString('write'), logId).allowed).toBe(false)
    expect(res.queryCan(vString('anon-admin'), vString('write'), logId).allowed).toBe(false)
    // Seal blocks bind even with explicit grant
    expect(res.queryCan(vString('owner-1'), vString('bind'), logId).allowed).toBe(false)
  })

  it('Preset 3: multisigAdmission (M-of-N admission and M-of-N revocation)', () => {
    const logId = vString('log:treasury')
    const res = evaluateProgram(MULTISIG_ADMISSION_RULES, {
      enforceIngressProfile: true,
      facts: {
        config: [
          [vString('log_id'), logId],
          [vString('admission_threshold'), vInt(2)],
          [vString('revocation_threshold'), vInt(2)],
        ],
        approver: [[vString('a1')], [vString('a2')], [vString('a3')], [vString('a-rev')]],
        revoked_approver: [[vString('a-rev')]],
        admit_proposal: [
          [vString('dev-ok'), vString('writer'), logId],
          [vString('dev-short'), vString('writer'), logId],
          [vString('dev-revoked'), vString('writer'), logId],
        ],
        admit_approval: [
          [vString('dev-ok'), vString('writer'), vString('a1')],
          [vString('dev-ok'), vString('writer'), vString('a2')],
          // dev-short has 1 active + 1 revoked approver -> only 1 < 2
          [vString('dev-short'), vString('writer'), vString('a1')],
          [vString('dev-short'), vString('writer'), vString('a-rev')],
          [vString('dev-revoked'), vString('writer'), vString('a1')],
          [vString('dev-revoked'), vString('writer'), vString('a2')],
        ],
        revoke_proposal: [[vString('dev-revoked')]],
        revoke_approval: [
          [vString('dev-revoked'), vString('a2')],
          [vString('dev-revoked'), vString('a3')],
        ],
      },
    })
    expect(res.queryCan(vString('dev-ok'), vString('write'), logId).allowed).toBe(true)
    expect(res.queryCan(vString('dev-short'), vString('write'), logId).allowed).toBe(false)
    expect(res.queryCan(vString('dev-revoked'), vString('write'), logId).allowed).toBe(false)
  })

  it('Preset 4: settlementAndHistory (quorum settled, all 8 history kinds, takeover fences, conflicts, equivocation vs supersession)', () => {
    const res = evaluateProgram(SETTLEMENT_AND_HISTORY_RULES, {
      enforceIngressProfile: true,
      facts: {
        config: [[vString('clock_time'), vInt(10_000)]],
        // Committee statements & quorum settlement
        committee: [
          [vString('c-seq'), vInt(1), vString('seq-1')],
          [vString('c-bft'), vInt(1), vString('v1')],
          [vString('c-bft'), vInt(1), vString('v2')],
          [vString('c-bft'), vInt(1), vString('v3')],
        ],
        threshold: [
          [vString('c-seq'), vInt(1), vInt(1)],
          [vString('c-bft'), vInt(1), vInt(2)],
        ],
        contract_kind: [
          [vString('c-seq'), vInt(1), vString('sequencer')],
          [vString('c-bft'), vInt(1), vString('committee')],
          [vString('c-conflict'), vInt(1), vString('sequencer')],
        ],
        statement: [
          // Sequencer statement at height 10 and post-takeover superseded statement at height 11
          [vString('st-seq-10'), vString('c-seq'), vInt(1), vInt(10)],
          [vString('st-seq-11-old'), vString('c-seq'), vInt(1), vInt(11)],
          // BFT committee statement at height 5 + same-epoch equivocation at height 6!
          [vString('st-bft-5'), vString('c-bft'), vInt(1), vInt(5)],
          [vString('st-bft-6a'), vString('c-bft'), vInt(1), vInt(6)],
          [vString('st-bft-6b'), vString('c-bft'), vInt(1), vInt(6)],
        ],
        signs: [
          [vString('seq-1'), vString('st-seq-10')],
          [vString('seq-1'), vString('st-seq-11-old')],
          [vString('v1'), vString('st-bft-5')],
          [vString('v2'), vString('st-bft-5')],
          // Same-epoch equivocation on st-bft-6a and st-bft-6b
          [vString('v1'), vString('st-bft-6a')],
          [vString('v2'), vString('st-bft-6a')],
          [vString('v1'), vString('st-bft-6b')],
          [vString('v3'), vString('st-bft-6b')],
          // History admission signatures
          [vString('fsig-1'), vString('fr-1')],
          [vString('m1'), vString('mfr-1')],
          [vString('m2'), vString('mfr-1')],
          // Takeover signatures
          [vString('standby-ok'), vString('tk-seq-timed')],
          [vString('standby-revoked'), vString('tk-revoked-standby')],
          [vString('gov-1'), vString('tk-bft-below-cert')],
          [vString('gov-2'), vString('tk-bft-below-cert')],
          [vString('gov-1'), vString('tk-conf-1')],
          [vString('gov-2'), vString('tk-conf-1')],
          [vString('gov-1'), vString('tk-conf-2')],
          [vString('gov-2'), vString('tk-conf-2')],
        ],
        // All 8 history admission kinds
        domain_history_kind: [
          [vString('d-open'), vString('open')],
          [vString('d-sf'), vString('signed-frontier')],
          [vString('d-tq'), vString('threshold-quorum')],
          [vString('d-mq'), vString('member-quorum')],
          [vString('d-opt'), vString('optimistic-challenge')],
          [vString('d-ma'), vString('merkle-anchor')],
          [vString('d-pc'), vString('pinned-checkpoint')],
          [vString('d-pf'), vString('pinnedFrontier')],
        ],
        candidate_item: [
          [vString('d-open'), vString('it-open'), vString('none'), vInt(1)],
          [vString('d-sf'), vString('it-sf'), vString('fr-1'), vInt(1)],
          [vString('d-tq'), vString('it-tq'), vString('st-bft-5'), vInt(5)],
          [vString('d-mq'), vString('it-mq'), vString('mfr-1'), vInt(1)],
          [vString('d-opt'), vString('it-opt-ok'), vString('prop-ok'), vInt(1)],
          [vString('d-opt'), vString('it-opt-challenged'), vString('prop-bad'), vInt(1)],
          [vString('d-ma'), vString('it-ma'), vString('st-anchor'), vInt(1)],
          [vString('d-pc'), vString('it-pc'), vString('cp-hash-7'), vInt(7)],
          [vString('d-pf'), vString('it-pf'), vString('pfr-9'), vInt(9)],
        ],
        frontier_signer: [[vString('d-sf'), vString('fsig-1')]],
        active_member: [
          [vString('d-mq'), vString('m1')],
          [vString('d-mq'), vString('m2')],
        ],
        member_quorum_threshold: [[vString('d-mq'), vInt(2)]],
        optimistic_proposal: [
          [vString('d-opt'), vString('prop-ok'), vInt(1000), vInt(5000)],
          [vString('d-opt'), vString('prop-bad'), vInt(1000), vInt(5000)],
        ],
        valid_challenge: [[vString('prop-bad'), vString('challenger-1')]],
        anchor_proof: [[vString('st-anchor'), vString('anchor-root-1')]],
        trusted_anchor: [[vString('anchor-root-1')]],
        pinned_checkpoint: [[vString('d-pc'), vInt(7), vString('cp-hash-7')]],
        pinned_frontier: [[vString('d-pf'), vString('pfr-9')]],
        // Takeover, fences, revocations, conflicts
        recovery_fence: [
          [vString('c-seq'), vInt(10)],
          [vString('c-bft'), vInt(1)],
          [vString('c-conflict'), vInt(1)],
        ],
        recovery_signer: [
          [vString('c-bft'), vString('gov-1')],
          [vString('c-bft'), vString('gov-2')],
          [vString('c-conflict'), vString('gov-1')],
          [vString('c-conflict'), vString('gov-2')],
        ],
        revoked_recovery_signer: [[vString('c-seq'), vString('standby-revoked'), vInt(9)]],
        takeover_threshold: [
          [vString('c-bft'), vInt(1), vInt(2)],
          [vString('c-conflict'), vInt(1), vInt(2)],
        ],
        timed_takeover_allowed: [[vString('c-seq'), vInt(1)]],
        takeover_standby: [
          [vString('c-seq'), vInt(1), vString('standby-ok')],
          [vString('c-seq'), vInt(1), vString('standby-revoked')],
        ],
        takeover_proposal: [
          // Valid timed takeover on sequencer at height 10 (at fence 10)
          [vString('tk-seq-timed'), vString('c-seq'), vInt(1), vInt(2), vInt(10), vString('timed')],
          // Revoked standby trying to self-resurrect at height 8 (below fence & revoked!)
          [vString('tk-revoked-standby'), vString('c-seq'), vInt(1), vInt(2), vInt(8), vString('timed')],
          // Committee finality violation: governed takeover trying to anchor at height 4 below certified height 5!
          [vString('tk-bft-below-cert'), vString('c-bft'), vInt(1), vInt(2), vInt(4), vString('governed')],
          // Competing takeovers on c-conflict epoch 1 -> must halt!
          [vString('tk-conf-1'), vString('c-conflict'), vInt(1), vInt(2), vInt(5), vString('governed')],
          [vString('tk-conf-2'), vString('c-conflict'), vInt(1), vInt(3), vInt(5), vString('governed')],
        ],
      },
    })

    // Quorum settled
    expect(res.contains('settled', [vString('st-bft-5')])).toBe(true)
    expect(res.contains('settled', [vString('st-seq-10')])).toBe(true)

    // All 8 history admission kinds
    expect(res.contains('history_admitted', [vString('d-open'), vString('it-open')])).toBe(true)
    expect(res.contains('history_admitted', [vString('d-sf'), vString('it-sf')])).toBe(true)
    expect(res.contains('history_admitted', [vString('d-tq'), vString('it-tq')])).toBe(true)
    expect(res.contains('history_admitted', [vString('d-mq'), vString('it-mq')])).toBe(true)
    expect(res.contains('history_admitted', [vString('d-opt'), vString('it-opt-ok')])).toBe(true)
    expect(res.contains('history_admitted', [vString('d-opt'), vString('it-opt-challenged')])).toBe(false)
    expect(res.contains('history_admitted', [vString('d-ma'), vString('it-ma')])).toBe(true)
    expect(res.contains('history_admitted', [vString('d-pc'), vString('it-pc')])).toBe(true)
    expect(res.contains('history_admitted', [vString('d-pf'), vString('it-pf')])).toBe(true)

    // Timed takeover succeeded, revoked standby rejected, committee finality protected
    expect(res.contains('takeover_activated', [vString('tk-seq-timed'), vString('c-seq'), vInt(1), vInt(2), vInt(10)])).toBe(true)
    expect(res.contains('takeover_activated', [vString('tk-revoked-standby'), vString('c-seq'), vInt(1), vInt(2), vInt(8)])).toBe(false)
    expect(res.contains('takeover_activated', [vString('tk-bft-below-cert'), vString('c-bft'), vInt(1), vInt(2), vInt(4)])).toBe(false)

    // Competing takeovers detected and halted!
    expect(res.contains('has_takeover_conflict', [vString('c-conflict'), vInt(1)])).toBe(true)
    expect(res.contains('takeover_activated', [vString('tk-conf-1'), vString('c-conflict'), vInt(1), vInt(2), vInt(5)])).toBe(false)

    // Same-epoch equivocation vs epoch supersession
    expect(res.contains('equivocation', [vString('c-bft'), vInt(1), vInt(6), vString('st-bft-6a'), vString('st-bft-6b')])).toBe(true)
    expect(res.contains('superseded', [vString('c-seq'), vInt(1), vInt(11), vString('st-seq-11-old')])).toBe(true)
    // Old-epoch superseded statement is NOT slashable equivocation!
    expect(res.query('equivocation').every(t => !valuesEqual(t[0]!, vString('c-seq')))).toBe(true)
  })

  it('Preset 5: publishingAndBuilders (releases, routing, servable verified builds, service-enforced read ACLs, retention, sanctions)', () => {
    const res = evaluateProgram(PUBLISHING_AND_BUILDERS_RULES, {
      enforceIngressProfile: true,
      hooks: {
        derives: (drv, out) =>
          (valuesEqual(drv, vString('drv-good')) && valuesEqual(out, vString('tree-v2'))) ||
          (valuesEqual(drv, vString('drv-bad')) && valuesEqual(out, vString('tree-bad'))),
      },
      facts: {
        config: [
          [vString('log_id'), vString('log:site')],
          [vString('default_branch'), vString('main')],
          [vString('public_read_enabled'), vString('true')],
        ],
        release: [
          [vString('main'), vString('tree-v1'), vInt(1)],
          [vString('main'), vString('tree-v2'), vInt(2)],
          [vString('canary'), vString('tree-bad'), vInt(1)],
          [vString('supervisor'), vString('tree-sup'), vInt(1)],
        ],
        require_verified_build: [[vString('main')], [vString('canary')]],
        trusted_builder: [[vString('builder-ok')], [vString('builder-rogue')]],
        claim: [
          [vString('builder-ok'), vString('drv-good'), vString('tree-v2')],
          [vString('builder-rogue'), vString('drv-bad'), vString('tree-bad')],
        ],
        challenge: [[vString('auditor'), vString('builder-rogue'), vString('drv-bad'), vString('tree-honest')]],
        challenge_verdict: [[vString('drv-bad'), vString('builder-rogue'), vString('guilty')]],
        // Routing & branch read ACLs
        visitor: [[vString('acct:boss')], [vString('acct:guest')]],
        log_member: [[vString('acct:boss')]],
        route: [
          [vString('acct:boss'), vString('supervisor'), vInt(1)],
          [vString('acct:boss'), vString('main'), vInt(5)],
        ],
        branch_read_policy: [
          [vString('main'), vString('all')],
          [vString('supervisor'), vString('restricted')],
        ],
        hidden_branch: [[vString('supervisor')]],
        branch_read_allow: [[vString('supervisor'), vString('acct:boss')]],
        branch_read_request: [
          [vString('acct:guest'), vString('main')],
          [vString('acct:guest'), vString('supervisor')],
          [vString('acct:boss'), vString('supervisor')],
        ],
        // Public retention
        retain_authorized: [[vString('acct:boss'), vString('log:site')]],
        retention: [
          [vString('log:site'), vString('acct:boss'), vString('root-keep')],
          [vString('log:site'), vString('acct:boss'), vString('root-drop')],
        ],
        retention_released: [[vString('log:site'), vString('root-drop')]],
      },
    })

    // Latest release & verified build vs sanctioned builder
    expect(res.contains('servable', [vString('main'), vString('tree-v2')])).toBe(true)
    expect(res.contains('servable', [vString('main'), vString('tree-v1')])).toBe(false)
    expect(res.contains('sanctioned_builder', [vString('builder-rogue')])).toBe(true)
    expect(res.contains('servable', [vString('canary'), vString('tree-bad')])).toBe(false)
    expect(res.contains('servable', [vString('supervisor'), vString('tree-sup')])).toBe(true)

    // Per-participant routing
    expect(res.contains('resolved_branch', [vString('acct:boss'), vString('supervisor')])).toBe(true)
    expect(res.contains('resolved_branch', [vString('acct:guest'), vString('main')])).toBe(true)

    // Service-enforced branch read ACLs carry enforcement: 'service'
    expect(res.contains('can_read_branch', [vString('acct:guest'), vString('main')])).toBe(true)
    expect(res.contains('can_read_branch', [vString('acct:guest'), vString('supervisor')])).toBe(false)
    expect(res.contains('can_read_branch', [vString('acct:boss'), vString('supervisor')])).toBe(true)
    const readProof = res.prove('can_read_branch', [vString('acct:boss'), vString('supervisor')])
    expect(readProof?.enforcement).toBe('service')

    // Retention
    expect(res.contains('retained_root', [vString('log:site'), vString('root-keep')])).toBe(true)
    expect(res.contains('retained_root', [vString('log:site'), vString('root-drop')])).toBe(false)
  })

  it('Preset 6: fuelAndNotifications (fuel_budget, unmetered, tumbling quotas + GC, prepaid gas, ingress rate limits, bad_notice revocation)', () => {
    const baseFacts = {
      config: [
        [vString('clock_time'), vInt(125_000)],
        [vString('ingress_rate_limit'), vInt(3)],
        [vString('ingress_window_ms'), vInt(60_000)],
        [vString('bad_notice_threshold'), vInt(2)],
        [vString('paranoid_fuel_metered'), vString('true')],
      ],
      principal_active: [[vString('alice')], [vString('spammer')]],
      fuel_request: [
        [vString('alice'), vString('notes')],
        [vString('spammer'), vString('notes')],
      ],
      topic_default_fuel: [[vString('notes'), vInt(10_000)]],
      unmetered_allow: [[vString('alice'), vString('notes')]],
      fuel_quota_cap: [[vString('notes'), vInt(500)]],
      fuel_usage: [
        // Expired bucket 0 (t=10_000) -> GC'd at currentTime=125_000 (bucket 2)!
        [vString('alice'), vString('notes'), vString('old-1'), vInt(9999), vInt(10_000)],
        // Current bucket 2: alice used 200 <= 500; spammer used 600 > 500
        [vString('alice'), vString('notes'), vString('f1'), vInt(200), vInt(121_000)],
        [vString('spammer'), vString('notes'), vString('f2'), vInt(350), vInt(121_000)],
        [vString('spammer'), vString('notes'), vString('f3'), vInt(250), vInt(122_000)],
      ],
      // Prepaid smart-contract gas check
      tx_gas_request: [
        [vString('tx-ok'), vString('alice'), vString('ledger'), vInt(50_000), vInt(2)],
        [vString('tx-broke'), vString('spammer'), vString('ledger'), vInt(50_000), vInt(2)],
      ],
      prepaid_balance: [
        [vString('alice'), vInt(100_000)],
        [vString('spammer'), vInt(100)],
      ],
      domain_per_fact_cap: [[vString('ledger'), vInt(20_000)]],
      // Tumbling ingress rate window (limit = 3): alice has 2 in bucket 2 (+ 5 expired in bucket 0!)
      ingress_event: [
        [vString('alice'), vString('old-e1'), vInt(5_000)],
        [vString('alice'), vString('old-e2'), vInt(6_000)],
        [vString('alice'), vString('old-e3'), vInt(7_000)],
        [vString('alice'), vString('e1'), vInt(121_000)],
        [vString('alice'), vString('e2'), vInt(122_000)],
      ],
      // Notification capability + bad_notice K=2 revocation
      label_holder: [
        [vString('grp:chat'), vString('alice')],
        [vString('grp:chat'), vString('spammer')],
        [vString('grp:chat'), vString('bob')],
        [vString('grp:chat'), vString('carol')],
      ],
      bad_notice: [
        [vString('grp:chat'), vString('spammer'), vString('n1'), vString('bob')],
        [vString('grp:chat'), vString('spammer'), vString('n2'), vString('bob')],
        // Alice has only 1 confirmed bad notice (< K=2)
        [vString('grp:chat'), vString('alice'), vString('n3'), vString('bob')],
      ],
      bad_notice_confirm: [
        [vString('grp:chat'), vString('spammer'), vString('n1'), vString('carol')],
        [vString('grp:chat'), vString('spammer'), vString('n2'), vString('carol')],
        [vString('grp:chat'), vString('alice'), vString('n3'), vString('carol')],
      ],
    }

    const res = evaluateProgram(FUEL_AND_NOTIFICATIONS_RULES, {
      enforceIngressProfile: true,
      currentTime: 125_000n,
      facts: baseFacts,
    })

    // Expired bucket tuples evicted!
    expect(res.gcStats.expiredTuples).toBe(4)

    // Unmetered disabled under paranoid_fuel_metered
    expect(res.contains('fuel_unmetered', [vString('alice'), vString('notes')])).toBe(false)

    // Fuel budget: alice allowed (old 9999 was GC'd!), spammer denied (600 > 500)
    expect(res.contains('fuel_budget', [vString('alice'), vString('notes'), vInt(10_000)])).toBe(true)
    expect(res.contains('fuel_budget', [vString('spammer'), vString('notes'), vInt(10_000)])).toBe(false)

    // Prepaid gas capped at min_val(50_000, 20_000) = 20_000; broke tx rejected
    expect(res.contains('prepaid_fuel_budget', [vString('tx-ok'), vString('alice'), vString('ledger'), vInt(20_000)])).toBe(true)
    expect(res.contains('prepaid_fuel_budget', [vString('tx-broke'), vString('spammer'), vString('ledger'), vInt(20_000)])).toBe(false)

    // Notify: alice allowed (2 < 3 rate limit, 1 < 2 bad notices), spammer revoked (2 >= 2 bad notices)!
    expect(res.queryCan(vString('alice'), vString('notify'), vString('grp:chat')).allowed).toBe(true)
    expect(res.contains('notify_revoked', [vString('grp:chat'), vString('spammer')])).toBe(true)
    expect(res.queryCan(vString('spammer'), vString('notify'), vString('grp:chat')).allowed).toBe(false)
  })

  it('Preset 7: paranoidAxes (3-axis configuration, Paranoid preset, blind-clock arrival check, downgrade guard)', () => {
    const devRec = fromJs({ subject: 'device' })
    const agentRec = fromJs({ subject: 'agent' })

    // Full Paranoid with arrival-ordered blind clock -> all checks pass!
    const paranoidValid = evaluateProgram(PARANOID_AXES_RULES, {
      enforceIngressProfile: true,
      facts: {
        trust_axis: [
          [vString('admission'), vString('hardened')],
          [vString('data_path'), vString('hardened')],
          [vString('metadata'), vString('hardened')],
        ],
        clock_config: [[vString('notes'), vString('blind'), vString('arrival')]],
        path_spec: [
          [vString('p-crypto'), vString('cryptographic')],
          [vString('p-service'), vString('service')],
        ],
        owner_admin_attestation: [
          [vString('owner-dev'), devRec],
          [vString('admin-agent'), agentRec],
        ],
        downgrade_request: [
          [vString('owner-dev'), vString('data_path')],
          [vString('admin-agent'), vString('data_path')],
        ],
      },
    })

    expect(paranoidValid.allChecksPassed).toBe(true)
    expect(paranoidValid.contains('paranoid_active', [vString('true')])).toBe(true)
    expect(paranoidValid.contains('passkey_keyring_allowed', [vString('true')])).toBe(false)
    expect(paranoidValid.contains('service_enforcement_allowed', [vString('true')])).toBe(false)
    expect(paranoidValid.contains('hosted_mcp_allowed', [vString('true')])).toBe(false)
    expect(paranoidValid.contains('layer2_opaque_tags_allowed', [vString('true')])).toBe(false)
    expect(paranoidValid.contains('layer1_wakeups_only', [vString('true')])).toBe(true)
    expect(paranoidValid.contains('path_allowed', [vString('p-crypto')])).toBe(true)
    expect(paranoidValid.contains('path_allowed', [vString('p-service')])).toBe(false)
    expect(paranoidValid.contains('can_downgrade_axis', [vString('owner-dev'), vString('data_path')])).toBe(true)
    expect(paranoidValid.contains('can_downgrade_axis', [vString('admin-agent'), vString('data_path')])).toBe(false)

    // Invalid axis combination: Hardened Metadata + blind clock using authored order -> reject check fails!
    const paranoidInvalid = evaluateProgram(PARANOID_AXES_RULES, {
      enforceIngressProfile: true,
      facts: {
        trust_axis: [
          [vString('admission'), vString('hardened')],
          [vString('data_path'), vString('hardened')],
          [vString('metadata'), vString('hardened')],
        ],
        clock_config: [[vString('notes'), vString('blind'), vString('authored')]],
      },
    })
    expect(paranoidInvalid.allChecksPassed).toBe(false)
    expect(
      paranoidInvalid.contains('invalid_axis_combination', [
        vString('notes'),
        vString('hardened_metadata_requires_arrival_order'),
      ]),
    ).toBe(true)
  })
})
