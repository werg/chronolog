/**
 * Layer 3 differential suite: `IncrementalDatalogViews` (the engine production authority
 * evaluation runs) maintained by random insert/retract deltas must equal a from-scratch
 * `reference.ts` evaluation after every step: every relation, every check, and (for the first,
 * from-scratch apply) the exact fuel and `FuelExhaustedError` boundary.
 */
import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import {
  DatalogJetUnsupportedError,
  evaluateProgram,
  getStandardJetAnalyzedProgram,
  standardJetInputToFacts,
  FuelExhaustedError,
  WasmAuthorityJet,
  IncrementalDatalogViews,
  analyzeProgram,
  parseProgram,
  tupleKeyHex,
  vFloat,
  vInt,
  vString,
  type AnalyzedProgram,
  type DatalogTuple,
  type DatalogValue,
  type JetGrantInput,
} from '../../datalog/src/index.js'

const BASE = ['e', 'g'] as const
const VALUES: readonly DatalogValue[] = [vInt(0), vInt(1), vInt(2), vInt(-1), vString('a'), vString('bb'), vFloat(1.5)]

const arbValue = fc.constantFrom(...VALUES)
const arbTuple: fc.Arbitrary<DatalogTuple> = fc.tuple(arbValue, arbValue)
const arbCompareOp = fc.constantFrom('<', '<=', '>', '>=', '==', '!=')

/**
 * One rule for derived relation `d{i}` (all relations binary). `lower` relations may be read
 * through negation / aggregates / rank; `d{i}` itself only positively (recursion), so every
 * generated program is stratifiable and finite.
 */
function arbRule(i: number): fc.Arbitrary<string> {
  const head = `d${i}`
  const lower = [...BASE, ...Array.from({ length: i }, (_, j) => `d${j}`)]
  const any = [...lower, head]
  const L = fc.constantFrom(...lower)
  const A = fc.constantFrom(...any)
  return fc.oneof(
    // join (possibly recursive)
    fc.tuple(A, L).map(([r1, r2]) => `${head}(X, Y) :- ${r1}(X, Z), ${r2}(Z, Y).`),
    // stratified negation
    fc.tuple(L, L).map(([r1, r2]) => `${head}(X, Y) :- ${r1}(X, Y), not ${r2}(X, Y).`),
    fc.tuple(L, L).map(([r1, r2]) => `${head}(X, Y) :- ${r1}(X, Y), not ${r2}(Y, _).`),
    // typed comparisons (mixed kinds and NaN-free floats never satisfy < etc.)
    fc.tuple(L, arbCompareOp).map(([r1, op]) => `${head}(X, Y) :- ${r1}(X, Y), X ${op} Y.`),
    fc.tuple(L, arbCompareOp, fc.integer({ min: 0, max: 3 })).map(([r1, op, k]) => `${head}(X, Y) :- ${r1}(X, Y), Y ${op} ${k}.`),
    // `==` binding an unbound variable, and a named `_Y` join variable
    L.map(r1 => `${head}(X, Y) :- ${r1}(X, _W), Y == X.`),
    fc.tuple(L, L).map(([r1, r2]) => `${head}(X, Y) :- ${r1}(_K, X), ${r2}(_K, Y).`),
    // arithmetic binding (non-int operands yield no match)
    L.map(r1 => `${head}(X, Y) :- ${r1}(X, Z), Y = Z + 1, Y < 4.`),
    // aggregates
    fc.tuple(L, L).map(([r1, r2]) => `${head}(X, N) :- ${r1}(X, _), N = count(Y : ${r2}(X, Y)).`),
    fc.tuple(L, L, fc.integer({ min: 1, max: 3 })).map(([r1, r2, k]) => `${head}(X, X) :- ${r1}(X, _), count(Y : ${r2}(X, Y)) >= ${k}.`),
    fc.tuple(L, L).map(([r1, r2]) => `${head}(X, M) :- ${r1}(X, _), M = max(Y : ${r2}(X, Y)).`),
    fc.tuple(L, L).map(([r1, r2]) => `${head}(X, S) :- ${r1}(X, _), S = sum(Y : ${r2}(X, Y), Y >= 0).`),
    // ordered rank (ties broken by the canonical binding key)
    L.map(r1 => `${head}(X, R) :- ${r1}(X, Y), rank(X, Y, R).`),
    L.map(r1 => `${head}(Y, R) :- ${r1}(X, Y), rank(X, 0, R), R <= 2.`),
  )
}

const arbProgram: fc.Arbitrary<string> = fc
  .record({
    rules: fc.tuple(...[0, 1, 2, 3].map(i => fc.array(arbRule(i), { minLength: 1, maxLength: 2 }))),
    chkRel: fc.constantFrom('d0', 'd1', 'd2', 'd3'),
    chkMode: fc.constantFrom('check if', 'reject if'),
    programFacts: fc.array(fc.tuple(fc.constantFrom(...BASE), arbTuple), { maxLength: 2 }),
  })
  .map(({ rules, chkRel, chkMode, programFacts }) => {
    const decls = [
      ...BASE.map(b => `relation ${b}(A, B) base;`),
      ...[0, 1, 2, 3].map(i => `relation d${i}(A, B) derived;`),
    ]
    const facts = programFacts.map(([rel, t]) => `${rel}(${t.map(literal).join(', ')}).`)
    return [...decls, ...facts, ...rules.flat(), `${chkMode} ${chkRel}(X, Y), X < Y.`].join('\n')
  })

function literal(v: DatalogValue): string {
  switch (v.kind) {
    case 'int': return v.value.toString()
    case 'string': return JSON.stringify(v.value)
    case 'float': return Number.isInteger(v.value) ? `${v.value}.0` : String(v.value)
    default: throw new Error(`no literal for ${v.kind}`)
  }
}

interface Step {
  readonly inserts: Record<string, DatalogTuple[]>
  readonly retractions: Record<string, DatalogTuple[]>
  readonly viaSync: boolean
}

const arbStep: fc.Arbitrary<Step> = fc
  .tuple(
    fc.array(fc.tuple(fc.constantFrom(...BASE), arbTuple), { maxLength: 5 }),
    fc.array(fc.tuple(fc.constantFrom(...BASE), arbTuple), { maxLength: 4 }),
    fc.boolean(),
  )
  .map(([ins, ret, viaSync]) => {
    const group = (xs: [string, DatalogTuple][]): Record<string, DatalogTuple[]> => {
      const out: Record<string, DatalogTuple[]> = {}
      for (const [r, t] of xs) (out[r] ??= []).push(t)
      return out
    }
    return { inserts: group(ins), retractions: group(ret), viaSync }
  })

/** Apply a delta to a plain fact model exactly as the engine's contract states (retract, then insert). */
function applyToModel(model: Map<string, Map<string, DatalogTuple>>, step: Step): void {
  for (const [r, ts] of Object.entries(step.retractions)) for (const t of ts) model.get(r)!.delete(tupleKeyHex(t))
  for (const [r, ts] of Object.entries(step.inserts)) for (const t of ts) model.get(r)!.set(tupleKeyHex(t), t)
}

function modelFacts(model: Map<string, Map<string, DatalogTuple>>): Record<string, DatalogTuple[]> {
  const out: Record<string, DatalogTuple[]> = {}
  for (const [r, m] of model) out[r] = [...m.values()]
  return out
}

function assertSameAsReference(engine: IncrementalDatalogViews, analyzed: AnalyzedProgram, facts: Record<string, DatalogTuple[]>): void {
  const ref = evaluateProgram(analyzed, { facts })
  const inc = engine.toReferenceResult()
  const names = new Set([...ref.relationNames(), ...inc.relationNames()])
  for (const rel of names) {
    expect(inc.query(rel).map(tupleKeyHex), rel).toEqual(ref.query(rel).map(tupleKeyHex))
  }
  expect(inc.checks.map(c => c.passed)).toEqual(ref.checks.map(c => c.passed))
  expect(engine.verifyAgainstOracle()).toEqual({ ok: true, mismatches: [] })
}

function tryAnalyze(src: string): AnalyzedProgram | null {
  try {
    return analyzeProgram(parseProgram(src))
  } catch {
    return null // e.g. a rank rule that the analyzer rejects as unstratifiable through recursion
  }
}

describe('IncrementalDatalogViews ≡ reference.ts (differential, random programs and deltas)', () => {
  it('matches full reference evaluation after every random insert/retract step', () => {
    let dredStrata = 0
    let recomputedStrata = 0
    fc.assert(
      fc.property(arbProgram, fc.array(arbStep, { minLength: 1, maxLength: 6 }), (src, steps) => {
        const analyzed = tryAnalyze(src)
        if (analyzed === null) return fc.pre(false)
        const engine = new IncrementalDatalogViews(analyzed, {})
        const model = new Map(BASE.map(b => [b, new Map<string, DatalogTuple>()]))
        for (const step of steps) {
          applyToModel(model, step)
          if (step.viaSync) engine.syncBaseFactsSync(modelFacts(model))
          else engine.applyDeltaSync({ inserts: step.inserts, retractions: step.retractions })
          assertSameAsReference(engine, analyzed, modelFacts(model))
        }
        dredStrata += engine.stats.incrementalStrata
        recomputedStrata += engine.stats.fullFallbackStrata
      }),
      { numRuns: 150 },
    )
    // Both maintenance paths (DRed and dirty-stratum recomputation) were exercised.
    expect(dredStrata).toBeGreaterThan(100)
    expect(recomputedStrata).toBeGreaterThan(100)
  })

  it('charges exactly the reference UsageVector on a from-scratch apply and exhausts at the same boundary', () => {
    fc.assert(
      fc.property(arbProgram, arbStep, (src, step) => {
        const analyzed = tryAnalyze(src)
        if (analyzed === null) return fc.pre(false)
        const facts = step.inserts
        const ref = evaluateProgram(analyzed, { facts })
        const engine = new IncrementalDatalogViews(analyzed, {})
        const inc = engine.syncBaseFactsSync(facts)
        expect(inc.usage).toEqual(ref.usage)
        expect(inc.totalFuel).toBe(ref.totalFuel)

        const atBoundary = new IncrementalDatalogViews(analyzed, {})
        expect(() => atBoundary.syncBaseFactsSync(facts, { maxFuel: ref.totalFuel })).not.toThrow()
        expect(() => evaluateProgram(analyzed, { facts, maxFuel: ref.totalFuel - 1 })).toThrow(FuelExhaustedError)
        const below = new IncrementalDatalogViews(analyzed, {})
        expect(() => below.syncBaseFactsSync(facts, { maxFuel: ref.totalFuel - 1 })).toThrow(FuelExhaustedError)
      }),
      { numRuns: 100 },
    )
  })

  it('rolls back every change when an apply fails part-way (fuel exhaustion), leaving the engine usable', () => {
    fc.assert(
      fc.property(arbProgram, arbStep, arbStep, fc.integer({ min: 0, max: 400 }), (src, s1, s2, budget) => {
        const analyzed = tryAnalyze(src)
        if (analyzed === null) return fc.pre(false)
        const engine = new IncrementalDatalogViews(analyzed, {})
        const model = new Map(BASE.map(b => [b, new Map<string, DatalogTuple>()]))
        applyToModel(model, s1)
        engine.syncBaseFactsSync(modelFacts(model))
        const before = engine.toReferenceResult()
        let threw = false
        try {
          engine.applyDeltaSync({ inserts: s2.inserts, retractions: s2.retractions }, { maxFuel: budget })
        } catch (err) {
          expect(err).toBeInstanceOf(FuelExhaustedError)
          threw = true
        }
        if (threw) {
          const after = engine.toReferenceResult()
          for (const rel of new Set([...before.relationNames(), ...after.relationNames()])) {
            expect(after.query(rel).map(tupleKeyHex)).toEqual(before.query(rel).map(tupleKeyHex))
          }
          expect(after.checks).toEqual(before.checks)
        } else {
          applyToModel(model, s2)
        }
        // Still exact afterwards, with no budget.
        engine.syncBaseFactsSync(modelFacts(model), {})
        assertSameAsReference(engine, analyzed, modelFacts(model))
      }),
      { numRuns: 100 },
    )
  })

  it('maintains tumbling-window GC across clock moves like a full evaluation', () => {
    const analyzed = analyzeProgram(parseProgram(`
      relation hit(P, T) base window(T, 10);
      relation allow(P) base;
      relation recent(P, N) derived;
      relation busy(P) derived;
      relation ok(P) derived;
      recent(P, N) :- allow(P), N = count(T : hit(P, T)).
      busy(P) :- recent(P, N), N >= 2.
      ok(P) :- allow(P), not busy(P).
    `))
    const arbHit = fc.tuple(fc.constantFrom('p', 'q'), fc.integer({ min: 0, max: 60 })).map(([p, t]) => [vString(p), vInt(t)] as DatalogTuple)
    fc.assert(
      fc.property(
        fc.array(fc.tuple(fc.array(arbHit, { maxLength: 4 }), fc.integer({ min: 0, max: 80 })), { minLength: 1, maxLength: 6 }),
        steps => {
          const engine = new IncrementalDatalogViews(analyzed, {})
          const hits = new Map<string, DatalogTuple>()
          const allow = [[vString('p')], [vString('q')]] as DatalogTuple[]
          for (const [newHits, now] of steps) {
            for (const h of newHits) hits.set(tupleKeyHex(h), h)
            const facts = { hit: [...hits.values()], allow }
            const options = { currentTime: BigInt(now) }
            const inc = engine.syncBaseFactsSync(facts, options)
            const ref = evaluateProgram(analyzed, { facts, ...options })
            for (const rel of ['hit', 'recent', 'busy', 'ok']) {
              expect(inc.query(rel).map(tupleKeyHex), rel).toEqual(ref.query(rel).map(tupleKeyHex))
            }
          }
        },
      ),
      { numRuns: 100 },
    )
  })

  it('re-evaluates hook builtins when hooks change even if no fact changed', () => {
    const analyzed = analyzeProgram(parseProgram(`
      relation claim(I, P) base;
      relation trusted(I, P) derived;
      trusted(I, P) :- claim(I, P), attests(I, P).
    `))
    const facts = { claim: [[vString('i'), vString('sig1')], [vString('i'), vString('sig2')]] as DatalogTuple[] }
    const engine = new IncrementalDatalogViews(analyzed, {})
    const only = (sig: string) => ({ hooks: { attests: (_i: DatalogValue, p: DatalogValue) => p.kind === 'string' && p.value === sig } })
    expect(engine.syncBaseFactsSync(facts, only('sig1')).query('trusted').map(t => t[1])).toEqual([vString('sig1')])
    expect(engine.syncBaseFactsSync(facts, only('sig2')).query('trusted').map(t => t[1])).toEqual([vString('sig2')])
  })

  it('the WASM jet equals the reference on the same random programs (or refuses deterministically)', async () => {
    const jet = await WasmAuthorityJet.create()
    let compared = 0
    fc.assert(
      fc.property(arbProgram, arbStep, (src, step) => {
        const analyzed = tryAnalyze(src)
        if (analyzed === null) return fc.pre(false)
        const ref = evaluateProgram(analyzed, { facts: step.inserts })
        let res
        try {
          res = jet.evaluateProgram(analyzed, step.inserts)
        } catch (err) {
          expect(err).toBeInstanceOf(DatalogJetUnsupportedError)
          return
        }
        compared += 1
        for (const rel of new Set([...ref.relationNames(), ...res.relationNames()])) {
          expect(res.query(rel).map(tupleKeyHex), rel).toEqual(ref.query(rel).map(tupleKeyHex))
        }
        expect(res.checks.map(c => c.passed)).toEqual(ref.checks.map(c => c.passed))
        // The jet runs the reference's algorithm: its steps are exactly the normative `sqlSteps`
        expect(res.steps).toBe(ref.usage.sqlSteps)
      }),
      { numRuns: 150 },
    )
    expect(compared).toBeGreaterThan(100)
  })

  it('the WASM jet refuses what it cannot reproduce instead of diverging', async () => {
    const jet = await WasmAuthorityJet.create()
    const unsupported = (src: string, facts: Record<string, DatalogTuple[]>) =>
      expect(() => jet.evaluateProgram(src, facts)).toThrow(DatalogJetUnsupportedError)
    // i128 overflow (the reference uses arbitrary precision)
    unsupported('relation v(X) base; relation p(Z) derived; p(Z) :- v(X), Z = X * X * X.', { v: [[vInt(2n ** 50n)]] })
    // integer input outside i128
    unsupported('relation v(X) base; relation p(X) derived; p(X) :- v(X).', { v: [[vInt(2n ** 130n)]] })
    // host builtins are not resolved on the general path (`not attests` must not read as true)
    unsupported('relation v(X) base; relation p(X) derived; p(X) :- v(X), not attests(X, X).', { v: [[vInt(1)]] })
    // composite tuple stored in a head
    unsupported('relation v(X, Y) base; relation p(T) derived; p(T) :- v(X, Y), T = (X, Y).', { v: [[vInt(1), vInt(2)]] })
    // IR arity wider than u8
    const wide = Array.from({ length: 300 }, (_, i) => `A${i}`).join(', ')
    unsupported(`relation w(${wide}) base; relation p(A0) derived; p(A0) :- w(${wide}).`, {})
  })

  it('joins by hash-index probes: a random delegation tree costs O(|E| + |can|) steps, the same in the jet and the reference', async () => {
    const jet = await WasmAuthorityJet.create()
    const analyzed = getStandardJetAnalyzedProgram()
    // Node i > 0 is delegated by a random earlier node; node 0 holds a root grant
    const arbTree = fc.integer({ min: 2, max: 160 }).chain(n =>
      fc.tuple(
        fc.tuple(...Array.from({ length: n - 1 }, (_, i) => fc.integer({ min: 0, max: i }))),
        fc.constantFrom('admin', 'write', 'read'),
      ),
    )
    fc.assert(
      fc.property(arbTree, ([parents, rootCap]) => {
        const grants: JetGrantInput[] = [{ hash: 'g_root', issuer: 'root', subject: 'n0', cap: rootCap, resource: 'doc', from: 1n, until: 1000n }]
        parents.forEach((p, i) => {
          grants.push({ hash: `g_${i + 1}`, issuer: `n${p}`, subject: `n${i + 1}`, cap: 'delegate', resource: 'doc', from: 1n, until: 1000n })
        })
        const input = { evalPos: 50n, grants, revokes: [], implies: [{ parentCap: 'admin', childCap: 'write' }, { parentCap: 'write', childCap: 'read' }] }
        const ref = evaluateProgram(analyzed, { facts: standardJetInputToFacts(input) })
        const res = jet.evaluate(input)
        expect(res.can.map(tupleKeyHex)).toEqual(ref.query('can').map(tupleKeyHex))
        expect(res.steps).toBe(ref.usage.sqlSteps)
        // Every node holds the root's capability and those it implies, through its chain of delegations
        const perNode = { admin: 3, write: 2, read: 1 }[rootCap]
        expect(res.can.length).toBe((parents.length + 1) * perNode)
        expect(res.steps).toBeLessThanOrEqual(8 * (grants.length + res.can.length))
      }),
      { numRuns: 60 },
    )
  })
})
