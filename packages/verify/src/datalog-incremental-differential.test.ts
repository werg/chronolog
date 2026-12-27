/**
 * The engine that keeps rules up (`IncrementalDatalogViews`), over random programs and random changes: after every step each relation has exactly the rows that
 * `evaluateReference` makes from nothing, and a change that fails part-way leaves nothing behind.
 */
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import {
  analyzeProgram, evaluateReference, IncrementalDatalogViews, parseProgram, TooManyRowsError, tupleKey, vFloat, vInt, vString,
  type AnalyzedProgram, type DatalogTuple, type DatalogValue,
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
    // join (possibly recursive), also with the relation before it in a circle
    fc.tuple(L, fc.boolean()).map(([r1, wide]) => wide ? `${head}(X, Y) :- ${head}(X, Z), ${head}(Z, Y).` : `${head}(X, Y) :- ${head}(Y, X), ${r1}(X, _).`),
    fc.tuple(A, L).map(([r1, r2]) => `${head}(X, Y) :- ${r1}(X, Z), ${r2}(Z, Y).`),
    // stratified negation
    fc.tuple(L, L).map(([r1, r2]) => `${head}(X, Y) :- ${r1}(X, Y), not ${r2}(X, Y).`),
    fc.tuple(L, L).map(([r1, r2]) => `${head}(X, Y) :- ${r1}(X, Y), not ${r2}(Y, _).`),
    fc.tuple(A, L).map(([r1, r2]) => `${head}(X, Y) :- ${r1}(X, Y), not ${r2}(X, Y), not e(Y, X).`),
    // values made in a head, a negation and an atom
    L.map(r1 => `${head}(Y + 1, X) :- ${r1}(X, Y), Y < 2.`),
    fc.tuple(L, L).map(([r1, r2]) => `${head}(X, Y) :- ${r1}(X, Y), not ${r2}(Y + 1, X).`),
    fc.tuple(L, L).map(([r1, r2]) => `${head}(X, Y) :- ${r1}(Y + 1, X), ${r2}(Y, _).`),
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
    fc.tuple(L, L).map(([r1, r2]) => `${head}(Y, R) :- ${r1}(X, _), rank(X, Y, R : ${r2}(X, Y)).`),
  )
}

const arbProgram: fc.Arbitrary<AnalyzedProgram> = fc
  .record({
    rules: fc.tuple(...[0, 1, 2, 3].map(i => fc.array(arbRule(i), { minLength: 1, maxLength: 3 }))),
    facts: fc.array(fc.tuple(fc.constantFrom(...BASE, 'd1'), arbTuple), { maxLength: 2 }),
  })
  .map(({ rules, facts }) => [
    ...BASE.map(b => `relation ${b}(A, B) base;`), ...[0, 1, 2, 3].map(i => `relation d${i}(A, B) derived;`),
    ...facts.map(([rel, t]) => `${rel}(${t.map(literal).join(', ')}).`), ...rules.flat(),
  ].join('\n'))
  .map(source => { try { return analyzeProgram(parseProgram(source)) } catch { return null } })
  .filter(analyzed => analyzed !== null)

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
  for (const [r, ts] of Object.entries(step.retractions)) for (const t of ts) model.get(r)!.delete(tupleKey(t))
  for (const [r, ts] of Object.entries(step.inserts)) for (const t of ts) model.get(r)!.set(tupleKey(t), t)
}

function modelFacts(model: Map<string, Map<string, DatalogTuple>>): Record<string, DatalogTuple[]> {
  const out: Record<string, DatalogTuple[]> = {}
  for (const [r, m] of model) out[r] = [...m.values()]
  return out
}

const emptyModel = () => new Map(BASE.map(b => [b as string, new Map<string, DatalogTuple>()]))

function expectSameAsReference(engine: IncrementalDatalogViews, facts: Record<string, DatalogTuple[]>): void {
  const wanted = evaluateReference(engine.analyzed, facts), held = engine.toReferenceResult()
  for (const rel of engine.analyzed.relations.keys()) expect(held.query(rel).map(tupleKey).sort(), rel).toEqual([...wanted.get(rel)?.keys() ?? []].sort())
}

describe('the engine and the reference', () => {
  it('come to the same after every change', () => {
    const paths = { kept: 0, whole: 0 }
    fc.assert(fc.property(arbProgram, fc.array(arbStep, { minLength: 1, maxLength: 6 }), (analyzed, steps) => {
      const engine = new IncrementalDatalogViews(analyzed), model = emptyModel()
      for (const step of steps) {
        const before = engine.toReferenceResult()
        applyToModel(model, step)
        if (step.viaSync) engine.syncBaseFactsSync(modelFacts(model))
        else {
          const changes = engine.applyDeltaSync(step)
          // What it says came and went is the difference
          const after = engine.toReferenceResult()
          for (const rel of engine.analyzed.relations.keys()) {
            const [was, is] = [before.query(rel).map(tupleKey), after.query(rel).map(tupleKey)], change = changes.get(rel)
            expect([...change?.added.entries() ?? []].map(([k]) => k).sort()).toEqual(is.filter(k => !was.includes(k)).sort())
            expect([...change?.removed.entries() ?? []].map(([k]) => k).sort()).toEqual(was.filter(k => !is.includes(k)).sort())
          }
        }
        expectSameAsReference(engine, modelFacts(model))
      }
      paths.kept += engine.stats.kept
      paths.whole += engine.stats.whole
    }), { numRuns: 400 })
    // Layers kept up by what changed, and those made anew
    expect(paths.kept).toBeGreaterThan(300)
    expect(paths.whole).toBeGreaterThan(300)
  })

  it('leave nothing behind when a change makes too many rows, and make too many on every way or on none', () => {
    let refused = 0
    fc.assert(fc.property(arbProgram, arbStep, arbStep, fc.integer({ min: 1, max: 12 }), (analyzed, first, second, maxRows) => {
      const engine = new IncrementalDatalogViews(analyzed, { maxRows }), model = emptyModel()
      const tooMany = (facts: Record<string, DatalogTuple[]>): boolean => {
        const made = evaluateReference(analyzed, facts), said = evaluateReference({ ...analyzed, layers: [] })
        return [...made].some(([r, rows]) => rows.size > Math.max(maxRows, said.get(r)?.size ?? 0))
      }
      for (const step of [first, second]) {
        const before = engine.toReferenceResult(), next = new Map([...model].map(([r, rows]) => [r, new Map(rows)]))
        applyToModel(next, step)
        let threw = false
        try { engine.applyDeltaSync(step) } catch (err) { expect(err).toBeInstanceOf(TooManyRowsError); threw = true }
        expect(threw).toBe(tooMany(modelFacts(next)))
        if (threw) {
          refused++
          for (const rel of analyzed.relations.keys()) expect(engine.toReferenceResult().query(rel)).toEqual(before.query(rel))
        } else {
          applyToModel(model, step)
          expectSameAsReference(engine, modelFacts(model))
        }
      }
    }), { numRuns: 300 })
    expect(refused).toBeGreaterThan(20)
  })
})
