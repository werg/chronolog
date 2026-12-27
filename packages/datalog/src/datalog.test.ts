import { describe, expect, it } from 'vitest'

import {
  analyzeProgram, compareTuples, compareValues, DatalogParseError, encodeTuple, encodeValue, evaluateProgram, evaluateReference, IncrementalDatalogViews, layersOf, mapKey, MAX_PARSE_DEPTH,
  parseProgram, SafetyError, StratificationError, TooManyRowsError, topicLayers, tupleKey, valuesEqual, vBool, vBytes, vFloat, vInt, vNull, vRecord, vString,
  type CircleError, type DatalogTuple, type DatalogValue,
} from './index.js'
import { TupleSet } from './tuple-set.js'

const row = (...values: (string | number)[]): DatalogTuple => values.map(v => typeof v === 'string' ? vString(v) : vInt(v))
const rowsOf = (rows: Iterable<DatalogTuple>): string[] => [...rows].map(r => r.map(v => String((v as { value: unknown }).value)).join(' ')).sort()

describe('values', () => {
  it('have one order over all kinds, and a key and bytes that only equal ones share', () => {
    const ordered: DatalogValue[] = [
      vNull(), vBool(false), vBool(true), vInt(-100n), vInt(0n), vInt(10n ** 20n), vFloat(-3.5), vFloat(0), vFloat(Number.POSITIVE_INFINITY), vFloat(Number.NaN),
      vString(''), vString('\0b00,'), vString('1'), vString('alpha'), vString('beta'), vString('\uffee'), vString('\u{1f600}'), vBytes('00'), vBytes('deadbeef'),
      vRecord({ a: vInt(1), b: vString('x') }), vRecord({ a: vInt(2), b: vString('x') }),
    ]
    ordered.forEach((a, i) => ordered.forEach((b, k) => {
      expect([i, k, compareValues(a, b)]).toEqual([i, k, Math.sign(i - k)])
      expect([i, k, valuesEqual(a, b), tupleKey([a]) === tupleKey([b]), new Map([[mapKey(a), 1]]).has(mapKey(b))]).toEqual([i, k, i === k, i === k, i === k])
    }))
    expect(encodeValue(vRecord({ a: vInt(1), b: vString('x') }))).toEqual(encodeValue(vRecord({ b: vString('x'), a: vInt(1) })))
    expect(encodeValue(vFloat(-0))).toEqual(encodeValue(vFloat(0)))
    // Where one value ends and the next begins is part of the key
    expect(tupleKey(row('a', 'bc'))).not.toBe(tupleKey(row('ab', 'c')))
    expect(tupleKey(row('a', 1, 2))).not.toBe(tupleKey(row('a', 12)))
    // `rank` settles ties by these bytes: [[4, "é"], [2, 300]]
    expect(Buffer.from(encodeTuple(row('é', 300))).toString('hex')).toBe('82820462c3a9820219012c')
  })
})

it('a set of rows finds by any columns what going through all of them finds, whatever came and went', () => {
  const set = new TupleSet(), all = new Map<string, DatalogTuple>(), ways = [[], [0], [1], [2], [0, 1], [0, 2], [1, 2], [0, 1, 2]]
  // Twenty-seven rows, each of them in and out again and again, in an order that has no meaning
  for (let i = 0, n = 5; i < 400; i++, n = (n * 41 + 7) % 1009) {
    const one = row(n % 3, `t${Math.floor(n / 3) % 3}`, Math.floor(n / 9) % 3), key = tupleKey(one)
    expect(all.has(key) ? set.delete(key) : set.add(key, one)).toBe(true)
    if (!all.delete(key)) all.set(key, one)
    for (const columns of ways) {
      const values = columns.map(c => one[c]!), found = [...all.values()].filter(r => columns.every((c, k) => valuesEqual(r[c]!, values[k]!))).sort((a, b) => compareTuples(a, b))
      expect(set.lookup(columns, values)).toEqual(found)
      expect([rowsOf(set.find(columns, values)), set.count(columns, values)]).toEqual([rowsOf(found), found.length])
    }
  }
})

describe('refusals', () => {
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

  it('names the way around a circle', () => {
    let refused: unknown
    try { analyzeProgram(parseProgram('a(X) :- v(X), not c(X). b(X) :- a(X). c(X) :- b(X). d(X) :- c(X).')) } catch (err) { refused = err }
    expect(refused).toBeInstanceOf(StratificationError)
    expect((refused as StratificationError).circle).toEqual(['c', 'a', 'b', 'c'])
    expect(String(refused)).toContain('Recursion through not: c -> a -> b -> c')
  })

  it('refuses what asks the host, checks something, or makes rows of a relation that is given', () => {
    for (const source of ['p(X) :- v(X), attests(X, X).', 'p(X) :- v(X), not suite_check(X, X).', 'relation predicate(X) base;', 'check if v(X);', 'p(X) :- imported(X, v(X)).', 'relation v(T) base window(T, 10);']) {
      expect(() => parseProgram(source), source).toThrow(DatalogParseError)
    }
    expect(() => analyzeProgram(parseProgram('relation v(X) base; relation w(X) base; v(X) :- w(X).'))).toThrow(/declared base/u)
  })

  it('says where it stopped reading', () => {
    expect(() => parseProgram('p(X) :-\n  v(X), /* two\n lines */ X ? 1.')).toThrow('(at 3:13)')
    expect(() => parseProgram('p("open).')).toThrow('(at 1:3)')
    expect(() => parseProgram('p(hex:abc).')).toThrow(DatalogParseError)
    expect(parseProgram('p("a\\n\\u00e9\\"", hex:AB01, 1.5e3, -7).').facts[0]!.args.map(a => a.kind === 'literal' ? a.value : null)).toEqual([vString('a\n\u00e9"'), vBytes('ab01'), vFloat(1500), vInt(-7)])
  })

  it('takes only rows of given relations, with their number of columns', () => {
    const engine = new IncrementalDatalogViews('relation v(X) base; relation p(X) derived; p(X) :- v(X).')
    expect(() => engine.applyDeltaSync({ inserts: { p: [row('x')] } })).toThrow('DATALOG_DERIVED_RELATION_WRITE_FORBIDDEN:p')
    expect(() => engine.applyDeltaSync({ inserts: { v: [row('x', 'y')] } })).toThrow('DATALOG_ARITY:v')
  })
})

describe('layers', () => {
  it('come after all that lead to them, however the arrows are written down', () => {
    const arrows = [['d', 'e'], ['a', 'b'], ['b', 'a'], ['b', 'd'], ['c', 'd']].map(([from, to]) => ({ from: from!, to: to!, strict: false }))
    const layers = layersOf(['z'], arrows)
    expect(layersOf(['z'], [...arrows].reverse())).toEqual(layers)
    const at = (name: string): number => layers.findIndex(l => l.includes(name))
    expect(at('a')).toBe(at('b'))
    expect(arrows.filter(a => at(a.from) > at(a.to))).toEqual([])
    expect(layers.flat().sort()).toEqual(['a', 'b', 'c', 'd', 'e', 'z'])
    // Longer than a device's stack
    expect(layersOf([], Array.from({ length: 100_000 }, (_, i) => ({ from: `t${i}`, to: `t${i + 1}`, strict: true })))).toHaveLength(100_001)
  })

  it('puts topics after those that send to them, and names a circle: also one through a family', () => {
    const circle = (...sends: [string, string][]): readonly string[] | null => {
      try { topicLayers(sends.map(([from, to]) => ({ from, to }))); return null } catch (err) { return (err as CircleError).circle }
    }
    expect(topicLayers([{ from: 'shell', to: 'procs/*' }, { from: 'procs/*', to: 'mail' }, { from: 'procs/7', to: 'log' }]).flat().filter(n => n !== 'log')).toEqual(['shell', 'procs/*', 'procs/7', 'mail'])
    expect(circle(['a', 'b'], ['b', 'c'], ['c', 'a'], ['c', 'd'])).toEqual(['a', 'b', 'c', 'a'])
    expect(circle(['a', 'a'])).toEqual(['a', 'a'])
    expect(circle(['procs/*', 'procs/*'])).toEqual(['procs/*', 'procs/*'])
    // A family is one place, with the topics of it that somebody names
    expect(circle(['procs/7', 'mail'], ['mail', 'procs/*'])).toEqual(['procs/*', 'mail', 'procs/*'])
    expect(circle(['procs/7', 'procs/8'], ['procs/*', 'mail'])).toEqual(['procs/*', 'procs/*'])
    // Two families that some topic could be in are one; those that none can be in are not
    expect(circle(['a/*/x', 'mail'], ['mail', 'a/b/*'])).not.toBeNull()
    expect(circle(['a/*', 'a/*/*'], ['a/*/*', 'mail'])).toBeNull()
    expect(circle(['procs/7', 'procs/8'])).toBeNull()
  })
})

describe('what rules mean', () => {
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

  it('finds the same whatever comes first in a body', () => {
    // The atom that needs `X` to be known used to match nothing unless a change happened to begin at the other one
    for (const source of ['p(X) :- next(X + 1), n(X).', 'p(X) :- n(X), next(X + 1).']) {
      const engine = new IncrementalDatalogViews(source)
      engine.applyDeltaSync({ inserts: { next: [row(3)], n: [row(1)] } })
      engine.applyDeltaSync({ inserts: { n: [row(2)] } })
      expect(rowsOf(engine.toReferenceResult().query('p'))).toEqual(['2'])
      expect(rowsOf(evaluateProgram(source, { facts: { next: [row(3)], n: [row(1), row(2)] } }).query('p'))).toEqual(['2'])
    }
  })
})

describe('keeping up', () => {
  const REACH = 'relation edge(A, B) base; relation reach(A, B) derived; reach(A, B) :- edge(A, B). reach(A, C) :- reach(A, B), edge(B, C).'

  it('takes out what only stood on itself, and says what came and went', () => {
    const engine = new IncrementalDatalogViews(REACH)
    engine.applyDeltaSync({ inserts: { edge: [row('a', 'b'), row('b', 'c'), row('c', 'b'), row('a', 'c')] } })
    const change = engine.applyDeltaSync({ retractions: { edge: [row('a', 'b')] } }).get('reach')
    // b is still reached, by c. Nothing went
    expect(change).toBeUndefined()
    const last = engine.applyDeltaSync({ retractions: { edge: [row('a', 'c')] }, inserts: { edge: [row('c', 'd')] } }).get('reach')!
    expect(rowsOf(last.removed.sorted())).toEqual(['a b', 'a c'])
    expect(rowsOf(last.added.sorted())).toEqual(['b d', 'c d'])
  })

  it('stops at the most rows a relation may have, whatever the way there, and changes nothing then', () => {
    const chain = Array.from({ length: 5 }, (_, i) => row(i, i + 1)) // 15 pairs reach each other
    const engine = new IncrementalDatalogViews(REACH, { maxRows: 14 })
    for (const edge of chain.slice(0, 4)) engine.applyDeltaSync({ inserts: { edge: [edge] } })
    const before = engine.toReferenceResult()
    expect(() => engine.applyDeltaSync({ inserts: { edge: [chain[4]!] } })).toThrow(TooManyRowsError)
    expect(engine.toReferenceResult().query('reach')).toEqual(before.query('reach'))
    expect(engine.toReferenceResult().query('edge')).toHaveLength(4)
    expect(() => new IncrementalDatalogViews(REACH, { maxRows: 14 }).applyDeltaSync({ inserts: { edge: chain } })).toThrow(TooManyRowsError)
    // As many as fit, though rows went out and in on the way
    expect(engine.applyDeltaSync({ inserts: { edge: [chain[4]!] }, retractions: { edge: [chain[0]!] } }).get('reach')!.added.size).toBe(4)
  })

  it('hands out results that later changes do not reach, and shares the relations that stay', () => {
    const engine = new IncrementalDatalogViews('relation v(X) base; relation w(X) base; relation p(X) derived; p(X) :- v(X).')
    const first = engine.syncBaseFactsSync({ v: [row('x')], w: [row('y')] })
    const second = engine.syncBaseFactsSync({ v: [row('x'), row('z')], w: [row('y')] })
    expect([rowsOf(first.query('p')), rowsOf(second.query('p'))]).toEqual([['x'], ['x', 'z']])
    expect(second.relations.get('w')).toBe(first.relations.get('w'))
  })

  it('looks at what a change touches, not at what there is', () => {
    const source = 'relation proc(P, Parent) base; relation below(P, Q) derived; below(P, Q) :- proc(Q, P). below(P, R) :- below(P, Q), proc(R, Q).'
    const work = (n: number): number => {
      const engine = new IncrementalDatalogViews(source)
      // Twenty to a parent: a few layers deep, however many there are
      engine.syncBaseFactsSync({ proc: Array.from({ length: n }, (_, i) => row(i + 1, Math.floor(i / 20))) })
      engine.applyDeltaSync({ inserts: { proc: [row(n + 1, 1)] } })
      return engine.toReferenceResult().work + (engine.applyDeltaSync({ retractions: { proc: [row(n + 1, 1)] } }), engine.toReferenceResult().work)
    }
    expect(work(4_000)).toBe(work(400))
    expect(work(400)).toBeLessThan(60)
  })
})

it('the reference says what a small program comes to', () => {
  const made = evaluateReference(analyzeProgram(parseProgram('r("root"). r(Y) :- r(X), edge(X, Y). lone(X) :- node(X), not r(X).')), { edge: [row('root', 'a'), row('a', 'b'), row('c', 'd')], node: [row('b'), row('c')] })
  expect([rowsOf(made.get('r')!.values()), rowsOf(made.get('lone')!.values())]).toEqual([['a', 'b', 'root'], ['c']])
})
