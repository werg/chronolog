import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'

import { checkTables, DerivedTables, rowsChanged, TablesError, TooManyRowsError, type TablesDeclaration } from '@chronolog/datalog'
import { TopicState } from '@chronolog/kernel'

const states = (topics: Readonly<Record<string, unknown>> = {}): TopicState => {
  const made = new TopicState()
  for (const [topic, state] of Object.entries(topics)) made.set(topic, state)
  return made
}

const PROCS: TablesDeclaration = {
  rules: `
    relation proc(pid, parent) base;
    relation tag(name, pid, on) base;
    relation below(pid, top) derived;
    relation tagged(name, pid) derived;
    below(P, Q) :- proc(P, Q), Q != null.
    below(P, R) :- below(Q, R), proc(P, Q).
    tagged(N, P) :- tag(N, P, true).
    tagged(N, P) :- tag(N, Q, true), below(P, Q).`,
  from: {
    proc: { topic: 'os/procs/*', columns: ['$topic', 'parent'] },
    tag: { topic: 'os', at: ['tags'], columns: ['$key', 'pid', 'on'] },
  },
  maxRows: 40,
}
const tables = (declared = PROCS): DerivedTables<TopicState> => new DerivedTables(checkTables('os', declared), states())
const pid = (n: number): string => `os/procs/${n}`

describe('derived tables', () => {
  it('answer by columns, in one order, and are asked again only where the answer changed', () => {
    const t = tables(), topics = { os: { tags: { web: { pid: pid(1), on: true } } }, [pid(1)]: { parent: null }, [pid(2)]: { parent: pid(1) }, [pid(3)]: { parent: pid(2) }, [pid(4)]: { parent: null }, other: { parent: pid(1) } }
    t.moveTo(states(topics))
    const under = t.read('below', { top: pid(1) }), web = t.read('tagged', { name: 'web' }), none = t.read('below', { top: pid(4) })
    expect(t.objects(under)).toEqual([{ pid: pid(2), top: pid(1) }, { pid: pid(3), top: pid(1) }])
    expect(t.objects(web).map(r => r.pid)).toEqual([pid(1), pid(2), pid(3)])
    // One more below 4: only who looked there has to look again
    t.moveTo(states({ ...topics, [pid(5)]: { parent: pid(4) } }))
    expect([under, web, none].map(r => t.same(r))).toEqual([true, true, false])
    // Out and in again is the same answer
    t.moveTo(states({ ...topics, [pid(3)]: { parent: pid(4) } }))
    expect(t.same(under)).toBe(false)
    t.moveTo(states(topics))
    expect([under, web, none].map(r => t.same(r))).toEqual([true, true, true])
    expect(() => t.read('above')).toThrow('TABLE_UNKNOWN')
    expect(() => t.read('below', { over: 'x' })).toThrow('TABLE_UNKNOWN: below has the columns pid, top')
  })

  it('follow from the states alone: any way there gives the same rows and, between two moments, the same count', () => {
    const arbState = fc.record({
      parents: fc.array(fc.option(fc.integer({ min: 0, max: 5 })), { minLength: 6, maxLength: 6 }), gone: fc.integer({ min: 0, max: 7 }),
      tags: fc.dictionary(fc.constantFrom('a', 'b', 'c'), fc.record({ pid: fc.integer({ min: 0, max: 5 }).map(pid), on: fc.boolean() })),
    }).map(({ parents, gone, tags }) => states({ os: { tags }, ...Object.fromEntries(parents.flatMap((p, i) => i === gone ? [] : [[pid(i), { parent: p === null ? null : pid(p) }]])) }))
    const rows = (t: DerivedTables<TopicState>) => ['proc', 'tag', 'below', 'tagged'].map(name => t.objects(t.read(name)))
    fc.assert(fc.property(fc.array(arbState, { minLength: 1, maxLength: 8 }), moments => {
      const t = tables()
      moments.forEach((to, i) => {
        const count = t.moveTo(to), fresh = tables()
        // From the moment before, or from nothing by way of that
        fresh.moveTo(moments[i - 1] ?? states())
        expect(fresh.moveTo(to)).toBe(count)
        // What each writer pays is what the given rows change by, whoever else writes
        const from = moments[i - 1] ?? states(), checked = checkTables('os', PROCS), given = (s: TopicState) => { const at = tables(); at.moveTo(s); return new Set([...rows(at)[0]!, ...rows(at)[1]!].map(r => JSON.stringify(r))) }
        const [a, b] = [given(from), given(to)]
        expect([...to.changedSince(from)].reduce((n, topic) => n + rowsChanged(checked, topic, from.get(topic), to.get(topic)), 0)).toBe([...a].filter(r => !b.has(r)).length + [...b].filter(r => !a.has(r)).length)
        const cold = tables()
        cold.moveTo(to)
        expect(rows(t)).toEqual(rows(cold))
        expect(cold.moveTo(states(structuredClone(Object.fromEntries(to))))).toBe(0)
      })
    }), { numRuns: 200 })
  })

  it('stay as they are where a state would make too many rows', () => {
    const t = tables(), chain = (n: number): TopicState => states(Object.fromEntries(Array.from({ length: n }, (_, i) => [pid(i), { parent: i === 0 ? null : pid(i - 1) }])))
    // Nine in a chain have 36 pairs, ten have 45
    t.moveTo(chain(9))
    const before = t.objects(t.read('below'))
    expect(() => t.moveTo(chain(10))).toThrow(TooManyRowsError)
    expect(() => tables().moveTo(chain(10))).toThrow(TooManyRowsError)
    expect(t.objects(t.read('below'))).toEqual(before)
    expect(t.moveTo(chain(8))).toBe(1 + 8)
  })

  it('leave out an entry with a value that no table can hold, and keep the others', () => {
    const t = tables(), root = { [pid(1)]: { parent: null } }
    for (const parent of [{ id: 1 }, [pid(1)], 0.5, 2 ** 53, 'x'.repeat(1_025), '\ud800']) {
      t.moveTo(states({ ...root, [pid(2)]: { parent }, [pid(3)]: { parent: pid(1) } }))
      expect(t.objects(t.read('proc'))).toEqual([{ pid: pid(1), parent: null }, { pid: pid(3), parent: pid(1) }])
      expect(t.read('below', { top: parent as string }).rows).toEqual([])
    }
  })

  it('are refused where keeping them up could cost more than their rows, or their rows come from elsewhere', () => {
    const refused = (change: Partial<TablesDeclaration>, owner = 'os'): string => {
      try { checkTables(owner, { ...PROCS, ...change }); return 'taken' } catch (err) { return err instanceof TablesError ? err.message : String(err) }
    }
    const rule = (more: string): Partial<TablesDeclaration> => ({ rules: `${PROCS.rules} ${more}` })
    expect(refused({})).toBe('taken')
    expect(refused(rule('relation pairs(a, b) derived; pairs(A, B) :- proc(A, _), tag(B, _, _).'))).toContain('shares no variable')
    expect(refused(rule('relation many(top, n) derived; many(T, N) :- proc(T, _), N = count(P : below(P, T)).'))).toContain('counts or ranks')
    expect(refused(rule('relation next(p, n) derived; next(P, N) :- tag(_, P, B), N = hash(B).'))).toContain('next makes a value')
    expect(refused(rule('relation half(p) derived; half(0.5).'))).toContain('half has a value that no state can have')
    expect(refused(rule('relation odd(p) derived; odd(P) :- proc(P, _), not odd(P).'))).toContain('odd -> odd')
    expect(refused(rule('relation x(p) derived; x(P) :- nothing(P).'))).toContain('nothing is not declared')
    expect(refused({}, 'mail')).toContain('os/procs/* is not below mail')
    expect(refused({}, '/')).toBe('taken')
    expect(refused({ from: { proc: PROCS.from['proc']! } })).toContain('tag has no source')
    expect(refused({ from: { ...PROCS.from, proc: { topic: 'os/procs/*', columns: ['pid', 'parent'] } } })).toContain('one of its columns is $topic')
    expect(refused({ from: { ...PROCS.from, below: { topic: 'os', columns: ['a', 'b'] } } })).toContain('below is derived')
  })
})
