import { expect, it } from 'vitest'
import { analyzeProgram, answerCan, evaluateProgram, parseProgram, proveTuple, tupleKeyHex, vString, type DatalogTuple } from './index.js'

const t = (...names: string[]): DatalogTuple => names.map(vString), key = (relation: string, ...names: string[]) => ({ kind: 'base', relation, tuple: t(...names), keyHex: tupleKeyHex(t(...names)) })
const RULES = analyzeProgram(parseProgram(`
relation member(Person, Group) base;
relation within(Inner, Outer) base;
relation banned(Person) base;
relation owns(Group, Thing) base;
relation in_group(Person, Group) derived;
relation can(Person, Act, Thing) derived;
in_group(P, G) :- member(P, G).
in_group(P, Outer) :- in_group(P, Inner), within(Inner, Outer).
can(P, "read", T) :- in_group(P, G), owns(G, T), not banned(P).
`))
const result = evaluateProgram(RULES, { facts: {
  // Ann is in the staff through two teams, and by herself as well
  member: [t('ann', 'red'), t('ann', 'staff'), t('bea', 'red'), t('cyd', 'red')], within: [t('red', 'staff')], banned: [t('cyd')], owns: [t('staff', 'plans')],
} })

it('names the fewest facts that a tuple follows from, and what must not be there', () => {
  const direct = proveTuple(result, 'can', t('ann', 'read', 'plans'))!, through = proveTuple(result, 'can', t('bea', 'read', 'plans'))!
  expect(direct.supportingFacts).toEqual([key('member', 'ann', 'staff'), key('owns', 'staff', 'plans')])
  expect(new Set(through.supportingFacts)).toEqual(new Set([key('member', 'bea', 'red'), key('within', 'red', 'staff'), key('owns', 'staff', 'plans')]))
  expect(direct.negatedAtoms).toMatchObject([{ relation: 'banned', keyValues: t('ann') }])
  expect(direct.tree).toMatchObject({ kind: 'derived', relation: 'can', negated: [{ relation: 'banned' }] })
  expect(proveTuple(result, 'can', t('cyd', 'read', 'plans'))).toBeNull()
})

it('answers whether somebody can, with the proof', () => {
  const [ann, read, plans] = t('ann', 'read', 'plans') as [DatalogTuple[0], DatalogTuple[0], DatalogTuple[0]]
  expect(answerCan(result, ann, read, plans)).toMatchObject({ allowed: true, enforcement: 'cryptographic', provenance: { goal: { relation: 'can' } }, usedPredicateProgram: false })
  expect(answerCan(result, vString('cyd'), read, plans)).toMatchObject({ allowed: false, provenance: null })
})
