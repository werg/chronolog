/** What each statement takes, in one table, and how places stand below each other. */
import { readFileSync } from 'node:fs'
import { ACTS, PAGE } from '@chronolog/authority'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { depthOf, fallbackOf, inPlaces, isAtOrBelow, lowestAbove, nearest, ownOf, placeAt, placeOfDomain, rulesOnTheWay, sealedAt, settingsAt, TAKES, takenBy, targetOf, wayTo } from './authority-acts.js'
import { grant, page } from './authority-page.fixture.js'
import type { AuthorityAssertion } from './datalog-authority.js'
import { onlyHere, ruleStatement } from './log-session-rules.js'

const KEYS = `keys ${'a'.repeat(64)}`

describe('places', () => {
  it('stand on the way from `/` down, with what is said of all right below each after it', () => {
    expect(['/', '*', 'a', 'a/*', 'a/b', KEYS, 'branch main', `a ${KEYS}`].map(wayTo)).toEqual([
      ['/'], ['/', '*'], ['/', '*', 'a'], ['/', '*', 'a', 'a/*'], ['/', '*', 'a', 'a/*', 'a/b'], ['/', KEYS], ['/', 'branch main'], ['/', '*', 'a', `a ${KEYS}`],
    ])
    expect([isAtOrBelow('a/b', 'a'), isAtOrBelow('a', 'a'), isAtOrBelow('ab', 'a'), isAtOrBelow('a', 'a/b')]).toEqual([true, true, false, false])
    expect([depthOf('/'), depthOf('a') < depthOf('a/b')]).toEqual([0, true])
  })

  it('have one that is above several, and the nearest that says something', () => {
    expect([lowestAbove(['a/b', 'a/c']), lowestAbove(['a', 'a/b']), lowestAbove(['a', 'b']), lowestAbove([KEYS, 'a']), lowestAbove([])]).toEqual(['a/*', 'a', '*', '/', '/'])
    const said = new Map([['/', 1], ['a', 2]])
    expect([nearest(said, 'a/b'), nearest(said, 'b'), nearest(new Map(), 'a')]).toEqual([2, 1, undefined])
  })

  it('are named by grants and by settings as those have them', () => {
    for (const [at, target] of [['/', PAGE], ['a', 'topic:a'], [KEYS, `keys:${'a'.repeat(64)}`], ['branch main', 'branch:main']] as const) expect([targetOf(at), placeAt(target)]).toEqual([target, at])
    expect(targetOf(`a ${KEYS}`)).toBeNull()
    expect([placeOfDomain(AUTHORITY_DOMAIN), placeOfDomain('/'), placeOfDomain('a'), placeOfDomain('/*'), settingsAt('*'), placeAt(targetOf('*')!)]).toEqual(['/', '/', 'a', '*', '/*', '*'])
  })
})

describe('rules on the way to a place', () => {
  it('stand from `/` down and then by id, and the nearest about `govern` says what governs itself', () => {
    const p = page()
    p.ok(p.owner, [ruleStatement({ at: 'a', may: ['govern'], ways: ['here', 'above'] }), ruleStatement({ at: '/', may: ['moderate'], ways: ['here'] }), ruleStatement({ at: 'a', may: ['write'], ways: ['here', 'above'] })])
    const regs = p.regs(), way = rulesOnTheWay(regs, 'a/b')
    expect(way.map(rule => rule.at)).toEqual(['/', 'a', 'a'])
    expect(inPlaces(regs.rules, [...regs.rules.keys()].reverse())).toEqual(way.map(rule => rule.id))
    expect([ownOf(regs, 'a/b'), ownOf(regs, 'b')]).toEqual(['a', '/'])
  })

  it('one without ways holds back a word, an act, and the names that an act has', () => {
    const p = page()
    p.ok(p.owner, [ruleStatement({ at: 'a', may: ['registry', 'write'], ways: [] }), ruleStatement({ at: 'b', may: ['*'], ways: [] }), ruleStatement({ at: 'c', may: ['words:mod'], ways: [] })])
    const held = (word: string | null, at: string, acts: readonly string[] = []) => sealedAt(p.regs(), word, at, acts)?.at
    expect([held('write', 'a/x'), held('read', 'a'), held(null, 'a', ['registry:own']), held('govern', 'a', ['laws'])]).toEqual(['a', undefined, 'a', undefined])
    // Every word is no act by itself
    expect([held('bind', 'b'), held(null, 'b', ['laws']), held(null, 'c', ['words:mod']), held(null, 'c', ['words'])]).toEqual(['b', undefined, 'c', undefined])
  })

  it('that somebody stands by for becomes the same rule with more than two thirds of them in it', () => {
    const rule = { id: 'a'.repeat(64), by: null, author: '', madeMs: 0, at: '/', may: ['govern'], ways: [{ agree: { of: ['grp:a'], need: 3, waitMs: 60_000, fallback: ['grp:b'] } }] } as const
    expect(fallbackOf(rule)).toEqual({ relation: 'rule', at: '/', may: ['govern'], instead: rule.id, ways: [{ agree: { of: ['grp:b'], need: { part: [2, 3], of: 'all' }, waitMs: 60_000 } }] })
    expect(fallbackOf({ ...rule, ways: ['here'] })).toBeNull()
  })
})

describe('what a statement takes', () => {
  it('has a line for each that there is', () => {
    const { statements } = JSON.parse(readFileSync(new URL('../vectors/statements-v1.json', import.meta.url), 'utf8')) as { readonly statements: readonly { readonly relation: string }[] }
    expect(Object.keys(TAKES).sort()).toEqual([...new Set(statements.map(s => s.relation))].sort())
  })

  it('is asked at its own place, under acts that rules can name', () => {
    const regs = page().regs(), at = 'games', policy = { at, policy: null }, entry = { registry: 'interpreter', name: 'own', ref: `cas:sha256-${'1'.repeat(64)}`, profile: 'p' } as const
    const says: readonly [AuthorityAssertion, readonly unknown[]][] = [
      [{ relation: 'law_policy', ...policy }, [{ word: 'govern', target: 'topic:games', acts: ['laws'] }]],
      [{ relation: 'registry_entry', at, ...entry }, [{ word: 'govern', target: 'topic:games', acts: ['registry', 'registry:own'] }]],
      [{ relation: 'history_retention', at: '/', retention: null }, [{ word: 'govern', target: PAGE, acts: ['retention'] }]],
      [{ relation: 'default_role', role: null }, [{ word: 'govern', target: PAGE, acts: ['words'] }]],
      [{ relation: 'issuers', issuers: [] }, [{ word: 'govern', target: PAGE, acts: ['issuers'] }]],
      [{ relation: 'settings', topic: at, limits: null } as unknown as AuthorityAssertion, [{ word: 'govern', target: 'topic:games', acts: ['settings.limits'] }]],
    ]
    for (const [a, taken] of says) {
      expect(takenBy(a, regs)).toEqual(taken)
      for (const { acts } of takenBy(a, regs)!) for (const act of acts) expect(ACTS as readonly string[]).toContain(act.split(':')[0])
    }
    // What somebody gets by it says the rights module
    expect([takenBy(grant('acct:ann', 'writer'), regs), takenBy(ruleStatement(onlyHere('a')), regs)]).toEqual([null, null])
  })
})
