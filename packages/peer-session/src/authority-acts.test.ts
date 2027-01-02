/** What each statement takes, in one table, and what is said at places. */
import { readFileSync } from 'node:fs'
import { ACTS, PAGE, sealed } from '@chronolog/authority'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { fallbackOf, heldAs, inPlaces, keepsSetting, nearest, ownOf, placeAt, placeOfDomain, rulesOnTheWay, settingsAt, TAKES, takenBy, targetOf, targetOfName } from './authority-acts.js'
import { grant, page } from './authority-page.fixture.js'
import { rulesAsked } from './authority-rights.js'
import type { AuthorityAssertion } from './datalog-authority.js'
import { onlyHere, ruleStatement } from './log-session-rules.js'

const KEYS = `keys ${'a'.repeat(64)}`

describe('places', () => {
  it('have a nearest one above them that says something', () => {
    const said = new Map([['/', 1], ['a', 2]])
    expect([nearest(said, 'a/b'), nearest(said, 'b'), nearest(new Map(), 'a')]).toEqual([2, 1, undefined])
  })

  it('are named by grants and by settings as those have them', () => {
    for (const [at, target] of [['/', PAGE], ['a', 'topic:a'], [KEYS, `keys:${'a'.repeat(64)}`], ['branch main', 'branch:main']] as const) expect([targetOf(at), placeAt(target)]).toEqual([target, at])
    expect(targetOf(`a ${KEYS}`)).toBeNull()
    expect(['/', 'a', 'a/*', 'a/*/*'].map(targetOfName)).toEqual(['topic:/', 'topic:a', 'topic:a/*', 'topic:a/*'])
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
    const held = (what: string, at: string) => rulesAsked(p.state(), what, at).find(sealed)?.at
    expect([held('write', 'a/x'), held('read', 'a'), held('registry:own', 'a'), held('laws', 'a')]).toEqual(['a', undefined, 'a', undefined])
    // Whoever does an act uses a word for it, and every word is held back
    expect([held('bind', 'b'), held('laws', 'b'), held('words:mod', 'c'), held('words', 'c')]).toEqual(['b', 'b', 'c', undefined])
  })

  it('keeps what a domain sets only where it names that part: whoever governs further up is held back by no other', () => {
    const p = page()
    p.ok(p.owner, [ruleStatement({ at: 'a', may: ['settings.order'], ways: [] }), ruleStatement({ at: 'b', may: ['*'], ways: [] }), ruleStatement({ at: 'c', may: ['govern'], ways: [] })])
    expect([keepsSetting(p.regs(), 'a/x', 'settings.order'), keepsSetting(p.regs(), 'a', 'settings.readers'), keepsSetting(p.regs(), 'b', 'settings.order'), keepsSetting(p.regs(), 'c', 'settings.order')]).toEqual([true, false, false, false])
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
    // By its name an act takes the same word as the statement that does it
    const done: readonly AuthorityAssertion[] = [...says.map(([a]) => a), { relation: 'withdraw', domain: at, factIds: [] }, { relation: 'release', branch: 'main' } as unknown as AuthorityAssertion,
      { relation: 'source', name: 'x', rule: null }, { relation: 'source', name: 'x', domain: at, rule: null }, { relation: 'signers_rule', rule: null }]
    for (const a of done) for (const { word, target, acts } of takenBy(a, regs)!) for (const act of acts) expect([a.relation, act, heldAs(act, placeAt(target)).word]).toEqual([a.relation, act, word])
    expect([heldAs('write', at), heldAs('renew', '/')]).toEqual([{ word: 'write', acts: [] }, { word: 'act:renew', acts: [] }])
    // What somebody gets by it says the rights module
    expect([takenBy(grant('acct:ann', 'writer'), regs), takenBy(ruleStatement(onlyHere('a')), regs)]).toEqual([null, null])
  })
})
