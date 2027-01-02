/** What each statement takes, in one table, and what is said at places. */
import { createLogIdentity } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'
import { readFileSync } from 'node:fs'
import { ACTS, PAGE, sealed } from '@chronolog/authority'
import { AUTHORITY_DOMAIN, principalOf } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { fallbackOf, heldAs, inPlaces, keepsSetting, nearest, ownOf, placeAt, placeOfDomain, rulesOnTheWay, settingsAt, TAKES, takenBy, targetOf, targetOfName, type Taken } from './authority-acts.js'
import { grant, page } from './authority-page.fixture.js'
import { rulesAsked } from './authority-rights.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { onlyHere, ruleStatement } from './log-session-rules.js'
import type { SaidRelease } from './release-lines.js'

const KEYS = `keys ${'a'.repeat(64)}`

type Relation = AuthorityAssertion['relation']
type Said<R extends Relation> = Omit<Extract<AuthorityAssertion, { readonly relation: R }>, 'relation'>
const taking = (word: string, target: string, ...acts: readonly string[]): Taken => ({ word, target, acts })
const ID = '1'.repeat(64), REF = `cas:sha256-${ID}`, PROGRAM = { module: REF, exportName: 'default', imports: {}, builtins: {} }
const WAS = { programHash: ID, revision: 0 }
/** What each statement takes, written down a second time. One without a line does not compile. Null: somebody else judges it than this table. */
const ASKS: { readonly [R in Relation]: readonly (readonly [Said<R>, readonly Taken[]])[] | null } = {
  group: [[{ at: '/', group: 'grp:crew', filled: 'by hand' }, [taking('admit', PAGE, 'groups')]]],
  words: [[{ at: '/', name: 'mod', may: null }, [taking('govern', PAGE, 'words', 'words:mod')]], [{ at: 'games', name: 'seller', may: ['crm.sales'] }, [taking('govern', 'topic:games', 'words', 'words:seller')]]],
  settings: [
    [{ topic: 'games', limits: { fuel: null } }, [taking('govern', 'topic:games', 'settings.limits')]],
    [{ topic: '/', allows: [], authorTime: 'sealed', rulesMs: null }, [taking('govern', PAGE, 'settings.allows', 'settings.order', 'settings.readers')]],
    [{ topic: 'games' }, [taking('govern', 'topic:games')]],
  ],
  bind: [[{ topics: ['games', 'games/*/*'], ...PROGRAM, initialState: null }, [taking('bind', 'topic:games'), taking('bind', 'topic:games/*')]]],
  rebind: [
    [{ topics: ['games'], ...PROGRAM, from: WAS }, [taking('bind', 'topic:games', 'rebind')]],
    [{ topics: ['games'], ...PROGRAM, from: WAS, release: {} as SaidRelease }, [taking('write', 'topic:games')]],
  ],
  release: [[{ branch: 'main', treeRoot: REF, entry: 'index.html', files: {} }, [taking('bind', 'branch:main', 'release')]]],
  unrelease: [[{ branch: 'main' }, [taking('bind', 'branch:main', 'release')]]],
  route: [[{ key: 'default', branch: 'main' }, [taking('govern', PAGE, 'route')]]],
  hosts: [[{ hosts: null }, [taking('govern', PAGE, 'hosts')]]],
  guardians: [[{ guardians: null }, [taking('govern', PAGE, 'guardians')]]],
  signers_ask: [[{ changes: [], step: { number: 0, hash: ID } }, [taking('govern', PAGE, 'signers')]]],
  signers_rule: [[{ rule: null }, [taking('govern', PAGE, 'signers')]]],
  history_retention: [[{ at: '/', retention: null }, [taking('govern', PAGE, 'retention')]], [{ at: 'games', retention: null }, [taking('govern', 'topic:games', 'retention')]]],
  registry_entry: [[{ at: 'games', registry: 'interpreter', name: 'own', ref: REF, profile: 'p' }, [taking('govern', 'topic:games', 'registry', 'registry:own')]]],
  law_policy: [[{ at: 'games', policy: null }, [taking('govern', 'topic:games', 'laws')]]],
  withdraw: [[{ domain: 'games', factIds: [] }, [taking('moderate', 'topic:games', 'withdraw')]], [{ domain: '/', factIds: [] }, [taking('moderate', PAGE, 'withdraw')]]],
  hide: [[{ domain: 'games', height: 0, factIds: [] }, [taking('moderate', 'topic:games', 'withdraw')]]],
  audience: [[{ at: 'games', name: 'sales', may: ['write'] }, [taking('govern', 'topic:games', 'audiences')]], [{ at: '/', name: 'sales', may: null }, [taking('govern', PAGE, 'audiences')]]],
  source: [[{ at: '/', name: 'home', rule: null }, [taking('govern', PAGE, 'sources')]], [{ at: 'games', name: 'home', rule: null }, [taking('govern', 'topic:games', 'sources')]], [{ at: '/', name: 'home', domain: 'games', rule: null }, [taking('bind', 'topic:games', 'sources')]]],
  answer_join: [[{ key: principalOf(ID), yes: true }, [taking('admit', PAGE)]], [{ key: principalOf(ID), yes: false }, [taking('admit', PAGE)]]],

  // Who may give, take or change it says the rights module
  power: null, rule: null, end: null, admit: null, agent: null, revoke_device: null, revoke_keyring: null, group_member: null, ban: null,
  remove_person: null, invite: null, new_seat: null,
  // Of whoever signs it, for themselves or by what they are
  join: null, redeem: null, rekey: null, wrap_key: null, display_name: null, seat_secret: null, stands: null, refresh: null, recovery_request: null, recovery_number: null,
  recover: null, present: null, seated: null, signers_say: null, recovery_share: null, cancel_recovery: null, member_wrap_key: null, group_epoch: null, group_pseudonyms: null, circle: null,
  propose: null, voice: null, carry_out: null, withdraw_proposal: null, law_commit: null, law_show: null, law_convict: null,
}

describe('places', () => {
  it('have a nearest one above them that says something', () => {
    const said = new Map([['/', 1], ['a', 2]])
    expect([nearest(said, 'a/b'), nearest(said, 'b'), nearest(new Map(), 'a')]).toEqual([2, 1, undefined])
  })

  it('are named by targets and by settings as those have them', () => {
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
    const rule = { id: 'a'.repeat(64), made: { key: principalOf(ID), atMs: 0, by: [] }, at: '/', may: ['govern'], ways: [{ agree: { of: 'grp:a', need: 3, waitMs: 60_000, fallback: 'grp:b' } }] } as const
    expect(fallbackOf(rule)).toEqual({ relation: 'rule', at: '/', may: ['govern'], instead: rule.id, ways: [{ agree: { of: 'grp:b', need: { part: [2, 3], of: 'all' }, waitMs: 60_000 } }] })
    expect(fallbackOf({ ...rule, ways: ['here'] })).toBeNull()
  })
})

describe('what a statement takes', () => {
  it('has a line for each that there is', () => {
    const { statements } = JSON.parse(readFileSync(new URL('../vectors/statements-v1.json', import.meta.url), 'utf8')) as { readonly statements: readonly { readonly relation: string }[] }
    expect(Object.keys(TAKES).sort()).toEqual([...new Set(statements.map(s => s.relation))].sort())
  })

  it('is asked at its own place, under acts that rules can name, with the word that the act takes by its name', () => {
    const regs = page().regs()
    for (const relation of Object.keys(ASKS) as Relation[]) {
      const line = ASKS[relation]
      expect([relation, typeof TAKES[relation]]).toEqual([relation, line === null ? 'string' : 'function'])
      for (const [fields, taken] of line ?? []) {
        expect([relation, takenBy({ relation, ...fields } as unknown as AuthorityAssertion, regs)]).toEqual([relation, taken])
        for (const { word, target, acts } of taken) for (const act of acts) {
          // `sources` is a place's own (`govern`) and a domain's (`bind`): below `/` its name alone stands for the domain's, which is what people are asked to approve
          const byName = act === 'sources' && target !== PAGE ? 'bind' : word
          expect([relation, (ACTS as readonly string[]).includes(act.split(':')[0]!)]).toEqual([relation, true])
          expect([relation, act, heldAs(act, placeAt(target)).word]).toEqual([relation, act, byName])
        }
      }
    }
    expect([heldAs('write', 'games'), heldAs('renew', '/')]).toEqual([{ word: 'write', acts: [] }, { word: 'act:renew', acts: [] }])
    // What somebody gets by it says the rights module
    expect([takenBy(grant('acct:ann', 'writer'), regs), takenBy(ruleStatement(onlyHere('a')), regs)]).toEqual([null, null])
  })

  it('begins a topic by `introduce` where the name above says all of it', () => {
    // The root says who orders and who reads, which a topic that begins a domain goes on from
    const order = { verifier: 'anchor-quorum', policy: notaryPolicy(createLogIdentity().publicKeyHex) } as const
    const p = page({ settings: { authority: { order }, '/': { order } } })
    p.ok(p.owner, [{ relation: 'settings', topic: 'games/*', readers: { group: 'a'.repeat(64) } }])
    const begins = (topic: string) => takenBy({ relation: 'settings', topic }, p.regs())
    expect([begins('games/7'), begins('other')]).toEqual([[taking('introduce', 'topic:games/7')], [taking('govern', 'topic:other')]])
  })
})
