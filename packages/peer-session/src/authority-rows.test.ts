/** The rows of rules: who counts where, and that writing or ending one is no change of the people in it. */
import { describe, expect, it } from 'vitest'
import { MEMBERS, NEVER, NOT_HELD, PAGE, SIGNERS, type Made, type PowerRow, type RowId, type RuleRow, type Who } from '@chronolog/authority'
import { AGENT, CODE, countedAt, HOSTED, LEND, maskOf, packRules, PASSKEY, placeKey, RENEW, SAYS, type RowMore } from '@chronolog/authority/rights'
import { authorityStateOf, can, cohortUntil, guestState, holdersOf, judgeChange, mayTake, rightUntil, viaOf, waitingState } from './authority-rights.js'
import { countedSet, guardedSet, partyOf, rowsOf, SETS, targetAt, wordOf } from './authority-rows.js'
import { expectSameRows, grant, page, pid, START, type Page } from './authority-page.fixture.js'
import { admissionKey, groupMemberKey, type AuthorityRegisters, type BindRegister } from './authority-registers.js'
import { createLogIdentity } from './log-session.js'

const id = (n: number): RowId => n.toString(16).padStart(2, '0').repeat(32)
const made: Made = { key: id(0xaa) as Made['key'], atMs: START, by: [] }
const rule = (n: number, more: Partial<RuleRow> = {}): RuleRow => ({ id: id(n), at: 'team', may: ['write'], ways: ['here', 'above'], made, ...more })
const power = (n: number, more: Partial<PowerRow> = {}): PowerRow => ({ id: id(n), who: 'acct:ann', may: ['write'], at: 'team', made, ...more })
const agree = (of: Who, need: number | 'signers' = 1): RuleRow['ways'][number] => ({ agree: { of, need } })
const plain: RowMore = { least: 0, leastParts: 0, keys: 0, says: 0 }
const open = (): Page => page({ settings: { authority: { order: { verifier: 'none', policy: 'none' } }, '/': { order: { verifier: 'none', policy: 'none' } }, team: { readers: 'public' } } })
/** The registers after something more: the rows that are kept from step to step are checked against rows made anew. */
const then = (p: Page, was: AuthorityRegisters, change: (regs: AuthorityRegisters) => void): AuthorityRegisters => { const next = was.clone(); change(next); expectSameRows(p.genesis, next); return next }
const setsOf = (p: Page, regs: AuthorityRegisters, who: string): readonly (readonly [number, number])[] => rowsOf(p.genesis, regs).rowOf(partyOf(who)).sets
const counts = (r: RuleRow, n = 0): readonly [number, number] => [SETS.of(countedSet(r.id, n)), NEVER]

it('a word that nothing has named yet is had by whoever has all there is, whatever this process has read', () => {
  const p = open(), owner = pid(p.owner), word = 'never.named'
  const asked = () => { const state = p.state(p.regs().clone()); return [rightUntil(state, owner, word, 'topic:team'), viaOf(state, owner, word, 'topic:team', p.now()).length, holdersOf(state, word, 'topic:team', p.now()), cohortUntil(state, 'acct:owner', [word], PAGE)] }
  // One question at a time: none of them may be the one that makes the word known to the next
  expect(rightUntil(p.state(), owner, 'never.named.1', PAGE)).toBe(NEVER)
  expect(viaOf(p.state(), owner, 'never.named.2', PAGE, p.now())).toHaveLength(1)
  expect(holdersOf(p.state(), 'never.named.3', PAGE, p.now())).toContain('acct:owner')
  expect(cohortUntil(p.state(), 'acct:owner', ['never.named.4'], PAGE)).toBe(NEVER)
  const first = asked()
  wordOf(word)
  expect(asked()).toEqual(first)
})

describe('a rule in rows', () => {
  it('has one way for each `agree`, and whoever that counts is in a set of its own', () => {
    const p = open(), r = rule(1, { may: ['registry', 'registry:votes', 'renew', 'write'], ways: ['here', agree('grp:b'), agree('acct:ann', 2)], fixed: true })
    const regs = then(p, p.regs(), next => next.setRule(r)), rows = rowsOf(p.genesis, regs), [b, ann] = [0, 1].map(n => SETS.of(countedSet(r.id, n))) as [number, number]
    const row = { id: r.id, words: (maskOf(['write']) | 1 << RENEW) >>> 0, apps: [wordOf('act:registry'), wordOf('act:registry:votes')], to: 0, fixed: true, ways: [[0], [2, 1, 0, [b], [], plain], [2, 2, 0, [ann], [], plain]] as const }
    expect(rows.rules.get('team')?.text).toBe(packRules([row]))
    expect([setsOf(p, regs, 'acct:ann'), setsOf(p, regs, 'grp:b')]).toEqual([[[ann, NEVER]], [[b, NEVER]]])
    const groups = [...countedAt([row])]
    expect(groups).toHaveLength(2)
    for (const group of groups) expect([rows.list(group), rows.get(`${group}team`) !== undefined, rows.get(`${group}tea`)]).toEqual([['team'], true, undefined])

    const ended = then(p, regs, next => next.endRule(r.id))
    expect([setsOf(p, ended, 'acct:ann'), rowsOf(p.genesis, ended).rules.size, ...groups.map(group => rowsOf(p.genesis, ended).list(group).length)]).toEqual([[], 0, ...groups.map(() => 0)])
  })

  it('guards whoever may stop it or stands in for its voters, and counts none of them', () => {
    const p = open(), r = rule(1, { at: '/', may: ['govern'], ways: [{ agree: { of: 'grp:a', need: 2, waitMs: 60_000, stop: 'grp:b', fallback: 'grp:c' } }] })
    const regs = then(p, p.regs(), next => next.setRule(r)), held = SETS.of(guardedSet(r.id, 0)), all = ['grp:a', 'grp:b', 'grp:c']
    expect(rowsOf(p.genesis, regs).rules.get('/')?.from[0]?.ways).toEqual([[2, 2, 0, [SETS.of(countedSet(r.id, 0))], [held], { ...plain, says: SAYS.more }]])
    expect(all.map(who => setsOf(p, regs, who))).toEqual([[counts(r)], [[held, NEVER]], [[held, NEVER]]])
    const ended = then(p, regs, next => next.endRule(r.id))
    expect(all.map(who => setsOf(p, ended, who))).toEqual([[], [], []])
  })

  it('names the two groups that every log has as they are', () => {
    const p = open(), r = rule(1, { ways: [{ agree: { of: MEMBERS, need: 1, waitMs: 60_000, stop: SIGNERS } }] }), regs = then(p, p.regs(), next => next.setRule(r))
    expect(rowsOf(p.genesis, regs).rules.get('team')?.from[0]?.ways).toEqual([[2, 1, 0, [SETS.of(MEMBERS)], [SETS.of(SIGNERS)], { ...plain, says: SAYS.more }]])
  })

  it('stands at places whose names have more bytes than characters, and at those that no target is', () => {
    const p = open(), regs = then(p, p.regs(), next => { for (const [i, at] of ['gämes', 'team keys default', '*'].entries()) next.setRule(rule(i + 1, { at, ways: [agree('grp:b')] })) })
    expect([...rowsOf(p.genesis, regs).rules.keys()].sort()).toEqual(['*', placeKey('gämes'), 'team keys default'].sort())
    expect(['/', '*', placeKey('gämes'), 'keys default', 'team keys default'].map(targetAt)).toEqual([PAGE, 'topic:/*', 'topic:gämes', 'keys:default', 'team keys default'])
  })

  it('names a key, and not whose it is', () => {
    const p = open(), [a, b] = [createLogIdentity(), createLogIdentity()], r = rule(1, { ways: [agree(pid(a)), agree(pid(b))] }), named = [[counts(r)], [counts(r, 1)], []]
    const sets = (regs: AuthorityRegisters) => [pid(a), pid(b), 'acct:ann'].map(who => setsOf(p, regs, who))
    let regs = then(p, p.regs(), next => next.setRule(r))
    expect(sets(regs)).toEqual(named)
    regs = then(p, regs, next => { for (const key of [a, b]) next.accounts.set(key.id, 'ann') })
    expect(sets(regs)).toEqual(named)
    regs = then(p, regs, next => next.endRule(r.id))
    expect(sets(regs)).toEqual([[], [], []])
  })

  it('says what kind of key and account each is', () => {
    const p = open(), [passkey, code, bot] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const flags = (regs: AuthorityRegisters, who: string, flag: number): boolean => (rowsOf(p.genesis, regs).rowOf(partyOf(who)).flags & flag) !== 0
    let regs = then(p, p.regs(), next => { for (const key of [passkey, code, bot]) { next.devices.set(key.id, { made }); next.accounts.set(key.id, key === bot ? 'agent:bot' : 'ann') } })
    expect([flags(regs, pid(passkey), PASSKEY), flags(regs, pid(code), CODE), flags(regs, 'acct:agent:bot', HOSTED), flags(regs, 'acct:ann', HOSTED)]).toEqual([false, false, true, false])
    regs = then(p, regs, next => { next.signers = { ...next.signers, proofs: { [passkey.id]: 'passkey', [code.id]: 'code' } } })
    expect([passkey, code].map(key => [flags(regs, pid(key), PASSKEY), flags(regs, pid(key), CODE)])).toEqual([[true, false], [false, true]])
    regs = then(p, regs, next => { next.signers = { ...next.signers, proofs: {} }; next.accounts.delete(bot.id) })
    expect([flags(regs, pid(passkey), PASSKEY), flags(regs, pid(code), CODE), flags(regs, 'acct:agent:bot', HOSTED)]).toEqual([false, false, false])
  })

  it('knows who signs for the log for as long as one of them counts them', () => {
    const p = open(), key = createLogIdentity(), all = (need: number) => then(p, regs, next => { next.signers = { ...next.signers, need, devices: { ...next.signers.devices, [key.id]: 1 } } })
    const signs = [SETS.of(SIGNERS), NEVER] as const, [first, second] = [rule(1, { ways: [agree(SIGNERS, 'signers')] }), rule(2, { at: '/', ways: [agree(SIGNERS)] })]
    let regs = p.regs()
    expect(setsOf(p, regs, pid(p.owner))).toEqual([])
    regs = then(p, regs, next => { next.setRule(first); next.setRule(second) })
    expect([setsOf(p, regs, pid(p.owner)), setsOf(p, regs, pid(key))]).toEqual([[signs], []])
    const before = rowsOf(p.genesis, regs).rules.get('team')?.text
    regs = all(7)
    expect(setsOf(p, regs, pid(key))).toEqual([signs])
    // So many as a step takes
    expect(rowsOf(p.genesis, regs).rules.get('team')?.text).not.toBe(before)
    expect(rowsOf(p.genesis, regs).rules.get('team')?.from[0]?.ways).toEqual([[2, 7, 0, [SETS.of(SIGNERS)], [], plain]])
    regs = then(p, regs, next => next.endRule(first.id))
    expect(setsOf(p, regs, pid(key))).toEqual([signs])
    regs = then(p, regs, next => next.endRule(second.id))
    expect(setsOf(p, regs, pid(key))).toEqual([])
  })
})

describe('a power in rows', () => {
  const textOf = (p: Page, regs: AuthorityRegisters, n: number): string | undefined => rowsOf(p.genesis, regs).powers.get(id(n))?.text
  const fromOf = (p: Page, regs: AuthorityRegisters, n: number): RowId | undefined => rowsOf(p.genesis, regs).powers.get(id(n))?.from.from

  it('has the words of its roles written out, without those that are given on the page alone where it stands below', () => {
    const p = open(), all = (at: string, may: readonly string[]) => {
      const regs = then(p, p.regs(), next => { next.words.set('door', { may: ['enter', 'os.login', 'read'], made }); next.setPower(power(1, { at, may })) })
      const { words, apps, all, role } = rowsOf(p.genesis, regs).powers.get(id(1))!.from
      return { words, apps, all, role }
    }
    expect(all('/', ['role:door', 'write'])).toEqual({ words: maskOf(['enter', 'read', 'write']), apps: [wordOf('os.login')], all: false, role: true })
    expect(all('team', ['role:door'])).toEqual({ words: maskOf(['read']), apps: [wordOf('os.login')], all: false, role: true })
    expect(all('team', ['*'])).toEqual({ words: 0, apps: [], all: true, role: false })
  })

  it('changes with its role, and a loan of it keeps the words that it was written with', () => {
    const p = open(), was = then(p, p.regs(), next => {
      next.words.set('crew@team', { may: ['read', 'write'], made })
      next.setPower(power(1, { may: ['role:crew@team'] }))
      next.setPower(power(2, { who: 'acct:ben', lender: 'acct:ann', from: id(1) }))
    })
    const less = then(p, was, next => next.words.set('crew@team', { may: ['read'], made }))
    expect([textOf(p, less, 1) === textOf(p, was, 1), textOf(p, less, 2) === textOf(p, was, 2)]).toEqual([false, true])
    expect([was, less].map(regs => ['acct:ann', 'acct:ben'].map(who => can(authorityStateOf(p.genesis, regs), who, 'write', 'topic:team', START)))).toEqual([[true, true], [false, false]])
  })

  it('goes on under loans where another is put in its place, and not where it ends', () => {
    const p = open(), writes = (regs: AuthorityRegisters): boolean => can(authorityStateOf(p.genesis, regs), 'acct:ben', 'write', 'topic:team', START)
    const was = then(p, p.regs(), next => { next.setPower(power(1)); next.setPower(power(2, { who: 'acct:ben', lender: 'acct:ann', from: id(1) })) })
    const other = then(p, was, next => { next.endPower(id(1)); next.setPower(power(3, { instead: id(1) })) }), ended = then(p, other, next => next.endPower(id(3)))
    expect([was, other, ended].map(regs => [fromOf(p, regs, 2), writes(regs)])).toEqual([[id(1), true], [id(3), true], [id(1), false]])
  })

  it('is found by whom it names, and a group has a row for as long as anything names it', () => {
    const p = open(), group = 'grp:crew@team', row = (regs: AuthorityRegisters) => rowsOf(p.genesis, regs).rowOf(partyOf(group))
    let regs = then(p, p.regs(), next => { next.setPower(power(1, { who: group })); next.groupMembers.set(groupMemberKey(group, 'acct:ben'), { group, member: 'acct:ben', made }) })
    expect([row(regs).in, row(regs).may]).toEqual([[['team', null]], [id(1)]])
    regs = then(p, regs, next => next.endPower(id(1)))
    expect([row(regs).in, row(regs).may]).toEqual([[['team', null]], []])
    regs = then(p, regs, next => { next.groupMembers.delete(groupMemberKey(group, 'acct:ben')) })
    expect(rowsOf(p.genesis, regs).who.has(partyOf(group))).toBe(false)
  })
})

describe('the other rows', () => {
  it('say where somebody was let in, and by which loan, and who answers for an agent', () => {
    const p = open(), row = (regs: AuthorityRegisters, who: string) => rowsOf(p.genesis, regs).rowOf(partyOf(who))
    let regs = then(p, p.regs(), next => {
      next.admissions.set(admissionKey('acct:ann', '/'), { made })
      next.admissions.set(admissionKey('acct:ann', 'team'), { made, tie: id(1) })
      next.agents.set('bot', { person: 'ann', key: null, made })
    })
    expect([...row(regs, 'acct:ann').in].sort()).toEqual([['/', null], ['team', id(1)]])
    expect(row(regs, 'acct:bot')).toMatchObject({ flags: AGENT, whose: partyOf('acct:ann').slice(1) })
    regs = then(p, regs, next => { next.admissions.delete(admissionKey('acct:ann', '/')); next.agents.set('bot', { person: null, key: null, made }) })
    expect([row(regs, 'acct:ann').in, row(regs, 'acct:bot').whose]).toEqual([[['team', id(1)]], undefined])
  })

  it('say whose a topic is that a program is bound to, and how far its words are lent', () => {
    const p = open(), bound = { domain: '/', topics: ['wall'], words: { 'os.login': { lend: 'never' } }, owner: 'acct:ann', made } as unknown as BindRegister
    const regs = then(p, p.regs(), next => { next.bindings.set('wall', bound) })
    expect(rowsOf(p.genesis, regs).topics.get('wall')?.from).toEqual({ own: false, sets: false, owner: partyOf('acct:ann'), words: [[wordOf('os.login'), LEND.never]] })
    expect(rowsOf(p.genesis, then(p, regs, next => { next.bindings.delete('wall') })).topics.has('wall')).toBe(false)
  })
})

describe('a change of rules', () => {
  /** A page where ann governs `team` and nothing else, and ben reads. */
  const setUp = () => {
    const p = open(), ann = createLogIdentity()
    p.ok(p.owner, [{ relation: 'words', at: '/', name: 'lead', may: ['admit', 'govern', 'read', 'write'] }, { relation: 'admit', key: ann.id, at: '/' }, grant('acct:ben', 'reader')])
    p.ok(p.owner, [grant(pid(ann), 'lead', 'topic:team')])
    const judge = (was: AuthorityRegisters, next: AuthorityRegisters, author = ann.id, met: readonly RowId[] = [], goesBy: readonly RowId[] = []) => {
      const said = judgeChange(p.genesis, was, next, { author, along: [], at: p.now(), evidence: [], met, goesBy })
      return said === 'same' ? said : { refused: said.refused, asks: said.asks }
    }
    return { p, ann, judge }
  }
  it('is for whoever governs its place, and puts nobody into a set for which that isn\'t enough', () => {
    const { p, judge } = setUp(), r = rule(1, { ways: ['here', 'above', agree('acct:ben')] }), was = p.regs()
    const written = then(p, was, next => next.setRule(r)), ended = then(p, written, next => next.endRule(r.id)), nothing = was.clone()
    expect(setsOf(p, written, 'acct:ben')).toEqual([counts(r)])
    expect([judge(was, written), judge(written, ended), judge(was, nothing)]).toEqual([{ refused: null, asks: [] }, { refused: null, asks: [] }, 'same'])
    expect(judge(was, then(p, was, next => next.setRule({ ...r, at: '/', ways: ['here', agree('acct:ben')] })))).toMatchObject({ refused: { why: 'door', cap: 'govern', target: PAGE }, asks: [] })
  })
  it('and every other takes those that are asked for it, until they are met', () => {
    const { p, judge } = setUp(), board = rule(1, { at: '/', may: ['govern'], ways: [agree('grp:b', 2)] }), acts = rule(2, { at: '/', may: ['registry'], ways: [agree('acct:ben')] })
    const was = then(p, p.regs(), next => { next.setRule(board); next.groupMembers.set(groupMemberKey('grp:b', 'acct:owner'), { group: 'grp:b', member: 'acct:owner', made }) }), next = then(p, was, regs => regs.setRule(rule(3)))
    expect([judge(was, next, p.owner.id), judge(was, next, p.owner.id, [board.id])]).toEqual([{ refused: null, asks: [board.id] }, { refused: null, asks: [] }])

    const may = (regs: AuthorityRegisters, names: readonly string[], met: readonly RowId[] = []) => mayTake(authorityStateOf(p.genesis, regs), pid(p.owner), { word: 'govern', target: PAGE, acts: names }, p.now(), met)
    expect([may(was, ['retention']), may(was, ['retention'], [board.id])]).toEqual([{ until: NOT_HELD, asks: [board.id] }, { until: NEVER, asks: [] }])
    // One name of the registry is the registry
    const held = then(p, p.regs(), regs => regs.setRule(acts))
    expect([may(held, ['registry:votes']), may(held, ['words:lead']), may(held, ['registry:votes'], [acts.id])]).toEqual([{ until: NOT_HELD, asks: [acts.id] }, { until: NEVER, asks: [] }, { until: NEVER, asks: [] }])
  })
  it('takes the rule itself to fill a group that may stop it, and nobody else\'s word to fill another', () => {
    const { p, judge } = setUp(), r = rule(1, { at: '/', may: ['moderate'], ways: [{ agree: { of: 'acct:owner', need: 1, waitMs: 60_000, stop: 'grp:b' } }] })
    const was = then(p, p.regs(), next => next.setRule(r))
    const joins = (group: string) => then(p, was, next => { next.groupMembers.set(groupMemberKey(group, 'acct:ben'), { member: 'acct:ben', group, made }) })
    expect([judge(was, joins('grp:b'), p.owner.id), judge(was, joins('grp:b'), p.owner.id, [r.id]), judge(was, joins('grp:c'), p.owner.id)]).toEqual([{ refused: null, asks: [r.id] }, { refused: null, asks: [] }, { refused: null, asks: [] }])
  })
  it('and nothing that is governed is for a key that waits to come in, whoever it signed in as', () => {
    const { p } = setUp(), key = createLogIdentity(), state = authorityStateOf(p.genesis, p.regs()), governs = { word: 'govern', target: PAGE, acts: [] }
    expect([guestState(state, pid(key), 'owner'), waitingState(state, pid(key), 'owner')].map(who => mayTake(who, pid(key), governs, p.now(), []).until)).toEqual([NEVER, NOT_HELD])
  })
  it('by a role is one of what everybody has who has it, whoever said what it was', () => {
    const { p, judge } = setUp(), was = then(p, p.regs(), next => {
      for (const name of ['helper', 'crew@team']) next.words.set(name, { may: ['read'], made })
      // One of the place and one of the page, both used below
      next.setPower(power(1, { who: 'acct:ben', may: ['role:crew@team'], at: 'team/a' }))
      next.setPower(power(2, { who: 'acct:cleo', may: ['role:helper'], at: 'team' }))
    })
    const gains = (name: string, ...may: string[]) => judge(was, then(p, was, next => { next.words.set(name, { may, made }) }))
    for (const name of ['crew@team', 'helper']) {
      expect(gains(name, 'read', 'write')).toEqual({ refused: null, asks: [] })
      expect(gains(name, 'bind', 'read')).toMatchObject({ refused: { cap: 'bind' }, asks: [] })
    }
  })
  it('goes by the powers that its author names, and by no other of theirs', () => {
    const { p, ann, judge } = setUp(), was = then(p, p.regs(), next => next.setPower(power(1, { who: pid(ann), may: ['read'], at: '/' }))), written = then(p, was, next => next.setRule(rule(1)))
    const governs = was.powersOf(pid(ann)).find(({ at }) => at === 'team')!.id
    expect(judge(was, written, ann.id, [], [governs])).toEqual({ refused: null, asks: [] })
    expect(judge(was, written, ann.id, [], [id(1)])).toMatchObject({ refused: { why: 'door', cap: 'govern' } })
  })
})
