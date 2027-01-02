/** One way to name a group, whatever says who is in it (docs/POWERS.md §2.5): whoever was put into it by name, and whoever its one proof brings. */
import { ACCOUNTS, MEMBERS, PAGE, SIGNERS, type Enough, type Filled, type Place } from '@chronolog/authority'
import { describe, expect, it } from 'vitest'
import { admitAs, ending, expectReplay, grant, loan, member, only, page, pid, powerId, type Page } from './authority-page.fixture.js'
import { can } from './authority-rights.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { SIGN_INS } from './authority-values.js'
import { votersOf } from './authority-voters.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { agree, ruleStatement } from './log-session-rules.js'

const TEAM = 'grp:team', TWO: Enough = { of: 'grp:team', need: 2 }, refused = (code = 'AUTHORITY_MALFORMED') => ({ ok: false, code })
const fill = (group: string, filled: Filled, at: Place = '/'): AuthorityAssertion => ({ relation: 'group', at, group, filled })
const gives = (who: string, may: readonly string[], at: Place = '/'): AuthorityAssertion => ({ relation: 'power', who, may: [...may].sort(), at })
const has = (p: Page, who: string, word = 'write', target: string = PAGE): boolean => can(p.state(), who, word, target, p.now())
/** People with an account and a device that the owner let in. */
const people = (p: Page, ...names: string[]): Map<string, LogPrincipalIdentity> => new Map(names.map(name => {
  const key = createLogIdentity()
  p.ok(p.owner, admitAs(key.publicKeyHex, null, name))
  return [name, key]
}))

describe('a group by its one name', () => {
  it('keeps its powers and the rules that count it, whoever says who is in it', () => {
    const p = page(), [ann, ben] = [createLogIdentity(), createLogIdentity()]
    // (`above`: whoever governs the page may say who counts there, or those who count would have to agree.) Whoever signs in reads, so they come in by themselves, each with their organizations
    p.ok(p.owner, [fill(ACCOUNTS, { signIn: true }), grant(ACCOUNTS, 'reader'), grant(TEAM, 'writer'), ruleStatement({ at: 'notes', may: ['bind'], ways: [agree(TWO), 'above'] })])
    expect(p.join(ann, 'ann', [], ['github-org:acme'])).toMatchObject({ ok: true })
    expect(p.join(ben, 'ben', [], ['github-org:else'])).toMatchObject({ ok: true })
    const rule = [...p.regs().rules.values()][0]!, rows = () => ({ powers: p.regs().powersOf(TEAM), rules: [...p.regs().rules.values()] }), before = rows()
    const now = () => ({ write: ['ann', 'ben'].filter(name => has(p, `acct:${name}`)), count: [...votersOf(p.state(), rule, TWO, p.now())] })
    expect(now()).toEqual({ write: [], count: [] })
    p.ok(p.owner, [member(TEAM, 'acct:ann')])
    expect(now()).toEqual({ write: ['ann'], count: ['acct:ann'] })
    // By a proof too, and whoever was put in stays
    p.ok(p.owner, [fill(TEAM, { signIn: true, org: 'github-org:else' })])
    expect(now()).toEqual({ write: ['ann', 'ben'], count: ['acct:ann', 'acct:ben'] })
    p.ok(p.owner, [{ ...member(TEAM, 'acct:ann'), remove: true } as AuthorityAssertion])
    expect(now()).toEqual({ write: ['ben'], count: ['acct:ben'] })
    p.ok(p.owner, [fill(TEAM, { signIn: true, org: 'github-org:acme' })])
    expect(now()).toEqual({ write: ['ann'], count: ['acct:ann'] })
    p.ok(p.owner, [fill(TEAM, { signIn: true, org: '*' })])
    expect(now()).toEqual({ write: ['ann', 'ben'], count: ['acct:ann', 'acct:ben'] })
    p.ok(p.owner, [fill(TEAM, 'by hand')])
    expect([now(), p.regs().fills.has(TEAM)]).toEqual([{ write: [], count: [] }, false])
    expect(rows()).toEqual(before)
    expectReplay(p)
  })

  it('has people by name besides those of its proof, from the first entry on, and can be in another', () => {
    const p = page({ groups: SIGN_INS }), [ann] = [...people(p, 'ann').values()] as [LogPrincipalIdentity]
    const key = createLogIdentity()
    p.ok(p.owner, [{ relation: 'admit', key: key.id, at: '/' }, grant(ACCOUNTS, 'reader'), member(ACCOUNTS, pid(key))])
    expect([has(p, pid(key), 'read'), has(p, pid(key))]).toEqual([true, false])
    // That nothing fills it can be said of any
    p.ok(p.owner, [fill('grp:new', 'by hand')])
    p.ok(p.owner, [grant(TEAM, 'writer'), member(TEAM, ACCOUNTS), member(TEAM, pid(ann))])
    const guest = createLogIdentity()
    expect(p.join(guest, 'dan')).toMatchObject({ ok: true })
    expect([has(p, pid(guest)), has(p, pid(ann))]).toEqual([true, true])
    expectReplay(p)
  })

  it('is said where it stands, by whoever lets people in there and could give what it has', () => {
    const p = page(), by = people(p, 'lead', 'ann', 'other'), lead = by.get('lead')!
    p.ok(p.owner, [gives('acct:lead', ['admit', 'write'], 'games'), gives('acct:other', ['write'], 'games')])
    const here = fill(TEAM, { signIn: true }, 'games')
    expect(p.submit(by.get('other')!, [here])).toMatchObject({ ok: false })
    expect(p.submit(lead, [fill(TEAM, { signIn: true })])).toMatchObject({ ok: false })
    p.ok(lead, [here, gives(TEAM, ['write'], 'games')])
    expect([has(p, 'acct:ann', 'write', 'topic:games/7'), has(p, 'acct:ann')]).toEqual([true, false])
    // With more than they could give, it is somebody else's to say who gets that
    p.ok(p.owner, [gives('grp:mods@games', ['moderate'], 'games')])
    expect(p.submit(lead, [fill('grp:mods', { signIn: true }, 'games')])).toMatchObject({ ok: false })
    expectReplay(p)
  })

  it('is the same one in a rule as in a power: the nearest of its name', () => {
    const p = page(), by = people(p, 'ann', 'ben')
    p.ok(p.owner, [member(TEAM, 'acct:ann'), ruleStatement({ at: 'games', may: ['bind'], ways: [agree({ of: TEAM, need: 1 }), 'above'] })])
    const ofFirst = () => [...p.regs().rules.values()].map(({ ways }) => typeof ways[0] === 'object' && ways[0].agree.of)
    expect(ofFirst()).toEqual([TEAM])
    p.ok(p.owner, [{ relation: 'group_member', at: 'games', group: TEAM, member: pid(by.get('ben')!) }, ruleStatement({ at: 'games/7', may: ['bind'], ways: [agree({ of: TEAM, need: 1 })] })])
    expect(ofFirst().sort()).toEqual([TEAM, `${TEAM}@games`])
    expectReplay(p)
  })
})

it('a loan goes to whoever a proof brings into a group, too', () => {
  const p = page({ groups: SIGN_INS }), by = people(p, 'ann', 'ben')
  p.ok(p.owner, [gives('acct:ann', ['admit', 'write'])])
  p.ok(by.get('ann')!, [loan(ACCOUNTS, ['write'])])
  expect(has(p, 'acct:ben')).toBe(true)
  expectReplay(p)
})

it('a log can begin with a group that has people and a proof', () => {
  const p = page({ groups: [...SIGN_INS, { group: TEAM, filled: { signIn: true, org: 'github-org:acme' }, members: ['acct:ben'] }], powers: [{ who: ACCOUNTS, may: ['role:reader'], at: '/' }, { who: TEAM, may: ['role:writer'], at: '/' }] })
  const [ann, ben, cem] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  for (const [key, name, orgs] of [[ann, 'ann', ['github-org:acme']], [ben, 'ben', undefined], [cem, 'cem', undefined]] as const) expect(p.join(key, name, [], orgs)).toMatchObject({ ok: true })
  expect(['ann', 'ben', 'cem'].map(name => has(p, `acct:${name}`))).toEqual([true, true, false])
  expectReplay(p)
})

describe('what a group filled by a proof is refused', () => {
  it('`anchor`, where a sign-in alone brings people in, also through a group in it and when the fill comes later', () => {
    const p = page({ groups: SIGN_INS }), anchors = (who: string) => gives(who, ['anchor']), no = refused('AUTHORITY_ANCHOR_UNBOUNDED')
    for (const who of ['@anyone', MEMBERS, ACCOUNTS]) expect([who, p.submit(p.owner, [anchors(who)])]).toMatchObject([who, no])
    p.ok(p.owner, [member('grp:outer', ACCOUNTS)])
    expect(p.submit(p.owner, [anchors('grp:outer')])).toMatchObject(no)
    p.ok(p.owner, [anchors(TEAM)])
    expect(p.submit(p.owner, [fill(TEAM, { signIn: true })])).toMatchObject(no)
    expect(p.submit(p.owner, [fill(TEAM, { link: 'press' })])).toMatchObject(no)
    expect(p.submit(p.owner, [member(TEAM, ACCOUNTS)])).toMatchObject(no)
    expectReplay(p)
  })

  it('and no name but one of the forms there are: a proof is no name for anybody', () => {
    const p = page()
    for (const who of ['@signed-in', '@joined', '@unnamed', 'org:github-org:acme', 'from:home/writer', 'link:press', SIGNERS]) expect([who, p.submit(p.owner, only(grant(who, 'reader'))).ok]).toEqual([who, false])
  })
})

describe('whoever was let in (`grp:members`)', () => {
  it('has at a place what those of that place have, and nothing where they were not let in', () => {
    const p = page(), ann = createLogIdentity()
    p.ok(p.owner, [gives(MEMBERS, ['write'], 'games'), gives(MEMBERS, ['write'], 'crm'), { relation: 'admit', key: ann.id, at: 'games' }])
    expect(['topic:games', 'topic:games/7', 'topic:crm', PAGE].map(target => has(p, pid(ann), 'write', target))).toEqual([true, true, false, false])
    // Nobody says who is in it but by letting them in
    expect(p.submit(p.owner, [member(MEMBERS, pid(ann))]).ok).toBe(false)
    expect(p.submit(p.owner, [fill(MEMBERS, { signIn: true })]).ok).toBe(false)
    expectReplay(p)
  })
})

describe('what a key said of who fills a group', () => {
  it('ends with all else that it made since a time', () => {
    const p = page(), by = people(p, 'boss', 'ann'), boss = by.get('boss')!
    p.ok(p.owner, [grant('acct:boss', 'admin'), grant(TEAM, 'writer')])
    const since = p.now() + 1
    p.ok(boss, [fill(TEAM, { signIn: true })])
    expect(has(p, 'acct:ann')).toBe(true)
    p.ok(p.owner, [{ relation: 'end', madeBy: boss.id, since }])
    expect([has(p, 'acct:ann'), p.regs().fills.has(TEAM)]).toEqual([false, false])
    expectReplay(p)
  })
})

describe('the group that a log begins with', () => {
  it('is an ordinary one: what it has can be taken back, and who fills it can change', () => {
    const p = page({ groups: SIGN_INS, powers: [{ who: ACCOUNTS, may: ['role:writer'], at: '/' }] }), ann = createLogIdentity()
    expect(p.join(ann, 'ann')).toMatchObject({ ok: true })
    // Whoever is given something by name keeps what everybody has
    p.ok(p.owner, [grant('acct:ann', 'reader')])
    expect(has(p, pid(ann))).toBe(true)
    expect(powerId(p.regs(), ACCOUNTS, 'writer')).toMatch(/^[0-9a-f]{64}$/u)
    p.ok(p.owner, ending(p.regs(), ACCOUNTS, 'writer'))
    expect([has(p, pid(ann)), has(p, pid(ann), 'read')]).toEqual([false, true])
    expectReplay(p)
  })
})
