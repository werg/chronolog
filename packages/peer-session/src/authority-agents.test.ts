import { describe, expect, it } from 'vitest'
import { accountSubject, ACCOUNTS, MEMBERS, PAGE, type Place } from '@chronolog/authority'
import { can, type AuthorityState } from './authority-rights.js'
import { isAgentAccount, isMember, seatDevices } from './authority-asked.js'
import { signInviteRedeem } from './authority-credentials.js'
import { admissionKey } from './authority-registers.js'
import type { AuthorityAssertion, AuthorityGenesis } from './authority-statements.js'
import {
  admitAs, agent, agentOf, expectReplay, GOVERNORS, grant, HOUR, inviteOf, lend, loan, LOG, member, only, openTo, page, pid, powerId, powerWords, quorumRule, rekey, revoke, secretOf, speaksAs, START, wordsIn,
  type Page, type SignedAgent,
} from './authority-page.fixture.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { approvedFirst, ruleStatement } from './log-session-rules.js'
import { STANDARD_USES } from './program-registry.js'

/** As many fresh keys as a test takes apart. */
const keys = () => Array.from({ length: 5 }, () => createLogIdentity()) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
const TEAM = 'a'.repeat(64), DAY = 24 * HOUR, order = { verifier: 'anchor-quorum', policy: 'none' } as const
const SIGNED_IN_WRITES: Partial<AuthorityGenesis> = {
  powers: [openTo(ACCOUNTS, 'writer')],
  // (as `settingsOf` writes them: the root lists the verifier that its domains start under)
  settings: { authority: { order }, '/': { order, allows: [...STANDARD_USES] }, team: { readers: { group: TEAM } }, talk: { readers: { group: TEAM } } },
}
const caps = (state: AuthorityState, who: string, target: string, at: number): string => ['read', 'write', 'moderate', 'admit', 'govern', 'bind'].filter(cap => can(state, who, cap, target, at)).join()
const device = (key: LogPrincipalIdentity): AuthorityAssertion => ({ relation: 'admit', key: key.id, at: '/', as: { device: true } })
const out = (key: LogPrincipalIdentity): AuthorityAssertion[] => only({ relation: 'revoke_device', principalHex: key.id })
const gone = (account: string): AuthorityAssertion[] => only({ relation: 'remove_person', at: '/', who: { account } })
const refused = (code: string) => ({ ok: false, code })
/** A page with Ann on her phone, and what her agent's key may do. */
function withAnn() {
  const p = page(SIGNED_IN_WRITES), [phone, key, other, third] = keys()
  p.join(phone, 'ann')
  return { p, phone, key, other, third, id: agentOf(key), who: accountSubject(agentOf(key)), has: (target = PAGE, of = key) => caps(p.state(), pid(of), target, p.now()) }
}

describe('what a person lends an agent', () => {
  it('is never more than they have, and is there as long as they have it', () => {
    const { p, phone, key, other, id, who, has } = withAnn(), [boss] = keys()
    p.ok(p.owner, admitAs(boss.publicKeyHex, 'admin', 'boss'))
    // Ann makes it by herself, though she may let nobody in
    p.ok(phone, lend(key, 'ann', ['reader'], ['writer', 'topic:notes', START + 9 * HOUR]))
    expect([has(), has('topic:notes'), has('topic:team/plans')]).toEqual(['read', 'read,write', 'read'])
    expect(p.regs().agents.get(id)).toMatchObject({ person: 'ann', key: key.id })
    // It has a seat of its own, which says that it is an agent, and is none of her devices
    expect([p.seat(who) !== undefined, isAgentAccount(p.regs(), id), seatDevices(p.regs(), 'acct:ann'), p.regs().accounts.get(key.id)]).toEqual([true, true, [pid(phone)], id])
    // Not more than she has, and not for somebody else
    expect(p.submit(phone, lend(other, 'ann', ['admin']))).toMatchObject({ ok: false })
    expect(p.submit(phone, lend(other, 'boss', ['reader']))).toMatchObject({ ok: false })
    expect(p.submit(boss, lend(other, 'owner', ['reader']))).toMatchObject({ ok: false })
    // What is lent for longer than they have it ends with what they have. Powers add up, so what everybody signed in has goes first
    p.ok(p.owner, [revoke(ACCOUNTS, 'writer'), grant('acct:ann', 'writer', PAGE, START + 3 * HOUR)])
    expect([can(p.state(), pid(key), 'write', 'topic:notes', START + 3 * HOUR), can(p.state(), pid(key), 'write', 'topic:notes', START + 3 * HOUR + 1)]).toEqual([true, false])
    // Ann may only read from here on, then nothing
    p.ok(p.owner, [grant('acct:ann', 'reader'), revoke('acct:ann', 'writer')])
    expect([has('topic:notes'), caps(p.state(), pid(phone), 'topic:notes', p.now())]).toEqual(['read', 'read'])
    p.ok(p.owner, only({ relation: 'ban', subject: 'acct:ann', banned: true }))
    expect(has('topic:notes')).toBe('')
    p.ok(p.owner, only({ relation: 'ban', subject: 'acct:ann', banned: false }))
    expect(has('topic:notes')).toBe('read')
    p.ok(boss, gone('ann'))
    expect([p.regs().revoked.has(key.id), has(), p.regs().agents.get(id)]).toMatchObject([true, '', { person: null, key: null }])
    // Ann comes back, her agent's key does not
    p.ok(boss, [grant('acct:ann', 'writer')])
    p.join(other, 'ann')
    expect([has(PAGE, other), has()]).toEqual(['read,write', ''])
    expectReplay(p)
  })

  it('may be all there is, also over who is in and over the rules, and it gives as its person would, unless that is locked', () => {
    const { p, key, other } = withAnn(), who = accountSubject(agentOf(key))
    p.ok(p.owner, [agent(agentOf(key), 'owner'), rekey(agentOf(key), 'owner', key), loan(who, ['*'], PAGE, { tied: true })])
    expect(p.submit(key, only(grant('acct:ben', 'reader')))).toMatchObject(refused('AUTHORITY_TIED'))
    p.ok(p.owner, [loan(who)])
    expect(caps(p.state(), pid(key), PAGE, p.now())).toBe('read,write,moderate,admit,govern,bind')
    p.ok(key, only(grant('acct:ben', 'reader')))
    p.ok(key, admitAs(createLogIdentity().publicKeyHex, 'reader'))
    // That names the loan, so its giver can take all of it back, and it stays when the loan only ends
    const given = p.regs().powersOf('acct:ben')[0]!, untied = p.regs().powersOf(who).find(power => power.tied !== true)!
    expect(given.made.by).toContain(untied.id)
    // An agent has no agents
    expect(p.submit(key, lend(other, agentOf(key), ['reader']))).toMatchObject(refused('AUTHORITY_AGENT'))
    p.ok(key, only(ruleStatement(approvedFirst('unnamed'))))
    expectReplay(p)
  })

  it('opens a private domain where it reads all that the same key opens', () => {
    const { p, phone, key: one, other: all, has } = withAnn()
    // `talk` is encrypted to the same group: with its key it would read that too
    p.submit(phone, lend(one, 'ann', ['reader', 'topic:team']))
    expect(can(p.state(), pid(one), 'read', `keys:${TEAM}`, p.now())).toBe(false)
    p.ok(phone, lend(all, 'ann', ['reader', 'topic:team'], ['reader', 'topic:talk']))
    expect([can(p.state(), pid(all), 'read', `keys:${TEAM}`, p.now()), has(PAGE, all)]).toEqual([true, ''])
  })

  it('goes when its person says so, or whoever may remove people', () => {
    const { p, phone, key: a, other: b, third: c, has } = withAnn(), [eve, boss] = keys()
    p.join(eve, 'eve')
    p.ok(p.owner, admitAs(boss.publicKeyHex, 'admin', 'boss'))
    for (const key of [a, b, c]) p.ok(phone, lend(key, 'ann', ['writer']))
    expect(p.submit(eve, out(a))).toMatchObject({ ok: false })
    expect(p.submit(b, out(a))).toMatchObject({ ok: false })
    p.ok(phone, out(a))
    p.ok(boss, out(b))
    const id = p.regs().powersOf(accountSubject(agentOf(c)))[0]!.id
    expect(p.submit(eve, only({ relation: 'end', id }))).toMatchObject({ ok: false })
    p.ok(phone, only({ relation: 'end', id }))
    expect([a, b, c].map(key => has(PAGE, key))).toEqual(['', '', ''])
    // What she lends again it has again
    p.ok(phone, only(loan(accountSubject(agentOf(c)), ['read'])))
    expect(has(PAGE, c)).toBe('read')
    expectReplay(p)
  })

  it('by a device that only a sign-in stands for is no more than that device has', () => {
    const { p, key, other: laptop, id, who, has } = withAnn()
    p.join(laptop, 'owner')
    expect(p.submit(laptop, [...lend(key, 'owner', ['reader']), loan(who, ['bind'])])).toMatchObject({ ok: false })
    p.ok(laptop, lend(key, 'owner', ['writer']))
    expect([has(), p.regs().powersOf(who)[0]!.lender, p.regs().settledJoins.get(key.id)]).toEqual(['read,write', pid(laptop), false])
    // The owner says of its key that it is right
    p.ok(p.owner, only({ relation: 'admit', key: key.id, at: '/', as: { account: id } }))
    expect(p.regs().settledJoins.get(key.id)).toBe(true)
    expectReplay(p)
  })

  it('has a limit in number for each person, with the devices that loans made', () => {
    const { p, phone, third: one } = withAnn(), many = Array.from({ length: 64 }, createLogIdentity)
    for (let i = 0; i < 64; i += 8) p.ok(phone, many.slice(i, i + 8).flatMap(key => lend(key, 'ann', ['reader'])))
    expect(p.submit(phone, lend(one, 'ann', ['reader']))).toMatchObject(refused('AUTHORITY_AGENT'))
    // An agent that she has no more, and not only a key that is out
    p.ok(phone, out(many[0]!))
    expect(p.submit(phone, lend(one, 'ann', ['reader']))).toMatchObject(refused('AUTHORITY_AGENT'))
    p.ok(phone, gone(agentOf(many[0]!)))
    p.ok(phone, lend(one, 'ann', ['reader']))
  })
})

describe('the key of an agent', () => {
  it('never becomes a device of its person or anybody else here, by any way in', () => {
    for (const removed of [false, true]) {
      const [phone, key, invited, more] = keys(), id = agentOf(key)
      const start = () => {
        const p = page(SIGNED_IN_WRITES)
        p.join(phone, 'ann')
        p.ok(p.owner, [grant('acct:ann', 'admin'), { relation: 'invite', publicKeyHex: invited.publicKeyHex, people: 9, until: START + 900 * HOUR, gives: [openTo('@guest', 'writer')] }])
        p.ok(phone, lend(key, 'ann', ['reader']))
        if (removed) p.ok(phone, out(key))
        return p
      }
      const redeem = (p: Page): AuthorityAssertion => {
        const inviteId = inviteOf(p.regs(), invited.publicKeyHex)
        return { relation: 'redeem', inviteId, signatureHex: signInviteRedeem(invited.signingSeed, { logId: LOG, inviteId, deviceHex: key.publicKeyHex }) }
      }
      const again: SignedAgent = { id: 'agent:again', lends: [{ ...openTo('@guest', 'writer'), may: wordsIn('writer'), from: 'me' }] }
      const admits = (as?: Extract<AuthorityAssertion, { relation: 'admit' }>['as']) => only({ relation: 'admit', key: key.id, at: '/', ...(as === undefined ? {} : { as }) })
      const signs = (p: Page) => only({ relation: 'signers_ask', changes: [{ admit: key.id, lists: { roots: 1 } }], step: p.regs().signers.step })
      const ways: Record<string, (p: Page) => unknown> = {
        'signs in': p => p.join(key, 'ann'),
        'signs in as somebody else': p => p.join(key, 'ben', [secretOf(1)]),
        'signs in as another agent': p => p.join(key, 'ann', [], undefined, again),
        'comes in without an account': p => p.submit(key, only({ relation: 'join' })),
        'takes an invitation': p => p.submit(key, only(redeem(p))),
        'signs in and takes an invitation': p => p.join(key, 'ann', [redeem(p)], undefined, undefined, inviteOf(p.regs(), invited.publicKeyHex)),
        'asks, and is let in': p => {
          p.ok(p.owner, only(ruleStatement(approvedFirst('unnamed'))))
          p.join(key, 'ann')
          return p.submit(p.owner, only({ relation: 'answer_join', key: key.id, yes: true, gives: [openTo('@guest', 'writer')] }))
        },
        'the owner admits it': p => p.submit(p.owner, admitAs(key.publicKeyHex, 'writer', 'ann')),
        'its person admits it': p => p.submit(phone, admits({ account: 'ann' })),
        'the owner admits it without an account': p => p.submit(p.owner, admits()),
        'its person admits it without an account': p => p.submit(phone, admits()),
        'the owner admits it as the agent': p => p.submit(p.owner, admits({ account: id })),
        'the owner makes it a keyring': p => p.submit(p.owner, admits({ keyring: 'recovery', hostHeld: false })),
        'it is made a device by a loan': p => {
          // (a device that only signed in lends no `device`)
          p.ok(p.owner, [...lend(more, 'owner', ['reader']), loan(accountSubject(agentOf(more)), ['device'])])
          return p.submit(more, admits({ device: true }))
        },
        'its person makes another agent of it': p => p.submit(phone, [agent('agent:again', 'ann'), rekey('agent:again', 'ann', key)]),
        'somebody else makes an agent of it': p => p.submit(p.owner, [agent('agent:again', 'owner'), rekey('agent:again', 'owner', key)]),
        'its person names it once more': p => p.submit(phone, only(rekey(id, 'ann', key))),
        'it answers for an agent': p => { p.ok(p.owner, only(agent('agent:job', 'ann'))); return p.submit(key, only(rekey('agent:job', 'ann', more))) },
        'it proposes itself for the lists of signers': p => p.submit(key, signs(p)),
        'the owner proposes it for the lists of signers': p => p.submit(p.owner, signs(p)),
        'it gives the person a new secret': p => p.submit(key, only(secretOf(4))),
      }
      for (const [way, go] of Object.entries(ways)) {
        const p = start(), had = caps(p.state(), pid(key), PAGE, p.now())
        go(p)
        const regs = p.regs()
        expect([way, regs.agents.get(id), regs.accounts.get(key.id), regs.keyringScopes.has(key.id), regs.deputies.has(key.id), seatDevices(regs, 'acct:ann').includes(pid(key)), key.id in regs.signers.devices, regs.joinRequests.has(key.id)])
          .toMatchObject([way, { person: 'ann', key: removed ? null : key.id }, id, false, false, false, false, false])
        expect([way, caps(p.state(), pid(key), PAGE, p.now()), regs.revoked.has(key.id)]).toEqual([way, had, removed])
      }
    }
  })

  it('is refused where the log has met the key before', () => {
    const { p, phone } = withAnn(), [eve, left, orders] = keys()
    p.join(eve, 'eve')
    p.join(left, 'left')
    p.ok(p.owner, out(left))
    p.ok(p.owner, admitAs(orders.publicKeyHex, 'writer'))
    for (const [name, key] of Object.entries({ phone, eve, left, orders, owner: p.owner })) expect({ name, ...p.submit(phone, lend(key, 'ann', ['reader'])) }).toMatchObject(refused('AUTHORITY_AGENT'))
  })

  it('is changed by itself with all that it lent, and by its person without: then another may have had it', () => {
    const { p, key: one, other: two, third: three } = withAnn(), [cem, four, tool, its] = keys()
    const id = agentOf(one), who = accountSubject(id), moderates = (key: LogPrincipalIdentity) => can(p.state(), pid(key), 'moderate', 'topic:notes', p.now())
    // (confirmed, or the device would lack `moderate` whatever Cem has)
    p.ok(p.owner, admitAs(cem.publicKeyHex, null, 'cem'))
    p.ok(p.owner, [agent(id, 'owner'), rekey(id, 'owner', one), loan(who, ['admit', 'device', 'moderate', 'read', 'write'])])
    p.ok(one, only(loan('acct:cem', ['moderate'], 'topic:notes')))
    expect(moderates(cem)).toBe(true)
    p.ok(one, only(rekey(id, 'owner', two)))
    expect([moderates(cem), moderates(two), moderates(one), p.regs().revoked.has(one.id), p.seat(who)!.since > 0]).toEqual([true, true, false, true, true])
    // Nobody brings the first one back beside it, not even who answers for the agent
    expect(p.submit(p.owner, only({ relation: 'admit', key: one.id, at: '/' }))).toMatchObject(refused('AUTHORITY_AGENT'))
    // What the first key lent goes by the third too, since nobody knows by now who has that one
    p.ok(two, [device(tool)])
    p.ok(tool, [device(its)])
    expect([moderates(tool), moderates(its)]).toEqual([true, true])
    p.ok(p.owner, only(rekey(id, 'owner', three)))
    expect([moderates(cem), moderates(three), moderates(tool), moderates(its)]).toEqual([false, true, false, false])
    expect([two, tool, its].map(key => p.regs().revoked.has(key.id))).toEqual([true, true, true])
    expect(p.regs().powersOf('acct:cem').filter(power => power.from !== undefined)).toEqual([])
    // With a rest between it is the same
    p.ok(three, [loan('acct:cem', ['moderate'], 'topic:notes'), device(four)])
    p.ok(three, only(rekey(id, 'owner', null)))
    expect([moderates(cem), moderates(three), p.regs().agents.get(id)]).toMatchObject([false, false, { person: 'owner', key: null }])
    const [five] = keys()
    p.ok(p.owner, only(rekey(id, 'owner', five)))
    expect([moderates(cem), moderates(five), p.regs().revoked.has(four.id)]).toEqual([false, true, true])
    expectReplay(p)
  })
})

describe('a device that a loan made', () => {
  const setup = () => {
    const { p, key, other: tool, third } = withAnn(), id = agentOf(key)
    p.ok(p.owner, [agent(id, 'owner'), rekey(id, 'owner', key), loan(accountSubject(id), ['device', 'read', 'write'])])
    return { p, key, id, tool, third }
  }
  it('is nobody\'s device: it has what the loan gives, and no voice, seat or device of its person\'s', () => {
    const { p, key, tool, third } = setup()
    p.ok(key, [device(tool)])
    expect(caps(p.state(), pid(tool), PAGE, p.now())).toBe('read,write')
    expect(p.regs().deputies.get(tool.id)).toMatchObject({ account: 'owner' })
    expect([p.regs().accounts.has(tool.id), p.seat(pid(tool)), seatDevices(p.regs(), 'acct:owner').includes(pid(tool))]).toEqual([false, undefined, false])
    // It adds no device of the person, signs in as nobody, and is given nothing by name
    expect(p.submit(tool, only({ relation: 'admit', key: third.id, at: '/', as: { account: 'owner' } }))).toMatchObject({ ok: false })
    expect(p.join(tool, 'owner')).toMatchObject(refused('AUTHORITY_AGENT'))
    expect(p.submit(p.owner, only(grant(pid(tool), 'admin')))).toMatchObject(refused('AUTHORITY_AGENT'))
    p.ok(p.owner, [member(GOVERNORS, 'acct:owner'), ruleStatement(quorumRule(1))])
    expect([p.owner, key, tool].map(one => speaksAs(p.state(), one.id))).toEqual(['acct:owner', null, null])
    // Whoever lent that takes it away
    p.ok(key, out(tool))
    expect(caps(p.state(), pid(tool), PAGE, p.now())).toBe('')
    expectReplay(p)
  })
  it('takes a loan of `device` that isn\'t tied and goes on', () => {
    const { p, key, id, tool, third } = setup(), [ann] = keys(), who = accountSubject(id), all = () => p.regs().powersOf(who).map(({ id }) => id)
    expect(p.submit(ann, [device(tool)])).toMatchObject({ ok: false })
    // One's own device isn't a loan's
    expect(p.submit(p.owner, [device(tool)])).toMatchObject(refused('AUTHORITY_UNAUTHORIZED'))
    p.ok(p.owner, [...all().map(id => ({ relation: 'end', id }) as const), loan(who, ['device', 'read'], PAGE, { lends: 0 })])
    expect(p.submit(key, [device(tool)])).toMatchObject(refused('AUTHORITY_LENT'))
    p.ok(p.owner, [...all().map(id => ({ relation: 'end', id }) as const), loan(who, ['device', 'read'], PAGE, { tied: true })])
    expect(p.submit(key, [device(third)])).toMatchObject(refused('AUTHORITY_TIED'))
  })
})

describe('a tied loan', () => {
  it('leaves nobody and nothing behind, and names nobody who decides', () => {
    const { p, key, other: guest, id, who } = withAnn(), [cem] = keys()
    // (confirmed, or the device would lack `moderate` whatever Cem has)
    p.ok(p.owner, admitAs(cem.publicKeyHex, null, 'cem'))
    p.ok(p.owner, [agent(id, 'owner'), rekey(id, 'owner', key), loan(who, ['*'], PAGE, { tied: true }), { relation: 'power', who: MEMBERS, may: ['write'], at: 'notes' }])
    p.ok(p.owner, [member('grp:board', 'acct:owner'), ruleStatement({ ...quorumRule(1, { of: 'grp:board', may: ['bind'] }), at: 'notes' })])
    const rule = p.regs().ruleAt.get('notes')![0]!
    for (const says of [only(ruleStatement(approvedFirst('unnamed'))), only({ relation: 'end' as const, id: rule }), only(member('grp:board', 'acct:cem'))]) expect(p.submit(key, says)).toMatchObject(refused('AUTHORITY_TIED'))
    expect(p.submit(key, only(grant('acct:cem', 'admin')))).toMatchObject({ ok: false })
    // It lends on, and lets somebody in for as long as it is there itself
    p.ok(key, [loan('acct:cem', ['moderate'], 'topic:notes'), { relation: 'admit', key: guest.id, at: '/' }])
    const now = () => [can(p.state(), pid(cem), 'moderate', 'topic:notes', p.now()), can(p.state(), pid(guest), 'write', 'topic:notes', p.now())]
    expect(now()).toEqual([true, true])
    p.ok(p.owner, only({ relation: 'end', id: p.regs().powersOf(who)[0]!.id }))
    expect(now()).toEqual([false, false])
    expectReplay(p)
  })

  it('whoever is in by it has what everybody has who is in, and leaves nothing by that either', () => {
    const { p, key, other: guest, third: friend, id, who } = withAnn()
    p.ok(p.owner, [agent(id, 'owner'), rekey(id, 'owner', key), loan(who, ['*'], PAGE, { tied: true }), { relation: 'power', who: MEMBERS, may: ['admit', 'introduce', 'write'], at: 'notes' }, { relation: 'settings', topic: 'notes/*', readers: 'public' }])
    const by = p.regs().powersOf(who)[0]!.id, lets = (one: LogPrincipalIdentity, at: Place): AuthorityAssertion[] => only({ relation: 'admit', key: one.id, at })
    p.ok(key, lets(guest, '/'))
    expect(p.submit(guest, only({ relation: 'power', who: 'acct:cem', may: ['write'], at: 'notes' }))).toMatchObject(refused('AUTHORITY_TIED'))
    // A friend of theirs is in for as long as they are, and what they begin is of whom the loan came from
    p.ok(guest, lets(friend, 'notes'))
    expect(p.regs().admissions.get(admissionKey(pid(friend), 'notes'))).toMatchObject({ tie: by })
    p.ok(guest, only({ relation: 'settings', topic: 'notes/new' }))
    expect(p.regs().settings.get('notes/new')?.by).toBe('acct:owner')
    const now = () => [guest, friend].map(one => can(p.state(), pid(one), 'write', 'topic:notes', p.now()))
    expect(now()).toEqual([true, true])
    p.ok(p.owner, only({ relation: 'end', id: by }))
    expect(now()).toEqual([false, false])
    expectReplay(p)
  })
})

describe('an agent that its person makes by signing in', () => {
  const lends = [{ ...openTo('@guest', 'reader'), may: wordsIn('reader'), from: 'me' as const }, { who: '@guest', may: wordsIn('writer'), at: 'notes', until: START + 5 * HOUR, from: 'me' as const }]
  const signed = (key: LogPrincipalIdentity, more: Partial<SignedAgent> = {}): SignedAgent => ({ id: agentOf(key), page: 'choir.example', lends, ...more })

  it('comes in with every other device off, with what is lent to it and nothing more', () => {
    const { p, key, other: wide, third: again, id, who, has } = withAnn(), [fresh] = keys()
    expect(p.join(key, 'ann', [], undefined, signed(key))).toMatchObject({ ok: true })
    expect([has(), has('topic:notes'), can(p.state(), pid(key), 'write', 'topic:notes', START + 5 * HOUR + 1)]).toEqual(['read', 'read,write', false])
    expect([p.regs().agents.get(id), p.seat(who) !== undefined, p.regs().accounts.get(key.id), p.regs().settledJoins.get(key.id)]).toMatchObject([{ person: 'ann', key: key.id, page: 'choir.example' }, true, id, false])
    // It comes in where its person is, or could be, by one sign-in: nobody else's name and no second one
    expect(p.join(fresh, 'ann', [], undefined, signed(fresh, { id: 'ann-2' }))).toMatchObject(refused('AUTHORITY_AGENT'))
    expect(p.join(fresh, 'ann', [], undefined, signed(fresh, { id }))).toMatchObject(refused('AUTHORITY_AGENT'))
    // None of the words that a device lacks until somebody confirms it, though its person has them all
    const all = [{ who: '@guest', may: ['*'], at: '/', from: 'me' as const }, { who: '@guest', may: ['admit', 'govern'], at: '/', from: 'me' as const }]
    expect(p.join(wide, 'owner', [], undefined, signed(wide, { lends: all }))).toMatchObject({ ok: true })
    expect(caps(p.state(), pid(wide), PAGE, p.now())).toBe('read,write')
    // What is lent is part of what was signed
    const at = p.now(), id3 = agentOf(again)
    const attestation = { accountId: 'ann', issuerHex: p.issuer.publicKeyHex, issuedAtMs: at, expiresAtMs: at + HOUR, signatureHex: '00', agent: { lends } }
    expect(p.submit(again, [{ relation: 'join', attestation }, agent(id3, 'ann'), rekey(id3, 'ann', again)])).toMatchObject(refused('AUTHORITY_ATTESTATION_INVALID'))
    expectReplay(p)
  })

  it('waits where a device is approved, and comes in with no more then', () => {
    for (const which of ['every', 'unnamed'] as const) {
      const p = page(SIGNED_IN_WRITES), [phone, key, own] = keys(), id = agentOf(key)
      p.ok(p.owner, [...admitAs(phone.publicKeyHex, 'writer', 'ann'), ruleStatement(approvedFirst(which))])
      expect(p.join(key, 'ann', [], undefined, signed(key))).toMatchObject({ ok: true })
      if (which === 'every') {
        expect([caps(p.state(), pid(key), PAGE, p.now()), p.regs().joinRequests.get(key.id)?.agent, p.regs().agents.size]).toMatchObject(['', { id, lends }, 0])
        // Her other device may not make one either, here she only asks: it takes whoever may let people in
        expect(p.submit(phone, lend(own, 'ann', ['reader']))).toMatchObject(refused('AUTHORITY_UNAUTHORIZED'))
        expect(p.submit(p.owner, only({ relation: 'admit', key: key.id, at: '/', as: { account: 'ann' } }))).toMatchObject(refused('AUTHORITY_AGENT'))
        expect(p.submit(p.owner, only({ relation: 'answer_join', key: key.id, yes: true, gives: [openTo('@guest', 'admin')] }))).toMatchObject(refused('AUTHORITY_MALFORMED'))
        p.ok(p.owner, only({ relation: 'answer_join', key: key.id, yes: true }))
      }
      expect([which, caps(p.state(), pid(key), PAGE, p.now()), p.regs().agents.get(id)?.person, p.regs().joinRequests.size]).toEqual([which, 'read', 'ann', 0])
      expectReplay(p)
    }
  })
})

it('agents have no more room for what they propose than the person for whom they work, and that one\'s own stays', () => {
  const { p, phone, key, other, third } = withAnn(), [boss] = keys(), agents = [key, other, third]
  p.ok(p.owner, [...admitAs(boss.publicKeyHex, 'owner', 'boss'), member(GOVERNORS, 'acct:owner'), member(GOVERNORS, 'acct:boss'), ruleStatement(quorumRule(2))])
  for (const one of agents) p.ok(phone, lend(one, 'ann', ['reader']))
  for (const [n, by] of [phone, ...agents].entries()) {
    p.ok(by, [{ relation: 'propose', nonce: String(n).repeat(32), expiresAtMs: p.now() + HOUR, assertions: [{ relation: 'history_retention', at: '/', retention: { keep: 'auto', minAgeMs: (n + 1) * DAY } }] }])
  }
  // Ann has no voice in it: such a one has two
  expect([...p.regs().proposals.values()].map(({ proposer }) => proposer).sort()).toEqual([phone.id, third.id].sort())
  expectReplay(p)
})

describe('an agent', () => {
  const job = 'agent:job', who = `acct:${job}`
  /** A page on which somebody answers for a job that may write. */
  const working = () => {
    const p = page(SIGNED_IN_WRITES), [ann, ben, one, two, three] = keys()
    p.join(ann, 'ann')
    p.join(ben, 'ben')
    p.ok(p.owner, [agent(job, 'ann'), grant(who, 'writer')])
    return { p, ann, ben, one, two, three, has: (key: LogPrincipalIdentity) => caps(p.state(), pid(key), PAGE, p.now()) }
  }
  /** Until when somebody with its seat is a writer for other logs. */
  const asWriter = (p: Page): number | undefined => p.regs().audiences.get('writer')!.cohorts.find(([n]) => p.seat(who)!.cohorts.some(([own]) => own === n))?.[1]

  it('has a seat of its own, one key, and what was given to it, whatever its person has', () => {
    const { p, ann, ben, one, two, three, has } = working()
    // Nobody works yet: Ann was asked
    expect([seatDevices(p.regs(), who), p.regs().agents.get(job)]).toMatchObject([[], { person: null, key: null, offer: { person: 'ann' } }])
    p.ok(ann, only(rekey(job, 'ann', one)))
    const seat = p.seat(who)!
    expect([has(one), seat.cohorts.length, asWriter(p)! > 0, isAgentAccount(p.regs(), job)]).toEqual(['read,write', 2, true, true])
    // Another key for it: the one before is out, and it is the same agent
    p.ok(ann, only(rekey(job, 'ann', two)))
    expect([has(one), has(two), p.regs().revoked.has(one.id), p.seat(who)!.seat]).toEqual(['', 'read,write', true, seat.seat])
    // Ann may only read: what the page gave the agent is the agent's
    p.ok(p.owner, [revoke(ACCOUNTS, 'writer'), grant('acct:ann', 'reader')])
    expect([caps(p.state(), pid(ann), PAGE, p.now()), has(two)]).toEqual(['read', 'read,write'])
    // It changes hands, and works on until Ben says yes by a key that signs for him
    p.ok(p.owner, only(agent(job, 'ben')))
    expect([has(two), p.regs().agents.get(job)]).toMatchObject(['read,write', { person: 'ann', offer: { person: 'ben' } }])
    expect(p.submit(ann, only(rekey(job, 'ben', three)))).toMatchObject(refused('AUTHORITY_ATTESTATION_INVALID'))
    expect(p.submit(ben, only(rekey(job, 'ann', three)))).toMatchObject(refused('AUTHORITY_ATTESTATION_INVALID'))
    p.ok(ben, only(rekey(job, 'ben', three)))
    expect([has(two), has(three), p.regs().revoked.has(two.id), p.seat(who)!.seat, p.regs().agents.get(job)!.offer]).toEqual(['', 'read,write', true, seat.seat, undefined])
    // Nobody answers for it: it rests, and whoever holds a pass for it is asked again
    const at = p.ok(p.owner, only(agent(job, null)))
    expect([has(three), p.regs().agents.get(job)?.person, p.regs().agents.get(job)?.key, p.seat(who)!.since, p.regs().audiences.get('writer')!.lost]).toEqual(['', null, null, 0, at])
    expectReplay(p)
  })

  it('is offered for two weeks, and the question is taken back by naming who answers now', () => {
    const { p, ann, ben, one, two, has } = working()
    p.ok(ann, only(rekey(job, 'ann', one)))
    p.ok(p.owner, only(agent(job, 'ben')))
    p.ok(p.owner, only(agent(job, 'ann')))
    expect(p.regs().agents.get(job)!.offer).toBeUndefined()
    expect(p.submit(ben, only(rekey(job, 'ben', two)))).toMatchObject(refused('AUTHORITY_UNAUTHORIZED'))
    const asked = p.ok(p.owner, only(agent(job, 'ben')))
    expect(p.submit(ben, only(rekey(job, 'ben', two)), asked + 14 * DAY + 1)).toMatchObject(refused('AUTHORITY_UNAUTHORIZED'))
    p.ok(p.owner, only(agent(job, 'ben')))
    p.ok(ben, only(rekey(job, 'ben', two)))
    expect([has(one), has(two)]).toEqual(['', 'read,write'])
    // Only somebody who could give it all that it has says who answers for it
    const [boss] = keys()
    p.ok(p.owner, [...admitAs(boss.publicKeyHex, 'admin', 'boss'), { relation: 'power', who, may: ['govern'], at: '/' }])
    expect(p.submit(boss, only(agent(job, 'ann')))).toMatchObject(refused('AUTHORITY_UNAUTHORIZED'))
  })

  it('is asked for by nobody any more once what its offer was made by ends, or the key that made it is out', () => {
    const offered = () => {
      const all = working(), { p, ann, one } = all, [boss] = keys()
      p.ok(ann, only(rekey(job, 'ann', one)))
      p.ok(p.owner, admitAs(boss.publicKeyHex, 'admin', 'boss'))
      const since = p.now() + 1
      p.ok(boss, only(agent(job, 'ben')))
      expect(p.regs().agents.get(job)!.offer).toMatchObject({ person: 'ben' })
      return { ...all, boss, since }
    }
    for (const by of ['key', 'power'] as const) {
      const { p, ben, one, two, boss, since, has } = offered()
      p.ok(p.owner, [{ relation: 'end', madeBy: by === 'key' ? boss.id : powerId(p.regs(), 'acct:boss', 'admin'), since }])
      // The agent is from before, and works on
      expect([p.regs().agents.get(job), has(one)]).toMatchObject([{ person: 'ann', key: one.id }, 'read,write'])
      expect(p.regs().agents.get(job)!.offer).toBeUndefined()
      expect(p.submit(ben, only(rekey(job, 'ben', two)))).toMatchObject(refused('AUTHORITY_UNAUTHORIZED'))
      expectReplay(p)
    }
    const { p, ben, two, boss } = offered()
    p.ok(p.owner, out(boss))
    expect(p.submit(ben, only(rekey(job, 'ben', two)))).toMatchObject(refused('AUTHORITY_UNAUTHORIZED'))
    // Whoever is here asks anew
    p.ok(p.owner, only(agent(job, 'ben')))
    p.ok(ben, only(rekey(job, 'ben', two)))
    expect(p.regs().agents.get(job)).toMatchObject({ person: 'ben', key: two.id })
  })

  it('changes hands without what others lent it, and keeps what it was given', () => {
    const { p, ann, ben, one, two } = working()
    p.ok(p.owner, [...admitAs(ann.publicKeyHex, null, 'ann'), grant('acct:ann', 'admin')])
    p.ok(ann, [rekey(job, 'ann', one), loan(who, ['bind'])])
    p.ok(p.owner, only(loan(who, ['moderate'])))
    expect(caps(p.state(), pid(one), PAGE, p.now())).toBe('read,write,moderate,bind')
    p.ok(p.owner, only(agent(job, 'ben')))
    p.ok(ben, [rekey(job, 'ben', two)])
    expect([caps(p.state(), pid(two), PAGE, p.now()), p.regs().powersOf(who).map(power => power.from)]).toEqual(['read,write', [undefined]])
  })

  it('gets its key by the word of a device where the page takes that, and by somebody who lets people in otherwise', () => {
    const p = page(SIGNED_IN_WRITES), [ann, one] = keys()
    p.ok(p.owner, [...admitAs(ann.publicKeyHex, 'writer', 'ann'), ruleStatement(approvedFirst('every')), agent(job, 'ann'), grant(who, 'writer')])
    expect(p.submit(ann, only(rekey(job, 'ann', one)))).toMatchObject(refused('AUTHORITY_UNAUTHORIZED'))
    expect([p.regs().agents.get(job)?.key, caps(p.state(), pid(one), PAGE, p.now())]).toEqual([null, ''])
  })

  it('is nobody who was here, answers for no other, and ends for good', () => {
    const { p, ann, one: key, two: more, three: thief } = working(), no = refused('AUTHORITY_AGENT')
    p.ok(p.owner, [grant(who, 'admin'), grant('acct:ann', 'admin')])
    p.ok(ann, only(rekey(job, 'ann', key)))
    expect(p.submit(p.owner, only(agent('ann', 'owner')))).toMatchObject(no)
    expect(p.submit(p.owner, only(agent('agent:job-2', job)))).toMatchObject(no)
    expect(p.submit(key, only(rekey(job, job, more)))).toMatchObject({ ok: false })
    expect(p.submit(key, lend(more, job, ['reader']))).toMatchObject({ ok: false })
    // No second key by another way: not by a sign-in, not by the owner
    expect(p.join(thief, job)).toMatchObject(no)
    expect(p.submit(p.owner, admitAs(thief.publicKeyHex, null, job))).toMatchObject(no)
    // Its key goes to nobody else
    expect(p.submit(p.owner, only({ relation: 'admit', key: key.id, at: '/', as: { account: 'ann' } }))).toMatchObject(no)
    p.ok(ann, gone(job))
    expect([isMember(p.genesis, p.regs(), key.id), caps(p.state(), pid(key), PAGE, p.now())]).toEqual([false, ''])
    expect(p.submit(p.owner, only(agent(job, 'ann')))).toMatchObject(no)
    expect(p.submit(ann, only(rekey(job, 'ann', more)))).toMatchObject({ ok: false })
    expectReplay(p)
  })

  it('rests when the person who answers for it is removed, and goes on with the next one', () => {
    const { p, ann, ben, one, two } = working()
    // (a key that an unconfirmed device gives is as unsure as that, and would lack what is asked about here)
    p.ok(p.owner, [...admitAs(ann.publicKeyHex, null, 'ann'), ...admitAs(ben.publicKeyHex, null, 'ben')])
    p.ok(ann, only(rekey(job, 'ann', one)))
    p.ok(p.owner, [{ relation: 'power', who, may: ['moderate'], at: '/', endsWithPerson: true }, member('grp:team', who), grant('grp:team', 'admin', 'topic:notes')])
    const has = (key: LogPrincipalIdentity, target = PAGE) => caps(p.state(), pid(key), target, p.now()), seat = p.seat(who)!.seat
    expect([has(one), has(one, 'topic:notes')]).toEqual(['read,write,moderate', 'read,write,moderate,admit,bind'])
    p.ok(p.owner, gone('ann'))
    expect([p.regs().revoked.has(one.id), p.seat(who)!.since, powerId(p.regs(), who, 'writer') !== undefined, has(one, 'topic:notes'), powerWords(p.state(), who, PAGE, p.now())]).toEqual([true, 0, true, '', []])
    expect(p.submit(p.owner, only(agent(job, 'ann')))).toMatchObject({ ok: false })
    p.ok(p.owner, only(agent(job, 'ben')))
    p.ok(ben, only(rekey(job, 'ben', two)))
    // What was to end with Ann has
    expect([has(two), has(two, 'topic:notes'), p.seat(who)!.seat]).toEqual(['read,write', 'read,write,moderate,admit,bind', seat])
    expectReplay(p)
  })
})
