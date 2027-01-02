import { describe, expect, it, vi } from 'vitest'
import { COUNTED, GUEST, isMeant, MEMBERS, PAGE, type Condition, type Narrowing, type Place, type Power, type RowId } from '@chronolog/authority'
import { signInviteRedeem } from './authority-credentials.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { admitAs, agent, agentOf, expectReplay, given, HOUR, inviteOf, loan, LOG, member, NO_ROW, only, openTo, page, pid, powerId, quorumRule, rekey } from './authority-page.fixture.js'
import { AuthorityRegisters, groupMemberKey } from './authority-registers.js'
import { madeSince } from './judge-powers.js'
import { can, lacksOf, onlyOf, viaOf } from './authority-rights.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { approvedFirst, ruleStatement } from './log-session-rules.js'

const refused = (code: string) => ({ ok: false, code })
const end = (id: RowId): AuthorityAssertion => ({ relation: 'end', id })
const gives = (who: string, may: readonly string[], at: Place = '/', more: Partial<Power> & { readonly instead?: RowId } = {}): AuthorityAssertion => ({ relation: 'power', who, may: [...may].sort(), at, ...more })
/** A page whose people are let in by its owner, each with one device, and what they were given. */
function people(given: Readonly<Record<string, readonly [may: readonly string[], at: Place, more?: Partial<Power>]>>) {
  const p = page(), devices = new Map(Object.keys(given).map(name => [name, createLogIdentity()]))
  for (const [name, [may, at, more]] of Object.entries(given)) p.ok(p.owner, [...admitAs(devices.get(name)!.publicKeyHex, null, name), ...(may.length > 0 ? [gives(`acct:${name}`, may, at, more)] : [])])
  const has = (name: string, word: string, target: string = 'topic:notes', regs = p.regs()): boolean => can(p.state(regs), `acct:${name}`, word, target, p.now())
  /** The last power of somebody. */
  const last = (name: string): RowId => p.regs().powersOf(`acct:${name}`).at(-1)!.id
  return { p, by: (name: string): LogPrincipalIdentity => devices.get(name)!, has, last }
}
const LETS = ['admit', 'moderate', 'write'] as const, NOBODY = [[], '/'] as const

describe('an invitation and a removal', () => {
  it('somebody who used an invitation has no word for anything else by it', () => {
    const { p } = people({ ann: NOBODY }), link = createLogIdentity(), [bob, eve] = [createLogIdentity(), createLogIdentity()]
    p.ok(p.owner, [member('grp:council', 'acct:owner'), ruleStatement({ ...quorumRule(1, { of: 'grp:council', may: ['bind'] }), at: 'notes' })])
    p.ok(p.owner, [{ relation: 'invite', publicKeyHex: link.publicKeyHex, people: 5, until: p.now() + 99 * HOUR, gives: [openTo('@guest', 'writer')] }])
    const inviteId = inviteOf(p.regs(), link.publicKeyHex)
    const redeem = (key: LogPrincipalIdentity): AuthorityAssertion => ({ relation: 'redeem', inviteId, signatureHex: signInviteRedeem(link.signingSeed, { logId: LOG, inviteId, deviceHex: key.publicKeyHex }) })
    p.ok(bob, [redeem(bob)])
    for (const key of [bob, eve]) for (const more of [member('grp:council', pid(key)), gives(pid(key), ['admit'])]) expect(p.submit(key, [redeem(key), more])).toMatchObject({ ok: false })
    p.ok(eve, [redeem(eve)])
    expect([can(p.state(), pid(eve), 'write', PAGE, p.now()), can(p.state(), pid(eve), 'admit', PAGE, p.now())]).toEqual([true, false])
    expectReplay(p)
  })
  it('one that waits for an answer gives nothing in the same breath', () => {
    const { p } = people({ ann: NOBODY }), link = createLogIdentity(), eve = createLogIdentity()
    p.ok(p.owner, [ruleStatement(approvedFirst('unnamed')), { relation: 'invite', publicKeyHex: link.publicKeyHex, people: 5, until: p.now() + 99 * HOUR, gives: [openTo('@guest', 'writer')] }])
    const inviteId = inviteOf(p.regs(), link.publicKeyHex)
    const redeem: AuthorityAssertion = { relation: 'redeem', inviteId, signatureHex: signInviteRedeem(link.signingSeed, { logId: LOG, inviteId, deviceHex: eve.publicKeyHex }) }
    expect(p.submit(eve, [redeem, gives(pid(eve), ['role:writer'])])).toMatchObject({ ok: false })
    p.ok(eve, [redeem])
    expect([p.regs().joinRequests.has(eve.id), can(p.state(), pid(eve), 'write', PAGE, p.now())]).toEqual([true, false])
  })
  it('who was removed comes back by whoever lets people in on the page, and by nobody at a place', () => {
    const { p, by, has } = people({ boss: [['role:admin'], '/'], lead: [LETS, 'games'], dan: NOBODY, eve: NOBODY })
    const back = gives('acct:dan', ['write'], 'games')
    p.ok(by('boss'), [{ relation: 'remove_person', at: '/', who: { account: 'dan' } }])
    expect(p.submit(by('lead'), [back])).toMatchObject({ ok: false })
    p.ok(by('lead'), [gives('acct:eve', ['write'], 'games')])
    p.ok(by('boss'), [back])
    expect(has('dan', 'write', 'topic:games')).toBe(true)
    expectReplay(p)
  })
  it('whoever is taken out of a group and put back in by one entry is in it as before', () => {
    const { p } = people({ ann: NOBODY }), key = groupMemberKey('grp:board', 'acct:ann'), into = member('grp:board', 'acct:ann') as Extract<AuthorityAssertion, { relation: 'group_member' }>
    p.ok(p.owner, [into])
    const had = p.regs().groupMembers.get(key)
    expect(had).toBeDefined()
    p.ok(p.owner, [{ ...into, remove: true }, into])
    expect(p.regs().groupMembers.get(key)).toEqual(had)
    p.ok(p.owner, [{ ...into, remove: true }, { ...into, until: p.now() + HOUR }])
    expect(p.regs().groupMembers.get(key)).not.toEqual(had)
  })
})

describe('ending a power', () => {
  it('says nothing of what was lent from it, however much that is, and all of that is over', () => {
    const { p, by, last, has } = people({ ann: [LETS, 'notes'] }), id = last('ann')
    for (let i = 0; i < 200; i += 50) p.ok(by('ann'), Array.from({ length: 50 }, (_, n) => gives(`acct:x${i + n}`, ['moderate'], 'notes', { from: id })))
    const lent = () => [...p.regs().powers.values()].filter(power => power.from === id).length
    expect([has('x0', 'moderate'), has('x199', 'moderate'), lent()]).toEqual([true, true, 200])
    p.ok(p.owner, [end(id)])
    expect([has('x0', 'moderate'), has('x199', 'moderate'), lent()]).toEqual([false, false, 200])
    // Nothing of it comes back with another power of the same content, and what is lent from `me` does
    p.ok(p.owner, [gives('acct:ann', LETS, 'notes')])
    expect([has('ann', 'moderate'), has('x0', 'moderate')]).toEqual([true, false])
    p.ok(by('ann'), [loan('acct:x0', ['moderate'], 'topic:notes')])
    p.ok(p.owner, [end(last('ann'))])
    expect(has('x0', 'moderate')).toBe(false)
    p.ok(p.owner, [gives('acct:ann', LETS, 'notes')])
    expect([has('x0', 'moderate'), has('x199', 'moderate')]).toEqual([true, false])
    expectReplay(p)
  })

  it('is for whom it names, for whoever it is lent by, for whoever governs there, and for whoever could give it', () => {
    const start = () => {
      const all = people({ ann: [LETS, 'notes'], ben: NOBODY, lets: [LETS, 'notes'], gov: [['govern'], 'notes'], else: [LETS, 'games'], eve: NOBODY })
      all.p.ok(all.by('ann'), [loan('acct:ben', ['moderate'], 'topic:notes')])
      return all
    }
    const does = (name: string, whose: 'ann' | 'ben') => { const all = start(); return all.p.submit(all.by(name), [end(all.last(whose))]).ok }
    expect(['ann', 'gov', 'lets', 'ben', 'else', 'eve'].map(name => does(name, 'ann'))).toEqual([true, true, true, false, false, false])
    // (whoever lets in there could give no loan of somebody else's)
    expect(['ben', 'ann', 'gov', 'lets', 'else', 'eve'].map(name => does(name, 'ben'))).toEqual([true, true, true, false, false, false])
  })

  it('that names everybody who is in is for none of them', () => {
    const { p, by } = people({ ann: NOBODY }), all = gives(MEMBERS, ['write'], 'notes')
    p.ok(p.owner, [all])
    const id = p.regs().powersOf(MEMBERS)[0]!.id
    expect(p.submit(by('ann'), [end(id)])).toMatchObject({ ok: false })
    p.ok(p.owner, [end(id)])
    expect(p.submit(p.owner, [end(id)])).toMatchObject(refused('AUTHORITY_ROW_UNKNOWN'))
    expect(p.submit(p.owner, [end(NO_ROW)])).toMatchObject(refused('AUTHORITY_ROW_UNKNOWN'))
  })

  it('is for the founder alone where it is the one that they began with, until they give it up', () => {
    const { p, by } = people({ ann: [['*'], '/'] }), first = powerId(p.regs(), 'acct:owner', 'owner')
    expect(p.submit(by('ann'), [end(first)])).toMatchObject(refused('AUTHORITY_FOUNDER'))
    expect(p.submit(by('ann'), [gives('acct:owner', ['read'], '/', { instead: first })])).toMatchObject(refused('AUTHORITY_FOUNDER'))
    p.ok(p.owner, [gives('acct:owner', ['*'], '/', { instead: first })])
    p.ok(by('ann'), [end(powerId(p.regs(), 'acct:owner', 'owner'))])
    expect(given(p.regs(), 'acct:owner')).toEqual([])
    expectReplay(p)
  })
})

describe('what was made by a power or a key since a time', () => {
  const stolen = () => {
    const all = people({ boss: [['role:admin'], '/'], mal: NOBODY, old: NOBODY, late: NOBODY, gov: [['*'], 'games'] }), { p, by } = all
    p.ok(by('boss'), [gives('acct:old', ['write'])])
    const since = p.now() + 1, link = createLogIdentity(), dan = createLogIdentity()
    p.ok(by('boss'), [gives('acct:mal', ['role:admin']), gives('acct:mal', ['write'], 'games'), { relation: 'invite', publicKeyHex: link.publicKeyHex, people: 5, until: p.now() + 99 * HOUR, gives: [openTo('@guest', 'writer')] }])
    p.ok(by('mal'), [gives('acct:late', ['write'])])
    const inviteId = inviteOf(p.regs(), link.publicKeyHex)
    expect(p.join(dan, 'dan', [{ relation: 'redeem', inviteId, signatureHex: signInviteRedeem(link.signingSeed, { logId: LOG, inviteId, deviceHex: dan.publicKeyHex }) }])).toMatchObject({ ok: true })
    const writes = (target = PAGE as string) => ['old', 'mal', 'late', 'dan'].filter(name => all.has(name, 'write', target))
    return { ...all, since, inviteId, writes }
  }
  it('goes with what these made, also through an invitation, and nothing from before', () => {
    const { p, by, since, writes, inviteId } = stolen()
    expect(writes()).toEqual(['old', 'mal', 'late', 'dan'])
    p.ok(p.owner, [{ relation: 'end', madeBy: by('boss').id, since }])
    expect([writes(), p.regs().invites.has(inviteId), given(p.regs(), 'acct:boss')]).toEqual([['old'], false, ['role:admin']])
    expectReplay(p)
  })
  it('goes by the id of a power too', () => {
    const { p, writes, since } = stolen()
    p.ok(p.owner, [{ relation: 'end', madeBy: powerId(p.regs(), 'acct:mal', 'admin'), since }])
    expect(writes()).toEqual(['old', 'mal', 'dan'])
  })
  it('is read from the rows once, however many hands it went through and however often it is asked', () => {
    const { p, by, since } = stolen(), regs = p.regs().clone(), { powers } = regs, expected = madeSince(p.regs(), { madeBy: by('boss').id, since })
    let read = 0
    Object.defineProperty(regs, 'powers', { get: () => { read += 1; return powers } })
    expect([expected.powers.size, expected.invites.size]).toEqual([4, 1])
    for (let i = 0; i < 3; i++) expect(madeSince(regs, { madeBy: by('boss').id, since })).toEqual(expected)
    expect(read).toBe(1)
  })
  it('goes only where its author governs', () => {
    const { p, by, since, writes } = stolen()
    p.ok(by('gov'), [{ relation: 'end', madeBy: by('boss').id, since }])
    expect([writes(), given(p.regs(), 'acct:mal', 'games')]).toEqual([['old', 'mal', 'late', 'dan'], []])
    expect(p.submit(by('gov'), [{ relation: 'end', madeBy: by('boss').id, since }])).toMatchObject(refused('AUTHORITY_ROW_UNKNOWN'))
    expect(p.submit(by('old'), [{ relation: 'end', madeBy: by('boss').id, since }])).toMatchObject({ ok: false })
  })
})

describe('a power in the place of another', () => {
  it('has the loans of all that stood there before it, and they end with it', () => {
    const { p, by, has, last } = people({ ann: [LETS, 'notes'], ben: NOBODY, cem: NOBODY }), a = last('ann')
    const moved = (id: RowId, until: number): RowId => { p.ok(p.owner, [{ relation: 'power', who: 'acct:ann', may: [...LETS], at: 'notes', until, instead: id }]); return last('ann') }
    const counts = () => [p.regs(), AuthorityRegisters.fromRecord(p.regs().toRecord())].map(regs => has('ben', 'moderate', 'topic:notes', regs))
    p.ok(by('ann'), [gives('acct:ben', ['moderate'], 'notes', { from: a })])
    const b = moved(a, p.now() + 90 * HOUR)
    expect([counts(), p.regs().powers.has(a)]).toEqual([[true, true], false])
    const c = moved(b, p.now() + 80 * HOUR)
    expect([counts(), p.regs().powers.get(c)!.instead]).toEqual([[true, true], a])
    // The loans go by the first of them, or by the one that stands there now. One between them is no power any more
    expect(p.submit(by('ann'), [gives('acct:cem', ['moderate'], 'notes', { from: b })])).toMatchObject(refused('AUTHORITY_ROW_UNKNOWN'))
    p.ok(by('ann'), [gives('acct:cem', ['moderate'], 'notes', { from: c })])
    expect([has('cem', 'moderate'), p.regs().powersOf('acct:cem')[0]!.from]).toEqual([true, a])
    p.ok(p.owner, [end(c)])
    expect([counts(), has('cem', 'moderate')]).toEqual([[false, false], false])
    expect(p.submit(p.owner, [{ relation: 'power', who: 'acct:ann', may: [...LETS], at: 'notes', instead: c }])).toMatchObject(refused('AUTHORITY_ROW_UNKNOWN'))
    expectReplay(p)
  })

  it('is never lent from what hangs on that one: nobody would have anything by it', () => {
    const { p, by, has, last } = people({ ann: [LETS, 'notes'], ben: NOBODY, cem: NOBODY }), a = last('ann')
    p.ok(by('ann'), [gives('acct:ben', LETS, 'notes', { from: a })])
    const lent = last('ben')
    p.ok(by('ben'), [gives('acct:cem', LETS, 'notes', { from: lent })])
    for (const [name, from] of [['ben', lent], ['cem', last('cem')], ['ben', 'me']] as const) {
      expect(p.submit(by(name), [{ relation: 'power', who: 'acct:ann', may: [...LETS], at: 'notes', from, instead: a }])).toMatchObject(refused('AUTHORITY_LOOP'))
    }
    expect(['ann', 'ben', 'cem'].map(name => has(name, 'moderate'))).toEqual([true, true, true])
    // Two who lend each other have it for as long as one of them was given it
    p.ok(by('ben'), [loan('acct:ann', LETS, 'topic:notes')])
    p.ok(p.owner, [end(a)])
    expect(['ann', 'ben', 'cem'].map(name => has(name, 'moderate'))).toEqual([false, false, false])
  })

  it('is found to hang on that one through a group in a group, too', () => {
    const { p, by, has, last } = people({ ann: NOBODY, ben: [LETS, 'notes'] }), a = last('ben')
    p.ok(p.owner, [member('grp:inner', 'acct:ann'), member('grp:outer', 'grp:inner')])
    p.ok(by('ben'), [gives('grp:outer', LETS, 'notes', { from: a })])
    expect(has('ann', 'moderate')).toBe(true)
    expect(p.submit(by('ann'), [{ relation: 'power', who: 'acct:ben', may: [...LETS], at: 'notes', from: 'me', instead: a }])).toMatchObject(refused('AUTHORITY_LOOP'))
    expect([has('ann', 'moderate'), has('ben', 'moderate')]).toEqual([true, true])
  })
})

describe('whoever gives', () => {
  it('goes by the powers that they name, and by no others', () => {
    const { p, by, has } = people({ ann: [LETS, 'games'], ben: NOBODY })
    p.ok(p.owner, [gives('acct:ann', ['admit', 'write'])])
    const [games, whole] = p.regs().powersOf('acct:ann').map(power => power.id).sort((a, b) => (p.regs().powers.get(a)!.at === 'games' ? -1 : p.regs().powers.get(b)!.at === 'games' ? 1 : 0)) as [RowId, RowId]
    const give = only(gives('acct:ben', ['moderate'], 'games'))
    expect(p.submit(by('ann'), give, undefined, undefined, [whole])).toMatchObject({ ok: false })
    expect(p.submit(by('ann'), give, undefined, undefined, [games])).toMatchObject({ ok: true })
    expect([has('ben', 'moderate', 'topic:games'), p.regs().powersOf('acct:ben')[0]!.made.by]).toEqual([true, [games]])
  })

  it('has it by a loan too, and by no power that isn\'t passed on', () => {
    const { p, by } = people({ ann: [LETS, '/', { lends: 0 }], ben: NOBODY, cem: NOBODY }), [key, link] = [createLogIdentity(), createLogIdentity()]
    const ways = (): AuthorityAssertion[] => [
      gives('acct:cem', ['write']), gives('acct:cem', ['write'], '/', { from: 'me' }),
      { relation: 'invite', publicKeyHex: link.publicKeyHex, people: 1, until: p.now() + HOUR, gives: [{ who: '@guest', may: ['write'], at: '/' }] },
    ]
    for (const says of ways()) expect(p.submit(by('ann'), [says])).toMatchObject(refused('AUTHORITY_LENT'))
    // A tied loan gives to nobody, and any other what it has. On it goes as far as it says
    const [gift, goesOn, invites] = ways() as [AuthorityAssertion, AuthorityAssertion, AuthorityAssertion], tied = gives('acct:ben', ['admit', 'write'], '/', { from: 'me', lends: 1, tied: true })
    p.ok(p.owner, [tied])
    for (const says of [gift, invites]) expect(p.submit(by('ben'), [says])).toMatchObject(refused('AUTHORITY_TIED'))
    p.ok(by('ben'), [goesOn])
    expect(p.submit(by('cem'), [gives('acct:dan', ['write'], '/', { from: 'me' })])).toMatchObject({ ok: false })
    p.ok(p.owner, [gives('acct:ben', ['admit', 'write'], '/', { from: 'me' })])
    for (const says of [gift, invites]) p.ok(by('ben'), [says])
    // Nor does it make a device where it goes no further
    const id = agentOf(key)
    p.ok(p.owner, [agent(id, 'owner'), rekey(id, 'owner', key), loan(`acct:${id}`, ['device', 'write'], PAGE, { lends: 0 })])
    expect(p.submit(key, only({ relation: 'admit', key: link.id, at: '/', as: { device: true } }))).toMatchObject(refused('AUTHORITY_LENT'))
  })

  it('leaves in it the laws of what they have it by', () => {
    const law = 'c'.repeat(64), other = 'e'.repeat(64), { p, by, has } = people({ ann: [LETS, 'notes', { laws: [law] }], ben: NOBODY, cem: NOBODY })
    expect(p.submit(by('ann'), [gives('acct:ben', ['moderate'], 'notes')])).toMatchObject(refused('AUTHORITY_LAWS_DROPPED'))
    expect(p.submit(by('ann'), [gives('acct:ben', ['moderate'], 'notes', { laws: [other] })])).toMatchObject(refused('AUTHORITY_LAWS_DROPPED'))
    p.ok(by('ann'), [gives('acct:ben', ['moderate'], 'notes', { laws: [law, other] })])
    // Of two powers the one without laws is enough, and a loan has them by itself
    p.ok(by('ann'), [loan('acct:cem', ['moderate'], 'topic:notes')])
    p.ok(p.owner, [gives('acct:ann', LETS, 'notes')])
    p.ok(by('ann'), [gives('acct:cem', ['moderate'], 'notes')])
    expect([has('ben', 'moderate'), has('cem', 'moderate')]).toEqual([true, true])
    expectReplay(p)
  })
})

describe('a narrowed power', () => {
  const EDIT = 'wiki.edit', docs: Narrowing = { of: 'path', any: ['docs'] }, blog: Narrowing = { of: 'path', any: ['blog'] }, host: Narrowing = { of: 'host', any: ['a.example'] }
  /** Ann lets in, writes, and edits only what `only` says. */
  function wiki() {
    const made = people({ ann: [['admit', 'write'], 'notes'], ben: NOBODY, cem: NOBODY }), { p } = made
    p.ok(p.owner, [gives('acct:ann', [EDIT], 'notes', { only: [docs] })])
    const may = (name: string, reads: readonly string[], word = EDIT) => can(p.state(), `acct:${name}`, word, 'topic:notes', p.now(), reads)
    const lines = (name: string, reads: readonly string[] = ['path'], word = EDIT) => onlyOf(p.state(), `acct:${name}`, word, 'topic:notes', p.now(), reads)
    return { ...made, may, lines }
  }

  it('counts where its kind is read, and nowhere else', () => {
    const { p, has, may, lines } = wiki()
    expect([has('ann', EDIT), may('ann', []), may('ann', ['host']), may('ann', ['path']), may('ann', ['host', 'path'])]).toEqual([false, false, false, true, true])
    expect([lines('ann', []), lines('ann', ['host']), lines('ann'), lines('ben')]).toEqual([[], [], [[docs]], []])
    expect([isMeant(lines('ann'), { path: 'docs' }), isMeant(lines('ann'), { path: 'blog' })]).toEqual([true, false])
    // What somebody has in full is one line without any
    expect(lines('ann', [], 'write')).toEqual([[]])
    expectReplay(p)
  })

  it('leaves its narrowings in all that is given by it', () => {
    const { p, by, lines } = wiki()
    const invite = (more: Partial<Power>): AuthorityAssertion => ({ relation: 'invite', publicKeyHex: createLogIdentity().publicKeyHex, people: 1, until: p.now() + HOUR, gives: [{ who: GUEST, may: [EDIT], at: 'notes', ...more }] })
    for (const more of [{}, { only: [blog] }, { only: [host] }, { only: [{ of: 'path', any: ['blog', 'docs'] }] }]) {
      expect(p.submit(by('ann'), [gives('acct:ben', [EDIT], 'notes', more)])).toMatchObject(refused('AUTHORITY_ONLY_DROPPED'))
      expect(p.submit(by('ann'), [invite(more)])).toMatchObject(refused('AUTHORITY_ONLY_DROPPED'))
    }
    p.ok(by('ann'), [invite({ only: [docs] })])
    p.ok(by('ann'), [gives('acct:ben', [EDIT], 'notes', { only: [host, docs] })])
    expect(lines('ben', ['host', 'path'])).toEqual([[host, docs]])
    expect(lines('ben')).toEqual([])
    expectReplay(p)
  })

  it('goes on into a loan, which adds its own', () => {
    const { p, by, may, lines } = wiki()
    p.ok(by('ann'), [loan('acct:ben', [EDIT], 'topic:notes'), loan('acct:cem', [EDIT], 'topic:notes', { only: [host] })])
    expect([may('ben', []), lines('ben')]).toEqual([false, [[docs]]])
    expect([lines('cem'), lines('cem', ['host', 'path'])]).toEqual([[], [[host, docs]]])
  })

  it('stands beside others: each line is a way to have it', () => {
    const { p, lines } = wiki()
    p.ok(p.owner, [gives('acct:ann', [EDIT], 'notes', { only: [host, blog] })])
    const both = lines('ann', ['host', 'path'])
    expect(both).toHaveLength(2)
    expect([{ path: 'docs' }, { path: 'blog' }, { path: 'blog', host: 'a.example' }, { path: 'docs', host: 'b.example' }].map(what => isMeant(both, what))).toEqual([true, false, true, true])
    expect(lines('ann')).toEqual([[docs]])
  })

  it('is asked for with what hangs on it, and of nobody else', () => {
    const { p, by } = wiki()
    p.ok(by('ann'), [loan('acct:ben', [EDIT], 'topic:notes/sub')])
    p.ok(p.owner, [gives('acct:cem', [EDIT], 'other', { only: [blog] })])
    const state = p.state(), via = vi.spyOn(state.rights, 'via')
    // The loan stands below the power that it comes from
    expect(lacksOf(state, 'acct:ben', p.now(), cap => cap !== EDIT)).toEqual({ cap: EDIT, target: 'topic:notes/sub' })
    expect(lacksOf(state, 'acct:ben', p.now(), () => true)).toBeNull()
    expect(new Set(via.mock.calls.map(([, , place]) => place))).toEqual(new Set(['notes/sub']))
  })

  it('lets nobody say anything, and is not the same as having it in full', () => {
    const { p, by } = people({ ann: [['*'], '/', { only: [docs] }], ben: NOBODY })
    for (const says of [gives('acct:ben', ['write']), gives('acct:ben', ['write'], '/', { only: [docs] }), loan('acct:ben', ['write'], PAGE),
      { relation: 'words', at: '/', name: 'helper', may: ['read'] }, { relation: 'remove_person', at: '/', who: { account: 'ben' } }] satisfies AuthorityAssertion[]) {
      expect(p.submit(by('ann'), [says])).toMatchObject({ ok: false })
    }
    // Whoever is asked to have all that somebody has is asked for this too
    expect(lacksOf(p.state(), 'acct:ann', p.now(), () => false)).not.toBeNull()
    const asked: (readonly Condition[])[] = []
    lacksOf(p.state(), 'acct:ann', p.now(), (_cap, _target, only) => { asked.push(only); return true })
    expect(asked).toContainEqual([docs])
  })
})

describe('a power that counts its uses', () => {
  const ten = { n: 10 } as const
  /** Ann lets in and writes, the latter ten times. */
  const some = () => people({ ann: [['admit'], '/'], ben: NOBODY, cem: NOBODY })
  const lines = (p: ReturnType<typeof page>, name: string, reads: readonly string[] = [COUNTED], word = 'write') => viaOf(p.state(), `acct:${name}`, word, PAGE, p.now(), reads)

  it('is written and lent, and gives nothing yet', () => {
    const { p, by, has } = some()
    p.ok(p.owner, [gives('acct:ann', ['write'], '/', { only: [ten] })])
    const [line] = lines(p, 'ann'), id = line!.id
    expect([has('ann', 'write'), lines(p, 'ann', []), lines(p, 'ann', ['path']), line!.only]).toEqual([false, [], [], [{ ...ten, id }]])
    p.ok(by('ann'), [loan('acct:ben', ['write'], PAGE), loan('acct:cem', ['write'], PAGE, { only: [{ n: 2, per: HOUR }] })])
    expect([has('ben', 'write'), lines(p, 'ben').map(l => l.only)]).toEqual([false, [[{ ...ten, id }]]])
    const [last] = lines(p, 'cem')
    expect(last!.only).toEqual([{ ...ten, id }, { n: 2, per: HOUR, id: last!.id }])
    expectReplay(p)
  })

  it('is never given by whoever has no more: a gift would begin a count of its own', () => {
    const { p, by } = some()
    p.ok(p.owner, [gives('acct:ann', ['write'], '/', { only: [ten] })])
    for (const more of [{}, { only: [ten] }, { only: [{ n: 1 }] }]) {
      expect(p.submit(by('ann'), [gives('acct:ben', ['write'], '/', more)])).toMatchObject(refused('AUTHORITY_ONLY_DROPPED'))
      expect(p.submit(by('ann'), [{ relation: 'invite', publicKeyHex: createLogIdentity().publicKeyHex, people: 1, until: p.now() + HOUR, gives: [{ who: GUEST, may: ['write'], at: '/', ...more }] }])).toMatchObject(refused('AUTHORITY_ONLY_DROPPED'))
    }
    // Nor does somebody without it, or with less, make it more
    expect(p.submit(by('ben'), [gives('acct:ben', ['write'], '/', { only: [ten] })])).toMatchObject({ ok: false })
  })

  it('is counted apart for each who takes an invitation', () => {
    const { p } = some(), link = createLogIdentity(), keys = [createLogIdentity(), createLogIdentity()]
    p.ok(p.owner, [{ relation: 'invite', publicKeyHex: link.publicKeyHex, people: 5, until: p.now() + 99 * HOUR, gives: [{ who: GUEST, may: ['write'], at: '/', only: [ten] }] }])
    const inviteId = inviteOf(p.regs(), link.publicKeyHex)
    for (const key of keys) p.ok(key, [{ relation: 'redeem', inviteId, signatureHex: signInviteRedeem(link.signingSeed, { logId: LOG, inviteId, deviceHex: key.publicKeyHex }) }])
    const counts = keys.map(key => viaOf(p.state(), pid(key), 'write', PAGE, p.now(), [COUNTED]).map(({ id, only }) => [id, only]))
    for (const [own] of counts) expect(own).toEqual([own![0], [{ ...ten, id: own![0] }]])
    expect(new Set(counts.map(([own]) => own![0])).size).toBe(2)
    expectReplay(p)
  })

  it('keeps its count as another takes its place', () => {
    const { p } = some()
    p.ok(p.owner, [gives('acct:ann', ['write'], '/', { only: [ten] })])
    const { id } = lines(p, 'ann')[0]!, uses = (n: number, instead: RowId): AuthorityAssertion => ({ relation: 'power', who: 'acct:ann', may: ['write'], at: '/', only: [{ n }], instead })
    p.ok(p.owner, [uses(20, id)])
    const second = lines(p, 'ann')[0]!
    p.ok(p.owner, [uses(5, second.id)])
    expect([second.id === id, second.only, lines(p, 'ann').map(l => l.only)]).toEqual([false, [{ n: 20, id }], [[{ n: 5, id }]]])
    expectReplay(p)
  })

  it('lets nobody say anything, and comes after what uses nothing up', () => {
    const { p, by } = people({ ann: [['*'], '/', { only: [ten] }], ben: NOBODY })
    for (const says of [gives('acct:ben', ['write']), loan('acct:ben', ['write'], PAGE), { relation: 'words', at: '/', name: 'helper', may: ['read'] }] satisfies AuthorityAssertion[]) {
      expect(p.submit(by('ann'), [says])).toMatchObject({ ok: false })
    }
    const before = lacksOf(p.state(), 'acct:ann', p.now(), (_cap, _target, only) => only.length === 0)
    expect(before).not.toBeNull()
    p.ok(p.owner, [gives('acct:ann', ['write'], '/', { until: p.now() + HOUR })])
    expect(lines(p, 'ann').map(l => l.only.length)).toEqual([0, 1])
  })
})

describe('a role that changes', () => {
  it('is judged for all who have it, as if each were given that anew', () => {
    const { p, by, has } = people({ gov: [['admit', 'decide', 'govern', 'introduce', 'moderate', 'read', 'write'], 'games'], eve: NOBODY, ben: NOBODY })
    const says = (may: readonly string[], at: Place = 'games', name = 'helper'): AuthorityAssertion => ({ relation: 'words', at, name, may: [...may].sort() })
    p.ok(by('gov'), [says(['read'])])
    // Nobody has it yet, so it may stand for anything that whoever governs there says
    p.ok(by('gov'), [gives('acct:eve', ['role:helper'], 'games')])
    expect(p.submit(by('gov'), [says(['bind', 'read'])])).toMatchObject({ ok: false })
    p.ok(by('gov'), [says(['moderate', 'read'])])
    expect([has('eve', 'moderate', 'topic:games'), has('eve', 'moderate', PAGE)]).toEqual([true, false])
    // A role of the page that is given at the place goes along too, and a loan keeps its words
    p.ok(by('gov'), [gives('acct:ben', ['role:writer'], 'games')])
    p.ok(p.owner, [says(['moderate', 'read', 'write'], '/', 'writer')])
    expect(has('ben', 'moderate', 'topic:games')).toBe(true)
    expect(p.submit(by('gov'), [says(['read'], '/', 'writer')])).toMatchObject({ ok: false })
    expectReplay(p)
  })
})
