import { describe, expect, it } from 'vitest'
import { ALL_JOINED, type Place } from '@chronolog/authority'
import type { AuthorityAssertion } from './authority-statements.js'
import { admitAs, agent, expectReplay, grant, member, only, page, pid, rekey } from './authority-page.fixture.js'
import { can } from './authority-rights.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'

const gives = (who: string, may: readonly string[], at: Place): AuthorityAssertion => ({ relation: 'power', who, may: [...may].sort(), at })
/** A page with two places, each with somebody who lets people in there. Who is in on the page reads it, and who is in at a place writes there. */
function places() {
  const p = page(), [g, h, eve] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  p.ok(p.owner, [
    ...admitAs(g.publicKeyHex, null, 'gov-g'), ...admitAs(h.publicKeyHex, null, 'gov-h'),
    gives('acct:gov-g', ['admit', 'govern', 'introduce', 'write'], 'g'), gives('acct:gov-h', ['admit', 'govern', 'introduce', 'write'], 'h'),
    gives(ALL_JOINED, ['read'], '/'), gives(ALL_JOINED, ['write'], 'g'), gives(ALL_JOINED, ['write'], 'h'),
  ])
  const may = (who: string, word: string, target: string): boolean => can(p.state(), who, word, target, p.now())
  return { p, g, h, eve, may }
}
const lets = (key: LogPrincipalIdentity, at: Place): AuthorityAssertion => ({ relation: 'admit', key: key.id, at })

describe('whoever is let in at a place', () => {
  it('is in there and below, and has nothing that those of the page have', () => {
    const { p, g, eve, may } = places()
    expect(p.submit(g, [lets(eve, 'h')])).toMatchObject({ ok: false })
    expect(p.submit(g, [lets(eve, '/')])).toMatchObject({ ok: false })
    p.ok(g, [lets(eve, 'g')])
    const at = ['topic:g', 'topic:g/x', 'topic:h', 'page']
    expect([at.map(target => may(pid(eve), 'write', target)), at.map(target => may(pid(eve), 'read', target))]).toEqual([[true, true, false, false], [false, false, false, false]])
    // A group of the page has what it has there, and only whoever lets people in there puts somebody into it
    p.ok(p.owner, only(grant('grp:staff', 'admin')))
    expect(p.submit(g, only(member('grp:staff', pid(eve))))).toMatchObject({ ok: false })
    // Let in on the page, they read it
    p.ok(p.owner, [lets(eve, '/')])
    expect(at.map(target => may(pid(eve), 'read', target))).toEqual([true, true, true, true])
    expectReplay(p)
  })

  it('by a name that was given something there signs in, and is in there and nowhere else', () => {
    const { p, g, eve, may } = places()
    p.ok(g, [gives('acct:eve', ['introduce'], 'g')])
    expect(p.join(eve, 'eve')).toMatchObject({ ok: true })
    expect([p.regs().joinRequests.size, [...p.regs().admissions.keys()].filter(key => key.startsWith('acct:eve'))]).toEqual([0, []])
    expect([may(pid(eve), 'introduce', 'topic:g'), may(pid(eve), 'write', 'topic:g'), may(pid(eve), 'read', 'page'), may(pid(eve), 'write', 'topic:h')]).toEqual([true, true, false, false])
    expectReplay(p)
  })

  it('goes from there by whoever lets people in there, and stays wherever else they are', () => {
    const { p, g, h, eve, may } = places(), out = (at: Place) => only({ relation: 'remove_person', at, who: { account: 'eve' } } as const)
    p.ok(g, [gives('acct:eve', ['introduce'], 'g')])
    p.ok(h, [gives('acct:eve', ['introduce'], 'h')])
    p.join(eve, 'eve')
    expect(p.submit(h, out('g'))).toMatchObject({ ok: false })
    expect(p.submit(g, out('/'))).toMatchObject({ ok: false })
    p.ok(g, out('g'))
    const now = () => ['g', 'h'].map(place => may(pid(eve), 'introduce', `topic:${place}`) && may(pid(eve), 'write', `topic:${place}`))
    expect([now(), p.regs().removedPeople.has('eve'), p.regs().revoked.has(eve.id)]).toEqual([[false, true], false, false])
    expect(p.submit(g, out('g'))).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    // Out of the log, they are out everywhere, and no place brings their key back
    p.ok(p.owner, out('/'))
    expect(now()).toEqual([false, false])
    expect(p.submit(g, [lets(eve, 'g')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expectReplay(p)
  })

  it('says who answers for an agent only where that is in nowhere else', () => {
    const { p, g, eve } = places(), [works, rests, local, one, two] = ['agent:works', 'agent:rests', 'agent:local', createLogIdentity(), createLogIdentity()] as const
    p.ok(p.owner, admitAs(eve.publicKeyHex, null, 'eve'))
    p.ok(p.owner, [agent(works, 'eve'), agent(rests, null), agent(local, null, 'g')])
    p.ok(eve, only(rekey(works, 'eve', one)))
    // Nothing is given to either, and the page let them in: neither is for one of its places to hand over, or to bring to rest
    for (const id of [works, rests]) for (const person of ['gov-g', null]) expect(p.submit(g, only(agent(id, person, 'g')))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect([p.regs().agents.get(works), p.regs().agents.get(rests)]).toMatchObject([{ person: 'eve', key: one.id }, { person: null, key: null }])
    // One of its own is, and whoever lets people in on the page says it of all
    p.ok(g, only(agent(local, 'eve', 'g')))
    p.ok(eve, only(rekey(local, 'eve', two)))
    p.ok(p.owner, only(agent(works, 'gov-g')))
    expect([p.regs().agents.get(local)!.person, p.regs().agents.get(works)!.offer!.person]).toEqual(['eve', 'gov-g'])
    expectReplay(p)
  })

  it('is whoever they are by the word of the page: a place says of no key whose it is', () => {
    const { p, g, eve } = places()
    for (const as of [{ account: 'eve' }, { keyring: 'recovery' }] as const) expect(p.submit(g, [{ relation: 'admit', key: eve.id, at: 'g', as }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    p.ok(g, [lets(eve, 'g')])
    expect([p.regs().accounts.has(eve.id), p.regs().admissions.has(`${pid(eve)}\0g`)]).toEqual([false, true])
  })
})
