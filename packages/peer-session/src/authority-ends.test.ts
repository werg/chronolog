/** When rights end by the clock, and when a domain has to be closed past it. */
import { describe, expect, it } from 'vitest'
import { ANYONE, GUEST, PAGE, SIGNED_IN } from '@chronolog/authority'
import { bytesToHex } from '@chronolog/canonical'
import { signMLDSA65Sync } from '@chronolog/crypto'
import { acceptMessage } from './authority-credentials.js'
import { can, holdsWithin, withinUntil } from './authority-rights.js'
import { END_WAIT_MS, endsIn, openEnds } from './authority-ends.js'
import { ending, expectReplay, grant, HOUR, LOG, member, MIN, page, pid, revoke, START, type Page } from './authority-page.fixture.js'
import type { AuthorityAssertion, AuthorityGenesis } from './authority-statements.js'
import { createLogIdentity } from './log-session.js'

const DAY = 24 * HOUR, FRIDAY = START + DAY
const order = { verifier: 'none', policy: 'none' } as const, SETTINGS = { authority: { order }, '/': { order }, team: { readers: 'public' } } as const
/** What is given further up lets nobody write in `team` who doesn't govern there too. */
const OWN_WRITERS: AuthorityAssertion = { relation: 'rule', at: 'team', may: ['write'], ways: ['here', 'above'] }
/** Who comes in waits for an approval, and with `named` only whom the log doesn't name. */
const approved = (...named: 'named'[]): AuthorityAssertion => ({ relation: 'rule', at: '/', may: ['enter'], ways: [...named, { agree: { of: ['has:admit'], need: 1 } }] })
const open = (more: Partial<AuthorityGenesis> = {}): Page => page({ settings: SETTINGS, ...more })
/** Ben comes in with a device, and lends an agent that they answer for what they have at a place. */
const benLends = (p: Page, at: string): void => {
  const [ben, key] = [createLogIdentity(), createLogIdentity()], signatureHex = bytesToHex(signMLDSA65Sync(key.signingSeed, acceptMessage(LOG, 'agent:bot', 'ben', key.publicKeyHex)))
  p.ok(p.owner, [{ relation: 'admit', key: ben.id, at: '/', as: { account: 'ben' } }, { relation: 'agent', id: 'agent:bot', person: 'ben', at: '/' }])
  p.ok(ben, [{ relation: 'rekey', id: 'agent:bot', key: { keyHex: key.publicKeyHex, signatureHex } }])
  p.ok(ben, [{ relation: 'power', who: 'acct:agent:bot', may: ['write'], at, from: 'me' }])
}
const ends = (p: Page, domain = '/') => endsIn(p.genesis, p.regs(), domain)

describe('ends of rights', () => {
  it('stand in the domains where somebody could do something until then, and in the authority', () => {
    const p = open()
    expect(ends(p)).toEqual([])
    p.ok(p.owner, [grant('acct:ann', 'writer', 'topic:team', FRIDAY), grant('acct:ben', 'writer', 'topic:polls', FRIDAY + 1), grant('acct:cleo', 'reader', PAGE, FRIDAY + 2)])
    // Whoever only reads writes nothing
    expect([ends(p), ends(p, 'team'), ends(p, 'authority')]).toEqual([[FRIDAY + 1], [FRIDAY], [FRIDAY, FRIDAY + 1]])
  })

  it('are none for whoever may go on: by another right, by a longer one, or as everybody', () => {
    const p = open()
    p.ok(p.owner, [grant('acct:ann', 'writer', PAGE, FRIDAY)])
    expect(ends(p)).toEqual([FRIDAY])
    p.ok(p.owner, [member('grp:team', 'acct:ann'), grant('grp:team', 'writer')])
    expect(ends(p)).toEqual([])
    p.ok(p.owner, [revoke('grp:team', 'writer')])
    expect(ends(p)).toEqual([FRIDAY])
    // Renewed before it came
    p.ok(p.owner, [grant('acct:ann', 'writer', PAGE, FRIDAY + DAY)])
    expect(ends(p)).toEqual([FRIDAY + DAY])
    p.ok(p.owner, [grant(ANYONE, 'writer')])
    expect(ends(p)).toEqual([])
  })

  it('are those of every narrowed line, also where another one lasts longer, and none below what somebody has in full', () => {
    const p = open(), edits = (until: number | undefined, path?: string): AuthorityAssertion =>
      ({ relation: 'power', who: 'acct:ann', may: ['wiki.edit'], at: 'team', ...(until === undefined ? {} : { until }), ...(path === undefined ? {} : { only: [{ of: 'path', any: [path] }] }) })
    p.ok(p.owner, [edits(FRIDAY, 'docs'), edits(FRIDAY + DAY, 'blog'), edits(undefined, 'help')])
    expect([ends(p), ends(p, 'team')]).toEqual([[], [FRIDAY, FRIDAY + DAY]])
    p.ok(p.owner, [edits(FRIDAY + 5)])
    expect(ends(p, 'team')).toEqual([FRIDAY + 5, FRIDAY + DAY])
    p.ok(p.owner, [edits(undefined)])
    expect(ends(p, 'team')).toEqual([])
  })

  it('of any domain are ends of the authority too, also where a rule takes more than the word from above, and only those count who govern the page by the same power', () => {
    const p = open()
    p.ok(p.owner, [member('grp:a', 'acct:ann'), member('grp:b', 'acct:ann'), grant('grp:a', 'writer')])
    p.ok(p.owner, [{ relation: 'words', at: '/', name: 'chair', may: ['govern'] }, { relation: 'words', at: '/', name: 'lead', may: ['govern', 'write'] }])
    p.ok(p.owner, [grant('grp:b', 'chair'), grant('grp:b', 'lead', PAGE, FRIDAY)])
    expect([ends(p, 'team'), ends(p, 'authority')]).toEqual([[], []])
    p.ok(p.owner, [OWN_WRITERS])
    expect([ends(p), ends(p, 'team'), ends(p, 'authority')]).toEqual([[], [FRIDAY], [FRIDAY]])
  })

  it('come with a group too: its right ends for all who have no other, and what they lent ends with them', () => {
    const p = open()
    p.ok(p.owner, [grant('grp:team', 'writer', PAGE, FRIDAY)])
    // Nobody is in it
    expect(ends(p)).toEqual([])
    p.ok(p.owner, [member('grp:team', 'acct:ann'), member('grp:team', 'acct:ben', FRIDAY - 5), grant('acct:cleo', 'writer', PAGE, FRIDAY - 9)])
    expect(ends(p)).toEqual([FRIDAY - 9, FRIDAY - 5, FRIDAY])
    p.ok(p.owner, [grant('acct:ann', 'writer'), grant('acct:cleo', 'admin')])
    benLends(p, '/')
    expect(ends(p)).toEqual([FRIDAY - 5])
    expect([FRIDAY - 5, FRIDAY - 4].map(at => can(p.state(), 'acct:agent:bot', 'write', PAGE, at))).toEqual([true, false])
  })

  it('wait for each other: one vote closes past all that have passed, an hour after the first, and at once where each device is approved', () => {
    const p = open(), at = (closed: number) => openEnds(p.genesis, p.regs(), '/', closed)
    p.ok(p.owner, Array.from({ length: 90 }, (_, i) => grant(`acct:guest-${i}`, 'writer', PAGE, FRIDAY + i * MIN)))
    const due = FRIDAY + END_WAIT_MS, all = at(0)
    expect(all).toHaveLength(90)
    expect(all.filter(end => end.knownMs === due)).toHaveLength(61)
    expect(all.at(-1)).toEqual({ t: FRIDAY + 89 * MIN, knownMs: FRIDAY + 89 * MIN })
    // A vote for something else closes past those before it too, and what follows waits anew
    expect(at(FRIDAY + 10 * MIN)[0]).toEqual({ t: FRIDAY + 11 * MIN, knownMs: FRIDAY + 11 * MIN + END_WAIT_MS })
    expect(at(FRIDAY + 89 * MIN)).toEqual([])

    p.ok(p.owner, [approved()])
    expect(at(0).slice(0, 2)).toEqual([{ t: FRIDAY, knownMs: FRIDAY }, { t: FRIDAY + MIN, knownMs: FRIDAY + MIN }])
  })

  it('are none for a thousand guests a day, whose sign-ins end: the same account may sign in again', () => {
    const p = open({ powers: [{ who: SIGNED_IN, may: ['role:writer'], at: '/' }] })
    for (let i = 0; i < 40; i++) expect(p.join(createLogIdentity(), `guest-${i}`).ok).toBe(true)
    expect([ends(p), ends(p, 'authority')]).toEqual([[], []])
    // With an end for each of them it is one vote an hour at most
    p.ok(p.owner, Array.from({ length: 1000 }, (_, i) => grant(`acct:day-${i}`, 'admin', PAGE, FRIDAY + Math.floor(i * DAY / 1000))))
    let votes = 0
    for (let closed = 0, open; (open = openEnds(p.genesis, p.regs(), '/', closed)).length > 0; votes++) closed = open.filter(end => end.knownMs === open[0]!.knownMs).at(-1)!.t
    expect(votes).toBeLessThanOrEqual(24)
  })
})

it('until when somebody writes in a domain is one answer, however they come to it: `holdsWithin` says yes exactly until then', () => {
  const p = open(), who = ['ann', 'ben', 'cleo', 'dan', 'agent:bot']
  p.ok(p.owner, [member('grp:team', 'acct:ann', FRIDAY + 3), grant('grp:team', 'writer', 'topic:polls', FRIDAY + 5), grant('grp:team', 'reader')])
  p.ok(p.owner, [grant('acct:ben', 'writer', 'topic:team', FRIDAY), grant('acct:ben', 'writer', 'topic:team/plans', FRIDAY + 9), grant(SIGNED_IN, 'writer', 'topic:team/plans', FRIDAY + 1)])
  p.ok(p.owner, [grant('acct:cleo', 'admin'), OWN_WRITERS])
  benLends(p, 'team')
  const seen = new Set<number>()
  for (const subject of [...who.map(name => `acct:${name}`), `pid:${createLogIdentity().id}`]) for (const domain of ['/', 'team']) {
    const until = withinUntil(p.state(), subject, 'write', domain)
    seen.add(until)
    for (let at = FRIDAY - 1; at < FRIDAY + 12; at++) expect(holdsWithin(p.state(), subject, 'write', at, domain), `${subject} ${domain} ${at - FRIDAY}`).toBe(at <= until)
  }
  expect(seen.size).toBeGreaterThan(4)
})

describe('nobody passes on a right for longer than they have it', () => {
  const invite = (role: string): AuthorityAssertion => ({ relation: 'invite', publicKeyHex: createLogIdentity().publicKeyHex, people: 1, until: FRIDAY + DAY, gives: [{ who: GUEST, may: [`role:${role}`], at: '/' }] })
  const role = (name: string, may: readonly string[]): AuthorityAssertion => ({ relation: 'words', at: '/', name, may: [...may].sort() })
  /** A page where ann has `rights` until Friday, and ben is in with nothing. */
  const until = (rights: string, more: AuthorityAssertion[] = []) => {
    const p = open(), [ann, ben] = [createLogIdentity(), createLogIdentity()]
    const admitted = [ann, ben].map(({ id }): AuthorityAssertion => ({ relation: 'admit', key: id, at: '/' }))
    p.ok(p.owner, [...admitted, ...more])
    p.ok(p.owner, [grant(pid(ann), rights, PAGE, FRIDAY)])
    const says = (...list: AuthorityAssertion[]): string => { const res = p.submit(ann, list); return res.ok ? 'ok' : `${res.code}: ${res.reason}` }
    return { p, ann, ben, says }
  }
  const NO_END = /^AUTHORITY_UNAUTHORIZED: .* for as long as it is given/u

  it('by a power: not without an end, nor with a later one; until the same time or an earlier one, and by whoever has no end', () => {
    const { p, ben, says } = until('admin')
    expect(says(grant(pid(ben), 'admin'))).toMatch(NO_END)
    expect(says(grant(pid(ben), 'reader'))).toMatch(NO_END)
    expect(says(grant(pid(ben), 'admin', PAGE, FRIDAY + 1))).toMatch(NO_END)
    expect(p.regs().powersOf(pid(ben))).toEqual([])
    expect(says(grant(pid(ben), 'admin', PAGE, FRIDAY - 1))).toBe('ok')
    // An end that is there is raised as far as it was theirs to give, and no further
    expect(says(grant(pid(ben), 'admin', PAGE, FRIDAY + 1))).toMatch(NO_END)
    expect(says(grant(pid(ben), 'admin'))).toMatch(NO_END)
    expect(says(grant(pid(ben), 'admin', PAGE, FRIDAY))).toBe('ok')
    expect([FRIDAY, FRIDAY + 1].map(at => can(p.state(), pid(ben), 'admit', PAGE, at))).toEqual([true, false])
    // The other end of the chain: what ben got ends with it too
    expect(p.submit(ben, [grant('acct:cleo', 'reader')]).ok).toBe(false)
    p.ok(p.owner, [grant(pid(ben), 'admin')])
    p.ok(ben, [grant('acct:cleo', 'reader')])
    expectReplay(p)
  })

  it('by several rights the latest end counts, and whoever ends what others gave could give it for as long', () => {
    const { p, ann, ben, says } = until('admin', [grant('grp:team', 'admin'), grant('acct:cleo', 'reader'), grant('acct:dora', 'reader', PAGE, FRIDAY)])
    expect(says(...ending(p.regs(), 'acct:cleo', 'reader'))).toMatch(/^AUTHORITY_UNAUTHORIZED/u)
    expect(says(...ending(p.regs(), 'acct:dora', 'reader'))).toBe('ok')
    p.ok(p.owner, [member('grp:team', pid(ann), FRIDAY + 5)])
    expect(says(grant(pid(ben), 'admin', PAGE, FRIDAY + 6))).toMatch(NO_END)
    expect(says(grant(pid(ben), 'admin', PAGE, FRIDAY + 5))).toBe('ok')
  })

  it('by a group: a member is in it no longer than whoever puts them there has what it gives', () => {
    const { p, ben, says } = until('admin', [grant('grp:team', 'writer'), grant('grp:week', 'writer', PAGE, FRIDAY - 5), grant('grp:board', 'owner')])
    expect(says(member('grp:team', pid(ben)))).toMatch(NO_END)
    expect(says(member('grp:team', pid(ben), FRIDAY + 1))).toMatch(NO_END)
    expect(says(member('grp:team', pid(ben), FRIDAY))).toBe('ok')
    expect(says(member('grp:team', pid(ben)))).toMatch(NO_END)
    expect(says({ relation: 'group_member', at: '/', group: 'grp:team', member: pid(ben), remove: true })).toBe('ok')
    // What the group has ends before what they have
    expect(says(member('grp:week', pid(ben)))).toBe('ok')
    expect(says(member('grp:board', pid(ben), FRIDAY - 1))).toMatch(/^AUTHORITY_UNAUTHORIZED/u)
    expect(can(p.state(), pid(ben), 'write', PAGE, FRIDAY)).toBe(false)
  })

  it('by an invitation or an approval, which give without an end', () => {
    const { p, says } = until('admin', [grant('grp:helpers', 'reader')]), key = createLogIdentity()
    expect(says(invite('reader'))).toMatch(NO_END)
    p.ok(p.owner, [invite('reader')])
    p.ok(p.owner, [approved('named')])
    expect(p.join(key, 'dan').ok).toBe(true)
    expect(says({ relation: 'answer_join', key: key.id, yes: true, gives: [{ who: GUEST, may: ['role:reader'], at: '/' }] })).toMatch(NO_END)
    // With an end they give the role first, and then let in who has it
    expect(says(grant('acct:dan', 'reader', PAGE, FRIDAY), { relation: 'answer_join', key: key.id, yes: true })).toBe('ok')
    expect([FRIDAY, FRIDAY + 1].map(at => can(p.state(), pid(key), 'read', PAGE, at))).toEqual([true, false])
  })

  it('by what a role is: it has no end, so whoever adds to it has none either', () => {
    const { p, says } = until('owner', [role('helper', ['read', 'write'])])
    p.ok(p.owner, [grant('acct:cleo', 'helper')])
    expect(says(role('helper', ['read', 'write', 'admit']))).toMatch(NO_END)
    expect(says(role('helper', ['read']))).toBe('ok')
    p.ok(p.owner, [grant('grp:readers', 'reader')])
    p.ok(p.owner, [role('helper', ['read', 'write', 'admit'])])
    expect(can(p.state(), 'acct:cleo', 'admit', PAGE, FRIDAY + DAY)).toBe(true)
  })

  it('by a key bound to an account, or a keyring', () => {
    const { p, says } = until('owner', [grant('acct:cleo', 'writer'), grant('keyring:backup', 'reader')]), [key, ring] = [createLogIdentity(), createLogIdentity()]
    expect(says({ relation: 'admit', key: key.id, at: '/', as: { account: 'cleo' } })).toMatch(NO_END)
    expect(says({ relation: 'admit', key: ring.id, at: '/', as: { keyring: 'backup' } })).toMatch(NO_END)
    // An account whose rights end first
    p.ok(p.owner, [grant('acct:dan', 'writer', PAGE, FRIDAY - 1)])
    expect(says({ relation: 'admit', key: key.id, at: '/', as: { account: 'dan' } })).toBe('ok')
  })
})
