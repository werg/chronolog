/** When rights end by the clock, and when a domain has to be closed past it. */
import { describe, expect, it } from 'vitest'
import { ANYONE, holdsWithin, PAGE, SIGNED_IN, withinUntil } from '@chronolog/authority'
import { END_WAIT_MS, endsIn, openEnds } from './authority-ends.js'
import { grant, HOUR, lend, member, MIN, page, pid, responsible, revoke, START, type Page } from './authority-page.fixture.js'
import type { AuthorityGenesis } from './datalog-authority.js'
import { createLogIdentity } from './log-session.js'

const DAY = 24 * HOUR, FRIDAY = START + DAY
const DOMAINS = [
  { domain: 'app', lane: 'authored-order', privacy: { content: 'public' }, topics: ['notes', 'votes'], isDefaultDomain: true },
  { domain: 'team', lane: 'authored-order', privacy: { content: 'public' }, topics: ['plans'] },
].map(d => ({ finality: { verifier: 'none', policy: 'none' }, uses: [], ...d })) as unknown as NonNullable<AuthorityGenesis['domains']>
const open = (more: Partial<AuthorityGenesis> = {}): Page => page({ domains: DOMAINS, ...more })
const ends = (p: Page, domain = 'app') => endsIn(p.genesis, p.regs(), domain)

describe('ends of rights', () => {
  it('stand in the domains where somebody could do something until then, and in the authority', () => {
    const p = open()
    expect(ends(p)).toEqual([])
    p.ok(p.owner, [grant('acct:ann', 'writer', 'domain:team', FRIDAY), grant('acct:ben', 'writer', 'topic:votes', FRIDAY + 1), grant('acct:cleo', 'reader', PAGE, FRIDAY + 2)])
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

  it('of any domain are ends of the authority too, also below a cut, where only those count who govern the page by the same grant', () => {
    const p = open()
    p.ok(p.owner, [member('grp:a', 'acct:ann'), member('grp:b', 'acct:ann'), grant('grp:a', 'writer'), grant('grp:b', 'writer', PAGE, FRIDAY)])
    p.ok(p.owner, [{ relation: 'role', name: 'chair', label: 'chair', caps: ['govern'] }])
    p.ok(p.owner, [grant('grp:b', 'chair')])
    expect([ends(p, 'team'), ends(p, 'authority')]).toEqual([[], []])
    p.ok(p.owner, [{ relation: 'target_policy', target: 'domain:team', inherit: false }])
    expect([ends(p), ends(p, 'team'), ends(p, 'authority')]).toEqual([[], [FRIDAY], [FRIDAY]])
  })

  it('come with a group too: its right ends for all who have no other, and what works for somebody ends with them', () => {
    const p = open(), key = createLogIdentity()
    p.ok(p.owner, [grant('grp:team', 'writer', PAGE, FRIDAY)])
    // Nobody is in it
    expect(ends(p)).toEqual([])
    p.ok(p.owner, [member('grp:team', 'acct:ann'), member('grp:team', 'acct:ben', FRIDAY - 5), grant('acct:cleo', 'writer', PAGE, FRIDAY - 9)])
    expect(ends(p)).toEqual([FRIDAY - 9, FRIDAY - 5, FRIDAY])
    p.ok(p.owner, [grant('acct:ann', 'writer'), grant('acct:cleo', 'admin'), responsible('job-1', 'cleo'), ...lend(key, 'ben', ['writer'])])
    expect(ends(p)).toEqual([FRIDAY - 5])
    expect(p.state().accountOf(pid(key))).toBeUndefined()
  })

  it('wait for each other: one vote closes past all that have passed, an hour after the first, and at once where each device is approved', () => {
    const p = open(), at = (closed: number) => openEnds(p.genesis, p.regs(), 'app', closed)
    p.ok(p.owner, Array.from({ length: 90 }, (_, i) => grant(`acct:guest-${i}`, 'writer', PAGE, FRIDAY + i * MIN)))
    const due = FRIDAY + END_WAIT_MS, all = at(0)
    expect(all).toHaveLength(90)
    expect(all.filter(end => end.knownMs === due)).toHaveLength(61)
    expect(all.at(-1)).toEqual({ t: FRIDAY + 89 * MIN, knownMs: FRIDAY + 89 * MIN })
    // A vote for something else closes past those before it too, and what follows waits anew
    expect(at(FRIDAY + 10 * MIN)[0]).toEqual({ t: FRIDAY + 11 * MIN, knownMs: FRIDAY + 11 * MIN + END_WAIT_MS })
    expect(at(FRIDAY + 89 * MIN)).toEqual([])

    p.ok(p.owner, [{ relation: 'approval_scope', scope: 'every' }])
    expect(at(0).slice(0, 2)).toEqual([{ t: FRIDAY, knownMs: FRIDAY }, { t: FRIDAY + MIN, knownMs: FRIDAY + MIN }])
  })

  it('are none for a thousand guests a day, whose sign-ins end: the same account may sign in again', () => {
    const p = open({ grants: [{ subject: SIGNED_IN, role: 'writer', target: PAGE }] })
    for (let i = 0; i < 40; i++) expect(p.join(createLogIdentity(), `guest-${i}`).ok).toBe(true)
    expect([ends(p), ends(p, 'authority')]).toEqual([[], []])
    // With an end for each of them it is one vote an hour at most
    p.ok(p.owner, Array.from({ length: 1000 }, (_, i) => grant(`acct:day-${i}`, 'admin', PAGE, FRIDAY + Math.floor(i * DAY / 1000))))
    let votes = 0
    for (let closed = 0, open; (open = openEnds(p.genesis, p.regs(), 'app', closed)).length > 0; votes++) closed = open.filter(end => end.knownMs === open[0]!.knownMs).at(-1)!.t
    expect(votes).toBeLessThanOrEqual(24)
  })
})

it('until when somebody writes in a domain is one answer, however they come to it: `holdsWithin` says yes exactly until then', () => {
  const p = open(), who = ['ann', 'ben', 'cleo', 'dan'], key = createLogIdentity()
  p.ok(p.owner, [member('grp:team', 'acct:ann', FRIDAY + 3), grant('grp:team', 'writer', 'topic:votes', FRIDAY + 5), grant('grp:team', 'reader')])
  p.ok(p.owner, [grant('acct:ben', 'writer', 'domain:team', FRIDAY), grant('acct:ben', 'writer', 'topic:plans', FRIDAY + 9), grant(SIGNED_IN, 'writer', 'topic:plans', FRIDAY + 1)])
  p.ok(p.owner, [grant('acct:cleo', 'admin'), { relation: 'target_policy', target: 'domain:team', inherit: false }, responsible('job-1', 'cleo'), ...lend(key, 'ben', ['writer'])])
  const seen = new Set<number>()
  for (const subject of [...who.map(name => `acct:${name}`), `pid:${pid(key)}`, `pid:${createLogIdentity().id}`]) for (const domain of ['app', 'team']) {
    const until = withinUntil(p.state(), subject, 'write', domain)
    seen.add(until)
    for (let at = FRIDAY - 1; at < FRIDAY + 12; at++) expect(holdsWithin(p.state(), subject, 'write', at, domain), `${subject} ${domain} ${at - FRIDAY}`).toBe(at <= until)
  }
  expect(seen.size).toBeGreaterThan(4)
})
