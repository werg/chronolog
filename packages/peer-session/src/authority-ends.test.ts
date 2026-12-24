/** When rights end by the clock, and when a domain has to be closed past it. */
import { describe, expect, it } from 'vitest'
import { ANYONE, PAGE, SIGNED_IN } from '@chronolog/authority'
import { END_WAIT_MS, endsIn, nextEnd, rightEnds } from './authority-ends.js'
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
    expect([ends(p), nextEnd(p.genesis, p.regs(), 'app', 0)]).toEqual([[], null])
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

  it('wait for each other: one vote closes past all that have passed, an hour after the first at the latest, and at once where each device is approved', () => {
    const p = open(), at = (after: number, now: number) => rightEnds(p.genesis, p.regs(), 'app', after, now)
    p.ok(p.owner, Array.from({ length: 50 }, (_, i) => grant(`acct:guest-${i}`, 'writer', PAGE, FRIDAY + i * MIN)))
    const due = nextEnd(p.genesis, p.regs(), 'app', 0)!
    expect(due).toBe(FRIDAY + END_WAIT_MS)
    expect(at(0, due - 1)).toEqual([])
    expect(at(0, due)).toHaveLength(50)
    // A vote for something else closes past those before it too, and what follows waits anew
    expect(nextEnd(p.genesis, p.regs(), 'app', FRIDAY + 10 * MIN)).toBe(FRIDAY + 11 * MIN + END_WAIT_MS)
    expect(nextEnd(p.genesis, p.regs(), 'app', FRIDAY + 49 * MIN)).toBeNull()

    p.ok(p.owner, [{ relation: 'approval_scope', scope: 'every' }])
    expect(nextEnd(p.genesis, p.regs(), 'app', 0)).toBe(FRIDAY + 1)
    expect(at(0, FRIDAY + MIN + 1)).toEqual([FRIDAY, FRIDAY + MIN])
  })

  it('are none for a thousand guests a day, whose sign-ins end: the same account may sign in again', () => {
    const p = open({ grants: [{ subject: SIGNED_IN, role: 'writer', target: PAGE }] })
    for (let i = 0; i < 40; i++) expect(p.join(createLogIdentity(), `guest-${i}`).ok).toBe(true)
    expect([ends(p), ends(p, 'authority')]).toEqual([[], []])
    // With an end for each of them it is one vote an hour at most
    p.ok(p.owner, Array.from({ length: 1000 }, (_, i) => grant(`acct:day-${i}`, 'admin', PAGE, FRIDAY + Math.floor(i * DAY / 1000))))
    let votes = 0
    for (let closed = 0, due; (due = nextEnd(p.genesis, p.regs(), 'app', closed)) !== null; votes++) closed = rightEnds(p.genesis, p.regs(), 'app', closed, due).at(-1)!
    expect(votes).toBeLessThanOrEqual(24)
  })
})
