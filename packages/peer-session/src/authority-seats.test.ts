import { describe, expect, it } from 'vitest'
import { ANYONE, NEVER, NOT_HELD, PAGE, placeOfTarget, SIGNED_IN, STANDARD_ROLES_REF, UNNAMED, OWN_CAPABILITIES, RUNTIME_CAPABILITIES, accountSubject, directCohort, jobCohort, passStands, secretCounts } from '@chronolog/authority'
import { RIGHTS_REF } from '@chronolog/authority/rights'
import { actsAs, can, cohortUntil, cohortsOf, authorityStateOf } from './authority-rights.js'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { memberLasting } from '@chronolog/crypto'
import { checkRight } from '@chronolog/state-tree/rights'
import { AuthorityRegisters, memberIndex, withheldFrom, inviteAccountDigest } from './authority-registers.js'
import { admitAs, isMember, seatDevices } from './authority-asked.js'
import { applyAuthorityEntry, createAuthorityEntry } from './authority-fold.js'
import { deviceSubjectOf } from './authority-values.js'
import { signInviteRedeem, inviteIdOf } from './authority-credentials.js'
import type { AuthorityAssertion, AuthorityGenesis } from './authority-statements.js'
import { HOUR, MIN, START, LOG, grant, revoke, member, STAYS, secretOf, nextOf, commitmentTo, pid, lend, accept, responsible, only, page, type Page, expectReplay } from './authority-page.fixture.js'
import { endsIn } from './authority-ends.js'
import { registerRowChanges } from './authority-index.js'
import { genesisSigners } from './authority-signers.js'
import { AuthorityRoots } from './authority-roots.js'
import { AuthorityTree, seatHolds } from './authority-tree.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { approvedFirst, onlyHere, ruleStatement } from './log-session-rules.js'
import { QUICKJS_INTERPRETER_REF } from './program-registry.js'

const G = `keys:${'a'.repeat(64)}`
const NO_ORDER = { verifier: 'none', policy: 'none' } as const
const leave = (group: string, who: string): AuthorityAssertion => ({ relation: 'group_member', group, member: who, remove: true })
const role = (name: string, caps: string[]): AuthorityAssertion => ({ relation: 'role', name, label: name, caps: caps.sort() })
/** What is given above a target counts there only for who governs above it. */
const cut = (target: string): AuthorityAssertion => ruleStatement(onlyHere(placeOfTarget(target)))
/** It counts there again: every rule of that place ends. */
const uncut = (regs: AuthorityRegisters, target: string): AuthorityAssertion[] => (regs.ruleAt.get(placeOfTarget(target)) ?? []).map(id => ({ relation: 'end', id }))
const ask = (name: string, target: string, ...caps: string[]): AuthorityAssertion => ({ relation: 'audience', name, question: { caps, target } })

/** Until when (minutes) the rows give `who` the right that `name` asks for: what a reader of the state works out. */
function byRows(regs: AuthorityRegisters, name: string, who: string, now: number): number {
  const row = regs.audiences.get(name)!
  const own = new Map(regs.seats.get(who)?.cohorts ?? [])
  const until = Math.max(row.anyone ?? NOT_HELD, ...row.cohorts.map(([n, end]) => Math.min(end, own.get(n) ?? NOT_HELD)))
  return until >= now / MIN ? until : NOT_HELD
}

/** Everything that has to hold for a page's rows, whatever led to them. */
function expectRows(p: Page, devices: readonly LogPrincipalIdentity[], before?: AuthorityRegisters, tree?: AuthorityTree): void {
  const regs = p.regs(), state = p.state(), at = p.now()
  // The same rows whether the index of members was kept or is made from the registers alone
  const read = AuthorityRegisters.fromRecord(regs.toRecord()), fresh = authorityStateOf(p.genesis, read)
  for (const device of devices) {
    const who = pid(device), account = regs.accounts.get(device.id), person = account !== undefined ? `acct:${account}` : who
    const job = account !== undefined && regs.worksFor.has(person)
    const lender = regs.worksFor.get(job ? person : who)
    if (lender !== undefined) {
      // Never more than its person, whatever it was granted, and no say over who is in or what the rules are
      for (const cap of RUNTIME_CAPABILITIES) for (const target of [PAGE, 'topic:team', 'topic:team/plans', 'topic:notes', G]) {
        if (can(state, who, cap, target, at)) expect([cap, target, OWN_CAPABILITIES.has(cap), lender.person !== undefined && can(state, `acct:${lender.person}`, cap, target, at)]).toEqual([cap, target, false, true])
      }
      // Its person has the seat
      if (!job) { expect([regs.seats.has(who), account]).toEqual([false, undefined]); continue }
      expect(seatDevices(regs, person).length).toBeLessThanOrEqual(1)
    }
    for (const [name, { caps, target }] of regs.audiences) {
      for (const t of [at, at + 5 * MIN, at + 30 * MIN, at + 3 * HOUR]) {
        const all = caps.every(cap => can(state, who, cap, target, t))
        expect(caps.every(cap => can(fresh, who, cap, target, t))).toBe(all)
        // One cohort has to give all of what is asked for; for a single capability that is `can` itself
        const kept = caps.some(cap => withheldFrom(regs, who)?.has(cap) === true)
        const one = (job ? (actsAs(state, who) === null ? [] : [[jobCohort(account), NEVER] as const]) : cohortsOf(state, who)).some(([c, end]) => t <= Math.min(end, cohortUntil(state, c, caps, target)))
        // What waits for more than a host's word its person has, and the slot of the key says that it isn't confirmed
        if (kept) expect(all).toBe(false)
        else if (caps.length === 1) expect(one).toBe(all)
        else if (one) expect(all).toBe(true)
        const rows = byRows(regs, name, person, t)
        // A removed or banned key acts as nobody, also where any key at all may do something
        if (actsAs(state, who) !== null && cohortsOf(state, who).length > 0) expect([name, t - at, rows >= t / MIN]).toEqual([name, t - at, one])
      }
    }
  }
  // Whoever has a right for less long than before moves `lost` to this fact
  if (before !== undefined) {
    for (const [name, row] of regs.audiences) {
      const old = before.audiences.get(name)
      if (old === undefined) { expect(row.lost).toBe(at); continue }
      for (const who of before.seats.keys()) {
        const [had, has] = [byRows(before, name, who, at), byRows(regs, name, who, at)]
        if (had !== NOT_HELD && has < had) expect([name, row.lost]).toEqual([name, at])
      }
    }
  }
  // Seats keep their numbers, and a seat is empty where its person has no device
  for (const [who, seat] of regs.seats) {
    // Or they got a new one: the old number stands empty beside it
    if (before?.seats.has(who) === true && seat.seat !== before.seats.get(who)!.seat) {
      expect([seat.seat, regs.seats.get(`seat:${before.seats.get(who)!.seat}`)?.since]).toEqual([before.seats.size, 0])
    }
    if (seatDevices(regs, who).length === 0) expect([seat.cohorts.length, seat.since, seat.secretSince]).toEqual([0, 0, 0])
  }
  expect([...regs.seats.values()].map(s => s.seat).sort((a, b) => a - b)).toEqual([...regs.seats.keys()].map((_, i) => i))
  if (tree !== undefined) {
    const whole = AuthorityTree.of(read)
    expect(bytesToHex(tree.root)).toBe(bytesToHex(whole.root))
    whole.release()
  }
}

/** The ends for whoever closes a domain are exactly those at which somebody can do something for the last time. */
function expectEnds(p: Page, everybody: readonly string[]): void {
  const regs = p.regs(), state = p.state(), caps = [...new Set([...regs.roleDefs.values()].flatMap(r => r.caps))].filter(c => c !== 'read')
  for (const [domain, targets] of Object.entries({ '/': ['topic:/', 'topic:notes'], team: ['topic:team', 'topic:team/plans'], authority: [PAGE, 'topic:/', 'topic:team', 'topic:notes', 'topic:team/plans', G] })) {
    const ends = [...memberIndex(regs).ends.keys()].filter(end => everybody.some(who => targets.some(t => caps.some(cap => can(state, who, cap, t, end) && !can(state, who, cap, t, end + 1)))))
    expect([domain, endsIn(p.genesis, regs, domain)]).toEqual([domain, ends.sort((a, b) => a - b)])
  }
}

describe('seats and audiences', () => {
  it('say the same as `can`, over random facts', async () => {
    const ids = Array.from({ length: 9 }, createLogIdentity), workers = Array.from({ length: 14 }, createLogIdentity), everybody = [...ids, ...workers]
    let applied = 0
    const kinds = new Map<string, number>()
    for (let seed = 1; seed <= 12; seed++) {
      await new Promise(done => setImmediate(done))
      let x = seed * 2654435761 >>> 0
      const next = (n: number): number => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x % n }
      const pick = <T>(list: readonly T[]): T => list[next(list.length)]!
      const p = page({
        grants: seed % 3 === 0 ? [] : [{ subject: SIGNED_IN, role: 'writer', target: PAGE }, ...(seed % 4 === 0 ? [{ subject: ANYONE, role: 'reader', target: PAGE }] : [])],
        settings: { authority: { order: NO_ORDER }, '/': { order: NO_ORDER }, team: { readers: { group: 'a'.repeat(64) } } },
      })
      const accounts = ['ann', 'ben', 'cleo'], jobs = ['job-1', 'agent:2'], groups = ['grp:a', 'grp:b', 'grp:c'], targets = [PAGE, PAGE, 'topic:team', 'topic:team/plans', 'topic:notes', G]
      const roles = ['reader', 'writer', 'admin', 'odd', 'chair']
      const someone = (): string => next(4) === 0 ? pick([...groups, SIGNED_IN, 'org:github-org:x']) : next(2) === 0 ? pid(pick(ids)) : next(5) === 0 ? pick([`acct:${pick(jobs)}`, pid(pick(workers))]) : `acct:${pick(accounts)}`
      const end = (): number | undefined => (next(3) === 0 ? p.now() + (1 + next(40)) * MIN + next(MIN) : undefined)
      p.ok(p.owner, [role('odd', ['write']), role('chair', ['govern']), ask('writes', PAGE, 'write'), ask('plans', 'topic:team/plans', 'write'), ask('reads', G, 'read')])
      let tree = AuthorityTree.of(p.regs())
      for (let step = 0; step < 60; step++) {
        const before = p.regs()
        const device = pick(ids)
        const [kind, res] = ((): readonly [string, ReturnType<Page['submit']>] => {
          const own = (kind: string, ...list: AuthorityAssertion[]) => [kind, p.submit(p.owner, list, p.now() + (1 + next(6)) * MIN)] as const
          switch (next(25)) {
            case 19: case 20: return ['lend', p.submit(pick([p.owner, device]), lend(pick(workers), pick(accounts), [pick(roles), pick(targets), end()]))]
            case 21: return own('job', responsible(pick(jobs), next(5) === 0 ? undefined : pick(accounts)))
            case 22: case 23: return ['accept', p.submit(device, only(accept(pick(workers), pick(jobs), p.regs().accounts.get(device.id) ?? 'ann')))]
            case 24: { const key = pick(workers); return pick([
              () => ['join', p.join(key, pick(accounts))] as const,
              () => own('admit', ...admitAs(key.publicKeyHex, pick(roles), next(2) === 0 ? pick(accounts) : undefined)),
              () => own('remove a device', { relation: 'revoke_device', principalHex: key.id }),
            ])() }
            case 0: case 1: return ['join', p.join(device, pick(accounts), next(2) === 0 ? [secretOf(1 + next(9))] : [], next(3) === 0 ? ['github-org:x'] : undefined)]
            case 2: return own('admit', ...admitAs(device.publicKeyHex, pick(roles), next(2) === 0 ? pick(accounts) : undefined))
            case 3: case 4: return own('grant', grant(someone(), pick(roles), pick(targets), end()))
            case 5: case 6: { const g = pick([...before.grants.values()].filter(g => g.role !== 'owner').concat([{ subject: 'acct:none', role: 'reader', target: PAGE }])); return own('revoke', revoke(g.subject, g.role, g.target)) }
            case 7: case 8: return own('member', member(pick(groups), someone(), end()))
            case 9: { const m = pick([...before.groupMembers.values(), { group: 'grp:a', member: 'acct:none' }]); return own('leave', leave(m.group, m.member)) }
            case 10: return own('role', role(pick(['odd', 'chair']), ['read', 'write', 'govern', 'admit', 'moderate'].filter(() => next(2) === 0).concat(next(2) === 0 ? [] : ['bind'])))
            case 11: { const at = pick(['topic:team', 'topic:team/plans', 'topic:notes', G]), ended = next(2) === 0 ? uncut(before, at) : []; return ended.length > 0 ? own('uncut', ...ended) : own('cut', cut(at)) }
            case 12: return own('ban', { relation: 'ban', subject: next(2) === 0 ? `acct:${pick([...accounts, ...jobs])}` : `pid:${device.id}`, banned: next(3) > 0 })
            case 13: return own('remove a device', { relation: 'revoke_device', principalHex: device.id })
            case 14: return own('remove a person', { relation: 'remove_person', accountId: pick([...accounts, ...jobs]) })
            case 15: return ['secret', p.submit(device, only(next(3) === 0 ? secretOf(1 + next(9)) : nextOf(1 + next(9))))]
            case 17: return own('new seat', { relation: 'new_seat', person: pick([...before.seats.keys()].filter(who => !who.startsWith('seat:'))) })
            case 16: return own('refresh', { relation: 'refresh', people: [...before.seats.keys()].filter(who => !who.startsWith('seat:')).sort().slice(0, 1 + next(4)) })
            default: return next(3) === 0 ? own('take back', { relation: 'audience', name: pick(['writes', 'plans']), question: null }) : own('ask', ask(pick(['writes', 'plans', 'reads']), pick(targets), ...pick([['write'], ['read'], ['read', 'write']])))
          }
        })()
        if (!res.ok) { expect(p.regs()).toBe(before); continue }
        applied++
        kinds.set(kind, (kinds.get(kind) ?? 0) + 1)
        const after = tree.next(p.regs())
        tree.release()
        tree = after
        expectRows(p, everybody, before, tree)
        if (step % 10 === 9) expectEnds(p, [...everybody.map(pid), ...accounts.map(accountSubject), ...jobs.map(accountSubject), SIGNED_IN, ANYONE, 'org:github-org:x'])
        // Once let in to work for somebody, a key never becomes anything else
        for (const [who, w] of before.worksFor) if (who.startsWith('pid:')) expect(p.regs().worksFor.get(who)).toEqual(w)
      }
      expectReplay(p)
      // What somebody shows holds under the root, and no more than that
      for (const device of everybody) {
        const who = pid(device), account = p.regs().accounts.get(device.id), person = account !== undefined ? `acct:${account}` : who
        for (const name of p.regs().audiences.keys()) {
          const until = byRows(p.regs(), name, person, p.now())
          const shown = seatDevices(p.regs(), person).includes(who) ? tree.show(name, person, who, p.now()) : null
          if (shown !== null) expect(checkRight(tree.root, { audience: name, device: hexToBytes(who.slice(4)), at: p.now() }, shown)).toMatchObject({ lost: p.regs().audiences.get(name)!.lost })
          if (until !== NOT_HELD && p.regs().audiences.get(name)!.anyone === undefined && seatDevices(p.regs(), person).includes(who)) expect(shown).not.toBe(null)
        }
      }
      tree.release()
    }
    // The random facts reach every kind, or this test shows less than it says
    expect([...kinds.keys()].sort()).toEqual(['accept', 'admit', 'ask', 'ban', 'cut', 'grant', 'job', 'join', 'leave', 'lend', 'member', 'new seat', 'refresh', 'remove a device', 'remove a person', 'revoke', 'role', 'secret', 'take back', 'uncut'])
    expect(applied).toBeGreaterThan(200)
  }, 240_000)

  it('a role for a group, a cut or a changed role writes audience rows and no seat', () => {
    const p = page()
    const [ann, ben] = [createLogIdentity(), createLogIdentity()]
    p.ok(p.owner, [...admitAs(ann.publicKeyHex, 'reader', 'ann'), ...admitAs(ben.publicKeyHex, 'reader', 'ben'), member('grp:a', 'acct:ann'), member('grp:a', 'acct:ben'), ask('plans', 'topic:team/plans', 'write')])
    const seats = [...p.regs().seats.values()]
    const same = () => expect([...p.regs().seats.values()]).toEqual(seats)
    const lost = (name: string) => p.regs().audiences.get(name)!.lost
    const start = lost('writer')
    p.ok(p.owner, only(grant('grp:a', 'writer')))
    same()
    expect([byRows(p.regs(), 'writer', 'acct:ann', p.now()) > 0, lost('writer')]).toEqual([true, start])
    // The cut takes the topic from those who do not govern
    const at = p.ok(p.owner, only(cut('topic:team/plans')))
    same()
    expect([lost('plans'), lost('writer')]).toEqual([at, start])
    const later = p.ok(p.owner, only(revoke('grp:a', 'writer')))
    same()
    // In both: the group held the reader's right too. Who of it reads otherwise as well is not looked up, it may have 100,000 members
    expect([lost('writer'), lost('reader')]).toEqual([later, later])
    // A role that loses a capability moves `lost` in every row its holders fall out of
    p.ok(p.owner, only(role('odd', ['read', 'write'])))
    p.ok(p.owner, [grant('grp:a', 'odd'), ask('writes', PAGE, 'write'), ask('reads', PAGE, 'read')])
    const reads = lost('reads'), less = p.ok(p.owner, only(role('odd', ['read'])))
    expect([lost('writes'), lost('reads')]).toEqual([less, reads])
    expect(p.regs().seats.get('acct:ann')!.cohorts).toEqual(seats.find(s => s.seat === p.seat('acct:ann')!.seat)!.cohorts)
    expectReplay(p)
  })

  it('whoever keeps a right through another cohort lost nothing', () => {
    const p = page({ grants: [{ subject: SIGNED_IN, role: 'writer', target: PAGE }] })
    const ann = createLogIdentity()
    expect(p.join(ann, 'ann')).toMatchObject({ ok: true })
    const at = p.now(), lost = () => p.regs().audiences.get('writer')!.lost
    const start = lost()
    // Named as a writer she leaves the cohort of those the page does not name, and still writes
    p.ok(p.owner, only(grant('acct:ann', 'writer')))
    expect([lost(), byRows(p.regs(), 'writer', 'acct:ann', at) > 0]).toEqual([start, true])
    // Named as a reader only, she does not
    p.ok(p.owner, only(grant('acct:ann', 'reader')))
    expect(lost()).toBe(start)
    const now = p.ok(p.owner, only(revoke('acct:ann', 'writer')))
    expect([lost(), byRows(p.regs(), 'writer', 'acct:ann', now)]).toEqual([now, NOT_HELD])
    // With her last role on the page gone, she is one of the unnamed again
    p.ok(p.owner, only(revoke('acct:ann', 'reader')))
    expect(byRows(p.regs(), 'writer', 'acct:ann', p.now()) > 0).toBe(true)
    expect(cohortsOf(p.state(), pid(ann)).map(([c]) => c)).toContain(UNNAMED)
  })

  it('a grant twice with different ends holds until the later one, and falls back when that is taken', () => {
    const p = page()
    const ann = createLogIdentity()
    p.ok(p.owner, [{ relation: 'admit', principalHex: ann.id, accountId: 'ann' }, member('grp:a', 'acct:ann'), grant('grp:a', 'writer', PAGE, START + 5 * HOUR), grant('acct:ann', 'writer', PAGE, START + 9 * HOUR)])
    expect(byRows(p.regs(), 'writer', 'acct:ann', p.now())).toBe((START + 9 * HOUR) / MIN)
    const now = p.ok(p.owner, only(revoke('acct:ann', 'writer')))
    expect([byRows(p.regs(), 'writer', 'acct:ann', now), p.regs().audiences.get('writer')!.lost]).toEqual([(START + 5 * HOUR) / MIN, now])
  })

  it('no row changes by time alone, and `refresh` drops what has ended from a seat', () => {
    const p = page()
    const [ann, ben, eve] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    p.ok(p.owner, [...admitAs(ann.publicKeyHex, 'reader', 'ann'), grant('acct:ann', 'writer', PAGE, START + HOUR), ...admitAs(ben.publicKeyHex, 'reader', 'ben')])
    const seat = p.seat('acct:ann')!
    const lost = p.regs().audiences.get('writer')!.lost
    // The first that asks for a seat as it is now says with it that other logs go by this one
    expect(p.regs().askedMs).toBe(0)
    p.ok(ben, [{ relation: 'refresh', people: [] }])
    expect(p.regs().askedMs).toBe(p.now())
    // Too early, and nothing of Ben's ever ends
    expect(p.submit(ann, [{ relation: 'refresh', people: [] }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    p.ok(p.owner, only(grant('acct:ben', 'courier')), START + 2 * HOUR)
    expect(p.seat('acct:ann')).toEqual(seat)
    expect(p.submit(eve, [{ relation: 'refresh', people: ['acct:ann'] }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    p.ok(ben, [{ relation: 'refresh', people: ['acct:ann', 'acct:ben'] }])
    expect(p.seat('acct:ann')!.cohorts.length).toBe(seat.cohorts.length - 1)
    expect([p.seat('acct:ann')!.seat, p.regs().audiences.get('writer')!.lost]).toEqual([seat.seat, lost])
    expect(p.submit(ann, [{ relation: 'refresh', people: ['acct:ann'] }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expectReplay(p)
  })

  it('whoever was let in stays in without being looked at again until anybody loses the right, counted from the closed cut they came in under', () => {
    const p = page(), [ann, ben, cleo] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const stands = (closedMs: number | null) => passStands(p.regs().audiences.get('writer')!, closedMs)
    p.ok(p.owner, [...admitAs(ann.publicKeyHex, 'writer', 'ann'), ...admitAs(ben.publicKeyHex, 'writer', 'ben')])
    const closed = p.now()
    p.ok(p.owner, admitAs(cleo.publicKeyHex, 'writer', 'cleo'))
    p.ok(p.owner, only({ relation: 'ban', subject: 'acct:nobody', banned: true }))
    expect(stands(closed)).toBe(true)
    const out = p.ok(p.owner, only({ relation: 'remove_person', accountId: 'ben' }))
    // Under a cut from before the removal, or of its very millisecond, all of them are looked at again
    expect([closed, out, out + 1].map(stands)).toEqual([false, false, true])
    // A root that names no closed cut lets nobody stay: a removal dated before it may still come
    expect(stands(null)).toBe(false)
    expect(byRows(p.regs(), 'writer', 'acct:ann', p.now())).not.toBe(NOT_HELD)
  })

  it('a secret counts in what was asked in a later minute than it is from', () => {
    expect([9 * MIN, 10 * MIN, 11 * MIN - 1, 11 * MIN].map(asked => secretCounts({ secretSince: 10 }, asked))).toEqual([false, false, false, true])
    expect(secretCounts({ secretSince: 0 }, 11 * MIN)).toBe(false)
  })

  it('a page asks for more than its roles only by who governs it, and never by a role\'s name', () => {
    const p = page()
    const admin = createLogIdentity()
    p.ok(p.owner, admitAs(admin.publicKeyHex, 'admin', 'admin'))
    expect(p.submit(admin, only(ask('signs', PAGE, 'write')))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(p.submit(p.owner, only(ask('writer', PAGE, 'read')))).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    p.ok(p.owner, only(ask('signs', PAGE, 'write')))
    expect(p.submit(p.owner, only(role('signs', ['read'])))).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    const lost = p.regs().audiences.get('signs')!.lost
    p.ok(p.owner, only(ask('signs', PAGE, 'write')))
    expect(p.regs().audiences.get('signs')!.lost).toBe(lost)
    // Another question under the same name ends the passes of the old one, and so does asking again after taking it back
    const other = p.ok(p.owner, only(ask('signs', PAGE, 'read')))
    expect(p.regs().audiences.get('signs')!.lost).toBe(other)
    p.ok(p.owner, only({ relation: 'audience', name: 'signs', question: null }))
    expect(p.regs().audiences.has('signs')).toBe(false)
    const again = p.ok(p.owner, only(ask('signs', PAGE, 'read')))
    expect(p.regs().audiences.get('signs')!.lost).toBe(again)
    expect(p.submit(p.owner, Array.from({ length: 64 }, (_, i) => ask(`q${i}`, PAGE, 'read')))).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(p.submit(p.owner, only({ relation: 'audience', name: 'none', question: null }))).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
  })
})

describe('the secret of a seat', () => {
  it('comes with the first device\'s join, stays when a second one joins, and changes only by a device of the person', () => {
    const p = page({ grants: [{ subject: SIGNED_IN, role: 'writer', target: PAGE }] })
    const [phone, laptop, eve] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const has = commitmentTo
    const who = () => bytesToHex(p.seat('acct:ann')!.who)
    expect(p.join(phone, 'ann', [secretOf(1)])).toMatchObject({ ok: true })
    const first = p.seat('acct:ann')!
    expect([who(), first.secretSince]).toEqual([has(1), p.now() / MIN])
    // Another secret in a second device's join would be a second vote
    expect(p.join(laptop, 'ann', [secretOf(2)])).toMatchObject({ ok: true })
    expect([who(), p.seat('acct:ann')!.secretSince]).toEqual([has(1), first.secretSince])
    // A device of the person changes it, and nobody else
    p.ok(laptop, only(nextOf(3)))
    expect([who(), p.seat('acct:ann')!.secretSince]).toEqual([has(3), p.now() / MIN])
    expect(p.submit(eve, only(nextOf(4)))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // Whoever the page let in, and not only the service's word, removes their own devices
    p.ok(p.owner, [phone, laptop].map(d => ({ relation: 'admit', principalHex: d.id, accountId: 'ann' })))
    // A removed device knows it, so it counts no longer, and stands for nothing anybody knows
    p.ok(phone, [{ relation: 'revoke_device', principalHex: laptop.id }])
    expect([who() === has(3), p.seat('acct:ann')!.secretSince]).toEqual([false, 0])
    expect(p.submit(laptop, only(nextOf(5)))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    p.ok(phone, only(nextOf(6)))
    expect(who()).toBe(has(6))
    // Removing a device and a new secret go in one fact
    expect(p.join(eve, 'ann')).toMatchObject({ ok: true })
    p.ok(phone, [{ relation: 'revoke_device', principalHex: eve.id }, nextOf(7)])
    expect([who(), p.seat('acct:ann')!.secretSince]).toEqual([has(7), p.now() / MIN])
    expectReplay(p)
  })

  it('waits with a join that waits', () => {
    const p = page({ grants: [{ subject: SIGNED_IN, role: 'writer', target: PAGE }] })
    const ann = createLogIdentity()
    p.ok(p.owner, only(ruleStatement(approvedFirst('unnamed'))))
    expect(p.join(ann, 'ann', [secretOf(1), { relation: 'display_name', displayName: 'Ann' }])).toMatchObject({ ok: true })
    expect([p.seat('acct:ann'), p.regs().joinRequests.get(ann.id)?.displayName]).toEqual([undefined, 'Ann'])
    p.ok(p.owner, only({ relation: 'approve_join', principalHex: ann.id, role: 'writer' }))
    expect([bytesToHex(p.seat('acct:ann')!.who), p.seat('acct:ann')!.secretSince]).toEqual([commitmentTo(1), p.now() / MIN])
    expectReplay(p)
  })

  it('stands as the first one only where the person never had another here', () => {
    const p = page({ grants: [{ subject: SIGNED_IN, role: 'writer', target: PAGE }] }), [phone, laptop] = [createLogIdentity(), createLogIdentity()]
    const minutes = () => { const { since, secretSince } = p.seat('acct:ann')!; return secretSince - since }
    p.join(phone, 'ann', [secretOf(1)])
    expect(minutes()).toBe(0)
    // Changed within the same minute
    p.ok(phone, only(nextOf(2)), p.now())
    expect(minutes()).toBe(1)
    // Gone, and back with a new one
    p.ok(p.owner, [{ relation: 'remove_person', accountId: 'ann' }])
    p.ok(p.owner, only(grant('acct:ann', 'writer')))
    // Her new device does not know which lasting one she has: the log keeps the first
    p.join(laptop, 'ann', [secretOf(3, new Uint8Array(32).fill(98))])
    expect([bytesToHex(p.seat('acct:ann')!.who), minutes()]).toEqual([commitmentTo(3), 1])
    expectReplay(p)
  })

  it('has one lasting part, that nobody changes', () => {
    const p = page({ grants: [{ subject: SIGNED_IN, role: 'writer', target: PAGE }] }), [phone, laptop] = [createLogIdentity(), createLogIdentity()], other = new Uint8Array(32).fill(98)
    const lasting = () => bytesToHex(p.seat('acct:ann')!.lasting!), refused = { ok: false, code: 'AUTHORITY_SEAT_SECRET' }
    p.ok(p.owner, [{ relation: 'admit', principalHex: phone.id, accountId: 'ann' }, grant('acct:ann', 'owner')])
    // The first brings both
    expect([p.seat('acct:ann')!.secretSince, p.submit(phone, only(nextOf(1)))]).toMatchObject([0, refused])
    p.ok(phone, only(secretOf(1)))
    // Neither the same again, nor another, nor two in one fact; an owner no more than anybody
    for (const say of [[secretOf(1)], [secretOf(2)], [secretOf(2, other)], [nextOf(2), nextOf(3)]]) expect(p.submit(phone, say)).toMatchObject(refused)
    p.ok(phone, only(nextOf(2)))
    expect([bytesToHex(p.seat('acct:ann')!.who), lasting()]).toEqual([commitmentTo(2), bytesToHex(memberLasting(STAYS))])
    // While the seat stands vacant neither
    p.join(laptop, 'ann')
    p.ok(phone, only({ relation: 'revoke_device', principalHex: laptop.id }))
    expect([p.seat('acct:ann')!.changing, lasting(), p.submit(phone, only(secretOf(4, other)))]).toMatchObject([undefined, bytesToHex(memberLasting(STAYS)), refused])
    p.ok(phone, only(nextOf(4)))
    expect(bytesToHex(p.seat('acct:ann')!.who)).toBe(commitmentTo(4))
    // A commitment made elsewhere is no word on secrets
    const made = { relation: 'seat_secret', commitmentHex: commitmentTo(5) } as unknown as AuthorityAssertion
    expect((() => { try { return p.submit(phone, only(made)).ok } catch { return false } })()).toBe(false)
    expectReplay(p)
  })

  it('is a new one only from somebody else who lets people in, and the old one is empty then', () => {
    const p = page({ grants: [{ subject: SIGNED_IN, role: 'writer', target: PAGE }] }), [phone, boss, eve] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    p.ok(p.owner, [...admitAs(boss.publicKeyHex, 'admin', 'boss'), ask('writers', PAGE, 'write')])
    p.join(phone, 'ann', [secretOf(1)])
    p.join(eve, 'eve', [secretOf(5)])
    const old = p.seat('acct:ann')!, anew = (person: string): AuthorityAssertion => ({ relation: 'new_seat', person }), n = p.regs().seats.size, live = () => [...p.regs().seats.values()].filter(s => s.since > 0).length, before = live()
    expect(p.submit(phone, only(anew('acct:ann')))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(p.submit(eve, only(anew('acct:ann')))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // An owner no more than others for themselves, and an administrator not for an owner
    expect(p.submit(p.owner, only(anew('acct:owner')))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(p.submit(boss, only(anew('acct:owner')))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(p.submit(boss, only(anew('acct:nobody')))).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    const at = p.ok(boss, only(anew('acct:ann'))), now = p.seat('acct:ann')!
    expect(now).toMatchObject({ seat: n, since: at / MIN, secretSince: 0, cohorts: old.cohorts })
    expect([now.changing, now.lasting]).toEqual([undefined, undefined])
    expect(p.seat(`seat:${old.seat}`)).toMatchObject({ seat: old.seat, since: 0, secretSince: 0, cohorts: [] })
    // Everybody with a pass for one of her rights is looked at again, and she has one live seat
    expect(p.regs().audiences.get('writers')!.lost).toBe(at)
    expect(live()).toBe(before)
    p.ok(phone, only(secretOf(2, new Uint8Array(32).fill(98))))
    expect([bytesToHex(p.seat('acct:ann')!.who), p.seat('acct:ann')!.secretSince - p.seat('acct:ann')!.since]).toEqual([commitmentTo(2, new Uint8Array(32).fill(98)), 1])
    // Twice is two old ones
    p.ok(boss, only(anew('acct:ann')))
    expect(p.seat('acct:ann')!.seat).toBe(n + 1)
    // Taken off the page in the same fact, she keeps the number she had
    const tree = AuthorityTree.of(p.regs())
    p.ok(p.owner, [anew('acct:ann'), { relation: 'remove_person', accountId: 'ann' }])
    expect(p.seat('acct:ann')).toMatchObject({ seat: n + 1, since: 0, cohorts: [] })
    const after = tree.next(p.regs()), whole = AuthorityTree.of(p.regs())
    expect(bytesToHex(after.root)).toBe(bytesToHex(whole.root))
    for (const t of [tree, after, whole]) t.release()
    expectReplay(p)
  })
})

describe('removing a person', () => {
  it('takes all they had, and only a new grant or a newer invitation brings them back', () => {
    const p = page({ grants: [{ subject: SIGNED_IN, role: 'writer', target: PAGE }] })
    const [phone, laptop, tablet, admin, writer] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const invite = createLogIdentity(), newer = createLogIdentity()
    p.ok(p.owner, [...admitAs(admin.publicKeyHex, 'admin', 'admin'), ...admitAs(writer.publicKeyHex, 'writer', 'writer')])
    p.ok(admin, only({ relation: 'invite', publicKeyHex: invite.publicKeyHex, role: 'courier', maxUses: 5, expiresAtMs: START + 900 * HOUR, accountDigest: inviteAccountDigest(LOG, 'ann') }))
    expect([p.join(phone, 'ann', [secretOf(1)], ['github-org:x']), p.join(laptop, 'ann')]).toMatchObject([{ ok: true }, { ok: true }])
    p.ok(p.owner, [grant('acct:ann', 'writer'), member('grp:a', 'acct:ann')])
    const seat = p.seat('acct:ann')!.seat
    // Removing one device leaves the person what they have
    p.ok(admin, [{ relation: 'revoke_device', principalHex: laptop.id }])
    expect([isMember(p.genesis, p.regs(), phone.id), p.regs().grants.size > 0]).toEqual([true, true])
    const person = (accountId: string): AuthorityAssertion[] => [{ relation: 'remove_person', accountId }]
    expect(p.submit(writer, person('ann'))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(p.submit(admin, person('owner'))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(p.submit(admin, person('nobody'))).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    const at = p.ok(admin, person('ann'))
    expect([isMember(p.genesis, p.regs(), phone.id), can(p.state(), pid(phone), 'write', PAGE, at), p.regs().audiences.get('writer')!.lost]).toEqual([false, false, at])
    expect([...p.regs().grants.values()].some(g => g.subject === 'acct:ann') || [...p.regs().groupMembers.values()].some(m => m.member === 'acct:ann') || p.regs().joinGroups.has('ann')).toBe(false)
    expect([p.seat('acct:ann')!.cohorts, p.seat('acct:ann')!.since]).toEqual([[], 0])
    // Neither the service's word nor the older invitation lets a new device of theirs in
    const redeem = (device: LogPrincipalIdentity, key: LogPrincipalIdentity): AuthorityAssertion => {
      const inviteId = inviteIdOf(key.publicKeyHex)
      return { relation: 'redeem', inviteId, signatureHex: signInviteRedeem(key.signingSeed, { logId: LOG, inviteId, deviceHex: device.publicKeyHex }) }
    }
    expect(p.join(tablet, 'ann')).toMatchObject({ ok: false, code: 'AUTHORITY_SELF_ADMISSION_REJECTED' })
    expect(p.join(tablet, 'ann', [redeem(tablet, invite)])).toMatchObject({ ok: false, code: 'AUTHORITY_SELF_ADMISSION_REJECTED' })
    p.ok(admin, only({ relation: 'invite', publicKeyHex: newer.publicKeyHex, role: 'reader', maxUses: 5, expiresAtMs: START + 900 * HOUR, accountDigest: inviteAccountDigest(LOG, 'ann') }))
    expect(p.join(tablet, 'ann', [redeem(tablet, newer)])).toMatchObject({ ok: true })
    expect([isMember(p.genesis, p.regs(), tablet.id), p.seat('acct:ann')!.seat]).toEqual([true, seat])
    p.ok(admin, person('ann'))
    p.ok(admin, only(grant('acct:ann', 'reader')))
    const pad = createLogIdentity()
    expect(p.join(pad, 'ann')).toMatchObject({ ok: true })
    expect([can(p.state(), pid(pad), 'read', PAGE, p.now()), can(p.state(), pid(tablet), 'read', PAGE, p.now())]).toEqual([true, false])
    // Everybody may go by themselves, with all their devices, but not by a device that only the service vouches for
    expect(p.submit(pad, person('ann'))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    p.ok(p.owner, only({ relation: 'admit', principalHex: pad.id, accountId: 'ann' }))
    p.ok(pad, person('ann'))
    expect(isMember(p.genesis, p.regs(), pad.id)).toBe(false)
    expectReplay(p)
  })
})

describe('what a key is given', () => {
  it('is its person\'s, in whichever order the two come', () => {
    const [phone, laptop] = [createLogIdentity(), createLogIdentity()]
    const rights = [grant(pid(phone), 'writer', PAGE, START + 100 * HOUR), member('grp:a', pid(phone))]
    const pages = [0, 1].map(order => {
      const p = page({ grants: [{ subject: SIGNED_IN, role: 'reader', target: PAGE }] })
      if (order === 0) p.ok(p.owner, rights, START + HOUR)
      expect(p.join(phone, 'ann')).toMatchObject({ ok: true })
      expect(p.join(laptop, 'ann')).toMatchObject({ ok: true })
      if (order === 1) p.ok(p.owner, rights, START + HOUR)
      return p
    })
    for (const p of pages) {
      expect([phone, laptop].map(d => can(p.state(), pid(d), 'write', PAGE, p.now()))).toEqual([true, true])
      expect([...p.regs().grants.values()].filter(g => g.role === 'writer')).toEqual([{ subject: 'acct:ann', role: 'writer', target: PAGE, untilMs: START + 100 * HOUR }])
      expect(p.regs().cohorts.has(directCohort('writer', PAGE))).toBe(true)
      // Taken back by the key's name it is gone for the person
      p.ok(p.owner, only(revoke(pid(phone), 'writer')))
      expect(can(p.state(), pid(laptop), 'write', PAGE, p.now())).toBe(false)
      expectReplay(p)
    }
  })

  it('goes to no account the key did not ask for, unless whoever binds it has as much', () => {
    const p = page({ grants: [] })
    const [boss, host, mine] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    p.ok(p.owner, only(role('host', ['admit', 'read', 'write'])))
    p.ok(p.owner, [...admitAs(boss.publicKeyHex, 'admin'), ...admitAs(host.publicKeyHex, 'host', 'host'), ...admitAs(mine.publicKeyHex, 'reader', 'mine')])
    expect(p.submit(host, [{ relation: 'admit', principalHex: boss.id, accountId: 'mine' }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(can(p.state(), pid(mine), 'bind', PAGE, p.now())).toBe(false)
    p.ok(p.owner, [{ relation: 'admit', principalHex: boss.id, accountId: 'mine' }])
    expect(can(p.state(), pid(mine), 'bind', PAGE, p.now())).toBe(true)
  })

  it('fits into one seat, or the fact is refused', () => {
    const p = page()
    const ann = createLogIdentity()
    p.ok(p.owner, admitAs(ann.publicKeyHex, 'reader', 'ann'))
    // Ann, her device and the reader's cohort take three places beside those of the groups
    const groups = (from: number, to: number) => Array.from({ length: to - from }, (_, i) => member(`grp:g${from + i}`, 'acct:ann'))
    for (let i = 0; i < 1000; i += 250) p.ok(p.owner, groups(i, i + 250))
    const free = 1024 - 1 - p.seat('acct:ann')!.cohorts.length
    p.ok(p.owner, groups(1000, 1000 + free))
    expect(p.submit(p.owner, groups(1000 + free, 1001 + free))).toMatchObject({ ok: false, code: 'AUTHORITY_SEAT_FULL' })
    expect(seatHolds(p.regs(), 'acct:ann', new Uint8Array(64))).toBe(false)
    expect(cohortsOf(p.state(), pid(ann)).every(([, until]) => until === NEVER)).toBe(true)
  }, 120_000)
})

describe('what a change writes', () => {
  /** A page whose group `all` has `n` people with a device each, and what each change of it writes. */
  const measure = (n: number) => {
    const owner = createLogIdentity(), logId = n.toString(16).padStart(64, 'c')
    const genesis: AuthorityGenesis = {
      logId, creator: owner.id, signers: genesisSigners(owner.publicKeyHex), creatorAccountId: 'owner', rights: RIGHTS_REF, roles: STANDARD_ROLES_REF, interpreter: QUICKJS_INTERPRETER_REF,
      grants: [], trustedIssuers: [], maxAttestationSkewMs: 300_000,
    }
    let regs = AuthorityRegisters.initial(genesis), at = START, from = performance.now()
    const apply = (assertions: AuthorityAssertion[]) => {
      at += MIN
      const res = applyAuthorityEntry(genesis, regs, createAuthorityEntry({ logId, author: owner, authorTimeMs: at, assertions }).said, at)
      if (!res.ok) throw new Error(`${res.code}: ${res.reason}`)
      return res.registers
    }
    const key = (i: number) => (i + 1).toString(16).padStart(64, '0')
    for (let i = 0; i < n; i += 250) {
      regs = apply(Array.from({ length: Math.min(250, n - i) }, (_, k) => i + k).flatMap(p => [{ relation: 'admit' as const, principalHex: key(p), accountId: `p${p}` }, member('grp:all', `acct:p${p}`)]))
    }
    regs = apply([ask('notes', 'topic:notes', 'write'), role('odd', ['read', 'write'])])
    expect(regs.seats.size).toBe(n + 1)
    const roots = new AuthorityRoots()
    const ms: Record<string, number> = { filled: performance.now() - from }
    from = performance.now()
    roots.rootOf(regs)
    ms['whole root'] = performance.now() - from
    const write = (what: string, ...assertions: AuthorityAssertion[]) => {
      from = performance.now()
      const next = apply(assertions)
      const folded = performance.now()
      const rows = registerRowChanges(regs, next)
      const root = roots.rootOf(next)
      ms[`${what}, fold`] = folded - from
      ms[`${what}, root`] = performance.now() - folded
      expect(root).toHaveLength(64)
      regs = next
      const of = (field: string) => rows.filter(r => r.field === field).length
      return { seats: of('seats'), audiences: of('audiences'), rows: rows.length }
    }
    const device = key(n)
    const writes = {
      grantToGroup: write('grant to all', grant('grp:all', 'writer')),
      cut: write('cut', cut('topic:notes')),
      open: write('open', ...uncut(regs, 'topic:notes')),
      roleOfAll: write('role of all', grant('grp:all', 'odd', 'topic:notes')),
      revokeFromGroup: write('revoke from all', revoke('grp:all', 'writer')),
      oneMore: write('one more', { relation: 'admit', principalHex: device, accountId: 'new' }, member('grp:all', 'acct:new')),
      oneLess: write('one less', leave('grp:all', 'acct:p0')),
      removeDevice: write('device', { relation: 'revoke_device', principalHex: device }),
    }
    roots.close()
    const tree = AuthorityTree.of(regs), shown = tree.show('notes', 'acct:p1', deviceSubjectOf(key(1)), at)!
    tree.release()
    return { writes, ms, shown: shown.proof.length + shown.slots.length }
  }

  it('is the same with 1,000 and with 20,000 members of a group', () => {
    const [small, large] = [measure(1_000), measure(20_000)]
    expect(large.writes).toEqual(small.writes)
    // The writer's role leads to that of readers and couriers too, and to the topic. There the group has another role later, which it loses nothing by
    expect(small.writes).toMatchObject({
      grantToGroup: { seats: 0, audiences: 4 }, cut: { seats: 0, audiences: 1 }, open: { seats: 0, audiences: 1 }, roleOfAll: { seats: 0, audiences: 0 },
      revokeFromGroup: { seats: 0, audiences: 3 }, oneMore: { seats: 1, audiences: 0 }, oneLess: { seats: 1, audiences: 1 }, removeDevice: { seats: 1, audiences: 1 },
    })
    expect(large.shown).toBeLessThan(1_500)
    if (process.env['SEATS_COST'] !== undefined) console.info(JSON.stringify([small, large, measure(Number(process.env['SEATS_COST']))], null, 1))
  }, 300_000)
})
