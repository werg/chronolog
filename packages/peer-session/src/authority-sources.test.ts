/** Who is in here because another log has them in an audience (docs/SHOWN.md §1): both authorities as folds, and between them only signed roots and rows. */
import { fromSet, PAGE } from '@chronolog/authority'
import { can } from './authority-rights.js'
import { bytesToHex, compareBytes, hexToBytes, principalOf, type PrincipalId, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { ShownRow } from '@chronolog/kernel'
import { pathsOf, sourceValue, wordValues, type SourceRule } from '@chronolog/state-tree/shown'
import { describe, expect, it } from 'vitest'
import { keyOf, laptop, passkey, phone, service, tablet, thief, vote, type Person } from '../../state-tree/src/path-check.fixture.js'
import { inDomain, RULE, show, src } from '../../state-tree/src/shown.fixture.js'
import { expectReplay, grant, member, MIN, page, pid, revoke, START, type Told } from './authority-page.fixture.js'
import type { SeatShown } from './authority-sources.js'
import { AuthorityTree } from './authority-tree.js'
import { AuthorityRegisters } from './authority-registers.js'
import { isMember } from './authority-asked.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { authorityRegistersDigest } from './log-authority-view.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { approvedFirst, ruleStatement } from './log-session-rules.js'
import { audiencesOf, earlyGrounds, earlyNews, ownSeat, seatNews, type EarlyGrounds, type SeatNews } from './seat-news.js'
import { shownCheck } from './shown-check.js'
import * as Decides from './authority-decides.js'

const check = { ...shownCheck(keyOf), decides: Decides }, WRITERS = 'grp:home-writers', HOME = inDomain(src, AUTHORITY_DOMAIN)
/** A group that whoever is in this audience of the Home fills, and what it is given. */
const fills = (group: string, audience: string): AuthorityAssertion => ({ relation: 'group', at: '/', group, filled: { log: 'home', audience } })
const goesBy = (rule: Partial<SourceRule> = {}): AuthorityAssertion => {
  const { name, ...said } = sourceValue('home', { ...RULE, of: [src.from.log, AUTHORITY_DOMAIN], at: [['seats'], ['audience'], ['registers']], old: null, ...rule })
  return { relation: 'source', at: '/', name: name as string, rule: said }
}

/** Somebody's Home: its authority, and what others are shown of it under a root that is signed at its present state. */
function home() {
  const p = page()
  let tree = AuthorityTree.of(p.regs())
  const there = () => { if (tree.registers !== p.regs()) tree = AuthorityTree.of(p.regs()); return tree }
  const root = (rows: readonly ShownRow[], at = p.now(), of: 'home' | 'shop' = 'home', by = [phone, service]) => {
    const parts = [], over = there().tree
    for (let i = 0; i === 0 || i < rows.length; i += 64) parts.push({ ...show(of, HOME, { by, over, rows: rows.slice(i, i + 64), vote: { through: at, authority: at } }), ...(i === 0 ? {} : { word: null }) })
    return { rows: parts, keys: [] }
  }
  const people = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()] as const
  for (const who of people) p.ok(p.owner, [{ relation: 'admit', key: who.id, at: '/' }, grant(pid(who), 'writer')])
  return { ...p, there, root, people }
}
type Home = ReturnType<typeof home>

function here(from: Home, rule: Partial<SourceRule> = {}) {
  const p = page({}, check)
  p.ok(p.owner, [goesBy(rule), fills(WRITERS, 'writer'), grant(WRITERS, 'writer')])
  const say = (who: LogPrincipalIdentity, { says, rows }: SeatNews, rest: AuthorityAssertion[] = []) => p.submit(who, [...says, ...rest], Math.max(p.now() + MIN, from.now()), from.root(rows))
  const enter = (who: LogPrincipalIdentity) => {
    const seat = ownSeat('home', audiencesOf(p.regs(), 'home'), from.there(), who.id, from.now())
    return seat === null ? null : say(who, seat)
  }
  const news = (by = p.owner) => seatNews(p.regs(), 'home', from.there(), from.now()).map(n => say(by, n))
  const writes = (who: LogPrincipalIdentity) => can(p.state(), pid(who), 'write', PAGE, p.now())
  return { ...p, say, enter, news, writes }
}
const outcome = (res: { readonly ok: boolean; readonly code?: string } | null): string => res === null ? 'no seat' : res.ok ? 'ok' : (res as { code: string }).code
const seatOf = (h: Home, who: LogPrincipalIdentity, device = who): SeatShown => ({ deviceHex: device.id, ...h.there().seat('writer', pid(who), pid(who), h.now())! })

describe('somebody comes in by the seat they have in another log', () => {
  it('and may do what is granted to that log\'s audience, with nobody else there', () => {
    const h = home(), p = here(h), [ann, ben] = h.people, stranger = createLogIdentity()
    expect([outcome(p.enter(ann)), p.writes(ann), isMember(p.genesis, p.regs(), ann.id)]).toEqual(['ok', true, true])
    expect([outcome(p.enter(stranger)), p.writes(ben)]).toEqual(['no seat', false])
    // Nothing new: nobody fills the log by it
    expect(outcome(p.enter(ann))).toBe('AUTHORITY_MALFORMED')
    // Somebody is put in by name besides, and taken out again
    const byHand = member(WRITERS, pid(ben))
    expect([outcome(p.submit(p.owner, [byHand])), p.writes(ben)]).toEqual(['ok', true])
    expect([outcome(p.submit(p.owner, [{ ...byHand, remove: true } as AuthorityAssertion])), p.writes(ben)]).toEqual(['ok', false])
    // Nobody comes with another's seat or slots
    const rows = ownSeat('home', audiencesOf(p.regs(), 'home'), h.there(), ben.id, h.now())!.rows, theirs = seatOf(h, ben)
    const tries: [string, Partial<SeatShown>][] = [['as a stranger', { deviceHex: stranger.id }], ['with a cohort more', { cohort: theirs.cohort + 1 }], ['for longer', { until: theirs.until - 1 }], ['with other slots', { slots: seatOf(h, ann).slots }]]
    for (const [how, wrong] of tries) {
      const res = p.submit(wrong.deviceHex === undefined ? ben : stranger, [{ relation: 'seated', source: 'home', audience: 'writer', people: [{ ...theirs, ...wrong }] }], Math.max(p.now() + MIN, h.now()), h.root(rows))
      expect([how, res.ok]).toEqual([how, false])
    }
    // What nobody was given lets nobody in
    h.ok(h.owner, [{ relation: 'admit', key: stranger.id, at: '/' }, grant(pid(stranger), 'reader')])
    const reader = h.there().seat('reader', pid(stranger), pid(stranger), h.now())!
    expect(outcome(p.submit(stranger, [{ relation: 'seated', source: 'home', audience: 'reader', people: [{ deviceHex: stranger.id, ...reader }] }], Math.max(p.now() + MIN, h.now()),
      h.root([['seats', reader.seat], ['audience', 'reader', 'cohorts', String(reader.cohort)]].map(path => ({ path, taker: null })))))).toBe('AUTHORITY_OPEN_ROLE_REJECTED')
    expectReplay(p)
  })

  it('also while that log moves on: a newer root somebody else brought refuses nobody', () => {
    const h = home(), p = here(h), [ann, ben, cem] = h.people
    // Ben and Cem take their seats out, then the other log goes on and Ann comes in by its newest root
    const early = [ben, cem].map(who => ({ who, seat: ownSeat('home', audiencesOf(p.regs(), 'home'), h.there(), who.id, h.now())!, root: h.root(ownSeat('home', audiencesOf(p.regs(), 'home'), h.there(), who.id, h.now())!.rows) }))
    for (let i = 0; i < 5; i++) h.ok(h.owner, [{ relation: 'admit', key: createLogIdentity().id, at: '/' }])
    expect(outcome(p.enter(ann))).toBe('ok')
    expect(early.map(({ who, seat, root }) => outcome(p.submit(who, [...seat.says], Math.max(p.now() + MIN, h.now()), root)))).toEqual(['ok', 'ok'])
  })

  it('by all the audiences they are in at once, with the key and the name a join brings', () => {
    const h = home(), p = here(h), [ann, ben] = h.people
    h.ok(h.owner, [grant(pid(ann), 'admin')])
    p.ok(p.owner, [fills('grp:home-admins', 'admin'), grant('grp:home-admins', 'admin')])
    const seat = ownSeat('home', audiencesOf(p.regs(), 'home'), h.there(), ann.id, h.now())!
    expect(seat.says.map(s => s.relation === 'seated' && s.audience).sort()).toEqual(['admin', 'writer'])
    const brings = (who: LogPrincipalIdentity): AuthorityAssertion[] => [{ relation: 'wrap_key', wrapKeyHex: bytesToHex(who.wrapPublicKey) }, { relation: 'display_name', displayName: 'Ann' }]
    // With what lets nobody in between, or from somebody else, it is no join
    expect(p.say(ann, seat, [grant(pid(ben), 'writer'), ...brings(ann)]).ok).toBe(false)
    expect(p.say(ben, seat, brings(ben)).ok).toBe(false)
    expect([p.writes(ann), p.writes(ben)]).toEqual([false, false])
    expect(outcome(p.say(ann, seat, brings(ann)))).toBe('ok')
    expect([p.writes(ann), p.regs().wrapKeys.get(ann.id), [...p.regs().displayNames.values()]]).toEqual([true, bytesToHex(ann.wrapPublicKey), ['Ann']])
    expectReplay(p)
  })

  it('admits a person who holds multiple audiences on the source log in one self-admission entry', () => {
    const h = home(), p = here(h), [ann] = h.people
    h.ok(h.owner, [grant(pid(ann), 'admin')])
    p.ok(p.owner, [fills('grp:home-admins', 'admin'), grant('grp:home-admins', 'admin')])
    const seat = ownSeat('home', audiencesOf(p.regs(), 'home'), h.there(), ann.id, h.now())!
    expect(seat.says.length).toBe(2)
    expect(outcome(p.say(ann, seat, [{ relation: 'display_name', displayName: 'Ann' }]))).toBe('ok')
    expect(p.writes(ann)).toBe(true)
    expect(can(p.state(), pid(ann), 'admit', PAGE, p.now())).toBe(true)
    expectReplay(p)
  })
})

describe('somebody who lost the right there', () => {
  it('is out as soon as anybody brings it, and nobody who has a part in it can be left out', () => {
    const h = home(), p = here(h), [ann, ben, cem] = h.people
    for (const who of [ann, ben, cem]) expect(outcome(p.enter(who))).toBe('ok')
    const before = ownSeat('home', audiencesOf(p.regs(), 'home'), h.there(), ann.id, h.now())!, old = h.root(before.rows)
    h.ok(h.owner, [revoke(pid(ann), 'writer')])
    const [news, ...more] = seatNews(p.regs(), 'home', h.there(), h.now())
    // Only the one whom it is about, whoever else is here
    expect([more, news!.says, news!.rows.map(r => r.path[1])]).toEqual([[], [], [h.regs().seats.get(pid(ann))!.seat, 'writer', 'writer', 'writer']])
    const lostOnly = { says: [], rows: news!.rows.filter(r => r.path[0] === 'audience' && r.path[2] !== 'cohorts') }
    expect(outcome(p.say(ben, lostOnly))).toBe('AUTHORITY_SOURCE')
    // Without the list of whom it was about everybody has to be looked at
    expect(outcome(p.say(ben, { says: [], rows: news!.rows.filter(r => r.path[2] !== 'left') }))).toBe('AUTHORITY_SOURCE')
    expect(p.news(ben).map(outcome)).toEqual(['ok'])
    expect([ann, ben, cem].map(p.writes)).toEqual([false, true, true])
    // The root from before shows them nothing any more
    expect(outcome(p.submit(ann, [...before.says], Math.max(p.now() + MIN, h.now()), old))).toBe('AUTHORITY_SOURCE')
    expect(p.news()).toEqual([])
    h.ok(h.owner, [grant(pid(ann), 'writer')])
    expect([outcome(p.enter(ann)), p.writes(ann)]).toEqual(['ok', true])
    expectReplay(p)
  })

  it('and a removed device is out although its person stays', () => {
    const h = home(), p = here(h), [phone, laptop] = [createLogIdentity(), createLogIdentity()]
    h.ok(h.owner, [grant('acct:dora', 'writer')])
    for (const d of [phone, laptop]) expect(outcome(h.join(d, 'dora'))).toBe('ok')
    for (const d of [phone, laptop]) expect(outcome(p.enter(d))).toBe('ok')
    h.ok(h.owner, [{ relation: 'revoke_device', principalHex: phone.id }])
    expect([...p.regs().sources.get('home')!.out]).toEqual([])
    expect(p.news().map(outcome)).toEqual(['ok'])
    // Whoever brings it shows the seat for the laptop too, which is away
    expect([phone, laptop].map(p.writes)).toEqual([false, true])
  })

  it('the same when more lost it than a row names: then everybody is looked at', () => {
    const h = home(), p = here(h), [ann, ben] = h.people, many = Array.from({ length: 40 }, () => createLogIdentity())
    h.ok(h.owner, many.flatMap((d): AuthorityAssertion[] => [{ relation: 'admit', key: d.id, at: '/' }, grant(pid(d), 'writer')]))
    for (const who of [ann, ben]) p.enter(who)
    for (const d of many) h.ok(h.owner, [revoke(pid(d), 'writer')])
    const row = h.regs().audiences.get('writer')!
    expect([row.left.seats.length, row.left.since < row.lost]).toEqual([32, true])
    expect(p.news().map(outcome)).toEqual(['ok'])
    expect([ann, ben].map(p.writes)).toEqual([true, true])
    h.ok(h.owner, [{ relation: 'words', at: '/', name: 'writer', may: ['read'] }])
    expect(h.regs().audiences.get('writer')!.left.seats).toEqual([])
  })

  it('stays out here once somebody here removed them, until somebody who lets people in brings them back', () => {
    const h = home(), p = here(h), [ann, ben] = h.people
    for (const who of [ann, ben]) p.enter(who)
    const seat = h.regs().seats.get(pid(ann))!.seat
    p.ok(p.owner, [{ relation: 'remove_person', at: '/', who: { seat: ['home', seat] } }])
    expect(p.regs().sources.get('home')!.out).toEqual([seat])
    expect([outcome(p.enter(ann)), p.writes(ann), p.writes(ben)]).toEqual(['AUTHORITY_SELF_ADMISSION_REJECTED', false, true])
  })
})

it('where the other log\'s word ages, whoever nobody shows again is out when it has', () => {
  const HOUR = 60 * MIN, h = home(), p = here(h, { age: 10 * HOUR }), [ann, ben] = h.people
  for (const who of [ann, ben]) expect(outcome(p.enter(who))).toBe('ok')
  const came = h.now(), at = (who: LogPrincipalIdentity, when: number) => can(p.state(), pid(who), 'write', PAGE, when)
  expect([at(ann, came + 10 * HOUR - 1), at(ann, came + 10 * HOUR + 1)]).toEqual([true, false])
  const later = (ms: number) => { h.ok(h.owner, [{ relation: 'admit', key: createLogIdentity().id, at: '/' }], came + ms); p.ok(p.owner, [{ relation: 'admit', key: createLogIdentity().id, at: '/' }], came + ms) }
  // Said again once half the time is gone, and not with each root
  later(4 * HOUR)
  expect(p.news()).toEqual([])
  later(6 * HOUR)
  expect(p.news().map(outcome)).toEqual(['ok'])
  expect([ann, ben].map(who => [at(who, came + 15 * HOUR), at(who, came + 17 * HOUR)])).toEqual([[true, false], [true, false]])
  // Whoever was out for a while is in again by the next word, and needn't come
  later(20 * HOUR)
  expect(p.writes(ann)).toBe(false)
  expect([p.news().map(outcome), p.writes(ann), p.writes(ben)]).toEqual([['ok'], true, true])
  expectReplay(p)
})

it('a source that is taken back, or that is another log now, leaves nobody in', () => {
  const h = home(), p = here(h), [ann] = h.people
  p.enter(ann)
  // Another rule for the same log keeps everybody
  p.ok(p.owner, [goesBy({ stronger: 'stop' })])
  expect(p.writes(ann)).toBe(true)
  p.ok(p.owner, [goesBy({ of: ['e'.repeat(64), 'authority'] })])
  expect([p.writes(ann), p.regs().sources.get('home')!.lost]).toEqual([false, {}])
  p.ok(p.owner, [goesBy()])
  expect([outcome(p.enter(ann)), p.writes(ann)]).toEqual(['ok', true])
  p.ok(p.owner, [{ relation: 'source', at: '/', name: 'home', rule: null }])
  expect([p.writes(ann), p.regs().sources.size, outcome(p.enter(ann))]).toEqual([false, 0, 'AUTHORITY_SOURCE'])
  // Only who governs says it, and whoever may not give what stands there can't point it elsewhere
  p.ok(p.owner, [goesBy()])
  expect(outcome(p.submit(ann, [goesBy()]))).not.toBe('ok')
  expect(outcome(p.submit(p.owner, [{ relation: 'source', at: '/', name: 'home', rule: { of: 3 } }]))).toBe('AUTHORITY_MALFORMED')
  expect(outcome(p.submit(p.owner, [{ relation: 'source', at: '/', name: 'home', rule: {} }]))).toBe('AUTHORITY_MALFORMED')
})

describe('on a page that approves who comes in', () => {
  /** A person with two devices there, on a page here that approves. */
  const approving = (which: 'every' | 'unnamed', unconfirmed = false) => {
    const h = home(), p = here(h), [phone, laptop] = [createLogIdentity(), createLogIdentity()]
    h.ok(h.owner, [grant('acct:dora', 'writer')])
    for (const d of [phone, laptop]) {
      h.join(d, 'dora')
      expect(h.regs().settledJoins.get(d.id)).toBe(false)
      if (!unconfirmed) h.ok(h.owner, [{ relation: 'admit', key: d.id, at: '/', as: { account: 'dora' } }])
    }
    p.ok(p.owner, [ruleStatement(approvedFirst(which))])
    const enters = (d: LogPrincipalIdentity) => [outcome(p.enter(d)), p.regs().joinRequests.has(d.id), p.writes(d)]
    const approve = (d: LogPrincipalIdentity) => { p.ok(p.owner, [{ relation: 'admit', key: d.id, at: '/' }]); expect(p.writes(d)).toBe(false); expect(enters(d)).toEqual(['ok', false, true]) }
    return { h, p, phone, laptop, enters, approve }
  }
  const IN = ['ok', false, true], WAITS = ['ok', true, false]

  it('whoever a source with a right here names is in at once, with each of their devices', () => {
    const { enters, phone, laptop } = approving('unnamed')
    expect([phone, laptop].map(enters)).toEqual([IN, IN])
  })
  it('each device waits where every one is approved', () => {
    const { enters, approve, phone, laptop } = approving('every')
    expect(enters(phone)).toEqual(WAITS)
    approve(phone)
    expect(enters(laptop)).toEqual(WAITS)
  })
  it('on a sign-in\'s word alone they wait once, and their next device doesn\'t', () => {
    const { enters, approve, phone, laptop } = approving('unnamed', true)
    expect(enters(phone)).toEqual(WAITS)
    approve(phone)
    expect(enters(laptop)).toEqual(IN)
  })
  it('whoever waits is in by the seat they showed, unless they lost the right there meanwhile', () => {
    const { h, p, enters, phone } = approving('every'), [ann, ben] = h.people, approve = (d: LogPrincipalIdentity) => outcome(p.submit(p.owner, [{ relation: 'answer_join', key: d.id, yes: true }]))
    for (const d of [phone, ann, ben]) expect(enters(d)).toEqual(WAITS)
    // Nobody is in here by that log yet: whoever waits is reason enough to say what is new
    h.ok(h.owner, [revoke('acct:dora', 'writer')])
    expect(p.news().map(outcome)).toEqual(['ok'])
    expect(p.regs().joinRequests.has(phone.id)).toBe(false)
    expect([approve(phone), p.writes(phone)]).toEqual(['AUTHORITY_MALFORMED', false])
    // It was not about Ann, who is away and need not ask again
    expect([approve(ann), p.writes(ann)]).toEqual(['ok', true])
    // The other log goes on while Ben waits, and more lose the right than a row names
    const many = Array.from({ length: 40 }, () => createLogIdentity())
    h.ok(h.owner, many.flatMap((d): AuthorityAssertion[] => [{ relation: 'admit', key: d.id, at: '/' }, grant(pid(d), 'writer')]))
    for (const d of many) h.ok(h.owner, [revoke(pid(d), 'writer')])
    expect(p.news().map(outcome)).toEqual(['ok'])
    expect([approve(ben), p.writes(ben), p.writes(ann)]).toEqual(['ok', true, true])
    // The source goes, and with it whoever waited by it
    const late = createLogIdentity()
    h.ok(h.owner, [{ relation: 'admit', key: late.id, at: '/' }, grant(pid(late), 'writer')])
    expect(enters(late)).toEqual(WAITS)
    p.ok(p.owner, [{ relation: 'source', at: '/', name: 'home', rule: null }])
    expect(approve(late)).toBe('AUTHORITY_MALFORMED')
    expectReplay(p)
  })
  it('somebody who was removed here stays out in either case', () => {
    for (const which of ['unnamed', 'every'] as const) {
      const { h, p, enters, approve, phone, laptop } = approving(which)
      if (which === 'unnamed') expect(enters(phone)).toEqual(IN)
      else { enters(phone); approve(phone) }
      p.ok(p.owner, [{ relation: 'remove_person', at: '/', who: { seat: ['home', h.regs().seats.get('acct:dora')!.seat] } }])
      expect([phone, laptop].map(enters)).toEqual([['AUTHORITY_SELF_ADMISSION_REJECTED', false, false], ['AUTHORITY_SELF_ADMISSION_REJECTED', false, false]])
    }
  })
})

it('a device that is there on a sign-in\'s word is so here, until somebody confirmed it there', () => {
  const h = home(), p = here(h), [phone, laptop, tablet] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  h.ok(h.owner, [grant('acct:dora', 'writer')])
  for (const d of [phone, laptop, tablet]) h.join(d, 'dora')
  h.ok(h.owner, [{ relation: 'admit', key: tablet.id, at: '/', as: { account: 'dora' } }])
  const words = () => [phone, laptop, tablet].map(d => p.regs().settledJoins.get(d.id))
  for (const d of [phone, laptop, tablet]) expect(outcome(p.enter(d))).toBe('ok')
  expect(words()).toEqual([false, false, undefined])
  // Nobody says it of themselves: the slot is another
  const seat = ownSeat('home', ['writer'], h.there(), phone.id, h.now())!
  expect(p.news()).toEqual([])
  const before = h.regs().audiences.get('writer')!.lost
  h.ok(h.owner, [{ relation: 'admit', key: phone.id, at: '/', as: { account: 'dora' } }])
  expect(h.regs().audiences.get('writer')!.lost).toBe(before)
  // Whoever has both logs says it for the phone, which is away
  expect(p.news().map(outcome)).toEqual(['ok'])
  expect([words(), phone, p.news()].flat()).toEqual([undefined, false, undefined, phone])
  expect(ownSeat('home', ['writer'], h.there(), phone.id, h.now())!.says[0]!.people[0]!.slots).not.toEqual(seat.says[0]!.people[0]!.slots)
  expectReplay(p)
})

/** What one key says of the Home as it is now, or as `there` has it, beside the last root that enough signers signed. */
function earlyWords(h: Home, p: ReturnType<typeof here>) {
  const signers = [phone.id, laptop.id]
  let base = AuthorityTree.of(h.regs()), signedAt = h.now()
  const signs = () => { base.release(); base = AuthorityTree.of(h.regs()); signedAt = h.now() }
  const part = (over: AuthorityTree, rows: readonly ShownRow[], word: unknown) =>
    ({ of: 'home', root: over.root, word, rows, proof: rows.length === 0 ? new Uint8Array() : over.tree.record(t => { for (const path of pathsOf(rows)) t.get(path) }, { neighbours: true }) })
  interface Told { readonly there?: AuthorityTree; readonly at?: number; readonly news?: readonly SeatNews[]; readonly grounds?: EarlyGrounds | null; readonly under?: AuthorityTree; readonly who?: LogPrincipalIdentity; readonly out?: readonly { readonly id: string }[]; readonly place?: LogPrincipalIdentity | null }
  const grounds = (by: Person, at = h.now(), under = base) => earlyGrounds(under, by.id as PrincipalId, signers, at)
  const tells = (by: Person, { there = AuthorityTree.of(h.regs()), at = h.now(), under = base, grounds: by_ = by === passkey ? null : grounds(by, at, under), news, who = h.people[1], out = [phone], place = who }: Told = {}): string[] => {
    const proof = by === passkey, named = out.map(d => d.id), mayTake = proof ? (_: number, keys: readonly string[]) => keys.every(k => named.includes(k)) : by_?.mayTake ?? (() => false)
    const said = vote(by, { log: HOME.log, domain: `votes/${AUTHORITY_DOMAIN}`, over: there.root, through: at, authority: at, ...(proof ? { out: { devices: out.map(d => hexToBytes(d.id)).sort(compareBytes), place: place === null ? null : hexToBytes(place.id) } } : {}) })
    const word = wordValues(HOME.first, HOME.from, AUTHORITY_DOMAIN, [], { vote: said, opens: by_?.opens ?? [] })
    const enough = show('home', HOME, { over: under.tree, rows: [], vote: { through: signedAt, authority: signedAt } }).word
    return (news ?? earlyNews(p.regs(), 'home', there, at, mayTake, proof ? signers : null)).map(({ says, rows }) =>
      outcome(p.submit(who, [...says], Math.max(p.now() + MIN, h.now()), { rows: [...proof ? [] : [part(under, by_?.rows ?? [], enough)], part(there, rows, word)], keys: [] })))
  }
  return { signs, tells, grounds }
}

describe('one key\'s word, before enough signers signed', () => {
  const id = (p: Person) => createLogIdentity({ signingSeed: p.seed }), acct = (p: Person, accountId: string): AuthorityAssertion => ({ relation: 'admit', key: principalOf(p.id), at: '/', as: { account: accountId } })
  /** The Home of Olga: her phone and laptop sign for it, her tablet doesn't. Theo lets people in there. All are on the page by the Home. */
  function olgas() {
    const h = home(), p = here(h), [ann, ben] = h.people
    h.ok(h.owner, [phone, laptop, tablet].map(d => acct(d, 'olga')))
    h.ok(h.owner, [acct(thief, 'theo'), grant('acct:olga', 'owner'), grant('acct:olga', 'writer'), grant('acct:theo', 'admin'), grant('acct:theo', 'writer')])
    const all = [ann, ben, ...[phone, laptop, tablet, thief].map(id)]
    for (const who of all) expect(outcome(p.enter(who))).toBe('ok')
    /** The Home as it would be after this, which it never was. */
    const madeUp = (...says: Told[]) => { const f = h.fork(); expect(outcome(f.submit(h.owner, says))).toBe('ok'); return { there: AuthorityTree.of(f.regs()), at: f.now() } }
    return { h, p, ann, ben, madeUp, ...earlyWords(h, p), in: () => all.map(p.writes) }
  }

  it('puts out whom a device removed that signs nothing, and nobody comes back by an older state', () => {
    const { h, p, ann, tells, signs, in: who } = olgas(), old = ownSeat('home', ['writer'], h.there(), ann.id, h.now())!, before = h.root(old.rows)
    h.ok(h.owner, [revoke(pid(ann), 'writer')])
    expect([tells(tablet), who(), tells(tablet)]).toEqual([['ok'], [false, true, true, true, true, true], []])
    expect(outcome(p.submit(ann, [...old.says], Math.max(p.now() + MIN, h.now()), before))).toBe('AUTHORITY_SOURCE')
    // The next root of enough signers says the same
    signs()
    expect(p.news().filter(r => !r.ok)).toEqual([])
    expect(who()).toEqual([false, true, true, true, true, true])
    h.ok(h.owner, [grant(pid(ann), 'writer')])
    expect([outcome(p.enter(ann)), p.writes(ann)]).toEqual(['ok', true])
    expectReplay(p)
  })

  it('of an administrator puts out nobody who signs there, whatever it says, and enough signers put it right', () => {
    const { h, p, ann, ben, tells, madeUp, in: who } = olgas()
    const lie = madeUp(...[pid(ann), pid(ben), 'acct:olga', 'acct:theo'].map(subject => revoke(subject, 'writer')), revoke('acct:olga', 'owner'), revoke('acct:theo', 'admin'))
    // Told of everybody the page takes what this word may do, and nothing else
    expect(tells(thief, { ...lie, news: earlyNews(p.regs(), 'home', lie.there, lie.at, () => true, null) })).toEqual(['ok'])
    expect(who()).toEqual([false, false, true, true, true, false])
    h.ok(h.owner, [{ relation: 'words', at: '/', name: 'other', may: ['read'] }])
    h.ok(h.owner, [{ relation: 'words', at: '/', name: 'other', may: ['read'] }])
    expect([ann, ben].map(d => outcome(p.enter(d)))).toEqual(['ok', 'ok'])
    expect(who()).toEqual([true, true, true, true, true, false])
    expectReplay(p)
  })

  it('goes no further than its author\'s own person where they let nobody in', () => {
    const { h, p, ann, tells, signs, grounds, madeUp, in: who } = olgas()
    h.ok(h.owner, [revoke('acct:theo', 'admin')])
    signs()
    expect(p.news().every(r => r.ok)).toBe(true)
    const lie = madeUp(revoke(pid(ann), 'writer'), revoke('acct:theo', 'writer'))
    expect([grounds(thief)!.mayTake(h.regs().seats.get(pid(ann))!.seat, [ann.id]), tells(thief, lie)]).toEqual([false, ['ok']])
    expect(who()).toEqual([true, true, true, true, true, false])
  })

  it('lets nobody in and gives nobody longer', () => {
    const { h, p, ann, tells, signs, madeUp } = olgas(), hour = h.now() + 60 * MIN
    // (in the place of the one without an end, which would go on beside it)
    h.ok(h.owner, [revoke(pid(ann), 'writer'), grant(pid(ann), 'writer', PAGE, hour)])
    signs()
    expect(p.news().every(r => r.ok)).toBe(true)
    const lasts = () => [...p.regs().groupMembers.values()].find(m => m.member === pid(ann))?.until
    expect(lasts()).toBe(hour)
    const longer = madeUp(grant(pid(ann), 'writer')), row = { deviceHex: ann.id, ...longer.there.seat('writer', pid(ann), pid(ann), longer.at)! }
    const says: SeatNews = { says: [{ relation: 'seated', source: 'home', audience: 'writer', people: [row] }], rows: [['seats', row.seat], ['audience', 'writer', 'cohorts', String(row.cohort)], ['audience', 'writer', 'lost']].map(path => ({ path, taker: null })) }
    for (const by of [thief, passkey]) tells(by, { ...longer, news: [says] })
    expect(lasts()).toBe(hour)
    h.ok(h.owner, [revoke(pid(ann), 'writer')])
    signs()
    expect([p.news().every(r => r.ok), p.writes(ann)]).toEqual([true, false])
    for (const by of [thief, passkey]) expect(tells(by, { ...longer, at: h.now() + 1, news: [says], who: ann })).toEqual(['AUTHORITY_SOURCE'])
    for (const by of [thief, passkey]) expect(tells(by, { ...longer, at: h.now() + 1, news: [says] })).toEqual(['AUTHORITY_SOURCE'])
    expect(p.writes(ann)).toBe(false)
  })

  it('of a proof puts out also a device that signs, whose word counts for nothing until the next step', () => {
    const { h, p, ann, tells, signs, in: who } = olgas(), by = (...signers: Person[]) => { const seat = ownSeat('home', ['writer'], h.there(), h.people[2].id, h.now())!; return outcome(p.submit(h.people[2], [...seat.says], Math.max(p.now() + MIN, h.now()), h.root(seat.rows, h.now(), 'home', signers))) }
    h.ok(h.owner, [{ relation: 'revoke_device', principalHex: phone.id }, revoke(pid(ann), 'writer')])
    // Another of her devices can't do that by itself
    expect([tells(tablet), who()]).toEqual([['ok'], [false, true, true, true, true, true]])
    expect([tells(passkey), who(), tells(passkey)]).toEqual([['ok'], [false, true, false, true, true, true], []])
    expect(p.regs().sources.get('home')!.barred).toMatchObject({ [phone.id]: { place: null } })
    signs()
    expect([by(phone, service), by(phone, laptop), by(laptop, service)]).toEqual(['AUTHORITY_SOURCE', 'AUTHORITY_SOURCE', 'ok'])
    expectReplay(p)
  })

  /** What `who` shows of their own seat by the state of the Home as it is, with the removal of these beside it. */
  const placeOf = (h: Home, who: LogPrincipalIdentity, gone: readonly Person[], audiences = ['writer']): SeatNews => {
    const { says, rows } = ownSeat('home', audiences, h.there(), who.id, h.now())!
    return { says, rows: [...rows, ...gone.map(d => ({ path: ['registers', `m/revoked/${d.id}`], taker: null }))] }
  }

  it('of a proof gives the place of a device that it bars to one other of the same person, once, and nothing more', () => {
    const { h, p, ann, tells, in: who } = olgas(), [anew, more] = [createLogIdentity(), createLogIdentity()]
    // The phone is in as a writer alone, though as an owner there it could be more
    p.ok(p.owner, [fills('grp:home-owners', 'owner'), grant('grp:home-owners', 'owner')])
    h.ok(h.owner, [...[anew, more].map((d): AuthorityAssertion => ({ relation: 'admit', key: d.id, at: '/', as: { account: 'olga' } })), { relation: 'revoke_device', principalHex: phone.id }])
    const seat = () => placeOf(h, anew, [phone], ['owner', 'writer'])
    // Not by a key that is no proof, nor brought by somebody else, nor for somebody in another seat
    expect(tells(tablet, { news: [seat()], who: anew })).toEqual(['AUTHORITY_SOURCE'])
    expect(tells(passkey, { news: [seat()], who: ann })[0]).not.toBe('ok')
    expect(p.regs().devices.has(anew.id)).toBe(false)
    expect(tells(passkey, { news: [seat()], who: anew })).toEqual(['ok'])
    expect([p.writes(anew), who()]).toEqual([true, [true, true, false, true, true, true]])
    const mine = [...p.regs().groupMembers.values()].filter(m => m.member === pid(anew))
    expect(mine).toMatchObject([{ group: fromSet('home', 'writer'), replaces: phone.id }])
    expect(p.regs().sources.get('home')!.barred[phone.id]).toMatchObject({ place: anew.id })
    // The word is used up, for the same one and for another
    const again = [[anew, seat()], [more, placeOf(h, more, [phone])]] as const
    for (const [d, news] of again) expect(tells(passkey, { news: [news], who: d })[0]).not.toBe('ok')
    // A later word finds the place taken
    h.ok(h.owner, [{ relation: 'words', at: '/', name: 'other', may: ['read'] }])
    expect(tells(passkey, { news: [placeOf(h, more, [phone])], who: more })[0]).not.toBe('ok')
    expect(p.regs().devices.has(more.id)).toBe(false)
    // The next root of enough signers looks at whoever came so, and they still replaced the phone
    h.ok(h.owner, [revoke(pid(ann), 'writer')])
    expect(seatNews(p.regs(), 'home', h.there(), h.now()).length).toBeGreaterThan(0)
    expectReplay(p)
  })

  it('of a proof bars and lets in only whom it names, whatever the state is that it stands for', () => {
    const { h, p, tells, madeUp, in: who } = olgas(), anew = createLogIdentity()
    h.ok(h.owner, [{ relation: 'admit', key: anew.id, at: '/', as: { account: 'olga' } }])
    // A page that lies asks for a word about the phone and shows it the state of a Home without the laptop
    const lie = madeUp(...[phone, laptop].map((d): AuthorityAssertion => ({ relation: 'revoke_device', principalHex: d.id }))), news = [placeOf({ ...h, there: () => lie.there, now: () => lie.at }, anew, [phone, laptop])]
    for (const place of [null, tablet] as const) expect(tells(passkey, { ...lie, news, who: anew, place: place as LogPrincipalIdentity | null })).toEqual(['AUTHORITY_SOURCE'])
    expect([p.regs().devices.has(anew.id), Object.keys(p.regs().sources.get('home')!.barred)]).toEqual([false, []])
    expect(tells(passkey, { ...lie, news, who: anew })).toEqual(['ok'])
    expect(Object.keys(p.regs().sources.get('home')!.barred)).toEqual([phone.id])
    expect([p.writes(anew), who()]).toEqual([true, [true, true, false, true, true, true]])
    expectReplay(p)
  })

  it('of a proof puts out nobody whom it doesn\'t name, though the state has them no more', () => {
    const { p, ann, ben, tells, madeUp, in: who } = olgas(), lie = madeUp({ relation: 'revoke_device', principalHex: phone.id }, ...[ann, ben].map(d => revoke(pid(d), 'writer')))
    // Told of everybody all the same
    const all = earlyNews(p.regs(), 'home', lie.there, lie.at, () => true, [phone.id]).map(n => ({ ...n, says: [] }))
    expect(all.flatMap(n => n.rows).filter(r => r.path[0] === 'seats').length).toBeGreaterThan(1)
    expect(tells(passkey, { ...lie, news: all, place: null })).toEqual(['ok'])
    expect(who()).toEqual([true, true, false, true, true, true])
    expect(tells(passkey, { ...lie, at: lie.at + 1, news: all, out: [phone, ann], place: null })).toEqual(['ok'])
    expect(who()).toEqual([false, true, false, true, true, true])
    expectReplay(p)
  })

  it('of a proof lets the one device in after an approval where the page approves every device', () => {
    const { h, p, tells, in: who } = olgas(), anew = createLogIdentity()
    p.ok(p.owner, [ruleStatement(approvedFirst('every'))])
    h.ok(h.owner, [{ relation: 'admit', key: anew.id, at: '/', as: { account: 'olga' } }, { relation: 'revoke_device', principalHex: phone.id }])
    expect(tells(passkey, { news: [placeOf(h, anew, [phone])], who: anew })).toEqual(['ok'])
    expect([p.writes(anew), p.regs().joinRequests.has(anew.id), who()[2]]).toEqual([false, true, false])
    p.ok(p.owner, [{ relation: 'answer_join', key: anew.id, yes: true }])
    expect(p.writes(anew)).toBe(true)
    expect([...p.regs().groupMembers.values()].filter(m => m.replaces !== undefined)).toMatchObject([{ member: pid(anew), replaces: phone.id }])
    expectReplay(p)
  })

  it('of a proof: whom the phone\'s thief let in by a root the Home never had is out by their name, and comes in by none of the phone\'s', () => {
    const { h, p, tells, madeUp, in: who } = olgas(), theirs = createLogIdentity(), lie = madeUp({ relation: 'admit', key: theirs.id, at: '/' }, grant(pid(theirs), 'writer'))
    const seat = ownSeat('home', ['writer'], lie.there, theirs.id, lie.at)!
    const shown = () => ({ rows: [show('home', HOME, { by: [phone, service], over: lie.there.tree, rows: seat.rows, vote: { through: lie.at, authority: lie.at } })], keys: [] })
    expect(outcome(p.submit(theirs, [...seat.says], Math.max(p.now() + MIN, lie.at), shown()))).toBe('ok')
    expect(p.writes(theirs)).toBe(true)
    h.ok(h.owner, [{ relation: 'revoke_device', principalHex: phone.id }])
    h.ok(h.owner, [{ relation: 'words', at: '/', name: 'other', may: ['read'] }])
    // Nobody saw their name when the passkey was asked, so its word leaves them in
    expect(tells(passkey, { place: null })).toEqual(['ok'])
    expect([p.writes(theirs), who()]).toEqual([true, [true, true, false, true, true, true]])
    h.ok(h.owner, [{ relation: 'words', at: '/', name: 'other', may: ['read'] }])
    expect(tells(passkey, { out: [phone, theirs], place: null })).toEqual(['ok'])
    expect([p.writes(theirs), who()]).toEqual([false, [true, true, false, true, true, true]])
    expect(outcome(p.submit(theirs, [...seat.says], Math.max(p.now() + MIN, h.now()), shown()))).toBe('AUTHORITY_SOURCE')
    // Nor by one that the page holds already
    expect(outcome(p.submit(theirs, [...seat.says], Math.max(p.now() + MIN, h.now()), { rows: [{ ...shown().rows[0]!, word: null }], keys: [] }))).toBe('AUTHORITY_SOURCE')
    expectReplay(p)
  })

  it('is refused where it is older, dated ahead, or hides who signs there', () => {
    const { h, ann, tells, signs, grounds, in: who } = olgas(), under = AuthorityTree.of(h.regs()), then = h.now()
    h.ok(h.owner, [revoke(pid(ann), 'writer')])
    const all = grounds(thief)!, news = [{ says: [], rows: [['seats', h.regs().seats.get(pid(ann))!.seat], ['audience', 'writer', 'lost']].map(path => ({ path, taker: null })) }]
    const without = (d: Person) => ({ ...all, opens: all.opens.filter(o => Buffer.compare(o.device, d.by) !== 0) })
    for (const wrong of [phone, laptop, thief]) expect([wrong.id, tells(thief, { grounds: without(wrong) })]).toEqual([wrong.id, ['AUTHORITY_SOURCE']])
    expect([tells(thief, { at: then - 1, news }), tells(thief, { at: h.now() + 20 * MIN, news }), tells(service, { grounds: all, news })]).toEqual(Array(3).fill(['AUTHORITY_SOURCE']))
    // Beside a root that isn't the newest one the page knows
    expect(tells(thief, { under, at: then, news })).toEqual(['AUTHORITY_SOURCE'])
    signs()
    expect([tells(thief, { news }), who()[0]]).toEqual([['AUTHORITY_SOURCE'], true])
  })
})

/** A page follows a log through anything that happens there and here; after each time somebody brought what is new, exactly those are in whom the other log has in then. */
it.each(Array.from({ length: 24 }, (_, i) => i))('a page and the log it goes by, at random (%i)', seed => {
  let x = seed * 7919 + 1
  const roll = (n: number) => { x = (x * 1103515245 + 12345) & 0x7fffffff; return (x >> 8) % n }
  const h = home(), p = here(h, seed % 2 === 0 ? {} : { age: 9 * MIN }), group = 'grp:band'
  h.ok(h.owner, [grant(group, 'writer')])
  const accounts = ['x', 'y'], devices: LogPrincipalIdentity[] = [...h.people]
  h.ok(h.owner, accounts.map(a => grant(`acct:${a}`, 'reader')))
  for (const a of accounts) for (let i = 0; i < 2; i++) { const d = createLogIdentity(); h.join(d, a); devices.push(d) }
  const who = () => { const n = roll(devices.length + accounts.length); return n < devices.length ? pid(devices[n]!) : `acct:${accounts[n - devices.length]}` }
  const removedHere = new Set<number>(), early = earlyWords(h, p)
  h.ok(h.owner, [phone, laptop, thief].map((d): AuthorityAssertion => ({ relation: 'admit', key: principalOf(d.id), at: '/' })))
  h.ok(h.owner, [grant(`pid:${phone.id}`, 'reader'), grant(`pid:${laptop.id}`, 'reader'), grant(`pid:${thief.id}`, 'admin')])
  early.signs()
  for (let step = 0; step < 24; step++) {
    const d = devices[roll(devices.length)]!, kind = roll(9)
    if (kind < 2) h.submit(h.owner, [grant(who(), 'writer', PAGE, roll(2) === 0 ? undefined : h.now() + (2 + roll(12)) * MIN)])
    else if (kind === 2) h.submit(h.owner, [revoke(who(), 'writer')])
    else if (kind === 3) h.submit(h.owner, [member(group, who(), roll(2) === 0 ? undefined : h.now() + (2 + roll(12)) * MIN)])
    else if (kind === 4) h.submit(h.owner, [{ relation: 'group_member', at: '/', group, member: who(), remove: true }])
    else if (kind === 5 && roll(3) === 0) h.submit(h.owner, [{ relation: 'revoke_device', principalHex: d.id }])
    else if (kind === 6 && roll(4) === 0) { if (p.submit(p.owner, [{ relation: 'revoke_device', principalHex: d.id }]).ok) removedHere.add(devices.indexOf(d)) }
    else if (p.enter(d)?.ok === true) early.signs()
    if (roll(3) !== 0) continue
    // Of one key first, sometimes, and then of enough signers: either leaves nobody in who lost it
    const byOne = roll(2) === 0
    if (byOne) expect(early.tells(thief, { who: p.owner }).filter(r => r !== 'ok')).toEqual([])
    else {
      expect(p.news().map(res => (res.ok ? 'ok' : `${res.code}: ${res.reason}`)).filter(r => r !== 'ok')).toEqual([])
      expect(seatNews(p.regs(), 'home', h.there(), h.now())).toEqual([])
      early.signs()
    }
    const at = Math.max(h.now(), p.now())
    for (const [i, device] of devices.entries()) {
      const stands = can(h.state(), pid(device), 'write', PAGE, at), in_ = p.regs().devices.has(device.id) && can(p.state(), pid(device), 'write', PAGE, at)
      // Whoever is in here has it there. Whoever came in and still has it there without a break stays (they may have been out in between, and not have come again)
      if (in_) expect([i, stands]).toEqual([i, true])
      if (removedHere.has(i)) expect(in_).toBe(false)
    }
  }
  expectReplay(p)
  // From a checkpoint the page is the same
  const again = AuthorityRegisters.fromRecord(p.regs().toRecord())
  expect(authorityRegistersDigest(again)).toBe(authorityRegistersDigest(p.regs()))
  expect(p.now()).toBeGreaterThan(START)
})
