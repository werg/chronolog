/**
 * Who may do what under a log's registers: their rows for the module of rights (`@chronolog/authority/rights`), and what the fold, the service and programs ask of it. What
 * follows from them the module alone says. Here people, words and places get the names that a log has for them.
 */
import {
  accountSubject, ALL_JOINED, ANYONE, conditionOrder, isAtOrBelow, isSomebody, keyringSubject, kindOf, nameAt, narrowingsOf, NEVER, orgSubject, PAGE, placeOfNamed, sealed, SIGNED_IN, subjectKind, targetKind, targetName, topicTarget, UNNAMED, wayTo,
  type Condition, type Held, type OnlyLines, type Place, type PowerRow, type RowId, type RuleRow,
} from '@chronolog/authority'
import {
  EVERY, GONE, holdsAt, keyParty, NO_ROW, NOT_HELD, ORG, partyKey, personParty, placeKey, placeOf, powerKey, Rights, rulesKey, setParty, topicKey, type Fact, type Party, type PartyRow,
  type RightsRefusal, type Subject, type Via,
} from '@chronolog/authority/rights'
import type { PrincipalId } from '@chronolog/canonical'
import { isCircle, PROGRAM_WORD } from '@chronolog/protocol'
import { heldAs, placesOfName, type Taken } from './authority-acts.js'
import { deviceSubjectOf, principalOfSubject } from './authority-values.js'
import { capOf, inviteSet, nameOf, partyOf, personIn, placeNamed, powerRow, RegisterRows, rowsOf, SETS, targetAt, withPower, wordOf } from './authority-rows.js'
import { domainPrivacyAt, memberIndex, type AuthorityRegisters } from './authority-registers.js'
import type { Gives } from './authority-seats.js'
import type { AuthorityGenesis } from './authority-statements.js'
import { keysChanged } from './layered-map.js'

// ---- who may ----

/** A key that has not joined, as it acts in one entry: signed in as somebody, or as nobody. */
interface Guest {
  readonly device: string
  readonly subject: Subject
  /** Its join would wait for approval: until then nothing of what its account has, and of the page only `read` of what everybody has there. What names the key itself is an admitter's own decision. */
  readonly waits?: { /** The key itself and the sets that name it, or nothing. */ readonly own: readonly string[]; /** Sets that it is in like others. */ readonly everybody: readonly string[] }
}
/** An entry names the powers that its author goes by (the note `by`): of them it has what it has, and of no other. */
interface Limited { readonly device: string; readonly powers: readonly RowId[] }
/** Whom a log lets do what: its registers, and their rows. */
export interface AuthorityState { readonly genesis: AuthorityGenesis; readonly regs: AuthorityRegisters; readonly rows: RegisterRows; readonly rights: Rights; readonly guest?: Guest; readonly by?: Limited }

const STATES = new WeakMap<RegisterRows, AuthorityState>()
/** One for each state of the registers: an entry clones them. */
export function authorityStateOf(genesis: AuthorityGenesis, regs: AuthorityRegisters): AuthorityState {
  const rows = rowsOf(genesis, regs)
  let state = STATES.get(rows)
  if (state === undefined) STATES.set(rows, state = { genesis, regs, rows, rights: new Rights(rows) })
  return state
}

/** The state as a key acts in that goes by these powers alone. Without any it goes by all that it has. */
export const goingBy = (state: AuthorityState, device: string, powers: readonly RowId[]): AuthorityState => (powers.length === 0 ? state : { ...state, by: { device, powers } })

/** What a member of a circle may do with its key: read, seal to it, and start and hand on the next. */
const CIRCLE_CAPS = ['courier', 'read', 'write']
/** The circle whose key `keys:<circle>` names, or null. */
const circleAt = (target: string): string | null => (target.startsWith('keys:') && isCircle(targetName(target)) ? targetName(target) : null)
const subjectOf = ({ guest }: AuthorityState, principal: string): Subject => (guest?.device === principal ? guest.subject : partyOf(principal))
/** The powers that an entry of theirs goes by; none: all. */
const byOf = ({ by }: AuthorityState, principal: string): readonly RowId[] => (by?.device === principal ? by.powers : [])
/** Whom a question about somebody is about, each with the powers that count: one, but where somebody waits to come in. */
function askedOf(state: AuthorityState, principal: string, cap: string): readonly (readonly [who: Subject, by: readonly RowId[]])[] {
  const by = byOf(state, principal), waits = state.guest?.device === principal ? state.guest.waits : undefined, { regs } = state
  if (waits === undefined) return [[subjectOf(state, principal), by]]
  const some = (who: Party, names: readonly string[], counts: (p: PowerRow) => boolean): readonly (readonly [Subject, readonly RowId[]])[] => {
    const ids = names.flatMap(name => regs.powersOf(name)).filter(p => counts(p) && (by.length === 0 || by.includes(p.id))).map(p => p.id)
    return ids.length === 0 ? [] : [[who, ids]]
  }
  return [...some(partyOf(principal), waits.own, () => true), ...waits.everybody.flatMap(set => some(partyOf(set), [set], p => p.at !== '/' || cap === 'read'))]
}
/** Whom a key acts as: the person whose it is, or itself. Null: it was removed or banned, or they were. */
export const actsAs = ({ regs, guest }: AuthorityState, subject: string): string | null => actsFor(regs, subject, guest?.device === subject && typeof guest.subject !== 'string')
/** `bare`: as a key that acts for nobody. */
export function actsFor(regs: AuthorityRegisters, subject: string, bare = false): string | null {
  const out = (s: string): boolean => regs.banned.has(s) || (s.startsWith('acct:') ? regs.removedPeople.has(s.slice(5)) : regs.revoked.has(principalOfSubject(s)))
  if (!isSomebody(subject)) return subject
  if (out(subject)) return null
  const account = subject.startsWith('pid:') ? (bare ? undefined : regs.accounts.get(principalOfSubject(subject))) : undefined
  return account === undefined ? subject : out(accountSubject(account)) ? null : accountSubject(account)
}
/** Who answers for an agent: null while nobody does, undefined for whoever is none. */
export function bossOf(state: AuthorityState, subject: string): string | null | undefined {
  const who = actsAs(state, subject)
  return who?.startsWith('acct:') === true ? state.regs.agents.get(who.slice(5))?.person : undefined
}
/** The person for whom a key or an agent was lent what it has: who answers for it, or whose a key is that a loan made. */
const personBehind = (state: AuthorityState, subject: string): string | null | undefined =>
  bossOf(state, subject) ?? (subject.startsWith('pid:') ? state.regs.deputies.get(principalOfSubject(subject))?.account : undefined)
/** The private domains whose content a key group opens. */
function domainsOf(regs: AuthorityRegisters, group: string): string[] {
  return [...regs.domainPrivacy.keys()].filter(domain => { const content = domainPrivacyAt(regs, domain, regs.timeMs)?.content; return content !== undefined && content !== 'public' && content.group === group })
}

/** Until when `principal` holds `cap` on `target` (`NEVER`: no end), or `NOT_HELD`. `reads`: the kinds of narrowings that whoever asks reads (`Power.only`). Without them what is narrowed counts for nothing, as in all that the log judges. */
export function rightUntil(state: AuthorityState, principal: string, cap: string, target: string, reads: readonly string[] = []): number {
  const word = wordOf(cap), circle = circleAt(target)
  // Nothing but its own list counts for a circle, and `read` on the page: whoever governs the page is not in it by that
  if (circle !== null) return CIRCLE_CAPS.includes(cap) && inCircleOf(state, circle, principal) ? rightUntil(state, principal, 'read', PAGE) : NOT_HELD
  if (targetKind(target) === null) return NOT_HELD
  const place = placeOf(target), own = askedOf(state, principal, cap).reduce((until, [who, by]) => Math.max(until, state.rights.until(who, word, place, by, reads)), NOT_HELD)
  if (cap !== 'read' || targetKind(target) !== 'keys') return own
  // A key group opens all of its domains: who was lent these, and has no power over the group itself, has its key by all of them or not at all
  const person = personBehind(state, principal), domains = person == null ? [] : domainsOf(state.regs, targetName(target))
  return person == null || domains.length === 0 ? own
    : Math.max(own, domains.reduce((until, d) => Math.min(until, rightUntil(state, principal, cap, topicTarget(d))), rightUntil(state, accountSubject(person), cap, target)))
}
/** By which lines of powers somebody may do this there at a time, in the order in which they are used (`Rights.via`). None where they only may by a rule, or not at all. */
export function viaOf(state: AuthorityState, principal: string, cap: string, target: string, at: number, reads: readonly string[] = []): readonly Via[] {
  const word = wordOf(cap)
  return circleAt(target) !== null || targetKind(target) === null ? [] : askedOf(state, principal, cap).flatMap(([who, by]) => state.rights.via(who, word, placeOf(target), at, by, reads))
}
/** Whether a line has no other conditions than these. Uses are the same only if they are counted under the same id, which no statement says. */
export const keepsTo = (line: Via, only: readonly Condition[]): boolean => line.only.every(c => only.some(o => conditionOrder(c, o) === 0))
/** The narrowings of each line by which somebody may do this there: what they may mean by it is for whoever reads these kinds to say. No line: they may not. */
export function onlyOf(state: AuthorityState, principal: string, cap: string, target: string, at: number, reads: readonly string[]): OnlyLines {
  const lines = viaOf(state, principal, cap, target, at, reads).map(({ only }) => narrowingsOf(only))
  // What is no line's, like being in a circle or a rule that gives it, narrows nothing
  return lines.some(only => only.length === 0) || !can(state, principal, cap, target, at) ? lines : [[], ...lines]
}
/** Whether a key is in a circle: by itself, and an agent's only where its person is in it too. */
function inCircleOf(state: AuthorityState, circle: string, principal: string): boolean {
  const members = state.regs.circles.get(circle), boss = bossOf(state, principal)
  return principal.startsWith('pid:') && members?.has(principalOfSubject(principal)) === true && (boss === undefined || (boss !== null && [...members.keys()].some(m => actsAs(state, deviceSubjectOf(m)) === accountSubject(boss))))
}
/**
 * Until when `principal` may do what a statement takes (`Taken` of `authority-acts.ts`), by the rules in `met`, and which others that takes: `Rights.may`. `acts` are the
 * names that it is done under: who changes `registry:x` changes the registry, so a rule about either is asked. `from`: whose people are to be asked first.
 * `proposed`: it is only to be proposed, so a rule that they meet by using a word is asked too. `line`: by this line of theirs alone (`Via.links`).
 */
export function mayTake(
  state: AuthorityState, principal: string, { word, target, acts }: { readonly word: string; readonly target: string; readonly acts: readonly string[] }, at: number, met: readonly RowId[], from?: Place, proposed = false, line?: readonly RowId[],
): { readonly until: number; readonly asks: readonly RowId[] } {
  // Who waits to come in has less than their rows say (`askedOf`), and nobody's agreement gives them more
  if (state.guest?.device === principal && state.guest.waits !== undefined && rightUntil(state, principal, word, target) === NOT_HELD) return { until: NOT_HELD, asks: [] }
  return state.rights.may(subjectOf(state, principal), wordOf(word), placeOf(target), at, met, from, actWords(acts), proposed, byOf(state, principal), line)
}
/** The numbers of these acts. One with a name of its own (`registry:x`) goes by what is said of its kind, too. */
const actWords = (acts: readonly string[]): readonly number[] =>
  [...new Set(acts.flatMap(act => (act.includes(':') ? [act.slice(0, act.indexOf(':')), act] : [act])))].map(act => wordOf(`act:${act}`))

const rulesOf = ({ regs, rights }: AuthorityState, word: string, acts: readonly string[], place: string, given?: string): readonly RuleRow[] =>
  (regs.rules.size === 0 ? [] : rights.asks(wordOf(word), place, actWords(acts), given).flatMap(id => regs.rules.get(id) ?? []))
/** The rules that whoever does what a statement takes has to meet, by a power given there: from `/` down, and then by id. Among them is each without ways (`sealed`), which nobody meets. */
export const rulesFor = (state: AuthorityState, { word, target, acts }: Taken): readonly RuleRow[] => rulesOf(state, word, acts, placeOf(target))
/** The same for `held`, a word or the name of an act, at a place. `given`: where the first power was given of the line that it is done by, a place on the way; without it there itself. */
export function rulesAsked(state: AuthorityState, held: Held, at: Place, given: Place = at): readonly RuleRow[] {
  const { word, acts } = heldAs(held, at)
  return rulesOf(state, word, acts, placeKey(at), placeKey(given))
}
/** Whether a rule without ways holds back another program for `name`: a topic, or one like `account/*` that stands for many, of which one is enough. */
export const isBindSealed = (state: AuthorityState, name: string): boolean =>
  placesOfName(state.regs, name).some(at => rulesFor(state, { word: 'bind', target: topicTarget(at), acts: ['rebind'] }).some(sealed))

export const can = (state: AuthorityState, principal: string, cap: string, target: string, at: number, reads: readonly string[] = []): boolean => { const until = rightUntil(state, principal, cap, target, reads); return until !== NOT_HELD && at <= until }

const KNOWN = new WeakMap<AuthorityRegisters, ReadonlySet<string>>()
/** The words of programs that the log has heard of: a binding declares them, or a role or a power names them. */
export function wordsKnown(regs: AuthorityRegisters): ReadonlySet<string> {
  let known = KNOWN.get(regs)
  if (known === undefined) {
    KNOWN.set(regs, known = new Set([
      ...[...regs.bindings.values()].flatMap(({ words }) => Object.keys(words ?? {})), ...[...regs.words.values(), ...regs.powers.values()].flatMap(({ may }) => may),
    ].filter(word => PROGRAM_WORD.test(word))))
  }
  return known
}
const SOME_LEFT_OUT = new WeakMap<AuthorityRegisters, boolean>()
/** Whether a power with `*` leaves out a word of a program. Whoever has the others by it has not `EVERY`. */
function leavesOut(regs: AuthorityRegisters): boolean {
  let some = SOME_LEFT_OUT.get(regs)
  if (some === undefined) SOME_LEFT_OUT.set(regs, some = [...regs.powers.values()].some(({ except }) => except?.some(word => PROGRAM_WORD.test(word)) === true))
  return some
}

/** Every word that `principal` has on `target` at `at`, sorted. Of the words that somebody has by `*` those that the log has heard of (`wordsKnown`), also where nobody has them by their name: whoever goes by the list comes to what `can` says. */
export function capsOf(state: AuthorityState, principal: string, target: string, at: number): readonly string[] {
  if (circleAt(target) !== null) return CIRCLE_CAPS.filter(cap => can(state, principal, cap, target, at))
  if (targetKind(target) === null) return []
  const words = state.rights.words(subjectOf(state, principal), placeOf(target), byOf(state, principal)), plain = state.guest?.device !== principal && targetKind(target) !== 'keys'
  const caps = new Set([...words].filter(([word, until]) => word !== EVERY && (!plain || at <= until)).map(([word]) => capOf(word)))
  const by = words.has(EVERY) || leavesOut(state.regs) ? [...wordsKnown(state.regs)].filter(cap => !caps.has(cap) && can(state, principal, cap, target, at)) : []
  return [...(plain ? caps : [...caps.add('read')].filter(cap => can(state, principal, cap, target, at))), ...by].sort()
}

/** Until when `principal` holds `cap` on `domain` or on something in it (without `domain`: anywhere), or `NOT_HELD`. For whoever can't see which topic an entry is for: the fold, which can, asks for that topic. */
export function withinUntil(state: AuthorityState, principal: string, cap: string, domain?: string): number {
  const word = wordOf(cap)
  const { regs } = state, there = state.rights.given(subjectOf(state, principal), word, byOf(state, principal)).map(s => targetAt(s.place)).filter(t => domain === undefined || (targetKind(t) === 'topic' && regs.domainOf(targetName(t)) === domain))
  return Math.max(...[...new Set([domain === undefined ? PAGE : topicTarget(domain), ...there])].map(target => rightUntil(state, principal, cap, target)))
}
export const holdsWithin = (state: AuthorityState, principal: string, cap: string, at: number, domain?: string): boolean => { const until = withinUntil(state, principal, cap, domain); return until !== NOT_HELD && at <= until }

/**
 * `[set, until]` of all that somebody is in themselves: whoever they are, the groups that they were put into, and the sets that nobody lists. Whoever was let in at a place, by
 * an admission that stays or by what they were given there, is in `@joined` of it (`@joined`, `@joined@games`).
 */
export function cohortsOf(state: AuthorityState, subject: string): readonly (readonly [string, number])[] {
  const who = actsAs(state, subject), { regs } = state
  if (who === null) return []
  const own = (memberIndex(regs).memberOf.get(who) ?? []).map(([set, until]) => [set, until] as const), kind = subjectKind(who), scope = kind === 'device' ? regs.keyringScopes.get(principalOfSubject(who)) : undefined
  const given = isSomebody(who) ? regs.powersOf(who).filter(p => p.from === undefined) : [], joined = new Map<Place, number>()
  if (isSomebody(who)) for (const [place, tie] of state.rows.rowOf(partyOf(who)).in) if (tie === null) joined.set(placeNamed(place), NEVER)
  for (const { at, until = NEVER } of given) joined.set(at, Math.max(until, joined.get(at) ?? NOT_HELD))
  return [
    [who, NEVER], ...(kind === 'account' ? [[SIGNED_IN, NEVER] as const, ...(regs.joinGroups.get(who.slice(5)) ?? []).map(g => [orgSubject(g), NEVER] as const)] : []),
    ...(who === SIGNED_IN || ((kind === 'account' || joined.has('/')) && !given.some(({ at }) => at === '/')) ? [[UNNAMED, NEVER] as const] : []),
    ...(scope === undefined ? [] : [[keyringSubject(scope), NEVER] as const]), ...[...joined].map(([at, until]) => [nameAt(ALL_JOINED, at), until] as const),
    ...own, ...(kind !== 'group' && who !== ANYONE ? [[ANYONE, NEVER] as const] : []),
  ]
}
/** Whom `principal` acts as at `at`, and every set they are in. */
export function subjectsOf(state: AuthorityState, principal: string, at: number): readonly string[] {
  const who = actsAs(state, principal)
  return who === null ? [] : [who, ...[...state.rights.sets(subjectOf(state, principal))].filter(([, until]) => at <= until).flatMap(([set]) => SETS.name(set) ?? [])]
}
/** Who may do this at `at`, by the subject each has: people, keys that act for nobody, and sets that nobody lists. */
export function holdersOf(state: AuthorityState, cap: string, target: string, at: number): readonly string[] {
  const word = wordOf(cap), circle = circleAt(target)
  if (circle !== null) return [...state.regs.circles.get(circle)?.keys() ?? []].map(deviceSubjectOf).filter(who => can(state, who, cap, target, at)).sort()
  return [...state.rights.holders(word, placeOf(target), at).keys()].map(nameOf).sort()
}

/** Rows with one power more, by what that gives: for cohorts of those who were given the same. */
const GIVING = new WeakMap<RegisterRows, Map<string, Rights>>()
const GIVEN_ID: RowId = 'e'.repeat(64), NOBODY = setParty(0)
/**
 * Until when whoever is in `cohort` has every one of `words` on `target` through it, or `NOT_HELD`. What was lent counts for none. A cohort is a set of people, those who were
 * let in at a place (`@joined@games`), or whoever has a power that gives this, without an end and being in at its place.
 */
export function cohortUntil(state: AuthorityState, cohort: string | Gives, words: readonly string[], target: string): number {
  if (words.length === 0 || targetKind(target) === null) return NOT_HELD
  const { regs, rows } = state, place = placeOf(target)
  const all = (rights: Rights, who: Subject, by: readonly RowId[]): number =>
    words.reduce((until, cap) => Math.min(until, rights.until(who, wordOf(cap), place, by)), NEVER)
  if (typeof cohort !== 'string') {
    let some = GIVING.get(rows)
    if (some === undefined) GIVING.set(rows, some = new Map<string, Rights>())
    const { may, at, except, laws } = cohort, key = JSON.stringify([may, at, except, laws])
    let rights = some.get(key)
    if (rights === undefined) some.set(key, rights = new Rights(withPower(rows, GIVEN_ID, powerRow(regs, { ...cohort, who: ANYONE }, NOBODY))))
    return all(rights, { party: NOBODY, row: { ...NO_ROW, in: [[placeKey(at), null]], may: [GIVEN_ID] } }, [GIVEN_ID])
  }
  const joined = cohort === ALL_JOINED || cohort.startsWith(`${ALL_JOINED}@`) ? placeIn(cohort) : null, set = joined === null ? cohort : ALL_JOINED, who = partyOf(set)
  const names = new Set([set, ...[...state.rights.sets(who).keys()].flatMap(n => SETS.name(n) ?? [])])
  const counts = (p: PowerRow): boolean => p.from === undefined && (joined === null || (p.who === ALL_JOINED && isAtOrBelow(p.at, joined))) && (p.who !== UNNAMED || p.at === '/')
  const by = [...names].flatMap(name => regs.powersOf(name)).filter(counts).map(p => p.id)
  return by.length === 0 ? NOT_HELD : all(state.rights, who, by)
}
/** Where whoever is in `@joined` or `@joined@<place>` was let in. */
const placeIn = (joined: string): Place => (joined === ALL_JOINED ? '/' : placeOfNamed(joined.slice(1)).at)

/** The state as a key that has not joined acts in, signed in as `account` (null: as nobody). `groups`: which organizations its account is in now, as the sign-in says. */
export function guestState(state: AuthorityState, device: string, account: string | null, groups?: readonly string[]): AuthorityState {
  if (account === null) return state
  const { rows, regs } = state, party = personParty(account), gone = regs.revoked.has(principalOfSubject(device)) || regs.banned.has(device), row = rows.rowOf(party)
  const orgs = new Set((regs.joinGroups.get(account) ?? []).map(g => SETS.of(orgSubject(g))))
  const as: PartyRow = { ...row, flags: gone ? row.flags | GONE : row.flags, sets: groups === undefined ? row.sets : [...row.sets.filter(([set]) => !orgs.has(set)), ...groups.map(g => [SETS.of(orgSubject(g)), NEVER] as const)] }
  return { ...state, guest: { device, subject: gone || groups !== undefined ? { party, row: as } : party } }
}
/** The same where its join would wait for approval: the standing of a guest. */
export function waitingState(state: AuthorityState, device: string, account: string | null, groups?: readonly string[]): AuthorityState {
  const signedIn = guestState(state, device, account, groups), subject = subjectOf(signedIn, device)
  if (actsAs(state, device) === null || (account !== null && actsAs(state, accountSubject(account)) === null)) return { ...signedIn, guest: { device, subject, waits: { own: [], everybody: [] } } }
  const everybody = [ANYONE, ...(account === null ? [] : [SIGNED_IN, UNNAMED, ...(groups ?? state.regs.joinGroups.get(account) ?? []).map(orgSubject)])]
  const own = account !== null ? [] : [device, ...[...state.rights.sets(partyOf(device)).keys()].flatMap(n => SETS.name(n) ?? []).filter(set => ![ANYONE, SIGNED_IN, UNNAMED, ALL_JOINED].includes(set))]
  return { ...signedIn, guest: { device, subject, waits: { own, everybody } } }
}
/** Whether the log names somebody: they were given `read` somewhere, themselves or in a set that doesn't take in everybody. */
export const namesSubject = (state: AuthorityState, principal: string, at: number): boolean => state.rights.named(subjectOf(state, principal), at, byOf(state, principal))

const NARROWED = new WeakMap<AuthorityRegisters, readonly string[]>()
/** Every kind of condition that a power here has. */
export function narrowedIn(regs: AuthorityRegisters): readonly string[] {
  let known = NARROWED.get(regs)
  if (known === undefined) NARROWED.set(regs, known = [...new Set([...regs.powers.values()].flatMap(({ only = [] }) => only.map(kindOf)))])
  return known
}
/** So many lines that end in one power are kept apart (`MAX_LINES` of the rights module). */
const MAX_LINES = 64
const NOBODY_PERSON: Party = `\x02${'\0'.repeat(32)}`, NOBODY_KEY: Party = `\x03${'\0'.repeat(32)}`
const TOPIC_OWNERS = new WeakMap<RegisterRows, ReadonlySet<Party>>()
function topicOwners(rows: RegisterRows): ReadonlySet<Party> {
  let owners = TOPIC_OWNERS.get(rows)
  if (owners === undefined) {
    const found = new Set<Party>()
    for (const { from: { owner } } of rows.topics.values()) if (owner !== undefined) found.add(owner)
    TOPIC_OWNERS.set(rows, owners = found)
  }
  return owners
}
/** A person or key that has no row of its own and owns no topic has the same rights as any other such one, so `Rights` caches them together. */
function canonicalUnknown(rows: RegisterRows, who: Subject): Subject {
  if (typeof who !== 'string' || (who[0] !== '\x02' && who[0] !== '\x03') || rows.who.has(who)) return who
  const owners = topicOwners(rows), nobody = who[0] === '\x02' ? NOBODY_PERSON : NOBODY_KEY
  if (owners.has(who) || rows.who.has(nobody) || owners.has(nobody)) return who
  return nobody
}

/**
 * The first thing that somebody has at `at` and that `has` doesn't, or null: wherever they were given something, and where something is kept back below that. What they have only
 * under conditions `has` is asked about with those of the line (`only`), which are none for what they have in full.
 */
export function lacksOf(state: AuthorityState, subject: string, at: number, has: (cap: string, target: string, only: readonly Condition[]) => boolean): { readonly cap: string; readonly target: string } | null {
  const { rights, rows } = state, who = canonicalUnknown(rows, isSomebody(subject) ? subjectOf(state, subject) : setParty(SETS.of(subject))), seen = new Set<string>(), kinds = narrowedIn(state.regs)
  for (const [cap, word] of [...rows.words].map(word => [capOf(word), word] as const).sort(([a], [b]) => (a < b ? -1 : 1))) {
    const given = new Set(rights.given(who, word, [], kinds).map(s => s.place))
    if (given.size === 0) continue
    for (const place of new Set([...given, ...rows.list('\x02')])) {
      const target = targetAt(place), key = `${cap} ${place}`
      // (of a key group of a topic nobody is asked: no target is it)
      if (targetKind(target) === null) continue
      if (seen.has(key)) continue
      seen.add(key)
      const inFull = holdsAt(rights.until(who, word, place), at)
      const via = inFull || kinds.length === 0 || !wayTo(place).some(above => given.has(above)) ? [] : rights.via(who, word, place, at, [], kinds)
      // (where there are as many lines of one power as are kept apart, some may be missing, and nobody is known to have all of it)
      if (via.some(({ id }) => via.filter(line => line.id === id).length >= MAX_LINES)) return { cap, target }
      const lines: readonly (readonly Condition[])[] = inFull ? [[]] : via.map(({ only }) => only)
      if (!lines.every(only => has(cap, target, only))) return { cap, target }
    }
  }
  return null
}

// ---- changes ----

/** What an entry shows of somebody (`Fact` of `@chronolog/authority/rights`), by the names that the log has. */
export type Evidence =
  | { readonly kind: 'vouched' | 'asked'; readonly device: PrincipalId; readonly account: string }
  /** A person signs that they answer for an agent from now on, and were asked to: the rows don't say that. */
  | { readonly kind: 'answers'; readonly agent: string; readonly person: string }
  | { readonly kind: 'in'; readonly subject: string; readonly set: string }
  | { readonly kind: 'invited'; readonly subject: string; readonly inviteId: string }

export interface Refused { readonly why: RightsRefusal['why']; /** By the name that the log has for them; null where it is about nobody. */ readonly who: string | null; readonly cap: string; readonly target: string }
/** `refused`: nobody's agreement would let its author make the change. Else `asks`, the rules that have to be met besides those that are, and `used`, the powers that it is done by (`Judged` of `@chronolog/authority/rights`). */
export interface ChangeJudged { readonly refused: Refused | null; readonly asks: readonly RowId[]; readonly used: readonly RowId[] }
/**
 * Whether what an entry makes of the registers is its author's to do: who has what afterwards that they hadn't, or hasn't any more. `same`: nobody. `met`: the rules that
 * enough have agreed by, to all of it. `from`: the place whose people are to be asked first. `proposed`: as in `mayTake`.
 * `goesBy`: the powers that the entry names, and its author goes by no other.
 */
export function judgeChange(
  genesis: AuthorityGenesis, regs: AuthorityRegisters, next: AuthorityRegisters,
  by: { readonly author: PrincipalId; readonly along: readonly PrincipalId[]; readonly at: number; readonly evidence: readonly Evidence[]; readonly met: readonly RowId[]; readonly from?: Place; readonly proposed?: boolean; readonly goesBy?: readonly RowId[] },
): ChangeJudged | 'same' {
  const was = rowsOf(genesis, regs), is = rowsOf(genesis, next), written: RuleRow[] = [], ended: RuleRow[] = []
  for (const id of keysChanged(regs.rules, next.rules)) {
    const [old, now] = [regs.rules.get(id), next.rules.get(id)]
    if (old === undefined && now !== undefined) written.push(now)
    if (old !== undefined && now === undefined) ended.push(old)
  }
  // By the clock of the entry on both sides: that an invitation ended is nobody's act. And whom a rule names is part of it: who writes or ends one is judged for the
  // rule, and not as if they had put each of its people into a set or taken them out. So these are in their sets on both sides
  const rows = by.at === was.atMs && written.length === 0 ? was : new RegisterRows(genesis, regs, by.at, was, written), after = ended.length === 0 ? is : new RegisterRows(genesis, next, is.atMs, is, ended)
  const edits: [string, string | undefined][] = []
  for (const table of ['who', 'powers', 'rules', 'topics'] as const) for (const key of new Set<string>([...keysChanged<string>(was[table], is[table]), ...keysChanged<string>(was[table], rows[table]), ...keysChanged<string>(is[table], after[table])])) {
    const had = rows[table].get(key)?.text, has = after[table].get(key)?.text
    // A group or an organization that nobody is in any more keeps its name
    if (had !== has && !(has === undefined && table === 'who' && isNameAlone(key, rows.rowOf(key)))) edits.push([{ who: partyKey, powers: powerKey, rules: rulesKey, topics: topicKey }[table](key), has])
  }
  edits.sort(([a], [b]) => (a < b ? -1 : 1))
  if (edits.length === 0) return 'same'
  const facts = by.evidence.flatMap((e): Fact[] =>
    e.kind === 'in' ? [['shown', partyOf(e.subject), SETS.of(e.set)]]
      : e.kind === 'invited' ? [['shown', partyOf(e.subject), SETS.of(inviteSet(e.inviteId))]]
        : [e.kind === 'answers' ? [e.kind, personIn(e.agent), personIn(e.person)] : [e.kind, keyParty(e.device).slice(1), personIn(e.account)]])
  const { refused, asks, used } = new Rights(rows).gained({
    author: keyParty(by.author).slice(1), by: by.goesBy ?? [], along: by.along.map(id => keyParty(id).slice(1)), at: by.at, facts, edits, met: by.met, proposed: by.proposed === true, ...(by.from === undefined ? {} : { from: by.from }),
  })
  return {
    refused: refused === null ? null : { why: refused.why, who: refused.party === null ? null : nameOf(refused.party), cap: capOf(refused.word), target: refused.place === '' ? PAGE : targetAt(refused.place) },
    asks, used,
  }
}
/** Whether the row of a set says nothing but that it has a name. */
const isNameAlone = (party: Party, { flags, sets, may }: PartyRow): boolean => party.startsWith('\x01') && (flags === 0 || flags === ORG) && sets.length + may.length === 0
