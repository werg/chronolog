/**
 * Who may do what under a log's registers: their rows for the module of rights (`@chronolog/authority/rights`), and what the fold, the service and programs ask of it. What
 * follows from them the module alone says. Here people, words and places get the names that a log has for them.
 */
import {
  accountSubject, ANYONE, directGrant, isSomebody, jobOf, keyringSubject, NEVER, orgSubject, OWN_CAPABILITIES, PAGE, sealed, SIGNED_IN, subjectKind, targetKind, targetName, topicTarget, UNNAMED, type Held, type Place, type RowId, type RuleRow,
} from '@chronolog/authority'
import {
  EVERYBODY, GONE, holdsAt, keyParty, NOT_HELD, ORG, packRow,
  partyKey, personParty, placeKey, placeOf, Rights, rulesKey, setParty, SIGNED, topicKey, VISITORS, type Fact, type PartyRow,
  type RightsRefusal, type Source, type Subject,
} from '@chronolog/authority/rights'
import type { PrincipalId } from '@chronolog/canonical'
import { isCircle } from '@chronolog/protocol'
import { heldAs, placesOfName, type Taken } from './authority-acts.js'
import { deviceSubjectOf, principalOfSubject } from './authority-values.js'
import { capOf, inviteSet, knownWord, nameOf, partyOf, personIn, powersOf, RegisterRows, rowsOf, SETS, targetAt, wordOf } from './authority-rows.js'
import { domainPrivacyAt, memberIndex, type AuthorityRegisters } from './authority-registers.js'
import type { AuthorityGenesis } from './authority-statements.js'
import { keysChanged } from './layered-map.js'

// ---- who may ----

/** A key that has not joined, as it acts in one entry: signed in as somebody, or as nobody. */
interface Guest {
  readonly device: string
  readonly subject: Subject
  /** Its join would wait for approval: until then nothing of what its account has, and of the page only `read` of what everybody has there. What names the key itself is an admitter's own decision. */
  readonly waits?: { readonly own: Subject | null; readonly everybody: readonly number[] }
}
/** Whom a log lets do what: its registers, and their rows. */
export interface AuthorityState { readonly genesis: AuthorityGenesis; readonly regs: AuthorityRegisters; readonly rows: RegisterRows; readonly rights: Rights; readonly guest?: Guest }

const STATES = new WeakMap<RegisterRows, AuthorityState>()
/** One for each state of the registers: an entry clones them. */
export function authorityStateOf(genesis: AuthorityGenesis, regs: AuthorityRegisters): AuthorityState {
  const rows = rowsOf(genesis, regs)
  let state = STATES.get(rows)
  if (state === undefined) STATES.set(rows, state = { genesis, regs, rows, rights: new Rights(rows) })
  return state
}

/** What a member of a circle may do with its key: read, seal to it, and start and hand on the next. */
const CIRCLE_CAPS = ['courier', 'read', 'write']
/** The circle whose key `keys:<circle>` names, or null. */
const circleAt = (target: string): string | null => (target.startsWith('keys:') && isCircle(targetName(target)) ? targetName(target) : null)
const subjectOf = ({ guest }: AuthorityState, principal: string): Subject => (guest?.device === principal ? guest.subject : partyOf(principal))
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
/** For whom somebody works: null for a job that has nobody, undefined for whoever works for nobody. */
export function bossOf(state: AuthorityState, subject: string): string | null | undefined {
  const who = actsAs(state, subject), works = who === null ? undefined : state.regs.worksFor.get(who)
  return works && (works.person ?? null)
}
/** The private domains whose content a key group opens. */
function domainsOf(regs: AuthorityRegisters, group: string): string[] {
  return [...regs.domainPrivacy.keys()].filter(domain => { const content = domainPrivacyAt(regs, domain, regs.timeMs)?.content; return content !== undefined && content !== 'public' && content.group === group })
}

/** Until when `principal` holds `cap` on `target` (`NEVER`: no end), or `NOT_HELD`. */
export function rightUntil(state: AuthorityState, principal: string, cap: string, target: string): number {
  const word = knownWord(cap), circle = circleAt(target)
  // Nothing but its own list counts for a circle, and `read` on the page: whoever governs the page is not in it by that
  if (circle !== null) return CIRCLE_CAPS.includes(cap) && inCircleOf(state, circle, principal) ? rightUntil(state, principal, 'read', PAGE) : NOT_HELD
  if (word === undefined || targetKind(target) === null) return NOT_HELD
  const boss = targetKind(target) === 'keys' ? bossOf(state, principal) : undefined
  if (boss !== undefined) {
    // A key group opens all of its domains: what works for somebody has its key by all of them, or not at all, and never without them
    const domains = domainsOf(state.regs, targetName(target))
    if (domains.length > 0) return cap !== 'read' || boss === null ? NOT_HELD : domains.reduce((until, d) => Math.min(until, rightUntil(state, principal, cap, topicTarget(d))), rightUntil(state, accountSubject(boss), cap, target))
  }
  const place = placeOf(target), waits = state.guest?.device === principal ? state.guest.waits : undefined
  if (waits === undefined) return state.rights.until(subjectOf(state, principal), word, place)
  const everybodys = waits.everybody.flatMap(set => state.rights.byWhat(setParty(set), word, place).filter(s => s.set === set && (s.place !== '/' || cap === 'read')).map(s => s.until))
  return Math.max(NOT_HELD, waits.own === null ? NOT_HELD : state.rights.until(waits.own, word, place), ...everybodys)
}
/** Whether a key is in a circle: by itself, and what works for somebody only where they are in it too. */
function inCircleOf(state: AuthorityState, circle: string, principal: string): boolean {
  const members = state.regs.circles.get(circle), boss = bossOf(state, principal)
  return principal.startsWith('pid:') && members?.has(principalOfSubject(principal)) === true && (boss === undefined || (boss !== null && [...members.keys()].some(m => actsAs(state, deviceSubjectOf(m)) === accountSubject(boss))))
}
/**
 * Until when `principal` may do what a statement takes (`Taken` of `authority-acts.ts`), by the rules in `met`, and which others that takes: `Rights.may`. `acts` are the
 * names that it is done under: who changes `registry:x` changes the registry, so a rule about either is asked. `from`: whose people are to be asked first.
 * `proposed`: it is only to be proposed, so a rule that they meet by using a word is asked too.
 */
export function mayTake(
  state: AuthorityState, principal: string, { word, target, acts }: { readonly word: string; readonly target: string; readonly acts: readonly string[] }, at: number, met: readonly RowId[], from?: Place, proposed = false,
): { readonly until: number; readonly asks: readonly RowId[] } {
  // Who waits to come in, and what works for somebody at a key group, have less than their rows say (`rightUntil`), and nobody's agreement gives them more
  const less = (state.guest?.device === principal && state.guest.waits !== undefined) || (targetKind(target) === 'keys' && bossOf(state, principal) !== undefined)
  if (less && rightUntil(state, principal, word, target) === NOT_HELD) return { until: NOT_HELD, asks: [] }
  return state.rights.may(subjectOf(state, principal), wordOf(word), placeOf(target), at, met, from, actWords(acts), proposed)
}
/** The numbers of these acts. One with a name of its own (`registry:x`) goes by what is said of its kind, too. */
const actWords = (acts: readonly string[]): readonly number[] =>
  [...new Set(acts.flatMap(act => (act.includes(':') ? [act.slice(0, act.indexOf(':')), act] : [act])))].map(act => wordOf(`act:${act}`))

const rulesOf = ({ regs, rights }: AuthorityState, word: string, acts: readonly string[], place: string, given?: string): readonly RuleRow[] =>
  (regs.rules.size === 0 ? [] : rights.asks(wordOf(word), place, actWords(acts), given).flatMap(id => regs.rules.get(id) ?? []))
/** The rules that whoever does what a statement takes has to meet, by a power given there: from `/` down, and then by id. Among them is each without ways (`sealed`), which nobody meets. */
export const rulesFor = (state: AuthorityState, { word, target, acts }: Taken): readonly RuleRow[] => rulesOf(state, word, acts, placeOf(target))
/** The same for `held`, a word or the name of an act, at a place. `given`: where the power was given that it is done by, a place on the way; without it there itself. */
export function rulesAsked(state: AuthorityState, held: Held, at: Place, given: Place = at): readonly RuleRow[] {
  const { word, acts } = heldAs(held, at)
  return rulesOf(state, word, acts, placeKey(at), placeKey(given))
}
/** Whether a rule without ways holds back another program for `name`: a topic, or one like `account/*` that stands for many, of which one is enough. */
export const isBindSealed = (state: AuthorityState, name: string): boolean =>
  placesOfName(state.regs, name).some(at => rulesFor(state, { word: 'bind', target: topicTarget(at), acts: ['rebind'] }).some(sealed))

export const can = (state: AuthorityState, principal: string, cap: string, target: string, at: number): boolean => { const until = rightUntil(state, principal, cap, target); return until !== NOT_HELD && at <= until }

/** Every capability `principal` holds on `target` at `at`, sorted. */
export function capsOf(state: AuthorityState, principal: string, target: string, at: number): readonly string[] {
  if (circleAt(target) !== null) return CIRCLE_CAPS.filter(cap => can(state, principal, cap, target, at))
  if (targetKind(target) === null) return []
  const words = state.rights.words(subjectOf(state, principal), placeOf(target)), plain = state.guest?.device !== principal && targetKind(target) !== 'keys'
  return [...words].filter(([word, until]) => (plain ? at <= until : can(state, principal, capOf(word), target, at))).map(([word]) => capOf(word)).sort()
}

/** Until when `principal` holds `cap` on `domain` or on something in it (without `domain`: anywhere), or `NOT_HELD`. For whoever can't see which topic an entry is for: the fold, which can, asks for that topic. */
export function withinUntil(state: AuthorityState, principal: string, cap: string, domain?: string): number {
  const word = knownWord(cap)
  if (word === undefined) return NOT_HELD
  const { regs } = state, there = state.rights.given(subjectOf(state, principal), word).map((s: Source) => targetAt(s.place)).filter(t => domain === undefined || (targetKind(t) === 'topic' && regs.domainOf(targetName(t)) === domain))
  return Math.max(...[...new Set([domain === undefined ? PAGE : topicTarget(domain), ...there])].map(target => rightUntil(state, principal, cap, target)))
}
export const holdsWithin = (state: AuthorityState, principal: string, cap: string, at: number, domain?: string): boolean => { const until = withinUntil(state, principal, cap, domain); return until !== NOT_HELD && at <= until }

/** `[set, until]` of all that somebody is in themselves: whoever they are, what they were given one by one (`directCohort`), and the sets that nobody lists. */
export function cohortsOf(state: AuthorityState, subject: string): readonly (readonly [string, number])[] {
  const who = actsAs(state, subject), { regs } = state
  if (who === null) return []
  const index = memberIndex(regs), own = (index.memberOf.get(who) ?? []).map(([set, until]) => [set, until] as const)
  if (regs.worksFor.has(who)) return [[who, NEVER], ...own, [ANYONE, NEVER]]
  const kind = subjectKind(who), scope = kind === 'device' ? regs.keyringScopes.get(principalOfSubject(who)) : undefined
  return [
    [who, NEVER], ...(kind === 'account' ? [[SIGNED_IN, NEVER] as const, ...(regs.joinGroups.get(who.slice(5)) ?? []).map(g => [orgSubject(g), NEVER] as const)] : []),
    ...(who === SIGNED_IN || (kind === 'account' && !own.some(([set]) => directGrant(set)?.target === PAGE)) ? [[UNNAMED, NEVER] as const] : []),
    ...(scope === undefined ? [] : [[keyringSubject(scope), NEVER] as const]), ...own, ...(kind !== 'group' && who !== ANYONE ? [[ANYONE, NEVER] as const] : []),
  ]
}
/** Whom `principal` acts as at `at`, and every set they are in. */
export function subjectsOf(state: AuthorityState, principal: string, at: number): readonly string[] {
  const who = actsAs(state, principal)
  return who === null ? [] : [who, ...[...state.rights.sets(subjectOf(state, principal))].filter(([, until]) => at <= until).flatMap(([set]) => SETS.name(set) ?? [])]
}
/** Who may do this at `at`, by the subject each has: people, keys that act for nobody, and sets that nobody lists. */
export function holdersOf(state: AuthorityState, cap: string, target: string, at: number): readonly string[] {
  const word = knownWord(cap), circle = circleAt(target)
  if (circle !== null) return [...state.regs.circles.get(circle)?.keys() ?? []].map(deviceSubjectOf).filter(who => can(state, who, cap, target, at)).sort()
  return word === undefined ? [] : [...state.rights.holders(word, placeOf(target), at).keys()].map(nameOf).sort()
}

/**
 * Until when whoever is in `cohort` holds every one of `caps` on `target` through it, or `NOT_HELD`: a set of people, those who were granted one role
 * themselves (`directCohort`), or a job.
 */
export function cohortUntil(state: AuthorityState, cohort: string, caps: readonly string[], target: string): number {
  const job = jobOf(cohort), direct = directGrant(cohort)
  if (caps.length === 0 || targetKind(target) === null) return NOT_HELD
  if (job !== null) return caps.reduce((until, cap) => Math.min(until, OWN_CAPABILITIES.has(cap) ? NOT_HELD : rightUntil(state, accountSubject(job), cap, target)), NEVER)
  const who: Subject = direct === null ? setParty(SETS.of(cohort)) : { party: setParty(0), row: { flags: 0, sets: [], may: powersOf(state.regs, direct.role, direct.target, NEVER) } }
  return caps.reduce((until, cap) => { const word = knownWord(cap); return Math.min(until, word === undefined ? NOT_HELD : state.rights.until(who, word, placeOf(target))) }, NEVER)
}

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
  if (actsAs(state, device) === null || (account !== null && actsAs(state, accountSubject(account)) === null)) return { ...signedIn, guest: { device, subject, waits: { own: null, everybody: [] } } }
  const own: PartyRow = state.rows.rowOf(partyOf(device)), orgs = account === null ? [] : (groups ?? state.regs.joinGroups.get(account) ?? []).map(g => SETS.of(orgSubject(g)))
  return { ...signedIn, guest: { device, subject, waits: account === null ? { own: { party: setParty(0), row: { flags: 0, sets: own.sets, may: own.may } }, everybody: [EVERYBODY] } : { own: null, everybody: [EVERYBODY, SIGNED, VISITORS, ...orgs] } } }
}
/** Whether the log names somebody: they were given `read` somewhere, themselves or in a set that doesn't take in everybody. */
export const namesSubject = (state: AuthorityState, principal: string, at: number): boolean => state.rights.named(subjectOf(state, principal), at)

/** The first thing that somebody has at `at` and that `has` doesn't, or null: wherever they were given something, and where something is kept back below that. */
export function lacksOf(state: AuthorityState, subject: string, at: number, has: (cap: string, target: string) => boolean): { readonly cap: string; readonly target: string } | null {
  const who = isSomebody(subject) ? subjectOf(state, subject) : setParty(SETS.of(subject)), { rights } = state, seen = new Set<string>()
  const all = new Set([...state.regs.roleDefs.values()].flatMap(d => d.caps))
  for (const cap of [...all].sort()) {
    const word = knownWord(cap)
    if (word === undefined) continue
    const given = rights.given(who, word)
    if (given.length === 0) continue
    for (const place of new Set([...given.map(s => s.place), ...state.rows.list('\x02')])) {
      const target = targetAt(place), key = `${cap} ${place}`
      // (of a key group of a topic nobody is asked: no grant names it)
      if (targetKind(target) === null) continue
      if (seen.has(key) || !holdsAt(rights.until(who, word, place), at) || has(cap, target)) { seen.add(key); continue }
      return { cap, target }
    }
  }
  return null
}

// ---- changes ----

/** What an entry shows of somebody (`Fact` of `@chronolog/authority/rights`), by the names that the log has. */
export type Evidence =
  | { readonly kind: 'vouched' | 'asked'; readonly device: PrincipalId; readonly account: string }
  | { readonly kind: 'in'; readonly subject: string; readonly set: string }
  | { readonly kind: 'invited'; readonly subject: string; readonly inviteId: string }

export interface Refused { readonly why: RightsRefusal['why']; /** By the name that the log has for them; null where it is about nobody. */ readonly who: string | null; readonly cap: string; readonly target: string }
/** `refused`: nobody's agreement would let its author make the change. Else `asks`, the rules that have to be met besides those that are (`Judged` of `@chronolog/authority/rights`). */
export interface ChangeJudged { readonly refused: Refused | null; readonly asks: readonly RowId[] }
/**
 * Whether what an entry makes of the registers is its author's to do: who has what afterwards that they hadn't, or hasn't any more. `same`: nobody. `met`: the rules that
 * enough have agreed by, to all of it. `from`: the place whose people are to be asked first. `proposed`: as in `mayTake`.
 */
export function judgeChange(
  genesis: AuthorityGenesis, regs: AuthorityRegisters, next: AuthorityRegisters,
  by: { readonly author: PrincipalId; readonly along: readonly PrincipalId[]; readonly at: number; readonly evidence: readonly Evidence[]; readonly met: readonly RowId[]; readonly from?: Place; readonly proposed?: boolean },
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
  for (const table of ['who', 'rules', 'topics'] as const) for (const key of new Set<string>([...keysChanged<string>(was[table], is[table]), ...keysChanged<string>(was[table], rows[table]), ...keysChanged<string>(is[table], after[table])])) {
    const had = rows[table].get(key)?.text, has = after[table].get(key)?.text
    // An organization that nobody is in any more keeps its name
    if (had !== has && !(has === undefined && had === NOBODYS_ORG && table === 'who')) edits.push([{ who: partyKey, rules: rulesKey, topics: topicKey }[table](key), has])
  }
  edits.sort(([a], [b]) => (a < b ? -1 : 1))
  if (edits.length === 0) return 'same'
  const facts = by.evidence.flatMap((e): Fact[] =>
    e.kind === 'in' ? [['shown', partyOf(e.subject), SETS.of(e.set)]]
      : e.kind === 'invited' ? [['shown', partyOf(e.subject), SETS.of(inviteSet(e.inviteId))]]
        : [[e.kind, keyParty(e.device).slice(1), personIn(e.account)]])
  const { refused, asks } = new Rights(rows).gained({
    author: keyParty(by.author).slice(1), along: by.along.map(id => keyParty(id).slice(1)), at: by.at, facts, edits, met: by.met, proposed: by.proposed === true, ...(by.from === undefined ? {} : { from: by.from }),
  })
  return {
    refused: refused === null ? null : { why: refused.why, who: refused.party === null ? null : nameOf(refused.party), cap: capOf(refused.word), target: refused.place === '' ? PAGE : targetAt(refused.place) },
    asks,
  }
}
const NOBODYS_ORG = packRow({ flags: ORG, sets: [], may: [] })
