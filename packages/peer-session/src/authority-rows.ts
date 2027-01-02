/**
 * The rows that the module of rights reads (`@chronolog/authority/rights`), from the registers of a log: the powers, with the words of their roles written out, whom each names, where
 * each person and key was let in and what sets they are in, the rules of each place, the topics that began, and where to look all of these up. They follow the registers: an entry changes the rows of whomever it is about, however many others there are.
 */
import {
  accountSubject, ACTS as RULE_ACTS, agreesOf, ANY_ORG, ANYONE, fromOf, INVITED, isRuntimeCapability, isSomebody, isUses, MAX_LOANS, MEMBERS, NEVER, orgSet, OWNER, PAGE, PAGE_WORDS, placeOfNamed,
  roleOf, rowIdOf, RUNTIME_CAPABILITIES, setOf, SIGNED_IN, SIGNERS, subjectKind, targetKind, topicTarget, type Enough, type Held, type May, type Place, type Power, type RowId, type RuleRow,
} from '@chronolog/authority'
import {
  ACTS, AGENT, ALL_WORDS, BANNED, BY_KIND, CODE, countedAt, DEPUTY, ELSEWHERE, EVERY, EVERYBODY, FIRST_ACT, FIRST_SET, FIRST_WORD, FOUNDER, GONE, HOSTED, INVITATION, INVITEES, JOINED, KEPT, KEYRING, keyParty,
  latin, LEND, LET_IN, maskOf, NO_ROW, NOT_HELD, ORG, ORGS, OWNERS, packPower, packRow, packRules, packTopic, PASSKEY, personId, placeKey, powerKey, RENEW, runtimeWord, SAYS, setParty, SIGNED, SIGNING,
  UNCONFIRMED, type Party, type PartyRow, type Poll, type RightsRows, type RowMore, type RowPower, type RowRule, type RowWay, type TopicRow,
} from '@chronolog/authority/rights'
import { hexToBytes, isTemplate, ROOT_TOPIC, type PrincipalId } from '@chronolog/canonical'
import { placeAt, targetOfName } from './authority-acts.js'
import { deviceSubjectOf, principalOfSubject } from './authority-values.js'
import { isHostedAccount, keyringKind } from './authority-asked.js'
import { admissionOf, founderPower, memberIndex, withheldFrom, type AuthorityRegisters, type FillRegister, type InviteRegister } from './authority-registers.js'
import type { AuthorityGenesis } from './authority-statements.js'
import { keysChanged, layersNow, LayeredMap, sameLayers } from './layered-map.js'

// ---- names ----

class Names {
  readonly #numbers = new Map<string, number>()
  readonly #names = new Map<number, string>()
  #next: number
  constructor(first: number, known: Iterable<readonly [string, number]>) { this.#next = first; for (const [name, n] of known) this.#put(name, n) }
  #put(name: string, n: number): number { this.#numbers.set(name, n); this.#names.set(n, name); return n }
  known(name: string): number | undefined { return this.#numbers.get(name) }
  of(name: string): number { return this.known(name) ?? this.#put(name, this.#next++) }
  name(n: number): string | undefined { return this.#names.get(n) }
}
export const SETS = new Names(FIRST_SET, [[ANYONE, EVERYBODY], [SIGNED_IN, SIGNED], [ANY_ORG, ORGS], [INVITED, INVITEES], [SIGNERS, SIGNING], [MEMBERS, LET_IN], [OWNER, OWNERS]])
const APP_WORDS = new Names(FIRST_WORD, []), ACT_NAMES = new Names(FIRST_ACT, [])
/** To renew one's own keyring is no word, and a rule can hold it back. */
const RENEWS = 'act:renew'
/**
 * The number of a word. An act has one too, as `act:<name>`. `*` is every word of apps. One that nothing has named yet gets its number by being asked for, and `*` gives
 * it: what somebody has may not hang on what else this process has read.
 */
export const wordOf = (cap: string): number => runtimeWord(cap) ?? (cap === '*' ? EVERY : cap === RENEWS ? RENEW : (cap.startsWith('act:') ? ACT_NAMES : APP_WORDS).of(cap))
export const capOf = (word: number): string => RUNTIME_CAPABILITIES[word] ?? (word === RENEW ? 'renew' : ACT_NAMES.name(word)?.slice('act:'.length) ?? APP_WORDS.name(word) ?? (word === EVERY ? '*' : `word ${word}`))
/** The word that a rule means by a name (`*` is none). */
const wordHeld = (held: Held): number => wordOf((RULE_ACTS as readonly string[]).includes(held) || /^(?:registry|words):/u.test(held) ? `act:${held}` : held)
/** The set of whoever shows the secret of an invitation. */
export const inviteSet = (id: string): string => `invite:${id}`
/** Whoever stands in rows by the digest of their account, by it. */
const PEOPLE = new Map<string, string>()
export function personIn(account: string): string {
  const id = personId(account)
  if (!PEOPLE.has(id)) PEOPLE.set(id, accountSubject(account))
  return id
}
const hexOf = (bytes: string): string => [...bytes].map(c => c.charCodeAt(0).toString(16).padStart(2, '0')).join('')
/** The name that the log has for somebody or a set. */
export function nameOf(party: Party): string {
  const id = party.slice(1)
  if (party[0] === '\x03') return `pid:${hexOf(id)}`
  if (party[0] === '\x01') return SETS.name(id.charCodeAt(0) | id.charCodeAt(1) << 8 | id.charCodeAt(2) << 16 | id.charCodeAt(3) << 24) ?? 'a set'
  return PEOPLE.get(id) ?? 'somebody'
}
export const partyOf = (subject: string): Party =>
  subject.startsWith('acct:') ? `\x02${personIn(subject.slice(5))}` : subject.startsWith('pid:') ? keyParty(subject.slice(4)) : setParty(SETS.of(subject))
const UTF8_DECODER = new TextDecoder()
const utf8Of = (latin1: string): string => {
  const bytes = new Uint8Array(latin1.length)
  for (let i = 0; i < latin1.length; i++) bytes[i] = latin1.charCodeAt(i)
  return UTF8_DECODER.decode(bytes)
}
/** The place that a row names (`placeKey`). */
export const placeNamed = (key: string): Place => utf8Of(key)
/** The target that a place stands for (`placeOf`). Of `<topic> keys <group>`, which no target is, the place itself. */
export function targetAt(place: string): string {
  if (place === '/') return PAGE
  const space = place.indexOf(' ')
  if (space < 0) return topicTarget(place === '*' ? '/*' : utf8Of(place))
  const target = `${place.slice(0, space)}:${utf8Of(place.slice(space + 1))}`
  return targetKind(target) === null ? utf8Of(place) : target
}

// ---- values ----

/** A value as the module writes it: a text of bytes, or a count. */
function cbor(major: number, n: number, more = ''): Uint8Array {
  const head = n < 24 ? [major << 5 | n] : n < 256 ? [major << 5 | 24, n] : n < 65536 ? [major << 5 | 25, n >> 8, n & 255] : [major << 5 | 26, n >>> 24, n >>> 16 & 255, n >>> 8 & 255, n & 255]
  const out = new Uint8Array(head.length + more.length)
  out.set(head)
  for (let i = 0; i < more.length; i++) out[head.length + i] = more.charCodeAt(i)
  return out
}
const wordsIn = (may: readonly May[]): { readonly words: number; readonly apps: readonly number[] } =>
  ({ words: maskOf(may), apps: [...new Set(may.filter(word => word !== '*' && !isRuntimeCapability(word)).map(wordOf))] })
const NO_COUNT: RowId = '0'.repeat(64)
/**
 * A power with the words of its roles written out. Of a role that stands at `/` those that are given there alone mean nothing further down. `who`: whom it is for, where it
 * doesn't name them yet. Without an `id`, as in an invitation, its uses are counted nowhere yet.
 */
export function powerRow(regs: Pick<AuthorityRegisters, 'words' | 'powerNamed'>, p: Power & { readonly lender?: string; readonly id?: RowId; readonly instead?: RowId }, who: Party = partyOf(p.who)): RowPower {
  const may = p.may.flatMap(one => { const role = roleOf(one); return role === null ? [one] : regs.words.get(role)?.may ?? [] }).filter(word => p.at === '/' || !PAGE_WORDS.has(word))
  return {
    who, all: may.includes('*'), role: p.may.some(one => roleOf(one) !== null), ...wordsIn(may), except: wordsIn(p.except ?? []), place: placeKey(p.at), until: p.until ?? NEVER,
    lends: p.lends ?? MAX_LOANS, ends: p.endsWithPerson === true, tied: p.tied === true, laws: p.laws ?? [], only: (p.only ?? []).map(c => (isUses(c) ? { ...c, id: p.instead ?? p.id ?? NO_COUNT } : c)),
    ...(p.lender === undefined ? {} : { lender: partyOf(p.lender) }), ...(p.from === undefined || p.from === 'me' ? {} : { from: regs.powerNamed(p.from)?.id ?? p.from }),
  }
}

// Rules. Whoever an `agree` counts is in a set of its own, and who may stop it or stand in for its voters is in another

/** The set of those whom a rule's `agree` names one by one. `n`: its place among the rule's agrees, as in `Ballot.rolls`. */
export const countedSet = (id: RowId, n: number): string => `of:${id}:${n}`
/** The set of those who may stop what is agreed there, or vote once its voters are gone. They don't count, and the rule says who is among them. */
export const guardedSet = (id: RowId, n: number): string => `guard:${id}:${n}`
const guarded = ({ stop, fallback }: Pick<Enough, 'stop' | 'fallback'>): readonly string[] => [...new Set([stop, fallback])].filter(who => who !== undefined)
/** The set of whoever a rule holds giving back to, if that is somebody. */
const receiverSet = (id: RowId): string => `to:${id}`
/** The two groups that every log has: a rule names them as they are. Who is in them goes by the keys that sign, and by the rule's place. */
const isOfLog = (who: string): boolean => who === SIGNERS || who === MEMBERS
/** Whom a rule names, each with the set that they are in by it. Null: one of the log's own groups. */
function* namedBy(r: RuleRow): Iterable<readonly [who: string, set: string | null]> {
  for (const [n, e] of agreesOf(r).entries()) {
    yield [e.of, isOfLog(e.of) ? null : countedSet(r.id, n)]
    for (const who of guarded(e)) yield [who, isOfLog(who) ? null : guardedSet(r.id, n)]
  }
  if (r.to !== undefined && isSomebody(r.to)) yield [r.to, receiverSet(r.id)]
}
/** These people by the sets that they are in: those of the log as they are, and all others by the one that the rule puts them in. */
const whom = (of: readonly string[], set: string): readonly number[] => [...new Set(of.map(who => SETS.of(isOfLog(who) ? who : set)))]
const PLAIN = { here: 0, above: 1, named: 4 } as const
/** What an `agree` says besides whom it counts, and how many of them it takes. */
function moreOf({ need, least, each, acts, keys, notAuthor, together, from, voteMs, waitMs, votes }: Enough): RowMore {
  const [n, parts] = least === undefined ? [0, 0] as const : typeof least === 'number' ? [least, 0] as const : least
  const says = [
    [SAYS.eachAgent, each === 'agent'], [SAYS.notAuthor, notAuthor === true], [SAYS.together, together === true], [SAYS.noRules, acts !== undefined && !acts.includes('rule') && !acts.includes('end')],
    [SAYS.more, [acts, from, voteMs, waitMs, votes].some(more => more !== undefined)], [SAYS.ofVoices, typeof need === 'object' && need.of === 'voices'],
  ] as const
  return { least: n, leastParts: parts, keys: (keys ?? []).reduce((all, kind) => all | BY_KIND[kind], 0), says: says.reduce((all, [bit, is]) => (is ? all | bit : all), 0) }
}
/** A rule as the module reads it. `signers`: how many of them it takes for a step. */
function ruleRow(r: RuleRow, signers: number): RowRule {
  const every = r.may.includes('*'), held = r.may.filter(word => word !== '*').map(wordHeld), ways: RowWay[] = []
  for (const way of r.ways) if (typeof way !== 'object') ways.push([PLAIN[way]])
  for (const [n, e] of agreesOf(r).entries()) {
    const [need, parts] = e.need === 'signers' ? [signers, 0] as const : typeof e.need === 'number' ? [e.need, 0] as const : e.need.part
    ways.push([2, need, parts, whom([e.of], countedSet(r.id, n)), whom(guarded(e), guardedSet(r.id, n)), moreOf(e)])
  }
  return {
    id: r.id, words: held.filter(w => w < FIRST_WORD).reduce((mask, w) => mask | 1 << w, every ? ALL_WORDS : 0) >>> 0, apps: every ? 'all' : held.filter(w => w >= FIRST_WORD),
    to: r.to === undefined ? 0 : SETS.of(isSomebody(r.to) ? receiverSet(r.id) : r.to), fixed: r.fixed === true, ways,
  }
}

/** The question who agrees by one `agree` of a rule, by its place among them. */
export function pollOf(regs: Pick<AuthorityRegisters, 'signers'>, r: RuleRow, n: number, at: number): Poll {
  return { place: placeKey(r.at), rule: ruleRow(r, regs.signers.need ?? 1), way: r.ways.filter(way => typeof way !== 'object').length + n, at }
}

/** What a row was written from: `text` is the row, `bytes` that as it is read. */
interface Written<T> { readonly from: T; readonly text: string; bytes?: Uint8Array }
const bytesOf = (row: Written<unknown>): Uint8Array => row.bytes ??= cbor(2, row.text.length, row.text)

type Sets = readonly (readonly [set: string, until: number])[]
const sameSet = (a: Sets[number], b: Sets[number]): boolean => a[0] === b[0] && a[1] === b[1]
const NONE: readonly never[] = []
/** `from` without the first of each of `gone`, and with `come`. */
function changed<T>(from: readonly T[], gone: readonly T[], come: readonly T[], same: (a: T, b: T) => boolean): readonly T[] {
  const left = [...from]
  for (const g of gone) { const i = left.findIndex(x => same(x, g)); if (i >= 0) left.splice(i, 1) }
  left.push(...come)
  return left
}

// ---- where to look rows up ----

const VOICES = '\x03', IN = '\x05', GIVEN = '\x06', KEYS = '\x07', HELD = '\x04', WHO = '\x01', RULES = '\x02', TOPICS = '\x08', POWERS = '\x09', FROM = '\x0a'
const four = (n: number): string => setParty(n).slice(1)
/** `*` has all words of the log below this one. */
const VOUCH = runtimeWord('vouch')!, DEVICE = runtimeWord('device')!
/** The groups where a row is found, each once, with its step there. */
function* found(party: Party, row: PartyRow): Iterable<readonly [group: string, step: string]> {
  yield [WHO + party[0]!, party.slice(1)]
  for (const set of new Set(row.sets.map(([set]) => set))) yield [IN + four(set), party]
  if (row.flags & ORG) yield [IN + four(ORGS), party]
  if (row.flags & INVITATION) yield [IN + four(INVITEES), party]
  if (row.whose !== undefined) yield [KEYS + row.whose, party]
}
/** The words that a power is found under (`said` in `index.rs`): those that it names, and `EVERY` where it has `*`, whatever that leaves out. `device` is lent and never given: everybody has it. */
function* wordsSaid({ all, words, apps, except, lender }: RowPower): Iterable<number> {
  for (let w = 0; w < EVERY; w++) if ((words >>> w & 1) === 1 && (except.words >>> w & 1) === 0 && (w !== DEVICE || lender !== undefined)) yield w
  for (const app of apps) if (!except.apps.includes(app)) yield app
  if (all) yield EVERY
}
const idIn = (id: RowId): string => latin(hexToBytes(id))
/** Where a power is found: by its place and each of its words, and one that is lent by the power that it is from, or by its lender. */
function* foundBy(p: RowPower): Iterable<string> {
  for (const w of wordsSaid(p)) yield `${GIVEN}${p.place} ${w}\0`
  if (p.lender !== undefined) yield FROM + (p.from === undefined ? p.lender : idIn(p.from))
}
/** Where `step` stands in a sorted list, or would stand. */
function placeIn(list: readonly string[], step: string): number {
  let from = 0
  for (let to = list.length; from < to;) { const mid = from + to >> 1; if (list[mid]! < step) from = mid + 1; else to = mid }
  return from
}

/** Everything that rows are made from. */
const SOURCES = [
  'devices', 'accounts', 'deputies', 'keyringScopes', 'keyringOwners', 'revoked', 'returned', 'settledJoins', 'agents', 'banned', 'removedPeople', 'joinGroups', 'admissions', 'powers', 'powerOf', 'words',
  'groupMembers', 'fills', 'invites', 'rules', 'ruleAt', 'settings', 'bindings',
] as const
type Stamp = readonly unknown[]
const stampOf = (regs: AuthorityRegisters): Stamp => [...SOURCES.map(name => layersNow(regs[name] as ReadonlyMap<string, unknown>)), regs.signers, regs.timeMs]
const stands = (regs: AuthorityRegisters, stamp: Stamp): boolean =>
  SOURCES.every((name, i) => sameLayers(regs[name] as ReadonlyMap<string, unknown>, stamp[i])) && stampOf(regs).slice(SOURCES.length).every((x, i) => x === stamp[SOURCES.length + i])

const MADE = new WeakMap<AuthorityRegisters, { readonly stamp: Stamp; readonly rows: RegisterRows }>()
/** The rows of these registers, from those that they were cloned from where these have theirs. */
export function rowsOf(genesis: AuthorityGenesis, regs: AuthorityRegisters): RegisterRows {
  const made = MADE.get(regs)
  if (made !== undefined && stands(regs, made.stamp)) return made.rows
  const was = regs.clonedFrom, rows = new RegisterRows(genesis, regs, regs.timeMs, was === undefined ? undefined : rowsOf(genesis, was))
  MADE.set(regs, { stamp: stampOf(regs), rows })
  return rows
}

/** These rows, and one power more, which the log doesn't have and nothing lists: for whoever asks what it would give. */
export const withPower = (rows: RightsRows, id: RowId, power: RowPower): RightsRows => {
  const text = packPower(power), key = powerKey(id), bytes = cbor(2, text.length, text)
  return { get: k => (k === key ? bytes : rows.get(k)), list: group => rows.list(group) }
}

export class RegisterRows implements RightsRows {
  /** The sets that somebody was put into, or that rules name them in. */
  readonly #given: LayeredMap<string, Sets>
  /** Where somebody was let in, each with the tied loan that it hangs on. */
  readonly #in: LayeredMap<string, PartyRow['in']>
  /** How often an organization, a group or a set of another log is named: it has a row for as long as it is. And who signs for this log, who are in a set for as long. */
  readonly #named: LayeredMap<string, number>
  /** The powers that name a role, and the loans from a power, by the id that they say: what changes with either. */
  readonly #byRole: LayeredMap<string, readonly RowId[]>
  readonly #loans: LayeredMap<RowId, readonly RowId[]>
  /** The bindings whose names stand for a place. */
  readonly #bound: LayeredMap<Place, readonly string[]>
  /** The sets that somebody is in because rules name them, by the name that they have there. */
  readonly #seated: LayeredMap<string, readonly string[]>
  readonly who: LayeredMap<Party, Written<PartyRow>>
  readonly powers: LayeredMap<RowId, Written<RowPower>>
  readonly rules: LayeredMap<string, Written<readonly RowRule[]>>
  readonly topics: LayeredMap<string, Written<TopicRow>>
  /** Where rows are found, by the group of their keys: every list is sorted. */
  readonly lists: LayeredMap<string, readonly string[]>
  /** How many powers say a word at a place (`wordsSaid`). */
  readonly held: LayeredMap<string, number>
  /** The next time at which a row is another one though nobody says anything. */
  readonly #untilMs: number
  readonly #moved = new Map<string, Map<string, number>>()

  /** `seated`: rules that aren't in force here. Who counts in them is in their sets all the same. */
  constructor(readonly genesis: AuthorityGenesis, readonly regs: AuthorityRegisters, readonly atMs: number, before?: RegisterRows, seated: Iterable<RuleRow> = []) {
    this.#given = new LayeredMap(before === undefined ? undefined : before.#given)
    this.#in = new LayeredMap(before === undefined ? undefined : before.#in)
    this.#byRole = new LayeredMap(before === undefined ? undefined : before.#byRole)
    this.#loans = new LayeredMap(before === undefined ? undefined : before.#loans)
    this.#bound = new LayeredMap(before === undefined ? undefined : before.#bound)
    this.#named = new LayeredMap(before === undefined ? undefined : before.#named)
    this.#seated = new LayeredMap(before === undefined ? undefined : before.#seated)
    this.who = new LayeredMap(before === undefined ? undefined : before.who)
    this.powers = new LayeredMap(before === undefined ? undefined : before.powers)
    this.rules = new LayeredMap(before === undefined ? undefined : before.rules)
    this.topics = new LayeredMap(before === undefined ? undefined : before.topics)
    this.lists = new LayeredMap(before === undefined ? undefined : before.lists)
    this.held = new LayeredMap(before === undefined ? undefined : before.held)
    const was = before?.regs, subjects = new Set<string>()
    // What the clock alone changes: an invitation that is over
    const passed = before === undefined || atMs < before.atMs || atMs >= before.#untilMs
    this.#people(was, subjects)
    this.#memberships(was, subjects)
    this.#filled(was, subjects)
    this.#took(was, subjects)
    const powers = this.#gifts(was, subjects)
    const places = this.#seats(before, seated, subjects)
    for (const id of passed ? new Set([...was?.invites.keys() ?? [], ...regs.invites.keys()]) : keysChanged(was?.invites, regs.invites)) this.#offer(id, was?.invites.get(id), powers, subjects)
    this.#untilMs = passed || was?.invites !== regs.invites ? this.#next(passed ? Infinity : before.#untilMs, was) : before.#untilMs
    for (const [id, row] of powers) this.#power(id, row)
    for (const subject of subjects) this.#write(subject)
    for (const place of places) this.#rule(place)
    for (const place of this.#began(was)) this.#topic(place)
    this.#settle()
  }

  /** Whose row may be another one, for what they are. */
  #people(was: AuthorityRegisters | undefined, subjects: Set<string>): void {
    const { regs, genesis } = this, key = (id: PrincipalId): void => { subjects.add(deviceSubjectOf(id)) }
    for (const name of ['devices', 'accounts', 'deputies', 'keyringScopes', 'keyringOwners', 'revoked', 'returned', 'settledJoins'] as const) for (const id of keysChanged<PrincipalId>(was?.[name], regs[name])) key(id)
    for (const subject of keysChanged(was?.banned, regs.banned)) subjects.add(subject)
    for (const name of ['removedPeople', 'agents'] as const) for (const account of keysChanged<string>(was?.[name], regs[name])) subjects.add(accountSubject(account))
    for (const at of keysChanged(was?.admissions, regs.admissions)) {
      const a = was?.admissions.get(at), b = regs.admissions.get(at), { who, at: place } = admissionOf(at), here = placeKey(place)
      if (a === b) continue
      const rest = (this.#in.get(who) ?? NONE).filter(([other]) => other !== here), all = b === undefined ? rest : [...rest, [here, b.tie ?? null] as const]
      if (all.length === 0) this.#in.delete(who); else this.#in.set(who, all)
      subjects.add(who)
    }
    for (const account of keysChanged(was?.joinGroups, regs.joinGroups)) {
      subjects.add(accountSubject(account))
      for (const org of was?.joinGroups.get(account) ?? []) this.#count(this.#named, orgSet(org), -1, subjects)
      for (const org of regs.joinGroups.get(account) ?? []) this.#count(this.#named, orgSet(org), 1, subjects)
    }
    // What kind of account it is says the row of whoever has a key
    for (const id of keysChanged<PrincipalId>(was?.accounts, regs.accounts)) for (const account of [was?.accounts.get(id), regs.accounts.get(id)]) if (account !== undefined && isHostedAccount(account)) subjects.add(accountSubject(account))
    const had: AuthorityRegisters['signers']['proofs'] = was?.signers.proofs ?? {}, has = regs.signers.proofs
    if (had !== has) for (const id of new Set([...Object.keys(had), ...Object.keys(has)]) as Set<PrincipalId>) if (had[id] !== has[id]) key(id)
    const first = founderPower(genesis)
    if (was === undefined || was.powers.has(first) !== regs.powers.has(first)) { key(genesis.creator); if (genesis.creatorAccountId !== undefined) subjects.add(accountSubject(genesis.creatorAccountId)) }
  }
  #count(counts: LayeredMap<string, number>, key: string, by: 1 | -1, moved: Set<string>): void {
    const n = counts.get(key) ?? 0
    if (n + by === 0) counts.delete(key); else counts.set(key, n + by)
    if (n === 0 || n + by === 0) moved.add(key)
  }

  #give(subject: string, gone: Sets, come: Sets, subjects: Set<string>): void {
    const next = changed(this.#given.get(subject) ?? NONE, gone, come, sameSet)
    if (next.length === 0) this.#given.delete(subject); else this.#given.set(subject, next)
    subjects.add(subject)
  }
  /** That something names a set that has a row by its name alone, or doesn't any more. */
  #name(subject: string, by: 1 | -1, subjects: Set<string>): void { if (hasName(subject)) this.#count(this.#named, subject, by, subjects) }

  #memberships(was: AuthorityRegisters | undefined, subjects: Set<string>): void {
    const { regs } = this
    for (const key of keysChanged(was?.groupMembers, regs.groupMembers)) {
      const a = was?.groupMembers.get(key), b = regs.groupMembers.get(key), m = b ?? a
      if (m === undefined || a === b) continue
      this.#give(m.member, a === undefined ? [] : [[a.group, a.until ?? NEVER]], b === undefined ? [] : [[b.group, b.until ?? NEVER]], subjects)
      if ((a === undefined) !== (b === undefined)) for (const s of [m.member, m.group]) this.#name(s, b === undefined ? -1 : 1, subjects)
    }
  }
  /** A group that a proof fills: whoever shows that is in a set of their own, and that set is in the group. So what fills it changes with no row of a person, a power or a rule. */
  #filled(was: AuthorityRegisters | undefined, subjects: Set<string>): void {
    for (const group of keysChanged(was?.fills, this.regs.fills)) {
      const from = (row: FillRegister | undefined): string | null => (row === undefined ? null : setOf(row.filled)), a = from(was?.fills.get(group)), b = from(this.regs.fills.get(group))
      if (a === b) continue
      for (const [set, by] of [[a, -1], [b, 1]] as const) {
        if (set === null) continue
        const into: Sets = [[group, NEVER]]
        this.#give(set, by < 0 ? into : [], by < 0 ? [] : into, subjects)
        for (const name of [set, group]) this.#name(name, by, subjects)
      }
    }
  }
  /** Whoever took an invitation is in the set of those who did until it is taken back, also once it is used up or over. */
  #took(was: AuthorityRegisters | undefined, subjects: Set<string>): void {
    const one: Sets = [[INVITED, NEVER]]
    for (const id of keysChanged(was?.invites, this.regs.invites)) {
      const a = was?.invites.get(id)?.redeemers ?? NONE, b = this.regs.invites.get(id)?.redeemers ?? NONE
      if (a === b) continue
      for (const who of a) if (!b.includes(who)) this.#give(who, one, [], subjects)
      for (const who of b) if (!a.includes(who)) this.#give(who, [], one, subjects)
    }
  }
  /** The powers that may have another row: those that changed, those that name a role that did, and loans from one in whose place another was put. */
  #gifts(was: AuthorityRegisters | undefined, subjects: Set<string>): Map<RowId, RowPower | undefined> {
    const { regs } = this, moved = new Set<RowId>(), replaced = new Set<RowId>()
    const list = (of: LayeredMap<string, readonly RowId[]>, key: string, id: RowId, by: 1 | -1): void => {
      const next = by > 0 ? [...of.get(key) ?? [], id] : (of.get(key) ?? []).filter(other => other !== id)
      if (next.length === 0) of.delete(key); else of.set(key, next)
    }
    for (const id of keysChanged(was?.powers, regs.powers)) {
      const a = was?.powers.get(id), b = regs.powers.get(id)
      if (a === b) continue
      moved.add(id)
      for (const [p, by] of [[a, -1], [b, 1]] as const) {
        if (p === undefined) continue
        subjects.add(p.who)
        this.#name(p.who, by, subjects)
        for (const role of new Set(p.may.flatMap(one => roleOf(one) ?? []))) list(this.#byRole, role, id, by)
        if (p.from !== undefined && p.from !== 'me') list(this.#loans, p.from, id, by)
        if (p.instead !== undefined) replaced.add(p.instead)
      }
    }
    for (const id of replaced) for (const loan of this.#loans.get(id) ?? []) moved.add(loan)
    const roles = new Set([...keysChanged(was?.words, regs.words)].filter(name => was?.words.get(name) !== regs.words.get(name)))
    for (const role of roles) for (const id of this.#byRole.get(role) ?? []) moved.add(id)
    const rows = new Map([...moved].map((id): [RowId, RowPower | undefined] => { const p = regs.powers.get(id); return [id, p === undefined ? undefined : powerRow(regs, p)] }))
    if (was !== undefined && roles.size > 0) for (const [id, { gives }] of regs.invites) if (gives.some(g => g.may.some(one => roles.has(roleOf(one) ?? '')))) this.#offer(id, was.invites.get(id), rows, subjects)
    return rows
  }
  /** What an invitation gives are powers of the set of whoever takes it, for as long as it stands. Nobody else has their ids. */
  #offer(id: RowId, was: InviteRegister | undefined, powers: Map<RowId, RowPower | undefined>, subjects: Set<string>): void {
    const set = inviteSet(id), now = this.#offers(id)
    for (const n of (was?.gives ?? []).keys()) powers.set(rowIdOf(id, n), undefined)
    for (const [n, power] of now.entries()) powers.set(rowIdOf(id, n), powerRow(this.regs, power, partyOf(set)))
    subjects.add(set)
  }
  #offers(id: RowId): readonly Power[] { const invite = this.regs.invites.get(id); return invite === undefined || invite.until < this.atMs ? [] : invite.gives }

  /** Who counts in rules, and to whom they hold giving back. Gives the places whose rules may be others. */
  #seats(before: RegisterRows | undefined, seated: Iterable<RuleRow>, subjects: Set<string>): ReadonlySet<Place> {
    const { regs } = this, was = before?.regs, places = new Set<Place>(), moved = new Map<string, readonly string[]>()
    const seat = (who: string, set: string, by: 1 | -1): void => {
      const now = this.#seated.get(who) ?? [], next = changed(now, by < 0 ? [set] : [], by < 0 ? [] : [set], (a, b) => a === b)
      if (!moved.has(who)) moved.set(who, now)
      if (next.length === 0) this.#seated.delete(who); else this.#seated.set(who, next)
    }
    const names = (r: RuleRow, by: 1 | -1): void => {
      for (const [who, set] of namedBy(r)) {
        if (who === MEMBERS) continue
        if (who === SIGNERS) this.#count(this.#named, who, by, subjects); else this.#name(who, by, subjects)
        if (set !== null) seat(who, set, by)
      }
    }
    for (const id of keysChanged(was?.rules, regs.rules)) {
      const a = was?.rules.get(id), b = regs.rules.get(id)
      if (a === b) continue
      if (a !== undefined) { names(a, -1); places.add(a.at) }
      if (b !== undefined) { names(b, 1); places.add(b.at) }
    }
    for (const r of seated) names(r, 1)
    const counted = (rows: RegisterRows | undefined): boolean => rows !== undefined && rows.#named.has(SIGNERS), sign = (rows: RegisterRows | undefined, by: 1 | -1): void => {
      if (rows !== undefined && counted(rows)) for (const key of Object.keys(rows.regs.signers.devices)) seat(`pid:${key}`, SIGNERS, by)
    }
    if (was?.signers !== regs.signers || counted(before) !== counted(this)) { sign(before, -1); sign(this, 1) }
    if (was !== undefined && was.signers.need !== regs.signers.need && counted(this)) for (const r of regs.rules.values()) if (agreesOf(r).some(e => e.need === 'signers')) places.add(r.at)
    const forGood = (sets: readonly string[]): Sets => sets.map(set => [set, NEVER] as const)
    for (const [who, had] of moved) {
      const has = this.#seated.get(who) ?? []
      if (was !== undefined && had.length > 0) this.#give(who, forGood(had), [], subjects)
      if (has.length > 0) this.#give(who, [], forGood(has), subjects)
    }
    return places
  }
  /** When the clock next changes something, of all there is (`before` is Infinity) or of what is new. */
  #next(before: number, was: AuthorityRegisters | undefined): number {
    const { regs, atMs } = this, whole = before === Infinity
    let next = before
    for (const id of whole ? regs.invites.keys() : keysChanged(was?.invites, regs.invites)) { const i = regs.invites.get(id); if (i !== undefined && i.until >= atMs) next = Math.min(next, i.until + 1) }
    return next
  }

  /** What somebody or a set is, and where: all but the sets that they were put into, and the powers that name them. */
  #is(subject: string): { flags: number; whose?: string; came?: readonly [string, number]; in: PartyRow['in']; sets: PartyRow['sets'][number][] } {
    const { regs, genesis } = this, sets: PartyRow['sets'][number][] = [], founds = regs.powers.has(founderPower(genesis)), at = this.#in.get(subject) ?? NONE
    if (subject.startsWith('invite:')) return { flags: this.#offers(subject.slice(7)).length > 0 ? INVITATION : 0, in: NONE, sets }
    let flags = regs.banned.has(subject) ? BANNED : 0
    if (subject.startsWith('acct:')) {
      const account = subject.slice(5), agent = regs.agents.get(account)
      if (regs.removedPeople.has(account)) flags |= GONE
      if (founds && account === genesis.creatorAccountId) flags |= FOUNDER
      if (agent !== undefined) flags |= AGENT
      if (isHostedAccount(account) && (memberIndex(regs).devices.get(subject)?.size ?? 0) > 0) flags |= HOSTED
      sets.push(...(regs.joinGroups.get(account) ?? []).map(g => [SETS.of(orgSet(g)), NEVER] as const))
      return { flags, ...(agent === undefined || agent.person === null ? {} : { whose: personIn(agent.person) }), in: at, sets }
    }
    // A group stands where its name does, and who is in an audience of another log where the name of that log does
    const named = subjectKind(subject) === 'group' ? subject : fromOf(subject)?.source
    if (!subject.startsWith('pid:')) return this.#named.has(subject) ? { flags: standing(subject), in: named === undefined ? NONE : [[placeKey(placeOfNamed(named).at), null]], sets } : { flags, in: NONE, sets }
    const id = principalOfSubject(subject), account = regs.accounts.get(id), deputy = regs.deputies.get(id), scope = regs.keyringScopes.get(id)
    if (!regs.devices.has(id) && account === undefined && deputy === undefined && scope === undefined && !regs.revoked.has(id) && flags === 0) return { flags, in: at, sets }
    const lacks = withheldFrom(regs, subject), back = regs.returned.get(id), owner = scope === undefined ? undefined : regs.keyringOwners.get(id)?.accountId
    if (regs.devices.has(id)) flags |= JOINED
    if (regs.revoked.has(id)) flags |= GONE
    if (founds && id === genesis.creator) flags |= FOUNDER
    if (lacks !== null) flags |= lacks.has('admit') ? UNCONFIRMED : KEPT
    if (deputy !== undefined) flags |= DEPUTY; else if (account !== undefined) flags |= ACTS
    if (scope !== undefined) flags |= KEYRING
    const kind = regs.signers.proofs[id] ?? (scope !== undefined && keyringKind(regs, id) === 'approval' ? 'passkey' : undefined)
    if (kind !== undefined) flags |= kind === 'passkey' ? PASSKEY : CODE
    const whose = owner ?? deputy?.account ?? account
    return { flags, ...(whose === undefined ? {} : { whose: personIn(whose) }), ...(back === undefined || regs.revoked.has(id) ? {} : { came: [keyParty(back.keyringHex).slice(1), back.atMs ?? NOT_HELD] as const }), in: at, sets }
  }
  #write(subject: string): void {
    const { sets, ...is } = this.#is(subject), party = partyOf(subject), was = this.who.get(party)
    const may = subject.startsWith('invite:') ? this.#offers(subject.slice(7)).map((_, n) => rowIdOf(subject.slice(7), n)) : this.regs.powerOf.get(subject) ?? NONE
    // (who took two invitations is in the set of those who did once)
    const given = (this.#given.get(subject) ?? NONE).filter((a, i, all) => all.findIndex(b => sameSet(a, b)) === i)
    const row: PartyRow = { ...is, sets: [...sets, ...given.map(([set, until]) => [SETS.of(set), until] as const)], may }
    const some = row.flags !== 0 || row.whose !== undefined || row.in.length + row.sets.length + row.may.length > 0, text = some ? packRow(row) : undefined
    if (text === was?.text) return
    if (was !== undefined) for (const [group, step] of found(party, was.from)) this.#step(group, step, -1)
    if (text === undefined) { this.who.delete(party); return }
    this.who.set(party, { from: row, text })
    for (const [group, step] of found(party, row)) this.#step(group, step, 1)
  }
  #power(id: RowId, row: RowPower | undefined): void {
    const was = this.powers.get(id), text = row === undefined ? undefined : packPower(row)
    if (text === was?.text) return
    if (was !== undefined) this.#move(id, was.from, -1)
    if (row === undefined || text === undefined) { this.powers.delete(id); return }
    this.powers.set(id, { from: row, text })
    this.#move(id, row, 1)
  }
  #move(id: RowId, p: RowPower, by: 1 | -1): void {
    const step = idIn(id)
    for (const group of foundBy(p)) this.#step(group, step, by)
    for (const w of wordsSaid(p)) {
      const group = `${HELD}${p.place}\0`, key = group + four(w), n = this.held.get(key) ?? 0
      if (n + by === 0) this.held.delete(key); else this.held.set(key, n + by)
      if (n === 0 || n + by === 0) this.#step(group, four(w), by)
    }
  }
  /** That a step stands in a group from now on, or not any more. */
  #step(group: string, step: string, by: number): void {
    let steps = this.#moved.get(group)
    if (steps === undefined) this.#moved.set(group, steps = new Map<string, number>())
    steps.set(step, (steps.get(step) ?? 0) + by)
  }
  /** Put what moved into the lists. */
  #settle(): void {
    for (const [group, steps] of this.#moved) {
      const list = this.lists.get(group) ?? [], here = (step: string): boolean => list[placeIn(list, step)] === step
      // (what was taken out and put back is where it was)
      const come = [...steps].filter(([step, n]) => n > 0 && !here(step)).map(([step]) => step), gone = new Set([...steps].filter(([step, n]) => n < 0 && here(step)).map(([step]) => step))
      if (come.length + gone.size === 0) continue
      const next = gone.size === 0 ? [...list] : list.filter(step => !gone.has(step))
      if (come.length > 8) { next.push(...come); next.sort() } else for (const step of come) next.splice(placeIn(next, step), 0, step)
      if (next.length === 0) this.lists.delete(group); else this.lists.set(group, next)
    }
    this.#moved.clear()
  }

  #rule(at: Place): void {
    const { regs } = this, place = placeKey(at), rules = (regs.ruleAt.get(at) ?? []).flatMap(id => { const r = regs.rules.get(id); return r === undefined ? [] : [ruleRow(r, regs.signers.need ?? 1)] })
    const text = rules.length === 0 ? undefined : packRules(rules), was = this.rules.get(place)
    if (text === was?.text) return
    if (was !== undefined) { this.#step(RULES, place, -1); for (const group of countedAt(was.from)) this.#step(group, place, -1) }
    if (text === undefined) { this.rules.delete(place); return }
    this.rules.set(place, { from: rules, text })
    this.#step(RULES, place, 1)
    for (const group of countedAt(rules)) this.#step(group, place, 1)
  }
  /** The places whose topics may have another row: by what is set there, and by what is bound. */
  #began(was: AuthorityRegisters | undefined): ReadonlySet<Place> {
    const { regs } = this, places = new Set([...keysChanged(was?.settings, regs.settings)].filter(topic => topic !== ROOT_TOPIC && !isTemplate(topic)))
    for (const key of keysChanged(was?.bindings, regs.bindings)) {
      const a = was?.bindings.get(key), b = regs.bindings.get(key)
      if (a === b) continue
      const [had, has] = [a, b].map(bound => new Set((bound?.topics ?? []).map(name => placeAt(targetOfName(name))))) as [Set<Place>, Set<Place>]
      for (const place of new Set([...had, ...has])) {
        places.add(place)
        if (had.has(place) === has.has(place)) continue
        const next = has.has(place) ? [...this.#bound.get(place) ?? [], key].sort() : this.#bound.get(place)!.filter(other => other !== key)
        if (next.length === 0) this.#bound.delete(place); else this.#bound.set(place, next)
      }
    }
    return places
  }
  /** That a topic began, or a name for many, whose it is, and the words that its program declares. Of several bindings whose names are judged at one place the first says it. */
  #topic(at: Place): void {
    const { regs } = this, place = placeKey(at), set = at === ROOT_TOPIC || isTemplate(at) ? undefined : regs.settings.get(at), bound = (this.#bound.get(at) ?? []).map(key => regs.bindings.get(key)!)
    if (set === undefined && bound.length === 0) { this.topics.delete(place); return }
    const sets = Object.entries(set ?? {}).some(([name, v]) => name !== 'by' && name !== 'made' && v !== undefined), owner = bound.find(b => b.owner !== undefined)?.owner ?? set?.by, words = new Map<number, number>()
    for (const b of bound) for (const [name, { lend = 'any' }] of Object.entries(b.words ?? {})) { const word = wordOf(name); if (!words.has(word)) words.set(word, LEND[lend]) }
    const row: TopicRow = { own: set !== undefined, sets, ...(owner === undefined ? {} : { owner: partyOf(owner) }), words: [...words] }, text = packTopic(row)
    if (text !== this.topics.get(place)?.text) this.topics.set(place, { from: row, text })
  }

  get(key: string): Uint8Array | undefined {
    const table = key[0]!, rest = key.slice(1)
    if (table === WHO) { const row = this.who.get(rest); return row && bytesOf(row) }
    if (table === POWERS) { const row = this.powers.get(hexOf(rest)); return row && bytesOf(row) }
    if (table === HELD) { const n = this.held.get(key); return n === undefined ? undefined : cbor(0, n) }
    if (table === RULES || table === TOPICS) { const row = table === RULES ? this.rules.get(rest) : this.topics.get(rest); return row && bytesOf(row) }
    const at = table === IN ? 5 : table === GIVEN ? key.indexOf('\0') + 1 : table === FROM ? key.length - 32 : table === KEYS ? 33 : table === VOICES ? 5 : 1, list = this.lists.get(key.slice(0, at)) ?? [], step = key.slice(at)
    return list[placeIn(list, step)] === step ? cbor(2, 0) : undefined
  }
  list(prefix: string): readonly string[] {
    const table = prefix[0]!
    if (table !== RULES) return this.lists.get(prefix) ?? []
    // Places, by how they begin
    const list = this.lists.get(table) ?? [], begin = prefix.slice(1)
    return begin === '' ? list : list.slice(placeIn(list, begin), placeIn(list, begin + '\u{ffff}')).map(place => place.slice(begin.length))
  }
  /** The words that anybody may have by some power, and those that programs declare. `*` stands for all others of apps. */
  get words(): ReadonlySet<number> {
    const out = new Set<number>()
    for (const key of this.held.keys()) out.add(key.charCodeAt(key.length - 4) | key.charCodeAt(key.length - 3) << 8 | key.charCodeAt(key.length - 2) << 16 | key.charCodeAt(key.length - 1) << 24)
    if (out.has(EVERY)) for (let w = 0; w < VOUCH; w++) if (w !== DEVICE) out.add(w)
    for (const { from } of this.topics.values()) for (const [word] of from.words) out.add(word)
    return out
  }
  rowOf(party: Party): PartyRow { return this.who.get(party)?.from ?? NO_ROW }
}
/** What a set is by its name alone: an organization, or what only another log or a host knows. */
const standing = (set: string): number => (isSomebody(set) || set === ANY_ORG || set === INVITED ? 0 : set.startsWith('org:') ? ORG : set.startsWith('link:') || fromOf(set) !== null ? ELSEWHERE : 0)
/** Whether a set has a row for as long as anything names it: what it is, or where it stands, its name says. */
const hasName = (subject: string): boolean => standing(subject) !== 0 || subjectKind(subject) === 'group'
