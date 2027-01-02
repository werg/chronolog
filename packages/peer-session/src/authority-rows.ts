/**
 * The rows that the module of rights reads (`@chronolog/authority/rights`), from the registers of a log: what each set, person and key was given and is in, the rules of each
 * place, and by whom and where to look them up. They follow the registers: an entry changes the rows of whomever it is about, however many others there are.
 */
import {
  accountSubject, ACTS as RULE_ACTS, agreesOf, ANYONE, ENTERS, fromOf, isRuntimeCapability, isSomebody, keyringSubject, NEVER, orgSubject, PAGE, RUNTIME_CAPABILITIES, SIGNED_IN, SIGNERS,
  targetKind, topicTarget, UNNAMED, type Enough, type Held, type Place, type RowId, type RuleRow,
} from '@chronolog/authority'
import {
  ACTS, ALL_WORDS, BANNED, BY_KIND, CODE, countedAt, ELSEWHERE, ENTER, EVERYBODY, FIRST_SET, FIRST_WORD, FOUNDER, GONE, HOSTED, INVITATION, INVITEES, JOINED, KEPT, KEYRING, keyParty, LENT, maskOf, NOT_HELD, ORG, ORGS, packRow, PASSKEY,
  packRules, personId, placeKey, placeOf, RENEW, runtimeWord, SAYS, setParty, SIGNED, SIGNING, UNCONFIRMED, VISITORS,
  type Party, type PartyRow, type Poll, type Power, type RightsRows, type RowMore, type RowRule, type RowWay, type RowWhom,
} from '@chronolog/authority/rights'
import { isTemplate, ROOT_TOPIC, type PrincipalId } from '@chronolog/canonical'
import { deviceSubjectOf, principalOfSubject } from './authority-values.js'
import { isHostedAccount, keyringKind } from './authority-asked.js'
import { memberIndex, withheldFrom, type AuthorityRegisters } from './authority-registers.js'
import type { AuthorityGenesis } from './authority-statements.js'
import { keysChanged, layersNow, LayeredMap, sameLayers } from './layered-map.js'

// ---- names ----

const ORG_KIND = 'org:*', INVITED = '@invite'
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
export const SETS = new Names(FIRST_SET, [[ANYONE, EVERYBODY], [SIGNED_IN, SIGNED], [UNNAMED, VISITORS], [ORG_KIND, ORGS], [INVITED, INVITEES], [SIGNERS, SIGNING]])
const APP_WORDS = new Names(FIRST_WORD, [])
/** What no role gives and a rule can hold back. */
const UNGIVEN: ReadonlyMap<string, number> = new Map([[ENTERS, ENTER], ['act:renew', RENEW]])
/** The number of a word. An act is a word of an app too, `act:<name>`. */
export const wordOf = (cap: string): number => runtimeWord(cap) ?? UNGIVEN.get(cap) ?? APP_WORDS.of(cap)
export const knownWord = (cap: string): number | undefined => runtimeWord(cap) ?? APP_WORDS.known(cap)
export const capOf = (word: number): string => RUNTIME_CAPABILITIES[word] ?? (word === ENTER ? ENTERS : word === RENEW ? 'renew' : APP_WORDS.name(word)?.replace(/^act:/u, '') ?? `word ${word}`)
/** The word that a rule means by a name (`*` is none). */
const wordHeld = (held: Held): number => wordOf((RULE_ACTS as readonly string[]).includes(held) || held.includes(':') ? `act:${held}` : held)
/** The set of whoever shows the secret of an invitation. */
export const inviteSet = (id: string): string => `invite:${id}`
/** Whoever stands in rows by the digest of their account, by it. */
const PEOPLE = new Map<string, string>()
export function personIn(account: string): string {
  const id = personId(account)
  if (!PEOPLE.has(id)) PEOPLE.set(id, accountSubject(account))
  return id
}
/** The name that the log has for somebody or a set. */
export function nameOf(party: Party): string {
  const id = party.slice(1)
  if (party[0] === '\x03') return `pid:${[...id].map(c => c.charCodeAt(0).toString(16).padStart(2, '0')).join('')}`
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
/** The target that a place stands for (`placeOf`). Of `<topic> keys <group>`, which no grant names, the place itself. */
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
/** What a role gives at a target. `govern` stands beside each word of an app: a rule's `above` takes both in one power. */
export function powersOf(regs: Pick<AuthorityRegisters, 'roleDefs'>, role: string, target: string, until: number): Power[] {
  const caps = regs.roleDefs.get(role)?.caps ?? [], place = placeOf(target), words = maskOf(caps)
  return [{ words, app: 0, until, place }, ...caps.filter(cap => !isRuntimeCapability(cap)).map(cap => ({ words: (words & maskOf(['govern'])) >>> 0, app: wordOf(cap), until, place }))]
}

// Rules. Each `agree` counts who is in a set of its own, and whoever was given a word that it names. Who may stop it or stand in for its voters is in another

/** The set of those whom a rule's `agree` names one by one. `n`: its place among the rule's agrees, as in `Ballot.rolls`. */
export const countedSet = (id: RowId, n: number): string => `of:${id}:${n}`
/** The set of those who may stop what is agreed there, or vote once its voters are gone. They don't count, and the rule says who is among them. */
export const guardedSet = (id: RowId, n: number): string => `guard:${id}:${n}`
const guarded = ({ stop = [], fallback = [] }: Pick<Enough, 'stop' | 'fallback'>): readonly string[] => [...new Set([...stop, ...fallback])]
/** The set of whoever a rule holds giving back to, if that is somebody. */
const receiverSet = (id: RowId): string => `to:${id}`
const isHolder = (who: string): boolean => who.startsWith('has:')
/** Who signs for the log is one set for all rules that count nobody else. */
const countsSigners = ({ of }: Pick<Enough, 'of'>): boolean => of.length === 1 && of[0] === SIGNERS
/** Whom a rule names, each with the set that they are in by it. Null: who signs for the log. */
function* namedBy(r: RuleRow): Iterable<readonly [who: string, set: string | null]> {
  for (const [n, e] of agreesOf(r).entries()) {
    for (const who of e.of) if (!isHolder(who)) yield [who, countsSigners(e) ? null : countedSet(r.id, n)]
    for (const who of guarded(e)) if (!isHolder(who)) yield [who, guardedSet(r.id, n)]
  }
  if (r.to !== undefined && isSomebody(r.to)) yield [r.to, receiverSet(r.id)]
}
/** Those of `of` by words, and the others by the set that they are in. */
const whom = (of: readonly string[], set: string): readonly RowWhom[] => [...(of.every(isHolder) ? [] : [[0, SETS.of(set)] as const]), ...of.filter(isHolder).map(who => [1, wordOf(who.slice(4))] as const)]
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
/** Whether an `agree` asks no more than that one who has a word does it: whoever uses the word meets it (`Agree::is_use` in `rows.rs`). */
export function isUse(enough: Enough): boolean {
  const { least, keys, says } = moreOf(enough)
  return enough.need === 1 && least + keys + says === 0 && enough.of.every(isHolder)
}
/** A rule as the module reads it. `signers`: how many of them it takes for a step. */
function ruleRow(r: RuleRow, signers: number): RowRule {
  const every = r.may.includes('*'), held = r.may.filter(word => word !== '*').map(wordHeld), ways: RowWay[] = []
  for (const way of r.ways) if (typeof way !== 'object') ways.push([PLAIN[way]])
  for (const [n, e] of agreesOf(r).entries()) {
    const [need, parts] = e.need === 'signers' ? [signers, 0] as const : typeof e.need === 'number' ? [e.need, 0] as const : e.need.part
    ways.push([2, need, parts, whom(e.of, countsSigners(e) ? SIGNERS : countedSet(r.id, n)), whom(guarded(e), guardedSet(r.id, n)), moreOf(e)])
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

/** What a subject was given by name, and the sets it was put into. */
interface Given { readonly sets: readonly (readonly [string, number])[]; readonly may: readonly Power[] }
const NOTHING: Given = { sets: [], may: [] }
const samePower = (a: Power, b: Power): boolean => a.words === b.words && a.app === b.app && a.until === b.until && a.place === b.place
/** `from` without the first of each of `gone`, and with `come`. */
function changed<T>(from: readonly T[], gone: readonly T[], come: readonly T[], same: (a: T, b: T) => boolean): readonly T[] {
  const left = [...from]
  for (const g of gone) { const i = left.findIndex(x => same(x, g)); if (i >= 0) left.splice(i, 1) }
  left.push(...come)
  return left
}

// ---- where to look rows up ----

const VOICES = '\x03', IN = '\x05', GIVEN = '\x06', KEYS = '\x07', HELD = '\x04', WHO = '\x01', RULES = '\x02', TOPICS = '\x08'
const four = (n: number): string => setParty(n).slice(1)
const GOVERN = runtimeWord('govern')!
/** The groups where a row is found, each once, with its step there. */
function* found(party: Party, row: PartyRow): Iterable<readonly [group: string, step: string]> {
  yield [WHO + party[0]!, party.slice(1)]
  for (const set of new Set(row.sets.map(([set]) => set))) yield [IN + four(set), party]
  for (const place of new Set(row.may.map(p => p.place))) yield [`${GIVEN}${place}\0`, party]
  for (const place of new Set(row.may.filter(p => p.words >> GOVERN & 1).map(p => p.place))) yield [`${GIVEN}${place} govern\0`, party]
  if (row.flags & ORG) yield [IN + four(ORGS), party]
  if (row.flags & INVITATION) yield [IN + four(INVITEES), party]
  if (row.whose !== undefined) yield [KEYS + row.whose, party]
}
/** The place and word of each thing that a row gives. */
function* gives(row: PartyRow): Iterable<readonly [group: string, step: string]> {
  for (const p of row.may) {
    for (let w = 0; w < 32; w++) if (p.words >> w & 1) yield [`${HELD}${p.place}\0`, four(w)]
    if (p.app !== 0) yield [`${HELD}${p.place}\0`, four(p.app)]
  }
}
/** Where `step` stands in a sorted list, or would stand. */
function placeIn(list: readonly string[], step: string): number {
  let from = 0
  for (let to = list.length; from < to;) { const mid = from + to >> 1; if (list[mid]! < step) from = mid + 1; else to = mid }
  return from
}

/** Everything that rows are made from. */
const SOURCES = [
  'devices', 'accounts', 'keyringScopes', 'keyringOwners', 'revoked', 'returned', 'settledJoins', 'worksFor', 'banned', 'removedPeople', 'joinGroups', 'grants', 'groupMembers', 'roleDefs', 'invites', 'rules',
  'ruleAt', 'settings',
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

export class RegisterRows implements RightsRows {
  readonly #given: LayeredMap<string, Given>
  /** How often an organization or a set of another log is named: it has a row for as long as it is. And who signs for this log, who are in a set for as long. */
  readonly #named: LayeredMap<string, number>
  /** The sets that somebody is in because rules name them, by the name that they have there. */
  readonly #seated: LayeredMap<string, readonly string[]>
  readonly who: LayeredMap<Party, Written<PartyRow>>
  readonly rules: LayeredMap<string, Written<readonly RowRule[]>>
  readonly topics: LayeredMap<string, Written<null>>
  /** Where rows are found, by the group of their keys: every list is sorted. */
  readonly lists: LayeredMap<string, readonly string[]>
  /** How often a word is given at a place. */
  readonly held: LayeredMap<string, number>
  /** The next time at which a row is another one though nobody says anything. */
  readonly #untilMs: number
  readonly #moved = new Map<string, Map<string, number>>()

  /** `seated`: rules that aren't in force here. Who counts in them is in their sets all the same. */
  constructor(readonly genesis: AuthorityGenesis, readonly regs: AuthorityRegisters, readonly atMs: number, before?: RegisterRows, seated: Iterable<RuleRow> = []) {
    this.#given = new LayeredMap(before === undefined ? undefined : before.#given)
    this.#named = new LayeredMap(before === undefined ? undefined : before.#named)
    this.#seated = new LayeredMap(before === undefined ? undefined : before.#seated)
    this.who = new LayeredMap(before === undefined ? undefined : before.who)
    this.rules = new LayeredMap(before === undefined ? undefined : before.rules)
    this.topics = new LayeredMap(before === undefined ? undefined : before.topics)
    this.lists = new LayeredMap(before === undefined ? undefined : before.lists)
    this.held = new LayeredMap(before === undefined ? undefined : before.held)
    const was = before?.regs, subjects = new Set<string>()
    // What the clock alone changes: an invitation that is over
    const passed = before === undefined || atMs < before.atMs || atMs >= before.#untilMs
    this.#people(was, subjects)
    this.#gifts(was, subjects)
    const places = this.#seats(before, seated, subjects)
    for (const id of passed ? regs.invites.keys() : keysChanged(was?.invites, regs.invites)) subjects.add(inviteSet(id))
    this.#untilMs = passed || was?.invites !== regs.invites ? this.#next(passed ? Infinity : before.#untilMs, was) : before.#untilMs
    for (const subject of subjects) this.#write(subject)
    for (const place of places) this.#rule(place)
    for (const topic of keysChanged(was?.settings, regs.settings)) this.#topic(topic)
    this.#settle()
  }

  /** Whose row may be another one, for what they are. */
  #people(was: AuthorityRegisters | undefined, subjects: Set<string>): void {
    const { regs, genesis } = this, key = (id: PrincipalId): void => { subjects.add(deviceSubjectOf(id)) }
    for (const name of ['devices', 'accounts', 'keyringScopes', 'keyringOwners', 'revoked', 'returned', 'settledJoins'] as const) for (const id of keysChanged<PrincipalId>(was?.[name], regs[name])) key(id)
    for (const name of ['worksFor', 'banned'] as const) for (const subject of keysChanged(was?.[name], regs[name])) subjects.add(subject)
    for (const account of keysChanged(was?.removedPeople, regs.removedPeople)) subjects.add(accountSubject(account))
    for (const account of keysChanged(was?.joinGroups, regs.joinGroups)) {
      subjects.add(accountSubject(account))
      for (const org of was?.joinGroups.get(account) ?? []) this.#count(this.#named, orgSubject(org), -1, subjects)
      for (const org of regs.joinGroups.get(account) ?? []) this.#count(this.#named, orgSubject(org), 1, subjects)
    }
    // What kind of account it is says the row of whoever has a key
    for (const id of keysChanged<PrincipalId>(was?.accounts, regs.accounts)) for (const account of [was?.accounts.get(id), regs.accounts.get(id)]) if (account !== undefined && isHostedAccount(account)) subjects.add(accountSubject(account))
    const had: AuthorityRegisters['signers']['proofs'] = was?.signers.proofs ?? {}, has = regs.signers.proofs
    if (had !== has) for (const id of new Set([...Object.keys(had), ...Object.keys(has)]) as Set<PrincipalId>) if (had[id] !== has[id]) key(id)
    if (was === undefined) { key(genesis.creator); if (genesis.creatorAccountId !== undefined) subjects.add(accountSubject(genesis.creatorAccountId)) }
  }
  #count(counts: LayeredMap<string, number>, key: string, by: 1 | -1, moved: Set<string>): void {
    const n = counts.get(key) ?? 0
    if (n + by === 0) counts.delete(key); else counts.set(key, n + by)
    if (n === 0 || n + by === 0) moved.add(key)
  }

  #give(subject: string, gone: Partial<Given>, come: Partial<Given>, subjects: Set<string>): void {
    const { sets, may } = this.#given.get(subject) ?? NOTHING
    const next = { sets: changed(sets, gone.sets ?? [], come.sets ?? [], (a, b) => a[0] === b[0] && a[1] === b[1]), may: changed(may, gone.may ?? [], come.may ?? [], samePower) }
    if (next.sets.length + next.may.length === 0) this.#given.delete(subject); else this.#given.set(subject, next)
    subjects.add(subject)
  }

  /** Grants and memberships. What a role gives changes with the role, for everybody who has it. */
  #gifts(was: AuthorityRegisters | undefined, subjects: Set<string>): void {
    const { regs } = this, roles = new Set([...keysChanged(was?.roleDefs, regs.roleDefs)].filter(name => was?.roleDefs.get(name) !== regs.roleDefs.get(name)))
    const name = (subject: string, by: 1 | -1): void => { if (standing(subject) !== 0) this.#count(this.#named, subject, by, subjects) }
    const all = was !== undefined && roles.size > 0
    for (const key of all ? new Set([...was.grants.keys(), ...regs.grants.keys()]) : keysChanged(was?.grants, regs.grants)) {
      const a = was?.grants.get(key), b = regs.grants.get(key), g = b ?? a
      if (g === undefined || (a === b && !roles.has(g.role))) continue
      const subject = g.subject === SIGNED_IN && g.target === PAGE ? UNNAMED : g.subject
      this.#give(subject, { may: a === undefined ? [] : powersOf(was!, a.role, a.target, a.untilMs ?? NEVER) }, { may: b === undefined ? [] : powersOf(regs, b.role, b.target, b.untilMs ?? NEVER) }, subjects)
      if ((a === undefined) !== (b === undefined)) name(subject, b === undefined ? -1 : 1)
    }
    for (const key of keysChanged(was?.groupMembers, regs.groupMembers)) {
      const a = was?.groupMembers.get(key), b = regs.groupMembers.get(key), m = b ?? a
      if (m === undefined || a === b) continue
      this.#give(m.member, { sets: a === undefined ? [] : [[a.group, a.untilMs ?? NEVER]] }, { sets: b === undefined ? [] : [[b.group, b.untilMs ?? NEVER]] }, subjects)
      if ((a === undefined) !== (b === undefined)) for (const s of [m.member, m.group]) name(s, b === undefined ? -1 : 1)
    }
    if (roles.size > 0) for (const [id, invite] of regs.invites) if (roles.has(invite.role)) subjects.add(inviteSet(id))
  }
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
        if (who === SIGNERS || standing(who) !== 0) this.#count(this.#named, who, by, subjects)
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
    const forGood = (sets: readonly string[]): Partial<Given> => ({ sets: sets.map(set => [set, NEVER] as const) })
    for (const [who, had] of moved) {
      const has = this.#seated.get(who) ?? []
      if (was !== undefined && had.length > 0) this.#give(who, forGood(had), {}, subjects)
      if (has.length > 0) this.#give(who, {}, forGood(has), subjects)
    }
    return places
  }
  /** When the clock next changes something, of all there is (`before` is Infinity) or of what is new. */
  #next(before: number, was: AuthorityRegisters | undefined): number {
    const { regs, atMs } = this, whole = before === Infinity
    let next = before
    for (const id of whole ? regs.invites.keys() : keysChanged(was?.invites, regs.invites)) { const i = regs.invites.get(id); if (i !== undefined && !i.revoked && i.expiresAtMs > atMs) next = Math.min(next, i.expiresAtMs) }
    return next
  }

  /** What somebody or a set is: all but what they were given. */
  #is(subject: string): { flags: number; whose?: string; came?: readonly [string, number]; sets: (readonly [number, number])[]; may: readonly Power[] } {
    const { regs, genesis } = this, sets: (readonly [number, number])[] = []
    const orgs = (names: readonly string[]): void => { sets.push(...names.map(g => [SETS.of(orgSubject(g)), NEVER] as const)) }
    if (subject.startsWith('invite:')) {
      const invite = regs.invites.get(subject.slice(7))
      return invite === undefined || invite.revoked || invite.expiresAtMs <= this.atMs ? { flags: 0, sets, may: [] } : { flags: INVITATION, sets, may: powersOf(regs, invite.role, PAGE, NEVER) }
    }
    const works = regs.worksFor.get(subject), lent = works === undefined ? {} : { ...(works.person === undefined ? {} : { whose: personIn(works.person) }) }
    let flags = (regs.banned.has(subject) ? BANNED : 0) | (works === undefined ? 0 : LENT)
    if (subject.startsWith('acct:')) {
      const account = subject.slice(5)
      if (regs.removedPeople.has(account)) flags |= GONE
      if (account === genesis.creatorAccountId) flags |= FOUNDER
      if (isHostedAccount(account) && (memberIndex(regs).devices.get(subject)?.size ?? 0) > 0) flags |= HOSTED
      orgs(regs.joinGroups.get(account) ?? [])
      return { flags, ...lent, sets, may: [] }
    }
    if (!subject.startsWith('pid:')) return { flags: this.#named.has(subject) ? standing(subject) : 0, sets, may: [] }
    const id = principalOfSubject(subject), account = regs.accounts.get(id), scope = regs.keyringScopes.get(id)
    if (!regs.devices.has(id) && account === undefined && scope === undefined && !regs.revoked.has(id) && flags === 0) return { flags: 0, sets, may: [] }
    const lacks = withheldFrom(regs, subject), back = regs.returned.get(id), owner = scope === undefined ? undefined : regs.keyringOwners.get(id)?.accountId
    if (regs.devices.has(id)) flags |= JOINED
    if (regs.revoked.has(id)) flags |= GONE
    if (id === genesis.creator) flags |= FOUNDER
    if (lacks !== null) flags |= lacks.has('admit') ? UNCONFIRMED : KEPT
    if (works === undefined && account !== undefined) flags |= ACTS
    if (scope !== undefined) { flags |= KEYRING; sets.push([SETS.of(keyringSubject(scope)), NEVER]) }
    const kind = regs.signers.proofs[id] ?? (scope !== undefined && keyringKind(regs, id) === 'approval' ? 'passkey' : undefined)
    if (kind !== undefined) flags |= kind === 'passkey' ? PASSKEY : CODE
    const whose = owner !== undefined ? personIn(owner) : works !== undefined ? lent.whose : account !== undefined ? personIn(account) : undefined
    return { flags, ...(whose === undefined ? {} : { whose }), ...(back === undefined || regs.revoked.has(id) ? {} : { came: [keyParty(back.keyringHex).slice(1), back.atMs ?? NOT_HELD] as const }), sets, may: [] }
  }
  #write(subject: string): void {
    const { sets, may } = this.#given.get(subject) ?? NOTHING, is = this.#is(subject), party = partyOf(subject), was = this.who.get(party)
    const row: PartyRow = { ...is, sets: [...is.sets, ...sets.map(([set, until]) => [SETS.of(set), until] as const)], may: [...is.may, ...may] }
    const some = row.flags !== 0 || row.whose !== undefined || row.sets.length + row.may.length > 0, text = some ? packRow(row) : undefined
    if (text === was?.text) return
    if (was !== undefined) this.#move(party, was.from, -1)
    if (text === undefined) this.who.delete(party); else { this.who.set(party, { from: row, text }); this.#move(party, row, 1) }
  }
  #move(party: Party, row: PartyRow, by: 1 | -1): void {
    for (const [group, step] of found(party, row)) this.#step(group, step, by)
    for (const [group, step] of gives(row)) {
      const key = group + step, n = this.held.get(key) ?? 0
      if (n + by === 0) this.held.delete(key); else this.held.set(key, n + by)
      if (n === 0 || n + by === 0) this.#step(group, step, by)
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
    if (was !== undefined) { this.#step(RULES, place, -1); for (const group of countedAt(place, was.from)) this.#step(group, place, -1) }
    if (text === undefined) { this.rules.delete(place); return }
    this.rules.set(place, { from: rules, text })
    this.#step(RULES, place, 1)
    for (const group of countedAt(place, rules)) this.#step(group, place, 1)
  }
  /** That an entry began a topic with a history of its own, and whether it says things of its own. */
  #topic(topic: string): void {
    if (topic === ROOT_TOPIC || isTemplate(topic)) return
    const place = placeKey(topic), own = this.regs.settings.get(topic)
    if (own === undefined) { this.topics.delete(place); return }
    const { by: _, ...says } = own, text = String.fromCharCode(1 | (Object.values(says).some(v => v !== undefined) ? 2 : 0))
    if (text !== this.topics.get(place)?.text) this.topics.set(place, { from: null, text })
  }

  get(key: string): Uint8Array | undefined {
    const table = key[0]!, rest = key.slice(1)
    if (table === WHO) { const row = this.who.get(rest); return row && bytesOf(row) }
    if (table === HELD) { const n = this.held.get(key); return n === undefined ? undefined : cbor(0, n) }
    if (table === RULES || table === TOPICS) { const row = table === RULES ? this.rules.get(rest) : this.topics.get(rest); return row && bytesOf(row) }
    const at = table === IN ? 5 : table === GIVEN ? key.indexOf('\0') + 1 : table === KEYS ? 33 : table === VOICES ? (key[1] === '\x04' ? 6 : key.indexOf('\0', 6) + 1) : 1, list = this.lists.get(key.slice(0, at)) ?? [], step = key.slice(at)
    return list[placeIn(list, step)] === step ? cbor(2, 0) : undefined
  }
  list(prefix: string): readonly string[] {
    const table = prefix[0]!
    if (table !== RULES) return this.lists.get(prefix) ?? []
    // Places, by how they begin
    const list = this.lists.get(table) ?? [], begin = prefix.slice(1)
    return begin === '' ? list : list.slice(placeIn(list, begin), placeIn(list, begin + '\u{ffff}')).map(place => place.slice(begin.length))
  }
  rowOf(party: Party): PartyRow { return this.who.get(party)?.from ?? { flags: 0, sets: [], may: [] } }
}
/** What a set is by its name alone: an organization, or of another log. */
const standing = (subject: string): number => (isSomebody(subject) ? 0 : subject.startsWith('org:') ? ORG : fromOf(subject) !== null ? ELSEWHERE : 0)
