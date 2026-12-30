/**
 * The rows that the module of rights reads (`@chronolog/authority/rights`), from the registers of a log: what each set, person and key was given and is in, the rules of each
 * place, and by whom and where to look them up. They follow the registers: an entry changes the rows of whomever it is about, however many others there are.
 */
import {
  accountSubject, ANYONE, fromOf, isRuntimeCapability, isSomebody, keyringSubject, NEVER, orgSubject, PAGE, RUNTIME_CAPABILITIES, SIGNED_IN, topicTarget, UNNAMED,
} from '@chronolog/authority'
import {
  ACTS, ALL_WORDS, BANNED, ELSEWHERE, ENTER, EVERYBODY, FIRST_SET, FIRST_WORD, FOUNDER, GONE, INVITATION, INVITEES, JOINED, KEPT, KEYRING, keyParty, LENT, maskOf, NOT_HELD, ORG, ORGS, packRow, packRules,
  personId, personParty, placeOf, RENEWS, runtimeWord, setParty, setPlace, SIGNED, UNCONFIRMED, VISITORS, type Party, type PartyRow, type Power, type RightsRows, type Rule, type Way,
} from '@chronolog/authority/rights'
import type { PrincipalId } from '@chronolog/canonical'
import { decidedCaps, deviceSubjectOf, isGatedSubject, principalOfSubject } from './authority-values.js'
import { domainPrivacyAt, withheldFrom, type AuthorityGenesis, type AuthorityRegisters, type QuorumConfig } from './datalog-authority.js'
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
export const SETS = new Names(FIRST_SET, [[ANYONE, EVERYBODY], [SIGNED_IN, SIGNED], [UNNAMED, VISITORS], [ORG_KIND, ORGS], [INVITED, INVITEES]])
const APP_WORDS = new Names(FIRST_WORD, [])
export const wordOf = (cap: string): number => runtimeWord(cap) ?? APP_WORDS.of(cap)
export const knownWord = (cap: string): number | undefined => runtimeWord(cap) ?? APP_WORDS.known(cap)
export const capOf = (word: number): string => RUNTIME_CAPABILITIES[word] ?? (word === ENTER ? 'enter' : APP_WORDS.name(word) ?? `word ${word}`)
/** The set of whoever shows the secret of an invitation. */
export const inviteSet = (id: string): string => `invite:${id}`
export const partyOf = (subject: string): Party =>
  subject.startsWith('acct:') ? personParty(subject.slice(5)) : subject.startsWith('pid:') ? keyParty(subject.slice(4)) : setParty(SETS.of(subject))
const UTF8_DECODER = new TextDecoder()
const utf8Of = (latin1: string): string => {
  const bytes = new Uint8Array(latin1.length)
  for (let i = 0; i < latin1.length; i++) bytes[i] = latin1.charCodeAt(i)
  return UTF8_DECODER.decode(bytes)
}
/** The target that a place stands for (`placeOf`). */
export function targetAt(place: string): string {
  if (place === '/') return PAGE
  const space = place.indexOf(' ')
  return space < 0 ? topicTarget(place === '*' ? '/*' : utf8Of(place)) : `${place.slice(0, space)}:${utf8Of(place.slice(space + 1))}`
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
/** What a role gives at a target. */
export function powersOf(regs: Pick<AuthorityRegisters, 'roleDefs'>, role: string, target: string, until: number): Power[] {
  const caps = regs.roleDefs.get(role)?.caps ?? [], place = placeOf(target), words = maskOf(caps)
  return [{ words, app: 0, until, place }, ...caps.filter(cap => !isRuntimeCapability(cap)).map(cap => ({ words: place === '/' ? (words & maskOf(['govern'])) >>> 0 : 0, app: wordOf(cap), until, place }))]
}
/** Whether a cut keeps out who may read above it too: where only those who have a key read anyway. */
function cutsReading(regs: AuthorityRegisters, cut: string, atMs: number): boolean {
  return cut.startsWith('keys:') || (cut.startsWith('topic:') && (domainPrivacyAt(regs, regs.domainOf(cut.slice(6)), atMs)?.content ?? 'public') !== 'public')
}
const plain = (words: number, apps: boolean, ways: readonly Way[]): Rule => ({ kind: 0, words, apps, ways })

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
  if (row.may.some(p => p.place === '/' && p.words >> GOVERN & 1)) yield [`${GIVEN}/ govern\0`, party]
  if (row.flags & ORG) yield [IN + four(ORGS), party]
  if (row.flags & INVITATION) yield [IN + four(INVITEES), party]
  if (party[0] === '\x03' && row.whose !== undefined) yield [KEYS + row.whose, party.slice(1)]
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
  'devices', 'accounts', 'keyringScopes', 'keyringOwners', 'revoked', 'returned', 'settledJoins', 'worksFor', 'banned', 'removedPeople', 'joinGroups', 'grants', 'groupMembers', 'roleDefs', 'invites', 'cuts', 'seals',
  'settings', 'domainPrivacy',
] as const
type Stamp = readonly unknown[]
const stampOf = (regs: AuthorityRegisters): Stamp => [...SOURCES.map(name => layersNow(regs[name] as ReadonlyMap<string, unknown>)), regs.quorum, regs.signers, regs.admissionMode, regs.approvalScope, regs.timeMs]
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
  /** How often an organization, or a set of another log, is named: it has a row for as long as it is. */
  readonly #named: LayeredMap<string, number>
  /** How often something is said of a topic or of one below it. */
  readonly #said: LayeredMap<string, number>
  readonly who: LayeredMap<Party, Written<PartyRow>>
  readonly rules: LayeredMap<string, Written<readonly Rule[]>>
  readonly topics: LayeredMap<string, Written<null>>
  /** Where rows are found, by the group of their keys: every list is sorted. */
  readonly lists: LayeredMap<string, readonly string[]>
  /** How often a word is given at a place. */
  readonly held: LayeredMap<string, number>
  /** Who decides, by their subject, and what takes their word, by its place. */
  readonly #voters: ReadonlyMap<string, readonly number[]>
  readonly #votes: ReadonlyMap<string, readonly Rule[]>
  /** The next time at which a row is another one though nobody says anything. */
  readonly #untilMs: number
  readonly #moved = new Map<string, Map<string, number>>()

  constructor(readonly genesis: AuthorityGenesis, readonly regs: AuthorityRegisters, readonly atMs: number, before?: RegisterRows) {
    this.#given = new LayeredMap(before === undefined ? undefined : before.#given)
    this.#named = new LayeredMap(before === undefined ? undefined : before.#named)
    this.#said = new LayeredMap(before === undefined ? undefined : before.#said)
    this.who = new LayeredMap(before === undefined ? undefined : before.who)
    this.rules = new LayeredMap(before === undefined ? undefined : before.rules)
    this.topics = new LayeredMap(before === undefined ? undefined : before.topics)
    this.lists = new LayeredMap(before === undefined ? undefined : before.lists)
    this.held = new LayeredMap(before === undefined ? undefined : before.held)
    ;({ voters: this.#voters, votes: this.#votes } = votesOf(regs))
    const was = before?.regs, subjects = new Set<string>(), places = new Set<string>(['/', ...this.#votes.keys(), ...before === undefined ? [] : before.#votes.keys()])
    // What the clock alone changes: an invitation that is over, and a topic that is private from then on
    const passed = before === undefined || atMs < before.atMs || atMs >= before.#untilMs
    this.#people(was, before, subjects)
    this.#gifts(was, subjects, places)
    for (const id of passed ? regs.invites.keys() : keysChanged(was?.invites, regs.invites)) subjects.add(inviteSet(id))
    this.#conditions(was, places, passed)
    this.#untilMs = passed || was?.invites !== regs.invites || was.domainPrivacy !== regs.domainPrivacy ? this.#next(passed ? Infinity : before.#untilMs, was) : before.#untilMs
    for (const subject of subjects) this.#write(subject)
    for (const place of places) this.#rule(place)
    this.#settle()
  }

  /** Whose row may be another one, for what they are. */
  #people(was: AuthorityRegisters | undefined, before: RegisterRows | undefined, subjects: Set<string>): void {
    const { regs, genesis } = this, key = (id: PrincipalId): void => { subjects.add(deviceSubjectOf(id)) }
    for (const name of ['devices', 'accounts', 'keyringScopes', 'keyringOwners', 'revoked', 'returned', 'settledJoins'] as const) for (const id of keysChanged<PrincipalId>(was?.[name], regs[name])) key(id)
    for (const name of ['worksFor', 'banned'] as const) for (const subject of keysChanged(was?.[name], regs[name])) subjects.add(subject)
    for (const account of keysChanged(was?.removedPeople, regs.removedPeople)) subjects.add(accountSubject(account))
    for (const account of keysChanged(was?.joinGroups, regs.joinGroups)) {
      subjects.add(accountSubject(account))
      for (const org of was?.joinGroups.get(account) ?? []) this.#count(this.#named, orgSubject(org), -1, subjects)
      for (const org of regs.joinGroups.get(account) ?? []) this.#count(this.#named, orgSubject(org), 1, subjects)
    }
    const voted = before === undefined ? undefined : before.#voters
    for (const [a, b] of [[voted, this.#voters], [this.#voters, voted]] as const) for (const [who, sets] of a ?? []) if (String(sets) !== String(b?.get(who))) subjects.add(who)
    if (was === undefined) { key(genesis.creator); if (genesis.creatorAccountId !== undefined) subjects.add(accountSubject(genesis.creatorAccountId)) }
  }
  #count(counts: LayeredMap<string, number>, key: string, by: 1 | -1, moved: Set<string>): void {
    const n = counts.get(key) ?? 0
    if (n + by === 0) counts.delete(key); else counts.set(key, n + by)
    if (n === 0 || n + by === 0) moved.add(key)
  }

  /** Grants and memberships. What a role gives changes with the role, for everybody who has it. */
  #gifts(was: AuthorityRegisters | undefined, subjects: Set<string>, places: Set<string>): void {
    const { regs } = this, roles = new Set([...keysChanged(was?.roleDefs, regs.roleDefs)].filter(name => was?.roleDefs.get(name) !== regs.roleDefs.get(name)))
    const give = (subject: string, gone: Partial<Given>, come: Partial<Given>): void => {
      const { sets, may } = this.#given.get(subject) ?? NOTHING
      const next = { sets: changed(sets, gone.sets ?? [], come.sets ?? [], (a, b) => a[0] === b[0] && a[1] === b[1]), may: changed(may, gone.may ?? [], come.may ?? [], samePower) }
      if (next.sets.length + next.may.length === 0) this.#given.delete(subject); else this.#given.set(subject, next)
      subjects.add(subject)
    }
    const name = (subject: string, by: 1 | -1): void => { if (standing(subject) !== 0) this.#count(this.#named, subject, by, subjects) }
    const all = was !== undefined && roles.size > 0
    for (const key of all ? new Set([...was.grants.keys(), ...regs.grants.keys()]) : keysChanged(was?.grants, regs.grants)) {
      const a = was?.grants.get(key), b = regs.grants.get(key), g = b ?? a
      if (g === undefined || (a === b && !roles.has(g.role))) continue
      const subject = g.subject === SIGNED_IN && g.target === PAGE ? UNNAMED : g.subject
      give(subject, { may: a === undefined ? [] : powersOf(was!, a.role, a.target, a.untilMs ?? NEVER) }, { may: b === undefined ? [] : powersOf(regs, b.role, b.target, b.untilMs ?? NEVER) })
      if ((a === undefined) !== (b === undefined)) { name(subject, b === undefined ? -1 : 1); this.#say(g.target, b === undefined ? -1 : 1, places) }
    }
    for (const key of keysChanged(was?.groupMembers, regs.groupMembers)) {
      const a = was?.groupMembers.get(key), b = regs.groupMembers.get(key), m = b ?? a
      if (m === undefined || a === b) continue
      give(m.member, { sets: a === undefined ? [] : [[a.group, a.untilMs ?? NEVER]] }, { sets: b === undefined ? [] : [[b.group, b.untilMs ?? NEVER]] })
      if ((a === undefined) !== (b === undefined)) for (const s of [m.member, m.group]) name(s, b === undefined ? -1 : 1)
    }
    if (roles.size > 0) for (const [id, invite] of regs.invites) if (roles.has(invite.role)) subjects.add(inviteSet(id))
  }
  /** That something is said of a target, or not any more: the topics on the way there may each have a history of their own. */
  #say(target: string, by: 1 | -1, places: Set<string>): void {
    if (!target.startsWith('topic:')) return
    const place = placeOf(target)
    for (let at = place.indexOf('/'); at >= 0; at = place.indexOf('/', at + 1)) if (at > 0) this.#count(this.#said, place.slice(0, at), by, places)
    this.#count(this.#said, place, by, places)
  }

  /** The places whose rules may be others. */
  #conditions(was: AuthorityRegisters | undefined, places: Set<string>, passed: boolean): void {
    const { regs } = this
    for (const cut of keysChanged(was?.cuts, regs.cuts)) {
      if ((was?.cuts.has(cut) ?? false) === regs.cuts.has(cut)) continue
      places.add(placeOf(cut))
      this.#say(cut, regs.cuts.has(cut) ? 1 : -1, places)
    }
    for (const seal of keysChanged(was?.seals, regs.seals)) if (seal.startsWith('grants:')) places.add(placeOf(seal.slice(7)))
    const topics = [...keysChanged(was?.settings, regs.settings)].filter(topic => was?.settings.get(topic) !== regs.settings.get(topic))
    for (const topic of topics) {
      places.add(placeOf(topicTarget(topic)))
      if (was?.settings.has(topic) !== regs.settings.has(topic)) this.#say(topicTarget(topic), regs.settings.has(topic) ? 1 : -1, places)
    }
    // A name like `game/*` begins a history in each topic right below, and what is private goes by where a history begins
    if (topics.some(topic => topic.endsWith('/*'))) for (const place of this.#said.keys()) places.add(place)
    if (passed || topics.length > 0 || [...keysChanged(was?.domainPrivacy, regs.domainPrivacy)].length > 0) for (const cut of regs.cuts) if (cut.startsWith('topic:')) places.add(placeOf(cut))
  }
  /** When the clock next changes something, of all there is (`before` is Infinity) or of what is new. */
  #next(before: number, was: AuthorityRegisters | undefined): number {
    const { regs, atMs } = this, whole = before === Infinity
    let next = before
    for (const id of whole ? regs.invites.keys() : keysChanged(was?.invites, regs.invites)) { const i = regs.invites.get(id); if (i !== undefined && !i.revoked && i.expiresAtMs > atMs) next = Math.min(next, i.expiresAtMs) }
    for (const d of whole ? regs.domainPrivacy.keys() : keysChanged(was?.domainPrivacy, regs.domainPrivacy)) for (const { from } of regs.domainPrivacy.get(d) ?? []) if (from > atMs) next = Math.min(next, from)
    return next
  }

  /** What somebody or a set is: all but what they were given. */
  #is(subject: string): { flags: number; whose?: string; came?: readonly [string, number]; sets: (readonly [number, number])[]; may: readonly Power[] } {
    const { regs, genesis } = this, sets: (readonly [number, number])[] = (this.#voters.get(subject) ?? []).map(set => [set, NEVER])
    const orgs = (names: readonly string[]): void => { sets.push(...names.map(g => [SETS.of(orgSubject(g)), NEVER] as const)) }
    if (subject.startsWith('invite:')) {
      const invite = regs.invites.get(subject.slice(7))
      return invite === undefined || invite.revoked || invite.expiresAtMs <= this.atMs ? { flags: 0, sets, may: [] } : { flags: INVITATION, sets, may: powersOf(regs, invite.role, PAGE, NEVER) }
    }
    const works = regs.worksFor.get(subject), lent = works === undefined ? {} : { ...(works.person === undefined ? {} : { whose: personId(works.person) }) }
    let flags = (regs.banned.has(subject) ? BANNED : 0) | (works === undefined ? 0 : LENT)
    if (subject.startsWith('acct:')) {
      const account = subject.slice(5)
      if (regs.removedPeople.has(account)) flags |= GONE
      if (account === genesis.creatorAccountId) flags |= FOUNDER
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
    const whose = owner !== undefined ? personId(owner) : works !== undefined ? lent.whose : account !== undefined ? personId(account) : undefined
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

  /** The rule by which what is given between the page and a topic's beginning stops there. A name like `game/*` makes topics that no entry names. */
  #begins(place: string): Rule | null {
    if (place === '/' || place.includes(' ') || place.endsWith('*')) return null
    const topic = utf8Of(place), above = topic.slice(0, Math.max(0, topic.lastIndexOf('/')))
    return this.regs.domainOf(topic) !== topic ? null : { kind: 1, words: ALL_WORDS, apps: true, ways: [[0], [2], ...(this.regs.settings.has(`${above}/*`) ? [[3] as const] : [])] }
  }
  #rulesAt(place: string): readonly Rule[] {
    const { regs } = this, out: Rule[] = [], admit = maskOf(['admit']), govern = maskOf(['govern'])
    for (const target of place === '*' ? ['topic:/*', 'topic:/'] : [targetAt(place)]) {
      if (regs.cuts.has(target)) out.push(plain(cutsReading(regs, target, this.atMs) ? ALL_WORDS : (ALL_WORDS & ~maskOf(['read'])) >>> 0, true, [[0], [1]]))
      if (regs.seals.has(`grants:${target}`)) out.push(plain(admit, false, []))
    }
    if (place === '/') {
      if (regs.admissionMode === 'approval') out.push(plain(1 << ENTER, false, [...(regs.approvalScope === 'every' ? [] : [[6] as const]), [5, wordOf('admit'), 1, 0, 0]]))
      if (regs.isSealed('govern', PAGE)) out.push(plain(govern, false, []))
      // Whoever seals the authority freezes who gives what there, too
      if (regs.seals.has(`govern:${PAGE}`)) out.push(plain((admit | govern) >>> 0, false, []))
    }
    return [...out, ...this.#votes.get(place) ?? []]
  }
  #rule(place: string): void {
    const begins = this.#begins(place), own = this.#rulesAt(place), rules = begins === null ? own : [begins, ...own]
    const text = own.length > 0 || (begins !== null && this.#said.has(place)) ? packRules(rules) : undefined, was = this.rules.get(place)
    if (text !== was?.text) {
      const voices = (rules: readonly Rule[] | undefined): number => rules?.some(r => r.ways.some(w => w.length > 1) || !r.ways.some(w => w[0] === 1 || w[0] === 2)) === true ? 1 : 0
      if (text === undefined) this.rules.delete(place); else this.rules.set(place, { from: rules, text })
      this.#step(RULES, place, (text === undefined ? 0 : 1) - (was === undefined ? 0 : 1))
      this.#step(VOICES, place, (text === undefined ? 0 : voices(rules)) - voices(was?.from))
    }
    const topic = text !== undefined && begins !== null ? this.#topic(place) : undefined
    if (topic === this.topics.get(place)?.text) return
    if (topic === undefined) this.topics.delete(place); else this.topics.set(place, { from: null, text: topic })
  }
  /** That a topic has a history of its own, and whether it says things of its own. */
  #topic(place: string): string {
    const { by: _, ...says } = this.regs.settings.get(utf8Of(place)) ?? {}
    return String.fromCharCode(1 | (Object.values(says).some(v => v !== undefined) ? 2 : 0))
  }

  get(key: string): Uint8Array | undefined {
    const table = key[0]!, rest = key.slice(1)
    if (table === WHO) { const row = this.who.get(rest); return row && bytesOf(row) }
    if (table === HELD) { const n = this.held.get(key); return n === undefined ? undefined : cbor(0, n) }
    if (table === RULES || table === TOPICS) {
      const row = table === RULES ? this.rules.get(rest) : this.topics.get(rest)
      if (row !== undefined) return bytesOf(row)
      const begins = this.#begins(rest), text = begins === null ? undefined : table === RULES ? packRules([begins]) : this.#topic(rest)
      return text === undefined ? undefined : cbor(2, text.length, text)
    }
    const at = table === IN ? 5 : table === GIVEN ? key.indexOf('\0') + 1 : table === KEYS ? 33 : 1, list = this.lists.get(key.slice(0, at)) ?? [], step = key.slice(at)
    return list[placeIn(list, step)] === step ? cbor(2, 0) : undefined
  }
  list(prefix: string): readonly string[] {
    const table = prefix[0]!
    if (table !== RULES && table !== VOICES) return this.lists.get(prefix) ?? []
    // Places, by how they begin
    const list = this.lists.get(table) ?? [], begin = prefix.slice(1)
    return begin === '' ? list : list.slice(placeIn(list, begin), placeIn(list, begin + '\u{ffff}')).map(place => place.slice(begin.length))
  }
  rowOf(party: Party): PartyRow { return this.who.get(party)?.from ?? { flags: 0, sets: [], may: [] } }
}
/** What a set is by its name alone: an organization, or of another log. */
const standing = (subject: string): number => (isSomebody(subject) ? 0 : subject.startsWith('org:') ? ORG : fromOf(subject) !== null ? ELSEWHERE : 0)

/** Who decides, and what takes their word. */
function votesOf(regs: AuthorityRegisters): { readonly voters: ReadonlyMap<string, readonly number[]>; readonly votes: ReadonlyMap<string, readonly Rule[]> } {
  const voters = new Map<string, number[]>(), votes = new Map<string, Rule[]>(), { quorum } = regs
  if (quorum === null) return { voters, votes }
  const { approvers, need = regs.signers.need ?? 1 }: QuorumConfig = quorum, [n, of] = typeof need === 'number' ? [need, 0] : need
  // A key that acts for a person has nothing of its own: named as an approver it stands for them
  const speaker = (s: string): string => { const a = s.startsWith('pid:') ? regs.accounts.get(principalOfSubject(s)) : undefined; return a === undefined ? s : accountSubject(a) }
  const names = typeof approvers === 'string' ? [approvers] : approvers, holders = names.filter(a => a.startsWith('holders:')), listed = names.filter(a => !a.startsWith('holders:'))
  const set = approvers === 'signers' ? 'signers' : typeof approvers === 'string' && !isSomebody(approvers) ? approvers : 'approvers'
  const members = set === 'signers' ? new Set(Object.keys(regs.signers.devices).map(k => speaker(`pid:${k}`))) : set === 'approvers' ? new Set(listed.map(speaker)) : []
  for (const who of members) voters.set(who, [SETS.of(set)])
  const ways: Way[] = [...holders.map((h): Way => [5, wordOf(h.slice(8)), n, of, 1]), ...(listed.length > 0 ? [[4, SETS.of(set), n, of, 1] as const] : [])], caps = decidedCaps(quorum)
  const put = (place: string, words: number, kind = 0): void => { votes.set(place, [...votes.get(place) ?? [], { kind, words, apps: false, ways }]) }
  if (caps.length > 0) put('/', maskOf(caps), quorum.renewOwnKeyrings === true ? RENEWS : 0)
  for (const s of quorum.gated.filter(isGatedSubject)) for (const name of s === SIGNED_IN ? [s, UNNAMED] : [s]) put(setPlace(SETS.of(name)), maskOf(['admit']))
  return { voters, votes }
}
