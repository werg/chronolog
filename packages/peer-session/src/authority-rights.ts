/**
 * Who may do what under a log's registers: their rows for the module of rights (`@chronolog/authority/rights`), and what the fold, the service and programs ask of it. The
 * rules are the module's alone. Here people, words and places get the names that a log has for them.
 */
import {
  accountSubject, ANYONE, directGrant, fromOf, isRuntimeCapability, isSomebody, jobOf, keyringSubject, NEVER, orgSubject, OWN_CAPABILITIES, PAGE, RUNTIME_CAPABILITIES, SIGNED_IN, subjectKind, targetKind, targetName, topicTarget, UNNAMED,
} from '@chronolog/authority'
import {
  ACTS, ALL_WORDS, BANNED, ELSEWHERE, ENTER, EVERYBODY, FIRST_SET, FIRST_WORD, FOUNDER, GONE, holdsAt, INVITATION, INVITEES, JOINED, KEPT, KEYRING, keyParty, latin, LENT, maskOf, NOT_HELD, ORG, ORGS, packRow,
  packRules, partyKey, personId, personParty, placeOf, Rights, rulesKey, runtimeWord, setParty, setPlace, SIGNED, topicKey, UNCONFIRMED, VISITORS, type Fact, type Party, type PartyRow, type Power,
  type RightsRefusal, type RightsRows, type Rule, type Source, type Subject, type Way,
} from '@chronolog/authority/rights'
import { bytesToHex, type PrincipalId } from '@chronolog/canonical'
import { isCircle } from '@chronolog/protocol'
import { decidedCaps, deviceSubjectOf, isGatedSubject, principalOfSubject } from './authority-values.js'
import { domainPrivacyAt, memberIndex, withheldFrom, type AuthorityGenesis, type AuthorityRegisters, type QuorumConfig } from './datalog-authority.js'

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
const SETS = new Names(FIRST_SET, [[ANYONE, EVERYBODY], [SIGNED_IN, SIGNED], [UNNAMED, VISITORS], [ORG_KIND, ORGS], [INVITED, INVITEES]])
const APP_WORDS = new Names(FIRST_WORD, [])
const wordOf = (cap: string): number => runtimeWord(cap) ?? APP_WORDS.of(cap)
const knownWord = (cap: string): number | undefined => runtimeWord(cap) ?? APP_WORDS.known(cap)
export const capOf = (word: number): string => RUNTIME_CAPABILITIES[word] ?? (word === ENTER ? 'enter' : APP_WORDS.name(word) ?? `word ${word}`)
/** The set of whoever shows the secret of an invitation. */
const inviteSet = (id: string): string => `invite:${id}`
const partyOf = (subject: string): Party =>
  subject.startsWith('acct:') ? personParty(subject.slice(5)) : subject.startsWith('pid:') ? keyParty(subject.slice(4)) : setParty(SETS.of(subject))
const utf8Of = (latin1: string): string => new TextDecoder().decode(Uint8Array.from(latin1, c => c.charCodeAt(0)))
/** The target that a place stands for (`placeOf`). */
export function targetAt(place: string): string {
  if (place === '/') return PAGE
  const space = place.indexOf(' ')
  return space < 0 ? topicTarget(place === '*' ? '/*' : utf8Of(place)) : `${place.slice(0, space)}:${utf8Of(place.slice(space + 1))}`
}

// ---- rows ----

interface Own { flags: number; whose?: string; came?: readonly [string, number]; readonly sets: [number, number][]; readonly may: Power[] }
/** A value as the module writes it: a text of bytes, or a count. */
function cbor(major: number, n: number, more = ''): Uint8Array {
  const head = n < 24 ? [major << 5 | n] : n < 256 ? [major << 5 | 24, n] : n < 65536 ? [major << 5 | 25, n >> 8, n & 255] : [major << 5 | 26, n >>> 24, n >>> 16 & 255, n >>> 8 & 255, n & 255]
  const out = new Uint8Array(head.length + more.length)
  out.set(head)
  for (let i = 0; i < more.length; i++) out[head.length + i] = more.charCodeAt(i)
  return out
}

/** Whether a cut keeps out who may read above it too: where only those who have a key read anyway. */
function cutsReading(regs: AuthorityRegisters, cut: string, atMs: number): boolean {
  return cut.startsWith('keys:') || (cut.startsWith('topic:') && (domainPrivacyAt(regs, regs.domainOf(cut.slice(6)), atMs)?.content ?? 'public') !== 'public')
}

class RegisterRows implements RightsRows {
  readonly #own = new Map<string, Own>()
  readonly #rules = new Map<string, Rule[]>()
  readonly #rows = new Map<string, Uint8Array>()
  readonly #groups = new Map<string, readonly string[]>()
  /** `atMs`: an invitation that is over by then stands no more, and what is to be private from then on is. */
  constructor(readonly genesis: AuthorityGenesis, readonly regs: AuthorityRegisters, readonly atMs = regs.timeMs) {
    this.#people()
    this.#given()
    this.#conditions()
    this.#write()
  }
  #row(subject: string): Own {
    const key = partyKey(partyOf(subject))
    let row = this.#own.get(key)
    if (row === undefined) this.#own.set(key, row = { flags: subject.startsWith('org:') ? ORG : fromOf(subject) !== null ? ELSEWHERE : 0, sets: [], may: [] })
    return row
  }
  #rule(place: string, rule: Rule): void { const at = this.#rules.get(place); if (at === undefined) this.#rules.set(place, [rule]); else at.push(rule) }

  #people(): void {
    const { genesis, regs } = this
    for (const id of new Set<PrincipalId>([...regs.devices, ...regs.accounts.keys(), ...regs.keyringScopes.keys(), ...regs.revoked.keys(), ...[...regs.worksFor.keys(), ...regs.banned].filter(s => s.startsWith('pid:')).map(principalOfSubject)])) {
      const subject = deviceSubjectOf(id), o = this.#row(subject), account = regs.accounts.get(id), scope = regs.keyringScopes.get(id), lacks = withheldFrom(regs, subject), works = regs.worksFor.get(subject), back = regs.returned.get(id)
      if (regs.devices.has(id)) o.flags |= JOINED
      if (regs.revoked.has(id)) o.flags |= GONE
      if (regs.banned.has(subject)) o.flags |= BANNED
      if (id === genesis.creator) o.flags |= FOUNDER
      if (lacks !== null) o.flags |= lacks.has('admit') ? UNCONFIRMED : KEPT
      if (works !== undefined) { o.flags |= LENT; if (works.person !== undefined) o.whose = personId(works.person) }
      else if (account !== undefined) { o.flags |= ACTS; o.whose = personId(account); this.#row(accountSubject(account)) }
      if (back !== undefined && !regs.revoked.has(id)) o.came = [keyParty(back.keyringHex).slice(1), back.atMs ?? NOT_HELD]
      if (scope === undefined) continue
      o.flags |= KEYRING
      o.sets.push([SETS.of(keyringSubject(scope)), NEVER])
      const of = regs.keyringOwners.get(id)?.accountId
      if (of !== undefined) o.whose = personId(of)
    }
    for (const account of regs.removedPeople.keys()) this.#row(accountSubject(account)).flags |= GONE
    for (const s of regs.banned) if (s.startsWith('acct:')) this.#row(s).flags |= BANNED
    if (genesis.creatorAccountId !== undefined) this.#row(accountSubject(genesis.creatorAccountId)).flags |= FOUNDER
    for (const [subject, { person }] of regs.worksFor) if (subject.startsWith('acct:')) { const o = this.#row(subject); o.flags |= LENT; if (person !== undefined) o.whose = personId(person) }
    for (const [account, orgs] of regs.joinGroups) this.#row(accountSubject(account)).sets.push(...this.orgs(orgs))
  }
  orgs(names: readonly string[]): [number, number][] { return names.map(g => { this.#row(orgSubject(g)); return [SETS.of(orgSubject(g)), NEVER] }) }

  #given(): void {
    const { regs } = this
    for (const g of regs.grants.values()) this.#row(g.subject === SIGNED_IN && g.target === PAGE ? UNNAMED : g.subject).may.push(...powersOf(regs, g.role, g.target, g.untilMs ?? NEVER))
    for (const m of regs.groupMembers.values()) { this.#row(m.group); this.#row(m.member).sets.push([SETS.of(m.group), m.untilMs ?? NEVER]) }
    for (const [id, invite] of regs.invites) if (!invite.revoked && invite.expiresAtMs > this.atMs) { const o = this.#row(inviteSet(id)); o.flags |= INVITATION; o.may.push(...powersOf(regs, invite.role, PAGE, NEVER)) }
  }

  #conditions(): void {
    const { regs } = this, plain = (words: number, apps: boolean, ways: readonly Way[]): Rule => ({ kind: 0, words, apps, ways }), admit = maskOf(['admit']), govern = maskOf(['govern'])
    for (const cut of regs.cuts) {
      this.#rule(placeOf(cut), plain(cutsReading(regs, cut, this.atMs) ? ALL_WORDS : (ALL_WORDS & ~maskOf(['read'])) >>> 0, true, [[0], [1]]))
    }
    if (regs.admissionMode === 'approval') this.#rule('/', plain(1 << ENTER, false, [...(regs.approvalScope === 'every' ? [] : [[6] as const]), [5, wordOf('admit'), 1, 0, 0]]))
    if (regs.quorum !== null) this.#quorum(regs.quorum)
    if (regs.isSealed('govern', PAGE)) this.#rule('/', plain(govern, false, []))
    // Whoever seals the authority freezes who gives what there, too
    if (regs.seals.has(`govern:${PAGE}`)) this.#rule('/', plain((admit | govern) >>> 0, false, []))
    for (const s of regs.seals) if (s.startsWith('grants:')) this.#rule(placeOf(s.slice(7)), plain(admit, false, []))
  }
  #quorum(quorum: QuorumConfig): void {
    const { regs } = this, { approvers, need = regs.signers.need ?? 1 } = quorum, [n, of] = typeof need === 'number' ? [need, 0] : need, plain = (words: number, ways: readonly Way[]): Rule => ({ kind: 0, words, apps: false, ways })
    // A key that acts for a person has nothing of its own: named as an approver it stands for them
    const speaker = (s: string): string => { const a = s.startsWith('pid:') ? regs.accounts.get(principalOfSubject(s)) : undefined; return a === undefined ? s : accountSubject(a) }
    const names = typeof approvers === 'string' ? [approvers] : approvers, holders = names.filter(a => a.startsWith('holders:')), listed = names.filter(a => !a.startsWith('holders:'))
    const set = approvers === 'signers' ? 'signers' : typeof approvers === 'string' && !isSomebody(approvers) ? approvers : 'approvers'
    const members = set === 'signers' ? new Set(Object.keys(regs.signers.devices).map(k => speaker(`pid:${k}`))) : set === 'approvers' ? new Set(listed.map(speaker)) : []
    for (const who of members) this.#row(who).sets.push([SETS.of(set), NEVER])
    const ways: Way[] = [...holders.map((h): Way => [5, wordOf(h.slice(8)), n, of, 1]), ...(listed.length > 0 ? [[4, SETS.of(set), n, of, 1] as const] : [])]
    const caps = decidedCaps(quorum)
    if (caps.length > 0) this.#rule('/', plain(maskOf(caps), ways))
    for (const s of quorum.gated.filter(isGatedSubject)) for (const name of s === SIGNED_IN ? [s, UNNAMED] : [s]) this.#rule(setPlace(SETS.of(name)), plain(maskOf(['admit']), ways))
  }

  /** The rule by which what is given between the page and a topic's beginning stops there. A name like `game/*` makes topics that no entry names. */
  #begins(place: string): Rule | null {
    if (place === '/' || place.includes(' ') || place.endsWith('*')) return null
    const topic = utf8Of(place), above = topic.slice(0, Math.max(0, topic.lastIndexOf('/')))
    return this.regs.domainOf(topic) !== topic ? null : { kind: 1, words: ALL_WORDS, apps: true, ways: [[0], [2], ...(this.regs.settings.has(`${above}/*`) ? [[3] as const] : [])] }
  }
  #rulesAt(place: string): readonly Rule[] { const begins = this.#begins(place), rules = this.#rules.get(place) ?? []; return begins === null ? rules : [begins, ...rules] }
  /** Where a history of its own begins, of the topics that something is said of or that stand above them. */
  #beginnings(): readonly string[] {
    const { regs } = this, out = new Set<string>()
    for (const target of [...[...regs.grants.values()].map(g => g.target), ...regs.cuts, ...[...regs.settings.keys()].map(topicTarget)]) {
      const steps = target.startsWith('topic:') ? placeOf(target).split('/') : []
      steps.forEach((_, i) => { const place = steps.slice(0, i + 1).join('/'); if (place !== '' && this.#begins(place) !== null) out.add(place) })
    }
    return [...out]
  }

  #write(): void {
    const counts = new Map<string, number>(), text = (key: string, value: string): void => { this.#rows.set(key, cbor(2, value.length, value)) }
    const four = (n: number): string => setParty(n).slice(1), govern = runtimeWord('govern')!
    for (const [key, o] of this.#own) {
      if (o.flags === 0 && o.whose === undefined && o.sets.length + o.may.length === 0) continue
      const party = key.slice(1)
      text(key, packRow(o))
      for (const [set] of o.sets) text(`\x05${four(set)}${party}`, '')
      for (const p of o.may) {
        text(`\x06${p.place}\0${party}`, '')
        if (p.place === '/' && p.words >> govern & 1) text(`\x06/ govern\0${party}`, '')
        for (let w = 0; w < 32; w++) if (p.words >> w & 1) { const k = `\x04${p.place}\0${four(w)}`; counts.set(k, (counts.get(k) ?? 0) + 1) }
        if (p.app !== 0) { const k = `\x04${p.place}\0${four(p.app)}`; counts.set(k, (counts.get(k) ?? 0) + 1) }
      }
      if (o.flags & ORG) text(`\x05${four(ORGS)}${party}`, '')
      if (o.flags & INVITATION) text(`\x05${four(INVITEES)}${party}`, '')
      if (party.startsWith('\x03') && o.whose !== undefined) text(`\x07${o.whose}${party.slice(1)}`, '')
    }
    for (const place of new Set([...this.#rules.keys(), ...this.#beginnings()])) {
      const rules = this.#rulesAt(place)
      text(rulesKey(place), packRules(rules))
      if (rules.some(r => r.ways.some(w => w.length > 1) || !r.ways.some(w => w[0] === 1 || w[0] === 2))) text(`\x03${place}`, '')
      if (rules.some(r => r.kind === 1)) text(topicKey(place), this.#topic(place))
    }
    for (const [key, n] of counts) this.#rows.set(key, cbor(0, n))
  }
  /** That a topic has a history of its own, and whether it says things of its own. */
  #topic(place: string): string {
    const { by: _, ...says } = this.regs.settings.get(utf8Of(place)) ?? {}
    return String.fromCharCode(1 | (Object.values(says).some(v => v !== undefined) ? 2 : 0))
  }

  get(key: string): Uint8Array | undefined {
    const row = this.#rows.get(key)
    if (row !== undefined || (key[0] !== '\x02' && key[0] !== '\x08')) return row
    const begins = this.#begins(key.slice(1))
    if (begins === null) return undefined
    const value = key[0] === '\x02' ? packRules([begins]) : this.#topic(key.slice(1))
    return cbor(2, value.length, value)
  }
  list(group: string): readonly string[] {
    let steps = this.#groups.get(group)
    if (steps === undefined) this.#groups.set(group, steps = [...this.#rows.keys()].filter(k => k.startsWith(group)).map(k => k.slice(group.length)).sort())
    return steps
  }
  rowOf(party: Party): PartyRow { return this.#own.get(partyKey(party)) ?? { flags: 0, sets: [], may: [] } }
  /** The keys of what is said, and not of what follows from it. */
  *said(): Iterable<string> { for (const key of this.#rows.keys()) if (key < '\x03' || key[0] === '\x08') yield key }
}
/** What a role gives at a target. */
function powersOf(regs: AuthorityRegisters, role: string, target: string, until: number): Power[] {
  const caps = regs.roleDefs.get(role)?.caps ?? [], place = placeOf(target), words = maskOf(caps)
  return [{ words, app: 0, until, place }, ...caps.filter(cap => !isRuntimeCapability(cap)).map(cap => ({ words: place === '/' ? (words & maskOf(['govern'])) >>> 0 : 0, app: wordOf(cap), until, place }))]
}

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

const STATES = new WeakMap<AuthorityRegisters, AuthorityState>()
/** One for each snapshot of the registers: an entry clones them. */
export function authorityStateOf(genesis: AuthorityGenesis, regs: AuthorityRegisters): AuthorityState {
  let state = STATES.get(regs)
  if (state === undefined) { const rows = new RegisterRows(genesis, regs); STATES.set(regs, state = { genesis, regs, rows, rights: new Rights(rows) }) }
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
  return word === undefined ? [] : [...state.rights.holders(word, placeOf(target), at).keys()].map(party => nameOf(state.regs, state.regs, party)).sort()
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
  /** So many as decide have agreed to all of the entry. */
  | { readonly kind: 'agreed' }

export interface Refused { readonly why: RightsRefusal['why']; /** By the name that the log has for them; null where it is about nobody. */ readonly who: string | null; readonly cap: string; readonly target: string }
/** Whether what an entry makes of the registers is its author's to do: who has what afterwards that they hadn't, or hasn't any more. `same`: nobody. */
export function judgeChange(genesis: AuthorityGenesis, regs: AuthorityRegisters, next: AuthorityRegisters, by: { readonly author: PrincipalId; readonly along: readonly PrincipalId[]; readonly at: number; readonly evidence: readonly Evidence[] }): Refused | 'same' | null {
  // By the clock of the entry on both sides: that an invitation ended, or that a topic is private from now on, is nobody's act
  const over = [...regs.invites.values()].some(i => !i.revoked && i.expiresAtMs > regs.timeMs && i.expiresAtMs <= by.at) ||
    [...regs.cuts].some(cut => cutsReading(regs, cut, regs.timeMs) !== cutsReading(regs, cut, by.at))
  const after = authorityStateOf(genesis, next)
  const rows = over ? new RegisterRows(genesis, regs, by.at) : null, before = rows === null ? authorityStateOf(genesis, regs) : { rows, rights: new Rights(rows) }
  const same = (a: Uint8Array | undefined, b: Uint8Array | undefined): boolean => a === b || (a !== undefined && b !== undefined && a.length === b.length && a.every((x, i) => x === b[i]))
  const keys = new Set([...before.rows.said(), ...after.rows.said()]), edits: [string, string | undefined][] = []
  for (const key of [...keys].sort()) {
    const is = after.rows.get(key)
    // An organization that nobody is in any more keeps its name
    const was = before.rows.get(key)
    if (!same(was, is) && !(is === undefined && was !== undefined && textOf(was) === NOBODYS_ORG)) edits.push([key, is === undefined ? undefined : textOf(is)])
  }
  if (edits.length === 0) return 'same'
  const facts = by.evidence.flatMap((e): Fact[] =>
    e.kind === 'agreed' ? before.rows.list('\x03').map(place => ['agreed', place] as const)
      : e.kind === 'in' ? [['shown', partyOf(e.subject), SETS.of(e.set)]]
        : e.kind === 'invited' ? [['shown', partyOf(e.subject), SETS.of(inviteSet(e.inviteId))]]
          : [[e.kind, keyParty(e.device).slice(1), personId(e.account)]])
  const said = before.rights.change({ author: keyParty(by.author).slice(1), along: by.along.map(id => keyParty(id).slice(1)), at: by.at, facts, edits })
  return 'wrote' in said ? null : { why: said.refused.why, who: said.refused.party === null ? null : nameOf(regs, next, said.refused.party), cap: capOf(said.refused.word), target: said.refused.place === '' ? PAGE : targetAt(said.refused.place) }
}
function nameOf(regs: AuthorityRegisters, next: AuthorityRegisters, party: Party): string {
  const id = party.slice(1)
  if (party[0] === '\x03') return `pid:${bytesToHex(Uint8Array.from(id, c => c.charCodeAt(0)))}`
  if (party[0] === '\x01') return SETS.name(id.charCodeAt(0) | id.charCodeAt(1) << 8 | id.charCodeAt(2) << 16 | id.charCodeAt(3) << 24) ?? 'a set'
  for (const r of [next, regs]) for (const who of [...r.accounts.values()].map(accountSubject).concat([...memberIndex(r).memberOf.keys()], [...r.worksFor.keys()])) if (who.startsWith('acct:') && personId(who.slice(5)) === id) return who
  return 'somebody'
}
const NOBODYS_ORG = packRow({ flags: ORG, sets: [], may: [] })
/** The bytes of a value as `cbor` makes it. */
function textOf(value: Uint8Array): string {
  const wide = [1, 2, 4][(value[0]! & 31) - 24] ?? 0
  return latin(value.subarray(1 + wide))
}
