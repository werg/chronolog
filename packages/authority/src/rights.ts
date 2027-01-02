/**
 * Who may do what in a log, as rows and the questions about them (docs/POWERS.md §2). What follows from them is worked out in the module (`rights-module.ts`); this gives it
 * people, words and places as it has them, and keeps its answers. A `Rights` never changes: a change of rights makes another one.
 */
import { blake3Sync, bytesToHex, hexToBytes, takeOldest, utf8 } from '@chronolog/canonical'
import { accountSubject, NOT_HELD, PAGE, RUNTIME_CAPABILITIES } from './model.js'
import { askRights, latin, type RightsEdits, type RightsRows } from './rights-module.js'
import { wayTo, type Place } from './place.js'
import { conditionOrder, COUNTED, isUses, type CountedUses, type Narrowing, type Uses } from './power.js'
import type { RowId } from './rule.js'

export { NOT_HELD }

// What a key, a person or a set is (`rows.rs`). `AGENT`: an account with a row of its own that says who answers for it (`whose`) or that nobody does. `DEPUTY`: a key that a
// loan made for a person (`whose`), which has what that loan gives and nothing of theirs
export const GONE = 1, BANNED = 2, ACTS = 8, AGENT = 16, UNCONFIRMED = 32, KEPT = 64, KEYRING = 128, FOUNDER = 256, JOINED = 512, INVITATION = 1024, ORG = 2048, ELSEWHERE = 4096, DEPUTY = 32768
/** What kind of key or account it is: a passkey, a code of the owner's, and an account that its issuer calls an agent's, whether the log has a row about that or not. */
export const PASSKEY = 4, CODE = 8192, HOSTED = 16384
/**
 * Sets that every log has: everybody, whoever is signed in, whoever was given nothing by name where it is asked or above, every organization, whoever takes an invitation, who
 * signs for the log, whoever was let in where it is asked or above, and whose the topic is.
 */
export const EVERYBODY = 1, SIGNED = 2, VISITORS = 3, ORGS = 4, INVITEES = 5, SIGNING = 6, MEMBERS = 7, OWNERS = 8
/** The first number of a set, and of a word, that a log has a name for itself. */
export const FIRST_SET = 16, FIRST_WORD = 32
/** No word but what `*` has of apps: every word of theirs, also those that nobody has named yet. Powers with `*` are found under it. */
export const EVERY = 31

const WORDS: ReadonlyMap<string, number> = new Map(RUNTIME_CAPABILITIES.map((cap, i) => [cap, i]))
export const runtimeWord = (cap: string): number | undefined => WORDS.get(cap)
export const maskOf = (caps: Iterable<string>): number => { let m = 0; for (const cap of caps) { const w = WORDS.get(cap); if (w !== undefined) m |= 1 << w } return m >>> 0 }
/** To put a keyring of one's own in the place of another, like for like: no word that anybody is given, but a rule can hold it back. */
export const RENEW = 15
/** What a rule about `*` holds back. To come in (`enter`) is none of it. */
export const ALL_WORDS = maskOf(RUNTIME_CAPABILITIES.filter(cap => cap !== 'enter'))

/** Somebody or a set, as rows name them: the key of their row without its table. */
export type Party = string
export const setParty = (n: number): Party => `\x01${number32(n)}`
export const keyParty = (id: string): Party => `\x03${latin(hexToBytes(id))}`
const people = new Map<string, string>()
/** A person by the digest of their account: every row of theirs is as long as any other's. */
export const personParty = (account: string): Party => `\x02${personId(account)}`
export function personId(account: string): string {
  let id = people.get(account)
  if (id === undefined) {
    if (people.size >= 1 << 16) takeOldest(people)
    people.set(account, id = latin(blake3Sync(utf8(accountSubject(account)))))
  }
  return id
}

/** A target as rows have it: `/`, a topic, or a kind, a space and a name. */
export function placeOf(target: string): string {
  if (target === PAGE) return '/'
  const at = target.indexOf(':'), kind = target.slice(0, at), name = latin(utf8(target.slice(at + 1)))
  return kind !== 'topic' ? `${kind} ${name}` : name === '/' || name === '/*' ? '*' : name
}
/** A place of a rule as rows have it: a character for each byte. */
export const placeKey = (place: Place): string => latin(utf8(place))

/** For whom uses are counted, by its number in a row. */
const EACH: readonly ('key' | 'person' | undefined)[] = [undefined, 'key', 'person']
const number32 = (n: number): string => String.fromCharCode(n & 255, n >>> 8 & 255, n >>> 16 & 255, n >>> 24)

/** Bytes that only grow, a character each. */
export class Pack {
  #out = ''
  u8(n: number): this { this.#out += String.fromCharCode(n & 255); return this }
  u16(n: number): this { return this.u8(n).u8(n >>> 8) }
  u32(n: number): this { this.#out += number32(n); return this }
  /** A time: whole, and at least -1. */
  u64(n: number): this { return n < 0 ? this.u32(0xffff_ffff).u32(0xffff_ffff) : this.u32(n % 2 ** 32).u32(Math.floor(n / 2 ** 32)) }
  raw(s: string): this { this.#out += s; return this }
  name(s: string): this { return this.u16(s.length).raw(s) }
  id(id: RowId): this { return this.raw(latin(hexToBytes(id))) }
  ids(ids: readonly RowId[]): this { this.u16(ids.length); for (const id of ids) this.id(id); return this }
  words(words: readonly number[]): this { this.u16(words.length); for (const word of words) this.u32(word); return this }
  /** A name of whatever signs. */
  text8(s: string): this { return this.name(latin(utf8(s))) }
  /** The kinds of conditions that whoever asks reads. */
  reads(kinds: readonly string[]): this { this.u16(kinds.length); for (const kind of kinds) this.text8(kind); return this }
  /** Whose people are asked first. */
  from(place: Place | undefined): this { return place === undefined ? this.u8(0) : this.u8(1).name(placeKey(place)) }
  text(): string { return this.#out }
  bytes(): Uint8Array {
    const s = this.#out, out = new Uint8Array(s.length)
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i)
    return out
  }
}
const TEXT = new TextDecoder('utf-8', { ignoreBOM: true })
class Unpack {
  readonly #view: DataView
  at = 0
  constructor(readonly bytes: Uint8Array) { this.#view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length) }
  get more(): boolean { return this.at < this.bytes.length }
  u8(): number { return this.#view.getUint8(this.at++) }
  u16(): number { this.at += 2; return this.#view.getUint16(this.at - 2, true) }
  u32(): number { this.at += 4; return this.#view.getUint32(this.at - 4, true) }
  i64(): number { this.at += 8; return Number(this.#view.getBigInt64(this.at - 8, true)) }
  raw(n: number): string { this.at += n; return latin(this.bytes.subarray(this.at - n, this.at)) }
  name(): string { return this.raw(this.u16()) }
  id(): RowId { this.at += 32; return bytesToHex(this.bytes.subarray(this.at - 32, this.at)) }
  ids(): readonly RowId[] { return Array.from({ length: this.u16() }, () => this.id()) }
  text8(): string { const n = this.u16(); this.at += n; return TEXT.decode(this.bytes.subarray(this.at - n, this.at)) }
  conditions(): readonly RowCondition[] {
    return Array.from({ length: this.u16() }, (): RowCondition => {
      const of = this.text8(), any: string[] = [], size = this.u16(), end = this.at + size
      if (of === COUNTED) { const n = this.i64(), per = this.i64(), each = EACH[this.u8()]; return { n, ...(per === 0 ? {} : { per }), ...(each === undefined ? {} : { each }), id: this.id() } }
      while (this.at < end) any.push(this.text8())
      return { of, any }
    }).sort(conditionOrder)
  }
  party(): Party { const kind = this.u8(); return String.fromCharCode(kind) + this.raw(kind === 1 ? 4 : 32) }
}

// ---- rows ----

/** A condition as rows have it. */
export type RowCondition = Narrowing | CountedUses
/** What lets somebody do something, as rows have it: names of words as numbers, and roles written out (`Power` of `power.ts` says what each part means). */
export interface RowPower {
  readonly who: Party
  /** It has `*`, which leaves out `except`. Words named beside it stand in `words` and `apps`, as all do that it has by name. */
  readonly all: boolean
  /** Some of it came by a role, so it changes with that. */
  readonly role: boolean
  readonly words: number
  readonly apps: readonly number[]
  readonly except: { readonly words: number; readonly apps: readonly number[] }
  readonly place: string
  readonly until: number
  readonly lends: number
  /** It ends with the person who answers for the agent. */
  readonly ends: boolean
  /** Of a loan: whose, and by which power of theirs, the one that stands in its place by now. Without `from` by any. */
  readonly lender?: Party
  readonly from?: RowId
  readonly tied: boolean
  readonly laws: readonly string[]
  readonly only: readonly RowCondition[]
}
/** Somebody or a set: what they are, where they were let in, the sets they are in, and the powers that name them. */
export interface PartyRow {
  readonly flags: number
  /** The person whose key it is, or who answers for an agent. */
  readonly whose?: string
  /** The keyring by which a key came in, and when its person came back with it (`NOT_HELD`: they never lost the others). */
  readonly came?: readonly [keyring: string, atMs: number]
  /** Each place where they were let in by an admission, and the tied loan that it hangs on. Where a given power names them they are in too, and that isn't said here. */
  readonly in: readonly (readonly [place: string, tie: RowId | null])[]
  readonly sets: readonly (readonly [set: number, until: number])[]
  readonly may: readonly RowId[]
}
/** Somebody of whom the log knows nothing. */
export const NO_ROW: PartyRow = Object.freeze({ flags: 0, in: [], sets: [], may: [] })
/** How far a program lets a word of its own be lent: on and on, once, or not at all. */
export const LEND = Object.freeze({ any: 0, once: 1, never: 2 })
/** A topic, or a name that stands for many: that it began, whose it is, and the words that the program declares which is bound there. */
export interface TopicRow {
  /** It has a history of its own. */
  readonly own: boolean
  /** It says itself who orders and who reads it. */
  readonly sets: boolean
  readonly owner?: Party
  readonly words: readonly (readonly [word: number, lend: number])[]
}
/** Whoever is in a set (0), or was given a word (1). */
export type RowWhom = readonly [kind: 0 | 1, of: number]
/**
 * `here` (0), `above` (1), `named` (4), or so many who agree (2): `need` of `counted`, each once, or with `parts` more than `need` in so many of them all.
 * `guarded`: whoever may stop it, or takes the place of voters that are gone. They don't count, and who is one of them is for the rule to decide, too.
 */
export type RowWay = readonly [kind: 0 | 1 | 4] | readonly [kind: 2, need: number, parts: number, counted: readonly RowWhom[], guarded: readonly RowWhom[], more: RowMore]
/** What else an `agree` says, as `read_rules` has it: how many have to say something (of so many parts of them all), by which kinds of keys (`BY_KIND`, 0: any), and bits of `SAYS`. */
export interface RowMore { readonly least: number; readonly leastParts: number; readonly keys: number; readonly says: number }
export const BY_KIND = Object.freeze({ code: 1, device: 2, passkey: 4 })
export const SAYS = Object.freeze({ eachAgent: 1, notAuthor: 2, together: 4, noRules: 8, more: 16, ofVoices: 32 })
/** A rule as rows have it (`read_rules` in `rows.rs`). */
export interface RowRule {
  readonly id: RowId
  readonly words: number
  /** Words of apps and acts, by their numbers. */
  readonly apps: 'all' | readonly number[]
  /** The set that giving is held back to. 0: the rule isn't about giving. */
  readonly to: number
  readonly fixed: boolean
  readonly ways: readonly RowWay[]
}

const text = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const ascending = (a: number, b: number): number => a - b
const NO_TIE = '\0'.repeat(32)
/**
 * A row as it is written: the same content always has the same bytes.
 *
 * ```text
 * row   = flags u16 | has u8 (1: whose, 2: came) | whose 32? | came (keyring 32, i64)? | in | sets | may
 * in    = n u16, then n of: place, tie 32 (zeros: none)
 * sets  = n u16, then n of: set u32, until i64
 * may   = n u16, then n ids (32 each)
 * place = size u16, bytes
 * ```
 */
export function packRow(row: PartyRow): string {
  const out = new Pack().u16(row.flags).u8((row.whose === undefined ? 0 : 1) | (row.came === undefined ? 0 : 2)).raw(row.whose ?? '')
  if (row.came !== undefined) out.raw(row.came[0]).u64(row.came[1])
  out.u16(row.in.length)
  for (const [place, tie] of [...row.in].sort((a, b) => text(a[0], b[0]))) { out.name(place); if (tie === null) out.raw(NO_TIE); else out.id(tie) }
  out.u16(row.sets.length)
  for (const [set, until] of [...row.sets].sort((a, b) => a[0] - b[0] || a[1] - b[1])) out.u32(set).u64(until)
  return out.ids([...row.may].sort()).text()
}
const ALL = 1, ME = 2, FROM = 4, TIED = 8, ENDS = 16, ROLE = 32
/**
 * A power (`Power::read` in `rows.rs`).
 *
 * ```text
 * power  = who | flags u8 | lends u8 | until i64 | words | except | place | lender? | from 32? | laws | only
 * who    = 1, set u32 | 2, person 32 | 3, key 32      (the lender too)
 * flags  = 1: `*`, 2: lent from `me`, 4: lent from a power, 8: tied, 16: ends with who answers for the agent, 32: words came by a role
 * words  = bits of the runtime's words u32, then n u16 and n words of apps (u32 each, ascending)      (`except` too)
 * lender = with flag 2 or 4
 * from   = with flag 4
 * laws   = n u16, then n hashes (32 each, ascending)
 * only   = n u16, then n of: the kind (size u16, UTF-8), and the size (u16) of all its values, which are as the kind. Or for uses an empty kind, and 49 (u16): n u64, per u64 (0: in all),
 *          each u8 (0: all together, 1: each key, 2: each person), and the id under which they are counted (32)
 * ```
 */
export function packPower(p: RowPower): string {
  if (p.from !== undefined && p.lender === undefined) throw new RangeError('what is lent has a lender')
  const flags = (p.all ? ALL : 0) | (p.from !== undefined ? FROM : p.lender !== undefined ? ME : 0) | (p.tied ? TIED : 0) | (p.ends ? ENDS : 0) | (p.role ? ROLE : 0)
  const out = new Pack().raw(p.who).u8(flags).u8(p.lends).u64(p.until)
  for (const { words, apps } of [p, p.except]) out.u32(words).words([...new Set(apps)].sort(ascending))
  out.name(p.place).raw(p.lender ?? '')
  if (p.from !== undefined) out.id(p.from)
  out.ids([...p.laws].sort()).u16(p.only.length)
  for (const c of [...p.only].sort(conditionOrder)) {
    const values = new Pack()
    if (isUses(c)) values.u64(c.n).u64(c.per ?? 0).u8(EACH.indexOf(c.each)).id(c.id)
    else for (const value of c.any) values.text8(value)
    out.text8(isUses(c) ? COUNTED : c.of).name(values.text())
  }
  return out.text()
}
/**
 * A topic: flags u8 (1: a history of its own, 2: it sets who orders and reads it, 8: it has an owner), the owner (as `who` of a power), then n u16 and n words of apps, each with how far
 * it can be lent (u32, u8). (4 would be a program, and isn't written.)
 */
export function packTopic({ own, sets, owner, words }: TopicRow): string {
  const out = new Pack().u8((own ? 1 : 0) | (sets ? 2 : 0) | (owner === undefined ? 0 : 8)).raw(owner ?? '').u16(words.length)
  for (const [word, lend] of [...words].sort((a, b) => a[0] - b[0])) out.u32(word).u8(lend)
  return out.text()
}
/** The module counts no voices, it only looks whether there could be enough: a number that doesn't fit is the highest. */
const most = (n: number): number => Math.min(n, 0xffff)
export function packRules(rules: readonly RowRule[]): string {
  const out = new Pack().u8(rules.length)
  for (const r of [...rules].sort((a, b) => text(a.id, b.id))) {
    const apps = r.apps === 'all' ? [] : [...r.apps].sort((a, b) => a - b)
    if (apps.length > 255 || r.ways.length > 255) throw new RangeError(`rule ${r.id} names more than a row holds`)
    out.raw(latin(hexToBytes(r.id))).u8((r.fixed ? 1 : 0) | (r.apps === 'all' ? 2 : 0)).u32(r.words).u32(r.to).u8(apps.length)
    for (const word of apps) out.u32(word)
    out.u8(r.ways.length)
    for (const w of r.ways) {
      out.u8(w[0])
      if (w[0] !== 2) continue
      out.u16(most(w[1])).u16(most(w[2])).u16(most(w[5].least)).u16(most(w[5].leastParts)).u8(w[5].keys).u8(w[5].says)
      for (const some of [w[3], w[4]]) {
        if (some.length > 255) throw new RangeError(`rule ${r.id} names more than a row holds`)
        out.u8(some.length)
        for (const [kind, of] of some) out.u8(kind).u32(of)
      }
    }
  }
  return out.text()
}
/** Where it is found who counts or is guarded at a place with these rules, each once, without the place itself (`heard_at` in `index.rs`). */
export function countedAt(place: string, rules: readonly RowRule[]): ReadonlySet<string> {
  const governs = rules.some(r => r.to === 0 && (r.words >>> WORDS.get('govern')! & 1) === 1), from = governs ? [place] : wayTo(place), groups = new Set<string>()
  for (const r of rules) for (const w of r.ways) {
    if (w[0] !== 2) continue
    for (const [kind, of] of [...w[3], ...w[4]]) {
      if (kind === 0) groups.add(`\x03\x04${number32(of)}`)
      // (whoever is given `*` has those of apps, too)
      else for (const word of of >= FIRST_WORD ? [of, EVERY] : [of]) for (const at of from) groups.add(`\x03\x05${number32(word)}${at}\0`)
    }
  }
  return groups
}
export const partyKey = (party: Party): string => `\x01${party}`
export const rulesKey = (place: string): string => `\x02${place}`
export const topicKey = (place: string): string => `\x08${place}`
export const powerKey = (id: RowId): string => `\x09${latin(hexToBytes(id))}`

// ---- questions ----

/** Somebody of the log, or whoever somebody would be with this row, which isn't there. Of a set (`setParty(0)`): what the row gives, and nothing for being anybody. */
export type Subject = Party | { readonly party: Party; readonly row: PartyRow }
/** Who is asked about, and the powers that they go by (none: all that they have). */
const packSubject = (out: Pack, subject: Subject, by: readonly RowId[]): Pack => {
  if (typeof subject === 'string') return out.raw(subject).ids(by)
  const row = packRow(subject.row)
  return out.u8(4).raw(subject.party).u32(row.length).raw(row).ids(by)
}

/**
 * What an entry shows of somebody: a sign-in service said whose key it is, they asked to come in, somebody takes an agent over as it was offered to them (`answers`, the agent's id as a
 * person's), or they are in a set elsewhere or have its secret.
 */
export type Fact = readonly ['vouched' | 'asked' | 'answers', who: string, person: string] | readonly ['shown', party: Party, set: number]
export interface RightsChange {
  /** The key that made it, and the others that signed it: which rules their signatures meet stands in `met`. */
  readonly author: string
  /** The powers that they go by, and by no other. None: by any that they have. */
  readonly by: readonly RowId[]
  readonly along: readonly string[]
  readonly at: number
  readonly facts: readonly Fact[]
  /** Rows of `who`, `powers`, `rules` and `topics` by key, as `packRow`, `packPower`, `packRules` and `packTopic` make them. What follows from them the module writes itself. */
  readonly edits: readonly (readonly [key: string, row: string | undefined])[]
  /** The rules that enough have agreed by, to this change. Each gives what it is about, at its place and below. */
  readonly met: readonly RowId[]
  /** The place whose people are to be asked first. */
  readonly from?: Place
  /** It is only to be proposed: a rule that its author meets by using a word is asked like any other, so that there is a ballot in which they say yes. */
  readonly proposed?: boolean
}
const WHY = ['ok', 'door', 'gives', 'takes', 'rule', 'voice', 'theirs', 'enter', 'nobody', 'few', 'above', 'lent', 'tied', 'laws', 'only'] as const
/**
 * Why a change is refused, of whom, for which word and where (`Why` in `gained.rs`). `lent`: its author has that only as a loan, or as what may not be passed on. `tied`: by a tied
 * loan something would stay. `laws`: what they have it by asks for laws that are left out. `only`: they have it under conditions alone, and what they do by it isn't under the same.
 */
export interface RightsRefusal { readonly why: Exclude<(typeof WHY)[number], 'ok'>; readonly party: Party | null; readonly word: number; readonly place: string }
/** What is said of a change. `refused`: no agreement would let its author make it. Else the rules that have to be met besides those that are, by place from `/` down and then by id: without any it is theirs to make. `used`: the powers that they do it by, of each the whole line, ascending (`Made.by`). */
export interface Judged { readonly refused: RightsRefusal | null; readonly asks: readonly RowId[]; readonly used: readonly RowId[] }

function packChange(change: RightsChange, make: boolean): Uint8Array {
  const out = new Pack().u8(make ? 4 : 3).raw(change.author).ids(change.by).u64(change.at).u16(change.along.length)
  for (const key of change.along) out.raw(key)
  out.u16(change.facts.length)
  for (const f of change.facts) {
    if (f[0] === 'shown') out.u8(3).raw(f[1]).u32(f[2])
    else out.u8({ vouched: 1, asked: 2, answers: 4 }[f[0]]).raw(f[1]).raw(f[2])
  }
  out.u32(change.edits.length)
  for (const [key, row] of change.edits) { out.name(key).u8(row === undefined ? 0 : 1); if (row !== undefined) out.u32(row.length).raw(row) }
  return out.ids(change.met).from(change.from).u8(change.proposed === true ? 1 : 0).bytes()
}
function judged(said: Uint8Array): Judged {
  const r = new Unpack(said), why = WHY[r.u8()]!
  if (why === 'ok') return { refused: null, asks: r.ids(), used: r.ids() }
  const party = r.raw(r.u8()), word = r.u32()
  return { refused: { why, party: party === '' ? null : party, word, place: r.raw(said.length - r.at) }, asks: [], used: [] }
}

/** A line of powers that somebody has a word by: one that was given, and the loans that follow on it. */
export interface Via {
  /**
   * What goes with it is what was made by this line: the last power, which names them or a set that they are in. Whoever is in somewhere by a tied loan alone has what everybody
   * has there by that loan, and then it is this one.
   */
  readonly id: RowId
  /** All of them, from the one that was given down to `id`. */
  readonly links: readonly RowId[]
  /** The soonest end on the line. */
  readonly until: number
  /** Where the first one was given. The rules look at that. */
  readonly first: string
  readonly loans: number
  readonly tied: boolean
  /** Who lent the first loan, also where that is how they are in (`id`). Null: there is none. */
  readonly head: Party | null
  /** All laws on the line, ascending. */
  readonly laws: readonly string[]
  /** All conditions on the line, each once, as on a power (`conditionOrder`). */
  readonly only: readonly RowCondition[]
}
/** From where on somebody has a word: the lowest place of a line, until when they have it there, and the place where the line begins. */
export interface Source { readonly place: string; readonly until: number; readonly first: string }

/** An `agree` of a rule at a time: the rule with its place, and which of its ways it is. It need not be in force, but whom it names have to be in its sets. */
export interface Poll { readonly place: string; readonly rule: RowRule; readonly way: number; readonly at: number }
const packPoll = (out: Pack, { place, rule, way, at }: Poll): Pack => { const row = packRules([rule]); return out.name(place).u64(at).u8(way).u32(row.length).raw(row) }

/** What a counter of uses stands at: how many there were in the last period in which there were any (`period`, 0 where they are counted in all). */
export interface Counter { readonly period: number; readonly used: number }
const NOTHING: RightsRows = { get: () => undefined, list: () => [] }
/**
 * Take one use, dated `atMs`, from every counter of a line (`Via.only`), or from none: what they stand at then, or from when on there is room, null where waiting doesn't help.
 * A date before the period of a counter counts in that period. It looks at no row.
 */
export function takeUse(line: readonly { readonly uses: Uses; readonly counter: Counter }[], atMs: number): { readonly counters: readonly Counter[] } | { readonly again: number | null } {
  const question = new Pack().u8(14).u64(atMs).u16(line.length)
  for (const { uses, counter } of line) question.u64(uses.n).u64(uses.per ?? 0).u64(counter.period).u64(counter.used)
  const said = new Unpack(askRights(NOTHING, question.bytes()).said)
  if (said.u8() === 1) return { counters: line.map(() => ({ period: said.i64(), used: said.i64() })) }
  const again = said.i64()
  return { again: again < 0 ? null : again }
}

export class Rights {
  /** Answers to come by again. They are ends, not whether somebody may now, so they hold at every time. */
  readonly #known = new Map<string, unknown>()
  constructor(readonly rows: RightsRows) {}

  #ask<T>(question: Pack, read: (said: Unpack) => T): T {
    const key = question.text()
    if (this.#known.has(key)) return this.#known.get(key) as T
    const answer = read(new Unpack(askRights(this.rows, question.bytes()).said))
    if (this.#known.size >= 1 << 16) takeOldest(this.#known)
    this.#known.set(key, answer)
    return answer
  }
  // `by`, wherever somebody is asked about: the powers that they go by, and no others. None: by any
  // `reads`: the kinds of conditions that whoever asks reads and goes by (`Power.only`), `COUNTED` if they take the uses. A line with any other doesn't count, and without `reads` none with conditions

  /** Until when somebody may do this there (`NEVER`: no end), or `NOT_HELD`. Where a rule takes the agreement of several, as if they had agreed (as all but `may`, `gained` and `change`). */
  until(who: Subject, word: number, place: string, by: readonly RowId[] = [], reads: readonly string[] = []): number {
    return this.#ask(packSubject(new Pack().u8(1), who, by).u32(word).name(place).reads(reads), said => said.i64())
  }
  /** Every word that somebody has there, and until when. */
  words(who: Subject, place: string, by: readonly RowId[] = [], reads: readonly string[] = []): ReadonlyMap<number, number> {
    return this.#ask(packSubject(new Pack().u8(5), who, by).name(place).reads(reads), said => { const out = new Map<number, number>(); while (said.more) out.set(said.u32(), said.i64()); return out })
  }
  /** By which lines somebody may do this there at a time, in the order in which they are used: what counts no uses first, given before lent, untied before tied, fewer loans, longer, then by id. */
  via(who: Subject, word: number, place: string, at: number, by: readonly RowId[] = [], reads: readonly string[] = []): readonly Via[] {
    return this.#ask(packSubject(new Pack().u8(6), who, by).u32(word).name(place).u64(at).reads(reads), said => Array.from({ length: said.u16() }, () => {
      const id = said.id(), until = said.i64(), first = said.name(), loans = said.u8(), tied = said.u8() === 1, head = said.u8() === 1 ? said.party() : null
      return { id, until, first, loans, tied, head, links: said.ids(), laws: said.ids(), only: said.conditions() }
    }))
  }
  /** Every place from which on somebody has a word. What is lent is theirs from the lowest place on its line on, be that the loan's or one of whoever lent. */
  given(who: Subject, word: number, by: readonly RowId[] = [], reads: readonly string[] = []): readonly Source[] {
    return this.#ask(packSubject(new Pack().u8(8), who, by).u32(word).reads(reads), said => { const out: Source[] = []; while (said.more) { const until = said.i64(); out.push({ until, place: said.name(), first: said.name() }) } return out })
  }
  /** Whether the log names somebody at a time: they were given `read` somewhere, themselves or in a set that doesn't take in everybody. */
  named(who: Subject, at: number, by: readonly RowId[] = []): boolean {
    return this.#ask(packSubject(new Pack().u8(9), who, by).u64(at), said => said.u8() === 1)
  }
  /** The sets that somebody is in, however deep, and until when. */
  sets(who: Subject): ReadonlyMap<number, number> {
    return this.#ask(packSubject(new Pack().u8(7), who, []), said => { const out = new Map<number, number>(); while (said.more) out.set(said.u32(), said.i64()); return out })
  }
  /** Who may do this there at a time, and until when: people, keys that act for nobody, agents, and sets that nobody lists. What they have by loans counts as much as what they were given. */
  holders(word: number, place: string, at: number): ReadonlyMap<Party, number> {
    return this.#ask(new Pack().u8(2).u32(word).u64(at).name(place), said => { const out = new Map<Party, number>(); while (said.more) out.set(said.party(), said.i64()); return out })
  }
  /**
   * Until when somebody may do this there by the rules that are met, and which others that takes (by place from `/` down, and then by id). With any `until` is
   * `NOT_HELD`; with none it is the end, which may be over, or `NOT_HELD` where nobody's agreement helps. `from`: whose people are to be asked first. `acts`:
   * names that it is done under at once: whoever has the word may, or whom a rule about one of them lets, and the rules about each are asked. `proposed`: as in `RightsChange`.
   * `line`: by this line of theirs alone (`Via.links`).
   */
  may(who: Subject, word: number, place: string, at: number, met: readonly RowId[], from?: Place, acts: readonly number[] = [], proposed = false, by: readonly RowId[] = [], line?: readonly RowId[]): { readonly until: number; readonly asks: readonly RowId[] } {
    const question = packSubject(new Pack().u8(10), who, by).u32(word).u8(acts.length)
    for (const act of acts) question.u32(act)
    question.name(place).u64(at).ids(met).from(from).u8(proposed ? 1 : 0)
    return this.#ask(line === undefined ? question : question.ids(line), said => ({ until: said.i64(), asks: said.ids() }))
  }
  /**
   * Which rules have to be met by whoever does this at a place, from `/` down and then by id. `acts`: as in `may`. `given`: where the first power of the line was given that they do it by, a
   * place on the way; without it there itself. One without ways is asked wherever it stands, and nobody meets it.
   */
  asks(word: number, place: string, acts: readonly number[] = [], given = place): readonly RowId[] {
    const question = new Pack().u8(13).u32(word).u8(acts.length)
    for (const act of acts) question.u32(act)
    return this.#ask(question.name(place).name(given), said => said.ids())
  }
  /** Everybody who counts where enough have to agree, each once: people, and agents that the rule names or counts by the head. `author`: the key that asks for it. */
  voters(poll: Poll, author?: string): readonly Party[] {
    const question = packPoll(new Pack().u8(11), poll)
    return this.#ask(author === undefined ? question.u8(0) : question.u8(1).raw(author), said => { const out: Party[] = []; while (said.more) out.push(said.party()); return out })
  }
  /** For whom a key speaks there: itself or its person, if they count. Null: for nobody. `back`: what is said only lets a device of that person back in. */
  speaks(poll: Poll, key: string, back: boolean): Party | null {
    return this.#ask(packPoll(new Pack().u8(12), poll).raw(key).u8(back ? 1 : 0), said => (said.more ? said.party() : null))
  }
  /** Whether a change is its author's to make, and which rules it takes. */
  gained(change: RightsChange): Judged { return judged(askRights(this.rows, packChange(change, false)).said) }
  /** The same, and the rows that it writes if nothing else is asked. */
  change(change: RightsChange): Judged & { readonly wrote: RightsEdits } {
    const { said, wrote } = askRights(this.rows, packChange(change, true))
    return { ...judged(said), wrote }
  }
}
/** Whether something that lasts until then still holds. */
export const holdsAt = (until: number, at: number): boolean => until !== NOT_HELD && at <= until
export { RIGHTS_REF } from './rights-wasm.js'
export { rightsWork, latin, installRights, preloadRights, type RightsEdits, type RightsRows } from './rights-module.js'
