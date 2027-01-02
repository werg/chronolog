/**
 * Who may do what in a log, as rows and the questions about them (docs/POWERS.md §2). What follows from them is worked out in the module (`rights-module.ts`); this gives it
 * people, words and places as it has them, and keeps its answers. A `Rights` never changes: a change of rights makes another one.
 */
import { blake3Sync, bytesToHex, hexToBytes, takeOldest, utf8 } from '@chronolog/canonical'
import { accountSubject, NOT_HELD, PAGE, RUNTIME_CAPABILITIES } from './model.js'
import { askRights, latin, type RightsEdits, type RightsRows } from './rights-module.js'
import { wayTo, type Place } from './place.js'
import type { RowId } from './rule.js'

export { NOT_HELD }

// What a key, a person or a set is (`rows.rs`)
export const GONE = 1, BANNED = 2, ACTS = 8, LENT = 16, UNCONFIRMED = 32, KEPT = 64, KEYRING = 128, FOUNDER = 256, JOINED = 512, INVITATION = 1024, ORG = 2048, ELSEWHERE = 4096
/** What kind of key or account it is: a passkey, a code of the owner's, and the account of an agent that a host runs. */
export const PASSKEY = 4, CODE = 8192, HOSTED = 16384
/** Sets that every log has: everybody, whoever is signed in, whoever is and was given nothing on the page themselves, every organization, whoever takes an invitation, and who signs for the log. */
export const EVERYBODY = 1, SIGNED = 2, VISITORS = 3, ORGS = 4, INVITEES = 5, SIGNING = 6
/** The first number of a set, and of a word, that a log has a name for itself. */
export const FIRST_SET = 16, FIRST_WORD = 32
/** Words of the runtime that no role gives: to say who somebody is, to come in by oneself, and to put a keyring of one's own in the place of another, like for like. */
export const VOUCH = 11, ENTER = 12, RENEW = 13

const WORDS: ReadonlyMap<string, number> = new Map(RUNTIME_CAPABILITIES.map((cap, i) => [cap, i]))
export const runtimeWord = (cap: string): number | undefined => WORDS.get(cap)
export const maskOf = (caps: Iterable<string>): number => { let m = 0; for (const cap of caps) { const w = WORDS.get(cap); if (w !== undefined) m |= 1 << w } return m >>> 0 }
export const ALL_WORDS = maskOf(RUNTIME_CAPABILITIES)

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
  ids(ids: readonly RowId[]): this { this.u16(ids.length); for (const id of ids) this.raw(latin(hexToBytes(id))); return this }
  /** Whose people are asked first. */
  from(place: Place | undefined): this { return place === undefined ? this.u8(0) : this.u8(1).name(placeKey(place)) }
  text(): string { return this.#out }
  bytes(): Uint8Array {
    const s = this.#out, out = new Uint8Array(s.length)
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i)
    return out
  }
}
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
  ids(): readonly RowId[] { return Array.from({ length: this.u16() }, () => { this.at += 32; return bytesToHex(this.bytes.subarray(this.at - 32, this.at)) }) }
  party(): Party { const kind = this.u8(); return String.fromCharCode(kind) + this.raw(kind === 1 ? 4 : 32) }
}

// ---- rows ----

/** What somebody was given themselves at a place: words of the runtime as bits, and at most one of an app. Beside that stands `govern`, where the same role gives it too. */
export interface Power { readonly words: number; readonly app: number; readonly until: number; readonly place: string }
/** Somebody or a set: what they are, the sets they are in, and what they were given themselves. */
export interface PartyRow {
  readonly flags: number
  /** The person whose key it is, or for whom it works. */
  readonly whose?: string
  /** The keyring by which a key came in, and when its person came back with it (`NOT_HELD`: they never lost the others). */
  readonly came?: readonly [keyring: string, atMs: number]
  readonly sets: readonly (readonly [set: number, until: number])[]
  readonly may: readonly Power[]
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
/** A row as it is written: the same content always has the same bytes. */
export function packRow(row: PartyRow): string {
  const out = new Pack().u16(row.flags).u8((row.whose === undefined ? 0 : 1) | (row.came === undefined ? 0 : 2)).raw(row.whose ?? '')
  if (row.came !== undefined) out.raw(row.came[0]).u64(row.came[1])
  const sets = [...row.sets].sort((a, b) => a[0] - b[0]), may = [...row.may].sort((a, b) => text(a.place, b.place) || a.words - b.words || a.app - b.app || a.until - b.until)
  out.u16(sets.length)
  for (const [set, until] of sets) out.u32(set).u64(until)
  out.u16(may.length)
  for (const p of may) out.u32(p.words).u32(p.app).u64(p.until).u8(0).name(p.place)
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
      else for (const at of from) groups.add(`\x03\x05${number32(of)}${at}\0`)
    }
  }
  return groups
}
export const partyKey = (party: Party): string => `\x01${party}`
export const rulesKey = (place: string): string => `\x02${place}`
export const topicKey = (place: string): string => `\x08${place}`

// ---- questions ----

/** Somebody of the log, or whoever somebody would be with this row, which isn't there. Of a set (`setParty(0)`): what the row gives, and nothing for being anybody. */
export type Subject = Party | { readonly party: Party; readonly row: PartyRow }
const packSubject = (out: Pack, subject: Subject): Pack => {
  if (typeof subject === 'string') return out.raw(subject)
  const row = packRow(subject.row)
  return out.u8(4).raw(subject.party).u32(row.length).raw(row)
}

/** What an entry shows of somebody: a sign-in service said whose key it is, they asked to come in, or they are in a set elsewhere or have its secret. */
export type Fact = readonly ['vouched' | 'asked', key: string, person: string] | readonly ['shown', party: Party, set: number]
export interface RightsChange {
  /** The key that made it, and the others that signed it: which rules their signatures meet stands in `met`. */
  readonly author: string
  readonly along: readonly string[]
  readonly at: number
  readonly facts: readonly Fact[]
  /** Rows of `who`, `rules` and `topics` by key, as `packRow` and `packRules` make them. What follows from them the module writes itself. */
  readonly edits: readonly (readonly [key: string, row: string | undefined])[]
  /** The rules that enough have agreed by, to this change. Each gives what it is about, at its place and below. */
  readonly met: readonly RowId[]
  /** The place whose people are to be asked first. */
  readonly from?: Place
  /** It is only to be proposed: a rule that its author meets by using a word is asked like any other, so that there is a ballot in which they say yes. */
  readonly proposed?: boolean
}
const WHY = ['ok', 'door', 'gives', 'takes', 'rule', 'voice', 'limit', 'theirs', 'enter', 'nobody', 'few', 'above'] as const
/** Why a change is refused, of whom, for which word and where (`Why` in `gained.rs`). */
export interface RightsRefusal { readonly why: Exclude<(typeof WHY)[number], 'ok'>; readonly party: Party | null; readonly word: number; readonly place: string }
/** What is said of a change. `refused`: no agreement would let its author make it. Else the rules that have to be met besides those that are, by place from `/` down and then by id: without any it is theirs to make. */
export interface Judged { readonly refused: RightsRefusal | null; readonly asks: readonly RowId[] }

function packChange(change: RightsChange, make: boolean): Uint8Array {
  const out = new Pack().u8(make ? 4 : 3).raw(change.author).u64(change.at).u16(change.along.length)
  for (const key of change.along) out.raw(key)
  out.u16(change.facts.length)
  for (const f of change.facts) {
    if (f[0] === 'shown') out.u8(3).raw(f[1]).u32(f[2])
    else out.u8(f[0] === 'vouched' ? 1 : 2).raw(f[1]).raw(f[2])
  }
  out.u32(change.edits.length)
  for (const [key, row] of change.edits) { out.name(key).u8(row === undefined ? 0 : 1); if (row !== undefined) out.u32(row.length).raw(row) }
  return out.ids(change.met).from(change.from).u8(change.proposed === true ? 1 : 0).bytes()
}
function judged(said: Uint8Array): Judged {
  const r = new Unpack(said), why = WHY[r.u8()]!
  if (why === 'ok') return { refused: null, asks: r.ids() }
  const party = r.raw(r.u8()), word = r.u32()
  return { refused: { why, party: party === '' ? null : party, word, place: r.raw(said.length - r.at) }, asks: [] }
}

/** The row that somebody has a right by: a set's (its number, or 0: their own), where it was given, and until when it holds. */
export interface Source { readonly set: number; readonly place: string; readonly until: number }
const sources = (said: Unpack): readonly Source[] => {
  const out: Source[] = []
  while (said.more) { const set = said.u32(), until = said.i64(); out.push({ set, until, place: said.raw(said.u16()) }) }
  return out
}

/** An `agree` of a rule at a time: the rule with its place, and which of its ways it is. It need not be in force, but whom it names have to be in its sets. */
export interface Poll { readonly place: string; readonly rule: RowRule; readonly way: number; readonly at: number }
const packPoll = (out: Pack, { place, rule, way, at }: Poll): Pack => { const row = packRules([rule]); return out.name(place).u64(at).u8(way).u32(row.length).raw(row) }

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
  /** Until when somebody may do this there (`NEVER`: no end), or `NOT_HELD`. Where a rule takes the agreement of several, as if they had agreed (as all but `may`, `gained` and `change`). */
  until(who: Subject, word: number, place: string): number {
    return this.#ask(packSubject(new Pack().u8(1), who).u32(word).name(place), said => said.i64())
  }
  /** Every word that somebody has there, and until when. */
  words(who: Subject, place: string): ReadonlyMap<number, number> {
    return this.#ask(packSubject(new Pack().u8(5), who).name(place), said => { const out = new Map<number, number>(); while (said.more) out.set(said.u32(), said.i64()); return out })
  }
  /** By which rows somebody has a word there. */
  byWhat(who: Subject, word: number, place: string): readonly Source[] {
    return this.#ask(packSubject(new Pack().u8(6), who).u32(word).name(place), sources)
  }
  /** Every place where somebody was given a word, by which row, and until when they have it there. */
  given(who: Subject, word: number): readonly Source[] {
    return this.#ask(packSubject(new Pack().u8(8), who).u32(word), sources)
  }
  /** Whether the log names somebody at a time: they were given `read` somewhere, themselves or in a set that doesn't take in everybody. */
  named(who: Subject, at: number): boolean {
    return this.#ask(packSubject(new Pack().u8(9), who).u64(at), said => said.u8() === 1)
  }
  /** The sets that somebody is in, however deep, and until when. */
  sets(who: Subject): ReadonlyMap<number, number> {
    return this.#ask(packSubject(new Pack().u8(7), who), said => { const out = new Map<number, number>(); while (said.more) out.set(said.u32(), said.i64()); return out })
  }
  /** Who may do this there at a time, and until when: people, keys that are nobody's or work for somebody, and sets that nobody lists. */
  holders(word: number, place: string, at: number): ReadonlyMap<Party, number> {
    return this.#ask(new Pack().u8(2).u32(word).u64(at).name(place), said => { const out = new Map<Party, number>(); while (said.more) out.set(said.party(), said.i64()); return out })
  }
  /**
   * Until when somebody may do this there by the rules that are met, and which others that takes (by place from `/` down, and then by id). With any `until` is
   * `NOT_HELD`; with none it is the end, which may be over, or `NOT_HELD` where nobody's agreement helps. `from`: whose people are to be asked first. `acts`:
   * names that it is done under at once: whoever has the word may, or whom a rule about one of them lets, and the rules about each are asked. `proposed`: as in `RightsChange`.
   */
  may(who: Subject, word: number, place: string, at: number, met: readonly RowId[], from?: Place, acts: readonly number[] = [], proposed = false): { readonly until: number; readonly asks: readonly RowId[] } {
    const question = packSubject(new Pack().u8(10), who).u32(word).u8(acts.length)
    for (const act of acts) question.u32(act)
    return this.#ask(question.name(place).u64(at).ids(met).from(from).u8(proposed ? 1 : 0), said => ({ until: said.i64(), asks: said.ids() }))
  }
  /**
   * Which rules have to be met by whoever does this at a place, from `/` down and then by id. `acts`: as in `may`. `given`: where the power was given that they do it by, a place on the
   * way; without it there itself. One without ways is asked wherever it stands, and nobody meets it.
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
