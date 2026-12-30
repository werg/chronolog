/**
 * Who may do what in a log, as rows and the questions about them (docs/AUTHORITY_MODEL.md §5). The rules are in the module (`rights-module.ts`); this gives it people, words and
 * places as it has them, and keeps its answers. A `Rights` never changes: a change of rights makes another one.
 */
import { blake3Sync, hexToBytes, takeOldest, utf8 } from '@chronolog/canonical'
import { accountSubject, NOT_HELD, PAGE, RUNTIME_CAPABILITIES } from './model.js'
import { askRights, latin, type RightsEdits, type RightsRows } from './rights-module.js'

export { NOT_HELD }

// What a key, a person or a set is (`rows.rs`)
export const GONE = 1, BANNED = 2, ACTS = 8, LENT = 16, UNCONFIRMED = 32, KEPT = 64, KEYRING = 128, FOUNDER = 256, JOINED = 512, INVITATION = 1024, ORG = 2048, ELSEWHERE = 4096
/** Sets that every log has: everybody, whoever is signed in, whoever is and was given nothing on the page themselves, every organization, and whoever takes an invitation. */
export const EVERYBODY = 1, SIGNED = 2, VISITORS = 3, ORGS = 4, INVITEES = 5
/** The first number of a set, and of a word, that a log has a name for itself. */
export const FIRST_SET = 16, FIRST_WORD = 32
/** Words of the runtime that no role gives: to say who somebody is, and to come in by oneself. */
export const VOUCH = 11, ENTER = 12
/** The kind of a rule of the page's quorum under which a person puts a keyring of theirs in the place of another alone, like for like (`gained.rs`). */
export const RENEWS = 2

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
export const setPlace = (n: number): string => `set ${n.toString(16).padStart(8, '0')}`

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
  party(): Party { const kind = this.u8(); return String.fromCharCode(kind) + this.raw(kind === 1 ? 4 : 32) }
}

// ---- rows ----

/** What somebody was given themselves at a place: words of the runtime as bits, and at most one of an app. */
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
/** `Here`, `Governs`, `Page`, `Beside` and `Named`, or so many of a set (4) or of whoever holds a word (5) (`Way` in `rows.rs`). */
export type Way = readonly [kind: 0 | 1 | 2 | 3 | 6] | readonly [kind: 4 | 5, of: number, need: number, parts: number, waitMs: number]
export interface Rule { readonly kind: number; readonly words: number; readonly apps: boolean; readonly ways: readonly Way[] }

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
export function packRules(rules: readonly Rule[]): string {
  const sorted = [...rules].sort((a, b) => a.kind - b.kind || a.words - b.words || text(JSON.stringify(a.ways), JSON.stringify(b.ways))), out = new Pack().u8(sorted.length)
  for (const r of sorted) {
    out.u8(r.kind).u32(r.words).u8(r.apps ? 1 : 0).u8(r.ways.length)
    for (const w of r.ways) { out.u8(w[0]); if (w.length > 1) out.u32(w[1]!).u16(w[2]!).u16(w[3]!).u64(w[4]!) }
  }
  return out.text()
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

/** What an entry shows of somebody: a sign-in service said whose key it is, they asked to come in, they are in a set elsewhere or have its secret, or enough have agreed there. */
export type Fact = readonly ['vouched' | 'asked', key: string, person: string] | readonly ['shown', party: Party, set: number] | readonly ['agreed', place: string]
export interface RightsChange {
  /** The key that made it, and the others that signed it. */
  readonly author: string
  readonly along: readonly string[]
  readonly at: number
  readonly facts: readonly Fact[]
  /** Rows of `who`, `rules` and `topics` by key, as `packRow` and `packRules` make them. What follows from them the module writes itself. */
  readonly edits: readonly (readonly [key: string, row: string | undefined])[]
}
const WHY = ['ok', 'door', 'gives', 'takes', 'rule', 'voice', 'limit', 'theirs', 'enter', 'nobody', 'few'] as const
/** Why a change is refused, of whom, for which word and where (`Why` in `gained.rs`). */
export interface RightsRefusal { readonly why: Exclude<(typeof WHY)[number], 'ok'>; readonly party: Party | null; readonly word: number; readonly place: string }

function packChange(change: RightsChange, make: boolean): Uint8Array {
  const out = new Pack().u8(make ? 4 : 3).raw(change.author).u64(change.at).u16(change.along.length)
  for (const key of change.along) out.raw(key)
  out.u16(change.facts.length)
  for (const f of change.facts) {
    if (f[0] === 'agreed') out.u8(4).name(f[1])
    else if (f[0] === 'shown') out.u8(3).raw(f[1]).u32(f[2])
    else out.u8(f[0] === 'vouched' ? 1 : 2).raw(f[1]).raw(f[2])
  }
  out.u32(change.edits.length)
  for (const [key, row] of change.edits) { out.name(key).u8(row === undefined ? 0 : 1); if (row !== undefined) out.u32(row.length).raw(row) }
  return out.bytes()
}

/** The row that somebody has a right by: a set's (its number, or 0: their own), where it was given, and until when it holds. */
export interface Source { readonly set: number; readonly place: string; readonly until: number }
const sources = (said: Unpack): readonly Source[] => {
  const out: Source[] = []
  while (said.more) { const set = said.u32(), until = said.i64(); out.push({ set, until, place: said.raw(said.u16()) }) }
  return out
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
  /** Until when somebody may do this there (`NEVER`: no end), or `NOT_HELD`. */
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
  /** Whether a change is allowed, without computing derived index writes (`kind = 3`). */
  check(change: RightsChange): RightsRefusal | null {
    const { said } = askRights(this.rows, packChange(change, false)), r = new Unpack(said), why = WHY[r.u8()]!
    if (why === 'ok') return null
    const party = r.raw(r.u8()), word = r.u32()
    return { why, party: party === '' ? null : party, word, place: r.raw(said.length - r.at) }
  }
  /** Whether a change is allowed, and the rows that it writes. */
  change(change: RightsChange): { readonly refused: RightsRefusal } | { readonly wrote: RightsEdits } {
    const { said, wrote } = askRights(this.rows, packChange(change, true)), r = new Unpack(said), why = WHY[r.u8()]!
    if (why === 'ok') return { wrote }
    const party = r.raw(r.u8()), word = r.u32()
    return { refused: { why, party: party === '' ? null : party, word, place: r.raw(said.length - r.at) } }
  }
}
/** Whether something that lasts until then still holds. */
export const holdsAt = (until: number, at: number): boolean => until !== NOT_HELD && at <= until
export { RIGHTS_REF } from './rights-wasm.js'
export { rightsWork, latin, installRights, preloadRights, type RightsEdits, type RightsRows } from './rights-module.js'
