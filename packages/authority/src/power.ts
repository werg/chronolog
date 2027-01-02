/**
 * What lets somebody do something: the `power` row (docs/POWERS.md §2), and the names that rows use. This is its form and nothing of its meaning: who may write one,
 * and what somebody has by it, says the rights module (`rights.ts`).
 */
import { isWord } from '@chronolog/protocol'
import { utf8, type PrincipalId } from '@chronolog/canonical'
import { fromOf, GUEST, isFullName, isSomebody, PAGE_WORDS, ROLE_NAME, subjectKind } from './model.js'
import { isAtOrBelow, isPlace, wayTo, type Place } from './place.js'
import type { RowId, Who } from './rule.js'

/** Loans that a line can have after the power that was given, and how much one row names. `MAX_MADE`: the powers that something was made by. */
export const MAX_LOANS = 8, MAX_POWER_WORDS = 64, MAX_POWER_LAWS = 8, MAX_MADE = 64
/** Conditions of one power, the values of one narrowing, the signs of one value, and the bytes of them all as a row has them (`packPower`): every line that is told carries them. */
export const MAX_POWER_ONLY = 8, MAX_ONLY_VALUES = 64, MAX_ONLY_LENGTH = 256, MAX_ONLY_BYTES = 4096
/** The shortest and the longest period in which uses are counted (ms). */
export const MIN_USES_MS = 1_000, MAX_USES_MS = 366 * 24 * 3_600_000

/**
 * A word of the log, `<ns>.<name>`, `do:<command>`, a role (`role:<name>`, `role:<name>@<place>`), or `*`: every word but `enter`, `vouch`, `host` (`PAGE_WORDS`) and
 * those that a program declares with `lend: 'never'`. Beside `*` these can be named by themselves.
 *
 * A role stands in given powers alone, which go along with it as it changes. Who lends names the words.
 */
export type May = string
const ROLE = 'role:'
/** The role that a `may` names, by its full name where a row has it, or null: it is a word. */
export const roleOf = (may: May): string | null => (may.startsWith(ROLE) ? may.slice(ROLE.length) : null)
export const roleMay = (name: string): May => `${ROLE}${name}`

/**
 * What is done has to be one of these things of a kind: `{ of: 'path', any: ['docs'] }`. The log compares narrowings and knows nothing of what they mean: that is for the program or
 * the application that reads the kind, and who reads it not has nothing by such a power.
 */
export interface Narrowing {
  /** The name of the kind: small letters, digits and `-`. */
  readonly of: string
  /** The values, ascending, each once. */
  readonly any: readonly string[]
}
/**
 * There have to be uses left (docs/POWERS.md §7): `{ n: 30, per: 60_000, each: 'person' }` is thirty times a minute for each person. Each power counts its own, and a use counts on every
 * one of a line, so lending ten uses to ten people makes no more than ten. Without `per` it is so many in all, and without `each` all who use it have them together. 0: none for now.
 */
export interface Uses {
  readonly n: number
  /** In each period of so many ms, counted from the epoch. */
  readonly per?: number
  /** Counted apart for each key or each person. */
  readonly each?: 'key' | 'person'
}
/** What a line of powers says of its uses: under which id they are counted. It is that of the power, or of the first one in whose place that stands. */
export interface CountedUses extends Uses { readonly id: RowId }
/** What has to hold where a power is used (`Power.only`). */
export type Condition = Narrowing | Uses
/** The kind of conditions that count uses, for whoever says what they read: whoever takes the uses. No narrowing has it as its name. */
export const COUNTED = ''
export const isUses = (c: Condition): c is Uses => 'n' in c
export const kindOf = (c: Condition): string => (isUses(c) ? COUNTED : c.of)
/** Conditions that are narrowings, as they are where nobody said that they read `COUNTED`. It throws at any other, so that none is overlooked. */
export const narrowingsOf = (only: readonly Condition[]): readonly Narrowing[] =>
  only.map(c => { if (isUses(c)) throw new RangeError('uses are not counted here'); return c })
/** Of each line by which somebody has a word all its narrowings. One that is empty is a line without any, and no line at all is no right. */
export type OnlyLines = readonly (readonly Narrowing[])[]
/** Whether one of these lines lets somebody mean this, which names a value of each kind that is meant: `isMeant(lines, { command: 'deploy', path: 'docs' })`. A kind that it doesn't name is not meant. */
export const isMeant = (lines: OnlyLines, what: Readonly<Record<string, string>>): boolean =>
  lines.some(line => line.every(({ of, any }) => Object.hasOwn(what, of) && any.includes(what[of]!)))
/** The order of conditions on a power: narrowings by their kind and then by their values, and then uses by their period and for whom they are counted. 0: they are the same. */
export function conditionOrder(a: Condition, b: Condition): number {
  if (isUses(a) || isUses(b)) return !isUses(a) ? -1 : !isUses(b) ? 1 : usesOrder(a, b) || a.n - b.n || text((a as Partial<CountedUses>).id, (b as Partial<CountedUses>).id)
  if (a.of !== b.of) return a.of < b.of ? -1 : 1
  const i = a.any.findIndex((value, n) => value !== b.any[n])
  return i < 0 ? a.any.length - b.any.length : b.any[i] === undefined || a.any[i]! > b.any[i] ? 1 : -1
}

const text = (a = '', b = ''): number => (a < b ? -1 : a > b ? 1 : 0)
/** 0: they are counted alike, and only one of them can stand on a power. */
const usesOrder = (a: Uses, b: Uses): number => (a.per ?? 0) - (b.per ?? 0) || text(a.each, b.each)

/** What somebody gives or lends. Without `from` it is given and lives by itself, with it it is lent. Lists are ascending and name each once. */
export interface Power {
  /**
   * Whom it is for: any subject (`subjectKind`). What is lent is for somebody or a group. In a statement the name of a group, a role or a source may be short, and then
   * means the nearest one at or above `at` (`nearestName`). A row has it in full.
   */
  readonly who: Who
  readonly may: readonly May[]
  /** There and at all that is below. */
  readonly at: Place
  /** Through this time of the log (ms). Left out: without end. */
  readonly until?: number
  /** What `*` leaves out: words and no roles, or a role that lost a word would give more here. Only beside `*`. */
  readonly except?: readonly May[]
  /** How many loans may follow, 0 to `MAX_LOANS`. 0 also keeps from giving and from making devices. Left out: as many as a line may have. */
  readonly lends?: number
  /** Hashes of the laws that whatever is bound or begun by it must keep. */
  readonly laws?: readonly string[]
  /**
   * Conditions: all of these hold where it is used, and those of the powers that it hangs on. It counts only for whoever reads each kind (and takes the uses): never for what the log
   * judges itself, so nobody says anything by it. What is given by it has to have the same ones. Uses are never the same, since each power counts its own: that can only be lent.
   * The same kind may stand here more than once: then both hold.
   */
  readonly only?: readonly Condition[]
  /** It ends when who answers for the agent is removed, instead of resting until somebody else does. Only for an agent's account; that it is one is judged as it is written. */
  readonly endsWithPerson?: true
  /** The power that it is lent from, or `me`: whatever the lender has there, now and later, as far as `may` names it. */
  readonly from?: RowId
  /** Nothing stays that is made by it (docs/POWERS.md §2.1). Only with `from`. */
  readonly tied?: true
}

/** How something came about. On every row that somebody made. */
export interface Made {
  /** Who signed. */
  readonly key: PrincipalId
  /** The time of its entry in the log. */
  readonly atMs: number
  /**
   * The powers it was done by: of each the whole line, ascending, `MAX_MADE` at most. None in the genesis, for what a rule's own decision made, and for what is somebody's own to do.
   */
  readonly by: readonly RowId[]
}

/** A power as the log has it. Its names are full, also where the statement had them short. */
export interface PowerRow extends Power {
  readonly id: RowId
  readonly made: Made
  /** Of a loan and of nothing else: whose it is. The person (`acct:…`), or the key itself (`pid:…`) where it isn't one of a person's confirmed devices. */
  readonly lender?: Who
  /** The first of the powers in whose place it stands: loans from any of them keep that id in their `from`, and hang on this one now. */
  readonly instead?: RowId
}

/**
 * Where a power is said. `row`: as one of its own (`power`, the genesis). `gives`: within an invitation or an answer to who asks to come in. It is given to whoever
 * comes. `lends`: within the sign-in of an agent. It is lent to that by the person, `from: 'me'`. In the last two `who` is `GUEST`, and nowhere else.
 */
export type PowerIn = 'row' | 'gives' | 'lends'

const FIELDS: readonly string[] = ['who', 'may', 'at', 'until', 'except', 'lends', 'laws', 'only', 'endsWithPerson', 'from', 'tied']
const HASH = /^[0-9a-f]{64}$/u
const isHash = (v: unknown): v is string => typeof v === 'string' && HASH.test(v)
const isMay = (v: unknown): v is May => typeof v === 'string' && (v === '*' || isWord(v) || (v.startsWith(ROLE) && isFullName(v.slice(ROLE.length), ROLE_NAME)))
/** In ascending order, each once. */
const isSet = (v: unknown, is: (v: unknown) => boolean, least: number, most: number): v is readonly string[] =>
  Array.isArray(v) && v.length >= least && v.length <= most && (v as unknown[]).every((x, i, all) => is(x) && (i === 0 || (all[i - 1] as string) < (x as string)))
const KIND = /^[a-z0-9-]{1,32}$/u
/** Whether this can name a kind of narrowings. */
export const isKind = (v: unknown): v is string => typeof v === 'string' && KIND.test(v)
const isNarrowing = (v: unknown): v is Narrowing => {
  if (v === null || typeof v !== 'object' || Object.keys(v).sort().join() !== 'any,of') return false
  const { of, any } = v as { readonly [K in keyof Narrowing]: unknown }
  return isKind(of) && isSet(any, value => typeof value === 'string' && value.length >= 1 && value.length <= MAX_ONLY_LENGTH && value.isWellFormed(), 1, MAX_ONLY_VALUES)
}
const isUsesProper = (v: unknown): v is Uses => {
  if (v === null || typeof v !== 'object' || Object.entries(v).some(([name, value]) => !['n', 'per', 'each'].includes(name) || value === undefined)) return false
  const { n, per, each } = v as { readonly [K in keyof Uses]?: unknown }
  return Number.isSafeInteger(n) && (n as number) >= 0 && (per === undefined || (Number.isSafeInteger(per) && (per as number) >= MIN_USES_MS && (per as number) <= MAX_USES_MS)) &&
    (each === undefined || each === 'key' || each === 'person')
}
/** So many bytes uses have in a row. */
const USES_BYTES = 4 + 49
const onlyBytes = (only: readonly Condition[]): number => only.reduce((all, c) => all + (isUses(c) ? USES_BYTES : 4 + c.of.length + c.any.reduce((n, value) => n + 2 + utf8(value).length, 0)), 0)
const follows = (a: Condition, b: Condition): boolean => conditionOrder(a, b) < 0 && !(isUses(a) && isUses(b) && usesOrder(a, b) === 0)
const isOnly = (v: unknown): v is readonly Condition[] =>
  Array.isArray(v) && v.length >= 1 && v.length <= MAX_POWER_ONLY && (v as unknown[]).every(c => isNarrowing(c) || isUsesProper(c)) && (v as Condition[]).every((c, i, all) => i === 0 || follows(all[i - 1]!, c)) && onlyBytes(v as Condition[]) <= MAX_ONLY_BYTES
/** The word of these that is given at `/` alone, if `at` is another place. */
const pageWord = (may: readonly May[], at: Place): May | undefined => (at === '/' ? undefined : may.find(w => PAGE_WORDS.has(w)))

/** Why something is no power, or null. Whether its author may write it, and whether all that it names is there, is judged as it is written. */
export function powerProblem(v: unknown, as: PowerIn = 'row'): string | null {
  if (v === null || typeof v !== 'object' || Array.isArray(v) || v instanceof Uint8Array) return 'a power has `who`, `may` and `at`'
  const p = v as { readonly [K in keyof Power]?: unknown }, unknown = Object.entries(v).find(([name, value]) => !FIELDS.includes(name) || value === undefined)
  if (unknown !== undefined) return `a power has \`who\`, \`may\`, \`at\` and nothing but ${FIELDS.slice(3).join(', ')}, and not \`${unknown[0]}\``
  const { who, may, at, until, except, lends, laws, only, endsWithPerson, from, tied } = p
  if (!isPlace(at)) return '`at` is `/`, a topic, `<topic>/*`, `keys <group>` or `branch <name>`'
  const kind = subjectKind(who)
  if (as === 'row' ? kind === null : who !== GUEST) return as === 'row' ? `\`who\` is somebody or a set. \`${GUEST}\` is for invitations, answers and sign-ins` : `\`who\` is \`${GUEST}\` here`
  if (!isSet(may, isMay, 1, MAX_POWER_WORDS)) return `\`may\` names 1 to ${MAX_POWER_WORDS} words or roles, in ascending order`
  if (until !== undefined && !(Number.isSafeInteger(until) && (until as number) >= 0)) return '`until` is a time in ms'
  if (except !== undefined && !(may.includes('*') && isSet(except, x => typeof x === 'string' && isWord(x), 1, MAX_POWER_WORDS))) return '`except` names words, in ascending order, and goes with `*`'
  if (lends !== undefined && !(Number.isSafeInteger(lends) && (lends as number) >= 0 && (lends as number) <= MAX_LOANS)) return `\`lends\` is 0 to ${MAX_LOANS}`
  if (laws !== undefined && !isSet(laws, isHash, 1, MAX_POWER_LAWS)) return `\`laws\` are 1 to ${MAX_POWER_LAWS} hashes, in ascending order`
  if (only !== undefined && !isOnly(only)) return `\`only\` has 1 to ${MAX_POWER_ONLY} conditions. First narrowings \`{ of, any }\`, in ascending order: a kind in small letters, and 1 to ${MAX_ONLY_VALUES} values of it, in ascending order, of ${MAX_ONLY_LENGTH} signs at most, and all of it ${MAX_ONLY_BYTES} bytes. Then uses \`{ n, per?, each? }\`, by \`per\` (${MIN_USES_MS} to ${MAX_USES_MS} ms) and then \`each\` (\`key\` or \`person\`), no two for the same`
  if (endsWithPerson !== undefined && !(endsWithPerson === true && kind === 'account')) return '`endsWithPerson` is true or left out, and for the account of an agent'
  if (from !== undefined && from !== 'me' && !isHash(from)) return '`from` is the id of a power or `me`'
  if (tied !== undefined && !(tied === true && from !== undefined)) return '`tied` is true or left out, and goes with `from`'
  if (as === 'gives' && from !== undefined) return 'whoever comes in is given something, and lent nothing'
  if (as === 'lends' && from !== 'me') return 'a sign-in lends from `me`'
  const page = pageWord(may, at)
  if (page !== undefined) return `\`${page}\` is given at \`/\` alone`
  if (from !== undefined) {
    if (may.some(w => roleOf(w) !== null)) return 'what is lent names its words, and no role'
    if (as === 'row' && !isSomebody(who as string) && kind !== 'group') return 'something is lent to somebody or to a group'
  }
  // A short name says nothing of its place yet
  const low = [...(kind === 'group' ? [whereNamed(who as string)] : []), ...may.map(w => placeOfNamed(roleOf(w) ?? '').at)].find(place => place !== '/' && !isAtOrBelow(at, place))
  return low === undefined ? null : `a name of \`${low}\` means nothing at \`${at}\``
}
/** The same of one in a chain of powers outside of a log (`chain-rights.ts`, sign-ins with a home). Uses are counted in the history of a log, and a chain has none. */
export const chainPowerProblem = (v: unknown, as: 'gives' | 'lends'): string | null =>
  powerProblem(v, as) ?? ((v as Power).only?.some(isUses) === true ? '`only` counts uses in a log, and here is none' : null)
/** A power from outside in the only form it has, or null. */
export const readPower = (v: unknown, as: PowerIn = 'row'): Power | null => (powerProblem(v, as) === null ? v as Power : null)

/** Why something can't be what a role stands for (`words`), or null. A role names no other. Empty, it gives nothing. */
export function wordsProblem({ at, name, may }: { readonly at: Place; readonly name: string; readonly may: readonly May[] }): string | null {
  if (!ROLE_NAME.test(name)) return 'the name of a role is small letters, digits and `-`, 32 at most'
  if (!isSet(may, v => v === '*' || (typeof v === 'string' && isWord(v)), 0, MAX_POWER_WORDS)) return `a role has ${MAX_POWER_WORDS} words at most, or \`*\`, in ascending order, and no other role`
  const page = pageWord(may, at)
  return page === undefined ? null : `\`${page}\` is given at \`/\` alone`
}

// ---- names at places ----
//
// Groups (`grp:staff`), roles, sources and audiences are names that stand at a place. In full such a name is one string, `<name>` at `/` and `<name>@<place>` elsewhere. None has
// an `@`, so the first one parts them. An account isn't such a name, and may have one. Nor is a group of another log (`from:…`): in it only its source stands at a place (`fromOf`).

/** The full name of what stands at a place: `staff`, `staff@games`. */
export const nameAt = (name: string, place: Place): string => (place === '/' ? name : `${name}@${place}`)
/** A full name taken apart. One that is short is taken for one at `/`. */
export function placeOfNamed(name: string): { readonly name: string; readonly at: Place } {
  const at = name.indexOf('@')
  return at < 0 ? { name, at: '/' } : { name: name.slice(0, at), at: name.slice(at + 1) }
}
const whereNamed = (group: Who): Place => placeOfNamed(fromOf(group)?.source ?? group).at
/**
 * The full name of what `name` means at `place`, or null where there is nothing. A short name is the nearest at or above the place. One with its place is that one, if it stands
 * there. So one at `/` can't be named where a nearer one has its name. `has`: whether something stands under a full name.
 */
export function nearestName(has: (full: string) => boolean, name: string, place: Place): string | null {
  const { name: alone, at } = placeOfNamed(name)
  if (at !== '/') return isAtOrBelow(place, at) && has(name) ? name : null
  return wayTo(place).map(above => nameAt(alone, above)).findLast(has) ?? null
}
