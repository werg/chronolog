/**
 * What lets somebody do something: the `power` row (docs/POWERS.md §2), and the names that rows use. This is its form and nothing of its meaning: who may write one,
 * and what somebody has by it, says the rights module (`rights.ts`).
 */
import { isWord } from '@chronolog/protocol'
import type { PrincipalId } from '@chronolog/canonical'
import { fromOf, GUEST, isFullName, isSomebody, PAGE_WORDS, ROLE_NAME, subjectKind } from './model.js'
import { isAtOrBelow, isPlace, wayTo, type Place } from './place.js'
import type { RowId, Who } from './rule.js'

/** Loans that a line can have after the power that was given, and how much one row names. `MAX_MADE`: the powers that something was made by. */
export const MAX_LOANS = 8, MAX_POWER_WORDS = 64, MAX_POWER_LAWS = 8, MAX_MADE = 64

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

const FIELDS: readonly string[] = ['who', 'may', 'at', 'until', 'except', 'lends', 'laws', 'endsWithPerson', 'from', 'tied']
const HASH = /^[0-9a-f]{64}$/u
const isHash = (v: unknown): v is string => typeof v === 'string' && HASH.test(v)
const isMay = (v: unknown): v is May => typeof v === 'string' && (v === '*' || isWord(v) || (v.startsWith(ROLE) && isFullName(v.slice(ROLE.length), ROLE_NAME)))
/** In ascending order, each once. */
const isSet = (v: unknown, is: (v: unknown) => boolean, least: number, most: number): v is readonly string[] =>
  Array.isArray(v) && v.length >= least && v.length <= most && (v as unknown[]).every((x, i, all) => is(x) && (i === 0 || (all[i - 1] as string) < (x as string)))
/** The word of these that is given at `/` alone, if `at` is another place. */
const pageWord = (may: readonly May[], at: Place): May | undefined => (at === '/' ? undefined : may.find(w => PAGE_WORDS.has(w)))

/** Why something is no power, or null. Whether its author may write it, and whether all that it names is there, is judged as it is written. */
export function powerProblem(v: unknown, as: PowerIn = 'row'): string | null {
  if (v === null || typeof v !== 'object' || Array.isArray(v) || v instanceof Uint8Array) return 'a power has `who`, `may` and `at`'
  const p = v as { readonly [K in keyof Power]?: unknown }, unknown = Object.entries(v).find(([name, value]) => !FIELDS.includes(name) || value === undefined)
  if (unknown !== undefined) return `a power has \`who\`, \`may\`, \`at\` and nothing but ${FIELDS.slice(3).join(', ')}, and not \`${unknown[0]}\``
  const { who, may, at, until, except, lends, laws, endsWithPerson, from, tied } = p
  if (!isPlace(at)) return '`at` is `/`, a topic, `<topic>/*`, `keys <group>` or `branch <name>`'
  const kind = subjectKind(who)
  if (as === 'row' ? kind === null : who !== GUEST) return as === 'row' ? `\`who\` is somebody or a set. \`${GUEST}\` is for invitations, answers and sign-ins` : `\`who\` is \`${GUEST}\` here`
  if (!isSet(may, isMay, 1, MAX_POWER_WORDS)) return `\`may\` names 1 to ${MAX_POWER_WORDS} words or roles, in ascending order`
  if (until !== undefined && !(Number.isSafeInteger(until) && (until as number) >= 0)) return '`until` is a time in ms'
  if (except !== undefined && !(may.includes('*') && isSet(except, x => typeof x === 'string' && isWord(x), 1, MAX_POWER_WORDS))) return '`except` names words, in ascending order, and goes with `*`'
  if (lends !== undefined && !(Number.isSafeInteger(lends) && (lends as number) >= 0 && (lends as number) <= MAX_LOANS)) return `\`lends\` is 0 to ${MAX_LOANS}`
  if (laws !== undefined && !isSet(laws, isHash, 1, MAX_POWER_LAWS)) return `\`laws\` are 1 to ${MAX_POWER_LAWS} hashes, in ascending order`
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
