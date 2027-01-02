/**
 * The authority model's vocabulary (docs/AUTHORITY_MODEL.md §2): principals and subjects, targets,
 * words, and the standard roles that every page starts with.
 *
 * Pure data and checks: no Node or DOM imports, so it runs in browsers, Workers, Node and the
 * kernel worker alike.
 */
import { encodeCanonicalCbor, isBindName } from '@chronolog/canonical'
import { isLogWord, LOG_WORDS, type LogWord } from '@chronolog/protocol'
import { casRef, computeBlobDagHash } from '@chronolog/records'

/** The words that the runtime itself judges by, which are those that programs ask for. They have no dot. */
export const RUNTIME_CAPABILITIES = LOG_WORDS
export type RuntimeCapability = LogWord
export const isRuntimeCapability = isLogWord

/** Words that hold for the whole log and are given at `/` alone: to come in by oneself, to keep the log, and to say whose a key is. `*` has none of them, so each is given by its name. */
export const PAGE_WORDS: ReadonlySet<string> = new Set(['enter', 'host', 'vouch'])

/**
 * What a device doesn't have while only a sign-in service says whose it is, whatever that person may do: a say over who is in, over the rules, and over what is
 * final, and hiding what others wrote. It reads and writes as they do, and has what programs define (docs/AUTHORITY_MODEL.md §2.15).
 */
export const CONFIRMED_CAPABILITIES: ReadonlySet<string> = new Set(['admit', 'device', 'courier', 'bind', 'govern', 'seal', 'anchor', 'moderate', 'vouch'])
/** The same for a keyring whose secret a host has, or had. It lets devices in and gives them keys, or it would be there for nothing. */
export const KEPT_CAPABILITIES: ReadonlySet<string> = new Set([...CONFIRMED_CAPABILITIES].filter(cap => cap !== 'admit' && cap !== 'device' && cap !== 'courier'))

/** An end that never comes: of a power or membership without `until`. */
export const NEVER = Number.MAX_SAFE_INTEGER

// ---------------------------------------------------------------------------------------------
// Subjects

/** Any key. */
export const ANYONE = '@anyone'
/** Any device signed in as an attested account. */
export const SIGNED_IN = '@signed-in'
/** Whoever is in or signed in and was given nothing by name at the place of the row or above. It is nobody's any more once they are given something. */
export const UNNAMED = '@unnamed'
/** Whoever was let in at the place of the row or above. */
export const ALL_JOINED = '@joined'
/** Whoever introduced the topic where it is asked, or the nearest one above it, or has it from them. */
export const OWNER = '@owner'
/**
 * Whoever an invitation or an answer lets in, and the key that an agent's sign-in is for: only within these it is somebody (`PowerIn` in `power.ts`), since their
 * name isn't known yet. So it is no subject, and the log puts the account or the key in its place.
 */
export const GUEST = '@guest'

export type SubjectKind = 'device' | 'account' | 'pseudonym' | 'group' | 'anyone' | 'signed-in' | 'joined' | 'unnamed' | 'owner' | 'link' | 'org' | 'keyring'

const HEX32 = /^[0-9a-f]{64}$/u
const ACCOUNT = /^acct:[^\s\0]{1,256}$/u
const GROUP = /^grp:[a-z0-9][a-z0-9._-]{0,63}$/u
/** Whoever has a link of a page, which only a host can tell. */
const LINK = /^link:[^\s\0]{1,256}$/u
/** A role, or an audience. */
export const ROLE_NAME = /^[a-z][a-z0-9-]{0,31}$/u
/** Another log, as this one names it. */
export const SOURCE_NAME = /^[A-Za-z0-9._-]{1,64}$/u
const ORG = /^org:[a-z][a-z0-9-]*:[^\s\0,]{1,200}$/u
const KEYRING = /^keyring:[a-z0-9][a-z0-9._:-]{0,127}$/u

/** Where a name can stand but at `/`: at a topic, or for all that begins right below one (`games/*`) or at all (`*`). Never at a key group or a branch, so no name has a space. */
export const isPlaceOfNames = (at: string): boolean => at === '*' || (isBindName(at) && !at.includes('/*/'))
/** Whether `v` is a name in full (`nameAt` in `power.ts`): `<name>` of one that stands at `/`, else `<name>@<place>`. `is`: what the name alone has to be. */
export function isFullName(v: string, is: RegExp): boolean {
  const at = v.indexOf('@')
  return at < 0 ? is.test(v) : is.test(v.slice(0, at)) && isPlaceOfNames(v.slice(at + 1))
}

/** The subject a device key acts as: `pid:<principal id>` (`principalIdSync`). */
export const deviceSubject = (principalIdHex: string): string => `pid:${principalIdHex}`
export const accountSubject = (accountId: string): string => `acct:${accountId}`
export const groupSubject = (name: string): string => `grp:${name}`
/**
 * Everybody in `audience` of the log that this one names `source` (docs/SHOWN.md §1), both by their full names: `from:home/admins`. A source that stands at a place
 * below `/` is parted from the audience by a space (`from:home@games/duel admins`), for a place has slashes. Nobody is put into such a group by name. Only this
 * and `fromOf` know how it is written: what follows its first `@` is not where the group stands.
 */
export const fromSubject = (source: string, audience: string): string => `from:${source}${source.includes('@') ? ' ' : '/'}${audience}`
/** The source and the audience of such a group by their full names, the one here and the other in its own log, or null. */
export function fromOf(group: string): { readonly source: string; readonly audience: string } | null {
  if (!group.startsWith('from:')) return null
  const said = group.slice(5), first = said.search(/[/@]/u), at = said[first] === '@' ? said.indexOf(' ') : first
  if (at < 0) return null
  const source = said.slice(0, at), audience = said.slice(at + 1)
  return isFullName(source, SOURCE_NAME) && isFullName(audience, ROLE_NAME) ? { source, audience } : null
}
/** An organization group an issuer attested at join (`github-org:acme`). */
export const orgSubject = (group: string): string => `org:${group}`
/** The page's keyrings kept for `scope` (`keyring:recovery`): every key admitted with that `keyringScope`. */
export const keyringSubject = (scope: string): string => `keyring:${scope}`

/** The kind of a subject, or null when it is not one. */
export function subjectKind(subject: unknown): SubjectKind | null {
  if (typeof subject !== 'string') return null
  if (subject === ANYONE) return 'anyone'
  if (subject === SIGNED_IN) return 'signed-in'
  if (subject === ALL_JOINED) return 'joined'
  if (subject === UNNAMED) return 'unnamed'
  if (subject === OWNER) return 'owner'
  if (subject.startsWith('pid:')) return HEX32.test(subject.slice(4)) ? 'device' : null
  if (subject.startsWith('pn:')) return HEX32.test(subject.slice(3)) ? 'pseudonym' : null
  if (ACCOUNT.test(subject)) return 'account'
  if (subject.startsWith('grp:') ? isFullName(subject, GROUP) : fromOf(subject) !== null) return 'group'
  if (LINK.test(subject)) return 'link'
  if (ORG.test(subject)) return 'org'
  if (KEYRING.test(subject)) return 'keyring'
  return null
}

/**
 * A subject whose holders no one enumerates: any key, any sign-in, whoever joins, an organization's members, whoever has a link. `@owner` is one person at each topic.
 * `anchor` never goes to one, so a finality committee stays a list (`AUTHORITY_ANCHOR_UNBOUNDED`).
 */
export function isUnboundedSubject(subject: string): boolean {
  const kind = subjectKind(subject)
  return kind === 'anyone' || kind === 'signed-in' || kind === 'joined' || kind === 'unnamed' || kind === 'org' || kind === 'link'
}

/** Whether what is given to `subject` is given to somebody, and not to a set of people: a device's key, or an account. */
export function isSomebody(subject: string): boolean {
  const kind = subjectKind(subject)
  return kind === 'device' || kind === 'account' || kind === 'pseudonym'
}

/** Groups nest at most this deep (a member's chain of groups), and never in a cycle. */
export const MAX_GROUP_DEPTH = 4

// ---------------------------------------------------------------------------------------------
// Targets

export type TargetKind = 'page' | 'keys' | 'branch' | 'topic'

export const PAGE = 'page'
const KEY_GROUP = /^(?:default|[0-9a-f]{64})$/u
const BRANCH = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/u
/** With at most one `*`, at its end, as a place has it (`place.ts`). */
const TOPIC = /^(?=[^\s\0]{1,256}$)[^*]*(?:\/\*)?$/u

export const topicTarget = (topic: string): string => `topic:${topic}`
export const keysTarget = (group: string): string => `keys:${group}`
export const branchTarget = (branch: string): string => `branch:${branch}`

/** The kind of a target, or null when it is not one. */
export function targetKind(target: unknown): TargetKind | null {
  if (typeof target !== 'string') return null
  if (target === PAGE) return 'page'
  const colon = target.indexOf(':')
  if (colon < 0) return null
  const rest = target.slice(colon + 1)
  switch (target.slice(0, colon)) {
    case 'keys': return KEY_GROUP.test(rest) ? 'keys' : null
    case 'branch': return BRANCH.test(rest) ? 'branch' : null
    case 'topic': return TOPIC.test(rest) ? 'topic' : null
    default: return null
  }
}

/** The part of a target after its kind (`chat` of `topic:chat`); `page` for the page. */
export const targetName = (target: string): string => (target === PAGE ? PAGE : target.slice(target.indexOf(':') + 1))

// ---------------------------------------------------------------------------------------------
// Roles

/** A name for a list of words (`words`). Who may say what stands in `may` says `wordsProblem` of `power.ts`. */
export interface WordsDefinition {
  readonly name: string
  /** Words, sorted and distinct, or `*`. */
  readonly may: readonly string[]
}
const words = (name: string, may: readonly string[]): WordsDefinition => Object.freeze({ name, may: Object.freeze([...may].sort()) })

/** The roles that every page has at `/` from its start. It changes them with `words` like any other. */
export const STANDARD_WORDS: readonly WordsDefinition[] = Object.freeze([
  words('owner', ['*']),
  words('admin', ['read', 'write', 'introduce', 'decide', 'courier', 'admit', 'bind', 'anchor']),
  words('courier', ['read', 'courier']),
  words('writer', ['read', 'write', 'introduce', 'decide']),
  words('reader', ['read']),
])

export const STANDARD_WORDS_TAG = 'chronolog-standard-words/v1'

/** The canonical bytes of such a list: `[tag, [[name, [word...]], ...]]`, by name. */
export function wordSetBytes(all: readonly WordsDefinition[], tag = STANDARD_WORDS_TAG): Uint8Array {
  const sorted = [...all].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  return encodeCanonicalCbor([tag, sorted.map(w => [w.name, [...w.may]])])
}

/** The content address of the standard roles, which a genesis names. */
export const STANDARD_WORDS_REF: string = casRef(computeBlobDagHash(wordSetBytes(STANDARD_WORDS)))

/** The end of what nobody holds: before every time. */
export const NOT_HELD = -1
/** Something, and until when. */
export type Until<T extends string = string> = readonly [T, number]
