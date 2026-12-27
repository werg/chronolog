/**
 * The authority model's vocabulary (docs/AUTHORITY_MODEL.md §2): principals and subjects, targets,
 * capabilities, roles, and the standard role set and rule set every page starts under.
 *
 * Pure data and checks: no Node or DOM imports, so it runs in browsers, Workers, Node and the
 * kernel worker alike.
 */
import { encodeCanonicalCbor, utf8 } from '@chronolog/canonical'
import { STANDARD_AUTHORITY_RULES } from '@chronolog/datalog'
import { casRef, computeBlobDagHash } from '@chronolog/records'

/** The eleven capabilities the runtime enforces (§2.3). Runtime names have no dot. */
export const RUNTIME_CAPABILITIES = Object.freeze([
  'read', 'write', 'introduce', 'admit', 'courier', 'bind', 'govern', 'seal', 'anchor', 'decide', 'moderate',
] as const)
export type RuntimeCapability = (typeof RUNTIME_CAPABILITIES)[number]
const RUNTIME_SET: ReadonlySet<string> = new Set(RUNTIME_CAPABILITIES)

export const isRuntimeCapability = (cap: string): cap is RuntimeCapability => RUNTIME_SET.has(cap)

/** A program capability: `<ns>.<name>` (`os.login`, `escrow.arbiter`), declared by a `capability` fact. */
export const PROGRAM_CAPABILITY = /^[a-z][a-z0-9]{0,31}\.[a-z][a-z0-9_.-]{0,63}$/u

/** Why `cap` is not a capability name (runtime or program), or null. */
export function capabilityProblem(cap: unknown): string | null {
  if (typeof cap !== 'string') return 'a capability is a string'
  if (RUNTIME_SET.has(cap) || PROGRAM_CAPABILITY.test(cap)) return null
  return `unknown capability ${cap}: runtime names are ${RUNTIME_CAPABILITIES.join(', ')}; program names are <ns>.<name>`
}

/** What nobody lends to a key or a job that works for them: a say over who is in, over the rules, and over what is final. */
export const OWN_CAPABILITIES: ReadonlySet<string> = new Set(['admit', 'courier', 'bind', 'govern', 'seal', 'anchor'])

/**
 * What a device doesn't have while only a sign-in service says whose it is, whatever that person may do: the same, and hiding what others wrote.
 * It reads and writes as they do, and has what programs define (docs/AUTHORITY_MODEL.md §2.15).
 */
export const CONFIRMED_CAPABILITIES: ReadonlySet<string> = new Set([...OWN_CAPABILITIES, 'moderate'])
/** The same for a keyring whose secret a host has, or had. It lets devices in and gives them keys, or it would be there for nothing. */
export const KEPT_CAPABILITIES: ReadonlySet<string> = new Set([...CONFIRMED_CAPABILITIES].filter(cap => cap !== 'admit' && cap !== 'courier'))

/** Expiry never reached: a grant or membership without `until`. */
export const NEVER = Number.MAX_SAFE_INTEGER

// ---------------------------------------------------------------------------------------------
// Subjects

/** Any key. */
export const ANYONE = '@anyone'
/** Any device signed in as an attested account. */
export const SIGNED_IN = '@signed-in'
/**
 * The cohort of accounts that the page does not name: what `@signed-in` is granted on the page is
 * theirs only. No fact can name it.
 */
export const UNNAMED = '@unnamed'

export type SubjectKind = 'device' | 'account' | 'pseudonym' | 'group' | 'anyone' | 'signed-in' | 'org' | 'keyring'

const HEX32 = /^[0-9a-f]{64}$/u
const ACCOUNT = /^acct:[^\s\0]{1,256}$/u
const GROUP = /^grp:[a-z0-9][a-z0-9._-]{0,63}$/u
/** Who is in an audience of another log that this one goes by. Nobody is put into it by name. */
const FROM = /^from:[A-Za-z0-9._-]{1,64}\/[a-z][a-z0-9-]{0,31}$/u
const ORG = /^org:[a-z][a-z0-9-]*:[^\s\0,]{1,200}$/u
const KEYRING = /^keyring:[a-z0-9][a-z0-9._:-]{0,127}$/u

/** The subject a device key acts as: `pid:<principal id>` (`principalIdSync`). */
export const deviceSubject = (principalIdHex: string): string => `pid:${principalIdHex}`
export const accountSubject = (accountId: string): string => `acct:${accountId}`
export const groupSubject = (name: string): string => `grp:${name}`
/** Everybody in `audience` of the log that this one names `source` (docs/SHOWN.md §1). */
export const fromSubject = (source: string, audience: string): string => `from:${source}/${audience}`
/** The source and the audience of such a group, or null. */
export function fromOf(group: string): { readonly source: string; readonly audience: string } | null {
  const at = group.indexOf('/')
  return FROM.test(group) ? { source: group.slice(5, at), audience: group.slice(at + 1) } : null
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
  if (subject.startsWith('pid:')) return HEX32.test(subject.slice(4)) ? 'device' : null
  if (subject.startsWith('pn:')) return HEX32.test(subject.slice(3)) ? 'pseudonym' : null
  if (ACCOUNT.test(subject)) return 'account'
  if (GROUP.test(subject) || FROM.test(subject)) return 'group'
  if (ORG.test(subject)) return 'org'
  if (KEYRING.test(subject)) return 'keyring'
  return null
}

/**
 * A subject whose holders no one enumerates: any key, any sign-in, an organization's members.
 * `anchor` never goes to one, so a finality committee stays a list (`AUTHORITY_ANCHOR_UNBOUNDED`).
 */
export function isUnboundedSubject(subject: string): boolean {
  const kind = subjectKind(subject)
  return kind === 'anyone' || kind === 'signed-in' || kind === 'org'
}

/**
 * The cohort of everybody who was granted `role` on `target` directly: a person or key with a grant
 * of its own is a member of it, until the grant ends. So rights are held by cohorts only (sets, groups
 * and these), and a change of a role, a cut or a group is no change of its members. No subject: no
 * fact can name one.
 */
export const directCohort = (role: string, target: string): string => `direct:${role}@${target}`
/** The role and target of a direct cohort, or null when `cohort` is none. */
export function directGrant(cohort: string): { readonly role: string; readonly target: string } | null {
  const at = cohort.indexOf('@')
  return cohort.startsWith('direct:') && at > 0 ? { role: cohort.slice(7, at), target: cohort.slice(at + 1) } : null
}
/** Whether people are in `cohort` by a grant of their own (`directCohort`), not in a set that facts name. */
export const isOwnCohort = (cohort: string): boolean => cohort.startsWith('direct:')
/**
 * The one cohort of a job, whose account this is. Until when it leads somewhere is worked out from what the job was granted and from what the
 * person who answers for it may do (`cohortUntil`), so whoever asks needs to know nothing about jobs.
 */
export const jobCohort = (accountId: string): string => `job:${accountId}`
/** The account of the job whose cohort this is, or null. */
export const jobOf = (cohort: string): string | null => (cohort.startsWith('job:') ? cohort.slice(4) : null)
/** Whether grants to `subject` are to somebody, and not to a set of people: a device's key, or an account. */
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
const TOPIC = /^[^\s\0]{1,256}$/u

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

/**
 * A target's parent: the page has none, a topic's is the name above it, and every other target's is the page. Above `games/duel/board`
 * stand `games/duel/*`, `games/duel`, `games/*`, `games` and the root `/`: what somebody may do on
 * a topic they may do on all below it, `games/*` is what is below without `games` itself, and a cut anywhere cuts for all below. A name
 * that is in another domain passes nothing on: above the topic that begins a domain stands the page, or `games/*` where the log has settings for
 * all right below `games`: whoever may do something there may do it in each of those domains.
 */
export function targetParent(target: string, domainOf: (name: string) => string, hasSettings: (name: string) => boolean): string | null {
  if (target === PAGE) return null
  if (target.startsWith('topic:')) {
    const topic = target.slice(6), domain = domainOf(topic)
    const beside = `${topic.slice(0, Math.max(0, topic.lastIndexOf('/')))}/*`
    if (topic === domain) return hasSettings(beside) ? topicTarget(beside) : PAGE
    const all = topic.endsWith('/*'), end = all ? topic.length - 2 : topic.lastIndexOf('/')
    const above = end <= 0 ? undefined : all ? topic.slice(0, end) : `${topic.slice(0, end)}/*`
    return topicTarget(above !== undefined && domainOf(above) === domain ? above : domain)
  }
  return PAGE
}

// ---------------------------------------------------------------------------------------------
// Roles

export const ROLE_NAME = /^[a-z][a-z0-9-]{0,31}$/u
export const MAX_ROLE_LABEL = 64
/** The most capabilities one role names. */
export const MAX_ROLE_CAPS = 64

export interface RoleDefinition {
  readonly name: string
  readonly label: string
  /** Sorted, distinct capability names. */
  readonly caps: readonly string[]
}

/** Why `role` is not a role definition, or null. */
export function roleProblem(role: unknown): string | null {
  if (role === null || typeof role !== 'object') return 'a role is { name, label, caps }'
  const r = role as Record<string, unknown>
  if (typeof r['name'] !== 'string' || !ROLE_NAME.test(r['name'])) return `role name ${String(r['name'])}`
  if (typeof r['label'] !== 'string' || r['label'].length === 0 || r['label'].length > MAX_ROLE_LABEL) return `label of role ${r['name']}`
  const raw: unknown = r['caps']
  if (!Array.isArray(raw) || raw.length > MAX_ROLE_CAPS) return `caps of role ${r['name']}`
  const caps = raw as unknown[]
  for (const cap of caps) {
    const problem = capabilityProblem(cap)
    if (problem !== null) return problem
  }
  const names = caps as string[]
  if (new Set(names).size !== names.length || [...names].sort().join('\0') !== names.join('\0')) return `caps of role ${r['name']} are sorted and distinct`
  return null
}

/** `a` dominates `b` when it holds every capability `b` does (no rank, no inheritance). */
export const roleDominates = (a: Pick<RoleDefinition, 'caps'>, b: Pick<RoleDefinition, 'caps'>): boolean =>
  b.caps.every(c => a.caps.includes(c))

const role = (name: string, label: string, caps: readonly string[]): RoleDefinition =>
  Object.freeze({ name, label, caps: Object.freeze([...caps].sort()) })

/**
 * The standard role set (`chronolog-standard-roles/v1`, §2.4). Every page starts with these five;
 * a page edits them with `role` facts afterwards.
 */
export const STANDARD_ROLES: readonly RoleDefinition[] = Object.freeze([
  role('owner', 'Owner', RUNTIME_CAPABILITIES),
  role('admin', 'Administrator', ['read', 'write', 'introduce', 'decide', 'courier', 'admit', 'bind', 'anchor']),
  role('courier', 'Key courier', ['read', 'courier']),
  role('writer', 'Can edit', ['read', 'write', 'introduce', 'decide']),
  role('reader', 'Can read', ['read']),
])

export const STANDARD_ROLES_TAG = 'chronolog-standard-roles/v1'

/** The canonical bytes of a role set: `[tag, [[name, label, [caps...]], ...]]`, roles by name. */
export function roleSetBytes(roles: readonly RoleDefinition[], tag = STANDARD_ROLES_TAG): Uint8Array {
  const sorted = [...roles].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  return encodeCanonicalCbor([tag, sorted.map(r => [r.name, r.label, [...r.caps]])])
}

/** The content address of the standard role set, which a genesis names. */
export const STANDARD_ROLES_REF: string = casRef(computeBlobDagHash(roleSetBytes(STANDARD_ROLES)))

// ---------------------------------------------------------------------------------------------
// The standard rule set

/**
 * The content address of the standard rule set's source (`STANDARD_AUTHORITY_RULES`, §2.6), which a
 * genesis names. The source stays with the Datalog engine, so its tests and benchmarks run it.
 */
export const STANDARD_AUTHORITY_RULES_REF: string = casRef(computeBlobDagHash(utf8(STANDARD_AUTHORITY_RULES)))
