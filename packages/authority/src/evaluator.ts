/**
 * The one authority evaluator (docs/AUTHORITY_MODEL.md §5). Every caller asks these functions: the
 * authority fold, `ctx.can`, SQL `chronolog_can()`, Tendriller's server over its replica of a page's
 * authority domain, Chronolog OS reducers and the ledger's snapshot.
 *
 * The evaluator reads an `AuthorityState`: the two relations a rule set derives (`subject_cap`,
 * `group_closure`) plus the base facts it looks up directly (accounts, revocations, bans, topic
 * domains, inheritance cuts, role definitions). A check is O(groups(P)) lookups, independent of how
 * many members a page has, and expiry is compared here, never derived.
 */
import type { DatalogTuple, DatalogValue, ReferenceResult } from '@chronolog/datalog'
import { vInt, vString } from '@chronolog/datalog'
import { isCircle } from '@chronolog/protocol'
import {
  ANYONE,
  MAX_GROUP_DEPTH,
  NEVER,
  OWN_CAPABILITIES,
  PAGE,
  SIGNED_IN,
  UNNAMED,
  accountSubject,
  directGrant,
  fromOf,
  isOwnCohort,
  isSomebody,
  isUnboundedSubject,
  jobOf,
  keyringSubject,
  subjectKind,
  targetKind,
  targetName,
  topicTarget,
  targetParent,
} from './model.js'

/** `[value, until]`: a derived tuple's last columns. */
export type Until<T extends string = string> = readonly [T, number]

/** What a rule set derives, as the evaluator looks it up. */
export interface DerivedAuthority {
  /** Expiries of `subject_cap(subject, cap, target, _)`. */
  subjectCap(subject: string, cap: string, target: string): readonly number[]
  /** `[cap, until]` of every `subject_cap(subject, _, target, _)`. */
  subjectCapsOn(subject: string, target: string): readonly Until[]
  /** `[cap, target, until]` of every `subject_cap(subject, _, _, _)`. */
  subjectCapsOf(subject: string): readonly (readonly [string, string, number])[]
  /** `[subject, until]` of every `subject_cap(_, cap, target, _)`. */
  holdersOf(cap: string, target: string): readonly Until[]
  /** `[group, until]` of every `group_closure(member, _, _)`. */
  groupsOf(member: string): readonly Until[]
}

/** The base facts the evaluator reads directly (the fold's registers, or a replica's). */
export interface AuthorityFacts {
  /** The account a device subject acts for. */
  accountOf(device: string): string | undefined
  /** The device subjects acting for an account. */
  devicesOf(accountId: string): readonly string[]
  /**
   * The account of the person that a limited key (its device subject) or a job (its account's) works for; null while a job has nobody, undefined
   * for everybody else. What works for somebody may do what it was granted itself and never more than they may (`lentUntil`).
   */
  worksFor(subject: string): string | null | undefined
  /**
   * The capabilities a key (its device subject) doesn't have, whatever its person was given: they wait until the key is known to be theirs
   * by more than a host's word (`CONFIRMED_CAPABILITIES`, `KEPT_CAPABILITIES`). Null for every other subject.
   */
  withheld(subject: string): ReadonlySet<string> | null
  /** The domains whose content is encrypted to a key group. */
  domainsOf(group: string): readonly string[]
  /** The scope a device subject is a keyring for (`admit` with `keyringScope`), if it is one. */
  keyringScopeOf(device: string): string | undefined
  /** The device subjects that are keyrings for `scope`. */
  keyringsOf(scope: string): readonly string[]
  /** `[org subject, until]` of the organization groups an account's latest join attestation named. */
  attestedGroupsOf(accountId: string): readonly Until[]
  /** `[member, until]` of a group's direct members. */
  membersOf(group: string): readonly Until[]
  /** `[group, until]` of the groups a member is in directly. */
  memberOf(member: string): readonly Until[]
  /** `[cohort, until]` of the cohorts somebody is in by grants of their own (`isOwnCohort`). */
  directOf(who: string): readonly Until[]
  /** `[who, until]` of those in such a cohort. */
  inDirect(cohort: string): readonly Until[]
  /** Whether a device, or an account (`acct:<id>`) with all its devices, was removed. */
  isRevoked(subject: string): boolean
  isBanned(subject: string): boolean
  /** The domain a name is in. */
  domainOf(name: string): string
  /** Whether the log says what a topic sets, or what all right below one do (`game/*`). */
  hasSettings(name: string): boolean
  /** Whether `target_policy(target, { inherit: false })` cuts inheritance below `target`. */
  isCut(target: string): boolean
  /** A role's capabilities, or undefined when the page defines no such role. */
  roleCaps(role: string): readonly string[] | undefined
  /** Whether a domain's content is encrypted to a key group (`DomainPrivacy.content` `{group}`). */
  isPrivateDomain(domain: string): boolean
  /** The grants of `subject` (a set of people) on `target` (`[role, until]`), for `explain`. */
  grantsOf(subject: string, target: string): readonly Until[]
  /** Whether the log goes by another one that it calls `source`. */
  goesBy(source: string): boolean
  /** The device subjects in a circle (`isCircle`), or undefined when there is none of that name. */
  circleOf(circle: string): readonly string[] | undefined
  /** `agent` when the account's issuer marks it an agent. */
  accountKind?(accountId: string): 'person' | 'agent'
}

export type AuthorityState = DerivedAuthority & AuthorityFacts

/** Lookups the evaluator made since the last reset (`authority.lookups`), asserted exactly in tests. */
export const authorityCounters = { lookups: 0 }
export function resetAuthorityCounters(): void {
  authorityCounters.lookups = 0
}

const live = (at: number) => ([, until]: Until): boolean => at <= until

/**
 * Whom `subject` acts as: a device its account, where it has one, and nobody beside it, so all
 * devices of a person hold the same. Null for a device or account that was removed or banned.
 */
export function actsAs(state: Pick<AuthorityFacts, 'accountOf' | 'isRevoked' | 'isBanned'>, subject: string): string | null {
  const kind = subjectKind(subject)
  if (kind !== 'device' && kind !== 'account') return kind === null ? null : subject
  if (state.isRevoked(subject) || state.isBanned(subject)) return null
  const account = kind === 'device' ? state.accountOf(subject) : undefined
  return account === undefined ? subject : actsAs(state, accountSubject(account))
}

/**
 * The cohorts `subject` is in, with their ends: itself, and what it is in directly, its own grants
 * among them (`directCohort`). Rights are held by cohorts, never by somebody as such; what else a
 * cohort leads to (the groups it is in itself) is the cohort's, not its members' (`cohortUntil`). So a
 * member's own part never changes when groups are put into groups, or a role or a cut changes.
 */
export function cohortsOf(state: AuthorityFacts, subject: string): readonly Until[] {
  const who = actsAs(state, subject)
  if (who === null) return []
  const kind = subjectKind(who)
  const out: Until[] = [[who, NEVER]]
  // What works for somebody has what it was given itself, and nothing for being signed in or on a list
  if (state.worksFor(who) !== undefined) return [...out, ...state.directOf(who), ...state.memberOf(who), [ANYONE, NEVER]]
  if (kind === 'account') out.push([SIGNED_IN, NEVER], ...state.attestedGroupsOf(who.slice(5)))
  if (who === SIGNED_IN || (kind === 'account' && !namedOnPage(state, who))) out.push([UNNAMED, NEVER])
  // A keyring acts for no account, only as the page's keyrings of its scope
  const scope = kind === 'device' ? state.keyringScopeOf(who) : undefined
  if (scope !== undefined) out.push([keyringSubject(scope), NEVER])
  out.push(...state.directOf(who), ...state.memberOf(who))
  if (kind !== 'group' && who !== ANYONE) out.push([ANYONE, NEVER])
  return out
}

/**
 * Whether the page names `account`: a grant to it on the page itself gives it a role. Then it
 * has that one there and not also what any account has there (`UNNAMED`). It goes by the grant, also past
 * its end: whoever was let in until Friday is no visitor from Saturday on, and no clock changes who is in
 * which cohort.
 */
export function namedOnPage(state: AuthorityFacts, account: string): boolean {
  return state.directOf(account).some(([cohort]) => directGrant(cohort)?.target === PAGE)
}

/** Whose grants on `target` count for `subject`: its own, but those to `@signed-in` on the page for `UNNAMED`. */
const granteeOn = (subject: string, target: string): string | null =>
  (subject === UNNAMED ? (target === PAGE ? SIGNED_IN : null) : subject === SIGNED_IN && target === PAGE ? null : subject)

/** `[subject, until]` of all that a cohort leads to: itself, and the groups it is in, however deep. */
function reach(state: DerivedAuthority, cohort: string): readonly Until[] {
  // Somebody is in groups directly only (`cohortsOf`), and their own cohorts are in none
  return isSomebody(cohort) || isOwnCohort(cohort) ? [[cohort, NEVER]] : [[cohort, NEVER], ...state.groupsOf(cohort)]
}

/** Everything `principal` acts as at `at`: its cohorts (`cohortsOf`) and all they lead to. */
export function subjectsOf(state: AuthorityState, principal: string, at: number): readonly string[] {
  const out = new Set<string>()
  const cohorts = cohortsOf(state, principal).filter(live(at))
  for (const [c] of cohorts) out.add(c)
  for (const [c] of cohorts) for (const [s] of reach(state, c).filter(live(at))) out.add(s)
  return [...out]
}

/**
 * Whether a cut at `target` limits `read` too: the target is a key group, or lies in a private
 * domain, where the key group enforces who reads (§2.2). A cut in a public domain limits only the
 * other capabilities: anyone holding the data reads it.
 */
function cutsRead(state: AuthorityFacts, target: string): boolean {
  if (targetKind(target) === 'keys') return true
  const domain = domainOf(state, target)
  return domain !== undefined && state.isPrivateDomain(domain)
}

/**
 * A target and its ancestors, each marked when it lies above an inheritance cut (`aboveCut`) and
 * when that cut limits `read` too (`aboveReadCut`, `cutsRead`).
 */
function ancestry(state: AuthorityFacts, target: string): readonly (readonly [string, boolean, boolean])[] {
  const out: [string, boolean, boolean][] = []
  let above = false
  let aboveRead = false
  for (let t: string | null = target; t !== null; t = targetParent(t, name => state.domainOf(name), name => state.hasSettings(name))) {
    out.push([t, above, aboveRead])
    if (state.isCut(t)) {
      above = true
      if (!aboveRead && cutsRead(state, t)) aboveRead = true
    }
  }
  return out
}

/** Whether a capability from above a cut is limited there: non-read ones always, `read` below a read-limiting cut. */
const limited = (cap: string, aboveCut: boolean, aboveReadCut: boolean): boolean => (cap === 'read' ? aboveReadCut : aboveCut)

/** The end of what nobody holds: before every time. */
export const NOT_HELD = -1
const latest = (untils: readonly number[]): number => untils.reduce((a, b) => Math.max(a, b), NOT_HELD)

/**
 * Until when `subject`, a cohort or what it leads to, holds `cap` on one target of an ancestry, or `NOT_HELD`.
 * What was granted above a cut counts below it only if the same group, or the same grant to somebody,
 * also governs the page.
 */
function heldAt(state: AuthorityState, subject: string, cap: string, [target, aboveCut, aboveReadCut]: readonly [string, boolean, boolean]): number {
  const grantee = isSomebody(subject) ? null : granteeOn(subject, target)
  if (grantee === null) return NOT_HELD
  authorityCounters.lookups += 1
  const until = latest(state.subjectCap(grantee, cap, target))
  if (until === NOT_HELD || !limited(cap, aboveCut, aboveReadCut)) return until
  authorityCounters.lookups += 1
  return Math.min(until, heldAt(state, subject, 'govern', [PAGE, false, false]))
}

/**
 * Whether `principal` holds `cap` on `target` at authority time `at`: some subject it acts as was
 * granted it on the target or an ancestor. Below an inheritance cut, grants above it give non-read
 * capabilities only where the same subject also holds `govern` on the page; below a cut on a key
 * group or in a private domain, `read` too.
 */
export function can(state: AuthorityState, principal: string, cap: string, target: string, at: number): boolean {
  return explainPath(state, principal, cap, target, at) !== null
}

/**
 * Whether `principal` holds `cap` on `domain`, or on something in it; without `domain`, on the page or anything of it. For whoever cannot see
 * which topic an entry is for: the fold, which can, asks for that topic.
 */
export function holdsWithin(state: AuthorityState, principal: string, cap: string, at: number, domain?: string): boolean {
  return can(state, principal, cap, domain === undefined ? PAGE : topicTarget(domain), at) ||
    subjectsOf(state, principal, at).some(s => state.subjectCapsOf(s === UNNAMED ? SIGNED_IN : s).some(([c, target, until]) =>
      c === cap && at <= until && (domain === undefined || domainOf(state, target) === domain) && can(state, principal, cap, target, at)))
}

/**
 * Whether what somebody holds on the page reaches down to `target`: `read`, and every other capability. Whoever governs the page is stopped by
 * no cut.
 */
export function reachedFromPage(state: AuthorityFacts, target: string): { readonly read: boolean; readonly others: boolean } {
  const [, aboveCut, aboveReadCut] = ancestry(state, target).at(-1)!
  return { read: !limited('read', aboveCut, aboveReadCut), others: !limited('write', aboveCut, aboveReadCut) }
}

/** What a member of a circle may do with its key: read, seal to it, and start and hand on the next. */
const CIRCLE_CAPS = ['courier', 'read', 'write']
/** The circle whose key `keys:<circle>` names, or null. `targetKind` knows no such target: nothing is granted, cut off or sealed there. */
const circleAt = (target: string): string | null => (target.startsWith('keys:') && isCircle(targetName(target)) ? targetName(target) : null)

/** Whom a principal that works for somebody works for (`worksFor`), after `actsAs`; undefined for everybody else. */
const lender = (state: AuthorityState, who: string | null): string | null | undefined => (who === null || !isSomebody(who) ? undefined : state.worksFor(who))

/**
 * Until when `who`, a limited key or a job, holds every one of `caps` on `target`: for each the earlier end of what it was granted and of what
 * its person holds. This is the one place that says so. Of a private domain's key it has as much as of the domains: all of them, or no key.
 */
function lentUntil(state: AuthorityState, who: string, caps: readonly string[], target: string): number {
  const person = lender(state, actsAs(state, who))
  if (person === null || person === undefined || caps.some(cap => OWN_CAPABILITIES.has(cap))) return NOT_HELD
  const best = (subject: string, cap: string): number => throughCohorts(state, subject, cap, target)
  const theirs = caps.reduce((until, cap) => Math.min(until, best(accountSubject(person), cap)), NEVER)
  if (targetKind(target) === 'keys') {
    const domains = state.domainsOf(targetName(target))
    if (domains.length > 0) return caps.join() !== 'read' ? NOT_HELD : domains.reduce((until, d) => Math.min(until, lentUntil(state, who, caps, topicTarget(d))), theirs)
  }
  return caps.reduce((until, cap) => Math.min(until, best(who, cap)), theirs)
}

/** Until when `subject` holds `cap` on `target` by the cohorts it is in. */
const throughCohorts = (state: AuthorityState, subject: string, cap: string, target: string): number =>
  latest(cohortsOf(state, subject).map(([c, end]) => Math.min(end, cohortUntil(state, c, [cap], target))))

/** Until when `principal` holds `cap` on `target` (`NEVER`: no end), or `NOT_HELD`: `can` says yes exactly until then. Not for a circle's key. */
export function rightUntil(state: AuthorityState, principal: string, cap: string, target: string): number {
  if (state.withheld(principal)?.has(cap)) return NOT_HELD
  const who = actsAs(state, principal)
  return lender(state, who) !== undefined ? lentUntil(state, who!, [cap], target) : throughCohorts(state, principal, cap, target)
}

/**
 * Until when `principal` holds `cap` on `target` by what no cut below there stops, or `NOT_HELD`: the same group or role that gives it, there or
 * above, governs the page too (`heldAt`).
 */
export function pastCutsUntil(state: AuthorityState, principal: string, cap: string, target: string): number {
  if (state.withheld(principal)?.has(cap)) return NOT_HELD
  const steps = ancestry(state, target), who = actsAs(state, principal), person = lender(state, who)
  const best = (subject: string): number => latest(cohortsOf(state, subject).flatMap(([c, end]) =>
    reach(state, c).flatMap(([s, until]) => steps.map(([t]) => Math.min(end, until, heldAt(state, s, cap, [t, true, true]))))))
  return person === undefined ? best(principal) : person === null ? NOT_HELD : Math.min(best(who!), best(accountSubject(person)))
}

/** Until when `principal` holds `cap` on `domain` or on something in it, or `NOT_HELD`: `holdsWithin` says yes exactly until then. */
export function withinUntil(state: AuthorityState, principal: string, cap: string, domain: string): number {
  const there = cohortsOf(state, principal).flatMap(([s]) => [...state.subjectCapsOf(s === UNNAMED ? SIGNED_IN : s)].flatMap(([c, target]) => (c === cap && domainOf(state, target) === domain ? [target] : [])))
  return latest([...new Set([topicTarget(domain), ...there])].map(target => rightUntil(state, principal, cap, target)))
}

function explainPath(state: AuthorityState, principal: string, cap: string, target: string, at: number): { readonly subject: string; readonly target: string } | null {
  const who = actsAs(state, principal), person = lender(state, who)
  // Nothing but its own list counts for a circle, and `read` on the page: whoever governs the page is not in it by that
  const circle = circleAt(target)
  if (circle !== null) {
    const members = state.circleOf(circle) ?? []
    const inIt = CIRCLE_CAPS.includes(cap) && members.includes(principal) && (person === undefined || members.some(m => person !== null && actsAs(state, m) === accountSubject(person)))
    return inIt && can(state, principal, 'read', PAGE, at) ? { subject: principal, target } : null
  }
  if (targetKind(target) === null || state.withheld(principal)?.has(cap)) return null
  if (person !== undefined && lentUntil(state, who!, [cap], target) < at) return null
  const subjects = subjectsOf(state, principal, at)
  if (subjects.length === 0) return null
  // Of a key it was given only the domains
  if (person !== undefined && targetKind(target) === 'keys') return { subject: who!, target }
  for (const step of ancestry(state, target)) {
    const subject = subjects.find(s => heldAt(state, s, cap, step) >= at)
    if (subject !== undefined) return { subject, target: step[0] }
  }
  return null
}

/**
 * Until when whoever is in `cohort` holds every one of `caps` on `target` through it (`NEVER`: no
 * end), or `NOT_HELD`. The rule is `can`'s: a principal holds `cap` on `target` at `at` exactly when one of
 * its cohorts (`cohortsOf`) and this both last until then.
 */
export function cohortUntil(state: AuthorityState, cohort: string, caps: readonly string[], target: string): number {
  if (targetKind(target) === null || caps.length === 0) return NOT_HELD
  const job = jobOf(cohort)
  if (job !== null) return lentUntil(state, accountSubject(job), caps, target)
  const steps = ancestry(state, target)
  const ways = reach(state, cohort)
  return caps.reduce((until, cap) => Math.min(until, latest(ways.flatMap(([s, end]) =>
    steps.map(step => Math.min(end, heldAt(state, s, cap, step)))))), NEVER)
}

/** Every capability `principal` holds on `target` at `at`, sorted. Bounded: for the UI, Unix groups and snapshots. */
export function capsOf(state: AuthorityState, principal: string, target: string, at: number): readonly string[] {
  if (circleAt(target) !== null) return CIRCLE_CAPS.filter(cap => can(state, principal, cap, target, at))
  if (targetKind(target) === null) return []
  const who = actsAs(state, principal), worker = lender(state, who) !== undefined
  if (worker && targetKind(target) === 'keys') return can(state, principal, 'read', target, at) ? ['read'] : []
  const subjects = subjectsOf(state, principal, at)
  if (subjects.length === 0) return []
  const caps = new Set<string>(), withheld = state.withheld(principal)
  const steps = ancestry(state, target)
  for (const s of subjects) {
    if (isSomebody(s)) continue
    // Above a cut only what the same subject governs the page with counts (`heldAt`)
    const governs = steps.at(-1)![1] && heldAt(state, s, 'govern', [PAGE, false, false]) >= at
    for (const [t, aboveCut, aboveReadCut] of steps) {
      const grantee = granteeOn(s, t)
      if (grantee === null) continue
      authorityCounters.lookups += 1
      for (const [cap, until] of state.subjectCapsOn(grantee, t)) {
        if (at <= until && (governs || !limited(cap, aboveCut, aboveReadCut))) caps.add(cap)
      }
    }
  }
  return [...caps].filter(cap => withheld?.has(cap) !== true).filter(cap => !worker || lentUntil(state, who!, [cap], target) >= at).sort()
}

export interface Explanation {
  /** The subject the capability was granted to: the principal itself, its account, a group, ... */
  readonly subject: string
  /** The target the capability is held on (the asked target or an ancestor). */
  readonly target: string
  /** The grants of that subject on that target whose role gives the capability (`[role, until]`). */
  readonly grants: readonly Until[]
}

/**
 * Why `principal` holds `cap` on `target` at `at`, or null: the subject and target the capability
 * comes from, and the grants behind it. Answered only for oneself or to holders of `admit` (§11).
 */
export function explain(state: AuthorityState, principal: string, cap: string, target: string, at: number): Explanation | null {
  const path = explainPath(state, principal, cap, target, at)
  if (path === null) return null
  if (isOwnCohort(path.subject)) {
    const who = actsAs(state, principal)!
    const own = latest(state.directOf(who).filter(([c]) => c === path.subject).map(([, end]) => end))
    const direct = directGrant(path.subject)
    const grants = direct !== null ? [[direct.role, own] as const]
      : state.grantsOf(path.subject, path.target).map(([role, until]) => [role, Math.min(own, until)] as const)
    return { subject: who, target: path.target, grants }
  }
  const subject = granteeOn(path.subject, path.target)!
  const grants = state.grantsOf(subject, path.target)
    .filter(([role, until]) => at <= until && (state.roleCaps(role)?.includes(cap) ?? false))
  return { subject, target: path.target, grants }
}

export interface PrincipalInfo {
  readonly kind: 'device' | 'agent' | 'account' | 'pseudonym' | 'group' | 'anyone' | 'signed-in' | 'org' | 'keyring'
  readonly account?: string
}

/** What a principal is: a device (an agent's when its account's issuer says so), an account, a set. */
export function principal(state: AuthorityState, p: string): PrincipalInfo | null {
  const kind = subjectKind(p)
  if (kind === null) return null
  if (kind !== 'device') return { kind }
  const account = state.accountOf(p)
  if (account === undefined) return { kind: 'device' }
  return { kind: state.accountKind?.(account) === 'agent' ? 'agent' : 'device', account }
}

export interface Holders {
  /** Device subjects that hold the capability, sorted. */
  readonly principals: readonly string[]
  /** Unbounded subjects (`@anyone`, `@signed-in`, `org:*`) holding it, which no one enumerates. */
  readonly unbounded: readonly string[]
  /** The cursor for the next page, when there is one. */
  readonly next?: string
}

/**
 * Who holds `cap` on `target` at `at`, expanded to device keys and paged by `after` / `limit`. Not
 * for per-write checks: it serves quorum approvers, the UI and finality committees
 * (`holders('anchor', topic:d, cut)`), whose subjects are bounded (`anchor` never goes to an
 * unbounded subject).
 */
export function holders(state: AuthorityState, cap: string, target: string, at: number, page: { readonly after?: string; readonly limit?: number } = {}): Holders {
  const candidates = new Set<string>()
  const unbounded = new Set<string>()
  const expand = (subject: string, depth: number): void => {
    const kind = subjectKind(subject)
    if (kind === 'device') candidates.add(subject)
    else if (kind === 'account') for (const d of state.devicesOf(subject.slice(5))) candidates.add(d)
    else if (kind === 'keyring') for (const d of state.keyringsOf(subject.slice(8))) candidates.add(d)
    else if (kind === 'group' && depth <= 8) for (const [m, until] of state.membersOf(subject)) { if (at <= until) expand(m, depth + 1) }
    else if (isOwnCohort(subject)) for (const [m, until] of state.inDirect(subject)) { if (at <= until) expand(m, depth) }
    else if (subject !== '' && isUnboundedSubject(subject)) unbounded.add(subject)
  }
  const circle = circleAt(target)
  if (circle !== null) for (const d of state.circleOf(circle) ?? []) candidates.add(d)
  // Whoever works for somebody has a key by its domains (`lentUntil`)
  else for (const [t] of [...ancestry(state, target), ...(targetKind(target) === 'keys' ? state.domainsOf(targetName(target)).map(d => [topicTarget(d)] as const) : [])]) {
    for (const [s, until] of state.holdersOf(cap, t)) if (at <= until) expand(s, 0)
  }
  const principals = [...candidates].filter(d => can(state, d, cap, target, at)).sort()
  const start = page.after === undefined ? 0 : principals.findIndex(p => p > page.after!)
  const from = start < 0 ? principals.length : start
  const limit = page.limit ?? principals.length
  const slice = principals.slice(from, from + limit)
  return {
    principals: slice,
    unbounded: [...unbounded].sort(),
    ...(from + limit < principals.length ? { next: slice.at(-1)! } : {}),
  }
}

export type GrantVerdict =
  | { readonly ok: true }
  | {
    readonly ok: false
    readonly code: 'AUTHORITY_MALFORMED' | 'AUTHORITY_ROLE_UNKNOWN' | 'AUTHORITY_UNAUTHORIZED' | 'AUTHORITY_ANCHOR_UNBOUNDED' | 'AUTHORITY_READ_NOT_PRIVATE'
    readonly reason: string
  }

/** The domain whose privacy decides a target's content, when it has one. */
export function domainOf(state: AuthorityFacts, target: string): string | undefined {
  const kind = targetKind(target)
  if (kind === 'topic') return state.domainOf(targetName(target))
  return undefined
}

/**
 * Whether `author` may grant (or revoke, `revoke: true`) role `role` on `target` to `subject` at
 * `at`: it holds `admit` on the target and every capability of the role there (dominance, §2.5), each
 * for as long as it gives it (`untilMs`, absent: without an end). A
 * grant also may not give `anchor` to an unbounded subject, nor only `read` below an inheritance cut
 * in a public domain (a read limit there needs encryption: "Make this private to limit who can read it").
 * Shared by the fold and by UIs that grey out impossible choices.
 */
export function checkGrant(
  state: AuthorityState,
  author: string,
  grant: { readonly subject: string; readonly role: string; readonly target: string; readonly untilMs?: number | undefined },
  at: number,
  options: { readonly revoke?: boolean; readonly lent?: boolean } = {},
): GrantVerdict {
  if (subjectKind(grant.subject) === null) return { ok: false, code: 'AUTHORITY_MALFORMED', reason: `not a subject: ${grant.subject}` }
  if (targetKind(grant.target) === null) return { ok: false, code: 'AUTHORITY_MALFORMED', reason: `not a target: ${grant.target}` }
  const caps = state.roleCaps(grant.role)
  if (caps === undefined) return { ok: false, code: 'AUTHORITY_ROLE_UNKNOWN', reason: `no role ${grant.role}` }
  // To what works for them somebody gives what they have themselves (`lent`)
  if (options.lent !== true && !can(state, author, 'admit', grant.target, at)) {
    return { ok: false, code: 'AUTHORITY_UNAUTHORIZED', reason: `granting on ${grant.target} needs admit there` }
  }
  for (const cap of caps) {
    if (!can(state, author, cap, grant.target, at)) {
      return { ok: false, code: 'AUTHORITY_UNAUTHORIZED', reason: `${options.revoke === true ? 'revoking' : 'granting'} ${grant.role} needs ${cap} on ${grant.target}` }
    }
  }
  if (options.revoke === true) return { ok: true }
  // What is lent ends with what its person has anyway (`lentUntil`)
  const short = options.lent === true ? undefined : caps.find(cap => rightUntil(state, author, cap, grant.target) < (grant.untilMs ?? NEVER))
  if (short !== undefined) return { ok: false, code: 'AUTHORITY_UNAUTHORIZED', reason: `granting ${grant.role} needs ${short} on ${grant.target} for as long as it is given` }
  if (caps.includes('anchor') && isUnboundedSubject(grant.subject)) {
    return { ok: false, code: 'AUTHORITY_ANCHOR_UNBOUNDED', reason: `anchor goes only to keys, accounts and named groups, not ${grant.subject}` }
  }
  // Only a grant that gives nothing but `read` is a read limit; a role with more (write, os.login)
  // is what a cut is for (in a public domain its read is inherited anyway)
  if (caps.length > 0 && caps.every(c => c === 'read') && ancestry(state, grant.target).some(([t]) => t !== PAGE && state.isCut(t))) {
    const domain = domainOf(state, grant.target)
    if (domain !== undefined && !state.isPrivateDomain(domain)) {
      return { ok: false, code: 'AUTHORITY_READ_NOT_PRIVATE', reason: 'Make this private to limit who can read it' }
    }
  }
  return { ok: true }
}

/** What `subject` was given and where, by itself or through a group: each capability by its target. A cut may still keep some of it back below there. */
export function givenTo(state: AuthorityState, subject: string, at: number): ReadonlyMap<string, ReadonlySet<string>> {
  const held = new Map<string, Set<string>>()
  for (const s of subjectsOf(state, subject, at)) {
    authorityCounters.lookups += 1
    for (const [cap, target, until] of state.subjectCapsOf(s === UNNAMED ? SIGNED_IN : s)) {
      if (at > until || granteeOn(s, target) === null) continue
      let caps = held.get(target)
      if (caps === undefined) held.set(target, (caps = new Set()))
      caps.add(cap)
    }
  }
  return held
}

/**
 * The first capability `subject` holds anywhere at `at` that `author` does not hold on the same
 * target, or null when the author dominates it: what revoking a device, banning a principal or
 * adding a member to a group needs (§2.5). `but`: capabilities that don't matter here. `until`: they are
 * given on until then, so the author needs each that long too, or as long as the subject has it (else `ends`).
 */
export function undominated(state: AuthorityState, author: string, subject: string, at: number, but?: ReadonlySet<string> | null, until = NOT_HELD): { readonly cap: string; readonly target: string; readonly ends?: true } | null {
  const held = givenTo(state, subject, at), less = lender(state, actsAs(state, subject)) !== undefined || state.withheld(subject) !== null
  for (const target of [...held.keys()].sort()) {
    for (const cap of [...held.get(target)!].sort()) {
      if (but?.has(cap) === true) continue
      if (!can(state, author, cap, target, at) && (!less || can(state, subject, cap, target, at))) return { cap, target }
      if (rightUntil(state, author, cap, target) < Math.min(until, rightUntil(state, subject, cap, target))) return { cap, target, ends: true }
    }
  }
  return null
}

/**
 * The non-bricking probe: whether some live principal holds `govern` on the page with no expiry (a
 * device not revoked or banned, an account not banned, a group with such a member, an audience of a log this one goes by, or an unbounded
 * set), through grants and memberships that never expire. A change that leaves none is refused
 * unless `govern` is sealed; an expiring grant cannot brick the page later either.
 */
export function governable(state: AuthorityState): boolean {
  const alive = (subject: string, depth: number): boolean => {
    const kind = subjectKind(subject)
    if (lender(state, subject) !== undefined) return false
    if (kind === 'device') return !state.isRevoked(subject) && !state.isBanned(subject)
    if (kind === 'account') return !state.isRevoked(subject) && !state.isBanned(subject)
    // Only an admitter adds keyrings: a scope none is left in governs nothing
    if (kind === 'keyring') return state.keyringsOf(subject.slice(8)).some(d => !state.isRevoked(d) && !state.isBanned(d))
    // Who is in it now another log decides, and no change here is refused for that
    const from = fromOf(subject)
    if (from !== null) return state.goesBy(from.source)
    if (kind === 'group') return depth < MAX_GROUP_DEPTH && state.membersOf(subject).some(([m, until]) => until === NEVER && alive(m, depth + 1))
    if (isOwnCohort(subject)) return state.inDirect(subject).some(([who, until]) => until === NEVER && alive(who, depth))
    return kind !== null && isUnboundedSubject(subject)
  }
  return state.holdersOf('govern', PAGE).some(([s, until]) => until === NEVER && alive(s, 0))
}

// ---------------------------------------------------------------------------------------------
// The derived relations, from a rule set's evaluation

const STRINGS = new Map<string, DatalogValue>()
/** A string as a Datalog value, interned (bounded). */
export function sv(s: string): DatalogValue {
  let v = STRINGS.get(s)
  if (v === undefined) {
    if (STRINGS.size >= 1 << 16) STRINGS.clear()
    v = vString(s)
    STRINGS.set(s, v)
  }
  return v
}

const str = (v: DatalogValue | undefined): string => (v?.kind === 'string' ? v.value : '')
const int = (v: DatalogValue | undefined): number => (v?.kind === 'int' ? Number(v.value) : -1)

/** The derived relations of an evaluated rule set (`subject_cap`, `group_closure`), looked up by index. */
export function derivedFromResult(result: Pick<ReferenceResult, 'lookup'>): DerivedAuthority {
  return {
    subjectCap: (subject, cap, target) => result.lookup('subject_cap', 4, [0, 1, 2], [sv(subject), sv(cap), sv(target)]).map(t => int(t[3])),
    subjectCapsOn: (subject, target) => result.lookup('subject_cap', 4, [0, 2], [sv(subject), sv(target)]).map(t => [str(t[1]), int(t[3])] as const),
    subjectCapsOf: subject => result.lookup('subject_cap', 4, [0], [sv(subject)]).map(t => [str(t[1]), str(t[2]), int(t[3])] as const),
    holdersOf: (cap, target) => result.lookup('subject_cap', 4, [1, 2], [sv(cap), sv(target)]).map(t => [str(t[0]), int(t[3])] as const),
    groupsOf: member => result.lookup('group_closure', 3, [0], [sv(member)]).map(t => [str(t[1]), int(t[2])] as const),
  }
}

/** The runtime's base relations for a rule set (`AUTHORITY_INPUTS`), as plain data. */
export interface AuthorityInputData {
  /** Grants to groups and other sets of people. Those to somebody count through their cohort, in `direct`. */
  readonly grants: Iterable<readonly [subject: string, role: string, target: string, until: number]>
  /** Every direct cohort the page has (`directCohort`), whoever is in it. */
  readonly direct?: Iterable<string>
  readonly roles: Iterable<{ readonly name: string; readonly caps: readonly string[] }>
  /** Memberships; only those of groups and other sets reach the rule set. */
  readonly groupMembers: Iterable<readonly [group: string, member: string, until: number]>
  readonly targetParents?: Iterable<readonly [target: string, parent: string]>
  readonly cuts?: Iterable<string>
}

/** The base facts a rule set reading `inputs` is evaluated over (only the relations it declares are built). */
export function authorityInputFacts(data: AuthorityInputData, inputs: ReadonlySet<string>): Record<string, DatalogTuple[]> {
  const facts: Record<string, DatalogTuple[]> = {}
  const put = <T>(name: string, rows: Iterable<T> | undefined, row: (r: T) => DatalogTuple): void => {
    if (inputs.has(name)) facts[name] = [...(rows ?? [])].map(row)
  }
  const direct = [...(data.direct ?? [])].map(c => [c, directGrant(c)!] as const)
  put('grant', [...data.grants, ...direct.map(([c, g]) => [c, g.role, g.target, NEVER] as const)], ([s, r, t, u]) => [sv(s), sv(r), sv(t), vInt(u)])
  if (inputs.has('role_cap')) facts['role_cap'] = [...data.roles].flatMap(r => r.caps.map(c => [sv(r.name), sv(c)]))
  put('group_member', [...data.groupMembers].filter(([, m]) => !isSomebody(m)), ([g, m, u]) => [sv(g), sv(m), vInt(u)])
  put('target_parent', data.targetParents, ([t, p]) => [sv(t), sv(p)])
  put('target_cut', data.cuts, t => [sv(t)])
  return facts
}
