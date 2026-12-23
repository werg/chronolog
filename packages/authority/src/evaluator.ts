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
import {
  ANYONE,
  MAX_GROUP_DEPTH,
  NEVER,
  PAGE,
  SIGNED_IN,
  accountSubject,
  isUnboundedSubject,
  keyringSubject,
  orgSubject,
  subjectKind,
  targetKind,
  targetName,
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
  /** The scope a device subject is a keyring for (`admit` with `keyringScope`), if it is one. */
  keyringScopeOf(device: string): string | undefined
  /** The device subjects that are keyrings for `scope`. */
  keyringsOf(scope: string): readonly string[]
  /** `[org subject, until]` of the organization groups a device's join attestation named. */
  attestedGroupsOf(device: string): readonly Until[]
  /** `[member, until]` of a group's direct members. */
  membersOf(group: string): readonly Until[]
  isRevoked(device: string): boolean
  isBanned(subject: string): boolean
  /** The domain a topic is in (undefined: the page holds it directly). */
  domainOfTopic(topic: string): string | undefined
  /** Whether `target_policy(target, { inherit: false })` cuts inheritance below `target`. */
  isCut(target: string): boolean
  /** A role's capabilities, or undefined when the page defines no such role. */
  roleCaps(role: string): readonly string[] | undefined
  /** Whether a domain's content is encrypted to a key group (`DomainPrivacy.content` `{group}`). */
  isPrivateDomain(domain: string): boolean
  /** The grants of `subject` on `target` (`[role, until]`), for `explain`. */
  grantsOf?(subject: string, target: string): readonly Until[]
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
 * Everything `principal` acts as at `at`: itself, its account, the organization groups its join
 * named, `@signed-in` once it acts for an account, `keyring:<scope>` when it is a keyring,
 * `@anyone`, and every group any of those is in (closed over nesting). A revoked device, or a banned device or account, acts as nothing.
 */
export function subjectsOf(state: AuthorityState, principal: string, at: number): readonly string[] {
  const kind = subjectKind(principal)
  if (kind === null) return []
  const base = [principal]
  if (kind === 'device') {
    if (state.isRevoked(principal) || state.isBanned(principal)) return []
    const account = state.accountOf(principal)
    if (account !== undefined) {
      const acct = accountSubject(account)
      if (state.isBanned(acct)) return []
      base.push(acct, SIGNED_IN)
      for (const [org] of state.attestedGroupsOf(principal).filter(live(at))) base.push(org)
    }
    // A keyring acts for no account, only as the page's keyrings of its scope
    const scope = state.keyringScopeOf(principal)
    if (scope !== undefined) base.push(keyringSubject(scope))
  } else if (kind === 'account') {
    if (state.isBanned(principal)) return []
    base.push(SIGNED_IN)
  }
  if (kind !== 'group' && principal !== ANYONE) base.push(ANYONE)
  const out = new Set(base)
  for (const s of base) for (const [g] of state.groupsOf(s).filter(live(at))) out.add(g)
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
  for (let t: string | null = target; t !== null; t = targetParent(t, topic => state.domainOfTopic(topic))) {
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

/**
 * Whether the page names `account` (`acct:<id>`): a grant on the page itself gives it a role. Then it has that role there and not what every
 * signed-in account has there as well (`@signed-in`). It goes by the grant, also past its end: whoever was let in until Friday is not a mere
 * visitor from Saturday on. What `@signed-in` is granted below the page (a topic, a domain) is for every account.
 */
export function namedOnPage(state: AuthorityState, account: string): boolean {
  authorityCounters.lookups += 1
  return (state.grantsOf?.(account, PAGE) ?? state.subjectCapsOn(account, PAGE)).length > 0
}

/** Whether `subject`'s grants on `target` count for someone acting as `subjects`: all do, but `@signed-in`'s on the page, for an account the page names. */
function counts(state: AuthorityState, subjects: readonly string[], subject: string, target: string): boolean {
  if (subject !== SIGNED_IN || target !== PAGE) return true
  const account = subjects.find(s => subjectKind(s) === 'account')
  return account === undefined || !namedOnPage(state, account)
}

function holdsOn(state: AuthorityState, subjects: readonly string[], cap: string, target: string, at: number): string | null {
  for (const s of subjects) {
    authorityCounters.lookups += 1
    if (state.subjectCap(s, cap, target).some(u => at <= u) && counts(state, subjects, s, target)) return s
  }
  return null
}

/**
 * Whether `principal` holds `cap` on `target` at authority time `at`: some subject it acts as holds
 * it on the target or an ancestor. Below an inheritance cut, grants above it give non-read
 * capabilities only to principals holding `govern` on the page; below a cut on a key group or in a
 * private domain, `read` too.
 */
export function can(state: AuthorityState, principal: string, cap: string, target: string, at: number): boolean {
  return explainPath(state, principal, cap, target, at) !== null
}

function explainPath(state: AuthorityState, principal: string, cap: string, target: string, at: number): { readonly subject: string; readonly target: string } | null {
  if (targetKind(target) === null) return null
  const subjects = subjectsOf(state, principal, at)
  if (subjects.length === 0) return null
  let governs: boolean | undefined
  for (const [t, aboveCut, aboveReadCut] of ancestry(state, target)) {
    if (limited(cap, aboveCut, aboveReadCut)) {
      governs ??= holdsOn(state, subjects, 'govern', PAGE, at) !== null
      if (!governs) continue
    }
    const s = holdsOn(state, subjects, cap, t, at)
    if (s !== null) return { subject: s, target: t }
  }
  return null
}

/** Every capability `principal` holds on `target` at `at`, sorted. Bounded: for the UI, Unix groups and snapshots. */
export function capsOf(state: AuthorityState, principal: string, target: string, at: number): readonly string[] {
  if (targetKind(target) === null) return []
  const subjects = subjectsOf(state, principal, at)
  if (subjects.length === 0) return []
  const caps = new Set<string>()
  let governs: boolean | undefined
  for (const [t, aboveCut, aboveReadCut] of ancestry(state, target)) {
    if (aboveCut) governs ??= holdsOn(state, subjects, 'govern', PAGE, at) !== null
    for (const s of subjects) {
      authorityCounters.lookups += 1
      const held = state.subjectCapsOn(s, t)
      if (held.length === 0 || !counts(state, subjects, s, t)) continue
      for (const [cap, until] of held) {
        if (at > until) continue
        if (limited(cap, aboveCut, aboveReadCut) && governs !== true) continue
        caps.add(cap)
      }
    }
  }
  return [...caps].sort()
}

export interface Explanation {
  /** The subject the principal acts as that holds the capability (itself, its account, a group, ...). */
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
  const grants = (state.grantsOf?.(path.subject, path.target) ?? [])
    .filter(([role, until]) => at <= until && (state.roleCaps(role)?.includes(cap) ?? false))
  return { ...path, grants }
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
 * (`holders('anchor', domain:d, cut)`), whose subjects are bounded (`anchor` never goes to an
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
    else if (subject !== '' && isUnboundedSubject(subject)) unbounded.add(subject)
  }
  for (const [t] of ancestry(state, target)) {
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
function domainOf(state: AuthorityFacts, target: string): string | undefined {
  const kind = targetKind(target)
  if (kind === 'domain') return targetName(target)
  if (kind === 'topic') return state.domainOfTopic(targetName(target))
  return undefined
}

/**
 * Whether `author` may grant (or revoke, `revoke: true`) role `role` on `target` to `subject` at
 * `at`: it holds `admit` on the target and every capability of the role there (dominance, §2.5). A
 * grant also may not give `anchor` to an unbounded subject, nor only `read` below an inheritance cut
 * in a public domain (a read limit there needs encryption: "Make this private to limit who can read it").
 * Shared by the fold and by UIs that grey out impossible choices.
 */
export function checkGrant(
  state: AuthorityState,
  author: string,
  grant: { readonly subject: string; readonly role: string; readonly target: string },
  at: number,
  options: { readonly revoke?: boolean } = {},
): GrantVerdict {
  if (subjectKind(grant.subject) === null) return { ok: false, code: 'AUTHORITY_MALFORMED', reason: `not a subject: ${grant.subject}` }
  if (targetKind(grant.target) === null) return { ok: false, code: 'AUTHORITY_MALFORMED', reason: `not a target: ${grant.target}` }
  const caps = state.roleCaps(grant.role)
  if (caps === undefined) return { ok: false, code: 'AUTHORITY_ROLE_UNKNOWN', reason: `no role ${grant.role}` }
  if (!can(state, author, 'admit', grant.target, at)) {
    return { ok: false, code: 'AUTHORITY_UNAUTHORIZED', reason: `granting on ${grant.target} needs admit there` }
  }
  for (const cap of caps) {
    if (!can(state, author, cap, grant.target, at)) {
      return { ok: false, code: 'AUTHORITY_UNAUTHORIZED', reason: `${options.revoke === true ? 'revoking' : 'granting'} ${grant.role} needs ${cap} on ${grant.target}` }
    }
  }
  if (options.revoke === true) return { ok: true }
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

/**
 * The first capability `subject` holds anywhere at `at` that `author` does not hold on the same
 * target, or null when the author dominates it: what revoking a device, banning a principal or
 * adding a member to a group needs (§2.5).
 */
export function undominated(state: AuthorityState, author: string, subject: string, at: number): { readonly cap: string; readonly target: string } | null {
  const held = new Map<string, Set<string>>()
  const subjects = subjectsOf(state, subject, at)
  for (const s of subjects) {
    authorityCounters.lookups += 1
    for (const [cap, target, until] of state.subjectCapsOf(s)) {
      if (at > until || !counts(state, subjects, s, target)) continue
      let caps = held.get(target)
      if (caps === undefined) held.set(target, (caps = new Set()))
      caps.add(cap)
    }
  }
  for (const target of [...held.keys()].sort()) {
    for (const cap of [...held.get(target)!].sort()) {
      if (!can(state, author, cap, target, at)) return { cap, target }
    }
  }
  return null
}

/**
 * The non-bricking probe: whether some live principal holds `govern` on the page with no expiry (a
 * device not revoked or banned, an account not banned, a group with such a member, or an unbounded
 * set), through grants and memberships that never expire. A change that leaves none is refused
 * unless `govern` is sealed; an expiring grant cannot brick the page later either.
 */
export function governable(state: AuthorityState): boolean {
  const alive = (subject: string, depth: number): boolean => {
    const kind = subjectKind(subject)
    if (kind === 'device') return !state.isRevoked(subject) && !state.isBanned(subject)
    if (kind === 'account') return !state.isBanned(subject)
    // Only an admitter adds keyrings: a scope none is left in governs nothing
    if (kind === 'keyring') return state.keyringsOf(subject.slice(8)).some(d => !state.isRevoked(d) && !state.isBanned(d))
    if (kind === 'group') return depth < MAX_GROUP_DEPTH && state.membersOf(subject).some(([m, until]) => until === NEVER && alive(m, depth + 1))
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
  readonly grants: Iterable<readonly [subject: string, role: string, target: string, until: number]>
  readonly roles: Iterable<{ readonly name: string; readonly caps: readonly string[] }>
  readonly groupMembers: Iterable<readonly [group: string, member: string, until: number]>
  readonly actsAs?: Iterable<readonly [device: string, account: string]>
  readonly revoked?: Iterable<string>
  readonly banned?: Iterable<string>
  readonly targetParents?: Iterable<readonly [target: string, parent: string]>
  readonly cuts?: Iterable<string>
  readonly attestedGroups?: Iterable<readonly [device: string, org: string, until: number]>
}

/** The base facts a rule set reading `inputs` is evaluated over (only the relations it declares are built). */
export function authorityInputFacts(data: AuthorityInputData, inputs: ReadonlySet<string>): Record<string, DatalogTuple[]> {
  const facts: Record<string, DatalogTuple[]> = {}
  const put = <T>(name: string, rows: Iterable<T> | undefined, row: (r: T) => DatalogTuple): void => {
    if (inputs.has(name)) facts[name] = [...(rows ?? [])].map(row)
  }
  put('grant', data.grants, ([s, r, t, u]) => [sv(s), sv(r), sv(t), vInt(u)])
  if (inputs.has('role_cap')) facts['role_cap'] = [...data.roles].flatMap(r => r.caps.map(c => [sv(r.name), sv(c)]))
  put('group_member', data.groupMembers, ([g, m, u]) => [sv(g), sv(m), vInt(u)])
  put('acts_as', data.actsAs, ([d, a]) => [sv(d), sv(accountSubject(a))])
  put('revoked', data.revoked, d => [sv(d)])
  put('banned', data.banned, s => [sv(s)])
  put('target_parent', data.targetParents, ([t, p]) => [sv(t), sv(p)])
  put('target_cut', data.cuts, t => [sv(t)])
  put('attested_group', data.attestedGroups, ([d, g, u]) => [sv(d), sv(orgSubject(g)), vInt(u)])
  return facts
}
