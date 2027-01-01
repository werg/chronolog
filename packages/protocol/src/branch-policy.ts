/**
 * Branch read, route and write policy of `$publications` and `chronolog/source`: the one
 * implementation. The `chronolog/publications` and `chronolog/source` programs bundle this file
 * (`tools/compile-std-programs.mjs`); a blind host imports it to answer hot asset reads without
 * QuickJS. Both decide through the same `BranchAdmission` view, so they cannot drift: a host builds
 * it from the admitted records it knows (`branchAdmissionFromMembers`), a reducer from `ctx.can`
 * (`branchAdmissionOf`).
 * Import nothing here but dependency-free protocol modules: reducers bundle this file as is.
 */

export interface BranchReadPrincipal {
  readonly accountId?: string | null
  /** Its devices, by the ids of their keys. */
  readonly keys?: readonly string[]
  readonly linkId?: string | null
  readonly inviteIds?: readonly string[]
  readonly isOwner?: boolean
  readonly isAnonymous?: boolean
}

export interface BranchPolicyRead {
  readonly mode: 'all' | 'members' | 'restricted'
  readonly keys?: readonly string[]
  readonly accounts?: readonly string[]
  readonly links?: readonly string[]
  readonly groups?: readonly string[]
  readonly hidden?: boolean
}

export interface BranchPolicyWrite {
  /** `bind` (default): whoever may bind here or at the branch. `restricted`: besides them who is listed. */
  readonly mode?: 'bind' | 'restricted'
  readonly keys?: readonly string[]
  /** Whoever holds one of these words at the branch. */
  readonly words?: readonly string[]
  readonly allowOwnerAccount?: boolean
}

export interface BranchPolicyLike {
  readonly kind?: 'shared' | 'personal'
  readonly owner?: { readonly accountId?: string; readonly key?: string }
  readonly read?: BranchPolicyRead
  readonly write?: BranchPolicyWrite
}

export interface BranchStateLike {
  readonly defaultBranch?: string
  readonly branches?: Readonly<Record<string, { readonly policy?: BranchPolicyLike } | undefined>>
  readonly routes?: Readonly<Record<string, string | undefined>>
}

/** What branch policy reads of an admitted device: its account and the account's organization groups as they were attested when it joined. */
export interface BranchAdmissionMemberLike {
  readonly id: string
  /** May it bind on the page? */
  readonly binds?: boolean
  readonly accountId?: string
  readonly groups?: readonly string[]
}

/** What branch policy asks of the log's admissions. */
export interface BranchAdmission {
  /** May the device with this id bind (`can('bind', { who: id })`)? */
  binds(id: string): boolean
  /** Its admitted record, if any. */
  member(id: string): BranchAdmissionMemberLike | undefined
  /** Visits every admitted record until `visit` returns true. */
  visit(visit: (record: BranchAdmissionMemberLike) => boolean): void
}

/**
 * A `BranchAdmission` over a reducer context. A page log's reducer context offers `ctx.can` and no
 * admitted records, so a reducer knows who may bind and no more: no attested account or org group
 * (`branchAttestedAccount` answers null, `branchAttestedGroups` nothing).
 */
export function branchAdmissionOf(ctx: { can?: BranchWriteContext['can'] } | null | undefined): BranchAdmission {
  return {
    binds: id => typeof ctx?.can === 'function' && ctx.can('bind', { who: id }),
    member: () => undefined,
    visit: () => {},
  }
}

/** A `BranchAdmission` over a list of admitted records (whoever may bind is flagged on its record). */
export function branchAdmissionFromMembers(list: readonly BranchAdmissionMemberLike[]): BranchAdmission {
  const byId = new Map<string, BranchAdmissionMemberLike>()
  for (const m of list) byId.set(m.id, m)
  return {
    binds: id => byId.get(id)?.binds === true,
    member: id => byId.get(id),
    visit: visit => { for (const m of byId.values()) if (visit(m)) return },
  }
}

const own = <T>(obj: unknown, key: string): T | undefined =>
  obj !== null && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, key) ? (obj as Record<string, T>)[key] : undefined
const strings = (value: unknown): string[] => Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : []
const nonEmpty = (value: unknown): string | null => typeof value === 'string' && value.length > 0 ? value : null
const objectOr = <T>(value: unknown, fallback: T): T => value !== null && typeof value === 'object' && !Array.isArray(value) ? value as T : fallback

/** The attested account of an admitted `author`, or null. */
export function branchAttestedAccount(admission: BranchAdmission, author: string): string | null {
  return nonEmpty(admission.member(author)?.accountId)
}

/**
 * The organization groups of `principal`: those in the admitted records of its devices, or of its account.
 * A principal never names its own groups.
 */
export function branchAttestedGroups(admission: BranchAdmission, principal: BranchReadPrincipal): Set<string> {
  const held = new Set<string>()
  const keys = strings(principal.keys)
  const accountId = nonEmpty(principal.accountId)
  admission.visit(({ id, accountId: account, groups }) => {
    if (keys.includes(id) || (accountId !== null && account === accountId)) for (const g of strings(groups)) if (g) held.add(g.toLowerCase())
    return false
  })
  return held
}

/** May `principal` read `branch` (`$publications` `query({ kind: 'canRead' })`)? */
export function evaluateBranchRead(
  state: BranchStateLike,
  branch: string,
  rawPrincipal: BranchReadPrincipal,
  admission: BranchAdmission,
): { readonly allowed: boolean; readonly hidden: boolean } {
  const entry = own<{ policy?: unknown }>(state.branches, branch)
  if (!entry || typeof entry !== 'object') return { allowed: false, hidden: true }
  const policy = objectOr<BranchPolicyLike>(entry.policy, { kind: 'shared', read: { mode: 'all' } })
  const read = objectOr<BranchPolicyRead>(policy.read, { mode: 'all' })
  const hidden = read.hidden === true
  const p = objectOr<BranchReadPrincipal>(rawPrincipal, {})
  const keys = strings(p.keys)
  if (p.isOwner === true || keys.some(k => admission.binds(k))) return { allowed: true, hidden }
  if (read.mode === 'all') return { allowed: true, hidden }
  if (read.mode === 'members') return { allowed: p.isAnonymous !== true, hidden }
  const accountId = nonEmpty(p.accountId)
  const owner = objectOr<NonNullable<BranchPolicyLike['owner']> | null>(policy.owner, null)
  if (accountId !== null && (owner?.accountId === accountId || strings(read.accounts).includes(accountId))) return { allowed: true, hidden }
  const links = strings(read.links)
  if (links.length > 0) {
    const linkId = nonEmpty(p.linkId)
    if (linkId !== null && links.includes(linkId)) return { allowed: true, hidden }
    for (const inv of strings(p.inviteIds)) if (inv && links.includes('invite:' + inv)) return { allowed: true, hidden }
  }
  const readKeys = strings(read.keys)
  if (keys.some(k => owner?.key === k || readKeys.includes(k))) return { allowed: true, hidden }
  const groups = strings(read.groups)
  if (groups.length > 0) {
    const held = branchAttestedGroups(admission, p)
    if (groups.some(g => held.has(g.toLowerCase()))) return { allowed: true, hidden }
  }
  return { allowed: false, hidden }
}

export interface ResolvedBranch {
  readonly branch: string | null
  readonly defaultBranch: string
  readonly personalized: boolean
  readonly readable: readonly string[]
}

/**
 * The branch `principal` lands on (`$publications` `query({ kind: 'resolveBranch' })`). Priority:
 * `acct:<id>` → `pid:<key id>` → `invite:<inviteId>` → `link:<linkId>` → personal branch owned by
 * the account → `defaultBranch` (null when the principal may not read it).
 */
export function resolveBranchForPrincipal(
  state: BranchStateLike,
  rawPrincipal: BranchReadPrincipal,
  admission: BranchAdmission,
  availableBranches?: Iterable<string> | null,
): ResolvedBranch {
  const defaultBranch = nonEmpty(state.defaultBranch) ?? 'main'
  const branches = objectOr<NonNullable<BranchStateLike['branches']>>(state.branches, {})
  const routes = objectOr<NonNullable<BranchStateLike['routes']>>(state.routes, {})
  const p = objectOr<BranchReadPrincipal>(rawPrincipal, {})
  const avail = availableBranches ? new Set(availableBranches) : null
  const canRead = (name: string): boolean => evaluateBranchRead(state, name, p, admission).allowed
  const readable = Object.keys(branches).filter(canRead)
    .sort((a, b) => (a === defaultBranch ? -1 : b === defaultBranch ? 1 : (a < b ? -1 : a > b ? 1 : 0)))
  const tryBranch = (candidate: unknown): string | null => {
    if (typeof candidate !== 'string' || !candidate || !own(branches, candidate)) return null
    if (!canRead(candidate)) return null
    if (avail !== null && !avail.has(candidate)) return null
    return candidate
  }
  const landed = (branch: string): ResolvedBranch => ({ branch, defaultBranch, personalized: branch !== defaultBranch, readable })
  const accountId = nonEmpty(p.accountId)
  const routed = [
    ...(accountId !== null ? ['acct:' + accountId] : []),
    ...strings(p.keys).map(id => 'pid:' + id),
    ...strings(p.inviteIds).map(inv => 'invite:' + inv),
    ...(nonEmpty(p.linkId) !== null ? ['link:' + p.linkId!] : []),
  ]
  for (const route of routed) {
    const branch = tryBranch(own(routes, route))
    if (branch !== null) return landed(branch)
  }
  if (accountId !== null) {
    for (const name of Object.keys(branches).sort()) {
      const policy = own<{ policy?: BranchPolicyLike }>(branches, name)?.policy
      if (policy?.kind === 'personal' && policy.owner?.accountId === accountId) {
        const branch = tryBranch(name)
        if (branch !== null) return landed(branch)
      }
    }
  }
  if (own(branches, defaultBranch) && !canRead(defaultBranch)) return { branch: null, defaultBranch, personalized: false, readable }
  return { branch: defaultBranch, defaultBranch, personalized: false, readable }
}

/** What a branch write needs of the reducer context: who holds a word, here or at a place. */
export interface BranchWriteContext {
  can(word: string, asking?: { readonly at?: string; readonly who?: string }): boolean
}

/** Whether a branch may be written: if not, for want of which right, or by which rule of the program. */
export type BranchWriteAnswer =
  | { readonly ok: true }
  | { readonly ok: false; readonly lacks: { readonly word: string; readonly at: string }; readonly code?: undefined }
  | { readonly ok: false; readonly code: string; readonly lacks?: undefined }

/** May `author` write `branch`, which is governed by `policy`? Whether guests may be asks the program, before this. */
export function branchWriteAllowed(
  ctx: BranchWriteContext,
  admission: BranchAdmission,
  author: string,
  rawPolicy: unknown,
  branch: string,
): BranchWriteAnswer {
  const at = `branch:${branch}`
  if (ctx.can('bind', { who: author }) || ctx.can('bind', { who: author, at })) return { ok: true }
  const policy = objectOr<BranchPolicyLike | null>(rawPolicy, null)
  const write = objectOr<BranchPolicyWrite>(policy?.write, {})
  if (write.mode !== 'restricted') return { ok: false, lacks: { word: 'bind', at } }
  if (strings(write.keys).includes(author) || strings(write.words).some(word => ctx.can(word, { who: author, at }))) return { ok: true }
  const owner = objectOr<NonNullable<BranchPolicyLike['owner']> | null>(policy?.owner, null)
  if (owner?.key === author) return { ok: true }
  if (typeof owner?.accountId === 'string' && write.allowOwnerAccount !== false && branchAttestedAccount(admission, author) === owner.accountId) return { ok: true }
  return { ok: false, code: 'branch_write_forbidden' }
}
