/**
 * Branch read, route and write policy of `$publications` and `chronolog/source`: the one
 * implementation. The `chronolog/publications` and `chronolog/source` programs bundle this file
 * (`tools/compile-std-programs.mjs`); a blind host imports it to answer hot asset reads without
 * QuickJS. Both see the same `BranchAdmission` view of `$admission`, so they cannot drift.
 * Import nothing here but dependency-free protocol modules: reducers bundle this file as is.
 */
import { keyedMapGet, keyedMapVisit, type KeyedMap } from './keyed-map.js'
import { SIGNING_PUBLIC_KEY_HEX } from './standard-constants.js'

export interface BranchReadPrincipal {
  readonly accountId?: string | null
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
  readonly mode?: 'admins' | 'publishers' | 'restricted'
  readonly keys?: readonly string[]
  readonly scopes?: readonly string[]
  readonly allowOwnerAccount?: boolean
}

export interface BranchPolicyLike {
  readonly kind?: 'shared' | 'personal'
  readonly owner?: { readonly accountId?: string; readonly publicKey?: string }
  readonly read?: BranchPolicyRead
  readonly write?: BranchPolicyWrite
}

export interface BranchStateLike {
  readonly defaultBranch?: string
  readonly branches?: Readonly<Record<string, { readonly policy?: BranchPolicyLike } | undefined>>
  readonly routes?: Readonly<Record<string, string | undefined>>
}

/** The parts of an `$admission` member record branch policy reads. */
export interface BranchAdmissionMemberLike {
  readonly publicKey: string
  readonly administrator?: boolean
  readonly attested?: {
    readonly accountId?: string
    readonly attestation?: { readonly payload?: { readonly publicKey?: string; readonly groups?: readonly unknown[] } }
  }
}

/** What branch policy asks of `$admission`. */
export interface BranchAdmission {
  /** May `key` administer the log (`can('administrator', key)`)? */
  isAdministrator(key: string): boolean
  /** The admitted record of `key`, if any. */
  member(key: string): BranchAdmissionMemberLike | undefined
  /** Visits every admitted `[key, record]` until `visit` returns true. */
  visit(visit: (record: BranchAdmissionMemberLike, key: string) => boolean): void
}

/** A `BranchAdmission` over a reducer context (`ctx.can`, `ctx.topic('$admission').members`). */
export function branchAdmissionOf(ctx: { can?(role: string, key: string): boolean; topic?(name: string): unknown } | null | undefined): BranchAdmission {
  let members: KeyedMap<BranchAdmissionMemberLike> | null | undefined
  const map = (): KeyedMap<BranchAdmissionMemberLike> | null => {
    if (members === undefined) {
      const admission = typeof ctx?.topic === 'function' ? ctx.topic('$admission') as { members?: unknown } | null : null
      const m = admission !== null && typeof admission === 'object' ? admission.members : null
      members = m !== null && typeof m === 'object' && !Array.isArray(m) ? m as KeyedMap<BranchAdmissionMemberLike> : null
    }
    return members
  }
  return {
    isAdministrator: key => typeof ctx?.can === 'function' && ctx.can('administrator', key),
    member: key => keyedMapGet(map(), key),
    visit: visit => { keyedMapVisit(map(), visit) },
  }
}

/** A `BranchAdmission` over a list of admitted records (an administrator is flagged on its record). */
export function branchAdmissionFromMembers(list: readonly BranchAdmissionMemberLike[]): BranchAdmission {
  const byKey = new Map<string, BranchAdmissionMemberLike>()
  for (const m of list) byKey.set(m.publicKey, m)
  return {
    isAdministrator: key => byKey.get(key)?.administrator === true,
    member: key => byKey.get(key),
    visit: visit => { for (const [key, m] of byKey) if (visit(m, key)) return },
  }
}

const own = <T>(obj: unknown, key: string): T | undefined =>
  obj !== null && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, key) ? (obj as Record<string, T>)[key] : undefined
const strings = (value: unknown): string[] => Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : []
const nonEmpty = (value: unknown): string | null => typeof value === 'string' && value.length > 0 ? value : null
const objectOr = <T>(value: unknown, fallback: T): T => value !== null && typeof value === 'object' && !Array.isArray(value) ? value as T : fallback

/** The attested account of an admitted `author`, or null. */
export function branchAttestedAccount(admission: BranchAdmission, author: string): string | null {
  if (typeof author !== 'string' || !SIGNING_PUBLIC_KEY_HEX.test(author)) return null
  const accountId = admission.member(author)?.attested?.accountId
  return typeof accountId === 'string' ? accountId : null
}

/**
 * The org groups the host attested for `principal`: `attested.attestation.payload.groups` of the
 * `$admission` records of its admitted keys (or of its account), which admission verified against
 * the host key when it recorded them. A principal never names its own groups.
 */
export function branchAttestedGroups(admission: BranchAdmission, principal: BranchReadPrincipal): Set<string> {
  const held = new Set<string>()
  const keys = strings(principal.keys)
  const accountId = nonEmpty(principal.accountId)
  admission.visit((record, key) => {
    if (!SIGNING_PUBLIC_KEY_HEX.test(key) || record === null || typeof record !== 'object') return false
    const attested = record.attested
    const payload = attested?.attestation?.payload
    if (!payload || !Array.isArray(payload.groups) || payload.publicKey !== key) return false
    if (keys.includes(key) || (accountId !== null && attested?.accountId === accountId)) {
      for (const g of payload.groups) if (typeof g === 'string' && g) held.add(g.toLowerCase())
    }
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
  if (p.isOwner === true || keys.some(k => admission.isAdministrator(k))) return { allowed: true, hidden }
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
  if (keys.some(k => owner?.publicKey === k || readKeys.includes(k))) return { allowed: true, hidden }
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
 * `account:<id>` → `pk:<hex>` → `invite:<inviteId>` → `link:<linkId>` → personal branch owned by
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
    ...(accountId !== null ? ['account:' + accountId] : []),
    ...strings(p.keys).map(pk => 'pk:' + pk),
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

/** What a branch write needs of the reducer context. */
export interface BranchWriteContext {
  can(role: string, key: string): boolean
}

/** May `author` write a branch governed by `policy`? */
export function branchWriteAllowed(
  ctx: BranchWriteContext,
  admission: BranchAdmission,
  author: string,
  rawPolicy: unknown,
  isPublisher: (author: string) => boolean,
): { readonly ok: true } | { readonly ok: false; readonly code: string } {
  if (ctx.can('administrator', author)) return { ok: true }
  const policy = objectOr<BranchPolicyLike | null>(rawPolicy, null)
  const write = objectOr<BranchPolicyWrite>(policy?.write, { mode: 'publishers' })
  if (write.mode === 'admins') return { ok: false, code: 'admin_required' }
  if (write.mode !== 'restricted') return isPublisher(author) ? { ok: true } : { ok: false, code: 'publisher_required' }
  if (!ctx.can('writer', author)) return { ok: false, code: 'branch_write_forbidden' }
  if (strings(write.keys).includes(author)) return { ok: true }
  for (const s of strings(write.scopes)) if (ctx.can(s.startsWith('scope:') ? s : 'scope:' + s, author)) return { ok: true }
  const owner = objectOr<NonNullable<BranchPolicyLike['owner']> | null>(policy?.owner, null)
  if (owner?.publicKey === author) return { ok: true }
  if (typeof owner?.accountId === 'string' && write.allowOwnerAccount !== false && branchAttestedAccount(admission, author) === owner.accountId) return { ok: true }
  return { ok: false, code: 'branch_write_forbidden' }
}
