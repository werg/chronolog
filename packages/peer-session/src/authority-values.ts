/**
 * The values that the authority's statements are made of: what is allowed as one, and the one form it is written in. The table of
 * statements (`authority-relations.ts`) and the rules (`datalog-authority.ts`) both go by these.
 */
import { REGISTRY_NAME } from './program-registry.js'
import { validTrackId } from './release-track.js'
import { accountSubject, capabilityProblem, isUnboundedSubject, PAGE, subjectKind, targetKind } from '@chronolog/authority'
import { isPrincipalId, principalOf, utf8, type PrincipalId } from '@chronolog/canonical'
import { MAX_WINDOW_MS, type GuestLimits } from '@chronolog/kernel'
import type { AuthorityAssertion, BranchPolicy, DelegationGrant, DelegationRegister, DelegationViewChanges, HistoryRetention, QuorumConfig } from './datalog-authority.js'

export const AUTHORITY_DOMAIN = 'authority' as const
/** The most topics one binding names. */
export const MAX_BIND_TOPICS = 64

const SEALABLE: ReadonlySet<string> = new Set(['bind', 'release', 'finality', 'privacy', 'uses'])
/** Whether `action` on `resource` is a seal a log may state. */
export function validSeal(action: string, resource: string): boolean {
  if (action.startsWith('registry:')) return REGISTRY_NAME.test(action.slice('registry:'.length)) && resource === AUTHORITY_DOMAIN
  if (action === 'authority_rules') return resource === AUTHORITY_DOMAIN
  if (action === 'role') return ROLE_NAME_RE.test(resource)
  if (action === 'grants') return targetKind(resource) !== null
  if (action === 'govern') return resource === PAGE
  if (action === 'track') return resource === PAGE || validTrackId(resource)
  return SEALABLE.has(action)
}
const ROLE_NAME_RE = /^[a-z][a-z0-9-]{0,31}$/u

/** Largest binding `config`, in canonical JSON bytes. */
const MAX_BIND_CONFIG_BYTES = 64 * 1024

/** A binding config is plain JSON (no bytes, no non-finite or unsafe numbers), at most 32 deep and `MAX_BIND_CONFIG_BYTES`. */
export function isBindConfig(value: unknown): boolean {
  const plain = (v: unknown, depth: number): boolean => {
    if (depth > 32) return false
    if (v === null || typeof v === 'string' || typeof v === 'boolean') return true
    if (typeof v === 'number') return Number.isFinite(v) && (!Number.isInteger(v) || Number.isSafeInteger(v))
    if (Array.isArray(v)) return v.every(x => plain(x, depth + 1))
    if (typeof v !== 'object' || Object.getPrototypeOf(v) !== Object.prototype && Object.getPrototypeOf(v) !== null) return false
    return Object.values(v).every(x => plain(x, depth + 1))
  }
  if (!plain(value, 0)) return false
  return utf8(JSON.stringify(value)).byteLength <= MAX_BIND_CONFIG_BYTES
}

export const isStringRecord = (v: unknown): v is Record<string, string> =>
  v !== null && typeof v === 'object' && !Array.isArray(v) && Object.values(v).every(x => typeof x === 'string')

export const DEFAULT_GUEST_LIMITS: GuestLimits = Object.freeze({
  windowMs: 60_000,
  perKey: 30,
  perAccount: 60,
  perDomain: 600,
  maxEntryBytes: 64 * 1024,
  perNewKey: 5,
  newKeyMs: 0,
})

/** A `history_retention` register in canonical form, or null when malformed. */
export function parseHistoryRetention(raw: unknown): HistoryRetention | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const v = raw as Record<string, unknown>
  if (Object.keys(v).some(k => k !== 'keep' && k !== 'minAgeMs' && k !== 'minEntries')) return null
  if (v.keep !== 'all' && v.keep !== 'auto') return null
  if (v.minAgeMs !== undefined && (!isInt(v.minAgeMs) || v.minAgeMs < 86_400_000 || v.minAgeMs > 3650 * 86_400_000)) return null
  if (v.minEntries !== undefined && (!isInt(v.minEntries) || v.minEntries < 1_000)) return null
  if (v.keep === 'all') return { keep: 'all' }
  return { keep: 'auto', ...(v.minAgeMs !== undefined ? { minAgeMs: v.minAgeMs } : {}), ...(v.minEntries !== undefined ? { minEntries: v.minEntries } : {}) }
}

/** Organization groups one attestation names at most, and the longest group name. */
export const MAX_ATTESTED_GROUPS = 64
const ORG_GROUP = /^[a-z][a-z0-9-]*:[^\s\0,]{1,200}$/u
/** Org groups are `<kind>:<name>`, sorted and distinct, so the same set always signs the same. */
export function validOrgGroups(groups: readonly string[]): boolean {
  return groups.length <= MAX_ATTESTED_GROUPS && groups.every((g, i) => ORG_GROUP.test(g) && (i === 0 || groups[i - 1]! < g))
}
/** `groups` sorted and distinct, as an attestation carries them. */
export function canonicalOrgGroups(groups: readonly string[]): string[] {
  return [...new Set(groups)].sort()
}

/** The longest display name, in UTF-16 code units. */
const MAX_DISPLAY_NAME = 64
/** A display name: 1 to `MAX_DISPLAY_NAME` characters, not only spaces, no control characters. */
export function validDisplayName(name: string): boolean {
  // eslint-disable-next-line no-control-regex
  return name.length > 0 && name.length <= MAX_DISPLAY_NAME && name.trim().length > 0 && !/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/u.test(name)
}

/** The largest quorum threshold, and the most assertions one proposal carries. */
const MAX_QUORUM_THRESHOLD = 64

/** Assertions a device makes for itself, or that carry what a proposal cannot (lockboxes): never proposed. */
const NOT_PROPOSABLE: ReadonlySet<string> = new Set([
  'join', 'open_join', 'redeem', 'wrap_key', 'group_epoch', 'group_pseudonyms', 'circle',
  'propose', 'endorse', 'withdraw_proposal',
  'recovery_request', 'recovery_number', 'recovery_share', 'recover', 'display_name', 'seat_secret', 'refresh', 'present', 'opens', 'signers_ask', 'signers_say',
])
/** Whether `a` may be part of a proposal. */
export function isProposable(a: AuthorityAssertion): boolean {
  return !NOT_PROPOSABLE.has(a.relation)
}

/** Whoever redeems an invitation, and every organization: words of `QuorumConfig.gated` alone, to which nothing is granted. */
export const INVITED = '@invite', EVERY_ORG = 'org:*'
/** Whether a word of `gated` names people, and no capability. */
export const isGatedSubject = (word: string): boolean => word === INVITED || word === EVERY_ORG || isUnboundedSubject(word)
export const gatedCaps = (quorum: QuorumConfig): readonly string[] => quorum.gated.filter(word => !isGatedSubject(word))

/** A quorum in canonical form (what is gated sorted and distinct), or null when malformed. */
export function parseQuorum(raw: unknown): QuorumConfig | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const v = raw as Record<string, unknown>
  if (Object.keys(v).some(k => k !== 'threshold' && k !== 'approvers' && k !== 'gated')) return null
  const { approvers, threshold } = v
  if (typeof approvers !== 'string') return null
  // The signers have a number of their own
  if (approvers === 'signers' ? threshold !== undefined : !isInt(threshold) || threshold < 1 || threshold > MAX_QUORUM_THRESHOLD) return null
  if (approvers !== 'signers' && (approvers.startsWith('holders:') ? capabilityProblem(approvers.slice(8)) !== null : subjectKind(approvers) === null)) return null
  const gated = sortedStrings(v.gated ?? ['govern'], x => isGatedSubject(x) || (x.length <= 64 && capabilityProblem(x) === null))
  if (gated === null || gated.length === 0) return null
  return { gated, ...(threshold !== undefined ? { threshold: threshold as number } : {}), approvers }
}

/** Guest limits in canonical form (known fields, in range, sorted), or null when malformed. */
export function parseGuestLimits(raw: unknown): Partial<GuestLimits> | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const out: Record<string, number> = {}
  for (const [k, value] of Object.entries(raw as Record<string, unknown>)) {
    if (!(Object.hasOwn(DEFAULT_GUEST_LIMITS, k)) || !isInt(value) || value < 0) return null
    if (k === 'windowMs' && (value < 1_000 || value > MAX_WINDOW_MS)) return null
    if (k === 'maxEntryBytes' && value > 4 * 1024 * 1024) return null
    out[k] = value
  }
  // A key's row stays for `2 * newKeyMs`: at most twenty windows, so a state carries few
  if ((out.newKeyMs ?? DEFAULT_GUEST_LIMITS.newKeyMs) > 10 * (out.windowMs ?? DEFAULT_GUEST_LIMITS.windowMs)) return null
  return Object.fromEntries(Object.entries(out).sort(([a], [b]) => (a < b ? -1 : 1)))
}

const isInt = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v)
const isRoleName = (v: unknown): v is string => typeof v === 'string' && ROLE_NAME_RE.test(v)
/** A keyring's scope: what it is kept for (`recovery`, `invite:<id>`), up to 128 characters. */
const KEYRING_SCOPE_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/u
export const isKeyringScope = (v: unknown): v is string => typeof v === 'string' && KEYRING_SCOPE_RE.test(v)

/** Entries one delegation view holds at most, and changes one import stages at most: a memory bound. */
export const MAX_DELEGATION_GRANTS = 100_000

/** A `delegate` rule in canonical form (map keys sorted), or null when malformed. */
export function parseDelegation(raw: unknown): DelegationRegister | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const v = raw as Record<string, unknown>
  if (Object.keys(v).some(k => k !== 'map' && k !== 'max' && k !== 'maxStalenessMs')) return null
  if (!isRoleName(v.max)) return null
  if (v.map === null || typeof v.map !== 'object' || Array.isArray(v.map)) return null
  const entries = Object.entries(v.map as Record<string, unknown>)
  if (entries.length === 0 || entries.length > 64 || !entries.every(([k, r]) => isRoleName(k) && isRoleName(r))) return null
  const map = Object.fromEntries(entries.sort(([a], [b]) => (a < b ? -1 : 1))) as Record<string, string>
  if (v.maxStalenessMs !== undefined && (!isInt(v.maxStalenessMs) || v.maxStalenessMs < 1)) return null
  return { map, max: v.max, ...(v.maxStalenessMs !== undefined ? { maxStalenessMs: v.maxStalenessMs } : {}) }
}

export function canonicalDelegation(d: DelegationRegister): DelegationRegister {
  const parsed = parseDelegation(d)
  if (parsed === null) throw new Error('AUTHORITY_MALFORMED: invalid delegation')
  return parsed
}

/** A grant's view key: `acct:<id>`, or `pid:<key id>`. */
export function delegationGrantKey(g: DelegationGrant): string {
  return g.accountId !== undefined ? accountSubject(g.accountId) : deviceSubjectOf(g.deviceHex)
}

const KEY_OR_ID = /^(?:[0-9a-f]{64}|[0-9a-f]{3904})$/u
export const validGrant = (g: DelegationGrant): boolean =>
  typeof g === 'object' && g !== null && isRoleName(g.role) &&
  (g.accountId !== undefined
    ? g.deviceHex === undefined && typeof g.accountId === 'string' && g.accountId.length > 0 && g.accountId.length <= 256
    : typeof g.deviceHex === 'string' && KEY_OR_ID.test(g.deviceHex)) &&
  (g.expiresAtMs === undefined || (isInt(g.expiresAtMs) && g.expiresAtMs >= 0))

/** The grant that a view has under `key` (`delegationGrantKey`). */
export const grantOf = (key: string, role: string, expiresAtMs: number | undefined): DelegationGrant => ({
  ...(key.startsWith('acct:') ? { accountId: key.slice(5) } : { deviceHex: principalOfSubject(key) }),
  role,
  ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
})

/** Grants sorted by key, checked: distinct, well formed, at most `MAX_DELEGATION_GRANTS`. Throws otherwise. */
export function canonicalGrants(grants: readonly DelegationGrant[]): DelegationGrant[] {
  if (grants.length > MAX_DELEGATION_GRANTS) throw new Error(`AUTHORITY_MALFORMED: a delegation view holds at most ${MAX_DELEGATION_GRANTS} entries`)
  const keyed = grants.map(g => {
    if (!validGrant(g)) throw new Error('AUTHORITY_MALFORMED: a delegation grant names an account or a device key, and a role name')
    return [delegationGrantKey(g), g] as const
  }).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return keyed.map(([key, g], i) => {
    if (i > 0 && keyed[i - 1]![0] === key) throw new Error('AUTHORITY_MALFORMED: a delegation view lists each account and device once')
    return grantOf(key, g.role, g.expiresAtMs)
  })
}

const validGrantKey = (key: unknown): key is string =>
  typeof key === 'string' && (key.startsWith('acct:') || key.startsWith('pid:')) && validGrant(grantOf(key, 'reader', undefined))

/** `changes` sorted by key and checked (see `DelegationViewChanges`). Throws otherwise. */
export function canonicalChanges(changes: DelegationViewChanges): DelegationViewChanges {
  if (typeof changes !== 'object' || changes === null || !Array.isArray(changes.set) || !Array.isArray(changes.removed)) {
    throw new Error('AUTHORITY_MALFORMED: delegation view changes are { set, removed }')
  }
  if (changes.set.length + changes.removed.length > MAX_DELEGATION_GRANTS) throw new Error(`AUTHORITY_MALFORMED: an import changes at most ${MAX_DELEGATION_GRANTS} entries`)
  const set = canonicalGrants(changes.set)
  const removed: string[] = [...(changes.removed as readonly string[])].sort()
  const setKeys = new Set(set.map(delegationGrantKey))
  removed.forEach((key, i) => {
    if (!validGrantKey(key)) throw new Error('AUTHORITY_MALFORMED: a removed delegation key names an account or a device key')
    if ((i > 0 && removed[i - 1] === key) || setKeys.has(key)) throw new Error('AUTHORITY_MALFORMED: a delegation view change names each key once')
  })
  return { set, removed, ...(changes.partial === true ? { partial: true as const } : {}) }
}

/** Entries one list of a branch policy or quorum holds at most. */
const MAX_POLICY_ENTRIES = 64
const sortedStrings = (v: unknown, valid: (x: string) => boolean = () => true, maxLength = 256): string[] | null =>
  Array.isArray(v) && v.length <= MAX_POLICY_ENTRIES && v.every(x => typeof x === 'string' && x.length > 0 && x.length <= maxLength && valid(x))
    ? [...new Set(v as string[])].sort()
    : null

/** `policy` with everybody it names by a key named by the key's id. */
export const policyByIds = (policy: BranchPolicy): BranchPolicy => ({
  ...policy, read: { ...policy.read, ...(policy.read.keys !== undefined ? { keys: policy.read.keys.map(principalOf) } : {}) },
  ...(policy.owner?.key !== undefined ? { owner: { ...policy.owner, key: principalOf(policy.owner.key) } } : {}),
})

/** A branch policy in canonical form (people by the ids of their keys, sorted, deduplicated, empty fields left out), or null when malformed. */
export function parseBranchPolicy(raw: unknown): BranchPolicy | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const v = raw as Record<string, unknown>
  if (Object.keys(v).some(k => !['kind', 'owner', 'read'].includes(k))) return null
  const read = v.read
  if (read === null || typeof read !== 'object' || Array.isArray(read)) return null
  const r = read as Record<string, unknown>
  if (Object.keys(r).some(k => !['mode', 'accounts', 'keys', 'links', 'groups', 'hidden'].includes(k))) return null
  if (r.mode !== 'all' && r.mode !== 'members' && r.mode !== 'restricted') return null
  const outRead: Record<string, unknown> = { mode: r.mode }
  for (const key of ['accounts', 'keys', 'links', 'groups'] as const) {
    if (r[key] === undefined) continue
    const list = sortedStrings(r[key])
    if (list === null || (key === 'keys' && !list.every(isPrincipalId))) return null
    if (list.length > 0) outRead[key] = list
  }
  if (r.hidden !== undefined) {
    if (typeof r.hidden !== 'boolean') return null
    if (r.hidden) outRead.hidden = true
  }
  const out: { -readonly [K in keyof BranchPolicy]: BranchPolicy[K] } = { read: outRead as unknown as BranchPolicy['read'] }
  if (v.kind !== undefined) {
    if (v.kind !== 'shared' && v.kind !== 'personal') return null
    if (v.kind === 'personal') out.kind = 'personal'
  }
  if (v.owner !== undefined) {
    const o = v.owner
    if (o === null || typeof o !== 'object' || Array.isArray(o)) return null
    const owner = o as Record<string, unknown>
    if (Object.keys(owner).some(k => k !== 'accountId' && k !== 'key')) return null
    const ownerOut: { accountId?: string; key?: string } = {}
    for (const key of ['accountId', 'key'] as const) {
      const value = owner[key]
      if (value === undefined) continue
      if (typeof value !== 'string' || value.length === 0 || value.length > 256 || (key === 'key' && !isPrincipalId(value))) return null
      ownerOut[key] = value
    }
    if (Object.keys(ownerOut).length > 0) out.owner = ownerOut
  }
  if (out.kind === 'personal' && out.owner === undefined) return null
  return out
}

/** The subject a device key acts as, from the key or its id: `pid:<id>`. */
export const deviceSubjectOf = (keyOrId: string): string => `pid:${principalOf(keyOrId)}`
/** The key's id in a device subject. */
export const principalOfSubject = (device: string): PrincipalId => device.slice(4) as PrincipalId
