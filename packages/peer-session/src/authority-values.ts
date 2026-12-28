/**
 * The values that the authority's statements are made of: what is allowed as one, and the one form it is written in. The table of
 * statements (`authority-relations.ts`) and the rules (`datalog-authority.ts`) both go by these.
 */
import { REGISTRY_NAME } from './program-registry.js'
import { areSignerChanges, capabilityProblem, isUnboundedSubject, PAGE, readRules, subjectKind, targetKind } from '@chronolog/authority'
import { AUTHORITY_DOMAIN, isPrincipalId, principalOf, utf8, type PrincipalId } from '@chronolog/canonical'
import type { AuthorityAssertion, BranchPolicy, HistoryRetention, QuorumConfig } from './datalog-authority.js'
import { MAX_WINDOW_MS, type GuestLimits } from '@chronolog/kernel'

/** The most topics one binding names. */
export const MAX_BIND_TOPICS = 64

/**
 * The parts of a topic's settings that can be sealed, take other voices and wait (`QuorumConfig.kinds`), by name. How old the rules can be belongs to who
 * orders, and whether times are shown to who reads.
 */
export const SETTING_NAMES = ['settings.order', 'settings.readers', 'settings.limits', 'settings.allows'] as const
export type SettingName = typeof SETTING_NAMES[number]
export const isSetting = (name: string): name is SettingName => (SETTING_NAMES as readonly string[]).includes(name)
const PART_OF: Readonly<Record<string, SettingName>> = { order: 'settings.order', rulesMs: 'settings.order', readers: 'settings.readers', authorTime: 'settings.readers', limits: 'settings.limits', allows: 'settings.allows' }
/** What kinds of change a statement of the rules makes: its relation, or each part of the settings that it names. A topic with nothing of its own to say begins to have an order. */
export function kindsOf(a: { readonly relation: string }): readonly string[] {
  if (a.relation !== 'settings') return [a.relation]
  const parts = new Set(Object.entries(a).flatMap(([name, value]) => (value !== undefined && Object.hasOwn(PART_OF, name) ? [PART_OF[name]!] : [])))
  return parts.size === 0 ? ['settings.order'] : [...parts].sort()
}

const SEALABLE: ReadonlySet<string> = new Set(['bind', 'release', ...SETTING_NAMES])
/** Whether `action` on `resource` is a seal a log may state. */
export function validSeal(action: string, resource: string): boolean {
  if (action.startsWith('registry:')) return REGISTRY_NAME.test(action.slice('registry:'.length)) && resource === AUTHORITY_DOMAIN
  if (action === 'role') return ROLE_NAME_RE.test(resource)
  if (action === 'grants') return targetKind(resource) !== null
  if (action === 'govern') return resource === PAGE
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

/** Assertions a device makes for itself, or that carry what a proposal cannot (lockboxes): never proposed. */
const NOT_PROPOSABLE: ReadonlySet<string> = new Set([
  'join', 'open_join', 'redeem', 'wrap_key', 'group_epoch', 'group_pseudonyms', 'circle',
  'propose', 'voice', 'carry_out', 'outcome',
  'recovery_request', 'recovery_number', 'recovery_share', 'recover', 'display_name', 'seat_secret', 'refresh', 'seated', 'stands', 'present', 'signers_ask', 'signers_say',
  'law_commit', 'law_show', 'law_convict',
])
/** Whether `a` may be part of a proposal. */
export function isProposable(a: AuthorityAssertion): boolean {
  return !NOT_PROPOSABLE.has(a.relation) && !(a.relation === 'rebind' && a.release !== undefined)
}

/** Whoever redeems an invitation, and every organization: words of `QuorumConfig.gated` alone, to which nothing is granted. */
export const INVITED = '@invite', EVERY_ORG = 'org:*'
/** Whether a word of `gated` names people, and no capability. */
export const isGatedSubject = (word: string): boolean => word === INVITED || word === EVERY_ORG || isUnboundedSubject(word)
export const gatedCaps = (quorum: QuorumConfig): readonly string[] => quorum.gated.filter(word => !isGatedSubject(word))
/** The capabilities a proposal has when it passes: the gated ones, and with a notice those that the log's rules take, which then nothing else changes. */
export const decidedCaps = (quorum: QuorumConfig): readonly string[] => (quorum.noticeMs === undefined ? gatedCaps(quorum) : [...new Set([...gatedCaps(quorum), 'bind', 'govern'])])

/** Somebody by name: an account, or a key without one. */
const isPerson = (subject: string): boolean => ['account', 'device'].includes(subjectKind(subject) ?? '')

/** A quorum in canonical form (lists sorted and distinct), or null when malformed. */
export function parseQuorum(raw: unknown): QuorumConfig | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const { gated: words = ['govern'], approvers: by, noticeMs, votes, fallback: names, signers, renewOwnKeyrings: renews, ...rule } = raw as Record<string, unknown>
  const approvers = typeof by === 'string' ? by : sortedStrings(by, x => subjectKind(x) !== null && !isUnboundedSubject(x))
  if (approvers === null || approvers.length === 0) return null
  if (typeof approvers === 'string' && approvers !== 'signers' && (approvers.startsWith('holders:') ? capabilityProblem(approvers.slice(8)) !== null : subjectKind(approvers) === null)) return null
  // The signers have a number of their own, and where voices stand elsewhere the program there has its rules
  const rules = approvers === 'signers' || votes !== undefined ? {} : readRules(rule)
  if (rules === null || (Object.keys(rules).length === 0 && Object.keys(rule).length > 0)) return null
  const gated = sortedStrings(words, x => isGatedSubject(x) || (x.length <= 64 && capabilityProblem(x) === null))
  if (gated === null || gated.length === 0) return null
  if (noticeMs !== undefined && (!isInt(noticeMs) || noticeMs < 60_000 || noticeMs > MAX_NOTICE_MS)) return null
  const fallback = names === undefined ? undefined : sortedStrings(names, isPerson)
  if (fallback === null || fallback?.length === 0) return null
  // Whoever signs for the domain of the voices could say any outcome: so there is time to count again, and somebody else who can decide
  if (votes !== undefined && (typeof votes !== 'string' || votes.length === 0 || votes.length > 128 || approvers === 'signers' || noticeMs === undefined || fallback === undefined)) return null
  const steps = signers === undefined ? undefined : readSignerRule(signers)
  if (steps === null || (steps !== undefined && approvers === 'signers')) return null
  // Where changes wait, none of them is one person's to make at once
  if (renews !== undefined && (renews !== true || noticeMs !== undefined)) return null
  return {
    gated, approvers, ...rules, ...(noticeMs !== undefined ? { noticeMs: noticeMs } : {}), ...(votes !== undefined ? { votes: votes } : {}),
    ...(fallback !== undefined ? { fallback } : {}), ...(steps !== undefined ? { signers: steps } : {}), ...(renews === true ? { renewOwnKeyrings: renews } : {}),
  }
}
/** The longest notice of a change. */
const MAX_NOTICE_MS = 90 * 86_400_000

function readSignerRule(v: unknown): QuorumConfig['signers'] | null {
  if (v === null || typeof v !== 'object' || Object.keys(v).sort().join() !== 'by,need,waitMs') return null
  const { by, need, waitMs } = v as NonNullable<QuorumConfig['signers']>
  return areSignerChanges([{ by, waitMs }, { need }]) ? { by: [...by], need, waitMs } : null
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
/** A keyring's scope: what it is kept for (`recovery`, `invite:<id>`), up to 128 characters. */
const KEYRING_SCOPE_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/u
export const isKeyringScope = (v: unknown): v is string => typeof v === 'string' && KEYRING_SCOPE_RE.test(v)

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
