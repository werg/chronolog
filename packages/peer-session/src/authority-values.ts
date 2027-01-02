/**
 * The values that the authority's statements are made of: what is allowed as one, and the one form it is written in. The table of
 * statements (`authority-relations.ts`) and the rules (`authority-fold.ts`) both go by these.
 */
import { ACCOUNTS, areSignerChanges } from '@chronolog/authority'
import { principalOf, utf8, type PrincipalId } from '@chronolog/canonical'
import type { AuthorityAssertion, GenesisGroup, HistoryRetention, SignersRule } from './authority-statements.js'
import { MAX_WINDOW_MS, type GuestLimits } from '@chronolog/kernel'

/** The group that a log has from its start without being told: whoever signs in. */
export const SIGN_INS: readonly GenesisGroup[] = Object.freeze([{ group: ACCOUNTS, filled: { signIn: true } }])

/** The most topics one binding names. */
export const MAX_BIND_TOPICS = 64

/** The parts of a topic's settings, each an act that a rule can hold back. How old the rules can be belongs to who orders, and whether times are shown to who reads. */
export const SETTING_NAMES = ['settings.order', 'settings.readers', 'settings.limits', 'settings.allows'] as const
export type SettingName = typeof SETTING_NAMES[number]
/** Which part a field of a `settings` statement says. */
export const PART_OF: Readonly<Record<string, SettingName>> = { order: 'settings.order', rulesMs: 'settings.order', readers: 'settings.readers', authorTime: 'settings.readers', limits: 'settings.limits', allows: 'settings.allows' }
/** What kinds of change a statement of the rules makes: its relation, or each part of the settings that it names. A topic with nothing of its own to say begins to have an order. */
export function kindsOf(a: { readonly relation: string }): readonly string[] {
  if (a.relation !== 'settings') return [a.relation]
  const parts = new Set(Object.entries(a).flatMap(([name, value]) => (value !== undefined && Object.hasOwn(PART_OF, name) ? [PART_OF[name]!] : [])))
  return parts.size === 0 ? ['settings.order'] : [...parts].sort()
}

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

/** Assertions that a device or an agent makes for itself, or that carry what a proposal cannot (lockboxes): never proposed. */
const NOT_PROPOSABLE: ReadonlySet<string> = new Set([
  'join', 'redeem', 'rekey', 'wrap_key', 'group_epoch', 'group_pseudonyms', 'circle',
  'propose', 'voice', 'carry_out',
  'recovery_request', 'recovery_number', 'recovery_share', 'recover', 'display_name', 'seat_secret', 'refresh', 'seated', 'stands', 'present', 'signers_ask', 'signers_say',
  'law_commit', 'law_show', 'law_convict',
])
/** Whether `a` may be part of a proposal. */
export function isProposable(a: AuthorityAssertion): boolean {
  return !NOT_PROPOSABLE.has(a.relation) && !(a.relation === 'rebind' && a.release !== undefined)
}

/** How signers may make their steps (`signers_rule`), or null: it is none. */
export function readSignersRule(v: unknown): SignersRule | null {
  if (v === null || typeof v !== 'object' || Object.keys(v).sort().join() !== 'by,need,waitMs') return null
  const { by, need, waitMs } = v as SignersRule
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

/** The subject a device key acts as, from the key or its id: `pid:<id>`. */
export const deviceSubjectOf = (keyOrId: string): string => `pid:${principalOf(keyOrId)}`
/** The key's id in a device subject. */
export const principalOfSubject = (device: string): PrincipalId => device.slice(4) as PrincipalId
