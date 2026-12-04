/**
 * Member policies of envelope key groups: who a group is meant for, by person and role rather
 * than by device key.
 *
 * A group's policy lives inside the group itself, in the encrypted topic
 * `g.<group>.chronolog.members` (`chronolog/groups:memberPolicy`): only replicas holding the group
 * read its label and selectors. Selectors resolve against the public `$admission` roster:
 *
 * - `owner`: the page's owner accounts (`$admission.admission.accounts`, matched by the recorded
 *   host attestation's `accountId` or email digest), plus the page's creator (its agent, or a
 *   browser-first device).
 * - `account:<id>`: everything attested for that account.
 * - `role:admin` / `role:writer` / `role:reader`: members holding at least that role.
 * - `agents`: every agent member (`subject: 'agent'`).
 * - `pk:<hex>`: one key.
 *
 * Agents see what their person sees: `owner` and `account:` include the account's agents and
 * `role:` the agents holding the role. A policy with `agents: false` opts out: then no agent is
 * selected except by its `pk:` (a journal only its person reads). A holder of a group's key can
 * always pass it on (and may grant boxes to any reader), so a policy states intent: admitting
 * members and online holders follow it, it is not a cryptographic limit beyond the holders.
 */
import { privateGroupTopic, type JsonValue } from '@chronolog/protocol'

export const MEMBER_POLICY_TOPIC_NAME = 'chronolog.members'

/** The encrypted policy topic of `group` (`g.<group>.chronolog.members`). */
export function memberPolicyTopic(group: string): string {
  return privateGroupTopic(group, MEMBER_POLICY_TOPIC_NAME)
}

/** The private reducer binding of a group's policy topic. */
export const MEMBER_POLICY_BINDING = Object.freeze({ module: 'chronolog/groups', export: 'memberPolicy' })

export interface MemberPolicy {
  readonly label?: string
  readonly members: readonly string[]
  /** `false`: no agent is selected except by `pk:` (default true). */
  readonly agents?: boolean
  readonly revision?: number
}

/** A member as the policy sees it: roles, subject and the recorded host attestation. */
export interface PolicyMember {
  /** Account identity assigned by a target policy to a verified source grant. */
  readonly accountId?: string
  readonly publicKey: string
  readonly wrapKey?: string
  readonly label?: string
  readonly subject?: string
  readonly scopes?: readonly string[]
  readonly reader?: boolean
  readonly writer?: boolean
  readonly administrator?: boolean
  readonly admittedBy?: string
  readonly attested?: {
    readonly accountId?: string
    readonly subject?: string
    readonly attestation?: { readonly payload?: { readonly email?: unknown; readonly accountId?: unknown } }
  }
}

const SELECTOR = /^(?:owner|agents|home-recovery|role:(?:admin|writer|reader)|account:[A-Za-z0-9._:@+-]{1,128}|pk:[0-9a-f]{3904})$/u

export function isMemberSelector(value: unknown): value is string {
  return typeof value === 'string' && SELECTOR.test(value)
}

/** Validate before creating a group or binding its encrypted policy topic. */
export function validMemberPolicy(policy: MemberPolicy): boolean {
  return policy != null && Array.isArray(policy.members) && policy.members.length <= 256 &&
    policy.members.every(isMemberSelector) &&
    (policy.label === undefined || (typeof policy.label === 'string' && policy.label.length >= 1 && policy.label.length <= 64)) &&
    (policy.agents === undefined || typeof policy.agents === 'boolean')
}

/** A policy read from its topic state, or null. */
export function memberPolicyOf(state: JsonValue | null | undefined): MemberPolicy | null {
  if (state === null || state === undefined || typeof state !== 'object' || Array.isArray(state)) return null
  const s = state as { readonly label?: unknown; readonly members?: unknown; readonly revision?: unknown; readonly agents?: unknown }
  if (!Array.isArray(s.members)) return null
  return {
    ...(typeof s.label === 'string' ? { label: s.label } : {}),
    members: s.members.filter(isMemberSelector),
    ...(s.agents === false ? { agents: false } : {}),
    ...(typeof s.revision === 'number' ? { revision: s.revision } : {}),
  }
}

export function isAgentMember(m: PolicyMember): boolean {
  return m.subject === 'agent' || m.attested?.subject === 'agent'
}

/** The account a member's recorded host attestation names, or null. */
export function memberAccount(m: PolicyMember): string | null {
  const id = m.accountId ?? m.attested?.accountId
  return typeof id === 'string' && id.length > 0 ? id : null
}

/** Is this member the owner's (one of the owner accounts' devices or agents)? */
export function isOwnerMember(m: PolicyMember, ownerAccounts: readonly string[]): boolean {
  const account = memberAccount(m)
  if (account !== null) {
    if (ownerAccounts.includes(account)) return true
    const email = m.attested?.attestation?.payload?.email
    return typeof email === 'string' && ownerAccounts.includes(`email:${email.toLowerCase()}`)
  }
  // The page's creator (the owner's agent, or a browser-first device): an administrator admitted
  // at genesis, with no attestation.
  return m.administrator === true && m.admittedBy === undefined
}

/** Does `member` satisfy the policy's selectors (`agents: false` leaves agents to `pk:`)? */
export function matchesPolicy(policy: Pick<MemberPolicy, 'members' | 'agents'>, member: PolicyMember, ownerAccounts: readonly string[]): boolean {
  if (member.reader === false) return false
  const agent = isAgentMember(member)
  for (const sel of policy.members) {
    if (sel === `pk:${member.publicKey}`) return true
    if (agent && policy.agents === false) continue
    if (sel === 'home-recovery' && member.subject === 'keyring' && member.scopes?.includes('keyring:recovery')) return true
    if (sel === 'agents') { if (agent) return true; continue }
    if (sel === 'owner' && isOwnerMember(member, ownerAccounts)) return true
    if (sel.startsWith('account:') && memberAccount(member) === sel.slice('account:'.length)) return true
    if (sel === 'role:reader') return true
    if (sel === 'role:writer' && (member.writer === true || member.administrator === true)) return true
    if (sel === 'role:admin' && member.administrator === true) return true
  }
  return false
}

/** Owner accounts of an evaluated roster's attested policy. */
export function ownerAccountsOf(admission: unknown): string[] {
  const accounts = admission !== null && typeof admission === 'object' ? (admission as { readonly accounts?: unknown }).accounts : undefined
  return Array.isArray(accounts) ? accounts.filter((a): a is string => typeof a === 'string') : []
}

/** Public keys a policy currently selects among `members` (readers with a wrap key), sorted. */
export function policyHolders(policy: MemberPolicy, members: readonly PolicyMember[], ownerAccounts: readonly string[]): string[] {
  return members
    .filter(m => m.reader !== false && m.wrapKey !== undefined && matchesPolicy(policy, m, ownerAccounts))
    .map(m => m.publicKey)
    .sort()
}
