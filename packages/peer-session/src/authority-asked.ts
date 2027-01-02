/** What is asked of the registers: who is a member, who signs, votes or confirms, and who reads a key group. Nothing here changes them. */
import { accountSubject, agreesOf, type ANYONE, directGrant, ENTERS, isUnboundedSubject, PAGE, sealed, STANDARD_ROLES, subjectKind, targetKind, type Place } from '@chronolog/authority'
import { bytesToHex, principalOf, sha256Sync, utf8, type PrincipalId } from '@chronolog/canonical'
import type { GuestLimits } from '@chronolog/kernel'
import { nearest, rulesAt, rulesOnTheWay } from './authority-acts.js'
import type { MemberRegisters } from './authority-members.js'
import {
  domainPrivacyAt, isOwnKeyring, memberIndex, reject, seatSide, withheldFrom, type AuthorityRegisters, type AuthorityRegistersRecord,
  type AuthorityRejected, type FinalitySegment,
} from './authority-registers.js'
import { actsAs, authorityStateOf, can, capsOf, rulesAsked, type AuthorityState } from './authority-rights.js'
import { liveDevices } from './authority-seats.js'
import { DEFAULT_HISTORY_RETENTION, type AuthorityAssertion, type AuthorityGenesis, type HistoryRetention } from './authority-statements.js'
import { DEFAULT_GUEST_LIMITS, deviceSubjectOf } from './authority-values.js'
import type { ResolvedSettlement } from './log-anchors.js'
import { liarsAmong, NO_SEED, type MemberRules, type PresentVoters } from './member-draw.js'
import { VOTING_PERIODS } from './periods.js'
import { isSequencePolicy, sequenceMembers } from './sequence-policies.js'
import { votesTopics } from './votes-binding.js'

/** The retention that the log says for a place, or for the nearest one above it that it says any for, with the defaults filled in; `all` on a Paranoid log. */
export function historyRetentionOf(regs: Pick<AuthorityRegisters, 'historyRetention' | 'rules' | 'ruleAt'>, at: Place = '/'): Required<HistoryRetention> {
  if (!entersNamed(regs)) return { ...DEFAULT_HISTORY_RETENTION, keep: 'all' }
  return { ...DEFAULT_HISTORY_RETENTION, ...nearest(regs.historyRetention, at) }
}

/** Whether whoever comes in by themselves waits for an approval: a rule about that stands at `/` alone. `named`: somebody gave them `read` by name. The registers alone say it, also to a service and for a checkpoint. */
export const waitsToEnter = (regs: Pick<AuthorityRegisters, 'rules' | 'ruleAt'>, named: boolean): boolean =>
  rulesAt(regs, '/').some(r => r.to === undefined && r.may.includes(ENTERS) && !(named && r.ways.includes('named')))
/** Whether whom the log names comes in on a sign-in service's word, where not everybody does. Where they don't, the log doesn't take that word for whose device a key is: every account waits for approval. */
export const entersNamed = (regs: Pick<AuthorityRegisters, 'rules' | 'ruleAt'>): boolean => !waitsToEnter(regs, true)
/** Whether the voices of a rule are counted in topics of this name: whoever could introduce one would decide. */
export const countsVoices = (regs: Pick<AuthorityRegisters, 'rules'>, family: string | undefined): boolean =>
  family !== undefined && [...regs.rules.values()].some(rule => agreesOf(rule).some(({ votes }) => votes !== undefined && (votesTopics(votes) as readonly string[]).includes(family)))

/** How much guests may write in `domain`, with the defaults filled in. */
export function guestLimitsOf(regs: Pick<AuthorityRegisters, 'domains'>, domain: string): GuestLimits {
  return { ...DEFAULT_GUEST_LIMITS, ...regs.domains.get(domain)?.limits.guests }
}

// ---------------------------------------------------------------------------
// Capabilities over the registers (docs/AUTHORITY_MODEL.md §5)
// (`@chronolog/authority`) reads the registers and the rule set's evaluation.
// ---------------------------------------------------------------------------

/** What an agent's account looks like: its issuer names it `agent:` or `mcp:` (a hosted connection). */
export const AGENT_ACCOUNT = /^(?:agent|mcp):/u
/** Whether an account is that of an agent which a host runs, as its name says. */
export const isHostedAccount = (account: string): boolean => AGENT_ACCOUNT.test(account)

/** Every grant to a set of people (`[set, role, target, until]`): the page's own, and what its lists' cohorts are given. */
function setGrants(regs: MemberRegisters): readonly (readonly [string, string, string, number])[] {
  return [...memberIndex(regs).setGrants].flatMap(([key, held]) => {
    const [subject, target] = key.split('\u0000') as [string, string]
    return held.map(([role, until]) => [subject, role, target, until] as const)
  })
}

const ENDS = new WeakMap<ReadonlyMap<number, number>, readonly number[]>()
/** Every end of a grant or membership, sorted. */
export function endsOf(regs: MemberRegisters): readonly number[] {
  const { ends } = memberIndex(regs)
  let sorted = ENDS.get(ends)
  if (sorted === undefined) ENDS.set(ends, (sorted = [...ends.keys()].sort((a, b) => a - b)))
  return sorted
}

/** The keys a person acts with, those removed or banned left out: whose slots their seat has. */
export const seatDevices = (regs: AuthorityRegisters, who: string): readonly string[] => liveDevices(seatSide(regs), who)

/** The person whose confirmed device, or own keyring, this key is. */
export const ownerOfKey = (regs: AuthorityRegisters, key: PrincipalId): string | undefined => approvedAccount(regs, key) ?? (isOwnKeyring(regs, key) ? regs.keyringOwners.get(key)?.accountId : undefined)

/** Who can say of a device that it is its person's, where so far only a sign-in does (docs/AUTHORITY_MODEL.md §2.15). */
export interface Confirmers {
  /** That person's own keyrings: a passkey, a recovery code. And, where they govern the page, the owner's proofs. */
  readonly keys: readonly PrincipalId[]
  /** Their confirmed devices. */
  readonly devices: readonly PrincipalId[]
  /** Confirmed devices of others who may let people in. */
  readonly others: readonly PrincipalId[]
  /**
   * Whether the days do it too (`signers_ask`): that person governs the page and set up neither passkey, code nor helpers. Not where no
   * service has the page's keys, since nobody could give them to the device.
   */
  readonly alone: boolean
}

/** Null: nobody has to say so. */
export function confirmersOf(genesis: AuthorityGenesis, regs: AuthorityRegisters, state: AuthorityState, device: PrincipalId, at: number): Confirmers | null {
  const subject = deviceSubjectOf(device), who = actsAs(state, subject), { proofs, helpers, need } = regs.signers
  if (regs.keyringScopes.has(device) || withheldFrom(regs, subject) === null || who === null || who === subject) return null
  const governs = can(state, who, 'govern', PAGE, at), hostKeeps = [...regs.keyringScopes.keys()].some(k => !isOwnKeyring(regs, k) && !regs.revoked.has(k))
  const keys = new Set<PrincipalId>(governs ? Object.keys(proofs).map(principalOf) : []), devices: PrincipalId[] = [], others: PrincipalId[] = []
  for (const key of regs.devices) {
    const other = deviceSubjectOf(key), keyring = regs.keyringScopes.has(key)
    if (key === device || regs.revoked.has(key) || regs.banned.has(other) || regs.worksFor.has(other) || withheldFrom(regs, other) !== null) continue
    if (accountSubject(ownerOfKey(regs, key) ?? '') === who) { if (keyring) keys.add(key); else devices.push(key) }
    else if (!keyring && can(state, other, 'admit', PAGE, at)) others.push(key)
  }
  return {
    keys: [...keys], devices, others,
    alone: governs && Object.keys(proofs).length === 0 && helpers === null && need === null && !rulesAsked(state, 'govern', '/').some(sealed) && (regs.groups.size === 0 || hostKeeps),
  }
}

/** The private domains of each key group. */
export function domainsByGroup(regs: AuthorityRegisters): ReadonlyMap<string, readonly string[]> {
  const of = new Map<string, string[]>()
  for (const domain of regs.domainPrivacy.keys()) {
    const content = domainPrivacyAt(regs, domain, regs.timeMs)?.content
    if (content !== undefined && content !== 'public') of.set(content.group, [...of.get(content.group) ?? [], domain])
  }
  return of
}

/** Whether an account is an agent's: one that works for somebody, or a hosted one. */
export const isAgentAccount = (regs: Pick<AuthorityRegisters, 'worksFor'>, account: string): boolean => AGENT_ACCOUNT.test(account) || regs.worksFor.has(accountSubject(account))
/** Whether an account was given a role on the page itself: then what every signed-in account has there isn't theirs. It goes by the grant, also past its end. */
export const namedOnPage = (regs: AuthorityRegisters, account: string): boolean => (memberIndex(regs).memberOf.get(account) ?? []).some(([set]) => directGrant(set)?.target === PAGE)

/** Why nobody can be given this, whoever gives it; or null. */
export function wrongGrant(regs: AuthorityRegisters, { subject, role, target }: { readonly subject: string; readonly role: string; readonly target: string }): AuthorityRejected | null {
  if (subjectKind(subject) === null) return reject('AUTHORITY_MALFORMED', `not a subject: ${subject}`)
  if (targetKind(target) === null) return reject('AUTHORITY_MALFORMED', `not a target: ${target}`)
  const caps = regs.roleDefs.get(role)?.caps
  if (caps === undefined) return reject('AUTHORITY_MALFORMED', `no role ${role}`)
  if (caps.includes('anchor') && isUnboundedSubject(subject)) return reject('AUTHORITY_ANCHOR_UNBOUNDED', `anchor goes only to keys, accounts and named groups, not ${subject}`)
  // Only a grant that gives nothing but `read` is a read limit; a role with more is what a rule without those above is for (in a public domain its read comes from above anyway)
  if (caps.length > 0 && caps.every(cap => cap === 'read') && target.startsWith('topic:')) {
    const topic = target.slice(6), domain = regs.domainOf(topic)
    const limited = rulesOnTheWay(regs, topic).some(rule => rule.at !== '/' && rule.to === undefined && rule.ways.includes('here') && (rule.may.includes('*') || rule.may.includes('read')))
    if (limited && (domainPrivacyAt(regs, domain, regs.timeMs)?.content ?? 'public') === 'public') return reject('AUTHORITY_READ_NOT_PRIVATE', 'Make this private to limit who can read it')
  }
  return null
}

/**
 * Whether device `principalHex` holds `cap` on `target` (the page by default) at authority time `at`
 * (the time of the last fact the registers took, by default).
 */
export function capable(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  principalHex: string,
  cap: string,
  target: string = PAGE,
  at: number = regs.timeMs,
): boolean {
  return can(authorityStateOf(genesis, regs), deviceSubjectOf(principalHex), cap, target, at)
}

/**
 * Whether this device may give a service back the log it lost: one that governs the page. Or the one
 * that made it, unless it was removed, for as long as no device of anybody else who governs was ever
 * let in: a page made for an owner who never opened it is held by nobody but its maker. A newer copy
 * that an owner's device comes with still adds to the log what this one lacks.
 */
export function mayRestore(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: PrincipalId, at: number = regs.timeMs): boolean {
  const state = authorityStateOf(genesis, regs), own = deviceSubjectOf(principalHex)
  if (can(state, own, 'govern', PAGE, at)) return true
  return principalHex === genesis.creator && !regs.revoked.has(principalHex) && actsAs(state, own) !== null && !everGoverned(state, regs, at)
}

/** Whether a device was ever let in here of somebody who governs the page now: one that was removed since counts too, and a keyring doesn't. */
export function everGoverned(state: AuthorityState, regs: AuthorityRegisters, at: number = regs.timeMs): boolean {
  const governs = (subject: string): boolean => can(state, subject, 'govern', PAGE, at)
  return [...regs.devices].some(device => {
    const account = regs.accounts.get(device)
    return !regs.keyringScopes.has(device) && (governs(deviceSubjectOf(device)) || (account !== undefined && governs(accountSubject(account))))
  })
}

/**
 * The role a principal holds on the page, for display: the first of the page's roles (the standard
 * ones from owner down, then defined ones by name) whose every capability it holds there. Null: none.
 */
export function pageRoleOf(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: string, at: number = regs.timeMs): string | null {
  const caps = new Set(capsOf(authorityStateOf(genesis, regs), deviceSubjectOf(principalHex), PAGE, at))
  if (caps.size === 0) return null
  const standard = STANDARD_ROLES.map(r => r.name)
  const defined = [...regs.roleDefs.keys()].filter(r => !standard.includes(r)).sort()
  for (const name of [...standard, ...defined]) {
    const def = regs.roleDefs.get(name)
    if (def !== undefined && def.caps.length > 0 && def.caps.every(c => caps.has(c))) return name
  }
  return null
}

/**
 * Whether `principalHex` signs for a settlement policy's `roles` at `at`: on `target`, the topic that began the domain (`targetOfDomain`), it holds
 * `anchor` and every capability of one of the standard roles listed.
 */
export function signsAs(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: string, roles: readonly string[], target: string, at: number = regs.timeMs): boolean {
  if (roles.length === 0) return false
  const caps = capsOf(authorityStateOf(genesis, regs), deviceSubjectOf(principalHex), target, at)
  return caps.includes('anchor') && roles.some(r => STANDARD_ROLES.find(d => d.name === r)?.caps.every(c => caps.includes(c)) ?? false)
}

/** The person for whom `key` may validate where members vote while they are there: it holds `anchor` on `target`, the topic that began the domain, and has an account. What works for somebody never holds it. */
export function validatesFor(genesis: AuthorityGenesis, regs: AuthorityRegisters, key: PrincipalId, target: string, at: number): string | null {
  const account = regs.accounts.get(key)
  return account !== undefined && capable(genesis, regs, key, 'anchor', target, at) ? accountSubject(account) : null
}
/** What a policy says about them. */
export const rulesOf = ({ oneLiarIn, groups }: Pick<ResolvedSettlement, 'oneLiarIn' | 'groups'>): MemberRules => ({ oneLiarIn: oneLiarIn!, groups, periodMs: VOTING_PERIODS.periodMs })

/**
 * Whether the votes of one who votes while they are there no longer count: the page removed the key, or it may not vote any more. The first voters are named by
 * the policy, before any entry could admit them, and they decide that one too: a key the page never heard of still counts.
 */
export const stopsVoting = (genesis: AuthorityGenesis, regs: AuthorityRegisters, key: PrincipalId, target: string, at: number): boolean =>
  !capable(genesis, regs, key, 'anchor', target, at) && (regs.revoked.has(key) || authorityPrincipals(regs).has(key))

/** Who votes from `ms` on as far as `regs` say, where the log's authority goes by those who are there. */
export function votersFrom({ validators }: Pick<AuthorityRegisters, 'validators'>, { keys, oneLiarIn }: Pick<ResolvedSettlement, 'keys' | 'oneLiarIn'>, ms: number): PresentVoters {
  return validators.voters.findLast(v => v.from <= ms) ?? { from: Number.NEGATIVE_INFINITY, seed: NO_SEED, groups: [[...keys].sort()], liars: liarsAmong(oneLiarIn!, keys.length) }
}

/**
 * Whether a key that has not joined may write anywhere on the page: some grant gives `write` to
 * `@anyone`, `@signed-in` or an organization group. Then a device without `write` of its own writes
 * as a guest (`guestStanding` decides each fact). A grant on the page itself opens nothing where
 * joins wait for approval.
 */
export function opensWrites(regs: AuthorityRegisters, only?: typeof ANYONE): boolean {
  return setGrants(regs).some(([subject, role, target]) =>
    (target !== PAGE || !waitsToEnter(regs, false)) &&
    (only === undefined ? isUnboundedSubject(subject) : subject === only) && (regs.roleDefs.get(role)?.caps.includes('write') ?? false))
}

/**
 * The assertions that admit a key and grant `role` on the page (`role: null`: no grant) and each of
 * `also` (a role on another target: `{ role: 'reader', target: 'keys:<g>' }`) to whoever acts with it:
 * the account `accountId` it is bound to, or the key itself without one. One fact's worth, for `initialAuthority` or `submitAuthority`.
 */
/** A keyring's admission (`admitAs` with its scope in place of an account). */
export function admitKeyringAs(principalHex: string, role: string | null, keyringScope: string, hostHeld?: false): AuthorityAssertion[] {
  return [{ relation: 'admit', principalHex, keyringScope, ...(hostHeld === false ? { hostHeld } : {}) }, ...admitAs(principalHex, role).slice(1)]
}

export function admitAs(
  principalHex: string,
  role: string | null,
  accountId?: string,
  also: readonly { readonly role: string; readonly target: string }[] = [],
): AuthorityAssertion[] {
  const subject = accountId !== undefined ? accountSubject(accountId) : deviceSubjectOf(principalHex)
  return [
    { relation: 'admit', principalHex, ...(accountId !== undefined ? { accountId } : {}) },
    ...(role !== null ? [{ relation: 'grant' as const, subject, role, target: PAGE }] : []),
    ...also.map(g => ({ relation: 'grant' as const, subject, role: g.role, target: g.target })),
  ]
}

/** Every device key the page knows (admitted, joined or recovered) and has not removed. */
export function authorityPrincipals(regs: MemberRegisters): Set<PrincipalId> {
  const out = new Set<PrincipalId>()
  for (const key of regs.devices) if (!regs.revoked.has(key)) out.add(key)
  return out
}

/**
 * Whether device `principalHex` has joined the page: admitted and not removed. A key that has not joined writes only as a guest, even where `@anyone` holds `write`.
 */
export function isJoined(regs: MemberRegisters, principalHex: string): boolean {
  const key = principalOf(principalHex)
  return !regs.revoked.has(key) && regs.devices.has(key)
}

/** Whether device `principalHex` is a member: joined (`isJoined`) and holding `read` on the page. */
export function isMember(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: string, at: number = regs.timeMs): boolean {
  return isJoined(regs, principalHex) && capable(genesis, regs, principalHex, 'read', PAGE, at)
}

/** The page's members (`isMember`). */
export function membersOf(genesis: AuthorityGenesis, regs: AuthorityRegisters, at: number = regs.timeMs): Set<PrincipalId> {
  const out = new Set<PrincipalId>()
  for (const hex of authorityPrincipals(regs)) if (capable(genesis, regs, hex, 'read', PAGE, at)) out.add(hex)
  return out
}

/**
 * Whether `principalHex` holds key group `group`'s keys (`read` on `keys:<group>`) at authority time
 * `at`, the registers' own time by default. A device keying now passes its clock, so a reader whose
 * `until` passed on a quiet log is not sealed into the next epoch.
 */
export function groupAdmits(genesis: AuthorityGenesis, regs: AuthorityRegisters, group: string, principalHex: string, at: number = regs.timeMs): boolean {
  return capable(genesis, regs, principalHex, 'read', `keys:${group}`, at)
}

/** Whom a key counts for where several decide: `acct:<id>` (a keyring its person's), or `pid:<key id>` for a key without one. */
export function approverKey(regs: Pick<AuthorityRegistersRecord, 'accounts' | 'keyringOwners'>, principalHex: PrincipalId): string {
  const account = regs.accounts.get(principalHex) ?? regs.keyringOwners.get(principalHex)?.accountId
  return account !== undefined ? accountSubject(account) : deviceSubjectOf(principalHex)
}

/** The account the page approved for a device: never one only the sign-in service gave it. */
export const approvedAccount = (regs: Pick<AuthorityRegistersRecord, 'accounts' | 'settledJoins' | 'revoked' | 'banned'>, principalHex: PrincipalId): string | undefined => {
  // A removed key's earlier account speaks for nobody, nor does a banned one
  if (regs.settledJoins.get(principalHex) === false || regs.revoked.has(principalHex) || regs.banned.has(deviceSubjectOf(principalHex))) return undefined
  const account = regs.accounts.get(principalHex)
  return account === undefined || regs.banned.has(accountSubject(account)) ? undefined : account
}

/** What a voter is called where voices are counted in a domain of its own, for the rules of one place. It says nothing about them, and it ties their voices at two places together for nobody. */
export const voterName = (logId: string, place: Place, key: string): string => bytesToHex(sha256Sync(utf8(`chronolog/voter/v2\0${logId}\0${place}\0${key}`)))

/** What a keyring is kept for, without what its scope says after a colon (`home:unconfirmed` is a `home`). */
export const keyringKind = (regs: Pick<AuthorityRegistersRecord, 'keyringScopes'>, principalHex: PrincipalId): string | undefined => regs.keyringScopes.get(principalHex)?.split(':', 1)[0]

/** Per register snapshot and group: the first expiry after its current epoch started that took a reader's key read away. */
const EPOCH_EXPIRIES = new WeakMap<AuthorityRegisters, Map<string, number>>()

/**
 * Whether content authored at `t` under `group`'s epoch `epoch` reaches a reader whose read on the
 * group's keys expired before `t`. `regs` are the registers in force at `t`. Only the current epoch is judged (under an older one
 * nothing is written any more, a newer one started after `t`): it expired when some device that could read the keys when it started
 * cannot after a grant's or a membership's `until` that came since, however quiet the log was
 * meanwhile. Revocations mark the group stale instead (`staleGroups`). A writer starts the next
 * epoch first (any writer may, `group_epoch`), so content sealed under an expired epoch comes only
 * from a stale client: the service and peers refuse it (`EPOCH_EXPIRED`) and the writer rewraps it.
 * Costs a search of the sorted expiries unless one lies in range; the roster check is memoized.
 */
export function epochReaderExpired(genesis: AuthorityGenesis, regs: AuthorityRegisters, group: string, epoch: string, t: number): boolean {
  const g = regs.groups.get(group)
  if (g === undefined || g.currentEpoch !== epoch) return false
  const expiries = endsOf(regs)
  if (!expiryPassed(expiries, g.startedMs, t)) return false
  let perGroup = EPOCH_EXPIRIES.get(regs)
  if (perGroup === undefined) EPOCH_EXPIRIES.set(regs, perGroup = new Map<string, number>())
  let first = perGroup.get(group)
  if (first === undefined) {
    first = Number.POSITIVE_INFINITY
    const state = authorityStateOf(genesis, regs)
    const target = `keys:${group}`
    const readers = [...authorityPrincipals(regs)].map(deviceSubjectOf).filter(s => can(state, s, 'read', target, g.startedMs))
    let lo = 0
    let hi = expiries.length
    while (lo < hi) {
      const mid = (lo + hi) >>> 1
      if (expiries[mid]! < g.startedMs) lo = mid + 1
      else hi = mid
    }
    for (let i = lo; i < expiries.length && readers.length > 0; i++) {
      const u = expiries[i]!
      if (readers.some(s => !can(state, s, 'read', target, u + 1))) {
        first = u
        break
      }
    }
    perGroup.set(group, first)
  }
  return t > first
}

/** Whether some expiry `u` in sorted `expiries` passed between authority times `from` and `to`: `from <= u < to`. */
export function expiryPassed(expiries: readonly number[], from: number, to: number): boolean {
  if (from >= to) return false
  let lo = 0
  let hi = expiries.length
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (expiries[mid]! < from) lo = mid + 1
    else hi = mid
  }
  return lo < expiries.length && expiries[lo]! < to
}

/** The keys that order a domain by these rules, or did. */
export const orderingKeys = (segments: readonly FinalitySegment[]): readonly string[] =>
  segments.flatMap(({ verifier: { policy } }) => (isSequencePolicy(policy) ? sequenceMembers(policy).map(m => m.key) : []))

const ORDERING_SUBJECTS = new WeakMap<readonly FinalitySegment[], ReadonlySet<string>>()
/** Whether `subject` is a key that orders a domain, or did. */
export function ordersDomain(regs: Pick<AuthorityRegistersRecord, 'domainFinality'>, subject: string): boolean {
  for (const segments of regs.domainFinality.values()) {
    let subjects = ORDERING_SUBJECTS.get(segments)
    if (subjects === undefined) {
      subjects = new Set(orderingKeys(segments).map(deviceSubjectOf))
      ORDERING_SUBJECTS.set(segments, subjects)
    }
    if (subjects.has(subject)) return true
  }
  return false
}

/** Whether a yes with this key counts here: it has joined, and not on a sign-in service's word alone. */
export const mayAgree = (regs: MemberRegisters & Pick<AuthorityRegisters, 'settledJoins'>, key: string): boolean => isJoined(regs, key) && regs.settledJoins.get(principalOf(key)) !== false
