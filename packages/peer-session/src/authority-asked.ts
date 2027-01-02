/** What is asked of the registers: who is a member, who signs, votes or confirms, and who reads a key group. Nothing here changes them. */
import { accountSubject, agreesOf, ANYONE, PAGE, PAGE_WORDS, RUNTIME_CAPABILITIES, sealed, STANDARD_WORDS, type May, type Place } from '@chronolog/authority'
import { bytesToHex, principalOf, sha256Sync, utf8, type PrincipalId } from '@chronolog/canonical'
import type { GuestLimits } from '@chronolog/kernel'
import { nearest, rulesAt } from './authority-acts.js'
import { workerOf, type MemberRegisters } from './authority-members.js'
import {
  domainPrivacyAt, givesWord, isOwnKeyring, memberIndex, seatSide, withheldFrom, type AuthorityRegisters, type AuthorityRegistersRecord, type FinalitySegment,
} from './authority-registers.js'
import { AGENT_ACCOUNT } from './asked-right.js'
import { actsAs, authorityStateOf, can, capsOf, rulesAsked, type AuthorityState } from './authority-rights.js'
import { liveDevices } from './authority-seats.js'
import { DEFAULT_HISTORY_RETENTION, type AuthorityGenesis, type HistoryRetention } from './authority-statements.js'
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
  rulesAt(regs, '/').some(r => r.to === undefined && r.may.includes('enter') && !(named && r.ways.includes('named')))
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
// Who has what, by the registers (docs/POWERS.md §2)
// ---------------------------------------------------------------------------

/** Whether an account is that of an agent which a host runs, as its name says. */
export const isHostedAccount = (account: string): boolean => AGENT_ACCOUNT.test(account)

const ENDS = new WeakMap<ReadonlyMap<number, number>, readonly number[]>()
/** Every end of a power or membership, sorted. */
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
  for (const key of regs.devices.keys()) {
    const other = deviceSubjectOf(key), keyring = regs.keyringScopes.has(key)
    if (key === device || regs.revoked.has(key) || regs.banned.has(other) || workerOf(regs, key) !== undefined || withheldFrom(regs, other) !== null) continue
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

/** Whether an account is an agent's: one that the log has a row about, or that its issuer calls one. */
export const isAgentAccount = (regs: Pick<AuthorityRegisters, 'agents'>, account: string): boolean => AGENT_ACCOUNT.test(account) || regs.agents.has(account)
/** Whether somebody (`acct:…`, `pid:…`) was given something at `/` by name: then what every signed-in account has there isn't theirs. It goes by the power, also past its end. */
export const namedOnPage = (regs: Pick<AuthorityRegisters, 'powersOf'>, who: string): boolean => regs.powersOf(who).some(p => p.at === '/' && p.from === undefined)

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
  return [...regs.devices.keys()].some(device => {
    const account = regs.accounts.get(device)
    return !regs.keyringScopes.has(device) && (governs(deviceSubjectOf(device)) || (account !== undefined && governs(accountSubject(account))))
  })
}

/** Every word that `*` stands for and no program declares. `device` is given to nobody: each has it for themselves, and a key without an account hasn't got it at all. */
const EVERY_WORD: readonly string[] = RUNTIME_CAPABILITIES.filter(word => !PAGE_WORDS.has(word) && word !== 'device')
/**
 * The role at `/` whose words somebody has there, for display: the first of those that every page starts with (from `owner` down), then of the others by name. Null: none.
 */
export function pageRoleOf(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: string, at: number = regs.timeMs): string | null {
  const caps = new Set(capsOf(authorityStateOf(genesis, regs), deviceSubjectOf(principalHex), PAGE, at))
  if (caps.size === 0) return null
  const has = (word: May): boolean => (word === '*' ? EVERY_WORD.every(w => caps.has(w)) : caps.has(word)), standard = STANDARD_WORDS.map(r => r.name)
  // (the name of a role at another place says which, after an `@`)
  const others = [...regs.words.keys()].filter(name => !name.includes('@') && !standard.includes(name)).sort()
  return [...standard, ...others].find(name => { const may = regs.words.get(name)?.may ?? []; return may.length > 0 && may.every(has) }) ?? null
}

/** Whether `principalHex` signs for a settlement policy's `holders` at `at`: on `target`, the topic that began the domain (`targetOfDomain`), it has `anchor` and every one of these words. */
export function signsAs(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: string, words: readonly string[], target: string, at: number = regs.timeMs): boolean {
  const state = authorityStateOf(genesis, regs), key = deviceSubjectOf(principalHex)
  return words.length > 0 && ['anchor', ...words].every(word => can(state, key, word, target, at))
}

/** The person for whom `key` may validate where members vote while they are there: it holds `anchor` on `target`, the topic that began the domain, and has an account. Nothing that works for somebody validates: it would be its person's second vote. */
export function validatesFor(genesis: AuthorityGenesis, regs: AuthorityRegisters, key: PrincipalId, target: string, at: number): string | null {
  const account = regs.accounts.get(key)
  return account !== undefined && workerOf(regs, key) === undefined && capable(genesis, regs, key, 'anchor', target, at) ? accountSubject(account) : null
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
 * Whether a key that has not joined may write anywhere on the page: `write` was given to `@anyone`, or to a group that a sign-in fills. Then a device without `write` of its own
 * writes as a guest (`guestStanding` decides each fact). What was given on the page itself opens nothing where joins wait for approval. `only`: by what `@anyone` has.
 */
export function opensWrites(regs: AuthorityRegisters, only?: typeof ANYONE): boolean {
  const open = new Set<string>([ANYONE])
  if (only === undefined) for (const [group, { filled }] of regs.fills) if ('signIn' in filled) open.add(group)
  const { memberOf } = memberIndex(regs)
  for (const who of open) for (const [into] of memberOf.get(who) ?? []) open.add(into)
  return [...open].some(who => regs.powersOf(who).some(p => p.from === undefined && (p.at !== '/' || !waitsToEnter(regs, false)) && givesWord(regs.words, p, 'write')))
}

/** Every device key the page knows (admitted, joined or recovered) and has not removed. */
export function authorityPrincipals(regs: MemberRegisters): Set<PrincipalId> {
  const out = new Set<PrincipalId>()
  for (const key of regs.devices.keys()) if (!regs.revoked.has(key)) out.add(key)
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
 * cannot after a power's or a membership's `until` that came since, however quiet the log was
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
