/**
 * Which acts of a log's authority wait where its quorum names a notice (`QuorumConfig.noticeMs`, docs/AUTHORITY_MODEL.md, "Changes that wait").
 *
 * An entry of a domain can be final before the authority is closed up to its date. So whatever the authority does either waits, and
 * then nothing final lies behind it, or it cannot reach the outcome of an entry at all. `domainRules` is everything of the authority that
 * can: an act that changes it waits, and `CHANGES` says for every relation which of the two it is, and why.
 */
import { principalOf, templateOf, type PrincipalId } from '@chronolog/canonical'
import { fromOf, keyringSubject, PAGE, SIGNED_IN, topicTarget, type SignerList } from '@chronolog/authority'
import { approvalKeys, AUTHORITY_DOMAIN, deviceSubjectOf, type AuthorityAssertion, type ApprovalRule, type AuthorityRegisters, type BindRegister } from './datalog-authority.js'
import type { RegistrySegment } from './program-registry.js'
import { kindsOf, type SettingName } from './authority-values.js'
import { fuelOf } from './domain-records.js'
import type { DomainPrivacy, VerifierBinding } from './log-session-types.js'

export type AuthorityRelation = AuthorityAssertion['relation']
/** What a statement changes, as a row names it: its relation, or a part of the settings (`kindsOf`). */
export type ChangeKind = Exclude<AuthorityRelation, 'settings'> | SettingName

/** What becomes of an act in a log whose quorum names a notice, and why. */
export type ChangeRow =
  /** It changes the rules, and waits. */
  | { readonly waits: string }
  /** It waits where it changes the rules (`waitsIf` says when), and otherwise holds at once. */
  | { readonly waitsIf: string; readonly otherwise: string }
  /** It holds at once, and reaches no outcome. */
  | { readonly atOnce: string }
  /** It carries out what a rule in force already says, at once. */
  | { readonly carriesOut: string }
  /** It is refused in such a domain, whoever asks. */
  | { readonly refused: string }

/** Every relation has its row, and each part of the settings: one without does not compile. */
export const CHANGES: { readonly [K in ChangeKind]: ChangeRow } = {
  // The programs, and what they run on
  bind: { waits: 'the program of a topic, and its config' },
  rebind: { waits: 'the program of a topic, and its config' },
  registry_entry: { waitsIf: 'the domain uses the name', otherwise: 'no program of the domain names it' },
  'settings.allows': { waits: 'which interpreters and ways of finality the domain may use' },
  // Who orders, and what is seen
  'settings.order': { waits: 'who makes the domain final, and by how old rules' },
  signers_ask: { atOnce: 'it only asks: it takes another key, or days, to make a step of it' },
  signers_say: { atOnce: 'a stolen key has to go quickly; how many it takes and how long, only whoever decides about the rules changes' },
  'settings.readers': { waits: 'who can read the domain' },
  approval: { waitsIf: 'it guards a topic of the domain, or did', otherwise: 'it guards nothing of the domain' },
  issuers: { waits: 'who says which person a device belongs to' },
  history_retention: { waits: 'how long anybody can check the past' },
  authority_rules: { waits: 'the rules by which rights are derived, and their hooks' },
  seal: { waitsIf: 'it freezes a rule', otherwise: 'it freezes a page' },
  // Who decides about the rules
  quorum: { waits: 'how many decide, and who' },
  guardians: { waits: 'who can give a lost device back its rights' },
  role: { waitsIf: 'somebody who may change the rules holds it, or would by it', otherwise: 'it gives no say over the rules' },
  capability: { atOnce: "a page's program may ask for it, and a ledger's reads no roles" },
  grant: { waitsIf: 'the role may change the rules, or the page names by it somebody who may change them as anybody signed in', otherwise: 'it gives no say over the rules and takes none' },
  revoke_grant: { waitsIf: 'the role may change the rules, or the page names somebody no longer who may then change them as anybody signed in', otherwise: 'it takes no say over the rules and gives none' },
  group_member: { waitsIf: 'the group may change the rules', otherwise: 'the group has no say over the rules' },
  target_policy: { waitsIf: 'it cuts off a say over the rules, or lets it through', otherwise: 'it cuts off no say over the rules' },
  source: { waitsIf: "the domain's programs get rows of it, or whom the other log names in an audience may change the rules", otherwise: 'no program of the domain reads it, and the page gives no audience of that log a say' },
  seated: { carriesOut: "what the page gave the other log's audience, which waited if it had to" },
  invite: { waitsIf: 'whoever takes it may change the rules, or could before as anybody signed in', otherwise: 'it gives no say over the rules and takes none' },
  approve_join: { waitsIf: 'the role it gives may change the rules, or the page names by it somebody who may change them as anybody signed in', otherwise: "it gives no say, and a device signs in a ledger by the ledger's own list" },
  ban: { waitsIf: "one alone bans somebody with a say over the rules; the governors' quorum does it at once", otherwise: "it does not count for a ledger's entries" },
  revoke_device: { waitsIf: "one alone removes another governor's device; its own person or the governors' quorum does it at once", otherwise: "a ledger's entries go by the ledger's own list of devices" },
  remove_person: { waitsIf: 'the person has a say over the rules, or would have one as anybody signed in', otherwise: "a ledger's entries go by the ledger's own list of devices" },
  revoke_keyring: { waitsIf: "one alone takes back a keyring of another governor, or one that is nobody's and has a say itself; its own person or the governors' quorum does it at once", otherwise: 'nobody loses a way back to a say over the rules' },
  recover: { carriesOut: 'the guardians, whom the log named, give back what the lost device held' },
  stands: { carriesOut: 'the way the finality names: whoever may validate says that they would' },
  present: { carriesOut: 'the way the finality names: whoever was there and is drawn votes' },
  redeem: { carriesOut: 'the invitation, which waited if it had to' },
  propose: { carriesOut: 'nothing by itself: what it proposes has rows of its own' },
  voice: { carriesOut: 'nothing by itself: what was proposed has rows of its own' },
  carry_out: { carriesOut: 'what was decided, once its notice is over' },
  outcome: { carriesOut: 'nothing by itself: it says what came of a vote, and the change waits from then on' },
  withdraw_proposal: { atOnce: 'the rules stay as they are' },
  // Who is on the page
  admit: { atOnce: 'it gives no say: that takes a grant, and a device speaks for an account only once its person let it in' },
  responsible: { atOnce: 'a job has no say over the rules, whoever answers for it' },
  accept: { atOnce: 'a job has no say over the rules, whoever answers for it' },
  join: { atOnce: 'it gives what the account holds already' },
  open_join: { atOnce: 'it gives what everybody holds already' },
  revoke_invite: { atOnce: 'somebody does not come to a say; nobody loses one' },
  decline_join: { atOnce: 'the rules stay as they are' },
  admission_mode: { atOnce: 'how one comes to a page, not what one may do there' },
  approval_scope: { atOnce: 'how one comes to a page, not what one may do there' },
  default_role: { atOnce: 'it gives nobody anything: the approval that uses it has its own row' },
  'settings.limits': { waitsIf: 'it changes the fuel of a fact of the domain', otherwise: "a ledger's entries are not counted against what guests may write" },
  hosts: { atOnce: 'where the log lies, not what it says' },
  recovery_request: { atOnce: 'it only asks' },
  recovery_number: { atOnce: 'it only lets two people compare' },
  recovery_share: { atOnce: 'it only hands on a share' },
  cancel_recovery: { atOnce: 'the rules stay as they are' },
  seat_secret: { atOnce: 'it changes how somebody shows a right, not who holds one' },
  new_seat: { atOnce: 'the person counts as somebody new, and may do what they could before' },
  refresh: { atOnce: 'it writes anew what holds already' },
  audience: { atOnce: 'it is a question others may ask, and gives nobody an answer' },
  // What is shown and who can open it
  withdraw: { refused: 'nobody takes an entry out of a ledger, not even its author' },
  hide: { atOnce: 'the content goes and the outcome stays' },
  release: { atOnce: 'the page, not the program' },
  unrelease: { atOnce: 'the page, not the program' },
  route: { atOnce: 'which page somebody sees' },
  branch_policy: { atOnce: 'which page somebody sees' },
  display_name: { atOnce: 'a name decides nothing' },
  wrap_key: { atOnce: 'it decides who can open an entry, not what it does' },
  member_wrap_key: { atOnce: 'it decides who can open an entry, not what it does' },
  group_epoch: { atOnce: 'an entry counts whatever epoch it is sealed under' },
  group_pseudonyms: { atOnce: 'it decides how authors are shown' },
  circle: { atOnce: 'it decides who can open a cell, and gives no say' },
  law_policy: { waits: 'who may vouch for or convict a program under a law' },
  law_commit: { atOnce: 'a checker commits to its own run and lets nothing in by itself' },
  law_show: { atOnce: 'it records a shown program under a law; binding or beginning a topic decides when it runs' },
  law_convict: { atOnce: 'it permanently convicts a false claim so a convicted program stops at once' },
}

/** The rows of what a statement does. */
export const rowsOf = (a: { readonly relation: AuthorityRelation }): readonly ChangeRow[] => kindsOf(a).map(kind => CHANGES[kind as ChangeKind])

/** The capabilities with which somebody can change the rules, or sign for what is final. */
const SAY = ['anchor', 'bind', 'govern', 'seal'] as const
/** Somebody with a say over the rules: a device, an account, or whoever another service names (`org:`, `@anyone`). */
interface Governor {
  readonly subject: string
  readonly role: string
  readonly target: string
  readonly untilMs?: number
  /** For `@signed-in` on the page: the accounts it is not for, as the page names them (docs/AUTHORITY_MODEL.md §2.5). */
  readonly except?: readonly string[]
}

/** All of the authority that can reach the outcome of an entry of `domain`. A ledger is judged by this and by nothing else of it. */
export interface DomainRules {
  readonly programs: readonly BindRegister[]
  readonly finality: { readonly verifier: VerifierBinding; readonly rulesMs: number | undefined } | undefined
  /** Whose signatures close it, by the log's steps (`signers.ts`). */
  readonly closers: SignerList | undefined
  readonly privacy: DomainPrivacy | undefined
  readonly uses: readonly string[]
  /** Most fuel one fact may spend. */
  readonly fuel: number
  readonly registry: readonly (readonly [string, RegistrySegment])[]
  readonly authorityRules: unknown
  readonly retention: AuthorityRegisters['historyRetention']
  /** What of the domain changes only with an approval, and whose: its programs are told (`tx.approved`). */
  readonly approval: { readonly rule: ApprovalRule; readonly by: readonly string[] } | null
  readonly seals: readonly string[]
  readonly quorum: AuthorityRegisters['quorum']
  readonly lawPolicy: AuthorityRegisters['lawPolicy']
  readonly guardians: AuthorityRegisters['guardians']
  /** Who confirms accounts, where that isn't as the genesis has it. */
  readonly issuers: AuthorityRegisters['issuers']
  readonly governors: readonly Governor[]
  /** Governors who are banned: they keep their place and cannot use it. */
  readonly silenced: readonly string[]
  /** The other logs that say who is in a group with a say, and by which rule. */
  readonly sources: readonly (readonly [string, unknown])[]
  /** The other logs whose rows its programs get. */
  readonly goesBy: readonly (readonly [string, unknown])[]
}

const byName = <T>(entries: Iterable<readonly [string, T]>): (readonly [string, T])[] => [...entries].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
const least = (a?: number, b?: number): number | undefined => (a === undefined ? b : b === undefined ? a : Math.min(a, b))

/** The caps of `role` that give a say. */
function sayOf(regs: AuthorityRegisters, role: string): readonly string[] {
  const caps = regs.roleDefs.get(role)?.caps ?? []
  return SAY.filter(cap => caps.includes(cap))
}

/** Whether one of the bindings of `domain` stands for `topic`: by its name, or by one like `account/*`. */
const names = (bound: ReadonlySet<string>, topic: string, domain: string): boolean => bound.has(topic) || bound.has(templateOf(topic, domain) ?? topic)

/** Who has a say on `domain`: groups taken apart, each with the time after which it ends. */
function governorsOf(regs: AuthorityRegisters, domain: string, topics: ReadonlySet<string>): Governor[] {
  const out = new Map<string, Governor>()
  const take = (subject: string, role: string, target: string, untilMs: number | undefined, seen: ReadonlySet<string>): void => {
    if (!subject.startsWith('grp:')) {
      out.set(JSON.stringify([subject, role, target, untilMs ?? null]), { subject, role, target, ...(untilMs !== undefined ? { untilMs } : {}) })
      return
    }
    if (seen.has(subject)) return
    for (const m of regs.groupMembers.values()) if (m.group === subject) take(m.member, role, target, least(untilMs, m.untilMs), new Set([...seen, subject]))
  }
  for (const g of regs.grants.values()) {
    const reaches = g.target === 'page' || g.target === topicTarget(domain) || (g.target.startsWith('topic:') && names(topics, g.target.slice(6), domain))
    if (reaches && sayOf(regs, g.role).length > 0) take(g.subject, g.role, g.target, g.untilMs, new Set())
  }
  // Whoever approves a proposal has a say through that alone
  const approvers = regs.quorum?.approvers
  if (approvers === 'signers') for (const d of Object.keys(regs.signers.devices)) take(deviceSubjectOf(principalOf(d)), 'approver', 'page', undefined, new Set())
  else for (const name of [approvers ?? []].flat()) if (!name.startsWith('holders:')) take(name, 'approver', 'page', undefined, new Set())
  const governors = [...out].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, g]) => g)
  if (!governors.some(everybodys)) return governors
  const except = [...new Set([...regs.grants.values()].filter(({ subject, target }) => target === PAGE && subject.startsWith('acct:')).map(({ subject }) => subject))].sort()
  return governors.map(g => (everybodys(g) ? { ...g, except } : g))
}

/** A say that everybody signed in has through the page, but for those whom the page names. */
const everybodys = (g: Governor): boolean => g.subject === SIGNED_IN && g.target === PAGE
/** Whether `account` has a say: its own, or everybody's. */
const hasSay = (governors: readonly Governor[], account: string): boolean =>
  governors.some(g => g.subject === `acct:${account}` || (g.subject === SIGNED_IN && g.except?.includes(`acct:${account}`) !== true))

export function domainRules(regs: AuthorityRegisters, domain: string): DomainRules {
  const programs = [...regs.bindings.values()].filter(b => b.domain === domain).sort((a, b) => (a.topics[0]! < b.topics[0]! ? -1 : 1))
  const topics = new Set(programs.flatMap(b => b.topics))
  const uses = regs.domainUses.get(domain)?.at(-1)?.uses ?? []
  const governors = governorsOf(regs, domain, topics), finality = regs.domainFinality.get(domain)?.at(-1)
  const cutHere = (target: string) => target === topicTarget(domain) || (target.startsWith('topic:') && names(topics, target.slice(6), domain))
  return {
    programs,
    finality: finality && { verifier: finality.verifier, rulesMs: finality.rulesMs },
    closers: regs.signerLists.get(`closings:${domain}`) ?? regs.signerLists.get('closings'),
    privacy: regs.domainPrivacy.get(domain)?.at(-1)?.privacy,
    uses,
    fuel: fuelOf(regs.domains.get(domain)?.limits),
    registry: uses.flatMap(name => { const entry = regs.registry.get(name)?.at(-1); return entry === undefined ? [] : [[name, entry] as const] }),
    authorityRules: regs.authorityRules.at(-1),
    retention: regs.historyRetention,
    approval: regs.approval?.on.some(t => t.startsWith('topic:') && names(topics, t.slice(6), domain)) ? { rule: regs.approval, by: approvalKeys(regs, regs.approval) } : null,
    seals: [...regs.seals, ...[...regs.cuts].filter(cutHere).map(t => `cut:${t}`)].filter(s => !s.startsWith('release:')).sort(),
    quorum: regs.quorum,
    lawPolicy: regs.lawPolicy,
    guardians: regs.guardians,
    issuers: regs.issuers,
    governors: governors.map(g => ({ ...g, caps: sayOf(regs, g.role) })),
    silenced: [...new Set([...governors.map(g => g.subject).filter(s => regs.banned.has(s)),
      ...[...regs.banned].filter(b => b.startsWith('acct:') && hasSay(governors, b.slice(5)))])].sort(),
    sources: byName([...regs.sources].filter(([name]) => governors.some(g => fromOf(g.subject)?.source === name)).map(([name, s]) => [name, (s.record as { readonly rule: unknown }).rule] as const)),
    goesBy: byName([...regs.domainSources].filter(([key]) => key.slice(key.indexOf('/') + 1) === domain)),
  }
}

/**
 * An invitation is a say somebody can come to: a new one counts, one that goes does not. Where everybody signed in has a say, each one counts:
 * whoever takes it is named by it, and has then only the say of its role.
 */
function newInvitations(before: AuthorityRegisters, after: AuthorityRegisters, governors: readonly Governor[]): boolean {
  for (const [id, i] of after.invites) if (!before.invites.has(id) && (sayOf(after, i.role).length > 0 || governors.some(everybodys))) return true
  return false
}

/** A device or keyring that `author` took from another account with a say, or a keyring of nobody's that has one by its scope. */
function takesAnothersDevice(before: AuthorityRegisters, after: AuthorityRegisters, governors: readonly Governor[], author: PrincipalId): boolean {
  const accountOf = (hex: PrincipalId) => before.accounts.get(hex) ?? before.keyringOwners.get(hex)?.accountId
  const mine = accountOf(author)
  for (const hex of after.revoked.keys()) {
    if (before.revoked.has(hex) || hex === author) continue
    const account = accountOf(hex)
    if (account !== undefined && account === mine) continue
    if (account !== undefined && hasSay(governors, account)) return true
    const scope = before.keyringScopes.get(hex)
    if (scope !== undefined && governors.some(g => g.subject === keyringSubject(scope))) return true
  }
  return false
}

export const same = (a: unknown, b: unknown): boolean => {
  if (a === b) return true
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false
  if (Array.isArray(a) !== Array.isArray(b)) return false
  const [x, y] = [a as Record<string, unknown>, b as Record<string, unknown>]
  const keys = new Set([...Object.keys(x), ...Object.keys(y)])
  for (const k of keys) if (!same(x[k], y[k])) return false
  return true
}

/**
 * What `author` changed of the rules of `domain` from `before` to `after`: empty where the act holds at once. `byQuorum`: the governors'
 * quorum decided it. It stops a stolen key at once, and the number of voices it takes stays the same, counted from all governors.
 */
export function changedRules(before: AuthorityRegisters, after: AuthorityRegisters, domain: string, author: PrincipalId, byQuorum = false): readonly string[] {
  if (domain === AUTHORITY_DOMAIN) return []
  const [was, is] = [domainRules(before, domain), domainRules(after, domain)]
  const changed: string[] = (Object.keys(was) as (keyof DomainRules)[]).filter(k => !same(was[k], is[k]) && !(byQuorum && k === 'silenced'))
  if (newInvitations(before, after, is.governors)) changed.push('invitations')
  if (!byQuorum && takesAnothersDevice(before, after, was.governors, author)) changed.push('devices')
  return changed
}
