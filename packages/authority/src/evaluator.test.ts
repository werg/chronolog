import { describe, expect, it } from 'vitest'
import { evaluateProgram, STANDARD_AUTHORITY_RULES } from '@chronolog/datalog'
import {
  ANYONE, NEVER, PAGE, SIGNED_IN, STANDARD_AUTHORITY_RULES_REF, STANDARD_ROLES, STANDARD_ROLES_REF,
  capabilityProblem, roleDominates, roleProblem, subjectKind, targetKind, type RoleDefinition,
} from './model.js'
import { AuthorityRulesError, analyzeAuthorityRules, authorityRuleSet } from './rules.js'
import {
  authorityCounters, authorityInputFacts, can, capsOf, checkGrant, derivedFromResult, explain, governable, holders,
  principal, resetAuthorityCounters, subjectsOf, undominated, type AuthorityState, type Until,
} from './evaluator.js'

const pid = (n: number): string => `pid:${n.toString(16).padStart(64, '0')}`

interface Page {
  grants?: [string, string, string, number?][]
  members?: [string, string, number?][]
  accounts?: [string, string][]
  keyrings?: [string, string][]
  orgs?: [string, string, number?][]
  revoked?: string[]
  banned?: string[]
  topics?: Record<string, string>
  cuts?: string[]
  privateDomains?: string[]
  roles?: readonly RoleDefinition[]
  rules?: string
  agents?: string[]
}

/** An authority state over `page`, derived by the rule set (the standard one unless `rules`). */
function stateOf(page: Page): AuthorityState {
  const roles = page.roles ?? STANDARD_ROLES
  const set = page.rules === undefined ? authorityRuleSet(STANDARD_AUTHORITY_RULES_REF, STANDARD_AUTHORITY_RULES) : analyzeAuthorityRules('custom', page.rules)
  const grants = (page.grants ?? []).map(([s, r, t, u]) => [s, r, t, u ?? NEVER] as const)
  const groupMembers = (page.members ?? []).map(([g, m, u]) => [g, m, u ?? NEVER] as const)
  const result = evaluateProgram(set.analyzed, {
    facts: authorityInputFacts({
      grants,
      roles,
      groupMembers,
      actsAs: page.accounts ?? [],
      revoked: page.revoked ?? [],
      cuts: page.cuts ?? [],
    }, set.inputs),
  })
  const accounts = new Map(page.accounts ?? [])
  const pick = <T>(rows: readonly T[], key: (r: T) => boolean, out: (r: T) => Until): Until[] => rows.filter(key).map(out)
  return {
    ...derivedFromResult(result),
    accountOf: d => accounts.get(d),
    devicesOf: a => [...accounts].filter(([, acct]) => acct === a).map(([d]) => d).sort(),
    keyringScopeOf: d => page.keyrings?.find(([k]) => k === d)?.[1],
    keyringsOf: scope => (page.keyrings ?? []).filter(([, s]) => s === scope).map(([d]) => d).sort(),
    attestedGroupsOf: d => pick(page.orgs ?? [], r => r[0] === d, r => [`org:${r[1]}`, r[2] ?? NEVER]),
    membersOf: g => pick(groupMembers, r => r[0] === g, r => [r[1], r[2]]),
    isRevoked: d => page.revoked?.includes(d) ?? false,
    isBanned: s => page.banned?.includes(s) ?? false,
    domainOfTopic: t => page.topics?.[t],
    isCut: t => page.cuts?.includes(t) ?? false,
    roleCaps: r => roles.find(x => x.name === r)?.caps,
    isPrivateDomain: d => page.privateDomains?.includes(d) ?? false,
    grantsOf: (s, t) => grants.filter(g => g[0] === s && g[2] === t).map(g => [g[1], g[3]] as const),
    accountKind: a => (page.agents?.includes(a) ? 'agent' : 'person'),
  }
}

const owner = pid(1)
const admin = pid(2)
const writer = pid(3)
const courier = pid(4)
const stranger = pid(5)

const basePage: Page = {
  grants: [
    [owner, 'owner', PAGE],
    [admin, 'admin', PAGE],
    [writer, 'writer', PAGE],
    [courier, 'courier', PAGE],
  ],
  topics: { chat: 'social', 'vm/box': 'machines' },
}

describe('vocabulary', () => {
  it('names subjects, targets, capabilities and roles, and refuses anything else', () => {
    expect([owner, 'acct:alice', `pn:${'a'.repeat(64)}`, 'grp:team', ANYONE, SIGNED_IN, 'org:github-org:acme'].map(subjectKind))
      .toEqual(['device', 'account', 'pseudonym', 'group', 'anyone', 'signed-in', 'org'])
    expect(['pid:12', 'alice', 'grp:', 'org:acme', 'acct:'].map(subjectKind)).toEqual([null, null, null, null, null])
    expect(['keyring:recovery', 'keyring:invite:x1', 'keyring:', 'keyring:Recovery'].map(subjectKind)).toEqual(['keyring', 'keyring', null, null])
    expect([PAGE, 'domain:social', 'topic:vm/box', `keys:${'b'.repeat(64)}`, 'branch:main'].map(targetKind))
      .toEqual(['page', 'domain', 'topic', 'keys', 'branch'])
    expect(['pages', 'topic:', 'keys:nothex', 'machine:x'].map(targetKind)).toEqual([null, null, null, null])
    expect(capabilityProblem('os.login')).toBeNull()
    expect(capabilityProblem('admin')).toMatch(/unknown capability admin/u)
    expect(roleProblem({ name: 'member', label: 'Member', caps: ['read', 'write'] })).toBeNull()
    expect(roleProblem({ name: 'member', label: 'Member', caps: ['write', 'read'] })).toMatch(/sorted/u)
    expect(STANDARD_ROLES_REF).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
  })

  it('orders the standard roles by capability sets: owner > admin > courier, admin > writer > reader, and a courier does not write', () => {
    const r = Object.fromEntries(STANDARD_ROLES.map(x => [x.name, x]))
    expect(roleDominates(r['owner']!, r['admin']!)).toBe(true)
    expect(roleDominates(r['admin']!, r['owner']!)).toBe(false)
    expect(roleDominates(r['admin']!, r['courier']!)).toBe(true)
    expect(roleDominates(r['admin']!, r['writer']!)).toBe(true)
    expect(roleDominates(r['writer']!, r['reader']!)).toBe(true)
    expect(roleDominates(r['courier']!, r['writer']!)).toBe(false)
    expect(roleDominates(r['writer']!, r['courier']!)).toBe(false)
    expect(r['owner']!.caps).toHaveLength(10)
  })
})

describe('rule sets', () => {
  it('analyzes the standard set, and a custom set that derives more', () => {
    expect([...authorityRuleSet(STANDARD_AUTHORITY_RULES_REF, STANDARD_AUTHORITY_RULES).inputs].sort()).toEqual(['grant', 'group_member', 'role_cap'])
    // Writers of the social domain also courier its key group
    const custom = `${STANDARD_AUTHORITY_RULES}
      subject_cap(S, "courier", "keys:default", U) :- subject_cap(S, "write", "domain:social", U).`
    const state = stateOf({ ...basePage, grants: [[writer, 'writer', 'domain:social']], rules: custom })
    expect(can(state, writer, 'courier', 'keys:default', 0)).toBe(true)
    expect(can(stateOf({ ...basePage, grants: [[writer, 'writer', 'domain:social']] }), writer, 'courier', 'keys:default', 0)).toBe(false)
  })

  it('refuses malformed rule sets: missing outputs, a derived input, a wrong arity, a check, a builtin, unbounded recursion', () => {
    const refusal = (source: string): string => {
      try {
        analyzeAuthorityRules('x', source)
        return 'accepted'
      } catch (err) {
        expect(err).toBeInstanceOf(AuthorityRulesError)
        return (err as AuthorityRulesError).code
      }
    }
    expect(refusal('relation grant(S, R, T, U) base; relation subject_cap(S, C, T, U) derived; subject_cap(S, R, T, U) :- grant(S, R, T, U).')).toBe('OUTPUT_MISSING')
    expect(refusal(`${STANDARD_AUTHORITY_RULES} relation revoked(D) derived; revoked(S) :- grant(S, _, _, _).`)).toBe('INPUT_DERIVED')
    expect(refusal(STANDARD_AUTHORITY_RULES.replace('relation grant(Subject, Role, Target, Until) base;', 'relation grant(Subject, Role, Target) base;')
      .replace('grant(Subject, Role, Target, Until), role_cap', 'grant(Subject, Role, Target), role_cap(Role, Cap), grant(Subject, Role, Target), role_cap')))
      .toMatch(/INPUT_ARITY|UNSAFE|ARITY/u)
    expect(refusal(`${STANDARD_AUTHORITY_RULES} check if grant("x", "y", "z", 0);`)).toBe('CHECKS')
    expect(refusal(`${STANDARD_AUTHORITY_RULES} relation trusted(I) base; subject_cap(S, "read", "page", 0) :- trusted(S), attests(S, S).`)).toBe('HOST_HOOK')
    expect(refusal(`${STANDARD_AUTHORITY_RULES} subject_cap(S, C, T, V) :- subject_cap(S, C, T, U), V = U + 1.`)).toBe('UNBOUNDED_RECURSION')
    expect(refusal('this is not datalog')).not.toBe('accepted')
  })
})

describe('can', () => {
  it('derives capabilities from roles: owner all, admin no govern, writer writes, courier couriers but does not write', () => {
    const s = stateOf(basePage)
    expect(capsOf(s, owner, PAGE, 0)).toEqual(['admit', 'anchor', 'bind', 'courier', 'decide', 'govern', 'moderate', 'read', 'seal', 'write'])
    expect(capsOf(s, admin, PAGE, 0)).toEqual(['admit', 'anchor', 'bind', 'courier', 'decide', 'read', 'write'])
    expect(capsOf(s, writer, 'topic:chat', 0)).toEqual(['decide', 'read', 'write'])
    expect(capsOf(s, courier, PAGE, 0)).toEqual(['courier', 'read'])
    expect(can(s, courier, 'write', 'topic:chat', 0)).toBe(false)
    expect(capsOf(s, stranger, PAGE, 0)).toEqual([])
  })

  it('reaches devices through accounts, sign-ins, organization groups and nested groups, and stops at expiry', () => {
    const alice = pid(10)
    const bob = pid(11)
    const carol = pid(12)
    const dave = pid(13)
    const s = stateOf({
      ...basePage,
      grants: [
        [dave, 'writer', PAGE, 400],
        ['acct:alice', 'writer', 'domain:social'],
        [SIGNED_IN, 'reader', PAGE],
        ['org:github-org:acme', 'writer', 'topic:vm/box'],
        ['grp:ops', 'admin', 'domain:machines', 500],
      ],
      accounts: [[alice, 'alice'], [bob, 'bob']],
      orgs: [[bob, 'github-org:acme', 200]],
      members: [['grp:ops', 'grp:oncall', 300], ['grp:oncall', carol]],
    })
    expect(can(s, alice, 'write', 'topic:chat', 0)).toBe(true)
    expect(can(s, alice, 'read', PAGE, 0)).toBe(true)
    expect(can(s, carol, 'read', PAGE, 0)).toBe(false)
    expect(can(s, bob, 'write', 'topic:vm/box', 200)).toBe(true)
    expect(can(s, bob, 'write', 'topic:vm/box', 201)).toBe(false)
    // carol is in oncall, which is in ops until 300; ops admins machines until 500
    expect(can(s, carol, 'bind', 'topic:vm/box', 300)).toBe(true)
    expect(can(s, carol, 'bind', 'topic:vm/box', 301)).toBe(false)
    expect(subjectsOf(s, carol, 0)).toEqual([carol, ANYONE, 'grp:oncall', 'grp:ops'])
    // A grant's own expiry
    expect(can(s, dave, 'write', 'topic:chat', 400)).toBe(true)
    expect(can(s, dave, 'write', 'topic:chat', 401)).toBe(false)
  })

  it('reaches keyrings through their scope, never through an account or a sign-in, and lists them as holders', () => {
    const [kept, other, removed, alice] = [pid(60), pid(61), pid(62), pid(63)]
    const s = stateOf({
      ...basePage,
      grants: [['keyring:recovery', 'reader', `keys:${'c'.repeat(64)}`], ['keyring:recovery', 'owner', PAGE], [SIGNED_IN, 'writer', PAGE]],
      accounts: [[alice, 'alice']],
      keyrings: [[kept, 'recovery'], [other, 'central'], [removed, 'recovery']],
      revoked: [removed],
    })
    expect(subjectsOf(s, kept, 0)).toEqual([kept, 'keyring:recovery', ANYONE])
    expect(can(s, kept, 'read', `keys:${'c'.repeat(64)}`, 0)).toBe(true)
    expect(can(s, kept, 'govern', PAGE, 0)).toBe(true)
    // Another scope's keyring, a removed one and an account's device hold none of it
    expect(can(s, other, 'read', `keys:${'c'.repeat(64)}`, 0)).toBe(false)
    expect(can(s, other, 'write', PAGE, 0)).toBe(false)
    expect(can(s, removed, 'read', PAGE, 0)).toBe(false)
    expect(can(s, alice, 'govern', PAGE, 0)).toBe(false)
    expect(holders(s, 'govern', PAGE, 0).principals).toEqual([kept])
    expect(principal(s, 'keyring:recovery')).toEqual({ kind: 'keyring' })
    // The scope governs while one of its keyrings is left
    expect(governable(stateOf({ grants: [['keyring:recovery', 'owner', PAGE]], keyrings: [[kept, 'recovery']] }))).toBe(true)
    expect(governable(stateOf({ grants: [['keyring:recovery', 'owner', PAGE]], keyrings: [[kept, 'recovery']], revoked: [kept] }))).toBe(false)
    expect(governable(stateOf({ grants: [['keyring:recovery', 'owner', PAGE]] }))).toBe(false)
  })

  it('a revoked device, and a banned device or account, holds nothing', () => {
    const alice = pid(10)
    const s = (extra: Page): AuthorityState => stateOf({ ...basePage, grants: [['acct:alice', 'admin', PAGE], [writer, 'writer', PAGE]], accounts: [[alice, 'alice']], ...extra })
    expect(can(s({}), alice, 'admit', PAGE, 0)).toBe(true)
    expect(can(s({ revoked: [alice] }), alice, 'read', PAGE, 0)).toBe(false)
    expect(can(s({ banned: ['acct:alice'] }), alice, 'read', PAGE, 0)).toBe(false)
    expect(can(s({ banned: [writer] }), writer, 'read', PAGE, 0)).toBe(false)
  })

  it('an inheritance cut keeps non-read capabilities from above to govern holders, and leaves read alone', () => {
    const member = pid(20)
    const s = stateOf({ ...basePage, grants: [...basePage.grants!, [member, 'writer', 'topic:vm/box']], cuts: ['topic:vm/box'] })
    expect(can(s, writer, 'write', 'topic:vm/box', 0)).toBe(false)
    expect(can(s, writer, 'read', 'topic:vm/box', 0)).toBe(true)
    expect(can(s, admin, 'bind', 'topic:vm/box', 0)).toBe(false)
    expect(can(s, owner, 'bind', 'topic:vm/box', 0)).toBe(true)
    expect(can(s, member, 'write', 'topic:vm/box', 0)).toBe(true)
    expect(can(s, writer, 'write', 'topic:chat', 0)).toBe(true)
  })

  it('a cut on a key group or in a private domain limits read too: only grants below it, or governing the page', () => {
    const group = `keys:${'c'.repeat(64)}`
    const member = pid(21)
    const s = stateOf({
      ...basePage,
      grants: [...basePage.grants!, [member, 'reader', group], [member, 'reader', 'topic:chat']],
      cuts: [group, 'topic:chat', 'topic:vm/box'],
      privateDomains: ['social'],
    })
    // The key group: page readers no longer get its keys, its own reader and the owner do
    expect(can(s, writer, 'read', group, 0)).toBe(false)
    expect(can(s, admin, 'read', group, 0)).toBe(false)
    expect(can(s, member, 'read', group, 0)).toBe(true)
    expect(can(s, owner, 'read', group, 0)).toBe(true)
    expect(capsOf(s, writer, group, 0)).toEqual([])
    // A private topic likewise; a public one (vm/box in machines) still passes read down
    expect(can(s, writer, 'read', 'topic:chat', 0)).toBe(false)
    expect(can(s, member, 'read', 'topic:chat', 0)).toBe(true)
    expect(can(s, writer, 'read', 'topic:vm/box', 0)).toBe(true)
    // Without the cut, every page reader reads the group
    expect(can(stateOf(basePage), writer, 'read', group, 0)).toBe(true)
  })

  it('counts lookups exactly, and as many for a page of 10 members as for one of 1,000', () => {
    const big = (n: number): AuthorityState => stateOf({
      ...basePage,
      grants: [...basePage.grants!, ...Array.from({ length: n }, (_, i) => [pid(1000 + i), 'writer', PAGE] as [string, string, string])],
    })
    const counts = [10, 1000].map(n => {
      const s = big(n)
      resetAuthorityCounters()
      expect(can(s, pid(1000 + n - 1), 'write', 'topic:chat', 0)).toBe(true)
      return authorityCounters.lookups
    })
    // A device signed in as no account acts as itself and @anyone; topic:chat -> domain:social -> page
    expect(counts).toEqual([5, 5])
  })
})

describe('checkGrant', () => {
  it('needs admit and every capability of the role: an admin appoints admins but never owners', () => {
    const s = stateOf(basePage)
    expect(checkGrant(s, admin, { subject: stranger, role: 'admin', target: PAGE }, 0)).toEqual({ ok: true })
    expect(checkGrant(s, admin, { subject: stranger, role: 'owner', target: PAGE }, 0))
      .toEqual({ ok: false, code: 'AUTHORITY_UNAUTHORIZED', reason: 'granting owner needs govern on page' })
    expect(checkGrant(s, writer, { subject: stranger, role: 'reader', target: PAGE }, 0))
      .toEqual({ ok: false, code: 'AUTHORITY_UNAUTHORIZED', reason: 'granting on page needs admit there' })
    expect(checkGrant(s, admin, { subject: stranger, role: 'boss', target: PAGE }, 0).ok).toBe(false)
    expect(checkGrant(s, admin, { subject: 'nobody', role: 'reader', target: PAGE }, 0).ok).toBe(false)
  })

  it('refuses anchor to an unbounded subject, and a read grant under a cut in a public domain', () => {
    const s = stateOf({ ...basePage, cuts: ['topic:vm/box', 'topic:chat'], privateDomains: ['social'] })
    expect(checkGrant(s, owner, { subject: SIGNED_IN, role: 'admin', target: PAGE }, 0))
      .toMatchObject({ ok: false, code: 'AUTHORITY_ANCHOR_UNBOUNDED' })
    expect(checkGrant(s, owner, { subject: 'grp:ops', role: 'admin', target: PAGE }, 0)).toEqual({ ok: true })
    expect(checkGrant(s, owner, { subject: stranger, role: 'reader', target: 'topic:vm/box' }, 0))
      .toEqual({ ok: false, code: 'AUTHORITY_READ_NOT_PRIVATE', reason: 'Make this private to limit who can read it' })
    expect(checkGrant(s, owner, { subject: stranger, role: 'writer', target: 'topic:vm/box' }, 0)).toEqual({ ok: true })
    expect(checkGrant(s, owner, { subject: stranger, role: 'reader', target: 'topic:chat' }, 0)).toEqual({ ok: true })
    expect(checkGrant(s, owner, { subject: stranger, role: 'reader', target: 'topic:vm/box' }, 0, { revoke: true })).toEqual({ ok: true })
  })

  it('whole-subject dominance: an admin removes a writer but not the owner, and not a member of a stronger group', () => {
    const s = stateOf({ ...basePage, grants: [...basePage.grants!, ['grp:board', 'owner', PAGE]], members: [['grp:board', pid(30)]] })
    expect(undominated(s, admin, writer, 0)).toBeNull()
    expect(undominated(s, admin, owner, 0)).toEqual({ cap: 'govern', target: PAGE })
    expect(undominated(s, admin, pid(30), 0)).toEqual({ cap: 'govern', target: PAGE })
    expect(undominated(s, owner, 'grp:board', 0)).toBeNull()
  })
})

describe('holders, explain, principal and the non-bricking probe', () => {
  it('lists holders expanded to devices, paged, with unbounded subjects apart', () => {
    const alice = pid(10)
    const alice2 = pid(13)
    const s = stateOf({
      ...basePage,
      grants: [...basePage.grants!, ['acct:alice', 'admin', 'domain:social'], [ANYONE, 'reader', PAGE], ['grp:ops', 'admin', PAGE]],
      accounts: [[alice, 'alice'], [alice2, 'alice']],
      members: [['grp:ops', pid(40)], ['grp:ops', pid(41), 10]],
      revoked: [alice2],
    })
    expect(holders(s, 'anchor', 'domain:social', 0)).toEqual({ principals: [owner, admin, alice, pid(40), pid(41)].sort(), unbounded: [] })
    expect(holders(s, 'anchor', 'domain:social', 11).principals).not.toContain(pid(41))
    const first = holders(s, 'anchor', 'domain:social', 0, { limit: 2 })
    expect(first.principals).toHaveLength(2)
    const rest = holders(s, 'anchor', 'domain:social', 0, { after: first.next! })
    expect([...first.principals, ...rest.principals]).toEqual(holders(s, 'anchor', 'domain:social', 0).principals)
    expect(holders(s, 'read', PAGE, 0).unbounded).toEqual([ANYONE])
  })

  it('explains the grant path, and tells devices, agents and sets apart', () => {
    const bot = pid(50)
    const s = stateOf({ ...basePage, grants: [['acct:helper', 'writer', 'domain:social']], accounts: [[bot, 'helper']], agents: ['helper'] })
    expect(explain(s, bot, 'write', 'topic:chat', 0)).toEqual({ subject: 'acct:helper', target: 'domain:social', grants: [['writer', NEVER]] })
    expect(explain(s, bot, 'bind', 'topic:chat', 0)).toBeNull()
    expect(principal(s, bot)).toEqual({ kind: 'agent', account: 'helper' })
    expect(principal(s, 'grp:x')).toEqual({ kind: 'group' })
  })

  it('a page stays governable while a live principal holds govern', () => {
    expect(governable(stateOf(basePage))).toBe(true)
    expect(governable(stateOf({ ...basePage, revoked: [owner] }))).toBe(false)
    expect(governable(stateOf({ grants: [['acct:alice', 'owner', PAGE]] }))).toBe(true)
    expect(governable(stateOf({ grants: [['grp:board', 'owner', PAGE]] }))).toBe(false)
    expect(governable(stateOf({ grants: [['grp:board', 'owner', PAGE]], members: [['grp:board', owner]] }))).toBe(true)
    expect(governable(stateOf({ grants: [[owner, 'owner', PAGE, 100]] }))).toBe(false)
  })
})
