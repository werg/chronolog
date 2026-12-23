import { describe, expect, it } from 'vitest'
import { evaluateProgram, STANDARD_AUTHORITY_RULES } from '@chronolog/datalog'
import {
  ANYONE, NEVER, PAGE, SIGNED_IN, STANDARD_AUTHORITY_RULES_REF, STANDARD_ROLES, STANDARD_ROLES_REF, UNNAMED,
  capabilityProblem, directCohort, directGrant, isSomebody, listCohort, roleDominates, roleProblem, subjectKind, targetKind, type RoleDefinition,
} from './model.js'
import { AuthorityRulesError, analyzeAuthorityRules, authorityRuleSet } from './rules.js'
import {
  NOT_HELD, actsAs, authorityCounters, authorityInputFacts, can, capsOf, cohortUntil, cohortsOf, checkGrant, derivedFromResult, explain, governable, holders, holdsWithin,
  principal, resetAuthorityCounters, subjectsOf, undominated, type AuthorityState, type Until,
} from './evaluator.js'

const pid = (n: number): string => `pid:${n.toString(16).padStart(64, '0')}`

interface Page {
  grants?: [string, string, string, number?][]
  members?: [string, string, number?][]
  accounts?: [string, string][]
  keyrings?: [string, string][]
  /** `[account id, org group, until]` */
  orgs?: [string, string, number?][]
  revoked?: string[]
  banned?: string[]
  topics?: Record<string, string>
  cuts?: string[]
  privateDomains?: string[]
  roles?: readonly RoleDefinition[]
  rules?: string
  agents?: string[]
  /** What works for somebody: a key or a job, and the person's account (null: nobody answers for it). */
  worksFor?: Record<string, string | null>
  /** The private domains of a key group. */
  keyDomains?: Record<string, string[]>
}

/** An authority state over `page`, derived by the rule set (the standard one unless `rules`). */
function stateOf(page: Page): AuthorityState {
  const roles = page.roles ?? STANDARD_ROLES
  const set = page.rules === undefined ? authorityRuleSet(STANDARD_AUTHORITY_RULES_REF, STANDARD_AUTHORITY_RULES) : analyzeAuthorityRules('custom', page.rules)
  const grants = (page.grants ?? []).map(([s, r, t, u]) => [s, r, t, u ?? NEVER] as const)
  const groupMembers = (page.members ?? []).map(([g, m, u]) => [g, m, u ?? NEVER] as const)
  const direct = grants.filter(g => isSomebody(g[0])).map(([s, r, t, u]) => [s, directCohort(r, t), u] as const)
  const result = evaluateProgram(set.analyzed, {
    facts: authorityInputFacts({
      grants: grants.filter(g => !isSomebody(g[0])),
      direct: new Set(direct.map(d => d[1])),
      roles,
      groupMembers,
      cuts: page.cuts ?? [],
    }, set.inputs),
  })
  const accounts = new Map(page.accounts ?? [])
  const pick = <T>(rows: readonly T[], key: (r: T) => boolean, out: (r: T) => Until): Until[] => rows.filter(key).map(out)
  return {
    ...derivedFromResult(result),
    accountOf: d => accounts.get(d),
    worksFor: s => page.worksFor?.[s],
    domainsOf: group => page.keyDomains?.[group] ?? [],
    devicesOf: a => [...accounts].filter(([, acct]) => acct === a).map(([d]) => d).sort(),
    keyringScopeOf: d => page.keyrings?.find(([k]) => k === d)?.[1],
    keyringsOf: scope => (page.keyrings ?? []).filter(([, s]) => s === scope).map(([d]) => d).sort(),
    attestedGroupsOf: a => pick(page.orgs ?? [], r => r[0] === a, r => [`org:${r[1]}`, r[2] ?? NEVER]),
    membersOf: g => pick(groupMembers, r => r[0] === g, r => [r[1], r[2]]),
    memberOf: m => pick(groupMembers, r => r[1] === m, r => [r[0], r[2]]),
    directOf: w => pick(direct, r => r[0] === w, r => [r[1], r[2]]),
    inDirect: c => pick(direct, r => r[1] === c, r => [r[0], r[2]]),
    isRevoked: d => page.revoked?.includes(d) ?? false,
    isBanned: s => page.banned?.includes(s) ?? false,
    domainOfTopic: t => page.topics?.[t],
    isCut: t => page.cuts?.includes(t) ?? false,
    roleCaps: r => roles.find(x => x.name === r)?.caps,
    isPrivateDomain: d => page.privateDomains?.includes(d) ?? false,
    grantsOf: (s, t) => grants.filter(g => g[0] === s && g[2] === t).map(g => [g[1], g[3]] as const),
    circleOf: () => undefined,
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
    // A direct cohort is no subject: no fact names one
    expect(subjectKind(directCohort('writer', PAGE))).toBeNull()
    expect(directGrant(directCohort('writer', 'topic:a@b'))).toEqual({ role: 'writer', target: 'topic:a@b' })
    expect(directGrant('grp:direct')).toBeNull()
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
    expect(refusal(`${STANDARD_AUTHORITY_RULES} relation target_cut(T) derived; target_cut(T) :- grant(_, _, T, _).`)).toBe('INPUT_DERIVED')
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
      orgs: [['bob', 'github-org:acme', 200]],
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
    expect(subjectsOf(s, carol, 0)).toEqual([carol, 'grp:oncall', ANYONE, 'grp:ops'])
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

  it('an account the page names has its own role there, not what every signed-in account has', () => {
    const [guest, member, anon, alone] = [pid(80), pid(81), pid(82), pid(83)]
    const accounts: [string, string][] = [[guest, 'guest'], [member, 'member'], [alone, 'alone']]
    const topics = { chat: 'talk', plan: 'work' }
    const open: Page = { accounts, topics, grants: [[owner, 'owner', PAGE], [SIGNED_IN, 'writer', PAGE], [SIGNED_IN, 'writer', 'topic:chat'], ['acct:guest', 'reader', PAGE, 100]] }
    const s = stateOf(open)
    expect([guest, member, anon].map(d => can(s, d, 'write', PAGE, 0))).toEqual([false, true, false])
    // Below the page, what `@signed-in` is granted counts for every account
    expect([guest, member, anon].map(d => can(s, d, 'write', 'topic:chat', 0))).toEqual([true, true, false])
    expect([guest, member].map(d => can(s, d, 'write', 'topic:plan', 0))).toEqual([false, true])
    // Past its end the grant still names the account: nobody becomes a writer by the clock
    expect(capsOf(s, guest, PAGE, 101)).toEqual([])
    expect(capsOf(s, member, PAGE, 101)).toEqual(['decide', 'read', 'write'])
    // A grant below the page, or a role in a group, names nobody
    const below = stateOf({ ...open, grants: [...open.grants!, ['acct:member', 'reader', 'topic:plan']], members: [['grp:readers', 'acct:alone']] })
    expect([member, alone].map(d => can(below, d, 'write', PAGE, 0))).toEqual([true, true])
    // One rule in every answer
    for (const [state, device] of [[s, guest], [s, member], [below, alone]] as const) {
      for (const target of [PAGE, 'topic:chat', 'topic:plan']) {
        for (const cap of ['read', 'write']) {
          const byCohort = cohortsOf(state, device).some(([c, until]) => Math.min(until, cohortUntil(state, c, [cap], target)) >= 0)
          expect(byCohort).toBe(can(state, device, cap, target, 0))
          expect(capsOf(state, device, target, 0).includes(cap)).toBe(byCohort)
          expect(explain(state, device, cap, target, 0) !== null).toBe(byCohort)
        }
      }
    }
    expect(explain(s, member, 'write', PAGE, 0)).toEqual({ subject: SIGNED_IN, target: PAGE, grants: [['writer', NEVER]] })
    const reads = stateOf({ ...open, roles: [...STANDARD_ROLES, { name: 'door', label: 'Door', caps: ['read', 'admit'] }], grants: [...open.grants!, [anon, 'door', PAGE]] })
    expect(undominated(reads, anon, 'acct:guest', 0)).toEqual({ cap: 'decide', target: 'topic:chat' })
    expect(undominated(reads, anon, 'acct:member', 0)).toEqual({ cap: 'decide', target: PAGE })
  })

  it('a grant crosses a cut only for a subject that governs the page itself', () => {
    const group = `keys:${'c'.repeat(64)}`
    const [ada, ben] = [pid(70), pid(71)]
    const page = (grants: NonNullable<Page['grants']>, members: NonNullable<Page['members']>): AuthorityState => stateOf({ grants, members, cuts: ['topic:vm/box', group], topics: { 'vm/box': 'machines' } })
    // The editors write, the board governs, and Ada is in both: neither group writes below the cut by
    // itself, so she does not, though she writes above it and governs
    const roles = [...STANDARD_ROLES, { name: 'chair', label: 'Chair', caps: ['govern'] }]
    const apart = stateOf({ roles, grants: [['grp:editors', 'writer', PAGE], ['grp:board', 'chair', PAGE]], members: [['grp:editors', ada], ['grp:board', ada], ['grp:editors', ben]], cuts: ['topic:vm/box', group], topics: { 'vm/box': 'machines' } })
    expect([can(apart, ada, 'write', PAGE, 0), can(apart, ada, 'govern', PAGE, 0)]).toEqual([true, true])
    expect([can(apart, ada, 'write', 'topic:vm/box', 0), can(apart, ada, 'read', group, 0)]).toEqual([false, false])
    expect(capsOf(apart, ada, 'topic:vm/box', 0)).toEqual(['govern', 'read'])
    // One group that has both, by one role or two, crosses it
    const board = page([['grp:board', 'owner', PAGE]], [['grp:board', ada]])
    expect([can(board, ada, 'write', 'topic:vm/box', 0), can(board, ada, 'read', group, 0)]).toEqual([true, true])
    const two = stateOf({ roles, grants: [['grp:board', 'chair', PAGE], ['grp:board', 'writer', PAGE, 100]], members: [['grp:board', ada]], cuts: ['topic:vm/box'], topics: { 'vm/box': 'machines' } })
    expect([can(two, ada, 'write', 'topic:vm/box', 100), can(two, ada, 'write', 'topic:vm/box', 101)]).toEqual([true, false])
    // Nor do two grants to Ada herself, unless one role has both
    const hers = stateOf({ roles, grants: [[ada, 'chair', PAGE], [ada, 'writer', PAGE], [ben, 'owner', PAGE]], cuts: ['topic:vm/box'], topics: { 'vm/box': 'machines' } })
    expect([can(hers, ada, 'write', PAGE, 0), can(hers, ada, 'write', 'topic:vm/box', 0), can(hers, ben, 'write', 'topic:vm/box', 0)]).toEqual([true, false, true])
    // Governing ends the crossing when it ends
    const brief = stateOf({ roles, grants: [['grp:board', 'chair', PAGE, 50], ['grp:board', 'writer', PAGE]], members: [['grp:board', ada]], cuts: ['topic:vm/box'], topics: { 'vm/box': 'machines' } })
    expect([can(brief, ada, 'write', 'topic:vm/box', 50), can(brief, ada, 'write', 'topic:vm/box', 51), can(brief, ada, 'write', PAGE, 51)]).toEqual([true, false, true])
  })

  it('a device holds what its account holds, and nothing of its own beside it', () => {
    const [phone, laptop, key] = [pid(80), pid(81), pid(82)]
    const s = stateOf({ grants: [[phone, 'admin', PAGE], ['acct:ada', 'writer', PAGE], [key, 'reader', PAGE], ['org:github-org:acme', 'writer', 'topic:vm/box']],
      accounts: [[phone, 'ada'], [laptop, 'ada']], orgs: [['ada', 'github-org:acme', 100]], topics: { 'vm/box': 'machines' } })
    for (const device of [phone, laptop]) {
      expect(capsOf(s, device, PAGE, 0)).toEqual(['decide', 'read', 'write'])
      expect(subjectsOf(s, device, 0)).toEqual(['acct:ada', SIGNED_IN, 'org:github-org:acme', directCohort('writer', PAGE), ANYONE])
      expect(subjectsOf(s, device, 101)).toEqual(['acct:ada', SIGNED_IN, directCohort('writer', PAGE), ANYONE])
    }
    expect(capsOf(s, 'acct:ada', PAGE, 0)).toEqual(['decide', 'read', 'write'])
    expect([actsAs(s, phone), actsAs(s, key), actsAs(s, 'acct:ada')]).toEqual(['acct:ada', key, 'acct:ada'])
    // Removing one device leaves the other; removing the person leaves none
    const one = stateOf({ grants: [['acct:ada', 'writer', PAGE]], accounts: [[phone, 'ada'], [laptop, 'ada']], revoked: [phone] })
    expect([can(one, phone, 'read', PAGE, 0), can(one, laptop, 'read', PAGE, 0), can(one, 'acct:ada', 'read', PAGE, 0)]).toEqual([false, true, true])
    const person = stateOf({ grants: [['acct:ada', 'writer', PAGE], [ANYONE, 'reader', PAGE]], accounts: [[phone, 'ada'], [laptop, 'ada']], revoked: ['acct:ada'] })
    expect([phone, laptop, 'acct:ada'].map(d => can(person, d, 'read', PAGE, 0))).toEqual([false, false, false])
  })

  it('a cohort holds a right as long as somebody in nothing else would: over nesting, cuts, ends and several capabilities', () => {
    const s = stateOf({
      roles: STANDARD_ROLES,
      grants: [['grp:ops', 'admin', 'domain:machines', 500], ['grp:oncall', 'writer', 'topic:vm/box', 200], [SIGNED_IN, 'reader', PAGE]],
      members: [['grp:ops', 'grp:oncall', 300], ['grp:oncall', pid(12), 50], ['grp:oncall', SIGNED_IN, 20]],
      topics: { 'vm/box': 'machines' },
    })
    expect(cohortUntil(s, 'grp:oncall', ['write'], 'topic:vm/box')).toBe(300)
    expect(cohortUntil(s, 'grp:oncall', ['write', 'bind'], 'topic:vm/box')).toBe(300)
    expect(cohortUntil(s, 'grp:oncall', ['govern'], 'topic:vm/box')).toBe(NOT_HELD)
    // On the page itself `@signed-in` is whoever the page does not name
    expect([UNNAMED, SIGNED_IN].map(c => cohortUntil(s, c, ['read'], PAGE))).toEqual([NEVER, NOT_HELD])
    expect(cohortUntil(s, SIGNED_IN, ['write'], 'topic:vm/box')).toBe(20)
    expect(cohortUntil(s, 'grp:oncall', [], PAGE)).toBe(NOT_HELD)
    // What a person's groups give is the groups' cohort, not the person's own
    expect(cohortUntil(s, pid(12), ['write'], 'topic:vm/box')).toBe(NOT_HELD)
    expect(cohortsOf(s, pid(12))).toEqual([[pid(12), NEVER], ['grp:oncall', 50], [ANYONE, NEVER]])
    // Somebody's own grant is a cohort too: everybody granted that role there
    const own = stateOf({ grants: [[pid(12), 'writer', PAGE, 70], [pid(13), 'writer', PAGE]] })
    expect(cohortsOf(own, pid(12))).toEqual([[pid(12), NEVER], [directCohort('writer', PAGE), 70], [ANYONE, NEVER]])
    expect(cohortUntil(own, directCohort('writer', PAGE), ['read', 'write'], 'topic:x')).toBe(NEVER)
    expect(explain(own, pid(12), 'write', 'topic:x', 70)).toEqual({ subject: pid(12), target: PAGE, grants: [['writer', 70]] })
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

describe('what works for somebody', () => {
  const key = pid(6), other = pid(7), GROUP = 'c'.repeat(64)
  const lentTo = (extra: Page): AuthorityState => stateOf({
    grants: [['acct:ann', 'writer', PAGE, 100], [key, 'admin', PAGE], ['grp:bots', 'reader', 'topic:chat'], [listCohort('writer', 'home'), 'writer', PAGE], [SIGNED_IN, 'writer', PAGE]],
    members: [['grp:bots', other]], accounts: [[writer, 'ann']], worksFor: { [key]: 'ann', [other]: 'ann', 'acct:job': 'ann' }, topics: { chat: 'social' }, ...extra,
  })

  it('holds the lesser of what it was given and what its person holds, until the earlier end', () => {
    const state = lentTo({})
    expect([capsOf(state, key, PAGE, 50), capsOf(state, key, PAGE, 101)]).toEqual([['decide', 'read', 'write'], []])
    expect(capsOf(state, writer, PAGE, 50)).toEqual(['decide', 'read', 'write'])
    // Through a group too, and only where the group leads
    expect([can(state, other, 'read', 'topic:chat', 50), can(state, other, 'write', 'topic:chat', 50), can(state, other, 'read', PAGE, 50)]).toEqual([true, false, false])
    expect(holders(state, 'write', PAGE, 50).principals).toEqual([writer, key].sort())
    expect(cohortUntil(state, 'job:job', ['read'], PAGE)).toBe(NOT_HELD)
    expect(cohortUntil(lentTo({ grants: [['acct:ann', 'writer', PAGE, 100], ['acct:job', 'reader', PAGE, 60]] }), 'job:job', ['read'], PAGE)).toBe(60)
    // A page only such a key governs is governed by nobody
    expect(governable(stateOf({ grants: [['acct:ann', 'owner', PAGE, 100], [key, 'owner', PAGE]], worksFor: { [key]: 'ann' } }))).toBe(false)
  })

  it('holds nothing for being signed in or on a list, and nothing once nobody answers for it', () => {
    const none = lentTo({ grants: [[SIGNED_IN, 'writer', PAGE], [listCohort('writer', 'home'), 'writer', PAGE]] })
    expect([capsOf(none, writer, PAGE, 50), capsOf(none, key, PAGE, 50)]).toEqual([['decide', 'read', 'write'], []])
    expect(capsOf(lentTo({ worksFor: { [key]: null } }), key, PAGE, 50)).toEqual([])
  })

  it('has a key only with all that it opens, and only where its person has it', () => {
    const page = (domains: string[], more: Page = {}) => lentTo({
      grants: [['acct:ann', 'writer', PAGE], ...domains.map((d): [string, string, string] => [key, 'reader', `domain:${d}`])], privateDomains: ['team', 'talk'], keyDomains: { [GROUP]: ['team', 'talk'] }, ...more,
    })
    const opens = (state: AuthorityState, who = key) => can(state, who, 'read', `keys:${GROUP}`, 50)
    expect([opens(page(['team'])), opens(page(['team', 'talk']))]).toEqual([false, true])
    expect(holders(page(['team', 'talk']), 'read', `keys:${GROUP}`, 50).principals).toContain(key)
    expect(opens(page(['team', 'talk'], { cuts: [`keys:${GROUP}`] }))).toBe(false)
  })

  it('writes within a domain where it writes a topic of it', () => {
    const state = lentTo({ grants: [['acct:ann', 'writer', PAGE], [key, 'writer', 'topic:chat']] })
    expect([holdsWithin(state, key, 'write', 50), holdsWithin(state, key, 'write', 50, 'social'), holdsWithin(state, key, 'write', 50, 'machines'), can(state, key, 'write', PAGE, 50)]).toEqual([true, true, false, false])
  })
})
