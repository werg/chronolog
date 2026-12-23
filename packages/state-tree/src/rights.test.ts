import * as fc from 'fast-check'
import { evaluateProgram, STANDARD_AUTHORITY_RULES } from '@chronolog/datalog'
import { authorityInputFacts, can, derivedFromResult, type AuthorityState } from '@chronolog/authority/evaluator'
import { ANYONE, NEVER, PAGE, SIGNED_IN, STANDARD_AUTHORITY_RULES_REF, STANDARD_ROLES, type SubjectKind, subjectKind } from '@chronolog/authority/model'
import { authorityRuleSet } from '@chronolog/authority/rules'
import { describe, expect, it } from 'vitest'
import { check, Tree } from './index.js'
import { canByPaths, heldRow, type ShownRow, targetRow } from './rights.js'

const pid = (n: number): string => `pid:${n.toString(16).padStart(64, '0')}`
const DEVICES = [1, 2, 3, 4].map(pid)
const TOPICS: Readonly<Record<string, string>> = { chat: 'social', pay: 'bank' }
const TARGETS = [PAGE, 'domain:social', 'domain:bank', 'topic:chat', 'topic:pay', 'topic:loose', `keys:${'b'.repeat(64)}`]
/** By the kernel's own list of kinds: a new one does not compile until it is here. The last device, account and pseudonym may be strangers. */
const BY_KIND: Readonly<Record<SubjectKind, readonly string[]>> = {
  device: DEVICES, account: ['acct:ann', 'acct:bob', 'acct:eve'], pseudonym: [`pn:${'c'.repeat(64)}`], group: ['grp:team', 'grp:board'],
  anyone: [ANYONE], 'signed-in': [SIGNED_IN], org: ['org:github-org:acme'], keyring: ['keyring:recovery'],
}
const SUBJECTS = Object.values(BY_KIND).flat()

interface Page {
  readonly grants: readonly (readonly [string, string, string, number])[]
  readonly members: readonly (readonly [string, string, number])[]
  readonly accounts: readonly (readonly [string, string])[]
  readonly keyrings: readonly string[]
  readonly orgs: readonly (readonly [string, number])[]
  readonly revoked: readonly string[]
  readonly banned: readonly string[]
  readonly cuts: readonly string[]
  readonly privateDomains: readonly string[]
}

/** The kernel's view of a page, by the standard rules (as in authority's evaluator.test.ts). */
function stateOf(page: Page): AuthorityState {
  const set = authorityRuleSet(STANDARD_AUTHORITY_RULES_REF, STANDARD_AUTHORITY_RULES)
  const accounts = new Map(page.accounts)
  const result = evaluateProgram(set.analyzed, {
    facts: authorityInputFacts({ grants: page.grants, roles: STANDARD_ROLES, groupMembers: page.members, actsAs: page.accounts, revoked: page.revoked, cuts: page.cuts }, set.inputs),
  })
  return {
    ...derivedFromResult(result),
    accountOf: d => accounts.get(d),
    devicesOf: a => page.accounts.filter(r => r[1] === a).map(r => r[0]),
    keyringScopeOf: d => (page.keyrings.includes(d) ? 'recovery' : undefined),
    keyringsOf: () => page.keyrings,
    attestedGroupsOf: d => page.orgs.filter(r => r[0] === d).map(r => ['org:github-org:acme', r[1]] as const),
    membersOf: g => page.members.filter(r => r[0] === g).map(r => [r[1], r[2]] as const),
    isRevoked: d => page.revoked.includes(d),
    isBanned: s => page.banned.includes(s),
    domainOfTopic: t => TOPICS[t],
    isCut: t => page.cuts.includes(t),
    roleCaps: r => STANDARD_ROLES.find(x => x.name === r)?.caps,
    isPrivateDomain: d => page.privateDomains.includes(d),
  }
}

const until = fc.constantFrom(5, 10, NEVER)
const page: fc.Arbitrary<Page> = fc.record({
  grants: fc.array(fc.tuple(fc.constantFrom(...SUBJECTS), fc.constantFrom(...STANDARD_ROLES.map(r => r.name)), fc.constantFrom(...TARGETS), until), { maxLength: 8 }),
  members: fc.array(fc.tuple(fc.constantFrom('grp:team', 'grp:board'), fc.constantFrom(...SUBJECTS.filter(s => s !== 'grp:board')), until), { maxLength: 4 })
    .map(rows => rows.filter(r => !(r[0] === 'grp:team' && r[1] === 'grp:team'))),
  accounts: fc.uniqueArray(fc.tuple(fc.constantFrom(DEVICES[0]!, DEVICES[1]!), fc.constantFrom('ann', 'bob')), { selector: r => r[0], maxLength: 2 }),
  keyrings: fc.subarray([DEVICES[2]!]),
  orgs: fc.uniqueArray(fc.tuple(fc.constantFrom(DEVICES[0]!, DEVICES[1]!), until), { selector: r => r[0], maxLength: 2 }),
  // Also what the kernel does not look at: a group that is banned, an account that is revoked
  revoked: fc.subarray(SUBJECTS, { maxLength: 2 }),
  banned: fc.oneof(fc.subarray(['acct:ann', DEVICES[1]!], { maxLength: 1 }), fc.subarray(SUBJECTS, { maxLength: 3 })),
  cuts: fc.subarray(TARGETS.slice(1)),
  privateDomains: fc.subarray(['social', 'bank']),
})

/** The authority tree of a page, and a reader who sees it only through checked paths. */
function shownBy(state: AuthorityState): { readonly read: ShownRow; readonly asked: string[][]; readonly missing: string[][] } {
  // Whoever holds nothing of their own and is no known key is a stranger, without a row
  const strangers = [DEVICES[3]!, 'acct:eve', ...BY_KIND.pseudonym]
  const bare = (s: string): boolean => !state.isBanned(s) && !state.isRevoked(s) && state.subjectCapsOf(s).length === 0 && state.groupsOf(s).length === 0
  const held = Object.fromEntries(SUBJECTS.filter(s => !(strangers.includes(s) && bare(s))).map(s => [s, heldRow(state, s)] as const))
  const tree = Tree.of({ held, target: Object.fromEntries(TARGETS.slice(1).map(t => [t, targetRow(state, t)])) })
  const asked: string[][] = []
  const missing: string[][] = []
  const known = new Map<string, unknown>()
  const look = (path: readonly string[]): unknown => {
    const answer = check(tree.root, path, tree.prove(path))
    if (answer.found !== false && answer.found !== 'value') throw new Error('not a plain value')
    return answer.found === false ? undefined : answer.value
  }
  return {
    asked, missing,
    read: path => {
      const name = JSON.stringify(path)
      if (!known.has(name)) known.set(name, look(path))
      asked.push([...path])
      if (known.get(name) === undefined) missing.push([...path])
      return known.get(name)
    },
  }
}

describe('a right shown by paths', () => {
  it('is the kernel\'s own answer for every kind of subject, over grants, groups, expiry, cuts, removals and bans', async () => {
    const count: Record<string, [yes: number, no: number, gone: number]> = {}
    await fc.assert(fc.asyncProperty(page, async p => {
      const state = stateOf(p)
      const { read } = shownBy(state)
      for (const subject of SUBJECTS) {
        const seen = count[subjectKind(subject)!] ??= [0, 0, 0]
        if (heldRow(state, subject).gone) seen[2] += 1
        for (const target of TARGETS) {
          for (const cap of ['read', 'write', 'govern']) {
            for (const at of [5, 7, 11]) {
              const expected = can(state, subject, cap, target, at)
              seen[expected ? 0 : 1] += 1
              expect(canByPaths(read, subject, cap, target, at), `${subject.slice(0, 12)}…${subject.slice(-1)} ${cap} ${target} ${at}`).toBe(expected)
            }
          }
        }
      }
    }), { numRuns: 60 })
    for (const kind of Object.keys(BY_KIND)) {
      expect(count[kind]![0], `${kind} may`).toBeGreaterThan(20)
      expect(count[kind]![1], `${kind} may not`).toBeGreaterThan(20)
      // Only these two can be sent away
      expect(count[kind]![2] > 0, `${kind} gone`).toBe(kind === 'device' || kind === 'account')
    }
  })

  const plain: Page = { grants: [], members: [], accounts: [], keyrings: [], orgs: [], revoked: [], banned: [], cuts: [], privateDomains: [] }

  it('looks at one field of one\'s own where everybody may, and a ban still counts', () => {
    const open: Page = { ...plain, grants: [[ANYONE, 'reader', 'topic:chat', NEVER], [DEVICES[0]!, 'writer', PAGE, NEVER]] }
    for (const [subject, own] of [[DEVICES[0]!, []], [DEVICES[3]!, [['held', DEVICES[3]!, 'gone']]]] as const) {
      const { read, asked, missing } = shownBy(stateOf(open))
      expect(canByPaths(read, subject, 'read', 'topic:chat', 1)).toBe(true)
      expect(asked.filter(p => p[1] === subject)).toEqual([['held', subject, 'gone']])
      // A key the page knows shows nobody beside it, a stranger one
      expect(missing).toEqual(own)
    }
    for (const subject of ['acct:ann', DEVICES[0]!]) {
      const { read } = shownBy(stateOf({ ...open, accounts: [[DEVICES[0]!, 'ann']], banned: ['acct:ann'] }))
      expect(canByPaths(read, subject, 'read', 'topic:chat', 1), subject).toBe(false)
      expect(canByPaths(read, DEVICES[1]!, 'read', 'topic:chat', 1)).toBe(true)
    }
  })

  it('gives an account what every sign-in has', () => {
    const state = stateOf({ ...plain, grants: [[SIGNED_IN, 'reader', 'topic:chat', NEVER]], accounts: [[DEVICES[0]!, 'ann']] })
    const { read } = shownBy(state)
    expect(heldRow(state, 'acct:ann')).toEqual(heldRow(state, DEVICES[0]!))
    expect(heldRow(state, 'acct:ann')).toHaveProperty(['topic:chat', 'read'], NEVER)
    expect(['acct:ann', 'acct:eve', DEVICES[0]!, DEVICES[1]!].map(s => canByPaths(read, s, 'read', 'topic:chat', 1))).toEqual([true, true, true, false])
  })

  it('says no below a cut although the page grants it, and cannot be made to overlook the cut', () => {
    const none: Page = { ...plain, grants: [[DEVICES[0]!, 'writer', PAGE, NEVER]], cuts: ['topic:pay'] }
    const { read, asked } = shownBy(stateOf(none))
    expect(canByPaths(read, DEVICES[0]!, 'write', 'topic:chat', 1)).toBe(true)
    asked.length = 0
    expect(canByPaths(read, DEVICES[0]!, 'write', 'topic:pay', 1)).toBe(false)
    expect(asked).toContainEqual(['target', 'topic:pay', 'cut'])
    // Leaving out any one row is an error, not an answer
    const rows = new Set(asked.map(p => JSON.stringify(p)))
    for (const left of rows) {
      const without: ShownRow = path => {
        if (JSON.stringify(path) === left) throw new Error(`ANSWER_ROW_MISSING: ${left}`)
        return read(path)
      }
      expect(() => canByPaths(without, DEVICES[0]!, 'write', 'topic:pay', 1), left).toThrow('ANSWER_ROW_MISSING')
    }
  })
})
