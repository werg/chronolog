import fc from 'fast-check'
import { evaluateProgram, STANDARD_AUTHORITY_RULES } from '@chronolog/datalog'
import { authorityInputFacts, can, derivedFromResult, type AuthorityState } from '@chronolog/authority/evaluator'
import { ANYONE, NEVER, PAGE, SIGNED_IN, STANDARD_AUTHORITY_RULES_REF, STANDARD_ROLES } from '@chronolog/authority/model'
import { authorityRuleSet } from '@chronolog/authority/rules'
import { describe, expect, it } from 'vitest'
import { check, prove } from './witness.js'
import { canByPaths, heldRow, type ShownRow, targetRow } from './rights.js'
import { treeOf } from './tree.js'

const pid = (n: number): string => `pid:${n.toString(16).padStart(64, '0')}`
const DEVICES = [1, 2, 3, 4].map(pid)
const TOPICS: Readonly<Record<string, string>> = { chat: 'social', pay: 'bank' }
const TARGETS = [PAGE, 'domain:social', 'domain:bank', 'topic:chat', 'topic:pay', 'topic:loose', `keys:${'b'.repeat(64)}`]
const SUBJECTS = [...DEVICES, 'acct:ann', 'acct:bob', 'grp:team', 'grp:board', ANYONE, SIGNED_IN, 'org:github-org:acme', 'keyring:recovery']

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
  members: fc.array(fc.tuple(fc.constantFrom('grp:team', 'grp:board'), fc.constantFrom(...DEVICES, 'acct:ann', 'grp:team', ANYONE, SIGNED_IN), until), { maxLength: 4 })
    .map(rows => rows.filter(r => !(r[0] === 'grp:team' && r[1] === 'grp:team'))),
  accounts: fc.uniqueArray(fc.tuple(fc.constantFrom(DEVICES[0]!, DEVICES[1]!), fc.constantFrom('ann', 'bob')), { selector: r => r[0], maxLength: 2 }),
  keyrings: fc.subarray([DEVICES[2]!]),
  orgs: fc.uniqueArray(fc.tuple(fc.constantFrom(DEVICES[0]!, DEVICES[1]!), until), { selector: r => r[0], maxLength: 2 }),
  revoked: fc.subarray(DEVICES.slice(0, 3), { maxLength: 1 }),
  banned: fc.subarray(['acct:ann', DEVICES[1]!], { maxLength: 1 }),
  cuts: fc.subarray(TARGETS.slice(1)),
  privateDomains: fc.subarray(['social', 'bank']),
})

/** The authority tree of a page, and a reader who sees it only through checked paths. */
function shownBy(state: AuthorityState): { readonly read: ShownRow; readonly asked: string[][] } {
  // Device 4 has no row of its own unless it holds something: a stranger
  const held = Object.fromEntries([...DEVICES, ANYONE].map(d => [d, heldRow(state, d)] as const).filter(([, row]) => Object.keys(row).length > 0))
  const tree = treeOf({ held, target: Object.fromEntries(TARGETS.slice(1).map(t => [t, targetRow(state, t)])) })
  const asked: string[][] = []
  return {
    asked,
    read: path => {
      asked.push([...path])
      const answer = check(tree.digest, path, prove(tree, path))
      if (answer.found === false) return undefined
      if (answer.found !== 'value') throw new Error('not a plain value')
      return answer.value
    },
  }
}

describe('a right shown by paths', () => {
  it('is the kernel\'s own answer, for grants, groups, expiry, cuts, removals and bans', () => {
    let yes = 0
    fc.assert(fc.property(page, p => {
      const state = stateOf(p)
      const { read } = shownBy(state)
      for (const device of DEVICES) {
        for (const target of TARGETS) {
          for (const cap of ['read', 'write', 'govern']) {
            for (const at of [5, 7, 11]) {
              const expected = can(state, device, cap, target, at)
              if (expected) yes += 1
              expect(canByPaths(read, device, cap, target, at), `${device.slice(-1)} ${cap} ${target} ${at}`).toBe(expected)
            }
          }
        }
      }
    }), { numRuns: 25 })
    expect(yes).toBeGreaterThan(50)
  })

  it('says no below a cut although the page grants it, and cannot be made to overlook the cut', () => {
    const none: Page = { grants: [[DEVICES[0]!, 'writer', PAGE, NEVER]], members: [], accounts: [], keyrings: [], orgs: [], revoked: [], banned: [], cuts: ['topic:pay'], privateDomains: [] }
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
