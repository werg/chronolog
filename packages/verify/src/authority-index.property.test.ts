/**
 * Layer 3: the state of a log's authority changes by what a fact changed.
 *
 * The root of the authority's state is made from the one before (`AuthorityRoots`), and a service stores
 * the registers as rows of which a fact writes only those it changed (`registerRowChanges`). After every
 * random authority fact (admissions, removals, powers of accounts and at other places, loans, agents, group
 * members and what fills a group, role definitions, wrap keys, group epochs and pseudonyms, invites, rules about what a place takes
 * from above, about who comes in and about how many agree, and proposals under them):
 *   - the root equals that of the same registers built whole, as a device starting from a checkpoint does;
 *   - the stored rows, read back in any order, are the same registers and take the next fact the same way.
 */
import { ACCOUNTS, GUEST, type Filled } from '@chronolog/authority'
import { RIGHTS_REF } from '@chronolog/authority/rights'
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { SIGN_INS, genesisSigners, QUICKJS_INTERPRETER_REF, STANDARD_WORDS_REF, AuthorityRegisters, AuthorityRoots, authorityRoot, applyAuthorityEntry, createAuthorityEntry, createLogIdentity, deviceSubjectOf, registerRowAt, registerRowChanges, registerRowPath, registersFromRows, agree, approvedFirst, onlyHere, ruleStatement, type AuthorityAssertion, type AuthorityGenesis, type RegisterRow, type RuleParams } from '@chronolog/peer-session'
import { admitAs, ending, grant, loan, wholeCheck } from '../../peer-session/src/authority-page.fixture.js'

function deviceHex(seed: string): string {
  let hex = ''
  for (let k = 0; k < 61; k++) hex += bytesToHex(sha256Sync(utf8(`${seed}:${k}`)))
  return hex
}
const sha = (s: string): string => bytesToHex(sha256Sync(utf8(s)))

const owner = createLogIdentity()
const DEVICES = Array.from({ length: 10 }, (_, i) => deviceHex(`authority-index:device:${i}`))
const GROUPS = ['a'.repeat(64), 'b'.repeat(64)]

type Step =
  | { readonly kind: 'admit'; readonly device: number; readonly role: string; readonly account: number | null }
  | { readonly kind: 'revoke'; readonly device: number }
  | { readonly kind: 'account_grant'; readonly account: number; readonly role: string; readonly revoke: boolean }
  | { readonly kind: 'target_grant'; readonly device: number; readonly group: number; readonly revoke: boolean }
  | { readonly kind: 'group_member'; readonly device: number; readonly remove: boolean }
  | { readonly kind: 'fill'; readonly by: Filled; readonly given: boolean }
  | { readonly kind: 'cut'; readonly group: number; readonly on: boolean }
  | { readonly kind: 'role'; readonly caps: readonly string[] | null }
  | { readonly kind: 'wrap_key'; readonly device: number; readonly key: number }
  | { readonly kind: 'epoch'; readonly group: number; readonly pseudonyms: number }
  | { readonly kind: 'pseudonyms'; readonly group: number; readonly count: number }
  | { readonly kind: 'invite'; readonly n: number; readonly role: string }
  | { readonly kind: 'approval'; readonly on: boolean }
  | { readonly kind: 'default_role'; readonly role: string | null }
  | { readonly kind: 'quorum'; readonly on: boolean }
  | { readonly kind: 'propose'; readonly device: number }
  | { readonly kind: 'agent'; readonly person: number | null }
  | { readonly kind: 'loan'; readonly to: number; readonly place: 'page' | 'topic:notes'; readonly replace: boolean }
  | { readonly kind: 'made_by'; readonly since: number }

const role = fc.constantFrom('admin', 'writer', 'reader', 'courier')
const arbStep: fc.Arbitrary<Step> = fc.oneof(
  fc.record({ kind: fc.constant('admit' as const), device: fc.integer({ min: 0, max: 9 }), role, account: fc.option(fc.integer({ min: 0, max: 3 })) }),
  fc.record({ kind: fc.constant('revoke' as const), device: fc.integer({ min: 0, max: 9 }) }),
  fc.record({ kind: fc.constant('account_grant' as const), account: fc.integer({ min: 0, max: 3 }), role: fc.constantFrom('writer', 'reader'), revoke: fc.boolean() }),
  fc.record({ kind: fc.constant('target_grant' as const), device: fc.integer({ min: 0, max: 9 }), group: fc.integer({ min: 0, max: 1 }), revoke: fc.boolean() }),
  fc.record({ kind: fc.constant('group_member' as const), device: fc.integer({ min: 0, max: 9 }), remove: fc.boolean() }),
  fc.record({
    kind: fc.constant('fill' as const), given: fc.boolean(),
    by: fc.constantFrom<Filled>('by hand', { signIn: true }, { signIn: true, org: 'github-org:acme' }, { link: 'a' }, { log: 'home', audience: 'writer' }),
  }),
  fc.record({ kind: fc.constant('cut' as const), group: fc.integer({ min: 0, max: 1 }), on: fc.boolean() }),
  fc.record({ kind: fc.constant('role' as const), caps: fc.option(fc.constantFrom(['read'], ['read', 'write'], ['courier', 'read'])) }),
  fc.record({ kind: fc.constant('wrap_key' as const), device: fc.integer({ min: 0, max: 9 }), key: fc.integer({ min: 0, max: 3 }) }),
  fc.record({ kind: fc.constant('epoch' as const), group: fc.integer({ min: 0, max: 1 }), pseudonyms: fc.integer({ min: 0, max: 3 }) }),
  fc.record({ kind: fc.constant('pseudonyms' as const), group: fc.integer({ min: 0, max: 1 }), count: fc.integer({ min: 1, max: 3 }) }),
  fc.record({ kind: fc.constant('invite' as const), n: fc.integer({ min: 0, max: 1_000 }), role: fc.constantFrom('writer', 'reader') }),
  fc.record({ kind: fc.constant('approval' as const), on: fc.boolean() }),
  fc.record({ kind: fc.constant('default_role' as const), role: fc.option(fc.constantFrom('writer', 'reader')) }),
  fc.record({ kind: fc.constant('quorum' as const), on: fc.boolean() }),
  fc.record({ kind: fc.constant('propose' as const), device: fc.integer({ min: 0, max: 9 }) }),
  fc.record({ kind: fc.constant('agent' as const), person: fc.option(fc.integer({ min: 0, max: 3 })) }),
  fc.record({ kind: fc.constant('loan' as const), to: fc.integer({ min: 0, max: 3 }), place: fc.constantFrom('page' as const, 'topic:notes' as const), replace: fc.boolean() }),
  fc.record({ kind: fc.constant('made_by' as const), since: fc.integer({ min: 1_002, max: 1_020 }) }),
)

/** A value with its maps and sets by key: no rule goes by their order. */
function byKey(value: unknown): unknown {
  if (value instanceof Map) return { map: [...value].map(([k, v]) => [k, byKey(v)] as [string, unknown]).sort(([a], [b]) => (a < b ? -1 : 1)) }
  if (value instanceof Set) return { set: [...value].sort() }
  if (Array.isArray(value)) return value.map(byKey)
  if (value !== null && typeof value === 'object' && !(value instanceof Uint8Array)) return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, byKey(v)]))
  return value
}

describe('page-log authority: its root and its stored rows change by what a fact changed', () => {
  it('gives the root a whole build gives, and rows that read back to registers which go on the same', async () => {
    let run = 0
    await fc.assert(
      fc.asyncProperty(fc.array(arbStep, { minLength: 1, maxLength: 16 }), async steps => {
        const genesis: AuthorityGenesis = {
          logId: sha(`authority-index:${run++}`),
          creator: owner.id, signers: genesisSigners(owner.publicKeyHex),
          creatorAccountId: 'acct:owner',
          rights: RIGHTS_REF,
          words: STANDARD_WORDS_REF, interpreter: QUICKJS_INTERPRETER_REF,
          groups: SIGN_INS,
          powers: [{ who: 'acct:acct:owner', may: ['*'], at: '/' }, { who: ACCOUNTS, may: ['role:writer'], at: '/' }, { who: '@anyone', may: ['role:reader'], at: '/' }],
          maxAttestationSkewMs: 300_000,
        }
        const roots = new AuthorityRoots()
        let regs = AuthorityRegisters.initial(genesis)
        let t = 1_000
        let loaded = regs
        const store = new Map<string, RegisterRow>()
        const save = (prev: AuthorityRegisters | null, next: AuthorityRegisters): void => {
          for (const row of registerRowChanges(prev, next)) {
            if (row.value === undefined) store.delete(registerRowPath(row))
            else store.set(registerRowPath(row), row)
          }
        }
        save(null, regs)
        const epochs = new Map<string, string>()
        /** Write a rule, or end the one there is about the same. Where there is none, ending it is refused, and alike by both. */
        const ruled = (on: boolean, rule: RuleParams): AuthorityAssertion => {
          const there = (regs.ruleAt.get(rule.at) ?? []).find(id => regs.rules.get(id)!.may.join() === rule.may.join())
          return on ? ruleStatement({ ...rule, ...(there === undefined ? {} : { instead: there }) }) : { relation: 'end', id: there ?? sha('no rule') }
        }
        /** What the owner has goes to an account, or what an earlier loan gave goes to this one instead. */
        const lent = ({ to, place, replace }: Extract<Step, { kind: 'loan' }>): AuthorityAssertion => {
          const old = replace ? [...regs.powers.values()].find(power => power.from !== undefined)?.id : undefined
          return { ...loan(`acct:acct:${to}`, ['admit', 'write'], place), ...(old === undefined ? {} : { instead: old }) }
        }
        // Two admins on accounts of their own first, so that two of a group can agree and proposals stay pending
        const seeded: Step[] = [{ kind: 'admit', device: 8, role: 'admin', account: 8 }, { kind: 'admit', device: 9, role: 'admin', account: 9 }]
        for (const step of [...seeded, ...steps]) {
          const g = GROUPS[(step as { group?: number }).group ?? 0]!
          const device = DEVICES[(step as { device?: number }).device ?? 0]!
          const assertions: AuthorityAssertion[] =
            step.kind === 'admit'
              ? [...admitAs(device, step.role, step.account !== null ? `acct:${step.account}` : undefined),
                  ...(step.account === null || step.account < 8 ? [] : [{ relation: 'group_member' as const, at: '/', group: 'grp:deciders', member: `acct:acct:${step.account}` }])]
              : step.kind === 'revoke'
                ? [{ relation: 'revoke_device', principalHex: device }]
                : step.kind === 'account_grant'
                  ? step.revoke ? ending(regs, `acct:acct:${step.account}`, step.role) : [grant(`acct:acct:${step.account}`, step.role)]
                  : step.kind === 'target_grant'
                    ? step.revoke ? ending(regs, deviceSubjectOf(device), 'reader', `keys:${g}`) : [grant(deviceSubjectOf(device), 'reader', `keys:${g}`)]
                    : step.kind === 'group_member'
                      ? [{ relation: 'group_member', at: '/', group: 'grp:team', member: deviceSubjectOf(device), ...(step.remove ? { remove: true } : {}) }]
                      : step.kind === 'fill'
                        ? [{ relation: 'group', at: '/', group: 'grp:crew', filled: step.by }, ...(step.given ? [grant('grp:crew', 'reader')] : [])]
                      : step.kind === 'cut'
                        ? [ruled(step.on, onlyHere(`keys ${g}`))]
                        : step.kind === 'role'
                          ? [{ relation: 'words', at: '/', name: 'member', may: step.caps === null ? null : [...step.caps].sort() }]
                          : step.kind === 'wrap_key'
                            ? [{ relation: 'member_wrap_key', principalHex: device, wrapKeyHex: sha(`wrap:${step.key}`).repeat(37).slice(0, 2368) }]
                            : step.kind === 'epoch'
                              ? [{ relation: 'group_epoch', group: g, epoch: sha(`key:${g}:${t}`), pseudonyms: Array.from({ length: step.pseudonyms }, (_, i) => sha(`p:${g}:${t}:${i}`)).sort() }]
                              : step.kind === 'pseudonyms'
                                ? [{ relation: 'group_pseudonyms', group: g, epoch: epochs.get(g) ?? sha('no epoch'), pseudonyms: Array.from({ length: step.count }, (_, i) => sha(`q:${g}:${t}:${i}`)).sort() }]
                                : step.kind === 'invite'
                                  ? [{ relation: 'invite', publicKeyHex: deviceHex(`invite:${step.n}`), people: 2, until: 1_000_000, gives: [{ who: GUEST, may: [`role:${step.role}`], at: '/' }] }]
                                  : step.kind === 'approval'
                                    ? [ruled(step.on, approvedFirst('unnamed'))]
                                    : step.kind === 'default_role'
                                      ? step.role === null ? ending(regs, ACCOUNTS, 'reader') : [grant(ACCOUNTS, step.role)]
                                      : step.kind === 'quorum'
                                        ? [ruled(step.on, { at: '/', may: ['govern'], ways: [agree({ of: 'grp:deciders', need: 2 })] })]
                                        : step.kind === 'agent'
                                          ? [{ relation: 'agent', id: 'agent:bot', person: step.person === null ? null : `acct:${step.person}`, at: '/' }]
                                          : step.kind === 'loan'
                                            ? [lent(step)]
                                            : step.kind === 'made_by'
                                              ? [{ relation: 'end', madeBy: owner.id, since: step.since }]
                                              : [{ relation: 'propose', nonce: sha(`nonce:${t}`), expiresAtMs: 900_000, assertions: admitAs(device, 'admin') }]
          t += 1
          const fact = createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: t, assertions })
          const res = applyAuthorityEntry(genesis, regs, fact.said, t, wholeCheck)
          const again = applyAuthorityEntry(genesis, loaded, fact.said, t, wholeCheck)
          expect(again.ok ? 'ok' : again.code).toBe(res.ok ? 'ok' : res.code)
          if (!res.ok || !again.ok) continue
          for (const a of assertions) if (a.relation === 'group_epoch') epochs.set(g, a.epoch)
          expect(byKey(again.registers.toRecord())).toEqual(byKey(res.registers.toRecord()))
          const prev = regs
          regs = res.registers
          expect(roots.rootOf(regs)).toBe(authorityRoot(regs))
          save(prev, regs)
          // Read back as a service loading the log does, here in the opposite order
          loaded = registersFromRows([...store.entries()].sort(([a], [b]) => (a < b ? 1 : -1)).map(([path, row]) => registerRowAt(path, row.value)))
          expect(byKey(loaded.toRecord())).toEqual(byKey(regs.toRecord()))
          expect(authorityRoot(loaded)).toBe(roots.rootOf(regs))
        }
        roots.close()
      }),
      { numRuns: 30 },
    )
  }, 300_000)
})
