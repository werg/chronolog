/** Where the module allows what today's code refuses: that whoever asks gets there today too, alone, by other steps. */
import { QUICKJS_INTERPRETER_REF } from '../../packages/peer-session/src/program-registry.ts'
import { PAGE, STANDARD_AUTHORITY_RULES_REF, STANDARD_ROLES_REF } from '@chronolog/authority'
import { expect, test } from 'vitest'
import { applyAuthorityEntry, AuthorityRegisters, capable, createAuthorityEntry, evaluationOf, type AuthorityAssertion, type AuthorityGenesis } from '../../packages/peer-session/src/datalog-authority.ts'
import { wholeCheck } from '../../packages/peer-session/src/authority-page.fixture.ts'
import { genesisSigners } from '../../packages/peer-session/src/authority-signers.ts'
import { createLogIdentity } from '../../packages/peer-session/src/log-session.ts'

const [owner, ann, dan] = [createLogIdentity(), createLogIdentity(), createLogIdentity()], LOG = 'e'.repeat(64)
const genesis: AuthorityGenesis = {
  logId: LOG, creator: owner.id, signers: genesisSigners(owner.publicKeyHex), creatorAccountId: 'owner', authorityRules: STANDARD_AUTHORITY_RULES_REF, roles: STANDARD_ROLES_REF, interpreter: QUICKJS_INTERPRETER_REF, grants: [], trustedIssuers: [], maxAttestationSkewMs: 300_000,
}
function page() {
  let regs = AuthorityRegisters.initial(genesis), at = 1_000
  const say = (author: typeof owner, ...assertions: AuthorityAssertion[]): string => {
    const res = applyAuthorityEntry(genesis, regs, evaluationOf(genesis, regs), createAuthorityEntry({ logId: LOG, author, authorTimeMs: ++at, assertions }).said, at, undefined, wholeCheck)
    if (res.ok) regs = res.registers
    return res.ok ? 'ok' : res.code
  }
  expect(say(owner, { relation: 'admit', principalHex: ann.id, accountId: 'ann' }, { relation: 'grant', subject: 'acct:ann', role: 'admin', target: PAGE }, { relation: 'admit', principalHex: dan.id, accountId: 'dan' })).toBe('ok')
  return { say, can: (who: typeof owner, cap: string, target = PAGE) => capable(genesis, regs, who.id, cap, target) }
}
const role = (name: string, ...caps: string[]): AuthorityAssertion => ({ relation: 'role', name, label: name, caps })

test('whoever governs gives themselves any word of an app, and then others', () => {
  const p = page(), sells: AuthorityAssertion = { relation: 'grant', subject: 'acct:dan', role: 'seller', target: PAGE }
  expect(p.say(owner, role('seller'), role('mine'), { relation: 'capability', name: 'shop.sell', label: 'sell', defaultRoles: ['seller'] })).toBe('ok')
  expect(p.say(owner, sells)).toBe('AUTHORITY_UNAUTHORIZED')
  expect(p.say(owner, { relation: 'grant', subject: 'acct:owner', role: 'mine', target: PAGE }, { relation: 'capability', name: 'shop.sell', label: 'sell', defaultRoles: ['mine'] })).toBe('ok')
  expect(p.say(owner, sells)).toBe('ok')
  expect(p.can(dan, 'shop.sell')).toBe(true)
})

test('an admin gives everybody who has a role what they may not put into the role', () => {
  const p = page()
  expect([p.say(owner, role('helper', 'read')), p.say(owner, { relation: 'grant', subject: 'acct:dan', role: 'helper', target: PAGE })]).toEqual(['ok', 'ok'])
  expect([p.say(ann, role('helper', 'read', 'write')), p.can(dan, 'write')]).toEqual(['AUTHORITY_UNAUTHORIZED', false])
  expect([p.say(ann, { relation: 'grant', subject: 'acct:dan', role: 'writer', target: PAGE }), p.can(dan, 'write')]).toEqual(['ok', true])
})

test('whoever governs and may not write takes writing from everybody by a cut, and not by a grant', () => {
  const p = page()
  expect([p.say(owner, role('head', 'read', 'admit', 'govern')), p.say(owner, { relation: 'revoke_grant', subject: 'acct:ann', role: 'admin', target: PAGE }, { relation: 'grant', subject: 'acct:ann', role: 'head', target: PAGE })]).toEqual(['ok', 'ok'])
  expect(p.say(owner, { relation: 'grant', subject: 'acct:dan', role: 'writer', target: PAGE })).toBe('ok')
  expect(p.say(ann, { relation: 'revoke_grant', subject: 'acct:dan', role: 'writer', target: PAGE })).toBe('AUTHORITY_UNAUTHORIZED')
  expect([p.can(dan, 'write', 'topic:vault'), p.say(ann, { relation: 'target_policy', target: 'topic:vault', inherit: false }), p.can(dan, 'write', 'topic:vault')]).toEqual([true, 'ok', false])
})

test('an admin who may let nobody in behind a cut lets somebody in there by a group', () => {
  const p = page(), at = 'topic:vault'
  expect(p.say(owner, role('mod', 'moderate', 'read'))).toBe('ok')
  expect(p.say(owner, { relation: 'target_policy', target: at, inherit: false }, { relation: 'grant', subject: 'acct:ann', role: 'mod', target: at }, { relation: 'grant', subject: 'grp:mods', role: 'mod', target: at })).toBe('ok')
  expect(p.say(ann, { relation: 'grant', subject: 'acct:dan', role: 'mod', target: at })).toBe('AUTHORITY_UNAUTHORIZED')
  expect([p.can(dan, 'moderate', at), p.say(ann, { relation: 'group_member', group: 'grp:mods', member: 'acct:dan' }), p.can(dan, 'moderate', at)]).toEqual([false, 'ok', true])
})

test('where every account waits, the only owner takes away their last key, and nobody can let them in again', () => {
  const p = page(), back = createLogIdentity()
  expect([p.say(owner, { relation: 'admission_mode', mode: 'approval' }, { relation: 'approval_scope', scope: 'every' }), p.say(owner, { relation: 'revoke_device', principalHex: owner.id })]).toEqual(['ok', 'ok'])
  expect([p.can(ann, 'govern'), p.say(ann, { relation: 'admit', principalHex: back.id, accountId: 'owner' })]).toEqual([false, 'AUTHORITY_UNAUTHORIZED'])
})

test('one approver takes another out with no vote, and brings nobody in', () => {
  const p = page(), board = 'grp:board', into = (who: string): AuthorityAssertion => ({ relation: 'group_member', group: board, member: `acct:${who}` })
  expect(p.say(owner, into('owner'), into('ann'), into('dan'), { relation: 'quorum', quorum: { gated: ['govern'], need: 2, approvers: board } })).toBe('ok')
  expect([p.say(ann, { ...into('dan'), remove: true } as AuthorityAssertion), p.say(ann, into('dan'))]).toEqual(['ok', 'AUTHORITY_QUORUM_REQUIRED'])
})

test('who may not bind a key anew removes it and lets it in anew', () => {
  const p = page(), room = 'topic:room', anew: AuthorityAssertion = { relation: 'admit', principalHex: dan.id, accountId: 'new' }
  expect(p.say(owner, role('mod', 'moderate'))).toBe('ok')
  expect(p.say(owner, { relation: 'grant', subject: 'acct:dan', role: 'mod', target: room }, { relation: 'grant', subject: 'acct:ann', role: 'owner', target: PAGE, untilMs: 5_000 })).toBe('ok')
  expect([p.say(ann, anew), p.say(ann, { relation: 'revoke_device', principalHex: dan.id }), p.say(ann, anew), p.can(dan, 'moderate', room)]).toEqual(['AUTHORITY_UNAUTHORIZED', 'ok', 'ok', false])
})

test('a key that signed in is made another person\'s: today asks a vote for what it has already', () => {
  const p = page(), room = 'topic:room'
  expect(p.say(owner, role('head', 'govern', 'read'))).toBe('ok')
  expect(p.say(owner, { relation: 'grant', subject: '@signed-in', role: 'head', target: room }, { relation: 'quorum', quorum: { gated: ['govern'], approvers: 'holders:govern', need: 1 } })).toBe('ok')
  expect([p.can(dan, 'govern', room), p.say(owner, { relation: 'admit', principalHex: dan.id, accountId: 'new' })]).toEqual([true, 'AUTHORITY_QUORUM_REQUIRED'])
})

test('who governs for a while opens a place for good to whoever takes an invitation', () => {
  const p = page(), vault = 'topic:vault', link = createLogIdentity()
  expect(p.say(owner, { relation: 'target_policy', target: vault, inherit: false }, { relation: 'invite', publicKeyHex: link.publicKeyHex, role: 'writer', maxUses: 1, expiresAtMs: 9_000 }, { relation: 'revoke_grant', subject: 'acct:ann', role: 'admin', target: PAGE }, { relation: 'grant', subject: 'acct:ann', role: 'owner', target: PAGE, untilMs: 5_000 })).toBe('ok')
  expect([p.say(ann, { relation: 'grant', subject: 'acct:dan', role: 'writer', target: vault }), p.say(ann, { relation: 'target_policy', target: vault, inherit: true })]).toEqual(['AUTHORITY_UNAUTHORIZED', 'ok'])
})
