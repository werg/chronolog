import { describe, expect, it } from 'vitest'
import { bytesToHex, principalIdHexSync } from '@chronolog/canonical'
import { generateSigningKeyPair, type JsonValue } from '@chronolog/protocol'
import { standardSandbox } from './standard-sandbox.fixture.js'
import { branchAdmissionFromMembers, branchAdmissionOf, branchAttestedAccount, branchAttestedGroups, type BranchAdmissionMemberLike } from '@chronolog/protocol/branch-policy'

interface Context { topic(name: string): unknown; can(role: string, key: string): boolean }
const attestedBranchGroups = (principal: { keys: string[] }, members: readonly BranchAdmissionMemberLike[]) => branchAttestedGroups(branchAdmissionFromMembers(members), principal)

describe('ML-DSA-65 branch identities', () => {
  it('a host reads attested accounts and groups from admitted records; a reducer reads no topic and knows administrators only', () => {
    const key = 'ab'.repeat(32)
    const member: BranchAdmissionMemberLike = { id: key, accountId: 'owner', groups: ['github-team:Example/Review'] }
    const host = branchAdmissionFromMembers([member])
    expect(branchAttestedAccount(host, key)).toBe('owner')
    expect([...attestedBranchGroups({ keys: [key] }, [member])]).toEqual(['github-team:example/review'])
    const other = key.slice(0, -2) + 'cd'
    expect(branchAttestedAccount(host, other)).toBeNull()
    expect(attestedBranchGroups({ keys: [other] }, [member])).toEqual(new Set())
    // A page log's reducer context has no admitted records: the reducer view never reads a topic
    const topics: string[] = []
    const ctx: Context = { topic: name => { topics.push(name); return { members: { [key]: member } } }, can: (role, k) => role === 'administrator' && k === key }
    const reducer = branchAdmissionOf(ctx)
    expect(reducer.isAdministrator(key)).toBe(true)
    expect(reducer.isAdministrator(other)).toBe(false)
    expect(branchAttestedAccount(reducer, key)).toBeNull()
    expect(branchAttestedGroups(reducer, { keys: [key] })).toEqual(new Set())
    expect(topics).toEqual([])
  })

  it('takes owner, writers, readers and routes of a publication by the ids of their keys, and nothing else', async () => {
    const admin = await generateSigningKeyPair(), member = await generateSigningKeyPair()
    const adminId = principalIdHexSync(admin.publicKeyBytes), memberId = principalIdHexSync(member.publicKeyBytes)
    const vm = await standardSandbox({}, { [adminId]: ['administrator', 'publisher', 'writer', 'reader', 'member'], [memberId]: ['writer', 'reader', 'member'] })
    const run = (input: JsonValue) => vm.reduce('$publications', adminId, input)
    const policy = { kind: 'personal', owner: { key: memberId }, write: { mode: 'restricted', keys: [memberId] }, read: { mode: 'restricted', keys: [memberId] } }
    try {
      expect(await run({ action: 'configureBranch', branch: 'personal', policy })).toMatchObject({ ok: true })
      expect(await run({ action: 'setRoute', target: `pid:${memberId}`, branch: 'personal' })).toMatchObject({ ok: true })
      const state = vm.topic('$publications') as { branches: Record<string, { policy: JsonValue }>; routes: Record<string, string> }
      expect(state.branches.personal!.policy).toMatchObject(policy)
      expect(state.routes[`pid:${memberId}`]).toBe('personal')
      for (const key of [bytesToHex(member.publicKeyBytes), memberId.slice(2), memberId.toUpperCase(), 'zz' + memberId.slice(2)]) {
        for (const invalid of [{ ...policy, owner: { key } }, { ...policy, write: { mode: 'restricted', keys: [key] } }, { ...policy, read: { mode: 'restricted', keys: [key] } }]) {
          expect(await run({ action: 'configureBranch', branch: 'personal', policy: invalid })).toMatchObject({ ok: false, code: 'invalid_branch_policy' })
        }
        expect(await run({ action: 'setRoute', target: `pid:${key}`, branch: 'personal' })).toMatchObject({ ok: false, code: 'invalid_route_target' })
      }
    } finally { vm.dispose() }
  })
})
