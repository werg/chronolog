import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { generateSigningKeyPair, MLDSA65_PUBLIC_KEY_BYTES, type JsonValue } from '@chronolog/protocol'
import { standardSandbox } from './standard-sandbox.fixture.js'
import { branchAdmissionFromMembers, branchAdmissionOf, branchAttestedAccount, branchAttestedGroups, type BranchAdmissionMemberLike } from '@chronolog/protocol'

interface Context { topic(name: string): unknown; can(role: string, key: string): boolean }
const attestedBranchGroups = (principal: { keys: string[] }, members: readonly BranchAdmissionMemberLike[]) => branchAttestedGroups(branchAdmissionFromMembers(members), principal)

describe('ML-DSA-65 branch identities', () => {
  it('a host reads attested accounts and groups from admitted records; a reducer reads no topic and knows administrators only', () => {
    const key = 'ab'.repeat(MLDSA65_PUBLIC_KEY_BYTES)
    const member: BranchAdmissionMemberLike = { publicKey: key, attested: { accountId: 'owner', attestation: { payload: { publicKey: key, groups: ['github-team:Example/Review'] } } } }
    const host = branchAdmissionFromMembers([member])
    expect(branchAttestedAccount(host, key)).toBe('owner')
    expect([...attestedBranchGroups({ keys: [key] }, [member])]).toEqual(['github-team:example/review'])
    const other = key.slice(0, -2) + 'cd'
    expect(branchAttestedAccount(host, other)).toBeNull()
    expect(attestedBranchGroups({ keys: [other] }, [member])).toEqual(new Set())
    for (const bad of [key.slice(0, 64), key.toUpperCase(), 'zz' + key.slice(2)]) {
      const malformed = { ...member, publicKey: bad, attested: { ...member.attested, attestation: { payload: { publicKey: bad, groups: ['forged'] } } } }
      expect(branchAttestedAccount(branchAdmissionFromMembers([malformed]), bad)).toBeNull()
      expect(attestedBranchGroups({ keys: [bad] }, [malformed])).toEqual(new Set())
    }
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

  it('accepts complete publication owner, writer, reader and route keys and rejects malformed substitutions', async () => {
    const admin = await generateSigningKeyPair(), member = await generateSigningKeyPair()
    const adminId = bytesToHex(admin.publicKeyBytes), memberId = bytesToHex(member.publicKeyBytes)
    const vm = await standardSandbox({}, { [adminId]: ['administrator', 'publisher', 'writer', 'reader', 'member'], [memberId]: ['writer', 'reader', 'member'] })
    const run = (input: JsonValue) => vm.reduce('$publications', adminId, input)
    const policy = { kind: 'personal', owner: { publicKey: memberId }, write: { mode: 'restricted', keys: [memberId] }, read: { mode: 'restricted', keys: [memberId] } }
    try {
      expect(await run({ action: 'configureBranch', branch: 'personal', policy })).toMatchObject({ ok: true })
      expect(await run({ action: 'setRoute', target: `pk:${memberId}`, branch: 'personal' })).toMatchObject({ ok: true })
      const state = vm.topic('$publications') as { branches: Record<string, { policy: JsonValue }>; routes: Record<string, string> }
      expect(state.branches.personal!.policy).toMatchObject(policy)
      expect(state.routes[`pk:${memberId}`]).toBe('personal')
      for (const key of [memberId.slice(0, 64), memberId.toUpperCase(), 'zz' + memberId.slice(2)]) {
        for (const invalid of [{ ...policy, owner: { publicKey: key } }, { ...policy, write: { mode: 'restricted', keys: [key] } }, { ...policy, read: { mode: 'restricted', keys: [key] } }]) {
          expect(await run({ action: 'configureBranch', branch: 'personal', policy: invalid })).toMatchObject({ ok: false, code: 'invalid_branch_policy' })
        }
        expect(await run({ action: 'setRoute', target: `pk:${key}`, branch: 'personal' })).toMatchObject({ ok: false, code: 'invalid_route_target' })
      }
      expect(await run({ action: 'retain', key: '11'.repeat(32), roots: ['22'.repeat(32)] })).toMatchObject({ ok: true })
    } finally { vm.dispose() }
  })
})
