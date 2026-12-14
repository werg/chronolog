import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { generateSigningKeyPair, MLDSA65_PUBLIC_KEY_BYTES, type JsonValue } from '@chronolog/protocol'
import { standardSandbox } from './standard-sandbox.fixture.js'
import { branchAdmissionFromMembers, branchAdmissionOf, branchAttestedAccount, branchAttestedGroups, type BranchAdmissionMemberLike } from '@chronolog/protocol'

interface Context { topic(name: string): unknown; can(role: string, key: string): boolean }
// The std programs bundle this very module; a reducer reads admission through branchAdmissionOf(ctx).
const rules = {
  branchAttestedAccount: (ctx: Context, key: string) => branchAttestedAccount(branchAdmissionOf(ctx), key),
  branchAttestedGroups: (ctx: Context, principal: { keys: string[] }) => branchAttestedGroups(branchAdmissionOf(ctx), principal),
}
const attestedBranchGroups = (principal: { keys: string[] }, members: readonly BranchAdmissionMemberLike[]) => branchAttestedGroups(branchAdmissionFromMembers(members), principal)

describe('ML-DSA-65 branch identities', () => {
  it('uses the full admitted key in flat, bucketed and nested account/group policies', () => {
    const key = 'ab'.repeat(MLDSA65_PUBLIC_KEY_BYTES)
    const member: BranchAdmissionMemberLike = { publicKey: key, attested: { accountId: 'owner', attestation: { payload: { publicKey: key, groups: ['github-team:Example/Review'] } } } }
    const expected = attestedBranchGroups({ keys: [key] }, [member])
    expect([...expected]).toEqual(['github-team:example/review'])
    for (const members of [{ [key]: member }, { ab: { [key]: member } }, { a: { b: { [key]: member } } }]) {
      const ctx: Context = { topic: () => ({ members }), can: () => false }
      expect(rules.branchAttestedAccount(ctx, key)).toBe('owner')
      expect(rules.branchAttestedGroups(ctx, { keys: [key] })).toEqual(expected)
      const other = key.slice(0, -2) + 'cd'
      expect(rules.branchAttestedAccount(ctx, other)).toBeNull()
      expect(rules.branchAttestedGroups(ctx, { keys: [other] })).toEqual(new Set())
    }
    for (const bad of [key.slice(0, 64), key.toUpperCase(), 'zz' + key.slice(2)]) {
      const malformed = { ...member, publicKey: bad, attested: { ...member.attested, attestation: { payload: { publicKey: bad, groups: ['forged'] } } } }
      const ctx: Context = { topic: () => ({ members: { [bad]: malformed, [bad.slice(0, 2)]: { [bad]: malformed } } }), can: () => false }
      expect(rules.branchAttestedAccount(ctx, bad)).toBeNull()
      expect(rules.branchAttestedGroups(ctx, { keys: [bad] })).toEqual(new Set())
      expect(attestedBranchGroups({ keys: [bad] }, [malformed])).toEqual(new Set())
    }
  })

  it('accepts complete publication owner, writer, reader and route keys and rejects malformed substitutions', async () => {
    const admin = await generateSigningKeyPair(), member = await generateSigningKeyPair()
    const adminId = bytesToHex(admin.publicKeyBytes), memberId = bytesToHex(member.publicKeyBytes)
    const vm = await standardSandbox({
      $admission: { members: { [adminId]: { publicKey: adminId, reader: true, writer: true, administrator: true }, [memberId]: { publicKey: memberId, reader: true, writer: true } }, admission: null },
    })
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
