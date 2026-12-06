import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, generateSigningKeyPair, MLDSA65_PUBLIC_KEY_BYTES, operationIdDigest, type JsonValue, type LogGenesis, type OperationCore } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from '../kernel.js'
import { seedStandardModules } from '../std-modules.js'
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
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const genesis: LogGenesis = { version: 1, privateLog: false, salt: new Uint8Array(16).fill(13),
      limits: { maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 1_048_576, maxUpdatesPerOp: 16, maxFuel: 500_000 },
      initialTopics: {
        $reducers: { runtime: { ...DEFAULT_RUNTIME_MANIFEST }, imports: await seedStandardModules(cas), topics: {
          $admission: { module: 'chronolog/admission', export: 'attestedAdmission' }, $publications: { module: 'chronolog/publications', export: 'signedReleases' },
        } },
        $admission: { members: { [adminId]: { publicKey: adminId, reader: true, writer: true, administrator: true }, [memberId]: { publicKey: memberId, reader: true, writer: true } }, admission: null },
      },
    }
    const kernel = new TopicKernel({ genesis, cas }), ops: KernelOperationInput[] = []
    const run = async (input: JsonValue) => {
      const core: OperationCore = { version: 1, logId: kernel.logId, author: admin.publicKeyBytes, operationId: `branch-${ops.length}`, authorTimestampMs: BigInt(ops.length + 1), nonce: new Uint8Array(16).fill(ops.length), visibility: 'public', updates: [{ topic: '$publications', input }] }
      const opId = operationIdDigest(core); ops.push({ core, opId })
      return (await kernel.materialize(ops)).outcomes.find(outcome => outcome.opId === bytesToHex(opId))!
    }
    const policy = { kind: 'personal', owner: { publicKey: memberId }, write: { mode: 'restricted', keys: [memberId] }, read: { mode: 'restricted', keys: [memberId] } }
    try {
      expect((await run({ action: 'configureBranch', branch: 'personal', policy })).outcome).toBe('accepted')
      expect((await run({ action: 'setRoute', target: `pk:${memberId}`, branch: 'personal' })).outcome).toBe('accepted')
      const state = kernel.topic('$publications') as { branches: Record<string, { policy: JsonValue }>; routes: Record<string, string> }
      expect(state.branches.personal!.policy).toMatchObject(policy)
      expect(state.routes[`pk:${memberId}`]).toBe('personal')
      for (const key of [memberId.slice(0, 64), memberId.toUpperCase(), 'zz' + memberId.slice(2)]) {
        for (const invalid of [{ ...policy, owner: { publicKey: key } }, { ...policy, write: { mode: 'restricted', keys: [key] } }, { ...policy, read: { mode: 'restricted', keys: [key] } }]) {
          expect((await run({ action: 'configureBranch', branch: 'personal', policy: invalid })).rejectionCode).toBe('invalid_branch_policy')
        }
        expect((await run({ action: 'setRoute', target: `pk:${key}`, branch: 'personal' })).rejectionCode).toBe('invalid_route_target')
      }
      expect((await run({ action: 'retain', key: '11'.repeat(32), roots: ['22'.repeat(32)] })).outcome).toBe('accepted')
    } finally { kernel.sandbox.dispose() }
  })
})
