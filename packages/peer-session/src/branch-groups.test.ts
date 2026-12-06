import { describe, expect, it } from 'vitest'
import { signHostAttestationV2 } from '@chronolog/authority'
import type { JsonValue } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { branchAdmissionFromMembers, evaluateBranchRead, resolveBranchForPrincipal, type BranchAdmissionMemberLike, type BranchStateLike } from './kernel.js'
import { createApplicationSession } from './runtime.js'

const ACME = 'github-org:acme'

/**
 * `read.groups` branch reads: the only source of a principal's groups is the host-signed
 * `groups` of the attestation recorded on its `$admission` member (at admission or by
 * `refreshAttestation`). Neither a query principal nor an op can assert one, and replicas and
 * the blind-host mirror (`evaluateBranchRead`) agree.
 */
describe('branch reads restricted to host-attested org groups', () => {
  async function fixture() {
    const [admin, grouped, plain, host] = await Promise.all([0, 1, 2, 3].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const created = await createLogGenesis({
      creator: { publicKey: admin!.identity.publicKey, wrapKey: admin!.wrapKey.publicKey, reader: true, writer: true, administrator: true, publisher: true },
      privateLog: false,
      admission: { hostKey: host!.identity.publicKey, accounts: [], grant: { reader: true, writer: true, administrator: false } },
      topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
    })
    const open = (device: typeof admin) => createApplicationSession({ device: device!, genesis: created.genesisBytes, casNodes: created.casNodes })
    const sAdmin = await open(admin)
    const attest = (device: typeof admin, accountId: string, issuedAt: number, groups?: readonly string[]) => signHostAttestationV2({
      logId: created.logId, publicKey: device!.identity.publicKey, wrapKey: device!.wrapKey.publicKey,
      accountId, subject: 'device', issuedAt, expiresAtMs: issuedAt + 600_000, ...(groups ? { groups: [...groups] } : {}),
    }, host!.identity)
    const t0 = Date.now()
    for (const [device, accountId, groups] of [[grouped, 'acct-g', [ACME]], [plain, 'acct-p', undefined]] as const) {
      const op = await sAdmin.admitMember({
        publicKey: device!.identity.publicKey, wrapKey: device!.wrapKey.publicKey, reader: true, writer: true,
        attestation: await attest(device, accountId, t0, groups),
      })
      expect((await op.materialized()).outcome).toBe('accepted')
    }
    const configured = await (await sAdmin.submit({ visibility: 'public', updates: [{ topic: '$publications', input: {
      action: 'configureBranch', branch: 'team', policy: { read: { mode: 'restricted', groups: ['GitHub-Org:ACME'], hidden: true } },
    } }] })).materialized()
    expect(configured.outcome).toBe('accepted')
    const canRead = async (session: typeof sAdmin, principal: JsonValue) =>
      (await session.query('$publications', { kind: 'canRead', branch: 'team', principal })).value
    const keys = { grouped: grouped!.identity.publicKey, plain: plain!.identity.publicKey }
    return { sAdmin, open, attest, canRead, keys, devices: { grouped, plain }, t0 }
  }

  it('lets an attested group member read, refuses others, and ignores groups a caller or an op asserts', async () => {
    const { sAdmin, open, canRead, keys, devices } = await fixture()
    expect(await canRead(sAdmin, { keys: [keys.grouped] })).toEqual({ allowed: true, hidden: true })
    expect(await canRead(sAdmin, { accountId: 'acct-g' })).toEqual({ allowed: true, hidden: true })
    expect(await canRead(sAdmin, { keys: [keys.plain] })).toEqual({ allowed: false, hidden: true })
    // A caller-supplied `groups` field is not a source of groups.
    expect(await canRead(sAdmin, { keys: [keys.plain], groups: [ACME] })).toEqual({ allowed: false, hidden: true })
    // Nor is an `attested` field an administrator writes into a member record by hand.
    const forged = await (await sAdmin.submit({ visibility: 'public', updates: [{ topic: '$admission', input: {
      action: 'setMember', member: { publicKey: keys.plain, wrapKey: devices.plain!.wrapKey.publicKey, reader: true, writer: true,
        attested: { accountId: 'acct-p', subject: 'device', attestation: { payload: { publicKey: keys.plain, accountId: 'acct-p', groups: [ACME] }, signature: 'ab'.repeat(3309) } } },
    } }] })).materialized()
    expect(forged.outcome).toBe('accepted')
    expect(await canRead(sAdmin, { keys: [keys.plain] })).toEqual({ allowed: false, hidden: true })

    // Every replica, and the blind host's pure mirror over the roster, decide the same.
    const replica = await open(devices.plain)
    await replica.mergeFacts(await sAdmin.exportFacts())
    const state = (await replica.query('$publications', {})).value as BranchStateLike
    const roster = (await replica.query('$admission', { kind: 'roster' })).value as { members: BranchAdmissionMemberLike[] }
    for (const principal of [{ keys: [keys.grouped] }, { keys: [keys.plain] }, { accountId: 'acct-g' }]) {
      const viaReplica = await canRead(replica, principal)
      expect(viaReplica).toEqual(await canRead(sAdmin, principal))
      expect(evaluateBranchRead(state, 'team', principal, branchAdmissionFromMembers(roster.members))).toEqual(viaReplica)
    }
    // A principal cannot name its own groups.
    const selfNamed = { keys: [keys.plain], groups: [ACME] }
    expect(evaluateBranchRead(state, 'team', selfNamed, branchAdmissionFromMembers(roster.members)).allowed).toBe(false)
    expect(resolveBranchForPrincipal(state, { keys: [keys.grouped] }, branchAdmissionFromMembers(roster.members)).readable).toContain('team')
    expect(resolveBranchForPrincipal(state, { keys: [keys.plain] }, branchAdmissionFromMembers(roster.members)).readable).not.toContain('team')
    await Promise.all([sAdmin.close(), replica.close()])
  })

  it('takes group changes through a newer host attestation: joining grants, leaving revokes, an older one never restores', async () => {
    const { sAdmin, open, attest, canRead, keys, devices, t0 } = await fixture()
    const refresh = async (session: typeof sAdmin, attestation: JsonValue) =>
      (await (await session.submit({ visibility: 'public', updates: [{ topic: '$admission', input: { action: 'refreshAttestation', attestation } }] })).materialized())
    // Joining: the plain member's own device submits its newer attestation.
    const sPlain = await open(devices.plain)
    await sPlain.mergeFacts(await sAdmin.exportFacts())
    const joined = await attest(devices.plain, 'acct-p', t0 + 1_000, [ACME])
    expect((await refresh(sPlain, joined as unknown as JsonValue)).outcome).toBe('accepted')
    await sAdmin.mergeFacts(await sPlain.exportFacts())
    expect(await canRead(sAdmin, { keys: [keys.plain] })).toEqual({ allowed: true, hidden: true })
    // Another (non-administrator) member cannot refresh someone else's record.
    const other = await refresh(sPlain, await attest(devices.grouped, 'acct-g', t0 + 2_000, []))
    expect(other.rejectionCode).toBe('admin_required')
    // Leaving: an administrator submits the departed member's newer attestation without the group.
    const left = await refresh(sAdmin, await attest(devices.grouped, 'acct-g', t0 + 3_000, []))
    expect(left.outcome).toBe('accepted')
    expect(await canRead(sAdmin, { keys: [keys.grouped] })).toEqual({ allowed: false, hidden: true })
    // The older attestation that still named the group is never accepted again.
    const replay = await refresh(sAdmin, await attest(devices.grouped, 'acct-g', t0 + 2_500, [ACME]))
    expect(replay.rejectionCode).toBe('attestation_not_newer')
    // Another account's attestation, a tampered or non-canonical group list, and a non-member are refused.
    expect((await refresh(sAdmin, (await attest(devices.grouped, 'acct-x', t0 + 4_000, [ACME])) as unknown as JsonValue)).rejectionCode).toBe('attestation_subject_mismatch')
    const tampered = await attest(devices.grouped, 'acct-g', t0 + 5_000, [])
    expect((await refresh(sAdmin, { ...tampered, payload: { ...tampered.payload, groups: [ACME] } })).rejectionCode).toBe('attestation_signature_invalid')
    expect((await refresh(sAdmin, (await attest(devices.grouped, 'acct-g', t0 + 6_000, ['github-org:zeta', ACME])) as unknown as JsonValue)).rejectionCode).toBe('attestation_groups_invalid')
    const stranger = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    expect((await refresh(sAdmin, (await attest(stranger, 'acct-s', t0 + 7_000, [ACME])) as unknown as JsonValue)).rejectionCode).toBe('member_required')
    // A refresh never changes a role.
    const roster = (await sAdmin.query('$admission', { kind: 'roster' })).value as { administrators: string[]; writers: string[] }
    expect(roster.administrators).toEqual([sAdmin.identity.publicKey])
    expect(roster.writers).toContain(keys.grouped)
    await Promise.all([sAdmin.close(), sPlain.close(), stranger.close()])
  })
})
