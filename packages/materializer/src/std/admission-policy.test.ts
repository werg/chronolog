import { signMLDSA65 } from '@chronolog/protocol'
import type { SigningPrivateKey } from '@chronolog/protocol'
import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import {
  canonicalEventPayload,
  generateSigningKeyPair,
  operationIdDigest,
  type JsonValue,
  type LogGenesis,
  type OperationCore,
  type TopicUpdate,
} from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from '../kernel.js'
import { CAS_BUILTIN_ID, CRYPTO_BUILTIN_ID, QUICKJS_RUNTIME_ID } from '../quickjs-sandbox.js'
import { seedStandardModules } from '../std-modules.js'

const LIMITS = { maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 1_048_576, maxUpdatesPerOp: 16, maxFuel: 400_000 }
const hex = (byte: number) => byte.toString(16).padStart(2, '0').repeat(1952)

interface Party { readonly pk: string; readonly bytes: Uint8Array; readonly privateKey: SigningPrivateKey }
async function party(): Promise<Party> {
  const sig = await generateSigningKeyPair()
  return { pk: bytesToHex(sig.publicKeyBytes), bytes: sig.publicKeyBytes, privateKey: sig.privateKey }
}

type Roles = { reader?: boolean; writer?: boolean; administrator?: boolean; publisher?: boolean; subject?: string; scopes?: string[] }
function member(p: Party, roles: Roles = {}): Record<string, JsonValue> {
  return {
    publicKey: p.pk,
    reader: roles.reader ?? true,
    writer: roles.writer ?? true,
    administrator: roles.administrator ?? false,
    publisher: roles.publisher ?? roles.administrator ?? false,
    ...(roles.subject ? { subject: roles.subject } : {}),
    ...(roles.scopes ? { scopes: roles.scopes } : {}),
  }
}

/** `$admission.members` is keyed by public key. */
function keyed(list: readonly Record<string, JsonValue>[]): Record<string, JsonValue> {
  return Object.fromEntries(list.map(m => [m.publicKey as string, m]))
}

let opCounter = 0
function op(kernel: TopicKernel, author: Party, ts: number, updates: readonly TopicUpdate[]): KernelOperationInput {
  const core: OperationCore = {
    version: 1,
    logId: kernel.logId,
    author: author.bytes,
    operationId: `op-${++opCounter}`,
    authorTimestampMs: BigInt(ts),
    nonce: crypto.getRandomValues(new Uint8Array(16)),
    visibility: 'public',
    updates,
  }
  return { opId: operationIdDigest(core), core }
}
const adm = (input: JsonValue): TopicUpdate[] => [{ topic: '$admission', input }]

async function log(state: JsonValue, salt = 7) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = await seedStandardModules(cas)
  const genesis: LogGenesis = {
    version: 1,
    privateLog: false,
    initialTopics: {
      $reducers: {
        runtime: { js: QUICKJS_RUNTIME_ID, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID } },
        imports,
        topics: { $admission: { module: 'chronolog/admission', export: 'attestedAdmission' } },
      },
      $admission: state,
    },
    limits: LIMITS,
    salt: new Uint8Array(16).fill(salt),
  }
  const fresh = () => new TopicKernel({ genesis, cas })
  const kernel = fresh()
  const ops: KernelOperationInput[] = []
  let ts = 1_000
  const run = async (author: Party, updates: readonly TopicUpdate[]) => {
    const o = op(kernel, author, (ts += 10), updates)
    ops.push(o)
    const res = await kernel.materialize(ops)
    const out = res.outcomes.find(x => x.opId === bytesToHex(o.opId))
    return { outcome: out?.outcome ?? 'pending', code: out?.rejectionCode ?? null }
  }
  return { kernel, fresh, run, logId: bytesToHex(kernel.logId) }
}

async function attest(host: Party, payload: Record<string, JsonValue>) {
  const msg = utf8(canonicalEventPayload(['chronolog/host-attestation/v2', payload]))
  return { payload, signature: bytesToHex(new Uint8Array(await signMLDSA65(host.privateKey, new Uint8Array(Uint8Array.from(msg).buffer)))) }
}

type Policy = Record<string, JsonValue>
const policyOf = (k: TopicKernel) => (k.topic('$admission') as { admission: Policy }).admission

describe('chronolog/admission item-level policy actions', () => {
  it('merges concurrent offline administrators field by field, whatever the arrival order', async () => {
    const a = await party(), b = await party(), carol = await party()
    const genesisState = {
      members: keyed([member(a, { administrator: true }), member(b, { administrator: true }), member(carol)]),
      admission: { hostKey: hex(1), mode: 'attested', accounts: ['acct-1'], invites: [{ inviteId: 'inv-1', role: 'writer', revoked: false, uses: 0 }] },
    }
    const { fresh, logId } = await log(genesisState)
    const k0 = fresh()
    // Both administrators edit offline from the genesis state; neither has seen the other's ops.
    const ops = [
      // Last: once paranoid, host-key and account changes need an owner's device (P2).
      op(k0, a, 109, adm({ action: 'setMode', mode: 'paranoid' })),
      op(k0, b, 101, adm({ action: 'setOwnerGrant', grant: { reader: true, writer: true, administrator: false } })),
      op(k0, a, 102, adm({ action: 'revokeInvite', inviteId: 'inv-1' })),
      op(k0, b, 103, adm({ action: 'removeMember', publicKey: carol.pk })),
      op(k0, a, 104, adm({ action: 'pinHostKey', hostKey: hex(2) })),
      op(k0, b, 105, adm({ action: 'setAgentGrant', grant: { publisher: true, scopes: ['notes'] } })),
      op(k0, a, 106, adm({ action: 'addAccount', account: 'acct-2' })),
      op(k0, b, 107, adm({ action: 'removeAccount', account: 'acct-1' })),
      op(k0, b, 108, adm({ action: 'createInvite', invite: { inviteId: 'inv-2', role: 'reader', maxUses: 3 } })),
    ]
    const states: string[] = []
    for (const order of [ops, [...ops].reverse(), [ops[5]!, ops[1]!, ops[8]!, ops[3]!, ops[0]!, ops[7]!, ops[2]!, ops[6]!, ops[4]!]]) {
      const k = fresh()
      const res = await k.materialize(order)
      expect(res.outcomes.every(o => o.outcome === 'accepted')).toBe(true)
      states.push(JSON.stringify(k.topic('$admission')))
      expect(bytesToHex(k.logId)).toBe(logId)
    }
    expect(new Set(states).size).toBe(1)
    const merged = JSON.parse(states[0]!) as { members: Record<string, { publicKey: string }>; admission: Policy }
    expect(merged.admission).toMatchObject({
      mode: 'paranoid',
      hostKey: hex(2),
      accounts: ['acct-2'],
      grant: { reader: true, writer: true, administrator: false, publisher: false },
      agentGrant: { reader: true, writer: true, administrator: false, publisher: true, scopes: ['notes'] },
      removed: [carol.pk],
    })
    expect(merged.admission.invites).toEqual([
      { inviteId: 'inv-1', role: 'writer', revoked: true, uses: 0 },
      { inviteId: 'inv-2', role: 'reader', maxUses: 3, revoked: false, uses: 0 },
    ])
    expect(Object.keys(merged.members)).not.toContain(carol.pk)
  })

  it('answers snapshotTrust none while paranoid, whatever the stored value', async () => {
    const a = await party()
    const { fresh } = await log({ members: keyed([member(a, { administrator: true })]), admission: { hostKey: hex(1), mode: 'attested' }, snapshotTrust: 'administrators' })
    const k0 = fresh()
    const trust = async (k: typeof k0): Promise<unknown> => await k.query('$admission', { kind: 'snapshotTrust' })
    expect(await trust(k0)).toBe('administrators')
    const on = op(k0, a, 300, adm({ action: 'setMode', mode: 'paranoid' }))
    // A later (or concurrent) setSnapshotTrust cannot reopen trust while paranoid.
    const reopen = op(k0, a, 301, adm({ action: 'setSnapshotTrust', mode: 'administrators' }))
    const k1 = fresh()
    await k1.materialize([on, reopen])
    expect(await trust(k1)).toBe('none')
    // A state written before the rename (`mode: 'strict'`) reads as paranoid.
    const legacy = (await log({ members: keyed([member(a, { administrator: true })]), admission: { hostKey: hex(1), mode: 'strict' }, snapshotTrust: 'administrators' })).fresh()
    expect(await trust(legacy)).toBe('none')
    // Leaving paranoid takes an attested owner device (P2): a plain administrator cannot.
    const off = op(k0, a, 302, adm({ action: 'setMode', mode: 'attested' }))
    const k2 = fresh()
    const res = await k2.materialize([on, reopen, off])
    expect(res.outcomes.at(-1)).toMatchObject({ outcome: 'rejected', rejectionCode: 'paranoid_downgrade_forbidden' })
    expect(await trust(k2)).toBe('none')
  })

  it('resolves concurrent edits of one field last-writer-wins in canonical order', async () => {
    const a = await party(), b = await party()
    const { fresh } = await log({ members: keyed([member(a, { administrator: true }), member(b, { administrator: true })]), admission: { hostKey: hex(1) } })
    const k0 = fresh()
    const early = op(k0, b, 200, adm({ action: 'setMode', mode: 'attested' }))
    const late = op(k0, a, 201, adm({ action: 'setMode', mode: 'paranoid' }))
    for (const order of [[early, late], [late, early]]) {
      const k = fresh()
      await k.materialize(order)
      expect(policyOf(k).mode).toBe('paranoid')
    }
  })

  it('has no whole-policy replacement, never re-creates an invite id, and validates every field', async () => {
    const a = await party(), bob = await party()
    const { run } = await log({ members: keyed([member(a, { administrator: true }), member(bob)]), admission: { hostKey: hex(1), invites: [] } })
    expect(await run(a, adm({ action: 'setAdmission', admission: { mode: 'paranoid' } }))).toMatchObject({ outcome: 'rejected', code: 'unknown_action' })
    expect((await run(a, adm({ action: 'createInvite', invite: { inviteId: 'x', role: 'reader' } }))).outcome).toBe('accepted')
    expect((await run(a, adm({ action: 'revokeInvite', inviteId: 'x' }))).outcome).toBe('accepted')
    expect(await run(a, adm({ action: 'createInvite', invite: { inviteId: 'x', role: 'reader' } }))).toMatchObject({ outcome: 'rejected', code: 'invite_exists' })
    expect(await run(a, adm({ action: 'createInvite', invite: { inviteId: 'y', role: 'owner' } }))).toMatchObject({ code: 'invalid_invite' })
    expect(await run(a, adm({ action: 'createInvite', invite: { inviteId: 'y', maxUses: 0 } }))).toMatchObject({ code: 'invalid_invite' })
    expect(await run(a, adm({ action: 'setMode', mode: 'open' }))).toMatchObject({ code: 'invalid_admission_mode' })
    // The former name of paranoid mode is not a mode (breaking rename).
    expect(await run(a, adm({ action: 'setMode', mode: 'strict' }))).toMatchObject({ code: 'invalid_admission_mode' })
    expect(await run(a, adm({ action: 'setOwnerGrant', grant: { administrator: 'yes' } }))).toMatchObject({ code: 'invalid_grant' })
    expect(await run(a, adm({ action: 'setAgentGrant', grant: { owner: true } }))).toMatchObject({ code: 'invalid_grant' })
    expect(await run(a, adm({ action: 'pinHostKey', hostKey: 'zz' }))).toMatchObject({ code: 'invalid_host_key' })
    expect(await run(bob, adm({ action: 'setMode', mode: 'paranoid' }))).toMatchObject({ code: 'admin_required' })
    expect(await run(bob, adm({ action: 'pinHostKey', hostKey: hex(9) }))).toMatchObject({ code: 'admin_required' })
  })
})

describe('chronolog/admission attestation-backed admission', () => {
  async function fixture(admission: Policy) {
    const admin = await party(), bob = await party(), host = await party()
    const l = await log({ members: keyed([member(admin, { administrator: true }), member(bob)]), admission: { hostKey: host.pk, accounts: ['acct-owner'], ...admission } })
    const admitBy = async (author: Party, newcomer: Party, roles: Roles, payload: Record<string, JsonValue>) =>
      l.run(author, adm({
        action: 'setMember',
        member: member(newcomer, roles),
        attestation: await attest(host, { logId: l.logId, publicKey: newcomer.pk, issuedAt: 1, expiresAtMs: 10_000_000, ...payload }),
      }))
    return { ...l, admin, bob, host, admitBy }
  }

  it('lets a non-administrator reader admit an owner device as administrator when the owner grant says so', async () => {
    const { bob, admitBy, kernel, run } = await fixture({})
    const owner = await party(), wrong = await party()
    // Default owner grant: full administrator. Bob is only a writer.
    expect(await admitBy(bob, wrong, { administrator: false }, { accountId: 'acct-owner' }))
      .toMatchObject({ outcome: 'rejected', code: 'attestation_policy_mismatch' })
    expect((await admitBy(bob, owner, { administrator: true }, { accountId: 'acct-owner' })).outcome).toBe('accepted')
    expect(await kernel.query('$admission', { kind: 'can', capability: 'administrator', actor: owner.pk })).toBe(true)
    // Without an attestation a non-administrator still cannot admit anyone.
    const plain = await party()
    expect(await run(bob, adm({ action: 'setMember', member: member(plain, { administrator: true }) }))).toMatchObject({ outcome: 'rejected', code: 'admin_required' })
  })

  it('grants an agent exactly the on-log agentGrant (administrator included) and binds the attested subject', async () => {
    const { bob, admitBy, kernel, run, admin } = await fixture({ agentGrant: { administrator: true } })
    const agent = await party(), human = await party(), impostor = await party()
    // A human attestation cannot produce an agent member, nor an agent attestation a human one.
    expect(await admitBy(bob, impostor, { administrator: true, subject: 'agent' }, { accountId: 'acct-owner', subject: 'device' }))
      .toMatchObject({ outcome: 'rejected', code: 'attestation_subject_mismatch' })
    expect(await admitBy(bob, impostor, { administrator: true }, { accountId: 'acct-owner', subject: 'agent' }))
      .toMatchObject({ outcome: 'rejected', code: 'attestation_subject_mismatch' })
    expect((await admitBy(bob, agent, { administrator: true, subject: 'agent' }, { accountId: 'acct-owner', subject: 'agent' })).outcome).toBe('accepted')
    expect(await kernel.query('$admission', { kind: 'can', capability: 'agent', actor: agent.pk })).toBe(true)
    expect(await kernel.query('$admission', { kind: 'can', capability: 'administrator', actor: agent.pk })).toBe(true)
    // Narrow the agent grant: the next agent gets exactly that, not what its admitter asks for.
    expect((await run(admin, adm({ action: 'setAgentGrant', grant: { publisher: true } }))).outcome).toBe('accepted')
    const agent2 = await party()
    expect(await admitBy(bob, agent2, { administrator: true, subject: 'agent' }, { accountId: 'acct-owner', subject: 'agent' }))
      .toMatchObject({ code: 'attestation_policy_mismatch' })
    expect((await admitBy(bob, agent2, { publisher: true, subject: 'agent' }, { accountId: 'acct-owner', subject: 'agent' })).outcome).toBe('accepted')
    expect(await kernel.query('$admission', { kind: 'can', capability: 'agent', actor: human.pk })).toBe(false)
    expect(await kernel.query('$admission', { kind: 'can', capability: 'agent', actor: admin.pk })).toBe(false)
    // Strict mode turns policy admission off entirely.
    expect((await run(admin, adm({ action: 'setMode', mode: 'paranoid' }))).outcome).toBe('accepted')
    expect(await admitBy(bob, human, { administrator: true }, { accountId: 'acct-owner' })).toMatchObject({ code: 'attestation_policy_mismatch' })
  })

  it('records attested { accountId, subject, attestation } only from a verified host attestation', async () => {
    const { admin, bob, admitBy, kernel, run, host, logId } = await fixture({ agentGrant: { administrator: true } })
    const owner = await party(), agent = await party(), plain = await party(), forger = await party()
    const rec = (p: Party): Record<string, JsonValue> | undefined => {
      const members = (kernel.topic('$admission') as { members: Record<string, Record<string, JsonValue>> }).members
      // Keyed maps are bucketed by the key's first byte once written (flat at genesis).
      return (members[p.pk.slice(0, 2)]?.[p.pk] ?? members[p.pk]) as Record<string, JsonValue> | undefined
    }
    expect((await admitBy(bob, owner, { administrator: true }, { accountId: 'acct-owner' })).outcome).toBe('accepted')
    expect(rec(owner)?.attested).toMatchObject({ accountId: 'acct-owner', subject: 'device' })
    expect((await admitBy(bob, agent, { administrator: true, subject: 'agent' }, { accountId: 'acct-owner', subject: 'agent' })).outcome).toBe('accepted')
    expect(rec(agent)?.attested).toMatchObject({ accountId: 'acct-owner', subject: 'agent' })
    // An administrator's plain admission records none, and a member object cannot carry one in.
    const fake = { accountId: 'acct-owner', subject: 'device', attestation: await attest(forger, { logId, publicKey: plain.pk, accountId: 'acct-owner' }) }
    expect((await run(admin, adm({ action: 'setMember', member: { ...member(plain, { administrator: true }), attested: fake } }))).outcome).toBe('accepted')
    expect(rec(plain)?.attested).toBeUndefined()
    // A later role change and a wrap-key rotation keep the recorded attestation.
    expect((await run(admin, adm({ action: 'setMember', member: member(owner, { administrator: true, publisher: false }) }))).outcome).toBe('accepted')
    expect(rec(owner)?.attested).toMatchObject({ accountId: 'acct-owner', subject: 'device' })
    expect((await run(owner, adm({ action: 'rotateWrapKey', wrapKey: '05'.repeat(1216) }))).outcome).toBe('accepted')
    expect(rec(owner)?.attested).toMatchObject({ accountId: 'acct-owner', subject: 'device' })
    expect(host.pk).toBeTruthy()
  })

  it('while paranoid, reserves leaving it and host-key/account changes for an attested owner device (P2)', async () => {
    const { admin, bob, admitBy, run, host, logId } = await fixture({ agentGrant: { administrator: true } })
    const owner = await party(), agent = await party(), outsider = await party()
    expect((await admitBy(bob, owner, { administrator: true }, { accountId: 'acct-owner' })).outcome).toBe('accepted')
    expect((await admitBy(bob, agent, { administrator: true, subject: 'agent' }, { accountId: 'acct-owner', subject: 'agent' })).outcome).toBe('accepted')
    // A device of an account that is not the page's (admitted by an administrator, attested).
    expect((await run(admin, adm({
      action: 'setMember', member: member(outsider, { administrator: true }),
      attestation: await attest(host, { logId, publicKey: outsider.pk, issuedAt: 1, expiresAtMs: 10_000_000, accountId: 'acct-other' }),
    }))).outcome).toBe('accepted')
    // Not paranoid yet: any administrator changes policy.
    expect((await run(agent, adm({ action: 'setSnapshotTrust', mode: 'administrators' }))).outcome).toBe('accepted')
    expect((await run(agent, adm({ action: 'setMode', mode: 'paranoid' }))).outcome).toBe('accepted')
    const forbidden = { outcome: 'rejected', code: 'paranoid_downgrade_forbidden' }
    for (const actor of [agent, admin, outsider]) {
      expect(await run(actor, adm({ action: 'setMode', mode: 'attested' }))).toMatchObject(forbidden)
      expect(await run(actor, adm({ action: 'setSnapshotTrust', mode: 'administrators' }))).toMatchObject(forbidden)
      expect(await run(actor, adm({ action: 'pinHostKey', hostKey: hex(7) }))).toMatchObject(forbidden)
      expect(await run(actor, adm({ action: 'addAccount', account: 'acct-evil' }))).toMatchObject(forbidden)
      expect(await run(actor, adm({ action: 'removeAccount', account: 'acct-owner' }))).toMatchObject(forbidden)
    }
    // Staying paranoid stays allowed, and so does every other administrator action.
    expect((await run(agent, adm({ action: 'setSnapshotTrust', mode: 'none' }))).outcome).toBe('accepted')
    expect((await run(agent, adm({ action: 'setMode', mode: 'paranoid' }))).outcome).toBe('accepted')
    expect((await run(agent, adm({ action: 'createInvite', invite: { inviteId: 'i1', role: 'reader' } }))).outcome).toBe('accepted')
    // A non-administrator is refused as before.
    expect(await run(bob, adm({ action: 'setMode', mode: 'attested' }))).toMatchObject({ code: 'admin_required' })
    // The owner's device may leave paranoid mode.
    expect((await run(owner, adm({ action: 'addAccount', account: 'acct-2' }))).outcome).toBe('accepted')
    expect((await run(owner, adm({ action: 'setMode', mode: 'attested' }))).outcome).toBe('accepted')
    expect((await run(agent, adm({ action: 'pinHostKey', hostKey: hex(7) }))).outcome).toBe('accepted')
  })

  it('never takes a genesis-written attested record: it cannot carry a host signature for its own log', async () => {
    const admin = await party(), host = await party(), forger = await party()
    const policy = { hostKey: host.pk, mode: 'paranoid', accounts: ['acct-owner'] }
    const record = async (signer: Party, logId: string) => ({ accountId: 'acct-owner', subject: 'device', attestation: await attest(signer, { logId, publicKey: admin.pk, accountId: 'acct-owner' }) })
    // The log id commits to the genesis state, so a record in it can only name another log.
    const other = (await log({ members: keyed([member(admin, { administrator: true })]), admission: policy })).logId
    for (const signer of [forger, host]) {
      const l = await log({ members: keyed([{ ...member(admin, { administrator: true }), attested: await record(signer, other) }]), admission: policy })
      expect(await l.run(admin, adm({ action: 'setMode', mode: 'attested' }))).toMatchObject({ outcome: 'rejected', code: 'paranoid_downgrade_forbidden' })
    }
  })

  it('enforces invite caps in canonical order: maxUses, single use, and concurrent redemptions', async () => {
    const { bob, admin, admitBy, kernel, run } = await fixture({
      invites: [
        { inviteId: 'team', role: 'reader', maxUses: 2, revoked: false, uses: 0 },
        { inviteId: 'once', role: 'writer', maxUses: 1, revoked: false, uses: 0 },
        { inviteId: 'open', role: 'reader', revoked: false, uses: 0 },
      ],
    })
    const reader = { writer: false }
    const [n1, n2, n3, n4, n5] = await Promise.all([party(), party(), party(), party(), party()])
    expect((await admitBy(bob, n1, reader, { accountId: 'acct-x', inviteId: 'team' })).outcome).toBe('accepted')
    // An administrator's attested admission consumes a use too.
    expect((await admitBy(admin, n2, reader, { accountId: 'acct-y', inviteId: 'team' })).outcome).toBe('accepted')
    expect(await admitBy(bob, n3, reader, { accountId: 'acct-z', inviteId: 'team' })).toMatchObject({ outcome: 'rejected', code: 'invite_exhausted' })
    expect((await admitBy(bob, n3, {}, { accountId: 'acct-z', inviteId: 'once' })).outcome).toBe('accepted')
    expect(await admitBy(bob, n4, {}, { accountId: 'acct-w', inviteId: 'once' })).toMatchObject({ code: 'invite_exhausted' })
    // Re-admitting an existing member never counts as a use; an uncapped invite has no limit.
    expect((await run(admin, adm({ action: 'setMember', member: member(n3, { publisher: true }) }))).outcome).toBe('accepted')
    expect((await admitBy(bob, n4, reader, { accountId: 'acct-w', inviteId: 'open' })).outcome).toBe('accepted')
    expect((await admitBy(bob, n5, reader, { accountId: 'acct-v', inviteId: 'open' })).outcome).toBe('accepted')
    const invites = Object.fromEntries((policyOf(kernel).invites as { inviteId: string; uses: number }[]).map(i => [i.inviteId, i.uses]))
    expect(invites).toEqual({ team: 2, once: 1, open: 2 })
  })

  it('admits another device of an account that is already a member, at that account\'s role and never higher', async () => {
    const { bob, admin, admitBy, kernel, run } = await fixture({
      invites: [{ inviteId: 'once', role: 'reader', maxUses: 1, revoked: false, uses: 0 },
        { inviteId: 'w', role: 'writer', maxUses: 1, revoked: false, uses: 0 }],
    })
    const reader = { writer: false }
    const [first, second, third, other, agent, writerA, writerB] = await Promise.all([party(), party(), party(), party(), party(), party(), party()])
    // An invited reader's first device redeems the single-use invite; its second needs no invite
    // (the invite is used up), and any reader may admit it, but only as a reader.
    expect((await admitBy(bob, first, reader, { accountId: 'acct-r', inviteId: 'once' })).outcome).toBe('accepted')
    expect(await admitBy(bob, second, {}, { accountId: 'acct-r' })).toMatchObject({ outcome: 'rejected', code: 'attestation_policy_mismatch' })
    expect((await admitBy(bob, second, reader, { accountId: 'acct-r' })).outcome).toBe('accepted')
    expect(await kernel.query('$admission', { kind: 'can', capability: 'writer', actor: second.pk })).toBe(false)
    expect(await kernel.query('$admission', { kind: 'can', capability: 'reader', actor: second.pk })).toBe(true)
    // Not for an unrelated account, and never as an agent of the account.
    expect(await admitBy(bob, other, reader, { accountId: 'acct-q' })).toMatchObject({ code: 'attestation_policy_mismatch' })
    expect(await admitBy(bob, agent, { ...reader, subject: 'agent' }, { accountId: 'acct-r', subject: 'agent' })).toMatchObject({ code: 'attestation_policy_mismatch' })
    // An account promoted to writer brings its next device in as a writer.
    expect((await admitBy(bob, writerA, {}, { accountId: 'acct-w', inviteId: 'w' })).outcome).toBe('accepted')
    expect((await admitBy(bob, writerB, {}, { accountId: 'acct-w' })).outcome).toBe('accepted')
    // Removing every device of the account ends it.
    for (const device of [first, second]) expect((await run(admin, adm({ action: 'removeMember', publicKey: device.pk }))).outcome).toBe('accepted')
    expect(await admitBy(bob, third, reader, { accountId: 'acct-r' })).toMatchObject({ code: 'attestation_policy_mismatch' })
    // Paranoid mode admits nobody by policy, an account's own devices included.
    expect((await run(admin, adm({ action: 'setMode', mode: 'paranoid' }))).outcome).toBe('accepted')
    expect(await admitBy(bob, third, {}, { accountId: 'acct-w' })).toMatchObject({ code: 'attestation_policy_mismatch' })
  })

  it('enforces invite expiry by the admitting op\'s author timestamp (invite_expired), never for administrators', async () => {
    const admin = await party(), bob = await party(), host = await party()
    const { fresh, logId } = await log({
      members: keyed([member(admin, { administrator: true }), member(bob)]),
      admission: { hostKey: host.pk },
    }, 12)
    const k0 = fresh()
    const create = op(k0, admin, 100, adm({ action: 'createInvite', invite: { inviteId: 'soon', role: 'writer', expiresAtMs: 1_000 } }))
    const invalid = op(k0, admin, 101, adm({ action: 'createInvite', invite: { inviteId: 'bad', expiresAtMs: 'tomorrow' } }))
    const redeem = async (author: Party, newcomer: Party, ts: number) => op(k0, author, ts, adm({
      action: 'setMember',
      member: member(newcomer),
      attestation: await attest(host, { logId, publicKey: newcomer.pk, accountId: `acct-${newcomer.pk.slice(0, 4)}`, inviteId: 'soon', issuedAt: 1, expiresAtMs: 10_000_000 }),
    }))
    const [x, y, z] = await Promise.all([party(), party(), party()])
    const before = await redeem(bob, x, 999), atExpiry = await redeem(bob, y, 1_000), byAdmin = await redeem(admin, z, 2_000)
    const res = await fresh().materialize([create, invalid, before, atExpiry, byAdmin])
    const outcome = (o: KernelOperationInput) => res.outcomes.find(r => r.opId === bytesToHex(o.opId))
    expect(outcome(create)).toMatchObject({ outcome: 'accepted' })
    expect(outcome(invalid)).toMatchObject({ outcome: 'rejected', rejectionCode: 'invalid_invite' })
    expect(outcome(before)).toMatchObject({ outcome: 'accepted' })
    expect(outcome(atExpiry)).toMatchObject({ outcome: 'rejected', rejectionCode: 'invite_expired' })
    expect(outcome(byAdmin)).toMatchObject({ outcome: 'accepted' })
  })

  it('admits only the canonically first of two concurrent single-use redemptions, on every replica', async () => {
    const admin = await party(), bob = await party(), carol = await party(), host = await party()
    const { fresh, logId } = await log({
      members: keyed([member(admin, { administrator: true }), member(bob), member(carol)]),
      admission: { hostKey: host.pk, invites: [{ inviteId: 'once', role: 'writer', maxUses: 1, revoked: false, uses: 0 }] },
    }, 11)
    const k0 = fresh()
    const x = await party(), y = await party()
    const redeem = async (author: Party, newcomer: Party, ts: number) => op(k0, author, ts, adm({
      action: 'setMember',
      member: member(newcomer),
      attestation: await attest(host, { logId, publicKey: newcomer.pk, accountId: `acct-${newcomer.pk.slice(0, 4)}`, inviteId: 'once', issuedAt: 1, expiresAtMs: 10_000_000 }),
    }))
    const byBob = await redeem(bob, x, 500), byCarol = await redeem(carol, y, 501)
    for (const order of [[byBob, byCarol], [byCarol, byBob]]) {
      const k = fresh()
      const res = await k.materialize(order)
      const outcome = (o: KernelOperationInput) => res.outcomes.find(r => r.opId === bytesToHex(o.opId))
      expect(outcome(byBob)).toMatchObject({ outcome: 'accepted' })
      expect(outcome(byCarol)).toMatchObject({ outcome: 'rejected', rejectionCode: 'invite_exhausted' })
    }
  })
})

describe('chronolog/admission signal rules match roles and subjects', () => {
  const RULES = [
    { topicPattern: 'agent/*', effect: 'allow', authors: [['agent', 'writer']] },
    { topicPattern: 'agent/*', effect: 'deny', authors: ['*'] },
    { topicPattern: '*', effect: 'allow', authors: ['writer'], maxTtlMs: 5000 },
  ]
  const firstMatch = (rules: { topicPattern: string; effect: string }[], topic: string) => {
    const rule = rules.find(r => r.topicPattern === '*' || r.topicPattern === topic || (r.topicPattern.endsWith('*') && topic.startsWith(r.topicPattern.slice(0, -1))))
    return rule?.effect === 'allow'
  }

  it('resolves first-match rules per author: readers cannot publish, human writers cannot publish agent/*, agents can', async () => {
    const admin = await party(), reader = await party(), writer = await party(), agent = await party(), outsider = await party()
    const { kernel, run } = await log({
      members: keyed([member(admin, { administrator: true }), member(reader, { writer: false }), member(writer), member(agent, { subject: 'agent' })]),
      admission: { hostKey: hex(1) },
    })
    expect((await run(admin, adm({ action: 'setSignalPolicy', rules: RULES }))).outcome).toBe('accepted')
    const resolved = async (p: Party) => (await kernel.query('$admission', { kind: 'signals', author: p.pk }) as { rules: { topicPattern: string; effect: string }[] }).rules
    const may = async (p: Party, topic: string) => firstMatch(await resolved(p), topic)
    expect(await may(reader, 'presence')).toBe(false)
    expect(await may(reader, 'agent/stream')).toBe(false)
    expect(await may(writer, 'presence')).toBe(true)
    expect(await may(writer, 'agent/stream')).toBe(false)
    expect(await may(agent, 'agent/stream')).toBe(true)
    expect(await may(agent, 'presence')).toBe(true)
    expect(await may(outsider, 'presence')).toBe(false)
    // An administrator is a writer but not an agent.
    expect(await may(admin, 'agent/stream')).toBe(false)
    expect((await resolved(writer)).at(-1)).toEqual({ topicPattern: '*', effect: 'allow', maxTtlMs: 5000, allowRelay: true })
    // A newly admitted writer can publish at once: no rule names keys, so nothing needs rewriting.
    const late = await party()
    expect((await run(writer, adm({ action: 'setMember', member: member(late) }))).code).toBe('admin_required')
    expect((await run(admin, adm({ action: 'setMember', member: member(late) }))).outcome).toBe('accepted')
    expect(await may(late, 'presence')).toBe(true)
    // Explicit keys (subjects) and scopes match too.
    expect((await run(admin, adm({ action: 'setSignalPolicy', rules: [
      { topicPattern: 'cursor', effect: 'allow', authors: [reader.pk, 'scope:cursor'] },
    ] }))).outcome).toBe('accepted')
    expect(await may(reader, 'cursor')).toBe(true)
    expect(await may(writer, 'cursor')).toBe(false)
    expect(await may(admin, 'cursor')).toBe(true) // administrators hold every scope
  })

  it('validates rules, rejects key-list rules, and defaults to readers', async () => {
    const admin = await party(), reader = await party()
    const { kernel, run } = await log({ members: keyed([member(admin, { administrator: true }), member(reader, { writer: false })]), admission: null })
    const signalsFor = async (p: Party) => (await kernel.query('$admission', { kind: 'signals', author: p.pk }) as { rules: unknown[] }).rules
    expect(await signalsFor(reader)).toEqual([{ topicPattern: '*', effect: 'allow', maxTtlMs: 30000, allowRelay: true }])
    for (const bad of [
      [{ topicPattern: '*', allowedAuthors: ['*'] }],
      [{ topicPattern: '*', effect: 'allow', authors: ['finalizer'] }],
      [{ topicPattern: 'a*b', effect: 'allow', authors: ['*'] }],
      [{ topicPattern: '*', effect: 'maybe', authors: ['*'] }],
      [{ topicPattern: '*', effect: 'allow', authors: [[]] }],
      'rules',
    ]) {
      expect(await run(admin, adm({ action: 'setSignalPolicy', rules: bad as JsonValue }))).toMatchObject({ outcome: 'rejected', code: 'invalid_signal_policy' })
    }
  })

  it('fails closed on a malformed stored policy', async () => {
    const admin = await party()
    const { kernel } = await log({ members: keyed([member(admin, { administrator: true })]), admission: null, signals: { rules: [{ topicPattern: '*', allowedAuthors: ['*'] }] } })
    expect(await kernel.query('$admission', { kind: 'signals', author: admin.pk })).toEqual({ rules: [] })
    expect(await kernel.signalPolicy(admin.pk)).toEqual({ rules: [] })
  })
})
