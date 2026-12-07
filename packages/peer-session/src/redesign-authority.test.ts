import { describe, expect, it } from 'vitest'
import { vString } from '@chronolog/datalog'
import {
  applyAuthorityFact,
  AuthorityRegisters,
  createAuthorityFact,
  evaluateAuthority,
  replayAuthority,
  signJoinAttestation,
} from './redesign-authority.js'
import type { AuthorityAssertion, AuthorityGenesis } from './redesign-authority.js'
import { signFact } from '@chronolog/kernel'
import {
  createRedesignIdentity,
  encryptFactForGroup,
  generateEpochKey,
  RedesignHostService,
  signMailboxRegistration,
  verifyAuthorityBinding,
} from './redesign-session.js'
import type { RedesignPrincipalIdentity } from './redesign-session.js'

const LOG = 'f'.repeat(64)

function setup(overrides?: Partial<AuthorityGenesis>) {
  const issuer = createRedesignIdentity()
  const owner = createRedesignIdentity({ accountId: 'acct:owner' })
  const genesis: AuthorityGenesis = {
    logId: LOG,
    creatorPublicKeyHex: owner.publicKeyHex,
    creatorAccountId: 'acct:owner',
    admissionPreset: 'attestedAdmission',
    trustedIssuers: [issuer.publicKeyHex],
    defaultSelfAdmitRole: 'writer',
    openRoles: ['writer', 'reader'],
    maxAttestationSkewMs: 300_000,
    ...overrides,
  }
  let regs = AuthorityRegisters.initial(genesis)
  const history: { fact: ReturnType<typeof createAuthorityFact>; timeMs: number }[] = []
  const submit = (author: RedesignPrincipalIdentity, assertions: AuthorityAssertion[], timeMs = 1_000) => {
    const fact = createAuthorityFact({ logId: LOG, author, authorTimeMs: timeMs, assertions })
    const res = applyAuthorityFact(genesis, regs, evaluateAuthority(genesis, regs, timeMs), fact, timeMs)
    if (res.ok) {
      regs = res.registers
      history.push({ fact, timeMs })
    }
    return res
  }
  const can = (who: RedesignPrincipalIdentity, action: string, timeMs = 1_000) =>
    evaluateAuthority(genesis, regs, timeMs).queryCan(vString(who.publicKeyHex), vString(action), vString(LOG)).allowed
  const join = (device: RedesignPrincipalIdentity, accountId: string, issuedAtMs: number, nowMs: number, signer = issuer) =>
    submit(
      device,
      [
        {
          relation: 'join',
          accountId,
          issuerHex: signer.publicKeyHex,
          issuedAtMs,
          expiresAtMs: issuedAtMs + 60_000,
          signatureHex: signJoinAttestation(signer.signingSeed, {
            logId: LOG,
            deviceHex: device.publicKeyHex,
            accountId,
            issuedAtMs,
            expiresAtMs: issuedAtMs + 60_000,
          }),
        },
      ],
      nowMs,
    )
  return { genesis, issuer, owner, submit, can, join, history, regs: () => regs }
}

describe('authority as sequenced signed facts', () => {
  it('admits only through principals who hold admit, and owners only through owners', () => {
    const { owner, submit, can } = setup()
    const writer = createRedesignIdentity()
    const admin = createRedesignIdentity()
    const stranger = createRedesignIdentity()

    expect(submit(stranger, [{ relation: 'admit', principalHex: stranger.publicKeyHex, role: 'owner' }]).ok).toBe(false)
    expect(submit(owner, [{ relation: 'admit', principalHex: writer.publicKeyHex, role: 'writer' }]).ok).toBe(true)
    expect(submit(writer, [{ relation: 'admit', principalHex: stranger.publicKeyHex, role: 'writer' }]).ok).toBe(false)
    expect(submit(owner, [{ relation: 'admit', principalHex: admin.publicKeyHex, role: 'admin' }]).ok).toBe(true)
    // An admin admits writers but cannot mint another admin or owner
    expect(submit(admin, [{ relation: 'admit', principalHex: stranger.publicKeyHex, role: 'admin' }]).ok).toBe(false)
    expect(submit(admin, [{ relation: 'admit', principalHex: stranger.publicKeyHex, role: 'reader' }]).ok).toBe(true)

    expect(can(writer, 'write')).toBe(true)
    expect(can(stranger, 'read')).toBe(true)
    expect(can(stranger, 'write')).toBe(false)
  })

  it('removes devices with the right authority and keeps the creator', () => {
    const { owner, submit, can } = setup()
    const writer = createRedesignIdentity()
    const admin = createRedesignIdentity()
    submit(owner, [{ relation: 'admit', principalHex: writer.publicKeyHex, role: 'writer' }])
    submit(owner, [{ relation: 'admit', principalHex: admin.publicKeyHex, role: 'admin' }])

    expect(submit(writer, [{ relation: 'revoke_device', principalHex: admin.publicKeyHex }]).ok).toBe(false)
    expect(submit(admin, [{ relation: 'revoke_device', principalHex: owner.publicKeyHex }]).ok).toBe(false)
    expect(submit(admin, [{ relation: 'revoke_device', principalHex: writer.publicKeyHex }]).ok).toBe(true)
    expect(can(writer, 'read')).toBe(false)
    // A device can always remove itself
    expect(submit(admin, [{ relation: 'revoke_device', principalHex: admin.publicKeyHex }]).ok).toBe(true)
    expect(can(admin, 'read')).toBe(false)
    expect(can(owner, 'admin')).toBe(true)
  })

  it('self-admits with a fresh trusted attestation; the log, not the device, picks the role', () => {
    const { owner, submit, can, join } = setup()
    const rogue = createRedesignIdentity()
    const phone = createRedesignIdentity()
    const laptop = createRedesignIdentity()

    expect(join(phone, 'acct:bob', 1_000, 1_000, rogue).ok).toBe(false)
    expect(join(phone, 'acct:bob', 1_000, 1_000_000).ok).toBe(false)
    expect(join(phone, 'acct:bob', 1_000, 1_500).ok).toBe(true)
    expect(can(phone, 'write')).toBe(true)
    expect(can(phone, 'admit')).toBe(false)
    // Admission was decided at its position: it outlives the attestation's expiry
    expect(can(phone, 'write', 10_000_000)).toBe(true)

    expect(submit(owner, [{ relation: 'account_role', accountId: 'acct:carol', role: 'admin' }]).ok).toBe(true)
    expect(join(laptop, 'acct:carol', 2_000, 2_000).ok).toBe(true)
    expect(can(laptop, 'admit')).toBe(true)

    // A removed device cannot rejoin by itself
    submit(owner, [{ relation: 'revoke_device', principalHex: phone.publicKeyHex }])
    expect(join(phone, 'acct:bob', 3_000, 3_000).ok).toBe(false)
  })

  it('takes open joins only with open roles', () => {
    const { submit, can } = setup({ admissionPreset: 'openAdmission' })
    const visitor = createRedesignIdentity()
    const climber = createRedesignIdentity()
    expect(submit(visitor, [{ relation: 'open_join', role: 'writer' }]).ok).toBe(true)
    expect(can(visitor, 'write')).toBe(true)
    expect(submit(climber, [{ relation: 'open_join', role: 'admin' }]).ok).toBe(false)
    expect(can(climber, 'read')).toBe(false)
  })

  it('replays settled authority facts to the same answers', () => {
    const { genesis, owner, submit, join, history, regs } = setup()
    const writer = createRedesignIdentity()
    const phone = createRedesignIdentity()
    submit(owner, [{ relation: 'admit', principalHex: writer.publicKeyHex, role: 'writer' }])
    join(phone, 'acct:bob', 1_000, 1_100)
    submit(owner, [{ relation: 'revoke_device', principalHex: writer.publicKeyHex }], 1_200)

    const replayed = replayAuthority(genesis, history)
    expect(replayed.rejected).toBe(0)
    expect(replayed.evaluation.query('can')).toEqual(evaluateAuthority(genesis, regs(), 1_200).query('can'))
  })
})

describe('host sequencing of authority facts', () => {
  it('settles authority facts on the authority domain, with the can root in the signed statement', async () => {
    const host = new RedesignHostService()
    const owner = createRedesignIdentity({ accountId: 'acct:owner' })
    const writer = createRedesignIdentity()
    const genesis = await host.createLog({ creator: owner })

    const forged = createAuthorityFact({
      logId: genesis.logId,
      author: writer,
      authorTimeMs: 1,
      assertions: [{ relation: 'admit', principalHex: writer.publicKeyHex, role: 'owner' }],
    })
    const refused = await host.submitAuthorityFact(genesis.logId, forged)
    expect(refused.ok).toBe(false)

    const admitted = await host.admitPrincipal(genesis.logId, {
      admitter: owner,
      principalHex: writer.publicKeyHex,
      role: 'writer',
    })
    const boot = await host.boot({ logId: genesis.logId })
    expect(boot.authorityStatement.height).toBe(admitted.authorityHeight)
    expect(boot.authorityStatement.context?.['authorityRoot']).toBe(boot.authorityRoot)
    expect(boot.authorityStatement.from).toBe(1)
    expect(boot.authorityStatement.to).toBe(1)

    // A thin client accepts the root only from the genesis sequencer's statement for this genesis
    expect(verifyAuthorityBinding(boot.genesis, boot.authorityStatement, boot.authorityRoot)).toBe(true)
    expect(verifyAuthorityBinding(boot.genesis, boot.authorityStatement, '0'.repeat(64))).toBe(false)
    const swapped = { ...boot.genesis, trustedIssuers: [writer.publicKeyHex] }
    expect(verifyAuthorityBinding(swapped, boot.authorityStatement, boot.authorityRoot)).toBe(false)
    const otherHost = new RedesignHostService()
    const impostor = { ...boot.genesis, sequencerPublicKeyHex: otherHost.identity.publicKeyHex }
    expect(verifyAuthorityBinding(impostor, boot.authorityStatement, boot.authorityRoot)).toBe(false)
  })
})

describe('host intake of encrypted envelopes', () => {
  async function privateLog() {
    const host = new RedesignHostService()
    const owner = createRedesignIdentity({ accountId: 'acct:owner' })
    const writer = createRedesignIdentity()
    const group = 'a'.repeat(64)
    const genesis = await host.createLog({
      creator: owner,
      domains: [{ domain: 'private', label: group, isDefaultDomain: true, topics: ['notes'], order: 'arrival' }],
    })
    await host.admitPrincipal(genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const groupKey = generateEpochKey()
    const factBy = (author: RedesignPrincipalIdentity) =>
      signFact(
        {
          v: 3,
          author: author.publicKey,
          authorTime: 5,
          target: { kind: 'log', logId: genesis.logId },
          label: group,
          parts: [{ kind: 'command', topic: 'notes', command: 'add', input: { text: 'x' } }],
          nonce: globalThis.crypto.getRandomValues(new Uint8Array(16)),
        },
        author.signingSeed,
      )
    return { host, owner, writer, group, genesis, groupKey, factBy }
  }

  it('rejects an envelope that claims someone else as its author', async () => {
    const { host, writer, genesis, groupKey, factBy } = await privateLog()
    const intruder = createRedesignIdentity()
    const own = await encryptFactForGroup({ fact: factBy(intruder), authorSigningSeed: intruder.signingSeed, groupKey, epoch: 1 })
    // Signed honestly as itself: a non-member may not write
    const asSelf = await host.submitEntry(genesis.logId, { domain: 'private', encryptedEnvelope: own })
    expect(asSelf.ok).toBe(false)
    // Relabelled as the writer: the outer signature no longer matches
    const spoofed = await host.submitEntry(genesis.logId, {
      domain: 'private',
      encryptedEnvelope: { ...own, author: writer.publicKey },
    })
    expect(spoofed.ok).toBe(false)
    if (!spoofed.ok) expect(spoofed.code).toBe('INVALID_SIGNATURE')

    const honest = await encryptFactForGroup({ fact: factBy(writer), authorSigningSeed: writer.signingSeed, groupKey, epoch: 1 })
    expect((await host.submitEntry(genesis.logId, { domain: 'private', encryptedEnvelope: honest })).ok).toBe(true)
  })

  it('accepts hidden-author envelopes only under a mailbox key a writer registered', async () => {
    const { host, writer, group, genesis, groupKey, factBy } = await privateLog()
    const hidden = await encryptFactForGroup({ fact: factBy(writer), groupKey, epoch: 1, hideMetadata: true })
    const before = await host.submitEntry(genesis.logId, { domain: 'private', encryptedEnvelope: hidden })
    expect(before.ok).toBe(false)

    const outsider = createRedesignIdentity()
    const bogus = host.registerGroupMailboxKey(genesis.logId, {
      group,
      epoch: 1,
      ...signMailboxRegistration({ logId: genesis.logId, group, epoch: 1, groupKey: generateEpochKey(), registrant: outsider }),
    })
    expect(bogus.ok).toBe(false)

    const registered = host.registerGroupMailboxKey(genesis.logId, {
      group,
      epoch: 1,
      ...signMailboxRegistration({ logId: genesis.logId, group, epoch: 1, groupKey, registrant: writer }),
    })
    expect(registered.ok).toBe(true)
    const after = await host.submitEntry(genesis.logId, { domain: 'private', encryptedEnvelope: hidden })
    expect(after.ok).toBe(true)
  })

  it('refuses a fact whose label is not its domain label', async () => {
    const { host, writer, genesis } = await privateLog()
    const publicFact = signFact(
      {
        v: 3,
        author: writer.publicKey,
        authorTime: 5,
        target: { kind: 'log', logId: genesis.logId },
        label: 'public',
        parts: [{ kind: 'command', topic: 'notes', command: 'add', input: {} }],
      },
      writer.signingSeed,
    )
    const res = await host.submitEntry(genesis.logId, { domain: 'private', publicFact })
    expect(res.ok).toBe(false)
  })
})
