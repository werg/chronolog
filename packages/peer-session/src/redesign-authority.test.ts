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
import { createRedesignIdentity, RedesignHostService } from './redesign-session.js'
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
  })
})
