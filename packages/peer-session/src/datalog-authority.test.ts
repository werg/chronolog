import { describe, expect, it } from 'vitest'
import { vString } from '@chronolog/datalog'
import {
  applyAuthorityFact,
  AuthorityRegisters,
  canDecideDerivation,
  createAuthorityFact,
  credentialPart,
  derivationDecidersOf,
  evaluateAuthority,
  parseDerivationDeciders,
  replayAuthority,
  signJoinAttestation,
} from './datalog-authority.js'
import { MAX_RECOVERY_REQUESTS, RECOVERY_REQUEST_TTL_MS, defaultJoinRoleOf, delegatedMembers, delegationViewChanges, delegationViewEntries, delegationViewRoot, effectiveRole, groupAdmits, keyFingerprint, parseGroupPolicy, sequencerKeyHash, MAX_JOIN_REQUESTS_PER_ACCOUNT, MAX_PROPOSALS_PER_ACCOUNT, parseQuorum, proposalEndorsements, proposalIdOf, quorumApproverAccounts, signHostRequest } from './datalog-authority.js'
import type { AuthorityAssertion, AuthorityGenesis, AuthorityRole, DelegationGrant, DelegationViewChanges, HostRequestAction, SourceGenesis } from './datalog-authority.js'
import { encodeKernelCbor, signFact } from '@chronolog/kernel'
import {
  createBootAuthProof,
  createPseudonym,
  createLogIdentity,
  deriveLogPrincipal,
  encryptFactForGroup,
  generateEpochKey,
  groupEpoch,
  LogService,
  LogSession,
  REQUEST_FRESHNESS_MS,
  sealGroupLockbox,
  signCheckpointClaim,
  verifyAuthorityBinding,
  activateForeignImport,
  addGroupPseudonyms,
  admitPrincipal,
  createLog,
  reportBadNotice,
  rotateGroupEpoch,
} from './log-session.js'
import type { BootRequest, BootResponse, LogPrincipalIdentity } from './log-session.js'
import { createGuardians, openRecoveryShare, rebuildRecoveryKeyring, sealRecoveryShare } from './log-recovery.js'
import type { DomainProgram } from '@chronolog/kernel'

const LOG = 'f'.repeat(64)

/** The changes from the grants `base` holds (null: none) to the cut `grants`, unchecked (a test may send a bad cut). */
function changesOf(base: ReadonlyMap<string, DelegationGrant> | null, grants: readonly DelegationGrant[]): DelegationViewChanges {
  const key = (g: DelegationGrant): string => (g.accountId !== undefined ? `account:${g.accountId}` : g.deviceHex)
  try {
    return delegationViewChanges(base, new Map(grants.map(g => [key(g), g])))
  } catch {
    return { set: grants, removed: [] }
  }
}

function setup(overrides?: Partial<AuthorityGenesis>) {
  const issuer = createLogIdentity()
  const owner = createLogIdentity({ accountId: 'acct:owner' })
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
  const submit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[], timeMs = 1_000) => {
    const fact = createAuthorityFact({ logId: LOG, author, authorTimeMs: timeMs, assertions })
    const res = applyAuthorityFact(genesis, regs, evaluateAuthority(genesis, regs, timeMs), fact, timeMs)
    if (res.ok) {
      regs = res.registers
      history.push({ fact, timeMs })
    }
    return res
  }
  const can = (who: LogPrincipalIdentity, action: string, timeMs = 1_000) =>
    evaluateAuthority(genesis, regs, timeMs).queryCan(vString(who.publicKeyHex), vString(action), vString(LOG)).allowed
  const join = (device: LogPrincipalIdentity, accountId: string, issuedAtMs: number, nowMs: number, signer = issuer) =>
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
    const writer = createLogIdentity()
    const admin = createLogIdentity()
    const stranger = createLogIdentity()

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
    const writer = createLogIdentity()
    const admin = createLogIdentity()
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
    const rogue = createLogIdentity()
    const phone = createLogIdentity()
    const laptop = createLogIdentity()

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

  it('takes an attestation from an issuer whose clock runs a little ahead, and until the expiry its issuer set', () => {
    const { can, join } = setup()
    const early = createLogIdentity()
    const late = createLogIdentity()
    const future = createLogIdentity()
    // Issued 10 s "after" the log's clock: within the skew
    expect(join(early, 'acct:bob', 20_000, 10_000).ok).toBe(true)
    expect(can(early, 'write', 10_000)).toBe(true)
    // Used 59 s after issue: still before its expiry (one minute here)
    expect(join(late, 'acct:bob', 1_000, 60_000).ok).toBe(true)
    // Issued further ahead than the skew allows
    expect(join(future, 'acct:bob', 1_000_000, 10_000).ok).toBe(false)
  })

  it('takes open joins only with open roles', () => {
    const { submit, can } = setup({ admissionPreset: 'openAdmission' })
    const visitor = createLogIdentity()
    const climber = createLogIdentity()
    expect(submit(visitor, [{ relation: 'open_join', role: 'writer' }]).ok).toBe(true)
    expect(can(visitor, 'write')).toBe(true)
    expect(submit(climber, [{ relation: 'open_join', role: 'admin' }]).ok).toBe(false)
    expect(can(climber, 'read')).toBe(false)
  })

  it('takes the joining device\'s wrap key in its join fact, and from a device waiting as a join request', () => {
    const s = setup()
    const wrap = (who: LogPrincipalIdentity) => ({ relation: 'wrap_key' as const, wrapKeyHex: Buffer.from(who.wrapPublicKey).toString('hex') })
    const visitor = createLogIdentity()
    expect(s.submit(visitor, [{ relation: 'open_join', role: 'writer' }, wrap(visitor)]).ok).toBe(true)
    expect(s.regs().wrapKeys.get(visitor.publicKeyHex)).toBe(wrap(visitor).wrapKeyHex)
    // Nothing else rides along with a join, and a stranger publishes no wrap key
    const other = createLogIdentity()
    expect(s.submit(other, [{ relation: 'open_join', role: 'writer' }, wrap(other), wrap(other)])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(other, [wrap(other), { relation: 'open_join', role: 'writer' }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(other, [wrap(other)])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // A device that waits for approval publishes its wrap key with its request: the approver seals at once
    expect(s.submit(s.owner, [{ relation: 'admission_mode', mode: 'approval' }]).ok).toBe(true)
    expect(s.submit(other, [{ relation: 'open_join', role: 'writer' }, wrap(other)]).ok).toBe(true)
    expect(s.regs().joinRequests.has(other.publicKeyHex)).toBe(true)
    expect(s.regs().wrapKeys.get(other.publicKeyHex)).toBe(wrap(other).wrapKeyHex)
    expect(s.can(other, 'read')).toBe(false)
  })

  it('takes the name a join carries: the member\'s at once, its request\'s until approved', () => {
    const s = setup()
    const wrap = (who: LogPrincipalIdentity) => ({ relation: 'wrap_key' as const, wrapKeyHex: Buffer.from(who.wrapPublicKey).toString('hex') })
    const name = (displayName: string | null) => ({ relation: 'display_name' as const, displayName })
    const attested = (device: LogPrincipalIdentity, accountId: string): AuthorityAssertion => ({
      relation: 'join', accountId, issuerHex: s.issuer.publicKeyHex, issuedAtMs: 1_000, expiresAtMs: 61_000,
      signatureHex: signJoinAttestation(s.issuer.signingSeed, { logId: LOG, deviceHex: device.publicKeyHex, accountId, issuedAtMs: 1_000, expiresAtMs: 61_000 }),
    })
    const named = () => Object.fromEntries(s.regs().displayNames)
    // An open join: the device's key is named
    const visitor = createLogIdentity()
    expect(s.submit(visitor, [{ relation: 'open_join', role: 'writer' }, wrap(visitor), name('Vera')]).ok).toBe(true)
    expect(named()[`pk:${visitor.publicKeyHex}`]).toBe('Vera')
    // An attested join names the account, for every device of it; a join without a wrap key may still carry one
    const laptop = createLogIdentity()
    expect(s.submit(laptop, [attested(laptop, 'acct:ada'), wrap(laptop), name('Ada')]).ok).toBe(true)
    const phone = createLogIdentity()
    expect(s.submit(phone, [attested(phone, 'acct:ada'), name('Ada L.')]).ok).toBe(true)
    expect(named()['account:acct:ada']).toBe('Ada L.')
    // The name comes last, once; a join never clears a name; a stranger names no one
    const other = createLogIdentity()
    expect(s.submit(other, [{ relation: 'open_join', role: 'writer' }, name('X'), wrap(other)])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(other, [{ relation: 'open_join', role: 'writer' }, wrap(other), name('X'), name('Y')])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(other, [{ relation: 'open_join', role: 'writer' }, wrap(other), name(null)])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(other, [name('X')])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // Under approval the name waits with the request: approvers see it, and it is the member's once let in
    expect(s.submit(s.owner, [{ relation: 'admission_mode', mode: 'approval' }]).ok).toBe(true)
    const grace = createLogIdentity()
    expect(s.submit(grace, [attested(grace, 'acct:grace'), wrap(grace), name('Grace')]).ok).toBe(true)
    expect(s.regs().joinRequests.get(grace.publicKeyHex)).toMatchObject({ accountId: 'acct:grace', displayName: 'Grace' })
    expect(named()['account:acct:grace']).toBeUndefined()
    expect(s.submit(s.owner, [{ relation: 'approve_join', principalHex: grace.publicKeyHex }]).ok).toBe(true)
    expect(named()['account:acct:grace']).toBe('Grace')
    // Admitted with a role directly, it keeps the name for the identity it claimed; bound to another account, it names no one
    const guest = createLogIdentity()
    expect(s.submit(guest, [{ relation: 'open_join', role: 'reader' }, wrap(guest), name('Guest')]).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'admit', principalHex: guest.publicKeyHex, role: 'reader' }]).ok).toBe(true)
    expect(named()[`pk:${guest.publicKeyHex}`]).toBe('Guest')
    const claimant = createLogIdentity()
    expect(s.submit(claimant, [attested(claimant, 'acct:mallory'), name('Ada')]).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'admit', principalHex: claimant.publicKeyHex, role: 'writer', accountId: 'acct:other' }]).ok).toBe(true)
    expect(named()['account:acct:other']).toBeUndefined()
    // A declined request takes its name with it
    const late = createLogIdentity()
    expect(s.submit(late, [attested(late, 'acct:late'), name('Late')]).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'decline_join', principalHex: late.publicKeyHex }]).ok).toBe(true)
    expect(named()['account:acct:late']).toBeUndefined()
    // Replay agrees
    expect(Object.fromEntries(replayAuthority(s.genesis, s.history).registers.displayNames)).toEqual(named())
  })

  it('replays settled authority facts to the same answers', () => {
    const { genesis, owner, submit, join, history, regs } = setup()
    const writer = createLogIdentity()
    const phone = createLogIdentity()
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
    const host = new LogService()
    const owner = createLogIdentity({ accountId: 'acct:owner' })
    const writer = createLogIdentity()
    const genesis = await createLog(host, { creator: owner })

    const forged = createAuthorityFact({
      logId: genesis.logId,
      author: writer,
      authorTimeMs: 1,
      assertions: [{ relation: 'admit', principalHex: writer.publicKeyHex, role: 'owner' }],
    })
    const refused = await host.submitAuthorityFact(genesis.logId, forged)
    expect(refused.ok).toBe(false)

    const admitted = await admitPrincipal(host, genesis.logId, {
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
    const otherHost = new LogService()
    const impostor = { ...boot.genesis, sequencerPublicKeyHex: otherHost.identity.publicKeyHex }
    expect(verifyAuthorityBinding(impostor, boot.authorityStatement, boot.authorityRoot)).toBe(false)
  })
})

describe('host intake of encrypted envelopes', () => {
  async function privateLog(extra?: { readonly ingressRateLimit?: { readonly maxPerWindow: number; readonly windowMs?: number } }) {
    const host = new LogService()
    const owner = createLogIdentity({ accountId: 'acct:owner' })
    const writer = createLogIdentity()
    const group = 'a'.repeat(64)
    const groupKey = generateEpochKey()
    // One pseudonym per member: the log lists only their hashes
    const ownerPseudonym = createPseudonym()
    const writerPseudonym = createPseudonym()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'private', label: group, isDefaultDomain: true, topics: ['notes'], order: 'arrival' }],
      initialGroups: [groupEpoch(group, groupKey, 1, [ownerPseudonym.publicKey, writerPseudonym.publicKey])],
      ...extra,
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const factBy = (author: LogPrincipalIdentity) =>
      signFact(
        {
          v: 1,
          author: author.publicKey,
          authorTime: 5,
          target: { kind: 'log', logId: genesis.logId },
          label: group,
          parts: [{ kind: 'command', topic: 'notes', command: 'add', input: { text: 'x' } }],
          nonce: globalThis.crypto.getRandomValues(new Uint8Array(16)),
        },
        author.signingSeed,
      )
    return { host, owner, writer, group, genesis, groupKey, factBy, ownerPseudonym, writerPseudonym }
  }

  it('rejects an envelope that claims someone else as its author', async () => {
    const { host, writer, genesis, groupKey, factBy } = await privateLog()
    const intruder = createLogIdentity()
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

  it('accepts hidden-author envelopes only from pseudonyms the log lists for the epoch', async () => {
    const { host, owner, writer, group, genesis, groupKey, factBy, writerPseudonym } = await privateLog()
    const hiddenAs = (seed: Uint8Array) =>
      encryptFactForGroup({ fact: factBy(writer), groupKey, epoch: 1, hideMetadata: true, pseudonymSeed: seed })
    expect((await host.submitEntry(genesis.logId, { domain: 'private', encryptedEnvelope: await hiddenAs(writerPseudonym.seed) })).ok).toBe(true)
    // A pseudonym the log never listed is refused, whoever holds the epoch key
    const stranger = createPseudonym()
    const unlisted = await host.submitEntry(genesis.logId, { domain: 'private', encryptedEnvelope: await hiddenAs(stranger.seed) })
    expect(unlisted.ok).toBe(false)
    if (!unlisted.ok) expect(unlisted.code).toBe('INVALID_SIGNATURE')
    // Claiming a listed pseudonym without its seed fails the tag
    const own = await hiddenAs(stranger.seed)
    const claimed = await host.submitEntry(genesis.logId, {
      domain: 'private',
      encryptedEnvelope: { ...own, mailboxKey: writerPseudonym.publicKey },
    })
    expect(claimed.ok).toBe(false)
    // Members added mid-epoch get pseudonyms listed by a principal who may admit
    await expect(
      addGroupPseudonyms(host, genesis.logId, { admitter: writer, group, epoch: 1, pseudonyms: [stranger.publicKey] }),
    ).rejects.toThrow(/AUTHORITY_UNAUTHORIZED/u)
    await addGroupPseudonyms(host, genesis.logId, { admitter: owner, group, epoch: 1, pseudonyms: [stranger.publicKey] })
    expect((await host.submitEntry(genesis.logId, { domain: 'private', encryptedEnvelope: await hiddenAs(stranger.seed) })).ok).toBe(true)
  })

  it('rate-limits each hidden sender as its pseudonym, at the per-member limit', async () => {
    const { host, writer, genesis, groupKey, factBy, ownerPseudonym, writerPseudonym } = await privateLog({
      ingressRateLimit: { maxPerWindow: 2, windowMs: 3_600_000 },
    })
    const hiddenAs = async (seed: Uint8Array) =>
      host.submitEntry(genesis.logId, {
        domain: 'private',
        encryptedEnvelope: await encryptFactForGroup({ fact: factBy(writer), groupKey, epoch: 1, hideMetadata: true, pseudonymSeed: seed }),
      })
    expect((await hiddenAs(writerPseudonym.seed)).ok).toBe(true)
    expect((await hiddenAs(writerPseudonym.seed)).ok).toBe(true)
    const third = await hiddenAs(writerPseudonym.seed)
    if (!third.ok && third.code === 'INGRESS_RATE_LIMITED') expect(third.principalHex).toBe(`pseudonym:${writerPseudonym.hash}`)
    else expect.fail('expected INGRESS_RATE_LIMITED')
    // Another member's pseudonym has its own budget
    expect((await hiddenAs(ownerPseudonym.seed)).ok).toBe(true)
  })

  it('rate-limits by the window the log names', async () => {
    const clock = { ms: 1_000_000 }
    const host = new LogService({ now: () => clock.ms })
    const owner = createLogIdentity({ accountId: 'acct:owner' })
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'pub', label: 'public', isDefaultDomain: true, topics: ['notes'], order: 'arrival' }],
      ingressRateLimit: { maxPerWindow: 2, windowMs: 10_000 },
    })
    const post = () =>
      host.submitEntry(genesis.logId, {
        domain: 'pub',
        publicFact: signFact(
          {
            v: 1,
            author: owner.publicKey,
            authorTime: clock.ms,
            target: { kind: 'log', logId: genesis.logId },
            label: 'public',
            parts: [{ kind: 'command', topic: 'notes', command: 'add', input: { text: 'x' } }],
            nonce: globalThis.crypto.getRandomValues(new Uint8Array(16)),
          },
          owner.signingSeed,
        ),
      })
    expect((await post()).ok).toBe(true)
    expect((await post()).ok).toBe(true)
    const third = await post()
    expect(third.ok).toBe(false)
    if (!third.ok) expect(third.code).toBe('INGRESS_RATE_LIMITED')
    clock.ms += 10_000 // the next 10 s window
    expect((await post()).ok).toBe(true)
    await expect(
      createLog(host, { creator: owner, ingressRateLimit: { maxPerWindow: 2, windowMs: 0 } }),
    ).rejects.toThrow(/INGRESS_WINDOW_INVALID/u)
  })

  it('refuses a fact whose label is not its domain label', async () => {
    const { host, writer, genesis } = await privateLog()
    const publicFact = signFact(
      {
        v: 1,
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

describe('host actions need signed facts or signed requests', () => {
  async function teamLog() {
    const clock = { ms: Date.now() }
    const host = new LogService({ now: () => clock.ms })
    const owner = createLogIdentity({ accountId: 'acct:owner' })
    const writer = createLogIdentity()
    const outsider = createLogIdentity()
    const group = 'b'.repeat(64)
    const key1 = generateEpochKey()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'team', label: group, isDefaultDomain: true, topics: ['notes'], order: 'arrival' }],
      initialGroups: [groupEpoch(group, key1)],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const box = (recipient: LogPrincipalIdentity, epochKey = key1, epoch = 1) =>
      sealGroupLockbox({
        logId: genesis.logId,
        group,
        epoch,
        epochKey,
        recipientPublicKeyHex: recipient.publicKeyHex,
        recipientWrapPublicKey: recipient.wrapPublicKey,
      })
    const req = <B>(signer: LogPrincipalIdentity, action: HostRequestAction, body: B, logId = genesis.logId) =>
      signHostRequest({ action, logId, body, issuedAtMs: Date.now(), signer })
    return { host, clock, owner, writer, outsider, group, key1, genesis, box, req }
  }

  it('stores only lockboxes from readers that match the on-log key commitment, once', async () => {
    const { host, owner, writer, outsider, group, genesis, box, req } = await teamLog()
    const good = await box(writer)
    expect((await host.storeLockboxes(genesis.logId, req(outsider, 'store_lockboxes', { lockboxes: [good] }))).ok).toBe(false)
    const forged = await box(writer, generateEpochKey())
    expect((await host.storeLockboxes(genesis.logId, req(owner, 'store_lockboxes', { lockboxes: [forged] }))).ok).toBe(false)
    const request = req(owner, 'store_lockboxes', { lockboxes: [good] })
    expect((await host.storeLockboxes(genesis.logId, request)).ok).toBe(true)
    expect((await host.storeLockboxes(genesis.logId, request)).ok).toBe(false) // replayed nonce
    // A slot is written once: another sealing of the same key for it is answered as present, per
    // slot, and the first box stays
    const replacement = await box(writer)
    const other = await box(owner)
    expect(await host.storeLockboxes(genesis.logId, req(owner, 'store_lockboxes', { lockboxes: [replacement, other, other] }))).toEqual({ ok: true, present: [0, 2] })
    expect(await host.fetchLockbox(genesis.logId, group, 1, writer.publicKeyHex)).toEqual(good)
    expect(await host.fetchLockbox(genesis.logId, group, 1, owner.publicKeyHex)).toEqual(other)
  })

  it('refuses requests issued too far from the service clock, so a replay cannot outlive its nonce', async () => {
    const { host, clock, owner, writer, genesis, box } = await teamLog()
    const good = await box(writer)
    const at = (issuedAtMs: number) =>
      signHostRequest({ action: 'store_lockboxes', logId: genesis.logId, body: { lockboxes: [good] }, issuedAtMs, signer: owner })
    expect(await host.storeLockboxes(genesis.logId, at(clock.ms - REQUEST_FRESHNESS_MS - 1))).toEqual({ ok: false, reason: 'REQUEST_STALE' })
    expect(await host.storeLockboxes(genesis.logId, at(clock.ms + REQUEST_FRESHNESS_MS + 1))).toEqual({ ok: false, reason: 'REQUEST_STALE' })
    const request = at(clock.ms)
    expect((await host.storeLockboxes(genesis.logId, request)).ok).toBe(true)
    // Once its nonce is forgotten, the request is already stale
    clock.ms += REQUEST_FRESHNESS_MS + 1
    expect(await host.storeLockboxes(genesis.logId, request)).toEqual({ ok: false, reason: 'REQUEST_STALE' })
  })

  it('accepts a boot proof once, and only while fresh', async () => {
    const { host, clock, writer, genesis } = await teamLog()
    const proof = createBootAuthProof(writer, genesis.logId, 'n1', clock.ms)
    expect((await host.boot({ logId: genesis.logId, authProof: proof })).authenticated).toBe(true)
    await expect(host.boot({ logId: genesis.logId, authProof: proof })).rejects.toThrow('BOOT_AUTH_PROOF_REPLAYED')
    const old = createBootAuthProof(writer, genesis.logId, 'n2', clock.ms - REQUEST_FRESHNESS_MS - 1)
    await expect(host.boot({ logId: genesis.logId, authProof: old })).rejects.toThrow('BOOT_AUTH_PROOF_STALE')
  })

  it('keeps an opened key and pseudonym only if the log named them, then writes hidden under the pseudonym', async () => {
    // A service that answers boots with a lockbox of its own choosing
    let forged: Awaited<ReturnType<typeof sealGroupLockbox>> | null = null
    class LyingService extends LogService {
      override async boot(request: BootRequest): Promise<BootResponse> {
        const res = await super.boot(request)
        return forged === null ? res : { ...res, lockboxes: [forged] }
      }
    }
    const host = new LyingService()
    const owner = createLogIdentity({ accountId: 'acct:owner' })
    const member = createLogIdentity()
    const group = 'c'.repeat(64)
    const key1 = generateEpochKey()
    const pseudonym = createPseudonym()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'team', label: group, isDefaultDomain: true, topics: ['notes'], order: 'arrival' }],
      initialGroups: [groupEpoch(group, key1, 1, [pseudonym.publicKey])],
    })
    const seal = (epochKey: Uint8Array, pseudonymSeed: Uint8Array) =>
      sealGroupLockbox({
        logId: genesis.logId,
        group,
        epoch: 1,
        epochKey,
        recipientPublicKeyHex: member.publicKeyHex,
        recipientWrapPublicKey: member.wrapPublicKey,
        pseudonymSeed,
      })
    await admitPrincipal(host, genesis.logId, {
      admitter: owner,
      principalHex: member.publicKeyHex,
      role: 'writer',
      lockboxes: [await seal(key1, pseudonym.seed)],
    })
    const notes: DomainProgram = {
      hash: 'n'.repeat(64),
      reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }),
    }
    const session = () =>
      new LogSession({
        logId: genesis.logId,
        identity: member,
        host,
        domains: genesis.domains,
        programs: [notes],
        initialBindings: [{ domain: 'team', topic: 'notes', programHash: notes.hash, initialState: [] }],
        hideMetadata: true,
      })

    for (const lie of [await seal(generateEpochKey(), pseudonym.seed), await seal(key1, createPseudonym().seed)]) {
      forged = lie
      const lied = session()
      expect((await lied.bootFromHost()).unwrappedLockboxCount).toBe(0)
      expect(lied.getGroupKey(group, 1)).toBeNull()
    }

    forged = null
    const honest = session()
    expect((await honest.bootFromHost()).unwrappedLockboxCount).toBe(1)
    expect(honest.getGroupKey(group, 1)?.key).toEqual(key1)
    await honest.authorCommand({ domain: 'team', topic: 'notes', command: 'add', input: { text: 'quiet' }, authorTimeMs: 1 })
    const synced = await honest.syncWithHost()
    expect(synced.rejected).toEqual([])
    expect(synced.pushedCount).toBe(1)
  })

  it('rotates groups only through principals who may admit', async () => {
    const { host, owner, writer, group, genesis, box } = await teamLog()
    const key2 = generateEpochKey()
    const boxes = [await box(owner, key2, 2), await box(writer, key2, 2)]
    await expect(
      rotateGroupEpoch(host, genesis.logId, { rotator: writer, next: groupEpoch(group, key2, 2), newLockboxes: boxes }),
    ).rejects.toThrow(/AUTHORITY_UNAUTHORIZED/u)
    const rot = await rotateGroupEpoch(host, genesis.logId, { rotator: owner, next: groupEpoch(group, key2, 2), newLockboxes: boxes })
    expect(rot.minWriteEpoch).toBe(2)
    expect(await host.getGroupEpochInfo(genesis.logId, group)).toEqual({ currentEpoch: 2, minWriteEpoch: 2 })
  })

  it('subscribes and delivers only for the signer, and only readers subscribe to groups', async () => {
    const { host, writer, outsider, group, req } = await teamLog()
    await expect(host.registerSubscription(req(outsider, 'subscribe', { group, opaqueTags: [] }))).rejects.toThrow(/UNAUTHORIZED/u)
    const sub = await host.registerSubscription(req(writer, 'subscribe', { group, opaqueTags: [] }))
    expect(sub.subscriberHex).toBe(writer.publicKeyHex)
    await expect(
      host.updateSubscriptionTags(req(outsider, 'update_subscription', { subscriptionId: sub.subscriptionId, opaqueTags: ['x'] })),
    ).rejects.toThrow(/SUBSCRIPTION_NOT_YOURS/u)
    // The queue drained is always the signer's own
    expect(await host.deliverNotices(req(outsider, 'deliver_notices', { consume: true }))).toHaveLength(0)
  })

  it('needs bind to publish exports or declare imports, read to relay an import, admin to delete', async () => {
    const { host, owner, writer, genesis, req } = await teamLog()
    const body = { domain: 'team', viewName: 'v', entries: [['k', new Uint8Array([1])]] as const }
    await expect(host.publishExportedView(genesis.logId, req(writer, 'publish_export', body))).rejects.toThrow(/bind/u)
    const cut = await host.publishExportedView(genesis.logId, req(owner, 'publish_export', body))

    const later = await host.publishExportedView(genesis.logId, req(owner, 'publish_export', body))

    const imp = { alias: 'self', sourceLogId: genesis.logId, viewName: 'v' }
    const declare = { ...imp, sourceGenesis: genesis }
    await expect(activateForeignImport(host, genesis.logId, { activator: writer, ...declare, statement: cut.statement })).rejects.toThrow(/bind/u)
    await activateForeignImport(host, genesis.logId, { activator: owner, ...declare, statement: cut.statement })
    await activateForeignImport(host, genesis.logId, { activator: writer, ...imp, statement: later.statement })
    await expect(activateForeignImport(host, genesis.logId, { activator: writer, ...imp, statement: cut.statement })).rejects.toThrow(
      /already at height/u,
    )
  })

  it('takes an import source sequencer only from a genesis that hashes to the source log id', async () => {
    const { host, owner, genesis, req } = await teamLog()
    const body = { domain: 'team', viewName: 'v', entries: [['k', new Uint8Array([1])]] as const }
    const cut = await host.publishExportedView(genesis.logId, req(owner, 'publish_export', body))
    const imp = { activator: owner, alias: 'self', sourceLogId: genesis.logId, viewName: 'v', statement: cut.statement }
    await expect(activateForeignImport(host, genesis.logId, imp)).rejects.toThrow(/needs the source genesis/u)
    // A genesis naming another sequencer no longer hashes to the source log id
    const swapped = { ...genesis, sequencerPublicKeyHex: owner.publicKeyHex }
    await expect(activateForeignImport(host, genesis.logId, { ...imp, sourceGenesis: swapped })).rejects.toThrow(
      /not the source log genesis/u,
    )
    const forgedRoot = {
      ...cut.statement,
      links: { ...cut.statement.links, localViews: { v: { height: cut.height, viewRoot: 'e'.repeat(64) } } },
    }
    await expect(
      activateForeignImport(host, genesis.logId, { ...imp, sourceGenesis: genesis, statement: forgedRoot }),
    ).rejects.toThrow(/not signed by the source sequencer/u)
    await expect(
      activateForeignImport(host, genesis.logId, { ...imp, viewName: 'other', sourceGenesis: genesis }),
    ).rejects.toThrow(/does not settle view other/u)
    await activateForeignImport(host, genesis.logId, { ...imp, sourceGenesis: genesis })
  })

  it('deletes a log only for an admin', async () => {
    const { host, owner, writer, outsider, genesis, req } = await teamLog()

    await expect(host.deleteLog(req(writer, 'delete_log', {}))).rejects.toThrow(/admin/u)
    await expect(host.deleteLog(req(outsider, 'delete_log', {}))).rejects.toThrow(/admin/u)
    expect((await host.deleteLog(req(owner, 'delete_log', {}))).deletedLogId).toBe(genesis.logId)
  })

  it('records bad-notice reports as facts by readers only', async () => {
    const { host, owner, writer, outsider, group, genesis } = await teamLog()
    const report = { group, senderHex: writer.publicKeyHex, factHash: 'c'.repeat(64), viewHash: 'd'.repeat(64) }
    await expect(reportBadNotice(host, genesis.logId, { reporter: outsider, ...report })).rejects.toThrow(/read/u)
    await expect(reportBadNotice(host, genesis.logId, { reporter: writer, ...report })).rejects.toThrow(/own notice/u)
    const status = await reportBadNotice(host, genesis.logId, { reporter: owner, ...report })
    expect(status.notifyRevoked).toBe(false)
  })

  it('accepts checkpoint claims from owners and admins that name the domain statement', async () => {
    const host = new LogService()
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const outsider = createLogIdentity()
    const genesis = await createLog(host, { creator: owner })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const stmt = (await host.boot({ logId: genesis.logId })).domainStatements['public']!
    const root = 'e'.repeat(64)
    const claimBy = (signer: LogPrincipalIdentity) =>
      signCheckpointClaim({ logId: genesis.logId, domain: 'public', statement: stmt, stateRoot: root, signer })

    await expect(
      host.publishCheckpoint(genesis.logId, { domain: 'public', height: stmt.height, stateRoot: root, claim: claimBy(outsider) }),
    ).rejects.toThrow(/UNAUTHORIZED/u)
    // A checkpoint stands in for history: a writer cannot claim one
    await expect(
      host.publishCheckpoint(genesis.logId, { domain: 'public', height: stmt.height, stateRoot: root, claim: claimBy(writer) }),
    ).rejects.toThrow(/UNAUTHORIZED/u)
    await expect(
      host.publishCheckpoint(genesis.logId, { domain: 'public', height: stmt.height, stateRoot: 'f'.repeat(64), claim: claimBy(owner) }),
    ).rejects.toThrow(/MISMATCH/u)
    const cp = await host.publishCheckpoint(genesis.logId, { domain: 'public', height: stmt.height, stateRoot: root, claim: claimBy(owner) })
    expect(cp.claim.author).toEqual(owner.publicKey)
  })
})

describe('group policy roles', () => {
  it('admit every stronger role: writers include admins and owners, never readers', () => {
    const regs = {
      roles: new Map([['a', 'admin'], ['w', 'writer'], ['r', 'reader'], ['k', 'key-courier']] as const),
      accounts: new Map<string, string>(),
      accountRoles: new Map<string, 'owner'>(),
      settledJoins: new Map<string, string>(),
      groupPolicies: new Map([['g', { roles: ['writer' as const] }]]),
    }
    const genesis = { defaultSelfAdmitRole: null, creatorPublicKeyHex: 'c' }
    const admits = (p: string) => groupAdmits(regs as never, genesis as never, 'g', p)
    expect(['a', 'w', 'k'].map(admits)).toEqual([true, true, true])
    expect(admits('r')).toBe(false)
  })

  it('name device keys by fingerprint: a full ML-DSA-65 key fits no policy entry, its fingerprint does', async () => {
    const [listed, other] = [createLogIdentity(), createLogIdentity()]
    expect(listed.publicKeyHex.length).toBe(3904)
    expect(keyFingerprint(listed.publicKeyHex)).toMatch(/^[0-9a-f]{64}$/u)
    expect(keyFingerprint(listed.publicKeyHex)).toBe(sequencerKeyHash(listed.publicKeyHex))
    expect(parseGroupPolicy({ principals: [listed.publicKeyHex] })).toBeNull()
    expect(parseGroupPolicy({ principals: ['F'.repeat(64)] })).toBeNull()
    expect(parseGroupPolicy({ principals: ['f'.repeat(63)] })).toBeNull()
    const policy = parseGroupPolicy({ principals: [keyFingerprint(listed.publicKeyHex)] })
    expect(policy).toEqual({ principals: [keyFingerprint(listed.publicKeyHex)] })
    const regs = {
      roles: new Map([[listed.publicKeyHex, 'reader'], [other.publicKeyHex, 'admin'], [keyFingerprint(listed.publicKeyHex), 'reader'], ['not hex', 'reader']] as const),
      accounts: new Map<string, string>(), accountRoles: new Map<string, 'owner'>(), settledJoins: new Map<string, string>(),
      groupPolicies: new Map([['g', policy!]]),
    }
    const admits = (p: string) => groupAdmits(regs as never, { defaultSelfAdmitRole: null, creatorPublicKeyHex: 'c' } as never, 'g', p)
    expect(admits(listed.publicKeyHex)).toBe(true)
    expect(admits(other.publicKeyHex)).toBe(false)
    // The fingerprint names the key it hashes, never a principal spelled as the fingerprint itself
    expect(admits(keyFingerprint(listed.publicKeyHex))).toBe(false)
    expect(admits('not hex')).toBe(false)
  })
})

describe('open roles, organization groups and join requests', () => {
  const groupJoin = (s: ReturnType<typeof setup>, device: LogPrincipalIdentity, accountId: string, groups: string[], signed = groups, nowMs = 1_000) =>
    s.submit(device, [{
      relation: 'join', accountId, issuerHex: s.issuer.publicKeyHex, issuedAtMs: nowMs, expiresAtMs: nowMs + 60_000,
      ...(groups.length > 0 ? { groups } : {}),
      signatureHex: signJoinAttestation(s.issuer.signingSeed, { logId: LOG, deviceHex: device.publicKeyHex, accountId, issuedAtMs: nowMs, expiresAtMs: nowMs + 60_000, groups: signed }),
    }], nowMs)

  it('opens and closes roles after genesis on an attested log; an open join holds only while its role is open', () => {
    const s = setup({ openRoles: [] })
    const visitor = createLogIdentity()
    expect(s.submit(visitor, [{ relation: 'open_join', role: 'writer' }])).toMatchObject({ ok: false, code: 'AUTHORITY_OPEN_ROLE_REJECTED' })
    // Only an admin opens roles, and never strong ones
    expect(s.submit(visitor, [{ relation: 'open_roles', roles: ['writer'] }]).ok).toBe(false)
    expect(s.submit(s.owner, [{ relation: 'open_roles', roles: ['reader', 'writer'] }]).ok).toBe(true)
    expect(s.submit(visitor, [{ relation: 'open_join', role: 'writer' }]).ok).toBe(true)
    expect(s.can(visitor, 'write')).toBe(true)
    expect(effectiveRole(s.regs(), s.genesis, visitor.publicKeyHex)).toBe('writer')
    // Closing writers takes the role away; the visitor may rejoin as a reader
    expect(s.submit(s.owner, [{ relation: 'open_roles', roles: ['reader'] }]).ok).toBe(true)
    expect(s.can(visitor, 'read')).toBe(false)
    expect(effectiveRole(s.regs(), s.genesis, visitor.publicKeyHex)).toBe(null)
    expect(s.submit(visitor, [{ relation: 'open_join', role: 'reader' }]).ok).toBe(true)
    expect([s.can(visitor, 'read'), s.can(visitor, 'write')]).toEqual([true, false])
    // The rules and the registers agree after a replay
    const replayed = replayAuthority(s.genesis, s.history.map(h => ({ fact: h.fact, timeMs: h.timeMs })))
    expect(replayed.registers.openRoles).toEqual(['reader'])
    expect(replayed.registers.openJoins.get(visitor.publicKeyHex)).toBe('reader')
  })

  it('creates attested logs closed to open joins unless roles are opened', async () => {
    const service = new LogService()
    const creator = createLogIdentity({ accountId: 'acct:owner' })
    const attested = await createLog(service, { creator })
    const open = await createLog(service, { creator, admissionPreset: 'openAdmission' })
    expect([attested.openRoles, open.openRoles]).toEqual([[], ['writer', 'reader']])
    const visitor = createLogIdentity()
    const join = (logId: string) => service.submitAuthorityFact(logId, createAuthorityFact({ logId, author: visitor, authorTimeMs: Date.now(), assertions: [{ relation: 'open_join', role: 'writer' }] }))
    expect(await join(attested.logId)).toMatchObject({ ok: false })
    expect(await join(open.logId)).toMatchObject({ ok: true })
  })

  it('holds open joins back as requests while the log requires approval', () => {
    const s = setup()
    const visitor = createLogIdentity()
    expect(s.submit(s.owner, [{ relation: 'admission_mode', mode: 'approval' }]).ok).toBe(true)
    expect(s.submit(visitor, [{ relation: 'open_join', role: 'writer' }]).ok).toBe(true)
    expect(s.can(visitor, 'read')).toBe(false)
    expect(s.regs().joinRequests.get(visitor.publicKeyHex)?.role).toBe('writer')
  })

  it('gives devices of organization group members the role the log names, only while the rule stands', () => {
    const s = setup({ defaultSelfAdmitRole: 'reader' })
    const [ada, bob, eve] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect(s.submit(ada, [{ relation: 'org_group_role', group: 'github-org:acme', role: 'writer' }]).ok).toBe(false)
    expect(s.submit(s.owner, [{ relation: 'org_group_role', group: 'github-org:acme', role: 'writer' }]).ok).toBe(true)
    expect(groupJoin(s, ada, 'gh:ada', ['github-org:acme', 'google-domain:acme.com']).ok).toBe(true)
    expect(groupJoin(s, bob, 'gh:bob', ['github-org:other']).ok).toBe(true)
    expect([s.can(ada, 'write'), s.can(bob, 'write'), s.can(bob, 'read')]).toEqual([true, false, true])
    expect(effectiveRole(s.regs(), s.genesis, ada.publicKeyHex)).toBe('writer')
    // A device cannot claim groups its attestation did not name
    expect(groupJoin(s, eve, 'gh:eve', ['github-org:acme'], [])).toMatchObject({ ok: false, code: 'AUTHORITY_ATTESTATION_INVALID' })
    // An explicit account role stays when stronger; removing the rule takes the group's role away
    expect(s.submit(s.owner, [{ relation: 'org_group_role', group: 'github-org:acme', role: null }]).ok).toBe(true)
    expect([s.can(ada, 'write'), s.can(ada, 'read')]).toEqual([false, true])
    expect(effectiveRole(s.regs(), s.genesis, ada.publicKeyHex)).toBe('reader')
  })

  it('keeps join requests fair: one account cannot push out others', () => {
    const s = setup()
    expect(s.submit(s.owner, [{ relation: 'admission_mode', mode: 'approval' }]).ok).toBe(true)
    const honest = createLogIdentity()
    expect(groupJoin(s, honest, 'mail:honest', []).ok).toBe(true)
    for (let i = 0; i < MAX_JOIN_REQUESTS_PER_ACCOUNT + 4; i++) expect(groupJoin(s, createLogIdentity(), 'mail:flood', []).ok).toBe(true)
    const requests = [...s.regs().joinRequests.values()]
    expect(requests.filter(r => r.accountId === 'mail:flood')).toHaveLength(MAX_JOIN_REQUESTS_PER_ACCOUNT)
    expect(s.regs().joinRequests.has(honest.publicKeyHex)).toBe(true)
  })

  it('takes the default join role from a register: none means a sign-in nothing names waits, and roles follow their sources', () => {
    const s = setup()
    const before = createLogIdentity()
    expect(s.join(before, 'acct:early', 1_000, 1_000).ok).toBe(true)
    expect(effectiveRole(s.regs(), s.genesis, before.publicKeyHex)).toBe('writer')
    // Left out of the registers until set, so existing logs commit what they did
    expect(Object.keys(s.regs().toRecord())).not.toContain('defaultJoinRole')
    expect(defaultJoinRoleOf(s.regs(), s.genesis)).toBe('writer')

    // Only admin sets it; never owner
    const admin = createLogIdentity()
    expect(s.submit(s.owner, [{ relation: 'admit', principalHex: admin.publicKeyHex, role: 'admin' }]).ok).toBe(true)
    expect(s.submit(admin, [{ relation: 'default_join_role', role: null }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(() => s.submit(s.owner, [{ relation: 'default_join_role', role: 'owner' }])).toThrow(/never owner/u)
    const raw = signFact({
      v: 1, author: s.owner.publicKey, authorTime: 1_000, target: { kind: 'log', logId: LOG }, label: 'public',
      parts: [{ kind: 'assertion', relation: 'default_join_role', tuple: ['owner'] }], nonce: new Uint8Array(16),
    }, s.owner.signingSeed)
    expect(applyAuthorityFact(s.genesis, s.regs(), evaluateAuthority(s.genesis, s.regs(), 1_000), raw, 1_000)).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(s.owner, [{ relation: 'default_join_role', role: null }]).ok).toBe(true)
    expect(defaultJoinRoleOf(s.regs(), s.genesis)).toBe(null)

    // The device that joined with the old default holds nothing now, in the registers and the rules
    expect(effectiveRole(s.regs(), s.genesis, before.publicKeyHex)).toBe(null)
    expect(s.can(before, 'read')).toBe(false)
    // A sign-in nothing names waits as a join request; a named account, the owner's, or a group rule admits
    const stranger = createLogIdentity()
    expect(s.join(stranger, 'acct:stranger', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.get(stranger.publicKeyHex)?.accountId).toBe('acct:stranger')
    expect(s.regs().settledJoins.has(stranger.publicKeyHex)).toBe(false)
    expect(s.can(stranger, 'read')).toBe(false)
    const ownerTablet = createLogIdentity()
    expect(s.join(ownerTablet, 'acct:owner', 1_000, 1_000).ok).toBe(true)
    expect(effectiveRole(s.regs(), s.genesis, ownerTablet.publicKeyHex)).toBe('owner')
    expect(s.submit(s.owner, [{ relation: 'org_group_role', group: 'github-org:acme', role: 'writer' }]).ok).toBe(true)
    const colleague = createLogIdentity()
    expect(groupJoin(s, colleague, 'acct:colleague', ['github-org:acme']).ok).toBe(true)
    expect(s.can(colleague, 'write')).toBe(true)

    // Approving with no fixed role: the device holds what its account gets, now and later
    expect(s.submit(admin, [{ relation: 'approve_join', principalHex: colleague.publicKeyHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(admin, [{ relation: 'approve_join', principalHex: stranger.publicKeyHex }]).ok).toBe(true)
    expect(s.regs().settledJoins.get(stranger.publicKeyHex)).toBe('acct:stranger')
    expect(effectiveRole(s.regs(), s.genesis, stranger.publicKeyHex)).toBe(null)
    expect(s.submit(admin, [{ relation: 'account_role', accountId: 'acct:stranger', role: 'writer' }]).ok).toBe(true)
    expect(s.can(stranger, 'write')).toBe(true)
    expect(s.submit(admin, [{ relation: 'account_role', accountId: 'acct:stranger', role: 'reader' }]).ok).toBe(true)
    expect([s.can(stranger, 'read'), s.can(stranger, 'write')]).toEqual([true, false])
    // Taking the account role away leaves the device what its other sources give: none here
    expect(s.submit(admin, [{ relation: 'account_role', accountId: 'acct:stranger', role: null }]).ok).toBe(true)
    expect(s.regs().accountRoles.has('acct:stranger')).toBe(false)
    expect(effectiveRole(s.regs(), s.genesis, stranger.publicKeyHex)).toBe(null)
    expect(s.can(stranger, 'read')).toBe(false)
    expect(s.submit(admin, [{ relation: 'account_role', accountId: 'acct:stranger', role: 'reader' }]).ok).toBe(true)
    // A device that would inherit admin needs an owner's approval, as admitting an admin does
    expect(s.submit(s.owner, [{ relation: 'account_role', accountId: 'acct:boss', role: 'admin' }]).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'admission_mode', mode: 'approval' }, { relation: 'approval_scope', scope: 'every' }]).ok).toBe(true)
    const boss = createLogIdentity()
    expect(s.join(boss, 'acct:boss', 1_000, 1_000).ok).toBe(true)
    expect(s.submit(admin, [{ relation: 'approve_join', principalHex: boss.publicKeyHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [{ relation: 'approve_join', principalHex: boss.publicKeyHex }]).ok).toBe(true)
    expect(effectiveRole(s.regs(), s.genesis, boss.publicKeyHex)).toBe('admin')
    // Only an owner takes an admin account role away; the device keeps no role from it
    expect(s.submit(admin, [{ relation: 'account_role', accountId: 'acct:boss', role: null }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [{ relation: 'account_role', accountId: 'acct:boss', role: null }]).ok).toBe(true)
    expect(effectiveRole(s.regs(), s.genesis, boss.publicKeyHex)).toBe(null)
    expect(s.submit(s.owner, [{ relation: 'account_role', accountId: 'acct:boss', role: 'admin' }]).ok).toBe(true)

    // Setting a default again gives it back; the registers and the rules agree throughout
    expect(s.submit(s.owner, [{ relation: 'default_join_role', role: 'reader' }]).ok).toBe(true)
    expect([s.can(before, 'read'), s.can(before, 'write')]).toEqual([true, false])
    for (const d of [before, stranger, ownerTablet, colleague, boss, admin]) {
      const role = effectiveRole(s.regs(), s.genesis, d.publicKeyHex)
      expect(s.can(d, 'read'), d.publicKeyHex.slice(0, 8)).toBe(role !== null)
    }
    const replayed = replayAuthority(s.genesis, s.history)
    expect(replayed.rejected).toBe(0)
    expect(encodeKernelCbor(replayed.registers.toRecord())).toEqual(encodeKernelCbor(s.regs().toRecord()))
    expect(encodeKernelCbor(AuthorityRegisters.fromRecord(s.regs().toRecord()).toRecord())).toEqual(encodeKernelCbor(s.regs().toRecord()))
  })

  it('gates the default join role under a quorum', () => {
    const s = setup()
    const [a, b] = [createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [
      { relation: 'admit', principalHex: a.publicKeyHex, role: 'admin', accountId: 'acct:a' },
      { relation: 'admit', principalHex: b.publicKeyHex, role: 'admin', accountId: 'acct:b' },
      { relation: 'quorum', quorum: { threshold: 2, approvers: { roles: ['admin'] } } },
    ]).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'default_join_role', role: null }])).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_REQUIRED' })
    const nonce = '1'.repeat(32)
    const assertions: AuthorityAssertion[] = [{ relation: 'default_join_role', role: null }]
    expect(s.submit(a, [{ relation: 'propose', nonce, expiresAtMs: 1_000_000, assertions }]).ok).toBe(true)
    expect(s.submit(b, [{ relation: 'endorse', proposalId: proposalIdOf(LOG, nonce, assertions) }]).ok).toBe(true)
    expect(s.regs().defaultJoinRole).toBe(null)
  })
})

describe('quorum governance', () => {
  const nonce = (i: number) => i.toString(16).padStart(32, '0')
  /** An owner, two admins of account a (two devices), one of account b, and a writer; approvers: admin and stronger. */
  function org() {
    const s = setup()
    const [a1, a2, b, writer] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.owner, [
      { relation: 'admit', principalHex: a1.publicKeyHex, role: 'admin', accountId: 'acct:a' },
      { relation: 'admit', principalHex: a2.publicKeyHex, role: 'admin', accountId: 'acct:a' },
      { relation: 'admit', principalHex: b.publicKeyHex, role: 'admin', accountId: 'acct:b' },
      { relation: 'admit', principalHex: writer.publicKeyHex, role: 'writer', accountId: 'acct:w' },
    ]).ok).toBe(true)
    const propose = (who: LogPrincipalIdentity, assertions: AuthorityAssertion[], n: number, expiresAtMs = 1_000_000, timeMs = 1_000) => {
      const res = s.submit(who, [{ relation: 'propose', nonce: nonce(n), expiresAtMs, assertions }], timeMs)
      return { res, id: proposalIdOf(LOG, nonce(n), assertions) }
    }
    const endorse = (who: LogPrincipalIdentity, proposalId: string, timeMs = 1_000) => s.submit(who, [{ relation: 'endorse', proposalId }], timeMs)
    return { ...s, a1, a2, b, writer, propose, endorse }
  }
  const QUORUM = { threshold: 2, approvers: { roles: ['admin'] as AuthorityRole[] } }

  it('is off by default: administrators act alone and the registers commit as before', () => {
    const s = org()
    expect(s.regs().quorum).toBe(null)
    expect(Object.keys(s.regs().toRecord())).not.toContain('quorum')
    expect(Object.keys(s.regs().toRecord())).not.toContain('proposals')
    expect(s.submit(s.owner, [{ relation: 'open_roles', roles: ['reader'] }]).ok).toBe(true)
    // Proposing needs a quorum
    expect(s.propose(s.a1, [{ relation: 'open_roles', roles: [] }], 1).res).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
  })

  it('turns on with admin, gates governance, and leaves day-to-day work direct', () => {
    const s = org()
    // An admin (admit, not admin) cannot turn it on; an owner can
    expect(s.submit(s.a1, [{ relation: 'quorum', quorum: QUORUM }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: QUORUM }]).ok).toBe(true)
    expect(s.regs().quorum).toEqual(QUORUM)
    expect([...quorumApproverAccounts(s.regs(), s.genesis)].sort()).toEqual(['account:acct:a', 'account:acct:b', 'account:acct:owner'])

    // Governance needs a proposal: an owner or an approver is told so, anyone else is refused
    for (const gated of [
      [{ relation: 'open_roles', roles: [] }],
      [{ relation: 'owner_grant', role: 'admin' }],
      [{ relation: 'admit', principalHex: s.writer.publicKeyHex, role: 'admin' }],
      [{ relation: 'revoke_device', principalHex: s.b.publicKeyHex }],
      [{ relation: 'account_role', accountId: 'acct:x', role: 'admin' }],
      [{ relation: 'seal', action: 'bind', resource: 'notes' }],
      [{ relation: 'quorum', quorum: null }],
    ] as AuthorityAssertion[][]) {
      expect(s.submit(s.owner, gated), gated[0]!.relation).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_REQUIRED' })
    }
    expect(s.submit(s.a1, [{ relation: 'open_roles', roles: [] }])).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_REQUIRED' })
    expect(s.submit(s.writer, [{ relation: 'open_roles', roles: [] }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })

    // Day-to-day work stays direct
    const reader = createLogIdentity()
    expect(s.submit(s.a1, [{ relation: 'admit', principalHex: reader.publicKeyHex, role: 'reader' }]).ok).toBe(true)
    expect(s.submit(s.a1, [{ relation: 'revoke_device', principalHex: reader.publicKeyHex }]).ok).toBe(true)
    expect(s.submit(s.a1, [{ relation: 'admission_mode', mode: 'approval' }]).ok).toBe(true)
    expect(s.join(createLogIdentity(), 'acct:owner', 1_000, 1_000).ok).toBe(true)
    // Lifting approval is governance again
    expect(s.submit(s.owner, [{ relation: 'admission_mode', mode: 'attested' }])).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_REQUIRED' })
  })

  it('applies a proposal once distinct approver accounts reach the threshold; one account counts once', () => {
    const s = org()
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: QUORUM }]).ok).toBe(true)
    // A writer is no approver
    expect(s.propose(s.writer, [{ relation: 'open_roles', roles: [] }], 1).res).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    const { res, id } = s.propose(s.a1, [{ relation: 'open_roles', roles: [] }, { relation: 'owner_grant', role: 'admin' }], 2)
    expect(res.ok).toBe(true)
    expect(proposalEndorsements(s.regs(), s.genesis, s.regs().proposals.get(id)!)).toBe(1)
    // a's second device adds no account
    expect(s.endorse(s.a2, id).ok).toBe(true)
    expect(s.regs().proposals.has(id)).toBe(true)
    expect(s.regs().openRoles).toEqual(['reader', 'writer'])
    expect(s.endorse(s.writer, id)).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // b's endorsement makes two accounts: both assertions apply in that fact
    expect(s.endorse(s.b, id).ok).toBe(true)
    expect(s.regs().proposals.has(id)).toBe(false)
    expect(s.regs().openRoles).toEqual([])
    expect(s.regs().ownerGrant).toBe('admin')
    expect(s.endorse(s.b, id)).toMatchObject({ ok: false, code: 'AUTHORITY_PROPOSAL_UNKNOWN' })
  })

  it('checks each proposed assertion as an administrator would, and refuses the fact that fails one', () => {
    const s = org()
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: QUORUM }]).ok).toBe(true)
    // Only the creator changes the creator's role: approvers together are an administrator, not the creator
    const { id } = s.propose(s.a1, [{ relation: 'admit', principalHex: s.owner.publicKeyHex, role: 'reader' }], 3)
    expect(s.endorse(s.b, id)).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.regs().proposals.has(id)).toBe(true)
    // A device cannot propose what it does for itself
    expect(s.submit(s.a1, [{ relation: 'propose', nonce: nonce(4), expiresAtMs: 1_000_000, assertions: [{ relation: 'open_join', role: 'reader' }] }]))
      .toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
  })

  it('lapses, withdraws, and counts only approvers still in the log', () => {
    const s = org()
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: QUORUM }]).ok).toBe(true)
    const lapsing = s.propose(s.a1, [{ relation: 'open_roles', roles: [] }], 5, 2_000)
    expect(lapsing.res.ok).toBe(true)
    expect(s.endorse(s.b, lapsing.id, 2_001)).toMatchObject({ ok: false, code: 'AUTHORITY_PROPOSAL_EXPIRED' })
    expect(s.propose(s.a1, [{ relation: 'open_roles', roles: [] }], 6, 2_000 + 31 * 24 * 3600_000).res).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })

    const w = s.propose(s.b, [{ relation: 'route', key: 'default', branch: 'main' }], 7)
    expect(s.submit(s.a1, [{ relation: 'withdraw_proposal', proposalId: w.id }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.b, [{ relation: 'withdraw_proposal', proposalId: w.id }]).ok).toBe(true)
    expect(s.endorse(s.a1, w.id)).toMatchObject({ ok: false, code: 'AUTHORITY_PROPOSAL_UNKNOWN' })

    // b proposes, then leaves: its endorsement no longer counts
    const gone = s.propose(s.b, [{ relation: 'route', key: 'default', branch: 'beta' }], 8)
    expect(s.submit(s.b, [{ relation: 'revoke_device', principalHex: s.b.publicKeyHex }]).ok).toBe(true)
    expect(s.endorse(s.a1, gone.id).ok).toBe(true)
    expect(s.regs().routes.get('default')).toBe(undefined)
    expect(s.endorse(s.owner, gone.id).ok).toBe(true)
    expect(s.regs().routes.get('default')).toBe('beta')
  })

  it('refuses a quorum or a removal its approvers could not reach, and changes the quorum only by proposal', () => {
    const s = org()
    // Three approver accounts: a threshold of four would lock governance
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: { threshold: 4, approvers: { roles: ['admin'] } } }]))
      .toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_LOCKOUT' })
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: { threshold: 3, approvers: { roles: ['admin'] } } }]).ok).toBe(true)
    // b leaving (itself, or removed by proposal) would leave two
    expect(s.submit(s.b, [{ relation: 'revoke_device', principalHex: s.b.publicKeyHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_LOCKOUT' })
    const remove = s.propose(s.a1, [{ relation: 'revoke_device', principalHex: s.b.publicKeyHex }], 9)
    expect(s.endorse(s.owner, remove.id).ok).toBe(true)
    expect(s.endorse(s.b, remove.id)).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_LOCKOUT' })
    // a's devices are one account: one of them may leave
    expect(s.submit(s.a2, [{ relation: 'revoke_device', principalHex: s.a2.publicKeyHex }]).ok).toBe(true)
    // Lowering the threshold and removing b together is fine
    const both = s.propose(s.a1, [{ relation: 'quorum', quorum: QUORUM }, { relation: 'revoke_device', principalHex: s.b.publicKeyHex }], 10)
    expect(s.endorse(s.owner, both.id).ok).toBe(true)
    expect(s.endorse(s.b, both.id).ok).toBe(true)
    expect(s.regs().quorum).toEqual(QUORUM)
    expect(s.regs().revoked.has(s.b.publicKeyHex)).toBe(true)
    // Lifting the quorum drops pending proposals; administrators act alone again
    s.propose(s.a1, [{ relation: 'route', key: 'default', branch: 'x' }], 11)
    const lift = s.propose(s.a1, [{ relation: 'quorum', quorum: null }], 12)
    expect(s.endorse(s.owner, lift.id).ok).toBe(true)
    expect(s.regs().quorum).toBe(null)
    expect(s.regs().proposals.size).toBe(0)
    expect(s.submit(s.owner, [{ relation: 'open_roles', roles: [] }]).ok).toBe(true)
  })

  it('applies at once when the proposer alone reaches the threshold, keeps proposals bounded, and replays to the same registers', () => {
    const s = org()
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: { threshold: 2, approvers: { roles: ['admin'] } } }]).ok).toBe(true)
    for (let i = 0; i < MAX_PROPOSALS_PER_ACCOUNT + 3; i++) expect(s.propose(s.a1, [{ relation: 'route', key: 'default', branch: `b${i}` }], 100 + i).res.ok).toBe(true)
    expect(s.propose(s.b, [{ relation: 'route', key: 'default', branch: 'mine' }], 200).res.ok).toBe(true)
    const byKey = [...s.regs().proposals.values()].map(p => p.proposerKey)
    expect(byKey.filter(k => k === 'account:acct:a')).toHaveLength(MAX_PROPOSALS_PER_ACCOUNT)
    expect(byKey).toContain('account:acct:b')
    // A threshold of one: approvers each act alone, by proposal
    const one = s.propose(s.a1, [{ relation: 'quorum', quorum: { threshold: 1, approvers: { principals: [s.a1.publicKeyHex] } } }], 300)
    expect(s.endorse(s.b, one.id).ok).toBe(true)
    const solo = s.propose(s.a1, [{ relation: 'org_group_role', group: 'github-org:acme', role: 'writer' }], 301)
    expect(solo.res.ok).toBe(true)
    expect(s.regs().proposals.has(solo.id)).toBe(false)
    expect(s.regs().orgGroupRoles.get('github-org:acme')).toBe('writer')

    const replayed = replayAuthority(s.genesis, s.history)
    expect(replayed.rejected).toBe(0)
    expect(encodeKernelCbor(replayed.registers.toRecord())).toEqual(encodeKernelCbor(s.regs().toRecord()))
    // And through a stored record
    expect(encodeKernelCbor(AuthorityRegisters.fromRecord(s.regs().toRecord()).toRecord())).toEqual(encodeKernelCbor(s.regs().toRecord()))
  })
  it('names only governance-granted roles as approvers', () => {
    const s = org()
    expect(parseQuorum({ threshold: 1, approvers: { roles: ['writer'] } })).toBe(null)
    expect(parseQuorum({ threshold: 1, approvers: { roles: ['owner', 'admin'] } })).toEqual({ threshold: 1, approvers: { roles: ['admin', 'owner'] } })
    for (const role of ['writer', 'reader', 'key-courier'] as AuthorityRole[]) {
      expect(() => s.submit(s.owner, [{ relation: 'quorum', quorum: { threshold: 2, approvers: { roles: [role] } } }])).toThrow(/approver roles are admin or owner/u)
    }
    // A fact carrying one anyway does not decode
    const raw = signFact({
      v: 1, author: s.owner.publicKey, authorTime: 1_000, target: { kind: 'log', logId: LOG }, label: 'public',
      parts: [{ kind: 'assertion', relation: 'quorum', tuple: [Buffer.from(encodeKernelCbor({ threshold: 1, approvers: { roles: ['writer'] } })).toString('hex')] }],
      nonce: new Uint8Array(16),
    }, s.owner.signingSeed)
    expect(applyAuthorityFact(s.genesis, s.regs(), evaluateAuthority(s.genesis, s.regs(), 1_000), raw, 1_000)).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    // Admins approve: fresh writers an admitter lets in, invites and open joins are no votes
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: QUORUM }]).ok).toBe(true)
    const before = [...quorumApproverAccounts(s.regs(), s.genesis)].sort()
    const fresh = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    expect(s.submit(s.a1, fresh.slice(0, 2).map(d => ({ relation: 'admit' as const, principalHex: d.publicKeyHex, role: 'writer' as const }))).ok).toBe(true)
    expect(s.submit(fresh[2]!, [{ relation: 'open_join', role: 'writer' }]).ok).toBe(true)
    expect([...quorumApproverAccounts(s.regs(), s.genesis)].sort()).toEqual(before)
    for (const d of fresh) expect(s.propose(d, [{ relation: 'open_roles', roles: [] }], 400 + fresh.indexOf(d)).res).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
  })

  it('makes no device an approver of an account outside a proposal, except its own attested sign-in', () => {
    const s = org()
    const Q = { threshold: 2, approvers: { roles: ['admin'] as AuthorityRole[], accounts: ['acct:y', 'acct:z'] } }
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: Q }]).ok).toBe(true)
    const before = [...quorumApproverAccounts(s.regs(), s.genesis)].sort()
    // The attack: one person admits keys bound to approver accounts, then proposes and endorses with them
    const [ky, kz] = [createLogIdentity(), createLogIdentity()]
    for (const who of [s.owner, s.a1]) {
      expect(s.submit(who, [{ relation: 'admit', principalHex: ky.publicKeyHex, role: 'reader', accountId: 'acct:y' }])).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_REQUIRED' })
    }
    expect([...quorumApproverAccounts(s.regs(), s.genesis)].sort()).toEqual(before)
    expect(s.propose(ky, [{ relation: 'open_roles', roles: [] }], 500).res).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // Binding a key to an account nothing names stays day to day
    expect(s.submit(s.a1, [{ relation: 'admit', principalHex: kz.publicKeyHex, role: 'reader', accountId: 'acct:k' }]).ok).toBe(true)
    // y's own device, attested by the sign-in service, counts for y
    const yDevice = createLogIdentity()
    expect(s.join(yDevice, 'acct:y', 1_000, 1_000).ok).toBe(true)
    expect(quorumApproverAccounts(s.regs(), s.genesis).has('account:acct:y')).toBe(true)
    // An attested join request for z, approved by an admitter with its attested account, counts for z
    expect(s.submit(s.a1, [{ relation: 'admission_mode', mode: 'approval' }]).ok).toBe(true)
    const zDevice = createLogIdentity()
    expect(s.join(zDevice, 'acct:z', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.get(zDevice.publicKeyHex)?.accountId).toBe('acct:z')
    expect(s.submit(s.a1, [{ relation: 'admit', principalHex: zDevice.publicKeyHex, role: 'reader', accountId: 'acct:z' }]).ok).toBe(true)
    expect(quorumApproverAccounts(s.regs(), s.genesis).has('account:acct:z')).toBe(true)
    // The same binding by proposal applies
    const bind = s.propose(s.a1, [{ relation: 'admit', principalHex: ky.publicKeyHex, role: 'reader', accountId: 'acct:y' }], 501)
    expect(s.endorse(s.b, bind.id).ok).toBe(true)
    expect(s.regs().accounts.get(ky.publicKeyHex)).toBe('acct:y')

    const replayed = replayAuthority(s.genesis, s.history)
    expect(replayed.rejected).toBe(0)
    expect(encodeKernelCbor(replayed.registers.toRecord())).toEqual(encodeKernelCbor(s.regs().toRecord()))
  })
})

describe('delegation: roles a source log (a Home) lists', () => {
  /** A Home log on its own service, publishing delegation views (each a new cut its sequencer signs). */
  async function home() {
    const host = new LogService()
    const owner = createLogIdentity({ accountId: 'acct:home' })
    const genesis = await createLog(host, { creator: owner })
    const publish = (grants: DelegationGrant[], viewName = 'delegation') =>
      host.publishExportedView(genesis.logId, signHostRequest({
        action: 'publish_export', logId: genesis.logId, issuedAtMs: Date.now(), signer: owner,
        body: { domain: 'public', viewName, entries: delegationViewEntries(grants), keyMode: 'order-keyed' as const },
      }))
    return { host, owner, genesis, publish }
  }
  type Cut = Awaited<ReturnType<Awaited<ReturnType<typeof home>>['publish']>>

  // The cut `grants` as the changes from the cut the import holds (its whole grants when it holds none)
  const importOf = (s: ReturnType<typeof setup>, h: Awaited<ReturnType<typeof home>>, cut: Cut, grants: DelegationGrant[] | undefined, declare = true): Extract<AuthorityAssertion, { relation: 'import' }> => {
    const held = s.regs().imports.get('home')
    const base = held?.sourceLogId === h.genesis.logId && held.viewName === cut.viewName ? held.cut ?? held.grants ?? null : null
    return {
      relation: 'import', alias: 'home', sourceLogId: h.genesis.logId, viewName: cut.viewName,
      ...(declare ? { sourceGenesis: h.genesis as unknown as SourceGenesis } : {}),
      statement: cut.statement, ...(grants !== undefined ? { grants: changesOf(base, grants) } : {}),
    }
  }
  const roleCan = (s: ReturnType<typeof setup>, d: LogPrincipalIdentity, timeMs = 1_000) =>
    (['admin', 'admit', 'deliver_keys', 'write', 'read'] as const).filter(a => s.can(d, a, timeMs))

  it('gives each listed device its role, at most maxRole, while the current cut lists it', async () => {
    const h = await home()
    const s = setup()
    const [laptop, agent, other] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const first: DelegationGrant[] = [{ deviceHex: laptop.publicKeyHex, role: 'admin' }, { deviceHex: agent.publicKeyHex, role: 'writer' }]
    const cut1 = await h.publish(first)
    expect(cut1.viewRoot).toBe(delegationViewRoot('delegation', first))

    // Declaring the import needs bind; the delegation needs admin, and the import's grants
    expect(s.submit(laptop, [importOf(s, h, cut1, first)])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [importOf(s, h, cut1, undefined)]).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'delegate', alias: 'home', maxRole: 'writer' }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(s.owner, [importOf(s, h, cut1, first)]).ok).toBe(true)
    // Imported but not delegated: no role yet
    expect(effectiveRole(s.regs(), s.genesis, laptop.publicKeyHex)).toBe(null)
    expect(s.submit(s.owner, [{ relation: 'delegate', alias: 'home', maxRole: 'key-courier' }]).ok).toBe(true)

    // maxRole caps the listed admin; the registers and the rules agree
    expect(effectiveRole(s.regs(), s.genesis, laptop.publicKeyHex)).toBe('key-courier')
    expect(roleCan(s, laptop)).toEqual(['deliver_keys', 'write', 'read'])
    expect(effectiveRole(s.regs(), s.genesis, agent.publicKeyHex)).toBe('writer')
    expect(roleCan(s, agent)).toEqual(['write', 'read'])
    expect(roleCan(s, other)).toEqual([])

    // Any reader relays a later cut; a cut without the agent takes its role away
    const second: DelegationGrant[] = [{ deviceHex: laptop.publicKeyHex, role: 'admin' }, { deviceHex: other.publicKeyHex, role: 'reader' }]
    const cut2 = await h.publish(second)
    expect(s.submit(agent, [importOf(s, h, cut2, undefined, false)])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(agent, [importOf(s, h, cut2, second, false)]).ok).toBe(true)
    expect(roleCan(s, agent)).toEqual([])
    expect(effectiveRole(s.regs(), s.genesis, agent.publicKeyHex)).toBe(null)
    expect(roleCan(s, other)).toEqual(['read'])
    // An earlier cut never comes back
    expect(s.submit(other, [importOf(s, h, cut1, first, false)])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })

    // Removing the delegation (admin) takes every delegated role away
    expect(s.submit(laptop, [{ relation: 'delegate', alias: 'home', maxRole: null }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(s.owner, [{ relation: 'delegate', alias: 'home', maxRole: null }]).ok).toBe(true)
    expect(roleCan(s, laptop)).toEqual([])

    const replayed = replayAuthority(s.genesis, s.history)
    expect(replayed.rejected).toBe(0)
    expect(encodeKernelCbor(replayed.registers.toRecord())).toEqual(encodeKernelCbor(s.regs().toRecord()))
    expect(encodeKernelCbor(AuthorityRegisters.fromRecord(s.regs().toRecord()).toRecord())).toEqual(encodeKernelCbor(s.regs().toRecord()))
  })

  it('gives a listed account to the devices that sign in as it, past approval, and only while listed', async () => {
    const h = await home()
    const s = setup({ defaultSelfAdmitRole: 'reader' })
    const grants: DelegationGrant[] = [{ accountId: 'acct:ada', role: 'writer' }]
    const cut1 = await h.publish(grants)
    expect(s.submit(s.owner, [importOf(s, h, cut1, grants), { relation: 'delegate', alias: 'home', maxRole: 'admin' }]).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'admission_mode', mode: 'approval' }]).ok).toBe(true)

    // A page device of ada's (its own key on this log) signs in: no approval, the delegated role
    const page = createLogIdentity()
    expect(s.join(page, 'acct:ada', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.has(page.publicKeyHex)).toBe(false)
    expect(s.regs().delegatedJoins.get(page.publicKeyHex)).toBe('acct:ada')
    expect(effectiveRole(s.regs(), s.genesis, page.publicKeyHex)).toBe('writer')
    expect(roleCan(s, page)).toEqual(['write', 'read'])
    // An account the cut does not list still waits for approval
    const eve = createLogIdentity()
    expect(s.join(eve, 'acct:eve', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.has(eve.publicKeyHex)).toBe(true)
    expect(roleCan(s, eve)).toEqual([])

    // The Home drops ada: her devices that held a role only through it hold none
    const cut2 = await h.publish([])
    expect(s.submit(s.owner, [importOf(s, h, cut2, [], false)]).ok).toBe(true)
    expect(roleCan(s, page)).toEqual([])
    expect(effectiveRole(s.regs(), s.genesis, page.publicKeyHex)).toBe(null)
    // Listed again, the same device is back without signing in again
    const cut3 = await h.publish(grants)
    expect(s.submit(s.owner, [importOf(s, h, cut3, grants, false)]).ok).toBe(true)
    expect(roleCan(s, page)).toEqual(['write', 'read'])

    // A log holding every account back (approval scope every) admits no one on a sign-in alone
    expect(s.submit(s.owner, [{ relation: 'approval_scope', scope: 'every' }]).ok).toBe(true)
    const tablet = createLogIdentity()
    expect(s.join(tablet, 'acct:ada', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.has(tablet.publicKeyHex)).toBe(true)
    expect(roleCan(s, tablet)).toEqual([])

    const replayed = replayAuthority(s.genesis, s.history)
    expect(replayed.rejected).toBe(0)
    expect(encodeKernelCbor(replayed.registers.toRecord())).toEqual(encodeKernelCbor(s.regs().toRecord()))
  })

  it('with no default join role, a dropped account holds nothing at all, and an inheriting approval follows the list', async () => {
    const h = await home()
    const s = setup()
    const grants: DelegationGrant[] = [{ accountId: 'acct:ada', role: 'writer' }]
    const cut1 = await h.publish(grants)
    expect(s.submit(s.owner, [importOf(s, h, cut1, grants), { relation: 'delegate', alias: 'home', maxRole: 'admin' }, { relation: 'default_join_role', role: null }]).ok).toBe(true)
    // ada signs in (attested, no approval): the delegation's role
    const laptop = createLogIdentity()
    expect(s.join(laptop, 'acct:ada', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().settledJoins.get(laptop.publicKeyHex)).toBe('acct:ada')
    expect(roleCan(s, laptop)).toEqual(['write', 'read'])
    expect(delegatedMembers(s.regs())).toEqual([{ principalHex: laptop.publicKeyHex, accountId: 'acct:ada', role: 'writer' }])
    // An account the Home does not list waits
    const eve = createLogIdentity()
    expect(s.join(eve, 'acct:eve', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.has(eve.publicKeyHex)).toBe(true)
    expect(roleCan(s, eve)).toEqual([])

    // A paranoid page holds ada's tablet back; approved to inherit, it follows the Home's list
    expect(s.submit(s.owner, [{ relation: 'admission_mode', mode: 'approval' }, { relation: 'approval_scope', scope: 'every' }]).ok).toBe(true)
    const tablet = createLogIdentity()
    expect(s.join(tablet, 'acct:ada', 1_000, 1_000).ok).toBe(true)
    expect(s.regs().joinRequests.has(tablet.publicKeyHex)).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'approve_join', principalHex: tablet.publicKeyHex }]).ok).toBe(true)
    expect(roleCan(s, tablet)).toEqual(['write', 'read'])

    // The Home drops ada: no default role is left behind
    const cut2 = await h.publish([])
    expect(s.submit(s.owner, [importOf(s, h, cut2, [], false)]).ok).toBe(true)
    for (const d of [laptop, tablet]) {
      expect(roleCan(s, d)).toEqual([])
      expect(effectiveRole(s.regs(), s.genesis, d.publicKeyHex)).toBe(null)
    }
    expect(delegatedMembers(s.regs())).toEqual([])
    // Listed again: back, with no host involved
    const cut3 = await h.publish(grants)
    expect(s.submit(s.owner, [importOf(s, h, cut3, grants, false)]).ok).toBe(true)
    expect(roleCan(s, laptop)).toEqual(['write', 'read'])
    expect(roleCan(s, tablet)).toEqual(['write', 'read'])

    const replayed = replayAuthority(s.genesis, s.history)
    expect(replayed.rejected).toBe(0)
    expect(encodeKernelCbor(replayed.registers.toRecord())).toEqual(encodeKernelCbor(s.regs().toRecord()))
  })

  it("keeps this log's removals: a removed device holds no delegated role, whatever the source lists", async () => {
    const h = await home()
    const s = setup()
    const device = createLogIdentity()
    const grants: DelegationGrant[] = [{ deviceHex: device.publicKeyHex, role: 'writer' }]
    const cut1 = await h.publish(grants)
    expect(s.submit(s.owner, [importOf(s, h, cut1, grants), { relation: 'delegate', alias: 'home', maxRole: 'writer' }]).ok).toBe(true)
    expect(roleCan(s, device)).toEqual(['write', 'read'])
    expect(s.submit(s.owner, [{ relation: 'revoke_device', principalHex: device.publicKeyHex }]).ok).toBe(true)
    expect(roleCan(s, device)).toEqual([])
    expect(effectiveRole(s.regs(), s.genesis, device.publicKeyHex)).toBe(null)
    // A later cut still listing it changes nothing
    const cut2 = await h.publish(grants)
    expect(s.submit(s.owner, [importOf(s, h, cut2, grants, false)]).ok).toBe(true)
    expect(roleCan(s, device)).toEqual([])
  })

  it('refuses grants that are not the cut, a delegated alias pointed elsewhere, and a forged source', async () => {
    const h = await home()
    const s = setup()
    const device = createLogIdentity()
    const grants: DelegationGrant[] = [{ deviceHex: device.publicKeyHex, role: 'reader' }]
    const cut = await h.publish(grants)
    // Grants the root does not commit to (a stronger role, an extra device)
    expect(s.submit(s.owner, [importOf(s, h, cut, [{ deviceHex: device.publicKeyHex, role: 'admin' }])])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(s.owner, [importOf(s, h, cut, [...grants, { accountId: 'acct:x', role: 'reader' }])])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    // Owner is never delegated
    expect(() => delegationViewEntries([{ deviceHex: device.publicKeyHex, role: 'owner' as never }])).toThrow(/role other than owner/u)
    // A genesis that does not hash to the source log id, a statement the source sequencer did not sign
    expect(s.submit(s.owner, [{ ...importOf(s, h, cut, grants), sourceGenesis: { ...h.genesis, sequencerPublicKeyHex: s.owner.publicKeyHex } as unknown as SourceGenesis }]))
      .toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    const forged = { ...cut.statement, links: { ...cut.statement.links, localViews: { delegation: { height: cut.height, viewRoot: delegationViewRoot('delegation', [{ deviceHex: device.publicKeyHex, role: 'admin' }]) } } } }
    expect(s.submit(s.owner, [{ ...importOf(s, h, cut, [{ deviceHex: device.publicKeyHex, role: 'admin' }]), statement: forged }]))
      .toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })

    expect(s.submit(s.owner, [importOf(s, h, cut, grants), { relation: 'delegate', alias: 'home', maxRole: 'reader' }]).ok).toBe(true)
    // While delegated, the alias's source is the delegation's: re-declaring it elsewhere is refused
    const other = await home()
    const otherCut = await other.publish([{ deviceHex: device.publicKeyHex, role: 'admin' }])
    expect(s.submit(s.owner, [{ ...importOf(s, other, otherCut, [{ deviceHex: device.publicKeyHex, role: 'admin' }]) }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect(s.submit(s.owner, [{ relation: 'delegate', alias: 'nothing', maxRole: 'reader' }])).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
  })

  it('lapses expired grants and stale cuts at authority time', async () => {
    const h = await home()
    const s = setup()
    const [a, b] = [createLogIdentity(), createLogIdentity()]
    const grants: DelegationGrant[] = [{ deviceHex: a.publicKeyHex, role: 'writer', expiresAtMs: 5_000 }, { deviceHex: b.publicKeyHex, role: 'writer' }]
    const cut = await h.publish(grants)
    const t0 = cut.statement.time
    expect(s.submit(s.owner, [importOf(s, h, cut, grants), { relation: 'delegate', alias: 'home', maxRole: 'writer' }], 1_000).ok).toBe(true)
    expect(roleCan(s, a)).toEqual(['write', 'read'])
    // Past its expiry, the next authority fact drops a's grant
    expect(s.submit(s.owner, [{ relation: 'open_roles', roles: [] }], 6_000).ok).toBe(true)
    expect(roleCan(s, a, 6_000)).toEqual([])
    expect(roleCan(s, b, 6_000)).toEqual(['write', 'read'])
    // A staleness bound lapses the whole cut once it is older than that
    expect(s.submit(s.owner, [{ relation: 'delegate', alias: 'home', maxRole: 'writer', maxStalenessMs: 60_000 }], t0 + 1_000).ok).toBe(true)
    expect(roleCan(s, b, t0 + 1_000)).toEqual(['write', 'read'])
    expect(s.submit(s.owner, [{ relation: 'open_roles', roles: [] }], t0 + 61_000).ok).toBe(true)
    expect(roleCan(s, b, t0 + 61_000)).toEqual([])
    // A fresh cut brings it back
    const fresh = await h.publish(grants)
    expect(s.submit(s.owner, [importOf(s, h, fresh, grants, false)], fresh.statement.time + 1_000).ok).toBe(true)
    expect(roleCan(s, b, fresh.statement.time + 1_000)).toEqual(['write', 'read'])
    const replayed = replayAuthority(s.genesis, s.history)
    expect(replayed.rejected).toBe(0)
    expect(encodeKernelCbor(replayed.registers.toRecord())).toEqual(encodeKernelCbor(s.regs().toRecord()))
  })

  it('is governance under a quorum, and a source dropping an approver is never refused as a lockout', async () => {
    const h = await home()
    const s = setup()
    const [d1, d2, keyed] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const grants: DelegationGrant[] = [{ accountId: 'acct:d1', role: 'admin' }, { accountId: 'acct:d2', role: 'admin' }, { deviceHex: keyed.publicKeyHex, role: 'admin' }]
    const cut = await h.publish(grants)
    expect(s.submit(s.owner, [importOf(s, h, cut, grants), { relation: 'delegate', alias: 'home', maxRole: 'admin' }]).ok).toBe(true)
    expect(s.join(d1, 'acct:d1', 1_000, 1_000).ok).toBe(true)
    expect(s.join(d2, 'acct:d2', 1_000, 1_000).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: { threshold: 3, approvers: { roles: ['admin'] } } }]).ok).toBe(true)
    // Delegated admins approve as the accounts they signed in as; a device key the source lists holds
    // the role but casts no vote (a source would otherwise mint votes at will)
    expect([...quorumApproverAccounts(s.regs(), s.genesis)].sort()).toEqual(['account:acct:d1', 'account:acct:d2', 'account:acct:owner'])
    expect(s.can(keyed, 'admit')).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'delegate', alias: 'home', maxRole: 'writer' }])).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_REQUIRED' })
    // The Home drops d2: relaying the cut is not this log's to refuse
    const cut2 = await h.publish([grants[0]!])
    expect(s.submit(d1, [importOf(s, h, cut2, [grants[0]!], false)]).ok).toBe(true)
    // Nor is the Home listing d2 again: the delegation consented to its source naming admins
    const cut3 = await h.publish(grants)
    expect(s.submit(d1, [importOf(s, h, cut3, grants, false)]).ok).toBe(true)
    expect(quorumApproverAccounts(s.regs(), s.genesis).size).toBe(3)
    const cut4 = await h.publish([grants[0]!])
    expect(s.submit(d1, [importOf(s, h, cut4, [grants[0]!], false)]).ok).toBe(true)
    expect(quorumApproverAccounts(s.regs(), s.genesis).size).toBe(2)
    // But a fact removing an approver itself still is
    expect(s.submit(d1, [{ relation: 'revoke_device', principalHex: d1.publicKeyHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_LOCKOUT' })
    const replayed = replayAuthority(s.genesis, s.history)
    expect(replayed.rejected).toBe(0)
    expect(encodeKernelCbor(replayed.registers.toRecord())).toEqual(encodeKernelCbor(s.regs().toRecord()))
  })
})

describe('guardian recovery', () => {
  const attest = (issuer: LogPrincipalIdentity, device: LogPrincipalIdentity, accountId: string, issuedAtMs: number) => ({
    issuerHex: issuer.publicKeyHex, issuedAtMs, expiresAtMs: issuedAtMs + 60_000,
    signatureHex: signJoinAttestation(issuer.signingSeed, { logId: LOG, deviceHex: device.publicKeyHex, accountId, issuedAtMs, expiresAtMs: issuedAtMs + 60_000 }),
  })
  // Keys are slow to make: one pool for the block
  const guardianKeys = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const spare = [createLogIdentity(), createLogIdentity()]
  async function withGuardians(options: { readonly role?: AuthorityRole; readonly delayMs?: number; readonly threshold?: number } = {}) {
    const s = setup()
    const config = await createGuardians({
      logId: LOG, guardians: guardianKeys.map((g, i) => ({ publicKeyHex: g.publicKeyHex, wrapPublicKey: g.wrapPublicKey, label: `g${i}` })),
      threshold: options.threshold ?? 2, role: options.role ?? 'admin', delayMs: options.delayMs ?? 5_000,
    })
    expect(s.submit(s.owner, [{ relation: 'guardians', guardians: config }]).ok).toBe(true)
    /** Guardian `i` reseals its share to `device` at `timeMs`. */
    const answer = async (i: number, device: LogPrincipalIdentity, timeMs: number) => {
      const g = s.regs().guardians!
      const mine = g.guardians.find(x => x.principalHex === guardianKeys[i]!.publicKeyHex)!
      const share = await openRecoveryShare({ logId: LOG, keyringHex: g.keyringHex, shareIndex: mine.shareIndex, sealed: mine.sealedShare, recipient: guardianKeys[i]! })
      const sealedShare = await sealRecoveryShare({ logId: LOG, keyringHex: g.keyringHex, shareIndex: mine.shareIndex, share, recipientHex: device.publicKeyHex, recipientWrapPublicKey: device.wrapPublicKey })
      return s.submit(guardianKeys[i]!, [{ relation: 'recovery_share', principalHex: device.publicKeyHex, sealedShare }], timeMs)
    }
    // The guardians recover the owner's account: a requesting device carries the issuer's sign-in for it
    const request = (device: LogPrincipalIdentity, timeMs = 1_000, accountId: string | null = 'acct:owner') =>
      s.submit(device, [{
        relation: 'recovery_request', wrapKeyHex: Buffer.from(device.wrapPublicKey).toString('hex'), label: 'new laptop',
        ...(accountId !== null ? { attestation: attest(s.issuer, device, accountId, timeMs) } : {}),
      }], timeMs)
    const rebuild = (device: LogPrincipalIdentity) =>
      rebuildRecoveryKeyring({ logId: LOG, guardians: s.regs().guardians!, shares: s.regs().recoveryRequests.get(device.publicKeyHex)?.shares ?? {}, recipient: device })
    return { ...s, config, answer, request, rebuild }
  }

  it('derives a keyring principal by the HKDF-SHA256 chain WebCrypto computes (as downstream keyrings do)', async () => {
    const secret = new Uint8Array(32).fill(5)
    const hkdf = async (ikm: Uint8Array, salt: Uint8Array, info: string, length: number) => {
      const key = await crypto.subtle.importKey('raw', Uint8Array.from(ikm), 'HKDF', false, ['deriveBits'])
      return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: Uint8Array.from(salt), info: new TextEncoder().encode(info) }, key, length * 8))
    }
    const seed = await hkdf(secret, Buffer.from(LOG, 'hex'), 'tendriller/keyring/v1', 32)
    const expected = createLogIdentity({
      signingSeed: await hkdf(seed, new Uint8Array(0), 'tendriller/keyring/v1/ML-DSA-65', 32),
      wrapSeed: await hkdf(seed, new Uint8Array(0), 'tendriller/keyring/v1/ML-KEM-768', 64),
    })
    const derived = deriveLogPrincipal(secret, 'tendriller/keyring/v1', { salt: Buffer.from(LOG, 'hex') })
    expect(derived.publicKeyHex).toBe(expected.publicKeyHex)
    expect(derived.wrapPublicKey).toEqual(expected.wrapPublicKey)
    expect(deriveLogPrincipal(secret, 'other').publicKeyHex).not.toBe(expected.publicKeyHex)
    expect(() => deriveLogPrincipal(new Uint8Array(16), 'x')).toThrow('PRINCIPAL_SECRET_INVALID')
  })

  it('sets a reader keyring holding the keys of the recovery role, bound to the setter\'s account', async () => {
    const s = await withGuardians()
    const g = s.regs().guardians!
    expect(g).toMatchObject({ threshold: 2, role: 'admin', delayMs: 5_000, accountId: 'acct:owner', setAtMs: 1_000 })
    expect(effectiveRole(s.regs(), s.genesis, g.keyringHex)).toBe('reader')
    expect(s.regs().wrapKeys.get(g.keyringHex)).toBe(g.keyringWrapKeyHex)
    // It holds every group its recovery role holds
    expect(s.submit(s.owner, [{ relation: 'group_policy', group: 'ops', policy: { roles: ['admin'] } }]).ok).toBe(true)
    expect(groupAdmits(s.regs(), s.genesis, 'ops', g.keyringHex)).toBe(true)
    // and every group the account it recovers holds: an owner-only group, a group naming the account
    expect(s.submit(s.owner, [{ relation: 'group_policy', group: 'own', policy: { owners: true } }]).ok).toBe(true)
    expect(groupAdmits(s.regs(), s.genesis, 'own', g.keyringHex)).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'group_policy', group: 'named', policy: { accounts: ['acct:owner'] } }]).ok).toBe(true)
    expect(groupAdmits(s.regs(), s.genesis, 'named', g.keyringHex)).toBe(true)
    // but not another account's, nor one excluding its account
    expect(s.submit(s.owner, [{ relation: 'group_policy', group: 'theirs', policy: { accounts: ['acct:other'] } }]).ok).toBe(true)
    expect(groupAdmits(s.regs(), s.genesis, 'theirs', g.keyringHex)).toBe(false)
    expect(s.submit(s.owner, [{ relation: 'group_policy', group: 'ops', policy: { roles: ['admin'], excludeAccountPrefixes: ['acct:'] } }]).ok).toBe(true)
    expect(groupAdmits(s.regs(), s.genesis, 'ops', g.keyringHex)).toBe(false)
    // Guardians are not members
    for (const k of guardianKeys) expect(effectiveRole(s.regs(), s.genesis, k.publicKeyHex)).toBe(null)
    // Only guardians change the keyring
    expect(s.submit(s.owner, [{ relation: 'revoke_device', principalHex: g.keyringHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_KEYRING' })
    expect(s.submit(s.owner, [{ relation: 'admit', principalHex: g.keyringHex, role: 'admin' }])).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_KEYRING' })
  })

  it('recovers the role onto a new device with threshold shares, after the delay, and only then', async () => {
    const s = await withGuardians()
    const device = spare[0]!
    expect(s.request(device, 1_000).ok).toBe(true)
    expect(s.regs().recoveryRequests.get(device.publicKeyHex)).toMatchObject({ requestedAtMs: 1_000, label: 'new laptop', shares: {} })
    // A retry keeps the request (its delay does not restart)
    expect(s.request(device, 3_000).ok).toBe(true)
    expect(s.regs().recoveryRequests.get(device.publicKeyHex)!.requestedAtMs).toBe(1_000)
    // Before the delay, a guardian is refused; a non-guardian always
    expect(await s.answer(0, device, 5_999)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_DELAY' })
    const stranger = spare[1]!
    const someShare = s.regs().guardians!.guardians[0]!.sealedShare
    expect(s.submit(stranger, [{ relation: 'recovery_share', principalHex: device.publicKeyHex, sealedShare: someShare }], 7_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_NOT_GUARDIAN' })
    // A guardian's share stands alone in its fact
    expect(s.submit(guardianKeys[0]!, [{ relation: 'recovery_share', principalHex: device.publicKeyHex, sealedShare: someShare }, { relation: 'open_join', role: 'writer' }], 7_000)).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
    expect((await s.answer(0, device, 6_000)).ok).toBe(true)
    // One share is below the threshold: the device cannot rebuild the keyring, and the log refuses a recover
    await expect(s.rebuild(device)).rejects.toThrow('RECOVERY_SHARES_BELOW_THRESHOLD')
    expect((await s.answer(1, device, 6_500)).ok).toBe(true)
    const keyring = await s.rebuild(device)
    expect(keyring.publicKeyHex).toBe(s.regs().guardians!.keyringHex)
    // Only the keyring recovers, and only a pending request
    expect(s.submit(device, [{ relation: 'recover', principalHex: device.publicKeyHex }], 7_000)).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(keyring, [{ relation: 'recover', principalHex: stranger.publicKeyHex }], 7_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_REQUEST_UNKNOWN' })
    expect(s.submit(keyring, [{ relation: 'admit', principalHex: stranger.publicKeyHex, role: 'reader' }], 7_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_KEYRING' })
    expect(s.submit(keyring, [{ relation: 'recover', principalHex: device.publicKeyHex }], 7_000).ok).toBe(true)
    expect(effectiveRole(s.regs(), s.genesis, device.publicKeyHex)).toBe('admin')
    expect(s.regs().accounts.get(device.publicKeyHex)).toBe('acct:owner')
    expect(s.regs().wrapKeys.get(device.publicKeyHex)).toBe(Buffer.from(device.wrapPublicKey).toString('hex'))
    expect(s.regs().recoveryRequests.size).toBe(0)
    expect(s.can(device, 'admit')).toBe(true)
    // Used up: the keyring cannot recover it again
    expect(s.submit(keyring, [{ relation: 'recover', principalHex: device.publicKeyHex }], 8_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_REQUEST_UNKNOWN' })
    const replayed = replayAuthority(s.genesis, s.history)
    expect(replayed.rejected).toBe(0)
    expect(encodeKernelCbor(replayed.registers.toRecord())).toEqual(encodeKernelCbor(s.regs().toRecord()))
  })

  it('refuses a recover below the threshold even when the keyring signs it', async () => {
    const s = await withGuardians({ delayMs: 0 })
    const device = spare[0]!
    expect(s.request(device).ok).toBe(true)
    expect((await s.answer(2, device, 1_000)).ok).toBe(true)
    // Threshold guardians colluding off-log rebuild the secret: the log still wants threshold on-log shares
    const offLog = await (async () => {
      const g = s.regs().guardians!
      const shares: Record<string, { encapsulatedKeyHex: string; ciphertextHex: string }> = {}
      for (const i of [0, 1]) {
        const mine = g.guardians.find(x => x.principalHex === guardianKeys[i]!.publicKeyHex)!
        const share = await openRecoveryShare({ logId: LOG, keyringHex: g.keyringHex, shareIndex: mine.shareIndex, sealed: mine.sealedShare, recipient: guardianKeys[i]! })
        shares[mine.principalHex] = await sealRecoveryShare({ logId: LOG, keyringHex: g.keyringHex, shareIndex: mine.shareIndex, share, recipientHex: device.publicKeyHex, recipientWrapPublicKey: device.wrapPublicKey })
      }
      return rebuildRecoveryKeyring({ logId: LOG, guardians: g, shares, recipient: device })
    })()
    expect(s.submit(offLog, [{ relation: 'recover', principalHex: device.publicKeyHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_BELOW_THRESHOLD' })
  })

  it('lets the account\'s devices, an admitter or the requester cancel; nothing answers a cancelled request', async () => {
    const s = await withGuardians({ delayMs: 0 })
    const device = spare[0]!, stranger = spare[1]!
    expect(s.request(device).ok).toBe(true)
    expect(s.submit(stranger, [{ relation: 'cancel_recovery', principalHex: device.publicKeyHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // A device of the owner's account (signed in) cancels
    const ownerLaptop = createLogIdentity()
    expect(s.join(ownerLaptop, 'acct:owner', 1_000, 1_000).ok).toBe(true)
    expect((await s.answer(0, device, 1_000)).ok).toBe(true)
    expect(s.submit(ownerLaptop, [{ relation: 'cancel_recovery', principalHex: device.publicKeyHex }]).ok).toBe(true)
    expect(await s.answer(1, device, 2_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_REQUEST_UNKNOWN' })
    // A new request starts over, without the old shares
    expect(s.request(device, 3_000).ok).toBe(true)
    expect(s.regs().recoveryRequests.get(device.publicKeyHex)!.shares).toEqual({})
    expect(s.submit(device, [{ relation: 'cancel_recovery', principalHex: device.publicKeyHex }]).ok).toBe(true)
    expect(s.request(device, 4_000).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'cancel_recovery', principalHex: device.publicKeyHex }]).ok).toBe(true)
    // A removed device asks for nothing
    expect(s.submit(s.owner, [{ relation: 'revoke_device', principalHex: stranger.publicKeyHex }]).ok).toBe(true)
    expect(s.request(stranger)).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
  })

  it('retires the replaced keyring: its groups rotate, its requests go, and its secret recovers nothing', async () => {
    const s = await withGuardians({ delayMs: 0 })
    expect(s.submit(s.owner, [{ relation: 'group_epoch', group: 'g', epoch: 1, keyCommitment: 'c1', pseudonyms: [] }]).ok).toBe(true)
    const device = spare[0]!
    expect(s.request(device).ok).toBe(true)
    expect((await s.answer(0, device, 1_000)).ok).toBe(true)
    expect((await s.answer(1, device, 1_000)).ok).toBe(true)
    const oldKeyring = await s.rebuild(device)
    const replacement = await createGuardians({ logId: LOG, guardians: guardianKeys.slice(0, 2).map(g => ({ publicKeyHex: g.publicKeyHex, wrapPublicKey: g.wrapPublicKey })), threshold: 2, role: 'writer', delayMs: 0 })
    expect(s.submit(s.owner, [{ relation: 'guardians', guardians: replacement }]).ok).toBe(true)
    expect(s.regs().revoked.has(oldKeyring.publicKeyHex)).toBe(true)
    expect(s.regs().staleGroups.has('g')).toBe(true)
    expect(s.regs().recoveryRequests.size).toBe(0)
    expect(s.submit(oldKeyring, [{ relation: 'recover', principalHex: device.publicKeyHex }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // Clearing removes the keyring too
    const current = s.regs().guardians!.keyringHex
    expect(s.submit(s.owner, [{ relation: 'guardians', guardians: null }]).ok).toBe(true)
    expect(s.regs().guardians).toBe(null)
    expect(s.regs().revoked.has(current)).toBe(true)
    expect(s.request(device)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_NOT_SET' })
    expect(Object.keys(s.regs().toRecord())).not.toContain('guardians')
  })

  it('takes requests for an account only from devices signed in as it, so other accounts cannot flood them out', async () => {
    const s = await withGuardians({ delayMs: 0 })
    const device = spare[0]!, eve = spare[1]!
    expect(s.request(device).ok).toBe(true)
    // No sign-in, another account's, an untrusted issuer's, a stale one, or one for another device: refused
    expect(s.request(eve, 1_000, null)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_ACCOUNT' })
    expect(s.request(eve, 1_000, 'acct:eve')).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_ACCOUNT' })
    const wrapKeyHex = Buffer.from(eve.wrapPublicKey).toString('hex')
    expect(s.submit(eve, [{ relation: 'recovery_request', wrapKeyHex, attestation: attest(eve, eve, 'acct:owner', 1_000) }])).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_ACCOUNT' })
    expect(s.submit(eve, [{ relation: 'recovery_request', wrapKeyHex, attestation: attest(s.issuer, eve, 'acct:owner', 1_000) }], 1_000_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_ACCOUNT' })
    expect(s.submit(eve, [{ relation: 'recovery_request', wrapKeyHex, attestation: attest(s.issuer, device, 'acct:owner', 1_000) }])).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_ACCOUNT' })
    expect([...s.regs().recoveryRequests.keys()]).toEqual([device.publicKeyHex])
    // A device the log knows as the account (its attested join) asks without carrying the sign-in again
    const laptop = createLogIdentity()
    expect(s.join(laptop, 'acct:owner', 1_000, 1_000).ok).toBe(true)
    expect(s.request(laptop, 1_000, null).ok).toBe(true)
  })

  it('without an account, refuses new requests when full instead of evicting, and never drops one holding a share', async () => {
    const s = setup()
    const owner = createLogIdentity()
    // An owner device with no account sets guardians: anyone may ask
    expect(s.submit(s.owner, [{ relation: 'admit', principalHex: owner.publicKeyHex, role: 'owner' }]).ok).toBe(true)
    const config = await createGuardians({ logId: LOG, guardians: [{ publicKeyHex: guardianKeys[0]!.publicKeyHex, wrapPublicKey: guardianKeys[0]!.wrapPublicKey }], threshold: 1, role: 'writer', delayMs: 0 })
    expect(s.submit(owner, [{ relation: 'guardians', guardians: config }]).ok).toBe(true)
    expect(s.regs().guardians!.accountId).toBe(undefined)
    const ask = (d: LogPrincipalIdentity, t: number) => s.submit(d, [{ relation: 'recovery_request', wrapKeyHex: Buffer.from(d.wrapPublicKey).toString('hex') }], t)
    const real = spare[0]!
    expect(ask(real, 1_000).ok).toBe(true)
    expect(s.submit(guardianKeys[0]!, [{ relation: 'recovery_share', principalHex: real.publicKeyHex, sealedShare: config.guardians[0]!.sealedShare }], 1_000).ok).toBe(true)
    const flood = Array.from({ length: MAX_RECOVERY_REQUESTS }, () => createLogIdentity())
    for (const d of flood.slice(0, MAX_RECOVERY_REQUESTS - 1)) expect(ask(d, 1_000).ok).toBe(true)
    // Full: one request per device, and the next one is refused, never an eviction
    expect(ask(flood.at(-1)!, 2_000)).toMatchObject({ ok: false, code: 'AUTHORITY_RECOVERY_REQUESTS_FULL' })
    expect(s.regs().recoveryRequests.size).toBe(MAX_RECOVERY_REQUESTS)
    expect(ask(real, 2_000).ok).toBe(true) // a retry of a pending request is no new one
    // Requests no guardian answered lapse a while after their ready time; the answered one stays
    const later = 1_000 + RECOVERY_REQUEST_TTL_MS + 1
    expect(ask(flood.at(-1)!, later).ok).toBe(true)
    expect(s.regs().recoveryRequests.size).toBe(2)
    expect(s.regs().recoveryRequests.has(real.publicKeyHex)).toBe(true)
  })

  it('recovers at most the setter\'s role, and an admin role is quorum governance', async () => {
    const s = setup()
    const admin = createLogIdentity()
    expect(s.submit(s.owner, [{ relation: 'admit', principalHex: admin.publicKeyHex, role: 'admin', accountId: 'acct:a' }]).ok).toBe(true)
    const make = (role: AuthorityRole) => createGuardians({ logId: LOG, guardians: [{ publicKeyHex: guardianKeys[0]!.publicKeyHex, wrapPublicKey: guardianKeys[0]!.wrapPublicKey }], threshold: 1, role, delayMs: 0 })
    // An admin-role device admits (not admin): it cannot set an admin recovery, but can a writer one
    expect(s.submit(admin, [{ relation: 'guardians', guardians: await make('admin') }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(s.submit(admin, [{ relation: 'guardians', guardians: await make('writer') }]).ok).toBe(true)
    expect(s.regs().guardians!.accountId).toBe('acct:a')
    // Owners never come back through guardians
    await expect(make('owner').then(g => s.submit(s.owner, [{ relation: 'guardians', guardians: g }]))).rejects.toThrow('AUTHORITY_MALFORMED')
    // Under a quorum, an admin recovery is a proposal's
    expect(s.submit(s.owner, [{ relation: 'admit', principalHex: spare[1]!.publicKeyHex, role: 'admin', accountId: 'acct:b' }]).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'quorum', quorum: { threshold: 2, approvers: { roles: ['admin'] } } }]).ok).toBe(true)
    expect(s.submit(s.owner, [{ relation: 'guardians', guardians: await make('admin') }])).toMatchObject({ ok: false, code: 'AUTHORITY_QUORUM_REQUIRED' })
  })
})

describe('derivation_deciders authority register', () => {
  it('defaults to writer+ roles only, validates input, requires admin, and enforces role, guest, principal and ban rules', () => {
    const s = setup()
    const writer = createLogIdentity({ accountId: 'acct:writer' })
    const reader = createLogIdentity({ accountId: 'acct:reader' })
    const worker = createLogIdentity()
    const anon = createLogIdentity()
    expect(s.submit(s.owner, [
      { relation: 'admit', principalHex: writer.publicKeyHex, role: 'writer', accountId: 'acct:writer' },
      { relation: 'admit', principalHex: reader.publicKeyHex, role: 'reader', accountId: 'acct:reader' },
    ]).ok).toBe(true)

    // Default: writer+ only, no guests
    expect(derivationDecidersOf(s.regs())).toEqual({ roles: ['writer'], guests: 'none' })
    expect(canDecideDerivation(s.genesis, s.regs(), s.owner.publicKeyHex)).toBe(true)
    expect(canDecideDerivation(s.genesis, s.regs(), writer.publicKeyHex)).toBe(true)
    expect(canDecideDerivation(s.genesis, s.regs(), reader.publicKeyHex)).toBe(false)
    expect(canDecideDerivation(s.genesis, s.regs(), worker.publicKeyHex)).toBe(false)
    expect(canDecideDerivation(s.genesis, s.regs(), anon.publicKeyHex)).toBe(false)

    // Non-admin cannot change derivation_deciders
    expect(s.submit(writer, [{ relation: 'derivation_deciders', derivationDeciders: { roles: ['writer'], guests: 'anyone' } }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })

    // Malformed configs rejected by parser
    expect(parseDerivationDeciders({ roles: ['not-a-role'] })).toBeNull()
    expect(parseDerivationDeciders({ guests: 'bogus' })).toBeNull()
    expect(parseDerivationDeciders({ unknown: true })).toBeNull()

    // Admin restricts to admin+ plus an explicit compute worker principal
    expect(s.submit(s.owner, [{
      relation: 'derivation_deciders',
      derivationDeciders: { roles: ['admin'], guests: 'none', principals: [worker.publicKeyHex.toUpperCase()] },
    }]).ok).toBe(true)
    expect(canDecideDerivation(s.genesis, s.regs(), s.owner.publicKeyHex)).toBe(true)
    expect(canDecideDerivation(s.genesis, s.regs(), writer.publicKeyHex)).toBe(false)
    expect(canDecideDerivation(s.genesis, s.regs(), worker.publicKeyHex)).toBe(true)

    // Ban overrides explicit principal allowlist
    expect(s.submit(s.owner, [{ relation: 'ban', subject: worker.publicKeyHex, banned: true }]).ok).toBe(true)
    expect(canDecideDerivation(s.genesis, s.regs(), worker.publicKeyHex)).toBe(false)

    // Public free-for-all demo requires BOTH guest_writes ('anyone') and derivation_deciders.guests ('anyone')
    expect(s.submit(s.owner, [{ relation: 'derivation_deciders', derivationDeciders: { roles: ['writer'], guests: 'anyone' } }]).ok).toBe(true)
    expect(canDecideDerivation(s.genesis, s.regs(), anon.publicKeyHex)).toBe(false)
    expect(s.submit(s.owner, [{ relation: 'guest_writes', guestWrites: { who: 'anyone', topics: null } }]).ok).toBe(true)
    expect(canDecideDerivation(s.genesis, s.regs(), anon.publicKeyHex)).toBe(true)

    // Explicit accounts allowlist authorizes a verified signed-in guest even while guests is 'none',
    // and banning that account overrides both explicit accounts and guests: 'anyone'.
    const bot = createLogIdentity()
    const nowMs = 1_700_000_000_000
    const botBody = {
      logId: s.genesis.logId,
      deviceHex: bot.publicKeyHex,
      accountId: 'acct:bot',
      issuedAtMs: nowMs - 1_000,
      expiresAtMs: nowMs + 60_000,
    }
    const botSig = signJoinAttestation(s.issuer.signingSeed, botBody)
    const botFact = {
      author: bot.publicKey,
      target: { kind: 'log' as const, logId: s.genesis.logId },
      parts: [credentialPart(botBody.accountId, {
        issuerHex: s.issuer.publicKeyHex,
        issuedAtMs: botBody.issuedAtMs,
        expiresAtMs: botBody.expiresAtMs,
        signatureHex: botSig,
      })],
    }
    expect(s.submit(s.owner, [{
      relation: 'derivation_deciders',
      derivationDeciders: { roles: ['admin'], guests: 'none', accounts: ['acct:bot'] },
    }]).ok).toBe(true)
    expect(canDecideDerivation(s.genesis, s.regs(), bot.publicKeyHex, { fact: botFact, timeMs: nowMs })).toBe(true)
    expect(canDecideDerivation(s.genesis, s.regs(), bot.publicKeyHex, { fact: botFact, timeMs: botBody.expiresAtMs + 1 })).toBe(false)
    expect(canDecideDerivation(s.genesis, s.regs(), bot.publicKeyHex, { fact: { ...botFact, author: anon.publicKey }, timeMs: nowMs })).toBe(false)
    expect(canDecideDerivation(s.genesis, s.regs(), bot.publicKeyHex, { fact: { ...botFact, target: { kind: 'log', logId: 'e'.repeat(64) } }, timeMs: nowMs })).toBe(false)
    expect(canDecideDerivation(s.genesis, s.regs(), anon.publicKeyHex)).toBe(false)

    expect(s.submit(s.owner, [
      { relation: 'derivation_deciders', derivationDeciders: { roles: ['writer'], guests: 'anyone', accounts: ['acct:bot'], principals: [bot.publicKeyHex] } },
      { relation: 'ban', subject: 'account:acct:bot', banned: true },
    ]).ok).toBe(true)
    expect(canDecideDerivation(s.genesis, s.regs(), bot.publicKeyHex, { fact: botFact, timeMs: nowMs })).toBe(false)

    // Resetting to null restores default writer+ policy
    expect(s.submit(s.owner, [{ relation: 'derivation_deciders', derivationDeciders: null }]).ok).toBe(true)
    expect(derivationDecidersOf(s.regs())).toEqual({ roles: ['writer'], guests: 'none' })
    expect(canDecideDerivation(s.genesis, s.regs(), anon.publicKeyHex)).toBe(false)
    expect(canDecideDerivation(s.genesis, s.regs(), writer.publicKeyHex)).toBe(true)
  })
})
