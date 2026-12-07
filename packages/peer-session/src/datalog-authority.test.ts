import { describe, expect, it } from 'vitest'
import { vString } from '@chronolog/datalog'
import {
  applyAuthorityFact,
  AuthorityRegisters,
  createAuthorityFact,
  evaluateAuthority,
  replayAuthority,
  signJoinAttestation,
} from './datalog-authority.js'
import { signHostRequest } from './datalog-authority.js'
import type { AuthorityAssertion, AuthorityGenesis, HostRequestAction } from './datalog-authority.js'
import { signFact } from '@chronolog/kernel'
import {
  createBootAuthProof,
  createLogIdentity,
  encryptFactForGroup,
  generateEpochKey,
  groupEpoch,
  LogService,
  LogSession,
  REQUEST_FRESHNESS_MS,
  sealGroupLockbox,
  signCheckpointClaim,
  verifyAuthorityBinding,
} from './log-session.js'
import type { BootRequest, BootResponse, LogPrincipalIdentity } from './log-session.js'

const LOG = 'f'.repeat(64)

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

  it('takes open joins only with open roles', () => {
    const { submit, can } = setup({ admissionPreset: 'openAdmission' })
    const visitor = createLogIdentity()
    const climber = createLogIdentity()
    expect(submit(visitor, [{ relation: 'open_join', role: 'writer' }]).ok).toBe(true)
    expect(can(visitor, 'write')).toBe(true)
    expect(submit(climber, [{ relation: 'open_join', role: 'admin' }]).ok).toBe(false)
    expect(can(climber, 'read')).toBe(false)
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
    const otherHost = new LogService()
    const impostor = { ...boot.genesis, sequencerPublicKeyHex: otherHost.identity.publicKeyHex }
    expect(verifyAuthorityBinding(impostor, boot.authorityStatement, boot.authorityRoot)).toBe(false)
  })
})

describe('host intake of encrypted envelopes', () => {
  async function privateLog(extra?: { readonly ingressRateLimit?: { readonly maxPerWindow: number } }) {
    const host = new LogService()
    const owner = createLogIdentity({ accountId: 'acct:owner' })
    const writer = createLogIdentity()
    const group = 'a'.repeat(64)
    const groupKey = generateEpochKey()
    const genesis = await host.createLog({
      creator: owner,
      domains: [{ domain: 'private', label: group, isDefaultDomain: true, topics: ['notes'], order: 'arrival' }],
      initialGroups: [groupEpoch(group, groupKey)],
      ...extra,
    })
    await host.admitPrincipal(genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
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
    return { host, owner, writer, group, genesis, groupKey, factBy }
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

  it('accepts hidden-author envelopes only under the epoch mailbox key named on the log', async () => {
    const { host, writer, genesis, groupKey, factBy } = await privateLog()
    const hidden = await encryptFactForGroup({ fact: factBy(writer), groupKey, epoch: 1, hideMetadata: true })
    expect((await host.submitEntry(genesis.logId, { domain: 'private', encryptedEnvelope: hidden })).ok).toBe(true)
    // Signed under a key the log never named: rejected, whoever made it
    const forged = await encryptFactForGroup({ fact: factBy(writer), groupKey: generateEpochKey(), epoch: 1, hideMetadata: true })
    const res = await host.submitEntry(genesis.logId, { domain: 'private', encryptedEnvelope: forged })
    expect(res.ok).toBe(false)
    if (!res.ok) expect(res.code).toBe('INVALID_SIGNATURE')
  })

  it('rate-limits hidden senders as one pool per group epoch, sized by its members', async () => {
    const { host, owner, writer, group, genesis, groupKey, factBy } = await privateLog({ ingressRateLimit: { maxPerWindow: 2 } })
    const lockboxes = await Promise.all(
      [owner, writer].map(m =>
        sealGroupLockbox({
          logId: genesis.logId,
          group,
          epoch: 1,
          epochKey: groupKey,
          recipientPublicKeyHex: m.publicKeyHex,
          recipientWrapPublicKey: m.wrapPublicKey,
        }),
      ),
    )
    const stored = host.storeLockboxes(
      genesis.logId,
      signHostRequest({ action: 'store_lockboxes', logId: genesis.logId, body: { lockboxes }, issuedAtMs: Date.now(), signer: owner }),
    )
    expect(stored.ok).toBe(true)
    const hidden = () => encryptFactForGroup({ fact: factBy(writer), groupKey, epoch: 1, hideMetadata: true })
    // Two members at two writes each: four hidden writes per window, then the pool is spent
    for (let i = 0; i < 4; i++) {
      expect((await host.submitEntry(genesis.logId, { domain: 'private', encryptedEnvelope: await hidden() })).ok).toBe(true)
    }
    const fifth = await host.submitEntry(genesis.logId, { domain: 'private', encryptedEnvelope: await hidden() })
    expect(fifth.ok).toBe(false)
    if (!fifth.ok && fifth.code === 'INGRESS_RATE_LIMITED') expect(fifth.principalHex).toBe(`mailbox:${group}:1`)
    else expect.fail('expected INGRESS_RATE_LIMITED')
  })

  it('rate-limits by the window the log names', async () => {
    const clock = { ms: 1_000_000 }
    const host = new LogService({ now: () => clock.ms })
    const owner = createLogIdentity({ accountId: 'acct:owner' })
    const genesis = await host.createLog({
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
      host.createLog({ creator: owner, ingressRateLimit: { maxPerWindow: 2, windowMs: 0 } }),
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
    const genesis = await host.createLog({
      creator: owner,
      domains: [{ domain: 'team', label: group, isDefaultDomain: true, topics: ['notes'], order: 'arrival' }],
      initialGroups: [groupEpoch(group, key1)],
    })
    await host.admitPrincipal(genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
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
    const { host, owner, writer, outsider, genesis, box, req } = await teamLog()
    const good = await box(writer)
    expect(host.storeLockboxes(genesis.logId, req(outsider, 'store_lockboxes', { lockboxes: [good] })).ok).toBe(false)
    const forged = await box(writer, generateEpochKey())
    expect(host.storeLockboxes(genesis.logId, req(owner, 'store_lockboxes', { lockboxes: [forged] })).ok).toBe(false)
    const request = req(owner, 'store_lockboxes', { lockboxes: [good] })
    expect(host.storeLockboxes(genesis.logId, request).ok).toBe(true)
    expect(host.storeLockboxes(genesis.logId, request).ok).toBe(false) // replayed nonce
    const replacement = await box(writer)
    expect(host.storeLockboxes(genesis.logId, req(owner, 'store_lockboxes', { lockboxes: [replacement] })).ok).toBe(false)
  })

  it('refuses requests issued too far from the service clock, so a replay cannot outlive its nonce', async () => {
    const { host, clock, owner, writer, genesis, box } = await teamLog()
    const good = await box(writer)
    const at = (issuedAtMs: number) =>
      signHostRequest({ action: 'store_lockboxes', logId: genesis.logId, body: { lockboxes: [good] }, issuedAtMs, signer: owner })
    expect(host.storeLockboxes(genesis.logId, at(clock.ms - REQUEST_FRESHNESS_MS - 1))).toEqual({ ok: false, reason: 'REQUEST_STALE' })
    expect(host.storeLockboxes(genesis.logId, at(clock.ms + REQUEST_FRESHNESS_MS + 1))).toEqual({ ok: false, reason: 'REQUEST_STALE' })
    const request = at(clock.ms)
    expect(host.storeLockboxes(genesis.logId, request).ok).toBe(true)
    // Once its nonce is forgotten, the request is already stale
    clock.ms += REQUEST_FRESHNESS_MS + 1
    expect(host.storeLockboxes(genesis.logId, request)).toEqual({ ok: false, reason: 'REQUEST_STALE' })
  })

  it('accepts a boot proof once, and only while fresh', async () => {
    const { host, clock, writer, genesis } = await teamLog()
    const proof = createBootAuthProof(writer, genesis.logId, 'n1', clock.ms)
    expect((await host.boot({ logId: genesis.logId, authProof: proof })).authenticated).toBe(true)
    await expect(host.boot({ logId: genesis.logId, authProof: proof })).rejects.toThrow('BOOT_AUTH_PROOF_REPLAYED')
    const old = createBootAuthProof(writer, genesis.logId, 'n2', clock.ms - REQUEST_FRESHNESS_MS - 1)
    await expect(host.boot({ logId: genesis.logId, authProof: old })).rejects.toThrow('BOOT_AUTH_PROOF_STALE')
  })

  it('keeps an opened group key only if it is the key the log named for that epoch', async () => {
    // A service that answers boots with a lockbox for a key of its own choosing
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
    const genesis = await host.createLog({
      creator: owner,
      domains: [{ domain: 'team', label: group, isDefaultDomain: true, topics: ['notes'], order: 'arrival' }],
      initialGroups: [groupEpoch(group, key1)],
    })
    const seal = (epochKey: Uint8Array) =>
      sealGroupLockbox({
        logId: genesis.logId,
        group,
        epoch: 1,
        epochKey,
        recipientPublicKeyHex: member.publicKeyHex,
        recipientWrapPublicKey: member.wrapPublicKey,
      })
    await host.admitPrincipal(genesis.logId, { admitter: owner, principalHex: member.publicKeyHex, role: 'writer', lockboxes: [await seal(key1)] })
    const session = () => new LogSession({ logId: genesis.logId, identity: member, host, domains: genesis.domains })

    forged = await seal(generateEpochKey())
    const lied = session()
    expect((await lied.bootFromHost()).unwrappedLockboxCount).toBe(0)
    expect(lied.getGroupKey(group, 1)).toBeNull()

    forged = null
    const honest = session()
    expect((await honest.bootFromHost()).unwrappedLockboxCount).toBe(1)
    expect(honest.getGroupKey(group, 1)?.key).toEqual(key1)
  })

  it('rotates groups only through principals who may admit', async () => {
    const { host, owner, writer, group, genesis, box } = await teamLog()
    const key2 = generateEpochKey()
    const boxes = [await box(owner, key2, 2), await box(writer, key2, 2)]
    await expect(
      host.rotateGroupEpoch(genesis.logId, { rotator: writer, next: groupEpoch(group, key2, 2), newLockboxes: boxes }),
    ).rejects.toThrow(/AUTHORITY_UNAUTHORIZED/u)
    const rot = await host.rotateGroupEpoch(genesis.logId, { rotator: owner, next: groupEpoch(group, key2, 2), newLockboxes: boxes })
    expect(rot.minWriteEpoch).toBe(2)
    expect(host.getGroupEpochInfo(genesis.logId, group)).toEqual({ currentEpoch: 2, minWriteEpoch: 2 })
  })

  it('subscribes and delivers only for the signer, and only readers subscribe to groups', async () => {
    const { host, writer, outsider, group, req } = await teamLog()
    expect(() => host.registerSubscription(req(outsider, 'subscribe', { group, opaqueTags: [] }))).toThrow(/UNAUTHORIZED/u)
    const sub = host.registerSubscription(req(writer, 'subscribe', { group, opaqueTags: [] }))
    expect(sub.subscriberHex).toBe(writer.publicKeyHex)
    expect(() =>
      host.updateSubscriptionTags(req(outsider, 'update_subscription', { subscriptionId: sub.subscriptionId, opaqueTags: ['x'] })),
    ).toThrow(/SUBSCRIPTION_NOT_YOURS/u)
    // The queue drained is always the signer's own
    expect(host.deliverNotices(req(outsider, 'deliver_notices', { consume: true }))).toHaveLength(0)
  })

  it('needs bind to publish exports or declare imports, read to relay an import, admin to delete', async () => {
    const { host, owner, writer, genesis, req } = await teamLog()
    const body = { domain: 'team', viewName: 'v', entries: [['k', new Uint8Array([1])]] as const }
    await expect(host.publishExportedView(genesis.logId, req(writer, 'publish_export', body))).rejects.toThrow(/bind/u)
    const cut = await host.publishExportedView(genesis.logId, req(owner, 'publish_export', body))

    const later = await host.publishExportedView(genesis.logId, req(owner, 'publish_export', body))

    const imp = { alias: 'self', sourceLogId: genesis.logId, viewName: 'v', sequencerHex: genesis.sequencerPublicKeyHex }
    await expect(host.activateForeignImport(genesis.logId, { activator: writer, ...imp, statement: cut.statement })).rejects.toThrow(/bind/u)
    await host.activateForeignImport(genesis.logId, { activator: owner, ...imp, statement: cut.statement })
    await host.activateForeignImport(genesis.logId, { activator: writer, ...imp, statement: later.statement })
    await expect(host.activateForeignImport(genesis.logId, { activator: writer, ...imp, statement: cut.statement })).rejects.toThrow(
      /already at height/u,
    )
  })

  it('accepts only import cuts the pinned source sequencer signed', async () => {
    const { host, owner, genesis, req } = await teamLog()
    const body = { domain: 'team', viewName: 'v', entries: [['k', new Uint8Array([1])]] as const }
    const cut = await host.publishExportedView(genesis.logId, req(owner, 'publish_export', body))
    const imp = { activator: owner, alias: 'self', sourceLogId: genesis.logId, viewName: 'v' }
    // A key that is not the source's sequencer cannot be pinned, nor can a cut it did not sign pass
    await expect(
      host.activateForeignImport(genesis.logId, { ...imp, sequencerHex: owner.publicKeyHex, statement: cut.statement }),
    ).rejects.toThrow(/IMPORT_SEQUENCER_MISMATCH/u)
    const forgedRoot = {
      ...cut.statement,
      links: { ...cut.statement.links, localViews: { v: { height: cut.height, viewRoot: 'e'.repeat(64) } } },
    }
    await expect(
      host.activateForeignImport(genesis.logId, { ...imp, sequencerHex: genesis.sequencerPublicKeyHex, statement: forgedRoot }),
    ).rejects.toThrow(/not signed by the pinned source sequencer/u)
    await expect(
      host.activateForeignImport(genesis.logId, { ...imp, viewName: 'other', sequencerHex: genesis.sequencerPublicKeyHex, statement: cut.statement }),
    ).rejects.toThrow(/does not settle view other/u)
    await host.activateForeignImport(genesis.logId, { ...imp, sequencerHex: genesis.sequencerPublicKeyHex, statement: cut.statement })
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
    await expect(host.reportBadNotice(genesis.logId, { reporter: outsider, ...report })).rejects.toThrow(/read/u)
    await expect(host.reportBadNotice(genesis.logId, { reporter: writer, ...report })).rejects.toThrow(/own notice/u)
    const status = await host.reportBadNotice(genesis.logId, { reporter: owner, ...report })
    expect(status.notifyRevoked).toBe(false)
  })

  it('accepts checkpoint claims from writers that name the domain statement', async () => {
    const host = new LogService()
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const outsider = createLogIdentity()
    const genesis = await host.createLog({ creator: owner })
    await host.admitPrincipal(genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const stmt = (await host.boot({ logId: genesis.logId })).domainStatements['public']!
    const root = 'e'.repeat(64)
    const claimBy = (signer: LogPrincipalIdentity) =>
      signCheckpointClaim({ logId: genesis.logId, domain: 'public', statement: stmt, stateRoot: root, signer })

    await expect(
      host.publishCheckpoint(genesis.logId, { domain: 'public', height: stmt.height, stateRoot: root, claim: claimBy(outsider) }),
    ).rejects.toThrow(/UNAUTHORIZED/u)
    await expect(
      host.publishCheckpoint(genesis.logId, { domain: 'public', height: stmt.height, stateRoot: 'f'.repeat(64), claim: claimBy(writer) }),
    ).rejects.toThrow(/MISMATCH/u)
    const cp = await host.publishCheckpoint(genesis.logId, { domain: 'public', height: stmt.height, stateRoot: root, claim: claimBy(writer) })
    expect(cp.claim.signer).toEqual(writer.publicKey)
  })
})
