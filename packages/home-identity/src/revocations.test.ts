/**
 * Refusal-first adversarial tests for `RevocationInbox`, parallel multi-channel `fanOutRevocation`,
 * and anti-timing-correlation batch helpers (U-2e / U-6).
 */
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { memberChanging } from '@chronolog/crypto'
import { afterEach, describe, expect, it } from 'vitest'
import {
  AUDIENCE_CURRENT_MEMBER,
  appendAgentRekey,
  computeJitteredRevocationDelayMs,
  createCoverRotationInput,
  createDeviceIdentity,
  createSignInChallenge,
  DEFAULT_FACET_POWERS,
  deriveFacetDeviceKey,
  fanOutRevocation,
  GUEST,
  HomeIdentity,
  linkPowerIdHex,
  nextBatchBoundaryMs,
  RevocationInbox,
  rollSubjectCommitment,
  signAgentPowerLink,
  signAgentRekey,
  signAgentSignIn,
  signPowerRevocation,
  signZkPseudonymSignIn,
  verifySignInWithHome,
  type Power,
  type RevocationEnvelope,
  type RevocationEvent,
  type RevocationFanOutChannel,
  type StandingAgentChain,
  type VouchedStandingParent,
} from './index.js'
import { TestRollLog } from './roll-test.fixture.js'

const HOUR = 3_600_000
const DAY = 24 * HOUR
const RP = 'https://namlu.test'
const PLACE = 'space/revocations'
const salt = (n: number): Uint8Array => new Uint8Array(32).fill(n)
const lend = (may: readonly string[], at = '/', more: Partial<Omit<Power, 'who' | 'may' | 'at'>> = {}): Power => ({
  who: GUEST,
  may: [...may].sort(),
  at,
  from: 'me',
  ...more,
})

const openRolls: TestRollLog[] = []
afterEach(() => {
  for (const r of openRolls.splice(0)) r.release()
})

describe('RevocationInbox, parallel fanOutRevocation, and U-6 batch helpers', () => {
  it('refuses unauthenticated/stranger/sibling revocation spoofing while honoring out-of-order authorized revocations', async () => {
    const now = Date.now()
    const roll = TestRollLog.create('rev-spoof', { atMs: now })
    openRolls.push(roll)

    const vouchIssuer = createDeviceIdentity('VouchServer')
    const agentA = createDeviceIdentity('AgentA')
    const agentB = createDeviceIdentity('AgentB')
    const stranger = createDeviceIdentity('EveStranger')

    const parent: VouchedStandingParent = {
      kind: 'vouched',
      issuerPublicKeyHex: bytesToHex(vouchIssuer.homeSigning.publicKey),
      accountId: 'acct-alice',
      issuedAtMs: now - HOUR,
    }
    const linkA = signAgentPowerLink({
      issuerKey: vouchIssuer.homeSigning,
      parent,
      agentPublicKey: agentA.homeSigning.publicKey,
      label: 'Agent A',
      powers: [lend(['write'], PLACE)],
      issuedAtMs: now,
    })
    const powerIdA = linkPowerIdHex(linkA, parent)
    const chainA: StandingAgentChain = { version: 1, parent, links: [linkA] }

    const inbox = new RevocationInbox({ trustedVouchIssuers: [vouchIssuer.homeSigning.keyIdHex] })

    // Attack 1: Forged signature rejected immediately at ingest
    const legitFromStranger = signPowerRevocation({
      issuerKey: stranger.homeSigning,
      targetKind: 'power',
      targetIdHex: powerIdA,
      revokedAtMs: now,
    })
    const tamperedSig = { ...legitFromStranger, signatureHex: '00'.repeat(legitFromStranger.signatureHex.length / 2) }
    expect(inbox.ingestSignedRevocation(tamperedSig).ok).toBe(false)

    // Attack 2: Validly signed revocation from stranger AND from sibling agentB ingested BEFORE chain is verified
    expect(inbox.ingestSignedRevocation(legitFromStranger).ok).toBe(true)
    const siblingSpoof = signPowerRevocation({
      issuerKey: agentB.homeSigning,
      targetKind: 'key',
      targetIdHex: agentA.homeSigning.keyIdHex,
      revokedAtMs: now,
    })
    expect(inbox.ingestSignedRevocation(siblingSpoof).ok).toBe(true)

    // Neither stranger nor sibling is in `endedBy` -> Agent A MUST STILL VERIFY!
    const ch = createSignInChallenge({
      rp: RP,
      place: PLACE,
      rollAnchor: roll.anchor(),
      maxAgentDelegationMs: null,
      nowMs: now,
    })
    const beforeAuthRev = await verifySignInWithHome(
      ch,
      signAgentSignIn({ challenge: ch, chain: chainA, agentKey: agentA.homeSigning }),
      {
        nowMs: now,
        expectedRp: RP,
        trustedVouchIssuers: [vouchIssuer.homeSigning.keyIdHex],
        isRevoked: q => inbox.isRevoked(q),
      },
    )
    expect(beforeAuthRev.ok).toBe(true)

    // Immediate authorization rejection when `endedBy` is supplied to `ingestSignedRevocation`
    expect(inbox.ingestSignedRevocation(siblingSpoof, { endedBy: [agentA.homeSigning.keyIdHex] })).toEqual({
      ok: false,
      reason: 'unauthorized_revocation_issuer',
    })

    // Legitimate self-revocation (or ancestor vouch issuer revocation) fires 0ms callback and blocks immediately!
    const events: RevocationEvent[] = []
    const unsub = inbox.onRevocation(e => events.push(e))
    const selfRev = signPowerRevocation({
      issuerKey: agentA.homeSigning,
      targetKind: 'power',
      targetIdHex: powerIdA,
      revokedAtMs: now + 10,
    })
    expect(inbox.ingestSignedRevocation(selfRev).ok).toBe(true)
    expect(events).toHaveLength(1)
    expect(events[0]?.kind).toBe('signed_power')
    unsub()

    const afterAuthRev = await verifySignInWithHome(
      ch,
      signAgentSignIn({ challenge: ch, chain: chainA, agentKey: agentA.homeSigning }),
      {
        nowMs: now + 20,
        expectedRp: RP,
        trustedVouchIssuers: [vouchIssuer.homeSigning.keyIdHex],
        isRevoked: q => inbox.isRevoked(q),
      },
    )
    expect(afterAuthRev).toEqual({ ok: false, reason: 'agent_revoked' })

    // Export & restore preserves revocation state
    const restored = RevocationInbox.fromState(inbox.exportState(), { trustedVouchIssuers: [vouchIssuer.homeSigning.keyIdHex] })
    const afterRestore = await verifySignInWithHome(
      ch,
      signAgentSignIn({ challenge: ch, chain: chainA, agentKey: agentA.homeSigning }),
      {
        nowMs: now + 20,
        expectedRp: RP,
        trustedVouchIssuers: [vouchIssuer.homeSigning.keyIdHex],
        isRevoked: q => restored.isRevoked(q),
      },
    )
    expect(afterRestore).toEqual({ ok: false, reason: 'agent_revoked' })
  })

  it('detects SignedAgentRekey forks and blocks retired-key reuse and made_by cutoffs', async () => {
    const now = Date.now()
    const roll = TestRollLog.create('rev-rekey', { atMs: now })
    openRolls.push(roll)

    const vouch = createDeviceIdentity('Vouch')
    const key0 = createDeviceIdentity('AgentKey0')
    const key1a = createDeviceIdentity('AgentKey1A')
    const key1b = createDeviceIdentity('AgentKey1B')

    const parent: VouchedStandingParent = {
      kind: 'vouched',
      issuerPublicKeyHex: bytesToHex(vouch.homeSigning.publicKey),
      accountId: 'acct-rekey',
      issuedAtMs: now - HOUR,
    }
    const link0 = signAgentPowerLink({
      issuerKey: vouch.homeSigning,
      parent,
      agentPublicKey: key0.homeSigning.publicKey,
      label: 'Rekey Agent',
      powers: [lend(['write'], PLACE)],
      issuedAtMs: now,
    })
    const baseChain: StandingAgentChain = { version: 1, parent, links: [link0] }

    const rekeyA = signAgentRekey({
      agentAccountId: link0.agentAccountId,
      fromKey: key0.homeSigning,
      toKey: key1a.homeSigning,
      keeps: [],
      rotatedAtMs: now + 1000,
    })
    const rekeyB = signAgentRekey({
      agentAccountId: link0.agentAccountId,
      fromKey: key0.homeSigning,
      toKey: key1b.homeSigning,
      keeps: [],
      rotatedAtMs: now + 1000,
    })

    const inbox = new RevocationInbox()
    const events: RevocationEvent[] = []
    inbox.onRevocation(e => events.push(e))

    const chainA = appendAgentRekey(baseChain, rekeyA)
    const chainB = appendAgentRekey(baseChain, rekeyB)
    const ch = createSignInChallenge({ rp: RP, place: PLACE, rollAnchor: roll.anchor(), maxAgentDelegationMs: null, nowMs: now + 2000 })
    const opts = { nowMs: now + 2000, expectedRp: RP, trustedVouchIssuers: [vouch.homeSigning.keyIdHex], isRevoked: (q: Parameters<RevocationInbox['isRevoked']>[0]) => inbox.isRevoked(q) }

    // First rekey branch succeeds and pins `key0 -> key1a`
    expect((await verifySignInWithHome(ch, signAgentSignIn({ challenge: ch, chain: chainA, agentKey: key1a.homeSigning }), opts)).ok).toBe(true)

    // Reusing retired `key0` directly MUST be refused!
    expect(await verifySignInWithHome(ch, signAgentSignIn({ challenge: ch, chain: baseChain, agentKey: key0.homeSigning }), opts)).toEqual({
      ok: false,
      reason: 'agent_revoked',
    })

    // Conflicting rekey fork `key0 -> key1b` MUST be caught and freeze BOTH branches!
    expect(await verifySignInWithHome(ch, signAgentSignIn({ challenge: ch, chain: chainB, agentKey: key1b.homeSigning }), opts)).toEqual({
      ok: false,
      reason: 'agent_revoked',
    })
    expect(events.some(e => e.kind === 'rekey_fork')).toBe(true)
    expect(await verifySignInWithHome(ch, signAgentSignIn({ challenge: ch, chain: chainA, agentKey: key1a.homeSigning }), opts)).toEqual({
      ok: false,
      reason: 'agent_revoked',
    })

    // `revokeMadeBy` mass-revokes links issued at or before cutoffMs
    const inbox2 = new RevocationInbox()
    inbox2.revokeMadeBy('acct-rekey', now)
    expect(await verifySignInWithHome(
      ch,
      signAgentSignIn({ challenge: ch, chain: baseChain, agentKey: key0.homeSigning }),
      { ...opts, isRevoked: q => inbox2.isRevoked(q) },
    )).toEqual({ ok: false, reason: 'agent_revoked' })
  })

  it('verifies ZkDeviceRevocationProof under post-batch LogRollHead and fans out in parallel despite a down/censoring log service', async () => {
    const now = Date.now()
    const season = '2027-W02'
    const seasonEndMs = now + 21 * DAY
    const roll = TestRollLog.create('rev-zk-fanout', { atMs: now })
    openRolls.push(roll)

    const laptop = createDeviceIdentity('Laptop')
    const phone = createDeviceIdentity('StolenPhone')
    const bob = createDeviceIdentity('Bob')

    const alice = HomeIdentity.create({
      homeLogId: 'home-alice-rev',
      accountId: 'acct-alice-rev',
      rollLogId: roll.rollLogId,
      seat: 0,
      handle: 'alice',
      primaryDevice: laptop,
      atMs: now,
    })
    const bobInit = HomeIdentity.create({
      homeLogId: 'home-bob-rev',
      accountId: 'acct-bob-rev',
      rollLogId: roll.rollLogId,
      seat: 1,
      handle: 'bob',
      primaryDevice: bob,
      atMs: now,
    })

    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(alice.home.accountId, salt(71)),
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 60 * DAY,
      atMs: now,
    })
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(bobInit.home.accountId, salt(72)),
      deviceKeyIdHex: bob.homeSigning.keyIdHex,
      changingDigest: bobInit.changingDigest,
      lastingDigest: bobInit.lastingDigest,
      paidUntilMs: now + 60 * DAY,
      atMs: now,
    })

    alice.home.addDevice(phone, false, now)
    const facet = alice.home.createZkPseudonymFacet({ facetId: 'civic', label: 'Civic', slot: 0, atMs: now })
    alice.home.grantDeviceFacet({ deviceId: laptop.deviceId, facetId: facet.facetId, role: 'prover', powers: DEFAULT_FACET_POWERS, atMs: now })
    alice.home.grantDeviceFacet({ deviceId: phone.deviceId, facetId: facet.facetId, role: 'delegated', powers: DEFAULT_FACET_POWERS, atMs: now })
    const phoneKey = deriveFacetDeviceKey(phone.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place: PLACE, season })

    const bundle0 = roll.exportPublicSeatsBundle({ throughMs: now })
    const phoneCred = await alice.home.mintZkFacetCredential({
      facetId: facet.facetId,
      targetDevice: { deviceId: phone.deviceId, facetKeyPair: phoneKey },
      place: PLACE,
      season,
      seasonEndMs,
      publicSeatsBundle: bundle0,
      rollAnchor: roll.anchor(),
      secrets: alice.secrets,
      validAtMs: now,
    })

    // Rotate Alice's `s_changing` alongside Bob's cover rotation in one committed batch!
    // Cover rotations use `kind: 'changing'` with `removeDeviceKeyIdHex: null` (indistinguishable from real rotations).
    const newAliceChanging = globalThis.crypto.getRandomValues(new Uint8Array(32))
    const coverBob = createCoverRotationInput({ seat: 1, rotationNonce: 1 })
    roll.queueRotation({ seat: 0, kind: 'changing', newChangingDigest: memberChanging(newAliceChanging), removeDeviceKeyIdHex: phone.homeSigning.keyIdHex })
    roll.queueRotation({ seat: 1, kind: coverBob.input.kind, newChangingDigest: coverBob.newChangingDigest })
    const batchEpoch = roll.commitBatch(now + 60_000)
    expect(batchEpoch).toBe(1)

    const bundle1 = roll.exportPublicSeatsBundle({ throughMs: now + 60_000 })
    const zkRev = await alice.home.createZkDeviceRevocation({
      facetId: facet.facetId,
      place: PLACE,
      seasonEndMs,
      targetDeviceKeyIdHex: phoneKey.keyIdHex,
      publicSeatsBundle: bundle1,
      rollAnchor: roll.anchor(),
      rotatedSecrets: { seat: 0, changingSecret: newAliceChanging, lastingSecret: alice.secrets.lastingSecret },
      validAtMs: now + 60_000,
    })

    // Refusal test: forged proof bytes rejected BEFORE any channel is touched!
    const touched: string[] = []
    const forgedEnvelope: RevocationEnvelope = {
      kind: 'zk_device',
      revocation: { ...zkRev, proofHex: '00'.repeat(64) },
    }
    const forgedRes = await fanOutRevocation(
      forgedEnvelope,
      [{ name: 'direct', kind: 'direct', send: async () => { touched.push('direct') } }],
      { verifyZk: { rollAnchor: roll.anchor(), place: PLACE, nowMs: now + 60_000 } },
    )
    expect(forgedRes.ok).toBe(false)
    expect(touched).toEqual([])

    // Parallel fan-out: log service throws/censors, peer & direct HTTP channels succeed and populate verifier's inbox!
    const verifierInbox = new RevocationInbox()
    const channels: RevocationFanOutChannel[] = [
      { name: 'censoring-log-service', kind: 'log', send: async () => { throw new Error('503 censoring log down') } },
      { name: 'peer-gossip', kind: 'peer', send: async () => { touched.push('peer') } },
      {
        name: 'direct-rp',
        kind: 'direct',
        send: async env => {
          touched.push('direct')
          if (env.kind === 'zk_device') {
            const res = await verifierInbox.ingestZkRevocation(env.revocation, {
              rollAnchor: roll.anchor(),
              place: PLACE,
              minRollBatchEpoch: 1,
              nowMs: now + 60_000,
            })
            expect(res).toEqual({ ok: true, rollBatchEpoch: 1 })
          }
        },
      },
    ]

    const fanRes = await fanOutRevocation(
      { kind: 'zk_device', revocation: zkRev },
      channels,
      { verifyZk: { rollAnchor: roll.anchor(), place: PLACE, minRollBatchEpoch: 1, nowMs: now + 60_000 } },
    )
    expect(fanRes.ok).toBe(true)
    expect(fanRes.delivered.map(d => d.name).sort()).toEqual(['direct-rp', 'peer-gossip'])
    expect(fanRes.failed.map(f => f.name)).toEqual(['censoring-log-service'])

    // Stolen phone is immediately blocked by the verifier's RevocationInbox!
    const ch = createSignInChallenge({ rp: RP, place: PLACE, audience: AUDIENCE_CURRENT_MEMBER, rollAnchor: roll.anchor(), nowMs: now + 60_000 })
    const blocked = await verifySignInWithHome(
      ch,
      signZkPseudonymSignIn({ challenge: ch, credential: phoneCred, deviceFacetKey: phoneKey }),
      { nowMs: now + 60_000, expectedRp: RP, isRevoked: q => verifierInbox.isRevoked(q) },
    )
    expect(blocked).toEqual({ ok: false, reason: 'facet_device_revoked' })
  }, 30_000)

  it('computes aligned batch boundaries and bounded CSPRNG jitter delays', () => {
    const cadence = 6 * HOUR
    expect(nextBatchBoundaryMs(0, cadence)).toBe(cadence)
    expect(nextBatchBoundaryMs(cadence - 1, cadence)).toBe(cadence)
    expect(nextBatchBoundaryMs(cadence, cadence)).toBe(2 * cadence)

    const now = 1_770_000_000_000
    const nextBatch = nextBatchBoundaryMs(now, cadence)
    for (let i = 0; i < 32; i++) {
      const delay = computeJitteredRevocationDelayMs(now, nextBatch, { minDelayMs: 5_000, maxDelayMs: 60_000 })
      expect(delay).toBeGreaterThanOrEqual(5_000)
      expect(delay).toBeLessThanOrEqual(60_000)
    }
    expect(computeJitteredRevocationDelayMs(nextBatch + 1000, nextBatch, { maxDelayMs: 10_000 })).toBeLessThanOrEqual(10_000)
    // When `maxDelayMs` is omitted near/past the boundary, delay MUST NOT collapse below `minDelayMs`!
    const pastDelay = computeJitteredRevocationDelayMs(nextBatch + 1000, nextBatch, { minDelayMs: 5_000 })
    expect(pastDelay).toBeGreaterThanOrEqual(5_000)

    // Cover rotations MUST emit `kind: 'changing'` with `removeDeviceKeyIdHex: null` and `newLastingDigestHex: null`
    // so they are bit-for-bit indistinguishable from real changing rotations on the public Roll!
    const cover = createCoverRotationInput({ seat: 3, rotationNonce: 7 })
    expect(cover.command).toBe('queue_rotation')
    expect(cover.input.kind).toBe('changing')
    expect(cover.input.newLastingDigestHex).toBeNull()
    expect(cover.input.removeDeviceKeyIdHex).toBeNull()
    expect(cover.input.seat).toBe(3)
    expect(cover.input.rotationNonce).toBe(7)
    expect(cover.input.newChangingDigestHex).toBe(bytesToHex(memberChanging(cover.newChangingSecret)))
  })

  it('defeats stranger spam bucket-exhaustion DoS and unauthenticated 0ms teardown, and validates malformed fanOut/fromState inputs', async () => {
    const now = Date.now()
    const roll = TestRollLog.create('rev-dos', { atMs: now })
    openRolls.push(roll)

    const vouch = createDeviceIdentity('VouchServer')
    const agent = createDeviceIdentity('TargetAgent')
    const parent: VouchedStandingParent = {
      kind: 'vouched',
      issuerPublicKeyHex: bytesToHex(vouch.homeSigning.publicKey),
      accountId: 'acct-victim',
      issuedAtMs: now - HOUR,
    }
    const link = signAgentPowerLink({
      issuerKey: vouch.homeSigning,
      parent,
      agentPublicKey: agent.homeSigning.publicKey,
      label: 'Target',
      powers: [lend(['write'], PLACE)],
      issuedAtMs: now,
    })
    const powerId = linkPowerIdHex(link, parent)
    const chain: StandingAgentChain = { version: 1, parent, links: [link] }

    const inbox = new RevocationInbox({ trustedVouchIssuers: [vouch.homeSigning.keyIdHex] })
    const events: RevocationEvent[] = []
    inbox.onRevocation(e => events.push(e))

    // Attack 1: 70 distinct throwaway strangers spam validly-signed revocations for `powerId` and `agent.homeSigning.keyIdHex`!
    // MUST NOT fire `onRevocation` session teardown AND MUST NOT block/evict the legitimate revocation!
    for (let i = 0; i < 70; i++) {
      const spammer = createDeviceIdentity(`Spammer-${i}`)
      expect(inbox.ingestSignedRevocation(signPowerRevocation({
        issuerKey: spammer.homeSigning,
        targetKind: 'power',
        targetIdHex: powerId,
        revokedAtMs: now + i,
      })).ok).toBe(true)
      expect(inbox.ingestSignedRevocation(signPowerRevocation({
        issuerKey: spammer.homeSigning,
        targetKind: 'key',
        targetIdHex: agent.homeSigning.keyIdHex,
        revokedAtMs: now + i,
      })).ok).toBe(true)
    }
    expect(events).toEqual([])

    const ch = createSignInChallenge({ rp: RP, place: PLACE, rollAnchor: roll.anchor(), maxAgentDelegationMs: null, nowMs: now + 100 })
    const opts = {
      nowMs: now + 100,
      expectedRp: RP,
      trustedVouchIssuers: [vouch.homeSigning.keyIdHex],
      isRevoked: (q: Parameters<RevocationInbox['isRevoked']>[0]) => inbox.isRevoked(q),
    }
    expect((await verifySignInWithHome(ch, signAgentSignIn({ challenge: ch, chain, agentKey: agent.homeSigning }), opts)).ok).toBe(true)

    // Legitimate revocation from trusted vouch issuer (and self-revocation) MUST STILL SUCCEED despite 70 spammers!
    expect(inbox.ingestSignedRevocation(signPowerRevocation({
      issuerKey: vouch.homeSigning,
      targetKind: 'power',
      targetIdHex: powerId,
      revokedAtMs: now + 101,
    })).ok).toBe(true)
    expect(events).toHaveLength(1)
    expect(await verifySignInWithHome(ch, signAgentSignIn({ challenge: ch, chain, agentKey: agent.homeSigning }), opts)).toEqual({
      ok: false,
      reason: 'agent_revoked',
    })

    // Attack 2: Malformed `zk_device` envelope rejected by `fanOutRevocation` even without `verifyZk` options!
    const touched: string[] = []
    const badZkRes = await fanOutRevocation(
      {
        kind: 'zk_device',
        revocation: {
          version: 2,
          rollHead: 'not-an-object',
          place: 'not a valid place!',
          markHex: 'aa'.repeat(32),
          targetDeviceKeyIdHex: 'bb'.repeat(32),
          proofHex: 'not-hex!',
        } as unknown as Extract<RevocationEnvelope, { kind: 'zk_device' }>['revocation'],
      },
      [{ name: 'direct', kind: 'direct', send: async () => { touched.push('direct') } }],
    )
    expect(badZkRes.ok).toBe(false)
    expect(touched).toEqual([])

    // Attack 3: Malformed `RevocationInbox.fromState` rejected!
    expect(() => RevocationInbox.fromState({
      version: 1,
      signedKeys: { 'not-64-hex': [] },
      signedPowers: {},
      zkRevokedDevices: [],
      rekeys: {},
      madeByCutoffs: {},
    })).toThrow(/REVOCATION_INBOX/)
  })
})
