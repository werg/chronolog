import { describe, expect, it } from 'vitest'
import { hexToBytes } from '@chronolog/canonical'
import { memberChanging } from '@chronolog/crypto'
import {
  AUDIENCE_CURRENT_MEMBER,
  bytesToHex,
  createDeviceIdentity,
  createSignInChallenge,
  DEFAULT_FACET_POWERS,
  deriveFacetDeviceKey,
  exportHomeVaultState,
  GUEST,
  HomeIdentity,
  importHomeVaultState,
  linkPowerIdHex,
  MembershipRoll,
  openZkSeatWitnessFromPublicSeats,
  rollHandleCommitment,
  rollSubjectCommitment,
  rotateVaultChangingSecret,
  rotateVaultLastingSecret,
  signAgentPowerLink,
  signAgentSignIn,
  signNamedSignIn,
  signZkPseudonymSignIn,
  verifyRollLog,
  verifySignInWithHome,
  verifyZkDeviceRevocation,
  type DeclaredWords,
  type Power,
  type RevocationQuery,
  type StandingAgentChain,
  type ZkPseudonymStandingParent,
} from './index.js'

const HOUR = 3_600_000
const DAY = 24 * HOUR
const RP = 'https://namlu.test'

const salt = (n: number): Uint8Array => new Uint8Array(32).fill(n)
const give = (may: readonly string[], at: string, more: Partial<Omit<Power, 'who' | 'may' | 'at'>> = {}): Power => ({
  who: GUEST,
  may: [...may].sort(),
  at,
  ...more,
})
const lend = (may: readonly string[], at: string, more: Partial<Omit<Power, 'who' | 'may' | 'at'>> = {}): Power => ({
  who: GUEST,
  may: [...may].sort(),
  at,
  from: 'me',
  ...more,
})

const SPACE_WORDS: DeclaredWords = {
  'space.select': { label: 'Select' },
  'space.insert': { label: 'Insert' },
  'space.share': { label: 'Share' },
  'cas.read': { label: 'Read CAS' },
}

describe('Chronolog Home Faceted Identity, Keyless ZK Pseudonyms & Sign in with Home', () => {
  it('supports Named Sign in with Home, membership fee expiry, and device removal', async () => {
    const now = Date.now()
    const roll = MembershipRoll.create('roll-namlu-test')
    const laptop = createDeviceIdentity('Laptop')
    const phone = createDeviceIdentity('Phone')

    const { home, changingDigest, lastingDigest } = HomeIdentity.create({
      homeLogId: 'home-alice',
      accountId: '11111111-1111-4111-8111-111111111111',
      rollLogId: roll.rollLogId,
      seat: 0,
      handle: 'alice',
      primaryDevice: laptop,
      atMs: now,
    })

    const aliceSubjectSalt = salt(1)
    const aliceHandleSalt = salt(2)

    // Admit verified human with active 30-day membership (and Roll-attested handle commitment — zero PII on Roll!)
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(home.accountId, aliceSubjectSalt),
      handleCommitment: rollHandleCommitment(home.handle!, aliceHandleSalt),
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest,
      lastingDigest,
      paidUntilMs: now + 30 * DAY,
      standing: true,
      atMs: now,
    })

    // Add second device once in Home + Roll
    home.addDevice(phone, true, now)
    roll.addDevice(0, phone.homeSigning.keyIdHex, now)

    const challenge = createSignInChallenge({
      rp: RP,
      place: 'space/stays-main',
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })

    const binding = { accountId: home.accountId, subjectSalt: aliceSubjectSalt, handle: home.handle, handleSalt: aliceHandleSalt }
    const opened = roll.openNamedRight(0, laptop.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, binding)
    expect(opened).not.toBeNull()

    const assertion = signNamedSignIn({
      challenge,
      accountId: home.accountId,
      handle: home.handle,
      rollPoint: opened!.point,
      seatProof: opened!.shown,
      deviceKey: laptop.homeSigning,
      powers: DEFAULT_FACET_POWERS,
    })

    const verified = await verifySignInWithHome(challenge, assertion, { nowMs: now, expectedRp: RP })
    expect(verified.ok).toBe(true)
    if (verified.ok) {
      expect(verified.identity.rp).toBe(RP)
      expect(verified.identity.authMode).toBe('named')
      expect(verified.identity.subjectId).toBe(home.accountId)
      expect(verified.identity.handle).toBe('alice')
      expect(verified.identity.seat).toBe(0)
      expect(verified.identity.rights.can('write', 'space/stays-main', now)).toBe(true)
    }

    // After membership fee expires (31 days later), the exact same proof is rejected!
    const futureChallenge = createSignInChallenge({
      rp: RP,
      place: 'space/stays-main',
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now + 31 * DAY,
    })
    const expiredAssertion = signNamedSignIn({
      challenge: futureChallenge,
      accountId: home.accountId,
      handle: home.handle,
      rollPoint: opened!.point,
      seatProof: opened!.shown,
      deviceKey: laptop.homeSigning,
      powers: DEFAULT_FACET_POWERS,
    })
    const expired = await verifySignInWithHome(futureChallenge, expiredAssertion, { nowMs: now + 31 * DAY, expectedRp: RP })
    expect(expired.ok).toBe(false)

    // Renewing membership fee extends current_member cohort and succeeds immediately!
    roll.renewMembership(0, now + 60 * DAY, now + 31 * DAY)
    const renewedOpened = roll.openNamedRight(0, laptop.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, binding)!
    const renewedAssertion = signNamedSignIn({
      challenge: futureChallenge,
      accountId: home.accountId,
      handle: home.handle,
      rollPoint: renewedOpened.point,
      seatProof: renewedOpened.shown,
      deviceKey: laptop.homeSigning,
      powers: DEFAULT_FACET_POWERS,
    })
    const renewedVerified = await verifySignInWithHome(futureChallenge, renewedAssertion, { nowMs: now + 31 * DAY, expectedRp: RP })
    expect(renewedVerified.ok).toBe(true)

    roll.release()
  })

  it('proves keyless ZK pseudonyms, multi-device joint control, per-device powers, instant revocation, and standing facet agents', async () => {
    const now = Date.now()
    const season = '2026-W52'
    const seasonEndMs = now + 28 * DAY
    const placeA = 'space/neighborhood'
    const placeB = 'space/research'

    const roll = MembershipRoll.create('roll-namlu-zk')
    const laptop = createDeviceIdentity('Laptop')
    const phone = createDeviceIdentity('Phone')
    const bobDevice = createDeviceIdentity('BobLaptop')

    // Admit Alice (seat 0) and Bob (seat 1) so the roll has multiple seats
    const aliceInit = HomeIdentity.create({
      homeLogId: 'home-alice',
      accountId: '22222222-2222-4222-8222-222222222222',
      rollLogId: roll.rollLogId,
      seat: 0,
      handle: 'alice',
      primaryDevice: laptop,
      atMs: now,
    })
    const bobInit = HomeIdentity.create({
      homeLogId: 'home-bob',
      accountId: '33333333-3333-4333-8333-333333333333',
      rollLogId: roll.rollLogId,
      seat: 1,
      handle: 'bob',
      primaryDevice: bobDevice,
      atMs: now,
    })

    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(aliceInit.home.accountId, salt(10)),
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: aliceInit.changingDigest,
      lastingDigest: aliceInit.lastingDigest,
      paidUntilMs: now + 60 * DAY,
      standing: true,
      atMs: now,
    })
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(bobInit.home.accountId, salt(11)),
      deviceKeyIdHex: bobDevice.homeSigning.keyIdHex,
      changingDigest: bobInit.changingDigest,
      lastingDigest: bobInit.lastingDigest,
      paidUntilMs: now + 60 * DAY,
      atMs: now,
    })

    const home = aliceInit.home
    home.addDevice(phone, false, now)

    // Create two keyless ZK pseudonym facets in Home:
    //   - `neighborhood`: jointly controlled by Laptop (prover, full powers) + Phone (delegated, narrowed powers, NO s_lasting!)
    //   - `whistleblower`: controlled ONLY by Laptop (Phone is NOT granted!)
    const fNeighborhood = home.createZkPseudonymFacet({ facetId: 'neighborhood', label: 'Oak Street Neighbor', slot: 0, atMs: now })
    const fWhistle = home.createZkPseudonymFacet({ facetId: 'whistleblower', label: 'Civic Audit', slot: 0, atMs: now })

    const laptopPowers = [give(['space.select', 'space.insert', 'space.share', 'cas.read'], placeA)]
    const phonePowers = [give(['space.select', 'space.insert', 'cas.read'], placeA, { lends: 0 })]

    home.grantDeviceFacet({ deviceId: laptop.deviceId, facetId: fNeighborhood.facetId, role: 'prover', powers: laptopPowers, atMs: now })
    home.grantDeviceFacet({ deviceId: phone.deviceId, facetId: fNeighborhood.facetId, role: 'delegated', powers: phonePowers, atMs: now })
    home.grantDeviceFacet({ deviceId: laptop.deviceId, facetId: fWhistle.facetId, role: 'prover', powers: DEFAULT_FACET_POWERS, atMs: now })

    // Derive per-facet device signing keys — completely unlinkable across devices, facets, and places!
    const laptopKeyA = deriveFacetDeviceKey(laptop.masterSeed, { facetSalt: hexToBytes(fNeighborhood.saltHex), place: placeA, season })
    const phoneKeyA = deriveFacetDeviceKey(phone.masterSeed, { facetSalt: hexToBytes(fNeighborhood.saltHex), place: placeA, season })
    const laptopKeyB = deriveFacetDeviceKey(laptop.masterSeed, { facetSalt: hexToBytes(fWhistle.saltHex), place: placeB, season })

    expect(laptopKeyA.keyIdHex).not.toBe(phoneKeyA.keyIdHex)
    expect(laptopKeyA.keyIdHex).not.toBe(laptopKeyB.keyIdHex)
    expect(laptopKeyA.keyIdHex).not.toBe(laptop.homeSigning.keyIdHex)

    const witness = roll.openZkSeatWitness(0)

    // 1. Laptop proves itself directly for `neighborhood` in placeA
    const laptopCredA = await home.mintZkFacetCredential({
      facetId: fNeighborhood.facetId,
      targetDevice: { deviceId: laptop.deviceId, facetKeyPair: laptopKeyA },
      place: placeA,
      season,
      seasonEndMs,
      rollPoint: witness.point,
      unnamed: witness.unnamed,
      listWitness: witness.listWitness,
      secrets: aliceInit.secrets,
      validAtMs: now,
    })

    // 2. Laptop seals a seasonal ZK delegation package for Phone (Phone NEVER sees s_lasting!)
    await home.sealDelegationForDevice({
      facetId: fNeighborhood.facetId,
      targetDeviceId: phone.deviceId,
      targetDeviceFacetKey: phoneKeyA,
      place: placeA,
      season,
      seasonEndMs,
      rollPoint: witness.point,
      unnamed: witness.unnamed,
      listWitness: witness.listWitness,
      secrets: aliceInit.secrets,
      validAtMs: now,
    })

    // Phone unwraps its delegation for `neighborhood` (and has NO access to `whistleblower`!)
    const phoneOpened = await home.openDelegatedFacet(phone, fNeighborhood.facetId, placeA, season)
    expect(phoneOpened).not.toBeNull()
    expect(await home.openDelegatedFacet(phone, fWhistle.facetId, placeB, season)).toBeNull()

    // Both Laptop AND Phone sign into placeA!
    const revokedDevices = new Set<string>()
    const barredMarks = new Set<string>()
    const verifyOpts = {
      nowMs: now,
      expectedRp: RP,
      declaredWords: SPACE_WORDS,
      isRevoked: (q: RevocationQuery) => q.targetKind === 'key' && revokedDevices.has(`${q.markHex}:${q.targetIdHex}`),
      isMarkBarred: (place: string, mark: string) => barredMarks.has(`${place}:${mark}`),
    }

    const challengeA = createSignInChallenge({
      rp: RP,
      place: placeA,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      maxPseudonymsPerHuman: 1,
      nowMs: now,
    })

    const laptopVerified = await verifySignInWithHome(
      challengeA,
      signZkPseudonymSignIn({ challenge: challengeA, credential: laptopCredA, deviceFacetKey: laptopKeyA, displayLabel: 'Oak Street' }),
      verifyOpts,
    )
    const phoneVerified = await verifySignInWithHome(
      challengeA,
      signZkPseudonymSignIn({ challenge: challengeA, credential: phoneOpened!.bundle.credential, deviceFacetKey: phoneOpened!.facetKeyPair, displayLabel: 'Oak Street' }),
      verifyOpts,
    )

    expect(laptopVerified.ok).toBe(true)
    expect(phoneVerified.ok).toBe(true)
    if (!laptopVerified.ok || !phoneVerified.ok) throw new Error('expected both devices to verify')

    // JOINT CONTROL: Both devices present the EXACT SAME keyless ZK pseudonym UUID & mark,
    // with ZERO link to Alice's real accountId, different device keys, and per-device powers!
    expect(laptopVerified.identity.authMode).toBe('zk_pseudonym')
    expect(laptopVerified.identity.subjectId).toBe(phoneVerified.identity.subjectId)
    expect(laptopVerified.identity.markHex).toBe(phoneVerified.identity.markHex)
    expect(laptopVerified.identity.subjectId).not.toBe(home.accountId)
    expect(laptopVerified.identity.seat).toBeNull()
    expect(laptopVerified.identity.deviceKeyIdHex).not.toBe(phoneVerified.identity.deviceKeyIdHex)
    expect(laptopVerified.identity.rights.can('space.share', placeA, now)).toBe(true)
    expect(phoneVerified.identity.rights.can('space.share', placeA, now)).toBe(false)
    expect(phoneVerified.identity.rights.can('space.insert', placeA, now)).toBe(true)

    // UNLINKABILITY: Place B produces a completely different mark & pseudonymUuid
    const laptopCredB = await home.mintZkFacetCredential({
      facetId: fWhistle.facetId,
      targetDevice: { deviceId: laptop.deviceId, facetKeyPair: laptopKeyB },
      place: placeB,
      season,
      seasonEndMs,
      rollPoint: witness.point,
      unnamed: witness.unnamed,
      listWitness: witness.listWitness,
      secrets: aliceInit.secrets,
      validAtMs: now,
    })
    expect(laptopCredB.markHex).not.toBe(laptopCredA.markHex)
    expect(laptopCredB.pseudonymUuid).not.toBe(laptopCredA.pseudonymUuid)

    // 3. STANDING FACET-SCOPED AGENT + HELPER CHAIN under ZK Pseudonym M (human offline; never knows Alice's account!)
    const agentDev = createDeviceIdentity('CodingAgent')
    const helperDev = createDeviceIdentity('SubHelper')
    const zkParent: ZkPseudonymStandingParent = { kind: 'zk_pseudonym', credential: laptopCredA }
    const link0 = signAgentPowerLink({
      issuerKey: laptopKeyA,
      parent: zkParent,
      agentPublicKey: agentDev.homeSigning.publicKey,
      label: 'Scheduler Agent',
      powers: [lend(['space.select', 'space.insert'], placeA, { until: now + HOUR })],
      issuedAtMs: now,
    })
    const powerId0 = linkPowerIdHex(link0, zkParent)
    const link1 = signAgentPowerLink({
      issuerKey: agentDev.homeSigning,
      parent: { powerIdHex: powerId0 },
      agentPublicKey: helperDev.homeSigning.publicKey,
      label: 'Read-only Helper',
      powers: [lend(['space.select'], placeA, { until: now + HOUR })],
      issuedAtMs: now,
    })

    const helperChain: StandingAgentChain = { version: 1, parent: zkParent, links: [link0, link1] }
    const helperVerified = await verifySignInWithHome(
      challengeA,
      signAgentSignIn({ challenge: challengeA, chain: helperChain, agentKey: helperDev.homeSigning }),
      verifyOpts,
    )
    expect(helperVerified.ok).toBe(true)
    if (helperVerified.ok) {
      expect(helperVerified.identity.authMode).toBe('agent')
      expect(helperVerified.identity.actorKind).toBe('agent')
      expect(helperVerified.identity.responsibleId).toBe(laptopCredA.pseudonymUuid)
      expect(helperVerified.identity.responsibleAuthMode).toBe('zk_pseudonym')
      expect(helperVerified.identity.spawnDepth).toBe(1)
      expect(helperVerified.identity.rights.can('space.select', placeA, now)).toBe(true)
      expect(helperVerified.identity.rights.can('space.insert', placeA, now)).toBe(false)
    }

    // Attempting power escalation by helper fails via rights.wasm!
    const badLink1 = signAgentPowerLink({
      issuerKey: agentDev.homeSigning,
      parent: { powerIdHex: powerId0 },
      agentPublicKey: helperDev.homeSigning.publicKey,
      label: 'Escalating Helper',
      powers: [lend(['space.select', 'space.share'], placeA, { until: now + HOUR })], // space.share not held by link0!
      issuedAtMs: now,
    })
    const badHelper = await verifySignInWithHome(
      challengeA,
      signAgentSignIn({ challenge: challengeA, chain: { version: 1, parent: zkParent, links: [link0, badLink1] }, agentKey: helperDev.homeSigning }),
      verifyOpts,
    )
    expect(badHelper).toEqual({ ok: false, reason: 'agent_power_escalation' })

    // 4. INSTANT MID-SEASON PER-DEVICE REVOCATION when Phone is stolen!
    const newChangingSecret = globalThis.crypto.getRandomValues(new Uint8Array(32))
    roll.rotateChangingSecret(0, memberChanging(newChangingSecret), phone.homeSigning.keyIdHex, now + 60_000)
    home.revokeDevice(phone.deviceId, now + 60_000)
    const rotatedSecrets = { seat: 0, changingSecret: newChangingSecret, lastingSecret: aliceInit.secrets.lastingSecret }
    const newWitness = roll.openZkSeatWitness(0)

    const revocationProof = await home.createZkDeviceRevocation({
      facetId: fNeighborhood.facetId,
      place: placeA,
      seasonEndMs,
      targetDeviceKeyIdHex: phoneKeyA.keyIdHex,
      rollPoint: newWitness.point,
      unnamed: newWitness.unnamed,
      listWitness: newWitness.listWitness,
      rotatedSecrets,
      validAtMs: now + 60_000,
    })

    const revCheck = await verifyZkDeviceRevocation(revocationProof, {
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      place: placeA,
      minRollEpoch: newWitness.point.epoch,
    })
    expect(revCheck.ok).toBe(true)
    revokedDevices.add(`${revocationProof.markHex}:${revocationProof.targetDeviceKeyIdHex}`)

    // Phone is IMMEDIATELY blocked from pseudonym M, while Laptop continues uninterrupted!
    const phoneAfterRevoke = await verifySignInWithHome(
      challengeA,
      signZkPseudonymSignIn({ challenge: challengeA, credential: phoneOpened!.bundle.credential, deviceFacetKey: phoneOpened!.facetKeyPair }),
      verifyOpts,
    )
    expect(phoneAfterRevoke).toEqual({ ok: false, reason: 'facet_device_revoked' })

    const laptopAfterRevoke = await verifySignInWithHome(
      challengeA,
      signZkPseudonymSignIn({ challenge: challengeA, credential: laptopCredA, deviceFacetKey: laptopKeyA }),
      verifyOpts,
    )
    expect(laptopAfterRevoke.ok).toBe(true)

    // 5. PERMANENT MARK BAR: barring M blocks ALL devices of M even without knowing Alice's account!
    barredMarks.add(`${placeA}:${laptopCredA.markHex}`)
    const laptopAfterBar = await verifySignInWithHome(
      challengeA,
      signZkPseudonymSignIn({ challenge: challengeA, credential: laptopCredA, deviceFacetKey: laptopKeyA }),
      verifyOpts,
    )
    expect(laptopAfterBar).toEqual({ ok: false, reason: 'pseudonym_barred' })

    roll.release()
  }, 30_000)

  it('replays signed Roll log deterministically, builds zero-leak local witnesses from PublicSeatsBundle, and supports emergency s_lasting rotation', async () => {
    const now = Date.now()
    const season = '2026-W52'
    const seasonEndMs = now + 28 * DAY
    const place = 'space/zero-leak'

    const roll = MembershipRoll.create('roll-log-audit')
    const vaultDev = createDeviceIdentity('ColdVault')
    const dailyLaptop = createDeviceIdentity('DailyLaptop')
    const bobDev = createDeviceIdentity('BobVault')

    const alice = HomeIdentity.create({
      homeLogId: 'home-alice-vault',
      accountId: '44444444-4444-4444-8444-444444444444',
      rollLogId: roll.rollLogId,
      seat: 0,
      handle: 'alice',
      primaryDevice: vaultDev,
      atMs: now,
    })
    const bob = HomeIdentity.create({
      homeLogId: 'home-bob-vault',
      accountId: '55555555-5555-4555-8555-555555555555',
      rollLogId: roll.rollLogId,
      seat: 1,
      handle: 'bob',
      primaryDevice: bobDev,
      atMs: now,
    })

    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(alice.home.accountId, salt(20)),
      deviceKeyIdHex: vaultDev.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 60 * DAY,
      standing: true,
      atMs: now,
    })
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(bob.home.accountId, salt(21)),
      deviceKeyIdHex: bobDev.homeSigning.keyIdHex,
      changingDigest: bob.changingDigest,
      lastingDigest: bob.lastingDigest,
      paidUntilMs: now + 60 * DAY,
      standing: true,
      atMs: now + 1000,
    })

    // 1. Signed Roll Log audit + deterministic replay + tamper detection
    const logCheck = verifyRollLog(roll.log, roll.signerPublicKeyHex)
    expect(logCheck.ok).toBe(true)
    const replayed = MembershipRoll.fromLog(roll.log, { trustedSignerPublicKeyHex: roll.signerPublicKeyHex })
    expect(replayed.latestPoint.authorityRootHex).toBe(roll.latestPoint.authorityRootHex)
    expect(replayed.latestPoint.seatsRootHex).toBe(roll.latestPoint.seatsRootHex)
    replayed.release()

    // Tampering with a single entry breaks verification!
    const tampered = roll.log.map((e, idx) => (idx === 0 ? { ...e, epoch: 999 } : e))
    expect(verifyRollLog(tampered, roll.signerPublicKeyHex).ok).toBe(false)

    // 2. Cold-Vault vs Daily-Driver separation
    alice.home.addDevice(dailyLaptop, false, now)
    expect(alice.home.deviceSecurityTier(vaultDev.deviceId)).toBe('vault_prover')
    expect(alice.home.deviceSecurityTier(dailyLaptop.deviceId)).toBe('daily_delegated')
    const facet = alice.home.createZkPseudonymFacet({ facetId: 'civic', label: 'Civic', slot: 0, atMs: now })
    alice.home.grantDeviceFacet({ deviceId: vaultDev.deviceId, facetId: facet.facetId, role: 'prover', powers: DEFAULT_FACET_POWERS, atMs: now })
    alice.home.grantDeviceFacet({ deviceId: dailyLaptop.deviceId, facetId: facet.facetId, role: 'delegated', powers: DEFAULT_FACET_POWERS, atMs: now })
    expect(alice.home.canDeviceProveDirectly(vaultDev.deviceId, facet.facetId, now)).toBe(true)
    expect(alice.home.canDeviceProveDirectly(dailyLaptop.deviceId, facet.facetId, now)).toBe(false)

    // 3. Zero-leak PublicSeatsBundle -> local witness derivation + proving!
    const pubBundle = roll.exportPublicSeatsBundle()
    expect(JSON.stringify(pubBundle)).not.toContain(alice.home.accountId)
    expect(JSON.stringify(pubBundle)).not.toContain(alice.home.homeLogId)

    const localWit = openZkSeatWitnessFromPublicSeats(pubBundle, 0, roll.signerPublicKeyHex)
    expect(bytesToHex(localWit.listWitness.root)).toBe(roll.latestPoint.seatsRootHex)

    // Tampered bundle is refused!
    const tamperedBundle = {
      ...pubBundle,
      seats: pubBundle.seats.map((s, i) => (i === 0 ? { ...s, record64Hex: '00'.repeat(64) } : s)),
    }
    expect(() => openZkSeatWitnessFromPublicSeats(tamperedBundle, 0, roll.signerPublicKeyHex)).toThrow(/PUBLIC_SEATS_INVALID/)

    // Mint credential directly from PublicSeatsBundle (no server witness fetch!)
    const vaultState0 = exportHomeVaultState(roll.rollLogId, alice.secrets, { rotatedAtMs: now })
    const dailyKey = deriveFacetDeviceKey(dailyLaptop.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place, season })
    const sealed = await alice.home.sealDelegationForDevice({
      facetId: facet.facetId,
      targetDeviceId: dailyLaptop.deviceId,
      targetDeviceFacetKey: dailyKey,
      place,
      season,
      seasonEndMs,
      publicSeatsBundle: pubBundle,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      secrets: importHomeVaultState(vaultState0),
      validAtMs: now,
    })

    const ch = createSignInChallenge({
      rp: RP,
      place,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })
    const opened = (await alice.home.openDelegatedFacet(dailyLaptop, facet.facetId, place, season))!
    const ok1 = await verifySignInWithHome(ch, signZkPseudonymSignIn({ challenge: ch, credential: opened.bundle.credential, deviceFacetKey: opened.facetKeyPair }), { nowMs: now, expectedRp: RP })
    expect(ok1.ok).toBe(true)

    // 4. Normal s_changing rotation preserves mark M
    const rotChg = rotateVaultChangingSecret(vaultState0, now + 5000)
    roll.rotateChangingSecret(0, rotChg.newChangingDigest, undefined, now + 5000)
    const pubBundle2 = roll.exportPublicSeatsBundle()
    const credAfterChg = await alice.home.mintZkFacetCredential({
      facetId: facet.facetId,
      targetDevice: { deviceId: vaultDev.deviceId, facetKeyPair: deriveFacetDeviceKey(vaultDev.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place, season }) },
      place,
      season,
      seasonEndMs,
      publicSeatsBundle: pubBundle2,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      secrets: rotChg.secrets,
      validAtMs: now + 5000,
    })
    expect(credAfterChg.markHex).toBe(sealed.credential.markHex)

    // 5. Emergency s_lasting rotation (vault compromise): retires old mark M and yields fresh unlinkable M'!
    const rotLast = rotateVaultLastingSecret(rotChg.vault, now + 10_000)
    expect(rotLast.vault.lastingGeneration).toBe(2)
    roll.rotateLastingSecret(0, rotLast.newChangingDigest, rotLast.newLastingDigest, undefined, now + 10_000)
    const pubBundle3 = roll.exportPublicSeatsBundle()

    // Old secrets CANNOT produce a valid STARK proof against the new Roll root (verifier MUST reject)!
    const vaultKey = deriveFacetDeviceKey(vaultDev.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place, season })
    const forgedCred = await alice.home.mintZkFacetCredential({
      facetId: facet.facetId,
      targetDevice: { deviceId: vaultDev.deviceId, facetKeyPair: vaultKey },
      place,
      season,
      seasonEndMs,
      publicSeatsBundle: pubBundle3,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      secrets: rotChg.secrets, // stale s_lasting!
      validAtMs: now + 10_000,
    })
    const ch3 = createSignInChallenge({
      rp: RP,
      place,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now + 10_000,
    })
    const forgedCheck = await verifySignInWithHome(
      ch3,
      signZkPseudonymSignIn({ challenge: ch3, credential: forgedCred, deviceFacetKey: vaultKey }),
      { nowMs: now + 10_000, expectedRp: RP },
    )
    expect(forgedCheck.ok).toBe(false)

    // New secrets succeed and produce a brand new unlinkable mark M'!
    const credFresh = await alice.home.mintZkFacetCredential({
      facetId: facet.facetId,
      targetDevice: { deviceId: vaultDev.deviceId, facetKeyPair: vaultKey },
      place,
      season,
      seasonEndMs,
      publicSeatsBundle: pubBundle3,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      secrets: rotLast.secrets,
      validAtMs: now + 10_000,
    })
    const freshCheck = await verifySignInWithHome(
      ch3,
      signZkPseudonymSignIn({ challenge: ch3, credential: credFresh, deviceFacetKey: vaultKey }),
      { nowMs: now + 10_000, expectedRp: RP },
    )
    expect(freshCheck.ok).toBe(true)
    expect(credFresh.markHex).not.toBe(sealed.credential.markHex)
    expect(verifyRollLog(roll.log, roll.signerPublicKeyHex).ok).toBe(true)

    roll.release()
  }, 30_000)
})
