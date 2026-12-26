import { describe, expect, it } from 'vitest'
import { hexToBytes } from '@chronolog/canonical'
import { memberChanging } from '@chronolog/crypto'
import {
  AUDIENCE_CURRENT_MEMBER,
  createDeviceIdentity,
  createSignInChallenge,
  deriveFacetDeviceKey,
  FULL_FACET_CAPS,
  HomeIdentity,
  MembershipRoll,
  READ_ONLY_FACET_CAPS,
  signAgentFacetSignIn,
  signFacetAgentDelegation,
  signNamedSignIn,
  signZkPseudonymSignIn,
  verifySignInWithHome,
  verifyZkDeviceRevocation,
  type FacetCaps,
} from './index.js'

const HOUR = 3_600_000
const DAY = 24 * HOUR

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

    // Admit verified human with active 30-day membership
    roll.admitMember({
      accountId: home.accountId,
      homeLogId: home.homeLogId,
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
      place: 'space:stays-main',
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })

    const opened = roll.openNamedRight(0, laptop.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER)
    expect(opened).not.toBeNull()

    const assertion = signNamedSignIn({
      challenge,
      accountId: home.accountId,
      handle: home.handle,
      rollPoint: opened!.point,
      seatProof: opened!.shown,
      deviceKey: laptop.homeSigning,
      caps: FULL_FACET_CAPS,
    })

    const verified = await verifySignInWithHome(challenge, assertion, { nowMs: now })
    expect(verified.ok).toBe(true)
    if (verified.ok) {
      expect(verified.identity.authMode).toBe('chronolog_named')
      expect(verified.identity.subjectId).toBe(home.accountId)
      expect(verified.identity.handle).toBe('alice')
      expect(verified.identity.seat).toBe(0)
    }

    // After membership fee expires (31 days later), the exact same proof is rejected!
    const futureChallenge = createSignInChallenge({
      place: 'space:stays-main',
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
      caps: FULL_FACET_CAPS,
    })
    const expired = await verifySignInWithHome(futureChallenge, expiredAssertion, { nowMs: now + 31 * DAY })
    expect(expired.ok).toBe(false)

    // Renewing membership fee extends current_member cohort and succeeds immediately!
    roll.renewMembership(0, now + 60 * DAY, now + 31 * DAY)
    const renewedOpened = roll.openNamedRight(0, laptop.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER)!
    const renewedAssertion = signNamedSignIn({
      challenge: futureChallenge,
      accountId: home.accountId,
      handle: home.handle,
      rollPoint: renewedOpened.point,
      seatProof: renewedOpened.shown,
      deviceKey: laptop.homeSigning,
      caps: FULL_FACET_CAPS,
    })
    const renewedVerified = await verifySignInWithHome(futureChallenge, renewedAssertion, { nowMs: now + 31 * DAY })
    expect(renewedVerified.ok).toBe(true)

    roll.release()
  })

  it('proves keyless ZK pseudonyms, multi-device joint control, per-device caps, instant revocation, and facet agents', async () => {
    const now = Date.now()
    const season = '2026-W52'
    const seasonEndMs = now + 28 * DAY
    const placeA = 'space:neighborhood'
    const placeB = 'space:research'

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
      accountId: aliceInit.home.accountId,
      homeLogId: aliceInit.home.homeLogId,
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: aliceInit.changingDigest,
      lastingDigest: aliceInit.lastingDigest,
      paidUntilMs: now + 60 * DAY,
      standing: true,
      atMs: now,
    })
    roll.admitMember({
      accountId: bobInit.home.accountId,
      homeLogId: bobInit.home.homeLogId,
      deviceKeyIdHex: bobDevice.homeSigning.keyIdHex,
      changingDigest: bobInit.changingDigest,
      lastingDigest: bobInit.lastingDigest,
      paidUntilMs: now + 60 * DAY,
      atMs: now,
    })

    const home = aliceInit.home
    home.addDevice(phone, false, now)

    // Create two keyless ZK pseudonym facets in Home:
    //   - `neighborhood`: jointly controlled by Laptop (prover, full caps) + Phone (delegated, narrowed caps, NO s_lasting!)
    //   - `whistleblower`: controlled ONLY by Laptop (Phone is NOT granted!)
    const fNeighborhood = home.createZkPseudonymFacet({ facetId: 'neighborhood', label: 'Oak Street Neighbor', slot: 0, atMs: now })
    const fWhistle = home.createZkPseudonymFacet({ facetId: 'whistleblower', label: 'Civic Audit', slot: 0, atMs: now })

    const phoneCaps: FacetCaps = {
      read: true,
      write: true,
      share: false,
      actFor: false,
      cas: true,
      push: false,
      spendPerPaymentKu: 50,
      spendPerDayKu: 200,
    }

    home.grantDeviceFacet({ deviceId: laptop.deviceId, facetId: fNeighborhood.facetId, role: 'prover', caps: FULL_FACET_CAPS, atMs: now })
    home.grantDeviceFacet({ deviceId: phone.deviceId, facetId: fNeighborhood.facetId, role: 'delegated', caps: phoneCaps, atMs: now })
    home.grantDeviceFacet({ deviceId: laptop.deviceId, facetId: fWhistle.facetId, role: 'prover', caps: FULL_FACET_CAPS, atMs: now })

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
      isDeviceRevoked: (mark: string, devKey: string) => revokedDevices.has(`${mark}:${devKey}`),
      isMarkBarred: (place: string, mark: string) => barredMarks.has(`${place}:${mark}`),
    }

    const challengeA = createSignInChallenge({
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
    // with ZERO link to Alice's real accountId, different device keys, and per-device caps!
    expect(laptopVerified.identity.subjectId).toBe(phoneVerified.identity.subjectId)
    expect(laptopVerified.identity.markHex).toBe(phoneVerified.identity.markHex)
    expect(laptopVerified.identity.subjectId).not.toBe(home.accountId)
    expect(laptopVerified.identity.seat).toBeNull()
    expect(laptopVerified.identity.deviceKeyIdHex).not.toBe(phoneVerified.identity.deviceKeyIdHex)
    expect(laptopVerified.identity.caps.share).toBe(true)
    expect(phoneVerified.identity.caps.share).toBe(false)
    expect(phoneVerified.identity.caps.spendPerDayKu).toBe(200)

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

    // 3. FACET-SCOPED AGENT + HELPER CHAIN under ZK Pseudonym M (never knows Alice's real account!)
    const agentDev = createDeviceIdentity('CodingAgent')
    const helperDev = createDeviceIdentity('SubHelper')
    const agentCaps: FacetCaps = { read: true, write: true, share: false, actFor: true, cas: false, push: false }
    const link0 = signFacetAgentDelegation({
      issuerKey: laptopKeyA,
      parentKind: 'human_facet',
      place: placeA,
      agentPublicKey: agentDev.homeSigning.publicKey,
      agentKeyIdHex: agentDev.homeSigning.keyIdHex,
      label: 'Scheduler Agent',
      depth: 0,
      caps: agentCaps,
      issuedAtMs: now,
      expiresAtMs: now + HOUR,
    })
    const link1 = signFacetAgentDelegation({
      issuerKey: agentDev.homeSigning,
      parentKind: 'agent',
      place: placeA,
      agentPublicKey: helperDev.homeSigning.publicKey,
      agentKeyIdHex: helperDev.homeSigning.keyIdHex,
      label: 'Read-only Helper',
      depth: 1,
      caps: READ_ONLY_FACET_CAPS,
      issuedAtMs: now,
      expiresAtMs: now + HOUR,
    })

    const parentAssertion = signZkPseudonymSignIn({ challenge: challengeA, credential: laptopCredA, deviceFacetKey: laptopKeyA })
    const helperVerified = await verifySignInWithHome(
      challengeA,
      signAgentFacetSignIn({ challenge: challengeA, parent: parentAssertion, chain: [link0, link1], agentKey: helperDev.homeSigning }),
      verifyOpts,
    )
    expect(helperVerified.ok).toBe(true)
    if (helperVerified.ok) {
      expect(helperVerified.identity.authMode).toBe('chronolog_agent')
      expect(helperVerified.identity.actorKind).toBe('agent')
      expect(helperVerified.identity.responsibleId).toBe(laptopCredA.pseudonymUuid)
      expect(helperVerified.identity.responsibleAuthMode).toBe('chronolog_zk_pseudonym')
      expect(helperVerified.identity.spawnDepth).toBe(1)
      expect(helperVerified.identity.caps.write).toBe(false)
    }

    // Attempting capability escalation by helper fails!
    const badLink1 = signFacetAgentDelegation({
      issuerKey: agentDev.homeSigning,
      parentKind: 'agent',
      place: placeA,
      agentPublicKey: helperDev.homeSigning.publicKey,
      agentKeyIdHex: helperDev.homeSigning.keyIdHex,
      label: 'Escalating Helper',
      depth: 1,
      caps: FULL_FACET_CAPS, // share=true > parent share=false!
      issuedAtMs: now,
      expiresAtMs: now + HOUR,
    })
    const badHelper = await verifySignInWithHome(
      challengeA,
      signAgentFacetSignIn({ challenge: challengeA, parent: parentAssertion, chain: [link0, badLink1], agentKey: helperDev.homeSigning }),
      verifyOpts,
    )
    expect(badHelper.ok).toBe(false)
    if (!badHelper.ok) expect(badHelper.reason).toBe('agent_caps_escalation')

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
    expect(phoneAfterRevoke.ok).toBe(false)
    if (!phoneAfterRevoke.ok) expect(phoneAfterRevoke.reason).toBe('facet_device_revoked')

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
    expect(laptopAfterBar.ok).toBe(false)
    if (!laptopAfterBar.ok) expect(laptopAfterBar.reason).toBe('pseudonym_barred')

    roll.release()
  }, 30_000)
})
