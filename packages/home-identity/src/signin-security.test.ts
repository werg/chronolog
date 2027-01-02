import { describe, expect, it } from 'vitest'
import { encodeCanonicalCbor, hexToBytes } from '@chronolog/canonical'
import {
  AUDIENCE_ADMITTED,
  AUDIENCE_CURRENT_MEMBER,
  AUDIENCE_STANDING,
  audienceCohortMask,
  audienceForbiddenCohortMask,
  bytesToHex,
  COHORT_AGENT,
  createDeviceIdentity,
  createSignInChallenge,
  DEFAULT_MAX_ROLL_AGE_MS,
  deriveFacetDeviceKey,
  facetPurposeHash,
  facetScopeHash,
  FULL_FACET_CAPS,
  HomeIdentity,
  markToUuid,
  MembershipRoll,
  proveSeat,
  READ_ONLY_FACET_CAPS,
  signAgentFacetSignIn,
  signBytes,
  signFacetAgentDelegation,
  signFacetKeyRevocation,
  signNamedSignIn,
  signZkPseudonymSignIn,
  verifyFacetAgentDelegationLink,
  verifyFacetKeyRevocation,
  verifyNamedRight,
  verifyRollLogEntry,
  verifyRollPoint,
  verifySignInWithHome,
  verifyZkDeviceRevocation,
  verifyZkFacetCredential,
  type FacetCaps,
  type MlDsaKeyPair,
  type SignedFacetAgentDelegation,
  type SignedFacetKeyRevocation,
  type SignInKey,
} from './index.js'

const HOUR = 3_600_000
const DAY = 24 * HOUR

const AGENT_DELEGATION_DOMAIN = 'chronolog/facet-agent-delegation/v1:'

function forgeAgentDelegationWithMismatchedIssuer(params: {
  readonly attackerKey: ReturnType<typeof createDeviceIdentity>['homeSigning']
  readonly victimKeyIdHex: string
  readonly agentKey: ReturnType<typeof createDeviceIdentity>['homeSigning']
  readonly place: string
  readonly parentKind: 'human_facet' | 'agent'
  readonly depth: number
  readonly caps: FacetCaps
  readonly capsHash: string
  readonly issuedAtMs: number
  readonly expiresAtMs: number
}): SignedFacetAgentDelegation {
  const unsigned = {
    version: 1 as const,
    place: params.place,
    parentKind: params.parentKind,
    issuerPublicKeyHex: bytesToHex(params.attackerKey.publicKey),
    issuerKeyIdHex: params.victimKeyIdHex, // spoofed!
    agentPublicKeyHex: bytesToHex(params.agentKey.publicKey),
    agentKeyIdHex: params.agentKey.keyIdHex,
    label: 'Forged Agent',
    depth: params.depth,
    caps: params.caps,
    capsHash: params.capsHash,
    issuedAtMs: params.issuedAtMs,
    expiresAtMs: params.expiresAtMs,
  }
  const bytes = encodeCanonicalCbor([
    BigInt(unsigned.version),
    unsigned.place,
    unsigned.parentKind,
    unsigned.issuerPublicKeyHex,
    unsigned.issuerKeyIdHex,
    unsigned.agentPublicKeyHex,
    unsigned.agentKeyIdHex,
    unsigned.label,
    BigInt(unsigned.depth),
    unsigned.capsHash,
    BigInt(unsigned.issuedAtMs),
    BigInt(unsigned.expiresAtMs),
  ])
  const sig = signBytes(params.attackerKey, AGENT_DELEGATION_DOMAIN, bytes)
  return { ...unsigned, signatureHex: bytesToHex(sig) }
}

describe('Sign in with Home security regressions', () => {
  it('rejects forged agent delegations with mismatched issuerPublicKeyHex or agentPublicKeyHex', async () => {
    const now = Date.now()
    const place = 'space:sec-delegation'
    const roll = MembershipRoll.create('roll-sec-delegation')
    const aliceDev = createDeviceIdentity('AliceLaptop')
    const attackerDev = createDeviceIdentity('Attacker')
    const agentDev = createDeviceIdentity('ForgedAgent')
    const decoyAgentDev = createDeviceIdentity('DecoyAgent')

    const alice = HomeIdentity.create({
      homeLogId: 'home-alice',
      accountId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      rollLogId: roll.rollLogId,
      seat: 0,
      handle: 'alice',
      primaryDevice: aliceDev,
      atMs: now,
    })

    roll.admitMember({
      accountId: alice.home.accountId,
      homeLogId: alice.home.homeLogId,
      deviceKeyIdHex: aliceDev.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      standing: true,
      atMs: now,
    })

    const challenge = createSignInChallenge({
      place,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })

    const opened = roll.openNamedRight(0, aliceDev.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER)!
    const parentAssertion = signNamedSignIn({
      challenge,
      accountId: alice.home.accountId,
      handle: alice.home.handle,
      rollPoint: opened.point,
      seatProof: opened.shown,
      deviceKey: aliceDev.homeSigning,
      caps: FULL_FACET_CAPS,
      forAgentKeyIdHex: agentDev.homeSigning.keyIdHex,
    })

    // 1. Forged link: attacker signs with their own public key while claiming Alice's issuerKeyIdHex
    const validRef = signFacetAgentDelegation({
      issuerKey: aliceDev.homeSigning,
      parentKind: 'human_facet',
      place,
      agentPublicKey: agentDev.homeSigning.publicKey,
      agentKeyIdHex: agentDev.homeSigning.keyIdHex,
      label: 'Legit',
      depth: 0,
      caps: READ_ONLY_FACET_CAPS,
      issuedAtMs: now,
      expiresAtMs: now + HOUR,
    })
    expect(verifyFacetAgentDelegationLink(validRef, now)).toBe(true)

    const forgedIssuerLink = forgeAgentDelegationWithMismatchedIssuer({
      attackerKey: attackerDev.homeSigning,
      victimKeyIdHex: aliceDev.homeSigning.keyIdHex,
      agentKey: agentDev.homeSigning,
      place,
      parentKind: 'human_facet',
      depth: 0,
      caps: READ_ONLY_FACET_CAPS,
      capsHash: validRef.capsHash,
      issuedAtMs: now,
      expiresAtMs: now + HOUR,
    })
    expect(verifyFacetAgentDelegationLink(forgedIssuerLink, now)).toBe(false)

    const forgedSignIn = signAgentFacetSignIn({
      challenge,
      parent: parentAssertion,
      chain: [forgedIssuerLink],
      agentKey: agentDev.homeSigning,
    })
    const forgedResult = await verifySignInWithHome(challenge, forgedSignIn, { nowMs: now })
    expect(forgedResult.ok).toBe(false)
    if (!forgedResult.ok) expect(forgedResult.reason).toBe('agent_delegation_invalid')

    // 2. Mismatched agentPublicKeyHex vs agentKeyIdHex
    const mismatchedAgentLink = signFacetAgentDelegation({
      issuerKey: aliceDev.homeSigning,
      parentKind: 'human_facet',
      place,
      agentPublicKey: decoyAgentDev.homeSigning.publicKey,
      agentKeyIdHex: agentDev.homeSigning.keyIdHex, // does not match decoyAgentDev.publicKey!
      label: 'Mismatched Agent Key',
      depth: 0,
      caps: READ_ONLY_FACET_CAPS,
      issuedAtMs: now,
      expiresAtMs: now + HOUR,
    })
    expect(verifyFacetAgentDelegationLink(mismatchedAgentLink, now)).toBe(false)

    const mismatchedSignIn = signAgentFacetSignIn({
      challenge,
      parent: parentAssertion,
      chain: [mismatchedAgentLink],
      agentKey: agentDev.homeSigning,
    })
    const mismatchedResult = await verifySignInWithHome(challenge, mismatchedSignIn, { nowMs: now })
    expect(mismatchedResult.ok).toBe(false)
    if (!mismatchedResult.ok) expect(mismatchedResult.reason).toBe('agent_delegation_invalid')

    roll.release()
  })

  it('enforces actFor capability on human facet devices and intermediate agents', async () => {
    const now = Date.now()
    const place = 'space:sec-actfor'
    const roll = MembershipRoll.create('roll-sec-actfor')
    const aliceDev = createDeviceIdentity('AliceLaptop')
    const agentDev = createDeviceIdentity('Agent0')
    const helperDev = createDeviceIdentity('Helper1')

    const alice = HomeIdentity.create({
      homeLogId: 'home-alice',
      accountId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      rollLogId: roll.rollLogId,
      seat: 0,
      handle: 'alice',
      primaryDevice: aliceDev,
      atMs: now,
    })

    roll.admitMember({
      accountId: alice.home.accountId,
      homeLogId: alice.home.homeLogId,
      deviceKeyIdHex: aliceDev.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      standing: true,
      atMs: now,
    })

    const challenge = createSignInChallenge({
      place,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })
    const opened = roll.openNamedRight(0, aliceDev.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER)!

    // 1. Human device WITHOUT actFor cannot delegate even a read-only agent
    const noActForCaps: FacetCaps = { read: true, write: true, share: false, actFor: false, cas: false, push: false }
    const parentNoActFor = signNamedSignIn({
      challenge,
      accountId: alice.home.accountId,
      handle: alice.home.handle,
      rollPoint: opened.point,
      seatProof: opened.shown,
      deviceKey: aliceDev.homeSigning,
      caps: noActForCaps,
      forAgentKeyIdHex: agentDev.homeSigning.keyIdHex,
    })
    const link0 = signFacetAgentDelegation({
      issuerKey: aliceDev.homeSigning,
      parentKind: 'human_facet',
      place,
      agentPublicKey: agentDev.homeSigning.publicKey,
      agentKeyIdHex: agentDev.homeSigning.keyIdHex,
      label: 'Unauthorized Agent',
      depth: 0,
      caps: READ_ONLY_FACET_CAPS,
      issuedAtMs: now,
      expiresAtMs: now + HOUR,
    })
    const res1 = await verifySignInWithHome(
      challenge,
      signAgentFacetSignIn({ challenge, parent: parentNoActFor, chain: [link0], agentKey: agentDev.homeSigning }),
      { nowMs: now },
    )
    expect(res1.ok).toBe(false)
    if (!res1.ok) expect(res1.reason).toBe('agent_delegation_not_permitted')

    // 2. Intermediate agent WITHOUT actFor cannot spawn a sub-helper
    const parentWithActFor = signNamedSignIn({
      challenge,
      accountId: alice.home.accountId,
      handle: alice.home.handle,
      rollPoint: opened.point,
      seatProof: opened.shown,
      deviceKey: aliceDev.homeSigning,
      caps: FULL_FACET_CAPS,
      forAgentKeyIdHex: agentDev.homeSigning.keyIdHex,
    })
    const agentLinkNoActFor = signFacetAgentDelegation({
      issuerKey: aliceDev.homeSigning,
      parentKind: 'human_facet',
      place,
      agentPublicKey: agentDev.homeSigning.publicKey,
      agentKeyIdHex: agentDev.homeSigning.keyIdHex,
      label: 'Leaf Agent',
      depth: 0,
      caps: noActForCaps, // actFor: false!
      issuedAtMs: now,
      expiresAtMs: now + HOUR,
    })
    const helperLink = signFacetAgentDelegation({
      issuerKey: agentDev.homeSigning,
      parentKind: 'agent',
      place,
      agentPublicKey: helperDev.homeSigning.publicKey,
      agentKeyIdHex: helperDev.homeSigning.keyIdHex,
      label: 'Illegal Sub-Helper',
      depth: 1,
      caps: READ_ONLY_FACET_CAPS,
      issuedAtMs: now,
      expiresAtMs: now + HOUR,
    })
    const res2 = await verifySignInWithHome(
      challenge,
      signAgentFacetSignIn({ challenge, parent: parentWithActFor, chain: [agentLinkNoActFor, helperLink], agentKey: helperDev.homeSigning }),
      { nowMs: now },
    )
    expect(res2.ok).toBe(false)
    if (!res2.ok) expect(res2.reason).toBe('agent_delegation_not_permitted')

    roll.release()
  })

  it('prevents Named sign-in accountId impersonation and handle tampering', async () => {
    const now = Date.now()
    const place = 'space:sec-named'
    const roll = MembershipRoll.create('roll-sec-named')
    const aliceDev = createDeviceIdentity('Alice')
    const bobDev = createDeviceIdentity('Bob')

    const alice = HomeIdentity.create({
      homeLogId: 'home-alice',
      accountId: '11111111-1111-4111-8111-111111111111',
      rollLogId: roll.rollLogId,
      seat: 0,
      handle: 'alice',
      primaryDevice: aliceDev,
      atMs: now,
    })
    const bob = HomeIdentity.create({
      homeLogId: 'home-bob',
      accountId: '22222222-2222-4222-8222-222222222222',
      rollLogId: roll.rollLogId,
      seat: 1,
      handle: 'bob',
      primaryDevice: bobDev,
      atMs: now,
    })

    roll.admitMember({
      accountId: alice.home.accountId,
      homeLogId: alice.home.homeLogId,
      deviceKeyIdHex: aliceDev.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })
    roll.admitMember({
      accountId: bob.home.accountId,
      homeLogId: bob.home.homeLogId,
      deviceKeyIdHex: bobDev.homeSigning.keyIdHex,
      changingDigest: bob.changingDigest,
      lastingDigest: bob.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })

    const challenge = createSignInChallenge({
      place,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })

    const aliceOpened = roll.openNamedRight(0, aliceDev.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER)!
    const bobOpened = roll.openNamedRight(1, bobDev.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER)!

    // Attack 1: Bob signs in claiming Alice's accountId with Bob's seat proof
    const spoof1 = signNamedSignIn({
      challenge,
      accountId: alice.home.accountId,
      handle: 'alice',
      rollPoint: bobOpened.point,
      seatProof: bobOpened.shown,
      deviceKey: bobDev.homeSigning,
      caps: FULL_FACET_CAPS,
    })
    const res1 = await verifySignInWithHome(challenge, spoof1, { nowMs: now })
    expect(res1.ok).toBe(false)
    if (!res1.ok) expect(res1.reason).toBe('named_account_binding_invalid')

    // Attack 2: Bob tampers with seatProof.accountId to match Alice's accountId -> rejected by state-tree subject_slot!
    const spoof2 = signNamedSignIn({
      challenge,
      accountId: alice.home.accountId,
      handle: 'alice',
      rollPoint: bobOpened.point,
      seatProof: { ...bobOpened.shown, accountId: alice.home.accountId },
      deviceKey: bobDev.homeSigning,
      caps: FULL_FACET_CAPS,
    })
    const res2 = await verifySignInWithHome(challenge, spoof2, { nowMs: now })
    expect(res2.ok).toBe(false)
    if (!res2.ok) expect(res2.reason).toBe('named_seat_proof_invalid')

    // Attack 3: Bob splices Alice's state-tree slotsHex (from seat 0) onto Bob's seat 1 proof -> rejected by authorityRoot!
    const spoof3 = signNamedSignIn({
      challenge,
      accountId: alice.home.accountId,
      handle: 'alice',
      rollPoint: bobOpened.point,
      seatProof: {
        ...bobOpened.shown,
        accountId: alice.home.accountId,
        slotsHex: aliceOpened.shown.slotsHex,
      },
      deviceKey: bobDev.homeSigning,
      caps: FULL_FACET_CAPS,
    })
    const res3 = await verifySignInWithHome(challenge, spoof3, { nowMs: now })
    expect(res3.ok).toBe(false)
    if (!res3.ok) expect(res3.reason).toBe('named_seat_proof_invalid')

    // Attack 4: Bob tries Alice's entire seat 0 proof with Bob's device key
    const spoof4 = signNamedSignIn({
      challenge,
      accountId: alice.home.accountId,
      handle: 'alice',
      rollPoint: aliceOpened.point,
      seatProof: aliceOpened.shown,
      deviceKey: bobDev.homeSigning,
      caps: FULL_FACET_CAPS,
    })
    const res4 = await verifySignInWithHome(challenge, spoof4, { nowMs: now })
    expect(res4.ok).toBe(false)
    if (!res4.ok) expect(res4.reason).toBe('named_seat_proof_invalid')

    // Attack 5: MITM alters assertion.handle after Alice signs
    const validAlice = signNamedSignIn({
      challenge,
      accountId: alice.home.accountId,
      handle: 'alice',
      rollPoint: aliceOpened.point,
      seatProof: aliceOpened.shown,
      deviceKey: aliceDev.homeSigning,
      caps: FULL_FACET_CAPS,
    })
    const mitmHandle = await verifySignInWithHome(challenge, { ...validAlice, handle: 'admin' }, { nowMs: now })
    expect(mitmHandle.ok).toBe(false)
    if (!mitmHandle.ok) expect(mitmHandle.reason).toBe('invalid_device_signature')

    // Legitimate Alice succeeds and reports handleAttested=false (no handle committed on the Roll)
    const validRes = await verifySignInWithHome(challenge, validAlice, { nowMs: now })
    expect(validRes.ok).toBe(true)
    if (validRes.ok) {
      expect(validRes.identity.subjectId).toBe(alice.home.accountId)
      expect(validRes.identity.responsibleId).toBe(alice.home.accountId)
      expect(validRes.identity.handleAttested).toBe(false)
    }

    // Roll-attested handle: when admitted with `handle`, handle_slot binds it under authorityRoot
    const carolDev = createDeviceIdentity('Carol')
    const carol = HomeIdentity.create({
      homeLogId: 'home-carol',
      accountId: '33333333-3333-4333-8333-333333333333',
      rollLogId: roll.rollLogId,
      seat: 2,
      handle: 'carol',
      primaryDevice: carolDev,
      atMs: now,
    })
    roll.admitMember({
      accountId: carol.home.accountId,
      handle: 'carol',
      homeLogId: carol.home.homeLogId,
      deviceKeyIdHex: carolDev.homeSigning.keyIdHex,
      changingDigest: carol.changingDigest,
      lastingDigest: carol.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })
    const carolOpened = roll.openNamedRight(2, carolDev.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER)!
    expect(carolOpened.shown.handleAttested).toBe(true)
    expect(carolOpened.shown.handle).toBe('carol')
    const carolAssertion = signNamedSignIn({
      challenge,
      accountId: carol.home.accountId,
      handle: 'carol',
      rollPoint: carolOpened.point,
      seatProof: carolOpened.shown,
      deviceKey: carolDev.homeSigning,
      caps: FULL_FACET_CAPS,
    })
    const carolRes = await verifySignInWithHome(challenge, carolAssertion, { nowMs: now })
    expect(carolRes.ok).toBe(true)
    if (carolRes.ok) expect(carolRes.identity.handleAttested).toBe(true)

    // Carol cannot spoof an attested handle of 'admin' even with her own device key!
    const carolSpoofHandle = signNamedSignIn({
      challenge,
      accountId: carol.home.accountId,
      handle: 'admin',
      rollPoint: carolOpened.point,
      seatProof: { ...carolOpened.shown, handle: 'admin' },
      deviceKey: carolDev.homeSigning,
      caps: FULL_FACET_CAPS,
    })
    const carolSpoofRes = await verifySignInWithHome(challenge, carolSpoofHandle, { nowMs: now })
    expect(carolSpoofRes.ok).toBe(false)
    if (!carolSpoofRes.ok) expect(carolSpoofRes.reason).toBe('named_seat_proof_invalid')

    roll.release()
  })

  it('rejects stale RollPoints, stale validAtMinute, and unbounded seasonEndMs on ZK credentials', async () => {
    const oldTime = Date.now() - 60 * DAY
    const now = oldTime + 60 * DAY
    const place = 'space:sec-freshness'
    const season = '2026-W40'

    const roll = MembershipRoll.create('roll-sec-freshness')
    const laptop = createDeviceIdentity('Laptop')
    const bobDev = createDeviceIdentity('Bob')

    const alice = HomeIdentity.create({
      homeLogId: 'home-alice',
      accountId: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
      rollLogId: roll.rollLogId,
      seat: 0,
      handle: 'alice',
      primaryDevice: laptop,
      atMs: oldTime,
    })
    const bob = HomeIdentity.create({
      homeLogId: 'home-bob',
      accountId: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
      rollLogId: roll.rollLogId,
      seat: 1,
      handle: 'bob',
      primaryDevice: bobDev,
      atMs: oldTime,
    })

    roll.admitMember({
      accountId: alice.home.accountId,
      homeLogId: alice.home.homeLogId,
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: oldTime + 90 * DAY,
      standing: true,
      atMs: oldTime,
    })
    roll.admitMember({
      accountId: bob.home.accountId,
      homeLogId: bob.home.homeLogId,
      deviceKeyIdHex: bobDev.homeSigning.keyIdHex,
      changingDigest: bob.changingDigest,
      lastingDigest: bob.lastingDigest,
      paidUntilMs: oldTime + 90 * DAY,
      atMs: oldTime,
    })

    const facet = alice.home.createZkPseudonymFacet({ facetId: 'anon', label: 'Anon', slot: 0, atMs: oldTime })
    alice.home.grantDeviceFacet({ deviceId: laptop.deviceId, facetId: facet.facetId, role: 'prover', caps: FULL_FACET_CAPS, atMs: oldTime })
    const facetKey = deriveFacetDeviceKey(laptop.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place, season })

    // 1. Credential minted 60 days ago with seasonEndMs still in the future relative to `now`
    const oldWitness = roll.openZkSeatWitness(0)
    const staleRollCred = await alice.home.mintZkFacetCredential({
      facetId: facet.facetId,
      targetDevice: { deviceId: laptop.deviceId, facetKeyPair: facetKey },
      place,
      season,
      seasonEndMs: now + 10 * DAY, // still future at `now`, within 31d of `now`
      rollPoint: oldWitness.point,
      unnamed: oldWitness.unnamed,
      listWitness: oldWitness.listWitness,
      secrets: alice.secrets,
      validAtMs: oldTime,
    })

    const chNow = createSignInChallenge({
      place,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })

    const staleReplay = await verifySignInWithHome(
      chNow,
      signZkPseudonymSignIn({ challenge: chNow, credential: staleRollCred, deviceFacetKey: facetKey }),
      { nowMs: now },
    )
    expect(staleReplay.ok).toBe(false)
    if (!staleReplay.ok) expect(staleReplay.reason).toBe('roll_point_stale')

    // 2. Fresh RollPoint, but prover cheated by proving validAtMinute = 30 days ago!
    roll.signPoint(now)
    const freshWitness = roll.openZkSeatWitness(0)
    const staleValidAtCred = await alice.home.mintZkFacetCredential({
      facetId: facet.facetId,
      targetDevice: { deviceId: laptop.deviceId, facetKeyPair: facetKey },
      place,
      season,
      seasonEndMs: now + 10 * DAY,
      rollPoint: freshWitness.point,
      unnamed: freshWitness.unnamed,
      listWitness: freshWitness.listWitness,
      secrets: alice.secrets,
      validAtMs: now - 30 * DAY,
    })
    const staleValidAtRes = await verifySignInWithHome(
      chNow,
      signZkPseudonymSignIn({ challenge: chNow, credential: staleValidAtCred, deviceFacetKey: facetKey }),
      { nowMs: now },
    )
    expect(staleValidAtRes.ok).toBe(false)
    if (!staleValidAtRes.ok) expect(staleValidAtRes.reason).toBe('membership_proof_stale')

    // 3. Unbounded seasonEndMs (e.g. 10 years in the future) is rejected
    const unboundedSeasonCred = await alice.home.mintZkFacetCredential({
      facetId: facet.facetId,
      targetDevice: { deviceId: laptop.deviceId, facetKeyPair: facetKey },
      place,
      season,
      seasonEndMs: now + 3650 * DAY,
      rollPoint: freshWitness.point,
      unnamed: freshWitness.unnamed,
      listWitness: freshWitness.listWitness,
      secrets: alice.secrets,
      validAtMs: now,
    })
    const unboundedRes = await verifySignInWithHome(
      chNow,
      signZkPseudonymSignIn({ challenge: chNow, credential: unboundedSeasonCred, deviceFacetKey: facetKey }),
      { nowMs: now },
    )
    expect(unboundedRes.ok).toBe(false)
    if (!unboundedRes.ok) expect(unboundedRes.reason).toBe('season_duration_exceeded')

    // 4. Stale RollPoint on Named sign-in is also rejected
    const oldNamedOpened = { point: oldWitness.point, shown: roll.openNamedRight(0, laptop.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER)!.shown }
    const staleNamedAssertion = signNamedSignIn({
      challenge: chNow,
      accountId: alice.home.accountId,
      handle: alice.home.handle,
      rollPoint: oldNamedOpened.point,
      seatProof: oldNamedOpened.shown,
      deviceKey: laptop.homeSigning,
      caps: FULL_FACET_CAPS,
    })
    const staleNamedRes = await verifySignInWithHome(chNow, staleNamedAssertion, { nowMs: now })
    expect(staleNamedRes.ok).toBe(false)
    if (!staleNamedRes.ok) expect(staleNamedRes.reason).toBe('roll_point_stale')

    roll.release()
  }, 30_000)

  it('gives an agent nothing that signs the person in, and refuses malformed or nested assertions', async () => {
    const now = Date.now()
    const place = 'space:sec-unwrap'
    const roll = MembershipRoll.create('roll-sec-unwrap')
    const aliceDev = createDeviceIdentity('Laptop'), agentDev = createDeviceIdentity('Agent'), otherDev = createDeviceIdentity('Other')
    const alice = HomeIdentity.create({ homeLogId: 'home-alice', accountId: 'ffffffff-ffff-4fff-8fff-ffffffffffff', rollLogId: roll.rollLogId, seat: 0, primaryDevice: aliceDev, atMs: now })
    roll.admitMember({ accountId: alice.home.accountId, deviceKeyIdHex: aliceDev.homeSigning.keyIdHex, changingDigest: alice.changingDigest, lastingDigest: alice.lastingDigest, paidUntilMs: now + 30 * DAY, atMs: now })
    const challenge = createSignInChallenge({ place, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, nowMs: now })
    const opened = roll.openNamedRight(0, aliceDev.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER)!
    const named = { challenge, accountId: alice.home.accountId, handle: null, rollPoint: opened.point, seatProof: opened.shown, deviceKey: aliceDev.homeSigning, caps: FULL_FACET_CAPS }
    const link = (agent: typeof agentDev, caps: FacetCaps = READ_ONLY_FACET_CAPS): SignedFacetAgentDelegation => signFacetAgentDelegation({
      issuerKey: aliceDev.homeSigning, parentKind: 'human_facet', place, agentPublicKey: agent.homeSigning.publicKey, agentKeyIdHex: agent.homeSigning.keyIdHex,
      label: 'Agent', depth: 0, caps, issuedAtMs: now, expiresAtMs: now + HOUR,
    })
    const check = async (assertion: unknown): Promise<string> => {
      const said = await verifySignInWithHome(challenge, assertion as Parameters<typeof verifySignInWithHome>[1], { nowMs: now })
      return said.ok ? said.identity.actorKind : said.reason
    }

    const parent = signNamedSignIn({ ...named, forAgentKeyIdHex: agentDev.homeSigning.keyIdHex })
    const signedIn = signAgentFacetSignIn({ challenge, parent, chain: [link(agentDev)], agentKey: agentDev.homeSigning })
    expect(await check(signedIn)).toBe('agent')
    // The agent takes the parent out and presents it as the person
    expect(await check(signedIn.parent)).toBe('invalid_device_signature')
    // Another agent of hers stands behind nothing that was signed for this one, nor behind her own sign-in
    expect(await check(signAgentFacetSignIn({ challenge, parent, chain: [link(otherDev)], agentKey: otherDev.homeSigning }))).toBe('parent_invalid_device_signature')
    expect(await check(signNamedSignIn(named))).toBe('human')
    expect(await check(signAgentFacetSignIn({ challenge, parent: signNamedSignIn(named), chain: [link(agentDev)], agentKey: agentDev.homeSigning }))).toBe('parent_invalid_device_signature')

    // An agent is no parent, and what isn't an assertion is refused and doesn't throw
    expect(await check({ ...signedIn, parent: signedIn })).toBe('malformed_assertion')
    for (const broken of [null, {}, { ...parent, kind: 'other' }, { ...parent, caps: null }, { ...parent, rollPoint: undefined }, { ...signedIn, chain: [null] }]) {
      expect(await check(broken)).toBe('malformed_assertion')
    }
    // NaN is over no limit, so it would be a way around one
    const limited: FacetCaps = { ...FULL_FACET_CAPS, spendPerDayKu: 5 }
    expect(verifyFacetAgentDelegationLink({ ...link(agentDev, limited), caps: { ...limited, spendPerDayKu: Number.NaN } }, now)).toBe(false)
    expect(await check({ ...signedIn, chain: [{ ...signedIn.chain[0]!, caps: { ...limited, spendPerDayKu: Number.NaN } }] })).toBe('malformed_assertion')
    roll.release()
  })

  it('ends an agent before its delegation does, by a key above it, and takes no delegation that lasts too long', async () => {
    const now = Date.now()
    const place = 'space:sec-agent-end'
    const roll = MembershipRoll.create('roll-sec-agent-end')
    const [laptop, agent, helper, stranger] = ['Laptop', 'Agent', 'Helper', 'Stranger'].map(label => createDeviceIdentity(label).homeSigning) as [MlDsaKeyPair, MlDsaKeyPair, MlDsaKeyPair, MlDsaKeyPair]
    const digest = (n: number): Uint8Array => new Uint8Array(32).fill(n)
    roll.admitMember({ accountId: 'alice', deviceKeyIdHex: laptop.keyIdHex, changingDigest: digest(1), lastingDigest: digest(2), paidUntilMs: now + 300 * DAY, atMs: now })
    const opened = roll.openNamedRight(0, laptop.keyIdHex, AUDIENCE_CURRENT_MEMBER)!
    const link = (issuerKey: MlDsaKeyPair, to: MlDsaKeyPair, depth: number, times: { readonly issuedAtMs?: number; readonly expiresAtMs?: number } = {}): SignedFacetAgentDelegation => signFacetAgentDelegation({
      issuerKey, parentKind: depth === 0 ? 'human_facet' : 'agent', place, agentPublicKey: to.publicKey, agentKeyIdHex: to.keyIdHex, label: 'Agent', depth, caps: FULL_FACET_CAPS, issuedAtMs: now, expiresAtMs: now + 30 * DAY, ...times,
    })
    // What the place was handed: it keeps whatever is signed, and asks by whom when the key signs in
    const kept: SignedFacetKeyRevocation[] = []
    const asked: SignInKey[] = []
    const isKeyRevoked = (key: SignInKey): boolean => {
      asked.push(key)
      return kept.some(r => r.targetKeyIdHex === key.keyIdHex && key.endedBy.includes(r.issuerKeyIdHex))
    }
    const signIn = async (chain: readonly SignedFacetAgentDelegation[], agentKey: MlDsaKeyPair, limits: { readonly maxAgentDelegationMs?: number } = {}): Promise<string> => {
      const challenge = createSignInChallenge({ place, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, nowMs: now, ...limits })
      const named = { challenge, accountId: 'alice', handle: null, rollPoint: opened.point, seatProof: opened.shown, deviceKey: laptop, caps: FULL_FACET_CAPS }
      const assertion = chain.length === 0 ? signNamedSignIn(named)
        : signAgentFacetSignIn({ challenge, parent: signNamedSignIn({ ...named, forAgentKeyIdHex: chain[0]!.agentKeyIdHex }), chain, agentKey })
      const said = await verifySignInWithHome(challenge, assertion, { nowMs: now, isKeyRevoked })
      return said.ok ? said.identity.actorKind : said.reason
    }
    const end = (issuerKey: MlDsaKeyPair, target: MlDsaKeyPair): void => {
      const revocation = signFacetKeyRevocation({ issuerKey, place, targetKeyIdHex: target.keyIdHex, revokedAtMs: now })
      expect(verifyFacetKeyRevocation(revocation, place)).toBe(true)
      expect(verifyFacetKeyRevocation(revocation, 'space:another')).toBe(false)
      expect(verifyFacetKeyRevocation({ ...revocation, targetKeyIdHex: stranger.keyIdHex }, place)).toBe(false)
      expect(verifyFacetKeyRevocation({ ...revocation, issuerKeyIdHex: (issuerKey === stranger ? laptop : stranger).keyIdHex }, place)).toBe(false)
      kept.push(revocation)
    }
    const toAgent = link(laptop, agent, 0), toHelper = link(agent, helper, 1)

    expect(await signIn([toAgent, toHelper], helper)).toBe('agent')
    expect(asked).toEqual([
      { kind: 'device', place, keyIdHex: laptop.keyIdHex, responsibleId: 'alice', markHex: null, endedBy: [laptop.keyIdHex] },
      { kind: 'agent', place, keyIdHex: agent.keyIdHex, responsibleId: 'alice', markHex: null, endedBy: [laptop.keyIdHex, agent.keyIdHex] },
      { kind: 'agent', place, keyIdHex: helper.keyIdHex, responsibleId: 'alice', markHex: null, endedBy: [laptop.keyIdHex, agent.keyIdHex, helper.keyIdHex] },
    ])
    // Neither a stranger nor somebody below may end a key
    end(stranger, agent)
    end(helper, agent)
    expect(await signIn([toAgent, toHelper], helper)).toBe('agent')
    // The person ends the helper over the agent's head, and the agent goes on
    end(laptop, helper)
    expect(await signIn([toAgent, toHelper], helper)).toBe('agent_revoked')
    expect(await signIn([toAgent], agent)).toBe('agent')
    // With the agent all below it ends
    end(laptop, agent)
    expect(await signIn([toAgent], agent)).toBe('agent_revoked')
    expect(await signIn([toAgent, link(agent, stranger, 1)], stranger)).toBe('agent_revoked')
    // And with the device everything, also in a named sign-in
    expect(await signIn([], laptop)).toBe('human')
    end(laptop, laptop)
    expect(await signIn([], laptop)).toBe('facet_device_revoked')
    expect(await signIn([toAgent], agent)).toBe('parent_facet_device_revoked')

    kept.length = 0
    expect(await signIn([link(laptop, agent, 0, { expiresAtMs: now + 32 * DAY })], agent)).toBe('agent_delegation_too_long')
    expect(await signIn([toAgent], agent, { maxAgentDelegationMs: DAY })).toBe('agent_delegation_too_long')
    expect(await signIn([link(laptop, agent, 0, { expiresAtMs: now + 40 * DAY })], agent, { maxAgentDelegationMs: 40 * DAY })).toBe('agent')
    // Dated ahead, it would last longer than it says
    expect(await signIn([link(laptop, agent, 0, { issuedAtMs: now + 20 * DAY, expiresAtMs: now + 50 * DAY })], agent)).toBe('agent_delegation_invalid')
    expect(() => link(laptop, agent, 0, { expiresAtMs: now })).toThrow(/HOME_DELEGATE/)
    roll.release()
  })

  it('writes one seat at a time into the same tree as a Roll that is made anew', () => {
    const now = Date.now()
    const roll = MembershipRoll.create('roll-sec-steps', new Uint8Array(32).fill(5))
    const digest = (n: number): Uint8Array => new Uint8Array(32).fill(n)
    const key = (n: number): string => n.toString(16).padStart(2, '0').repeat(32)
    const same = (): void => {
      const { authorityRootHex, seatsRootHex, seatsDepth, seatsCount, epoch, placeMs } = roll.latestPoint
      const anew = MembershipRoll.fromPersisted(roll.exportState())
      expect(anew.latestPoint).toMatchObject({ authorityRootHex, seatsRootHex, seatsDepth, seatsCount, epoch, placeMs })
      expect(anew.exportPublicSeatsBundle().seats).toEqual(roll.exportPublicSeatsBundle().seats)
      anew.release()
    }
    for (let n = 0; n < 5; n++) {
      roll.admitMember({ accountId: `a${n}`, handle: n % 2 === 0 ? `h${n}` : null, deviceKeyIdHex: key(n), changingDigest: digest(n), lastingDigest: digest(50 + n), paidUntilMs: now + DAY, standing: n === 3, atMs: now + n })
      same()
    }
    const steps = [
      () => roll.renewMembership(1, now + 9 * DAY, now + 10),
      () => roll.renewMembership(2, null, now + 11),
      () => roll.addDevice(0, key(20), now + 12),
      () => roll.rotateChangingSecret(3, digest(60), undefined, now + 13),
      () => roll.rotateLastingSecret(0, digest(61), digest(62), key(20), now + 14),
      () => roll.revokeMember(4, now + 15),
    ]
    for (const step of steps) { step(); same() }
    // A point is of the Roll as it is, and dated with its last change
    expect(roll.latestPoint.atMs).toBe(now + 15)
    expect(roll.latestPoint).toBe(roll.latestPoint)
    // Given back, it still says what it commits to, and goes on
    const { authorityRootHex } = roll.latestPoint
    roll.release()
    expect(roll.latestPoint.authorityRootHex).toBe(authorityRootHex)
    roll.addDevice(1, key(21), now + 16)
    same()
    const replayed = MembershipRoll.fromLog(roll.log)
    expect(replayed.latestPoint.authorityRootHex).toBe(roll.latestPoint.authorityRootHex)
    replayed.release()
    roll.release()
  })

  it('takes no minute for another, and lets no credential outlast its grant', async () => {
    const now = Date.now()
    const place = 'space:sec-minutes'
    const roll = MembershipRoll.create('roll-sec-minutes')
    const dev = createDeviceIdentity('Laptop')
    const alice = HomeIdentity.create({ homeLogId: 'home-alice', accountId: 'abababab-abab-4bab-8bab-abababababab', rollLogId: roll.rollLogId, seat: 0, primaryDevice: dev, atMs: now })
    roll.admitMember({ accountId: alice.home.accountId, deviceKeyIdHex: dev.homeSigning.keyIdHex, changingDigest: alice.changingDigest, lastingDigest: alice.lastingDigest, paidUntilMs: now + 30 * DAY, atMs: now })
    const facet = alice.home.createZkPseudonymFacet({ facetId: 'anon', label: 'Anon', atMs: now })
    alice.home.grantDeviceFacet({ deviceId: dev.deviceId, facetId: 'anon', role: 'prover', expiresAtMs: now + DAY, atMs: now })
    // A checker that believes every proof: what is refused here is refused before it
    const runtime = { statementBytes: 179, proveRaw: () => new Uint8Array(1), checkRaw: () => true, memoryBytes: () => 0 }
    const credential = await alice.home.mintZkFacetCredential({
      facetId: 'anon',
      targetDevice: { deviceId: dev.deviceId, facetKeyPair: deriveFacetDeviceKey(dev.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place, season: 's' }) },
      place, season: 's', seasonEndMs: now + 20 * DAY, publicSeatsBundle: roll.exportPublicSeatsBundle(), trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      secrets: alice.secrets, validAtMs: now, runtime,
    })
    expect(credential.seasonEndMs).toBe(now + DAY)

    const expected = { rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, place, audience: AUDIENCE_CURRENT_MEMBER, maxPseudonymsPerHuman: 1, nowMs: now, runtime }
    expect(await verifyZkFacetCredential(credential, expected)).toEqual({ ok: true })
    // A statement holds 32 bits of a minute: this one would be checked as a minute long ago, when a lapsed member still was one
    for (const validAtMinute of [credential.validAtMinute + 2 ** 32, credential.validAtMinute + 60, credential.validAtMinute + 0.5]) {
      expect(await verifyZkFacetCredential({ ...credential, validAtMinute }, expected)).toEqual({ ok: false, reason: 'membership_proof_stale' })
    }
    roll.release()
  })

  it('keeps a revoked seat empty, and continues a roll log only with its own key', () => {
    const now = Date.now()
    const seed = new Uint8Array(32).fill(7)
    const roll = MembershipRoll.create('roll-sec-revoked', seed)
    const digest = (n: number): Uint8Array => new Uint8Array(32).fill(n)
    roll.admitMember({ accountId: 'a', deviceKeyIdHex: '11'.repeat(32), changingDigest: digest(1), lastingDigest: digest(2), paidUntilMs: now + DAY, atMs: now })
    roll.revokeMember(0, now)
    const entries = roll.log.length
    expect(() => roll.renewMembership(0, now + DAY, now)).toThrow(/ROLL_SEAT_REVOKED/)
    expect(() => roll.addDevice(0, '22'.repeat(32), now)).toThrow(/ROLL_SEAT_REVOKED/)
    expect(() => roll.rotateChangingSecret(0, digest(3), undefined, now)).toThrow(/ROLL_SEAT_REVOKED/)
    expect(() => roll.rotateLastingSecret(0, digest(3), digest(4), undefined, now)).toThrow(/ROLL_SEAT_REVOKED/)
    expect(roll.log).toHaveLength(entries)
    // Nor does a log that says otherwise, though its signer wrote it
    const state = roll.exportState()
    const unheeding = MembershipRoll.fromPersisted({ ...state, members: state.members.map(m => ({ ...m, revoked: false })) })
    unheeding.renewMembership(0, now + DAY, now)
    expect(() => MembershipRoll.fromLog(unheeding.log)).toThrow(/ROLL_SEAT_REVOKED/)
    unheeding.release()

    expect(() => MembershipRoll.fromLog(roll.log, { signerSeed: digest(9) })).toThrow(/ROLL_LOG_SIGNER_MISMATCH/)
    const continued = MembershipRoll.fromLog(roll.log, { signerSeed: seed })
    expect(continued.latestPoint.seatsRootHex).toBe(roll.latestPoint.seatsRootHex)
    continued.release()
    roll.release()
  })

  it('rejects unrecognized audiences, missing trusted signer keys, and malformed hex without throwing', async () => {
    const now = Date.now()
    const place = 'space:sec-hygiene'
    const roll = MembershipRoll.create('roll-sec-hygiene')
    const laptop = createDeviceIdentity('Laptop')

    const alice = HomeIdentity.create({
      homeLogId: 'home-alice',
      accountId: 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
      rollLogId: roll.rollLogId,
      seat: 0,
      handle: 'alice',
      primaryDevice: laptop,
      atMs: now,
    })
    roll.admitMember({
      accountId: alice.home.accountId,
      homeLogId: alice.home.homeLogId,
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      standing: true,
      atMs: now,
    })

    // 1. Unrecognized audience must NOT silently downgrade to COHORT_VERIFIED_HUMAN
    expect(audienceCohortMask(AUDIENCE_ADMITTED)).toBe(1n)
    expect(audienceCohortMask(AUDIENCE_CURRENT_MEMBER)).toBe(2n)
    expect(audienceCohortMask(AUDIENCE_STANDING)).toBe(4n)
    expect(audienceForbiddenCohortMask(AUDIENCE_ADMITTED)).toBe(1n << BigInt(COHORT_AGENT))
    expect(audienceForbiddenCohortMask(AUDIENCE_CURRENT_MEMBER)).toBe(1n << BigInt(COHORT_AGENT))
    expect(audienceForbiddenCohortMask(AUDIENCE_STANDING)).toBe(1n << BigInt(COHORT_AGENT))
    expect(() => audienceCohortMask('vip_admin')).toThrow(/ROLL_AUDIENCE_UNKNOWN/)
    expect(() => audienceCohortMask('')).toThrow(/ROLL_AUDIENCE_UNKNOWN/)
    expect(() => audienceForbiddenCohortMask('vip_admin')).toThrow(/ROLL_AUDIENCE_UNKNOWN/)
    expect(() => audienceForbiddenCohortMask('')).toThrow(/ROLL_AUDIENCE_UNKNOWN/)
    expect(roll.openNamedRight(0, laptop.homeSigning.keyIdHex, 'vip_admin')).toBeNull()

    // 2. verifyRollPoint / verifyNamedRight require a non-empty trustedSignerPublicKeyHex
    const opened = roll.openNamedRight(0, laptop.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER)!
    expect(verifyRollPoint(opened.point, '')).toBe(false)
    expect(verifyRollPoint(opened.point, undefined as unknown as string)).toBe(false)
    expect(
      verifyNamedRight(
        opened.point,
        { audience: AUDIENCE_CURRENT_MEMBER, deviceKeyIdHex: laptop.homeSigning.keyIdHex, atMs: now },
        opened.shown,
        '',
      ),
    ).toBeNull()

    // 3. Malformed hex inputs never throw uncaught exceptions
    expect(verifyRollPoint({ ...opened.point, signatureHex: 'not-valid-hex!!' }, roll.signerPublicKeyHex)).toBe(false)
    expect(verifyRollLogEntry({ ...roll.log[0]!, signatureHex: 'zz' }, roll.signerPublicKeyHex)).toBe(false)
    expect(
      verifyNamedRight(
        opened.point,
        { audience: AUDIENCE_CURRENT_MEMBER, deviceKeyIdHex: 'odd-len-abc', atMs: now },
        { ...opened.shown, proofHex: 'not-hex!' },
        roll.signerPublicKeyHex,
      ),
    ).toBeNull()

    const validLink = signFacetAgentDelegation({
      issuerKey: laptop.homeSigning,
      parentKind: 'human_facet',
      place,
      agentPublicKey: laptop.homeSigning.publicKey,
      agentKeyIdHex: laptop.homeSigning.keyIdHex,
      label: 'Self',
      depth: 0,
      caps: READ_ONLY_FACET_CAPS,
      issuedAtMs: now,
      expiresAtMs: now + HOUR,
    })
    expect(verifyFacetAgentDelegationLink({ ...validLink, issuerPublicKeyHex: 'xyz' }, now)).toBe(false)
    expect(verifyFacetAgentDelegationLink({ ...validLink, agentPublicKeyHex: 'xyz' }, now)).toBe(false)
    expect(verifyFacetAgentDelegationLink({ ...validLink, signatureHex: 'xyz' }, now)).toBe(false)

    const ch = createSignInChallenge({
      place,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })
    const namedAssertion = signNamedSignIn({
      challenge: ch,
      accountId: alice.home.accountId,
      handle: alice.home.handle,
      rollPoint: opened.point,
      seatProof: opened.shown,
      deviceKey: laptop.homeSigning,
      caps: FULL_FACET_CAPS,
    })
    const badNamedHex = await verifySignInWithHome(
      ch,
      { ...namedAssertion, devicePublicKeyHex: 'not-hex!', signatureHex: 'abc' },
      { nowMs: now },
    )
    expect(badNamedHex.ok).toBe(false)
    if (!badNamedHex.ok) expect(badNamedHex.reason).toBe('malformed_hex')

    const badZkAudience = await verifyZkFacetCredential(
      {
        version: 1,
        rollPoint: opened.point,
        audience: 'vip_admin',
        place,
        facetSlot: 0,
        season: '2026-W52',
        seasonEndMs: now + DAY,
        markHex: 'zz',
        pseudonymUuid: 'not-a-uuid',
        deviceFacetPublicKeyHex: 'zz',
        deviceFacetKeyIdHex: 'zz',
        caps: FULL_FACET_CAPS,
        capsHash: '00',
        validAtMinute: Math.floor(now / 60_000),
        secretBeforeMinute: 0xffff_ffff,
        memberSinceMaxMinute: 0xffff_ffff,
        proofHex: 'zz',
      },
      {
        rollLogId: roll.rollLogId,
        trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
        place,
        audience: 'vip_admin',
        maxPseudonymsPerHuman: 1,
        nowMs: now,
      },
    )
    expect(badZkAudience.ok).toBe(false)
    if (!badZkAudience.ok) expect(badZkAudience.reason).toBe('unknown_audience')

    const badZkHex = await verifyZkFacetCredential(
      {
        version: 1,
        rollPoint: opened.point,
        audience: AUDIENCE_CURRENT_MEMBER,
        place,
        facetSlot: 0,
        season: '2026-W52',
        seasonEndMs: now + DAY,
        markHex: 'zz-not-hex',
        pseudonymUuid: 'not-a-uuid',
        deviceFacetPublicKeyHex: 'zz-not-hex',
        deviceFacetKeyIdHex: 'zz-not-hex',
        caps: FULL_FACET_CAPS,
        capsHash: validLink.capsHash,
        validAtMinute: Math.floor(now / 60_000),
        secretBeforeMinute: 0xffff_ffff,
        memberSinceMaxMinute: 0xffff_ffff,
        proofHex: 'zz-not-hex',
      },
      {
        rollLogId: roll.rollLogId,
        trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
        place,
        audience: AUDIENCE_CURRENT_MEMBER,
        maxPseudonymsPerHuman: 1,
        nowMs: now,
      },
    )
    expect(badZkHex.ok).toBe(false)

    const badRevocation = await verifyZkDeviceRevocation(
      {
        version: 1,
        rollPoint: opened.point,
        audience: 'vip_admin',
        place,
        facetSlot: 0,
        seasonEndMs: now + DAY,
        markHex: 'zz',
        targetDeviceKeyIdHex: 'zz',
        validAtMinute: Math.floor(now / 60_000),
        secretBeforeMinute: 0xffff_ffff,
        memberSinceMaxMinute: 0xffff_ffff,
        proofHex: 'zz',
      },
      {
        rollLogId: roll.rollLogId,
        trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
        place,
        audience: 'vip_admin',
      },
    )
    expect(badRevocation.ok).toBe(false)
    if (!badRevocation.ok) expect(badRevocation.reason).toBe('unknown_audience')

    const badRevocationHex = await verifyZkDeviceRevocation(
      {
        version: 1,
        rollPoint: opened.point,
        audience: AUDIENCE_CURRENT_MEMBER,
        place,
        facetSlot: 0,
        seasonEndMs: now + DAY,
        markHex: 'not-hex!',
        targetDeviceKeyIdHex: '00'.repeat(32),
        validAtMinute: Math.floor(now / 60_000),
        secretBeforeMinute: 0xffff_ffff,
        memberSinceMaxMinute: 0xffff_ffff,
        proofHex: 'not-hex!',
      },
      {
        rollLogId: roll.rollLogId,
        trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
        place,
        audience: AUDIENCE_CURRENT_MEMBER,
      },
    )
    expect(badRevocationHex.ok).toBe(false)
    if (!badRevocationHex.ok) expect(badRevocationHex.reason).toBe('malformed_hex')

    roll.release()
  })

  it('forbids COHORT_AGENT in-circuit for human ZK sign-in/revocation and rejects validAtMinute backdated before RollPoint', async () => {
    const now = Date.now()
    const place = 'space:sec-agent-cohort'
    const season = '2026-W52'
    const seasonEndMs = now + 20 * DAY
    const roll = MembershipRoll.create('roll-sec-agent-cohort')
    const humanDev = createDeviceIdentity('HumanLaptop')
    const agentSeatDev = createDeviceIdentity('AgentSeatLaptop')

    const human = HomeIdentity.create({
      homeLogId: 'home-human',
      accountId: '10101010-1010-4010-8010-101010101010',
      rollLogId: roll.rollLogId,
      seat: 0,
      primaryDevice: humanDev,
      atMs: now,
    })
    const agentHome = HomeIdentity.create({
      homeLogId: 'home-agent-seat',
      accountId: '20202020-2020-4020-8020-202020202020',
      rollLogId: roll.rollLogId,
      seat: 1,
      primaryDevice: agentSeatDev,
      atMs: now,
    })

    roll.admitMember({
      accountId: human.home.accountId,
      homeLogId: human.home.homeLogId,
      deviceKeyIdHex: humanDev.homeSigning.keyIdHex,
      changingDigest: human.changingDigest,
      lastingDigest: human.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      standing: true,
      atMs: now,
    })
    // Agent seat on the Roll: has active paidUntilMs (COHORT_CURRENT_MEMBER) AND standing (COHORT_STANDING), PLUS COHORT_AGENT!
    roll.admitMember({
      accountId: agentHome.home.accountId,
      homeLogId: agentHome.home.homeLogId,
      deviceKeyIdHex: agentSeatDev.homeSigning.keyIdHex,
      changingDigest: agentHome.changingDigest,
      lastingDigest: agentHome.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      standing: true,
      isAgent: true,
      atMs: now,
    })

    const humanFacet = human.home.createZkPseudonymFacet({ facetId: 'anon', label: 'Anon', slot: 0, atMs: now })
    human.home.grantDeviceFacet({ deviceId: humanDev.deviceId, facetId: 'anon', role: 'prover', caps: FULL_FACET_CAPS, atMs: now })
    const humanKey = deriveFacetDeviceKey(humanDev.masterSeed, { facetSalt: hexToBytes(humanFacet.saltHex), place, season })

    const agentFacet = agentHome.home.createZkPseudonymFacet({ facetId: 'anon', label: 'Anon', slot: 0, atMs: now })
    agentHome.home.grantDeviceFacet({ deviceId: agentSeatDev.deviceId, facetId: 'anon', role: 'prover', caps: FULL_FACET_CAPS, atMs: now })
    const agentKey = deriveFacetDeviceKey(agentSeatDev.masterSeed, { facetSalt: hexToBytes(agentFacet.saltHex), place, season })

    const humanWit = roll.openZkSeatWitness(0)
    const agentWit = roll.openZkSeatWitness(1)

    // 1. Verifier spy: verifyZkFacetCredential & verifyZkDeviceRevocation always bind verifier-chosen forbiddenCohortsMask = COHORT_AGENT
    const seenStatements: Uint8Array[] = []
    const spyRuntime = {
      statementBytes: 179,
      proveRaw: () => new Uint8Array(1),
      checkRaw: (stmt: Uint8Array) => { seenStatements.push(stmt.slice()); return true },
      memoryBytes: () => 0,
    }
    for (const audience of [AUDIENCE_ADMITTED, AUDIENCE_CURRENT_MEMBER, AUDIENCE_STANDING]) {
      const cred = await human.home.mintZkFacetCredential({
        facetId: 'anon',
        targetDevice: { deviceId: humanDev.deviceId, facetKeyPair: humanKey },
        place,
        season,
        seasonEndMs,
        audience,
        rollPoint: humanWit.point,
        unnamed: humanWit.unnamed,
        listWitness: humanWit.listWitness,
        secrets: human.secrets,
        validAtMs: now,
        runtime: spyRuntime,
      })
      expect(await verifyZkFacetCredential(cred, {
        rollLogId: roll.rollLogId,
        trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
        place,
        audience,
        maxPseudonymsPerHuman: 1,
        nowMs: now,
        runtime: spyRuntime,
      })).toEqual({ ok: true })
      const stmt = seenStatements.at(-1)!
      const view = new DataView(stmt.buffer, stmt.byteOffset, stmt.byteLength)
      expect(view.getBigUint64(99, true)).toBe(audienceCohortMask(audience))
      expect(view.getBigUint64(107, true)).toBe(1n << BigInt(COHORT_AGENT))

      const rev = await human.home.createZkDeviceRevocation({
        facetId: 'anon',
        place,
        seasonEndMs,
        audience,
        targetDeviceKeyIdHex: humanKey.keyIdHex,
        rollPoint: humanWit.point,
        unnamed: humanWit.unnamed,
        listWitness: humanWit.listWitness,
        rotatedSecrets: human.secrets,
        validAtMs: now,
        runtime: spyRuntime,
      })
      expect(await verifyZkDeviceRevocation(rev, {
        rollLogId: roll.rollLogId,
        trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
        place,
        audience,
        nowMs: now,
        runtime: spyRuntime,
      })).toEqual({ ok: true })
      const revStmt = seenStatements.at(-1)!
      const revView = new DataView(revStmt.buffer, revStmt.byteOffset, revStmt.byteLength)
      expect(revView.getBigUint64(99, true)).toBe(audienceCohortMask(audience))
      expect(revView.getBigUint64(107, true)).toBe(1n << BigInt(COHORT_AGENT))

      // 2. Backdating validAtMinute before rollPoint.atMs - CLOCK_SKEW_MS (even within maxRollAgeMs = 7d) is refused!
      const backdatedMin = Math.floor((now - 2 * DAY) / 60_000)
      expect(await verifyZkFacetCredential({ ...cred, validAtMinute: backdatedMin }, {
        rollLogId: roll.rollLogId,
        trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
        place,
        audience,
        maxPseudonymsPerHuman: 1,
        nowMs: now,
        runtime: spyRuntime,
      })).toEqual({ ok: false, reason: 'membership_proof_stale' })
      expect(await verifyZkDeviceRevocation({ ...rev, validAtMinute: backdatedMin }, {
        rollLogId: roll.rollLogId,
        trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
        place,
        audience,
        nowMs: now,
        runtime: spyRuntime,
      })).toEqual({ ok: false, reason: 'membership_proof_stale' })
    }

    // 2b. membershipValidUntilMs is bounded by the earlier of rollPoint.atMs and validAtMinute * MINUTE
    const slightlyEarlierMin = Math.floor((now - 3 * 60_000) / 60_000)
    const mockCred = await human.home.mintZkFacetCredential({
      facetId: 'anon',
      targetDevice: { deviceId: humanDev.deviceId, facetKeyPair: humanKey },
      place,
      season,
      seasonEndMs,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollPoint: humanWit.point,
      unnamed: humanWit.unnamed,
      listWitness: humanWit.listWitness,
      secrets: human.secrets,
      validAtMs: slightlyEarlierMin * 60_000,
      runtime: spyRuntime,
    })
    const chBound = createSignInChallenge({
      place,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })
    const boundRes = await verifySignInWithHome(
      chBound,
      signZkPseudonymSignIn({ challenge: chBound, credential: mockCred, deviceFacetKey: humanKey }),
      { nowMs: now, runtime: spyRuntime },
    )
    expect(boundRes.ok).toBe(true)
    if (boundRes.ok) {
      expect(boundRes.identity.membershipValidUntilMs).toBe(slightlyEarlierMin * 60_000 + DEFAULT_MAX_ROLL_AGE_MS)
    }

    // 3. Real Plonky3 STARK check: agent seat (holding active current_member & standing + COHORT_AGENT) MUST be rejected!
    for (const audience of [AUDIENCE_CURRENT_MEMBER, AUDIENCE_STANDING]) {
      const ch = createSignInChallenge({
        place,
        audience,
        rollLogId: roll.rollLogId,
        trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
        nowMs: now,
      })

      // Positive control: human seat 0 verifies
      const humanCred = await human.home.mintZkFacetCredential({
        facetId: 'anon',
        targetDevice: { deviceId: humanDev.deviceId, facetKeyPair: humanKey },
        place,
        season,
        seasonEndMs,
        audience,
        rollPoint: humanWit.point,
        unnamed: humanWit.unnamed,
        listWitness: humanWit.listWitness,
        secrets: human.secrets,
        validAtMs: now,
      })
      expect((await verifySignInWithHome(ch, signZkPseudonymSignIn({ challenge: ch, credential: humanCred, deviceFacetKey: humanKey }), { nowMs: now })).ok).toBe(true)

      // Attack A: agent seat via honest helper (circuit rejects COHORT_AGENT)
      const agentCred = await agentHome.home.mintZkFacetCredential({
        facetId: 'anon',
        targetDevice: { deviceId: agentSeatDev.deviceId, facetKeyPair: agentKey },
        place,
        season,
        seasonEndMs,
        audience,
        rollPoint: agentWit.point,
        unnamed: agentWit.unnamed,
        listWitness: agentWit.listWitness,
        secrets: agentHome.secrets,
        validAtMs: now,
      })
      const agentRes = await verifySignInWithHome(ch, signZkPseudonymSignIn({ challenge: ch, credential: agentCred, deviceFacetKey: agentKey }), { nowMs: now })
      expect(agentRes).toEqual({ ok: false, reason: 'invalid_zk_proof' })

      // Attack B: adversarial prover explicitly proves with forbiddenCohortsMask = 0n (STARK holds for 0n, but verifier enforces COHORT_AGENT!)
      const scope = facetScopeHash(roll.rollLogId, place, agentFacet.slot)
      const purpose = facetPurposeHash({
        action: 'bind_device',
        place,
        facetSlot: agentFacet.slot,
        devicePublicKeyHash: agentKey.keyIdHex,
        capsHash: agentCred.capsHash,
        seasonEndMs,
      })
      const validAtMinute = Math.floor(now / 60_000)
      const forgedNoForbid = await proveSeat({
        mode: 'lasting',
        seat: 1,
        unnamed: agentWit.unnamed,
        listWitness: agentWit.listWitness,
        changingSecret: agentHome.secrets.changingSecret,
        lastingSecret: agentHome.secrets.lastingSecret,
        scope,
        cohortsMask: audienceCohortMask(audience),
        forbiddenCohortsMask: 0n,
        validAtMinute,
        secretBeforeMinute: 0xffff_ffff,
        memberSinceMaxMinute: 0xffff_ffff,
        purpose,
      })
      const forgedCred = {
        ...agentCred,
        markHex: bytesToHex(forgedNoForbid.mark),
        pseudonymUuid: markToUuid(forgedNoForbid.mark),
        proofHex: bytesToHex(forgedNoForbid.proof),
      }
      const forgedRes = await verifySignInWithHome(ch, signZkPseudonymSignIn({ challenge: ch, credential: forgedCred, deviceFacetKey: agentKey }), { nowMs: now })
      expect(forgedRes).toEqual({ ok: false, reason: 'invalid_zk_proof' })

      // Attack C: agent seat forging a device revocation proof (with forbiddenCohortsMask = 0n) is also rejected
      const revPurpose = facetPurposeHash({
        action: 'revoke_device',
        place,
        facetSlot: agentFacet.slot,
        devicePublicKeyHash: agentKey.keyIdHex,
        capsHash: '0'.repeat(64),
        seasonEndMs,
        targetDeviceKeyHash: agentKey.keyIdHex,
      })
      const forgedRevBundle = await proveSeat({
        mode: 'lasting',
        seat: 1,
        unnamed: agentWit.unnamed,
        listWitness: agentWit.listWitness,
        changingSecret: agentHome.secrets.changingSecret,
        lastingSecret: agentHome.secrets.lastingSecret,
        scope,
        cohortsMask: audienceCohortMask(audience),
        forbiddenCohortsMask: 0n,
        validAtMinute,
        secretBeforeMinute: 0xffff_ffff,
        memberSinceMaxMinute: 0xffff_ffff,
        purpose: revPurpose,
      })
      const forgedRevCheck = await verifyZkDeviceRevocation({
        version: 1,
        rollPoint: agentWit.point,
        audience,
        place,
        facetSlot: agentFacet.slot,
        seasonEndMs,
        markHex: bytesToHex(forgedRevBundle.mark),
        targetDeviceKeyIdHex: agentKey.keyIdHex,
        validAtMinute,
        secretBeforeMinute: 0xffff_ffff,
        memberSinceMaxMinute: 0xffff_ffff,
        proofHex: bytesToHex(forgedRevBundle.proof),
      }, {
        rollLogId: roll.rollLogId,
        trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
        place,
        audience,
        nowMs: now,
      })
      expect(forgedRevCheck).toEqual({ ok: false, reason: 'invalid_zk_revocation_proof' })
    }

    roll.release()
  }, 90_000)
})
