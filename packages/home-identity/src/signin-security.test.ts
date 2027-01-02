import { describe, expect, it } from 'vitest'
import { blake3Sync, encodeCanonicalCbor, hexToBytes, utf8 } from '@chronolog/canonical'
import { memberChanging, memberLasting } from '@chronolog/crypto'
import {
  AUDIENCE_ADMITTED,
  AUDIENCE_CURRENT_MEMBER,
  AUDIENCE_STANDING,
  AUDIENCE_VOTING_MEMBER,
  audienceCohortMask,
  audienceForbiddenCohortMask,
  bytesToHex,
  COHORT_AGENT,
  COHORT_VOTING_MEMBER,
  createDeviceIdentity,
  createSignInChallenge,
  DEFAULT_MAX_ROLL_AGE_MS,
  deriveFacetDeviceKey,
  facetPurposeHash,
  facetScopeHash,
  FULL_FACET_CAPS,
  govPurposeHash,
  GRACE_WINDOW_MIN,
  hashFacetCaps,
  HomeIdentity,
  isValidRelyingOrigin,
  markToUuid,
  MembershipRoll,
  memberUnnamedSeat,
  MINUTE,
  NO_END,
  placeMatchesRelyingOrigin,
  proveSeat,
  READ_ONLY_FACET_CAPS,
  rollHandleCommitment,
  rollSubjectCommitment,
  signAgentFacetSignIn,
  signBytes,
  signFacetAgentDelegation,
  signFacetKeyRevocation,
  signNamedSignIn,
  signZkPseudonymSignIn,
  verifyFacetAgentDelegationLink,
  verifyFacetKeyRevocation,
  verifyNamedRight,
  verifyRollLog,
  verifyRollLogEntry,
  verifyRollPoint,
  verifySeatProof,
  verifySignInWithHome,
  verifyZkDeviceRevocation,
  verifyZkFacetCredential,
  type FacetCaps,
  type HomeSignInChallenge,
  type MlDsaKeyPair,
  type NamedSignInAssertion,
  type SignedFacetAgentDelegation,
  type SignedFacetKeyRevocation,
  type SignInKey,
} from './index.js'

const HOUR = 3_600_000
const DAY = 24 * HOUR
const RP = 'https://namlu.test'
const CHALLENGE_SIGN_DOMAIN = 'chronolog/home-signin-challenge/v1:'
const AGENT_DELEGATION_DOMAIN = 'chronolog/facet-agent-delegation/v1:'

const salt = (n: number): Uint8Array => new Uint8Array(32).fill(n)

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

    const aliceSalt = salt(1)
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(alice.home.accountId, aliceSalt),
      deviceKeyIdHex: aliceDev.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      standing: true,
      atMs: now,
    })

    const challenge = createSignInChallenge({
      rp: RP,
      place,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })

    const opened = roll.openNamedRight(0, aliceDev.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, {
      accountId: alice.home.accountId,
      subjectSalt: aliceSalt,
    })!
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
    const forgedResult = await verifySignInWithHome(challenge, forgedSignIn, { nowMs: now, expectedRp: RP })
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
    const mismatchedResult = await verifySignInWithHome(challenge, mismatchedSignIn, { nowMs: now, expectedRp: RP })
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

    const aliceSalt = salt(2)
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(alice.home.accountId, aliceSalt),
      deviceKeyIdHex: aliceDev.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      standing: true,
      atMs: now,
    })

    const challenge = createSignInChallenge({
      rp: RP,
      place,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })
    const opened = roll.openNamedRight(0, aliceDev.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, {
      accountId: alice.home.accountId,
      subjectSalt: aliceSalt,
    })!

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
      { nowMs: now, expectedRp: RP },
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
      { nowMs: now, expectedRp: RP },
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

    const aliceSalt = salt(3)
    const bobSalt = salt(4)
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(alice.home.accountId, aliceSalt),
      deviceKeyIdHex: aliceDev.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(bob.home.accountId, bobSalt),
      deviceKeyIdHex: bobDev.homeSigning.keyIdHex,
      changingDigest: bob.changingDigest,
      lastingDigest: bob.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })

    const challenge = createSignInChallenge({
      rp: RP,
      place,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })

    const aliceOpened = roll.openNamedRight(0, aliceDev.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, {
      accountId: alice.home.accountId,
      subjectSalt: aliceSalt,
    })!
    const bobOpened = roll.openNamedRight(1, bobDev.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, {
      accountId: bob.home.accountId,
      subjectSalt: bobSalt,
    })!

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
    const res1 = await verifySignInWithHome(challenge, spoof1, { nowMs: now, expectedRp: RP })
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
    const res2 = await verifySignInWithHome(challenge, spoof2, { nowMs: now, expectedRp: RP })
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
    const res3 = await verifySignInWithHome(challenge, spoof3, { nowMs: now, expectedRp: RP })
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
    const res4 = await verifySignInWithHome(challenge, spoof4, { nowMs: now, expectedRp: RP })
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
    const mitmHandle = await verifySignInWithHome(challenge, { ...validAlice, handle: 'admin' }, { nowMs: now, expectedRp: RP })
    expect(mitmHandle.ok).toBe(false)
    if (!mitmHandle.ok) expect(mitmHandle.reason).toBe('invalid_device_signature')

    // Legitimate Alice succeeds and reports handleAttested=false (no handle committed on the Roll)
    const validRes = await verifySignInWithHome(challenge, validAlice, { nowMs: now, expectedRp: RP })
    expect(validRes.ok).toBe(true)
    if (validRes.ok) {
      expect(validRes.identity.subjectId).toBe(alice.home.accountId)
      expect(validRes.identity.responsibleId).toBe(alice.home.accountId)
      expect(validRes.identity.handleAttested).toBe(false)
    }

    // Roll-attested handle: when admitted with salted `handleCommitment`, handle_slot binds it under authorityRoot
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
    const carolSubjectSalt = salt(5)
    const carolHandleSalt = salt(6)
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(carol.home.accountId, carolSubjectSalt),
      handleCommitment: rollHandleCommitment('carol', carolHandleSalt),
      deviceKeyIdHex: carolDev.homeSigning.keyIdHex,
      changingDigest: carol.changingDigest,
      lastingDigest: carol.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })
    const carolOpened = roll.openNamedRight(2, carolDev.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, {
      accountId: carol.home.accountId,
      subjectSalt: carolSubjectSalt,
      handle: 'carol',
      handleSalt: carolHandleSalt,
    })!
    expect(carolOpened.shown.handleAttested).toBe(true)
    expect(carolOpened.shown.handle).toBe('carol')
    // Wrong salt or wrong handle refuses opening a Named proof
    expect(roll.openNamedRight(2, carolDev.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, {
      accountId: carol.home.accountId,
      subjectSalt: salt(99),
    })).toBeNull()
    expect(roll.openNamedRight(2, carolDev.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, {
      accountId: carol.home.accountId,
      subjectSalt: carolSubjectSalt,
      handle: 'carol',
      handleSalt: salt(99),
      includeHandle: true,
    })).toBeNull()
    const carolAssertion = signNamedSignIn({
      challenge,
      accountId: carol.home.accountId,
      handle: 'carol',
      rollPoint: carolOpened.point,
      seatProof: carolOpened.shown,
      deviceKey: carolDev.homeSigning,
      caps: FULL_FACET_CAPS,
    })
    const carolRes = await verifySignInWithHome(challenge, carolAssertion, { nowMs: now, expectedRp: RP })
    expect(carolRes.ok).toBe(true)
    if (carolRes.ok) expect(carolRes.identity.handleAttested).toBe(true)

    // Carol cannot spoof an attested handle of 'admin' or swap salts even with her own device key!
    const carolSpoofHandle = signNamedSignIn({
      challenge,
      accountId: carol.home.accountId,
      handle: 'admin',
      rollPoint: carolOpened.point,
      seatProof: { ...carolOpened.shown, handle: 'admin' },
      deviceKey: carolDev.homeSigning,
      caps: FULL_FACET_CAPS,
    })
    const carolSpoofRes = await verifySignInWithHome(challenge, carolSpoofHandle, { nowMs: now, expectedRp: RP })
    expect(carolSpoofRes.ok).toBe(false)
    if (!carolSpoofRes.ok) expect(carolSpoofRes.reason).toBe('named_seat_proof_invalid')

    const carolBadSalt = signNamedSignIn({
      challenge,
      accountId: carol.home.accountId,
      handle: 'carol',
      rollPoint: carolOpened.point,
      seatProof: { ...carolOpened.shown, handleSaltHex: '00'.repeat(32) },
      deviceKey: carolDev.homeSigning,
      caps: FULL_FACET_CAPS,
    })
    const carolBadSaltRes = await verifySignInWithHome(challenge, carolBadSalt, { nowMs: now, expectedRp: RP })
    expect(carolBadSaltRes.ok).toBe(false)
    if (!carolBadSaltRes.ok) expect(carolBadSaltRes.reason).toBe('named_seat_proof_invalid')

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

    const aliceSalt = salt(7)
    const bobSalt = salt(8)
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(alice.home.accountId, aliceSalt),
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: oldTime + 90 * DAY,
      standing: true,
      atMs: oldTime,
    })
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(bob.home.accountId, bobSalt),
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
      rp: RP,
      place,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })

    const staleReplay = await verifySignInWithHome(
      chNow,
      signZkPseudonymSignIn({ challenge: chNow, credential: staleRollCred, deviceFacetKey: facetKey }),
      { nowMs: now, expectedRp: RP },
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
      { nowMs: now, expectedRp: RP },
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
      { nowMs: now, expectedRp: RP },
    )
    expect(unboundedRes.ok).toBe(false)
    if (!unboundedRes.ok) expect(unboundedRes.reason).toBe('season_duration_exceeded')

    // 4. Stale RollPoint on Named sign-in is also rejected
    const oldNamedOpened = {
      point: oldWitness.point,
      shown: roll.openNamedRight(0, laptop.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, {
        accountId: alice.home.accountId,
        subjectSalt: aliceSalt,
      })!.shown,
    }
    const staleNamedAssertion = signNamedSignIn({
      challenge: chNow,
      accountId: alice.home.accountId,
      handle: alice.home.handle,
      rollPoint: oldNamedOpened.point,
      seatProof: oldNamedOpened.shown,
      deviceKey: laptop.homeSigning,
      caps: FULL_FACET_CAPS,
    })
    const staleNamedRes = await verifySignInWithHome(chNow, staleNamedAssertion, { nowMs: now, expectedRp: RP })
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
    const aliceSalt = salt(9)
    roll.admitMember({ subjectCommitment: rollSubjectCommitment(alice.home.accountId, aliceSalt), deviceKeyIdHex: aliceDev.homeSigning.keyIdHex, changingDigest: alice.changingDigest, lastingDigest: alice.lastingDigest, paidUntilMs: now + 30 * DAY, atMs: now })
    const challenge = createSignInChallenge({ rp: RP, place, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, nowMs: now })
    const opened = roll.openNamedRight(0, aliceDev.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, { accountId: alice.home.accountId, subjectSalt: aliceSalt })!
    const named = { challenge, accountId: alice.home.accountId, handle: null, rollPoint: opened.point, seatProof: opened.shown, deviceKey: aliceDev.homeSigning, caps: FULL_FACET_CAPS }
    const link = (agent: typeof agentDev, caps: FacetCaps = READ_ONLY_FACET_CAPS): SignedFacetAgentDelegation => signFacetAgentDelegation({
      issuerKey: aliceDev.homeSigning, parentKind: 'human_facet', place, agentPublicKey: agent.homeSigning.publicKey, agentKeyIdHex: agent.homeSigning.keyIdHex,
      label: 'Agent', depth: 0, caps, issuedAtMs: now, expiresAtMs: now + HOUR,
    })
    const check = async (assertion: unknown): Promise<string> => {
      const said = await verifySignInWithHome(challenge, assertion as Parameters<typeof verifySignInWithHome>[1], { nowMs: now, expectedRp: RP })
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
    const aliceSalt = salt(10)
    roll.admitMember({ subjectCommitment: rollSubjectCommitment('alice', aliceSalt), deviceKeyIdHex: laptop.keyIdHex, changingDigest: digest(1), lastingDigest: digest(2), paidUntilMs: now + 300 * DAY, atMs: now })
    const opened = roll.openNamedRight(0, laptop.keyIdHex, AUDIENCE_CURRENT_MEMBER, { accountId: 'alice', subjectSalt: aliceSalt })!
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
      const challenge = createSignInChallenge({ rp: RP, place, rollLogId: roll.rollLogId, trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex, nowMs: now, ...limits })
      const named = { challenge, accountId: 'alice', handle: null, rollPoint: opened.point, seatProof: opened.shown, deviceKey: laptop, caps: FULL_FACET_CAPS }
      const assertion = chain.length === 0 ? signNamedSignIn(named)
        : signAgentFacetSignIn({ challenge, parent: signNamedSignIn({ ...named, forAgentKeyIdHex: chain[0]!.agentKeyIdHex }), chain, agentKey })
      const said = await verifySignInWithHome(challenge, assertion, { nowMs: now, expectedRp: RP, isKeyRevoked })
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
      roll.admitMember({
        subjectCommitment: rollSubjectCommitment(`a${n}`, digest(100 + n)),
        handleCommitment: n % 2 === 0 ? rollHandleCommitment(`h${n}`, digest(150 + n)) : null,
        deviceKeyIdHex: key(n),
        changingDigest: digest(n),
        lastingDigest: digest(50 + n),
        paidUntilMs: now + DAY,
        standing: n === 3,
        atMs: now + n,
      })
      same()
    }
    const steps = [
      () => roll.renewMembership(1, now + 9 * DAY, now + 10),
      () => roll.renewMembership(2, null, now + 11),
      () => roll.setStanding(1, true, now + 12),
      () => roll.setStanding(3, false, now + 13),
      () => roll.addDevice(0, key(20), now + 14),
      () => roll.rotateChangingSecret(3, digest(60), undefined, now + 15),
      () => roll.rotateLastingSecret(0, digest(61), digest(62), key(20), now + 16),
      () => roll.revokeMember(4, now + 17),
      () => roll.reinstateMember(4, {
        newChangingDigest: digest(70),
        newLastingDigest: digest(71),
        deviceKeyIdHex: key(24),
        paidUntilMs: now + 30 * DAY,
        standing: true,
        preserveContinuousTenure: true,
        atMs: now + 18,
      }),
    ]
    for (const step of steps) { step(); same() }
    // A point is of the Roll as it is, and dated with its last change
    expect(roll.latestPoint.atMs).toBe(now + 18)
    expect(roll.latestPoint).toBe(roll.latestPoint)
    // Given back, it still says what it commits to, and goes on
    const { authorityRootHex } = roll.latestPoint
    roll.release()
    expect(roll.latestPoint.authorityRootHex).toBe(authorityRootHex)
    roll.addDevice(1, key(21), now + 19)
    same()
    const replayed = MembershipRoll.fromLog(roll.log)
    expect(replayed.latestPoint.authorityRootHex).toBe(roll.latestPoint.authorityRootHex)
    replayed.release()

    // Persisted state requires exact declared Roll audiences (no legacy/migration fallback defaults)
    const persisted = roll.exportState()
    const { [AUDIENCE_VOTING_MEMBER]: _missingLost, ...incompleteLost } = persisted.audienceLost
    expect(() => MembershipRoll.fromPersisted({ ...persisted, audienceLost: incompleteLost })).toThrow(/ROLL_STATE_INVALID/)
    const { [AUDIENCE_VOTING_MEMBER]: _missingLeft, ...incompleteLeft } = persisted.audienceLeft
    expect(() => MembershipRoll.fromPersisted({ ...persisted, audienceLeft: incompleteLeft })).toThrow(/ROLL_STATE_INVALID/)
    expect(() => MembershipRoll.fromPersisted({
      ...persisted,
      audienceLost: { ...persisted.audienceLost, vip_admin: 0 },
    })).toThrow(/ROLL_STATE_INVALID/)
    expect(() => MembershipRoll.fromPersisted({
      ...persisted,
      audienceLeft: { ...persisted.audienceLeft, vip_admin: [] },
    })).toThrow(/ROLL_STATE_INVALID/)

    roll.release()
  })

  it('takes no minute for another, and lets no credential outlast its grant', async () => {
    const now = Date.now()
    const place = 'space:sec-minutes'
    const roll = MembershipRoll.create('roll-sec-minutes')
    const dev = createDeviceIdentity('Laptop')
    const alice = HomeIdentity.create({ homeLogId: 'home-alice', accountId: 'abababab-abab-4bab-8bab-abababababab', rollLogId: roll.rollLogId, seat: 0, primaryDevice: dev, atMs: now })
    roll.admitMember({ subjectCommitment: rollSubjectCommitment(alice.home.accountId, salt(11)), deviceKeyIdHex: dev.homeSigning.keyIdHex, changingDigest: alice.changingDigest, lastingDigest: alice.lastingDigest, paidUntilMs: now + 30 * DAY, atMs: now })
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

  it('keeps a revoked seat empty until reinstated, and continues a roll log only with its own key', () => {
    const now = Date.now()
    const seed = new Uint8Array(32).fill(7)
    const roll = MembershipRoll.create('roll-sec-revoked', seed)
    const digest = (n: number): Uint8Array => new Uint8Array(32).fill(n)
    roll.admitMember({ subjectCommitment: rollSubjectCommitment('a', digest(10)), deviceKeyIdHex: '11'.repeat(32), changingDigest: digest(1), lastingDigest: digest(2), paidUntilMs: now + DAY, atMs: now })
    // Reinstate is refused on an active seat
    expect(() => roll.reinstateMember(0, {
      newChangingDigest: digest(5),
      paidUntilMs: now + DAY,
      standing: false,
      preserveContinuousTenure: true,
      atMs: now,
    })).toThrow(/ROLL_SEAT_NOT_REVOKED/)
    roll.revokeMember(0, now)
    const entries = roll.log.length
    expect(() => roll.renewMembership(0, now + DAY, now)).toThrow(/ROLL_SEAT_REVOKED/)
    expect(() => roll.setStanding(0, true, now)).toThrow(/ROLL_SEAT_REVOKED/)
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

    const unheedingStanding = MembershipRoll.fromPersisted({ ...state, members: state.members.map(m => ({ ...m, revoked: false })) })
    unheedingStanding.setStanding(0, true, now)
    expect(() => MembershipRoll.fromLog(unheedingStanding.log)).toThrow(/ROLL_SEAT_REVOKED/)
    unheedingStanding.release()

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
    const aliceSalt = salt(12)
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(alice.home.accountId, aliceSalt),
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
    expect(audienceCohortMask(AUDIENCE_VOTING_MEMBER)).toBe(16n)
    expect(audienceForbiddenCohortMask(AUDIENCE_ADMITTED)).toBe(1n << BigInt(COHORT_AGENT))
    expect(audienceForbiddenCohortMask(AUDIENCE_CURRENT_MEMBER)).toBe(1n << BigInt(COHORT_AGENT))
    expect(audienceForbiddenCohortMask(AUDIENCE_STANDING)).toBe(1n << BigInt(COHORT_AGENT))
    expect(audienceForbiddenCohortMask(AUDIENCE_VOTING_MEMBER)).toBe(1n << BigInt(COHORT_AGENT))
    expect(() => audienceCohortMask('vip_admin')).toThrow(/ROLL_AUDIENCE_UNKNOWN/)
    expect(() => audienceCohortMask('')).toThrow(/ROLL_AUDIENCE_UNKNOWN/)
    expect(() => audienceForbiddenCohortMask('vip_admin')).toThrow(/ROLL_AUDIENCE_UNKNOWN/)
    expect(() => audienceForbiddenCohortMask('')).toThrow(/ROLL_AUDIENCE_UNKNOWN/)
    expect(roll.openNamedRight(0, laptop.homeSigning.keyIdHex, 'vip_admin', { accountId: alice.home.accountId, subjectSalt: aliceSalt })).toBeNull()

    // 2. verifyRollPoint / verifyNamedRight require a non-empty trustedSignerPublicKeyHex
    const opened = roll.openNamedRight(0, laptop.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, { accountId: alice.home.accountId, subjectSalt: aliceSalt })!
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
      rp: RP,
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
      { nowMs: now, expectedRp: RP },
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
      subjectCommitment: rollSubjectCommitment(human.home.accountId, salt(21)),
      deviceKeyIdHex: humanDev.homeSigning.keyIdHex,
      changingDigest: human.changingDigest,
      lastingDigest: human.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      standing: true,
      atMs: now,
    })
    // Agent seat on the Roll: has active paidUntilMs (COHORT_CURRENT_MEMBER) AND standing (COHORT_STANDING), PLUS COHORT_AGENT!
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(agentHome.home.accountId, salt(22)),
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
    for (const audience of [AUDIENCE_ADMITTED, AUDIENCE_CURRENT_MEMBER, AUDIENCE_STANDING, AUDIENCE_VOTING_MEMBER]) {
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
      rp: RP,
      place,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })
    const boundRes = await verifySignInWithHome(
      chBound,
      signZkPseudonymSignIn({ challenge: chBound, credential: mockCred, deviceFacetKey: humanKey }),
      { nowMs: now, expectedRp: RP, runtime: spyRuntime },
    )
    expect(boundRes.ok).toBe(true)
    if (boundRes.ok) {
      expect(boundRes.identity.membershipValidUntilMs).toBe(slightlyEarlierMin * 60_000 + DEFAULT_MAX_ROLL_AGE_MS)
    }

    // 3. Real Plonky3 STARK check: agent seat (holding active current_member & standing + COHORT_AGENT) MUST be rejected!
    for (const audience of [AUDIENCE_CURRENT_MEMBER, AUDIENCE_STANDING]) {
      const ch = createSignInChallenge({
        rp: RP,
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
      expect((await verifySignInWithHome(ch, signZkPseudonymSignIn({ challenge: ch, credential: humanCred, deviceFacetKey: humanKey }), { nowMs: now, expectedRp: RP })).ok).toBe(true)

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
      const agentRes = await verifySignInWithHome(ch, signZkPseudonymSignIn({ challenge: ch, credential: agentCred, deviceFacetKey: agentKey }), { nowMs: now, expectedRp: RP })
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
      const forgedRes = await verifySignInWithHome(ch, signZkPseudonymSignIn({ challenge: ch, credential: forgedCred, deviceFacetKey: agentKey }), { nowMs: now, expectedRp: RP })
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

  it('binds relying origin rp in all Sign in with Home assertions and blocks cross-RP replay and URL place spoofing', async () => {
    const now = Date.now()
    const rpNamlu = 'https://namlu.example'
    const rpEvil = 'https://evil.example'
    const place = 'space:shared-place'
    const season = '2027-W01'

    // 1. Relying origin normalization and HTTPS / loopback rules
    for (const valid of [
      'https://namlu.example',
      'https://namlu.example:8443',
      'http://localhost:3000',
      'http://app.localhost:8080',
      'http://127.0.0.1:8787',
      'http://[::1]:3000',
    ]) {
      expect(isValidRelyingOrigin(valid)).toBe(true)
    }
    for (const invalid of [
      '',
      ' ',
      'https://namlu.example/',
      'https://namlu.example/path',
      'https://namlu.example?q=1',
      'https://namlu.example#frag',
      'https://namlu.example:443',
      'https://NAMLU.example',
      'https://user:pass@namlu.example',
      'http://namlu.example',
      'http://evil.localhost.attacker.com',
      'http://127.evil.com',
      'javascript:alert(1)',
      'space:shared-place',
      ' https://namlu.example',
    ]) {
      expect(isValidRelyingOrigin(invalid)).toBe(false)
    }

    // URL place vs rp checks
    expect(placeMatchesRelyingOrigin('space:shared-place', rpNamlu)).toBe(true)
    expect(placeMatchesRelyingOrigin('https://namlu.example', rpNamlu)).toBe(true)
    expect(placeMatchesRelyingOrigin('https://namlu.example/login', rpNamlu)).toBe(true)
    expect(placeMatchesRelyingOrigin('https://namlu.example', rpEvil)).toBe(false)
    expect(placeMatchesRelyingOrigin('HTTPS://namlu.example', rpEvil)).toBe(false)
    expect(placeMatchesRelyingOrigin(' https://namlu.example', rpNamlu)).toBe(false)
    expect(placeMatchesRelyingOrigin('https://namlu.example:8443', rpNamlu)).toBe(false)
    expect(placeMatchesRelyingOrigin('http://namlu.example', rpNamlu)).toBe(false)
    expect(placeMatchesRelyingOrigin('https://[broken', rpNamlu)).toBe(false)

    const roll = MembershipRoll.create('roll-sec-rp')
    const laptop = createDeviceIdentity('Laptop')
    const agentDev = createDeviceIdentity('Agent')
    const alice = HomeIdentity.create({
      homeLogId: 'home-alice-rp',
      accountId: '12121212-1212-4121-8121-121212121212',
      rollLogId: roll.rollLogId,
      seat: 0,
      handle: 'alice',
      primaryDevice: laptop,
      atMs: now,
    })
    const aliceSalt = salt(31)
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(alice.home.accountId, aliceSalt),
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      standing: true,
      atMs: now,
    })

    // 2. createSignInChallenge refuses invalid rp and mismatched URL places
    expect(() => createSignInChallenge({
      rp: 'http://evil.example',
      place,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })).toThrow(/HOME_RP_INVALID/)
    expect(() => createSignInChallenge({
      rp: rpEvil,
      place: 'https://namlu.example',
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })).toThrow(/HOME_PLACE_RP_MISMATCH/)

    // 3. Cross-RP replay attack for Named, ZK Pseudonym, AND Agent (both parent and leaf)
    const chNamlu = createSignInChallenge({
      rp: rpNamlu,
      place,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })
    // Same nonce, same place, different relying origin!
    const chEvil: HomeSignInChallenge = { ...chNamlu, rp: rpEvil }

    const opened = roll.openNamedRight(0, laptop.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, {
      accountId: alice.home.accountId,
      subjectSalt: aliceSalt,
    })!

    // 3a. Named assertion signed for rpEvil cannot verify for rpNamlu (even if assertion.rp is rewritten)
    const namedEvil = signNamedSignIn({
      challenge: chEvil,
      accountId: alice.home.accountId,
      handle: null,
      rollPoint: opened.point,
      seatProof: opened.shown,
      deviceKey: laptop.homeSigning,
      caps: FULL_FACET_CAPS,
    })
    expect(await verifySignInWithHome(chEvil, namedEvil, { nowMs: now, expectedRp: rpEvil })).toMatchObject({
      ok: true,
      identity: { rp: rpEvil },
    })
    expect(await verifySignInWithHome(chEvil, namedEvil, { nowMs: now, expectedRp: rpNamlu })).toEqual({ ok: false, reason: 'rp_mismatch' })
    expect(await verifySignInWithHome(chEvil, namedEvil, { nowMs: now, expectedRp: 'http://evil.example' })).toEqual({ ok: false, reason: 'rp_mismatch' })
    expect(await verifySignInWithHome(chEvil, namedEvil, { nowMs: now, expectedRp: '' })).toEqual({ ok: false, reason: 'rp_mismatch' })
    expect(await verifySignInWithHome(chNamlu, namedEvil, { nowMs: now, expectedRp: rpNamlu })).toEqual({ ok: false, reason: 'rp_mismatch' })
    expect(await verifySignInWithHome(chNamlu, { ...namedEvil, rp: rpNamlu }, { nowMs: now, expectedRp: rpNamlu })).toEqual({
      ok: false,
      reason: 'invalid_device_signature',
    })
    // Missing rp on wire is rejected as malformed
    const { rp: _dropRp, ...namedWithoutRp } = namedEvil
    expect(await verifySignInWithHome(chEvil, namedWithoutRp as unknown as NamedSignInAssertion, { nowMs: now, expectedRp: rpEvil })).toEqual({
      ok: false,
      reason: 'malformed_assertion',
    })

    // 3b. ZK Pseudonym assertion signed for rpEvil cannot verify for rpNamlu
    const facet = alice.home.createZkPseudonymFacet({ facetId: 'anon', label: 'Anon', slot: 0, atMs: now })
    alice.home.grantDeviceFacet({ deviceId: laptop.deviceId, facetId: 'anon', role: 'prover', caps: FULL_FACET_CAPS, atMs: now })
    const facetKey = deriveFacetDeviceKey(laptop.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place, season })
    const runtime = { statementBytes: 179, proveRaw: () => new Uint8Array(1), checkRaw: () => true, memoryBytes: () => 0 }
    const cred = await alice.home.mintZkFacetCredential({
      facetId: 'anon',
      targetDevice: { deviceId: laptop.deviceId, facetKeyPair: facetKey },
      place,
      season,
      seasonEndMs: now + 7 * DAY,
      publicSeatsBundle: roll.exportPublicSeatsBundle(),
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      secrets: alice.secrets,
      validAtMs: now,
      runtime,
    })
    const zkEvil = signZkPseudonymSignIn({ challenge: chEvil, credential: cred, deviceFacetKey: facetKey })
    expect(await verifySignInWithHome(chEvil, zkEvil, { nowMs: now, expectedRp: rpEvil, runtime })).toMatchObject({
      ok: true,
      identity: { rp: rpEvil },
    })
    expect(await verifySignInWithHome(chNamlu, zkEvil, { nowMs: now, expectedRp: rpNamlu, runtime })).toEqual({ ok: false, reason: 'rp_mismatch' })
    expect(await verifySignInWithHome(chNamlu, { ...zkEvil, rp: rpNamlu }, { nowMs: now, expectedRp: rpNamlu, runtime })).toEqual({
      ok: false,
      reason: 'invalid_device_signature',
    })

    // 3c. Agent assertion: BOTH parent AND leaf agent signatures bind rp
    const link = signFacetAgentDelegation({
      issuerKey: laptop.homeSigning,
      parentKind: 'human_facet',
      place,
      agentPublicKey: agentDev.homeSigning.publicKey,
      agentKeyIdHex: agentDev.homeSigning.keyIdHex,
      label: 'Agent',
      depth: 0,
      caps: READ_ONLY_FACET_CAPS,
      issuedAtMs: now,
      expiresAtMs: now + HOUR,
    })
    const parentEvil = signNamedSignIn({
      challenge: chEvil,
      accountId: alice.home.accountId,
      handle: null,
      rollPoint: opened.point,
      seatProof: opened.shown,
      deviceKey: laptop.homeSigning,
      caps: FULL_FACET_CAPS,
      forAgentKeyIdHex: agentDev.homeSigning.keyIdHex,
    })
    const parentNamlu = signNamedSignIn({
      challenge: chNamlu,
      accountId: alice.home.accountId,
      handle: null,
      rollPoint: opened.point,
      seatProof: opened.shown,
      deviceKey: laptop.homeSigning,
      caps: FULL_FACET_CAPS,
      forAgentKeyIdHex: agentDev.homeSigning.keyIdHex,
    })
    const agentEvil = signAgentFacetSignIn({ challenge: chEvil, parent: parentEvil, chain: [link], agentKey: agentDev.homeSigning })
    expect(await verifySignInWithHome(chEvil, agentEvil, { nowMs: now, expectedRp: rpEvil })).toMatchObject({
      ok: true,
      identity: { rp: rpEvil, actorKind: 'agent' },
    })
    expect(await verifySignInWithHome(chNamlu, agentEvil, { nowMs: now, expectedRp: rpNamlu })).toEqual({ ok: false, reason: 'rp_mismatch' })
    expect(await verifySignInWithHome(chNamlu, {
      ...agentEvil,
      rp: rpNamlu,
      parent: { ...parentEvil, rp: rpNamlu },
    }, { nowMs: now, expectedRp: rpNamlu })).toEqual({ ok: false, reason: 'parent_invalid_device_signature' })
    // Even with a valid parent signed for rpNamlu, leaf signature signed for rpEvil MUST fail!
    expect(await verifySignInWithHome(chNamlu, {
      ...agentEvil,
      rp: rpNamlu,
      parent: parentNamlu,
    }, { nowMs: now, expectedRp: rpNamlu })).toEqual({ ok: false, reason: 'invalid_agent_signature' })

    // 4. Forged challenge with URL place !== rp is refused by signer AND by verifier even with a hand-crafted valid signature!
    const forgedCh: HomeSignInChallenge = { ...chEvil, place: 'https://namlu.example' }
    expect(() => signNamedSignIn({
      challenge: forgedCh,
      accountId: alice.home.accountId,
      handle: null,
      rollPoint: opened.point,
      seatProof: opened.shown,
      deviceKey: laptop.homeSigning,
      caps: FULL_FACET_CAPS,
    })).toThrow(/HOME_PLACE_RP_MISMATCH/)
    const forgedPayload = encodeCanonicalCbor([
      'named',
      ['rp', forgedCh.rp],
      forgedCh.place,
      forgedCh.audience,
      forgedCh.nonce,
      alice.home.accountId,
      null,
      laptop.homeSigning.keyIdHex,
      hashFacetCaps(FULL_FACET_CAPS),
    ])
    const forgedNamed: NamedSignInAssertion = {
      ...namedEvil,
      rp: forgedCh.rp,
      place: forgedCh.place,
      signatureHex: bytesToHex(signBytes(laptop.homeSigning, CHALLENGE_SIGN_DOMAIN, forgedPayload)),
    }
    expect(await verifySignInWithHome(forgedCh, forgedNamed, { nowMs: now, expectedRp: rpEvil })).toEqual({ ok: false, reason: 'place_rp_mismatch' })
    expect(await verifySignInWithHome({ ...chEvil, rp: 'http://evil.example' }, { ...namedEvil, rp: 'http://evil.example' }, { nowMs: now, expectedRp: 'http://evil.example' })).toEqual({
      ok: false,
      reason: 'invalid_rp',
    })

    // 5. URL place whose origin matches rp verifies cleanly
    const originCh = createSignInChallenge({
      rp: rpNamlu,
      place: 'https://namlu.example/login',
      audience: AUDIENCE_CURRENT_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      nowMs: now,
    })
    const originAssertion = signNamedSignIn({
      challenge: originCh,
      accountId: alice.home.accountId,
      handle: null,
      rollPoint: opened.point,
      seatProof: opened.shown,
      deviceKey: laptop.homeSigning,
      caps: FULL_FACET_CAPS,
    })
    expect(await verifySignInWithHome(originCh, originAssertion, { nowMs: now, expectedRp: rpNamlu })).toMatchObject({
      ok: true,
      identity: { rp: rpNamlu, subjectId: alice.home.accountId },
    })

    roll.release()
  })

  it('stores zero account id, handle, homeLogId, or unsalted digests in MembershipRoll entries, state, and bundles', () => {
    const now = Date.now()
    const accountId = '99999999-9999-4999-8999-999999999999'
    const handle = 'secret_alice_handle'
    const homeLogId = 'home-log-private-identifier-xyz'
    const subjectSaltA = salt(41)
    const subjectSaltB = salt(42)
    const handleSaltA = salt(43)
    const handleSaltB = salt(44)
    const laptop = createDeviceIdentity('Laptop')
    const digest = (n: number): Uint8Array => new Uint8Array(32).fill(n)

    const rollA = MembershipRoll.create('roll-pii-a')
    const rollB = MembershipRoll.create('roll-pii-b')

    const subjA = rollSubjectCommitment(accountId, subjectSaltA)
    const subjB = rollSubjectCommitment(accountId, subjectSaltB)
    const hdlA = rollHandleCommitment(handle, handleSaltA)
    const hdlB = rollHandleCommitment(handle, handleSaltB)

    // Salted commitments are dictionary-resistant and domain-separated
    expect(bytesToHex(subjA)).not.toBe(bytesToHex(subjB))
    expect(bytesToHex(hdlA)).not.toBe(bytesToHex(hdlB))
    expect(bytesToHex(subjA)).not.toBe(bytesToHex(blake3Sync(utf8(accountId))))
    expect(bytesToHex(hdlA)).not.toBe(bytesToHex(blake3Sync(utf8(handle))))
    expect(bytesToHex(rollSubjectCommitment('same', subjectSaltA))).not.toBe(bytesToHex(rollHandleCommitment('same', subjectSaltA)))

    rollA.admitMember({
      subjectCommitment: subjA,
      handleCommitment: hdlA,
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: digest(1),
      lastingDigest: digest(2),
      paidUntilMs: now + 30 * DAY,
      standing: true,
      atMs: now,
    })
    rollB.admitMember({
      subjectCommitment: subjB,
      handleCommitment: hdlB,
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: digest(1),
      lastingDigest: digest(2),
      paidUntilMs: now + 30 * DAY,
      standing: true,
      atMs: now,
    })

    // Duplicate subjectCommitment is refused
    expect(() => rollA.admitMember({
      subjectCommitment: subjA,
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: digest(3),
      lastingDigest: digest(4),
      paidUntilMs: now + 30 * DAY,
      atMs: now + 1000,
    })).toThrow(/ROLL_MEMBER_EXISTS/)

    // Scan serialized log, persisted state, and public bundle for ZERO PII and ZERO salts / unsalted digests
    const dumps = [
      JSON.stringify(rollA.log),
      JSON.stringify(rollA.exportState()),
      JSON.stringify(rollA.exportPublicSeatsBundle()),
    ]
    const forbidden = [
      accountId,
      handle,
      homeLogId,
      bytesToHex(subjectSaltA),
      bytesToHex(handleSaltA),
      bytesToHex(blake3Sync(utf8(accountId))),
      bytesToHex(blake3Sync(utf8(handle))),
    ]
    for (const dump of dumps) {
      for (const secret of forbidden) {
        expect(dump).not.toContain(secret)
      }
    }

    const member0 = rollA.getMember(0)!
    const admitAction = rollA.log[0]!.action
    for (const key of ['accountId', 'handle', 'homeLogId']) {
      expect(key in member0).toBe(false)
      expect(key in admitAction).toBe(false)
    }

    expect(rollA.findMemberBySubjectCommitment(bytesToHex(subjA))?.seat).toBe(0)
    rollA.release()
    rollB.release()
  })

  it('supports set_standing and same-seat reinstate with secret rotation, tenure rules, and deterministic replay', async () => {
    const t0 = Math.floor(Date.now() / MINUTE) * MINUTE - 60 * DAY
    const roll = MembershipRoll.create('roll-sec-lifecycle')
    const devOld = createDeviceIdentity('OldLaptop')
    const devNew = createDeviceIdentity('RecoveredLaptop')
    const agentDev = createDeviceIdentity('Bot')
    const aliceSalt = salt(51)
    const botSalt = salt(52)

    const alice = HomeIdentity.create({
      homeLogId: 'home-alice-life',
      accountId: '34343434-3434-4343-8343-343434343434',
      rollLogId: roll.rollLogId,
      seat: 0,
      handle: 'alice',
      primaryDevice: devOld,
      atMs: t0,
    })
    const bot = HomeIdentity.create({
      homeLogId: 'home-bot',
      accountId: '56565656-5656-4565-8565-565656565656',
      rollLogId: roll.rollLogId,
      seat: 1,
      primaryDevice: agentDev,
      atMs: t0,
    })

    const aliceRec0 = roll.admitMember({
      subjectCommitment: rollSubjectCommitment(alice.home.accountId, aliceSalt),
      deviceKeyIdHex: devOld.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: t0 + 90 * DAY,
      standing: false,
      atMs: t0,
    })
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(bot.home.accountId, botSalt),
      deviceKeyIdHex: agentDev.homeSigning.keyIdHex,
      changingDigest: bot.changingDigest,
      lastingDigest: bot.lastingDigest,
      paidUntilMs: t0 + 90 * DAY,
      standing: false,
      isAgent: true,
      atMs: t0,
    })
    const originalContinuous = aliceRec0.continuousSinceMin

    // 1. set_standing toggles COHORT_STANDING without disturbing tenure, secrets, or devices
    const scopeStanding = facetScopeHash(roll.rollLogId, 'gov:standing-check', 0)
    const purposeStanding = govPurposeHash({
      action: 'jury_join',
      govLogId: 'gov-1',
      roundId: 'jury-1',
      payloadHash: new Uint8Array(32).fill(0x11),
    })

    // Before setStanding(0, true): Named and ZK proofs for AUDIENCE_STANDING fail
    expect(roll.openNamedRight(0, devOld.homeSigning.keyIdHex, AUDIENCE_STANDING, {
      accountId: alice.home.accountId,
      subjectSalt: aliceSalt,
    })).toBeNull()
    const witBefore = roll.openZkSeatWitness(0)
    const proofBefore = await proveSeat({
      mode: 'lasting',
      seat: 0,
      unnamed: witBefore.unnamed,
      listWitness: witBefore.listWitness,
      changingSecret: alice.secrets.changingSecret,
      lastingSecret: alice.secrets.lastingSecret,
      scope: scopeStanding,
      cohortsMask: audienceCohortMask(AUDIENCE_STANDING),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_STANDING),
      validAtMinute: Math.floor((t0 + 40 * DAY) / MINUTE),
      purpose: purposeStanding,
    })
    expect(await verifySeatProof({
      mode: 'lasting',
      depth: witBefore.listWitness.depth,
      seatsRoot: witBefore.listWitness.root,
      mark: proofBefore.mark,
      scope: scopeStanding,
      cohortsMask: audienceCohortMask(AUDIENCE_STANDING),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_STANDING),
      validAtMinute: Math.floor((t0 + 40 * DAY) / MINUTE),
      purpose: purposeStanding,
    }, proofBefore.proof)).toBe(false)

    // Enable standing
    const withStanding = roll.setStanding(0, true, t0 + 40 * DAY)
    expect(withStanding.standing).toBe(true)
    expect(withStanding.continuousSinceMin).toBe(originalContinuous)
    expect(withStanding.seatCommitmentHex).toBe(aliceRec0.seatCommitmentHex)
    expect(withStanding.devices).toEqual([devOld.homeSigning.keyIdHex])
    expect(roll.openNamedRight(0, devOld.homeSigning.keyIdHex, AUDIENCE_STANDING, {
      accountId: alice.home.accountId,
      subjectSalt: aliceSalt,
    })).not.toBeNull()
    const witStanding = roll.openZkSeatWitness(0)
    const proofStanding = await proveSeat({
      mode: 'lasting',
      seat: 0,
      unnamed: witStanding.unnamed,
      listWitness: witStanding.listWitness,
      changingSecret: alice.secrets.changingSecret,
      lastingSecret: alice.secrets.lastingSecret,
      scope: scopeStanding,
      cohortsMask: audienceCohortMask(AUDIENCE_STANDING),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_STANDING),
      validAtMinute: Math.floor((t0 + 40 * DAY) / MINUTE),
      purpose: purposeStanding,
    })
    expect(await verifySeatProof({
      mode: 'lasting',
      depth: witStanding.listWitness.depth,
      seatsRoot: witStanding.listWitness.root,
      mark: proofStanding.mark,
      scope: scopeStanding,
      cohortsMask: audienceCohortMask(AUDIENCE_STANDING),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_STANDING),
      validAtMinute: Math.floor((t0 + 40 * DAY) / MINUTE),
      purpose: purposeStanding,
    }, proofStanding.proof)).toBe(true)
    const originalMarkHex = bytesToHex(proofStanding.mark)

    // Remove standing -> audienceLost updated; tenure & voting cohort remain intact
    const withoutStanding = roll.setStanding(0, false, t0 + 41 * DAY)
    expect(withoutStanding.standing).toBe(false)
    expect(withoutStanding.continuousSinceMin).toBe(originalContinuous)
    expect(roll.openNamedRight(0, devOld.homeSigning.keyIdHex, AUDIENCE_STANDING, {
      accountId: alice.home.accountId,
      subjectSalt: aliceSalt,
    })).toBeNull()
    expect(roll.openNamedRight(0, devOld.homeSigning.keyIdHex, AUDIENCE_VOTING_MEMBER, {
      accountId: alice.home.accountId,
      subjectSalt: aliceSalt,
    })).not.toBeNull()

    // 2. Revoke seat 0 (e.g., account recovery), then reinstate ON THE EXACT SAME SEAT within grace window
    const tRevoke = t0 + 45 * DAY
    roll.revokeMember(0, tRevoke)
    expect(roll.getMember(0)?.revoked).toBe(true)
    expect(roll.seatCount).toBe(2)

    const tReinstate1 = tRevoke + 5 * DAY // 5 days <= 14-day grace
    const freshChanging1 = globalThis.crypto.getRandomValues(new Uint8Array(32))
    const reinstated1 = roll.reinstateMember(0, {
      newChangingDigest: memberChanging(freshChanging1),
      // Keep lastingDigest -> mark M survives on seat 0!
      deviceKeyIdHex: devNew.homeSigning.keyIdHex,
      paidUntilMs: tReinstate1 + 30 * DAY,
      standing: true,
      preserveContinuousTenure: true,
      atMs: tReinstate1,
    })
    expect(reinstated1.seat).toBe(0)
    expect(roll.seatCount).toBe(2) // NO second seat allocated!
    expect(reinstated1.revoked).toBe(false)
    expect(reinstated1.verifiedHuman).toBe(true)
    expect(reinstated1.standing).toBe(true)
    expect(reinstated1.continuousSinceMin).toBe(originalContinuous) // Preserved within grace!
    expect(reinstated1.devices).toEqual([devNew.homeSigning.keyIdHex])
    // Old stolen device is NOT restored
    expect(roll.openNamedRight(0, devOld.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, {
      accountId: alice.home.accountId,
      subjectSalt: aliceSalt,
    })).toBeNull()
    expect(roll.openNamedRight(0, devNew.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, {
      accountId: alice.home.accountId,
      subjectSalt: aliceSalt,
    })).not.toBeNull()

    // Stolen old s_changing CANNOT prove against the reinstated Roll root!
    const witReinstated1 = roll.openZkSeatWitness(0)
    const staleSecretProof = await proveSeat({
      mode: 'lasting',
      seat: 0,
      unnamed: witReinstated1.unnamed,
      listWitness: witReinstated1.listWitness,
      changingSecret: alice.secrets.changingSecret, // stale!
      lastingSecret: alice.secrets.lastingSecret,
      scope: scopeStanding,
      cohortsMask: audienceCohortMask(AUDIENCE_VOTING_MEMBER),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_VOTING_MEMBER),
      validAtMinute: Math.floor(tReinstate1 / MINUTE),
      purpose: purposeStanding,
    })
    expect(await verifySeatProof({
      mode: 'lasting',
      depth: witReinstated1.listWitness.depth,
      seatsRoot: witReinstated1.listWitness.root,
      mark: staleSecretProof.mark,
      scope: scopeStanding,
      cohortsMask: audienceCohortMask(AUDIENCE_VOTING_MEMBER),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_VOTING_MEMBER),
      validAtMinute: Math.floor(tReinstate1 / MINUTE),
      purpose: purposeStanding,
    }, staleSecretProof.proof)).toBe(false)

    // New s_changing + preserved s_lasting SUCCEEDS and keeps the exact same mark M and continuous tenure!
    const freshProof1 = await proveSeat({
      mode: 'lasting',
      seat: 0,
      unnamed: witReinstated1.unnamed,
      listWitness: witReinstated1.listWitness,
      changingSecret: freshChanging1,
      lastingSecret: alice.secrets.lastingSecret,
      scope: scopeStanding,
      cohortsMask: audienceCohortMask(AUDIENCE_VOTING_MEMBER),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_VOTING_MEMBER),
      validAtMinute: Math.floor(tReinstate1 / MINUTE),
      memberSinceMaxMinute: Math.floor((tReinstate1 - 30 * DAY) / MINUTE),
      purpose: purposeStanding,
    })
    expect(bytesToHex(freshProof1.mark)).toBe(originalMarkHex)
    expect(await verifySeatProof({
      mode: 'lasting',
      depth: witReinstated1.listWitness.depth,
      seatsRoot: witReinstated1.listWitness.root,
      mark: freshProof1.mark,
      scope: scopeStanding,
      cohortsMask: audienceCohortMask(AUDIENCE_VOTING_MEMBER),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_VOTING_MEMBER),
      validAtMinute: Math.floor(tReinstate1 / MINUTE),
      memberSinceMaxMinute: Math.floor((tReinstate1 - 30 * DAY) / MINUTE),
      purpose: purposeStanding,
    }, freshProof1.proof)).toBe(true)

    // 3. Revoke again and reinstate with preserveContinuousTenure: false (unban) + rotated s_lasting
    const tRevoke2 = tReinstate1 + 2 * DAY
    roll.revokeMember(0, tRevoke2)
    const tUnban = tRevoke2 + DAY // even 1 day later, preserveContinuousTenure=false resets tenure!
    const freshChanging2 = globalThis.crypto.getRandomValues(new Uint8Array(32))
    const freshLasting2 = globalThis.crypto.getRandomValues(new Uint8Array(32))
    const reinstated2 = roll.reinstateMember(0, {
      newChangingDigest: memberChanging(freshChanging2),
      newLastingDigest: memberLasting(freshLasting2),
      deviceKeyIdHex: devNew.homeSigning.keyIdHex,
      paidUntilMs: tUnban + 30 * DAY,
      standing: false,
      preserveContinuousTenure: false,
      atMs: tUnban,
    })
    expect(reinstated2.seat).toBe(0)
    expect(reinstated2.continuousSinceMin).toBeGreaterThan(originalContinuous)
    const witReinstated2 = roll.openZkSeatWitness(0)
    // Old s_lasting fails, new s_lasting produces new mark M' and fails 30-day tenure check
    const proofAfterUnban = await proveSeat({
      mode: 'lasting',
      seat: 0,
      unnamed: witReinstated2.unnamed,
      listWitness: witReinstated2.listWitness,
      changingSecret: freshChanging2,
      lastingSecret: freshLasting2,
      scope: scopeStanding,
      cohortsMask: audienceCohortMask(AUDIENCE_VOTING_MEMBER),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_VOTING_MEMBER),
      validAtMinute: Math.floor(tUnban / MINUTE),
      memberSinceMaxMinute: Math.floor((tUnban - 30 * DAY) / MINUTE),
      purpose: purposeStanding,
    })
    expect(bytesToHex(proofAfterUnban.mark)).not.toBe(originalMarkHex)
    expect(await verifySeatProof({
      mode: 'lasting',
      depth: witReinstated2.listWitness.depth,
      seatsRoot: witReinstated2.listWitness.root,
      mark: proofAfterUnban.mark,
      scope: scopeStanding,
      cohortsMask: audienceCohortMask(AUDIENCE_VOTING_MEMBER),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_VOTING_MEMBER),
      validAtMinute: Math.floor(tUnban / MINUTE),
      memberSinceMaxMinute: Math.floor((tUnban - 30 * DAY) / MINUTE),
      purpose: purposeStanding,
    }, proofAfterUnban.proof)).toBe(false)

    // 4. Revoke + reinstate with preserveContinuousTenure: true BEYOND grace window still resets tenure!
    const tRevoke3 = tUnban + 10 * DAY
    roll.revokeMember(0, tRevoke3)
    const tLateRecover = tRevoke3 + (GRACE_WINDOW_MIN + 1) * MINUTE
    const reinstatedLate = roll.reinstateMember(0, {
      newChangingDigest: memberChanging(globalThis.crypto.getRandomValues(new Uint8Array(32))),
      paidUntilMs: tLateRecover + 30 * DAY,
      standing: true,
      preserveContinuousTenure: true,
      atMs: tLateRecover,
    })
    expect(reinstatedLate.continuousSinceMin).toBe(Math.ceil(tLateRecover / MINUTE))

    // 5. Agent seat cannot escalate to human / COHORT_VOTING_MEMBER via revoke + reinstate!
    const tBotRevoke = tLateRecover + MINUTE
    const tBotReinstate = tLateRecover + 2 * MINUTE
    roll.revokeMember(1, tBotRevoke)
    const botReinstated = roll.reinstateMember(1, {
      newChangingDigest: memberChanging(globalThis.crypto.getRandomValues(new Uint8Array(32))),
      deviceKeyIdHex: agentDev.homeSigning.keyIdHex,
      paidUntilMs: tBotReinstate + 30 * DAY,
      standing: true,
      preserveContinuousTenure: true,
      atMs: tBotReinstate,
    })
    expect(botReinstated.isAgent).toBe(true)
    expect(botReinstated.verifiedHuman).toBe(false)
    expect((memberUnnamedSeat(botReinstated).ending & (1n << BigInt(COHORT_VOTING_MEMBER)))).toBe(0n)

    // 6. Deterministic log replay reproduces exact authority & seats roots across all actions
    expect(verifyRollLog(roll.log, roll.signerPublicKeyHex).ok).toBe(true)
    const replayed = MembershipRoll.fromLog(roll.log, { trustedSignerPublicKeyHex: roll.signerPublicKeyHex })
    expect(replayed.latestPoint.authorityRootHex).toBe(roll.latestPoint.authorityRootHex)
    expect(replayed.latestPoint.seatsRootHex).toBe(roll.latestPoint.seatsRootHex)
    expect(replayed.seatCount).toBe(roll.seatCount)
    replayed.release()
    roll.release()
  }, 60_000)

  it('enforces composite COHORT_VOTING_MEMBER, continuous-membership tenure grace window, and govPurposeHash binding', async () => {
    // Minute-aligned origin so boundary arithmetic is exact
    const t0 = Math.floor((Date.now() - 200 * DAY) / MINUTE) * MINUTE
    const roll = MembershipRoll.create('roll-sec-voting')
    const aliceDev = createDeviceIdentity('Alice')
    const bobDev = createDeviceIdentity('BobUnpaid')
    const botDev = createDeviceIdentity('PaidAgent')
    const aliceSalt = salt(61)
    const bobSalt = salt(62)
    const botSalt = salt(63)

    const alice = HomeIdentity.create({ homeLogId: 'h-a', accountId: 'acct-alice', rollLogId: roll.rollLogId, seat: 0, primaryDevice: aliceDev, atMs: t0 })
    const bob = HomeIdentity.create({ homeLogId: 'h-b', accountId: 'acct-bob', rollLogId: roll.rollLogId, seat: 1, primaryDevice: bobDev, atMs: t0 })
    const bot = HomeIdentity.create({ homeLogId: 'h-bot', accountId: 'acct-bot', rollLogId: roll.rollLogId, seat: 2, primaryDevice: botDev, atMs: t0 })

    // Seat 0: paid verified human (standing=false -> still eligible for general COHORT_VOTING_MEMBER!)
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment('acct-alice', aliceSalt),
      deviceKeyIdHex: aliceDev.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: t0 + 30 * DAY,
      standing: false,
      atMs: t0,
    })
    // Seat 1: UNPAID verified human
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment('acct-bob', bobSalt),
      deviceKeyIdHex: bobDev.homeSigning.keyIdHex,
      changingDigest: bob.changingDigest,
      lastingDigest: bob.lastingDigest,
      paidUntilMs: null,
      standing: true,
      atMs: t0,
    })
    // Seat 2: PAID agent (must NEVER receive COHORT_VOTING_MEMBER!)
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment('acct-bot', botSalt),
      deviceKeyIdHex: botDev.homeSigning.keyIdHex,
      changingDigest: bot.changingDigest,
      lastingDigest: bot.lastingDigest,
      paidUntilMs: t0 + 180 * DAY,
      standing: true,
      isAgent: true,
      atMs: t0,
    })

    // Structural bit checks: bit 4 ONLY in timed `ending`, never in untimed `cohorts`
    const aliceUnnamed = memberUnnamedSeat(roll.getMember(0)!)
    const bobUnnamed = memberUnnamedSeat(roll.getMember(1)!)
    const botUnnamed = memberUnnamedSeat(roll.getMember(2)!)
    const voteBit = 1n << BigInt(COHORT_VOTING_MEMBER)
    expect(aliceUnnamed.cohorts & voteBit).toBe(0n)
    expect(aliceUnnamed.ending & voteBit).toBe(voteBit)
    expect(bobUnnamed.ending & voteBit).toBe(0n)
    expect(bobUnnamed.memberSince).toBe(NO_END)
    expect(botUnnamed.ending & voteBit).toBe(0n)
    expect(roll.openNamedRight(2, botDev.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, { accountId: 'acct-bot', subjectSalt: botSalt })).not.toBeNull()
    expect(roll.openNamedRight(2, botDev.homeSigning.keyIdHex, AUDIENCE_VOTING_MEMBER, { accountId: 'acct-bot', subjectSalt: botSalt })).toBeNull()
    expect(roll.openNamedRight(1, bobDev.homeSigning.keyIdHex, AUDIENCE_VOTING_MEMBER, { accountId: 'acct-bob', subjectSalt: bobSalt })).toBeNull()

    const scope = facetScopeHash(roll.rollLogId, 'gov:round-1', 0)
    const payload = new Uint8Array(32).fill(0x22)
    const purpose = govPurposeHash({
      action: 'vote_cast',
      govLogId: 'gov-main',
      roundId: 'round-1',
      payloadHash: payload,
      ballotSeq: 1,
    })
    const wrongPurpose = govPurposeHash({
      action: 'vote_cast',
      govLogId: 'gov-main',
      roundId: 'round-1',
      payloadHash: payload,
      ballotSeq: 2,
    })

    // 1. Alice at Day 30 passes COHORT_VOTING_MEMBER + 30-day continuous tenure, and fails with altered govPurposeHash
    const day30 = t0 + 30 * DAY
    const day30Min = Math.floor(day30 / MINUTE)
    const witAlice0 = roll.openZkSeatWitness(0)
    const aliceVote30 = await proveSeat({
      mode: 'lasting',
      seat: 0,
      unnamed: witAlice0.unnamed,
      listWitness: witAlice0.listWitness,
      changingSecret: alice.secrets.changingSecret,
      lastingSecret: alice.secrets.lastingSecret,
      scope,
      cohortsMask: audienceCohortMask(AUDIENCE_VOTING_MEMBER),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_VOTING_MEMBER),
      validAtMinute: day30Min,
      memberSinceMaxMinute: Math.floor((day30 - 30 * DAY) / MINUTE),
      purpose,
    })
    expect(await verifySeatProof({
      mode: 'lasting',
      depth: witAlice0.listWitness.depth,
      seatsRoot: witAlice0.listWitness.root,
      mark: aliceVote30.mark,
      scope,
      cohortsMask: audienceCohortMask(AUDIENCE_VOTING_MEMBER),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_VOTING_MEMBER),
      validAtMinute: day30Min,
      memberSinceMaxMinute: Math.floor((day30 - 30 * DAY) / MINUTE),
      purpose,
    }, aliceVote30.proof)).toBe(true)
    // Altered ballotSeq in govPurposeHash fails STARK verification
    expect(await verifySeatProof({
      mode: 'lasting',
      depth: witAlice0.listWitness.depth,
      seatsRoot: witAlice0.listWitness.root,
      mark: aliceVote30.mark,
      scope,
      cohortsMask: audienceCohortMask(AUDIENCE_VOTING_MEMBER),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_VOTING_MEMBER),
      validAtMinute: day30Min,
      memberSinceMaxMinute: Math.floor((day30 - 30 * DAY) / MINUTE),
      purpose: wrongPurpose,
    }, aliceVote30.proof)).toBe(false)

    // At Day 29, Alice fails 30-day continuous tenure check!
    const day29 = t0 + 29 * DAY
    const aliceTooYoung = await proveSeat({
      mode: 'lasting',
      seat: 0,
      unnamed: witAlice0.unnamed,
      listWitness: witAlice0.listWitness,
      changingSecret: alice.secrets.changingSecret,
      lastingSecret: alice.secrets.lastingSecret,
      scope,
      cohortsMask: audienceCohortMask(AUDIENCE_VOTING_MEMBER),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_VOTING_MEMBER),
      validAtMinute: Math.floor(day29 / MINUTE),
      memberSinceMaxMinute: Math.floor((day29 - 30 * DAY) / MINUTE),
      purpose,
    })
    expect(await verifySeatProof({
      mode: 'lasting',
      depth: witAlice0.listWitness.depth,
      seatsRoot: witAlice0.listWitness.root,
      mark: aliceTooYoung.mark,
      scope,
      cohortsMask: audienceCohortMask(AUDIENCE_VOTING_MEMBER),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_VOTING_MEMBER),
      validAtMinute: Math.floor(day29 / MINUTE),
      memberSinceMaxMinute: Math.floor((day29 - 30 * DAY) / MINUTE),
      purpose,
    }, aliceTooYoung.proof)).toBe(false)

    // At Day 31 (expired paidUntilMs!), Alice FAILS COHORT_VOTING_MEMBER (cannot set TIMED=0!)
    const day31Min = Math.floor((t0 + 31 * DAY) / MINUTE)
    const aliceExpired = await proveSeat({
      mode: 'lasting',
      seat: 0,
      unnamed: witAlice0.unnamed,
      listWitness: witAlice0.listWitness,
      changingSecret: alice.secrets.changingSecret,
      lastingSecret: alice.secrets.lastingSecret,
      scope,
      cohortsMask: audienceCohortMask(AUDIENCE_VOTING_MEMBER),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_VOTING_MEMBER),
      validAtMinute: day31Min,
      purpose,
    })
    expect(await verifySeatProof({
      mode: 'lasting',
      depth: witAlice0.listWitness.depth,
      seatsRoot: witAlice0.listWitness.root,
      mark: aliceExpired.mark,
      scope,
      cohortsMask: audienceCohortMask(AUDIENCE_VOTING_MEMBER),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_VOTING_MEMBER),
      validAtMinute: day31Min,
      purpose,
    }, aliceExpired.proof)).toBe(false)

    // 2. Paid agent FAILS COHORT_VOTING_MEMBER in-circuit even with forbiddenCohortsMask = 0n (bit 4 is never granted to agents)
    const witBot = roll.openZkSeatWitness(2)
    const botVote = await proveSeat({
      mode: 'lasting',
      seat: 2,
      unnamed: witBot.unnamed,
      listWitness: witBot.listWitness,
      changingSecret: bot.secrets.changingSecret,
      lastingSecret: bot.secrets.lastingSecret,
      scope,
      cohortsMask: audienceCohortMask(AUDIENCE_VOTING_MEMBER),
      forbiddenCohortsMask: 0n,
      validAtMinute: day30Min,
      purpose,
    })
    expect(await verifySeatProof({
      mode: 'lasting',
      depth: witBot.listWitness.depth,
      seatsRoot: witBot.listWitness.root,
      mark: botVote.mark,
      scope,
      cohortsMask: audienceCohortMask(AUDIENCE_VOTING_MEMBER),
      forbiddenCohortsMask: 0n,
      validAtMinute: day30Min,
      purpose,
    }, botVote.proof)).toBe(false)

    // 3. Unpaid human Bob has memberSince = NO_END -> fails ANY tenure check even on AUDIENCE_ADMITTED,
    //    and paying at Day 60 starts continuousSinceMin at Day 60 (NOT Day 0)!
    const witBobUnpaid = roll.openZkSeatWitness(1)
    const bobUnpaidTenure = await proveSeat({
      mode: 'lasting',
      seat: 1,
      unnamed: witBobUnpaid.unnamed,
      listWitness: witBobUnpaid.listWitness,
      changingSecret: bob.secrets.changingSecret,
      lastingSecret: bob.secrets.lastingSecret,
      scope,
      cohortsMask: audienceCohortMask(AUDIENCE_ADMITTED),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_ADMITTED),
      validAtMinute: day30Min,
      memberSinceMaxMinute: day30Min,
      purpose,
    })
    expect(await verifySeatProof({
      mode: 'lasting',
      depth: witBobUnpaid.listWitness.depth,
      seatsRoot: witBobUnpaid.listWitness.root,
      mark: bobUnpaidTenure.mark,
      scope,
      cohortsMask: audienceCohortMask(AUDIENCE_ADMITTED),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_ADMITTED),
      validAtMinute: day30Min,
      memberSinceMaxMinute: day30Min,
      purpose,
    }, bobUnpaidTenure.proof)).toBe(false)

    const day60 = t0 + 60 * DAY
    const bobFirstPay = roll.renewMembership(1, day60 + 30 * DAY, day60)
    expect(bobFirstPay.continuousSinceMin).toBe(Math.ceil(day60 / MINUTE))

    // 4. Grace window exact boundary:
    //    Alice paid through Day 30 -> renews at exact Day 30 + GRACE_WINDOW_MIN (with +30s sub-minute offset) -> PRESERVED!
    const tGraceExact = t0 + 30 * DAY + GRACE_WINDOW_MIN * MINUTE + 30_000
    const aliceGrace = roll.renewMembership(0, t0 + 75 * DAY, tGraceExact)
    expect(aliceGrace.continuousSinceMin).toBe(Math.ceil(t0 / MINUTE))

    //    Clear to null on Day 80 (5d after Day 75 expiry), renew on Day 85 (10d <= 14d grace) -> PRESERVED!
    roll.renewMembership(0, null, t0 + 80 * DAY)
    expect(memberUnnamedSeat(roll.getMember(0)!).memberSince).toBe(NO_END)
    const aliceGraceAfterNull = roll.renewMembership(0, t0 + 115 * DAY, t0 + 85 * DAY)
    expect(aliceGraceAfterNull.continuousSinceMin).toBe(Math.ceil(t0 / MINUTE))

    // 5. Lapse-and-repay attack: lapse by GRACE_WINDOW_MIN + 1 minute -> RESETS continuousSinceMin!
    const tLapsed = t0 + 115 * DAY + (GRACE_WINDOW_MIN + 1) * MINUTE
    const aliceReset = roll.renewMembership(0, tLapsed + 30 * DAY, tLapsed)
    expect(aliceReset.continuousSinceMin).toBe(Math.ceil(tLapsed / MINUTE))
    expect(memberUnnamedSeat(aliceReset).memberSince).toBe(Math.ceil(tLapsed / MINUTE))

    // Alice tries to pass a 30-day continuous-tenure ZK vote proof right after lapse-and-repay -> REJECTED!
    const witAliceLapsed = roll.openZkSeatWitness(0)
    const aliceLapseProof = await proveSeat({
      mode: 'lasting',
      seat: 0,
      unnamed: witAliceLapsed.unnamed,
      listWitness: witAliceLapsed.listWitness,
      changingSecret: alice.secrets.changingSecret,
      lastingSecret: alice.secrets.lastingSecret,
      scope,
      cohortsMask: audienceCohortMask(AUDIENCE_VOTING_MEMBER),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_VOTING_MEMBER),
      validAtMinute: Math.floor(tLapsed / MINUTE),
      memberSinceMaxMinute: Math.floor((tLapsed - 30 * DAY) / MINUTE),
      purpose,
    })
    expect(await verifySeatProof({
      mode: 'lasting',
      depth: witAliceLapsed.listWitness.depth,
      seatsRoot: witAliceLapsed.listWitness.root,
      mark: aliceLapseProof.mark,
      scope,
      cohortsMask: audienceCohortMask(AUDIENCE_VOTING_MEMBER),
      forbiddenCohortsMask: audienceForbiddenCohortMask(AUDIENCE_VOTING_MEMBER),
      validAtMinute: Math.floor(tLapsed / MINUTE),
      memberSinceMaxMinute: Math.floor((tLapsed - 30 * DAY) / MINUTE),
      purpose,
    }, aliceLapseProof.proof)).toBe(false)

    // 6. Sign-in challenge with memberSinceMaxMinute refuses credential that omitted tenure (NOT_ASKED)
    const facet = alice.home.createZkPseudonymFacet({ facetId: 'vote', label: 'Voter', slot: 0, atMs: tLapsed })
    alice.home.grantDeviceFacet({ deviceId: aliceDev.deviceId, facetId: 'vote', role: 'prover', caps: FULL_FACET_CAPS, atMs: tLapsed })
    const voterKey = deriveFacetDeviceKey(aliceDev.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place: 'space:gov', season: 's' })
    const fakeRuntime = { statementBytes: 179, proveRaw: () => new Uint8Array(1), checkRaw: () => true, memoryBytes: () => 0 }
    const credNoTenure = await alice.home.mintZkFacetCredential({
      facetId: 'vote',
      targetDevice: { deviceId: aliceDev.deviceId, facetKeyPair: voterKey },
      place: 'space:gov',
      season: 's',
      seasonEndMs: tLapsed + 7 * DAY,
      audience: AUDIENCE_VOTING_MEMBER,
      publicSeatsBundle: roll.exportPublicSeatsBundle(),
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      secrets: alice.secrets,
      validAtMs: tLapsed,
      runtime: fakeRuntime,
    })
    const tenureChallenge = createSignInChallenge({
      rp: RP,
      place: 'space:gov',
      audience: AUDIENCE_VOTING_MEMBER,
      rollLogId: roll.rollLogId,
      trustedRollSignerPublicKeyHex: roll.signerPublicKeyHex,
      memberSinceMaxMinute: Math.floor((tLapsed - 30 * DAY) / MINUTE),
      nowMs: tLapsed,
    })
    const noTenureRes = await verifySignInWithHome(
      tenureChallenge,
      signZkPseudonymSignIn({ challenge: tenureChallenge, credential: credNoTenure, deviceFacetKey: voterKey }),
      { nowMs: tLapsed, expectedRp: RP, runtime: fakeRuntime },
    )
    expect(noTenureRes).toEqual({ ok: false, reason: 'tenure_requirement_not_met' })

    roll.release()
  }, 60_000)
})
