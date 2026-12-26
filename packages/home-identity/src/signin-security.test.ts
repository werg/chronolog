import { describe, expect, it } from 'vitest'
import { encodeCanonicalCbor, hexToBytes } from '@chronolog/canonical'
import {
  AUDIENCE_ADMITTED,
  AUDIENCE_CURRENT_MEMBER,
  AUDIENCE_STANDING,
  audienceCohortMask,
  bytesToHex,
  createDeviceIdentity,
  createSignInChallenge,
  deriveFacetDeviceKey,
  FULL_FACET_CAPS,
  HomeIdentity,
  MembershipRoll,
  READ_ONLY_FACET_CAPS,
  signAgentFacetSignIn,
  signBytes,
  signFacetAgentDelegation,
  signNamedSignIn,
  signZkPseudonymSignIn,
  verifyFacetAgentDelegationLink,
  verifyNamedRight,
  verifyRollLogEntry,
  verifyRollPoint,
  verifySignInWithHome,
  verifyZkDeviceRevocation,
  verifyZkFacetCredential,
  type FacetCaps,
  type SignedFacetAgentDelegation,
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
    expect(() => audienceCohortMask('vip_admin')).toThrow(/ROLL_AUDIENCE_UNKNOWN/)
    expect(() => audienceCohortMask('')).toThrow(/ROLL_AUDIENCE_UNKNOWN/)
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
})
