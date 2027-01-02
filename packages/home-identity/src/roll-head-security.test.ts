/**
 * Refusal-first adversarial security tests for log-signed Membership Roll heads (U-2d),
 * `RollHeadTracker`, `verifyLogRollHead`, `openZkSeatWitnessFromPublicSeats`, and
 * `verifyNonRevocationProof`.
 *
 * Threat model:
 *   1. Equivocating Roll committee (split roots at same timestamp, or conflicting Roll state at same epoch);
 *   2. Stale heads & signer-step rollback (retired signers signing under old step, `fromStep` bypass, `minRollEpoch`/`minRollBatchEpoch` rollback);
 *   3. Lying Roll operator (forged `seatsRootHex`, tampered `unnamed` metadata in `PublicSeatsBundle`,
 *      single-key `'early'` word, under-quorum / duplicate voter, rogue genesis log, non-canonical CBOR,
 *      extra/missing rows, non-revocation proof for an actually revoked commitment).
 */
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { encodeKernelCbor, decodeKernelCbor } from '@chronolog/kernel'
import { memberChanging, memberLasting } from '@chronolog/crypto'
import { preloadStateTree } from '@chronolog/state-tree'
import { preloadTreeCheck } from '@chronolog/state-tree/check'
import { afterEach, beforeAll, describe, expect, it } from 'vitest'
import {
  AUDIENCE_CURRENT_MEMBER,
  AUDIENCE_STANDING,
  createDeviceIdentity,
  createSignInChallenge,
  DEFAULT_FACET_POWERS,
  deriveFacetDeviceKey,
  GUEST,
  HomeIdentity,
  openZkSeatWitnessFromPublicSeats,
  preloadRights,
  RollHeadTracker,
  rollSubjectCommitment,
  signAgentPowerLink,
  signAgentSignIn,
  signNamedSignIn,
  verifyLogRollHead,
  verifyNamedRight,
  verifyNonRevocationProof,
  verifySignInWithHome,
  verifyZkDeviceRevocation,
  type LogRollHead,
  type NamedStandingParent,
  type Power,
  type StandingAgentChain,
} from './index.js'
import { TestRollLog } from './roll-test.fixture.js'

const DAY = 24 * 3_600_000
const RP = 'https://namlu.test'
const salt = (n: number): Uint8Array => new Uint8Array(32).fill(n)
const secret = (n: number): Uint8Array => new Uint8Array(32).fill(n)

const openRolls: TestRollLog[] = []
afterEach(() => {
  for (const r of openRolls.splice(0)) r.release()
})

beforeAll(async () => {
  await Promise.all([preloadStateTree(), preloadTreeCheck(), preloadRights()])
})

describe('Log-signed Roll head adversarial refusals (U-2d)', () => {
  it('detects committee equivocation (split roots at same timestamp AND same-epoch state split) and freezes RollHeadTracker', () => {
    const now = Date.now()
    const roll = TestRollLog.create('equivocation', { atMs: now })
    openRolls.push(roll)
    const dev = createDeviceIdentity('AliceLaptop')

    roll.admitMember({
      subjectCommitment: rollSubjectCommitment('acct-alice', salt(1)),
      deviceKeyIdHex: dev.homeSigning.keyIdHex,
      changingDigest: memberChanging(secret(11)),
      lastingDigest: memberLasting(secret(12)),
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })

    // Attack 1: Two conflicting roots signed at the EXACT same (throughMs, authorityMs, step)
    const tracker1 = new RollHeadTracker(roll.anchor())
    const honestHead = roll.exportHead({ throughMs: now })
    expect(tracker1.verifyHead(honestHead, { nowMs: now }).ok).toBe(true)
    expect(tracker1.equivocated).toBe(false)

    const splitHead = roll.exportEquivocatedHead({ throughMs: now, authorityMs: now })
    const splitRes = tracker1.verifyHead(splitHead, { nowMs: now })
    expect(splitRes).toEqual({ ok: false, reason: 'roll_equivocated' })
    expect(tracker1.equivocated).toBe(true)

    // Once equivocation is caught, the tracker MUST stay frozen even if the honest head is re-presented!
    expect(tracker1.verifyHead(honestHead, { nowMs: now })).toEqual({ ok: false, reason: 'roll_equivocated' })

    // Serialization preserves the frozen equivocated state across restarts!
    const restored = RollHeadTracker.fromState(tracker1.exportState())
    expect(restored.equivocated).toBe(true)
    expect(restored.verifyHead(honestHead, { nowMs: now })).toEqual({ ok: false, reason: 'roll_equivocated' })

    // Attack 2: Lying committee bumps `throughMs` by +1 ms while forging a DIFFERENT Roll state at the SAME `epoch`
    const tracker2 = new RollHeadTracker(roll.anchor())
    expect(tracker2.verifyHead(honestHead, { nowMs: now }).ok).toBe(true)
    const sameEpochFork = roll.exportEquivocatedHead({ throughMs: now + 1, authorityMs: now + 1, forgedEpoch: roll.epoch })
    expect(tracker2.verifyHead(sameEpochFork, { nowMs: now + 1 })).toEqual({ ok: false, reason: 'roll_equivocated' })
    expect(tracker2.equivocated).toBe(true)

    // Attack 3: Lying committee advances `throughMs` while REGRESSING `epoch`
    const tracker3 = new RollHeadTracker(roll.anchor())
    roll.addDevice(0, createDeviceIdentity('Phone').homeSigning.keyIdHex, now + 500)
    const epoch2Head = roll.exportHead({ throughMs: now + 500 })
    expect(tracker3.verifyHead(epoch2Head, { nowMs: now + 500 }).ok).toBe(true)
    const regressedHead = roll.exportEquivocatedHead({ throughMs: now + 1000, forgedEpoch: 1 })
    expect(tracker3.verifyHead(regressedHead, { nowMs: now + 1000 })).toEqual({ ok: false, reason: 'roll_equivocated' })
    expect(tracker3.equivocated).toBe(true)
  })

  it('refuses signer-step rollback after committee rotation and blocks removed signers', () => {
    const now = Date.now()
    const roll = TestRollLog.create('step-rollback', { atMs: now })
    openRolls.push(roll)
    const dev = createDeviceIdentity('Laptop')

    roll.admitMember({
      subjectCommitment: rollSubjectCommitment('acct-bob', salt(2)),
      deviceKeyIdHex: dev.homeSigning.keyIdHex,
      changingDigest: memberChanging(secret(21)),
      lastingDigest: memberLasting(secret(22)),
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })

    const tracker = new RollHeadTracker(roll.anchor())
    const step0Head = roll.exportHead({ by: [roll.signerA, roll.signerB], throughMs: now })
    expect(tracker.verifyHead(step0Head, { nowMs: now }).ok).toBe(true)
    expect(tracker.currentStep.number).toBe(0)

    // Rotate signers: remove compromised signerB and admit signerD!
    const step1 = roll.rotateSigners(
      [{ remove: [roll.signerB.id] }, { admit: roll.signerD.id, lists: { roots: 1 } }],
      { [roll.signerD.id]: 'device' },
      now + 1000,
    )
    expect(step1.number).toBe(1)

    // New head signed by [signerA, signerD] under step 1 advances the tracker
    const step1Head = roll.exportHead({ by: [roll.signerA, roll.signerD], throughMs: now + 2000 })
    const ok1 = tracker.verifyHead(step1Head, { nowMs: now + 2000 })
    expect(ok1.ok).toBe(true)
    expect(tracker.currentStep).toEqual(step1)

    // Replay of old step-0 head (even with valid step-0 signatures!) MUST be refused!
    const rollbackRes = tracker.verifyHead(step0Head, { nowMs: now + 2000 })
    expect(rollbackRes).toEqual({ ok: false, reason: 'roll_step_invalid' })

    // Removed signerB attempting to vote under step 1 MUST be refused!
    const retiredVoterHead = roll.exportHead({ by: [roll.signerA, roll.signerB], throughMs: now + 2500 })
    expect(verifyLogRollHead(retiredVoterHead, roll.anchor(), { nowMs: now + 2500 }).ok).toBe(false)

    // Anchor pinned to `fromStep: step1` refuses step-0 heads even statelessly (no tracker)!
    expect(verifyLogRollHead(step0Head, roll.anchor({ fromStep: step1 }), { nowMs: now + 2000 })).toEqual({
      ok: false,
      reason: 'roll_step_invalid',
    })
  })

  it('refuses lying Roll operator tricks: fake seatsRootHex, tampered unnamed metadata, early word, under-quorum, duplicate voter, rogue log, and non-canonical CBOR', () => {
    const now = Date.now()
    const roll = TestRollLog.create('lying-operator', { atMs: now })
    const rogueRoll = TestRollLog.create('rogue-log', { atMs: now })
    openRolls.push(roll, rogueRoll)

    const devA = createDeviceIdentity('AliceDev')
    const devB = createDeviceIdentity('BobDev')
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment('acct-alice', salt(3)),
      deviceKeyIdHex: devA.homeSigning.keyIdHex,
      changingDigest: memberChanging(secret(31)),
      lastingDigest: memberLasting(secret(32)),
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })

    // 1-seat case: fake seatsRootHex is caught against seat 0 record!
    const fake1Seat = roll.exportHead({ fakeSeatsRootHex: 'ff'.repeat(32), throughMs: now })
    expect(verifyLogRollHead(fake1Seat, roll.anchor(), { nowMs: now })).toEqual({
      ok: false,
      reason: 'roll_seats_root_mismatch',
    })

    // 1-seat case: omitting seat 0 from head witness is refused!
    const omittedSeat0 = roll.exportHead({ omitSeat0: true, throughMs: now })
    expect(verifyLogRollHead(omittedSeat0, roll.anchor(), { nowMs: now }).ok).toBe(false)

    // Admit second seat (>= 2 seats): fake seatsRootHex caught against `['export', topic, 'seats']` digest!
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment('acct-bob', salt(4)),
      deviceKeyIdHex: devB.homeSigning.keyIdHex,
      changingDigest: memberChanging(secret(33)),
      lastingDigest: memberLasting(secret(34)),
      paidUntilMs: now + 30 * DAY,
      atMs: now + 100,
    })
    const fake2Seat = roll.exportHead({ fakeSeatsRootHex: 'aa'.repeat(32), throughMs: now + 100 })
    expect(verifyLogRollHead(fake2Seat, roll.anchor(), { nowMs: now + 100 })).toEqual({
      ok: false,
      reason: 'roll_seats_root_mismatch',
    })

    // Tampered `unnamed` metadata in PublicSeatsBundle (while keeping valid `record64Hex` & valid `LogRollHead`) MUST be refused!
    const bundle = roll.exportPublicSeatsBundle({ throughMs: now + 100 })
    expect(openZkSeatWitnessFromPublicSeats(bundle, 0, roll.anchor()).verified.seatsCount).toBe(2)
    const lyingUnnamed = {
      ...bundle,
      seats: bundle.seats.map((s, i) => (i === 0 ? { ...s, unnamed: { ...s.unnamed, cohorts: '999' } } : s)),
    }
    expect(() => openZkSeatWitnessFromPublicSeats(lyingUnnamed, 0, roll.anchor())).toThrow(/PUBLIC_SEATS_INVALID/)

    // Single-key `'early'` word MUST be refused!
    const earlyHead = roll.exportHead({ earlySingleKey: roll.signerA, throughMs: now + 100 })
    expect(verifyLogRollHead(earlyHead, roll.anchor(), { nowMs: now + 100 }).ok).toBe(false)

    // Under-quorum (1 of 3 signers) MUST be refused!
    const underQuorum = roll.exportHead({ by: [roll.signerA], throughMs: now + 100 })
    expect(verifyLogRollHead(underQuorum, roll.anchor(), { nowMs: now + 100 }).ok).toBe(false)

    // Duplicate signer voting twice to spoof quorum MUST be refused!
    const dupVoter = roll.exportHead({ by: [roll.signerA, roll.signerA], throughMs: now + 100 })
    expect(verifyLogRollHead(dupVoter, roll.anchor(), { nowMs: now + 100 }).ok).toBe(false)

    // Rogue signer (not on Roll log's signer list) MUST be refused!
    const rogueVote = roll.exportHead({ by: [roll.signerA, roll.rogueSigner], throughMs: now + 100 })
    expect(verifyLogRollHead(rogueVote, roll.anchor(), { nowMs: now + 100 }).ok).toBe(false)

    // Head signed by a completely different genesis log MUST be refused!
    rogueRoll.admitMember({
      subjectCommitment: rollSubjectCommitment('acct-alice', salt(3)),
      deviceKeyIdHex: devA.homeSigning.keyIdHex,
      changingDigest: memberChanging(secret(31)),
      lastingDigest: memberLasting(secret(32)),
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })
    const rogueLogHead = rogueRoll.exportHead({ throughMs: now + 100 })
    expect(verifyLogRollHead(rogueLogHead, roll.anchor(), { nowMs: now + 100 })).toEqual({
      ok: false,
      reason: 'roll_mismatch',
    })
    // Even if attacker rewrites outer `rollLogId` to match target anchor, inner genesis proof catches it!
    const spoofedOuter: LogRollHead = { ...rogueLogHead, rollLogId: roll.rollLogId }
    expect(verifyLogRollHead(spoofedOuter, roll.anchor(), { nowMs: now + 100 })).toEqual({
      ok: false,
      reason: 'roll_mismatch',
    })

    // Non-canonical CBOR in `shownHex` (trailing byte or non-minimal encoding) MUST be refused!
    const validHead = roll.exportHead({ throughMs: now + 100 })
    const rawBytes = hexToBytes(validHead.shownHex)
    const decoded = decodeKernelCbor(rawBytes)
    expect(bytesToHex(encodeKernelCbor(decoded))).toBe(validHead.shownHex)
    const withTrailingZero: LogRollHead = { ...validHead, shownHex: `${validHead.shownHex}00` }
    expect(verifyLogRollHead(withTrailingZero, roll.anchor(), { nowMs: now + 100 }).ok).toBe(false)

    // Stricter verifier anchor (`who` requiring signerC, or `need: [2, 3]` requiring all 3) refuses 2-of-3 without signerC!
    const twoWithoutC = roll.exportHead({ by: [roll.signerA, roll.signerB], throughMs: now + 100 })
    expect(verifyLogRollHead(twoWithoutC, roll.anchor({ who: [roll.signerC.id] }), { nowMs: now + 100 })).toEqual({
      ok: false,
      reason: 'roll_quorum_insufficient',
    })
    expect(verifyLogRollHead(twoWithoutC, roll.anchor({ need: [2, 3] }), { nowMs: now + 100 })).toEqual({
      ok: false,
      reason: 'roll_quorum_insufficient',
    })
    const allThree = roll.exportHead({ by: [roll.signerA, roll.signerB, roll.signerC], throughMs: now + 100 })
    expect(verifyLogRollHead(allThree, roll.anchor({ who: [roll.signerC.id], need: [2, 3] }), { nowMs: now + 100 }).ok).toBe(true)
  })

  it('enforces freshness, minRollBatchEpoch, Named proof binding, and non-revocation proofs across committed batches', async () => {
    const now = Date.now()
    const roll = TestRollLog.create('non-revocation', { atMs: now })
    openRolls.push(roll)
    const dev = createDeviceIdentity('AliceLaptop')
    const subSalt = salt(5)
    const accountId = 'acct-alice-batch'

    const m0 = roll.admitMember({
      subjectCommitment: rollSubjectCommitment(accountId, subSalt),
      deviceKeyIdHex: dev.homeSigning.keyIdHex,
      changingDigest: memberChanging(secret(51)),
      lastingDigest: memberLasting(secret(52)),
      paidUntilMs: now + 30 * DAY,
      atMs: now,
    })
    const oldCommitmentHex = m0.seatCommitmentHex

    // Before batch revocation/rotation: non-revocation proof verifies cleanly!
    const nonRevBefore = roll.proveNonRevoked(oldCommitmentHex, { throughMs: now })
    expect(verifyNonRevocationProof(nonRevBefore, oldCommitmentHex, roll.anchor(), { nowMs: now }).ok).toBe(true)

    // After rotating `s_changing` in a committed batch:
    roll.rotateChangingAndCommit(0, memberChanging(secret(53)), undefined, now + 60_000)
    const m1 = roll.getMember(0)!
    expect(m1.seatCommitmentHex).not.toBe(oldCommitmentHex)

    // Proving non-revocation for the RETIRED commitment under the post-batch head MUST fail (`commitment_revoked`)!
    const revAfter = roll.proveNonRevoked(oldCommitmentHex, { throughMs: now + 60_000 })
    expect(verifyNonRevocationProof(revAfter, oldCommitmentHex, roll.anchor(), { nowMs: now + 60_000 })).toEqual({
      ok: false,
      reason: 'commitment_revoked',
    })

    // Non-revocation proof for the NEW commitment succeeds!
    const nonRevNew = roll.proveNonRevoked(m1.seatCommitmentHex, { throughMs: now + 60_000 })
    const okNew = verifyNonRevocationProof(nonRevNew, m1.seatCommitmentHex, roll.anchor(), { nowMs: now + 60_000, minRollBatchEpoch: 1 })
    expect(okNew.ok).toBe(true)

    // Challenge requiring `minRollBatchEpoch: 1` refuses pre-batch Named assertion, accepts post-batch Named assertion!
    const ch = createSignInChallenge({
      rp: RP,
      place: 'space/main',
      audience: AUDIENCE_CURRENT_MEMBER,
      rollAnchor: roll.anchor(),
      minRollBatchEpoch: 1,
      nowMs: now + 60_000,
    })
    const preBatchNamed = roll.openNamedRight(0, dev.homeSigning.keyIdHex, AUDIENCE_CURRENT_MEMBER, { accountId, subjectSalt: subSalt }, { throughMs: now + 60_000 })!
    // Swap head to pre-batch head (`batchEpoch = 0`)
    const preBatchAssertion = signNamedSignIn({
      challenge: ch,
      accountId,
      handle: null,
      rollHead: nonRevBefore.head,
      seatProof: preBatchNamed.shown,
      deviceKey: dev.homeSigning,
      powers: DEFAULT_FACET_POWERS,
    })
    expect(await verifySignInWithHome(ch, preBatchAssertion, { nowMs: now + 60_000, expectedRp: RP })).toEqual({
      ok: false,
      reason: 'roll_batch_epoch_too_old',
    })

    const postBatchAssertion = signNamedSignIn({
      challenge: ch,
      accountId,
      handle: null,
      rollHead: preBatchNamed.head,
      seatProof: preBatchNamed.shown,
      deviceKey: dev.homeSigning,
      powers: DEFAULT_FACET_POWERS,
    })
    const okNamed = await verifySignInWithHome(ch, postBatchAssertion, { nowMs: now + 60_000, expectedRp: RP })
    expect(okNamed.ok).toBe(true)
    if (okNamed.ok) {
      expect(okNamed.identity.rollBatchEpoch).toBe(1)
      expect(okNamed.identity.rollStep).toEqual(roll.currentStep)
    }

    // Direct verifyNamedRight with mismatched audience or wrong accountId is refused
    expect(verifyNamedRight(
      preBatchNamed.head,
      { audience: AUDIENCE_CURRENT_MEMBER, deviceKeyIdHex: dev.homeSigning.keyIdHex, accountId: 'acct-impostor', atMs: now + 60_000 },
      preBatchNamed.shown,
      roll.anchor(),
    )).toBeNull()
  })

  it('keeps split-root equivocation permanently frozen across signer-step rotations and catches audiences-only equivocation, monotonicity regressions, future-head poisoning, evicted-epoch replay, and malformed state', () => {
    const now = Date.now()
    const roll = TestRollLog.create('tracker-hardening', { atMs: now })
    openRolls.push(roll)
    const devA = createDeviceIdentity('AliceDev')
    const devB = createDeviceIdentity('BobDev')

    roll.admitMember({
      subjectCommitment: rollSubjectCommitment('acct-alice', salt(61)),
      deviceKeyIdHex: devA.homeSigning.keyIdHex,
      changingDigest: memberChanging(secret(61)),
      lastingDigest: memberLasting(secret(62)),
      paidUntilMs: now + 30 * DAY,
      standing: true,
      atMs: now,
    })

    // Attack 1: Split-root equivocation at step 0 MUST remain permanently frozen even after a signer-step rotation to step 1!
    const splitTracker = new RollHeadTracker(roll.anchor())
    const h0 = roll.exportHead({ by: [roll.signerA, roll.signerB], throughMs: now })
    expect(splitTracker.verifyHead(h0, { nowMs: now }).ok).toBe(true)
    const splitH0 = roll.exportEquivocatedHead({ by: [roll.signerA, roll.signerB], throughMs: now, authorityMs: now })
    expect(splitTracker.verifyHead(splitH0, { nowMs: now })).toEqual({ ok: false, reason: 'roll_equivocated' })
    expect(splitTracker.equivocated).toBe(true)

    roll.rotateSigners(
      [{ remove: [roll.signerB.id] }, { admit: roll.signerD.id, lists: { roots: 1 } }],
      { [roll.signerD.id]: 'device' },
      now + 1000,
    )
    const hStep1 = roll.exportHead({ by: [roll.signerA, roll.signerD], throughMs: now + 2000 })
    expect(splitTracker.verifyHead(hStep1, { nowMs: now + 2000 })).toEqual({ ok: false, reason: 'roll_equivocated' })
    expect(splitTracker.equivocated).toBe(true)

    // Attack 2: Same-epoch `audiences` equivocation (identical head/seats/revokedCommitments, forged `audiences.standing.lost`) is caught & freezes tracker!
    const audTracker = new RollHeadTracker(roll.anchor())
    expect(audTracker.verifyHead(hStep1, { nowMs: now + 2000 }).ok).toBe(true)
    const audEquiv = roll.exportEquivocatedHead({
      by: [roll.signerA, roll.signerD],
      throughMs: now + 2001,
      authorityMs: now + 2001,
      forgedEpoch: roll.epoch,
      forgedAudiencesLost: { [AUDIENCE_STANDING]: now + 1500 },
    })
    expect(audTracker.verifyHead(audEquiv, { nowMs: now + 2001 })).toEqual({ ok: false, reason: 'roll_equivocated' })
    expect(audTracker.equivocated).toBe(true)

    // Attack 3: Authority timestamp lagging behind `throughMs` (`authorityMs < throughMs`) is refused!
    const staleAuthHead = roll.exportHead({ by: [roll.signerA, roll.signerD], throughMs: now + 3000, authorityMs: now + 2000 })
    expect(verifyLogRollHead(staleAuthHead, roll.anchor(), { nowMs: now + 3000 })).toEqual({
      ok: false,
      reason: 'roll_head_authority_stale',
    })

    // Attack 4: `seatsCount > 0xffff_ffff` (32-bit clz32 overflow) is refused!
    const overflowHead = roll.exportEquivocatedHead({
      by: [roll.signerA, roll.signerD],
      throughMs: now + 3000,
      forgedEpoch: roll.epoch + 1,
      forgedSeatsCount: 0x1_0000_0000,
    })
    expect(verifyLogRollHead(overflowHead, roll.anchor(), { nowMs: now + 3000 })).toEqual({
      ok: false,
      reason: 'roll_head_proof_invalid',
    })

    // Attack 5: Future-dated head MUST be refused WITHOUT poisoning `RollHeadTracker`!
    const futureTracker = new RollHeadTracker(roll.anchor())
    const futureHead = roll.exportHead({ by: [roll.signerA, roll.signerD], throughMs: now + 60 * 60_000 })
    expect(futureTracker.verifyHead(futureHead, { nowMs: now + 2000 })).toEqual({ ok: false, reason: 'roll_head_in_future' })
    expect(futureTracker.latestEpoch).toBe(0)
    expect(futureTracker.equivocated).toBe(false)
    // Honest present head still verifies cleanly on the unpoisoned tracker!
    expect(futureTracker.verifyHead(hStep1, { nowMs: now + 2000 }).ok).toBe(true)

    // Attack 6: Monotonicity regressions (`placeMs` non-increasing OR `seatsCount` decrease on advancing epoch) freeze tracker!
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment('acct-bob', salt(62)),
      deviceKeyIdHex: devB.homeSigning.keyIdHex,
      changingDigest: memberChanging(secret(63)),
      lastingDigest: memberLasting(secret(64)),
      paidUntilMs: now + 30 * DAY,
      atMs: now + 3000,
    })
    const twoSeatsHead = roll.exportHead({ by: [roll.signerA, roll.signerD], throughMs: now + 3000 })
    const monoTracker = new RollHeadTracker(roll.anchor())
    const okTwo = monoTracker.verifyHead(twoSeatsHead, { nowMs: now + 3000 })
    expect(okTwo.ok).toBe(true)
    const nonIncreasingPlaceMs = roll.exportEquivocatedHead({
      by: [roll.signerA, roll.signerD],
      throughMs: now + 3100,
      forgedEpoch: roll.epoch + 1,
      forgedPlaceMs: okTwo.ok ? okTwo.head.placeMs : now + 3000,
    })
    expect(monoTracker.verifyHead(nonIncreasingPlaceMs, { nowMs: now + 3100 })).toEqual({ ok: false, reason: 'roll_equivocated' })

    const monoTracker2 = new RollHeadTracker(roll.anchor())
    expect(monoTracker2.verifyHead(twoSeatsHead, { nowMs: now + 3000 }).ok).toBe(true)
    const shrunkSeats = roll.exportEquivocatedHead({
      by: [roll.signerA, roll.signerD],
      throughMs: now + 3100,
      forgedEpoch: roll.epoch + 1,
      forgedSeatsCount: 1,
    })
    expect(monoTracker2.verifyHead(shrunkSeats, { nowMs: now + 3100 })).toEqual({ ok: false, reason: 'roll_equivocated' })

    // Attack 7: Evicted-epoch replay (>128 observed epochs) refused (`roll_epoch_too_old`) instead of silently allowing equivocation!
    const evictTracker = new RollHeadTracker(roll.anchor())
    const baseEpoch = roll.epoch
    let firstOldHead: LogRollHead | null = null
    for (let i = 0; i < 130; i++) {
      const t = now + 4000 + i * 10
      roll.setStanding(0, i % 2 === 0, t)
      const h = roll.exportHead({ by: [roll.signerA, roll.signerD], throughMs: t })
      if (i === 0) firstOldHead = h
      expect(evictTracker.verifyHead(h, { nowMs: t }).ok).toBe(true)
    }
    expect(evictTracker.latestEpoch).toBe(baseEpoch + 130)
    expect(evictTracker.verifyHead(firstOldHead!, { nowMs: now + 6000 })).toEqual({
      ok: false,
      reason: 'roll_epoch_too_old',
    })

    // Attack 8: Malformed `RollHeadTracker.fromState` payloads are rejected!
    const validState = evictTracker.exportState()
    expect(() => RollHeadTracker.fromState({ ...validState, evictedMaxEpoch: -1 })).toThrow(/ROLL_TRACKER/)
    expect(() => RollHeadTracker.fromState({ ...validState, epochs: 'bad' as unknown as typeof validState.epochs })).toThrow(/ROLL_TRACKER/)
  })

  it('automatically refuses pre-batch / pre-demotion Named sign-ins, retired-secret ZK device revocation forgery via RollHeadTracker, and stale named-parent agent minRollThroughMs', async () => {
    const now = Date.now()
    const season = '2027-W04'
    const seasonEndMs = now + 21 * DAY
    const place = 'space/tracker-auto'
    const roll = TestRollLog.create('tracker-auto-revoke', { atMs: now })
    openRolls.push(roll)

    const laptop = createDeviceIdentity('AliceLaptop')
    const phone = createDeviceIdentity('StolenPhone')
    const agent = createDeviceIdentity('AliceAgent')
    const subSalt = salt(77)

    const alice = HomeIdentity.create({
      homeLogId: 'home-alice-auto',
      accountId: 'acct-alice-auto',
      rollLogId: roll.rollLogId,
      seat: 0,
      handle: 'alice',
      primaryDevice: laptop,
      atMs: now,
    })
    roll.admitMember({
      subjectCommitment: rollSubjectCommitment(alice.home.accountId, subSalt),
      deviceKeyIdHex: laptop.homeSigning.keyIdHex,
      changingDigest: alice.changingDigest,
      lastingDigest: alice.lastingDigest,
      paidUntilMs: now + 30 * DAY,
      standing: true,
      atMs: now,
    })
    roll.addDevice(0, phone.homeSigning.keyIdHex, now + 10)
    alice.home.addDevice(phone, true, now + 10)
    const facet = alice.home.createZkPseudonymFacet({ facetId: 'civic', label: 'Civic', slot: 0, atMs: now + 10 })
    alice.home.grantDeviceFacet({ deviceId: laptop.deviceId, facetId: facet.facetId, role: 'prover', powers: DEFAULT_FACET_POWERS, atMs: now + 10 })
    alice.home.grantDeviceFacet({ deviceId: phone.deviceId, facetId: facet.facetId, role: 'prover', powers: DEFAULT_FACET_POWERS, atMs: now + 10 })
    const laptopFacetKey = deriveFacetDeviceKey(laptop.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place, season })

    // Snapshot pre-demotion standing proof AND pre-batch bundle (which a stolen prover device still holds!)
    const preDemotionStanding = roll.openNamedRight(0, laptop.homeSigning.keyIdHex, AUDIENCE_STANDING, {
      accountId: alice.home.accountId,
      subjectSalt: subSalt,
    }, { throughMs: now + 10 })!
    const preBatchBundle = roll.exportPublicSeatsBundle({ throughMs: now + 10 })

    // Attack A: Alice loses `standing` (`set_standing(false)`, batchEpoch stays 0!).
    // Tracker sees the post-demotion head -> pre-demotion Named proof MUST be refused automatically!
    roll.setStanding(0, false, now + 1_000)
    const postDemotionHead = roll.exportHead({ throughMs: now + 1_000 })
    const tracker = new RollHeadTracker(roll.anchor())
    expect(tracker.verifyHead(postDemotionHead, { nowMs: now + 1_000 }).ok).toBe(true)

    const standingCh = createSignInChallenge({
      rp: RP,
      place,
      audience: AUDIENCE_STANDING,
      rollAnchor: roll.anchor(),
      nowMs: now + 1_000,
    })
    const replayedStanding = signNamedSignIn({
      challenge: standingCh,
      accountId: alice.home.accountId,
      handle: null,
      rollHead: preDemotionStanding.head,
      seatProof: preDemotionStanding.shown,
      deviceKey: laptop.homeSigning,
      powers: DEFAULT_FACET_POWERS,
    })
    expect(await verifySignInWithHome(standingCh, replayedStanding, {
      nowMs: now + 1_000,
      expectedRp: RP,
      rollTracker: tracker,
    })).toEqual({ ok: false, reason: 'roll_head_stale' })

    // Attack B: Alice rotates `s_changing` and removes stolen phone in batch 1.
    // Stolen prover device holding RETIRED `alice.secrets` tries to forge a `ZkDeviceRevocationProof`
    // against Alice's surviving laptop using the pre-batch bundle (`batchEpoch: 0`)!
    const newChanging = globalThis.crypto.getRandomValues(new Uint8Array(32))
    roll.rotateChangingAndCommit(0, memberChanging(newChanging), phone.homeSigning.keyIdHex, now + 60_000)
    const postBatchHead = roll.exportHead({ throughMs: now + 60_000 })
    expect(tracker.verifyHead(postBatchHead, { nowMs: now + 60_000 }).ok).toBe(true)

    const stolenDeviceForgery = await alice.home.createZkDeviceRevocation({
      facetId: facet.facetId,
      place,
      seasonEndMs,
      targetDeviceKeyIdHex: laptopFacetKey.keyIdHex,
      publicSeatsBundle: preBatchBundle,
      rollAnchor: roll.anchor(),
      rotatedSecrets: alice.secrets,
      validAtMs: now + 10,
    })
    // Even WITHOUT an explicit `minRollBatchEpoch`, `rollTracker` MUST automatically refuse the pre-batch forgery!
    expect(await verifyZkDeviceRevocation(stolenDeviceForgery, {
      rollAnchor: roll.anchor(),
      rollTracker: tracker,
      place,
      nowMs: now + 60_000,
    })).toEqual({ ok: false, reason: 'roll_batch_epoch_too_old' })

    // Attack C: Agent sign-in with `parent.kind === 'named'` MUST enforce `challenge.minRollThroughMs`!
    const namedParent: NamedStandingParent = {
      kind: 'named',
      rollLogId: roll.rollLogId,
      accountId: alice.home.accountId,
      devicePublicKeyHex: bytesToHex(laptop.homeSigning.publicKey),
    }
    const agentPower: Power = { who: GUEST, may: ['write'], at: place, from: 'me', until: now + 120_000 }
    const agentLink = signAgentPowerLink({
      issuerKey: laptop.homeSigning,
      parent: namedParent,
      agentPublicKey: agent.homeSigning.publicKey,
      label: 'Helper',
      powers: [agentPower],
      issuedAtMs: now + 10,
    })
    const agentChain: StandingAgentChain = { version: 1, parent: namedParent, links: [agentLink] }
    const agentCh = createSignInChallenge({
      rp: RP,
      place,
      audience: AUDIENCE_CURRENT_MEMBER,
      rollAnchor: roll.anchor(),
      minRollThroughMs: now + 60_000,
      nowMs: now + 60_000,
    })
    const agentAssertion = signAgentSignIn({ challenge: agentCh, chain: agentChain, agentKey: agent.homeSigning })
    expect(await verifySignInWithHome(agentCh, agentAssertion, {
      nowMs: now + 60_000,
      expectedRp: RP,
      verifyNamedDevice: () => ({
        seat: 0,
        validUntilMs: now + 30 * DAY,
        rollEpoch: 2,
        rollBatchEpoch: 1,
        rollThroughMs: now + 10, // stale relative to challenge.minRollThroughMs!
      }),
    })).toEqual({ ok: false, reason: 'roll_head_stale' })

    // Positive control: the exact same assertion succeeds once `rollThroughMs >= challenge.minRollThroughMs`.
    expect((await verifySignInWithHome(agentCh, agentAssertion, {
      nowMs: now + 60_000,
      expectedRp: RP,
      verifyNamedDevice: () => ({
        seat: 0,
        validUntilMs: now + 30 * DAY,
        rollEpoch: 2,
        rollBatchEpoch: 1,
        rollThroughMs: now + 60_000,
      }),
    })).ok).toBe(true)
  }, 30_000)
})
