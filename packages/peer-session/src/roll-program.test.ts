/**
 * End-to-end integration & adversarial refusal tests for `chronolog/roll` (`RollClient` + `rollBinding`)
 * running inside real QuickJS-NG on `LogApplicationSession` + `LogService`:
 *   1. Refusal tests FIRST: unauthorized writers, PII smuggling, early `commit_batch` before
 *      Chronolog `ctx.deadline`, underfilled batch, replayed `rotationNonce`, replayed secret digest,
 *      duplicate queued rotation, forbidden cover mutation, duplicate `paymentId`;
 *   2. Exact byte-for-byte parity between `chronolog/roll` (QuickJS `roll-seat.mjs`) and Rust WASM
 *      `@chronolog/state-tree` `seatRecords`;
 *   3. Full lifecycle: `admit_member` -> `renew` -> `set_standing` -> `add_device` -> batched real + cover
 *      rotations -> `commit_batch` -> `queue_revoke` -> `reinstate` -> `publish_season`;
 *   4. Real Named sign-in, real Plonky3 STARK ZK Pseudonym sign-in, and real `ZkDeviceRevocationProof`
 *      verified against `LogRollAnchor` + `RollHeadTracker` + `RevocationInbox`;
 *   5. `ShownBinding` verified offline via `checkBinding` (including sealing);
 *   6. Checkpoint-only cold reopen (`caughtUp()` on a fresh store — no genesis replay!).
 */
import { encodeUnnamed } from '@chronolog/authority/seats'
import { AUTHORITY_DOMAIN, bytesToHex, hexToBytes } from '@chronolog/canonical'
import { memberChanging, memberLasting } from '@chronolog/crypto'
import {
  AUDIENCE_STANDING,
  AUDIENCE_VOTING_MEMBER,
  createCoverRotationInput,
  createDeviceIdentity,
  createSignInChallenge,
  DEFAULT_FACET_POWERS,
  DEFAULT_ROLL_MIN_BATCH_SIZE,
  deriveFacetDeviceKey,
  HomeIdentity,
  memberCohortsList,
  memberUnnamedSeat,
  openZkSeatWitnessFromPublicSeats,
  RevocationInbox,
  RollHeadTracker,
  rollHandleCommitment,
  rollPaymentCommitment,
  rollSubjectCommitment,
  signNamedSignIn,
  signZkPseudonymSignIn,
  verifyLogRollHead,
  verifyNonRevocationProof,
  verifySignInWithHome,
} from '@chronolog/home-identity'
import { seedStandardModules, STANDARD_MODULE_IMPORTS } from '@chronolog/materializer/std-modules'
import { MemoryBytesStore } from '@chronolog/records'
import { seatRecords } from '@chronolog/state-tree'
import { afterEach, describe, expect, it } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession, type LogOperation } from './log-application.js'
import { admitPrincipal, createLog, createLogIdentity, type LogPrincipalIdentity, type LogServiceApi } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { rollBinding, RollClient } from './roll-program.js'
import { BindingRefused, checkBinding } from './shown-binding.js'

const MINUTE = 60_000
const HOUR = 60 * MINUTE
const DAY = 24 * HOUR
const QUIET = 500
const RP = 'https://namlu.test'
const PLACE = 'space/roll-e2e'
const salt = (n: number): Uint8Array => new Uint8Array(32).fill(n)
const secret = (n: number): Uint8Array => new Uint8Array(32).fill(n)

const open: LogApplicationSession[] = []
afterEach(async () => {
  for (const app of open.splice(0)) await app.close()
})

async function expectAccepted(opPromise: Promise<LogOperation>): Promise<void> {
  const mat = await (await opPromise).materialized()
  expect({ outcome: mat.outcome, rejectionCode: mat.rejectionCode }).toEqual({ outcome: 'accepted', rejectionCode: null })
}

async function expectRejected(opPromise: Promise<LogOperation>, rejectionCode: string): Promise<void> {
  const mat = await (await opPromise).materialized()
  expect({ outcome: mat.outcome, rejectionCode: mat.rejectionCode }).toEqual({ outcome: 'rejected', rejectionCode })
}

async function createRollFixture(opts: {
  readonly cadenceMs?: number
  readonly minBatchSize?: number
  readonly policy?: { readonly word?: string; readonly queueWord?: string; readonly commitWord?: string }
} = {}) {
  const clock = { t: 1_800_000_000_000 }
  const now = () => clock.t
  const owner = createLogIdentity()
  const service = createLogIdentity()
  const host = new LogService({ identity: service, store: new MemoryBytesStore(), now, autoVote: false })
  // Devices here share `host`'s clock: omit the service's clock hint so an in-flight submit
  // never teaches a session a positive clock lead (`noteVoterClock`).
  const submit = host.submitEntries.bind(host)
  host.submitEntries = async (...args) => (await submit(...args)).map(r => {
    if (!r.ok || r.clock === undefined) return r
    const { clock: _, ...rest } = r
    return rest
  })
  const finality = notaryPolicy(host.info().voterId, { quietMs: QUIET, intervalMs: 0 })
  const genesis = await createLog(host, {
    creator: owner,
    creatorAccountId: 'roll-operator',
    createdAtMs: clock.t,
    trustedIssuers: [service.publicKeyHex],
    finality,
  })

  const openSession = async (
    identity: LogPrincipalIdentity,
    store = new MemoryBytesStore(),
    hostOverride: LogServiceApi = host,
  ) => {
    const app = await LogApplicationSession.open({
      genesis,
      identity,
      host: hostOverride,
      store,
      now,
      syncIntervalMs: 0,
    })
    open.push(app)
    await app.caughtUp()
    return app
  }

  const app = await openSession(owner)
  await seedStandardModules(app.cas, ['chronolog/roll'])
  const rollModRef = STANDARD_MODULE_IMPORTS['chronolog/roll']!
  await app.session.publishContent([rollModRef.slice('cas:sha256-'.length)])
  await app.bindTopic(rollBinding({
    cadenceMs: opts.cadenceMs ?? 60_000,
    minBatchSize: opts.minBatchSize ?? 2,
    ...(opts.policy !== undefined ? { policy: opts.policy } : {}),
  }))
  await app.caughtUp()

  const waitUntil = async (targetMs: number) => {
    for (;;) {
      const at = await host.nextVoteAt(genesis.logId)
      if (at === null || at > targetMs) { clock.t = Math.max(clock.t, targetMs); return }
      clock.t = Math.max(clock.t + 1, at)
      await host.vote(genesis.logId)
    }
  }
  const settle = async (advanceMs = 2_000, ...extraApps: LogApplicationSession[]) => {
    const sessions = [app, ...extraApps]
    // Push all locally authored entries to `host` BEFORE advancing the clock or voting,
    // otherwise the notary closes the window first and those writes are refused as late.
    for (const s of sessions) await s.caughtUp()
    const targetEnd = clock.t + advanceMs
    // A burst of writes at a fixed clock advances `#lastAuthored` ahead of `clock.t`: catch up before voting.
    let newest = clock.t
    for (const s of sessions) {
      for (const domain of [AUTHORITY_DOMAIN, ...s.session.domains.map(d => d.domain)]) {
        for (const item of s.session.peerItems(domain)) if (item.timestamp > newest) newest = item.timestamp
      }
    }
    if (newest > clock.t) clock.t = newest
    await host.vote(genesis.logId)
    await waitUntil(Math.max(targetEnd, clock.t + QUIET + 1))
    await host.vote(genesis.logId)
    for (const s of sessions) await s.caughtUp()
    for (const s of sessions) await s.caughtUp()
  }
  await settle()

  return { clock, now, owner, service, host, genesis, app, roll: new RollClient(app), openSession, settle }
}

describe('chronolog/roll domain program on LogApplicationSession (U-2c / U-2d / U-2e / U-6)', () => {
  it('enforces all adversarial refusals: unauthorized writer, PII smuggling, duplicate seats/devices/handles/nullifiers, early/underfilled batch, replay, public cover labels, salted payments, and seasons', async () => {
    // Default `rollBinding()` MUST require `minBatchSize >= 2` (prevents anonymity-set-of-1 flushes by default).
    expect(rollBinding().config.minBatchSize).toBe(DEFAULT_ROLL_MIN_BATCH_SIZE)
    expect(DEFAULT_ROLL_MIN_BATCH_SIZE).toBeGreaterThanOrEqual(2)

    const { clock, owner, host, genesis, app, roll, openSession, settle } = await createRollFixture({ cadenceMs: 60_000, minBatchSize: 2 })
    const aliceDev = createDeviceIdentity('AliceLaptop')
    const bobDev = createDeviceIdentity('BobLaptop')
    const carolDev = createDeviceIdentity('CarolLaptop')
    const outsider = createLogIdentity()

    // Admit outsider as a plain writer (NO `bind` permission!)
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: outsider.publicKeyHex, role: 'writer' })
    await settle()

    const outsiderApp = await openSession(outsider)
    const outsiderRoll = new RollClient(outsiderApp)

    // 1. Unauthorized writer attempting `admit_member` is refused by Chronolog authority (`AUTHORITY_ASK`)!
    await expectRejected(
      outsiderRoll.admitMember({
        subjectCommitment: rollSubjectCommitment('acct-eve', salt(1)),
        deviceKeyIdHex: aliceDev.homeSigning.keyIdHex,
        changingDigest: memberChanging(secret(1)),
        lastingDigest: memberLasting(secret(2)),
        paidUntilMs: clock.t + 30 * DAY,
      }),
      'AUTHORITY_ASK:bind@topic:roll',
    )

    // 2. PII smuggling (camelCase, snake_case, nested objects, cleartext `paymentId`, and unexpected fields) is refused!
    await expectRejected(
      app.write('roll', 'admit_member', {
        accountId: 'alice-real-id',
        subjectCommitmentHex: bytesToHex(rollSubjectCommitment('acct-alice', salt(1))),
        deviceKeyIdHex: aliceDev.homeSigning.keyIdHex,
        changingDigestHex: bytesToHex(memberChanging(secret(10))),
        lastingDigestHex: bytesToHex(memberLasting(secret(11))),
        paidUntilMs: clock.t + 30 * DAY,
      }),
      'roll:pii_forbidden: accountId',
    )

    await expectRejected(
      app.write('roll', 'admit_member', {
        account_id: 'alice-snake',
        subjectCommitmentHex: bytesToHex(rollSubjectCommitment('acct-alice', salt(1))),
        deviceKeyIdHex: aliceDev.homeSigning.keyIdHex,
        changingDigestHex: bytesToHex(memberChanging(secret(10))),
        lastingDigestHex: bytesToHex(memberLasting(secret(11))),
        paidUntilMs: clock.t + 30 * DAY,
      }),
      'roll:pii_forbidden: account_id',
    )

    await expectRejected(
      app.write('roll', 'admit_member', {
        meta: { email: 'alice@example.test' },
        subjectCommitmentHex: bytesToHex(rollSubjectCommitment('acct-alice', salt(1))),
        deviceKeyIdHex: aliceDev.homeSigning.keyIdHex,
        changingDigestHex: bytesToHex(memberChanging(secret(10))),
        lastingDigestHex: bytesToHex(memberLasting(secret(11))),
        paidUntilMs: clock.t + 30 * DAY,
      }),
      'roll:pii_forbidden: email',
    )

    await expectRejected(
      app.write('roll', 'admit_member', {
        extraNote: 'smuggled-tag',
        subjectCommitmentHex: bytesToHex(rollSubjectCommitment('acct-alice', salt(1))),
        deviceKeyIdHex: aliceDev.homeSigning.keyIdHex,
        changingDigestHex: bytesToHex(memberChanging(secret(10))),
        lastingDigestHex: bytesToHex(memberLasting(secret(11))),
        paidUntilMs: clock.t + 30 * DAY,
      }),
      'roll:unexpected_field: extraNote',
    )

    // Admit Alice (seat 0) with handle commitment and admission nullifier
    const aliceNullifier = salt(91)
    const aliceHandleCommit = rollHandleCommitment('alice-unique', salt(92))
    await expectAccepted(roll.admitMember({
      subjectCommitment: rollSubjectCommitment('acct-alice', salt(1)),
      handleCommitment: aliceHandleCommit,
      admissionNullifier: aliceNullifier,
      deviceKeyIdHex: aliceDev.homeSigning.keyIdHex,
      changingDigest: memberChanging(secret(10)),
      lastingDigest: memberLasting(secret(11)),
      paidUntilMs: clock.t + 30 * DAY,
      standing: true,
    }))

    // Duplicate member / duplicate seat attacks MUST all be refused:
    //   - Duplicate subjectCommitment (`roll:member_exists`)
    await expectRejected(
      roll.admitMember({
        subjectCommitment: rollSubjectCommitment('acct-alice', salt(1)),
        deviceKeyIdHex: bobDev.homeSigning.keyIdHex,
        changingDigest: memberChanging(secret(12)),
        lastingDigest: memberLasting(secret(13)),
        paidUntilMs: clock.t + 30 * DAY,
      }),
      'roll:member_exists',
    )

    //   - Duplicate admissionNullifier (same person trying to claim a second seat with a fresh subject salt!)
    await expectRejected(
      roll.admitMember({
        subjectCommitment: rollSubjectCommitment('acct-alice-alt', salt(93)),
        admissionNullifier: aliceNullifier,
        deviceKeyIdHex: bobDev.homeSigning.keyIdHex,
        changingDigest: memberChanging(secret(12)),
        lastingDigest: memberLasting(secret(13)),
        paidUntilMs: clock.t + 30 * DAY,
      }),
      'roll:nullifier_used',
    )

    //   - Duplicate active deviceKeyIdHex on `admit_member` (`roll:device_in_use`)
    await expectRejected(
      roll.admitMember({
        subjectCommitment: rollSubjectCommitment('acct-bob', salt(2)),
        deviceKeyIdHex: aliceDev.homeSigning.keyIdHex,
        changingDigest: memberChanging(secret(20)),
        lastingDigest: memberLasting(secret(21)),
        paidUntilMs: clock.t + 30 * DAY,
      }),
      'roll:device_in_use',
    )

    //   - Duplicate handleCommitment on `admit_member` (`roll:handle_in_use`)
    await expectRejected(
      roll.admitMember({
        subjectCommitment: rollSubjectCommitment('acct-bob', salt(2)),
        handleCommitment: aliceHandleCommit,
        deviceKeyIdHex: bobDev.homeSigning.keyIdHex,
        changingDigest: memberChanging(secret(20)),
        lastingDigest: memberLasting(secret(21)),
        paidUntilMs: clock.t + 30 * DAY,
      }),
      'roll:handle_in_use',
    )

    //   - Cross-seat reuse of Alice's `changingDigest` or `lastingDigest` (`roll:replayed_secret_digest`)
    await expectRejected(
      roll.admitMember({
        subjectCommitment: rollSubjectCommitment('acct-bob', salt(2)),
        deviceKeyIdHex: bobDev.homeSigning.keyIdHex,
        changingDigest: memberChanging(secret(10)),
        lastingDigest: memberLasting(secret(21)),
        paidUntilMs: clock.t + 30 * DAY,
      }),
      'roll:replayed_secret_digest',
    )

    // Admit Bob (seat 1) cleanly
    await expectAccepted(roll.admitMember({
      subjectCommitment: rollSubjectCommitment('acct-bob', salt(2)),
      deviceKeyIdHex: bobDev.homeSigning.keyIdHex,
      changingDigest: memberChanging(secret(20)),
      lastingDigest: memberLasting(secret(21)),
      paidUntilMs: clock.t + 30 * DAY,
    }))

    //   - Attaching Alice's active device to Bob's seat via `add_device` MUST be refused (`roll:device_in_use`)
    await expectRejected(roll.addDevice({ seat: 1, deviceKeyIdHex: aliceDev.homeSigning.keyIdHex }), 'roll:device_in_use')

    // 3. Cleartext `paymentId` on `renew` is refused (`roll:pii_forbidden`); salted `paymentCommitment` enforces idempotency!
    await expectRejected(
      app.write('roll', 'renew', {
        seat: 0,
        paidUntilMs: clock.t + 60 * DAY,
        paymentId: 'stripe-pi-001',
      }),
      'roll:pii_forbidden: paymentId',
    )

    const payCommit = rollPaymentCommitment('stripe-pi-001', salt(99))
    await expectAccepted(roll.renewMembership({ seat: 0, paidUntilMs: clock.t + 60 * DAY, paymentCommitment: payCommit }))
    await expectRejected(roll.renewMembership({ seat: 0, paidUntilMs: clock.t + 90 * DAY, paymentCommitment: payCommit }), 'roll:payment_already_applied')

    // 4. Empty `commit_batch` is refused (`roll:batch_empty`)!
    await expectRejected(roll.commitBatch(), 'roll:batch_empty')

    // 5. Invalid rotation attempts are refused:
    //    - Wrong rotationNonce (2 instead of 1)
    await expectRejected(
      roll.queueRotation({
        seat: 0,
        kind: 'changing',
        rotationNonce: 2,
        newChangingDigest: memberChanging(secret(30)),
      }),
      'roll:stale_rotation_nonce: expected 1',
    )

    //    - Replaying current changingDigest
    await expectRejected(
      roll.queueRotation({
        seat: 0,
        kind: 'changing',
        rotationNonce: 1,
        newChangingDigest: memberChanging(secret(10)),
      }),
      'roll:replayed_secret_digest',
    )

    //    - Public `kind: 'cover'` label is FORBIDDEN (`roll:invalid_input`) so cover traffic is never tagged on the log!
    await expectRejected(
      app.write('roll', 'queue_rotation', {
        seat: 0,
        kind: 'cover',
        rotationNonce: 1,
        newChangingDigestHex: bytesToHex(memberChanging(secret(31))),
        newLastingDigestHex: null,
        removeDeviceKeyIdHex: null,
      }),
      'roll:invalid_input: kind',
    )

    // Queue Alice's rotation (1 of minBatchSize=2)
    await expectAccepted(roll.queueRotation({
      seat: 0,
      kind: 'changing',
      rotationNonce: 1,
      newChangingDigest: memberChanging(secret(32)),
    }))

    // Duplicate rotation for same seat in same batch MUST be refused!
    await expectRejected(
      roll.queueRotation({
        seat: 0,
        kind: 'changing',
        rotationNonce: 1,
        newChangingDigest: memberChanging(secret(33)),
      }),
      'roll:rotation_already_queued',
    )

    // 6. Underfilled `commit_batch` (1 < minBatchSize 2) MUST be refused (`roll:batch_underfilled`)!
    await expectRejected(roll.commitBatch(), 'roll:batch_underfilled: 1 < 2')

    // Queue Bob's cover rotation (indistinguishable `kind: 'changing'`) -> now pendingCount === 2, scheduled at `nextBatchAtMs`
    const coverBob = createCoverRotationInput({ seat: 1, rotationNonce: 1 })
    expect(coverBob.input.kind).toBe('changing')
    await expectAccepted(app.write('roll', coverBob.command, coverBob.input))

    const pending = await roll.pendingBatch()
    expect(pending.pendingCount).toBe(2)
    expect(pending.nextBatchAtMs).toBeGreaterThan(clock.t)

    // 7. Early `commit_batch` BEFORE `nextBatchAtMs` deadline MUST be refused (`roll:batch_too_early`)!
    await expectRejected(roll.commitBatch(), `roll:batch_too_early: ${pending.nextBatchAtMs}`)

    // Advance clock PAST `nextBatchAtMs` so Chronolog voters close past the deadline, then `commit_batch` succeeds!
    const deltaToDeadline = pending.nextBatchAtMs - clock.t + 1_000
    await settle(deltaToDeadline)
    await expectAccepted(roll.commitBatch())
    await settle()

    const headAfter = await roll.head()
    expect(headAfter.batchEpoch).toBe(1)
    expect(headAfter.lastBatch?.totalApplied).toBe(2)

    // 8. Replaying `rotationNonce: 1` or retired `secret(10)` after batch 1 MUST be refused!
    await expectRejected(
      roll.queueRotation({
        seat: 0,
        kind: 'changing',
        rotationNonce: 1,
        newChangingDigest: memberChanging(secret(34)),
      }),
      'roll:stale_rotation_nonce: expected 2',
    )

    await expectRejected(
      roll.queueRotation({
        seat: 0,
        kind: 'changing',
        rotationNonce: 2,
        newChangingDigest: memberChanging(secret(10)),
      }),
      'roll:replayed_secret_digest',
    )

    // 9. Queue a rotation for Bob (`secret(25)`), then `queue_revoke` for Bob (retires `secret(25)`!) + cover for Alice,
    //    settle batch 2, then refuse reinstating Bob with EITHER `secret(20)` OR cancelled `secret(25)`!
    await expectAccepted(roll.queueRotation({
      seat: 1,
      kind: 'changing',
      rotationNonce: 2,
      newChangingDigest: memberChanging(secret(25)),
    }))
    await expectAccepted(roll.queueRevoke({ seat: 1 }))
    const coverAlice2 = createCoverRotationInput({ seat: 0, rotationNonce: 2 })
    await expectAccepted(app.write('roll', coverAlice2.command, coverAlice2.input))
    const pending2 = await roll.pendingBatch()
    await settle(pending2.nextBatchAtMs - clock.t + 1_000)
    await expectAccepted(roll.commitBatch())
    await settle()

    await expectRejected(
      roll.reinstateMember({
        seat: 1,
        newChangingDigest: memberChanging(secret(20)), // retired before revocation!
        deviceKeyIdHex: bobDev.homeSigning.keyIdHex,
        paidUntilMs: clock.t + 30 * DAY,
        standing: false,
        preserveContinuousTenure: true,
      }),
      'roll:replayed_secret_digest',
    )

    await expectRejected(
      roll.reinstateMember({
        seat: 1,
        newChangingDigest: memberChanging(secret(25)), // cancelled pending rotation digest!
        deviceKeyIdHex: bobDev.homeSigning.keyIdHex,
        paidUntilMs: clock.t + 30 * DAY,
        standing: false,
        preserveContinuousTenure: true,
      }),
      'roll:replayed_secret_digest',
    )

    // Reinstate Bob replacing `lastingDigest` (`secret(21)` -> `secret(27)`):
    //   - Old `secret(21)` MUST now be permanently retired!
    //   - Revocation bumped Bob's `rotationNonce` (1 -> 2), so replaying pre-revoke `rotationNonce: 2` MUST be refused!
    await expectAccepted(roll.reinstateMember({
      seat: 1,
      newChangingDigest: memberChanging(secret(26)),
      newLastingDigest: memberLasting(secret(27)),
      deviceKeyIdHex: carolDev.homeSigning.keyIdHex,
      paidUntilMs: clock.t + 30 * DAY,
      standing: false,
      preserveContinuousTenure: true,
    }))

    await expectRejected(
      roll.queueRotation({
        seat: 1,
        kind: 'changing',
        rotationNonce: 2, // stale! Revocation incremented rotationNonce to 2, so next must be 3!
        newChangingDigest: memberChanging(secret(28)),
      }),
      'roll:stale_rotation_nonce: expected 3',
    )

    await expectRejected(
      roll.queueRotation({
        seat: 1,
        kind: 'lasting',
        rotationNonce: 3,
        newChangingDigest: memberChanging(secret(28)),
        newLastingDigest: memberLasting(secret(21)), // replaced during reinstate!
      }),
      'roll:replayed_secret_digest',
    )

    // 10. `publish_season` refuses unbounded `validUntilMs` (> 366 days) and duplicate `seasonId`!
    await expectRejected(
      roll.publishSeason({
        seasonId: '2027-too-long',
        validUntilMs: clock.t + 400 * DAY,
      }),
      'roll:invalid_input: validUntilMs',
    )
    await expectAccepted(roll.publishSeason({
      seasonId: '2027-S1',
      validUntilMs: clock.t + 21 * DAY,
    }))
    await expectRejected(
      roll.publishSeason({
        seasonId: '2027-S1',
        validUntilMs: clock.t + 30 * DAY,
      }),
      'roll:season_exists: 2027-S1',
    )
  }, 60_000)

  it('maintains byte-for-byte seat record parity with Rust tree.wasm, verifies Named + ZK sign-in + ShownBinding, and cold-reopens from checkpoint', async () => {
    const { clock, owner, host, genesis, app, roll, openSession, settle } = await createRollFixture({ cadenceMs: 60_000, minBatchSize: 2 })
    const aliceLaptop = createDeviceIdentity('AliceLaptop')
    const alicePhone = createDeviceIdentity('AlicePhone')
    const bobLaptop = createDeviceIdentity('BobLaptop')
    const aliceSubSalt = salt(41)
    const aliceHandleSalt = salt(42)
    const bobSubSalt = salt(43)

    const aliceInit = HomeIdentity.create({
      homeLogId: 'home-alice-e2e',
      accountId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      rollLogId: roll.rollLogId,
      seat: 0,
      handle: 'alice',
      primaryDevice: aliceLaptop,
      atMs: clock.t,
    })
    const bobInit = HomeIdentity.create({
      homeLogId: 'home-bob-e2e',
      accountId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      rollLogId: roll.rollLogId,
      seat: 1,
      handle: 'bob',
      primaryDevice: bobLaptop,
      atMs: clock.t,
    })

    // Admit Alice (with handle + standing) and Bob, plus add Alice's second device
    await expectAccepted(roll.admitMember({
      subjectCommitment: rollSubjectCommitment(aliceInit.home.accountId, aliceSubSalt),
      handleCommitment: rollHandleCommitment('alice', aliceHandleSalt),
      deviceKeyIdHex: aliceLaptop.homeSigning.keyIdHex,
      changingDigest: aliceInit.changingDigest,
      lastingDigest: aliceInit.lastingDigest,
      paidUntilMs: clock.t + 60 * DAY,
      standing: true,
    }))
    await expectAccepted(roll.admitMember({
      subjectCommitment: rollSubjectCommitment(bobInit.home.accountId, bobSubSalt),
      deviceKeyIdHex: bobLaptop.homeSigning.keyIdHex,
      changingDigest: bobInit.changingDigest,
      lastingDigest: bobInit.lastingDigest,
      paidUntilMs: clock.t + 60 * DAY,
      standing: false,
    }))
    await expectAccepted(roll.addDevice({ seat: 0, deviceKeyIdHex: alicePhone.homeSigning.keyIdHex }))
    await settle()

    // 1. Byte-for-byte parity oracle: QuickJS `chronolog/roll` seatRecords === Rust WASM `seatRecords(...)`!
    const bundle0 = await roll.exportPublicSeatsBundle()
    expect(bundle0).not.toBeNull()
    expect(bundle0!.seats).toHaveLength(2)
    const m0 = (await roll.getMember(0))!
    const m1 = (await roll.getMember(1))!
    const rustRecords = seatRecords([m0, m1].map(m => ({
      fact: hexToBytes(m.lastFactHex),
      seat: m.seat,
      devices: m.devices.map(hexToBytes),
      cohorts: memberCohortsList(m),
      subject: hexToBytes(m.subjectCommitmentHex),
      ...(m.handleCommitmentHex ? { handle: hexToBytes(m.handleCommitmentHex) } : {}),
      unnamed: encodeUnnamed(memberUnnamedSeat(m)),
    })))
    expect(bundle0!.seats[0]!.record64Hex).toBe(bytesToHex(rustRecords[0]!))
    expect(bundle0!.seats[1]!.record64Hex).toBe(bytesToHex(rustRecords[1]!))

    // 2. ShownBinding verifies `chronolog/roll` offline by log id alone!
    const boundProof = await roll.showBinding()
    expect(boundProof).not.toBeNull()
    const checkedBinding = checkBinding(boundProof!, {
      log: app.logId,
      topic: 'roll',
      module: STANDARD_MODULE_IMPORTS['chronolog/roll']!,
    })
    expect(checkedBinding.program.module).toBe(STANDARD_MODULE_IMPORTS['chronolog/roll'])
    expect(checkedBinding.sealed).toBe(false)

    // 3. LogRollHead + Named sign-in + Real Plonky3 STARK ZK Pseudonym sign-in verified via RollHeadTracker!
    const anchor = roll.anchor()
    const tracker = new RollHeadTracker(anchor)
    const verifiedHead0 = tracker.verifyHead(bundle0!.head, { nowMs: clock.t })
    expect(verifiedHead0).toMatchObject({ ok: true })

    const ch0 = createSignInChallenge({
      rp: RP,
      place: PLACE,
      audience: AUDIENCE_VOTING_MEMBER,
      rollAnchor: anchor,
      nowMs: clock.t,
    })

    // Named sign-in with attested handle
    const openedNamed = await roll.openNamedRight(0, aliceLaptop.homeSigning.keyIdHex, AUDIENCE_VOTING_MEMBER, {
      accountId: aliceInit.home.accountId,
      subjectSalt: aliceSubSalt,
      handle: 'alice',
      handleSalt: aliceHandleSalt,
    })
    expect(openedNamed).not.toBeNull()
    const namedVerified = await verifySignInWithHome(
      ch0,
      signNamedSignIn({
        challenge: ch0,
        accountId: aliceInit.home.accountId,
        handle: 'alice',
        rollHead: openedNamed!.head,
        seatProof: openedNamed!.shown,
        deviceKey: aliceLaptop.homeSigning,
        powers: DEFAULT_FACET_POWERS,
      }),
      { nowMs: clock.t, expectedRp: RP, rollTracker: tracker },
    )
    expect(namedVerified).toMatchObject({ ok: true })
    if (namedVerified.ok) {
      expect(namedVerified.identity.handle).toBe('alice')
      expect(namedVerified.identity.seat).toBe(0)
      expect(namedVerified.identity.rollBatchEpoch).toBe(0)
    }

    // Real Plonky3 STARK ZK Pseudonym sign-in directly from zero-leak `PublicSeatsBundle`!
    aliceInit.home.addDevice(alicePhone, false, clock.t)
    const facet = aliceInit.home.createZkPseudonymFacet({ facetId: 'forum', label: 'Forum', slot: 0, atMs: clock.t })
    aliceInit.home.grantDeviceFacet({ deviceId: aliceLaptop.deviceId, facetId: facet.facetId, role: 'prover', powers: DEFAULT_FACET_POWERS, atMs: clock.t })
    aliceInit.home.grantDeviceFacet({ deviceId: alicePhone.deviceId, facetId: facet.facetId, role: 'delegated', powers: DEFAULT_FACET_POWERS, atMs: clock.t })
    const season = '2027-W03'
    const seasonEndMs = clock.t + 21 * DAY
    const phoneFacetKey = deriveFacetDeviceKey(alicePhone.masterSeed, { facetSalt: hexToBytes(facet.saltHex), place: PLACE, season })

    const phoneCred = await aliceInit.home.mintZkFacetCredential({
      facetId: facet.facetId,
      targetDevice: { deviceId: alicePhone.deviceId, facetKeyPair: phoneFacetKey },
      place: PLACE,
      season,
      seasonEndMs,
      audience: AUDIENCE_VOTING_MEMBER,
      publicSeatsBundle: bundle0!,
      rollAnchor: anchor,
      secrets: aliceInit.secrets,
      validAtMs: clock.t,
    })
    const zkVerified = await verifySignInWithHome(
      ch0,
      signZkPseudonymSignIn({ challenge: ch0, credential: phoneCred, deviceFacetKey: phoneFacetKey }),
      { nowMs: clock.t, expectedRp: RP, rollTracker: tracker },
    )
    expect(zkVerified).toMatchObject({ ok: true })

    // Non-revocation proof for Alice's commitment succeeds before rotation!
    const oldAliceCommitment = m0.seatCommitmentHex
    const nonRev0 = await roll.proveNonRevoked(oldAliceCommitment)
    expect(nonRev0).not.toBeNull()
    expect(verifyNonRevocationProof(nonRev0!, oldAliceCommitment, anchor, { nowMs: clock.t })).toMatchObject({ ok: true })

    // 4. Batched rotation (Alice drops stolen phone + Bob cover rotation) -> ZkDeviceRevocationProof -> RevocationInbox!
    const newAliceChanging = globalThis.crypto.getRandomValues(new Uint8Array(32))
    const bobCover = createCoverRotationInput({ seat: 1, rotationNonce: 1 })
    await expectAccepted(roll.queueRotation({
      seat: 0,
      kind: 'changing',
      rotationNonce: 1,
      newChangingDigest: memberChanging(newAliceChanging),
      removeDeviceKeyIdHex: alicePhone.homeSigning.keyIdHex,
    }))
    await expectAccepted(app.write('roll', bobCover.command, bobCover.input))

    const pending = await roll.pendingBatch()
    await settle(pending.nextBatchAtMs - clock.t + 1_000)
    await expectAccepted(roll.commitBatch())
    await settle()

    // Old commitment is now revoked (`proveNonRevoked` returns null); new commitment proves non-revoked!
    expect(await roll.proveNonRevoked(oldAliceCommitment)).toBeNull()
    const m0After = (await roll.getMember(0))!
    const nonRev1 = await roll.proveNonRevoked(m0After.seatCommitmentHex)
    expect(nonRev1).not.toBeNull()
    expect(verifyNonRevocationProof(nonRev1!, m0After.seatCommitmentHex, anchor, { nowMs: clock.t, minRollBatchEpoch: 1 })).toMatchObject({ ok: true })

    // Stolen phone is blocked via ZkDeviceRevocationProof under post-batch LogRollHead (`minRollBatchEpoch: 1`)!
    const bundle1 = (await roll.exportPublicSeatsBundle())!
    const zkRev = await aliceInit.home.createZkDeviceRevocation({
      facetId: facet.facetId,
      place: PLACE,
      seasonEndMs,
      audience: AUDIENCE_VOTING_MEMBER,
      targetDeviceKeyIdHex: phoneFacetKey.keyIdHex,
      publicSeatsBundle: bundle1,
      rollAnchor: anchor,
      rotatedSecrets: { seat: 0, changingSecret: newAliceChanging, lastingSecret: aliceInit.secrets.lastingSecret },
      validAtMs: clock.t,
    })
    const inbox = new RevocationInbox()
    expect(await inbox.ingestZkRevocation(zkRev, {
      rollAnchor: anchor,
      rollTracker: tracker,
      place: PLACE,
      audience: AUDIENCE_VOTING_MEMBER,
      minRollBatchEpoch: 1,
      nowMs: clock.t,
    })).toEqual({ ok: true, rollBatchEpoch: 1 })

    const ch1 = createSignInChallenge({
      rp: RP,
      place: PLACE,
      audience: AUDIENCE_VOTING_MEMBER,
      rollAnchor: anchor,
      nowMs: clock.t,
    })
    expect(await verifySignInWithHome(
      ch1,
      signZkPseudonymSignIn({ challenge: ch1, credential: phoneCred, deviceFacetKey: phoneFacetKey }),
      { nowMs: clock.t, expectedRp: RP, isRevoked: q => inbox.isRevoked(q) },
    )).toEqual({ ok: false, reason: 'facet_device_revoked' })

    // Standing check & seasonal checkpoint
    await expectAccepted(roll.publishSeason({ seasonId: season, validUntilMs: seasonEndMs }))
    await settle()
    expect((await roll.seasons()).map(s => s.seasonId)).toContain(season)

    // 5. Checkpoint cold reopen: fresh reader session starts from published checkpoint (NO genesis replay!)
    const reader = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: reader.publicKeyHex, role: 'reader' })
    await settle()
    await app.publishCheckpoint('/')
    await settle()
    const readerApp = await openSession(reader, new MemoryBytesStore())
    await readerApp.caughtUp()
    const readerRoll = new RollClient(readerApp)

    const readerHead = await readerRoll.exportHead()
    expect(readerHead).not.toBeNull()
    const readerVerified = verifyLogRollHead(readerHead!, anchor, { nowMs: clock.t })
    expect(readerVerified).toMatchObject({ ok: true })
    const ownerHead = (await roll.exportHead())!
    expect(readerHead!.seatsRootHex).toBe(ownerHead.seatsRootHex)

    const readerBundle = (await readerRoll.exportPublicSeatsBundle())!
    const reopenedWitness = openZkSeatWitnessFromPublicSeats(readerBundle, 0, anchor, { nowMs: clock.t })
    expect(reopenedWitness.verified.batchEpoch).toBe(1)

    // Verify `AUDIENCE_STANDING` Named proof directly from the checkpoint-reopened reader!
    const readerNamed = await readerRoll.openNamedRight(0, aliceLaptop.homeSigning.keyIdHex, AUDIENCE_STANDING, {
      accountId: aliceInit.home.accountId,
      subjectSalt: aliceSubSalt,
    })
    expect(readerNamed).not.toBeNull()
    const standingCh = createSignInChallenge({ rp: RP, place: PLACE, audience: AUDIENCE_STANDING, rollAnchor: anchor, nowMs: clock.t })
    const standingOk = await verifySignInWithHome(
      standingCh,
      signNamedSignIn({
        challenge: standingCh,
        accountId: aliceInit.home.accountId,
        handle: null,
        rollHead: readerNamed!.head,
        seatProof: readerNamed!.shown,
        deviceKey: aliceLaptop.homeSigning,
        powers: DEFAULT_FACET_POWERS,
      }),
      { nowMs: clock.t, expectedRp: RP },
    )
    expect(standingOk).toMatchObject({ ok: true })
  }, 90_000)

  it('defeats batch timing attacks (missed-deadline immediate flush, late-arrival piggybacking/stalling) and stalling Roll operators via policy.commitWord', async () => {
    const { clock, owner, host, genesis, roll, openSession, settle } = await createRollFixture({
      cadenceMs: 60_000,
      minBatchSize: 2,
      policy: { commitWord: 'write' },
    })
    const watcher = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: watcher.publicKeyHex, role: 'writer' })
    await settle()
    const watcherApp = await openSession(watcher)
    const watcherRoll = new RollClient(watcherApp)

    for (let i = 0; i < 3; i++) {
      const dev = createDeviceIdentity(`TimingDev-${i}`)
      await expectAccepted(roll.admitMember({
        subjectCommitment: rollSubjectCommitment(`acct-timing-${i}`, salt(110 + i)),
        deviceKeyIdHex: dev.homeSigning.keyIdHex,
        changingDigest: memberChanging(secret(110 + i)),
        lastingDigest: memberLasting(secret(120 + i)),
        paidUntilMs: clock.t + 30 * DAY,
      }))
    }
    await settle(2_000, watcherApp)

    // 1. Alice queues (1 of 2); her aligned boundary passes while the batch is still underfilled.
    await expectAccepted(roll.queueRotation({
      seat: 0,
      kind: 'changing',
      rotationNonce: 1,
      newChangingDigest: memberChanging(secret(131)),
    }))
    const afterAlice = await roll.pendingBatch()
    const aliceBoundary = afterAlice.nextBatchAtMs
    await settle(aliceBoundary - clock.t + 5_000, watcherApp)

    // 2. Bob arrives AFTER Alice's missed boundary!
    //    `nextBatchAtMs` MUST advance to Bob's aligned boundary, and an immediate `commit_batch` MUST be refused!
    await expectAccepted(roll.queueRotation({
      seat: 1,
      kind: 'changing',
      rotationNonce: 1,
      newChangingDigest: memberChanging(secret(132)),
    }))
    const afterBob = await roll.pendingBatch()
    expect(afterBob.nextBatchAtMs).toBeGreaterThan(clock.t)
    await expectRejected(roll.commitBatch(), `roll:batch_too_early: ${afterBob.nextBatchAtMs}`)

    // 3. Advance PAST Bob's aligned boundary so Alice+Bob are ready, then Carol arrives late!
    await settle(afterBob.nextBatchAtMs - clock.t + 1_000, watcherApp)
    await expectAccepted(roll.queueRotation({
      seat: 2,
      kind: 'changing',
      rotationNonce: 1,
      newChangingDigest: memberChanging(secret(133)),
    }))
    await settle(2_000, watcherApp)

    // 4. Operator stalls! Plain writer `watcher` (no `bind` right, only `policy.commitWord = 'write'`)
    //    settles Alice+Bob cleanly while Carol stays deferred for her own aligned boundary!
    await expectAccepted(watcherRoll.commitBatch())
    await settle(2_000, watcherApp)

    const headAfter = await roll.head()
    expect(headAfter.batchEpoch).toBe(1)
    expect(headAfter.lastBatch?.totalApplied).toBe(2)
    const pendingAfter = await roll.pendingBatch()
    expect(pendingAfter.pendingCount).toBe(1)
    expect(pendingAfter.nextBatchAtMs).toBeGreaterThan(clock.t)
    await expectRejected(watcherRoll.commitBatch(), 'roll:batch_underfilled: 1 < 2')
  }, 60_000)

  it('refuses stale checkpoints from a lying log service, survives an offline/censoring log service via local held checkpoints, and verifies chronolog/roll binding offline', async () => {
    const { clock, owner, host, genesis, app, roll, openSession, settle } = await createRollFixture({
      cadenceMs: 60_000,
      minBatchSize: 2,
    })
    const aliceDev = createDeviceIdentity('ReaderAlice')
    const bobDev = createDeviceIdentity('ReaderBob')
    const reader = createLogIdentity()

    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: reader.publicKeyHex, role: 'reader' })
    await expectAccepted(roll.admitMember({
      subjectCommitment: rollSubjectCommitment('acct-reader-alice', salt(141)),
      deviceKeyIdHex: aliceDev.homeSigning.keyIdHex,
      changingDigest: memberChanging(secret(141)),
      lastingDigest: memberLasting(secret(142)),
      paidUntilMs: clock.t + 30 * DAY,
    }))
    await expectAccepted(roll.admitMember({
      subjectCommitment: rollSubjectCommitment('acct-reader-bob', salt(143)),
      deviceKeyIdHex: bobDev.homeSigning.keyIdHex,
      changingDigest: memberChanging(secret(143)),
      lastingDigest: memberLasting(secret(144)),
      paidUntilMs: clock.t + 30 * DAY,
    }))
    await settle()
    // Publish checkpoints for both `'/'` and `'authority'` so non-signing readers can verify binding & heads.
    await app.publishCheckpoint()
    await settle()

    let checkpointMode: 'normal' | 'offline' | 'stale' = 'normal'
    let staleCheckpoint: Awaited<ReturnType<LogService['getLatestCheckpoint']>> = null
    const adversarialHost: LogServiceApi = new Proxy(host, {
      get(target, prop) {
        if (prop === 'getLatestCheckpoint') {
          return async (...args: Parameters<LogService['getLatestCheckpoint']>) => {
            if (checkpointMode === 'offline') throw new Error('503 censoring log service')
            if (checkpointMode === 'stale') return staleCheckpoint
            return target.getLatestCheckpoint(...args)
          }
        }
        const value = Reflect.get(target, prop, target)
        return typeof value === 'function' ? value.bind(target) : value
      },
    })

    const readerApp = await openSession(reader, new MemoryBytesStore(), adversarialHost)
    await readerApp.caughtUp()
    const readerTracker = new RollHeadTracker({ rollLogId: genesis.logId, domain: '/', topic: 'roll' })
    const readerRoll = new RollClient(readerApp, { tracker: readerTracker })

    // 1. Offline program binding verification succeeds for `chronolog/roll` and refuses any swapped module!
    const verifiedBinding = await readerRoll.verifyProgramBinding()
    expect(verifiedBinding).not.toBeNull()
    expect(verifiedBinding!.bound.program.module).toBe(STANDARD_MODULE_IMPORTS['chronolog/roll'])
    await expect(readerRoll.verifyProgramBinding({ module: 'cas:sha256-' + '00'.repeat(32) })).rejects.toThrow(BindingRefused)

    const oldAliceCommitment = (await readerRoll.getMember(0))!.seatCommitmentHex
    staleCheckpoint = await host.getLatestCheckpoint(genesis.logId, '/', readerApp.session.reader('/'))
    expect(staleCheckpoint).not.toBeNull()

    // 2. Attack A: Log service goes offline / censors `getLatestCheckpoint` -> reader STILL exports a verified head & bundle from its locally held verified checkpoint!
    checkpointMode = 'offline'
    const offlineHead = await readerRoll.exportHead()
    expect(offlineHead).not.toBeNull()
    const offlineVerified = verifyLogRollHead(offlineHead!, readerRoll.anchor(), { nowMs: clock.t })
    expect(offlineVerified).toMatchObject({ ok: true })
    if (offlineVerified.ok) expect(offlineVerified.head.seatsCount).toBe(2)
    const offlineBundle = await readerRoll.exportPublicSeatsBundle()
    expect(offlineBundle).not.toBeNull()
    expect(offlineBundle!.seats).toHaveLength(2)

    // 3. Attack B: Alice is revoked in batch 1, reader syncs the final revocation, while the lying log service keeps serving the STALE pre-revocation checkpoint!
    checkpointMode = 'normal'
    await expectAccepted(roll.queueRevoke({ seat: 0 }))
    const bobCover = createCoverRotationInput({ seat: 1, rotationNonce: 1 })
    await expectAccepted(app.write('roll', bobCover.command, bobCover.input))
    const pending = await roll.pendingBatch()
    await settle(pending.nextBatchAtMs - clock.t + 1_000, readerApp)
    await expectAccepted(roll.commitBatch())
    await settle(2_000, readerApp)

    checkpointMode = 'stale'
    // Reader's own verified final state knows Alice is revoked (`batchEpoch: 1`) -> MUST refuse stale checkpoint (`batchEpoch: 0`) AND MUST NOT emit a non-revocation proof for Alice!
    expect(await readerRoll.exportHead()).toBeNull()
    expect(await readerRoll.proveNonRevoked(oldAliceCommitment)).toBeNull()

    // Once a fresh post-revocation checkpoint is published and served, reader accepts it and still refuses Alice's revoked commitment while proving Bob's new commitment!
    checkpointMode = 'normal'
    await app.publishCheckpoint('/')
    await settle(2_000, readerApp)
    const freshHead = await readerRoll.exportHead()
    expect(freshHead).not.toBeNull()
    const freshVerified = verifyLogRollHead(freshHead!, readerRoll.anchor(), { nowMs: clock.t })
    expect(freshVerified).toMatchObject({ ok: true })
    if (freshVerified.ok) expect(freshVerified.head.batchEpoch).toBe(1)
    expect(await readerRoll.proveNonRevoked(oldAliceCommitment)).toBeNull()
    const bobNewCommitment = (await readerRoll.getMember(1))!.seatCommitmentHex
    const bobNonRev = await readerRoll.proveNonRevoked(bobNewCommitment)
    expect(bobNonRev).not.toBeNull()
    expect(verifyNonRevocationProof(bobNonRev!, bobNewCommitment, readerRoll.anchor(), { nowMs: clock.t, minRollBatchEpoch: 1 })).toMatchObject({ ok: true })
  }, 60_000)
})
