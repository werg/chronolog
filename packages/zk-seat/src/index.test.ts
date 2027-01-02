import { describe, expect, it } from 'vitest'
import { encodeUnnamed, type UnnamedSeat } from '@chronolog/authority/seats'
import { blake3Key, blake3Keyed, blake3Sync, bytesToHex, concatBytes, utf8 } from '@chronolog/canonical'
import { memberChanging, memberCommitment, memberLasting } from '@chronolog/crypto'
import { Tree } from '@chronolog/state-tree'
import { extractSeatsListWitness } from '@chronolog/state-tree/witnesses'
import {
  decodeZkStatement,
  encodeBalanceStatement,
  encodeMapMessageStatement,
  encodeMessageStatement,
  encodeSeatStatement,
  encodeTotalStatement,
  facetPurposeHash,
  govPurposeHash,
  installZkSeatWasm,
  loadZkSeat,
  proveSeat,
  STATEMENT_BYTES,
  verifySeatProof,
  type GovPurposeAction,
} from './index.js'

const u64le = (n: bigint): Uint8Array => {
  const b = new Uint8Array(8)
  new DataView(b.buffer).setBigUint64(0, n, true)
  return b
}

const seatSelfK = blake3Key(blake3Sync(utf8('chronolog/state-tree/v1/seat-self')))

function makeSeat(changing: Uint8Array, lasting: Uint8Array, cohorts: bigint, ending: bigint, end: number, namedSeed: string) {
  const unnamed: UnnamedSeat = {
    who: memberCommitment(memberChanging(changing), memberLasting(lasting)),
    cohorts,
    ending,
    end,
    secretSince: 1,
    memberSince: 1,
  }
  const unnamedBytes = encodeUnnamed(unnamed)
  const rec64 = new Uint8Array(64)
  rec64.set(blake3Keyed(seatSelfK, unnamedBytes), 0)
  rec64.set(blake3Sync(utf8(namedSeed)), 32)
  return { unnamed, unnamedBytes, rec64 }
}

describe('zk-seat runtime loader resilience', () => {
  it('loads zk-seat.wasm and does not cache failed loads forever', async () => {
    // Rejecting with an invalid WASM buffer must not poison subsequent default loads
    await expect(loadZkSeat(new Uint8Array([0x3c, 0x68, 0x74, 0x6d, 0x6c]))).rejects.toThrow()
    const runtime = await loadZkSeat()
    expect(runtime.statementBytes).toBe(STATEMENT_BYTES)
    expect(runtime.statementBytes).toBe(179)
    expect(runtime.memoryBytes()).toBeGreaterThan(0)
  })

  it('recovers when cached default load fails and later succeeds via installZkSeatWasm', async () => {
    // Pass an invalid module via installZkSeatWasm to force default load failure, then recover
    installZkSeatWasm({})
    await expect(loadZkSeat()).rejects.toThrow()
    // Reset to default file loader and verify cachedRuntime was cleared on rejection
    installZkSeatWasm(null as unknown as WebAssembly.Module)
    const runtime = await loadZkSeat()
    expect(runtime.statementBytes).toBe(179)
  })
})

describe('zk-seat statement encoding and cohort semantics', () => {
  it('encodes and decodes 179-byte statements across all shapes and rejects out-of-range u64 cohort masks', () => {
    const root = new Uint8Array(32).fill(1)
    const mark = new Uint8Array(32).fill(2)
    const scope = new Uint8Array(32).fill(3)
    const purpose = new Uint8Array(32).fill(4)

    const seatStmt = encodeSeatStatement({
      mode: 'lasting',
      depth: 4,
      seatsRoot: root,
      mark,
      scope,
      cohortsMask: 0b0111n,
      forbiddenCohortsMask: 0b1000n,
      validAtMinute: 29_800_000,
      secretBeforeMinute: 29_799_990,
      memberSinceMaxMinute: 29_700_000,
      purpose,
    })
    expect(seatStmt.length).toBe(179)
    const decoded = decodeZkStatement(seatStmt)
    expect(decoded.shape).toBe('lasting')
    expect(decoded.cohortsMask).toBe(0b0111n)
    expect(decoded.forbiddenCohortsMask).toBe(0b1000n)
    expect(decoded.validAtMinute).toBe(29_800_000)
    expect(decoded.secretBeforeMinute).toBe(29_799_990)
    expect(decoded.memberSinceMaxMinute).toBe(29_700_000)
    expect(decoded.purpose).toEqual(purpose)

    expect(encodeMessageStatement({ depth: 4, listRoot: root, mark, context: scope, validAtMinute: 10, leastAmount: 5n, msgKind: 1, to: 2, purpose }).length).toBe(179)
    expect(encodeTotalStatement({ depth: 4, isPrivate: true, listRoot: root, sinceMinute: 10, leastTotal: 5n, purpose }).length).toBe(179)
    expect(encodeMapMessageStatement({ depth: 8, mapRoot: root, mark, context: scope, validAtMinute: 10, leastAmount: 5n, msgKind: 1, to: 2, purpose }).length).toBe(179)
    expect(encodeBalanceStatement({ depth: 8, mapRoot: root, leastBalance: 5n, purpose }).length).toBe(179)

    expect(() => encodeSeatStatement({ mode: 'changing', depth: 1, seatsRoot: root, mark, scope, cohortsMask: -1n, forbiddenCohortsMask: 0n, validAtMinute: 1, purpose })).toThrow(/u64 value out of range/)
    expect(() => encodeSeatStatement({ mode: 'changing', depth: 1, seatsRoot: root, mark, scope, cohortsMask: 1n << 64n, forbiddenCohortsMask: 0n, validAtMinute: 1, purpose })).toThrow(/u64 value out of range/)
    expect(() => encodeSeatStatement({ mode: 'changing', depth: 1, seatsRoot: root, mark, scope, cohortsMask: 1n, forbiddenCohortsMask: -1n, validAtMinute: 1, purpose })).toThrow(/u64 value out of range/)
    expect(() => encodeSeatStatement({ mode: 'changing', depth: 1, seatsRoot: root, mark, scope, cohortsMask: 1n, forbiddenCohortsMask: 1n << 64n, validAtMinute: 1, purpose })).toThrow(/u64 value out of range/)
    expect(() => encodeSeatStatement({ mode: 'changing', depth: 1, seatsRoot: root, mark, scope, cohortsMask: 0n, forbiddenCohortsMask: 0n, validAtMinute: 1, purpose })).toThrow(/cohortsMask must be non-zero/)
    expect(() => encodeSeatStatement({ mode: 'changing', depth: 1, seatsRoot: root, mark, scope, cohortsMask: 0b0101n, forbiddenCohortsMask: 0b0100n, validAtMinute: 1, purpose })).toThrow(/must not overlap/)
    for (const badDepth of [Number.NaN, 1.5, 0, -1]) {
      expect(() => encodeSeatStatement({ mode: 'changing', depth: badDepth, seatsRoot: root, mark, scope, cohortsMask: 1n, forbiddenCohortsMask: 0n, validAtMinute: 1, purpose })).toThrow(/depth/)
      expect(() => encodeMessageStatement({ depth: badDepth, listRoot: root, mark, context: scope, validAtMinute: 1, leastAmount: 0n, msgKind: 1, to: 1, purpose })).toThrow(/depth/)
      expect(() => encodeTotalStatement({ depth: badDepth, isPrivate: true, listRoot: root, sinceMinute: 1, leastTotal: 1n, purpose })).toThrow(/depth/)
      expect(() => encodeMapMessageStatement({ depth: badDepth, mapRoot: root, mark, context: scope, validAtMinute: 1, leastAmount: 0n, msgKind: 1, to: 1, purpose })).toThrow(/depth/)
      expect(() => encodeBalanceStatement({ depth: badDepth, mapRoot: root, leastBalance: 1n, purpose })).toThrow(/depth/)
    }
    expect(() => decodeZkStatement(new Uint8Array(171))).toThrow(/179 bytes/)
    const badSeatPriv = seatStmt.slice()
    badSeatPriv[2] = 1
    expect(() => decodeZkStatement(badSeatPriv)).toThrow(/seat statement must be public/)
    const badMsgPriv = encodeMessageStatement({ depth: 4, listRoot: root, mark, context: scope, validAtMinute: 10, leastAmount: 5n, msgKind: 1, to: 2, purpose })
    badMsgPriv[2] = 0
    expect(() => decodeZkStatement(badMsgPriv)).toThrow(/priv=1/)
  })

  it('requires ALL requested cohorts, checks expiry when a timed cohort is required, rejects forbidden cohorts (untimed and timed), and refuses forged witnesses', async () => {
    const runtime = await loadZkSeat()
    const scope = blake3Sync(utf8('gov:round:1'))
    const purpose = blake3Sync(utf8('gov:vote:1'))
    const nowMin = 29_800_000

    // Seat 0: untimed verified_human(0) + standing(2) = 0b0101, active timed current_member(1) = 0b0010 (until nowMin + 100)
    const aliceChanging = blake3Sync(utf8('alice-c'))
    const aliceLasting = blake3Sync(utf8('alice-l'))
    const alice = makeSeat(aliceChanging, aliceLasting, 0b0101n, 0b0010n, nowMin + 100, 'alice-named')

    // Seat 1: untimed verified_human(0) ONLY = 0b0001, EXPIRED timed current_member(1) = 0b0010 (until nowMin - 1)
    const bobChanging = blake3Sync(utf8('bob-c'))
    const bobLasting = blake3Sync(utf8('bob-l'))
    const bob = makeSeat(bobChanging, bobLasting, 0b0001n, 0b0010n, nowMin - 1, 'bob-named')

    // Seat 2: untimed verified_human(0) + agent(3) = 0b1001, active timed current_member(1) = 0b0010
    const agentAChanging = blake3Sync(utf8('agent-a-c'))
    const agentALasting = blake3Sync(utf8('agent-a-l'))
    const agentA = makeSeat(agentAChanging, agentALasting, 0b1001n, 0b0010n, nowMin + 100, 'agent-a-named')

    // Seat 3: untimed verified_human(0) = 0b0001, timed agent(3) = 0b1000 (even expired!)
    const agentBChanging = blake3Sync(utf8('agent-b-c'))
    const agentBLasting = blake3Sync(utf8('agent-b-l'))
    const agentB = makeSeat(agentBChanging, agentBLasting, 0b0001n, 0b1000n, nowMin - 1, 'agent-b-named')

    const bare = Tree.of({ seats: [] })
    const tree = bare.with([
      { path: ['seats', 0], record: alice.rec64 },
      { path: ['seats', 1], record: bob.rec64 },
      { path: ['seats', 2], record: agentA.rec64 },
      { path: ['seats', 3], record: agentB.rec64 },
    ])
    bare.release()
    if ('found' in tree) throw new Error('expected Tree')
    try {
      const wAlice = extractSeatsListWitness(tree.prove(['seats', 0]), 0)
      const wBob = extractSeatsListWitness(tree.prove(['seats', 1]), 1)
      const wAgentA = extractSeatsListWitness(tree.prove(['seats', 2]), 2)
      const wAgentB = extractSeatsListWitness(tree.prove(['seats', 3]), 3)

      // 1. Alice holds all 3 required bits (0, 1, 2) and lacks forbidden agent bit 3
      const okAlice = await proveSeat({
        mode: 'lasting',
        seat: 0,
        unnamed: alice.unnamed,
        listWitness: wAlice,
        changingSecret: aliceChanging,
        lastingSecret: aliceLasting,
        scope,
        cohortsMask: 0b0111n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      }, runtime)
      expect(await verifySeatProof({
        mode: 'lasting',
        depth: okAlice.depth,
        seatsRoot: okAlice.seatsRoot,
        mark: okAlice.mark,
        scope,
        cohortsMask: 0b0111n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      }, okAlice.proof, runtime)).toBe(true)

      // Tampering forbiddenCohortsMask, cohortsMask, or validAtMinute on verifier statement fails STARK verification
      expect(await verifySeatProof({
        mode: 'lasting',
        depth: okAlice.depth,
        seatsRoot: okAlice.seatsRoot,
        mark: okAlice.mark,
        scope,
        cohortsMask: 0b0111n,
        forbiddenCohortsMask: 0n,
        validAtMinute: nowMin,
        purpose,
      }, okAlice.proof, runtime)).toBe(false)
      expect(await verifySeatProof({
        mode: 'lasting',
        depth: okAlice.depth,
        seatsRoot: okAlice.seatsRoot,
        mark: okAlice.mark,
        scope,
        cohortsMask: 0b0111n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin + 1,
        purpose,
      }, okAlice.proof, runtime)).toBe(false)

      // 1b. Same checks in `mode: 'changing'` (Shape::Seat)
      const okAliceChanging = await proveSeat({
        mode: 'changing',
        seat: 0,
        unnamed: alice.unnamed,
        listWitness: wAlice,
        changingSecret: aliceChanging,
        lastingSecret: aliceLasting,
        scope,
        cohortsMask: 0b0111n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      }, runtime)
      expect(await verifySeatProof({
        mode: 'changing',
        depth: okAliceChanging.depth,
        seatsRoot: okAliceChanging.seatsRoot,
        mark: okAliceChanging.mark,
        scope,
        cohortsMask: 0b0111n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      }, okAliceChanging.proof, runtime)).toBe(true)

      const bobMixedChanging = await proveSeat({
        mode: 'changing',
        seat: 1,
        unnamed: bob.unnamed,
        listWitness: wBob,
        changingSecret: bobChanging,
        lastingSecret: bobLasting,
        scope,
        cohortsMask: 0b0011n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      }, runtime)
      expect(await verifySeatProof({
        mode: 'changing',
        depth: bobMixedChanging.depth,
        seatsRoot: bobMixedChanging.seatsRoot,
        mark: bobMixedChanging.mark,
        scope,
        cohortsMask: 0b0011n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      }, bobMixedChanging.proof, runtime)).toBe(false)

      // 2. Bob lacks standing(2) AND has expired timed current_member(1) -> passes for untimed 0b0001 ONLY, fails for 0b0101 and 0b0011!
      const bobUntimedOnly = await proveSeat({
        mode: 'lasting',
        seat: 1,
        unnamed: bob.unnamed,
        listWitness: wBob,
        changingSecret: bobChanging,
        lastingSecret: bobLasting,
        scope,
        cohortsMask: 0b0001n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      }, runtime)
      expect(await verifySeatProof({
        mode: 'lasting',
        depth: bobUntimedOnly.depth,
        seatsRoot: bobUntimedOnly.seatsRoot,
        mark: bobUntimedOnly.mark,
        scope,
        cohortsMask: 0b0001n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      }, bobUntimedOnly.proof, runtime)).toBe(true)

      // Prover choosing weaker masks cannot satisfy a verifier enforcing stricter required cohorts
      expect(await verifySeatProof({
        mode: 'lasting',
        depth: bobUntimedOnly.depth,
        seatsRoot: bobUntimedOnly.seatsRoot,
        mark: bobUntimedOnly.mark,
        scope,
        cohortsMask: 0b0011n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      }, bobUntimedOnly.proof, runtime)).toBe(false)

      const bobPartialMissing = await proveSeat({
        mode: 'lasting',
        seat: 1,
        unnamed: bob.unnamed,
        listWitness: wBob,
        changingSecret: bobChanging,
        lastingSecret: bobLasting,
        scope,
        cohortsMask: 0b0101n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      }, runtime)
      expect(await verifySeatProof({
        mode: 'lasting',
        depth: bobPartialMissing.depth,
        seatsRoot: bobPartialMissing.seatsRoot,
        mark: bobPartialMissing.mark,
        scope,
        cohortsMask: 0b0101n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      }, bobPartialMissing.proof, runtime)).toBe(false)

      // Bob matching untimed verified_human(0) must NOT skip expiry check on required timed current_member(1)!
      const bobMixedExpired = await proveSeat({
        mode: 'lasting',
        seat: 1,
        unnamed: bob.unnamed,
        listWitness: wBob,
        changingSecret: bobChanging,
        lastingSecret: bobLasting,
        scope,
        cohortsMask: 0b0011n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      }, runtime)
      expect(await verifySeatProof({
        mode: 'lasting',
        depth: bobMixedExpired.depth,
        seatsRoot: bobMixedExpired.seatsRoot,
        mark: bobMixedExpired.mark,
        scope,
        cohortsMask: 0b0011n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      }, bobMixedExpired.proof, runtime)).toBe(false)

      // 3. Agent seats rejected when forbiddenCohortsMask includes agent bit 3 (both untimed agentA and timed-expired agentB!)
      const agentAProof = await proveSeat({
        mode: 'lasting',
        seat: 2,
        unnamed: agentA.unnamed,
        listWitness: wAgentA,
        changingSecret: agentAChanging,
        lastingSecret: agentALasting,
        scope,
        cohortsMask: 0b0011n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      }, runtime)
      expect(await verifySeatProof({
        mode: 'lasting',
        depth: agentAProof.depth,
        seatsRoot: agentAProof.seatsRoot,
        mark: agentAProof.mark,
        scope,
        cohortsMask: 0b0011n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      }, agentAProof.proof, runtime)).toBe(false)

      const agentBProof = await proveSeat({
        mode: 'lasting',
        seat: 3,
        unnamed: agentB.unnamed,
        listWitness: wAgentB,
        changingSecret: agentBChanging,
        lastingSecret: agentBLasting,
        scope,
        cohortsMask: 0b0001n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      }, runtime)
      expect(await verifySeatProof({
        mode: 'lasting',
        depth: agentBProof.depth,
        seatsRoot: agentBProof.seatsRoot,
        mark: agentBProof.mark,
        scope,
        cohortsMask: 0b0001n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      }, agentBProof.proof, runtime)).toBe(false)

      // 4. Adversarial raw prover tests with forged `unnamed` witness bytes (using the seat's REAL mark and witness!)
      const forgedBobUnnamed = encodeUnnamed({ ...bob.unnamed, cohorts: 0b0101n, end: nowMin + 10 })
      const stmtBob = encodeSeatStatement({
        mode: 'lasting',
        depth: wBob.depth,
        seatsRoot: wBob.root,
        mark: bobUntimedOnly.mark,
        scope,
        cohortsMask: 0b0111n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      })
      const forgedBobSecret = concatBytes(
        bobLasting,
        forgedBobUnnamed,
        u64le(1n),
        ...wBob.beside,
        wBob.namedHalf,
        bobChanging,
      )
      const forgedBobProof = runtime.proveRaw(stmtBob, forgedBobSecret)
      expect(runtime.checkRaw(stmtBob, forgedBobProof)).toBe(false)

      // Agent A tries clearing forbidden COHORT_AGENT bit 3 in raw `unnamed` bytes while keeping its real mark and Merkle path
      const forgedAgentAUnnamed = encodeUnnamed({ ...agentA.unnamed, cohorts: 0b0001n })
      const stmtAgentA = encodeSeatStatement({
        mode: 'lasting',
        depth: wAgentA.depth,
        seatsRoot: wAgentA.root,
        mark: agentAProof.mark,
        scope,
        cohortsMask: 0b0011n,
        forbiddenCohortsMask: 0b1000n,
        validAtMinute: nowMin,
        purpose,
      })
      const forgedAgentASecret = concatBytes(
        agentALasting,
        forgedAgentAUnnamed,
        u64le(2n),
        ...wAgentA.beside,
        wAgentA.namedHalf,
        agentAChanging,
      )
      const forgedAgentAProof = runtime.proveRaw(stmtAgentA, forgedAgentASecret)
      expect(runtime.checkRaw(stmtAgentA, forgedAgentAProof)).toBe(false)

      // 5. Both TS `verifySeatProof` (even on a mock always-true runtime) and WASM `Public::fits` reject cohortsMask === 0n and overlap
      const alwaysYesRuntime = { statementBytes: 179, proveRaw: () => new Uint8Array(1), checkRaw: () => true, memoryBytes: () => 0 }
      expect(await verifySeatProof({ mode: 'lasting', depth: wAlice.depth, seatsRoot: wAlice.root, mark: okAlice.mark, scope, cohortsMask: 0n, forbiddenCohortsMask: 0n, validAtMinute: nowMin, purpose }, okAlice.proof, alwaysYesRuntime)).toBe(false)
      expect(await verifySeatProof({ mode: 'lasting', depth: wAlice.depth, seatsRoot: wAlice.root, mark: okAlice.mark, scope, cohortsMask: 0b0001n, forbiddenCohortsMask: 0b0001n, validAtMinute: nowMin, purpose }, okAlice.proof, alwaysYesRuntime)).toBe(false)
      expect(await verifySeatProof({ mode: 'lasting', depth: wAlice.depth, seatsRoot: wAlice.root, mark: okAlice.mark, scope, cohortsMask: 0b0001n, forbiddenCohortsMask: -1n, validAtMinute: nowMin, purpose }, okAlice.proof, alwaysYesRuntime)).toBe(false)

      const validAliceStmt = encodeSeatStatement({ mode: 'lasting', depth: wAlice.depth, seatsRoot: wAlice.root, mark: okAlice.mark, scope, cohortsMask: 0b0001n, forbiddenCohortsMask: 0n, validAtMinute: nowMin, purpose })
      const validAliceSecret = concatBytes(aliceLasting, alice.unnamedBytes, u64le(0n), ...wAlice.beside, wAlice.namedHalf, aliceChanging)
      const rawZeroCohorts = validAliceStmt.slice()
      rawZeroCohorts.fill(0, 99, 107)
      expect(runtime.checkRaw(rawZeroCohorts, okAlice.proof)).toBe(false)
      expect(() => runtime.proveRaw(rawZeroCohorts, validAliceSecret)).toThrow(/invalid statement or secret input/)

      const rawOverlap = validAliceStmt.slice()
      rawOverlap.set(rawOverlap.slice(99, 107), 107)
      expect(runtime.checkRaw(rawOverlap, okAlice.proof)).toBe(false)
      expect(() => runtime.proveRaw(rawOverlap, validAliceSecret)).toThrow(/invalid statement or secret input/)
    } finally {
      tree.release()
    }
  }, 60_000)
})

describe('govPurposeHash domain separation and validation', () => {
  const payloadBytes = new Uint8Array(32).fill(0xab)
  const payloadHex = bytesToHex(payloadBytes)
  const base = {
    action: 'vote_cast' as const,
    govLogId: 'gov-log-main',
    roundId: 'round-2027-01',
    payloadHash: payloadBytes,
    ballotSeq: 1,
  }

  it('produces a deterministic 32-byte digest from 32-byte Uint8Array payloadHash', () => {
    const digest = govPurposeHash(base)
    expect(digest).toBeInstanceOf(Uint8Array)
    expect(digest.length).toBe(32)
    expect(bytesToHex(digest)).toBe(bytesToHex(govPurposeHash({ ...base, payloadHash: payloadBytes.slice() })))
  })

  it('separates every governance action, log, round, payload, ballotSeq, and facetPurposeHash', () => {
    const actions: readonly GovPurposeAction[] = [
      'vote_seal',
      'vote_cast',
      'vote_delegate',
      'endorse',
      'jury_join',
      'jury_vote',
      'veto_challenge',
    ]
    const seen = new Set(actions.map(action => bytesToHex(govPurposeHash({ ...base, action }))))
    expect(seen.size).toBe(actions.length)

    const ref = bytesToHex(govPurposeHash(base))
    expect(bytesToHex(govPurposeHash({ ...base, govLogId: 'gov-log-other' }))).not.toBe(ref)
    expect(bytesToHex(govPurposeHash({ ...base, roundId: 'round-2027-02' }))).not.toBe(ref)
    expect(bytesToHex(govPurposeHash({ ...base, payloadHash: new Uint8Array(32).fill(0xcd) }))).not.toBe(ref)
    expect(bytesToHex(govPurposeHash({ ...base, ballotSeq: 2 }))).not.toBe(ref)

    // Sequence 0 must never collide with omitted ballotSeq
    const seq0 = bytesToHex(govPurposeHash({ ...base, ballotSeq: 0 }))
    const seqOmitted = bytesToHex(govPurposeHash({
      action: base.action,
      govLogId: base.govLogId,
      roundId: base.roundId,
      payloadHash: base.payloadHash,
    }))
    expect(seq0).not.toBe(seqOmitted)

    // Distinct from facetPurposeHash
    const facet = bytesToHex(facetPurposeHash({
      action: 'sign_in',
      place: base.govLogId,
      facetSlot: 0,
      devicePublicKeyHash: payloadHex,
      capsHash: payloadHex,
      seasonEndMs: 1,
      challengeNonce: base.roundId,
    }))
    expect(facet).not.toBe(ref)
  })

  it('rejects malformed actions, empty ids, non-32-byte or string payloadHash, and invalid or null ballotSeq', () => {
    expect(() => govPurposeHash({ ...base, action: 'unknown' as GovPurposeAction })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, govLogId: '' })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, roundId: '' })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, payloadHash: payloadHex as unknown as Uint8Array })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, payloadHash: new Uint8Array(31) })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, payloadHash: new Uint8Array(33) })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, ballotSeq: null as unknown as number })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, ballotSeq: -1 })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, ballotSeq: 1.5 })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, ballotSeq: Number.NaN })).toThrow(/ZK_SEAT/)
    expect(() => govPurposeHash({ ...base, ballotSeq: Number.POSITIVE_INFINITY })).toThrow(/ZK_SEAT/)
  })
})
