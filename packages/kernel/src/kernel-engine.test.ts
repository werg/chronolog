import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import {
  computeFactId,
  computeStatementHash,
  signFact,
  signStatement,
  type DomainSettlementStatement,
  type SettlementStatementBody,
} from './codec.js'
import { DomainSettlementTracker, type SettlementContract } from './consensus-state.js'
import {
  CrossDomainWriteError,
  DomainFoldEngine,
  threeWayRowMerge,
  type AuthorityOracle,
  type DomainProgram,
} from './domain-fold.js'
import { DEFAULT_COST_SCHEDULE, type FeePolicyHook } from './fuel.js'
import {
  CrossLogSaga,
  DeterministicTwoPhaseCoordinator,
  executeCoupledJointStep,
} from './joint-and-saga.js'
import { NegentropyReconciler, type NegentropyItem } from './negentropy.js'

function makeId(tag: string): { seed: Uint8Array; pub: Uint8Array; hex: string } {
  const seed = sha256Sync(utf8(`ke-seed:${tag}`))
  const pub = mldsa65PublicKeyFromSeedSync(seed)
  return { seed, pub, hex: bytesToHex(pub) }
}

const LOG_ID = bytesToHex(sha256Sync(utf8('log:main')))
const CONTRACT_ID = bytesToHex(sha256Sync(utf8('contract:main')))
const DELTA_1 = bytesToHex(sha256Sync(utf8('delta:1')))
const DELTA_2 = bytesToHex(sha256Sync(utf8('delta:2')))
const AUTH_STMT_0 = bytesToHex(sha256Sync(utf8('auth:0')))

describe('@chronolog/kernel consensus takeover fences, fold upgrades, fuel hooks, 2PC, forks, Negentropy', () => {
  it('enforces monotonic recovery fence (blocking revoked standby self-resurrection), competing takeover halt, committee finality protection, and supersession without false slashing', () => {
    const primary = makeId('primary')
    const standby = makeId('standby')
    const admin1 = makeId('admin1')
    const admin2 = makeId('admin2')

    const contract: SettlementContract = {
      contractId: CONTRACT_ID,
      domain: 'default',
      epoch: 1,
      kind: 'sequencer',
      committee: new Set([primary.hex]),
      threshold: 1,
      order: 'authored',
      latePolicy: 'clamp',
      authorityMode: 'linked',
      maxLinkLagMs: 60_000,
      watermarkLagMs: 5_000,
      closedEnvironment: true,
      faultModel: { kind: 'single-sequencer', conditionalOnNonTakeover: true },
      takeoverClause: {
        governedSigners: new Set([admin1.hex, admin2.hex]),
        governedThreshold: 2,
        timedStandbys: new Set([standby.hex]),
        timedDelayMs: 3_600_000,
        protectCertifiedPrefix: false,
      },
    }

    const tracker = new DomainSettlementTracker(contract)

    // Height 0 & 1 normal progression
    const b0: SettlementStatementBody = {
      v: 1, log: LOG_ID, domain: 'default', contract: CONTRACT_ID, epoch: 1,
      height: 0, predecessor: null, from: 0, to: 1, throughMs: 1000, delta: DELTA_1,
      time: 2000, links: { authorityHeight: 0, authorityStatementHash: AUTH_STMT_0 }, recoveryFence: 0,
    }
    const s0: DomainSettlementStatement = { ...b0, signatures: [signStatement(b0, primary.pub, primary.seed)] }
    const r0 = tracker.applyStatement(s0, { linkedAuthorityTimeMs: 1900 })
    expect(r0.status).toBe('accepted')

    const s0Hash = computeStatementHash(b0)
    const b1: SettlementStatementBody = {
      ...b0, height: 1, predecessor: s0Hash, from: 1, to: 2, throughMs: 2000, time: 3000, recoveryFence: 1,
    }
    const s1: DomainSettlementStatement = { ...b1, signatures: [signStatement(b1, primary.pub, primary.seed)] }
    expect(tracker.applyStatement(s1, { linkedAuthorityTimeMs: 2900 }).status).toBe('accepted')

    // Revoke compromised standby at height 1 -> advances recovery fence to 1!
    tracker.revokeRecoveryPrincipal(standby.hex, 1)

    // Standby tries to resurrect itself by anchoring timed takeover at height 0 (< recoveryFence 1) -> REJECTED!
    const evilTakeoverBody: SettlementStatementBody = {
      ...b0, epoch: 2, height: 1, predecessor: s0Hash, time: 9_000_000, recoveryFence: 0,
      takeover: { kind: 'timed', anchorHeight: 0, preTakeoverEpoch: 1 },
    }
    const evilTakeover: DomainSettlementStatement = {
      ...evilTakeoverBody,
      signatures: [signStatement(evilTakeoverBody, standby.pub, standby.seed)],
    }
    const evilRes = tracker.applyStatement(evilTakeover)
    expect(evilRes.status).toBe('rejected')
    if (evilRes.status === 'rejected') expect(evilRes.reason).toBe('TAKEOVER_BELOW_RECOVERY_FENCE')

    // Valid governed takeover by 2-of-2 admins anchored at height 1 -> ACCEPTED, bumps epoch to 2!
    const s1Hash = computeStatementHash(b1)
    const goodTakeoverBody: SettlementStatementBody = {
      ...b1, epoch: 2, height: 2, predecessor: s1Hash, time: 4000, delta: DELTA_2, recoveryFence: 2,
      takeover: { kind: 'governed', anchorHeight: 1, preTakeoverEpoch: 1 },
    }
    const goodTakeover: DomainSettlementStatement = {
      ...goodTakeoverBody,
      signatures: [
        signStatement(goodTakeoverBody, admin1.pub, admin1.seed),
        signStatement(goodTakeoverBody, admin2.pub, admin2.seed),
      ],
    }
    const goodRes = tracker.applyStatement(goodTakeover)
    expect(goodRes.status).toBe('accepted')
    expect(tracker.contract.epoch).toBe(2)

    // Returning partitioned primary sends old-epoch statement at height 2 -> SUPERSEDED, NOT slashable equivocation!
    const oldPrimaryLateBody: SettlementStatementBody = {
      ...b1, epoch: 1, height: 2, predecessor: s1Hash, time: 4500, delta: DELTA_2, recoveryFence: 1,
    }
    const oldPrimaryLate: DomainSettlementStatement = {
      ...oldPrimaryLateBody,
      signatures: [signStatement(oldPrimaryLateBody, primary.pub, primary.seed)],
    }
    const lateRes = tracker.applyStatement(oldPrimaryLate)
    expect(lateRes.status).toBe('superseded')
    expect(tracker.halted).toBe(false)

    // Competing valid takeover at the same (preTakeoverEpoch=1, anchorHeight=1) -> TAKEOVER CONFLICT HALT!
    const competingBody: SettlementStatementBody = {
      ...goodTakeoverBody, delta: DELTA_1, time: 4001,
    }
    const competingTakeover: DomainSettlementStatement = {
      ...competingBody,
      signatures: [
        signStatement(competingBody, admin1.pub, admin1.seed),
        signStatement(competingBody, admin2.pub, admin2.seed),
      ],
    }
    const compRes = tracker.applyStatement(competingTakeover)
    expect(compRes.status).toBe('takeover-conflict')
    expect(tracker.halted).toBe(true)

    // Committee finality protection: forbid weaker takeover over certified prefix with irreversible effect!
    const commTracker = new DomainSettlementTracker({
      ...contract,
      kind: 'committee-tendermint',
      faultModel: { kind: 'tendermint-bft', byzantineThreshold: 1 },
      takeoverClause: {
        governedSigners: new Set([admin1.hex, admin2.hex]),
        governedThreshold: 2,
        timedStandbys: new Set([standby.hex]),
        protectCertifiedPrefix: true,
      },
    })
    expect(commTracker.applyStatement(s0).status).toBe('accepted')
    expect(commTracker.applyStatement(s1).status).toBe('accepted')
    commTracker.markIrreversibleEffectReleased(1)
    const rollbackBody: SettlementStatementBody = {
      ...b0, epoch: 2, height: 1, predecessor: s0Hash, time: 5000, recoveryFence: 1,
      takeover: { kind: 'governed', anchorHeight: 0, preTakeoverEpoch: 1 },
    }
    const rollbackRes = commTracker.applyStatement({
      ...rollbackBody,
      signatures: [
        signStatement(rollbackBody, admin1.pub, admin1.seed),
        signStatement(rollbackBody, admin2.pub, admin2.seed),
      ],
    })
    expect(rollbackRes.status).toBe('rejected')
    if (rollbackRes.status === 'rejected') expect(rollbackRes.reason).toBe('COMMITTEE_CERTIFIED_PREFIX_PROTECTED')
  })

  it('executes atomic reducer upgrade + verify rollback, sovereign FeePolicyHook on out-of-gas, cross_domain_write isolation, offline local fork, and 3-way row merge', async () => {
    const alice = makeId('fold-alice')
    const v1Hash = bytesToHex(sha256Sync(utf8('prog:v1')))
    const v2BadHash = bytesToHex(sha256Sync(utf8('prog:v2-bad')))
    const v2GoodHash = bytesToHex(sha256Sync(utf8('prog:v2-good')))

    const progV1: DomainProgram = {
      hash: v1Hash,
      reduce(state, cmd, input, ctx) {
        const s = (state as { items: string[]; version: number }) ?? { items: [], version: 1 }
        if (cmd === 'add') {
          ctx.meter.charge('sqlSteps', 10)
          return { state: { ...s, items: [...s.items, String((input as { v: string }).v)] } }
        }
        if (cmd === 'burn_gas') {
          ctx.meter.charge('pageWrites', 100) // triggers fuel exhaustion
          return { state: { ...s, items: [...s.items, 'NEVER_COMMITTED'] } }
        }
        return { state: s }
      },
    }
    const progV2Bad: DomainProgram = {
      hash: v2BadHash,
      reduce: (s, c, i, ctx) => progV1.reduce(s, c, i, ctx),
      migrate(prev) {
        const s = prev as { items: string[]; version: number }
        return { items: s.items, version: 2, broken: true }
      },
      verify(_before, after) {
        return !(after as { broken?: boolean }).broken // postcondition FAILS!
      },
    }
    const progV2Good: DomainProgram = {
      hash: v2GoodHash,
      reduce: (s, c, i, ctx) => progV1.reduce(s, c, i, ctx),
      migrate(prev) {
        const s = prev as { items: string[]; version: number }
        return { items: s.items, version: 2 }
      },
      verify(before, after) {
        return (after as { version: number }).version === 2 &&
          (after as { items: string[] }).items.length >= (before as { items: string[] }).items.length
      },
    }

    const feesCharged: Array<{ accepted: boolean; fuel: number }> = []
    const feePolicy: FeePolicyHook<Map<string, unknown>> = {
      name: 'test-gas',
      beforeCommand({ budget }) {
        return { ok: true, effectiveBudget: budget, escrowToken: { budget } }
      },
      afterCommand({ state, accepted, totalFuel }) {
        feesCharged.push({ accepted, fuel: totalFuel })
        return { state, feeCharged: totalFuel, refunded: 0 }
      },
    }

    const engine = new DomainFoldEngine({
      domain: 'default',
      label: 'public',
      isDefaultDomain: true,
      topics: ['notes'],
      costSchedule: DEFAULT_COST_SCHEDULE,
      feePolicy,
    })
    engine.registerProgram(progV1)
    engine.registerProgram(progV2Bad)
    engine.registerProgram(progV2Good)
    engine.bindInitial('notes', v1Hash, { items: ['a'], version: 1 })

    const oracle: AuthorityOracle = {
      can: () => true,
      isSealed: () => false,
      fuelBudget: () => ({ mode: 'metered', max: 1000 }),
    }

    // 1. Failed atomic upgrade -> BOTH binding (still v1Hash) and state (still version 1) roll back!
    const badUpFact = signFact(
      {
        v: 1, author: alice.pub, authorTime: 100, target: { kind: 'log', logId: LOG_ID }, label: 'public',
        parts: [{ kind: 'upgrade', topic: 'notes', newProgramHash: v2BadHash, migrationInput: null }],
      },
      alice.seed,
    )
    const badUpRes = await engine.applyBatch({ facts: [badUpFact], authorityPosition: 1, authority: oracle, statementTimeMs: 100, isSettled: true, height: 1 })
    expect(badUpRes.outcomes[0]?.status).toBe('rejected')
    expect(engine.getBinding('notes')).toBe(v1Hash)
    expect((engine.getTopicState('notes') as { version: number }).version).toBe(1)

    // 2. Successful atomic upgrade -> binding v2GoodHash + version 2 committed together!
    const goodUpFact = signFact(
      {
        v: 1, author: alice.pub, authorTime: 200, target: { kind: 'log', logId: LOG_ID }, label: 'public',
        parts: [{ kind: 'upgrade', topic: 'notes', newProgramHash: v2GoodHash, migrationInput: null }],
      },
      alice.seed,
    )
    const goodUpRes = await engine.applyBatch({ facts: [goodUpFact], authorityPosition: 2, authority: oracle, statementTimeMs: 200, isSettled: true, height: 2 })
    expect(goodUpRes.outcomes[0]?.status).toBe('accepted')
    expect(engine.getBinding('notes')).toBe(v2GoodHash)
    expect((engine.getTopicState('notes') as { version: number }).version).toBe(2)

    // 3. Out-of-gas command -> state rolls back, deterministic UsageVector recorded AND feePolicy charges gas!
    const oomFact = signFact(
      {
        v: 1, author: alice.pub, authorTime: 300, target: { kind: 'log', logId: LOG_ID }, label: 'public',
        parts: [{ kind: 'command', topic: 'notes', command: 'burn_gas', input: {}, gasLimit: 500 }],
      },
      alice.seed,
    )
    const oomRes = await engine.applyBatch({ facts: [oomFact], authorityPosition: 3, authority: oracle, statementTimeMs: 300, isSettled: true, height: 3 })
    expect(oomRes.outcomes[0]?.status).toBe('fuel_exhausted')
    expect(oomRes.outcomes[0]?.totalFuel).toBe(500)
    expect(engine.getOutcome(computeFactId(oomFact), 0)?.usage.pageWrites).toBe(100)
    expect((engine.getTopicState('notes') as { items: string[] }).items).toEqual(['a'])
    expect(feesCharged.at(-1)).toEqual({ accepted: false, fuel: 500 })

    // 4. Offline local provisional write + local-cut fork (`session.simulate`) sees unsynced write!
    const offlineWrite = signFact(
      {
        v: 1, author: alice.pub, authorTime: 400, target: { kind: 'log', logId: LOG_ID }, label: 'public',
        parts: [{ kind: 'command', topic: 'notes', command: 'add', input: { v: 'offline-draft' } }],
      },
      alice.seed,
    )
    await engine.applyBatch({ facts: [offlineWrite], authorityPosition: 3, authority: oracle, statementTimeMs: 400, isSettled: false })
    const sim = engine.fork({ parentLogId: LOG_ID, scope: 'log', lifetime: 'in-memory', baseCut: 'local', following: 'none' })
    expect(sim.descriptor.provisional).toBe(true)
    expect((sim.engine.getTopicState('notes') as { items: string[] }).items).toEqual(['a', 'offline-draft'])

    // 5. Cross-domain write rejected deterministically
    const crossFact = signFact(
      {
        v: 1, author: alice.pub, authorTime: 500, target: { kind: 'log', logId: LOG_ID }, label: 'public',
        parts: [
          { kind: 'command', topic: 'notes', command: 'add', input: { v: 'x' } },
          { kind: 'command', topic: 'ledger', command: 'pay', input: { amt: 1 } },
        ],
      },
      alice.seed,
    )
    await expect(
      engine.applyBatch({
        facts: [crossFact], authorityPosition: 3, authority: oracle, statementTimeMs: 500, isSettled: false,
        topicDomainLookup: t => (t === 'ledger' ? 'ledger-domain' : 'default'),
      }),
    ).rejects.toThrow(CrossDomainWriteError)

    // 6. Dolt-style 3-way row state merge
    const base = new Map([['k1', { v: 1 }], ['k2', { v: 2 }], ['k3', { v: 3 }]])
    const ours = new Map([['k1', { v: 10 }], ['k2', { v: 20 }], ['k3', { v: 3 }]])
    const theirs = new Map([['k1', { v: 1 }], ['k2', { v: 200 }], ['k3', { v: 30 }]])
    const merged = threeWayRowMerge(base, ours, theirs)
    expect(merged.merged.get('k1')).toEqual({ v: 10 })
    expect(merged.merged.get('k3')).toEqual({ v: 30 })
    expect(merged.conflicts).toHaveLength(1)
    expect(merged.conflicts[0]?.key).toBe('k2')
  })

  it('enforces deterministic 2PC durable reservations (blocking double-spend), coupled rollback, and cross-clock sagas', () => {
    const coord = new DeterministicTwoPhaseCoordinator()
    coord.register({ txId: 'tx1', sharedContractId: CONTRACT_ID, participants: ['logA', 'logB'], deadlinePosition: 20, mode: 'deterministic-2pc' })
    coord.register({ txId: 'tx2', sharedContractId: CONTRACT_ID, participants: ['logA', 'logB'], deadlinePosition: 20, mode: 'deterministic-2pc' })

    // tx1 reserves 80 of Alice's 100 balance
    expect(coord.prepareReady({ txId: 'tx1', logId: 'logA', settledPosition: 10, resourceKey: 'alice', amount: 80, availableBalance: 100 }).ok).toBe(true)
    // Concurrent tx2 trying to spend 50 from Alice's same 100 balance is BLOCKED by tx1's durable reservation!
    const doubleSpend = coord.prepareReady({ txId: 'tx2', logId: 'logA', settledPosition: 11, resourceKey: 'alice', amount: 50, availableBalance: 100 })
    expect(doubleSpend.ok).toBe(false)
    expect(coord.evaluateAt('tx2', 11)).toBe('aborted')

    // If logB never readies before deadlinePosition 20, tx1 aborts irrevocably and releases its reservation!
    expect(coord.evaluateAt('tx1', 19)).toBe('pending')
    expect(coord.evaluateAt('tx1', 20)).toBe('aborted')
    expect(coord.reservedAmount('alice')).toBe(0)

    // Coupled fold rollback
    const coupledFail = executeCoupledJointStep<number>([
      { logId: 'logA', state: 100, apply: s => ({ ok: true, next: s - 50 }) },
      { logId: 'logB', state: 10, apply: () => ({ ok: false, reason: 'CAP_EXCEEDED' }) },
    ])
    expect(coupledFail.ok).toBe(false)

    // Cross-clock Saga compensation
    const saga = new CrossLogSaga('saga1', [
      { stepId: 's1', targetLogId: 'logA', prepareEffectId: 'p1', commitEffectId: 'c1', compensateEffectId: 'comp1' },
      { stepId: 's2', targetLogId: 'logB', prepareEffectId: 'p2', commitEffectId: 'c2', compensateEffectId: 'comp2' },
    ])
    expect(saga.onEffectImported('p1', 'prepared', 's1').status).toBe('preparing')
    const failRes = saga.onEffectImported('p2', 'failed', 's2')
    expect(failRes.status).toBe('compensating')
    expect(failRes.emitEffects).toEqual([{ effectId: 'comp1', targetLogId: 'logA', action: 'compensate' }])
    expect(saga.onEffectImported('comp1', 'compensated', 's1').status).toBe('compensated')
  })

  it('reconciles sets with content-intrinsic Negentropy (converging with hidden authorTime=0)', () => {
    const shared: NegentropyItem[] = Array.from({ length: 40 }, (_, i) => ({
      timestamp: 0, // hidden authorTime under Hardened Metadata
      id: bytesToHex(sha256Sync(utf8(`shared:${i}`))),
    }))
    const onlyA: NegentropyItem[] = Array.from({ length: 5 }, (_, i) => ({
      timestamp: 0,
      id: bytesToHex(sha256Sync(utf8(`onlyA:${i}`))),
    }))
    const onlyB: NegentropyItem[] = Array.from({ length: 4 }, (_, i) => ({
      timestamp: 0,
      id: bytesToHex(sha256Sync(utf8(`onlyB:${i}`))),
    }))

    const peerA = new NegentropyReconciler([...shared, ...onlyA])
    const peerB = new NegentropyReconciler([...shared, ...onlyB])

    const aNeeds = new Set<string>()
    const bNeeds = new Set<string>()

    let msg = peerA.initiate()
    let turn: 'B' | 'A' = 'B'
    for (let round = 0; round < 10; round++) {
      const res = turn === 'B' ? peerB.reconcile(msg) : peerA.reconcile(msg)
      if (turn === 'B') {
        for (const id of res.needIds) bNeeds.add(id)
        for (const id of res.haveIds) aNeeds.add(id)
      } else {
        for (const id of res.needIds) aNeeds.add(id)
        for (const id of res.haveIds) bNeeds.add(id)
      }
      if (res.nextMessage === null) break
      msg = res.nextMessage
      turn = turn === 'B' ? 'A' : 'B'
    }

    expect([...aNeeds].sort()).toEqual(onlyB.map(x => x.id).sort())
    expect([...bNeeds].sort()).toEqual(onlyA.map(x => x.id).sort())
  })
})
