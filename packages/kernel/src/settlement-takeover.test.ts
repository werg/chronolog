import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import {
  DomainSettlementTracker,
  NegentropyReconciler,
  assertNegentropyMessage,
  computeNegentropyFingerprint,
  computeStatementHash,
  negentropyFingerprintOfSum,
  negentropyIdValue,
  settlementContractProblem,
  signStatement,
  type DomainSettlementStatement,
  type SettlementContract,
  type SettlementStatementBody,
} from './index.js'

const H = (s: string): string => bytesToHex(sha256Sync(utf8(s)))
function id(tag: string) {
  const seed = sha256Sync(utf8(`settlement-takeover:${tag}`))
  const pub = mldsa65PublicKeyFromSeedSync(seed)
  return { seed, pub, hex: bytesToHex(pub) }
}
type Id = ReturnType<typeof id>
const primary = id('primary')
const standby = id('standby')
const a1 = id('a1')
const a2 = id('a2')
const next = id('next')

const sign = (b: SettlementStatementBody, ...ks: Id[]): DomainSettlementStatement => ({
  ...b,
  signatures: ks.map(k => signStatement(b, k.pub, k.seed)),
})

function contract(over: Partial<SettlementContract> = {}): SettlementContract {
  return {
    contractId: H('c'),
    domain: 'd',
    epoch: 1,
    kind: 'sequencer',
    committee: new Set([primary.hex]),
    threshold: 1,
    order: 'authored',
    latePolicy: 'clamp',
    authorityMode: 'linked',
    maxLinkLagMs: 1_000,
    watermarkLagMs: 0,
    closedEnvironment: false,
    faultModel: { kind: 'single-sequencer', conditionalOnNonTakeover: true },
    takeoverClause: {
      governedSigners: new Set([a1.hex, a2.hex]),
      governedThreshold: 2,
      timedStandbys: new Set([standby.hex]),
      timedDelayMs: 3_600_000,
      protectCertifiedPrefix: false,
    },
    ...over,
  }
}

const b0: SettlementStatementBody = {
  v: 1,
  log: H('l'),
  domain: 'd',
  contract: H('c'),
  epoch: 1,
  height: 0,
  predecessor: null,
  from: 0,
  to: 1,
  throughMs: 1,
  delta: H('x'),
  time: 1_000,
  links: { authorityHeight: 0, authorityStatementHash: H('a') },
  recoveryFence: 0,
}
const takeoverAt = (anchor: SettlementStatementBody, kind: 'governed' | 'timed', over: Partial<SettlementStatementBody> = {}): SettlementStatementBody => ({
  ...anchor,
  epoch: anchor.epoch + 1,
  height: anchor.height + 1,
  predecessor: computeStatementHash(anchor),
  delta: H(`takeover:${kind}`),
  recoveryFence: 0,
  takeover: { kind, anchorHeight: anchor.height, preTakeoverEpoch: anchor.epoch },
  ...over,
})
const successor = (epoch: number): SettlementContract => contract({ epoch, committee: new Set([next.hex]) })

describe('DomainSettlementTracker takeover safety', () => {
  it('an ordinary statement cannot raise the recovery fence, and a governed takeover is never fenced', () => {
    const t = new DomainSettlementTracker(contract())
    expect(t.applyStatement(sign({ ...b0, recoveryFence: Number.MAX_SAFE_INTEGER }, primary)).status).toBe('accepted')
    expect(t.recoveryFence).toBe(0)
    const s0 = { ...b0, recoveryFence: Number.MAX_SAFE_INTEGER }
    const b1 = { ...b0, height: 1, predecessor: computeStatementHash(s0), delta: H('x1'), time: 2_000, recoveryFence: Number.MAX_SAFE_INTEGER }
    expect(t.applyStatement(sign(b1, primary)).status).toBe('accepted')
    // A revocation fences the standby at height 1; governance still takes over below it
    t.revokeRecoveryPrincipal(standby.hex, 1)
    expect(t.recoveryFence).toBe(1)
    const res = t.applyStatement(sign(takeoverAt(s0, 'governed'), a1, a2), { successorContract: successor(2) })
    expect(res.status).toBe('accepted')
    expect(t.contract.epoch).toBe(2)
    // The deposed epoch's statement past the anchor is no longer part of the settled history
    expect(t.getRecord(1)?.epoch).toBe(2)
  })

  it('a restored snapshot with a poisoned fence above its tip is clamped to the tip', () => {
    const t = new DomainSettlementTracker(contract())
    t.applyStatement(sign(b0, primary))
    const restored = DomainSettlementTracker.restore({ ...t.snapshot(), recoveryFence: Number.MAX_SAFE_INTEGER })
    expect(restored.recoveryFence).toBe(0)
  })

  it('a revoked standby stays fenced below its revocation height', () => {
    const t = new DomainSettlementTracker(contract())
    t.applyStatement(sign(b0, primary))
    const b1 = { ...b0, height: 1, predecessor: computeStatementHash(b0), delta: H('x1'), time: 2_000 }
    t.applyStatement(sign(b1, primary))
    t.revokeRecoveryPrincipal(standby.hex, 1)
    const res = t.applyStatement(sign(takeoverAt(b0, 'timed', { time: 10_000_000 }), standby), { nowMs: 10_000_000 })
    expect(res).toMatchObject({ status: 'rejected', reason: 'TAKEOVER_BELOW_RECOVERY_FENCE' })
  })

  it('a deposed primary equivocating at an old height leaves evidence but never halts the new epoch', () => {
    const t = new DomainSettlementTracker(contract())
    t.applyStatement(sign(b0, primary))
    const tk = takeoverAt(b0, 'governed')
    expect(t.applyStatement(sign(tk, a1, a2), { successorContract: successor(2) }).status).toBe('accepted')
    const conflicting = t.applyStatement(sign({ ...b0, delta: H('y') }, primary))
    expect(conflicting.status).toBe('superseded')
    if (conflicting.status === 'superseded') {
      expect(conflicting.equivocation?.offendingSigners).toEqual([primary.hex])
    }
    expect(t.halted).toBe(false)
    expect(t.deposedEquivocations).toHaveLength(1)
    const b2 = { ...b0, epoch: 2, height: 2, predecessor: computeStatementHash(tk), delta: H('z') }
    expect(t.applyStatement(sign(b2, next)).status).toBe('accepted')
  })

  it('a governed takeover recovers a domain halted by its sequencer equivocating', () => {
    const t = new DomainSettlementTracker(contract())
    t.applyStatement(sign(b0, primary))
    expect(t.applyStatement(sign({ ...b0, delta: H('fork') }, primary)).status).toBe('equivocation')
    expect(t.halted).toBe(true)
    const b1 = { ...b0, height: 1, predecessor: computeStatementHash(b0), delta: H('x1') }
    expect(t.applyStatement(sign(b1, primary)).status).toBe('equivocation')
    expect(t.applyStatement(sign(takeoverAt(b0, 'governed'), a1, a2), { successorContract: successor(2) }).status).toBe('accepted')
    expect(t.halted).toBe(false)
    expect(t.deposedEquivocations).toHaveLength(1)
  })

  it('a future-dated timed takeover racing a governed one is refused without halting; a real race halts until governance moves on', () => {
    const t = new DomainSettlementTracker(contract())
    t.applyStatement(sign(b0, primary))
    const gov = takeoverAt(b0, 'governed')
    expect(t.applyStatement(sign(gov, a1, a2), { successorContract: successor(2) }).status).toBe('accepted')
    const early = sign(takeoverAt(b0, 'timed', { time: b0.time + 3_600_000 }), standby)
    expect(t.applyStatement(early, { nowMs: b0.time + 5_000 })).toMatchObject({ status: 'rejected', reason: 'TAKEOVER_TIMED_FUTURE_DATED' })
    expect(t.halted).toBe(false)
    // Once the delay has really passed the standby's takeover is valid: a genuine race halts...
    expect(t.applyStatement(early, { nowMs: b0.time + 3_600_000 }).status).toBe('takeover-conflict')
    expect(t.halted).toBe(true)
    const b2 = { ...b0, epoch: 2, height: 2, predecessor: computeStatementHash(gov), delta: H('z') }
    expect(t.applyStatement(sign(b2, next)).status).toBe('takeover-conflict')
    // ...until governance takes the epoch it holds over
    const gov2 = takeoverAt(gov, 'governed')
    expect(t.applyStatement(sign(gov2, a1, a2), { successorContract: successor(3) }).status).toBe('accepted')
    expect(t.halted).toBe(false)
    expect(t.resolvedTakeoverConflicts).toHaveLength(1)
  })

  it('a takeover must go on from the statement held at its anchor', () => {
    const t = new DomainSettlementTracker(contract())
    t.applyStatement(sign(b0, primary))
    const res = t.applyStatement(sign(takeoverAt(b0, 'governed', { predecessor: H('garbage') }), a1, a2))
    expect(res).toMatchObject({ status: 'rejected', reason: 'TAKEOVER_PREDECESSOR_MISMATCH' })
    expect(t.contract.epoch).toBe(1)
  })

  it('a restored tracker refuses a takeover anchored below its tip (anchor unknown: fail closed)', () => {
    const t = new DomainSettlementTracker(contract())
    t.applyStatement(sign(b0, primary))
    const b1 = { ...b0, height: 1, predecessor: computeStatementHash(b0), delta: H('x1'), time: 2_000 }
    t.applyStatement(sign(b1, primary))
    const restored = DomainSettlementTracker.restore(t.snapshot())
    expect(restored.applyStatement(sign(takeoverAt(b0, 'governed'), a1, a2))).toMatchObject({ status: 'rejected', reason: 'TAKEOVER_ANCHOR_UNKNOWN' })
    expect(restored.applyStatement(sign(takeoverAt(b1, 'governed'), a1, a2)).status).toBe('accepted')
  })

  it('a timed takeover is measured on the verifier clock, not the time the standby signs', () => {
    const delay = 3_600_000
    const fresh = () => {
      const t = new DomainSettlementTracker(contract())
      t.applyStatement(sign(b0, primary))
      return t
    }
    const lied = sign(takeoverAt(b0, 'timed', { time: b0.time + delay }), standby)
    // No verifier clock: fail closed
    expect(fresh().applyStatement(lied)).toMatchObject({ status: 'rejected', reason: 'TAKEOVER_TIMED_NEEDS_VERIFIER_CLOCK' })
    // The standby dates its takeover an hour on, but only a second has passed
    expect(fresh().applyStatement(lied, { nowMs: b0.time + 1_000 })).toMatchObject({ status: 'rejected', reason: 'TAKEOVER_TIMED_FUTURE_DATED' })
    // Within the skew, but the verifier's clock has not reached the delay yet
    expect(fresh().applyStatement(lied, { nowMs: b0.time + delay - 30_000 })).toMatchObject({ status: 'rejected', reason: 'TAKEOVER_TIMED_DELAY_NOT_MET' })
    expect(fresh().applyStatement(lied, { nowMs: b0.time + delay }).status).toBe('accepted')
  })

  it('a timed takeover anchored below the tip is refused: the sequencer was not silent', () => {
    const t = new DomainSettlementTracker(contract())
    t.applyStatement(sign(b0, primary))
    const b1 = { ...b0, height: 1, predecessor: computeStatementHash(b0), delta: H('x1'), time: 2_000 }
    t.applyStatement(sign(b1, primary))
    const res = t.applyStatement(sign(takeoverAt(b0, 'timed', { time: 9_000_000 }), standby), { nowMs: 9_000_000 })
    expect(res).toMatchObject({ status: 'rejected', reason: 'TAKEOVER_TIMED_ANCHOR_NOT_TIP' })
  })

  it('validates thresholds so quorums intersect and zero never admits unsigned statements', () => {
    expect(() => new DomainSettlementTracker(contract({ threshold: 0 }))).toThrow(/SETTLEMENT_CONTRACT_INVALID/u)
    expect(() => new DomainSettlementTracker(contract({ threshold: 2 }))).toThrow(/SETTLEMENT_CONTRACT_INVALID/u)
    const three = new Set([a1.hex, a2.hex, primary.hex])
    const four = new Set([...three, next.hex])
    expect(settlementContractProblem(contract({ kind: 'committee-raft', committee: three, threshold: 1 }))).not.toBeNull()
    expect(settlementContractProblem(contract({ kind: 'committee-raft', committee: three, threshold: 2 }))).toBeNull()
    expect(settlementContractProblem(contract({ kind: 'committee-raft', committee: four, threshold: 2 }))).not.toBeNull()
    expect(settlementContractProblem(contract({ kind: 'committee-tendermint', committee: three, threshold: 2 }))).not.toBeNull()
    expect(settlementContractProblem(contract({ kind: 'committee-tendermint', committee: three, threshold: 3 }))).toBeNull()
    expect(settlementContractProblem(contract({ kind: 'committee-tendermint', committee: four, threshold: 3 }))).toBeNull()
    expect(
      settlementContractProblem(contract({ takeoverClause: { governedSigners: new Set([a1.hex]), governedThreshold: 0, protectCertifiedPrefix: false } })),
    ).not.toBeNull()
    // An invalid successor contract is refused, leaving the epoch alone
    const t = new DomainSettlementTracker(contract())
    t.applyStatement(sign(b0, primary))
    const res = t.applyStatement(sign(takeoverAt(b0, 'governed'), a1, a2), { successorContract: { ...successor(2), threshold: 0 } })
    expect(res).toMatchObject({ status: 'rejected', reason: 'TAKEOVER_SUCCESSOR_CONTRACT_INVALID' })
    expect(t.contract.epoch).toBe(1)
  })

  it('refuses statements with non-integer times instead of letting comparisons pass', () => {
    const t = new DomainSettlementTracker(contract())
    t.applyStatement(sign(b0, primary))
    const nan = { ...takeoverAt(b0, 'governed'), time: Number.NaN }
    expect(t.applyStatement({ ...nan, signatures: [] })).toMatchObject({ status: 'rejected', reason: 'STATEMENT_MALFORMED' })
  })
})

describe('Negentropy fingerprints and ids', () => {
  it('one fingerprint helper: the sum form matches the item form', () => {
    const items = Array.from({ length: 20 }, (_, i) => ({ timestamp: i, id: H(`neg:${i}`) }))
    const sum = items.reduce((s, it) => s + negentropyIdValue(it.id), 0n)
    expect(negentropyFingerprintOfSum(sum, items.length)).toBe(computeNegentropyFingerprint(items))
    expect(negentropyFingerprintOfSum(0n, 0)).toBe(computeNegentropyFingerprint([]))
  })

  it('refuses ids that are not 64 lowercase hex, locally and from a peer', () => {
    expect(() => new NegentropyReconciler([{ timestamp: 1, id: 'fact-1' }])).toThrow(/NEGENTROPY_INVALID_ITEM/u)
    expect(() => new NegentropyReconciler([{ timestamp: 1, id: H('x').toUpperCase() }])).toThrow(/NEGENTROPY_INVALID_ITEM/u)
    expect(() => negentropyIdValue('1z'.repeat(32))).toThrow(/NEGENTROPY_INVALID_ITEM/u)
    const rec = new NegentropyReconciler([{ timestamp: 1, id: H('a') }])
    const inf = { timestamp: Number.MAX_SAFE_INTEGER, id: 'f'.repeat(64) }
    expect(() => rec.reconcile({ v: 1, ranges: [{ upperBound: inf, mode: 'idlist', ids: [{ timestamp: 1, id: 'zz' }] }] })).toThrow(/NEGENTROPY_INVALID_MESSAGE/u)
    expect(() => rec.reconcile({ v: 1, ranges: [{ upperBound: inf, mode: 'fingerprint', fingerprint: 'x' }] })).toThrow(/NEGENTROPY_INVALID_MESSAGE/u)
    expect(() =>
      assertNegentropyMessage({ v: 1, ranges: [{ upperBound: inf, mode: 'skip' }, { upperBound: { timestamp: 0, id: '' }, mode: 'skip' }] }),
    ).toThrow(/range bounds must increase/u)
    expect(() => assertNegentropyMessage(rec.initiate())).not.toThrow()
  })
})
