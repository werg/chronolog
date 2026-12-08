import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import {
  DomainSettlementTracker,
  computeStatementHash,
  signStatement,
  type DomainSettlementStatement,
  type SettlementContract,
  type SettlementStatementBody,
} from '@chronolog/peer-session'

/**
 * Layer 3 adversarial stateful suite for `DomainSettlementTracker` (§4.7 takeover fences).
 *
 * A Byzantine sequencer (current or deposed) and a hasty timed standby drive the tracker with
 * random interleavings of: fence-inflating statements, future-dated statements, same-epoch
 * equivocation, deposed-epoch equivocation at heights it already signed, governed takeovers with
 * forged predecessors, early / future-dated timed takeovers, revocations and snapshot/restore.
 * Invariants:
 *  - only revocations and governance move the recovery fence;
 *  - an adversarial statement never changes the epoch;
 *  - a deposed epoch's equivocation never halts the domain;
 *  - a governed takeover from the tip is ALWAYS accepted (also out of an equivocation halt), and
 *    the new epoch then makes progress.
 */

function key(tag: string) {
  const seed = sha256Sync(utf8(`settlement-takeover-property:${tag}`))
  const pub = mldsa65PublicKeyFromSeedSync(seed)
  return { seed, pub, hex: bytesToHex(pub) }
}
type Key = ReturnType<typeof key>

const SEQUENCERS = [key('seq-0'), key('seq-1'), key('seq-2')]
const GOV = [key('gov-0'), key('gov-1'), key('gov-2')]
const STANDBY = key('standby')
const OTHER_STANDBY = key('standby-other')
const DELAY = 3_600_000
const H = (s: string): string => bytesToHex(sha256Sync(utf8(s)))

const contractFor = (epoch: number): SettlementContract => ({
  contractId: H('prop:contract'),
  domain: 'prop',
  epoch,
  kind: 'sequencer',
  committee: new Set([SEQUENCERS[(epoch - 1) % SEQUENCERS.length]!.hex]),
  threshold: 1,
  order: 'authored',
  latePolicy: 'clamp',
  authorityMode: 'linked',
  maxLinkLagMs: 60_000,
  watermarkLagMs: 0,
  closedEnvironment: false,
  faultModel: { kind: 'single-sequencer', conditionalOnNonTakeover: true },
  takeoverClause: {
    governedSigners: new Set(GOV.map(g => g.hex)),
    governedThreshold: 2,
    timedStandbys: new Set([STANDBY.hex, OTHER_STANDBY.hex]),
    timedDelayMs: DELAY,
    protectCertifiedPrefix: false,
  },
})
const sequencerOf = (epoch: number): Key => SEQUENCERS[(epoch - 1) % SEQUENCERS.length]!
const sign = (b: SettlementStatementBody, ...ks: Key[]): DomainSettlementStatement => ({
  ...b,
  signatures: ks.map(k => signStatement(b, k.pub, k.seed)),
})

type Cmd =
  | { readonly t: 'seq'; readonly fence: number; readonly dt: number }
  | { readonly t: 'seq-future' }
  | { readonly t: 'equivocate'; readonly pick: number }
  | { readonly t: 'deposed'; readonly pick: number; readonly salt: number }
  | { readonly t: 'forged-takeover'; readonly salt: number }
  | { readonly t: 'timed-early'; readonly future: boolean }
  | { readonly t: 'governed'; readonly back: number }
  | { readonly t: 'revoke' }
  | { readonly t: 'restore' }

const cmdArb: fc.Arbitrary<Cmd> = fc.oneof(
  { arbitrary: fc.record({ t: fc.constant('seq' as const), fence: fc.oneof(fc.constant(0), fc.constant(Number.MAX_SAFE_INTEGER), fc.nat(1_000)), dt: fc.integer({ min: 1, max: 10_000 }) }), weight: 4 },
  fc.record({ t: fc.constant('seq-future' as const) }),
  fc.record({ t: fc.constant('equivocate' as const), pick: fc.nat() }),
  { arbitrary: fc.record({ t: fc.constant('deposed' as const), pick: fc.nat(), salt: fc.nat() }), weight: 2 },
  fc.record({ t: fc.constant('forged-takeover' as const), salt: fc.nat() }),
  fc.record({ t: fc.constant('timed-early' as const), future: fc.boolean() }),
  { arbitrary: fc.record({ t: fc.constant('governed' as const), back: fc.nat(3) }), weight: 2 },
  fc.record({ t: fc.constant('revoke' as const) }),
  fc.record({ t: fc.constant('restore' as const) }),
)

interface Signed {
  readonly body: SettlementStatementBody
  readonly signer: Key
  /** Whether the tracker still holds who signed it (a restore keeps only the tip's signers). */
  known: boolean
}

function run(cmds: readonly Cmd[]): void {
  let now = 1_700_000_000_000
  let epoch = 1
  let tracker = new DomainSettlementTracker(contractFor(1))
  // The settled chain by height, and the lowest height a takeover may still anchor at
  let chain: Signed[] = []
  let floor = 0
  let epochStart = 0
  let halted = false
  let fence = 0
  let salt = 0
  const deposed: Signed[] = []

  const genesis: SettlementStatementBody = {
    v: 1,
    log: H('prop:log'),
    domain: 'prop',
    contract: H('prop:contract'),
    epoch: 1,
    height: 0,
    predecessor: null,
    from: 0,
    to: 1,
    throughMs: now,
    delta: H('prop:genesis'),
    time: now,
    links: { authorityHeight: 0, authorityStatementHash: H('prop:auth') },
    recoveryFence: 0,
  }
  expect(tracker.applyStatement(sign(genesis, sequencerOf(1)), { nowMs: now }).status).toBe('accepted')
  chain.push({ body: genesis, signer: sequencerOf(1), known: true })

  const tip = (): SettlementStatementBody => chain[chain.length - 1]!.body
  const next = (over: Partial<SettlementStatementBody>): SettlementStatementBody => ({
    // A takeover tip's takeover metadata never carries over to the statement after it
    ...(({ takeover: _takeover, ...rest }) => rest)(tip()),
    height: tip().height + 1,
    predecessor: computeStatementHash(tip()),
    from: tip().height + 1,
    to: tip().height + 2,
    delta: H(`prop:delta:${salt++}`),
    time: now,
    throughMs: now,
    recoveryFence: 0,
    ...over,
  }) as SettlementStatementBody
  /** `b` without an (undefined) `takeover` key. */
  const strip = (b: SettlementStatementBody): SettlementStatementBody => {
    if (b.takeover !== undefined) return b
    const { takeover: _t, ...rest } = b
    return rest
  }
  const governedTakeover = (anchorIdx: number): void => {
    const anchor = chain[anchorIdx]!.body
    const body: SettlementStatementBody = {
      ...anchor,
      epoch: epoch + 1,
      height: anchor.height + 1,
      predecessor: computeStatementHash(anchor),
      delta: H(`prop:takeover:${salt++}`),
      time: now,
      recoveryFence: 0,
      takeover: { kind: 'governed', anchorHeight: anchor.height, preTakeoverEpoch: epoch },
    }
    const res = tracker.applyStatement(sign(body, GOV[0]!, GOV[2]!), { successorContract: contractFor(epoch + 1), nowMs: now })
    // Governed takeover always remains possible: fences, halts and adversarial statements never block it
    expect(res.status).toBe('accepted')
    for (const s of chain.slice(epochStart)) if (s.body.takeover === undefined) deposed.push(s)
    chain = chain.slice(0, anchorIdx + 1)
    chain.push({ body, signer: GOV[0]!, known: true })
    epoch += 1
    epochStart = chain.length - 1
    halted = false
    expect(tracker.halted).toBe(false)
    expect(tracker.contract.epoch).toBe(epoch)
  }

  for (const cmd of cmds) {
    const epochBefore = tracker.contract.epoch
    switch (cmd.t) {
      case 'seq': {
        now += cmd.dt
        const body = strip(next({ recoveryFence: cmd.fence }))
        const res = tracker.applyStatement(sign(body, sequencerOf(epoch)), { nowMs: now })
        if (halted) {
          expect(res.status).toBe('equivocation')
        } else {
          expect(res.status).toBe('accepted')
          chain.push({ body, signer: sequencerOf(epoch), known: true })
        }
        break
      }
      case 'seq-future': {
        // Dating a statement far ahead would postpone every timed takeover: refused against the clock
        const res = tracker.applyStatement(sign(strip(next({ time: now + 10 * DELAY })), sequencerOf(epoch)), { nowMs: now })
        expect(res.status).toBe(halted ? 'equivocation' : 'rejected')
        break
      }
      case 'equivocate': {
        const own = chain.slice(epochStart).filter(s => s.body.takeover === undefined && s.known)
        if (own.length === 0) break
        const target = own[cmd.pick % own.length]!
        const res = tracker.applyStatement(sign({ ...target.body, delta: H(`prop:equiv:${salt++}`) }, sequencerOf(epoch)), { nowMs: now })
        expect(res.status).toBe('equivocation')
        halted = true
        break
      }
      case 'deposed': {
        if (deposed.length === 0) break
        const target = deposed[cmd.pick % deposed.length]!
        const res = tracker.applyStatement(sign({ ...target.body, delta: H(`prop:deposed:${cmd.salt}:${salt++}`) }, target.signer), { nowMs: now })
        if (halted) {
          expect(res.status).toBe('equivocation')
        } else {
          // Evidence, never a halt: the epoch it convicts no longer settles anything
          expect(res.status).toBe('superseded')
          if (target.known && res.status === 'superseded') expect(res.equivocation?.offendingSigners).toEqual([target.signer.hex])
        }
        expect(tracker.halted).toBe(halted)
        break
      }
      case 'forged-takeover': {
        const body: SettlementStatementBody = {
          ...next({ epoch: epoch + 1, predecessor: H(`prop:forged:${cmd.salt}`) }),
          takeover: { kind: 'governed', anchorHeight: tip().height, preTakeoverEpoch: epoch },
        }
        const res = tracker.applyStatement(sign(body, GOV[0]!, GOV[1]!), { nowMs: now })
        expect(res).toMatchObject({ status: 'rejected', reason: 'TAKEOVER_PREDECESSOR_MISMATCH' })
        break
      }
      case 'timed-early': {
        // The standby claims the delay has passed; the verifier's clock says it has not
        const body: SettlementStatementBody = {
          ...next({ epoch: epoch + 1, time: cmd.future ? tip().time + DELAY : now }),
          takeover: { kind: 'timed', anchorHeight: tip().height, preTakeoverEpoch: epoch },
        }
        const res = tracker.applyStatement(sign(body, STANDBY), { nowMs: now })
        expect(res.status).toBe(halted ? 'equivocation' : 'rejected')
        break
      }
      case 'governed': {
        governedTakeover(Math.max(floor, epochStart, chain.length - 1 - cmd.back))
        break
      }
      case 'revoke': {
        tracker.revokeRecoveryPrincipal(OTHER_STANDBY.hex, tip().height)
        fence = Math.max(fence, tip().height)
        break
      }
      case 'restore': {
        tracker = DomainSettlementTracker.restore(tracker.snapshot())
        // A restored fence is never above the tip (a rollback may have left it there)
        fence = Math.min(fence, tip().height)
        for (const s of chain) s.known = false
        for (const s of deposed) s.known = false
        chain[chain.length - 1]!.known = true
        floor = chain.length - 1
        break
      }
    }
    if (cmd.t !== 'governed') expect(tracker.contract.epoch).toBe(epochBefore)
    // Only revocation (or governance) moves the fence; the sequencer's signed fence never does
    expect(tracker.recoveryFence).toBe(fence)
    expect(tracker.halted).toBe(halted)
  }

  // Whatever happened, governance can always take the domain over from its tip...
  governedTakeover(chain.length - 1)
  // ...and the new epoch progresses even while every deposed sequencer equivocates
  for (const s of deposed) {
    const res = tracker.applyStatement(sign({ ...s.body, delta: H(`prop:final:${salt++}`) }, s.signer), { nowMs: now })
    expect(res.status).toBe('superseded')
  }
  now += 1_000
  const body = strip(next({}))
  expect(tracker.applyStatement(sign(body, sequencerOf(epoch)), { nowMs: now }).status).toBe('accepted')
  expect(tracker.halted).toBe(false)
}

describe('DomainSettlementTracker under adversarial sequencers and standbys (fast-check)', () => {
  it('governed takeover always remains possible and deposed epochs never halt the current one', () => {
    fc.assert(
      fc.property(fc.array(cmdArb, { minLength: 1, maxLength: 12 }), cmds => run(cmds)),
      { numRuns: 25, seed: 0x5e771e },
    )
  })
})
