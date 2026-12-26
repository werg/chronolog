import { bytesToHex, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { describe, expect, it } from 'vitest'
import {
  OptimisticFinalityVerifier,
  ZkValidityFinalityVerifier,
  isOptimisticPolicy,
  isSovereignFinalityPolicy,
  isZkValidityPolicy,
  optimisticGenesisHead,
  optimisticPolicy,
  optimisticPolicyProblem,
  resolveZkValidityRegistryEntry,
  signOptimisticAssertion,
  signOptimisticDispute,
  sovereignFinalityBinding,
  verifyOptimisticAssertion,
  verifyOptimisticDispute,
  zkValidityPolicy,
  zkValidityPolicyProblem,
  zkValidityPublicInputsCommitment,
  type OptimisticAssertionBody,
  type PqStarkProofSystem,
  type ZkValidityProof,
  type ZkValidityPublicInputs,
} from './finality-sovereign.js'
import { STANDARD_REGISTRY, ZK_SHOWN_VERIFIER_NAME, ZK_SHOWN_VERIFIER_REF, type RegistrySegment } from './program-registry.js'

const LOG = 'a'.repeat(64)
const DOMAIN = 'rollup'
const hash = (n: number) => n.toString(16).padStart(64, '0')
const keyPair = (fill: number) => {
  const signingSeed = new Uint8Array(32).fill(fill)
  return { signingSeed, hex: bytesToHex(mldsa65PublicKeyFromSeedSync(signingSeed)) }
}

const proposerA = keyPair(1)
const proposerB = keyPair(2)
const watcher = keyPair(3)
const outsider = keyPair(4)

describe('optimistic domain finality policy and verifier', () => {
  it('constructs valid optimistic policies and rejects malformed ones', () => {
    const policy = optimisticPolicy([proposerA.hex, { key: proposerB.hex, weight: 2 }], { askMs: 5_000, watchers: [watcher.hex], stateFormat: 'ledger/tree/v1' })
    expect(isOptimisticPolicy(policy)).toBe(true)
    expect(isSovereignFinalityPolicy(policy)).toBe(true)
    expect(policy.quorum).toBe(2)
    expect(sovereignFinalityBinding(policy).verifier).toBe('optimistic')

    expect(optimisticPolicyProblem({ ...policy, askMs: 0 })).not.toBeNull()
    expect(optimisticPolicyProblem({ ...policy, quorum: 4 })).not.toBeNull()
    expect(optimisticPolicyProblem({ ...policy, proposers: [proposerA.hex, proposerA.hex] })).not.toBeNull()
    expect(optimisticPolicyProblem({ ...policy, watchers: ['not-a-key'] })).not.toBeNull()
    expect(optimisticPolicyProblem({ ...policy, stateFormat: 'Bad Format' })).not.toBeNull()
    expect(() => optimisticPolicy([], { askMs: 1000 })).toThrow('OPTIMISTIC_POLICY_INVALID')
  })

  it('finalizes unchallenged assertions only after askMs and refuses late disputes', () => {
    const policy = optimisticPolicy([proposerA.hex], { askMs: 10_000, watchers: [watcher.hex] })
    const verifier = new OptimisticFinalityVerifier({ logId: LOG, domain: DOMAIN, policy })
    const body: OptimisticAssertionBody = {
      logId: LOG, domain: DOMAIN, height: 1, prev: optimisticGenesisHead(LOG, DOMAIN),
      throughMs: 1_000, stateRoot: hash(10), factsRoot: hash(11), assertedAtMs: 1_000,
    }
    const assertion = signOptimisticAssertion(body, [{ member: 0, signingSeed: proposerA.signingSeed }])
    expect(verifyOptimisticAssertion(policy, assertion).valid).toBe(true)

    const sub = verifier.submitAssertion(assertion, 1_000)
    expect(sub.accepted).toBe(true)
    if (!sub.accepted) throw new Error('expected accepted')

    // Still inside challenge window: not final yet
    expect(verifier.advance(10_999).finalThroughMs).toBeNull()
    // Challenge window elapsed: now final
    const finalSnap = verifier.advance(11_000)
    expect(finalSnap.height).toBe(1)
    expect(finalSnap.finalThroughMs).toBe(1_000)
    expect(finalSnap.stateRoot).toBe(hash(10))

    // Late dispute after finalization cannot revert finality (Principle 5)
    const lateDispute = signOptimisticDispute(
      { logId: LOG, domain: DOMAIN, height: 1, assertionDigest: sub.digest, challengerKeyHex: watcher.hex, disputedAtMs: 11_001, faultKind: 'invalid-transition' },
      utf8('fraud-proof'),
      watcher.signingSeed,
    )
    expect(verifier.submitDispute(lateDispute).accepted).toBe(false)
    expect(verifier.snapshot().height).toBe(1)
    expect(verifier.snapshot().finalThroughMs).toBe(1_000)
  })

  it('halts finality when a permitted watcher posts a valid dispute within askMs and enforces watcher allowlist', () => {
    const policy = optimisticPolicy([proposerA.hex], { askMs: 10_000, watchers: [watcher.hex] })
    const verifier = new OptimisticFinalityVerifier({ logId: LOG, domain: DOMAIN, policy })
    const body: OptimisticAssertionBody = {
      logId: LOG, domain: DOMAIN, height: 1, prev: optimisticGenesisHead(LOG, DOMAIN),
      throughMs: 2_000, stateRoot: hash(20), factsRoot: hash(21), assertedAtMs: 2_000,
    }
    const assertion = signOptimisticAssertion(body, [{ member: 0, signingSeed: proposerA.signingSeed }])
    const sub = verifier.submitAssertion(assertion, 2_000)
    if (!sub.accepted) throw new Error('expected accepted')

    // Non-watcher cannot dispute when watchers allowlist is set
    const unauthorized = signOptimisticDispute(
      { logId: LOG, domain: DOMAIN, height: 1, assertionDigest: sub.digest, challengerKeyHex: outsider.hex, disputedAtMs: 5_000, faultKind: 'invalid-transition' },
      utf8('evidence'),
      outsider.signingSeed,
    )
    expect(verifyOptimisticDispute(policy, unauthorized).valid).toBe(false)
    expect(verifier.submitDispute(unauthorized).accepted).toBe(false)

    // Authorized watcher disputes inside window -> permanently blocks finality
    const validDispute = signOptimisticDispute(
      { logId: LOG, domain: DOMAIN, height: 1, assertionDigest: sub.digest, challengerKeyHex: watcher.hex, disputedAtMs: 12_000, faultKind: 'invalid-transition' },
      utf8('step-witness'),
      watcher.signingSeed,
    )
    expect(verifier.submitDispute(validDispute).accepted).toBe(true)
    const afterWindow = verifier.advance(100_000)
    expect(afterWindow.height).toBe(0)
    expect(afterWindow.finalThroughMs).toBeNull()
    expect(afterWindow.disputedHeights).toEqual([1])
  })

  it('detects equivocation at the same height and blocks finality', () => {
    const policy = optimisticPolicy([proposerA.hex], { askMs: 5_000 })
    const verifier = new OptimisticFinalityVerifier({ logId: LOG, domain: DOMAIN, policy })
    const a1 = signOptimisticAssertion(
      { logId: LOG, domain: DOMAIN, height: 1, prev: optimisticGenesisHead(LOG, DOMAIN), throughMs: 1_000, stateRoot: hash(1), factsRoot: hash(2), assertedAtMs: 1_000 },
      [{ member: 0, signingSeed: proposerA.signingSeed }],
    )
    const a2 = signOptimisticAssertion(
      { logId: LOG, domain: DOMAIN, height: 1, prev: optimisticGenesisHead(LOG, DOMAIN), throughMs: 1_000, stateRoot: hash(999), factsRoot: hash(2), assertedAtMs: 1_000 },
      [{ member: 0, signingSeed: proposerA.signingSeed }],
    )
    expect(verifier.submitAssertion(a1, 1_000).accepted).toBe(true)
    const conflict = verifier.submitAssertion(a2, 1_000)
    expect(conflict.accepted).toBe(false)
    expect(verifier.advance(50_000).height).toBe(0)
    expect(verifier.snapshot().disputedHeights).toEqual([1])
  })
})

describe('zk-validity domain finality policy and verifier', () => {
  const registry = new Map<string, readonly RegistrySegment[]>(
    [...STANDARD_REGISTRY.entries()].map(([name, seg]) => [name, [{ from: 0, ...seg }]]),
  )

  it('accepts strictly post-quantum hash-based STARK policies and refuses classical proof systems', () => {
    const policy = zkValidityPolicy({
      verifierName: ZK_SHOWN_VERIFIER_NAME,
      verifierRef: ZK_SHOWN_VERIFIER_REF,
      proofSystem: 'plonky3-blake3-stark',
      programCommitment: hash(42),
      stateFormat: 'ledger/tree/v1',
    })
    expect(isZkValidityPolicy(policy)).toBe(true)
    expect(isSovereignFinalityPolicy(policy)).toBe(true)
    expect(sovereignFinalityBinding(policy).verifier).toBe(ZK_SHOWN_VERIFIER_NAME)
    expect(resolveZkValidityRegistryEntry(policy, registry, 1_000).ok).toBe(true)

    for (const classical of ['groth16', 'plonk', 'kzg', 'bn254-snark']) {
      expect(zkValidityPolicyProblem({ ...policy, proofSystem: classical as unknown as PqStarkProofSystem })).not.toBeNull()
    }
    expect(zkValidityPolicyProblem({ ...policy, verifierRef: 'not-a-cas-ref' })).not.toBeNull()
    expect(zkValidityPolicyProblem({ ...policy, maxProofBytes: 0 })).not.toBeNull()
  })

  it('verifies proof registry pin, public-input commitment, continuity, and strict timestamp monotonicity', () => {
    const programCommitment = hash(42)
    const policy = zkValidityPolicy({
      verifierName: ZK_SHOWN_VERIFIER_NAME,
      verifierRef: ZK_SHOWN_VERIFIER_REF,
      proofSystem: 'plonky3-blake3-stark',
      programCommitment,
    })
    const expectedTag = (h: string) => utf8(`stark:${h}`)
    const verifier = new ZkValidityFinalityVerifier({
      logId: LOG,
      domain: DOMAIN,
      initialStateRoot: hash(0),
      policy,
      registry,
      verifyStark: ({ publicInputsHash, proofBytes }) =>
        new TextDecoder().decode(proofBytes) === new TextDecoder().decode(expectedTag(publicInputsHash)),
    })

    const pub1: ZkValidityPublicInputs = {
      logId: LOG, domain: DOMAIN, height: 1,
      prevStateRoot: hash(0), nextStateRoot: hash(1),
      throughMs: 1_000, authorityMs: 900, factsRoot: hash(101), programCommitment,
    }
    const commit1 = zkValidityPublicInputsCommitment(pub1)
    const proof1: ZkValidityProof = {
      v: 1, verifierName: policy.verifierName, verifierRef: policy.verifierRef, proofSystem: policy.proofSystem,
      publicInputs: pub1, publicInputsHash: commit1, proofBytes: expectedTag(commit1),
    }

    // Tampered publicInputsHash is rejected without changing state
    expect(verifier.verifyAndAdvance({ ...proof1, publicInputsHash: hash(999) }).accepted).toBe(false)
    expect(verifier.snapshot().height).toBe(0)

    // Invalid STARK proof bytes are rejected without changing state
    expect(verifier.verifyAndAdvance({ ...proof1, proofBytes: utf8('forged') }).accepted).toBe(false)
    expect(verifier.snapshot().height).toBe(0)

    // Valid proof advances finality
    const res1 = verifier.verifyAndAdvance(proof1)
    expect(res1.accepted).toBe(true)
    expect(verifier.snapshot()).toEqual({ height: 1, stateRoot: hash(1), finalThroughMs: 1_000, lastProofCommitment: commit1 })

    // Equal timestamp at height 2 is rejected (strictly increasing throughMs)
    const pub2SameTime: ZkValidityPublicInputs = {
      logId: LOG, domain: DOMAIN, height: 2,
      prevStateRoot: hash(1), nextStateRoot: hash(2),
      throughMs: 1_000, authorityMs: 950, factsRoot: hash(102), programCommitment,
    }
    const c2Same = zkValidityPublicInputsCommitment(pub2SameTime)
    expect(verifier.verifyAndAdvance({ ...proof1, publicInputs: pub2SameTime, publicInputsHash: c2Same, proofBytes: expectedTag(c2Same) }).accepted).toBe(false)

    // Strictly later timestamp at height 2 succeeds
    const pub2: ZkValidityPublicInputs = { ...pub2SameTime, throughMs: 1_001 }
    const c2 = zkValidityPublicInputsCommitment(pub2)
    expect(verifier.verifyAndAdvance({ ...proof1, publicInputs: pub2, publicInputsHash: c2, proofBytes: expectedTag(c2) }).accepted).toBe(true)
    expect(verifier.snapshot().height).toBe(2)
    expect(verifier.snapshot().finalThroughMs).toBe(1_001)
  })

  it('rejects proofs whose verifierName is missing or mismatched in the proof registry', () => {
    const policy = zkValidityPolicy({
      verifierName: 'anchor-quorum',
      verifierRef: ZK_SHOWN_VERIFIER_REF,
      proofSystem: 'hash-stark',
    })
    expect(resolveZkValidityRegistryEntry(policy, registry, 1_000).ok).toBe(false)

    const mismatched = zkValidityPolicy({
      verifierName: ZK_SHOWN_VERIFIER_NAME,
      verifierRef: `cas:sha256-${'f'.repeat(64)}`,
      proofSystem: 'plonky3-blake3-stark',
    })
    expect(resolveZkValidityRegistryEntry(mismatched, registry, 1_000).ok).toBe(false)
  })
})
