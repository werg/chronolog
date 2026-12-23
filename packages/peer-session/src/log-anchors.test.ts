import { principalOf } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { committeePolicy, equivocatorsOf, MAX_SETTLEMENT_WEIGHT, quorumOf, refuseQuorumOf, resolveSettlement, settlementPolicyProblem, staticSignerSegments } from './log-anchors.js'
import { createLogIdentity } from './log-session-identity.js'

const [alice, bob, carol] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]

describe('settlement policies', () => {
  it('an accepting and a refusing quorum share more signers than the policy tolerates equivocating', () => {
    for (let n = 1; n <= 9; n++) for (const q of ['majority', 'all', 'any', 2] as const) for (const declared of [undefined, 0, 1, 2]) {
      const p = resolveSettlement({ signers: { roles: ['admin'] }, quorum: q, ...(declared !== undefined ? { equivocators: declared } : {}) })!
      const e = equivocatorsOf(p, n)
      expect(quorumOf(q, n) + refuseQuorumOf(p, n)).toBeGreaterThan(n + e)
      // A fact nobody listed can still be refused
      expect(refuseQuorumOf(p, n)).toBeLessThanOrEqual(n)
    }
    // None unless declared, and never q or more (a fact nobody listed must stay refusable)
    expect([1, 3, 4, 7].map(n => equivocatorsOf(resolveSettlement({ signers: { roles: ['admin'] } })!, n))).toEqual([0, 0, 0, 0])
    expect([1, 3, 4, 7].map(n => equivocatorsOf(resolveSettlement({ signers: { roles: ['admin'] }, equivocators: 2 })!, n))).toEqual([0, 1, 2, 2])
    expect(settlementPolicyProblem({ signers: { roles: ['admin'] }, equivocators: -1 })).toMatch(/equivocators/u)
    // A committee declares floor((n - 1) / 3), as validators do, unless told otherwise
    const keys = (n: number) => Array.from({ length: n }, (_, i) => String(i))
    expect([3, 4, 7].map(n => (committeePolicy(keys(n), 'majority') as { equivocators?: number }).equivocators)).toEqual([0, 1, 2])
    expect((committeePolicy(keys(4), 'majority', { equivocators: 0 }) as { equivocators?: number }).equivocators).toBe(0)
    expect(settlementPolicyProblem({ signers: {} })).toMatch(/at least one/u)
    expect(resolveSettlement('none')).toBeNull()
  })

  it('a weighted committee: keys weigh 1 or { key, weight } of at least 2, distinct, at most MAX_SETTLEMENT_WEIGHT together', () => {
    const [k1, k2, k3, k4] = [alice, bob, carol, createLogIdentity()].map(x => x.publicKeyHex)
    // A weight of 1 is written as the bare key; the committee tolerates floor((W - 1) / 3) of weight
    const p = committeePolicy([{ key: k1!, weight: 4 }, { key: k2!, weight: 1 }, k3!, k4!], 'majority')
    expect(p).toMatchObject({ signers: { keys: [{ key: k1, weight: 4 }, k2, k3, k4] }, equivocators: 2 })
    expect(settlementPolicyProblem(p)).toBeNull()
    const resolved = resolveSettlement(p)!
    expect(resolved.keys).toEqual([k1!, k2!, k3!, k4!].map(principalOf))
    const ids = resolved.keys
    expect([...resolved.weights]).toEqual(ids.map((k, i) => [k, i === 0 ? 4 : 1]))
    expect(staticSignerSegments(resolved)).toEqual([{ from: Number.NEGATIVE_INFINITY, signers: [...ids].sort(), weights: [...ids].sort().map(k => (k === ids[0] ? 4 : 1)) }])
    // The majority of W = 7 is 4: the heavy key alone
    expect(quorumOf('majority', 7)).toBe(4)
    const bad = (keys: readonly unknown[]) => settlementPolicyProblem({ signers: { keys: keys as never }, quorum: 1 })
    for (const weight of [1, 0, -2, 2.5, '2', Number.MAX_SAFE_INTEGER + 2]) expect(bad([{ key: k1, weight }])).toEqual(expect.stringMatching(/weight of at least 2/u))
    expect(bad([{ key: k1, weight: 2, extra: 1 }])).toEqual(expect.stringMatching(/weight of at least 2/u))
    expect(bad([{ key: 'ab', weight: 2 }])).toEqual(expect.stringMatching(/public keys/u))
    // The same key twice, bare and weighted, is one signer named twice
    expect(bad([k1, { key: k1, weight: 2 }])).toEqual(expect.stringMatching(/distinct/u))
    expect(bad([{ key: k1, weight: MAX_SETTLEMENT_WEIGHT - 1 }, k2])).toBeNull()
    expect(bad([{ key: k1, weight: MAX_SETTLEMENT_WEIGHT }, k2])).toEqual(expect.stringMatching(/at most/u))
    // Unweighted policies are unchanged: bare keys, each 1
    expect(staticSignerSegments(resolveSettlement(committeePolicy([k2!, k1!], 1))!)).toEqual([{ from: Number.NEGATIVE_INFINITY, signers: ids.slice(0, 2).sort() }])
  })
})
