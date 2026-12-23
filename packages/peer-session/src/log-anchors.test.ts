import { describe, expect, it } from 'vitest'
import { equivocatorsOf, quorumOf, refuseQuorumOf, resolveSettlement } from './log-anchors.js'


describe('settlement policies', () => {
  it('an accepting and a refusing quorum share more signers than the policy tolerates equivocating', () => {
    for (let n = 1; n <= 9; n++) for (const q of ['majority', 'all', 'any', 2] as const) for (const declared of [undefined, 0, 1, 2]) {
      const p = resolveSettlement({ signers: { roles: ['admin'] }, quorum: q, ...(declared !== undefined ? { equivocators: declared } : {}) })!
      const e = equivocatorsOf(p, n)
      expect(quorumOf(q, n) + refuseQuorumOf(p, n)).toBeGreaterThan(n + e)
      // A fact nobody listed can still be refused
      expect(refuseQuorumOf(p, n)).toBeLessThanOrEqual(n)
    }
  })

})
