import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { joinObservationCoverage, observationCoverageRelation, resolveObservationCoverage, SEQUENCE_VERIFIER_CAS_REF, type ProofObservationCertificate } from '@chronolog/materializer'

const ids = fc.array(fc.integer({ min: 0, max: 30 }).map(n => n.toString(16).padStart(64, '0')), { maxLength: 30 })

describe('observation evidence set algebra', () => {
  it('is an associative, commutative, idempotent join; delivery cannot select a winner', () => {
    fc.assert(fc.property(ids, ids, ids, (a, b, c) => {
      const join = joinObservationCoverage
      expect(join([a, b])).toEqual(join([b, a]))
      expect(join([join([a, b]), c])).toEqual(join([a, join([b, c])]))
      expect(join([a, a])).toEqual(join([a]))
      expect(['equal', 'superset']).toContain(observationCoverageRelation(join([a, b]), a))
      expect(['equal', 'superset']).toContain(observationCoverageRelation(join([a, b]), b))
    }), { numRuns: 200 })
  })
})


const removal = 'ff'.repeat(32)
function certificate(coverage: readonly string[]): ProofObservationCertificate {
  const canonical = joinObservationCoverage([coverage])
  return {
    format: 'chronolog-observation/v1', source: '11'.repeat(32),
    proof: {profile:'risc0-sequence/v1',verifierRef:SEQUENCE_VERIFIER_CAS_REF,projection:{receiptRef:`cas:sha256-${'22'.repeat(32)}`,journalRef:`cas:sha256-${'33'.repeat(32)}`},authentication:[{receiptRef:`cas:sha256-${'22'.repeat(32)}`,journalRef:`cas:sha256-${'33'.repeat(32)}`}]},
    projection:{kind:'sequence',program:{profile:{kind:'signed-updates'},filter:{op:'literal',value:true},output:{kind:'count'}}},
    coverage: canonical, result: { present: true, value: !canonical.includes(removal) },
  }
}

it('reordering and duplicating evidence cannot resurrect permission after source-wide revocation knowledge', () => {
  // The algebra accepts already authenticated certificates. Real signature/proof
  // verification is exercised by native authority and sharing admission suites.
  fc.assert(fc.property(ids, ids, ids, (a, b, otherProjection) => {
    const old = [certificate(a), certificate(b)]
    const known = joinObservationCoverage([otherProjection, [removal]])
    const complete = certificate(joinObservationCoverage([a, b, known]))
    for (const order of [old, [...old].reverse(), [...old, ...old]]) {
      const waiting = resolveObservationCoverage(order, known)
      expect(waiting.status).toBe('reconciling')
      expect(waiting.sufficient).toEqual([])
      const settled = resolveObservationCoverage([...order, complete], known)
      expect(settled.status).toBe('sufficient')
      expect(settled.sufficient.every(c => c.result.value === false)).toBe(true)
      expect(resolveObservationCoverage([...order, complete, ...old], known)).toEqual(settled)
    }
  }), { numRuns: 200 })
})

it('rejects contradictory results over identical coverage instead of choosing a delivery winner', () => {
  const allowed = certificate(['01'.repeat(32)])
  const denied:ProofObservationCertificate = { ...allowed, result: { present: true, value: false } }
  for (const order of [[allowed, denied], [denied, allowed]]) {
    expect(() => resolveObservationCoverage(order)).toThrow('OBSERVATION_EQUIVALENCE_FAILURE')
  }
})
