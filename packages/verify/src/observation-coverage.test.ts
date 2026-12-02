import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { joinObservationCoverage, observationCoverageRelation } from '@chronolog/materializer'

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
