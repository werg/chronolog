import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { observationCoverage, observationCoverageRelation } from '@chronolog/materializer'
import { pageCoverageStatus } from '../../peer-session/src/page-observation.js'

const ids = fc.array(fc.integer({ min: 0, max: 30 }).map(n => n.toString(16).padStart(64, '0')), { maxLength: 30 })
const join = (sets: readonly (readonly string[])[]) => observationCoverage(sets.flat())

describe('observation evidence set algebra', () => {
  it('is an associative, commutative, idempotent join; delivery cannot select a winner', async () => {
    await fc.assert(fc.asyncProperty(ids, ids, ids, async (a, b, c) => {
      expect(join([a, b])).toEqual(join([b, a]))
      expect(join([join([a, b]), c])).toEqual(join([a, join([b, c])]))
      expect(join([a, a])).toEqual(join([a]))
      expect(['equal', 'superset']).toContain(observationCoverageRelation(join([a, b]), a))
      expect(['equal', 'superset']).toContain(observationCoverageRelation(join([a, b]), b))
    }), { numRuns: 200 })
  })

  it('refuses a coverage set that is not a list of fact ids', () => {
    expect(() => observationCoverage(['not-a-fact-id'])).toThrow('OBSERVATION_COVERAGE_INVALID')
    expect(() => observationCoverageRelation(['AB'.repeat(32)], [])).toThrow('OBSERVATION_COVERAGE_INVALID')
  })
})

const removal = 'ff'.repeat(32)

it('reordering and duplicating evidence cannot make a page observation sufficient after source-wide revocation knowledge', async () => {
  await fc.assert(fc.asyncProperty(ids, ids, ids, async (a, b, otherProjection) => {
    const known = join([otherProjection, [removal]])
    // Evidence that never saw the removal is behind or incomparable in any order and multiplicity
    for (const coverage of [join([a, b]), join([b, a]), join([a, b, a, b])]) {
      expect(pageCoverageStatus(coverage, known)).not.toBe('sufficient')
      if (coverage.every(id => known.includes(id))) expect(pageCoverageStatus(coverage, known)).toBe('behind')
    }
    // Only coverage of everything known (the removal included) is usable
    expect(pageCoverageStatus(join([a, b, known]), known)).toBe('sufficient')
    expect(pageCoverageStatus(join([known, b, a]), known)).toBe('sufficient')
  }), { numRuns: 200 })
})
