/** A local pin overrides evaluator decisions through its frontier, preserving later decisions. */
import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { evaluateAdmission } from '@chronolog/authority'

const LOG_ID = 'a'.repeat(64)
const ROOT = '1'.repeat(64)
const HISTORY = '2'.repeat(64)
const AUTHOR = 'f'.repeat(3904)
const opId = (n: number): string => n.toString(16).padStart(64, '0')

const scenario = fc.integer({ min: 1, max: 12 }).chain(count =>
  fc.record({
    timestamps: fc.array(fc.integer({ min: 0, max: 200 }), { minLength: count, maxLength: count }),
    pinClosed: fc.integer({ min: 0, max: 200 }),
    pinned: fc.array(fc.boolean(), { minLength: count, maxLength: count }),
    rawClosed: fc.option(fc.integer({ min: 0, max: 200 }), { nil: null }),
    rawIncluded: fc.array(fc.boolean(), { minLength: count, maxLength: count }),
    rawExcluded: fc.array(fc.boolean(), { minLength: count, maxLength: count }),
    withPin: fc.boolean(),
  }),
)

describe('admission pinned frontier (property)', () => {
  it('never re-includes a pinned-out op and always keeps pinned ops', async () => {
    await fc.assert(fc.asyncProperty(scenario, async s => {
      const ops = s.timestamps.map((ts, i) => ({
        opId: opId(i), author: AUTHOR, authorTimestampMs: BigInt(ts), visibility: 'public' as const,
      }))
      const pinnedIds = ops.filter((_, i) => s.pinned[i]).map(op => op.opId)
      const pin = s.withPin
        ? { closedThroughMs: BigInt(s.pinClosed), stateRoot: ROOT, historyDigest: HISTORY, includedOpIds: pinnedIds }
        : null
      const decision = await evaluateAdmission({
        logId: LOG_ID, ops, evidence: [], pinnedFrontier: pin,
        evaluator: () => ({
          closedThroughMs: s.rawClosed,
          includedOpIds: ops.filter((_, i) => s.rawIncluded[i]).map(op => op.opId),
          excludedOpIds: ops.filter((_, i) => s.rawExcluded[i]).map(op => op.opId),
        }),
      })

      for (const id of decision.includedOpIds) expect(decision.excludedOpIds.has(id)).toBe(false)

      if (pin !== null) {
        const pinned = new Set(pinnedIds)
        for (const op of ops) {
          if (pinned.has(op.opId)) {
            expect(decision.includedOpIds.has(op.opId)).toBe(true)
            expect(decision.excludedOpIds.has(op.opId)).toBe(false)
          } else if (op.authorTimestampMs <= pin.closedThroughMs) {
            expect(decision.includedOpIds.has(op.opId)).toBe(false)
            expect(decision.excludedOpIds.has(op.opId)).toBe(true)
          }
        }
        expect(decision.closedThroughMs !== null && decision.closedThroughMs >= pin.closedThroughMs).toBe(true)
      }

      for (const [i, op] of ops.entries()) {
        if (pin && (op.authorTimestampMs <= pin.closedThroughMs || s.pinned[i])) continue
        const included = s.rawIncluded[i] && !s.rawExcluded[i]
        const closed = s.rawClosed !== null && s.timestamps[i]! <= s.rawClosed
        expect(decision.includedOpIds.has(op.opId)).toBe(included)
        expect(decision.excludedOpIds.has(op.opId)).toBe(s.rawExcluded[i] || (closed && !included))
      }
    }), { numRuns: 300 })
  })
})
