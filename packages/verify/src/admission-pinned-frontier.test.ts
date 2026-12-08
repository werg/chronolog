/**
 * Layer 3 property: a locally pinned frontier is a surgical, non-rewinding descent.
 *
 * Whatever the on-log evaluator reports (closed window, inclusions, exclusions) and whatever
 * input settlements classify (in any order, overlapping or not), `evaluateAdmission` must:
 *   - never include an operation the pin closed out (authored at or before `closedThroughMs`
 *     and not pinned): it is excluded;
 *   - always include every pinned operation;
 *   - raise the closed frontier to at least the pin;
 *   - keep `includedOpIds` and `excludedOpIds` disjoint;
 *   - let one overlapping settlement scope's exclusion stand regardless of iteration order.
 */
import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { evaluateAdmission } from '@chronolog/authority'
import type { InputSettlement, SettlementOperation } from '@chronolog/authority/settlement'

const LOG_ID = 'a'.repeat(64)
const ROOT = '1'.repeat(64)
const HISTORY = '2'.repeat(64)
const AUTHOR = 'f'.repeat(3904)
const opId = (n: number): string => n.toString(16).padStart(64, '0')

type Status = 'included' | 'excluded' | 'open'
const status = fc.constantFrom<Status>('included', 'excluded', 'open')

function settlementOf(table: readonly Status[]): InputSettlement {
  return {
    classify: (op: SettlementOperation) => table[Number.parseInt(op.opId, 16)] ?? 'open',
  } as unknown as InputSettlement
}

const scenario = fc.integer({ min: 1, max: 12 }).chain(count =>
  fc.record({
    timestamps: fc.array(fc.integer({ min: 0, max: 200 }), { minLength: count, maxLength: count }),
    pinClosed: fc.integer({ min: 0, max: 200 }),
    pinned: fc.array(fc.boolean(), { minLength: count, maxLength: count }),
    rawClosed: fc.option(fc.integer({ min: 0, max: 200 }), { nil: null }),
    rawIncluded: fc.array(fc.boolean(), { minLength: count, maxLength: count }),
    rawExcluded: fc.array(fc.boolean(), { minLength: count, maxLength: count }),
    settlements: fc.array(fc.array(status, { minLength: count, maxLength: count }), { maxLength: 3 }),
    withPin: fc.boolean(),
  }),
)

describe('admission pinned frontier (property)', () => {
  it('never re-includes a pinned-out op and always keeps pinned ops, regardless of settlements', async () => {
    await fc.assert(fc.asyncProperty(scenario, async s => {
      const ops = s.timestamps.map((ts, i) => ({
        opId: opId(i), author: AUTHOR, authorTimestampMs: BigInt(ts), visibility: 'public' as const,
      }))
      const pinnedIds = ops.filter((_, i) => s.pinned[i]).map(op => op.opId)
      const pin = s.withPin
        ? { closedThroughMs: BigInt(s.pinClosed), stateRoot: ROOT, historyDigest: HISTORY, includedOpIds: pinnedIds }
        : null
      const settlements = new Map(s.settlements.map((table, i) => [`scope-${i}`, settlementOf(table)] as const))
      const run = (map: ReadonlyMap<string, InputSettlement>) => evaluateAdmission({
        logId: LOG_ID, ops, evidence: [], pinnedFrontier: pin,
        evaluator: () => ({
          closedThroughMs: s.rawClosed,
          includedOpIds: ops.filter((_, i) => s.rawIncluded[i]).map(op => op.opId),
          excludedOpIds: ops.filter((_, i) => s.rawExcluded[i]).map(op => op.opId),
          ...(map.size === 0 ? {} : { settlements: map }),
        }),
      })
      const decision = await run(settlements)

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

      // Settlement scope order never changes the decision.
      const reversed = new Map([...settlements].reverse())
      const other = await run(reversed)
      expect([...other.includedOpIds].sort()).toEqual([...decision.includedOpIds].sort())
      expect([...other.excludedOpIds].sort()).toEqual([...decision.excludedOpIds].sort())

      // A settlement exclusion on an op the pin does not decide is final across overlapping scopes.
      for (const [index, op] of ops.entries()) {
        const outsidePin = pin === null || (op.authorTimestampMs > pin.closedThroughMs && !pinnedIds.includes(op.opId))
        if (outsidePin && s.settlements.some(table => table[index] === 'excluded')) {
          expect(decision.includedOpIds.has(op.opId)).toBe(false)
        }
      }
    }), { numRuns: 300 })
  })
})
