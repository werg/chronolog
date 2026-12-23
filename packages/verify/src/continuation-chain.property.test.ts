import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { continuationFixture } from '../../materializer/src/continuation-test-fixture.js'
import { continuationDefinitionRef, continuationRequest } from '../../materializer/src/continuation-chain.js'

describe('finite-prefix continuation equivalence and authority isolation', () => {
  it('agrees across generated batching, cold verifiers, and checkpoint starting heights', async () => {
    await fc.assert(fc.asyncProperty(
      fc.integer({ min: 0, max: 10_000 }), fc.integer({ min: 1, max: 12 }),
      fc.array(fc.integer({ min: 1, max: 5 }), { minLength: 1, maxLength: 8 }),
      async (start, length, schedule) => {
        const env = await continuationFixture({ sequence: start })
        try {
          const a = await env.open(), b = await env.open(), target = start + length
          await a.advance({ target, maxTransitions: length })
          for (let batch = 0; b.frontier.sequence < target; batch++) {
            const before = b.frontier.sequence, maxTransitions = schedule[batch % schedule.length]!
            const result = await b.advance({ target, maxTransitions })
            expect(result.sequence).toBeGreaterThan(before)
            expect(b.frontier.sequence).toBe(result.sequence)
            expect(result.transitions).toBe(result.sequence - before)
            expect(result.transitions).toBeLessThanOrEqual(maxTransitions)
            expect(result.sequence).toBeLessThanOrEqual(target)
          }
          expect(b.frontier).toEqual(a.frontier)
          const cold = await env.open()
          expect(await cold.verifyCandidate(a.frontier.ref, length)).toEqual(a.frontier)
          const next = continuationRequest(env.definition, a.frontier).inputs as { workFrom: string; logicalTimeNanoseconds: string }
          expect(BigInt(next.workFrom)).toBe(BigInt(target) * 100n)
          expect(BigInt(next.logicalTimeNanoseconds)).toBe(1000n + BigInt(target) * 300n)
        } finally { env.dispose() }
      }), { numRuns: 32 })
  })

  it('cannot splice a different authenticated cut, incarnation, clock, or code into a saved tail', async () => {
    await fc.assert(fc.asyncProperty(fc.integer({ min: 1, max: 12 }), fc.integer({ min: 1, max: 10_000 }), async (length, nonce) => {
      const env = await continuationFixture()
      try {
        const producer = await env.open()
        await producer.advance({ target: length, maxTransitions: length })
        const changed = { ...env.definition, revision: await env.put({ revision: nonce + 1 }),
          clock: { ...env.definition.clock, epochNanoseconds: String(nonce + 1) } }
        expect(continuationDefinitionRef(changed)).not.toBe(env.definitionRef)
        await expect(env.open(undefined, changed)).rejects.toThrow('SEED_BINDING')
        const verifier = await env.open(), before = verifier.frontier
        const root = await env.cas.get(producer.frontier.ref.slice(11), 'public')
        const forged = { ...JSON.parse(new TextDecoder().decode(root!.bytes)), definition: continuationDefinitionRef(changed) }
        await expect(verifier.verifyCandidate(await env.put(forged), length)).rejects.toThrow('CANDIDATE_BINDING')
        expect(verifier.frontier).toEqual(before)
      } finally { env.dispose() }
    }), { numRuns: 24 })
  })
})
