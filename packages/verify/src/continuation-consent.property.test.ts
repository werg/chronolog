import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import { parseCasRef } from '@chronolog/records'
import { CONTINUATION_PROFILE, continuationRequest, type ContinuationFrontier, type ContinuationOutput, type DerivationClaim } from '@chronolog/materializer'
import { pinnedFixture } from '../../materializer/src/pinned-continuation-fixture.js'

const signer = 'a'.repeat(64)
const profiles = [CONTINUATION_PROFILE, 'riscv-linux-v1', 'wasi-proc-v2', null] as const

describe('Layer 3 continuation execution consent', () => {
  it('resumes a direct reducer prefix and independently reproduces its exact steps from the seed', async () => {
    await fc.assert(fc.asyncProperty(fc.integer({ min: 1, max: 10 }), async length => {
      const e = await pinnedFixture(), table = e.table()
      let frontier: ContinuationFrontier = { ref: e.seedRef, sequence: e.seed.sequence, status: e.seed.status, stateRef: e.seed.stateRef }
      for (let i = 0; i < length; i++) {
        const request = continuationRequest(e.definition, frontier)
        await table.resolve(request)
        const answer = table.known(request)!
        const { sequence, status, stateRef } = answer.output as unknown as ContinuationOutput
        frontier = { ref: answer.continuationStepRef!, sequence, status, stateRef }
      }
      const reader = await e.open()
      expect(await reader.verifyCandidate(frontier.ref, length)).toEqual(frontier)
      expect(e.executed).toHaveLength(2 * length)
    }), { numRuns: 16 })
  })

  it('bounds restart work by the missing suffix and verifies each edge before the next dispatch', async () => {
    await fc.assert(fc.asyncProperty(fc.integer({ min: 0, max: 4 }), fc.integer({ min: 2, max: 6 }),
      async (warm, missing) => {
        const e = await pinnedFixture(), chain = await e.open()
        const length = warm + missing
        await chain.advance({ target: length, maxTransitions: length })
        const next = continuationRequest(e.definition, chain.frontier)
        const before = e.executed.length
        const limited = e.table({ maxContinuationReplaySteps: length - 1 })
        await expect(limited.resolve(next)).rejects.toThrow('CONTINUATION_TAIL_LIMIT')
        expect(e.executed).toHaveLength(before)

        const learned: string[] = []
        const reader = e.table({ maxContinuationReplaySteps: missing, onAnswer: a => learned.push(a.outputRoot) })
        if (warm > 0) await (await e.open(reader)).advance({ target: warm, maxTransitions: warm })
        learned.length = 0
        const at = e.executed.length
        const answer = await reader.verifyRequest(next)
        expect(e.executed).toHaveLength(at + missing + 1)
        expect(e.executed.slice(at)).toEqual([...e.executed.slice(warm, length), next.inputs])
        expect(learned).toEqual([answer!.outputRoot])
        await chain.advance({ target: length + 1, maxTransitions: 1 })
        expect(answer!.continuationStepRef).toBe(chain.frontier.ref)
      }), { numRuns: 16 })
  })

  it('stops at a forged interior even when its surrounding states and requests look correct', async () => {
    await fc.assert(fc.asyncProperty(fc.integer({ min: 1, max: 5 }), async corruptAt => {
      const e = await pinnedFixture(), chain = await e.open()
      let ref = e.seedRef
      for (let i = 1; i <= 6; i++) {
        await chain.advance({ target: i, maxTransitions: 1 })
        const node = await e.cas.get(parseCasRef(chain.frontier.ref), 'public')
        const step = JSON.parse(new TextDecoder().decode(node!.bytes)) as Record<string, JsonValue>
        ref = await e.put({ ...step, predecessor: ref, ...(i === corruptAt ? { readsRef: e.fn } : {}) })
      }
      const reader = e.table({ maxContinuationReplaySteps: 6 })
      const next = continuationRequest(e.definition, { ...chain.frontier, ref })
      const before = e.executed.length
      await expect(reader.resolve(next)).rejects.toThrow('CONTINUATION_CANDIDATE_MISMATCH')
      expect(e.executed).toHaveLength(before + corruptAt)
      expect(reader.known(next)).toBeUndefined()
    }), { numRuns: 10 })
  })

  it('cannot promote an honest, forged, equivocal or cross-profile claim without independent execution', async () => {
    const e = await pinnedFixture()
    const answer = (await e.table().verifyRequest(e.request))!
    const forged = await e.put({ ...answer.output as object, stateRef: await e.put(2_000_000) })
    await fc.assert(fc.asyncProperty(
      fc.array(fc.tuple(fc.constantFrom(...profiles), fc.boolean()), { minLength: 1, maxLength: 6 }),
      fc.boolean(), fc.boolean(), async (evidence, consent, claimsOnly) => {
        const claims = evidence.map(([runtime, honest]): DerivationClaim => ({ runtime, signerHex: signer,
          outputRoot: honest ? answer.outputRoot : forged, readsRoot: answer.readsRoot, factId: 'b'.repeat(64) }))
        const table = e.table({
          policy: { mode: claimsOnly ? 'claims-only' : 'trust', trustedSigners: new Set([signer]), threshold: 1 },
          continuationRunners: consent ? { [e.fn]: e.runner } : {}, claims: () => claims,
        })
        const before = e.executed.length
        if (!consent || claimsOnly) {
          await expect(table.verifyRequest(e.request)).rejects.toThrow(
            claimsOnly ? 'CONTINUATION_EXECUTION_REQUIRED' : 'CONTINUATION_RUNNER_UNAVAILABLE')
          expect(table.known(e.request)).toBeUndefined()
          expect(e.executed).toHaveLength(before)
        } else {
          expect(await table.verifyRequest(e.request)).toMatchObject({ basis: 'executed', outputRoot: answer.outputRoot })
          expect(e.executed).toHaveLength(before + 1)
        }
        expect(table.hasClaimed).toBe(false)
      }), { numRuns: 48 })
  })

  it('never dispatches an unexecuted predecessor even with plausible re-encoded state and a matching prefix', async () => {
    const e = await pinnedFixture()
    await fc.assert(fc.asyncProperty(fc.integer({ min: 1, max: 6 }), fc.integer({ min: 7, max: 10_000 }), async (length, fake) => {
      const table = e.table(), chain = await e.open(table)
      await chain.advance({ target: length, maxTransitions: length })
      const node = await e.cas.get(chain.frontier.ref.slice(11), 'public')
      const stateRef = await e.put(fake)
      const ref = await e.put({ ...JSON.parse(new TextDecoder().decode(node!.bytes)), stateRef })
      const forged = continuationRequest(e.definition, { ...chain.frontier, stateRef, ref })
      const before = e.executed.length
      await expect(table.resolve(forged)).rejects.toThrow('CONTINUATION_PREDECESSOR_UNVERIFIED')
      expect(table.known(forged)).toBeUndefined()
      expect(e.executed).toHaveLength(before)
    }), { numRuns: 20 })
  })
})
