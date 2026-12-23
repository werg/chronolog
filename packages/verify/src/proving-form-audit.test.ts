import { auditProvingForm, JetRegistry } from '@chronolog/kernel'
import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'

// A proving-form jet (`stark-verifier-wasm-v1`, proofs/mldsa-air) verifies proofs that the canonical
// program accepted inputs the verifier never sees, so the prover audits it (`auditProvingForm`).
// Oracle: a sampled audit passes exactly when every claimed verdict is the canonical program's, a
// failed audit quarantines the jet, and a quarantined jet is refused from then on without a run.

const jet = { jetId: 'mldsa65-batch-stark', programHash: '2'.repeat(64), profileId: 'wasm-pure' as const }
const canonical = (x: number) => x % 3 !== 0

const batch = fc.array(fc.tuple(fc.integer({ min: 0, max: 1_000 }), fc.boolean()), { minLength: 1, maxLength: 12 })

describe('proving-form audit against the canonical program', () => {
  it('passes a sampled batch iff every claim is canonical, quarantines on the first wrong claim, and refuses afterwards', async () => {
    await fc.assert(fc.asyncProperty(fc.array(batch, { minLength: 1, maxLength: 6 }), async batches => {
      const registry = new JetRegistry({ auditSampleRate: 1 })
      let quarantined = false
      for (const [i, rows] of batches.entries()) {
        // `flip` turns a canonical claim into a wrong one
        const inputs = rows.map(([x]) => x)
        const claimed = rows.map(([x, flip]) => canonical(x) !== flip)
        let runs = 0
        const ok = await auditProvingForm(registry, jet, `op-${i}`, inputs, claimed, x => (runs++, canonical(x)))
        const wrong = rows.findIndex(([, flip]) => flip)
        if (quarantined) {
          expect(ok).toBe(false)
          expect(runs).toBe(0)
        } else {
          expect(ok).toBe(wrong === -1)
          // The audit stops at the first wrong claim
          expect(runs).toBe(wrong === -1 ? rows.length : wrong + 1)
          quarantined = wrong !== -1
        }
        expect(registry.isQuarantined(jet.jetId)).toBe(quarantined)
      }
      expect(registry.divergences()).toHaveLength(quarantined ? 1 : 0)
    }), { numRuns: 200 })
  })

  it('runs nothing and trusts the proving form when the batch is not sampled', async () => {
    await fc.assert(fc.asyncProperty(batch, async rows => {
      const registry = new JetRegistry({ auditSampleRate: 0 })
      let runs = 0
      const ok = await auditProvingForm(registry, jet, 'op', rows.map(([x]) => x), rows.map(([, b]) => b), x => (runs++, canonical(x)))
      expect([ok, runs, registry.isQuarantined(jet.jetId)]).toEqual([true, 0, false])
    }), { numRuns: 50 })
  })
})
