import * as fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import {
  DerivationTable, MACHINE_BUILTIN_ID, MACHINE_DESCRIPTOR_FORMAT, MACHINE_PROFILE, putMachineDescriptor,
  type DerivationClaim, type ReducerInvocationInput, type ReducerInvocationResult,
} from '@chronolog/materializer'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'

/**
 * Layer 3: who a replica believes about a derivation never changes what it folds while the claims
 * it trusts are honest. The run here: output `a * 10 + b` from inputs `a` and the context's `b`,
 * reading `b`. Claims come from four signers, each about a run against some context (its read
 * set), honest or not; replicas trust a random subset with a random threshold.
 */

const SIGNERS = ['1', '2', '3', '4'].map(c => c.repeat(64))
const run = (a: number, b: number) => ({ output: { v: a * 10 + b }, reads: { b } })

/** A descriptor host without a VM: `derive` runs the function above; `valid` checks the read set. */
function fakeSandbox() {
  const counts = { runs: 0 }
  return {
    counts,
    invoke(input: ReducerInvocationInput): Promise<ReducerInvocationResult> {
      const p = input.payload as { inputs: { a: number }; context: { b: number }; reads?: { b: number } }
      if (input.method === 'derive') {
        counts.runs++
        return Promise.resolve({ ok: true, value: run(p.inputs.a, p.context.b) } as unknown as ReducerInvocationResult)
      }
      const ctx = input.state as { b: number }
      return Promise.resolve({ ok: true, value: (p.reads?.b ?? -1) === ctx.b } as unknown as ReducerInvocationResult)
    },
  }
}

const claimArb = fc.record({ signer: fc.integer({ min: 0, max: 3 }), sawB: fc.integer({ min: 0, max: 2 }), honest: fc.boolean(), lie: fc.integer({ min: 1, max: 5 }) })

describe('Layer 3 — chronolog:derive claim selection', () => {
  it('folds what execution folds whenever every trusted claim is honest, whatever the policy', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const ref = async (v: JsonValue) => `cas:sha256-${await cas.put(utf8(canonicalJson(v)), [], 'public')}`
    const fn = await putMachineDescriptor(cas, {
      format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE, emulator: await ref('emulator'), builtin: MACHINE_BUILTIN_ID,
      host: { module: await ref('host'), imports: {} }, maxRamBytes: 65536, maxFuel: 1000,
    })
    await fc.assert(fc.asyncProperty(
      fc.integer({ min: 0, max: 9 }), fc.integer({ min: 0, max: 2 }),
      fc.array(claimArb, { maxLength: 8 }),
      fc.subarray([0, 1, 2, 3]), fc.integer({ min: 1, max: 3 }),
      async (a, b, raw, trustedIdx, threshold) => {
        const trusted = new Set(trustedIdx.map(i => SIGNERS[i]!))
        const claims: DerivationClaim[] = []
        for (const c of raw) {
          const honestRun = run(a, c.sawB)
          const output = c.honest ? honestRun.output : { v: honestRun.output.v + c.lie }
          claims.push({ runtime: MACHINE_PROFILE, signerHex: SIGNERS[c.signer]!, outputRoot: await ref(output), readsRoot: await ref(honestRun.reads), factId: 'f'.repeat(64) })
        }
        const request = { fn, inputs: { a }, context: { b } }
        const answer = async (policy: ConstructorParameters<typeof DerivationTable>[0]['policy']) => {
          const sb = fakeSandbox()
          const t = new DerivationTable({ cas, sandbox: sb, allowed: new Set([fn]), policy, claims: () => claims })
          await t.resolve(request)
          const known = t.known(request)!
          return { known, runs: sb.counts.runs }
        }
        const executed = await answer({ mode: 'execute' })
        const trusting = await answer({ mode: 'trust', trustedSigners: trusted, threshold })
        expect(executed.known.output).toEqual(run(a, b).output)

        const trustedHonest = raw.every(c => !trusted.has(SIGNERS[c.signer]!) || c.honest)
        if (trustedHonest) expect(trusting.known.output).toEqual(executed.known.output)

        if (trusting.known.basis === 'claimed') {
          // Taken only from enough trusted signers, about a run valid for this context
          expect(trusting.runs).toBe(0)
          expect(trusting.known.claimers.length).toBeGreaterThanOrEqual(threshold)
          for (const s of trusting.known.claimers) expect(trusted.has(s)).toBe(true)
          expect(trusting.known.readsRoot).toBe(await ref({ b }))
          // Never a choice between outputs: no other output reached the threshold for this run
          const support = new Map<string, Set<string>>()
          const outputsBy = new Map<string, Set<string>>()
          for (const c of claims) {
            if (!trusted.has(c.signerHex) || c.readsRoot !== trusting.known.readsRoot) continue
            let outs = outputsBy.get(c.signerHex)
            if (outs === undefined) outputsBy.set(c.signerHex, outs = new Set<string>())
            outs.add(c.outputRoot)
          }
          for (const [signer, outs] of outputsBy) {
            if (outs.size !== 1) continue
            const o = [...outs][0]!
            let s = support.get(o)
            if (s === undefined) support.set(o, s = new Set<string>())
            s.add(signer)
          }
          const qualifying = [...support.entries()].filter(([, s]) => s.size >= threshold).map(([o]) => o)
          expect(qualifying).toEqual([trusting.known.outputRoot])
        } else {
          expect(trusting.runs).toBe(1)
          expect(trusting.known.output).toEqual(executed.known.output)
        }
      },
    ), { numRuns: 300 })
  })
})
