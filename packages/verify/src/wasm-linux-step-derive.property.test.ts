import fc from 'fast-check'
import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import {
  DerivationTable, evaluateDerivation, putWasmLinuxStepDescriptor, WASM_LINUX_STEP_DESCRIPTOR_FORMAT,
  WASM_LINUX_STEP_PROFILE, type DerivationRunner,
} from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, casRef, parseCasRef } from '@chronolog/records'

it('replays transferred step invocations exactly and never extends a local registration to different limits', async () => {
  await fc.assert(fc.asyncProperty(
    fc.uint8Array({ minLength: 1, maxLength: 128 }), fc.integer({ min: 1, max: 999_999_999 }),
    async (bytes, maxFuel) => {
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const program = casRef(await cas.put(utf8('step'), [], 'public'))
      const state = casRef(await cas.put(bytes, [], 'public'))
      const d = { format: WASM_LINUX_STEP_DESCRIPTOR_FORMAT, profile: WASM_LINUX_STEP_PROFILE, program,
        maxMemoryBytes: 65_536, maxFuel } as const
      const fn = await putWasmLinuxStepDescriptor(cas, d)
      const changed = await putWasmLinuxStepDescriptor(cas, { ...d, maxFuel: maxFuel + 1 })
      const run: DerivationRunner = async (drv, inputs, store, partition) => {
        expect(drv.fn).toBe(fn)
        expect(drv.limits.maxFuel).toBe(maxFuel)
        const held = await store.get(parseCasRef(inputs.state!), partition)
        return casRef(await store.put(held!.bytes.map(byte => byte ^ 255), [], partition))
      }
      const table = new DerivationTable({
        cas, allowed: new Set([fn, changed]), policy: { mode: 'execute' },
        linuxStepRunners: { [fn]: run, '*': run },
        sandbox: { invoke: async (): Promise<never> => { throw new Error('unexpected guest host') } },
      })
      const request = { fn, inputs: { state }, context: null }
      const answer = await table.verifyRequest(request)
      const out = answer!.output as { derivationRef: string; resultRef: string }
      const copy = new ContentAddressedStore({ store: new MemoryBytesStore() })
      await copy.putManyVerified(await cas.collectSubgraph([parseCasRef(out.derivationRef)], { allowedPartition: 'public' }))
      const result = await evaluateDerivation({
        cas: copy, drvRefOrHash: out.derivationRef, runners: { [d.profile]: { [fn]: run } },
      })
      expect(result.outputRef).toBe(out.resultRef)
      await expect(table.verifyRequest({ ...request, fn: changed })).rejects.toThrow('DERIVE_RUNTIME_UNAVAILABLE')
    },
  ), { numRuns: 24 })
})
