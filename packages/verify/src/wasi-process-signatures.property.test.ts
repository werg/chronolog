import * as fc from 'fast-check'
import { expect, it } from 'vitest'
import { DerivationTable, WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE, putWasiProcessDescriptor } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, casRef, putBlobDag } from '@chronolog/records'
import { buildWasiImportCallWasm } from '../../materializer/src/wasi-process-test-fixture.js'

it('records a stable WASI module refusal for well-formed imports with non-i32 results', async () => {
  const sandbox = { invoke: async (): Promise<never> => { throw new Error('Unexpected machine dispatch') } }
  await fc.assert(fc.asyncProperty(fc.constantFrom(0x7e, 0x7d, 0x7c), fc.constantFrom('args_sizes_get', 'commit'),
    fc.integer({ min: 0, max: 1024 }), async (resultType, name, address) => {
      const bytes = buildWasiImportCallWasm(name, [0, address],
        name === 'commit' ? { module: 'chronolog_pages' } : {})
      // First type in this fixture is (i32, i32) -> i32. The guest drops the result.
      expect(bytes[16]).toBe(0x7f)
      bytes[16] = resultType
      expect(WebAssembly.validate(bytes.slice())).toBe(true)
      const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
      const program = casRef((await putBlobDag(cas, bytes, 'public')).hash)
      const fn = await putWasiProcessDescriptor(cas, { format: WASI_PROCESS_DESCRIPTOR_FORMAT,
        profile: WASI_PROCESS_PROFILE, program, maxMemoryBytes: 1_048_576, maxFuel: 10_000 })
      const request = { fn, context: null, inputs: { inputs: {}, params: {
        args: [], env: {}, intentId: 'signature', authorTimestampMs: 1, pageRoots: [],
      } } }
      const execute = (target: ContentAddressedStore) => new DerivationTable({
        cas: target, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' },
      }).verifyRequest(request)
      const answer = await execute(cas)
      expect(answer?.output).toEqual({ rejected: 'wasi:module_rejected' })
      expect((await execute(new ContentAddressedStore({ store })))?.outputRoot).toBe(answer!.outputRoot)
    }), { numRuns: 12 })
})
