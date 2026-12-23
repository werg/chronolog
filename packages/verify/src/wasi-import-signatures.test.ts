import { expect, it } from 'vitest'
import * as fc from 'fast-check'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { leb, section, str } from '../../materializer/src/wasi-process-test-fixture.js'

it('checks every occurrence of an import against its own type index, even when never called', async () => {
  const numericTypes = fc.array(fc.constantFrom(0x7f, 0x7e, 0x7d, 0x7c), { maxLength: 3 })
  await fc.assert(fc.asyncProperty(fc.integer({ min: 0, max: 140 }), numericTypes, numericTypes,
    async (padding, params, results) => {
      const valid = [0x60, 2, 0x7f, 0x7f, 1, 0x7f]
      const other = [0x60, params.length, ...params, results.length, ...results]
      const name = [...str('wasi_snapshot_preview1'), ...str('args_get'), 0]
      const module = Uint8Array.from([
        0, 97, 115, 109, 1, 0, 0, 0,
        ...section(1, [...leb(padding + 3), ...valid, ...Array.from({ length: padding }, () => [0x60, 0, 0]).flat(), ...other, 0x60, 0, 0]),
        ...section(2, [2, ...name, 0, ...name, ...leb(padding + 1)]),
        ...section(3, [1, ...leb(padding + 2)]), ...section(5, [1, 1, 1, 1]),
        ...section(7, [2, ...str('memory'), 2, 0, ...str('_start'), 0, 2]), ...section(10, [1, 2, 0, 0x0b]),
      ])
      expect(WebAssembly.validate(module)).toBe(true)
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const { output } = await executeWasiProcV3({ cas, partition: 'public', inputs: {}, context: null, descriptor: {
        format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef((await putBlobDag(cas, module, 'public')).hash), maxMemoryBytes: 1 << 20, maxFuel: 100_000,
      } })
      if (JSON.stringify(other) === JSON.stringify(valid)) expect(output).toMatchObject({ exitCode: 0 })
      else expect(output).toEqual({ rejected: 'wasi:module_rejected' })
    }), { numRuns: 32, examples: [[128, [0x7f, 0x7f], [0x7f]], [129, [0x7f, 0x7f], [0x7e]]] })
})
