import { expect, it } from 'vitest'
import * as fc from 'fast-check'
import { compileWasiProcessModule } from '@chronolog/materializer'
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
        ...section(1, [...leb(padding + 2), ...valid, ...Array.from({ length: padding }, () => [0x60, 0, 0]).flat(), ...other]),
        ...section(2, [2, ...name, 0, ...name, ...leb(padding + 1)]),
      ])
      expect(WebAssembly.validate(module)).toBe(true)
      for (const metering of ['bytecode', 'cooperative', 'none'] as const) {
        const compiled = compileWasiProcessModule(module, { metering, sovereign: false })
        if (JSON.stringify(other) === JSON.stringify(valid)) await expect(compiled).resolves.toBeInstanceOf(WebAssembly.Module)
        else await expect(compiled).rejects.toMatchObject({ rejection: 'wasi:module_rejected' })
      }
    }), { numRuns: 32, examples: [[128, [0x7f, 0x7f], [0x7f]], [129, [0x7f, 0x7f], [0x7e]]] })
})
