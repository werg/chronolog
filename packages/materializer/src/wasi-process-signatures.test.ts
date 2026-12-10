import { describe, expect, it, vi } from 'vitest'
import { compileInstrumentedWasiModule, compileWasiProcessModule, runWasiProcess } from './wasi-cas-runner.js'
import { buildWasiImportCallWasm, section, str } from './wasi-process-test-fixture.js'

const I = 0x7f, L = 0x7e
const preview = 'wasi_snapshot_preview1', pages = 'chronolog_pages'
const raw = { sovereign: false, metering: 'none' as const }

// Import type 1 is intentionally unused. Admission must check it even without a call.
function importing(namespace: string, name: string, args: number[], results: number[]): Uint8Array<ArrayBuffer> {
  return Uint8Array.from([
    0, 97, 115, 109, 1, 0, 0, 0,
    ...section(1, [2, 0x60, 0, 0, 0x60, args.length, ...args, results.length, ...results]),
    ...section(0, str('custom')),
    ...section(2, [1, ...str(namespace), ...str(name), 0, 1]),
    ...section(3, [1, 0]), ...section(5, [1, 1, 1, 1]),
    ...section(7, [2, ...str('memory'), 2, 0, ...str('_start'), 0, 1]),
    ...section(10, [1, 2, 0, 0x0b]),
  ])
}

describe('WASI v2 process import signatures', () => {
  it('refuses mismatched arguments, results and arity before either compiler path links a module', async () => {
    const compile = vi.spyOn(WebAssembly, 'compile')
    try {
      for (const bytes of [
        importing(preview, 'args_sizes_get', [I, I], [L]),
        importing(preview, 'args_get', [I, I], []),
        importing(preview, 'proc_exit', [I], [I]),
        importing(preview, 'fd_sync', [], [I]),
        importing(preview, 'clock_time_get', [I, I, I], [I]),
        importing(preview, 'fd_advise', [I, L, I, I], [I]),
        importing(pages, 'open', [I, I], [I, I]),
        importing(pages, 'write', [I, 0x7d, I, I], [I]),
        importing(pages, 'commit', [I], [I]),
      ]) {
        expect(WebAssembly.validate(bytes)).toBe(true)
        for (const options of [{}, raw]) {
          await expect(compileWasiProcessModule(bytes, options)).rejects.toMatchObject({ rejection: 'wasi:module_rejected' })
        }
      }
      expect(compile).not.toHaveBeenCalled()
    } finally { compile.mockRestore() }
  })

  it('preserves v1 compilation and accepts the Preview 1 and pages ABI in both v2 modes', async () => {
    await compileInstrumentedWasiModule(importing(preview, 'args_sizes_get', [I, I], [L]), { maxMemoryBytes: 65_536 })
    for (const bytes of [
      importing(preview, 'proc_exit', [I], []),
      importing(preview, 'fd_advise', [I, L, L, I], [I]),
      importing(preview, 'fd_readdir', [I, I, I, L, I], [I]),
      importing(preview, 'path_open', [I, I, I, I, I, L, L, I, I], [I]),
      importing(pages, 'commit', [I, I], [I]),
      importing(pages, 'read', [I, I, I, I], [I]),
    ]) {
      for (const options of [{}, raw]) {
        const precompiledModule = await compileWasiProcessModule(bytes, options)
        expect((await runWasiProcess({ ...options, precompiledModule, intentId: 'valid', authorTimestampMs: 1 })).exitCode).toBe(0)
      }
    }
  })

  it('leaves a genuine host TypeError interruptible', async () => {
    const fault = new TypeError('host unavailable')
    const instantiate = vi.spyOn(WebAssembly, 'instantiate').mockRejectedValueOnce(fault)
    try {
      await expect(runWasiProcess({ wasmBytes: buildWasiImportCallWasm('args_sizes_get', [0, 4]),
        intentId: 'valid', authorTimestampMs: 1 })).rejects.toBe(fault)
    } finally { instantiate.mockRestore() }
  })
})
