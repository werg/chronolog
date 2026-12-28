import { readFileSync } from 'node:fs'
import { beforeEach, expect, it, vi } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore, casRef, putBlobDag } from '@chronolog/records'
import { wat } from './wasi-proc-v3-test-fixture.js'
import type * as VerifierWasm from './wasm-native-checker-wasm.js'

const chunk = vi.hoisted(() => ({ asked: 0, reachable: true }))
vi.mock('./wasm-native-checker-wasm.js', async original => {
  const real = await original<typeof VerifierWasm>()
  return { get WASM_NATIVE_CHECKER_WASM() { chunk.asked++; if (!chunk.reachable) throw new TypeError('Failed to fetch dynamically imported module'); return real.WASM_NATIVE_CHECKER_WASM } }
})
beforeEach(() => { vi.resetModules(); chunk.asked = 0; chunk.reachable = true })

/** Runs a program that exits (`exit`), or one that calls `zk_verify` with what only begins like a proof (`verify`). */
async function runner(): Promise<(name: 'exit' | 'verify') => Promise<unknown>> {
  const { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } = await import('./wasi-proc-v3.js')
  const { ZK_VERIFY_FUEL } = await import('./process-proof-verifier.js')
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  return async name => {
    const bytes = name === 'exit' ? wat('(module (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32))) (memory (export "memory") 1) (func (export "_start") (call $exit (i32.const 3))))')
      : wat(`(module (import "chronolog_proc" "zk_verify" (func $holds (param i32 i32 i32 i32 i32) (result i32))) (memory (export "memory") 1) (data (i32.const 64) "wasm-native/v1")
          (func (export "_start") (drop (call $holds (i32.const 64) (i32.const 16) (i32.const 0) (i32.const 32) (i32.const 32)))))`)
    return executeWasiProcV3({
      cas, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef((await putBlobDag(cas, bytes, 'public')).hash), maxMemoryBytes: 64 * 1024 * 1024, maxFuel: ZK_VERIFY_FUEL * 2 },
      inputs: { args: ['verify'] }, context: {}, partition: 'public',
    })
  }
}

it('comes with the first zk_verify, once, and the answer is the same as with it there', async () => {
  const run = await runner()
  expect(await run('exit')).toMatchObject({ output: { exitCode: 3 } })
  expect(chunk.asked).toBe(0)
  const first = await run('verify')
  expect(first).toMatchObject({ output: { exitCode: 0 } })
  // Fuel included
  expect(await run('verify')).toEqual(first)
  expect(chunk.asked).toBe(1)
}, 120_000)

it('where it can\'t be loaded a run ends in a fault, never in an answer, and the next one asks again', async () => {
  const run = await runner()
  chunk.reachable = false
  await expect(run('verify')).rejects.toMatchObject({ name: 'HostFaultError', message: 'HOST_FAULT: the verifier of process proofs did not load' })
  expect(await run('exit')).toMatchObject({ output: { exitCode: 3 } })
  chunk.reachable = true
  expect(await run('verify')).toMatchObject({ output: { exitCode: 0 } })
}, 120_000)

it('a runtime that compiles nothing gets it as a module', async () => {
  const run = await runner(), { installProcessProofVerifier } = await import('./process-proof-verifier.js')
  chunk.reachable = false
  installProcessProofVerifier(await WebAssembly.compile(readFileSync(new URL('../assets/wasm-native-checker-metered.wasm', import.meta.url))))
  expect(await run('verify')).toMatchObject({ output: { exitCode: 0 } })
}, 120_000)

it('zk_verify tells 0 for RISC Zero and SP1 proofs without loading the verifier', async () => {
  const { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } = await import('./wasi-proc-v3.js')
  const { ZK_VERIFY_FUEL } = await import('./process-proof-verifier.js')
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  for (const magic of ['CGZ1\\00\\00\\00\\01', 'risc0-receipt-v1']) {
    const bytes = wat(`(module
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (import "chronolog_proc" "zk_verify" (func $holds (param i32 i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (data (i32.const 64) "${magic}")
      (func (export "_start")
        (call $exit (i32.add (i32.const 10) (call $holds (i32.const 64) (i32.const 16) (i32.const 0) (i32.const 32) (i32.const 32))))))`)
    const out = await executeWasiProcV3({
      cas, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef((await putBlobDag(cas, bytes, 'public')).hash), maxMemoryBytes: 64 * 1024 * 1024, maxFuel: ZK_VERIFY_FUEL * 2 },
      inputs: { args: ['verify'] }, context: {}, partition: 'public',
    })
    expect(out).toMatchObject({ output: { exitCode: 10 } })
  }
  expect(chunk.asked).toBe(0)
}, 120_000)
