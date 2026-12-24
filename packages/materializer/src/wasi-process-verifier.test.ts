import { readFileSync } from 'node:fs'
import { beforeEach, expect, it, vi } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore, casRef, putBlobDag } from '@chronolog/records'
import type * as VerifierWasm from './receipt-verifier-wasm.js'

const chunk = vi.hoisted(() => ({ asked: 0, reachable: true }))
vi.mock('./receipt-verifier-wasm.js', async original => {
  const real = await original<typeof VerifierWasm>()
  return { get RECEIPT_VERIFIER_WASM() { chunk.asked++; if (!chunk.reachable) throw new TypeError('Failed to fetch dynamically imported module'); return real.RECEIPT_VERIFIER_WASM } }
})
beforeEach(() => { vi.resetModules(); chunk.asked = 0; chunk.reachable = true })

/** Runs a program that exits (`exit`), or one that calls `zk_verify` with one byte that is no receipt (`verify`). */
async function runner(): Promise<(name: 'exit' | 'verify') => Promise<unknown>> {
  const { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } = await import('./wasi-proc-v3.js')
  const { ZK_VERIFY_FUEL } = await import('./wasi-process-verifier.js')
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  return async name => {
    const bytes = new Uint8Array(readFileSync(new URL(`../../../proofs/wasi/fixtures/wat/${name}.wasm`, import.meta.url)))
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
  const run = await runner(), { installReceiptVerifierModule } = await import('./wasi-process-verifier.js')
  chunk.reachable = false
  installReceiptVerifierModule(await WebAssembly.compile(readFileSync(new URL('../assets/receipt-verifier-metered.wasm', import.meta.url))))
  expect(await run('verify')).toMatchObject({ output: { exitCode: 0 } })
}, 120_000)
