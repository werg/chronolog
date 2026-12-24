// A resident program that loaded libraries stays loaded between two steps, as one without them does:
// every step answers, and leaves the checkpoint, that a device answers and leaves which starts from the store.
import { readFileSync } from 'node:fs'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, putTreeDag } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import { afterEach, beforeEach, expect, it } from 'vitest'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { clearWarmContinuationInstances, freeWarmContinuations, onWarmContinuations, runContinuationParts, setWarmContinuationBytes, setWarmContinuationIdle, warmContinuationInstances } from './wasm-continuation-prototype.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { wat } from './wasi-proc-v3-test-fixture.js'

const fixture = (name: string) => new Uint8Array(readFileSync(new URL(`./fixtures/dynamic-linking/${name}`, import.meta.url)))
const LIBS = ['liba.so', 'libb.so', 'libthrow.so', 'libloader.so']
/** What each step gives the program: it loads libraries, waits inside one, calls back, throws through one, and loads from one. */
const INPUTS = ['a', 'b', 'X', 'at', 's', 'l', 'X', 'm', 'atb', 'Xa', 'q']
interface Output { readonly status: string; readonly stdout: string; readonly checkpointRoot?: string }

const reset = () => { clearWarmContinuationInstances(); clearPureWasiProcV3Memo(); resetPerfCounters() }
beforeEach(reset)
afterEach(reset)

async function program(resident: boolean, partition: 'public' | 'private') {
  const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
  const limits = { maxMemoryBytes: 4 << 20, stackMemoryBytes: 64 << 10 }
  const main = await compileWasmContinuation(fixture('main.wasm'), { ...limits, allowWasi: true, residency: resident, polls: 'io+fuel' })
  const descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 20_000_000,
    program: await putWasmContinuationProgram(cas, main, partition),
    packages: { lib: (await putTreeDag(cas, Object.fromEntries(LIBS.map(name => [name, fixture(name)])), partition)).ref },
  }
  const step = async (quantum: Record<string, JsonValue>) => {
    clearPureWasiProcV3Memo()
    const { output, reads } = await executeWasiProcV3({ cas, descriptor, partition, context: {},
      inputs: { quantum: { entry: '_start', tty: { raw: true }, env: { LD_LIBRARY_PATH: '/pkg/lib' }, ...quantum } } })
    return { output: output as unknown as Output, reads }
  }
  /** Every step of the program, `before` each of them */
  return async (before: (step: number) => void) => {
    const steps = [await step({})]
    for (const [i, data] of INPUTS.entries()) {
      before(i)
      steps.push(await step({ checkpointRoot: steps.at(-1)!.output.checkpointRoot!, deliveries: [{ kind: 'stdin', data }] }))
    }
    return steps
  }
}
const counted = () => ({ hits: perfCounters()['wasm-continuation.warm-instance-hit'] ?? 0, misses: perfCounters()['wasm-continuation.warm-instance-miss'] ?? 0 })

for (const partition of ['public', 'private'] as const) {
  for (const resident of [true, false]) {
    it(`a ${partition} program with libraries, ${resident ? 'filled on demand' : 'loaded whole'}, stays loaded, and each step is that of one started from the store`, async () => {
      const all = await program(resident, partition)
      const warm = await all(() => {})
      expect(counted()).toEqual({ hits: INPUTS.length, misses: 0 })
      const { stdout } = warm.at(-1)!.output
      for (const said of [/a: liba count=1007/u, /b_entry=\d+ same=1/u, /main caught 10\ncatcher=/u, /again=1 close=0/u, /loader_entry=\d+ same=1/u, /dlopen missing.so: /u]) expect(stdout).toMatch(said)
      expect(warm.at(-1)!.output.status).toBe('exited')

      reset()
      const cold = await all(clearWarmContinuationInstances)
      // A step that goes on from noted ones makes them again: the first of those starts from the store, the others go on in its instance
      expect(counted().misses).toBe(INPUTS.length)
      expect(counted().hits).toBe(perfCounters()['wasi-proc-v3.step-repeated'] ?? 0)
      expect(cold).toEqual(warm)

      // Lost once in between: loaded from the store, then kept again
      reset()
      expect(await all(i => { if (i === 3) clearWarmContinuationInstances() })).toEqual(warm)
      expect(counted()).toEqual({ hits: INPUTS.length - 1, misses: 1 })
    })
  }
}

it('keeps no more memory than its bound: a large program without its snapshot, one of two that are too much, and none beside a run that needs it all', async () => {
  const MB = 1 << 20
  setWarmContinuationBytes(160 * MB)
  const told: number[] = []
  onWarmContinuations(kept => { expect(kept.bytes).toBe(warmContinuationInstances().bytes); told.push(kept.checkpoints.length) })
  try {
  const large = async (mb: number) => {
    const program = await compileWasmContinuation(wat(`(module (memory (export "memory") ${mb * 16}) (func (export "_start") (loop $l (br $l))))`),
      { maxMemoryBytes: 200 * MB, stackMemoryBytes: 64 << 10, allowWasi: true, residency: true, polls: 'io+fuel' })
    return async (key: string) => {
      const result = await runContinuationParts(program, { entry: '_start', args: [], fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 1_000, borrowMemory: true })
      if (result.status !== 'suspended') throw new Error(result.status)
      const during = warmContinuationInstances()
      result.parkWarmInstance!(key, result.memory.slice())
      return during
    }
  }
  const small = await large(20), big = await large(100), huge = await large(180)
  await small('a')
  expect(warmContinuationInstances()).toEqual({ count: 1, bytes: 40 * MB })
  expect(await big('b')).toEqual({ count: 1, bytes: 40 * MB })
  expect(warmContinuationInstances()).toEqual({ count: 2, bytes: 140 * MB })
  // Beside another of 100 MB only what fits
  expect(await big('c')).toEqual({ count: 0, bytes: 0 })
  expect(warmContinuationInstances()).toEqual({ count: 1, bytes: 100 * MB })
  expect(await huge('d')).toEqual({ count: 0, bytes: 0 })
  expect(warmContinuationInstances()).toEqual({ count: 0, bytes: 0 })
  expect(told).toEqual([1, 2, 1, 0])

  // The oldest goes first when less may be kept, and each when nobody has used it for as long as it may be kept
  await small('e')
  await small('f')
  freeWarmContinuations(50 * MB)
  expect(warmContinuationInstances()).toEqual({ count: 1, bytes: 40 * MB })
  setWarmContinuationIdle(60_000)
  expect(warmContinuationInstances().count).toBe(1)
  setWarmContinuationIdle(0)
  expect(warmContinuationInstances().count).toBe(0)
  } finally {
    onWarmContinuations(undefined)
    setWarmContinuationBytes(undefined)
    setWarmContinuationIdle(900_000)
  }
})
