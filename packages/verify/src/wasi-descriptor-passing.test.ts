/** Descriptors that processes hand each other over a Unix socket (`SCM_RIGHTS`): with which bytes they come, and what stays open meanwhile. */
import { expect, it } from 'vitest'
import { executeWasiProcV3, putWasmContinuationProgram, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { DESCRIPTOR_PASSING, DESCRIPTOR_PASSING_MEMORY as MEMORY } from '../../materializer/src/wasi-descriptor-passing-fixture.js'
import { compileWasmContinuation } from '../../materializer/src/wasm-continuation-compiler.js'

/** Its exit code, the same with the same fuel in one go and saved between short steps; and that of a one-shot run. */
async function run(wasm: Uint8Array, quantum: number): Promise<number> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const common = { profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: MEMORY, maxFuel: 20_000_000 }
  const once = casRef(await cas.put(wasm, [], 'public'))
  const { output } = await executeWasiProcV3({ cas, partition: 'public', context: {}, inputs: {},
    descriptor: { format: 'chronolog-wasi-process-descriptor/v4', ...common, program: once, processes: 'posix-processes-v1' } })
  const stoppable = await putWasmContinuationProgram(cas, await compileWasmContinuation(wasm, { maxMemoryBytes: MEMORY, stackMemoryBytes: 65_536, allowWasi: true }), 'public')
  const inSteps = async (quantumFuel: number) => {
    let checkpointRoot: string | null = null, fuel = 0
    for (let steps = 1; steps < 4_096; steps++) {
      const { output } = await executeWasiProcV3({ cas, partition: 'public', context: {}, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, ...common, program: stoppable },
        inputs: { quantum: { entry: '_start', quantumFuel, checkpointRoot } } })
      const step = output as { status: string; exitCode?: number; checkpointRoot: string; quantumFuelUsed: number }
      fuel += step.quantumFuelUsed
      if (step.status === 'exited') return { exitCode: step.exitCode, fuel, steps }
      expect(step).toMatchObject({ status: 'suspended' })
      checkpointRoot = step.checkpointRoot
    }
    throw new Error('the job did not end')
  }
  const whole = await inSteps(10_000_000), cut = await inSteps(quantum)
  expect({ exitCode: whole.exitCode, steps: whole.steps }).toEqual({ exitCode: (output as { exitCode?: number }).exitCode, steps: 1 })
  expect({ ...cut, steps: 0 }).toEqual({ ...whole, steps: 0 })
  expect(cut.steps).toBeGreaterThan(20)
  return whole.exitCode!
}

for (const { name, quantum, program } of DESCRIPTOR_PASSING) it(name, async () => { expect(await run(program(), quantum)).toBe(0) }, 60_000)
