/** FIFOs (`path_mkfifo`): in a one-shot run, and in a job, in one go and saved between short steps. */
import { readFile } from 'node:fs/promises'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it } from 'vitest'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'

const MEMORY = 1 << 20
/** What `proofs/system/fixtures/posix-v1/fifos.wat` prints, a line for each part: the errnos and numbers that Linux gives, with a umask of 022. */
const FIFOS = [
  '00 20 44 28 00 00 00 06 36 00 00 00 00 06 00 ',
  '60 00 00 00 00 00 00 00 00 06 00 00 00 01 00 00 03 00 00 00 06 00 00 00 00 01 01 00 00 00 02 64 ',
  '00 00 00 05 00 00 07 00 00 00 05 00 00 07 ',
  '00 04 00 00 00 00 04 00 ',
  '00 06 00 10 00 60 00 00 00 00 05 ',
  '00 00 00 00 60 00 00 01 00 00 00 00 00 04 00 00 00 06 36 ',
  '',
]

it('opens FIFOs as Linux does, also in a job that is saved while they are open', async () => {
  const wasm = new Uint8Array(await readFile(new URL('../../../proofs/system/fixtures/posix-v1/fifos.wasm', import.meta.url)))
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), common = { profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: MEMORY, maxFuel: 50_000_000 }
  const { output } = await executeWasiProcV3({ cas, partition: 'public', context: {}, inputs: {},
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, ...common, processes: WASI_PROC_V3_PROCESSES_V1, program: casRef(await cas.put(wasm, [], 'public')) } })
  const lines = (stdout: unknown) => (stdout as string).split('\n')
  expect(output).toMatchObject({ exitCode: 0 })
  expect(lines((output as { stdout: string }).stdout)).toEqual(FIFOS)
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(wasm, { maxMemoryBytes: MEMORY, stackMemoryBytes: 65_536, allowWasi: true }), 'public')
  const inSteps = async (quantumFuel: number) => {
    let checkpointRoot: string | null = null, fuel = 0
    for (let steps = 1; steps < 4_096; steps++) {
      const step = (await executeWasiProcV3({ cas, partition: 'public', context: {}, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, ...common, program },
        inputs: { quantum: { entry: '_start', quantumFuel, checkpointRoot } } })).output as { status: string; exitCode?: number; stdout: string; checkpointRoot: string; quantumFuelUsed: number }
      fuel += step.quantumFuelUsed
      if (step.status === 'exited') return { exitCode: step.exitCode, stdout: lines(step.stdout), fuel, steps }
      expect(step).toMatchObject({ status: 'suspended' })
      checkpointRoot = step.checkpointRoot
    }
    throw new Error('the job did not end')
  }
  const whole = await inSteps(10_000_000)
  expect(whole).toMatchObject({ exitCode: 0, stdout: FIFOS, steps: 1 })
  const cut = await inSteps(200)
  expect({ ...cut, steps: 1 }).toEqual(whole)
  expect(cut.steps).toBeGreaterThan(20)
}, 60_000)
