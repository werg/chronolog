import { readFileSync } from 'node:fs'
import { expect, it } from 'vitest'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

// `pread` and `pwrite` of eight bytes at 4 of /dev/null, /dev/zero, /dev/full, /dev/urandom, /tmp, a pipe, the input and a descriptor that is none, as errno and count.
const PROGRAM = readFileSync(new URL('../../../proofs/system/fixtures/wat/positions.wasm', import.meta.url))
const LINUX = `00:0 00:8\n00:8 00:8\n00:8 51:0\n00:8 00:8\n31:0 08:0\n70:0 70:0\n70:0 70:0\n08:0 08:0\n`

it('reads and writes at a position as Linux does, in a run', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), partition = 'public'
  const program = casRef((await putBlobDag(cas, PROGRAM, partition)).hash)
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, processes: WASI_PROC_V3_PROCESSES_V1, program, maxMemoryBytes: 1 << 18, maxFuel: 1_000_000 }
  expect((await executeWasiProcV3({ cas, descriptor, partition, inputs: {}, context: { drive: null } })).output).toMatchObject({ exitCode: 0, stdout: LINUX })
})

it('and in a job', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), partition = 'public', maxMemoryBytes = 1 << 18
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(PROGRAM, { allowWasi: true, maxMemoryBytes, stackMemoryBytes: 64 * 1024 }), partition)
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes, maxFuel: 1_000_000, program }
  expect((await executeWasiProcV3({ cas, descriptor, partition, context: {}, inputs: { quantum: { entry: '_start', quantumFuel: 500_000 } } })).output).toMatchObject({ status: 'exited', exitCode: 0, stdout: LINUX })
})
