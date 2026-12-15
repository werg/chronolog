import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { DerivationTable } from './derivation-table.js'
import { WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE, putWasiProcessDescriptor } from './wasi-process-derivation.js'
import { buildInvocationWasiProcWasm } from './wasi-process-test-fixture.js'

export const sandbox = { invoke: async (): Promise<never> => { throw new Error('WASI must use the standard runner, not a machine host') } }
export const params = { args: ['echo'], env: { LANG: 'C' }, intentId: 'invocation-1', authorTimestampMs: 42, pageRoots: [] }

export async function setup(wasm = buildInvocationWasiProcWasm(7), maxFuel = 1_000_000, maxMemoryBytes = 1024 * 1024) {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const program = await putBlobDag(cas, wasm, 'public')
  const fn = await putWasiProcessDescriptor(cas, {
    format: WASI_PROCESS_DESCRIPTOR_FORMAT, profile: WASI_PROCESS_PROFILE, program: `cas:sha256-${program.hash}`,
    maxMemoryBytes, maxFuel,
  })
  const stdin = await putBlobDag(cas, utf8('native reducer input'), 'public')
  const request = { fn, inputs: { inputs: { stdin: `cas:sha256-${stdin.hash}` }, params }, context: { version: 1 } }
  const table = new DerivationTable({ cas, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' } })
  return { store, cas, fn, request, table }
}
