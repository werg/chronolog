import { putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { casRef, putBlobDag, putTreeDag, type CasPartition, type ContentAddressedStore } from '@chronolog/records'

export * from './lean-checkers.js'

/**
 * What is asked of a release, as one reference: this checker with a spec that `lean-program spec` made. A reducer gives it to `derive` with
 * `{ args: ['lean-program', 'check', '/pkg/spec/spec.json'], env: {}, stdinRef: <the export, gzip> }`. Exit code 0 says that the proof holds, and
 * standard output is then the checked program. With `lean-second` as the checker and `{ args: ['lean-second', '/pkg/spec/spec.json'], … }` it says of the same export whether
 * con-ron takes its proofs too. That one says nothing of names, pins or the statement, so it is asked beside `lean-program` and never alone.
 */
export async function putLeanSpec(cas: ContentAddressedStore, checker: Uint8Array, spec: Uint8Array, partition: CasPartition = 'public'): Promise<string> {
  const program = await putBlobDag(cas, checker, partition), pins = await putTreeDag(cas, { 'spec.json': spec }, partition)
  return await putWasiProcV3Descriptor(cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(program.hash), packages: { spec: pins.ref },
    maxMemoryBytes: 512 * 2 ** 20, maxFuel: 100_000_000_000,
  })
}
