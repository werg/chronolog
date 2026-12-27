import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { casRef, putBlobDag, putTreeDag, type CasPartition, type ContentAddressedStore } from '@chronolog/records'

/** SHA-256 of `packages/verify/wasm/lean-program.wasm`, built from `specs/lean/program`. */
export const LEAN_PROGRAM_WASM_SHA256 = '4edc8ab16d08f7583b499825ffd5018f77cd298ca6590ac96a632ae2f506025e'

/** SHA-256 of `packages/verify/wasm/lean-second.wasm`, built from `specs/lean/second`. */
export const LEAN_SECOND_WASM_SHA256 = 'a0b994132b14d2159a0fda418de4765e7d9a534110c335049c66b23fd90857a7'

async function load(name: string, pinned: string): Promise<Uint8Array> {
  const [{ readFile }, { fileURLToPath }] = await Promise.all([import('node:fs/promises'), import('node:url')])
  const bytes = new Uint8Array(await readFile(fileURLToPath(new URL(`../wasm/${name}.wasm`, import.meta.url))))
  const digest = bytesToHex(sha256Sync(bytes))
  if (digest !== pinned) throw new Error(`LEAN_PROGRAM_DIGEST_MISMATCH:expected=${pinned}:got=${digest}`)
  return bytes
}
/** The program that takes a Lean program with its proof and gives the checked program (Node.js). */
export const loadLeanProgramBytes = (): Promise<Uint8Array> => load('lean-program', LEAN_PROGRAM_WASM_SHA256)
/** The program that has another kernel look at the proofs of such a release, for whoever doesn't want to go by one (Node.js). */
export const loadLeanSecondBytes = (): Promise<Uint8Array> => load('lean-second', LEAN_SECOND_WASM_SHA256)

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
