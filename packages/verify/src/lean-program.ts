import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { casRef, putBlobDag, putTreeDag, type CasPartition, type ContentAddressedStore } from '@chronolog/records'

/** SHA-256 of `packages/verify/wasm/lean-program.wasm`, built from `specs/lean/program`. */
export const LEAN_PROGRAM_WASM_SHA256 = '837b5f98d320df9bffc10a2328a38303bac0a21a1198ae6f1fb35c109ae1f106'

/** The program that takes a Lean program with its proof and gives the checked program (Node.js). */
export async function loadLeanProgramBytes(): Promise<Uint8Array> {
  const [{ readFile }, { fileURLToPath }] = await Promise.all([import('node:fs/promises'), import('node:url')])
  const bytes = new Uint8Array(await readFile(fileURLToPath(new URL('../wasm/lean-program.wasm', import.meta.url))))
  const digest = bytesToHex(sha256Sync(bytes))
  if (digest !== LEAN_PROGRAM_WASM_SHA256) throw new Error(`LEAN_PROGRAM_DIGEST_MISMATCH:expected=${LEAN_PROGRAM_WASM_SHA256}:got=${digest}`)
  return bytes
}

/**
 * What is asked of a release, as one reference: this checker with a spec that `lean-program spec` made. A reducer gives it to `derive` with
 * `{ args: ['lean-program', 'check', '/pkg/spec/spec.json'], env: {}, stdinRef: <the export, gzip> }`. Exit code 0 says that the proof holds, and
 * standard output is then the checked program.
 */
export async function putLeanSpec(cas: ContentAddressedStore, checker: Uint8Array, spec: Uint8Array, partition: CasPartition = 'public'): Promise<string> {
  const program = await putBlobDag(cas, checker, partition), pins = await putTreeDag(cas, { 'spec.json': spec }, partition)
  return await putWasiProcV3Descriptor(cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(program.hash), packages: { spec: pins.ref },
    maxMemoryBytes: 512 * 2 ** 20, maxFuel: 100_000_000_000,
  })
}
