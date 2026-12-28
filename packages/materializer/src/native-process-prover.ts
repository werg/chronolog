/**
 * The Wasm-native prover as a program of this machine (proofs/wasm-native/native, `chronolog-wasm-native-prover`), for Node: the proof of any recorded run, with its files, its libraries and the programs
 * that it starts, where `proveWasmNative` of a session takes only arguments, input and the two outputs (docs/WASM_NATIVE_PROOFS.md). Nobody has to trust it: each device checks what it makes.
 *
 * ```ts
 * const recorded = await runWasiProcessForProof({ cas, ... })
 * const { proof, modules } = await proveWasmNativeWith(prover, recorded, cas, { workDir })
 * const certificate = await putWasiProcessProof(cas, { proof, modules, run: recorded })
 * ```
 */
import { execFile } from 'node:child_process'
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { type ContentAddressedStore, putBlobDag } from '@chronolog/records'
import type { RunModule } from './module-roots.js'
import type { WasiProcessRun } from './wasi-process-run.js'

const run = promisify(execFile)

type Recorded = Pick<WasiProcessRun, 'input' | 'stated'>
export interface NativeRunAnswer {
  /** The run's name. */
  readonly run: Uint8Array
  /** What the certificate names beside the program. */
  readonly modules: readonly RunModule[]
}
export interface NativeProved extends NativeRunAnswer { readonly proof: Uint8Array }
export interface NativeProverOptions {
  /** A folder of the caller's in which the run lies while the prover works: its request has all of the run. What is made there is removed. */
  readonly workDir: string
  readonly signal?: AbortSignal
}

/** Runs `prover` on the run in a folder of its own in `workDir`, which only this user can read. */
async function asked<T>(prover: string, command: 'check' | 'prove', recorded: Recorded, { workDir, signal }: NativeProverOptions, then: (answer: NativeRunAnswer, out: string) => Promise<T>): Promise<T> {
  await mkdir(workDir, { recursive: true })
  const dir = await mkdtemp(join(workDir, 'proving-'))
  try {
    const request = join(dir, 'request.json'), out = join(dir, 'out')
    await writeFile(request, JSON.stringify(recorded.input), { mode: 0o600 })
    let stdout: string
    try {
      ({ stdout } = await run(prover, command === 'check' ? [command, request] : [command, request, out], { maxBuffer: 16 * 1024 * 1024, ...(signal === undefined ? {} : { signal }) }))
    } catch (cause) {
      const why = /^WASM_NATIVE_(?:NO_PROOF|TOO_LARGE): .*$/mu.exec((cause as { stderr?: string }).stderr ?? '')?.[0]
      // Anything else is the prover or the machine, and says nothing of the run
      throw new Error(why ?? `WASM_NATIVE_PROVER_FAILED: ${(cause as Error).message}`, { cause })
    }
    const said = JSON.parse(stdout.trim().split('\n').at(-1)!) as { run: string; modules: RunModule[] }
    if (said.run !== bytesToHex(recorded.stated.run)) throw new Error('WASM_NATIVE_PROVER_FAILED: the prover ran another run')
    return await then({ run: hexToBytes(said.run), modules: said.modules }, out)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}

/** Whether this run has a proof, without making one. Throws `WASM_NATIVE_NO_PROOF` or `WASM_NATIVE_TOO_LARGE` with the reason. */
export function checkWasmNativeWith(prover: string, recorded: Recorded, options: NativeProverOptions): Promise<NativeRunAnswer> {
  return asked(prover, 'check', recorded, options, async answer => answer)
}

/** The proof, and in `cas` every module that a check of it reads. Seconds to many minutes, and some GB of memory. */
export function proveWasmNativeWith(prover: string, recorded: Recorded, cas: ContentAddressedStore, options: NativeProverOptions): Promise<NativeProved> {
  return asked(prover, 'prove', recorded, options, async (answer, out) => {
    for (const name of await readdir(join(out, 'modules'))) await putBlobDag(cas, new Uint8Array(await readFile(join(out, 'modules', name))), 'public')
    return { ...answer, proof: new Uint8Array(await readFile(join(out, 'proof.bin'))) }
  })
}
