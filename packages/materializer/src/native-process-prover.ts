/**
 * The Wasm-native prover as a program of this machine (proofs/wasm-native/native, `chronolog-wasm-native-prover`), for Node: the proof of any recorded run, with its files, its libraries and the programs
 * that it starts, where `proveWasmNative` of a session takes only arguments, input and the two outputs (docs/WASM_NATIVE_PROOFS.md). Nobody has to trust it: each device checks what it makes.
 *
 * ```ts
 * const recorded = await runWasiProcessForProof({ cas, ... })
 * const { proof, modules } = await proveWasmNativeWith(prover, recorded, cas, { workDir })
 * const certificate = await putWasiProcessProof(cas, { proof, modules, run: recorded })
 * ```
 *
 * And the steps of a long job that was recorded, one proof each and one for all of them together (docs/WASM_NATIVE_JOBS.md):
 *
 * ```ts
 * const proved = await proveJobSlicesWith(prover, job, steps, cas, { workDir })
 * await followJobSlices(job, null, proved.slices, slicesHold(cas, job, proved.proofs))
 * await followJobSliceChain(cas, job, null, proved.slices, proved.chain, proved.size)
 * ```
 */
import { execFile } from 'node:child_process'
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { bytesToBase64, bytesToHex, hexToBytes, readOutcome, utf8 } from '@chronolog/canonical'
import { type ContentAddressedStore, MERKLE_FANOUT, MERKLE_PAGE_SIZE, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import type { SlicedJob, StepAt, ToldSlice } from './job-slices.js'
import type { RunModule } from './module-roots.js'
import { WASI_PROCESS_INPUT_FORMAT, type WasiProcessProofInput, type WasiProcessRun } from './wasi-process-run.js'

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

/** Runs `prover` on `request` in a folder of its own in `workDir`, which only this user can read. `then` gets what it said, and the folder that it wrote to. */
async function asked<S, T>(prover: string, command: 'check' | 'prove' | 'check-slices' | 'slices', input: unknown, { workDir, signal }: NativeProverOptions, then: (said: S, out: string) => Promise<T>): Promise<T> {
  await mkdir(workDir, { recursive: true })
  const dir = await mkdtemp(join(workDir, 'proving-'))
  try {
    const request = join(dir, 'request.json'), out = join(dir, 'out')
    await writeFile(request, JSON.stringify(input), { mode: 0o600 })
    let stdout: string
    try {
      ({ stdout } = await run(prover, command.startsWith('check') ? [command, request] : [command, request, out], { maxBuffer: 16 * 1024 * 1024, ...(signal === undefined ? {} : { signal }) }))
    } catch (cause) {
      const why = /^WASM_NATIVE_(?:NO_PROOF|TOO_LARGE): .*$/mu.exec((cause as { stderr?: string }).stderr ?? '')?.[0]
      // Anything else is the prover or the machine, and says nothing of the run
      throw new Error(why ?? `WASM_NATIVE_PROVER_FAILED: ${(cause as Error).message}`, { cause })
    }
    return await then(JSON.parse(stdout.trim().split('\n').at(-1)!) as S, out)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}

/** Asks about a recorded run, and holds the answer against it. */
function ofRun<T>(prover: string, command: 'check' | 'prove', recorded: Recorded, options: NativeProverOptions, then: (answer: NativeRunAnswer, out: string) => Promise<T>): Promise<T> {
  return asked<{ run: string; modules: RunModule[] }, T>(prover, command, recorded.input, options, (said, out) => {
    if (said.run !== bytesToHex(recorded.stated.run)) throw new Error('WASM_NATIVE_PROVER_FAILED: the prover ran another run')
    return then({ run: hexToBytes(said.run), modules: said.modules }, out)
  })
}

/** Keeps in `cas` every module that a check reads. */
async function keepModules(cas: ContentAddressedStore, out: string): Promise<void> {
  for (const name of await readdir(join(out, 'modules'))) await putBlobDag(cas, new Uint8Array(await readFile(join(out, 'modules', name))), 'public')
}
const bytesOf = async (path: string): Promise<Uint8Array> => new Uint8Array(await readFile(path))

/** Whether this run has a proof, without making one. Throws `WASM_NATIVE_NO_PROOF` or `WASM_NATIVE_TOO_LARGE` with the reason. */
export function checkWasmNativeWith(prover: string, recorded: Recorded, options: NativeProverOptions): Promise<NativeRunAnswer> {
  return ofRun(prover, 'check', recorded, options, async answer => answer)
}

/** The proof, and in `cas` every module that a check of it reads. Seconds to many minutes, and some GB of memory. */
export function proveWasmNativeWith(prover: string, recorded: Recorded, cas: ContentAddressedStore, options: NativeProverOptions): Promise<NativeProved> {
  return ofRun(prover, 'prove', recorded, options, async (answer, out) => {
    await keepModules(cas, out)
    return { ...answer, proof: await bytesOf(join(out, 'proof.bin')) }
  })
}

/** One step of a recorded job: the fuel that it was given, its time and id, and input that came with it. */
export interface RecordedStep {
  readonly quantumFuel: number
  readonly at: StepAt
  readonly arrived?: Uint8Array
  /** What the step saw of a mounted drive (`jobContent(...).drive`). A job that had one has this in every step. */
  readonly drive?: WasiProcessProofInput['drive']
}

export interface NativeSlicesOptions extends NativeProverOptions {
  /** What the job read, by `jobContent`: a job that opened files of its packages has no proof without it. */
  readonly content?: { readonly nodes: (packages: Readonly<Record<string, string>>) => WasiProcessProofInput['drive']['nodes'] }
}

export interface NativeProvedSlices {
  /** What `followJobSlices` and `followJobSliceChain` are told of each step. */
  readonly slices: readonly ToldSlice[]
  /** A proof of each step, for `slicesHold`. */
  readonly proofs: readonly Uint8Array[]
  /** One proof for all of them, and the size of the circuits that made them. */
  readonly chain: Uint8Array
  readonly size: number
  /** The libraries that the job loaded, as `SlicedJob.modules` names them after the program. */
  readonly modules: readonly RunModule[]
}

/** A step as the prover writes it (`slices.json`). */
interface SaidSlice {
  readonly quantum: number
  readonly arrived: string
  readonly outcome: string
  readonly fuel: number
  readonly instructions: number
  readonly stdout: string
  readonly stderr: string
  readonly reads: string
  readonly effects: string
  readonly state: { readonly bytes: number; readonly root: string; readonly frames: string; readonly globals: string; readonly unread: number; readonly host: string } | null
}

/** The manifest of a memory of so many bytes whose pages have this root, as the record store writes it. */
function memoryManifest(byteLength: number, root: string): Uint8Array {
  let depth = 0
  for (let room = 1; room < byteLength / MERKLE_PAGE_SIZE; room *= MERKLE_FANOUT) depth++
  return utf8(JSON.stringify({ v: 1, pageSize: MERKLE_PAGE_SIZE, byteLength, depth, treeRoot: /^0+$/u.test(root) ? null : root }))
}

function toldSlice(said: SaidSlice, begins: boolean, at: StepAt): ToldSlice {
  const outcome = readOutcome(hexToBytes(said.outcome))
  if (outcome === null || !outcome.slice || outcome.signal !== 0) throw new Error(`WASM_NATIVE_PROVER_FAILED: a slice ended as ${said.outcome}`)
  const { state } = said
  return {
    quantumFuel: said.quantum, at, end: outcome.end, ...(outcome.end === 'suspended' ? {} : { code: outcome.code }), fuel: said.fuel, instructions: said.instructions,
    stdout: hexToBytes(said.stdout), stderr: hexToBytes(said.stderr), reads: hexToBytes(said.reads), effects: hexToBytes(said.effects),
    // A job's first step has the job's own input, which nobody has to say
    ...(begins ? {} : { arrived: hexToBytes(said.arrived) }),
    ...(state === null ? {} : {
      state: { memory: memoryManifest(state.bytes, state.root), frames: hexToBytes(state.frames), globals: hexToBytes(state.globals), unread: state.unread, hostState: hexToBytes(state.host) },
    }),
  }
}

const no = (why: string): never => { throw new Error(`JOB_SLICE_${why}`) }

/** What the prover is asked about the steps of a recorded job. */
async function ofJob(job: SlicedJob, steps: readonly RecordedStep[], cas: ContentAddressedStore, options: NativeSlicesOptions) {
  const module = await readBlobDag(cas, parseCasRef(job.module), 'public')
  if (module === null) throw new Error('JOB_SLICE_MAIN_MISSING')
  const { of } = job
  const request: WasiProcessProofInput & { readonly quanta: readonly number[]; readonly at: readonly StepAt[]; readonly arrived: readonly (string | null)[]; drives?: readonly WasiProcessProofInput['drive'][] } = {
    format: WASI_PROCESS_INPUT_FORMAT, module: `base64:${bytesToBase64(module)}`, args: of.args, env: of.env, stdinBase64: bytesToBase64(of.stdin), timeMs: 0, intentId: '',
    maxFuel: of.maxFuel, maxMemoryBytes: of.maxMemoryBytes, saltHex: bytesToHex(of.salt), placeHex: bytesToHex(job.place ?? new Uint8Array()), packageInodes: of.packageInodes, queriesLog: of.queriesLog,
    packages: of.packages, executables: [], writes: of.writes, drive: { mounted: false, entries: {}, dirs: {}, nodes: options.content?.nodes(of.packages) ?? [] }, answers: [], users: [],
    quanta: steps.map(s => s.quantumFuel), at: steps.map(s => s.at), arrived: steps.map(s => (s.arrived === undefined ? null : bytesToBase64(s.arrived))),
  }
  if (steps.some(s => s.drive !== undefined)) request.drives = steps.map(s => s.drive ?? no('STEP_WITHOUT_DRIVE'))
  return request
}

/**
 * Whether the steps of a recorded job have proofs, without making one: all are run. Says the size of the circuits that would make them, and the libraries that the job loaded. Throws
 * `WASM_NATIVE_NO_PROOF` or `WASM_NATIVE_TOO_LARGE` with the reason.
 */
export async function checkJobSlicesWith(prover: string, job: SlicedJob, steps: readonly RecordedStep[], cas: ContentAddressedStore, options: NativeSlicesOptions): Promise<{ readonly size: number; readonly modules: readonly RunModule[] }> {
  return asked<{ size: number; modules: RunModule[] }, { size: number; modules: RunModule[] }>(prover, 'check-slices', await ofJob(job, steps, cas, options), options, async ({ size, modules }) => ({ size, modules }))
}

/**
 * Proves the steps of a recorded job, from its beginning, and folds them into one chain. The job's program is read from `cas`, which gets the modules that a check reads. A job is one process.
 * Minutes to hours, by the number of steps, and some GB of memory.
 */
export async function proveJobSlicesWith(prover: string, job: SlicedJob, steps: readonly RecordedStep[], cas: ContentAddressedStore, options: NativeSlicesOptions): Promise<NativeProvedSlices> {
  const request = await ofJob(job, steps, cas, options)
  return asked<{ size: number; slices: number; modules: RunModule[] }, NativeProvedSlices>(prover, 'slices', request, options, async (said, out) => {
    await keepModules(cas, out)
    const told = JSON.parse(await readFile(join(out, 'slices.json'), 'utf8')) as { readonly slices: readonly SaidSlice[] }
    return {
      slices: told.slices.map((slice, i) => toldSlice(slice, i === 0, steps[i]!.at)),
      proofs: await Promise.all(told.slices.map((_, i) => bytesOf(join(out, `proof-${i}.bin`)))),
      chain: await bytesOf(join(out, 'chain.bin')),
      size: said.size,
      modules: said.modules,
    }
  })
}
