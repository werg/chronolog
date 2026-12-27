/**
 * Slices of a long job that were proved (docs/WASM_NATIVE_JOBS.md): what a device makes of them without running anything. For now of one process without files, which has nothing open but its streams.
 * `proofs/wasm-native/src/slices.rs` gives the same names. Whether a slice is true, `holds` says (`slicesHold`), for a name that is made here from the state that the device already has.
 */
import { base64ToBytes, bytesToBase64, bytesToHex, concatBytes, decodeUtf8, hexToBytes, runFuel, sha256Sync, type SLICE_ENDS, SLICE_RULES, sliceOutcome, type StatedRun, stateRun, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { type CasPartition, casRef, computeCasHash, type ContentAddressedStore, parseCasRef, readBlobDag, tryDecodeMerklePageManifest } from '@chronolog/records'
import { type ModuleRoots, moduleRoots } from './module-roots.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { WASM_MERKLE_CHECKPOINT_FORMAT } from './wasm-checkpoint-parts.js'
import { KEPT_STDIO_BYTES, putCheckpoint, type StoredMerkleCheckpoint } from './wasi-proc-v3-quantum.js'
import { verifyWasiProcessReceipt } from './wasi-process-proof.js'
import { FuelMeter } from './wasm-sandbox.js'
import { stableJson, type WasiProcessInvocation, wasiProcessQuestion } from './wasi-process-statement.js'

const NONE = new Uint8Array()
/** What a job goes on from if it hasn't begun. */
const NOTHING = new Uint8Array(32)
/** Behind a program's own globals the runtime keeps how much fuel is left, and 8 bytes that such a job never sets. */
const RUNTIME_GLOBALS = 16

/** What is asked of a job, the same in all its slices. */
export interface SlicedJob {
  readonly module: string
  /** Of the program as the runtime compiled it. A checkpoint says it, and no proof does: who starts a job knows it. */
  readonly commitment: string
  /** With all of its input. */
  readonly of: WasiProcessInvocation
  readonly place?: Uint8Array
}
/** An output: its last part, and how many bytes came before. */
interface Kept { readonly bytes: Uint8Array; readonly dropped: number }
/** What a job has done so far. */
export interface JobDone {
  readonly slices: number
  readonly fuel: number
  readonly stdout: Kept
  readonly stderr: Kept
}
/** What a job goes on from: what a checkpoint has beside what is the same in all of them. */
export interface JobState extends JobDone {
  /** What the memory's root is the hash of: its length, and the tree of its pages. */
  readonly memory: Uint8Array
  readonly frames: Uint8Array
  readonly globals: Uint8Array
  readonly unread: Uint8Array
  readonly salt: Uint8Array
}
/** Stores what is asked of a job. A chain names it by this, and it stands for the job that hasn't begun. */
export async function putSlicedJob(cas: ContentAddressedStore, { module, commitment, of, place }: SlicedJob, partition: CasPartition = 'public'): Promise<string> {
  const { salt, stdin, ...rest } = of, hex = { salt: bytesToHex(salt), stdinBase64: bytesToBase64(stdin), place: bytesToHex(place ?? NONE) }
  return casRef(await cas.put(utf8(stableJson({ format: 'chronolog-sliced-job/v1', module, commitment, of: { ...rest, ...hex } } as unknown as JsonValue)), [], partition))
}
/** How a job ended, with what is kept of its outputs. */
export async function putJobEnd(cas: ContentAddressedStore, job: string, { end, code = 0 }: Pick<ToldSlice, 'end' | 'code'>, { slices, fuel, stdout, stderr }: JobDone, partition: CasPartition = 'public'): Promise<string> {
  const text = ({ bytes, dropped }: Kept) => ({ base64: bytesToBase64(bytes), dropped })
  return casRef(await cas.put(utf8(stableJson({ format: 'chronolog-job-end/v1', job, end, code, slices, fuel, stdout: text(stdout), stderr: text(stderr) })), [], partition))
}

/** A slice as somebody tells of it. All of it is in the name that they proved. */
export interface ToldSlice {
  readonly quantumFuel: number
  readonly end: (typeof SLICE_ENDS)[number]
  readonly code?: number
  readonly fuel: number
  readonly instructions: number
  /** What was written in this slice. */
  readonly stdout: Uint8Array
  readonly stderr: Uint8Array
  /** Where it was suspended. `unread`: how many bytes of the input nobody has read. */
  readonly state?: Pick<JobState, 'memory' | 'frames' | 'globals'> & { readonly unread: number; readonly salt?: Uint8Array }
}

const no = (why: string): never => { throw new Error(`JOB_SLICE_${why}`) }
const u64 = (...values: readonly number[]): Uint8Array => {
  const out = new Uint8Array(8 * values.length), view = new DataView(out.buffer)
  values.forEach((value, i) => { view.setBigUint64(8 * i, Number.isSafeInteger(value) && value >= 0 ? BigInt(value) : no('NUMBER'), true) })
  return out
}
const written = ({ bytes, dropped }: Kept): number => bytes.length + dropped
function kept(before: Kept, more: Uint8Array): Kept {
  const all = concatBytes(before.bytes, more), gone = Math.max(0, all.length - KEPT_STDIO_BYTES)
  return { bytes: all.slice(gone), dropped: before.dropped + gone }
}

/** A memory's root and length, both by the text that is hashed: told apart from the root, a wrong length would be believed. */
function memoryOf(state: Pick<JobState, 'memory'>): { readonly root: string; readonly bytes: number; readonly links: readonly string[] } {
  const text = JSON.parse(decodeUtf8(state.memory)) as { readonly treeRoot?: unknown }, links = typeof text.treeRoot === 'string' ? [text.treeRoot] : []
  const { byteLength, pageSize } = tryDecodeMerklePageManifest(state.memory, links) ?? no('MEMORY')
  return pageSize === 4096 ? { root: computeCasHash(state.memory, links), bytes: byteLength, links } : no('MEMORY')
}

/** A state's name, which is all that a proof shows of it. */
export function jobStateName(s: JobState): Uint8Array {
  const host = sha256Sync(concatBytes(sha256Sync(s.unread), u64(written(s.stdout), written(s.stderr))))
  return sha256Sync(concatBytes(utf8('chronolog-wasm-state/v1\0'), s.salt, hexToBytes(memoryOf(s).root), sha256Sync(s.frames), sha256Sync(s.globals), u64(s.slices, s.fuel), host))
}

/** The run that a slice from `from` is, what the job has done after it, and what it goes on from, if it goes on. */
export function jobSlice(job: SlicedJob, from: JobState | null, told: ToldSlice): { readonly run: StatedRun; readonly done: JobDone; readonly state: JobState | null } {
  if ((told.end === 'suspended') !== (told.state !== undefined)) no('END')
  const before = from ?? { slices: 0, fuel: 0, unread: job.of.stdin, stdout: { bytes: NONE, dropped: 0 }, stderr: { bytes: NONE, dropped: 0 } }
  const done: JobDone = { slices: before.slices + 1, fuel: before.fuel + told.fuel, stdout: kept(before.stdout, told.stdout), stderr: kept(before.stderr, told.stderr) }
  let state: JobState | null = null
  if (told.state !== undefined) {
    const { unread, salt = NOTHING, memory, frames, globals } = told.state, read = before.unread.length - unread
    if (!Number.isSafeInteger(unread) || unread < 0 || read < 0) no('INPUT')
    state = { ...done, memory, frames, globals, salt, unread: before.unread.slice(read) }
  }
  const run = stateRun(job.of.salt, {
    ...wasiProcessQuestion(job.module, job.of, job.place ?? NONE), rules: utf8(SLICE_RULES),
    // All input is there from the beginning, so it arrives with the first slice
    input: concatBytes(from === null ? NOTHING : jobStateName(from), u64(told.quantumFuel), from === null ? job.of.stdin : NONE),
    outcome: sliceOutcome(told.end, told.code), stdout: told.stdout, stderr: told.stderr, state: state === null ? NONE : jobStateName(state), fuel: runFuel(told.fuel, told.instructions),
  })
  return { run, done, state }
}

/** Goes from `from` (null: from the beginning) through slices, each by a name that is made from the end of the one before. What the job goes on from then, or null if it ended. */
export async function followJobSlices(job: SlicedJob, from: JobState | null, slices: readonly ToldSlice[], holds: (run: Uint8Array, index: number) => Promise<void>): Promise<JobState | null> {
  let state = from
  for (const [i, told] of slices.entries()) {
    if (i > 0 && state === null) no('AFTER_THE_END')
    const next = jobSlice(job, state, told)
    await holds(next.run.run, i)
    ;({ state } = next)
  }
  return state
}

/** `holds` for slices of which each has a proof of its own, in this order. All go by one root of the job's module. */
export function slicesHold(cas: ContentAddressedStore, job: SlicedJob, proofs: readonly Uint8Array[], options: { readonly roots?: ModuleRoots; readonly fuel?: FuelMeter } = {}): (run: Uint8Array, index: number) => Promise<void> {
  const { fuel = new FuelMeter(8_000_000 * Math.max(1, proofs.length)) } = options
  let roots: Promise<Uint8Array> | undefined
  return async (run, index) => {
    const receipt = proofs[index]
    // `With::Slice` in proofs/wasm-native/checker/src/wire.rs. Its name has rules of its own, too, so that nobody takes the last slice of a job for a whole run
    if (receipt?.[15] !== 6) return no('PROOF')
    roots ??= moduleRoots(cas, [{ module: job.module }], 3, { ...options, fuel })
    await verifyWasiProcessReceipt({ receipt, journal: run, roots: await roots }, { profile: 'wasm-native/v1', fuel })
  }
}

/** Saves a state as the runtime does, to the byte: a device that ran the slice has the same checkpoint. The memory's pages aren't stored here, only what they are named by. */
export async function putJobState(cas: ContentAddressedStore, job: SlicedJob, state: JobState, quantumFuel: number, partition: CasPartition = 'public'): Promise<string> {
  const memory = memoryOf(state), stackRoot = await cas.put(state.frames, [], partition)
  await cas.put(state.memory, [...memory.links], partition)
  const stream = (name: 'stdout' | 'stderr') => ({
    [`${name}Base64`]: bytesToBase64(state[name].bytes), ...(state[name].dropped > 0 ? { [`${name}Dropped`]: state[name].dropped } : {}),
  })
  const checkpoint = {
    format: WASM_MERKLE_CHECKPOINT_FORMAT, commitment: job.commitment, entry: '_start', argsBase64: '', fuelPolicy: 'lifetime', maxFuel: job.of.maxFuel, quantumFuel,
    index: String(state.slices), cumulativeFuelUsed: String(state.fuel), memoryRoot: casRef(memory.root), memoryBytes: memory.bytes, stackRoot: casRef(stackRoot),
    globalsBase64: bytesToBase64(concatBytes(state.globals, u64(job.of.maxFuel - state.fuel, 0))),
    wasiState: {
      args: job.of.args, env: job.of.env, cwd: job.of.cwd, stdinBase64: bytesToBase64(state.unread), stdinOffset: 0, ...stream('stdout'), ...stream('stderr'),
      rngCounter: 0, inbox: [], overlayFiles: {}, deletedPaths: [],
    },
  } as unknown as StoredMerkleCheckpoint
  return putCheckpoint(cas, partition, checkpoint, [memory.root, stackRoot], [])
}

/** The state that a checkpoint has. Null if it has anything that a state doesn't: written again from the state it would be another one. */
export async function readJobState(cas: ContentAddressedStore, job: SlicedJob, checkpoint: string, partition: CasPartition = 'public'): Promise<JobState | null> {
  const read = async (hash: string): Promise<Uint8Array> => (await cas.get(hash, partition))?.bytes ?? Promise.reject(new MissingDependencyError(hash, 'cas'))
  const at = JSON.parse(decodeUtf8(await read(parseCasRef(checkpoint)))) as StoredMerkleCheckpoint
  // Long outputs make it too large to be in the checkpoint itself
  const large = at.wasiStateRoot === undefined ? null : await readBlobDag(cas, parseCasRef(at.wasiStateRoot), partition), host = large === null ? at.wasiState : JSON.parse(decodeUtf8(large)) as NonNullable<StoredMerkleCheckpoint['wasiState']>
  if (at.stackRoot === undefined || at.memoryRoot === undefined || at.globalsBase64 === undefined || at.quantumFuel === undefined || host === undefined) return null
  const globals = base64ToBytes(at.globalsBase64)
  const state: JobState = {
    memory: await read(parseCasRef(at.memoryRoot)), frames: await read(parseCasRef(at.stackRoot)), globals: globals.slice(0, Math.max(0, globals.length - RUNTIME_GLOBALS)),
    slices: Number(at.index), fuel: Number(at.cumulativeFuelUsed), unread: base64ToBytes(host.stdinBase64), salt: NOTHING,
    stdout: { bytes: base64ToBytes(host.stdoutBase64), dropped: host.stdoutDropped ?? 0 }, stderr: { bytes: base64ToBytes(host.stderrBase64), dropped: host.stderrDropped ?? 0 },
  }
  return await putJobState(cas, job, state, at.quantumFuel, partition).catch(() => null) === checkpoint ? state : null
}
