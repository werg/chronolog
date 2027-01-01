/**
 * Slices of a long job that were proved (docs/WASM_NATIVE_JOBS.md): what a device makes of them without running anything. For now of one process, which may have a drive mounted.
 * `proofs/wasm-native/src/slices.rs` gives the same names. Whether a slice is true, `holds` says (`slicesHold`), for a name that is made here from the state that the device already has.
 */
import { base64ToBytes, blake3Sync, bytesToBase64, bytesToHex, concatBytes, decodeUtf8, equalBytes, hexToBytes, RUN_FIELDS, runFuel, sha256Sync, type SLICE_ENDS, SLICE_RULES, sliceOutcome, type StatedRun, stateRun, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { type CasPartition, casRef, computeCasHash, ContentAddressedStore, decodeTreeNode, MemoryBytesStore, parseCasRef, readBlobDag, readMerklePageFile, tryDecodeMerklePageManifest } from '@chronolog/records'
import { decodeHostProcessState, encodeCheckpointProcessState, encodePlainHostProcessState, processStateNameV2, putLinkRoot } from './job-state-format.js'
import { type ModuleRoots, moduleRoots, type RunModule } from './module-roots.js'
import { validateWasiProcV3Reads } from './wasi-proc-v3.js'
import { wasiDriveRoot } from './wasi-proc-v3-vfs.js'
import { processProofVerifier } from './process-proof-verifier.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { WASM_MERKLE_CHECKPOINT_FORMAT } from './wasm-checkpoint-parts.js'
import { compileWasmContinuation, compileWasmContinuationSide } from './wasm-continuation-compiler.js'
import { programCommitment, type WasmContinuationProgram } from './wasm-continuation-prototype.js'
import { KEPT_STDIO_BYTES, putCheckpoint, putWasmContinuationProgram, readContinuationProgram, type StoredMerkleCheckpoint } from './wasi-proc-v3-quantum.js'
import { FuelMeter } from './fuel.js'
import { stableJson, type WasiProcessInvocation, wasiProcessQuestion } from './wasi-process-statement.js'

const NONE = new Uint8Array()
/** What a job goes on from if it hasn't begun. */
const NOTHING = new Uint8Array(32)
/** Behind a program's own globals the runtime keeps how much fuel is left, and 8 bytes that such a job never sets. */
const RUNTIME_GLOBALS = 16
/** Domain separators matching `proofs/system/core/src/state_format.rs` (`ENDED_STATE_DOMAIN`) and `slices.rs` (`JOB_DOMAIN`, `GAVE_DOMAIN`). */
const ENDED_STATE_DOMAIN = utf8('chronolog-wasm-ended/v3\0')
const JOB_DOMAIN = utf8('chronolog-wasm-job/v2\0')
const GAVE_DOMAIN = utf8('chronolog-wasm-gave/v1\0')
/** Domain separator matching `proofs/wasm-native/src/slice_chain.rs` (`SLICE_GAVE_NODE_LABEL = 7`). */
const SLICE_GAVE_NODE_LABEL = new Uint8Array([7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])

/** What stands for the state after a slice in which the job with this digest ended (`ended_state` in `proofs/system/core/src/state_format.rs`). */
export function endedState(job: Uint8Array): Uint8Array {
  return sha256Sync(concatBytes(ENDED_STATE_DOMAIN, job))
}

/** The digest of the list of what slices were given and gave, in their order (`slice_chain::gave_root`). */
export function sliceGaveRoot(gave: readonly Uint8Array[]): Uint8Array {
  if (gave.length === 0) return no('EMPTY_CHAIN')
  let level: Uint8Array[] = [...gave]
  while (level.length > 1) {
    const next: Uint8Array[] = []
    for (let i = 0; i < level.length; i += 2) {
      const a = level[i]!, b = level[i + 1]
      next.push(b === undefined ? a : blake3Sync(concatBytes(SLICE_GAVE_NODE_LABEL, a, b)))
    }
    level = next
  }
  return level[0]!
}

/** What is asked of a job, the same in all its slices. */
export interface SlicedJob {
  readonly module: string
  /** Of the program as the runtime compiled it. A checkpoint says it, and no proof does: who starts a job knows it. */
  readonly commitment: string
  /** Optional device-trusted compiled main continuation program CAS ref (used when rebuilding side modules for dynamic libraries). */
  readonly program?: string
  /** Optional main-program compile profile when `program` is omitted; defaults to `{ maxMemoryBytes: of.maxMemoryBytes, allowWasi: true, polls: 'io+fuel', residency: true }`. */
  readonly compile?: { readonly stackMemoryBytes?: number; readonly polls?: 'io' | 'io+fuel'; readonly residency?: boolean }
  /** Optional full module list (main program first, followed by loaded libraries) for multi-module slice proofs. */
  readonly modules?: readonly RunModule[]
  /** With all of its input. Time and id are each step's own (`ToldSlice.at`). */
  readonly of: Omit<WasiProcessInvocation, 'timeMs' | 'intentId'>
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
  /** Full canonical binary `HostProcessState` (when the process uses files, `/tmp`, libraries, terminal, signals, locks, or mappings). */
  readonly hostState?: Uint8Array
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

/** When a step is made, and the id that its random numbers come from. No part of what the job is. */
export interface StepAt {
  /** What the step's clock shows. */
  readonly timeMs: number
  /** How long before that the job began. */
  readonly elapsedMs: number
  readonly intentId: string
}

/** A slice as somebody tells of it. All of it is in the name that they proved. */
export interface ToldSlice {
  readonly quantumFuel: number
  readonly at: StepAt
  readonly end: (typeof SLICE_ENDS)[number]
  readonly code?: number
  readonly fuel: number
  readonly instructions: number
  /** What was written in this slice. */
  readonly stdout: Uint8Array
  readonly stderr: Uint8Array
  /** Input that arrived with this slice (default: none). Whoever follows the job says what did arrive (`SliceInput`). A job's first slice has the job's own input, and no proof shows another. */
  readonly arrived?: Uint8Array
  /** Encoded `Field::Reads` of this slice (optional). */
  readonly reads?: Uint8Array
  /** Encoded `Field::Effects` of this slice (optional). */
  readonly effects?: Uint8Array
  /** Where it was suspended. `unread`: how many bytes of the input nobody has read. */
  readonly state?: Pick<JobState, 'memory' | 'frames' | 'globals' | 'hostState'> & { readonly unread: number; readonly salt?: Uint8Array }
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

/** The content of the files that are open in a state: a prover of the next step on a mounted drive needs it (`jobContent(...).drive`). */
export function openFiles(state: JobState): string[] {
  if (state.hostState === undefined) return []
  return decodeHostProcessState(state.hostState).openFds.flatMap(({ content }) => content === undefined ? [] : ['pageRoot' in content ? content.pageRoot : content.ref])
}

/** A state's canonical v2 name, which is all that a proof shows of it. */
export function jobStateName(s: JobState): Uint8Array {
  const memRoot = hexToBytes(memoryOf(s).root)
  const hostBytes = s.hostState ?? encodePlainHostProcessState(s.unread, BigInt(written(s.stdout)), BigInt(written(s.stderr)))
  return processStateNameV2({
    salt: s.salt,
    memoryRootHash: memRoot,
    frames: s.frames,
    globals: s.globals,
    slices: BigInt(s.slices),
    fuel: BigInt(s.fuel),
    hostBytes,
  })
}

/** The fields of a run that are the same in all slices of a job. */
const asked = (job: SlicedJob) => ({ ...wasiProcessQuestion(job.module, { ...job.of, timeMs: 0, intentId: '' }, job.place ?? NONE), rules: utf8(SLICE_RULES) })
/** A step's id as it is hashed and stated: a zero ends it. */
const idOf = ({ intentId }: StepAt): Uint8Array => intentId.includes('\0') ? no('ID') : utf8(intentId)
/** The fields by which a slice answers. */
const answered = (told: ToldSlice) => ({
  outcome: sliceOutcome(told.end, told.code), stdout: told.stdout, stderr: told.stderr,
  ...(told.reads === undefined ? {} : { reads: told.reads }),
  ...(told.effects === undefined ? {} : { effects: told.effects }),
  fuel: runFuel(told.fuel, told.instructions),
})
/** What all slices of the job have in common, with the input that it begins with (`core::slices::job_digest`). A chain of slices is of one job only. */
export function jobDigest(job: SlicedJob): Uint8Array {
  const { leaves } = stateRun(job.of.salt, asked(job))
  return sha256Sync(concatBytes(JOB_DOMAIN, ...(['program', 'rules', 'args', 'environment', 'grants', 'limits', 'place'] as const).map(name => leaves[RUN_FIELDS.indexOf(name)]!), sha256Sync(job.of.stdin)))
}
/** What one slice was given and gave, with its time and id, without the states that it went between (`core::slices::gave_digest`). `arrived`: the input that came with it. */
function gaveDigest(job: SlicedJob, told: ToldSlice, arrived: Uint8Array): Uint8Array {
  const { leaves } = stateRun(job.of.salt, answered(told))
  return sha256Sync(concatBytes(GAVE_DOMAIN, u64(told.quantumFuel, told.at.timeMs, told.at.elapsedMs), sha256Sync(idOf(told.at)), sha256Sync(arrived),
    ...(['outcome', 'stdout', 'stderr', 'effects', 'reads', 'fuel', 'given'] as const).map(name => leaves[RUN_FIELDS.indexOf(name)]!)))
}

/** The input that comes with a slice: a job's first has the input that the job begins with. No proof shows another for it, since `jobDigest` has that input. */
const arrivedWith = (job: SlicedJob, begins: boolean, { arrived }: ToldSlice): Uint8Array => arrived ?? (begins ? job.of.stdin : NONE)
/** What input arrived with the slice `index` of those that are followed, as the device knows it. It isn't asked for a job's first, which has the job's own. */
export type SliceInput = (index: number) => Promise<Uint8Array> | Uint8Array
/** Refuses a later slice that was given input which the device doesn't know of: the proof says what the program read, and not who wrote it. */
async function arrivedAsTold(input: SliceInput | undefined, index: number, begins: boolean, told: ToldSlice): Promise<void> {
  if (!begins && !equalBytes(told.arrived ?? NONE, await input?.(index) ?? NONE)) no('INPUT')
}
/** What a job has done before it began. */
const beginning = (job: SlicedJob) => ({ slices: 0, fuel: 0, unread: job.of.stdin, stdout: { bytes: NONE, dropped: 0 }, stderr: { bytes: NONE, dropped: 0 } })
const after = (before: JobDone, told: ToldSlice): JobDone =>
  ({ slices: before.slices + 1, fuel: before.fuel + told.fuel, stdout: kept(before.stdout, told.stdout), stderr: kept(before.stderr, told.stderr) })
/** What a job goes on from after it stopped as told. `available`: all input that it has had and not read before this stretch. */
function stoppedAt(done: JobDone, available: Uint8Array, told: NonNullable<ToldSlice['state']>): JobState {
  const { unread, salt = NOTHING, memory, frames, globals, hostState } = told
  const read = available.length - unread
  if (!Number.isSafeInteger(unread) || unread < 0 || read < 0) no('INPUT')
  const state = {
    ...done, memory, frames, globals, salt, unread: available.slice(read),
    ...(hostState === undefined ? {} : { hostState }),
  }
  if (hostState !== undefined) assertHostStateMatchesJobState(state, decodeHostProcessState(hostState))
  return state
}

/** The run that a slice from `from` is, what the job has done after it, what it goes on from, if it goes on, and what a proof of the slice shows: `[run, from, to, job, gave]`. */
export function jobSlice(job: SlicedJob, from: JobState | null, told: ToldSlice): { readonly run: StatedRun; readonly done: JobDone; readonly state: JobState | null; readonly shows: Uint8Array } {
  if ((told.end === 'suspended') !== (told.state !== undefined)) no('END')
  const before = from ?? beginning(job), arrived = arrivedWith(job, from === null, told), done = after(before, told)
  const state = told.state === undefined ? null : stoppedAt(done, from === null ? before.unread : concatBytes(before.unread, arrived), told.state)
  const fromState = from === null ? NOTHING : jobStateName(from), toState = state === null ? null : jobStateName(state), digest = jobDigest(job)
  const run = stateRun(job.of.salt, { ...asked(job), ...answered(told), input: concatBytes(fromState, u64(told.quantumFuel, told.at.timeMs, told.at.elapsedMs), idOf(told.at), new Uint8Array(1), arrived), state: toState ?? NONE })
  return { run, done, state, shows: concatBytes(run.run, fromState, toState ?? endedState(digest), digest, gaveDigest(job, told, arrived)) }
}

/** The drive of a job whose steps are followed. A step saw the drive as it was before it, and writes to it: the proof says both, and only the device knows whether that was this drive. */
export interface SliceDrive {
  readonly cas: ContentAddressedStore
  readonly partition?: CasPartition
  /** The context of the step `index` (its `drive`). Asked for after `wrote` of the step before. */
  context(index: number): Promise<JsonValue> | JsonValue
  /** What the step wrote, once it is known to hold: to be applied to the drive. */
  wrote(index: number, commands: readonly JsonValue[]): Promise<void>
}

/** Refuses a step that didn't see this drive, and hands on what it wrote. Without a drive the job has none mounted, and what it writes to `/mnt` stays its own. */
export async function onDrive(drive: SliceDrive | undefined, index: number, told: ToldSlice): Promise<void> {
  const said = <T,>(bytes: Uint8Array | undefined): T | undefined => bytes === undefined || bytes.length === 0 ? undefined : JSON.parse(decodeUtf8(bytes)) as T
  const reads = { entries: {}, dirs: {}, log: [], ...said<Record<string, JsonValue>>(told.reads) } as Record<string, JsonValue>
  const context = drive === undefined ? {} : await drive.context(index)
  // A step says that it had a drive mounted: one that doesn't say it saw none, and saved another state
  if ((reads.mountedDrive === true) !== (wasiDriveRoot(context) !== null)) no('DRIVE')
  if (!await validateWasiProcV3Reads(drive?.cas ?? new ContentAddressedStore({ store: new MemoryBytesStore() }), drive?.partition ?? 'public', context, reads)) no('DRIVE')
  if (drive !== undefined) await drive.wrote(index, said<{ readonly commands?: readonly JsonValue[] }>(told.effects)?.commands ?? [])
}

/** Whether there is a proof of a slice that shows just these bytes. `run`: the first 32 of them. */
export type SliceHolds = (run: Uint8Array, index: number, shows: Uint8Array) => Promise<void>

/** Goes from `from` (null: from the beginning) through slices, each by what its proof has to show, which is made from the end of the one before. What the job goes on from then, or null if it ended. Without `input` no slice may tell of input that arrived later. */
export async function followJobSlices(job: SlicedJob, from: JobState | null, slices: readonly ToldSlice[], holds: SliceHolds, drive?: SliceDrive, input?: SliceInput): Promise<JobState | null> {
  let state = from
  for (const [i, told] of slices.entries()) {
    if (i > 0 && state === null) no('AFTER_THE_END')
    await arrivedAsTold(input, i, state === null, told)
    const next = jobSlice(job, state, told)
    await holds(next.run.run, i, next.shows)
    await onDrive(drive, i, told)
    ;({ state } = next)
  }
  return state
}

/** `holds` for slices of which each has a proof of its own (`With::Slice` = 6 or `What::Slice` = 8), in this order. */
export function slicesHold(cas: ContentAddressedStore, job: SlicedJob, proofs: readonly Uint8Array[], options: { readonly roots?: ModuleRoots; readonly fuel?: FuelMeter } = {}): SliceHolds {
  const { fuel = new FuelMeter(8_000_000 * Math.max(1, proofs.length)) } = options
  const mods: readonly RunModule[] = job.modules ?? [{ module: job.module }]
  let shardRoots: Promise<Uint8Array> | undefined
  let foldedRoots: Promise<Uint8Array> | undefined
  return async (_run, index, shows) => {
    const proof = proofs[index]
    const tag = proof?.[15]
    // `With::Slice` (6) or `What::Slice` (8) in proofs/wasm-native/checker/src/wire.rs.
    // Both show the same bytes, which no proof of a whole run does, so an ended slice can never be mistaken for one or spliced with a fresh job.
    if (proof === undefined || (tag !== 6 && tag !== 8)) return no('PROOF')
    const by = tag === 8
      ? await (foldedRoots ??= moduleRoots(cas, mods, 5, { ...options, fuel }))
      : await (shardRoots ??= moduleRoots(cas, mods, 3, { ...options, fuel }))
    ;(await processProofVerifier()).verify({ proof, run: shows, roots: by }, fuel)
  }
}

/**
 * Checks one `SliceChain` proof for all of `slices` from `from`, and returns what the job goes on from after them, or null if it ended. Of the states only the first (`from`) and the last one (the
 * `state` of the last slice) are needed: the others aren't looked at. Each slice tells what it was given and gave, from which the outputs are kept. `input` as for `followJobSlices`.
 */
export async function followJobSliceChain(
  cas: ContentAddressedStore,
  job: SlicedJob,
  from: JobState | null,
  slices: readonly ToldSlice[],
  chainProof: Uint8Array,
  size: number,
  options: { readonly roots?: ModuleRoots; readonly fuel?: FuelMeter; readonly drive?: SliceDrive; readonly input?: SliceInput } = {},
): Promise<JobState | null> {
  if (slices.length === 0) return no('EMPTY_CHAIN')
  if (chainProof[15] !== 9) return no('PROOF')
  const { fuel = new FuelMeter(8_000_000) } = options
  const mods: readonly RunModule[] = job.modules ?? [{ module: job.module }]
  const before = from ?? beginning(job), gave: Uint8Array[] = []
  let done: JobDone = before, available = before.unread
  for (const [i, told] of slices.entries()) {
    if (i < slices.length - 1 && told.end !== 'suspended') no('AFTER_THE_END')
    const begins = i === 0 && from === null
    await arrivedAsTold(options.input, i, begins, told)
    const arrived = arrivedWith(job, begins, told)
    gave.push(gaveDigest(job, told, arrived))
    done = after(done, told)
    if (!begins) available = concatBytes(available, arrived)
  }
  const last = slices.at(-1)!
  if ((last.end === 'suspended') !== (last.state !== undefined)) no('END')
  const state = last.state === undefined ? null : stoppedAt(done, available, last.state)
  const digest = jobDigest(job)
  const statement = concatBytes(digest, from === null ? NOTHING : jobStateName(from), state === null ? endedState(digest) : jobStateName(state), sliceGaveRoot(gave))
  const by = await moduleRoots(cas, mods, 5, { ...options, fuel })
  ;(await processProofVerifier()).verifySliceChain({ proof: chainProof, statement, stepCount: slices.length, size, roots: by }, fuel)
  for (const [i, told] of slices.entries()) await onDrive(options.drive, i, told)
  return state
}

/** Reads a file from a `chronolog-tree/v1` package DAG by relative POSIX path. */
async function readFromTreeDag(cas: ContentAddressedStore, treeRef: string, relPath: string, partition: CasPartition): Promise<Uint8Array | null> {
  const node = await cas.get(parseCasRef(treeRef), partition)
  if (node === null) return null
  const tree = decodeTreeNode(node.bytes, node.links)
  const fileRef = tree.entries[relPath]
  if (fileRef === undefined) return null
  return readBlobDag(cas, parseCasRef(fileRef), partition)
}

/** Reads a file stored as either a CAS blob DAG or a Merkle page file. */
async function readStoredFileRef(cas: ContentAddressedStore, ref: string, partition: CasPartition): Promise<Uint8Array | null> {
  const hash = parseCasRef(ref)
  const node = await cas.get(hash, partition)
  if (node === null) return null
  if (tryDecodeMerklePageManifest(node.bytes, node.links) !== null) {
    return (await readMerklePageFile(cas, hash, [partition]))?.bytes ?? null
  }
  return readBlobDag(cas, hash, partition)
}

/**
 * Resolves raw library bytes by path from trusted job inputs (`packages`, overlay files, `/tmp`, or direct CAS blob)
 * and cryptographically verifies `sha256(bytes) === expectedHash` before returning them.
 */
async function readVerifiedLibraryBytes(
  cas: ContentAddressedStore,
  job: SlicedJob,
  decodedHost: ReturnType<typeof decodeHostProcessState>,
  libPath: string,
  expectedHash: string,
  partition: CasPartition,
): Promise<Uint8Array> {
  let raw: Uint8Array | null = null
  const pkgMatch = /^\/pkg\/([^/]+)\/(.+)$/.exec(libPath)
  if (pkgMatch !== null && job.of.packages !== undefined) {
    const pkgRef = job.of.packages[pkgMatch[1]!]
    if (pkgRef !== undefined) {
      raw = await readFromTreeDag(cas, pkgRef, pkgMatch[2]!, partition)
    }
  }
  if (raw === null && libPath.startsWith('/mnt/')) {
    const sub = libPath.slice('/mnt'.length)
    const entry = decodedHost.overlayFiles[sub]
    if (typeof entry === 'string') raw = base64ToBytes(entry)
    else if (entry !== undefined && 'pageRoot' in entry) raw = (await readMerklePageFile(cas, parseCasRef(entry.pageRoot), [partition]))?.bytes ?? null
    else if (entry !== undefined && 'ref' in entry) raw = await readStoredFileRef(cas, entry.ref, partition)
  }
  if (raw === null && libPath.startsWith('/tmp/') && decodedHost.tmpRoot !== undefined) {
    const tmpNode = await cas.get(parseCasRef(decodedHost.tmpRoot), partition)
    if (tmpNode !== null) {
      // `chronolog-proc-tmp/v4`: `{ format, nextIno, dirs, files: [[path, ino, ref, size, stored, mode, mtime], ...], symlinks }`
      const tmp = JSON.parse(decodeUtf8(tmpNode.bytes)) as {
        readonly format?: unknown
        readonly files?: readonly unknown[]
      }
      if (tmp.format === 'chronolog-proc-tmp/v4' && Array.isArray(tmp.files)) {
        const rel = libPath.slice('/tmp'.length)
        for (const row of tmp.files) {
          if (Array.isArray(row) && row.length === 7 && row[0] === rel && typeof row[2] === 'string') {
            raw = await readStoredFileRef(cas, row[2], partition)
            break
          }
        }
      }
    }
  }
  if (raw === null) {
    raw = await readBlobDag(cas, expectedHash, partition).catch(() => null)
  }
  if (raw === null) return no('LIBRARY_MISSING')
  if (bytesToHex(sha256Sync(raw)) !== expectedHash) return no('LIBRARY_HASH_MISMATCH')
  return raw
}

/** Ensures duplicated stream/stdin fields in `JobState` and `HostProcessState` match identically. */
function assertHostStateMatchesJobState(state: JobState, h: ReturnType<typeof decodeHostProcessState>): void {
  if (h.unread.length !== state.unread.length) return no('HOST_STATE_UNREAD_MISMATCH')
  for (let i = 0; i < h.unread.length; i++) {
    if (h.unread[i] !== state.unread[i]) return no('HOST_STATE_UNREAD_MISMATCH')
  }
  const stdoutTotal = BigInt(state.stdout.bytes.length) + BigInt(state.stdout.dropped)
  const stderrTotal = BigInt(state.stderr.bytes.length) + BigInt(state.stderr.dropped)
  if (h.written[0] !== stdoutTotal) return no('HOST_STATE_STDOUT_MISMATCH')
  if (h.written[1] !== stderrTotal) return no('HOST_STATE_STDERR_MISMATCH')
}

/** Resolves the device's own trusted compiled main continuation program, verified against `job.module` and `job.commitment`. */
async function resolveDeviceMainProgram(cas: ContentAddressedStore, job: SlicedJob, partition: CasPartition): Promise<WasmContinuationProgram> {
  const mainRaw = await readBlobDag(cas, parseCasRef(job.module), partition)
  if (mainRaw === null) return no('MAIN_MISSING')
  const expectedSourceHash = bytesToHex(sha256Sync(mainRaw))
  let mainProgram: WasmContinuationProgram
  if (job.program !== undefined) {
    mainProgram = await readContinuationProgram(cas, job.program, partition)
    if (mainProgram.sourceHash !== expectedSourceHash) return no('MAIN_SOURCE_MISMATCH')
  } else {
    const baseOpts = {
      maxMemoryBytes: job.of.maxMemoryBytes,
      allowWasi: true,
      polls: job.compile?.polls ?? 'io+fuel',
      residency: job.compile?.residency ?? true,
      ...(job.compile?.stackMemoryBytes === undefined ? {} : { stackMemoryBytes: job.compile.stackMemoryBytes }),
    } as const
    mainProgram = await compileWasmContinuation(mainRaw, baseOpts)
    if (programCommitment(mainProgram) !== job.commitment && job.compile?.residency === undefined) {
      mainProgram = await compileWasmContinuation(mainRaw, { ...baseOpts, residency: false })
    }
  }
  if (programCommitment(mainProgram) !== job.commitment) return no('MAIN_COMMITMENT_MISMATCH')
  return mainProgram
}

/** Saves a state as the runtime does, to the byte: a device that ran the slice has the same checkpoint. The memory's pages aren't stored here, only what they are named by. */
export async function putJobState(cas: ContentAddressedStore, job: SlicedJob, state: JobState, quantumFuel: number, partition: CasPartition = 'public'): Promise<string> {
  const memory = memoryOf(state), stackRoot = await cas.put(state.frames, [], partition)
  await cas.put(state.memory, [...memory.links], partition)
  const stream = (name: 'stdout' | 'stderr') => ({
    [`${name}Base64`]: bytesToBase64(state[name].bytes), ...(state[name].dropped > 0 ? { [`${name}Dropped`]: state[name].dropped } : {}),
  })
  if (state.hostState !== undefined) {
    const h = decodeHostProcessState(state.hostState)
    assertHostStateMatchesJobState(state, h)
    let linkRoot: string | undefined
    if (h.link !== undefined) {
      // Never accept compiled side-module programs or commitments from an untrusted prover:
      // the device reads each library's raw bytes, verifies sha256(raw) === mod.hash (proved in HostProcessState),
      // and compiles the side continuation program itself.
      const sideRefs: string[] = []
      const sideCommitments: string[] = []
      if (h.link.state.modules.length > 0) {
        const mainProgram = await resolveDeviceMainProgram(cas, job, partition)
        for (const mod of h.link.state.modules) {
          const rawLib = await readVerifiedLibraryBytes(cas, job, h, mod.path, mod.hash, partition)
          const compiledSide = compileWasmContinuationSide(mainProgram, rawLib)
          sideRefs.push(await putWasmContinuationProgram(cas, compiledSide, partition))
          sideCommitments.push(programCommitment(compiledSide))
        }
      }
      linkRoot = await putLinkRoot(cas, h.link.state, h.link.moduleGlobals, sideRefs, sideCommitments, partition)
    }
    // As the runtime writes it: with the first four descriptors listed, what a process has beside them is said too
    const hasExt = h.openFds.some(f => f.fd >= 0 && f.fd <= 3) || h.cwd !== '/' || h.cwdName !== undefined || h.umask !== 0o022 || h.nonblock.length > 0 || h.cloexec.length > 0 || h.signals !== undefined || h.mappings.length > 0
    const ext = hasExt ? {
      handles: [],
      mappings: h.mappings,
      ...(h.nonblock.length > 0 ? { nonblock: [...h.nonblock] } : {}),
      ...(h.cloexec.length > 0 ? { cloexec: [...h.cloexec] } : {}),
      ...(h.cwd !== '/' ? { cwd: h.cwd } : {}),
      ...(h.cwdName !== undefined ? { cwdName: h.cwdName } : {}),
      ...(h.umask !== 0o022 ? { umask: h.umask } : {}),
      ...(h.signals !== undefined ? { signals: h.signals } : {}),
    } : undefined
    const cpLinks = [memory.root, stackRoot, ...(linkRoot === undefined ? [] : [parseCasRef(linkRoot)]), ...(h.tmpRoot === undefined ? [] : [parseCasRef(h.tmpRoot)])]
    const checkpoint = {
      format: WASM_MERKLE_CHECKPOINT_FORMAT, commitment: job.commitment, entry: '_start', argsBase64: '', fuelPolicy: 'lifetime', maxFuel: job.of.maxFuel, quantumFuel,
      index: String(state.slices), cumulativeFuelUsed: String(state.fuel), memoryRoot: casRef(memory.root), memoryBytes: memory.bytes, stackRoot: casRef(stackRoot),
      globalsBase64: bytesToBase64(concatBytes(state.globals, u64(job.of.maxFuel - state.fuel, 0))),
      ...(linkRoot === undefined ? {} : { linkRoot }),
      ...(h.tmpRoot === undefined ? {} : { tmpRoot: h.tmpRoot }),
      wasiState: {
        args: job.of.args, env: job.of.env, stdinBase64: bytesToBase64(h.unread), stdinOffset: 0, ...stream('stdout'), ...stream('stderr'),
        rngCounter: h.rngCounter, inbox: [], overlayFiles: h.overlayFiles, deletedPaths: [...h.deletedPaths],
        ...(h.overlayDirs.length > 0 ? { overlayDirs: [...h.overlayDirs] } : {}),
        ...(h.flushedPaths.length > 0 ? { flushedPaths: [...h.flushedPaths] } : {}),
        ...(Object.keys(h.modes).length > 0 ? { modes: h.modes } : {}),
        ...(Object.keys(h.inodes).length > 0 ? { inodes: h.inodes } : {}),
        ...(h.inodesChosen > 0 ? { inodesChosen: h.inodesChosen } : {}),
        ...(Object.keys(h.times).length > 0 ? { times: h.times } : {}),
        ...(h.changedNs !== undefined ? { changedNs: h.changedNs } : {}),
        ...(h.openFds.length > 0 ? { openFds: [...h.openFds] } : {}),
        ...(ext !== undefined ? { ext, aliases: [...h.aliases] } : h.aliases.length > 0 ? { aliases: [...h.aliases] } : {}),
        ...(h.nextFd > 0 ? { nextFd: h.nextFd } : {}),
        ...(h.terminal !== undefined ? { terminal: h.terminal } : {}),
        ...(h.stdinNonblock ? { stdinNonblock: true as const } : {}),
        ...(Object.keys(h.symlinks).length > 0 ? { symlinks: h.symlinks } : {}),
        ...(h.locks.length > 0 ? { locks: [...h.locks] } : {}),
        ...(h.pollSince !== undefined ? { pollSince: h.pollSince } : {}),
      },
    } as unknown as StoredMerkleCheckpoint
    return putCheckpoint(cas, partition, checkpoint, [...cpLinks, ...h.contentLinks], [])
  }
  const checkpoint = {
    format: WASM_MERKLE_CHECKPOINT_FORMAT, commitment: job.commitment, entry: '_start', argsBase64: '', fuelPolicy: 'lifetime', maxFuel: job.of.maxFuel, quantumFuel,
    index: String(state.slices), cumulativeFuelUsed: String(state.fuel), memoryRoot: casRef(memory.root), memoryBytes: memory.bytes, stackRoot: casRef(stackRoot),
    globalsBase64: bytesToBase64(concatBytes(state.globals, u64(job.of.maxFuel - state.fuel, 0))),
    wasiState: {
      args: job.of.args, env: job.of.env, stdinBase64: bytesToBase64(state.unread), stdinOffset: 0, ...stream('stdout'), ...stream('stderr'),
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
  const plain: JobState = {
    memory: await read(parseCasRef(at.memoryRoot)), frames: await read(parseCasRef(at.stackRoot)), globals: globals.slice(0, Math.max(0, globals.length - RUNTIME_GLOBALS)),
    slices: Number(at.index), fuel: Number(at.cumulativeFuelUsed), unread: base64ToBytes(host.stdinBase64), salt: NOTHING,
    stdout: { bytes: base64ToBytes(host.stdoutBase64), dropped: host.stdoutDropped ?? 0 }, stderr: { bytes: base64ToBytes(host.stderrBase64), dropped: host.stderrDropped ?? 0 },
  }
  if (await putJobState(cas, job, plain, at.quantumFuel, partition).catch(() => null) === checkpoint) return plain
  // Try full binary ProcessState (with files, /tmp, libraries, terminal, signals, locks, mappings)
  const encoded = await encodeCheckpointProcessState(cas, checkpoint, NOTHING, partition).catch(() => null)
  if (encoded === null) return null
  const full: JobState = {
    ...plain,
    hostState: encoded.hostBytes,
  }
  return await putJobState(cas, job, full, at.quantumFuel, partition).catch(() => null) === checkpoint ? full : null
}
