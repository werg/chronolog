import { pushAll } from './push-all.js'
import { RepeatedQueries, TooManyQueriesError } from './repeated-queries.js'
import { moduleRejection } from './wasm-compile-budget.js'
import { posixStatImports, writePosixMode, ExtDescriptors, FIRST_PASSED_FD, MAX_PASSED_FDS, packageCommand, SHARED_PIPE_CAPACITY, SIGXCPU, WasiExt, type SharedPipeReport, type SharedPipeState, type SharedStdio, type StoredWasiExt } from './wasi-ext.js'
import { cookedTermios, discipline, ICANON, ECHO, postOutput, rawTermios, validTermios, VEOL, VEOL2, VMIN, type Termios } from './wasi-tty.js'
import {
  HOST_CALL_FUEL, hostBytesFuel, isHostStackOverflow, WASM_FUEL_GLOBAL_EXPORT, WASM_DEPTH_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT, WASM_MAX_CALL_DEPTH,
} from './wasm-sandbox.js'
import { PAGE_MARK_BYTES, pageMark } from './page-marks.js'
import { outOfFrames } from './wasm-instrumentation.js'
import { userLookupDigest, userLookupKey, wasiProcUsers } from './wasi-proc-v3-users.js'
import { assertCanonicalCbor, canonicalCborSize, canonicalInvariant, base64ToBytes, perfCount, bytesToBase64, bytesToHex, CanonicalError, compileWasm, compileWasmStreaming, concatBytes, decodeUtf8, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, equalBytes, joinBytes, sha256Sync, utf8, instantiateWasm, type CborValue } from '@chronolog/canonical'
import type { UsageVector } from '@chronolog/kernel'
import { canonicalJson, ProtocolError, type JsonValue } from '@chronolog/protocol'
import {
  CAS_BLOB_ENCODING_HEADER,
  CasMissingNodeError,
  casRef,
  computeBlobDagHash,
  contentResourceHashes,
  MerklePageFile,
  prefetchMerklePages,
  openBlobDagSync,
  parseCasRef,
  putBlobDag,
  readBlobDag,
  reconstructMerklePageTree,
  sha1Hex,
  type BlobDagReader,
  type CasPartition,
  type ContentAddressedStore,
} from '@chronolog/records'
import {
  committedPathOf, listingDigest, topicAnswerDigest, topicQueryKey, DRIVE_FILE_LIST_MAX_FILES, driveTreeCommands, driveTreeDirs, DRIVE_INLINE_WRITE_FILES, listedDeletes, outermostDeletes, entryTime, FaultReadAhead, countCommittedVfsBelow, getCommittedVfsChildren, getCommittedVfsEntry,
  isWasmMagic, loadWasiFault, missingInTree, movedInNames, moveKeys, openCommittedVfsFile, PackageMounts, type DriveCommand, type DriveMove,
  isStoredContent, keepContent, keptFile, recordedRead, stageDriveFiles, vfsEntryDigest, wasiDriveRoot, type VfsEntry,
} from './wasi-proc-v3-vfs.js'
import { BLOB_FILE_MAX_BYTES, PagedFile, putStagedContent, type PagedFileStore, type StagedContent, type StoredContent } from './paged-file.js'
import { answering, type GuestCallError, GuestMemory, leastFuel, listFuel, parseJson, readable, refusingCalls } from './guest-memory.js'
import { WASM_ENGINE_LIMITS } from './wasm-engine-limits.js'
import { HostFaultError, isHostAllocationFailure, MissingDependencyError, OperationalTimeoutError, PendingWasmCompileError } from './sandbox-errors.js'
import type { FetchMissing } from './derivation-job.js'
import {
  CHRONOLOG_DEVICE, CHRONOLOG_DEVICE_UNAUTHORIZED, chronologDeviceHttpAnswer,
  chronologDeviceWrite, PendingProcQueryError, type ChronologDeviceReply, type ChronologDeviceRequest,
} from './wasi-chronolog-device.js'
import { ChronologFs, type ControlFile, type SourceForks, type SourceWork, type TopicWrite } from './wasi-chronolog-fs.js'
import { ContentAhead, PendingContentError, RunContent, type ContentQuery } from './content-names.js'
import { chronologFileContent, dispatchChronologDevice, flushChronologControlFd, normalizePosixPath, openChronologVirtualPath, SOURCE_TOPIC_RE, SQL_TOPIC_RE, wasiFileType, writeWasiFilestat } from './wasi-vfs-router.js'
import {
  clearWarmContinuationInstances as clearWarmContinuationInstancesCore,
  freezeContinuationProgram,
  hasCompiledWasmContinuation,
  hydrateWarmContinuation,
  installCompiledWasmContinuation, isContinuationAdmitted,
  markPrecompiledContinuationProgram,
  peekWarmContinuationSnapshot,
  peekWarmContinuationSnapshotHashes,
  peekWarmContinuationState,
  precompileSideModule,
  precompileWasmContinuation,
  residentBytes,
  residentDataView,
  runContinuationParts,
  snapshotMemoryCapBytes,
  MAX_LINK_BYTES,
  maxFrameBytes,
  WASM_CONTINUATION_CHECKPOINT,
  WASM_CONTINUATION_RESIDENT_TRANSFORM,
  WasmContinuationExitSignal,
  WasmContinuationFailure,
  WasmContinuationPagesMissingError,
  WasmContinuationTrapReplayError,
  type ContinuationEntry,
  type ContinuationGlobal,
  type ContinuationProfile,
  type ContinuationResidency,
  type LazyContinuationMemory,
  type WasmContinuationProgram,
  type WasmContinuationTransform,
} from './wasm-continuation-prototype.js'
import { WasmModuleRejectedError } from './wasm-instrumentation.js'
import {
  encodeReplayCheckpoint, readReplayCheckpoint, REPLAY_MAX_FUEL, REPLAY_MAX_STEPS, type ReplayCheckpoint, type ReplayStep,
} from './wasm-replay-checkpoint.js'
import { completeWasiImports, deferredDynamicLinkImports, DynamicLinkError, DynamicLinker, MAX_CACHED_LIBRARIES, MAX_LOADED_MODULES, type SideModule } from './wasm-dynamic-linking.js'
import { PAUSE_MODULE, PAUSE_NEVER } from './wasm-pausing.js'
import {
  compileWasmContinuation, compileWasmContinuationSide, sideCompileOptions, type WasmContinuationCompileOptions,
} from './wasm-continuation-compiler.js'
import {
  continuationBuildKey, isContinuationBuildOf, sideBuildKey, WASM_CONTINUATION_BUILD_FORMAT, type ProgramBuilds, type WasiProgramBuilds,
} from './program-builds.js'

/**
 * Merkle-paged resumable Wasm & WASI continuations for `wasi-proc-v3` and `chronolog/proc-tree`
 * (`chronolog-proc-spec/v1`).
 *
 * - Stores linear memory in a 4 KiB `MerklePageFile` (`memoryRoot`), writing only dirty 4 KiB
 *   pages per quantum so O(1) CoW forks share unchanged memory pages with zero copying.
 * - Stores the frames of its calls (docs/OWN_PAUSING.md) in a blob of their own (`stackRoot`).
 * - Supports BOTH pure numeric Wasm continuations AND full `wasi_snapshot_preview1` +
 *   `chronolog_proc` continuations (preserving stdout/stderr, stdin stream, `/mnt` VFS overlay,
 *   deterministic inbox events/signals, and cooperative `await_input` suspension across facts!).
 */

export const WASM_CONTINUATION_CAS_FORMAT = 'chronolog-wasm-continuation-program/v3' as const
/**
 * A program's entries table is its own blob, which the manifest names (`entriesRef`) and links: a
 * dynamic main exports every function (CPython's has 7,192 entries, 0.66 MB), far past what one
 * manifest node may hold. Its canonical JSON is read under these bounds, once per program.
 */
const CONTINUATION_ENTRIES_LIMITS = { maxBytes: 16 * 1024 * 1024, maxNodes: 2_097_152, maxDepth: 4 } as const
export const MAX_CONTINUATION_ENTRIES = 262_144
const CONTINUATION_NUMERIC_TYPES: ReadonlySet<unknown> = new Set(['i32', 'i64', 'f32', 'f64'])
export const WASM_MERKLE_CHECKPOINT_FORMAT = 'chronolog-wasm-merkle-checkpoint/v5' as const
const CHECKPOINT_PAGE_SIZE = 4096 as const
const CAS_REF_RE = /^cas:sha256-[0-9a-f]{64}$/u
/** The most of one step's output to a stream that the step holds: of more, the last part. */
const MAX_STDIO_BYTES = 4 * 1024 * 1024
/**
 * What a checkpoint keeps of a stream: as much as an output holds (`WASI_PROC_V3_OUTPUT_LIMITS`),
 * less where that would begin inside a character.
 */
const KEPT_STDIO_BYTES = 65_536
/** The longest part of a text that an output too large for its limits keeps (`fitStepOutput`), in UTF-16 units. */
const STEP_TEXT_TAIL = 32_768
/** Signals whose default action does not end a process: SIGCHLD, SIGCONT, the stops, SIGURG, SIGWINCH. */
const SIGNALS_NOT_ENDING: ReadonlySet<number> = new Set([17, 18, 19, 20, 21, 22, 23, 28])

interface StoredContinuationManifest {
  readonly format: typeof WASM_CONTINUATION_CAS_FORMAT
  readonly transform: WasmContinuationTransform
  readonly sourceHash: string
  readonly moduleHash: string
  readonly moduleRef: string
  /** What a device goes on from a stop with (`WasmContinuationProgram.prepared`). */
  readonly preparedHash: string
  readonly preparedRef: string
  readonly maxMemoryBytes: number
  readonly stackMemoryBytes: number
  readonly globals: readonly ContinuationGlobal[]
  /** The entries table's blob (`continuationEntries`), linked from the manifest. */
  readonly entriesRef: string
  readonly maxCounterBytes: number
  readonly profile?: ContinuationProfile
}

export interface ProcInboxDelivery {
  /**
   * `child`: a child process ended (`pid`, its wait `status`); `output`: what child processes wrote
   * to the standard output (`fd` 1) or error (`fd` 2) they share with this one.
   */
  readonly kind: 'stdin' | 'message' | 'signal' | 'http' | 'timer' | 'child' | 'output'
  readonly pid?: number
  readonly status?: number
  readonly fd?: number
  readonly requestId?: string
  readonly data?: string
  readonly signal?: string
  readonly signo?: number
  readonly author?: string
  readonly opId?: string
  readonly timestampMs?: number
}

type BuiltinFd = 'stdin' | 'stdout' | 'stderr' | 'preopen' | 'chronolog'
interface StoredOpenFd {
  readonly builtin?: BuiltinFd
  readonly fd: number
  readonly path: string
  readonly offset: number
  readonly writable: boolean
  readonly append: boolean
  readonly dirty: boolean
  /** A file's content, which the checkpoint links. Without it the file is opened again where it is: a package's, or an unchanged Chronolog virtual one. */
  readonly content?: StoredContent
  /** A control file's target: it is not looked up again. */
  readonly control?: ControlFile
  readonly directory?: true
  readonly detached?: true
  /** `/dev/chronolog`: its answer, read up to `offset`. */
  readonly answerBase64?: string
  /** `/dev/chronolog`: a request written in part. */
  readonly requestBase64?: string
  /** `/dev/chronolog`: the HTTP wait whose receipt it reads next. */
  readonly http?: Readonly<Record<string, JsonValue>>
}

export interface ProcTtySpec {
  readonly cols: number
  readonly rows: number
  readonly raw?: boolean
  readonly blockingStdin?: boolean
}

type TopicWrites = Record<string, TopicWrite[]>

/**
 * What the writes to topics of one step may take of its output (`WASI_PROC_V3_OUTPUT_LIMITS`), whose
 * texts are cut to what is left. A call there is no room for fails. A program that wrote
 * STEP_WRITES_ENOUGH goes on in a next step, which has all the room again.
 */
const STEP_WRITES_LIMITS = { maxBytes: 57_344, maxNodes: 7168, maxDepth: 32 }
const STEP_WRITES_ENOUGH = { ...STEP_WRITES_LIMITS, maxBytes: 16_384, maxNodes: 2048 }
/**
 * The drive paths a step changes before the program goes on in the next one, where its request names
 * none (`paths`, which a process tree works out from what one fact may spend in its domain).
 */
const STEP_PATHS_ENOUGH = 600
const writesFit = (writes: TopicWrites, limits: typeof STEP_WRITES_LIMITS): boolean => {
  try { canonicalJson(writes as unknown as JsonValue, limits) } catch (error) {
    if (error instanceof ProtocolError) return false
    throw error
  }
  return true
}

interface StoredWasiHostState {
  readonly httpResultBase64?: string
  readonly args: readonly string[]
  readonly env: Readonly<Record<string, string>>
  readonly cwd: string
  readonly stdinBase64: string
  readonly stdinOffset: number
  /** What the process wrote to each stream; past `KEPT_STDIO_BYTES`, the last part of it. */
  readonly stdoutBase64: string
  readonly stderrBase64: string
  /** How many bytes came before that part (absent: none). */
  readonly stdoutDropped?: number
  readonly stderrDropped?: number
  readonly rngCounter: number
  readonly inbox: readonly ProcInboxDelivery[]
  /** The files on the drive by path, which the checkpoint links. */
  readonly overlayFiles: Readonly<Record<string, StoredContent>>
  /** What the process changed in `/src`, which lands as one commit when it ends. */
  readonly src?: SourceWork
  readonly deletedPaths: readonly string[]
  readonly overlayDirs?: readonly string[]
  readonly flushedPaths?: readonly string[]
  readonly openFds?: readonly StoredOpenFd[]
  readonly ext?: StoredWasiExt
  readonly aliases?: readonly [number, number][]
  readonly nextFd?: number
  readonly tty?: ProcTtySpec
  /** The guest's terminal mode, its unfinished canonical line and end-of-file marks in `stdinBase64`. */
  readonly terminal?: StoredTerminal
  /** O_NONBLOCK set on standard input: an empty read answers EAGAIN instead of waiting. */
  readonly stdinNonblock?: true
  readonly frame?: JsonValue | null
  /**
   * The operation time (ms) the monotonic clock last counted from, kept once the guest has read
   * that clock: a later step counts from the later of it and its own operation time, so the
   * clock never runs back, whatever time a later operation carries.
   */
  readonly clockMs?: number
}

/** Whether every file `state` keeps has its content among the checkpoint's `links`, or is opened again where it is. */
function keepsItsFiles(state: StoredWasiHostState, links: ReadonlySet<string>): boolean {
  return [...Object.values(state.overlayFiles), ...[...state.src?.files ?? [], ...(state.src?.forks ?? []).flatMap(fork => fork.files)].flatMap(file => file.content ?? [])].every(content => isStoredContent(content, links)) &&
    (state.openFds ?? []).every(fd => fd.content !== undefined ? isStoredContent(fd.content, links)
      : fd.builtin !== undefined || fd.directory === true || (!fd.dirty && (fd.path.startsWith('/pkg/') || ChronologFs.split(fd.path) !== null)))
}

interface StoredTerminal {
  readonly termios: Termios
  readonly lineBase64: string
  readonly eofs: readonly number[]
  readonly breaks: readonly number[]
}

// What the host keeps of a process, its files' content by reference. It is in the checkpoint's own
// node while that stays within 64 KiB (`wasiState`), else a blob the node links (`wasiStateRoot`).
const HOST_STATE_LIMITS = { maxBytes: 64 * 1024 * 1024, maxNodes: 65_536, maxDepth: 31 }

interface StoredMerkleCheckpoint {
  readonly format: typeof WASM_MERKLE_CHECKPOINT_FORMAT
  readonly commitment: string
  readonly entry: string
  readonly argsBase64: string
  readonly fuelPolicy: 'lifetime' | 'per-transition'
  readonly maxFuel: number
  readonly quantumFuel: number
  readonly index: string
  readonly cumulativeFuelUsed: string
  readonly memoryRoot: string
  readonly memoryBytes: number
  readonly stackRoot: string
  readonly globalsBase64: string
  /**
   * A dynamic process's loaded set (docs/WASI_DYNAMIC_LINKING.md): canonical CBOR `[link row as the
   * runtime encodes it, [program ref of each side module, in load order]]`, linking those programs.
   */
  readonly linkRoot?: string
  /** The process's `/tmp` (`chronolog-proc-tmp/v2`), when it holds anything. */
  readonly tmpRoot?: string
  /** A WASI process's host state: here, or as a blob where the checkpoint would grow too large. */
  readonly wasiState?: StoredWasiHostState
  readonly wasiStateRoot?: string
}

/** A child a sliced job started as a process of its own: the process tree runs it. */
export interface WasiProcV3QuantumSpawn {
  /** Its PID in the parent's namespace, which `waitpid` names. */
  readonly pid: number
  /** The package command it runs (`/pkg/<command>`), by its stoppable build. */
  readonly command: string
  readonly argv: readonly string[]
  readonly env: Readonly<Record<string, string>>
  readonly cwd: string
  /** The least of its package's `tool.limits.maxFuel` and the fuel it is started with: its budget when less than what the parent has left. */
  readonly maxFuel?: number
  /** Its standard streams that are ends of pipes between processes (the others are the job's). */
  readonly stdio?: readonly SharedStdio[]
}

/** What a quantum leaves of a pipe between processes (`SharedPipeReport`), its bytes stored as content. */
export interface WasiProcV3QuantumPipe {
  readonly id: string
  /** The bytes it holds (a content ref), or null when empty. */
  readonly dataRef: string | null
  readonly bytes: number
  /** Whether this process still holds the read end, and the write end. */
  readonly read: boolean
  readonly write: boolean
}

export interface WasiProcV3QuantumOutput {
  readonly status: 'suspended' | 'exited'
  /** `pipe`: a read or write on a pipe between processes waits for another process. */
  readonly waitReason?: 'quantum' | 'input' | 'stdin' | 'child' | 'pipe' | `http:${string}`
  /** With waitReason `child`: the child process `waitpid` waits for. */
  readonly waitPid?: number
  /** Children this quantum started as processes. */
  readonly spawned?: readonly WasiProcV3QuantumSpawn[]
  /** The pipes between processes this process held an end of. */
  readonly pipes?: readonly WasiProcV3QuantumPipe[]
  /**
   * A child running inside the step would have waited on a pipe between processes: the step was
   * given up (`checkpointRoot` is the one it began from) and runs again once the pipe changes.
   */
  readonly rewound?: true
  /** With `quantum.procIds`, or when it started a child process: the PID its next child would get. */
  readonly nextPid?: number
  /** Signals this quantum's terminal input raised (Ctrl-C): the whole foreground group gets them. */
  readonly ttySignals?: readonly number[]
  readonly httpRequest?: Readonly<Record<string, JsonValue>>
  readonly openFds?: readonly number[]
  readonly writes?: TopicWrites
  readonly waitTimeoutMs?: number | null
  readonly exitCode?: number
  /** The signal whose default action ended the process at a quantum boundary (`exitCode` is 128 + it). */
  readonly signal?: number
  readonly value?: JsonValue
  /** All the process wrote so far, and what this step added to stdout: the last part of each where the output would not fit (`fitStepOutput`). */
  readonly stdout?: string
  readonly stdoutDelta?: string
  readonly stderr?: string
  /** The bytes of the whole stream, or of all this step added; present only where the text beside it was cut. */
  readonly stdoutBytes?: number
  readonly stdoutDeltaBytes?: number
  readonly stderrBytes?: number
  /** With `stdoutDeltaBytes`: a blob of the bytes this step wrote to stdout (of more than 4 MiB, the last 4 MiB). */
  readonly stdoutDeltaRef?: string
  readonly frame?: JsonValue | null
  readonly commands?: readonly { readonly command: string; readonly arguments: Readonly<Record<string, JsonValue>> }[]
  readonly checkpointRoot?: string
  /** Its memory, where the step saved it: one that `checkpointRoot` only names with what it was given has none. */
  readonly memoryRoot?: string
  readonly stepIndex: number
  readonly cumulativeFuelUsed: string
  readonly quantumFuelUsed: number
  readonly remainingInbox?: number
  /** The terminal mode as the terminal shows it: `raw` without ICANON, `echo` with ECHO. */
  readonly tty?: { readonly raw?: true; readonly echo?: true }
  readonly usage: UsageVector
}

/** Store a compiled continuation program in CAS: a manifest linking the Wasm binary, what it is resumed with and the entries table. */
export async function putWasmContinuationProgram(
  cas: ContentAddressedStore,
  program: WasmContinuationProgram,
  partition: CasPartition = 'public',
): Promise<string> {
  const moduleBlob = await putBlobDag(cas, program.bytes, partition)
  const moduleCasHash = moduleBlob.hash
  const { hash: preparedCasHash } = await putBlobDag(cas, program.prepared, partition)
  const entriesBlob = await putBlobDag(cas, utf8(canonicalJson(program.entries as unknown as JsonValue, CONTINUATION_ENTRIES_LIMITS)), partition)
  const manifest: StoredContinuationManifest = {
    format: WASM_CONTINUATION_CAS_FORMAT,
    transform: program.format,
    sourceHash: program.sourceHash,
    moduleHash: program.moduleHash,
    moduleRef: casRef(moduleCasHash),
    preparedHash: program.preparedHash,
    preparedRef: casRef(preparedCasHash),
    maxMemoryBytes: program.maxMemoryBytes,
    stackMemoryBytes: program.stackMemoryBytes,
    globals: program.globals,
    entriesRef: casRef(entriesBlob.hash),
    maxCounterBytes: program.maxCounterBytes,
    ...(program.profile !== undefined ? { profile: program.profile } : {}),
  }
  const hash = await cas.put(utf8(canonicalJson(manifest as unknown as JsonValue)), [moduleCasHash, preparedCasHash, entriesBlob.hash], partition)
  return casRef(hash)
}

/**
 * Programs read from each store, by partition and ref: a resident process resumes the same
 * program at every step and restarts a step after each fault, and a large one (CPython's is
 * 24 MiB) is read and reassembled from its blob only once. So is each library it loaded: a step reads
 * them all, dozens for one that imports scipy, so the bound is their bytes. Scoped to the store, which
 * already holds the bytes under the same access.
 */
const readPrograms = new WeakMap<ContentAddressedStore, Map<string, WasmContinuationProgram>>()
const READ_PROGRAM_BYTES = 256 * 1024 * 1024

function readProgram(cas: ContentAddressedStore, programRef: string, partition: CasPartition | 'any'): WasmContinuationProgram | undefined {
  const key = `${partition}:${programRef}`
  const programs = readPrograms.get(cas)
  const hit = programs?.get(key)
  if (hit !== undefined) {
    programs!.delete(key)
    programs!.set(key, hit)
  }
  return hit
}

function keepProgram(cas: ContentAddressedStore, programRef: string, partition: CasPartition | 'any', program: WasmContinuationProgram): WasmContinuationProgram {
  freezeContinuationProgram(program)
  let programs = readPrograms.get(cas)
  if (programs === undefined) readPrograms.set(cas, programs = new Map<string, WasmContinuationProgram>())
  programs.set(`${partition}:${programRef}`, program)
  let bytes = 0
  for (const kept of programs.values()) bytes += kept.bytes.byteLength
  for (const [key, kept] of programs) {
    if (bytes <= READ_PROGRAM_BYTES || kept === program) break
    programs.delete(key)
    bytes -= kept.bytes.byteLength
  }
  return program
}

const MAX_STREAMED_BLOBS = 4
const MAX_STREAMED_BLOB_TOTAL_BYTES = 64 * 1024 * 1024
const streamedBlobBytes = new Map<string, Uint8Array>()
const streamedBlobInflight = new Map<string, Promise<Uint8Array | null>>()
let streamedBlobTotalBytes = 0

interface StreamedMemoryEntry {
  readonly bytes: Uint8Array
  readonly pageSize: number
  readonly leafPages: ReadonlyMap<string, number>
  readonly structureNodes?: readonly { readonly hash: string; readonly encoded: Uint8Array }[]
  readonly allHashes?: readonly string[]
}

const MAX_STREAMED_MEMORY_IMAGES = 2
const MAX_STREAMED_MEMORY_TOTAL_BYTES = 128 * 1024 * 1024
const streamedMemoryImages = new Map<string, StreamedMemoryEntry>()
const streamedMemoryInflight = new Map<string, Promise<StreamedMemoryEntry | null>>()
let streamedMemoryTotalBytes = 0

function rememberStreamedMemory(
  rootHash: string,
  bytes: Uint8Array,
  leafPages?: readonly (readonly [string, number])[] | ReadonlyMap<string, number>,
  pageSize: number = CHECKPOINT_PAGE_SIZE,
  structureNodes?: readonly { readonly hash: string; readonly encoded: Uint8Array }[],
  allHashes?: readonly string[],
): StreamedMemoryEntry {
  const existing = streamedMemoryImages.get(rootHash)
  if (existing !== undefined) {
    streamedMemoryImages.delete(rootHash)
    streamedMemoryTotalBytes -= existing.bytes.byteLength
  }
  const map: ReadonlyMap<string, number> = leafPages instanceof Map
    ? leafPages
    : leafPages !== undefined
      ? new Map(leafPages)
      : existing?.leafPages ?? new Map<string, number>()
  const keptStructure = structureNodes ?? existing?.structureNodes
  const keptAllHashes = allHashes ?? existing?.allHashes
  const entry: StreamedMemoryEntry = {
    bytes,
    pageSize,
    leafPages: map,
    ...(keptStructure !== undefined ? { structureNodes: keptStructure } : {}),
    ...(keptAllHashes !== undefined ? { allHashes: keptAllHashes } : {}),
  }
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_STREAMED_MEMORY_TOTAL_BYTES) return entry
  streamedMemoryImages.set(rootHash, entry)
  streamedMemoryTotalBytes += bytes.byteLength
  while (streamedMemoryImages.size > MAX_STREAMED_MEMORY_IMAGES || streamedMemoryTotalBytes > MAX_STREAMED_MEMORY_TOTAL_BYTES) {
    const oldestKey = streamedMemoryImages.keys().next().value
    if (oldestKey === undefined) break
    const oldest = streamedMemoryImages.get(oldestKey)!
    streamedMemoryImages.delete(oldestKey)
    streamedMemoryTotalBytes -= oldest.bytes.byteLength
  }
  return entry
}

function lookupStreamedLeaf(hash: string): Uint8Array | null {
  for (const entry of streamedMemoryImages.values()) {
    const pageIdx = entry.leafPages.get(hash)
    if (pageIdx === undefined) continue
    const start = pageIdx * entry.pageSize
    const end = Math.min(start + entry.pageSize, entry.bytes.byteLength)
    if (end - start === entry.pageSize) return entry.bytes.subarray(start, end)
    const padded = new Uint8Array(entry.pageSize)
    padded.set(entry.bytes.subarray(start, end), 0)
    return padded
  }
  return null
}

/** Install a verified flat `MerklePageFile` memory image shared from the host thread. */
export function installStreamedMerkleMemory(
  rootHash: string,
  bytes: Uint8Array,
  leafPages?: readonly (readonly [string, number])[],
): void {
  rememberStreamedMemory(rootHash, bytes, leafPages)
}

function rememberStreamedBlob(casHash: string, bytes: Uint8Array): void {
  const existing = streamedBlobBytes.get(casHash)
  if (existing !== undefined) {
    streamedBlobBytes.delete(casHash)
    streamedBlobTotalBytes -= existing.byteLength
  }
  if (bytes.byteLength > MAX_STREAMED_BLOB_TOTAL_BYTES) return
  streamedBlobBytes.set(casHash, bytes)
  streamedBlobTotalBytes += bytes.byteLength
  while (streamedBlobBytes.size > MAX_STREAMED_BLOBS || streamedBlobTotalBytes > MAX_STREAMED_BLOB_TOTAL_BYTES) {
    const oldestKey = streamedBlobBytes.keys().next().value
    if (oldestKey === undefined) break
    const oldest = streamedBlobBytes.get(oldestKey)!
    streamedBlobBytes.delete(oldestKey)
    streamedBlobTotalBytes -= oldest.byteLength
  }
}

export function clearWarmContinuationInstances(): void {
  clearWarmContinuationInstancesCore()
  streamedBlobBytes.clear()
  streamedBlobTotalBytes = 0
  streamedMemoryImages.clear()
  streamedMemoryTotalBytes = 0
}

async function collectStreamBytes(stream: ReadableStream<Uint8Array>, maxBytes = MAX_STREAMED_BLOB_TOTAL_BYTES): Promise<Uint8Array> {
  const reader = stream.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      total += value.byteLength
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined)
        throw new Error('WASI_PROC_V3_STREAM_BLOB_TOO_LARGE')
      }
      chunks.push(value)
    }
  } finally {
    reader.releaseLock()
  }
  if (chunks.length === 1) return chunks[0]!
  const out = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    out.set(chunk, offset)
    offset += chunk.byteLength
  }
  return out
}

async function sha256HexAsync(bytes: Uint8Array): Promise<string> {
  if (typeof globalThis.crypto?.subtle?.digest === 'function') {
    const view = bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength
      ? bytes.buffer as ArrayBuffer
      : bytes.slice().buffer
    const digest = await globalThis.crypto.subtle.digest('SHA-256', view)
    return bytesToHex(new Uint8Array(digest))
  }
  return bytesToHex(sha256Sync(bytes))
}

/**
 * Stream a stored continuation program's Wasm binary via a single raw HTTP blob stream
 * (`GET /getBlob?...&t=wasm`), running `WebAssembly.compileStreaming` in parallel with
 * cryptographic SHA-256 verification against `manifest.moduleHash` (rejecting any bit mismatch).
 * Returns `null` when the program is not a continuation manifest or the host does not serve blob streams.
 */
export async function warmWasiContinuationProgramFromStream(
  cas: ContentAddressedStore,
  programRef: string,
  fetchBlob: (rootHash: string, options?: { readonly mediaType?: 'wasm' | 'octet-stream' | 'pack'; readonly encoding?: 'gzip'; readonly signal?: AbortSignal }) => Promise<Response | null>,
  partition: CasPartition | 'any' = 'public',
  signal?: AbortSignal,
): Promise<{ readonly moduleHash: string; readonly module: WebAssembly.Module } | null> {
  if (!CAS_REF_RE.test(programRef)) return null
  const manifestHash = parseCasRef(programRef)
  const manifestNode = await cas.get(manifestHash, partition)
  if (manifestNode === null || continuationProgramMemory(manifestNode.bytes) === undefined) return null
  const parsed = continuationManifest(manifestNode)
  const moduleCasHash = parseCasRef(parsed.moduleRef!)
  const expectedModuleHash = parsed.moduleHash
  if (typeof expectedModuleHash !== 'string' || expectedModuleHash.length !== 64) return null

  const existing = readProgram(cas, programRef, partition)
  if (existing !== undefined) {
    const compiled = await precompileWasmContinuation(existing)
    if (compiled !== null) return compiled
  }

  const keepStreamed = async (module: Uint8Array): Promise<void> => {
    const rest = await readProgramRest(cas, parsed, partition).catch(() => null)
    if (rest !== null) keepProgram(cas, programRef, partition, continuationProgram(parsed, module, rest))
  }
  const cachedBytes = streamedBlobBytes.get(moduleCasHash)
  if (cachedBytes !== undefined) {
    if (!isContinuationAdmitted(cachedBytes)) return null
    const mod = await compileWasm(cachedBytes, 'wasi-continuation-stream-cached')
    installCompiledWasmContinuation(expectedModuleHash, mod)
    await keepStreamed(cachedBytes)
    return { moduleHash: expectedModuleHash, module: mod }
  }

  let compiledModule: WebAssembly.Module | null = null
  let tracked = streamedBlobInflight.get(moduleCasHash)
  if (tracked === undefined) {
    const streamTask = (async (): Promise<Uint8Array | null> => {
      const response = await fetchBlob(moduleCasHash, { mediaType: 'wasm', ...(signal !== undefined ? { signal } : {}) })
      if (response === null) return null
      const contentType = response.headers.get('content-type') ?? ''
      let fullBytes: Uint8Array
      let admitted: boolean
      if (response.body !== null && contentType.includes('application/wasm')) {
        const [compileStream, hashStream] = response.body.tee()
        const compileRes = new Response(compileStream, { headers: { 'content-type': 'application/wasm' } })
        const [compileResult, bytesResult] = await Promise.allSettled([
          compileWasmStreaming(compileRes, 'wasi-continuation-stream'),
          collectStreamBytes(hashStream),
        ])
        if (bytesResult.status === 'rejected') throw bytesResult.reason
        fullBytes = bytesResult.value
        const actualHash = await sha256HexAsync(fullBytes)
        if (actualHash !== expectedModuleHash) {
          throw new Error(`CAS_HASH_MISMATCH:${expectedModuleHash}`)
        }
        admitted = isContinuationAdmitted(fullBytes)
        if (compileResult.status === 'fulfilled') {
          compiledModule = compileResult.value
        } else if (admitted) {
          compiledModule = await compileWasm(fullBytes, 'wasi-continuation-stream-fallback')
        }
      } else {
        fullBytes = new Uint8Array(await response.arrayBuffer())
        const actualHash = await sha256HexAsync(fullBytes)
        if (actualHash !== expectedModuleHash) {
          throw new Error(`CAS_HASH_MISMATCH:${expectedModuleHash}`)
        }
        admitted = isContinuationAdmitted(fullBytes)
        if (admitted) compiledModule = await compileWasm(fullBytes, 'wasi-continuation-stream-buffer')
      }
      rememberStreamedBlob(moduleCasHash, fullBytes)
      // A module that is not admitted never counts as compiled: the step that runs it refuses it
      if (admitted && compiledModule !== null) installCompiledWasmContinuation(expectedModuleHash, compiledModule)
      return fullBytes
    })()
    const cleanup = (): void => {
      if (streamedBlobInflight.get(moduleCasHash) === streamTask) streamedBlobInflight.delete(moduleCasHash)
    }
    streamedBlobInflight.set(moduleCasHash, streamTask)
    void streamTask.then(cleanup, cleanup)
    tracked = streamTask
  }
  const bytes = await tracked
  if (bytes === null) return null
  // If the rest is already resident in CAS, assemble and pin the full program right away.
  await keepStreamed(bytes)
  if (!isContinuationAdmitted(bytes)) return null
  const module = compiledModule ?? await compileWasm(bytes, 'wasi-continuation-stream-join')
  installCompiledWasmContinuation(expectedModuleHash, module)
  return { moduleHash: expectedModuleHash, module }
}

/**
 * Stream a whole checkpoint `MerklePageFile` memory image via a single raw HTTP blob stream
 * (`GET /getBlob`), cryptographically verify its exact Merkle root via `reconstructMerklePageTree`
 * (rejecting any bit mismatch with `CAS_HASH_MISMATCH`), persist only the lightweight manifest +
 * interior tree nodes (~330 KiB for a 40 MiB image) into `cas` for O(dirty) CoW commits, and cache
 * the verified flat image in RAM. Returns `null` if the host does not serve blob streams.
 */
export async function warmMerkleMemoryFromStream(
  cas: ContentAddressedStore,
  memoryRootRef: string,
  expectedBytes: number | undefined,
  fetchBlob: (rootHash: string, options?: { readonly mediaType?: 'wasm' | 'octet-stream' | 'pack'; readonly encoding?: 'gzip'; readonly signal?: AbortSignal }) => Promise<Response | null>,
  partition: CasPartition = 'public',
  options?: {
    readonly signal?: AbortSignal
    readonly onHostHolds?: (hashes: readonly string[]) => void
  },
): Promise<{ readonly rootHash: string; readonly bytes: Uint8Array; readonly leafPages: readonly (readonly [string, number])[] } | null> {
  const rootHash = CAS_REF_RE.test(memoryRootRef) ? parseCasRef(memoryRootRef)
    : /^[0-9a-f]{64}$/u.test(memoryRootRef) ? memoryRootRef : null
  if (rootHash === null) return null
  if (expectedBytes !== undefined && (!Number.isSafeInteger(expectedBytes) || expectedBytes <= 0 || expectedBytes > MAX_STREAMED_MEMORY_TOTAL_BYTES)) {
    return null
  }
  const readPart: CasPartition | 'any' = partition === 'public' ? 'public' : 'any'
  const cached = streamedMemoryImages.get(rootHash)
  if (cached !== undefined && (expectedBytes === undefined || cached.bytes.byteLength === expectedBytes)) {
    if ((await cas.get(rootHash, readPart)) === null) {
      if (cached.structureNodes !== undefined) {
        await cas.putManyVerified(cached.structureNodes.map(node => ({ hash: node.hash, bytes: node.encoded, partition })))
        if (cached.allHashes !== undefined) options?.onHostHolds?.(cached.allHashes)
      } else {
        const tree = await reconstructMerklePageTree(cached.bytes, CHECKPOINT_PAGE_SIZE)
        if (tree.rootHash !== rootHash) throw new Error(`CAS_HASH_MISMATCH:${rootHash}`)
        await cas.putManyVerified(tree.structureNodes.map(node => ({ hash: node.hash, bytes: node.encoded, partition })))
        options?.onHostHolds?.(tree.allHashes)
      }
    }
    return { rootHash, bytes: cached.bytes, leafPages: [...cached.leafPages.entries()] }
  }
  let tracked = streamedMemoryInflight.get(rootHash)
  if (tracked === undefined) {
    const streamTask = (async (): Promise<StreamedMemoryEntry | null> => {
      const canGunzip = typeof DecompressionStream === 'function'
      const response = await fetchBlob(rootHash, {
        mediaType: 'octet-stream',
        ...(canGunzip ? { encoding: 'gzip' as const } : {}),
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      })
      if (response === null) return null
      const isGzip = response.headers.get(CAS_BLOB_ENCODING_HEADER) === 'gzip'
      let bodyStream = response.body
      if (isGzip) {
        if (!canGunzip) throw new Error('CAS_BLOB_ENCODING_UNSUPPORTED:gzip')
        const rawStream = bodyStream ?? new Response(await response.arrayBuffer()).body
        if (rawStream === null) throw new Error(`CAS_HASH_MISMATCH:${rootHash}`)
        bodyStream = rawStream.pipeThrough(new DecompressionStream('gzip'))
      }
      const bytes = bodyStream !== null
        ? await collectStreamBytes(bodyStream, MAX_STREAMED_MEMORY_TOTAL_BYTES)
        : new Uint8Array(await response.arrayBuffer())
      if (bytes.byteLength === 0 || bytes.byteLength > MAX_STREAMED_MEMORY_TOTAL_BYTES) {
        throw new Error(`CAS_HASH_MISMATCH:${rootHash}`)
      }
      if (expectedBytes !== undefined && bytes.byteLength !== expectedBytes) {
        throw new Error(`CAS_HASH_MISMATCH:${rootHash}`)
      }
      const tree = await reconstructMerklePageTree(bytes, CHECKPOINT_PAGE_SIZE)
      if (tree.rootHash !== rootHash) {
        throw new Error(`CAS_HASH_MISMATCH:${rootHash}`)
      }
      await cas.putManyVerified(tree.structureNodes.map(node => ({ hash: node.hash, bytes: node.encoded, partition })))
      options?.onHostHolds?.(tree.allHashes)
      return rememberStreamedMemory(
        rootHash,
        bytes,
        tree.leafPages,
        CHECKPOINT_PAGE_SIZE,
        tree.structureNodes.map(node => ({ hash: node.hash, encoded: node.encoded })),
        tree.allHashes,
      )
    })()
    const cleanup = (): void => {
      if (streamedMemoryInflight.get(rootHash) === streamTask) streamedMemoryInflight.delete(rootHash)
    }
    streamedMemoryInflight.set(rootHash, streamTask)
    void streamTask.then(cleanup, cleanup)
    tracked = streamTask
  }
  const entry = await tracked
  if (entry === null) return null
  // Ensure the caller's CAS (e.g. a branch overlay) also holds the lightweight structure root if it joined an inflight task.
  if ((await cas.get(rootHash, readPart)) === null) {
    if (entry.structureNodes !== undefined) {
      await cas.putManyVerified(entry.structureNodes.map(node => ({ hash: node.hash, bytes: node.encoded, partition })))
      if (entry.allHashes !== undefined) options?.onHostHolds?.(entry.allHashes)
    } else {
      const tree = await reconstructMerklePageTree(entry.bytes, CHECKPOINT_PAGE_SIZE)
      if (tree.rootHash !== rootHash) throw new Error(`CAS_HASH_MISMATCH:${rootHash}`)
      await cas.putManyVerified(tree.structureNodes.map(node => ({ hash: node.hash, bytes: node.encoded, partition })))
      options?.onHostHolds?.(tree.allHashes)
    }
  }
  return { rootHash, bytes: entry.bytes, leafPages: [...entry.leafPages.entries()] }
}

/**
 * Pre-load and pre-compile a stored continuation program in this thread's caches (`programs`,
 * `verifiedPrograms`, `compiled`) if its manifest is a continuation program already present in CAS.
 * Returns `false` cleanly for non-continuation (one-shot) Wasm blobs or unheld nodes.
 */
export async function warmWasiContinuationProgram(
  cas: ContentAddressedStore,
  programRef: string,
  partition: CasPartition | 'any' = 'public',
): Promise<{ readonly moduleHash: string; readonly module: WebAssembly.Module } | null> {
  if (!CAS_REF_RE.test(programRef)) return null
  const manifestHash = parseCasRef(programRef)
  const manifestNode = await cas.get(manifestHash, partition)
  if (manifestNode === null || continuationProgramMemory(manifestNode.bytes) === undefined) return null
  const program = await readContinuationProgram(cas, programRef, partition)
  return precompileWasmContinuation(program)
}

export async function readContinuationProgram(
  cas: ContentAddressedStore,
  programRef: string,
  partition: CasPartition | 'any',
  allowPrecompiled = false,
): Promise<WasmContinuationProgram> {
  const cached = readProgram(cas, programRef, partition)
  if (cached !== undefined && (allowPrecompiled || cached.bytes.byteLength > 0)) return cached
  return keepProgram(cas, programRef, partition, await readStoredContinuationProgram(cas, programRef, partition, allowPrecompiled))
}

interface ProgramRest { readonly entries: readonly ContinuationEntry[]; readonly prepared: Uint8Array }
/** What a stored program has beside its module. */
async function readProgramRest(cas: ContentAddressedStore, parsed: Partial<StoredContinuationManifest>, partition: CasPartition | 'any'): Promise<ProgramRest> {
  const read = async (ref: string): Promise<Uint8Array> => {
    const hash = parseCasRef(ref), bytes = await readBlobDag(cas, hash, partition)
    if (bytes === null) throw new MissingDependencyError(hash, 'cas')
    return bytes
  }
  const entries = continuationEntries(await read(parsed.entriesRef!))
  return { entries, prepared: await read(parsed.preparedRef!) }
}

/** The roots of what the stored program `manifest` has beside its module, which a host that streams the module leaves to fetch; undefined for any other node. */
export function continuationProgramRest(manifest: Uint8Array): readonly string[] | undefined {
  let parsed: Partial<StoredContinuationManifest> | null
  try { parsed = JSON.parse(decodeUtf8(manifest)) as Partial<StoredContinuationManifest> | null } catch { return undefined }
  const refs = [parsed?.entriesRef, parsed?.preparedRef]
  return parsed?.format === WASM_CONTINUATION_CAS_FORMAT && refs.every(ref => typeof ref === 'string' && CAS_REF_RE.test(ref)) ? refs.map(ref => parseCasRef(ref!)) : undefined
}

async function readStoredContinuationProgram(
  cas: ContentAddressedStore,
  programRef: string,
  partition: CasPartition | 'any',
  allowPrecompiled = false,
): Promise<WasmContinuationProgram> {
  const manifestHash = parseCasRef(programRef)
  const manifestNode = await cas.get(manifestHash, partition)
  if (manifestNode === null) throw new MissingDependencyError(manifestHash, 'cas')
  const parsed = continuationManifest(manifestNode)
  const moduleCasHash = parseCasRef(parsed.moduleRef!)
  const rest = await readProgramRest(cas, parsed, partition)
  if (allowPrecompiled && typeof parsed.moduleHash === 'string' && hasCompiledWasmContinuation(parsed.moduleHash)) {
    const cachedBytes = streamedBlobBytes.get(moduleCasHash)
    if (cachedBytes !== undefined) return continuationProgram(parsed, cachedBytes, rest)
    return markPrecompiledContinuationProgram(continuationProgram(parsed, new Uint8Array(0), rest))
  }
  let modBytes = streamedBlobBytes.get(moduleCasHash) ?? null
  if (modBytes === null) {
    const inflight = streamedBlobInflight.get(moduleCasHash)
    if (inflight !== undefined) modBytes = await inflight.catch(() => null)
  }
  if (modBytes === null) modBytes = await readBlobDag(cas, moduleCasHash, partition)
  if (modBytes === null) throw new MissingDependencyError(moduleCasHash, 'cas')
  return continuationProgram(parsed, modBytes, rest)
}

/**
 * The memory maximum compiled into the stored continuation program `bytes`, or undefined when the
 * node is not one (a Wasm blob a one-shot run starts).
 */
export function continuationProgramMemory(bytes: Uint8Array): number | undefined {
  if (bytes[0] !== 0x7b) return undefined
  let parsed: Partial<StoredContinuationManifest>
  try {
    parsed = JSON.parse(decodeUtf8(bytes)) as Partial<StoredContinuationManifest>
  } catch {
    return undefined
  }
  if (parsed === null || typeof parsed !== 'object' || parsed.format !== WASM_CONTINUATION_CAS_FORMAT) return undefined
  if (!Number.isSafeInteger(parsed.maxMemoryBytes)) throw new Error('WASI_PROC_V3_CONTINUATION_PROGRAM_INVALID')
  return parsed.maxMemoryBytes
}

/**
 * Admit a resident process's program under a descriptor: its compiled memory maximum must fit the
 * descriptor's cap. The maximum is compiled in, so it cannot be clamped as a package's can; a
 * descriptor that names a larger program is a configuration error, never a process outcome.
 */
export function assertContinuationProgramAdmitted(programMaxMemoryBytes: number, descriptorMaxMemoryBytes: number): void {
  if (programMaxMemoryBytes > descriptorMaxMemoryBytes) throw new Error('WASI_PROC_V3_PROGRAM_MEMORY_EXCEEDS_DESCRIPTOR')
}

function continuationManifest(node: { readonly bytes: Uint8Array; readonly links: readonly string[] }): Partial<StoredContinuationManifest> {
  const parsed = JSON.parse(decodeUtf8(node.bytes)) as Partial<StoredContinuationManifest>
  const linked = (ref: unknown): boolean => typeof ref === 'string' && CAS_REF_RE.test(ref) && node.links.includes(parseCasRef(ref))
  // Its blobs are linked, so a fetch of the manifest's closure brings them
  if (parsed.format !== WASM_CONTINUATION_CAS_FORMAT || !linked(parsed.moduleRef) || !linked(parsed.preparedRef) || !linked(parsed.entriesRef)) {
    throw new Error('WASI_PROC_V3_CONTINUATION_PROGRAM_INVALID')
  }
  return parsed
}

/**
 * A stored entries table, bounded: at most `MAX_CONTINUATION_ENTRIES` entries of a name and numeric
 * parameter and result types, in the canonical encoding `putWasmContinuationProgram` writes (so
 * one table has one ref).
 */
export function continuationEntries(bytes: Uint8Array): ContinuationEntry[] {
  const invalid = () => new Error('WASI_PROC_V3_CONTINUATION_PROGRAM_INVALID')
  if (bytes.length > CONTINUATION_ENTRIES_LIMITS.maxBytes) throw invalid()
  const text = decodeUtf8(bytes)
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    throw invalid()
  }
  if (!Array.isArray(parsed) || parsed.length > MAX_CONTINUATION_ENTRIES) throw invalid()
  const types = (value: unknown) => Array.isArray(value) && value.every(t => CONTINUATION_NUMERIC_TYPES.has(t))
  for (const e of parsed as Partial<ContinuationEntry>[]) {
    if (e === null || typeof e !== 'object' || Array.isArray(e) || Object.keys(e).length !== 3 || typeof e.name !== 'string' ||
        !types(e.params) || !types(e.results)) throw invalid()
  }
  if (canonicalJson(parsed as JsonValue, CONTINUATION_ENTRIES_LIMITS) !== text) throw invalid()
  return parsed as ContinuationEntry[]
}

function continuationProgram(parsed: Partial<StoredContinuationManifest>, modBytes: Uint8Array, { entries, prepared }: ProgramRest): WasmContinuationProgram {
  return {
    format: parsed.transform!,
    sourceHash: parsed.sourceHash!,
    moduleHash: parsed.moduleHash!,
    bytes: modBytes,
    preparedHash: parsed.preparedHash!,
    prepared,
    maxMemoryBytes: parsed.maxMemoryBytes!,
    stackMemoryBytes: parsed.stackMemoryBytes!,
    globals: parsed.globals!,
    entries,
    maxCounterBytes: parsed.maxCounterBytes!,
    ...(parsed.profile !== undefined ? { profile: continuationProfile(parsed.profile) } : {}),
  }
}

function continuationProfile(value: unknown): ContinuationProfile {
  const p = value as Partial<ContinuationProfile> | null
  if (p === null || typeof p !== 'object' || Array.isArray(p) || Object.keys(p).length !== 2 || typeof p.compiler !== 'string' ||
      (p.polls !== 'io' && p.polls !== 'io+fuel')) {
    throw new Error('WASI_PROC_V3_CONTINUATION_PROGRAM_INVALID')
  }
  return { compiler: p.compiler, polls: p.polls }
}

/**
 * The continuation program `compileWasmContinuation(source, options)` gives, without compiling it
 * when `builds` holds it (`ProgramBuilds`: this device's builds, the claims it trusts): a found
 * build is fetched (`fetch`), checked (`isContinuationBuildOf`) and taken; otherwise this device
 * compiles, stores the program and hands it to `builds`. For a main or job program, a pip-installed
 * extension, or a sliced run's `io` build. `compiled` says which it was.
 */
export async function buildContinuationProgram(options: {
  readonly cas: ContentAddressedStore
  readonly partition: CasPartition
  readonly source: Uint8Array
  readonly compile: WasmContinuationCompileOptions
  readonly builds?: ProgramBuilds
  /** Fetch nodes this device lacks (a session's `fetchContent`); without it a missing node throws `MissingDependencyError`. */
  readonly fetch?: (hashes: readonly string[]) => Promise<void>
}): Promise<{ readonly key: string; readonly program: WasmContinuationProgram; readonly programRef: string; readonly compiled: boolean }> {
  const { cas, partition, source, compile, builds } = options
  const sourceHash = bytesToHex(sha256Sync(source))
  const key = continuationBuildKey(sourceHash, compile)
  const stored = builds?.find(key)
  if (stored !== undefined) {
    const programRef = casRef(stored)
    let program: WasmContinuationProgram | undefined
    for (let tries = 0; program === undefined && tries < 8; tries++) {
      try { program = await readContinuationProgram(cas, programRef, partition === 'public' ? 'public' : 'any') } catch (error) {
        if (!(error instanceof MissingDependencyError) || options.fetch === undefined) {
          if (error instanceof MissingDependencyError) throw error
          break
        }
        await options.fetch([error.hash])
      }
    }
    if (program !== undefined && isContinuationBuildOf(program, sourceHash, compile)) return { key, program, programRef, compiled: false }
  }
  const program = await compileWasmContinuation(source, compile)
  const programRef = await putWasmContinuationProgram(cas, program, partition)
  builds?.built(key, programRef, WASM_CONTINUATION_BUILD_FORMAT)
  return { key, program, programRef, compiled: true }
}

/**
 * Side module builds this process compiled, by key (`sideBuildKey`), in memory: every executing
 * replica derives the same program from the same bytes, so a build is made once per replica, and
 * once per device across runs when `builds` keeps it.
 */
const sideBuilds = new Map<string, WasmContinuationProgram>()
/** Builds compiled here that no run has kept yet (one that compiled it was interrupted): the next run keeps them. */
const unkept = new Set<string>()
/**
 * Builds taken instead of compiled, with the stored program each came from: apart from those made
 * here, so a run gets one only when its own builds name that program again.
 */
const takenSideBuilds = new Map<string, { readonly root: string; readonly program: WasmContinuationProgram }>()
/** A file named as a library a program may load. */
const LIBRARY_RE = /\.so(?:\.\d+)*$/u
const NO_PINS: ReadonlyMap<string, string> = new Map()

/** Forget the side module builds of this process (tests of `ProgramBuilds`). */
export function clearSideBuilds(): void {
  sideBuilds.clear()
  unkept.clear()
  takenSideBuilds.clear()
}

/**
 * The side module builds of one step, over its attempts. A `dlopen` that needs a build nothing here
 * holds pauses the step, or stops it where it cannot pause; the step asks `builds` for it (the build the
 * run's packages pin, `pinned`, this device's own, or a claimed one it trusts), fetches it whole,
 * and goes on or starts again. Without one it compiles the module.
 */
class StepSideBuilds {
  /** What was asked for: the build to take, or null for one to compile. */
  readonly #answers = new Map<string, WasmContinuationProgram | null>()
  /** Compiled here and not kept yet, by build key. */
  readonly #made = new Map<string, WasmContinuationProgram>()
  readonly #readPart: CasPartition | 'any'
  constructor(
    readonly builds: WasiProgramBuilds | undefined, readonly pinned: ReadonlyMap<string, string>,
    readonly cas: ContentAddressedStore, readonly partition: CasPartition,
  ) { this.#readPart = partition === 'public' ? 'public' : 'any' }

  /** Before the step's first attempt: the builds earlier steps took that this one may take too, so its `dlopen`s need not stop it. */
  async prepare(): Promise<void> {
    if (this.builds === undefined && this.pinned.size === 0) return
    await Promise.all([...takenSideBuilds].map(async ([key, { root, program }]) => {
      if (await this.#find(key) === root) this.#answers.set(key, program)
    }))
  }

  take(main: WasmContinuationProgram, side: SideModule): WasmContinuationProgram {
    const key = sideBuildKey(main, side.hash)
    let built = sideBuilds.get(key)
    if (built === undefined) {
      if (this.builds !== undefined || this.pinned.has(key)) {
        const answer = this.#answers.get(key)
        if (answer === undefined) {
          throw new PendingWasmCompileError(async () => { this.#answers.set(key, await this.#load(key, main, side.hash)) }, () => { this.#answers.set(key, null) })
        }
        if (answer !== null) return answer
      }
      perfCount('wasm-continuation.side-build')
      built = compileWasmContinuationSide(main, side.bytes)
      sideBuilds.set(key, built)
      unkept.add(key)
      if (sideBuilds.size > MAX_CACHED_LIBRARIES) {
        const oldest = sideBuilds.keys().next().value!
        sideBuilds.delete(oldest)
        unkept.delete(oldest)
      }
    }
    if (unkept.has(key)) this.#made.set(key, built)
    return built
  }

  async #find(key: string): Promise<string | undefined> {
    const pinned = this.pinned.get(key), ref = this.builds === undefined ? pinned : await this.builds.find(key, pinned)
    return ref === undefined ? undefined : CAS_REF_RE.test(ref) ? parseCasRef(ref) : ref
  }

  /**
   * The build to take for `key`, compiled by the engine: none when there is none, or it is another
   * build than the key names. A claimed build is on the log, so one that is not here yet stops the
   * step until it is. A pinned one is only its image's promise: a host that lacks it costs a compile.
   */
  async #load(key: string, main: WasmContinuationProgram, sideHash: string): Promise<WasmContinuationProgram | null> {
    const root = await this.#find(key)
    if (root === undefined) return null
    let program: WasmContinuationProgram
    try { program = await readContinuationProgram(this.cas, casRef(root), this.#readPart) } catch (error) {
      // One this device made for a private step stays there: a public one makes its own
      if (error instanceof MissingDependencyError && this.pinned.get(key) !== casRef(root) && await this.cas.get(root, 'any') === null) throw error
      return null
    }
    if (!isContinuationBuildOf(program, sideHash, sideCompileOptions(main))) return null
    await precompileSideModule(program)
    perfCount('wasm-continuation.side-build-taken')
    takenSideBuilds.delete(key)
    takenSideBuilds.set(key, { root, program })
    if (takenSideBuilds.size > MAX_CACHED_LIBRARIES) takenSideBuilds.delete(takenSideBuilds.keys().next().value!)
    return program
  }

  /** What the step compiled outlives it: the next `dlopen` of the same build, here or elsewhere, takes it. */
  async keep(): Promise<void> {
    if (this.builds === undefined) return
    for (const [key, side] of this.#made) {
      await this.builds.built(key, await putWasmContinuationProgram(this.cas, side, this.partition), WASM_CONTINUATION_BUILD_FORMAT)
      unkept.delete(key)
    }
  }
}

/**
 * Fault a checkpoint memory file's whole graph (manifest, interior nodes, pages) into the retained
 * cache level by level, 64 nodes at a time, so a cold resume costs one pass over the image instead
 * of one restart per missing page. Bounded by the nodes a `memoryBytes` image can have; the first
 * missing node, in level order, is reported as the missing dependency.
 */
async function hydrateMerkleMemory(cas: ContentAddressedStore, rootHash: string, memoryBytes: number, partition: CasPartition | 'any'): Promise<void> {
  const pages = Math.ceil(memoryBytes / CHECKPOINT_PAGE_SIZE)
  const maxNodes = 2 * pages + 8
  const seen = new Set<string>([rootHash])
  let level = [rootHash]
  while (level.length > 0) {
    const next: string[] = []
    for (let at = 0; at < level.length; at += 128) {
      const batch = level.slice(at, at + 128)
      const toLoad = batch.filter(hash => lookupStreamedLeaf(hash) === null)
      const loaded = toLoad.length > 0 ? await cas.ensureLoadedMany(toLoad, partition) : []
      for (const [i, hash] of toLoad.entries()) {
        const node = loaded[i] ? cas.getSyncView(hash, partition) : null
        if (node === null) throw new MissingDependencyError(hash, 'cas')
        for (const link of node.links) {
          if (seen.has(link)) continue
          if (seen.size >= maxNodes) throw new Error('WASI_PROC_V3_MERKLE_MEMORY_GRAPH_LIMIT')
          seen.add(link)
          next.push(link)
        }
      }
    }
    level = next
  }
}

// Bounded per-CAS cache of recently produced eager memory images so multi-step
// `interact` bursts avoid re-reading 1000+ Merkle CAS pages between consecutive steps.
// Scoped to the exact CAS instance so missing nodes on another CAS still fault normally.
const MEMORY_CACHE_MAX_BYTES = 128 * 1024 * 1024
const MEMORY_CACHE_MAX_ENTRIES = 2
const memoryImageCaches = new WeakMap<ContentAddressedStore, { map: Map<string, Uint8Array>; bytes: number }>()
function getCachedMemoryImage(cas: ContentAddressedStore, key: string): Uint8Array | undefined {
  const entry = memoryImageCaches.get(cas)
  const hit = entry?.map.get(key)
  if (hit === undefined) return undefined
  entry!.map.delete(key)
  entry!.map.set(key, hit)
  return hit
}
function keepCachedMemoryImage(cas: ContentAddressedStore, key: string, bytes: Uint8Array): void {
  if (bytes.byteLength === 0 || bytes.byteLength > MEMORY_CACHE_MAX_BYTES) return
  let entry = memoryImageCaches.get(cas)
  if (entry === undefined) memoryImageCaches.set(cas, entry = { map: new Map(), bytes: 0 })
  const prev = entry.map.get(key)
  if (prev !== undefined) { entry.bytes -= prev.byteLength; entry.map.delete(key) }
  while ((entry.map.size >= MEMORY_CACHE_MAX_ENTRIES || entry.bytes + bytes.byteLength > MEMORY_CACHE_MAX_BYTES) && entry.map.size > 0) {
    const [oldestKey, oldest] = entry.map.entries().next().value!
    entry.map.delete(oldestKey)
    entry.bytes -= oldest.byteLength
  }
  entry.map.set(key, bytes)
  entry.bytes += bytes.byteLength
}

async function readMerkleMemory(
  cas: ContentAddressedStore,
  memoryRootRef: string,
  memoryBytes: number,
  partition: CasPartition,
): Promise<Uint8Array> {
  const rootHash = parseCasRef(memoryRootRef)
  if (memoryBytes === 0) return new Uint8Array(0)
  const readPart: CasPartition | 'any' = partition === 'public' ? 'public' : 'any'
  const streamed = streamedMemoryImages.get(rootHash)
  if (streamed !== undefined && streamed.bytes.byteLength === memoryBytes && (await cas.get(rootHash, readPart)) !== null) {
    return streamed.bytes
  }
  const cacheKey = `${partition}:${rootHash}:${memoryBytes}`
  const cached = getCachedMemoryImage(cas, cacheKey)
  if (cached !== undefined && (await cas.get(rootHash, readPart)) !== null) return cached
  const release = cas.retainReads()
  try {
    // The previous image is also the base the next checkpoint is written over: while the run
    // holds its reads, its graph stays retained for writeDirtyMerkleMemory.
    await hydrateMerkleMemory(cas, rootHash, memoryBytes, readPart)
    for (let attempt = 0; attempt < 256; attempt++) {
      try {
        const pf = new MerklePageFile({
          dbRoot: rootHash,
          cas,
          partition,
          pageSize: CHECKPOINT_PAGE_SIZE,
          onMissingCas: h => { throw new MissingDependencyError(h, 'cas') },
          readLeaf: lookupStreamedLeaf,
        })
        const image = pf.readRange(0, memoryBytes)
        keepCachedMemoryImage(cas, cacheKey, image)
        return image
      } catch (err) {
        if (err instanceof MissingDependencyError) {
          const loaded = await cas.ensureLoaded(err.hash, readPart)
          if (!loaded) throw err
          continue
        }
        throw err
      }
    }
    throw new Error('WASI_PROC_V3_MERKLE_MEMORY_READ_LIMIT')
  } finally {
    release()
  }
}

/** A checkpoint's memory image as a quantum resumed from it: whole, or filled page by page. */
interface PreviousMemory {
  readonly byteLength: number
  /** Retained full previous image enabling 64-bit word page comparison with zero subarray allocations. */
  readonly image?: Uint8Array
  /** An untouched lazy page still holds its original bytes. */
  readonly unchanged: (offset: number, page: Uint8Array) => boolean
}

/**
 * A resident program's image read page by page (docs/LAZY_MEMORY.md, B): `read` copies a page this
 * device holds, `fetch` brings pages one request per tree level (`prefetchMerklePages`), and `page`
 * reads one for comparing (throwing for a node not held, which `writeDirtyMerkleMemory` loads).
 */
function lazyMerkleMemory(
  cas: ContentAddressedStore, memoryRootRef: string, memoryBytes: number, partition: CasPartition,
  fetchNodes: ((hashes: readonly string[]) => Promise<unknown>) | undefined,
  memRootHeld = false,
): LazyContinuationMemory & {
  readonly fetch: (indices: readonly number[]) => Promise<void>
  readonly matches: (index: number, page: Uint8Array) => boolean
  readonly page: (index: number) => Uint8Array
} {
  const rootHash = parseCasRef(memoryRootRef)
  const streamed = memRootHeld ? streamedMemoryImages.get(rootHash) : undefined
  const flatImage = streamed !== undefined && streamed.bytes.byteLength === memoryBytes ? streamed.bytes : null
  let file: MerklePageFile | null = null
  const open = (): MerklePageFile => file ??= new MerklePageFile({
    dbRoot: rootHash, cas, partition, pageSize: CHECKPOINT_PAGE_SIZE,
    onMissingCas: h => { throw new MissingDependencyError(h, 'cas') },
    readLeaf: lookupStreamedLeaf,
  })
  return {
    byteLength: memoryBytes,
    read: (index, out) => {
      if (flatImage !== null) {
        const at = index * CHECKPOINT_PAGE_SIZE
        out.set(flatImage.subarray(at, at + CHECKPOINT_PAGE_SIZE))
        return true
      }
      try {
        open().readInto(index * CHECKPOINT_PAGE_SIZE, out)
        return true
      } catch (error) {
        if (error instanceof MissingDependencyError) return false
        throw error
      }
    },
    fetch: async indices => {
      if (flatImage !== null) return
      const readPart: CasPartition | 'any' = partition === 'public' ? 'public' : 'any'
      await prefetchMerklePages(cas, rootHash, indices, {
        partition,
        fetch: async hashes => {
          const unstreamed = hashes.filter(h => lookupStreamedLeaf(h) === null)
          if (unstreamed.length === 0) return
          // The store first, then the log for what it lacks, one request per tree level
          const held = await cas.ensureLoadedMany(unstreamed, readPart)
          const absent = unstreamed.filter((_, i) => !held[i])
          if (absent.length > 0 && fetchNodes !== undefined) await fetchNodes(absent)
        },
      })
    },
    matches: (index, page) => {
      if (flatImage !== null) {
        const at = index * CHECKPOINT_PAGE_SIZE
        return equalBytes(flatImage.subarray(at, at + page.length), page)
      }
      return open().matchesPage(index, page)
    },
    page: index => {
      if (flatImage !== null) {
        const at = index * CHECKPOINT_PAGE_SIZE
        return flatImage.subarray(at, at + CHECKPOINT_PAGE_SIZE)
      }
      return open().readRange(index * CHECKPOINT_PAGE_SIZE, CHECKPOINT_PAGE_SIZE)
    },
  }
}

/** A quantum stopped for absent pages this many times in one step loads its image whole from then on. */
const MAX_LAZY_RESTARTS = 8
/**
 * The pages fetched around each missed page after `restarts` restarts of a step: 64 KiB for the
 * first four, then doubling (at most 1 MiB before the eager fallback). Speculation already batches
 * the misses an attempt can see; what is left are chains, each miss behind the last, and a chain
 * that keeps going is better served by bigger blocks than by more restarts.
 */
export function lazyBlockPages(restarts: number): number {
  return 16 * 2 ** Math.min(Math.max(restarts - 3, 0), 4)
}

async function writeDirtyMerkleMemory(
  cas: ContentAddressedStore,
  prevMemoryRootRef: string | null,
  prevMemory: PreviousMemory | null,
  nextMemory: Uint8Array,
  partition: CasPartition,
): Promise<{ readonly rootRef: string; readonly dirty: readonly number[] }> {
  const prevRootHash = prevMemoryRootRef !== null ? parseCasRef(prevMemoryRootRef) : null
  const release = cas.retainReads()
  try {
    for (let attempt = 0; attempt < 256; attempt++) {
      try {
        const pf = new MerklePageFile({
          dbRoot: prevRootHash,
          cas,
          partition,
          pageSize: CHECKPOINT_PAGE_SIZE,
          onMissingCas: h => { throw new MissingDependencyError(h, 'cas') },
        })
        const dirty: number[] = []
        if (prevMemory === null || prevRootHash === null) {
          pf.writeFrom(0, nextMemory)
          for (let page = 0; page < Math.ceil(nextMemory.byteLength / CHECKPOINT_PAGE_SIZE); page++) dirty.push(page)
        } else if (
          prevMemory.image !== undefined
          && (prevMemory.image.byteOffset & 7) === 0 && (prevMemory.image.byteLength & 7) === 0
          && (nextMemory.byteOffset & 7) === 0 && (nextMemory.byteLength & 7) === 0
        ) {
          const prev64 = new BigUint64Array(prevMemory.image.buffer, prevMemory.image.byteOffset, prevMemory.image.byteLength >>> 3)
          const next64 = new BigUint64Array(nextMemory.buffer, nextMemory.byteOffset, nextMemory.byteLength >>> 3)
          const prevLen = prevMemory.byteLength
          const wordsPerPage = CHECKPOINT_PAGE_SIZE >>> 3
          for (let off = 0; off < nextMemory.byteLength; off += CHECKPOINT_PAGE_SIZE) {
            const end = Math.min(off + CHECKPOINT_PAGE_SIZE, nextMemory.byteLength)
            let changed = off + CHECKPOINT_PAGE_SIZE > prevLen || end - off !== CHECKPOINT_PAGE_SIZE
            if (!changed) {
              const base = off >>> 3
              for (let w = 0; w < wordsPerPage; w++) {
                if (prev64[base + w] !== next64[base + w]) { changed = true; break }
              }
            }
            if (changed) {
              pf.writeFrom(off, nextMemory.subarray(off, end))
              dirty.push(off / CHECKPOINT_PAGE_SIZE)
            }
          }
        } else {
          for (let off = 0; off < nextMemory.byteLength; off += CHECKPOINT_PAGE_SIZE) {
            const end = Math.min(off + CHECKPOINT_PAGE_SIZE, nextMemory.byteLength)
            const nextPage = nextMemory.subarray(off, end)
            if (off >= prevMemory.byteLength || !prevMemory.unchanged(off, nextPage)) {
              pf.writeFrom(off, nextPage)
              dirty.push(off / CHECKPOINT_PAGE_SIZE)
            }
          }
        }
        return { rootRef: casRef(pf.commit()), dirty }
      } catch (err) {
        if (err instanceof MissingDependencyError) {
          const readPart = partition === 'public' ? 'public' : 'any'
          const loaded = await cas.ensureLoaded(err.hash, readPart)
          if (!loaded) throw err
          // An instance that was kept has not read the image it went on from, so all that names its pages may be missing
          if (attempt === 0 && prevRootHash !== null) {
            await prefetchMerklePages(cas, prevRootHash, Array.from({ length: Math.ceil((prevMemory?.byteLength ?? 0) / CHECKPOINT_PAGE_SIZE) }, (_, i) => i),
              { partition, leaves: false, fetch: hashes => cas.ensureLoadedMany(hashes, readPart) })
          }
          continue
        }
        throw err
      }
    }
    throw new Error('WASI_PROC_V3_MERKLE_MEMORY_WRITE_LIMIT')
  } finally {
    release()
  }
}

/** The arguments of an entry, or undefined when what was passed does not fit what it takes. */
function coerceQuantumArgs(entry: ContinuationEntry, rawArgs: readonly unknown[]): (number | bigint)[] | undefined {
  const args: (number | bigint)[] = []
  for (const [idx, type] of entry.params.entries()) {
    const v = rawArgs[idx]
    if (type !== 'i64') {
      if (typeof v !== 'number') return undefined
      args.push(v)
    } else if (typeof v === 'bigint') args.push(v)
    else if ((typeof v === 'number' && Number.isSafeInteger(v)) || (typeof v === 'string' && /^-?\d+$/u.test(v))) args.push(BigInt(v))
    else return undefined
  }
  return args
}

function serializeQuantumReturn(value: number | bigint | readonly (number | bigint)[] | undefined): JsonValue {
  if (value === undefined) return null
  if (typeof value === 'bigint') return value.toString()
  if (typeof value === 'number') return value
  return value.map(item => (typeof item === 'bigint' ? item.toString() : item))
}

const normVfsPath = (raw: string): string | null => normalizePosixPath(raw, { rejectBackslash: true })

/** A topic answer a step read, by digest: a trusting replica asks its own view the same. */
interface QuantumLogRead {
  readonly topic: string
  readonly query: JsonValue
  readonly answer: string
}

type TopicAnswer = { readonly value?: JsonValue; readonly error?: string }

interface QuantumVfsReads {
  readonly entries: Record<string, string | null>
  readonly dirs: Record<string, string>
  readonly log: QuantumLogRead[]
  users?: Record<string, string>
  pure: boolean
}

interface QuantumVfs {
  readonly cas: ContentAddressedStore
  readonly partition: CasPartition | 'any'
  readonly treeRoot: string | null
  readonly reads: QuantumVfsReads
}

interface QuantumFd {
  readonly kind: BuiltinFd | 'dir' | 'file'
  /** Where it is open: a rename moves it with its file. */
  path: string
  /** The answer of `/dev/chronolog`; what `content` holds comes after it. */
  data: Uint8Array
  /** A file's content, or the stored body of an answer. */
  content?: PagedFile
  /** A `/pkg` or `/src`/`/db`/`/www`/`/sys` file, unchanged: a checkpoint opens it again where it is, and never copies it. */
  inPlace?: boolean
  /** For a control file, what it commands: sent on sync, on close and when the process ends. */
  readonly control?: ControlFile
  offset: number
  readonly writable: boolean
  readonly append: boolean
  dirty: boolean
  detached?: boolean
  /** `/dev/chronolog`: the request written so far (its answer is `data`). */
  request?: Uint8Array
  /** `/dev/chronolog`: the HTTP wait whose receipt it reads next. */
  http?: Readonly<Record<string, JsonValue>>
}

const isStdio = (entry?: QuantumFd) => entry?.kind === 'stdin' || entry?.kind === 'stdout' || entry?.kind === 'stderr'
const STDIO_KINDS = ['stdin', 'stdout', 'stderr'] as const
/**
 * Whether a child's descriptors 0 to 2 are the process's own standard streams, each in its place,
 * pipe or socket ends (`WasiExt.shareStdio` then decides), or closed.
 */
const sharesStdio = (child: ExtDescriptors<QuantumFd>): boolean =>
  STDIO_KINDS.every((kind, fd) => child.handles.has(fd) || !child.files.has(fd) || child.files.get(fd)!.kind === kind)
/** Children one quantum may start as processes (each is a proc-tree process of its own). */
const MAX_SPAWNS_PER_QUANTUM = 16
const fdSize = (entry: QuantumFd): number => entry.data.byteLength + (entry.content?.byteLength ?? 0)

const ERRNO_FBIG = 22
const ERRNO_NOTCAPABLE = 76
const ERRNO_NOSPC = 51
const ERRNO_NOTEMPTY = 55
const ERRNO_XDEV = 75

/**
 * A resident process's own `/tmp` (docs/WASI_PROCESSES.md#a-resident-processs-tmp): never on the
 * drive or in its history, kept in the process's checkpoint, so a resumed or restored replica sees
 * the same files. A checkpoint links a `chronolog-proc-tmp/v2` node: canonical JSON
 * `{ format, nextIno, dirs: [[path, ino]], files: [[path, ino, ref, size, stored]] }`, paths relative
 * to `/tmp`, each list strictly increasing, linking every file's content: `ref` is a blob, or past
 * `BLOB_FILE_MAX_BYTES` a page file, and `stored` what it counts toward the cap, its holes apart.
 */
export const PROC_TMP_FORMAT = 'chronolog-proc-tmp/v2'
// The manifest is its own CAS object. A pip build environment has thousands
// of paths even when its files are small. Keep the file byte cap separate.
const TMP_MANIFEST_LIMITS = { maxBytes: 1024 * 1024, maxNodes: 65_536, maxDepth: 32 }
/** `/tmp`'s inode, as in a one-shot run; its entries count from `TMP_FIRST_INO`, apart from the drive's and the packages'. */
const TMP_ROOT_INO = 2
const TMP_FIRST_INO = 2 ** 30
/** A file of `/tmp`, and what it counts toward the cap. */
interface TmpFile { readonly file: PagedFile; readonly stored: number; readonly ino: number }
interface ProcTmp { readonly files: Map<string, TmpFile>; readonly dirs: Map<string, number>; nextIno: number }
const emptyTmp = (): ProcTmp => ({ files: new Map(), dirs: new Map(), nextIno: TMP_FIRST_INO })
const tmpParent = (sub: string): string => sub.slice(0, sub.lastIndexOf('/')) || '/'

/** The `/tmp` a checkpoint links, or null when the node is not one (`wasi:invalid_checkpoint`). Files are opened when they are read. */
async function readProcTmp(store: PagedFileStore, ref: string, cap: number): Promise<ProcTmp | null> {
  const hash = parseCasRef(ref)
  const node = await store.cas.get(hash, store.partition)
  if (node === null) return store.onMissingCas(hash)
  if (node.bytes.byteLength > TMP_MANIFEST_LIMITS.maxBytes) return null
  let parsed: { format?: unknown; nextIno?: unknown; dirs?: unknown; files?: unknown }
  try {
    const text = decodeUtf8(node.bytes)
    parsed = JSON.parse(text) as typeof parsed
    if (!equalBytes(utf8(canonicalJson(parsed as JsonValue, TMP_MANIFEST_LIMITS)), node.bytes)) return null
  } catch { return null }
  if (parsed === null || typeof parsed !== 'object' || parsed.format !== PROC_TMP_FORMAT || !Array.isArray(parsed.dirs) || !Array.isArray(parsed.files) ||
      typeof parsed.nextIno !== 'number' || !Number.isSafeInteger(parsed.nextIno) || parsed.nextIno < TMP_FIRST_INO) return null
  const tmp = emptyTmp()
  tmp.nextIno = parsed.nextIno
  const links = new Set(node.links)
  const inodes = new Set<number>()
  const entry = (path: unknown, ino: unknown, prev: string): path is string => typeof path === 'string' && path !== '/' && normVfsPath(path) === path && path > prev &&
    typeof ino === 'number' && Number.isSafeInteger(ino) && ino >= TMP_FIRST_INO && ino < tmp.nextIno && !inodes.has(ino) &&
    (tmpParent(path) === '/' || tmp.dirs.has(tmpParent(path)))
  let prev = ''
  for (const row of parsed.dirs) {
    if (!Array.isArray(row) || row.length !== 2 || !entry(row[0], row[1], prev)) return null
    tmp.dirs.set(prev = row[0], row[1] as number)
    inodes.add(row[1] as number)
  }
  let total = 0
  prev = ''
  for (const row of parsed.files) {
    if (!Array.isArray(row) || row.length !== 5 || !entry(row[0], row[1], prev) || tmp.dirs.has(row[0])) return null
    const [path, ino, ref, size, stored] = row as [string, number, unknown, unknown, unknown]
    const content = { size, stored, [(size as number) > BLOB_FILE_MAX_BYTES ? 'pageRoot' : 'ref']: ref }
    if (!isStoredContent(content, links) || (total += content.stored) > cap) return null
    tmp.files.set(prev = path, { file: keptFile(content, store), stored: content.stored, ino })
    inodes.add(ino)
  }
  return tmp
}

/** Store `tmp` for a checkpoint: its node's ref, or undefined when it holds nothing. An unchanged file keeps its content. */
async function writeProcTmp(cas: ContentAddressedStore, tmp: ProcTmp, partition: CasPartition): Promise<string | null | undefined> {
  if (tmp.files.size === 0 && tmp.dirs.size === 0) return undefined
  const byPath = <T>(map: Map<string, T>): [string, T][] => [...map].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  const files: JsonValue[] = []
  const links = new Set<string>()
  for (const [path, file] of byPath(tmp.files)) {
    const staged = file.file.staged()
    await putStagedContent(cas, staged.content, partition)
    files.push([path, file.ino, staged.ref, file.file.byteLength, file.stored])
    links.add(parseCasRef(staged.ref))
  }
  const node = { format: PROC_TMP_FORMAT, nextIno: tmp.nextIno, dirs: byPath(tmp.dirs).map(([path, ino]) => [path, ino]), files }
  let bytes: Uint8Array
  try { bytes = utf8(canonicalJson(node, TMP_MANIFEST_LIMITS)) } catch (error) {
    if ((error as { code?: string }).code === 'SCHEMA_INVALID') return null
    throw error
  }
  return casRef(await cas.put(bytes, [...links], partition))
}
/** The root directory, the one path outside the drive and the packages. */
const ROOT_DIR: VfsEntry = { kind: 'dir', path: '/', ino: 1 }

const HTTP_REQUEST_KEYS = ['format', 'id', 'url', 'also', 'accept', 'method', 'body', 'bodyRef', 'secret']
/** The most addresses one request names. */
const HTTP_MAX_ADDRESSES = 64
const siteOf = (url: string): string | undefined => /^https:\/\/[^/?#\\]+/u.exec(url)?.[0].toLowerCase()

/**
 * A valid `chronolog_proc.await_http` request (`chronolog-http/v2`), or null. `also` names more
 * addresses to GET with `url`, each once and all of its site: the owner approves a site, and one
 * receipt answers all of them. `accept` is the one request header a program sets.
 */
function httpWaitRequest(value: unknown): (Record<string, JsonValue> & { readonly id: string }) | null {
  const request = value as Record<string, JsonValue> | null
  if (request === null || typeof request !== 'object' || Array.isArray(request) ||
      request.format !== 'chronolog-http/v2' || typeof request.id !== 'string' ||
      !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/u.test(request.id) || Object.hasOwn(Object.prototype, request.id) ||
      typeof request.url !== 'string' || !request.url.startsWith('https://') ||
      typeof request.method !== 'string' || !['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method) ||
      (request.body !== undefined && request.bodyRef !== undefined) ||
      (request.method === 'GET' && (request.body !== undefined || request.bodyRef !== undefined)) ||
      (request.bodyRef !== undefined && (typeof request.bodyRef !== 'string' || !CAS_REF_RE.test(request.bodyRef))) ||
      (request.secret !== undefined && typeof request.secret !== 'string') ||
      (request.accept !== undefined && (typeof request.accept !== 'string' || !/^[A-Za-z0-9*+./;=, -]{1,128}$/u.test(request.accept))) ||
      Object.keys(request).some(key => !HTTP_REQUEST_KEYS.includes(key)) ||
      utf8(canonicalJson(request)).length > 8192) return null
  if (request.also !== undefined) {
    const { url, also } = request, site = siteOf(url)
    if (request.method !== 'GET' || request.secret !== undefined || site === undefined || !Array.isArray(also) ||
        also.length < 1 || also.length >= HTTP_MAX_ADDRESSES || also.includes(url) || new Set(also).size !== also.length ||
        !also.every(other => typeof other === 'string' && siteOf(other) === site)) return null
  }
  return { ...request, id: request.id }
}

function mountPath(sub: string): string {
  return sub === '/' ? '/mnt' : '/mnt' + sub
}

/**
 * What `chunks` add from the `from`th on, as text. Text is itself, U+FEFF at its start too. Bytes that are no UTF-8 are shown
 * as a terminal shows them, with U+FFFD, as the Encoding Standard defines it for every engine: a
 * process's state and its parent carry its output as text, and its files and pipes have the bytes.
 * Unless the text `ended`, a character still incomplete is left to the step that completes it.
 */
function terminalText(chunks: readonly Uint8Array[], from: number, ended: boolean): string {
  const [before, added] = [joinBytes(chunks.slice(0, from)), joinBytes(chunks.slice(from))]
  try {
    decodeUtf8(before)
    return decodeUtf8(added)
  } catch (error) {
    if (!(error instanceof CanonicalError)) throw error
    const decoder = new TextDecoder('utf-8', { ignoreBOM: true })
    decoder.decode(before, { stream: true })
    return decoder.decode(added, { stream: !ended })
  }
}

/** The last `max` bytes of `bytes`, from the start of a character. */
function lastBytes(bytes: Uint8Array, max: number): Uint8Array {
  if (bytes.byteLength <= max) return bytes
  let at = bytes.byteLength - max
  for (let i = 0; i < 3 && (bytes[at]! & 0xc0) === 0x80; i++) at++
  return bytes.subarray(at)
}

/** The last `max` UTF-16 units of `text`, never from inside a surrogate pair. */
function lastText(text: string, max: number): string {
  const at = text.length - max
  return text.slice(/^[\udc00-\udfff]/u.test(text.slice(at, at + 1)) ? at + 1 : at)
}

/** What a process wrote to one stream: before this step, as its checkpoint kept it, and in it. */
class StepStream {
  readonly #before: Uint8Array
  readonly #dropped: number
  #step: Uint8Array[] = []
  #held = 0
  #written = 0

  constructor(before: Uint8Array, dropped = 0) {
    this.#before = before
    this.#dropped = dropped
  }

  push(chunk: Uint8Array): void {
    this.#step.push(chunk)
    this.#held += chunk.byteLength
    this.#written += chunk.byteLength
    if (this.#held > 2 * MAX_STDIO_BYTES) this.#hold()
  }

  #hold(): Uint8Array {
    if (this.#step.length === 1 && this.#held <= MAX_STDIO_BYTES) return this.#step[0]!
    const all = joinBytes(this.#step), held = all.byteLength > MAX_STDIO_BYTES ? lastBytes(all, MAX_STDIO_BYTES).slice() : all
    this.#step = [held]
    this.#held = held.byteLength
    return held
  }

  /** The bytes this step wrote (of more than MAX_STDIO_BYTES, the last ones), and how many it wrote. */
  step(): { readonly bytes: Uint8Array; readonly total: number } {
    return { bytes: this.#hold(), total: this.#written }
  }

  /** The chunks `terminalText` reads: what came before the step, and the step's. */
  chunks(): [Uint8Array, Uint8Array] { return [this.#before, this.#hold()] }

  total(): number { return this.#dropped + this.#before.byteLength + this.#written }

  /** For the checkpoint: the last KEPT_STDIO_BYTES, and how many bytes came before them. */
  kept(): { readonly bytes: Uint8Array; readonly dropped: number } {
    const bytes = lastBytes(joinBytes(this.chunks()), KEPT_STDIO_BYTES)
    return { bytes, dropped: this.total() - bytes.byteLength }
  }
}

/** A step's drive commands with small files inline, and, where it has any such, with every file by reference. */
interface StagedStep {
  readonly commands: readonly DriveCommand[]
  readonly blobs: readonly StagedContent[]
  readonly byReference?: () => { readonly commands: readonly DriveCommand[]; readonly blobs: readonly StagedContent[] }
}

/**
 * A step's output within `WASI_PROC_V3_OUTPUT_LIMITS`, its blobs stored. One that fits is recorded as
 * it is. For one that does not, in this order, until it fits: the files it writes go by reference;
 * `stdout`, then `stderr`, then `stdoutDelta` keep their last STEP_TEXT_TAIL units, then half of that,
 * and so on, each with its whole length beside it, and the step's bytes to stdout as a blob where
 * `stdoutDelta` is cut. One that still does not fit is returned as it was: the step is refused.
 */
async function fitStepOutput(
  cas: ContentAddressedStore, partition: CasPartition, output: WasiProcV3QuantumOutput, staged: StagedStep | undefined,
  streams: { readonly stdout: StepStream; readonly stderr: StepStream } | undefined,
): Promise<JsonValue> {
  const fits = (value: WasiProcV3QuantumOutput): boolean => {
    try { canonicalJson(value as unknown as JsonValue) } catch { return false }
    return true
  }
  const recorded = async (value: WasiProcV3QuantumOutput, blobs: readonly StagedContent[]): Promise<JsonValue> => {
    for (const blob of blobs) await putStagedContent(cas, blob, partition)
    return value as unknown as JsonValue
  }
  if (fits(output)) return recorded(output, staged?.blobs ?? [])
  let fitted = output, blobs = staged?.blobs ?? []
  if (staged?.byReference !== undefined) {
    const all = staged.byReference()
    fitted = { ...fitted, commands: all.commands }
    blobs = all.blobs
    if (fits(fitted)) return recorded(fitted, blobs)
  }
  if (streams === undefined) return output as unknown as JsonValue
  const added = streams.stdout.step()
  for (let length = STEP_TEXT_TAIL; length > 0; length >>= 1) {
    for (const [field, whole] of [['stdout', streams.stdout.total()], ['stderr', streams.stderr.total()], ['stdoutDelta', added.total]] as const) {
      const text = output[field]
      if (text === undefined || text.length <= length) continue
      fitted = { ...fitted, [field]: lastText(text, length), [`${field}Bytes`]: whole }
      if (field === 'stdoutDelta' && fitted.stdoutDeltaRef === undefined) {
        fitted = { ...fitted, stdoutDeltaRef: casRef(computeBlobDagHash(added.bytes)) }
        blobs = [...blobs, added.bytes]
      }
      if (fits(fitted)) return recorded(fitted, blobs)
    }
  }
  return output as unknown as JsonValue
}

/** Build checkpointable WASI preview1 + `chronolog_proc` imports for a resumable WASI continuation. */
/** The memory of a resident process. Of one resumed lazily, every read or write makes those pages resident first. */
class ResidentGuestMemory extends GuestMemory {
  residency: ContinuationResidency | undefined
  override bytes(): Uint8Array<ArrayBuffer> {
    return this.residency === undefined ? super.bytes() : residentBytes(super.bytes(), this.residency)
  }
  override view(): DataView<ArrayBuffer> {
    return this.residency === undefined ? super.view() : residentDataView(super.view(), this.residency)
  }
}

function buildQuantumWasiHost(init: {
  readonly resolveChild: ExecuteWasiProcV3QuantumOptions['resolveChild']
  readonly compileChild: ExecuteWasiProcV3QuantumOptions['compileChild']
  readonly state: StoredWasiHostState
  /** Terminal input delivered since the checkpoint, processed by the line discipline on arrival. */
  readonly input: Uint8Array
  readonly context: JsonValue
  readonly vfs: QuantumVfs
  readonly vfsAllow: readonly string[] | undefined
  /** The drive paths this step changes at most, but for what its last call changes. */
  readonly pathLimit: number
  readonly topicWrites: readonly string[]
  /** The first step of a fork: the checkpoint is the process's it was forked from. */
  readonly forked: boolean
  /** What was forked of this process since its last step. */
  readonly forks: SourceForks | undefined
  readonly queries: StepQueries
  /** Optional ChronologFS mount hints (`sourceTopic`, `dbTopic`, `wwwRoot`). */
  readonly chronologFsHints?: { readonly sourceTopic?: string; readonly dbTopic?: string; readonly wwwRoot?: string }
  /** The read-only `/pkg` view, fixed by the run's descriptor and input packages. */
  readonly packages: PackageMounts
  /** The process's own `/tmp`, as its checkpoint left it, and the most bytes it may hold in all. */
  readonly tmp: ProcTmp
  readonly tmpCap: number
  readonly timeMs: number
  /** How the continuation meters fuel, for the clocks that count it. */
  readonly fuel: {
    readonly policy: 'lifetime' | 'per-transition'
    readonly maxFuel: number
    /** Fuel the process used before this quantum (its checkpoint's `cumulativeFuelUsed`). */
    readonly used: bigint
  }
  readonly intentId: string
  /**
   * A sliced job's package commands that run as processes of their own: the stoppable build of
   * one, or undefined (it then runs inside the step).
   */
  readonly processes?: (name: string) => QuantumCommand | undefined
  /** Output child processes wrote to the streams they share with this process since its last quantum. */
  readonly childOutput?: { readonly stdout: Uint8Array; readonly stderr: Uint8Array }
  /** The pipes between processes this process holds an end of, as they are now. */
  readonly pipes?: readonly SharedPipeState[]
  /** What names the pipes it shares with its children (its process tree PID). */
  readonly pipeScope?: string
  /** A new child process's standard streams that are pipe ends. */
  readonly stdio?: readonly SharedStdio[]
  /** A process of a job's tree: its PID and its parent's as it sees them, and the next PID the tree gives. */
  readonly procIds?: QuantumProcIds
}): {
  readonly imports: WebAssembly.Imports
  readonly bindMemory: (mem: WebAssembly.Memory, fuel: WebAssembly.Global, residency: ContinuationResidency | undefined, stopNext: () => void) => void
  readonly shouldYield: () => boolean
  readonly boundarySignal: () => number
  readonly nextSignal: () => number
  readonly readFile: (path: string) => Uint8Array | null
  readonly cwd: () => string
  readonly libraryPath: () => readonly string[]
  readonly waitReason: () => 'quantum' | 'input' | 'stdin' | 'child' | 'pipe' | `http:${string}`
  readonly waitPid: () => number | undefined
  readonly spawned: readonly WasiProcV3QuantumSpawn[]
  readonly nextPid: () => number
  /** Release this step's pipes between processes (before `snapshotState`). */
  readonly sharedPipes: () => readonly SharedPipeReport[]
  readonly ttySignals: readonly number[]
  readonly request: () => Readonly<Record<string, JsonValue>> | null
  readonly openFds: () => readonly number[]
  readonly writes: TopicWrites
  readonly waitTimeoutMs: () => number | null
  readonly snapshotState: () => StoredWasiHostState
  /** The content the state `snapshotState` gave names, for its checkpoint to store and link. */
  readonly stateContent: () => { readonly blobs: readonly StagedContent[]; readonly links: ReadonlySet<string> }
  /** The process's `/tmp` now, for its checkpoint. */
  readonly tmp: () => ProcTmp
  readonly flushOpenFiles: () => void
  readonly flushChronologWrites: (blobs: StagedContent[]) => void
  /** The drive writes of this step, with the blobs they name that the answer stores. */
  readonly stagedCommands: (source: readonly StagedContent[]) => StagedStep
  /** The libraries among the staged files, by blob (`cas:sha256-…`): those a later `dlopen` may load. */
  readonly libraries: () => string[]
  readonly streams: { readonly stdout: StepStream; readonly stderr: StepStream }
  /** The process's output as text (`terminalText`): all of it, and what this step added to stdout. */
  readonly outputText: (ended: boolean) => { readonly stdout: string; readonly stdoutDelta: string; readonly stderr: string }
  readonly latestFrame: () => JsonValue | null
  readonly remainingInbox: () => number
  readonly ttyMode: () => { readonly raw?: true; readonly echo?: true } | undefined
} {
  const guest = new ResidentGuestMemory()
  const dv = (): DataView => guest.view()
  const u8 = (): Uint8Array => guest.bytes()
  const readMem = (ptr: number, len: number): Uint8Array => guest.range(ptr, len)
  const readStr = (ptr: number, len: number): string => guest.text(ptr, len)

  let stdinBuf = base64ToBytes(init.state.stdinBase64)
  let stdinOff = init.state.stdinOffset
  // Children's output joins what came before this quantum: a terminal showed it as they wrote it.
  const stdout = new StepStream(concatBytes(base64ToBytes(init.state.stdoutBase64), init.childOutput?.stdout ?? new Uint8Array(0)), init.state.stdoutDropped)
  const stderr = new StepStream(concatBytes(base64ToBytes(init.state.stderrBase64), init.childOutput?.stderr ?? new Uint8Array(0)), init.state.stderrDropped)
  let rngCounter = init.state.rngCounter
  const inbox: ProcInboxDelivery[] = [...init.state.inbox]
  // Narrowed forks inherit the checkpoint image, but paths and pending
  // effects outside their new scope cannot be reopened, read or applied.
  const allowed = (path: string): boolean => init.vfsAllow === undefined ||
    (normVfsPath(path) === path && init.vfsAllow.some(p => path === p || path.startsWith(p + '/')))
  const { cas, partition, treeRoot, reads } = init.vfs
  // An initially empty drive can acquire a tree when the first quantum is applied.
  const flushedPaths = new Set(init.state.flushedPaths)
  const pageStore: PagedFileStore = { cas, partition, onMissingCas: hash => { throw new MissingDependencyError(hash, 'cas') } }
  const emptyFile = (): PagedFile => PagedFile.over(new Uint8Array(0), pageStore)
  const stateBlobs: StagedContent[] = [], stateLinks = new Set<string>()
  const saveContent = (file: PagedFile): StoredContent => {
    const staged = file.staged()
    keepContent(stateBlobs, staged)
    stateLinks.add(parseCasRef(staged.ref))
    const kept = { size: file.byteLength, stored: file.stored() }
    return staged.pages ? { ...kept, pageRoot: staged.ref } : { ...kept, ref: staged.ref }
  }
  // A descriptor writes on in the content it put here
  const overlay = new Map(Object.entries(init.state.overlayFiles)
    .filter(([path]) => allowed(mountPath(path)) && (treeRoot === null || !flushedPaths.has(path)))
    .map(([path, content]) => [path, keptFile(content, pageStore)] as const))
  const deleted = new Set(treeRoot === null ? init.state.deletedPaths.filter(p => allowed(mountPath(p))) : [])
  const overlayDirs = new Set(treeRoot === null ? (init.state.overlayDirs ?? []).filter(p => allowed(mountPath(p))) : [])
  const quantumWritten = new Map<string, PagedFile>()
  const quantumDeleted = new Set<string>()
  /** Those of them that were directories: a file is not written over one. */
  const removedDirs = new Set<string>()
  const quantumDirs = new Set<string>()
  // Files this step put on the drive by reference (`/dev/chronolog` `link`), each staged with the
  // others of its link as one `writeTree`: `links` holds each link's directory, `group` its index.
  const links: string[] = []
  const linked = new Map<string, { readonly ref: string; readonly size: number; readonly group: number }>()
  const linkedDirs = new Set<string>()
  const onMissingCas = (hash: string, parent?: string): never => { throw new MissingDependencyError(hash, 'cas', parent) }
  const committed = new Map<string, VfsEntry | null>()
  // The step's renames on the drive, in order: each is staged as a `move` after the commands for
  // what came before it, so a committed entry the step sees may stand elsewhere in the tree.
  const moves: DriveMove[] = []
  const lookup = (sub: string): VfsEntry | null => {
    if (treeRoot === null) return sub === '/' ? { kind: 'dir', path: '/', ino: 1 } : null
    const at = committedPathOf(moves, sub)
    if (at === null) return null
    let entry = committed.get(at)
    if (entry === undefined) {
      reads.pure = false
      entry = recordedRead(() => getCommittedVfsEntry(cas, treeRoot, at, partition, onMissingCas), vfsEntryDigest, digest => { reads.entries[at] = digest })
      if (committed.size < 4096) committed.set(at, entry)
    }
    return entry === null || at === sub ? entry : { ...entry, path: sub }
  }

  const stat = (sub: string): VfsEntry | null => {
    if (deleted.has(sub)) return null
    const file = overlay.get(sub)
    if (file !== undefined) return { kind: 'file', path: sub, size: file.byteLength }
    const link = linked.get(sub)
    if (link !== undefined) return { kind: 'file', path: sub, size: link.size, ref: link.ref }
    if (overlayDirs.has(sub)) return { kind: 'dir', path: sub }
    if (linkedDirs.has(sub)) {
      const entry = lookup(sub)
      return entry?.kind === 'dir' ? entry : { kind: 'dir', path: sub }
    }
    return lookup(sub)
  }
  const writeFilestat = (outPtr: number, entry: VfsEntry): void => {
    const { mtimeNs: _, ...st } = entry, mtimeNs = entryTime(entry)
    writeWasiFilestat(u8(), dv(), outPtr, mtimeNs === undefined ? st : { ...st, mtimeNs })
  }
  // No prototype: a topic may have any name
  const writes: TopicWrites = Object.create(null) as TopicWrites
  let writtenEnough = false, changedEnough = false
  let stopNext = (): void => {}
  const stageWrites = (topic: string, list: readonly TopicWrite[], ended: boolean): number => {
    const all = [...writes[topic] ?? [], ...list]
    if (!ended && !writesFit({ ...writes, [topic]: all }, STEP_WRITES_LIMITS)) {
      return writesFit({ [topic]: [...list] }, STEP_WRITES_LIMITS) ? ERRNO_NOSPC : ERRNO_FBIG
    }
    writes[topic] = all
    writtenEnough = !writesFit(writes, STEP_WRITES_ENOUGH)
    if (writtenEnough) stopNext()
    return 0
  }
  // A fuel poll may split a user lookup or await_http and read_last_out across two quanta.
  let keepResult = init.state.httpResultBase64 !== undefined
  let lastOut: Uint8Array = base64ToBytes(init.state.httpResultBase64 ?? '')
  let httpRequest: (Record<string, JsonValue> & { id: string }) | null = null
  let wantInputYield = false
  let wantYieldReason: 'quantum' | 'input' | 'stdin' | 'child' | 'pipe' = 'quantum'
  let waitPid: number | undefined
  const spawned: WasiProcV3QuantumSpawn[] = []
  let ttySignals: readonly number[] = []
  let waitTimeout: number | null = null
  let latestFrame: JsonValue | null = init.state.frame ?? null
  const tty = init.state.tty
  let stdinNonblock = init.state.stdinNonblock === true

  // The terminal's line discipline. A tty without a stored mode starts in the mode the spawner
  // chose (`raw`), and input arrives through the mode in force when it is delivered.
  const stored = init.state.terminal
  let termios: Termios = stored !== undefined && validTermios(stored.termios) ? stored.termios
    : tty?.raw === true ? rawTermios() : cookedTermios()
  let line = base64ToBytes(stored?.lineBase64 ?? '')
  let eofs = (stored?.eofs ?? []).map(at => at + stdinOff)
  let breaks = (stored?.breaks ?? []).map(at => at + stdinOff)
  // With a terminal, descriptor 2 writes to it as 1 does, in the order of the writes (CPython's
  // prompts and tracebacks go to stderr); without one, the two streams stay apart.
  const emit = (kind: 'stdout' | 'stderr', chunk: Uint8Array): void => {
    if (tty !== undefined) chunk = postOutput(termios, chunk)
    const stream = kind === 'stdout' || tty !== undefined ? stdout : stderr
    stream.push(chunk)
  }
  const appendInput = (bytes: Uint8Array): void => {
    if (!bytes.length) return
    stdinBuf = concatBytes(stdinBuf.subarray(stdinOff), bytes)
    eofs = eofs.map(at => at - stdinOff)
    breaks = breaks.filter(at => at > stdinOff).map(at => at - stdinOff)
    stdinOff = 0
  }
  if (tty === undefined) appendInput(init.input)
  else if (init.input.length) {
    const result = discipline(termios, line, init.input)
    if (result.flush) {
      stdinBuf = new Uint8Array(0)
      stdinOff = 0
      eofs = []
      breaks = []
    }
    const base = stdinBuf.length - stdinOff
    appendInput(result.readable)
    pushAll(eofs, result.eofs.map(at => at + base))
    pushAll(breaks, result.breaks.map(at => at + base))
    line = result.line
    if (result.echo.length) {
      stdout.push(result.echo)
    }
    // Terminal-generated signals are interrupts, ahead of queued events like proc-tree signals.
    const queued = inbox.splice(0)
    pushAll(inbox, result.signals.map(signo => ({ kind: 'signal' as const, signo })))
    pushAll(inbox, queued)
    ttySignals = result.signals
  }
  // Bytes a terminal read may return now: a canonical read ends at a line end or an EOF mark.
  const terminalReadable = (): { readonly count: number; readonly eof: boolean } => {
    const end = eofs.find(at => at >= stdinOff)
    if (end === stdinOff) return { count: 0, eof: true }
    const limit = end ?? stdinBuf.byteLength
    if (!(termios.lflag & ICANON)) return { count: limit - stdinOff, eof: false }
    const brk = breaks.find(at => at > stdinOff && at <= limit)
    for (let i = stdinOff; i < (brk ?? limit); i++) {
      const c = stdinBuf[i]!
      if (c === 10 || (termios.cc[VEOL] !== 0 && c === termios.cc[VEOL]) || (termios.cc[VEOL2] !== 0 && c === termios.cc[VEOL2])) {
        return { count: i + 1 - stdinOff, eof: false }
      }
    }
    return { count: brk !== undefined ? brk - stdinOff : end === undefined ? 0 : limit - stdinOff, eof: false }
  }
  const terminal = {
    get cols() { return tty!.cols },
    get rows() { return tty!.rows },
    get termios() { return termios },
    set(next: Termios, flush: boolean) {
      if (termios.lflag & ICANON && !(next.lflag & ICANON) && line.length) {
        // Leaving canonical mode makes the unfinished line readable.
        appendInput(line)
        line = new Uint8Array(0)
      }
      termios = next
      if (flush) {
        stdinOff = stdinBuf.byteLength
        eofs = []
        breaks = []
        line = new Uint8Array(0)
      }
    },
  }
  const SIGNAL_NUMBERS: Readonly<Record<string, number>> = { SIGHUP: 1, SIGINT: 2, SIGQUIT: 3, SIGUSR1: 10, SIGUSR2: 12, SIGTERM: 15, SIGWINCH: 28 }
  const nextSignal = (): number => {
    const i = inbox.findIndex(d => d.kind === 'signal')
    if (i < 0) return 0
    const [d] = inbox.splice(i, 1)
    const signo = Number.isSafeInteger(d!.signo) ? d!.signo! : SIGNAL_NUMBERS[d!.signal ?? ''] ?? 0
    if (!(signo > 0 && signo < 65)) return nextSignal()
    // A taken signal interrupts the read or poll that asked to wait: the guest handles it first.
    wantInputYield = false
    return signo
  }
  // At a quantum boundary of a program that takes no signals itself: the oldest queued signal
  // whose default action ends a process (all but the ignored and the job-control ones).
  const boundarySignal = (): number => {
    for (let i = 0; i < inbox.length; i++) {
      const d = inbox[i]!
      if (d.kind !== 'signal') continue
      const signo = Number.isSafeInteger(d.signo) ? d.signo! : SIGNAL_NUMBERS[d.signal ?? ''] ?? 0
      if (!(signo > 0 && signo < 65) || SIGNALS_NOT_ENDING.has(signo)) continue
      inbox.splice(i, 1)
      return signo
    }
    return 0
  }

  // `/pkg` exists when the run mounts packages. It is outside the drive: `vfsAllow` never narrows it.
  const pkgMounted = init.packages.names().length > 0
  const pkgSub = (path: string): string | null => !pkgMounted ? null
    : path === '/pkg' ? '/' : path.startsWith('/pkg/') ? path.slice(4) : null

  // `/tmp`, the process's own: outside the drive (`vfsAllow` never narrows it), written through on
  // every write, and what a store takes for it held to `tmpCap`.
  const tmp = init.tmp
  const tmpStored = (sub: string): number => tmp.files.get(sub)?.stored ?? 0
  let tmpBytes = [...tmp.files.values()].reduce((n, file) => n + file.stored, 0)
  const tmpSub = (path: string): string | null => path === '/tmp' ? '/' : path.startsWith('/tmp/') ? path.slice(4) : null
  const tmpStat = (sub: string): VfsEntry | null => {
    if (sub === '/') return { kind: 'dir', path: '/', ino: TMP_ROOT_INO }
    const dir = tmp.dirs.get(sub)
    if (dir !== undefined) return { kind: 'dir', path: sub, ino: dir }
    const file = tmp.files.get(sub)
    return file === undefined ? null : { kind: 'file', path: sub, size: file.file.byteLength, ino: file.ino }
  }
  /** Make `file` the one at `sub`. */
  const tmpPut = (sub: string, file: PagedFile): void => {
    const stored = file.stored(), ino = tmp.files.get(sub)?.ino ?? tmp.nextIno++
    tmpBytes += stored - tmpStored(sub)
    tmp.files.set(sub, { file, stored, ino })
  }
  /** Whether a new entry at `sub` has a directory to go in: 0, ENOENT or ENOTDIR. */
  const tmpPlace = (sub: string): number => {
    const parent = tmpStat(tmpParent(sub))
    return parent === null ? 44 : parent.kind !== 'dir' ? 54 : 0
  }
  /** Whether the directory at `sub` holds anything. */
  const tmpHasChildren = (sub: string): boolean => {
    const prefix = sub === '/' ? '/' : sub + '/'
    return [...tmp.dirs.keys(), ...tmp.files.keys()].some(path => path.startsWith(prefix))
  }
  /**
   * POSIX rename within `/tmp`: a file replaces a file, a directory (its whole subtree, inodes and
   * all) an empty directory. The `/tmp` root never moves.
   */
  const tmpRename = (from: string, to: string, fromFull: string, toFull: string): number => {
    if (from === '/' || to === '/') return 2
    const src = tmpStat(from)
    if (src === null) return 44
    const placed = tmpPlace(to)
    if (placed !== 0) return placed
    if (from === to) return 0
    if (src.kind === 'dir' && to.startsWith(from + '/')) return 28
    const dst = tmpStat(to)
    if (src.kind === 'file') {
      if (dst?.kind === 'dir') return 31
      const file = tmp.files.get(from)!
      if (dst !== null) {
        tmpBytes -= tmpStored(to)
        detachFds(toFull)
      }
      tmp.files.delete(from)
      tmp.files.set(to, file)
    } else {
      if (dst !== null && dst.kind !== 'dir') return 54
      if (dst !== null && tmpHasChildren(to)) return ERRNO_NOTEMPTY
      tmp.dirs.delete(to)
      const moved = (path: string) => path === from || path.startsWith(from + '/')
      for (const map of [tmp.dirs, tmp.files] as Map<string, unknown>[]) {
        for (const [path, value] of [...map].filter(([path]) => moved(path))) {
          map.delete(path)
          map.set(to + path.slice(from.length), value)
        }
      }
    }
    moveFds(fromFull, toFull)
    return 0
  }

  const startFuel = init.fuel.policy === 'per-transition' ? BigInt(init.fuel.maxFuel) : BigInt(init.fuel.maxFuel) - init.fuel.used
  // Until the program has its own counter the step only restores what the process had: that is free
  const restoring: WebAssembly.Global = new WebAssembly.Global({ value: 'i64', mutable: true }, startFuel)
  let fuel = restoring
  // A child's counter holds what is left of its own budget; `fuelFloor` is the fuel the processes
  // above it keep back, so their sum is what is left of the process's fuel.
  let fuelFloor = 0n
  let depth = 0
  const pay = (units: number): void => {
    fuel.value = (fuel.value as bigint) - BigInt(units)
    if ((fuel.value as bigint) < 0n) throw new Error('WASM_CONTINUATION_FUEL_EXHAUSTED')
  }
  // What a host call costs in a one-shot run
  const chargeCall = (bytes = 0, items = 0): void => { pay(HOST_CALL_FUEL + (bytes > 0 ? hostBytesFuel(bytes) : 0) + listFuel(items)) }
  const charge = (bytes = 0, items = 0): void => {
    extUsed = true
    chargeCall(bytes, items)
  }
  const stepFuel = (): bigint => {
    const left = (fuel.value as bigint) + fuelFloor
    return startFuel - (left < 0n ? 0n : left)
  }

  // Topic reads, as in a one-shot run. An answer this step has not fetched yet runs the attempt
  // again once it has, so a call completes within its step and its answer is in the step's reads.
  const logSeen = new Set<string>()
  const admittedCas = new Set<string>()
  const queries = new RepeatedQueries({ limit: init.fuel.maxFuel, get used() { return Number(stepFuel()) } })
  const content = init.queries.content === undefined ? undefined : new RunContent(init.queries.content.ahead, queries, init.queries.content.ask)
  const askTopic = (topic: string, query: JsonValue): TopicAnswer => {
    if (!init.queries.allowed) return { error: CHRONOLOG_DEVICE_UNAUTHORIZED }
    if (writes[topic] !== undefined) return { error: 'vm:read_after_write' }
    // The sealed content of a private domain is for `/src` to read (`RunContent`)
    if (topic === '$content' && content !== undefined) return { error: 'content:unavailable' }
    const key = topicQueryKey(topic, query)
    queries.ask(key)
    const answer = init.queries.answers.get(key)
    if (answer === undefined) throw new PendingProcQueryError(topic, query)
    reads.pure = false
    if (!logSeen.has(key)) {
      logSeen.add(key)
      reads.log.push({ topic, query, answer: topicAnswerDigest(answer) })
    }
    if (answer.value !== undefined) {
      for (const h of contentResourceHashes([answer.value])) admittedCas.add(h)
      content?.named(answer.value)
    }
    return answer
  }
  const chronologFs: ChronologFs | null = init.queries.allowed ? new ChronologFs({
    cas,
    partition: partition === 'public' ? 'public' : 'any',
    content,
    charge: bytes => { if (fuel !== restoring) chargeCall(bytes) },
    // Like its pending writes: a fork without the right to the topic does not take them over
    ...(init.state.src !== undefined && init.topicWrites.includes(init.state.src.base.topic) ? { work: init.state.src, forked: init.forked, forks: init.forks } : {}),
    timeMs: init.timeMs,
    queriesLog: true,
    askTopic,
    canWrite: topic => init.topicWrites.includes(topic),
    stageWrites,
    isAdmittedCas: hash => admittedCas.has(hash),
    ...(init.chronologFsHints?.sourceTopic !== undefined ? { sourceTopic: init.chronologFsHints.sourceTopic } : {}),
    ...(init.chronologFsHints?.dbTopic !== undefined ? { dbTopic: init.chronologFsHints.dbTopic } : {}),
    ...(init.chronologFsHints?.wwwRoot !== undefined ? { wwwRoot: init.chronologFsHints.wwwRoot } : {}),
    ...(typeof init.state.env.CHRONOLOG_OS_TOPIC === 'string' ? { osTopic: init.state.env.CHRONOLOG_OS_TOPIC } : {}),
  }) : null

  let extUsed = init.state.ext !== undefined
  let fds = new Map<number, QuantumFd>([
    [0, { kind: 'stdin', path: '/dev/stdin', data: new Uint8Array(0), offset: 0, writable: false, append: false, dirty: false }],
    [1, { kind: 'stdout', path: '/dev/stdout', data: new Uint8Array(0), offset: 0, writable: true, append: true, dirty: false }],
    [2, { kind: 'stderr', path: '/dev/stderr', data: new Uint8Array(0), offset: 0, writable: true, append: true, dirty: false }],
    [3, { kind: 'preopen', path: '/', data: new Uint8Array(0), offset: 0, writable: true, append: false, dirty: false }],
  ])
  if (extUsed) fds.clear()
  const mappedFiles = new Map<number, QuantumFd>()
  let nextFd = 4
  if (init.state.openFds !== undefined) {
    for (const saved of init.state.openFds) {
      const pkg = saved.builtin ? null : pkgSub(saved.path)
      const inChronolog = !saved.builtin && chronologFs !== null && ChronologFs.split(saved.path) !== null
      // A package or Chronolog virtual file is reopened from content, which the checkpoint does not copy.
      const pkgNode = pkg === null || saved.directory ? null : init.packages.stat(pkg)
      const cfsNode = inChronolog && !saved.directory && saved.content === undefined ? chronologFs.stat(saved.path) : null
      if (saved.builtin || pkg !== null || inChronolog || tmpSub(saved.path) !== null || allowed(saved.path)) {
        const target = saved.fd < 0 ? mappedFiles : fds
        const place = saved.content !== undefined || saved.builtin || saved.directory ? undefined
          : pkgNode?.kind === 'file' ? pkgNode.reader : cfsNode?.kind === 'file' ? chronologFileContent(cfsNode) : undefined
        const content = saved.content !== undefined ? keptFile(saved.content, pageStore) : place && PagedFile.over(place, pageStore)
        if (content === undefined && !saved.builtin && !saved.directory) continue
        // What its process had yet to send when it was forked, that process sends
        const unsent = !(init.forked && saved.control !== undefined)
        if (!unsent) content?.truncate(0)
        target.set(saved.fd, {
          kind: saved.builtin ?? (saved.directory ? 'dir' : 'file'),
          path: saved.path,
          data: base64ToBytes(saved.answerBase64 ?? ''),
          ...(content !== undefined ? { content } : {}),
          ...(place !== undefined ? { inPlace: true } : {}),
          ...(saved.control !== undefined ? { control: saved.control } : {}),
          offset: unsent ? saved.offset : 0,
          writable: saved.writable,
          append: saved.append,
          dirty: saved.dirty,
          ...(saved.detached ? { detached: true } : {}),
          ...(saved.requestBase64 !== undefined ? { request: base64ToBytes(saved.requestBase64) } : {}),
          ...(saved.http !== undefined ? { http: saved.http } : {}),
        })
        if (saved.fd >= nextFd) nextFd = saved.fd + 1
      }
    }
  }
  for (const [fd, original] of init.state.aliases ?? []) {
    const entry = fds.get(original)
    if (entry) fds.set(fd, entry)
  }
  if (typeof init.state.nextFd === 'number' && Number.isSafeInteger(init.state.nextFd) && init.state.nextFd >= 4) {
    nextFd = init.state.nextFd
  }

  // The size is the terminal's (TIOCGWINSZ via tty_get, or tty_size) and changes on resize; a
  // COLUMNS/LINES pair fixed at startup would override it in curses.
  const ttyEnv: Record<string, string> = tty !== undefined ? { TERM: 'xterm-256color' } : {}
  // HOME is the process's own /tmp unless its environment names one: a program that keeps files
  // under ~ (IPython's profile, pip's cache) finds a writable home that never reaches the drive.
  const environment = (defaults: Readonly<Record<string, string>>, env: Readonly<Record<string, string>> = init.state.env,
    cwd = init.state.cwd) => Object.entries({ HOME: '/tmp', ...defaults, PWD: cwd, ...ttyEnv, ...env })
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
  let argBytes = init.state.args.map(a => utf8(a))
  let envBytes = environment({}).map(e => utf8(e))

  const writeOut = (bytes: Uint8Array, outPtr: number, outCap: number): number => {
    keepResult = false
    lastOut = bytes
    const copyLen = Math.min(bytes.byteLength, outCap >>> 0)
    if (copyLen > 0) u8().set(bytes.subarray(0, copyLen), outPtr >>> 0)
    return bytes.byteLength
  }

  /** How many entries a drive directory holds at any depth, counted up to `most` of the committed ones. */
  const entriesBelow = (sub: string, most: number): number => {
    const at = treeRoot === null ? null : committedPathOf(moves, sub)
    const committed = treeRoot === null || at === null ? 0 : countCommittedVfsBelow(cas, treeRoot, at, most, partition, onMissingCas)
    if (at !== null) reads.pure = false
    const own = new Set<string>()
    for (const paths of [overlay, overlayDirs, linked, linkedDirs]) for (const path of paths.keys()) if (path.startsWith(sub + '/')) own.add(path)
    return committed + own.size
  }
  /** The names a drive directory lists (the committed ones read as this step's reads). */
  const driveNames = (sub: string): string[] => {
    const names = new Set<string>(movedInNames(moves, sub))
    const at = treeRoot === null ? null : committedPathOf(moves, sub)
    if (treeRoot !== null && at !== null) {
      reads.pure = false
      const committedNames = recordedRead(() => getCommittedVfsChildren(cas, treeRoot, at, partition, onMissingCas), listingDigest, digest => { reads.dirs[at] = digest })
      for (const name of committedNames) names.add(name)
    }
    const prefix = sub === '/' ? '/' : sub + '/'
    for (const path of [...overlay.keys(), ...overlayDirs, ...linked.keys(), ...linkedDirs]) {
      const name = path.slice(prefix.length)
      if (path.startsWith(prefix) && name && !name.includes('/')) names.add(name)
    }
    return [...names].sort()
  }
  // A rename seals the commands for what the step did before it (its phase), so that the `move`
  // applies to the drive as the step saw it. What the drive holds as a phase begins: the committed
  // tree, moved, and what the sealed commands put there or took away.
  const sealed: DriveCommand[] = []
  const sealedBlobs: StagedContent[] = []
  /** The same with no file inline: for a step whose output does not fit otherwise (`fitStepOutput`). */
  const sealedByReference: DriveCommand[] = []
  const sealedByReferenceBlobs: StagedContent[] = []
  const sealedPresent = new Set<string>()
  const sealedGone = new Set<string>()
  let phaseLinks = 0
  /** The paths changed besides `quantumWritten`, `quantumDeleted` and `quantumDirs`: by the sealed commands, one of which may name many files, and by links. */
  let otherPaths = 0
  const changedPaths = (): number => otherPaths + quantumWritten.size + quantumDeleted.size + quantumDirs.size
  const atPhaseStart = (sub: string): boolean => !sealedGone.has(sub) && (sealedPresent.has(sub) || (treeRoot === null
    ? Object.hasOwn(init.state.overlayFiles, sub) || (init.state.overlayDirs ?? []).includes(sub) : lookup(sub) !== null))
  /** Call after a change to the drive: a step that has enough of them stops at the program's next stop. */
  const pathChanged = (): void => {
    if (changedEnough || changedPaths() < init.pathLimit) return
    changedEnough = true
    stopNext()
  }
  /** Take the file at `sub` off the drive: a `delete` is staged when it was there as the phase began. */
  const driveRemoveFile = (sub: string): void => {
    overlay.delete(sub)
    linked.delete(sub)
    deleted.add(sub)
    quantumWritten.delete(sub)
    if (atPhaseStart(sub)) quantumDeleted.add(sub)
    flushedPaths.delete(sub)
    pathChanged()
  }
  /** Files named as libraries that were staged by reference: one written inline, or in pages (over 16 MiB), is built when it is loaded. */
  const libraries = new Set<string>()
  /** The commands for what the step did in its current phase; `blobs` receives the files by reference. */
  const phaseCommands = (blobs: StagedContent[], inlineBytes?: number): DriveCommand[] => {
    const cmds: DriveCommand[] = []
    // Each link's files that are still its own (not deleted, linked again or written since).
    const lists = links.map(() => [] as [string, string, number][])
    for (const [p, link] of linked) {
      if (link.group >= phaseLinks && !quantumWritten.has(p)) lists[link.group]!.push([p.slice(links[link.group]!.length + 1), link.ref, link.size])
    }
    const linkTrees = lists.flatMap((files, group) => files.length > 0 ? [{ path: links[group]!, files }] : [])
    const scopes = init.vfsAllow?.map(stripMnt).filter((r): r is string => r !== null)
    const written = [...quantumWritten.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([p, bytes]) => [p, bytes, 0o644] as const)
    const { trees, writes } = stageDriveFiles(written, scopes, blobs, inlineBytes)
    for (const { files } of [...linkTrees, ...trees]) for (const [p, ref] of files) if (LIBRARY_RE.test(p)) libraries.add(ref)
    for (const { arguments: { path, casRef: ref } } of writes) if (typeof ref === 'string' && typeof path === 'string' && LIBRARY_RE.test(path)) libraries.add(ref)
    // Deepest first, as a one-shot run stages them: a removed directory's files go before it
    for (const p of [...quantumDeleted].sort((a, b) => b.length - a.length || (a < b ? -1 : 1))) {
      cmds.push({ command: 'delete', arguments: { path: p } })
    }
    // A writeTree makes the directories above its files: a mkdir of one of them is not staged.
    const made = driveTreeDirs([...linkTrees, ...trees])
    for (const p of [...quantumDirs].sort()) if (!made.has(p)) cmds.push({ command: 'mkdir', arguments: { path: p } })
    pushAll(cmds, driveTreeCommands([...linkTrees, ...trees], blobs))
    pushAll(cmds, writes)
    return inlineBytes === 0 ? listedDeletes(outermostDeletes(cmds), scopes, blobs) : cmds
  }
  /** Whether `commands` take less room with everything by reference: files inline, or many deletes. */
  const holdsInline = (commands: readonly DriveCommand[]): boolean =>
    commands.some(c => c.arguments.base64 !== undefined) || commands.filter(c => c.command === 'delete').length > DRIVE_INLINE_WRITE_FILES
  /** Stage the phase's commands, and begin the next phase on the drive they leave. */
  const seal = (): void => {
    const blobs: StagedContent[] = [], commands = phaseCommands(blobs)
    pushAll(sealed, commands)
    pushAll(sealedBlobs, blobs)
    const inline = holdsInline(commands)
    pushAll(sealedByReference, inline ? phaseCommands(sealedByReferenceBlobs, 0) : commands)
    if (!inline) pushAll(sealedByReferenceBlobs, blobs)
    for (const p of quantumDeleted) { sealedGone.add(p); sealedPresent.delete(p) }
    const phaseLinked = [...linked].filter(([p, link]) => link.group >= phaseLinks && !quantumWritten.has(p)).map(([p]) => p)
    for (const p of [...quantumDirs, ...linkedDirs, ...phaseLinked, ...quantumWritten.keys()]) { sealedPresent.add(p); sealedGone.delete(p) }
    otherPaths = changedPaths()
    quantumWritten.clear()
    quantumDeleted.clear()
    removedDirs.clear()
    quantumDirs.clear()
    phaseLinks = links.length
  }
  const liveFds = (): Set<QuantumFd> => new Set([...fds.values(), ...mappedFiles.values()])
  /** An open descriptor of a file removed or replaced keeps the bytes it has, apart from the tree. */
  const detachFds = (full: string): void => {
    for (const fd of liveFds()) if (fd.path === full) fd.detached = true
  }
  /** Descriptors open at `from` or below it follow it to `to`. */
  const moveFds = (from: string, to: string): void => {
    for (const fd of liveFds()) {
      if (fd.path === from) fd.path = to
      else if (fd.path.startsWith(from + '/')) fd.path = to + fd.path.slice(from.length)
    }
  }

  const resolveRel = (dirFd: number, ptr: number, len: number): string | null => {
    const base = fds.get(dirFd)
    if (base?.kind !== 'dir' && base?.kind !== 'preopen') return null
    chargeCall(len >>> 0)
    const rel = readStr(ptr, len)
    const combined = rel.startsWith('/') ? rel : (base.path === '/' ? `/${rel}` : `${base.path}/${rel}`)
    return normVfsPath(combined)
  }

  const stripMnt = (p: string): string | null => {
    if (p === '/mnt') return '/'
    if (p.startsWith('/mnt/')) return p.slice(4)
    return null
  }

  /**
   * `change` `length` bytes of the file of `entry` at `offset`, after which it has `size` bytes, and
   * put it where its path is. That costs `bytes` of content written and, for the first change of a
   * file kept as a blob, what stays of it, paid here before anything is read or changed. A step holds
   * no more of one file than the process's memory ceiling, whatever the file's size: FBIG past that. A
   * virtual file is written whole, so there the size counts. `/tmp` is bounded in all by what a store
   * takes for it: NOSPC past that.
   */
  const changeFile = (entry: QuantumFd, size: number, offset: number, length: number, bytes: number, change: (file: PagedFile) => void): number => {
    const file = entry.content!, added = file.added(offset, length)
    const inTmp = entry.detached ? null : tmpSub(entry.path), virtual = ChronologFs.split(entry.path) !== null
    const whole = virtual && !entry.control
    if (size > Number.MAX_SAFE_INTEGER || (virtual ? size : file.held(size, added)) > init.tmpCap) {
      chargeCall()
      return ERRNO_FBIG
    }
    chargeCall(whole ? Math.max(bytes, size) : bytes + file.reads(size))
    if (inTmp !== null) {
      const room = init.tmpCap - tmpBytes + tmpStored(inTmp)
      if (file.stored(size, added) > room && file.stored(size, file.filled(offset, length)) > room) return ERRNO_NOSPC
    }
    change(file)
    entry.dirty = true
    delete entry.inPlace
    if (entry.detached) return 0
    const sub = stripMnt(entry.path)
    if (inTmp !== null) tmpPut(inTmp, file)
    else if (sub !== null) {
      overlay.set(sub, file)
      flushedPaths.delete(sub)
    } else if (whole) return chronologFs!.writeFile(entry.path, file.bytes())
    return 0
  }
  /** Resize a file: what it gains costs what writing it would, though it takes no room. */
  const resize = (entry: QuantumFd, size: number): number => {
    const gained = Math.max(0, size - fdSize(entry))
    if (size !== fdSize(entry)) return changeFile(entry, size, 0, 0, gained, file => { file.truncate(size) })
    chargeCall()
    return 0
  }

  const flush = (entry: QuantumFd, ended = false): number => {
    if (entry.control !== undefined && chronologFs !== null) return flushChronologControlFd(entry, (control, bytes) => chronologFs.sendControl(control, bytes, ended))
    // `/tmp` and `/src` are written through: nothing to flush
    if (tmpSub(entry.path) !== null || ChronologFs.split(entry.path) !== null) {
      entry.dirty = false
      return 0
    }
    if (!entry.dirty || entry.detached || entry.kind !== 'file' || !allowed(entry.path)) return 0
    const sub = stripMnt(entry.path)!
    const file = entry.content!.snapshot()
    overlay.set(sub, file)
    quantumWritten.set(sub, file)
    if (!removedDirs.has(sub)) quantumDeleted.delete(sub)
    if (treeRoot === null) flushedPaths.add(sub)
    entry.dirty = false
    pathChanged()
    return 0
  }
  const syncFd = (fd: number): number => {
    const entry = fds.get(fd)
    if (entry === undefined) return 8
    return flush(entry)
  }

  // A program file run by its path, as in a one-shot run: whoever may read it may run it, and the
  // drive read records its content, so a replay and a fork run the same program.
  const fileProgram = (path: string): ReturnType<ExecuteWasiProcV3QuantumOptions['compileChild']> | number => {
    const file = fileAt(path)
    if (typeof file === 'number') return file
    if (file.byteLength > WASM_ENGINE_LIMITS.module_size) return 45 // ENOEXEC
    charge(file.byteLength)
    const bytes = file.bytes()
    return isWasmMagic(bytes) ? init.compileChild(bytes) : 45
  }

  // cposix/v1 clocks, as in a one-shot run: CLOCK_REALTIME (0) is the operation's time. The CPU
  // clocks (2, 3) count the fuel the process has used, one microsecond a unit, across all its
  // steps. CLOCK_MONOTONIC (1) adds that to the operation time: a busy loop sees it advance with
  // the work it does, a wait sees it advance by the time between the operations that resume it,
  // and a fork continues from its parent's checkpoint. Each value is a function of the operation,
  // the checkpoint and the fuel used so far, so a replay reads the same.
  const clockMs = () => init.state.clockMs !== undefined && init.state.clockMs > init.timeMs ? init.state.clockMs : init.timeMs
  let clockRead = init.state.clockMs !== undefined
  const cpuNs = (): bigint => (init.fuel.used + stepFuel()) * 1_000n
  const clockNs = (id: number): bigint => {
    if (id === 0) return BigInt(init.timeMs) * 1_000_000n
    if (id !== 1) return cpuNs()
    clockRead = true
    return BigInt(clockMs()) * 1_000_000n + cpuNs()
  }
  function makeExt(table: ExtDescriptors<QuantumFd>): WasiExt<QuantumFd> {
    return new WasiExt(table, {
      memory: u8, dataView: dv, charge, flush, nextSignal,
      terminal: file => tty !== undefined && isStdio(file) ? terminal : undefined,
      childEnded(pid) {
        const i = inbox.findIndex(d => d.kind === 'child' && d.pid === pid)
        if (i < 0) return undefined
        const [ended] = inbox.splice(i, 1)
        return Number.isSafeInteger(ended!.status) ? ended!.status! : 0
      },
      waitChild(pid) {
        wantInputYield = true
        wantYieldReason = 'child'
        waitPid = pid
      },
      write(file, offset, bytes) {
        if (!allowed(file.path)) return ERRNO_NOTCAPABLE
        const rc = changeFile(file, Math.max(fdSize(file), offset + bytes.length), offset, bytes.length, bytes.length, content => { content.write(offset, bytes) })
        if (rc !== 0) return rc
        const sent = flush(file)
        return sent === ERRNO_NOSPC ? 0 : sent
      },
      spawn(path, args, child, options) {
        if (depth >= 16) return 6
        const name = packageCommand(path)
        // A sliced job's child runs as a process of its own when its command has a stoppable build
        // and it writes and reads only the streams it shares with the job (a pipe or socket
        // between the two is local to this step). A child's own children run inside its step.
        const command = name !== null && depth === 0 && init.processes !== undefined && sharesStdio(child)
          ? init.processes(name) : undefined
        // Its pipe ends at fds 0 to 2 become pipes between processes; a socket keeps it in the step.
        const stdio = command !== undefined && init.pipeScope !== undefined ? ext.shareStdio(child, init.pipeScope)
          : command !== undefined && [0, 1, 2].every(fd => !child.handles.has(fd)) && child.passed.size === 0 ? [] : null
        if (command !== undefined && stdio !== null) {
          if (spawned.length >= MAX_SPAWNS_PER_QUANTUM) return 6
          const commandFuel = leastFuel(command.maxFuel, options.maxFuel)
          spawned.push({
            pid: child.pid, command: name!, argv: args,
            env: { ...command.defaults, ...(options.env ?? init.state.env) }, cwd: options.cwd ?? init.state.cwd,
            ...(commandFuel !== undefined ? { maxFuel: commandFuel } : {}),
            ...(stdio.length > 0 ? { stdio } : {}),
          })
          return { exitCode: 0, running: true }
        }
        const program = name !== null ? init.resolveChild(name) : fileProgram(path)
        if (typeof program === 'number') return program
        if (!program) return 44
        // The synchronous child gets its own execution frame but the same scoped drive, open
        // descriptions and output streams. Its fuel is the least of its package's budget, the one
        // it is started with and what the parent has left.
        const parent = { memory: guest.exported, fuel, fds, ext, nextFd, argBytes, envBytes, lastOut, keepResult }
        const left = parent.fuel.value as bigint
        const maxFuel = leastFuel(program.maxFuel, options.maxFuel)
        const own = maxFuel !== undefined && BigInt(maxFuel) < left
        const budget = own ? BigInt(maxFuel) : left
        const childExt = makeExt(child)
        const dl = deferredDynamicLinkImports()
        const childImports: WebAssembly.Imports = {
          ...callsOf(childExt), [PAUSE_MODULE]: PAUSE_NEVER,
          ...(program.compileSide !== undefined ? { env: dl.env } : {}),
        }
        const instance = instantiateWasm(program.module,
          program.compileSide !== undefined ? completeWasiImports(program.module, childImports) : childImports)
        const { exports } = instance
        if (typeof exports._start !== 'function') throw new Error('WASM_CONTINUATION_CHILD_ENTRY')
        depth++
        guest.exported = exports.memory
        fuel = exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
        fuel.value = budget
        fuelFloor += left - budget
        fds = child.files
        nextFd = 4
        ext = childExt
        argBytes = args.map(a => utf8(a))
        envBytes = environment(program.defaults, options.env, options.cwd).map(e => utf8(e))
        lastOut = new Uint8Array(0)
        keepResult = false
        try {
          if (program.compileSide !== undefined) {
            // The same loader as a top-level process: the same file view, resolution and pinning.
            const childEnv = options.env ?? init.state.env
            const compileSide = program.compileSide
            dl.bind(new DynamicLinker({
              readFile: libraryFile, cwd: () => options.cwd ?? init.state.cwd,
              libraryPath: () => (childEnv.LD_LIBRARY_PATH ?? '').split(':').filter(dir => dir !== ''),
              charge, compile: compileSide,
              compiled: () => { throw new Error('WASM_CONTINUATION_CHILD_RESTORE') },
              callGuest: call => call(),
            }, instance))
          }
          ;(exports._start as () => void)()
          return { exitCode: 0 }
        } catch (error) {
          if (error instanceof WasmContinuationExitSignal) return { exitCode: error.code }
          if ((exports[WASM_GROW_REFUSED_GLOBAL_EXPORT] as WebAssembly.Global).value !== 0) {
            throw new HostFaultError('wasm continuation: the host refused to grow a child\'s memory below its maximum', { cause: error })
          }
          // The child used its own budget: it stops with SIGXCPU, and the parent pays that budget.
          if (own && (fuel.value as bigint) < 0n) return { exitCode: 0, signal: SIGXCPU }
          if (Number((exports[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global).value) > WASM_MAX_CALL_DEPTH || outOfFrames(exports)) {
            throw new Error('WASM_CONTINUATION_DEPTH_EXHAUSTED', { cause: error })
          }
          throw error
        } finally {
          for (const file of fds.values()) flush(file, true)
          const rest = fuel.value as bigint
          parent.fuel.value = left - budget + (own && rest < 0n ? 0n : rest)
          fuelFloor -= left - budget
          guest.exported = parent.memory
          ;({ fuel, fds, ext, nextFd, argBytes, envBytes, lastOut, keepResult } = parent)
          depth--
        }
      },
    })
  }
  /** The file at `full` as the process sees it now, or the errno of running what is there. */
  function fileAt(full: string): PagedFile | number {
    const pkg = pkgSub(full), inTmp = tmpSub(full)
    if (pkg !== null) {
      const node = init.packages.stat(pkg)
      return node === null ? 44 : node.kind !== 'file' ? 2 : PagedFile.over(node.reader, pageStore) // ENOENT, EACCES
    }
    if (chronologFs !== null && ChronologFs.split(full) !== null) {
      const node = chronologFs.stat(full)
      return node === null ? 44 : node.kind !== 'file' ? 2 : PagedFile.over(chronologFileContent(node), pageStore)
    }
    if (inTmp !== null) return tmp.files.get(inTmp)?.file.snapshot() ?? (tmpStat(inTmp) === null ? 44 : 2)
    const sub = stripMnt(full)
    if (sub === null) return 44
    if (!allowed(full)) return ERRNO_NOTCAPABLE
    const entry = stat(sub)
    return entry === null ? 44 : entry.kind !== 'file' ? 2 : driveFile(sub, entry)
  }
  /** The drive file `entry` at `sub` as it is now, whatever is written there later. */
  function driveFile(sub: string, entry: VfsEntry | null): PagedFile {
    return overlay.get(sub)?.snapshot() ?? PagedFile.over(openCommittedVfsFile(cas, entry, partition) ?? new Uint8Array(0), pageStore)
  }
  /** The loader's view of a library: null when it is missing, no file or out of scope. */
  function libraryFile(full: string): Uint8Array | null {
    const file = fileAt(full)
    if (typeof file === 'number') return null
    if (file.byteLength > WASM_ENGINE_LIMITS.module_size) throw new DynamicLinkError(`${full}: file too large`)
    chargeCall(file.byteLength)
    const bytes = readable(() => file.bytes())
    if (typeof bytes === 'number') throw new DynamicLinkError(`${full}: input/output error`)
    return bytes
  }
  let ext = makeExt(new ExtDescriptors(fds, undefined, init.procIds?.pid ?? 1, init.procIds?.ppid ?? 0))
  if (init.state.ext) ext.restore(init.state.ext, id => id < 0 ? mappedFiles.get(id) : fds.get(id))
  if (init.procIds !== undefined) ext.reservePids(init.procIds.nextPid)
  if ((init.pipes?.length ?? 0) > 0 || (init.stdio?.length ?? 0) > 0) {
    extUsed = true
    // A stream that is a pipe end replaces the standard stream at its fd.
    for (const s of init.stdio ?? []) fds.delete(s.fd)
    ext.openShared(init.pipes ?? [], init.stdio ?? [])
  }

  /**
   * A blocking end of a pipe between processes that cannot go on: the process stops until another
   * one acts on it. A child running inside the step cannot stop there: the step is given up and
   * runs again from its start once the pipe changes (`QuantumPipeRewind`), when that can help.
   */
  const pipeWait = (fd: number, rc: number, write: boolean): number => {
    if (rc === 6 && depth > 0 && ext.waitCanEnd(fd, write)) throw new QuantumPipeRewind(startFuel - ((fuel.value as bigint) + fuelFloor))
    if (rc === 6 && depth === 0 && ext.waitsElsewhere(fd)) {
      wantInputYield = true
      wantYieldReason = 'pipe'
    }
    return rc
  }

  const fdStat = (fd: number, outPtr: number, extended = false) => {
    if (ext.table.handles.has(fd)) return ext.filestat(fd, outPtr, extended)
    if (isStdio(fds.get(fd)) || fds.get(fd)?.kind === 'chronolog') {
      const p = outPtr >>> 0
      u8().fill(0, p, p + 64)
      dv().setUint8(p + 16, 2)
      if (extended) writePosixMode(dv(), outPtr, { kind: 'device' })
      return 0
    }
    const entry = fds.get(fd)
    if (entry === undefined) return 8
    const pkg = pkgSub(entry.path)
    const node = pkg === null ? null : init.packages.stat(pkg)
    const inTmp = tmpSub(entry.path)
    if (extended) {
      const sub = stripMnt(entry.path)
      const stored = sub !== null && !entry.detached && allowed(entry.path) ? stat(sub) : null
      writePosixMode(dv(), outPtr, stored ?? {
        kind: entry.kind === 'file' ? 'file' : 'dir', readOnly: pkg !== null || entry.path === '/',
      })
    }
    const ino = node?.ino ?? (inTmp !== null && !entry.detached ? tmpStat(inTmp)?.ino : undefined)
    writeFilestat(outPtr, {
      kind: entry.kind === 'file' ? 'file' : 'dir',
      path: entry.path,
      size: fdSize(entry),
      ...(ino !== undefined ? { ino } : {}),
    })
    return 0
  }
  const pathStat = (dirFd: number, _flags: number, pathPtr: number, pathLen: number, outPtr: number, extended = false) => {
    const full = resolveRel(dirFd, pathPtr, pathLen)
    if (full === null) return 28
    if (full === CHRONOLOG_DEVICE) {
      u8().fill(0, outPtr >>> 0, (outPtr >>> 0) + 64)
      dv().setUint8((outPtr >>> 0) + 16, 2)
      if (extended) writePosixMode(dv(), outPtr, { kind: 'device' })
      return 0
    }
    const pkg = pkgSub(full)
    if (pkg !== null) {
      const node = init.packages.stat(pkg)
      if (node === null) return 44
      if (extended) writePosixMode(dv(), outPtr, { kind: node.kind, readOnly: true })
      writeFilestat(outPtr, { kind: node.kind, path: full, ino: node.ino, size: node.kind === 'file' ? node.size : 0 })
      return 0
    }
    if (tmpSub(full) !== null) {
      const entry = tmpStat(tmpSub(full)!)
      if (entry === null) return 44
      if (extended) writePosixMode(dv(), outPtr, entry)
      writeFilestat(outPtr, entry)
      return 0
    }
    if (chronologFs !== null && ChronologFs.split(full) !== null) {
      const node = chronologFs.stat(full)
      if (node === null) return 44
      if (extended) writePosixMode(dv(), outPtr, { kind: node.kind, readOnly: node.readOnly })
      writeFilestat(outPtr, { kind: node.kind, path: full, ino: node.ino, size: node.size })
      return 0
    }
    const sub = stripMnt(full)
    if (sub === null) {
      if (full !== '/') return 44
      if (extended) writePosixMode(dv(), outPtr, { kind: 'dir', readOnly: true })
      writeFilestat(outPtr, ROOT_DIR)
      return 0
    }
    if (!allowed(full)) return ERRNO_NOTCAPABLE
    const entry = stat(sub)
    if (entry === null) return 44
    if (extended) writePosixMode(dv(), outPtr, entry)
    writeFilestat(outPtr, entry)
    return 0
  }
  const posixStat = posixStatImports(u8, fdStat, pathStat)
  const wasi: Record<string, (...a: never[]) => unknown> = {
    args_sizes_get: (argcPtr: number, bufSizePtr: number) => {
      dv().setUint32(argcPtr >>> 0, argBytes.length, true)
      dv().setUint32(bufSizePtr >>> 0, argBytes.reduce((s, b) => s + b.byteLength + 1, 0), true)
      return 0
    },
    args_get: (argvPtr: number, bufPtr: number) => {
      let ptr = bufPtr >>> 0
      const view = dv()
      const mem = u8()
      for (let i = 0; i < argBytes.length; i++) {
        view.setUint32((argvPtr >>> 0) + i * 4, ptr, true)
        mem.set(argBytes[i]!, ptr)
        mem[ptr + argBytes[i]!.byteLength] = 0
        ptr += argBytes[i]!.byteLength + 1
      }
      return 0
    },
    environ_sizes_get: (countPtr: number, bufSizePtr: number) => {
      dv().setUint32(countPtr >>> 0, envBytes.length, true)
      dv().setUint32(bufSizePtr >>> 0, envBytes.reduce((s, b) => s + b.byteLength + 1, 0), true)
      return 0
    },
    environ_get: (environPtr: number, bufPtr: number) => {
      let ptr = bufPtr >>> 0
      const view = dv()
      const mem = u8()
      for (let i = 0; i < envBytes.length; i++) {
        view.setUint32((environPtr >>> 0) + i * 4, ptr, true)
        mem.set(envBytes[i]!, ptr)
        mem[ptr + envBytes[i]!.byteLength] = 0
        ptr += envBytes[i]!.byteLength + 1
      }
      return 0
    },
    clock_res_get: (_id: number, outPtr: number) => {
      dv().setBigUint64(outPtr >>> 0, 1_000_000n, true)
      return 0
    },
    clock_time_get: (id: number, _prec: bigint, outPtr: number) => {
      dv().setBigUint64(outPtr >>> 0, clockNs(id >>> 0), true)
      return 0
    },
    random_get: (bufPtr: number, bufLen: number) => {
      const n = bufLen >>> 0
      guest.range(bufPtr, n)
      chargeCall(n, Math.ceil(n / 32))
      const out = new Uint8Array(n)
      let off = 0
      while (off < n) {
        const d = sha256Sync(utf8(`${init.intentId}\0${rngCounter++}`))
        const take = Math.min(d.byteLength, n - off)
        out.set(d.subarray(0, take), off)
        off += take
      }
      u8().set(out, bufPtr >>> 0)
      return 0
    },
    fd_prestat_get: (fd: number, outPtr: number) => {
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'preopen') return 8
      dv().setUint8(outPtr >>> 0, 0)
      dv().setUint32((outPtr >>> 0) + 4, utf8(entry.path).byteLength, true)
      return 0
    },
    fd_prestat_dir_name: (fd: number, pathPtr: number, pathLen: number) => {
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'preopen') return 8
      const b = utf8(entry.path)
      u8().set(b.subarray(0, pathLen >>> 0), pathPtr >>> 0)
      return 0
    },
    fd_fdstat_get: (fd: number, outPtr: number) => {
      if (ext.table.handles.has(fd)) return ext.fdstat(fd, outPtr)
      const p = outPtr >>> 0
      const view = dv()
      const entry = fds.get(fd)
      if (isStdio(entry)) {
        view.setUint8(p, 2)
        view.setUint16(p + 2, entry!.kind === 'stdin' && stdinNonblock ? 4 : entry!.append ? 1 : 0, true)
        // A terminal cannot seek or tell, which is how Preview 1 guests recognize one (isatty).
        const rights = tty !== undefined ? 0x1fff_ffffn & ~0x24n : 0x1fff_ffffn
        view.setBigUint64(p + 8, rights, true)
        view.setBigUint64(p + 16, rights, true)
        return 0
      }
      if (entry === undefined) return 8
      view.setUint8(p, entry.kind === 'file' ? 4 : entry.kind === 'chronolog' ? 2 : 3)
      view.setUint16(p + 2, entry.append ? 1 : 0, true)
      view.setBigUint64(p + 8, 0x1fff_ffffn, true)
      view.setBigUint64(p + 16, 0x1fff_ffffn, true)
      return 0
    },
    fd_fdstat_set_flags: (fd: number, flags: number) => {
      if (ext.table.handles.has(fd)) {
        if (flags & ~4) return 58
        if (flags & 4) ext.table.nonblock.add(fd)
        else ext.table.nonblock.delete(fd)
        return 0
      }
      const entry = fds.get(fd)
      if (entry === undefined) return 8
      // Only standard input can wait; APPEND is fixed at open. Other flags are not supported.
      if (flags & ~5 || (flags & 1) !== (entry.append ? 1 : 0)) return 58
      if (flags & 4 && entry.kind !== 'stdin') return 58
      if (entry.kind === 'stdin') stdinNonblock = (flags & 4) !== 0
      return 0
    },
    fd_read: (fd: number, iovsPtr: number, iovsLen: number, nreadPtr: number) => {
      if (ext.table.handles.has(fd)) return pipeWait(fd, ext.transfer(fd, iovsPtr, iovsLen, nreadPtr, false), false)
      const entry = fds.get(fd)
      if (entry?.kind === 'stdin') {
        // A terminal read returns at most what the discipline has made readable (one line in
        // canonical mode); an EOF mark answers 0 once. Without a tty stdin is a fixed buffer.
        const ready = tty !== undefined ? terminalReadable() : { count: stdinBuf.byteLength - stdinOff, eof: false }
        const { parts, total, asked } = guest.pieces(iovsPtr, iovsLen, ready.eof ? 0 : ready.count, pay)
        chargeCall(total)
        for (const part of parts) {
          part.set(stdinBuf.subarray(stdinOff, stdinOff + part.byteLength))
          stdinOff += part.byteLength
        }
        dv().setUint32(nreadPtr >>> 0, total, true)
        if (ready.eof) {
          eofs = eofs.filter(at => at !== stdinOff)
          return 0
        }
        // Raw mode with VMIN 0 never waits. Otherwise an empty terminal read suspends the guest.
        const waits = tty !== undefined && tty.blockingStdin !== false && (termios.lflag & ICANON || termios.cc[VMIN] !== 0)
        if (total === 0 && asked > 0 && waits) {
          if (stdinNonblock) return 6
          wantInputYield = true
          wantYieldReason = 'stdin'
          return 6 // WASI EAGAIN: the program stops here until stdin is delivered
        }
        return 0
      }
      if (entry?.kind === 'chronolog' && entry.http !== undefined && entry.offset >= fdSize(entry)) {
        // An HTTP call waits, like `await_http`, until the owner's receipt is delivered.
        const receipt = httpReceipt(entry.http.id as string)
        if (receipt === null) {
          httpRequest = { ...entry.http, id: entry.http.id as string }
          return 6 // AGAIN: the process suspends at its next poll point with waitReason http:<id>
        }
        const { data, body } = chronologDeviceHttpAnswer(receipt, openHttpBody, wholeBlob, bytes => bytesToHex(sha256Sync(bytes)))
        takeHttpReceipt(entry.http.id as string)
        entry.data = data
        if (body !== undefined) entry.content = PagedFile.over(body, pageStore)
        entry.offset = 0
        delete entry.http
      }
      if (entry === undefined || (entry.kind !== 'file' && entry.kind !== 'chronolog')) return entry?.kind === 'dir' ? 31 : 8
      const { parts, total } = guest.pieces(iovsPtr, iovsLen, Math.max(0, fdSize(entry) - entry.offset), pay)
      chargeCall(total)
      // The position moves once all is read: a call that lacks content is made again
      let at = entry.offset
      for (const part of parts) {
        const head = entry.data.subarray(at, at + part.byteLength)
        part.set(head)
        entry.content?.readInto(at + head.byteLength - entry.data.byteLength, part.subarray(head.byteLength))
        at += part.byteLength
      }
      entry.offset = at
      dv().setUint32(nreadPtr >>> 0, total, true)
      return 0
    },
    fd_write: (fd: number, iovsPtr: number, iovsLen: number, nwrittenPtr: number) => {
      if (ext.table.handles.has(fd)) return pipeWait(fd, ext.transfer(fd, iovsPtr, iovsLen, nwrittenPtr, true), true)
      const entry = fds.get(fd)
      // Standard input takes writes where it is the terminal (`/dev/tty`)
      if (entry === undefined || entry.kind === 'dir' || entry.kind === 'preopen' || !entry.writable) return 8
      const { parts, total } = guest.pieces(iovsPtr, iovsLen, Infinity, pay)
      if (entry.kind === 'file' && total > 0) {
        // A write there is no room for writes nothing
        const start = entry.append ? fdSize(entry) : entry.offset, end = start + total
        const rc = changeFile(entry, Math.max(fdSize(entry), end), start, total, total, file => {
          let at = start
          for (const part of parts) {
            file.write(at, part)
            at += part.byteLength
          }
          entry.offset = end
        })
        if (rc !== 0) return rc
      } else {
        chargeCall(total)
        for (const part of parts) {
          if (entry.kind === 'chronolog') chronologDeviceWrite(entry, part, deviceAnswer)
          else emit(entry.kind === 'stderr' ? 'stderr' : 'stdout', part.slice())
        }
      }
      dv().setUint32(nwrittenPtr >>> 0, total, true)
      return 0
    },
    fd_close: (fd: number) => {
      if (fd <= 3 || ext.table.handles.has(fd)) charge()
      const entry = fds.get(fd)
      const flushRc = entry ? flush(entry) : 0
      const closeRc = ext.table.close(fd)
      return flushRc !== 0 ? flushRc : closeRc
    },
    fd_seek: (fd: number, delta: bigint, whence: number, outPtr: number) => {
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file') return 8
      const d = Number(delta)
      const next = whence === 0 ? d : whence === 1 ? entry.offset + d : fdSize(entry) + d
      if (next < 0) return 28
      entry.offset = next
      dv().setBigUint64(outPtr >>> 0, BigInt(next), true)
      return 0
    },
    // Read at an offset without moving the file position. Pipes, sockets and stdio cannot seek.
    fd_pread: (fd: number, iovsPtr: number, iovsLen: number, offset: bigint, nreadPtr: number) => {
      if (ext.table.handles.has(fd) || isStdio(fds.get(fd))) return 70 // ESPIPE
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file') return 8
      if (offset < 0n || offset > BigInt(Number.MAX_SAFE_INTEGER)) return 28
      const saved = entry.offset
      entry.offset = Number(offset)
      try {
        return (wasi.fd_read as (fd: number, iovs: number, count: number, out: number) => number)(fd, iovsPtr, iovsLen, nreadPtr)
      } finally { entry.offset = saved }
    },
    fd_pwrite: (fd: number, iovsPtr: number, iovsLen: number, offset: bigint, nwrittenPtr: number) => {
      if (ext.table.handles.has(fd) || isStdio(fds.get(fd))) return 70 // ESPIPE
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file' || !entry.writable) return 8
      if (offset < 0n || offset > BigInt(Number.MAX_SAFE_INTEGER)) return 28
      const saved = entry.offset
      entry.offset = Number(offset)
      try {
        return (wasi.fd_write as (fd: number, iovs: number, count: number, out: number) => number)(fd, iovsPtr, iovsLen, nwrittenPtr)
      } finally { entry.offset = saved }
    },
    // The drive keeps no times a process can set.
    // The resident filesystem has no hard links or symbolic links, like the one-shot runtime.
    path_link: () => 52,
    path_symlink: () => 52,
    fd_filestat_set_size: (fd: number, size: bigint) => {
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file') return 8
      if (!entry.writable) return 2
      if (size < 0n || size > BigInt(Number.MAX_SAFE_INTEGER)) return 28
      return resize(entry, Number(size))
    },
    fd_allocate: (fd: number, offset: bigint, length: bigint) => {
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file') return 8
      if (!entry.writable) return 2
      if (offset < 0n || length <= 0n) return 28
      const end = offset + length
      if (end > BigInt(Number.MAX_SAFE_INTEGER)) return ERRNO_FBIG
      return end <= BigInt(fdSize(entry)) ? 0 : resize(entry, Number(end))
    },
    fd_filestat_set_times: () => 58, // ENOTSUP
    // Build tools touch unpacked directories. Temporary timestamps, like the
    // one-shot runtime's, are normalized to zero and never read a wall clock.
    path_filestat_set_times: (dirFd: number, flags: number, ptr: number, len: number, _atime: bigint, _mtime: bigint, times: number) => {
      const full = resolveRel(dirFd, ptr, len)
      if (full === null) return 28
      const path = tmpSub(full)
      if (path === null) return 58 // The drive and packages still refuse timestamp changes.
      if ((flags & ~1) || (times & ~15) || (times & 3) === 3 || (times & 12) === 12) return 28
      return tmpStat(path) === null ? 44 : 0
    },
    fd_tell: (fd: number, outPtr: number) => {
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file') return 8
      dv().setBigUint64(outPtr >>> 0, BigInt(entry.offset), true)
      return 0
    },
    fd_filestat_get: fdStat,
    path_open: (dirFd: number, _dirFlags: number, pathPtr: number, pathLen: number, oflags: number, _rb: bigint, _ri: bigint, fdflags: number, outFdPtr: number) => {
      const full = resolveRel(dirFd, pathPtr, pathLen)
      if (full === null) return 28
      if (full === '/dev/tty') {
        // The controlling terminal: another read/write description of the process's terminal.
        if (tty === undefined) return 60 // ENXIO
        const fd = ext.table.openSlot(nextFd)
        if (fd < 0) return 33
        fds.set(fd, { kind: 'stdin', path: full, data: new Uint8Array(0), offset: 0, writable: true, append: false, dirty: false })
        nextFd = fd + 1
        dv().setUint32(outFdPtr >>> 0, fd, true)
        return 0
      }
      if (full === CHRONOLOG_DEVICE) {
        // A character device: every open is a new description, with nothing to create or truncate.
        if (oflags & 2) return 54 // ENOTDIR
        if ((oflags & 5) === 5) return 20 // EEXIST
        const fd = ext.table.openSlot(nextFd)
        if (fd < 0) return 33
        fds.set(fd, { kind: 'chronolog', path: full, data: new Uint8Array(0), offset: 0, writable: true, append: false, dirty: false })
        nextFd = fd + 1
        dv().setUint32(outFdPtr >>> 0, fd, true)
        return 0
      }
      const creat = (oflags & 1) !== 0
      const directory = (oflags & 2) !== 0
      const exclusive = (oflags & 4) !== 0
      const trunc = (oflags & 8) !== 0
      const append = (fdflags & 1) !== 0
      const pkg = pkgSub(full)
      if (pkg !== null) {
        // Packages are read-only: a file opens for reading, nothing is created or truncated.
        const node = init.packages.stat(pkg)
        if (node === null) return creat ? 69 : 44
        if (creat && exclusive) return 20
        if (directory && node.kind !== 'dir') return 54
        if (node.kind === 'dir' && (creat || trunc)) return 31
        if (trunc) return 69
        const fd = ext.table.openSlot(nextFd)
        if (fd < 0) return 33
        nextFd = fd + 1
        fds.set(fd, {
          kind: node.kind, path: full, data: new Uint8Array(0), offset: 0, writable: false, append: false, dirty: false,
          ...(node.kind === 'file' ? { content: PagedFile.over(node.reader, pageStore), inPlace: true } : {}),
        })
        dv().setUint32(outFdPtr >>> 0, fd, true)
        return 0
      }
      const inTmp = tmpSub(full)
      if (inTmp !== null) {
        const existing = tmpStat(inTmp)
        if (existing === null && (!creat || directory)) return 44 // ENOENT
        if (existing !== null && creat && exclusive) return 20 // EEXIST
        if (directory && existing?.kind !== 'dir') return 54 // ENOTDIR
        if (existing?.kind === 'dir' && (creat || trunc)) return 31 // EISDIR
        if (existing === null && tmpPlace(inTmp) !== 0) return tmpPlace(inTmp)
        const fd = ext.table.openSlot(nextFd)
        if (fd < 0) return 33
        const kind = existing?.kind === 'dir' ? 'dir' : 'file'
        const content = existing === null || trunc ? emptyFile() : tmp.files.get(inTmp)?.file.snapshot()
        if (kind === 'file' && (existing === null || trunc)) tmpPut(inTmp, content!)
        nextFd = fd + 1
        fds.set(fd, { kind, path: full, data: new Uint8Array(0), ...(content !== undefined ? { content } : {}), offset: 0, writable: kind === 'file', append, dirty: false })
        dv().setUint32(outFdPtr >>> 0, fd, true)
        return 0
      }
      if (chronologFs !== null && ChronologFs.split(full) !== null) {
        const opened = openChronologVirtualPath(chronologFs, full, oflags)
        if (!opened.ok) return opened.errno
        const fd = ext.table.openSlot(nextFd)
        if (fd < 0) return 33
        nextFd = fd + 1
        fds.set(fd, {
          kind: opened.kind, path: full, data: new Uint8Array(0), offset: 0, writable: opened.writable, append, dirty: false,
          ...(opened.kind === 'file' ? { content: PagedFile.over(opened.content, pageStore) } : {}),
          ...(opened.content instanceof Uint8Array ? {} : { inPlace: true }),
          ...(opened.control ? { control: opened.control } : {}),
        })
        dv().setUint32(outFdPtr >>> 0, fd, true)
        return 0
      }
      const sub = stripMnt(full)
      if (sub === null) {
        // Outside the drive and the packages only the root directory exists, and nothing can be
        // created: a missing path is ENOENT, as a search path a program probes expects. The root
        // opens as a one-shot run opens it, as a read-only directory.
        if (full !== '/') return creat ? 69 : 44
        if (creat && exclusive) return 20
        if (creat || trunc) return 31 // EISDIR
        const fd = ext.table.openSlot(nextFd)
        if (fd < 0) return 33
        nextFd = fd + 1
        fds.set(fd, { kind: 'dir', path: full, data: new Uint8Array(0), offset: 0, writable: false, append: false, dirty: false })
        dv().setUint32(outFdPtr >>> 0, fd, true)
        return 0
      }
      if (!allowed(full)) return ERRNO_NOTCAPABLE
      const fd = ext.table.openSlot(nextFd)
      if (fd < 0) return 33
      const existing = stat(sub)
      if (existing === null && (!creat || directory)) return 44 // ENOENT
      if (existing !== null && creat && exclusive) return 20 // EEXIST
      if (existing?.kind === 'symlink') return 32 // ELOOP
      if (directory && existing?.kind !== 'dir') return 54 // ENOTDIR
      if (existing?.kind === 'dir' && (creat || trunc)) return 31 // EISDIR
      const kind = existing?.kind === 'dir' ? 'dir' : 'file'
      const dirty = existing === null || trunc
      const content = kind === 'dir' ? undefined : dirty ? emptyFile() : driveFile(sub, existing)
      if (dirty) {
        overlay.set(sub, content!)
        flushedPaths.delete(sub)
        deleted.delete(sub)
      }
      nextFd = fd + 1
      fds.set(fd, { kind, path: full, data: new Uint8Array(0), ...(content !== undefined ? { content } : {}), offset: 0, writable: kind === 'file', append, dirty })
      dv().setUint32(outFdPtr >>> 0, fd, true)
      return 0
    },
    path_filestat_get: pathStat,
    path_readlink: (dirFd: number, pathPtr: number, pathLen: number, bufPtr: number, bufLen: number, outPtr: number) => {
      const full = resolveRel(dirFd, pathPtr, pathLen)
      if (full === null) return 28
      const pkg = pkgSub(full)
      if (pkg !== null) return init.packages.stat(pkg) === null ? 44 : 28 // packages hold no links
      if (tmpSub(full) !== null) return tmpStat(tmpSub(full)!) === null ? 44 : 28 // nor does /tmp
      if (chronologFs !== null && ChronologFs.split(full) !== null) return chronologFs.stat(full) === null ? 44 : 28
      const sub = stripMnt(full)
      if (sub === null) return full === '/' ? 28 : 44
      if (!allowed(full)) return ERRNO_NOTCAPABLE
      const entry = stat(sub)
      if (entry === null) return 44
      if (entry.kind !== 'symlink' || entry.target === undefined) return 28 // EINVAL: not a link
      const target = new TextEncoder().encode(entry.target)
      const n = Math.min(target.byteLength, bufLen >>> 0)
      u8().set(target.subarray(0, n), bufPtr >>> 0)
      dv().setUint32(outPtr >>> 0, n, true)
      return 0
    },
    path_create_directory: (dirFd: number, pathPtr: number, pathLen: number) => {
      const full = resolveRel(dirFd, pathPtr, pathLen)
      if (full === null) return 28
      const inTmp = tmpSub(full)
      if (inTmp !== null) {
        if (tmpStat(inTmp) !== null) return 20
        const placed = tmpPlace(inTmp)
        if (placed !== 0) return placed
        tmp.dirs.set(inTmp, tmp.nextIno++)
        return 0
      }
      if (chronologFs !== null && ChronologFs.split(full) !== null) return chronologFs.mkdir(full)
      if (!allowed(full)) return ERRNO_NOTCAPABLE
      const sub = stripMnt(full)
      if (sub === null) return 69
      if (stat(sub) !== null) return 20
      const parent = sub.slice(0, sub.lastIndexOf('/')) || '/'
      if (allowed(mountPath(parent))) {
        const entry = stat(parent)
        if (entry === null) return 44
        if (entry.kind !== 'dir') return 54
      }
      overlayDirs.add(sub)
      quantumDirs.add(sub)
      deleted.delete(sub)
      pathChanged()
      return 0
    },
    path_unlink_file: (dirFd: number, pathPtr: number, pathLen: number) => {
      const full = resolveRel(dirFd, pathPtr, pathLen)
      if (full === null) return 28
      const inTmp = tmpSub(full)
      if (inTmp !== null) {
        const entry = tmpStat(inTmp)
        if (entry === null) return 44
        if (entry.kind === 'dir') return 31
        tmpBytes -= tmpStored(inTmp)
        tmp.files.delete(inTmp)
        detachFds(full)
        return 0
      }
      if (chronologFs !== null && ChronologFs.split(full) !== null) {
        const rc = chronologFs.unlink(full)
        if (rc === 0) detachFds(full)
        return rc
      }
      if (!allowed(full)) return ERRNO_NOTCAPABLE
      const sub = stripMnt(full)
      if (sub === null) return 69
      const entry = stat(sub)
      if (entry === null) return 44
      if (entry.kind === 'dir') return 31
      driveRemoveFile(sub)
      detachFds(full)
      return 0
    },
    path_remove_directory: (dirFd: number, pathPtr: number, pathLen: number) => {
      const full = resolveRel(dirFd, pathPtr, pathLen)
      if (full === null) return 28
      const inTmp = tmpSub(full)
      if (inTmp !== null) {
        if (inTmp === '/') return 2
        const entry = tmpStat(inTmp)
        if (entry === null) return 44
        if (entry.kind !== 'dir') return 54
        if (tmpHasChildren(inTmp)) return ERRNO_NOTEMPTY
        tmp.dirs.delete(inTmp)
        return 0
      }
      if (chronologFs !== null && ChronologFs.split(full) !== null) return chronologFs.rmdir(full)
      if (!allowed(full)) return ERRNO_NOTCAPABLE
      const sub = stripMnt(full)
      if (sub === null) return 69
      if (sub === '/') return 2
      const entry = stat(sub)
      if (entry === null) return 44
      if (entry.kind !== 'dir') return 54
      // Children outside a narrowed scope count too: the directory is not empty
      const prefix = sub + '/'
      if (driveNames(sub).some(name => stat(prefix + name) !== null)) return ERRNO_NOTEMPTY
      overlayDirs.delete(sub)
      quantumDirs.delete(sub)
      linkedDirs.delete(sub)
      deleted.add(sub)
      if (atPhaseStart(sub) && !quantumDeleted.has(sub)) { // a directory there as the phase began
        quantumDeleted.add(sub)
        removedDirs.add(sub)
      }
      pathChanged()
      return 0
    },
    // A rename never crosses between `/tmp` and the drive (EXDEV: the caller copies). On the drive, a
    // directory, or a file the drive holds as the phase began, moves by reference: the step stages
    // what it did so far, then a `move`. A file the phase wrote moves with its bytes.
    path_rename: (oldFd: number, oldPtr: number, oldLen: number, newFd: number, newPtr: number, newLen: number) => {
      const from = resolveRel(oldFd, oldPtr, oldLen)
      const to = resolveRel(newFd, newPtr, newLen)
      if (from === null || to === null) return 28
      const fromTmp = tmpSub(from)
      const toTmp = tmpSub(to)
      if ((fromTmp === null) !== (toTmp === null)) return ERRNO_XDEV
      if (fromTmp !== null && toTmp !== null) return tmpRename(fromTmp, toTmp, from, to)
      if (chronologFs !== null) {
        const fromCfs = ChronologFs.split(from)
        const toCfs = ChronologFs.split(to)
        if (fromCfs !== null && toCfs !== null) {
          const rc = chronologFs.rename(from, to)
          if (rc === 0) {
            if (from !== to) {
              detachFds(to)
              moveFds(from, to)
            }
          }
          return rc
        }
        if (fromCfs !== null || toCfs !== null) return ERRNO_XDEV
      }
      if (!allowed(from) || !allowed(to)) return ERRNO_NOTCAPABLE
      const fromSub = stripMnt(from)
      const toSub = stripMnt(to)
      if (fromSub === null || toSub === null) return 69
      if (fromSub === '/' || toSub === '/') return 2
      const src = stat(fromSub)
      if (src === null) return 44
      if (fromSub === toSub) return 0
      const dst = stat(toSub)
      if (src.kind === 'dir') {
        // Without a drive tree, what the step wrote stays in its checkpoint: nothing to move
        if (treeRoot === null) return 52
        if (dst !== null && dst.kind !== 'dir') return 54
        if (toSub.startsWith(fromSub + '/')) return 28
        if (dst !== null && driveNames(toSub).some(name => stat(`${toSub}/${name}`) !== null)) return ERRNO_NOTEMPTY
      } else if (src.kind !== 'file') {
        return 52
      } else if (dst?.kind === 'dir') {
        return 31
      }
      const parent = toSub.slice(0, toSub.lastIndexOf('/')) || '/'
      if (dst === null && allowed(mountPath(parent))) {
        const entry = stat(parent)
        if (entry === null) return 44
        if (entry.kind !== 'dir') return 54
      }
      const phaseOwns = quantumWritten.has(fromSub) || quantumDeleted.has(fromSub) || (linked.get(fromSub)?.group ?? -1) >= phaseLinks
      if (src.kind === 'dir' || (treeRoot !== null && !phaseOwns && atPhaseStart(fromSub))) {
        // A directory moves with all it holds, in one step. One that holds more than a step may change
        // is not moved but copied by the caller, file by file, as between two file systems.
        const below = src.kind === 'dir' ? entriesBelow(fromSub, init.pathLimit) : 0
        chargeCall(0, below)
        if (2 * (1 + below) > init.pathLimit && below > 0) return ERRNO_XDEV
        seal()
        sealed.push({ command: 'move', arguments: { from: fromSub, to: toSub, ...(dst !== null ? { overwrite: true } : {}) } })
        // Each entry leaves its old path and takes the new one
        otherPaths += 2 * (1 + below)
        moves.push({ from: fromSub, to: toSub })
        for (const paths of [overlay, deleted, overlayDirs, linked, linkedDirs, flushedPaths, sealedPresent, sealedGone] as (Map<string, unknown> | Set<string>)[]) moveKeys(paths, fromSub, toSub)
        detachFds(to)
        moveFds(from, to)
        pathChanged()
        return 0
      }
      const file = driveFile(fromSub, src)
      detachFds(to)
      driveRemoveFile(fromSub)
      overlay.set(toSub, file)
      quantumWritten.set(toSub, file)
      if (!removedDirs.has(toSub)) quantumDeleted.delete(toSub)
      deleted.delete(toSub)
      linked.delete(toSub)
      if (treeRoot === null) flushedPaths.add(toSub)
      moveFds(from, to)
      return 0
    },
    fd_readdir: (fd: number, bufPtr: number, bufLen: number, cookie: bigint, outUsedPtr: number) => {
      const entry = fds.get(fd)
      if (entry === undefined) return 8
      const pkg = pkgSub(entry.path)
      const inTmp = tmpSub(entry.path)
      const inChronolog = chronologFs !== null && ChronologFs.split(entry.path) !== null
      if (pkg === null && inTmp === null && !inChronolog && !allowed(entry.path)) return ERRNO_NOTCAPABLE
      if (entry.kind !== 'dir' && entry.kind !== 'preopen') return 54
      if (cookie < 0n) return 28
      const sub = stripMnt(entry.path)
      const items = new Map<string, VfsEntry>()
      if (inTmp !== null) {
        if (tmpStat(inTmp)?.kind !== 'dir') return 44
        const prefix = inTmp === '/' ? '/' : inTmp + '/'
        const names = [...tmp.dirs.keys(), ...tmp.files.keys()]
          .filter(path => path.startsWith(prefix) && !path.slice(prefix.length).includes('/')).sort()
        for (const path of names) items.set(path.slice(prefix.length), tmpStat(path)!)
      } else if (pkg !== null) {
        const listed = init.packages.readdir(pkg)
        if (listed === null) return 44
        for (const item of listed) items.set(item.name, { kind: item.kind, path: item.name, ino: item.ino })
      } else if (inChronolog) {
        const listed = chronologFs.readdir(entry.path)
        if (listed === null) return 44
        for (const item of listed) items.set(item.name, { kind: item.kind, path: item.name, ino: item.ino })
      } else if (sub === null) {
        items.set('mnt', { kind: 'dir', path: '/', ino: 1 })
        if (pkgMounted) items.set('pkg', { kind: 'dir', path: '/', ino: 3 })
        items.set('tmp', { kind: 'dir', path: '/', ino: TMP_ROOT_INO })
        if (chronologFs !== null) {
          for (const item of chronologFs.rootEntries()) items.set(item.name, { kind: item.kind, path: '/', ino: item.ino })
        }
      } else {
        if (stat(sub)?.kind !== 'dir') return 44
        const prefix = sub === '/' ? '/' : sub + '/'
        for (const name of driveNames(sub)) {
          const path = prefix + name
          if (!allowed(mountPath(path))) continue
          const child = stat(path)
          if (child !== null) items.set(name, child)
        }
      }
      const entries = [...items.entries()]
      let used = 0
      const cap = bufLen >>> 0
      for (let i = Number(cookie); i < entries.length && used < cap; i++) {
        const [name, child] = entries[i]!
        const bytes = utf8(name)
        const header = new Uint8Array(24)
        const view = new DataView(header.buffer)
        view.setBigUint64(0, BigInt(i + 1), true)
        view.setBigUint64(8, BigInt(child.ino ?? 10), true)
        view.setUint32(16, bytes.byteLength, true)
        view.setUint8(20, wasiFileType(child.kind))
        for (const part of [header, bytes]) {
          const take = Math.min(part.byteLength, cap - used)
          u8().set(part.subarray(0, take), (bufPtr >>> 0) + used)
          used += take
        }
      }
      chargeCall(used)
      dv().setUint32(outUsedPtr >>> 0, used, true)
      return 0
    },
    fd_sync: syncFd,
    fd_datasync: syncFd,
    // Readiness, or a cooperative wait: when nothing is ready the guest gets EAGAIN and suspends at
    // its next poll point until input arrives or the earliest absolute clock deadline passes
    // (relative timeouts restart on every call). Waiting on descriptors alone that no delivery can
    // satisfy would never end (EDEADLK).
    poll_oneoff: (inPtr: number, outPtr: number, count: number, neventsPtr: number) => {
      const ready = (fd: number, write: boolean) => {
        const entry = fds.get(fd)
        if (entry === undefined) return 8
        if (write || entry.kind !== 'stdin') return { nbytes: Math.max(0, fdSize(entry) - entry.offset) }
        if (tty === undefined) return { nbytes: stdinBuf.byteLength - stdinOff }
        const state = terminalReadable()
        return state.eof || state.count || tty.blockingStdin === false || !(termios.lflag & ICANON || termios.cc[VMIN] !== 0)
          ? { nbytes: state.count } : null
      }
      const result = ext.poll(inPtr, outPtr, count, neventsPtr, ready, clockNs)
      if (result.block === undefined) return result.rc
      const terminalWait = tty !== undefined && Array.from({ length: count }, (_, i) => (inPtr >>> 0) + i * 48)
        .some(at => dv().getUint8(at + 8) === 1 && fds.get(dv().getInt32(at + 16, true))?.kind === 'stdin')
      // Another process may make an end of a pipe between processes ready.
      const subscriptions = Array.from({ length: count }, (_, i) => (inPtr >>> 0) + i * 48)
      if (depth > 0 && result.block === null && subscriptions.some(at => dv().getUint8(at + 8) !== 0 &&
          ext.waitCanEnd(dv().getInt32(at + 16, true), dv().getUint8(at + 8) === 2))) {
        throw new QuantumPipeRewind(startFuel - ((fuel.value as bigint) + fuelFloor))
      }
      const pipeWaits = depth === 0 && subscriptions
        .some(at => dv().getUint8(at + 8) !== 0 && ext.waitsElsewhere(dv().getInt32(at + 16, true)))
      if (result.block === null && !terminalWait && !pipeWaits) return 16
      wantInputYield = true
      wantYieldReason = pipeWaits ? 'pipe' : result.block === null ? 'stdin' : 'input'
      waitTimeout = result.block === null ? null : Math.max(1, Number((result.block + 999_999n) / 1_000_000n))
      return 6
    },
    sched_yield: () => 0,
    proc_exit: (code: number) => {
      throw new WasmContinuationExitSignal(code | 0)
    },
  }

  // Finding out costs a host call and what was read of it
  const refused = (error: GuestCallError): number => { chargeCall(error.read); return error.errno }
  const stageWrite = (kind: 'db' | 'source', topic: string, request: () => unknown): number => {
    const pattern = kind === 'db' ? SQL_TOPIC_RE : SOURCE_TOPIC_RE
    if (!pattern.test(topic)) return -2
    if (!init.topicWrites.includes(topic)) return -3
    try {
      const args = request() as Record<string, JsonValue>
      if (!args || Array.isArray(args) || typeof args !== 'object') return -1
      canonicalJson(args)
      const command = kind === 'db' ? 'exec' : args.action === 'deleteRef' ? 'deleteRef' : 'push'
      if (kind === 'source') delete args.action
      return stageWrites(topic, [{ command, arguments: args }], false) === 0 ? 0 : -4
    } catch { return -1 }
  }
  const stage = (kind: 'db' | 'source') => (tp: number, tl: number, rp: number, rl: number) => {
    if ((tl >>> 0) > 128 || (rl >>> 0) > 8192 || (tp >>> 0) + tl > u8().length || (rp >>> 0) + rl > u8().length) return -1
    return stageWrite(kind, readStr(tp, tl) || kind, () => parseJson(readStr(rp, rl)))
  }
  // The owner's receipt for an HTTP wait, taken from the inbox once.
  const httpReceipt = (id: string): string | null => inbox.find(d => d.kind === 'http' && d.requestId === id)?.data ?? null
  const takeHttpReceipt = (id: string): string | null => {
    const i = inbox.findIndex(d => d.kind === 'http' && d.requestId === id)
    if (i < 0) return null
    const [receipt] = inbox.splice(i, 1)
    return receipt!.data!
  }
  // A response body stored as a blob.
  const openHttpBody = (ref: string): BlobDagReader => {
    const hash = parseCasRef(ref)
    return openBlobDagSync(cas, hash, partition, missingInTree(hash))
  }
  const wholeBlob = (blob: BlobDagReader): Uint8Array => {
    const bytes = new Uint8Array(blob.byteLength)
    blob.readInto(0, bytes)
    return bytes
  }
  const STAGE_ERRORS: Readonly<Record<number, string>> = {
    [-1]: 'chronolog:invalid_request', [-2]: 'db:invalid_topic', [-3]: CHRONOLOG_DEVICE_UNAUTHORIZED, [-4]: 'chronolog:too_many_writes',
  }
  // `link`: every file below a `/pkg` directory, put below a drive directory by reference. The
  // files are this process's at once; the step stages them as one `writeTree`, so neither their
  // bytes nor a command per file enter its output.
  const linkFiles = (request: Readonly<Record<string, JsonValue>>): ChronologDeviceReply => {
    const { from, to, skip = 0 } = request
    if (typeof from !== 'string' || typeof to !== 'string' || typeof skip !== 'number' || !Number.isSafeInteger(skip) || skip < 0 ||
      Object.keys(request).some(k => k !== 'from' && k !== 'to' && k !== 'skip')) return { error: STAGE_ERRORS[-1]! }
    const source = normVfsPath(from) === from ? pkgSub(from) : null
    const all = source === null || source === '/' ? null : init.packages.filesBelow(source)
    if (all === null) return { error: 'link:no_source' }
    // Linked files are read back from the drive in later steps: a run without a drive tree (whose
    // writes its checkpoint carries) has none to link into.
    if (treeRoot === null) return { error: 'chronolog:unavailable' }
    const base = normVfsPath(to) === to && allowed(to) ? stripMnt(to) : null
    if (base === null || base === '/') return { error: CHRONOLOG_DEVICE_UNAUTHORIZED }
    if (all.length > DRIVE_FILE_LIST_MAX_FILES) return { error: 'link:too_many_files' }
    // No more than this step has room for: the program asks again for the rest
    const files = all.slice(skip, skip + Math.max(0, init.pathLimit - changedPaths()))
    // A host call for each file, and the bytes of its path.
    for (const file of files) chargeCall(utf8(file.path).byteLength)
    // The directory is one, or is made with those above it that are missing.
    const missing: string[] = []
    for (let p: string | null = base; p !== null; p = p === '/' ? null : p.slice(0, p.lastIndexOf('/')) || '/') {
      const entry = stat(p)
      if (entry === null) missing.push(p)
      else if (entry.kind !== 'dir') return { error: 'link:not_a_directory' }
      else break
    }
    // A directory removed earlier in the step is made again
    const makeDir = (p: string) => { if (!linkedDirs.has(p) && stat(p) === null) otherPaths++; linkedDirs.add(p); deleted.delete(p) }
    for (const p of missing) makeDir(p)
    const group = links.push(base) - 1
    for (const file of files) {
      const target = `${base}/${file.path}`
      for (let at = target.indexOf('/', base.length + 1); at > 0; at = target.indexOf('/', at + 1)) makeDir(target.slice(0, at))
      overlay.delete(target)
      quantumWritten.delete(target)
      deleted.delete(target)
      flushedPaths.delete(target)
      const full = mountPath(target)
      for (const fd of fds.values()) if (fd.path === full) fd.detached = true
      linked.set(target, { ref: casRef(file.hash), size: file.size, group })
    }
    otherPaths += files.length
    if (skip + files.length < all.length) otherPaths = Math.max(otherPaths, init.pathLimit)
    pathChanged()
    const left = all.length - skip - files.length
    return { value: { files: files.length, ...(left > 0 ? { left } : {}) } }
  }
  const deviceAnswer = (req: ChronologDeviceRequest): ChronologDeviceReply => {
    chargeCall(req.bytes)
    return dispatchChronologDevice(req, {
      askTopic,
      canWrite: topic => init.topicWrites.includes(topic),
      stageWrite: (topic, command, args) => {
        if (utf8(topic).byteLength > 128 || utf8(JSON.stringify(args)).byteLength > 8192) return STAGE_ERRORS[-1]!
        return stageWrites(topic, [{ command, arguments: args }], false) === 0 ? null : STAGE_ERRORS[-4]!
      },
      handleLink: linkFiles,
      handleHttp: raw => {
        const { id, ...rest } = raw
        const request = httpWaitRequest({
          format: 'chronolog-http/v2', ...rest,
          id: id ?? `d${bytesToHex(sha256Sync(utf8(`${init.intentId}\0${canonicalJson(rest)}`))).slice(0, 32)}`,
        })
        return request === null ? { error: STAGE_ERRORS[-1]! } : { wait: request }
      },
    })
  }
  const lookupUser = wasiProcUsers(init.context)
  const chronologProc: Record<string, (...a: never[]) => unknown> = {
    user_lookup: (namePtr: number, nameLen: number, uid: number, outPtr: number, outCap: number) => {
      const n = nameLen >>> 0
      if (n > 0 && (namePtr >>> 0) + n > u8().byteLength) return -2
      chargeCall(n)
      const key = userLookupKey(n > 0 ? readStr(namePtr, n) : null, uid)
      const result = lookupUser(key) ?? null
      reads.pure = false
      const userReads = reads.users ??= {}
      if (!Object.hasOwn(userReads, key)) userReads[key] = userLookupDigest(result)
      const length = writeOut(utf8(JSON.stringify({ ok: true, value: result })), outPtr, outCap)
      keepResult = true
      return length
    },
    sql_exec: stage('db'),
    source_push: stage('source'),
    last_out_len: () => lastOut.byteLength,
    read_last_out: (outPtr: number, outCap: number) => {
      const n = Math.min(lastOut.byteLength, outCap >>> 0)
      chargeCall(n)
      if (n > 0) u8().set(lastOut.subarray(0, n), outPtr >>> 0)
      return n
    },
    sha256: (ptr: number, len: number, outHexPtr: number) => {
      const data = readMem(ptr, len)
      chargeCall(data.byteLength)
      const hex = utf8(bytesToHex(sha256Sync(data)))
      u8().set(hex, outHexPtr >>> 0)
      return 64
    },
    sha1: (ptr: number, len: number, outHexPtr: number) => {
      const data = readMem(ptr, len)
      chargeCall(data.byteLength)
      const hex = utf8(sha1Hex(data))
      u8().set(hex, outHexPtr >>> 0)
      return 40
    },
    poll_event: (outPtr: number, outCap: number) => {
      if (inbox.length === 0) return 0
      const ev = inbox.shift()!
      const bytes = utf8(JSON.stringify(ev))
      return writeOut(bytes, outPtr, outCap)
    },
    // Cooperative ABI, matching await_input. The guest loops at a metered
    // poll until a matching, committed observation is available. No host I/O.
    await_http: (ptr: number, len: number) => {
      if (len < 1 || len > 8192 || (ptr >>> 0) + len > u8().length) return -1
      let request: ReturnType<typeof httpWaitRequest>
      try { request = httpWaitRequest(parseJson(readStr(ptr, len))) } catch { return -1 }
      if (request === null) return -1
      const receipt = takeHttpReceipt(request.id)
      if (receipt === null) {
        httpRequest = request
        return 0
      }
      lastOut = utf8(receipt)
      keepResult = true
      return lastOut.length
    },
    await_input: (timeoutMs: number) => {
      if (inbox.length > 0 || stdinOff < stdinBuf.byteLength) return 1
      wantInputYield = true
      wantYieldReason = 'input'
      waitTimeout = timeoutMs > 0 ? timeoutMs : null
      return 0
    },
    tty_size: () => (tty !== undefined ? (((tty.cols & 0xffff) << 16) | (tty.rows & 0xffff)) : 0),
    present_frame: (ptr: number, len: number) => {
      const n = len >>> 0
      if (n === 0 || n > 256 * 1024) return -1
      chargeCall(n)
      try {
        latestFrame = parseJson(readStr(ptr, n))
        return n
      } catch {
        return -1
      }
    },
  }

  /**
   * The host calls of a process with the descriptors of `ext`. What a program passed and cannot be used,
   * and content that contradicts itself, is its call's answer, as in a one-shot run.
   */
  function callsOf(ext: WasiExt<QuantumFd>): WebAssembly.Imports {
    return {
      wasi_snapshot_preview1: refusingCalls(answering(wasi), refused),
      chronolog_proc: refusingCalls(chronologProc, error => { refused(error); return -2 }),
      wasi_ext: { ...refusingCalls(answering({ ...ext.imports, ...posixStat }), refused), fork: () => 52, path_chmod: () => 52, fd_chmod: () => 52 },
    }
  }

  return {
    imports: callsOf(ext),
    bindMemory: (m, counter, resident, stop) => { guest.exported = m; fuel = counter; guest.residency = resident; stopNext = stop },
    shouldYield: () => wantInputYield || httpRequest !== null || writtenEnough || changedEnough,
    boundarySignal, nextSignal,
    readFile: libraryFile,
    cwd: () => init.state.cwd,
    libraryPath: () => (init.state.env.LD_LIBRARY_PATH ?? '').split(':').filter(dir => dir !== ''),
    waitReason: () => httpRequest !== null ? `http:${httpRequest.id}` : wantInputYield ? wantYieldReason : 'quantum',
    waitPid: () => httpRequest === null && wantInputYield && wantYieldReason === 'child' ? waitPid : undefined,
    spawned,
    nextPid: () => ext.nextPid,
    sharedPipes: () => ext.closeShared(),
    ttySignals,
    request: () => httpRequest,
    openFds: () => [...fds.keys(), ...ext.table.handles.keys()].sort((a, b) => a - b),
    writes,
    waitTimeoutMs: () => waitTimeout,
    tmp: () => tmp,
    snapshotState: () => {
      const dirtyPaths = new Set([...fds.values()].filter(entry => entry.dirty && !entry.detached)
        .map(entry => stripMnt(entry.path)))
      const overlayFiles: Record<string, StoredContent> = {}
      for (const [k, v] of [...overlay.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
        if (treeRoot !== null && !dirtyPaths.has(k)) continue
        overlayFiles[k] = saveContent(v)
      }
      const src = chronologFs?.work(saveContent)
      const openFds: StoredOpenFd[] = [], aliases: [number, number][] = []
      const saved = new Map<QuantumFd, number>()
      // A shared mapping holds an open description even after its last fd closes. Give
      // these descriptions negative checkpoint-only slots, never visible to guests.
      const save = (entry: QuantumFd, fd = -1 - saved.size): number => {
        const prior = saved.get(entry)
        if (prior !== undefined) return prior
        saved.set(entry, fd)
        openFds.push({
          fd, path: entry.path, offset: entry.offset, writable: entry.writable, append: entry.append,
          dirty: entry.dirty,
          ...(entry.content !== undefined && !entry.inPlace ? { content: saveContent(entry.content) } : {}),
          ...(entry.control !== undefined ? { control: entry.control } : {}),
          ...(entry.data.byteLength > 0 ? { answerBase64: bytesToBase64(entry.data) } : {}),
          ...(entry.kind === 'dir' ? { directory: true } : entry.kind === 'file' ? {} : { builtin: entry.kind }),
          ...(entry.detached ? { detached: true } : {}),
          ...(entry.request !== undefined ? { requestBase64: bytesToBase64(entry.request) } : {}),
          ...(entry.http !== undefined ? { http: entry.http } : {}),
        })
        return fd
      }
      for (const [fd, file] of [...fds].sort(([a], [b]) => a - b)) {
        if (!extUsed && fd <= 3) continue
        const original = save(file, fd)
        if (original !== fd) aliases.push([fd, original])
      }
      const snapshot = extUsed ? ext.snapshot(save) : undefined
      const [keptOut, keptErr] = [stdout.kept(), stderr.kept()]
      return {
        ...(keepResult ? { httpResultBase64: bytesToBase64(lastOut) } : {}),
        args: init.state.args,
        env: init.state.env,
        cwd: init.state.cwd,
        stdinBase64: bytesToBase64(stdinBuf.subarray(stdinOff)),
        stdinOffset: 0,
        stdoutBase64: bytesToBase64(keptOut.bytes),
        stderrBase64: bytesToBase64(keptErr.bytes),
        ...(keptOut.dropped > 0 ? { stdoutDropped: keptOut.dropped } : {}),
        ...(keptErr.dropped > 0 ? { stderrDropped: keptErr.dropped } : {}),
        rngCounter,
        inbox: [...inbox],
        overlayFiles,
        ...(src === undefined ? {} : { src }),
        deletedPaths: treeRoot === null ? [...deleted].sort() : [],
        ...(treeRoot === null && flushedPaths.size > 0 ? { flushedPaths: [...flushedPaths].sort() } : {}),
        ...(treeRoot === null && overlayDirs.size > 0 ? { overlayDirs: [...overlayDirs].sort() } : {}),
        ...(openFds.length > 0 || snapshot ? { openFds, nextFd } : {}),
        ...(snapshot ? { ext: snapshot, aliases } : {}),
        ...(tty !== undefined ? { tty } : {}),
        ...(tty !== undefined ? { terminal: {
          termios, lineBase64: bytesToBase64(line),
          eofs: eofs.filter(at => at >= stdinOff).map(at => at - stdinOff),
          breaks: breaks.filter(at => at > stdinOff).map(at => at - stdinOff),
        } } : {}),
        ...(stdinNonblock ? { stdinNonblock: true as const } : {}),
        ...(latestFrame !== null ? { frame: latestFrame } : {}),
        ...(clockRead ? { clockMs: clockMs() } : {}),
      }
    },
    stateContent: () => ({ blobs: stateBlobs, links: stateLinks }),
    flushOpenFiles: () => { for (const entry of fds.values()) flush(entry, true) },
    flushChronologWrites: (blobs: StagedContent[]) => { chronologFs?.flushWrites(blobs) },
    stagedCommands: (source: readonly StagedContent[]) => {
      const blobs = [...source, ...sealedBlobs]
      const last = phaseCommands(blobs)
      const commands = [...sealed, ...last]
      if (!holdsInline(commands)) return { commands, blobs }
      return { commands, blobs, byReference: () => {
        const blobs = [...source, ...sealedByReferenceBlobs]
        const last = phaseCommands(blobs, 0)
        return { commands: [...sealedByReference, ...last], blobs }
      } }
    },
    libraries: () => [...libraries],
    streams: { stdout, stderr },
    outputText: ended => ({
      // Whole at every step, so a process stopped before the rest of a character arrived shows U+FFFD
      stdout: terminalText(stdout.chunks(), 0, true),
      stdoutDelta: terminalText(stdout.chunks(), 1, ended),
      stderr: terminalText(stderr.chunks(), 0, ended),
    }),
    latestFrame: () => latestFrame,
    remainingInbox: () => inbox.length,
    ttyMode: () => tty === undefined ? undefined
      : { ...(termios.lflag & ICANON ? {} : { raw: true as const }), ...(termios.lflag & ECHO ? { echo: true as const } : {}) },
  }
}

const librariesOf = (host: { readonly libraries: () => string[] } | null): { readonly libraries?: readonly string[] } => {
  const libraries = host?.libraries() ?? []
  return libraries.length > 0 ? { libraries } : {}
}

/** A program a resident process spawns: it runs to completion inside the parent's step. */
interface QuantumChild {
  readonly module: WebAssembly.Module
  readonly defaults: Readonly<Record<string, string>>
  readonly compileSide?: (side: SideModule) => WebAssembly.Module
  /** Its package's `tool.limits.maxFuel`; its memory maximum is compiled into `module`. */
  readonly maxFuel?: number
}

/** A package command's stoppable build (`tool.continuation`), which runs as a process of its own. */
export interface QuantumCommand {
  /** The stored continuation program (`polls: 'io+fuel'`). */
  readonly programRef: string
  readonly defaults: Readonly<Record<string, string>>
  /** Its package's `tool.limits.maxFuel`. */
  readonly maxFuel?: number
}

/** Local execution advice only. Never an output, read set or attestation. */
export interface QuantumObservations { readonly time: boolean; readonly intent: boolean }

interface ExecuteWasiProcV3QuantumOptions {
  readonly onQuantumObservations?: (observed: QuantumObservations) => void
  /** A child program; a dynamic main also gets the one-shot compiler of its side modules. */
  readonly resolveChild: (name: string) => QuantumChild | undefined
  /** The child a program file's bytes run as (`posix_spawn` of a path outside `/pkg/<name>`). */
  readonly compileChild: (bytes: Uint8Array) => QuantumChild
  /** A package command's stoppable build, if its package has one (see `QuantumCommand`). */
  readonly commandBuild?: (name: string) => QuantumCommand | undefined
  readonly cas: ContentAddressedStore
  readonly programRef: string
  readonly descriptorMaxFuel: number
  /** The descriptor's memory cap, which the program's compiled maximum must fit. */
  readonly descriptorMaxMemoryBytes: number
  readonly quantum: Record<string, unknown>
  /** Packages mounted read-only at `/pkg/<name>`: the descriptor's, with the run's input packages over them. */
  readonly packages?: Readonly<Record<string, string>>
  readonly context?: JsonValue
  readonly timeMs?: number
  readonly intentId?: string
  readonly partition: CasPartition
  /** Whether the descriptor may query topics (`queriesLog`). */
  readonly queriesLog?: boolean
  /** Answers a topic query in the view the step runs in, as for a one-shot run. */
  readonly queryTopic?: (topic: string, query: JsonValue) => Promise<TopicAnswer>
  /** Side module builds kept beyond this run (`WasiProgramBuilds`). */
  readonly builds?: WasiProgramBuilds
  /** The builds the descriptor's packages pin (`tool.builds`), by build key. */
  readonly pinnedBuilds?: ReadonlyMap<string, string>
  /**
   * How a resident program (`residency: true`) resumes from its checkpoint's memory: `lazy` (the
   * default) fills each page when the run first touches it, `eager` loads the whole image first.
   * The host's choice, never the run's: outputs, reads and fuel are the same either way.
   */
  readonly memory?: 'lazy' | 'eager'
  /**
   * Fetch content nodes this device lacks (the log's `fetchClaimNodes`): a lazy resume brings the
   * pages it misses through it, one request per tree level, without ending the attempt.
   */
  readonly fetchNodes?: (hashes: readonly string[]) => Promise<unknown>
  /** Fetch from the log what this device lacks for the step, which waits for it. */
  readonly fetchMissing?: FetchMissing
  /** What a repeated step is given beside its quantum (`ReplayStep`). */
  readonly given: Pick<ReplayStep, 'descriptor' | 'rest'>
  /** Make a step again from `checkpointRoot`, as an executor of its own (`expect`: the checkpoint it gave). */
  readonly repeat: (step: ReplayStep, checkpointRoot: string, expect: string) => Promise<Pick<QuantumResult, 'output' | 'workingSet'>>
  /** This step is one made again: it saves its memory, and is refused unless it would give this checkpoint. */
  readonly expect?: string
}

/** What a kept instance has instead of a saved checkpoint: the checkpoint as it would be, with the frames beside it. */
interface UnsavedState {
  /** A `StoredMerkleCheckpoint`, its `memoryRoot` the image that pages the program has not touched since are read from. */
  readonly header: string
  readonly links: readonly string[]
  readonly frames: Uint8Array
  /** By page: 1 where the memory may differ from the saved one; without it any page may. */
  readonly touched?: Uint8Array
}

/** The state a checkpoint that saved no memory stands for, once made again: where it is saved, and the pages that may have changed since the saved one. */
interface RepeatedState { readonly root: string; readonly touched: ReadonlySet<number> }
const repeatedStates = new WeakMap<ContentAddressedStore, Map<string, RepeatedState>>()
const REPEATED_REMEMBERED = 64

/**
 * The 4 KiB pages of its memory a resident program's quantum touched (filled or written), between
 * the memory root it resumed from and the one it checkpointed: advice for prefetching a later resume
 * (docs/LAZY_MEMORY.md, D), in the shape of a machine's working set. Never part of the output.
 */
export interface QuantumWorkingSet {
  readonly from: string | null
  readonly to: readonly string[]
  readonly pages: readonly number[]
}

interface QuantumResult {
  readonly output: JsonValue
  readonly reads: QuantumVfsReads
  /** Why a run failed, in the engine's words: for a person reading logs, never in the output or any digest. */
  readonly diagnostic?: string
  readonly workingSet?: QuantumWorkingSet
  /** The libraries it put on the drive (`BuildsAhead`). */
  readonly libraries?: readonly string[]
}

/**
 * The recorded refusal of a continuation run that threw, from what the error is (its class or the
 * runner's declared code), never from an engine's wording of it, which differs between V8,
 * SpiderMonkey and JavaScriptCore and would split replicas: the runner's own refusals keep their
 * code (`wasi:wasm_continuation_<reason>`), a module the engine will not compile or link is
 * `wasi:module_rejected`, a trap outside the runner's watch is `wasi:wasm_continuation_guest_trap`,
 * and anything else is `wasi:run_failed`.
 */
export function continuationRejection(err: unknown): string {
  if (err instanceof WasmContinuationFailure) return `wasi:${err.code.toLowerCase()}`
  if (err instanceof TooManyQueriesError) return 'wasi:too_many_queries'
  if (err instanceof WasmModuleRejectedError) return moduleRejection(err)
  if (err instanceof WebAssembly.CompileError || err instanceof WebAssembly.LinkError) return 'wasi:module_rejected'
  if (err instanceof WebAssembly.RuntimeError) return 'wasi:wasm_continuation_guest_trap'
  return 'wasi:run_failed'
}

/** Topic queries: whether the descriptor may make them, the answers fetched for this step, and a private domain's sealed content. */
interface StepQueries {
  readonly allowed: boolean
  readonly answers: ReadonlyMap<string, TopicAnswer>
  readonly content?: { readonly ahead: ContentAhead; readonly ask: (query: ContentQuery) => Promise<TopicAnswer> }
}

/**
 * What the last steps stopped for, by the process's state and packages before them. A step is previewed, then run
 * for its operation: the second run loads what the first one stopped for before it begins, since a
 * large step's content does not all stay in memory between the two (`retainReads`).
 */
const stepStops = new Map<string, readonly MissingDependencyError[]>()
const STEPS_REMEMBERED = 16

/** One step's attempts: absent pages met where the run cannot stop and go on end an attempt. */
interface QuantumAttempts {
  lazyRestarts: number
  exactTrap: boolean
  readonly sides: StepSideBuilds
  readonly loadMissing: (error: unknown) => Promise<void> | null
  /** Where the state `ref` stands for is saved, after making its steps again; null where they do not end there. */
  readonly repeated: (ref: string, checkpoint: ReplayCheckpoint) => Promise<RepeatedState | null>
}

export async function executeWasiProcV3Quantum(options: ExecuteWasiProcV3QuantumOptions): Promise<QuantumResult> {
  const { cas, partition } = options
  const readPart: CasPartition | 'any' = partition === 'public' ? 'public' : 'any'
  const treeRoot = wasiDriveRoot(options.context)
  const release = cas.retainReads({ wholeTrees: true })
  const hydrated = new Set<string>()
  const { queryTopic } = options
  const queries: StepQueries & { readonly answers: Map<string, TopicAnswer> } = {
    allowed: options.queriesLog === true, answers: new Map(),
    ...(partition === 'public' || queryTopic === undefined ? {} : { content: { ahead: new ContentAhead(cas), ask: async (query: ContentQuery) => queryTopic('$content', query) } }),
  }
  const faults = new FaultReadAhead(cas, readPart, treeRoot, options.packages ?? {})
  const stopsKey = JSON.stringify([readPart, options.programRef, treeRoot, options.quantum.checkpointRoot ?? null, options.packages ?? {}])
  const load = async (error: MissingDependencyError): Promise<boolean> => {
    if (!await loadWasiFault(cas, error, readPart, hydrated, options.fetchMissing)) return false
    await faults.after(error)
    return true
  }
  const stoppedFor: MissingDependencyError[] = []
  let paused = '', compilePauses = 0
  const attempts: QuantumAttempts = {
    lazyRestarts: 0,
    exactTrap: false,
    sides: new StepSideBuilds(options.builds, options.pinnedBuilds ?? NO_PINS, cas, partition),
    loadMissing: error => {
      if (error instanceof PendingWasmCompileError) {
        // One that is never ready is for the loop below, which gives up at some point
        if (compilePauses >= MAX_LOADED_MODULES) return null
        compilePauses++
        perfCount('wasi-proc-v3.compile-pause')
        return error.compile()
      }
      // What was loaded and is missing again is for the loop below, which gives up at some point
      if (!(error instanceof MissingDependencyError) || error.hash === paused) return null
      paused = error.hash
      return loadWasiFault(cas, error, readPart, hydrated, options.fetchMissing).catch(() => false).then(loaded => {
        // Why it could not be loaded is this device's matter and never the program's: the attempt ends
        // for the missing content, and the loop meets the failure itself
        if (!loaded) throw error
        void faults.after(error)
        perfCount('wasi-proc-v3.fault-pause')
        stoppedFor.push(error)
      })
    },
    repeated: async (ref, { base, steps }) => {
      let kept = repeatedStates.get(cas)
      if (kept === undefined) repeatedStates.set(cas, kept = new Map<string, RepeatedState>())
      const key = `${partition}:${ref}`, known = kept.get(key)
      if (known !== undefined && await cas.get(parseCasRef(known.root), readPart) !== null) return known
      // The step before it is where this one begins: kept from an earlier time, or made again likewise
      const before = steps.slice(0, -1)
      const from = before.length === 0 ? base : casRef(await cas.put(encodeReplayCheckpoint({ base, steps: before })!, [parseCasRef(base)], partition))
      perfCount('wasi-proc-v3.step-repeated')
      const { output, workingSet } = await options.repeat(steps.at(-1)!, from, ref)
      const out = output as unknown as Partial<WasiProcV3QuantumOutput>
      if (out.status !== 'suspended' || typeof out.checkpointRoot !== 'string') return null
      const state = { root: out.checkpointRoot, touched: new Set([...(kept.get(`${partition}:${from}`)?.touched ?? []), ...(workingSet?.pages ?? [])]) }
      kept.set(key, state)
      if (kept.size > REPEATED_REMEMBERED) kept.delete(kept.keys().next().value!)
      return state
    },
  }
  try {
    const before = stepStops.get(stopsKey) ?? []
    // What a stop reads ahead is found through the packages
    if (before.length > 0) await cas.ensureLoadedMany(Object.values(options.packages ?? {}).map(ref => parseCasRef(ref)), readPart).catch(() => undefined)
    for (const error of before) {
      // What cannot be loaded now, the step stops for again if it reads it
      if (await load(error).catch(() => false)) stoppedFor.push(error)
    }
    // What a step stops for says what this device holds. Content it lacked is progress each time; a
    // compile or a page may be missing again. Its queries are counted by the step.
    let lost = { hash: '', times: 0 }, madeAgain = false
    await attempts.sides.prepare()
    for (let stops = 0; stops < 256;) {
      try {
        return await runQuantum(options, { cas, partition: readPart, treeRoot, reads: { entries: {}, dirs: {}, log: [], pure: true } }, queries, attempts)
      } catch (error) {
        if (error instanceof PendingContentError) { await error.fetch(); continue }
        if (error instanceof PendingWasmCompileError) { perfCount('wasi-proc-v3.compile-restart'); await error.compile(); stops++; continue }
        if (error instanceof WasmContinuationTrapReplayError) {
          if (attempts.exactTrap) throw new HostFaultError('wasm continuation: trap replay repeated')
          attempts.exactTrap = true
          perfCount('wasi-proc-v3.exact-trap-replay')
          continue
        }
        // runQuantum fetched the pages already: run the quantum again from its checkpoint
        if (error instanceof WasmContinuationPagesMissingError) { attempts.lazyRestarts++; stops++; continue }
        if (error instanceof PendingProcQueryError) {
          if (queryTopic === undefined) throw new Error(`PROC_TOPIC_QUERY_UNAVAILABLE:${error.topic}`, { cause: error })
          queries.answers.set(topicQueryKey(error.topic, error.query), await queryTopic(error.topic, error.query))
          continue
        }
        if (!(error instanceof MissingDependencyError)) throw error
        lost = { hash: error.hash, times: error.hash === lost.hash ? lost.times + 1 : 1 }
        const repeated = madeAgain ? undefined : repeatedStates.get(cas), at = `${partition}:${String(options.quantum.checkpointRoot)}`
        let found = false
        try { found = lost.times <= 8 && await load(error) } catch (cause) { if (repeated?.has(at) !== true) throw cause }
        if (!found) {
          // Only this device has the state it made again, and nothing names it, so its store may have let go of parts: make it again, once
          if (repeated?.has(at) !== true) throw error
          repeated.clear()
          madeAgain = true
          perfCount('wasi-proc-v3.repeated-state-lost')
          continue
        }
        perfCount('wasi-proc-v3.fault-restart')
        stoppedFor.push(error)
      }
    }
    throw new Error('WASI_PROC_V3_MAX_ATTEMPTS_EXCEEDED')
  } finally {
    release()
    stepStops.delete(stopsKey)
    if (stoppedFor.length > 0) stepStops.set(stopsKey, stoppedFor)
    if (stepStops.size > STEPS_REMEMBERED) stepStops.delete(stepStops.keys().next().value!)
  }
}

const PIPE_ID_RE = /^[A-Za-z0-9._-]{1,64}:[0-9]{1,6}$/u

/**
 * A child running inside the step would wait on a pipe between processes: the step is given up,
 * leaving the process as it was before it with the fuel it used, until the pipe changes.
 */
class QuantumPipeRewind extends Error {
  constructor(readonly used: bigint) {
    super('WASM_CONTINUATION_PIPE_REWIND')
  }
}

/** A process of a job's tree (`quantum.procIds`): what `proc_ids` answers, and the next PID the tree gives a child. */
interface QuantumProcIds {
  readonly pid: number
  readonly ppid: number
  readonly nextPid: number
}

function procIdsInput(quantum: Record<string, unknown>): { procIds?: QuantumProcIds } {
  const ids = quantum.procIds as Record<string, unknown> | null | undefined
  if (ids === null || typeof ids !== 'object') return {}
  const { pid, ppid, nextPid } = ids
  if (typeof pid !== 'number' || typeof ppid !== 'number' || typeof nextPid !== 'number' ||
      !Number.isSafeInteger(pid) || !Number.isSafeInteger(ppid) || !Number.isSafeInteger(nextPid) ||
      pid < 1 || ppid < 0 || nextPid <= pid || nextPid > 4_194_304) return {}
  return { procIds: { pid, ppid, nextPid } }
}

/** A quantum's pipes between processes (`quantum.pipes`), its pipe scope, and a new process's `stdio`. */
async function sharedPipeInputs(quantum: Record<string, unknown>, first: boolean, cas: ContentAddressedStore, partition: CasPartition | 'any'): Promise<{ pipes?: SharedPipeState[]; pipeScope?: string; stdio?: SharedStdio[] }> {
  const pipes: SharedPipeState[] = []
  for (const raw of Array.isArray(quantum.pipes) ? quantum.pipes.slice(0, 64) as unknown[] : []) {
    const p = raw as Record<string, unknown> | null
    if (p === null || typeof p !== 'object' || typeof p.id !== 'string' || !PIPE_ID_RE.test(p.id) ||
        (p.dataRef !== null && (typeof p.dataRef !== 'string' || !CAS_REF_RE.test(p.dataRef)))) continue
    let data: Uint8Array = new Uint8Array(0)
    if (typeof p.dataRef === 'string') {
      const hash = parseCasRef(p.dataRef)
      const node = await cas.get(hash, partition)
      if (node === null) throw new MissingDependencyError(hash, 'cas')
      data = node.bytes
    }
    if (data.byteLength > SHARED_PIPE_CAPACITY) continue
    pipes.push({ id: p.id, data, readersElsewhere: p.readersElsewhere === true, writersElsewhere: p.writersElsewhere === true })
  }
  const stdio: SharedStdio[] = []
  for (const raw of first && Array.isArray(quantum.stdio) ? quantum.stdio.slice(0, 3 + MAX_PASSED_FDS) as unknown[] : []) {
    const s = raw as Record<string, unknown> | null
    if (s === null || typeof s !== 'object' || typeof s.fd !== 'number' || !Number.isSafeInteger(s.fd) ||
        (!(s.fd >= 0 && s.fd <= 2) && !(s.fd >= FIRST_PASSED_FD && s.fd < 1024)) || typeof s.pipe !== 'string' || !PIPE_ID_RE.test(s.pipe) ||
        (s.end !== 'read' && s.end !== 'write') || stdio.some(o => o.fd === s.fd)) continue
    stdio.push({ fd: s.fd, pipe: s.pipe, end: s.end })
  }
  return {
    ...(pipes.length > 0 ? { pipes } : {}),
    ...(typeof quantum.pipeScope === 'string' && /^[A-Za-z0-9._-]{1,64}$/u.test(quantum.pipeScope) ? { pipeScope: quantum.pipeScope } : {}),
    ...(stdio.length > 0 ? { stdio } : {}),
  }
}

/** The children a quantum started as processes and the signals its terminal input raised. */
function processOutput(host: { readonly spawned: readonly WasiProcV3QuantumSpawn[]; readonly ttySignals: readonly number[]; readonly nextPid: () => number } | null,
  pipes: readonly WasiProcV3QuantumPipe[] = [], numbered = false): Pick<WasiProcV3QuantumOutput, 'spawned' | 'ttySignals' | 'pipes' | 'nextPid'> {
  if (host === null) return {}
  return {
    ...(host.spawned.length > 0 ? { spawned: host.spawned } : {}),
    ...(numbered || host.spawned.length > 0 ? { nextPid: host.nextPid() } : {}),
    ...(pipes.length > 0 ? { pipes } : {}),
    ...(host.ttySignals.length > 0 ? { ttySignals: host.ttySignals } : {}),
  }
}

async function runQuantum(
  options: ExecuteWasiProcV3QuantumOptions, vfs: QuantumVfs, queries: StepQueries, attempts: QuantumAttempts,
): Promise<QuantumResult> {
  const { cas, programRef, descriptorMaxFuel, quantum, partition } = options
  const readPart: CasPartition | 'any' = partition === 'public' ? 'public' : 'any'
  const { reads } = vfs
  // Observe only reads made by the successful attempt, including the monotonic
  // clock saved in a suspended checkpoint and generated HTTP request ids.
  const observed = { time: false, intent: false }
  // A child process of a sliced job runs its command's stoppable build, under the job's descriptor.
  const command = typeof quantum.command === 'string' ? options.commandBuild?.(quantum.command) : undefined
  if (typeof quantum.command === 'string' && command === undefined) return { output: { rejected: 'wasi:command_not_stoppable' }, reads }
  const program = await readContinuationProgram(cas, command?.programRef ?? programRef, readPart, true)
  if (command !== undefined && program.profile?.polls !== 'io+fuel') return { output: { rejected: 'wasi:command_not_stoppable' }, reads }
  // Before any step: a program over the descriptor's cap is never run, nor its refusal recorded.
  assertContinuationProgramAdmitted(program.maxMemoryBytes, options.descriptorMaxMemoryBytes)
  const entryName = typeof quantum.entry === 'string' && quantum.entry.length > 0 ? quantum.entry : 'run'
  const entryDef = program.entries.find(e => e.name === entryName)
  if (entryDef === undefined) {
    return { output: { rejected: 'wasi:unknown_entry' }, reads }
  }
  const fuelPolicy = quantum.fuelPolicy === 'per-transition' ? 'per-transition' : 'lifetime'
  const maxFuel = typeof quantum.maxFuel === 'number' && Number.isSafeInteger(quantum.maxFuel) && quantum.maxFuel > 0
    ? Math.min(quantum.maxFuel, descriptorMaxFuel)
    : descriptorMaxFuel
  const quantumFuel = typeof quantum.quantumFuel === 'number' && Number.isSafeInteger(quantum.quantumFuel) && quantum.quantumFuel > 0
    ? Math.min(quantum.quantumFuel, maxFuel)
    : maxFuel
  const rawArgs = Array.isArray(quantum.args) ? quantum.args : []
  const args = coerceQuantumArgs(entryDef, rawArgs)
  if (args === undefined) return { output: { rejected: 'wasi:run_failed' }, reads }
  const useWasi = quantum.wasi === true || entryName === '_start'

  let prevCheckpointRow: readonly CborValue[] | undefined
  let prevCheckpointMemory: Uint8Array | undefined
  /** After a lazy resume: the pages the run never touched (`absent` of the runtime's result). */
  const untouched: { pages?: Uint8Array | undefined } = {}
  const storedLibraries = new Map<string, WasmContinuationProgram>()
  let prevMemoryRoot: string | null = null
  /** The last checkpoint that saved the memory: the one it goes on from, or the one that names. */
  let saved: { readonly ref: string; readonly memoryRoot: string; readonly memoryBytes: number; readonly links: ReadonlySet<string>; readonly tmpRoot?: string } | undefined
  /** The steps since then. */
  let since: readonly ReplayStep[] = []
  /** Pages that may have changed since then, before this step; undefined: any. */
  let touchedBefore: Uint8Array | undefined
  let resumedBytes = 0
  let prevMemory: PreviousMemory | null = null
  let lazyMemory: ReturnType<typeof lazyMerkleMemory> | undefined
  const resident = program.format === WASM_CONTINUATION_RESIDENT_TRANSFORM
  let prevStepIndex = 0
  let prevFuelUsed = 0n
  let prevWasiState: StoredWasiHostState | undefined
  let prevTmp: ProcTmp | undefined

  let warmSnapshot: Uint8Array | undefined
  let warmSnapshotHashes: Uint8Array | undefined
  let prevLink: Uint8Array | undefined
  /** After steps that saved no memory: the image the last one that did left. */
  let againstSaved: PreviousMemory | undefined
  /** What `warmSnapshot` is an image of. */
  let snapshotOf: 'resumed' | 'saved' | 'none' = 'resumed'
  const prevCheckpointKey = typeof quantum.checkpointRoot === 'string' && CAS_REF_RE.test(quantum.checkpointRoot)
    ? quantum.checkpointRoot
    : undefined
  let scopedPrevCheckpointKey: string | undefined
  if (prevCheckpointKey !== undefined) {
    const ckptHash = parseCasRef(prevCheckpointKey)
    let ckptNode: { readonly bytes: Uint8Array; readonly links: readonly string[] } | null = await cas.get(ckptHash, readPart)
    if (ckptNode === null) throw new MissingDependencyError(ckptHash, 'cas')
    const replay = readReplayCheckpoint(ckptNode)
    if (replay === undefined) return { output: { rejected: 'wasi:invalid_checkpoint' }, reads }
    let unsaved: UnsavedState | undefined, savedImage: Uint8Array | undefined, savedHashes: Uint8Array | undefined, repeated: RepeatedState | undefined, standsAt = prevCheckpointKey
    if (replay !== null) {
      const baseHash = parseCasRef(replay.base), base = await cas.get(baseHash, readPart)
      if (base === null) throw new MissingDependencyError(baseHash, 'cas')
      const header = JSON.parse(decodeUtf8(base.bytes)) as Partial<StoredMerkleCheckpoint>
      if (header.format !== WASM_MERKLE_CHECKPOINT_FORMAT || typeof header.memoryRoot !== 'string' || !CAS_REF_RE.test(header.memoryRoot) ||
          typeof header.commitment !== 'string' || !Number.isSafeInteger(header.memoryBytes)) return { output: { rejected: 'wasi:invalid_checkpoint' }, reads }
      saved = { ref: replay.base, memoryRoot: header.memoryRoot, memoryBytes: header.memoryBytes as number, links: new Set(base.links), ...(header.tmpRoot === undefined ? {} : { tmpRoot: header.tmpRoot }) }
      since = replay.steps
      const kept = resident && options.memory !== 'eager' && attempts.lazyRestarts < MAX_LAZY_RESTARTS
        ? peekWarmContinuationState(header.commitment, `${partition}:${prevCheckpointKey}`) : undefined
      unsaved = kept?.state as UnsavedState | undefined
      if (unsaved !== undefined) {
        ckptNode = { bytes: utf8(unsaved.header), links: unsaved.links }
        savedImage = kept?.snapshot
        savedHashes = kept?.snapshotHashes
        touchedBefore = unsaved.touched
      } else {
        const state = await attempts.repeated(prevCheckpointKey, replay)
        if (state === null) return { output: { rejected: 'wasi:invalid_checkpoint' }, reads }
        repeated = state
        standsAt = state.root
        ckptNode = await cas.get(parseCasRef(state.root), readPart)
        if (ckptNode === null) throw new MissingDependencyError(parseCasRef(state.root), 'cas')
      }
    }
    const ckptLinks = ckptNode.links
    const ckpt = JSON.parse(decodeUtf8(ckptNode.bytes)) as Partial<StoredMerkleCheckpoint>
    if (ckpt.format !== WASM_MERKLE_CHECKPOINT_FORMAT || typeof ckpt.memoryRoot !== 'string' || !CAS_REF_RE.test(ckpt.memoryRoot) || typeof ckpt.stackRoot !== 'string' || !CAS_REF_RE.test(ckpt.stackRoot) || !Number.isSafeInteger(ckpt.memoryBytes)) {
      return { output: { rejected: 'wasi:invalid_checkpoint' }, reads }
    }
    // What it names comes with it, or it cannot be read on every device
    if (unsaved === undefined && [ckpt.memoryRoot, ckpt.stackRoot, ckpt.tmpRoot, ckpt.linkRoot].some(root => typeof root === 'string' && !ckptLinks.includes(root.slice('cas:sha256-'.length)))) {
      return { output: { rejected: 'wasi:invalid_checkpoint' }, reads }
    }
    prevMemoryRoot = ckpt.memoryRoot
    const memoryBytes = ckpt.memoryBytes as number
    resumedBytes = memoryBytes
    saved ??= { ref: prevCheckpointKey, memoryRoot: ckpt.memoryRoot, memoryBytes, links: new Set(ckptLinks), ...(ckpt.tmpRoot === undefined ? {} : { tmpRoot: ckpt.tmpRoot }) }
    if (replay === null) touchedBefore = new Uint8Array(Math.ceil(memoryBytes / CHECKPOINT_PAGE_SIZE))
    if (repeated !== undefined) {
      touchedBefore = new Uint8Array(Math.ceil(memoryBytes / CHECKPOINT_PAGE_SIZE))
      for (const page of repeated.touched) touchedBefore[page] = 1
    }
    const candidateWarmKey = `${partition}:${standsAt}`
    // Scope warm reuse by verifying this CAS actually holds the checkpoint's memoryRoot node
    // (safe across fresh reducer-worker CAS proxies and branch overlays, while never bypassing
    // missing-node checks on a cold replica that lacks the checkpoint's memory image).
    const hasMemoryRoot = (await cas.get(parseCasRef(ckpt.memoryRoot), readPart)) !== null
    if (hasMemoryRoot) {
      scopedPrevCheckpointKey = candidateWarmKey
      warmSnapshot = unsaved === undefined && typeof ckpt.commitment === 'string'
        ? peekWarmContinuationSnapshot(ckpt.commitment, candidateWarmKey, memoryBytes)
        : undefined
      warmSnapshotHashes = unsaved === undefined && warmSnapshot === undefined && typeof ckpt.commitment === 'string'
        ? peekWarmContinuationSnapshotHashes(ckpt.commitment, candidateWarmKey, memoryBytes)
        : savedHashes
    }
    if (resident && options.memory !== 'eager' && attempts.lazyRestarts < MAX_LAZY_RESTARTS) {
      const memRootHeld = (await cas.get(parseCasRef(ckpt.memoryRoot), readPart)) !== null
      lazyMemory = lazyMerkleMemory(cas, ckpt.memoryRoot, memoryBytes, partition, options.fetchNodes, memRootHeld)
      const lazy = lazyMemory
      prevMemory = { byteLength: memoryBytes, unchanged: (offset, page) => untouched.pages?.[offset / CHECKPOINT_PAGE_SIZE] !== 0 || lazy.matches(offset / CHECKPOINT_PAGE_SIZE, page) }
    } else if (warmSnapshot !== undefined) {
      prevMemory = { byteLength: warmSnapshot.byteLength, image: warmSnapshot, unchanged: (offset, page) => equalBytes(warmSnapshot!.subarray(offset, offset + page.length), page) }
      prevCheckpointMemory = warmSnapshot
    } else {
      const image = await readMerkleMemory(cas, ckpt.memoryRoot, memoryBytes, partition)
      prevMemory = { byteLength: image.byteLength, image, unchanged: (offset, page) => equalBytes(image.subarray(offset, offset + page.length), page) }
      prevCheckpointMemory = image
    }
    const stackHash = parseCasRef(ckpt.stackRoot)
    let frames: Uint8Array | null
    try {
      frames = unsaved !== undefined ? unsaved.frames : await readBlobDag(cas, stackHash, readPart, { canonical: true, maxBytes: maxFrameBytes(program) })
    } catch (error) {
      if (error instanceof CasMissingNodeError) return missingInTree(stackHash)(error.hash)
      if (error instanceof Error && /^CAS_BLOB_(CANONICAL_INVALID|READ_LIMIT_EXCEEDED)$/u.test(error.message)) return { output: { rejected: 'wasi:invalid_checkpoint' }, reads }
      throw error
    }
    if (frames === null) return missingInTree(stackHash)(stackHash)
    prevStepIndex = Number(BigInt(ckpt.index ?? '0'))
    if (typeof ckpt.cumulativeFuelUsed !== 'string' || !/^[0-9]{1,20}$/u.test(ckpt.cumulativeFuelUsed)) {
      return { output: { rejected: 'wasi:invalid_checkpoint' }, reads }
    }
    prevFuelUsed = BigInt(ckpt.cumulativeFuelUsed)
    prevWasiState = ckpt.wasiState
    if (ckpt.wasiStateRoot !== undefined) {
      const invalid = { output: { rejected: 'wasi:invalid_checkpoint' }, reads }
      if (prevWasiState !== undefined || typeof ckpt.wasiStateRoot !== 'string' || !CAS_REF_RE.test(ckpt.wasiStateRoot)) return invalid
      const root = parseCasRef(ckpt.wasiStateRoot)
      if (!ckptLinks.includes(root)) return invalid
      let bytes: Uint8Array | null
      try {
        bytes = await readBlobDag(cas, root, readPart, { canonical: true, maxBytes: HOST_STATE_LIMITS.maxBytes })
      } catch (error) {
        if (error instanceof CasMissingNodeError) return missingInTree(root)(error.hash)
        if (error instanceof Error && /^CAS_BLOB_(CANONICAL_INVALID|READ_LIMIT_EXCEEDED)$/u.test(error.message)) return invalid
        throw error
      }
      if (bytes === null) return missingInTree(root)(root)
      try {
        const text = decodeUtf8(bytes)
        const state = JSON.parse(text) as StoredWasiHostState
        if (!Array.isArray(state.args) || !Array.isArray(state.inbox) || typeof state.cwd !== 'string' ||
            canonicalJson(state as unknown as JsonValue, HOST_STATE_LIMITS) !== text) return invalid
        prevWasiState = state
      } catch { return invalid }
    }
    if (prevWasiState !== undefined && !keepsItsFiles(prevWasiState, new Set(ckptLinks))) return { output: { rejected: 'wasi:invalid_checkpoint' }, reads }
    if (ckpt.tmpRoot !== undefined) {
      const restored = typeof ckpt.tmpRoot === 'string' && CAS_REF_RE.test(ckpt.tmpRoot)
        ? await readProcTmp({ cas, partition: readPart, onMissingCas: hash => { throw new MissingDependencyError(hash, 'cas') } }, ckpt.tmpRoot, options.descriptorMaxMemoryBytes) : null
      if (restored === null) return { output: { rejected: 'wasi:invalid_checkpoint' }, reads }
      prevTmp = restored
    }
    let link: Uint8Array | undefined
    if (ckpt.linkRoot !== undefined) {
      if (typeof ckpt.linkRoot !== 'string' || !CAS_REF_RE.test(ckpt.linkRoot)) return { output: { rejected: 'wasi:invalid_checkpoint' }, reads }
      const linkHash = parseCasRef(ckpt.linkRoot)
      const linkNode = await cas.get(linkHash, readPart)
      if (linkNode === null) throw new MissingDependencyError(linkHash, 'cas')
      let row: CborValue
      try {
        row = assertCanonicalCbor(linkNode.bytes, {
          ...DEFAULT_DECODE_LIMITS, maxBytes: MAX_LINK_BYTES + 128 * MAX_LOADED_MODULES, maxBlobBytes: MAX_LINK_BYTES,
          maxArrayItems: Math.max(DEFAULT_DECODE_LIMITS.maxArrayItems, MAX_LOADED_MODULES + 1),
        })
      } catch { return { output: { rejected: 'wasi:invalid_checkpoint' }, reads } }
      const refs = Array.isArray(row) && row.length === 2 && row[0] instanceof Uint8Array && Array.isArray(row[1]) ? row[1] as CborValue[] : null
      if (refs === null || refs.length > MAX_LOADED_MODULES || refs.some(ref => typeof ref !== 'string' || !CAS_REF_RE.test(ref) || !linkNode.links.includes(parseCasRef(ref)))) {
        return { output: { rejected: 'wasi:invalid_checkpoint' }, reads }
      }
      link = (row as CborValue[])[0] as Uint8Array
      for (const ref of refs as string[]) {
        const side = await readContinuationProgram(cas, ref, readPart)
        await precompileSideModule(side)
        storedLibraries.set(side.sourceHash, side)
      }
    }
    prevCheckpointRow = [
      WASM_CONTINUATION_CHECKPOINT,
      ckpt.commitment!,
      ckpt.entry!,
      base64ToBytes(ckpt.argsBase64!),
      ckpt.fuelPolicy!,
      BigInt(ckpt.maxFuel!),
      BigInt(ckpt.quantumFuel!),
      BigInt(ckpt.index!),
      BigInt(ckpt.cumulativeFuelUsed),
      // A lazy resume fills memory from `lazyMemory` instead
      prevCheckpointMemory ?? new Uint8Array(0),
      frames,
      base64ToBytes(ckpt.globalsBase64!),
      ...(link !== undefined ? [link] : []),
    ]
    prevLink = link
    if (replay !== null) {
      // What the memory is saved against is the last saved image, not the one this step goes on from
      const { memoryRoot: savedRoot, memoryBytes: savedBytes } = saved
      const savedPages = lazyMemory !== undefined && savedRoot === ckpt.memoryRoot ? lazyMemory : lazyMerkleMemory(cas, savedRoot, savedBytes, partition, options.fetchNodes)
      againstSaved = {
        byteLength: savedBytes, ...(savedImage === undefined ? {} : { image: savedImage }),
        unchanged: (offset, page) => {
          const index = offset / CHECKPOINT_PAGE_SIZE
          const untouchedSince = touchedBefore !== undefined && touchedBefore[index] !== 1 && (unsaved === undefined ? prevMemory!.unchanged(offset, page) : untouched.pages !== undefined && untouched.pages[index] !== 0)
          return untouchedSince || savedPages.matches(index, page)
        },
      }
      snapshotOf = unsaved === undefined ? 'none' : 'saved'
      if (savedImage !== undefined) warmSnapshot = savedImage
    }
  }

  // Build WASI + chronolog_proc host state if enabled, applying any newly delivered inbox events!
  let wasiHost: ReturnType<typeof buildQuantumWasiHost> | null = null
  if (useWasi) {
    const baseState: StoredWasiHostState = prevWasiState ?? {
      args: Array.isArray(quantum.argv) ? quantum.argv.map(String) : [entryName],
      env: (quantum.env && typeof quantum.env === 'object' && !Array.isArray(quantum.env))
        ? Object.fromEntries(Object.entries(quantum.env as Record<string, unknown>).map(([k, v]) => [k, String(v)]))
        : {},
      cwd: typeof quantum.cwd === 'string' && quantum.cwd.startsWith('/') ? quantum.cwd : '/mnt',
      stdinBase64: '',
      stdinOffset: 0,
      stdoutBase64: '',
      stderrBase64: '',
      rngCounter: 0,
      inbox: [],
      overlayFiles: {},
      deletedPaths: [],
    }
    const deliveries = Array.isArray(quantum.deliveries) ? (quantum.deliveries as ProcInboxDelivery[]) : []
    // Input typed before the first quantum arrives through the terminal like later deliveries.
    const extraStdin: Uint8Array[] = prevWasiState !== undefined ? [] : [typeof quantum.stdinBase64 === 'string'
      ? base64ToBytes(quantum.stdinBase64) : typeof quantum.stdin === 'string' ? utf8(quantum.stdin) : new Uint8Array(0)]
    const nextInbox: ProcInboxDelivery[] = [...baseState.inbox]
    const childOutput = { stdout: [] as Uint8Array[], stderr: [] as Uint8Array[] }
    for (const d of deliveries) {
      if (d.kind === 'stdin' && typeof d.data === 'string') {
        extraStdin.push(utf8(d.data))
      } else if (d.kind === 'output') {
        // A child's standard error reaches the process's terminal with its output, as delivered
        if (typeof d.data === 'string') (d.fd === 2 && baseState.tty === undefined ? childOutput.stderr : childOutput.stdout).push(utf8(d.data))
      } else if (d.kind === 'signal') {
        // Signals are high priority interrupts at the front of the inbox
        nextInbox.unshift(d)
      } else {
        nextInbox.push(d)
      }
    }
    const rawTty = quantum.tty
    const nextTty: ProcTtySpec | undefined = (rawTty && typeof rawTty === 'object' && !Array.isArray(rawTty))
      ? {
          cols: Math.max(1, Math.min(512, Number((rawTty as { cols?: unknown }).cols) || 80)),
          rows: Math.max(1, Math.min(256, Number((rawTty as { rows?: unknown }).rows) || 24)),
          ...((rawTty as { raw?: unknown }).raw === true ? { raw: true } : {}),
          ...((rawTty as { blockingStdin?: unknown }).blockingStdin === false ? { blockingStdin: false } : {}),
        }
      : baseState.tty
    wasiHost = buildQuantumWasiHost({
      resolveChild: options.resolveChild,
      compileChild: options.compileChild,
      vfs,
      context: options.context ?? null,
      vfsAllow: quantum.vfsAllow === undefined ? undefined : Array.isArray(quantum.vfsAllow) ? quantum.vfsAllow as string[] : [],
      topicWrites: Array.isArray(quantum.topicWrites) ? quantum.topicWrites as string[] : [],
      pathLimit: typeof quantum.paths === 'number' && Number.isSafeInteger(quantum.paths) && quantum.paths > 0 ? quantum.paths : STEP_PATHS_ENOUGH,
      forked: quantum.forked === true,
      forks: quantum.forks as SourceForks | undefined,
      queries,
      ...(quantum.chronologFs && typeof quantum.chronologFs === 'object' && !Array.isArray(quantum.chronologFs)
        ? {
            chronologFsHints: {
              ...(typeof (quantum.chronologFs as Record<string, unknown>).sourceTopic === 'string' ? { sourceTopic: (quantum.chronologFs as Record<string, string>).sourceTopic } : {}),
              ...(typeof (quantum.chronologFs as Record<string, unknown>).dbTopic === 'string' ? { dbTopic: (quantum.chronologFs as Record<string, string>).dbTopic } : {}),
              ...(typeof (quantum.chronologFs as Record<string, unknown>).wwwRoot === 'string' ? { wwwRoot: (quantum.chronologFs as Record<string, string>).wwwRoot } : {}),
            },
          }
        : {}),
      state: {
        ...baseState,
        inbox: nextInbox,
        ...(nextTty !== undefined ? { tty: nextTty } : {}),
      },
      input: joinBytes(extraStdin),
      packages: new PackageMounts({ cas, partition: readPart, packages: options.packages ?? {}, pathInodes: true }),
      // `/tmp` holds at most what the process's memory may: the descriptor's cap
      tmp: prevTmp ?? emptyTmp(),
      tmpCap: options.descriptorMaxMemoryBytes,
      get timeMs() { observed.time = true; return options.timeMs ?? 0 },
      fuel: { policy: fuelPolicy, maxFuel, used: prevFuelUsed },
      get intentId() { observed.intent = true; return options.intentId ?? '0'.repeat(64) },
      ...(program.profile?.polls === 'io+fuel' && options.commandBuild !== undefined ? { processes: options.commandBuild } : {}),
      childOutput: { stdout: joinBytes(childOutput.stdout), stderr: joinBytes(childOutput.stderr) },
      ...await sharedPipeInputs(quantum, prevWasiState === undefined, cas, readPart),
      ...procIdsInput(quantum),
    })
  }

  let res: Awaited<ReturnType<typeof runContinuationParts>>
  // In a public domain the first steps stay in the checked form: the pages they touch are the advice
  // for the next device's cold start
  const preferUnguardedWarm = resident && options.memory !== 'eager' && (partition !== 'public' || prevStepIndex >= 2)
  try {
    res = await runContinuationParts(
      program,
      {
        entry: entryName,
        args,
        fuelPolicy,
        maxFuel,
        quantumFuel,
        borrowMemory: true,
        ...(scopedPrevCheckpointKey !== undefined && !attempts.exactTrap ? { warmCheckpointKey: scopedPrevCheckpointKey } : {}),
        ...(preferUnguardedWarm ? { preferUnguardedWarm: true } : {}),
        ...(attempts.exactTrap ? { exactTrap: true, expectTrap: true } : {}),
        ...(lazyMemory !== undefined ? { lazyMemory } : {}),
        ...(wasiHost !== null ? {
          extraImports: wasiHost.imports,
          onMemory: wasiHost.bindMemory,
          shouldYield: wasiHost.shouldYield,
          boundarySignal: wasiHost.boundarySignal,
          nextSignal: wasiHost.nextSignal,
          loadMissing: attempts.loadMissing,
          linking: {
            readFile: wasiHost.readFile,
            cwd: wasiHost.cwd,
            libraryPath: wasiHost.libraryPath,
            build: side => attempts.sides.take(program, side),
            stored: hash => storedLibraries.get(hash),
          },
        } : {}),
      },
      prevCheckpointRow,
    )
  } catch (err) {
    if (err instanceof WasmContinuationPagesMissingError && lazyMemory !== undefined) {
      // Fetch every page the attempt missed, with the rest of its block, for the next attempt
      // (docs/LAZY_MEMORY.md). Blocks start at 64 KiB and double with each restart of the step,
      // so a run that keeps missing reaches the whole image in a few requests.
      const block = lazyBlockPages(attempts.lazyRestarts)
      const pages = new Set<number>()
      const imagePages = Math.ceil(lazyMemory.byteLength / CHECKPOINT_PAGE_SIZE)
      for (const page of err.pages) {
        const first = page - page % block
        for (let p = first; p < Math.min(first + block, imagePages); p++) pages.add(p)
      }
      await lazyMemory.fetch([...pages])
      // A node nobody brought is a fault of its own, which the caller fetches
      for (const page of err.pages) lazyMemory.page(page)
      throw err
    }
    if (err instanceof MissingDependencyError || err instanceof PendingProcQueryError || err instanceof PendingWasmCompileError || err instanceof WasmContinuationTrapReplayError) throw err
    if (err instanceof QuantumPipeRewind) {
      const used = err.used < 0n ? 0n : err.used
      // Its memory and step are the ones it began from (none before its first step).
      const output: WasiProcV3QuantumOutput = {
        status: 'suspended',
        waitReason: 'pipe',
        rewound: true,
        ...(typeof quantum.checkpointRoot === 'string' ? { checkpointRoot: quantum.checkpointRoot } : {}),
        ...(prevMemoryRoot !== null && since.length === 0 ? { memoryRoot: prevMemoryRoot } : {}),
        stepIndex: prevStepIndex,
        waitTimeoutMs: null,
        cumulativeFuelUsed: (prevFuelUsed + used).toString(),
        quantumFuelUsed: Number(used),
        usage: { wasmOps: Number(used), jsTicks: 0, sqlSteps: 0, pageReads: 0, pageWrites: 0, casBytes: 0, bytesHashed: 0, sigVerifies: 0 },
      }
      return { output: output as unknown as JsonValue, reads }
    }
    // The engine's own stack ran out below the program's metered depth limit: how deep a host
    // can go depends on the engine and the thread, so this is the device's failure, never the
    // process's recorded outcome.
    if (isHostStackOverflow(err)) throw new HostFaultError('wasm continuation: engine stack exhausted', { cause: err })
    // Nor a store, allocation or compiler failure, such as building a side module inside dlopen.
    if (err instanceof HostFaultError) throw err
    if (isHostAllocationFailure(err)) throw new HostFaultError(`wasm continuation: ${(err as Error).message}`, { cause: err })
    if (err instanceof OperationalTimeoutError) throw err
    return { output: { rejected: continuationRejection(err) }, reads, diagnostic: err instanceof Error ? `${err.name}: ${err.message}` : String(err) }
  }

  const lazyAbsent = res.absent
  untouched.pages = lazyAbsent
  const ranUnguardedLazy = lazyMemory !== undefined && lazyAbsent === undefined && preferUnguardedWarm
  if (lazyMemory !== undefined && lazyAbsent === undefined && !ranUnguardedLazy) throw new Error('WASI_PROC_V3_LAZY_MEMORY_RESULT')
  if (ranUnguardedLazy) {
    if (warmSnapshot !== undefined) {
      const snap = warmSnapshot
      prevMemory = { byteLength: snap.byteLength, image: snap, unchanged: (offset, page) => equalBytes(snap.subarray(offset, offset + page.length), page) }
    } else if (warmSnapshotHashes !== undefined) {
      const hashes = warmSnapshotHashes
      prevMemory = {
        byteLength: hashes.byteLength / PAGE_MARK_BYTES * CHECKPOINT_PAGE_SIZE,
        unchanged: (offset, page) => {
          const p = offset / CHECKPOINT_PAGE_SIZE
          return equalBytes(hashes.subarray(p * PAGE_MARK_BYTES, (p + 1) * PAGE_MARK_BYTES), pageMark(page))
        },
      }
    } else if (lazyMemory !== undefined) {
      const lazy = lazyMemory
      prevMemory = { byteLength: lazy.byteLength, unchanged: (offset, page) => lazy.matches(offset / CHECKPOINT_PAGE_SIZE, page) }
    }
  }
  const image = snapshotOf === 'none' ? undefined : warmSnapshot
  const priorHashes = snapshotOf === 'none' ? undefined : warmSnapshotHashes
  const fullyLoaded = res.loaded === undefined || res.loaded.every(v => v === 1)
  const keepsSnapshot = res.status === 'suspended' && res.parkWarmInstance !== undefined && (!resident || options.memory === 'eager' || (preferUnguardedWarm && fullyLoaded))
  /** Store what changed of the memory since it was last saved. */
  const save = async (): Promise<{ readonly memoryRoot: string; readonly dirtyPages: number; readonly snapshot?: Uint8Array; readonly snapshotHashes?: Uint8Array }> => {
    // A page that a noted step changed may be neither in the saved image nor, before the program touches it, in the instance
    if (againstSaved !== undefined && lazyMemory !== undefined && res.loaded !== undefined) {
      const owed: number[] = []
      res.loaded.forEach((loaded, page) => { if (loaded === 0 && (touchedBefore === undefined || touchedBefore[page] === 1)) owed.push(page) })
      if (owed.length > 0) await lazyMemory.fetch(owed)
      for (const page of owed) res.memory.set(lazyMemory.page(page), page * CHECKPOINT_PAGE_SIZE)
    }
    const { rootRef: memoryRoot, dirty } = await writeDirtyMerkleMemory(cas, saved?.memoryRoot ?? null, againstSaved ?? prevMemory, res.memory, partition)
    let snapshot: Uint8Array | undefined
    let snapshotHashes: Uint8Array | undefined
    if (keepsSnapshot) {
      if (res.memory.byteLength > snapshotMemoryCapBytes()) {
        // Of so much memory no second copy is kept: a mark for each page says whether it changed
        const { memory } = res, pages = memory.byteLength / CHECKPOINT_PAGE_SIZE, hashes = new Uint8Array(pages * PAGE_MARK_BYTES)
        const kept = priorHashes !== undefined && priorHashes.byteLength <= hashes.byteLength ? priorHashes : undefined
        if (kept !== undefined) hashes.set(kept)
        const mark = (page: number): void => { hashes.set(pageMark(memory.subarray(page * CHECKPOINT_PAGE_SIZE, (page + 1) * CHECKPOINT_PAGE_SIZE)), page * PAGE_MARK_BYTES) }
        if (kept !== undefined) for (const page of dirty) mark(page)
        for (let page = kept === undefined ? 0 : kept.byteLength / PAGE_MARK_BYTES; page < pages; page++) mark(page)
        snapshotHashes = hashes
      } else if (image !== undefined && image.byteLength <= res.memory.byteLength) {
        snapshot = image
        if (image.byteLength < res.memory.byteLength) {
          snapshot = new Uint8Array(res.memory.byteLength)
          snapshot.set(image, 0)
        }
        for (const page of dirty) {
          const off = page * CHECKPOINT_PAGE_SIZE
          const end = Math.min(off + CHECKPOINT_PAGE_SIZE, res.memory.byteLength)
          snapshot.set(res.memory.subarray(off, end), off)
        }
      } else if (res.memory.byteLength > 0) {
        snapshot = res.memory.slice()
      }
    } else if (!resident && res.memory.byteLength > 0) {
      keepCachedMemoryImage(cas, `${partition}:${parseCasRef(memoryRoot)}:${res.memory.byteLength}`, res.memory.slice())
    }
    // What a resident program touched, for prefetching a later resume: pages filled, then pages written.
    // Without page checks nothing is known of the first, and readers keep the last advice there was; a
    // repeated step (`expect`) says which pages it changed all the same.
    if (resident && (!ranUnguardedLazy || options.expect !== undefined)) {
      const pages = new Set<number>()
      lazyAbsent?.forEach((flag, page) => { if (flag === 0) pages.add(page) })
      for (const page of dirty) pages.add(page)
      workingSet = { from: saved === undefined ? null : parseCasRef(saved.memoryRoot), to: [parseCasRef(memoryRoot)], pages: [...pages] }
    }
    return {
      memoryRoot, dirtyPages: dirty.length,
      ...(snapshot === undefined ? {} : { snapshot }),
      ...(snapshotHashes === undefined ? {} : { snapshotHashes }),
    }
  }
  let workingSet: QuantumWorkingSet | undefined
  await attempts.sides.keep()
  const usageOf = (dirtyPages: number): UsageVector => ({
    wasmOps: res.quantumFuelUsed,
    jsTicks: 0,
    sqlSteps: 0,
    // The whole image, as for an eager resume: never what this device happened to fetch
    pageReads: Math.ceil(resumedBytes / CHECKPOINT_PAGE_SIZE),
    pageWrites: dirtyPages,
    casBytes: dirtyPages * CHECKPOINT_PAGE_SIZE,
    bytesHashed: 0,
    sigVerifies: 0,
  })

  // The pipes leave the process before its checkpoint: their bytes are the process tree's.
  const pipes: WasiProcV3QuantumPipe[] = []
  for (const p of wasiHost?.sharedPipes() ?? []) {
    pipes.push({ id: p.id, dataRef: p.data.byteLength > 0 ? casRef(await cas.put(p.data, [], partition)) : null, bytes: p.data.byteLength, read: p.read, write: p.write })
  }
  if (res.status === 'suspended') {
    const maxBytes = program.maxMemoryBytes + maxFrameBytes(program) + 65_536 + (1 << 22)
    const decoded = res.row
    canonicalInvariant(canonicalCborSize(decoded) <= maxBytes, 'CBOR_LIMIT_EXCEEDED', 'CBOR input exceeds byte limit')
    // The loaded set and the side module programs it runs, which the checkpoint links.
    let linkHash: string | undefined
    if (decoded[12] instanceof Uint8Array) {
      const libraries = await Promise.all((res.libraries ?? []).map(side => putWasmContinuationProgram(cas, side, partition)))
      linkHash = await cas.put(encodeCanonicalCbor([decoded[12], libraries]), libraries.map(parseCasRef), partition)
    }
    const tmpRoot = wasiHost !== null ? await writeProcTmp(cas, wasiHost.tmp(), partition) : undefined
    if (tmpRoot === null) return { output: { rejected: 'wasi:run_failed' }, reads }
    const wasiState = wasiHost?.snapshotState(), kept = wasiHost?.stateContent()
    const stored = (memoryRoot: string, stackRoot: string): StoredMerkleCheckpoint => ({
      format: WASM_MERKLE_CHECKPOINT_FORMAT,
      commitment: decoded[1] as string,
      entry: decoded[2] as string,
      argsBase64: bytesToBase64(decoded[3] as Uint8Array),
      fuelPolicy: decoded[4] as 'lifetime' | 'per-transition',
      maxFuel: Number(decoded[5]),
      quantumFuel: Number(decoded[6]),
      index: (decoded[7] as bigint).toString(),
      cumulativeFuelUsed: (decoded[8] as bigint).toString(),
      memoryRoot,
      memoryBytes: res.memory.byteLength,
      stackRoot,
      globalsBase64: bytesToBase64(decoded[11] as Uint8Array),
      ...(linkHash !== undefined ? { linkRoot: casRef(linkHash) } : {}),
      ...(tmpRoot !== undefined ? { tmpRoot } : {}),
      ...(wasiState !== undefined ? { wasiState } : {}),
    })
    const headerText = (header: StoredMerkleCheckpoint): string => canonicalJson(header as unknown as JsonValue, {
      maxBytes: HOST_STATE_LIMITS.maxBytes + 65_536, maxNodes: HOST_STATE_LIMITS.maxNodes + 64, maxDepth: 32,
    })
    const staged = wasiHost?.stagedCommands([])
    const commands = staged?.commands ?? []

    // A small step that read nothing and wrote nothing outside itself is noted instead of saved. What decides is
    // the step alone, never what this device holds: every device gives the same checkpoint.
    const nothingRead = Object.keys(reads.entries).length === 0 && Object.keys(reads.dirs).length === 0 && reads.log.length === 0
    let note: Uint8Array | undefined
    if (saved !== undefined && resident && wasiHost !== null && nothingRead && commands.length === 0 && Object.keys(wasiHost.writes).length === 0 &&
        quantum.save !== true && quantum.pipes === undefined && quantum.forks === undefined && pipes.length === 0 && wasiHost.request() === null &&
        equalBytes(decoded[12] instanceof Uint8Array ? decoded[12] : new Uint8Array(0), prevLink ?? new Uint8Array(0)) && tmpRoot === saved.tmpRoot &&
        kept!.blobs.length === 0 && [...kept!.links].every(link => saved.links.has(link)) &&
        since.length < REPLAY_MAX_STEPS && since.reduce((sum, step) => sum + step.used, res.quantumFuelUsed) <= REPLAY_MAX_FUEL) {
      const { checkpointRoot: _, ...given } = quantum
      note = encodeReplayCheckpoint({ base: saved.ref, steps: [...since, { ...options.given, quantum: given as Record<string, JsonValue>, used: res.quantumFuelUsed }] })
    }
    let checkpointRoot: string, memoryRoot: string | undefined, dirtyPages = 0, snapshot: Uint8Array | undefined, snapshotHashes: Uint8Array | undefined, state: UnsavedState | undefined
    const noteHash = note === undefined ? undefined : await cas.put(note, [parseCasRef(saved!.ref)], partition)
    if (options.expect !== undefined && (noteHash === undefined || casRef(noteHash) !== options.expect)) return { output: { rejected: 'wasi:invalid_checkpoint' }, reads }
    if (noteHash !== undefined && options.expect === undefined) {
      checkpointRoot = casRef(noteHash)
      snapshot = image
      snapshotHashes = priorHashes
      let touched: Uint8Array | undefined
      if (lazyAbsent !== undefined && touchedBefore !== undefined) {
        touched = new Uint8Array(Math.ceil(res.memory.byteLength / CHECKPOINT_PAGE_SIZE)).fill(1, lazyAbsent.length)
        touched.set(touchedBefore)
        lazyAbsent.forEach((flag, page) => { if (flag === 0) touched![page] = 1 })
      }
      state = {
        header: headerText(stored(prevMemoryRoot!, saved!.memoryRoot)), links: [...new Set([...saved!.links, ...kept!.links])],
        frames: decoded[10] as Uint8Array, ...(touched === undefined ? {} : { touched }),
      }
      const pages = lazyAbsent === undefined ? [] : [...lazyAbsent.keys()].filter(page => lazyAbsent[page] === 0)
      if (pages.length > 0) workingSet = { from: parseCasRef(saved!.memoryRoot), to: [parseCasRef(saved!.memoryRoot)], pages }
      perfCount('wasi-proc-v3.step-noted')
    } else {
      ({ memoryRoot, dirtyPages, snapshot, snapshotHashes } = await save())
      const { hash: stackHash } = await putBlobDag(cas, decoded[10] as Uint8Array, partition)
      const header = stored(memoryRoot, casRef(stackHash))
      const links = [parseCasRef(memoryRoot), stackHash, ...(linkHash !== undefined ? [linkHash] : []), ...(tmpRoot !== undefined ? [parseCasRef(tmpRoot)] : [])]
      for (const blob of kept?.blobs ?? []) await putStagedContent(cas, blob, partition)
      pushAll(links, kept?.links ?? [])
      let encoded = utf8(headerText(header))
      if (encoded.byteLength > 65_536) {
        if (!header.wasiState) throw new Error('WASI_CHECKPOINT_HEADER_TOO_LARGE')
        const { wasiState: large, ...rest } = header
        const bytes = utf8(canonicalJson(large as unknown as JsonValue, HOST_STATE_LIMITS))
        const { hash } = await putBlobDag(cas, bytes, partition)
        links.push(hash)
        encoded = utf8(canonicalJson({ ...rest, wasiStateRoot: casRef(hash) }))
      }
      checkpointRoot = casRef(await cas.put(encoded, links, partition))
    }
    const output: WasiProcV3QuantumOutput = {
      status: 'suspended',
      ...(commands.length > 0 ? { commands } : {}),
      ...(wasiHost !== null && Object.keys(wasiHost.writes).length > 0 ? { writes: wasiHost.writes } : {}),
      ...(wasiHost?.request() ? { httpRequest: wasiHost.request()! } : {}),
      ...(quantum.inspect === true && wasiHost !== null ? { openFds: wasiHost.openFds() } : {}),
      waitReason: wasiHost !== null ? wasiHost.waitReason() : 'quantum',
      ...(wasiHost?.waitPid() !== undefined ? { waitPid: wasiHost.waitPid()! } : {}),
      ...processOutput(wasiHost, pipes, quantum.procIds !== undefined),
      waitTimeoutMs: wasiHost !== null ? wasiHost.waitTimeoutMs() : null,
      checkpointRoot,
      ...(memoryRoot === undefined ? {} : { memoryRoot }),
      stepIndex: Number(decoded[7]),
      cumulativeFuelUsed: res.cumulativeFuelUsed.toString(),
      quantumFuelUsed: res.quantumFuelUsed,
      ...(wasiHost !== null ? {
        ...wasiHost.outputText(false),
        ...(wasiHost.latestFrame() !== null ? { frame: wasiHost.latestFrame() } : {}),
        remainingInbox: wasiHost.remainingInbox(),
        ...(wasiHost.ttyMode() !== undefined ? { tty: wasiHost.ttyMode()! } : {}),
      } : {}),
      usage: usageOf(dirtyPages),
    }
    options.onQuantumObservations?.(observed)
    // Without pages to fill and compare one by one, nothing is kept that stands for memory nobody saved
    const parkedKey = `${partition}:${checkpointRoot}`
    if (state === undefined || (options.memory !== 'eager' && lazyMemory !== undefined)) {
      res.parkWarmInstance?.(parkedKey, snapshot, state, snapshotHashes)
      // The rest of what it saved is loaded while it waits, if this device has it (never after a noted
      // step: its memory is ahead of the saved one), so that it soon runs without page checks
      if (preferUnguardedWarm && state === undefined && memoryRoot !== undefined && res.absent !== undefined) {
        const rest = lazyMerkleMemory(cas, memoryRoot, res.memory.byteLength, partition, undefined, true)
        void hydrateWarmContinuation(program, parkedKey, rest).catch(() => undefined)
      }
    }
    return {
      output: await fitStepOutput(cas, partition, output, staged, wasiHost?.streams),
      reads,
      ...(workingSet !== undefined ? { workingSet } : {}),
      ...librariesOf(wasiHost),
    }
  }

  const { memoryRoot, dirtyPages } = await save()
  wasiHost?.flushOpenFiles()
  const source: StagedContent[] = []
  wasiHost?.flushChronologWrites(source)
  const staged = wasiHost?.stagedCommands(source)
  const commands = staged?.commands ?? []
  const exitCode = useWasi && typeof res.value === 'number' ? res.value : 0
  const output: WasiProcV3QuantumOutput = {
    status: 'exited',
    exitCode,
    ...(res.signal !== undefined ? { signal: res.signal } : {}),
    ...processOutput(wasiHost, pipes, quantum.procIds !== undefined),
    value: serializeQuantumReturn(res.value),
    memoryRoot,
    stepIndex: prevStepIndex + 1,
    cumulativeFuelUsed: res.cumulativeFuelUsed.toString(),
    quantumFuelUsed: res.quantumFuelUsed,
    ...(wasiHost !== null ? {
      ...wasiHost.outputText(true),
      ...(wasiHost.latestFrame() !== null ? { frame: wasiHost.latestFrame() } : {}),
      commands,
      ...(Object.keys(wasiHost.writes).length > 0 ? { writes: wasiHost.writes } : {}),
      remainingInbox: wasiHost.remainingInbox(),
      ...(wasiHost.ttyMode() !== undefined ? { tty: wasiHost.ttyMode()! } : {}),
    } : {}),
    usage: usageOf(dirtyPages),
  }
  options.onQuantumObservations?.(observed)
  return {
    output: await fitStepOutput(cas, partition, output, staged, wasiHost?.streams),
    reads,
    ...(workingSet !== undefined ? { workingSet } : {}),
      ...librariesOf(wasiHost),
  }
}
