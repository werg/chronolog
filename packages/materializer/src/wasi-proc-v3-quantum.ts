import type { WorkingSet } from './hot-pages.js'
import { WASM_MERKLE_CHECKPOINT_FORMAT, WASM_PROCESS_FORMAT } from './wasm-checkpoint-parts.js'
import { pushAll } from './push-all.js'
import type { ProcessWorkers } from './process-workers.js'
import { RepeatedQueries, TooManyQueriesError } from './repeated-queries.js'
import { moduleRejection } from './wasm-compile-budget.js'
import {
  madeWith, posixStatImports, writePosixMode, ExtDescriptors, LocalNetwork, packageCommand, SHARED_MEMORY_PATH, WasiExt, type StoredEndpoints, type StoredWasiExt, type DeviceNode,
  openCalls,
} from './wasi-ext.js'
import { programOf, SCRIPT_HEAD, startsAnother } from './script-line.js'
import { ALL_MOUNTS, commandPath, isProc, type ProcessLaunch, ProcFs } from './proc-fs.js'
import { JobSignals, SIGBUS, SIGILL, SIGKILL, SIGNALS_NOT_ENDING, SIGSEGV, SIGWINCH, SIGXCPU } from './process-signals.js'
import {
  DEFAULT_MAX_JOB_MEMORY_BYTES, isStop, MAX_JOB_PROCS, PROCESS_START_FUEL, PROCESS_TURN_FUEL, ProcessSchedule, SIGCONT, SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU, workNs,
  type OutsideWait, type PipeBytes, type PipeEnd, type ProcessEnd, type ProcessScheduleState, type StoredBytes,
} from './process-schedule.js'
import { IN_CLOSE_WRITE, watchedCalls, type StoredWatches } from './wasi-watch.js'
import { WatchedDrive, watchContents, type StoredWatchedDrive, type Watching } from './wasi-watch-drive.js'
import { exchangeContents, type ExchangeAnswer, type ListedExchange, type StoredExchanges } from './wasi-exchange.js'
import { DEVICE_INODES, DEVICE_NAMES, isPlainDevice, namedDescriptor, positionErrno, randomBlocks, randomBytes, readDevice } from './wasi-devices.js'
import { ICANON, ECHO, postOutput, rawTermios, Terminal, TOSTOP, type StoredTerminal } from './wasi-tty.js'
import { HOST_CALL_FUEL, hostBytesFuel } from './fuel.js'
import { isHostStackOverflow } from './sandbox-errors.js'
import { PAGE_MARK_BYTES, pageMark } from './page-marks.js'
import { userLookupDigest, userLookupKey, wasiProcUsers } from './wasi-proc-v3-users.js'
import { assertCanonicalCbor, canonicalCborSize, canonicalInvariant, base64ToBytes, perfCount, bytesToBase64, bytesToHex, CanonicalError, compileWasm, compileWasmStreaming, concatBytes, decodeUtf8, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, equalBytes, joinBytes, sha256Sync, takeOldest, utf8, type CborValue } from '@chronolog/canonical'
import type { UsageVector } from '@chronolog/kernel'
import { canonicalJson, ProtocolError, type JsonValue } from '@chronolog/protocol'
import {
  CAS_BLOB_ENCODING_HEADER,
  CAS_NODES_AT_ONCE,
  CasContentInvalidError,
  CasMissingNodeError,
  casRef,
  computeBlobDagHash,
  computeCasHash,
  contentResourceHashes,
  MerklePageFile,
  prefetchMerklePages,
  openBlobDagSync,
  parseCasRef,
  putBlobDag,
  readBlobDag,
  reconstructMerklePageTree,
  type BlobDagReader,
  type CasPartition,
  type ContentAddressedStore,
} from '@chronolog/records'
import {
  committedPathOf, listingDigest, topicAnswerDigest, topicQueryKey, DRIVE_FILE_LIST_MAX_FILES, driveTreeCommands, driveTreeDirs, driveTreeFile, DRIVE_INLINE_WRITE_FILES, listedDeletes, outermostDeletes, entryTime, FaultReadAhead, countCommittedVfsBelow, getCommittedVfsChildren, getCommittedVfsEntry,
  inPackages, isWasmMagic, loadWasiFault, missingInTree, movedInNames, moveKeys, openCommittedVfsFile, PackageMounts, SYSTEM_DIRS, type DriveCommand, type DriveMove,
  isStoredContent, keepContent, keptFile, recordedRead, stageDriveFiles, timeCommands, treeTimed, vfsEntryDigest, wasiDriveRoot, type DriveTreeFile, type VfsEntry,
} from './wasi-proc-v3-vfs.js'
import { BLOB_FILE_MAX_BYTES, PagedFile, putStagedContent, type PagedFileStore, type StagedContent, type StoredContent } from './paged-file.js'
import { answering, eachCall, type GuestCallError, GuestMemory, guestObject, listFuel, parseJson, readable, refusingCalls } from './guest-memory.js'
import { WASM_ENGINE_LIMITS } from './wasm-engine-limits.js'
import { InvalidCheckpointError, HostFaultError, isHostAllocationFailure, MissingContentNodesError, MissingDependencyError, OperationalTimeoutError, PendingWasmCompileError } from './sandbox-errors.js'
import type { FetchMissing } from './derivation-job.js'
import {
  CHRONOLOG_DEVICE, CHRONOLOG_DEVICE_UNAUTHORIZED, chronologDeviceHttpAnswer,
  chronologDeviceWrite, PendingProcQueryError, type ChronologDeviceReply, type ChronologDeviceRequest,
} from './wasi-chronolog-device.js'
import { AdmittedContent } from './admitted-content.js'
import { chronologCalls } from './wasi-chronolog-calls.js'
import { ChronologFs, type ControlFile, type SourceForks, type SourceWork, type TopicWrite } from './wasi-chronolog-fs.js'
import { ContentAhead, PendingContentError, RunContent, type ContentQuery } from './content-names.js'
import { FileViews, type FileView } from './file-view.js'
import { baseDirectory, type Directory, type FileKind, heldLink, heldPath, isDirectory, isRoot, openingRights, opensToRead, leaveDirectories, namesDirectory, chronologFileContent, descriptorRights, dispatchChronologDevice, flushChronologControlFd, normalizePosixPath, unnameable, isFifo, MODE_FIFO, openChronologVirtualPath, opensToWrite, wasiFileType, writeWasiFilestat } from './wasi-vfs-router.js'
import {
  clearWarmContinuationInstances as clearWarmContinuationInstancesCore,
  freezeContinuationProgram,
  hasCompiledWasmContinuation,
  hydrateWarmContinuation,
  isWarmContinuationParked,
  installCompiledWasmContinuation, isContinuationAdmitted,
  markPrecompiledContinuationProgram,
  peekWarmContinuationSnapshot,
  peekWarmContinuationSnapshotHashes,
  peekWarmContinuationState,
  precompileSideModule,
  precompileWasmContinuation,
  programCommitment,
  residentBytes,
  residentDataView,
  runContinuationParts,
  warmContinuationsOf,
  snapshotMemoryCapBytes,
  MAX_LINK_BYTES,
  maxFrameBytes,
  decodeArgs,
  encodeArgs,
  WASM_CONTINUATION_CHECKPOINT,
  WASM_CONTINUATION_RESIDENT_TRANSFORM,
  WasmContinuationExitSignal,
  WASM_CONTINUATION_COMPILER,
  WasmThreadEnded,
  WasmContinuationFailure,
  WasmContinuationPagesMissingError,
  WasmContinuationKeptLostError,
  findWarmContinuationState, markWarmContinuationResident, peekWarmContinuation, restateWarmContinuation, takeWarmContinuationMemory, warmContinuationLimit,
  WasmContinuationTrapReplayError,
  type ContinuationEntry,
  type ContinuationGlobal,
  type ContinuationNumericType,
  type ContinuationProfile,
  type ContinuationResidency,
  type EmittedModuleBuilds,
  type EmittedModuleVariant,
  type HeldContinuation,
  type LazyContinuationMemory,
  type WasmContinuationProgram,
  type WasmContinuationTransform,
} from './wasm-continuation-prototype.js'
import { WasmModuleRejectedError } from './wasm-instrumentation.js'
import { addReplayStep, readReplayCheckpoint, REPLAY_MAX_FUEL, REPLAY_MAX_MEMORY_BYTES, REPLAY_MAX_PROCESSES, REPLAY_MAX_QUANTUM_FUEL, replayBytes, replayLinks, replayNote, type ReplayCheckpoint, type ReplayNote, type ReplayStep } from './wasm-replay-checkpoint.js'
import { jsonSize, jsonTextBytes, jsonTextBytesOf, settleJson, withinJson } from './settled-json.js'
import { DynamicLinkError, isModuleRefusal, MAX_CACHED_LIBRARIES, MAX_LOADED_MODULES, type SideModule } from './wasm-dynamic-linking.js'
import { CALL_STOPS, ELSEWHERE_BYTES } from './wasm-pausing.js'
import {
  compileWasmContinuation, compileWasmContinuationSide, sideCompileOptions, type WasmContinuationCompileOptions,
} from './wasm-continuation-compiler.js'
import {
  continuationBuildKey, emittedBuildKey, isContinuationBuildOf, isEmittedBuildOf, sideBuildKey,
  WASM_CONTINUATION_BUILD_FORMAT, WASM_EMITTED_MODULE_FORMAT,
  type ProgramBuilds, type StoredEmittedModule, type WasmEmittedVariant, type WasiProgramBuilds,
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
export { WASM_MERKLE_CHECKPOINT_FORMAT }
const CHECKPOINT_PAGE_SIZE = 4096 as const
const CAS_REF_RE = /^cas:sha256-[0-9a-f]{64}$/u
const HEX64_RE = /^[0-9a-f]{64}$/u
/** The most of one step's output to a stream that the step holds: of more, the last part. */
const MAX_STDIO_BYTES = 4 * 1024 * 1024
/**
 * What a checkpoint keeps of a stream: as much as an output holds (`WASI_PROC_V3_OUTPUT_LIMITS`),
 * less where that would begin inside a character.
 */
export const KEPT_STDIO_BYTES = 65_536
/** The longest part of a text that an output too large for its limits keeps (`fitStepOutput`), in UTF-16 units. */
const STEP_TEXT_TAIL = 32_768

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
  readonly profile: ContinuationProfile
}

export interface ProcInboxDelivery {
  /** `http`: the receipt of the request `requestId`, or without that parts of the answers of exchanges (`ExchangeAnswer[]` in `data`). */
  readonly kind: 'stdin' | 'message' | 'signal' | 'http' | 'timer'
  /** The process of the job that a `signal` is for: the first, unless this says another. */
  readonly to?: number
  readonly requestId?: string
  readonly data?: string
  readonly signal?: string
  readonly signo?: number
  readonly author?: string
  readonly opId?: string
  readonly timestampMs?: number
}

type BuiltinFd = 'stdin' | 'stdout' | 'stderr' | 'preopen' | 'chronolog' | 'device'
interface StoredOpenFd {
  readonly builtin?: BuiltinFd
  readonly fd: number
  readonly path: string
  readonly name?: string
  readonly readOnly?: true
  readonly offset: number
  readonly writable: boolean
  readonly writeOnly?: true
  readonly append: boolean
  readonly nonblock?: true
  readonly dirty: boolean
  /** A file's content, which the checkpoint links. Without it the file is opened again where it is: a package's, or an unchanged Chronolog virtual one. */
  readonly content?: StoredContent
  /** The number of an earlier open description of the same file, whose content is this one's too. */
  readonly contentOf?: number
  /** A control file's target: it is not looked up again. */
  readonly control?: ControlFile
  readonly directory?: true
  /** What is there that a descriptor of `path_hold` holds. */
  readonly place?: FileKind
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
  /** What `/proc/sys/kernel/random/boot_id` said, once it was asked. */
  readonly bootId?: string
  readonly args: readonly string[]
  readonly env: Readonly<Record<string, string>>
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
  /** The modes and modification times (ns) of those files and directories, where they are not the usual. */
  readonly modes?: Readonly<Record<string, number>>
  /** The inodes that the program has seen of them. */
  readonly inodes?: Readonly<Record<string, number>>
  /** How many inodes the job has chosen: the next one is another, in whichever step it is chosen. */
  readonly inodesChosen?: number
  readonly times?: Readonly<Record<string, string>>
  /** The time of the last change to a file, which no clock runs behind. */
  readonly changedNs?: string
  readonly openFds?: readonly StoredOpenFd[]
  readonly ext?: StoredWasiExt
  readonly aliases?: readonly (readonly [number, number])[]
  readonly tty?: ProcTtySpec
  /** The guest's terminal mode, its unfinished canonical line and end-of-file marks in `stdinBase64`. */
  readonly terminal?: StoredTerminal
  /** O_NONBLOCK of standard input, where `openFds` doesn't have it (`QuantumFd.nonblock`). */
  readonly stdinNonblock?: true
  readonly frame?: JsonValue | null
  /** The sockets of its processes. */
  readonly endpoints?: StoredEndpoints
  /** Its exchanges with the outside, once there was one. */
  readonly exchanges?: StoredExchanges
  /** What its processes watch, once one did, and what they have seen of the drive there. */
  readonly watches?: StoredWatches & { readonly drive?: StoredWatchedDrive }
  /** Without a drive to stage them on, the symbolic links made there, by path. */
  readonly symlinks?: Readonly<Record<string, string>>
  /** The stored content its programs may read, once they asked for some (`AdmittedContent`). */
  readonly admitted?: readonly string[]
  /** The file locks held (`fd_lock`): the number of the holder in `openFds`, and whether the lock is exclusive. */
  readonly locks?: readonly (readonly [fd: number, exclusive: boolean])[]
  /** The PID the next child gets, once there was one. */
  readonly nextPid?: number
  /** Since when the only process waits in a `poll`, in ms from the job's start. */
  readonly pollSince?: number
  /** The views that its processes have (`FileView.text`), which `StoredJobProcess.view` counts. */
  readonly views?: readonly string[]
  /** Of several processes, what each of them has; `openFds` has the open descriptions of them all. */
  readonly job?: StoredJob
  /** Of one process by itself: `StoredJobProcess.writer` and `needs`. */
  readonly writer?: string
  readonly needs?: string
  /** Who typed what waits to be read, in runs of so many bytes, and the unfinished line. Absent, and `null`: the job's starter. */
  readonly typed?: { readonly unread: readonly (readonly [bytes: number, account: string | null])[]; readonly line?: string }
}

const FILE_KINDS: ReadonlySet<string> = new Set<FileKind>(['file', 'dir', 'symlink', 'device'])
/** Whether every file `state` keeps has its content among the checkpoint's `links`, or is opened again where it is. */
function keepsItsFiles(state: StoredWasiHostState, links: ReadonlySet<string>): boolean {
  const asked = exchangeContents(state.exchanges), watched = watchContents(state.watches), refs = [...asked.refs, ...watched.refs], bodies = [...asked.bodies, ...watched.bodies]
  if (!refs.every(ref => CAS_REF_RE.test(ref) && links.has(parseCasRef(ref))) || !bodies.every(body => isStoredContent(body, links))) return false
  return (state.admitted ?? []).every(hash => links.has(hash)) && Object.values(state.symlinks ?? {}).every(isLinkTarget) && Object.values(state.modes ?? {}).every(isFileMode) && Object.values(state.inodes ?? {}).every(ino => Number.isSafeInteger(ino) && ino > 1) && Number.isSafeInteger(state.inodesChosen ?? 0) && (state.inodesChosen ?? 0) >= 0 && [...Object.values(state.times ?? {}), state.changedNs ?? '0'].every(isFileTime) &&
    [...Object.values(state.overlayFiles), ...[...state.src?.files ?? [], ...(state.src?.forks ?? []).flatMap(fork => fork.files)].flatMap(file => file.content ?? [])].every(content => isStoredContent(content, links)) &&
    (state.openFds ?? []).every((fd, at, all) => fd.place !== undefined ? FILE_KINDS.has(fd.place) && [fd.content, fd.contentOf, fd.builtin, fd.directory].every(other => other === undefined)
      : fd.content !== undefined ? isStoredContent(fd.content, links)
      : fd.contentOf !== undefined ? all.slice(0, at).some(earlier => earlier.fd === fd.contentOf && earlier.path === fd.path)
      : fd.builtin !== undefined || fd.directory === true || (!fd.dirty && (inPackages(fd.path) || ChronologFs.split(fd.path) !== null)))
}

// What the host keeps of a process, its files' content by reference. It is in the checkpoint's own
// node while that stays within 64 KiB (`wasiState`), else a blob the node links (`wasiStateRoot`).
const HOST_STATE_LIMITS = { maxBytes: 64 * 1024 * 1024, maxNodes: 65_536, maxDepth: 31 }

/** What a process wrote to a stream, as it is kept between steps: the last KEPT_STDIO_BYTES, and how many bytes came before them. */
interface KeptStream {
  /** In a buffer with room after it (`KEPT_ROOM`), which the next steps write on in. */
  readonly bytes: Uint8Array
  readonly dropped: number
  /** Once they are known to be UTF-8. */
  readonly text?: KnownText
}
/** UTF-8 text of which only what is added is looked at again: what it takes in JSON, its quotes apart, all of it and its last STEP_TEXT_TAIL bytes. */
interface KnownText { readonly json: number; readonly tail: number; readonly ascii: boolean }
/** By buffer of a KeptStream: how much of it is written. Whoever has the last of it writes on there; another copy takes a buffer of its own. */
const keptWritten = new WeakMap<ArrayBufferLike, number>()
const KEPT_ROOM = 4 * KEPT_STDIO_BYTES
/** `before` and what follows it, in one piece. */
function writeOn(before: Uint8Array, added: Uint8Array): Uint8Array {
  if (added.byteLength === 0) return before
  const end = before.byteOffset + before.byteLength, size = before.byteLength + added.byteLength
  if (keptWritten.get(before.buffer) === end && end + added.byteLength <= before.buffer.byteLength) {
    const all = new Uint8Array(before.buffer, before.byteOffset, size)
    all.set(added, before.byteLength)
    keptWritten.set(before.buffer, end + added.byteLength)
    return all
  }
  const all = new Uint8Array(Math.max(KEPT_ROOM, size))
  all.set(before)
  all.set(added, before.byteLength)
  keptWritten.set(all.buffer, size)
  return all.subarray(0, size)
}
/**
 * `StoredWasiHostState` as a device goes on with it. It is encoded where a checkpoint saves it, and nowhere else: a kept
 * instance has it as it is. What it holds is settled (`settleJson`), so it is the same whether it was kept or read.
 */
type HostState = Omit<StoredWasiHostState, 'stdinBase64' | 'stdinOffset' | 'stdoutBase64' | 'stderrBase64' | 'stdoutDropped' | 'stderrDropped'> & {
  readonly streams: { readonly stdin: Uint8Array; readonly stdout: KeptStream; readonly stderr: KeptStream }
}
function readHostState({ stdinBase64, stdinOffset, stdoutBase64, stderrBase64, stdoutDropped = 0, stderrDropped = 0, ...rest }: StoredWasiHostState): HostState {
  return {
    ...rest,
    streams: {
      stdin: base64ToBytes(stdinBase64).subarray(stdinOffset),
      stdout: { bytes: base64ToBytes(stdoutBase64), dropped: stdoutDropped }, stderr: { bytes: base64ToBytes(stderrBase64), dropped: stderrDropped },
    },
  }
}
const storeHostState = ({ streams: { stdin, stdout, stderr }, ...rest }: HostState): StoredWasiHostState => ({
  ...rest,
  stdinBase64: bytesToBase64(stdin), stdinOffset: 0,
  stdoutBase64: bytesToBase64(stdout.bytes), stderrBase64: bytesToBase64(stderr.bytes),
  ...(stdout.dropped > 0 ? { stdoutDropped: stdout.dropped } : {}),
  ...(stderr.dropped > 0 ? { stderrDropped: stderr.dropped } : {}),
})
/** Refuses a state that no checkpoint could hold, in the step that made it, also where that saves nothing. */
function assertStorable({ streams, ...rest }: HostState): void {
  const { bytes, nodes, depth } = jsonSize(rest)
  if (!withinJson({ bytes: bytes + 2 * (streams.stdin.byteLength + streams.stdout.bytes.byteLength + streams.stderr.bytes.byteLength) + 256, nodes: nodes + 6, depth }, HOST_STATE_LIMITS)) {
    throw new ProtocolError('SCHEMA_INVALID', 'JSON payload is too large')
  }
}

/** That of a process which this step has not looked at: it is with its memory. */
const NOT_LOOKED_AT: ProcessLaunch = { args: [], env: {} }
/** What a process starts: a command of a package, a program file that is one's (its stored continuation program), or the bytes of another. */
type ChildProgram = { readonly command: string } | { readonly programRef: string } | { readonly bytes: Uint8Array; /** Where a package has it. */ readonly file?: string }

/** What the host has of one thread of a process. */
interface HostThread {
  /** Since when it waits in a `poll` or for a word, in milliseconds. */
  pollSince: number | undefined
  /** The answer to what it has stopped for to start, for when it asks again. */
  started: number | { readonly pid: number } | undefined
  /** The answer that `await_http` left. */
  keepResult: boolean
  lastOut: Uint8Array
}
const threadOf = ({ pollSince, started, keepResult, lastOut }: HostThread): HostThread => ({ pollSince, started, keepResult, lastOut })
const newThread = (): HostThread => ({ pollSince: undefined, started: undefined, keepResult: false, lastOut: new Uint8Array(0) })

/** A process of a job as its host has it, with what is of the thread `tid`, which runs or did last. */
interface HostProcess extends HostThread {
  readonly pid: number
  readonly name: string
  readonly launch: ProcessLaunch
  readonly argBytes: readonly Uint8Array[]
  readonly envBytes: readonly Uint8Array[]
  readonly guest: ResidentGuestMemory
  /** Its counter while it has a turn, what that showed when the turn began, and what it used before in its life. */
  fuel: WebAssembly.Global
  turnStart: bigint
  usedBefore: bigint
  /** What of its turn it had used in the step before, where that ended within the turn. */
  taken: number
  stopNext: () => void
  /** It asks for its signals itself. */
  asksSignals: boolean
  /** It takes what is sent to it (`poll_event`). */
  takesEvents: boolean
  readonly ext: WasiExt<QuantumFd>
  /** 0 when that thread has ended. */
  tid: number
  /** The other threads that are known here. */
  readonly threads: Map<number, HostThread>
  /** Those that this turn has started, with the globals they begin with. */
  begun: { readonly tid: number; readonly arg: number; readonly globals: Uint8Array }[]
  globals: () => Uint8Array
  /** Its program has the export that a thread is entered by. */
  hasThreads: boolean
  /** It was alone, and has several threads from its next stop on: a turn begins there. */
  parts: boolean
  rngCounter: number
  /** The call it is in stops it. */
  stopped: boolean
  /** It goes on from the call it is in, and waits at its next stop, or lets the others go first there. */
  wants: OutsideWait | null
  yields: boolean
  /** What it has stopped for to start. */
  starts: 'fork' | {
    readonly pid: number; readonly program: ChildProgram; readonly maxFuel?: number
    /** Of a `proc_exec`: what takes the process's place; `pid` is its own. */
    readonly replaces?: { readonly launch: ProcessLaunch; readonly table: ExtDescriptors<QuantumFd> }
  } | null
  /** Its program is not the one it began with (`proc_exec`). */
  replaced: boolean
  /** What it sees of the files, where that is not all of them as they are. Its children see the same. */
  readonly view: FileView | undefined
  /** As `StoredJobProcess`: what `proc_exec` leaves it, and its children begin with. */
  writer: string | undefined
  needs: string | undefined
}

/** What a checkpoint of several processes has of the host's part of one. */
interface StoredJobProcess {
  readonly pid: number
  readonly parent?: number
  readonly name: string
  /** Its files, by the numbers of their open descriptions (`openFds`). */
  readonly fds: readonly (readonly [fd: number, id: number])[]
  readonly ext?: StoredWasiExt
  readonly rng?: number
  readonly result?: string
  readonly pollSince?: number
  readonly started?: number | { readonly pid: number }
  readonly asksSignals?: true
  readonly replaced?: true
  readonly view?: number
  /** The account that it writes for, where that is not the job's starter (`AnotherWriter`). */
  readonly writer?: string
  /** It waits for a step that a device of this account signs, and runs in no other. */
  readonly needs?: string
  /** What is above of its first thread, for the others that have any of it. */
  readonly threads?: readonly ({ readonly tid: number } & Pick<StoredJobProcess, 'result' | 'pollSince' | 'started'>)[]
}

/** What is in a pipe: `data`, or `parts` where some of it came as blobs, of which `size` bytes from `from` on are left. */
interface StoredPipe { readonly pipe: number; readonly events?: readonly number[]; readonly data?: string; readonly parts?: readonly (string | { readonly blob: string; readonly of: number; readonly from: number; readonly size: number })[] }

/** A job of several processes, or of one with pipes or threads, between two steps. */
interface StoredJob {
  readonly schedule: Omit<ProcessScheduleState, 'pipes'> & { readonly pipes: readonly StoredPipe[] }
  readonly processes: readonly StoredJobProcess[]
  /** Where each is saved (`StoredProcess`), and the fuel it used in its life. One that had no turn in a step stays where it is. */
  readonly nodes: readonly { readonly pid: number; readonly ref: string; readonly used: string }[]
  readonly requests?: Readonly<Record<string, Readonly<Record<string, JsonValue>>>>
  /** What is left of the budgets that children were started with; `within`: the one that such a budget is part of, which comes before it. */
  readonly budgets?: readonly { readonly left: number; readonly within?: number }[]
  readonly limits?: readonly (readonly [pid: number, budget: number])[]
  /** How the first process ended, whose children go on. */
  readonly leader?: { readonly exitCode: number; readonly signal?: number; readonly value: JsonValue; readonly memoryRoot?: string }
}

/** Where a process has stopped. */
interface StoredImage {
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
  /** Its other threads: the image is that of the first which lives. No frames: it has not begun. */
  readonly threads?: readonly { readonly tid: number; readonly argsBase64: string; readonly stackRoot: string; readonly globalsBase64: string }[]
}

/** `StoredImage` as a device goes on with it. */
type KeptImage = Omit<StoredImage, 'argsBase64' | 'globalsBase64'> & { readonly args: Uint8Array; readonly globals: Uint8Array }
const readImage = ({ argsBase64, globalsBase64, ...rest }: StoredImage): KeptImage => ({ ...rest, args: base64ToBytes(argsBase64), globals: base64ToBytes(globalsBase64) })
const storeImage = ({ args, globals, ...rest }: KeptImage): StoredImage => ({ ...rest, argsBase64: bytesToBase64(args), globalsBase64: bytesToBase64(globals) })

/** A process of a job, saved by itself. It links its program where no package has that ready. */
interface StoredProcess extends StoredImage, ProcessLaunch {
  readonly format: typeof WASM_PROCESS_FORMAT
  readonly program: string
  /** `program` was made of what a package has. It is not linked then: whoever lacks it makes it again, which is faster than to send it. */
  readonly of?: PackagedProgram
  /** The first process's: another program has taken its place (`proc_exec`), with a launch of its own. */
  readonly replaced?: true
  /** What its counter showed when it was copied (`fork`). */
  readonly base?: string
}

const launchIn = ({ args, env, exe }: StoredProcess): ProcessLaunch => ({ args, env, ...(exe === undefined ? {} : { exe }) })

/** A package's command, or its file `/pkg/…`, and the SHA-256 of that program. */
type PackagedProgram = { readonly source: string } & ({ readonly command: string } | { readonly file: string })
const isPackagedProgram = (of: unknown): of is PackagedProgram => of !== null && typeof of === 'object' &&
  HEX64_RE.test(String((of as { source?: unknown }).source)) && ['command', 'file'].filter(k => typeof (of as Record<string, unknown>)[k] === 'string').length === 1

/** A checkpoint: of one process with its image here, or of a job (`StoredWasiHostState.job`) with an image for each process. */
export interface StoredMerkleCheckpoint extends Partial<StoredImage> {
  readonly format: typeof WASM_MERKLE_CHECKPOINT_FORMAT
  readonly index: string
  /** What the first process used, and in `childFuel` all others that there were. */
  readonly cumulativeFuelUsed: string
  readonly childFuel?: string
  /** The job's `/tmp` (`chronolog-proc-tmp/v4`), when it holds anything. */
  readonly tmpRoot?: string
  /** A WASI job's host state: here, or as a blob where the checkpoint would grow too large. */
  readonly wasiState?: StoredWasiHostState
  readonly wasiStateRoot?: string
}

export interface WasiProcV3QuantumOutput {
  readonly status: 'suspended' | 'exited'
  /** What the job waits for as a whole: `quantum` when one of its processes can go on. `http:<id>`: only for answers. */
  readonly waitReason?: 'quantum' | 'input' | 'stdin' | 'writer' | `http:${string}`
  /** The accounts whose step some of its processes wait for, to write for them. */
  readonly waitsFor?: readonly string[]
  /** The request that a process waits for the answer of; others may go on meanwhile. */
  readonly httpRequest?: Readonly<Record<string, JsonValue>>
  /** How the first process ended while others of its job go on. */
  readonly leader?: { readonly exitCode: number; readonly signal?: number }
  /** What it asks of the outside, and waits for answers to (docs/PROC_HTTP.md). */
  readonly exchanges?: readonly ListedExchange[]
  /** What the job waits to hear of the drive (`WatchedDrive`). */
  readonly watching?: Watching
  /** The processes of a job of several. */
  readonly processes?: readonly { readonly pid: number; readonly ppid: number; readonly name: string; readonly state: 'ready' | 'waiting' | 'stopped'; readonly fuelUsed: string }[]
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

/** A stored program: its manifest, and every node of it. */
interface StoredProgram { readonly ref: string; readonly hashes: readonly string[] }
/**
 * What each program was stored as, by the store's `readCacheIdentity`. A job stores a program each time
 * something starts it, and the libraries a process has loaded each time it stops: 100 MB for a compiler.
 */
const storedPrograms = new WeakMap<WasmContinuationProgram, WeakMap<object, { readonly [P in CasPartition]?: StoredProgram }>>()

/** Store a compiled continuation program in CAS: a manifest linking the Wasm binary, what it is resumed with and the entries table. */
export async function putWasmContinuationProgram(
  cas: ContentAddressedStore,
  program: WasmContinuationProgram,
  partition: CasPartition = 'public',
): Promise<string> {
  const since = await cas.observeSweeps(), put = storedPrograms.get(program)?.get(since)?.[partition]
  if (put !== undefined && cas.writtenAgain(since, put.hashes)) return put.ref
  const hashes: string[] = []
  const noting: Pick<ContentAddressedStore, 'put'> = {
    put: async (...args) => {
      const hash = await cas.put(...args)
      hashes.push(hash)
      return hash
    },
  }
  const { hash: moduleCasHash } = await putBlobDag(noting, program.bytes, partition)
  const { hash: preparedCasHash } = await putBlobDag(noting, program.prepared, partition)
  const entriesBlob = await putBlobDag(noting, utf8(canonicalJson(program.entries as unknown as JsonValue, CONTINUATION_ENTRIES_LIMITS)), partition)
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
    profile: program.profile,
  }
  const ref = casRef(await noting.put(utf8(canonicalJson(manifest as unknown as JsonValue)), [moduleCasHash, preparedCasHash, entriesBlob.hash], partition))
  // Where the store dropped something meanwhile its identity is another, and nothing finds this
  freezeContinuationProgram(program)
  const stores = storedPrograms.get(program) ?? new WeakMap<object, { readonly [P in CasPartition]?: StoredProgram }>()
  storedPrograms.set(program, stores.set(since, { ...stores.get(since), [partition]: { ref, hashes } }))
  return ref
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
  const parsed = continuationManifest(manifestNode), { compiler } = continuationProfile(parsed.profile)
  // Another one's forms stop and go on differently. A device that has that one runs it: no outcome, so the step waits for an update.
  if (compiler !== WASM_CONTINUATION_COMPILER) throw new HostFaultError(`WASM_CONTINUATION_OTHER_COMPILER:${compiler.slice(0, 64)}: this device has ${WASM_CONTINUATION_COMPILER}`)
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
    profile: continuationProfile(parsed.profile),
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
 * Store an emitted WebAssembly module (`stoppableProgram(...).code.emit()`) in CAS as a
 * self-describing `chronolog-wasm-emitted-module/v1` manifest linking its Wasm blob DAG.
 */
export async function putEmittedWasmBuild(
  cas: ContentAddressedStore,
  preparedHash: string,
  variant: WasmEmittedVariant,
  wasmBytes: Uint8Array,
  partition: CasPartition = 'public',
): Promise<string> {
  const { hash: wasmBlobHash } = await putBlobDag(asMade(cas), wasmBytes, partition)
  const manifest: StoredEmittedModule = {
    format: WASM_EMITTED_MODULE_FORMAT,
    preparedHash,
    compiler: WASM_CONTINUATION_COMPILER,
    pages: variant.pages,
    exactTrap: variant.exactTrap,
    importMemory: variant.importMemory,
    moduleHash: bytesToHex(sha256Sync(wasmBytes)),
    wasmRef: casRef(wasmBlobHash),
  }
  const ref = casRef(await asMade(cas).put(utf8(canonicalJson(manifest as unknown as JsonValue)), [wasmBlobHash], partition))
  return ref
}

/**
 * Read and verify a stored emitted WebAssembly module from CAS against `(preparedHash, variant)`
 * and the current compiler version. Returns `undefined` when missing, malformed, or mismatched so
 * the caller emits the module locally instead.
 */
export async function readEmittedWasmBuild(
  cas: ContentAddressedStore,
  refOrHash: string,
  preparedHash: string,
  variant: WasmEmittedVariant,
  partition: CasPartition | 'any' = 'public',
): Promise<Uint8Array<ArrayBuffer> | undefined> {
  const manifestHash = CAS_REF_RE.test(refOrHash) ? parseCasRef(refOrHash)
    : /^[0-9a-f]{64}$/u.test(refOrHash) ? refOrHash : null
  if (manifestHash === null) return undefined
  const node = await cas.get(manifestHash, partition)
  if (node === null) return undefined
  let parsed: unknown
  try { parsed = JSON.parse(decodeUtf8(node.bytes)) } catch { return undefined }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return undefined
  const m = parsed as Partial<StoredEmittedModule>
  if (
    m.format !== WASM_EMITTED_MODULE_FORMAT
    || m.preparedHash !== preparedHash
    || m.compiler !== WASM_CONTINUATION_COMPILER
    || m.pages !== variant.pages
    || m.exactTrap !== variant.exactTrap
    || m.importMemory !== variant.importMemory
    || typeof m.moduleHash !== 'string' || !/^[0-9a-f]{64}$/u.test(m.moduleHash)
    || typeof m.wasmRef !== 'string' || !CAS_REF_RE.test(m.wasmRef)
  ) return undefined
  const wasmHash = parseCasRef(m.wasmRef)
  if (!node.links.includes(wasmHash)) return undefined
  let wasmBytes: Uint8Array | null
  try { wasmBytes = await readBlobDag(cas, wasmHash, partition) } catch { return undefined }
  if (wasmBytes === null) return undefined
  if (!isEmittedBuildOf(m as StoredEmittedModule, preparedHash, variant, wasmBytes)) return undefined
  return wasmBytes.buffer instanceof ArrayBuffer && wasmBytes.byteOffset === 0 && wasmBytes.byteLength === wasmBytes.buffer.byteLength
    ? wasmBytes as Uint8Array<ArrayBuffer>
    : new Uint8Array(wasmBytes)
}

/** Modules emitted here that no run has kept yet, by program and variant: emitting often outlasts the run that asked. */
const UNKEPT_EMITTED_MAX_BYTES = 128 * 1024 * 1024
const unkeptEmitted = new Map<string, { readonly preparedHash: string; readonly variant: EmittedModuleVariant; readonly bytes: Uint8Array<ArrayBuffer> }>()
let unkeptEmittedBytes = 0

/**
 * The emitted modules a run takes and keeps (`EmittedModuleBuilds`): this device's own alone. No
 * package pin or claim names one, since nothing short of emitting it again could check it.
 */
export function createEmittedModuleBuilds(options: {
  readonly cas: ContentAddressedStore
  readonly partition: CasPartition
  readonly builds?: WasiProgramBuilds
  readonly emit?: (prepared: Uint8Array, variant: EmittedModuleVariant) => Promise<Uint8Array<ArrayBuffer> | null>
}): EmittedModuleBuilds {
  const readPart: CasPartition | 'any' = options.partition === 'public' ? 'public' : 'any', used = new Set<string>()
  const { builds } = options
  return {
    find: async (preparedHash, variant) => {
      const ref = await builds?.own?.(emittedBuildKey(preparedHash, variant))
      return ref === undefined ? undefined : readEmittedWasmBuild(options.cas, ref, preparedHash, variant, readPart)
    },
    saw: preparedHash => { used.add(preparedHash) },
    made: (preparedHash, variant, bytes) => {
      if (builds?.keep === undefined || bytes.byteLength > UNKEPT_EMITTED_MAX_BYTES) return
      const key = emittedBuildKey(preparedHash, variant)
      const prev = unkeptEmitted.get(key)
      if (prev !== undefined) {
        unkeptEmittedBytes -= prev.bytes.byteLength
        unkeptEmitted.delete(key)
      }
      while (unkeptEmitted.size > 0 && unkeptEmittedBytes + bytes.byteLength > UNKEPT_EMITTED_MAX_BYTES) {
        const evicted = takeOldest(unkeptEmitted)
        if (evicted === undefined) break
        unkeptEmittedBytes -= evicted[1].bytes.byteLength
      }
      unkeptEmitted.set(key, { preparedHash, variant, bytes })
      unkeptEmittedBytes += bytes.byteLength
    },
    unkept: () => builds?.keep === undefined ? [] : [...new Set([...unkeptEmitted.values()].flatMap(made => used.has(made.preparedHash) ? [made.preparedHash] : []))],
    keep: async (keepOptions) => {
      const kept: { readonly key: string; readonly ref: string }[] = []
      for (const [key, { preparedHash, variant, bytes }] of [...unkeptEmitted]) {
        // Only into a run of the same program: its bytes go nowhere the program is not
        if (builds?.keep === undefined || !used.has(preparedHash)) continue
        const ref = await putEmittedWasmBuild(options.cas, preparedHash, variant, bytes, options.partition)
        if (keepOptions?.defer !== true) await builds.keep(key, ref)
        kept.push({ key, ref })
        const removed = unkeptEmitted.get(key)
        if (removed !== undefined) {
          unkeptEmittedBytes -= removed.bytes.byteLength
          unkeptEmitted.delete(key)
        }
      }
      return kept
    },
    ...(options.emit === undefined ? {} : { emit: options.emit }),
  }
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
  startedBuilds.clear()
  takenStartedBuilds.clear()
  unkeptEmitted.clear()
  startedSources.clear()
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
    readonly cas: ContentAddressedStore, readonly partition: CasPartition, readonly workers: Pick<ProcessWorkers, 'emit'> | undefined,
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
          throw new PendingWasmCompileError(async () => { this.#answers.set(key, await this.#load(key, main, side.hash) ?? await this.#make(key, main, side)) }, () => { this.#answers.set(key, null) })
        }
        if (answer !== null) return answer
      }
      perfCount('wasm-continuation.side-build')
      built = this.#built(key, compileWasmContinuationSide(main, side.bytes))
    }
    if (unkept.has(key)) this.#made.set(key, built)
    return built
  }

  #built(key: string, program: WasmContinuationProgram): WasmContinuationProgram {
    sideBuilds.set(key, program)
    unkept.add(key)
    if (sideBuilds.size > MAX_CACHED_LIBRARIES) {
      const oldest = sideBuilds.keys().next().value!
      sideBuilds.delete(oldest)
      unkept.delete(oldest)
    }
    return program
  }

  /** While the step waits, and has workers: a large library's build is made in all of them. The `dlopen` takes it then, or has it refused. */
  async #make(key: string, main: WasmContinuationProgram, side: SideModule): Promise<null> {
    const { workers } = this
    if (workers === undefined || side.bytes.length < ELSEWHERE_BYTES) return null
    try { await precompileSideModule(this.#built(key, await compileWasmContinuationSide(main, side.bytes, works => workers.emit(works)))) } catch (error) {
      if (!isModuleRefusal(error)) throw error
    }
    return null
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
 * cache level by level, `CAS_NODES_AT_ONCE` at a time, so a cold resume costs one pass over the image instead
 * of one restart per missing page. Bounded by the nodes a `memoryBytes` image can have; the first
 * missing node, in level order, is reported as the missing dependency.
 */
async function hydrateMerkleMemory(
  cas: ContentAddressedStore, rootHash: string, memoryBytes: number, partition: CasPartition | 'any', fetchNodes?: (hashes: readonly string[]) => Promise<unknown>,
): Promise<void> {
  const pages = Math.ceil(memoryBytes / CHECKPOINT_PAGE_SIZE)
  const maxNodes = 2 * pages + 8
  const seen = new Set<string>([rootHash])
  let level = [rootHash]
  while (level.length > 0) {
    const next: string[] = []
    for (let at = 0; at < level.length; at += CAS_NODES_AT_ONCE) {
      const batch = level.slice(at, at + CAS_NODES_AT_ONCE)
      const toLoad = batch.filter(hash => lookupStreamedLeaf(hash) === null)
      const loaded = toLoad.length > 0 ? await cas.ensureLoadedMany(toLoad, partition) : []
      const absent = toLoad.filter((_, i) => !loaded[i])
      // All that this store lacks of them in one request: a node asked for by itself is a restart of the step
      if (absent.length > 0 && fetchNodes !== undefined) {
        await fetchNodes(absent).catch(() => undefined)
        const held = await cas.ensureLoadedMany(absent, partition)
        for (const [i, hash] of toLoad.entries()) if (!loaded[i]) loaded[i] = held[absent.indexOf(hash)]!
      }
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
  fetchNodes?: (hashes: readonly string[]) => Promise<unknown>,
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
    await hydrateMerkleMemory(cas, rootHash, memoryBytes, readPart, fetchNodes)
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
  /** An untouched lazy page still holds its original bytes. Undefined: compare it with the saved image, whose pages have hashes. */
  readonly unchanged: (offset: number, page: Uint8Array) => boolean | undefined
}

/**
 * A resident program's image read page by page (docs/LAZY_MEMORY.md, B): `read` copies a page this
 * device holds, `fetch` brings pages one request per tree level (`prefetchMerklePages`), and `page`
 * reads one (throwing for a node not held, which `writeDirtyMerkleMemory` loads).
 */
function lazyMerkleMemory(
  cas: ContentAddressedStore, memoryRootRef: string, memoryBytes: number, partition: CasPartition,
  fetchNodes: ((hashes: readonly string[]) => Promise<unknown>) | undefined,
  memRootHeld = false,
): LazyContinuationMemory & {
  /** `here`: only what this device's store holds. */
  readonly fetch: (indices: readonly number[], here?: boolean) => Promise<void>
  /** Whether a page is as in the image, where that lies here as one piece; else undefined, for its hash to tell. */
  readonly matches: (index: number, page: Uint8Array) => boolean | undefined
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
    fetch: async (indices, here = false) => {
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
          if (absent.length > 0 && !here && fetchNodes !== undefined) await fetchNodes(absent)
        },
      })
    },
    matches: (index, page) => {
      if (flatImage === null) return undefined
      const at = index * CHECKPOINT_PAGE_SIZE
      return equalBytes(flatImage.subarray(at, at + page.length), page)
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
 * The pages fetched around each missed page after `stops` restarts of a step, or pauses of a process: 64 KiB for the
 * first four, then doubling (at most 1 MiB). Speculation already batches
 * the misses an attempt can see; what is left are chains, each miss behind the last, and a chain
 * that keeps going is better served by bigger blocks than by more stops.
 */
export function lazyBlockPages(stops: number): number {
  return 16 * 2 ** Math.min(Math.max(stops - 3, 0), 4)
}
/** `pages` with the rest of the block of `block` that each is in, of an image of `imagePages`. */
function blocksOf(pages: readonly number[], block: number, imagePages: number): number[] {
  const out = new Set<number>()
  for (const page of pages) {
    const first = page - page % block
    for (let p = first; p < Math.min(first + block, imagePages); p++) out.add(p)
  }
  return [...out]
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
            const same = off < prevMemory.byteLength && prevMemory.unchanged(off, nextPage)
            if (same === true) continue
            if (same === false) pf.writeFrom(off, nextPage)
            else if (!pf.replacePage(off / CHECKPOINT_PAGE_SIZE, nextPage)) continue
            dirty.push(off / CHECKPOINT_PAGE_SIZE)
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
  /** What the drive's tree has at and below paths that are watched (`vfsRegionDigest`). */
  trees?: Record<string, string>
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
  readonly kind: BuiltinFd | 'dir' | 'file' | 'place'
  readonly of?: FileKind
  /** Where it is open: a rename moves it with its file. */
  path: string
  /** The name it was opened by, where its process has a view and calls it otherwise. */
  readonly name?: string
  /** It was opened where a mount is read-only: its mode and times can't be changed by it, whatever other names the file has (as Linux has it). */
  readonly readOnly?: true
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
  /** Opened without the right to read: reads and maps are refused. */
  readonly writeOnly?: true
  readonly append: boolean
  /** O_NONBLOCK of an open terminal: an empty read answers EAGAIN instead of waiting. */
  nonblock?: boolean
  dirty: boolean
  detached?: boolean
  /** `/dev/chronolog`: the request written so far (its answer is `data`). */
  request?: Uint8Array
  /** `/dev/chronolog`: the HTTP wait whose receipt it reads next. */
  http?: Readonly<Record<string, JsonValue>>
}

const isStdio = (entry?: QuantumFd) => entry?.kind === 'stdin' || entry?.kind === 'stdout' || entry?.kind === 'stderr'
const fdSize = (entry: QuantumFd): number => entry.data.byteLength + (entry.content?.byteLength ?? 0)

const ERRNO_FBIG = 22
const ERRNO_NOTCAPABLE = 76
const ERRNO_NOSPC = 51
const ERRNO_NOTEMPTY = 55
const ERRNO_XDEV = 75

/**
 * A resident process's own `/tmp` (docs/WASI_PROCESSES.md#a-resident-processs-tmp): never on the
 * drive or in its history, kept in the process's checkpoint, so a resumed or restored replica sees
 * the same files. A checkpoint links a `chronolog-proc-tmp/v4` node: canonical JSON
 * `{ format, nextIno, dirs: [[path, ino, mode, mtime]], files: [[path, ino, ref, size, stored, mode, mtime]], symlinks: [[path, ino, target, mtime]] }`, paths relative
 * to `/tmp`, each list strictly increasing, linking every file's content: `ref` is a blob, or past
 * `BLOB_FILE_MAX_BYTES` a page file, and `stored` what it counts toward the cap, its holes apart.
 * A file that was given no mode has `null`, or `"program"` when it is one (`newMode`).
 */
export const PROC_TMP_FORMAT = 'chronolog-proc-tmp/v4'
// The manifest is its own CAS object. A pip build environment has thousands
// of paths even when its files are small. Keep the file byte cap separate.
const TMP_MANIFEST_LIMITS = { maxBytes: 1024 * 1024, maxNodes: 65_536, maxDepth: 32 }
/** `/tmp`'s inode, as in a one-shot run; its entries count from `TMP_FIRST_INO`, apart from the drive's and the packages'. */
const TMP_ROOT_INO = 2
const DEV_DIR_INO = 20
/** The directories outside the drive, the packages and `/tmp`. */
const ROOT_DIRS: ReadonlySet<string> = new Set(['/', '/dev', '/dev/pts'])
const TMP_FIRST_INO = 2 ** 30
const FILE_MODE = 0o644, DIR_MODE = 0o755
/** The mode of a file that was given none: a linked program can be run, as in a one-shot run. */
const newMode = (file: PagedFile): number => file.isProgram ? 0o755 : FILE_MODE
const isMode = (mode: unknown): mode is number => typeof mode === 'number' && Number.isInteger(mode) && mode >= 0 && mode <= 0o777
/** A file's mode, which also says whether it is a FIFO. */
const isFileMode = (mode: unknown): mode is number => typeof mode === 'number' && isMode(mode >= MODE_FIFO ? mode - MODE_FIFO : mode)
/** A modification time as a drive entry has it (vfs `utimes`): nanoseconds in decimal. */
const isFileTime = (time: unknown): time is string => typeof time === 'string' && /^(?:0|[1-9][0-9]{0,18})$/u.test(time)
/** What a symbolic link may lead to, as in a one-shot run. */
const MAX_LINKS = 40, MAX_LINK_TARGET = 4095
const isLinkTarget = (target: unknown): target is string => typeof target === 'string' && target.length > 0 && target.length <= MAX_LINK_TARGET
/** A file of `/tmp`, and what it counts toward the cap. */
interface TmpDir { readonly ino: number; readonly mode: number; readonly mtimeNs: bigint }
/** `mode` null: it was never set (`newMode`). */
interface TmpFile extends Omit<TmpDir, 'mode'> { readonly file: PagedFile; readonly stored: number; readonly mode: number | null }
interface TmpLink extends Omit<TmpDir, 'mode'> { readonly target: string }
interface ProcTmp { readonly files: Map<string, TmpFile>; readonly dirs: Map<string, TmpDir>; readonly symlinks: Map<string, TmpLink>; nextIno: number }
const emptyTmp = (): ProcTmp => ({ files: new Map(), dirs: new Map(), symlinks: new Map(), nextIno: TMP_FIRST_INO })
const tmpParent = (sub: string): string => sub.slice(0, sub.lastIndexOf('/')) || '/'
/** The root of a view's private file system, which is kept beside `/tmp`: its paths begin with this in place of a slash, so that no program can name them. */
const PRIVATE_ROOT = /^tmpfs[1-9][0-9]{0,15}(?=\/|$)/u
const isPrivateRoot = (sub: string): boolean => !sub.includes('/')

/** The `/tmp` a checkpoint links, or null when the node is not one (`wasi:invalid_checkpoint`). Files are opened when they are read. */
async function readProcTmp(store: PagedFileStore, ref: string, cap: number): Promise<ProcTmp | null> {
  const hash = parseCasRef(ref)
  const node = await store.cas.get(hash, store.partition)
  if (node === null) return store.onMissingCas(hash)
  if (node.bytes.byteLength > TMP_MANIFEST_LIMITS.maxBytes) return null
  let parsed: { format?: unknown; nextIno?: unknown; dirs?: unknown; files?: unknown; symlinks?: unknown }
  try {
    const text = decodeUtf8(node.bytes)
    parsed = JSON.parse(text) as typeof parsed
    if (!equalBytes(utf8(canonicalJson(parsed as JsonValue, TMP_MANIFEST_LIMITS)), node.bytes)) return null
  } catch { return null }
  if (parsed === null || typeof parsed !== 'object' || parsed.format !== PROC_TMP_FORMAT || !Array.isArray(parsed.dirs) || !Array.isArray(parsed.files) || !Array.isArray(parsed.symlinks) ||
      typeof parsed.nextIno !== 'number' || !Number.isSafeInteger(parsed.nextIno) || parsed.nextIno < TMP_FIRST_INO) return null
  const tmp = emptyTmp()
  tmp.nextIno = parsed.nextIno
  const links = new Set(node.links)
  const inodes = new Set<number>()
  const entry = (path: unknown, ino: unknown, prev: string): path is string => typeof path === 'string' && path !== '/' && normVfsPath(path.replace(PRIVATE_ROOT, '/tmpfs')) === path.replace(PRIVATE_ROOT, '/tmpfs') && path > prev &&
    typeof ino === 'number' && Number.isSafeInteger(ino) && ino >= TMP_FIRST_INO && ino < tmp.nextIno && !inodes.has(ino) &&
    (isPrivateRoot(path) || tmpParent(path) === '/' || tmp.dirs.has(tmpParent(path)))
  let prev = ''
  for (const row of parsed.dirs) {
    if (!Array.isArray(row) || row.length !== 4 || !entry(row[0], row[1], prev)) return null
    if (!isMode(row[2]) || !isFileTime(row[3])) return null
    tmp.dirs.set(prev = row[0], { ino: row[1] as number, mode: row[2], mtimeNs: BigInt(row[3]) })
    inodes.add(row[1] as number)
  }
  let total = 0
  prev = ''
  for (const row of parsed.files) {
    if (!Array.isArray(row) || row.length !== 7 || !entry(row[0], row[1], prev) || isPrivateRoot(row[0]) || tmp.dirs.has(row[0])) return null
    const [path, ino, ref, size, stored, mode, time] = row as [string, number, ...unknown[]]
    const program = mode === 'program', content = { size, stored, ...(program ? { program } : {}), [(size as number) > BLOB_FILE_MAX_BYTES ? 'pageRoot' : 'ref']: ref }
    if ((mode !== null && !program && !isFileMode(mode)) || !isFileTime(time) || !isStoredContent(content, links) || (total += content.stored) > cap) return null
    tmp.files.set(prev = path, { file: keptFile(content, store), stored: content.stored, ino, mode: program ? null : mode, mtimeNs: BigInt(time) })
    inodes.add(ino)
  }
  prev = ''
  for (const row of parsed.symlinks) {
    if (!Array.isArray(row) || row.length !== 4 || !entry(row[0], row[1], prev) || isPrivateRoot(row[0]) || tmp.dirs.has(row[0]) || tmp.files.has(row[0])) return null
    if (!isLinkTarget(row[2]) || !isFileTime(row[3])) return null
    tmp.symlinks.set(prev = row[0], { ino: row[1] as number, target: row[2], mtimeNs: BigInt(row[3]) })
    inodes.add(row[1] as number)
  }
  return tmp
}

/** Store `tmp` for a checkpoint: its node's ref, or undefined when it holds nothing. An unchanged file keeps its content. */
async function writeProcTmp(cas: ContentAddressedStore, tmp: ProcTmp, partition: CasPartition): Promise<string | null | undefined> {
  if (tmp.files.size === 0 && tmp.dirs.size === 0 && tmp.symlinks.size === 0) return undefined
  const byPath = <T>(map: Map<string, T>): [string, T][] => [...map].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  const files: JsonValue[] = []
  const links = new Set<string>()
  for (const [path, file] of byPath(tmp.files)) {
    const staged = file.file.staged()
    await putStagedContent(cas, staged.content, partition)
    files.push([path, file.ino, staged.ref, file.file.byteLength, file.stored, file.mode ?? (file.file.isProgram ? 'program' : null), String(file.mtimeNs)])
    links.add(parseCasRef(staged.ref))
  }
  const node = { format: PROC_TMP_FORMAT, nextIno: tmp.nextIno, dirs: byPath(tmp.dirs).map(([path, { ino, mode, mtimeNs }]) => [path, ino, mode, String(mtimeNs)]), files,
    symlinks: byPath(tmp.symlinks).map(([path, { ino, target, mtimeNs }]) => [path, ino, target, String(mtimeNs)]) }
  let bytes: Uint8Array
  try { bytes = utf8(canonicalJson(node, TMP_MANIFEST_LIMITS)) } catch (error) {
    if ((error as { code?: string }).code === 'SCHEMA_INVALID') return null
    throw error
  }
  return casRef(await asMade(cas).put(bytes, [...links], partition))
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

/** A stream with what the step has added to it up to `at`. `known`: where both are text; `added`: the JSON size of what is new. */
interface JoinedStream { readonly at: number; readonly bytes: Uint8Array; readonly known: (KnownText & { readonly added: number }) | null }
/** What a process wrote to one stream: before this step, as its checkpoint kept it, and in it. */
class StepStream {
  #before: KeptStream
  #step: Uint8Array[] = []
  #held = 0
  #written = 0
  #joined: JoinedStream | undefined

  constructor(before: KeptStream) { this.#before = before }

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
  chunks(): [Uint8Array, Uint8Array] { return [this.#before.bytes, this.#hold()] }

  /** All of it, and what is known of it as text where both parts are UTF-8 by themselves. */
  #all(): JoinedStream {
    if (this.#joined?.at === this.#written) return this.#joined
    const { bytes: before, dropped } = this.#before, added = this.#hold(), bytes = writeOn(before, added), tailOf = (from: number, to: number): number => jsonTextBytesOf(bytes.subarray(from, to))
    let known: (KnownText & { readonly added: number }) | null = null
    const text = this.#before.text ?? knownText(before)
    if (text !== null) this.#before = { bytes: before, dropped, text }
    const more = text === null ? null : knownText(added)
    if (text !== null && more !== null) {
      const start = Math.max(0, bytes.byteLength - STEP_TEXT_TAIL), old = Math.max(0, before.byteLength - STEP_TEXT_TAIL)
      known = {
        json: text.json + more.json, ascii: text.ascii && more.ascii, added: more.json,
        tail: start >= before.byteLength ? tailOf(start, bytes.byteLength) : text.tail - tailOf(old, start) + more.json,
      }
    }
    return this.#joined = { at: this.#written, bytes, known }
  }

  /** What the output says of the stream: all that is kept, and what the step wrote. */
  texts(ended: boolean): { readonly all: StreamText; readonly added: StreamText } {
    const { bytes, known } = this.#all()
    if (known === null) {
      const text = (from: number, ended: boolean): StreamText => { const text = terminalText(this.chunks(), from, ended); return new StreamText(jsonTextBytes(text), () => text) }
      return { all: text(0, ended), added: text(1, ended) }
    }
    const { json, tail, ascii, added } = known, step = bytes.subarray(this.#before.bytes.byteLength)
    return {
      all: new StreamText(json + 2, () => decodeUtf8(bytes), ascii ? { bytes, tail: tail + 2 } : undefined),
      added: new StreamText(added + 2, () => decodeUtf8(step), ascii ? { bytes: step } : undefined),
    }
  }

  total(): number { return this.#before.dropped + this.#before.bytes.byteLength + this.#written }

  kept(): KeptStream {
    if (this.#written === 0) return this.#before
    const { bytes: all, known } = this.#all(), last = lastBytes(all, KEPT_STDIO_BYTES), gone = all.byteLength - last.byteLength
    // Without the room that much output took
    const bytes = last.buffer.byteLength > KEPT_ROOM ? last.slice() : last
    return {
      bytes, dropped: this.total() - bytes.byteLength,
      ...(known === null ? {} : { text: { json: known.json - jsonTextBytesOf(all.subarray(0, gone)), tail: known.tail, ascii: known.ascii } }),
    }
  }
}
/** What is known of `bytes` as text, or null where they are no UTF-8. */
function knownText(bytes: Uint8Array): KnownText | null {
  const ascii = isAscii(bytes)
  if (!ascii) {
    try { decodeUtf8(bytes) } catch (error) {
      if (error instanceof CanonicalError) return null
      throw error
    }
  }
  const json = jsonTextBytesOf(bytes)
  return { json, tail: bytes.byteLength <= STEP_TEXT_TAIL ? json : jsonTextBytesOf(bytes.subarray(-STEP_TEXT_TAIL)), ascii }
}
const isAscii = (bytes: Uint8Array): boolean => {
  for (let i = 0; i < bytes.byteLength; i++) if (bytes[i]! >= 0x80) return false
  return true
}

/** A text of an output, which is made once somebody needs it, and what it takes in JSON. */
class StreamText {
  #text: string | undefined
  /** `ascii`: the bytes, each of them a character, and what the last STEP_TEXT_TAIL of them take where there are more. */
  constructor(readonly json: number, private readonly make: () => string, private readonly ascii?: { readonly bytes: Uint8Array; readonly tail?: number }) {}
  get text(): string { return this.#text ??= this.make() }
  /** Its last `length` units (`lastText`); undefined where it has no more than that. */
  last(length: number): StreamText | undefined {
    if (this.ascii !== undefined) {
      const { bytes, tail } = this.ascii, last = bytes.subarray(-length)
      return bytes.byteLength <= length ? undefined : new StreamText(length === STEP_TEXT_TAIL && tail !== undefined ? tail : jsonTextBytesOf(last) + 2, () => decodeUtf8(last))
    }
    if (this.text.length <= length) return undefined
    const last = lastText(this.text, length)
    return new StreamText(jsonTextBytes(last), () => last)
  }
}
/** The texts of a step's output, in the order in which they are cut. */
interface OutputTexts { readonly stdout: StreamText; readonly stderr: StreamText; readonly stdoutDelta: StreamText }

/** The bounds of `WASI_PROC_V3_OUTPUT_LIMITS`. */
const OUTPUT_LIMITS = { maxBytes: 65_536, maxNodes: 8192, maxDepth: 32 }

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
  streams: { readonly stdout: StepStream; readonly stderr: StepStream; readonly texts: OutputTexts } | undefined,
): Promise<JsonValue> {
  const texts: Partial<Record<keyof OutputTexts, StreamText>> = { ...streams?.texts }
  /** `value` with its texts. */
  const whole = (value: WasiProcV3QuantumOutput): JsonValue => ({ ...value, ...Object.fromEntries(Object.entries(texts).map(([field, { text }]) => [field, text])) }) as unknown as JsonValue
  /** Whether `canonicalJson` would take it. */
  const fits = (value: WasiProcV3QuantumOutput): boolean => {
    let bytes = 1, nodes = 1
    try {
      for (const [field, part] of Object.entries(value) as [string, unknown][]) {
        const text = Object.hasOwn(texts, field) ? texts[field as keyof OutputTexts] : undefined
        const size = text === undefined ? jsonSize(part, 1) : { bytes: text.json, nodes: 1, depth: 0 }
        bytes += field.length + 4 + size.bytes
        nodes += size.nodes
        if (!withinJson({ bytes, nodes, depth: size.depth + 1 }, OUTPUT_LIMITS)) return false
      }
    } catch (error) {
      if (error instanceof ProtocolError) return false
      throw error
    }
    return true
  }
  const recorded = async (value: WasiProcV3QuantumOutput, blobs: readonly StagedContent[]): Promise<JsonValue> => {
    for (const blob of blobs) await putStagedContent(asMade(cas), blob, partition)
    return whole(value)
  }
  if (fits(output)) return recorded(output, staged?.blobs ?? [])
  let fitted = output, blobs = staged?.blobs ?? []
  if (staged?.byReference !== undefined) {
    const all = staged.byReference()
    fitted = { ...fitted, commands: all.commands }
    blobs = all.blobs
    if (fits(fitted)) return recorded(fitted, blobs)
  }
  if (streams === undefined) return whole(output)
  const added = streams.stdout.step(), { stdout, stderr, stdoutDelta } = streams.texts
  for (let length = STEP_TEXT_TAIL; length > 0; length >>= 1) {
    for (const [field, text, total] of [['stdout', stdout, streams.stdout.total()], ['stderr', stderr, streams.stderr.total()], ['stdoutDelta', stdoutDelta, added.total]] as const) {
      const last = text.last(length)
      if (last === undefined) continue
      texts[field] = last
      fitted = { ...fitted, [`${field}Bytes`]: total }
      if (field === 'stdoutDelta' && fitted.stdoutDeltaRef === undefined) {
        fitted = { ...fitted, stdoutDeltaRef: casRef(computeBlobDagHash(added.bytes)) }
        blobs = [...blobs, added.bytes]
      }
      if (fits(fitted)) return recorded(fitted, blobs)
    }
  }
  Object.assign(texts, streams.texts)
  return whole(output)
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

/** `size` bytes from `from` on of the blob `ref`, which has `of`. */
function storedBytes(ref: string, of: number, from: number, size: number, store: PagedFileStore): BlobBytes {
  let blob: BlobDagReader | undefined
  return new BlobBytes(ref, of, () => {
    blob ??= openBlobDagSync(store.cas, parseCasRef(ref), store.partition, missingInTree(parseCasRef(ref)))
    if (blob.byteLength !== of) throw new CasContentInvalidError('CAS_BLOB_CANONICAL_INVALID')
    return blob
  }, from, size)
}
class BlobBytes implements StoredBytes {
  constructor(readonly ref: string, readonly of: number, private readonly blob: () => BlobDagReader, readonly from: number, readonly byteLength: number) {}
  subarray(from: number, to = this.byteLength): BlobBytes { return new BlobBytes(this.ref, this.of, this.blob, this.from + from, to - from) }
  readInto(target: Uint8Array): void { this.blob().readInto(this.from, target) }
}

function buildQuantumWasiHost(init: {
  readonly state: HostState
  readonly schedule: ProcessSchedule
  /** What a checkpoint of several processes, or of one with pipes, has beside `state`. */
  readonly job: StoredJob | undefined
  /** Whether there is a package command of this name. */
  readonly commands: (name: string) => boolean
  /** What a process was started with that this step has not looked at. */
  readonly launchOf: (pid: number) => ProcessLaunch
  /** The stored continuation program of the command whose program is the file `/pkg/<path>`, if it has one. */
  readonly programFile: (path: string) => string | undefined
  /** The stored continuation program of a command, if its package has one. */
  readonly programRefOf: (command: string) => string | undefined
  /** The accounts that started the job and that sign this step. Without them nobody's writes are told apart. */
  readonly owner: string | undefined
  readonly signer: string | undefined
  /** `owner`, for a program that asks whose it is: a start that everybody shares ends there, like one that looks at the time. */
  readonly starter: () => string | undefined
  /** Processes that this step runs no further, because they came to write for another account than `signer`. */
  readonly held: ReadonlyMap<number, string>
  /** Terminal input delivered since the checkpoint, processed by the line discipline on arrival, and the signals. */
  readonly input: readonly { readonly bytes: Uint8Array; readonly account: string | null }[]
  readonly signals: readonly ProcInboxDelivery[]
  /** Parts of the answers of its exchanges. */
  readonly answers: readonly ExchangeAnswer[]
  readonly context: JsonValue
  readonly vfs: QuantumVfs
  /** Where content that a program makes is put. */
  readonly partition: CasPartition
  readonly vfsAllow: readonly string[] | undefined
  /** What the first process of a new job sees, where that is not everything. */
  readonly mounts: readonly RunMount[] | undefined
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
  /** How long ago the job started: its waits and its monotonic clock count from there. */
  readonly elapsedMs: number
  /** How the continuation meters fuel, for the clocks that count it. */
  readonly fuel: {
    readonly policy: 'lifetime' | 'per-transition'
    readonly maxFuel: number
    /** Fuel the job used before this step. */
    readonly used: bigint
  }
  readonly intentId: string
}) {
  const { schedule } = init
  const processes = new Map<number, HostProcess>()
  /** The process whose turn it is: it makes the calls. */
  let me: HostProcess
  const dv = (): DataView => me.guest.view()
  const u8 = (): Uint8Array => me.guest.bytes()
  const readStr = (ptr: number, len: number): string => me.guest.text(ptr, len)

  let stdinBuf = init.state.streams.stdin
  let stdinOff = 0
  const stdout = new StepStream(init.state.streams.stdout)
  const stderr = new StepStream(init.state.streams.stderr)
  const inbox: ProcInboxDelivery[] = [...init.state.inbox]
  let fileViews: FileViews | undefined
  const viewsOf = (): FileViews => fileViews ??= new FileViews()
  // What the whole job may reach of the drive, of which its processes' views are parts. Narrowed forks inherit
  // the checkpoint image, but paths and pending effects outside their new scope cannot be reopened, read or applied.
  const scope = init.vfsAllow === undefined ? undefined : viewsOf().scoped(init.vfsAllow)
  const allowed = (path: string): boolean => scope === undefined || (normVfsPath(path) === path && typeof scope.at(path) !== 'number')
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
    const kept = { size: file.byteLength, stored: file.stored(), ...(file.isProgram ? { program: true as const } : {}) }
    return staged.pages ? { ...kept, pageRoot: staged.ref } : { ...kept, ref: staged.ref }
  }
  // A descriptor writes on in the content it put here
  const overlay = new Map(Object.entries(init.state.overlayFiles)
    .filter(([path]) => allowed(mountPath(path)) && (treeRoot === null || !flushedPaths.has(path)))
    .map(([path, content]) => [path, keptFile(content, pageStore)] as const))
  const deleted = new Set(treeRoot === null ? init.state.deletedPaths.filter(p => allowed(mountPath(p))) : [])
  const overlayDirs = new Set(treeRoot === null ? (init.state.overlayDirs ?? []).filter(p => allowed(mountPath(p))) : [])
  /** The symbolic links made that the drive has not, or has not been told yet, by path: where each leads. */
  const symlinks = new Map(treeRoot === null ? Object.entries(init.state.symlinks ?? {}).filter(([path]) => allowed(mountPath(path))) : [])
  // What the job gave files and directories of the drive that the drive has not, or has not been told yet
  const modes = new Map(Object.entries(init.state.modes ?? {}).filter(([path]) => overlay.has(path) || overlayDirs.has(path)))
  const times = new Map(Object.entries(init.state.times ?? {}).filter(([path]) => overlay.has(path) || overlayDirs.has(path) || symlinks.has(path)))
  /** Of those the paths that are told by themselves (`chmod`, `utimes`): what is written goes out with its mode, and has the step's time. */
  const quantumModes = new Set<string>(), quantumTimes = new Set<string>()
  /** The files the step opened to read: what it builds from one is older than what it writes there later, and stays so on the drive. */
  const readFiles = new Set<string>()
  const forget = (sub: string): void => { for (const kept of [modes, times, quantumModes, quantumTimes, readFiles]) kept.delete(sub) }
  // The time of the last change to a file: each has a later one than the change before
  let changedNs = BigInt(init.state.changedNs ?? 0), changed = init.state.changedNs !== undefined
  const realtimeNs = (): bigint => {
    const now = BigInt(init.timeMs) * 1_000_000n
    return now > changedNs ? now : changedNs
  }
  const nextTime = (): bigint => {
    changed = true
    return changedNs = realtimeNs() + 1n
  }
  const quantumWritten = new Map<string, PagedFile>()
  const quantumDeleted = new Set<string>()
  /** Those of them that were directories or symbolic links: a file is not written over one. */
  const removedDirs = new Set<string>()
  const quantumDirs = new Set<string>()
  const quantumSymlinks = new Set<string>()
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
      committed.set(at, entry)
    }
    return entry === null || at === sub ? entry : { ...entry, path: sub }
  }

  const stat = (sub: string): VfsEntry | null => {
    const entry = plainStat(sub), mode = modes.get(sub), mtimeNs = times.get(sub)
    return entry === null || (mode === undefined && mtimeNs === undefined) ? entry
      : { ...entry, ...(mode === undefined ? {} : { mode }), ...(mtimeNs === undefined ? {} : { mtimeNs }) }
  }
  /**
   * The inodes of what the step made on the drive, by path. A program may see one before the drive has the file, and a file
   * keeps its inode: so the step chooses it, and the command that makes the file carries it.
   */
  const inodes = new Map(Object.entries(init.state.inodes ?? {}).filter(([path]) => overlay.has(path) || overlayDirs.has(path) || symlinks.has(path)))
  let inodesChosen = init.state.inodesChosen ?? 0
  const inodeOf = (sub: string, kind: VfsEntry['kind']): number => {
    const chosen = inodes.get(sub)
    if (chosen !== undefined) return chosen
    const before = quantumDeleted.has(sub) || sealedGone.has(sub) ? null : lookup(sub)
    if (before?.kind === kind && before.ino !== undefined) return before.ino
    // Above all that the drive counts up to, below 2^53, and another one in every operation
    const hash = sha256Sync(utf8(`${init.intentId}\0inode\0${inodesChosen++}`))
    let ino = 1
    for (let i = 0; i < 6; i++) ino = ino * 256 + hash[i]!
    inodes.set(sub, ino)
    return ino
  }
  /** `stat` for the program, which sees the inode. */
  const shownStat = (sub: string): VfsEntry | null => {
    const entry = stat(sub)
    return entry === null || entry.ino !== undefined ? entry : { ...entry, ino: inodeOf(sub, entry.kind) }
  }
  const plainStat = (sub: string): VfsEntry | null => {
    if (deleted.has(sub)) return null
    const file = overlay.get(sub)
    if (file !== undefined) return { kind: 'file', path: sub, size: file.byteLength }
    const link = linked.get(sub)
    if (link !== undefined) return { kind: 'file', path: sub, size: link.size, ref: link.ref }
    if (overlayDirs.has(sub)) return { kind: 'dir', path: sub }
    const target = symlinks.get(sub)
    if (target !== undefined) return { kind: 'symlink', path: sub, target }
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
  const stopNext = (): void => { me.stopNext() }
  // A step's writes go out as its signer's. So a process writes only in steps that a device of its account signs: the account of
  // whoever started it, and once it reads what another typed, that one's. In any other step it goes on up to here
  const accountOf = (proc: HostProcess): string | undefined => proc.writer ?? init.owner
  const foreign = (): boolean => init.signer !== undefined && (accountOf(me) ?? init.signer) !== init.signer
  /** Which of those that the step began with each process comes from. */
  const born = new Map<number, number>()
  let stopped: AnotherWriter | undefined, committing = false, lastExit: number | undefined
  const mayWrite = (): void => {
    if (!committing && foreign()) throw stopped = new AnotherWriter(born.get(me.pid) ?? me.pid, accountOf(me)!)
  }
  const stageWrites = (topic: string, list: readonly TopicWrite[], ended: boolean): number => {
    mayWrite()
    const all = [...writes[topic] ?? [], ...list]
    if (!ended && !writesFit({ ...writes, [topic]: all }, STEP_WRITES_LIMITS)) {
      return writesFit({ [topic]: [...list] }, STEP_WRITES_LIMITS) ? ERRNO_NOSPC : ERRNO_FBIG
    }
    writes[topic] = all
    writtenEnough = !writesFit(writes, STEP_WRITES_ENOUGH)
    if (writtenEnough) stopNext()
    return 0
  }
  /** The HTTP requests that processes wait for the answers of, by id. */
  const requests = new Map(Object.entries(init.job?.requests ?? {}))
  let latestFrame: JsonValue | null = init.state.frame ?? null, presented = false
  /** As the checkpoint has it. One that no checkpoint could hold stays as it is, and the step is refused. */
  const frame = (): JsonValue | null => {
    try { return latestFrame = settleJson(latestFrame) } catch (error) {
      if (error instanceof ProtocolError) return latestFrame
      throw error
    }
  }
  const tty = init.state.tty

  const net = new LocalNetwork()
  net.opened = () => liveFds()
  // The terminal that the job is at. One without a stored mode starts in the mode the spawner chose (`raw`), and input arrives
  // through the mode in force when it is delivered. A job without a terminal has its signals by this too
  // Who typed what is unread, and the unfinished line. A fork has all of it from whoever forked
  const kept = init.forked ? undefined : init.state.typed
  const runs: [bytes: number, account: string | null][] = kept?.unread.map(([bytes, account]) => [bytes, account]) ?? (stdinBuf.byteLength > 0 ? [[stdinBuf.byteLength, null]] : [])
  let lineOf: string | null = kept?.line ?? null, typing: string | null | undefined
  const outside = new Terminal({
    get length() { return stdinBuf.byteLength - stdinOff },
    chunks: () => [stdinBuf.subarray(stdinOff)],
    put(bytes) {
      stdinBuf = concatBytes(stdinBuf.subarray(stdinOff), bytes)
      stdinOff = 0
      // What no typing brought here is the line that a change of mode made readable
      const account = typing === undefined ? lineOf : typing, last = runs.at(-1)
      if (last?.[1] === account) last[0] += bytes.byteLength
      else if (bytes.byteLength > 0) runs.push([bytes.byteLength, account])
      net.typed()
    },
    clear() { stdinOff = stdinBuf.byteLength; runs.length = 0 },
    changed: () => { net.typed() },
  }, tty?.cols ?? 0, tty?.rows ?? 0, init.state.terminal ?? (tty?.raw === true ? { termios: rawTermios() } : {}))
  if (tty !== undefined) net.outside = outside
  // With a terminal, descriptor 2 writes to it as 1 does, in the order of the writes (CPython's
  // prompts and tracebacks go to stderr); without one, the two streams stay apart.
  const emit = (kind: 'stdout' | 'stderr', chunk: Uint8Array): void => {
    if (tty !== undefined) chunk = postOutput(outside.termios, chunk)
    const stream = kind === 'stdout' || tty !== undefined ? stdout : stderr
    stream.push(chunk)
  }
  const SIGNAL_NUMBERS: Readonly<Record<string, number>> = { SIGHUP: 1, SIGINT: 2, SIGQUIT: 3, SIGUSR1: 10, SIGUSR2: 12, SIGTERM: 15, SIGCONT, SIGSTOP, SIGTSTP, SIGWINCH }
  /** The signal that `d` is, or 0. */
  const deliveredSignal = (d: ProcInboxDelivery): number => {
    const signo = d.kind !== 'signal' ? 0 : Number.isSafeInteger(d.signo) ? d.signo! : SIGNAL_NUMBERS[d.signal ?? ''] ?? 0
    return signo > 0 && signo < 65 ? signo : 0
  }
  const signalOf = (d: ProcInboxDelivery): number => (d.to ?? 1) !== me.pid ? 0 : deliveredSignal(d)
  /** The signal of `d` where that is for the thread `tid` of the process to take, or 0. */
  const comesTo = (d: ProcInboxDelivery, tid = me.tid): number => {
    const signo = signalOf(d)
    return signo === 0 || (me.ext.table.signals.blockedBy(tid) >> BigInt(signo - 1) & 1n) === 1n ? 0 : signo
  }
  const signalled = (tid = me.tid): boolean => me.ext.table.signals.next(tid) !== 0 || inbox.some(d => comesTo(d, tid) !== 0)
  /** The processes that a `kill` of this step ended, for who keeps their instances (`killed`). */
  let ended: { readonly pid: number; readonly signal: number }[] = []
  /** What the processes do about signals, the same as in a one-shot run. */
  const signals = new JobSignals(schedule, {
    of: pid => processes.get(pid)!.ext.table.signals,
    forgets(pid, signals) {
      for (let i = inbox.length - 1; i >= 0; i--) if ((inbox[i]!.to ?? 1) === pid && (signals >> BigInt((deliveredSignal(inbox[i]!) || 65) - 1) & 1n) === 1n) inbox.splice(i, 1)
    },
    ends(pid, signal) {
      const self = me
      end(pid, { exitCode: 0, signal })
      me = self
      ended.push({ pid, signal })
    },
    leaves(_pid, signal) { throw new WasmContinuationExitSignal(128 + signal, signal) },
    stops() {
      me.yields = true
      me.stopNext()
    },
    waits(signals) { net.signalled(signals) },
  }, () => net.terminals(), net.hungUp)
  const nextSignal = (): number => {
    if (schedule.stoppedBy(me.pid) !== 0) return 0
    schedule.interrupted(me.pid)
    const { signals: own } = me.ext.table
    let signo = own.next(me.tid)
    if (signo !== 0) own.pending.splice(own.pending.indexOf(signo), 1)
    else {
      const i = inbox.findIndex(d => comesTo(d) !== 0)
      if (i < 0) return 0
      signo = signalOf(inbox.splice(i, 1)[0]!)
    }
    // A taken signal interrupts the read or poll that asked to wait: the guest handles it first.
    me.wants = null
    me.pollSince = undefined
    if (me.stopped) {
      me.stopped = false
      if (schedule.running === null) schedule.unblock(me.pid)
    }
    return signo
  }
  // At a quantum boundary of a program that takes no signals itself: the oldest queued signal
  // whose default action ends a process (all but the ignored and the job-control ones).
  const boundarySignal = (): number => {
    for (let i = 0; i < inbox.length; i++) {
      const signo = comesTo(inbox[i]!)
      if (signo === 0 || SIGNALS_NOT_ENDING.has(signo)) continue
      inbox.splice(i, 1)
      return signo
    }
    return 0
  }

  /** The call that the process is in stops it: it makes the call again when it goes on. */
  const stop = (): number => {
    me.stopped = true
    return CALL_STOPS
  }
  /** Neither a signal nor the answer to a request, for which a process waits as such. */
  const isEvent = (d: ProcInboxDelivery): boolean => d.kind !== 'signal' && d.kind !== 'http'
  /** The process waits for something `outside` the job, or for one of `ends`. One that asks for its signals itself hears of them first. */
  const waitFor = (outside: OutsideWait, ends: readonly PipeEnd[] = []): number => {
    if (me.asksSignals && signalled()) return 6
    schedule.waitFor(me.pid, ends, outside)
    return stop()
  }

  // `/pkg` exists when the run mounts packages. It is outside the drive: `vfsAllow` never narrows it.
  const pkgMounted = init.packages.names().length > 0
  const pkgSub = (path: string): string | null => !pkgMounted ? null
    : path === '/pkg' ? '/' : path.startsWith('/pkg/') ? path.slice(4) : null
  /** `path` where the packages are what a program sees (`PackageMounts.at`): `/pkg`, `/bin` and `/usr`. The last two are there without packages too, as in a one-shot run. */
  const packaged = (path: string): string | null => inPackages(path) && (pkgMounted || !/^\/pkg(?:\/|$)/u.test(path)) ? path : null

  // `/tmp`, the process's own: outside the drive (`vfsAllow` never narrows it), written through on
  // every write, and what a store takes for it held to `tmpCap`.
  const tmp = init.tmp
  const tmpStored = (sub: string): number => tmp.files.get(sub)?.stored ?? 0
  let tmpBytes = [...tmp.files.values()].reduce((n, file) => n + file.stored, 0)
  const tmpSub = (path: string): string | null => path === '/tmp' ? '/' : path.startsWith('/tmp/') ? path.slice(4) : PRIVATE_ROOT.test(path) ? path : null
  const tmpStat = (sub: string): VfsEntry | null => {
    if (sub === '/') return { kind: 'dir', path: '/', ino: TMP_ROOT_INO }
    const dir = tmp.dirs.get(sub)
    if (dir !== undefined) return { kind: 'dir', path: sub, ino: dir.ino, mode: dir.mode, mtimeNs: String(dir.mtimeNs) }
    const link = tmp.symlinks.get(sub)
    if (link !== undefined) return { kind: 'symlink', path: sub, target: link.target, ino: link.ino, mtimeNs: String(link.mtimeNs) }
    const file = tmp.files.get(sub)
    return file === undefined ? null : { kind: 'file', path: sub, size: file.file.byteLength, ino: file.ino, ...(file.mode === null ? {} : { mode: file.mode }), mtimeNs: String(file.mtimeNs) }
  }
  /** Make `file` the one at `sub`, changed now. */
  const tmpPut = (sub: string, file: PagedFile): void => {
    const stored = file.stored(), { ino, mode } = tmp.files.get(sub) ?? { ino: tmp.nextIno++, mode: null }
    tmpBytes += stored - tmpStored(sub)
    tmp.files.set(sub, { file, stored, ino, mode, mtimeNs: nextTime() })
  }
  /** Whether a new entry at `sub` has a directory to go in: 0, ENOENT or ENOTDIR. */
  const tmpPlace = (sub: string): number => {
    const parent = tmpStat(tmpParent(sub))
    return parent === null ? 44 : parent.kind !== 'dir' ? 54 : 0
  }
  /** Whether the directory at `sub` holds anything. */
  const tmpHasChildren = (sub: string): boolean => {
    const prefix = sub === '/' ? '/' : sub + '/'
    return [...tmp.dirs.keys(), ...tmp.files.keys(), ...tmp.symlinks.keys()].some(path => path.startsWith(prefix))
  }
  /** Take away the file or link at `sub`, which is `full`. */
  const tmpRemove = (sub: string, full: string): void => {
    tmpBytes -= tmpStored(sub)
    tmp.files.delete(sub)
    tmp.symlinks.delete(sub)
    detachFds(full)
  }
  /**
   * POSIX rename within `/tmp`: a file or link replaces one, a directory (its whole subtree, inodes and
   * all) an empty directory. The `/tmp` root never moves.
   */
  const tmpRename = (from: string, to: string, fromFull: string, toFull: string): number => {
    if (from === '/' || to === '/') return 2
    if (from.slice(0, from.indexOf('/')) !== to.slice(0, to.indexOf('/'))) return ERRNO_XDEV
    const src = tmpStat(from)
    if (src === null) return 44
    const placed = tmpPlace(to)
    if (placed !== 0) return placed
    if (from === to) return 0
    if (src.kind === 'dir' && to.startsWith(from + '/')) return 28
    const dst = tmpStat(to)
    if (src.kind !== 'dir') {
      if (dst?.kind === 'dir') return 31
      const file = tmp.files.get(from), link = tmp.symlinks.get(from)
      if (dst !== null) tmpRemove(to, toFull)
      tmp.files.delete(from)
      tmp.symlinks.delete(from)
      if (file !== undefined) tmp.files.set(to, file)
      if (link !== undefined) tmp.symlinks.set(to, link)
    } else {
      if (dst !== null && dst.kind !== 'dir') return 54
      if (dst !== null && tmpHasChildren(to)) return ERRNO_NOTEMPTY
      if (tmp.dirs.delete(to)) detachDirectory(toFull)
      const moved = (path: string) => path === from || path.startsWith(from + '/')
      for (const map of [tmp.dirs, tmp.files, tmp.symlinks] as Map<string, unknown>[]) {
        for (const [path, value] of [...map].filter(([path]) => moved(path))) {
          map.delete(path)
          map.set(to + path.slice(from.length), value)
        }
      }
    }
    moveFds(fromFull, toFull)
    return 0
  }

  // Until the program has its own counter the step only restores what the process had: that is free
  const restoring: WebAssembly.Global = new WebAssembly.Global({ value: 'i64', mutable: true }, 0n)
  /** What the turns before this one used of the step's fuel. */
  let spent = 0n
  const pay = (units: number): void => {
    me.fuel.value = (me.fuel.value as bigint) - BigInt(units)
    if ((me.fuel.value as bigint) < 0n) throw new Error('WASM_CONTINUATION_FUEL_EXHAUSTED')
  }
  // What a host call costs in a one-shot run
  const chargeCall = (bytes = 0, items = 0): void => { pay(HOST_CALL_FUEL + (bytes > 0 ? hostBytesFuel(bytes) : 0) + listFuel(items)) }
  /** What the process used in this turn. */
  const turnFuel = (): bigint => {
    const left = me.fuel.value as bigint
    return me.turnStart - (left < 0n ? 0n : left)
  }
  const stepFuel = (): bigint => spent + turnFuel()

  // Topic reads, as in a one-shot run. An answer this step has not fetched yet runs the attempt
  // again once it has, so a call completes within its step and its answer is in the step's reads.
  const logSeen = new Set<string>()
  const admittedCas = new Set<string>()
  /** What a program's own calls named or made, in any step. */
  const admitted = new AdmittedContent(init.state.admitted ?? [], hash => cas.getSyncView(hash, partition === 'public' ? 'public' : 'any') ?? pageStore.onMissingCas(hash))
  const isAdmitted = (hash: string): boolean => admittedCas.has(hash) || admitted.has(hash)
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
    charge: bytes => { if (me.fuel !== restoring) chargeCall(bytes) },
    // Like its pending writes: a fork without the right to the topic does not take them over
    ...(init.state.src !== undefined && init.topicWrites.includes(init.state.src.base.topic) ? { work: init.state.src, forked: init.forked, forks: init.forks } : {}),
    get timeMs() { return init.timeMs }, // looked at only for a program that asks: see `observed`
    queriesLog: true,
    askTopic,
    canWrite: topic => init.topicWrites.includes(topic),
    // `/src` lands later, at once, as the writes of the job's starter
    ownsSource: () => accountOf(me) === init.owner,
    stageWrites,
    isAdmittedCas: isAdmitted,
    ...(init.chronologFsHints?.sourceTopic !== undefined ? { sourceTopic: init.chronologFsHints.sourceTopic } : {}),
    ...(init.chronologFsHints?.dbTopic !== undefined ? { dbTopic: init.chronologFsHints.dbTopic } : {}),
    ...(init.chronologFsHints?.wwwRoot !== undefined ? { wwwRoot: init.chronologFsHints.wwwRoot } : {}),
    ...(typeof init.state.env.CHRONOLOG_OS_TOPIC === 'string' ? { osTopic: init.state.env.CHRONOLOG_OS_TOPIC } : {}),
  }) : null

  const builtin = (kind: 'stdin' | 'stdout' | 'stderr' | 'preopen', writable: boolean): QuantumFd =>
    ({ kind, path: kind === 'preopen' ? '/' : `/dev/${kind}`, data: new Uint8Array(0), offset: 0, writable, append: kind === 'stdout' || kind === 'stderr', dirty: false })
  /** The open descriptions of the checkpoint, by its numbers for them. Processes that have one in common share its position. */
  const open = new Map<number, QuantumFd>(init.state.ext !== undefined ? [] : [[0, { ...builtin('stdin', false), nonblock: init.state.stdinNonblock === true }], [1, builtin('stdout', true)], [2, builtin('stderr', true)], [3, builtin('preopen', true)]])
  /** The contents of the checkpoint's open files that nothing compared with their paths or changed since. */
  const fromBefore = new WeakSet<PagedFile>()
  if (init.state.openFds !== undefined) {
    for (const saved of init.state.openFds) {
      const pkg = saved.builtin ? null : packaged(saved.path)
      const inChronolog = !saved.builtin && chronologFs !== null && ChronologFs.split(saved.path) !== null
      // A package or Chronolog virtual file is reopened from content, which the checkpoint does not copy.
      const pkgNode = pkg === null || saved.directory ? null : init.packages.at(pkg)
      const cfsNode = inChronolog && !saved.directory && saved.content === undefined ? chronologFs.stat(saved.path) : null
      if (saved.builtin || pkg !== null || inChronolog || tmpSub(saved.path) !== null || isProc(saved.path) || allowed(saved.path)) {
        const place = saved.content !== undefined || saved.contentOf !== undefined || saved.builtin || saved.directory || saved.place !== undefined ? undefined
          : pkgNode?.kind === 'file' ? pkgNode.reader : cfsNode?.kind === 'file' ? chronologFileContent(cfsNode) : undefined
        const content = saved.contentOf !== undefined ? open.get(saved.contentOf)?.content
          : saved.content !== undefined ? keptFile(saved.content, pageStore) : place && PagedFile.over(place, pageStore)
        if (content !== undefined && !saved.dirty && tmpSub(saved.path) === null) fromBefore.add(content)
        if (content === undefined && !saved.builtin && !saved.directory && saved.place === undefined) continue
        // What its process had yet to send when it was forked, that process sends
        const unsent = !(init.forked && saved.control !== undefined)
        if (!unsent) content?.truncate(0)
        open.set(saved.fd, {
          kind: saved.builtin ?? (saved.directory ? 'dir' : saved.place !== undefined ? 'place' : 'file'),
          ...(saved.place === undefined ? {} : { of: saved.place }),
          path: saved.path,
          ...(saved.name === undefined ? {} : { name: saved.name }),
          ...(saved.readOnly && { readOnly: true }),
          data: base64ToBytes(saved.answerBase64 ?? ''),
          ...(content !== undefined ? { content } : {}),
          ...(place !== undefined ? { inPlace: true } : {}),
          ...(saved.control !== undefined ? { control: saved.control } : {}),
          offset: unsent ? saved.offset : 0,
          writable: saved.writable,
          ...(saved.writeOnly && { writeOnly: true }),
          append: saved.append,
          ...(saved.nonblock && { nonblock: true }),
          dirty: saved.dirty,
          ...(saved.detached ? { detached: true } : {}),
          ...(saved.requestBase64 !== undefined ? { request: base64ToBytes(saved.requestBase64) } : {}),
          ...(saved.http !== undefined ? { http: saved.http } : {}),
        })
      }
    }
  }
  // The size is the terminal's (TIOCGWINSZ via tty_get, or tty_size) and changes on resize; a
  // COLUMNS/LINES pair fixed at startup would override it in curses.
  const ttyEnv: Record<string, string> = tty !== undefined ? { TERM: 'xterm-256color', COLORTERM: 'truecolor' } : {}
  // HOME is the process's own /tmp unless its environment names one: a program that keeps files
  // under ~ (IPython's profile, pip's cache) finds a writable home that never reaches the drive.
  const environment = (env: Readonly<Record<string, string>>) => Object.entries({ HOME: '/tmp', ...ttyEnv, ...env })
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
  const launched = (launch: ProcessLaunch): Pick<HostProcess, 'launch' | 'argBytes' | 'envBytes'> =>
    ({ launch, argBytes: launch.args.map(a => utf8(a)), envBytes: environment(launch.env).map(e => utf8(e)) })

  const writeOut = (bytes: Uint8Array, outPtr: number, outCap: number): number => {
    me.keepResult = false
    me.lastOut = bytes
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
    for (const paths of [overlay, overlayDirs, symlinks, linked, linkedDirs]) for (const path of paths.keys()) if (path.startsWith(sub + '/')) own.add(path)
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
    for (const path of [...overlay.keys(), ...overlayDirs, ...symlinks.keys(), ...linked.keys(), ...linkedDirs]) {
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
  /** The paths changed besides `quantumWritten`, `quantumDeleted`, `quantumDirs` and `quantumSymlinks`: by the sealed commands, one of which may name many files, and by links. */
  let otherPaths = 0
  const changedPaths = (): number => otherPaths + quantumWritten.size + quantumDeleted.size + quantumDirs.size + quantumSymlinks.size + quantumModes.size + quantumTimes.size
  const atPhaseStart = (sub: string): boolean => !sealedGone.has(sub) && (sealedPresent.has(sub) || (treeRoot === null
    ? Object.hasOwn(init.state.overlayFiles, sub) || (init.state.overlayDirs ?? []).includes(sub) || Object.hasOwn(init.state.symlinks ?? {}, sub) : lookup(sub) !== null))
  /** Every path of the drive that the step has changed, as it is called now. */
  const changedNames = new Set<string>()
  /**
   * The directory of the drive that was listed last, until the drive changes: a program reads a large one in many calls, and each
   * would look up every entry again.
   */
  let listed: { readonly sub: string; readonly entries: readonly (readonly [string, VfsEntry])[] } | undefined
  /** Call after a change to the drive: a step that has enough of them stops at the program's next stop. */
  const pathChanged = (sub: string): void => {
    listed = undefined
    changedNames.add(sub)
    if (changedEnough || changedPaths() < init.pathLimit) return
    changedEnough = true
    stopNext()
  }
  /** Take the file or link at `sub` off the drive: a `delete` is staged when it was there as the phase began. */
  const driveRemoveFile = (sub: string): void => {
    mayWrite()
    const link = plainStat(sub)?.kind === 'symlink'
    overlay.delete(sub)
    symlinks.delete(sub)
    quantumSymlinks.delete(sub)
    linked.delete(sub)
    deleted.add(sub)
    inodes.delete(sub)
    forget(sub)
    quantumWritten.delete(sub)
    if (atPhaseStart(sub)) {
      quantumDeleted.add(sub)
      if (link) removedDirs.add(sub)
    }
    flushedPaths.delete(sub)
    pathChanged(sub)
  }
  /** Files named as libraries that were staged by reference: one written inline, or in pages (over 16 MiB), is built when it is loaded. */
  const libraries = new Set<string>()
  /** The commands for what the step did in its current phase; `blobs` receives the files by reference. */
  const phaseCommands = (blobs: StagedContent[], inlineBytes?: number): DriveCommand[] => {
    const cmds: DriveCommand[] = []
    // Each link's files that are still its own (not deleted, linked again or written since).
    const lists = links.map(() => [] as DriveTreeFile[])
    for (const [p, link] of linked) {
      if (link.group >= phaseLinks && !quantumWritten.has(p)) lists[link.group]!.push(driveTreeFile(p.slice(links[link.group]!.length + 1), link.ref, link.size, undefined, undefined, inodes.get(p)))
    }
    const linkTrees = lists.flatMap((files, group) => files.length > 0 ? [{ path: links[group]!, files }] : [])
    const scopes = init.vfsAllow?.map(stripMnt).filter((r): r is string => r !== null)
    const written = [...quantumWritten.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([p, bytes]) => [p, bytes, modes.get(p) ?? newMode(bytes), quantumTimes.has(p) ? times.get(p) : undefined] as const)
    const { trees, writes } = stageDriveFiles(written, scopes, blobs, inlineBytes, inodes)
    for (const { files } of [...linkTrees, ...trees]) for (const [p, ref] of files) if (LIBRARY_RE.test(p)) libraries.add(ref)
    for (const { arguments: { path, casRef: ref } } of writes) if (typeof ref === 'string' && typeof path === 'string' && LIBRARY_RE.test(path)) libraries.add(ref)
    // Deepest first, as a one-shot run stages them: a removed directory's files go before it
    for (const p of [...quantumDeleted].sort((a, b) => b.length - a.length || (a < b ? -1 : 1))) {
      cmds.push({ command: 'delete', arguments: { path: p } })
    }
    // A writeTree makes the directories above its files: a mkdir of one of them is not staged, but where the program has seen its inode.
    const made = driveTreeDirs([...linkTrees, ...trees])
    for (const p of [...quantumDirs, ...[...linkedDirs].filter(p => inodes.has(p) && !sealedPresent.has(p))].sort()) {
      const mode = modes.get(p), ino = inodes.get(p)
      if (mode !== undefined || ino !== undefined || !made.has(p)) cmds.push({ command: 'mkdir', arguments: { path: p, ...(mode === undefined ? {} : { mode }), ...(ino === undefined ? {} : { ino }) } })
    }
    for (const p of [...quantumSymlinks].sort()) cmds.push({ command: 'symlink', arguments: { path: p, target: symlinks.get(p)!, ...(inodes.has(p) ? { ino: inodes.get(p)! } : {}) } })
    pushAll(cmds, driveTreeCommands([...linkTrees, ...trees], blobs))
    pushAll(cmds, writes)
    for (const p of [...quantumModes].sort()) if (!quantumWritten.has(p) && !quantumDirs.has(p)) cmds.push({ command: 'chmod', arguments: { path: p, mode: modes.get(p)! } })
    const timed = treeTimed(trees)
    pushAll(cmds, timeCommands(new Map([...quantumTimes].filter(p => !timed.has(p)).map(p => [p, times.get(p)!])), scopes, blobs))
    return inlineBytes === 0 ? listedDeletes(outermostDeletes(cmds), scopes, blobs) : cmds
  }
  /** Whether `commands` take less room with everything by reference: files inline, or many deletes. */
  const holdsInline = (commands: readonly DriveCommand[]): boolean =>
    commands.some(c => c.arguments.base64 !== undefined) || commands.filter(c => c.command === 'delete').length > DRIVE_INLINE_WRITE_FILES
  /** Stage the phase's commands, and begin the next phase on the drive they leave. */
  const seal = (): void => {
    // The program may still ask for the inode of any of them
    for (const p of quantumWritten.keys()) inodeOf(p, 'file')
    for (const [p, link] of linked) if (link.group >= phaseLinks) inodeOf(p, 'file')
    for (const p of quantumSymlinks) inodeOf(p, 'symlink')
    for (const p of [...quantumDirs, ...linkedDirs]) if (!sealedPresent.has(p)) inodeOf(p, 'dir')
    const blobs: StagedContent[] = [], commands = phaseCommands(blobs)
    pushAll(sealed, commands)
    pushAll(sealedBlobs, blobs)
    const inline = holdsInline(commands)
    pushAll(sealedByReference, inline ? phaseCommands(sealedByReferenceBlobs, 0) : commands)
    if (!inline) pushAll(sealedByReferenceBlobs, blobs)
    for (const p of quantumDeleted) { sealedGone.add(p); sealedPresent.delete(p) }
    const phaseLinked = [...linked].filter(([p, link]) => link.group >= phaseLinks && !quantumWritten.has(p)).map(([p]) => p)
    for (const p of [...quantumDirs, ...quantumSymlinks, ...linkedDirs, ...phaseLinked, ...quantumWritten.keys()]) { sealedPresent.add(p); sealedGone.delete(p) }
    otherPaths = changedPaths()
    quantumWritten.clear()
    quantumDeleted.clear()
    removedDirs.clear()
    quantumDirs.clear()
    quantumSymlinks.clear()
    quantumModes.clear()
    quantumTimes.clear()
    phaseLinks = links.length
  }
  const liveFds = (): Set<QuantumFd> => {
    const all = new Set<QuantumFd>()
    for (const { ext } of processes.values()) for (const fd of [...ext.table.files.values(), ...ext.mappedFiles()]) all.add(fd)
    for (const fd of net.passingFiles<QuantumFd>()) all.add(fd)
    return all
  }
  /**
   * The content of the file at `full` as those who have it open share it. A checkpoint has what was open then, and
   * another file may have come to that path since: it is not theirs unless its content, `now`, is the same.
   */
  const openContent = (full: string, now?: () => PagedFile): PagedFile | undefined => {
    for (const { path, kind, detached, control, content } of liveFds()) {
      if (path !== full || kind !== 'file' || detached || control !== undefined || content === undefined) continue
      if (now !== undefined && fromBefore.has(content) && !content.equals(now())) continue
      fromBefore.delete(content)
      return content
    }
    return undefined
  }
  /** An open descriptor of a file removed or replaced keeps the bytes it has, apart from the tree. */
  const detachFds = (full: string): void => {
    detachDirectory(full)
    for (const fd of liveFds()) if (fd.path === full) fd.detached = true
    net.removed(full)
  }
  /** The same for a directory. */
  const detachDirectory = (full: string): void => {
    for (const fd of liveFds()) if (fd.path === full && isDirectory(fd)) fd.detached = true
    for (const { ext: { table: { cwd } } } of processes.values()) if (cwd.path === full) cwd.detached = true
  }
  /** Descriptors open at `from` or below it follow it to `to`. */
  const moveFds = (from: string, to: string): void => {
    net.moved(from, to)
    const directories = new Set([...processes.values()].map(({ ext }) => ext.table.cwd).filter(cwd => cwd.detached !== true))
    for (const fd of [...liveFds(), ...directories]) {
      if (fd.path === from) fd.path = to
      else if (fd.path.startsWith(from + '/')) fd.path = to + fd.path.slice(from.length)
    }
  }

  /** As in a one-shot run: a file without its owner's write bit is opened to read, but by a job of `UID=0`. */
  const keptFromWriting = (entry: VfsEntry | null): boolean =>
    entry?.kind === 'file' && entry.mode !== undefined && (entry.mode & 0o200) === 0 && init.state.env.UID !== '0'
  /** What is at the place `full`: undefined where the step may not look. */
  const kindOf = (full: string): FileKind | null | undefined => {
    if (ROOT_DIRS.has(full)) return 'dir'
    if (isProc(full)) return procFs.stat(full)?.kind ?? null
    if (deviceInode(full) !== undefined) return 'device'
    const pkg = packaged(full), inTmp = tmpSub(full)
    if (pkg !== null) return init.packages.at(pkg)?.kind ?? null
    if (inTmp !== null) return tmpStat(inTmp)?.kind ?? null
    if (chronologFs !== null && ChronologFs.split(full) !== null) return chronologFs.stat(full)?.kind ?? null
    const sub = stripMnt(full)
    return sub === null ? null : allowed(full) ? stat(sub)?.kind ?? null : undefined
  }
  /**
   * The place of `name` for the process, whose view may have it elsewhere, and for a call that does `what` there: or the errno. What it sees read-only it can't
   * change by that name, and where something is mounted it can take nothing away. Paths and links are followed by name, and everything after that goes by place.
   */
  const placeOf = (name: string | number, what: 'see' | 'change' | 'make' | 'remove' | 'replace' = 'see'): string | number => {
    const { view } = me
    if (view === undefined || typeof name === 'number') return name
    const at = view.at(name)
    if (typeof at === 'number') return at
    if ((what === 'remove' || what === 'replace') && view.holds(name)) return 10 // EBUSY
    if (what === 'see' || !at.readOnly) return at.path
    const kind = kindOf(at.path)
    if (kind === null) return (what === 'make' || what === 'replace') && kindAt(parentOf(name)) !== null ? 69 : 44
    return kind === undefined ? ERRNO_NOTCAPABLE : what === 'make' ? 20 : 69
  }
  const parentOf = (path: string): string => path.slice(0, path.lastIndexOf('/')) || '/'
  /** What is at `name`, to resolve a path: what the step may not look at is taken as named. */
  const kindAt = (name: string): string | null | undefined => {
    const place = placeOf(name)
    return typeof place === 'number' ? undefined : kindOf(place)
  }
  /** The name by which the process sees an open directory, and its place; undefined where it does not see it. Looking for another than it was opened by goes through the whole view, and is paid by that. */
  const nameOf = (entry: { readonly path: string; readonly name?: string; readonly kind?: string; readonly detached?: boolean }): string | undefined => {
    const { view } = me
    if (entry.detached === true) return undefined
    if (view === undefined) return entry.path
    if (entry.kind === 'preopen') return '/'
    const name = entry.name ?? entry.path, at = view.at(name)
    if (typeof at === 'object' && at.path === entry.path) return name
    pay(listFuel(view.rows()))
    return view.nameOf(entry.path, name)
  }
  /** The place that the mount at `name` lies on: that of the directory it is in, and its last part. Null: nothing can be there. */
  const mountPoint = (view: FileView, name: string): string | null => {
    const above = view.at(parentOf(name))
    return typeof above === 'number' ? null : name === '/' ? above.path : `${above.path === '/' ? '' : above.path}${name.slice(name.lastIndexOf('/'))}`
  }
  /** The errno of mounting at `name` in `view`: as on Linux something has to be there. To look for it is a read of its place like any other. */
  const mountsAt = (view: FileView, name: string): number => {
    const point = mountPoint(view, name)
    return point === null || kindOf(point) === null ? 44 : 0
  }
  const directoryOf = (entry: QuantumFd): string => entry.kind === 'preopen' ? placeOf('/') as string : entry.path
  /** `name` with its place and what is there. */
  const foundAt = (name: string | number): { readonly path: string; readonly kind: FileKind | null; readonly name?: string } | number => {
    const path = placeOf(name)
    if (typeof path === 'number') return path
    const kind = kindOf(path)
    return kind === undefined ? ERRNO_NOTCAPABLE : { path, kind, ...(path === name ? {} : { name: name as string }) }
  }
  /** Where the symbolic link `name` leads, which is one. */
  const targetOf = (name: string): string => {
    const full = placeOf(name) as string, inTmp = tmpSub(full)
    if (isProc(full)) return procFs.stat(full)?.target ?? ''
    return (inTmp !== null ? tmpStat(inTmp) : stat(stripMnt(full)!))?.target ?? ''
  }
  /**
   * Where `path` leads through symbolic links, the last name's own only with `follow`. An entry that is there has no
   * link above it, so only a missing one has its folders looked at. A number is the errno: a link that leads in a circle, or a file where a directory should be.
   */
  const followed = (path: string, follow: boolean): string | number => {
    let at = path
    for (let links = 0; links <= MAX_LINKS; links++) {
      let link = at, kind = kindAt(link)
      if (kind !== null && (kind !== 'symlink' || !follow)) return at
      while (kind === null && link !== '/') {
        link = link.slice(0, link.lastIndexOf('/')) || '/'
        kind = kindAt(link)
      }
      if (kind !== 'symlink') return kind === null || kind === undefined || kind === 'dir' ? at : 54
      const target = targetOf(link), next = normVfsPath(`${target.startsWith('/') ? '' : link.slice(0, link.lastIndexOf('/'))}/${target}${at.slice(link.length)}`)
      if (next === null) return 44
      at = next
    }
    return 32
  }
  const resolvePath = (path: string, follow: boolean): string | number => {
    // What is above a link is above where it leads
    const left = leaveDirectories(path, before => {
      const at = resolvePath(before, true)
      if (typeof at === 'number') return at
      const kind = kindAt(at)
      return kind === null ? 44 : kind === undefined || kind === 'dir' ? at : 54
    })
    if (typeof left === 'number') return left
    const full = normVfsPath(left)
    return full === null ? unnameable(left) : followed(full, follow)
  }
  /**
   * The name of the path in a call, or the errno, as in a one-shot run: `follow` says whether of a symbolic link it is where that leads.
   * A path written as a directory's (`new/`) names no file, and `slashed` answers in place of that; it is the entry itself with 'entry'.
   */
  const resolveName = (dirFd: number, ptr: number, len: number, follow: boolean, slashed: 'lookup' | 'entry' | ((full: string) => string | number) = 'lookup', paid = false): string | number => {
    const { files, cwd } = me.ext.table, base = isRoot(files, dirFd) ? { path: '/', kind: 'preopen' } : baseDirectory(files, dirFd, cwd)
    if (base === undefined) return 28
    if (!paid) chargeCall(len >>> 0)
    return resolveFrom(base, readStr(ptr, len), follow, slashed)
  }
  /** The same for the path `rel` from `base`. */
  const resolveFrom = (base: Parameters<typeof nameOf>[0], rel: string, follow = true, slashed: Parameters<typeof resolveName>[4] = 'lookup'): string | number => {
    if (rel === '') return 44
    const slash = namesDirectory(rel), from = rel.startsWith('/') ? '/' : nameOf(base)
    if (from === undefined) return 44
    const full = resolvePath(rel.startsWith('/') ? rel : (from === '/' ? `/${rel}` : `${from}/${rel}`), follow || slash && slashed === 'lookup')
    if (typeof full === 'number' || !slash) return full
    if (typeof slashed === 'function') return slashed(full)
    const kind = kindAt(full)
    return kind === null || kind === undefined || kind === 'dir' ? full : 54
  }
  /** Its place. */
  const resolveRel = (...path: Parameters<typeof resolveName>): string | number => placeOf(resolveName(...path))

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
    const rc = me.ext.shared.written(file, offset, length, () => { change(file) })
    if (rc !== 0) return rc
    entry.dirty = true
    fromBefore.delete(file)
    for (const fd of liveFds()) if (fd.content === file) delete fd.inPlace
    if (entry.detached) return 0
    const sub = stripMnt(entry.path)
    if (inTmp !== null) tmpPut(inTmp, file)
    else if (sub !== null) {
      written(sub, file)
    } else if (whole) return chronologFs!.writeFile(entry.path, file.bytes())
    return 0
  }
  /** Make a symbolic link at `sub` on the drive, where nothing is. */
  const putSymlink = (sub: string, target: string): void => {
    mayWrite()
    symlinks.set(sub, target)
    quantumSymlinks.add(sub)
    times.set(sub, String(nextTime()))
    deleted.delete(sub)
    pathChanged(sub)
  }
  /** `file` is the one at `sub` on the drive, changed now. It is staged when it is flushed. */
  const written = (sub: string, file: PagedFile): void => {
    mayWrite()
    listed = undefined
    if (!overlay.has(sub)) {
      // Written whole, it keeps its mode
      const mode = plainStat(sub)?.mode
      if (mode !== undefined && !modes.has(sub)) modes.set(sub, mode)
    }
    overlay.set(sub, file)
    flushedPaths.delete(sub)
    times.set(sub, String(nextTime()))
    quantumTimes.delete(sub)
  }
  /** The mode, or the modification time (now without one), of what is at `full`: 0 or the errno. */
  const setMode = (full: string, bits: number, type?: number): number => {
    if (bits > 0o777) return 28
    const inTmp = tmpSub(full), sub = stripMnt(full)
    const mode = bits | (type ?? (isFifo(inTmp !== null ? tmpStat(inTmp) : sub !== null && allowed(full) ? stat(sub) : null) ? MODE_FIFO : 0))
    if (inTmp !== null && inTmp !== '/') {
      const kept = tmp.files.get(inTmp), dir = tmp.dirs.get(inTmp)
      if (kept !== undefined) tmp.files.set(inTmp, { ...kept, mode })
      else if (dir !== undefined) tmp.dirs.set(inTmp, { ...dir, mode })
      else return 44
      return 0
    }
    if (sub === null || sub === '/') return kindOf(full) === null ? 44 : 69
    if (!allowed(full)) return ERRNO_NOTCAPABLE
    const entry = stat(sub)
    if (entry === null) return 44
    if ((entry.mode ?? (entry.kind === 'dir' ? DIR_MODE : FILE_MODE)) === mode) return 0
    modes.set(sub, mode)
    // A file that is not on the drive yet goes there with it
    if (!overlay.has(sub) || quantumWritten.has(sub) || flushedPaths.has(sub)) quantumModes.add(sub)
    pathChanged(sub)
    return 0
  }
  /** Whether nothing may be changed by this descriptor: that is decided where it was opened. The root is there from the start. */
  const isReadOnly = (entry: QuantumFd): boolean => {
    if (entry.kind !== 'preopen') return entry.readOnly === true
    const root = me.view?.at('/')
    return typeof root === 'object' && root.readOnly
  }
  const setTime = (full: string, time: bigint, flags: number): number => {
    if ((flags & ~15) || (flags & 3) === 3 || (flags & 12) === 12) return 28
    if ((flags & 12) === 0) return kindOf(full) === null ? 44 : 0
    const inTmp = tmpSub(full), sub = stripMnt(full)
    const mtimeNs = flags & 4 ? time : nextTime()
    if (mtimeNs < 0n) return 28
    if (inTmp !== null && inTmp !== '/') {
      const kept = tmp.files.get(inTmp), dir = tmp.dirs.get(inTmp), link = tmp.symlinks.get(inTmp)
      if (kept !== undefined) tmp.files.set(inTmp, { ...kept, mtimeNs })
      else if (dir !== undefined) tmp.dirs.set(inTmp, { ...dir, mtimeNs })
      else if (link !== undefined) tmp.symlinks.set(inTmp, { ...link, mtimeNs })
      else return 44
      return 0
    }
    if (sub === null || sub === '/') return kindOf(full) === null ? 44 : 69
    if (!allowed(full)) return ERRNO_NOTCAPABLE
    if (stat(sub) === null) return 44
    mayWrite()
    // It is told of a file on the drive: what was written of it goes there first
    for (const fd of liveFds()) if (fd.path === full && fd.dirty) flush(fd)
    times.set(sub, String(mtimeNs))
    quantumTimes.add(sub)
    pathChanged(sub)
    return 0
  }
  /** A FIFO at `full`, where nothing is: 0 or the errno. */
  const makeFifo = (full: string, mode: number): number => {
    const inTmp = tmpSub(full), sub = stripMnt(full)
    if (mode > 0o777) return 28
    if (inTmp !== null) {
      if (tmpStat(inTmp) !== null) return 20
      const placed = tmpPlace(inTmp)
      if (placed !== 0) return placed
      tmpPut(inTmp, emptyFile())
      return setMode(full, mode, MODE_FIFO)
    }
    if (ChronologFs.split(full) !== null) return chronologFs?.stat(full) == null ? 63 : 20
    if (sub === null) return kindOf(full) === null ? 69 : 20
    if (!allowed(full)) return ERRNO_NOTCAPABLE
    if (stat(sub) !== null) return 20
    const parent = sub.slice(0, sub.lastIndexOf('/')) || '/'
    if (allowed(mountPath(parent))) {
      const kind = stat(parent)?.kind
      if (kind !== 'dir') return kind === undefined ? 44 : 54
    }
    const content = emptyFile()
    written(sub, content)
    deleted.delete(sub)
    flush({ kind: 'file', path: full, data: new Uint8Array(0), content, offset: 0, writable: true, append: false, dirty: true })
    return setMode(full, mode, MODE_FIFO)
  }
  /** `path_open` of the FIFO at `full`. */
  const openFifo = (full: string, rights: bigint, fdflags: number, outFdPtr: number, readOnly: boolean): number => {
    const fd = me.ext.table.free()
    if (fd < 0) return 33
    const rc = me.ext.openFifo(full, fd, opensToRead(rights), opensToWrite(rights), (fdflags & 4) !== 0, readOnly)
    if (rc !== 0) return rc
    dv().setUint32(outFdPtr >>> 0, fd, true)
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
    mayWrite()
    const file = entry.content!.snapshot()
    overlay.set(sub, file)
    quantumWritten.set(sub, file)
    if (readFiles.has(sub) && times.has(sub)) quantumTimes.add(sub)
    if (!removedDirs.has(sub)) quantumDeleted.delete(sub)
    if (treeRoot === null) flushedPaths.add(sub)
    entry.dirty = false
    pathChanged(sub)
    return 0
  }
  const syncFd = (fd: number): number => {
    const entry = me.ext.table.files.get(fd)
    if (entry === undefined) return 8
    // The file is what goes out, whichever descriptor wrote to it
    if (entry.content !== undefined && !entry.detached) for (const other of liveFds()) if (other !== entry && other.content === entry.content && other.dirty) flush(other)
    return flush(entry)
  }

  // cposix/v1 clocks, as in a one-shot run: CLOCK_REALTIME (0) is the operation's time. The CPU
  // clocks (2, 3) count the work the process has done (`PROCESS_WORK_PER_SECOND`), across all its
  // steps. CLOCK_MONOTONIC (1) adds what its job has used to the operation time: a busy loop sees it advance with
  // the work it does, a wait sees it advance by the time between the operations that resume it,
  // and a fork continues from its parent's checkpoint. Each value is a function of the operation,
  // the checkpoint and the fuel used so far, so a replay reads the same.
  const cpuNs = (): bigint => workNs(me.usedBefore + turnFuel())
  const clockNs = (id: number): bigint => {
    if (id === 0) return realtimeNs()
    if (id !== 1) return cpuNs()
    return BigInt(init.elapsedMs) * 1_000_000n + workNs(init.fuel.used + stepFuel())
  }
  function makeExt(table: ExtDescriptors<QuantumFd>): WasiExt<QuantumFd> {
    table.schedule = schedule
    return new WasiExt(table, {
      find: (dirFd, ptr, len, follow) => foundAt(resolveName(dirFd, ptr, len, follow)),
      findFrom: (base, path) => foundAt(resolveFrom(base, path)),
      place: ({ path, kind, name }) => ({ kind: 'place', of: kind!, path, ...(name === undefined ? {} : { name }), data: new Uint8Array(0), offset: 0, writable: false, append: false, dirty: false }),
      nameOf: directory => nameOf(directory) ?? null,
      memory: u8, dataView: dv, charge: chargeCall, flush, nextSignal, exchanges: {
        file: emptyFile, room: init.tmpCap,
        account: () => { const account = accountOf(me); return account === init.owner ? undefined : account },
      },
      terminal: file => tty !== undefined && isStdio(file) ? outside : undefined,
      stream(file) {
        if (!isStdio(file)) return undefined
        if (file.kind !== 'stdin') return { write: true, filled: false, ended: false, waits: false }
        if (tty === undefined) return { write: false, filled: stdinBuf.byteLength > stdinOff, ended: stdinBuf.byteLength === stdinOff, waits: false }
        const { count, eof } = outside.readable()
        return { write: false, filled: count > 0 || eof, ended: false, waits: tty.blockingStdin !== false }
      },
      write(file, offset, bytes) {
        if (tmpSub(file.path) === null && !allowed(file.path)) return ERRNO_NOTCAPABLE
        const rc = changeFile(file, Math.max(fdSize(file), offset + bytes.length), offset, bytes.length, bytes.length, content => { content.write(offset, bytes) })
        if (rc !== 0) return rc
        const sent = flush(file)
        return sent === ERRNO_NOSPC ? 0 : sent
      },
      anonymous(size) {
        const content = emptyFile()
        content.truncate(size)
        return { kind: 'file', path: SHARED_MEMORY_PATH, data: new Uint8Array(0), content, offset: 0, writable: true, append: false, dirty: false, detached: true }
      },
      scheduler: {
        schedule, stop, outside: true,
        signalled: () => me.asksSignals && signalled(),
        signals,
        until(nanoseconds) {
          if (nanoseconds === null) {
            me.pollSince = undefined
            return undefined
          }
          const since = me.pollSince ?? init.elapsedMs, until = since + Number((nanoseconds + 999_999n) / 1_000_000n)
          me.pollSince = until > init.elapsedMs ? since : undefined
          return until > init.elapsedMs ? { until } : undefined
        },
        startThread(arg) {
          if (!me.hasThreads) return -6 // EAGAIN
          const alone = schedule.single() && schedule.threadsOf(me.pid).length === 1, tid = schedule.startThread(me.pid)
          if (typeof tid === 'string') return -6
          signals.begins(me.pid, tid)
          me.begun.push({ tid, arg, globals: me.globals() })
          if (alone) {
            me.parts = true
            me.stopNext()
          }
          return tid
        },
        endThread() { throw new WasmThreadEnded() },
        tables: () => [...processes.values()].map(p => p.ext.table),
        root: () => builtin('preopen', true),
        started() {
          const { started } = me
          me.started = undefined
          return started
        },
        /** The child is there at once. Its program is looked up while its parent is stopped, and one that is none is taken back (`refuseChild`). */
        start(named, args, child, options, replaces) {
          const found = startOf(child.cwd, named, args)
          if (typeof found === 'number') return found
          const { program, place: { path, command } } = found
          pay(PROCESS_START_FUEL)
          const launch = { args: found.args, env: options.env ?? me.launch.env, exe: command === null ? path : commandPath(command) }
          const most = options.maxFuel === undefined ? {} : { maxFuel: options.maxFuel }
          if (replaces) {
            me.starts = { pid: me.pid, program, ...most, replaces: { launch, table: child } }
            return 0
          }
          const pid = schedule.start(me.pid, { ends: child.pipeEnds() })
          if (typeof pid === 'string') return pid === 'EAGAIN' ? 6 : 48
          if (options.group !== undefined) schedule.startsIn(pid, options.group)
          addProcess(pid, launch, child, me.view).writer = me.writer
          born.set(pid, born.get(me.pid) ?? me.pid)
          me.starts = { pid, program, ...most }
          return 0
        },
      },
    })
  }
  /** What a process starts by the name `named`, which counts from `base`, with `args`, as in a one-shot run. */
  function startOf(base: Directory, named: string, args: readonly string[]) {
    const commandAt = (path: string): string | null => packageCommand(path.replace(/^(?:\/usr)?\/bin\//u, '/pkg/'))
    return programOf<{ readonly path: string; readonly called: string; readonly command: string | null }, ChildProgram>(named, args, {
      find(called, interpreter) {
        // A command by its own path is not looked at before it is started
        const path = me.view === undefined && commandAt(called) !== null ? called : placeOf(resolveFrom(base, called))
        if (typeof path === 'number') return path
        const command = commandAt(path)
        if (command !== null) return init.commands(command) ? { path, called, command } : 44 // ENOENT
        const file = fileOf(path)
        if (typeof file === 'number') return file
        return interpreter && !mayRun(path) ? 2 : { path, called, command }
      },
      read({ path, called, command }) {
        if (command !== null) {
          if (init.programRefOf(command) !== undefined) return { program: { command } }
          // A command that is no program may be a script, whose file its interpreter finds in `/bin`
          const file = `/bin/${command}`, node = readable(() => init.packages.at(file))
          if (typeof node === 'number' || node?.kind !== 'file') return { program: { command } }
          const head = readable(() => headOf(PagedFile.over(node.reader, pageStore)))
          if (typeof head === 'number' || !startsAnother(head)) return { program: { command } }
          chargeCall(head.length)
          return { head, path: path.startsWith('/pkg/') ? file : called }
        }
        const file = fileOf(path) as PagedFile, sub = pkgSub(path), programRef = sub === null ? undefined : init.programFile(sub.slice(1))
        if (file.byteLength > WASM_ENGINE_LIMITS.module_size) return mayRun(path) ? 45 : 2 // ENOEXEC, EACCES
        chargeCall(Math.min(SCRIPT_HEAD, file.byteLength))
        if (programRef === undefined) {
          const head = headOf(file)
          if (!isWasmMagic(head)) return !mayRun(path) ? 2 : startsAnother(head) ? { head, path: called } : 45 // EACCES, ENOEXEC
        }
        chargeCall(file.byteLength)
        return { program: programRef !== undefined ? { programRef } : { bytes: file.bytes(), ...(sub === null ? {} : { file: path }) } }
      },
    })
  }
  function headOf(file: PagedFile): Uint8Array {
    const head = new Uint8Array(Math.min(SCRIPT_HEAD, file.byteLength))
    file.readInto(0, head)
    return head
  }
  /** Whether the file at the place `full` may be run. */
  function mayRun(full: string): boolean {
    const pkg = packaged(full), inTmp = tmpSub(full), all = init.state.env.UID === '0' ? 0o111 : 0o100
    if (pkg !== null) {
      const node = init.packages.at(pkg)
      return node?.kind === 'file' && node.executable === true
    }
    if (chronologFs !== null && ChronologFs.split(full) !== null) return ((chronologFs.stat(full)?.mode ?? 0) & all) !== 0
    const entry = inTmp !== null ? tmpStat(inTmp) : stat(stripMnt(full)!)
    return entry !== null && ((withMode(full, entry, false).mode ?? FILE_MODE) & all) !== 0
  }
  /** The file `name` as the process sees it now, or the errno of running what is there. */
  function fileAt(name: string): PagedFile | number {
    const full = placeOf(followed(name, true))
    return typeof full === 'number' ? full : fileOf(full)
  }
  function fileOf(full: string): PagedFile | number {
    const pkg = packaged(full), inTmp = tmpSub(full)
    if (pkg !== null) {
      const node = init.packages.at(pkg)
      return node === null ? 44 : node.kind !== 'file' ? 2 : PagedFile.over(node.reader, pageStore) // ENOENT, EACCES
    }
    if (chronologFs !== null && ChronologFs.split(full) !== null) {
      const node = chronologFs.stat(full)
      return node === null ? 44 : node.kind !== 'file' ? 2 : PagedFile.over(chronologFileContent(node), pageStore)
    }
    if (inTmp !== null) return isFifo(tmpStat(inTmp)) ? 2 : tmp.files.get(inTmp)?.file.snapshot() ?? (tmpStat(inTmp) === null ? 44 : 2)
    const sub = stripMnt(full)
    if (sub === null) return 44
    if (!allowed(full)) return ERRNO_NOTCAPABLE
    const entry = stat(sub)
    return entry === null ? 44 : entry.kind !== 'file' || isFifo(entry) ? 2 : driveFile(sub, entry)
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
  /** What a checkpoint keeps of what is watched. */
  function keptWatches(): NonNullable<StoredWasiHostState['watches']> {
    const list = net.watches.snapshot(keepBytes, content => { stateLinks.add(parseCasRef('ref' in content ? content.ref : content.pageRoot)) })
    const drive = watchedDrive.keep({
      moves, changed: changedNames, by: () => init.intentId, now: sub => stat(sub)?.kind ?? null, before: lookup, save: keepBytes,
      node(nodes) { stateBlobs.push(nodes) }, link: hash => { stateLinks.add(hash) },
    })
    return { ...list, ...(drive === undefined ? {} : { drive }) }
  }
  function addProcess(pid: number, launch: ProcessLaunch, table: ExtDescriptors<QuantumFd>, view: FileView | undefined, name = (launch.args[0] ?? '').slice(0, 256)): HostProcess {
    const proc: HostProcess = {
      pid, name, guest: new ResidentGuestMemory(), fuel: restoring, turnStart: 0n, usedBefore: 0n, taken: 0, stopNext: () => undefined, asksSignals: false, takesEvents: false,
      ext: makeExt(table), ...launched(launch), rngCounter: 0, ...newThread(), tid: pid, threads: new Map(), begun: [], globals: () => NOTHING, parts: false, hasThreads: false,
      stopped: false, wants: null, yields: false, starts: null, replaced: false, view, writer: undefined, needs: undefined,
    }
    processes.set(pid, proc)
    return proc
  }
  function invalidView(): never { throw new InvalidCheckpointError() }
  /** The private file systems that `views` have. */
  function privateRoots(views: Iterable<FileView>): string[] {
    return [...new Set([...new Set(views)].flatMap(view => view.privateRoots()))]
  }
  /** The view that `mounts` make of all there is, with the directories to mount in where they lie in a private file system. */
  function mounted(mounts: readonly RunMount[]): FileView {
    const made = viewsOf().whole().next(mounts.map(mount => {
      if (!('tmpfs' in mount)) return mount
      const ino = tmp.nextIno++, place = `tmpfs${ino}`
      tmp.dirs.set(place, { ino, mode: DIR_MODE, mtimeNs: nextTime() })
      return { at: mount.at, place }
    }))
    if (typeof made === 'number') throw new Error(`WASI_RUN_MOUNTS: errno ${made}`)
    for (const { at } of mounts) {
      for (let end = at.indexOf('/', 1); end > 0; end = at.indexOf('/', end + 1)) {
        const above = made.at(at.slice(0, end)), sub = typeof above === 'number' ? null : tmpSub(above.path)
        if (sub !== null && tmpStat(sub) === null) tmp.dirs.set(sub, { ino: tmp.nextIno++, mode: DIR_MODE, mtimeNs: nextTime() })
      }
      const point = mountPoint(made, at), sub = point === null ? null : tmpSub(point)
      if (sub !== null && tmpStat(sub) === null) tmp.dirs.set(sub, { ino: tmp.nextIno++, mode: DIR_MODE, mtimeNs: nextTime() })
    }
    return made.own()
  }
  if (init.state.endpoints !== undefined) net.restore(init.state.endpoints, id => open.get(id), schedule)
  if (init.state.exchanges !== undefined) net.exchanges.restore(init.state.exchanges, body => keptFile(body, pageStore), schedule)
  if ([...net.endpoints.values()].some(({ exchange }) => exchange !== undefined && !net.exchanges.has(exchange))) throw new InvalidCheckpointError()
  if (init.forked) net.exchanges.forked(schedule)
  const bytesOf = (content: StoredContent): Uint8Array => keptFile(content, pageStore).bytes(), keepBytes = (bytes: Uint8Array): StoredContent => saveContent(PagedFile.over(bytes, pageStore))
  if (init.state.watches !== undefined) net.watches.restore(init.state.watches, bytesOf, schedule, path => tmpSub(path) !== null || stripMnt(path) === null || allowed(path))
  if ([...net.endpoints.values()].some(({ watch }) => watch !== undefined && !net.watches.has(watch))) throw new InvalidCheckpointError()
  const watchedDrive = new WatchedDrive(net.watches, { cas, partition, treeRoot, reads }, init.state.watches?.drive, bytesOf)
  watchedDrive.look()
  for (const [fd, exclusive] of init.state.locks ?? []) {
    const holder = open.get(fd)
    if (holder !== undefined) net.locks.held.set(holder, exclusive)
  }
  const restored: readonly StoredJobProcess[] = init.job?.processes ?? [{
    pid: 1, name: init.state.args[0] ?? '', fds: [...[...open.keys()].filter(fd => fd >= 0).map(fd => [fd, fd] as const), ...init.state.aliases ?? []],
    ...(init.state.ext === undefined ? {} : { ext: init.state.ext }), rng: init.state.rngCounter,
    ...(init.state.httpResultBase64 === undefined ? {} : { result: init.state.httpResultBase64 }),
    ...(init.state.pollSince === undefined ? {} : { pollSince: init.state.pollSince }),
    ...(init.state.writer === undefined ? {} : { writer: init.state.writer }), ...(init.state.needs === undefined ? {} : { needs: init.state.needs }),
  }]
  const views = (init.state.views ?? []).map(text => viewsOf().read(text) ?? invalidView())
  if (init.mounts !== undefined) views.push(mounted(init.mounts))
  if (privateRoots(views).some(root => !tmp.dirs.has(root))) invalidView()
  for (const p of restored) {
    const table = new ExtDescriptors<QuantumFd>(new Map(p.fds.flatMap(([fd, id]) => { const file = open.get(id); return file === undefined ? [] : [[fd, file] as const] })), net, p.pid, p.parent ?? 0, 0)
    // Another process's arguments come with its memory (`launch`)
    const proc = addProcess(p.pid, p.pid === 1 ? { args: init.state.args, env: init.state.env } : NOT_LOOKED_AT, table, init.mounts !== undefined ? views[0] : p.view === undefined ? undefined : views[p.view] ?? invalidView(), p.name)
    if (p.ext !== undefined) proc.ext.restore(p.ext, id => open.get(id))
    proc.rngCounter = p.rng ?? 0
    proc.started = p.started
    proc.asksSignals = p.asksSignals === true
    proc.replaced = p.replaced === true
    // Every process of a fork is its forker's
    if (!init.forked) proc.writer = p.writer
    proc.needs = init.held.get(p.pid) ?? (init.forked || p.needs === init.signer || (p.writer ?? init.owner) === init.signer ? undefined : p.needs)
    if (p.pollSince !== undefined) proc.pollSince = p.pollSince
    if (p.result !== undefined) { proc.keepResult = true; proc.lastOut = base64ToBytes(p.result) }
    for (const { tid, pollSince, started, result } of p.threads ?? []) proc.threads.set(tid, { pollSince, started, keepResult: result !== undefined, lastOut: base64ToBytes(result ?? '') })
  }
  me = processes.get(1) ?? [...processes.values()][0]!
  // Which are held is settled as the step begins, and they start no threads
  const heldThreads: ReadonlySet<number> = new Set([...processes.values()].flatMap(p => p.needs === undefined ? [] : schedule.threadsOf(p.pid)))

  /** Terminals, and `/dev/http`. */
  const deviceAt = (path: string): DeviceNode | undefined => path.startsWith('/dev/') ? net.deviceAt(path, schedule.placeOf(me.pid)!.session) : undefined
  /** The inode of a character device: those of a one-shot run, and `deviceAt`. */
  const deviceInode = (path: string): number | undefined => {
    if (path.startsWith('/dev/') && Object.hasOwn(DEVICE_INODES, path.slice(5))) return DEVICE_INODES[path.slice(5)]
    const terminal = deviceAt(path)
    return terminal?.kind === 'device' ? terminal.ino : undefined
  }
  for (const { at } of init.mounts ?? []) if (mountsAt(views[0]!, at) !== 0) throw new Error('WASI_RUN_MOUNTS: errno 44')
  if (init.mounts !== undefined) {
    const root = foundAt('/')
    if (typeof root === 'object') me.ext.table.cwd = { path: root.path, ...(root.name === undefined ? {} : { name: root.name }) }
  }
  /** `/proc` as the process sees it that runs. */
  const procFs = new ProcFs<QuantumFd>({
    get table() { return me.ext.table }, schedule, parts: net.parts, isTerminal: file => tty !== undefined && isStdio(file),
    tables: () => [...processes.values()].map(({ ext }) => ext.table), isCommand: init.commands,
    launchOf: pid => {
      const launch = processes.get(pid)?.launch
      return launch === NOT_LOOKED_AT ? init.launchOf(pid) : launch
    },
    account: pid => processes.get(pid)?.writer ?? init.starter(),
    mounts: () => me.view === undefined ? ALL_MOUNTS : me.view.mounts(),
    memory: () => u8().byteLength, memoryLimit: init.tmpCap,
    clock: () => ({ now: clockNs(1), busy: workNs(init.fuel.used + stepFuel()) }), beganMs: () => init.timeMs - init.elapsedMs,
    // The operation that first asked gives it, for the rest of the job
    bootId: () => bootId ??= init.intentId.slice(0, 32).padStart(32, '0'),
  })
  let { bootId } = init.state
  const deviceStat = (outPtr: number, ino: number, extended: boolean): number => {
    const p = outPtr >>> 0
    u8().fill(0, p, p + 64)
    dv().setBigUint64(p + 8, BigInt(ino), true)
    dv().setUint8(p + 16, 2)
    if (extended) writePosixMode(dv(), outPtr, { kind: 'device' })
    return 0
  }
  /** The process's next random bytes. Each process has its own. */
  const random = (length: number): Uint8Array => {
    const bytes = randomBytes(`${init.intentId}\0${me.pid === 1 ? '' : `${me.pid}:`}`, me.rngCounter, length)
    me.rngCounter += randomBlocks(length)
    return bytes
  }
  /** `entry`, at `full`, with the mode to show, which a read-only mount takes the write bits from. */
  const withMode = (full: string, entry: VfsEntry, readOnly: boolean): VfsEntry & { readonly readOnly?: true } => {
    if (readOnly) return { ...withMode(full, entry, false), readOnly }
    if (entry.kind !== 'file' || entry.mode !== undefined) return entry
    const inTmp = tmpSub(full), file = inTmp !== null ? tmp.files.get(inTmp)?.file : overlay.get(stripMnt(full) ?? '')
    return file === undefined ? entry : { ...entry, mode: newMode(file) }
  }
  /** What a description is of, where no path tells. */
  const goneAs = (entry: QuantumFd): 'file' | 'dir' | 'symlink' => entry.kind === 'file' || (entry.kind === 'place' && entry.of !== 'dir') ? entry.of === 'symlink' ? 'symlink' : 'file' : 'dir'
  const fdStat = (fd: number, outPtr: number, extended = false): number => {
    if (me.ext.table.handles.has(fd)) {
      const fifo = me.ext.fifoPath(fd), inTmp = fifo === undefined ? null : tmpSub(fifo), sub = fifo === undefined ? null : stripMnt(fifo)
      const there = inTmp !== null ? tmpStat(inTmp) : sub !== null && allowed(fifo!) ? shownStat(sub) : null
      if (there === null) return me.ext.filestat(fd, outPtr, extended)
      if (extended) writePosixMode(dv(), outPtr, there)
      writeFilestat(outPtr, there)
      return 0
    }
    const entry = me.ext.table.files.get(fd)
    if (isStdio(entry) || entry?.kind === 'chronolog' || entry?.kind === 'device') return deviceStat(outPtr, entry!.kind === 'device' ? deviceInode(entry!.path)! : 0, extended)
    if (entry === undefined) return 8
    if (entry.kind === 'place' && !entry.detached) return statAt(entry.path, isReadOnly(entry), outPtr, extended)
    const path = directoryOf(entry)
    if (isProc(path)) {
      const node = procFs.stat(path) ?? { kind: entry.kind === 'file' ? 'file' : 'dir', mode: entry.kind === 'file' ? 0o444 : 0o555, dev: 2 } as const
      if (extended) writePosixMode(dv(), outPtr, node)
      writeWasiFilestat(u8(), dv(), outPtr, { ...node, size: fdSize(entry) })
      return 0
    }
    const pkg = packaged(path)
    const node = pkg === null ? null : init.packages.at(pkg)
    const inTmp = tmpSub(path)
    const sub = stripMnt(path)
    const stored = entry.detached ? null : inTmp !== null ? tmpStat(inTmp) : sub !== null && allowed(path) ? shownStat(sub) : null
    if (extended) {
      writePosixMode(dv(), outPtr, stored !== null ? withMode(path, stored, isReadOnly(entry)) : {
        kind: goneAs(entry), readOnly: pkg !== null || path === '/',
        ...(node?.kind === 'file' && node.executable && { mode: 0o555 }),
      })
    }
    const ino = node?.ino ?? stored?.ino
    writeFilestat(outPtr, {
      ...stored,
      kind: goneAs(entry),
      path,
      size: fdSize(entry),
      ...(ino !== undefined ? { ino } : {}),
    })
    return 0
  }
  const pathStat = (dirFd: number, flags: number, pathPtr: number, pathLen: number, outPtr: number, extended = false) => {
    const name = resolveName(dirFd, pathPtr, pathLen, (flags & 1) !== 0)
    if (typeof name === 'number') return name
    const at = me.view?.at(name) ?? { path: name, readOnly: false }
    if (typeof at === 'number') return at
    return statAt(at.path, at.readOnly, outPtr, extended)
  }
  function statAt(full: string, readOnly: boolean, outPtr: number, extended: boolean): number {
    const own = namedDescriptor(full)
    if (own !== undefined) return me.ext.table.files.has(own) || me.ext.table.handles.has(own) ? fdStat(own, outPtr, extended) : 44
    const device = deviceInode(full)
    if (device !== undefined) return deviceStat(outPtr, device, extended)
    const pkg = packaged(full)
    if (pkg !== null) {
      const node = init.packages.at(pkg)
      if (node === null) return 44
      if (extended) writePosixMode(dv(), outPtr, { kind: node.kind, readOnly: true, ...(node.kind === 'file' && node.executable && { mode: 0o555 }) })
      writeFilestat(outPtr, { kind: node.kind, path: full, ino: node.ino, size: node.kind === 'file' ? node.size : 0 })
      return 0
    }
    if (tmpSub(full) !== null) {
      const entry = tmpStat(tmpSub(full)!)
      if (entry === null) return 44
      if (extended) writePosixMode(dv(), outPtr, withMode(full, entry, readOnly))
      writeFilestat(outPtr, entry)
      return 0
    }
    if (isProc(full)) {
      const node = procFs.stat(full)
      if (node === null) return 44
      if (extended) writePosixMode(dv(), outPtr, node)
      writeWasiFilestat(u8(), dv(), outPtr, node)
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
      if (!ROOT_DIRS.has(full)) return 44
      if (extended) writePosixMode(dv(), outPtr, { kind: 'dir', readOnly: true })
      writeFilestat(outPtr, full === '/' ? ROOT_DIR : { kind: 'dir', path: full, ino: deviceAt(full)?.ino ?? DEV_DIR_INO })
      return 0
    }
    if (!allowed(full)) return ERRNO_NOTCAPABLE
    const entry = shownStat(sub)
    if (entry === null) return 44
    if (extended) writePosixMode(dv(), outPtr, withMode(full, entry, readOnly))
    writeFilestat(outPtr, entry)
    return 0
  }
  const posixStat = posixStatImports(u8, fdStat, pathStat)
  const saysLink = (text: string, bufPtr: number, bufLen: number, outPtr: number): number => {
    const target = utf8(text), n = Math.min(target.byteLength, bufLen >>> 0)
    u8().set(target.subarray(0, n), bufPtr >>> 0)
    dv().setUint32(outPtr >>> 0, n, true)
    return 0
  }
  const pathOpen = (dirFd: number, lookup: number, pathPtr: number, pathLen: number, oflags: number, rights: bigint, fdflags: number, outFdPtr: number): number => {
    // `O_CREAT` of a directory's name makes nothing
    const asked = resolveName(dirFd, pathPtr, pathLen, (lookup & 1) !== 0 && (oflags & 5) !== 5, (oflags & 1) === 0 ? 'lookup' : full => {
      const above = kindAt(parentOf(full))
      return above === null ? 44 : above === undefined || above === 'dir' ? 31 : 54
    })
    if (typeof asked === 'number') return asked
    const name = heldPath(me.ext.table.files.get(namedDescriptor(asked) ?? -1)) ?? asked
    if (typeof name === 'number') return name
    const at = me.view?.at(name) ?? { path: name, readOnly: false }
    if (typeof at === 'number') return at
    const { path: full, readOnly } = at, seen = { ...(full === name ? {} : { name }), ...(readOnly && { readOnly }) }
    const terminal = deviceAt(full)
    if (terminal === undefined && full === '/dev/tty') return 60 // ENXIO
    if (terminal?.kind === 'device') {
      if ((oflags & 2) !== 0) return 54 // ENOTDIR
      if ((oflags & 5) === 5) return 20 // EEXIST
      const fd = me.ext.table.free()
      if (fd < 0) return 33
      const rc = me.ext.openDevice(full, fd, opensToRead(rights), opensToWrite(rights), (fdflags & 4) !== 0)
      if (rc !== undefined && rc !== 0) return rc
      // Another description of the terminal that the job is at
      if (rc === undefined) me.ext.table.files.set(fd, { kind: 'stdin', path: full, data: new Uint8Array(0), offset: 0, writable: true, append: false, ...((fdflags & 4) !== 0 && { nonblock: true }), dirty: false })
      dv().setUint32(outFdPtr >>> 0, fd, true)
      return 0
    }
    const own = namedDescriptor(full)
    if (own !== undefined) {
      const fd = me.ext.table.free()
      if (fd < 0) return 33
      if (me.ext.table.dup2(own, fd) !== 0) return 44
      dv().setUint32(outFdPtr >>> 0, fd, true)
      return 0
    }
    if (full === CHRONOLOG_DEVICE || isPlainDevice(full)) {
      // A character device: every open is a new description, with nothing to create or truncate.
      if (oflags & 2) return 54 // ENOTDIR
      if ((oflags & 5) === 5) return 20 // EEXIST
      const fd = me.ext.table.free()
      if (fd < 0) return 33
      me.ext.table.files.set(fd, { kind: full === CHRONOLOG_DEVICE ? 'chronolog' : 'device', path: full, data: new Uint8Array(0), offset: 0, writable: true, append: false, dirty: false })
      dv().setUint32(outFdPtr >>> 0, fd, true)
      return 0
    }
    const creat = (oflags & 1) !== 0, mode = madeWith(me.ext.table.umask)
    const directory = (oflags & 2) !== 0
    const exclusive = (oflags & 4) !== 0
    const trunc = (oflags & 8) !== 0
    const append = (fdflags & 1) !== 0
    if (isProc(full)) {
      const kind = procFs.stat(full)?.kind
      if (kind === undefined) return 44
      if (creat && exclusive) return 20
      if (kind === 'symlink') return 32
      if (kind === 'dir' && (creat || trunc)) return 31
      if (kind === 'file' && directory) return 54
      if (kind === 'file' && (trunc || (rights & 64n) !== 0n)) return 2
      const fd = me.ext.table.free()
      if (fd < 0) return 33
      const text = kind === 'dir' ? null : procFs.read(full)
      if (text !== null) chargeCall(text.length)
      me.ext.table.files.set(fd, { kind, path: full, ...seen, data: new Uint8Array(0), offset: 0, writable: false, append: false, dirty: false, ...(text === null ? {} : { content: PagedFile.over(text, pageStore) }) })
      dv().setUint32(outFdPtr >>> 0, fd, true)
      return 0
    }
    if (readOnly && creat && !directory && kindOf(full) === null) return kindAt(parentOf(name)) === null ? 44 : 69
    /** The errno of opening to write what is there, if the program may not. */
    const keptBy = (entry: VfsEntry | null): number => readOnly && entry?.kind === 'file' && !isFifo(entry) ? 69 : keptFromWriting(entry) ? 2 : 0
    const pkg = packaged(full)
    if (pkg !== null) {
      // Packages are read-only: a file opens for reading, nothing is created or truncated.
      const node = init.packages.at(pkg)
      if (node === null) return creat ? 69 : 44
      if (creat && exclusive) return 20
      if (directory && node.kind !== 'dir') return 54
      if (node.kind === 'dir' && (creat || trunc)) return 31
      if (trunc) return 69
      const fd = me.ext.table.free()
      if (fd < 0) return 33
      me.ext.table.files.set(fd, {
        kind: node.kind, path: full, ...seen, data: new Uint8Array(0), offset: 0, writable: false, ...(!opensToRead(rights) && { writeOnly: true }), append: false, dirty: false,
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
      if (existing?.kind === 'symlink') return 32 // ELOOP
      if (directory && existing?.kind !== 'dir') return 54 // ENOTDIR
      if (existing?.kind === 'dir' && (creat || trunc)) return 31 // EISDIR
      if (existing === null && tmpPlace(inTmp) !== 0) return tmpPlace(inTmp)
      const sealed = keptBy(existing)
      if (sealed !== 0 && (trunc || (rights & 64n) !== 0n)) return sealed
      if (isFifo(existing)) return openFifo(full, rights, fdflags, outFdPtr, readOnly)
      const fd = me.ext.table.free()
      if (fd < 0) return 33
      const kind = existing?.kind === 'dir' ? 'dir' : 'file'
      // Those who have the file open see what is written through this descriptor, and it sees what they write
      const content = openContent(full) ?? (existing === null || trunc ? emptyFile() : tmp.files.get(inTmp)?.file.snapshot())
      if (kind === 'file' && (existing === null || trunc)) {
        content!.truncate(0)
        tmpPut(inTmp, content!)
        if (existing === null && mode !== undefined) setMode(full, mode)
      }
      me.ext.table.files.set(fd, { kind, path: full, ...seen, data: new Uint8Array(0), ...(content !== undefined ? { content } : {}), offset: 0, writable: kind === 'file' && sealed === 0 && opensToWrite(rights), ...(!opensToRead(rights) && { writeOnly: true }), append, dirty: false })
      dv().setUint32(outFdPtr >>> 0, fd, true)
      return 0
    }
    if (chronologFs !== null && ChronologFs.split(full) !== null) {
      if (readOnly && !directory && !(creat && exclusive) && (trunc || (rights & 64n) !== 0n) && chronologFs.stat(full)?.kind === 'file') return 69
      const opened = openChronologVirtualPath(chronologFs, full, oflags)
      if (!opened.ok) return opened.errno
      const fd = me.ext.table.free()
      if (fd < 0) return 33
      const now = PagedFile.over(opened.content, pageStore)
      const held = opened.writable && opened.control === undefined ? openContent(full, trunc ? undefined : () => now) : undefined
      if (trunc) held?.truncate(0)
      me.ext.table.files.set(fd, {
        kind: opened.kind, path: full, ...seen, data: new Uint8Array(0), offset: 0, writable: opened.writable && !readOnly && opensToWrite(rights), ...(!opensToRead(rights) && { writeOnly: true }), append, dirty: false,
        ...(opened.kind === 'file' ? { content: held ?? now } : {}),
        ...(held !== undefined || opened.content instanceof Uint8Array ? {} : { inPlace: true }),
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
      if (!ROOT_DIRS.has(full)) return creat ? 69 : 44
      if (creat && exclusive) return 20
      if (creat || trunc) return 31 // EISDIR
      const fd = me.ext.table.free()
      if (fd < 0) return 33
      me.ext.table.files.set(fd, { kind: 'dir', path: full, ...seen, data: new Uint8Array(0), offset: 0, writable: false, append: false, dirty: false })
      dv().setUint32(outFdPtr >>> 0, fd, true)
      return 0
    }
    if (!allowed(full)) return ERRNO_NOTCAPABLE
    const fd = me.ext.table.free()
    if (fd < 0) return 33
    const existing = stat(sub)
    if (existing === null && (!creat || directory)) return 44 // ENOENT
    if (existing !== null && creat && exclusive) return 20 // EEXIST
    if (existing?.kind === 'symlink') return 32 // ELOOP
    if (directory && existing?.kind !== 'dir') return 54 // ENOTDIR
    if (existing?.kind === 'dir' && (creat || trunc)) return 31 // EISDIR
    const kind = existing?.kind === 'dir' ? 'dir' : 'file'
    const sealed = keptBy(existing)
    if (sealed !== 0 && (trunc || (rights & 64n) !== 0n)) return sealed
    if (isFifo(existing)) return openFifo(full, rights, fdflags, outFdPtr, readOnly)
    if (existing !== null && !trunc && opensToRead(rights)) readFiles.add(sub)
    const dirty = existing === null || trunc, now = () => dirty ? emptyFile() : driveFile(sub, existing)
    const content = kind === 'dir' ? undefined : openContent(full, trunc ? undefined : now) ?? now()
    if (dirty) {
      content!.truncate(0)
      written(sub, content!)
      deleted.delete(sub)
      if (existing === null && mode !== undefined) setMode(full, mode)
    }
    me.ext.table.files.set(fd, { kind, path: full, ...seen, data: new Uint8Array(0), ...(content !== undefined ? { content } : {}), offset: 0, writable: kind === 'file' && sealed === 0 && opensToWrite(rights), ...(!opensToRead(rights) && { writeOnly: true }), append, dirty })
    dv().setUint32(outFdPtr >>> 0, fd, true)
    return 0
  }
  const wasi: Record<string, (...a: never[]) => unknown> = {
    args_sizes_get: (argcPtr: number, bufSizePtr: number) => {
      chargeCall()
      dv().setUint32(argcPtr >>> 0, me.argBytes.length, true)
      dv().setUint32(bufSizePtr >>> 0, me.argBytes.reduce((s, b) => s + b.byteLength + 1, 0), true)
      return 0
    },
    args_get: (argvPtr: number, bufPtr: number) => {
      chargeCall()
      let ptr = bufPtr >>> 0
      const view = dv()
      const mem = u8()
      for (let i = 0; i < me.argBytes.length; i++) {
        view.setUint32((argvPtr >>> 0) + i * 4, ptr, true)
        mem.set(me.argBytes[i]!, ptr)
        mem[ptr + me.argBytes[i]!.byteLength] = 0
        ptr += me.argBytes[i]!.byteLength + 1
      }
      return 0
    },
    environ_sizes_get: (countPtr: number, bufSizePtr: number) => {
      chargeCall()
      dv().setUint32(countPtr >>> 0, me.envBytes.length, true)
      dv().setUint32(bufSizePtr >>> 0, me.envBytes.reduce((s, b) => s + b.byteLength + 1, 0), true)
      return 0
    },
    environ_get: (environPtr: number, bufPtr: number) => {
      chargeCall()
      let ptr = bufPtr >>> 0
      const view = dv()
      const mem = u8()
      for (let i = 0; i < me.envBytes.length; i++) {
        view.setUint32((environPtr >>> 0) + i * 4, ptr, true)
        mem.set(me.envBytes[i]!, ptr)
        mem[ptr + me.envBytes[i]!.byteLength] = 0
        ptr += me.envBytes[i]!.byteLength + 1
      }
      return 0
    },
    clock_res_get: (_id: number, outPtr: number) => {
      chargeCall()
      dv().setBigUint64(outPtr >>> 0, 1_000_000n, true)
      return 0
    },
    clock_time_get: (id: number, _prec: bigint, outPtr: number) => {
      chargeCall()
      dv().setBigUint64(outPtr >>> 0, clockNs(id >>> 0), true)
      return 0
    },
    random_get: (bufPtr: number, bufLen: number) => {
      const n = bufLen >>> 0
      me.guest.range(bufPtr, n)
      chargeCall(n, Math.ceil(n / 32))
      u8().set(random(n), bufPtr >>> 0)
      return 0
    },
    fd_prestat_get: (fd: number, outPtr: number) => {
      chargeCall()
      if (!isRoot(me.ext.table.files, fd)) return 8
      dv().setUint8(outPtr >>> 0, 0)
      dv().setUint32((outPtr >>> 0) + 4, 1, true)
      return 0
    },
    fd_prestat_dir_name: (fd: number, pathPtr: number, pathLen: number) => {
      chargeCall()
      if (!isRoot(me.ext.table.files, fd)) return 8
      u8().set(utf8('/').subarray(0, pathLen >>> 0), pathPtr >>> 0)
      return 0
    },
    fd_fdstat_get: (fd: number, outPtr: number) => {
      chargeCall()
      if (me.ext.table.handles.has(fd)) return me.ext.fdstat(fd, outPtr)
      const p = outPtr >>> 0
      const view = dv()
      const entry = me.ext.table.files.get(fd)
      if (isStdio(entry)) {
        view.setUint8(p, 2)
        view.setUint16(p + 2, entry!.nonblock ? 4 : entry!.append ? 1 : 0, true)
        // A terminal cannot seek or tell, which is how Preview 1 guests recognize one (isatty).
        const rights = tty !== undefined ? 0x1fff_ffffn & ~0x24n : 0x1fff_ffffn
        view.setBigUint64(p + 8, rights, true)
        view.setBigUint64(p + 16, rights, true)
        return 0
      }
      if (entry === undefined) return 8
      view.setUint8(p, entry.kind === 'place' ? wasiFileType(entry.of!) : entry.kind === 'file' ? 4 : entry.kind === 'chronolog' || entry.kind === 'device' ? 2 : 3)
      view.setUint16(p + 2, entry.append ? 1 : 0, true)
      view.setBigUint64(p + 8, descriptorRights(entry), true)
      view.setBigUint64(p + 16, openingRights(me.ext.table.files, fd), true)
      return 0
    },
    fd_fdstat_set_flags: (fd: number, flags: number) => {
      chargeCall()
      if (me.ext.table.handles.has(fd)) {
        if (flags & ~4) return 58
        if (flags & 4) me.ext.table.nonblock.add(fd)
        else me.ext.table.nonblock.delete(fd)
        return 0
      }
      const entry = me.ext.table.files.get(fd)
      if (entry === undefined) return 8
      // Only standard input can wait; APPEND is fixed at open. Other flags are not supported.
      if (flags & ~5 || (flags & 1) !== (entry.append ? 1 : 0)) return 58
      if (flags & 4 && entry.kind !== 'stdin') return 58
      if (entry.kind === 'stdin') entry.nonblock = (flags & 4) !== 0
      return 0
    },
    fd_read: (fd: number, iovsPtr: number, iovsLen: number, nreadPtr: number) => {
      if (me.ext.halted) return me.ext.halt()
      if (me.ext.table.handles.has(fd)) return me.ext.transfer(fd, iovsPtr, iovsLen, nreadPtr, false)
      const entry = me.ext.table.files.get(fd)
      if (entry?.kind === 'stdin') {
        // A terminal read returns at most what the discipline has made readable (one line in
        // canonical mode); an EOF mark answers 0 once. Without a tty stdin is a fixed buffer.
        const refused = tty === undefined ? 0 : me.ext.inForeground(outside, SIGTTIN)
        if (refused !== 0) return me.ext.stopped(refused)
        const ready = tty !== undefined ? outside.readable() : { count: stdinBuf.byteLength - stdinOff, eof: false }
        // A read has what one account typed, and takes that account on
        const [run] = runs
        const { parts, total, asked } = me.guest.pieces(iovsPtr, iovsLen, ready.eof ? 0 : Math.min(ready.count, run?.[0] ?? 0), pay)
        chargeCall(total)
        for (const part of parts) {
          part.set(stdinBuf.subarray(stdinOff, stdinOff + part.byteLength))
          stdinOff += part.byteLength
        }
        dv().setUint32(nreadPtr >>> 0, total, true)
        if (run !== undefined && total > 0) {
          me.writer = run[1] ?? undefined
          if ((run[0] -= total) === 0) runs.shift()
        }
        if (tty !== undefined) outside.took(ready.eof ? null : total)
        if (ready.eof) return 0
        // Raw mode with VMIN 0 never waits. Otherwise an empty terminal read suspends the guest.
        const waits = tty !== undefined && tty.blockingStdin !== false && outside.waits
        if (total === 0 && asked > 0 && waits) {
          if (entry.nonblock) return 6
          // A program with events of its own goes back to them when one comes: the read says AGAIN
          if (me.takesEvents && inbox.some(isEvent)) return 6
          return waitFor(me.takesEvents ? { stdin: true, event: true } : { stdin: true })
        }
        return 0
      }
      if (entry?.kind === 'chronolog' && entry.http !== undefined && entry.offset >= fdSize(entry)) {
        // An HTTP call waits, like `await_http`, until the owner's receipt is delivered.
        const receipt = httpReceipt(entry.http.id as string)
        if (receipt === null) {
          const id = entry.http.id as string
          requests.set(id, { ...entry.http, id })
          return waitFor({ http: id })
        }
        const { data, body } = chronologDeviceHttpAnswer(receipt, openHttpBody, wholeBlob, bytes => bytesToHex(sha256Sync(bytes)))
        takeHttpReceipt(entry.http.id as string)
        entry.data = data
        if (body !== undefined) entry.content = PagedFile.over(body, pageStore)
        entry.offset = 0
        delete entry.http
      }
      if (entry?.kind === 'device') {
        const { parts, total } = me.guest.pieces(iovsPtr, iovsLen, entry.path === '/dev/null' ? 0 : Infinity, pay)
        chargeCall(total, entry.path.endsWith('random') ? randomBlocks(total) : 0)
        dv().setUint32(nreadPtr >>> 0, readDevice(entry.path, parts, random), true)
        return 0
      }
      if (entry === undefined || (entry.kind !== 'file' && entry.kind !== 'chronolog')) return entry?.kind === 'dir' ? 31 : 8
      if (entry.writeOnly) return 8
      const { parts, total } = me.guest.pieces(iovsPtr, iovsLen, Math.max(0, fdSize(entry) - entry.offset), pay)
      chargeCall(total)
      const unread = entry.content === undefined ? 0 : me.ext.shared.read(entry.content)
      if (unread !== 0) return unread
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
      if (me.ext.halted) return me.ext.halt()
      if (me.ext.table.handles.has(fd)) return me.ext.transfer(fd, iovsPtr, iovsLen, nwrittenPtr, true)
      const entry = me.ext.table.files.get(fd)
      // Standard input takes writes where it is the terminal (`/dev/tty`)
      if (entry === undefined || entry.kind === 'dir' || entry.kind === 'preopen' || !entry.writable) return 8
      if (tty !== undefined && isStdio(entry) && outside.has(TOSTOP)) {
        const refused = me.ext.inForeground(outside, SIGTTOU)
        if (refused !== 0) return me.ext.stopped(refused)
      }
      const { parts, total } = me.guest.pieces(iovsPtr, iovsLen, Infinity, pay)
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
        if (entry.path === '/dev/full' && total > 0) return ERRNO_NOSPC
        for (const part of entry.kind === 'device' ? [] : parts) {
          if (entry.kind === 'chronolog') chronologDeviceWrite(entry, part, deviceAnswer)
          else emit(entry.kind === 'stderr' ? 'stderr' : 'stdout', part.slice())
        }
      }
      dv().setUint32(nwrittenPtr >>> 0, total, true)
      return 0
    },
    fd_close: (fd: number) => {
      chargeCall()
      const entry = me.ext.table.files.get(fd)
      const flushRc = entry ? flush(entry) : 0
      const closeRc = me.ext.table.close(fd)
      return me.ext.settle(flushRc !== 0 ? flushRc : closeRc)
    },
    fd_seek: (fd: number, delta: bigint, whence: number, outPtr: number) => {
      chargeCall()
      const entry = me.ext.table.files.get(fd)
      if (entry?.kind === 'device') {
        dv().setBigUint64(outPtr >>> 0, 0n, true)
        return 0
      }
      if (entry === undefined || entry.kind !== 'file') return 8
      const d = Number(delta)
      const next = whence === 0 ? d : whence === 1 ? entry.offset + d : fdSize(entry) + d
      if (next < 0) return 28
      entry.offset = next
      dv().setBigUint64(outPtr >>> 0, BigInt(next), true)
      return 0
    },
    // Read at an offset without moving the file position
    fd_pread: (fd: number, iovsPtr: number, iovsLen: number, offset: bigint, nreadPtr: number) => {
      const refused = positionErrno(me.ext.table.handles.has(fd), me.ext.table.files.get(fd), false)
      if (refused !== 0) return refused
      if (offset < 0n || offset > BigInt(Number.MAX_SAFE_INTEGER)) return 28
      const entry = me.ext.table.files.get(fd)!, saved = entry.offset
      entry.offset = Number(offset)
      try {
        return (wasi.fd_read as (fd: number, iovs: number, count: number, out: number) => number)(fd, iovsPtr, iovsLen, nreadPtr)
      } finally { entry.offset = saved }
    },
    fd_pwrite: (fd: number, iovsPtr: number, iovsLen: number, offset: bigint, nwrittenPtr: number) => {
      const refused = positionErrno(me.ext.table.handles.has(fd), me.ext.table.files.get(fd), true)
      if (refused !== 0) return refused
      if (offset < 0n || offset > BigInt(Number.MAX_SAFE_INTEGER)) return 28
      const entry = me.ext.table.files.get(fd)!, saved = entry.offset
      entry.offset = Number(offset)
      try {
        return (wasi.fd_write as (fd: number, iovs: number, count: number, out: number) => number)(fd, iovsPtr, iovsLen, nwrittenPtr)
      } finally { entry.offset = saved }
    },
    // The resident filesystem has no hard links or symbolic links, like the one-shot runtime.
    path_link: () => 63, // EPERM: a drive holds no two names of one file
    path_symlink: (targetPtr: number, targetLen: number, dirFd: number, pathPtr: number, pathLen: number) => {
      chargeCall(targetLen >>> 0)
      const target = readStr(targetPtr, targetLen)
      if (!isLinkTarget(target)) return target === '' ? 44 : 37 // ENAMETOOLONG
      const full = placeOf(resolveName(dirFd, pathPtr, pathLen, false, full => kindAt(full) === null ? 44 : 20, true), 'make')
      if (typeof full === 'number') return full
      const inTmp = tmpSub(full), sub = stripMnt(full)
      if (inTmp !== null) {
        if (tmpStat(inTmp) !== null) return 20
        const placed = tmpPlace(inTmp)
        if (placed === 0) tmp.symlinks.set(inTmp, { ino: tmp.nextIno++, target, mtimeNs: nextTime() })
        return placed
      }
      if (sub === null) return 69
      if (!allowed(full)) return ERRNO_NOTCAPABLE
      if (stat(sub) !== null) return 20
      const parent = sub.slice(0, sub.lastIndexOf('/')) || '/'
      if (allowed(mountPath(parent))) {
        const entry = stat(parent)
        if (entry === null) return 44
        if (entry.kind !== 'dir') return 54
      }
      putSymlink(sub, target)
      return 0
    },
    fd_advise: () => 0,
    // The sockets of a job are `wasi_ext`'s, and so are its signals
    sock_accept: () => 52, sock_recv: () => 52, sock_send: () => 52, sock_shutdown: () => 52, proc_raise: () => 52,
    fd_filestat_set_size: (fd: number, size: bigint) => {
      const entry = me.ext.table.files.get(fd)
      if (entry === undefined || entry.kind !== 'file') return 8
      if (!entry.writable) return 2
      if (size < 0n || size > BigInt(Number.MAX_SAFE_INTEGER)) return 28
      return resize(entry, Number(size))
    },
    fd_allocate: (fd: number, offset: bigint, length: bigint) => {
      const entry = me.ext.table.files.get(fd)
      if (entry === undefined || entry.kind !== 'file') return 8
      if (!entry.writable) return 2
      if (offset < 0n || length <= 0n) return 28
      const end = offset + length
      if (end > BigInt(Number.MAX_SAFE_INTEGER)) return ERRNO_FBIG
      return end <= BigInt(fdSize(entry)) ? 0 : resize(entry, Number(end))
    },
    fd_filestat_set_times: (fd: number, _atime: bigint, mtime: bigint, flags: number) => {
      chargeCall()
      const entry = me.ext.table.files.get(fd)
      return entry === undefined ? 8 : isReadOnly(entry) ? 69 : entry.detached ? 0 : setTime(entry.path, mtime, flags)
    },
    path_filestat_set_times: (dirFd: number, lookup: number, ptr: number, len: number, _atime: bigint, mtime: bigint, flags: number) => {
      const full = placeOf(resolveName(dirFd, ptr, len, (lookup & 1) !== 0), 'change')
      return typeof full === 'number' ? full : setTime(full, mtime, flags)
    },
    fd_tell: (fd: number, outPtr: number) => {
      chargeCall()
      const entry = me.ext.table.files.get(fd)
      if (entry === undefined || (entry.kind !== 'file' && entry.kind !== 'device')) return 8
      dv().setBigUint64(outPtr >>> 0, BigInt(entry.offset), true)
      return 0
    },
    fd_filestat_get: fdStat,
    path_open: (dirFd: number, lookup: number, pathPtr: number, pathLen: number, oflags: number, rights: bigint, _ri: bigint, fdflags: number, outFdPtr: number) => {
      const rc = pathOpen(dirFd, lookup, pathPtr, pathLen, oflags, rights, fdflags, outFdPtr)
      if (rc === 0) me.ext.made(dv().getUint32(outFdPtr >>> 0, true), fdflags)
      return rc
    },
    path_filestat_get: pathStat,
    path_readlink: (dirFd: number, pathPtr: number, pathLen: number, bufPtr: number, bufLen: number, outPtr: number) => {
      const full = heldLink(me.ext.table.files.get(dirFd), pathLen) ?? resolveRel(dirFd, pathPtr, pathLen, false)
      if (typeof full === 'number') return full
      const pkg = packaged(full)
      if (pkg !== null) return init.packages.at(pkg) === null ? 44 : 28 // packages hold no links
      if (chronologFs !== null && ChronologFs.split(full) !== null) return chronologFs.stat(full) === null ? 44 : 28
      const sub = stripMnt(full)
      const inTmp = tmpSub(full)
      if (isProc(full)) {
        const says = procFs.says(full)
        return says === null ? kindOf(full) === null ? 44 : 28 : saysLink(says, bufPtr, bufLen, outPtr)
      }
      if (sub === null && inTmp === null) return full === '/' ? 28 : 44
      if (inTmp === null && !allowed(full)) return ERRNO_NOTCAPABLE
      const entry = inTmp !== null ? tmpStat(inTmp) : stat(sub!)
      if (entry === null) return 44
      if (entry.kind !== 'symlink' || entry.target === undefined) return 28 // EINVAL: not a link
      return saysLink(entry.target, bufPtr, bufLen, outPtr)
    },
    path_create_directory: (dirFd: number, pathPtr: number, pathLen: number) => {
      const full = placeOf(resolveName(dirFd, pathPtr, pathLen, false, full => full), 'make'), mode = madeWith(me.ext.table.umask, 0o777)
      if (typeof full === 'number') return full
      const inTmp = tmpSub(full)
      if (inTmp !== null) {
        if (tmpStat(inTmp) !== null) return 20
        const placed = tmpPlace(inTmp)
        if (placed !== 0) return placed
        tmp.dirs.set(inTmp, { ino: tmp.nextIno++, mode: mode ?? DIR_MODE, mtimeNs: nextTime() })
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
      mayWrite()
      overlayDirs.add(sub)
      quantumDirs.add(sub)
      times.set(sub, String(nextTime()))
      deleted.delete(sub)
      pathChanged(sub)
      return mode === undefined ? 0 : setMode(full, mode)
    },
    path_unlink_file: (dirFd: number, pathPtr: number, pathLen: number) => {
      const full = placeOf(resolveName(dirFd, pathPtr, pathLen, false, 'entry'), 'remove')
      if (typeof full === 'number') return full
      const inTmp = tmpSub(full)
      if (inTmp !== null) {
        const entry = tmpStat(inTmp)
        if (entry === null) return 44
        if (entry.kind === 'dir') return 31
        tmpRemove(inTmp, full)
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
      const full = placeOf(resolveName(dirFd, pathPtr, pathLen, false, full => full), 'remove')
      if (typeof full === 'number') return full
      const inTmp = tmpSub(full)
      if (inTmp !== null) {
        if (inTmp === '/') return 2
        const entry = tmpStat(inTmp)
        if (entry === null) return 44
        if (entry.kind !== 'dir') return 54
        if (tmpHasChildren(inTmp)) return ERRNO_NOTEMPTY
        tmp.dirs.delete(inTmp)
        detachDirectory(full)
        return 0
      }
      if (chronologFs !== null && ChronologFs.split(full) !== null) {
        const rc = chronologFs.rmdir(full)
        if (rc === 0) detachDirectory(full)
        return rc
      }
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
      mayWrite()
      overlayDirs.delete(sub)
      quantumDirs.delete(sub)
      forget(sub)
      inodes.delete(sub)
      linkedDirs.delete(sub)
      deleted.add(sub)
      if (atPhaseStart(sub) && !quantumDeleted.has(sub)) { // a directory there as the phase began
        quantumDeleted.add(sub)
        removedDirs.add(sub)
      }
      pathChanged(sub)
      detachDirectory(full)
      return 0
    },
    // A rename never crosses between `/tmp` and the drive (EXDEV: the caller copies). On the drive, a
    // directory, or a file the drive holds as the phase began, moves by reference: the step stages
    // what it did so far, then a `move`. A file the phase wrote moves with its bytes.
    path_rename: (oldFd: number, oldPtr: number, oldLen: number, newFd: number, newPtr: number, newLen: number) => {
      const from = placeOf(resolveName(oldFd, oldPtr, oldLen, false, 'entry'), 'remove')
      // Only a directory goes to a directory's name
      const to = placeOf(resolveName(newFd, newPtr, newLen, false, full => {
        if (typeof from === 'number') return from
        const moved = kindOf(from)
        if (moved === null) return 44
        if (moved !== undefined && moved !== 'dir') return 54
        const there = kindAt(full)
        return there !== null && there !== undefined && there !== 'dir' ? 54 : full
      }), 'replace')
      if (typeof from === 'number') return from
      if (typeof to === 'number') return to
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
      } else if (dst?.kind === 'dir') {
        return 31
      }
      const parent = toSub.slice(0, toSub.lastIndexOf('/')) || '/'
      if (dst === null && allowed(mountPath(parent))) {
        const entry = stat(parent)
        if (entry === null) return 44
        if (entry.kind !== 'dir') return 54
      }
      mayWrite()
      const phaseOwns = quantumWritten.has(fromSub) || quantumSymlinks.has(fromSub) || quantumDeleted.has(fromSub) || (linked.get(fromSub)?.group ?? -1) >= phaseLinks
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
        // What it replaces is gone
        inodes.delete(toSub)
        for (const paths of [overlay, deleted, overlayDirs, symlinks, linked, linkedDirs, flushedPaths, modes, times, readFiles, sealedPresent, sealedGone, changedNames, inodes] as (Map<string, unknown> | Set<string>)[]) moveKeys(paths, fromSub, toSub)
        detachFds(to)
        moveFds(from, to)
        changedNames.add(fromSub)
        pathChanged(toSub)
        return 0
      }
      if (dst?.kind === 'symlink') driveRemoveFile(toSub)
      if (src.kind === 'symlink') {
        const time = times.get(fromSub), ino = inodeOf(fromSub, 'symlink')
        detachFds(to)
        if (dst !== null) driveRemoveFile(toSub)
        driveRemoveFile(fromSub)
        putSymlink(toSub, src.target ?? '')
        inodes.set(toSub, ino)
        if (time !== undefined) times.set(toSub, time)
        return 0
      }
      const file = driveFile(fromSub, src), timed = quantumTimes.has(fromSub), mode = modes.get(fromSub) ?? (overlay.has(fromSub) ? undefined : src.mode ?? FILE_MODE), ino = inodeOf(fromSub, 'file')
      detachFds(to)
      driveRemoveFile(fromSub)
      forget(toSub)
      // It is the file that was there, whatever it replaces
      inodes.set(toSub, ino)
      if (mode !== undefined) modes.set(toSub, mode)
      const time = src.mtimeNs ?? (src.updatedAtMs === undefined ? undefined : String(BigInt(src.updatedAtMs) * 1_000_000n))
      if (time !== undefined) times.set(toSub, time)
      if (time !== undefined && timed) quantumTimes.add(toSub)
      overlay.set(toSub, file)
      quantumWritten.set(toSub, file)
      if (!removedDirs.has(toSub)) quantumDeleted.delete(toSub)
      deleted.delete(toSub)
      linked.delete(toSub)
      if (treeRoot === null) flushedPaths.add(toSub)
      changedNames.add(toSub)
      moveFds(from, to)
      return 0
    },
    fd_readdir: (fd: number, bufPtr: number, bufLen: number, cookie: bigint, outUsedPtr: number) => {
      const entry = me.ext.table.files.get(fd)
      if (entry === undefined) return 8
      const path = directoryOf(entry), name = nameOf(entry)
      const pkg = packaged(path)
      const inTmp = tmpSub(path)
      const inChronolog = chronologFs !== null && ChronologFs.split(path) !== null
      if (pkg === null && inTmp === null && !inChronolog && !isProc(path) && !allowed(path)) return ERRNO_NOTCAPABLE
      if (entry.kind !== 'dir' && entry.kind !== 'preopen') return 54
      if (cookie < 0n) return 28
      if (name === undefined) return 44
      const sub = stripMnt(path)
      const items = new Map<string, { readonly kind: VfsEntry['kind'] | 'device'; readonly path?: string; readonly ino?: number; readonly mode?: number }>()
      let kept: readonly (readonly [string, VfsEntry])[] | undefined
      if (inTmp !== null) {
        if (tmpStat(inTmp)?.kind !== 'dir') return 44
        const prefix = inTmp === '/' ? '/' : inTmp + '/'
        const names = [...tmp.dirs.keys(), ...tmp.files.keys(), ...tmp.symlinks.keys()]
          .filter(path => path.startsWith(prefix) && !path.slice(prefix.length).includes('/')).sort()
        for (const path of names) items.set(path.slice(prefix.length), tmpStat(path)!)
      } else if (pkg !== null) {
        const listed = init.packages.list(pkg)
        if (listed === null) return 44
        for (const item of listed) items.set(item.name, { kind: item.kind, path: item.name, ino: item.ino })
      } else if (isProc(path)) {
        const listed = procFs.readdir(path)
        if (listed === null) return 44
        for (const { name, kind, ino } of listed) items.set(name, { kind, path: name, ino })
      } else if (inChronolog) {
        const listed = chronologFs.readdir(path)
        if (listed === null) return 44
        for (const item of listed) items.set(item.name, { kind: item.kind, path: item.name, ino: item.ino })
      } else if (path === '/dev') {
        const plain = DEVICE_NAMES.map(name => ({ name, kind: 'device' as const, ino: DEVICE_INODES[name]! }))
        for (const { name, ...item } of [...plain, ...net.devicesIn('/dev', schedule.placeOf(me.pid)!.session)].sort((a, b) => a.name < b.name ? -1 : 1)) items.set(name, item)
      } else if (path === '/dev/pts') {
        for (const { name, ...item } of net.devicesIn(path, 0)) items.set(name, item)
      } else if (sub === null) {
        const dirs = [
          ...SYSTEM_DIRS, { name: 'dev', ino: DEV_DIR_INO }, { name: 'mnt', ino: 1 }, { name: 'proc', ino: 1 }, ...(pkgMounted ? [{ name: 'pkg', ino: 3 }] : []), { name: 'tmp', ino: TMP_ROOT_INO },
        ].map(dir => ({ ...dir, kind: 'dir' as const }))
        // By name, as a one-shot run lists them
        for (const { name, kind, ino } of [...dirs, ...chronologFs?.rootEntries() ?? []].sort((a, b) => a.name < b.name ? -1 : 1)) items.set(name, { kind, path: '/', ino })
      } else {
        if (stat(sub)?.kind !== 'dir') return 44
        if (listed?.sub !== sub) {
          const prefix = sub === '/' ? '/' : sub + '/', found: [string, VfsEntry][] = []
          for (const name of driveNames(sub)) {
            const at = prefix + name
            if (!allowed(mountPath(at))) continue
            const child = shownStat(at)
            if (child !== null) found.push([name, child])
          }
          listed = { sub, entries: found }
        }
        kept = listed.entries
      }
      const mounts = me.view?.listed(name) ?? []
      for (const [name, child] of mounts.length > 0 ? kept ?? [] : []) items.set(name, child)
      for (const [name, place] of mounts) {
        const kind = kindOf(place), inTmp = tmpSub(place), sub = stripMnt(place), pkg = packaged(place)
        if (kind === null || kind === undefined) items.delete(name)
        else items.set(name, { ...(inTmp !== null ? tmpStat(inTmp) : sub !== null ? shownStat(sub) : { ino: (pkg === null ? deviceInode(place) : init.packages.at(pkg)?.ino) ?? DEV_DIR_INO }), kind })
      }
      const entries = mounts.length > 0 ? [...items].sort(([a], [b]) => a < b ? -1 : 1) : kept ?? [...items.entries()]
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
        view.setUint8(20, wasiFileType(child.kind, child.mode))
        for (const part of [header, bytes]) {
          const take = Math.min(part.byteLength, cap - used)
          u8().set(part.subarray(0, take), (bufPtr >>> 0) + used)
          used += take
        }
      }
      // Each call looks at all that is mounted here, however little of it the program takes
      chargeCall(used, mounts.length)
      dv().setUint32(outUsedPtr >>> 0, used, true)
      return 0
    },
    fd_sync: syncFd,
    fd_datasync: syncFd,
    // Readiness, or a wait: when nothing is ready the program stops in the call until input arrives, a
    // pipe changes or the earliest deadline passes. It asks again then, and a relative timeout counts from
    // when it first asked. Waiting for what nothing can bring would never end (EDEADLK).
    poll_oneoff: (inPtr: number, outPtr: number, count: number, neventsPtr: number) => {
      if (me.ext.halted) return me.ext.halt()
      const ready = (fd: number, write: boolean) => {
        const entry = me.ext.table.files.get(fd)
        if (entry === undefined) return 8
        if (write || entry.kind !== 'stdin') return { nbytes: Math.max(0, fdSize(entry) - entry.offset) }
        if (tty === undefined) return { nbytes: stdinBuf.byteLength - stdinOff }
        const state = outside.readable()
        return state.eof || state.count || tty.blockingStdin === false || !outside.waits
          ? { nbytes: state.count } : null
      }
      const waited = me.pollSince === undefined ? 0n : BigInt(Math.max(0, init.elapsedMs - me.pollSince)) * 1_000_000n
      const { rc, block, ends = [], outside: besides } = me.ext.poll(inPtr, outPtr, count, neventsPtr, ready, clockNs, 0n, waited)
      if (block === undefined) {
        me.pollSince = undefined
        return rc
      }
      const terminalWait = tty !== undefined && Array.from({ length: count }, (_, i) => (inPtr >>> 0) + i * 48)
        .some(at => dv().getUint8(at + 8) === 1 && me.ext.table.files.get(dv().getInt32(at + 16, true))?.kind === 'stdin')
      if (block === null && !terminalWait && ends.length === 0) return 16
      // Without an end it doesn't matter since when, and to note it would tell apart what is the same
      me.pollSince = block === null ? undefined : me.pollSince ?? init.elapsedMs
      return waitFor({ ...besides, ...(terminalWait ? { stdin: true } : {}), ...(block === null ? {} : { until: init.elapsedMs + Math.max(1, Number((block + 999_999n) / 1_000_000n)) }) }, ends)
    },
    // The others that can go on do so once the program is at its next stop
    sched_yield: () => {
      chargeCall()
      if (schedule.ready.length > 0) {
        me.yields = true
        me.stopNext()
      }
      return 0
    },
    proc_exit: (code: number) => {
      throw new WasmContinuationExitSignal(code | 0)
    },
  }

  // Finding out costs a host call and what was read of it
  const refused = (error: GuestCallError): number => { chargeCall(error.read); return error.errno }
  // The owner's receipt for an HTTP wait, taken from the inbox once.
  const httpReceipt = (id: string): string | null => inbox.find(d => d.kind === 'http' && d.requestId === id)?.data ?? null
  const takeHttpReceipt = (id: string): string | null => {
    const i = inbox.findIndex(d => d.kind === 'http' && d.requestId === id)
    if (i < 0) return null
    const [receipt] = inbox.splice(i, 1)
    requests.delete(id)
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
    /** The place of `name`, which has to be a path as it stands. */
    const placed = (name: string, change: boolean): string | null => {
      const at = normVfsPath(name) !== name ? 28 : me.view?.at(name) ?? { path: name, readOnly: false }
      return typeof at === 'number' || (change && (at.readOnly || me.view?.covers(name) === true)) ? null : at.path
    }
    const packed = placed(from, false), source = packed === null ? null : pkgSub(packed)
    const all = source === null || source === '/' ? null : init.packages.filesBelow(source)
    if (all === null) return { error: 'link:no_source' }
    // Linked files are read back from the drive in later steps: a run without a drive tree (whose
    // writes its checkpoint carries) has none to link into.
    if (treeRoot === null) return { error: 'chronolog:unavailable' }
    const place = placed(to, true), base = place !== null && allowed(place) ? stripMnt(place) : null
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
    const makeDir = (p: string) => {
      const made = !linkedDirs.has(p) && stat(p) === null
      if (made) otherPaths++
      linkedDirs.add(p)
      deleted.delete(p)
      changedNames.add(p)
      if (made) net.watches.created(mountPath(p), true)
    }
    mayWrite()
    for (const p of missing) makeDir(p)
    const group = links.push(base) - 1
    for (const file of files) {
      const target = `${base}/${file.path}`
      for (let at = target.indexOf('/', base.length + 1); at > 0; at = target.indexOf('/', at + 1)) makeDir(target.slice(0, at))
      const full = mountPath(target)
      if (net.watches.any && stat(target) === null) net.watches.created(full, false)
      overlay.delete(target)
      forget(target)
      quantumWritten.delete(target)
      deleted.delete(target)
      flushedPaths.delete(target)
      detachFds(full)
      changedNames.add(target)
      linked.set(target, { ref: casRef(file.hash), size: file.size, group })
      net.watches.tell(full, IN_CLOSE_WRITE)
    }
    otherPaths += files.length
    if (skip + files.length < all.length) otherPaths = Math.max(otherPaths, init.pathLimit)
    pathChanged(base)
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
      me.keepResult = true
      return length
    },
    ...chronologCalls({
      get guest() { return me.guest },
      cas, partition: init.partition, onMissing: pageStore.onMissingCas, admitted: { has: isAdmitted, add: hash => { admitted.add(hash) }, make: hash => { admitted.make(hash) } },
      charge: chargeCall, pay,
      writeOut(bytes, outPtr, outCap) {
        const size = writeOut(bytes, outPtr, outCap)
        // The rest is there for `read_last_out`, in a later step too
        me.keepResult = size > outCap >>> 0
        return size
      },
      ask(topic, query) {
        const answer = askTopic(topic, query)
        if (answer.value !== undefined) for (const hash of contentResourceHashes([answer.value])) admitted.add(hash)
        return answer
      },
      mayWrite: topic => init.topicWrites.includes(topic),
      stage: (topic, command, args) => stageWrites(topic, [{ command, arguments: args }], false) === 0,
    }),
    /** Runs a program to its end within the call, which no step can be stopped in: `posix_spawn` starts one. */
    spawn: (reqPtr: number, reqLen: number, outPtr: number, outCap: number) => {
      guestObject(readStr(reqPtr, reqLen))
      chargeCall(reqLen >>> 0)
      return writeOut(utf8(JSON.stringify({ ok: false, code: 'proc:spawn_unavailable' })), outPtr, outCap)
    },
    last_out_len: () => me.lastOut.byteLength,
    read_last_out: (outPtr: number, outCap: number) => {
      const n = Math.min(me.lastOut.byteLength, outCap >>> 0)
      chargeCall(n)
      if (n > 0) u8().set(me.lastOut.subarray(0, n), outPtr >>> 0)
      return n
    },
    poll_event: (outPtr: number, outCap: number) => {
      if (inbox.length === 0) return 0
      const ev = inbox.shift()!
      // As who reads what another typed: a message makes its reader write for who sent it
      if (ev.kind === 'message') me.writer = ev.author === init.owner || init.owner === undefined ? undefined : ev.author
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
        requests.set(request.id, request)
        me.wants = { http: request.id }
        return 0
      }
      me.lastOut = utf8(receipt)
      me.keepResult = true
      return me.lastOut.length
    },
    await_input: (timeoutMs: number) => {
      if (inbox.length > 0 || me.ext.table.signals.next(me.tid) !== 0 || stdinOff < stdinBuf.byteLength) return 1
      me.wants = { event: true, stdin: true, ...(timeoutMs > 0 ? { until: init.elapsedMs + timeoutMs } : {}) }
      return 0
    },
    tty_size: () => (tty !== undefined ? (((tty.cols & 0xffff) << 16) | (tty.rows & 0xffff)) : 0),
    present_frame: (ptr: number, len: number) => {
      const n = len >>> 0
      if (n === 0 || n > 256 * 1024) return -1
      chargeCall(n)
      try {
        latestFrame = parseJson(readStr(ptr, n))
        presented = true
        return n
      } catch {
        return -1
      }
    },
  }

  const watched = {
    watches: net.watches, kind: kindOf, file: (fd: number) => me.ext.table.files.get(fd), word: (ptr: number) => dv().getUint32(ptr >>> 0, true),
    at: (dirFd: number, ptr: number, len: number, follow: boolean) => resolveRel(dirFd, ptr, len, follow, full => full, true),
  }
  /**
   * The host calls of a process with the descriptors of `ext`. What a program passed and cannot be used,
   * and content that contradicts itself, is its call's answer, as in a one-shot run.
   */
  function callsOf(ext: WasiExt<QuantumFd>): WebAssembly.Imports {
    const own = watchedCalls({
      path_chmod: (dirFd: number, ptr: number, len: number, mode: number) => {
        const full = placeOf(resolveName(dirFd, ptr, len, true), 'change')
        return typeof full === 'number' ? full : setMode(full, mode >>> 0)
      },
      path_mkfifo: (dirFd: number, ptr: number, len: number, mode: number) => {
        const full = placeOf(resolveName(dirFd, ptr, len, false, full => kindAt(full) === null ? 44 : 20), 'make')
        return typeof full === 'number' ? full : makeFifo(full, (mode & ~me.ext.table.umask) >>> 0)
      },
      fd_chmod: (fd: number, mode: number) => {
        chargeCall()
        const entry = me.ext.table.files.get(fd), fifo = me.ext.fifoPath(fd)
        if (fifo !== undefined) return me.ext.fifoReadOnly(fd) ? 69 : setMode(fifo, mode >>> 0)
        return entry === undefined ? 8 : mode >>> 0 > 0o777 ? 28 : isReadOnly(entry) ? 69 : entry.detached ? 0 : setMode(entry.path, mode)
      },
    }, watched)
    const files = refusingCalls(answering({ ...ext.imports, ...posixStat, fork }), refused)
    const opened = (calls: WebAssembly.ModuleImports) => openCalls(calls, () => ext.table.files, chargeCall)
    return {
      wasi_snapshot_preview1: opened(refusingCalls(answering(watchedCalls(wasi, watched)), refused)),
      chronolog_proc: refusingCalls(chronologProc, error => { refused(error); return -2 }),
      // These refuse nothing by an error
      wasi_ext: opened(eachCall({ ...ext.imports, ...posixStat, fork, ...own }, (call, name) => Object.hasOwn(own, name) ? call : files[name] as typeof call)),
    }
  }

  // The program stops at the call and leaves its frames, and is asked again when it goes on, as its copy is (`copy`)
  function fork(_unused: number, pidOut: number): number {
    const { started } = me
    if (started !== undefined) {
      me.started = undefined
      if (typeof started === 'number') return started
      dv().setUint32(pidOut >>> 0, started.pid, true)
      return 0
    }
    chargeCall()
    if ((pidOut >>> 0) + 4 > u8().byteLength) return 28
    pay(PROCESS_START_FUEL)
    me.starts = 'fork'
    return stop()
  }

  /** A private file system goes with the last process whose view has it. What is open there stays open. */
  const dropPrivate = (view: FileView): void => {
    const others = [...processes.values()].flatMap(({ view }) => view ?? [])
    if (others.includes(view)) return
    const kept = new Set(privateRoots(others)), gone = new Set(view.privateRoots().filter(root => !kept.has(root)))
    if (gone.size === 0) return
    const goes = (sub: string): boolean => gone.has(PRIVATE_ROOT.exec(sub)?.[0] ?? '')
    for (const sub of [...tmp.files.keys(), ...tmp.symlinks.keys()].filter(goes)) tmpRemove(sub, sub)
    for (const sub of [...tmp.dirs.keys()].filter(goes)) tmp.dirs.delete(sub)
  }
  /** `pid` ended: what it wrote is on the drive, and its descriptors are closed. */
  const end = (pid: number, how: ProcessEnd): void => {
    me = processes.get(pid)!
    // One that exits waits with what it has not sent. What a killed one of another account had not sent is dropped
    if (how.signal === null || !foreign()) for (const file of me.ext.table.files.values()) flush(file, true)
    if (how.signal === null) lastExit = born.get(pid) ?? pid
    const parent = schedule.parentOf(pid), { session } = schedule.placeOf(pid)!, orphans = schedule.end(pid, how)
    signals.child(pid, parent)
    me.ext.table.closeHandles()
    processes.delete(pid)
    if (me.view !== undefined) dropPrivate(me.view)
    for (const file of new Set(me.ext.table.files.values())) net.dropped(file)
    // As a later step has it
    for (const { ext: { table } } of processes.values()) if (table.ppid === pid) table.ppid = 0
    for (let i = inbox.length - 1; i >= 0; i--) if (inbox[i]!.kind === 'signal' && (inbox[i]!.to ?? 1) === pid) inbox.splice(i, 1)
    signals.ended(pid, session, orphans)
  }

  // What has come since the last step: the process group in the foreground of the terminal gets the signals, at the front of the
  // inbox. The first process's does once its session has left that. Who is stopped or goes on by one is so at once, and who is stopped
  // takes nothing from the inbox before it goes on
  const raise = (d: ProcInboxDelivery): void => {
    const signal = Number.isSafeInteger(d.signo) ? d.signo! : SIGNAL_NUMBERS[d.signal ?? ''] ?? 0, members = schedule.members(outside.group || 1)
    // Who has said what becomes of it gets it as from a `kill`: for the others it waits until their program asks, or is stopped somewhere
    const now = members.filter(pid => isStop(signal) || signal === SIGCONT || (signal === SIGKILL && schedule.stoppedBy(pid) !== 0) || signals.settled(pid, signal))
    inbox.unshift(...members.filter(pid => !now.includes(pid)).map(pid => pid === 1 ? d : { ...d, to: pid }))
    for (const pid of now) if (schedule.live(pid)) signals.send(pid, signal)
  }
  for (const d of init.signals) raise(d)
  for (const { bytes, account } of init.input) {
    if (bytes.length === 0) continue
    typing = account
    if (tty === undefined) outside.input.put(bytes)
    else {
      // Nobody ends a line that another has begun
      const dropped = outside.unfinished && lineOf !== account ? outside.discardLine() : undefined
      if (dropped !== undefined && dropped.length > 0) stdout.push(dropped)
      const { echo, signals: typed } = outside.arrive(bytes)
      if (echo.length > 0) stdout.push(echo)
      lineOf = outside.unfinished ? account : null
      for (const signo of [...typed].reverse()) raise({ kind: 'signal', signo })
    }
    typing = undefined
  }
  net.exchanges.arrive(init.answers, schedule, (ref, size) => storedBytes(ref, size, 0, size, pageStore))
  // It wakes those that wait for it
  for (const { pid, tid, outside: { until, event, http, stdin } } of schedule.outside()) {
    me = processes.get(pid)!
    if ((until !== undefined && until <= init.elapsedMs) || (event === true && inbox.some(isEvent)) ||
        (http !== undefined && inbox.some(d => d.kind === 'http' && d.requestId === http)) ||
        (stdin === true && (stdinOff < stdinBuf.byteLength || (tty !== undefined && outside.readable().eof)))) schedule.wake(tid)
  }
  for (const proc of processes.values()) {
    me = proc
    if (schedule.threadsOf(proc.pid).some(tid => signalled(tid))) schedule.rouse(proc.pid, signalled)
  }

  return {
    schedule, net,
    imports: (pid: number): WebAssembly.Imports => callsOf(processes.get(pid)!.ext),
    /** The write that stopped the turn, if one did: also where the program caught what that threw. */
    stoppedWriter: (): AnotherWriter | undefined => stopped,
    held: (pid: number): boolean => processes.get(pid)?.needs !== undefined,
    /** The threads that are not to run. */
    heldThreads: (): ReadonlySet<number> => heldThreads,
    waitsFor: (): readonly string[] => [...new Set([...processes.values()].flatMap(p => p.needs ?? []))].sort(),
    /** At the job's end: what `/src` was changed lands as its starter's. In a step of another, the last to exit waits for one of theirs, and after none it is dropped. */
    commitSource: (blobs: StagedContent[]): void => {
      if (chronologFs === null || !chronologFs.sourceChanged) return
      if (init.signer !== init.owner) {
        if (lastExit !== undefined) throw new AnotherWriter(lastExit, init.owner!)
        return
      }
      committing = true
      chronologFs.flushWrites(blobs)
      committing = false
    },
    /** The turn of the thread `tid` of `pid` begins, which used `used` so far; `base` of that before it was copied. `hasThreads`: its program can have some. */
    begin: (pid: number, tid: number, used: bigint, base: bigint, hasThreads: boolean, taken: number): void => {
      me = processes.get(pid)!
      if (me.tid !== tid) {
        if (me.tid !== 0) me.threads.set(me.tid, threadOf(me))
        Object.assign(me, me.threads.get(tid) ?? newThread(), { tid })
        me.threads.delete(tid)
      }
      me.begun = []
      me.parts = false
      me.hasThreads = hasThreads
      me.taken = taken
      me.usedBefore = used - base
      // What its counter will show once the program has it
      me.turnStart = BigInt(init.fuel.maxFuel) - (init.fuel.policy === 'lifetime' ? used : 0n)
      me.stopped = me.yields = false
      me.wants = null
    },
    bindMemory: (memory: WebAssembly.Memory, counter: WebAssembly.Global, resident: ContinuationResidency | undefined, stopNext: () => void, asksSignals: boolean, takesEvents: boolean, globals: () => Uint8Array): void => {
      me.guest.exported = memory
      me.globals = globals
      me.guest.residency = resident
      me.fuel = counter
      me.stopNext = stopNext
      me.asksSignals = asksSignals
      me.takesEvents = takesEvents
    },
    /** What others have written to the memory it shares. */
    take: (): void => { me.ext.shared.take() },
    /**
     * What it has written there is for others to see, unless none runs before it goes on: it is alone, or only the step is over and
     * not its turn. Where there is no room for it, it ends.
     */
    give: (ended: boolean): void => {
      if (!schedule.live(me.pid)) return
      const goesOn = me.wants === null && !me.stopped && !me.yields && me.starts === null
      if (!ended && (me.starts === null && schedule.single() || goesOn && me.taken + Number(turnFuel()) < PROCESS_TURN_FUEL)) return
      if (me.ext.shared.give() !== 0) throw new WasmContinuationExitSignal(128 + SIGBUS, SIGBUS)
    },
    /** Its turn is over, for which it paid `used`. Where the program goes on by itself until it stops, it begins to wait now. */
    pause: (used: number): void => {
      spent += BigInt(used)
      me.fuel = restoring
      me.globals = () => NOTHING
      me.turnStart = 0n
      me.guest.exported = undefined
      me.guest.residency = undefined
      if (me.wants !== null && !me.stopped) schedule.waitFor(me.pid, [], me.wants)
    },
    shouldYield: (): boolean => me.stopped || me.yields || me.parts || me.wants !== null || writtenEnough || changedEnough,
    /** The process whose turn it was has let the others go first. */
    yielded: (): boolean => me.yields,
    /** The threads that it has started in its turn, and whether it was alone before. */
    begun: (): HostProcess['begun'] => me.begun,
    parted: (): boolean => me.parts,
    /** The thread whose turn it was has ended, which was not the last. */
    endThread: (): void => {
      const { pid, tid } = me
      schedule.endThread(pid)
      signals.leaves(pid, tid)
      Object.assign(me, newThread(), { tid: 0 })
    },
    /** The step has changed as much as one may. */
    enough: (): boolean => writtenEnough || changedEnough,
    boundarySignal, nextSignal,
    readFile: libraryFile,
    cwd: (): string | null => nameOf(me.ext.table.cwd) ?? null,
    libraryPath: (): string[] => (me.launch.env.LD_LIBRARY_PATH ?? '').split(':').filter(dir => dir !== ''),
    /** What the process that has just stopped wants to start. */
    starts: (): HostProcess['starts'] => {
      const { starts } = me
      me.starts = null
      return starts
    },
    launchOf: (pid: number): ProcessLaunch => processes.get(pid)!.launch,
    /** The arguments and environment of `pid`, which come with its memory or its program. */
    launch: (pid: number, launch: ProcessLaunch): void => { Object.assign(processes.get(pid)!, launched(launch)) },
    /** The answer to the process that asked for a child. */
    answer: (pid: number, started: number | { readonly pid: number }): void => { processes.get(pid)!.started = started },
    /** The program of the child is none: there is no child. */
    /** The bytes of a package's program file; null where none is. */
    programAt: (path: string): Uint8Array | null => {
      const file = pkgSub(path) === null ? 44 : fileOf(path)
      return typeof file === 'number' ? null : file.bytes()
    },
    refuseChild: (pid: number): void => {
      processes.get(pid)!.ext.table.closeHandles()
      processes.delete(pid)
      schedule.abandon(pid)
    },
    /** A copy of the process `of`, which has just called `fork`: its PID, or the errno. */
    copy: (of: number): number | { readonly pid: number } => {
      const from = processes.get(of)!, pid = schedule.start(from.pid, { fork: true })
      if (typeof pid === 'string') return pid === 'EAGAIN' ? 6 : 48
      const child = addProcess(pid, from.launch, from.ext.table.forked(pid, from.tid), from.view)
      child.ext.adopt(from.ext)
      child.keepResult = from.keepResult
      child.lastOut = from.lastOut
      child.asksSignals = from.asksSignals
      child.replaced = from.replaced
      child.writer = from.writer
      born.set(pid, born.get(of) ?? of)
      child.started = { pid: 0 }
      return { pid }
    },
    end,
    /** The program that `pid` asked for takes its place (`proc_exec`): the process stays what the others know of it. */
    replace: (pid: number, { launch, table }: { readonly launch: ProcessLaunch; readonly table: ExtDescriptors<QuantumFd> }): void => {
      const was = processes.get(pid)!, kept = new Set(table.files.values())
      me = was
      for (const file of was.ext.table.files.values()) if (!kept.has(file)) flush(file, true)
      // The new ends first: a pipe that only this process holds stays
      for (const end of table.pipeEnds()) schedule.open(pid, end)
      was.ext.table.closeHandles()
      schedule.holds(pid, 0)
      schedule.alone(pid)
      const proc = addProcess(pid, launch, table, was.view)
      Object.assign(proc, { rngCounter: was.rngCounter, replaced: true, writer: was.writer })
      me = proc
      for (const file of new Set(was.ext.table.files.values())) if (!kept.has(file)) net.dropped(file)
      signals.look(pid)
      signals.hangUps()
    },
    replaced: (pid: number): boolean => processes.get(pid)?.replaced === true,
    /** Those that a `kill` has ended since this was asked. */
    killed: (): readonly { readonly pid: number; readonly signal: number }[] => {
      const gone = ended
      ended = []
      return gone
    },
    /** The signal by which `pid` still has to end: it was hung up in its turn, but in no call of its own. */
    owes: (pid: number): number => signals.owes(pid),
    /** The job ends: so do those that are left. */
    endAll: (): void => { for (const pid of [...processes.keys()].reverse()) if (processes.has(pid)) end(pid, { exitCode: 0, signal: SIGKILL }) },
    requestOf: (id: string): Readonly<Record<string, JsonValue>> | undefined => requests.get(id),
    /** What the process whose turn it is used in it. */
    turnUsed: turnFuel,
    list: () => [...processes.values()].sort((a, b) => a.pid - b.pid).map(({ pid, name }) => ({ pid, ppid: schedule.parentOf(pid), name, state: schedule.stoppedBy(pid) !== 0 ? 'stopped' as const : schedule.waits(pid) ? 'waiting' as const : 'ready' as const })),
    openFds: (): number[] => { const { files, handles } = processes.get(1)!.ext.table; return [...files.keys(), ...handles.keys()].sort((a, b) => a - b) },
    writes,
    tmp: (): ProcTmp => tmp,
    /** `alone`: the first process had a turn, so its image can go with this. */
    snapshotState: (alone: boolean): { readonly state: HostState; readonly processes: readonly StoredJobProcess[] | undefined; readonly requests: Readonly<Record<string, Record<string, JsonValue>>> } => {
      const dirtyPaths = new Set([...liveFds()].filter(entry => entry.dirty && !entry.detached)
        .map(entry => stripMnt(entry.path)))
      const overlayFiles: Record<string, StoredContent> = {}
      for (const [k, v] of [...overlay.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
        if (treeRoot !== null && !dirtyPaths.has(k)) continue
        overlayFiles[k] = saveContent(v)
      }
      const kept = <T,>(name: string, of: ReadonlyMap<string, T>, files: object): Record<string, Record<string, T>> => {
        const there = [...of].filter(([path]) => Object.hasOwn(files, path) || (treeRoot === null && (overlayDirs.has(path) || symlinks.has(path)))).sort(([a], [b]) => (a < b ? -1 : 1))
        return there.length === 0 ? {} : { [name]: Object.fromEntries(there) }
      }
      const src = chronologFs?.work(saveContent)
      const { nextPid } = schedule, first = processes.get(1), asked = new Set(schedule.outside().map(({ outside }) => outside.http))
      // One process without pipes has its descriptors' own numbers there
      const several = !alone || schedule.size > 1 || first === undefined || schedule.pipes > 0 || schedule.placeOf(1)?.group !== 1 || schedule.stoppedBy(1) !== 0 || schedule.threadsOf(1).length > 1 || schedule.untold || first.started !== undefined || first.replaced || first.view !== undefined
      // Whether a checkpoint says of its first four descriptors and its directory depends on how they are now, and on no call that was made: a state has no place for that
      const standard = (['stdin', 'stdout', 'stderr', 'preopen'] as const).every((kind, fd) => first?.ext.table.files.get(fd)?.kind === kind)
      const described = several || !standard || !first.ext.table.plain || new Set(first.ext.table.files.values()).size < first.ext.table.files.size
      const openFds: StoredOpenFd[] = [], saved = new Map<QuantumFd, number>(), contents = new Map<PagedFile, number>()
      // A shared mapping holds an open description even after its last fd closes. It has a negative number.
      const save = (entry: QuantumFd, fd = several ? saved.size : -1 - saved.size): number => {
        const prior = saved.get(entry)
        if (prior !== undefined) return prior
        saved.set(entry, fd)
        const first = entry.content && contents.get(entry.content)
        if (entry.content !== undefined && first === undefined) contents.set(entry.content, fd)
        openFds.push({
          fd, path: entry.path, ...(entry.name === undefined ? {} : { name: entry.name }), ...(entry.readOnly && { readOnly: true }), offset: entry.offset, writable: entry.writable, ...(entry.writeOnly && { writeOnly: true }), append: entry.append,
          ...(entry.nonblock && { nonblock: true }),
          dirty: entry.dirty,
          ...(first !== undefined ? { contentOf: first } : entry.content !== undefined && !entry.inPlace ? { content: saveContent(entry.content) } : {}),
          ...(entry.control !== undefined ? { control: entry.control } : {}),
          ...(entry.data.byteLength > 0 ? { answerBase64: bytesToBase64(entry.data) } : {}),
          ...(entry.kind === 'dir' ? { directory: true } : entry.kind === 'place' ? { place: entry.of! } : entry.kind === 'file' ? {} : { builtin: entry.kind }),
          ...(entry.detached ? { detached: true } : {}),
          ...(entry.request !== undefined ? { requestBase64: bytesToBase64(entry.request) } : {}),
          ...(entry.http !== undefined ? { http: entry.http } : {}),
        })
        return fd
      }
      const inOrder = [...processes.values()].sort((a, b) => a.pid - b.pid), seen = [...new Set(inOrder.flatMap(({ view }) => view ?? []))]
      const parts = inOrder.map((p): StoredJobProcess => {
        const files = [...p.ext.table.files].sort(([a], [b]) => a - b).filter(([fd]) => described || fd > 3)
        const fds = files.map(([fd, file]) => [fd, several ? save(file) : save(file, fd)] as const)
        const parent = schedule.parentOf(p.pid), known = new Map([...p.threads, ...(p.tid === 0 ? [] : [[p.tid, threadOf(p)] as const])])
        const stored = ({ keepResult, lastOut, pollSince, started }: HostThread) => ({
          ...(keepResult ? { result: bytesToBase64(lastOut) } : {}), ...(pollSince === undefined ? {} : { pollSince }), ...(started === undefined ? {} : { started }),
        })
        const threads = schedule.threadsOf(p.pid).flatMap(tid => {
          const thread = tid === p.pid ? undefined : known.get(tid), has = thread === undefined ? {} : stored(thread)
          return Object.keys(has).length === 0 ? [] : [{ tid, ...has }]
        })
        return {
          pid: p.pid, ...(parent === 0 ? {} : { parent }), name: p.name, fds,
          ...(p.ext.table.plain ? {} : { ext: p.ext.snapshot(save) }),
          ...(p.rngCounter > 0 ? { rng: p.rngCounter } : {}), ...stored(known.get(p.pid) ?? newThread()), ...(threads.length > 0 ? { threads } : {}),
          ...(p.asksSignals ? { asksSignals: true as const } : {}),
          ...(p.replaced ? { replaced: true as const } : {}),
          ...(p.view === undefined ? {} : { view: seen.indexOf(p.view) }),
          ...(p.writer === undefined ? {} : { writer: p.writer }),
          ...(p.needs === undefined ? {} : { needs: p.needs }),
        }
      })
      const endpoints = net.snapshot(save)
      const locks = [...net.locks.held].flatMap(([holder, exclusive]) => {
        const fd = saved.get(holder as QuantumFd)
        return fd === undefined ? [] : [[fd, exclusive] as const]
      }).sort(([a], [b]) => a - b)
      const [one] = parts, aliases = several ? [] : one!.fds.filter(([fd, id]) => fd !== id), { pollSince: since, result } = one!
      const heard = admitted.keep(node => {
        stateBlobs.push([node])
        return computeCasHash(node.bytes, node.links)
      })
      for (const hash of heard) stateLinks.add(hash)
      const state: Omit<HostState, 'streams'> = {
        ...(several || result === undefined ? {} : { httpResultBase64: result }),
        args: init.state.args,
        env: init.state.env,
        ...(bootId === undefined ? {} : { bootId }),
        rngCounter: several ? 0 : one!.rng ?? 0,
        inbox: [...inbox],
        overlayFiles,
        ...(src === undefined ? {} : { src }),
        deletedPaths: treeRoot === null ? [...deleted].sort() : [],
        ...kept('modes', modes, overlayFiles), ...kept('inodes', inodes, overlayFiles), ...(inodesChosen > 0 ? { inodesChosen } : {}), ...kept('times', times, overlayFiles), ...(changed ? { changedNs: String(changedNs) } : {}),
        ...(treeRoot === null && flushedPaths.size > 0 ? { flushedPaths: [...flushedPaths].sort() } : {}),
        ...(treeRoot === null && overlayDirs.size > 0 ? { overlayDirs: [...overlayDirs].sort() } : {}),
        ...(treeRoot === null && symlinks.size > 0 ? { symlinks: Object.fromEntries([...symlinks].sort(([a], [b]) => (a < b ? -1 : 1))) } : {}),
        ...(openFds.length > 0 || described ? { openFds } : {}),
        ...(described && !several ? { ext: one!.ext ?? { handles: [], mappings: [] }, aliases } : {}),
        ...(seen.length > 0 ? { views: seen.map(view => view.text()) } : {}),
        ...(net.endpoints.size > 0 ? { endpoints } : {}),
        ...(net.exchanges.used ? { exchanges: net.exchanges.snapshot(saveContent, blob => { stateBlobs.push(blob) }, hash => { stateLinks.add(hash) }) } : {}),
        ...(net.watches.used ? { watches: keptWatches() } : {}),
        ...(locks.length > 0 ? { locks } : {}),
        ...(heard.length > 0 ? { admitted: heard } : {}),
        ...(!several && nextPid > 2 ? { nextPid } : {}),
        ...(!several && since !== undefined ? { pollSince: since } : {}),
        ...(several || one!.writer === undefined ? {} : { writer: one!.writer }),
        ...(several || one!.needs === undefined ? {} : { needs: one!.needs }),
        ...(lineOf !== null || runs.some(([, account]) => account !== null) ? { typed: { unread: runs, ...(lineOf === null ? {} : { line: lineOf }) } } : {}),
        ...(tty !== undefined ? { tty } : {}),
        ...(tty !== undefined ? { terminal: outside.snapshot() } : {}),
        ...(!described && first?.ext.table.files.get(0)?.nonblock ? { stdinNonblock: true as const } : {}),
        ...(frame() !== null ? { frame: frame() } : {}),
      }
      const streams = { stdin: stdinOff === 0 ? stdinBuf : stdinBuf.slice(stdinOff), stdout: stdout.kept(), stderr: stderr.kept() }
      return { state: { ...settleJson(state), streams }, processes: several ? parts : undefined, requests: Object.fromEntries([...requests].filter(([id]) => asked.has(id)).sort(([a], [b]) => a < b ? -1 : 1)) }
    },
    /** What of the drive the job wants to hear of while it waits; undefined where nobody does. */
    watching: () => schedule.outside().some(({ outside }) => outside.news === true) ? watchedDrive.watching() : undefined,
    stateContent: () => ({ blobs: stateBlobs, links: stateLinks }),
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
    /** With its texts, which are put into the output last (`fitStepOutput`). */
    streams: (ended: boolean): { readonly stdout: StepStream; readonly stderr: StepStream; readonly texts: OutputTexts } => ({
      stdout, stderr,
      // Whole at every step, so a process stopped before the rest of a character arrived shows U+FFFD
      texts: { stdout: stdout.texts(true).all, stdoutDelta: stdout.texts(ended).added, stderr: stderr.texts(ended).all },
    }),
    latestFrame: frame,
    /** It showed one in this step. */
    presented: () => presented,
    remainingInbox: () => inbox.length,
    ttyMode: () => tty === undefined ? undefined
      : { ...(outside.has(ICANON) ? {} : { raw: true as const }), ...(outside.has(ECHO) ? { echo: true as const } : {}) },
  }
}

/** Storing the modules emitted meanwhile is for later runs: a step's answer says which programs have some, and does not wait. */
const unkeptOf = (emitted: EmittedModuleBuilds | undefined): { readonly unkept?: readonly string[] } => {
  const unkept = emitted?.unkept?.() ?? []
  return unkept.length > 0 ? { unkept } : {}
}

const librariesOf = (host: { readonly libraries: () => string[] } | null): { readonly libraries?: readonly string[] } => {
  const libraries = host?.libraries() ?? []
  return libraries.length > 0 ? { libraries } : {}
}

/** A program that a process may start by its name. */
export interface QuantumProgram {
  /** The stored continuation program that its package has ready (`tool.continuation`). */
  readonly programRef?: string
  /** The program itself, which one is made of otherwise. Null where its bytes are no program. */
  readonly read: () => Uint8Array | null
  /** Where its bytes are stored, in a store that has at least that node. */
  readonly blob?: string
  /** Its package's environment, and the least of its memory and fuel limits and the descriptor's. */
  readonly defaults: Readonly<Record<string, string>>
  readonly maxMemoryBytes: number
  readonly maxFuel?: number
}

/** Something mounted as a run begins: what is at `from` in all there is, or a new private file system. */
export type RunMount = { readonly at: string } & ({ readonly from: string; readonly readOnly?: boolean } | { readonly tmpfs: true })

/** Local execution advice only. Never an output, read set or attestation. */
export interface QuantumObservations { readonly time: boolean; readonly intent: boolean }

interface ExecuteWasiProcV3QuantumOptions {
  readonly onQuantumObservations?: (observed: QuantumObservations) => void
  /** Whether there is a package command `name`, and its program: null when it is none. */
  readonly isCommand: (name: string) => boolean
  /** The stored continuation program of the command whose program is the file `/pkg/<path>`: starting the file by its path starts that. */
  readonly programFile: (path: string) => string | undefined
  readonly programOf: (name: string) => QuantumProgram | null
  /** Workers that this device has for the run. */
  readonly workers?: Pick<ProcessWorkers, 'emit'> & { readonly emitModule?: (prepared: Uint8Array, variant: EmittedModuleVariant) => Promise<Uint8Array<ArrayBuffer> | null> }
  readonly cas: ContentAddressedStore
  readonly programRef: string
  readonly descriptorMaxFuel: number
  /** The descriptor's memory cap, which the program's compiled maximum must fit. */
  readonly descriptorMaxMemoryBytes: number
  readonly quantum: Record<string, unknown>
  /** Packages mounted read-only at `/pkg/<name>`: the descriptor's, with the run's input packages over them. */
  readonly packages?: Readonly<Record<string, string>>
  readonly context?: JsonValue
  /** The operation's time and id. `quantum.shared` asks for a start without them: a program that looks at either then ends it as `NEEDS_TIME_AND_ID`. */
  readonly timeMs?: number
  readonly intentId?: string
  /** How long ago the job started, in ms. A first step has none; a later one needs it if its program waits or looks at the clock. */
  readonly elapsedMs?: number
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
  /** Make a step again from `checkpointRoot` (undefined when `base === null`), as an executor of its own (`expect`: the checkpoint it gave; `skipSave`: keep warm instance without saving memory). */
  readonly repeat: (step: ReplayStep, checkpointRoot: string | undefined, expect: string, skipSave?: boolean) => Promise<Pick<QuantumResult, 'output' | 'workingSet'>>
  /** This step is one made again: it saves its memory (unless `skipSave` is set), and is refused unless it would give this checkpoint. */
  readonly expect?: string
  /** Internal: while repeating intermediate steps of a noted chain, keep warm instances in RAM instead of writing Merkle memory to CAS. */
  readonly skipSave?: boolean
  /** What the first process sees of the files when the run begins. No request can ask for it: it is for tests, until processes can mount. */
  readonly mounts?: readonly RunMount[]
  /** This step is one of a live process (wasi-proc-v3-live.ts), and nothing of it is written down. */
  readonly live?: LiveSlot
}

/** Where a live process stands between two steps: all that its checkpoint would save, apart from its memory. */
export interface LivePosition { readonly at: KeptState; readonly contentLinks: readonly string[] }
/** The memory of a live process as it stands. */
export type LiveMemory = ReturnType<typeof lazyMerkleMemory>
/** What a live process has instead of a checkpoint in the store, and what a step of it leaves there. */
export interface LiveSlot {
  /** Where it goes on from; null where it has not begun. An attempt that fails leaves its instance unusable, so `held` is given once. */
  readonly from: () => { readonly position: LivePosition; readonly memory: LiveMemory; readonly held: HeldContinuation | undefined } | null
  /** It has been opened from a checkpoint. `flat`: its memory, where no checkpoint that others know of has that. */
  readonly opened: (position: LivePosition, program: WasmContinuationProgram, memory: LiveMemory | Uint8Array) => void
  /** `touched`: by page of the memory the step began with, 0 where it may have changed; undefined where it began with none. */
  readonly stopped: (position: LivePosition, program: WasmContinuationProgram, memory: Uint8Array, touched: Uint8Array | undefined, held: HeldContinuation | undefined) => void
  readonly said: (output: LiveOutput) => void
}
/** What a step of a live process gave. */
export interface LiveOutput {
  /** `exited`: it has ended in this step, which left the live process where it was before: the end is for an ordinary step. */
  readonly status: 'suspended' | 'exited'
  readonly exitCode?: number
  readonly waitReason?: WasiProcV3QuantumOutput['waitReason'] | undefined
  readonly waitTimeoutMs?: number | null | undefined
  /** All that the step wrote, of more than 4 MiB the last part. */
  readonly stdoutDelta: string
  /** What it showed in this step. */
  readonly frame?: JsonValue
  readonly fuelUsed: number
}
/** A live process did what only an ordinary step may do. */
export class LiveProcessRefusedError extends Error {
  constructor(readonly what: string) { super(`LIVE_PROCESS_REFUSED:${what}`) }
}

/** A checkpoint of one process as a device goes on from it: read, or kept with the instance. */
export interface Standing {
  /** Absent: it is a job. */
  readonly image?: KeptImage
  readonly index: number
  /** What the first process used, and all others. */
  readonly used: bigint
  readonly childFuel: bigint
  readonly state?: HostState
  readonly tmpRoot?: string
  readonly links: readonly string[]
}
/** What a kept instance has beside it, so that the next step reads no checkpoint. */
export interface KeptState extends Standing {
  readonly image: KeptImage
  readonly frames: Uint8Array
  /** Where the checkpoint saved no memory (`ReplayNote`): `image.memoryRoot` is the image that pages the program has not touched since are read from (empty when `saved` is undefined). */
  readonly noted?: {
    readonly note: ReplayNote
    readonly saved: SavedCheckpoint | undefined
    readonly image: SavedImage | undefined
    /** By page: 1 where the memory may differ from the saved one; without it any page may. */
    readonly touched?: Uint8Array
    /** Byte length of the Merkle memory image at `memoryRoot` (smaller than `memoryBytes` after `memory.grow`). */
    readonly backingBytes?: number
  }
}
/** What a process's checkpoint says of it beside where it stopped. */
type StoredAbout = Omit<StoredProcess, keyof StoredImage>
/**
 * A process of a job that has run since the saved checkpoint of a noted step, so that its memory is saved in none. The
 * step that next saves counts its written pages against `saved`. That follows from the saved checkpoint and the steps
 * since alone: a process's own saved image, its forker's for a copy, none for a program started since. So it is the
 * same whether the steps ran once here or are made again.
 */
interface UnsavedProcess {
  readonly saved: SavedImage | undefined
  /** By page: 1 where the memory may differ from `saved`; undefined: any page may. */
  readonly touched: Uint8Array | undefined
  /** Its memory. */
  readonly bytes: number
  /** The fuel it used in its life. */
  readonly used: string
  /** It is in its instance here. Else making the steps again has saved it, where `nodes` says, with this many pages written. */
  readonly at: ParkedProcess | { readonly dirtyPages: number }
}
/** All of a process but its memory, which the instance kept under `key` has. */
interface ParkedProcess {
  readonly key: string
  readonly stored: StoredAbout
  /** Its checkpoint has to bring its program. */
  readonly linked: boolean
  /** `memoryRoot`: the image that pages it has not loaded are read from, of `backingBytes`; '' where it has loaded all. */
  readonly image: KeptImage
  readonly backingBytes?: number
  readonly frames: Uint8Array
}
/** What the instances of a job's processes keep beside them after a noted step (`UnsavedProcess`). */
interface KeptJob {
  /** The noted checkpoint, with its partition. */
  readonly job: string
  readonly note: ReplayNote
  /** `state.job.nodes`: where the others are saved. */
  readonly at: Standing
  /** With the bytes of its pipes. */
  readonly schedule: ProcessScheduleState
  readonly unsaved: ReadonlyMap<number, UnsavedProcess>
}
/** A copy that stands on its own: a schedule's pipes may be views of what goes on. */
const keptSchedule = (state: ProcessScheduleState): ProcessScheduleState => ({
  ...state, pipes: state.pipes.map(({ bytes, parts, ...pipe }) => parts !== undefined
    ? { ...pipe, parts: parts.map(part => part instanceof Uint8Array ? part.slice() : part) } : { ...pipe, bytes: bytes?.slice() ?? NOTHING }),
})

/** A kept schedule for a step on `cas`: what its pipes hold in blobs is read there. */
function revivedSchedule(cas: ContentAddressedStore, partition: CasPartition | 'any', state: ProcessScheduleState): ProcessScheduleState {
  const store: PagedFileStore = { cas, partition, onMissingCas: hash => { throw new MissingDependencyError(hash, 'cas') } }
  return {
    ...state, pipes: state.pipes.map(pipe => pipe.parts === undefined ? pipe
      : { ...pipe, parts: pipe.parts.map(part => part instanceof BlobBytes ? storedBytes(part.ref, part.of, part.from, part.byteLength, store) : part) }),
  }
}

/** The last checkpoint that saved the memory of a single process, or the job: the one a step goes on from, or the one that names. */
interface SavedCheckpoint { readonly ref: string; readonly links: ReadonlySet<string>; readonly tmpRoot?: string }

/** The state a checkpoint that saved no memory stands for, once made again: where it is saved, and the pages that may have changed since the saved one. */
interface RepeatedState { readonly root: string; readonly touched: ReadonlySet<number>; readonly unsaved?: ReadonlyMap<number, UnsavedProcess> }
const repeatedStates = new WeakMap<ContentAddressedStore, Map<string, RepeatedState>>()
const REPEATED_REMEMBERED = 64
/** Of a job's noted step that was saved on being made again: what `UnsavedProcess` it left, by the noted checkpoint. */
const savedAgain = new WeakMap<ContentAddressedStore, Map<string, ReadonlyMap<number, UnsavedProcess>>>()

interface QuantumResult {
  readonly output: JsonValue
  readonly reads: QuantumVfsReads
  /** Why a run failed, in the engine's words: for a person reading logs, never in the output or any digest. */
  readonly diagnostic?: string
  readonly workingSet?: WorkingSet
  /** The libraries it put on the drive (`BuildsAhead`). */
  readonly libraries?: readonly string[]
  /** The programs it ran that have emitted modules to store (`EmittedModuleBuilds.keep`). */
  readonly unkept?: readonly string[]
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
/**
 * The nodes that steps of a program stopped for before they ran, by the program and its packages: every step looks up again what its
 * process has open, and holds none of it at its start.
 */
const openingNodes = new Map<string, Set<string>>()
const OPENING_NODES = 4096

/**
 * For what a step made: it is read here at once and stored right after, so neither the step nor whoever is shown what it
 * did waits for this device's store. What names it to anybody else does (`assertStored`).
 */
const asMade = (cas: ContentAddressedStore): Pick<ContentAddressedStore, 'put'> =>
  ({ put: (bytes, links, partition, options) => cas.put(bytes, links, partition, { ...options, soon: true }) })

/** One step's attempts: absent pages met where the run cannot stop and go on end an attempt. */
interface QuantumAttempts {
  lazyRestarts: number
  /** The processes that the step leaves where they are, with the account each came to write for. */
  readonly held: Map<number, string>
  /** It goes on in a kept program, whose other pages are in an image that no checkpoint names. */
  unnamed: boolean
  /** Such an image has lost parts: the steps are made again. */
  madeAgain: boolean
  /** The kept instance of a noted step was gone when the run came to it: the steps are made again. */
  keptLost: boolean
  /** The turn in which a process traps, by PID: it runs again with its fuel exact at the trap. */
  readonly traps: Map<number, number>
  readonly sides: StepSideBuilds
  /** The emitted modules the step's programs take, kept at its end. */
  readonly emitted: EmittedModuleBuilds | undefined
  readonly loadMissing: (error: unknown) => Promise<void> | null
  /** Where the state `ref` stands for is saved, after making its steps again; null where they do not end there. */
  readonly repeated: (ref: string, checkpoint: ReplayCheckpoint) => Promise<RepeatedState | null>
}

export async function executeWasiProcV3Quantum(given: ExecuteWasiProcV3QuantumOptions): Promise<QuantumResult> {
  // A resume asks for all the pages it lacks at once. Without a way of its own for that (claim providers, for a public
  // step) it asks as for any content: else each page is asked for by itself, and the step starts over after each.
  const { fetchMissing } = given
  const options = given.fetchNodes !== undefined || fetchMissing === undefined ? given : { ...given, fetchNodes: (nodes: readonly string[]) => fetchMissing({ nodes }) }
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
  const openingKey = JSON.stringify([readPart, options.programRef, options.packages ?? {}])
  const load = async (error: MissingDependencyError, before = false): Promise<boolean> => {
    if (!await loadWasiFault(cas, error, readPart, hydrated, options.fetchMissing)) return false
    await faults.after(error, before)
    return true
  }
  const answerQuery = async (error: PendingProcQueryError): Promise<void> => {
    if (queryTopic === undefined) throw new Error(`PROC_TOPIC_QUERY_UNAVAILABLE:${error.topic}`, { cause: error })
    queries.answers.set(topicQueryKey(error.topic, error.query), await queryTopic(error.topic, error.query))
  }
  const stoppedFor: MissingDependencyError[] = []
  let paused = '', compilePauses = 0
  const attempts: QuantumAttempts = {
    lazyRestarts: 0,
    held: new Map(),
    unnamed: false,
    madeAgain: false,
    keptLost: false,
    traps: new Map(),
    sides: new StepSideBuilds(options.builds, options.pinnedBuilds ?? NO_PINS, cas, partition, options.workers),
    emitted: options.builds === undefined && options.workers?.emitModule === undefined ? undefined : createEmittedModuleBuilds({
      cas, partition,
      ...(options.builds === undefined ? {} : { builds: options.builds }),
      ...(options.workers?.emitModule === undefined ? {} : { emit: (prepared, variant) => options.workers!.emitModule!(prepared, variant) }),
    }),
    loadMissing: error => {
      if (error instanceof PendingWasmCompileError) {
        // One that is never ready is for the loop below, which gives up at some point
        if (compilePauses >= MAX_LOADED_MODULES) return null
        compilePauses++
        perfCount('wasi-proc-v3.compile-pause')
        return error.compile()
      }
      // The call is made again with the answer. It counts the question once, and gives back what it charged
      if (error instanceof PendingContentError) {
        perfCount('wasi-proc-v3.query-pause')
        return error.fetch()
      }
      if (error instanceof PendingProcQueryError) {
        if (queryTopic === undefined) return null
        perfCount('wasi-proc-v3.query-pause')
        return answerQuery(error)
      }
      // What was loaded and is missing again is for the loop below, which gives up at some point
      if (!(error instanceof MissingDependencyError) || error.hash === paused) return null
      paused = error.hash
      return loadWasiFault(cas, error, readPart, hydrated, options.fetchMissing).catch(() => false).then(loaded => {
        // Why it could not be loaded is this device's matter and never the program's: the attempt ends
        // for the missing content, and the loop meets the failure itself
        if (!loaded) throw error
        void faults.after(error, true)
        perfCount('wasi-proc-v3.fault-pause')
        stoppedFor.push(error)
      })
    },
    repeated: async (ref, { base, steps }) => {
      let kept = repeatedStates.get(cas)
      if (kept === undefined) repeatedStates.set(cas, kept = new Map<string, RepeatedState>())
      const key = `${partition}:${ref}`, known = kept.get(key)
      if (known !== undefined && await cas.get(parseCasRef(known.root), readPart) !== null) return known
      // Build prefix notes and jump ahead to the latest prefix already saved in `repeatedStates`.
      let startIdx = 0
      let touched = new Set<number>()
      let runningNote = replayNote(base)
      const prefixNotes: { readonly note: ReplayNote; readonly ref: string }[] = []
      for (let i = 0; i < steps.length; i++) {
        const step = steps[i]!
        const nextNote = addReplayStep(runningNote, step, step.quantumStep === true ? REPLAY_MAX_QUANTUM_FUEL : REPLAY_MAX_FUEL)
        if (nextNote === undefined) return null
        runningNote = nextNote
        const prefixRef = i === steps.length - 1 ? ref : casRef(computeCasHash(replayBytes(runningNote), replayLinks(runningNote)))
        prefixNotes.push({ note: runningNote, ref: prefixRef })
        const cached = kept.get(`${partition}:${prefixRef}`)
        if (cached !== undefined && await cas.get(parseCasRef(cached.root), readPart) !== null) {
          touched = new Set(cached.touched)
          startIdx = i + 1
        }
      }
      if (startIdx > 0 && startIdx < steps.length) {
        const prevPrefix = prefixNotes[startIdx - 1]!
        if (await cas.get(parseCasRef(prevPrefix.ref), readPart) === null) {
          await cas.put(replayBytes(prevPrefix.note), replayLinks(prevPrefix.note), partition, { brief: true })
        }
      }
      let finalRoot: string | undefined
      for (let i = startIdx; i < steps.length; i++) {
        const step = steps[i]!, { note: stepNote, ref: expectRef } = prefixNotes[i]!
        const from = i === 0 ? (base ?? undefined) : prefixNotes[i - 1]!.ref
        const isFinal = i === steps.length - 1
        // Keep warm instances across intermediate repeated steps without writing intermediate Merkle memory to CAS.
        const skipSave = !isFinal && options.memory !== 'eager'
        perfCount('wasi-proc-v3.step-repeated')
        const { output, workingSet } = await options.repeat(step, from, expectRef, skipSave)
        const out = output as unknown as Partial<WasiProcV3QuantumOutput>
        if (out.status !== 'suspended' || typeof out.checkpointRoot !== 'string') return null
        for (const page of workingSet?.pages ?? []) touched.add(page)
        if (out.checkpointRoot !== expectRef) {
          // This step saved a real Merkle checkpoint (final step, eager mode, or non-parkable step).
          if (!isFinal && await cas.get(parseCasRef(expectRef), readPart) === null) {
            await cas.put(replayBytes(stepNote), replayLinks(stepNote), partition, { brief: true })
          }
          const unsaved = savedAgain.get(cas)?.get(`${partition}:${expectRef}`)
          savedAgain.get(cas)?.delete(`${partition}:${expectRef}`)
          const state = { root: out.checkpointRoot, touched: new Set(touched), ...(unsaved === undefined ? {} : { unsaved }) }
          kept.set(`${partition}:${expectRef}`, state)
          if (kept.size > REPEATED_REMEMBERED) kept.delete(kept.keys().next().value!)
          if (isFinal) finalRoot = out.checkpointRoot
        }
      }
      if (finalRoot === undefined) return null
      return kept.get(key) ?? { root: finalRoot, touched }
    },
  }
  try {
    const before = stepStops.get(stopsKey) ?? []
    // What a stop reads ahead is found through the packages
    if (before.length > 0) await cas.ensureLoadedMany(Object.values(options.packages ?? {}).map(ref => parseCasRef(ref)), readPart).catch(() => undefined)
    const opening = openingNodes.get(openingKey)
    if (opening !== undefined) await cas.ensureLoadedMany([...opening], readPart).catch(() => undefined)
    // Asked for in one request each 128, where the first run waited for one after another
    await cas.ensureLoadedMany(before.flatMap(error => error instanceof MissingContentNodesError ? error.nodes : [error.hash]), readPart).catch(() => undefined)
    for (const error of before) {
      // What cannot be loaded now, the step stops for again if it reads it
      if (await load(error, true).catch(() => false)) stoppedFor.push(error)
    }
    // What a step stops for says what this device holds. Content it lacked is progress each time; a
    // compile or a page may be missing again. Its queries are counted by the step.
    let lost = { hash: '', times: 0 }
    await attempts.sides.prepare()
    for (let stops = 0; stops < 256;) {
      try {
        return await runQuantum(options, { cas, partition: readPart, treeRoot, reads: { entries: {}, dirs: {}, log: [], pure: true } }, queries, attempts)
      } catch (error) {
        // What the step did up to that write is left: it is made again, without the process that came to it
        if (error instanceof AnotherWriter) {
          if (options.live !== undefined) throw new LiveProcessRefusedError('writes')
          if (attempts.held.has(error.pid)) throw new Error('WASI_PROC_V3_WRITER', { cause: error })
          perfCount('wasi-proc-v3.writer-restart')
          attempts.held.set(error.pid, error.account)
          continue
        }
        if (error instanceof PendingContentError) { perfCount('wasi-proc-v3.query-restart'); await error.fetch(); continue }
        if (error instanceof PendingWasmCompileError) { perfCount('wasi-proc-v3.compile-restart'); await error.compile(); stops++; continue }
        if (error instanceof WasmContinuationTrapReplayError) {
          perfCount('wasi-proc-v3.exact-trap-replay')
          continue
        }
        // What the step goes on from is nowhere but in that instance, so nothing else may stand in for it
        if (error instanceof WasmContinuationKeptLostError) { perfCount('wasi-proc-v3.kept-lost-restart'); attempts.keptLost = true; continue }
        // runQuantum fetched the pages already: run the quantum again from its checkpoint
        if (error instanceof WasmContinuationPagesMissingError) { perfCount('wasi-proc-v3.page-restart'); attempts.lazyRestarts++; stops++; continue }
        if (error instanceof PendingProcQueryError) {
          perfCount('wasi-proc-v3.query-restart')
          await answerQuery(error)
          continue
        }
        if (!(error instanceof MissingDependencyError)) throw error
        lost = { hash: error.hash, times: error.hash === lost.hash ? lost.times + 1 : 1 }
        const repeated = repeatedStates.get(cas), at = `${partition}:${String(options.quantum.checkpointRoot)}`
        const own = !attempts.madeAgain && (attempts.unnamed || repeated?.has(at) === true)
        let found = false
        try { found = lost.times <= 8 && await load(error) } catch (cause) { if (!own) throw cause }
        if (!found) {
          // Only the device that made the state again has it, and nothing names it, so its store may have let go of parts: make it again, once
          if (!own) throw error
          repeated?.clear()
          attempts.madeAgain = true
          perfCount('wasi-proc-v3.repeated-state-lost')
          continue
        }
        perfCount('wasi-proc-v3.fault-restart')
        stoppedFor.push(error)
        if (error instanceof MissingContentNodesError) {
          const known = openingNodes.get(openingKey) ?? new Set<string>()
          if (known.size + error.nodes.length <= OPENING_NODES) for (const node of error.nodes) known.add(node)
          openingNodes.delete(openingKey)
          openingNodes.set(openingKey, known)
          if (openingNodes.size > STEPS_REMEMBERED) openingNodes.delete(openingNodes.keys().next().value!)
        }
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

/** A budget of fuel that some processes of a job share: a child's own limit, which its children use too. */
interface FuelBudget { left: number; readonly within: FuelBudget | null }
function* budgetsOf(budget: FuelBudget | null): Generator<FuelBudget> { for (let b = budget; b !== null; b = b.within) yield b }

const NOTHING = new Uint8Array(0)

/** The memory of a process that has called `fork`, for its copy: read where it is until that process goes on. */
interface LentMemory extends ReturnType<typeof lazyMerkleMemory> {
  /** All of it. */
  readonly whole: () => Uint8Array
  /** The copy is copied itself: what it has read is no longer all that anyone asks for. */
  readonly share: () => void
  /** Nobody asks for any of it again. */
  release: () => void
  /** The process goes on, or gives its instance up: what the copy may still ask for is kept. */
  readonly take: () => void
}

/** Where a process goes on from. */
type ProcessFrom =
  | { readonly kind: 'image'; readonly image: KeptImage; readonly links: readonly string[]; readonly key: string; readonly frames?: Uint8Array; readonly noted?: NotedImage }
  | { readonly kind: 'copy'; readonly of: StepProcess }
  | { readonly kind: 'live'; readonly at: KeptState; readonly memory: LiveMemory; readonly held: HeldContinuation | undefined }

/** Of a checkpoint that saved no memory: the one that did last (undefined when `base === null`), the steps since, and what is known of the memory between them. */
interface NotedImage {
  readonly saved: SavedImage | undefined
  readonly touched: Uint8Array | undefined
  /** Kept with the instance (`KeptState`), or made again (`RepeatedState`). */
  readonly kept?: { readonly state: KeptState | KeptJob; readonly snapshot: Uint8Array | undefined; readonly hashes: Uint8Array | undefined; readonly backingBytes?: number }
}

/** A checkpoint that saved the memory: the pages that have not changed since are its. */
interface SavedImage { readonly memoryRoot: string; readonly memoryBytes: number }

/** A thread of a process while another one's globals are in the instance: what a row has of it. No frames: it has not begun. */
interface StoppedThread { readonly entry: string; readonly args: Uint8Array; readonly frames: Uint8Array; readonly globals: Uint8Array }

interface ProcessStart {
  readonly program: WasmContinuationProgram
  readonly entry: string
  readonly args: readonly (number | bigint)[]
  /** Where its program is stored; `linked`: a checkpoint has to bring it, since no package does. `of`: what it can be made of again. */
  readonly source: { readonly ref: string; readonly linked: boolean; readonly of?: PackagedProgram }
  /** What its counter showed when it was copied. */
  readonly base: bigint
}

interface ProcessContext {
  readonly options: ExecuteWasiProcV3QuantumOptions
  readonly attempts: QuantumAttempts
  readonly host: ReturnType<typeof buildQuantumWasiHost> | null
  readonly fuelPolicy: 'lifetime' | 'per-transition'
  readonly maxFuel: number
  readonly stepIndex: number
}

type TurnResult = Awaited<ReturnType<typeof runContinuationParts>>
interface SavedMemory {
  readonly memoryRoot: string
  readonly dirtyPages: number
  readonly snapshot?: Uint8Array
  readonly snapshotHashes?: Uint8Array
}
/** What a copy goes on from: `row` without its memory, which `memory` has. */
interface Lent {
  readonly row: CborValue[]
  readonly used: bigint
  readonly saved: SavedImage | undefined
  readonly touched: Uint8Array | undefined
  readonly memory: LentMemory
  readonly libraries: readonly WasmContinuationProgram[]
}
/** A process that has an instance in this step (`openProcess`). */
interface StepProcess {
  readonly pid: number
  readonly start: ProcessStart
  readonly resident: boolean
  /** A turn of its thread `tid`. */
  /** `taken`: what of its turn it has used in the steps before. */
  readonly run: (tid: number, quantumFuel: number, taken: number) => Promise<TurnResult>
  /** The turn was the last of its thread, and others go on. */
  readonly threadEnded: boolean
  /** The entry that the thread which runs or did last was called by. */
  readonly entered: Pick<ProcessStart, 'entry' | 'args'>
  readonly lend: () => Lent
  readonly saveMemory: () => Promise<SavedMemory>
  readonly stopped: () => Promise<{ readonly row: readonly CborValue[]; readonly linkHash: string | undefined }>
  readonly imageOf: (row: readonly CborValue[], linkHash: string | undefined, memoryRoot: string, stackRoot: string) => KeptImage
  readonly save: () => Promise<SavedMemory & { readonly image: KeptImage; readonly links: readonly string[] }>
  readonly park: (key: string, memory: Partial<SavedMemory>, state?: KeptState | KeptJob) => void
  /** Before it is parked with nothing saved: the pages that only the process it was copied from has are put in. */
  readonly fill: () => Promise<void>
  readonly touchedNow: () => Uint8Array | undefined
  readonly keptImage: () => Uint8Array | undefined
  readonly keptHashes: () => Uint8Array | undefined
  readonly prevLink: Uint8Array | undefined
  readonly used: bigint
  readonly result: TurnResult | undefined
  readonly resumedBytes: number
  readonly workingSet: WorkingSet | undefined
  readonly lazy: boolean
  readonly savedImage: SavedImage | undefined
  /** The Merkle memory image in CAS that untouched pages of this instance still match. */
  readonly backingImage: SavedImage | undefined
  /** The memory of its instance. */
  readonly bytes: number
  /** It ended. */
  readonly close: () => void
}

/** The frames that a checkpoint names. */
async function readFrames(cas: ContentAddressedStore, readPart: CasPartition | 'any', program: WasmContinuationProgram, ref: string): Promise<Uint8Array> {
  const stackHash = parseCasRef(ref)
  let frames: Uint8Array | null
  try {
    frames = await readBlobDag(cas, stackHash, readPart, { canonical: true, maxBytes: maxFrameBytes(program) })
  } catch (error) {
    if (error instanceof CasMissingNodeError) return missingInTree(stackHash)(error.hash)
    if (error instanceof Error && /^CAS_BLOB_(CANONICAL_INVALID|READ_LIMIT_EXCEEDED)$/u.test(error.message)) throw new InvalidCheckpointError()
    throw error
  }
  return frames ?? missingInTree(stackHash)(stackHash)
}
/** What the runtime goes on from. */
const rowOf = (image: KeptImage, memory: Uint8Array, frames: Uint8Array, link?: Uint8Array): CborValue[] => [
  WASM_CONTINUATION_CHECKPOINT, image.commitment, image.entry, image.args, image.fuelPolicy, BigInt(image.maxFuel), BigInt(image.quantumFuel),
  BigInt(image.index), BigInt(image.cumulativeFuelUsed), memory, frames, image.globals, ...(link !== undefined ? [link] : []),
]

/**
 * One process of a step: it takes turns in its instance, and is saved once, when the step ends or its instance makes room for
 * others (docs/WASI_PROCESSES.md, "A long-running job").
 */
async function openProcess(context: ProcessContext, pid: number, start: ProcessStart, from: ProcessFrom | null): Promise<StepProcess> {
  const { options, attempts, host, fuelPolicy, maxFuel, stepIndex } = context, { cas, partition } = options
  const { program, entry, args, base } = start
  const readPart: CasPartition | 'any' = partition === 'public' ? 'public' : 'any'
  const resident = program.format === WASM_CONTINUATION_RESIDENT_TRANSFORM
  const invalid = (): never => { throw new InvalidCheckpointError() }
  const lazily = resident && options.memory !== 'eager' && attempts.lazyRestarts < MAX_LAZY_RESTARTS

  let row: CborValue[] | undefined
  /** The thread that runs or did last, which `row` or its result has; 0 once that has ended. The others are in `threads`. */
  let current = pid
  const threads = new Map<number, StoppedThread>()
  const takes = (name: string): readonly ContinuationNumericType[] => program.entries.find(e => e.name === name)?.params ?? invalid()
  let used = 0n, resumedBytes = 0, turns = 0
  let res: TurnResult | undefined
  /** The last image that was saved of its memory. */
  let saved: SavedImage | undefined
  /** The Merkle image in CAS that untouched pages of this instance come from. */
  let backing: SavedImage | undefined
  let lazyMemory: ReturnType<typeof lazyMerkleMemory> | undefined
  let prevMemory: PreviousMemory | null = null
  /** Where the memory it goes on from is not the saved one: the image that one left. */
  let againstSaved: PreviousMemory | undefined
  /** After a lazy resume: the pages the run never touched (`absent` of the runtime's result). */
  let untouched: Uint8Array | undefined
  /** Pages that may have changed since the saved image, before this step; undefined: any. */
  let touchedBefore: Uint8Array | undefined
  let warmKey: string | undefined, warmSnapshot: Uint8Array | undefined, warmHashes: Uint8Array | undefined
  /** What `warmSnapshot` is an image of. */
  let snapshotOf: 'resumed' | 'saved' | 'none' = 'resumed'
  let prevLink: Uint8Array | undefined
  /** Of a noted step: the instance that alone has the memory. The first turn goes on in it, or the step begins again. */
  let keptInstance: { readonly state: KeptState | KeptJob; readonly imageBytes: number } | undefined
  let lent: LentMemory | undefined
  /** The instance of a live process, for its first turn. */
  let heldBefore: HeldContinuation | undefined
  const storedLibraries = new Map<string, WasmContinuationProgram>()
  /** The copies that read their memory here. */
  const loans = new Set<LentMemory>()

  /** The image that `saved` names, for pages that a step between it and now may have changed. */
  const comparedToSaved = (image: SavedImage, known: boolean, pages: ReturnType<typeof lazyMerkleMemory>, snapshot?: Uint8Array, hashes?: Uint8Array): PreviousMemory => ({
    byteLength: image.memoryBytes, ...(snapshot === undefined ? {} : { image: snapshot }),
    unchanged: (offset, page) => {
      const index = offset / CHECKPOINT_PAGE_SIZE
      const same = touchedBefore !== undefined && touchedBefore[index] !== 1 && (known ? untouched !== undefined && untouched[index] !== 0 : prevMemory!.unchanged(offset, page) === true)
      if (same) return true
      if (snapshot !== undefined && offset + page.length <= snapshot.byteLength) return equalBytes(snapshot.subarray(offset, offset + page.length), page)
      if (hashes !== undefined && (index + 1) * PAGE_MARK_BYTES <= hashes.byteLength) return equalBytes(hashes.subarray(index * PAGE_MARK_BYTES, (index + 1) * PAGE_MARK_BYTES), pageMark(page))
      return pages.matches(index, page)
    },
  })

  if (from?.kind === 'copy') {
    const parent = from.of.lend()
    row = [...parent.row]
    ;({ used, saved, touched: touchedBefore } = parent)
    backing = saved
    lent = parent.memory
    prevLink = row[12] as Uint8Array | undefined
    for (const side of parent.libraries) storedLibraries.set(side.sourceHash, side)
    if (lazily) lazyMemory = lent
    if (saved !== undefined) againstSaved = comparedToSaved(saved, true, lazyMerkleMemory(cas, saved.memoryRoot, saved.memoryBytes, partition, options.fetchNodes))
    snapshotOf = 'none'
  } else if (from?.kind === 'live') {
    const { image, frames } = from.at
    ;({ memory: lazyMemory, held: heldBefore } = from)
    resumedBytes = image.memoryBytes
    current = host!.schedule.threadsOf(pid)[0]!
    used = BigInt(image.cumulativeFuelUsed)
    row = rowOf(image, NOTHING, frames)
  } else if (from !== null) {
    const { image, links, key, frames: kept, noted } = from
    const unbackedWarm = noted?.kept !== undefined && image.memoryRoot === ''
    if ((!unbackedWarm && (!CAS_REF_RE.test(image.memoryRoot) || (kept === undefined && !CAS_REF_RE.test(image.stackRoot)))) || !Number.isSafeInteger(image.memoryBytes) || !/^[0-9]{1,20}$/u.test(image.cumulativeFuelUsed)) invalid()
    // What it names comes with it, or it cannot be read on every device
    if (noted?.kept === undefined && [image.memoryRoot, image.stackRoot, image.linkRoot].some(root => root !== undefined && !links.includes(root.slice('cas:sha256-'.length)))) invalid()
    const { memoryBytes } = image
    resumedBytes = memoryBytes
    saved = noted !== undefined ? noted.saved : { memoryRoot: image.memoryRoot, memoryBytes }
    backing = unbackedWarm ? undefined : { memoryRoot: image.memoryRoot, memoryBytes: noted?.kept?.backingBytes ?? (saved !== undefined && image.memoryRoot === saved.memoryRoot ? saved.memoryBytes : memoryBytes) }
    touchedBefore = noted === undefined ? new Uint8Array(Math.ceil(memoryBytes / CHECKPOINT_PAGE_SIZE)) : noted.touched
    // Scope warm reuse by verifying this CAS actually holds the checkpoint's memoryRoot node
    // (safe across fresh reducer-worker CAS proxies and branch overlays, while never bypassing
    // missing-node checks on a cold replica that lacks the checkpoint's memory image).
    // For a kept warm instance of a `base: null` noted step, no CAS memory image exists yet;
    // `readStanding` already verified the noted checkpoint node in `cas`.
    const held = unbackedWarm ? true : (await cas.get(parseCasRef(image.memoryRoot), readPart)) !== null
    if (noted?.kept !== undefined) keptInstance = { state: noted.kept.state, imageBytes: memoryBytes }
    if (held) {
      warmKey = key
      if (noted?.kept === undefined) warmSnapshot = peekWarmContinuationSnapshot(image.commitment, key, memoryBytes)
      warmHashes = noted?.kept !== undefined ? noted.kept.hashes : warmSnapshot === undefined ? peekWarmContinuationSnapshotHashes(image.commitment, key, memoryBytes) : undefined
    }
    let memory: Uint8Array | undefined
    if (unbackedWarm) {
      // Every page is already resident in the parked warm instance; nothing to load lazily from CAS.
      prevMemory = null
    } else if (lazily) {
      const lazy = lazyMemory = lazyMerkleMemory(cas, image.memoryRoot, memoryBytes, partition, options.fetchNodes, held)
      prevMemory = { byteLength: memoryBytes, unchanged: (offset, page) => untouched?.[offset / CHECKPOINT_PAGE_SIZE] !== 0 || lazy.matches(offset / CHECKPOINT_PAGE_SIZE, page) }
    } else {
      memory = warmSnapshot ?? await readMerkleMemory(cas, image.memoryRoot, memoryBytes, partition, options.fetchNodes)
      const whole = memory
      prevMemory = { byteLength: whole.byteLength, image: whole, unchanged: (offset, page) => equalBytes(whole.subarray(offset, offset + page.length), page) }
    }
    const framesAt = async (ref: string): Promise<Uint8Array> => readFrames(cas, readPart, program, ref)
    const frames = kept ?? await framesAt(image.stackRoot)
    if (image.threads !== undefined) {
      const ids = host?.schedule.threadsOf(pid) ?? []
      if (image.threads.length + 1 !== ids.length || image.threads.some(({ tid, stackRoot }, i) => tid !== ids[i + 1] || !CAS_REF_RE.test(stackRoot) || !links.includes(parseCasRef(stackRoot)))) invalid()
      current = ids[0]!
      for (const { tid, argsBase64, stackRoot, globalsBase64 } of image.threads) threads.set(tid, { entry: THREAD_START, args: base64ToBytes(argsBase64), frames: await framesAt(stackRoot), globals: base64ToBytes(globalsBase64) })
    } else if (host !== null) {
      const ids = host.schedule.threadsOf(pid)
      if (ids.length !== 1) invalid()
      current = ids[0]!
    }
    used = BigInt(image.cumulativeFuelUsed)
    if (image.linkRoot !== undefined) {
      if (!CAS_REF_RE.test(image.linkRoot)) invalid()
      const linkHash = parseCasRef(image.linkRoot), linkNode = await cas.get(linkHash, readPart)
      if (linkNode === null) throw new MissingDependencyError(linkHash, 'cas')
      let loaded: CborValue
      try {
        loaded = assertCanonicalCbor(linkNode.bytes, {
          ...DEFAULT_DECODE_LIMITS, maxBytes: MAX_LINK_BYTES + 128 * MAX_LOADED_MODULES, maxBlobBytes: MAX_LINK_BYTES,
          maxArrayItems: Math.max(DEFAULT_DECODE_LIMITS.maxArrayItems, MAX_LOADED_MODULES + 1),
        })
      } catch { return invalid() }
      const refs = Array.isArray(loaded) && loaded.length === 2 && loaded[0] instanceof Uint8Array && Array.isArray(loaded[1]) ? loaded[1] as CborValue[] : null
      if (refs === null || refs.length > MAX_LOADED_MODULES || refs.some(ref => typeof ref !== 'string' || !CAS_REF_RE.test(ref) || !linkNode.links.includes(parseCasRef(ref)))) return invalid()
      prevLink = (loaded as CborValue[])[0] as Uint8Array
      for (const ref of refs as string[]) {
        const side = await readContinuationProgram(cas, ref, readPart)
        await precompileSideModule(side)
        storedLibraries.set(side.sourceHash, side)
      }
    }
    // A lazy resume fills memory from `lazyMemory` instead
    row = rowOf(image, memory ?? NOTHING, frames, prevLink)
    if (noted !== undefined) {
      if (saved !== undefined) {
        // What the memory is saved against is the last saved image, not the one this step goes on from
        const pages = lazyMemory !== undefined && saved.memoryRoot === image.memoryRoot ? lazyMemory : lazyMerkleMemory(cas, saved.memoryRoot, saved.memoryBytes, partition, options.fetchNodes)
        againstSaved = comparedToSaved(saved, noted.kept !== undefined, pages, noted.kept?.snapshot, noted.kept?.hashes)
        snapshotOf = noted.kept === undefined ? 'none' : 'saved'
        if (noted.kept?.snapshot !== undefined) warmSnapshot = noted.kept.snapshot
      } else {
        snapshotOf = 'none'
      }
    }
  }
  // In a public domain the first steps stay in the checked form: the pages they touch are the advice
  // for the next device's cold start
  // A live process stays there too: the checks say which pages a step touched
  const preferUnguardedWarm = resident && options.live === undefined && options.memory !== 'eager' && (partition !== 'public' || stepIndex >= 2)
  const emittedBuilds = attempts.emitted

  const hasThreads = program.entries.some(({ name, params }) => name === THREAD_START && params.join() === 'i32,i32')
  let threadEnded = false
  /** How the thread that `row` has was entered. */
  const enteredBy = (row: readonly CborValue[] | undefined): Pick<ProcessStart, 'entry' | 'args'> => {
    if (row === undefined) return { entry, args }
    const name = row[2] as string
    return { entry: name, args: decodeArgs(takes(name), row[3] as Uint8Array) }
  }

  let pagePauses = 0, pausedAt = -1
  /** Pages this device holds are loaded while the program waits. For others it goes on past them and ends with all it lacks, which are then asked for at once. */
  const loadPages = (pages: readonly number[]): Promise<readonly number[]> | null => {
    const memory = lazyMemory
    if (memory === undefined || pages[0] === pausedAt) return null
    pausedAt = pages[0]!
    perfCount('wasi-proc-v3.page-pause')
    const blocks = blocksOf(pages, lazyBlockPages(pagePauses++ >> 1), Math.ceil(memory.byteLength / CHECKPOINT_PAGE_SIZE))
    return memory.fetch(blocks, true).then(() => blocks)
  }

  /** One turn of the thread `tid` of at most about `quantumFuel`, from where it is. */
  const run = async (tid: number, quantumFuel: number, taken: number): Promise<TurnResult> => {
    for (const loan of loans) loan.take()
    loans.clear()
    let held: HeldContinuation | undefined
    if (res?.status === 'suspended') {
      held = res.hold?.()
      if (held === undefined) throw new Error('WASI_PROC_V3_TURN')
      row = [...res.row.slice(0, 9), NOTHING, ...res.row.slice(10)]
    } else {
      held = heldBefore
      heldBefore = undefined
    }
    if (lent !== undefined && !lazily && res === undefined) row![9] = lent.whole()
    if (tid !== current) {
      const next = threads.get(tid) ?? invalid()
      if (current !== 0) threads.set(current, stoppedAt(row!))
      threads.delete(tid)
      row = turnedTo(row!, next)
      current = tid
    }
    threadEnded = false
    const { entry, args } = enteredBy(row)
    host?.begin(pid, tid, used, base, hasThreads, taken)
    turns++
    const trapsAt = attempts.traps.get(pid), exact = trapsAt !== undefined || (attempts.traps.size > 1 && pid > 1)
    // Neither run would use the kept instance, and the image its state names is older than it
    if (held === undefined && keptInstance !== undefined && (warmKey === undefined || exact)) throw new WasmContinuationKeptLostError()
    try {
      res = await runContinuationParts(program, {
        entry, args, fuelPolicy, maxFuel, quantumFuel, borrowMemory: true, ...(hasThreads && host !== null ? { thread: { ends: (returned: boolean) => (entry !== '_start' || !returned) && threads.size + host.begun().length > 0 } } : {}),
        ...(held !== undefined ? { held } : warmKey !== undefined && !exact ? { warmCheckpointKey: warmKey, ...(keptInstance === undefined ? {} : { keptInstance }) } : {}),
        ...(preferUnguardedWarm ? { preferUnguardedWarm: true } : {}),
        ...(emittedBuilds !== undefined ? { emittedBuilds } : {}),
        ...(exact ? { exactTrap: true } : {}), ...(trapsAt === turns ? { expectTrap: true } : {}),
        ...(lazyMemory !== undefined ? { lazyMemory } : {}),
        ...(host !== null ? {
          extraImports: host.imports(pid), onMemory: host.bindMemory, onStart: host.take, onStop: host.give, shouldYield: host.shouldYield, boundarySignal: host.boundarySignal, nextSignal: host.nextSignal,
          loadMissing: (error: unknown) => error instanceof WasmContinuationPagesMissingError ? loadPages(error.pages) : attempts.loadMissing(error),
          linking: {
            readFile: host.readFile, cwd: host.cwd, libraryPath: host.libraryPath,
            build: side => attempts.sides.take(program, side), stored: hash => storedLibraries.get(hash),
          },
        } : {}),
      }, row)
    } catch (error) {
      if (error instanceof WasmContinuationTrapReplayError) {
        if (trapsAt !== undefined) throw new HostFaultError('wasm continuation: trap replay repeated', { cause: error })
        attempts.traps.set(pid, turns)
      }
      if (error instanceof WasmContinuationPagesMissingError && lazyMemory !== undefined) {
        // Fetch every page the attempt missed, with the rest of its block, for the next attempt
        // (docs/LAZY_MEMORY.md). Blocks start at 64 KiB and double with each restart of the step,
        // so a run that keeps missing reaches the whole image in a few requests.
        await lazyMemory.fetch(blocksOf(error.pages, lazyBlockPages(attempts.lazyRestarts), Math.ceil(lazyMemory.byteLength / CHECKPOINT_PAGE_SIZE)))
        // A node nobody brought is a fault of its own, which the caller fetches
        for (const page of error.pages) lazyMemory.page(page)
      }
      throw error
    }
    used = res.cumulativeFuelUsed
    untouched = res.absent
    host?.pause(res.quantumFuelUsed)
    for (const { tid, arg, globals } of host?.begun() ?? []) threads.set(tid, { entry: THREAD_START, args: encodeArgs(takes(THREAD_START), [tid, arg]), frames: NOTHING, globals })
    if (res.status === 'suspended' && (res.row[10] as Uint8Array).length === 0) {
      threadEnded = true
      current = 0
    }
    return res
  }

  /** By page: 1 where the memory may differ from the saved one; undefined: any page may. */
  const touchedNow = (): Uint8Array | undefined => {
    if (res === undefined) return touchedBefore
    if (res.absent === undefined || touchedBefore === undefined) return undefined
    const touched = new Uint8Array(Math.ceil(res.memory.byteLength / CHECKPOINT_PAGE_SIZE)).fill(1, res.absent.length)
    touched.set(touchedBefore)
    res.absent.forEach((flag, page) => { if (flag === 0) touched[page] = 1 })
    return touched
  }

  /** What a copy goes on from. */
  const lend = (): Lent => {
    if (res?.status !== 'suspended' || current === 0) throw new Error('WASI_PROC_V3_LEND')
    lent?.share()
    const { memory, loaded } = res, below = lazyMemory, touched = touchedNow(), read = new Set<number>()
    let shared = false
    /** After `take`. */
    let kept: Map<number, Uint8Array> | undefined, whole: Uint8Array | undefined
    const at = (page: number): Uint8Array => memory.subarray(page * CHECKPOINT_PAGE_SIZE, (page + 1) * CHECKPOINT_PAGE_SIZE)
    const page = (index: number): Uint8Array => {
      if (kept === undefined && loaded?.[index] !== 0) return at(index)
      return kept?.get(index) ?? (below !== undefined && index * CHECKPOINT_PAGE_SIZE < below.byteLength ? below.page(index) : new Uint8Array(CHECKPOINT_PAGE_SIZE))
    }
    const image: LentMemory = {
      byteLength: memory.byteLength, page,
      read: (index, out) => {
        try { out.set(page(index)) } catch (error) { if (error instanceof MissingDependencyError) return false; throw error }
        read.add(index)
        return true
      },
      fetch: async (pages, here) => { await below?.fetch(pages.filter(p => kept?.has(p) !== true && loaded?.[p] === 0 && p * CHECKPOINT_PAGE_SIZE < below.byteLength), here) },
      matches: (index, bytes) => equalBytes(page(index), bytes),
      whole: () => whole ?? memory,
      share: () => { shared = true },
      release: () => { loans.delete(image) },
      take: () => {
        if (!resident) { whole = memory.slice(); return }
        const pages = new Map<number, Uint8Array>()
        for (let index = 0; index * CHECKPOINT_PAGE_SIZE < memory.byteLength; index++) {
          // What it has read it has, and what nobody touched is in the image below
          if ((!shared && read.has(index)) || loaded?.[index] === 0 || (below !== undefined && touched !== undefined && touched[index] !== 1)) continue
          const bytes = at(index)
          if (below !== undefined || bytes.some(b => b !== 0)) pages.set(index, bytes.slice())
        }
        kept = pages
      },
    }
    loans.add(image)
    return {
      row: [...res.row.slice(0, 9), NOTHING, ...res.row.slice(10)] as CborValue[], used, saved, touched, memory: image,
      libraries: [...storedLibraries.values(), ...res.libraries ?? []],
    }
  }

  let workingSet: WorkingSet | undefined
  const keptImage = (): Uint8Array | undefined => snapshotOf === 'none' ? undefined : warmSnapshot
  const keptHashes = (): Uint8Array | undefined => snapshotOf === 'none' ? undefined : warmHashes
  /** Store what changed of the memory since it was last saved. */
  const saveMemory = async (): Promise<SavedMemory> => {
    if (res === undefined) throw new Error('WASI_PROC_V3_SAVE')
    const { memory, loaded, absent } = res, ranUnguarded = lazyMemory !== undefined && absent === undefined && preferUnguardedWarm
    if (lazyMemory !== undefined && absent === undefined && !ranUnguarded) throw new Error('WASI_PROC_V3_LAZY_MEMORY_RESULT')
    if (ranUnguarded && lent === undefined) {
      const snap = warmSnapshot, hashes = warmHashes, lazy = lazyMemory!
      if (snap !== undefined) prevMemory = { byteLength: snap.byteLength, image: snap, unchanged: (offset, page) => equalBytes(snap.subarray(offset, offset + page.length), page) }
      else if (hashes !== undefined) {
        prevMemory = {
          byteLength: hashes.byteLength / PAGE_MARK_BYTES * CHECKPOINT_PAGE_SIZE,
          unchanged: (offset, page) => {
            const p = offset / CHECKPOINT_PAGE_SIZE
            return equalBytes(hashes.subarray(p * PAGE_MARK_BYTES, (p + 1) * PAGE_MARK_BYTES), pageMark(page))
          },
        }
      } else prevMemory = { byteLength: lazy.byteLength, unchanged: (offset, page) => lazy.matches(offset / CHECKPOINT_PAGE_SIZE, page) }
    }
    // A page that changed after the saved image (or any unloaded page when `saved === undefined`) may be neither in that nor, before the program touches it, in the instance
    if ((againstSaved !== undefined || lent !== undefined || saved === undefined) && lazyMemory !== undefined && loaded !== undefined) {
      const owed: number[] = []
      loaded.forEach((there, page) => { if (there === 0 && (saved === undefined || touchedBefore === undefined || touchedBefore[page] === 1)) owed.push(page) })
      if (owed.length > 0) await lazyMemory.fetch(owed)
      for (const page of owed) memory.set(lazyMemory.page(page), page * CHECKPOINT_PAGE_SIZE)
    }
    const { rootRef: memoryRoot, dirty } = await writeDirtyMerkleMemory(cas, saved?.memoryRoot ?? null, saved === undefined ? null : (againstSaved ?? prevMemory), memory, partition)
    const image = keptImage(), priorHashes = keptHashes()
    const fullyLoaded = loaded === undefined || loaded.every(v => v === 1)
    const keepsSnapshot = res.status === 'suspended' && res.parkWarmInstance !== undefined && (!resident || options.memory === 'eager' || (preferUnguardedWarm && fullyLoaded))
    let snapshot: Uint8Array | undefined, snapshotHashes: Uint8Array | undefined
    if (keepsSnapshot) {
      if (memory.byteLength > snapshotMemoryCapBytes()) {
        // Of so much memory no second copy is kept: a mark for each page says whether it changed
        const pages = memory.byteLength / CHECKPOINT_PAGE_SIZE, hashes = new Uint8Array(pages * PAGE_MARK_BYTES)
        const kept = priorHashes !== undefined && priorHashes.byteLength <= hashes.byteLength ? priorHashes : undefined
        if (kept !== undefined) hashes.set(kept)
        const mark = (page: number): void => { hashes.set(pageMark(memory.subarray(page * CHECKPOINT_PAGE_SIZE, (page + 1) * CHECKPOINT_PAGE_SIZE)), page * PAGE_MARK_BYTES) }
        if (kept !== undefined) for (const page of dirty) mark(page)
        for (let page = kept === undefined ? 0 : kept.byteLength / PAGE_MARK_BYTES; page < pages; page++) mark(page)
        snapshotHashes = hashes
      } else if (image !== undefined && image.byteLength <= memory.byteLength) {
        snapshot = image
        if (image.byteLength < memory.byteLength) {
          snapshot = new Uint8Array(memory.byteLength)
          snapshot.set(image, 0)
        }
        for (const page of dirty) {
          const off = page * CHECKPOINT_PAGE_SIZE
          snapshot.set(memory.subarray(off, Math.min(off + CHECKPOINT_PAGE_SIZE, memory.byteLength)), off)
        }
      } else if (memory.byteLength > 0) snapshot = memory.slice()
    } else if (!resident && memory.byteLength > 0) {
      keepCachedMemoryImage(cas, `${partition}:${parseCasRef(memoryRoot)}:${memory.byteLength}`, memory.slice())
    }
    // What a resident program touched, for prefetching a later resume: pages filled, then pages written.
    // Without page checks nothing is known of the first, and readers keep the last advice there was; a
    // repeated step (`expect`) says which pages it changed all the same.
    if (resident && lent === undefined && (!ranUnguarded || options.expect !== undefined)) {
      const pages = new Set<number>()
      absent?.forEach((flag, page) => { if (flag === 0) pages.add(page) })
      for (const page of dirty) pages.add(page)
      workingSet = { from: saved === undefined ? null : parseCasRef(saved.memoryRoot), to: [parseCasRef(memoryRoot)], pages: [...pages] }
    }
    return { memoryRoot, dirtyPages: dirty.length, ...(snapshot === undefined ? {} : { snapshot }), ...(snapshotHashes === undefined ? {} : { snapshotHashes }) }
  }

  /** The row where it stopped, and the libraries it has loaded, stored. */
  const stopped = async (): Promise<{ readonly row: readonly CborValue[]; readonly linkHash: string | undefined }> => {
    if (res?.status !== 'suspended') throw new Error('WASI_PROC_V3_SAVE')
    canonicalInvariant(canonicalCborSize(res.row) <= program.maxMemoryBytes + maxFrameBytes(program) + 65_536 + (1 << 22), 'CBOR_LIMIT_EXCEEDED', 'CBOR input exceeds byte limit')
    // The loaded set and the side module programs it runs, which the checkpoint links.
    // Whichever thread ran last: the image is that of the first
    const first = Math.min(...threads.keys(), current === 0 ? Infinity : current), { row } = first === current ? res : { row: turnedTo(res.row, threads.get(first)!) }
    if (!(res.row[12] instanceof Uint8Array)) return { row, linkHash: undefined }
    const libraries = await Promise.all((res.libraries ?? []).map(side => putWasmContinuationProgram(cas, side, partition)))
    return { row, linkHash: await asMade(cas).put(encodeCanonicalCbor([res.row[12], libraries]), libraries.map(parseCasRef), partition) }
  }
  // A step counts as one, however many turns it has
  const imageOf = (row: readonly CborValue[], linkHash: string | undefined, memoryRoot: string, stackRoot: string): KeptImage => ({
    commitment: row[1] as string, entry: row[2] as string, args: row[3] as Uint8Array, fuelPolicy: row[4] as 'lifetime' | 'per-transition',
    maxFuel: Number(row[5]), quantumFuel: Number(row[6]), index: String(stepIndex + 1), cumulativeFuelUsed: (row[8] as bigint).toString(),
    memoryRoot, memoryBytes: res!.memory.byteLength, stackRoot, globals: row[11] as Uint8Array,
    ...(linkHash !== undefined ? { linkRoot: casRef(linkHash) } : {}),
  })
  /** Saved whole: what a checkpoint has of it, with what that links. */
  const save = async (): Promise<SavedMemory & { readonly image: KeptImage; readonly links: readonly string[] }> => {
    const { row, linkHash } = await stopped(), memory = await saveMemory()
    const all = new Map([...threads, ...(current === 0 ? [] : [[current, stoppedAt((res as Extract<TurnResult, { status: 'suspended' }>).row)] as const])]), others: NonNullable<StoredImage['threads']>[number][] = [], stacks: string[] = []
    for (const tid of [...all.keys()].sort((a, b) => a - b).slice(1)) {
      const thread = all.get(tid)!, { hash } = await putBlobDag(asMade(cas), thread.frames, partition)
      others.push({ tid, argsBase64: bytesToBase64(thread.args), stackRoot: casRef(hash), globalsBase64: bytesToBase64(thread.globals) })
      stacks.push(hash)
    }
    const { hash: stackHash } = await putBlobDag(asMade(cas), row[10] as Uint8Array, partition)
    return { ...memory, image: { ...imageOf(row, linkHash, memory.memoryRoot, casRef(stackHash)), ...(others.length > 0 ? { threads: others } : {}) }, links: [...new Set([parseCasRef(memory.memoryRoot), stackHash, ...stacks, ...(linkHash !== undefined ? [linkHash] : [])])] }
  }
  /** Put in by `fill`. */
  let filled: readonly number[] = []
  const fill = async (): Promise<void> => {
    if (lent === undefined || lazyMemory === undefined || res?.loaded === undefined) return
    const touched = touchedNow(), owed: number[] = []
    res.loaded.forEach((there, page) => { if (there === 0 && (saved === undefined || touched === undefined || touched[page] === 1)) owed.push(page) })
    if (owed.length > 0) await lazyMemory.fetch(owed)
    for (const page of owed) res.memory.set(lazyMemory.page(page), page * CHECKPOINT_PAGE_SIZE)
    filled = owed
  }
  /** Keep its instance under `key`, which stands for where it is. `memory`: what was saved, where it was. */
  const park = (key: string, { memoryRoot, snapshot, snapshotHashes }: Partial<SavedMemory>, state?: KeptState | KeptJob): void => {
    if (res?.status !== 'suspended') return
    for (const loan of loans) loan.take()
    loans.clear()
    lent?.release()
    res.parkWarmInstance?.(key, snapshot, state, snapshotHashes)
    markWarmContinuationResident(programCommitment(program), key, filled)
    // The rest of what it saved — or on a noted step, the untouched pages still matching the
    // backing image below `backing.memoryBytes` — is loaded while it waits, from this device's
    // store and from the host via `fetchNodes` when pages live only remotely, so that it soon
    // runs without page checks. Every page touched, written or grown since the backing image is
    // already marked resident (`1`) in `entry.residentPages` and is skipped by hydration.
    const hydrateRoot = memoryRoot ?? backing?.memoryRoot
    const hydrateBytes = memoryRoot !== undefined ? res.memory.byteLength : backing?.memoryBytes
    if (preferUnguardedWarm && hydrateRoot !== undefined && hydrateBytes !== undefined && res.absent !== undefined) {
      const fetchBg = options.fetchNodes === undefined ? undefined : async (hashes: readonly string[]) => {
        if (!isWarmContinuationParked(program, key)) return
        await options.fetchNodes!(hashes)
      }
      const rest = lazyMerkleMemory(cas, hydrateRoot, hydrateBytes, partition, fetchBg, true)
      void hydrateWarmContinuation(program, key, rest, emittedBuilds).catch(() => undefined)
    }
  }
  return {
    pid, start, resident, run, lend, saveMemory, stopped, imageOf, save, park, fill, touchedNow, keptImage, keptHashes,
    get threadEnded() { return threadEnded }, get entered() { return enteredBy(res?.status === 'suspended' ? res.row : row) }, get used() { return used }, get result() { return res }, get resumedBytes() { return resumedBytes }, get workingSet() { return workingSet },
    get lazy() { return lazyMemory !== undefined }, prevLink, get savedImage() { return saved }, get backingImage() { return backing },
    close: (): void => {
      for (const loan of loans) loan.take()
      lent?.release()
    },
    get bytes() { return res?.memory.byteLength ?? 0 },
  }
}

const THREAD_START = 'wasi_thread_start'
const stoppedAt = (row: readonly CborValue[]): StoppedThread => ({ entry: row[2] as string, args: row[3] as Uint8Array, frames: row[10] as Uint8Array, globals: row[11] as Uint8Array })
const turnedTo = (row: readonly CborValue[], { entry, args, frames, globals }: StoppedThread): CborValue[] => [...row.slice(0, 2), entry, args, ...row.slice(4, 10), frames, globals, ...row.slice(12)]

/** What a process starts is no program, or one that no continuation can be made of. */
const NOT_A_PROGRAM = 45

/** Continuation programs made here for processes that started them, by build key. */
const startedBuilds = new Map<string, WasmContinuationProgram>()
/** Those taken instead, with the stored program each came from: a run gets one only when its own pins or builds name it again. */
const takenStartedBuilds = new Map<string, { readonly root: string; readonly program: WasmContinuationProgram }>()
const MAX_STARTED_BUILDS = 32
/** The SHA-256 of the programs of these, by where their bytes are stored: a compiler of 88 MB is not read and hashed at each start. */
const startedSources = new Map<string, string>()

/**
 * The continuation program of the program that `read` gives: the same on every device, whoever makes it. Null for one that has none.
 * `said`: its SHA-256 as a checkpoint has it, whose reader compares what this gives with the program that the checkpoint names.
 */
async function startedProgram(options: ExecuteWasiProcV3QuantumOptions, { read, blob, maxMemoryBytes }: Pick<QuantumProgram, 'read' | 'blob' | 'maxMemoryBytes'>, said?: string): Promise<{ readonly program: WasmContinuationProgram; readonly ref: string } | null> {
  const { cas, partition, builds } = options, readPart: CasPartition | 'any' = partition === 'public' ? 'public' : 'any'
  const compile: WasmContinuationCompileOptions = { maxMemoryBytes, allowWasi: true, polls: 'io+fuel', residency: true }
  let sourceHash = said ?? (blob === undefined ? undefined : startedSources.get(blob)), source: Uint8Array | null | undefined
  if (sourceHash === undefined) {
    perfCount('wasi-proc-v3.program-read')
    source = read()
    if (source === null) return null
    sourceHash = await sha256HexAsync(source)
    if (blob !== undefined) {
      startedSources.set(blob, sourceHash)
      if (startedSources.size > MAX_STARTED_BUILDS) startedSources.delete(startedSources.keys().next().value!)
    }
  }
  const key = continuationBuildKey(sourceHash, compile), pinned = options.pinnedBuilds?.get(key)
  let program = startedBuilds.get(key)
  if (program === undefined) {
    const found = builds === undefined ? pinned : await builds.find(key, pinned)
    if (found !== undefined) {
      const ref = CAS_REF_RE.test(found) ? found : casRef(found)
      const taken = takenStartedBuilds.get(key)
      try {
        const stored = taken?.root === ref ? taken.program : await readContinuationProgram(cas, ref, readPart, true)
        if (isContinuationBuildOf(stored, sourceHash, compile)) {
          program = stored
          takenStartedBuilds.delete(key)
          takenStartedBuilds.set(key, { root: ref, program })
          if (takenStartedBuilds.size > MAX_STARTED_BUILDS) takenStartedBuilds.delete(takenStartedBuilds.keys().next().value!)
        }
      } catch (error) {
        if (error instanceof MissingDependencyError && ref !== pinned && await cas.get(parseCasRef(ref), 'any') === null) throw error
      }
    }
    if (program === undefined) {
      source ??= read()
      // What a checkpoint says of a program is no key for another one
      if (source === null || (said !== undefined && await sha256HexAsync(source) !== said)) return null
      perfCount('wasi-proc-v3.program-built')
      let stored: Promise<string> | undefined
      try {
        program = await compileWasmContinuation(source, compile, options.workers === undefined ? undefined : works => options.workers!.emit(works))
        // The engine compiles beside this thread, which stores the program meanwhile: seconds each for a compiler
        stored = putWasmContinuationProgram(cas, program, partition)
        await Promise.all([precompileWasmContinuation(program), stored.catch(() => undefined)])
      } catch (error) {
        await stored?.catch(() => undefined)
        // One that would crash before its first instruction is none either
        if (isModuleRefusal(error) || error instanceof CanonicalError || (error instanceof WasmContinuationFailure && error.code === 'WASM_CONTINUATION_GUEST_TRAP')) return null
        throw error
      }
      await builds?.built(key, await stored, WASM_CONTINUATION_BUILD_FORMAT)
      startedBuilds.set(key, program)
      if (startedBuilds.size > MAX_STARTED_BUILDS) startedBuilds.delete(startedBuilds.keys().next().value!)
    }
  }
  return { program, ref: await putWasmContinuationProgram(cas, program, partition) }
}

/** What a checkpoint names, or undefined where it is none. */
async function readCheckpointState(cas: ContentAddressedStore, readPart: CasPartition | 'any', header: Partial<StoredMerkleCheckpoint>, links: readonly string[]): Promise<StoredWasiHostState | null | undefined> {
  const { wasiState, wasiStateRoot } = header
  if (wasiStateRoot === undefined) return wasiState === undefined ? null : keepsItsFiles(wasiState, new Set(links)) ? wasiState : undefined
  if (wasiState !== undefined || typeof wasiStateRoot !== 'string' || !CAS_REF_RE.test(wasiStateRoot)) return undefined
  const root = parseCasRef(wasiStateRoot)
  if (!links.includes(root)) return undefined
  let bytes: Uint8Array | null
  try {
    bytes = await readBlobDag(cas, root, readPart, { canonical: true, maxBytes: HOST_STATE_LIMITS.maxBytes })
  } catch (error) {
    if (error instanceof CasMissingNodeError) return missingInTree(root)(error.hash)
    if (error instanceof Error && /^CAS_BLOB_(CANONICAL_INVALID|READ_LIMIT_EXCEEDED)$/u.test(error.message)) return undefined
    throw error
  }
  if (bytes === null) return missingInTree(root)(root)
  try {
    const text = decodeUtf8(bytes), state = JSON.parse(text) as StoredWasiHostState
    return Array.isArray(state.args) && Array.isArray(state.inbox) &&
      canonicalJson(state as unknown as JsonValue, HOST_STATE_LIMITS) === text && keepsItsFiles(state, new Set(links)) ? state : undefined
  } catch { return undefined }
}

/** The schedule of a checkpoint with several processes. */
async function readSchedule(cas: ContentAddressedStore, readPart: CasPartition | 'any', { schedule }: StoredJob, links: readonly string[], limits: ProcessSchedule['limits']): Promise<ProcessSchedule> {
  const kept = (ref: string): string => {
    const hash = CAS_REF_RE.test(ref) ? parseCasRef(ref) : ''
    if (!links.includes(hash)) throw new InvalidCheckpointError()
    return hash
  }
  const bytesOf = async (ref: string): Promise<Uint8Array> => {
    const hash = kept(ref), node = await cas.get(hash, readPart)
    if (node === null) throw new MissingDependencyError(hash, 'cas')
    return node.bytes
  }
  const store: PagedFileStore = { cas, partition: readPart, onMissingCas: hash => { throw new MissingDependencyError(hash, 'cas') } }
  const partOf = async (part: NonNullable<StoredPipe['parts']>[number]): Promise<PipeBytes> => {
    if (typeof part === 'string') return bytesOf(part)
    const { blob, of, from, size } = part
    if (![of, from, size].every(n => Number.isSafeInteger(n) && n >= 0) || from + size > of) throw new InvalidCheckpointError()
    kept(blob)
    return storedBytes(blob, of, from, size, store)
  }
  const pipes = await Promise.all(schedule.pipes.map(async ({ data, parts, ...pipe }) =>
    parts !== undefined ? { ...pipe, parts: await Promise.all(parts.map(partOf)) } : { ...pipe, bytes: data === undefined ? NOTHING : await bytesOf(data) }))
  return ProcessSchedule.restore({ ...schedule, pipes }, limits)
}

const stoppedText = (header: StoredMerkleCheckpoint): string => canonicalJson(header as unknown as JsonValue, {
  maxBytes: HOST_STATE_LIMITS.maxBytes + 65_536, maxNodes: HOST_STATE_LIMITS.maxNodes + 64, maxDepth: 32,
})

/**
 * The instances of a job that a step keeps between their turns. Beyond them the one that has waited longest is saved and makes
 * room. What decides is the job alone, since what a step saves is counted: every device saves the same.
 */
const MAX_STEP_INSTANCES = 24
const MAX_STEP_MEMORY = 1024 * 1024 * 1024

/** What a step answers that was asked for without the operation's time and id, once its program looks at one. */
export const NEEDS_TIME_AND_ID = 'wasi:needs_time_and_id'
class NeedsTimeAndId extends Error {}
/** The process `pid`, one that the step began with, came to write for `account`, which does not sign the step. */
class AnotherWriter extends Error {
  constructor(readonly pid: number, readonly account: string) { super('WASI_PROC_V3_ANOTHER_WRITER') }
}
const needsTimeAndId = (): never => { throw new NeedsTimeAndId(NEEDS_TIME_AND_ID) }

async function runQuantum(
  options: ExecuteWasiProcV3QuantumOptions, vfs: QuantumVfs, queries: StepQueries, attempts: QuantumAttempts,
): Promise<QuantumResult> {
  try { return await runStep(options, vfs, queries, attempts) } catch (error) {
    if (error instanceof InvalidCheckpointError) return { output: { rejected: 'wasi:invalid_checkpoint' }, reads: vfs.reads }
    if (error instanceof NeedsTimeAndId || error instanceof RunError && error.cause instanceof NeedsTimeAndId) return { output: { rejected: NEEDS_TIME_AND_ID }, reads: vfs.reads }
    if (error instanceof MissingDependencyError || error instanceof PendingProcQueryError || error instanceof PendingWasmCompileError || error instanceof AnotherWriter ||
        error instanceof PendingContentError || error instanceof WasmContinuationTrapReplayError || error instanceof WasmContinuationPagesMissingError) throw error
    if (!(error instanceof RunError)) throw error
    const { cause } = error
    // The engine's own stack ran out below the program's metered depth limit: how deep a host
    // can go depends on the engine and the thread, so this is the device's failure, never the
    // process's recorded outcome.
    if (isHostStackOverflow(cause)) throw new HostFaultError('wasm continuation: engine stack exhausted', { cause })
    // Nor a store, allocation or compiler failure, such as building a side module inside dlopen.
    if (cause instanceof HostFaultError || cause instanceof OperationalTimeoutError) throw cause
    if (isHostAllocationFailure(cause)) throw new HostFaultError(`wasm continuation: ${(cause as Error).message}`, { cause })
    return { output: { rejected: continuationRejection(cause) }, reads: vfs.reads, diagnostic: cause instanceof Error ? `${cause.name}: ${cause.message}` : String(cause) }
  }
}

/** What a turn threw, which may be the run's outcome. */
class RunError extends Error {
  constructor(override readonly cause: unknown) { super('WASI_PROC_V3_RUN') }
}

/** The checkpoint `ref`, what it saved last, and where its process goes on from. */
async function readStanding(
  options: ExecuteWasiProcV3QuantumOptions, attempts: QuantumAttempts, program: WasmContinuationProgram, ref: string,
): Promise<{
  readonly at: Standing
  readonly saved: SavedCheckpoint | undefined
  readonly note: ReplayNote | undefined
  readonly first: ProcessFrom | null
  readonly contentLinks?: readonly string[]
  /** Of a noted step of a job: what its instances keep, or else what making its steps again left unsaved. */
  readonly job?: KeptJob
  readonly unsaved?: ReadonlyMap<number, UnsavedProcess>
}> {
  const { cas, partition } = options, readPart: CasPartition | 'any' = partition === 'public' ? 'public' : 'any'
  const invalid = (): never => { throw new InvalidCheckpointError() }
  const node = async (ref: string): Promise<{ readonly bytes: Uint8Array; readonly links: readonly string[] }> => {
    const hash = parseCasRef(ref), found = await cas.get(hash, readPart)
    if (found === null) throw new MissingDependencyError(hash, 'cas')
    return found
  }
  const top = await node(ref), key = `${partition}:${ref}`
  // Kept with the instance: nothing is read again. That this store has the checkpoint is asked all the same
  const resumable = program.format === WASM_CONTINUATION_RESIDENT_TRANSFORM && options.live === undefined && options.memory !== 'eager' && attempts.lazyRestarts < MAX_LAZY_RESTARTS
  // A job's noted step, where every process that has run since its saved checkpoint is still in its instance
  const whole = resumable && !attempts.keptLost && !attempts.madeAgain ? findWarmContinuationState(state => (state as KeptJob).job === key) as KeptJob | undefined : undefined
  if (whole !== undefined && [...whole.unsaved.values()].every(({ at }) => !('key' in at) || peekWarmContinuation(at.image.commitment, at.key, whole) !== undefined)) {
    // What it names may be in this store alone
    attempts.unnamed = true
    return { at: whole.at, saved: undefined, note: whole.note, first: null, job: whole }
  }
  const warm = resumable ? peekWarmContinuationState(programCommitment(program), key) : undefined
  const state = warm?.state as KeptState | undefined
  // A noted state's memory is in its instance alone: not for a step that found that gone, or that holds a process back and so does not run in it
  const kept = state?.noted !== undefined && (attempts.keptLost || attempts.held.size > 0) ? undefined : state
  // Pages it lacks are read from this image. Where the steps before were made again, only the store in which that was done has it, until it lets go of it
  const hasUnnamedBacking = kept?.noted !== undefined && kept.image.memoryRoot !== '' && kept.image.memoryRoot !== kept.noted.image?.memoryRoot
  const hasUnnamedExtra = kept?.noted !== undefined && (kept.noted.saved === undefined || kept.tmpRoot !== kept.noted.saved.tmpRoot || kept.links.some(l => !kept.noted!.saved!.links.has(l)))
  const unnamed = hasUnnamedBacking || hasUnnamedExtra
  const backingOk = !hasUnnamedBacking || await cas.get(parseCasRef(kept.image.memoryRoot), readPart) !== null
  const tmpOk = kept?.tmpRoot === undefined || kept.tmpRoot === kept.noted?.saved?.tmpRoot || await cas.get(parseCasRef(kept.tmpRoot), readPart) !== null
  attempts.unnamed = unnamed && !attempts.madeAgain && backingOk && tmpOk
  if (warm !== undefined && kept !== undefined && (!unnamed || attempts.unnamed)) {
    const at = kept, { image, links, frames, noted } = at
    if (noted === undefined) return { at, saved: { ref, links: new Set(links), ...(at.tmpRoot === undefined ? {} : { tmpRoot: at.tmpRoot }) }, note: undefined, first: { kind: 'image', image, links, key, frames } }
    const { note, saved, image: savedImage, touched, backingBytes } = noted
    return {
      at, saved, note,
      first: { kind: 'image', image, links, key, frames, noted: { saved: savedImage, touched, kept: { state: at, snapshot: warm.snapshot, hashes: warm.snapshotHashes, ...(backingBytes === undefined ? {} : { backingBytes }) } } },
    }
  }
  const headerOf = (bytes: Uint8Array): Partial<StoredMerkleCheckpoint> => {
    let header: Partial<StoredMerkleCheckpoint>
    try { header = JSON.parse(decodeUtf8(bytes)) as typeof header } catch { return invalid() }
    return header.format === WASM_MERKLE_CHECKPOINT_FORMAT ? header : invalid()
  }
  let { bytes, links } = top, standsAt = ref, saved: SavedCheckpoint | undefined, noted: NotedImage | undefined, unsaved: ReadonlyMap<number, UnsavedProcess> | undefined
  const note = readReplayCheckpoint(top)
  if (note === undefined) return invalid()
  if (note !== null) {
    // Of a process by itself; a job's processes are each counted against what the steps made again say
    let baseImage: SavedImage | undefined
    if (note.base !== null) {
      const base = await node(note.base), header = headerOf(base.bytes)
      // A job's checkpoint has no memory of its own
      if (header.memoryRoot !== undefined) {
        if (typeof header.memoryRoot !== 'string' || !CAS_REF_RE.test(header.memoryRoot) || typeof header.commitment !== 'string' || !Number.isSafeInteger(header.memoryBytes)) invalid()
        saved = { ref: note.base, links: new Set(base.links), ...(header.tmpRoot === undefined ? {} : { tmpRoot: header.tmpRoot }) }
        baseImage = { memoryRoot: header.memoryRoot, memoryBytes: header.memoryBytes! }
      }
    }
    const again = await attempts.repeated(ref, note) ?? invalid()
    standsAt = again.root
    ;({ bytes, links } = await node(again.root))
    ;({ unsaved } = again)
    const touched = baseImage === undefined ? undefined : new Uint8Array(Math.ceil((headerOf(bytes).memoryBytes ?? 0) / CHECKPOINT_PAGE_SIZE))
    if (touched !== undefined) for (const page of again.touched) touched[page] = 1
    noted = { saved: baseImage, touched }
  }
  const header = headerOf(bytes), { tmpRoot, childFuel = '0', cumulativeFuelUsed } = header
  if (tmpRoot !== undefined && (typeof tmpRoot !== 'string' || !CAS_REF_RE.test(tmpRoot) || !links.includes(parseCasRef(tmpRoot)))) invalid()
  if (typeof cumulativeFuelUsed !== 'string' || !/^[0-9]{1,20}$/u.test(cumulativeFuelUsed) || !/^[0-9]{1,15}$/u.test(childFuel)) return invalid()
  const read = await readCheckpointState(cas, readPart, header, links)
  if (read === undefined) return invalid()
  const { format: _, wasiState: _state, wasiStateRoot: _root, tmpRoot: _tmp, childFuel: _others, ...stored } = header, job = read?.job
  if (job === undefined && (typeof stored.memoryRoot !== 'string' || typeof stored.stackRoot !== 'string')) invalid()
  if (job?.nodes.some(({ ref }) => !CAS_REF_RE.test(ref) || !links.includes(parseCasRef(ref))) === true) invalid()
  const image = job === undefined ? readImage(stored as StoredImage) : undefined
  const at: Standing = {
    index: Number(BigInt(header.index ?? '0')), used: BigInt(cumulativeFuelUsed), childFuel: BigInt(childFuel), links,
    ...(image === undefined ? {} : { image }), ...(read === null ? {} : { state: readHostState(read) }), ...(tmpRoot === undefined ? {} : { tmpRoot }),
  }
  const parts = new Set([image?.memoryRoot, image?.stackRoot, image?.linkRoot, tmpRoot, header.wasiStateRoot].flatMap(root => root === undefined ? [] : [parseCasRef(root)]))
  return {
    at, note: note ?? undefined, contentLinks: links.filter(link => !parts.has(link)), ...(unsaved === undefined ? {} : { unsaved }),
    saved: saved ?? (note === null ? { ref, links: new Set(links), ...(tmpRoot === undefined ? {} : { tmpRoot }) } : undefined),
    first: image === undefined ? null : { kind: 'image', image, links, key: `${partition}:${standsAt}`, ...(noted === undefined ? {} : { noted }) },
  }
}

async function runStep(
  options: ExecuteWasiProcV3QuantumOptions, vfs: QuantumVfs, queries: StepQueries, attempts: QuantumAttempts,
): Promise<QuantumResult> {
  const { cas, programRef, descriptorMaxFuel, quantum, partition } = options
  const readPart: CasPartition | 'any' = partition === 'public' ? 'public' : 'any'
  const { reads } = vfs
  // Observe only reads made by the successful attempt, including the monotonic
  // clock saved in a suspended checkpoint and generated HTTP request ids.
  const observed = { time: false, intent: false }, shared = quantum.shared === true
  const program = await readContinuationProgram(cas, programRef, readPart, true)
  // Before any step: a program over the descriptor's cap is never run, nor its refusal recorded.
  assertContinuationProgramAdmitted(program.maxMemoryBytes, options.descriptorMaxMemoryBytes)
  const entryName = typeof quantum.entry === 'string' && quantum.entry.length > 0 ? quantum.entry : 'run'
  const entryDef = program.entries.find(e => e.name === entryName)
  if (entryDef === undefined) return { output: { rejected: 'wasi:unknown_entry' }, reads }
  const fuelPolicy = quantum.fuelPolicy === 'per-transition' ? 'per-transition' : 'lifetime'
  const maxFuel = typeof quantum.maxFuel === 'number' && Number.isSafeInteger(quantum.maxFuel) && quantum.maxFuel > 0
    ? Math.min(quantum.maxFuel, descriptorMaxFuel)
    : descriptorMaxFuel
  const quantumFuel = typeof quantum.quantumFuel === 'number' && Number.isSafeInteger(quantum.quantumFuel) && quantum.quantumFuel > 0
    ? Math.min(quantum.quantumFuel, maxFuel)
    : maxFuel
  const args = coerceQuantumArgs(entryDef, Array.isArray(quantum.args) ? quantum.args : [])
  if (args === undefined) return { output: { rejected: 'wasi:run_failed' }, reads }
  const useWasi = quantum.wasi === true || entryName === '_start'
  const invalid = (): never => { throw new InvalidCheckpointError() }

  // --- The checkpoint ---
  let saved: SavedCheckpoint | undefined, note: ReplayNote | undefined, first: ProcessFrom | null = null, at: Standing | undefined
  let job: KeptJob | undefined, unsavedBefore: ReadonlyMap<number, UnsavedProcess> | undefined
  const { live: slot } = options, stands = slot?.from() ?? null
  if (slot !== undefined && (!useWasi || program.format !== WASM_CONTINUATION_RESIDENT_TRANSFORM)) throw new LiveProcessRefusedError('program')
  const ref = typeof quantum.checkpointRoot === 'string' && CAS_REF_RE.test(quantum.checkpointRoot) ? quantum.checkpointRoot : undefined
  if (stands !== null) {
    at = stands.position.at
    first = { kind: 'live', at: stands.position.at, memory: stands.memory, held: stands.held }
  } else if (ref !== undefined) {
    const read = await readStanding(options, attempts, program, ref)
    if (slot !== undefined) {
      const { image } = read.at
      if (image === undefined || image.threads !== undefined) throw new LiveProcessRefusedError('processes')
      if (image.linkRoot !== undefined) throw new LiveProcessRefusedError('libraries')
      if (read.at.state === undefined || !CAS_REF_RE.test(image.memoryRoot) || !CAS_REF_RE.test(image.stackRoot) || !Number.isSafeInteger(image.memoryBytes) || !/^[0-9]{1,20}$/u.test(image.cumulativeFuelUsed) ||
          [image.memoryRoot, image.stackRoot].some(root => !read.at.links.includes(parseCasRef(root)))) return invalid()
      const frames = await readFrames(cas, readPart, program, image.stackRoot)
      // Memory that this device made again is in no checkpoint that others know of, and its store may let go of it
      const memory = read.note === undefined ? lazyMerkleMemory(cas, image.memoryRoot, image.memoryBytes, partition, options.fetchNodes)
        : (await readMerkleMemory(cas, image.memoryRoot, image.memoryBytes, partition, options.fetchNodes)).slice()
      slot.opened({ at: { ...read.at, image, frames }, contentLinks: read.contentLinks ?? [] }, program, memory)
      return { output: null, reads }
    }
    ({ at, saved, note, first, job } = read)
    unsavedBefore = job?.unsaved ?? read.unsaved
  }
  const { index: stepIndex, used: usedFirst, childFuel: childFuelBefore, state } = at ?? { index: 0, used: 0n, childFuel: 0n }
  let childFuel = childFuelBefore
  const usedBefore = usedFirst + childFuel
  const tmp = at?.tmpRoot === undefined ? undefined
    : await readProcTmp({ cas, partition: readPart, onMissingCas: hash => { throw new MissingDependencyError(hash, 'cas') } }, at.tmpRoot, options.descriptorMaxMemoryBytes) ?? invalid()
  const wasPlain = state?.job === undefined

  // --- The host of its processes, with what was delivered since ---
  let host: ReturnType<typeof buildQuantumWasiHost> | null = null
  if (useWasi) {
    const baseState: HostState = state ?? {
      args: Array.isArray(quantum.argv) ? quantum.argv.map(String) : [entryName],
      env: (quantum.env && typeof quantum.env === 'object' && !Array.isArray(quantum.env))
        ? Object.fromEntries(Object.entries(quantum.env as Record<string, unknown>).map(([k, v]) => [k, String(v)]))
        : {},
      streams: { stdin: NOTHING, stdout: { bytes: NOTHING, dropped: 0 }, stderr: { bytes: NOTHING, dropped: 0 } },
      rngCounter: 0,
      inbox: [],
      overlayFiles: {},
      deletedPaths: [],
    }
    const limits = { memory: DEFAULT_MAX_JOB_MEMORY_BYTES, processes: MAX_JOB_PROCS }
    let schedule: ProcessSchedule
    try {
      schedule = job !== undefined ? ProcessSchedule.restore(revivedSchedule(cas, readPart, job.schedule), limits)
        : baseState.job !== undefined ? await readSchedule(cas, readPart, baseState.job, at!.links, limits)
        : ProcessSchedule.restore({
          nextPid: baseState.nextPid ?? 2, nextPipe: 1, ready: [1], pipes: [],
          processes: [{ pid: 1, parent: 0, wait: null, end: null, memory: 0, ends: [] }],
        }, limits)
    } catch (error) {
      if (error instanceof Error && error.message === 'PROCESS_SCHEDULE_STATE_INVALID') return invalid()
      throw error
    }
    const deliveries = Array.isArray(quantum.deliveries) ? (quantum.deliveries as ProcInboxDelivery[]) : []
    const owner = typeof quantum.owner === 'string' ? quantum.owner : undefined, signer = typeof quantum.signer === 'string' ? quantum.signer : undefined
    // Input typed before the first quantum arrives through the terminal like later deliveries. In runs of one account each
    const typed: { account: string | null; readonly chunks: Uint8Array[] }[] = state !== undefined ? [] : [{ account: null, chunks: [typeof quantum.stdinBase64 === 'string'
      ? base64ToBytes(quantum.stdinBase64) : typeof quantum.stdin === 'string' ? utf8(quantum.stdin) : NOTHING] }]
    const typedBy = (account: string | null, bytes: Uint8Array): void => {
      if (typed.at(-1)?.account === account) typed.at(-1)!.chunks.push(bytes)
      else typed.push({ account, chunks: [bytes] })
    }
    const inbox: ProcInboxDelivery[] = [...baseState.inbox], signals: ProcInboxDelivery[] = [], answers: ExchangeAnswer[] = []
    for (const d of deliveries) {
      if (d.kind === 'stdin' && typeof d.data === 'string') typedBy(owner === undefined || d.author === owner ? null : d.author ?? null, utf8(d.data))
      else if (d.kind === 'signal') signals.push(d)
      else if (d.kind === 'http' && d.requestId === undefined) answers.push(...JSON.parse(d.data ?? '[]') as ExchangeAnswer[])
      else inbox.push(d)
    }
    const rawTty = quantum.tty
    const tty: ProcTtySpec | undefined = (rawTty && typeof rawTty === 'object' && !Array.isArray(rawTty))
      ? {
          cols: Math.max(1, Math.min(512, Number((rawTty as { cols?: unknown }).cols) || 80)),
          rows: Math.max(1, Math.min(256, Number((rawTty as { rows?: unknown }).rows) || 24)),
          ...((rawTty as { raw?: unknown }).raw === true ? { raw: true } : {}),
          ...((rawTty as { blockingStdin?: unknown }).blockingStdin === false ? { blockingStdin: false } : {}),
        }
      : baseState.tty
    host = buildQuantumWasiHost({
      schedule,
      job: baseState.job,
      commands: options.isCommand,
      launchOf(pid) {
        const rest = unsaved.get(pid)
        if (rest !== undefined && 'key' in rest.at) return launchIn(rest.at.stored as StoredProcess)
        const hash = parseCasRef(nodes.get(pid)!.ref), node = cas.getSyncView(hash, readPart)
        return node === null ? missingInTree(hash)(hash) : launchIn(JSON.parse(decodeUtf8(node.bytes)) as StoredProcess)
      },
      programFile: options.programFile,
      programRefOf: name => options.programOf(name)?.programRef,
      vfs,
      partition,
      context: options.context ?? null,
      mounts: state === undefined ? options.mounts : undefined,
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
      state: { ...baseState, inbox, ...(tty !== undefined ? { tty } : {}) },
      owner, signer, held: attempts.held,
      starter: () => owner ?? (shared ? needsTimeAndId() : undefined),
      input: typed.map(({ account, chunks }) => ({ account, bytes: joinBytes(chunks) })), signals, answers,
      packages: new PackageMounts({ cas, partition: readPart, packages: options.packages ?? {}, pathInodes: true }),
      // `/tmp` holds at most what the process's memory may: the descriptor's cap
      tmp: tmp ?? emptyTmp(),
      tmpCap: options.descriptorMaxMemoryBytes,
      get timeMs() { observed.time = true; return shared ? needsTimeAndId() : options.timeMs ?? 0 },
      // A first step has none to look at, so it is the same one whenever it runs
      get elapsedMs() {
        if (options.elapsedMs !== undefined) observed.time = true
        else if (typeof quantum.checkpointRoot === 'string') throw new HostFaultError('WASI_PROC_V3_ELAPSED_REQUIRED')
        return options.elapsedMs ?? 0
      },
      fuel: { policy: fuelPolicy, maxFuel, used: usedBefore },
      get intentId() { observed.intent = true; return shared ? needsTimeAndId() : options.intentId ?? '0'.repeat(64) },
    })
  }

  // --- Its processes ---
  const context: ProcessContext = { options, attempts, host, fuelPolicy, maxFuel, stepIndex }
  /** Those that have an instance now, in the order of their last turns. */
  const live = new Map<number, StepProcess>()
  /** Where the others are saved, by PID, with the fuel that each used in its life. */
  const nodes = new Map((state?.job?.nodes ?? []).map(({ pid, ...node }) => [pid, node] as const))
  const starts = new Map<number, ProcessStart>()
  /** Those that have run since the saved checkpoint of a noted step and have had no turn in this one. */
  const unsaved = new Map(unsavedBefore)
  let savedMidStep = false
  const budgets = new Map<number, FuelBudget>()
  const stored = (state?.job?.budgets ?? []).reduce<FuelBudget[]>((made, { left, within }) => [...made, { left, within: within === undefined ? null : made[within] ?? invalid() }], [])
  for (const [pid, at] of state?.job?.limits ?? []) budgets.set(pid, stored[at] ?? invalid())
  let stepUsed = 0, resumedBytes = 0, dirtyPages = 0, opened = 0
  /** How the first process ended: the job may go on without it. */
  let leader: { readonly exitCode: number; readonly signal?: number; readonly value: JsonValue; readonly memoryRoot?: string } | undefined = state?.job?.leader

  const open = async (pid: number, start: ProcessStart, from: ProcessFrom | null): Promise<StepProcess> => {
    const proc = await openProcess(context, pid, start, from)
    resumedBytes += proc.resumedBytes
    opened++
    live.set(pid, proc)
    return proc
  }
  /** The program `ref` of a process that is loaded: this device's own, or made again. */
  const again = async (ref: string, of: PackagedProgram): Promise<WasmContinuationProgram> => {
    const from = 'file' in of ? { read: () => host!.programAt(of.file), maxMemoryBytes: options.descriptorMaxMemoryBytes } : options.isCommand(of.command) ? options.programOf(of.command) : null
    const made = from === null ? null : await startedProgram(options, from, of.source)
    if (made?.ref !== ref) invalid()
    return made!.program
  }
  const load = async (pid: number): Promise<StepProcess> => {
    const proc = live.get(pid), start = starts.get(pid), node = nodes.get(pid), rest = unsaved.get(pid)
    if (proc !== undefined) {
      live.delete(pid)
      live.set(pid, proc)
      return proc
    }
    if (start !== undefined) {
      starts.delete(pid)
      return open(pid, start, null)
    }
    if (rest !== undefined && 'key' in rest.at) {
      const { key, stored, linked, image, frames, backingBytes } = rest.at, kept = peekWarmContinuation(image.commitment, key, job)
      if (kept === undefined) throw new WasmContinuationKeptLostError()
      unsaved.delete(pid)
      return openStored(pid, stored, linked, image.entry, {
        kind: 'image', image, links: [], key, frames,
        noted: { saved: rest.saved, touched: rest.touched, kept: { state: job!, snapshot: kept.snapshot, hashes: kept.snapshotHashes, ...(backingBytes === undefined ? {} : { backingBytes }) } },
      })
    }
    if (node === undefined) {
      if (pid !== 1 || !wasPlain) invalid()
      return open(1, { program, entry: entryName, args, source: { ref: programRef, linked: false }, base: 0n }, first)
    }
    const hash = parseCasRef(node.ref), found = await cas.get(hash, readPart)
    if (found === null) throw new MissingDependencyError(hash, 'cas')
    const stored = JSON.parse(decodeUtf8(found.bytes)) as StoredProcess
    if (stored.format !== WASM_PROCESS_FORMAT || !CAS_REF_RE.test(stored.program)) invalid()
    nodes.delete(pid)
    unsaved.delete(pid)
    // One that making steps again has saved is counted as it would be in its instance
    return openStored(pid, stored, found.links.includes(parseCasRef(stored.program)), stored.entry, {
      kind: 'image', image: readImage(stored), links: found.links, key: `${partition}:${node.ref}`,
      ...(rest === undefined ? {} : { noted: { saved: rest.saved, touched: rest.touched } }),
    })
  }
  /** Go on with a process as `stored` says of it, from `from`. */
  const openStored = async (pid: number, stored: StoredAbout, linked: boolean, entry: string, from: ProcessFrom): Promise<StepProcess> => {
    // The first process has its launch from the job, unless another program has taken its place
    const own = pid === 1 && stored.replaced !== true
    if (!own) host!.launch(pid, launchIn(stored as StoredProcess))
    const { of } = stored
    if (of !== undefined && !isPackagedProgram(of)) invalid()
    const its = stored.program === programRef ? program : of === undefined ? await readContinuationProgram(cas, stored.program, readPart, true) : await again(stored.program, of)
    return open(pid, {
      program: its, entry: own ? entryName : entry === THREAD_START ? THREAD_START : '_start', args: own ? args : [], base: BigInt(stored.base ?? '0'),
      source: { ref: stored.program, linked, ...(of === undefined ? {} : { of }) },
    }, from)
  }
  const storedAbout = ({ pid, start: { source, base } }: StepProcess): StoredAbout => {
    const launch = host!.launchOf(pid)
    return {
      format: WASM_PROCESS_FORMAT, program: source.ref, ...(source.of === undefined ? {} : { of: source.of }),
      ...(pid === 1 && !host!.replaced(1) ? { args: [], env: {} } : { args: launch.args, env: launch.env, ...(launch.exe === undefined ? {} : { exe: launch.exe }) }),
      ...(pid === 1 && host!.replaced(1) ? { replaced: true as const } : {}),
      ...(base > 0n ? { base: base.toString() } : {}),
    }
  }
  const putProcess = async (stored: StoredAbout, image: KeptImage, links: readonly string[], linked: boolean): Promise<string> => {
    const node: StoredProcess = { ...stored, ...storeImage(image) }
    return casRef(await asMade(cas).put(utf8(canonicalJson(node as unknown as JsonValue)), [...links, ...(linked ? [parseCasRef(stored.program)] : [])], partition))
  }
  /** Save a process that waits. `keep`: its instance stays on this device for its next turn. */
  const store = async (proc: StepProcess): Promise<number> => {
    const { pid, start: { source } } = proc, { image, links, ...memory } = await proc.save()
    const ref = await putProcess(storedAbout(proc), image, links, source.linked)
    dirtyPages += memory.dirtyPages
    nodes.set(pid, { ref, used: proc.used.toString() })
    live.delete(pid)
    proc.park(`${partition}:${ref}`, memory)
    return memory.dirtyPages
  }
  /** Save one that has had no turn in this step, from its instance: the node that the step of its last turn would have written. Its written pages. */
  const saveResting = async (pid: number, { saved, touched, used }: UnsavedProcess, { key, stored, linked, image, frames, backingBytes }: ParkedProcess): Promise<number> => {
    const kept = takeWarmContinuationMemory(image.commitment, key, job)
    if (kept === undefined) throw new WasmContinuationKeptLostError()
    let { memory } = kept
    const owed: number[] = []
    kept.resident.forEach((there, page) => { if (there !== 1 && (saved === undefined || touched === undefined || touched[page] === 1)) owed.push(page) })
    if (owed.length > 0) {
      // Pages it never loaded are those of the image it goes on from
      const pages = lazyMerkleMemory(cas, image.memoryRoot, backingBytes ?? memory.byteLength, partition, options.fetchNodes)
      await pages.fetch(owed)
      memory = memory.slice()
      for (const page of owed) memory.set(pages.page(page), page * CHECKPOINT_PAGE_SIZE)
    }
    const against = saved === undefined ? undefined : lazyMerkleMemory(cas, saved.memoryRoot, saved.memoryBytes, partition, options.fetchNodes)
    const { rootRef: memoryRoot, dirty } = await writeDirtyMerkleMemory(cas, saved?.memoryRoot ?? null, against === undefined ? null : {
      byteLength: saved!.memoryBytes,
      unchanged: (offset, page) => { const index = offset / CHECKPOINT_PAGE_SIZE; return (touched !== undefined && touched[index] !== 1) || against.matches(index, page) },
    }, memory, partition)
    const { hash: stackHash } = await putBlobDag(asMade(cas), frames, partition)
    const ref = await putProcess(stored, { ...image, memoryRoot, stackRoot: casRef(stackHash) },
      [...new Set([parseCasRef(memoryRoot), stackHash, ...(image.linkRoot === undefined ? [] : [parseCasRef(image.linkRoot)])])], linked)
    nodes.set(pid, { ref, used })
    kept.park(`${partition}:${ref}`)
    return dirty.length
  }
  const end = (pid: number, how: ProcessEnd): void => {
    host!.end(pid, how)
    live.get(pid)?.close()
    for (const at of [live, nodes, unsaved, starts, budgets]) at.delete(pid)
    // Others that its end has hung up
    reap()
  }
  const exhausted = (): never => { throw new RunError(new WasmContinuationFailure('WASM_CONTINUATION_FUEL_EXHAUSTED')) }
  const pay = (pid: number, took: number): void => {
    const within = [...budgetsOf(budgets.get(pid) ?? null)], used = Math.min(took, ...within.map(b => b.left))
    stepUsed += used
    if (pid !== 1) childFuel += BigInt(used)
    let out: FuelBudget | undefined
    for (const budget of within) if ((budget.left -= used) <= 0) out = budget
    if (out !== undefined) for (const other of host!.schedule.living().reverse()) if ([...budgetsOf(budgets.get(other) ?? null)].includes(out)) end(other, { exitCode: 0, signal: SIGXCPU })
  }

  /** What `proc`, which has just stopped, started. */
  const startChild = async (proc: StepProcess, started: NonNullable<HostProcess['starts']>): Promise<void> => {
    const { pid } = proc, budget = budgets.get(pid)
    if (started === 'fork') {
      const answer = host!.copy(pid)
      host!.answer(pid, answer)
      if (typeof answer === 'number') return
      if (budget !== undefined) budgets.set(answer.pid, budget)
      await open(answer.pid, { ...proc.start, ...proc.entered, base: proc.used }, { kind: 'copy', of: proc })
      return
    }
    const child = started.pid, { replaces } = started
    const find = async (): Promise<{ readonly made: Awaited<ReturnType<typeof startedProgram>>; readonly given: QuantumProgram | null }> => {
      const given = 'command' in started.program ? options.programOf(started.program.command) : null
      const bytes = 'bytes' in started.program ? started.program.bytes : null
      const from = bytes === null ? given : { read: () => bytes, maxMemoryBytes: options.descriptorMaxMemoryBytes }
      const ref = 'programRef' in started.program ? started.program.programRef : given?.programRef
      if (ref !== undefined) return { made: { program: await readContinuationProgram(cas, ref, readPart, true), ref }, given }
      return { made: from === null ? null : await startedProgram(options, from), given }
    }
    let found: Awaited<ReturnType<typeof find>> | null = null
    while (found === null) {
      try { found = await find() } catch (error) {
        // Content of its program that is not in memory is loaded here: no process runs, and nothing they did is done again
        const loading = error instanceof MissingDependencyError ? attempts.loadMissing(error) : null
        if (loading !== null) await loading
        else if (error instanceof WasmModuleRejectedError) found = { made: null, given: null }
        else throw error
      }
    }
    const { made, given } = found
    const start = made?.program.entries.find(e => e.name === '_start')
    if (made === null || start === undefined || coerceQuantumArgs(start, []) === undefined) {
      if (replaces === undefined) host!.refuseChild(child)
      else replaces.table.closeHandles()
      host!.answer(pid, NOT_A_PROGRAM)
      return
    }
    if (replaces === undefined) host!.answer(pid, { pid: child })
    else {
      host!.replace(pid, replaces)
      live.get(pid)?.close()
      live.delete(pid)
      nodes.delete(pid)
    }
    const launch = host!.launchOf(child)
    if (given !== null) host!.launch(child, { ...launch, env: { ...given.defaults, ...launch.env } })
    // Of a program that is in no package a checkpoint has to bring what was made
    const { program: named } = started, source = made.program.sourceHash
    const of: PackagedProgram | undefined = 'command' in named ? given?.programRef === undefined ? { command: named.command, source } : undefined : 'bytes' in named && named.file !== undefined ? { file: named.file, source } : undefined
    starts.set(child, { program: made.program, entry: '_start', args: [], source: { ref: made.ref, linked: 'bytes' in named && of === undefined, ...(of === undefined ? {} : { of }) }, base: 0n })
    const most = Math.min(started.maxFuel ?? Infinity, given?.maxFuel ?? Infinity)
    if (most !== Infinity) budgets.set(child, { left: most, within: budget ?? null })
    else if (budget !== undefined) budgets.set(child, budget)
  }

  /** How a process other than the first ended by what its turn threw, or that is thrown on. */
  const crash = (pid: number, error: unknown): ProcessEnd => {
    const code = error instanceof WasmContinuationFailure ? error.code : ''
    if (pid === 1 || (code !== 'WASM_CONTINUATION_GUEST_TRAP' && code !== 'WASM_CONTINUATION_DEPTH_EXHAUSTED')) throw new RunError(error)
    return { exitCode: 0, signal: code === 'WASM_CONTINUATION_GUEST_TRAP' ? SIGILL : SIGSEGV }
  }
  /** What a `kill` in the turn ended is dropped here too. */
  const reap = (): void => {
    for (const { pid, signal } of host?.killed() ?? []) {
      if (pid === 1) leader = { exitCode: 128 + signal, signal, value: serializeQuantumReturn(128 + signal) }
      live.get(pid)?.close()
      for (const at of [live, nodes, unsaved, starts, budgets]) at.delete(pid)
    }
  }
  /** The last turn ended where its process asked for a child, and goes on with the answer. */
  let asked = false
  /** One turn of the thread `tid` of `pid`. */
  const turn = async (pid: number, tid: number, fuel: number, taken = 0): Promise<TurnResult | null> => {
    const proc = await load(pid)
    let res: TurnResult
    try { res = await proc.run(tid, fuel, taken) } catch (error) {
      const another = host?.stoppedWriter()
      if (another !== undefined) throw another
      if (error instanceof WasmContinuationPagesMissingError || error instanceof WasmContinuationTrapReplayError || error instanceof WasmContinuationKeptLostError || error instanceof MissingDependencyError ||
          error instanceof PendingProcQueryError || error instanceof PendingWasmCompileError || error instanceof PendingContentError || host === null) throw host === null ? new RunError(error) : error
      const how = crash(pid, error), used = Number((error as WasmContinuationFailure).fuelUsed ?? host.turnUsed())
      host.pause(used)
      pay(pid, used)
      reap()
      if (host.schedule.live(pid)) end(pid, how)
      return null
    }
    if (host?.stoppedWriter() !== undefined) throw host.stoppedWriter()!
    pay(pid, res.quantumFuelUsed)
    if (host === null) return res
    reap()
    const { schedule } = host, starts = host.starts()
    asked = starts !== null
    if (res.status !== 'returned' && schedule.live(pid)) {
      schedule.holds(pid, proc.bytes)
      // A package's own build may say that it could take more than the descriptor gives a process: it runs, and ends once it does
      if (proc.bytes > options.descriptorMaxMemoryBytes) end(pid, { exitCode: 0, signal: SIGKILL })
    }
    for (let next = schedule.over(); next !== null; next = schedule.over()) end(next, { exitCode: 0, signal: SIGKILL })
    if (!schedule.live(pid)) {
      // A child it had just started has no program yet, and nobody who hears of it
      if (starts !== null && starts !== 'fork') {
        if (starts.replaces === undefined) host.refuseChild(starts.pid)
        else starts.replaces.table.closeHandles()
      }
      return null
    }
    if (res.status === 'returned') {
      const exitCode = typeof res.value === 'number' ? res.value : 0
      if (pid === 1) leader = { exitCode, ...(res.signal === undefined ? {} : { signal: res.signal }), value: serializeQuantumReturn(res.value) }
      // The memory of a program that ran by itself is part of what it did
      if (pid === 1 && schedule.size === 1 && slot === undefined) {
        const memory = await proc.saveMemory()
        dirtyPages += memory.dirtyPages
        leader = { ...leader!, memoryRoot: memory.memoryRoot }
        workingSet = proc.workingSet
      }
      end(pid, { exitCode: res.signal === undefined ? exitCode : 0, signal: res.signal ?? null })
      return res
    }
    if (proc.threadEnded) {
      host.endThread()
      reap()
    }
    else if (starts !== null) await startChild(proc, starts)
    else if (schedule.running === pid) {
      const used = host.parted() ? 0 : taken + res.quantumFuelUsed
      if (host.yielded() || used >= PROCESS_TURN_FUEL) schedule.pass(pid)
      else schedule.cut(pid, used)
    }
    return res
  }
  let workingSet: WorkingSet | undefined

  // --- The step ---
  if (host === null) {
    const res = (await turn(1, 1, quantumFuel))!, proc = live.get(1)!
    if (res.status === 'returned') {
      const memory = await proc.saveMemory()
      dirtyPages += memory.dirtyPages
      leader = { exitCode: 0, ...(res.signal === undefined ? {} : { signal: res.signal }), value: serializeQuantumReturn(res.value), memoryRoot: memory.memoryRoot }
    }
  } else {
    const { schedule } = host
    // One by itself that this step holds back keeps the memory it had, as a process among several does
    if (host.held(1) && !nodes.has(1) && !unsaved.has(1) && schedule.live(1)) {
      const image = at?.image
      if (image === undefined || !CAS_REF_RE.test(image.memoryRoot)) return { output: { rejected: 'wasi:another_writer' }, reads }
      const parts = [image.memoryRoot, image.stackRoot, ...(image.linkRoot === undefined ? [] : [image.linkRoot]), ...(image.threads ?? []).map(t => t.stackRoot)]
      const node: StoredProcess = { format: WASM_PROCESS_FORMAT, program: programRef, args: [], env: {}, ...storeImage(image) }
      nodes.set(1, { ref: casRef(await asMade(cas).put(utf8(canonicalJson(node as unknown as JsonValue)), [...new Set(parts.map(parseCasRef))], partition)), used: at!.used.toString() })
    }
    // What a signal that has come has ended
    reap()
    for (;;) {
      const left = quantumFuel - stepUsed
      // A child that has just been started, and whoever could start none, are in the middle of their parent's call: they have a turn yet
      if ((left <= 0 || host.enough()) && !schedule.running) {
        if (fuelPolicy === 'lifetime' && BigInt(stepUsed) + usedBefore >= BigInt(maxFuel)) exhausted()
        break
      }
      const pick = schedule.next(host.heldThreads())
      if (pick.kind !== 'run') break
      const single = (): boolean => schedule.single() && schedule.threadsOf(schedule.living()[0]!).length === 1
      const { pid, tid } = pick, taken = schedule.taken(pid), alone = single(), jobLeft = maxFuel - (fuelPolicy === 'lifetime' ? Number(usedBefore) : 0) - stepUsed
      if (jobLeft <= 0) exhausted()
      const own = Math.min(...[...budgetsOf(budgets.get(pid) ?? null)].map(b => b.left), alone ? Infinity : PROCESS_TURN_FUEL - taken, alone && childFuel === 0n ? Infinity : jobLeft)
      await turn(pid, tid, Math.max(1, Math.min(left, own)), alone ? 0 : taken)
      const signal = host.owes(pid)
      if (signal !== 0 && schedule.live(pid)) {
        if (pid === 1) leader = { exitCode: 128 + signal, signal, value: serializeQuantumReturn(128 + signal) }
        end(pid, { exitCode: 0, signal })
      }
      if (stepUsed > maxFuel - (fuelPolicy === 'lifetime' ? Number(usedBefore) : 0)) exhausted()
      // One by itself has had all of the step in its turn, or has done as much as a step may
      if (alone && !asked && schedule.ready[0] === pid && single()) break
      let bytes = 0
      for (const proc of live.values()) bytes += proc.bytes
      for (const proc of [...live.values()]) {
        if (live.size <= MAX_STEP_INSTANCES && (bytes <= MAX_STEP_MEMORY || live.size === 1)) break
        if (proc.pid === schedule.running || proc.result === undefined) continue
        bytes -= proc.bytes
        savedMidStep = true
        await store(proc)
      }
    }
  }
  await attempts.sides.keep()
  const jobGoesOn = host === null ? leader === undefined : host.schedule.living().length > 0 && !(leader !== undefined && isOver(host.schedule))
  const used = usedBefore + BigInt(stepUsed)
  const usageOf = (): UsageVector => ({
    wasmOps: stepUsed,
    jsTicks: 0,
    sqlSteps: 0,
    // The whole images, as for an eager resume: never what this device happened to fetch
    pageReads: Math.ceil(resumedBytes / CHECKPOINT_PAGE_SIZE),
    pageWrites: dirtyPages,
    casBytes: dirtyPages * CHECKPOINT_PAGE_SIZE,
    bytesHashed: 0,
    sigVerifies: 0,
  })
  const about = () => host === null ? {} : {
    // `fitStepOutput` puts them in
    stdout: '', stdoutDelta: '', stderr: '',
    ...(host.latestFrame() !== null ? { frame: host.latestFrame() } : {}),
    remainingInbox: host.remainingInbox(),
    ...(host.ttyMode() !== undefined ? { tty: host.ttyMode()! } : {}),
  }

  if (slot !== undefined) {
    const refuse = (what: string): never => { throw new LiveProcessRefusedError(what) }, proc = live.get(1), res = proc?.result
    const stdout = host!.streams(!jobGoesOn).texts.stdoutDelta.text, shown = host!.presented() ? { frame: host!.latestFrame() } : {}
    if (!jobGoesOn) {
      slot.said({ status: 'exited', exitCode: leader!.exitCode, stdoutDelta: stdout, fuelUsed: stepUsed, ...shown })
      return { output: null, reads }
    }
    // What goes outside goes there once, in the log
    if (host!.stagedCommands([]).commands.length > 0 || Object.keys(host!.writes).length > 0) refuse('writes')
    if (res?.status !== 'suspended' || host!.schedule.nextPid !== (state?.nextPid ?? 2) || !host!.schedule.single() || host!.schedule.threadsOf(1).length !== 1) return refuse('processes')
    if (res.row[12] instanceof Uint8Array) refuse('libraries')
    const { waitReason, waitTimeoutMs, httpRequest } = waitOf(host!.schedule, host!.heldThreads(), options.elapsedMs ?? 0, id => host!.requestOf(id))
    if (httpRequest !== undefined || host!.net.exchanges.listed(host!.schedule).length > 0) refuse('http')
    const tmpRoot = await writeProcTmp(cas, host!.tmp(), partition)
    if (tmpRoot === null) return { output: { rejected: 'wasi:run_failed' }, reads }
    const snapshot = host!.snapshotState(true), content = host!.stateContent()
    if (snapshot.processes !== undefined) refuse('processes')
    assertStorable(snapshot.state)
    // Its next step reads there what it has written to open files
    for (const blob of content.blobs) await putStagedContent(asMade(cas), blob, partition)
    const image = proc!.imageOf(res.row, undefined, '', '')
    slot.stopped({
      at: {
        image, index: stepIndex + 1, used: BigInt(image.cumulativeFuelUsed), childFuel, frames: res.row[10] as Uint8Array, links: [],
        ...(tmpRoot === undefined ? {} : { tmpRoot }), state: snapshot.state,
      }, contentLinks: [...content.links],
    }, program, res.memory, res.absent, res.hold?.())
    slot.said({ status: 'suspended', waitReason, waitTimeoutMs, stdoutDelta: stdout, fuelUsed: stepUsed, ...shown })
    return { output: null, reads }
  }

  if (!jobGoesOn) {
    host?.endAll()
    const source: StagedContent[] = []
    host?.commitSource(source)
    const staged = host?.stagedCommands(source), { exitCode, signal, value, memoryRoot } = leader!
    const output: WasiProcV3QuantumOutput = {
      status: 'exited',
      exitCode,
      ...(signal !== undefined ? { signal } : {}),
      value,
      ...(memoryRoot !== undefined ? { memoryRoot } : {}),
      stepIndex: stepIndex + 1,
      cumulativeFuelUsed: used.toString(),
      quantumFuelUsed: stepUsed,
      ...(host !== null ? {
        ...about(),
        commands: staged?.commands ?? [],
        ...(Object.keys(host.writes).length > 0 ? { writes: host.writes } : {}),
      } : {}),
      usage: usageOf(),
    }
    options.onQuantumObservations?.(observed)
    return { output: await fitStepOutput(cas, partition, output, staged, host?.streams(true)), reads, ...(workingSet !== undefined ? { workingSet } : {}), ...librariesOf(host), ...unkeptOf(attempts.emitted) }
  }

  // --- Its checkpoint ---
  const tmpRoot = host !== null ? await writeProcTmp(cas, host.tmp(), partition) : undefined
  if (tmpRoot === null) return { output: { rejected: 'wasi:run_failed' }, reads }
  const snapshot = host?.snapshotState(live.get(1)?.result !== undefined), content = host?.stateContent()
  const staged = host?.stagedCommands([]), commands = staged?.commands ?? []
  const waiting = host === null ? { waitReason: 'quantum' as const, waitTimeoutMs: null } : waitOf(host.schedule, host.heldThreads(), options.elapsedMs ?? 0, id => host.requestOf(id))
  const exchanges = host?.net.exchanges.listed(host.schedule) ?? [], watching = host?.watching()
  const plain = snapshot?.processes === undefined
  let checkpointRoot: string, memoryRoot: string | undefined, park: () => void

  // Compute deterministic effects hash & blob links for quantum steps that stage drive commands or topic writes.
  let effectsHash: string | undefined, effectRefs: string[] | undefined, effectsTooLarge = false
  if (host !== null && (commands.length > 0 || Object.keys(host.writes).length > 0)) {
    try {
      const payload = { commands, writes: host.writes } as unknown as JsonValue
      effectsHash = bytesToHex(sha256Sync(utf8(canonicalJson(payload, { maxBytes: 4 * 1024 * 1024, maxNodes: 65_536, maxDepth: 32 }))))
      const refs = new Set<string>()
      const walkRefs = (v: JsonValue): void => {
        if (typeof v === 'string') { if (CAS_REF_RE.test(v)) refs.add(parseCasRef(v)) }
        else if (Array.isArray(v)) { for (const x of v as readonly JsonValue[]) walkRefs(x) }
        else if (v !== null && typeof v === 'object') { for (const x of Object.values(v)) walkRefs(x) }
      }
      walkRefs(payload)
      if (refs.size > 0) effectRefs = [...refs].sort()
    } catch (error) {
      if (error instanceof ProtocolError) effectsTooLarge = true
      else throw error
    }
  }
  const noLogOrUserReads = reads.log.length === 0 && (reads.users === undefined || Object.keys(reads.users).length === 0)
  // An answer over HTTP may name its body in its text, where a note's links do not find it: the step that takes one saves
  const answered = Array.isArray(quantum.deliveries) && (quantum.deliveries as ProcInboxDelivery[]).some(({ kind }) => kind === 'http')
  const canNoteQuantumBase = waiting.waitReason === 'quantum' && quantum.noted === true && quantum.save !== true && host !== null && noLogOrUserReads &&
    !effectsTooLarge && quantum.forks === undefined && waiting.httpRequest === undefined && !answered
  const buildNote = (isQuantum: boolean): ReplayNote | undefined => {
    const { checkpointRoot: _, ...given } = quantum
    const baseRef = note !== undefined ? note.base : (saved?.ref ?? null)
    const step: ReplayStep = {
      ...options.given, quantum: given as Record<string, JsonValue>, used: stepUsed,
      ...(effectsHash === undefined ? {} : { effectsHash }),
      ...(effectRefs === undefined ? {} : { effectRefs }),
      ...(isQuantum ? { quantumStep: true as const } : {}),
    }
    return addReplayStep(note ?? replayNote(baseRef), step, isQuantum ? REPLAY_MAX_QUANTUM_FUEL : REPLAY_MAX_FUEL)
  }

  if (plain) {
    const proc = await load(1), { row, linkHash } = await proc.stopped()
    /** Where it stands, for a step that goes on in its instance. */
    const standing = (image: KeptImage, links: readonly string[]): KeptState => ({
      image, index: stepIndex + 1, used: BigInt(image.cumulativeFuelUsed), childFuel, frames: row[10] as Uint8Array, links,
      ...(tmpRoot === undefined ? {} : { tmpRoot }), ...(snapshot === undefined ? {} : { state: snapshot.state }),
    })
    // A quantum step is noted up to `REPLAY_MAX_QUANTUM_FUEL`; a small waiting step (with no prior quantum steps
    // in the note and nothing read/written outside) is noted up to `REPLAY_MAX_FUEL`. What decides is the step
    // alone, never what this device holds: every device gives the same checkpoint. Only one process that starts
    // none, in memory that every device can keep: whoever goes on has that one instance, or makes the steps again
    const nothingRead = Object.keys(reads.entries).length === 0 && Object.keys(reads.dirs).length === 0 && reads.trees === undefined && reads.log.length === 0
    const oneKept = wasPlain && opened === 1 && proc.resident && host !== null && host.schedule.nextPid === (state?.nextPid ?? 2) && proc.bytes <= REPLAY_MAX_MEMORY_BYTES
    const canNoteQuantum = canNoteQuantumBase && oneKept
    const canNoteSmallWait = waiting.waitReason !== 'quantum' && oneKept && saved !== undefined &&
      (note === undefined || !note.steps.some(s => s.quantumStep === true)) &&
      nothingRead && commands.length === 0 && Object.keys(host!.writes).length === 0 &&
      quantum.save !== true && quantum.forks === undefined && waiting.httpRequest === undefined && !answered &&
      equalBytes(row[12] instanceof Uint8Array ? row[12] : NOTHING, proc.prevLink ?? NOTHING) && tmpRoot === saved.tmpRoot &&
      content!.blobs.length === 0 && [...content!.links].every(link => saved.links.has(link))
    const next = canNoteQuantum ? buildNote(true) : canNoteSmallWait ? buildNote(false) : undefined
    if (next !== undefined && effectRefs !== undefined && staged !== undefined) {
      for (const blob of staged.blobs) await putStagedContent(asMade(cas), blob, partition)
    }
    const noteHash = next === undefined ? undefined : await asMade(cas).put(replayBytes(next), replayLinks(next), partition, { brief: true })
    if (options.expect !== undefined && (noteHash === undefined || casRef(noteHash) !== options.expect)) return invalid()
    const canParkNoted = options.memory !== 'eager' && proc.resident && (proc.lazy || proc.savedImage === undefined) && proc.result?.status === 'suspended' && proc.result.parkWarmInstance !== undefined && proc.bytes <= warmContinuationLimit()
    if (noteHash !== undefined && (options.expect === undefined || (options.skipSave === true && canParkNoted))) {
      checkpointRoot = casRef(noteHash)
      if (content !== undefined) for (const blob of content.blobs) await putStagedContent(asMade(cas), blob, partition)
      const touched = proc.touchedNow(), savedImg = proc.savedImage, absent = proc.result!.absent, backingBytes = proc.backingImage?.memoryBytes
      assertStorable(snapshot!.state)
      const backingRoot = proc.backingImage?.memoryRoot ?? ''
      const kept: KeptState = {
        ...standing(proc.imageOf(row, linkHash, backingRoot, savedImg?.memoryRoot ?? ''), [...new Set([...(saved?.links ?? []), ...content!.links, ...(linkHash === undefined ? [] : [linkHash])])]),
        noted: { note: next!, saved, image: savedImg, ...(touched === undefined ? {} : { touched }), ...(backingBytes === undefined ? {} : { backingBytes }) },
      }
      const pages = absent === undefined || savedImg === undefined ? [] : [...absent.keys()].filter(page => absent[page] === 0)
      if (pages.length > 0 && savedImg !== undefined) workingSet = { from: parseCasRef(savedImg.memoryRoot), to: [parseCasRef(savedImg.memoryRoot)], pages }
      perfCount('wasi-proc-v3.step-noted')
      const keptImage = proc.keptImage(), snapshotHashes = proc.keptHashes()
      park = () => {
        if (canParkNoted) proc.park(`${partition}:${checkpointRoot}`, { ...(keptImage === undefined ? {} : { snapshot: keptImage }), ...(snapshotHashes === undefined ? {} : { snapshotHashes }) }, kept)
      }
    } else {
      const { image, links, ...memory } = await proc.save()
      memoryRoot = memory.memoryRoot
      dirtyPages += memory.dirtyPages
      ;({ workingSet } = proc)
      const { ref, links: all } = await putPlainCheckpoint(cas, partition, { ...standing(image, links), childFuel }, content?.links ?? [], content?.blobs ?? [])
      checkpointRoot = ref
      park = () => { proc.park(`${partition}:${checkpointRoot}`, memory, standing(image, all)) }
    }
  } else {
    const { schedule } = host!
    const { pipes, ...queue } = schedule.snapshot(), made: FuelBudget[] = []
    const budget = (of: FuelBudget): number => {
      if (made.includes(of)) return made.indexOf(of)
      if (of.within !== null) budget(of.within)
      return made.push(of) - 1
    }
    const limits = [...budgets].sort(([a], [b]) => a - b).map(([pid, of]) => [pid, budget(of)] as const)
    const storedJob = (pipes: readonly StoredPipe[]): StoredJob => ({
      schedule: { ...queue, pipes }, processes: snapshot.processes!,
      nodes: [...nodes].sort(([a], [b]) => a - b).map(([pid, node]) => ({ pid, ...node })),
      ...(Object.keys(snapshot.requests).length > 0 ? { requests: snapshot.requests } : {}),
      ...(made.length > 0 ? { budgets: made.map(({ left, within }) => ({ left, ...(within === null ? {} : { within: made.indexOf(within) }) })), limits } : {}),
      ...(leader === undefined ? {} : { leader }),
    })
    // Of what has run since the saved checkpoint every device keeps the instances: few processes, with little memory in all
    const running = schedule.living()
    const since = running.flatMap(pid => { const bytes = live.get(pid)?.bytes ?? unsaved.get(pid)?.bytes; return bytes === undefined ? [] : [{ pid, bytes }] })
    const sinceBytes = since.reduce((sum, { bytes }) => sum + bytes, 0)
    const noting = canNoteQuantumBase && live.size > 0 && !savedMidStep && dirtyPages === 0 && starts.size === 0 && host!.heldThreads().size === 0 &&
      since.length <= REPLAY_MAX_PROCESSES && sinceBytes <= REPLAY_MAX_MEMORY_BYTES &&
      running.every(pid => live.has(pid) || nodes.has(pid) || unsaved.has(pid)) && since.every(({ pid }) => schedule.threadsOf(pid).length === 1) &&
      [...live.values()].every(proc => proc.resident && proc.result?.status === 'suspended')
    const next = noting ? buildNote(true) : undefined
    if (next !== undefined && effectRefs !== undefined && staged !== undefined) {
      for (const blob of staged.blobs) await putStagedContent(asMade(cas), blob, partition)
    }
    const noteHash = next === undefined ? undefined : await asMade(cas).put(replayBytes(next), replayLinks(next), partition, { brief: true })
    if (options.expect !== undefined && (noteHash === undefined || casRef(noteHash) !== options.expect)) return invalid()
    // Of the image they are compared with a second copy is kept only where all fit twice
    const twice = 2 * sinceBytes <= REPLAY_MAX_MEMORY_BYTES
    /** Its instance can be gone on in without saving its memory. */
    const keepable = (proc: StepProcess): boolean => options.memory !== 'eager' && (proc.lazy || proc.savedImage === undefined) && proc.result?.status === 'suspended' && proc.result.parkWarmInstance !== undefined
    // Making steps again, the step is saved where its instances would not all be kept: making the next one would not find them
    if (noteHash !== undefined && (options.expect === undefined || (options.skipSave === true && (twice ? 2 : 1) * sinceBytes <= warmContinuationLimit() && [...live.values()].every(keepable)))) {
      checkpointRoot = casRef(noteHash)
      for (const blob of content!.blobs) await putStagedContent(asMade(cas), blob, partition)
      assertStorable(snapshot.state)
      const key = `${partition}:${checkpointRoot}`, after = new Map(unsaved), parks: (() => void)[] = []
      const keep: KeptJob = {
        job: key, note: next!, schedule: keptSchedule({ ...queue, pipes }), unsaved: after,
        at: {
          index: stepIndex + 1, used: used - childFuel, childFuel, links: [], ...(tmpRoot === undefined ? {} : { tmpRoot }),
          state: { ...snapshot.state, job: storedJob([]) },
        },
      }
      for (const proc of live.values()) {
        const { pid } = proc, { row, linkHash } = await proc.stopped(), at = `${partition}:${pid}:${checkpointRoot}`
        await proc.fill()
        const backing = proc.backingImage
        after.set(pid, {
          saved: proc.savedImage, touched: proc.touchedNow(), bytes: proc.bytes, used: proc.used.toString(),
          at: {
            key: at, stored: storedAbout(proc), linked: proc.start.source.linked, image: proc.imageOf(row, linkHash, backing?.memoryRoot ?? '', ''), frames: row[10] as Uint8Array,
            ...(backing === undefined ? {} : { backingBytes: backing.memoryBytes }),
          },
        })
        const snapshotImage = twice ? proc.keptImage() : undefined, snapshotHashes = proc.keptHashes()
        if (keepable(proc)) parks.push(() => proc.park(at, { ...(snapshotImage === undefined ? {} : { snapshot: snapshotImage }), ...(snapshotHashes === undefined ? {} : { snapshotHashes }) }, keep))
      }
      perfCount('wasi-proc-v3.step-noted')
      park = () => {
        // Those that had no turn stay where they are, as part of this checkpoint and as recent as the others
        for (const [pid, { at }] of after) if (!live.has(pid) && 'key' in at) restateWarmContinuation(at.image.commitment, at.key, job, keep)
        for (const one of parks) one()
      }
      // For the list of processes below
      for (const [pid, rest] of after) unsaved.set(pid, rest)
    } else {
      /** What making these steps again leaves to whoever saves next. */
      const counted = new Map<number, UnsavedProcess>()
      // The copies first: what they have of the memory of another they read there
      for (const proc of [...live.values()].sort((a, b) => b.pid - a.pid)) {
        const { pid, bytes, savedImage } = proc, touched = proc.touchedNow(), written = await store(proc)
        counted.set(pid, { saved: savedImage, touched, bytes, used: nodes.get(pid)!.used, at: { dirtyPages: written } })
      }
      for (const [pid, rest] of [...unsaved].sort(([a], [b]) => a - b)) {
        const written = 'key' in rest.at ? await saveResting(pid, rest, rest.at) : rest.at.dirtyPages
        dirtyPages += written
        counted.set(pid, { ...rest, at: { dirtyPages: written } })
      }
      unsaved.clear()
      if (options.expect !== undefined) {
        let of = savedAgain.get(cas)
        if (of === undefined) savedAgain.set(cas, of = new Map<string, ReadonlyMap<number, UnsavedProcess>>())
        of.set(`${partition}:${options.expect}`, counted)
      }
      const put = async (bytes: Uint8Array): Promise<string> => casRef(await asMade(cas).put(bytes, [], partition))
      const pipeData = await Promise.all(pipes.map(async ({ bytes = NOTHING, parts, ...pipe }): Promise<StoredPipe> => parts !== undefined
        ? { ...pipe, parts: await Promise.all(parts.map(async part => part instanceof BlobBytes ? { blob: part.ref, of: part.of, from: part.from, size: part.byteLength } : await put(part as Uint8Array))) }
        : bytes.byteLength === 0 ? pipe : { ...pipe, data: await put(bytes) }))
      const links = [
        ...[...nodes.values()].map(({ ref }) => parseCasRef(ref)), ...pipeData.flatMap(({ data, parts = [] }) => [...data === undefined ? [] : [data], ...parts.map(part => typeof part === 'string' ? part : part.blob)]).map(parseCasRef),
        ...(tmpRoot !== undefined ? [parseCasRef(tmpRoot)] : []), ...content!.links,
      ]
      // What the job used is the whole of it here
      checkpointRoot = await putCheckpoint(cas, partition, {
        format: WASM_MERKLE_CHECKPOINT_FORMAT, index: String(stepIndex + 1), cumulativeFuelUsed: (used - childFuel).toString(), ...(childFuel > 0n ? { childFuel: childFuel.toString() } : {}),
        ...(tmpRoot !== undefined ? { tmpRoot } : {}), wasiState: { ...storeHostState(snapshot.state), job: storedJob(pipeData) },
      }, links, content!.blobs)
      const refs = [...nodes.values()].map(({ ref }) => parseCasRef(ref))
      park = () => { warmContinuationsOf(parseCasRef(checkpointRoot), refs) }
    }
  }
  const output: WasiProcV3QuantumOutput = {
    status: 'suspended',
    ...(commands.length > 0 ? { commands } : {}),
    ...(host !== null && Object.keys(host.writes).length > 0 ? { writes: host.writes } : {}),
    ...(quantum.inspect === true && host !== null && host.schedule.live(1) ? { openFds: host.openFds() } : {}),
    ...waiting,
    ...(host === null || host.waitsFor().length === 0 ? {} : { waitsFor: host.waitsFor() }),
    ...(exchanges.length === 0 ? {} : { exchanges }),
    ...(watching === undefined ? {} : { watching }),
    ...(leader === undefined ? {} : { leader: { exitCode: leader.exitCode, ...(leader.signal === undefined ? {} : { signal: leader.signal }) } }),
    ...(plain ? {} : { processes: host!.list().slice(0, MAX_LISTED_PROCESSES).map(p => ({ ...p, fuelUsed: nodes.get(p.pid)?.used ?? unsaved.get(p.pid)?.used ?? '0' })) }),
    checkpointRoot,
    ...(memoryRoot === undefined ? {} : { memoryRoot }),
    stepIndex: stepIndex + 1,
    cumulativeFuelUsed: used.toString(),
    quantumFuelUsed: stepUsed,
    ...about(),
    usage: usageOf(),
  }
  options.onQuantumObservations?.(observed)
  park()
  return { output: await fitStepOutput(cas, partition, output, staged, host?.streams(false)), reads, ...(workingSet !== undefined ? { workingSet } : {}), ...librariesOf(host), ...unkeptOf(attempts.emitted) }
}

/** Nobody of the job goes on, whatever happens. */
const isOver = (schedule: ProcessSchedule): boolean => schedule.ready.length === 0 && schedule.next().kind === 'done'

/** A page shows no more than these of a job's processes. */
const MAX_LISTED_PROCESSES = 64

/** What the job waits for as a whole. */
function waitOf(schedule: ProcessSchedule, held: ReadonlySet<number>, elapsedMs: number, requestOf: (id: string) => Readonly<Record<string, JsonValue>> | undefined): Pick<WasiProcV3QuantumOutput, 'waitReason' | 'waitTimeoutMs' | 'httpRequest'> {
  const waits = schedule.outside().filter(({ pid, tid, outside }) => !held.has(tid) && (schedule.stoppedBy(pid) === 0 || outside.http !== undefined)).map(({ outside }) => outside), id = waits.find(({ http }) => http !== undefined)?.http
  const request = id === undefined ? undefined : requestOf(id), httpRequest = request === undefined ? {} : { httpRequest: request }
  if (schedule.ready.some(tid => !held.has(tid))) return { waitReason: 'quantum', waitTimeoutMs: null, ...httpRequest }
  // Nothing but a step of an account that some wait for moves them
  if (held.size > 0 && waits.length === 0) return { waitReason: 'writer', waitTimeoutMs: null }
  if (id !== undefined && waits.every(({ http }) => http !== undefined)) return { waitReason: `http:${id}`, waitTimeoutMs: null, ...httpRequest }
  const until = Math.min(...waits.map(wait => wait.until ?? Infinity)), others = waits.filter(({ fed, news, stdin }) => (fed !== true && news !== true) || stdin === true)
  return {
    // Those that wait for each other go on when a signal comes. What a job asks of the outside is in `exchanges`
    waitReason: until !== Infinity || others.length === 0 || others.some(({ event }) => event === true) ? 'input' : 'stdin',
    waitTimeoutMs: until === Infinity ? null : Math.max(1, until - elapsedMs), ...httpRequest,
  }
}

/** The checkpoint of a process by itself, whose parts `at.links` names. */
async function putPlainCheckpoint(
  cas: ContentAddressedStore, partition: CasPartition, { image, childFuel, tmpRoot, state, links }: KeptState, contentLinks: Iterable<string>, blobs: readonly StagedContent[],
): Promise<{ readonly ref: string; readonly links: readonly string[] }> {
  const all = [...links, ...(tmpRoot !== undefined ? [parseCasRef(tmpRoot)] : []), ...contentLinks]
  const ref = await putCheckpoint(cas, partition, {
    format: WASM_MERKLE_CHECKPOINT_FORMAT, ...storeImage(image), ...(childFuel > 0n ? { childFuel: childFuel.toString() } : {}),
    ...(tmpRoot !== undefined ? { tmpRoot } : {}), ...(state !== undefined ? { wasiState: storeHostState(state) } : {}),
  }, all, blobs)
  return { ref, links: all }
}
/**
 * The checkpoint that an ordinary step which saves its memory would have given where a live process stands. `memory` has at least the
 * pages for which `unchanged` says no; the others are those of the memory at `before`.
 */
export async function putLiveCheckpoint(
  cas: ContentAddressedStore, partition: CasPartition, { at, contentLinks }: LivePosition, memory: Uint8Array,
  before: { readonly root: string; readonly bytes: number; readonly unchanged: (page: number) => boolean } | null,
): Promise<{ readonly ref: string; readonly memoryRoot: string }> {
  const { rootRef: memoryRoot } = await writeDirtyMerkleMemory(cas, before?.root ?? null,
    before === null ? null : { byteLength: before.bytes, unchanged: offset => before.unchanged(offset / CHECKPOINT_PAGE_SIZE) }, memory, partition)
  const { hash } = await putBlobDag(asMade(cas), at.frames, partition), image = { ...at.image, memoryRoot, stackRoot: casRef(hash) }
  return { ref: (await putPlainCheckpoint(cas, partition, { ...at, image, links: [...new Set([parseCasRef(memoryRoot), hash])] }, contentLinks, [])).ref, memoryRoot }
}

export async function putCheckpoint(cas: ContentAddressedStore, partition: CasPartition, header: StoredMerkleCheckpoint, links: string[], blobs: readonly StagedContent[]): Promise<string> {
  for (const blob of blobs) await putStagedContent(asMade(cas), blob, partition)
  let encoded = utf8(stoppedText(header))
  if (encoded.byteLength > 65_536) {
    const { wasiState: large, ...rest } = header
    if (large === undefined) throw new Error('WASI_CHECKPOINT_HEADER_TOO_LARGE')
    const { hash } = await putBlobDag(asMade(cas), utf8(canonicalJson(large as unknown as JsonValue, HOST_STATE_LIMITS)), partition)
    links.push(hash)
    encoded = utf8(canonicalJson({ ...rest, wasiStateRoot: casRef(hash) }))
  }
  return casRef(await asMade(cas).put(encoded, links, partition))
}
