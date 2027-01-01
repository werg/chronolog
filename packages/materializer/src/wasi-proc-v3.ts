import { AskedOtherwiseError, AsksOutsideError, givenAnswers, MAX_BODY_BYTES, readAnswers, type ExchangeHost } from './wasi-exchange.js'
import { emptyTmp, readProcTmp, TMP_FIRST_INO, writeProcTmp, type ProcTmp } from './wasi-proc-tmp.js'
import type { WorkingSet } from './hot-pages.js'
import { pushAll } from './push-all.js'
import { assertWasmCompilable, moduleRejection } from './wasm-compile-budget.js'
import { base64ToBytes, bytesToBase64, bytesToHex, CanonicalError, decodeUtf8, equalBytes, getOwn, perfCount, setOwn, sha256Sync, utf8, compileAsyncFirst, compileWasm, compileWasmSync, instantiateWasm } from '@chronolog/canonical'
import { keptProgramBytes, type UsageVector } from '@chronolog/kernel'
import { canonicalJson, ProtocolError, type JsonValue } from '@chronolog/protocol'
import {
  casRef,
  computeBlobDagHash,
  contentResourceHashes,
  putBlobDag,
  readBlobDag,
  parseCasRef,
  CasContentInvalidError,
  CasMissingNodeError,
  readBlobDagSync,
  statBlobDag,
  tryDecodeBlobTreeNode,
  openBlobDagSync,
  tryParseCasRef,
  type CasPartition,
  type ChronologPackageNode,
  type ChronologProgramLimits,
  type ContentAddressedStore,
} from '@chronolog/records'
import { packageNodeOf } from './decoded-nodes.js'
import { DESCRIPTOR_CONTENT, WASI_PROC_V3_DESCRIPTOR_FORMAT } from './named-content.js'
import { HostFaultError, MissingContentNodesError, MissingDependencyError, PendingWasmCompileError } from './sandbox-errors.js'
import type { FetchMissing } from './derivation-job.js'
import {
  committedPathOf, listingDigest, vfsRegionDigest, topicAnswerDigest, topicQueryKey, DRIVE_INLINE_WRITE_BYTES, driveTreeCommands, driveTreeDirs, listedDeletes, outermostDeletes, entryTime, FaultReadAhead, getCommittedVfsChildren, getCommittedVfsEntry, INVALID_READ, isWasmMagic, loadWasiFault,
  inPackages, missingInTree, movedInNames, movedPath, moveKeys, openCommittedVfsFile, PackageMounts, readDigest, recordedRead, stageDriveFiles, SYSTEM_DIRS, timeCommands, treeTimed, vfsEntryDigest, wasiContextDigest, wasiDriveRoot,
  type DriveCommand, type DriveMove, type VfsEntry,
} from './wasi-proc-v3-vfs.js'
import { PagedFile, putStagedContent, walkStaged, type PagedFileStore, type StagedContent, type StoredFile } from './paged-file.js'
import { userLookupDigest, userLookupKey, wasiProcUsers } from './wasi-proc-v3-users.js'
import {
  CapturedOutput, ENTRY_BYTES, HeldMemory, jsonBytes, NODE_BYTES, type HeldVisitor,
} from './wasi-held.js'
import { watchedCalls } from './wasi-watch.js'
import { madeWith, openCalls, posixStatImports, writePosixMode, ExtDescriptors, LocalNetwork, packageCommand, POSIX_SPAWN_LIMITS, SHARED_MEMORY_PATH, WASI_PACKAGE_NAME_RE, WasiExt, type ExtScheduler } from './wasi-ext.js'
import { JobSignals, SIGBUS, SIGILL, SIGKILL, SIGSEGV, SIGXCPU } from './process-signals.js'
import { PROCESS_START_FUEL, PROCESS_TURN_FUEL, ProcessSchedule, RunTime, type ProcessEnd } from './process-schedule.js'
import { assertContinuationProgramAdmitted, continuationProgramMemory, executeWasiProcV3Quantum, type LiveSlot, type QuantumObservations, type QuantumProgram, type RunMount } from './wasi-proc-v3-quantum.js'
import type { ReplayStep } from './wasm-replay-checkpoint.js'
import { WASM_ENGINE_LIMITS } from './wasm-engine-limits.js'
import { providedBuild, WASI_PROC_V3_BUILD_FORMAT, wasiProcV3BuildKey, wasiProcV3BuildSource, type WasiProcV3Lowering, type WasiProgramBuilds } from './program-builds.js'
import { answering, GuestCallError, guestFuelLimit, GuestMemory, guestObject, guestString, guestText, leastFuel, listFuel, readable, refusingCalls } from './guest-memory.js'
import { AheadAttempt, QueriesAhead } from './queries-ahead.js'
import { ContentAhead, PendingContentError, RunContent } from './content-names.js'
import { RepeatedQueries, TooManyQueriesError } from './repeated-queries.js'
import { assertCallsOffered, declaredCalls, startFits } from './wasm-call-types.js'
import { segmentsFit } from './wasm-segments.js'
import { MAX_DERIVE_READ_ENTRIES, type DeriveReadEntry, type DeriveReadSet } from './derive-bridge.js'
import { completeWasiImports, deferredDynamicLinkImports, DynamicLinkError, DynamicLinker, importsFunction, isDynamicMain, MAX_CACHED_LIBRARIES, parseSideModule, type SideModule } from './wasm-dynamic-linking.js'
import { type ChronologCallHost, chronologCalls } from './wasi-chronolog-calls.js'
import { CHRONOLOG_DEVICE, CHRONOLOG_DEVICE_INVALID, chronologDeviceWrite, PendingProcQueryError, type ChronologDeviceAnswer, type ChronologDeviceRequest } from './wasi-chronolog-device.js'
import { ChronologFs, type ControlFile, type TopicWrite } from './wasi-chronolog-fs.js'
import { baseDirectory, type Directory, type FileKind, heldLink, heldPath, isDirectory, chronologFileContent, descriptorRights, dispatchChronologDevice, flushChronologControlFd, isRoot, openingRights, opensToRead, leaveDirectories, namesDirectory, normalizePosixPath, unnameable, isFifo, MODE_FIFO, openChronologVirtualPath, opensToWrite, wasiFileType, writeWasiFilestat } from './wasi-vfs-router.js'
import { programOf, SCRIPT_HEAD, startsAnother } from './script-line.js'
import { ALL_MOUNTS, commandPath, isProc, type ProcessLaunch, ProcFs, type ProcTree } from './proc-fs.js'
import { lowerWasmExceptions } from './wasm-exception-lowering.js'
import { lowerWasmThreads } from './wasm-threads-lowering.js'
import { tightenWasmModule } from './wasm-tight.js'
import { outOfFrames, WASM_OUT_OF_FRAMES_EXPORT } from './wasm-instrumentation.js'
import { copyImage, imageOf, writtenPages, type ProcessImage } from './process-image.js'
import { AwayLostError, changedIn, comesHomeAt, madeAtHome, type AwayMessage, type AwayProcess, type ProcessWorkers } from './process-workers.js'
import { compileForkBuild, exactForkBuild, forkSourceOf, stoppableProgram, type ForkBuild } from './wasm-fork-build.js'
import { DEVICE_INODES, DEVICE_NAMES, isPlainDevice, namedDescriptor, positionErrno, randomBlocks, randomBytes, readDevice, STDIO_DEVICE_FDS } from './wasi-devices.js'
import { exportsToLibraries, librariesOf, linkStoppable, restoreLibraries, type OpenLibrary } from './process-libraries.js'
import { CALL_STOPS, LEAVES, PAUSE_MODULE, PAUSE_SLICE } from './wasm-pausing.js'
import { canPause, pausable, type PausedReads, pausingImports } from './wasm-paused-reads.js'
import { type Ended, readGlobals, StoppableCalls, StoppableInstances, writeGlobals, type StoppableProgram } from './wasm-stoppable-calls.js'
import { FuelExhaustedError, FuelMeter, HOST_CALL_FUEL, hostBytesFuel } from './fuel.js'
import { WasmStackExhaustedError } from './sandbox-errors.js'
import {
  WASM_DEPTH_GLOBAL_EXPORT,
  WASM_FUEL_GLOBAL_EXPORT,
  WASM_GROW_REFUSED_GLOBAL_EXPORT,
  PROCESS_MAX_CALL_DEPTH,
  WASM_MAX_CALL_DEPTH,
  WasmModuleRejectedError,
} from './wasm-instrumentation.js'

/**
 * `wasi-proc-v3`: Chronolog-native Wasm process & process-tree derivation profile.
 *
 * Runs a command, or a resident process step by step:
 * - Demand-paged `/mnt` mounted directly over `chronolog/vfs` Prolly + 4 KiB MerklePageFile,
 *   tracking fine-grained path/directory read digests so unrelated VFS edits keep claims valid.
 * - Immutable read-only CAS `/pkg/<name>` mounts (zero bytes copied into checkpoints).
 * - Ephemeral `/tmp` scratch space shared across spawned children within one derivation.
 * - Direct `chronolog_proc` host imports (`log_query`, `sql_query`, `sql_exec`, `source_query`,
 *   `source_push`, `topic_write`, `user_lookup`, `cas_get`, `cas_put`, `sha256`, `sha1`, `deflate_raw`, `inflate_raw`, `spawn`)
 *   eliminating the 9P/vsock/execd/CLI marshaling stack.
 * - `cposix/v1` deterministic semantics: clocks that go from `timeMs` with the work done and the time slept (`RunTime`),
 *   `intentId`-seeded SHA-256 CSPRNG, `noatime`, and `ENOSYS` on ambient sockets.
 * - context-free global pure-derivation memoization when `reads.pure === true`.
 */

export { WASI_PROC_V3_DESCRIPTOR_FORMAT }
export const WASI_PROC_V3_PROFILE = 'wasi-proc-v3' as const
/**
 * The `processes` profile of a run that builds software: a `configure` script starts thousands of
 * processes, so nothing counts them. Each start (`posix_spawn`, `chronolog_proc.spawn`, `fork`)
 * costs `WASI_PROC_V3_PROCESS_START_FUEL` instead, so the run's fuel alone bounds a program that
 * keeps starting others. It also allows 64 levels of children, argument lists up to 2 MiB and
 * `wasi_ext.fork`. A run without it may start 128 processes, 16 levels deep.
 */
export const WASI_PROC_V3_PROCESSES_V1 = 'posix-processes-v1' as const
/** About what an instance costs a host to make (a few milliseconds), in the fuel of the work it could do meanwhile. */
export const WASI_PROC_V3_PROCESS_START_FUEL = PROCESS_START_FUEL
/**
 * Drive files a run writes are recorded in its output inline (`writeFile { base64 }`), in path
 * order, while each fits in what remains of this many bytes; any other file is stored as a blob
 * and recorded by reference (`writeFile { casRef }`), so an output stays small whatever a run
 * writes.
 */
export const WASI_PROC_V3_INLINE_WRITE_BYTES = DRIVE_INLINE_WRITE_BYTES
/**
 * The largest output a run may have (canonical JSON), the bound a derivation answer is stored
 * under. An output over it records stdout, then stderr, as a blob (`stdoutRef`, `stderrRef`)
 * until it fits; one that still does not (very many writes), or a stream over the 4 MiB capture
 * ceiling, refuses the run: `{ rejected: 'wasi:output_too_large' }`.
 */
export const WASI_PROC_V3_OUTPUT_LIMITS = Object.freeze({ maxBytes: 65_536, maxNodes: 8192, maxDepth: 32 })

export interface WasiProcV3Descriptor {
  readonly format: typeof WASI_PROC_V3_DESCRIPTOR_FORMAT
  readonly profile: typeof WASI_PROC_V3_PROFILE
  /** Canonical CAS ref (`cas:sha256-...`) to raw `.wasm` or a `chronolog-pkg/v1` with `wasm.entry`. */
  readonly program: string
  /** Immutable CAS packages/trees mounted read-only at `/pkg/<name>` (and spawnable by name). */
  readonly packages?: Readonly<Record<string, string>>
  /**
   * An image (`putWasiImage`): more packages, mounted under `packages` (which win on a name). Named
   * in the descriptor, not linked: a descriptor and what it links stay small, a run reads the image
   * node by itself (`wasiProcV3Packages`) and each package only when it uses it. Whoever binds the
   * descriptor declares the image as content.
   */
  readonly image?: string
  /** Whether `chronolog_proc.{log_query,sql_*,source_*}` are enabled for this descriptor. */
  readonly queriesLog?: boolean
  readonly processes?: typeof WASI_PROC_V3_PROCESSES_V1
  readonly maxMemoryBytes: number
  readonly maxFuel: number
}

export interface WasiProcV3Reads {
  readonly entries: Readonly<Record<string, string | null>>
  readonly dirs: Readonly<Record<string, string>>
  /** What the drive's tree has at and below the paths that a job watches (`vfsRegionDigest`). */
  readonly trees?: Readonly<Record<string, string>>
  readonly log: readonly { readonly topic: string; readonly query: JsonValue; readonly answer: string }[]
  /** Digests of only the named, UID or wildcard account lookups made by the guest. */
  readonly users?: Readonly<Record<string, string>>
  /** Whether a drive was there, where the run went by that alone: it moved a directory in `/mnt`, or a step of it could have. Paths don't show it: none there may be on an empty drive too. */
  readonly mountedDrive?: boolean
  /**
   * Digest of the whole context (`wasiContextDigest`), where the output names it: the checkpoint of a noted step keeps what the
   * step was given (`ReplayStep.rest`), so in another context the same step gives another checkpoint, also where it read the same.
   * Null: it doesn't. Each step of a process says one or the other as it is stored, and a claim of one that doesn't counts for nothing.
   */
  readonly context?: string | null
  readonly pure: boolean
}

export interface WasiProcV3Output {
  readonly exitCode: number
  /** The signal the first process ended itself or was ended by (`proc_kill`): `exitCode` is 128 more. */
  readonly signal?: number
  readonly stdout: string
  readonly stderr: string
  /** A stream too large to fit the output inline: its bytes as a blob (`stdout`/`stderr` is then empty). */
  readonly stdoutRef?: string
  readonly stderrRef?: string
  /** The directory that the first process was in when it ended. Without one it was `/`, where every run begins, or one that is gone. */
  readonly cwd?: string
  /** The persisted `/tmp` snapshot (`chronolog-proc-tmp/v4`) when `persistTmp` or `tmpRoot` was requested and `/tmp` is non-empty. */
  readonly tmpRoot?: string
  readonly commands: readonly { readonly command: string; readonly arguments: Readonly<Record<string, JsonValue>> }[]
  readonly writes: Readonly<Record<string, readonly { readonly command: string; readonly arguments: JsonValue }[]>>
  readonly usage: UsageVector
}

/** The synchronous instance surface used by the shared WASI import table. */
export type WasiProcV3Instantiate = (
  instrumentedBytes: Uint8Array,
  imports: WebAssembly.Imports,
  wasmHash: string,
) => { readonly exports: Readonly<Record<string, unknown>> }

const CAS_REF_RE = /^cas:sha256-[0-9a-f]{64}$/u
const HEX64_RE = /^[0-9a-f]{64}$/u
const PKG_NAME_RE = WASI_PACKAGE_NAME_RE
/** The jobs a run may have inside one another (`chronolog_proc.spawn`), and how many it may start that way. */
const MAX_SPAWN_DEPTH = 16
const MAX_SPAWN_COUNT = 128
const MAX_POSIX_SPAWN_DEPTH = 64
/** What a `posix-processes-v1` run's files, pipes and output may hold in memory besides its descriptor's memory cap (`HeldMemory`). */
const POSIX_HELD_MEMORY_BYTES = 1024 * 1024 * 1024
/**
 * A process that cannot stop keeps its frames on the host's stack while others run, and so does one that runs a job of its own
 * (`chronolog_proc.spawn`). Below a new one may be 1024 units of call depth, and 8 of them stand for the host's own frames of
 * each process (3 KiB). With the new one's `WASM_MAX_CALL_DEPTH` that is 2048 units: the smallest stack measured, a Chromium
 * worker's, holds 3000 of the largest (those of functions with many locals), Firefox's and WebKit's over 8000.
 */
const MAX_STACKED_UNITS = 1024, HOST_FRAME_UNITS = 8
/** The processes of a job that have an instance at one time. */
const MAX_LIVE_INSTANCES = 32
/** A run's stdout or stderr past this refuses it (`wasi:output_too_large`). */
export const WASI_PROC_V3_MAX_STDIO_BYTES = 4 * 1024 * 1024
const MAX_STDIO_BYTES = WASI_PROC_V3_MAX_STDIO_BYTES
/** How often a run may stop for one kind of thing before this device gives up. */
const MAX_STOPS = 256
/** How often a run may miss the same content after it was loaded. */
const MAX_LOSSES = 8
/** Byte budget for `pureMemoCache` (Part L: replaces hardcoded 256-entry count cap). */
const MAX_PURE_MEMO_BYTES = 16 * 1024 * 1024
/** Soft cap for per-run resolved-program maps. */
const MAX_COMPILED_CACHE = 256

const ERRNO_SUCCESS = 0
const ERRNO_PERM = 63
const ERRNO_ACCES = 2
const ERRNO_AGAIN = 6
const ERRNO_BADF = 8
const ERRNO_DEADLK = 16
const ERRNO_EXIST = 20
const ERRNO_FBIG = 22
const ERRNO_ILSEQ = 25
const ERRNO_INVAL = 28
const ERRNO_ISDIR = 31
const ERRNO_LOOP = 32
const ERRNO_NAMETOOLONG = 37
const ERRNO_NOENT = 44
const ERRNO_NOEXEC = 45
const ERRNO_NOMEM = 48
const ERRNO_NOSPC = 51
const ERRNO_NOSYS = 52
const ERRNO_NOTDIR = 54
const ERRNO_NOTEMPTY = 55
const ERRNO_ROFS = 69
const ERRNO_XDEV = 75

const FILETYPE_CHARACTER_DEVICE = 2
const FILETYPE_DIRECTORY = 3
const FILETYPE_REGULAR_FILE = 4

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)

export function validateWasiProcV3Descriptor(value: unknown): WasiProcV3Descriptor {
  if (!isRecord(value) || value.format !== WASI_PROC_V3_DESCRIPTOR_FORMAT || value.profile !== WASI_PROC_V3_PROFILE) {
    throw new Error('WASI_PROC_V3_DESCRIPTOR_INVALID')
  }
  for (const k of Object.keys(value)) {
    if (!Object.hasOwn(DESCRIPTOR_CONTENT, k)) {
      throw new Error('WASI_PROC_V3_DESCRIPTOR_INVALID')
    }
  }
  if (typeof value.program !== 'string' || !CAS_REF_RE.test(value.program)) {
    throw new Error('WASI_PROC_V3_DESCRIPTOR_PROGRAM_INVALID')
  }
  if (!Number.isSafeInteger(value.maxMemoryBytes) || (value.maxMemoryBytes as number) < 65_536 ||
      !Number.isSafeInteger(value.maxFuel) || (value.maxFuel as number) < 1) {
    throw new Error('WASI_PROC_V3_DESCRIPTOR_LIMITS_INVALID')
  }
  if (value.image !== undefined && (typeof value.image !== 'string' || !CAS_REF_RE.test(value.image))) {
    throw new Error('WASI_PROC_V3_DESCRIPTOR_IMAGE_INVALID')
  }
  if (value.queriesLog !== undefined && typeof value.queriesLog !== 'boolean') {
    throw new Error('WASI_PROC_V3_DESCRIPTOR_INVALID')
  }
  if (value.processes !== undefined && value.processes !== WASI_PROC_V3_PROCESSES_V1) {
    throw new Error('WASI_PROC_V3_DESCRIPTOR_INVALID')
  }
  let packages: Record<string, string> | undefined
  if (value.packages !== undefined) {
    if (!isRecord(value.packages)) throw new Error('WASI_PROC_V3_DESCRIPTOR_PACKAGES_INVALID')
    const entries = Object.entries(value.packages)
    if (entries.length > 256) throw new Error('WASI_PROC_V3_DESCRIPTOR_PACKAGES_INVALID')
    packages = {}
    for (const [name, ref] of entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      if (!PKG_NAME_RE.test(name) || typeof ref !== 'string' || !CAS_REF_RE.test(ref)) {
        throw new Error('WASI_PROC_V3_DESCRIPTOR_PACKAGES_INVALID')
      }
      setOwn(packages, name, ref)
    }
  }
  return {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
    profile: WASI_PROC_V3_PROFILE,
    program: value.program,
    ...(packages !== undefined ? { packages } : {}),
    ...(value.image !== undefined ? { image: value.image } : {}),
    ...(value.queriesLog !== undefined ? { queriesLog: value.queriesLog } : {}),
    ...(value.processes !== undefined ? { processes: value.processes } : {}),
    maxMemoryBytes: value.maxMemoryBytes as number,
    maxFuel: value.maxFuel as number,
  }
}

/**
 * The hashes of the content that a program needs to run. The descriptor's node links `linked`; `named`
 * it only names, so a walk along links does not come there. Who keeps a program, copies it or says that
 * they hold it takes both, each with all it links.
 */
export function wasiProcV3Needs(d: WasiProcV3Descriptor): { readonly linked: readonly string[]; readonly named: readonly string[] } {
  const hashes = (how: 'linked' | 'named') => {
    const seen = new Set<string>()
    for (const [field, holds] of Object.entries(DESCRIPTOR_CONTENT)) {
      const value = d[field as keyof WasiProcV3Descriptor]
      if (holds !== how || value === undefined) continue
      for (const ref of typeof value === 'object' ? Object.values(value) : [value as string]) seen.add(parseCasRef(ref))
    }
    return [...seen].sort()
  }
  return { linked: hashes('linked'), named: hashes('named') }
}


export async function putWasiProcV3Descriptor(
  cas: ContentAddressedStore,
  descriptor: WasiProcV3Descriptor,
  partition: CasPartition = 'public',
): Promise<string> {
  const d = validateWasiProcV3Descriptor(descriptor)
  // Binding admits a resident program only within the descriptor's memory cap (its executor checks
  // again before the first step, for a descriptor stored without this check).
  const program = await cas.get(parseCasRef(d.program), partition)
  const memory = program === null ? undefined : continuationProgramMemory(program.bytes)
  if (memory !== undefined) assertContinuationProgramAdmitted(memory, d.maxMemoryBytes)
  return casRef(await cas.put(utf8(canonicalJson(d as unknown as JsonValue)), wasiProcV3Needs(d).linked, partition))
}

export async function readWasiProcV3Descriptor(
  cas: ContentAddressedStore,
  ref: string,
  partition: CasPartition | 'any' = 'public',
): Promise<WasiProcV3Descriptor> {
  const hash = parseCasRef(ref)
  const node = await cas.get(hash, partition)
  if (node === null) throw new MissingDependencyError(hash, 'cas')
  const d = validateWasiProcV3Descriptor(JSON.parse(decodeUtf8(node.bytes)))
  const expectedLinks = wasiProcV3Needs(d).linked
  if (!equalBytes(node.bytes, utf8(canonicalJson(d as unknown as JsonValue))) ||
      node.links.length !== expectedLinks.length ||
      node.links.some((l, i) => l !== expectedLinks[i])) {
    throw new Error('WASI_PROC_V3_DESCRIPTOR_LINKS_INVALID')
  }
  return d
}

// --- Images: packages many descriptors share --------------------------------------------------

export const WASI_IMAGE_FORMAT = 'chronolog-wasi-image/v1' as const
/** Most packages one image holds. */
export const WASI_IMAGE_MAX_PACKAGES = 4096

/** Content that is no image: its hash names it, so it is none on every device. */
class WasiImageInvalidError extends Error {}

function validWasiImage(value: unknown): Readonly<Record<string, string>> {
  if (!isRecord(value) || value.format !== WASI_IMAGE_FORMAT || !isRecord(value.packages) || Object.keys(value).length !== 2) {
    throw new WasiImageInvalidError('WASI_IMAGE_INVALID')
  }
  const entries = Object.entries(value.packages)
  if (entries.length > WASI_IMAGE_MAX_PACKAGES) throw new WasiImageInvalidError('WASI_IMAGE_INVALID')
  const packages: Record<string, string> = {}
  for (const [name, ref] of entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    if (!PKG_NAME_RE.test(name) || typeof ref !== 'string' || !CAS_REF_RE.test(ref)) throw new WasiImageInvalidError('WASI_IMAGE_INVALID')
    setOwn(packages, name, ref)
  }
  return packages
}

const imageLinks = (packages: Readonly<Record<string, string>>): string[] => [...new Set(Object.values(packages).map(parseCasRef))].sort()

/**
 * Store an image: one node naming its packages (`{ name: ref }`) and linking each, so the image
 * is one content root (publishing or holding it holds every package). A descriptor names it as
 * `image`.
 */
export async function putWasiImage(
  cas: ContentAddressedStore,
  packages: Readonly<Record<string, string>>,
  partition: CasPartition = 'public',
): Promise<string> {
  const valid = validWasiImage({ format: WASI_IMAGE_FORMAT, packages })
  return casRef(await cas.put(utf8(canonicalJson({ format: WASI_IMAGE_FORMAT, packages: valid })), imageLinks(valid), partition))
}

/**
 * The packages of an image (`putWasiImage`). Reads the image node alone: while it is not held,
 * throws `MissingContentNodesError` for it, so a fold fetches that node by itself and never what
 * it links (every package of the image; a run fetches each package only as it reads it).
 */
export async function readWasiImage(
  cas: ContentAddressedStore,
  ref: string,
  partition: CasPartition | 'any' = 'public',
): Promise<Readonly<Record<string, string>>> {
  const hash = parseCasRef(ref)
  const node = await cas.get(hash, partition)
  if (node === null) throw new MissingContentNodesError(hash)
  let value: unknown
  try { value = JSON.parse(decodeUtf8(node.bytes)) } catch (error) {
    if (!(error instanceof SyntaxError) && !(error instanceof CanonicalError)) throw error
    throw new WasiImageInvalidError('WASI_IMAGE_INVALID', { cause: error })
  }
  const packages = validWasiImage(value)
  const links = imageLinks(packages)
  if (!equalBytes(node.bytes, utf8(canonicalJson({ format: WASI_IMAGE_FORMAT, packages }))) ||
      node.links.length !== links.length || node.links.some((l, i) => l !== links[i])) {
    throw new WasiImageInvalidError('WASI_IMAGE_LINKS_INVALID')
  }
  return packages
}

/**
 * The packages a run of `descriptor` mounts at `/pkg`: its image's, then its own over them. Reads
 * the image node (only that node); throws `MissingContentNodesError` for it while it is not held.
 */
export async function wasiProcV3Packages(
  cas: ContentAddressedStore,
  descriptor: Pick<WasiProcV3Descriptor, 'packages' | 'image'>,
  partition: CasPartition | 'any' = 'public',
): Promise<Readonly<Record<string, string>>> {
  if (descriptor.image === undefined) return descriptor.packages ?? {}
  return { ...(await readWasiImage(cas, descriptor.image, partition)), ...(descriptor.packages ?? {}) }
}

// --- Pure derivation global memoization (Fix 2) --------------------------------------------------

interface PureMemo {
  readonly result: WasiProcV3RunResult
  /** The content the output names (a checkpoint, the blob of a stream), and the store the run left it in. */
  readonly roots: readonly string[]
  /** The nodes written during the run. */
  readonly written: ReadonlySet<string>
  /** Estimated byte footprint of this memo entry (`output` + `reads` + hash refs). */
  readonly bytes: number
  /** Stores found to have it all (`ContentAddressedStore.readCacheIdentity`: a new one once a store drops content). */
  readonly holders: WeakSet<object>
  readonly from: WeakRef<ContentAddressedStore>
}

const pureMemoCache = new Map<string, PureMemo>()
/** The most `written` hashes the memo holds in all; the oldest answers go first. */
const MAX_MEMO_WRITTEN = 100_000
let memoWritten = 0
let memoBytes = 0
function forgetPureMemo(drvHash: string): void {
  const prev = pureMemoCache.get(drvHash)
  if (prev !== undefined) {
    memoWritten -= prev.written.size
    memoBytes -= prev.bytes
    pureMemoCache.delete(drvHash)
  }
}

function estimateMemoBytes(result: WasiProcV3RunResult, roots: readonly string[], written: ReadonlySet<string>): number {
  let bytes = 256 + roots.length * 64 + written.size * 64
  try {
    bytes += JSON.stringify(result.output).length * 2 + JSON.stringify(result.reads).length * 2
  } catch {
    bytes += 4096
  }
  return bytes
}

export function lookupPureWasiProcV3Memo(drvHash: string): WasiProcV3RunResult | undefined {
  const result = pureMemo(drvHash)?.result
  // Only what holds wherever it is asked: whoever has more to check asks by running it
  return result !== undefined && holdsAnywhere(result.reads) ? result : undefined
}

/** Whether a run that read this gives the same in any context. */
const holdsAnywhere = ({ pure, context }: WasiProcV3Reads): boolean => pure && (context ?? null) === null

function pureMemo(drvHash: string): PureMemo | undefined {
  const hit = pureMemoCache.get(drvHash)
  if (hit !== undefined) {
    pureMemoCache.delete(drvHash)
    pureMemoCache.set(drvHash, hit)
  }
  return hit
}

/** Remember a pure run's answer. On a public domain another log of this process may take it (`holdMemoContent`). */
async function storePureWasiProcV3Memo(drvHash: string, result: WasiProcV3RunResult, cas: ContentAddressedStore, partition: CasPartition, writes: RunWrites | undefined): Promise<void> {
  // Of a private run only an answer without content of its own is remembered. A text may look like a
  // reference: only what the store has counts.
  const named = partition === 'public' ? contentResourceHashes([result.output]) : []
  const held = await cas.getMany(named, 'public', { view: true })
  const written = new Set(writes?.hashes), holders = new WeakSet<object>()
  // Its own store has what the run wrote, unless it dropped something since the run began
  if (writes?.store === cas.readCacheIdentity) holders.add(writes.store)
  const roots = named.filter((_, i) => held[i] !== null)
  const bytes = estimateMemoBytes(result, roots, written)
  const entry: PureMemo = { result, roots, written, bytes, holders, from: new WeakRef(cas) }
  forgetPureMemo(drvHash)
  if (written.size > MAX_MEMO_WRITTEN || bytes > MAX_PURE_MEMO_BYTES) return
  pureMemoCache.set(drvHash, entry)
  memoWritten += written.size
  memoBytes += bytes
  for (const oldest of pureMemoCache.keys()) {
    if (memoBytes <= MAX_PURE_MEMO_BYTES && memoWritten <= MAX_MEMO_WRITTEN) break
    forgetPureMemo(oldest)
  }
}

/** Tests: forget every compiled module (the next run compiles its modules again). */
export function clearCompiledWasiProcV3Modules(): void {
  compiledV3Cache.clear()
  ownV3Cache.clear()
  compiledSideCache.clear()
  takenV3Cache.clear()
  takenSideCache.clear()
}

/**
 * Whether a run read nothing but its drive's root, if that: every run in a directory of a drive goes
 * there, and drives are alike in it. Such a result is kept, and given where its reads hold.
 */
const readsNoMoreThanRoot = ({ entries, dirs, trees, log, users }: WasiProcV3Reads): boolean =>
  Object.keys(entries).every(path => path === '/') && Object.keys(dirs).length === 0 && trees === undefined && log.length === 0 && users === undefined

/**
 * Whether `cas` has the content a remembered answer names, once what it lacks is copied from the store
 * of the run: a log's store is its own, and may also have dropped a node since. Without the copy the
 * next step would look for content nobody can send it, since only that run made it. So every node the
 * run wrote is looked for, also below one `cas` has. A node the run did not write is one its inputs
 * name (a page it never touched): the log has it or can fetch it, and it is copied only below a
 * node that is.
 */
async function holdMemoContent(cas: ContentAddressedStore, memo: PureMemo): Promise<boolean> {
  const from = memo.from.deref(), store = cas.readCacheIdentity
  const known = memo.holders.has(store)
  const made = (hash: string): boolean => memo.written.has(hash) || memo.roots.includes(hash)
  const seen = new Set(memo.roots), copy: string[] = []
  for (let next = memo.roots; next.length > 0;) {
    const held = await cas.getMany(next, 'public', { view: true })
    if (known && next === memo.roots && !held.includes(null)) return true
    const lacking = next.filter((_, i) => held[i] === null)
    const found = from === undefined || from === cas || lacking.length === 0 ? [] : await from.getMany(lacking, 'public', { view: true })
    const others = new Map(lacking.map((hash, i) => [hash, found[i] ?? null]))
    const links: string[] = []
    for (const [i, hash] of next.entries()) {
      const node = held[i] ?? others.get(hash) ?? null
      if (node === null) {
        if (made(hash)) return false
        continue
      }
      const copied = held[i] === null
      if (copied) copy.push(hash)
      for (const link of node.links) {
        if (seen.has(link) || !(copied || memo.written.has(link))) continue
        seen.add(link)
        links.push(link)
      }
    }
    next = links
  }
  // What a node links goes in before it
  copy.reverse()
  for (let at = 0; at < copy.length; at += 128) {
    const hashes = copy.slice(at, at + 128)
    const raw = await from!.getRawMany(hashes.map(hash => ({ hash, partition: 'public' as const })))
    if (raw.includes(null)) return false
    await cas.putManyVerified(hashes.map((hash, i) => ({ hash, bytes: raw[i]!, partition: 'public' as const })))
  }
  // A store that dropped something meanwhile has another identity, and is looked through again
  memo.holders.add(store)
  if (copy.length > 0) perfCount('wasi-proc-v3.memo-copied', copy.length)
  return true
}

export function clearPureWasiProcV3Memo(): void {
  memoWritten = 0
  memoBytes = 0
  pureMemoCache.clear()
}

// --- Compiled module cache -----------------------------------------------------------------------

interface ProgramBytes { readonly bytes: Uint8Array; readonly pausingSource?: Uint8Array }
const sizeOf = ({ bytes, pausingSource }: ProgramBytes): number => bytes.byteLength + (pausingSource?.byteLength ?? 0)

/**
 * Up to `limit` bytes of programs, the least recently used let go first; the last one stays however
 * large it is. Of the largest no more than half the limit counts: one that has no room beside the
 * others (Bun's, 400 MB) would push them out, and be pushed out by the next of them, each time it is
 * started. What it holds changes how long a run takes, never what it does.
 */
export class ProgramCache<V extends ProgramBytes> {
  readonly #kept = new Map<string, V>()
  #bytes = 0
  constructor(private readonly limit: () => number) {}

  get(key: string): V | undefined {
    const hit = this.#kept.get(key)
    if (hit !== undefined) {
      this.#kept.delete(key)
      this.#kept.set(key, hit)
    }
    return hit
  }

  clear(): void {
    this.#kept.clear()
    this.#bytes = 0
  }

  set(key: string, value: V): void {
    const before = this.#kept.get(key)
    this.#bytes += sizeOf(value) - (before === undefined ? 0 : sizeOf(before))
    this.#kept.delete(key)
    this.#kept.set(key, value)
    const limit = this.limit()
    for (const [oldest, program] of this.#kept) {
      if (this.#bytes <= limit || oldest === key) return
      const largest = Math.max(...[...this.#kept.values()].map(sizeOf))
      if (this.#bytes - Math.max(0, largest - limit / 2) <= limit) return
      this.#kept.delete(oldest)
      this.#bytes -= sizeOf(program)
    }
  }
}

interface CompiledV3Module {
  readonly bytes: Uint8Array
  /** A dynamic main: it imports the host's `dlopen` (docs/WASI_DYNAMIC_LINKING.md). */
  readonly dynamic: boolean
  /** It may start processes, or wait for one (`callsProcesses`). */
  readonly coop: boolean
  /** Set when it has no form that stops: a program whose table or segments change, which a copy would lack. */
  readonly runsWhole?: true
  /** Of the form that stops where it waits (`compileForkBuild`). */
  readonly stoppable?: StoppableProgram
  /** Of a form that stops: what `openPausing` reads. */
  readonly pausingSource?: Uint8Array
  /** Of a form that stops: with the fuel exact at every trap. In the others the count is in a register, or paid ahead, and lost. */
  readonly exactTraps?: true
  /** This form with exact traps (`exactForm`). */
  exact?: CompiledV3Module
  /** The pages its data segments fill, once a fork of it asked (`copyImage`). */
  imagePages?: readonly number[]
  module?: WebAssembly.Module
  compiling?: Promise<WebAssembly.Module> | undefined
  engineHash?: string
  /** Its content, memory cap and lowering. */
  readonly key: string
  /** Whether its segments lie within its memory and tables. One that has another crashes when it starts. */
  readonly segmentsFit: boolean
  /** Whether it has a `_start`. */
  readonly starts: boolean
}

/** Whether a program has a call to start a process or a thread, wait for one or let one go first. */
const callsProcesses = (bytes: Uint8Array): boolean => importsFunction(bytes, (module, name) => module === 'wasi_ext'
  ? ['fork', 'posix_spawn', 'pipe', 'waitpid', 'setsid', 'thread_start'].includes(name) : module === 'wasi_snapshot_preview1' ? name === 'sched_yield' : module === 'wasi' && name === 'thread-spawn')

/**
 * What a program is run for: `child`, one that another started, always stops where it waits; `root` does if it has the calls to
 * wait for another process, and is alone in its job if not. So whoever is in a job with others runs in the form that stops, unless
 * its program has none on any device (`runsWhole`).
 */
type ProgramUse = 'root' | 'child'

/**
 * Up to this size a program is compiled where it is started (`posix-processes-v1`). Stopping to
 * compile it would do everything the run did so far again, for each program it starts first.
 */
const COMPILE_IN_PLACE_BYTES = 16 * 1024 * 1024
// What this process lowered and metered itself, by source and memory cap: what any run of that
// source builds, whoever vouches for what. A build a run took (its own kept one, a claimed or a
// pinned one) is cached apart, by its stored root, so a run is given it only when its own builds
// name it again.
const compiledV3Cache = new ProgramCache<CompiledV3Module>(() => Math.max(32 * 1024 * 1024, Math.floor(keptProgramBytes() / 2)))
/** The programs runs built themselves: apart, so that a hundred small ones do not push out the tools. */
const ownV3Cache = new ProgramCache<CompiledV3Module>(() => 256 * 1024 * 1024)
const compiledSideCache = new Map<string, OpenLibrary>()
const takenV3Cache = new Map<string, CompiledV3Module>()
const takenSideCache = new Map<string, OpenLibrary>()

function cacheSet<V>(cache: Map<string, V>, key: string, value: V, limit = MAX_COMPILED_CACHE): void {
  if (cache.size >= limit && !cache.has(key)) cache.delete(cache.keys().next().value!)
  cache.set(key, value)
}

/**
 * A side module, lowered and metered with the process's counters, compiled once per content and
 * memory cap. With a run's `builds`, a kept build is taken instead of lowering and metering it
 * again (the `dlopen` stops the run until `find` answers), and one made here is kept.
 */
export function openLibrary(side: SideModule, maxMemoryBytes: number, builds?: RunBuilds): OpenLibrary {
  const key = `${side.hash}:${maxMemoryBytes}`
  const hit = compiledSideCache.get(key)
  if (hit !== undefined) return hit
  const stored = builds?.takeSide(side.hash, maxMemoryBytes)
  if (stored?.root !== undefined) {
    const taken = takenSideCache.get(stored.root)
    if (taken !== undefined) return taken
  }
  let build: MadeBuild
  if (stored?.bytes !== undefined) {
    perfCount('wasi-proc-v3.build-taken')
    build = keptBuild(stored.bytes, () => side.prepared)
  } else {
    build = sideBuild(side.hash, side.prepared, maxMemoryBytes)
  }
  const { bytes, source } = build
  assertWasmCompilable(bytes)
  if (stored !== undefined && stored.bytes === undefined) builds!.made(stored.key, bytes)
  if (source === undefined) throw new HostFaultError('wasi: a library build cannot be read')
  const opened = { key, source, program: stoppableProgram(source), module: compileWasmSync(bytes, 'wasi-proc-v3.side') }
  if (stored?.bytes !== undefined) cacheSet(takenSideCache, stored.root!, opened, MAX_CACHED_LIBRARIES)
  else cacheSet(compiledSideCache, key, opened, MAX_CACHED_LIBRARIES)
  return opened
}

/** The library files read last, by blob root: a process that loads one again neither reads, checks nor hashes it. */
const libraryFiles = new Map<string, Uint8Array>()
const MAX_LIBRARY_FILE_BYTES = 48 * 1024 * 1024
let libraryFileBytes = 0

/** The bytes of a library `file`: the same array while it is kept. The run has the file: opening it found its root. */
function libraryBytes(file: PagedFile): Uint8Array {
  const { knownRoot: root } = file, kept = root === undefined ? undefined : libraryFiles.get(root)
  if (root === undefined) return file.bytes()
  const bytes = kept ?? file.bytes()
  if (kept !== undefined) libraryFiles.delete(root)
  else if (bytes.length > MAX_LIBRARY_FILE_BYTES) return bytes
  else libraryFileBytes += bytes.length
  libraryFiles.set(root, bytes)
  for (const [oldest, { length }] of libraryFiles) {
    if (libraryFileBytes <= MAX_LIBRARY_FILE_BYTES) break
    libraryFiles.delete(oldest)
    libraryFileBytes -= length
  }
  return bytes
}

/** What a run remembers of its programs across the times it starts again. */
interface RunPrograms {
  /** Those it has stopped for to compile them. */
  readonly awaited: Set<string>
  /** Compile up to `COMPILE_IN_PLACE_BYTES` where the program is started. */
  readonly inPlace: boolean
}

/**
 * `mod`'s compiled module, compiling a small one here. A large one not compiled yet stops the run
 * (`PendingWasmCompileError`): it compiles asynchronously and the run starts again. One that a
 * cache let go of since the run stopped for it is compiled here, so a run that starts more
 * programs than a cache holds still gets to its end.
 */
function v3Module(mod: CompiledV3Module, { awaited, inPlace }: RunPrograms): WebAssembly.Module {
  if (mod.module !== undefined) return mod.module
  if (compileAsyncFirst(mod.bytes)) {
    if (awaited.has(mod.key) || inPlace && mod.bytes.byteLength <= COMPILE_IN_PLACE_BYTES) {
      try { return mod.module = compileWasmSync(mod.bytes, 'wasi-proc-v3-in-place') } catch (error) {
        if (!(error instanceof RangeError)) throw error // a page's main thread refuses large ones
      }
    }
    awaited.add(mod.key)
    throw new PendingWasmCompileError(() => compileV3Async(mod), () => { mod.module ??= compileWasmSync(mod.bytes, 'wasi-proc-v3') })
  }
  return mod.module = compileWasmSync(mod.bytes, 'wasi-proc-v3')
}

/**
 * Refuses a metered program by its bytes, before any engine compiles it: with a call a one-shot run
 * does not have or has with another type, or with a start function no host can call. Answers whether
 * it has a start function.
 */
export function assertCallable(program: Uint8Array, dynamic: boolean): boolean {
  const calls = declaredCalls(program, '_start')
  if (calls.start !== undefined && !startFits(calls.start)) throw new WasmModuleRejectedError('start_type')
  assertCallsOffered(calls, 'one-shot', dynamic)
  return calls.start !== undefined
}

/** Instantiate a module that passed `assertCallable` and whose segments fit: nothing of the program's is left that could fail here, so what fails is the device. */
function instantiateChecked(module: WebAssembly.Module, imports: WebAssembly.Imports): WebAssembly.Instance {
  try { return instantiateWasm(module, imports) } catch (error) {
    throw new HostFaultError('wasi: the engine could not instantiate a program', { cause: error })
  }
}

/** Compile `mod` asynchronously (one compile however many runs wait on it). */
async function compileV3Async(mod: CompiledV3Module): Promise<void> {
  if (mod.module !== undefined) return
  mod.compiling ??= compileWasm(mod.bytes, 'wasi-proc-v3')
  try { mod.module ??= await mod.compiling } finally { mod.compiling = undefined }
}

/** Whether a kept build is of the program `source`, as far as it says so. */
const isBuildOf = (build: Uint8Array, source: string): boolean => (forkSourceOf(build)?.named ?? source) === source

/**
 * A run's builds: what `find` answered, asked once per key before the program compiles (the
 * attempt stops, the answer is loaded, and the run starts again, as for an asynchronous compile),
 * and the builds it made, stored and handed to `built` when the run ends (`flush`). A taken
 * build's bytes are what lowering and metering the source give, so the run's outcome, reads and
 * fuel are the same, warm, cold or restored.
 */
class RunBuilds {
  readonly #answers = new Map<string, { readonly root: string; readonly bytes?: Uint8Array } | null>()
  readonly #made = new Map<string, Uint8Array>()
  /** The builds found where the run reads. */
  readonly #inStore = new Set<string>()
  readonly readPart: CasPartition | 'any'
  /**
   * `builds`: the caller's kept builds, which decide whether a pinned one is taken (without them it
   * is, and a build made here lasts only in memory). `pinned`: the builds the run's packages pin
   * (`tool.builds`), by build key.
   */
  constructor(
    readonly builds: WasiProgramBuilds | undefined, readonly pinned: ReadonlyMap<string, string>,
    readonly cas: ContentAddressedStore, readonly partition: CasPartition,
  ) { this.readPart = partition === 'public' ? 'public' : 'any' }

  /**
   * The build to take for the main program at `source` (its blob root), if any, and how it was
   * lowered: a kept build says whether its source is a dynamic main, so nothing reads that source.
   * Asks for all of them first, in one wait. `lowerings`: those that will do, the best first.
   */
  takeMain(source: string, maxMemoryBytes: number, lowerings: readonly MainLowering[]): { readonly lowering: MainLowering; readonly root: string; readonly bytes?: Uint8Array } | null {
    const asked = lowerings.map(lowering => ({ lowering, key: wasiProcV3BuildKey(source, { maxMemoryBytes, lowering }) }))
    if (this.builds === undefined && !asked.some(({ key }) => this.pinned.has(key))) return null
    const open = asked.filter(({ key }) => !this.#answers.has(key))
    if (open.length > 0) {
      throw new PendingWasmCompileError(async () => {
        const answers = await Promise.all(open.map(({ key, lowering }) => this.#load(key, source, lowering)))
        open.forEach(({ key }, i) => { this.#answers.set(key, answers[i]!) })
      }, () => { for (const { key } of open) this.#answers.set(key, null) })
    }
    for (const { lowering, key } of asked) {
      const answer = this.#answers.get(key)
      if (answer) return { lowering, ...this.#held(key, source, lowering, answer) }
    }
    return null
  }

  /**
   * Ask for the builds of programs a run may start that were not asked for yet, together, and load the small ones. Their
   * bytes are read when one is taken. Answers the sources a run may read: those without a build, and those whose build may name them for its source.
   */
  async askMains(programs: Iterable<{ readonly source: string; readonly maxMemoryBytes: number }>): Promise<string[]> {
    const lowerings = new Map<string, MainLowering>()
    const asked = [...programs].map(({ source, maxMemoryBytes }) => ({ source, keys: CHILD_BUILDS.map(lowering => {
      const key = wasiProcV3BuildKey(source, { maxMemoryBytes, lowering })
      lowerings.set(key, lowering)
      return key
    }) }))
    const compiled: string[] = [], unread: string[] = []
    await Promise.all([...lowerings].filter(([key]) => !this.#answers.has(key)).map(async ([key, lowering]) => {
      const root = await this.#find(key)
      this.#answers.set(key, root === undefined ? null : { root })
      if (root !== undefined) (this.#compiled(root, lowering) ? compiled : unread).push(root)
    }))
    const held = await this.cas.ensureLoadedMany(compiled, this.readPart)
    compiled.forEach((root, i) => { if (held[i]) this.#inStore.add(root) })
    await loadSmallBlobs(this.cas, unread, this.readPart)
    const whole = (key: string): boolean => {
      const answer = this.#answers.get(key), lowering = lowerings.get(key)!
      return answer != null && (lowering === 'main' || this.#compiled(answer.root, lowering))
    }
    return asked.filter(({ keys }) => !keys.some(whole)).map(({ source }) => source)
  }

  async #find(key: string): Promise<string | undefined> {
    const pinned = this.pinned.get(key), ref = this.builds === undefined ? pinned : await this.builds.find(key, pinned)
    return ref === undefined ? undefined : tryParseCasRef(ref) ?? ref
  }

  /** The build key of the side module `source` (its `hash`), and the build to take for it, if any: its stored root, with its bytes unless this process holds it compiled already. Asks first. */
  takeSide(source: string, maxMemoryBytes: number): { readonly key: string; readonly root?: string; readonly bytes?: Uint8Array } {
    const lowering = 'side'
    const key = wasiProcV3BuildKey(source, { maxMemoryBytes, lowering })
    const answer = this.#answers.get(key)
    if (answer === undefined) throw new PendingWasmCompileError(async () => { this.#answers.set(key, await this.#load(key, source, lowering)) }, () => { this.#answers.set(key, null) })
    if (answer === null) return { key }
    return { key, ...this.#held(key, source, lowering, answer) }
  }

  /** Whether this process holds the build `root` compiled. */
  #compiled(root: string, lowering: WasiProcV3Lowering): boolean {
    return lowering === 'side' ? takenSideCache.has(root) : takenV3Cache.has(`${lowering}:${root}`)
  }

  /** `answer` with its bytes, unless the build is compiled already. One asked for ahead is read now; one that cannot be is loaded first. */
  #held(key: string, source: string, lowering: WasiProcV3Lowering, answer: { readonly root: string; readonly bytes?: Uint8Array }): { readonly root: string; readonly bytes?: Uint8Array } {
    const { root } = answer
    if (answer.bytes !== undefined || this.#compiled(root, lowering) && (this.#inStore.has(root) || this.cas.getSyncView(root, this.readPart) !== null)) return answer
    try {
      const bytes = readBlobDagSync(this.cas, root, this.readPart, missingInTree(root))
      if (isBuildOf(bytes, source)) return { root, bytes }
    } catch { /* Loaded first */ }
    throw new PendingWasmCompileError(async () => { this.#answers.set(key, await this.#load(key, source, lowering)) }, () => { this.#answers.set(key, null) })
  }

  /**
   * The build to take for `key`: `find`'s answer (the pinned build, when there is one, is passed
   * for it to take or refuse), or the pinned build without `builds`. None when there is none to
   * take, or it cannot be read here or is of another program than `source` (then it is built). Only the build a run takes is fetched.
   */
  async #load(key: string, source: string, lowering: WasiProcV3Lowering): Promise<{ readonly root: string; readonly bytes?: Uint8Array } | null> {
    const root = await this.#find(key)
    if (root === undefined) return null
    try {
      // The store is asked for the root alone: a large build has long left its memory, and is not read again
      if (this.#compiled(root, lowering) && await this.cas.get(root, this.readPart) !== null) {
        this.#inStore.add(root)
        return { root }
      }
      const bytes = await readBlobDag(this.cas, root, this.readPart)
      if (bytes === null || !isBuildOf(bytes, source)) return null
      // One that names its program needs that too. Where this device lacks it the run asks for it as for any content
      if (lowering !== 'side' && forkSourceOf(bytes)?.needsProgram === true) await this.cas.hydrateTree(source, this.readPart).catch(() => undefined)
      return { root, bytes }
    } catch { return null }
  }

  made(key: string, bytes: Uint8Array): void { if (this.builds !== undefined) this.#made.set(key, bytes) }

  /** Store each build this run made and hand it to `built`. */
  async flush(): Promise<void> {
    for (const [key, bytes] of this.#made) {
      const { hash } = await putBlobDag(this.cas, bytes, this.partition)
      await this.builds!.built(key, casRef(hash), WASI_PROC_V3_BUILD_FORMAT)
    }
    this.#made.clear()
  }
}

/**
 * The builds a descriptor's program and packages pin (`tool.builds`), by build key: never a package
 * an input names, so only what the run's pin vouches for. A package root this store lacks pins
 * nothing here (the run builds what it needs). Kept per descriptor once every root was read: a
 * descriptor names its packages by content, so its pins never change.
 */
export async function descriptorPins(cas: ContentAddressedStore, descriptor: WasiProcV3Descriptor, partition: CasPartition | 'any'): Promise<ReadonlyMap<string, string>> {
  const id = JSON.stringify([descriptor.program, descriptor.image ?? null, descriptor.packages ?? {}])
  const known = descriptorPinsCache.get(id)
  if (known !== undefined) return known
  let packages: Readonly<Record<string, string>>
  try { packages = await wasiProcV3Packages(cas, descriptor, partition) } catch { return new Map() }
  const pinned = new Map<string, string>()
  let whole = true
  for (const ref of [descriptor.program, ...Object.values(packages)]) {
    const hash = tryParseCasRef(ref) ?? ref
    if (!HEX64_RE.test(hash)) continue
    let builds = packagePins.get(hash)
    if (builds === undefined) {
      const loaded = cas.getSyncView(hash, partition) ?? await cas.get(hash, partition)
      if (loaded === null) { whole = false; continue }
      // The store's own node where it holds it: the run that asks has decoded that one already, or is about to
      const node = cas.getSyncView(hash, partition) ?? loaded
      builds = isWasmMagic(node.bytes) ? {} : packageNodeOf(node)?.tool?.builds ?? {}
      if (packagePins.size >= 4096) packagePins.clear()
      packagePins.set(hash, builds)
    }
    for (const [key, build] of Object.entries(builds)) if (!pinned.has(key)) pinned.set(key, build)
  }
  if (whole) cacheSet(descriptorPinsCache, id, pinned)
  return pinned
}
const descriptorPinsCache = new Map<string, ReadonlyMap<string, string>>()
/** The builds each package node pins, by its hash (content: the same in every store that holds it). */
const packagePins = new Map<string, Readonly<Record<string, string>>>()

/**
 * The one-shot build of `source` (`wasiProcV3BuildKey(wasiProcV3BuildSource(source, lowering), options)`): what a run lowers
 * and meters, exactly; for `side`, `source` is the side module as stored (the `.so`). An image can
 * make its programs' builds ahead with it and pin them (`tool.builds`).
 */
export function wasiProcV3Build(source: Uint8Array, options: { readonly maxMemoryBytes: number; readonly lowering: WasiProcV3Lowering }): Uint8Array {
  const { maxMemoryBytes, lowering } = options, named = wasiProcV3BuildSource(source, lowering)
  return (lowering === 'side' ? sideBuild(named, parseSideModule(source).prepared, maxMemoryBytes) : mainBuild(named, source, maxMemoryBytes, lowering)).bytes
}
type MainLowering = Exclude<WasiProcV3Lowering, 'side'>

/** A build, and the source that goes with one that stops. `exactTraps`: with the fuel exact at every trap. */
interface MadeBuild { readonly bytes: Uint8Array; readonly source?: Uint8Array; readonly exactTraps?: boolean }

/** A kept build as one made here. `program` gives its program's bytes. */
function keptBuild(bytes: Uint8Array, program: () => Uint8Array): MadeBuild {
  const source = forkSourceOf(bytes)?.source(program)
  return { bytes, ...(source === undefined ? {} : { source }) }
}

function sideBuild(named: string, prepared: Uint8Array, maxMemoryBytes: number): ForkBuild {
  return compileForkBuild({ named, program: prepared, lowered: lowerWasmThreads(lowerWasmExceptions(prepared, 'side'), 'side') }, maxMemoryBytes, 'side')
}

/** A program without the instructions for exceptions and threads, which the rules do not know. */
const lowerMain = (bytes: Uint8Array): Uint8Array => lowerWasmThreads(lowerWasmExceptions(bytes, 'static'))

/** `named`: how its key names the program (`wasiProcV3BuildSource`). */
function mainBuild(named: string, program: Uint8Array, maxMemoryBytes: number, lowering: MainLowering, exactTraps = false): MadeBuild {
  if (lowering === 'main') return { ...compileForkBuild({ named, program, lowered: lowerWasmThreads(lowerWasmExceptions(program, 'main')) }, maxMemoryBytes, 'main', exactTraps), exactTraps }
  if (lowering === 'stopping') try { return { ...compileForkBuild({ named, program, lowered: lowerMain(program) }, maxMemoryBytes, undefined, exactTraps), exactTraps } } catch (error) {
    // Refused by its bytes, so alike on every device: it runs whole, and its `fork` answers ENOSYS
    if (error instanceof WasmModuleRejectedError) return mainBuild(named, program, maxMemoryBytes, 'static')
    throw error
  }
  return { bytes: tightenWasmModule(lowerMain(program), {
    allowWasiImports: true,
    allowProcImports: true,
    memoryMaxBytes: maxMemoryBytes,
    // Compiled for deep calls (`compileDeepCalls`): a second memory holds frames
    fixedMemories: true,
  }).bytes }
}

/** Load the blobs this device's store holds of up to `COMPILE_IN_PLACE_BYTES`. */
async function loadSmallBlobs(cas: ContentAddressedStore, roots: readonly string[], partition: CasPartition | 'any'): Promise<void> {
  const held = await cas.ensureLoadedMany(roots, partition)
  for (const root of roots.filter((_, i) => held[i])) {
    if (openBlobDagSync(cas, root, partition, missingInTree(root)).byteLength <= COMPILE_IN_PLACE_BYTES) await cas.hydrateTree(root, partition)
  }
}

/** The builds a program that another starts may have been kept as. */
const CHILD_BUILDS = ['stopping', 'main'] as const, ANY_BUILDS = ['static', 'main', 'stopping'] as const

/**
 * The programs, by content and memory cap, whose calls nested deeper than the engine's stack holds, so that they run in the form
 * that keeps its frames in memory; and the builds that crashed as another program's child, whose exact fuel the run goes on with.
 * A run that finds one out begins again.
 */
const deepPrograms = new Set<string>(), crashedPrograms = new Set<string>()
class OtherFormError extends Error {
  constructor(readonly programs: Set<string>, readonly key: string) { super('WASI_PROC_V3_OTHER_FORM') }
  remember(): void {
    if (this.programs.size >= 4096) this.programs.delete(this.programs.values().next().value!)
    this.programs.add(this.key)
  }
}

/** A program where a run finds it: whether the run's partition holds it, and its bytes. */
interface ProgramSource { readonly held: () => boolean; readonly read: () => Uint8Array }

const inHand = (bytes: Uint8Array): ProgramSource => ({ held: () => true, read: () => bytes })

/**
 * The module the program at `source` (its blob root) runs as. It is read only when neither this
 * process nor `builds` holds it built, or where a kept build names it for its source (`forkSourceOf`). What this process compiled
 * for another store or partition is no way around this one's: the run must find the program, or a
 * build of it, where it reads. `own`: the run wrote the program itself, so no kept build is asked
 * for and none is kept. Such programs are the ones that crash (what `configure` tries), so theirs has exact traps from the start.
 */
function compileV3Module(source: string, program: ProgramSource, maxMemoryBytes: number, asked: ProgramUse, builds?: RunBuilds, own = false): CompiledV3Module {
  const plainKey = `${source}:${maxMemoryBytes}`, stoppingKey = `${plainKey}:stopping`, use = deepPrograms.has(plainKey) ? 'child' : asked
  const fits = (mod: CompiledV3Module | undefined): mod is CompiledV3Module => mod !== undefined &&
    (mod.dynamic || mod.runsWhole === true || (use === 'child' || mod.coop) === (mod.stoppable !== undefined))
  if (own || program.held()) for (const key of use === 'child' ? [stoppingKey, plainKey] : [plainKey, stoppingKey]) {
    const hit = (own ? ownV3Cache : compiledV3Cache).get(key)
    if (fits(hit)) return hit
  }
  // A host that compiles nothing brings one build of a program, the form that stops, in which any may run. A kept build of another form is no use to it
  const brings = own ? undefined : providedBuild(source, { maxMemoryBytes, lowering: 'stopping' })
  // A build kept beyond one run is taken instead of lowering and metering the source again.
  if (!own && brings === undefined) for (const lowerings of use === 'child' ? [CHILD_BUILDS] : [ANY_BUILDS, ['stopping'] as const]) {
    const stored = builds?.takeMain(source, maxMemoryBytes, lowerings) ?? null
    if (stored === null) break
    let taken = takenV3Cache.get(`${stored.lowering}:${stored.root}`)
    if (taken === undefined) {
      perfCount('wasi-proc-v3.build-taken')
      taken = openBuild(stored.lowering === 'stopping' ? stoppingKey : plainKey, stored.lowering === 'static' ? { bytes: stored.bytes! } : keptBuild(stored.bytes!, program.read), stored.lowering)
      cacheSet(takenV3Cache, `${stored.lowering}:${stored.root}`, taken)
    }
    // Any program may run in the form that stops: rather that than building the other one
    if (use !== 'child' && taken.stoppable !== undefined || fits(taken)) return taken
  }
  const bytes = program.read()
  let lowering: MainLowering = isDynamicMain(bytes) ? 'main' : use === 'child' || callsProcesses(bytes) ? 'stopping' : 'static'
  if (brings !== undefined) lowering = 'stopping'
  const brought = brings ?? (own ? undefined : providedBuild(source, { maxMemoryBytes, lowering }))
  const build = brought === undefined ? mainBuild(source, bytes, maxMemoryBytes, lowering, own) : keptBuild(brought, () => bytes)
  // Refused before it is cached or kept, so every run of it is refused alike, whichever engine
  // would compile it, and with a build taken or made.
  const key = lowering === 'stopping' ? stoppingKey : plainKey, mod = openBuild(key, build, lowering)
  if (own) ownV3Cache.set(key, mod)
  else {
    builds?.made(wasiProcV3BuildKey(source, { maxMemoryBytes, lowering }), build.bytes)
    compiledV3Cache.set(key, mod)
  }
  return mod
}

function openBuild(key: string, { bytes, source: pausingSource, exactTraps }: MadeBuild, lowering: MainLowering): CompiledV3Module {
  assertWasmCompilable(bytes)
  const source = pausingSource ?? bytes, dynamic = lowering === 'main'
  if (dynamic && pausingSource === undefined) throw new HostFaultError('wasi: a program build cannot be read')
  return {
    key: exactTraps === true ? `${key}:exact` : key, bytes, dynamic, starts: assertCallable(source, dynamic), segmentsFit: segmentsFit(source), coop: callsProcesses(source),
    ...(pausingSource === undefined ? {} : { stoppable: stoppableProgram(pausingSource, exactTraps), pausingSource, ...(exactTraps === true ? { exactTraps } : {}) }),
    ...(lowering === 'stopping' && pausingSource === undefined ? { runsWhole: true } : {}),
  }
}

/** `mod`, a form that stops, with the fuel exact at every trap. It stops and goes on at the same places. */
function exactForm(mod: CompiledV3Module): CompiledV3Module {
  if (mod.exactTraps === true) return mod
  const source = mod.pausingSource!
  return mod.exact ??= openBuild(mod.key, { bytes: exactForkBuild(source), source, exactTraps: true }, mod.dynamic ? 'main' : 'stopping')
}
/** `library`, for a program with exact traps. */
export function exactLibrary(library: OpenLibrary): OpenLibrary {
  const { key, source } = library
  return library.exact ??= { key: `${key}:exact`, source, exactTraps: true, program: stoppableProgram(source, true), module: compileWasmSync(exactForkBuild(source), 'wasi-proc-v3.side') }
}

/** The module a run runs the program at `source` as. One with a name that is no UTF-8 is refused as any malformed one. */
function compiledFor(source: string, program: ProgramSource, maxMemoryBytes: number, use: ProgramUse, builds?: RunBuilds, own = false): CompiledV3Module {
  try {
    return compileV3Module(source, program, maxMemoryBytes, use, builds, own)
  } catch (error) {
    if (error instanceof CanonicalError) throw new WasmModuleRejectedError('name_not_utf8')
    throw error
  }
}

/**
 * What a program reference names is held, and it is no program: a package without a command, a file
 * tree, a file that is not Wasm, a blob that contradicts itself or says it is larger than any module
 * may be. Its bytes decide that (their hash is the reference), so every device
 * finds the same. Content this device does not hold is `MissingDependencyError`, never this.
 */
class NotAProgramError extends Error {}

/**
 * The program a package (or a raw Wasm blob) runs as `binName`. A run that lacks it loads the
 * package's node, then this program whole, and nothing else of the package.
 */
export function resolveExecutableWasm(
  cas: ContentAddressedStore,
  refOrHash: string,
  partition: CasPartition | 'any',
  binName?: string,
): {
  readonly wasmHash: string
  readonly bytes: Uint8Array
  readonly toolEnv?: Readonly<Record<string, string>>
  readonly limits?: ChronologProgramLimits
} {
  const { program, ...named } = resolveExecutable(cas, refOrHash, partition, binName)
  return { ...named, bytes: program.read() }
}

/** As `resolveExecutableWasm`, reading the package node; `program` reads the program. */
function resolveExecutable(
  cas: ContentAddressedStore,
  refOrHash: string,
  partition: CasPartition | 'any',
  binName?: string,
): {
  readonly wasmHash: string
  readonly program: ProgramSource
  readonly toolEnv?: Readonly<Record<string, string>>
  readonly limits?: ChronologProgramLimits
} {
  const named = executableEntry(cas, refOrHash, partition, binName)
  const { bytes: leaf } = named
  if (leaf !== undefined) return { wasmHash: named.wasmHash, program: inHand(leaf) }
  return {
    wasmHash: named.wasmHash,
    program: {
      held: () => cas.getSyncView(named.wasmHash, partition) !== null,
      read: () => {
        const bytes = readProgramBlob(cas, named, partition)
        if (!named.packaged && !isWasmMagic(bytes)) throw new NotAProgramError('PKG_NODE_INVALID')
        return bytes
      },
    },
    ...(named.toolEnv !== undefined ? { toolEnv: named.toolEnv } : {}),
    ...(named.limits !== undefined ? { limits: named.limits } : {}),
  }
}

/**
 * The module hash, tool environment and limits `resolveExecutableWasm` resolves, reading the
 * package node and never the module's bytes (a blob's first chunk at most, to see it is Wasm).
 */
export function resolveExecutableIdentity(
  cas: ContentAddressedStore,
  refOrHash: string,
  partition: CasPartition | 'any',
  binName?: string,
): { readonly wasmHash: string; readonly toolEnv?: Readonly<Record<string, string>>; readonly limits?: ChronologProgramLimits } {
  const named = executableEntry(cas, refOrHash, partition, binName)
  if (named.bytes === undefined && !named.packaged) {
    const head = new Uint8Array(4)
    openBlobDagSync(cas, named.wasmHash, partition, missingInTree(named.wasmHash)).readInto(0, head)
    if (!isWasmMagic(head)) throw new NotAProgramError('PKG_NODE_INVALID')
  }
  return {
    wasmHash: named.wasmHash,
    ...(named.toolEnv !== undefined ? { toolEnv: named.toolEnv } : {}),
    ...(named.limits !== undefined ? { limits: named.limits } : {}),
  }
}

function readProgramBlob(cas: ContentAddressedStore, named: { readonly wasmHash: string }, partition: CasPartition | 'any'): Uint8Array {
  const node = cas.getSyncView(named.wasmHash, partition)
  // What the blob says it holds is allocated before it is read
  if (node !== null && (tryDecodeBlobTreeNode(node.bytes, node.links)?.bytes ?? 0) > WASM_ENGINE_LIMITS.module_size) throw new NotAProgramError('PKG_NODE_INVALID')
  try { return readBlobDagSync(cas, named.wasmHash, partition, missingInTree(named.wasmHash)) } catch (error) {
    if (error instanceof CasContentInvalidError) throw new NotAProgramError(error.message, { cause: error })
    throw error
  }
}

/** The file of a package that the command `binName` runs, or its first where it has none by that name. */
function programEntryOf(pkg: ChronologPackageNode, binName: string | undefined): string | undefined {
  const bin = pkg.tool?.bin
  const own = binName !== undefined && bin !== undefined && Object.hasOwn(bin, binName) ? bin[binName] : undefined
  return own ?? pkg.wasm?.entry ?? (bin === undefined ? undefined : Object.values(bin)[0]) ?? pkg.exports['.']
}

/** The stored continuation program of the command `name` (`tool.continuation`), where its program is the package's file `file`. */
function storedProgramOf(cas: ContentAddressedStore, ref: string, partition: CasPartition | 'any', name: string, file: string): string | undefined {
  const hash = parseCasRef(ref), node = cas.getSyncView(hash, partition)
  if (node === null) throw new MissingContentNodesError(hash)
  const pkg = isWasmMagic(node.bytes) ? null : packageNodeOf(node), stored = pkg?.tool?.continuation
  return stored !== undefined && Object.hasOwn(stored, name) && programEntryOf(pkg!, name) === file ? stored[name] : undefined
}

/** Which module a program reference names: a Wasm leaf (with its bytes), a blob, or a package's entry. */
function executableEntry(
  cas: ContentAddressedStore,
  refOrHash: string,
  partition: CasPartition | 'any',
  binName?: string,
): {
  readonly wasmHash: string; readonly packaged: boolean; readonly bytes?: Uint8Array
  readonly toolEnv?: Readonly<Record<string, string>>; readonly limits?: ChronologProgramLimits
} {
  const hash = tryParseCasRef(refOrHash) ?? refOrHash
  if (!HEX64_RE.test(hash)) throw new Error(`WASI_PROC_V3_INVALID_HASH:${refOrHash}`)
  const node = cas.getSyncView(hash, partition)
  if (node === null) throw new MissingContentNodesError(hash)
  if (isWasmMagic(node.bytes)) return { wasmHash: hash, packaged: false, bytes: node.bytes }
  const pkg = packageNodeOf(node)
  if (pkg === null) return { wasmHash: hash, packaged: false }
  const entry = programEntryOf(pkg, binName)
  const entryRef = entry === undefined ? undefined : getOwn(pkg.files, entry)
  if (entryRef === undefined) throw new NotAProgramError('WASI_PROC_V3_PKG_ENTRY_MISSING')
  return {
    wasmHash: parseCasRef(entryRef), packaged: true,
    ...(pkg.tool?.env !== undefined ? { toolEnv: pkg.tool.env } : {}),
    ...(pkg.tool?.limits !== undefined ? { limits: pkg.tool.limits } : {}),
  }
}

/**
 * A package command's stoppable build (`tool.continuation`): the command named `binName`, or the
 * package's first command when it has none by that name, as `resolveExecutableWasm` picks it.
 */
function commandProgram(
  cas: ContentAddressedStore,
  refOrHash: string,
  partition: CasPartition | 'any',
  binName: string,
  descriptor: Pick<WasiProcV3Descriptor, 'maxMemoryBytes'>,
): QuantumProgram | null {
  let found: ReturnType<typeof resolveExecutable>
  try { found = resolveExecutable(cas, refOrHash, partition, binName) } catch (error) {
    if (error instanceof NotAProgramError) return null
    throw error
  }
  const hash = tryParseCasRef(refOrHash) ?? refOrHash, node = cas.getSyncView(hash, partition), { program, wasmHash, toolEnv, limits } = found
  if (node === null) throw new MissingContentNodesError(hash)
  const pkg = isWasmMagic(node.bytes) ? null : packageNodeOf(node), bin = pkg?.tool?.bin ?? {}, builds = pkg?.tool?.continuation ?? {}
  const key = Object.hasOwn(bin, binName) ? binName : pkg?.wasm?.entry === undefined ? Object.keys(bin)[0] : undefined
  return {
    ...(key !== undefined && Object.hasOwn(builds, key) ? { programRef: builds[key]! } : {}),
    read: () => {
      try { return program.read() } catch (error) {
        if (error instanceof NotAProgramError) return null
        throw error
      }
    },
    ...(program.held() ? { blob: wasmHash } : {}),
    defaults: toolEnv ?? {}, maxMemoryBytes: wasiProgramMemory(descriptor, limits),
    ...(limits?.maxFuel === undefined ? {} : { maxFuel: limits.maxFuel }),
  }
}

/** What a run starts: the command `bin` of the package `ref`, or a program that `ref` names, with `args`. */
export interface WasiRunCommand { readonly ref: string; readonly bin: string | undefined; readonly args: readonly string[] }

/** Whether the command `bin` of `ref` is a Wasm program, by its first bytes. */
function startsAsWasm(cas: ContentAddressedStore, ref: string, partition: CasPartition | 'any', bin: string | undefined): boolean {
  try {
    const { wasmHash, bytes } = executableEntry(cas, ref, partition, bin)
    if (bytes !== undefined) return true
    const file = openBlobDagSync(cas, wasmHash, partition, missingInTree(wasmHash)), head = new Uint8Array(Math.min(4, file.byteLength))
    file.readInto(0, head)
    return isWasmMagic(head)
  } catch (error) {
    if (error instanceof NotAProgramError || error instanceof CasContentInvalidError) return false
    throw error
  }
}

/**
 * What a run starts whose own command, of the package `ref`, is a script: its interpreter, by the rules of a process that starts one (docs/WASI_PROCESSES.md, "Scripts").
 * That is settled before the run has its name, which is that of the interpreter then. So the interpreter and the scripts before it are commands of `packages`, which
 * whoever asks for the run names. Null: the command is no script, or none that starts.
 */
function scriptCommand(
  cas: ContentAddressedStore, partition: CasPartition | 'any', files: Pick<DemandVfs, 'stat' | 'open'>, packages: Readonly<Record<string, string>>, ref: string, args: readonly string[],
): WasiRunCommand | null {
  const named = args[0]?.replace(/^(?:\/usr)?\/bin\//u, '')
  const own = named !== undefined && getOwn(packages, named) === ref ? named : Object.keys(packages).sort().find(name => packages[name] === ref)
  if (own === undefined) return null
  const found = programOf<string, { readonly command: string }>(`/bin/${own}`, args, {
    find(path) {
      // A run begins in `/`, where a relative name counts from
      const command = packageCommand(path.replace(/^(?:\/?usr)?\/?bin\//u, '/pkg/'))
      return command !== null && Object.hasOwn(packages, command) ? command : ERRNO_NOENT
    },
    read(command) {
      if (startsAsWasm(cas, packages[command]!, partition, command)) return { program: { command } }
      const path = `/bin/${command}`, st = files.stat(path)
      if (st?.kind !== 'file') return ERRNO_NOEXEC
      const head = new Uint8Array(Math.min(SCRIPT_HEAD, st.size))
      files.open(path).readInto(0, head)
      return startsAnother(head) ? { head, path } : ERRNO_NOEXEC
    },
  })
  return typeof found === 'number' ? null : { ref: packages[found.program.command]!, bin: found.program.command, args: found.args }
}

/** What a run of `descriptor` with these inputs starts, whose name says that: the program itself, or the interpreter of the script that it names. */
export async function wasiRunCommand(
  cas: ContentAddressedStore, descriptor: WasiProcV3Descriptor, inputs: JsonValue, partition: CasPartition | 'any', fetchMissing?: FetchMissing,
): Promise<WasiRunCommand> {
  const given = isRecord(inputs) ? inputs : {}, args = Array.isArray(given.args) ? given.args.map(String) : [], ref = descriptor.program
  const packages: Record<string, string> = { ...await wasiProcV3Packages(cas, descriptor, partition) }
  for (const [name, at] of Object.entries(isRecord(given.packages) ? given.packages : {})) if (PKG_NAME_RE.test(name) && typeof at === 'string' && CAS_REF_RE.test(at)) setOwn(packages, name, at)
  const files = new DemandVfs({
    cas, partition, treeRoot: null, packages, posix: true, pathInodes: false, timeMs: 0, onMissing: (hash: string) => { throw new MissingDependencyError(hash, 'cas') },
  })
  const hydrated = new Set<string>(), itself = { ref, bin: args[0], args }
  for (let last = '', again = 0; ;) {
    try { return startsAsWasm(cas, ref, partition, args[0]) ? itself : scriptCommand(cas, partition, files, packages, ref, args) ?? itself } catch (error) {
      if (!(error instanceof MissingDependencyError)) throw error
      again = error.hash === last ? again + 1 : 0
      last = error.hash
      if (again > MAX_LOSSES || !await loadWasiFault(cas, error, partition, hydrated, fetchMissing)) throw error
    }
  }
}

/**
 * A program's memory maximum: its package's `tool.limits.maxMemoryBytes`, at most the descriptor's
 * cap. A larger request runs with the cap: a maximum is a ceiling, not a reservation, so the same
 * package runs in every tree, and the module compiled for it declares exactly this maximum.
 */
export function wasiProgramMemory(descriptor: Pick<WasiProcV3Descriptor, 'maxMemoryBytes'>, limits: ChronologProgramLimits | undefined): number {
  return Math.min(limits?.maxMemoryBytes ?? descriptor.maxMemoryBytes, descriptor.maxMemoryBytes)
}

// --- Demand-paged VFS + /pkg + /tmp overlay ------------------------------------------------------

interface OverlayNode {
  readonly kind: 'file' | 'dir' | 'symlink'
  readonly ino: number
  readonly mode: number
  /** A file's content: the descriptor's that wrote it last, which writes on in it. */
  readonly file?: PagedFile
  readonly target?: string
  /** Its mode was never set: a linked program there is executable (`modeOf`). */
  readonly unset?: boolean
  readonly updatedAtMs: number
  /** When it was changed, on the run's own clock (`posix-processes-v1`): nanoseconds. */
  readonly mtimeNs?: bigint
  /** The run's phase that wrote it on the drive (`DemandVfs.rename`): only the current phase's nodes are staged with it. */
  readonly phase?: number
}

/**
 * A file's mode. WASI has no mode for a file it creates, so a linker cannot mark its output
 * executable: under `posix-processes-v1` a linked program is, until a `chmod` says otherwise.
 */
const modeOf = (node: OverlayNode): number => node.unset === true && node.file?.isProgram === true ? 0o755 : node.mode

/** Links followed for one path, and the longest a link's target may be: Linux's. */
const MAX_LINKS = 40, MAX_LINK_TARGET = 4095

const normPath = (raw: string): string | null => normalizePosixPath(raw)

function parentOf(p: string): string {
  if (p === '/') return '/'
  const idx = p.lastIndexOf('/')
  return idx <= 0 ? '/' : p.slice(0, idx)
}

type Listing = { readonly name: string; readonly kind: 'file' | 'dir' | 'symlink' | 'device'; readonly ino: number; readonly mode?: number }[]

/** The one-shot file namespace. Exported for the proof host's parity vector (proofs/system/fixtures/vfs-moves.json). */
export class DemandVfs {
  readonly #cas: ContentAddressedStore
  /** Where the pages of the files a run changes are read from. */
  readonly #store: PagedFileStore
  readonly #partition: CasPartition | 'any'
  readonly #treeRoot: string | null
  readonly #pkg: PackageMounts
  readonly #posix: boolean
  readonly #onMissing: (hash: string) => never
  readonly #timeMs: number
  readonly #passed: () => bigint
  #chronologFs: ChronologFs | null = null

  /** Set under `posix-processes-v1`: what the run may hold. */
  #held: HeldMemory | null = null
  readonly mntOverlay = new Map<string, OverlayNode>()
  readonly mntDeleted = new Set<string>()
  readonly tmpNodes = new Map<string, OverlayNode>()
  readonly readEntries = new Map<string, string | null>()
  readonly readDirs = new Map<string, string>()
  /** `WasiProcV3Reads.mountedDrive` */
  readMounted: boolean | undefined
  readonly #committed = new Map<string, VfsEntry | null>()
  #listed: { readonly path: string; readonly items: Listing } | undefined
  #nextIno = 1_000_000
  // A drive rename of a directory, or of a file the drive holds as the phase began, moves it by
  // reference: the commands for what the run did before it (its phase) are sealed, then a `move`
  // is staged, as a resident step does (docs/WASI_PROCESSES.md). Committed lookups and listings
  // translate through the run's moves; what sealed phases put on the drive or took away decides
  // what a later delete stages.
  readonly #moves: DriveMove[] = []
  #phase = 0
  /** Changes the run made to files (`posix-processes-v1`): each takes a nanosecond of its clock. */
  /** The latest time shown. */
  #shown = 0n
  /** Drive files the run read. */
  readonly #read = new Set<string>()
  /**
   * The times the drive keeps for this run's files beside the operation's own (`utimes`): those a
   * program set, and those of files changed after the run read them. What the run built from the
   * file it read stays older than the change, for `make` in a later run.
   */
  readonly #times = new Map<string, bigint>()
  /** The modes the run set on what the drive has and the run did not write (`chmod`). */
  readonly #modes = new Map<string, number>()
  /** What the current phase deleted and no other of its kind replaced, by the kind that stood there first: a file is written over a file, but not over a directory or a link. */
  readonly #phaseDeleted = new Map<string, OverlayNode['kind']>()
  readonly #sealed: DriveCommand[] = []
  readonly #sealedBlobs: StagedContent[] = []
  /** The same phases with every file by reference. */
  readonly #sealedByReference: DriveCommand[] = []
  readonly #sealedByReferenceBlobs: StagedContent[] = []
  readonly #sealedPresent = new Set<string>()
  readonly #sealedGone = new Set<string>()

  constructor(options: {
    readonly cas: ContentAddressedStore
    readonly partition: CasPartition | 'any'
    readonly treeRoot: string | null
    readonly packages: Readonly<Record<string, string>>
    readonly pathInodes: boolean
    /** The run has the `posix-processes-v1` profile: `/bin` holds its commands, and files have modes. */
    readonly posix?: boolean
    readonly timeMs: number
    /** The nanoseconds since the run began. */
    readonly passed?: () => bigint
    /** Optional hydrated `/tmp` snapshot (`chronolog-proc-tmp/v4`) for runs that persist `/tmp`. */
    readonly initialTmp?: ProcTmp | null
    readonly onMissing: (hash: string) => never
  }) {
    this.#posix = options.posix === true
    this.#cas = options.cas
    this.#partition = options.partition
    this.#treeRoot = options.treeRoot
    this.#pkg = new PackageMounts(options)
    this.#timeMs = options.timeMs
    this.#passed = options.passed ?? (() => 0n)
    this.#onMissing = options.onMissing
    this.#store = { cas: options.cas, partition: options.partition, onMissingCas: options.onMissing }
    this.tmpNodes.set('/tmp', { kind: 'dir', ino: 2, mode: 0o777, updatedAtMs: options.timeMs })
    if (this.#posix) this.tmpNodes.set('/nix', { kind: 'dir', ino: 23, mode: 0o755, updatedAtMs: options.timeMs })
    if (options.initialTmp) {
      this.#nextIno = Math.max(this.#nextIno, options.initialTmp.nextIno)
      for (const [sub, dir] of options.initialTmp.dirs) {
        if (!sub.startsWith('/')) continue
        this.tmpNodes.set(`/tmp${sub}`, { kind: 'dir', ino: dir.ino, mode: dir.mode, updatedAtMs: Number(dir.mtimeNs / 1_000_000n), mtimeNs: dir.mtimeNs })
      }
      for (const [sub, file] of options.initialTmp.files) {
        if (!sub.startsWith('/')) continue
        this.tmpNodes.set(`/tmp${sub}`, {
          kind: 'file', ino: file.ino, mode: file.mode ?? (file.file.isProgram ? 0o755 : 0o644),
          ...(file.mode === null ? { unset: true } : {}),
          file: file.file, updatedAtMs: Number(file.mtimeNs / 1_000_000n), mtimeNs: file.mtimeNs,
        })
      }
      for (const [sub, link] of options.initialTmp.symlinks) {
        if (!sub.startsWith('/')) continue
        this.tmpNodes.set(`/tmp${sub}`, { kind: 'symlink', ino: link.ino, mode: 0o777, target: link.target, updatedAtMs: Number(link.mtimeNs / 1_000_000n), mtimeNs: link.mtimeNs })
      }
    }
  }

  /** Export `/tmp` contents in canonical `chronolog-proc-tmp/v4` form, or `null` if file bytes exceed `maxBytes`. */
  exportTmp(maxBytes: number): ProcTmp | null {
    const tmp = emptyTmp()
    const entries = [...this.tmpNodes.entries()]
      .filter(([path]) => path.startsWith('/tmp/'))
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    if (entries.length === 0) return tmp
    let maxIno = TMP_FIRST_INO - 1
    for (const [, node] of entries) {
      if (node.ino >= TMP_FIRST_INO && node.ino > maxIno) maxIno = node.ino
    }
    let nextIno = Math.max(TMP_FIRST_INO, maxIno + 1)
    const assigned = new Set<number>()
    let total = 0
    for (const [path, node] of entries) {
      const sub = path.slice('/tmp'.length)
      const ino = node.ino >= TMP_FIRST_INO && !assigned.has(node.ino) ? node.ino : nextIno++
      assigned.add(ino)
      // A program may set a time before 1970, which a snapshot has no place for
      const changedNs = node.mtimeNs ?? BigInt(Math.floor(node.updatedAtMs)) * 1_000_000n, mtimeNs = changedNs < 0n ? 0n : changedNs
      if (node.kind === 'dir') {
        tmp.dirs.set(sub, { ino, mode: node.mode, mtimeNs })
      } else if (node.kind === 'file') {
        const file = node.file ?? this.file(new Uint8Array(0))
        const stored = file.stored()
        if ((total += stored) > maxBytes) return null
        tmp.files.set(sub, { file, stored, ino, mode: node.unset === true ? null : node.mode, mtimeNs })
      } else {
        tmp.symlinks.set(sub, { ino, target: node.target ?? '', mtimeNs })
      }
    }
    tmp.nextIno = nextIno
    return tmp
  }

  #prollyGet(vfsPath: string): VfsEntry | null {
    if (this.#treeRoot === null) {
      return vfsPath === '/' ? { kind: 'dir', ino: 1, path: '/', mode: 0o755, version: 1, updatedAtMs: 0 } : null
    }
    const cached = this.#committed.get(vfsPath)
    if (cached !== undefined) return cached
    const entry = getCommittedVfsEntry(this.#cas, this.#treeRoot, vfsPath, this.#partition, this.#onMissing)
    this.#committed.set(vfsPath, entry)
    return entry
  }

  /** The committed names of the run's directory `vfsDir`, read where it stood (none when no committed entry is there). */
  #prollyChildren(vfsDir: string): string[] {
    const at = committedPathOf(this.#moves, vfsDir)
    if (at === null) return []
    const read = (): string[] => this.#treeRoot === null ? [] : getCommittedVfsChildren(this.#cas, this.#treeRoot, at, this.#partition, this.#onMissing)
    return this.readDirs.has(at) ? read() : recordedRead<string[], string>(read, listingDigest, digest => { this.readDirs.set(at, digest) })
  }

  /** The committed entry the run sees at `vfsPath`, looked up and recorded where it stood before the run's moves. */
  #recordMntRead(vfsPath: string): VfsEntry | null {
    const at = committedPathOf(this.#moves, vfsPath)
    if (at === null) return null
    const read = (): VfsEntry | null => this.#prollyGet(at)
    if (this.readEntries.has(at)) return read()
    this.#held?.note(ENTRY_BYTES + 2 * at.length)
    return recordedRead(read, vfsEntryDigest, digest => { this.readEntries.set(at, digest) })
  }

  /** Whether the drive holds `sub` as the current phase begins: the committed tree, moved, and what sealed phases put there or took away. */
  #atPhaseStart(sub: string): boolean {
    return !this.#sealedGone.has(sub) && (this.#sealedPresent.has(sub) || this.#recordMntRead(sub) !== null)
  }

  /** `content` as a file of this run's. */
  file(content: Uint8Array | StoredFile): PagedFile {
    return PagedFile.over(content, this.#store)
  }

  /** Whether the run itself wrote what is at `rawPath`. */
  wrote(rawPath: string): boolean {
    const path = this.#split(rawPath)
    return path?.ns === 'tmp' || path?.ns === 'mnt' && this.mntOverlay.has(path.sub)
  }

  /** The file at `rawPath` as it is now, whatever is written there later: empty where there is none. */
  open(rawPath: string): PagedFile {
    const path = this.#split(rawPath)
    const written = path?.ns === 'tmp' ? this.tmpNodes.get(path.sub) : path?.ns === 'mnt' ? this.mntOverlay.get(path.sub) : undefined
    if (written?.file !== undefined) return written.file.snapshot()
    let content: Uint8Array | StoredFile | undefined
    if (path?.ns === 'mnt' && !this.#mntDeletedAnc(path.sub)) content = openCommittedVfsFile(this.#cas, this.#recordMntRead(path.sub), this.#partition)
    else if (path?.ns === 'pkg') {
      const node = this.#pkg.at(path.sub)
      if (node?.kind === 'file') content = node.reader
    } else if (path?.ns === 'chronolog') {
      const node = this.#chronologFs?.stat(path.sub)
      if (node) content = chronologFileContent(node)
    }
    return this.file(content ?? new Uint8Array(0))
  }

  /** The run's clock in nanoseconds. It never goes back, and each change to a file has a later time than the one before. */
  nowNs(): bigint {
    const now = BigInt(this.#timeMs) * 1_000_000n + this.#passed()
    return this.#shown = now > this.#shown ? now : this.#shown
  }
  #changedNs(): bigint {
    const before = this.#shown, now = this.nowNs()
    return now > before ? now : this.#shown = before + 1n
  }

  #touched(ns: 'tmp' | 'mnt', sub: string): { readonly mtimeNs?: bigint } {
    if (!this.#posix) return {}
    const mtimeNs = this.#changedNs()
    if (ns === 'mnt') {
      if (this.#read.has(sub)) this.#times.set(sub, mtimeNs)
      else this.#times.delete(sub)
    }
    return { mtimeNs }
  }

  /** A program opened the file to read it. */
  noteRead(rawPath: string): void {
    const s = this.#posix ? this.#split(rawPath) : null
    if (s?.ns === 'mnt') this.#read.add(s.sub)
  }

  /** Set a file's or directory's modification time; without one, to now. */
  setTime(rawPath: string, mtimeNs?: bigint): number {
    const s = this.#split(rawPath)
    if (s === null) return ERRNO_NOENT
    if (this.stat(rawPath) === null) return ERRNO_NOENT
    if ((s.ns !== 'tmp' && s.ns !== 'mnt') || this.#isPlace(s.ns, s.sub)) return ERRNO_ROFS
    const time = mtimeNs ?? this.#changedNs()
    const node = (s.ns === 'tmp' ? this.tmpNodes : this.mntOverlay).get(s.sub)
    if (node !== undefined) (s.ns === 'tmp' ? this.tmpNodes : this.mntOverlay).set(s.sub, { ...node, mtimeNs: time })
    if (s.ns === 'mnt') this.#times.set(s.sub, time)
    return ERRNO_SUCCESS
  }

  /** Refuse what would take the run past what it may hold, from now on. */
  hold(held: HeldMemory): void { this.#held = held }

  /** Whether `bytes` more fit (always, without `hold`). */
  room(bytes: number): boolean { return this.#held === null || this.#held.take(bytes) }

  /** What the run's files, its changes to the drive and what it looked up there keep. */
  walkHeld(visit: HeldVisitor): void {
    for (const nodes of [this.tmpNodes, this.mntOverlay]) for (const [path, node] of nodes) {
      visit.bytes(NODE_BYTES + 2 * (path.length + (node.target?.length ?? 0)))
      node.file?.walk(visit)
    }
    for (const paths of [this.mntDeleted, this.#read, this.#phaseDeleted.keys(), this.#sealedPresent, this.#sealedGone, this.#times.keys(), this.#modes.keys(), this.readEntries.keys(), this.readDirs.keys()]) {
      for (const path of paths) visit.bytes(ENTRY_BYTES + 2 * path.length)
    }
    for (const blobs of [this.#sealedBlobs, this.#sealedByReferenceBlobs]) for (const blob of blobs) walkStaged(blob, visit)
    for (const commands of [this.#sealed, this.#sealedByReference]) for (const command of commands) visit.bytes(ENTRY_BYTES + 2 * JSON.stringify(command).length)
    this.#chronologFs?.walkHeld(visit)
  }

  setChronologFs(fs: ChronologFs | null): void {
    this.#chronologFs = fs
  }

  get chronologFs(): ChronologFs | null {
    return this.#chronologFs
  }

  flushChronologWrites(blobs: StagedContent[]): void {
    this.#chronologFs?.flushWrites(blobs)
  }

  /** The path to what the run writes at `sub`: the drive's are kept without `/mnt`. */
  #full(ns: 'tmp' | 'mnt', sub: string): string {
    return ns === 'tmp' ? sub : sub === '/' ? '/mnt' : `/mnt${sub}`
  }

  /** Whether it is a place itself: `/tmp`, `/nix` or `/mnt`. */
  #isPlace(ns: 'tmp' | 'mnt', sub: string): boolean {
    return ns === 'tmp' ? parentOf(sub) === '/' : sub === '/'
  }

  /** `/proc` as the process sees it whose turn it is, where a job has one. */
  proc: ProcTree | null = null

  #split(rawPath: string): { readonly ns: 'root' | 'mnt' | 'pkg' | 'tmp' | 'dev' | 'proc' | 'chronolog'; readonly sub: string } | null {
    const p = normPath(rawPath)
    if (p === null) return null
    if (p === '/') return { ns: 'root', sub: '/' }
    if (p === '/mnt') return { ns: 'mnt', sub: '/' }
    if (p.startsWith('/mnt/')) return { ns: 'mnt', sub: p.slice(4) }
    if (this.#posix ? inPackages(p) : p === '/pkg' || p.startsWith('/pkg/')) return { ns: 'pkg', sub: p }
    if (p === '/dev') return { ns: 'dev', sub: '/' }
    if (p.startsWith('/dev/')) return { ns: 'dev', sub: p.slice(4) }
    if (p === '/tmp' || p.startsWith('/tmp/')) return { ns: 'tmp', sub: p }
    if (this.#posix && (p === '/nix' || p.startsWith('/nix/'))) return { ns: 'tmp', sub: p }
    if (this.#posix && isProc(p)) return { ns: 'proc', sub: p }
    if (this.#chronologFs !== null && ChronologFs.split(p) !== null) return { ns: 'chronolog', sub: p }
    return null
  }

  #mntDeletedAnc(sub: string): boolean {
    if (this.mntDeleted.has(sub)) return true
    for (let anc = parentOf(sub); anc !== '/'; anc = parentOf(anc)) {
      if (this.mntDeleted.has(anc) && !this.mntOverlay.has(anc)) return true
    }
    return false
  }

  stat(rawPath: string): { readonly kind: 'file' | 'dir' | 'symlink' | 'device'; readonly ino: number; readonly size: number; readonly mode: number; readonly updatedAtMs: number; readonly dev?: number; readonly mtimeNs?: bigint; readonly target?: string; readonly readOnly: boolean } | null {
    const s = this.#split(rawPath)
    if (s === null) return null
    if (s.ns === 'chronolog') {
      const node = this.#chronologFs?.stat(s.sub) ?? null
      return node === null ? null : { ...node, updatedAtMs: node.updatedAtMs ?? this.#timeMs }
    }
    if (s.ns === 'proc') return this.proc?.stat(s.sub) ?? null
    if (s.ns === 'root') return { kind: 'dir', ino: 1, size: 0, mode: 0o555, updatedAtMs: 0, readOnly: true }
    if (s.ns === 'dev') {
      if (s.sub === '/') return { kind: 'dir', ino: 20, size: 0, mode: 0o555, updatedAtMs: 0, readOnly: true }
      const name = s.sub.slice(1)
      return !Object.hasOwn(DEVICE_INODES, name) ? null : { kind: 'device', ino: DEVICE_INODES[name]!, size: 0, mode: 0o666, updatedAtMs: 0, readOnly: false }
    }
    if (s.ns === 'tmp') {
      const n = this.tmpNodes.get(s.sub)
      if (n === undefined) return null
      return { kind: n.kind, ino: n.ino, size: n.file?.byteLength ?? 0, mode: modeOf(n), updatedAtMs: n.updatedAtMs, ...(n.mtimeNs !== undefined ? { mtimeNs: n.mtimeNs } : {}), ...(n.target !== undefined ? { target: n.target } : {}), readOnly: false }
    }
    if (s.ns === 'pkg') {
      const node = this.#pkg.at(s.sub)
      if (node === null) return null
      return node.kind === 'dir'
        ? { kind: 'dir', ino: node.ino, size: 0, mode: 0o555, updatedAtMs: 0, readOnly: true }
        : { kind: 'file', ino: node.ino, size: node.size, mode: node.executable ? 0o555 : 0o444, updatedAtMs: 0, readOnly: true }
    }
    // /mnt
    const o = this.mntOverlay.get(s.sub)
    if (o !== undefined) return { kind: o.kind, ino: o.ino, size: o.file?.byteLength ?? 0, mode: modeOf(o), updatedAtMs: o.updatedAtMs, ...(o.mtimeNs !== undefined ? { mtimeNs: o.mtimeNs } : {}), ...(o.target !== undefined ? { target: o.target } : {}), readOnly: false }
    if (this.#mntDeletedAnc(s.sub)) return null
    const e = this.#recordMntRead(s.sub)
    if (e === null) return null
    const mtimeNs = this.#times.get(s.sub) ?? entryTime(e)
    return { kind: e.kind, ...(mtimeNs !== undefined ? { mtimeNs } : {}), ino: e.ino ?? 10, size: e.size ?? 0, mode: this.#modes.get(s.sub) ?? e.mode ?? (e.kind === 'dir' ? 0o755 : 0o644), updatedAtMs: e.updatedAtMs ?? 0, ...(e.target !== undefined ? { target: e.target } : {}), readOnly: false }
  }

  /** What is in a directory, by name. A program reads a large one in many calls: the last one listed is kept until something changes. */
  readdir(rawPath: string): Listing | null {
    if (this.#listed?.path === rawPath) return this.#listed.items
    const items = this.#list(rawPath), ns = items === null ? undefined : this.#split(rawPath)?.ns
    if (items !== null && (ns === 'tmp' || ns === 'mnt')) this.#listed = { path: rawPath, items }
    return items
  }

  #list(rawPath: string): Listing | null {
    const s = this.#split(rawPath)
    if (s === null) return null
    if (s.ns === 'chronolog') return this.#chronologFs?.readdir(s.sub) ?? null
    if (s.ns === 'proc') return this.proc?.readdir(s.sub) ?? null
    if (s.ns === 'root') {
      const base: { readonly name: string; readonly kind: 'file' | 'dir' | 'symlink' | 'device'; readonly ino: number; readonly mode?: number }[] = [
        { name: 'dev', kind: 'dir', ino: 20 },
        { name: 'mnt', kind: 'dir', ino: 1 },
        ...(this.#posix ? [{ name: 'nix', kind: 'dir' as const, ino: 23 }, { name: 'proc', kind: 'dir' as const, ino: 1 }] : []),
        { name: 'pkg', kind: 'dir', ino: 3 },
        { name: 'tmp', kind: 'dir', ino: 2 },
      ]
      if (this.#posix || this.#chronologFs !== null) {
        return [...base, ...(this.#posix ? SYSTEM_DIRS.map(dir => ({ ...dir, kind: 'dir' as const })) : []), ...this.#chronologFs?.rootEntries() ?? []].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
      }
      return base
    }
    if (s.ns === 'dev') {
      return s.sub === '/' ? DEVICE_NAMES.map(name => ({ name, kind: 'device' as const, ino: DEVICE_INODES[name]! })) : null
    }
    if (s.ns === 'tmp') {
      const dir = this.tmpNodes.get(s.sub)
      if (dir === undefined || dir.kind !== 'dir') return null
      const prefix = `${s.sub}/`
      const out: { name: string; kind: 'file' | 'dir' | 'symlink'; ino: number; mode: number }[] = []
      for (const [p, n] of this.tmpNodes.entries()) {
        if (p !== s.sub && p.startsWith(prefix) && !p.slice(prefix.length).includes('/')) {
          out.push({ name: p.slice(prefix.length), kind: n.kind, ino: n.ino, mode: n.mode })
        }
      }
      return out.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    }
    if (s.ns === 'pkg') return this.#pkg.list(s.sub)
    // /mnt
    const st = this.stat(rawPath)
    if (st === null || st.kind !== 'dir') return null
    const byName = new Map<string, { kind: 'file' | 'dir' | 'symlink'; ino: number; mode?: number }>()
    if (!this.#mntDeletedAnc(s.sub)) {
      const names = [...this.#prollyChildren(s.sub)]
      // The names the run's moves put there, after the committed ones
      for (const name of movedInNames(this.#moves, s.sub)) if (!names.includes(name)) names.push(name)
      for (const name of names) {
        const childSub = s.sub === '/' ? `/${name}` : `${s.sub}/${name}`
        if (this.mntDeleted.has(childSub) && !this.mntOverlay.has(childSub)) continue
        // A listing shows each child's kind and inode: both are observations of the child.
        const ce = this.#recordMntRead(childSub)
        if (ce !== null) byName.set(name, { kind: ce.kind, ino: ce.ino ?? 10, ...(ce.mode === undefined ? {} : { mode: ce.mode }) })
      }
    }
    const prefix = s.sub === '/' ? '/' : `${s.sub}/`
    for (const [p, o] of this.mntOverlay.entries()) {
      if (p !== s.sub && p.startsWith(prefix) && !p.slice(prefix.length).includes('/')) {
        byName.set(p.slice(prefix.length), { kind: o.kind, ino: o.ino, mode: o.mode })
      }
    }
    return [...byName.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([name, info]) => ({ name, ...info }))
  }

  /** Put `file` at `rawPath`. A descriptor owns its file's content, which `open` copies: the tree takes it as it is. */
  writeFile(rawPath: string, file: PagedFile, setMode?: number): number {
    this.#listed = undefined
    const mode = setMode ?? 0o644
    const s = this.#split(rawPath)
    if (s === null) return ERRNO_ROFS
    if (s.ns === 'chronolog') return !this.room(NODE_BYTES + file.byteLength) ? ERRNO_NOSPC : this.#chronologFs?.writeFile(s.sub, file.bytes(), mode) ?? ERRNO_ROFS
    if (s.ns !== 'tmp' && s.ns !== 'mnt') return ERRNO_ROFS
    const pst = this.stat(this.#full(s.ns, parentOf(s.sub)))
    if (pst === null) return ERRNO_NOENT
    if (pst.kind !== 'dir') return ERRNO_NOTDIR
    const cur = this.stat(rawPath)
    if (cur !== null && cur.kind === 'dir') return ERRNO_ISDIR
    if (!this.room(cur === null ? NODE_BYTES + 2 * s.sub.length : 0)) return ERRNO_NOSPC
    const map = s.ns === 'tmp' ? this.tmpNodes : this.mntOverlay
    const unset = this.#posix && (cur === null ? setMode === undefined : map.get(s.sub)?.unset === true)
    map.set(s.sub, { kind: 'file', ino: cur?.ino ?? this.#nextIno++, mode: unset ? mode : cur?.mode ?? mode, ...(unset ? { unset } : {}), file, updatedAtMs: this.#timeMs, ...this.#touched(s.ns, s.sub), ...(s.ns === 'mnt' ? { phase: this.#phase } : {}) })
    if (s.ns === 'mnt') {
      this.mntDeleted.delete(s.sub)
      if (this.#phaseDeleted.get(s.sub) === 'file') this.#phaseDeleted.delete(s.sub)
    }
    return ERRNO_SUCCESS
  }

  sendControl(control: ControlFile, bytes: Uint8Array): number {
    return this.#chronologFs?.sendControl(control, bytes) ?? ERRNO_ROFS
  }

  mkdir(rawPath: string, mode = 0o755): number {
    this.#listed = undefined
    const s = this.#split(rawPath)
    if (s === null) return ERRNO_ROFS
    if (s.ns === 'chronolog') return this.#chronologFs?.mkdir(s.sub) ?? ERRNO_ROFS
    if (s.ns !== 'tmp' && s.ns !== 'mnt') return ERRNO_ROFS
    if (this.stat(rawPath) !== null) return ERRNO_EXIST
    const pst = this.stat(this.#full(s.ns, parentOf(s.sub)))
    if (pst === null) return ERRNO_NOENT
    if (pst.kind !== 'dir') return ERRNO_NOTDIR
    if (!this.room(NODE_BYTES + 2 * s.sub.length)) return ERRNO_NOSPC
    const map = s.ns === 'tmp' ? this.tmpNodes : this.mntOverlay
    map.set(s.sub, { kind: 'dir', ino: this.#nextIno++, mode, updatedAtMs: this.#timeMs, ...this.#touched(s.ns, s.sub), ...(s.ns === 'mnt' ? { phase: this.#phase } : {}) })
    if (s.ns === 'mnt') {
      this.mntDeleted.delete(s.sub)
      if (this.#phaseDeleted.get(s.sub) === 'dir') this.#phaseDeleted.delete(s.sub)
    }
    return ERRNO_SUCCESS
  }

  /** Make a symbolic link in `/tmp`, `/nix` or on the drive (`posix-processes-v1`). */
  symlink(target: string, rawPath: string): number {
    this.#listed = undefined
    const s = this.#split(rawPath)
    if (s === null) return ERRNO_ROFS
    if (s.ns !== 'tmp' && s.ns !== 'mnt') return ERRNO_ROFS
    if (this.stat(rawPath) !== null) return ERRNO_EXIST
    const pst = this.stat(this.#full(s.ns, parentOf(s.sub)))
    if (pst === null) return ERRNO_NOENT
    if (pst.kind !== 'dir') return ERRNO_NOTDIR
    if (!this.room(NODE_BYTES + 2 * (s.sub.length + target.length))) return ERRNO_NOSPC
    const map = s.ns === 'tmp' ? this.tmpNodes : this.mntOverlay
    map.set(s.sub, { kind: 'symlink', ino: this.#nextIno++, mode: 0o777, target, updatedAtMs: this.#timeMs, ...this.#touched(s.ns, s.sub), ...(s.ns === 'mnt' ? { phase: this.#phase } : {}) })
    if (s.ns === 'mnt') this.mntDeleted.delete(s.sub)
    return ERRNO_SUCCESS
  }

  /**
   * Where `path` leads through symbolic links (`posix-processes-v1`), the last name's own only with
   * `follow`. An entry that is there has no link above it, so only a missing one has its folders
   * looked at. A number is the errno: a link that leads in a circle, or a file where a directory should be.
   */
  resolve(path: string, follow: boolean): string | number {
    let at = path
    for (let links = 0; links <= MAX_LINKS; links++) {
      let link = at
      let st = this.stat(link)
      if (st !== null && (st.kind !== 'symlink' || !follow || !this.#posix)) return at
      while (st === null && link !== '/') {
        link = parentOf(link)
        // The drive's own root is a directory: no need to read it, nor for the run to depend on it
        if (link === '/mnt') return at
        st = this.stat(link)
      }
      if (st !== null && st.kind !== 'symlink') return st.kind === 'dir' ? at : ERRNO_NOTDIR
      if (st === null || !this.#posix) return at
      const target = st.target ?? ''
      const next = normPath(`${target.startsWith('/') ? '' : parentOf(link)}/${target}${at.slice(link.length)}`)
      if (next === null) return ERRNO_NOENT
      at = next
    }
    return ERRNO_LOOP
  }

  unlink(rawPath: string, requireDir: boolean): number {
    this.#listed = undefined
    const s = this.#split(rawPath)
    if (s === null) return ERRNO_ROFS
    if (s.ns === 'chronolog') return requireDir ? (this.#chronologFs?.rmdir(s.sub) ?? ERRNO_ROFS) : (this.#chronologFs?.unlink(s.sub) ?? ERRNO_ROFS)
    if (s.ns !== 'tmp' && s.ns !== 'mnt') return ERRNO_ROFS
    if (this.#isPlace(s.ns, s.sub)) return ERRNO_ACCES
    const cur = this.stat(rawPath)
    if (cur === null) return ERRNO_NOENT
    if (requireDir && cur.kind !== 'dir') return ERRNO_NOTDIR
    if (!requireDir && cur.kind === 'dir') return ERRNO_ISDIR
    if (requireDir) {
      const children = this.#list(rawPath)
      if (children !== null && children.length > 0) return ERRNO_NOTEMPTY
    }
    if (s.ns === 'tmp') {
      this.tmpNodes.delete(s.sub)
    } else {
      this.mntOverlay.delete(s.sub)
      this.mntDeleted.add(s.sub)
      if (!this.#phaseDeleted.has(s.sub)) this.#phaseDeleted.set(s.sub, cur.kind as OverlayNode['kind'])
      this.#times.delete(s.sub)
      this.#modes.delete(s.sub)
    }
    return ERRNO_SUCCESS
  }

  /**
   * Rename within `/tmp` or within the drive (between them EXDEV: the caller copies). A directory
   * moves whole: in `/tmp` its nodes are rekeyed; on the drive, as is a file the drive holds as the
   * phase begins, it moves by reference (the phase's commands are sealed, then a `move` is staged).
   * A file the current phase wrote moves with its bytes. Refused as a resident step refuses it: a
   * directory onto a file (NOTDIR), onto a non-empty directory (NOTEMPTY), below itself (INVAL), a
   * drive directory without a drive tree (NOSYS).
   */
  rename(fromRaw: string, toRaw: string): number {
    this.#listed = undefined
    const from = this.#split(fromRaw)
    const to = this.#split(toRaw)
    if (from === null || to === null) return ERRNO_ROFS
    if (from.ns === 'chronolog' && to.ns === 'chronolog') return this.#chronologFs?.rename(from.sub, to.sub) ?? ERRNO_ROFS
    if ((from.ns !== 'tmp' && from.ns !== 'mnt') || (to.ns !== 'tmp' && to.ns !== 'mnt')) return ERRNO_ROFS
    if (from.ns !== to.ns) return ERRNO_XDEV
    if (this.#isPlace(from.ns, from.sub) || this.#isPlace(to.ns, to.sub)) return ERRNO_ACCES
    const st = this.stat(fromRaw)
    if (st === null) return ERRNO_NOENT
    if (from.sub === to.sub) return ERRNO_SUCCESS
    const dst = this.stat(toRaw)
    if (st.kind === 'dir') {
      if (from.ns === 'mnt') this.readMounted = this.#treeRoot !== null
      if (from.ns === 'mnt' && this.#treeRoot === null) return ERRNO_NOSYS
      if (dst !== null && dst.kind !== 'dir') return ERRNO_NOTDIR
      if (to.sub.startsWith(from.sub + '/')) return ERRNO_INVAL
      if (dst !== null && (this.#list(toRaw)?.length ?? 0) > 0) return ERRNO_NOTEMPTY
    } else if (st.kind !== 'file' && !(this.#posix && st.kind === 'symlink')) {
      return ERRNO_NOSYS
    } else if (dst?.kind === 'dir') {
      return ERRNO_ISDIR
    }
    if (dst === null) {
      const pst = this.stat(this.#full(to.ns, parentOf(to.sub)))
      if (pst === null) return ERRNO_NOENT
      if (pst.kind !== 'dir') return ERRNO_NOTDIR
    }
    if (st.kind === 'dir' && from.ns === 'tmp') {
      moveKeys(this.tmpNodes, from.sub, to.sub)
      return ERRNO_SUCCESS
    }
    if (st.kind === 'symlink') {
      if (dst !== null) this.unlink(toRaw, false)
      const rc = this.symlink(st.target ?? '', toRaw)
      return rc === ERRNO_SUCCESS ? this.unlink(fromRaw, false) : rc
    }
    const node = from.ns === 'mnt' ? this.mntOverlay.get(from.sub) : undefined
    const phaseOwns = node?.phase === this.#phase || this.#phaseDeleted.has(from.sub)
    if (from.ns === 'mnt' && (st.kind === 'dir' || (this.#treeRoot !== null && !phaseOwns && this.#atPhaseStart(from.sub)))) {
      this.#seal()
      const move = { command: 'move', arguments: { from: from.sub, to: to.sub, ...(dst !== null ? { overwrite: true } : {}) } }
      this.#sealed.push(move)
      this.#sealedByReference.push(move)
      this.#moves.push({ from: from.sub, to: to.sub })
      for (const keys of [this.mntOverlay, this.mntDeleted, this.#sealedPresent, this.#sealedGone, this.#times, this.#modes] as (Map<string, unknown> | Set<string>)[]) moveKeys(keys, from.sub, to.sub)
      if (this.#posix) this.#times.set(to.sub, st.mtimeNs ?? BigInt(st.updatedAtMs) * 1_000_000n)
      return ERRNO_SUCCESS
    }
    const rc = this.writeFile(toRaw, this.open(fromRaw), st.mode)
    if (rc !== ERRNO_SUCCESS) return rc
    if (this.#posix) {
      this.chmod(toRaw, st.mode)
      const kept = to.ns === 'mnt' && (this.#times.has(to.sub) || this.#times.has(from.sub))
      if (st.mtimeNs !== undefined) this.setTime(toRaw, st.mtimeNs)
      if (to.ns === 'mnt' && !kept) this.#times.delete(to.sub)
    }
    return this.unlink(fromRaw, false)
  }

  /**
   * Set the permission bits of a file or directory (`posix-processes-v1`). Of what the run did not write only the mode is
   * staged, so who changes the file meanwhile and this run do not undo each other.
   */
  chmod(rawPath: string, bits: number): number {
    this.#listed = undefined
    const s = this.#split(rawPath)
    if (s === null) return ERRNO_NOENT
    const st = this.stat(rawPath)
    if (st === null) return ERRNO_NOENT
    const mode = isFifo(st) ? MODE_FIFO | bits : bits
    if (s.ns !== 'tmp' && s.ns !== 'mnt') return ERRNO_ROFS
    const map = s.ns === 'tmp' ? this.tmpNodes : this.mntOverlay
    const node = map.get(s.sub)
    if (node === undefined) {
      if (st.mode !== mode && s.sub === '/') return ERRNO_ROFS
      if (st.mode !== mode) this.#modes.set(s.sub, mode)
      return ERRNO_SUCCESS
    }
    const { unset: _, ...rest } = node
    map.set(s.sub, { ...rest, mode, ...(s.ns === 'mnt' ? { phase: this.#phase } : {}) })
    return ERRNO_SUCCESS
  }

  /**
   * The commands for what the run did on the drive in its current phase; `blobs` receives the files recorded by reference.
   * With `times`, those yet to be told, the files of a `writeTree` take theirs along.
   */
  #phaseCommands(blobs: StagedContent[], byReference = false, times?: Map<string, string>): DriveCommand[] {
    const cmds: DriveCommand[] = []
    const deleted = new Set(this.#phaseDeleted.keys())
    // Of a directory made anew each file it had is named, or in the fewest commands the directory
    if (byReference) for (const [p, n] of this.mntOverlay) if (n.phase === this.#phase && n.kind === 'dir') deleted.add(p)
    for (const p of [...deleted].sort((a, b) => b.length - a.length || (a < b ? -1 : 1))) {
      // Whether the run deletes a path depends on the drive: a committed lookup is recorded.
      if (!this.#atPhaseStart(p)) continue
      cmds.push({ command: 'delete', arguments: { path: p } })
    }
    const entries = [...this.mntOverlay.entries()].filter(([, n]) => n.phase === this.#phase)
    const byPath = (a: [string, OverlayNode], b: [string, OverlayNode]) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)
    for (const [p, e] of entries.filter(([, n]) => n.kind === 'dir').sort((a, b) => a[0].length - b[0].length || byPath(a, b))) {
      cmds.push({ command: 'mkdir', arguments: { path: p, mode: e.mode } })
    }
    for (const [p, e] of entries.filter(([, n]) => n.kind === 'symlink').sort(byPath)) {
      cmds.push({ command: 'symlink', arguments: { path: p, target: e.target ?? '' } })
    }
    // Files inline while they fit, the rest by reference, many as one writeTree (stageDriveFiles).
    const files = entries.filter(([, n]) => n.kind === 'file').sort(byPath).map(([p, e]) => [p, e.file!, modeOf(e), times?.get(p)] as const)
    const { trees, writes } = stageDriveFiles(files, undefined, blobs, byReference ? 0 : undefined)
    // A writeTree makes the directories above its files: a mkdir of one of them, of its mode, is not staged.
    const made = driveTreeDirs(trees)
    for (const path of treeTimed(trees)) times?.delete(path)
    const kept = cmds.filter(c => c.command !== 'mkdir' || c.arguments.mode !== 0o755 || !made.has(c.arguments.path as string))
    return [...(byReference ? listedDeletes(outermostDeletes(kept), undefined, blobs, true) : kept), ...driveTreeCommands(trees, blobs), ...writes]
  }

  /** Stage the phase's commands, and begin the next phase on the drive they leave. */
  #seal(): void {
    pushAll(this.#sealedByReference, this.#phaseCommands(this.#sealedByReferenceBlobs, true))
    pushAll(this.#sealed, this.#phaseCommands(this.#sealedBlobs))
    for (const p of this.#phaseDeleted.keys()) {
      this.#sealedGone.add(p)
      this.#sealedPresent.delete(p)
    }
    for (const [p, node] of this.mntOverlay) {
      if (node.phase !== this.#phase) continue
      this.#sealedPresent.add(p)
      this.#sealedGone.delete(p)
    }
    this.#phaseDeleted.clear()
    this.#phase++
  }

  /**
   * The drive commands this run stages, sealed phases first; `blobs` receives the files recorded by
   * reference. `byReference`: with every file by reference, the fewest commands.
   */
  stagedVfsCommands(blobs: StagedContent[], byReference = false): readonly DriveCommand[] {
    pushAll(blobs, byReference ? this.#sealedByReferenceBlobs : this.#sealedBlobs)
    const times = new Map([...this.#times].map(([path, time]) => [path, String(time)]))
    return [...(byReference ? this.#sealedByReference : this.#sealed), ...this.#phaseCommands(blobs, byReference, times), ...this.#modeCommands(), ...timeCommands(times, undefined, blobs, true)]
  }

  #modeCommands(): DriveCommand[] {
    // What the run wrote since is staged with its mode
    return [...this.#modes].filter(([path]) => !this.mntOverlay.has(path)).sort(([a], [b]) => (a < b ? -1 : 1)).map(([path, mode]) => ({ command: 'chmod', arguments: { path, mode } }))
  }

  /** Snapshot read sets (excluding paths created/modified purely inside overlay before any prior read). */
  snapshotReads(): { readonly entries: Record<string, string | null>; readonly dirs: Record<string, string> } {
    const entries: Record<string, string | null> = {}
    for (const [k, v] of [...this.readEntries.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) entries[k] = v
    const dirs: Record<string, string> = {}
    for (const [k, v] of [...this.readDirs.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) dirs[k] = v
    return { entries, dirs }
  }
}

/** Whether an output is within `WASI_PROC_V3_OUTPUT_LIMITS`. */
export function fitsWasiProcV3Output(output: JsonValue): boolean {
  try {
    canonicalJson(output, WASI_PROC_V3_OUTPUT_LIMITS)
    return true
  } catch {
    return false
  }
}

// --- Read-set validation for trusting replicas (zero Wasm execution!) ----------------------------

export type ProcTopicQueryFn = (topic: string, query: JsonValue) => Promise<{ readonly value?: JsonValue; readonly error?: string }>

/**
 * `read()`, started again for each node it misses once that is loaded, for as long as each is one
 * this read has not had yet. Null when a node comes round again: the cache cannot hold what the
 * read needs at once. `absent` is what to throw for a node this device does not have.
 */
async function readLoading<T>(
  cas: ContentAddressedStore, partition: CasPartition | 'any', hydrated: Set<string>, read: () => T,
  absent: (err: MissingDependencyError) => Error,
): Promise<{ readonly value: T } | null> {
  const had = new Set<string>()
  for (;;) {
    try {
      return { value: read() }
    } catch (err) {
      if (!(err instanceof MissingDependencyError)) throw err
      if (had.has(err.hash)) return null
      had.add(err.hash)
      if (!await loadWasiFault(cas, err, partition, hydrated)) throw absent(err)
    }
  }
}

export async function validateWasiProcV3Reads(
  cas: ContentAddressedStore,
  partition: CasPartition | 'any',
  context: JsonValue,
  reads: JsonValue,
  queryTopic?: ProcTopicQueryFn,
): Promise<boolean> {
  if (!isRecord(reads)) return false
  const r = reads as unknown as Partial<WasiProcV3Reads>
  if (!Array.isArray(r.log)) return false
  // A run that read more paths than a read set holds names the drive instead (`storedWasiProcV3Reads`)
  const drive = (reads as Partial<WasiProcV3DriveReads>).drive
  if (drive !== undefined) {
    if (r.entries !== undefined || r.dirs !== undefined || r.trees !== undefined || drive !== wasiDriveRoot(context)) return false
  } else if (!isRecord(r.entries) || !isRecord(r.dirs) || (r.trees !== undefined && !isRecord(r.trees))) return false

  if (r.mountedDrive !== undefined && r.mountedDrive !== (wasiDriveRoot(context) !== null)) return false
  if ((r.context ?? null) !== null && r.context !== wasiContextDigest(context)) return false

  if (r.users !== undefined) {
    if (!isRecord(r.users)) return false
    const lookup = wasiProcUsers(context)
    for (const [key, expected] of Object.entries(r.users)) {
      const answer = lookup(key)
      if (answer === undefined || userLookupDigest(answer) !== expected) return false
    }
  }

  const treeRoot = wasiDriveRoot(context)

  const need = Object.entries(r.entries ?? {})
  const dirs = Object.entries(r.dirs ?? {})
  const trees = Object.entries(r.trees ?? {})
  if ((need.length > 0 || dirs.length > 0 || trees.length > 0) && treeRoot !== null) {
    const onMissing = (h: string): never => { throw new MissingDependencyError(h, 'cas') }
    const checks = function* (): Generator<() => boolean> {
      for (const [vfsPath, expected] of need) yield () => readDigest(() => getCommittedVfsEntry(cas, treeRoot, vfsPath, partition, onMissing), vfsEntryDigest) === expected
      for (const [vfsDir, expected] of dirs) yield () => readDigest(() => getCommittedVfsChildren(cas, treeRoot, vfsDir, partition, onMissing), listingDigest) === expected
      for (const [path, expected] of trees) yield () => readDigest(() => vfsRegionDigest(cas, treeRoot, path, partition, hashes => { throw new MissingContentNodesError(hashes[0]!, hashes) }), digest => digest) === expected
    }
    const hydrated = new Set<string>()
    // A load goes on with the read it stopped: the drive's root does not change, so a read that
    // held still holds, also when the cache has let go of its nodes since
    for (const holds of checks()) {
      // Reads entries along those paths, nothing else: a fold fetches the node alone, never what
      // it links (another drive's closure)
      const held = await readLoading(cas, partition, hydrated, holds, err => err instanceof MissingContentNodesError ? err : new MissingContentNodesError(err.hash))
      // Unchecked is not valid: the step runs instead
      if (held === null || !held.value) return false
    }
  } else if (treeRoot === null) {
    for (const [vfsPath, expected] of need) {
      const fallback = vfsPath === '/' ? vfsEntryDigest({ kind: 'dir', ino: 1, path: '/', mode: 0o755, version: 1, updatedAtMs: 0 }) : null
      if (fallback !== expected) return false
    }
    for (const [, expected] of dirs) {
      if (listingDigest([]) !== expected) return false
    }
    for (const [path, expected] of trees) if (vfsRegionDigest(cas, null, path, partition, () => { throw new Error('unreachable') }) !== expected) return false
  }

  for (const item of r.log) {
    if (!isRecord(item) || typeof item.topic !== 'string' || typeof item.answer !== 'string') return false
    if (queryTopic === undefined) return false
    const ans = await queryTopic(item.topic, (item.query ?? null) as JsonValue)
    if (topicAnswerDigest(ans) !== item.answer) return false
  }
  return true
}

/** A looked-up drive entry as a read set reports it (`DeriveReadEntry`): what is there, by content. */
export function deriveReadEntry(e: VfsEntry | null): DeriveReadEntry | null {
  if (e === null) return null
  const contentRef = e.kind !== 'file' ? null : e.pageRoot ?? (typeof e.ref === 'string' ? e.ref : null)
  return { kind: e.kind, contentRef, size: e.size ?? 0, ...(e.kind === 'symlink' && typeof e.target === 'string' ? { target: e.target } : {}) }
}

/**
 * The read set `derive({ ..., reads: true })` reports for a WASI run (`DeriveReadSet`): each path of
 * `reads.entries` looked up in the request's drive. The replica checked those entries against the
 * same drive (`validateWasiProcV3Reads`, or by running), so this depends only on the answer and the
 * request, never on how the replica came to know it. An entry the drive's tree contradicts itself
 * about is none here. Null for a read set of another shape.
 */
export async function describeWasiProcV3Reads(
  cas: ContentAddressedStore,
  partition: CasPartition | 'any',
  context: JsonValue,
  reads: JsonValue,
): Promise<DeriveReadSet | null> {
  if (!isRecord(reads)) return null
  const r = reads as unknown as Partial<WasiProcV3Reads>
  if (!isRecord(r.entries) || typeof r.pure !== 'boolean') return null
  const paths = Object.keys(r.entries).sort()
  if (paths.length > MAX_DERIVE_READ_ENTRIES) return null
  const treeRoot = wasiDriveRoot(context)
  const onMissing = (h: string): never => { throw new MissingDependencyError(h, 'cas') }
  const entries: Record<string, DeriveReadEntry | null> = {}, hydrated = new Set<string>()
  for (const vfsPath of paths) {
    if (treeRoot === null) {
      entries[vfsPath] = vfsPath === '/' ? { kind: 'dir', contentRef: null, size: 0 } : null
      continue
    }
    const entry = r.entries[vfsPath] === INVALID_READ ? { value: null }
      : await readLoading(cas, partition, hydrated, () => deriveReadEntry(getCommittedVfsEntry(cas, treeRoot, vfsPath, partition, onMissing)), err => err)
    // The asking program sees this, so it never depends on what this device's cache holds
    if (entry === null) throw new HostFaultError('WASI_PROC_V3_READS_UNDESCRIBED')
    entries[vfsPath] = entry.value
  }
  return { entries, pure: r.pure }
}

// --- Core execution engine -----------------------------------------------------------------------

class WasiExitSignal extends Error {
  readonly code: number
  constructor(code: number) {
    super(`WASI_EXIT:${code}`)
    this.code = code
  }
}

/** A process whose program another takes the place of (`proc_exec`): what that is, is in its `ProcessTurn`. */
class WasiReplaced extends Error {}

/** The thread that runs ends in the middle of its calls (`thread_exit`). */
class WasiThreadEnded extends Error {}

/** A process that ends itself with a signal (`proc_kill`). */
class WasiSignalled extends Error {
  constructor(readonly signal: number) { super(`WASI_SIGNAL:${signal}`) }
}

class WasiGuestTrap extends Error {}

/** Whether `error` ends the run, or stops this device's attempt at it, whichever process it was thrown in. */
const endsRun = (error: unknown): boolean => [
  PendingProcQueryError, MissingDependencyError, PendingWasmCompileError, FuelExhaustedError, TooManyQueriesError, WasmStackExhaustedError, WasmModuleRejectedError,
  HostFaultError, WasiGuestTrap, WasiDeadlockError, AwayLostError, OtherFormError,
].some(kind => error instanceof kind)

class WasiDeadlockError extends Error {
  constructor() {
    super('wasi:deadlock')
    this.name = 'WasiDeadlockError'
  }
}

/**
 * A process used its program's fuel budget. The process whose package set that budget stops; a
 * child without a budget of its own shares its parent's, so the error passes up to that process.
 */
class ProgramFuelLimitError extends Error {
  constructor() {
    super('WASI_PROGRAM_FUEL_LIMIT')
  }
}

/**
 * The fuel a program may use, itself and what it starts, when its package (`tool.limits.maxFuel`) or who started it set that.
 * It lies within the budgets `above` it.
 */
interface FuelBudget { left: number; readonly above: FuelBudget | null }

function* budgets(budget: FuelBudget): Generator<FuelBudget> { for (let b: FuelBudget | null = budget; b !== null; b = b.above) yield b }

/** `budget`, or one of `maxFuel` within it. */
const within = (budget: FuelBudget, maxFuel: number | undefined): FuelBudget => maxFuel === undefined ? budget : { left: maxFuel, above: budget }

const RUN_BUDGET: FuelBudget = { left: Infinity, above: null }

/** Counts the fuel used since the last call for whoever ran, and lets a process with `budget` run from here on. */
function runFor(shared: SharedProcState, budget: FuelBudget): void {
  const { turn, fuel: { remaining } } = shared
  let left = Infinity
  for (const b of budgets(turn.budget)) b.left -= turn.from - remaining
  for (const b of budgets(budget)) left = Math.min(left, b.left)
  shared.turn = { budget, from: remaining, floor: Math.max(0, remaining - Math.max(0, left)) }
}

interface OpenFd {
  readonly kind: 'stdin' | 'stdout' | 'stderr' | 'preopen' | 'file' | 'dir' | 'device' | 'place'
  readonly of?: FileKind
  /** Where it is: a rename of it, or of a directory above it, moves it (`path_rename`). */
  path: string
  readonly writable: boolean
  /** Opened without the right to read: reads and maps are refused. */
  readonly writeOnly?: true
  append: boolean
  offset: number
  /** What standard input gives, or the answer of `/dev/chronolog`. */
  data: Uint8Array
  /**
   * A file's content: one for all descriptions open at a path. A drive file is as it was when the first of
   * them opened it, with what this run writes.
   */
  readonly content?: PagedFile
  /** Its file was removed or replaced: what is written now shows in no path. */
  detached?: true
  packageDir?: NonNullable<ReturnType<DemandVfs['readdir']>>
  /** `/dev/chronolog`: the request written so far (its answer is `data`). */
  request?: Uint8Array
  /** For a control file, what it commands: sent on sync, on close and when the program ends. */
  readonly control?: ControlFile
}
/** What is known of a directory that was removed while somebody has it open. */
const REMOVED_DIRECTORY = { kind: 'dir', ino: 10, size: 0, mode: 0o755, updatedAtMs: 0, readOnly: false } as const
const root = (): OpenFd => ({ kind: 'preopen', path: '/', writable: true, append: false, offset: 0, data: new Uint8Array(0) })

function fdSize(entry: OpenFd): number {
  return entry.content?.byteLength ?? entry.data.byteLength
}

/** The descriptions open of the file at `path`, in every process of the run. */
function* openAt(shared: SharedProcState, path: string): Generator<OpenFd, undefined> {
  for (const job of shared.opened) for (const entry of job()) if (entry.path === path && !entry.detached && entry.kind === 'file') yield entry
}

/** What a rename moves: what the processes of the run have open, and their directories. */
function* placesOf(shared: SharedProcState): Generator<OpenFd | Directory, undefined> {
  for (const job of shared.opened) yield* job()
  for (const job of shared.directories) yield* job()
}

/** Observes a run without changing it (process proofs record their witness this way). */
export interface WasiProcV3Observer {
  /** The read set the attempt observed, for every outcome. */
  readonly reads?: (reads: WasiProcV3Reads) => void
  /** A program resolved for the run or a child (`resolveProgram(ref, bin)`). */
  readonly program?: (program: {
    readonly ref: string; readonly bin: string; readonly wasmHash: string; readonly bytes: Uint8Array; readonly toolEnv: Readonly<Record<string, string>>
    readonly limits?: ChronologProgramLimits
  }) => void
  /** What the run starts, where its own command is a script: the interpreter, in place of the program that was resolved for it. */
  readonly command?: (command: WasiRunCommand) => void
  /** A package or reference that a child was to be started from, and that holds no program. */
  readonly noProgram?: (ref: string) => void
  /** Optional import wrapper (used by process-proof capture to guard unprovable imports on scheduled runs too). */
  readonly wrapImports?: (imports: WebAssembly.Imports, isRoot: boolean) => WebAssembly.Imports
  /** A proof that the run checked itself (`chronolog_proc.zk_verify`), and what it was told: 1 that it holds. */
  readonly proofChecked?: ChronologCallHost['proofChecked']
  /** The store that the run's files are read from, those of its packages and of the drive, in place of the run's own. */
  readonly filesFrom?: (cas: ContentAddressedStore) => ContentAddressedStore
  /** The same for the content that it asks for by hash (`cas_get`). */
  readonly contentFrom?: (cas: ContentAddressedStore) => ContentAddressedStore
  /** Remaining fuel of the run right before conclusion (used by process-proof capture). */
  readonly fuelRemaining?: (remaining: number) => void
}

/**
 * What the attempt has read so far, its children included: found or missing drive entries,
 * directories, log queries and accounts. `pure` when that is nothing at all.
 */
function readsSoFar(vfs: DemandVfs, shared: SharedProcState): WasiProcV3Reads {
  const snap = vfs.snapshotReads()
  const pure = Object.keys(snap.entries).length === 0 && Object.keys(snap.dirs).length === 0 && shared.logReads.length === 0 && shared.userReads.size === 0 && vfs.readMounted === undefined
  return { entries: snap.entries, dirs: snap.dirs, log: shared.logReads, pure,
    ...(shared.userReads.size === 0 ? {} : { users: Object.fromEntries(shared.userReads) }), ...(vfs.readMounted === undefined ? {} : { mountedDrive: vfs.readMounted }) }
}

/** The most a stored read set holds: what any device reads of one, in bytes and values. */
export const WASI_PROC_V3_READ_SET_LIMITS = Object.freeze({ maxBytes: 65_536 + 12, maxNodes: 8192 + 1, maxDepth: 32 + 1 })

/**
 * The read set of a run that read more drive paths than a read set holds: the whole drive, by the
 * hash of its tree (null: none was mounted). It holds where the drive is the same one, and the log
 * and the accounts answer the same. The hash is no reference: a claim does not bring the drive.
 */
export type WasiProcV3DriveReads = Omit<WasiProcV3Reads, 'entries' | 'dirs' | 'trees'> & { readonly drive: string | null }

/**
 * `reads` as they are stored: whole, else naming the drive (`WasiProcV3DriveReads`), else, where the
 * queries and accounts alone are too many, `{ pure: false }`, which holds nowhere else: the run has
 * its outcome, and runs again in another context.
 */
export function storedWasiProcV3Reads(reads: JsonValue, context: JsonValue): JsonValue {
  const fits = (value: JsonValue): boolean => {
    try { canonicalJson(value, WASI_PROC_V3_READ_SET_LIMITS) } catch { return false }
    return true
  }
  if (fits(reads) || !isRecord(reads)) return reads
  const { entries: _entries, dirs: _dirs, trees: _trees, ...rest } = reads
  const drive = { ...rest, drive: wasiDriveRoot(context), pure: false } as JsonValue
  return fits(drive) ? drive : { pure: false }
}

export interface ExecuteWasiProcV3Options {
  /** Local advice for a successful quantum only. */
  readonly onQuantumObservations?: (observed: QuantumObservations) => void
  readonly cas: ContentAddressedStore
  readonly descriptor: WasiProcV3Descriptor
  readonly inputs: JsonValue
  readonly context: JsonValue
  readonly partition: CasPartition
  readonly queryTopic?: ProcTopicQueryFn
  /**
   * Instantiates the run's static modules in place of `WebAssembly`, for a caller that records the run
   * (`runWasiProcessForProof`). The result and fuel are the same, and it is not stored in the pure memo.
   * A dynamic main (the program or a child) is instantiated as always.
   */
  readonly instantiate?: WasiProcV3Instantiate
  readonly drvHash?: string
  /** Where processes that compute may do so while others run. It shows in no result. */
  readonly workers?: ProcessWorkers
  /** Optional RAM memoization scope (`'public'` or a private key-group id) isolating pure derivation hits per group. */
  readonly memoScope?: string
  readonly observer?: WasiProcV3Observer
  /**
   * Builds kept beyond one run (`WasiProgramBuilds`): a program this device lowered and metered
   * before, or a side module it made resumable for a process, is taken instead of building it
   * again. Without it, builds last only in memory.
   */
  readonly programBuilds?: WasiProgramBuilds
  /**
   * How a quantum of a resident program resumes from its checkpoint's memory (`lazy`, the default,
   * or `eager`): the host's choice, with the same outputs, reads and fuel (docs/LAZY_MEMORY.md).
   */
  readonly memory?: 'lazy' | 'eager'
  /** The step is one made again from what a checkpoint noted: it is refused unless it gives this checkpoint. */
  readonly expect?: string
  /** Internal: when true alongside `expect`, park the warm instance without saving memory to CAS (intermediate replay step). */
  readonly skipSave?: boolean
  /** The step is one of a live process (`openLiveProcess`). */
  readonly live?: LiveSlot
  /** Tests: what the first process of a new resident job sees of the files (`ExecuteWasiProcV3QuantumOptions.mounts`). */
  readonly mounts?: readonly RunMount[]
  /** Fetch content nodes this device lacks, for a lazy resume's pages (`fetchClaimNodes`). */
  readonly fetchNodes?: (hashes: readonly string[]) => Promise<unknown>
  /** Fetch from the log what this device lacks for the run, which waits for it. */
  readonly fetchMissing?: FetchMissing
}

/** Stage a write to a topic for the run's outcome. False when the run holds no more (`posix-processes-v1`). */
function stage(shared: SharedProcState, topic: string, command: string, args: JsonValue): boolean {
  return stageAll(shared, topic, [{ command, arguments: args }])
}

/** Stage all of `writes` or none. A program that has `ended` cannot be told, so its writes are taken whatever their size. */
function stageAll(shared: SharedProcState, topic: string, writes: readonly TopicWrite[], ended = false): boolean {
  if (shared.held !== undefined) {
    const sizes = writes.map(write => jsonBytes(write.arguments) + 2 * (write.command.length + topic.length)), size = sizes.reduce((sum, bytes) => sum + bytes, 0)
    if (ended) shared.held.note(size)
    else if (!shared.held.take(size)) return false
    shared.stagedSizes.push(...sizes)
  }
  ;(shared.stagedWrites[topic] ??= []).push(...writes)
  return true
}

/** What the run holds besides its processes' memories: writes staged, files, pipes and output. */
function walkRun(shared: SharedProcState, visit: HeldVisitor): void {
  shared.vfs.walkHeld(visit)
  for (const size of shared.stagedSizes) visit.bytes(size)
  const file = (entry: OpenFd): void => {
    if (!visit.first(entry)) return
    if (entry.content !== undefined) entry.content.walk(visit)
    else if (entry.kind === 'device') visit.bytes(entry.data.byteLength + (entry.request?.byteLength ?? 0))
  }
  for (const job of shared.jobs) job(visit, file)
}

interface ResolvedProgram {
  readonly mod: CompiledV3Module
  readonly defaults: Readonly<Record<string, string>>
  /** The memory maximum `mod` (and each library it loads) declares. */
  readonly memory: number
  /** The package's `tool.limits.maxFuel`. */
  readonly maxFuel?: number
}

interface SharedProcState {
  /** What the run may hold, under `posix-processes-v1`. */
  held?: HeldMemory
  readonly compiling: RunPrograms
  /** Where its processes may compute while others run. */
  readonly workers: ProcessWorkers | undefined
  /** Loads what a call stopped for, so that the program waits in it; null where the run has to start again. */
  readonly loadMissing: ((error: unknown) => Promise<void> | null) | undefined
  readonly instantiate: WasiProcV3Instantiate | undefined
  /** Of a run that is proved (`WasiProcV3Observer.wrapImports`): its programs then leave the exact fuel at a trap. */
  readonly wrapImports: WasiProcV3Observer['wrapImports']
  readonly proofChecked: WasiProcV3Observer['proofChecked']
  readonly exactTraps: boolean
  /** What each job that runs holds (`runJob`), outermost first. */
  readonly jobs: ((visit: HeldVisitor, file: (entry: OpenFd) => void) => void)[]
  /** What the processes of each job have open. */
  readonly opened: (() => Iterable<OpenFd>)[]
  /** The directories that they are in. */
  readonly directories: (() => Iterable<Directory>)[]
  /** The units of call depth of each process whose frames stay on the host's stack while others run. */
  readonly stacked: (() => number)[]
  /** Whose budget is used now, the fuel there was when that began, and what of it the process has to leave. */
  turn: { readonly budget: FuelBudget; readonly from: number; readonly floor: number }
  readonly resolveProgram: (ref: string, bin: string | undefined, use: ProgramUse) => ResolvedProgram
  readonly vfs: DemandVfs
  readonly fuel: FuelMeter
  /** Where its inputs answer what it asks of the outside (`/dev/http`). */
  readonly outside: ExchangeHost | undefined
  readonly writesAllowed: ReadonlySet<string>
  /** The run's first process was started with `UID=0`: it writes files whatever their mode. */
  superuser: boolean
  readonly stagedWrites: Record<string, { command: string; arguments: JsonValue }[]>
  /** What each write staged takes, in the order they were staged (`posix-processes-v1`). */
  readonly stagedSizes: number[]
  readonly lookupUser: ReturnType<typeof wasiProcUsers>
  readonly userReads: Map<string, string>
  readonly logReads: { readonly topic: string; readonly query: JsonValue; readonly answer: string }[]
  readonly logReadSeen: Set<string>
  /** The answers the run has, and what this attempt asked beyond them (`QueriesAhead`). */
  readonly ahead: AheadAttempt
  /** What it reads and writes of a private domain's sealed content. */
  readonly content: RunContent | undefined
  /** Fuel an attempt that goes on past a question without an answer leaves in the meter. */
  aheadFloor: number
  /** Put what is left of the fuel into the counter of the instance that runs now. */
  syncFuel: () => void
  /** Charge the instance that runs now for host work on `bytes`. */
  charge: (bytes: number) => void
  /** The distinct log queries the run asked, and the work they repeat. */
  readonly queries: RepeatedQueries
  /**
   * The content the run has heard of, which it may read and link: what its arguments, its environment and its packages name, then what answers of the log and
   * the content it reads name, and what it makes. Nothing else that a device knows, such as the drive's root: whether a run gets something then rests on
   * what a statement of the run says.
   */
  readonly admittedCas: Set<string>
  readonly cas: ContentAddressedStore
  readonly partition: CasPartition
  readonly descriptor: WasiProcV3Descriptor
  readonly packages: Readonly<Record<string, string>>
  readonly timeMs: number
  readonly time: RunTime
  readonly intentId: string
  spawnCount: number
  /** The blob roots of the files it started as programs: it has read each whole. */
  readonly startedFiles: Set<string>
  readonly onMissing: (hash: string) => never
  /** One-shot builds kept beyond the run, when the caller keeps them. */
  readonly builds: RunBuilds | undefined
}

/**
 * Whether a module is instantiated here whatever `instantiate` is given: the loader needs a dynamic
 * main's own table and memory, and a fork its instance.
 */
const ownEngine = (mod: CompiledV3Module): boolean => mod.stoppable !== undefined

/** What a run wrote, as text: undefined when it is not UTF-8. */
function recordedText(bytes: Uint8Array): string | undefined {
  try { return decodeUtf8(bytes) } catch (error) {
    if (error instanceof CanonicalError) return undefined
    throw error
  }
}

/** The key of a query: what no log can record is the program's mistake. */
function recordableQuery(topic: string, query: JsonValue): string {
  try { return topicQueryKey(topic, query) } catch (error) {
    if (error instanceof ProtocolError) throw new GuestCallError(ERRNO_ILSEQ)
    throw error
  }
}

function askSharedTopic(shared: SharedProcState, topic: string, query: JsonValue): { readonly value?: JsonValue; readonly error?: string } {
  if (!shared.descriptor.queriesLog) return { error: 'PROC_LOG_QUERY_DISABLED' }
  if (shared.stagedWrites[topic] !== undefined) return { error: 'vm:read_after_write' }
  // The sealed content of a private domain is for `/src` to read (`RunContent`)
  if (topic === '$content' && shared.content !== undefined) return { error: 'content:unavailable' }
  const key = recordableQuery(topic, query)
  shared.queries.ask(key)
  let ans = shared.ahead.held(key)
  if (ans === undefined) {
    ans = shared.ahead.goOn(key, topic, query)
    if (ans === undefined) throw new PendingProcQueryError(topic, query)
    if (shared.aheadFloor === 0) {
      shared.aheadFloor = Math.max(1, shared.fuel.remaining - AheadAttempt.fuel(shared.fuel.used))
      shared.syncFuel()
    }
  }
  if (!shared.logReadSeen.has(key)) {
    shared.logReadSeen.add(key)
    shared.logReads.push({ topic, query, answer: topicAnswerDigest(ans) })
  }
  if (ans.value !== undefined) {
    for (const h of contentResourceHashes([ans.value])) shared.admittedCas.add(h)
    shared.content?.named(ans.value)
  }
  return ans
}


/** What a process has besides its memory. A fork starts with a copy. */
interface ProcessState {
  readonly table: ExtDescriptors<OpenFd>
  readonly output: CapturedOutput
  nextFd: number
  rngCounter: number
  lastOut: Uint8Array
}

/** Where a process has to let others go on. */
interface ProcessTurn {
  readonly scheduler: ExtScheduler<OpenFd>
  /** Why it stops: it waits, and then makes the call `again`; it goes on `after` the call, or `yields` and does so after the others; its turn is `over`; or it forks. */
  stop: 'again' | 'after' | 'yields' | 'over' | 'fork' | null
  /** The program that takes the process's place when this one has left (`proc_exec`). */
  replacement?: { readonly program: ResolvedProgram; readonly launch: ProcessLaunch; readonly budget: FuelBudget; readonly table: ExtDescriptors<OpenFd> }
  /** Its turn is over once its counter holds no more than this. */
  over: bigint
  /** The `fork` it stopped at: where the PID goes, and once that has been made its answer. */
  fork: { readonly pidOut: number; readonly pid?: number; readonly errno?: number } | null
  /** Lets the others go on, if any can: whether the process stops for them. */
  readonly pass: () => boolean
  /** A call has stopped the process (SIGSTOP): it leaves the call, and its turn where it may stop next. `leave`: now. */
  leaves: boolean
  readonly leave: () => void
  /** How many calls of the host's are under way that run code of the program's (a library's constructors): it cannot stop there. More than none always, of a program that cannot stop. */
  inside: number
}

function buildProcessHost(
  shared: SharedProcState, program: ResolvedProgram, invocation: ProcessLaunch, level: number, budget: FuelBudget, procState: ProcessState, turn: ProcessTurn,
) {
  const { mod } = program
  const { table, output } = procState, fds = table.files

  const runtime: { memory?: WebAssembly.Memory | undefined; fuelGlobal?: WebAssembly.Global | undefined; depthGlobal?: WebAssembly.Global | undefined; sliceGlobal?: WebAssembly.Global | undefined; calls?: StoppableCalls | undefined } = {}

  // The guest's counter holds what is left of this process's budget. A process that uses its own
  // budget is charged exactly that budget and stops; one that uses the run's fuel ends the run.
  const floor = (): number => Math.max(shared.turn.floor, shared.aheadFloor)
  const exhausted = (): Error => floor() > 0 ? new ProgramFuelLimitError() : new FuelExhaustedError()
  const syncFuelFromWasm = (): void => {
    const rem = Number(runtime.fuelGlobal!.value as bigint)
    const cap = shared.fuel.remaining - floor()
    if (rem >= cap) return
    if (rem < 0 && floor() > 0) {
      shared.fuel.chargeResource('wasmOps', cap)
      throw exhausted()
    }
    shared.fuel.chargeResource('wasmOps', cap - rem)
  }
  const syncFuelToWasm = (): void => {
    runtime.fuelGlobal!.value = BigInt(Math.max(0, shared.fuel.remaining - floor()))
  }
  const chargeUnits = (units: number): void => {
    const left = shared.fuel.remaining - floor()
    if (floor() > 0 && units > left) {
      if (left > 0) shared.fuel.charge(left)
      throw exhausted()
    }
    shared.fuel.charge(units)
  }
  /** Work the host does for a process, reported with the programs' own (`usage.wasmOps`). The guest's counter is synced around it. */
  const chargeOps = (ops: number): void => {
    const left = shared.fuel.remaining - floor()
    shared.fuel.chargeResource('wasmOps', floor() > 0 ? Math.min(left, ops) : ops)
    if (ops > left) throw exhausted()
  }
  const pay = (units: number): void => {
    if (units === 0) return
    syncFuelFromWasm()
    chargeUnits(units)
    syncFuelToWasm()
  }
  const chargeHost = (bytes = 0, items = 0): void => { pay(HOST_CALL_FUEL + (bytes > 0 ? hostBytesFuel(bytes) : 0) + listFuel(items)) }

  const guest = new GuestMemory()
  /** A forked process draws its own bytes: with its parent's it would pick the names its parent picks. */
  const random = (length: number): Uint8Array => {
    const bytes = randomBytes(table.pid === 1 ? `${shared.intentId}\0` : `${shared.intentId}\0fork\0${table.pid}\0`, procState.rngCounter, length)
    procState.rngCounter += randomBlocks(length)
    return bytes
  }
  const dv = (): DataView => guest.view()
  const u8 = (): Uint8Array => guest.bytes()
  const readStr = (ptr: number, len: number): string => guest.text(ptr, len)
  const writeOut = (bytes: Uint8Array, outPtr: number, outCap: number): number => {
    procState.lastOut = bytes
    const copyLen = Math.min(bytes.byteLength, outCap >>> 0)
    if (copyLen > 0) u8().set(bytes.subarray(0, copyLen), outPtr >>> 0)
    return bytes.byteLength
  }

  /**
   * The path a call names, through the links on its way, the last name's own only with `follow`; or
   * the errno. A path written as a directory's (`new/`) names no file: `lookup` follows the link
   * there and refuses one, `entry` refuses the name itself, and a function answers in their place.
   */
  const resolveRel = (dirFd: number, relPtr: number, relLen: number, follow = true,
    slashed: 'lookup' | 'entry' | ((full: string) => string | number) = 'lookup'): string | number => {
    const base = baseDirectory(fds, dirFd, table.cwd)
    return base === undefined ? ERRNO_INVAL : resolveFrom(base, readStr(relPtr, relLen), follow, slashed)
  }
  const resolveFrom = (base: { readonly path: string; readonly detached?: boolean }, rel: string, follow = true,
    slashed: 'lookup' | 'entry' | ((full: string) => string | number) = 'lookup'): string | number => {
    if (rel === '' || base.detached === true && !rel.startsWith('/')) return ERRNO_NOENT
    const slash = namesDirectory(rel)
    const full = resolvePath(rel.startsWith('/') ? rel : (base.path === '/' ? `/${rel}` : `${base.path}/${rel}`), follow || slash && slashed === 'lookup')
    if (typeof full === 'number' || !slash) return full
    if (typeof slashed === 'function') return slashed(full)
    const st = shared.vfs.stat(full)
    return st !== null && st.kind !== 'dir' ? ERRNO_NOTDIR : full
  }
  const resolvePath = (path: string, follow: boolean): string | number => {
    // What is above a link is above where it leads
    const left = leaveDirectories(path, before => {
      const at = resolvePath(before, true)
      if (typeof at === 'number') return at
      const st = shared.vfs.stat(at)
      return st === null ? ERRNO_NOENT : st.kind === 'dir' ? at : ERRNO_NOTDIR
    })
    if (typeof left === 'number') return left
    const plain = normPath(left)
    return plain === null ? unnameable(left) : shared.vfs.resolve(plain, follow)
  }
  /** A name that is to be made: the errno of one written as a directory's. */
  const notMade = (full: string, there: number): number => shared.vfs.stat(full) === null ? ERRNO_NOENT : there

  const writeFilestat = (bufPtr: number, st: NonNullable<ReturnType<DemandVfs['stat']>>) => {
    writeWasiFilestat(u8(), dv(), bufPtr, st)
  }

  const askTopic = (topic: string, query: JsonValue): { readonly value?: JsonValue; readonly error?: string } => {
    return askSharedTopic(shared, topic, query)
  }
  // A `/dev/chronolog` request makes the call its import makes, at the same charge.
  // One-shot runs omit `handleLink` (no file linking).
  const deviceAnswer = (req: ChronologDeviceRequest): ChronologDeviceAnswer => {
    chargeHost(req.bytes)
    try {
      if (isRecord(req.request)) guestString(req.request.sql ?? '')
      return dispatchDevice(req)
    } catch (error) {
      if (error instanceof GuestCallError) return { error: CHRONOLOG_DEVICE_INVALID }
      throw error
    }
  }
  const dispatchDevice = (req: ChronologDeviceRequest): ChronologDeviceAnswer => {
    return dispatchChronologDevice(req, {
      askTopic,
      canWrite: topic => shared.writesAllowed.has(topic),
      stageWrite: (topic, command, args) => stage(shared, topic, command, args) ? null : 'chronolog:no_space',
    })
  }

  const envList = Object.entries(invocation.env)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
  const argBytes = invocation.args.map(a => utf8(a))
  const envBytes = envList.map(e => utf8(e))

  // A program file run by its path (`./hello` on the drive): whoever may read the file may run it,
  // with no execute bit (a WASI program cannot set one). The bytes are the file's now: on the
  // drive the read set binds them by content, so a replay runs the same program. Reading them
  // costs what reading the file costs.
  /**
   * `change` the file of `entry`, which then has `size` bytes, `length` of them written at `offset`: `bytes` of
   * content written, paid here, before anything is read or changed. The first change of a file kept as a
   * blob reads what stays of it and pays for that too. A run holds no more of one file than its memory
   * ceiling, whatever the file's size: FBIG past that. A virtual file is written whole, so there the size counts.
   */
  const changeFile = (entry: OpenFd, size: number, offset: number, length: number, bytes: number, change: (file: PagedFile) => void): number => {
    const file = entry.content!, whole = !entry.control && ChronologFs.split(entry.path) !== null
    const held = whole || entry.control ? size : file.held(size, file.added(offset, length))
    if (size > Number.MAX_SAFE_INTEGER || held > shared.descriptor.maxMemoryBytes) {
      chargeHost()
      return ERRNO_FBIG
    }
    chargeHost(whole ? Math.max(bytes, size) : bytes + file.reads(size))
    if (!shared.vfs.room(file.allocates(size, offset, length))) return ERRNO_NOSPC
    const rc = ext.shared.written(file, offset, length, () => { change(file) })
    if (rc !== ERRNO_SUCCESS) return rc
    return entry.control || entry.detached ? ERRNO_SUCCESS : shared.vfs.writeFile(entry.path, file)
  }
  /** What has the file at `path` open keeps it, apart from the tree: it is removed or replaced. */
  const detach = (path: string): void => {
    for (const entry of placesOf(shared)) if ('kind' in entry && entry.path === path && (entry.kind === 'file' || entry.kind === 'place')) entry.detached = true
    table.net.removed(path)
  }
  /** The same for a directory. */
  const detachDirectory = (path: string): void => {
    for (const place of placesOf(shared)) if (place.path === path && (!('kind' in place) || isDirectory(place))) place.detached = true
  }
  /** Resize a file: what it gains costs what writing it would, though it takes no room. */
  const resize = (entry: OpenFd, size: number): number =>
    changeFile(entry, size, size, 0, Math.max(0, size - fdSize(entry)), file => { file.truncate(size) })
  /** Whether a file with this mode may be run. */
  const mayRun = (mode: number): boolean => !posixProcesses || (mode & (shared.superuser ? 0o111 : 0o100)) !== 0
  /** The first bytes of the file at `path`. */
  const headOf = (path: string, size: number): Uint8Array => {
    const head = new Uint8Array(Math.min(SCRIPT_HEAD, size))
    shared.vfs.open(path).readInto(0, head)
    shared.vfs.noteRead(path)
    return head
  }
  /** What a process starts by the name `named`, which counts from `base`, with `args`. */
  const startOf = (base: Directory, named: string, args: readonly string[]) => programOf<{ readonly path: string; readonly called: string; readonly command: string | null }, ResolvedProgram>(named, args, {
    find(called, interpreter) {
      const path = readable(() => resolveFrom(base, called))
      if (typeof path === 'number') return path
      const command = packageCommand(posixProcesses ? path.replace(/^(?:\/usr)?\/bin\//u, '/pkg/') : path)
      if (command !== null) return Object.hasOwn(shared.packages, command) ? { path, called, command } : ERRNO_NOENT
      const st = readable(() => shared.vfs.stat(path))
      if (typeof st === 'number') return st
      if (st === null) return ERRNO_NOENT
      return st.kind !== 'file' || isFifo(st) || interpreter && !mayRun(st.mode) ? ERRNO_ACCES : { path, called, command }
    },
    read({ path, called, command }) {
      if (command === null) {
        const found = readable(() => fileProgram(path))
        return typeof found === 'number' ? found : found instanceof Uint8Array ? { head: found, path: called } : { program: found }
      }
      const program = childProgram(shared.packages[command]!, command)
      if (program !== null) return { program }
      // A command that is no program may be a script, whose file its interpreter finds in `/bin`
      const file = `/bin/${command}`, st = readable(() => shared.vfs.stat(file))
      if (st === null || typeof st === 'number' || st.kind !== 'file') return ERRNO_NOEXEC
      const head = readable(() => headOf(file, st.size))
      if (typeof head === 'number' || !startsAnother(head)) return ERRNO_NOEXEC
      chargeHost(head.length)
      return { head, path: path.startsWith('/pkg/') ? file : called }
    },
  })
  /** The program in the file at `path`, or the head of one that may be run and starts another, or an errno. */
  const fileProgram = (path: string): ResolvedProgram | Uint8Array | number => {
    const st = shared.vfs.stat(path)!
    if (st.size > WASM_ENGINE_LIMITS.module_size) return ERRNO_NOEXEC
    const head = headOf(path, st.size)
    chargeHost(head.length)
    if (startsAnother(head)) return mayRun(st.mode) ? head : ERRNO_ACCES
    const unusable = mayRun(st.mode) ? ERRNO_NOEXEC : ERRNO_ACCES
    if (!isWasmMagic(head)) return unusable
    chargeHost(st.size)
    const file = shared.vfs.open(path), { knownRoot } = file
    let root = knownRoot, program: ProgramSource = { held: () => true, read: () => file.bytes() }
    // One that this run started before was read then
    if (root === undefined || !shared.startedFiles.has(root)) {
      const bytes = file.bytes()
      shared.startedFiles.add(root = file.blobRoot(bytes))
      program = inHand(bytes)
    }
    const source = root
    // A file has no manifest: it runs with the descriptor's cap and its parent's budget.
    return startable(() => ({
      mod: compiledFor(source, program, shared.descriptor.maxMemoryBytes, 'child', shared.builds, posixProcesses && shared.vfs.wrote(path)),
      defaults: {},
      memory: shared.descriptor.maxMemoryBytes,
    })) ?? ERRNO_NOEXEC
  }

  const posixProcesses = shared.descriptor.processes === WASI_PROC_V3_PROCESSES_V1
  /**
   * The program `load` gives, null when it cannot start: an answer to the process that starts it.
   * Without the profile, one that is a program and cannot be loaded ends the run.
   */
  const startable = (load: () => ResolvedProgram): ResolvedProgram | null => {
    try {
      const program = load()
      return posixProcesses && !(program.mod.segmentsFit && program.mod.starts) ? null : program
    } catch (error) {
      if (error instanceof NotAProgramError || posixProcesses && error instanceof WasmModuleRejectedError) return null
      throw error
    }
  }
  /** The program a package or reference names. */
  const childProgram = (ref: string, bin?: string, use: ProgramUse = 'child'): ResolvedProgram | null => startable(() => shared.resolveProgram(ref, bin, use))
  /** The units of call depth its frames take on the host's stack. */
  const frameUnits = (): number => runtime.depthGlobal!.value as number
  /** Whether it may run a job of its own inside the call it makes. */
  const mayNest = (): boolean => posixProcesses ? level < MAX_POSIX_SPAWN_DEPTH && frameUnits() + HOST_FRAME_UNITS <= MAX_STACKED_UNITS && !stackFull(shared)
    : level < MAX_SPAWN_DEPTH && shared.spawnCount < MAX_SPAWN_COUNT
  const started = (): void => {
    if (!posixProcesses) return
    syncFuelFromWasm()
    chargeOps(WASI_PROC_V3_PROCESS_START_FUEL)
    syncFuelToWasm()
  }
  /** What is at `full` where that is of terminals or `/dev/http`, of which only jobs with signals have any. */
  const deviceAt = (full: string) => {
    const { schedule, signals } = turn.scheduler, node = signals === undefined || !full.startsWith('/dev/') ? undefined : table.net.deviceAt(full, schedule.placeOf(table.pid)!.session)
    return node === undefined ? null : { ...node, size: 0, mode: node.kind === 'dir' ? 0o755 : 0o666, updatedAtMs: 0, readOnly: false }
  }
  const ext = new WasiExt(table, {
    memory: u8, dataView: dv, charge: chargeHost,
    scheduler: turn.scheduler, ...(posixProcesses ? { spawnLimits: POSIX_SPAWN_LIMITS } : {}), ...(shared.outside === undefined ? {} : { exchanges: shared.outside }),
    nextSignal() {
      const { signals } = table, signal = turn.leaves ? 0 : signals.next(turn.scheduler.schedule.thread ?? table.pid)
      if (signal !== 0) signals.pending.splice(signals.pending.indexOf(signal), 1)
      return signal
    },
    find(dirFd, ptr, len, follow) {
      const path = resolveRel(dirFd, ptr, len, follow)
      return typeof path === 'number' ? path : { path, kind: kindOf(path) }
    },
    findFrom(base, named) {
      const path = resolveFrom(base, named)
      return typeof path === 'number' ? path : { path, kind: kindOf(path) }
    },
    nameOf: ({ path, detached }) => detached === true ? null : path,
    place: ({ path, kind }) => ({ kind: 'place' as const, of: kind!, path, writable: false, append: false, offset: 0, data: new Uint8Array(0) }),
    write(file, offset, bytes) {
      return changeFile(file, Math.max(fdSize(file), offset + bytes.length), offset, bytes.length, bytes.length, content => { content.write(offset, bytes) })
    },
    anonymous(size): OpenFd {
      const content = shared.vfs.file(new Uint8Array(0))
      content.truncate(size)
      return { kind: 'file', path: SHARED_MEMORY_PATH, writable: true, append: false, offset: 0, data: new Uint8Array(0), content, detached: true }
    },
    stream(file) {
      if (file.kind === 'stdout' || file.kind === 'stderr') return { write: true, filled: false, ended: false, waits: false }
      const left = fdSize(file) - file.offset
      return file.kind === 'stdin' ? { write: false, filled: left > 0, ended: left <= 0, waits: false } : undefined
    },
  })

  const kindOf = (path: string): FileKind | null => (deviceAt(path) ?? shared.vfs.stat(path))?.kind ?? null
  const watched = {
    watches: table.net.watches, kind: kindOf, file: (fd: number) => fds.get(fd), word: (ptr: number) => dv().getUint32(ptr >>> 0, true),
    at: (dirFd: number, ptr: number, len: number, follow: boolean) => resolveRel(dirFd, ptr, len, follow, full => full),
  }

  /** What the directory at `path` has. */
  const directory = (path: string): ReturnType<DemandVfs['readdir']> => {
    const { schedule, signals } = turn.scheduler, items = path === '/dev/pts' ? [] : shared.vfs.readdir(path)
    if (signals === undefined || items === null || (path !== '/dev' && path !== '/dev/pts')) return items
    return [...items, ...table.net.devicesIn(path, schedule.placeOf(table.pid)!.session)].sort((a, b) => (a.name < b.name ? -1 : 1))
  }

  const fdStat = (fd: number, outPtr: number, extended = false) => {
    chargeHost()
    if (table.handles.has(fd)) {
      const fifo = ext.fifoPath(fd), st = fifo === undefined ? null : shared.vfs.stat(fifo)
      if (st === null) return ext.filestat(fd, outPtr, extended)
      if (extended) writePosixMode(dv(), outPtr, st)
      writeFilestat(outPtr, st)
      return ERRNO_SUCCESS
    }
    const entry = fds.get(fd)
    if (entry === undefined) return ERRNO_BADF
    if (entry.kind === 'file') {
      const st = entry.detached ? null : shared.vfs.stat(entry.path)
      if (extended) writePosixMode(dv(), outPtr, st ?? { kind: 'file', readOnly: !entry.writable })
      writeFilestat(outPtr, st ?? { kind: 'file', ino: 10, size: fdSize(entry), mode: 0o644, updatedAtMs: shared.timeMs, readOnly: !entry.writable })
      dv().setBigUint64((outPtr >>> 0) + 32, BigInt(fdSize(entry)), true)
      return ERRNO_SUCCESS
    }
    const st = entry.detached ? isDirectory(entry) ? REMOVED_DIRECTORY : { ...REMOVED_DIRECTORY, kind: entry.of === 'symlink' ? 'symlink' as const : 'file' as const, mode: 0o644 } : deviceAt(entry.path) ?? shared.vfs.stat(entry.path)
    if (st === null) return ERRNO_NOENT
    if (extended) writePosixMode(dv(), outPtr, st)
    writeFilestat(outPtr, st)
    return ERRNO_SUCCESS
  }
  const pathStat = (dirFd: number, flags: number, pathPtr: number, pathLen: number, outPtr: number, extended = false) => {
    chargeHost(pathLen >>> 0)
    const full = resolveRel(dirFd, pathPtr, pathLen, (flags & 1) !== 0)
    if (typeof full === 'number') return full
    const own = posixProcesses ? namedDescriptor(full) : undefined
    if (own !== undefined) return fds.has(own) || table.handles.has(own) ? fdStat(own, outPtr, extended) : ERRNO_NOENT
    const st = deviceAt(full) ?? shared.vfs.stat(full)
    if (st === null) return ERRNO_NOENT
    if (extended) writePosixMode(dv(), outPtr, st)
    writeFilestat(outPtr, st)
    return ERRNO_SUCCESS
  }
  /** Preview 1 `fstflags`: the modification time asked for, or now. There is no access time to set (it reads as the modification time). */
  const setTime = (path: string, mtim: bigint, flags: number): number =>
    (flags & 3) === 3 || (flags & 12) === 12 ? ERRNO_INVAL : (flags & 12) === 0 ? ERRNO_SUCCESS : shared.vfs.setTime(path, flags & 4 ? mtim : undefined)
  // With modes and times, no file is newer than the clock says
  const realtime = (): bigint => posixProcesses ? shared.vfs.nowNs() : BigInt(shared.timeMs) * 1_000_000n + shared.time.ns
  const clock = (id: number): bigint => id === 0 ? realtime() : id === 1 ? shared.time.ns : shared.time.workNs
  const posixStat = {
    ...posixStatImports(u8, fdStat, pathStat),
    path_chmod: (dirFd: number, pathPtr: number, pathLen: number, mode: number) => {
      chargeHost(pathLen >>> 0)
      if (!posixProcesses) return ERRNO_NOSYS
      if ((mode >>> 0) > 0o777) return ERRNO_INVAL
      const full = resolveRel(dirFd, pathPtr, pathLen)
      return typeof full === 'number' ? full : shared.vfs.chmod(full, mode)
    },
    path_mkfifo: (dirFd: number, pathPtr: number, pathLen: number, mode: number) => {
      chargeHost(pathLen >>> 0)
      if (!posixProcesses) return ERRNO_NOSYS
      if ((mode >>> 0) > 0o777) return ERRNO_INVAL
      const full = resolveRel(dirFd, pathPtr, pathLen, false, full => notMade(full, ERRNO_EXIST))
      if (typeof full === 'number') return full
      if (shared.vfs.stat(full) !== null) return ERRNO_EXIST
      return ChronologFs.split(full) !== null ? ERRNO_PERM : shared.vfs.writeFile(full, shared.vfs.file(new Uint8Array(0)), MODE_FIFO | mode & ~table.umask)
    },
    fd_chmod: (fd: number, mode: number) => {
      chargeHost()
      if (!posixProcesses) return ERRNO_NOSYS
      if ((mode >>> 0) > 0o777) return ERRNO_INVAL
      const entry = fds.get(fd), fifo = ext.fifoPath(fd)
      if (fifo !== undefined) return shared.vfs.chmod(fifo, mode)
      return entry === undefined ? ERRNO_BADF : entry.detached ? ERRNO_SUCCESS : shared.vfs.chmod(entry.path, mode)
    },
  }
  const flushControl = (entry: OpenFd | undefined): number => entry === undefined ? ERRNO_SUCCESS
    : flushChronologControlFd(entry, (control, bytes) => shared.vfs.sendControl(control, bytes))
  const syncFd = (fd: number): number => !fds.has(fd) && !table.handles.has(fd) ? ERRNO_BADF : flushControl(fds.get(fd))
  /** Opens `full` as `fd`: an errno. */
  const opens = (full: string, fd: number, oflags: number, rightsBase: bigint, fdflags: number): number => {
    const own = posixProcesses ? namedDescriptor(full) : undefined
    if (own !== undefined) {
      const held = heldPath(fds.get(own))
      if (held !== undefined) return typeof held === 'number' ? held : opens(held, fd, oflags, rightsBase, fdflags)
      return table.dup2(own, fd) === ERRNO_SUCCESS ? ERRNO_SUCCESS : ERRNO_NOENT
    }
    const creat = (oflags & 1) !== 0
    const wantDir = (oflags & 2) !== 0
    const terminal = deviceAt(full)
    if (terminal !== null) {
      if (creat && (oflags & 4) !== 0) return ERRNO_EXIST
      if (terminal.kind === 'dir') {
        if (creat || (oflags & 8) !== 0) return ERRNO_ISDIR
        fds.set(fd, { kind: 'dir', path: full, writable: false, append: false, offset: 0, data: new Uint8Array(0) })
      } else {
        return wantDir ? ERRNO_NOTDIR : ext.openDevice(full, fd, opensToRead(rightsBase), opensToWrite(rightsBase), (fdflags & 4) !== 0) ?? ERRNO_NOENT
      }
      return ERRNO_SUCCESS
    }
    const excl = (oflags & 4) !== 0
    const trunc = (oflags & 8) !== 0
    const append = (fdflags & 1) !== 0
    if (posixProcesses && isProc(full)) {
      const st = shared.vfs.stat(full)
      if (st === null) return ERRNO_NOENT
      if (creat && excl) return ERRNO_EXIST
      if (st.kind === 'symlink') return ERRNO_LOOP
      if (st.kind === 'dir' && (creat || trunc)) return ERRNO_ISDIR
      if (st.kind === 'file' && wantDir) return ERRNO_NOTDIR
      if (st.kind === 'file' && (trunc || (rightsBase & 64n) !== 0n)) return ERRNO_ACCES
      const text = st.kind === 'dir' ? null : shared.vfs.proc!.read(full)
      if (text !== null) chargeHost(text.length)
      fds.set(fd, { kind: st.kind, path: full, writable: false, append: false, offset: 0, data: new Uint8Array(0), ...(text === null ? {} : { content: shared.vfs.file(text) }) })
      return ERRNO_SUCCESS
    }
    const cfs = shared.vfs.chronologFs
    if (cfs !== null && ChronologFs.split(full) !== null) {
      const opened = openChronologVirtualPath(cfs, full, oflags)
      if (!opened.ok) return opened.errno
      const held = opened.writable && opened.control === undefined ? openAt(shared, full).next().value?.content : undefined
      if (held === undefined && opened.content instanceof Uint8Array && !shared.vfs.room(opened.content.byteLength)) return ERRNO_NOMEM
      if ((oflags & 8) !== 0) held?.truncate(0)
      fds.set(fd, {
        kind: opened.kind, path: full, writable: opened.writable && opensToWrite(rightsBase), ...(!opensToRead(rightsBase) && { writeOnly: true }), append, offset: 0, data: new Uint8Array(0),
        ...(opened.kind === 'file' ? { content: held ?? shared.vfs.file(opened.content) } : {}),
        ...(opened.control ? { control: opened.control } : {}),
      })
      return ERRNO_SUCCESS
    }
    let st = shared.vfs.stat(full)
    const isNew = st === null
    if (st !== null && creat && excl) return ERRNO_EXIST
    if (st === null) {
      if (!creat) return ERRNO_NOENT
      const rc = shared.vfs.writeFile(full, shared.vfs.file(new Uint8Array(0)), madeWith(table.umask))
      if (rc !== ERRNO_SUCCESS) return rc
      st = shared.vfs.stat(full)
    }
    if (st === null) return ERRNO_NOENT
    if (posixProcesses && st.kind === 'symlink') return ERRNO_LOOP
    if (wantDir && st.kind !== 'dir') return ERRNO_NOTDIR
    if (st.kind === 'dir') {
      if (creat || trunc) return ERRNO_ISDIR
      fds.set(fd, { kind: 'dir', path: full, writable: !st.readOnly, append: false, offset: 0, data: new Uint8Array(0) })
      return ERRNO_SUCCESS
    }
    if (st.kind === 'device') {
      const target = STDIO_DEVICE_FDS.get(full)
      const device: OpenFd | undefined = target === undefined
        ? { kind: 'device', path: full, writable: true, append: false, offset: 0, data: new Uint8Array(0) }
        : fds.get(target)
      if (device === undefined) return ERRNO_BADF
      fds.set(fd, device)
      return ERRNO_SUCCESS
    }
    if (trunc && st.readOnly) return ERRNO_ROFS
    // A file without its owner's write bit is opened to read. One made here is written through this descriptor, whatever mode it gets
    const sealed = !isNew && !st.readOnly && (st.mode & 0o200) === 0 && !shared.superuser
    if (sealed && (trunc || (rightsBase & 64n) !== 0n)) return ERRNO_ACCES
    if (posixProcesses && isFifo(st)) {
      return ext.openFifo(full, fd, opensToRead(rightsBase), !sealed && opensToWrite(rightsBase), (fdflags & 4) !== 0)
    }
    if (!trunc && opensToRead(rightsBase)) shared.vfs.noteRead(full)
    // Those who have the file open see what is written through this descriptor, and it sees what they write
    const content = openAt(shared, full).next().value?.content ?? (trunc ? shared.vfs.file(new Uint8Array(0)) : shared.vfs.open(full))
    if (trunc) {
      content.truncate(0)
      const rc = shared.vfs.writeFile(full, content)
      if (rc !== ERRNO_SUCCESS) return rc
    }
    fds.set(fd, { kind: 'file', path: full, writable: !st.readOnly && !sealed && opensToWrite(rightsBase), ...(!opensToRead(rightsBase) && { writeOnly: true }), append, offset: 0, data: new Uint8Array(0), content })
    return ERRNO_SUCCESS
  }
  const wasi: Record<string, (...a: never[]) => unknown> = {
    args_sizes_get: (argcPtr: number, bufSizePtr: number) => {
      chargeHost()
      dv().setUint32(argcPtr >>> 0, argBytes.length, true)
      dv().setUint32(bufSizePtr >>> 0, argBytes.reduce((s, b) => s + b.byteLength + 1, 0), true)
      return ERRNO_SUCCESS
    },
    args_get: (argvPtr: number, bufPtr: number) => {
      chargeHost()
      let ptr = bufPtr >>> 0
      const view = dv()
      const mem = u8()
      for (let i = 0; i < argBytes.length; i++) {
        view.setUint32((argvPtr >>> 0) + i * 4, ptr, true)
        mem.set(argBytes[i]!, ptr)
        mem[ptr + argBytes[i]!.byteLength] = 0
        ptr += argBytes[i]!.byteLength + 1
      }
      return ERRNO_SUCCESS
    },
    environ_sizes_get: (countPtr: number, bufSizePtr: number) => {
      chargeHost()
      dv().setUint32(countPtr >>> 0, envBytes.length, true)
      dv().setUint32(bufSizePtr >>> 0, envBytes.reduce((s, b) => s + b.byteLength + 1, 0), true)
      return ERRNO_SUCCESS
    },
    environ_get: (environPtr: number, bufPtr: number) => {
      chargeHost()
      let ptr = bufPtr >>> 0
      const view = dv()
      const mem = u8()
      for (let i = 0; i < envBytes.length; i++) {
        view.setUint32((environPtr >>> 0) + i * 4, ptr, true)
        mem.set(envBytes[i]!, ptr)
        mem[ptr + envBytes[i]!.byteLength] = 0
        ptr += envBytes[i]!.byteLength + 1
      }
      return ERRNO_SUCCESS
    },
    clock_res_get: (_id: number, outPtr: number) => {
      chargeHost()
      dv().setBigUint64(outPtr >>> 0, 1_000_000n, true)
      return ERRNO_SUCCESS
    },
    clock_time_get: (id: number, _prec: bigint, outPtr: number) => {
      chargeHost()
      dv().setBigUint64(outPtr >>> 0, clock(id), true)
      return ERRNO_SUCCESS
    },
    random_get: (bufPtr: number, bufLen: number) => {
      const n = bufLen >>> 0
      guest.range(bufPtr, n)
      chargeHost(n, Math.ceil(n / 32))
      u8().set(random(n), bufPtr >>> 0)
      return ERRNO_SUCCESS
    },
    fd_prestat_get: (fd: number, outPtr: number) => {
      chargeHost()
      if (!isRoot(fds, fd)) return ERRNO_BADF
      const view = dv()
      view.setUint8(outPtr >>> 0, 0) // PREOPENTYPE_DIR
      view.setUint32((outPtr >>> 0) + 4, 1, true)
      return ERRNO_SUCCESS
    },
    fd_prestat_dir_name: (fd: number, pathPtr: number, pathLen: number) => {
      chargeHost()
      if (!isRoot(fds, fd)) return ERRNO_BADF
      u8().set(utf8('/').subarray(0, pathLen >>> 0), pathPtr >>> 0)
      return ERRNO_SUCCESS
    },
    fd_fdstat_get: (fd: number, outPtr: number) => {
      chargeHost()
      if (table.handles.has(fd)) return ext.fdstat(fd, outPtr)
      const entry = fds.get(fd)
      if (entry === undefined) return ERRNO_BADF
      const view = dv()
      const p = outPtr >>> 0
      const ft = entry.kind === 'place' ? wasiFileType(entry.of!) : entry.kind === 'device' || entry.kind === 'stdin' || entry.kind === 'stdout' || entry.kind === 'stderr'
        ? FILETYPE_CHARACTER_DEVICE
        : entry.kind === 'preopen' || entry.kind === 'dir' ? FILETYPE_DIRECTORY : FILETYPE_REGULAR_FILE
      view.setUint8(p, ft)
      view.setUint16(p + 2, entry.append ? 1 : 0, true)
      view.setBigUint64(p + 8, descriptorRights(entry), true)
      view.setBigUint64(p + 16, openingRights(fds, fd), true)
      return ERRNO_SUCCESS
    },
    fd_fdstat_set_flags: (fd: number, flags: number) => {
      chargeHost()
      if (table.handles.has(fd)) return ext.setFlags(fd, flags)
      const entry = fds.get(fd)
      if (entry === undefined) return ERRNO_BADF
      if (entry.kind === 'file') entry.append = (flags & 1) !== 0
      return ERRNO_SUCCESS
    },
    fd_allocate: (fd: number, offset: bigint, length: bigint) => {
      const entry = fds.get(fd), end = offset + length
      const errno = entry?.kind !== 'file' ? ERRNO_BADF : !entry.writable ? ERRNO_ACCES : offset < 0n || length <= 0n ? ERRNO_INVAL
        : end > BigInt(Number.MAX_SAFE_INTEGER) ? ERRNO_FBIG : ERRNO_SUCCESS
      if (errno === ERRNO_SUCCESS && end > BigInt(fdSize(entry!))) return resize(entry!, Number(end))
      chargeHost()
      return errno
    },
    fd_filestat_get: fdStat,
    fd_filestat_set_size: (fd: number, size: bigint) => {
      const entry = fds.get(fd)
      const errno = entry?.kind !== 'file' ? ERRNO_BADF : !entry.writable ? ERRNO_ACCES
        : size < 0n || size > BigInt(Number.MAX_SAFE_INTEGER) ? ERRNO_INVAL : ERRNO_SUCCESS
      if (errno === ERRNO_SUCCESS) return resize(entry!, Number(size))
      chargeHost()
      return errno
    },
    fd_read: (fd: number, iovsPtr: number, iovsLen: number, nreadPtr: number) => {
      if (ext.halted) return ext.halt()
      if (table.handles.has(fd)) return ext.transfer(fd, iovsPtr, iovsLen, nreadPtr, false)
      const entry = fds.get(fd)
      if (entry === undefined || (entry.kind !== 'stdin' && entry.kind !== 'file' && entry.kind !== 'device')) return entry?.kind === 'dir' ? ERRNO_ISDIR : ERRNO_BADF
      if (entry.writeOnly) return ERRNO_BADF
      if (isPlainDevice(entry.path)) {
        const { parts, total } = guest.pieces(iovsPtr, iovsLen, entry.path === '/dev/null' ? 0 : Infinity, pay)
        chargeHost(total, entry.path.endsWith('random') ? randomBlocks(total) : 0)
        dv().setUint32(nreadPtr >>> 0, readDevice(entry.path, parts, random), true)
        return ERRNO_SUCCESS
      }
      const { parts, total } = guest.pieces(iovsPtr, iovsLen, Math.max(0, fdSize(entry) - entry.offset), pay)
      chargeHost(total)
      const unread = entry.content === undefined ? ERRNO_SUCCESS : ext.shared.read(entry.content)
      if (unread !== ERRNO_SUCCESS) return unread
      // The position moves once all is read: the call is made again when some of the content has to be loaded first
      let at = entry.offset
      for (const part of parts) {
        if (entry.content !== undefined) entry.content.readInto(at, part)
        else part.set(entry.data.subarray(at, at + part.byteLength))
        at += part.byteLength
      }
      entry.offset = at
      dv().setUint32(nreadPtr >>> 0, total, true)
      return ERRNO_SUCCESS
    },
    fd_pread: (fd: number, iovsPtr: number, iovsLen: number, offset: bigint, nreadPtr: number) => {
      const refused = positionErrno(table.handles.has(fd), fds.get(fd), false)
      if (refused !== ERRNO_SUCCESS) return refused
      if (offset < 0n || offset > BigInt(Number.MAX_SAFE_INTEGER)) return ERRNO_INVAL
      const entry = fds.get(fd)!, saved = entry.offset
      entry.offset = Number(offset)
      try {
        return (wasi.fd_read as (a: number, b: number, c: number, d: number) => number)(fd, iovsPtr, iovsLen, nreadPtr)
      } finally { entry.offset = saved }
    },
    fd_write: (fd: number, iovsPtr: number, iovsLen: number, nwrittenPtr: number) => {
      if (ext.halted) return ext.halt()
      if (table.handles.has(fd)) return ext.transfer(fd, iovsPtr, iovsLen, nwrittenPtr, true)
      const entry = fds.get(fd)
      if (entry === undefined || !entry.writable) return ERRNO_BADF
      const { parts, total } = guest.pieces(iovsPtr, iovsLen, Infinity, pay)
      if (entry.kind === 'file' && total > 0) {
        const start = entry.append ? fdSize(entry) : entry.offset, end = start + total
        const rc = changeFile(entry, Math.max(fdSize(entry), end), start, total, total, file => {
          let at = start
          for (const part of parts) {
            file.write(at, part)
            at += part.byteLength
          }
          entry.offset = end
        })
        if (rc !== ERRNO_SUCCESS) return rc
      } else {
        chargeHost(total)
        if (entry.path === '/dev/full' && total > 0) return ERRNO_NOSPC
        if ((entry.kind === 'stdout' || entry.kind === 'stderr') && !shared.vfs.room(output.grows(entry.kind, total))) return ERRNO_NOSPC
        for (const part of parts) {
          if (entry.kind === 'stdout' || entry.kind === 'stderr') output.write(entry.kind, part)
          else if (entry.path === CHRONOLOG_DEVICE) chronologDeviceWrite(entry, part, deviceAnswer)
        }
      }
      dv().setUint32(nwrittenPtr >>> 0, total, true)
      return ERRNO_SUCCESS
    },
    fd_pwrite: (fd: number, iovsPtr: number, iovsLen: number, offset: bigint, nwrittenPtr: number) => {
      const refused = positionErrno(table.handles.has(fd), fds.get(fd), true)
      if (refused !== ERRNO_SUCCESS) return refused
      if (offset < 0n || offset > BigInt(Number.MAX_SAFE_INTEGER)) return ERRNO_INVAL
      const entry = fds.get(fd)!, saved = entry.offset
      entry.offset = Number(offset)
      try {
        return (wasi.fd_write as (a: number, b: number, c: number, d: number) => number)(fd, iovsPtr, iovsLen, nwrittenPtr)
      } finally { entry.offset = saved }
    },
    fd_seek: (fd: number, delta: bigint, whence: number, outPtr: number) => {
      chargeHost()
      const entry = fds.get(fd)
      if (entry !== undefined && isPlainDevice(entry.path)) {
        dv().setBigUint64(outPtr >>> 0, 0n, true)
        return ERRNO_SUCCESS
      }
      if (entry === undefined || entry.kind !== 'file') return ERRNO_BADF
      const d = Number(delta)
      const next = whence === 0 ? d : whence === 1 ? entry.offset + d : whence === 2 ? fdSize(entry) + d : -1
      if (!Number.isSafeInteger(next) || next < 0) return ERRNO_INVAL
      entry.offset = next
      dv().setBigUint64(outPtr >>> 0, BigInt(next), true)
      return ERRNO_SUCCESS
    },
    fd_tell: (fd: number, outPtr: number) => {
      chargeHost()
      const entry = fds.get(fd)
      if (entry === undefined || (entry.kind !== 'file' && !isPlainDevice(entry.path))) return ERRNO_BADF
      dv().setBigUint64(outPtr >>> 0, BigInt(entry.offset), true)
      return ERRNO_SUCCESS
    },
    fd_readdir: (fd: number, bufPtr: number, bufLen: number, cookie: bigint, outUsedPtr: number) => {
      const entry = fds.get(fd)
      if (entry === undefined || (entry.kind !== 'dir' && entry.kind !== 'preopen')) return ERRNO_BADF
      if (cookie < 0n) return ERRNO_INVAL
      if (entry.detached) return ERRNO_NOENT
      const items = entry.packageDir ?? directory(entry.path)
      if (items === null) return ERRNO_NOENT
      if (entry.path === '/pkg' || entry.path.startsWith('/pkg/')) entry.packageDir = items
      const startIdx = Number(cookie)
      const view = dv()
      const mem = u8()
      let off = 0
      const cap = bufLen >>> 0
      for (let i = startIdx; i < items.length && off < cap; i++) {
        const it = items[i]!
        const nameBytes = utf8(it.name)
        // WASI preview1 truncates the final dirent, even inside its 24-byte header.
        // A short result signals EOF to wasi-libc and can hide later Python modules.
        const partial = cap - off < 24
        const header = partial ? new DataView(new ArrayBuffer(24)) : view
        const base = partial ? 0 : (bufPtr >>> 0) + off
        header.setBigUint64(base, BigInt(i + 1), true)
        header.setBigUint64(base + 8, BigInt(it.ino), true)
        header.setUint32(base + 16, nameBytes.byteLength, true)
        header.setUint32(base + 20, wasiFileType(it.kind, it.mode), true) // d_type followed by three padding bytes
        if (partial) {
          mem.set(new Uint8Array(header.buffer, 0, cap - off), (bufPtr >>> 0) + off)
          off = cap
          break
        }
        off += 24
        const copy = Math.min(nameBytes.byteLength, cap - off)
        mem.set(nameBytes.subarray(0, copy), (bufPtr >>> 0) + off)
        off += copy
        if (copy < nameBytes.byteLength) break
      }
      chargeHost(off)
      view.setUint32(outUsedPtr >>> 0, off, true)
      return ERRNO_SUCCESS
    },
    fd_close: (fd: number) => {
      chargeHost()
      const flushRc = flushControl(fds.get(fd))
      const closeRc = table.close(fd)
      return ext.settle(flushRc !== ERRNO_SUCCESS ? flushRc : closeRc)
    },
    fd_sync: (fd: number) => syncFd(fd),
    fd_datasync: (fd: number) => syncFd(fd),
    fd_advise: () => ERRNO_SUCCESS,
    path_open: (dirFd: number, lookup: number, pathPtr: number, pathLen: number, oflags: number, rightsBase: bigint, _rightsInh: bigint, fdflags: number, outFdPtr: number) => {
      chargeHost(pathLen >>> 0)
      const exclusive = (oflags & 5) === 5
      // `O_CREAT` of a directory's name makes nothing
      const full = resolveRel(dirFd, pathPtr, pathLen, (lookup & 1) !== 0 && !exclusive, (oflags & 1) === 0 ? 'lookup' : full => {
        const above = shared.vfs.stat(parentOf(full))
        return above === null ? ERRNO_NOENT : above.kind === 'dir' ? ERRNO_ISDIR : ERRNO_NOTDIR
      })
      if (typeof full === 'number') return full
      const fd = table.openSlot(procState.nextFd)
      if (fd < 0) return 33
      const rc = opens(full, fd, oflags, rightsBase, fdflags)
      if (rc !== ERRNO_SUCCESS) return rc
      procState.nextFd = fd + 1
      ext.made(fd, fdflags)
      dv().setUint32(outFdPtr >>> 0, fd, true)
      return ERRNO_SUCCESS
    },
    path_filestat_get: pathStat,
    path_create_directory: (dirFd: number, pathPtr: number, pathLen: number) => {
      chargeHost(pathLen >>> 0)
      const full = resolveRel(dirFd, pathPtr, pathLen, false, full => full)
      return typeof full === 'number' ? full : shared.vfs.mkdir(full, 0o777 & ~table.umask)
    },
    path_remove_directory: (dirFd: number, pathPtr: number, pathLen: number) => {
      chargeHost(pathLen >>> 0)
      const full = resolveRel(dirFd, pathPtr, pathLen, false, full => full)
      if (typeof full === 'number') return full
      const rc = shared.vfs.unlink(full, true)
      if (rc === ERRNO_SUCCESS) detachDirectory(full)
      return rc
    },
    path_unlink_file: (dirFd: number, pathPtr: number, pathLen: number) => {
      chargeHost(pathLen >>> 0)
      const full = resolveRel(dirFd, pathPtr, pathLen, false, 'entry')
      if (typeof full === 'number') return full
      const rc = shared.vfs.unlink(full, false)
      if (rc === ERRNO_SUCCESS) detach(full)
      return rc
    },
    path_rename: (oldFd: number, oldPtr: number, oldLen: number, newFd: number, newPtr: number, newLen: number) => {
      chargeHost((oldLen >>> 0) + (newLen >>> 0))
      const from = resolveRel(oldFd, oldPtr, oldLen, false, 'entry')
      // Only a directory goes to a directory's name
      const to = resolveRel(newFd, newPtr, newLen, false, full => {
        if (typeof from === 'number') return from
        const moved = shared.vfs.stat(from)
        if (moved === null) return ERRNO_NOENT
        if (moved.kind !== 'dir') return ERRNO_NOTDIR
        const there = shared.vfs.stat(full)
        return there !== null && there.kind !== 'dir' ? ERRNO_NOTDIR : full
      })
      if (typeof from === 'number') return from
      if (typeof to === 'number') return to
      const rc = shared.vfs.rename(from, to)
      if (rc !== ERRNO_SUCCESS || from === to) return rc
      detach(to)
      detachDirectory(to)
      // What is open of what moved goes with it
      table.net.moved(from, to)
      for (const entry of placesOf(shared)) if (!entry.detached) entry.path = movedPath(entry.path, from, to) ?? entry.path
      return rc
    },
    path_readlink: (dirFd: number, pathPtr: number, pathLen: number, bufPtr: number, bufLen: number, outPtr: number) => {
      chargeHost(pathLen >>> 0)
      const full = heldLink(fds.get(dirFd), pathLen) ?? resolveRel(dirFd, pathPtr, pathLen, false)
      if (typeof full === 'number') return full
      const st = shared.vfs.stat(full)
      if (st === null) return ERRNO_NOENT
      if (st.kind !== 'symlink' || st.target === undefined) return ERRNO_INVAL
      const tb = utf8(posixProcesses && isProc(full) ? shared.vfs.proc?.says(full) ?? '' : st.target)
      const n = Math.min(tb.byteLength, bufLen >>> 0)
      u8().set(tb.subarray(0, n), bufPtr >>> 0)
      dv().setUint32(outPtr >>> 0, n, true)
      return ERRNO_SUCCESS
    },
    path_symlink: (targetPtr: number, targetLen: number, dirFd: number, pathPtr: number, pathLen: number) => {
      chargeHost((targetLen >>> 0) + (pathLen >>> 0))
      if (!posixProcesses) return ERRNO_NOSYS
      const target = readStr(targetPtr, targetLen)
      if (target === '' || target.length > MAX_LINK_TARGET) return target === '' ? ERRNO_NOENT : ERRNO_NAMETOOLONG
      const full = resolveRel(dirFd, pathPtr, pathLen, false, full => notMade(full, ERRNO_EXIST))
      return typeof full === 'number' ? full : shared.vfs.symlink(target, full)
    },
    // A file is its path, on the drive as in /tmp: two names for one file would be two files, and a
    // write to one would not show in the other. EPERM, as of a file system that has no hard links
    path_link: () => ERRNO_PERM,
    // Without `posix-processes-v1` these change nothing, and always answered success.
    path_filestat_set_times: (dirFd: number, lookup: number, pathPtr: number, pathLen: number, _atim: bigint, mtim: bigint, flags: number) => {
      if (!posixProcesses) return ERRNO_SUCCESS
      chargeHost(pathLen >>> 0)
      const full = resolveRel(dirFd, pathPtr, pathLen, (lookup & 1) !== 0)
      return typeof full === 'number' ? full : setTime(full, mtim, flags)
    },
    fd_filestat_set_times: (fd: number, _atim: bigint, mtim: bigint, flags: number) => {
      if (!posixProcesses) return ERRNO_SUCCESS
      chargeHost()
      const entry = fds.get(fd)
      return entry === undefined ? ERRNO_BADF : entry.detached ? ERRNO_SUCCESS : setTime(entry.path, mtim, flags)
    },
    // A run-to-completion process can observe no later event. When nothing is ready the earliest
    // timeout elapses at once; with no timeout the wait could never end (EDEADLK).
    poll_oneoff: (inPtr: number, outPtr: number, count: number, neventsPtr: number) => {
      if (ext.halted) return ext.halt()
      const ready = (fd: number) => {
        const entry = fds.get(fd)
        if (entry === undefined) return ERRNO_BADF
        return { nbytes: entry.kind === 'stdin' || entry.kind === 'file' ? Math.max(0, fdSize(entry) - entry.offset) : 0 }
      }
      const first = ext.poll(inPtr, outPtr, count, neventsPtr, ready, clock)
      if (first.block === undefined) return first.rc
      if (first.block === null) return ERRNO_DEADLK
      return ext.poll(inPtr, outPtr, count, neventsPtr, ready, clock, first.block).rc
    },
    sched_yield: () => {
      chargeHost()
      if (turn.pass()) turn.scheduler.stop('yields')
      return ERRNO_SUCCESS
    },
    sock_accept: () => ERRNO_NOSYS,
    sock_recv: () => ERRNO_NOSYS,
    sock_send: () => ERRNO_NOSYS,
    sock_shutdown: () => ERRNO_NOSYS,
    proc_exit: (code: number) => {
      syncFuelFromWasm()
      throw new WasiExitSignal(code | 0)
    },
    proc_raise: () => ERRNO_NOSYS,
  }

  // Direct Chronolog host imports (`chronolog_proc`) — zero 9P / vsock / execd / CLI marshaling!
  const chronologProc: Record<string, (...a: never[]) => unknown> = {
    ...chronologCalls({
      guest, partition: shared.partition, cas: shared.cas, onMissing: shared.onMissing, admitted: shared.admittedCas,
      charge: chargeHost, writeOut, ask: askTopic, mayWrite: topic => shared.writesAllowed.has(topic), stage: (topic, command, args) => stage(shared, topic, command, args),
      pay(units) {
        syncFuelFromWasm()
        chargeUnits(units)
        syncFuelToWasm()
      },
      proofChecked: (input, told) => shared.proofChecked?.(input, told),
    }),
    last_out_len: () => procState.lastOut.byteLength,
    read_last_out: (outPtr: number, outCap: number) => {
      chargeHost(Math.min(procState.lastOut.byteLength, outCap >>> 0))
      const n = Math.min(procState.lastOut.byteLength, outCap >>> 0)
      if (n > 0) u8().set(procState.lastOut.subarray(0, n), outPtr >>> 0)
      return n
    },
    user_lookup: (namePtr: number, nameLen: number, uid: number, outPtr: number, outCap: number) => {
      const n = nameLen >>> 0
      if (n > 0 && (namePtr >>> 0) + n > u8().byteLength) return -2
      chargeHost(n)
      const name = n > 0 ? readStr(namePtr, n) : null
      const key = userLookupKey(name, uid)
      const result = shared.lookupUser(key) ?? null
      const bytes = utf8(JSON.stringify({ ok: true, value: result }))
      chargeHost(bytes.byteLength)
      if (!shared.userReads.has(key)) shared.userReads.set(key, userLookupDigest(result))
      return writeOut(bytes, outPtr, outCap)
    },
    spawn: (reqPtr: number, reqLen: number, outPtr: number, outCap: number) => {
      if (!mayNest()) {
        return writeOut(utf8(JSON.stringify({ ok: false, code: 'proc:spawn_limit' })), outPtr, outCap)
      }
      const text = readStr(reqPtr, reqLen), req = guestObject(text), maxFuel = guestFuelLimit(req, text)
      chargeHost(reqLen >>> 0)
      const program = typeof req.program === 'string' ? tryParseCasRef(req.program) ?? req.program : ''
      const targetRef = typeof req.package === 'string'
        ? Object.hasOwn(shared.packages, req.package) ? shared.packages[req.package] : undefined
        : shared.admittedCas.has(program) ? casRef(program) : undefined
      if (targetRef === undefined) {
        return writeOut(utf8(JSON.stringify({ ok: false, code: 'proc:unknown_package' })), outPtr, outCap)
      }
      shared.spawnCount++
      started()
      const named = typeof req.package === 'string' ? req.package : undefined
      const childArgs = Array.isArray(req.args) ? req.args.map(guestString) : [named ?? 'child']
      // The first of a job of its own: it has no pipes to wait at
      const childExec = childProgram(targetRef, named ?? childArgs[0], 'root')
      if (childExec === null) return writeOut(utf8(JSON.stringify({ ok: false, code: 'proc:not_executable' })), outPtr, outCap)
      const childStdin = guestText(() => typeof req.stdinBase64 === 'string'
        ? base64ToBytes(req.stdinBase64)
        : typeof req.stdin === 'string' ? utf8(req.stdin) : new Uint8Array(0))
      const baseEnv = isRecord(req.env)
        ? Object.fromEntries(Object.entries(req.env).map(([k, v]) => [guestString(k), guestString(v)]))
        : invocation.env
      let ended: JobEnd
      // The parent's counter holds what is left however the child ended.
      shared.stacked.push(frameUnits)
      try {
        ended = finishNow(runJob(shared, childExec, {
          args: childArgs, env: { ...childExec.defaults, ...baseEnv }, stdin: childStdin,
        }, level + 1, budget, leastFuel(childExec.maxFuel, maxFuel)))
      } finally {
        shared.stacked.pop()
        syncFuelToWasm()
      }
      // A child stopped by a signal exits as a shell reports it: 128 plus the signal.
      const payload = utf8(JSON.stringify({
        ok: true,
        exitCode: ended.signal !== null ? 128 + ended.signal : ended.exitCode,
        ...(ended.signal !== null ? { signal: ended.signal } : {}),
        stdoutBase64: bytesToBase64(ended.stdout),
        stderrBase64: bytesToBase64(ended.stderr),
      }))
      return writeOut(payload, outPtr, outCap)
    },
  }

  // `fork`: the program stops at the call and leaves its frames, and is asked again when it goes on, as its copy is (`runJob`).
  const forkCall = (_unused: number, pidOut: number): number => {
    if (turn.fork?.errno !== undefined) {
      const { pidOut: at, pid, errno } = turn.fork
      turn.fork = null
      if (errno === 0) dv().setUint32(at, pid!, true)
      return errno
    }
    chargeHost()
    // Its bytes decide whether it can be copied; the answer is the same on every host.
    if (runtime.calls === undefined || turn.inside > 0) {
      if (shared.exactTraps) throw notProvable('fork')
      return ERRNO_NOSYS
    }
    if ((pidOut >>> 0) + 4 > u8().byteLength) return ERRNO_INVAL
    turn.fork = { pidOut: pidOut >>> 0 }
    turn.stop = 'fork'
    runtime.calls.stopping = true
    return CALL_STOPS
  }
  /** The process has a whole turn from here on. */
  const beginTurn = (): void => {
    turn.leaves = false
    const left = Number(runtime.fuelGlobal!.value as bigint)
    turn.over = left > PROCESS_TURN_FUEL ? BigInt(left - PROCESS_TURN_FUEL) : -1n
    runtime.sliceGlobal!.value = turn.over
  }
  /** What the program asks where it may stop: -1 to do so. */
  const poll = (): number => {
    if (turn.inside > 0) return 0
    if (turn.stop === null) {
      if (turn.leaves) turn.leave()
      else {
        if ((runtime.fuelGlobal!.value as bigint) > turn.over) return 0
        if (!turn.pass()) { beginTurn(); return 0 }
      }
      turn.stop = 'over'
    }
    runtime.calls!.stopping = true
    return -1
  }
  const dl = deferredDynamicLinkImports()
  // What a program passed and cannot be used is its call's answer. Finding that out costs a host call and what was read of it.
  const refused = (error: GuestCallError): number => { chargeHost(error.read); return error.errno }
  const opened = (calls: WebAssembly.ModuleImports) => openCalls(calls, () => table.files, chargeHost)
  const imports: WebAssembly.Imports = {
    wasi_snapshot_preview1: opened(refusingCalls(answering(watchedCalls(wasi, watched)), refused)),
    chronolog_proc: refusingCalls(chronologProc, error => { refused(error); return -2 }),
    wasi_ext: opened(refusingCalls(answering({ ...ext.imports, ...watchedCalls(posixStat, watched), fork: forkCall }), refused)),
    ...(mod.dynamic ? { env: dl.env } : {}),
    ...(mod.stoppable === undefined ? {} : { [PAUSE_MODULE]: { poll, signal: () => 0 } }),
  }
  const bindInstance = (exports: Record<string, unknown>): void => {
    runtime.memory = exports.memory as WebAssembly.Memory
    guest.exported = exports.memory
    runtime.fuelGlobal = exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
    runtime.depthGlobal = exports[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global
    runtime.sliceGlobal = exports[PAUSE_SLICE] as WebAssembly.Global | undefined
  }
  /** `kept`: the descriptions that stay open in the program that takes this one's place. */
  const flushAllControls = (kept?: ReadonlySet<OpenFd>): void => {
    for (const entry of fds.values()) if (kept?.has(entry) !== true) flushControl(entry)
  }
  return {
    imports, dl, ext, runtime, bindInstance, syncFuelFromWasm, syncFuelToWasm, chargeHost, chargeOps, exhausted, started, startOf, beginTurn, frameUnits, flushAllControls,
  }
}

/** Why a run has no proof, which `call` found out: in one of a program that cannot stop, or with what the proof guest does not have. */
const notProvable = (call: string): Error => new Error(`WASI_PROCESS_NOT_PROVABLE:${call}`)

/** The export that a thread is in, and what it is called with. */
interface ThreadEntry { readonly name: '_start' | 'wasi_thread_start'; readonly args: readonly number[] }
const FIRST_THREAD: ThreadEntry = { name: '_start', args: [] }

/** A thread of a process while another one's globals are in the instance. */
interface JobThread { readonly entry: ThreadEntry; readonly frames: Uint8Array | null; readonly globals: ProcessImage['globals'] }

/** One process of a job (`runJob`). */
interface JobProcess {
  readonly tree: ProcTree | null
  readonly pid: number
  readonly program: ResolvedProgram
  readonly launch: ProcessLaunch
  readonly budget: FuelBudget
  readonly state: ProcessState
  readonly turn: ProcessTurn
  readonly host: ReturnType<typeof buildProcessHost>
  /** Its instance, while it has one. `calls`: of a program that can stop. */
  live: { readonly exports: WebAssembly.Exports; readonly instances: StoppableInstances | null; readonly linker: DynamicLinker | null } | null
  /** The libraries it has loaded, which its copies have too. */
  readonly libraries: Map<string, OpenLibrary>
  /** The thread whose globals its instance or its image has, which is the one that runs or did last; 0 when that has ended. */
  tid: number
  /** The other threads. */
  readonly threads: Map<number, JobThread>
  /** How the thread `tid` begins. */
  entry: ThreadEntry
  /** Where it stopped. */
  frames: Uint8Array | null
  /** What its next instance starts from, if not from the program. */
  image: ProcessImage | null
  /** While a worker has its instance (`process-workers.ts`), `live` has a memory and counters for its calls alone. */
  away: AwayProcess | null
  /** The call it waits at there, and what that has cost in turns that are over. */
  asked: { readonly call: AwayMessage & { readonly t: 'call' }; readonly cost: bigint } | null
  /** The calls it made there in this turn. */
  callsAway: number
  /** Whether a call of its instance here can wait for what it lacks (`pausingImports`), and whether it is entered so that one may. */
  pauses: 'no' | 'can' | 'may'
  /** The turns it has to use up here before it may go, and how many that is when it next comes home. */
  staysFor: number
  staysNext: number
}

/** What a job yields: a program to compile, or what it waits for of a worker. */
type JobWait = CompiledV3Module | Promise<void>

/** A process that makes more calls than this in a turn is better off here: each costs a message there and one back. */
const MOST_CALLS_AWAY = 512
const newGlobal = (value: 'i32' | 'i64'): WebAssembly.Global => new WebAssembly.Global({ value, mutable: true }, value === 'i64' ? 0n : 0)

interface JobEnd extends ProcessEnd { readonly cwd?: string; readonly stdout: Uint8Array; readonly stderr: Uint8Array; readonly overflow: boolean }

/** A process that others ended while the host ran them from inside a call of its own. */
class EndedProcessError extends Error {}

/** Whether another process that cannot stop, or another job, would take more of the host's stack than there may be. */
const stackFull = (shared: SharedProcState): boolean =>
  shared.stacked.reduce((units, frames) => units + HOST_FRAME_UNITS + frames(), HOST_FRAME_UNITS) > MAX_STACKED_UNITS

/** The calls beside those by which a process may be stopped. */
const STOPPING_CALLS: Readonly<Record<string, readonly string[]>> = { wasi_snapshot_preview1: ['fd_close'], wasi_ext: ['dup2', 'proc_kill', 'sig_catch', 'sig_mask', 'tty_set', 'tty_set_group', 'tty_size_set', 'tty_control'] }

/** The calls at which a process may have to let others go on. */
const WAITING_CALLS: Readonly<Record<string, readonly string[]>> = {
  wasi_snapshot_preview1: ['fd_read', 'fd_write', 'poll_oneoff', 'sched_yield'], wasi_ext: ['posix_spawn', 'waitpid', 'futex_wait', 'sock_accept', 'sock_send', 'sock_recv', 'sock_send_fds', 'sock_recv_fds', 'fifo_opened', 'epoll_wait'],
}

/**
 * Runs `program` and every process it and they start, by the schedule of `ProcessSchedule` (docs/WASI_PROCESSES.md). Each has
 * its own instance and stops where it waits. One that cannot stop (a program the pass refuses, and any in a library's constructor)
 * runs the others from inside the call it waits in. Gives the programs it needs compiled, and goes on whether they are or not.
 * `caller`: whose fuel it uses, within `maxFuel`.
 */
function* runJob(
  shared: SharedProcState, program: ResolvedProgram, launch: ProcessLaunch & { readonly stdin: Uint8Array }, level: number, caller: FuelBudget, maxFuel: number | undefined,
): Generator<JobWait, JobEnd> {
  const posixProcesses = shared.descriptor.processes === WASI_PROC_V3_PROCESSES_V1
  const schedule = new ProcessSchedule(), procs = new Map<number, JobProcess>(), net = new LocalNetwork()
  const output = new CapturedOutput(MAX_STDIO_BYTES)
  /** Those that have an instance. */
  const live = new Set<JobProcess>()
  /** Those whose calls the host runs others from inside of, outermost first. */
  const stack: { readonly proc: JobProcess; readonly tid: number }[] = []
  let done: ProcessEnd | null = null
  /** Where the first process was at its end. */
  let last = '/'

  /** The proof guest stops every program where it waits: a job where one goes on instead has another order there. */
  const unprovable = (call: string): void => { if (shared.exactTraps) throw notProvable(`${call} of a program that cannot stop`) }
  const halts = shared.exactTraps ? (what: string): never => { throw notProvable(what) } : undefined
  const signals = !posixProcesses ? undefined : new JobSignals(schedule, {
    of: pid => procs.get(pid)!.state.table.signals,
    ends: (pid, signal) => { finish(procs.get(pid)!, { exitCode: 0, signal }) },
    leaves(pid, signal) {
      procs.get(pid)!.host.syncFuelFromWasm()
      throw new WasiSignalled(signal)
    },
    stops(pid) {
      const { turn, host: { runtime } } = procs.get(pid)!
      turn.leaves = true
      if (turn.inside === 0) runtime.sliceGlobal!.value = LEAVES
    },
    waits(signals) { net.signalled(signals) },
    ...(halts === undefined ? {} : { halts: () => { halts('a stopped process') } }),
  }, () => net.terminals(), net.hungUp)

  /** `from`: what a `fork` copies. `was`: the state of the program that this one takes the place of. */
  const make = (pid: number, resolved: ResolvedProgram, given: ProcessLaunch, budget: FuelBudget, table: ExtDescriptors<OpenFd>, from?: JobProcess, was?: ProcessState): JobProcess => {
    const exact = resolved.mod.stoppable !== undefined && (shared.exactTraps || crashedPrograms.has(resolved.mod.key))
    const own = exact ? { ...resolved, mod: exactForm(resolved.mod) } : resolved
    const state: ProcessState = {
      table, output, nextFd: from?.state.nextFd ?? was?.nextFd ?? 4, rngCounter: was?.rngCounter ?? 0, lastOut: from?.state.lastOut ?? new Uint8Array(0),
    }
    const stop = (how: NonNullable<ProcessTurn['stop']>): number => {
      turn.stop = how
      if (turn.inside === 0 && host.runtime.calls !== undefined) host.runtime.calls.stopping = true
      return CALL_STOPS
    }
    const turn: ProcessTurn = {
      stop: null, over: -1n, fork: null, inside: own.mod.stoppable === undefined ? 1 : 0,
      scheduler: {
        schedule, stop,
        // Not where a proof is asked for: writing on would hide a wait, which no such program may have there
        stays: own.mod.runsWhole === true && !shared.exactTraps,
        time: shared.time,
        signalled: () => table.signals.next(schedule.thread ?? pid) !== 0,
        tables: () => [...procs.values()].map(p => p.state.table),
        root,
        leave() {
          host.syncFuelFromWasm()
          throw new WasiReplaced()
        },
        endThread() {
          host.syncFuelFromWasm()
          throw schedule.threadsOf(pid).length > 1 ? new WasiThreadEnded() : new WasiExitSignal(0)
        },
        start(named, args, child, options, replaces) {
          const found = host.startOf(child.cwd, named, args)
          if (typeof found === 'number') return found
          const { program: started, place: { path, command } } = found
          if (started.mod.stoppable === undefined && stackFull(shared)) return ERRNO_AGAIN
          host.started()
          const launch = { args: found.args, env: { ...started.defaults, ...(options.env ?? given.env) }, exe: command === null ? path : commandPath(command) }
          const its = within(budget, leastFuel(started.maxFuel, options.maxFuel))
          if (replaces) {
            turn.replacement = { program: started, launch, budget: its, table: child }
            return 0
          }
          const later = turn.inside > 0
          if (later) unprovable('posix_spawn')
          const next = schedule.start(pid, { ends: child.pipeEnds(), later })
          if (typeof next === 'string') return next === 'EAGAIN' ? ERRNO_AGAIN : ERRNO_NOMEM
          if (options.group !== undefined) schedule.startsIn(next, options.group)
          if (!later) stop('after')
          child.schedule = schedule
          procs.set(next, make(next, started, launch, its, child))
          return 0
        },
      },
      pass() {
        if (!schedule.contended) return false
        schedule.pass(pid)
        return true
      },
      leaves: false,
      leave() {
        turn.leaves = false
        schedule.pass(pid)
      },
    }
    if (own.mod.stoppable !== undefined) Object.assign(turn.scheduler, {
      startThread(arg: number): number {
        // A constructor of a library has nobody else run before it is through
        if (turn.inside > 0 || typeof proc.live?.exports.wasi_thread_start !== 'function') return -ERRNO_AGAIN
        const tid = schedule.startThread(pid)
        if (typeof tid === 'string') return -ERRNO_AGAIN
        signals?.begins(pid, tid)
        proc.threads.set(tid, { entry: { name: 'wasi_thread_start', args: [tid, arg] }, frames: null, globals: readGlobals(own.mod.stoppable!.code, proc.live.exports) })
        return tid
      },
    })
    if (posixProcesses) Object.assign(turn.scheduler, {
      signals, ...(halts === undefined ? {} : { halts }),
    })
    const host = buildProcessHost(shared, own, given, level, budget, state, turn)
    const tree: ProcTree | null = !posixProcesses ? null : new ProcFs({
      table, schedule, parts: net.parts, halts, isTerminal: () => false, mounts: () => ALL_MOUNTS,
      tables: () => [...procs.values()].map(p => p.state.table), launchOf: at => procs.get(at)?.launch, isCommand: name => Object.hasOwn(shared.packages, name),
      memory: () => host.runtime.memory?.buffer.byteLength ?? 0, memoryLimit: own.memory,
      clock: () => ({ now: shared.time.ns, busy: shared.time.workNs }), beganMs: () => shared.timeMs, bootId: () => shared.intentId.slice(0, 32).padStart(32, '0'),
    })
    if (own.mod.stoppable === undefined || own.mod.dynamic) letOthersRun(host.imports, turn, () => { others(proc) })
    const proc: JobProcess = { pid, program: own, launch: given, budget, state, turn, host, tree, live: null, libraries: from?.libraries ?? new Map<string, OpenLibrary>(), frames: null, image: null, away: null, asked: null, callsAway: 0, pauses: 'no', staysFor: 0, staysNext: 4, tid: pid, threads: new Map(), entry: from?.entry ?? FIRST_THREAD }
    return proc
  }

  /** The program that `proc` has started in its own place takes it: the process stays what the others know of it. */
  const replace = (proc: JobProcess): void => {
    const { program: its, launch, budget, table } = proc.turn.replacement!, { pid } = proc
    proc.host.flushAllControls(new Set(table.files.values()))
    // The new ends first: a pipe that only this process holds stays
    for (const end of table.pipeEnds()) schedule.open(pid, end)
    proc.state.table.closeHandles()
    schedule.holds(pid, 0)
    schedule.alone(pid)
    const kept = new Set(table.files.values())
    live.delete(proc)
    proc.away?.end()
    proc.live = proc.frames = proc.image = proc.away = proc.asked = null
    table.schedule = schedule
    procs.set(pid, make(pid, its, launch, budget, table, undefined, proc.state))
    for (const file of new Set(proc.state.table.files.values())) if (!kept.has(file)) net.dropped(file)
    signals?.look(pid)
    signals?.hangUps()
  }

  /** `proc` ended. */
  const finish = (proc: JobProcess, end: ProcessEnd): void => {
    if (!schedule.live(proc.pid)) return
    const parent = schedule.parentOf(proc.pid), { session } = schedule.placeOf(proc.pid)!, orphans = schedule.end(proc.pid, end)
    signals?.child(proc.pid, parent)
    const { cwd } = proc.state.table
    if (proc.pid === 1 && cwd.detached !== true) last = cwd.path
    proc.state.table.closeHandles()
    procs.delete(proc.pid)
    for (const file of new Set(proc.state.table.files.values())) net.dropped(file)
    live.delete(proc)
    proc.away?.end()
    proc.live = proc.frames = proc.image = proc.away = proc.asked = null
    signals?.ended(proc.pid, session, orphans)
  }

  /** A program may export no memory, or another thing by that name: it has none that a call could use. */
  const memoryBytes = (proc: JobProcess): number => (proc.host.runtime.memory as { readonly buffer?: ArrayBuffer } | undefined)?.buffer?.byteLength ?? 0

  /** Counts the memory `proc` has now. What the job holds beyond its limit, its youngest processes give back by ending. */
  const measure = (proc: JobProcess): void => {
    for (let youngest = schedule.holds(proc.pid, memoryBytes(proc)); youngest !== null; youngest = schedule.over()) {
      finish(procs.get(youngest)!, { exitCode: 0, signal: SIGKILL })
    }
  }

  /** An engine holds only so many memories: one process that has stopped gives its instance up, one that waits before one that is ready. */
  const makeRoom = (): void => {
    if (live.size < MAX_LIVE_INSTANCES) return
    const stopped = [...live].filter(p => (p.frames !== null || p.tid === 0) && !stack.some(({ proc }) => proc === p) && memoryBytes(p) > 0)
    const proc = stopped.find(p => schedule.waits(p.pid)) ?? procs.get(schedule.ready.findLast(pid => stopped.some(p => p.pid === pid)) ?? -1)
    if (proc === undefined) return
    letGo(proc)
    perfCount('wasi-proc-v3.instance-given-up')
  }

  /** What a process that has stopped has besides its memory. */
  const stateOf = ({ program: { mod }, live, libraries }: JobProcess): Pick<ProcessImage, 'globals' | 'libraries'> => ({
    globals: readGlobals(mod.stoppable!.code, live!.exports), ...(live!.linker === null ? {} : { libraries: librariesOf(live!.linker, libraries) }),
  })

  /** Leaves a process that has stopped without its instance. */
  const letGo = (proc: JobProcess): ProcessImage => {
    const { runtime } = proc.host, image = imageOf(runtime.memory!, stateOf(proc))
    proc.live = null
    live.delete(proc)
    runtime.memory = runtime.calls = undefined
    return proc.image = image
  }

  /** Has the thread `tid` of `proc` run next: its globals take the place of those of the one that did. */
  const threadRuns = (proc: JobProcess, tid: number): void => {
    if (proc.tid === tid) return
    const { program: { mod }, threads, live, image } = proc, { code } = mod.stoppable!, next = threads.get(tid)
    if (next === undefined) throw new Error(`WASI_PROC_V3_THREAD:${tid}`)
    if (proc.tid !== 0) threads.set(proc.tid, { entry: proc.entry, frames: proc.frames, globals: live !== null ? readGlobals(code, live.exports) : image!.globals })
    threads.delete(tid)
    if (live !== null) writeGlobals(code, live.exports, next.globals)
    else proc.image = { ...image!, globals: next.globals }
    Object.assign(proc, { tid, entry: next.entry, frames: next.frames })
  }

  /** The loader of `proc`'s new instance, with the libraries it had. */
  const link = ({ host, turn, libraries, state: { table }, program: { memory: maxMemory, mod: { exactTraps } }, launch: { env } }: JobProcess, instances: StoppableInstances, exports: WebAssembly.Exports, had: ProcessImage['libraries']): DynamicLinker => {
    const linker = new DynamicLinker({
      readFile: named => {
        const path = shared.vfs.resolve(named, true)
        if (typeof path === 'number') return null
        const st = shared.vfs.stat(path)
        if (st === null || st.kind !== 'file') return null
        if (st.size > WASM_ENGINE_LIMITS.module_size) throw new DynamicLinkError(`${path}: file too large`)
        host.chargeHost(st.size)
        const bytes = readable(() => libraryBytes(shared.vfs.open(path)))
        if (typeof bytes === 'number') throw new DynamicLinkError(`${path}: input/output error`)
        return bytes
      },
      cwd: () => table.cwd.detached === true ? null : table.cwd.path,
      libraryPath: () => (env.LD_LIBRARY_PATH ?? '').split(':').filter(dir => dir !== ''),
      charge: bytes => host.chargeHost(bytes),
      // A library shares the process's memory, so it counts toward the process's maximum.
      compile: side => {
        const opened = openLibrary(side, maxMemory, shared.builds), library = exactTraps === true ? exactLibrary(opened) : opened
        libraries.set(side.hash, library)
        return library.module
      },
      ...linkStoppable(instances, libraries),
      callGuest: call => {
        const slice = host.runtime.sliceGlobal!, mark = slice.value as bigint
        turn.inside++
        slice.value = -1n
        try {
          return host.runtime.calls!.within(call, () => {
            unprovable('dlopen')
            host.runtime.depthGlobal!.value = PROCESS_MAX_CALL_DEPTH + 1
            throw new WebAssembly.RuntimeError('call stack of a constructor')
          })
        } finally {
          slice.value = mark
          turn.inside--
        }
      },
    }, { exports: exportsToLibraries(instances.main.code, exports) }, had?.state)
    host.dl.bind(linker)
    if (had !== undefined) restoreLibraries(linker, libraries, had)
    return linker
  }

  /** How the calls of `proc` wait for content that this device lacks, or for a library or program that is not compiled yet. */
  const readsOf = (proc: JobProcess): PausedReads => {
    let loading: Promise<void> | null = null
    return {
      memory: () => undefined,
      pauses: error => {
        // Below a call of the host's (a constructor in `dlopen`) no engine keeps the stack
        if (proc.pauses !== 'may' || proc.turn.inside > 0) return false
        loading = shared.loadMissing!(error)
        return loading !== null
      },
      loaded: () => loading!,
      mark: () => {
        const counter = proc.host.runtime.fuelGlobal!, left = counter.value as bigint, fuel = shared.fuel.mark(), held = shared.held?.mark()
        return () => { counter.value = left; fuel(); held?.() }
      },
    }
  }

  /** A turn in which the calls of `proc` may wait: nobody else runs meanwhile. */
  const runPausing = function* (proc: JobProcess, from: Parameters<StoppableCalls['run']>[0]): Generator<JobWait, Ended> {
    let ended: Ended | undefined, failed: { readonly error: unknown } | undefined
    proc.pauses = 'may'
    try {
      yield proc.host.runtime.calls!.run(from, pausable).then(value => { ended = value }, (error: unknown) => { failed = { error } })
    } finally { proc.pauses = 'can' }
    if (failed !== undefined) throw failed.error
    return ended!
  }

  const instantiate = function* (proc: JobProcess): Generator<JobWait, NonNullable<JobProcess['live']>> {
    const { host, image, program: { mod } } = proc
    if (!mod.segmentsFit) throw new WasiGuestTrap()
    makeRoom()
    let exports: WebAssembly.Exports, imports = host.imports
    // A program that stops is always instantiated here (`ownEngine`), and the run is the same either way
    if (shared.instantiate === undefined || ownEngine(mod)) {
      if (mod.module === undefined) yield mod
      const module = v3Module(mod, shared.compiling)
      if (mod.dynamic) imports = completeWasiImports(module, imports)
      if (shared.wrapImports !== undefined) imports = shared.wrapImports(imports, level === 0 && proc.pid === 1 && image === null)
      proc.pauses = level === 0 && mod.stoppable !== undefined && shared.loadMissing !== undefined ? 'can' : 'no'
      if (proc.pauses === 'can') imports = pausingImports(imports, readsOf(proc))
      exports = instantiateChecked(module, imports).exports
    } else {
      // Only a copy goes to the caller, so it cannot change what is hashed
      exports = shared.instantiate(mod.bytes.slice(), imports, mod.engineHash ??= bytesToHex(sha256Sync(mod.bytes))).exports as WebAssembly.Exports
    }
    host.bindInstance(exports)
    if (image !== null) {
      const memory = host.runtime.memory!, grow = (image.size - memory.buffer.byteLength) / 65_536
      // Below the program's maximum: only the host can refuse it.
      if (grow > 0) {
        try { memory.grow(grow) } catch (cause) { throw new HostFaultError('wasi: the host refused the memory of a process that goes on', { cause }) }
      }
      copyImage(mod.imagePages ??= writtenPages(memory, memory.buffer.byteLength), image, memory)
      writeGlobals(mod.stoppable!.code, exports, image.globals)
      proc.image = null
    }
    const instances = mod.stoppable === undefined ? null : new StoppableInstances(mod.stoppable, exports, imports, mod.dynamic)
    if (instances !== null) host.runtime.calls = new StoppableCalls(instances)
    const linker = mod.dynamic ? link(proc, instances!, exports, image?.libraries) : null
    live.add(proc)
    return proc.live = { exports, instances, linker }
  }

  /** Copies the process that stopped at its `fork`. The copy runs first, from the memory as it is. */
  const fork = (proc: JobProcess): void => {
    const { host, state, turn } = proc, { pidOut } = turn.fork!, memory = host.runtime.memory!, bytes = new Uint8Array(memory.buffer), pages = writtenPages(memory, bytes.length)
    host.started()
    // A copy costs an instruction's time for each byte of the memory, whatever it holds: which pages hold something a proof would have to count
    host.chargeOps(bytes.length)
    const pid = schedule.start(proc.pid, { fork: true })
    if (typeof pid === 'string') { turn.fork = { pidOut, pid: 0, errno: pid === 'EAGAIN' ? ERRNO_AGAIN : ERRNO_NOMEM }; return }
    const table = state.table.forked(pid, proc.tid)
    table.schedule = schedule
    const child = make(pid, proc.program, proc.launch, proc.budget, table, proc)
    child.host.ext.adopt(host.ext)
    child.frames = proc.frames
    child.image = { size: bytes.length, pages, memory: bytes, packed: false, ...stateOf(proc) }
    child.turn.fork = { pidOut, pid: 0, errno: 0 }
    turn.fork = { pidOut, pid, errno: 0 }
    procs.set(pid, child)
  }

  /** Gives `proc`, whose turn is over or which yielded, to a worker, if there is one and it computes more than it calls. */
  const sendAway = function* (proc: JobProcess): Generator<JobWait, void> {
    const { program: { mod }, host, frames } = proc, { workers } = shared
    if (workers === undefined || level > 0 || stack.length > 0 || mod.stoppable === undefined || frames === null || proc.live === null || shared.exactTraps || shared.wrapImports !== undefined) return
    // One that cannot stop runs the others from inside a call, where it cannot wait for a worker
    if ([...procs.values()].some(p => p.program.mod.stoppable === undefined)) return
    if (proc.threads.size > 0 || proc.tid === 0 || proc.state.table.maps.size > 0) return
    if (proc.staysFor > 0) { proc.staysFor--; return }
    if (!workers.free()) {
      const heard = workers.heard()
      if (heard !== null) yield heard
      if (!workers.free()) return
    }
    host.syncFuelToWasm()
    const fuel = host.runtime.fuelGlobal!.value as bigint, size = memoryBytes(proc), image = letGo(proc)
    const away = workers.take({
      key: mod.key, source: mod.pausingSource!, ...(mod.exactTraps === true ? { exactTraps: true } : {}), module: mod.module!, frames, image, fuel, libraries: image.libraries?.state.modules.map(({ hash }) => proc.libraries.get(hash)!) ?? [],
    })
    if (away === null) throw new Error('WASI_PROCESS_WORKER_NONE')
    const pages = size / 65_536, memory = new WebAssembly.Memory({ initial: pages, maximum: Math.max(pages, Math.floor(proc.program.memory / 65_536)) })
    const exports = {
      memory, [WASM_FUEL_GLOBAL_EXPORT]: newGlobal('i64'), [WASM_DEPTH_GLOBAL_EXPORT]: newGlobal('i32'), [PAUSE_SLICE]: newGlobal('i64'),
      [WASM_GROW_REFUSED_GLOBAL_EXPORT]: newGlobal('i32'), [WASM_OUT_OF_FRAMES_EXPORT]: newGlobal('i32'),
    }
    host.bindInstance(exports)
    Object.assign(proc, { away, live: { exports, instances: null, linker: null }, image: null, frames: null, callsAway: 0 })
  }

  /** A turn of `proc` in its worker, as `run` has it here. `home`: it came back, and goes on with its turn here. */
  const runAway = function* (proc: JobProcess, away: AwayProcess): Generator<JobWait, number | null | 'home'> {
    const { host, turn } = proc, { runtime, imports } = host, exports = proc.live!.exports as Readonly<Record<string, WebAssembly.Global>>
    const fuel = runtime.fuelGlobal!, memory = runtime.memory!
    const heard = function* (): Generator<JobWait, AwayMessage> {
      let said = away.next()
      while (said === undefined) { yield away.arrival(); said = away.next() }
      fuel.value = (fuel.value as bigint) - said.used
      if (said.size > memory.buffer.byteLength) memory.grow((said.size - memory.buffer.byteLength) / 65_536)
      return said
    }
    const over = (): null => {
      host.syncFuelFromWasm()
      if (schedule.live(proc.pid)) measure(proc)
      return null
    }
    measure(proc)
    if (!schedule.live(proc.pid)) throw new EndedProcessError()
    host.syncFuelToWasm()
    host.beginTurn()
    for (;;) {
      let { asked } = proc
      if (asked === null) {
        const said = yield* heard()
        // It ran out within what it computed: there it would have ended
        if ((fuel.value as bigint) < 0n) throw new WebAssembly.RuntimeError('fuel')
        if (said.t === 'cut') {
          // With less than a turn left there is no such place
          const ends = turn.leaves || turn.over >= 0n && turn.pass()
          if (turn.leaves) turn.leave()
          if (said.waits) away.answer(undefined, [], { before: 0n, turn: false, after: 0n, leaves: false })
          proc.callsAway = 0
          if (ends) return over()
          if (turn.over >= 0n) host.beginTurn()
          continue
        }
        if (said.t === 'returned') { host.syncFuelFromWasm(); return 0 }
        if (said.t === 'trapped') {
          exports[WASM_DEPTH_GLOBAL_EXPORT]!.value = said.depth
          exports[WASM_GROW_REFUSED_GLOBAL_EXPORT]!.value = said.growRefused
          exports[WASM_OUT_OF_FRAMES_EXPORT]!.value = said.outOfFrames ? 1 : 0
          throw new WebAssembly.RuntimeError(said.message)
        }
        if (said.t === 'home') throw new AwayLostError('home')
        if (comesHomeAt(said.name) && (madeAtHome(said.name) || ++proc.callsAway > MOST_CALLS_AWAY)) {
          away.home()
          const back = yield* heard()
          if (back.t !== 'home') throw new AwayLostError(back.t)
          host.syncFuelFromWasm()
          Object.assign(proc, { away: null, live: null, frames: back.frames, image: back.image, staysFor: proc.staysNext, staysNext: proc.staysNext * 2 })
          perfCount('wasi-proc-v3.process-home')
          return 'home'
        }
        for (const [at, bytes] of said.memory) new Uint8Array(memory.buffer).set(bytes, at)
        asked = { call: said, cost: 0n }
      }
      const { call: { module, name, args, memory: sent }, cost } = asked, waited = proc.asked !== null, before = fuel.value as bigint
      turn.stop = null
      proc.asked = null
      // A dynamic main may import calls that are not there
      const answer = imports[module]![name] as ((...args: (number | bigint)[]) => number | bigint | undefined) | undefined, result = answer === undefined ? ERRNO_NOSYS : answer(...args)
      const charged = before - (fuel.value as bigint), how = turn.stop as ProcessTurn['stop']
      if (how === 'again') { proc.asked = { call: asked.call, cost: cost + charged }; return over() }
      away.answer(result, changedIn(sent, new Uint8Array(memory.buffer)), how === null ? { before: cost, turn: waited, after: charged, leaves: turn.leaves } : { before: cost + charged, turn: true, after: 0n, leaves: false })
      if (how !== null) return over()
    }
  }

  /** The thread of `proc` that ran is no more, and others are. */
  const threadEnded = (proc: JobProcess): void => {
    schedule.endThread(proc.pid)
    signals?.leaves(proc.pid, proc.tid)
    Object.assign(proc, { tid: 0, frames: null })
    measure(proc)
  }

  /** Runs `proc` until it stops, or ends by itself (its exit code). */
  const run = function* (proc: JobProcess): Generator<JobWait, number | null> {
    const { host, turn } = proc, { runtime } = host
    let within = false
    if (proc.away !== null) {
      const left = yield* runAway(proc, proc.away)
      if (left !== 'home') return left
      within = true
    }
    const { frames } = proc
    const { exports, instances } = proc.live ?? (yield* instantiate(proc))
    measure(proc)
    if (!schedule.live(proc.pid)) throw new EndedProcessError()
    const start = exports[proc.entry.name] as (() => undefined) | undefined
    if (typeof start !== 'function') throw new WasmModuleRejectedError('missing_start_export')
    host.syncFuelToWasm()
    runtime.depthGlobal!.value = 0
    host.ext.shared.take()
    if (instances === null) {
      start()
      host.syncFuelFromWasm()
      return 0
    }
    if (within) runtime.sliceGlobal!.value = turn.leaves ? LEAVES : turn.over
    else host.beginTurn()
    turn.stop = null
    const from = frames === null ? { entry: start, args: proc.entry.args } : instances.frames.unpackFrames(frames, proc.entry.name)?.bytes
    if (from === undefined) throw new Error('WASI_PROC_V3_FRAMES')
    // What runs from inside a call of the host's cannot wait
    const ended = proc.pauses === 'can' && stack.length === 0 ? yield* runPausing(proc, from) : runtime.calls!.runNow(from)
    host.syncFuelFromWasm()
    if (!('frames' in ended)) {
      // The return of `_start` ends the process, as that of the last thread does
      if (proc.entry.name === '_start' || proc.threads.size === 0) return 0
      threadEnded(proc)
      return null
    }
    // Its calls are off the host's stack
    runtime.depthGlobal!.value = 0
    proc.frames = ended.frames
    if (schedule.live(proc.pid)) measure(proc)
    if (schedule.live(proc.pid) && (turn.stop as ProcessTurn['stop']) === 'fork') fork(proc)
    return null
  }

  /** Those whose budget is used up end with SIGXCPU. Not this job's to decide when it is its caller's budget. */
  const spent = (proc: JobProcess, error: ProgramFuelLimitError): void => {
    runFor(shared, proc.budget)
    let out: FuelBudget | undefined
    for (const b of budgets(proc.budget)) if (b.left <= 0) out = b
    if (out === undefined || [...budgets(caller)].includes(out)) throw error
    for (const p of [...procs.values()].reverse()) if ([...budgets(p.budget)].includes(out)) finish(p, { exitCode: 0, signal: SIGXCPU })
  }

  /** How `proc` ended by `error`; null when that is settled. What ends the run, or this device's part in it, passes on. */
  const ending = (proc: JobProcess, error: unknown): ProcessEnd | null => {
    if (error instanceof EndedProcessError) return null
    if (error instanceof WasiSignalled) return { exitCode: 0, signal: error.signal }
    if (error instanceof ProgramFuelLimitError) { spent(proc, error); return null }
    if (endsRun(error) || proc.live === null) throw error
    const { host } = proc, { exports } = proc.live
    // The host could not grow the memory below the program's maximum: its own fault, never an outcome.
    if ((exports[WASM_GROW_REFUSED_GLOBAL_EXPORT] as WebAssembly.Global).value !== 0) {
      throw new HostFaultError('wasi: the host refused to grow memory below the program maximum', { cause: error })
    }
    try {
      host.syncFuelFromWasm()
      // At exactly 0 too: the proof guest classifies a trap alike
      if ((host.runtime.fuelGlobal!.value as bigint) <= 0n) throw host.exhausted()
    } catch (out) {
      if (!(out instanceof ProgramFuelLimitError)) throw out
      spent(proc, out)
      return null
    }
    // Under `posix-processes-v1` a fault ends the process that made it, as a signal does, not the run.
    const child = posixProcesses && (level > 0 || proc.pid > 1)
    const { mod } = proc.program, depth = host.runtime.depthGlobal!.value as number
    if (mod.stoppable === undefined && depth > WASM_MAX_CALL_DEPTH) {
      if (mod.runsWhole !== true) throw new OtherFormError(deepPrograms, mod.key)
      // The proof guest has room for more
      unprovable('a deep call')
    }
    if (depth > (mod.stoppable === undefined ? WASM_MAX_CALL_DEPTH : PROCESS_MAX_CALL_DEPTH) || outOfFrames(exports)) {
      if (!child) throw new WasmStackExhaustedError()
      return { exitCode: 0, signal: SIGSEGV }
    }
    // Every trap under `_start` counts as the program's. A host call that runs Wasm of ours has to
    // catch its traps there and name them, or the program is recorded as crashed for our mistake.
    if (!(error instanceof WebAssembly.RuntimeError)) throw error
    if (!child) throw new WasiGuestTrap()
    // The others go on with the fuel it left
    if (mod.stoppable !== undefined && mod.exactTraps !== true) throw new OtherFormError(crashedPrograms, mod.key)
    return { exitCode: 0, signal: SIGILL }
  }

  /** What `proc` has written to the memory it shares is there for others, as it stops or ends. Where there is no room for it, it ends. */
  const shares = (proc: JobProcess, ends: boolean): void => {
    if (!schedule.live(proc.pid) || (!ends && schedule.single())) return
    if (proc.host.ext.shared.give() !== ERRNO_SUCCESS) throw new WasiSignalled(SIGBUS)
  }

  /** One turn of the thread `tid` of `proc`. */
  const turn = function* (proc: JobProcess, tid: number): Generator<JobWait, void> {
    threadRuns(proc, tid)
    runFor(shared, proc.budget)
    shared.syncFuel = proc.host.syncFuelToWasm
    shared.charge = proc.host.chargeHost
    shared.vfs.proc = proc.tree
    let end: ProcessEnd | null
    try {
      let exitCode: number | null
      try { exitCode = yield* run(proc) } catch (error) {
        if (error instanceof WasiExitSignal) { exitCode = error.code }
        else {
          shares(proc, !(error instanceof WasiThreadEnded))
          if (error instanceof WasiReplaced) { replace(proc); return }
          if (error instanceof WasiThreadEnded) { threadEnded(proc); return }
          throw error
        }
      }
      shares(proc, exitCode !== null)
      if (exitCode === null) return
      proc.host.flushAllControls()
      end = { exitCode, signal: null }
    } catch (error) { end = ending(proc, error) }
    if (end !== null) finish(proc, end)
  }

  /** Runs who is next until it is `until`'s turn or nobody is left. */
  const go = function* (until?: JobProcess): Generator<JobWait, void> {
    while (done === null && (until === undefined || schedule.live(until.pid))) {
      // Of a process that is in such a call, no thread can go on but the one that made it
      const below = new Set(stack.flatMap(({ proc, tid }) => schedule.threadsOf(proc.pid).filter(t => proc !== until || t !== tid)))
      if (stack.length > 0 && stackFull(shared)) for (const p of procs.values()) if (p !== until && p.program.mod.stoppable === undefined) below.add(p.pid)
      const next = schedule.next(below, shared.time)
      if (next.kind === 'deadlock' || next.kind === 'idle') throw new WasiDeadlockError()
      if (next.kind === 'done') { done = next; return }
      const proc = procs.get(next.pid)!
      if (proc === until) return
      yield* turn(proc, next.tid)
      // What ended while it ran, but in no call of its own, may have hung it up
      const signal = signals?.owes(proc.pid) ?? 0
      if (signal !== 0 && schedule.live(proc.pid)) finish(procs.get(proc.pid)!, { exitCode: 0, signal })
      // Neither waits for an answer, so what it computes next it may compute while others have their turns
      if ((proc.turn.stop === 'over' || proc.turn.stop === 'yields') && proc.away === null && schedule.live(proc.pid)) yield* sendAway(proc)
    }
  }

  /** `proc` cannot stop where it waits: the others go on from inside its call. */
  const others = (proc: JobProcess): void => {
    unprovable('wait')
    const { host } = proc, { syncFuel, charge, vfs: { proc: tree } } = shared
    host.syncFuelFromWasm()
    shares(proc, true)
    measure(proc)
    stack.push({ proc, tid: proc.tid })
    shared.stacked.push(host.frameUnits)
    try { finishNow(go(proc)) } finally {
      stack.pop()
      shared.stacked.pop()
      shared.syncFuel = syncFuel
      shared.charge = charge
      shared.vfs.proc = tree
    }
    runFor(shared, proc.budget)
    if (done !== null || !schedule.live(proc.pid)) throw new EndedProcessError()
    host.syncFuelToWasm()
    host.ext.shared.take()
  }

  const { syncFuel, charge } = shared, { budget: before } = shared.turn
  const first = new ExtDescriptors<OpenFd>(new Map<number, OpenFd>([
    [0, { kind: 'stdin', path: '/dev/stdin', writable: false, append: false, offset: 0, data: launch.stdin }],
    [1, { kind: 'stdout', path: '/dev/stdout', writable: true, append: true, offset: 0, data: new Uint8Array(0) }],
    [2, { kind: 'stderr', path: '/dev/stderr', writable: true, append: true, offset: 0, data: new Uint8Array(0) }],
    [3, root()],
  ]), net, 1, 0, posixProcesses ? 0 : undefined)
  first.schedule = schedule
  procs.set(1, make(1, program, launch, within(caller, maxFuel), first))
  shared.jobs.push((visit, file) => {
    output.walk(visit)
    for (const { host } of procs.values()) host.ext.walkHeld(visit, file)
    for (const chunk of schedule.held()) visit.buffer(chunk)
  })
  const opened = function* (): Generator<OpenFd> {
    for (const { host } of procs.values()) yield* [...host.ext.table.files.values(), ...host.ext.mappedFiles()]
    yield* net.passingFiles<OpenFd>()
  }
  shared.opened.push(opened)
  shared.directories.push(function* () { for (const { state } of procs.values()) yield state.table.cwd })
  net.opened = opened
  try {
    yield* go()
    const { exitCode, signal } = done!
    return {
      exitCode, signal, ...(last === '/' ? {} : { cwd: last }), stdout: output.bytes('stdout'), stderr: output.bytes('stderr'),
      overflow: output.length('stdout') > MAX_STDIO_BYTES || output.length('stderr') > MAX_STDIO_BYTES,
    }
  } finally {
    shared.jobs.pop()
    shared.opened.pop()
    shared.directories.pop()
    for (const { away } of procs.values()) away?.end()
    shared.syncFuel = syncFuel
    shared.charge = charge
    runFor(shared, before)
  }
}

/** Runs a job without a wait: a program that is not compiled is compiled where it starts, or stops the run (`v3Module`). */
function finishNow<T>(job: Generator<JobWait, T>): T {
  for (;;) {
    const step = job.next()
    if (step.done === true) return step.value
    if (step.value instanceof Promise) throw new AwayLostError('within a call')
  }
}

/** Has the calls that a program makes where it cannot stop make way (`others`) where another process has to go on first. */
function letOthersRun(imports: WebAssembly.Imports, turn: ProcessTurn, others: () => void): void {
  for (const [module, names] of [...Object.entries(WAITING_CALLS), ...Object.entries(STOPPING_CALLS)]) for (const name of names) {
    const calls = imports[module] as Record<string, (...args: unknown[]) => unknown>, call = calls[name]!
    calls[name] = (...args) => {
      if (turn.inside === 0) return call(...args)
      // A loop that only asks for its child would never let it go on
      if (name === 'waitpid' && ((args[2] as number) & 1) !== 0 && turn.pass()) others()
      for (;;) {
        const answer = call(...args), how = turn.stop
        if (how === null) {
          if (turn.leaves) { turn.leave(); others() }
          return answer
        }
        turn.stop = null
        turn.leaves = false
        others()
        if (how !== 'again') return answer
      }
    }
  }
}

export async function executeWasiProcV3(options: ExecuteWasiProcV3Options): Promise<WasiProcV3RunResult> {
  const { cas, descriptor, partition } = options
  const readPart: CasPartition | 'any' = partition === 'public' ? 'public' : 'any'
  // Only the descriptor's pin vouches for a pinned build: its program and packages, not an input's.
  const pinned = await descriptorPins(cas, descriptor, readPart)
  // With nothing to ask (no caller's builds, no pin), a run asks nothing and never stops to.
  const builds = options.programBuilds === undefined && pinned.size === 0 ? undefined : new RunBuilds(options.programBuilds, pinned, cas, partition)
  // What a public run writes goes with its remembered answer to another log's store
  const writes = partition === 'public' && options.drvHash !== undefined ? { ...cas.recordWrites(), store: cas.readCacheIdentity } : undefined
  let result: WasiProcV3RunResult
  try { result = await runWasiProcV3(options, builds, writes) } finally { writes?.stop() }
  // The builds a run made are kept once it ends, whatever its outcome: each is what lowering and
  // metering its source give.
  await builds?.flush()
  return result
}

/**
 * A run's standard input: the blob that `stdinRef` names, or the bytes in `stdinBase64`, or the text in `stdin`. Null if it is
 * none of these (no reference, no base64, text without UTF-8, content that contradicts itself) or more than a stream holds
 * (`WASI_PROC_V3_MAX_STDIO_BYTES`).
 */
export async function wasiProcV3Stdin(cas: ContentAddressedStore, inputs: Readonly<Record<string, unknown>>, partition: CasPartition | 'any'): Promise<Uint8Array | null> {
  if (inputs.stdinRef === undefined) {
    try {
      if (typeof inputs.stdinBase64 === 'string') return base64ToBytes(inputs.stdinBase64)
      return typeof inputs.stdin === 'string' ? utf8(inputs.stdin) : new Uint8Array(0)
    } catch (error) {
      if (error instanceof CanonicalError) return null
      throw error
    }
  }
  if (typeof inputs.stdinRef !== 'string' || !CAS_REF_RE.test(inputs.stdinRef)) return null
  return readStored(cas, inputs.stdinRef, partition, MAX_STDIO_BYTES)
}

/** The bytes of the blob `ref`, or null for none of at most `maxBytes`. */
async function readStored(cas: ContentAddressedStore, ref: string, partition: CasPartition | 'any', maxBytes: number): Promise<Uint8Array | null> {
  const root = parseCasRef(ref)
  try {
    const size = await statBlobDag(cas, root, partition)
    if (size === null) throw new MissingDependencyError(root, 'cas')
    return size.bytes > maxBytes ? null : await readBlobDag(cas, root, partition, { maxBytes, canonical: true })
  } catch (error) {
    if (error instanceof CasMissingNodeError) throw new MissingDependencyError(error.hash, 'cas', root)
    if (error instanceof CasContentInvalidError) return null
    throw error
  }
}

/** The bytes a run wrote to its standard output, from what is recorded of it: the text itself, or the blob that `stdoutRef` names. */
export async function wasiProcV3Stdout(cas: ContentAddressedStore, output: JsonValue, partition: CasPartition | 'any'): Promise<Uint8Array> {
  if (!isRecord(output) || typeof output.stdout !== 'string') throw new Error('WASI_PROC_V3_NO_OUTPUT')
  const bytes = typeof output.stdoutRef === 'string' ? await wasiProcV3Stdin(cas, { stdinRef: output.stdoutRef }, partition) : utf8(output.stdout)
  if (bytes === null) throw new Error('WASI_PROC_V3_NO_OUTPUT')
  return bytes
}

/** What a run wrote so far, and the store it began with (`PureMemo.holders`). */
interface RunWrites { readonly hashes: ReadonlySet<string>; readonly store: object }

type WasiProcV3RunResult = {
  readonly output: JsonValue
  readonly reads: WasiProcV3Reads
  /** For a quantum of a resident program: the memory pages it touched (advice, never in the output). */
  readonly workingSet?: WorkingSet
  /** For a quantum: the libraries it put on its drive (advice, never in the output). */
  readonly libraries?: readonly string[]
  /** For a quantum: the programs it ran that have emitted modules to store (never in the output). */
  readonly unkept?: readonly string[]
}

async function runWasiProcV3(options: ExecuteWasiProcV3Options, builds: RunBuilds | undefined, writes: RunWrites | undefined): Promise<WasiProcV3RunResult> {
  const { cas, descriptor, inputs, context, partition, queryTopic, instantiate } = options
  const readPart: CasPartition | 'any' = partition === 'public' ? 'public' : 'any'
  const quantumDrive = isRecord(inputs) && isRecord(inputs.quantum) ? wasiDriveRoot(context) : null
  // Quantum output can depend on whether a drive is mounted even without a committed lookup.
  const drvHash = quantumDrive !== null && options.drvHash !== undefined
    ? `${options.drvHash}:${quantumDrive}`
    : options.drvHash

  // Group-scoped pure-derivation RAM memoization (public stays unprefixed by drvHash; private groups isolate by scope prefix).
  // Skip memoization whenever `inputs.tmpRoot` (or `inputs.quantum.tmpRoot`) is supplied so a hit
  // can never bypass CAS presence verification for the caller's `/tmp` snapshot across branches/resets.
  const hasInputTmp = isRecord(inputs) && (typeof inputs.tmpRoot === 'string' || (isRecord(inputs.quantum) && typeof inputs.quantum.tmpRoot === 'string'))
  const memoScope = options.memoScope ?? (partition === 'public' ? 'public' : undefined)
  const memoKey = !hasInputTmp && drvHash !== undefined && memoScope !== undefined
    ? (memoScope === 'public' ? drvHash : `${memoScope}:${drvHash}`)
    : undefined
  if (memoKey !== undefined) {
    const memo = pureMemo(memoKey)
    if (memo !== undefined && (holdsAnywhere(memo.result.reads) || await validateWasiProcV3Reads(cas, readPart, context, memo.result.reads as unknown as JsonValue)) && await holdMemoContent(cas, memo)) { perfCount('wasi-proc-v3.memo-hit'); return memo.result }
  }

  if (!isRecord(inputs)) {
    return { output: { rejected: 'wasi:invalid_input' }, reads: { entries: {}, dirs: {}, log: [], pure: true } }
  }
  const effectivePackages: Record<string, string> = {}
  try { Object.assign(effectivePackages, await wasiProcV3Packages(cas, descriptor, readPart)) } catch (error) {
    if (!(error instanceof WasiImageInvalidError)) throw error
    return { output: { rejected: 'wasi:module_rejected' }, reads: { entries: {}, dirs: {}, log: [], pure: true } }
  }
  if (isRecord(inputs.packages)) {
    for (const [k, v] of Object.entries(inputs.packages)) {
      if (PKG_NAME_RE.test(k) && typeof v === 'string' && CAS_REF_RE.test(v)) setOwn(effectivePackages, k, v)
    }
  }

  if (isRecord(inputs.quantum)) {
    // What a checkpoint that saved no memory needs to make this step again, wherever its process goes on
    const { image: _image, packages: _packages, ...pinned } = descriptor
    const { quantum: _quantum, packages: _inputs, ...rest } = inputs
    const given: Pick<ReplayStep, 'descriptor' | 'rest'> = { descriptor: { ...pinned, packages: effectivePackages }, rest: { ...rest, context } }
    // A continuation program's exceptions were lowered when it was compiled.
    const qRes = await executeWasiProcV3Quantum({
      ...(options.onQuantumObservations === undefined ? {} : { onQuantumObservations: options.onQuantumObservations }),
      cas,
      programRef: descriptor.program,
      descriptorMaxFuel: descriptor.maxFuel,
      descriptorMaxMemoryBytes: descriptor.maxMemoryBytes,
      isCommand: name => Object.hasOwn(effectivePackages, name),
      programOf: name => commandProgram(cas, effectivePackages[name]!, readPart, name, descriptor),
      programFile: path => {
        const at = path.indexOf('/'), name = path.slice(0, at)
        return at > 0 && Object.hasOwn(effectivePackages, name) ? storedProgramOf(cas, effectivePackages[name]!, readPart, name, path.slice(at + 1)) : undefined
      },
      quantum: inputs.quantum,
      packages: effectivePackages,
      context,
      ...(descriptor.queriesLog === true ? { queriesLog: true } : {}),
      ...(queryTopic !== undefined ? { queryTopic } : {}),
      ...(typeof inputs.timeMs === 'number' ? { timeMs: inputs.timeMs } : {}),
      ...(typeof inputs.intentId === 'string' ? { intentId: inputs.intentId } : {}),
      ...(typeof inputs.elapsedMs === 'number' ? { elapsedMs: inputs.elapsedMs } : {}),
      given,
      ...(options.expect !== undefined ? { expect: options.expect } : {}),
      ...(options.skipSave === true ? { skipSave: true } : {}),
      ...(options.live !== undefined ? { live: options.live } : {}),
      ...(options.mounts !== undefined ? { mounts: options.mounts } : {}),
      repeat: async (step, checkpointRoot, expect, skipSave) => {
        const { context = null, ...inputs } = step.rest
        const { drvHash: _drvHash, onQuantumObservations: _observations, live: _live, skipSave: _skipSave, ...how } = options
        const { output, workingSet } = await runWasiProcV3({
          ...how, descriptor: step.descriptor as unknown as WasiProcV3Descriptor, context, expect,
          ...(skipSave === true ? { skipSave: true } : {}),
          inputs: { ...inputs, quantum: { ...step.quantum, ...(checkpointRoot === undefined ? {} : { checkpointRoot }) } },
        }, builds, undefined)
        return { output, ...(workingSet === undefined ? {} : { workingSet }) }
      },
      ...(options.workers !== undefined ? { workers: options.workers } : {}),
      ...(options.memory !== undefined ? { memory: options.memory } : {}),
      ...(options.fetchNodes !== undefined ? { fetchNodes: options.fetchNodes } : {}),
      ...(options.fetchMissing !== undefined ? { fetchMissing: options.fetchMissing } : {}),
      partition,
      ...(options.programBuilds !== undefined ? { builds: options.programBuilds } : {}),
      ...(builds !== undefined ? { pinnedBuilds: builds.pinned } : {}),
    })
    const { unkept: _, ...answered } = qRes
    if (memoKey !== undefined && qRes.reads.pure && partition === 'public') await storePureWasiProcV3Memo(memoKey, answered, cas, partition, writes)
    return qRes
  }
  const asked = Array.isArray(inputs.args) ? inputs.args.map(String) : []
  const env: Record<string, string> = isRecord(inputs.env)
    ? Object.fromEntries(Object.entries(inputs.env).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)]))
    : {}
  const unusable: WasiProcV3RunResult = { output: { rejected: 'wasi:invalid_input' }, reads: { entries: {}, dirs: {}, log: [], pure: true } }
  try {
    for (const text of [...asked, ...Object.entries(env).flat()]) utf8(text)
  } catch (error) {
    // Text that has no UTF-8: whoever asked for the run passed it
    if (!(error instanceof CanonicalError)) throw error
    return unusable
  }
  if (inputs.tmpRoot !== undefined && (typeof inputs.tmpRoot !== 'string' || !CAS_REF_RE.test(inputs.tmpRoot))) return unusable
  if (inputs.persistTmp !== undefined && typeof inputs.persistTmp !== 'boolean') return unusable
  const inputTmpRoot = typeof inputs.tmpRoot === 'string' ? inputs.tmpRoot : undefined
  const persistTmp = inputs.persistTmp === true || inputTmpRoot !== undefined
  const stdin = await wasiProcV3Stdin(cas, inputs, readPart)
  if (stdin === null) return unusable
  const answers = inputs.answers === undefined ? undefined : readAnswers(inputs.answers)
  if (answers === null) return unusable
  const stored = new Map<string, Uint8Array>(), bodies = (answers ?? []).flatMap(({ parts }) => parts.flatMap(part => 'data' in part ? [part] : []))
  if (bodies.reduce((sum, { size }) => sum + size, 0) > MAX_BODY_BYTES) return unusable
  for (const { data, size } of bodies) {
    if (typeof data === 'string') continue
    const bytes = stored.get(data.bodyRef) ?? await readStored(cas, data.bodyRef, readPart, MAX_BODY_BYTES)
    if (bytes?.byteLength !== size) return unusable
    stored.set(data.bodyRef, bytes)
  }
  const timeMs = typeof inputs.timeMs === 'number' && Number.isSafeInteger(inputs.timeMs) ? inputs.timeMs : 0
  const intentId = typeof inputs.intentId === 'string' ? inputs.intentId : '0'.repeat(64)
  const writesAllowed = new Set<string>(Array.isArray(inputs.writes) ? inputs.writes.filter((w): w is string => typeof w === 'string') : [])
  const maxFuel = typeof inputs.maxFuel === 'number' && Number.isSafeInteger(inputs.maxFuel) && inputs.maxFuel > 0
    ? Math.min(inputs.maxFuel, descriptor.maxFuel)
    : descriptor.maxFuel
  const run = async (): Promise<{ readonly output: JsonValue; readonly reads: WasiProcV3Reads }> => {
    // The program runs: counted on the thread that runs it
    perfCount('wasi-proc-v3.run')
    const queries = new QueriesAhead()
    const contentAhead = new ContentAhead(cas)
    let attempt = queries.attempt(false)
    const treeRoot = wasiDriveRoot(context)

    const release = cas.retainReads({ wholeTrees: true })
    const hydrated = new Set<string>()
    // Resolve once per invocation, including synchronous restarts after a CAS/query fault.
    // The per-invocation cache does not confer any cross-log or cross-partition grants.
    const programs = new Map<string, ResolvedProgram | NotAProgramError>()
    let { workers } = options
    const compiling: RunPrograms = { awaited: new Set(), inPlace: descriptor.processes === WASI_PROC_V3_PROCESSES_V1 }
    const onMissing = (hash: string, parent?: string): never => { throw new MissingDependencyError(hash, 'cas', parent) }
    const program = (ref: string, bin: string | undefined, use: ProgramUse): ResolvedProgram => {
      const key = `${ref}\0${bin ?? ''}\0${use}`
      const cached = programs.get(key)
      if (cached instanceof NotAProgramError) throw cached
      if (cached !== undefined) return cached
      // No program is loaded for a run that only looks what it might ask
      if (attempt.past) throw new PendingProcQueryError('$ahead', null)
      let resolved: ResolvedProgram
      try {
        const exec = resolveExecutable(cas, ref, readPart, bin)
        // A process that starts what is no program hears that, or it is a script. A proof shows it by the file
        if (options.observer?.program !== undefined && posix && use === 'child' && !isWasmMagic(exec.program.read())) throw new NotAProgramError('PKG_NODE_INVALID')
        options.observer?.program?.({
          ref, bin: bin ?? '', wasmHash: exec.wasmHash, bytes: exec.program.read(), toolEnv: exec.toolEnv ?? {},
          ...(exec.limits === undefined ? {} : { limits: exec.limits }),
        })
        const memory = wasiProgramMemory(descriptor, exec.limits)
        resolved = {
          mod: compiledFor(exec.wasmHash, exec.program, memory, use, builds),
          defaults: exec.toolEnv ?? {},
          memory,
          ...(exec.limits?.maxFuel === undefined ? {} : { maxFuel: exec.limits.maxFuel }),
        }
      } catch (error) {
        if (error instanceof NotAProgramError) {
          options.observer?.noProgram?.(ref)
          if (programs.size < MAX_COMPILED_CACHE) programs.set(key, error)
        }
        throw error
      }
      if (posix || programs.size < MAX_COMPILED_CACHE) programs.set(key, resolved)
      return resolved
    }
    // Under `posix-processes-v1` a run may start any number of programs, and to stop for each does all
    // the work so far again. A stop prepares its program whole, and the second one for a child all
    // small programs of the run's packages: loaded from this device's store, their builds asked for.
    const posix = descriptor.processes === WASI_PROC_V3_PROCESSES_V1
    let started = false, childStops = 0
    const loadPrograms = async (): Promise<void> => {
      const roots = [...new Set(Object.values(effectivePackages).map(ref => tryParseCasRef(ref) ?? ref))].filter(hash => HEX64_RE.test(hash))
      await cas.ensureLoadedMany(roots, readPart)
      const programs: { readonly source: string; readonly maxMemoryBytes: number }[] = []
      for (const [name, ref] of Object.entries(effectivePackages)) {
        try {
          const { wasmHash, limits } = resolveExecutableIdentity(cas, ref, readPart, name)
          programs.push({ source: wasmHash, maxMemoryBytes: wasiProgramMemory(descriptor, limits) })
        } catch { /* not held here, or no program: found again if it is started */ }
      }
      // Those that are built already are read only where their build asks for them
      const unbuilt = await builds?.askMains(programs) ?? programs.map(({ source }) => source)
      await loadSmallBlobs(cas, [...new Set(unbuilt)], readPart)
    }
    const prepare = async (stop: PendingWasmCompileError | MissingDependencyError, ref: string, bin: string | undefined, use: ProgramUse): Promise<void> => {
      const done = async (wait: typeof stop): Promise<boolean> => {
        if (!(wait instanceof PendingWasmCompileError)) return loadWasiFault(cas, wait, readPart, hydrated, options.fetchMissing)
        await wait.compile()
        return true
      }
      if (!await done(stop)) throw stop
      // All the program waits for, one after the other
      for (let i = 0; i < 4; i++) {
        try {
          const { mod } = program(ref, bin, use)
          if (mod.bytes.byteLength > COMPILE_IN_PLACE_BYTES) await compileV3Async(mod)
          break
        } catch (error) {
          // Anything else the start itself reports
          if (!(error instanceof PendingWasmCompileError || error instanceof MissingDependencyError) || !await done(error)) break
        }
      }
      if (started && ++childStops === 2) await loadPrograms()
    }
    const resolveProgram = (ref: string, bin: string | undefined, use: ProgramUse): ResolvedProgram => {
      try {
        const resolved = program(ref, bin, use)
        started = true
        return resolved
      } catch (error) {
        if (posix && (error instanceof PendingWasmCompileError || error instanceof MissingDependencyError)) {
          const pending = error instanceof PendingWasmCompileError
          throw new PendingWasmCompileError(() => prepare(error, ref, bin, use), pending ? error.compileSync : () => { throw error })
        }
        throw error
      }
    }
    try {
      const faults = new FaultReadAhead(cas, readPart, treeRoot, effectivePackages)
      // What a run stops for says what this device holds, never what the run is. Content it lacked is
      // progress each time; a compile may be repeated when its module was dropped in between.
      let lost = { hash: '', times: 0 }, paused = '', compilePauses = 0
      for (let compiles = 0; compiles < MAX_STOPS;) {
        const fuel = new FuelMeter(maxFuel)
        // A proof's witness is what one attempt read: none goes on past a question then
        const ahead = attempt = queries.attempt(options.observer === undefined)
        const repeated = new RepeatedQueries(fuel)
        const content = partition === 'public' ? undefined : new RunContent(contentAhead, repeated, async query => {
          if (queryTopic === undefined) throw new Error('PROC_TOPIC_QUERY_UNAVAILABLE:$content')
          return queryTopic('$content', query)
        })
        const admittedCas = new Set<string>()
        const time = new RunTime(() => fuel.used)
        const filesCas = options.observer?.filesFrom?.(cas) ?? cas
        let initialTmp: ProcTmp | null = null
        if (inputTmpRoot !== undefined) {
          initialTmp = await readProcTmp({ cas: filesCas, partition: readPart, onMissingCas: onMissing }, inputTmpRoot, descriptor.maxMemoryBytes)
          if (initialTmp === null) return unusable
        }
        const vfs = new DemandVfs({
          cas: filesCas,
          partition: readPart,
          treeRoot,
          packages: effectivePackages,
          pathInodes: inputs.packageInodes === 'path-v1',
          posix: descriptor.processes === WASI_PROC_V3_PROCESSES_V1,
          timeMs,
          passed: () => time.ns,
          initialTmp,
          onMissing,
        })
        const shared: SharedProcState = {
          time,
          instantiate,
          resolveProgram,
          vfs,
          fuel,
          outside: answers === undefined ? undefined : {
            file: () => vfs.file(new Uint8Array(0)), room: descriptor.maxMemoryBytes, given: givenAnswers(answers), stored: ref => stored.get(ref)!,
          },
          writesAllowed,
          superuser: false,
          stagedWrites: Object.create(null) as SharedProcState['stagedWrites'],
          stagedSizes: [],
          lookupUser: wasiProcUsers(context),
          userReads: new Map(),
          logReads: [],
          logReadSeen: new Set(),
          ahead,
          aheadFloor: 0,
          content,
          syncFuel: () => {},
          charge: () => {},
          queries: repeated,
          admittedCas,
          cas: options.observer?.contentFrom?.(cas) ?? cas,
          partition,
          descriptor,
          packages: effectivePackages,
          timeMs,
          intentId,
          spawnCount: 0,
          startedFiles: new Set(),
          onMissing,
          builds,
          jobs: [],
          opened: [],
          directories: [],
          stacked: [],
          turn: { budget: RUN_BUDGET, from: maxFuel, floor: 0 },
          wrapImports: options.observer?.wrapImports,
          proofChecked: options.observer?.proofChecked,
          exactTraps: options.observer?.wrapImports !== undefined,
          compiling,
          workers,
          // A proof's run is made without a wait, and what goes on past a question is made again anyway
          loadMissing: !canPause() || options.observer !== undefined ? undefined : error => {
            if (ahead.past) return null
            if (error instanceof PendingWasmCompileError) {
              if (compilePauses++ >= MAX_STOPS) return null
              perfCount('wasi-proc-v3.compile-pause')
              return error.compile()
            }
            // What was loaded and is missing again is for the loop, which gives up at some point
            if (!(error instanceof MissingDependencyError) || error.hash === paused) return null
            paused = error.hash
            return loadWasiFault(cas, error, readPart, hydrated, options.fetchMissing).catch(() => false).then(loaded => {
              // Why it could not be loaded is this device's matter and never the program's: the loop meets the failure itself
              if (!loaded) throw error
              void faults.after(error, true)
              perfCount('wasi-proc-v3.fault-pause')
            })
          },
        }
        if (descriptor.processes === WASI_PROC_V3_PROCESSES_V1) {
          shared.held = new HeldMemory(descriptor.maxMemoryBytes + POSIX_HELD_MEMORY_BYTES, visit => { walkRun(shared, visit) }, bytes => { shared.charge(bytes) })
          vfs.hold(shared.held)
        }
        if (descriptor.queriesLog === true) {
          const cfsHints = isRecord(inputs.chronologFs) ? inputs.chronologFs : {}
          vfs.setChronologFs(new ChronologFs({
            cas: shared.cas,
            partition: readPart,
            content,
            charge: bytes => { shared.charge(bytes) },
            timeMs,
            queriesLog: true,
            askTopic: (topic, query) => askSharedTopic(shared, topic, query),
            canWrite: topic => shared.writesAllowed.has(topic),
            stageWrites: (topic, writes, ended) => stageAll(shared, topic, writes, ended) ? ERRNO_SUCCESS : ERRNO_NOSPC,
            isAdmittedCas: hash => shared.admittedCas.has(hash),
            ...(typeof cfsHints.sourceTopic === 'string' ? { sourceTopic: cfsHints.sourceTopic } : {}),
            ...(typeof cfsHints.dbTopic === 'string' ? { dbTopic: cfsHints.dbTopic } : {}),
            ...(typeof cfsHints.wwwRoot === 'string' ? { wwwRoot: cfsHints.wwwRoot } : {}),
            ...(typeof env.CHRONOLOG_OS_TOPIC === 'string' ? { osTopic: env.CHRONOLOG_OS_TOPIC } : {}),
          }))
        }
        const answer = async (): Promise<void> => {
          if (queryTopic === undefined) throw new Error(`PROC_TOPIC_QUERY_UNAVAILABLE:${[...ahead.collected.values()][0]!.topic}`)
          await queries.fetch(ahead, queryTopic)
        }
        try {
          let exec: ResolvedProgram, own: WasiRunCommand = { ref: descriptor.program, bin: asked[0], args: asked }
          try { exec = resolveProgram(own.ref, own.bin, 'root') } catch (error) {
            const script = error instanceof NotAProgramError || error instanceof WasmModuleRejectedError ? scriptCommand(cas, readPart, vfs, effectivePackages, own.ref, asked) : null
            if (script === null) throw error
            own = script
            options.observer?.command?.(own)
            exec = resolveProgram(own.ref, own.bin, 'root')
          }
          const { args } = own
          const variables = { ...exec.defaults, ...env }
          shared.superuser = variables.UID === '0'
          for (const hash of contentResourceHashes([args, Object.values(variables), Object.values(effectivePackages)])) admittedCas.add(hash)
          let res: JobEnd
          try {
            // The root program and those the top of the job starts are compiled before they run, not by stopping the run
            const job = runJob(shared, exec, { args, env: variables, stdin }, 0, RUN_BUDGET, exec.maxFuel)
            let step = job.next()
            for (; step.done !== true; step = job.next()) await (step.value instanceof Promise ? step.value : compileV3Async(step.value))
            res = step.value
          } catch (error) {
            if (![MissingDependencyError, PendingProcQueryError, PendingWasmCompileError, OtherFormError].some(kind => error instanceof kind)) {
              options.observer?.reads?.(readsSoFar(vfs, shared))
              options.observer?.fuelRemaining?.(shared.fuel.remaining)
            }
            throw error
          }
          if (ahead.past) { await answer(); continue }
          options.observer?.fuelRemaining?.(shared.fuel.remaining)
          // The program used the budget its package sets: the run ends as when the run's fuel is out.
          if (res.signal === SIGXCPU) {
            const reads = readsSoFar(vfs, shared)
            options.observer?.reads?.(reads)
            return { output: { rejected: 'wasi:fuel_exhausted' }, reads }
          }
          const blobs: StagedContent[] = []
          let drive: StagedContent[] = []
          const commands = vfs.stagedVfsCommands(drive)
          vfs.flushChronologWrites(blobs)
          const reads = readsSoFar(vfs, shared)
          let tmpRoot: string | undefined
          if (persistTmp) {
            const exportedTmp = vfs.exportTmp(descriptor.maxMemoryBytes)
            if (exportedTmp === null) return { output: { rejected: 'wasi:output_too_large' }, reads }
            const writtenTmp = await writeProcTmp(cas, exportedTmp, partition)
            if (writtenTmp === null) return { output: { rejected: 'wasi:output_too_large' }, reads }
            tmpRoot = writtenTmp
          }
          let output: WasiProcV3Output = {
            ...(res.signal === null ? { exitCode: res.exitCode } : { exitCode: 128 + res.signal, signal: res.signal }),
            stdout: recordedText(res.stdout) ?? '',
            stderr: recordedText(res.stderr) ?? '',
            ...(res.cwd === undefined ? {} : { cwd: res.cwd }),
            ...(tmpRoot === undefined ? {} : { tmpRoot }),
            commands,
            writes: shared.stagedWrites,
            usage: fuel.usage(),
          }
          options.observer?.reads?.(reads)
          // Output that is no UTF-8 text is recorded as a blob. An output over the limit records
          // stdout, then stderr, as a blob, until it fits. A stream past the capture ceiling, or an
          // output that still does not fit, refuses the run.
          for (const stream of ['stdout', 'stderr'] as const) {
            if (res[stream].byteLength === 0 || (fitsWasiProcV3Output(output as unknown as JsonValue) && recordedText(res[stream]) !== undefined)) continue
            blobs.push(res[stream])
            output = { ...output, [stream]: '', [`${stream}Ref`]: casRef(computeBlobDagHash(res[stream])) }
          }
          // Many small files: with each by reference they are a command or two.
          if (!res.overflow && !fitsWasiProcV3Output(output as unknown as JsonValue)) {
            drive = []
            output = { ...output, commands: vfs.stagedVfsCommands(drive, true) }
          }
          if (res.overflow || !fitsWasiProcV3Output(output as unknown as JsonValue)) return { output: { rejected: 'wasi:output_too_large' }, reads }
          pushAll(blobs, drive)
          for (const blob of blobs) await putStagedContent(cas, blob, partition)
          const result = { output: output as unknown as JsonValue, reads }
          // A candidate must never enter the shared cache before audit. For private groups, memoize only
          // blob-free pure runs so a cache hit never references uncopied private CAS nodes.
          if (memoKey !== undefined && instantiate === undefined && readsNoMoreThanRoot(reads) && (partition === 'public' || (blobs.length === 0 && tmpRoot === undefined))) {
            await storePureWasiProcV3Memo(memoKey, result, cas, partition, writes)
          }
          return result
        } catch (err) {
          // Whatever became of an attempt that went on past a question, it is not the run's
          if (ahead.past) { await answer(); continue }
          if (err instanceof PendingContentError) { await err.fetch(); continue }
          if (err instanceof AwayLostError) { workers = undefined; perfCount('wasi-proc-v3.workers-lost'); continue }
          if (err instanceof MissingDependencyError) {
            lost = { hash: err.hash, times: err.hash === lost.hash ? lost.times + 1 : 1 }
            if (lost.times > MAX_LOSSES || !await loadWasiFault(cas, err, readPart, hydrated, options.fetchMissing)) throw err
            perfCount('wasi-proc-v3.fault-restart')
            await faults.after(err)
            continue
          }
          if (err instanceof PendingWasmCompileError) {
            perfCount('wasi-proc-v3.compile-restart')
            await err.compile()
            compiles++
            continue
          }
          if (err instanceof OtherFormError) {
            perfCount('wasi-proc-v3.form-restart')
            err.remember()
            programs.clear()
            compiles++
            continue
          }
          if (err instanceof AsksOutsideError) {
            for (const blob of err.blobs) await putStagedContent(cas, blob, partition)
            return { output: { asks: err.request as unknown as JsonValue }, reads: readsSoFar(vfs, shared) }
          }
          if (err instanceof AskedOtherwiseError) return { output: { rejected: 'wasi:asked_otherwise' }, reads: readsSoFar(vfs, shared) }
          if (err instanceof TooManyQueriesError) return { output: { rejected: 'wasi:too_many_queries' }, reads: readsSoFar(vfs, shared) }
          if (err instanceof WasiDeadlockError) return { output: { rejected: 'wasi:deadlock' }, reads: readsSoFar(vfs, shared) }
          if (err instanceof FuelExhaustedError) return { output: { rejected: 'wasi:fuel_exhausted' }, reads: readsSoFar(vfs, shared) }
          if (err instanceof WasmStackExhaustedError) return { output: { rejected: 'wasi:stack_exhausted' }, reads: readsSoFar(vfs, shared) }
          if (err instanceof WasiGuestTrap) return { output: { rejected: 'wasi:trapped' }, reads: readsSoFar(vfs, shared) }
          if (err instanceof WasmModuleRejectedError) return { output: { rejected: moduleRejection(err) }, reads: readsSoFar(vfs, shared) }
          if (err instanceof NotAProgramError) return { output: { rejected: 'wasi:module_rejected' }, reads: readsSoFar(vfs, shared) }
          throw err
        }
      }
      throw new Error('WASI_PROC_V3_MAX_ATTEMPTS_EXCEEDED')
    } finally {
      release()
    }
  }

  return run()
}
