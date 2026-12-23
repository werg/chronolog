import { assertWasmCompileBudget, moduleRejection } from './wasm-compile-budget.js'
import { CanonicalError, base64ToBytes, bytesToBase64, bytesToHex, decodeUtf8, equalBytes, perfCount, sha256Sync, utf8, compileAsyncFirst, compileWasm, compileWasmSync, instantiateWasm } from '@chronolog/canonical'
import type { ExecutionProfileId, JetRegistry, UsageVector } from '@chronolog/kernel'
import { canonicalJson, JSON_VALUE_LIMITS, type JsonValue } from '@chronolog/protocol'
import {
  casRef,
  computeBlobDagHash,
  contentResourceHashes,
  putBlobDag,
  readBlobDag,
  tryDecodePackageNode,
  deflateRawDeterministic,
  inflateRawBounded,
  type MerklePageFile,
  type BlobDagReader,
  parseCasRef,
  readBlobDagSync,
  openBlobDagSync,
  sha1Hex,
  tryParseCasRef,
  type CasPartition,
  type ChronologProgramLimits,
  type ContentAddressedStore,
} from '@chronolog/records'
import { HostFaultError, MissingContentNodesError, MissingDependencyError, PendingWasmCompileError } from './sandbox-errors.js'
import { wasiProcessReceiptVerifier, WASI_PROCESS_VERIFIER_MEMORY, ZK_VERIFY_BUDGET, ZK_VERIFY_FUEL, type WasiProcessReceiptVerifier, type WasiProcessVerifierSource } from './wasi-process-verifier.js'
import {
  committedPathOf, digestStr, DRIVE_INLINE_WRITE_BYTES, driveTreeCommands, driveTreeDirs, entryTime, FaultReadAhead, getCommittedVfsChildren, getCommittedVfsEntry, isWasmMagic, loadWasiFault,
  missingInTree, movedInNames, movedPath, moveKeys, openCommittedVfsFile, PackageMounts, readCommittedVfsFile, stageDriveFiles, vfsEntryDigest, wasiDriveRoot,
  type CommittedVfsFile, type DriveCommand, type DriveMove, type VfsEntry,
} from './wasi-proc-v3-vfs.js'
import { userLookupDigest, userLookupKey, wasiProcUsers } from './wasi-proc-v3-users.js'
import {
  BytesMarks, CapturedOutput, ENTRY_BYTES, fdSize, HeldMemory, jsonBytes, Journal, NODE_BYTES, resizeFd, UndoMap, UndoSet, writeAllocates, writeFd,
  type HeldVisitor, type Mark, type OpenBytes,
} from './wasi-held.js'
import { ChildWaitsError, posixStatImports, writePosixMode, ExtDescriptors, packageCommand, POSIX_SPAWN_LIMITS, SIGILL, SIGSEGV, SIGXCPU, WASI_PACKAGE_NAME_RE, WasiExt } from './wasi-ext.js'
import { assertContinuationProgramAdmitted, continuationProgramMemory, executeWasiProcV3Quantum, type QuantumObservations, type QuantumWorkingSet } from './wasi-proc-v3-quantum.js'
import { wasiProcV3BuildKey, type ProgramBuilds, type WasiProcV3Lowering, type WasiProgramBuilds } from './program-builds.js'
import { MAX_DERIVE_READ_ENTRIES, type DeriveReadEntry, type DeriveReadSet } from './derive-bridge.js'
import { completeWasiImports, deferredDynamicLinkImports, DynamicLinker, DynamicLinkError, importsFork, isDynamicMain, isMalformedModule, isModuleRefusal, isProgramModule, parseSideModule, type SideModule } from './wasm-dynamic-linking.js'
import { segmentsFit } from './wasm-segments.js'
import { CHRONOLOG_DEVICE, chronologDeviceRead, chronologDeviceWrite, PendingProcQueryError, sqlTopicQuery, type ChronologDeviceAnswer, type ChronologDeviceRequest } from './wasi-chronolog-device.js'
import { ChronologFs } from './wasi-chronolog-fs.js'
import { dispatchChronologDevice, flushChronologControlFd, normalizePosixPath, openChronologVirtualPath, SOURCE_TOPIC_RE, SQL_TOPIC_RE, writeWasiFilestat } from './wasi-vfs-router.js'
import {
  FuelExhaustedError,
  FuelMeter,
  HOST_CALL_FUEL,
  hostBytesFuel,
  instrumentWasmModule,
  lowerWasmExceptions,
  WASM_DEPTH_GLOBAL_EXPORT,
  WASM_FUEL_GLOBAL_EXPORT,
  WASM_GROW_REFUSED_GLOBAL_EXPORT,
  WASM_MAX_CALL_DEPTH,
  WasmModuleRejectedError,
  WasmStackExhaustedError,
} from './wasm-sandbox.js'

/**
 * `wasi-proc-v3`: Chronolog-native Wasm process & process-tree derivation profile.
 *
 * Bridges the barbell between monolithic emulated Linux VMs (`vm/<name>`) and eager-copy WASI
 * filters (`wasi-proc-v2`):
 * - Demand-paged `/mnt` mounted directly over `chronolog/vfs` Prolly + 4 KiB MerklePageFile,
 *   tracking fine-grained path/directory read digests so unrelated VFS edits keep claims valid.
 * - Immutable read-only CAS `/pkg/<name>` mounts (zero bytes copied into checkpoints).
 * - Ephemeral `/tmp` scratch space shared across spawned children within one derivation.
 * - Direct `chronolog_proc` host imports (`log_query`, `sql_query`, `sql_exec`, `source_query`,
 *   `source_push`, `topic_write`, `user_lookup`, `cas_get`, `cas_put`, `sha256`, `sha1`, `deflate_raw`, `inflate_raw`, `spawn`)
 *   eliminating the 9P/vsock/execd/CLI marshaling stack.
 * - `cposix/v1` deterministic semantics: logical `authorTimestampMs` clock, fuel monotonic clock,
 *   `intentId`-seeded SHA-256 CSPRNG, `noatime`, and `ENOSYS` on ambient sockets.
 * - `JetRegistry` local acceleration with `auditMode` / `shouldAudit` differential quarantine, and
 *   context-free global pure-derivation memoization when `reads.pure === true`.
 */

export const WASI_PROC_V3_DESCRIPTOR_FORMAT = 'chronolog-wasi-process-descriptor/v2' as const
export const WASI_PROC_V3_PROFILE = 'wasi-proc-v3' as const
export const WASI_PROC_V3_EXCEPTIONS_V1 = 'wasm-eh-v1' as const
/**
 * The `processes` profile of a run that builds software: a `configure` script starts thousands of
 * processes, so nothing counts them. Each start (`posix_spawn`, `chronolog_proc.spawn`, `fork`)
 * costs `WASI_PROC_V3_PROCESS_START_FUEL` instead, so the run's fuel alone bounds a program that
 * keeps starting others. It also allows 64 levels of children, argument lists up to 2 MiB and
 * `wasi_ext.fork`. A run without it may start 128 processes, 16 levels deep.
 */
export const WASI_PROC_V3_PROCESSES_V1 = 'posix-processes-v1' as const
/** About what an instance costs a host to make (a few milliseconds), in the fuel of the work it could do meanwhile. */
export const WASI_PROC_V3_PROCESS_START_FUEL = 1_000_000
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
  readonly exceptions?: typeof WASI_PROC_V3_EXCEPTIONS_V1
  readonly processes?: typeof WASI_PROC_V3_PROCESSES_V1
  readonly maxMemoryBytes: number
  readonly maxFuel: number
}

export interface WasiProcV3Reads {
  readonly entries: Readonly<Record<string, string | null>>
  readonly dirs: Readonly<Record<string, string>>
  readonly log: readonly { readonly topic: string; readonly query: JsonValue; readonly answer: string }[]
  /** Digests of only the named, UID or wildcard account lookups made by the guest. */
  readonly users?: Readonly<Record<string, string>>
  readonly pure: boolean
}

export interface WasiProcV3Output {
  readonly exitCode: number
  readonly stdout: string
  readonly stderr: string
  /** A stream too large to fit the output inline: its bytes as a blob (`stdout`/`stderr` is then empty). */
  readonly stdoutRef?: string
  readonly stderrRef?: string
  /** Optional final working directory reported by a shell via `/tmp/.chronolog_cwd`. */
  readonly cwd?: string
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

export interface WasiProcV3JetInput {
  readonly programHash: string
  readonly descriptor: WasiProcV3Descriptor
  readonly inputs: JsonValue
  readonly context: JsonValue
  /**
   * Run the same host, deterministic metering and child spawns using a local engine. The engine
   * instantiates static modules only: a dynamic main (the program or a child) runs canonically.
   */
  readonly runWithEngine: (instantiate: WasiProcV3Instantiate) => Promise<{
    readonly output: JsonValue
    readonly reads: WasiProcV3Reads
  }>
}

const CAS_REF_RE = /^cas:sha256-[0-9a-f]{64}$/u
const HEX64_RE = /^[0-9a-f]{64}$/u
const PKG_NAME_RE = WASI_PACKAGE_NAME_RE
const MAX_SPAWN_DEPTH = 16
const MAX_SPAWN_COUNT = 128
/** A `posix-processes-v1` run's levels: `make`, a shell, its subshells, `cc` and the linker, a few `make`s deep. */
const MAX_POSIX_SPAWN_DEPTH = 64
/** What such a run may hold in memory besides its descriptor's memory cap (`HeldMemory`): the process at the cap may still start others. */
const POSIX_HELD_MEMORY_BYTES = 1024 * 1024 * 1024
/**
 * A run's processes nest in one host stack. Below a new one may be 1024 units of call depth, and 8
 * of them stand for the host's own frames of each process (3 KiB). With the new one's
 * `WASM_MAX_CALL_DEPTH` that is 2048 units: the smallest stack measured, a Chromium worker's, holds
 * 3000 of the largest (those of functions with many locals), Firefox's and WebKit's over 8000.
 */
const POSIX_LIVE_LIMITS = Object.freeze({ processes: 1024, callDepth: 1024, processDepth: 8 })
/** A run's stdout or stderr past this refuses it (`wasi:output_too_large`). */
export const WASI_PROC_V3_MAX_STDIO_BYTES = 4 * 1024 * 1024
const MAX_STDIO_BYTES = WASI_PROC_V3_MAX_STDIO_BYTES
const MAX_COMPRESS_BYTES = 16 * 1024 * 1024
const MAX_COMPILED_CACHE = 64
const MAX_PURE_MEMO = 256

const ERRNO_SUCCESS = 0
const ERRNO_ACCES = 2
const ERRNO_BADF = 8
const ERRNO_DEADLK = 16
const ERRNO_EXIST = 20
const ERRNO_FBIG = 22
const ERRNO_INVAL = 28
const ERRNO_ISDIR = 31
const ERRNO_NOENT = 44
const ERRNO_NOEXEC = 45
const ERRNO_NOMEM = 48
const ERRNO_NOSPC = 51
const ERRNO_NOSYS = 52
const ERRNO_NOTDIR = 54
const ERRNO_NOTEMPTY = 55
const ERRNO_NOTSUP = 58
const ERRNO_ROFS = 69
const ERRNO_XDEV = 75

// Per-invocation character devices. No host device paths or ambient entropy.
const DEVICE_INODES: Readonly<Record<string, number>> = { chronolog: 27, full: 21, null: 22, stderr: 23, stdin: 24, stdout: 25, zero: 26 }
const DEVICE_NAMES = Object.keys(DEVICE_INODES).sort()
const STDIO_DEVICE_FDS = new Map([['/dev/stdin', 0], ['/dev/stdout', 1], ['/dev/stderr', 2]])

const FILETYPE_CHARACTER_DEVICE = 2
const FILETYPE_DIRECTORY = 3
const FILETYPE_REGULAR_FILE = 4
const FILETYPE_SYMBOLIC_LINK = 7

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)

export function validateWasiProcV3Descriptor(value: unknown): WasiProcV3Descriptor {
  if (!isRecord(value) || value.format !== WASI_PROC_V3_DESCRIPTOR_FORMAT || value.profile !== WASI_PROC_V3_PROFILE) {
    throw new Error('WASI_PROC_V3_DESCRIPTOR_INVALID')
  }
  for (const k of Object.keys(value)) {
    if (!['format', 'profile', 'program', 'packages', 'image', 'queriesLog', 'exceptions', 'processes', 'maxMemoryBytes', 'maxFuel'].includes(k)) {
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
  if (value.exceptions !== undefined && value.exceptions !== WASI_PROC_V3_EXCEPTIONS_V1) {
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
      packages[name] = ref
    }
  }
  return {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
    profile: WASI_PROC_V3_PROFILE,
    program: value.program,
    ...(packages !== undefined ? { packages } : {}),
    ...(value.image !== undefined ? { image: value.image } : {}),
    ...(value.queriesLog !== undefined ? { queriesLog: value.queriesLog } : {}),
    ...(value.exceptions !== undefined ? { exceptions: value.exceptions } : {}),
    ...(value.processes !== undefined ? { processes: value.processes } : {}),
    maxMemoryBytes: value.maxMemoryBytes as number,
    maxFuel: value.maxFuel as number,
  }
}

function descriptorLinks(d: WasiProcV3Descriptor): string[] {
  const seen = new Set<string>([parseCasRef(d.program)])
  if (d.packages !== undefined) {
    for (const ref of Object.values(d.packages)) seen.add(parseCasRef(ref))
  }
  return [...seen].sort()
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
  return casRef(await cas.put(utf8(canonicalJson(d as unknown as JsonValue)), descriptorLinks(d), partition))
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
  const expectedLinks = descriptorLinks(d)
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

function validWasiImage(value: unknown): Readonly<Record<string, string>> {
  if (!isRecord(value) || value.format !== WASI_IMAGE_FORMAT || !isRecord(value.packages) || Object.keys(value).length !== 2) {
    throw new Error('WASI_IMAGE_INVALID')
  }
  const entries = Object.entries(value.packages)
  if (entries.length > WASI_IMAGE_MAX_PACKAGES) throw new Error('WASI_IMAGE_INVALID')
  const packages: Record<string, string> = {}
  for (const [name, ref] of entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    if (!PKG_NAME_RE.test(name) || typeof ref !== 'string' || !CAS_REF_RE.test(ref)) throw new Error('WASI_IMAGE_INVALID')
    packages[name] = ref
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
  const packages = validWasiImage(JSON.parse(decodeUtf8(node.bytes)))
  const links = imageLinks(packages)
  if (!equalBytes(node.bytes, utf8(canonicalJson({ format: WASI_IMAGE_FORMAT, packages }))) ||
      node.links.length !== links.length || node.links.some((l, i) => l !== links[i])) {
    throw new Error('WASI_IMAGE_LINKS_INVALID')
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

const pureMemoCache = new Map<string, { readonly output: JsonValue; readonly reads: WasiProcV3Reads }>()

export function lookupPureWasiProcV3Memo(drvHash: string): { readonly output: JsonValue; readonly reads: WasiProcV3Reads } | undefined {
  const hit = pureMemoCache.get(drvHash)
  if (hit !== undefined) {
    pureMemoCache.delete(drvHash)
    pureMemoCache.set(drvHash, hit)
  }
  return hit
}

export function storePureWasiProcV3Memo(drvHash: string, entry: { readonly output: JsonValue; readonly reads: WasiProcV3Reads }): void {
  if (!entry.reads.pure) return
  if (pureMemoCache.size >= MAX_PURE_MEMO && !pureMemoCache.has(drvHash)) {
    const oldest = pureMemoCache.keys().next().value
    if (oldest !== undefined) pureMemoCache.delete(oldest)
  }
  pureMemoCache.set(drvHash, entry)
}

/** Tests: forget every compiled module (the next run compiles its modules again). */
export function clearCompiledWasiProcV3Modules(): void {
  compiledV3Cache.clear()
  ownV3Cache.clear()
  compiledSideCache.clear()
  takenV3Cache.clear()
  takenSideCache.clear()
}

export function clearPureWasiProcV3Memo(): void {
  pureMemoCache.clear()
}

// --- Compiled module cache -----------------------------------------------------------------------

/**
 * Up to `limit` bytes of programs, the least recently used let go first; the last one stays however
 * large it is. What it holds changes how long a run takes, never what it does.
 */
export class ProgramCache<V extends { readonly bytes: Uint8Array }> {
  readonly #kept = new Map<string, V>()
  #bytes = 0
  constructor(private readonly limit: number) {}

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
    this.#bytes += value.bytes.byteLength - (this.#kept.get(key)?.bytes.byteLength ?? 0)
    this.#kept.delete(key)
    this.#kept.set(key, value)
    for (const [oldest, { bytes }] of this.#kept) {
      if (this.#bytes <= this.limit || oldest === key) return
      this.#kept.delete(oldest)
      this.#bytes -= bytes.byteLength
    }
  }
}

interface CompiledV3Module {
  readonly bytes: Uint8Array
  /** A dynamic main: it imports the host's `dlopen` (docs/WASI_DYNAMIC_LINKING.md). */
  readonly dynamic: boolean
  /** It imports `wasi_ext.fork`. Like a dynamic main it always runs here: a fork copies the instance's own memory and globals. */
  readonly forks: boolean
  /** The pages its data segments fill, once a fork of it asked (`copyForked`). */
  imagePages?: readonly number[]
  /** Whether its segments lie within its memory and tables, once a run asked. */
  segmentsFit?: boolean
  module?: WebAssembly.Module
  compiling?: Promise<WebAssembly.Module> | undefined
  engineHash?: string
  /** Its content, memory cap and lowering. */
  readonly key: string
}
/**
 * Up to this size a program is compiled where it is started (`posix-processes-v1`). Stopping to
 * compile it would do everything the run did so far again, for each program it starts first.
 */
const COMPILE_IN_PLACE_BYTES = 16 * 1024 * 1024
// What this process lowered and metered itself, by source and memory cap: what any run of that
// source builds, whoever vouches for what. A build a run took (its own kept one, a claimed or a
// pinned one) is cached apart, by its stored root, so a run is given it only when its own builds
// name it again.
const compiledV3Cache = new Map<string, CompiledV3Module>()
/** The programs runs built themselves: apart, so that a hundred small ones do not push out the tools. */
const ownV3Cache = new ProgramCache<CompiledV3Module>(256 * 1024 * 1024)
const compiledSideCache = new Map<string, WebAssembly.Module>()
const takenV3Cache = new Map<string, CompiledV3Module>()
const takenSideCache = new Map<string, WebAssembly.Module>()

function cacheSet<V>(cache: Map<string, V>, key: string, value: V): void {
  if (cache.size >= MAX_COMPILED_CACHE && !cache.has(key)) cache.delete(cache.keys().next().value!)
  cache.set(key, value)
}

/**
 * A side module, lowered and metered with the process's counters, compiled once per content and
 * memory cap. With a run's `builds`, a kept build is taken instead of lowering and metering it
 * again (the `dlopen` stops the run until `find` answers), and one made here is kept.
 */
export function compileWasiSideModule(side: SideModule, maxMemoryBytes: number, builds?: RunBuilds): WebAssembly.Module {
  const key = `${side.hash}:${maxMemoryBytes}`
  const hit = compiledSideCache.get(key)
  if (hit !== undefined) return hit
  const stored = builds?.takeSource(side.hash, maxMemoryBytes, 'side')
  if (stored?.root !== undefined) {
    const taken = takenSideCache.get(stored.root)
    if (taken !== undefined) return taken
  }
  let program: Uint8Array
  if (stored?.bytes !== undefined) {
    perfCount('wasi-proc-v3.build-taken')
    program = stored.bytes
  } else {
    program = sideBuild(side.prepared, maxMemoryBytes)
  }
  assertWasmCompileBudget(program)
  if (stored !== undefined && stored.bytes === undefined) builds!.made(stored.key, program)
  const module = compileWasmSync(program, 'wasi-proc-v3.side')
  if (stored?.bytes !== undefined) cacheSet(takenSideCache, stored.root!, module)
  else cacheSet(compiledSideCache, key, module)
  return module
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
    throw new PendingWasmCompileError(() => compileV3Async(mod), () => { mod.module ??= compileWasmSync(mod.bytes, 'wasi-proc-v3') }, `module:${mod.key}`)
  }
  return mod.module = compileWasmSync(mod.bytes, 'wasi-proc-v3')
}

/** Compile `mod` asynchronously (one compile however many runs wait on it). */
async function compileV3Async(mod: CompiledV3Module): Promise<void> {
  if (mod.module !== undefined) return
  mod.compiling ??= compileWasm(mod.bytes, 'wasi-proc-v3')
  try { mod.module ??= await mod.compiling } finally { mod.compiling = undefined }
}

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
  /**
   * `builds`: the caller's kept builds, which decide whether a pinned one is taken (without them it
   * is, and a build made here lasts only in memory). `pinned`: the builds the run's packages pin
   * (`tool.builds`), by build key.
   */
  constructor(
    readonly builds: WasiProgramBuilds | undefined, readonly pinned: ReadonlyMap<string, string>,
    readonly cas: ContentAddressedStore, readonly partition: CasPartition,
  ) {}

  /**
   * The build key of `bytes` (content `wasmHash`), and the build to take for it, if any: its stored
   * root, with its bytes unless this process holds it compiled already. Asks first.
   */
  take(wasmHash: string, bytes: Uint8Array, maxMemoryBytes: number, lowering: WasiProcV3Lowering): { readonly key: string; readonly root?: string; readonly bytes?: Uint8Array } {
    return this.takeSource(programSource(wasmHash, bytes).sha256, maxMemoryBytes, lowering)
  }

  /** Ask for the builds of `keys` not asked for yet, together, and load them. Their bytes are read when one is taken. */
  async ask(keys: Iterable<string>): Promise<void> {
    const found = await Promise.all([...new Set(keys)].filter(key => !this.#answers.has(key)).map(async key => {
      const root = await this.#find(key)
      this.#answers.set(key, root === undefined ? null : { root })
      return root
    }))
    await loadSmallBlobs(this.cas, found.filter((root): root is string => root !== undefined && !takenV3Cache.has(root)), this.partition === 'public' ? 'public' : 'any')
  }

  async #find(key: string): Promise<string | undefined> {
    const pinned = this.pinned.get(key), ref = this.builds === undefined ? pinned : await this.builds.find(key, pinned)
    return ref === undefined ? undefined : tryParseCasRef(ref) ?? ref
  }

  /** As `take`, for a source whose SHA-256 is known (a side module's `hash`). */
  takeSource(source: string, maxMemoryBytes: number, lowering: WasiProcV3Lowering): { readonly key: string; readonly root?: string; readonly bytes?: Uint8Array } {
    const key = wasiProcV3BuildKey(source, { maxMemoryBytes, lowering })
    const answer = this.#answers.get(key)
    const load = (): never => {
      throw new PendingWasmCompileError(async () => { this.#answers.set(key, await this.#load(key, lowering)) }, () => { this.#answers.set(key, null) }, `build:${key}`)
    }
    if (answer === undefined) return load()
    if (answer === null) return { key }
    if (answer.bytes !== undefined || (lowering === 'side' ? takenSideCache : takenV3Cache).has(answer.root)) return { key, ...answer }
    // Asked for ahead (`ask`), or let go of by the cache
    try { return { key, root: answer.root, bytes: readBlobDagSync(this.cas, answer.root, this.partition === 'public' ? 'public' : 'any', missingInTree(answer.root)) } } catch { return load() }
  }

  /**
   * The build to take for `key`: `find`'s answer (the pinned build, when there is one, is passed
   * for it to take or refuse), or the pinned build without `builds`. None when there is none to
   * take, or it cannot be read here (then it is built). Only the build a run takes is fetched.
   */
  async #load(key: string, lowering: WasiProcV3Lowering): Promise<{ readonly root: string; readonly bytes?: Uint8Array } | null> {
    const root = await this.#find(key)
    if (root === undefined) return null
    if ((lowering === 'side' ? takenSideCache : takenV3Cache).has(root)) return { root }
    try {
      const readPart: CasPartition | 'any' = this.partition === 'public' ? 'public' : 'any'
      const bytes = await readBlobDag(this.cas, root, readPart)
      return bytes === null ? null : { root, bytes }
    } catch { return null }
  }

  made(key: string, bytes: Uint8Array): void { if (this.builds !== undefined) this.#made.set(key, bytes) }

  /** Store each build this run made and hand it to `built`. */
  async flush(): Promise<void> {
    for (const [key, bytes] of this.#made) {
      const { hash } = await putBlobDag(this.cas, bytes, this.partition)
      await this.builds!.built(key, casRef(hash))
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
async function descriptorPins(cas: ContentAddressedStore, descriptor: WasiProcV3Descriptor, partition: CasPartition | 'any'): Promise<ReadonlyMap<string, string>> {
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
      const node = await cas.get(hash, partition)
      if (node === null) { whole = false; continue }
      builds = isWasmMagic(node.bytes) ? {} : tryDecodePackageNode(node.bytes)?.tool?.builds ?? {}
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
 * The one-shot build of `source` (`wasiProcV3BuildKey(sha256(source), options)`): what a run lowers
 * and meters, exactly; for `side`, `source` is the side module as stored (the `.so`). An image can
 * make its programs' builds ahead with it and pin them (`tool.builds`).
 */
export function wasiProcV3Build(source: Uint8Array, options: { readonly maxMemoryBytes: number; readonly lowering: WasiProcV3Lowering }): Uint8Array {
  return options.lowering === 'side' ? sideBuild(parseSideModule(source).prepared, options.maxMemoryBytes) : mainBuild(source, options.maxMemoryBytes, options.lowering)
}

function sideBuild(prepared: Uint8Array, maxMemoryBytes: number): Uint8Array {
  return instrumentWasmModule(lowerWasmExceptions(prepared, 'side'), { linking: 'side', memoryMaxBytes: maxMemoryBytes }).bytes
}

function mainBuild(bytes: Uint8Array, maxMemoryBytes: number, lowering: Exclude<WasiProcV3Lowering, 'side'>): Uint8Array {
  const lowered = lowering === 'main' ? lowerWasmExceptions(bytes, 'main') : lowering === 'static' ? lowerWasmExceptions(bytes) : bytes
  return instrumentWasmModule(lowered, {
    allowWasiImports: true,
    allowPagesImports: true,
    allowProcImports: true,
    memoryMaxBytes: maxMemoryBytes,
    ...(lowering === 'main' ? { linking: 'main' as const } : {}),
  }).bytes
}

/** Load the blobs this device's store holds of up to `COMPILE_IN_PLACE_BYTES`. */
async function loadSmallBlobs(cas: ContentAddressedStore, roots: readonly string[], partition: CasPartition | 'any'): Promise<void> {
  const held = await cas.ensureLoadedMany(roots, partition)
  for (const root of roots.filter((_, i) => held[i])) {
    if (openBlobDagSync(cas, root, partition, missingInTree(root)).byteLength <= COMPILE_IN_PLACE_BYTES) await cas.hydrateTree(root, partition)
  }
}

/** What a program's build key needs of its bytes, by its content. */
interface ProgramSource { readonly sha256: string; readonly dynamic: boolean }
const programSources = new Map<string, ProgramSource>()
function programSource(wasmHash: string, bytes: Uint8Array): ProgramSource {
  let source = programSources.get(wasmHash)
  if (source === undefined) {
    source = { sha256: bytesToHex(sha256Sync(bytes)), dynamic: isDynamicMain(bytes) }
    if (programSources.size >= 4096) programSources.clear()
    programSources.set(wasmHash, source)
  }
  return source
}

/** `own`: the run built the program itself, so no kept build is asked for and none is kept. */
function compileV3Module(
  wasmHash: string, bytes: Uint8Array, maxMemoryBytes: number, allowExceptions: boolean, builds?: RunBuilds, own = false,
): CompiledV3Module {
  const key = `${wasmHash}:${maxMemoryBytes}:${allowExceptions}`, hit = own ? ownV3Cache.get(key) : compiledV3Cache.get(key)
  if (hit !== undefined) {
    if (own) return hit
    compiledV3Cache.delete(key)
    compiledV3Cache.set(key, hit)
    return hit
  }
  // A program with exceptions runs lowered, as it does in a resident process: the same fuel,
  // and no guest handler can catch a host failure. A dynamic main is always lowered, since its
  // side modules share its in-flight exception.
  const dynamic = isDynamicMain(bytes)
  const lowering: WasiProcV3Lowering = dynamic ? 'main' : allowExceptions ? 'static' : 'none'
  // A build kept beyond one run is taken instead of lowering and metering the source again.
  const stored = own ? undefined : builds?.take(wasmHash, bytes, maxMemoryBytes, lowering)
  if (stored?.root !== undefined) {
    const taken = takenV3Cache.get(stored.root)
    if (taken !== undefined) return taken
  }
  let program: Uint8Array
  if (stored?.bytes !== undefined) {
    perfCount('wasi-proc-v3.build-taken')
    program = stored.bytes
  } else {
    program = mainBuild(bytes, maxMemoryBytes, lowering)
  }
  // Refused before it is cached or kept, so every run of it is refused alike, whichever engine
  // would compile it, and with a build taken or made.
  assertWasmCompileBudget(program)
  if (stored !== undefined && stored.bytes === undefined) builds!.made(stored.key, program)
  const mod: CompiledV3Module = { key, bytes: program, dynamic, forks: importsFork(program) }
  if (stored?.bytes !== undefined) cacheSet(takenV3Cache, stored.root!, mod)
  else if (own) ownV3Cache.set(key, mod)
  else cacheSet(compiledV3Cache, key, mod)
  return mod
}

/**
 * The program a package (or a raw Wasm blob) runs as `binName`. A missing node of it is a fault in
 * the package's tree (`MissingContentTreeError`), which a run loads whole before it restarts.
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
  const named = executableEntry(cas, refOrHash, partition, binName)
  if (named.bytes !== undefined) return { wasmHash: named.wasmHash, bytes: named.bytes }
  const bytes = readBlobDagSync(cas, named.wasmHash, partition, missingInTree(named.root))
  if (!named.packaged && !isWasmMagic(bytes)) throw new Error('PKG_NODE_INVALID')
  return {
    wasmHash: named.wasmHash, bytes,
    ...(named.toolEnv !== undefined ? { toolEnv: named.toolEnv } : {}),
    ...(named.limits !== undefined ? { limits: named.limits } : {}),
  }
}

/**
 * The module hash, tool environment and limits `resolveExecutableWasm` resolves, reading the
 * package node and never the module's bytes (a blob's first chunk at most, to see it is Wasm): what
 * binding a proof to its programs needs (docs/LAZY_REPLICAS.md).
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
    openBlobDagSync(cas, named.wasmHash, partition, missingInTree(named.root)).readInto(0, head)
    if (!isWasmMagic(head)) throw new Error('PKG_NODE_INVALID')
  }
  return {
    wasmHash: named.wasmHash,
    ...(named.toolEnv !== undefined ? { toolEnv: named.toolEnv } : {}),
    ...(named.limits !== undefined ? { limits: named.limits } : {}),
  }
}

/** Which module a program reference names: a Wasm leaf (with its bytes), a blob, or a package's entry. */
function executableEntry(
  cas: ContentAddressedStore,
  refOrHash: string,
  partition: CasPartition | 'any',
  binName?: string,
): {
  readonly root: string; readonly wasmHash: string; readonly packaged: boolean; readonly bytes?: Uint8Array
  readonly toolEnv?: Readonly<Record<string, string>>; readonly limits?: ChronologProgramLimits
} {
  const hash = tryParseCasRef(refOrHash) ?? refOrHash
  if (!HEX64_RE.test(hash)) throw new Error(`WASI_PROC_V3_INVALID_HASH:${refOrHash}`)
  const node = cas.getSyncView(hash, partition)
  if (node === null) return missingInTree(hash)(hash)
  if (isWasmMagic(node.bytes)) return { root: hash, wasmHash: hash, packaged: false, bytes: node.bytes }
  const pkg = tryDecodePackageNode(node.bytes)
  if (pkg === null) return { root: hash, wasmHash: hash, packaged: false }
  const bin = pkg.tool?.bin
  const binEntry = binName !== undefined && bin !== undefined && Object.hasOwn(bin, binName) ? bin[binName] : undefined
  const firstBin = pkg.tool?.bin !== undefined ? Object.values(pkg.tool.bin)[0] : undefined
  const entry = binEntry ?? pkg.wasm?.entry ?? firstBin ?? pkg.exports['.']
  if (entry === undefined || pkg.files[entry] === undefined) throw new Error('WASI_PROC_V3_PKG_ENTRY_MISSING')
  return {
    root: hash, wasmHash: parseCasRef(pkg.files[entry]), packaged: true,
    ...(pkg.tool?.env !== undefined ? { toolEnv: pkg.tool.env } : {}),
    ...(pkg.tool?.limits !== undefined ? { limits: pkg.tool.limits } : {}),
  }
}

/**
 * A package command's stoppable build (`tool.continuation`): the command named `binName`, or the
 * package's first command when it has none by that name, as `resolveExecutableWasm` picks it.
 */
export function resolveCommandBuild(
  cas: ContentAddressedStore,
  refOrHash: string,
  partition: CasPartition | 'any',
  binName: string,
): { readonly programRef: string; readonly defaults: Readonly<Record<string, string>>; readonly maxFuel?: number } | undefined {
  const hash = tryParseCasRef(refOrHash) ?? refOrHash
  if (!HEX64_RE.test(hash)) return undefined
  const node = cas.getSyncView(hash, partition)
  if (node === null) return missingInTree(hash)(hash)
  const pkg = isWasmMagic(node.bytes) ? null : tryDecodePackageNode(node.bytes)
  const builds = pkg?.tool?.continuation
  if (pkg === null || builds === undefined) return undefined
  const bin = pkg.tool?.bin ?? {}
  const key = Object.hasOwn(bin, binName) ? binName : pkg.wasm?.entry === undefined ? Object.keys(bin)[0] : undefined
  const programRef = key !== undefined && Object.hasOwn(builds, key) ? builds[key] : undefined
  if (programRef === undefined) return undefined
  return {
    programRef, defaults: pkg.tool?.env ?? {},
    ...(pkg.tool?.limits?.maxFuel !== undefined ? { maxFuel: pkg.tool.limits.maxFuel } : {}),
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
  readonly bytes: Uint8Array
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
const modeOf = (node: OverlayNode): number => node.unset === true && isProgramModule(node.bytes) ? 0o755 : node.mode

const normPath = (raw: string): string | null => normalizePosixPath(raw)

function parentOf(p: string): string {
  if (p === '/') return '/'
  const idx = p.lastIndexOf('/')
  return idx <= 0 ? '/' : p.slice(0, idx)
}

/** The one-shot file namespace. Exported for the proof host's parity vector (proofs/wasi/fixtures/vfs-moves.json). */
export class DemandVfs {
  readonly #cas: ContentAddressedStore
  readonly #partition: CasPartition | 'any'
  readonly #treeRoot: string | null
  readonly #pkg: PackageMounts
  readonly #posix: boolean
  readonly #onMissing: (hash: string) => never
  readonly #timeMs: number
  #chronologFs: ChronologFs | null = null

  /** What the run changed, which a mark takes back (`mark`). */
  readonly #journal = new Journal(bytes => { this.#held?.note(bytes) })
  /** Set under `posix-processes-v1`: what the run may hold. */
  #held: HeldMemory | null = null
  readonly mntOverlay = new UndoMap<OverlayNode>(this.#journal)
  readonly mntDeleted = new UndoSet(this.#journal)
  readonly tmpNodes = new UndoMap<OverlayNode>(this.#journal)
  readonly readEntries = new Map<string, string | null>()
  readonly readDirs = new Map<string, string>()
  readonly #committed = new Map<string, VfsEntry | null>()
  #nextIno = 1_000_000
  // A drive rename of a directory, or of a file the drive holds as the phase began, moves it by
  // reference: the commands for what the run did before it (its phase) are sealed, then a `move`
  // is staged, as a resident step does (docs/WASI_PROCESSES.md). Committed lookups and listings
  // translate through the run's moves; what sealed phases put on the drive or took away decides
  // what a later delete stages.
  readonly #moves: DriveMove[] = []
  #phase = 0
  /** Changes the run made to files (`posix-processes-v1`): each takes a nanosecond of its clock. */
  #ticks = 0n
  /** Drive files the run read. */
  readonly #read = new UndoSet(this.#journal)
  /**
   * The times the drive keeps for this run's files beside the operation's own (`utimes`): those a
   * program set, and those of files changed after the run read them. What the run built from the
   * file it read stays older than the change, for `make` in a later run.
   */
  readonly #times = new UndoMap<bigint>(this.#journal)
  /** The current phase's deletes: those of `mntDeleted` the phase made. */
  readonly #phaseDeleted = new UndoSet(this.#journal)
  readonly #sealed: DriveCommand[] = []
  readonly #sealedBlobs: Uint8Array[] = []
  readonly #sealedPresent = new UndoSet(this.#journal)
  readonly #sealedGone = new UndoSet(this.#journal)

  constructor(options: {
    readonly cas: ContentAddressedStore
    readonly partition: CasPartition | 'any'
    readonly treeRoot: string | null
    readonly packages: Readonly<Record<string, string>>
    readonly pathInodes: boolean
    /** The run has the `posix-processes-v1` profile: `/bin` holds its commands, and files have modes. */
    readonly posix?: boolean
    readonly timeMs: number
    readonly onMissing: (hash: string) => never
  }) {
    this.#posix = options.posix === true
    this.#cas = options.cas
    this.#partition = options.partition
    this.#treeRoot = options.treeRoot
    this.#pkg = new PackageMounts(options)
    this.#timeMs = options.timeMs
    this.#onMissing = options.onMissing
    this.tmpNodes.set('/', { kind: 'dir', ino: 2, mode: 0o777, bytes: new Uint8Array(0), updatedAtMs: options.timeMs })
  }

  #prollyGet(vfsPath: string): VfsEntry | null {
    if (this.#treeRoot === null) {
      return vfsPath === '/' ? { kind: 'dir', ino: 1, path: '/', mode: 0o755, version: 1, updatedAtMs: 0 } : null
    }
    const cached = this.#committed.get(vfsPath)
    if (cached !== undefined) return cached
    const entry = getCommittedVfsEntry(this.#cas, this.#treeRoot, vfsPath, this.#partition, this.#onMissing)
    if (this.#committed.size < 4096) this.#committed.set(vfsPath, entry)
    return entry
  }

  /** The committed names of the run's directory `vfsDir`, read where it stood (none when no committed entry is there). */
  #prollyChildren(vfsDir: string): string[] {
    const at = committedPathOf(this.#moves, vfsDir)
    if (at === null) return []
    const names = this.#treeRoot === null ? [] : getCommittedVfsChildren(this.#cas, this.#treeRoot, at, this.#partition, this.#onMissing)
    if (!this.readDirs.has(at)) this.readDirs.set(at, digestStr(canonicalJson(names)))
    return names
  }

  /** The committed entry the run sees at `vfsPath`, looked up and recorded where it stood before the run's moves. */
  #recordMntRead(vfsPath: string): VfsEntry | null {
    const at = committedPathOf(this.#moves, vfsPath)
    if (at === null) return null
    const entry = this.#prollyGet(at)
    if (!this.readEntries.has(at)) {
      this.readEntries.set(at, vfsEntryDigest(entry))
      this.#held?.note(ENTRY_BYTES + 2 * at.length)
    }
    return entry
  }

  /** Whether the drive holds `sub` as the current phase begins: the committed tree, moved, and what sealed phases put there or took away. */
  #atPhaseStart(sub: string): boolean {
    return !this.#sealedGone.has(sub) && (this.#sealedPresent.has(sub) || this.#recordMntRead(sub) !== null)
  }

  openCommitted(rawPath: string): CommittedVfsFile | undefined {
    const path = this.#split(rawPath)
    if (path?.ns !== 'mnt' || this.mntOverlay.has(path.sub) || this.#mntDeletedAnc(path.sub)) return undefined
    const entry = this.#recordMntRead(path.sub)
    return openCommittedVfsFile(this.#cas, entry, this.#partition)
  }

  /** The run's clock in nanoseconds: the operation's time, moved on by each change to a file. */
  nowNs(): bigint {
    return BigInt(this.#timeMs) * 1_000_000n + this.#ticks
  }

  #touched(ns: 'tmp' | 'mnt', sub: string): { readonly mtimeNs?: bigint } {
    if (!this.#posix) return {}
    this.#ticks++
    const mtimeNs = this.nowNs()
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
    if (s === null) return ERRNO_INVAL
    if (this.stat(rawPath) === null) return ERRNO_NOENT
    if ((s.ns !== 'tmp' && s.ns !== 'mnt') || s.sub === '/') return ERRNO_ROFS
    if (mtimeNs === undefined) this.#ticks++
    const time = mtimeNs ?? this.nowNs()
    const node = (s.ns === 'tmp' ? this.tmpNodes : this.mntOverlay).get(s.sub)
    if (node !== undefined) (s.ns === 'tmp' ? this.tmpNodes : this.mntOverlay).set(s.sub, { ...node, mtimeNs: time })
    if (s.ns === 'mnt') this.#times.set(s.sub, time)
    return ERRNO_SUCCESS
  }

  /** Remember the run's changes so far. */
  mark(): Mark {
    const lists: unknown[][] = [this.#moves, this.#sealed, this.#sealedBlobs]
    const lengths = lists.map(list => list.length), phase = this.#phase
    const changes = this.#journal.mark(), chronolog = this.#chronologFs?.mark()
    return {
      undo: () => {
        changes.undo()
        lists.forEach((list, i) => { list.length = lengths[i]! })
        this.#phase = phase
        chronolog?.undo()
      },
      keep: () => {
        changes.keep()
        chronolog?.keep()
      },
    }
  }

  /** Refuse what would take the run past what it may hold, from now on. */
  hold(held: HeldMemory): void { this.#held = held }

  /** Whether `bytes` more fit (always, without `hold`). */
  room(bytes: number): boolean { return this.#held === null || this.#held.take(bytes) }

  /** What the run's files, its changes to the drive and what it looked up there keep. */
  walkHeld(visit: HeldVisitor): void {
    for (const nodes of [this.tmpNodes, this.mntOverlay]) for (const [path, node] of nodes) {
      visit.bytes(NODE_BYTES + 2 * (path.length + (node.target?.length ?? 0)))
      visit.buffer(node.bytes)
    }
    for (const paths of [this.mntDeleted, this.#read, this.#phaseDeleted, this.#sealedPresent, this.#sealedGone, this.#times.keys(), this.readEntries.keys(), this.readDirs.keys()]) {
      for (const path of paths) visit.bytes(ENTRY_BYTES + 2 * path.length)
    }
    for (const blob of this.#sealedBlobs) visit.buffer(blob)
    for (const command of this.#sealed) visit.bytes(ENTRY_BYTES + 2 * JSON.stringify(command).length)
    this.#journal.walk(visit, before => { if (typeof before === 'object') visit.buffer((before as OverlayNode).bytes) })
    this.#chronologFs?.walkHeld(visit)
  }

  setChronologFs(fs: ChronologFs | null): void {
    this.#chronologFs = fs
  }

  get chronologFs(): ChronologFs | null {
    return this.#chronologFs
  }

  flushChronologWrites(blobs: Uint8Array[]): void {
    this.#chronologFs?.flushWrites(blobs)
  }

  #split(rawPath: string): { readonly ns: 'root' | 'mnt' | 'pkg' | 'bin' | 'usr' | 'tmp' | 'dev' | 'chronolog'; readonly sub: string } | null {
    const p = normPath(rawPath)
    if (p === null) return null
    if (p === '/') return { ns: 'root', sub: '/' }
    if (p === '/mnt') return { ns: 'mnt', sub: '/' }
    if (p.startsWith('/mnt/')) return { ns: 'mnt', sub: p.slice(4) }
    if (p === '/pkg') return { ns: 'pkg', sub: '/' }
    if (p.startsWith('/pkg/')) return { ns: 'pkg', sub: p.slice(4) }
    if (this.#posix) {
      if (p === '/usr') return { ns: 'usr', sub: '/' }
      const bin = p.startsWith('/usr/') ? p.slice(4) : p
      if (bin === '/bin') return { ns: 'bin', sub: '/' }
      if (bin.startsWith('/bin/')) return { ns: 'bin', sub: bin.slice(4) }
    }
    if (p === '/dev') return { ns: 'dev', sub: '/' }
    if (p.startsWith('/dev/')) return { ns: 'dev', sub: p.slice(4) }
    if (p === '/tmp') return { ns: 'tmp', sub: '/' }
    if (p.startsWith('/tmp/')) return { ns: 'tmp', sub: p.slice(4) }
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

  stat(rawPath: string): { readonly kind: 'file' | 'dir' | 'symlink' | 'device'; readonly ino: number; readonly size: number; readonly mode: number; readonly updatedAtMs: number; readonly mtimeNs?: bigint; readonly target?: string; readonly readOnly: boolean; readonly reader?: CommittedVfsFile; readonly bytes?: Uint8Array; readonly control?: { readonly kind: 'db_exec' | 'topic_ctl'; readonly topic: string } } | null {
    const s = this.#split(rawPath)
    if (s === null) return null
    if (s.ns === 'chronolog') return this.#chronologFs?.stat(s.sub) ?? null
    if (s.ns === 'root') return { kind: 'dir', ino: 1, size: 0, mode: 0o555, updatedAtMs: 0, readOnly: true }
    if (s.ns === 'dev') {
      if (s.sub === '/') return { kind: 'dir', ino: 20, size: 0, mode: 0o555, updatedAtMs: 0, readOnly: true }
      const name = s.sub.slice(1)
      return !Object.hasOwn(DEVICE_INODES, name) ? null : { kind: 'device', ino: DEVICE_INODES[name]!, size: 0, mode: 0o666, updatedAtMs: 0, readOnly: false }
    }
    if (s.ns === 'tmp') {
      const n = this.tmpNodes.get(s.sub)
      if (n === undefined) return null
      return { kind: n.kind, ino: n.ino, size: n.bytes.byteLength, mode: modeOf(n), updatedAtMs: n.updatedAtMs, ...(n.mtimeNs !== undefined ? { mtimeNs: n.mtimeNs } : {}), ...(n.target !== undefined ? { target: n.target } : {}), readOnly: false }
    }
    if (s.ns === 'usr') return { kind: 'dir', ino: 21, size: 0, mode: 0o555, updatedAtMs: 0, readOnly: true }
    if (s.ns === 'bin') {
      if (s.sub === '/') return { kind: 'dir', ino: 22, size: 0, mode: 0o555, updatedAtMs: 0, readOnly: true }
      const command = this.#pkg.command(s.sub.slice(1))
      return command === null ? null : { kind: 'file', ino: command.ino, reader: command.reader, size: command.reader.byteLength, mode: 0o555, updatedAtMs: 0, readOnly: true }
    }
    if (s.ns === 'pkg') {
      const node = this.#pkg.stat(s.sub)
      if (node === null) return null
      return node.kind === 'dir'
        ? { kind: 'dir', ino: node.ino, size: 0, mode: 0o555, updatedAtMs: 0, readOnly: true }
        : { kind: 'file', ino: node.ino, reader: node.reader, size: node.reader.byteLength, mode: 0o444, updatedAtMs: 0, readOnly: true }
    }
    // /mnt
    const o = this.mntOverlay.get(s.sub)
    if (o !== undefined) return { kind: o.kind, ino: o.ino, size: o.bytes.byteLength, mode: modeOf(o), updatedAtMs: o.updatedAtMs, ...(o.mtimeNs !== undefined ? { mtimeNs: o.mtimeNs } : {}), ...(o.target !== undefined ? { target: o.target } : {}), readOnly: false }
    if (this.#mntDeletedAnc(s.sub)) return null
    const e = this.#recordMntRead(s.sub)
    if (e === null) return null
    const mtimeNs = this.#times.get(s.sub) ?? entryTime(e)
    return { kind: e.kind, ...(mtimeNs !== undefined ? { mtimeNs } : {}), ino: e.ino ?? 10, size: e.size ?? 0, mode: e.mode ?? (e.kind === 'dir' ? 0o755 : 0o644), updatedAtMs: e.updatedAtMs ?? 0, ...(e.target !== undefined ? { target: e.target } : {}), readOnly: false }
  }

  readOverlay(rawPath: string): Uint8Array {
    const path = this.#split(rawPath)
    if (path?.ns === 'chronolog') return this.#chronologFs?.stat(path.sub)?.bytes?.slice() ?? new Uint8Array(0)
    const node = path?.ns === 'tmp' ? this.tmpNodes.get(path.sub)
      : path?.ns === 'mnt' ? this.mntOverlay.get(path.sub) : undefined
    return node?.bytes.slice() ?? new Uint8Array(0)
  }

  readdir(rawPath: string): { readonly name: string; readonly kind: 'file' | 'dir' | 'symlink' | 'device'; readonly ino: number }[] | null {
    const s = this.#split(rawPath)
    if (s === null) return null
    if (s.ns === 'chronolog') return this.#chronologFs?.readdir(s.sub) ?? null
    if (s.ns === 'root') {
      const base: { readonly name: string; readonly kind: 'file' | 'dir' | 'symlink' | 'device'; readonly ino: number }[] = [
        ...(this.#posix ? [{ name: 'bin', kind: 'dir' as const, ino: 22 }] : []),
        { name: 'dev', kind: 'dir', ino: 20 },
        { name: 'mnt', kind: 'dir', ino: 1 },
        { name: 'pkg', kind: 'dir', ino: 3 },
        { name: 'tmp', kind: 'dir', ino: 2 },
        ...(this.#posix ? [{ name: 'usr', kind: 'dir' as const, ino: 21 }] : []),
      ]
      if (this.#chronologFs !== null) {
        return [...base, ...this.#chronologFs.rootEntries()].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
      }
      return base
    }
    if (s.ns === 'dev') {
      return s.sub === '/' ? DEVICE_NAMES.map(name => ({ name, kind: 'device' as const, ino: DEVICE_INODES[name]! })) : null
    }
    if (s.ns === 'tmp') {
      const dir = this.tmpNodes.get(s.sub)
      if (dir === undefined || dir.kind !== 'dir') return null
      const prefix = s.sub === '/' ? '/' : `${s.sub}/`
      const out: { name: string; kind: 'file' | 'dir' | 'symlink'; ino: number }[] = []
      for (const [p, n] of this.tmpNodes.entries()) {
        if (p !== s.sub && p.startsWith(prefix) && !p.slice(prefix.length).includes('/')) {
          out.push({ name: p.slice(prefix.length), kind: n.kind, ino: n.ino })
        }
      }
      return out.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    }
    if (s.ns === 'pkg') return this.#pkg.readdir(s.sub)
    if (s.ns === 'usr') return [{ name: 'bin', kind: 'dir', ino: 22 }]
    if (s.ns === 'bin') return s.sub === '/' ? (this.#pkg.readdir('/') ?? []).map(entry => ({ ...entry, kind: 'file' as const })) : null
    // /mnt
    const st = this.stat(rawPath)
    if (st === null || st.kind !== 'dir') return null
    const byName = new Map<string, { kind: 'file' | 'dir' | 'symlink'; ino: number }>()
    if (!this.#mntDeletedAnc(s.sub)) {
      const names = [...this.#prollyChildren(s.sub)]
      // The names the run's moves put there, after the committed ones
      for (const name of movedInNames(this.#moves, s.sub)) if (!names.includes(name)) names.push(name)
      for (const name of names) {
        const childSub = s.sub === '/' ? `/${name}` : `${s.sub}/${name}`
        if (this.mntDeleted.has(childSub) && !this.mntOverlay.has(childSub)) continue
        // A listing shows each child's kind and inode: both are observations of the child.
        const ce = this.#recordMntRead(childSub)
        if (ce !== null) byName.set(name, { kind: ce.kind, ino: ce.ino ?? 10 })
      }
    }
    const prefix = s.sub === '/' ? '/' : `${s.sub}/`
    for (const [p, o] of this.mntOverlay.entries()) {
      if (p !== s.sub && p.startsWith(prefix) && !p.slice(prefix.length).includes('/')) {
        byName.set(p.slice(prefix.length), { kind: o.kind, ino: o.ino })
      }
    }
    return [...byName.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([name, info]) => ({ name, ...info }))
  }

  // File descriptors own their backing buffers. Opening a second descriptor snapshots
  // via readOverlay(), so the overlay can take the view without another full-file copy.
  writeFile(rawPath: string, bytes: Uint8Array, setMode?: number): number {
    const mode = setMode ?? 0o644
    const s = this.#split(rawPath)
    if (s === null) return ERRNO_INVAL
    if (s.ns === 'chronolog') return !this.room(NODE_BYTES + bytes.byteLength) ? ERRNO_NOSPC : this.#chronologFs?.writeFile(s.sub, bytes, mode) ?? ERRNO_ROFS
    if (s.ns !== 'tmp' && s.ns !== 'mnt') return ERRNO_ROFS
    const parent = parentOf(s.sub)
    const parentFull = `/${s.ns}${parent === '/' ? '' : parent}`
    const pst = this.stat(parentFull)
    if (pst === null) return ERRNO_NOENT
    if (pst.kind !== 'dir') return ERRNO_NOTDIR
    const cur = this.stat(rawPath)
    if (cur !== null && cur.kind === 'dir') return ERRNO_ISDIR
    if (!this.room(cur === null ? NODE_BYTES + 2 * s.sub.length : 0)) return ERRNO_NOSPC
    const map = s.ns === 'tmp' ? this.tmpNodes : this.mntOverlay
    const unset = this.#posix && (cur === null ? setMode === undefined : map.get(s.sub)?.unset === true)
    map.set(s.sub, { kind: 'file', ino: cur?.ino ?? this.#nextIno++, mode: unset ? mode : cur?.mode ?? mode, ...(unset ? { unset } : {}), bytes, updatedAtMs: this.#timeMs, ...this.#touched(s.ns, s.sub), ...(s.ns === 'mnt' ? { phase: this.#phase } : {}) })
    if (s.ns === 'mnt') {
      this.mntDeleted.delete(s.sub)
      this.#phaseDeleted.delete(s.sub)
    }
    return ERRNO_SUCCESS
  }

  mkdir(rawPath: string, mode = 0o755): number {
    const s = this.#split(rawPath)
    if (s === null) return ERRNO_INVAL
    if (s.ns === 'chronolog') return this.#chronologFs?.mkdir(s.sub) ?? ERRNO_ROFS
    if (s.ns !== 'tmp' && s.ns !== 'mnt') return ERRNO_ROFS
    if (s.sub === '/') return ERRNO_EXIST
    if (this.stat(rawPath) !== null) return ERRNO_EXIST
    const parent = parentOf(s.sub)
    const pst = this.stat(`/${s.ns}${parent === '/' ? '' : parent}`)
    if (pst === null) return ERRNO_NOENT
    if (pst.kind !== 'dir') return ERRNO_NOTDIR
    if (!this.room(NODE_BYTES + 2 * s.sub.length)) return ERRNO_NOSPC
    const map = s.ns === 'tmp' ? this.tmpNodes : this.mntOverlay
    map.set(s.sub, { kind: 'dir', ino: this.#nextIno++, mode, bytes: new Uint8Array(0), updatedAtMs: this.#timeMs, ...this.#touched(s.ns, s.sub), ...(s.ns === 'mnt' ? { phase: this.#phase } : {}) })
    if (s.ns === 'mnt') {
      this.mntDeleted.delete(s.sub)
      this.#phaseDeleted.delete(s.sub)
    }
    return ERRNO_SUCCESS
  }

  unlink(rawPath: string, requireDir: boolean): number {
    const s = this.#split(rawPath)
    if (s === null) return ERRNO_INVAL
    if (s.ns === 'chronolog') return requireDir ? (this.#chronologFs?.rmdir(s.sub) ?? ERRNO_ROFS) : (this.#chronologFs?.unlink(s.sub) ?? ERRNO_ROFS)
    if (s.ns !== 'tmp' && s.ns !== 'mnt') return ERRNO_ROFS
    if (s.sub === '/') return ERRNO_ACCES
    const cur = this.stat(rawPath)
    if (cur === null) return ERRNO_NOENT
    if (requireDir && cur.kind !== 'dir') return ERRNO_NOTDIR
    if (!requireDir && cur.kind === 'dir') return ERRNO_ISDIR
    if (requireDir) {
      const children = this.readdir(rawPath)
      if (children !== null && children.length > 0) return ERRNO_NOTEMPTY
    }
    if (s.ns === 'tmp') {
      this.tmpNodes.delete(s.sub)
    } else {
      this.mntOverlay.delete(s.sub)
      this.mntDeleted.add(s.sub)
      this.#phaseDeleted.add(s.sub)
      this.#times.delete(s.sub)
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
    const from = this.#split(fromRaw)
    const to = this.#split(toRaw)
    if (from === null || to === null) return ERRNO_INVAL
    if (from.ns === 'chronolog' && to.ns === 'chronolog') return this.#chronologFs?.rename(from.sub, to.sub) ?? ERRNO_ROFS
    const writable = (ns: string) => ns === 'tmp' || ns === 'mnt'
    if (from.ns !== to.ns) return writable(from.ns) && writable(to.ns) ? ERRNO_XDEV : ERRNO_ROFS
    if (!writable(from.ns)) return ERRNO_ROFS
    if (from.sub === '/' || to.sub === '/') return ERRNO_ACCES
    const st = this.stat(fromRaw)
    if (st === null) return ERRNO_NOENT
    if (from.sub === to.sub) return ERRNO_SUCCESS
    const dst = this.stat(toRaw)
    if (st.kind === 'dir') {
      if (from.ns === 'mnt' && this.#treeRoot === null) return ERRNO_NOSYS
      if (dst !== null && dst.kind !== 'dir') return ERRNO_NOTDIR
      if (to.sub.startsWith(from.sub + '/')) return ERRNO_INVAL
      if (dst !== null && (this.readdir(toRaw)?.length ?? 0) > 0) return ERRNO_NOTEMPTY
    } else if (st.kind !== 'file') {
      return ERRNO_NOSYS
    } else if (dst?.kind === 'dir') {
      return ERRNO_ISDIR
    }
    if (dst === null) {
      const parent = parentOf(to.sub)
      const pst = this.stat(`/${to.ns}${parent === '/' ? '' : parent}`)
      if (pst === null) return ERRNO_NOENT
      if (pst.kind !== 'dir') return ERRNO_NOTDIR
    }
    if (st.kind === 'dir' && from.ns === 'tmp') {
      moveKeys(this.tmpNodes, from.sub, to.sub)
      return ERRNO_SUCCESS
    }
    const node = from.ns === 'mnt' ? this.mntOverlay.get(from.sub) : undefined
    const phaseOwns = node?.phase === this.#phase || this.#phaseDeleted.has(from.sub)
    if (from.ns === 'mnt' && (st.kind === 'dir' || (this.#treeRoot !== null && !phaseOwns && this.#atPhaseStart(from.sub)))) {
      this.#seal()
      this.#sealed.push({ command: 'move', arguments: { from: from.sub, to: to.sub, ...(dst !== null ? { overwrite: true } : {}) } })
      this.#moves.push({ from: from.sub, to: to.sub })
      for (const keys of [this.mntOverlay, this.mntDeleted, this.#sealedPresent, this.#sealedGone, this.#times] as (Map<string, unknown> | Set<string>)[]) moveKeys(keys, from.sub, to.sub)
      if (this.#posix) this.#times.set(to.sub, st.mtimeNs ?? BigInt(st.updatedAtMs) * 1_000_000n)
      return ERRNO_SUCCESS
    }
    if (!this.room(st.size)) return ERRNO_NOSPC
    const committed = this.openCommitted(fromRaw)
    const bytes = committed === undefined ? this.readOverlay(fromRaw) : readCommittedVfsFile(committed)
    const rc = this.writeFile(toRaw, bytes, st.mode)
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
   * Set the permission bits of a file or directory (`posix-processes-v1`). A file the run did not
   * write is written again with its bytes and the new mode. A directory the drive held before the
   * run keeps its mode: another one is ENOSYS.
   */
  chmod(rawPath: string, mode: number): number {
    const s = this.#split(rawPath)
    if (s === null) return ERRNO_INVAL
    const st = this.stat(rawPath)
    if (st === null) return ERRNO_NOENT
    if (s.ns !== 'tmp' && s.ns !== 'mnt') return ERRNO_ROFS
    const map = s.ns === 'tmp' ? this.tmpNodes : this.mntOverlay
    let node = map.get(s.sub)
    if (node === undefined) {
      if (st.mode === mode) return ERRNO_SUCCESS
      if (st.kind !== 'file') return ERRNO_NOSYS
      if (!this.room(st.size)) return ERRNO_NOSPC
      const committed = this.openCommitted(rawPath)
      const rc = this.writeFile(rawPath, committed === undefined ? this.readOverlay(rawPath) : readCommittedVfsFile(committed))
      if (rc !== ERRNO_SUCCESS) return rc
      this.setTime(rawPath, st.mtimeNs ?? BigInt(st.updatedAtMs) * 1_000_000n)
      node = map.get(s.sub)!
    }
    const { unset: _, ...rest } = node
    map.set(s.sub, { ...rest, mode, ...(s.ns === 'mnt' ? { phase: this.#phase } : {}) })
    return ERRNO_SUCCESS
  }

  /** The commands for what the run did on the drive in its current phase; `blobs` receives the files recorded by reference. */
  #phaseCommands(blobs: Uint8Array[]): DriveCommand[] {
    const cmds: DriveCommand[] = []
    for (const p of [...this.#phaseDeleted].sort((a, b) => b.length - a.length || (a < b ? -1 : 1))) {
      if (this.mntOverlay.has(p)) continue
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
    const files = entries.filter(([, n]) => n.kind === 'file').sort(byPath).map(([p, e]) => [p, e.bytes, modeOf(e)] as const)
    const { trees, writes } = stageDriveFiles(files, undefined, blobs)
    // A writeTree makes the directories above its files: a mkdir of one of them, of its mode, is not staged.
    const made = driveTreeDirs(trees)
    const kept = cmds.filter(c => c.command !== 'mkdir' || c.arguments.mode !== 0o755 || !made.has(c.arguments.path as string))
    return [...kept, ...driveTreeCommands(trees, blobs), ...writes]
  }

  /** Stage the phase's commands, and begin the next phase on the drive they leave. */
  #seal(): void {
    this.#sealed.push(...this.#phaseCommands(this.#sealedBlobs))
    for (const p of this.#phaseDeleted) {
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

  /** The drive commands this run stages, sealed phases first; `blobs` receives the files recorded by reference. */
  stagedVfsCommands(blobs: Uint8Array[]): readonly DriveCommand[] {
    blobs.push(...this.#sealedBlobs)
    const commands = [...this.#sealed, ...this.#phaseCommands(blobs)]
    const times = Object.fromEntries([...this.#times].sort(([a], [b]) => (a < b ? -1 : 1)).map(([path, time]) => [path, String(time)]))
    if (this.#times.size > 0) commands.push({ command: 'utimes', arguments: { times } })
    return commands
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

/**
 * Whether a run's output is what this runtime records for it: within the output limits, and every
 * file write inline under `WASI_PROC_V3_INLINE_WRITE_BYTES` (a `posix/v1` proof records writes
 * inline, so only such a proven output equals the executed one).
 */
export function isInlineWasiProcV3Output(output: JsonValue): boolean {
  if (!fitsWasiProcV3Output(output)) return false
  if (isRecord(output) && (output.stdoutRef !== undefined || output.stderrRef !== undefined)) return false
  if (!isRecord(output) || !Array.isArray(output.commands)) return true
  let inline = 0
  for (const c of output.commands) {
    if (!isRecord(c) || c.command !== 'writeFile' || !isRecord(c.arguments)) continue
    if (typeof c.arguments.base64 !== 'string') return false
    inline += base64ToBytes(c.arguments.base64).byteLength
    if (inline > WASI_PROC_V3_INLINE_WRITE_BYTES) return false
  }
  return true
}

// --- Read-set validation for trusting replicas (zero Wasm execution!) ----------------------------

export type ProcTopicQueryFn = (topic: string, query: JsonValue) => Promise<{ readonly value?: JsonValue; readonly error?: string }>

export async function validateWasiProcV3Reads(
  cas: ContentAddressedStore,
  partition: CasPartition | 'any',
  context: JsonValue,
  reads: JsonValue,
  queryTopic?: ProcTopicQueryFn,
): Promise<boolean> {
  if (!isRecord(reads)) return false
  const r = reads as unknown as Partial<WasiProcV3Reads>
  if (!isRecord(r.entries) || !isRecord(r.dirs) || !Array.isArray(r.log)) return false

  if (r.users !== undefined) {
    if (!isRecord(r.users)) return false
    const lookup = wasiProcUsers(context)
    for (const [key, expected] of Object.entries(r.users)) {
      const answer = lookup(key)
      if (answer === undefined || userLookupDigest(answer) !== expected) return false
    }
  }

  const treeRoot = wasiDriveRoot(context)

  const need = Object.entries(r.entries)
  const dirs = Object.entries(r.dirs)
  if ((need.length > 0 || dirs.length > 0) && treeRoot !== null) {
    // Ensure required CAS nodes are loaded into sync cache if store supports ensureLoaded
    const checkSync = (): boolean => {
      const onMissing = (h: string): never => { throw new MissingDependencyError(h, 'cas') }
      for (const [vfsPath, expected] of need) {
        const entry = getCommittedVfsEntry(cas, treeRoot, vfsPath, partition, onMissing)
        if (vfsEntryDigest(entry) !== expected) return false
      }
      for (const [vfsDir, expected] of dirs) {
        const names = getCommittedVfsChildren(cas, treeRoot, vfsDir, partition, onMissing)
        if (digestStr(canonicalJson(names)) !== expected) return false
      }
      return true
    }
    const hydrated = new Set<string>()
    for (let attempt = 0; attempt < 256; attempt++) {
      try {
        if (!checkSync()) return false
        break
      } catch (err) {
        if (err instanceof MissingDependencyError) {
          // Checking reads against another drive reads its entries along those paths, nothing
          // else: a fold fetches the node alone, never what it links (another drive's closure)
          if (!await loadWasiFault(cas, err, partition, hydrated)) throw err instanceof MissingContentNodesError ? err : new MissingContentNodesError(err.hash)
          continue
        }
        throw err
      }
    }
  } else if (treeRoot === null) {
    for (const [vfsPath, expected] of need) {
      const fallback = vfsPath === '/' ? vfsEntryDigest({ kind: 'dir', ino: 1, path: '/', mode: 0o755, version: 1, updatedAtMs: 0 }) : null
      if (fallback !== expected) return false
    }
    for (const [, expected] of dirs) {
      if (digestStr(canonicalJson([])) !== expected) return false
    }
  }

  for (const item of r.log) {
    if (!isRecord(item) || typeof item.topic !== 'string' || typeof item.answer !== 'string') return false
    if (queryTopic === undefined) return false
    const ans = await queryTopic(item.topic, (item.query ?? null) as JsonValue)
    if (digestStr(canonicalJson(ans, JSON_VALUE_LIMITS)) !== item.answer) return false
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
 * request, never on how the replica came to know it. Null for a read set of another shape.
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
  const describe = (): Record<string, DeriveReadEntry | null> => {
    const out: Record<string, DeriveReadEntry | null> = {}
    const onMissing = (h: string): never => { throw new MissingDependencyError(h, 'cas') }
    for (const vfsPath of paths) {
      out[vfsPath] = treeRoot === null
        ? (vfsPath === '/' ? { kind: 'dir', contentRef: null, size: 0 } : null)
        : deriveReadEntry(getCommittedVfsEntry(cas, treeRoot, vfsPath, partition, onMissing))
    }
    return out
  }
  const hydrated = new Set<string>()
  for (let attempt = 0; ; attempt++) {
    try {
      return { entries: describe(), pure: r.pure }
    } catch (err) {
      if (attempt < 256 && err instanceof MissingDependencyError && await loadWasiFault(cas, err, partition, hydrated)) continue
      throw err
    }
  }
}

// --- Core execution engine -----------------------------------------------------------------------

class WasiExitSignal extends Error {
  readonly code: number
  constructor(code: number) {
    super(`WASI_EXIT:${code}`)
    this.code = code
  }
}

class WasiGuestTrap extends Error {}

/** A child could not be loaded: nothing of it ran (`posix-processes-v1`). Whoever starts it gets `ENOEXEC`. */
class UnloadableChildError extends Error {
  constructor(cause: unknown) { super('WASI_CHILD_UNLOADABLE', { cause }) }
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
 * The part of the run's fuel one process may use: down to `floor` remaining in the run's meter.
 * `own` when the program's `tool.limits.maxFuel` set it; otherwise it is the rest of its parent's.
 */
interface FuelBudget {
  readonly floor: number
  readonly own: boolean
  /**
   * What the processes that share it have in common: whether the one it was set for has ended. A child
   * it left stops alone when the budget is out, as there is nobody above it to stop.
   */
  readonly shared: { ended: boolean }
}

const RUN_BUDGET: FuelBudget = { floor: 0, own: false, shared: { ended: false } }

interface OpenFd extends OpenBytes {
  readonly kind: 'stdin' | 'stdout' | 'stderr' | 'preopen' | 'file' | 'dir' | 'device'
  /** Where it is: a rename of it, or of a directory above it, moves it (`path_rename`). */
  path: string
  readonly writable: boolean
  append: boolean
  offset: number
  reader?: BlobDagReader | MerklePageFile
  packageDir?: NonNullable<ReturnType<DemandVfs['readdir']>>
  /** `/dev/chronolog`: the request written so far (its answer is `data`). */
  request?: Uint8Array
  /** Plan 9 control file (`/db/.../exec`, `/sys/topics/.../ctl`): buffered until close/exit. */
  control?: boolean
  controlFlushed?: boolean
}

/** Observes a run without changing it (process proofs record their witness this way). */
export interface WasiProcV3Observer {
  /** The read set the attempt observed, for every outcome (a rejection reports none of its own). */
  readonly reads?: (reads: WasiProcV3Reads) => void
  /** A program resolved for the run or a child (`resolveProgram(ref, bin)`). */
  readonly program?: (program: {
    readonly ref: string; readonly bin: string; readonly wasmHash: string; readonly bytes: Uint8Array; readonly toolEnv: Readonly<Record<string, string>>
    readonly limits?: ChronologProgramLimits
  }) => void
}

function observeReads(observer: WasiProcV3Observer | undefined, vfs: DemandVfs, shared: SharedProcState): void {
  if (observer?.reads === undefined) return
  const snap = vfs.snapshotReads()
  const pure = Object.keys(snap.entries).length === 0 && Object.keys(snap.dirs).length === 0 && shared.logReads.length === 0 && !shared.contentReads && shared.userReads.size === 0
  observer.reads({ entries: snap.entries, dirs: snap.dirs, log: shared.logReads, pure,
    ...(shared.userReads.size === 0 ? {} : { users: Object.fromEntries(shared.userReads) }) })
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
  readonly jetRegistry?: JetRegistry
  readonly auditMode?: boolean
  readonly drvHash?: string
  /** Optional RAM memoization scope (`'public'` or a private key-group id) isolating pure derivation hits per group. */
  readonly memoScope?: string
  readonly observer?: WasiProcV3Observer
  /**
   * The pinned process-proof verifier for `chronolog_proc.zk_verify` (otherwise a call faults), or
   * a loader of it. Compiled on the first call only: a run that never calls `zk_verify` neither
   * loads nor compiles it. The first call stops the attempt, and the run starts again from the
   * beginning with it loaded, so the result is the one a run with it loaded up front gives.
   */
  readonly zkVerifier?: WasiProcessVerifierSource | (() => Promise<WasiProcessVerifierSource>)
  /** Side module builds kept beyond one run, for a continuation's `dlopen` (`ProgramBuilds`). */
  readonly builds?: ProgramBuilds
  /**
   * One-shot builds kept beyond one run (`WasiProgramBuilds`): a program this device lowered and
   * metered before is taken instead of doing it again. Without it, builds last only in memory.
   */
  readonly programBuilds?: WasiProgramBuilds
  /**
   * How a quantum of a resident program resumes from its checkpoint's memory (`lazy`, the default,
   * or `eager`): the host's choice, with the same outputs, reads and fuel (docs/LAZY_MEMORY.md).
   */
  readonly memory?: 'lazy' | 'eager'
  /** Fetch content nodes this device lacks, for a lazy resume's pages (`fetchClaimNodes`). */
  readonly fetchNodes?: (hashes: readonly string[]) => Promise<unknown>
}

/** Remember what a child may change: the drive and `/tmp`, writes staged for topics, its open files, and the output held. */
function markRun(shared: SharedProcState, files: Iterable<OpenFd>): Mark {
  const vfs = shared.vfs.mark(), outputs = shared.outputs.length
  const staged = Object.entries(shared.stagedWrites).map(([topic, commands]) => [topic, commands.length] as const), sizes = shared.stagedSizes.length
  const open = [...new Set(files)].map(entry => {
    entry.marks ??= new BytesMarks(bytes => { shared.held?.note(bytes) })
    entry.marks.mark(entry.data)
    return [entry, { ...entry }] as const
  })
  shared.openMarks.push(open.map(([entry]) => entry))
  return {
    undo() {
      vfs.undo()
      shared.openMarks.pop()
      shared.outputs.length = outputs
      shared.stagedSizes.length = sizes
      const lengths = new Map(staged)
      for (const topic of Object.keys(shared.stagedWrites)) {
        const length = lengths.get(topic)
        if (length === undefined) delete shared.stagedWrites[topic]
        else shared.stagedWrites[topic]!.length = length
      }
      for (const [entry, saved] of open) {
        entry.marks!.undo()
        for (const key of ['reader', 'packageDir', 'request', 'control', 'controlFlushed'] as const) delete entry[key]
        Object.assign(entry, saved)
      }
    },
    keep() {
      vfs.keep()
      shared.openMarks.pop()
      for (const [entry] of open) entry.marks!.keep()
    },
  }
}

/** Stage a write to a topic for the run's outcome. False when the run holds no more (`posix-processes-v1`). */
function stage(shared: SharedProcState, topic: string, command: string, args: JsonValue): boolean {
  if (shared.held !== undefined) {
    assertRecordable([command, args])
    const size = jsonBytes(args) + 2 * (command.length + topic.length)
    if (!shared.held.take(size)) return false
    shared.stagedSizes.push(size)
  }
  ;(shared.stagedWrites[topic] ??= []).push({ command, arguments: args })
  return true
}

/** What the run holds besides its processes' memories: writes staged, files, pipes, output, and what marks need to undo a child. */
function walkRun(shared: SharedProcState, visit: HeldVisitor): void {
  shared.vfs.walkHeld(visit)
  for (const output of shared.outputs) output.walk(visit)
  for (const size of shared.stagedSizes) visit.bytes(size)
  const seen = new Set<OpenFd>()
  const file = (entry: OpenFd): void => {
    if (seen.has(entry)) return
    seen.add(entry)
    if (entry.kind === 'file') visit.buffer(entry.data)
    else if (entry.kind === 'device') visit.bytes(entry.data.byteLength + (entry.request?.byteLength ?? 0))
    entry.marks?.walk(visit)
  }
  for (const files of shared.openMarks) for (const entry of files) file(entry)
  shared.chain.at(-1)?.walkHeld(visit, file)
}

/**
 * Collect what a child writes to the run's output, to pass on only when it ends: one that waits is
 * undone (`ChildWaitsError`) and writes it again. Past the capture ceiling only the length counts.
 */
function heldOutput(shared: SharedProcState, output: ProcOutput): { readonly output: ProcOutput; readonly pass: () => void } {
  const held = new CapturedOutput(MAX_STDIO_BYTES)
  shared.outputs.push(held)
  return {
    output: held,
    pass() {
      shared.outputs.length = shared.outputs.lastIndexOf(held)
      for (const stream of ['stdout', 'stderr'] as const) {
        // Counted whatever the limit: the child's own copy of it is let go
        shared.held?.note(output.grows(stream, held.bytes(stream).byteLength))
        output.write(stream, held.bytes(stream), held.length(stream))
      }
    },
  }
}

type ProcOutput = Pick<CapturedOutput, 'write' | 'grows'>

interface ResolvedProgram {
  readonly mod: CompiledV3Module
  readonly defaults: Readonly<Record<string, string>>
  /** The memory maximum `mod` (and each library it loads) declares. */
  readonly memory: number
  /** The package's `tool.limits.maxFuel`. */
  readonly maxFuel?: number
}

/**
 * The budget of a program a process with budget `parent` starts now: its own `maxFuel` when that
 * is less than what the process has left, else the rest of the process's.
 */
function childBudget(shared: SharedProcState, parent: FuelBudget, maxFuel: number | undefined): FuelBudget {
  return maxFuel !== undefined && maxFuel < shared.fuel.remaining - parent.floor
    ? { floor: shared.fuel.remaining - maxFuel, own: true, shared: { ended: false } }
    : { floor: parent.floor, own: false, shared: parent.shared }
}

interface SharedProcState {
  /** What the run may hold, under `posix-processes-v1`. */
  held?: HeldMemory
  /** The output captured so far, innermost last. */
  readonly outputs: CapturedOutput[]
  readonly compiling: RunPrograms
  /** The open files each mark remembers. */
  readonly openMarks: OpenFd[][]
  readonly instantiate: WasiProcV3Instantiate | undefined
  readonly resolveProgram: (ref: string, bin?: string) => ResolvedProgram
  readonly vfs: DemandVfs
  readonly fuel: FuelMeter
  readonly writesAllowed: ReadonlySet<string>
  readonly stagedWrites: Record<string, { command: string; arguments: JsonValue }[]>
  /** What each write staged takes, in the order they were staged (`posix-processes-v1`). */
  readonly stagedSizes: number[]
  readonly lookupUser: ReturnType<typeof wasiProcUsers>
  readonly userReads: Map<string, string>
  readonly logReads: { readonly topic: string; readonly query: JsonValue; readonly answer: string }[]
  readonly logReadSeen: Set<string>
  /** Under `posix-processes-v1`: the queries this run asked, and the work they repeat (`countQuery`). */
  readonly asked?: { readonly keys: Set<string>; repeated: number }
  /** The run asked a private domain's `$content` bridge (`askSharedTopic`): its output is not pure. */
  contentReads: boolean
  readonly queryCache: Map<string, { readonly value?: JsonValue; readonly error?: string }>
  readonly admittedCas: Set<string>
  readonly cas: ContentAddressedStore
  readonly partition: CasPartition
  readonly descriptor: WasiProcV3Descriptor
  readonly packages: Readonly<Record<string, string>>
  readonly timeMs: number
  readonly intentId: string
  spawnCount: number
  readonly onMissing: (hash: string) => never
  /** The pinned process-proof verifier behind `chronolog_proc.zk_verify`, when loaded. */
  readonly zkVerifier: WasiProcessReceiptVerifier | undefined
  /** Whether the run may load it on its first call (`ZkVerifierPendingError`). */
  readonly zkLoadable: boolean
  /** One-shot builds kept beyond the run, when the caller keeps them. */
  readonly builds: RunBuilds | undefined
  /** The processes running now, outermost first (`posix-processes-v1`). */
  readonly chain: WasiExt<OpenFd>[]
}

/** The first `zk_verify` of a run that may load the verifier: load it and run the attempt again. */
class ZkVerifierPendingError extends Error {
  constructor() { super('ZK_VERIFIER_PENDING') }
}

/**
 * What a forked process starts from: its parent's memory and globals at the call, with the frames
 * between `_start` and the call saved in that memory by the program's Asyncify build
 * (docs/WASI_PROCESSES.md, "Fork").
 */
interface ForkImage {
  /** The memory's size, and where its pages that are not zero are (`writtenPages`). */
  readonly size: number
  readonly pages: readonly number[]
  /** The parent's memory, or for a copy that may run after the parent went on those pages alone, in a row. */
  readonly memory: Uint8Array
  readonly packed: boolean
  readonly globals: ReadonlyMap<string, number | bigint>
  readonly control: number
  readonly pidOut: number
  readonly nextFd: number
  readonly lastOut: Uint8Array
  readonly mappings: ReturnType<WasiExt<OpenFd>['copyMappings']>
}

/** The Asyncify functions a program that forks exports. */
interface ForkExports {
  readonly asyncify_start_unwind: (control: number) => void
  readonly asyncify_stop_unwind: () => void
  readonly asyncify_start_rewind: (control: number) => void
  readonly asyncify_stop_rewind: () => void
}
const FORK_EXPORTS = ['asyncify_start_unwind', 'asyncify_stop_unwind', 'asyncify_start_rewind', 'asyncify_stop_rewind'] as const
const isForkBuild = (exports: Readonly<Record<string, unknown>>): boolean => FORK_EXPORTS.every(name => typeof exports[name] === 'function')

/**
 * `next(at, end)`: the first 64-byte block at or after `at` of an imported memory with a byte that is
 * not zero, or `end`. JavaScript takes several times as long to find that out.
 * (module (import "m" "memory" (memory 0))
 *   (func (export "next") (param $at i32) (param $end i32) (result i32)
 *     (loop $l (result i32)
 *       (if (i32.ge_u (local.get $at) (local.get $end)) (then (return (local.get $end))))
 *       (if (i64.ne (the i64.or of the eight i64.load at $at) (i64.const 0)) (then (return (local.get $at))))
 *       (local.set $at (i32.add (local.get $at) (i32.const 64)))
 *       (br $l))))
 */
const SCAN_WASM = 'AGFzbQEAAAABBwFgAn9/AX8CDQEBbQZtZW1vcnkCAAADAgEABwgBBG5leHQAAApUAVIAA38gACABTwRAIAEPCyAAKQMAIAApAwiEIAApAxAgACkDGISEIAApAyAgACkDKIQgACkDMCAAKQM4hISEQgBSBEAgAA8LIABBwABqIQAMAAsL'
let scanModule: WebAssembly.Module | undefined
const COPY_PAGE = 4096

/** The offsets of the 4 KiB pages of `memory` that hold anything but zeros. */
function writtenPages(memory: WebAssembly.Memory, end: number): number[] {
  scanModule ??= compileWasmSync(base64ToBytes(SCAN_WASM), 'wasi-proc-v3.scan')
  const next = instantiateWasm(scanModule, { m: { memory } }).exports.next as (at: number, end: number) => number
  const pages: number[] = []
  for (let at = next(0, end) >>> 0; at < end; at = next(at, end) >>> 0) {
    at -= at % COPY_PAGE
    pages.push(at)
    at += COPY_PAGE
    if (at >= end) break
  }
  return pages
}

/**
 * Give `to`, the memory of an instance of `mod` that has not run, the bytes of a process it is a copy
 * of. Pages that are zero in both are left alone: most of a process's memory is stack it never
 * reached, and writing there would make the host find room for all of it at each fork.
 */
function copyForked(mod: CompiledV3Module, from: ForkImage, to: WebAssembly.Memory): void {
  const target = new Uint8Array(to.buffer)
  mod.imagePages ??= writtenPages(to, target.byteLength)
  const written = new Set(from.pages)
  for (const at of mod.imagePages) if (!written.has(at)) target.fill(0, at, at + COPY_PAGE)
  from.pages.forEach((at, i) => { target.set(from.memory.subarray(from.packed ? i * COPY_PAGE : at, (from.packed ? i * COPY_PAGE : at) + COPY_PAGE), at) })
}

/** The mutable globals a program exports, the metering's own aside: with its memory, a static program's whole state. */
function* programGlobals(exports: Readonly<Record<string, unknown>>): Generator<[string, WebAssembly.Global]> {
  for (const [name, value] of Object.entries(exports)) {
    if (!(value instanceof WebAssembly.Global) || METERING_GLOBALS.has(name)) continue
    const now = value.value as number | bigint
    try { value.value = now } catch { continue } // immutable: the same in every instance
    yield [name, value]
  }
}
const METERING_GLOBALS: ReadonlySet<string> = new Set([WASM_FUEL_GLOBAL_EXPORT, WASM_DEPTH_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT])

function deterministicRandomBytes(intentId: string, counter: number, len: number): Uint8Array {
  const out = new Uint8Array(len)
  let off = 0
  let block = counter
  while (off < len) {
    const digest = sha256Sync(utf8(`${intentId}\0${block++}`))
    const take = Math.min(digest.byteLength, len - off)
    out.set(digest.subarray(0, take), off)
    off += take
  }
  return out
}

/**
 * How much work a run under `posix-processes-v1` may repeat, as a multiple of its fuel limit. Every
 * host stops a run once for each query it has not asked before and does all of it again, so the run
 * counts that work itself (`countQuery`) and is refused past the bound (`wasi:too_many_queries`). The
 * query it is refused at is part of the run's result: these numbers may not change under one profile.
 * Other stops depend on what a host holds: past the same bound that host gives up and records nothing.
 */
export const WASI_PROC_V3_REPEATED_WORK = 4
/** What starting a run again costs beside its fuel, and what answering one earlier query again does, in fuel units. */
const RESTART_FUEL = 5_000_000
const REPEATED_QUERY_FUEL = 100_000
/** Added to the bound, so a run with little fuel may still ask as many queries as others do. */
const REPEATED_WORK_BASE = 16_000_000_000

const repeatedWorkLimit = (maxFuel: number): number => maxFuel * WASI_PROC_V3_REPEATED_WORK + REPEATED_WORK_BASE

/** A run asked new queries so late or so often that answering them repeats too much work. */
class TooManyQueriesError extends Error {
  constructor() {
    super('WASI_PROC_V3_TOO_MANY_QUERIES')
    this.name = 'TooManyQueriesError'
  }
}

/**
 * Count the work the query `key` repeats, the first time this run asks it. The count depends on the
 * order of the run's distinct queries and the fuel used before each, never on what the host had at hand.
 */
function countQuery(shared: SharedProcState, key: string): void {
  const asked = shared.asked
  if (asked === undefined || asked.keys.has(key)) return
  asked.repeated += shared.fuel.used + RESTART_FUEL + asked.keys.size * REPEATED_QUERY_FUEL
  asked.keys.add(key)
  if (asked.repeated > repeatedWorkLimit(shared.fuel.limit)) throw new TooManyQueriesError()
}

/** The answer to a request that is not UTF-8, not JSON, or no value a log can record. */
const INVALID_REQUEST = { error: 'chronolog:invalid_request' } as const

/** Refuse text with half a surrogate pair, which a JSON escape can name and no record can hold. */
function assertRecordable(value: unknown): void {
  JSON.stringify(value, (key, part: unknown) => {
    if (/\p{Surrogate}/u.test(key) || (typeof part === 'string' && /\p{Surrogate}/u.test(part))) throw new CanonicalError('INVALID_UTF8', 'Text contains an unpaired UTF-16 surrogate')
    return part
  })
}

/** What a run wrote, as text: undefined when it is not UTF-8. Without `posix-processes-v1` that ends the run. */
function recordedText(shared: SharedProcState, bytes: Uint8Array): string | undefined {
  try { return decodeUtf8(bytes) } catch (error) {
    if (shared.held !== undefined && error instanceof CanonicalError) return undefined
    throw error
  }
}

function askSharedTopic(shared: SharedProcState, topic: string, query: JsonValue): { readonly value?: JsonValue; readonly error?: string } {
  if (!shared.descriptor.queriesLog) return { error: 'PROC_LOG_QUERY_DISABLED' }
  if (shared.stagedWrites[topic] !== undefined) return { error: 'vm:read_after_write' }
  let key: string
  try {
    if (shared.held !== undefined) assertRecordable([topic, query])
    key = canonicalJson([topic, query])
  } catch (error) {
    // Too large or too deep to record, or half a surrogate pair
    if (shared.held === undefined) throw error
    return INVALID_REQUEST
  }
  countQuery(shared, key)
  const ans = shared.queryCache.get(key)
  if (ans === undefined) throw new PendingProcQueryError(topic, query)
  // A private domain's `$content` bridge (sealed `/src` bytes, convergent seals) answers by content
  // reference, outside the log's read set. Its answer depends on this replica's keys, so the run is
  // never pure (never memoized). On a public domain `$content` is an ordinary topic read.
  if (topic === '$content' && shared.partition !== 'public') shared.contentReads = true
  else if (!shared.logReadSeen.has(key)) {
    shared.logReadSeen.add(key)
    shared.logReads.push({ topic, query, answer: digestStr(canonicalJson(ans, JSON_VALUE_LIMITS)) })
  }
  if (ans.value !== undefined) {
    for (const h of contentResourceHashes([ans.value])) shared.admittedCas.add(h)
  }
  return ans
}

function runSingleWasmInstance(
  shared: SharedProcState,
  program: ResolvedProgram,
  invocation: {
    readonly args: readonly string[]
    readonly env: Readonly<Record<string, string>>
    readonly cwd: string
    readonly stdin: Uint8Array
    readonly inherited?: ExtDescriptors<OpenFd>
    readonly output?: ProcOutput
  },
  depth: number,
  budget: FuelBudget,
  forked?: ForkImage,
): { readonly exitCode: number; readonly signal?: number; readonly stdout: Uint8Array; readonly stderr: Uint8Array; readonly overflow: boolean } {
  const { mod } = program
  let rngCounter = 0
  let lastOut: Uint8Array = forked?.lastOut ?? new Uint8Array(0)

  // A process whose output nobody above collects has it captured for its own result
  const captured = new CapturedOutput(MAX_STDIO_BYTES)
  const output: ProcOutput = invocation.output ?? captured
  if (invocation.output === undefined) shared.outputs.push(captured)
  const fds = invocation.inherited?.files ?? new Map<number, OpenFd>([
    [0, { kind: 'stdin', path: '/dev/stdin', writable: false, append: false, offset: 0, data: invocation.stdin }],
    [1, { kind: 'stdout', path: '/dev/stdout', writable: true, append: true, offset: 0, data: new Uint8Array(0) }],
    [2, { kind: 'stderr', path: '/dev/stderr', writable: true, append: true, offset: 0, data: new Uint8Array(0) }],
    [3, { kind: 'preopen', path: '/', writable: true, append: false, offset: 0, data: new Uint8Array(0) }],
  ])
  const table = invocation.inherited ?? new ExtDescriptors(fds)
  let nextFd = forked?.nextFd ?? 4

  const runtime: { memory?: WebAssembly.Memory; fuelGlobal?: WebAssembly.Global; depthGlobal?: WebAssembly.Global } = {}

  // The guest's counter holds what is left of this process's budget. A process that uses its own
  // budget is charged exactly that budget and stops; one that uses the run's fuel ends the run.
  const exhausted = (): Error => budget.floor > 0 ? new ProgramFuelLimitError() : new FuelExhaustedError()
  const syncFuelFromWasm = (): void => {
    const rem = Number(runtime.fuelGlobal!.value as bigint)
    const cap = shared.fuel.remaining - budget.floor
    if (rem >= cap) return
    if (rem < 0 && budget.floor > 0) {
      shared.fuel.chargeResource('wasmOps', cap)
      throw exhausted()
    }
    shared.fuel.chargeResource('wasmOps', cap - rem)
  }
  const syncFuelToWasm = (): void => {
    runtime.fuelGlobal!.value = BigInt(Math.max(0, shared.fuel.remaining - budget.floor))
  }
  const chargeUnits = (units: number): void => {
    const left = shared.fuel.remaining - budget.floor
    if (budget.floor > 0 && units > left) {
      if (left > 0) shared.fuel.charge(left)
      throw exhausted()
    }
    shared.fuel.charge(units)
  }
  /** Work the host does for a process, reported with the programs' own (`usage.wasmOps`). The guest's counter is synced around it. */
  const chargeOps = (ops: number): void => {
    const left = shared.fuel.remaining - budget.floor
    shared.fuel.chargeResource('wasmOps', budget.floor > 0 ? Math.min(left, ops) : ops)
    if (ops > left) throw exhausted()
  }
  const chargeHost = (bytes = 0): void => {
    syncFuelFromWasm()
    chargeUnits(HOST_CALL_FUEL + (bytes > 0 ? hostBytesFuel(bytes) : 0))
    syncFuelToWasm()
  }

  const dv = () => new DataView(runtime.memory!.buffer)
  const u8 = () => new Uint8Array(runtime.memory!.buffer)
  const readMem = (ptr: number, len: number): Uint8Array => u8().subarray(ptr >>> 0, (ptr >>> 0) + (len >>> 0))
  const readStr = (ptr: number, len: number): string => decodeUtf8(readMem(ptr, len))
  /** A request that must be an object. Without the profile whatever the JSON holds is taken. */
  const requested = (ptr: number, len: number): Record<string, unknown> => {
    const value = JSON.parse(readStr(ptr, len)) as unknown
    if (posixProcesses && !isRecord(value)) throw new CanonicalError('SCHEMA_INVALID', 'The request is not an object')
    return value as Record<string, unknown>
  }
  const writeOut = (bytes: Uint8Array, outPtr: number, outCap: number): number => {
    lastOut = bytes
    const copyLen = Math.min(bytes.byteLength, outCap >>> 0)
    if (copyLen > 0) u8().set(bytes.subarray(0, copyLen), outPtr >>> 0)
    return bytes.byteLength
  }

  const resolveRel = (dirFd: number, relPtr: number, relLen: number): string | null => {
    const base = fds.get(dirFd)
    if (base === undefined || (base.kind !== 'preopen' && base.kind !== 'dir')) return null
    let rel: string
    try { rel = readStr(relPtr, relLen) } catch (error) {
      // No file has a name that is not UTF-8
      if (posixProcesses && error instanceof CanonicalError) return null
      throw error
    }
    const combined = rel.startsWith('/') ? rel : (base.path === '/' ? `/${rel}` : `${base.path}/${rel}`)
    return normPath(combined)
  }

  const writeFilestat = (bufPtr: number, st: NonNullable<ReturnType<DemandVfs['stat']>>) => {
    writeWasiFilestat(u8(), dv(), bufPtr, st)
  }

  const askTopic = (topic: string, query: JsonValue): { readonly value?: JsonValue; readonly error?: string } => {
    return askSharedTopic(shared, topic, query)
  }
  /** `stage` as a `chronolog_proc` write answers it. */
  const staged = (topic: string, command: string, args: JsonValue): number => {
    const held = given(() => stage(shared, topic, command, args))
    return held === undefined ? -2 : held ? 0 : -4
  }
  // A `/dev/chronolog` request makes the call its import makes, at the same charge.
  // One-shot runs omit `handleHttp` / `handleLink` (no `await_http` or file linking).
  const deviceAnswer = (req: ChronologDeviceRequest): ChronologDeviceAnswer => {
    chargeHost(req.bytes)
    return dispatchChronologDevice(req, {
      askTopic,
      canWrite: topic => shared.writesAllowed.has(topic),
      stageWrite: (topic, command, args) => {
        const staged = given(() => stage(shared, topic, command, args))
        return staged === undefined ? INVALID_REQUEST.error : staged ? null : 'chronolog:no_space'
      },
    }) as ChronologDeviceAnswer
  }

  const envList = Object.entries({ PWD: invocation.cwd, ...invocation.env })
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
  const argBytes = invocation.args.map(a => utf8(a))
  const envBytes = envList.map(e => utf8(e))

  // A program file run by its path (`./hello` on the drive): whoever may read the file may run it,
  // with no execute bit (a WASI program cannot set one). The bytes are the file's now: on the
  // drive the read set binds them by content, so a replay runs the same program. Reading them
  // costs what reading the file costs.
  const fileProgram = (path: string): ResolvedProgram | number => {
    const st = shared.vfs.stat(path)
    if (st === null) return ERRNO_NOENT
    if (st.kind !== 'file') return ERRNO_ACCES
    const committed = st.reader ?? shared.vfs.openCommitted(path)
    const bytes = committed !== undefined ? readCommittedVfsFile(committed) : shared.vfs.readOverlay(path)
    chargeHost(bytes.byteLength)
    if (!isWasmMagic(bytes)) return ERRNO_NOEXEC
    // A file has no manifest: it runs with the descriptor's cap and its parent's budget.
    return {
      mod: compileV3Module(computeBlobDagHash(bytes), bytes, shared.descriptor.maxMemoryBytes, shared.descriptor.exceptions === WASI_PROC_V3_EXCEPTIONS_V1, shared.builds,
        posixProcesses && committed === undefined),
      defaults: {},
      memory: shared.descriptor.maxMemoryBytes,
    }
  }

  const posixProcesses = shared.descriptor.processes === WASI_PROC_V3_PROCESSES_V1
  /** Load a program, before anything of it runs. Without the profile one that cannot be loaded ends the run. */
  const loading = <T>(load: () => T): T => {
    try { return load() } catch (error) {
      throw posixProcesses && (isMalformedModule(error) || isModuleRefusal(error) || error instanceof DynamicLinkError) ? new UnloadableChildError(error) : error
    }
  }
  /** A child that cannot be loaded is `refusal` to the process that starts it. What a child that runs throws is never that. */
  const orRefusal = <T, R>(refusal: R, start: () => T): T | R => {
    try { return start() } catch (error) {
      if (error instanceof UnloadableChildError) return refusal
      throw error
    }
  }
  /**
   * What a host call makes of the guest's bytes: undefined when they are not UTF-8 or not JSON, or hold
   * a value that has no text or that no log can record. Under the profile that is an answer to the
   * program; without it the run ends.
   */
  const given = <T>(read: () => T): T | undefined => {
    if (!posixProcesses) return read()
    try { return read() } catch (error) {
      if (error instanceof CanonicalError || error instanceof SyntaxError || error instanceof TypeError) return undefined
      throw error
    }
  }
  const mayStart = (): boolean => posixProcesses ? depth < MAX_POSIX_SPAWN_DEPTH : depth < MAX_SPAWN_DEPTH && shared.spawnCount < MAX_SPAWN_COUNT
  const started = (): void => {
    shared.spawnCount++
    if (!posixProcesses) return
    syncFuelFromWasm()
    chargeOps(WASI_PROC_V3_PROCESS_START_FUEL)
    syncFuelToWasm()
  }
  const ext = new WasiExt(table, {
    memory: u8, charge: chargeHost,
    ...(posixProcesses ? { spawnLimits: POSIX_SPAWN_LIMITS, waits: { chain: shared.chain, mark: (files: Iterable<OpenFd>) => markRun(shared, files), limits: POSIX_LIVE_LIMITS, held: shared.held! },
    callDepth: () => runtime.depthGlobal!.value as number } : {}),
    write(file, offset, bytes) {
      if (Math.max(fdSize(file), offset + bytes.length) > shared.descriptor.maxMemoryBytes) return ERRNO_FBIG
      if (!shared.vfs.room(writeAllocates(file, offset + bytes.length))) return ERRNO_NOSPC
      if (file.reader) chargeHost(fdSize(file))
      writeFd(file, offset, bytes)
      return shared.vfs.writeFile(file.path, file.data)
    },
    spawn(path, args, inherited, options) {
      if (!mayStart()) return 6
      const name = packageCommand(posixProcesses ? path.replace(/^(?:\/usr)?\/bin\//u, '/pkg/') : path)
      if (name !== null && !Object.hasOwn(shared.packages, name)) return ERRNO_NOENT
      const child = orRefusal(ERRNO_NOEXEC, () => loading(() => name !== null ? shared.resolveProgram(shared.packages[name]!, name) : fileProgram(path)))
      if (typeof child === 'number') return child
      started()
      syncFuelFromWasm()
      // The parent's counter holds what is left also when the child's ending ends the run (a trap
      // the parent's catch classifies, a proof reading the root's counter): it used that fuel too.
      const held = posixProcesses ? heldOutput(shared, output) : undefined
      try {
        const result = orRefusal(ERRNO_NOEXEC, () => runSingleWasmInstance(shared, child, {
          args, env: { ...child.defaults, ...(options.env ?? invocation.env) }, cwd: options.cwd ?? invocation.cwd,
          stdin: new Uint8Array(0), inherited, output: held?.output ?? output,
        }, depth + 1, childBudget(shared, budget, child.maxFuel)))
        held?.pass()
        return result
      } catch (error) {
        // Stopped with the budget it shares: what it wrote stays written
        if (error instanceof ProgramFuelLimitError) held?.pass()
        throw error
      } finally { syncFuelToWasm() }
    },
  })

  const fdStat = (fd: number, outPtr: number, extended = false) => {
    chargeHost()
    if (table.handles.has(fd)) return ext.filestat(fd, outPtr, extended)
    const entry = fds.get(fd)
    if (entry === undefined) return ERRNO_BADF
    if (entry.kind === 'file') {
      const st = shared.vfs.stat(entry.path)
      if (extended) writePosixMode(dv(), outPtr, st ?? { kind: 'file', readOnly: !entry.writable })
      writeFilestat(outPtr, st ?? { kind: 'file', ino: 10, size: fdSize(entry), mode: 0o644, updatedAtMs: shared.timeMs, readOnly: !entry.writable })
      dv().setBigUint64((outPtr >>> 0) + 32, BigInt(fdSize(entry)), true)
      return ERRNO_SUCCESS
    }
    const st = shared.vfs.stat(entry.path)
    if (st === null) return ERRNO_NOENT
    if (extended) writePosixMode(dv(), outPtr, st)
    writeFilestat(outPtr, st)
    return ERRNO_SUCCESS
  }
  const chmod = (path: string, mode: number): number => {
    const st = shared.vfs.stat(path)
    if (st !== null && st.kind === 'file' && st.mode !== mode) chargeHost(st.size)
    return shared.vfs.chmod(path, mode)
  }
  const pathStat = (dirFd: number, _flags: number, pathPtr: number, pathLen: number, outPtr: number, extended = false) => {
    chargeHost(pathLen >>> 0)
    const full = resolveRel(dirFd, pathPtr, pathLen)
    if (full === null) return ERRNO_INVAL
    const st = shared.vfs.stat(full)
    if (st === null) return ERRNO_NOENT
    if (extended) writePosixMode(dv(), outPtr, st)
    writeFilestat(outPtr, st)
    return ERRNO_SUCCESS
  }
  /** Preview 1 `fstflags`: the modification time asked for, or now. There is no access time to set (it reads as the modification time). */
  const setTime = (path: string, mtim: bigint, flags: number): number =>
    (flags & 3) === 3 || (flags & 12) === 12 ? ERRNO_INVAL : (flags & 12) === 0 ? ERRNO_SUCCESS : shared.vfs.setTime(path, flags & 4 ? mtim : undefined)
  // With modes and times, no file is newer than the clock says
  const realtime = (): bigint => posixProcesses ? shared.vfs.nowNs() : BigInt(shared.timeMs) * 1_000_000n
  const posixStat = {
    ...posixStatImports(u8, fdStat, pathStat),
    path_chmod: (dirFd: number, pathPtr: number, pathLen: number, mode: number) => {
      chargeHost(pathLen >>> 0)
      if (!posixProcesses) return ERRNO_NOSYS
      if ((mode >>> 0) > 0o777) return ERRNO_INVAL
      const full = resolveRel(dirFd, pathPtr, pathLen)
      return full === null ? ERRNO_INVAL : chmod(full, mode)
    },
    fd_chmod: (fd: number, mode: number) => {
      chargeHost()
      if (!posixProcesses) return ERRNO_NOSYS
      if ((mode >>> 0) > 0o777) return ERRNO_INVAL
      const entry = fds.get(fd)
      return entry === undefined ? ERRNO_BADF : chmod(entry.path, mode)
    },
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
      // cposix/v1: CLOCK_REALTIME (0) = logical fact time; CLOCK_MONOTONIC (1) = deterministic fuel ticks
      const ns = id === 0 ? realtime() : BigInt(shared.fuel.used) * 1_000n
      dv().setBigUint64(outPtr >>> 0, ns, true)
      return ERRNO_SUCCESS
    },
    random_get: (bufPtr: number, bufLen: number) => {
      const n = bufLen >>> 0
      chargeHost(n)
      // A forked process draws its own bytes: with its parent's it would pick the names its parent picks.
      const bytes = deterministicRandomBytes(forked === undefined ? shared.intentId : `${shared.intentId}\0fork\0${table.pid}`, rngCounter++, n)
      u8().set(bytes, bufPtr >>> 0)
      return ERRNO_SUCCESS
    },
    fd_prestat_get: (fd: number, outPtr: number) => {
      chargeHost()
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'preopen') return ERRNO_BADF
      const view = dv()
      view.setUint8(outPtr >>> 0, 0) // PREOPENTYPE_DIR
      view.setUint32((outPtr >>> 0) + 4, utf8(entry.path).byteLength, true)
      return ERRNO_SUCCESS
    },
    fd_prestat_dir_name: (fd: number, pathPtr: number, pathLen: number) => {
      chargeHost()
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'preopen') return ERRNO_BADF
      const b = utf8(entry.path)
      u8().set(b.subarray(0, pathLen >>> 0), pathPtr >>> 0)
      return ERRNO_SUCCESS
    },
    fd_fdstat_get: (fd: number, outPtr: number) => {
      chargeHost()
      if (table.handles.has(fd)) return ext.fdstat(fd, outPtr)
      const entry = fds.get(fd)
      if (entry === undefined) return ERRNO_BADF
      const view = dv()
      const p = outPtr >>> 0
      const ft = entry.kind === 'device' || entry.kind === 'stdin' || entry.kind === 'stdout' || entry.kind === 'stderr'
        ? FILETYPE_CHARACTER_DEVICE
        : entry.kind === 'preopen' || entry.kind === 'dir' ? FILETYPE_DIRECTORY : FILETYPE_REGULAR_FILE
      view.setUint8(p, ft)
      view.setUint16(p + 2, entry.append ? 1 : 0, true)
      const rights = 0x1fff_ffffn
      view.setBigUint64(p + 8, rights, true)
      view.setBigUint64(p + 16, rights, true)
      return ERRNO_SUCCESS
    },
    fd_fdstat_set_flags: (fd: number, flags: number) => {
      chargeHost()
      if (posixProcesses && table.handles.has(fd)) return ext.setFlags(fd, flags)
      const entry = fds.get(fd)
      if (entry === undefined) return ERRNO_BADF
      if (entry.kind === 'file') entry.append = (flags & 1) !== 0
      return ERRNO_SUCCESS
    },
    fd_allocate: (fd: number, offset: bigint, length: bigint) => {
      chargeHost()
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file') return ERRNO_BADF
      if (!entry.writable) return ERRNO_ACCES
      if (offset < 0n || length <= 0n) return ERRNO_INVAL
      const end = offset + length
      if (end <= BigInt(fdSize(entry))) return ERRNO_SUCCESS
      if (end > BigInt(shared.descriptor.maxMemoryBytes)) return ERRNO_FBIG
      if (!shared.vfs.room(Number(end))) return ERRNO_NOSPC
      resizeFd(entry, Number(end))
      return shared.vfs.writeFile(entry.path, entry.data)
    },
    fd_filestat_get: fdStat,
    fd_filestat_set_size: (fd: number, size: bigint) => {
      chargeHost()
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file') return ERRNO_BADF
      if (!entry.writable) return ERRNO_ACCES
      if (size < 0n || size > BigInt(Number.MAX_SAFE_INTEGER)) return ERRNO_INVAL
      if (posixProcesses) {
        if (size > BigInt(shared.descriptor.maxMemoryBytes)) return ERRNO_FBIG
        if (!shared.vfs.room(Number(size))) return ERRNO_NOSPC
      }
      resizeFd(entry, Number(size))
      return shared.vfs.writeFile(entry.path, entry.data)
    },
    fd_read: (fd: number, iovsPtr: number, iovsLen: number, nreadPtr: number) => {
      if (table.handles.has(fd)) return ext.transfer(fd, iovsPtr, iovsLen, nreadPtr, false)
      const entry = fds.get(fd)
      if (entry === undefined || (entry.kind !== 'stdin' && entry.kind !== 'file' && entry.kind !== 'device')) return ERRNO_BADF
      const view = dv()
      const mem = u8()
      let total = 0
      for (let i = 0; i < (iovsLen >>> 0); i++) {
        const base = view.getUint32((iovsPtr >>> 0) + i * 8, true)
        const len = view.getUint32((iovsPtr >>> 0) + i * 8 + 4, true)
        if (entry.path === CHRONOLOG_DEVICE && entry.kind === 'device') {
          if (base + len > mem.byteLength) return ERRNO_INVAL
          total += chronologDeviceRead(entry, mem.subarray(base, base + len))
          continue
        }
        const avail = entry.kind === 'device' && entry.path !== '/dev/null' ? len : Math.max(0, fdSize(entry) - entry.offset)
        const take = Math.min(len, avail)
        if (take > 0) {
          if (base + take > mem.byteLength) return ERRNO_INVAL
          if (entry.kind === 'device') mem.fill(0, base, base + take)
          else if (entry.reader !== undefined) entry.reader.readInto(entry.offset, mem.subarray(base, base + take))
          else mem.set(entry.data.subarray(entry.offset, entry.offset + take), base)
          entry.offset += take
          total += take
        }
      }
      chargeHost(total)
      view.setUint32(nreadPtr >>> 0, total, true)
      return ERRNO_SUCCESS
    },
    fd_pread: (fd: number, iovsPtr: number, iovsLen: number, offset: bigint, nreadPtr: number) => {
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file') return ERRNO_BADF
      if (offset < 0n || offset > BigInt(Number.MAX_SAFE_INTEGER)) return ERRNO_INVAL
      const saved = entry.offset
      entry.offset = Number(offset)
      const rc = (wasi.fd_read as (a: number, b: number, c: number, d: number) => number)(fd, iovsPtr, iovsLen, nreadPtr)
      entry.offset = saved
      return rc
    },
    fd_write: (fd: number, iovsPtr: number, iovsLen: number, nwrittenPtr: number) => {
      if (table.handles.has(fd)) return ext.transfer(fd, iovsPtr, iovsLen, nwrittenPtr, true)
      const entry = fds.get(fd)
      if (entry === undefined || !entry.writable) return ERRNO_BADF
      const view = dv()
      const mem = u8()
      if (entry.kind === 'file') {
        // A drive or scratch file is held whole: none may grow past the run's memory ceiling.
        let want = 0
        for (let i = 0; i < (iovsLen >>> 0); i++) want += view.getUint32((iovsPtr >>> 0) + i * 8 + 4, true)
        if ((entry.append ? fdSize(entry) : entry.offset) + want > shared.descriptor.maxMemoryBytes) {
          chargeHost()
          return ERRNO_FBIG
        }
        if (!shared.vfs.room(writeAllocates(entry, (entry.append ? fdSize(entry) : entry.offset) + want))) {
          chargeHost()
          return ERRNO_NOSPC
        }
      }
      let total = 0
      for (let i = 0; i < (iovsLen >>> 0); i++) {
        const base = view.getUint32((iovsPtr >>> 0) + i * 8, true)
        const len = view.getUint32((iovsPtr >>> 0) + i * 8 + 4, true)
        if (base + len > mem.byteLength) return ERRNO_INVAL
        if (len === 0) continue
        if (entry.kind === 'device' && entry.path === '/dev/full') {
          chargeHost()
          return ERRNO_NOSPC
        }
        const chunk = mem.subarray(base, base + len)
        if (entry.kind === 'stdout' || entry.kind === 'stderr') {
          if (!shared.vfs.room(output.grows(entry.kind, len))) {
            chargeHost()
            return ERRNO_NOSPC
          }
          output.write(entry.kind, chunk)
        } else if (entry.kind === 'device' && entry.path === CHRONOLOG_DEVICE) {
          chronologDeviceWrite(entry, chunk, deviceAnswer)
        } else if (entry.kind === 'file') {
          const pos = entry.append ? fdSize(entry) : entry.offset
          const end = pos + chunk.byteLength
          writeFd(entry, pos, chunk)
          entry.offset = end
        }
        total += len
      }
      chargeHost(total)
      if (entry.kind === 'file' && total > 0 && !entry.control) {
        const rc = shared.vfs.writeFile(entry.path, entry.data)
        if (rc !== ERRNO_SUCCESS) return rc
      }
      view.setUint32(nwrittenPtr >>> 0, total, true)
      return ERRNO_SUCCESS
    },
    fd_pwrite: (fd: number, iovsPtr: number, iovsLen: number, offset: bigint, nwrittenPtr: number) => {
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file' || !entry.writable) return ERRNO_BADF
      if (offset < 0n || offset > BigInt(Number.MAX_SAFE_INTEGER)) return ERRNO_INVAL
      const saved = entry.offset
      entry.offset = Number(offset)
      const rc = (wasi.fd_write as (a: number, b: number, c: number, d: number) => number)(fd, iovsPtr, iovsLen, nwrittenPtr)
      entry.offset = saved
      return rc
    },
    fd_seek: (fd: number, delta: bigint, whence: number, outPtr: number) => {
      chargeHost()
      const entry = fds.get(fd)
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
      if (entry === undefined || entry.kind !== 'file') return ERRNO_BADF
      dv().setBigUint64(outPtr >>> 0, BigInt(entry.offset), true)
      return ERRNO_SUCCESS
    },
    fd_readdir: (fd: number, bufPtr: number, bufLen: number, cookie: bigint, outUsedPtr: number) => {
      const entry = fds.get(fd)
      if (entry === undefined || (entry.kind !== 'dir' && entry.kind !== 'preopen')) return ERRNO_BADF
      if (cookie < 0n) return ERRNO_INVAL
      const items = entry.packageDir ?? shared.vfs.readdir(entry.path)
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
        const type = it.kind === 'device' ? FILETYPE_CHARACTER_DEVICE : it.kind === 'dir' ? FILETYPE_DIRECTORY
          : it.kind === 'symlink' ? FILETYPE_SYMBOLIC_LINK : FILETYPE_REGULAR_FILE
        header.setUint32(base + 20, type, true) // d_type followed by three padding bytes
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
      const flushRc = given(() => flushChronologControlFd(fds.get(fd), (p, d) => shared.vfs.writeFile(p, d))) ?? ERRNO_INVAL
      const closeRc = table.close(fd)
      return flushRc !== ERRNO_SUCCESS ? flushRc : closeRc
    },
    fd_sync: () => ERRNO_SUCCESS,
    fd_datasync: () => ERRNO_SUCCESS,
    fd_advise: () => ERRNO_SUCCESS,
    path_open: (dirFd: number, _dirFlags: number, pathPtr: number, pathLen: number, oflags: number, rightsBase: bigint, _rightsInh: bigint, fdflags: number, outFdPtr: number) => {
      chargeHost(pathLen >>> 0)
      const full = resolveRel(dirFd, pathPtr, pathLen)
      if (full === null) return ERRNO_INVAL
      const fd = table.openSlot(nextFd)
      if (fd < 0) return 33
      const creat = (oflags & 1) !== 0
      const wantDir = (oflags & 2) !== 0
      const excl = (oflags & 4) !== 0
      const trunc = (oflags & 8) !== 0
      const append = (fdflags & 1) !== 0
      const cfs = shared.vfs.chronologFs
      if (cfs !== null && ChronologFs.split(full) !== null) {
        const opened = openChronologVirtualPath(cfs, full, oflags)
        if (!opened.ok) return opened.errno
        if (!shared.vfs.room(opened.data.byteLength)) return ERRNO_NOMEM
        nextFd = fd + 1
        fds.set(fd, {
          kind: opened.kind, path: full, writable: opened.writable, append, offset: 0, data: posixProcesses ? opened.data.slice() : opened.data,
          ...(opened.reader === undefined ? {} : { reader: opened.reader }),
          ...(opened.control ? { control: true } : {}),
        })
        dv().setUint32(outFdPtr >>> 0, fd, true)
        return ERRNO_SUCCESS
      }
      let st = shared.vfs.stat(full)
      if (st !== null && creat && excl) return ERRNO_EXIST
      if (st === null) {
        if (!creat) return ERRNO_NOENT
        const rc = shared.vfs.writeFile(full, new Uint8Array(0))
        if (rc !== ERRNO_SUCCESS) return rc
        st = shared.vfs.stat(full)
      }
      if (st === null) return ERRNO_NOENT
      if (wantDir && st.kind !== 'dir') return ERRNO_NOTDIR
      if (st.kind === 'dir') {
        nextFd = fd + 1
        fds.set(fd, { kind: 'dir', path: full, writable: !st.readOnly, append: false, offset: 0, data: new Uint8Array(0) })
        dv().setUint32(outFdPtr >>> 0, fd, true)
        return ERRNO_SUCCESS
      }
      if (st.kind === 'device') {
        const target = STDIO_DEVICE_FDS.get(full)
        const device: OpenFd | undefined = target === undefined
          ? { kind: 'device', path: full, writable: true, append: false, offset: 0, data: new Uint8Array(0) }
          : fds.get(target)
        if (device === undefined) return ERRNO_BADF
        nextFd = fd + 1
        fds.set(fd, device)
        dv().setUint32(outFdPtr >>> 0, fd, true)
        return ERRNO_SUCCESS
      }
      if (trunc && st.readOnly) return ERRNO_ROFS
      if (!trunc && (rightsBase & 2n) !== 0n) shared.vfs.noteRead(full)
      const reader = trunc ? undefined : st.reader ?? shared.vfs.openCommitted(full)
      if (!trunc && reader === undefined && !shared.vfs.room(st.size)) return ERRNO_NOMEM
      const data = trunc || reader !== undefined ? new Uint8Array(0) : shared.vfs.readOverlay(full)
      if (trunc) {
        const rc = shared.vfs.writeFile(full, data)
        if (rc !== ERRNO_SUCCESS) return rc
      }
      nextFd = fd + 1
      fds.set(fd, { kind: 'file', path: full, writable: !st.readOnly, append, offset: 0, data, ...(reader === undefined ? {} : { reader }) })
      dv().setUint32(outFdPtr >>> 0, fd, true)
      return ERRNO_SUCCESS
    },
    path_filestat_get: pathStat,
    path_create_directory: (dirFd: number, pathPtr: number, pathLen: number) => {
      chargeHost(pathLen >>> 0)
      const full = resolveRel(dirFd, pathPtr, pathLen)
      return full === null ? ERRNO_INVAL : shared.vfs.mkdir(full)
    },
    path_remove_directory: (dirFd: number, pathPtr: number, pathLen: number) => {
      chargeHost(pathLen >>> 0)
      const full = resolveRel(dirFd, pathPtr, pathLen)
      return full === null ? ERRNO_INVAL : shared.vfs.unlink(full, true)
    },
    path_unlink_file: (dirFd: number, pathPtr: number, pathLen: number) => {
      chargeHost(pathLen >>> 0)
      const full = resolveRel(dirFd, pathPtr, pathLen)
      return full === null ? ERRNO_INVAL : shared.vfs.unlink(full, false)
    },
    path_rename: (oldFd: number, oldPtr: number, oldLen: number, newFd: number, newPtr: number, newLen: number) => {
      chargeHost((oldLen >>> 0) + (newLen >>> 0))
      const from = resolveRel(oldFd, oldPtr, oldLen)
      const to = resolveRel(newFd, newPtr, newLen)
      if (from === null || to === null) return ERRNO_INVAL
      const rc = shared.vfs.rename(from, to)
      // This invocation's descriptors of what moved go with it
      if (rc === ERRNO_SUCCESS) for (const entry of fds.values()) entry.path = movedPath(entry.path, from, to) ?? entry.path
      return rc
    },
    path_readlink: (dirFd: number, pathPtr: number, pathLen: number, bufPtr: number, bufLen: number, outPtr: number) => {
      chargeHost(pathLen >>> 0)
      const full = resolveRel(dirFd, pathPtr, pathLen)
      if (full === null) return ERRNO_INVAL
      const st = shared.vfs.stat(full)
      if (st === null) return ERRNO_NOENT
      if (st.kind !== 'symlink' || st.target === undefined) return ERRNO_INVAL
      const tb = utf8(st.target)
      const n = Math.min(tb.byteLength, bufLen >>> 0)
      u8().set(tb.subarray(0, n), bufPtr >>> 0)
      dv().setUint32(outPtr >>> 0, n, true)
      return ERRNO_SUCCESS
    },
    path_symlink: () => ERRNO_NOSYS,
    // A file is its path, on the drive as in /tmp: two names for one file would be two files, and a
    // write to one would not show in the other
    path_link: () => posixProcesses ? ERRNO_NOTSUP : ERRNO_NOSYS,
    // Without `posix-processes-v1` these change nothing, and always answered success.
    path_filestat_set_times: (dirFd: number, _lookup: number, pathPtr: number, pathLen: number, _atim: bigint, mtim: bigint, flags: number) => {
      if (!posixProcesses) return ERRNO_SUCCESS
      chargeHost(pathLen >>> 0)
      const full = resolveRel(dirFd, pathPtr, pathLen)
      return full === null ? ERRNO_INVAL : setTime(full, mtim, flags)
    },
    fd_filestat_set_times: (fd: number, _atim: bigint, mtim: bigint, flags: number) => {
      if (!posixProcesses) return ERRNO_SUCCESS
      chargeHost()
      const entry = fds.get(fd)
      return entry === undefined ? ERRNO_BADF : setTime(entry.path, mtim, flags)
    },
    // A run-to-completion process can observe no later event. When nothing is ready the earliest
    // timeout elapses at once; with no timeout the wait could never end (EDEADLK).
    poll_oneoff: (inPtr: number, outPtr: number, count: number, neventsPtr: number) => {
      const ready = (fd: number) => {
        const entry = fds.get(fd)
        if (entry === undefined) return ERRNO_BADF
        return { nbytes: entry.kind === 'stdin' || entry.kind === 'file' ? Math.max(0, fdSize(entry) - entry.offset) : 0 }
      }
      const now = (clock: number) => clock === 0 ? realtime() : BigInt(shared.fuel.used) * 1_000n
      const first = ext.poll(inPtr, outPtr, count, neventsPtr, ready, now)
      if (first.block === undefined) return first.rc
      if (ext.waitForPoll(inPtr, count)) return (wasi.poll_oneoff as (a: number, b: number, c: number, d: number) => number)(inPtr, outPtr, count, neventsPtr)
      if (first.block === null) return ERRNO_DEADLK
      return ext.poll(inPtr, outPtr, count, neventsPtr, ready, now, first.block).rc
    },
    sched_yield: () => ERRNO_SUCCESS,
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
    last_out_len: () => lastOut.byteLength,
    read_last_out: (outPtr: number, outCap: number) => {
      chargeHost(Math.min(lastOut.byteLength, outCap >>> 0))
      const n = Math.min(lastOut.byteLength, outCap >>> 0)
      if (n > 0) u8().set(lastOut.subarray(0, n), outPtr >>> 0)
      return n
    },
    // zk_verify(receipt, receiptLen, journal, journalLen, image) -> 1 valid, 0 invalid, -2 bad
    // arguments, -3 over the fixed verifier budget. `image` is 0 (the pinned reference image) or
    // 32 bytes naming a jet image the caller has already decided to trust. The pinned verifier
    // runs natively for a fixed charge: the verdict depends on the bytes alone.
    zk_verify: (receiptPtr: number, receiptLen: number, journalPtr: number, journalLen: number, imagePtr: number) => {
      const rl = receiptLen >>> 0, jl = journalLen >>> 0, size = u8().byteLength
      if (rl === 0 || rl > 1024 * 1024 || jl > 32768 || (receiptPtr >>> 0) + rl > size || (journalPtr >>> 0) + jl > size ||
        (imagePtr !== 0 && (imagePtr >>> 0) + 32 > size)) return -2
      chargeHost(rl + jl)
      syncFuelFromWasm()
      chargeUnits(ZK_VERIFY_FUEL)
      syncFuelToWasm()
      if (shared.zkVerifier === undefined) {
        if (shared.zkLoadable) throw new ZkVerifierPendingError()
        throw new HostFaultError('chronolog_proc.zk_verify: the pinned process-proof verifier is not loaded')
      }
      const input = {
        receipt: readMem(receiptPtr, rl).slice(), journal: readMem(journalPtr, jl).slice(),
        ...(imagePtr === 0 ? {} : { image: readMem(imagePtr, 32).slice() }),
      }
      try {
        shared.zkVerifier.verify(input, { fuel: new FuelMeter(ZK_VERIFY_BUDGET), maxMemoryBytes: WASI_PROCESS_VERIFIER_MEMORY })
        return 1
      } catch (error) {
        if (error instanceof HostFaultError) throw error
        return error instanceof FuelExhaustedError ? -3 : 0
      }
    },
    sha256: (ptr: number, len: number, outHexPtr: number) => {
      const data = readMem(ptr, len)
      chargeHost(data.byteLength)
      const hex = utf8(bytesToHex(sha256Sync(data)))
      u8().set(hex, outHexPtr >>> 0)
      return 64
    },
    sha1: (ptr: number, len: number, outHexPtr: number) => {
      const data = readMem(ptr, len)
      chargeHost(data.byteLength)
      const hex = utf8(sha1Hex(data))
      u8().set(hex, outHexPtr >>> 0)
      return 40
    },
    deflate_raw: (ptr: number, len: number, outPtr: number, outCap: number) => {
      const data = readMem(ptr, len)
      if (data.byteLength > MAX_COMPRESS_BYTES) return -1
      chargeHost(data.byteLength)
      const compressed = deflateRawDeterministic(data)
      return writeOut(compressed, outPtr, outCap)
    },
    inflate_raw: (ptr: number, len: number, outPtr: number, outCap: number) => {
      const data = readMem(ptr, len)
      if (data.byteLength > MAX_COMPRESS_BYTES) return -1
      chargeHost(data.byteLength)
      try {
        const plain = inflateRawBounded(data, MAX_COMPRESS_BYTES)
        return writeOut(plain, outPtr, outCap)
      } catch {
        return -1
      }
    },
    cas_get: (hashPtr: number, hashLen: number, outPtr: number, outCap: number) => {
      const rawHash = given(() => readStr(hashPtr, hashLen))
      if (rawHash === undefined) return -2
      const hash = tryParseCasRef(rawHash) ?? rawHash
      if (!HEX64_RE.test(hash)) return -2
      if (!shared.admittedCas.has(hash)) return -3
      const readPart: CasPartition | 'any' = shared.partition === 'public' ? 'public' : 'any'
      const node = shared.cas.getSyncView(hash, readPart)
      if (node === null) return shared.onMissing(hash)
      for (const link of node.links) shared.admittedCas.add(link)
      chargeHost(node.bytes.byteLength)
      return writeOut(node.bytes, outPtr, outCap)
    },
    cas_put: (bytesPtr: number, bytesLen: number, linksPtr: number, linksLen: number, outHashPtr: number) => {
      const bytes = readMem(bytesPtr, bytesLen).slice()
      const linksRaw = given(() => linksLen > 0 ? (JSON.parse(readStr(linksPtr, linksLen)) as unknown) : [])
      if (!Array.isArray(linksRaw) || !linksRaw.every((l): l is string => typeof l === 'string' && HEX64_RE.test(l))) return -2
      for (const link of linksRaw) {
        if (!shared.admittedCas.has(link)) return -3
      }
      chargeHost(bytes.byteLength)
      const hash = shared.cas.putSync(bytes, linksRaw, shared.partition)
      shared.admittedCas.add(hash)
      u8().set(utf8(hash), outHashPtr >>> 0)
      return 64
    },
    user_lookup: (namePtr: number, nameLen: number, uid: number, outPtr: number, outCap: number) => {
      const n = nameLen >>> 0
      if (n > 0 && (namePtr >>> 0) + n > u8().byteLength) return -2
      chargeHost(n)
      const name = given(() => n > 0 ? readStr(namePtr, n) : null)
      if (name === undefined) return -2
      const key = userLookupKey(name, uid)
      const result = shared.lookupUser(key) ?? null
      const bytes = utf8(JSON.stringify({ ok: true, value: result }))
      chargeHost(bytes.byteLength)
      if (!shared.userReads.has(key)) shared.userReads.set(key, userLookupDigest(result))
      return writeOut(bytes, outPtr, outCap)
    },
    topic_write: (topicPtr: number, topicLen: number, reqPtr: number, reqLen: number) => {
      if (topicLen <= 0 || reqLen <= 0 || (topicPtr >>> 0) + topicLen > u8().byteLength || (reqPtr >>> 0) + reqLen > u8().byteLength) return -2
      chargeHost(topicLen + reqLen)
      const topic = given(() => readStr(topicPtr, topicLen))
      if (topic === undefined) return -2
      if (!shared.writesAllowed.has(topic)) return -3
      let req: unknown
      try { req = JSON.parse(readStr(reqPtr, reqLen)); canonicalJson(req as JsonValue) } catch { return -2 }
      if (!isRecord(req) || typeof req['command'] !== 'string' || req['command'].length === 0 || !Object.hasOwn(req, 'arguments')) return -2
      return staged(topic, req['command'], req['arguments'] as JsonValue)
    },
    log_query: (topicPtr: number, topicLen: number, qPtr: number, qLen: number, outPtr: number, outCap: number) => {
      const asked = given(() => ({ topic: readStr(topicPtr, topicLen), query: qLen > 0 ? (JSON.parse(readStr(qPtr, qLen)) as JsonValue) : null }))
      chargeHost((topicLen >>> 0) + (qLen >>> 0))
      const ans = asked === undefined ? INVALID_REQUEST : askTopic(asked.topic, asked.query)
      const bytes = utf8(JSON.stringify(ans.error !== undefined ? { ok: false, error: ans.error } : { ok: true, value: ans.value ?? null }))
      return writeOut(bytes, outPtr, outCap)
    },
    sql_query: (topicPtr: number, topicLen: number, reqPtr: number, reqLen: number, outPtr: number, outCap: number) => {
      const topic = given(() => readStr(topicPtr, topicLen) || 'db')
      if (topic === undefined || !SQL_TOPIC_RE.test(topic)) return writeOut(utf8(JSON.stringify({ ok: false, code: 'db:invalid_topic' })), outPtr, outCap)
      const query = given(() => sqlTopicQuery(requested(reqPtr, reqLen) as { sql?: string; params?: JsonValue[] }))
      chargeHost((topicLen >>> 0) + (reqLen >>> 0))
      const ans = query === undefined ? INVALID_REQUEST : askTopic(topic, query)
      const bytes = utf8(JSON.stringify(ans.error !== undefined ? { ok: false, error: ans.error } : { ok: true, value: ans.value ?? null }))
      return writeOut(bytes, outPtr, outCap)
    },
    sql_exec: (topicPtr: number, topicLen: number, reqPtr: number, reqLen: number) => {
      const topic = given(() => readStr(topicPtr, topicLen) || 'db')
      if (topic === undefined || !SQL_TOPIC_RE.test(topic)) return -2
      if (!shared.writesAllowed.has(topic)) return -3
      const req = given(() => requested(reqPtr, reqLen) as Record<string, JsonValue>)
      chargeHost((topicLen >>> 0) + (reqLen >>> 0))
      if (req === undefined) return -2
      return staged(topic, 'exec', req)
    },
    source_query: (topicPtr: number, topicLen: number, reqPtr: number, reqLen: number, outPtr: number, outCap: number) => {
      const topic = given(() => readStr(topicPtr, topicLen) || 'source')
      if (topic === undefined || !SOURCE_TOPIC_RE.test(topic)) return writeOut(utf8(JSON.stringify({ ok: false, code: 'source:invalid_topic' })), outPtr, outCap)
      const req = given(() => JSON.parse(readStr(reqPtr, reqLen)) as JsonValue)
      chargeHost((topicLen >>> 0) + (reqLen >>> 0))
      const ans = req === undefined ? INVALID_REQUEST : askTopic(topic, req)
      const bytes = utf8(JSON.stringify(ans.error !== undefined ? { ok: false, error: ans.error } : { ok: true, value: ans.value ?? null }))
      return writeOut(bytes, outPtr, outCap)
    },
    source_push: (topicPtr: number, topicLen: number, reqPtr: number, reqLen: number) => {
      const topic = given(() => readStr(topicPtr, topicLen) || 'source')
      if (topic === undefined || !SOURCE_TOPIC_RE.test(topic)) return -2
      if (!shared.writesAllowed.has(topic)) return -3
      const req = given(() => requested(reqPtr, reqLen) as Record<string, JsonValue>)
      chargeHost((topicLen >>> 0) + (reqLen >>> 0))
      if (req === undefined) return -2
      const action = req.action === 'deleteRef' ? 'deleteRef' : 'push'
      const args: Record<string, JsonValue> = { ...req }
      delete args.action
      return stage(shared, topic, action, args) ? 0 : -4
    },
    spawn: (reqPtr: number, reqLen: number, outPtr: number, outCap: number) => {
      if (!mayStart()) {
        return writeOut(utf8(JSON.stringify({ ok: false, code: 'proc:spawn_limit' })), outPtr, outCap)
      }
      const req = given(() => requested(reqPtr, reqLen) as {
        package?: string
        program?: string
        args?: string[]
        env?: Record<string, string>
        cwd?: string
        stdinBase64?: string
        stdin?: string
      })
      chargeHost(reqLen >>> 0)
      const childInput = req === undefined ? undefined : given(() => {
        if (posixProcesses) assertRecordable(req)
        return {
          args: Array.isArray(req.args) ? req.args.map(String) : [req.package ?? 'child'],
          env: isRecord(req.env) ? Object.fromEntries(Object.entries(req.env).map(([k, v]) => [k, String(v)])) : invocation.env,
          stdin: typeof req.stdinBase64 === 'string' ? base64ToBytes(req.stdinBase64) : typeof req.stdin === 'string' ? utf8(req.stdin) : new Uint8Array(0),
        }
      })
      if (req === undefined || childInput === undefined) return writeOut(utf8(JSON.stringify({ ok: false, code: 'proc:invalid_request' })), outPtr, outCap)
      const targetRef = typeof req.package === 'string'
        ? Object.hasOwn(shared.packages, req.package) ? shared.packages[req.package] : undefined
        : typeof req.program === 'string' && shared.admittedCas.has(tryParseCasRef(req.program) ?? req.program)
          ? req.program
          : undefined
      if (targetRef === undefined) {
        return writeOut(utf8(JSON.stringify({ ok: false, code: 'proc:unknown_package' })), outPtr, outCap)
      }
      if (posixProcesses && ext.refused(2 * (reqLen >>> 0)) !== 0) return writeOut(utf8(JSON.stringify({ ok: false, code: 'proc:spawn_limit' })), outPtr, outCap)
      started()
      const notLoaded = (): number => writeOut(utf8(JSON.stringify({ ok: false, code: 'proc:not_executable' })), outPtr, outCap)
      const childExec = orRefusal(null, () => loading(() => shared.resolveProgram(targetRef, req.package ?? childInput.args[0])))
      if (childExec === null) return notLoaded()
      let childRes: ReturnType<typeof runSingleWasmInstance> | null
      // As for posix_spawn: the parent's counter holds what is left however the child ended.
      try {
        childRes = orRefusal(null, () => runSingleWasmInstance(shared, childExec, {
          args: childInput.args,
          env: { ...childExec.defaults, ...childInput.env },
          cwd: typeof req.cwd === 'string' ? req.cwd : invocation.cwd,
          stdin: childInput.stdin,
        }, depth + 1, childBudget(shared, budget, childExec.maxFuel)))
      } finally { syncFuelToWasm() }
      if (childRes === null) return notLoaded()
      // A child stopped by a signal exits as a shell reports it: 128 plus the signal.
      const payload = utf8(JSON.stringify({
        ok: true,
        exitCode: childRes.signal !== undefined ? 128 + childRes.signal : childRes.exitCode,
        ...(childRes.signal !== undefined ? { signal: childRes.signal } : {}),
        stdoutBase64: bytesToBase64(childRes.stdout),
        stderrBase64: bytesToBase64(childRes.stderr),
      }))
      return writeOut(payload, outPtr, outCap)
    },
  }

  // `fork`: the call unwinds the program's frames into its memory and `_start` returns. The copy
  // then runs to its end from that memory, as a spawned child does, and the call returns in the
  // parent with its PID (`runForks`).
  let fork: { readonly control: number; readonly pidOut: number; readonly rewinding: boolean; readonly errno: number } | undefined
  const forkCall = (control: number, pidOut: number): number => {
    // Its descriptor and its build decide whether it forks; the answer is the same on every host.
    const asyncify = exports as unknown as ForkExports
    if (fork?.rewinding === true) {
      const { errno } = fork
      fork = undefined
      asyncify.asyncify_stop_rewind()
      return errno
    }
    chargeHost()
    if (!posixProcesses || !isForkBuild(exports)) return ERRNO_NOSYS
    const size = u8().byteLength
    if ((control >>> 0) + 8 > size || (pidOut >>> 0) + 4 > size) return ERRNO_INVAL
    if (!mayStart()) return 6
    fork = { control, pidOut, rewinding: false, errno: 0 }
    asyncify.asyncify_start_unwind(control)
    return 0
  }
  const resumeFork = (control: number, pidOut: number, pid: number, errno: number): void => {
    if (errno === 0) dv().setUint32(pidOut >>> 0, pid, true)
    fork = { control, pidOut, rewinding: true, errno }
    ;(exports as unknown as ForkExports).asyncify_start_rewind(control)
  }
  /** Run `_start`, and again after each `fork` it unwound for. */
  const runForks = (start: () => void): void => {
    for (;;) {
      start()
      if (fork === undefined || fork.rewinding) return
      const { control, pidOut } = fork
      ;(exports as unknown as ForkExports).asyncify_stop_unwind()
      // The copy starts from the memory at the call also when it runs only after this process went on
      const live = u8(), nowGlobals = new Map([...programGlobals(exports)].map(([name, global]) => [name, global.value as number | bigint]))
      const at = { nextFd, lastOut, mappings: ext.copyMappings() }
      const size = live.byteLength, pages = writtenPages(runtime.memory!, size)
      let memory = live, packed = false, first = true
      const result = ext.fork(inherited => {
        if (first && ext.childMayWait(inherited)) {
          memory = new Uint8Array(pages.length * COPY_PAGE)
          pages.forEach((at, i) => { memory.set(live.subarray(at, at + COPY_PAGE), i * COPY_PAGE) })
          packed = true
        }
        first = false
        const held = heldOutput(shared, output)
        started()
        syncFuelFromWasm()
        // A copy writes the pages that hold something: an instruction's time a byte, 64 to look at one
        chargeOps(pages.length * COPY_PAGE + size / 64)
        try {
          const ended = runSingleWasmInstance(shared, program, { ...invocation, inherited, output: held.output }, depth + 1, { floor: budget.floor, own: false, shared: budget.shared }, {
            size, pages, memory, packed, globals: nowGlobals, control, pidOut, nextFd: at.nextFd, lastOut: at.lastOut, mappings: at.mappings,
          })
          held.pass()
          return ended
        } catch (error) {
          if (error instanceof ProgramFuelLimitError) held.pass()
          throw error
        } finally { syncFuelToWasm() }
      }, size)
      if (typeof result === 'number') resumeFork(control, pidOut, 0, result)
      else resumeFork(control, pidOut, result.pid, 0)
    }
  }

  // Exceptions are lowered to plain Wasm, so no guest handler can catch an import's error.
  const allowExceptions = shared.descriptor.exceptions === WASI_PROC_V3_EXCEPTIONS_V1 || mod.dynamic
  const dl = deferredDynamicLinkImports()
  const imports: WebAssembly.Imports = {
    wasi_snapshot_preview1: wasi,
    chronolog_proc: chronologProc,
    wasi_ext: { ...ext.imports, ...posixStat, fork: forkCall },
    ...(mod.dynamic ? { env: dl.env } : {}),
  }
  // Hash the actual metered module, including the memory cap. Only give the
  // local engine a copy so it cannot modify the canonical audit's input. A dynamic main, whether
  // the run's own program or a child, always runs here: the linker needs the instance's own table
  // and memory, which an engine's instance does not expose, and the run is the same either way.
  const child = posixProcesses && depth > 0
  const load = <T>(run: () => T): T => (child ? loading(run) : run())
  const linked = mod.dynamic ? load(() => completeWasiImports(v3Module(mod, shared.compiling), imports)) : imports
  const instantiate = () => shared.instantiate === undefined || mod.dynamic || mod.forks
    ? instantiateWasm(v3Module(mod, shared.compiling), linked)
    : shared.instantiate(mod.bytes.slice(), linked, mod.engineHash ??= bytesToHex(sha256Sync(mod.bytes)))
  let inst: ReturnType<typeof instantiate>
  // Whether its segments fit is asked of the module, never of the engine: what traps below is this device's
  if (posixProcesses && !(mod.segmentsFit ??= load(() => segmentsFit(mod.bytes)))) load(() => { throw new WasmModuleRejectedError('segment_out_of_bounds') })
  try { inst = load(instantiate) } catch (error) {
    // It imports what no run provides
    if (posixProcesses && error instanceof WebAssembly.LinkError) load(() => { throw new WasmModuleRejectedError('unknown_import') })
    // Nothing of the program runs here (a start function is refused): the host ran out of something
    if (posixProcesses && (error instanceof WebAssembly.RuntimeError || error instanceof RangeError)) throw new HostFaultError('wasi: the host could not instantiate a program', { cause: error })
    throw error
  }
  const exports = inst.exports as Record<string, unknown>
  if (posixProcesses && typeof exports._start !== 'function') load(() => { throw new WasmModuleRejectedError('missing_start_export') })
  runtime.memory = exports.memory as WebAssembly.Memory
  runtime.fuelGlobal = exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
  runtime.depthGlobal = exports[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global
  if (forked !== undefined) {
    const grow = (forked.size - runtime.memory.buffer.byteLength) / 65_536
    // Below the program's maximum, which the parent's memory is within: only the host can refuse it.
    if (grow > 0) {
      try { runtime.memory.grow(grow) } catch (cause) { throw new HostFaultError('wasi: the host refused a forked process\'s memory', { cause }) }
    }
    copyForked(mod, forked, runtime.memory)
    for (const [name, value] of forked.globals) (exports[name] as WebAssembly.Global).value = value
    ext.adopt(forked.mappings)
  }
  syncFuelToWasm()
  runtime.depthGlobal.value = 0
  if (mod.dynamic) {
    const linker = load(() => new DynamicLinker({
      readFile: path => {
        const st = shared.vfs.stat(path)
        if (st === null || st.kind !== 'file') return null
        const reader = st.reader ?? shared.vfs.openCommitted(path)
        return reader !== undefined ? readCommittedVfsFile(reader) : shared.vfs.readOverlay(path)
      },
      // wasi-libc keeps the working directory itself; a relative path is relative to the first one.
      cwd: () => invocation.cwd,
      libraryPath: () => (invocation.env.LD_LIBRARY_PATH ?? '').split(':').filter(dir => dir !== ''),
      charge: bytes => chargeHost(bytes),
      // A library shares the process's memory, so it counts toward the process's maximum.
      compile: side => compileWasiSideModule(side, program.memory, shared.builds),
      compiled: () => { throw new Error('WASI_PROC_V3_DYNAMIC_RESTORE') },
      callGuest: call => call(),
      refuseMalformed: posixProcesses,
    }, inst))
    dl.bind(linker)
  }

  let exitCode = 0
  let signal: number | undefined
  const above = shared.chain.length
  if (posixProcesses) shared.chain.push(ext)
  try {
    try {
      const start = exports._start
      if (typeof start !== 'function') throw new WasmModuleRejectedError('missing_start_export')
      if (forked !== undefined) resumeFork(forked.control, forked.pidOut, 0, 0)
      runForks(start as () => void)
      syncFuelFromWasm()
    } catch (err) {
      if (err instanceof WasiExitSignal) {
        exitCode = err.code
      } else if (err instanceof PendingProcQueryError || err instanceof ZkVerifierPendingError || err instanceof MissingDependencyError || err instanceof PendingWasmCompileError || err instanceof ChildWaitsError ||
          err instanceof FuelExhaustedError || err instanceof ProgramFuelLimitError || err instanceof TooManyQueriesError || err instanceof WasmStackExhaustedError || err instanceof WasmModuleRejectedError || err instanceof UnloadableChildError || err instanceof HostFaultError) {
        throw err
      } else {
        // The host could not grow the memory below the program's maximum: its own fault, never an outcome.
        if ((exports[WASM_GROW_REFUSED_GLOBAL_EXPORT] as WebAssembly.Global).value !== 0) {
          throw new HostFaultError('wasi: the host refused to grow memory below the program maximum', { cause: err })
        }
        syncFuelFromWasm()
        const remaining = runtime.fuelGlobal.value as bigint
        if (remaining < 0n || (!allowExceptions && remaining === 0n)) throw exhausted()
        // Under `posix-processes-v1` a fault ends the process that made it, as a signal does, not the run.
        if ((runtime.depthGlobal.value as number) > WASM_MAX_CALL_DEPTH) {
          if (!child) throw new WasmStackExhaustedError()
          signal = SIGSEGV
        } else if (allowExceptions && err instanceof WebAssembly.RuntimeError) {
          if (!child) throw new WasiGuestTrap()
          signal = SIGILL
        } else throw err
      }
    }
  } catch (err) {
    // This program used its own budget (or a child that shared it did): it stops with SIGXCPU and
    // its parent goes on. A budget it shares with its parent is the parent's to end.
    if (!(err instanceof ProgramFuelLimitError) || !(budget.own || budget.shared.ended)) {
      // It ends here, with whoever set its budget. One that waits is looked at first, then undone (`runOrWait`).
      if (posixProcesses && !(err instanceof ChildWaitsError)) shared.chain.length = above
      throw err
    }
    signal = SIGXCPU
  }
  if (budget.own) budget.shared.ended = true
  for (const entry of fds.values()) {
    given(() => flushChronologControlFd(entry, (p, d) => shared.vfs.writeFile(p, d)))
  }
  if (posixProcesses) {
    // The children it left go on now, on what is left of the budget
    try { ext.end() } finally { shared.chain.length = above }
  }
  if (invocation.output === undefined) shared.outputs.length = shared.outputs.lastIndexOf(captured)
  return {
    exitCode, ...(signal === undefined ? {} : { signal }),
    stdout: captured.bytes('stdout'), stderr: captured.bytes('stderr'), overflow: captured.length('stdout') > MAX_STDIO_BYTES || captured.length('stderr') > MAX_STDIO_BYTES,
  }
}

export async function executeWasiProcV3(options: ExecuteWasiProcV3Options): Promise<WasiProcV3RunResult> {
  const { cas, descriptor, partition } = options
  const readPart: CasPartition | 'any' = partition === 'public' ? 'public' : 'any'
  // Only the descriptor's pin vouches for a pinned build: its program and packages, not an input's.
  const pinned = await descriptorPins(cas, descriptor, readPart)
  // With nothing to ask (no caller's builds, no pin), a run asks nothing and never stops to.
  const builds = options.programBuilds === undefined && pinned.size === 0 ? undefined : new RunBuilds(options.programBuilds, pinned, cas, partition)
  const result = await runWasiProcV3(options, builds)
  // The builds a run made are kept once it ends, whatever its outcome: each is what lowering and
  // metering its source give.
  await builds?.flush()
  return result
}

type WasiProcV3RunResult = {
  readonly output: JsonValue
  readonly reads: WasiProcV3Reads
  /** For a quantum of a resident program: the memory pages it touched (advice, never in the output). */
  readonly workingSet?: QuantumWorkingSet
}

async function runWasiProcV3(options: ExecuteWasiProcV3Options, builds: RunBuilds | undefined): Promise<WasiProcV3RunResult> {
  const { cas, descriptor, inputs, context, partition, queryTopic, jetRegistry, auditMode } = options
  const readPart: CasPartition | 'any' = partition === 'public' ? 'public' : 'any'
  const quantumDrive = isRecord(inputs) && isRecord(inputs.quantum) ? wasiDriveRoot(context) : null
  // Quantum output can depend on whether a drive is mounted even without a committed lookup.
  const drvHash = quantumDrive !== null && options.drvHash !== undefined
    ? `${options.drvHash}:${quantumDrive}`
    : options.drvHash

  // Group-scoped pure-derivation RAM memoization (public stays unprefixed by drvHash; private groups isolate by scope prefix).
  const memoScope = options.memoScope ?? (partition === 'public' ? 'public' : undefined)
  const memoKey = drvHash !== undefined && memoScope !== undefined
    ? (memoScope === 'public' ? drvHash : `${memoScope}:${drvHash}`)
    : undefined
  if (memoKey !== undefined && auditMode !== true) {
    const memo = lookupPureWasiProcV3Memo(memoKey)
    if (memo !== undefined) { perfCount('wasi-proc-v3.memo-hit'); return memo }
  }

  if (!isRecord(inputs)) {
    return { output: { rejected: 'wasi:invalid_input' }, reads: { entries: {}, dirs: {}, log: [], pure: false } }
  }
  const effectivePackages: Record<string, string> = { ...(await wasiProcV3Packages(cas, descriptor, readPart)) }
  if (isRecord(inputs.packages)) {
    for (const [k, v] of Object.entries(inputs.packages)) {
      if (PKG_NAME_RE.test(k) && typeof v === 'string' && CAS_REF_RE.test(v)) effectivePackages[k] = v
    }
  }

  if (isRecord(inputs.quantum)) {
    const compiling: RunPrograms = { awaited: new Set(), inPlace: false }
    // A program a resident process spawns, from a package or a file.
    // Its package's limits apply as in a one-shot run.
    const child = (hash: string, bytes: Uint8Array, defaults: Readonly<Record<string, string>>, limits?: ChronologProgramLimits) => {
      const memory = wasiProgramMemory(descriptor, limits)
      const mod = compileV3Module(hash, bytes, memory, descriptor.exceptions === WASI_PROC_V3_EXCEPTIONS_V1, builds)
      return {
        module: v3Module(mod, compiling), defaults,
        ...(limits?.maxFuel !== undefined ? { maxFuel: limits.maxFuel } : {}),
        // A dynamic child runs to completion inside its parent's step, so it loads side modules
        // as a one-shot run does.
        ...(mod.dynamic ? { compileSide: (side: SideModule) => compileWasiSideModule(side, memory, builds) } : {}),
      }
    }
    // A continuation program's exceptions were lowered when it was compiled.
    const qRes = await executeWasiProcV3Quantum({
      ...(options.onQuantumObservations === undefined ? {} : { onQuantumObservations: options.onQuantumObservations }),
      cas,
      programRef: descriptor.program,
      descriptorMaxFuel: descriptor.maxFuel,
      descriptorMaxMemoryBytes: descriptor.maxMemoryBytes,
      resolveChild(name) {
        if (!Object.hasOwn(effectivePackages, name)) return undefined
        const exec = resolveExecutableWasm(cas, effectivePackages[name]!, readPart, name)
        return child(exec.wasmHash, exec.bytes, exec.toolEnv ?? {}, exec.limits)
      },
      compileChild: bytes => child(computeBlobDagHash(bytes), bytes, {}),
      commandBuild: name => Object.hasOwn(effectivePackages, name)
        ? resolveCommandBuild(cas, effectivePackages[name]!, readPart, name) : undefined,
      quantum: inputs.quantum,
      packages: effectivePackages,
      context,
      ...(descriptor.queriesLog === true ? { queriesLog: true } : {}),
      ...(queryTopic !== undefined ? { queryTopic } : {}),
      ...(typeof inputs.timeMs === 'number' ? { timeMs: inputs.timeMs } : {}),
      ...(typeof inputs.intentId === 'string' ? { intentId: inputs.intentId } : {}),
      ...(options.memory !== undefined ? { memory: options.memory } : {}),
      ...(options.fetchNodes !== undefined ? { fetchNodes: options.fetchNodes } : {}),
      partition,
      ...(options.builds !== undefined ? { builds: options.builds } : {}),
    })
    if (memoKey !== undefined && qRes.reads.pure && partition === 'public') storePureWasiProcV3Memo(memoKey, qRes)
    return qRes
  }
  const args = Array.isArray(inputs.args) ? inputs.args.map(String) : []
  const env: Record<string, string> = isRecord(inputs.env)
    ? Object.fromEntries(Object.entries(inputs.env).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)]))
    : {}
  const cwd = typeof inputs.cwd === 'string' && inputs.cwd.startsWith('/') ? inputs.cwd : '/mnt'
  const stdin = typeof inputs.stdinBase64 === 'string'
    ? base64ToBytes(inputs.stdinBase64)
    : typeof inputs.stdin === 'string' ? utf8(inputs.stdin) : new Uint8Array(0)
  const timeMs = typeof inputs.timeMs === 'number' && Number.isSafeInteger(inputs.timeMs) ? inputs.timeMs : 0
  const intentId = typeof inputs.intentId === 'string' ? inputs.intentId : '0'.repeat(64)
  const writesAllowed = new Set<string>(Array.isArray(inputs.writes) ? inputs.writes.filter((w): w is string => typeof w === 'string') : [])
  const maxFuel = typeof inputs.maxFuel === 'number' && Number.isSafeInteger(inputs.maxFuel) && inputs.maxFuel > 0
    ? Math.min(inputs.maxFuel, descriptor.maxFuel)
    : descriptor.maxFuel
  const programHash = parseCasRef(descriptor.program)
  const runCanonical = async (instantiate?: WasiProcV3Instantiate): Promise<{ readonly output: JsonValue; readonly reads: WasiProcV3Reads }> => {
    // The program runs (a jet's engine or the canonical one): counted on the thread that runs it
    perfCount(instantiate === undefined ? 'wasi-proc-v3.run.canonical' : 'wasi-proc-v3.run.engine')
    const queryCache = new Map<string, { readonly value?: JsonValue; readonly error?: string }>()
    const treeRoot = wasiDriveRoot(context)

    const release = cas.retainReads({ wholeTrees: true })
    const hydrated = new Set<string>()
    // Resolve once per invocation, including synchronous restarts after a CAS/query fault.
    // The per-invocation cache does not confer any cross-log or cross-partition grants.
    const programs = new Map<string, ResolvedProgram>()
    const compiling: RunPrograms = { awaited: new Set(), inPlace: descriptor.processes === WASI_PROC_V3_PROCESSES_V1 }
    const onMissing = (hash: string, parent?: string): never => { throw new MissingDependencyError(hash, 'cas', parent) }
    const program = (ref: string, bin?: string): ResolvedProgram => {
      const key = ref + '\0' + (bin ?? '')
      const cached = programs.get(key)
      if (cached !== undefined) return cached
      const exec = resolveExecutableWasm(cas, ref, readPart, bin)
      options.observer?.program?.({
        ref, bin: bin ?? '', wasmHash: exec.wasmHash, bytes: exec.bytes, toolEnv: exec.toolEnv ?? {},
        ...(exec.limits === undefined ? {} : { limits: exec.limits }),
      })
      const memory = wasiProgramMemory(descriptor, exec.limits)
      const resolved: ResolvedProgram = {
        mod: compileV3Module(exec.wasmHash, exec.bytes, memory, descriptor.exceptions === WASI_PROC_V3_EXCEPTIONS_V1, builds),
        defaults: exec.toolEnv ?? {},
        memory,
        ...(exec.limits?.maxFuel === undefined ? {} : { maxFuel: exec.limits.maxFuel }),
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
      const programs = new Set<string>()
      for (const [name, ref] of Object.entries(effectivePackages)) {
        try { programs.add(resolveExecutableIdentity(cas, ref, readPart, name).wasmHash) } catch { /* not held here, or no program */ }
      }
      await loadSmallBlobs(cas, [...programs], readPart)
    }
    const buildKey = (ref: string, bin: string): string | undefined => {
      let identity: ReturnType<typeof resolveExecutableIdentity>, source: ProgramSource | undefined
      try {
        identity = resolveExecutableIdentity(cas, ref, readPart, bin)
        source = programSources.get(identity.wasmHash)
        if (source === undefined) {
          // A large one is hashed when it is first used
          if (openBlobDagSync(cas, identity.wasmHash, readPart, onMissing).byteLength > COMPILE_IN_PLACE_BYTES) return undefined
          source = programSource(identity.wasmHash, readBlobDagSync(cas, identity.wasmHash, readPart, onMissing))
        }
      } catch { return undefined } // missing here, or no program: found again if it is started
      return wasiProcV3BuildKey(source.sha256, {
        maxMemoryBytes: wasiProgramMemory(descriptor, identity.limits),
        lowering: source.dynamic ? 'main' : descriptor.exceptions === WASI_PROC_V3_EXCEPTIONS_V1 ? 'static' : 'none',
      })
    }
    const prepare = async (stop: PendingWasmCompileError | MissingDependencyError, ref: string, bin?: string): Promise<void> => {
      const done = async (wait: typeof stop): Promise<boolean> => {
        if (!(wait instanceof PendingWasmCompileError)) return loadWasiFault(cas, wait, readPart, hydrated)
        await wait.compile()
        return true
      }
      if (!await done(stop)) throw stop
      // All the program waits for, one after the other
      for (let i = 0; i < 4; i++) {
        try {
          const { mod } = program(ref, bin)
          if (mod.bytes.byteLength > COMPILE_IN_PLACE_BYTES) await compileV3Async(mod)
          break
        } catch (error) {
          // Anything else the start itself reports
          if (!(error instanceof PendingWasmCompileError || error instanceof MissingDependencyError) || !await done(error)) break
        }
      }
      if (started && ++childStops === 2) {
        await loadPrograms()
        await builds?.ask(Object.entries(effectivePackages).map(([name, of]) => buildKey(of, name)).filter(key => key !== undefined))
      }
    }
    const resolveProgram = (ref: string, bin?: string): ResolvedProgram => {
      try {
        const resolved = program(ref, bin)
        started = true
        return resolved
      } catch (error) {
        if (posix && (error instanceof PendingWasmCompileError || error instanceof MissingDependencyError)) {
          const pending = error instanceof PendingWasmCompileError
          throw new PendingWasmCompileError(() => prepare(error, ref, bin), pending ? error.compileSync : () => { throw error }, pending ? error.waitsFor : `node:${error.hash}`)
        }
        throw error
      }
    }
    // Compiled on the first `zk_verify` (`ZkVerifierPendingError`), never for a run that makes none
    let zkVerifier: WasiProcessReceiptVerifier | undefined
    try {
      // Under `posix-processes-v1` a stop for something new is progress, and what bounds them is the
      // work they repeat. One for the same thing again may be the last one's doing, but not without
      // end. Any other run stops at most 256 times.
      const waitedFor = new Set<string>()
      let repeats = 0, repeated = 0
      const waitFor = (what: string | undefined, used: number): void => {
        if (!posix || what === undefined || waitedFor.has(what)) repeats++
        else waitedFor.add(what)
        // Queries are counted by the run (`countQuery`)
        if (posix && !what?.startsWith('query:')) repeated += used + RESTART_FUEL
        if (repeats >= 256 || repeated > repeatedWorkLimit(maxFuel)) throw new Error('WASI_PROC_V3_MAX_ATTEMPTS_EXCEEDED')
      }
      const ahead = new FaultReadAhead(cas, readPart, treeRoot, effectivePackages)
      for (;;) {
        const fuel = new FuelMeter(maxFuel)
        const admittedCas = new Set<string>([
          ...contentResourceHashes([inputs, context, descriptor]),
        ])
        const vfs = new DemandVfs({
          cas,
          partition: readPart,
          treeRoot,
          packages: effectivePackages,
          pathInodes: inputs.packageInodes === 'path-v1',
          posix: descriptor.processes === WASI_PROC_V3_PROCESSES_V1,
          timeMs,
          onMissing,
        })
        const shared: SharedProcState = {
          instantiate,
          resolveProgram,
          vfs,
          fuel,
          writesAllowed,
          stagedWrites: Object.create(null) as SharedProcState['stagedWrites'],
          stagedSizes: [],
          lookupUser: wasiProcUsers(context),
          userReads: new Map(),
          logReads: [],
          logReadSeen: new Set(),
          ...(posix ? { asked: { keys: new Set<string>(), repeated: 0 } } : {}),
          contentReads: false,
          queryCache,
          admittedCas,
          cas,
          partition,
          descriptor,
          packages: effectivePackages,
          timeMs,
          intentId,
          spawnCount: 0,
          onMissing,
          zkVerifier,
          zkLoadable: options.zkVerifier !== undefined,
          builds,
          chain: [],
          outputs: [],
          compiling,
          openMarks: [],
        }
        if (descriptor.processes === WASI_PROC_V3_PROCESSES_V1) {
          const running = () => shared.chain.at(-1)
          shared.held = new HeldMemory(descriptor.maxMemoryBytes + POSIX_HELD_MEMORY_BYTES,
            () => running()?.liveMemory() ?? 0, visit => { walkRun(shared, visit) }, bytes => { running()?.charge(bytes) })
          vfs.hold(shared.held)
        }
        if (descriptor.queriesLog === true) {
          const cfsHints = isRecord(inputs.chronologFs) ? inputs.chronologFs : {}
          vfs.setChronologFs(new ChronologFs({
            cas,
            partition: readPart,
            isPrivate: partition !== 'public',
            timeMs,
            queriesLog: true,
            askTopic: (topic, query) => askSharedTopic(shared, topic, query),
            canWrite: topic => shared.writesAllowed.has(topic),
            stageWrite: (topic, command, args) => stage(shared, topic, command, args),
            isAdmittedCas: hash => shared.admittedCas.has(hash),
            ...(typeof cfsHints.sourceTopic === 'string' ? { sourceTopic: cfsHints.sourceTopic } : {}),
            ...(typeof cfsHints.dbTopic === 'string' ? { dbTopic: cfsHints.dbTopic } : {}),
            ...(typeof cfsHints.wwwRoot === 'string' ? { wwwRoot: cfsHints.wwwRoot } : {}),
            ...(typeof env.CHRONOLOG_OS_TOPIC === 'string' ? { osTopic: env.CHRONOLOG_OS_TOPIC } : {}),
          }))
        }
        try {
          const exec = resolveProgram(descriptor.program, args[0])
          // The root program compiles before the run starts, not by stopping it
          if (instantiate === undefined || exec.mod.dynamic || exec.mod.forks) await compileV3Async(exec.mod)
          let res: ReturnType<typeof runSingleWasmInstance>
          try {
            res = runSingleWasmInstance(shared, exec, { args, env: { ...exec.defaults, ...env }, cwd, stdin }, 0, childBudget(shared, RUN_BUDGET, exec.maxFuel))
          } catch (error) {
            if (!(error instanceof MissingDependencyError) && !(error instanceof PendingProcQueryError) && !(error instanceof ZkVerifierPendingError) && !(error instanceof PendingWasmCompileError)) observeReads(options.observer, vfs, shared)
            throw error
          }
          // The program used the budget its package sets: the run ends as when the run's fuel is out.
          if (res.signal !== undefined) {
            observeReads(options.observer, vfs, shared)
            return { output: { rejected: 'wasi:fuel_exhausted' }, reads: { entries: {}, dirs: {}, log: [], pure: false } }
          }
          const blobs: Uint8Array[] = []
          const commands = vfs.stagedVfsCommands(blobs)
          vfs.flushChronologWrites(blobs)
          const snap = vfs.snapshotReads()
          const pure = Object.keys(snap.entries).length === 0 && Object.keys(snap.dirs).length === 0 && shared.logReads.length === 0 && !shared.contentReads && shared.userReads.size === 0
          const reads: WasiProcV3Reads = { entries: snap.entries, dirs: snap.dirs, log: shared.logReads, pure,
            ...(shared.userReads.size === 0 ? {} : { users: Object.fromEntries(shared.userReads) }),
          }
          const cwdNode = vfs.tmpNodes.get('/.chronolog_cwd')
          const rawCwd = cwdNode !== undefined && cwdNode.kind === 'file' ? (recordedText(shared, cwdNode.bytes) ?? '').trim() : ''
          const finalCwd = rawCwd.startsWith('/') ? (normPath(rawCwd) ?? undefined) : undefined
          let output: WasiProcV3Output = {
            exitCode: res.exitCode,
            stdout: recordedText(shared, res.stdout) ?? '',
            stderr: recordedText(shared, res.stderr) ?? '',
            ...(finalCwd !== undefined ? { cwd: finalCwd } : {}),
            commands,
            writes: shared.stagedWrites,
            usage: fuel.usage(),
          }
          options.observer?.reads?.(reads)
          // Output that is no UTF-8 text is recorded as a blob. An output over the limit records stdout, then stderr, as a blob, until it fits. A
          // stream past the capture ceiling, or an output that still does not fit, refuses the run.
          for (const stream of ['stdout', 'stderr'] as const) {
            if (res[stream].byteLength === 0 || (fitsWasiProcV3Output(output as unknown as JsonValue) && recordedText(shared, res[stream]) !== undefined)) continue
            blobs.push(res[stream])
            output = { ...output, [stream]: '', [`${stream}Ref`]: casRef(computeBlobDagHash(res[stream])) }
          }
          if (res.overflow || !fitsWasiProcV3Output(output as unknown as JsonValue)) return { output: { rejected: 'wasi:output_too_large' }, reads }
          for (const blob of blobs) await putBlobDag(cas, blob, partition)
          const result = { output: output as unknown as JsonValue, reads }
          // A candidate must never enter the shared cache before audit. For private groups, memoize only
          // blob-free pure runs so a cache hit never references uncopied private CAS nodes.
          if (memoKey !== undefined && instantiate === undefined && pure && (partition === 'public' || blobs.length === 0)) {
            storePureWasiProcV3Memo(memoKey, result)
          }
          return result
        } catch (err) {
          if (err instanceof MissingDependencyError) {
            waitFor(`node:${err.hash}`, fuel.used)
            if (!await loadWasiFault(cas, err, readPart, hydrated)) throw err
            await ahead.after(err)
            continue
          }
          if (err instanceof ZkVerifierPendingError && zkVerifier === undefined && options.zkVerifier !== undefined) {
            const source = options.zkVerifier
            waitFor('zk', fuel.used)
            zkVerifier = await wasiProcessReceiptVerifier(typeof source === 'function' ? await source() : source)
            continue
          }
          if (err instanceof PendingWasmCompileError) {
            perfCount('wasi-proc-v3.compile-restart')
            waitFor(err.waitsFor, fuel.used)
            await err.compile()
            continue
          }
          if (err instanceof PendingProcQueryError) {
            if (queryTopic === undefined) throw new Error(`PROC_TOPIC_QUERY_UNAVAILABLE:${err.topic}`, { cause: err })
            const key = canonicalJson([err.topic, err.query])
            waitFor(`query:${key}`, fuel.used)
            queryCache.set(key, await queryTopic(err.topic, err.query))
            continue
          }
          if (err instanceof FuelExhaustedError) return { output: { rejected: 'wasi:fuel_exhausted' }, reads: { entries: {}, dirs: {}, log: [], pure: false } }
          if (err instanceof TooManyQueriesError) return { output: { rejected: 'wasi:too_many_queries' }, reads: { entries: {}, dirs: {}, log: [], pure: false } }
          if (err instanceof WasmStackExhaustedError) return { output: { rejected: 'wasi:stack_exhausted' }, reads: { entries: {}, dirs: {}, log: [], pure: false } }
          if (err instanceof WasiGuestTrap) return { output: { rejected: 'wasi:trapped' }, reads: { entries: {}, dirs: {}, log: [], pure: false } }
          if (err instanceof WasmModuleRejectedError) return { output: { rejected: moduleRejection(err) }, reads: { entries: {}, dirs: {}, log: [], pure: false } }
          throw err
        }
      }
    } finally {
      release()
    }
  }

  // JetRegistry dispatch with optional deterministic audit spot-check & automatic quarantine
  const jet = jetRegistry !== undefined && auditMode !== true
    ? jetRegistry.resolve(programHash, { profileId: WASI_PROC_V3_PROFILE as ExecutionProfileId })
    : null
  if (jet !== null) {
    let jetRes
    try {
      jetRes = await jet.invoke({ programHash, descriptor, inputs, context, runWithEngine: runCanonical } satisfies WasiProcV3JetInput, undefined)
    } catch (error) {
      // Engine capability is a local decision. Retry from a fresh invocation
      // with the portable executor and preserve ordinary guest failures.
      if (error && typeof error === 'object' && 'code' in error && error.code === 'WASI_JET_UNSUPPORTED') return runCanonical()
      throw error
    }
    const candidate = jetRes.value as { readonly output: JsonValue; readonly reads: WasiProcV3Reads }
    if (jetRegistry!.shouldAudit(drvHash ?? intentId)) {
      jetRegistry!.recordAudit()
      const oracle = await runCanonical()
      if (canonicalJson(candidate as unknown as JsonValue) !== canonicalJson(oracle as unknown as JsonValue)) {
        jetRegistry!.recordDivergence(jet, 'wasi-proc-v3 differential mismatch')
        return oracle
      }
    }
    if (memoKey !== undefined && partition === 'public' && candidate.reads.pure) storePureWasiProcV3Memo(memoKey, candidate)
    return candidate
  }

  return runCanonical()
}
