import { pushAll } from './push-all.js'
import { assertWasmCompilable, isModuleRejection, moduleRejection } from './wasm-compile-budget.js'
import { base64ToBytes, bytesToBase64, bytesToHex, CanonicalError, decodeUtf8, equalBytes, joinBytes, perfCount, setOwn, sha256Sync, utf8, compileAsyncFirst, compileWasm, compileWasmSync, instantiateWasm } from '@chronolog/canonical'
import type { ExecutionProfileId, JetRegistry, UsageVector } from '@chronolog/kernel'
import { canonicalJson, ProtocolError, type JsonValue } from '@chronolog/protocol'
import {
  casRef,
  computeBlobDagHash,
  contentResourceHashes,
  putBlobDag,
  readBlobDag,
  tryDecodePackageNode,
  deflateRawDeterministic,
  inflateRawBounded,
  parseCasRef,
  CasContentInvalidError,
  readBlobDagSync,
  tryDecodeBlobTreeNode,
  openBlobDagSync,
  DEFAULT_CAS_MAX_CHUNK_BYTES,
  sha1Hex,
  tryParseCasRef,
  type CasPartition,
  type ChronologProgramLimits,
  type ContentAddressedStore,
} from '@chronolog/records'
import { packageNodeOf } from './decoded-nodes.js'
import { HostFaultError, MissingContentNodesError, MissingDependencyError, PendingWasmCompileError } from './sandbox-errors.js'
import { isWasiProcessJournal, wasiProcessReceiptVerifier, WASI_PROCESS_VERIFIER_MEMORY, ZK_VERIFY_BUDGET, ZK_VERIFY_FUEL, type WasiProcessReceiptVerifier, type WasiProcessVerifierSource } from './wasi-process-verifier.js'
import {
  committedPathOf, listingDigest, topicAnswerDigest, topicQueryKey, DRIVE_INLINE_WRITE_BYTES, DRIVE_INLINE_WRITE_FILES, driveTreeCommands, driveTreeDirs, getCommittedVfsChildren, getCommittedVfsEntry, INVALID_READ, isWasmMagic, loadWasiFault,
  missingInTree, movedInNames, movedPath, moveKeys, openCommittedVfsFile, PackageMounts, readDigest, recordedRead, stageDriveFiles, vfsEntryDigest, wasiDriveRoot,
  type DriveCommand, type DriveMove, type VfsEntry,
} from './wasi-proc-v3-vfs.js'
import { PagedFile, putStagedContent, type PagedFileStore, type StagedContent, type StoredFile } from './paged-file.js'
import { userLookupDigest, userLookupKey, wasiProcUsers } from './wasi-proc-v3-users.js'
import { posixStatImports, writePosixMode, ExtDescriptors, packageCommand, SIGXCPU, WASI_PACKAGE_NAME_RE, WasiExt } from './wasi-ext.js'
import { assertContinuationProgramAdmitted, continuationProgramMemory, executeWasiProcV3Quantum, type QuantumObservations, type QuantumWorkingSet } from './wasi-proc-v3-quantum.js'
import { WASM_ENGINE_LIMITS } from './wasm-engine-limits.js'
import { wasiProcV3BuildKey, type ProgramBuilds, type WasiProcV3Lowering, type WasiProgramBuilds } from './program-builds.js'
import { answering, GuestCallError, GuestMemory, guestJson, guestObject, guestString, guestText, listFuel, parseJson, readable, refusingCalls } from './guest-memory.js'
import { AheadAttempt, QueriesAhead } from './queries-ahead.js'
import { ContentAhead, PendingContentError, RunContent } from './content-names.js'
import { RepeatedQueries, TooManyQueriesError } from './repeated-queries.js'
import { assertCallsOffered, declaredCalls, startFits } from './wasm-call-types.js'
import { segmentsFit } from './wasm-segments.js'
import { MAX_DERIVE_READ_ENTRIES, type DeriveReadEntry, type DeriveReadSet } from './derive-bridge.js'
import { completeWasiImports, deferredDynamicLinkImports, DynamicLinkError, DynamicLinker, isDynamicMain, parseSideModule, type SideModule } from './wasm-dynamic-linking.js'
import { CHRONOLOG_DEVICE, CHRONOLOG_DEVICE_INVALID, chronologDeviceWrite, PendingProcQueryError, sqlTopicQuery, type ChronologDeviceAnswer, type ChronologDeviceRequest } from './wasi-chronolog-device.js'
import { ChronologFs, type ControlFile } from './wasi-chronolog-fs.js'
import { chronologFileContent, dispatchChronologDevice, flushChronologControlFd, normalizePosixPath, openChronologVirtualPath, SOURCE_TOPIC_RE, SQL_TOPIC_RE, writeWasiFilestat } from './wasi-vfs-router.js'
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

export const WASI_PROC_V3_DESCRIPTOR_FORMAT = 'chronolog-wasi-process-descriptor/v3' as const
export const WASI_PROC_V3_PROFILE = 'wasi-proc-v3' as const
export const WASI_PROC_V3_EXCEPTIONS_V1 = 'wasm-eh-v1' as const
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
/** A run's stdout or stderr past this refuses it (`wasi:output_too_large`). */
export const WASI_PROC_V3_MAX_STDIO_BYTES = 4 * 1024 * 1024
const MAX_STDIO_BYTES = WASI_PROC_V3_MAX_STDIO_BYTES
const MAX_COMPRESS_BYTES = 16 * 1024 * 1024
/** How often a run may stop for one kind of thing before this device gives up. */
const MAX_STOPS = 256
/** How often a run may miss the same content after it was loaded. */
const MAX_LOSSES = 8
const MAX_COMPILED_CACHE = 64
const MAX_PURE_MEMO = 256

const ERRNO_SUCCESS = 0
const ERRNO_ACCES = 2
const ERRNO_BADF = 8
const ERRNO_DEADLK = 16
const ERRNO_EXIST = 20
const ERRNO_FBIG = 22
const ERRNO_ILSEQ = 25
const ERRNO_INVAL = 28
const ERRNO_ISDIR = 31
const ERRNO_NOENT = 44
const ERRNO_NOEXEC = 45
const ERRNO_NOSPC = 51
const ERRNO_NOSYS = 52
const ERRNO_NOTDIR = 54
const ERRNO_NOTEMPTY = 55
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
    if (!['format', 'profile', 'program', 'packages', 'image', 'queriesLog', 'exceptions', 'maxMemoryBytes', 'maxFuel'].includes(k)) {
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
    ...(value.exceptions !== undefined ? { exceptions: value.exceptions } : {}),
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
  /** Stores found to have it all (`ContentAddressedStore.readCacheIdentity`: a new one once a store drops content). */
  readonly holders: WeakSet<object>
  readonly from: WeakRef<ContentAddressedStore>
}

const pureMemoCache = new Map<string, PureMemo>()
/** The most `written` hashes the memo holds in all; the oldest answers go first. */
const MAX_MEMO_WRITTEN = 100_000
let memoWritten = 0
function forgetPureMemo(drvHash: string): void {
  memoWritten -= pureMemoCache.get(drvHash)?.written.size ?? 0
  pureMemoCache.delete(drvHash)
}

export function lookupPureWasiProcV3Memo(drvHash: string): WasiProcV3RunResult | undefined {
  return pureMemo(drvHash)?.result
}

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
  if (!result.reads.pure) return
  // Of a private run only an answer without content of its own is remembered. A text may look like a
  // reference: only what the store has counts.
  const named = partition === 'public' ? contentResourceHashes([result.output]) : []
  const held = await cas.getMany(named, 'public', { view: true })
  const written = new Set(writes?.hashes), holders = new WeakSet<object>()
  // Its own store has what the run wrote, unless it dropped something since the run began
  if (writes?.store === cas.readCacheIdentity) holders.add(writes.store)
  const entry: PureMemo = { result, roots: named.filter((_, i) => held[i] !== null), written, holders, from: new WeakRef(cas) }
  forgetPureMemo(drvHash)
  if (written.size > MAX_MEMO_WRITTEN) return
  pureMemoCache.set(drvHash, entry)
  memoWritten += written.size
  for (const oldest of pureMemoCache.keys()) {
    if (pureMemoCache.size <= MAX_PURE_MEMO && memoWritten <= MAX_MEMO_WRITTEN) break
    forgetPureMemo(oldest)
  }
}

/** Tests: forget every compiled module (the next run compiles its modules again). */
export function clearCompiledWasiProcV3Modules(): void {
  compiledV3Cache.clear()
  compiledSideCache.clear()
  takenV3Cache.clear()
  takenSideCache.clear()
}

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
  pureMemoCache.clear()
}

// --- Compiled module cache -----------------------------------------------------------------------

interface CompiledV3Module {
  readonly bytes: Uint8Array
  /** A dynamic main: it imports the host's `dlopen` (docs/WASI_DYNAMIC_LINKING.md). */
  readonly dynamic: boolean
  module?: WebAssembly.Module
  compiling?: Promise<WebAssembly.Module> | undefined
  engineHash?: string
  /** Whether its segments lie within its memory and tables. One that has another crashes when it starts. */
  readonly segmentsFit: boolean
}
// What this process lowered and metered itself, by source and memory cap: what any run of that
// source builds, whoever vouches for what. A build a run took (its own kept one, a claimed or a
// pinned one) is cached apart, by its stored root, so a run is given it only when its own builds
// name it again.
const compiledV3Cache = new Map<string, CompiledV3Module>()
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
  const stored = builds?.takeSide(side.hash, maxMemoryBytes)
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
  assertWasmCompilable(program)
  if (stored !== undefined && stored.bytes === undefined) builds!.made(stored.key, program)
  const module = compileWasmSync(program, 'wasi-proc-v3.side')
  if (stored?.bytes !== undefined) cacheSet(takenSideCache, stored.root!, module)
  else cacheSet(compiledSideCache, key, module)
  return module
}

/**
 * `mod`'s compiled module, compiling a small one here. A large one not compiled yet stops the run
 * (`PendingWasmCompileError`): it compiles asynchronously and the run starts again.
 */
function v3Module(mod: CompiledV3Module): WebAssembly.Module {
  if (mod.module !== undefined) return mod.module
  if (compileAsyncFirst(mod.bytes)) throw new PendingWasmCompileError(() => compileV3Async(mod), () => { mod.module ??= compileWasmSync(mod.bytes, 'wasi-proc-v3') })
  return mod.module = compileWasmSync(mod.bytes, 'wasi-proc-v3')
}

/**
 * Refuses a metered program by its bytes, before any engine compiles it: with a call a one-shot run
 * does not have or has with another type, or with a start function no host can call.
 */
function assertCallable(program: Uint8Array, dynamic: boolean): void {
  const calls = declaredCalls(program, '_start')
  if (calls.start !== undefined && !startFits(calls.start)) throw new WasmModuleRejectedError('start_type')
  assertCallsOffered(calls, 'one-shot', dynamic)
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
   * The build to take for the main program at `source` (its blob root), if any, and how it was
   * lowered: a kept build says whether its source is a dynamic main, so nothing reads that source.
   * Asks for both first, in one wait.
   */
  takeMain(source: string, maxMemoryBytes: number, allowExceptions: boolean): { readonly dynamic: boolean; readonly root: string; readonly bytes?: Uint8Array } | null {
    const asked = (['main', allowExceptions ? 'static' : 'none'] as const).map(lowering => ({ lowering, key: wasiProcV3BuildKey(source, { maxMemoryBytes, lowering }) }))
    if (this.builds === undefined && !asked.some(({ key }) => this.pinned.has(key))) return null
    const open = asked.filter(({ key }) => !this.#answers.has(key))
    if (open.length > 0) {
      throw new PendingWasmCompileError(async () => {
        const answers = await Promise.all(open.map(({ key, lowering }) => this.#load(key, lowering)))
        open.forEach(({ key }, i) => { this.#answers.set(key, answers[i]!) })
      }, () => { for (const { key } of open) this.#answers.set(key, null) })
    }
    for (const { lowering, key } of asked) {
      const answer = this.#answers.get(key)
      if (answer) return { dynamic: lowering === 'main', ...answer }
    }
    return null
  }

  /** The build key of the side module `source` (its `hash`), and the build to take for it, if any: its stored root, with its bytes unless this process holds it compiled already. Asks first. */
  takeSide(source: string, maxMemoryBytes: number): { readonly key: string; readonly root?: string; readonly bytes?: Uint8Array } {
    const lowering = 'side'
    const key = wasiProcV3BuildKey(source, { maxMemoryBytes, lowering })
    const answer = this.#answers.get(key)
    if (answer === undefined) {
      throw new PendingWasmCompileError(async () => { this.#answers.set(key, await this.#load(key, lowering)) }, () => { this.#answers.set(key, null) })
    }
    return answer === null ? { key } : { key, ...answer }
  }

  /**
   * The build to take for `key`: `find`'s answer (the pinned build, when there is one, is passed
   * for it to take or refuse), or the pinned build without `builds`. None when there is none to
   * take, or it cannot be read here (then it is built). Only the build a run takes is fetched.
   */
  async #load(key: string, lowering: WasiProcV3Lowering): Promise<{ readonly root: string; readonly bytes?: Uint8Array } | null> {
    const pinned = this.pinned.get(key)
    const ref = this.builds === undefined ? pinned : await this.builds.find(key, pinned)
    if (ref === undefined) return null
    const root = tryParseCasRef(ref) ?? ref
    const readPart: CasPartition | 'any' = this.partition === 'public' ? 'public' : 'any'
    if ((lowering === 'side' ? takenSideCache : takenV3Cache).has(root) && this.cas.getSyncView(root, readPart) !== null) return { root }
    try {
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
      builds = isWasmMagic(node.bytes) ? {} : tryDecodePackageNode(node.bytes, node.links)?.tool?.builds ?? {}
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
  return options.lowering === 'side' ? sideBuild(parseSideModule(source).prepared, options.maxMemoryBytes) : mainBuild(source, options.maxMemoryBytes, options.lowering)
}

function sideBuild(prepared: Uint8Array, maxMemoryBytes: number): Uint8Array {
  return instrumentWasmModule(lowerWasmExceptions(prepared, 'side'), { linking: 'side', memoryMaxBytes: maxMemoryBytes }).bytes
}

function mainBuild(bytes: Uint8Array, maxMemoryBytes: number, lowering: Exclude<WasiProcV3Lowering, 'side'>): Uint8Array {
  const lowered = lowering === 'main' ? lowerWasmExceptions(bytes, 'main') : lowering === 'static' ? lowerWasmExceptions(bytes) : bytes
  return instrumentWasmModule(lowered, {
    allowWasiImports: true,
    allowProcImports: true,
    memoryMaxBytes: maxMemoryBytes,
    ...(lowering === 'main' ? { linking: 'main' as const } : {}),
  }).bytes
}

/** A program where a run finds it: whether the run's partition holds it, and its bytes. */
interface ProgramSource { readonly held: () => boolean; readonly read: () => Uint8Array }

const inHand = (bytes: Uint8Array): ProgramSource => ({ held: () => true, read: () => bytes })

/**
 * The module the program at `source` (its blob root) runs as. It is read only when neither this
 * process nor `builds` holds it built: a kept build is the program whole. What this process compiled
 * for another store or partition is no way around this one's: the run must find the program, or a
 * build of it, where it reads.
 */
function compileV3Module(
  source: string, program: ProgramSource, maxMemoryBytes: number, allowExceptions: boolean, builds?: RunBuilds,
): CompiledV3Module {
  const key = `${source}:${maxMemoryBytes}:${allowExceptions}`
  const hit = compiledV3Cache.get(key)
  if (hit !== undefined && program.held()) {
    compiledV3Cache.delete(key)
    compiledV3Cache.set(key, hit)
    return hit
  }
  // A build kept beyond one run is taken instead of lowering and metering the source again.
  const stored = builds?.takeMain(source, maxMemoryBytes, allowExceptions) ?? null
  if (stored !== null) {
    const taken = takenV3Cache.get(stored.root)
    if (taken !== undefined) return taken
  }
  let built: Uint8Array, dynamic: boolean, made: string | undefined
  if (stored?.bytes !== undefined) {
    perfCount('wasi-proc-v3.build-taken')
    built = stored.bytes
    dynamic = stored.dynamic
  } else {
    // A program with exceptions runs lowered, as it does in a resident process: the same fuel,
    // and no guest handler can catch a host failure. A dynamic main is always lowered, since its
    // side modules share its in-flight exception.
    const bytes = program.read()
    dynamic = isDynamicMain(bytes)
    const lowering = dynamic ? 'main' : allowExceptions ? 'static' : 'none'
    built = mainBuild(bytes, maxMemoryBytes, lowering)
    made = wasiProcV3BuildKey(source, { maxMemoryBytes, lowering })
  }
  // Refused before it is cached or kept, so every run of it is refused alike, whichever engine
  // would compile it, and with a build taken or made.
  assertWasmCompilable(built)
  assertCallable(built, dynamic)
  if (made !== undefined) builds?.made(made, built)
  const mod: CompiledV3Module = { bytes: built, dynamic, segmentsFit: segmentsFit(built) }
  if (made === undefined) cacheSet(takenV3Cache, stored!.root, mod)
  else cacheSet(compiledV3Cache, key, mod)
  return mod
}

/** The module a run of `descriptor` runs the program at `source` as. One with a name that is no UTF-8 is refused as any malformed one. */
function compiledFor(descriptor: WasiProcV3Descriptor, source: string, program: ProgramSource, maxMemoryBytes: number, builds?: RunBuilds): CompiledV3Module {
  try {
    return compileV3Module(source, program, maxMemoryBytes, descriptor.exceptions === WASI_PROC_V3_EXCEPTIONS_V1, builds)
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
    if (!isWasmMagic(head)) throw new NotAProgramError('PKG_NODE_INVALID')
  }
  return {
    wasmHash: named.wasmHash,
    ...(named.toolEnv !== undefined ? { toolEnv: named.toolEnv } : {}),
    ...(named.limits !== undefined ? { limits: named.limits } : {}),
  }
}

function readProgramBlob(cas: ContentAddressedStore, named: { readonly root: string; readonly wasmHash: string }, partition: CasPartition | 'any'): Uint8Array {
  const node = cas.getSyncView(named.wasmHash, partition)
  // What the blob says it holds is allocated before it is read
  if (node !== null && (tryDecodeBlobTreeNode(node.bytes, node.links)?.bytes ?? 0) > WASM_ENGINE_LIMITS.module_size) throw new NotAProgramError('PKG_NODE_INVALID')
  try { return readBlobDagSync(cas, named.wasmHash, partition, missingInTree(named.root)) } catch (error) {
    if (error instanceof CasContentInvalidError) throw new NotAProgramError(error.message, { cause: error })
    throw error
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
  const pkg = packageNodeOf(node)
  if (pkg === null) return { root: hash, wasmHash: hash, packaged: false }
  const bin = pkg.tool?.bin
  const binEntry = binName !== undefined && bin !== undefined && Object.hasOwn(bin, binName) ? bin[binName] : undefined
  const firstBin = pkg.tool?.bin !== undefined ? Object.values(pkg.tool.bin)[0] : undefined
  const entry = binEntry ?? pkg.wasm?.entry ?? firstBin ?? pkg.exports['.']
  if (entry === undefined || pkg.files[entry] === undefined) throw new NotAProgramError('WASI_PROC_V3_PKG_ENTRY_MISSING')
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
  const pkg = isWasmMagic(node.bytes) ? null : packageNodeOf(node)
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
  kind: 'file' | 'dir' | 'symlink'
  ino: number
  mode: number
  /** A file's content: the descriptor's that wrote it last, which writes on in it. */
  file?: PagedFile
  target?: string
  updatedAtMs: number
  /** The run's phase that wrote it on the drive (`DemandVfs.rename`): only the current phase's nodes are staged with it. */
  phase?: number
}

const normPath = (raw: string): string | null => normalizePosixPath(raw)

function parentOf(p: string): string {
  if (p === '/') return '/'
  const idx = p.lastIndexOf('/')
  return idx <= 0 ? '/' : p.slice(0, idx)
}

/** The one-shot file namespace. Exported for the proof host's parity vector (proofs/wasi/fixtures/vfs-moves.json). */
export class DemandVfs {
  readonly #cas: ContentAddressedStore
  /** Where the pages of the files a run changes are read from. */
  readonly #store: PagedFileStore
  readonly #partition: CasPartition | 'any'
  readonly #treeRoot: string | null
  readonly #pkg: PackageMounts
  readonly #onMissing: (hash: string) => never
  readonly #timeMs: number
  #chronologFs: ChronologFs | null = null

  readonly mntOverlay = new Map<string, OverlayNode>()
  readonly mntDeleted = new Set<string>()
  readonly tmpNodes = new Map<string, OverlayNode>()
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
  /** The current phase's deletes: those of `mntDeleted` the phase made. */
  readonly #phaseDeleted = new Set<string>()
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
    readonly timeMs: number
    readonly onMissing: (hash: string) => never
  }) {
    this.#cas = options.cas
    this.#partition = options.partition
    this.#treeRoot = options.treeRoot
    this.#pkg = new PackageMounts(options)
    this.#timeMs = options.timeMs
    this.#onMissing = options.onMissing
    this.#store = { cas: options.cas, partition: options.partition, onMissingCas: options.onMissing }
    this.tmpNodes.set('/', { kind: 'dir', ino: 2, mode: 0o777, updatedAtMs: options.timeMs })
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
    const read = (): string[] => this.#treeRoot === null ? [] : getCommittedVfsChildren(this.#cas, this.#treeRoot, at, this.#partition, this.#onMissing)
    return this.readDirs.has(at) ? read() : recordedRead<string[], string>(read, listingDigest, digest => { this.readDirs.set(at, digest) })
  }

  /** The committed entry the run sees at `vfsPath`, looked up and recorded where it stood before the run's moves. */
  #recordMntRead(vfsPath: string): VfsEntry | null {
    const at = committedPathOf(this.#moves, vfsPath)
    if (at === null) return null
    const read = (): VfsEntry | null => this.#prollyGet(at)
    return this.readEntries.has(at) ? read() : recordedRead(read, vfsEntryDigest, digest => { this.readEntries.set(at, digest) })
  }

  /** Whether the drive holds `sub` as the current phase begins: the committed tree, moved, and what sealed phases put there or took away. */
  #atPhaseStart(sub: string): boolean {
    return !this.#sealedGone.has(sub) && (this.#sealedPresent.has(sub) || this.#recordMntRead(sub) !== null)
  }

  /** `content` as a file of this run's. */
  file(content: Uint8Array | StoredFile): PagedFile {
    return PagedFile.over(content, this.#store)
  }

  /** The file at `rawPath` as it is now, whatever is written there later: empty where there is none. */
  open(rawPath: string): PagedFile {
    const path = this.#split(rawPath)
    const written = path?.ns === 'tmp' ? this.tmpNodes.get(path.sub) : path?.ns === 'mnt' ? this.mntOverlay.get(path.sub) : undefined
    if (written?.file !== undefined) return written.file.snapshot()
    let content: Uint8Array | StoredFile | undefined
    if (path?.ns === 'mnt' && !this.#mntDeletedAnc(path.sub)) content = openCommittedVfsFile(this.#cas, this.#recordMntRead(path.sub), this.#partition)
    else if (path?.ns === 'pkg') {
      const node = this.#pkg.stat(path.sub)
      if (node?.kind === 'file') content = node.reader
    } else if (path?.ns === 'chronolog') {
      const node = this.#chronologFs?.stat(path.sub)
      if (node) content = chronologFileContent(node)
    }
    return this.file(content ?? new Uint8Array(0))
  }

  setChronologFs(fs: ChronologFs | null): void {
    this.#chronologFs = fs
  }

  get chronologFs(): ChronologFs | null {
    return this.#chronologFs
  }

  async flushChronologWrites(blobs: StagedContent[]): Promise<void> {
    await this.#chronologFs?.flushWrites(blobs)
  }

  #split(rawPath: string): { readonly ns: 'root' | 'mnt' | 'pkg' | 'tmp' | 'dev' | 'chronolog'; readonly sub: string } | null {
    const p = normPath(rawPath)
    if (p === null) return null
    if (p === '/') return { ns: 'root', sub: '/' }
    if (p === '/mnt') return { ns: 'mnt', sub: '/' }
    if (p.startsWith('/mnt/')) return { ns: 'mnt', sub: p.slice(4) }
    if (p === '/pkg') return { ns: 'pkg', sub: '/' }
    if (p.startsWith('/pkg/')) return { ns: 'pkg', sub: p.slice(4) }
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

  stat(rawPath: string): { readonly kind: 'file' | 'dir' | 'symlink' | 'device'; readonly ino: number; readonly size: number; readonly mode: number; readonly updatedAtMs: number; readonly target?: string; readonly readOnly: boolean } | null {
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
      return { kind: n.kind, ino: n.ino, size: n.file?.byteLength ?? 0, mode: n.mode, updatedAtMs: n.updatedAtMs, ...(n.target !== undefined ? { target: n.target } : {}), readOnly: false }
    }
    if (s.ns === 'pkg') {
      const node = this.#pkg.stat(s.sub)
      if (node === null) return null
      return node.kind === 'dir'
        ? { kind: 'dir', ino: node.ino, size: 0, mode: 0o555, updatedAtMs: 0, readOnly: true }
        : { kind: 'file', ino: node.ino, size: node.reader.byteLength, mode: 0o444, updatedAtMs: 0, readOnly: true }
    }
    // /mnt
    const o = this.mntOverlay.get(s.sub)
    if (o !== undefined) return { kind: o.kind, ino: o.ino, size: o.file?.byteLength ?? 0, mode: o.mode, updatedAtMs: o.updatedAtMs, ...(o.target !== undefined ? { target: o.target } : {}), readOnly: false }
    if (this.#mntDeletedAnc(s.sub)) return null
    const e = this.#recordMntRead(s.sub)
    if (e === null) return null
    return { kind: e.kind, ino: e.ino ?? 10, size: e.size ?? 0, mode: e.mode ?? (e.kind === 'dir' ? 0o755 : 0o644), updatedAtMs: e.updatedAtMs ?? 0, ...(e.target !== undefined ? { target: e.target } : {}), readOnly: false }
  }

  readdir(rawPath: string): { readonly name: string; readonly kind: 'file' | 'dir' | 'symlink' | 'device'; readonly ino: number }[] | null {
    const s = this.#split(rawPath)
    if (s === null) return null
    if (s.ns === 'chronolog') return this.#chronologFs?.readdir(s.sub) ?? null
    if (s.ns === 'root') {
      const base: { readonly name: string; readonly kind: 'file' | 'dir' | 'symlink' | 'device'; readonly ino: number }[] = [
        { name: 'dev', kind: 'dir', ino: 20 },
        { name: 'mnt', kind: 'dir', ino: 1 },
        { name: 'pkg', kind: 'dir', ino: 3 },
        { name: 'tmp', kind: 'dir', ino: 2 },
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

  /** Put `file` at `rawPath`. A descriptor owns its file's content, which `open` copies: the tree takes it as it is. */
  writeFile(rawPath: string, file: PagedFile, mode = 0o644): number {
    const s = this.#split(rawPath)
    if (s === null) return ERRNO_INVAL
    if (s.ns === 'chronolog') return this.#chronologFs?.writeFile(s.sub, file.bytes(), mode) ?? ERRNO_ROFS
    if (s.ns !== 'tmp' && s.ns !== 'mnt') return ERRNO_ROFS
    const parent = parentOf(s.sub)
    const parentFull = `/${s.ns}${parent === '/' ? '' : parent}`
    const pst = this.stat(parentFull)
    if (pst === null) return ERRNO_NOENT
    if (pst.kind !== 'dir') return ERRNO_NOTDIR
    const cur = this.stat(rawPath)
    if (cur !== null && cur.kind === 'dir') return ERRNO_ISDIR
    const map = s.ns === 'tmp' ? this.tmpNodes : this.mntOverlay
    map.set(s.sub, { kind: 'file', ino: cur?.ino ?? this.#nextIno++, mode: cur?.mode ?? mode, file, updatedAtMs: this.#timeMs, ...(s.ns === 'mnt' ? { phase: this.#phase } : {}) })
    if (s.ns === 'mnt') {
      this.mntDeleted.delete(s.sub)
      this.#phaseDeleted.delete(s.sub)
    }
    return ERRNO_SUCCESS
  }

  sendControl(control: ControlFile, bytes: Uint8Array): number {
    return this.#chronologFs?.sendControl(control, bytes) ?? ERRNO_ROFS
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
    const map = s.ns === 'tmp' ? this.tmpNodes : this.mntOverlay
    map.set(s.sub, { kind: 'dir', ino: this.#nextIno++, mode, updatedAtMs: this.#timeMs, ...(s.ns === 'mnt' ? { phase: this.#phase } : {}) })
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
      const move = { command: 'move', arguments: { from: from.sub, to: to.sub, ...(dst !== null ? { overwrite: true } : {}) } }
      this.#sealed.push(move)
      this.#sealedByReference.push(move)
      this.#moves.push({ from: from.sub, to: to.sub })
      for (const keys of [this.mntOverlay, this.mntDeleted, this.#sealedPresent, this.#sealedGone] as (Map<string, unknown> | Set<string>)[]) moveKeys(keys, from.sub, to.sub)
      return ERRNO_SUCCESS
    }
    const rc = this.writeFile(toRaw, this.open(fromRaw), st.mode)
    if (rc !== ERRNO_SUCCESS) return rc
    return this.unlink(fromRaw, false)
  }

  /** The commands for what the run did on the drive in its current phase; `blobs` receives the files recorded by reference. */
  #phaseCommands(blobs: StagedContent[], byReference = false): DriveCommand[] {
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
    const files = entries.filter(([, n]) => n.kind === 'file').sort(byPath).map(([p, e]) => [p, e.file!, e.mode] as const)
    const { trees, writes } = stageDriveFiles(files, undefined, blobs, byReference ? 0 : undefined)
    // A writeTree makes the directories above its files: a mkdir of one of them, of its mode, is not staged.
    const made = driveTreeDirs(trees)
    const kept = cmds.filter(c => c.command !== 'mkdir' || c.arguments.mode !== 0o755 || !made.has(c.arguments.path as string))
    return [...kept, ...driveTreeCommands(trees, blobs), ...writes]
  }

  /** Stage the phase's commands, and begin the next phase on the drive they leave. */
  #seal(): void {
    pushAll(this.#sealedByReference, this.#phaseCommands(this.#sealedByReferenceBlobs, true))
    pushAll(this.#sealed, this.#phaseCommands(this.#sealedBlobs))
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

  /**
   * The drive commands this run stages, sealed phases first; `blobs` receives the files recorded by
   * reference. `byReference`: with every file by reference, the fewest commands.
   */
  stagedVfsCommands(blobs: StagedContent[], byReference = false): readonly DriveCommand[] {
    if (byReference) {
      pushAll(blobs, this.#sealedByReferenceBlobs)
      return [...this.#sealedByReference, ...this.#phaseCommands(blobs, true)]
    }
    pushAll(blobs, this.#sealedBlobs)
    return [...this.#sealed, ...this.#phaseCommands(blobs)]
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
 * file write inline under `WASI_PROC_V3_INLINE_WRITE_BYTES` and `DRIVE_INLINE_WRITE_FILES` (a `posix/v1` proof records writes
 * inline, so only such a proven output equals the executed one).
 */
export function isInlineWasiProcV3Output(output: JsonValue): boolean {
  if (!fitsWasiProcV3Output(output)) return false
  if (isRecord(output) && (output.stdoutRef !== undefined || output.stderrRef !== undefined)) return false
  if (!isRecord(output) || !Array.isArray(output.commands)) return true
  let inline = 0, files = 0
  for (const c of output.commands) {
    if (!isRecord(c) || !isRecord(c.arguments)) continue
    if (c.command === 'writeTree') return false
    if (c.command !== 'writeFile') continue
    if (typeof c.arguments.base64 !== 'string') return false
    inline += base64ToBytes(c.arguments.base64).byteLength
    if (inline > WASI_PROC_V3_INLINE_WRITE_BYTES || ++files > DRIVE_INLINE_WRITE_FILES) return false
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
  if (!Array.isArray(r.log)) return false
  // A run that read more paths than a read set holds names the drive instead (`storedWasiProcV3Reads`)
  const drive = (reads as Partial<WasiProcV3DriveReads>).drive
  if (drive !== undefined) {
    if (r.entries !== undefined || r.dirs !== undefined || drive !== wasiDriveRoot(context)) return false
  } else if (!isRecord(r.entries) || !isRecord(r.dirs)) return false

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
  if ((need.length > 0 || dirs.length > 0) && treeRoot !== null) {
    // Ensure required CAS nodes are loaded into sync cache if store supports ensureLoaded
    const checkSync = (): boolean => {
      const onMissing = (h: string): never => { throw new MissingDependencyError(h, 'cas') }
      for (const [vfsPath, expected] of need) {
        if (readDigest(() => getCommittedVfsEntry(cas, treeRoot, vfsPath, partition, onMissing), vfsEntryDigest) !== expected) return false
      }
      for (const [vfsDir, expected] of dirs) {
        if (readDigest(() => getCommittedVfsChildren(cas, treeRoot, vfsDir, partition, onMissing), listingDigest) !== expected) return false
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
      if (listingDigest([]) !== expected) return false
    }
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
  const describe = (): Record<string, DeriveReadEntry | null> => {
    const out: Record<string, DeriveReadEntry | null> = {}
    const onMissing = (h: string): never => { throw new MissingDependencyError(h, 'cas') }
    for (const vfsPath of paths) {
      out[vfsPath] = treeRoot === null
        ? (vfsPath === '/' ? { kind: 'dir', contentRef: null, size: 0 } : null)
        : r.entries![vfsPath] === INVALID_READ ? null : deriveReadEntry(getCommittedVfsEntry(cas, treeRoot, vfsPath, partition, onMissing))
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
}

const RUN_BUDGET: FuelBudget = { floor: 0, own: false }

interface OpenFd {
  readonly kind: 'stdin' | 'stdout' | 'stderr' | 'preopen' | 'file' | 'dir' | 'device'
  /** Where it is: a rename of it, or of a directory above it, moves it (`path_rename`). */
  path: string
  readonly writable: boolean
  append: boolean
  offset: number
  /** What standard input gives, or the answer of `/dev/chronolog`. */
  data: Uint8Array
  /** A file's content. A drive file keeps what it was when it was opened. */
  readonly content?: PagedFile
  packageDir?: NonNullable<ReturnType<DemandVfs['readdir']>>
  /** `/dev/chronolog`: the request written so far (its answer is `data`). */
  request?: Uint8Array
  /** For a control file, what it commands: sent on sync, on close and when the program ends. */
  readonly control?: ControlFile
}

function fdSize(entry: OpenFd): number {
  return entry.content?.byteLength ?? entry.data.byteLength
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
}

/**
 * What the attempt has read so far, its children included: found or missing drive entries,
 * directories, log queries and accounts. `pure` when that is nothing at all.
 */
function readsSoFar(vfs: DemandVfs, shared: SharedProcState): WasiProcV3Reads {
  const snap = vfs.snapshotReads()
  const pure = Object.keys(snap.entries).length === 0 && Object.keys(snap.dirs).length === 0 && shared.logReads.length === 0 && shared.userReads.size === 0
  return { entries: snap.entries, dirs: snap.dirs, log: shared.logReads, pure,
    ...(shared.userReads.size === 0 ? {} : { users: Object.fromEntries(shared.userReads) }) }
}

/** The most a stored read set holds: what any device reads of one, in bytes and values. */
export const WASI_PROC_V3_READ_SET_LIMITS = Object.freeze({ maxBytes: 65_536 + 12, maxNodes: 8192 + 1, maxDepth: 32 + 1 })

/**
 * The read set of a run that read more drive paths than a read set holds: the whole drive, by the
 * hash of its tree (null: none was mounted). It holds where the drive is the same one, and the log
 * and the accounts answer the same. The hash is no reference: a claim does not bring the drive.
 */
export type WasiProcV3DriveReads = Omit<WasiProcV3Reads, 'entries' | 'dirs'> & { readonly drive: string | null }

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
  const { entries: _entries, dirs: _dirs, ...rest } = reads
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
    ? { floor: shared.fuel.remaining - maxFuel, own: true }
    : { floor: parent.floor, own: false }
}

interface SharedProcState {
  readonly instantiate: WasiProcV3Instantiate | undefined
  readonly resolveProgram: (ref: string, bin?: string) => ResolvedProgram
  readonly vfs: DemandVfs
  readonly fuel: FuelMeter
  readonly writesAllowed: ReadonlySet<string>
  readonly stagedWrites: Record<string, { command: string; arguments: JsonValue }[]>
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
}

/** The first `zk_verify` of a run that may load the verifier: load it and run the attempt again. */
class ZkVerifierPendingError extends Error {
  constructor() { super('ZK_VERIFIER_PENDING') }
}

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
  // The sealed content of a private domain is for `/src` to read and write (`RunContent`)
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

function runSingleWasmInstance(
  shared: SharedProcState,
  program: ResolvedProgram,
  invocation: {
    readonly args: readonly string[]
    readonly env: Readonly<Record<string, string>>
    readonly cwd: string
    readonly stdin: Uint8Array
    readonly inherited?: ExtDescriptors<OpenFd>
    readonly output?: (kind: 'stdout' | 'stderr', chunk: Uint8Array) => void
  },
  depth: number,
  budget: FuelBudget,
): { readonly exitCode: number; readonly signal?: number; readonly stdout: Uint8Array; readonly stderr: Uint8Array; readonly overflow: boolean } {
  const { mod } = program
  const stdoutChunks: Uint8Array[] = []
  let stdoutTotal = 0
  const stderrChunks: Uint8Array[] = []
  let stderrTotal = 0
  let rngCounter = 0
  let lastOut: Uint8Array = new Uint8Array(0)

  const output = invocation.output ?? ((kind: 'stdout' | 'stderr', chunk: Uint8Array) => {
    if (kind === 'stdout') {
      if (stdoutTotal + chunk.byteLength <= MAX_STDIO_BYTES) stdoutChunks.push(chunk.slice())
      stdoutTotal += chunk.byteLength
    } else {
      if (stderrTotal + chunk.byteLength <= MAX_STDIO_BYTES) stderrChunks.push(chunk.slice())
      stderrTotal += chunk.byteLength
    }
  })
  const fds = invocation.inherited?.files ?? new Map<number, OpenFd>([
    [0, { kind: 'stdin', path: '/dev/stdin', writable: false, append: false, offset: 0, data: invocation.stdin }],
    [1, { kind: 'stdout', path: '/dev/stdout', writable: true, append: true, offset: 0, data: new Uint8Array(0) }],
    [2, { kind: 'stderr', path: '/dev/stderr', writable: true, append: true, offset: 0, data: new Uint8Array(0) }],
    [3, { kind: 'preopen', path: '/', writable: true, append: false, offset: 0, data: new Uint8Array(0) }],
  ])
  const table = invocation.inherited ?? new ExtDescriptors(fds)
  let nextFd = 4

  const runtime: { memory?: WebAssembly.Memory; fuelGlobal?: WebAssembly.Global; depthGlobal?: WebAssembly.Global } = {}

  // The guest's counter holds what is left of this process's budget. A process that uses its own
  // budget is charged exactly that budget and stops; one that uses the run's fuel ends the run.
  const floor = (): number => Math.max(budget.floor, shared.aheadFloor)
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
  const pay = (units: number): void => {
    if (units === 0) return
    syncFuelFromWasm()
    chargeUnits(units)
    syncFuelToWasm()
  }
  const chargeHost = (bytes = 0, items = 0): void => { pay(HOST_CALL_FUEL + (bytes > 0 ? hostBytesFuel(bytes) : 0) + listFuel(items)) }

  const guest = new GuestMemory()
  const dv = (): DataView => guest.view()
  const u8 = (): Uint8Array => guest.bytes()
  const readMem = (ptr: number, len: number): Uint8Array => guest.range(ptr, len)
  const readStr = (ptr: number, len: number): string => guest.text(ptr, len)
  const writeOut = (bytes: Uint8Array, outPtr: number, outCap: number): number => {
    lastOut = bytes
    const copyLen = Math.min(bytes.byteLength, outCap >>> 0)
    if (copyLen > 0) u8().set(bytes.subarray(0, copyLen), outPtr >>> 0)
    return bytes.byteLength
  }

  const resolveRel = (dirFd: number, relPtr: number, relLen: number): string | null => {
    const base = fds.get(dirFd)
    if (base === undefined || (base.kind !== 'preopen' && base.kind !== 'dir')) return null
    const rel = readStr(relPtr, relLen)
    const combined = rel.startsWith('/') ? rel : (base.path === '/' ? `/${rel}` : `${base.path}/${rel}`)
    return normPath(combined)
  }

  const writeFilestat = (bufPtr: number, st: NonNullable<ReturnType<DemandVfs['stat']>>) => {
    writeWasiFilestat(u8(), dv(), bufPtr, st)
  }

  const askTopic = (topic: string, query: JsonValue): { readonly value?: JsonValue; readonly error?: string } => {
    return askSharedTopic(shared, topic, query)
  }
  // A `/dev/chronolog` request makes the call its import makes, at the same charge.
  // One-shot runs omit `handleHttp` / `handleLink` (no `await_http` or file linking).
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
      stageWrite: (topic, command, args) => {
        ;(shared.stagedWrites[topic] ??= []).push({ command, arguments: args })
        return null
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
  /**
   * `change` the file of `entry`, which then has `size` bytes, `added` pages of them new: `bytes` of
   * content written, paid here, before anything is read or changed. The first change of a file kept as a
   * blob reads what stays of it and pays for that too. A run holds no more of one file than its memory
   * ceiling, whatever the file's size: FBIG past that. A virtual file is written whole, so there the size counts.
   */
  const changeFile = (entry: OpenFd, size: number, added: number, bytes: number, change: (file: PagedFile) => void): number => {
    const file = entry.content!, whole = !entry.control && ChronologFs.split(entry.path) !== null
    const held = whole || entry.control ? size : file.held(size, added)
    if (size > Number.MAX_SAFE_INTEGER || held > shared.descriptor.maxMemoryBytes) {
      chargeHost()
      return ERRNO_FBIG
    }
    chargeHost(whole ? Math.max(bytes, size) : bytes + file.reads(size))
    change(file)
    return entry.control ? ERRNO_SUCCESS : shared.vfs.writeFile(entry.path, file)
  }
  /** Resize a file: what it gains costs what writing it would, though it takes no room. */
  const resize = (entry: OpenFd, size: number): number =>
    changeFile(entry, size, 0, Math.max(0, size - fdSize(entry)), file => { file.truncate(size) })
  const fileProgram = (path: string): ResolvedProgram | number => {
    const st = shared.vfs.stat(path)
    if (st === null) return ERRNO_NOENT
    if (st.kind !== 'file') return ERRNO_ACCES
    if (st.size > WASM_ENGINE_LIMITS.module_size) return ERRNO_NOEXEC
    chargeHost(st.size)
    const bytes = shared.vfs.open(path).bytes()
    if (!isWasmMagic(bytes)) return ERRNO_NOEXEC
    // A file has no manifest: it runs with the descriptor's cap and its parent's budget.
    return {
      mod: compiledFor(shared.descriptor, computeBlobDagHash(bytes), inHand(bytes), shared.descriptor.maxMemoryBytes, shared.builds),
      defaults: {},
      memory: shared.descriptor.maxMemoryBytes,
    }
  }

  /** The program a package or reference names, null when it is none: an answer to the process that starts it. */
  const childProgram = (ref: string, bin?: string): ResolvedProgram | null => {
    try { return shared.resolveProgram(ref, bin) } catch (error) {
      if (error instanceof NotAProgramError) return null
      throw error
    }
  }

  const ext = new WasiExt(table, {
    memory: u8, dataView: dv, charge: chargeHost,
    write(file, offset, bytes) {
      return changeFile(file, Math.max(fdSize(file), offset + bytes.length), file.content!.added(offset, bytes.length), bytes.length, content => { content.write(offset, bytes) })
    },
    spawn(path, args, inherited, options) {
      if (depth >= MAX_SPAWN_DEPTH || shared.spawnCount >= MAX_SPAWN_COUNT) return 6
      const name = packageCommand(path)
      if (name !== null && !Object.hasOwn(shared.packages, name)) return ERRNO_NOENT
      const child = name !== null ? childProgram(shared.packages[name]!, name) ?? ERRNO_NOEXEC : readable(() => fileProgram(path))
      if (typeof child === 'number') return child
      shared.spawnCount++
      syncFuelFromWasm()
      // The parent's counter holds what is left also when the child's ending ends the run (a trap
      // the parent's catch classifies, a proof reading the root's counter): it used that fuel too.
      try {
        return runSingleWasmInstance(shared, child, {
          args, env: { ...child.defaults, ...(options.env ?? invocation.env) }, cwd: options.cwd ?? invocation.cwd,
          stdin: new Uint8Array(0), inherited, output,
        }, depth + 1, childBudget(shared, budget, child.maxFuel))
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
  const posixStat = posixStatImports(u8, fdStat, pathStat)
  const flushControl = (entry: OpenFd | undefined): number => entry === undefined ? ERRNO_SUCCESS
    : flushChronologControlFd(entry, (control, bytes) => shared.vfs.sendControl(control, bytes))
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
      const ns = id === 0 ? BigInt(shared.timeMs) * 1_000_000n : BigInt(shared.fuel.used) * 1_000n
      dv().setBigUint64(outPtr >>> 0, ns, true)
      return ERRNO_SUCCESS
    },
    random_get: (bufPtr: number, bufLen: number) => {
      const n = bufLen >>> 0
      guest.range(bufPtr, n)
      chargeHost(n, Math.ceil(n / 32))
      const bytes = deterministicRandomBytes(shared.intentId, rngCounter++, n)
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
      if (table.handles.has(fd)) return ext.transfer(fd, iovsPtr, iovsLen, nreadPtr, false)
      const entry = fds.get(fd)
      if (entry === undefined || (entry.kind !== 'stdin' && entry.kind !== 'file' && entry.kind !== 'device')) return ERRNO_BADF
      const zeros = entry.kind === 'device' && entry.path !== '/dev/null' && entry.path !== CHRONOLOG_DEVICE
      const { parts, total } = guest.pieces(iovsPtr, iovsLen, zeros ? Infinity : Math.max(0, fdSize(entry) - entry.offset), pay)
      chargeHost(total)
      for (const part of parts) {
        if (zeros) part.fill(0)
        else if (entry.content !== undefined) entry.content.readInto(entry.offset, part)
        else part.set(entry.data.subarray(entry.offset, entry.offset + part.byteLength))
        entry.offset += part.byteLength
      }
      dv().setUint32(nreadPtr >>> 0, total, true)
      return ERRNO_SUCCESS
    },
    fd_pread: (fd: number, iovsPtr: number, iovsLen: number, offset: bigint, nreadPtr: number) => {
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file') return ERRNO_BADF
      if (offset < 0n || offset > BigInt(Number.MAX_SAFE_INTEGER)) return ERRNO_INVAL
      const saved = entry.offset
      entry.offset = Number(offset)
      try {
        return (wasi.fd_read as (a: number, b: number, c: number, d: number) => number)(fd, iovsPtr, iovsLen, nreadPtr)
      } finally { entry.offset = saved }
    },
    fd_write: (fd: number, iovsPtr: number, iovsLen: number, nwrittenPtr: number) => {
      if (table.handles.has(fd)) return ext.transfer(fd, iovsPtr, iovsLen, nwrittenPtr, true)
      const entry = fds.get(fd)
      if (entry === undefined || !entry.writable) return ERRNO_BADF
      const { parts, total } = guest.pieces(iovsPtr, iovsLen, Infinity, pay)
      if (entry.kind === 'file' && total > 0) {
        const start = entry.append ? fdSize(entry) : entry.offset, end = start + total
        const rc = changeFile(entry, Math.max(fdSize(entry), end), entry.content!.added(start, total), total, file => {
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
        for (const part of parts) {
          if (entry.kind === 'stdout' || entry.kind === 'stderr') output(entry.kind, part)
          else if (entry.path === CHRONOLOG_DEVICE) chronologDeviceWrite(entry, part, deviceAnswer)
        }
      }
      dv().setUint32(nwrittenPtr >>> 0, total, true)
      return ERRNO_SUCCESS
    },
    fd_pwrite: (fd: number, iovsPtr: number, iovsLen: number, offset: bigint, nwrittenPtr: number) => {
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file' || !entry.writable) return ERRNO_BADF
      if (offset < 0n || offset > BigInt(Number.MAX_SAFE_INTEGER)) return ERRNO_INVAL
      const saved = entry.offset
      entry.offset = Number(offset)
      try {
        return (wasi.fd_write as (a: number, b: number, c: number, d: number) => number)(fd, iovsPtr, iovsLen, nwrittenPtr)
      } finally { entry.offset = saved }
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
      const flushRc = flushControl(fds.get(fd))
      const closeRc = table.close(fd)
      return flushRc !== ERRNO_SUCCESS ? flushRc : closeRc
    },
    fd_sync: (fd: number) => flushControl(fds.get(fd)),
    fd_datasync: (fd: number) => flushControl(fds.get(fd)),
    fd_advise: () => ERRNO_SUCCESS,
    path_open: (dirFd: number, _dirFlags: number, pathPtr: number, pathLen: number, oflags: number, _rightsBase: bigint, _rightsInh: bigint, fdflags: number, outFdPtr: number) => {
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
        nextFd = fd + 1
        fds.set(fd, {
          kind: opened.kind, path: full, writable: opened.writable, append, offset: 0, data: new Uint8Array(0),
          ...(opened.kind === 'file' ? { content: shared.vfs.file(opened.content) } : {}),
          ...(opened.control ? { control: opened.control } : {}),
        })
        dv().setUint32(outFdPtr >>> 0, fd, true)
        return ERRNO_SUCCESS
      }
      let st = shared.vfs.stat(full)
      if (st !== null && creat && excl) return ERRNO_EXIST
      if (st === null) {
        if (!creat) return ERRNO_NOENT
        const rc = shared.vfs.writeFile(full, shared.vfs.file(new Uint8Array(0)))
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
      const content = trunc ? shared.vfs.file(new Uint8Array(0)) : shared.vfs.open(full)
      if (trunc) {
        const rc = shared.vfs.writeFile(full, content)
        if (rc !== ERRNO_SUCCESS) return rc
      }
      nextFd = fd + 1
      fds.set(fd, { kind: 'file', path: full, writable: !st.readOnly, append, offset: 0, data: new Uint8Array(0), content })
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
    path_link: () => ERRNO_NOSYS,
    path_filestat_set_times: () => ERRNO_SUCCESS,
    fd_filestat_set_times: () => ERRNO_SUCCESS,
    // A run-to-completion process can observe no later event. When nothing is ready the earliest
    // timeout elapses at once; with no timeout the wait could never end (EDEADLK).
    poll_oneoff: (inPtr: number, outPtr: number, count: number, neventsPtr: number) => {
      const ready = (fd: number) => {
        const entry = fds.get(fd)
        if (entry === undefined) return ERRNO_BADF
        return { nbytes: entry.kind === 'stdin' || entry.kind === 'file' ? Math.max(0, fdSize(entry) - entry.offset) : 0 }
      }
      const now = (clock: number) => clock === 0 ? BigInt(shared.timeMs) * 1_000_000n : BigInt(shared.fuel.used) * 1_000n
      const first = ext.poll(inPtr, outPtr, count, neventsPtr, ready, now)
      if (first.block === undefined) return first.rc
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
    // arguments, -3 over the fixed verifier budget, -4 a process proof (none is taken at present).
    // `image` is 0 (the image pinned for the journal's format) or 32 bytes naming a jet image the
    // caller has already decided to trust. The pinned verifier runs natively for a fixed charge:
    // the verdict depends on the bytes alone.
    zk_verify: (receiptPtr: number, receiptLen: number, journalPtr: number, journalLen: number, imagePtr: number) => {
      const rl = receiptLen >>> 0, jl = journalLen >>> 0, size = u8().byteLength
      if (rl === 0 || rl > 1024 * 1024 || jl > 32768 || (receiptPtr >>> 0) + rl > size || (journalPtr >>> 0) + jl > size ||
        (imagePtr !== 0 && (imagePtr >>> 0) + 32 > size)) return -2
      chargeHost(rl + jl)
      syncFuelFromWasm()
      chargeUnits(ZK_VERIFY_FUEL)
      syncFuelToWasm()
      if (isWasiProcessJournal(readMem(journalPtr, jl))) return -4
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
      const rawHash = readStr(hashPtr, hashLen)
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
      const linksRaw: unknown = linksLen > 0 ? guestJson(readStr(linksPtr, linksLen)) : []
      if (!Array.isArray(linksRaw) || !linksRaw.every((l): l is string => typeof l === 'string' && HEX64_RE.test(l))) return -2
      for (const link of linksRaw) {
        if (!shared.admittedCas.has(link)) return -3
      }
      if (bytes.byteLength > DEFAULT_CAS_MAX_CHUNK_BYTES) return -2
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
      const key = userLookupKey(n > 0 ? readStr(namePtr, n) : null, uid)
      const result = shared.lookupUser(key) ?? null
      const bytes = utf8(JSON.stringify({ ok: true, value: result }))
      chargeHost(bytes.byteLength)
      if (!shared.userReads.has(key)) shared.userReads.set(key, userLookupDigest(result))
      return writeOut(bytes, outPtr, outCap)
    },
    topic_write: (topicPtr: number, topicLen: number, reqPtr: number, reqLen: number) => {
      if (topicLen <= 0 || reqLen <= 0 || (topicPtr >>> 0) + topicLen > u8().byteLength || (reqPtr >>> 0) + reqLen > u8().byteLength) return -2
      chargeHost(topicLen + reqLen)
      const topic = readStr(topicPtr, topicLen)
      if (!shared.writesAllowed.has(topic)) return -3
      let req: unknown
      try { req = parseJson(readStr(reqPtr, reqLen)); canonicalJson(req as JsonValue) } catch { return -2 }
      if (!isRecord(req) || typeof req['command'] !== 'string' || req['command'].length === 0 || !Object.hasOwn(req, 'arguments')) return -2
      ;(shared.stagedWrites[topic] ??= []).push({ command: req['command'], arguments: req['arguments'] as JsonValue })
      return 0
    },
    log_query: (topicPtr: number, topicLen: number, qPtr: number, qLen: number, outPtr: number, outCap: number) => {
      const topic = readStr(topicPtr, topicLen)
      const query = qLen > 0 ? guestJson(readStr(qPtr, qLen)) : null
      chargeHost((topicLen >>> 0) + (qLen >>> 0))
      const ans = askTopic(topic, query)
      const bytes = utf8(JSON.stringify(ans.error !== undefined ? { ok: false, error: ans.error } : { ok: true, value: ans.value ?? null }))
      return writeOut(bytes, outPtr, outCap)
    },
    sql_query: (topicPtr: number, topicLen: number, reqPtr: number, reqLen: number, outPtr: number, outCap: number) => {
      const topic = readStr(topicPtr, topicLen) || 'db'
      if (!SQL_TOPIC_RE.test(topic)) return writeOut(utf8(JSON.stringify({ ok: false, code: 'db:invalid_topic' })), outPtr, outCap)
      const req = guestObject(readStr(reqPtr, reqLen))
      chargeHost((topicLen >>> 0) + (reqLen >>> 0))
      const ans = askTopic(topic, sqlTopicQuery({ ...req, sql: guestString(req.sql ?? '') }))
      const bytes = utf8(JSON.stringify(ans.error !== undefined ? { ok: false, error: ans.error } : { ok: true, value: ans.value ?? null }))
      return writeOut(bytes, outPtr, outCap)
    },
    sql_exec: (topicPtr: number, topicLen: number, reqPtr: number, reqLen: number) => {
      const topic = readStr(topicPtr, topicLen) || 'db'
      if (!SQL_TOPIC_RE.test(topic)) return -2
      if (!shared.writesAllowed.has(topic)) return -3
      const req = guestObject(readStr(reqPtr, reqLen))
      chargeHost((topicLen >>> 0) + (reqLen >>> 0))
      ;(shared.stagedWrites[topic] ??= []).push({ command: 'exec', arguments: req })
      return 0
    },
    source_query: (topicPtr: number, topicLen: number, reqPtr: number, reqLen: number, outPtr: number, outCap: number) => {
      const topic = readStr(topicPtr, topicLen) || 'source'
      if (!SOURCE_TOPIC_RE.test(topic)) return writeOut(utf8(JSON.stringify({ ok: false, code: 'source:invalid_topic' })), outPtr, outCap)
      const req = guestJson(readStr(reqPtr, reqLen))
      chargeHost((topicLen >>> 0) + (reqLen >>> 0))
      const ans = askTopic(topic, req)
      const bytes = utf8(JSON.stringify(ans.error !== undefined ? { ok: false, error: ans.error } : { ok: true, value: ans.value ?? null }))
      return writeOut(bytes, outPtr, outCap)
    },
    source_push: (topicPtr: number, topicLen: number, reqPtr: number, reqLen: number) => {
      const topic = readStr(topicPtr, topicLen) || 'source'
      if (!SOURCE_TOPIC_RE.test(topic)) return -2
      if (!shared.writesAllowed.has(topic)) return -3
      const req = guestObject(readStr(reqPtr, reqLen))
      chargeHost((topicLen >>> 0) + (reqLen >>> 0))
      const action = req.action === 'deleteRef' ? 'deleteRef' : 'push'
      const args: Record<string, JsonValue> = { ...req }
      delete args.action
      ;(shared.stagedWrites[topic] ??= []).push({ command: action, arguments: args })
      return 0
    },
    spawn: (reqPtr: number, reqLen: number, outPtr: number, outCap: number) => {
      if (depth >= MAX_SPAWN_DEPTH || shared.spawnCount >= MAX_SPAWN_COUNT) {
        return writeOut(utf8(JSON.stringify({ ok: false, code: 'proc:spawn_limit' })), outPtr, outCap)
      }
      const req = guestObject(readStr(reqPtr, reqLen))
      chargeHost(reqLen >>> 0)
      const targetRef = typeof req.package === 'string'
        ? Object.hasOwn(shared.packages, req.package) ? shared.packages[req.package] : undefined
        : typeof req.program === 'string' && shared.admittedCas.has(tryParseCasRef(req.program) ?? req.program)
          ? req.program
          : undefined
      if (targetRef === undefined) {
        return writeOut(utf8(JSON.stringify({ ok: false, code: 'proc:unknown_package' })), outPtr, outCap)
      }
      shared.spawnCount++
      const named = typeof req.package === 'string' ? req.package : undefined
      const childArgs = Array.isArray(req.args) ? req.args.map(guestString) : [named ?? 'child']
      const childExec = childProgram(targetRef, named ?? childArgs[0])
      if (childExec === null) return writeOut(utf8(JSON.stringify({ ok: false, code: 'proc:not_executable' })), outPtr, outCap)
      const childStdin = guestText(() => typeof req.stdinBase64 === 'string'
        ? base64ToBytes(req.stdinBase64)
        : typeof req.stdin === 'string' ? utf8(req.stdin) : new Uint8Array(0))
      const baseEnv = isRecord(req.env)
        ? Object.fromEntries(Object.entries(req.env).map(([k, v]) => [guestString(k), guestString(v)]))
        : invocation.env
      let childRes: ReturnType<typeof runSingleWasmInstance>
      // As for posix_spawn: the parent's counter holds what is left however the child ended.
      try {
        childRes = runSingleWasmInstance(shared, childExec, {
          args: childArgs,
          env: { ...childExec.defaults, ...baseEnv },
          cwd: typeof req.cwd === 'string' ? guestString(req.cwd) : invocation.cwd,
          stdin: childStdin,
        }, depth + 1, childBudget(shared, budget, childExec.maxFuel))
      } finally { syncFuelToWasm() }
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

  // Exceptions are lowered to plain Wasm, so no guest handler can catch an import's error.
  const allowExceptions = shared.descriptor.exceptions === WASI_PROC_V3_EXCEPTIONS_V1 || mod.dynamic
  const dl = deferredDynamicLinkImports()
  // What a program passed and cannot be used is its call's answer. Finding that out costs a host call and what was read of it.
  const refused = (error: GuestCallError): number => { chargeHost(error.read); return error.errno }
  const imports: WebAssembly.Imports = {
    wasi_snapshot_preview1: refusingCalls(answering(wasi), refused),
    chronolog_proc: refusingCalls(chronologProc, error => { refused(error); return -2 }),
    wasi_ext: refusingCalls(answering({ ...ext.imports, ...posixStat }), refused),
    ...(mod.dynamic ? { env: dl.env } : {}),
  }
  if (!mod.segmentsFit) throw new WasiGuestTrap()
  // Hash the actual metered module, including the memory cap. Only give the
  // local engine a copy so it cannot modify the canonical audit's input. A dynamic main, whether
  // the run's own program or a child, always runs here: the linker needs the instance's own table
  // and memory, which an engine's instance does not expose, and the run is the same either way.
  const linked = mod.dynamic ? completeWasiImports(v3Module(mod), imports) : imports
  const inst = shared.instantiate === undefined || mod.dynamic
    ? instantiateChecked(v3Module(mod), linked)
    : shared.instantiate(mod.bytes.slice(), linked, mod.engineHash ??= bytesToHex(sha256Sync(mod.bytes)))
  const exports = inst.exports as Record<string, unknown>
  runtime.memory = exports.memory as WebAssembly.Memory
  guest.exported = exports.memory
  runtime.fuelGlobal = exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
  runtime.depthGlobal = exports[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global
  syncFuelToWasm()
  const parentSync = shared.syncFuel, parentCharge = shared.charge
  shared.syncFuel = syncFuelToWasm
  shared.charge = chargeHost
  runtime.depthGlobal.value = 0
  if (mod.dynamic) {
    const linker = new DynamicLinker({
      readFile: path => {
        const st = shared.vfs.stat(path)
        if (st === null || st.kind !== 'file') return null
        if (st.size > WASM_ENGINE_LIMITS.module_size) throw new DynamicLinkError(`${path}: file too large`)
        chargeHost(st.size)
        const bytes = readable(() => shared.vfs.open(path).bytes())
        if (typeof bytes === 'number') throw new DynamicLinkError(`${path}: input/output error`)
        return bytes
      },
      // wasi-libc keeps the working directory itself; a relative path is relative to the first one.
      cwd: () => invocation.cwd,
      libraryPath: () => (invocation.env.LD_LIBRARY_PATH ?? '').split(':').filter(dir => dir !== ''),
      charge: bytes => chargeHost(bytes),
      // A library shares the process's memory, so it counts toward the process's maximum.
      compile: side => compileWasiSideModule(side, program.memory, shared.builds),
      compiled: () => { throw new Error('WASI_PROC_V3_DYNAMIC_RESTORE') },
      callGuest: call => call(),
    }, inst)
    dl.bind(linker)
  }

  let exitCode = 0
  let signal: number | undefined
  try {
    try {
      const start = exports._start
      if (typeof start !== 'function') throw new WasmModuleRejectedError('missing_start_export')
      ;(start as () => void)()
      syncFuelFromWasm()
    } catch (err) {
      if (err instanceof WasiExitSignal) {
        exitCode = err.code
      } else if (err instanceof PendingProcQueryError || err instanceof ZkVerifierPendingError || err instanceof MissingDependencyError || err instanceof PendingWasmCompileError ||
          err instanceof FuelExhaustedError || err instanceof ProgramFuelLimitError || err instanceof TooManyQueriesError || err instanceof WasmStackExhaustedError || err instanceof WasmModuleRejectedError || err instanceof HostFaultError) {
        throw err
      } else {
        // The host could not grow the memory below the program's maximum: its own fault, never an outcome.
        if ((exports[WASM_GROW_REFUSED_GLOBAL_EXPORT] as WebAssembly.Global).value !== 0) {
          throw new HostFaultError('wasi: the host refused to grow memory below the program maximum', { cause: err })
        }
        syncFuelFromWasm()
        const remaining = runtime.fuelGlobal.value as bigint
        if (remaining < 0n || (!allowExceptions && remaining === 0n)) throw exhausted()
        if ((runtime.depthGlobal.value as number) > WASM_MAX_CALL_DEPTH) throw new WasmStackExhaustedError()
        // Every trap under `_start` counts as the program's. A host call that runs Wasm of ours has to
        // catch its traps there and name them, or the program is recorded as crashed for our mistake.
        if (err instanceof WebAssembly.RuntimeError) throw new WasiGuestTrap()
        throw err
      }
    }
  } catch (err) {
    // This program used its own budget (or a child that shared it did): it stops with SIGXCPU and
    // its parent goes on. A budget it shares with its parent is the parent's to end.
    if (!(err instanceof ProgramFuelLimitError) || !budget.own) throw err
    signal = SIGXCPU
  } finally { shared.syncFuel = parentSync; shared.charge = parentCharge }
  for (const entry of fds.values()) flushControl(entry)
  return {
    exitCode, ...(signal === undefined ? {} : { signal }),
    stdout: joinBytes(stdoutChunks), stderr: joinBytes(stderrChunks), overflow: stdoutTotal > MAX_STDIO_BYTES || stderrTotal > MAX_STDIO_BYTES,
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

/** What a run wrote so far, and the store it began with (`PureMemo.holders`). */
interface RunWrites { readonly hashes: ReadonlySet<string>; readonly store: object }

type WasiProcV3RunResult = {
  readonly output: JsonValue
  readonly reads: WasiProcV3Reads
  /** For a quantum of a resident program: the memory pages it touched (advice, never in the output). */
  readonly workingSet?: QuantumWorkingSet
}

async function runWasiProcV3(options: ExecuteWasiProcV3Options, builds: RunBuilds | undefined, writes: RunWrites | undefined): Promise<WasiProcV3RunResult> {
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
    const memo = pureMemo(memoKey)
    if (memo !== undefined && await holdMemoContent(cas, memo)) { perfCount('wasi-proc-v3.memo-hit'); return memo.result }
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
    // A program a resident process spawns, from a package or a file.
    // Its package's limits apply as in a one-shot run.
    const child = (source: string, program: ProgramSource, defaults: Readonly<Record<string, string>>, limits?: ChronologProgramLimits) => {
      const memory = wasiProgramMemory(descriptor, limits)
      const mod = compileV3Module(source, program, memory, descriptor.exceptions === WASI_PROC_V3_EXCEPTIONS_V1, builds)
      return {
        module: v3Module(mod), defaults,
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
        const exec = resolveExecutable(cas, effectivePackages[name]!, readPart, name)
        return child(exec.wasmHash, exec.program, exec.toolEnv ?? {}, exec.limits)
      },
      compileChild: bytes => child(computeBlobDagHash(bytes), inHand(bytes), {}),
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
    if (memoKey !== undefined && qRes.reads.pure && partition === 'public') await storePureWasiProcV3Memo(memoKey, qRes, cas, partition, writes)
    return qRes
  }
  const args = Array.isArray(inputs.args) ? inputs.args.map(String) : []
  const env: Record<string, string> = isRecord(inputs.env)
    ? Object.fromEntries(Object.entries(inputs.env).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)]))
    : {}
  const cwd = typeof inputs.cwd === 'string' && inputs.cwd.startsWith('/') ? inputs.cwd : '/mnt'
  const inputStdin = (): Uint8Array => typeof inputs.stdinBase64 === 'string'
    ? base64ToBytes(inputs.stdinBase64)
    : typeof inputs.stdin === 'string' ? utf8(inputs.stdin) : new Uint8Array(0)
  let stdin: Uint8Array
  try {
    for (const text of [...args, ...Object.entries(env).flat(), cwd]) utf8(text)
    stdin = inputStdin()
  } catch (error) {
    // Text that has no UTF-8, or no base64: whoever asked for the run passed it
    if (!(error instanceof CanonicalError)) throw error
    return { output: { rejected: 'wasi:invalid_input' }, reads: { entries: {}, dirs: {}, log: [], pure: true } }
  }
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
    const queries = new QueriesAhead()
    const contentAhead = new ContentAhead(cas)
    let attempt = queries.attempt(false)
    const treeRoot = wasiDriveRoot(context)

    const release = cas.retainReads({ wholeTrees: true })
    const hydrated = new Set<string>()
    // Resolve once per invocation, including synchronous restarts after a CAS/query fault.
    // The per-invocation cache does not confer any cross-log or cross-partition grants.
    const programs = new Map<string, ResolvedProgram | NotAProgramError>()
    const onMissing = (hash: string, parent?: string): never => { throw new MissingDependencyError(hash, 'cas', parent) }
    const resolveProgram = (ref: string, bin?: string): ResolvedProgram => {
      const key = ref + '\0' + (bin ?? '')
      const cached = programs.get(key)
      if (cached instanceof NotAProgramError) throw cached
      if (cached !== undefined) return cached
      // No program is loaded for a run that only looks what it might ask
      if (attempt.past) throw new PendingProcQueryError('$ahead', null)
      let resolved: ResolvedProgram
      try {
        const exec = resolveExecutable(cas, ref, readPart, bin)
        options.observer?.program?.({
          ref, bin: bin ?? '', wasmHash: exec.wasmHash, bytes: exec.program.read(), toolEnv: exec.toolEnv ?? {},
          ...(exec.limits === undefined ? {} : { limits: exec.limits }),
        })
        const memory = wasiProgramMemory(descriptor, exec.limits)
        resolved = {
          mod: compiledFor(descriptor, exec.wasmHash, exec.program, memory, builds),
          defaults: exec.toolEnv ?? {},
          memory,
          ...(exec.limits?.maxFuel === undefined ? {} : { maxFuel: exec.limits.maxFuel }),
        }
      } catch (error) {
        if (error instanceof NotAProgramError && programs.size < MAX_COMPILED_CACHE) programs.set(key, error)
        throw error
      }
      if (programs.size < MAX_COMPILED_CACHE) programs.set(key, resolved)
      return resolved
    }
    // Compiled on the first `zk_verify` (`ZkVerifierPendingError`), never for a run that makes none
    let zkVerifier: WasiProcessReceiptVerifier | undefined
    try {
      // What a run stops for says what this device holds, never what the run is. Content it lacked is
      // progress each time; a compile may be repeated when its module was dropped in between.
      let lost = { hash: '', times: 0 }
      for (let compiles = 0; compiles < MAX_STOPS;) {
        const fuel = new FuelMeter(maxFuel)
        // A proof's witness is what one attempt read: none goes on past a question then
        const ahead = attempt = queries.attempt(options.observer === undefined)
        const repeated = new RepeatedQueries(fuel)
        const content = partition === 'public' ? undefined : new RunContent(contentAhead, repeated, async query => {
          if (queryTopic === undefined) throw new Error('PROC_TOPIC_QUERY_UNAVAILABLE:$content')
          return queryTopic('$content', query)
        })
        const admittedCas = new Set<string>([
          ...contentResourceHashes([inputs, context, descriptor]),
        ])
        const vfs = new DemandVfs({
          cas,
          partition: readPart,
          treeRoot,
          packages: effectivePackages,
          pathInodes: inputs.packageInodes === 'path-v1',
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
        }
        if (descriptor.queriesLog === true) {
          const cfsHints = isRecord(inputs.chronologFs) ? inputs.chronologFs : {}
          vfs.setChronologFs(new ChronologFs({
            cas,
            partition: readPart,
            content,
            charge: bytes => { shared.charge(bytes) },
            timeMs,
            queriesLog: true,
            askTopic: (topic, query) => askSharedTopic(shared, topic, query),
            canWrite: topic => shared.writesAllowed.has(topic),
            stageWrites: (topic, writes) => {
              ;(shared.stagedWrites[topic] ??= []).push(...writes)
              return ERRNO_SUCCESS
            },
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
          const exec = resolveProgram(descriptor.program, args[0])
          // The root program compiles before the run starts, not by stopping it
          if (instantiate === undefined || exec.mod.dynamic) await compileV3Async(exec.mod)
          let res: ReturnType<typeof runSingleWasmInstance>
          try {
            res = runSingleWasmInstance(shared, exec, { args, env: { ...exec.defaults, ...env }, cwd, stdin }, 0, childBudget(shared, RUN_BUDGET, exec.maxFuel))
          } catch (error) {
            if (!(error instanceof MissingDependencyError) && !(error instanceof PendingProcQueryError) && !(error instanceof ZkVerifierPendingError) && !(error instanceof PendingWasmCompileError)) options.observer?.reads?.(readsSoFar(vfs, shared))
            throw error
          }
          if (ahead.past) { await answer(); continue }
          // The program used the budget its package sets: the run ends as when the run's fuel is out.
          if (res.signal !== undefined) {
            const reads = readsSoFar(vfs, shared)
            options.observer?.reads?.(reads)
            return { output: { rejected: 'wasi:fuel_exhausted' }, reads }
          }
          const blobs: StagedContent[] = []
          let drive: StagedContent[] = []
          const commands = vfs.stagedVfsCommands(drive)
          await vfs.flushChronologWrites(blobs)
          const reads = readsSoFar(vfs, shared)
          const cwdFile = vfs.tmpNodes.get('/.chronolog_cwd')?.file
          // A path is short (PATH_MAX)
          const rawCwd = cwdFile !== undefined && cwdFile.byteLength <= 4096 ? (recordedText(cwdFile.bytes()) ?? '').trim() : ''
          const finalCwd = rawCwd.startsWith('/') ? (normPath(rawCwd) ?? undefined) : undefined
          let output: WasiProcV3Output = {
            exitCode: res.exitCode,
            stdout: recordedText(res.stdout) ?? '',
            stderr: recordedText(res.stderr) ?? '',
            ...(finalCwd !== undefined ? { cwd: finalCwd } : {}),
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
          if (memoKey !== undefined && instantiate === undefined && reads.pure && (partition === 'public' || blobs.length === 0)) {
            await storePureWasiProcV3Memo(memoKey, result, cas, partition, writes)
          }
          return result
        } catch (err) {
          // Whatever became of an attempt that went on past a question, it is not the run's
          if (ahead.past) { await answer(); continue }
          if (err instanceof PendingContentError) { await err.fetch(); continue }
          if (err instanceof MissingDependencyError) {
            lost = { hash: err.hash, times: err.hash === lost.hash ? lost.times + 1 : 1 }
            if (lost.times > MAX_LOSSES || !await loadWasiFault(cas, err, readPart, hydrated)) throw err
            continue
          }
          if (err instanceof ZkVerifierPendingError && zkVerifier === undefined && options.zkVerifier !== undefined) {
            const source = options.zkVerifier
            zkVerifier = await wasiProcessReceiptVerifier(typeof source === 'function' ? await source() : source)
            continue
          }
          if (err instanceof PendingWasmCompileError) {
            perfCount('wasi-proc-v3.compile-restart')
            await err.compile()
            compiles++
            continue
          }
          if (err instanceof TooManyQueriesError) return { output: { rejected: 'wasi:too_many_queries' }, reads: readsSoFar(vfs, shared) }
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
    // What an engine refuses is a fact of the device. Only the canonical run says that a program is
    // no program, so that answer is always checked, whatever the sample rate.
    const refused = isRecord(candidate.output) && isModuleRejection(candidate.output.rejected)
    if (refused || jetRegistry!.shouldAudit(drvHash ?? intentId)) {
      jetRegistry!.recordAudit()
      const oracle = await runCanonical()
      if (canonicalJson(candidate as unknown as JsonValue) !== canonicalJson(oracle as unknown as JsonValue)) {
        jetRegistry!.recordDivergence(jet, 'wasi-proc-v3 differential mismatch')
        return oracle
      }
    }
    if (memoKey !== undefined && partition === 'public' && candidate.reads.pure) await storePureWasiProcV3Memo(memoKey, candidate, cas, partition, writes)
    return candidate
  }

  return runCanonical()
}
