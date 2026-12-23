import { assertWasmCompilable } from './wasm-compile-budget.js'
import { assertKnownOptions, bytesToHex, concatBytes, getOwn, optionKeys, sha256Sync, utf8, compareEntryKeys, compileWasm, instantiateWasmAsync, setOwn } from '@chronolog/canonical'
import { isJetOutcome, USAGE_COUNTER_KINDS, type HostCapabilityProfile, type JetRegistry, type MeteringPolicy, type UsageCounterKind, type UsageVector } from '@chronolog/kernel'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import {
  casRef,
  decodePackageNode,
  decodeTreeNode,
  MerklePageFile,
  normalizePosixPath,
  parseCasRef,
  putBlobDag,
  putTreeDag,
  readBlobDag,
  tryParseCasRef,
  type CasPartition,
  type ChronologDerivationNode,
  type ContentAddressedStore,
  type MerklePageSize,
} from '@chronolog/records'
import type { DerivationRunner } from './derivation.js'
import { WasiProcessRejectedError } from './wasi-process-errors.js'
import { HostFaultError } from './sandbox-errors.js'
import { visitWasmFunctionImports } from './wasm-instrumentation.js'
import {
  ALLOWED_PAGES_IMPORTS,
  FuelMeter,
  FuelExhaustedError,
  instrumentWasmModule,
  PAGES_IMPORT_MODULE,
  validateMeteringPolicy,
  WASM_DEPTH_GLOBAL_EXPORT,
  WASM_GROW_REFUSED_GLOBAL_EXPORT,
  WASM_FUEL_GLOBAL_EXPORT,
  WASM_MAX_CALL_DEPTH,
  WasmStackExhaustedError,
} from './wasm-sandbox.js'
import { outOfFrames } from './wasm-instrumentation.js'

/** Paths as the module names them (U+FEFF at the start is part of the name). */
const pathText = new TextDecoder('utf-8', { ignoreBOM: true })

const ERRNO_SUCCESS = 0
const ERRNO_BADF = 8
const ERRNO_INVAL = 28
const ERRNO_NOENT = 44
const ERRNO_NOSYS = 52
const ERRNO_ROFS = 69

const FILETYPE_DIRECTORY = 3
const FILETYPE_REGULAR_FILE = 4

class WasiExit extends Error {
  readonly code: number
  constructor(code: number) {
    super(`WASI_EXIT:${code}`)
    this.code = code
  }
}

interface VirtualFd {
  readonly kind: 'stdio' | 'preopen' | 'file'
  readonly path: string
  readonly writable: boolean
  offset: number
  data: Uint8Array
  append?: boolean
}

export interface WasiCasRunnerOptions {
  /**
   * Static precompiled `WebAssembly.Module` instances keyed by lowercase 64-hex WASM blob hash
   * (or `cas:sha256-<hex>`). Required on Cloudflare Workers (`workerd`), which forbid dynamic
   * `WebAssembly.compile(bytes)`. Every precompiled module MUST already be instrumented via
   * `compileInstrumentedWasiModule()` (exporting `__chronolog_fuel` and `__chronolog_depth`).
   */
  readonly precompiledModules?: Readonly<Record<string, WebAssembly.Module>>
}
const WASI_CAS_RUNNER_OPTIONS = optionKeys<WasiCasRunnerOptions>()(['precompiledModules'])

/**
 * Instrument a WASI (`wasi_snapshot_preview1`) WASM binary with Chronolog's deterministic fuel,
 * call-depth, and NaN-canonicalization pass, clamp its linear memory to `maxMemoryBytes` (the
 * derivation's `limits.maxMemoryBytes`, so `memory.grow` fails at the same size everywhere), and
 * compile it to a `WebAssembly.Module` suitable for `createWasiCasRunner({ precompiledModules })`
 * (including Cloudflare Workers).
 */
export async function compileInstrumentedWasiModule(
  wasmBytes: Uint8Array,
  options: { readonly maxMemoryBytes: number },
): Promise<WebAssembly.Module> {
  const instrumented = instrumentWasmModule(wasmBytes, { allowWasiImports: true, memoryMaxBytes: options.maxMemoryBytes, fixedMemories: true })
  assertWasmCompilable(instrumented.bytes)
  const mod = await compileWasm(instrumented.bytes, 'wasi-cas')
  for (const imp of WebAssembly.Module.imports(mod)) {
    if (imp.module !== 'wasi_snapshot_preview1') {
      throw new Error(`WASI_DISALLOWED_HOST_IMPORT:${imp.module}.${imp.name}`)
    }
  }
  return mod
}

/**
 * Reference pure, deterministic `wasi-cas-v1` runner (`wasi_snapshot_preview1` over CAS VFS).
 *
 * Works identically in Node.js, Browsers, and Cloudflare Workers (zero `node:wasi` required):
 * - Mounts every named input (salted inputs opened by the evaluator) (`chronolog-tree/v1` or `chronolog-blob/v1`) read-only at `/inputs/<name>/...`
 * - Provides a deterministic writable `/out/` directory; on clean `proc_exit(0)`, packs `/out/...`
 *   into a canonical `chronolog-tree/v1` CAS node (or single `chronolog-blob/v1` if only `/out/output` exists).
 * - Strips ALL ambient non-determinism: `clock_time_get` returns 0, `random_get` traps,
 *   `environ_get` exposes ONLY canonical `CHRONOLOG_ARGS=<canonicalJson(drv.params)>`, zero host fs/network.
 * - Supports static precompiled `WebAssembly.Module` injection (`precompiledModules`) for Cloudflare Workers
 *   and checks `drv.limits.maxMemoryBytes` against the module's exported memory.
 */
export function createWasiCasRunner(options: WasiCasRunnerOptions = {}): DerivationRunner {
  assertKnownOptions(options, WASI_CAS_RUNNER_OPTIONS, 'createWasiCasRunner')
  const compiledCache = new Map<string, WebAssembly.Module>()
  const precompiledByHash = new Set<string>()
  if (options.precompiledModules !== undefined) {
    for (const [k, mod] of Object.entries(options.precompiledModules)) {
      const h = k.startsWith('cas:sha256-') ? k.slice('cas:sha256-'.length) : k
      compiledCache.set(h, mod)
      precompiledByHash.add(h)
    }
  }

  return async (
    drv: ChronologDerivationNode,
    inputs: Readonly<Record<string, string>>,
    cas: ContentAddressedStore,
    partition: CasPartition,
  ): Promise<string> => {
    const builderHash = parseCasRef(drv.fn)
    // Dynamically compiled modules are clamped to this derivation's memory limit, so cache per limit.
    const cacheKeyOf = (hash: string): string => precompiledByHash.has(hash) ? hash : `${hash}:${String(drv.limits.maxMemoryBytes)}`
    // When the host provides a precompiled instrumented module keyed by `drv.fn`, skip fetching
    // the raw `.wasm` binary from CAS (essential for static WinterCG / Cloudflare Workers hosts).
    let wasmHash = builderHash
    let wasmBytes: Uint8Array | null = null
    if (!compiledCache.has(cacheKeyOf(builderHash))) {
      const builderNode = await cas.get(builderHash, partition)
      if (builderNode === null) throw new Error(`WASI_BUILDER_MISSING:${drv.fn}`)

      // Builder can be a raw .wasm blob OR a chronolog-pkg/v1 with `wasm.entry`
      try {
        const pkg = decodePackageNode(builderNode.bytes, builderNode.links)
        const entryPath = pkg.wasm?.entry ?? pkg.exports['.']
        const entryRef = entryPath === undefined ? undefined : getOwn(pkg.files, entryPath)
        if (entryRef === undefined) {
          throw new Error(`WASI_BUILDER_ENTRY_MISSING:${drv.fn}`)
        }
        wasmHash = parseCasRef(entryRef)
        if (!compiledCache.has(cacheKeyOf(wasmHash))) {
          wasmBytes = await readBlobDag(cas, wasmHash, partition)
        }
      } catch (err) {
        if (err instanceof Error && err.message.startsWith('WASI_BUILDER_')) throw err
        wasmBytes = await readBlobDag(cas, builderHash, partition)
      }
      if (!compiledCache.has(cacheKeyOf(wasmHash)) && wasmBytes === null) {
        throw new Error(`WASI_BUILDER_BYTES_MISSING:${wasmHash}`)
      }
    }

    // 1. Hydrate read-only virtual filesystem from drv.inputs
    const roFiles = new Map<string, Uint8Array>()
    for (const [inputName, ref] of Object.entries(inputs).sort(compareEntryKeys)) {
      const inputHash = parseCasRef(ref)
      const node = await cas.get(inputHash, partition)
      if (node === null) throw new Error(`WASI_INPUT_MISSING:${inputName}:${ref}`)
      let loadedTree = false
      try {
        const tree = decodeTreeNode(node.bytes, node.links)
        for (const [relPath, fileRef] of Object.entries(tree.entries)) {
          const fBytes = await readBlobDag(cas, parseCasRef(fileRef), partition)
          if (fBytes === null) throw new Error(`WASI_INPUT_FILE_MISSING:${relPath}`)
          roFiles.set(`inputs/${normalizePosixPath(inputName)}/${normalizePosixPath(relPath)}`, fBytes)
        }
        loadedTree = true
      } catch (err) {
        if (err instanceof Error && err.message.startsWith('WASI_INPUT_')) throw err
      }
      if (!loadedTree) {
        const fBytes = await readBlobDag(cas, inputHash, partition)
        if (fBytes === null) throw new Error(`WASI_INPUT_BYTES_MISSING:${inputName}`)
        roFiles.set(`inputs/${normalizePosixPath(inputName)}`, fBytes)
      }
    }

    const outFiles = new Map<string, Uint8Array>()
    const dataOf = (entry: VirtualFd): Uint8Array => entry.kind === 'file' && entry.writable ? outFiles.get(entry.path.slice('out/'.length))! : entry.data
    const fds = new Map<number, VirtualFd>([
      [0, { kind: 'stdio', path: '/dev/stdin', writable: false, offset: 0, data: new Uint8Array(0) }],
      [1, { kind: 'stdio', path: '/dev/stdout', writable: true, offset: 0, data: new Uint8Array(0) }],
      [2, { kind: 'stdio', path: '/dev/stderr', writable: true, offset: 0, data: new Uint8Array(0) }],
      [3, { kind: 'preopen', path: '/', writable: true, offset: 0, data: new Uint8Array(0) }],
    ])
    let nextFd = 4
    const memBox: { current: WebAssembly.Memory | null } = { current: null }

    const argsList = [utf8('chronolog-wasi-builder\0')]
    const envList = [utf8(`CHRONOLOG_ARGS=${canonicalJson(drv.params as JsonValue)}\0`)]

    const memView = (): DataView => new DataView(memBox.current!.buffer)
    const memU8 = (): Uint8Array => new Uint8Array(memBox.current!.buffer)

    const resolvePath = (dirPath: string, rawRel: string): string | null => {
      const cleaned = rawRel.replace(/^\/+/u, '')
      const base = dirPath === '/' ? '' : dirPath.replace(/^\/+|\/+$/gu, '')
      const joined = base.length > 0 ? `${base}/${cleaned}` : cleaned
      try { return normalizePosixPath(joined) } catch { return null }
    }

    const wasiImports = {
      args_sizes_get(argcPtr: number, argvBufSizePtr: number): number {
        const dv = memView()
        dv.setUint32(argcPtr, argsList.length, true)
        dv.setUint32(argvBufSizePtr, argsList.reduce((s, a) => s + a.byteLength, 0), true)
        return ERRNO_SUCCESS
      },
      args_get(argvPtr: number, argvBufPtr: number): number {
        const dv = memView(); const u8 = memU8()
        let bufOff = argvBufPtr
        for (let i = 0; i < argsList.length; i++) {
          dv.setUint32(argvPtr + i * 4, bufOff, true)
          u8.set(argsList[i]!, bufOff)
          bufOff += argsList[i]!.byteLength
        }
        return ERRNO_SUCCESS
      },
      environ_sizes_get(countPtr: number, bufSizePtr: number): number {
        const dv = memView()
        dv.setUint32(countPtr, envList.length, true)
        dv.setUint32(bufSizePtr, envList.reduce((s, e) => s + e.byteLength, 0), true)
        return ERRNO_SUCCESS
      },
      environ_get(envPtr: number, envBufPtr: number): number {
        const dv = memView(); const u8 = memU8()
        let bufOff = envBufPtr
        for (let i = 0; i < envList.length; i++) {
          dv.setUint32(envPtr + i * 4, bufOff, true)
          u8.set(envList[i]!, bufOff)
          bufOff += envList[i]!.byteLength
        }
        return ERRNO_SUCCESS
      },
      clock_time_get(_id: number, _precision: bigint, timePtr: number): number {
        memView().setBigUint64(timePtr, 0n, true)
        return ERRNO_SUCCESS
      },
      clock_res_get(_id: number, resPtr: number): number {
        memView().setBigUint64(resPtr, 1_000_000n, true)
        return ERRNO_SUCCESS
      },
      random_get(): number {
        throw new Error('WASI_NONDETERMINISTIC_RANDOM')
      },
      proc_exit(code: number): never {
        throw new WasiExit(code)
      },
      fd_prestat_get(fd: number, bufPtr: number): number {
        const entry = fds.get(fd)
        if (entry === undefined || entry.kind !== 'preopen') return ERRNO_BADF
        const dv = memView()
        dv.setUint8(bufPtr, 0) // preopentype::dir
        dv.setUint32(bufPtr + 4, utf8(entry.path).byteLength, true)
        return ERRNO_SUCCESS
      },
      fd_prestat_dir_name(fd: number, pathPtr: number, pathLen: number): number {
        const entry = fds.get(fd)
        if (entry === undefined || entry.kind !== 'preopen') return ERRNO_BADF
        const bytes = utf8(entry.path)
        if (bytes.byteLength > pathLen) return ERRNO_INVAL
        memU8().set(bytes, pathPtr)
        return ERRNO_SUCCESS
      },
      path_open(
        dirFd: number,
        _dirFlags: number,
        pathPtr: number,
        pathLen: number,
        oflags: number,
        _rightsBase: bigint,
        _rightsInheriting: bigint,
        fdFlags: number,
        outFdPtr: number,
      ): number {
        const dir = fds.get(dirFd)
        if (dir === undefined || dir.kind !== 'preopen') return ERRNO_BADF
        const rawPath = pathText.decode(memU8().subarray(pathPtr, pathPtr + pathLen))
        const norm = resolvePath(dir.path, rawPath)
        if (norm === null) return ERRNO_INVAL
        const wantsCreate = (oflags & 1) !== 0
        const wantsTrunc = (oflags & 8) !== 0

        if (norm.startsWith('out/')) {
          const outKey = norm.slice('out/'.length)
          if (outKey.length === 0) return ERRNO_INVAL
          const existing = outFiles.get(outKey)
          if (existing === undefined && !wantsCreate) return ERRNO_NOENT
          const initial = wantsTrunc || existing === undefined ? new Uint8Array(0) : existing
          outFiles.set(outKey, initial)
          const fd = nextFd++
          fds.set(fd, { kind: 'file', path: norm, writable: true, offset: 0, append: (fdFlags & 1) !== 0, data: new Uint8Array(0) })
          memView().setUint32(outFdPtr, fd, true)
          return ERRNO_SUCCESS
        }

        if (wantsCreate || wantsTrunc) return ERRNO_ROFS
        const data = roFiles.get(norm)
        if (data === undefined) return ERRNO_NOENT
        const fd = nextFd++
        fds.set(fd, { kind: 'file', path: norm, writable: false, offset: 0, data })
        memView().setUint32(outFdPtr, fd, true)
        return ERRNO_SUCCESS
      },
      fd_read(fd: number, iovsPtr: number, iovsLen: number, nreadPtr: number): number {
        const entry = fds.get(fd)
        if (entry === undefined || entry.kind === 'preopen') return ERRNO_BADF
        const dv = memView(); const u8 = memU8()
        let total = 0
        for (let i = 0; i < iovsLen; i++) {
          const ptr = dv.getUint32(iovsPtr + i * 8, true)
          const len = dv.getUint32(iovsPtr + i * 8 + 4, true)
          const data = dataOf(entry)
          const avail = Math.max(0, data.byteLength - entry.offset)
          const toRead = Math.min(len, avail)
          if (toRead > 0) {
            u8.set(data.subarray(entry.offset, entry.offset + toRead), ptr)
            entry.offset += toRead
            total += toRead
          }
        }
        dv.setUint32(nreadPtr, total, true)
        return ERRNO_SUCCESS
      },
      fd_write(fd: number, iovsPtr: number, iovsLen: number, nwrittenPtr: number): number {
        const entry = fds.get(fd)
        if (entry === undefined || entry.kind === 'preopen') return ERRNO_BADF
        if (!entry.writable) return ERRNO_ROFS
        const dv = memView(); const u8 = memU8()
        let total = 0
        for (let i = 0; i < iovsLen; i++) {
          const ptr = dv.getUint32(iovsPtr + i * 8, true)
          const len = dv.getUint32(iovsPtr + i * 8 + 4, true)
          const slice = u8.slice(ptr, ptr + len)
          const current = dataOf(entry)
          const offset = entry.append === true ? current.length : entry.offset
          const end = offset + slice.length
          let data = current
          if (end > current.length) {
            // With room to spare, or a file written in many pieces is copied once for each of them
            if (current.byteOffset === 0 && current.buffer.byteLength >= end) data = new Uint8Array(current.buffer, 0, end)
            else {
              data = new Uint8Array(new ArrayBuffer(Math.max(end, 2 * current.length)), 0, end)
              data.set(current)
            }
          }
          data.set(slice, offset)
          if (entry.kind === 'file') outFiles.set(entry.path.slice('out/'.length), data)
          else entry.data = data
          entry.offset = end
          total += slice.length
        }
        dv.setUint32(nwrittenPtr, total, true)
        return ERRNO_SUCCESS
      },
      fd_fdstat_get(fd: number, statPtr: number): number {
        const entry = fds.get(fd)
        if (entry === undefined) return ERRNO_BADF
        const dv = memView()
        dv.setUint8(statPtr, entry.kind === 'preopen' ? FILETYPE_DIRECTORY : FILETYPE_REGULAR_FILE)
        dv.setUint16(statPtr + 2, 0, true)
        dv.setBigUint64(statPtr + 8, 0xffffffffffffffffn, true)
        dv.setBigUint64(statPtr + 16, 0xffffffffffffffffn, true)
        return ERRNO_SUCCESS
      },
      fd_filestat_get(fd: number, bufPtr: number): number {
        const entry = fds.get(fd)
        if (entry === undefined) return ERRNO_BADF
        const dv = memView()
        memU8().fill(0, bufPtr, bufPtr + 64)
        dv.setBigUint64(bufPtr, 0n, true) // dev
        dv.setBigUint64(bufPtr + 8, BigInt(fd), true) // ino
        dv.setUint8(bufPtr + 16, entry.kind === 'preopen' ? FILETYPE_DIRECTORY : FILETYPE_REGULAR_FILE)
        dv.setBigUint64(bufPtr + 24, 1n, true) // nlink
        dv.setBigUint64(bufPtr + 32, entry.kind === 'file' ? BigInt(dataOf(entry).byteLength) : 0n, true) // size
        // atim, mtim, ctim all pinned to 0n for strict determinism
        return ERRNO_SUCCESS
      },
      fd_close(fd: number): number {
        if (fd <= 3 || !fds.has(fd)) return ERRNO_BADF
        fds.delete(fd)
        return ERRNO_SUCCESS
      },
      fd_seek(): number { return ERRNO_NOSYS },
      path_create_directory(): number { return ERRNO_SUCCESS },
      path_filestat_get(): number { return ERRNO_NOSYS },
    }

    const fromPrecompiled = precompiledByHash.has(wasmHash)
    const cacheKey = cacheKeyOf(wasmHash)
    let mod = compiledCache.get(cacheKey)
    if (mod === undefined) {
      if (wasmBytes === null) throw new Error(`WASI_BUILDER_BYTES_MISSING:${wasmHash}`)
      mod = await compileInstrumentedWasiModule(wasmBytes, { maxMemoryBytes: drv.limits.maxMemoryBytes })
      compiledCache.set(cacheKey, mod)
    } else if (fromPrecompiled) {
      // Static precompiled modules MUST carry Chronolog's fuel & depth instrumentation exports
      // so static hosts (workerd) enforce identical termination bounds to dynamic hosts!
      const exportNames = new Set(WebAssembly.Module.exports(mod).map(e => e.name))
      if (!exportNames.has(WASM_FUEL_GLOBAL_EXPORT) || !exportNames.has(WASM_DEPTH_GLOBAL_EXPORT)) {
        throw new Error(`WASI_UNINSTRUMENTED_PRECOMPILED_MODULE:${wasmHash}`)
      }
      for (const imp of WebAssembly.Module.imports(mod)) {
        if (imp.module !== 'wasi_snapshot_preview1') {
          throw new Error(`WASI_DISALLOWED_HOST_IMPORT:${imp.module}.${imp.name}`)
        }
      }
    }

    const instance = await instantiateWasmAsync(mod, { wasi_snapshot_preview1: wasiImports })
    const exp = instance.exports
    if (!(exp.memory instanceof WebAssembly.Memory)) throw new Error('WASI_MEMORY_EXPORT_REQUIRED')
    if (exp.memory.buffer.byteLength > drv.limits.maxMemoryBytes) {
      throw new Error(`WASI_MEMORY_LIMIT_EXCEEDED:${String(exp.memory.buffer.byteLength)}>${String(drv.limits.maxMemoryBytes)}`)
    }
    if (typeof exp._start !== 'function') throw new Error('WASI_START_EXPORT_REQUIRED')
    memBox.current = exp.memory

    const fuelGlobal = exp[WASM_FUEL_GLOBAL_EXPORT] instanceof WebAssembly.Global ? exp[WASM_FUEL_GLOBAL_EXPORT] : null
    const depthGlobal = exp[WASM_DEPTH_GLOBAL_EXPORT] instanceof WebAssembly.Global ? exp[WASM_DEPTH_GLOBAL_EXPORT] : null
    if (fuelGlobal !== null) fuelGlobal.value = BigInt(Math.max(1, drv.limits.maxFuel))
    if (depthGlobal !== null) depthGlobal.value = 0

    try {
      ;(exp._start as () => void)()
    } catch (err) {
      if (err instanceof WasiExit) {
        if (err.code !== 0) throw new Error(`WASI_NONZERO_EXIT:${err.code}`, { cause: err })
      } else if (fuelGlobal !== null && typeof fuelGlobal.value === 'bigint' && fuelGlobal.value < 0n) {
        throw new Error(`WASI_FUEL_EXHAUSTED:${String(drv.limits.maxFuel)}`, { cause: err })
      } else {
        throw err
      }
    }
    if (exp.memory.buffer.byteLength > drv.limits.maxMemoryBytes) {
      throw new Error(`WASI_MEMORY_LIMIT_EXCEEDED:${String(exp.memory.buffer.byteLength)}>${String(drv.limits.maxMemoryBytes)}`)
    }

    // Check output files
    if (outFiles.size === 0) throw new Error('WASI_NO_OUTPUT_PRODUCED')
    for (const [name, data] of outFiles) if (data.buffer.byteLength > data.length) outFiles.set(name, data.slice())
    if (outFiles.size === 1 && outFiles.has('output')) {
      const stored = await putBlobDag(cas, outFiles.get('output')!, partition)
      return casRef(stored.hash)
    }
    const filesRecord: Record<string, Uint8Array> = {}
    for (const [k, v] of [...outFiles.entries()].sort(compareEntryKeys)) {
      setOwn(filesRecord, k, v)
    }
    const tree = await putTreeDag(cas, filesRecord, partition)
    return tree.ref
  }
}

// ---------------------------------------------------------------------------
// Consolidated `wasi-proc-v2` capability-profiled process runner
// ---------------------------------------------------------------------------

/** Deterministic SHA-256 CTR PRNG seeded ONLY by semantic `intentId` (never `factId` or evidence). */
function createIntentRng(intentId: string): (out: Uint8Array) => void {
  // v2 preserves v1's valid-program random bytes; only invalid/bounded-admission outcomes change.
  const seed = sha256Sync(utf8(`chronolog/wasi-proc-v1/rng:${intentId}`))
  let counter = 0n
  let buf: Uint8Array = new Uint8Array(0)
  let pos = 0
  return (out: Uint8Array): void => {
    let written = 0
    while (written < out.length) {
      if (pos >= buf.length) {
        const ctr = new Uint8Array(8)
        new DataView(ctr.buffer).setBigUint64(0, counter++, true)
        buf = sha256Sync(concatBytes(seed, ctr))
        pos = 0
      }
      const take = Math.min(out.length - written, buf.length - pos)
      out.set(buf.subarray(pos, pos + take), written)
      pos += take
      written += take
    }
  }
}

export interface WasiProcessOptions {
  /** Raw `.wasm` bytes (or provide `precompiledModule` for static hosts like workerd). */
  readonly wasmBytes?: Uint8Array
  readonly precompiledModule?: WebAssembly.Module
  /**
   * Canonical source hash used for `JetRegistry` lookup. Verified against `wasmBytes` when
   * provided, and computed from them if omitted. A static host must bind an opaque
   * `precompiledModule` to its source hash itself and validate its import ABI
   * with `compileWasiProcessModule` at build time. Supply source bytes as well
   * to repeat that signature check on a static host without compiling again.
   */
  readonly programHash?: string
  /** Semantic invocation identity (independent of signatures/evidence); seeds deterministic `random_get`. */
  readonly intentId: string
  /** Logical timestamp in milliseconds exposed via `clock_time_get` (nanoseconds). */
  readonly authorTimestampMs: number
  readonly args?: readonly string[]
  readonly env?: Readonly<Record<string, string>>
  readonly stdin?: Uint8Array
  /** Initial writable virtual filesystem files (POSIX relative paths, e.g. `work/in.txt`). */
  readonly files?: Readonly<Record<string, Uint8Array>>
  /** Optional CAS for `chronolog_pages` host imports (`MerklePageFile`). */
  readonly cas?: ContentAddressedStore
  readonly casPartition?: CasPartition
  /** Initial `chronolog_pages` roots exposed by handle slot index (optional). */
  readonly pageRoots?: readonly (string | null)[]
  readonly maxMemoryBytes?: number
  readonly maxFuel?: number
  /**
   * Optional deterministic cumulative host allocation/I/O-work ceiling. Counts owned buffers,
   * file/descriptor/page metadata and iovec scans; it is not a bound on engine RSS. Requires
   * canonical execution because jets do not report this counter. The process derivation
   * profile derives it from its pinned memory limit.
   */
  readonly maxHostBytes?: number
  /** Metering policy (`'bytecode'` mandatory when `sovereign: true`; `'cooperative'`/`'none'` for cooperative logs). */
  readonly metering?: MeteringPolicy
  /** When true (default), strictly requires `metering: 'bytecode'` and forbids `maxWallMs`. */
  readonly sovereign?: boolean
  /**
   * Local wall-clock watchdog (milliseconds), only for non-sovereign runs: it is checked at host
   * calls and stops the run with `WASI_WATCHDOG_TIMEOUT` (never an outcome). Sovereign runs are
   * bounded by deterministic fuel alone.
   */
  readonly maxWallMs?: number
  readonly jetRegistry?: JetRegistry
  readonly auditMode?: boolean
  readonly hostCapabilities?: HostCapabilityProfile
}

/**
 * Deterministic fuel weights of `wasi-proc-v2` host calls, per `UsageVector` unit. Host fuel is
 * this linear function of the usage vector (`wasiHostFuel`), so a jet's reported usage is charged
 * exactly as the canonical run would have been. WASM instructions have their own `maxFuel` budget.
 */
export const WASI_HOST_FUEL_WEIGHTS: Readonly<Record<UsageCounterKind, number>> = Object.freeze({
  wasmOps: 0,
  jsTicks: 0,
  sqlSteps: 0,
  pageReads: 64,
  pageWrites: 512,
  casBytes: 1,
  bytesHashed: 1,
  sigVerifies: 0,
})

/** Host fuel a `wasi-proc-v2` run with this usage spent (`WASI_HOST_FUEL_WEIGHTS`). */
export function wasiHostFuel(usage: UsageVector): number {
  let total = 0
  for (const kind of USAGE_COUNTER_KINDS) total += usage[kind] * WASI_HOST_FUEL_WEIGHTS[kind]
  return total
}

/** Result a `wasi-proc-v2` jet returns as its `JetOutcome.value`. */
export type WasiProcessJetValue = Omit<WasiProcessResult, 'usage' | 'viaJet'>

export interface WasiProcessResult {
  readonly exitCode: number
  readonly stdout: Uint8Array
  readonly stderr: Uint8Array
  readonly files: Readonly<Record<string, Uint8Array>>
  /** Final committed `chronolog_pages` roots keyed by handle ID opened during execution. */
  readonly committedPageRoots: Readonly<Record<number, string>>
  readonly usage: UsageVector
  readonly viaJet: boolean
}

const DEFAULT_WASI_MAX_MEMORY_BYTES = 128 * 1024 * 1024
const DEFAULT_WASI_MAX_FUEL = 10_000_000

// The ABI is the guest's Wasm type, including parameters ignored by a host
// implementation. Every function returns one i32 except proc_exit (void).
const I32 = 0x7f, I64 = 0x7e
const WASI_PARAMS: Readonly<Record<string, readonly number[]>> = {
  args_sizes_get: [I32, I32], args_get: [I32, I32],
  environ_sizes_get: [I32, I32], environ_get: [I32, I32],
  clock_time_get: [I32, I64, I32], clock_res_get: [I32, I32],
  random_get: [I32, I32], proc_exit: [I32],
  fd_prestat_get: [I32, I32], fd_prestat_dir_name: [I32, I32, I32],
  path_open: [I32, I32, I32, I32, I32, I64, I64, I32, I32],
  fd_read: [I32, I32, I32, I32], fd_write: [I32, I32, I32, I32],
  fd_seek: [I32, I64, I32, I32], fd_tell: [I32, I32],
  fd_fdstat_get: [I32, I32], fd_filestat_get: [I32, I32],
  path_filestat_get: [I32, I32, I32, I32, I32],
  path_unlink_file: [I32, I32, I32], fd_close: [I32],
  fd_pread: [I32, I32, I32, I64, I32], fd_pwrite: [I32, I32, I32, I64, I32],
  fd_filestat_set_size: [I32, I64], fd_readdir: [I32, I32, I32, I64, I32],
  path_rename: [I32, I32, I32, I32, I32, I32],
  path_remove_directory: [I32, I32, I32], path_create_directory: [I32, I32, I32],
  fd_advise: [I32, I64, I64, I32], fd_sync: [I32], fd_datasync: [I32],
  poll_oneoff: [I32, I32, I32, I32],
}
const PAGE_PARAMS: Readonly<Record<string, readonly number[]>> = {
  open: [I32, I32], size: [I32], read: [I32, I32, I32, I32], write: [I32, I32, I32, I32],
  truncate: [I32, I32], commit: [I32, I32], close: [I32],
}

function checkProcessSignatures(bytes: Uint8Array): void {
  visitWasmFunctionImports(bytes, (module, name, params, results) => {
    const table = module === 'wasi_snapshot_preview1' ? WASI_PARAMS : module === PAGES_IMPORT_MODULE ? PAGE_PARAMS : null
    if (!table || !Object.hasOwn(table, name)) {
      throw new WasiProcessRejectedError('wasi:module_rejected', `WASI_DISALLOWED_HOST_IMPORT:${module}.${name}`)
    }
    const expected = table[name]!
    const resultOK = name === 'proc_exit' ? results.length === 0 : results.length === 1 && results[0] === I32
    if (!resultOK || params.length !== expected.length || params.some((type, i) => type !== expected[i])) {
      throw new WasiProcessRejectedError('wasi:module_rejected', `WASI_IMPORT_SIGNATURE:${module}.${name}`)
    }
  })
}

function checkProcessImports(mod: WebAssembly.Module, imports?: WebAssembly.Imports): void {
  for (const imp of WebAssembly.Module.imports(mod)) {
    const okWasi = imp.module === 'wasi_snapshot_preview1' && Object.hasOwn(WASI_PARAMS, imp.name)
    const okPages = imp.module === PAGES_IMPORT_MODULE && ALLOWED_PAGES_IMPORTS.has(imp.name)
    // JS may resolve inherited properties as imports. Admit only functions
    // implemented by this profile and let genuine linker faults interrupt the fold.
    if (imp.kind !== 'function' || (!okWasi && !okPages) ||
        (imports !== undefined && !Object.hasOwn(imports[imp.module]!, imp.name))) {
      throw new WasiProcessRejectedError('wasi:module_rejected', `WASI_DISALLOWED_HOST_IMPORT:${imp.module}.${imp.name}`)
    }
  }
}

/**
 * Compile a `wasi-proc-v2` WASM module under the requested metering policy, validating that
 * imports are strictly restricted to `wasi_snapshot_preview1` and `chronolog_pages`.
 */
export async function compileWasiProcessModule(
  wasmBytes: Uint8Array,
  options: { readonly metering?: MeteringPolicy; readonly sovereign?: boolean; readonly maxMemoryBytes?: number } = {},
): Promise<WebAssembly.Module> {
  const metering = validateMeteringPolicy(options.metering ?? 'bytecode', options.sovereign ?? true)
  const compileBytes = metering === 'bytecode'
    ? instrumentWasmModule(wasmBytes, { allowWasiImports: true, allowPagesImports: true, memoryMaxBytes: options.maxMemoryBytes ?? DEFAULT_WASI_MAX_MEMORY_BYTES, fixedMemories: true }).bytes
    : new Uint8Array(wasmBytes)
  if (metering !== 'bytecode' && !WebAssembly.validate(compileBytes)) {
    throw new WasiProcessRejectedError('wasi:module_rejected', 'WASI_INVALID_MODULE')
  }
  checkProcessSignatures(compileBytes)
  assertWasmCompilable(compileBytes)
  const mod = await compileWasm(compileBytes, 'wasi-process')
  checkProcessImports(mod)
  return mod
}

/**
 * Execute a deterministic `wasi-proc-v2` process over a capability-scoped VFS and optional
 * `chronolog_pages` Merkle-paged files. Its process profile fixes the checked guest-memory
 * contract, `authorTimestampMs` clock, `intentId`-seeded `random_get`,
 * full `fd_seek`/`fd_tell`/writable VFS, opt-in metering, and `JetRegistry` dispatch.
 */
export async function runWasiProcess(options: WasiProcessOptions): Promise<WasiProcessResult> {
  const sovereign = options.sovereign ?? true
  const metering = validateMeteringPolicy(options.metering ?? 'bytecode', sovereign)
  if (sovereign && options.maxWallMs !== undefined) throw new Error('WASI_WALL_CLOCK_FORBIDDEN_SOVEREIGN')
  const maxMemoryBytes = options.maxMemoryBytes ?? DEFAULT_WASI_MAX_MEMORY_BYTES
  const maxFuel = options.maxFuel ?? DEFAULT_WASI_MAX_FUEL
  const maxHostBytes = options.maxHostBytes
  if (maxHostBytes !== undefined && (!Number.isSafeInteger(maxHostBytes) || maxHostBytes <= 0)) throw new Error('WASI_HOST_LIMIT_INVALID')
  // Keep the canonical source private across an asynchronous jet attempt. Uint8Array's
  // constructor copies Buffer views too; Buffer.slice() would retain mutable backing storage.
  const wasmBytes = options.wasmBytes === undefined ? undefined : new Uint8Array(options.wasmBytes)
  const sourceProgramHash = wasmBytes === undefined ? undefined : bytesToHex(sha256Sync(wasmBytes))
  // Validate source identity before dispatch; audits must enforce the same binding.
  if (sourceProgramHash !== undefined && options.programHash !== undefined && options.programHash !== sourceProgramHash) {
    throw new Error('WASI_PROGRAM_HASH_MISMATCH')
  }
  const programHash = sourceProgramHash ?? options.programHash ?? ''
  const fuelExhausted = (cause?: unknown): Error => new WasiProcessRejectedError('wasi:fuel_exhausted', `WASI_FUEL_EXHAUSTED:${String(maxFuel)}`, cause === undefined ? undefined : { cause })

  if (maxHostBytes === undefined && options.auditMode !== true && options.jetRegistry !== undefined && programHash.length > 0) {
    const jet = options.jetRegistry.resolve(programHash, { profileId: 'wasi-proc-v2' })
    if (jet !== null) {
      if (wasmBytes !== undefined) checkProcessSignatures(wasmBytes)
      const outcome = await jet.invoke(options, { hostCapabilities: options.hostCapabilities })
      if (isJetOutcome(outcome)) {
        // Enforce exactly the canonical run's limits on the jet's reported usage.
        if (outcome.usage.wasmOps > maxFuel || wasiHostFuel(outcome.usage) > maxFuel) throw fuelExhausted()
        if (outcome.maxCallDepth > WASM_MAX_CALL_DEPTH) throw new WasmStackExhaustedError()
        return { ...(outcome.value as WasiProcessJetValue), usage: outcome.usage, viaJet: true }
      }
      options.jetRegistry.quarantine(jet.jetId, 'JET_OUTCOME_MALFORMED')
    }
  }

  let mod = options.precompiledModule
  if (mod === undefined) {
    if (wasmBytes === undefined) throw new Error('WASI_PROC_MODULE_MISSING')
    mod = await compileWasiProcessModule(wasmBytes, { metering, sovereign, maxMemoryBytes })
  } else {
    if (wasmBytes !== undefined) checkProcessSignatures(wasmBytes)
    if (metering === 'bytecode') {
      const exportNames = new Set(WebAssembly.Module.exports(mod).map(e => e.name))
      if (!exportNames.has(WASM_FUEL_GLOBAL_EXPORT) || !exportNames.has(WASM_DEPTH_GLOBAL_EXPORT)) {
        throw new Error(`WASI_UNINSTRUMENTED_PRECOMPILED_MODULE:${programHash}`)
      }
    }
  }

  // The wall-clock watchdog is local and non-sovereign only (rejected above for sovereign runs).
  const deadlineMs = options.maxWallMs !== undefined ? Date.now() + options.maxWallMs : Infinity
  const fuel = new FuelMeter(maxFuel, { deadlineMs })
  /** Charge host usage at its linear `WASI_HOST_FUEL_WEIGHTS` cost (see `wasiHostFuel`). */
  const charge = (kind: UsageCounterKind, delta: number): void => {
    fuel.chargeResource(kind, delta, delta * WASI_HOST_FUEL_WEIGHTS[kind])
  }
  let hostBytes = 0
  const reserveHost = (count: number): void => {
    if (maxHostBytes === undefined) return
    if (!Number.isSafeInteger(count) || count < 0 || count > maxHostBytes - hostBytes) throw new WasiProcessRejectedError('wasi:host_limit', 'WASI_HOST_LIMIT_EXCEEDED')
    hostBytes += count
  }
  /** Replace a writable file's bytes with a buffer of `size` bytes, charging every newly allocated byte. */
  const resize = (path: string, current: Uint8Array, size: number): Uint8Array => {
    if (size <= current.length) return current
    charge('casBytes', size - current.length)
    reserveHost(size)
    const next = new Uint8Array(size)
    next.set(current)
    vfs.set(path, next)
    return next
  }
  const nextRand = createIntentRng(options.intentId)
  const vfs = new Map<string, Uint8Array>()
  for (const [rawPath, data] of Object.entries(options.files ?? {})) {
    reserveHost(data.byteLength + rawPath.length * 2 + 64)
    vfs.set(normalizePosixPath(rawPath.replace(/^\/+/u, '')), new Uint8Array(data))
  }

  const stdoutChunks: Uint8Array[] = []
  const stderrChunks: Uint8Array[] = []
  const stdinBytes = options.stdin ?? new Uint8Array(0)
  reserveHost(stdinBytes.byteLength + 4 * 64)
  const fds = new Map<number, VirtualFd>([
    [0, { kind: 'stdio', path: '/dev/stdin', writable: false, offset: 0, data: stdinBytes }],
    [1, { kind: 'stdio', path: '/dev/stdout', writable: true, offset: 0, data: new Uint8Array(0) }],
    [2, { kind: 'stdio', path: '/dev/stderr', writable: true, offset: 0, data: new Uint8Array(0) }],
    [3, { kind: 'preopen', path: '/', writable: true, offset: 0, data: new Uint8Array(0) }],
  ])
  let nextFd = 4
  const memBox: { current: WebAssembly.Memory | null } = { current: null }
  const memView = (): DataView => new DataView(memBox.current!.buffer)
  const memU8 = (): Uint8Array => new Uint8Array(memBox.current!.buffer)
  const guestRange = (ptr: number, length: number): void => {
    const size = memBox.current?.buffer.byteLength ?? 0
    if (!Number.isSafeInteger(ptr) || !Number.isSafeInteger(length) || ptr < 0 || length < 0 || ptr > size - length) {
      throw new WasiProcessRejectedError('wasi:trap', 'WASI_GUEST_MEMORY_RANGE_INVALID')
    }
  }
  const prepareIovecs = (ptr: number, count: number, snapshot = false): DataView | null => {
    // Keep the existing local watchdog check even for EOF/empty-vector calls.
    charge('casBytes', 0)
    const bytes = count * 8
    if (ptr < 0 || count < 0 || ptr > memU8().byteLength - bytes) return null
    reserveHost(bytes)
    // A read destination may overlap the next descriptor. Freeze exactly the
    // already reserved table bytes before validating or writing any buffers.
    const view = snapshot ? new DataView(memU8().slice(ptr, ptr + bytes).buffer) : new DataView(memU8().buffer, ptr, bytes)
    for (let i = 0; i < count; i++) guestRange(view.getUint32(i * 8, true), view.getUint32(i * 8 + 4, true))
    return view
  }
  const pathBytes = (ptr: number, length: number): Uint8Array => {
    guestRange(ptr, length)
    const bytes = memU8().subarray(ptr, ptr + length)
    reserveHost(bytes.byteLength * 2 + 64)
    return bytes
  }

  const argsList = (options.args ?? ['chronolog-proc']).map(a => utf8(`${a}\0`))
  const envList = Object.entries(options.env ?? {})
    .sort(compareEntryKeys)
    .map(([k, v]) => utf8(`${k}=${v}\0`))
  for (const bytes of [...argsList, ...envList]) reserveHost(bytes.byteLength + 4)
  const argsBytes = argsList.reduce((total, bytes) => total + bytes.byteLength, 0)
  const envBytes = envList.reduce((total, bytes) => total + bytes.byteLength, 0)

  const resolvePath = (dirPath: string, rawRel: string): string | null => {
    const cleaned = rawRel.replace(/^\/+/u, '')
    const base = dirPath === '/' ? '' : dirPath.replace(/^\/+|\/+$/gu, '')
    const joined = base.length > 0 ? `${base}/${cleaned}` : cleaned
    try { return normalizePosixPath(joined) } catch { return null }
  }

  const dataOf = (entry: VirtualFd): Uint8Array => entry.kind === 'file' ? (vfs.get(entry.path) ?? new Uint8Array(0)) : entry.data
  const timeNs = BigInt(Math.trunc(options.authorTimestampMs)) * 1_000_000n

  const wasiImports = {
    args_sizes_get(argcPtr: number, argvBufSizePtr: number): number {
      guestRange(argcPtr, 4); guestRange(argvBufSizePtr, 4)
      const dv = memView()
      dv.setUint32(argcPtr, argsList.length, true)
      dv.setUint32(argvBufSizePtr, argsBytes, true)
      return ERRNO_SUCCESS
    },
    args_get(argvPtr: number, argvBufPtr: number): number {
      guestRange(argvPtr, argsList.length * 4); guestRange(argvBufPtr, argsBytes)
      reserveHost(argsBytes + argsList.length * 4)
      const dv = memView(); const u8 = memU8()
      let bufOff = argvBufPtr
      for (let i = 0; i < argsList.length; i++) {
        dv.setUint32(argvPtr + i * 4, bufOff, true)
        u8.set(argsList[i]!, bufOff)
        bufOff += argsList[i]!.byteLength
      }
      return ERRNO_SUCCESS
    },
    environ_sizes_get(countPtr: number, bufSizePtr: number): number {
      guestRange(countPtr, 4); guestRange(bufSizePtr, 4)
      const dv = memView()
      dv.setUint32(countPtr, envList.length, true)
      dv.setUint32(bufSizePtr, envBytes, true)
      return ERRNO_SUCCESS
    },
    environ_get(envPtr: number, envBufPtr: number): number {
      guestRange(envPtr, envList.length * 4); guestRange(envBufPtr, envBytes)
      reserveHost(envBytes + envList.length * 4)
      const dv = memView(); const u8 = memU8()
      let bufOff = envBufPtr
      for (let i = 0; i < envList.length; i++) {
        dv.setUint32(envPtr + i * 4, bufOff, true)
        u8.set(envList[i]!, bufOff)
        bufOff += envList[i]!.byteLength
      }
      return ERRNO_SUCCESS
    },
    clock_time_get(_id: number, _precision: bigint, timePtr: number): number {
      guestRange(timePtr, 8)
      memView().setBigUint64(timePtr, timeNs, true)
      return ERRNO_SUCCESS
    },
    clock_res_get(_id: number, resPtr: number): number {
      guestRange(resPtr, 8)
      memView().setBigUint64(resPtr, 1_000_000n, true)
      return ERRNO_SUCCESS
    },
    random_get(bufPtr: number, bufLen: number): number {
      guestRange(bufPtr, bufLen)
      charge('bytesHashed', bufLen)
      nextRand(memU8().subarray(bufPtr, bufPtr + bufLen))
      return ERRNO_SUCCESS
    },
    proc_exit(code: number): never {
      throw new WasiExit(code)
    },
    fd_prestat_get(fd: number, bufPtr: number): number {
      guestRange(bufPtr, 8)
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'preopen') return ERRNO_BADF
      const dv = memView()
      dv.setUint8(bufPtr, 0)
      dv.setUint32(bufPtr + 4, utf8(entry.path).byteLength, true)
      return ERRNO_SUCCESS
    },
    fd_prestat_dir_name(fd: number, pathPtr: number, pathLen: number): number {
      guestRange(pathPtr, pathLen)
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'preopen') return ERRNO_BADF
      const bytes = utf8(entry.path)
      if (bytes.byteLength > pathLen) return ERRNO_INVAL
      memU8().set(bytes, pathPtr)
      return ERRNO_SUCCESS
    },
    path_open(
      dirFd: number,
      _dirFlags: number,
      pathPtr: number,
      pathLen: number,
      oflags: number,
      _rightsBase: bigint,
      _rightsInheriting: bigint,
      fdFlags: number,
      outFdPtr: number,
    ): number {
      guestRange(outFdPtr, 4)
      const dir = fds.get(dirFd)
      if (dir === undefined || dir.kind !== 'preopen') return ERRNO_BADF
      const rawPath = pathText.decode(pathBytes(pathPtr, pathLen))
      const norm = resolvePath(dir.path, rawPath)
      if (norm === null || norm.length === 0) return ERRNO_INVAL
      const wantsCreate = (oflags & 1) !== 0
      const wantsTrunc = (oflags & 8) !== 0
      const existing = vfs.get(norm)
      if (existing === undefined && !wantsCreate) return ERRNO_NOENT
      reserveHost(64 + (existing === undefined ? norm.length * 2 + 64 : 0))
      if (wantsTrunc || existing === undefined) vfs.set(norm, new Uint8Array(0))
      const fd = nextFd++
      fds.set(fd, {
        kind: 'file',
        path: norm,
        writable: true,
        offset: 0,
        append: (fdFlags & 1) !== 0,
        data: new Uint8Array(0),
      })
      memView().setUint32(outFdPtr, fd, true)
      return ERRNO_SUCCESS
    },
    fd_read(fd: number, iovsPtr: number, iovsLen: number, nreadPtr: number): number {
      guestRange(nreadPtr, 4)
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind === 'preopen') return ERRNO_BADF
      const iovs = prepareIovecs(iovsPtr, iovsLen, true)
      if (iovs === null) return ERRNO_INVAL
      const dv = memView(); const u8 = memU8()
      let total = 0
      for (let i = 0; i < iovsLen; i++) {
        const ptr = iovs.getUint32(i * 8, true)
        const len = iovs.getUint32(i * 8 + 4, true)
        const data = dataOf(entry)
        const avail = Math.max(0, data.byteLength - entry.offset)
        const toRead = Math.min(len, avail)
        if (toRead > 0) {
          charge('casBytes', toRead)
          reserveHost(toRead)
          u8.set(data.subarray(entry.offset, entry.offset + toRead), ptr)
          entry.offset += toRead
          total += toRead
        }
      }
      dv.setUint32(nreadPtr, total, true)
      return ERRNO_SUCCESS
    },
    fd_write(fd: number, iovsPtr: number, iovsLen: number, nwrittenPtr: number): number {
      guestRange(nwrittenPtr, 4)
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind === 'preopen') return ERRNO_BADF
      if (!entry.writable) return ERRNO_ROFS
      if (!prepareIovecs(iovsPtr, iovsLen)) return ERRNO_INVAL
      const dv = memView(); const u8 = memU8()
      let total = 0
      for (let i = 0; i < iovsLen; i++) {
        const ptr = dv.getUint32(iovsPtr + i * 8, true)
        const len = dv.getUint32(iovsPtr + i * 8 + 4, true)
        const slice = u8.subarray(ptr, ptr + len)
        charge('casBytes', slice.length)
        reserveHost(slice.length)
        if (fd === 1) {
          if (slice.length > 0) { reserveHost(32); stdoutChunks.push(new Uint8Array(slice)) }
        } else if (fd === 2) {
          if (slice.length > 0) { reserveHost(32); stderrChunks.push(new Uint8Array(slice)) }
        } else {
          const current = dataOf(entry)
          const offset = entry.append === true ? current.length : entry.offset
          const end = offset + slice.length
          const data = resize(entry.path, current, end)
          data.set(slice, offset)
          vfs.set(entry.path, data)
          entry.offset = end
        }
        total += slice.length
      }
      dv.setUint32(nwrittenPtr, total, true)
      return ERRNO_SUCCESS
    },
    fd_seek(fd: number, offset: bigint, whence: number, newOffsetPtr: number): number {
      guestRange(newOffsetPtr, 8)
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file') return ERRNO_BADF
      const size = dataOf(entry).byteLength
      let next: number
      if (whence === 0) next = Number(offset)
      else if (whence === 1) next = entry.offset + Number(offset)
      else if (whence === 2) next = size + Number(offset)
      else return ERRNO_INVAL
      if (!Number.isSafeInteger(next) || next < 0) return ERRNO_INVAL
      entry.offset = next
      memView().setBigUint64(newOffsetPtr, BigInt(next), true)
      return ERRNO_SUCCESS
    },
    fd_tell(fd: number, offsetPtr: number): number {
      guestRange(offsetPtr, 8)
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file') return ERRNO_BADF
      memView().setBigUint64(offsetPtr, BigInt(entry.offset), true)
      return ERRNO_SUCCESS
    },
    fd_fdstat_get(fd: number, statPtr: number): number {
      guestRange(statPtr, 24)
      const entry = fds.get(fd)
      if (entry === undefined) return ERRNO_BADF
      const dv = memView()
      dv.setUint8(statPtr, entry.kind === 'preopen' ? FILETYPE_DIRECTORY : FILETYPE_REGULAR_FILE)
      dv.setUint16(statPtr + 2, 0, true)
      dv.setBigUint64(statPtr + 8, 0xffffffffffffffffn, true)
      dv.setBigUint64(statPtr + 16, 0xffffffffffffffffn, true)
      return ERRNO_SUCCESS
    },
    fd_filestat_get(fd: number, bufPtr: number): number {
      guestRange(bufPtr, 64)
      const entry = fds.get(fd)
      if (entry === undefined) return ERRNO_BADF
      const dv = memView()
      memU8().fill(0, bufPtr, bufPtr + 64)
      dv.setBigUint64(bufPtr, 0n, true)
      dv.setBigUint64(bufPtr + 8, BigInt(fd), true)
      dv.setUint8(bufPtr + 16, entry.kind === 'preopen' ? FILETYPE_DIRECTORY : FILETYPE_REGULAR_FILE)
      dv.setBigUint64(bufPtr + 24, 1n, true)
      dv.setBigUint64(bufPtr + 32, entry.kind === 'file' ? BigInt(dataOf(entry).byteLength) : 0n, true)
      dv.setBigUint64(bufPtr + 40, timeNs, true)
      dv.setBigUint64(bufPtr + 48, timeNs, true)
      dv.setBigUint64(bufPtr + 56, timeNs, true)
      return ERRNO_SUCCESS
    },
    path_filestat_get(dirFd: number, _flags: number, pathPtr: number, pathLen: number, bufPtr: number): number {
      guestRange(bufPtr, 64)
      const dir = fds.get(dirFd)
      if (dir === undefined || dir.kind !== 'preopen') return ERRNO_BADF
      const rawPath = pathText.decode(pathBytes(pathPtr, pathLen))
      const norm = resolvePath(dir.path, rawPath)
      if (norm === null) return ERRNO_INVAL
      const data = vfs.get(norm)
      if (data === undefined) return ERRNO_NOENT
      const dv = memView()
      memU8().fill(0, bufPtr, bufPtr + 64)
      dv.setUint8(bufPtr + 16, FILETYPE_REGULAR_FILE)
      dv.setBigUint64(bufPtr + 24, 1n, true)
      dv.setBigUint64(bufPtr + 32, BigInt(data.byteLength), true)
      dv.setBigUint64(bufPtr + 40, timeNs, true)
      dv.setBigUint64(bufPtr + 48, timeNs, true)
      dv.setBigUint64(bufPtr + 56, timeNs, true)
      return ERRNO_SUCCESS
    },
    path_unlink_file(dirFd: number, pathPtr: number, pathLen: number): number {
      const dir = fds.get(dirFd)
      if (dir === undefined || dir.kind !== 'preopen') return ERRNO_BADF
      const rawPath = pathText.decode(pathBytes(pathPtr, pathLen))
      const norm = resolvePath(dir.path, rawPath)
      if (norm === null) return ERRNO_INVAL
      if (!vfs.delete(norm)) return ERRNO_NOENT
      return ERRNO_SUCCESS
    },
    fd_close(fd: number): number {
      if (fd <= 3 || !fds.has(fd)) return ERRNO_BADF
      fds.delete(fd)
      return ERRNO_SUCCESS
    },
    fd_pread(fd: number, iovsPtr: number, iovsLen: number, offset: bigint, nreadPtr: number): number {
      guestRange(nreadPtr, 4)
      if (offset < 0n || offset > BigInt(Number.MAX_SAFE_INTEGER)) return ERRNO_INVAL
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind === 'preopen') return ERRNO_BADF
      const iovs = prepareIovecs(iovsPtr, iovsLen, true)
      if (iovs === null) return ERRNO_INVAL
      const dv = memView(); const u8 = memU8()
      const data = dataOf(entry)
      let pos = Number(offset)
      let total = 0
      for (let i = 0; i < iovsLen; i++) {
        const ptr = iovs.getUint32(i * 8, true)
        const len = iovs.getUint32(i * 8 + 4, true)
        const avail = Math.max(0, data.byteLength - pos)
        const toRead = Math.min(len, avail)
        if (toRead > 0) {
          charge('casBytes', toRead)
          reserveHost(toRead)
          u8.set(data.subarray(pos, pos + toRead), ptr)
          pos += toRead
          total += toRead
        }
      }
      dv.setUint32(nreadPtr, total, true)
      return ERRNO_SUCCESS
    },
    fd_pwrite(fd: number, iovsPtr: number, iovsLen: number, offset: bigint, nwrittenPtr: number): number {
      guestRange(nwrittenPtr, 4)
      if (offset < 0n || offset > BigInt(Number.MAX_SAFE_INTEGER)) return ERRNO_INVAL
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file') return ERRNO_BADF
      if (!entry.writable) return ERRNO_ROFS
      if (!prepareIovecs(iovsPtr, iovsLen)) return ERRNO_INVAL
      const dv = memView(); const u8 = memU8()
      let pos = Number(offset)
      let total = 0
      for (let i = 0; i < iovsLen; i++) {
        const ptr = dv.getUint32(iovsPtr + i * 8, true)
        const len = dv.getUint32(iovsPtr + i * 8 + 4, true)
        const slice = u8.subarray(ptr, ptr + len)
        charge('casBytes', slice.length)
        reserveHost(slice.length)
        const end = pos + slice.length
        const data = resize(entry.path, dataOf(entry), end)
        data.set(slice, pos)
        vfs.set(entry.path, data)
        pos = end
        total += slice.length
      }
      dv.setUint32(nwrittenPtr, total, true)
      return ERRNO_SUCCESS
    },
    fd_filestat_set_size(fd: number, size: bigint): number {
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file') return ERRNO_BADF
      if (!entry.writable) return ERRNO_ROFS
      if (size < 0n || size > BigInt(Number.MAX_SAFE_INTEGER)) return ERRNO_INVAL
      const nextLen = Number(size)
      const cur = dataOf(entry)
      if (nextLen <= cur.byteLength) { reserveHost(nextLen); vfs.set(entry.path, cur.slice(0, nextLen)) }
      else resize(entry.path, cur, nextLen)
      return ERRNO_SUCCESS
    },
    fd_readdir(fd: number, bufPtr: number, bufLen: number, cookie: bigint, bufUsedPtr: number): number {
      guestRange(bufPtr, bufLen); guestRange(bufUsedPtr, 4)
      if (cookie < 0n || cookie > BigInt(Number.MAX_SAFE_INTEGER)) return ERRNO_INVAL
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'preopen') return ERRNO_BADF
      for (const path of vfs.keys()) reserveHost(path.length * 2 + 24)
      const prefix = entry.path === '/' ? '' : entry.path.replace(/^\/+|\/+$/gu, '') + '/'
      const names = [...vfs.keys()]
        .filter(p => p.startsWith(prefix))
        .map(p => p.slice(prefix.length))
        .filter(rel => rel.length > 0 && !rel.includes('/'))
        .sort()
      const dv = memView(); const u8 = memU8()
      let written = 0
      const startIdx = Number(cookie)
      for (let i = startIdx; i < names.length; i++) {
        const nameBytes = utf8(names[i]!)
        const recLen = 24 + nameBytes.byteLength
        if (written + recLen > bufLen) break
        dv.setBigUint64(bufPtr + written, BigInt(i + 1), true)
        dv.setBigUint64(bufPtr + written + 8, BigInt(i + 1), true)
        dv.setUint32(bufPtr + written + 16, nameBytes.byteLength, true)
        dv.setUint8(bufPtr + written + 20, FILETYPE_REGULAR_FILE)
        u8.set(nameBytes, bufPtr + written + 24)
        written += recLen
      }
      dv.setUint32(bufUsedPtr, written, true)
      return ERRNO_SUCCESS
    },
    path_rename(oldFd: number, oldPathPtr: number, oldPathLen: number, newFd: number, newPathPtr: number, newPathLen: number): number {
      const d1 = fds.get(oldFd); const d2 = fds.get(newFd)
      if (d1 === undefined || d1.kind !== 'preopen' || d2 === undefined || d2.kind !== 'preopen') return ERRNO_BADF
      const p1 = resolvePath(d1.path, pathText.decode(pathBytes(oldPathPtr, oldPathLen)))
      const p2 = resolvePath(d2.path, pathText.decode(pathBytes(newPathPtr, newPathLen)))
      if (p1 === null || p2 === null) return ERRNO_INVAL
      const data = vfs.get(p1)
      if (data === undefined) return ERRNO_NOENT
      vfs.delete(p1)
      vfs.set(p2, data)
      return ERRNO_SUCCESS
    },
    path_remove_directory(): number { return ERRNO_SUCCESS },
    fd_advise(): number { return ERRNO_SUCCESS },
    fd_sync(): number { return ERRNO_SUCCESS },
    fd_datasync(): number { return ERRNO_SUCCESS },
    path_create_directory(): number { return ERRNO_SUCCESS },
    poll_oneoff(): number { return ERRNO_NOSYS },
  }

  // Optional `chronolog_pages` WASM imports backed by `MerklePageFile` + CAS
  const pageFiles = new Map<number, MerklePageFile>()
  const committedPageRoots: Record<number, string> = {}
  let nextPageHandle = 1
  const casPartition: CasPartition = options.casPartition ?? 'public'
  const pagesImports = {
    open(slotIndex: number, pageSize: number): number {
      if (options.cas === undefined) throw new Error('WASI_PAGES_CAS_REQUIRED')
      reserveHost(64)
      const rawRoot = slotIndex >= 0 ? (options.pageRoots?.[slotIndex] ?? null) : null
      const rootHash = rawRoot !== null ? (tryParseCasRef(rawRoot) ?? rawRoot) : null
      const ps: MerklePageSize = pageSize === 16384 ? 16384 : pageSize === 65536 ? 65536 : 4096
      const file = new MerklePageFile({
        dbRoot: rootHash,
        cas: options.cas,
        partition: casPartition,
        pageSize: ps,
        onMissingCas: (h) => { throw new Error(`WASI_PAGES_MISSING_CAS:${h}`) },
      })
      const id = nextPageHandle++
      pageFiles.set(id, file)
      return id
    },
    size(handle: number): number {
      const file = pageFiles.get(handle)
      if (file === undefined) return -1
      return file.byteLength
    },
    read(handle: number, offset: number, destPtr: number, length: number): number {
      guestRange(destPtr, length)
      if (offset < 0) return -1
      const file = pageFiles.get(handle)
      if (file === undefined) return -1
      const logicalPages = length <= 0 ? 0 : Math.ceil(length / file.pageSize)
      charge('pageReads', logicalPages)
      const dest = memU8().subarray(destPtr, destPtr + length)
      reserveHost(dest.byteLength)
      return file.readInto(offset, dest) ? length : -1
    },
    write(handle: number, offset: number, srcPtr: number, length: number): number {
      guestRange(srcPtr, length)
      if (offset < 0) return -1
      const file = pageFiles.get(handle)
      if (file === undefined) return -1
      const logicalPages = length <= 0 ? 0 : Math.ceil(length / file.pageSize)
      charge('pageWrites', logicalPages)
      const src = memU8().subarray(srcPtr, srcPtr + length)
      reserveHost(src.byteLength + (src.byteLength === 0 ? 0 : Math.ceil(((offset % file.pageSize) + src.byteLength) / file.pageSize) * (file.pageSize + 64)))
      file.writeFrom(offset, src)
      return length
    },
    truncate(handle: number, size: number): number {
      if (size < 0) return -1
      const file = pageFiles.get(handle)
      if (file === undefined) return -1
      charge('pageWrites', 1)
      reserveHost(64)
      file.truncate(size)
      return 0
    },
    commit(handle: number, outHashPtr: number): number {
      if (outHashPtr !== 0) guestRange(outHashPtr, 64)
      const file = pageFiles.get(handle)
      if (file === undefined) return -1
      charge('pageWrites', 1)
      reserveHost(file.dirtyPageCount * (file.pageSize + 128) + 128)
      const root = file.commit()
      committedPageRoots[handle] = root
      if (outHashPtr > 0) {
        memU8().set(utf8(root), outHashPtr)
      }
      return root.length
    },
    close(handle: number): number {
      return pageFiles.delete(handle) ? 0 : -1
    },
  }

  const imports = { wasi_snapshot_preview1: wasiImports, [PAGES_IMPORT_MODULE]: pagesImports }
  checkProcessImports(mod, imports)
  let instance: WebAssembly.Instance
  try {
    instance = await instantiateWasmAsync(mod, imports)
  } catch (err) {
    // Active segments can trap before _start. Linker and host errors remain retryable.
    if (err instanceof WebAssembly.RuntimeError) throw new WasiProcessRejectedError('wasi:trap', err.message, { cause: err })
    throw err
  }
  const exp = instance.exports
  if (!(exp.memory instanceof WebAssembly.Memory)) throw new WasiProcessRejectedError('wasi:module_rejected', 'WASI_MEMORY_EXPORT_REQUIRED')
  if (exp.memory.buffer.byteLength > maxMemoryBytes) {
    throw new WasiProcessRejectedError('wasi:memory_limit', `WASI_MEMORY_LIMIT_EXCEEDED:${String(exp.memory.buffer.byteLength)}>${String(maxMemoryBytes)}`)
  }
  if (typeof exp._start !== 'function') throw new WasiProcessRejectedError('wasi:module_rejected', 'WASI_START_EXPORT_REQUIRED')
  memBox.current = exp.memory

  const fuelGlobal = exp[WASM_FUEL_GLOBAL_EXPORT] instanceof WebAssembly.Global ? exp[WASM_FUEL_GLOBAL_EXPORT] : null
  const depthGlobal = exp[WASM_DEPTH_GLOBAL_EXPORT] instanceof WebAssembly.Global ? exp[WASM_DEPTH_GLOBAL_EXPORT] : null
  const growRefused = exp[WASM_GROW_REFUSED_GLOBAL_EXPORT] instanceof WebAssembly.Global ? exp[WASM_GROW_REFUSED_GLOBAL_EXPORT] : null
  const checkHostGrowth = (): void => {
    if (growRefused !== null && growRefused.value !== 0) throw new HostFaultError('wasi: the host refused to grow memory below the module maximum')
  }
  const startFuelBudget = BigInt(Math.max(1, maxFuel))
  if (fuelGlobal !== null) fuelGlobal.value = startFuelBudget
  if (depthGlobal !== null) depthGlobal.value = 0

  let exitCode = 0
  try {
    ;(exp._start as () => void)()
  } catch (err) {
    checkHostGrowth()
    if (err instanceof WasiExit) {
      exitCode = err.code
    } else if (fuel.stuck) {
      throw new Error(`WASI_WATCHDOG_TIMEOUT:${String(options.maxWallMs)}ms`, { cause: err })
    } else if (err instanceof FuelExhaustedError || (fuelGlobal !== null && typeof fuelGlobal.value === 'bigint' && fuelGlobal.value < 0n)) {
      throw fuelExhausted(err)
    } else if ((depthGlobal !== null && typeof depthGlobal.value === 'number' && depthGlobal.value > WASM_MAX_CALL_DEPTH) || outOfFrames(exp)) {
      throw new WasmStackExhaustedError()
    } else if (err instanceof WebAssembly.RuntimeError) {
      throw new WasiProcessRejectedError('wasi:trap', err.message, { cause: err })
    } else {
      throw err
    }
  }
  checkHostGrowth()
  if (fuelGlobal !== null && typeof fuelGlobal.value === 'bigint') {
    // Recorded in the usage vector only: instructions have their own `maxFuel` budget (the global).
    const spent = Number(startFuelBudget - fuelGlobal.value)
    if (spent > 0) fuel.chargeResource('wasmOps', spent, 0)
  }
  if (exp.memory.buffer.byteLength > maxMemoryBytes) {
    // Only reachable for a precompiled module instrumented with a larger memory clamp.
    throw new WasiProcessRejectedError('wasi:memory_limit', `WASI_MEMORY_LIMIT_EXCEEDED:${String(exp.memory.buffer.byteLength)}>${String(maxMemoryBytes)}`)
  }

  const collectStream = (chunks: readonly Uint8Array[]): Uint8Array => {
    let length = 0
    for (const chunk of chunks) length += chunk.byteLength
    reserveHost(length)
    const bytes = new Uint8Array(length)
    let offset = 0
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength }
    return bytes
  }
  reserveHost(vfs.size * 32)
  const outFiles = Object.fromEntries([...vfs.entries()].sort(compareEntryKeys))
  return {
    exitCode,
    stdout: collectStream(stdoutChunks),
    stderr: collectStream(stderrChunks),
    files: outFiles,
    committedPageRoots,
    usage: fuel.usage(),
    viaJet: false,
  }
}
