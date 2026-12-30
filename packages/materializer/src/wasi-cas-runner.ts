import { assertWasmCompilable } from './wasm-compile-budget.js'
import { assertKnownOptions, getOwn, optionKeys, utf8, compareEntryKeys, compileWasm, instantiateWasmAsync, setOwn } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import {
  casRef,
  decodePackageNode,
  decodeTreeNode,
  normalizePosixPath,
  parseCasRef,
  putBlobDag,
  putTreeDag,
  readBlobDag,
  type CasPartition,
  type ChronologDerivationNode,
  type ContentAddressedStore,
} from '@chronolog/records'
import type { DerivationRunner } from './derivation.js'
import { WasmStackExhaustedError } from './sandbox-errors.js'
import {
  instrumentWasmModule,
  outOfFrames,
  WASM_DEPTH_GLOBAL_EXPORT,
  WASM_FUEL_GLOBAL_EXPORT,
  WASM_MAX_CALL_DEPTH,
} from './wasm-instrumentation.js'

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
      } else if ((typeof depthGlobal?.value === 'number' && depthGlobal.value > WASM_MAX_CALL_DEPTH) || outOfFrames(exp)) {
        throw new WasmStackExhaustedError()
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
