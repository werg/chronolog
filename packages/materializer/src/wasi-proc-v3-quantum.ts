import {
  assertCanonicalCbor,
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  concatBytes,
  decodeUtf8,
  DEFAULT_DECODE_LIMITS,
  encodeCanonicalCbor,
  equalBytes,
  sha256Sync,
  utf8,
  type CborValue,
} from '@chronolog/canonical'
import type { UsageVector } from '@chronolog/kernel'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import {
  casRef,
  MerklePageFile,
  parseCasRef,
  putBlobDag,
  readBlobDag,
  sha1Hex,
  type CasPartition,
  type ContentAddressedStore,
} from '@chronolog/records'
import { MissingDependencyError } from './sandbox-errors.js'
import {
  runWasmContinuationQuantum,
  WASM_CONTINUATION_CHECKPOINT,
  WasmContinuationExitSignal,
  type ContinuationEntry,
  type ContinuationGlobal,
  type WASM_CONTINUATION_TRANSFORM,
  type WasmContinuationProgram,
} from './wasm-continuation-prototype.js'

/**
 * Merkle-paged resumable Wasm & WASI continuations for `wasi-proc-v3` and `chronolog/proc-tree`
 * (`chronolog-proc-spec/v1`).
 *
 * - Stores linear memory in a 4 KiB `MerklePageFile` (`memoryRoot`), writing only dirty 4 KiB
 *   pages per quantum so O(1) CoW forks share unchanged memory pages with zero copying.
 * - Stores the Asyncify unwind stack in a separate CAS blob (`stackRoot`).
 * - Supports BOTH pure numeric Wasm continuations AND full `wasi_snapshot_preview1` +
 *   `chronolog_proc` continuations (preserving stdout/stderr, stdin stream, `/mnt` VFS overlay,
 *   deterministic inbox events/signals, and cooperative `await_input` suspension across facts!).
 */

export const WASM_CONTINUATION_CAS_FORMAT = 'chronolog-wasm-continuation-program/v1' as const
export const WASM_MERKLE_CHECKPOINT_FORMAT = 'chronolog-wasm-merkle-checkpoint/v1' as const
const CHECKPOINT_PAGE_SIZE = 4096 as const
const CAS_REF_RE = /^cas:sha256-[0-9a-f]{64}$/u
const MAX_STDIO_BYTES = 4 * 1024 * 1024

interface StoredContinuationManifest {
  readonly format: typeof WASM_CONTINUATION_CAS_FORMAT
  readonly transform: typeof WASM_CONTINUATION_TRANSFORM
  readonly sourceHash: string
  readonly moduleHash: string
  readonly moduleRef: string
  readonly maxMemoryBytes: number
  readonly stackMemoryBytes: number
  readonly globals: readonly ContinuationGlobal[]
  readonly entries: readonly ContinuationEntry[]
  readonly maxStaticFuelDebit: number
  readonly maxFuelDebit: number
  readonly maxCounterBytes: number
}

export interface ProcInboxDelivery {
  readonly kind: 'stdin' | 'message' | 'signal' | 'http' | 'timer'
  readonly requestId?: string
  readonly data?: string
  readonly signal?: string
  readonly signo?: number
  readonly author?: string
  readonly opId?: string
  readonly timestampMs?: number
}

interface StoredOpenFd {
  readonly fd: number
  readonly path: string
  readonly offset: number
  readonly writable: boolean
  readonly append: boolean
  readonly dirty: boolean
  readonly dataBase64: string
}

export interface ProcTtySpec {
  readonly cols: number
  readonly rows: number
  readonly raw?: boolean
  readonly blockingStdin?: boolean
}

type TopicWrite = { readonly command: string; readonly arguments: Record<string, JsonValue> }
type TopicWrites = Record<string, TopicWrite[]>

interface StoredWasiHostState {
  readonly httpResultBase64?: string
  readonly writes?: TopicWrites
  readonly args: readonly string[]
  readonly env: Readonly<Record<string, string>>
  readonly cwd: string
  readonly stdinBase64: string
  readonly stdinOffset: number
  readonly stdoutBase64: string
  readonly stderrBase64: string
  readonly rngCounter: number
  readonly inbox: readonly ProcInboxDelivery[]
  readonly overlayFiles: Readonly<Record<string, string>> // vfs path -> base64
  readonly deletedPaths: readonly string[]
  readonly openFds?: readonly StoredOpenFd[]
  readonly nextFd?: number
  readonly tty?: ProcTtySpec
  readonly frame?: JsonValue | null
}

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
  readonly wasiState?: StoredWasiHostState
}

export interface WasiProcV3QuantumOutput {
  readonly status: 'suspended' | 'exited'
  readonly waitReason?: 'quantum' | 'input' | 'stdin' | `http:${string}`
  readonly httpRequest?: Readonly<Record<string, JsonValue>>
  readonly openFds?: readonly number[]
  readonly writes?: TopicWrites
  readonly waitTimeoutMs?: number | null
  readonly exitCode?: number
  readonly value?: JsonValue
  readonly stdout?: string
  readonly stdoutDelta?: string
  readonly stderr?: string
  readonly frame?: JsonValue | null
  readonly commands?: readonly { readonly command: string; readonly arguments: Readonly<Record<string, JsonValue>> }[]
  readonly checkpointRoot?: string
  readonly memoryRoot: string
  readonly stepIndex: number
  readonly cumulativeFuelUsed: string
  readonly quantumFuelUsed: number
  readonly remainingInbox?: number
  readonly usage: UsageVector
}

/** Store a compiled Asyncify continuation program in CAS (manifest linking the Wasm binary). */
export async function putWasmContinuationProgram(
  cas: ContentAddressedStore,
  program: WasmContinuationProgram,
  partition: CasPartition = 'public',
): Promise<string> {
  const moduleBlob = await putBlobDag(cas, program.bytes, partition)
  const moduleCasHash = moduleBlob.hash
  const manifest: StoredContinuationManifest = {
    format: WASM_CONTINUATION_CAS_FORMAT,
    transform: program.format,
    sourceHash: program.sourceHash,
    moduleHash: program.moduleHash,
    moduleRef: casRef(moduleCasHash),
    maxMemoryBytes: program.maxMemoryBytes,
    stackMemoryBytes: program.stackMemoryBytes,
    globals: program.globals,
    entries: program.entries,
    maxStaticFuelDebit: program.maxStaticFuelDebit,
    maxFuelDebit: program.maxFuelDebit,
    maxCounterBytes: program.maxCounterBytes,
  }
  const hash = await cas.put(utf8(canonicalJson(manifest as unknown as JsonValue)), [moduleCasHash], partition)
  return casRef(hash)
}

async function readContinuationProgram(
  cas: ContentAddressedStore,
  programRef: string,
  partition: CasPartition,
): Promise<WasmContinuationProgram> {
  const manifestHash = parseCasRef(programRef)
  const manifestNode = await cas.get(manifestHash, partition)
  if (manifestNode === null) throw new MissingDependencyError(manifestHash, 'cas')
  const parsed = JSON.parse(decodeUtf8(manifestNode.bytes)) as Partial<StoredContinuationManifest>
  if (parsed.format !== WASM_CONTINUATION_CAS_FORMAT || typeof parsed.moduleRef !== 'string' || !CAS_REF_RE.test(parsed.moduleRef)) {
    throw new Error('WASI_PROC_V3_CONTINUATION_PROGRAM_INVALID')
  }
  const moduleCasHash = parseCasRef(parsed.moduleRef)
  const modBytes = await readBlobDag(cas, moduleCasHash, partition)
  if (modBytes === null) throw new MissingDependencyError(moduleCasHash, 'cas')
  return {
    format: parsed.transform!,
    sourceHash: parsed.sourceHash!,
    moduleHash: parsed.moduleHash!,
    bytes: modBytes,
    maxMemoryBytes: parsed.maxMemoryBytes!,
    stackMemoryBytes: parsed.stackMemoryBytes!,
    globals: parsed.globals!,
    entries: parsed.entries!,
    maxStaticFuelDebit: parsed.maxStaticFuelDebit!,
    maxFuelDebit: parsed.maxFuelDebit!,
    maxCounterBytes: parsed.maxCounterBytes!,
  }
}

async function readMerkleMemory(
  cas: ContentAddressedStore,
  memoryRootRef: string,
  memoryBytes: number,
  partition: CasPartition,
): Promise<Uint8Array> {
  const rootHash = parseCasRef(memoryRootRef)
  const release = cas.retainReads()
  try {
    for (let attempt = 0; attempt < 256; attempt++) {
      try {
        const pf = new MerklePageFile({
          dbRoot: rootHash,
          cas,
          partition,
          pageSize: CHECKPOINT_PAGE_SIZE,
          onMissingCas: h => { throw new MissingDependencyError(h, 'cas') },
        })
        return pf.readRange(0, memoryBytes)
      } catch (err) {
        if (err instanceof MissingDependencyError) {
          const loaded = await cas.ensureLoaded(err.hash, partition)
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

async function writeDirtyMerkleMemory(
  cas: ContentAddressedStore,
  prevMemoryRootRef: string | null,
  prevMemoryBytes: Uint8Array | null,
  nextMemory: Uint8Array,
  partition: CasPartition,
): Promise<{ readonly rootRef: string; readonly dirtyPages: number }> {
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
        let dirtyPages = 0
        if (prevMemoryBytes === null || prevRootHash === null) {
          pf.writeFrom(0, nextMemory)
          dirtyPages = Math.ceil(nextMemory.byteLength / CHECKPOINT_PAGE_SIZE)
        } else {
          for (let off = 0; off < nextMemory.byteLength; off += CHECKPOINT_PAGE_SIZE) {
            const end = Math.min(off + CHECKPOINT_PAGE_SIZE, nextMemory.byteLength)
            const nextPage = nextMemory.subarray(off, end)
            const prevPage = off < prevMemoryBytes.byteLength
              ? prevMemoryBytes.subarray(off, Math.min(end, prevMemoryBytes.byteLength))
              : null
            if (prevPage === null || prevPage.byteLength !== nextPage.byteLength || !equalBytes(prevPage, nextPage)) {
              pf.writeFrom(off, nextPage)
              dirtyPages++
            }
          }
        }
        return { rootRef: casRef(pf.commit()), dirtyPages }
      } catch (err) {
        if (err instanceof MissingDependencyError) {
          const loaded = await cas.ensureLoaded(err.hash, partition)
          if (!loaded) throw err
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

function coerceQuantumArgs(entry: ContinuationEntry, rawArgs: readonly unknown[]): (number | bigint)[] {
  return entry.params.map((type, idx) => {
    const v = rawArgs[idx]
    if (type === 'i64') {
      if (typeof v === 'bigint') return v
      if (typeof v === 'number' && Number.isSafeInteger(v)) return BigInt(v)
      if (typeof v === 'string' && /^-?\d+$/u.test(v)) return BigInt(v)
      throw new Error('WASI_PROC_V3_QUANTUM_ARG_INVALID')
    }
    if (typeof v === 'number') return v
    throw new Error('WASI_PROC_V3_QUANTUM_ARG_INVALID')
  })
}

function serializeQuantumReturn(value: number | bigint | readonly (number | bigint)[] | undefined): JsonValue {
  if (value === undefined) return null
  if (typeof value === 'bigint') return value.toString()
  if (typeof value === 'number') return value
  return value.map(item => (typeof item === 'bigint' ? item.toString() : item))
}

function normVfsPath(raw: string): string | null {
  const segs: string[] = []
  for (const part of raw.split('/')) {
    if (part === '' || part === '.') continue
    if (part === '..') segs.pop()
    else segs.push(part)
  }
  return '/' + segs.join('/')
}

/** Build checkpointable WASI preview1 + `chronolog_proc` imports for a resumable WASI continuation. */
function buildQuantumWasiHost(init: {
  readonly state: StoredWasiHostState
  readonly vfsAllow: readonly string[] | undefined
  readonly topicWrites: readonly string[]
  readonly timeMs: number
  readonly intentId: string
}): {
  readonly imports: WebAssembly.Imports
  readonly bindMemory: (mem: WebAssembly.Memory) => void
  readonly shouldYield: () => boolean
  readonly waitReason: () => 'quantum' | 'input' | 'stdin' | `http:${string}`
  readonly request: () => Readonly<Record<string, JsonValue>> | null
  readonly openFds: () => readonly number[]
  readonly writes: TopicWrites
  readonly waitTimeoutMs: () => number | null
  readonly snapshotState: () => StoredWasiHostState
  readonly stagedCommands: () => readonly { readonly command: string; readonly arguments: Readonly<Record<string, JsonValue>> }[]
  readonly stdoutText: () => string
  readonly stdoutDeltaText: () => string
  readonly stderrText: () => string
  readonly latestFrame: () => JsonValue | null
  readonly remainingInbox: () => number
} {
  let memory: WebAssembly.Memory | null = null
  const dv = () => new DataView(memory!.buffer)
  const u8 = () => new Uint8Array(memory!.buffer)
  const readMem = (ptr: number, len: number): Uint8Array => u8().subarray(ptr >>> 0, (ptr >>> 0) + (len >>> 0))
  const readStr = (ptr: number, len: number): string => decodeUtf8(readMem(ptr, len))

  const stdinBuf = base64ToBytes(init.state.stdinBase64)
  let stdinOff = init.state.stdinOffset
  const stdoutChunks: Uint8Array[] = [base64ToBytes(init.state.stdoutBase64)]
  let stdoutTotal = stdoutChunks[0]!.byteLength
  const stderrChunks: Uint8Array[] = [base64ToBytes(init.state.stderrBase64)]
  let stderrTotal = stderrChunks[0]!.byteLength
  let rngCounter = init.state.rngCounter
  const inbox: ProcInboxDelivery[] = [...init.state.inbox]
  // Narrowed forks inherit the checkpoint image, but paths and pending
  // effects outside their new scope cannot be reopened, read or applied.
  const allowed = (path: string): boolean => init.vfsAllow === undefined ||
    (normVfsPath(path) === path && init.vfsAllow.some(p => path === p || path.startsWith(p + '/')))
  const overlay = new Map<string, Uint8Array>(
    Object.entries(init.state.overlayFiles).filter(([k]) => allowed('/mnt' + k)).map(([k, v]) => [k, base64ToBytes(v)]),
  )
  const deleted = new Set<string>(init.state.deletedPaths.filter(p => allowed('/mnt' + p)))
  const writes = Object.fromEntries(Object.entries(init.state.writes ?? {}).filter(([topic]) => init.topicWrites.includes(topic)))
  let writeCount = Object.values(writes).reduce((n, list) => n + list.length, 0)
  // A fuel poll may split await_http and read_last_out across two quanta.
  let keepResult = init.state.httpResultBase64 !== undefined
  let lastOut: Uint8Array = base64ToBytes(init.state.httpResultBase64 ?? '')
  let httpRequest: (Record<string, JsonValue> & { id: string }) | null = null
  let wantInputYield = false
  let wantYieldReason: 'quantum' | 'input' | 'stdin' = 'quantum'
  let waitTimeout: number | null = null
  let latestFrame: JsonValue | null = init.state.frame ?? null
  const tty = init.state.tty

  const fds = new Map<number, { kind: 'preopen' | 'file'; path: string; data: Uint8Array; offset: number; writable: boolean; append: boolean; dirty: boolean }>([
    [3, { kind: 'preopen', path: '/', data: new Uint8Array(0), offset: 0, writable: true, append: false, dirty: false }],
  ])
  let nextFd = 4
  if (init.state.openFds !== undefined) {
    for (const saved of init.state.openFds) {
      if (saved.fd > 3 && allowed(saved.path)) {
        fds.set(saved.fd, {
          kind: 'file',
          path: saved.path,
          data: base64ToBytes(saved.dataBase64),
          offset: saved.offset,
          writable: saved.writable,
          append: saved.append,
          dirty: saved.dirty,
        })
        if (saved.fd >= nextFd) nextFd = saved.fd + 1
      }
    }
  }
  if (typeof init.state.nextFd === 'number' && Number.isSafeInteger(init.state.nextFd) && init.state.nextFd > nextFd) {
    nextFd = init.state.nextFd
  }

  const ttyEnv: Record<string, string> = tty !== undefined
    ? { TERM: 'xterm-256color', COLUMNS: String(tty.cols), LINES: String(tty.rows) }
    : {}
  const envList = Object.entries({ PWD: init.state.cwd, ...ttyEnv, ...init.state.env })
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
  const argBytes = init.state.args.map(a => utf8(a))
  const envBytes = envList.map(e => utf8(e))

  const writeOut = (bytes: Uint8Array, outPtr: number, outCap: number): number => {
    keepResult = false
    lastOut = bytes
    const copyLen = Math.min(bytes.byteLength, outCap >>> 0)
    if (copyLen > 0) u8().set(bytes.subarray(0, copyLen), outPtr >>> 0)
    return bytes.byteLength
  }

  const resolveRel = (dirFd: number, ptr: number, len: number): string | null => {
    const base = fds.get(dirFd)
    if (base === undefined) return null
    const rel = readStr(ptr, len)
    const combined = rel.startsWith('/') ? rel : (base.path === '/' ? `/${rel}` : `${base.path}/${rel}`)
    return normVfsPath(combined)
  }

  const stripMnt = (p: string): string | null => {
    if (p === '/mnt') return '/'
    if (p.startsWith('/mnt/')) return p.slice(4)
    return null
  }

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
    clock_time_get: (_id: number, _prec: bigint, outPtr: number) => {
      dv().setBigUint64(outPtr >>> 0, BigInt(init.timeMs) * 1_000_000n, true)
      return 0
    },
    random_get: (bufPtr: number, bufLen: number) => {
      const n = bufLen >>> 0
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
      const p = outPtr >>> 0
      const view = dv()
      if (fd <= 2) {
        view.setUint8(p, 2)
        view.setBigUint64(p + 8, 0x1fff_ffffn, true)
        view.setBigUint64(p + 16, 0x1fff_ffffn, true)
        return 0
      }
      const entry = fds.get(fd)
      if (entry === undefined) return 8
      view.setUint8(p, entry.kind === 'preopen' ? 3 : 4)
      view.setBigUint64(p + 8, 0x1fff_ffffn, true)
      view.setBigUint64(p + 16, 0x1fff_ffffn, true)
      return 0
    },
    fd_read: (fd: number, iovsPtr: number, iovsLen: number, nreadPtr: number) => {
      const view = dv()
      const mem = u8()
      let total = 0
      if (fd === 0) {
        for (let i = 0; i < (iovsLen >>> 0); i++) {
          const base = view.getUint32((iovsPtr >>> 0) + i * 8, true)
          const len = view.getUint32((iovsPtr >>> 0) + i * 8 + 4, true)
          const avail = Math.max(0, stdinBuf.byteLength - stdinOff)
          const take = Math.min(len, avail)
          if (take > 0) {
            mem.set(stdinBuf.subarray(stdinOff, stdinOff + take), base)
            stdinOff += take
            total += take
          }
        }
        view.setUint32(nreadPtr >>> 0, total, true)
        if (total === 0 && tty !== undefined && tty.blockingStdin !== false) {
          wantInputYield = true
          wantYieldReason = 'stdin'
          return 6 // WASI EAGAIN: Asyncify unwinds cleanly waiting for stdin delivery
        }
        return 0
      }
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file') return 8
      for (let i = 0; i < (iovsLen >>> 0); i++) {
        const base = view.getUint32((iovsPtr >>> 0) + i * 8, true)
        const len = view.getUint32((iovsPtr >>> 0) + i * 8 + 4, true)
        const avail = Math.max(0, entry.data.byteLength - entry.offset)
        const take = Math.min(len, avail)
        if (take > 0) {
          mem.set(entry.data.subarray(entry.offset, entry.offset + take), base)
          entry.offset += take
          total += take
        }
      }
      view.setUint32(nreadPtr >>> 0, total, true)
      return 0
    },
    fd_write: (fd: number, iovsPtr: number, iovsLen: number, nwrittenPtr: number) => {
      const view = dv()
      const mem = u8()
      let total = 0
      for (let i = 0; i < (iovsLen >>> 0); i++) {
        const base = view.getUint32((iovsPtr >>> 0) + i * 8, true)
        const len = view.getUint32((iovsPtr >>> 0) + i * 8 + 4, true)
        const chunk = mem.slice(base, base + len)
        if (fd === 1) {
          if (stdoutTotal + chunk.byteLength <= MAX_STDIO_BYTES) stdoutChunks.push(chunk)
          stdoutTotal += chunk.byteLength
        } else if (fd === 2) {
          if (stderrTotal + chunk.byteLength <= MAX_STDIO_BYTES) stderrChunks.push(chunk)
          stderrTotal += chunk.byteLength
        } else {
          const entry = fds.get(fd)
          if (entry === undefined || entry.kind !== 'file' || !entry.writable) return 8
          const pos = entry.append ? entry.data.byteLength : entry.offset
          const end = pos + chunk.byteLength
          if (end > entry.data.byteLength) {
            const grown = new Uint8Array(end)
            grown.set(entry.data)
            entry.data = grown
          }
          entry.data.set(chunk, pos)
          entry.offset = end
          entry.dirty = true
          const sub = stripMnt(entry.path)
          if (sub !== null) {
            overlay.set(sub, entry.data.slice())
            deleted.delete(sub)
          }
        }
        total += len
      }
      view.setUint32(nwrittenPtr >>> 0, total, true)
      return 0
    },
    fd_close: (fd: number) => {
      if (fd > 3) fds.delete(fd)
      return 0
    },
    fd_seek: (fd: number, delta: bigint, whence: number, outPtr: number) => {
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file') return 8
      const d = Number(delta)
      const next = whence === 0 ? d : whence === 1 ? entry.offset + d : entry.data.byteLength + d
      if (next < 0) return 28
      entry.offset = next
      dv().setBigUint64(outPtr >>> 0, BigInt(next), true)
      return 0
    },
    fd_tell: (fd: number, outPtr: number) => {
      const entry = fds.get(fd)
      if (entry === undefined || entry.kind !== 'file') return 8
      dv().setBigUint64(outPtr >>> 0, BigInt(entry.offset), true)
      return 0
    },
    fd_filestat_get: (fd: number, outPtr: number) => {
      const p = outPtr >>> 0
      const view = dv()
      u8().fill(0, p, p + 64)
      if (fd <= 2) {
        view.setUint8(p + 16, 2)
        return 0
      }
      const entry = fds.get(fd)
      if (entry === undefined) return 8
      view.setUint8(p + 16, entry.kind === 'preopen' ? 3 : 4)
      view.setBigUint64(p + 24, 1n, true)
      view.setBigUint64(p + 32, BigInt(entry.data.byteLength), true)
      return 0
    },
    path_open: (dirFd: number, _dirFlags: number, pathPtr: number, pathLen: number, oflags: number, _rb: bigint, _ri: bigint, fdflags: number, outFdPtr: number) => {
      const full = resolveRel(dirFd, pathPtr, pathLen)
      if (full === null) return 28
      if (!allowed(full)) return 76 // ENOTCAPABLE
      const sub = stripMnt(full)
      if (sub === null) return 69
      const creat = (oflags & 1) !== 0
      const trunc = (oflags & 8) !== 0
      const append = (fdflags & 1) !== 0
      let data = overlay.get(sub)
      if (data === undefined) {
        if (!creat) return 44
        data = new Uint8Array(0)
        overlay.set(sub, data)
        deleted.delete(sub)
      } else if (trunc) {
        data = new Uint8Array(0)
        overlay.set(sub, data)
      }
      const fd = nextFd++
      fds.set(fd, { kind: 'file', path: full, data: data.slice(), offset: 0, writable: true, append, dirty: trunc })
      dv().setUint32(outFdPtr >>> 0, fd, true)
      return 0
    },
    path_unlink_file: (dirFd: number, pathPtr: number, pathLen: number) => {
      const full = resolveRel(dirFd, pathPtr, pathLen)
      if (full === null) return 28
      if (!allowed(full)) return 76
      const sub = stripMnt(full)
      if (sub === null) return 69
      overlay.delete(sub)
      deleted.add(sub)
      return 0
    },
    fd_sync: () => 0,
    fd_datasync: () => 0,
    sched_yield: () => 0,
    proc_exit: (code: number) => {
      throw new WasmContinuationExitSignal(code | 0)
    },
  }

  const stage = (kind: 'db' | 'source') => (tp: number, tl: number, rp: number, rl: number) => {
    if ((tl >>> 0) > 128 || (rl >>> 0) > 8192 || (tp >>> 0) + tl > u8().length || (rp >>> 0) + rl > u8().length) return -1
    const topic = readStr(tp, tl) || kind
    const pattern = kind === 'db' ? /^db(\/[A-Za-z0-9_.-]+)?$/u : /^source(\/[A-Za-z0-9_.-]+)?$/u
    if (!pattern.test(topic)) return -2
    if (!init.topicWrites.includes(topic)) return -3
    if (writeCount >= 64) return -4
    try {
      const args = JSON.parse(readStr(rp, rl)) as Record<string, JsonValue>
      if (!args || Array.isArray(args) || typeof args !== 'object') return -1
      canonicalJson(args)
      const command = kind === 'db' ? 'exec' : args.action === 'deleteRef' ? 'deleteRef' : 'push'
      if (kind === 'source') delete args.action
      ;(writes[topic] ??= []).push({ command, arguments: args })
      writeCount++
      return 0
    } catch { return -1 }
  }
  const chronologProc: Record<string, (...a: never[]) => unknown> = {
    sql_exec: stage('db'),
    source_push: stage('source'),
    last_out_len: () => lastOut.byteLength,
    read_last_out: (outPtr: number, outCap: number) => {
      const n = Math.min(lastOut.byteLength, outCap >>> 0)
      if (n > 0) u8().set(lastOut.subarray(0, n), outPtr >>> 0)
      return n
    },
    sha256: (ptr: number, len: number, outHexPtr: number) => {
      const hex = utf8(bytesToHex(sha256Sync(readMem(ptr, len))))
      u8().set(hex, outHexPtr >>> 0)
      return 64
    },
    sha1: (ptr: number, len: number, outHexPtr: number) => {
      const hex = utf8(sha1Hex(readMem(ptr, len)))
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
      let request: Record<string, JsonValue>
      try {
        request = JSON.parse(readStr(ptr, len)) as Record<string, JsonValue>
        if (request?.format !== 'chronolog-http/v2' || typeof request.id !== 'string' ||
            !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/u.test(request.id) || Object.hasOwn(Object.prototype, request.id) ||
            typeof request.url !== 'string' || !request.url.startsWith('https://') ||
            typeof request.method !== 'string' || !['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method) ||
            (request.body !== undefined && request.bodyRef !== undefined) ||
            (request.method === 'GET' && (request.body !== undefined || request.bodyRef !== undefined)) ||
            (request.bodyRef !== undefined && (typeof request.bodyRef !== 'string' || !CAS_REF_RE.test(request.bodyRef))) ||
            (request.secret !== undefined && typeof request.secret !== 'string') ||
            Object.keys(request).some(key => !['format', 'id', 'url', 'method', 'body', 'bodyRef', 'secret'].includes(key)) ||
            utf8(canonicalJson(request)).length > 8192) return -1
      } catch { return -1 }
      const i = inbox.findIndex(d => d.kind === 'http' && d.requestId === request.id)
      if (i < 0) {
        httpRequest = { ...request, id: request.id }
        return 0
      }
      const [receipt] = inbox.splice(i, 1)
      lastOut = utf8(receipt!.data!)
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
      try {
        latestFrame = JSON.parse(readStr(ptr, n)) as JsonValue
        return n
      } catch {
        return -1
      }
    },
  }

  return {
    imports: { wasi_snapshot_preview1: wasi, chronolog_proc: chronologProc },
    bindMemory: (m) => { memory = m },
    shouldYield: () => wantInputYield || httpRequest !== null,
    waitReason: () => httpRequest !== null ? `http:${httpRequest.id}` : wantInputYield ? wantYieldReason : 'quantum',
    request: () => httpRequest,
    openFds: () => [0, 1, 2, ...fds.keys()],
    writes,
    waitTimeoutMs: () => waitTimeout,
    snapshotState: () => {
      const overlayFiles: Record<string, string> = {}
      for (const [k, v] of [...overlay.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
        overlayFiles[k] = bytesToBase64(v)
      }
      const openFds: StoredOpenFd[] = [...fds.entries()]
        .filter(([fd, entry]) => fd > 3 && entry.kind === 'file')
        .sort(([a], [b]) => a - b)
        .map(([fd, entry]) => ({
          fd,
          path: entry.path,
          offset: entry.offset,
          writable: entry.writable,
          append: entry.append,
          dirty: entry.dirty,
          dataBase64: bytesToBase64(entry.data),
        }))
      return {
        ...(keepResult ? { httpResultBase64: bytesToBase64(lastOut) } : {}),
        ...(writeCount > 0 ? { writes } : {}),
        args: init.state.args,
        env: init.state.env,
        cwd: init.state.cwd,
        stdinBase64: bytesToBase64(stdinBuf.subarray(stdinOff)),
        stdinOffset: 0,
        stdoutBase64: bytesToBase64(concatBytes(...stdoutChunks)),
        stderrBase64: bytesToBase64(concatBytes(...stderrChunks)),
        rngCounter,
        inbox: [...inbox],
        overlayFiles,
        deletedPaths: [...deleted].sort(),
        ...(openFds.length > 0 ? { openFds, nextFd } : {}),
        ...(tty !== undefined ? { tty } : {}),
        ...(latestFrame !== null ? { frame: latestFrame } : {}),
      }
    },
    stagedCommands: () => {
      const cmds: { command: string; arguments: Record<string, JsonValue> }[] = []
      for (const p of [...deleted].sort()) {
        if (!overlay.has(p)) cmds.push({ command: 'delete', arguments: { path: p } })
      }
      for (const [p, bytes] of [...overlay.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
        cmds.push({ command: 'writeFile', arguments: { path: p, base64: bytesToBase64(bytes), mode: 0o644 } })
      }
      return cmds
    },
    stdoutText: () => decodeUtf8(concatBytes(...stdoutChunks)),
    stdoutDeltaText: () => decodeUtf8(concatBytes(...stdoutChunks.slice(1))),
    stderrText: () => decodeUtf8(concatBytes(...stderrChunks)),
    latestFrame: () => latestFrame,
    remainingInbox: () => inbox.length,
  }
}

export async function executeWasiProcV3Quantum(options: {
  readonly cas: ContentAddressedStore
  readonly programRef: string
  readonly descriptorMaxFuel: number
  readonly quantum: Record<string, unknown>
  readonly timeMs?: number
  readonly intentId?: string
  readonly partition: CasPartition
}): Promise<{ readonly output: JsonValue; readonly reads: { readonly entries: Record<string, string | null>; readonly dirs: Record<string, string>; readonly log: readonly []; readonly pure: true } }> {
  const { cas, programRef, descriptorMaxFuel, quantum, partition } = options
  const timeMs = options.timeMs ?? 0
  const intentId = options.intentId ?? '0'.repeat(64)
  const program = await readContinuationProgram(cas, programRef, partition)
  const entryName = typeof quantum.entry === 'string' && quantum.entry.length > 0 ? quantum.entry : 'run'
  const entryDef = program.entries.find(e => e.name === entryName)
  if (entryDef === undefined) {
    return { output: { rejected: 'wasi:unknown_entry' }, reads: { entries: {}, dirs: {}, log: [], pure: true } }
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
  const useWasi = quantum.wasi === true || entryName === '_start'

  let prevCheckpointCbor: Uint8Array | undefined
  let prevMemoryRoot: string | null = null
  let prevMemoryBytes: Uint8Array | null = null
  let prevStepIndex = 0
  let prevWasiState: StoredWasiHostState | undefined

  if (typeof quantum.checkpointRoot === 'string' && CAS_REF_RE.test(quantum.checkpointRoot)) {
    const ckptHash = parseCasRef(quantum.checkpointRoot)
    const ckptNode = await cas.get(ckptHash, partition)
    if (ckptNode === null) throw new MissingDependencyError(ckptHash, 'cas')
    const ckpt = JSON.parse(decodeUtf8(ckptNode.bytes)) as Partial<StoredMerkleCheckpoint>
    if (ckpt.format !== WASM_MERKLE_CHECKPOINT_FORMAT || typeof ckpt.memoryRoot !== 'string' || !CAS_REF_RE.test(ckpt.memoryRoot) || typeof ckpt.stackRoot !== 'string' || !CAS_REF_RE.test(ckpt.stackRoot) || !Number.isSafeInteger(ckpt.memoryBytes)) {
      return { output: { rejected: 'wasi:invalid_checkpoint' }, reads: { entries: {}, dirs: {}, log: [], pure: true } }
    }
    prevMemoryRoot = ckpt.memoryRoot
    prevMemoryBytes = await readMerkleMemory(cas, ckpt.memoryRoot, ckpt.memoryBytes as number, partition)
    const stackHash = parseCasRef(ckpt.stackRoot)
    const stackNode = await cas.get(stackHash, partition)
    if (stackNode === null) throw new MissingDependencyError(stackHash, 'cas')
    prevStepIndex = Number(BigInt(ckpt.index ?? '0'))
    prevWasiState = ckpt.wasiState
    const row: readonly CborValue[] = [
      WASM_CONTINUATION_CHECKPOINT,
      ckpt.commitment!,
      ckpt.entry!,
      base64ToBytes(ckpt.argsBase64!),
      ckpt.fuelPolicy!,
      BigInt(ckpt.maxFuel!),
      BigInt(ckpt.quantumFuel!),
      BigInt(ckpt.index!),
      BigInt(ckpt.cumulativeFuelUsed!),
      prevMemoryBytes,
      stackNode.bytes,
      base64ToBytes(ckpt.globalsBase64!),
    ]
    prevCheckpointCbor = encodeCanonicalCbor(row)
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
      stdinBase64: typeof quantum.stdinBase64 === 'string'
        ? quantum.stdinBase64
        : typeof quantum.stdin === 'string' ? bytesToBase64(utf8(quantum.stdin)) : '',
      stdinOffset: 0,
      stdoutBase64: '',
      stderrBase64: '',
      rngCounter: 0,
      inbox: [],
      overlayFiles: {},
      deletedPaths: [],
    }
    const deliveries = Array.isArray(quantum.deliveries) ? (quantum.deliveries as ProcInboxDelivery[]) : []
    const extraStdin: Uint8Array[] = [base64ToBytes(baseState.stdinBase64).subarray(baseState.stdinOffset)]
    const nextInbox: ProcInboxDelivery[] = [...baseState.inbox]
    for (const d of deliveries) {
      if (d.kind === 'stdin' && typeof d.data === 'string') {
        extraStdin.push(utf8(d.data))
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
      vfsAllow: quantum.vfsAllow === undefined ? undefined : Array.isArray(quantum.vfsAllow) ? quantum.vfsAllow as string[] : [],
      topicWrites: Array.isArray(quantum.topicWrites) ? quantum.topicWrites as string[] : [],
      state: {
        ...baseState,
        stdinBase64: bytesToBase64(concatBytes(...extraStdin)),
        stdinOffset: 0,
        inbox: nextInbox,
        ...(nextTty !== undefined ? { tty: nextTty } : {}),
      },
      timeMs,
      intentId,
    })
  }

  let res: Awaited<ReturnType<typeof runWasmContinuationQuantum>>
  try {
    res = await runWasmContinuationQuantum(
      program,
      {
        entry: entryName,
        args,
        fuelPolicy,
        maxFuel,
        quantumFuel,
        ...(wasiHost !== null ? {
          extraImports: wasiHost.imports,
          onMemory: wasiHost.bindMemory,
          shouldYield: wasiHost.shouldYield,
        } : {}),
      },
      prevCheckpointCbor,
    )
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'WASM_CONTINUATION_FAILED'
    return { output: { rejected: `wasi:${msg.toLowerCase()}` }, reads: { entries: {}, dirs: {}, log: [], pure: true } }
  }

  const { rootRef: memoryRoot, dirtyPages } = await writeDirtyMerkleMemory(cas, prevMemoryRoot, prevMemoryBytes, res.memory, partition)
  const usage: UsageVector = {
    wasmOps: res.quantumFuelUsed,
    jsTicks: 0,
    sqlSteps: 0,
    pageReads: prevMemoryBytes !== null ? Math.ceil(prevMemoryBytes.byteLength / CHECKPOINT_PAGE_SIZE) : 0,
    pageWrites: dirtyPages,
    casBytes: dirtyPages * CHECKPOINT_PAGE_SIZE,
    bytesHashed: 0,
    sigVerifies: 0,
  }

  if (res.status === 'suspended') {
    const maxBytes = program.maxMemoryBytes + program.stackMemoryBytes + 65_536
    const decoded = assertCanonicalCbor(res.checkpoint, {
      ...DEFAULT_DECODE_LIMITS,
      maxBytes,
      maxBlobBytes: maxBytes,
      maxBignumBytes: program.maxCounterBytes,
    }) as readonly CborValue[]
    const stackHash = await cas.put(decoded[10] as Uint8Array, [], partition)
    const stored: StoredMerkleCheckpoint = {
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
      stackRoot: casRef(stackHash),
      globalsBase64: bytesToBase64(decoded[11] as Uint8Array),
      ...(wasiHost !== null ? { wasiState: wasiHost.snapshotState() } : {}),
    }
    const ckptHash = await cas.put(utf8(canonicalJson(stored as unknown as JsonValue)), [parseCasRef(memoryRoot), stackHash], partition)
    const output: WasiProcV3QuantumOutput = {
      status: 'suspended',
      ...(wasiHost?.request() ? { httpRequest: wasiHost.request()! } : {}),
      ...(quantum.inspect === true && wasiHost !== null ? { openFds: wasiHost.openFds() } : {}),
      waitReason: wasiHost !== null ? wasiHost.waitReason() : 'quantum',
      waitTimeoutMs: wasiHost !== null ? wasiHost.waitTimeoutMs() : null,
      checkpointRoot: casRef(ckptHash),
      memoryRoot,
      stepIndex: Number(decoded[7]),
      cumulativeFuelUsed: res.cumulativeFuelUsed.toString(),
      quantumFuelUsed: res.quantumFuelUsed,
      ...(wasiHost !== null ? {
        stdout: wasiHost.stdoutText(),
        stdoutDelta: wasiHost.stdoutDeltaText(),
        stderr: wasiHost.stderrText(),
        ...(wasiHost.latestFrame() !== null ? { frame: wasiHost.latestFrame() } : {}),
        remainingInbox: wasiHost.remainingInbox(),
      } : {}),
      usage,
    }
    return {
      output: output as unknown as JsonValue,
      reads: { entries: {}, dirs: {}, log: [], pure: true },
    }
  }

  const exitCode = useWasi && typeof res.value === 'number' ? res.value : 0
  const output: WasiProcV3QuantumOutput = {
    status: 'exited',
    exitCode,
    value: serializeQuantumReturn(res.value),
    memoryRoot,
    stepIndex: prevStepIndex + 1,
    cumulativeFuelUsed: res.cumulativeFuelUsed.toString(),
    quantumFuelUsed: res.quantumFuelUsed,
    ...(wasiHost !== null ? {
      stdout: wasiHost.stdoutText(),
      stdoutDelta: wasiHost.stdoutDeltaText(),
      stderr: wasiHost.stderrText(),
      ...(wasiHost.latestFrame() !== null ? { frame: wasiHost.latestFrame() } : {}),
      commands: wasiHost.stagedCommands(),
      ...(Object.keys(wasiHost.writes).length > 0 ? { writes: wasiHost.writes } : {}),
      remainingInbox: wasiHost.remainingInbox(),
    } : {}),
    usage,
  }
  return {
    output: output as unknown as JsonValue,
    reads: { entries: {}, dirs: {}, log: [], pure: true },
  }
}
