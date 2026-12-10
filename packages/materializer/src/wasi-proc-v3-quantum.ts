import {
  assertCanonicalCbor,
  base64ToBytes,
  bytesToBase64,
  decodeUtf8,
  DEFAULT_DECODE_LIMITS,
  encodeCanonicalCbor,
  equalBytes,
  utf8,
  type CborValue,
} from '@chronolog/canonical'
import type { UsageVector } from '@chronolog/kernel'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import {
  casRef,
  MerklePageFile,
  parseCasRef,
  type CasPartition,
  type ContentAddressedStore,
} from '@chronolog/records'
import { MissingDependencyError } from './sandbox-errors.js'
import {
  runWasmContinuationQuantum,
  WASM_CONTINUATION_CHECKPOINT,
  type ContinuationEntry,
  type ContinuationGlobal,
  type WASM_CONTINUATION_TRANSFORM,
  type WasmContinuationProgram,
} from './wasm-continuation-prototype.js'

/**
 * Merkle-paged resumable Wasm continuations for `wasi-proc-v3` and `chronolog/proc`.
 *
 * Instead of storing flat monolithic RAM blobs on every suspension, linear memory is stored in a
 * 4 KiB `MerklePageFile` (`memoryRoot`), writing only dirty 4 KiB pages per quantum. Forking a
 * process (`proc/<id>` `fork`) shares `checkpointRoot` and `memoryRoot` in O(1) with zero bytes
 * copied (copy-on-write on subsequent mutations).
 */

export const WASM_CONTINUATION_CAS_FORMAT = 'chronolog-wasm-continuation-program/v1' as const
export const WASM_MERKLE_CHECKPOINT_FORMAT = 'chronolog-wasm-merkle-checkpoint/v1' as const
const CHECKPOINT_PAGE_SIZE = 4096 as const
const CAS_REF_RE = /^cas:sha256-[0-9a-f]{64}$/u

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
}

export interface WasiProcV3QuantumOutput {
  readonly status: 'suspended' | 'exited'
  readonly exitCode?: number
  readonly value?: JsonValue
  readonly checkpointRoot?: string
  readonly memoryRoot: string
  readonly stepIndex: number
  readonly cumulativeFuelUsed: string
  readonly quantumFuelUsed: number
  readonly usage: UsageVector
}

/** Store a compiled Asyncify continuation program in CAS (manifest linking the Wasm binary). */
export async function putWasmContinuationProgram(
  cas: ContentAddressedStore,
  program: WasmContinuationProgram,
  partition: CasPartition = 'public',
): Promise<string> {
  const moduleCasHash = await cas.put(program.bytes, [], partition)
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
  const modNode = await cas.get(moduleCasHash, partition)
  if (modNode === null) throw new MissingDependencyError(moduleCasHash, 'cas')
  return {
    format: parsed.transform!,
    sourceHash: parsed.sourceHash!,
    moduleHash: parsed.moduleHash!,
    bytes: modNode.bytes,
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
): Promise<string> {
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
        if (prevMemoryBytes === null || prevRootHash === null) {
          pf.writeFrom(0, nextMemory)
        } else {
          // Copy-on-write: only write 4 KiB pages that actually changed since the previous checkpoint!
          for (let off = 0; off < nextMemory.byteLength; off += CHECKPOINT_PAGE_SIZE) {
            const end = Math.min(off + CHECKPOINT_PAGE_SIZE, nextMemory.byteLength)
            const nextPage = nextMemory.subarray(off, end)
            const prevPage = off < prevMemoryBytes.byteLength
              ? prevMemoryBytes.subarray(off, Math.min(end, prevMemoryBytes.byteLength))
              : null
            if (prevPage === null || prevPage.byteLength !== nextPage.byteLength || !equalBytes(prevPage, nextPage)) {
              pf.writeFrom(off, nextPage)
            }
          }
        }
        return casRef(pf.commit())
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

export async function executeWasiProcV3Quantum(options: {
  readonly cas: ContentAddressedStore
  readonly programRef: string
  readonly descriptorMaxFuel: number
  readonly quantum: Record<string, unknown>
  readonly partition: CasPartition
}): Promise<{ readonly output: JsonValue; readonly reads: { readonly entries: Record<string, string | null>; readonly dirs: Record<string, string>; readonly log: readonly []; readonly pure: true } }> {
  const { cas, programRef, descriptorMaxFuel, quantum, partition } = options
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

  let prevCheckpointCbor: Uint8Array | undefined
  let prevMemoryRoot: string | null = null
  let prevMemoryBytes: Uint8Array | null = null
  let prevStepIndex = 0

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

  let res: Awaited<ReturnType<typeof runWasmContinuationQuantum>>
  try {
    res = await runWasmContinuationQuantum(program, { entry: entryName, args, fuelPolicy, maxFuel, quantumFuel }, prevCheckpointCbor)
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'WASM_CONTINUATION_FAILED'
    return { output: { rejected: `wasi:${msg.toLowerCase()}` }, reads: { entries: {}, dirs: {}, log: [], pure: true } }
  }

  const memoryRoot = await writeDirtyMerkleMemory(cas, prevMemoryRoot, prevMemoryBytes, res.memory, partition)
  const usage: UsageVector = {
    wasmOps: res.quantumFuelUsed,
    jsTicks: 0,
    sqlSteps: 0,
    pageReads: prevMemoryBytes !== null ? Math.ceil(prevMemoryBytes.byteLength / CHECKPOINT_PAGE_SIZE) : 0,
    pageWrites: Math.ceil(res.memory.byteLength / CHECKPOINT_PAGE_SIZE),
    casBytes: res.memory.byteLength,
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
    }
    const ckptHash = await cas.put(utf8(canonicalJson(stored as unknown as JsonValue)), [parseCasRef(memoryRoot), stackHash], partition)
    const output: WasiProcV3QuantumOutput = {
      status: 'suspended',
      checkpointRoot: casRef(ckptHash),
      memoryRoot,
      stepIndex: Number(decoded[7]),
      cumulativeFuelUsed: res.cumulativeFuelUsed.toString(),
      quantumFuelUsed: res.quantumFuelUsed,
      usage,
    }
    return {
      output: output as unknown as JsonValue,
      reads: { entries: {}, dirs: {}, log: [], pure: true },
    }
  }

  const output: WasiProcV3QuantumOutput = {
    status: 'exited',
    exitCode: 0,
    value: serializeQuantumReturn(res.value),
    memoryRoot,
    stepIndex: prevStepIndex + 1,
    cumulativeFuelUsed: res.cumulativeFuelUsed.toString(),
    quantumFuelUsed: res.quantumFuelUsed,
    usage,
  }
  return {
    output: output as unknown as JsonValue,
    reads: { entries: {}, dirs: {}, log: [], pure: true },
  }
}
