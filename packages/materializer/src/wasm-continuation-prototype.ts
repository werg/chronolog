/**
 * Isolated P1 experiment: portable control-stack suspension for a declared Wasm subset.
 * This is not a derivation profile, a WASI process, or evidence that a received state is correct.
 * The offline compiler in tools/prototypes creates the trusted program description below.
 */
import {
  assertCanonicalCbor, bytesToHex, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor,
  equalBytes, sha256Sync, type CborValue,
} from '@chronolog/canonical'
import { HostFaultError, MissingDependencyError } from './sandbox-errors.js'
import { HOST_CALL_FUEL, hostBytesFuel, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_MAX_CALL_DEPTH } from './wasm-sandbox.js'
import {
  completeWasiImports, deferredDynamicLinkImports, DYNAMIC_LINK_FUNCTIONS, DynamicLinker, DynamicLinkError, emptyDynamicLinkState, isModuleRefusal,
  type DynamicLinkState, type LinkedModule, type SideModule,
} from './wasm-dynamic-linking.js'

export const WASM_CONTINUATION_TRANSFORM = 'chronolog-asyncify-secondary-memory-prototype/v1' as const
export const WASM_CONTINUATION_CHECKPOINT = 'chronolog-wasm-continuation-prototype/v1' as const
export const WASM_CONTINUATION_IMPORT_MODULE = 'chronolog_continuation'
export const WASM_CONTINUATION_IMPORT_NAME = 'poll'
export const WASM_CONTINUATION_MEMORY = '__chronolog_continuation_memory'
export const WASM_CONTINUATION_STACK = '__chronolog_continuation_stack'
export const WASM_CONTINUATION_PREFIX = '__chronolog_continuation_'
/**
 * Under `polls: 'io+fuel'`, the i64 slice mark a main exports and its side modules import: a fuel
 * check stops the program when the fuel left is at or below it. The host sets it each quantum; it
 * is never part of a checkpoint.
 */
export const WASM_CONTINUATION_SLICE = `${WASM_CONTINUATION_PREFIX}slice`

/** The compiler a program's profile names; a process builds side modules only with this one. */
export const WASM_CONTINUATION_COMPILER = 'chronolog-wasm-continuation-compiler/v1+binaryen-123'

export type ContinuationNumericType = 'i32' | 'i64' | 'f32' | 'f64'
/** How a program was compiled (`compileWasmContinuation`), so its side modules build the same way. */
export interface ContinuationProfile {
  readonly compiler: string
  readonly polls: 'fuel' | 'io' | 'io+fuel'
  readonly optimize: 'fast' | 'size' | 'none'
}
export interface ContinuationGlobal {
  readonly exportName: string
  readonly type: ContinuationNumericType
  /** Integer-bit accessors prevent JS from canonicalizing a floating-point global's NaN. */
  readonly getBits?: string
  readonly setBits?: string
}
export interface ContinuationEntry {
  readonly name: string
  readonly params: readonly ContinuationNumericType[]
  readonly results: readonly ContinuationNumericType[]
}
export interface WasmContinuationProgram {
  readonly format: typeof WASM_CONTINUATION_TRANSFORM
  readonly sourceHash: string
  readonly moduleHash: string
  readonly bytes: Uint8Array
  readonly maxMemoryBytes: number
  readonly stackMemoryBytes: number
  readonly globals: readonly ContinuationGlobal[]
  readonly entries: readonly ContinuationEntry[]
  /** Largest static debit; bulk-memory debits additionally scale with their bounded byte count. */
  readonly maxStaticFuelDebit: number
  /** Maximum one-site debit, including a possible u32 bulk-memory length divided by 64. */
  readonly maxFuelDebit: number
  /** Maximum unsigned bytes for cumulative work and transition counters (default 32). */
  readonly maxCounterBytes: number
  /** The compiler and its options; a dynamic main needs one to load side modules. */
  readonly profile?: ContinuationProfile
}
export interface WasmContinuationQuantumOptions {
  readonly entry: string
  readonly args?: readonly (number | bigint)[]
  /** Explicit experimental policy; both its kind and hard cap are bound in every checkpoint. */
  readonly fuelPolicy: 'lifetime' | 'per-transition'
  /** Hard cap for the lifetime or for each individual transition, according to fuelPolicy. */
  readonly maxFuel: number
  /** This transition's allowance. A later transition may choose a different allowance. */
  readonly quantumFuel: number
  /** Optional host imports (e.g. `wasi_snapshot_preview1` / `chronolog_proc`) for WASI continuations. */
  readonly extraImports?: WebAssembly.Imports
  /** Optional callback receiving the live guest linear memory right after instantiation. */
  readonly onMemory?: (memory: WebAssembly.Memory, fuel: WebAssembly.Global) => void
  /** Optional cooperative yield predicate checked at poll sites (e.g. `chronolog_proc.await_input`). */
  readonly shouldYield?: () => boolean
  /**
   * The signal, if any, that ends the program at a quantum boundary: where it resumes from the
   * checkpoint and where it stops. Asked only of a program that takes no signals itself (it
   * imports no `wasi_ext.sig_next`, which a compiled `raise` also uses), and the host takes a
   * signal whose default action ends a process. A returned signal `n` ends the program there with
   * status `128 + n` (`signal` in the result). Both boundaries are fuel counts (or waits), and the
   * queued signals are the step's recorded input, so every replica ends it at the same point.
   */
  readonly boundarySignal?: () => number
  /** The loader of a dynamic main, which imports any of the dl calls (docs/WASI_DYNAMIC_LINKING.md). */
  readonly linking?: ContinuationLinking
}
export interface ContinuationLinking {
  /** A whole file of the process's view, or null. The host records the read. */
  readonly readFile: (path: string) => Uint8Array | null
  readonly cwd: () => string
  readonly libraryPath: () => readonly string[]
  /** Build a side module that `dlopen` loads, from its bytes and the main's profile. */
  readonly build: (side: SideModule) => WasmContinuationProgram
  /**
   * The programs a checkpoint's loaded modules run, as the host stored them with the checkpoint,
   * by the SHA-256 of each module's bytes. The checkpoint's commitments must match.
   */
  readonly stored?: (sourceHash: string) => WasmContinuationProgram | undefined
}

export class WasmContinuationExitSignal extends Error {
  readonly code: number
  /** The signal whose default action ended the program (`code` is then `128 + signal`). */
  readonly signal: number | undefined
  constructor(code: number, signal?: number) {
    super(`WASM_CONTINUATION_EXIT:${code}`)
    this.code = code
    this.signal = signal
  }
}
interface QuantumObservations {
  readonly memory: Uint8Array
  /** Every mutable numeric global, in the compiler's fixed order, as exact little-endian bits. */
  readonly globals: Uint8Array
  /** Work charged against the selected hard budget: lifetime or the current transition. */
  readonly fuelUsed: number
  readonly quantumFuelUsed: number
  /** Exact work over the whole finite prefix, including renewable-budget transitions. */
  readonly cumulativeFuelUsed: bigint
}
export type WasmContinuationQuantumResult = QuantumObservations & (
  | {
    readonly status: 'suspended'; readonly checkpoint: Uint8Array; readonly checkpointHash: string
    /** A dynamic process's side module programs, in load order, which its checkpoint needs. */
    readonly libraries?: readonly WasmContinuationProgram[]
  }
  | {
    readonly status: 'returned'; readonly value: number | bigint | readonly (number | bigint)[] | undefined
    /** The signal that ended it at a boundary (`boundarySignal`); `value` is `128 + signal`. */
    readonly signal?: number
  }
)

const PAGE = 65_536
const scalarBytes = (type: ContinuationNumericType): number => type === 'i32' || type === 'f32' ? 4 : 8
type WasmFunction = (...args: (number | bigint)[]) => number | bigint | (number | bigint)[] | undefined
const FAILURE_BRAND = Symbol.for('chronolog.wasm-continuation-failure')
/**
 * A run refused by the continuation runner's own rules (`code`: `WASM_CONTINUATION_<reason>`): fuel,
 * depth, counters, a checkpoint that does not bind, a guest trap. Its code is the runner's, the
 * same on every engine, unlike an engine error's message.
 */
export class WasmContinuationFailure extends Error {
  readonly code: string
  readonly [FAILURE_BRAND] = true
  constructor(code: string) {
    super(code)
    this.name = 'WasmContinuationFailure'
    this.code = code
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (FAILURE_BRAND in value || Object.prototype.isPrototypeOf.call(WasmContinuationFailure.prototype, value))
  }
}
const fail = (code: string): never => { throw new WasmContinuationFailure(`WASM_CONTINUATION_${code}`) }
const digest = (bytes: Uint8Array): string => bytesToHex(sha256Sync(bytes))

function functionExport(instance: WebAssembly.Instance, name: string): WasmFunction {
  const found = instance.exports[name]
  if (typeof found !== 'function') return fail(`EXPORT_INVALID:${name}`)
  return found as WasmFunction
}
function memoryExport(instance: WebAssembly.Instance, name: string): WebAssembly.Memory {
  const found = instance.exports[name]
  if (!(found instanceof WebAssembly.Memory)) return fail(`EXPORT_INVALID:${name}`)
  return found
}
function globalExport(instance: WebAssembly.Instance, name: string): WebAssembly.Global {
  const found = instance.exports[name]
  if (!(found instanceof WebAssembly.Global)) return fail(`EXPORT_INVALID:${name}`)
  return found
}

function encodeArgs(types: readonly ContinuationNumericType[], args: readonly (number | bigint)[]): Uint8Array {
  if (types.length !== args.length) return fail('ARGS_INVALID')
  const image = new Uint8Array(types.reduce((n, type) => n + scalarBytes(type), 0))
  const view = new DataView(image.buffer)
  let at = 0
  types.forEach((type, i) => {
    const value = args[i]!
    if (type === 'i64') {
      if (typeof value !== 'bigint' || value < -(1n << 63n) || value >= (1n << 64n)) fail('ARGS_INVALID')
      view.setBigInt64(at, value as bigint, true)
    } else {
      if (typeof value !== 'number') fail('ARGS_INVALID')
      if (type === 'i32') {
        if (!Number.isInteger(value) || value < -2_147_483_648 || value > 4_294_967_295) fail('ARGS_INVALID')
        view.setInt32(at, value as number, true)
      } else if (type === 'f32') view.setFloat32(at, value as number, true)
      else view.setFloat64(at, value as number, true)
    }
    at += scalarBytes(type)
  })
  return image
}
function decodeArgs(types: readonly ContinuationNumericType[], image: Uint8Array): (number | bigint)[] {
  const view = new DataView(image.buffer, image.byteOffset, image.byteLength)
  let at = 0
  return types.map(type => {
    const value = type === 'i32' ? view.getInt32(at, true)
      : type === 'i64' ? view.getBigInt64(at, true)
        : type === 'f32' ? view.getFloat32(at, true) : view.getFloat64(at, true)
    at += scalarBytes(type)
    return value
  })
}

function readGlobals(instance: WebAssembly.Instance, globals: readonly ContinuationGlobal[]): Uint8Array {
  const image = new Uint8Array(globals.reduce((n, global) => n + scalarBytes(global.type), 0))
  const view = new DataView(image.buffer)
  let at = 0
  for (const global of globals) {
    const value: unknown = global.getBits === undefined
      ? globalExport(instance, global.exportName).value
      : functionExport(instance, global.getBits)()
    if (scalarBytes(global.type) === 4) {
      if (typeof value !== 'number') fail('GLOBAL_INVALID')
      view.setInt32(at, value as number, true)
    } else {
      if (typeof value !== 'bigint') fail('GLOBAL_INVALID')
      view.setBigInt64(at, value as bigint, true)
    }
    at += scalarBytes(global.type)
  }
  return image
}
function restoreGlobals(instance: WebAssembly.Instance, globals: readonly ContinuationGlobal[], image: Uint8Array): void {
  if (image.length !== globals.reduce((n, global) => n + scalarBytes(global.type), 0)) fail('CHECKPOINT_GLOBALS')
  const view = new DataView(image.buffer, image.byteOffset, image.byteLength)
  let at = 0
  for (const global of globals) {
    const value = scalarBytes(global.type) === 4 ? view.getInt32(at, true) : view.getBigInt64(at, true)
    if (global.setBits === undefined) globalExport(instance, global.exportName).value = value
    else functionExport(instance, global.setBits)(value)
    at += scalarBytes(global.type)
  }
}

function programCommitment(program: WasmContinuationProgram): string {
  return digest(encodeCanonicalCbor([
    program.format, program.sourceHash, program.moduleHash, BigInt(program.maxMemoryBytes), BigInt(program.stackMemoryBytes),
    program.globals.map(global => [global.exportName, global.type, global.getBits ?? null, global.setBits ?? null]),
    program.entries.map(entry => [entry.name, entry.params, entry.results]),
    BigInt(program.maxStaticFuelDebit), BigInt(program.maxFuelDebit), BigInt(program.maxCounterBytes),
    program.profile === undefined ? null : [program.profile.compiler, program.profile.polls, program.profile.optimize],
  ]))
}
interface Checkpoint {
  readonly index: bigint
  readonly cumulativeFuelUsed: bigint
  readonly memory: Uint8Array
  readonly stack: Uint8Array
  readonly globals: Uint8Array
  /** A dynamic process's loaded set, canonical CBOR (see `encodeLinkRow`). */
  readonly link?: Uint8Array
}
/** The loaded set travels with every checkpoint of a dynamic process; this bounds it. */
export const MAX_LINK_BYTES = 1 << 22

/** The loaded set, each module's program commitment and each module's mutable globals, as CBOR. */
function encodeLinkRow(state: DynamicLinkState, commitments: readonly string[], globals: readonly Uint8Array[]): Uint8Array {
  return encodeCanonicalCbor([
    state.modules.map((m, i) => [
      m.path, m.hash, commitments[i]!, m.global, BigInt(m.refs), BigInt(m.memoryBase), BigInt(m.tableBase),
      m.needed.map(BigInt), m.bindings.map(([key, value]) => [key, BigInt(value)]), globals[i]!,
    ]),
    state.slots.map(([index, provider, name]) => [BigInt(index), BigInt(provider), name]),
    BigInt(state.tableSize), BigInt(state.errorBuffer), state.error,
  ])
}
function decodeLinkRow(bytes: Uint8Array): { state: DynamicLinkState; commitments: string[]; globals: Uint8Array[] } {
  const row = assertCanonicalCbor(bytes, { ...DEFAULT_DECODE_LIMITS, maxBytes: MAX_LINK_BYTES, maxBlobBytes: MAX_LINK_BYTES })
  const int = (value: CborValue | undefined, min = 0n): number => {
    if (typeof value !== 'bigint' || value < min || value >= 2n ** 32n) return fail('CHECKPOINT_LINK')
    return Number(value)
  }
  const text = (value: CborValue | undefined): string => typeof value === 'string' ? value : fail('CHECKPOINT_LINK')
  const list = (value: CborValue | undefined): readonly CborValue[] => Array.isArray(value) ? value as readonly CborValue[] : fail('CHECKPOINT_LINK')
  const top = list(row)
  if (top.length !== 5) fail('CHECKPOINT_LINK')
  const commitments: string[] = []
  const globals: Uint8Array[] = []
  const modules: LinkedModule[] = list(top[0]).map((value, i) => {
    const m = list(value)
    if (m.length !== 10 || typeof m[3] !== 'boolean' || !(m[9] instanceof Uint8Array)) fail('CHECKPOINT_LINK')
    commitments.push(text(m[2]))
    globals.push(m[9] as Uint8Array)
    const needed = list(m[7]).map(n => int(n))
    if (needed.some(n => n >= i)) fail('CHECKPOINT_LINK')
    return {
      path: text(m[0]), hash: text(m[1]), global: m[3] as boolean, refs: int(m[4]),
      memoryBase: int(m[5]), tableBase: int(m[6]), needed,
      bindings: list(m[8]).map(b => { const [key, v] = list(b); return [text(key), Number(typeof v === 'bigint' ? v : fail('CHECKPOINT_LINK'))] as const }),
    }
  })
  const slots = list(top[1]).map(value => {
    const [index, provider, name] = list(value)
    return [int(index), int(provider, -1n), text(name)] as const
  })
  const error = top[4] === null ? null : text(top[4])
  return { state: { modules, slots, tableSize: int(top[2]), errorBuffer: int(top[3]), error }, commitments, globals }
}
function readCheckpoint(
  encoded: Uint8Array, program: WasmContinuationProgram, commitment: string,
  entry: string, args: Uint8Array, fuelPolicy: WasmContinuationQuantumOptions['fuelPolicy'], maxFuel: number, dynamic: boolean,
): Checkpoint {
  const maxBytes = program.maxMemoryBytes + program.stackMemoryBytes +
    program.globals.reduce((n, global) => n + scalarBytes(global.type), 0) + args.length + 65_536 + (dynamic ? MAX_LINK_BYTES : 0)
  if (encoded.length > maxBytes) return fail('CHECKPOINT_LIMIT')
  const row = assertCanonicalCbor(encoded, {
    ...DEFAULT_DECODE_LIMITS, maxBytes, maxBlobBytes: maxBytes, maxBignumBytes: program.maxCounterBytes,
  })
  const counterLimit = 1n << BigInt(program.maxCounterBytes * 8)
  if (!Array.isArray(row) || row.length !== (dynamic ? 13 : 12) || row[0] !== WASM_CONTINUATION_CHECKPOINT ||
      row[1] !== commitment || row[2] !== entry || !(row[3] instanceof Uint8Array) || !equalBytes(row[3], args) ||
      row[4] !== fuelPolicy || row[5] !== BigInt(maxFuel) || typeof row[6] !== 'bigint' || row[6] <= 0n || row[6] > BigInt(Number.MAX_SAFE_INTEGER) ||
      typeof row[7] !== 'bigint' || row[7] < 1n || row[7] >= counterLimit ||
      typeof row[8] !== 'bigint' || row[8] < 0n || row[8] >= counterLimit ||
      !(row[9] instanceof Uint8Array) || !(row[10] instanceof Uint8Array) || !(row[11] instanceof Uint8Array) ||
      (dynamic && !(row[12] instanceof Uint8Array))) {
    return fail('CHECKPOINT_BINDING')
  }
  const memory = row[9], stack = row[10], globals = row[11]
  if (memory.length % PAGE !== 0 || memory.length > program.maxMemoryBytes ||
      stack.length !== program.stackMemoryBytes) return fail('CHECKPOINT_MEMORY')
  const stackView = new DataView(stack.buffer, stack.byteOffset, stack.byteLength)
  const used = stackView.getUint32(0, true), end = stackView.getUint32(4, true)
  if (used < 8 || used > stack.length || (used & 3) !== 0 || end !== stack.length) return fail('CHECKPOINT_STACK')
  return { index: row[7], cumulativeFuelUsed: row[8], memory, stack, globals, ...(dynamic ? { link: row[12] as Uint8Array } : {}) }
}

const compiled = new Map<string, Promise<WebAssembly.Module>>()
/** Side modules compile while the main runs, inside its `dlopen`. */
const compiledSides = new Map<string, WebAssembly.Module>()
function compileSide(program: WasmContinuationProgram): WebAssembly.Module {
  let module = compiledSides.get(program.moduleHash)
  if (module === undefined) {
    if (program.format !== WASM_CONTINUATION_TRANSFORM || digest(program.bytes) !== program.moduleHash) fail('PROGRAM_IDENTITY')
    module = new WebAssembly.Module(program.bytes as Uint8Array<ArrayBuffer>)
    compiledSides.set(program.moduleHash, module)
    if (compiledSides.size > 64) compiledSides.delete(compiledSides.keys().next().value!)
  }
  return module
}

/**
 * Execute one bounded quantum in a fresh instance. Resuming supplied bytes is a conditional
 * state transition, not independent verification of their ancestry. No instance escapes, and
 * traps publish no result or continuation. The caller's bytes are never mutated.
 */
export async function runWasmContinuationQuantum(
  suppliedProgram: WasmContinuationProgram,
  options: WasmContinuationQuantumOptions,
  checkpoint?: Uint8Array,
): Promise<WasmContinuationQuantumResult> {
  // Capture all mutable caller inputs before compilation or any other await.
  const program: WasmContinuationProgram = {
    ...suppliedProgram, bytes: new Uint8Array(suppliedProgram.bytes),
    globals: suppliedProgram.globals.map(global => ({ ...global })),
    entries: suppliedProgram.entries.map(entry => ({ ...entry, params: [...entry.params], results: [...entry.results] })),
  }
  const { entry: entryName, fuelPolicy, maxFuel, quantumFuel } = options
  const args = [...(options.args ?? [])]
  if (program.format !== WASM_CONTINUATION_TRANSFORM || digest(program.bytes) !== program.moduleHash) fail('PROGRAM_IDENTITY')
  if (fuelPolicy !== 'lifetime' && fuelPolicy !== 'per-transition') fail('FUEL_POLICY_INVALID')
  if (!Number.isSafeInteger(maxFuel) || maxFuel <= 0 || !Number.isSafeInteger(quantumFuel) || quantumFuel <= 0) fail('FUEL_INVALID')
  const entry = program.entries.find(item => item.name === entryName)
  if (entry === undefined) return fail('ENTRY_INVALID')
  const argsImage = encodeArgs(entry.params, args)
  const commitment = programCommitment(program)
  let modulePromise = compiled.get(program.moduleHash)
  if (modulePromise === undefined) {
    modulePromise = WebAssembly.compile(program.bytes as Uint8Array<ArrayBuffer>)
    compiled.set(program.moduleHash, modulePromise)
    if (compiled.size > 8) compiled.delete(compiled.keys().next().value!)
  }
  const module = await modulePromise
  const linking = WebAssembly.Module.imports(module).some(i => i.module === 'env' && i.kind === 'function' && Object.hasOwn(DYNAMIC_LINK_FUNCTIONS, i.name))
    ? options.linking : undefined
  const previous = checkpoint === undefined ? undefined
    : readCheckpoint(new Uint8Array(checkpoint), program, commitment, entryName, argsImage, fuelPolicy, maxFuel, linking !== undefined)
  let threshold = 0n
  let suspended = false
  /** Guest code the host runs inside a host call (a constructor in `dlopen`) cannot stop. */
  let nested = 0
  // A program that takes no signals itself gets their default actions from the host. One that
  // imports `sig_next`, or `chronolog_proc.poll_event` (which hands it each queued delivery, signals
  // included), takes them when it asks.
  const defaultActions = options.boundarySignal !== undefined &&
    !WebAssembly.Module.imports(module).some(i => (i.module === 'wasi_ext' && i.name === 'sig_next') || (i.module === 'chronolog_proc' && i.name === 'poll_event'))
  const boundary = (): void => {
    if (!defaultActions) return
    const signo = options.boundarySignal?.() ?? 0
    if (signo > 0) throw new WasmContinuationExitSignal(128 + signo, signo)
  }
  const poll = (): void => {
    const state = functionExport(instance, 'asyncify_get_state')()
    if (state === 2) { functionExport(instance, 'asyncify_stop_rewind')(); boundary(); return }
    if (state !== 0) return fail('ASYNCIFY_STATE')
    if (nested > 0) return
    const remaining = globalExport(instance, WASM_FUEL_GLOBAL_EXPORT).value as bigint
    if (remaining > threshold && options.shouldYield?.() !== true) return
    boundary()
    const stack = memoryExport(instance, WASM_CONTINUATION_STACK)
    // This memory is compiler-private. Clearing unused bytes makes repeated checkpoints exact.
    new Uint8Array(stack.buffer).fill(0)
    const view = new DataView(stack.buffer)
    view.setUint32(0, 8, true)
    view.setUint32(4, stack.buffer.byteLength, true)
    suspended = true
    functionExport(instance, 'asyncify_start_unwind')(0)
  }
  // The compiler rejects Wasm start functions, so the import cannot run during construction.
  const dl = deferredDynamicLinkImports()
  const imports: WebAssembly.Imports = {
    ...(options.extraImports ?? {}),
    [WASM_CONTINUATION_IMPORT_MODULE]: { [WASM_CONTINUATION_IMPORT_NAME]: poll },
    ...(linking === undefined ? {} : { env: dl.env }),
  }
  const instance = new WebAssembly.Instance(module, linking === undefined ? imports : completeWasiImports(module, imports))
  const memory = memoryExport(instance, WASM_CONTINUATION_MEMORY)
  options.onMemory?.(memory, globalExport(instance, WASM_FUEL_GLOBAL_EXPORT))
  const stack = memoryExport(instance, WASM_CONTINUATION_STACK)
  if (previous !== undefined) {
    if (previous.memory.length < memory.buffer.byteLength) return fail('CHECKPOINT_MEMORY')
    if (previous.memory.length > memory.buffer.byteLength) {
      try { memory.grow((previous.memory.length - memory.buffer.byteLength) / PAGE) }
      catch { return fail('CHECKPOINT_MEMORY') }
    }
    new Uint8Array(memory.buffer).set(previous.memory)
    new Uint8Array(stack.buffer).set(previous.stack)
    restoreGlobals(instance, program.globals, previous.globals)
    if (functionExport(instance, 'asyncify_get_state')() !== 0) return fail('CHECKPOINT_ASYNCIFY_STATE')
  } else {
    globalExport(instance, WASM_FUEL_GLOBAL_EXPORT).value = BigInt(maxFuel)
    globalExport(instance, WASM_DEPTH_GLOBAL_EXPORT).value = 0
  }
  const fuelGlobal = globalExport(instance, WASM_FUEL_GLOBAL_EXPORT)
  // A dynamic process: its side modules' programs, by content hash.
  const sidePrograms = new Map<string, WasmContinuationProgram>()
  const sideProgram = (hash: string, side: WasmContinuationProgram | undefined): WasmContinuationProgram => {
    const known = sidePrograms.get(hash)
    if (known !== undefined) return known
    // The program must be built from exactly the bytes the process loads, as the main was.
    if (side === undefined || side.sourceHash !== hash || side.stackMemoryBytes !== program.stackMemoryBytes ||
        side.maxMemoryBytes !== program.maxMemoryBytes || side.maxCounterBytes !== program.maxCounterBytes ||
        side.profile?.compiler !== program.profile?.compiler || side.profile?.polls !== program.profile?.polls ||
        side.profile?.optimize !== program.profile?.optimize) {
      return fail('CHECKPOINT_LIBRARY')
    }
    sidePrograms.set(hash, side)
    return side
  }
  const loaded = (hash: string): WasmContinuationProgram => sidePrograms.get(hash) ?? fail('CHECKPOINT_LIBRARY')
  let linker: DynamicLinker | undefined
  if (linking !== undefined) {
    const restored = previous?.link === undefined ? undefined : decodeLinkRow(previous.link)
    linker = new DynamicLinker({
      readFile: linking.readFile, cwd: linking.cwd, libraryPath: linking.libraryPath,
      charge: bytes => {
        fuelGlobal.value = (fuelGlobal.value as bigint) - BigInt(HOST_CALL_FUEL + (bytes > 0 ? hostBytesFuel(bytes) : 0))
        if ((fuelGlobal.value as bigint) < 0n) throw new WebAssembly.RuntimeError('fuel exhausted')
      },
      compile: side => {
        if (program.profile === undefined) throw new DynamicLinkError('program has no compiler profile')
        let built = sidePrograms.get(side.hash)
        try { built ??= linking.build(side) } catch (error) {
          // A library the compiler refuses fails its dlopen, like one the loader refuses.
          if (isModuleRefusal(error)) throw new DynamicLinkError(`refused (${(error as Error).message})`)
          // The compiler failing on this device (out of memory, not loaded, a Binaryen abort, which
          // is a trap of the compiler's own Wasm) is never the guest's outcome: it stops the step.
          if (error instanceof HostFaultError || error instanceof MissingDependencyError) throw error
          throw new HostFaultError(`side module build: ${error instanceof Error ? error.message : String(error)}`, { cause: error })
        }
        return compileSide(sideProgram(side.hash, built))
      },
      compiled: hash => compileSide(loaded(hash)),
      extraImports: { [WASM_CONTINUATION_IMPORT_MODULE]: { [WASM_CONTINUATION_IMPORT_NAME]: poll } },
      callGuest: call => {
        nested++
        try { return call() } finally { nested-- }
      },
    }, instance, restored?.state ?? emptyDynamicLinkState())
    dl.bind(linker)
    if (restored !== undefined) {
      // Each module's stored build must be the one the checkpoint committed to, before any runs.
      restored.state.modules.forEach((record, i) => {
        if (programCommitment(sideProgram(record.hash, linking.stored?.(record.hash))) !== restored.commitments[i]) fail('CHECKPOINT_LINK')
      })
      linker.restore()
      restored.state.modules.forEach((record, i) => restoreGlobals(linker!.instances[i]!, loaded(record.hash).globals, restored.globals[i]!))
    }
  }
  const restoredFuel = fuelGlobal.value as bigint
  if (restoredFuel < 0n || restoredFuel > BigInt(maxFuel)) return fail('CHECKPOINT_FUEL')
  if (previous !== undefined && fuelPolicy === 'lifetime' &&
      previous.cumulativeFuelUsed !== BigInt(maxFuel) - restoredFuel) return fail('CHECKPOINT_FUEL')
  // Renewal is a separately bound policy. Only fuel renews; live call depth and every guest
  // global remain restored. Asyncify skips already charged code while rebuilding the stack.
  if (fuelPolicy === 'per-transition') fuelGlobal.value = BigInt(maxFuel)
  const startingFuel = fuelGlobal.value as bigint
  const depthBefore = globalExport(instance, WASM_DEPTH_GLOBAL_EXPORT).value as number
  if (depthBefore < 0 || depthBefore > WASM_MAX_CALL_DEPTH) return fail('CHECKPOINT_DEPTH')
  threshold = startingFuel - BigInt(quantumFuel)
  // Under `polls: 'io+fuel'` the program tests the slice mark itself and calls `poll` only there.
  const slice = instance.exports[WASM_CONTINUATION_SLICE]
  if (slice instanceof WebAssembly.Global) slice.value = threshold
  let value: number | bigint | (number | bigint)[] | undefined
  let signal: number | undefined
  try {
    if (previous !== undefined) functionExport(instance, 'asyncify_start_rewind')(0)
    value = functionExport(instance, entryName)(...decodeArgs(entry.params, argsImage))
    if (suspended) functionExport(instance, 'asyncify_stop_unwind')()
  } catch (error) {
    if (error instanceof WasmContinuationExitSignal) {
      value = error.code
      signal = error.signal
    } else {
      if ((fuelGlobal.value as bigint) < 0n) return fail('FUEL_EXHAUSTED')
      if ((globalExport(instance, WASM_DEPTH_GLOBAL_EXPORT).value as number) > WASM_MAX_CALL_DEPTH) return fail('DEPTH_EXHAUSTED')
      // The engine's stack or memory, not the program: never an outcome (the host rethrows it as
      // a device fault). An Asyncify stack too small for the frames is a trap while stopping.
      if (!(error instanceof WebAssembly.RuntimeError)) throw error
      if (suspended) return fail('STACK_EXHAUSTED')
      return fail('GUEST_TRAP')
    }
  }
  if (functionExport(instance, 'asyncify_get_state')() !== 0) return fail('ASYNCIFY_STATE')
  const memoryImage = new Uint8Array(memory.buffer).slice()
  const globalsImage = readGlobals(instance, program.globals)
  const fuelUsed = Number(BigInt(maxFuel) - (fuelGlobal.value as bigint))
  const quantumFuelUsed = Number(startingFuel - (fuelGlobal.value as bigint))
  const cumulativeFuelUsed = (previous?.cumulativeFuelUsed ?? 0n) + BigInt(quantumFuelUsed)
  const index = (previous?.index ?? 0n) + 1n
  const counterLimit = 1n << BigInt(program.maxCounterBytes * 8)
  if (index >= counterLimit || cumulativeFuelUsed >= counterLimit) return fail('COUNTER_EXHAUSTED')
  const observations: QuantumObservations = { memory: memoryImage, globals: globalsImage, fuelUsed, quantumFuelUsed, cumulativeFuelUsed }
  if (!suspended) return { status: 'returned', value, ...observations, ...(signal === undefined ? {} : { signal }) }
  const row: readonly CborValue[] = [
    WASM_CONTINUATION_CHECKPOINT, commitment, entryName, argsImage, fuelPolicy, BigInt(maxFuel), BigInt(quantumFuel),
    index, cumulativeFuelUsed, memoryImage, new Uint8Array(stack.buffer).slice(), globalsImage,
    ...(linker === undefined ? [] : [encodeLinkRow(
      linker.state,
      linker.state.modules.map(m => programCommitment(loaded(m.hash))),
      linker.instances.map((side, i) => readGlobals(side, loaded(linker.state.modules[i]!.hash).globals)),
    )]),
  ]
  const encoded = encodeCanonicalCbor(row)
  return {
    status: 'suspended', checkpoint: encoded, checkpointHash: digest(encoded), ...observations,
    ...(linker === undefined ? {} : { libraries: linker.state.modules.map(m => loaded(m.hash)) }),
  }
}
