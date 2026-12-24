/**
 * The resumable compiler: ordinary Wasm or WASI code becomes a continuation program that a
 * proc-tree process runs in quanta and stops between them (docs/WASM_CONTINUATIONS.md). Pinned to
 * Binaryen 123, which loads on first use, so code that only runs programs never loads it.
 */
import type binaryen from 'binaryen'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { assertWasmEngineLimits } from './wasm-engine-limits.js'
import { WASI_EXT_IMPORT_MODULE, WASM_DEPTH_GLOBAL_EXPORT, WASM_MAX_CALL_DEPTH } from './wasm-instrumentation.js'
import { instrumentWasmModule, WASM_FUEL_GLOBAL_EXPORT } from './wasm-sandbox.js'
import {
  WASM_CONTINUATION_ARGUMENTS, WASM_CONTINUATION_CALL, WASM_CONTINUATION_CHUNK_DEPTH, WASM_CONTINUATION_FRAME_MEMORY_BYTES, WASM_CONTINUATION_LEAF_DEPTH,
  WASM_CONTINUATION_NEST_NAME, WASM_CONTINUATION_RESULTS,
} from './wasm-continuation-frames.js'
import { lowerWasmExceptions } from './wasm-exception-lowering.js'
import { DYNAMIC_LINK_FUNCTIONS, isDynamicMain, parseSideModule } from './wasm-dynamic-linking.js'
import {
  WASM_CONTINUATION_COMPILER, WASM_CONTINUATION_IMPORT_MODULE, WASM_CONTINUATION_IMPORT_NAME, WASM_CONTINUATION_MEMORY,
  WASM_CONTINUATION_MISS_NAME, WASM_CONTINUATION_PREFIX, WASM_CONTINUATION_RESIDENT, WASM_CONTINUATION_RESIDENT_BYTES,
  WASM_CONTINUATION_RESIDENT_TRANSFORM, WASM_CONTINUATION_SLICE, WASM_CONTINUATION_STACK, WASM_CONTINUATION_TRANSFORM,
  type ContinuationEntry, type ContinuationGlobal, type ContinuationNumericType, type ContinuationProfile, type WasmContinuationProgram,
} from './wasm-continuation-prototype.js'

type Binaryen = typeof binaryen

export interface WasmContinuationCompileOptions {
  readonly maxMemoryBytes: number
  /**
   * The most memory for the frames of calls nested deeper than the engine's stack holds, which a
   * checkpoint keeps as far as it is used. A program whose calls need more ends with
   * `WASM_CONTINUATION_DEPTH_EXHAUSTED`. Default 16 MiB.
   */
  readonly stackMemoryBytes?: number
  readonly maxCounterBytes?: number
  /** WASI, `chronolog_proc` and `wasi_ext` imports. */
  readonly allowWasi?: boolean
  /** A side module (`.so` bytes) of a dynamic main (docs/WASI_DYNAMIC_LINKING.md). */
  readonly side?: boolean
  /**
   * Where the program may stop. `fuel`: at every fuel check, so it runs in bounded quanta.
   * `io`: only where it waits for input, after a read, poll or `await_input` that would block
   * (then the call is made again) and after `sched_yield`. A quantum then runs until the program
   * waits or exits, and Asyncify instruments only the functions that can reach such a call.
   * `io+fuel`: where it waits, as `io`, and also at the first slice stop after its quantum's fuel
   * is used, so a program that never waits still runs in bounded quanta. A slice stop is at the
   * top of each loop iteration and on entry to each function that calls into the program; the
   * fuel checks are unchanged, so the fuel is the same as under `io`. The test is inline (the fuel
   * left against a slice mark the host sets each quantum), so only a quantum's last stop calls
   * the host. Functions without a loop or such a call cannot run long and get no stop.
   * Signals then also land at these stops: see `WASM_CONTINUATION_SIGNAL_EXPORT`.
   */
  readonly polls?: ContinuationProfile['polls']
  /**
   * The cleanup after Asyncify, function by function, so memory stays bounded for any program
   * size. `fast` (and `auto`): merges and drops the temporaries Asyncify adds, which keeps each
   * function's frame small. `size`: also folds code and merges duplicate functions, over the
   * whole module. `none`: no cleanup; a large program's frames can then exceed an engine's stack.
   */
  readonly optimize?: 'auto' | ContinuationProfile['optimize']
  /**
   * Check that a page is resident before every load, store and bulk memory operation
   * (`WASM_CONTINUATION_RESIDENT_TRANSFORM`, docs/LAZY_MEMORY.md, B), so a resume can fill memory
   * as the program touches it instead of loading the whole image first. Off by default: the check
   * costs run time and code size, and a program built with it is a different program.
   */
  readonly residency?: boolean
}

const PAGE = 65_536
const DEFAULT_STACK_BYTES = 256 * PAGE
const reject = (feature: string): never => { throw new Error(`WASM_CONTINUATION_UNSUPPORTED:${feature}`) }
const hash = (bytes: Uint8Array): string => bytesToHex(sha256Sync(bytes))
const POLL = `${WASM_CONTINUATION_PREFIX}poll`
const NEST = `${WASM_CONTINUATION_PREFIX}nest`
const MISS = `${WASM_CONTINUATION_PREFIX}miss`
const RESIDENT_RANGE = `${WASM_CONTINUATION_PREFIX}resident_range`
/** The residency map's internal name in a side module, which imports it. */
const SIDE_RESIDENT = `${WASM_CONTINUATION_PREFIX}resident`
const RESIDENT_SHIFT = 12
/** Calls one function of `WASM_CONTINUATION_CALL`'s tells apart: a power of two. */
const NESTING_GROUP = 1024

function leb(bytes: Uint8Array, at: number): [number, number] {
  let value = 0, shift = 0, byte: number
  do {
    if (at >= bytes.length || shift > 28) reject('residency_binary')
    byte = bytes[at++]!
    value |= (byte & 0x7f) << shift
    shift += 7
  } while (byte & 0x80)
  return [value >>> 0, at]
}
function encodeLeb(value: number): number[] {
  const out: number[] = []
  do {
    let byte = value & 0x7f
    value >>>= 7
    if (value !== 0) byte |= 0x80
    out.push(byte)
  } while (value !== 0)
  return out
}

/**
 * A main module with its residency map appended to its memories (Binaryen's API can only replace
 * them). A module without memory first gets the one it would get anyway: one page, up to the limit.
 * Returns the bytes and the map's index, which is also its name once Binaryen reads them.
 */
function withResidentMemory(bytes: Uint8Array, maxPages: number): { readonly bytes: Uint8Array; readonly index: number } {
  const mapPages = encodeLeb(WASM_CONTINUATION_RESIDENT_BYTES / PAGE)
  const map = [0x01, ...mapPages, ...mapPages]
  const parts: Uint8Array[] = [bytes.subarray(0, 8)]
  let index = -1
  const section = (entries: number, body: readonly number[]): Uint8Array => {
    const content = [...encodeLeb(entries), ...body]
    return Uint8Array.from([5, ...encodeLeb(content.length), ...content])
  }
  for (let at = 8; at < bytes.length;) {
    const id = bytes[at]!
    const [size, start] = leb(bytes, at + 1)
    const end = start + size
    if (end > bytes.length) reject('residency_binary')
    if (id === 2) {
      // Defined memories are named by their own count, so the map's name is only known if the
      // program's memory is its own.
      let [count, p] = leb(bytes, start)
      const skipName = (): void => { const [n, q] = leb(bytes, p); p = q + n }
      const limits = (): void => { const flags = bytes[p++]!; p = leb(bytes, p)[1]; if (flags & 1) p = leb(bytes, p)[1] }
      while (count-- > 0) {
        skipName(); skipName()
        const kind = bytes[p++]
        if (kind === 0) p = leb(bytes, p)[1]
        else if (kind === 1) { p++; limits() } else if (kind === 3) p += 2
        else if (kind === 4) { p++; p = leb(bytes, p)[1] } else reject('residency_memory_import')
      }
    }
    // Memories follow types, imports, functions and tables; anything else comes after them.
    if (index < 0 && id !== 0 && id !== 1 && id !== 2 && id !== 3 && id !== 4) {
      if (id === 5) {
        const [count, body] = leb(bytes, start)
        index = count
        parts.push(section(count + 1, [...bytes.subarray(body, end), ...map]))
        at = end
        continue
      }
      index = 1
      parts.push(section(2, [0x01, ...encodeLeb(1), ...encodeLeb(maxPages), ...map]))
    }
    parts.push(bytes.subarray(at, end))
    at = end
  }
  if (index < 0) {
    index = 1
    parts.push(section(2, [0x01, ...encodeLeb(1), ...encodeLeb(maxPages), ...map]))
  }
  const out = new Uint8Array(parts.reduce((n, part) => n + part.length, 0))
  let at = 0
  for (const part of parts) { out.set(part, at); at += part.length }
  return { bytes: out, index }
}

/** Imports where a program may wait for input, and when such a call would block. */
const WAIT_IMPORTS: ReadonlyMap<string, 'eagain' | 'zero' | 'always'> = new Map([
  ['wasi_snapshot_preview1.fd_read', 'eagain'], ['wasi_snapshot_preview1.poll_oneoff', 'eagain'],
  ['wasi_snapshot_preview1.sched_yield', 'always'], ['chronolog_proc.await_input', 'zero'],
])
/**
 * Under `polls: 'io+fuel'`, also where it waits for a child: a sliced job's child may run as a
 * process of its own, and `waitpid` would block until it ends, as a write to a full pipe between
 * processes would until its reader takes some.
 */
const SLICED_WAIT_IMPORTS: ReadonlyMap<string, 'eagain'> = new Map([['wasi_ext.waitpid', 'eagain'], ['wasi_snapshot_preview1.fd_write', 'eagain']])
const EAGAIN = 6
const EINTR = 27
/**
 * A program that exports its libc `raise(signo)` gets its signals at its stops. One that does not
 * take signals itself through `wasi_ext.sig_next` gets them where it waits under `polls: 'io'` and
 * `'io+fuel'`: a read or poll that would block first raises each queued signal, which runs the
 * program's handler (CPython's raises KeyboardInterrupt on SIGINT) or its default action, and then
 * returns EINTR, as an interrupted read does. Under `'io+fuel'` every such program, also one that
 * takes its signals itself where it waits (a C program on libchronolog-posix, such as a
 * dynamically linked CPython), raises them where it resumes after a fuel stop, so a program that
 * never waits still gets them at the next quantum boundary. The export is removed. (A program with
 * neither gets each signal's default action from the host at a boundary:
 * `runWasmContinuationQuantum`'s `boundarySignal`.)
 */
export const WASM_CONTINUATION_SIGNAL_EXPORT = 'raise'
/** Under `polls: 'io+fuel'`, a dynamic main's signal routine (`() -> i32`), which its side modules call at their stops. */
export const WASM_CONTINUATION_SIGNALS = `${WASM_CONTINUATION_PREFIX}signals`

/** Each function's cleanup after Asyncify. */
const FUNCTION_CLEANUP: Readonly<Record<'fast' | 'size', readonly string[]>> = {
  fast: ['remove-unused-names', 'merge-blocks', 'simplify-locals-nostructure', 'vacuum', 'coalesce-locals', 'reorder-locals', 'vacuum'],
  size: [
    'remove-unused-names', 'merge-blocks', 'simplify-locals-nostructure', 'vacuum', 'coalesce-locals', 'reorder-locals',
    'rse', 'code-folding', 'vacuum', 'remove-unused-names',
  ],
}

const PASS_KEYS = [
  'asyncify-imports', 'asyncify-ignore-imports', 'asyncify-ignore-indirect', 'asyncify-onlylist',
  'asyncify-whitelist', 'asyncify-removelist', 'asyncify-blacklist', 'asyncify-addlist',
  'asyncify-propagate-addlist', 'asyncify-relocatable', 'asyncify-asserts', 'asyncify-verbose',
  'asyncify-memory', 'asyncify-in-secondary-memory', 'asyncify-secondary-memory-size',
]

let loaded: Binaryen | undefined
export function wasmContinuationCompilerLoaded(): boolean { return loaded !== undefined }

/** Load the pinned Binaryen once, for `compileWasmContinuationSync`. */
export async function loadWasmContinuationCompiler(): Promise<void> {
  loaded ??= (await import('binaryen')).default
}

/**
 * Compile a program for proc-tree processes. Exceptions are lowered to plain control flow first,
 * since Asyncify cannot stop inside a handler. Unsupported hidden state (passive segments,
 * mutable tables, reference values) is rejected before anything runs; static tables are rebuilt
 * by instantiating the same code.
 *
 * A dynamic main (it imports `env.dlopen`) and a side module (`side: true`) are compiled to share
 * one process (docs/WASI_DYNAMIC_LINKING.md): the main exports its Asyncify state, and a side
 * imports that state, the Asyncify stack, the counters and its memory and table, so a stop saves
 * the frames of every module into one stack. A side module is built with its main's profile and
 * limits. The result records the profile, from which a process builds the side modules it loads.
 */
export async function compileWasmContinuation(source: Uint8Array, options: WasmContinuationCompileOptions): Promise<WasmContinuationProgram> {
  await loadWasmContinuationCompiler()
  return compileWasmContinuationSync(source, options)
}

/** Compile options with every default filled in: two option sets that resolve alike build the same program. */
export type ResolvedContinuationCompileOptions = Required<Omit<WasmContinuationCompileOptions, 'optimize'>> & { readonly optimize: ContinuationProfile['optimize'] }

export function resolveContinuationCompileOptions(options: WasmContinuationCompileOptions): ResolvedContinuationCompileOptions {
  return {
    maxMemoryBytes: options.maxMemoryBytes,
    stackMemoryBytes: options.stackMemoryBytes ?? DEFAULT_STACK_BYTES,
    maxCounterBytes: options.maxCounterBytes ?? 32,
    allowWasi: options.allowWasi ?? false,
    side: options.side ?? false,
    polls: options.polls ?? 'fuel',
    residency: options.residency ?? false,
    optimize: options.optimize === undefined || options.optimize === 'auto' ? 'fast' : options.optimize,
  }
}

/** The options a side module of `main` is built with: the main's limits and profile. */
export function sideCompileOptions(main: WasmContinuationProgram): WasmContinuationCompileOptions {
  if (main.profile === undefined) throw new Error('WASM_CONTINUATION_NO_PROFILE')
  if (main.profile.compiler !== WASM_CONTINUATION_COMPILER) throw new Error('WASM_CONTINUATION_OTHER_COMPILER')
  return {
    side: true, maxMemoryBytes: main.maxMemoryBytes, stackMemoryBytes: main.stackMemoryBytes,
    maxCounterBytes: main.maxCounterBytes, polls: main.profile.polls, optimize: main.profile.optimize,
    residency: main.format === WASM_CONTINUATION_RESIDENT_TRANSFORM,
  }
}

/** `compileWasmContinuation` once `loadWasmContinuationCompiler` has finished. */
export function compileWasmContinuationSync(source: Uint8Array, options: WasmContinuationCompileOptions): WasmContinuationProgram {
  const binaryen = loaded
  if (binaryen === undefined) throw new Error('WASM_CONTINUATION_COMPILER_NOT_LOADED')
  const raw = new Uint8Array(source)
  const { maxMemoryBytes, stackMemoryBytes, maxCounterBytes, allowWasi, polls, optimize, residency } = resolveContinuationCompileOptions(options)
  if (!Number.isSafeInteger(maxMemoryBytes) || maxMemoryBytes < PAGE || maxMemoryBytes % PAGE !== 0 ||
      !Number.isSafeInteger(stackMemoryBytes) || stackMemoryBytes < PAGE || stackMemoryBytes % PAGE !== 0 ||
      stackMemoryBytes >= 2 ** 32 || maxMemoryBytes >= 2 ** 32 || raw.length > maxMemoryBytes ||
      !Number.isSafeInteger(maxCounterBytes) || maxCounterBytes < 8 || maxCounterBytes > 1024) {
    throw new Error('WASM_CONTINUATION_LIMIT_INVALID')
  }
  if (polls !== 'fuel' && polls !== 'io' && polls !== 'io+fuel') throw new Error('WASM_CONTINUATION_POLLS_INVALID')
  /** Stops where the program waits (`io`, `io+fuel`), and at fuel slices (`io+fuel`). */
  const waits = polls !== 'fuel', sliced = polls === 'io+fuel'
  if (optimize !== 'fast' && optimize !== 'size' && optimize !== 'none') throw new Error('WASM_CONTINUATION_OPTIMIZE_INVALID')
  if (typeof residency !== 'boolean') throw new Error('WASM_CONTINUATION_RESIDENCY_INVALID')
  const profile: ContinuationProfile = { compiler: WASM_CONTINUATION_COMPILER, polls, optimize }

  const numeric = (type: binaryen.Type): ContinuationNumericType => {
    if (type === binaryen.i32) return 'i32'
    if (type === binaryen.i64) return 'i64'
    if (type === binaryen.f32) return 'f32'
    if (type === binaryen.f64) return 'f64'
    return reject('reference_or_vector_value')
  }
  const numericTypes = (type: binaryen.Type): ContinuationNumericType[] => binaryen.expandType(type).map(numeric)
  // Binaryen's C API exposes expression mutation; its TypeScript declarations omit these setters.
  const cApi = binaryen as unknown as Readonly<Record<string, ((...values: number[]) => number) | undefined>>
  const api = (name: string, ...values: number[]): number => {
    const fn = cApi[`_Binaryen${name}`]
    if (fn === undefined) throw new Error(`WASM_CONTINUATION_COMPILER_API:${name}`)
    return fn(...values)
  }

  const side = options.side === true
  const dynamic = !side && isDynamicMain(raw)
  const lowered = side ? lowerWasmExceptions(parseSideModule(raw).prepared, 'side')
    : lowerWasmExceptions(raw, dynamic ? 'main' : 'static')
  const instrumented = instrumentWasmModule(lowered, {
    memoryMaxBytes: maxMemoryBytes,
    ...(allowWasi && !side ? { allowWasiImports: true, allowProcImports: true, allowHttpWait: true } : {}),
    ...(side ? { linking: 'side' as const } : dynamic ? { linking: 'main' as const } : {}),
  })
  // The residency map is a memory of the main's own, after its memory; a side module imports it.
  const mapped = residency && !side ? withResidentMemory(instrumented.bytes, maxMemoryBytes / PAGE) : null
  const module = binaryen.readBinary(mapped?.bytes ?? instrumented.bytes)
  const settings = {
    optimize: binaryen.getOptimizeLevel(), shrink: binaryen.getShrinkLevel(), debug: binaryen.getDebugInfo(),
    fastMath: binaryen.getFastMath(), lowMemoryUnused: binaryen.getLowMemoryUnused(), zeroFilledMemory: binaryen.getZeroFilledMemory(),
  }
  const pin = (level: number): void => {
    binaryen.setOptimizeLevel(level); binaryen.setShrinkLevel(level); binaryen.setDebugInfo(false)
    binaryen.setFastMath(false); binaryen.setLowMemoryUnused(false); binaryen.setZeroFilledMemory(false)
  }
  try {
    // Pin the whole transformation and emission, not just the Asyncify pass. Ambient debug
    // or optimization settings must not change the prepared program's identity.
    pin(0)
    module.setFeatures(binaryen.Features.All)
    let resident: string | null = null
    if (mapped !== null) {
      // Binaryen names a module's memories by index when it has no names
      resident = String(mapped.index)
      const guest = module.hasMemory() ? module.getMemoryInfo('0') : null
      const map = module.getMemoryInfo(resident)
      if (guest === null || (guest.module !== '' && guest.module !== null) || mapped.index !== 1 ||
          map.initial !== WASM_CONTINUATION_RESIDENT_BYTES / PAGE || (map.module !== '' && map.module !== null)) reject('residency_memory')
    } else if (residency) {
      resident = SIDE_RESIDENT
      module.addMemoryImport(resident, 'env', WASM_CONTINUATION_RESIDENT)
    }
    let raise: string | null = null
    if (waits && !side && module.getExport(WASM_CONTINUATION_SIGNAL_EXPORT) !== 0) {
      const exported = binaryen.getExportInfo(module.getExport(WASM_CONTINUATION_SIGNAL_EXPORT))
      if (exported.kind === binaryen.ExternalFunction) {
        const fn = binaryen.getFunctionInfo(module.getFunction(exported.value))
        if (fn.params === binaryen.i32 && fn.results === binaryen.i32) raise = fn.name
        module.removeExport(WASM_CONTINUATION_SIGNAL_EXPORT)
      }
    }
    const entries: ContinuationEntry[] = []
    for (let i = 0; i < module.getNumExports(); i++) {
      const exported = binaryen.getExportInfo(module.getExportByIndex(i))
      if (exported.name.length > 1024) reject('export_name_limit')
      if (exported.name.startsWith(WASM_CONTINUATION_PREFIX) || exported.name.startsWith('asyncify_')) reject('reserved_export')
      if (exported.kind === binaryen.ExternalFunction) {
        const fn = binaryen.getFunctionInfo(module.getFunction(exported.value))
        entries.push({ name: exported.name, params: numericTypes(fn.params), results: numericTypes(fn.results) })
      }
    }
    const functions = Array.from({ length: module.getNumFunctions() }, (_, i) => module.getFunctionByIndex(i))
    const imported = (info: binaryen.FunctionInfo): boolean => info.module !== '' && info.module !== null
    for (const fn of functions) {
      const info = binaryen.getFunctionInfo(fn)
      if (imported(info)) {
        const allowedWasiMod = allowWasi && (info.module === 'wasi_snapshot_preview1' || info.module === 'chronolog_proc' || info.module === WASI_EXT_IMPORT_MODULE)
        const allowedLink = info.module === 'env' && (side || (dynamic && Object.hasOwn(DYNAMIC_LINK_FUNCTIONS, info.base ?? '')))
        if (!allowedWasiMod && !allowedLink) reject('host_import')
      }
      numericTypes(info.params); numericTypes(info.results)
      // Binaryen can introduce tuple locals for multivalue blocks. Validate each component.
      info.vars.forEach(numericTypes)
    }
    for (let i = 0; i < module.getNumGlobals(); i++) numeric(binaryen.getGlobalInfo(module.getGlobalByIndex(i)).type)
    for (let i = 0; i < module.getNumMemorySegments(); i++) {
      // The metering pass strips names; Binaryen 123 names segments "0", "1", ... .
      // Its published typings incorrectly describe a numeric-index method. The real JS
      // API takes the segment name. Positive active-data tests exercise this path too.
      const segments = module as binaryen.Module & { getMemorySegmentInfo(name: string): binaryen.MemorySegmentInfo }
      if (segments.getMemorySegmentInfo(String(i)).passive) reject('passive_segment_state')
    }
    let tableEntries = 0
    for (let i = 0; i < module.getNumTables(); i++) {
      const tableRef = module.getTableByIndex(i)
      if (api('TableGetType', tableRef) !== binaryen.funcref) reject('reference_table')
      const table = binaryen.getTableInfo(tableRef)
      if (table.module !== '' && table.module !== null && !side) reject('table_import')
      tableEntries += table.initial
    }
    for (let i = 0; i < module.getNumElementSegments(); i++) {
      if (api('ElementSegmentIsPassive', module.getElementSegmentByIndex(i)) !== 0) reject('passive_element_segment')
    }
    if (tableEntries > maxMemoryBytes / 8) reject('table_limit')
    // The metering pass strips name sections. Binaryen 123 names the first memory "0".
    // If the original pure function has no memory, this new memory is unreachable by its code.
    if (!module.hasMemory()) module.setMemory(1, maxMemoryBytes / PAGE, null, [], false, false, '0')
    // A side module's memory is the main's.
    if (!side) module.addMemoryExport('0', WASM_CONTINUATION_MEMORY)
    const importedGlobal = (base: string): string => {
      for (let i = 0; i < module.getNumGlobals(); i++) {
        const global = binaryen.getGlobalInfo(module.getGlobalByIndex(i))
        if (global.module === 'env' && global.base === base) return global.name
      }
      return reject('counter_import')
    }
    const fuelName = side ? importedGlobal(WASM_FUEL_GLOBAL_EXPORT) : binaryen.getExportInfo(module.getExport(WASM_FUEL_GLOBAL_EXPORT)).value
    const depthName = side ? importedGlobal(WASM_DEPTH_GLOBAL_EXPORT) : binaryen.getExportInfo(module.getExport(WASM_DEPTH_GLOBAL_EXPORT)).value
    module.addFunctionImport(POLL, WASM_CONTINUATION_IMPORT_MODULE, WASM_CONTINUATION_IMPORT_NAME, binaryen.none, binaryen.none)
    module.addFunctionImport(NEST, WASM_CONTINUATION_IMPORT_MODULE, WASM_CONTINUATION_NEST_NAME, binaryen.createType([binaryen.i32, binaryen.i32]), binaryen.none)
    const poll = (): binaryen.ExpressionRef => module.call(POLL, [], binaryen.none)

    /**
     * The residency check (docs/LAZY_MEMORY.md). Each load and store looks up the map byte of the
     * page its first byte is on. That byte is set while the page or the next one is absent, so one
     * lookup also covers an access that crosses into the next page. A set byte calls
     * `miss(address)`, which returns once both pages are resident or ends the attempt; it never
     * stops through Asyncify, so the check adds no stop sites. A bulk operation checks every page of
     * its ranges first. The checks are added after metering, so they charge no fuel: a program runs
     * and is charged the same whichever pages it found resident.
     *
     * The operands are evaluated into locals first, in their order, so every call an operand makes
     * (a poll that ends the quantum, say) comes before the check: a resumed quantum never continues
     * past a check made in the instance before. A load's pointer has one local per function (nothing
     * runs between its check and the load); a store's or bulk operation's operands, which can hold
     * further stores, one per nesting depth.
     */
    let residentScope: { readonly fn: binaryen.FunctionRef; readonly locals: Map<string, number> } | null = null
    let residentDepth = 0
    const residentLocal = (key: string, type: binaryen.Type): number => {
      const scope = residentScope!
      let index = scope.locals.get(key)
      if (index === undefined) scope.locals.set(key, index = api('FunctionAddVar', scope.fn, type))
      return index
    }
    const residentCheck = (address: number, offset: number): binaryen.ExpressionRef => {
      const at = (): binaryen.ExpressionRef => offset === 0 ? module.local.get(address, binaryen.i32)
        : module.i32.add(module.local.get(address, binaryen.i32), module.i32.const(offset | 0))
      return module.if(module.i32.load8_u(0, 1, module.i32.shr_u(at(), module.i32.const(RESIDENT_SHIFT)), resident!),
        module.call(MISS, [at()], binaryen.none))
    }
    const residentRange = (start: number, size: number): binaryen.ExpressionRef =>
      module.call(RESIDENT_RANGE, [module.local.get(start, binaryen.i32), module.local.get(size, binaryen.i32)], binaryen.none)
    const reachable = (...values: binaryen.ExpressionRef[]): boolean => values.every(v => binaryen.getExpressionType(v) !== binaryen.unreachable)
    /** The expression `instrument` returns for a memory access (its operands already instrumented). */
    const residentAccess = (expression: binaryen.ExpressionRef, info: binaryen.ExpressionInfo): binaryen.ExpressionRef => {
      if (resident === null) return expression
      const depth = residentDepth
      switch (info.id) {
        case binaryen.LoadId: {
          const load = info as binaryen.LoadInfo
          if (!reachable(load.ptr)) return expression
          const address = residentLocal('load', binaryen.i32)
          api('LoadSetPtr', expression, module.local.get(address, binaryen.i32))
          return module.block(null, [module.local.set(address, load.ptr), residentCheck(address, load.offset >>> 0), expression], info.type)
        }
        case binaryen.StoreId: {
          const store = info as binaryen.StoreInfo
          if (!reachable(store.ptr, store.value)) return expression
          const type = binaryen.getExpressionType(store.value)
          const address = residentLocal(`${depth}:address`, binaryen.i32), value = residentLocal(`${depth}:${type}`, type)
          api('StoreSetPtr', expression, module.local.get(address, binaryen.i32))
          api('StoreSetValue', expression, module.local.get(value, type))
          return module.block(null, [module.local.set(address, store.ptr), module.local.set(value, store.value),
            residentCheck(address, store.offset >>> 0), expression], binaryen.none)
        }
        case binaryen.MemoryCopyId: {
          const copy = info as binaryen.MemoryCopyInfo
          if (!reachable(copy.dest, copy.source, copy.size)) return expression
          const [dest, source, size] = ['dest', 'source', 'size'].map(role => residentLocal(`${depth}:${role}`, binaryen.i32)) as [number, number, number]
          api('MemoryCopySetDest', expression, module.local.get(dest, binaryen.i32))
          api('MemoryCopySetSource', expression, module.local.get(source, binaryen.i32))
          api('MemoryCopySetSize', expression, module.local.get(size, binaryen.i32))
          return module.block(null, [module.local.set(dest, copy.dest), module.local.set(source, copy.source), module.local.set(size, copy.size),
            residentRange(dest, size), residentRange(source, size), expression], binaryen.none)
        }
        case binaryen.MemoryFillId: {
          const fill = info as binaryen.MemoryFillInfo
          if (!reachable(fill.dest, fill.value, fill.size)) return expression
          const [dest, value, size] = ['dest', 'source', 'size'].map(role => residentLocal(`${depth}:${role}`, binaryen.i32)) as [number, number, number]
          api('MemoryFillSetDest', expression, module.local.get(dest, binaryen.i32))
          api('MemoryFillSetValue', expression, module.local.get(value, binaryen.i32))
          api('MemoryFillSetSize', expression, module.local.get(size, binaryen.i32))
          return module.block(null, [module.local.set(dest, fill.dest), module.local.set(value, fill.value), module.local.set(size, fill.size),
            residentRange(dest, size), expression], binaryen.none)
        }
        default: return expression
      }
    }
    if (resident !== null) {
      module.addFunctionImport(MISS, WASM_CONTINUATION_IMPORT_MODULE, WASM_CONTINUATION_MISS_NAME, binaryen.i32, binaryen.none)
      // resident_range(start, size): every page of [start, start + size) resident, each absent one
      // missed in turn. A range past the address space checks up to its end; the operation traps
      // there anyway.
      const [start, size, end, at, last] = [0, 1, 2, 3, 4]
      const i32 = (index: number): binaryen.ExpressionRef => module.local.get(index, binaryen.i32)
      const top = WASM_CONTINUATION_RESIDENT_BYTES - 1
      module.addFunction(RESIDENT_RANGE, binaryen.createType([binaryen.i32, binaryen.i32]), binaryen.none,
        [binaryen.i64, binaryen.i32, binaryen.i32], module.block(null, [
          module.if(module.i32.eqz(i32(size)), module.return()),
          module.local.set(end, module.i64.add(module.i64.extend_u(i32(start)), module.i64.extend_u(i32(size)))),
          module.local.set(last, module.i32.wrap(module.i64.shr_u(module.i64.sub(module.local.get(end, binaryen.i64), module.i64.const(1, 0)), module.i64.const(RESIDENT_SHIFT, 0)))),
          module.if(module.i32.gt_u(i32(last), module.i32.const(top)), module.local.set(last, module.i32.const(top))),
          module.local.set(at, module.i32.shr_u(i32(start), module.i32.const(RESIDENT_SHIFT))),
          module.loop('scan', module.block(null, [
            module.if(module.i32.load8_u(0, 1, i32(at), resident),
              module.call(MISS, [module.i32.shl(i32(at), module.i32.const(RESIDENT_SHIFT))], binaryen.none)),
            module.local.set(at, module.i32.add(i32(at), module.i32.const(1))),
            module.br('scan', module.i32.le_u(i32(at), i32(last))),
          ])),
        ]))
    }

    // Under `polls: 'io'` and `'io+fuel'`, each waiting import is called through a wrapper that
    // stops only when the call would block, and then calls it again.
    const wrappers = new Map<string, string>()
    // Where the program waits, the routine that raises its signals (none when it takes them there
    // itself); at its slice stops, the routine (also when it takes them itself where it waits).
    let signals: string | null = null
    let stopSignals: string | null = null
    if (waits) {
      const infos = functions.map(fn => binaryen.getFunctionInfo(fn))
      const ownNext = infos.find(f => f.module === WASI_EXT_IMPORT_MODULE && f.base === 'sig_next')
      if (raise !== null && (sliced || !ownNext)) {
        // Take each queued signal (through 4 bytes at address 0, restored before the handler
        // runs) and raise it. Returns whether one was taken.
        const next = ownNext?.name ?? `${WASM_CONTINUATION_PREFIX}sig_next`
        if (!ownNext) module.addFunctionImport(next, WASI_EXT_IMPORT_MODULE, 'sig_next', binaryen.i32, binaryen.i32)
        const [saved, signo, taken] = [0, 1, 2]
        const local = (i: number): binaryen.ExpressionRef => module.local.get(i, binaryen.i32)
        const body = module.block(null, [
          module.loop('next', module.block(null, [
            module.local.set(saved, module.i32.load(0, 4, module.i32.const(0))),
            module.drop(module.call(next, [module.i32.const(0)], binaryen.i32)),
            module.local.set(signo, module.i32.load(0, 4, module.i32.const(0))),
            module.i32.store(0, 4, module.i32.const(0), local(saved)),
            module.if(local(signo), module.block(null, [
              module.drop(module.call(raise, [local(signo)], binaryen.i32)),
              module.local.set(taken, module.i32.const(1)),
              module.br('next'),
            ])),
          ])),
          local(taken),
        ], binaryen.i32)
        stopSignals = WASM_CONTINUATION_SIGNALS
        module.addFunction(stopSignals, binaryen.none, binaryen.i32, [binaryen.i32, binaryen.i32, binaryen.i32], body)
        if (!ownNext) signals = stopSignals
      }
      if (sliced && side) {
        // A side module's stops raise through its main's routine; where it waits it has none of its own.
        module.addFunctionImport(WASM_CONTINUATION_SIGNALS, 'env', WASM_CONTINUATION_SIGNALS, binaryen.none, binaryen.i32)
        stopSignals = WASM_CONTINUATION_SIGNALS
        signals = WASM_CONTINUATION_SIGNALS
      } else if (sliced && dynamic) {
        // A dynamic main exports one for its side modules, which does nothing when it has none.
        if (stopSignals === null) module.addFunction(WASM_CONTINUATION_SIGNALS, binaryen.none, binaryen.i32, [], module.i32.const(0))
        module.addFunctionExport(WASM_CONTINUATION_SIGNALS, WASM_CONTINUATION_SIGNALS)
      }
      for (const info of infos) {
        const kind = WAIT_IMPORTS.get(`${info.module}.${info.base}`) ?? (sliced ? SLICED_WAIT_IMPORTS.get(`${info.module}.${info.base}`) : undefined)
        if (kind === undefined || info.results !== binaryen.i32) continue
        const params = binaryen.expandType(info.params)
        const result = params.length
        const call = (): binaryen.ExpressionRef => module.call(info.name, params.map((t, i) => module.local.get(i, t)), binaryen.i32)
        const value = (): binaryen.ExpressionRef => module.local.get(result, binaryen.i32)
        const blocked = (): binaryen.ExpressionRef => kind === 'eagain'
          ? module.i32.eq(value(), module.i32.const(EAGAIN)) : module.i32.eqz(value())
        const interrupt = (): binaryen.ExpressionRef => module.local.set(result, module.i32.const(EINTR))
        // With signals: one already queued interrupts the wait before it stops, and one that came
        // while it was stopped interrupts it when it would still block.
        const interruptible = kind === 'eagain' && signals !== null
        const waited = module.block(null, [poll(), module.local.set(result, call()),
          ...(interruptible ? [module.if(blocked(), module.if(module.call(signals!, [], binaryen.i32), interrupt()))] : [])])
        const body = module.block(null, kind === 'always'
          ? [module.local.set(result, call()), poll(), value()]
          : [module.local.set(result, call()),
              module.if(blocked(), interruptible ? module.if(module.call(signals!, [], binaryen.i32), interrupt(), waited) : waited),
              value()],
        binaryen.i32)
        const name = `${WASM_CONTINUATION_PREFIX}wait_${wrappers.size}`
        module.addFunction(name, info.params, binaryen.i32, [binaryen.i32], body)
        wrappers.set(info.name, name)
      }
    }
    // Under `polls: 'io+fuel'`, the slice mark: a main's own (exported, never in a checkpoint), a
    // side module's imported from its main.
    if (sliced) {
      if (side) module.addGlobalImport(WASM_CONTINUATION_SLICE, 'env', WASM_CONTINUATION_SLICE, binaryen.i64, true)
      else {
        module.addGlobal(WASM_CONTINUATION_SLICE, binaryen.i64, true, module.i64.const(0, 0))
        module.addGlobalExport(WASM_CONTINUATION_SLICE, WASM_CONTINUATION_SLICE)
      }
    }
    // Calls that return within a bounded amount of work: host calls (a wait among them, which
    // stops by itself where it would block), except a side module's calls into the other modules.
    const boundedCalls = new Set<string>()
    for (const fn of functions) {
      const info = binaryen.getFunctionInfo(fn)
      if (imported(info) && !(side && info.module === 'env')) boundedCalls.add(info.name)
    }
    /**
     * Under `polls: 'io+fuel'`, a slice stop: once the fuel left reaches the slice mark, stop, and
     * when resumed raise the queued signals. With signals both are one call to a helper, so each
     * stop is one call site for Asyncify.
     */
    let stopCall = POLL
    if (sliced && stopSignals !== null) {
      stopCall = `${WASM_CONTINUATION_PREFIX}slice_stop`
      module.addFunction(stopCall, binaryen.none, binaryen.none, [], module.block(null, [poll(), module.drop(module.call(stopSignals, [], binaryen.i32))]))
    }
    const sliceStop = (): binaryen.ExpressionRef => module.if(
      module.i64.le_s(module.global.get(fuelName, binaryen.i64), module.global.get(WASM_CONTINUATION_SLICE, binaryen.i64)),
      module.call(stopCall, [], binaryen.none))
    /**
     * Where a slice may stop (docs/WASM_CONTINUATIONS.md): at the top of every loop iteration, and
     * on entry to a function that calls one that is not a host call (directly, through the table, or
     * into another module), which is the only other way a program runs long (recursion). A
     * function with neither gets no stop, and Asyncify leaves it as it was unless it calls one that
     * may stop. The fuel guards are left as they are: every replica charges the same fuel, and only
     * where a pause may come changes.
     */
    let current: { readonly slicing: boolean; calls: boolean; weight: number; depthGuard: binaryen.ExpressionRef } = { slicing: false, calls: false, weight: 0, depthGuard: 0 }

    const debit = { max: 0, checks: 0, bulk: false }
    /**
     * Visit the entire supported IR: under `polls: 'fuel'` each fuel guard gains a poll call, and
     * under `polls: 'io+fuel'` each loop iteration a slice stop (a function calling into the
     * program gets one on entry, below).
     */
    const instrument = (expression: binaryen.ExpressionRef): binaryen.ExpressionRef => {
      if (expression === 0) return 0
      const info = binaryen.getExpressionInfo(expression)
      if (info.type !== binaryen.unreachable && info.type !== binaryen.none) numericTypes(info.type)
      const child = (name: string, value: binaryen.ExpressionRef): void => {
        if (value !== 0) api(name, expression, instrument(value))
      }
      const children = (name: string, values: readonly binaryen.ExpressionRef[]): void => {
        values.forEach((value, i) => api(name, expression, i, instrument(value)))
      }
      switch (info.id) {
        case binaryen.BlockId: children('BlockSetChildAt', (info as binaryen.BlockInfo).children); break
        case binaryen.IfId: {
          const branch = info as binaryen.IfInfo
          child('IfSetCondition', branch.condition)
          child('IfSetIfTrue', branch.ifTrue)
          child('IfSetIfFalse', branch.ifFalse)
          const condition = binaryen.getExpressionInfo(branch.condition)
          if (condition.id === binaryen.BinaryId) {
            const comparison = condition as binaryen.BinaryInfo
            const left = binaryen.getExpressionInfo(comparison.left)
            const right = binaryen.getExpressionInfo(comparison.right)
            const zero = right.id === binaryen.ConstId ? (right as binaryen.ConstInfo).value : null
            if (comparison.op === binaryen.LtSInt64 && left.id === binaryen.GlobalGetId &&
                (left as binaryen.GlobalGetInfo).name === fuelName && zero !== null && typeof zero === 'object' &&
                !Array.isArray(zero) && zero.low === 0 && zero.high === 0 &&
                binaryen.getExpressionInfo(branch.ifTrue).id === binaryen.UnreachableId && branch.ifFalse === 0) {
              debit.checks++
              if (polls === 'fuel') return module.block(null, [expression, poll()])
            }
            if (current.depthGuard === 0 && comparison.op === binaryen.GtUInt32 && left.id === binaryen.GlobalGetId &&
                (left as binaryen.GlobalGetInfo).name === depthName && zero === WASM_MAX_CALL_DEPTH) current.depthGuard = expression
          }
          break
        }
        case binaryen.LoopId: {
          const body = instrument((info as binaryen.LoopInfo).body)
          api('LoopSetBody', expression, current.slicing ? module.block(null, [sliceStop(), body], binaryen.auto) : body)
          break
        }
        case binaryen.BreakId: {
          const branch = info as binaryen.BreakInfo
          child('BreakSetCondition', branch.condition); child('BreakSetValue', branch.value); break
        }
        case binaryen.SwitchId: {
          const branch = info as binaryen.SwitchInfo
          child('SwitchSetCondition', branch.condition); child('SwitchSetValue', branch.value); break
        }
        case binaryen.CallId: {
          const call = info as binaryen.CallInfo
          const wrapper = wrappers.get(call.target)
          if (!boundedCalls.has(call.target)) current.calls = true
          if (wrapper !== undefined) (binaryen as unknown as { Call: { setTarget(call: number, target: string): void } }).Call.setTarget(expression, wrapper)
          children('CallSetOperandAt', call.operands); break
        }
        case binaryen.CallIndirectId: {
          const call = info as binaryen.CallIndirectInfo
          current.calls = true
          child('CallIndirectSetTarget', call.target); children('CallIndirectSetOperandAt', call.operands); break
        }
        case binaryen.LocalSetId: child('LocalSetSetValue', (info as binaryen.LocalSetInfo).value); break
        case binaryen.GlobalSetId: {
          const global = info as binaryen.GlobalSetInfo
          if (global.name === depthName && current.weight === 0) {
            const right = binaryen.getExpressionInfo((binaryen.getExpressionInfo(global.value) as binaryen.BinaryInfo).right)
            current.weight = (right as binaryen.ConstInfo).value as number
          }
          if (global.name === fuelName) {
            const value = binaryen.getExpressionInfo(global.value)
            if (value.id === binaryen.BinaryId) {
              const right = binaryen.getExpressionInfo((value as binaryen.BinaryInfo).right)
              if (right.id === binaryen.ConstId) {
                const cost = (right as binaryen.ConstInfo).value
                if (typeof cost === 'object' && !Array.isArray(cost)) debit.max = Math.max(debit.max, cost.low >>> 0)
              }
            }
          }
          child('GlobalSetSetValue', global.value); break
        }
        case binaryen.LoadId:
          child('LoadSetPtr', (info as binaryen.LoadInfo).ptr)
          return residentAccess(expression, binaryen.getExpressionInfo(expression))
        case binaryen.StoreId: {
          const store = info as binaryen.StoreInfo
          residentDepth++
          child('StoreSetPtr', store.ptr); child('StoreSetValue', store.value)
          residentDepth--
          return residentAccess(expression, binaryen.getExpressionInfo(expression))
        }
        case binaryen.UnaryId: child('UnarySetValue', (info as binaryen.UnaryInfo).value); break
        case binaryen.BinaryId: {
          const operation = info as binaryen.BinaryInfo
          child('BinarySetLeft', operation.left); child('BinarySetRight', operation.right); break
        }
        case binaryen.SelectId: {
          const selection = info as binaryen.SelectInfo
          child('SelectSetIfTrue', selection.ifTrue); child('SelectSetIfFalse', selection.ifFalse)
          child('SelectSetCondition', selection.condition); break
        }
        case binaryen.DropId: child('DropSetValue', (info as binaryen.DropInfo).value); break
        case binaryen.ReturnId: child('ReturnSetValue', (info as binaryen.ReturnInfo).value); break
        case binaryen.MemoryGrowId: child('MemoryGrowSetDelta', (info as binaryen.MemoryGrowInfo).delta); break
        case binaryen.MemoryCopyId: {
          debit.bulk = true
          const copy = info as binaryen.MemoryCopyInfo
          residentDepth++
          child('MemoryCopySetDest', copy.dest); child('MemoryCopySetSource', copy.source); child('MemoryCopySetSize', copy.size)
          residentDepth--
          return residentAccess(expression, binaryen.getExpressionInfo(expression))
        }
        case binaryen.MemoryFillId: {
          debit.bulk = true
          const fill = info as binaryen.MemoryFillInfo
          residentDepth++
          child('MemoryFillSetDest', fill.dest); child('MemoryFillSetValue', fill.value); child('MemoryFillSetSize', fill.size)
          residentDepth--
          return residentAccess(expression, binaryen.getExpressionInfo(expression))
        }
        case binaryen.TupleMakeId: children('TupleMakeSetOperandAt', (info as binaryen.TupleMakeInfo).operands); break
        case binaryen.TupleExtractId: child('TupleExtractSetTuple', (info as binaryen.TupleExtract).tuple); break
        case binaryen.MemoryInitId: case binaryen.DataDropId: return reject('passive_segment_state')
        case binaryen.TableGetId: case binaryen.TableSetId: case binaryen.TableGrowId:
        case binaryen.TableFillId: case binaryen.TableCopyId: return reject('mutable_table_state')
        case binaryen.NopId: case binaryen.LocalGetId: case binaryen.GlobalGetId: case binaryen.ConstId:
        case binaryen.MemorySizeId: case binaryen.UnreachableId: break
        default: return reject(`expression_${info.id}`)
      }
      return expression
    }
    /**
     * Calls nested deeply (`ContinuationFrames`). A function that calls into the program can recurse.
     * Where the metering ends the program at the counted depth, it instead compares with what a chunk
     * holds, and past that the call goes on in another chunk: `nest` runs it, by its number in
     * `nesting`, with the arguments and results in the frame memory. So a call that finds room costs
     * what it did. A single frame over the whole limit still ends the program.
     */
    const nesting: string[] = []
    /** What moves a call's values to the frame memory and from there, by their types: imports for Asyncify, which adds that memory. */
    const moves = new Map<string, { readonly type: binaryen.Type; readonly kind: 'arguments' | 'results' | 'take' }>()
    const mover = (type: binaryen.Type, kind: 'arguments' | 'results' | 'take'): string => {
      const name = `${WASM_CONTINUATION_PREFIX}${kind}_${binaryen.expandType(type).join('_')}`
      if (!moves.has(name)) {
        moves.set(name, { type, kind })
        module.addFunctionImport(name, WASM_CONTINUATION_PREFIX, name, kind === 'take' ? binaryen.none : type, kind === 'take' ? type : binaryen.none)
      }
      return name
    }
    const nestWhenFull = (name: string, params: binaryen.Type, results: binaryen.Type): void => {
      const { depthGuard, weight } = current
      const depth = (): binaryen.ExpressionRef => module.global.get(depthName, binaryen.i32)
      const types = binaryen.expandType(params)
      api('IfSetCondition', depthGuard, module.i32.gt_u(depth(), module.i32.const(Math.max(weight, WASM_CONTINUATION_CHUNK_DEPTH))))
      api('IfSetIfTrue', depthGuard, module.block(null, [
        module.global.set(depthName, module.i32.sub(depth(), module.i32.const(weight))),
        ...(types.length > 0 ? [module.call(mover(params, 'arguments'), types.map((type, i) => module.local.get(i, type)), binaryen.none)] : []),
        module.call(NEST, [module.i32.const(nesting.length), module.i32.const(weight)], binaryen.none),
        results === binaryen.none ? module.return() : module.return(module.call(mover(results, 'take'), [], results)),
      ]))
      nesting.push(name)
    }
    // Under `polls: 'io'`, the signal helper reads and restores the word at address 0: it is checked too.
    const signalsFunction = resident !== null && stopSignals !== null && !side ? module.getFunction(stopSignals) : null
    const bodies = [...functions, ...(signalsFunction !== null ? [signalsFunction] : [])]
    for (const fn of bodies) {
      const info = binaryen.getFunctionInfo(fn)
      if (imported(info) || info.body === 0) continue
      // The program's own functions stop at slices; the signal helper, which is ours, does not
      current = { slicing: sliced && fn !== signalsFunction, calls: false, weight: 0, depthGuard: 0 }
      residentScope = { fn, locals: new Map() }
      const body = instrument(info.body)
      if ((current.calls || current.weight > WASM_CONTINUATION_LEAF_DEPTH) && current.depthGuard !== 0 && current.weight <= WASM_MAX_CALL_DEPTH) nestWhenFull(info.name, info.params, info.results)
      api('FunctionSetBody', fn, current.slicing && current.calls ? module.block(null, [sliceStop(), body], binaryen.auto) : body)
    }
    residentScope = null
    /** Adds `WASM_CONTINUATION_CALL` and the functions in `moves`. After Asyncify: a frame never lies in them. */
    const nestedCalls = (): void => {
      const memory = 'asyncify_memory'
      const loads = (types: readonly binaryen.Type[], from: number): binaryen.ExpressionRef[] => types.map((type, i) => {
        const at = module.i32.const(from + 8 * i)
        return type === binaryen.i32 ? module.i32.load(0, 4, at, memory) : type === binaryen.i64 ? module.i64.load(0, 8, at, memory)
          : type === binaryen.f32 ? module.f32.load(0, 4, at, memory) : module.f64.load(0, 8, at, memory)
      })
      const stores = (types: readonly binaryen.Type[], to: number): binaryen.ExpressionRef[] => types.map((type, i) => {
        const at = module.i32.const(to + 8 * i), value = module.local.get(i, type)
        return type === binaryen.i32 ? module.i32.store(0, 4, at, value, memory) : type === binaryen.i64 ? module.i64.store(0, 8, at, value, memory)
          : type === binaryen.f32 ? module.f32.store(0, 4, at, value, memory) : module.f64.store(0, 8, at, value, memory)
      })
      /** Calls `name` with the arguments in the frame memory and leaves its results there; `vars` gains the locals this takes. */
      const call = (name: string, vars: binaryen.Type[]): binaryen.ExpressionRef => {
        const { params, results } = binaryen.getFunctionInfo(module.getFunction(name)), types = binaryen.expandType(results)
        const called = module.call(name, loads(binaryen.expandType(params), WASM_CONTINUATION_ARGUMENTS), results)
        if (types.length === 0) return called
        if (types.length === 1) return module.call(mover(results, 'results'), [called], binaryen.none)
        if (!vars.includes(results)) vars.push(results)
        const tuple = 1 + vars.indexOf(results)
        return module.block(null, [module.local.set(tuple, called), module.call(mover(results, 'results'),
          types.map((_, i) => module.tuple.extract(module.local.get(tuple, results), i)), binaryen.none)])
      }
      /** A function that calls the `index`-th of `bodies`. */
      const choose = (name: string, index: binaryen.ExpressionRef, bodies: readonly binaryen.ExpressionRef[], vars: binaryen.Type[]): void => {
        const label = (i: number): string => `case${i}`
        let body = module.block(null, [module.if(module.i32.ge_u(index, module.i32.const(bodies.length)), module.unreachable()),
          module.switch(bodies.map((_, i) => label(i)), label(0), module.copyExpression(index))])
        bodies.forEach((expression, i) => { body = module.block(null, [module.block(label(i), [body]), expression, module.return()]) })
        module.addFunction(name, binaryen.i32, binaryen.none, vars, body)
      }
      const local = (): binaryen.ExpressionRef => module.local.get(0, binaryen.i32)
      // In groups, so that no function is large
      const groups: binaryen.ExpressionRef[] = []
      for (let first = 0; first < nesting.length; first += NESTING_GROUP) {
        const name = `${WASM_CONTINUATION_PREFIX}call_${groups.length}`, vars: binaryen.Type[] = []
        const bodies = nesting.slice(first, first + NESTING_GROUP).map(fn => call(fn, vars))
        choose(name, module.i32.and(local(), module.i32.const(NESTING_GROUP - 1)), bodies, vars)
        groups.push(module.call(name, [local()], binaryen.none))
      }
      if (groups.length > 0) choose(WASM_CONTINUATION_CALL, module.i32.div_u(local(), module.i32.const(NESTING_GROUP)), groups, [])
      else module.addFunction(WASM_CONTINUATION_CALL, binaryen.i32, binaryen.none, [], module.unreachable())
      module.addFunctionExport(WASM_CONTINUATION_CALL, WASM_CONTINUATION_CALL)
      for (const [name, { type, kind }] of moves) {
        const types = binaryen.expandType(type)
        module.removeFunction(name)
        if (kind !== 'take') module.addFunction(name, type, binaryen.none, [], module.block(null, stores(types, kind === 'results' ? WASM_CONTINUATION_RESULTS : WASM_CONTINUATION_ARGUMENTS)))
        else {
          const values = loads(types, WASM_CONTINUATION_RESULTS)
          module.addFunction(name, binaryen.none, type, [], values.length === 1 ? values[0]! : module.tuple.make(values))
        }
      }
    }
    if (polls === 'fuel' && debit.checks === 0 && functions.length > 0) throw new Error('WASM_CONTINUATION_NO_CHECKPOINT_SITES')
    const ownGlobals = module.getNumGlobals()
    const saved = PASS_KEYS.map(key => [key, binaryen.getPassArgument(key)] as const)
    try {
      for (const key of PASS_KEYS) binaryen.setPassArgument(key, null)
      // A side module's calls into the other modules may stop, like its polls. A residency miss
      // never stops: it ends the attempt, so the check adds no stop sites for Asyncify to unwind.
      binaryen.setPassArgument('asyncify-imports', [
        `${WASM_CONTINUATION_IMPORT_MODULE}.${WASM_CONTINUATION_IMPORT_NAME}`, `${WASM_CONTINUATION_IMPORT_MODULE}.${WASM_CONTINUATION_NEST_NAME}`,
        ...(side ? ['env.*'] : []),
      ].join())
      binaryen.setPassArgument('asyncify-in-secondary-memory', '1')
      binaryen.setPassArgument('asyncify-secondary-memory-size', String(WASM_CONTINUATION_FRAME_MEMORY_BYTES / PAGE))
      if (side) binaryen.setPassArgument('asyncify-relocatable', '1')
      // Above level 0, Asyncify merges each function's temporaries before it adds the code that
      // saves every local, which is what keeps frames small.
      if (optimize !== 'none') pin(optimize === 'size' ? 2 : 1)
      module.runPasses(['asyncify'])
      pin(0)
    } finally {
      for (const [key, value] of saved) binaryen.setPassArgument(key, value)
    }
    if (optimize !== 'none') {
      // Asyncify gives each call site its own temporaries, so a large function can end with tens
      // of thousands of locals and a frame bigger than an engine's stack. Merge them one
      // function at a time, which keeps the compiler's memory bounded by the largest function.
      pin(optimize === 'size' ? 2 : 1)
      const passes = [...FUNCTION_CLEANUP[optimize]]
      for (let i = 0; i < module.getNumFunctions(); i++) {
        const fn = module.getFunctionByIndex(i)
        if (!imported(binaryen.getFunctionInfo(fn))) module.runPassesOnFunction(fn, passes)
      }
      nestedCalls()
      if (optimize === 'size') module.runPasses(['duplicate-function-elimination', 'merge-similar-functions'])
      pin(0)
    } else nestedCalls()
    if (side) {
      // One Asyncify stack for the process: the main's.
      module.addMemoryImport('asyncify_memory', 'env', WASM_CONTINUATION_STACK)
    } else {
      module.addMemoryExport('asyncify_memory', WASM_CONTINUATION_STACK)
      if (resident !== null) module.addMemoryExport(resident, WASM_CONTINUATION_RESIDENT)
      // The state a side module's Asyncify code imports.
      if (dynamic) for (const name of ['__asyncify_state', '__asyncify_data']) module.addGlobalExport(name, name)
    }
    const globals: ContinuationGlobal[] = []
    for (let i = 0; i < module.getNumGlobals(); i++) {
      const global = binaryen.getGlobalInfo(module.getGlobalByIndex(i))
      const type = numeric(global.type)
      // An imported global belongs to the main or the host, which restore it. The slice mark is set
      // by the host each quantum, and what Asyncify adds by each resume: left over from a stop, it
      // would tell where quanta ended.
      if (i >= ownGlobals || !global.mutable || (global.module !== '' && global.module !== null) || global.name === WASM_CONTINUATION_SLICE) continue
      const exportName = `${WASM_CONTINUATION_PREFIX}global_${i}`
      module.addGlobalExport(global.name, exportName)
      if (type === 'f32' || type === 'f64') {
        const wide = type === 'f64', integer = wide ? binaryen.i64 : binaryen.i32
        const getBits = `${exportName}_get_bits`, setBits = `${exportName}_set_bits`
        module.addFunction(getBits, binaryen.none, integer, [], wide
          ? module.i64.reinterpret(module.global.get(global.name, global.type))
          : module.i32.reinterpret(module.global.get(global.name, global.type)))
        module.addFunctionExport(getBits, getBits)
        module.addFunction(setBits, integer, binaryen.none, [], module.global.set(global.name, wide
          ? module.f64.reinterpret(module.local.get(0, integer))
          : module.f32.reinterpret(module.local.get(0, integer))))
        module.addFunctionExport(setBits, setBits)
        globals.push({ exportName, type, getBits, setBits })
      } else globals.push({ exportName, type })
    }
    if (!module.validate()) throw new Error('WASM_CONTINUATION_TRANSFORM_INVALID')
    const bytes = new Uint8Array(module.emitBinary())
    // Larger than any engine takes: the module's own refusal, on every device alike. Any other
    // refusal of the engine is a feature it lacks, the device's failure.
    assertWasmEngineLimits(bytes)
    if (!WebAssembly.validate(bytes)) throw new Error('WASM_CONTINUATION_ENGINE_FEATURES')
    return {
      format: resident !== null ? WASM_CONTINUATION_RESIDENT_TRANSFORM : WASM_CONTINUATION_TRANSFORM, sourceHash: hash(raw), moduleHash: hash(bytes), bytes,
      maxMemoryBytes, stackMemoryBytes, globals, entries, maxStaticFuelDebit: debit.max,
      maxFuelDebit: Math.max(debit.max, debit.bulk ? 67_108_863 : 0), maxCounterBytes, profile,
    }
  } finally {
    module.dispose()
    binaryen.setOptimizeLevel(settings.optimize); binaryen.setShrinkLevel(settings.shrink); binaryen.setDebugInfo(settings.debug)
    binaryen.setFastMath(settings.fastMath); binaryen.setLowMemoryUnused(settings.lowMemoryUnused); binaryen.setZeroFilledMemory(settings.zeroFilledMemory)
  }
}

/**
 * The side module build a process with `main` loads: derived from the `.so` bytes and the main's
 * profile and limits alone, so every executing replica builds the same program.
 */
export function compileWasmContinuationSide(main: WasmContinuationProgram, bytes: Uint8Array): WasmContinuationProgram {
  return compileWasmContinuationSync(bytes, sideCompileOptions(main))
}
