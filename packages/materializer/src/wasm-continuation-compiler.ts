/**
 * The resumable compiler: ordinary Wasm or WASI code becomes a continuation program that a
 * proc-tree process runs in quanta and stops between them (docs/WASM_CONTINUATIONS.md). The work is
 * `compilePausing`'s; this names the program, its limits and what a checkpoint keeps of it.
 */
import { bytesToHex, sha256, sha256Sync } from '@chronolog/canonical'
import { lowerWasmExceptions } from './wasm-exception-lowering.js'
import { lowerWasmThreads } from './wasm-threads-lowering.js'
import { VAL_F32 as F32, VAL_F64 as F64, VAL_I32 as I32, VAL_I64 as I64, VAL_V128 as V128, type NumericType } from './wasm-rules.js'
import { isDynamicMain, parseSideModule } from './wasm-dynamic-linking.js'
import { compilePausing, compilePausingElsewhere, type EmitElsewhere, type PausingOptions, type PausingProgram, pauseGlobal, pauseGlobalBits } from './wasm-pausing.js'
import {
  WASM_CONTINUATION_COMPILER, WASM_CONTINUATION_RESIDENT_TRANSFORM, WASM_CONTINUATION_TRANSFORM,
  type ContinuationNumericType, type ContinuationProfile, type WasmContinuationProgram,
} from './wasm-continuation-prototype.js'

export interface WasmContinuationCompileOptions {
  readonly maxMemoryBytes: number
  /**
   * The most memory for the frames of nested calls, which a checkpoint keeps as far as it is used. A
   * program ends with `WASM_CONTINUATION_DEPTH_EXHAUSTED` at the depth, the same on every device,
   * where its frames might need more. Default 16 MiB.
   */
  readonly stackMemoryBytes?: number
  readonly maxCounterBytes?: number
  /** WASI, `chronolog_proc` and `wasi_ext` imports. */
  readonly allowWasi?: boolean
  /** A side module (`.so` bytes) of a dynamic main (docs/WASI_DYNAMIC_LINKING.md). */
  readonly side?: boolean
  /**
   * Where a quantum may end. `io`: only where the program waits for input, after a read, poll or
   * `await_input` that would block (then the call is made again) and after `sched_yield`. `io+fuel`
   * (the default): also at the first stop after the quantum's fuel is used, so a program that never
   * waits still runs in bounded quanta. The stops are at the head of a loop and at the entry of a
   * function that can run long; the fuel is the same under both.
   */
  readonly polls?: ContinuationProfile['polls']
  /**
   * Check that a page is resident before every load, store and bulk memory operation
   * (`WASM_CONTINUATION_RESIDENT_TRANSFORM`, docs/LAZY_MEMORY.md, B), so a resume can fill memory
   * as the program touches it instead of loading the whole image first. Off by default: the check
   * costs run time and code size.
   */
  readonly residency?: boolean
}

const PAGE = 65_536
const DEFAULT_STACK_BYTES = 256 * PAGE
const hash = (bytes: Uint8Array): string => bytesToHex(sha256Sync(bytes))
/**
 * The same, by WebCrypto. A browser has no native hash it can call at once, and the portable one
 * takes seconds for a large program's three: its source, the module and the prepared data.
 */
const hashAsync = async (bytes: Uint8Array): Promise<string> => bytesToHex(await sha256(bytes))
type ProgramHashes = readonly [source: string, module: string, prepared: string]

/** Compile options with every default filled in: two option sets that resolve alike build the same program. */
export type ResolvedContinuationCompileOptions = Required<WasmContinuationCompileOptions>

export function resolveContinuationCompileOptions(options: WasmContinuationCompileOptions): ResolvedContinuationCompileOptions {
  return {
    maxMemoryBytes: options.maxMemoryBytes,
    stackMemoryBytes: options.stackMemoryBytes ?? DEFAULT_STACK_BYTES,
    maxCounterBytes: options.maxCounterBytes ?? 32,
    allowWasi: options.allowWasi ?? false,
    side: options.side ?? false,
    polls: options.polls ?? 'io+fuel',
    residency: options.residency ?? false,
  }
}

/** The options a side module of `main` is built with: the main's limits and profile. */
export function sideCompileOptions(main: WasmContinuationProgram): WasmContinuationCompileOptions {
  if (main.profile.compiler !== WASM_CONTINUATION_COMPILER) throw new Error('WASM_CONTINUATION_OTHER_COMPILER')
  return {
    side: true, maxMemoryBytes: main.maxMemoryBytes, stackMemoryBytes: main.stackMemoryBytes,
    maxCounterBytes: main.maxCounterBytes, polls: main.profile.polls,
    residency: main.format === WASM_CONTINUATION_RESIDENT_TRANSFORM,
  }
}

const NAMES: Readonly<Record<NumericType, ContinuationNumericType>> = { [I32]: 'i32', [I64]: 'i64', [F32]: 'f32', [F64]: 'f64', [V128]: 'v128' }

/**
 * Compile a program for proc-tree processes. Exceptions are lowered to plain control flow first,
 * since no frame of a handler can be kept. Hidden state (passive segments, several tables, reference
 * values) is rejected before anything runs; a static table is rebuilt by instantiating the same code.
 *
 * A dynamic main (it imports `env.dlopen`) and the side modules it loads (`side: true`) share one
 * process (docs/WASI_DYNAMIC_LINKING.md). The result records the profile, from which a process builds
 * the side modules it loads.
 */
export function compileWasmContinuationSync(source: Uint8Array, options: WasmContinuationCompileOptions): WasmContinuationProgram {
  const { raw, lowered, pausing, made } = begin(source, options)
  const program = compilePausing(lowered, pausing)
  return made(program, [hash(raw), hash(program.bytes), hash(program.source)])
}

/** The same program. `elsewhere`: who emits most of a large one. */
export async function compileWasmContinuation(source: Uint8Array, options: WasmContinuationCompileOptions, elsewhere?: EmitElsewhere): Promise<WasmContinuationProgram> {
  const { raw, lowered, pausing, made } = begin(source, options)
  const program = elsewhere === undefined ? compilePausing(lowered, pausing) : await compilePausingElsewhere(lowered, pausing, elsewhere)
  return made(program, await Promise.all([hashAsync(raw), hashAsync(program.bytes), hashAsync(program.source)]))
}

function begin(source: Uint8Array, options: WasmContinuationCompileOptions): { readonly lowered: Uint8Array; readonly pausing: PausingOptions; readonly raw: Uint8Array; readonly made: (program: PausingProgram, hashes: ProgramHashes) => WasmContinuationProgram } {
  const raw = new Uint8Array(source)
  const { maxMemoryBytes, stackMemoryBytes, maxCounterBytes, allowWasi, side, polls, residency } = resolveContinuationCompileOptions(options)
  if (!Number.isSafeInteger(maxMemoryBytes) || maxMemoryBytes < PAGE || maxMemoryBytes % PAGE !== 0 ||
      !Number.isSafeInteger(stackMemoryBytes) || stackMemoryBytes < PAGE || stackMemoryBytes % PAGE !== 0 ||
      stackMemoryBytes >= 2 ** 32 || maxMemoryBytes >= 2 ** 32 || raw.length > maxMemoryBytes ||
      !Number.isSafeInteger(maxCounterBytes) || maxCounterBytes < 8 || maxCounterBytes > 1024) {
    throw new Error('WASM_CONTINUATION_LIMIT_INVALID')
  }
  if (polls !== 'io' && polls !== 'io+fuel') throw new Error('WASM_CONTINUATION_POLLS_INVALID')
  if (typeof residency !== 'boolean') throw new Error('WASM_CONTINUATION_RESIDENCY_INVALID')
  const linking = side ? 'side' as const : isDynamicMain(raw) ? 'main' as const : undefined
  const plain = lowerWasmExceptions(side ? parseSideModule(raw).prepared : raw, linking ?? 'static')
  const lowered = side ? lowerWasmThreads(plain, 'side') : allowWasi ? lowerWasmThreads(plain) : plain
  const pausing: PausingOptions = {
    memoryMaxBytes: maxMemoryBytes, stackBytes: stackMemoryBytes,
    ...(allowWasi && !side ? { allowWasiImports: true, allowProcImports: true, allowHttpWait: true } : {}),
    ...(linking === undefined ? {} : { linking }),
    ...(residency ? { pages: 'checked' as const } : {}),
  }
  return { raw, lowered, pausing, made: (program, [sourceHash, moduleHash, preparedHash]) => ({
    format: residency ? WASM_CONTINUATION_RESIDENT_TRANSFORM : WASM_CONTINUATION_TRANSFORM,
    sourceHash, moduleHash, bytes: program.bytes, preparedHash, prepared: program.source,
    maxMemoryBytes, stackMemoryBytes, maxCounterBytes,
    globals: program.globals.map(({ index, type }) => {
      const bits = pauseGlobalBits(index)
      return { exportName: pauseGlobal(index), type: NAMES[type], ...(type === F32 || type === F64 || type === V128 ? { getBits: bits.get, setBits: bits.set } : {}) }
    }),
    entries: [...program.entries].map(([name, { params, results }]) => ({ name, params: params.map(t => NAMES[t]), results: results.map(t => NAMES[t]) })),
    profile: { compiler: WASM_CONTINUATION_COMPILER, polls },
  }) }
}

/** Compile a side module for `main`: its limits and profile. */
export function compileWasmContinuationSide(main: WasmContinuationProgram, source: Uint8Array): WasmContinuationProgram
export function compileWasmContinuationSide(main: WasmContinuationProgram, source: Uint8Array, elsewhere: EmitElsewhere): Promise<WasmContinuationProgram>
export function compileWasmContinuationSide(main: WasmContinuationProgram, source: Uint8Array, elsewhere?: EmitElsewhere): WasmContinuationProgram | Promise<WasmContinuationProgram> {
  const options = sideCompileOptions(main)
  return elsewhere === undefined ? compileWasmContinuationSync(source, options) : compileWasmContinuation(source, options, elsewhere)
}
