/**
 * Synchronous, metered, import-free WASM calls for programs a log pins by ref: authority hooks and
 * finality verifiers (docs/SOVEREIGN_DOMAINS.md §3, §5). One runner, one profile, one counter set.
 *
 * ## Profile
 * The bytes go through the deterministic instrumentation every sandboxed WASM program gets
 * (`instrumentWasmModule`): fuel metering on every block, NaN canonicalization, a call-depth budget,
 * and linear memory clamped to `memoryMaxBytes`. `forbidFloats` refuses float types and
 * instructions outright. A module that imports anything is refused: a pinned program sees only its
 * input bytes, so its answer is a function of them alone. Each call runs in a fresh instance, so no
 * state survives from one call to the next and every replica computes the same answer.
 *
 * ## ABI
 * - `memory`: the module's linear memory (exported).
 * - `alloc(len: i32) -> i32`: returns a pointer to `len` writable bytes. The host writes the input there.
 * - The entry export, called as `entry(ptr: i32, len: i32)`, returns:
 *   - for `result: 'i32'`: an `i32` (callers give its meaning, e.g. 1 = allow);
 *   - for `result: 'bytes'`: an `i64` packing the output as `(ptr << 32) | len` (unsigned 32-bit
 *     halves), pointing into `memory`, at most `maxOutputBytes` long.
 * `alloc` and the entry share one instruction budget (`maxInstructions`).
 *
 * ## Outcomes
 * - `ok: true`: `result` and the instructions used.
 * - `fuel`: the budget ran out; `trap`: the program trapped (including the depth budget);
 *   `output`: a missing, malformed or oversized result. These are deterministic: every replica gets
 *   the same one for the same bytes and input.
 * - `memory`: the host refused to grow memory below the module's maximum. That is a host fault, not
 *   the program's answer: a caller must not decide anything from it.
 */
import { assertKnownOptions, optionKeys, perfCount, compileWasm, compileWasmSync, instantiateWasm } from '@chronolog/canonical'
import { HostFaultError } from './sandbox-errors.js'
import { assertWasmCompilable } from './wasm-compile-budget.js'
import {
  instrumentWasmModule,
  WASM_DEPTH_GLOBAL_EXPORT,
  WASM_FUEL_GLOBAL_EXPORT,
  WASM_GROW_REFUSED_GLOBAL_EXPORT,
  WasmModuleRejectedError,
} from './wasm-instrumentation.js'

/** What one kind of pinned program is for: counted separately. */
export type PinnedWasmKind = 'hook' | 'verifier'

/** Process-wide counters (`resetPinnedWasmCounters` in tests). */
export const pinnedWasmCounters = {
  /** Modules compiled (each ref at most once while cached). */
  loads: 0,
  hookCalls: 0,
  hookFuel: 0,
  verifierCalls: 0,
  verifierFuel: 0,
  /** Calls a qualified jet answered instead of the program (counted by the jet's caller). */
  jetHits: 0,
}

/** Tests: forget every compiled pinned program (the next use compiles again). */
export function clearPinnedWasmCache(): void {
  COMPILED.clear()
}

export function resetPinnedWasmCounters(): void {
  for (const key of Object.keys(pinnedWasmCounters) as (keyof typeof pinnedWasmCounters)[]) pinnedWasmCounters[key] = 0
}

/** A module the pinned profile refuses (malformed, imports, missing exports, outside the profile), alike on every replica. */
export class PinnedWasmRejectedError extends Error {
  readonly code = 'PINNED_WASM_REJECTED' as const
  constructor(readonly ref: string, readonly reason: string) {
    super(`PINNED_WASM_REJECTED: ${ref}: ${reason}`)
    this.name = 'PinnedWasmRejectedError'
  }
}

export interface PinnedWasmOptions {
  /** Linear memory cap in bytes (whole 64 KiB pages). */
  readonly memoryMaxBytes: number
  /** Entry exports the program must have (beyond `memory` and `alloc`). */
  readonly exports: readonly string[]
  /** Refuse float types and instructions. */
  readonly forbidFloats?: boolean
}

/** A compiled pinned program. */
export interface PinnedWasm {
  readonly ref: string
  readonly module: WebAssembly.Module
  readonly exports: readonly string[]
}

export interface PinnedWasmCallOptions {
  readonly kind: PinnedWasmKind
  /** The instruction budget for `alloc` and the entry together. */
  readonly maxInstructions: number
  readonly result: 'i32' | 'bytes'
  /** For `result: 'bytes'`: the longest output accepted. */
  readonly maxOutputBytes?: number
}

export type PinnedWasmOutcome =
  | { readonly ok: true; readonly result: number | Uint8Array; readonly instructions: number }
  | { readonly ok: false; readonly reason: 'trap' | 'fuel' | 'memory' | 'output'; readonly instructions: number }

const COMPILED = new Map<string, PinnedWasm>()
const MAX_COMPILED = 64

const PINNED_WASM_OPTIONS = optionKeys<PinnedWasmOptions>()(['memoryMaxBytes', 'exports', 'forbidFloats'])
const PINNED_WASM_CALL_OPTIONS = optionKeys<PinnedWasmCallOptions>()(['kind', 'maxInstructions', 'result', 'maxOutputBytes'])

/** The cache key of a compile: refuses an options key it does not know, which would key a default (`forbidFloat`). */
const pinnedKey = (ref: string, options: PinnedWasmOptions, where: string): string => {
  assertKnownOptions(options, PINNED_WASM_OPTIONS, where)
  return `${ref}|${options.memoryMaxBytes}|${options.forbidFloats === true ? 'nofloat' : 'float'}|${[...options.exports].sort().join(',')}`
}

/** Everything that makes a module one no replica may use is decided here, from its bytes: the checks every sandboxed program gets. */
function instrumentPinned(ref: string, bytes: Uint8Array, options: PinnedWasmOptions): Uint8Array<ArrayBuffer> {
  try {
    const instrumented = instrumentWasmModule(bytes, {
      memoryMaxBytes: options.memoryMaxBytes,
      fixedMemories: true,
      ...(options.forbidFloats === true ? { forbidFloats: true } : {}),
    }).bytes
    assertWasmCompilable(instrumented)
    return instrumented
  } catch (err) {
    if (err instanceof WasmModuleRejectedError) throw new PinnedWasmRejectedError(ref, err.message)
    throw err
  }
}

/** The engine failed at a module that is valid and within every limit: this device's failure, never the module's. */
const compileFault = (ref: string, cause: unknown): HostFaultError => new HostFaultError(`pinned program ${ref} did not compile`, { cause })

/** Check a compiled module against the profile, count the load and cache it. */
function admitPinned(key: string, ref: string, module: WebAssembly.Module, options: PinnedWasmOptions): PinnedWasm {
  if (WebAssembly.Module.imports(module).length > 0) throw new PinnedWasmRejectedError(ref, 'a pinned program imports nothing')
  const exported = new Map(WebAssembly.Module.exports(module).map(e => [e.name, e.kind]))
  if (exported.get('memory') !== 'memory') throw new PinnedWasmRejectedError(ref, 'missing memory export')
  for (const name of ['alloc', ...options.exports]) {
    if (exported.get(name) !== 'function') throw new PinnedWasmRejectedError(ref, `missing function export ${name}`)
  }
  pinnedWasmCounters.loads++
  perfCount('programs.loads')
  const program: PinnedWasm = { ref, module, exports: [...options.exports] }
  if (COMPILED.size >= MAX_COMPILED) COMPILED.delete(COMPILED.keys().next().value!)
  COMPILED.set(key, program)
  return program
}

/**
 * Instrument and compile `bytes` (named `ref`, which the caller checked with `checkInlineProgram`
 * or got from a verified store), or throw `PinnedWasmRejectedError`. Cached per ref and options.
 * Synchronous: a browser's main thread refuses large modules this way (use `compilePinnedWasmAsync`).
 */
export function compilePinnedWasm(ref: string, bytes: Uint8Array, options: PinnedWasmOptions): PinnedWasm {
  const key = pinnedKey(ref, options, 'compilePinnedWasm')
  const cached = COMPILED.get(key)
  if (cached !== undefined) return cached
  const instrumented = instrumentPinned(ref, bytes, options)
  let module: WebAssembly.Module
  try { module = compileWasmSync(instrumented, 'pinned') } catch (err) { throw compileFault(ref, err) }
  return admitPinned(key, ref, module, options)
}

const COMPILING = new Map<string, Promise<PinnedWasm>>()

/**
 * `compilePinnedWasm` with `WebAssembly.compile`: usable on any thread. One compile per ref and
 * options per process (concurrent callers share it); the result lands in the same cache.
 */
export function compilePinnedWasmAsync(ref: string, bytes: Uint8Array, options: PinnedWasmOptions): Promise<PinnedWasm> {
  const key = pinnedKey(ref, options, 'compilePinnedWasmAsync')
  const cached = COMPILED.get(key)
  if (cached !== undefined) return Promise.resolve(cached)
  let pending = COMPILING.get(key)
  if (pending === undefined) {
    pending = (async () => {
      const instrumented = instrumentPinned(ref, bytes, options)
      let module: WebAssembly.Module
      try { module = await compileWasm(instrumented, 'pinned') } catch (err) { throw compileFault(ref, err) }
      return COMPILED.get(key) ?? admitPinned(key, ref, module, options)
    })()
    COMPILING.set(key, pending)
    const done = () => { COMPILING.delete(key) }
    pending.then(done, done)
  }
  return pending
}

/** The compiled program for `ref` and `options`, if a compile finished (no compile started). */
export function cachedPinnedWasm(ref: string, options: PinnedWasmOptions): PinnedWasm | undefined {
  return COMPILED.get(pinnedKey(ref, options, 'cachedPinnedWasm'))
}

/** Call `entry` of `program` on `input` in a fresh instance (see the ABI above). */
export function callPinnedWasm(program: PinnedWasm, entry: string, input: Uint8Array, options: PinnedWasmCallOptions): PinnedWasmOutcome {
  assertKnownOptions(options, PINNED_WASM_CALL_OPTIONS, 'callPinnedWasm')
  if (!program.exports.includes(entry)) throw new Error(`PINNED_WASM_ENTRY_UNKNOWN: ${entry}`)
  const instance = instantiateWasm(program.module)
  const x = instance.exports
  const memory = x['memory'] as WebAssembly.Memory
  const fuel = x[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
  const depth = x[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global
  const growRefused = x[WASM_GROW_REFUSED_GLOBAL_EXPORT] as WebAssembly.Global
  const budget = BigInt(Math.max(0, Math.floor(options.maxInstructions)))
  fuel.value = budget
  depth.value = 0
  const used = (): number => {
    const left = fuel.value as bigint
    return Number(left < 0n ? budget : budget - left)
  }
  const done = (outcome: PinnedWasmOutcome): PinnedWasmOutcome => {
    if (options.kind === 'hook') {
      pinnedWasmCounters.hookCalls++
      pinnedWasmCounters.hookFuel += outcome.instructions
    } else {
      pinnedWasmCounters.verifierCalls++
      pinnedWasmCounters.verifierFuel += outcome.instructions
    }
    return outcome
  }
  const fail = (reason: 'trap' | 'fuel' | 'memory' | 'output'): PinnedWasmOutcome => done({ ok: false, reason, instructions: used() })
  let raw: unknown
  try {
    const ptr = (x['alloc'] as (len: number) => unknown)(input.length)
    if (typeof ptr !== 'number' || ptr < 0 || ptr + input.length > memory.buffer.byteLength) return fail('output')
    new Uint8Array(memory.buffer, ptr, input.length).set(input)
    depth.value = 0
    raw = (x[entry] as (ptr: number, len: number) => unknown)(ptr, input.length)
  } catch {
    if ((growRefused.value as number) !== 0) return fail('memory')
    if ((fuel.value as bigint) < 0n) return fail('fuel')
    return fail('trap')
  }
  if (options.result === 'i32') {
    return typeof raw === 'number' && Number.isInteger(raw) ? done({ ok: true, result: raw, instructions: used() }) : fail('output')
  }
  if (typeof raw !== 'bigint') return fail('output')
  const packed = BigInt.asUintN(64, raw)
  const ptr = Number(packed >> 32n)
  const len = Number(packed & 0xffff_ffffn)
  if (len > (options.maxOutputBytes ?? 0) || ptr + len > memory.buffer.byteLength) return fail('output')
  return done({ ok: true, result: new Uint8Array(memory.buffer, ptr, len).slice(), instructions: used() })
}
