/** Runs a program of `compilePausing` from its start or from a stop, each time in a fresh instance. */
import { F32, F64 } from './wasm-body-walk.js'
import { WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_MAX_CALL_DEPTH } from './wasm-instrumentation.js'
import {
  PAUSE_CALLEES, PAUSE_FRAMES, PAUSE_FRAMES_BASE, PAUSE_FRAMES_END, PAUSE_FUNCTIONS, PAUSE_MEMORY, PAUSE_MODULE, PAUSE_SLICE, PAUSE_TAG,
  pauseGlobal, pauseGlobalBits, pauseResume, type PausingProgram,
} from './wasm-pausing.js'

/** Where a stopped program is: all that a fresh instance needs to go on. */
export interface PausedState {
  readonly memory: Uint8Array
  /** Floating-point ones as their bits. */
  readonly globals: readonly (number | bigint)[]
  /** The calls under way, innermost first. */
  readonly frames: Uint8Array
  readonly entry: string
}

/** What TypeScript's own declarations of WebAssembly lack. */
const { Exception } = WebAssembly as unknown as { readonly Exception: new (tag: unknown, payload: readonly unknown[]) => { is(tag: unknown): boolean } }

export type PausingValue = number | bigint | readonly (number | bigint)[] | undefined
export type PausingOutcome =
  | { readonly status: 'returned'; readonly value: PausingValue }
  | { readonly status: 'stopped'; readonly state: PausedState }
  | { readonly status: 'trapped' | 'fuel_exhausted' | 'stack_exhausted' }

export class PausingRunner {
  readonly #module: WebAssembly.Module
  #resume: WebAssembly.Module | undefined
  #callees: readonly number[] = []
  /** Whether the program was told to stop in this run. */
  #stopping = false
  constructor(readonly program: PausingProgram, readonly imports: WebAssembly.Imports = {}, readonly stopNow: () => boolean = () => false) {
    this.#module = new WebAssembly.Module(program.bytes)
  }

  #instance(): Record<string, WebAssembly.ExportValue> {
    return new WebAssembly.Instance(this.#module, { ...this.imports, [PAUSE_MODULE]: { poll: () => {
      this.#stopping = this.stopNow()
      return this.#stopping ? 1 : 0
    } } }).exports
  }

  /** `slice`: the program asks `stopNow` at its stops once no more fuel than this is left. */
  start(entry: string, args: readonly (number | bigint)[], fuel: bigint, slice = -1n, prepare?: (exports: Record<string, WebAssembly.ExportValue>) => void): PausingOutcome & { readonly exports: Record<string, WebAssembly.ExportValue> } {
    const e = this.#instance()
    ;(e[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global).value = fuel
    ;(e[PAUSE_SLICE] as WebAssembly.Global).value = slice
    prepare?.(e)
    return { ...this.#run(e, entry, () => (e[entry] as (...values: readonly (number | bigint)[]) => PausingValue)(...args)), exports: e }
  }

  resume(state: PausedState, slice = -1n): PausingOutcome & { readonly exports: Record<string, WebAssembly.ExportValue> } {
    // Not even one frame
    if (state.frames.length < 8) throw new Error('PAUSING_FRAMES_INVALID')
    const e = this.#instance()
    if (this.#resume === undefined) {
      const { bytes, callees } = this.program.resumeModule()
      this.#resume = new WebAssembly.Module(bytes)
      this.#callees = callees
    }
    const memory = e[PAUSE_MEMORY] as WebAssembly.Memory | undefined
    if (memory !== undefined) {
      const missing = state.memory.length - memory.buffer.byteLength
      if (missing > 0) memory.grow(missing / 65_536)
      new Uint8Array(memory.buffer).set(state.memory)
    }
    this.program.globals.forEach(({ type, mutable }, i) => {
      if (!mutable) return
      if (type === F32 || type === F64) (e[pauseGlobalBits(i).set] as (bits: number | bigint) => void)(state.globals[i]!)
      else (e[pauseGlobal(i)] as WebAssembly.Global).value = state.globals[i]!
    })
    ;(e[PAUSE_SLICE] as WebAssembly.Global).value = slice
    new Uint8Array((e[PAUSE_FRAMES] as WebAssembly.Memory).buffer).set(state.frames, PAUSE_FRAMES_BASE)
    ;(e[PAUSE_FRAMES_END] as WebAssembly.Global).value = PAUSE_FRAMES_BASE + state.frames.length
    const functions: Record<string, WebAssembly.ExportValue> = {}
    for (const callee of this.#callees) functions[callee] = (e[PAUSE_CALLEES] as WebAssembly.Table).get(callee) as WebAssembly.ExportValue
    const resumed = new WebAssembly.Instance(this.#resume, { ...this.imports, [PAUSE_MODULE]: e, [PAUSE_FUNCTIONS]: functions }).exports
    const { results } = this.program.entries.get(state.entry)!
    return { ...this.#run(e, state.entry, resumed[pauseResume(results)] as () => PausingValue), exports: e }
  }

  #run(e: Record<string, WebAssembly.ExportValue>, entry: string, call: () => PausingValue): PausingOutcome {
    const global = (name: string): WebAssembly.Global => e[name] as WebAssembly.Global
    this.#stopping = false
    try { return { status: 'returned', value: call() } } catch (error) {
      if (error instanceof Exception && error.is(e[PAUSE_TAG])) {
        // Left over from the last host call. The frames say how deep the program is, from where its entry was called: here from nowhere
        global(WASM_DEPTH_GLOBAL_EXPORT).value = 0
        const memory = e[PAUSE_MEMORY] as WebAssembly.Memory | undefined
        return { status: 'stopped', state: {
          entry, memory: memory === undefined ? new Uint8Array(0) : new Uint8Array(memory.buffer).slice(),
          globals: this.program.globals.map(({ type, mutable }, i) => mutable && (type === F32 || type === F64)
            ? (e[pauseGlobalBits(i).get] as () => number | bigint)() : global(pauseGlobal(i)).value as number | bigint),
          frames: new Uint8Array((e[PAUSE_FRAMES] as WebAssembly.Memory).buffer).slice(PAUSE_FRAMES_BASE, global(PAUSE_FRAMES_END).value as number),
        } }
      }
      if (!(error instanceof WebAssembly.RuntimeError)) throw error
      if (this.#stopping) throw new Error('PAUSING_FRAMES_FULL', { cause: error })
      // Each function takes its frame away before the program goes on
      if (global(PAUSE_FRAMES_END).value !== PAUSE_FRAMES_BASE) throw new Error('PAUSING_FRAMES_INVALID', { cause: error })
      if ((global(WASM_FUEL_GLOBAL_EXPORT).value as bigint) <= 0n) return { status: 'fuel_exhausted' }
      return { status: (global(WASM_DEPTH_GLOBAL_EXPORT).value as number) > WASM_MAX_CALL_DEPTH ? 'stack_exhausted' : 'trapped' }
    }
  }
}
