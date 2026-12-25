/**
 * The calls of a program made by `compilePausing` in one instance: run from an entry or from the
 * frames of a stop until it returns or stops again (docs/OWN_PAUSING.md).
 */
import { compileWasm, compileWasmSync, HostFaultError, instantiateWasm } from '@chronolog/canonical'
import { F32, F64, V128 } from './wasm-body-walk.js'
import { WASM_DEPTH_GLOBAL_EXPORT } from './wasm-instrumentation.js'
import {
  framesIn, PAUSE_BASE, PAUSE_CALLEES, PAUSE_FRAMES, PAUSE_FRAMES_BASE, PAUSE_FRAMES_END, PAUSE_FUNCTIONS, PAUSE_LIMIT, PAUSE_MODULE, PAUSE_RESUMED, PAUSE_ROOM, PAUSE_SHARED,
  PAUSE_STACK_DEPTH, PAUSE_TAG, pauseGlobal, pauseGlobalBits, pauseResume, pauseReturn, type PausingCode, type PausingFrame, type PausingFrames,
} from './wasm-pausing.js'

export type CallResults = number | bigint | (number | bigint)[] | undefined
type Exports = Readonly<Record<string, WebAssembly.ExportValue>>
/** One of the program's own exports. */
type Entry = (...args: (number | bigint)[]) => CallResults
/** How the host enters it. */
type Enter = (entry: Entry) => (...args: (number | bigint)[]) => CallResults | Promise<CallResults>

interface ResumeForm { readonly module: WebAssembly.Module; readonly callees: readonly number[]; readonly exported: readonly number[] }

/** A program with the forms of its functions that begin at a frame, made when one is first needed and kept for all its instances. */
export class StoppableProgram {
  readonly #forms = new Map<number, ResumeForm>()
  readonly #compiling = new Map<number, Promise<ResumeForm>>()
  constructor(readonly code: PausingCode) {}
  form(number: number): ResumeForm | Promise<ResumeForm> {
    const ready = this.#forms.get(number)
    if (ready !== undefined) return ready
    let form = this.#compiling.get(number)
    if (form === undefined) {
      const { bytes, callees, exported } = this.code.resumeModule([number])
      form = compileWasm(bytes, 'wasm-continuation-resumed').then(module => {
        const made = { module, callees, exported }
        this.#forms.set(number, made)
        return made
      }).finally(() => { this.#compiling.delete(number) })
      this.#compiling.set(number, form)
    }
    return form
  }
  /** The same without a wait. */
  formNow(number: number): ResumeForm {
    let form = this.#forms.get(number)
    if (form === undefined) {
      const { bytes, callees, exported } = this.code.resumeModule([number])
      this.#forms.set(number, form = { module: compileWasmSync(bytes, 'wasm-continuation-resumed'), callees, exported })
    }
    return form
  }
}

/** What Typescript's own declarations of WebAssembly lack. */
const { Exception } = WebAssembly as unknown as { readonly Exception: new (tag: unknown, payload: readonly unknown[]) => { is(tag: unknown): boolean } }

/** The depth that code gets which the host calls while the program is in a host call: of a stack that has as much left. */
export const HOST_CALLED_DEPTH = PAUSE_STACK_DEPTH / 2
/** What a device holds of one program's frames. The depth of its calls ends it long before, unless its functions keep hundreds of values for a call. */
const MOST_FRAME_BYTES = 2 ** 30

interface StoppableModule {
  readonly base: number
  readonly code: PausingCode
  readonly program: StoppableProgram
  readonly exports: Exports
  /** What it was instantiated with: its resumed functions call the same. */
  readonly imports: WebAssembly.Imports
}

/** The program's globals and counters, floats/vectors as their bits, in the order of `PausingCode.globals`. */
export function readGlobals({ globals }: PausingCode, exports: Exports): (number | bigint | Uint8Array)[] {
  return globals.map(({ index, type }) => {
    if (type === V128) {
      ;(exports[pauseGlobalBits(index).get] as Entry)(0)
      return new Uint8Array((exports[PAUSE_FRAMES] as WebAssembly.Memory).buffer, 0, 16).slice()
    }
    return type === F32 || type === F64 ? (exports[pauseGlobalBits(index).get] as Entry)() as number | bigint
      : (exports[pauseGlobal(index)] as WebAssembly.Global).value as number | bigint
  })
}
export function writeGlobals({ globals }: PausingCode, exports: Exports, values: readonly (number | bigint | Uint8Array)[]): void {
  globals.forEach(({ index, type }, i) => {
    if (type === V128) {
      new Uint8Array((exports[PAUSE_FRAMES] as WebAssembly.Memory).buffer, 0, 16).set(values[i] as Uint8Array)
      ;(exports[pauseGlobalBits(index).set] as Entry)(0)
    } else if (type === F32 || type === F64) (exports[pauseGlobalBits(index).set] as Entry)(values[i] as number | bigint)
    else (exports[pauseGlobal(index)] as WebAssembly.Global).value = values[i] as number | bigint
  })
}

/** The instances of a process: its program and the libraries it has loaded so far. */
export class StoppableInstances {
  readonly #modules: StoppableModule[]
  readonly frames: PausingFrames
  /** The functions whose resumed form is there. */
  readonly #loaded = new Set<number>()
  /** What every library shares with the program. */
  readonly #shared: WebAssembly.ModuleImports

  /** `dynamic`: it may load libraries, whose code the host calls from within a call of the program's: that needs room on the stack. */
  constructor(program: StoppableProgram, exports: Exports, imports: WebAssembly.Imports, readonly dynamic: boolean) {
    this.#modules = [{ base: 0, code: program.code, program, exports, imports }]
    this.frames = framesIn(this.#modules)
    this.#shared = { ...imports[PAUSE_MODULE] }
    if (dynamic) for (const name of PAUSE_SHARED) if (name in exports) this.#shared[name] = exports[name]!
  }

  get main(): StoppableModule { return this.#modules[0]! }
  get #end(): number { const { base, code } = this.#modules.at(-1)!; return base + code.functions }

  /** What the library that comes next imports from here. */
  nextImports(): WebAssembly.ModuleImports {
    return { ...this.#shared, [PAUSE_BASE]: new WebAssembly.Global({ value: 'i32', mutable: false }, this.#end) }
  }

  /** It is there. */
  add(program: StoppableProgram, exports: Exports, imports: WebAssembly.Imports): void {
    const { code } = program, frames = this.main.exports[PAUSE_FRAMES] as WebAssembly.Memory, table = this.main.exports[PAUSE_RESUMED] as WebAssembly.Table
    const pages = frames.buffer.byteLength / 65_536
    if (code.framePages > pages) frames.grow(code.framePages - pages)
    const base = this.#end
    table.grow(base + code.functions - table.length)
    this.#modules.push({ base, code, program, exports, imports })
  }

  moduleOf(number: number): StoppableModule { return this.#modules.findLast(m => m.base <= number)! }

  #wanted(numbers: ReadonlySet<number>): { readonly n: number; readonly of: StoppableModule }[] {
    return [...numbers].filter(n => !this.#loaded.has(n)).map(n => ({ n, of: this.moduleOf(n) }))
  }

  /** Puts the resumed form of these functions there. */
  async load(numbers: ReadonlySet<number>): Promise<void> {
    const wanted = this.#wanted(numbers)
    this.#place(wanted, await Promise.all(wanted.map(async ({ n, of }) => of.program.form(n - of.base))))
  }
  loadNow(numbers: ReadonlySet<number>): void {
    const wanted = this.#wanted(numbers)
    this.#place(wanted, wanted.map(({ n, of }) => of.program.formNow(n - of.base)))
  }

  #place(wanted: readonly { readonly n: number; readonly of: StoppableModule }[], forms: readonly ResumeForm[]): void {
    wanted.forEach(({ n, of: { base, exports, imports } }, i) => {
      const { module, callees, exported } = forms[i]!, functions: Record<string, WebAssembly.ExportValue> = {}
      for (const c of callees) functions[c] = (exports[PAUSE_CALLEES] as WebAssembly.Table).get(c) as WebAssembly.ExportValue
      const made = instantiateWasm(module, { ...imports, [PAUSE_MODULE]: exports, [PAUSE_FUNCTIONS]: functions })
      for (const e of exported) (exports[PAUSE_RESUMED] as WebAssembly.Table).set(base + e, made.exports[e])
      this.#loaded.add(n)
    })
  }
}

/** What a run does next: the program is entered, or needs these functions in their resumed form. */
type Step = { readonly enter: Entry; readonly args: readonly (number | bigint)[] } | { readonly load: ReadonlySet<number> }
/** Where a run begins: an entry of the program, or the frames it goes on from (`PausingFrames.unpackFrames`). */
type From = { readonly entry: Entry; readonly args: readonly (number | bigint)[] } | Uint8Array
/** How it ends: the program returned, or was told to stop and left these frames, packed. */
export type Ended = { readonly value: CallResults } | { readonly frames: Uint8Array }

export class StoppableCalls {
  readonly #at: StoppableInstances
  readonly #stack: number
  /** The frames that are not on the engine's stack, outermost first. */
  readonly #aside: PausingFrame[] = []
  /** Their depth. */
  #below = 0
  #bytes = 0
  /** Set by the host when it tells the program to stop. */
  stopping = false

  constructor(at: StoppableInstances) {
    this.#at = at
    this.#stack = at.dynamic ? PAUSE_STACK_DEPTH - HOST_CALLED_DEPTH : PAUSE_STACK_DEPTH
  }

  #setAside(frames: readonly PausingFrame[]): void {
    for (const frame of frames) { this.#aside.push(frame); this.#below += frame.weight; this.#bytes += frame.bytes.length }
    if (this.#bytes > MOST_FRAME_BYTES) throw new HostFaultError('wasi: no room for the frames of a program')
  }

  #global(name: string): WebAssembly.Global { return this.#at.main.exports[name] as WebAssembly.Global }

  isStop(error: unknown): boolean { return error instanceof Exception && error.is(this.#at.main.exports[PAUSE_TAG]) }

  /** The frames the program has just written. */
  #written(): PausingFrame[] {
    const { buffer } = this.#at.main.exports[PAUSE_FRAMES] as WebAssembly.Memory
    return this.#at.frames.frames(new Uint8Array(buffer).slice(PAUSE_FRAMES_BASE, this.#global(PAUSE_FRAMES_END).value as number))
  }

  /** Goes on with the innermost frames: half a stack of them, so that a program that goes up and down moves few. */
  *#goOn(): Generator<Step, CallResults, CallResults> {
    const { main: { exports, code }, frames } = this.#at, on: PausingFrame[] = [], end = this.#global(PAUSE_FRAMES_END)
    let height = 0
    do { const frame = this.#aside.pop()!; on.push(frame); height += frame.weight; this.#bytes -= frame.bytes.length } while (this.#aside.length > 0 && height + this.#aside.at(-1)!.weight <= this.#stack / 2)
    this.#below -= height
    const memory = new Uint8Array((exports[PAUSE_FRAMES] as WebAssembly.Memory).buffer)
    // The results of a call that has returned lie there already
    let at = end.value as number
    const top = frames.frames(memory.slice(PAUSE_FRAMES_BASE, at))
    for (const { bytes } of on) { memory.set(bytes, at); at += bytes.length }
    end.value = at
    yield { load: new Set([...top, ...on].map(f => f.number)) }
    const { results } = on.at(-1)!
    this.#global(WASM_DEPTH_GLOBAL_EXPORT).value = this.#below
    this.#global(PAUSE_LIMIT).value = Math.min(this.#below + Math.max(this.#stack, height + (this.#at.dynamic ? PAUSE_ROOM / 2 : PAUSE_ROOM)), code.maxDepth)
    // What returns is of the module whose function does
    return yield { enter: (this.#aside.length === 0 ? exports[pauseResume(results)] : this.#at.moduleOf(on.at(-1)!.number).exports[pauseReturn(results)]) as Entry, args: [] }
  }

  /**
   * Runs `from` until the program returns or is told to stop. When the stack is full its frames are set aside and the
   * innermost come back, and the same when those have returned. `wrap`: how the host enters it.
   */
  async run(from: From, wrap: Enter): Promise<Ended> {
    const steps = this.#steps(from)
    let step = steps.next()
    while (step.done !== true) {
      const next = step.value
      let results: CallResults
      try {
        if ('load' in next) await this.#at.load(next.load)
        else results = await wrap(next.enter)(...next.args)
      } catch (error) { step = steps.throw(error); continue }
      step = steps.next(results)
    }
    return step.value
  }

  /** The same without a wait, for a run that the host makes within a call. */
  runNow(from: From): Ended {
    const steps = this.#steps(from)
    let step = steps.next()
    while (step.done !== true) {
      const next = step.value
      let results: CallResults
      try {
        if ('load' in next) this.#at.loadNow(next.load)
        else results = next.enter(...next.args)
      } catch (error) { step = steps.throw(error); continue }
      step = steps.next(results)
    }
    return step.value
  }

  *#steps(from: From): Generator<Step, Ended, CallResults> {
    const { main: { code }, frames } = this.#at
    // Those of an earlier stop are what the host was given
    this.#aside.length = this.#below = this.#bytes = 0
    this.stopping = false
    this.#global(PAUSE_FRAMES_END).value = PAUSE_FRAMES_BASE
    this.#global(PAUSE_LIMIT).value = Math.min(this.#stack, code.maxDepth)
    let start = from instanceof Uint8Array ? null : from
    if (from instanceof Uint8Array) this.#setAside(frames.frames(from))
    for (;;) {
      try {
        const value = start === null ? yield* this.#goOn() : yield { enter: start.entry, args: start.args }
        if (this.#aside.length === 0) return { value }
      } catch (error) {
        if (!this.isStop(error)) throw error
        this.#setAside(this.#written())
        this.#global(PAUSE_FRAMES_END).value = PAUSE_FRAMES_BASE
        if (this.stopping) return { frames: frames.packFrames(joined(this.#aside)) }
      }
      start = null
    }
  }

  /** Runs code of the program's that the host calls from within a call of the program's. It cannot be set aside: `tooDeep` ends one that nests deeper than there is room for. */
  within<T>(call: () => T, tooDeep: () => never): T {
    const depth = this.#global(WASM_DEPTH_GLOBAL_EXPORT), limit = this.#global(PAUSE_LIMIT), before = { depth: depth.value as number, limit: limit.value as number }
    depth.value = 0
    limit.value = HOST_CALLED_DEPTH
    let result: T
    try { result = call() } catch (error) { if (this.isStop(error)) return tooDeep(); throw error }
    depth.value = before.depth
    limit.value = before.limit
    return result
  }
}

/** Frames as they lie in memory, innermost first. */
function joined(frames: readonly PausingFrame[]): Uint8Array {
  const out = new Uint8Array(frames.reduce((n, f) => n + f.bytes.length, 0))
  let at = 0
  for (let i = frames.length - 1; i >= 0; i--) { out.set(frames[i]!.bytes, at); at += frames[i]!.bytes.length }
  return out
}
