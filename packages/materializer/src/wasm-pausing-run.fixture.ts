/** Runs a program of `compilePausing` from its start or from a stop, each time in a fresh instance. */
import { HostFaultError } from './sandbox-errors.js'
import { F32, F64, V128 } from './wasm-body-walk.js'
import { WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT } from './wasm-instrumentation.js'
import {
  PAUSE_ABSENT, PAUSE_CALLEES, PAUSE_FRAMES, PAUSE_FRAMES_BASE, PAUSE_FRAMES_END, PAUSE_FUNCTIONS, PAUSE_LIMIT, PAUSE_MEMORY, PAUSE_MODULE, PAUSE_SLICE,
  PAUSE_STACK_DEPTH, PAUSE_TAG, pauseGlobal, pauseGlobalBits, pauseResume, pauseReturn, openPausing, type PausingCode, type PausingFrame, type PausingFrames, type PausingProgram,
} from './wasm-pausing.js'

/** Where a stopped program is: all that a fresh instance needs to go on. */
export interface PausedState {
  readonly memory: Uint8Array
  /** Floating-point/vector ones as their bits. */
  readonly globals: readonly (number | bigint | Uint8Array)[]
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

const same = (a: Uint8Array, b: Uint8Array): boolean => a.every((v, i) => v === b[i])
const concat = (parts: readonly Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) { out.set(p, at); at += p.length }
  return out
}

const PAGE = 4096
/** The pages of a program made with page checks: all absent at first, and garbage until the program asks for them. */
class LazyPages {
  misses = 0
  readonly #absent: Uint8Array
  readonly #memory: WebAssembly.Memory
  readonly #map: Uint8Array
  constructor(e: Record<string, WebAssembly.ExportValue>, readonly image: Uint8Array) {
    this.#memory = e[PAUSE_MEMORY] as WebAssembly.Memory
    this.#map = new Uint8Array((e[PAUSE_ABSENT] as WebAssembly.Memory).buffer)
    this.#absent = new Uint8Array(this.#map.length).fill(1, 0, image.length / PAGE)
    new Uint8Array(this.#memory.buffer).fill(0xa5, 0, image.length)
    for (let page = -1; page < image.length / PAGE; page++) this.#mark(page)
  }
  #next(page: number): number { return page + 1 & this.#map.length - 1 }
  #mark(page: number): void { const at = page & this.#map.length - 1; this.#map[at] = this.#absent[at]! | this.#absent[this.#next(at)]! }
  #fill(page: number): boolean {
    if (this.#absent[page] === 0) return false
    this.#absent[page] = 0
    new Uint8Array(this.#memory.buffer).set(this.image.subarray(page * PAGE, (page + 1) * PAGE), page * PAGE)
    this.#mark(page)
    this.#mark(page - 1)
    return true
  }
  miss(address: number): void {
    this.misses++
    const page = address >>> 12, first = this.#fill(page), second = this.#fill(this.#next(page))
    if (!first && !second) throw new Error('PAUSING_NOTHING_MISSED')
  }
  /** Runs a function of the host that reaches memory by itself: it finds every page, and the program then has those it has written. */
  host<T>(call: () => T): T {
    const bytes = new Uint8Array(this.#memory.buffer), pages = this.image.length / PAGE
    const each = (f: (page: number, at: number) => void): void => { for (let page = 0; page < pages; page++) if (this.#absent[page] !== 0) f(page, page * PAGE) }
    each((_, at) => { bytes.set(this.image.subarray(at, at + PAGE), at) })
    try { return call() } finally {
      each((page, at) => { if (same(bytes.subarray(at, at + PAGE), this.image.subarray(at, at + PAGE))) bytes.fill(0xa5, at, at + PAGE); else this.#absent[page] = 0 })
      for (let page = -1; page < pages; page++) this.#mark(page)
    }
  }
  /** An access of these bytes comes next, without a check. One that goes past the end of memory traps. */
  prove(address: number, size: number): void {
    if (size === 0 || address + size > this.#memory.buffer.byteLength) return
    for (let page = address >>> 12; page * PAGE < address + size; page++) if (this.#absent[page] !== 0) throw new Error(`PAUSING_PAGE_NOT_CHECKED: ${address}`)
  }
  all(): void { for (let page = 0; page < this.image.length / PAGE; page++) this.#fill(page) }
}

export class PausingRunner {
  /** Pages the program has asked for, in all runs. */
  misses = 0
  #pages: LazyPages | null = null
  /** Whether a program made with page checks finds its pages absent at first, or all there. */
  lazy = true
  readonly #module: WebAssembly.Module
  /** By the function, so that what the engine has made of one serves every stop. */
  readonly #resume = new Map<number, { readonly module: WebAssembly.Module; readonly callees: readonly number[] }>()
  /** Whether the program was told to stop in this run. */
  #stopping = false
  /** How often frames were set aside, in all runs. */
  moves = 0
  readonly #source: Uint8Array<ArrayBuffer>
  readonly #pagesOption: PausingProgram['pages']
  readonly #exactTrap: boolean
  /** `stack`: the units of depth on the engine's stack before they are. `signals`: those queued for the program, which takes them where it waits and where it goes on after a stop. */
  /** What a device has that did not compile the program. */
  readonly program: PausingCode & PausingFrames
  constructor(program: PausingProgram, readonly imports: WebAssembly.Imports = {}, readonly stopNow: () => boolean = () => false, readonly signals: number[] = [], readonly stack = PAUSE_STACK_DEPTH, exactTrap = false, compiledModule?: WebAssembly.Module) {
    this.#source = Uint8Array.from(program.source)
    this.#pagesOption = program.pages
    this.#exactTrap = exactTrap
    this.#module = compiledModule ?? new WebAssembly.Module(program.bytes)
    this.program = openPausing(program.source, program.pages, exactTrap)
  }

  #exactModule: WebAssembly.Module | null = null
  #exact(imports: WebAssembly.Imports, signals: number[]): PausingRunner {
    const code = openPausing(this.#source, this.#pagesOption, true)
    if (this.#exactModule === null) {
      const steps = code.emit()
      let bytes!: Uint8Array<ArrayBuffer>
      for (;;) { const s = steps.next(); if (s.done === true) { bytes = s.value; break } }
      this.#exactModule = new WebAssembly.Module(bytes)
    }
    // The first run reached a trap without stopping at any poll; replay must not stop early on a stateful caller stopNow.
    return new PausingRunner({ ...code, bytes: new Uint8Array(0), source: this.#source, pages: this.#pagesOption }, imports, () => false, signals, this.stack, true, this.#exactModule)
  }

  #activeImports: WebAssembly.Imports = {}
  #instance(overrideImports?: WebAssembly.Imports): Record<string, WebAssembly.ExportValue> {
    this.#activeImports = overrideImports ?? this.imports
    return new WebAssembly.Instance(this.#module, { ...this.#activeImports, [PAUSE_MODULE]: { poll: () => {
      this.#stopping = this.stopNow()
      return this.#stopping ? 1 : 0
    }, signal: () => this.signals.shift() ?? 0, miss: (address: number) => { this.#pages!.miss(address) }, stale: (address: number, size: number) => { this.#pages!.prove(address >>> 0, size >>> 0) } } }).exports
  }

  /** Record host import return values during a non-exactTrap run so a trap can replay with identical host answers. */
  #wrapRecording(): { readonly imports: WebAssembly.Imports; readonly answers: Map<string, unknown[]> } {
    const answers = new Map<string, unknown[]>(), wrapped: Record<string, Record<string, WebAssembly.ImportValue>> = {}
    for (const [mod, fields] of Object.entries(this.imports)) {
      wrapped[mod] = {}
      for (const [name, value] of Object.entries(fields)) {
        if (typeof value !== 'function') { wrapped[mod][name] = value; continue }
        const key = `${mod}.${name}`, fn = value as (...a: unknown[]) => unknown
        wrapped[mod][name] = (...a: unknown[]) => {
          const r = fn(...a)
          let list = answers.get(key)
          if (list === undefined) answers.set(key, list = [])
          list.push(r)
          return r
        }
      }
    }
    return { imports: wrapped, answers }
  }

  #wrapReplaying(answers: ReadonlyMap<string, unknown[]>): WebAssembly.Imports {
    const cursors = new Map<string, number>(), wrapped: Record<string, Record<string, WebAssembly.ImportValue>> = {}
    for (const [mod, fields] of Object.entries(this.imports)) {
      wrapped[mod] = {}
      for (const [name, value] of Object.entries(fields)) {
        if (typeof value !== 'function') { wrapped[mod][name] = value; continue }
        const key = `${mod}.${name}`
        wrapped[mod][name] = () => {
          const list = answers.get(key), i = cursors.get(key) ?? 0
          if (list === undefined || i >= list.length) throw new HostFaultError(`exact-trap replay made unexpected host call ${key}`)
          cursors.set(key, i + 1)
          return list[i]
        }
      }
    }
    return wrapped
  }

  /** `slice`: the program asks `stopNow` at its stops once no more fuel than this is left. */
  start(entry: string, args: readonly (number | bigint)[], fuel: bigint, slice = -1n, prepare?: (exports: Record<string, WebAssembly.ExportValue>) => void): PausingOutcome & { readonly exports: Record<string, WebAssembly.ExportValue> } {
    const savedSignals = this.#exactTrap ? null : [...this.signals]
    const rec = this.#exactTrap ? null : this.#wrapRecording()
    const e = this.#instance(rec?.imports)
    ;(e[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global).value = fuel
    ;(e[PAUSE_SLICE] as WebAssembly.Global).value = slice
    if (this.lazy && PAUSE_ABSENT in e) this.#pages = new LazyPages(e, new Uint8Array((e[PAUSE_MEMORY] as WebAssembly.Memory).buffer).slice())
    prepare?.(e)
    const outcome = this.#run(e, entry, [], () => (e[entry] as (...values: readonly (number | bigint)[]) => PausingValue)(...args))
    if (!this.#exactTrap && outcome.status === 'trapped') {
      const exact = this.#exact(this.#wrapReplaying(rec!.answers), savedSignals!)
      exact.lazy = this.lazy
      const replayed = exact.start(entry, args, fuel, slice, prepare)
      if (replayed.status === 'returned' || replayed.status === 'stopped') throw new HostFaultError('exact-trap replay did not trap')
      return replayed
    }
    return { ...outcome, exports: e }
  }

  /** `prepare`: as for `start`, once the state is in its place. */
  resume(state: PausedState, slice = -1n, prepare?: (exports: Record<string, WebAssembly.ExportValue>) => void): PausingOutcome & { readonly exports: Record<string, WebAssembly.ExportValue> } {
    const savedSignals = this.#exactTrap ? null : [...this.signals]
    const rec = this.#exactTrap ? null : this.#wrapRecording()
    const unpacked = this.program.unpackFrames(this.signals.length > 0 ? this.program.withSignals(state.frames) : state.frames, state.entry)
    if (unpacked === null) throw new Error('PAUSING_FRAMES_INVALID')
    const e = this.#instance(rec?.imports)
    const memory = e[PAUSE_MEMORY] as WebAssembly.Memory | undefined
    if (memory !== undefined) {
      const missing = state.memory.length - memory.buffer.byteLength
      if (missing > 0) memory.grow(missing / 65_536)
      if (this.lazy && PAUSE_ABSENT in e) this.#pages = new LazyPages(e, state.memory)
      else new Uint8Array(memory.buffer).set(state.memory)
    }
    this.program.globals.forEach(({ index, type }, i) => {
      if (type === V128) {
        new Uint8Array((e[PAUSE_FRAMES] as WebAssembly.Memory).buffer, 0, 16).set(state.globals[i] as Uint8Array)
        ;(e[pauseGlobalBits(index).set] as (ptr: number) => void)(0)
      } else if (type === F32 || type === F64) (e[pauseGlobalBits(index).set] as (bits: number | bigint) => void)(state.globals[i] as number | bigint)
      else (e[pauseGlobal(index)] as WebAssembly.Global).value = state.globals[i] as number | bigint
    })
    ;(e[PAUSE_SLICE] as WebAssembly.Global).value = slice
    prepare?.(e)
    const outcome = this.#run(e, state.entry, this.program.frames(unpacked.bytes))
    if (!this.#exactTrap && outcome.status === 'trapped') {
      const exact = this.#exact(this.#wrapReplaying(rec!.answers), savedSignals!)
      exact.lazy = this.lazy
      const replayed = exact.resume(state, slice, prepare)
      if (replayed.status === 'returned' || replayed.status === 'stopped') throw new HostFaultError('exact-trap replay did not trap')
      return replayed
    }
    return { ...outcome, exports: e }
  }

  /** Puts the form of these functions that begins at a frame into the instance. */
  #load(e: Record<string, WebAssembly.ExportValue>, functions: Iterable<number>): void {
    for (const number of new Set(functions)) {
      let resume = this.#resume.get(number)
      if (resume === undefined) {
        const { bytes, callees } = this.program.resumeModule([number])
        this.#resume.set(number, resume = { module: new WebAssembly.Module(bytes), callees })
      }
      const called: Record<string, WebAssembly.ExportValue> = {}
      for (const callee of resume.callees) called[callee] = (e[PAUSE_CALLEES] as WebAssembly.Table).get(callee) as WebAssembly.ExportValue
      new WebAssembly.Instance(resume.module, { ...this.#activeImports, [PAUSE_MODULE]: e, [PAUSE_FUNCTIONS]: called })
    }
  }

  /** Around a function of the host that reads or writes the program's memory. */
  host<T>(call: () => T): T { return this.#pages === null ? call() : this.#pages.host(call) }

  /**
   * Runs the program from its entry (`start`) or its frames, outermost first. When the stack is full its frames are set
   * aside, and the innermost come back: half a stack of them, so that a program that goes up and down moves few. The same
   * when those have returned.
   */
  #run(e: Record<string, WebAssembly.ExportValue>, entry: string, aside: PausingFrame[], start?: () => PausingValue): PausingOutcome {
    const global = (name: string): WebAssembly.Global => e[name] as WebAssembly.Global
    const memory = new Uint8Array((e[PAUSE_FRAMES] as WebAssembly.Memory).buffer), depthOf = (frames: readonly PausingFrame[]): number => frames.reduce((n, f) => n + f.weight, 0)
    const written = (): PausingFrame[] => this.program.frames(memory.slice(PAUSE_FRAMES_BASE, global(PAUSE_FRAMES_END).value as number))
    const loaded = new Set<number>()
    const goOn = (): PausingValue => {
      const on: PausingFrame[] = []
      do on.unshift(aside.pop()!); while (aside.length > 0 && depthOf(on) + aside.at(-1)!.weight <= this.stack / 2)
      // The results of the call that has returned lie there already
      let end = global(PAUSE_FRAMES_END).value as number
      for (const { bytes } of [...on].reverse()) { memory.set(bytes, end); end += bytes.length }
      global(PAUSE_FRAMES_END).value = end
      const missing = written().map(f => f.number).filter(n => !loaded.has(n))
      this.#load(e, missing)
      for (const n of missing) loaded.add(n)
      const below = depthOf(aside)
      global(WASM_DEPTH_GLOBAL_EXPORT).value = below
      global(PAUSE_LIMIT).value = Math.min(below + Math.max(this.stack, depthOf(on) + this.stack / 2), this.program.maxDepth)
      return (e[aside.length === 0 ? pauseResume(on[0]!.results) : pauseReturn(on[0]!.results)] as () => PausingValue)()
    }
    global(PAUSE_LIMIT).value = this.stack
    return this.#finish(e, entry, () => {
      let step = start ?? goOn
      for (;;) {
        try {
          const value = step()
          if (aside.length === 0) return value
        } catch (error) {
          if (!(error instanceof Exception && error.is(e[PAUSE_TAG]))) throw error
          aside.push(...written())
          global(PAUSE_FRAMES_END).value = PAUSE_FRAMES_BASE
          if (this.#stopping) throw error
          this.moves++
        }
        step = goOn
      }
    }, aside)
  }

  #finish(e: Record<string, WebAssembly.ExportValue>, entry: string, call: () => PausingValue, aside: readonly PausingFrame[]): PausingOutcome {
    const pages = this.#pages
    return this.#outcome(e, entry, pages === null ? call : () => {
      try { return call() } finally {
        pages.all()
        this.misses += pages.misses
        this.#pages = null
      }
    }, aside)
  }

  #outcome(e: Record<string, WebAssembly.ExportValue>, entry: string, call: () => PausingValue, aside: readonly PausingFrame[]): PausingOutcome {
    const global = (name: string): WebAssembly.Global => e[name] as WebAssembly.Global
    this.#stopping = false
    try { return { status: 'returned', value: call() } } catch (error) {
      if (error instanceof Exception && error.is(e[PAUSE_TAG])) {
        // Left over from the last host call. The frames say how deep the program is, from where its entry was called: here from nowhere
        global(WASM_DEPTH_GLOBAL_EXPORT).value = 0
        const memory = e[PAUSE_MEMORY] as WebAssembly.Memory | undefined, frames = concat([...aside].reverse().map(f => f.bytes))
        return { status: 'stopped', state: {
          entry, memory: memory === undefined ? new Uint8Array(0) : new Uint8Array(memory.buffer).slice(),
          globals: this.program.globals.map(({ index, type }) => {
            if (type === V128) {
              ;(e[pauseGlobalBits(index).get] as (ptr: number) => void)(0)
              return new Uint8Array((e[PAUSE_FRAMES] as WebAssembly.Memory).buffer, 0, 16).slice()
            }
            return type === F32 || type === F64
              ? (e[pauseGlobalBits(index).get] as () => number | bigint)() : global(pauseGlobal(index)).value as number | bigint
          }),
          frames: this.program.packFrames(frames),
        } }
      }
      if (!(error instanceof WebAssembly.RuntimeError)) throw error
      if (this.#stopping) throw new Error('PAUSING_FRAMES_FULL', { cause: error })
      // Each function takes its frame away before the program goes on
      if (global(PAUSE_FRAMES_END).value !== PAUSE_FRAMES_BASE) throw new Error('PAUSING_FRAMES_INVALID', { cause: error })
      if ((global(WASM_GROW_REFUSED_GLOBAL_EXPORT).value as number) !== 0) throw new HostFaultError('host refused memory.grow below declared maximum')
      if ((global(WASM_FUEL_GLOBAL_EXPORT).value as bigint) <= 0n) return { status: 'fuel_exhausted' }
      return { status: (global(WASM_DEPTH_GLOBAL_EXPORT).value as number) > this.program.maxDepth ? 'stack_exhausted' : 'trapped' }
    }
  }
}
