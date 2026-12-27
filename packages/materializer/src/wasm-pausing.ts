/**
 * Pausing, metering and page checks in one pass (docs/OWN_PAUSING.md). `compilePausing` makes, from an
 * ordinary module, one that runs it with the fuel, the call depth and the NaN bits that
 * `instrumentWasmModule` defines, and that can stop at the head of a loop, at a function's entry and in
 * every call under way. `resumeModule` makes the module that goes on from such a stop.
 */
import {
  ACCESS, canTrap, F32, F64, I32, I64, NAN_F32, NAN_F32X4, NAN_F64, NAN_F64X2, PAGE_AT_LOCAL, PAGE_IN_SLOT, PAGE_KNOWN, PAGE_ON_TOP, PAGE_PROVED, PAGE_RANGE, reject, summarizeBody, V128, WalkArrays, walkBody,
  type BodySummary, type BodyWalk, type FunctionType, type NumericType, type PageKnowledge, type StopSite, type WalkRegion,
} from './wasm-body-walk.js'
import { assertWasmCompilable, WASM_COMPILE_BUDGET } from './wasm-compile-budget.js'
import { countedLoop, type CountedLoop, type Term } from './wasm-counted-loops.js'
import { WASM_ENGINE_LIMITS } from './wasm-engine-limits.js'
import { DYNAMIC_LINK_FUNCTIONS } from './wasm-dynamic-linking.js'
import {
  encodeS64, skipImmediates, validateWasmModule, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT,
  WASM_LOCALS_PER_DEPTH_UNIT, WASM_MAX_CALL_DEPTH, WasmReader, type WasmInstrumentationOptions,
} from './wasm-instrumentation.js'
import { CANONICAL_F32X4_NAN, CANONICAL_F64X2_NAN, isSimdMemoryOp, simdOpInfo } from './wasm-rules.js'

/** Where both modules and the host find what they share. */
export const PAUSE_MODULE = '__chronolog_pause'
/** What `PAUSE_MODULE` answers a program that is to run whole. */
export const PAUSE_NEVER = { poll: () => 0, signal: () => 0 }
/** The functions a resume module calls, by their index in the source. */
export const PAUSE_FUNCTIONS = '__chronolog_pause_function'
const own = (name: string): string => `${PAUSE_MODULE}_${name}`
export const PAUSE_TAG = own('tag')
export const PAUSE_FRAMES = own('frames')
export const PAUSE_FRAMES_END = own('frames_end')
export const PAUSE_SLICE = own('slice')
export const PAUSE_MEMORY = own('memory')
export const PAUSE_TABLE = own('table')
/**
 * What a resumed function calls directly comes from the program through a table that holds `CALLEES_AT_ONCE` of its functions, those
 * of one part of their numbers: `PAUSE_PART` puts a part there. A table of them all would be filled for each
 * process that starts (for a compiler two thirds of what its start took).
 */
const PAUSE_CALLEES = own('callees'), PAUSE_PART = own('callees_part'), CALLEES_AT_ONCE = 256
/** The functions of the program or library with these exports that a resumed form calls (`PausingResumeModule.callees`), by their names in `PAUSE_FUNCTIONS`. */
export function pausingCallees(exports: Readonly<Record<string, unknown>>, callees: readonly number[]): Record<string, WebAssembly.ExportValue> {
  const table = exports[PAUSE_CALLEES] as WebAssembly.Table, part = exports[PAUSE_PART] as (part: number) => void, functions: Record<string, WebAssembly.ExportValue> = {}
  let there = -1
  for (const c of callees) {
    const wanted = Math.floor(c / CALLEES_AT_ONCE)
    if (wanted !== there) part(there = wanted)
    functions[c] = table.get(c % CALLEES_AT_ONCE) as WebAssembly.ExportValue
  }
  return functions
}
export const PAUSE_STOP = own('stop')
/**
 * The depth above which a call does not begin on the engine's stack: the host sets the frames on it aside and goes on with
 * the call. The host sets it, to `PAUSE_STACK_DEPTH` above that of the frames it has set aside and never above `maxDepth`.
 */
export const PAUSE_LIMIT = own('limit')
export const pauseGlobal = (index: number): string => own(`global_${index}`)
/** One byte for each 4 KiB page of the address space: not zero while that page or the next one (after the last: the first) is absent. */
export const PAUSE_ABSENT = own('absent')
/** What a program calls with an address whose page, or the next one, is absent. The host fills both, or ends the attempt. */
export const PAUSE_MISS = own('miss')
/** What a program made to prove its checks calls with the address and size of each access that it does not check: all of it has to be there. */
export const PAUSE_STALE = own('stale')
const PAUSE_RANGE = own('range')
/** The next signal that is queued for the program, or 0: what a program asks that takes its signals through its `raise`. */
export const PAUSE_SIGNAL = own('signal')
/** Read and set a floating-point global as its bits: a number of the host's need not keep those of a NaN. */
export const pauseGlobalBits = (index: number): { readonly get: string; readonly set: string } => ({ get: own(`global_${index}_bits`), set: own(`global_${index}_set_bits`) })
/** The table of functions in the form that begins at a frame, by their number: resume modules fill it. It is empty at first, and the host makes room (`roomForResumed`). */
export const PAUSE_RESUMED = own('resumed')
/** Makes room in the program's table for the resumed form of the function `number`: most processes never go on with one, and a compiler has 140,000. */
export function roomForResumed(exports: Readonly<Record<string, unknown>>, number: number): void {
  const table = exports[PAUSE_RESUMED] as WebAssembly.Table
  if (number >= table.length) table.grow(number + 1 - table.length)
}
const TYPE_NAME: Readonly<Record<NumericType, string>> = { [I32]: 'i32', [I64]: 'i64', [F32]: 'f32', [F64]: 'f64', [V128]: 'v128' }
/** The export that goes on from the outermost frame, of a function with results of these types. */
export const pauseResume = (results: readonly NumericType[]): string => own(`resume_${results.map(t => TYPE_NAME[t]).join('_')}`)

/** The same, but for a call whose caller's frame was set aside: the results are left as a frame that gives them to it. */
export const pauseReturn = (results: readonly NumericType[]): string => own(`return_${results.map(t => TYPE_NAME[t]).join('_')}`)

/** In a process of several modules, a library's first number among the functions of all: frames say whose they are by that. */
export const PAUSE_BASE = own('base')
export const PAUSE_DEEPEST = own('deepest')
/** The function that a module of such a process exports as `name`, as the other modules call it: with the depth and the fuel (`Names.deep`). */
export const pauseDeep = (name: string): string => own(`deep_${name}`)
/**
 * The functions a program with libraries exports, as the other modules call them, in a table: an interpreter exports thousands, of which libraries use a
 * few, and an engine makes an object for each export at every start (`PausingCode.exported`).
 */
export const PAUSE_EXPORTED = own('exported')
/** Of those, what a host calls itself: exports as in any program. */
const CALLED_BY_HOST: ReadonlySet<string> = new Set(['_start', '_initialize', 'wasi_thread_start', 'raise', 'aligned_alloc'])
/** What a library takes from the program that loads it, beside `PAUSE_BASE` and what is asked of the host. */
export const PAUSE_SHARED: readonly string[] = [WASM_FUEL_GLOBAL_EXPORT, WASM_DEPTH_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT, PAUSE_SLICE, PAUSE_FRAMES_END, PAUSE_LIMIT, PAUSE_DEEPEST, PAUSE_FRAMES, PAUSE_ABSENT, PAUSE_RESUMED, PAUSE_TAG]
/** Frames begin here in their memory, and it has at least this many pages. */
export const PAUSE_FRAMES_BASE = 16
const FRAME_PAGES = 64, MOST_FRAME_PAGES = 1024
/** The most bytes of frames of a full stack in any program. */
export const PAUSE_MOST_FRAME_BYTES = MOST_FRAME_PAGES * 65_536
/** What functions that do not look at the limit may use of the engine's stack above it, in units of depth. */
const LEAF_DEPTH = 16
/** The units of depth that are sure to fit on the engine's stack, but for those. */
export const PAUSE_STACK_DEPTH = WASM_MAX_CALL_DEPTH - LEAF_DEPTH
/**
 * What calls have room for above the frames that come back, at least: half a stack. A function that is heavier than that
 * takes so much more of the engine's stack, up to `WASM_MAX_CALL_DEPTH` units; one above those runs nowhere.
 */
export const PAUSE_ROOM = PAUSE_STACK_DEPTH / 2
/** Of the map: 2^20 bytes. */
const MAP_PAGES = 16
/** A function without a loop that calls only such functions runs on to its end when all of it is no more than this many instructions. */
const SHORT = 2048

export interface PausingOptions extends Pick<WasmInstrumentationOptions, 'allowWasiImports' | 'allowProcImports' | 'allowHttpWait'> {
  readonly memoryMaxBytes: number
  /**
   * Check that the page is there before each access to memory, so that a resumed program can take its pages when it
   * needs them. `proved` also tells the host of every access whose check the pass has left out.
   */
  readonly pages?: 'checked' | 'proved'
  /** How deep calls may nest, in units of depth, from `WASM_MAX_CALL_DEPTH` (as the canonical program) on: past that the program ends. */
  readonly maxDepth?: number
  /** In place of `maxDepth`: the most memory that the frames of nested calls may take. It ends at the depth where they might, up to 2^20. */
  readonly stackBytes?: number
  /**
   * A module of a dynamically linked process (docs/WASI_DYNAMIC_LINKING.md): its main program, or a library. They call each
   * other's functions as their own, so any of them may stop below the others.
   */
  readonly linking?: 'main' | 'side'
  /** Of a one-shot run: the program stops where the host answers `CALL_STOPS`, and after it started another (docs/WASI_PROCESSES.md, "Who runs"). */
  readonly forks?: boolean
  /**
   * Write the local fuel counter back to the global before loads, stores, divisions and truncations
   * so a trap leaves the exact fuel used (docs/FASTER_PROGRAMS.md, Part B). False by default: the
   * host replays a trapping step in this form lazily on the first trap.
   */
  readonly exactTrap?: boolean
}
/** What the host answers a call where the program may wait to have it stop there: when it goes on it asks again. No errno is negative. */
export const CALL_STOPS = -1
/** In `PAUSE_SLICE`: the program asks (`poll`) at the next place where it may stop, whatever fuel it has left. */
export const LEAVES = 2n ** 63n - 1n

/** What `compilePausing` makes. */
export interface PausingProgram extends PausingCode, PausingFrames {
  readonly bytes: Uint8Array<ArrayBuffer>
  /** The source, with what is known of all of it in a section of its own: what `openPausing` reads. */
  readonly source: Uint8Array<ArrayBuffer>
  readonly pages: PausingOptions['pages'] | undefined
}

/** What a host needs beside the program to stop it and go on. It looks at a function when it first meets a frame of it. */
export interface PausingCode {
  /** The program's module, a few functions at a time. `openPausing` without `pages` gives one without page checks this way: its frames are the same. */
  readonly emit: (parts?: readonly PausingPart[]) => Generator<void, Uint8Array<ArrayBuffer>, void>
  /** By exported name: the types of the functions a host can call. */
  readonly entries: ReadonlyMap<string, FunctionType>
  /** Of a program with libraries, what it exports to them: a function's place in the table `PAUSE_EXPORTED`, or a constant. */
  readonly exported: ReadonlyMap<string, { readonly slot: number } | { readonly constant: number }>
  /** The globals to keep at a stop, by their index; the counters are the last. */
  readonly globals: readonly { readonly index: number; readonly type: NumericType }[]
  readonly functions: number
  readonly maxDepth: number
  /** Pages of the memory for frames that a full stack of this module's needs. */
  readonly framePages: number
  /** Guest linear memory page limits (for host-owned zero-copy `WebAssembly.Memory` allocation). */
  readonly memoryLimits: { readonly min: number; readonly max: number }
  /** Guest function table limits when present. */
  readonly tableLimits: { readonly min: number; readonly max: number | null } | null
  /** Copy active static data segments into a freshly allocated guest linear memory. */
  readonly applyData: (memory: Uint8Array) => void
  /** What frames of its functions hold, by their number in this module. */
  framesOf(number: number): FunctionFrames
  /** The function `raise` lies in when the host puts it on top, or -1, and the number of the one exported as `name`. */
  readonly interrupt: number
  numberOf(name: string): number
  /**
   * The module with these functions (by their number among the defined ones), or all, in the form that begins at a
   * frame. A stopped program goes on once every function with a frame is in the table, from one module or from many.
   */
  resumeModule(functions?: Iterable<number>): PausingResumeModule
}

/** The frames of a process: of a program and the libraries it has loaded, in the order of their `PAUSE_BASE`. */
export interface PausingFrames {
  /** The frames as they lie in the memory of a stopped program or in what `unpackFrames` gives, outermost first. */
  frames(raw: Uint8Array): PausingFrame[]
  /**
   * The frames with one more on top, in which the program raises its queued signals before it goes on: when it exports
   * `raise` and is at a stop between two instructions. Where it waits it does so by itself. Else the frames as they are.
   */
  withSignals(frames: Uint8Array): Uint8Array
  /** The frames of a stop, as the program has written them, with only what each site needs. */
  packFrames(written: Uint8Array): Uint8Array<ArrayBuffer>
  /** What the resume modules read, from packed frames, and whose they are; null when they are not of a call of `entry` of the first module. */
  unpackFrames(frames: Uint8Array, entry: string): { readonly bytes: Uint8Array<ArrayBuffer>; readonly functions: ReadonlySet<number> } | null
}

export interface PausingFrame {
  /** Whose it is: its number among the defined functions of the process, its results and its weight in units of depth. */
  readonly number: number
  readonly results: readonly NumericType[]
  readonly weight: number
  readonly bytes: Uint8Array
}

export interface PausingResumeModule {
  readonly bytes: Uint8Array<ArrayBuffer>
  /** Functions of the program that it calls directly, by rising number: imports of `PAUSE_FUNCTIONS` (`pausingCallees`). */
  readonly callees: readonly number[]
  /** In a library, whose numbers are only known in a process: the functions that it exports, by number, for the table. Else it puts them there. */
  readonly exported: readonly number[]
}

class ByteWriter {
  #bytes: Uint8Array<ArrayBuffer>
  length = 0
  /** Where the numbers of types stand that are `added` or later, in a part of a program (`PausingPart`): twice the place, one more when it is signed, and then the number. */
  readonly marks: number[] = []
  added = Infinity
  constructor(size = 1024) { this.#bytes = new Uint8Array(size) }
  /** Empty again, with room for `size` bytes. */
  clear(size: number): void { this.length = this.marks.length = 0; this.#room(size) }
  #room(n: number): void {
    if (this.length + n <= this.#bytes.length) return
    const grown = new Uint8Array(Math.max(this.#bytes.length * 2, this.length + n))
    grown.set(this.#bytes.subarray(0, this.length))
    this.#bytes = grown
  }
  op(...bytes: number[]): this { this.#room(bytes.length); for (const b of bytes) this.#bytes[this.length++] = b; return this }
  u32(n: number): this {
    this.#room(5)
    let v = n >>> 0
    while (v > 0x7f) { this.#bytes[this.length++] = (v & 0x7f) | 0x80; v >>>= 7 }
    this.#bytes[this.length++] = v
    return this
  }
  /** A signed constant within 32 bits. */
  s32(n: number): this {
    this.#room(5)
    let v = n | 0
    for (;;) {
      const b = v & 0x7f
      v >>= 7
      if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) { this.#bytes[this.length++] = b; return this }
      this.#bytes[this.length++] = b | 0x80
    }
  }
  bytes(source: Uint8Array | readonly number[], start = 0, end = source.length): this {
    this.#room(end - start)
    if (source instanceof Uint8Array && end - start > 16) this.#bytes.set(source.subarray(start, end), this.length)
    else for (let i = start; i < end; i++) this.#bytes[this.length + i - start] = source[i]!
    this.length += end - start
    return this
  }
  /** The number of a type: signed where a block has it. */
  type(n: number, signed: boolean): this {
    if (n >= this.added) this.marks.push(this.length * 2 + (signed ? 1 : 0), n)
    return signed ? this.s32(n) : this.u32(n)
  }
  name(text: string): this { const b = new TextEncoder().encode(text); return this.u32(b.length).bytes(b) }
  view(): Uint8Array<ArrayBuffer> { return this.#bytes.subarray(0, this.length) }
  // Instructions
  get(local: number): this { return this.op(0x20).u32(local) }
  set(local: number): this { return this.op(0x21).u32(local) }
  tee(local: number): this { return this.op(0x22).u32(local) }
  global(index: number): this { return this.op(0x23).u32(index) }
  setGlobal(index: number): this { return this.op(0x24).u32(index) }
  i32(n: number): this { return this.op(0x41).s32(n) }
  i64(n: number): this { return this.op(0x42).s32(n) }
  call(fn: number): this { return this.op(0x10).u32(fn) }
  end(): this { return this.op(0x0b) }
}

/** `guest`: a function of another module of the process. */
interface Import { readonly module: string; readonly name: string; readonly type: number; readonly guest: boolean }

/** The parts of the source that both modules are made of. */
interface Source {
  readonly linking: PausingOptions['linking'] | undefined
  readonly forks: boolean
  readonly types: readonly FunctionType[]
  readonly imports: readonly Import[]
  /** Type index of every function, imports first. */
  readonly functions: readonly number[]
  readonly memory: { readonly min: number; readonly max: number }
  readonly table: { readonly min: number; readonly max: number | null } | null
  /** The imported ones come first (`importedGlobals`). */
  readonly globals: readonly { readonly type: NumericType; readonly mutable: boolean; readonly init: Uint8Array }[]
  readonly importedGlobals: readonly { readonly module: string; readonly name: string }[]
  readonly exports: readonly { readonly name: string; readonly kind: number; readonly index: number }[]
  readonly elements: readonly { readonly offset: Uint8Array; readonly functions: readonly (number | null)[] }[]
  readonly bodies: readonly Uint8Array[]
  readonly data: Uint8Array | null
  /** Whether it has segments that `memory.init` puts into memory. They stay as they are: a program with `data.drop` is refused. */
  readonly passive: boolean
}

/**
 * Imports where a program may stop. `waits`: where the host answers `CALL_STOPS`, and the call is made again as often as it
 * takes, since another process may have been first; a signal ends it. `stops`: the same, but no signal does. `zero`: that is the
 * answer which says that the program would have to wait. `always`: after the call.
 */
type Wait = 'waits' | 'stops' | 'zero' | 'always'
const WAITS: ReadonlyMap<string, Wait> = new Map([
  ['wasi_snapshot_preview1.fd_read', 'waits'], ['wasi_snapshot_preview1.fd_write', 'waits'], ['wasi_snapshot_preview1.poll_oneoff', 'waits'],
  ['wasi_snapshot_preview1.sched_yield', 'always'], ['wasi_ext.waitpid', 'waits'],
  ['wasi_ext.sock_accept', 'waits'], ['wasi_ext.sock_send', 'waits'], ['wasi_ext.sock_recv', 'waits'], ['wasi_ext.sock_send_fds', 'waits'], ['wasi_ext.sock_recv_fds', 'waits'], ['wasi_ext.fifo_opened', 'waits'], ['chronolog_proc.await_input', 'zero'],
  ['wasi_ext.fork', 'stops'], ['wasi_ext.posix_spawn', 'stops'], ['wasi_ext.proc_exec', 'stops'], ['wasi_ext.futex_wait', 'stops'],
])
/** Of a one-shot program (`forks`): the child it starts is there when the call returns. It comes home from a worker to load a library or to start a thread. */
const FORKS: ReadonlyMap<string, Wait> = new Map([...WAITS, ['wasi_ext.posix_spawn', 'always'], ['wasi_ext.thread_start', 'stops'], ...Object.keys(DYNAMIC_LINK_FUNCTIONS).map((name): [string, Wait] => [`env.${name}`, 'stops'])])
const EINTR = 27
const RAISE = 'raise'

/**
 * The source with a few functions of ours after its own. They are bodies like any other, so they stop and go on the same
 * way, but nothing is charged for them and they take no depth.
 */
interface Extended extends Source {
  /** How many of the bodies are the program's. */
  readonly defined: number
  /** The function that is called in place of an import where the program may wait. */
  readonly waits: ReadonlyMap<number, number>
  /** Called by our functions only, and no functions: a stop, and `PAUSE_SIGNAL`. */
  readonly stop: number
  readonly signal: number
  /** The number of the function that lies on top of a stopped one to raise the signals, or -1. */
  readonly interrupt: number
  /** By type of results: the number of the function whose frame gives them to the one below it. */
  readonly returns: ReadonlyMap<string, number>
}

function extend(source: Source): Extended {
  const imported = source.imports.length, defined = source.bodies.length
  const types = [...source.types], functions = [...source.functions], bodies = [...source.bodies], waits = new Map<number, number>()
  const ofType = (params: readonly NumericType[], results: readonly NumericType[]): number => types.push({ params, results }) - 1
  const exported = source.exports.find(e => e.kind === 0 && e.name === RAISE), type = exported === undefined ? undefined : types[functions[exported.index]!]!
  const raise = source.linking !== 'side' && !source.forks && exported !== undefined && exported.index >= imported && type!.params.join() === String(I32) && type!.results.join() === String(I32) ? exported.index : -1
  const waiting = source.imports.flatMap((i, index) => {
    const kind = (source.forks ? FORKS : WAITS).get(`${i.module}.${i.name}`)
    return kind === undefined || types[i.type]!.results.join() !== String(I32) ? [] : [{ index, type: i.type, kind }]
  })
  // Ours return an `i32`
  const allResults: (readonly NumericType[])[] = [[I32], ...source.functions.slice(imported).map(t => types[t]!.results)]
  const resultTypes = new Map(allResults.map(t => [t.join(), t] as const))
  const total = imported + defined + (raise < 0 ? 0 : 2) + waiting.length + resultTypes.size, stop = total, signal = total + 1
  const add = (type: number, body: ByteWriter): number => { functions.push(type); return bodies.push(body.end().view()) - 1 }
  let interrupt = -1, raiseAll = -1
  if (raise >= 0) {
    // Raises each queued signal; whether there was one
    raiseAll = imported + add(ofType([], [I32]), new ByteWriter().u32(1).u32(2).op(I32).op(0x03, 0x40).call(signal).tee(0).op(0x04, 0x40).get(0).call(raise).op(0x1a).i32(1).set(1).op(0x0c).u32(1).end().end().get(1))
    interrupt = add(ofType([], [I32]), new ByteWriter().u32(0).call(stop).call(raiseAll))
  }
  // A program that asks for its signals itself is not interrupted where it waits
  const interrupted = raiseAll >= 0 && !source.imports.some(i => i.module === 'wasi_ext' && i.name === 'sig_next')
  for (const { index, type, kind } of waiting) {
    const n = types[type]!.params.length, w = new ByteWriter().u32(1).u32(1).op(I32)
    const call = (): void => { for (let i = 0; i < n; i++) w.get(i); w.call(index).set(n) }
    if (kind === 'waits' || kind === 'stops') {
      // A signal that is there ends a wait. One that came while the program was stopped does so only if the call still has to wait
      const signals = kind === 'waits' && interrupted
      w.op(0x03, 0x40)
      call()
      w.get(n).i32(CALL_STOPS).op(0x46).op(0x04, 0x40)
      if (signals) w.call(raiseAll).op(0x04, 0x40).i32(EINTR).set(n).op(0x05)
      w.call(stop).op(0x0c).u32(signals ? 2 : 1)
      if (signals) w.end()
      w.end().end()
    } else {
      call()
      if (kind === 'zero') w.get(n).op(0x45).op(0x04, 0x40).call(stop)
      else w.call(stop)
      if (kind === 'zero') { call(); w.end() }
    }
    waits.set(index, imported + add(type, w.get(n)))
  }
  const returns = new Map<string, number>()
  for (const [key, results] of resultTypes) {
    const w = new ByteWriter().u32(0).call(stop)
    results.forEach((_, i) => { w.get(i) })
    returns.set(key, add(ofType(results, results), w))
  }
  functions.push(ofType([], []), ofType([], [I32]))
  return { ...source, returns, types, functions, bodies, exports: raise < 0 || source.linking === 'main' ? source.exports : source.exports.filter(e => e !== exported), defined, waits, stop, signal, interrupt }
}

const numeric = (type: number): NumericType => type === I32 || type === I64 || type === F32 || type === F64 || type === V128 ? type : reject('reference_or_vector_value')

/** Reads a module `validateWasmModule` has admitted. */
function readSource(bytes: Uint8Array, maxPages: number, linking: PausingOptions['linking'] | undefined, forks: boolean): Source {
  const top = new WasmReader(bytes)
  top.pos = 8
  const types: FunctionType[] = [], imports: Import[] = [], functions: number[] = []
  const globals: { type: NumericType; mutable: boolean; init: Uint8Array }[] = [], importedGlobals: { module: string; name: string }[] = [], exports: { name: string; kind: number; index: number }[] = []
  const elements: { offset: Uint8Array; functions: (number | null)[] }[] = [], bodies: Uint8Array[] = []
  let memory: Source['memory'] | null = null, table: Source['table'] = null, data: Uint8Array | null = null, passive = false
  const limits = (s: WasmReader): { min: number; max: number | null } => { const flags = s.byte(), min = s.u32(); return { min, max: (flags & 1) !== 0 ? s.u32() : null } }
  /** A constant expression with its `end`. */
  const constant = (s: WasmReader, body: Uint8Array): Uint8Array => {
    const from = s.pos
    for (;;) {
      const op = s.byte()
      if (op === 0x0b) return body.subarray(from, s.pos)
      skipImmediates(s, op, { native: false })
    }
  }
  while (!top.done) {
    const id = top.byte(), size = top.u32(), body = bytes.subarray(top.pos, top.pos + size)
    top.skip(size)
    const s = new WasmReader(body)
    if (id === 0 || id === 12) continue
    if (id === 11) {
      const count = s.u32()
      for (let i = 0; i < count; i++) {
        const flags = s.u32()
        if (flags === 1) passive = true
        if (flags === 2) s.u32()
        if (flags !== 1) constant(s, body)
        s.skip(s.u32())
      }
      data = body
      continue
    }
    for (let n = s.u32(); n > 0; n--) {
      switch (id) {
        case 1: {
          s.byte()
          const list = (): NumericType[] => Array.from({ length: s.u32() }, () => numeric(s.byte()))
          const params = list()
          types.push({ params, results: list() })
          break
        }
        case 2: {
          const module = s.name(), name = s.name()
          const kind = s.byte()
          if (kind === 0) {
            const type = s.u32()
            imports.push({ module, name, type, guest: linking === 'side' && !Object.hasOwn(DYNAMIC_LINK_FUNCTIONS, name) })
            functions.push(type)
          } else if (linking !== 'side' || kind > 3) reject('imported_state')
          else if (kind === 1) { if (s.byte() !== 0x70) reject('reference_table'); table = { min: limits(s).min, max: null } }
          else if (kind === 2) memory = { min: limits(s).min, max: maxPages }
          else { importedGlobals.push({ module, name }); globals.push({ type: numeric(s.byte()), mutable: s.byte() === 1, init: new Uint8Array(0) }) }
          break
        }
        case 3: functions.push(s.u32()); break
        case 4: {
          if (s.byte() !== 0x70) reject('reference_table')
          if (table !== null) reject('several_tables')
          table = limits(s)
          break
        }
        case 5: { if (memory !== null) reject('several_memories'); const { min, max } = limits(s); memory = { min, max: Math.min(max ?? maxPages, maxPages) }; break }
        case 6: { const type = numeric(s.byte()), mutable = s.byte() === 1; globals.push({ type, mutable, init: constant(s, body) }); break }
        case 7: { const name = s.name(), kind = s.byte(); if (name.startsWith(PAUSE_MODULE)) reject('reserved_export'); exports.push({ name, kind, index: s.u32() }); break }
        case 9: {
          const flags = s.u32()
          if (flags > 7) reject('segment_flags')
          if ((flags & 1) !== 0 && (flags & 2) === 0) reject('passive_element_segment')
          if ((flags & 3) === 2 && s.u32() !== 0) reject('several_tables')
          const offset = (flags & 1) === 0 ? constant(s, body) : new Uint8Array(0)
          if ((flags & 3) !== 0) s.byte()
          const list = Array.from({ length: s.u32() }, () => {
            if ((flags & 4) === 0) return s.u32()
            const e = new WasmReader(constant(s, body))
            const op = e.byte()
            return op === 0xd2 ? e.u32() : op === 0xd0 ? null : reject('element_expression')
          })
          // A declared segment says only what `ref.func` may name, which no program here uses
          if ((flags & 3) !== 3) elements.push({ offset, functions: list })
          break
        }
        case 10: { const length = s.u32(); bodies.push(body.subarray(s.pos, s.pos + length)); s.skip(length); break }
        default: reject(`section_${id}`)
      }
    }
  }
  // One without a memory gets one that nothing of it can reach, so that every program has what a host saves and fills
  return { linking, forks, types, imports, functions, importedGlobals, memory: memory ?? { min: 1, max: 1 }, table, globals, exports, elements, bodies, data, passive }
}

/** The types of one module: the source's keep their numbers. */
class Types {
  readonly list: FunctionType[]
  readonly #index = new Map<string, number>()
  constructor(source: readonly FunctionType[]) {
    this.list = [...source]
    source.forEach((t, i) => { const key = `${t.params.join()}|${t.results.join()}`; if (!this.#index.has(key)) this.#index.set(key, i) })
  }
  of(params: readonly NumericType[], results: readonly NumericType[]): number {
    const key = `${params.join()}|${results.join()}`
    let index = this.#index.get(key)
    if (index === undefined) { this.#index.set(key, index = this.list.length); this.list.push({ params, results }) }
    return index
  }
  /** A block that leaves these results. */
  block(results: readonly NumericType[]): readonly number[] {
    return results.length === 0 ? [0x40] : results.length === 1 ? [results[0]!] : encodeS64(BigInt(this.of([], results)))
  }
  section(): ByteWriter {
    const w = new ByteWriter().u32(this.list.length)
    for (const { params, results } of this.list) w.op(0x60).u32(params.length).bytes(params).u32(results.length).bytes(results)
    return w
  }
}

const section = (out: ByteWriter, id: number, content: ByteWriter): void => { if (content.length > 0) out.op(id).u32(content.length).bytes(content.view()) }
const vector = (items: readonly ((w: ByteWriter) => void)[]): ByteWriter => {
  const w = new ByteWriter()
  if (items.length > 0) { w.u32(items.length); for (const item of items) item(w) }
  return w
}

/** The module of these sections. Its types come first and are known last. */
function withTypes(types: Types, sections: ByteWriter): Uint8Array<ArrayBuffer> {
  const out = new ByteWriter(sections.length + 1024).bytes([0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0])
  section(out, 1, types.section())
  return out.bytes(sections.view()).view().slice()
}

/** What a function's code refers to, by its index in the module it is emitted into. */
interface Names {
  readonly types: Types
  /** Index of a function of the source. */
  readonly fn: (index: number) => number
  /** Index of a global of the source. */
  readonly global: (index: number) => number
  /** A function type of the source as its functions are called: last the depth and the fuel, and the fuel comes back as the last result. */
  readonly deep: (type: FunctionType) => number
  readonly stop: number
  readonly tag: number
  readonly fuel: number
  readonly depth: number
  readonly grow: number
  readonly slice: number
  readonly framesEnd: number
  /** The most pages of the program's memory: `memory.grow` past it is the program's own failure. */
  readonly maxPages: number
  /** The memory of the frames, and the table of resume forms (in a resume module). */
  readonly frames: number
  readonly resumeTable: number
  /** With page checks: the host's `miss` and `stale`, the function that checks a range, and the map. */
  readonly miss: number
  readonly stale: number
  readonly range: number
  readonly absent: number
  readonly signal: number
  readonly limit: number
  readonly deepest: number
  /** In a library: `PAUSE_BASE`. Else -1. */
  readonly base: number
}

interface FunctionPlan {
  readonly type: FunctionType
  readonly body: Uint8Array
  readonly walk: BodyWalk
  readonly weight: number
  /** Its number among the defined functions. */
  readonly number: number
  /** The function that a call of this one stands for. */
  readonly called: (index: number) => number
  readonly slices: { readonly entry: boolean; readonly loops: boolean }
  readonly layout: FrameLayout
}

/** A value a function writes at a stop: a local, or an operand by its height on the stack. */
interface FrameValue { readonly local: number; readonly height: number; readonly type: NumericType; readonly at: number }

/**
 * What the code of a function writes at any of its stops: every value that some site needs, each at one place, then the
 * numbers of the site and of the function. `packFrames` leaves of it what the site at hand needs.
 */
interface FrameLayout { readonly values: readonly FrameValue[]; readonly size: number }

const sizeOf = (t: NumericType): number => t === V128 ? 16 : t === I64 || t === F64 ? 8 : 4

function layoutOf({ locals, sites }: BodyWalk): FrameLayout {
  const live = new Set<number>(), operands = new Set<number>()
  for (const s of sites) { for (const l of s.live) live.add(l); s.operands.forEach((t, h) => operands.add(h * 256 + t)) }
  const values: FrameValue[] = []
  let at = 0
  const add = (local: number, height: number, type: NumericType): void => { values.push({ local, height, type, at }); at += sizeOf(type) }
  for (const l of [...live].sort((a, b) => a - b)) add(l, -1, locals[l]!)
  for (const key of [...operands].sort((a, b) => a - b)) add(-1, key >>> 8, (key & 0xff) as NumericType)
  return { values, size: at + 8 }
}

/** What one site needs of a function's frame, and the size of that with the two numbers. `callee`: the function called there, by its number in this module or, when that is not known (-1), by its type; null at a stop. */
interface SiteFrame { readonly values: readonly FrameValue[]; readonly size: number; readonly callee: { readonly number: number; readonly type: string } | null; readonly between: boolean }
/** What `framesIn` has to know of a function. `returning`: it only gives results to the frame below. */
export interface FunctionFrames { readonly layout: FrameLayout; readonly weight: number; readonly results: readonly NumericType[]; readonly type: string; readonly sites: ReadonlyMap<number, SiteFrame>; readonly returning: boolean }
const typeName = ({ params, results }: FunctionType): string => `${params.join()}>${results.join()}`

/** What a site is: a call, a stop between two instructions (at a loop's head or the function's entry), or one where the program waits. */
const kindOf = (source: Extended, { ops, immediate }: BodyWalk, site: StopSite): 'call' | 'between' | 'wait' => {
  const op = ops[site.at]
  return op === 0x11 || (op === 0x10 && immediate[site.at] !== source.stop) ? 'call' : op === 0x10 ? 'wait' : 'between'
}

function siteFrame(source: Extended, { layout, walk, called }: FunctionPlan, site: StopSite): SiteFrame {
  const live = new Set(site.live)
  const values = layout.values.filter(v => v.local >= 0 ? live.has(v.local) : site.operands[v.height] === v.type)
  const kind = kindOf(source, walk, site), direct = walk.ops[site.at] === 0x10, index = walk.immediate[site.at]!
  const callee = direct ? called(index) : -1, type = source.types[direct ? source.functions[callee]! : index]
  return { values, size: values.reduce((n, v) => n + sizeOf(v.type), 8), callee: kind === 'call' ? { number: Math.max(-1, callee - source.imports.length), type: typeName(type!) } : null, between: kind === 'between' }
}

const LOAD: Readonly<Record<Exclude<NumericType, typeof V128>, number>> = { [I32]: 0x28, [I64]: 0x29, [F32]: 0x2a, [F64]: 0x2b }
const STORE: Readonly<Record<Exclude<NumericType, typeof V128>, number>> = { [I32]: 0x36, [I64]: 0x37, [F32]: 0x38, [F64]: 0x39 }
const emitLoad = (w: ByteWriter, t: NumericType, memarg: () => void): void => {
  if (t === V128) w.op(0xfd, 0x00); else w.op(LOAD[t])
  memarg()
}
const emitStore = (w: ByteWriter, t: NumericType, memarg: () => void): void => {
  if (t === V128) w.op(0xfd, 0x0b); else w.op(STORE[t])
  memarg()
}

/**
 * How many sites a block or loop has to itself before it gets a place of its own where their frames are written, behind it. All stops of a
 * function in one place are a join with thousands of ways in and every local in it: an engine then keeps values that no one needs any more,
 * moves each to its place at each call, and V8 13.6 takes gigabytes for it.
 */
const SITES_TOGETHER = 32

/** The blocks and loops with a place of their own to write frames, by instruction, with their sites; and the sites left for the end of the function. */
function writersOf({ ops, dead, regions, count, sites }: BodyWalk): { readonly writers: ReadonlyMap<number, readonly StopSite[]>; readonly rest: readonly StopSite[] } {
  const writers = new Map<number, readonly StopSite[]>()
  if (sites.length <= SITES_TOGETHER) return { writers, rest: sites }
  const siteAt = new Map(sites.map(s => [s.at, s])), open: { readonly at: number; own: StopSite[] }[] = [{ at: -1, own: [] }]
  const entry = siteAt.get(-1)
  if (entry !== undefined) open[0]!.own.push(entry)
  for (let i = 0; i < count - 1; i++) {
    if (dead[i] !== 0) continue
    const op = ops[i]!
    if (op === 0x02 || op === 0x03 || op === 0x04) open.push({ at: i, own: [] })
    const s = siteAt.get(i)
    if (s !== undefined) open.at(-1)!.own.push(s)
    if (op !== 0x0b) continue
    const { at, own } = open.pop()!
    // What an `if` or a block with parameters takes from the stack could not be reached from inside
    if (own.length >= SITES_TOGETHER && ops[at] !== 0x04 && regions.get(at)!.params.length === 0) { writers.set(at, own); continue }
    // The shorter list goes into the longer, so that many blocks one in the other cost no more
    const around = open.at(-1)!, [longer, shorter] = around.own.length < own.length ? [own, around.own] : [around.own, own]
    for (const s of shorter) longer.push(s)
    around.own = longer
  }
  return { writers, rest: open[0]!.own }
}

/** `most`: the bytes of `code`, or in a part of a program at the most, whatever numbers its types get. */
interface Emitted { readonly type: number; readonly locals: number; readonly code: ByteWriter; readonly most: number }

/** Emits one function: its ordinary form, or the one that begins at a frame. `w`: where its code is put together, for a caller that has many. */
function emitFunction(source: Extended, plan: FunctionPlan, names: Names, resumed: boolean, exactTrap = false, w = new ByteWriter()): Emitted {
  const { walk, body, type, slices } = plan
  const { ops, subs, start, immediate, dead, charge, canonical, cleanLocalGet, kept, regions, elseOf } = walk, imported = source.imports.length
  w.clear(body.length * 2 + 64)

  // Locals: the source's keep their order, with the depth and the fuel after the parameters
  const depth = resumed ? 0 : walk.params
  const local = (index: number): number => resumed ? index + 1 : index < walk.params ? index : index + 2
  const added: NumericType[] = []
  const addLocal = (t: NumericType): number => { added.push(t); return walk.locals.length + added.length + (resumed ? 0 : 1) }
  const lazy = (t: NumericType): (() => number) => { let index = -1; return () => index < 0 ? index = addLocal(t) : index }
  const fuel = resumed ? addLocal(I64) : walk.params + 1
  const site = lazy(I32), entering = lazy(I32), condition = lazy(I32), frame = lazy(I32)
  const scratchI32 = lazy(I32), scratchGrow = lazy(I32), scratchAddress = lazy(I32), scratchF32 = lazy(F32), scratchF64 = lazy(F64), scratchV128 = lazy(V128)
  const emitCanonicalize = (kind: number): void => {
    if (kind === NAN_F32) { const s = scratchF32(); w.tee(s).op(0x43, 0x00, 0x00, 0xc0, 0x7f).get(s).get(s).op(0x5b, 0x1b) }
    else if (kind === NAN_F64) { const s = scratchF64(); w.tee(s).op(0x44, 0, 0, 0, 0, 0, 0, 0xf8, 0x7f).get(s).get(s).op(0x61, 0x1b) }
    else if (kind === NAN_F32X4) { const s = scratchV128(); w.tee(s).op(0xfd, 0x0c).bytes(CANONICAL_F32X4_NAN).get(s).get(s).op(0xfd, 0x41, 0xfd, 0x52) }
    else if (kind === NAN_F64X2) { const s = scratchV128(); w.tee(s).op(0xfd, 0x0c).bytes(CANONICAL_F64X2_NAN).get(s).get(s).op(0xfd, 0x47, 0xfd, 0x52) }
  }
  /** The local a value lies in while something under it may stop: by its height on the stack and its type. */
  const slots = new Map<number, number>()
  const slot = (height: number, t: NumericType): number => {
    const key = height * 256 + t
    let index = slots.get(key)
    if (index === undefined) slots.set(key, index = addLocal(t))
    return index
  }

  const siteAt = new Map(walk.sites.map(s => [s.at, s]))
  const pausable = walk.sites.length > 0

  // ---- fuel
  /**
   * Whether the local is ahead of the global here. A stretch of code is entered only at its top, so this is known. The program's own functions
   * hand the fuel to each other in a register: through the global, each call and each return would wait for the write before.
   */
  let ahead = !resumed
  const settle = (): void => { if (ahead) { w.get(fuel).setGlobal(names.fuel); ahead = false } }
  /**
   * Where a loop asks whether to stop: at this much fuel. The slice's mark, read where it may have changed, so that a loop reads
   * no global; after a question that the host answered with no, less than the fuel there was (`outside`).
   */
  const mark = walk.sites.some(s => ops[s.at] === 0x03) ? addLocal(I64) : -1
  const readMark = (): void => { if (mark >= 0) w.global(names.slice).set(mark) }
  const reload = (): void => { w.global(names.fuel).set(fuel); ahead = false; readMark() }
  const spend = (cost: number): void => {
    if (cost === 0) return
    w.get(fuel).i64(cost).op(0x7d).set(fuel)
    ahead = true
  }
  /** Ends a program whose fuel has run out, before anything outside it can tell. */
  const outOfFuel = (): void => { w.get(fuel).i64(0).op(0x53, 0x04, 0x40, 0x00, 0x0b) }
  const stopHere = (at: StopSite): void => {
    w.get(fuel).global(names.slice).op(0x57, 0x04, 0x40)
    askToStop(at, 1)
    w.end()
  }
  /**
   * The loops whose question lies outside them, innermost last: `(block $on (loop $again (block $ask (loop … (br_if $ask) …)
   * (br $on)) ask (br $again)))`. An engine keeps the values of a loop in registers if no call is in it.
   */
  const outside: ({ readonly site: StopSite; readonly cost: number } | null)[] = []
  const askOutside = (): void => {
    const { site: at, cost } = outside.pop()!
    w.op(0x0c).u32(2).end()
    open--
    askToStop(at)
    // The loop charges again and compares again, which this time lets it pass. Later the fuel is less, and the comparison that with the mark
    w.get(fuel).i64(1).op(0x7d).tee(mark).global(names.slice).get(mark).global(names.slice).op(0x53, 0x1b).set(mark)
    w.get(fuel).i64(cost).op(0x7c).set(fuel).op(0x0c).u32(0).end().op(0x00).end()
    open -= 2
  }
  /** On the way to the frame: a NaN in it is canonical. */
  const clean = ({ unclean }: StopSite): void => { for (const [l, kind] of unclean) { w.get(local(l)); emitCanonicalize(kind); w.set(local(l)) } }
  const askToStop = (at: StopSite, blocks = 0): void => { w.get(fuel).call(names.stop).tee(fuel).i64(0).op(0x53, 0x04, 0x40); clean(at); w.i32(at.number).op(0x0c).u32(open - save + 1 + blocks).end() }

  // ---- loops paid for at once
  /**
   * The loop at `at`, when the number of its rounds is known on entry and nothing in it leaves the program: a page may be missing, and
   * in the exact form each trap finds the fuel as it is.
   */
  const paidAtOnce = (at: number): CountedLoop | null => {
    const { params } = regions.get(at)!
    if (resumed || exactTrap || params.length > 0 || body[start[at]! + 1] !== 0x40 || charge[at] === 0) return null
    const found = countedLoop(walk, body, at)
    if (found === null || charge[found.end - 1] !== 0) return null
    if (walk.pages !== null) for (let i = at + 1; i < found.end; i++) {
      if ((ops[i]! >= 0x28 && ops[i]! <= 0x3e || ops[i] === 0xfd && isSimdMemoryOp(subs[i]!)) && walk.pages.how[i] !== PAGE_KNOWN) return null
    }
    const { to, step, down, until, inclusive, signed } = found
    if (until === 'past' && to.local < 0) {
      const limit = (signed ? to.add : to.add >>> 0) + (inclusive ? down ? -1 : 1 : 0)
      if (down ? limit < (signed ? -(2 ** 31) : 0) + step - 1 : limit > (signed ? 2 ** 31 : 2 ** 32) - step) return null
    }
    return found
  }
  const rounds = lazy(I64), limit = lazy(I64), after = lazy(I64)
  /**
   * `if` the loop comes to its end by its count and the fuel for all of that leaves it above the mark: pays, and begins the loop as the
   * source has it. A round that does not come round again is one too.
   */
  const payAtOnce = ({ from, to, step, down, until, inclusive, signed }: CountedLoop, cost: number): void => {
    const wide = (n: number): number[] => [0x42, ...encodeS64(BigInt(n))]
    const value = ({ local: l, add }: Term): void => { if (l < 0) w.i32(add); else { w.get(local(l)); if (add !== 0) w.i32(add).op(0x6a) } }
    const extend = signed ? 0xac : 0xad
    if (until === 'equal') {
      if (down) { value(from); value(to) } else { value(to); value(from) }
      w.op(0x6b, 0xad).set(rounds())
      // Not a multiple: it would go round zero first
      w.get(rounds()).i64(step - 1).op(0x83, 0x50)
    } else {
      value(to)
      w.op(extend)
      if (inclusive) w.i64(down ? -1 : 1).op(0x7c)
      w.set(limit())
      if (down) { value(from); w.op(extend).get(limit()) } else { w.get(limit()); value(from); w.op(extend) }
      w.op(0x7d).i64(step - 1).op(0x7c).tee(rounds()).i64(0).op(0x59)
      // The last round's value is one too that 32 bits hold
      if (to.local >= 0) {
        w.get(limit())
        if (down) w.op(...wide((signed ? -(2 ** 31) : 0) + step - 1), 0x59)
        else w.op(...wide((signed ? 2 ** 31 : 2 ** 32) - step), 0x57)
        w.op(0x71)
      }
    }
    w.get(fuel).get(rounds())
    if (step > 1) w.i64(Math.log2(step)).op(0x88)
    w.i64(1).op(0x7c).i64(cost).op(0x7e, 0x7d).tee(after())
    if (mark >= 0) w.get(mark); else w.i64(-1)
    w.op(0x55, 0x71, 0x04, 0x40).get(after()).set(fuel).op(0x03, 0x40)
  }

  // ---- pages
  /** Checks the page of access `i`, whose operands are on the stack, and leaves them there. */
  const checkPage = (i: number): void => {
    const { how, local: place, offset } = walk.pages!, plus = offset[i]!
    const kind = how[i]! & ~PAGE_PROVED
    if (kind === PAGE_KNOWN) return
    const from = kind === PAGE_AT_LOCAL ? local(place[i]!) : kind === PAGE_IN_SLOT ? slot(place[i]!, I32) : scratchAddress()
    if (kind === PAGE_ON_TOP) w.tee(from)
    const address = (): void => { w.get(from); if (plus !== 0) w.i32(plus).op(0x6a) }
    address()
    if (kind !== how[i]) { const width = ops[i] === 0xfd ? simdOpInfo(subs[i]!)!.memBytes : ACCESS[ops[i]!]!; w.i32(width).call(names.stale); return }
    w.i32(12).op(0x76, 0x2d, 0x40).u32(names.absent).op(0, 0x04, 0x40)
    address()
    w.call(names.miss)
    // The host may want the program to stop at the next place, which a loop would not see before its end
    if (loops.includes(true)) readMark()
    w.end()
  }
  /** The same for `memory.copy`, `memory.fill` and `memory.init`, whose size is in a local and the other two on the stack. */
  const checkRange = (i: number, size: number): void => {
    const { how } = walk.pages!
    if (how[i] === PAGE_KNOWN) return
    const check = how[i] === PAGE_RANGE ? names.range : names.stale, second = scratchGrow()
    w.set(second).tee(scratchAddress()).get(size).call(check)
    if (subs[i] === 10) w.get(second).get(size).call(check)
    if (check === names.range && loops.includes(true)) readMark()
    w.get(scratchAddress()).get(second)
  }

  // ---- blocks
  /** The block that ends with the number of a site on its stack when the function stops there: the frame is written after it. */
  const SAVE = 2
  /** The innermost such block, by how many are open in it, and the one that each writer inside another covers. */
  let save = SAVE
  const covered: number[] = [], { writers, rest } = writersOf(walk)
  /** How many blocks are open in what is emitted, and that number inside each block of the source. */
  let open = 0
  const labels: number[] = []
  /** Of each block of the source that is open: whether it is a loop. */
  const loops: boolean[] = []
  /** The instructions these began with. */
  const constructs: number[] = []
  const branch = (label: number): number => open - labels[labels.length - 1 - label]!

  // ---- the resumed form's ways into the middle
  interface Entered { readonly region: WalkRegion; next: number }
  const entered: Entered[] = []
  /**
   * Branches to the one of `places[from..to)` that `entering` lies in, from inside `nested` blocks of its own. A search, not a
   * table: tables have an entry for each site in every block around it, and LLVM has a function of 318 KB with 6,598 sites
   * under thousands of blocks, whose tables came to 16 MB. An engine takes no function over 7.6 MB.
   */
  const goToPlace = (places: WalkRegion['places'], from: number, to: number, nested: number): void => {
    if (to - from === 1) { w.op(0x0c).u32(nested + from + 1); return }
    const middle = (from + to) >>> 1
    w.get(entering()).i32(places[middle]!.first).op(0x4d, 0x04, 0x40)
    goToPlace(places, from, middle, nested + 1)
    w.op(0x05)
    goToPlace(places, middle, to, nested + 1)
    w.end()
  }
  const enterRegion = (region: WalkRegion): void => {
    const state: Entered = { region, next: 0 }
    entered.push(state)
    const { places, params, base } = region
    if (!resumed || places.length === 0) return
    for (let i = params.length - 1; i >= 0; i--) w.set(slot(base + i, params[i]!))
    for (let i = 0; i <= places.length; i++) w.op(0x02, 0x40)
    open += places.length + 1
    // The ordinary way first: a loop comes by here each time round
    w.get(entering()).op(0x45, 0x0d).u32(0)
    goToPlace(places, 0, places.length, 0)
    w.end()
    open--
    params.forEach((t, i) => { w.get(slot(base + i, t)) })
  }
  /** The next place of the innermost region begins: what the function lacks there is in slots, and `under` is on the stack. */
  const arrive = (under: number): void => {
    for (let i = 0; i < under; i++) w.op(0x1a)
    w.end()
    open--
    entered.at(-1)!.next++
  }
  const leaveRegion = (): void => {
    const { region, next } = entered.pop()!
    if (resumed && next !== region.places.length) throw new Error('PAUSING_PLACE_NOT_REACHED')
  }
  /** At a site, once `results` are in their slots: a resumed function goes on here, with the fuel in its local as on the other way. */
  const arriveAt = (s: StopSite): void => {
    const { region } = entered.at(-1)!
    arrive(s.operands.length - region.base)
    w.i32(0).set(entering())
    for (let h = region.base; h < s.operands.length; h++) w.get(slot(h, s.operands[h]!))
  }

  /** Puts the results of instruction `i` that have to be kept into their slots, and leaves them on the stack. */
  const keepResults = (i: number): void => {
    const flags = kept.get(i)
    if (flags === undefined) return
    const types = walk.results.get(i)!, base = walk.base[i]!
    if (flags.length === 1) { w.tee(slot(base, types[0]!)); return }
    const lowest = flags.indexOf(true)
    for (let j = flags.length - 1; j > lowest; j--) w.set(slot(base + j, types[j]!))
    w.tee(slot(base + lowest, types[lowest]!))
    for (let j = lowest + 1; j < flags.length; j++) w.get(slot(base + j, types[j]!))
  }

  // ---- what a function begins with
  /** For each group of sites: `emit`, reached by the number of the site. `emit` leaves `blocks` blocks around it. */
  const bySite = <T>(list: readonly { readonly sites: readonly StopSite[]; readonly value: T }[], emit: (value: T, blocks: number) => void): void => {
    const most = walk.sites.at(-1)!.number
    const target = new Map<number, number>()
    list.forEach(({ sites }, i) => { for (const s of sites) target.set(s.number, i) })
    // The outermost is for a number that no site has
    for (let i = 0; i <= list.length; i++) w.op(0x02, 0x40)
    w.get(site()).op(0x0e).u32(most + 1)
    for (let n = 0; n <= most; n++) w.u32(target.get(n) ?? list.length)
    w.u32(list.length).end()
    list.forEach(({ value }, i) => { emit(value, list.length - i); if (i < list.length - 1) w.end() })
    w.end()
  }
  const memarg = (offset: number): void => { w.u32(0x40).u32(names.frames).u32(offset) }
  const placeOf = (v: FrameValue): number => v.local >= 0 ? local(v.local) : slot(v.height, v.type)
  /** Writes the frame for a stop at one of `sites`: at its place in it each value that one of them needs. */
  const saveFrame = (sites: readonly StopSite[]): void => {
    const { values, size } = plan.layout, live = new Set(sites.flatMap(s => s.live)), operands = new Set(sites.flatMap(s => s.operands.map((t, h) => h * 256 + t)))
    w.set(site()).global(names.framesEnd).set(frame())
    for (const v of values) {
      if (v.local >= 0 ? !live.has(v.local) : !operands.has(v.height * 256 + v.type)) continue
      w.get(frame()).get(placeOf(v))
      emitStore(w, v.type, () => memarg(v.at))
    }
    w.get(frame()).get(site()).op(0x36); memarg(size - 8)
    w.get(frame()).i32(plan.number)
    if (names.base >= 0) w.global(names.base).op(0x6a)
    w.op(0x36); memarg(size - 4)
    w.get(frame()).i32(size).op(0x6a).setGlobal(names.framesEnd).op(0x08).u32(names.tag)
  }
  const loadFrame = (): void => {
    const { values, size } = plan.layout
    // The caller has read whose frame this is. Below the first there is none
    w.global(names.framesEnd).i32(size).op(0x6b).tee(frame()).i32(PAUSE_FRAMES_BASE).op(0x48, 0x04, 0x40, 0x00, 0x0b)
    for (const v of values) { w.get(frame()); emitLoad(w, v.type, () => memarg(v.at)); w.set(placeOf(v)) }
    w.get(frame()).op(0x28); memarg(size - 8); w.set(site())
    // What it waits for: the call at its site goes on first
    const waits = new Map<string, StopSite[]>()
    for (const s of walk.sites) {
      const kind = kindOf(source, walk, s), key = kind === 'call' ? `${s.operands.length}|${s.results.join()}` : kind
      const g = waits.get(key)
      if (g === undefined) waits.set(key, [s]); else g.push(s)
    }
    w.op(0x02, 0x40)
    bySite([...waits].map(([key, sites]) => ({ sites, value: { key, s: sites[0]! } })), ({ key, s }, blocks) => {
      /** Goes on with the frame inside this one. Stopped again there, the frame of this one is written again. */
      const goOnInside = (results: readonly NumericType[], more: number): void => {
        const type = names.types.of([I32], results)
        w.get(depth).op(0x06, ...encodeS64(BigInt(type))).get(frame()).i32(4).op(0x6b, 0x28); memarg(0)
        w.op(0x11).u32(type).u32(names.resumeTable).op(0x07).u32(names.tag).get(site()).op(0x0c).u32(blocks + 2 + more + open - SAVE).end()
      }
      const isInnermost = (): void => { w.get(frame()).i32(PAUSE_FRAMES_BASE).op(0x46) }
      if (key === 'between' && (source.interrupt >= 0 || source.linking === 'side')) {
        // Signals to raise may lie on top
        w.get(frame()).setGlobal(names.framesEnd)
        isInnermost()
        w.op(0x45, 0x04, 0x40)
        goOnInside([I32], 1)
        w.op(0x1a, 0x0b)
      } else {
        // The innermost frame is one at a stop and no other is. Until this is known the frame is not taken
        isInnermost()
        if (key === 'between' || key === 'wait') w.op(0x45)
        w.op(0x04, 0x40, 0x00, 0x0b).get(frame()).setGlobal(names.framesEnd)
        if (key !== 'between' && key !== 'wait') {
          goOnInside(s.results, 0)
          for (let i = s.results.length - 1; i >= 0; i--) w.set(slot(s.operands.length + i, s.results[i]!))
        }
      }
      w.op(0x0c).u32(blocks)
    })
    w.op(0x00).end()
    w.get(site()).i32(1).op(0x6a).set(entering())
    reload()
  }

  /** Ends a program that nests too deep, which the host tells by the depth it leaves. */
  const tooDeep = (): void => { if (!resumed) w.get(fuel).setGlobal(names.fuel); w.get(depth); if (plan.weight > WASM_MAX_CALL_DEPTH) w.i32(WASM_MAX_CALL_DEPTH); else w.global(names.deepest); w.op(0x4b, 0x04, 0x40).global(names.deepest).i32(1).op(0x6a).setGlobal(names.depth).op(0x00, 0x0b) }
  w.get(depth).i32(plan.weight).op(0x6a).set(depth)
  // One comparison covers both where the function looks at the limit. Frames are never deeper (`unpackFrames`)
  if (!resumed && (!slices.entry || plan.weight > WASM_MAX_CALL_DEPTH)) tooDeep()
  if (type.results.length > 1) w.op(0x02).type(names.types.of([], type.results), true); else w.op(0x02).bytes(names.types.block(type.results))
  open = 1
  labels.push(open)
  if (pausable) { w.op(0x02, I32); open = SAVE }
  if (resumed) loadFrame()
  enterRegion(regions.get(-1)!)
  if (!resumed) {
    const begin = (): void => {
      spend(walk.entryCharge)
      if (slices.entry) stopHere(siteAt.get(-1)!)
      readMark()
    }
    if (slices.entry) {
      w.get(depth).global(names.limit).op(0x4b, 0x04, 0x40)
      open++
      tooDeep()
      // It begins like any other, so that a program is asked at the same places however much of the stack it has. Then the
      // call goes on once there is room
      begin()
      settle()
      w.i32(0).op(0x0c).u32(open - SAVE).end()
      open--
    }
    begin()
  } else if (slices.entry) arriveAt(siteAt.get(-1)!)

  /** The loop that is paid for at once: its code as the source has it comes first, then the ordinary one. */
  let paid = null as { readonly at: number; readonly end: number; done: boolean } | null
  for (let i = 0; i < walk.count - 1; i++) {
    if (dead[i] !== 0) continue
    const op = ops[i]!, from = start[i]!, to = start[i + 1]!
    if (op === 0x03 && paid === null) {
      const found = paidAtOnce(i)
      if (found !== null) {
        paid = { at: i, end: found.end, done: false }
        payAtOnce(found, charge[i]!)
        open += 2
        labels.push(open)
        continue
      }
    }
    if (paid?.end === i && !paid.done) {
      w.end().op(0x05)
      open--
      labels.pop()
      paid.done = true
      i = paid.at - 1
      continue
    }
    if (op === 0x02 || op === 0x03 || op === 0x04) {
      const region = regions.get(i)!, outer = entered.at(-1)!, place = outer.region.places[outer.next]
      if (resumed && place?.at === i && place.site === null) {
        // Something in it stops, so it is entered from the middle too: with an empty stack
        const { base, params } = region
        const operands = walk.sites.find(s => s.number === place.first)!.operands
        // Not a slot: what lies in the arm at this height is in it when the function resumes there
        if (op === 0x04) w.set(condition())
        for (let j = params.length - 1; j >= 0; j--) w.set(slot(base + j, params[j]!))
        arrive(base - outer.region.base)
        if (op === 0x04) {
          const other = elseOf.get(i), first = other === undefined ? undefined : regions.get(other)!.places[0]?.first
          w.get(entering()).op(0x04, 0x40)
          if (first === undefined) w.i32(1); else w.get(entering()).i32(first).op(0x4d)
          w.set(condition()).end()
        }
        for (let h = outer.region.base; h < base; h++) w.get(slot(h, operands[h]!))
        params.forEach((t, j) => { w.get(slot(base + j, t)) })
        if (op === 0x04) w.get(condition())
      }
      if (writers.has(i)) {
        w.op(0x02).bytes(body, from + 1, to).op(0x02, I32)
        open += 2
        covered.push(save)
        save = open
      }
      const asks = op === 0x03 ? siteAt.get(i) : undefined
      if (op === 0x03) outside.push(asks !== undefined && region.params.length === 0 ? { site: asks, cost: charge[i]! } : null)
      loops.push(op === 0x03)
      constructs.push(i)
      if (op === 0x03 && outside.at(-1) !== null) { w.op(0x02).bytes(body, from + 1, to).op(0x03, 0x40, 0x02, 0x40); open += 3 }
      w.bytes(body, from, to)
      open++
      labels.push(open)
      enterRegion(region)
      if (op === 0x03) {
        keepResults(i)
        spend(charge[i]!)
        const s = siteAt.get(i)
        if (s !== undefined) {
          if (outside.at(-1) === null) { stopHere(s); readMark() }
          else w.get(fuel).get(mark).op(0x57, 0x0d).u32(open - labels.at(-1)! + 1)
          if (resumed) arriveAt(s)
        } else if (charge[i]! > 0) outOfFuel()
      } else if (op === 0x04) spend(charge[i]!)
      continue
    }
    if (op === 0x05 || op === 0x0b) {
      leaveRegion()
      w.op(op)
      if (op === 0x05) enterRegion(regions.get(i)!)
      else {
        const begun = constructs.pop()!
        open--
        labels.pop()
        if (loops.pop() === true) { if (outside.at(-1) === null) outside.pop(); else askOutside() }
        const written = writers.get(begun)
        if (written !== undefined) {
          w.op(0x0c).u32(1).end()
          saveFrame(written)
          w.end()
          open -= 2
          save = covered.pop()!
        }
        if (paid?.end === i) { w.end(); open--; paid = null; ahead = true }
      }
      keepResults(i)
      spend(charge[i]!)
      continue
    }
    if (op === 0x0c || op === 0x0d) { w.op(op).u32(branch(immediate[i]!)); if (op === 0x0d) spend(charge[i]!); continue }
    if (op === 0x0e) {
      const r = new WasmReader(body)
      r.pos = from + 1
      const n = r.u32()
      w.op(op).u32(n)
      for (let j = 0; j <= n; j++) w.u32(branch(r.u32()))
      continue
    }
    if (op === 0x0f) { if (resumed) settle(); else w.get(fuel); w.op(op); continue }
    if (op >= 0x20 && op <= 0x22) {
      w.op(op).u32(local(immediate[i]!))
      if (cleanLocalGet[i] !== 0) emitCanonicalize(cleanLocalGet[i]!)
    } else if (op === 0x23 || op === 0x24) {
      // The host sets these, at each start of the process alike
      if (op === 0x24 && source.importedGlobals[immediate[i]!]?.module.startsWith('GOT.') === true) reject('address_written')
      const constant = op === 0x23 ? constantOf(source, immediate[i]!) : null
      if (constant !== null) w.bytes(constant); else w.op(op).u32(names.global(immediate[i]!))
    } else if (op === 0x10 || op === 0x11) {
      const index = op === 0x10 ? plan.called(immediate[i]!) : immediate[i]!
      const s = siteAt.get(i)
      if (op === 0x10 && index === source.stop) {
        settle()
        askToStop(s!)
        readMark()
        if (resumed) arriveAt(s!)
        continue
      }
      /** A call that may stop has a handler of its own, which costs nothing until then: a local with the number would cost a register. */
      const calling = (type: FunctionType, call: () => void): void => {
        if (s === undefined) { call(); return }
        w.op(0x06).type(names.deep(type), true)
        call()
        w.op(0x07).u32(names.tag)
        clean(s)
        w.i32(s.number).op(0x0c).u32(open - save + 1).end()
      }
      if (op === 0x10 && (index < imported && !source.imports[index]!.guest || index === source.signal)) {
        settle()
        outOfFuel()
        w.get(depth).setGlobal(names.depth).call(index === source.signal ? names.signal : names.fn(index))
        reload()
        keepResults(i)
        continue
      }
      if (op === 0x10) {
        w.get(depth).get(fuel)
        calling(source.types[source.functions[index]!]!, () => { w.call(names.fn(index)) })
      } else {
        const type = source.types[index]!
        // It may trap before anything of the callee runs
        if (exactTrap) settle()
        w.set(scratchI32()).get(depth).get(fuel)
        calling(type, () => { w.get(scratchI32()).op(0x11).type(names.deep(type), false).u32(0) })
      }
      w.set(fuel)
      ahead = true
      readMark()
      if (resumed && s !== undefined) {
        const base = s.operands.length
        for (let j = s.results.length - 1; j >= 0; j--) w.set(slot(base + j, s.results[j]!))
        arriveAt(s)
        s.results.forEach((t, j) => { w.get(slot(base + j, t)) })
        continue
      }
    } else if (op === 0x40) {
      settle()
      outOfFuel()
      const delta = scratchI32(), result = scratchGrow()
      w.tee(delta).op(0x40, 0x00).tee(result).i32(-1).op(0x46, 0x04, 0x40)
      w.op(0x3f, 0x00, 0xad).get(delta).op(0xad, 0x7c).i64(names.maxPages).op(0x58, 0x04, 0x40).i32(1).setGlobal(names.grow).op(0x00, 0x0b, 0x0b).get(result)
    } else if (op === 0xfc && (subs[i] === 8 || subs[i] === 10 || subs[i] === 11)) {
      // The segments are in the program's own module: no function that goes on in another may ask for them
      if (subs[i] === 8 && pausable) reject('passive_segment_state')
      const size = scratchI32()
      w.set(size).get(fuel).get(size).op(0xad).i64(6).op(0x88, 0x7d).set(fuel)
      ahead = true
      settle()
      outOfFuel()
      if (walk.pages !== null) checkRange(i, size)
      w.get(size).bytes(body, from, to)
    } else {
      if (exactTrap ? canTrap(op, subs[i]!) : op === 0x00) settle()
      if (walk.pages !== null && ((op >= 0x28 && op <= 0x3e) || (op === 0xfd && isSimdMemoryOp(subs[i]!)))) checkPage(i)
      w.bytes(body, from, to)
      if (canonical[i] !== 0) emitCanonicalize(canonical[i]!)
    }
    keepResults(i)
  }
  leaveRegion()
  // A form that goes on with a frame inside its own may be stopped there again, with any of its sites
  if (pausable) { w.op(0x0c).u32(1).end(); saveFrame(resumed ? walk.sites : rest) }
  w.end()
  if (resumed) w.get(fuel).setGlobal(names.fuel); else w.get(fuel)
  w.end()

  const locals = [...walk.locals.slice(resumed ? 0 : walk.params), ...added]
  if (locals.length > WASM_ENGINE_LIMITS.locals - (resumed ? 1 : type.params.length + 2)) reject('wasm_limit_locals')
  const runs: [number, NumericType][] = []
  for (const t of locals) { const last = runs.at(-1); if (last?.[1] === t) last[0]++; else runs.push([1, t]) }
  const code = new ByteWriter(w.length + 64).u32(runs.length)
  for (const [n, t] of runs) code.u32(n).op(t)
  const before = code.length, most = before + w.length + 2 * w.marks.length
  if (most > WASM_ENGINE_LIMITS.function_size) reject('wasm_limit_function_size')
  for (let i = 0; i < w.marks.length; i += 2) code.marks.push(w.marks[i]! + 2 * before, w.marks[i + 1]!)
  return { type: resumed ? names.types.of([I32], type.results) : names.deep(type), locals: locals.length, code: code.bytes(w.view()), most }
}

/** `(start, size)`: every page of the range is there, or asked for. A range past the end of the address space ends there: its operation traps. */
function rangeCheck(names: Names): ByteWriter {
  const start = 0, size = 1, last = 2, at = 3
  const w = new ByteWriter().u32(1).u32(2).op(I32)
  w.get(size).op(0x45, 0x04, 0x40, 0x0f, 0x0b)
  // last = min(start + size - 1, 2^32 - 1) >> 12
  w.get(start).get(size).i32(1).op(0x6b, 0x6a).tee(last).get(start).op(0x49, 0x04, 0x40).i32(-1).set(last).end()
  w.get(last).i32(12).op(0x76).set(last).get(start).i32(12).op(0x76).set(at)
  w.op(0x03, 0x40).get(at).op(0x2d, 0x40).u32(names.absent).op(0, 0x04, 0x40)
  w.get(at).i32(12).op(0x74).call(names.miss).end()
  w.get(at).get(last).op(0x49, 0x04, 0x40).get(at).i32(1).op(0x6a).set(at).op(0x0c).u32(1).end().end()
  return w.end()
}

/**
 * Whether the form that begins at a frame is sure to be within what an engine takes, from the ordinary form. If not, it has
 * to be made when the program is admitted: a program that can be stopped but not resumed would have no outcome.
 */
function resumesWithin({ walk, layout }: FunctionPlan, ordinary: { readonly locals: number; readonly most: number }): boolean {
  let bytes = 2 * ordinary.most + 16 * layout.values.length + 512, locals = ordinary.locals + walk.params + 16
  for (const s of walk.sites) { bytes += 96 + 16 * s.results.length; locals += s.results.length }
  const under = new Map(walk.sites.map(s => [s.number, s.operands.length]))
  // A place takes what lies under it off the stack and puts it there again
  for (const { places, params } of walk.regions.values()) {
    if (places.length === 0) continue
    locals += params.length
    bytes += 16 * params.length
    for (const { first } of places) bytes += 64 + 8 * under.get(first)!
  }
  // A block takes three bytes at least
  return bytes <= WASM_ENGINE_LIMITS.function_size && locals <= WASM_ENGINE_LIMITS.locals && locals * bytes / 3 <= WASM_COMPILE_BUDGET
}

/** The units of depth that each of the source's functions takes with all it calls, or 0 when it may stop: when it loops, calls through the table, recurses, is long, or calls one that may. */
function findHeights(source: Extended): number[] {
  const imported = source.imports.length, summaries = source.bodies.slice(0, source.defined).map(summarizeBody)
  const heights = new Array<number>(source.defined).fill(0), heightOf = (fn: number): number => fn < imported ? 0 : heights[fn - imported]!
  const lengths = new Float64Array(source.defined).fill(-1)
  const lengthOf = (fn: number): number => {
    if (fn < imported) return source.waits.has(fn) || source.imports[fn]!.guest ? Infinity : 0
    const known = lengths[fn - imported]!
    if (known >= 0) return known
    const { loops, indirect, calls, instructions } = summaries[fn - imported]!
    lengths[fn - imported] = Infinity
    if (loops || indirect) return Infinity
    let length = instructions, height = 0
    for (const callee of calls) { length += lengthOf(callee); height = Math.max(height, heightOf(callee)) }
    height += weightOf(source, fn, summaries[fn - imported]!)
    if (length > SHORT || height > LEAF_DEPTH) return Infinity
    heights[fn - imported] = height
    return lengths[fn - imported] = length
  }
  for (let i = 0; i < source.defined; i++) lengthOf(imported + i)
  return heights
}

const weightOf = (source: Extended, fn: number, { locals }: BodySummary): number => {
  let paramWeight = 0
  for (const p of source.types[source.functions[fn]!]!.params) paramWeight += p === V128 ? 4 : 1
  return 1 + Math.floor((paramWeight + locals + 3) / WASM_LOCALS_PER_DEPTH_UNIT)
}

/** The section `openPausing` reads, and the version of what the numbers in frames mean: which functions may stop, and where. */
const SECTION = 'chronolog.pausing/v1', LINKING = [undefined, 'main', 'side'] as const
/** What only a look at the whole program tells. */
interface Whole {
  readonly linking: PausingOptions['linking'] | undefined
  readonly forks: boolean
  readonly heights: readonly number[]
  /** The most pages of the program's memory. */
  readonly pages: number
  readonly maxDepth: number
  /** Pages of the memory for frames: enough for those of a full stack. */
  readonly framePages: number
}

function writeWhole(bytes: Uint8Array, { linking, forks, heights, pages, maxDepth, framePages }: Whole): Uint8Array<ArrayBuffer> {
  const content = new ByteWriter().name(SECTION).u32(LINKING.indexOf(linking)).u32(forks ? 1 : 0).u32(pages).u32(maxDepth).u32(framePages).u32(heights.length)
  for (const h of heights) content.u32(h)
  const out = new ByteWriter(bytes.length + content.length + 16).bytes(bytes)
  section(out, 0, content)
  return out.view().slice()
}

function readWhole(bytes: Uint8Array): Whole {
  const top = new WasmReader(bytes)
  let last: WasmReader | null = null
  for (top.pos = 8; !top.done;) {
    const id = top.byte(), size = top.u32()
    if (id === 0) {
      const s = new WasmReader(bytes.subarray(top.pos, top.pos + size))
      if (s.name() === SECTION) last = s
    }
    top.skip(size)
  }
  // The source may have brought one of its own. Ours is the last
  if (last === null) return reject('not_prepared')
  const s = last, [linking, forks, pages, maxDepth, framePages] = [s.u32(), s.u32(), s.u32(), s.u32(), s.u32()] as const
  if (linking >= LINKING.length || forks > 1) reject('not_prepared')
  return { linking: LINKING[linking], forks: forks === 1, pages, maxDepth, framePages, heights: Array.from({ length: s.u32() }, () => s.u32()) }
}

export function compilePausing(bytes: Uint8Array, options: PausingOptions): PausingProgram {
  return beginPausing(bytes, options).finish()
}

/** The same program, most of it emitted by `elsewhere` when it is a large one. */
export async function compilePausingElsewhere(bytes: Uint8Array, options: PausingOptions, elsewhere: EmitElsewhere): Promise<PausingProgram> {
  const begun = beginPausing(bytes, options), works = begun.works()
  // What is refused there is refused here in the order of the functions, or not at all
  const parts = works === null ? null : await elsewhere(works)
  return begun.finish(parts ?? undefined)
}

function beginPausing(bytes: Uint8Array, options: PausingOptions): { readonly works: () => PausingWork[] | null; readonly finish: (parts?: readonly PausingPart[]) => PausingProgram } {
  validateWasmModule(bytes, options)
  const pages = Math.floor(options.memoryMaxBytes / 65_536)
  const forks = options.forks === true, source = extend(readSource(bytes, pages, options.linking, forks)), heights = findHeights(source), deepest = options.maxDepth ?? WASM_MAX_CALL_DEPTH
  if (!Number.isSafeInteger(deepest) || deepest < WASM_MAX_CALL_DEPTH || deepest >= 2 ** 30) reject('max_depth')
  /** Known once every function is made. */
  let whole: Whole = { linking: options.linking, forks, heights, pages, maxDepth: deepest, framePages: 0 }
  const measured = (framePages: number, widest: number): Whole => {
    const maxDepth = options.stackBytes === undefined ? deepest : Math.min(2 ** 20, Math.max(WASM_MAX_CALL_DEPTH, Math.floor(options.stackBytes / Math.max(8, widest))))
    return whole = { ...whole, maxDepth, framePages }
  }
  const exactTrap = options.exactTrap === true, defined = source.bodies.slice(0, source.defined)
  return {
    works: () => defined.reduce((n, { length }) => n + length, 0) < ELSEWHERE_BYTES ? null : worksOf(bytes, defined, whole, options.pages, exactTrap),
    finish: parts => {
      const made = finish(pausingCode(source, { heights, measured }, options.pages, bytes.length, exactTrap).emit(parts))
      const { emitBodies: _emitBodies, ...code } = pausingCode(source, whole, options.pages, bytes.length, exactTrap)
      return { ...code, ...framesIn([{ base: 0, code }]), bytes: made, pages: options.pages, source: writeWhole(bytes, whole) }
    },
  }
}

/** The host's half of a program from the `source` that `compilePausing` gave, without compiling it again. */
export function openPausing(source: Uint8Array, pages?: PausingOptions['pages'], exactTrap = false, importMemory = false): PausingCode & PausingFrames {
  const whole = readWhole(source), read = extend(readSource(source, whole.pages, whole.linking, whole.forks))
  if (whole.heights.length !== read.defined) reject('not_prepared')
  const { emitBodies: _emitBodies, ...code } = pausingCode(read, whole, pages, source.length, exactTrap, importMemory)
  return { ...code, ...framesIn([{ base: 0, code }]) }
}

/** What a program has to know of some of its functions. */
interface EmittedBodies { readonly widest: number; readonly widestOwn: number; readonly heaviest: number }

/** Some of a program's functions, for another thread to emit (`emitPausingPart`). */
export interface PausingWork {
  /** The same for the works of one program. */
  readonly key: number
  /** The program without the code of its functions and its data. */
  readonly outline: Uint8Array
  readonly options: Pick<Whole, 'linking' | 'forks' | 'pages'> & { readonly checks: PausingOptions['pages'] | undefined; readonly exactTrap: boolean }
  readonly heights: Int32Array
  /** The number of the first. */
  readonly from: number
  readonly lengths: Uint32Array
  readonly bodies: Uint8Array
}
/** What that gives. `types`: those that the source does not have, by the numbers after its own. */
export interface PausingPart extends EmittedBodies {
  readonly types: readonly FunctionType[]
  readonly functionTypes: Uint32Array
  readonly lengths: Uint32Array
  readonly code: Uint8Array
  /** `ByteWriter.marks`, by places in `code`. */
  readonly marks: Float64Array
}
/** Emits the works elsewhere, in their order; null for what cannot be emitted there. */
export type EmitElsewhere = (works: readonly PausingWork[]) => Promise<readonly PausingPart[] | null>

/** Of less code than this none is emitted elsewhere, and so much is in a part. */
export const ELSEWHERE_BYTES = 1 << 20
const PART_BYTES = 1 << 20
let lastKey = 0

function worksOf(bytes: Uint8Array, bodies: readonly Uint8Array[], { linking, forks, heights, pages }: Whole, checks: PausingOptions['pages'] | undefined, exactTrap: boolean): PausingWork[] {
  const outline = new ByteWriter().bytes(bytes, 0, 8), top = new WasmReader(bytes)
  for (top.pos = 8; !top.done;) {
    const id = top.byte(), size = top.u32()
    if (id === 10) { const empty = new ByteWriter().u32(bodies.length); for (let i = 0; i < bodies.length; i++) empty.op(2, 0, 0x0b); section(outline, 10, empty) }
    else if (id !== 0 && id !== 11 && id !== 12) section(outline, id, new ByteWriter().bytes(bytes, top.pos, top.pos + size))
    top.skip(size)
  }
  const all = { key: ++lastKey, outline: outline.view().slice(), options: { linking, forks, pages, checks, exactTrap }, heights: Int32Array.from(heights) }, works: PausingWork[] = []
  for (let from = 0; from < bodies.length;) {
    let to = from, size = 0
    while (to < bodies.length && size < PART_BYTES) size += bodies[to++]!.length
    const code = new ByteWriter(size), lengths = new Uint32Array(to - from)
    for (let i = from; i < to; i++) { code.bytes(bodies[i]!); lengths[i - from] = bodies[i]!.length }
    works.push({ ...all, from, lengths, bodies: code.view() })
    from = to
  }
  return works
}

let known: { readonly outline: Uint8Array; readonly key: number; readonly source: Extended; readonly code: ReturnType<typeof pausingCode> } | null = null
/** Emits the functions of `work`. Throws `WasmModuleRejectedError` where a function is refused, or may be with the numbers that its types get in the program. */
export function emitPausingPart({ key, outline, options, heights, from, lengths, bodies }: PausingWork): PausingPart {
  if (known?.key !== key || known.outline.length !== outline.length) {
    const source = extend(readSource(outline, options.pages, options.linking, options.forks))
    known = { outline, key, source, code: pausingCode(source, { heights: Array.from(heights), measured: () => reject('not_prepared') }, options.checks, 0, options.exactTrap) }
  }
  const { source, code } = known, own = source.bodies as Uint8Array[], types = new Types(source.types), first = source.types.length
  let at = 0
  lengths.forEach((n, i) => { own[from + i] = bodies.subarray(at, at += n) })
  types.of([], [])
  const functionTypes = new Uint32Array(lengths.length), sizes = new Uint32Array(lengths.length), out = new ByteWriter(bodies.length * 3), marks: number[] = []
  let n = 0
  const emitted = finish(code.emitBodies(types, from, from + lengths.length, (type, body) => {
    for (let i = 0; i < body.marks.length; i += 2) marks.push(body.marks[i]! + 2 * out.length, body.marks[i + 1]!)
    functionTypes[n] = type
    sizes[n++] = body.length
    out.bytes(body.view())
  }, first))
  for (let i = 0; i < lengths.length; i++) own[from + i] = NO_BODY
  return { ...emitted, types: types.list.slice(first), functionTypes, lengths: sizes, code: out.view().slice(), marks: Float64Array.from(marks) }
}
const NO_BODY = new Uint8Array(0)

/** Puts the functions of a part after those before it, with the numbers that their types have in the program: as if they had been emitted here. */
function joinPart(part: PausingPart, first: number, types: Types, functionTypes: number[], code: Uint8Array[]): void {
  const numbers = part.types.map(({ params, results }) => types.of(params, results)), numberOf = (n: number): number => n < first ? n : numbers[n - first]!
  for (const type of part.functionTypes) functionTypes.push(numberOf(type))
  const { marks } = part, same = numbers.every((n, i) => n === first + i)
  let at = 0, next = 0
  for (const length of part.lengths) {
    const end = at + length
    if (same || next >= marks.length || marks[next]! >= 2 * end) { code.push(part.code.subarray(at, end)); at = end; continue }
    const w = new ByteWriter(length + 64)
    for (; next < marks.length && marks[next]! < 2 * end; next += 2) {
      const place = Math.floor(marks[next]! / 2)
      w.bytes(part.code, at, place).type(numberOf(marks[next + 1]!), marks[next]! % 2 === 1)
      for (at = place; part.code[at++]! > 0x7f;);
    }
    code.push(w.bytes(part.code, at, end).view())
    at = end
  }
}

function finish<T>(steps: Generator<void, T, void>): T {
  for (;;) { const step = steps.next(); if (step.done === true) return step.value }
}

/** The instruction that gives an integer global nothing changes, or null: the code has it in the global's place. */
function constantOf(source: Source, index: number): Uint8Array | null {
  const { type, mutable, init } = source.globals[index]!
  // One instruction, and not an extended constant expression: one number lies between its opcode and the `end`
  const alone = init.length > 2 && init.subarray(1, -1).findIndex(b => b < 0x80) === init.length - 3
  return !mutable && alone && (type === I32 && init[0] === 0x41 || type === I64 && init[0] === 0x42) ? init.subarray(0, -1) : null
}

function evalI32ConstExpr(expr: Uint8Array, source: Source): number {
  const r = new WasmReader(expr)
  const op = r.byte()
  if (op === 0x41) {
    let v = 0, shift = 0, b: number
    do { b = r.byte(); v |= (b & 0x7f) << shift; shift += 7 } while ((b & 0x80) !== 0)
    return shift < 32 && (b & 0x40) !== 0 ? v | (-1 << shift) : v
  }
  if (op === 0x23) {
    const idx = r.u32()
    return evalI32ConstExpr(source.globals[idx]!.init, source)
  }
  return reject('data_offset')
}

/** The data section for a module whose memory the host fills (`applyData`): the segments that `memory.init` asks for, and nothing in the place of the others. */
function passiveData({ data, passive }: Source): Uint8Array | null {
  if (data === null || !passive) return null
  const s = new WasmReader(data), count = s.u32(), out = new ByteWriter(data.length).u32(count)
  for (let i = 0; i < count; i++) {
    const flags = s.u32()
    if (flags === 2) s.u32()
    if (flags !== 1) for (let op = s.byte(); op !== 0x0b; op = s.byte()) skipImmediates(s, op, { native: false })
    const length = s.u32(), from = s.pos
    s.skip(length)
    if (flags === 1) out.u32(1).u32(length).bytes(data.subarray(from, s.pos)); else out.u32(1).u32(0)
  }
  return out.view()
}

function applySourceData(source: Source, memory: Uint8Array): void {
  if (source.data === null) return
  const s = new WasmReader(source.data)
  const count = s.u32()
  for (let i = 0; i < count; i++) {
    const flags = s.u32()
    if (flags === 1) { s.skip(s.u32()); continue }
    if (flags === 2) s.u32()
    const from = s.pos
    for (;;) {
      const op = s.byte()
      if (op === 0x0b) break
      skipImmediates(s, op, { native: false })
    }
    const offset = evalI32ConstExpr(source.data.subarray(from, s.pos), source) >>> 0
    const len = s.u32()
    const payload = source.data.subarray(s.pos, s.pos + len)
    s.skip(len)
    memory.set(payload, offset)
  }
}

function pausingCode(source: Extended, whole: Whole | { readonly heights: readonly number[]; readonly measured: (framePages: number, widest: number) => Whole }, pages: PausingOptions['pages'], size: number, exactTrap = false, importMemory = false): PausingCode & { readonly emitBodies: (types: Types, from: number, to: number, add: (type: number, code: ByteWriter) => void, added?: number) => Generator<void, EmittedBodies, void> } {
  const imported = source.imports.length, { heights } = whole, { linking } = source, side = linking === 'side'
  const isGuest = (fn: number): boolean => fn < imported && source.imports[fn]!.guest
  let { maxDepth, framePages } = 'measured' in whole ? { maxDepth: WASM_MAX_CALL_DEPTH, framePages: FRAME_PAGES } : whole
  const stops = (fn: number): boolean => fn < imported ? source.waits.has(fn) || isGuest(fn) : fn >= imported + source.defined || heights[fn - imported] === 0
  const heightOf = (fn: number): number => fn < imported ? 0 : heights[fn - imported]!
  const summaries = new Map<number, BodySummary>()
  const summaryOf = (number: number): BodySummary => {
    let summary = summaries.get(number)
    if (summary === undefined) summaries.set(number, summary = summarizeBody(source.bodies[number]!))
    return summary
  }
  const walkModule = { types: source.types, functions: source.functions, globals: source.globals.map(g => g.type) }
  /** `arrays`: from a caller that drops each plan before the next. */
  const planOf = (number: number, form: PageKnowledge = 'ordinary', arrays?: WalkArrays): FunctionPlan => {
    const type = source.types[source.functions[imported + number]!]!, body = source.bodies[number]!, checks = pages === undefined ? null : { form, prove: pages === 'proved' }
    if (number >= source.defined) {
      const slices = { loops: false, entry: false }
      const walk = walkBody(walkModule, type, body, callee => callee === source.stop || (callee !== null && callee >= imported && callee !== source.signal && stops(callee)), slices, checks, arrays)
      return { type, body, walk: { ...walk, entryCharge: 0, charge: new Uint32Array(walk.count) }, number, called: index => index, slices, layout: layoutOf(walk), weight: 0 }
    }
    const summary = summaryOf(number), { loops, indirect, calls } = summary, pauses = stops(imported + number)
    // A function that only waits does not run long
    const weight = weightOf(source, imported + number, summary), height = weight + calls.reduce((n, c) => stops(c) ? n : Math.max(n, heightOf(c)), 0)
    const slices = { loops: loops && pauses, entry: pauses && (indirect || height > LEAF_DEPTH || calls.some(c => (c >= imported || isGuest(c)) && stops(c)) || (!loops && !calls.some(c => source.waits.has(c)))) }
    const walk = walkBody(walkModule, type, body, callee => callee === null || stops(callee), slices, checks, arrays)
    return { type, body, walk, number, called: index => source.waits.get(index) ?? index, slices, layout: layoutOf(walk), weight }
  }
  /** The functions a planned one calls, but for what only our own do. */
  const callsOf = ({ number, called }: FunctionPlan): number[] => summaryOf(number).calls.map(called).filter(c => c < source.stop)
  const ownGlobals = source.globals.length, importedGlobals = source.importedGlobals.length
  // A library imports ours, so there they come before its own
  const globalAt = (index: number): number => side && index >= importedGlobals ? index + 8 : index
  const globals = [...source.globals.map(({ type, mutable }) => ({ type, mutable })),
    { type: I64, mutable: true }, { type: I32, mutable: true }, { type: I32, mutable: true }] as const
  const [fuel, depth, grow, slice, framesEnd, limit, deepest, base] = [0, 1, 2, 3, 4, 5, 6, 7].map(i => (side ? importedGlobals : ownGlobals) + i) as [number, number, number, number, number, number, number, number]
  /** By the index in `globals`. */
  const sharedGlobal = (index: number): number => index < ownGlobals ? globalAt(index) : fuel + index - ownGlobals
  const frames = 1, absent = 2
  /** Functions of ours that the program imports from the host. */
  const asked = ['poll', ...(pages === undefined ? [] : ['miss', 'stale']), ...(source.interrupt < 0 ? [] : ['signal'])], signalled = source.interrupt < 0 ? [] : [PAUSE_SIGNAL]
  const maxPages = source.memory.max, hasMap = pages !== undefined || linking === 'main'
  /** The type of an imported function in the module. */
  const importType = (types: Types, i: Import): number => i.guest ? deepOf(types)(source.types[i.type]!) : i.type
  const deepOf = (types: Types) => (type: FunctionType): number => types.of([...type.params, I32, I64], [...type.results, I64])

  const entries = new Map<string, FunctionType>()
  const exported = new Map<string, { readonly slot: number } | { readonly constant: number }>(), inExported: number[] = []
  if (linking === 'main') {
    const slots = new Map<number, number>()
    for (const { name, kind, index } of source.exports) {
      if (kind === 0) {
        let slot = slots.get(index)
        if (slot === undefined) slots.set(index, slot = inExported.push(index) - 1)
        exported.set(name, { slot })
      } else if (kind === 3 && source.globals[index]!.type === I32 && constantOf(source, index) !== null) exported.set(name, { constant: evalI32ConstExpr(source.globals[index]!.init, source) })
    }
  }
  /** Whether it is an export of the module itself. */
  const stays = ({ name, kind }: { readonly name: string; readonly kind: number }): boolean => linking !== 'main' || (kind === 0 ? CALLED_BY_HOST.has(name) : !exported.has(name))
  for (const e of source.exports) if (e.kind === 0 && stays(e) && !(linking === 'main' && source.interrupt >= 0 && e.name === RAISE)) entries.set(e.name, source.types[source.functions[e.index]!]!)

  /** Calls `callee` at the depth the host has counted, and leaves that as it was. A program out of fuel does not get to return. */
  const outer = (w: ByteWriter, params: number, call: (w: ByteWriter) => void): ByteWriter => {
    w.u32(1).u32(1).op(I32).global(depth).set(params)
    call(w)
    return w.get(params).setGlobal(depth).global(fuel).i64(0).op(0x53, 0x04, 0x40, 0x00, 0x0b, 0x0b)
  }

  // In the program's module: its imports, then what is asked of the host, then the source's functions, then what is added
  const shift = imported + asked.length, bodiesEnd = shift + source.bodies.length
  const fn = (index: number): number => index < imported ? index : index + asked.length
  const namesOf = (types: Types): Names => {
    return { types, fn, global: globalAt, deep: deepOf(types), stop: bodiesEnd, tag: 0, fuel, depth, grow, slice, framesEnd, maxPages, frames, resumeTable: 0, miss: imported + 1, stale: imported + 2, range: bodiesEnd + 1, absent, signal: imported + asked.indexOf('signal'), limit, deepest, base: side ? base : -1 }
  }
  /** Emits the source's functions `from` to `to`, and gives what the rest of the program has to know of them. `added`: numbers of types from this on are a part's own. */
  const emitBodies = function* (types: Types, from: number, to: number, add: (type: number, code: ByteWriter) => void, added = Infinity): Generator<void, EmittedBodies, void> {
    const names = namesOf(types), arrays = new WalkArrays(), writer = new ByteWriter()
    writer.added = added
    let widest = 0, widestOwn = 0, heaviest = 0
    for (let i = from; i < to; i++) {
      const plan = planOf(i, 'ordinary', arrays)
      const emitted = emitFunction(source, plan, names, false, exactTrap, writer)
      if (plan.walk.sites.length > 0 && !resumesWithin(plan, emitted)) resumeModule([i])
      add(emitted.type, emitted.code)
      if (plan.weight === 0) widestOwn = Math.max(widestOwn, plan.layout.size); else widest = Math.max(widest, plan.layout.size / plan.weight)
      if (plan.weight <= WASM_MAX_CALL_DEPTH) heaviest = Math.max(heaviest, plan.weight)
      yield
    }
    return { widest, widestOwn, heaviest }
  }
  /** `parts`: the program's functions from the first on, emitted already. */
  const emit = function* (parts: readonly PausingPart[] = []): Generator<void, Uint8Array<ArrayBuffer>, void> {
    const types = new Types(source.types), deep = deepOf(types), nothing = types.of([], []), names = namesOf(types)
    const functionTypes: number[] = [], code: Uint8Array[] = []
    const add = (type: number, body: ByteWriter): number => { functionTypes.push(type); code.push(body.view()); return shift + functionTypes.length - 1 }
    let widest = 0, widestOwn = 0, heaviest = 0
    const count = (bodies: EmittedBodies): void => {
      widest = Math.max(widest, bodies.widest)
      widestOwn = Math.max(widestOwn, bodies.widestOwn)
      heaviest = Math.max(heaviest, bodies.heaviest)
    }
    for (const part of parts) {
      joinPart(part, source.types.length, types, functionTypes, code)
      count(part)
      yield
    }
    count(yield* emitBodies(types, code.length, source.bodies.length, add))
    // Between the calls of a handler and what it interrupts lie two of our own
    const units = Math.max(WASM_MAX_CALL_DEPTH, heaviest + PAUSE_ROOM + LEAF_DEPTH) + 2
    const needed = Math.max(FRAME_PAGES, Math.ceil((widest + 2 * widestOwn) * units / 65_536) + 1)
    if (needed > MOST_FRAME_PAGES) reject('frame_size')
    if ('measured' in whole) ({ maxDepth, framePages } = whole.measured(needed, widest))
    else if (needed !== framePages) reject('not_prepared')
    // Past the slice's mark: the end of the fuel, or -1 for a stop if the host says so, or on with the fuel there is
    add(types.of([I64], [I64]), new ByteWriter().u32(0).get(0).setGlobal(fuel).get(0).i64(0).op(0x53, 0x04, 0x40, 0x00, 0x0b).call(imported).op(0x04, I64).i64(-1).op(0x05).global(fuel).end().end())
    if (pages !== undefined) add(types.of([I32, I32], []), rangeCheck(names))
    const wrappers = new Map<number, number>()
    const wrapped = (index: number): number => {
      let wrapper = wrappers.get(index)
      if (wrapper !== undefined) return wrapper
      const typeIndex = source.functions[index]!, { params } = source.types[typeIndex]!
      wrapper = index < imported && !isGuest(index) ? index : add(typeIndex, outer(new ByteWriter(), params.length, w => {
        for (let i = 0; i <= params.length; i++) w.get(i)
        w.global(fuel).call(fn(index)).setGlobal(fuel)
      }))
      wrappers.set(index, wrapper)
      return wrapper
    }
    const inTable = new Map<number, number>()
    /** An imported function in the table takes the depth and the fuel like any other, and tells the host. */
    const tabled = (index: number): number => {
      if (index >= imported || isGuest(index)) return fn(index)
      const waits = source.waits.get(index)
      if (waits !== undefined) return fn(waits)
      let wrapper = inTable.get(index)
      if (wrapper !== undefined) return wrapper
      const type = source.types[source.functions[index]!]!, w = new ByteWriter().u32(0)
      w.get(type.params.length + 1).setGlobal(fuel).get(type.params.length + 1).i64(0).op(0x53, 0x04, 0x40, 0x00, 0x0b).get(type.params.length).setGlobal(depth)
      type.params.forEach((_, i) => { w.get(i) })
      wrapper = add(deep(type), w.call(index).global(fuel).end())
      inTable.set(index, wrapper)
      return wrapper
    }
    const exportList = source.exports.filter(stays).map(e => (w: ByteWriter) => { w.name(e.name).op(e.kind).u32(e.kind === 0 ? wrapped(e.index) : e.kind === 3 ? globalAt(e.index) : e.index) })
    // Wrappers are functions: they have to be known before the sections are written
    if (side) for (const { name, kind, index } of source.exports) if (kind === 0) exportList.push(w => { w.name(pauseDeep(name)).op(0).u32(tabled(index)) })
    const exportBytes = exportList.map(item => { const w = new ByteWriter(); item(w); return w })
    const exportedFunctions = inExported.map(tabled)
    const elementLists = source.elements.map(e => ({ offset: e.offset, functions: e.functions.map(f => f === null ? null : tabled(f)) }))
    const bits = source.globals.flatMap(({ type, mutable }, i) => {
      if (!mutable || (type !== F32 && type !== F64 && type !== V128)) return []
      const { get, set } = pauseGlobalBits(i)
      if (type === V128) {
        return [
          { name: get, index: add(types.of([I32], []), new ByteWriter().u32(0).get(0).global(globalAt(i)).op(0xfd, 0x0b).u32(0x40).u32(frames).u32(0).end()) },
          { name: set, index: add(types.of([I32], []), new ByteWriter().u32(0).get(0).op(0xfd, 0x00).u32(0x40).u32(frames).u32(0).setGlobal(globalAt(i)).end()) },
        ]
      }
      const integer = type === F32 ? I32 : I64
      return [{ name: get, index: add(types.of([], [integer]), new ByteWriter().u32(0).global(globalAt(i)).op(type === F32 ? 0xbc : 0xbd).end()) },
        { name: set, index: add(types.of([integer], []), new ByteWriter().u32(0).get(0).op(type === F32 ? 0xbe : 0xbf).setGlobal(globalAt(i)).end()) }]
    })
    // The parts of the callees' table, each a segment behind those of the program: only the parts that have a function of its own
    const firstPart = Math.floor(imported / CALLEES_AT_ONCE), all = imported + source.bodies.length
    const partsOfAll = Array.from({ length: Math.ceil(all / CALLEES_AT_ONCE) - firstPart }, (_, i) => {
      const from = Math.max(imported, (firstPart + i) * CALLEES_AT_ONCE)
      return { from, count: Math.min(all, (firstPart + i + 1) * CALLEES_AT_ONCE) - from }
    })
    const guestTables = source.table === null ? 0 : 1, resumeTable = guestTables + (side ? 0 : 1), calleeTable = guestTables + (side ? 1 : 0), exportedTable = guestTables + 2
    const load = new ByteWriter().u32(0)
    for (const _ of partsOfAll) load.op(0x02, 0x40)
    load.get(0).i32(firstPart).op(0x6b, 0x0e).u32(partsOfAll.length)
    for (let i = 0; i <= partsOfAll.length; i++) load.u32(i)
    partsOfAll.forEach(({ from, count: n }, i) => { load.end().i32(from % CALLEES_AT_ONCE).i32(0).i32(n).op(0xfc).u32(12).u32(source.elements.length + i).u32(calleeTable).op(0x0f) })
    const loadPart = add(types.of([I32], []), load.end())
    // One way in for each type an entry returns: through the frame's function
    const ways = new Map<string, number>()
    if (!side) for (const { results } of entries.values()) {
      const name = pauseResume(results)
      if (ways.has(name)) continue
      ways.set(name, add(types.of([], results), outer(new ByteWriter(), 0, w => {
        w.get(0).global(framesEnd).i32(4).op(0x6b, 0x28)
        w.u32(0x40).u32(frames).u32(0)
        w.op(0x11).u32(types.of([I32], results)).u32(resumeTable)
      })))
    }
    for (const number of source.returns.values()) {
      const { type: { results }, layout } = planOf(number), n = results.length, at = (offset: number): void => { w.u32(0x40).u32(frames).u32(offset) }
      const w = new ByteWriter().u32(n + 1)
      for (const t of results) w.u32(1).op(t)
      w.u32(1).op(I32).global(depth).tee(n).global(framesEnd).i32(4).op(0x6b, 0x28)
      at(0)
      w.op(0x11).u32(types.of([I32], results)).u32(resumeTable)
      for (let i = n - 1; i >= 0; i--) w.set(i)
      w.get(n).setGlobal(depth).global(fuel).i64(0).op(0x53, 0x04, 0x40, 0x00, 0x0b)
      for (const v of layout.values) { w.i32(PAUSE_FRAMES_BASE).get(v.local); emitStore(w, v.type, () => at(v.at)) }
      w.i32(PAUSE_FRAMES_BASE).i32(framesOf(number).sites.keys().next().value!).op(STORE[I32]); at(layout.size - 8)
      w.i32(PAUSE_FRAMES_BASE).i32(number)
      if (side) w.global(base).op(0x6a)
      w.op(STORE[I32]); at(layout.size - 4)
      ways.set(pauseReturn(results), add(nothing, w.i32(PAUSE_FRAMES_BASE + layout.size).setGlobal(framesEnd).end()))
    }

    const out = new ByteWriter(size * 2), share = (name: string, kind: number, index: number) => (w: ByteWriter): void => { w.name(name).op(kind).u32(index) }
    const shared = (name: string, kind: number, rest: (w: ByteWriter) => void) => (w: ByteWriter): void => { w.name(PAUSE_MODULE).name(name).op(kind); rest(w) }
    const shareMem = !side && importMemory
    section(out, 2, vector([
      ...source.imports.map(i => (w: ByteWriter) => { w.name(i.module).name(i.name).op(0).u32(importType(types, i)) }),
      ...asked.map(name => (w: ByteWriter) => { w.name(PAUSE_MODULE).name(name).op(0).u32(name === 'poll' || name === 'signal' ? types.of([], [I32]) : types.of(name === 'miss' ? [I32] : [I32, I32], [])) }),
      ...(shareMem ? [shared(PAUSE_MEMORY, 2, w => { w.op(1).u32(source.memory.min).u32(source.memory.max) })] : []),
      // A library has the program's memory, table and counters, and no more of its own than a table for what its resumed functions call
      ...(!side ? [] : [
        ...(source.table === null ? [] : [(w: ByteWriter) => { w.name('env').name('__indirect_function_table').op(1, 0x70, 0).u32(source.table!.min) }]),
        shared(PAUSE_RESUMED, 1, w => { w.op(0x70, 0).u32(0) }),
        (w: ByteWriter) => { w.name('env').name('memory').op(2, 0).u32(source.memory.min) },
        shared(PAUSE_FRAMES, 2, w => { w.op(0).u32(0) }),
        ...(pages === undefined ? [] : [shared(PAUSE_ABSENT, 2, w => { w.op(1).u32(MAP_PAGES).u32(MAP_PAGES) })]),
        ...source.importedGlobals.map(({ module, name }, i) => (w: ByteWriter) => { const { type, mutable } = source.globals[i]!; w.name(module).name(name).op(3, type, mutable ? 1 : 0) }),
        shared(WASM_FUEL_GLOBAL_EXPORT, 3, w => { w.op(I64, 1) }), shared(WASM_DEPTH_GLOBAL_EXPORT, 3, w => { w.op(I32, 1) }), shared(WASM_GROW_REFUSED_GLOBAL_EXPORT, 3, w => { w.op(I32, 1) }),
        shared(PAUSE_SLICE, 3, w => { w.op(I64, 1) }), shared(PAUSE_FRAMES_END, 3, w => { w.op(I32, 1) }), shared(PAUSE_LIMIT, 3, w => { w.op(I32, 1) }), shared(PAUSE_DEEPEST, 3, w => { w.op(I32, 0) }), shared(PAUSE_BASE, 3, w => { w.op(I32, 0) }),
        shared(PAUSE_TAG, 4, w => { w.op(0).u32(nothing) }),
      ]),
    ]))
    section(out, 3, vector(functionTypes.map(t => (w: ByteWriter) => { w.u32(t) })))
    section(out, 4, vector([
      ...(side || source.table === null ? [] : [(w: ByteWriter) => { const { min, max } = source.table!; w.op(0x70, max === null ? 0 : 1).u32(min); if (max !== null) w.u32(max) }]),
      (w: ByteWriter) => { w.op(0x70, 1).u32(CALLEES_AT_ONCE).u32(CALLEES_AT_ONCE) },
      ...(side ? [] : [(w: ByteWriter) => { w.op(0x70, linking === undefined ? 1 : 0).u32(0); if (linking === undefined) w.u32(source.bodies.length) }]),
      ...(linking !== 'main' ? [] : [(w: ByteWriter) => { w.op(0x70, 1).u32(exportedFunctions.length).u32(exportedFunctions.length) }]),
    ]))
    if (!side) section(out, 5, vector([
      ...(shareMem ? [] : [(w: ByteWriter) => { w.op(1).u32(source.memory.min).u32(source.memory.max) }]),
      // A library may need more
      (w: ByteWriter) => { w.op(1).u32(framePages).u32(linking === undefined ? framePages : MOST_FRAME_PAGES) },
      // A program without checks may load libraries that have them
      ...(hasMap ? [(w: ByteWriter) => { w.op(1).u32(MAP_PAGES).u32(MAP_PAGES) }] : []),
    ]))
    if (!side) section(out, 13, vector([w => { w.op(0).u32(nothing) }]))
    section(out, 6, vector([
      ...source.globals.slice(importedGlobals).map(g => (w: ByteWriter) => { w.op(g.type, g.mutable ? 1 : 0).bytes(g.init) }),
      ...(side ? [] : [(w: ByteWriter) => { w.op(I64, 1).i64(0).end() }, (w: ByteWriter) => { w.op(I32, 1).i32(0).end() }, (w: ByteWriter) => { w.op(I32, 1).i32(0).end() },
      (w: ByteWriter) => { w.op(I64, 1).i64(-1).end() }, (w: ByteWriter) => { w.op(I32, 1).i32(PAUSE_FRAMES_BASE).end() }, (w: ByteWriter) => { w.op(I32, 1).i32(PAUSE_STACK_DEPTH).end() }, (w: ByteWriter) => { w.op(I32, 0).i32(maxDepth).end() }]),
    ]))
    section(out, 7, vector([
      ...exportBytes.map(b => (w: ByteWriter) => { w.bytes(b.view()) }),
      share(WASM_FUEL_GLOBAL_EXPORT, 3, fuel), share(WASM_DEPTH_GLOBAL_EXPORT, 3, depth), share(WASM_GROW_REFUSED_GLOBAL_EXPORT, 3, grow),
      ...globals.flatMap((_, i) => i < ownGlobals && constantOf(source, i) !== null ? [] : [share(pauseGlobal(i), 3, sharedGlobal(i))]), ...bits.map(b => share(b.name, 0, b.index)), share(PAUSE_SLICE, 3, slice), share(PAUSE_FRAMES_END, 3, framesEnd), share(PAUSE_LIMIT, 3, limit),
      ...(linking === undefined ? [] : [share(PAUSE_DEEPEST, 3, deepest)]), ...(side ? [share(PAUSE_BASE, 3, base)] : []),
      share(PAUSE_MEMORY, 2, 0), share(PAUSE_FRAMES, 2, frames),
      ...(hasMap ? [share(PAUSE_ABSENT, 2, absent)] : []), ...(pages === undefined ? [] : [share(PAUSE_MISS, 0, names.miss), share(PAUSE_STALE, 0, names.stale), share(PAUSE_RANGE, 0, names.range)]),
      ...(source.table === null ? [] : [share(PAUSE_TABLE, 1, 0)]), share(PAUSE_CALLEES, 1, calleeTable), share(PAUSE_PART, 0, loadPart), share(PAUSE_RESUMED, 1, resumeTable), ...(linking !== 'main' ? [] : [share(PAUSE_EXPORTED, 1, exportedTable)]),
      ...[...ways].map(([name, index]) => share(name, 0, index)),
      share(PAUSE_STOP, 0, names.stop), share(PAUSE_TAG, 4, 0), ...signalled.map(name => share(name, 0, names.signal)),
    ]))
    section(out, 9, vector([
      ...elementLists.map(e => (w: ByteWriter) => {
        if (e.functions.includes(null)) {
          w.u32(4).bytes(e.offset).u32(e.functions.length)
          for (const f of e.functions) { if (f === null) w.op(0xd0, 0x70); else w.op(0xd2).u32(f); w.end() }
        } else { w.u32(0).bytes(e.offset).u32(e.functions.length); for (const f of e.functions) w.u32(f!) }
      }),
      ...partsOfAll.map(({ from, count: n }) => (w: ByteWriter) => {
        w.u32(1).op(0).u32(n)
        for (let i = 0; i < n; i++) w.u32(fn(from + i))
      }),
      ...(exportedFunctions.length === 0 ? [] : [(w: ByteWriter) => { w.u32(2).u32(exportedTable).i32(0).end().op(0).u32(exportedFunctions.length); for (const f of exportedFunctions) w.u32(f) }]),
    ]))
    const data = shareMem ? passiveData(source) : source.data
    if (data !== null && source.passive) section(out, 12, new ByteWriter().u32(new WasmReader(data).u32()))
    section(out, 10, vector(code.map(c => (w: ByteWriter) => { w.u32(c.length).bytes(c) })))
    if (data !== null) section(out, 11, new ByteWriter(data.length).bytes(data))
    const program = withTypes(types, out)
    assertWasmCompilable(program)
    return program
  }

  const resumeModule = (wanted: Iterable<number> = source.bodies.keys()): PausingResumeModule => {
    const plans = [...new Set(wanted)].sort((a, b) => a - b).map(n => planOf(n, 'resumed')).filter(p => p.walk.sites.length > 0)
    // Only what these functions use is imported: a program may have thousands of globals
    const called = [...new Set(plans.flatMap(callsOf))].sort((a, b) => a - b)
    const hosts = called.filter(c => c < imported), callees = called.filter(c => c >= imported)
    const ours = [PAUSE_STOP, ...(pages === undefined ? [] : [PAUSE_MISS, PAUSE_STALE, PAUSE_RANGE]), ...signalled], first = called.length + ours.length, stop = hosts.length
    const functionIndex = new Map(called.map((c, i) => [c, i < stop ? i : i + ours.length]))
    const used = new Set<number>()
    for (const { walk } of plans) for (let i = 0; i < walk.count; i++) if ((walk.ops[i] === 0x23 || walk.ops[i] === 0x24) && constantOf(source, walk.immediate[i]!) === null) used.add(walk.immediate[i]!)
    const kept = [...used].sort((a, b) => a - b), globalIndex = new Map(kept.map((g, i) => [g, i])), n = kept.length
    const types = new Types(source.types), deep = deepOf(types), nothing = types.of([], [])
    const resumeTable = source.table === null ? 0 : 1
    const names: Names = {
      types, deep, fn: index => functionIndex.get(index)!, global: index => globalIndex.get(index)!, stop, tag: 0, miss: stop + 1, stale: stop + 2, range: stop + 3, absent, signal: stop + ours.indexOf(PAUSE_SIGNAL), limit: -1, deepest: -1,
      fuel: n, depth: n + 1, grow: n + 2, slice: n + 3, framesEnd: n + 4, base: side ? n + 5 : -1, maxPages, frames, resumeTable,
    }
    const emitted = plans.map(p => emitFunction(source, p, names, true, exactTrap))
    const functionTypes = emitted.map(e => e.type), code = emitted.map(e => e.code)
    const importOwn = (name: string, kind: number, rest: (w: ByteWriter) => void) => (w: ByteWriter): void => { w.name(PAUSE_MODULE).name(name).op(kind); rest(w) }
    const out = new ByteWriter()
    section(out, 2, vector([
      ...hosts.map(h => (w: ByteWriter) => { const i = source.imports[h]!; w.name(i.module).name(i.name).op(0).u32(importType(types, i)) }),
      ...ours.map(name => importOwn(name, 0, w => { w.u32(name === PAUSE_STOP ? types.of([I64], [I64]) : name === PAUSE_SIGNAL ? types.of([], [I32]) : types.of(name === PAUSE_MISS ? [I32] : [I32, I32], [])) })),
      ...callees.map(c => (w: ByteWriter) => { w.name(PAUSE_FUNCTIONS).name(String(c)).op(0).u32(deep(source.types[source.functions[c]!]!)) }),
      ...(source.table === null ? [] : [importOwn(PAUSE_TABLE, 1, w => { const { min, max } = source.table!; w.op(0x70, max === null ? 0 : 1).u32(min); if (max !== null) w.u32(max) })]),
      importOwn(PAUSE_RESUMED, 1, w => { w.op(0x70, linking === undefined ? 1 : 0).u32(0); if (linking === undefined) w.u32(source.bodies.length) }),
      importOwn(PAUSE_MEMORY, 2, w => { w.op(side ? 0 : 1).u32(source.memory.min); if (!side) w.u32(source.memory.max) }),
      importOwn(PAUSE_FRAMES, 2, w => { w.op(1).u32(side ? 0 : framePages).u32(linking === undefined ? framePages : MOST_FRAME_PAGES) }),
      ...(pages === undefined ? [] : [importOwn(PAUSE_ABSENT, 2, w => { w.op(1).u32(MAP_PAGES).u32(MAP_PAGES) })]),
      ...[...kept, ownGlobals, ownGlobals + 1, ownGlobals + 2].map(i => ({ i, g: globals[i]! })).map(({ i, g }) => importOwn(pauseGlobal(i), 3, w => { w.op(g.type, g.mutable ? 1 : 0) })),
      importOwn(PAUSE_SLICE, 3, w => { w.op(I64, 1) }), importOwn(PAUSE_FRAMES_END, 3, w => { w.op(I32, 1) }), ...(side ? [importOwn(PAUSE_BASE, 3, w => { w.op(I32, 0) })] : []),
      importOwn(PAUSE_TAG, 4, w => { w.op(0).u32(nothing) }),
    ]))
    section(out, 3, vector(functionTypes.map(t => (w: ByteWriter) => { w.u32(t) })))
    if (side) section(out, 7, vector(plans.map((p, i) => (w: ByteWriter) => { w.name(String(p.number)).op(0).u32(first + i) })))
    else section(out, 9, vector(plans.map((p, i) => (w: ByteWriter) => { w.u32(2).u32(resumeTable).i32(p.number).end().op(0).u32(1).u32(first + i) })))
    section(out, 10, vector(code.map(c => (w: ByteWriter) => { w.u32(c.length).bytes(c.view()) })))
    const program = withTypes(types, out)
    assertWasmCompilable(program)
    return { bytes: program, callees, exported: side ? plans.map(p => p.number) : [] }
  }
  const known = new Map<number, FunctionFrames>(), returning = new Set(source.returns.values())
  const framesOf = (number: number): FunctionFrames => {
    let of = known.get(number)
    if (of === undefined) {
      const plan = planOf(number)
      known.set(number, of = { layout: plan.layout, weight: plan.weight, results: plan.type.results, type: typeName(plan.type), sites: new Map(plan.walk.sites.map(s => [s.number, siteFrame(source, plan, s)])), returning: returning.has(number) })
    }
    return of
  }
  const numberOf = (name: string): number => { const index = source.exports.find(e => e.kind === 0 && e.name === name)?.index; return index === undefined ? -1 : index - imported }
  return {
    emit, emitBodies, entries, exported, functions: source.bodies.length, resumeModule, framesOf, numberOf, interrupt: source.interrupt,
    memoryLimits: source.memory, tableLimits: source.table, applyData: memory => applySourceData(source, memory),
    globals: globals.flatMap(({ type, mutable }, index) => mutable && index >= importedGlobals && (!side || index < ownGlobals) ? [{ index, type }] : []),
    get maxDepth() { return maxDepth }, get framePages() { return framePages },
  }
}

/** A module of a process: its first number among the functions of all (`PAUSE_BASE`). */
export interface PausingModule { readonly base: number; readonly code: PausingCode }

/** Reads and writes the frames of a process of these modules, the program first, by rising `base`. The list may grow. */
export function framesIn(modules: readonly PausingModule[]): PausingFrames {
  const main = modules[0]!.code
  /** The module of a function, or none. */
  const moduleOf = (number: number): PausingModule | undefined => {
    let from = 0, to = modules.length
    while (to - from > 1) { const middle = (from + to) >>> 1; if (modules[middle]!.base <= number) from = middle; else to = middle }
    const found = modules[from]!
    return number < found.base + found.code.functions ? found : undefined
  }
  const framesOf = (number: number): FunctionFrames => { const { base, code } = moduleOf(number)!; return code.framesOf(number - base) }
  const packFrames = (written: Uint8Array): Uint8Array<ArrayBuffer> => {
    const view = new DataView(written.buffer, written.byteOffset, written.length), out = new Uint8Array(written.length)
    let to = out.length
    for (let end = written.length; end > 0;) {
      const { layout, sites } = framesOf(view.getUint32(end - 4, true)), { values, size } = sites.get(view.getUint32(end - 8, true))!
      const from = end - layout.size
      to -= size
      let at = to
      for (const v of values) { const n = sizeOf(v.type); out.set(written.subarray(from + v.at, from + v.at + n), at); at += n }
      out.set(written.subarray(end - 8, end), at)
      end = from
    }
    return out.slice(to)
  }
  const frameList = (raw: Uint8Array): PausingFrame[] => {
    const view = new DataView(raw.buffer, raw.byteOffset, raw.length), list: PausingFrame[] = []
    for (let end = raw.length; end > 0;) {
      const number = view.getUint32(end - 4, true), { layout, weight, results } = framesOf(number)
      list.push({ number, results, weight, bytes: raw.subarray(end - layout.size, end) })
      end -= layout.size
    }
    return list
  }
  const unpackFrames = (frames: Uint8Array, entry: string): { readonly bytes: Uint8Array<ArrayBuffer>; readonly functions: ReadonlySet<number> } | null => {
    const view = new DataView(frames.buffer, frames.byteOffset, frames.length), functions = new Set<number>()
    const list: { readonly layout: FrameLayout; readonly values: readonly FrameValue[]; readonly start: number; readonly size: number }[] = []
    /** What the frame outside this one waits for. */
    let between = false, deep = 0
    let callee: { readonly number: number; readonly type: string } | null = { number: main.numberOf(entry), type: '' }
    for (let end = frames.length; end > 0;) {
      if (end < 8) return null
      const number = view.getUint32(end - 4, true)
      const module = moduleOf(number)
      if (module === undefined) return null
      const { layout, weight, type, returning, sites } = module.code.framesOf(number - module.base), found = sites.get(view.getUint32(end - 8, true))
      // The host puts what returns on top by itself: no stopped program has one
      if (returning || (callee === null ? !between || number !== main.interrupt : callee.number >= 0 ? number !== callee.number : type !== callee.type)) return null
      if (found === undefined || found.size > end || (deep += weight) > main.maxDepth) return null
      between = found.between
      callee = found.callee === null || found.callee.number < 0 ? found.callee : { number: module.base + found.callee.number, type: '' }
      functions.add(number)
      list.push({ layout, values: found.values, start: end - found.size, size: found.size })
      end -= found.size
    }
    // The innermost function is at a stop
    if (callee !== null) return null
    const bytes = new Uint8Array(list.reduce((n, f) => n + f.layout.size, 0))
    let end = bytes.length
    for (const { layout, values, start, size } of list) {
      let at = start
      for (const v of values) { const n = sizeOf(v.type); bytes.set(frames.subarray(at, at + n), end - layout.size + v.at); at += n }
      bytes.set(frames.subarray(start + size - 8, start + size), end - 8)
      end -= layout.size
    }
    return { bytes, functions }
  }
  const withSignals = (frames: Uint8Array): Uint8Array => {
    if (main.interrupt < 0) return frames
    const view = new DataView(frames.buffer, frames.byteOffset, frames.length)
    // The innermost frame comes first and its two numbers last, so it is found from the outside
    let between = false
    for (let end = frames.length; end > 0;) {
      const found = framesOf(view.getUint32(end - 4, true)).sites.get(view.getUint32(end - 8, true))!
      between = found.between
      end -= found.size
    }
    if (!between) return frames
    const stop = [...framesOf(main.interrupt).sites].find(([, s]) => s.callee === null)!, out = new Uint8Array(frames.length + 8), top = new DataView(out.buffer)
    top.setUint32(0, stop[0], true)
    top.setUint32(4, main.interrupt, true)
    out.set(frames, 8)
    return out
  }
  return { frames: frameList, packFrames, unpackFrames, withSignals }
}

