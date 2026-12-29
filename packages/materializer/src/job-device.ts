/**
 * The device's side of the job engine (docs/JOB_ENGINE.md, proofs/system/device): the engine decides everything, and this runs
 * each program as a module of its own, in the form that stops (docs/OWN_PAUSING.md), and hands the engine its calls.
 *
 * A program that can load libraries has the runtime's linker (docs/WASI_DYNAMIC_LINKING.md): what the linker reads and costs
 * goes through the engine, and the libraries go with the process.
 *
 * The threads of a process share its instance: each has globals and frames of its own, which take the others' place at its turn.
 *
 * Under way: the job is given whole, as a prover is given it.
 */
import { base64ToBytes, bytesToBase64, bytesToHex, compileWasmSync, instantiateWasm, sha256Sync } from '@chronolog/canonical'
import { segmentsFit, sharedTableLength } from './wasm-segments.js'
import { deferredDynamicLinkImports, DynamicLinkError, DynamicLinker, isDynamicMain } from './wasm-dynamic-linking.js'
import { exportsToLibraries, librariesOf, linkStoppable, restoreLibraries, type OpenLibrary } from './process-libraries.js'
import type { ProcessImage } from './process-image.js'
import { compileForkBuild, stoppableProgram } from './wasm-fork-build.js'
import { outOfFrames, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT } from './wasm-instrumentation.js'
import { CALL_STOPS, compilePausing, PAUSE_MODULE, PAUSE_SLICE } from './wasm-pausing.js'
import { readGlobals, StoppableCalls, StoppableInstances, StoppableProgram, writeGlobals } from './wasm-stoppable-calls.js'
import { assertCallable, exactLibrary, openLibrary, wasiProcV3Build } from './wasi-proc-v3.js'
import type { WasiProcessProofInput } from './wasi-process-run.js'

/** How deep a program's calls nest (`WASM_MAX_CALL_DEPTH` of the core). */
const MOST_DEPTH = 65_536
/** What `call` of the engine says (proofs/system/device/src/engine.rs). */
const ANSWERED = 0, AGAIN = 1, AFTER = 2, WAITS = 3, KILLED = 4

interface Engine {
  readonly memory: WebAssembly.Memory
  alloc(length: number): number
  free(at: number, length: number): void
  said(): number
  said_length(): number
  value(): number
  start(at: number, length: number): number
  next(): number
  step(fuel: bigint): void
  save(): void
  live(): number
  live_length(): number
  load(at: number, length: number, from: number, fromLength: number): number
  call(module: number, moduleLength: number, field: number, fieldLength: number, args: number, count: number): number
  turn_over(): number
  link_charge(bytes: bigint): number
  link_read(at: number, length: number): number
  link_cwd(): number
  link_path(): void
  thread(): number
  stopped(how: number, depth: number, growRefused: number): number
  finish(): number
}

export type DeviceJobResult = { readonly run: string; readonly leaves: readonly string[]; readonly output: string; readonly reads: string; readonly calls: number } | { readonly error: string; readonly calls: number }

/** A program as it runs: in the form that stops, or whole where that form can't be made of it. */
export interface Built {
  readonly module: WebAssembly.Module
  readonly stops: StoppableProgram | null
  readonly starts: boolean
  readonly segmentsFit: boolean
  /** How long the table is that its libraries share; null for a program that loads none. */
  readonly table: number | null
}

/** What one thread of a process has of its own. */
interface Thread {
  /** What `wasi_thread_start` is called with; null for the first one, which begins at `_start`. */
  readonly entry: readonly [number, number] | null
  /** Where it goes on from: its entry, or the frames of its last stop. */
  from: Uint8Array | null
  /** How its last stop came about, for the engine. */
  how: number
  /** What the call that it stopped in gets when it is made again. */
  answer: number | undefined
}

const FIRST_THREAD: Thread = { entry: null, from: null, how: 0, answer: undefined }

/** A thread that does not run, with its globals. */
type Aside = Thread & { readonly globals: ReturnType<typeof readGlobals> }

interface Running extends Thread {
  readonly exe: number
  readonly exports: WebAssembly.Exports
  readonly stops: { readonly instances: StoppableInstances; readonly calls: StoppableCalls } | null
  entry: Thread['entry']
  /** The thread that runs, or did last: null before its first turn, 0 once it has ended. */
  tid: number | null
  /** The others. */
  readonly others: Map<number, Aside>
  /** How deep the linker's calls into the program are: nothing else runs meanwhile. */
  inside: number
  /** For a program that can load libraries: its linker, and what it has loaded by the hash of each. */
  readonly linked: { readonly linker: DynamicLinker; readonly known: Map<string, OpenLibrary> } | null
}

/** The programs built so far, by their memory limit and the name the request gives them. */
export type KeptPrograms = Map<string, Built | null>

/** What a device keeps of a program that has begun, beside the engine's state. */
interface Image extends Aside {
  readonly exe: number
  readonly memory: Uint8Array
  readonly counters: readonly (bigint | number)[]
  readonly tid: number | null
  readonly others: ReadonlyMap<number, Aside>
  readonly linked: { readonly libraries: NonNullable<ProcessImage['libraries']>; readonly known: ReadonlyMap<string, OpenLibrary> } | null
}

/** Unwinds a program whose call ended it. */
class Unwind extends Error {}

const STOPPING_CALLS = new Set([
  'wasi_snapshot_preview1.fd_read', 'wasi_snapshot_preview1.fd_write', 'wasi_snapshot_preview1.poll_oneoff', 'wasi_snapshot_preview1.sched_yield', 'chronolog_proc.await_input',
  ...['waitpid', 'sock_accept', 'sock_send', 'sock_recv', 'sock_send_fds', 'sock_recv_fds', 'fifo_opened', 'epoll_wait', 'fork', 'posix_spawn', 'proc_exec', 'futex_wait'].map(f => `wasi_ext.${f}`),
])

const utf8 = new TextEncoder(), text = new TextDecoder()

const refused = (error: unknown): boolean => (error as { readonly name?: string }).name === 'WasmModuleRejectedError'

/** `source`: a program as a prover takes it, its exceptions and threads lowered (`wasiProcessProofModule`). */
function build(source: Uint8Array, memoryMaxBytes: number): Built | null {
  try {
    const segments = segmentsFit(source)
    if (isDynamicMain(source)) {
      // As the runtime builds it, with the fuel exact at every trap
      const made = compileForkBuild({ named: bytesToHex(sha256Sync(source)), program: source, lowered: source }, memoryMaxBytes, 'main', true)
      return { starts: assertCallable(source, true), segmentsFit: segments, table: sharedTableLength(source), module: compileWasmSync(made.bytes, 'job-device'), stops: stoppableProgram(made.source, true) }
    }
    const about = { starts: assertCallable(source, false), segmentsFit: segments, table: null }
    try {
      const pausing = compilePausing(source, { allowWasiImports: true, allowProcImports: true, memoryMaxBytes, maxDepth: MOST_DEPTH, exactTrap: true })
      return { ...about, module: compileWasmSync(pausing.bytes, 'job-device'), stops: new StoppableProgram(pausing) }
    } catch (error) {
      if (!refused(error)) throw error
      return { ...about, module: compileWasmSync(wasiProcV3Build(source, { maxMemoryBytes: memoryMaxBytes, lowering: 'static' }), 'job-device'), stops: null }
    }
  } catch (error) {
    if (refused(error)) return null
    throw error
  }
}

const programBytes = (named: string, read: (name: string) => Uint8Array): Uint8Array => named.startsWith('base64:') ? base64ToBytes(named.slice('base64:'.length)) : read(named)

/**
 * Runs the job of a prover's request on the engine `wasm` (proofs/system/device). `read`: a module that the request names
 * by a path. `kept`: programs that an earlier call built, which a device holds from step to step. `stepFuel`: the job is
 * made in steps of so much, each by an engine of its own that begins with what the last one saved.
 */
export async function runJobOnDevice(
  wasm: WebAssembly.Module, request: WasiProcessProofInput, read: (name: string) => Uint8Array,
  { kept = new Map(), stepFuel }: { readonly kept?: KeptPrograms; readonly stepFuel?: number } = {},
): Promise<DeviceJobResult & { readonly steps: number }> {
  const sources = [programBytes(request.module, read), ...request.executables.map(e => programBytes(e.module, read))]
  const most = (limits: WasiProcessProofInput['programLimits']): number => Math.min(limits?.maxMemoryBytes ?? request.maxMemoryBytes, request.maxMemoryBytes)
  const built = new Map<number, Built | null>()
  /** `exe`: its place among the executables, -1 the job's own. */
  const program = (exe: number): Built | null => {
    let of = built.get(exe)
    if (of === undefined) {
      const memory = most(exe < 0 ? request.programLimits : request.executables[exe]!.limits), named = exe < 0 ? request.module : request.executables[exe]!.module
      of = kept.get(`${memory}:${named}`)
      if (of === undefined) kept.set(`${memory}:${named}`, of = build(sources[exe + 1]!, memory))
      built.set(exe, of)
    }
    return of
  }

  const running: Running[] = []
  let engine: Engine
  let calls = 0
  const bytes = (at: number, length: number): Uint8Array => new Uint8Array(engine.memory.buffer, at >>> 0, length >>> 0)
  const given = (content: Uint8Array): [number, number] => {
    const at = engine.alloc(content.length)
    bytes(at, content.length).set(content)
    return [at, content.length]
  }
  const memoryOf = (live: number): Uint8Array => {
    const memory = running[live]!.exports.memory
    return memory instanceof WebAssembly.Memory ? new Uint8Array(memory.buffer) : new Uint8Array(0)
  }
  const global = (of: Running, name: string): WebAssembly.Global => of.exports[name] as WebAssembly.Global
  const COUNTERS = [WASM_FUEL_GLOBAL_EXPORT, PAUSE_SLICE, WASM_GROW_REFUSED_GLOBAL_EXPORT]
  const image = (live: number): Image => {
    const of = running[live]!
    // One that runs whole has ended with its first turn, so it is never kept half done
    const globals = of.stops === null ? [] : readGlobals(of.stops.instances.main.code, of.exports)
    const counters = COUNTERS.map(name => (of.exports[name] as WebAssembly.Global | undefined)?.value as bigint | number)
    const linked = of.linked === null ? null : { libraries: librariesOf(of.linked.linker, of.linked.known), known: of.linked.known }
    return { exe: of.exe, memory: memoryOf(live).slice(), globals, counters, entry: of.entry, from: of.from, how: of.how, answer: of.answer, tid: of.tid, others: new Map(of.others), linked }
  }

  /** An instance that is as `of` was. */
  const revive = (of: Image): number => {
    const id = instance(of.exe, of.linked ?? undefined), to = running[id]!
    const own = to.exports.memory as WebAssembly.Memory | undefined
    if (own !== undefined) {
      const grow = (of.memory.length - own.buffer.byteLength) / 65_536
      if (grow > 0) own.grow(grow)
      new Uint8Array(own.buffer).set(of.memory)
    }
    if (to.stops !== null) writeGlobals(to.stops.instances.main.code, to.exports, of.globals)
    COUNTERS.forEach((name, i) => { if (to.exports[name] !== undefined) global(to, name).value = of.counters[i]! })
    Object.assign(to, { entry: of.entry, from: of.from, how: of.how, answer: of.answer, tid: of.tid })
    for (const [tid, thread] of of.others) to.others.set(tid, { ...thread })
    // The libraries are loaded again only once the memory is as it was
    if (of.linked !== null) restoreLibraries(to.linked!.linker, to.linked!.known, of.linked.libraries)
    return id
  }

  /** What the linker of the instance `live` asks of its process, which is the one whose turn it is. */
  const linkerOf = (live: number, instances: StoppableInstances, exports: WebAssembly.Exports, known: Map<string, OpenLibrary>, state?: ProcessImage['libraries']): DynamicLinker => {
    const exe = running[live]?.exe
    /** The engine ended the program in a call of the linker's. */
    const over = (): never => {
      running[live]!.how = 2
      throw new Unwind()
    }
    return new DynamicLinker({
      readFile: path => {
        const at = given(utf8.encode(path)), found = engine.link_read(...at)
        engine.free(...at)
        if (found === 0) return bytes(engine.said(), engine.said_length()).slice()
        if (found === 1) return null
        if (found === 2) throw new DynamicLinkError(said())
        return over()
      },
      cwd: () => engine.link_cwd() === 0 ? said() : null,
      libraryPath: () => { engine.link_path(); return said().split(':').filter(dir => dir !== '') },
      charge: length => { if (engine.link_charge(BigInt(length)) !== 0) over() },
      compile: side => {
        // A library shares the process's memory, so it counts toward the process's maximum
        const library = exactLibrary(openLibrary(side, most(exe === undefined || exe < 0 ? request.programLimits : request.executables[exe]!.limits)))
        known.set(side.hash, library)
        return library.module
      },
      ...linkStoppable(instances, known),
      // Code of the program's that runs within a call, where it can't stop
      callGuest: call => {
        const slice = exports[PAUSE_SLICE] as WebAssembly.Global, mark = slice.value as bigint
        slice.value = -1n
        running[live]!.inside++
        try {
          return running[live]!.stops!.calls.within(call, () => { throw new WebAssembly.RuntimeError('call stack of a constructor') })
        } finally {
          slice.value = mark
          running[live]!.inside--
        }
      },
    }, { exports: exportsToLibraries(instances.main.code, exports) }, state?.state)
  }

  /** A new instance of `exe`, without anything of the program's run. `had`: it is to have these libraries. */
  const instance = (exe: number, had?: NonNullable<Image['linked']>): number => {
    const of = program(exe)!, id = running.length
    const dl = of.table === null ? null : deferredDynamicLinkImports()
    const imports: WebAssembly.Imports = { [PAUSE_MODULE]: { poll: () => poll(id), signal: () => 0 }, ...dl === null ? {} : { env: dl.env } }
    for (const { module, name, kind } of WebAssembly.Module.imports(of.module)) {
      if (kind !== 'function' || module === PAUSE_MODULE || dl !== null && module === 'env') continue
      ;(imports[module] ??= {})[name] = (...args: (number | bigint)[]) => hostCall(id, module, name, args)
    }
    const { exports } = instantiateWasm(of.module, imports)
    let stops: Running['stops'] = null, linked: Running['linked'] = null
    if (of.stops !== null) {
      const instances = new StoppableInstances(of.stops, exports, imports, of.table !== null)
      stops = { instances, calls: new StoppableCalls(instances) }
      if (dl !== null) {
        const known = new Map(had?.known)
        linked = { linker: linkerOf(id, instances, exports, known, had?.libraries), known }
        dl.bind(linked.linker)
      }
    }
    running.push({ exe, exports, stops, linked, ...FIRST_THREAD, tid: null, others: new Map(), inside: 0 })
    return id
  }

  /** Has the thread `tid` run next: its globals and frames take the place of those of the one that did. */
  const turnTo = (of: Running, tid: number): void => {
    const was = of.tid
    of.tid = tid
    if (was === null || was === tid) return
    const next = of.others.get(tid), { code } = of.stops!.instances.main
    if (next === undefined) throw new Error(`job-device: no thread ${tid}`)
    if (was !== 0) of.others.set(was, { entry: of.entry, from: of.from, how: of.how, answer: of.answer, globals: readGlobals(code, of.exports) })
    of.others.delete(tid)
    // The fuel and the mark of the turn are the process's, and the engine has just set them
    const kept = COUNTERS.map(name => (of.exports[name] as WebAssembly.Global | undefined)?.value as bigint | number | undefined)
    writeGlobals(code, of.exports, next.globals)
    COUNTERS.forEach((name, i) => { if (kept[i] !== undefined) global(of, name).value = kept[i] })
    Object.assign(of, { entry: next.entry, from: next.from, how: next.how, answer: next.answer })
  }

  const stops = (of: Running, how: number): number => {
    of.how = how
    of.stops!.calls.stopping = true
    return CALL_STOPS
  }

  const hostCall = (live: number, module: string, field: string, args: readonly (number | bigint)[]): number => {
    const of = running[live]!
    // The call it stopped in, made again, and the engine has said what it gets
    if (of.answer !== undefined) {
      const value = of.answer
      of.answer = undefined
      return value
    }
    calls++
    const values = new Uint8Array(args.length * 8), view = new DataView(values.buffer)
    args.forEach((arg, i) => view.setBigUint64(i * 8, typeof arg === 'bigint' ? BigInt.asUintN(64, arg) : BigInt(arg >>> 0), true))
    const moduleAt = given(utf8.encode(module)), fieldAt = given(utf8.encode(field)), argsAt = given(values)
    const said = engine.call(...moduleAt, ...fieldAt, argsAt[0], args.length)
    for (const [at, length] of [moduleAt, fieldAt, argsAt]) engine.free(at, length)
    switch (said) {
      case ANSWERED: return engine.value() | 0
      case KILLED:
        engine.stopped(2, 0, 0)
        of.answer = undefined
        return 0
    }
    if ((said === AGAIN || said === AFTER || said === WAITS) && of.stops !== null && STOPPING_CALLS.has(`${module}.${field}`)) {
      // `sched_yield` has its answer at once and stops afterwards
      if (field === 'sched_yield') { stops(of, 2); return 0 }
      if (said === AFTER) of.answer = 0
      return stops(of, 2)
    }
    // Over, or stopped in a call that is never made again (`exit`, `thread_exit`, a signal to itself)
    if (field === 'thread_exit') of.tid = 0
    of.how = 2
    throw new Unwind()
  }

  /** What the program asks where it may stop. */
  const poll = (live: number): number => {
    const of = running[live]!
    if (of.stops!.calls.stopping) return -1
    const mark = global(of, PAUSE_SLICE).value as bigint
    if ((global(of, WASM_FUEL_GLOBAL_EXPORT).value as bigint) > mark || engine.turn_over() === 0) return 0
    stops(of, 3)
    return -1
  }

  const device: WebAssembly.ModuleImports = {
    program: (exe: number): bigint => {
      const of = program(exe)
      if (of === null) return -1n
      // Beside the flags, one more than the length of the table that libraries would share
      return BigInt((of.stops === null ? 1 : 0) | (of.segmentsFit ? 2 : 0) | (of.starts ? 4 : 0)) | (of.table === null ? 0n : BigInt(of.table + 1) << 32n)
    },
    instantiate: (exe: number): number => {
      try { return instance(exe) } catch (error) {
        if (error instanceof WebAssembly.RuntimeError) return -1
        throw error
      }
    },
    // Both stopped in their `fork`, whose answer the engine now says to each. A copy has one thread, the one that forked
    copy: (live: number): number => revive({ ...image(live), tid: null, others: new Map() }),
    threads: (live: number): number => {
      const of = running[live]!
      if (typeof of.exports.wasi_thread_start !== 'function') return 0
      if (of.stops === null) return -1
      // A constructor of a library has nobody else run before it is through
      return of.inside > 0 ? 0 : 1
    },
    begin_thread: (live: number, tid: number, arg: number): void => {
      const of = running[live]!
      of.others.set(tid >>> 0, { entry: [tid | 0, arg | 0], from: null, how: 0, answer: undefined, globals: readGlobals(of.stops!.instances.main.code, of.exports) })
    },
    restore: (place: number): number => revive(saved[place]!),
    mem_len: (live: number): number => memoryOf(live).length,
    mem_read: (live: number, at: number, to: number, length: number): void => { bytes(to, length).set(memoryOf(live).subarray(at >>> 0, (at >>> 0) + (length >>> 0))) },
    mem_write: (live: number, at: number, from: number, length: number): void => { memoryOf(live).set(bytes(from, length), at >>> 0) },
    fuel: (live: number): bigint => global(running[live]!, WASM_FUEL_GLOBAL_EXPORT).value as bigint,
    set_fuel: (live: number, value: bigint): void => { global(running[live]!, WASM_FUEL_GLOBAL_EXPORT).value = value },
    set_turn_end: (live: number, fuel: bigint): void => {
      // A program that runs whole has no mark: it asks nowhere
      const mark = running[live]!.exports[PAUSE_SLICE] as WebAssembly.Global | undefined
      if (mark !== undefined) mark.value = fuel
    },
    answer: (live: number, value: number): void => { running[live]!.answer = value | 0 },
  }
  let saved: Image[] = []
  const made = (): Engine => instantiateWasm(wasm, { device }).exports as unknown as Engine
  engine = made()

  const said = (): string => text.decode(bytes(engine.said(), engine.said_length()).slice())
  let steps = 1
  const failed = (): DeviceJobResult & { readonly steps: number } => ({ error: said(), calls, steps })
  const modules = [request.module, ...request.executables.map(e => e.module)].map((_, i) => `base64:${bytesToBase64(sources[i]!)}`)
  const requestText = JSON.stringify({ ...request, module: modules[0], executables: request.executables.map((e, i) => ({ ...e, module: modules[i + 1] })) })
  const asked = given(utf8.encode(requestText))
  if (engine.start(...asked) !== 0) return failed()
  if (stepFuel !== undefined) engine.step(BigInt(stepFuel))
  /** The job goes on in an engine and programs of which nothing is left but what was saved. */
  const stepOver = (): boolean => {
    engine.save()
    const state = bytes(engine.said(), engine.said_length()).slice()
    saved = [...new Int32Array(engine.memory.buffer, engine.live(), engine.live_length())].map(image)
    running.length = 0
    engine = made()
    const again = given(utf8.encode(requestText)), from = given(state)
    if (engine.load(...again, ...from) !== 0) return false
    engine.step(BigInt(stepFuel!))
    steps++
    return true
  }

  for (let live = engine.next(); live !== -1; live = engine.next()) {
    if (live === -2) {
      if (!stepOver()) return failed()
      continue
    }
    const of = running[live]!
    turnTo(of, engine.thread() >>> 0)
    const name = of.entry === null ? '_start' : 'wasi_thread_start', entry = of.exports[name] as ((...args: (number | bigint)[]) => undefined) | undefined
    if (typeof entry !== 'function') {
      engine.stopped(4, 0, 0)
      continue
    }
    let how: number
    try {
      let frames: Uint8Array | null = null
      if (of.stops === null) entry()
      else {
        const ended = await of.stops.calls.run(of.from === null ? { entry, args: [...of.entry ?? []] } : of.stops.instances.frames.unpackFrames(of.from, name)!.bytes, begun => begun)
        if ('frames' in ended) frames = ended.frames
      }
      if (frames === null) {
        // A program that used more than it had and then returned ran out of it
        how = (global(of, WASM_FUEL_GLOBAL_EXPORT).value as bigint) < 0n ? 1 : of.entry !== null && of.others.size > 0 ? 5 : 0
      } else {
        of.from = frames
        how = of.how
        global(of, WASM_DEPTH_GLOBAL_EXPORT).value = 0
      }
    } catch (error) {
      if (error instanceof Unwind) how = 2
      else if (error instanceof WebAssembly.RuntimeError || error instanceof RangeError) how = 1
      else throw error
    }
    // A thread that ended leaves nothing behind
    if (how === 5) of.tid = 0
    engine.stopped(how, how !== 1 ? 0 : outOfFrames(of.exports) ? MOST_DEPTH + 1 : global(of, WASM_DEPTH_GLOBAL_EXPORT).value as number, how === 1 ? global(of, WASM_GROW_REFUSED_GLOBAL_EXPORT).value as number : 0)
  }
  if (engine.finish() !== 0) return failed()
  return { ...JSON.parse(said()) as { run: string; leaves: string[]; output: string; reads: string }, calls, steps }
}
