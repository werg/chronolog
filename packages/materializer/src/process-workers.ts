/**
 * Processes of a one-shot run that compute in workers (docs/FASTER_PROGRAMS.md, "At the same time, with the same result").
 *
 * Between two host calls a process works on its own memory and nothing else, so it may do that while others run.
 * Its host calls stay with the scheduler (`runJob`), which answers each in the process's turn. The worker has the
 * instance; it sends the bytes a call may touch along with it, and gets those back that the call changed. Which device
 * has workers, and how fast they are, shows in no result.
 */
import { instantiateWasm, perfCount } from '@chronolog/canonical'
import { computePoolCap, type ComputeEnvironment } from '@chronolog/kernel'
import { PROCESS_TURN_FUEL } from './process-schedule.js'
import { copyImage, imageOf, writtenPages, type ProcessImage } from './process-image.js'
import type { ReducerWorkerEndpoint } from './reducer-host.js'
import type { ReducerWorkerPort } from './reducer-worker.js'
import { outOfFrames, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT } from './wasm-instrumentation.js'
import { openForkBuild } from './wasm-fork-build.js'
import { librariesAway, librariesOf, type OpenLibrary } from './process-libraries.js'
import { DYNAMIC_LINK_FUNCTIONS } from './wasm-dynamic-linking.js'
import { canPause, pausable } from './wasm-paused-reads.js'
import { CALL_STOPS, PAUSE_MODULE, PAUSE_SLICE } from './wasm-pausing.js'
import { readGlobals, StoppableCalls, StoppableInstances, writeGlobals } from './wasm-stoppable-calls.js'

/** Bytes of a program's memory, and where they lie. */
type Placed = readonly [at: number, bytes: Uint8Array]
type Arg = number | bigint

/** What a worker says of its process. `used`: the fuel since it last said something. `size`: of the memory, in bytes. */
export type AwayMessage = { readonly used: bigint; readonly size: number } & (
  /** A turn is over here, if the process began one where its last one ended. */
  | { readonly t: 'cut'; readonly waits: boolean }
  | { readonly t: 'call'; readonly module: string; readonly name: string; readonly args: readonly Arg[]; readonly memory: readonly Placed[] }
  /** It stopped at the call it had made, as it was told: what it needs to go on elsewhere, where it makes that call again. */
  | { readonly t: 'home'; readonly frames: Uint8Array; readonly image: ProcessImage }
  | { readonly t: 'returned' }
  | { readonly t: 'trapped'; readonly message: string; readonly depth: number; readonly growRefused: number; readonly outOfFrames: boolean }
)
type FromWorker = AwayMessage | { readonly t: 'ready' } | { readonly t: 'free' } | { readonly t: 'failed'; readonly message: string }

type ToWorker =
  /** `programs`: its own and then its libraries, each `opened` unless the worker has it. */
  | { readonly t: 'start'; readonly programs: readonly { readonly key: string; readonly opened: { readonly build: Uint8Array; readonly module: WebAssembly.Module } | null }[]; readonly frames: Uint8Array; readonly image: ProcessImage; readonly fuel: bigint }
  | { readonly t: 'answer'; readonly result: Arg | undefined; readonly memory: readonly Placed[]; readonly charged: AwayCharge }
  | { readonly t: 'home' }
  | { readonly t: 'end' }

/** The fuel a call cost. `turn`: the process waited there, and after `before` of it began a new turn. */
export interface AwayCharge { readonly before: bigint; readonly turn: boolean; readonly after: bigint }

/** How many turns a worker may be ahead before it waits for the scheduler. */
const TURNS_AHEAD = 32
/** What a call changed goes back in pieces of this size. */
const PIECE = 4096

type Places = readonly (readonly [at: number, length: number])[]
type Touched = (args: readonly number[], memory: DataView) => Places
const at = (i: number, length: number): Touched => args => [[args[i]!, length]]
const path = (...pairs: readonly number[]): Touched => args => pairs.map(i => [args[i]!, args[i + 1]!])
const all = (...parts: readonly Touched[]): Touched => (args, memory) => parts.flatMap(part => part(args, memory))
const none: Touched = () => []
/** The list of buffers at argument 1, and the buffers. */
const buffers: Touched = (args, memory) => {
  const list = args[1]! >>> 0, length = (args[2]! >>> 0) * 8, places: [number, number][] = [[list, length]]
  for (let i = list; i < list + length && i + 8 <= memory.byteLength; i += 8) places.push([memory.getUint32(i, true), memory.getUint32(i + 4, true)])
  return places
}

/**
 * The places in a program's memory that a call may read or write. Of a call that is not here the scheduler gets
 * the whole memory, which is right for every call and slow: those that programs make while they compute are here.
 */
const TOUCHED: Readonly<Record<string, Readonly<Record<string, Touched>>>> = {
  wasi_snapshot_preview1: {
    clock_res_get: at(1, 8), clock_time_get: at(2, 8), random_get: path(0), proc_exit: none, sched_yield: none,
    fd_read: all(buffers, at(3, 4)), fd_write: all(buffers, at(3, 4)), fd_pread: all(buffers, at(4, 4)), fd_pwrite: all(buffers, at(4, 4)),
    fd_close: none, fd_sync: none, fd_datasync: none, fd_advise: none, fd_allocate: none, fd_renumber: none, fd_seek: at(3, 8), fd_tell: at(1, 8),
    fd_fdstat_get: at(1, 24), fd_fdstat_set_flags: none, fd_prestat_get: at(1, 8), fd_prestat_dir_name: path(1), fd_readdir: all(path(1), at(4, 4)),
    fd_filestat_get: at(1, 64), fd_filestat_set_size: none, fd_filestat_set_times: none,
    path_open: all(path(2), at(8, 4)), path_filestat_get: all(path(2), at(4, 64)), path_filestat_set_times: path(2), path_create_directory: path(1),
    path_remove_directory: path(1), path_unlink_file: path(1), path_rename: path(1, 4), path_symlink: path(0, 3), path_readlink: all(path(1, 3), at(5, 4)),
    poll_oneoff: args => [[args[0]!, (args[2]! >>> 0) * 48], [args[1]!, (args[2]! >>> 0) * 32], [args[3]!, 4]],
  },
  // Made at home
  env: Object.fromEntries(Object.keys(DYNAMIC_LINK_FUNCTIONS).map(name => [name, none])),
  wasi_ext: {
    fd_stat: at(1, 68), path_stat: all(path(2), at(4, 68)), path_chmod: path(1), fd_chmod: none, pipe: at(0, 8), dup2: none, waitpid: args => [[args[1]!, args[0] === -1 ? 8 : 4]], proc_ids: at(0, 8), proc_kill: none, sig_catch: none, fd_lock: none, futex_wait: none, futex_wake: none, sig_next: at(0, 4),
    sock_accept: at(1, 4), sock_send: all(path(1), path(4), at(6, 4)), sock_recv: all(path(1), path(4), at(6, 12)),
  },
}

/** `places` as they lie within a memory of `size` bytes, none twice. */
function within(places: Places, size: number): [number, number][] {
  const sorted = places.map(([from, length]): [number, number] => [from >>> 0, Math.min(size, (from >>> 0) + (length >>> 0))])
    .filter(([from, to]) => from < to).sort((a, b) => a[0] - b[0])
  const out: [number, number][] = []
  for (const [from, to] of sorted) {
    const last = out.at(-1)
    if (last !== undefined && from <= last[1]) last[1] = Math.max(last[1], to)
    else out.push([from, to])
  }
  return out
}

/** What a call of the program's may touch, copied out of its memory. */
export function touchedBy(module: string, name: string, args: readonly Arg[], memory: Uint8Array): Placed[] {
  const places = TOUCHED[module]?.[name]
  const view = new DataView(memory.buffer, memory.byteOffset, memory.byteLength)
  return within(places === undefined ? [[0, memory.length]] : places(args.map(Number), view), memory.length).map(([from, to]) => [from, memory.slice(from, to)])
}

/** Of the places in `sent`, the pieces that are not in `memory` as they were sent. */
export function changedIn(sent: readonly Placed[], memory: Uint8Array): Placed[] {
  const changed: Placed[] = []
  for (const [from, bytes] of sent) for (let i = 0; i < bytes.length; i += PIECE) {
    const end = Math.min(bytes.length, i + PIECE)
    let same = i
    while (same < end && bytes[same] === memory[from + same]) same++
    if (same < end) changed.push([from + same, memory.slice(from + same, from + end)])
  }
  return changed
}

// ---- the scheduler's side

/** The calls that need the process's instance itself. */
export const madeAtHome = (name: string): boolean => name === 'fork' || name === 'thread_start' || name === 'map_shared' || Object.hasOwn(DYNAMIC_LINK_FUNCTIONS, name)
/** The calls at which a process can come home: where any program may stop and then makes its call again. */
export const comesHomeAt = (name: string): boolean => ['fd_read', 'fd_write', 'poll_oneoff', 'waitpid', 'sock_accept', 'sock_send', 'sock_recv'].includes(name) || madeAtHome(name)

/** The device lost a worker or a process in it. The run is made again without workers: they never decide what it gives. */
export class AwayLostError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(`WASI_PROCESS_WORKER_LOST:${message}`, options)
    this.name = 'AwayLostError'
  }
}

export interface AwayStart {
  /** Names the build: a worker that has opened it is not sent it again. */
  readonly key: string
  readonly build: Uint8Array
  /** The build, compiled: an engine gives a worker the code it has. */
  readonly module: WebAssembly.Module
  /** The libraries it has loaded, in that order. */
  readonly libraries: readonly OpenLibrary[]
  readonly frames: Uint8Array
  /** The worker has it from then on. */
  readonly image: ProcessImage
  /** At least what the process may still use. */
  readonly fuel: bigint
}

/** A process whose instance a worker has. */
export interface AwayProcess {
  /** The next thing it said, once it has: `arrival` ends then. */
  next(): AwayMessage | undefined
  arrival(): Promise<void>
  answer(result: Arg | undefined, memory: readonly Placed[], charged: AwayCharge): void
  /** At a call: it is to stop there and come `home`. */
  home(): void
  /** Nothing of it is wanted any more. */
  end(): void
}

export interface ProcessWorkers {
  /** Whether one could take a process now. If none could but the device has room for one more, that starts. */
  free(): boolean
  /** Ends once what workers that are starting have said is heard. Null if none is. */
  heard(): Promise<void> | null
  /** Takes the process, or null when every worker has one. */
  take(start: AwayStart): AwayProcess | null
  close(): void
}

export interface ProcessWorkersOptions {
  readonly environment?: ComputeEnvironment
  /** The most workers, of those that the device can run beside the thread that asks (none on a phone). */
  readonly most?: number
  /** How long a worker with nothing to do is kept, in milliseconds. */
  readonly idleMs?: number
}

const IDLE_MS = 30_000

interface HeldWorker {
  readonly endpoint: ReducerWorkerEndpoint
  /** The builds it has opened. */
  readonly builds: Set<string>
  serve: ((message: FromWorker) => void) | null
  fail: ((error: Error) => void) | null
  /** Ends it when it had nothing to do for long. */
  idle: ReturnType<typeof setTimeout> | undefined
}

/** The next turn of the event loop. */
const nextTurn = (): Promise<void> => new Promise(resolve => {
  const { port1, port2 } = new MessageChannel()
  port1.onmessage = () => { port1.close(); resolve() }
  port2.postMessage(null)
})

export function createProcessWorkers(spawn: () => ReducerWorkerEndpoint, options: ProcessWorkersOptions = {}): ProcessWorkers {
  const cap = canPause() ? Math.min(options.most ?? Infinity, computePoolCap(options.environment) - 1) : 0
  const idle: HeldWorker[] = [], every = new Set<HeldWorker>(), { idleMs = IDLE_MS } = options
  let starting = 0
  const drop = (worker: HeldWorker): void => {
    if (!every.delete(worker)) return
    const i = idle.indexOf(worker)
    if (i >= 0) idle.splice(i, 1)
    clearTimeout(worker.idle)
    worker.serve = worker.fail = null
    worker.endpoint.setBusy?.(false)
    void Promise.resolve(worker.endpoint.terminate()).catch(() => undefined)
  }
  const rest = (worker: HeldWorker): void => {
    worker.serve = worker.fail = null
    worker.endpoint.setBusy?.(false)
    idle.push(worker)
    worker.idle = setTimeout(() => { drop(worker) }, idleMs)
    ;(worker.idle as { unref?: () => void }).unref?.()
  }
  const start = (): void => {
    const worker: HeldWorker = { endpoint: spawn(), builds: new Set(), serve: null, fail: null, idle: undefined }
    const begun = (): void => { starting--; worker.serve = worker.fail = null }
    starting++
    worker.serve = () => { begun(); rest(worker) }
    worker.fail = begun
    every.add(worker)
    worker.endpoint.onError(error => {
      const { fail } = worker
      drop(worker)
      fail?.(error)
    })
    worker.endpoint.onMessage(raw => { worker.serve?.(raw as FromWorker) })
  }
  return {
    free() {
      if (idle.length > 0) return true
      if (starting === 0 && every.size < cap) start()
      return false
    },
    heard: () => starting === 0 ? null : nextTurn(),
    take({ key, build, module, libraries, frames, image, fuel }) {
      const worker = idle.pop()
      if (worker === undefined) return null
      clearTimeout(worker.idle)
      const said: AwayMessage[] = []
      let failed: Error | null = null, wake: (() => void) | null = null, over = false, waits = false, settled = false
      const post = (message: ToWorker, transfer?: readonly ArrayBuffer[]): void => { worker.endpoint.postMessage(message, transfer) }
      const told = (): void => { const w = wake; wake = null; w?.() }
      worker.endpoint.setBusy?.(true)
      worker.fail = error => { failed = error; told() }
      worker.serve = message => {
        if (message.t === 'ready') return
        if (message.t === 'free') { rest(worker); return }
        if (message.t === 'failed') { failed = new Error(message.message); drop(worker); told(); return }
        waits = message.t === 'call' || message.t === 'cut' && message.waits
        settled = message.t === 'returned' || message.t === 'trapped' || message.t === 'home'
        if (over) return
        said.push(message)
        told()
      }
      const sent = [{ key, build, module }, ...libraries].map(b => {
        const known = worker.builds.has(b.key)
        worker.builds.add(b.key)
        return { key: b.key, opened: known ? null : { build: b.build, module: b.module } }
      })
      post({ t: 'start', programs: sent, frames, image, fuel }, [image.memory.buffer as ArrayBuffer])
      perfCount('wasi-proc-v3.process-away')
      return {
        next() {
          const message = said.shift()
          if (message === undefined && failed !== null) throw new AwayLostError(failed.message, { cause: failed })
          return message
        },
        arrival: () => said.length > 0 || failed !== null ? Promise.resolve() : new Promise(resolve => { wake = resolve }),
        answer(result, memory, charged) { waits = false; post({ t: 'answer', result, memory, charged }) },
        home() { waits = false; post({ t: 'home' }) },
        end() {
          if (over) return
          over = true
          // One that waits, or has nothing left to do, is free at once. One that computes cannot be told to stop.
          if (waits) post({ t: 'end' })
          else if (!settled) drop(worker)
        },
      }
    },
    close() { for (const worker of [...every]) drop(worker) },
  }
}

// ---- the worker's side

/** Its process is not wanted any more. */
class EndedError extends Error {}

/** Runs the processes it is given, one at a time. */
export function serveProcessWorker(port: ReducerWorkerPort): void {
  const programs = new Map<string, OpenLibrary & { imagePages?: readonly number[] }>()
  let hear: ((message: ToWorker) => void) | null = null
  const post = (message: FromWorker, transfer?: readonly ArrayBuffer[]): void => { port.postMessage(message, transfer) }

  const run = async ({ programs: sent, frames, image, fuel }: Extract<ToWorker, { t: 'start' }>): Promise<void> => {
    const [entry, ...libraries] = sent.map(({ key, opened }) => {
      let found = programs.get(key)
      if (found === undefined) {
        const form = opened === null ? null : openForkBuild(opened.build)
        if (form === null) throw new Error('WASI_PROCESS_WORKER_BUILD')
        programs.set(key, found = { key, ...opened!, program: form.program })
      }
      return found
    }) as [OpenLibrary & { imagePages?: readonly number[] }, ...OpenLibrary[]]
    const { module } = entry
    const global = (name: string): WebAssembly.Global => exports[name] as WebAssembly.Global
    const size = (): number => memory.buffer.byteLength
    let mark = fuel, turns = 0, home = false
    /** The fuel used since it was last asked. */
    const used = (): bigint => {
      const now = global(WASM_FUEL_GLOBAL_EXPORT).value as bigint, spent = mark - now
      mark = now
      return spent
    }
    const beginTurn = (): void => {
      const left = global(WASM_FUEL_GLOBAL_EXPORT).value as bigint, turn = BigInt(PROCESS_TURN_FUEL)
      global(PAUSE_SLICE).value = left > turn ? left - turn : -1n
    }
    const ask = (message: FromWorker): Promise<ToWorker> => new Promise(resolve => {
      hear = resolve
      post(message, message.t === 'call' ? message.memory.map(([, bytes]) => bytes.buffer as ArrayBuffer) : [])
    })
    const call = (module: string, name: string) => async (...args: Arg[]): Promise<Arg | undefined> => {
      const reply = await ask({ t: 'call', module, name, args, memory: touchedBy(module, name, args, new Uint8Array(memory.buffer)), used: used(), size: size() })
      if (reply.t === 'home') { home = calls.stopping = true; return CALL_STOPS }
      if (reply.t !== 'answer') throw new EndedError()
      turns = 0
      const bytes = new Uint8Array(memory.buffer)
      for (const [at, changed] of reply.memory) bytes.set(changed, at)
      const { before, turn, after } = reply.charged, counter = global(WASM_FUEL_GLOBAL_EXPORT)
      counter.value = mark -= before
      if (turn) beginTurn()
      counter.value = mark -= after
      return reply.result
    }
    const poll = async (): Promise<number> => {
      if (home) return -1
      const stops = (global(WASM_FUEL_GLOBAL_EXPORT).value as bigint) <= (global(PAUSE_SLICE).value as bigint)
      if (!stops) return 0
      const waits = ++turns % TURNS_AHEAD === 0, message: AwayMessage = { t: 'cut', waits, used: used(), size: size() }
      if (!waits) post(message)
      else if ((await ask(message)).t !== 'answer') throw new EndedError()
      beginTurn()
      return 0
    }
    const Suspending = (WebAssembly as unknown as { readonly Suspending: new (call: (...args: never[]) => Promise<unknown>) => WebAssembly.ImportValue }).Suspending
    const imports: Record<string, WebAssembly.ModuleImports> = {}
    for (const { module: from, name, kind } of WebAssembly.Module.imports(module)) {
      if (kind !== 'function') throw new Error(`WASI_PROCESS_WORKER_IMPORT:${from}.${name}`)
      ;(imports[from] ??= {})[name] = from === PAUSE_MODULE && name === 'signal' ? () => 0 : new Suspending(from === PAUSE_MODULE ? poll : call(from, name))
    }
    const { exports } = instantiateWasm(module, imports), memory = exports.memory as WebAssembly.Memory
    const grow = (image.size - size()) / 65_536
    if (grow > 0) memory.grow(grow)
    copyImage(entry.imagePages ??= writtenPages(memory, size()), image, memory)
    writeGlobals(entry.program.code, exports, image.globals)
    const instances = new StoppableInstances(entry.program, exports, imports, image.libraries !== undefined), calls = new StoppableCalls(instances)
    const known = new Map(image.libraries?.state.modules.map(({ hash }, i) => [hash, libraries[i]!]))
    const linker = image.libraries === undefined ? null : librariesAway(instances, exports, known, image.libraries, imports.env ?? {})
    global(WASM_FUEL_GLOBAL_EXPORT).value = fuel
    global(WASM_DEPTH_GLOBAL_EXPORT).value = 0
    beginTurn()
    const from = instances.frames.unpackFrames(frames, '_start')?.bytes
    if (from === undefined) throw new Error('WASI_PROCESS_WORKER_FRAMES')
    try {
      const ended = await calls.run(from, pausable)
      if (!('frames' in ended)) post({ t: 'returned', used: used(), size: size() })
      else if (home) {
        const taken = imageOf(memory, { globals: readGlobals(entry.program.code, exports), ...(linker === null ? {} : { libraries: librariesOf(linker, known) }) })
        post({ t: 'home', frames: ended.frames, image: taken, used: used(), size: size() }, [taken.memory.buffer as ArrayBuffer])
      } else throw new Error('WASI_PROCESS_WORKER_STOPPED')
    } catch (error) {
      if (error instanceof EndedError) return
      if (!(error instanceof WebAssembly.RuntimeError)) throw error
      post({
        t: 'trapped', message: error.message, depth: global(WASM_DEPTH_GLOBAL_EXPORT).value as number,
        growRefused: global(WASM_GROW_REFUSED_GLOBAL_EXPORT).value as number, outOfFrames: outOfFrames(exports), used: used(), size: size(),
      })
    }
  }

  port.onMessage(raw => {
    const message = raw as ToWorker
    if (message.t !== 'start') { const h = hear; hear = null; h?.(message); return }
    run(message).then(() => { post({ t: 'free' }) }, (error: unknown) => { post({ t: 'failed', message: error instanceof Error ? error.message : String(error) }) })
  })
  post({ t: 'ready' })
}
