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
import { placesOf, placesWithin } from './wasm-call-places.js'
import { DYNAMIC_LINK_FUNCTIONS } from './wasm-dynamic-linking.js'
import { canPause, pausable } from './wasm-paused-reads.js'
import { WasmModuleRejectedError } from './wasm-reader.js'
import { CALL_STOPS, emitPausingPart, LEAVES, PAUSE_MODULE, PAUSE_SLICE, type PausingPart, type PausingWork } from './wasm-pausing.js'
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
type FromWorker = AwayMessage | { readonly t: 'emitted'; readonly part: PausingPart | null } | { readonly t: 'ready' } | { readonly t: 'free' } | { readonly t: 'failed'; readonly message: string }

type ToWorker =
  /** `programs`: its own and then its libraries, each `opened` unless the worker has it. */
  | { readonly t: 'start'; readonly programs: readonly { readonly key: string; readonly opened: { readonly build: Uint8Array; readonly module: WebAssembly.Module } | null }[]; readonly frames: Uint8Array; readonly image: ProcessImage; readonly fuel: bigint }
  | { readonly t: 'answer'; readonly result: Arg | undefined; readonly memory: readonly Placed[]; readonly charged: AwayCharge }
  | { readonly t: 'home' }
  | { readonly t: 'end' }
  /** Functions of a program to emit, while it has no process. */
  | { readonly t: 'emit'; readonly work: PausingWork }

/** The fuel a call cost. `turn`: the process waited there, and after `before` of it began a new turn. `leaves`: the call has stopped it, and its turn is over at the next place where it may stop. */
export interface AwayCharge { readonly before: bigint; readonly turn: boolean; readonly after: bigint; readonly leaves: boolean }

/** How many turns a worker may be ahead before it waits for the scheduler. */
const TURNS_AHEAD = 32
/** What a call changed goes back in pieces of this size. */
const PIECE = 4096

/** What a call of the program's may touch, copied out of its memory. */
export function touchedBy(module: string, name: string, args: readonly Arg[], memory: Uint8Array): Placed[] {
  const places = placesOf(module, name)
  const view = new DataView(memory.buffer, memory.byteOffset, memory.byteLength)
  return placesWithin(places === undefined ? [[0, memory.length]] : places(args.map(Number), view), memory.length).map(([from, to]) => [from, memory.slice(from, to)])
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
export const comesHomeAt = (name: string): boolean => ['fd_read', 'fd_write', 'poll_oneoff', 'waitpid', 'sock_accept', 'sock_send', 'sock_recv', 'sock_send_fds', 'sock_recv_fds', 'fifo_opened'].includes(name) || madeAtHome(name)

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
  /** Emits a large program's functions in all workers the device has room for and here, in the order of the works. Null when it has none, or a part is refused. */
  emit(works: readonly PausingWork[]): Promise<readonly PausingPart[] | null>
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
/** How many parts of a program a worker is given at a time: this thread may be late with the next. */
const WORKS_AHEAD = 2
/** The most workers that emit one program. More are hardly faster, and each takes a few hundred megabytes for a large one. */
const MOST_EMITTING = 6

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
  const room = Math.min(options.most ?? Infinity, computePoolCap(options.environment) - 1), cap = canPause() ? room : 0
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
  /** Told of a worker that has nothing to do, instead of it resting. */
  let wanted: ((worker: HeldWorker) => void) | null = null
  const rest = (worker: HeldWorker): void => {
    worker.serve = worker.fail = null
    if (wanted !== null) { wanted(worker); return }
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
        if (message.t === 'ready' || message.t === 'emitted') return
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
    async emit(works) {
      if (room <= 0 || wanted !== null) return null
      const parts = new Array<PausingPart | undefined>(works.length).fill(undefined), left = works.map((_, i) => i).reverse()
      let missing = works.length, refused = false, wake: (() => void) | null = null
      const told = (): void => { const w = wake; wake = null; w?.() }
      const done = (i: number, part: PausingPart | null): void => {
        if (part === null) refused = true; else { parts[i] = part; missing-- }
        told()
      }
      const employ = (worker: HeldWorker): void => {
        clearTimeout(worker.idle)
        worker.endpoint.setBusy?.(true)
        const has: number[] = []
        const more = (): void => {
          while (has.length < WORKS_AHEAD && left.length > 0 && !refused) {
            const i = left.pop()!
            has.push(i)
            worker.endpoint.postMessage({ t: 'emit', work: works[i]! } satisfies ToWorker)
          }
          if (has.length === 0) rest(worker)
        }
        // What a lost worker had is for the others
        const lost = (): void => { left.push(...has.splice(0).reverse()); told() }
        worker.fail = lost
        worker.serve = message => {
          if (message.t === 'emitted') { done(has.shift()!, message.part); more() }
          else if (message.t === 'failed') { drop(worker); lost() }
        }
        more()
      }
      wanted = worker => { if (left.length > 0 && !refused) employ(worker); else { const w = wanted; wanted = null; rest(worker); wanted = w } }
      try {
        for (const worker of idle.splice(0, MOST_EMITTING)) employ(worker)
        while (every.size < Math.min(room, MOST_EMITTING) && every.size < left.length) start()
        while (missing > 0 && !refused) {
          const i = left.pop()
          if (i !== undefined) {
            try { done(i, emitPausingPart(works[i]!)) } catch (error) {
              if (!(error instanceof WasmModuleRejectedError)) throw error
              done(i, null)
            }
            await nextTurn()
          } else await new Promise<void>(resolve => { wake = resolve })
        }
      } finally { wanted = null }
      if (refused) return null
      perfCount('wasi-proc-v3.program-emitted-elsewhere')
      return parts as PausingPart[]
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
    let mark = fuel, turns = 0, home = false, leaves = false
    /** The fuel used since it was last asked. */
    const used = (): bigint => {
      const now = global(WASM_FUEL_GLOBAL_EXPORT).value as bigint, spent = mark - now
      mark = now
      return spent
    }
    const beginTurn = (): void => {
      const left = global(WASM_FUEL_GLOBAL_EXPORT).value as bigint, turn = BigInt(PROCESS_TURN_FUEL)
      leaves = false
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
      const { before, turn, after, leaves: leaving } = reply.charged, counter = global(WASM_FUEL_GLOBAL_EXPORT)
      counter.value = mark -= before
      if (turn) beginTurn()
      counter.value = mark -= after
      if (leaving) { leaves = true; global(PAUSE_SLICE).value = LEAVES }
      return reply.result
    }
    const poll = async (): Promise<number> => {
      if (home) return -1
      const stops = (global(WASM_FUEL_GLOBAL_EXPORT).value as bigint) <= (global(PAUSE_SLICE).value as bigint)
      if (!stops) return 0
      const waits = ++turns % TURNS_AHEAD === 0 || leaves, message: AwayMessage = { t: 'cut', waits, used: used(), size: size() }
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
    if (message.t === 'emit') {
      let part: PausingPart | null = null
      try { part = emitPausingPart(message.work) } catch (error) {
        if (!(error instanceof WasmModuleRejectedError)) { post({ t: 'failed', message: error instanceof Error ? error.message : String(error) }); return }
      }
      post({ t: 'emitted', part }, part === null ? [] : [part.code.buffer as ArrayBuffer, part.marks.buffer as ArrayBuffer])
      return
    }
    if (message.t !== 'start') { const h = hear; hear = null; h?.(message); return }
    run(message).then(() => { post({ t: 'free' }) }, (error: unknown) => { post({ t: 'failed', message: error instanceof Error ? error.message : String(error) }) })
  })
  post({ t: 'ready' })
}
