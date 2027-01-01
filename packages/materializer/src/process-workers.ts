/**
 * Processes of a one-shot run that compute in workers (docs/FASTER_PROGRAMS.md, "At the same time, with the same result").
 *
 * Between two host calls a process works on its own memory and nothing else, so it may do that while others run.
 * Its host calls stay with the scheduler (`runJob`), which answers each in the process's turn. The worker has the
 * instance; it sends the bytes a call may touch along with it, and gets those back that the call changed. Which device
 * has workers, and how fast they are, shows in no result.
 */
import { bytesToHex, hashDomainSync, instantiateWasm, perfCount, takeOldest } from '@chronolog/canonical'
import { CAS_COMPRESSION_MIN_BYTES, encodeCasBody, encodeCasBodyAsync, NATIVE_POOLED_DEFLATE_MIN_BYTES, type CasCompression, type CasOffload } from '@chronolog/records'
import { computePoolCap, type ComputeEnvironment } from '@chronolog/kernel'
import { PROCESS_TURN_FUEL } from './process-schedule.js'
import { copyImage, imageOf, writtenPages, type ProcessImage } from './process-image.js'
import type { ReducerWorkerEndpoint } from './reducer-host.js'
import type { ReducerWorkerPort } from './reducer-worker.js'
import { outOfFrames, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT } from './wasm-instrumentation.js'
import { stoppableProgram } from './wasm-fork-build.js'
import { librariesAway, librariesOf, type OpenLibrary, type SentProgram } from './process-libraries.js'
import { placesOf, placesWithin } from './wasm-call-places.js'
import { DYNAMIC_LINK_FUNCTIONS } from './wasm-dynamic-linking.js'
import { canPause, pausable } from './wasm-paused-reads.js'
import { WasmModuleRejectedError } from './wasm-reader.js'
import { CALL_STOPS, emitPausingPart, LEAVES, openPausing, PAUSE_MODULE, PAUSE_SLICE, type PausingPart, type PausingWork } from './wasm-pausing.js'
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
type FromWorker = AwayMessage
  | { readonly t: 'emitted'; readonly part: PausingPart | null }
  | { readonly t: 'emittedModule'; readonly id: number; readonly bytes: Uint8Array<ArrayBuffer> | null }
  | { readonly t: 'hashedCas'; readonly id: number; readonly hashes: readonly string[] }
  | { readonly t: 'compressedCas'; readonly id: number; readonly packed: Uint8Array; readonly lengths: readonly number[] }
  | { readonly t: 'ready' }
  | { readonly t: 'free' }
  | { readonly t: 'failed'; readonly message: string }

type ToWorker =
  /** `programs`: its own and then its libraries, each `opened` unless the worker has it. */
  | { readonly t: 'start'; readonly programs: readonly { readonly key: string; readonly opened: SentProgram | null }[]; readonly frames: Uint8Array; readonly image: ProcessImage; readonly fuel: bigint }
  | { readonly t: 'answer'; readonly result: Arg | undefined; readonly memory: readonly Placed[]; readonly charged: AwayCharge }
  | { readonly t: 'home' }
  | { readonly t: 'end' }
  /** Functions of a program to emit, while it has no process. */
  | { readonly t: 'emit'; readonly work: PausingWork }
  /** Emit a complete module variant from `prepared` data off-thread. */
  | { readonly t: 'emitModule'; readonly id: number; readonly prepared: Uint8Array; readonly pages: boolean; readonly exactTrap: boolean; readonly importMemory: boolean }
  /** Hash packed canonical CAS nodes off-thread, transferring one contiguous buffer. */
  | { readonly t: 'hashCas'; readonly id: number; readonly packed: Uint8Array; readonly lengths: readonly number[] }
  /** Compress packed canonical CAS nodes off-thread, transferring buffers both ways. */
  | { readonly t: 'compressCas'; readonly id: number; readonly packed: Uint8Array; readonly lengths: readonly number[]; readonly compression: CasCompression }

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
export const comesHomeAt = (name: string): boolean => ['fd_read', 'fd_write', 'poll_oneoff', 'waitpid', 'sock_accept', 'sock_send', 'sock_recv', 'sock_send_fds', 'sock_recv_fds', 'fifo_opened', 'epoll_wait'].includes(name) || madeAtHome(name)

/** The device lost a worker or a process in it. The run is made again without workers: they never decide what it gives. */
export class AwayLostError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(`WASI_PROCESS_WORKER_LOST:${message}`, options)
    this.name = 'AwayLostError'
  }
}

export interface AwayStart extends SentProgram {
  /** Names the build: a worker that has opened it is not sent it again. */
  readonly key: string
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
  /** Emit a complete continuation module variant off-thread (Part B/C). Returns null when no worker is available. */
  emitModule(prepared: Uint8Array, variant: { readonly pages: boolean; readonly exactTrap: boolean; readonly importMemory: boolean }): Promise<Uint8Array<ArrayBuffer> | null>
  /** Hash canonical CAS node encodings off-thread with zero-copy buffer handoff. Returns null when no worker is available. */
  hashCas(items: readonly Uint8Array[]): Promise<readonly string[] | null>
  /** Compress canonical CAS node encodings off-thread with transferable buffers. Returns null when no worker is available. */
  compressCas(items: readonly Uint8Array[], compression: CasCompression): Promise<readonly Uint8Array[] | null>
  /** A `CasOffload` adapter backed by this worker pool. */
  casOffload(): CasOffload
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
/**
 * The least a hash or compression batch is that another worker starts for: one holds tens of megabytes and takes tens of
 * milliseconds to start, and every thread with a store has its own. Smaller batches go to one that is there, or stay here.
 */
const WORTH_A_WORKER_BYTES = 2 * 1024 * 1024

/** Most compiled programs kept on a single process worker before LRU eviction. */
const WORKER_PROGRAMS_LIMIT = 32

interface HeldWorker {
  readonly endpoint: ReducerWorkerEndpoint
  /** The builds it has opened, in LRU order (capped in lockstep with `serveProcessWorker`). */
  readonly builds: Map<string, 1>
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
    // With none starting, the next to rest may be a process's, and that one may run for long
    if (starting === 0) for (const waiter of utilityWaiters.splice(0)) waiter(null)
  }
  /** Told of a worker that has nothing to do, instead of it resting. */
  let wanted: ((worker: HeldWorker) => void) | null = null
  const utilityWaiters: ((worker: HeldWorker | null) => void)[] = []
  let closed = false
  let nextUtilityId = 1
  const rest = (worker: HeldWorker): void => {
    worker.serve = worker.fail = null
    if (wanted !== null) { wanted(worker); return }
    const waiter = utilityWaiters.shift()
    if (waiter !== undefined) { waiter(worker); return }
    worker.endpoint.setBusy?.(false)
    idle.push(worker)
    worker.idle = setTimeout(() => { drop(worker) }, idleMs)
    ;(worker.idle as { unref?: () => void }).unref?.()
  }
  /**
   * A worker with nothing to do, or null: the caller then does its work itself. A busy one is never waited for, since its
   * process may run for long, and what waits for this is often a step. `boot`: work of seconds waits for one that starts.
   */
  const acquireUtility = (boot: boolean, grow: boolean): Promise<HeldWorker | null> => {
    if (closed || room <= 0) return Promise.resolve(null)
    const worker = idle.pop()
    if (worker !== undefined) { clearTimeout(worker.idle); return Promise.resolve(worker) }
    if (grow && every.size < room) start()
    if (!boot || starting === 0) return Promise.resolve(null)
    return new Promise<HeldWorker | null>(resolve => { utilityWaiters.push(resolve) })
  }
  const runUtility = async <T extends FromWorker>(
    build: (id: number) => { readonly message: ToWorker; readonly transfer?: readonly ArrayBuffer[] },
    expectType: T['t'],
    boot = false,
    grow = true,
  ): Promise<T | null> => {
    const worker = await acquireUtility(boot, grow)
    if (worker === null) return null
    const id = nextUtilityId++
    const { message, transfer } = build(id)
    worker.endpoint.setBusy?.(true)
    return new Promise<T | null>(resolve => {
      let settled = false
      const finish = (value: T | null): void => {
        if (settled) return
        settled = true
        resolve(value)
      }
      worker.fail = () => { finish(null) }
      worker.serve = reply => {
        if (reply.t === expectType && 'id' in reply && reply.id === id) {
          rest(worker)
          finish(reply as T)
        } else if (reply.t === 'failed') {
          drop(worker)
          finish(null)
        }
      }
      try { worker.endpoint.postMessage(message, transfer) } catch { drop(worker); finish(null) }
    })
  }
  /** How many of the workers with nothing to do a batch is split over; one more is started for the next batch. */
  const shardsFor = (items: number, bytes: number): number => {
    if (items < 16 || bytes < 128 * 1024) return 1
    if (bytes >= WORTH_A_WORKER_BYTES && every.size < Math.min(room, 4)) start()
    return Math.max(1, Math.min(4, idle.length))
  }
  const sent = (id: number, items: readonly Uint8Array[]): { readonly message: ToWorker; readonly transfer: readonly ArrayBuffer[] } => {
    let bytes = 0
    const lengths = new Array<number>(items.length)
    for (let i = 0; i < items.length; i++) { lengths[i] = items[i]!.byteLength; bytes += lengths[i]! }
    const packed = new Uint8Array(bytes)
    let at = 0
    for (const item of items) { packed.set(item, at); at += item.byteLength }
    return { message: { t: 'hashCas', id, packed, lengths }, transfer: [packed.buffer] }
  }
  const start = (): void => {
    const worker: HeldWorker = { endpoint: spawn(), builds: new Map(), serve: null, fail: null, idle: undefined }
    const begun = (): void => { starting--; worker.serve = worker.fail = null }
    starting++
    worker.serve = () => { begun(); rest(worker) }
    worker.fail = () => {
      begun()
      // Those waiting for it do their work themselves
      for (const waiter of utilityWaiters.splice(0)) waiter(null)
    }
    every.add(worker)
    worker.endpoint.onError(error => {
      const { fail } = worker
      drop(worker)
      fail?.(error)
    })
    worker.endpoint.onMessage(raw => { worker.serve?.(raw as FromWorker) })
  }
  const workers: ProcessWorkers = {
    free() {
      if (idle.length > 0) return true
      if (closed) return false
      if (starting === 0 && every.size < cap) start()
      return false
    },
    heard: () => starting === 0 ? null : nextTurn(),
    take({ libraries, frames, image, fuel, ...program }) {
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
        if (message.t === 'ready' || message.t === 'emitted' || message.t === 'emittedModule' || message.t === 'hashedCas' || message.t === 'compressedCas') return
        if (message.t === 'free') { rest(worker); return }
        if (message.t === 'failed') { failed = new Error(message.message); drop(worker); told(); return }
        waits = message.t === 'call' || message.t === 'cut' && message.waits
        settled = message.t === 'returned' || message.t === 'trapped' || message.t === 'home'
        if (over) return
        said.push(message)
        told()
      }
      const active = new Set([program, ...libraries].map(p => p.key))
      const sent = [program, ...libraries].map(({ key, source, exactTraps = false, module }) => {
        const known = worker.builds.has(key)
        worker.builds.delete(key)
        worker.builds.set(key, 1)
        return { key, opened: known ? null : { source, exactTraps, module } }
      })
      while (worker.builds.size > Math.max(WORKER_PROGRAMS_LIMIT, active.size)) {
        const oldest = worker.builds.keys().next().value as string
        if (active.has(oldest)) break
        worker.builds.delete(oldest)
      }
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
      if (closed || room <= 0 || wanted !== null) return null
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
    async emitModule(prepared, variant) {
      if (closed || room <= 0) return null
      const reply = await runUtility<Extract<FromWorker, { t: 'emittedModule' }>>(
        id => ({ message: { t: 'emitModule', id, prepared, ...variant } }),
        'emittedModule',
        true,
      )
      if (reply === null || reply.bytes === null) return null
      perfCount('wasi-proc-v3.module-emitted-elsewhere')
      return reply.bytes
    },
    async hashCas(items) {
      if (closed || room <= 0 || items.length === 0) return null
      let total = 0
      for (const item of items) total += item.byteLength
      const shards = shardsFor(items.length, total)
      if (shards <= 1) {
        const reply = await runUtility<Extract<FromWorker, { t: 'hashedCas' }>>(
          id => sent(id, items),
          'hashedCas', false, total >= WORTH_A_WORKER_BYTES,
        )
        if (reply === null || reply.hashes.length !== items.length) return null
        perfCount('cas.hash.offloaded', items.length)
        return reply.hashes
      }
      const chunk = Math.ceil(items.length / shards)
      const slices: Uint8Array[][] = []
      for (let at = 0; at < items.length; at += chunk) slices.push(items.slice(at, at + chunk))
      const parts = await Promise.all(slices.map(slice => runUtility<Extract<FromWorker, { t: 'hashedCas' }>>(
        id => sent(id, slice),
        'hashedCas', false, total >= WORTH_A_WORKER_BYTES,
      )))
      if (parts.some((reply, i) => reply === null || reply.hashes.length !== slices[i]!.length)) return null
      perfCount('cas.hash.offloaded', items.length)
      return parts.flatMap(reply => reply!.hashes)
    },
    async compressCas(items, compression) {
      if (closed || room <= 0 || items.length === 0) return null
      let total = 0
      for (const item of items) total += item.byteLength
      const runSlice = async (slice: readonly Uint8Array[]): Promise<Uint8Array[] | null> => {
        let bytes = 0
        const lengths = new Array<number>(slice.length)
        for (let i = 0; i < slice.length; i++) { lengths[i] = slice[i]!.byteLength; bytes += lengths[i]! }
        const packed = new Uint8Array(bytes)
        let at = 0
        for (const item of slice) { packed.set(item, at); at += item.byteLength }
        const reply = await runUtility<Extract<FromWorker, { t: 'compressedCas' }>>(
          id => ({ message: { t: 'compressCas', id, packed, lengths, compression }, transfer: [packed.buffer] }),
          'compressedCas', false, total >= WORTH_A_WORKER_BYTES,
        )
        if (reply === null || reply.lengths.length !== slice.length) return null
        const out = new Array<Uint8Array>(slice.length)
        let pos = 0
        for (let i = 0; i < reply.lengths.length; i++) {
          const len = reply.lengths[i]!
          // Each its own: a store keeps what it is given, and a view would keep all of them
          out[i] = reply.packed.slice(pos, pos + len)
          pos += len
        }
        return out
      }
      const shards = shardsFor(items.length, total)
      if (shards <= 1) {
        const out = await runSlice(items)
        if (out === null) return null
        perfCount('cas.compress.offloaded', items.length)
        return out
      }
      const chunk = Math.ceil(items.length / shards)
      const slices: Uint8Array[][] = []
      for (let at = 0; at < items.length; at += chunk) slices.push(items.slice(at, at + chunk))
      const parts = await Promise.all(slices.map(runSlice))
      if (parts.some(p => p === null)) return null
      perfCount('cas.compress.offloaded', items.length)
      return parts.flat() as Uint8Array[]
    },
    casOffload() {
      // Below this a message costs more than the work
      const worth = (count: number, bytes: number): boolean => count >= 8 || bytes >= 32 * 1024
      type Asked = { readonly plain: Uint8Array; readonly done: (body: Uint8Array) => void; readonly failed: (error: unknown) => void }
      const asked = new Map<CasCompression, Asked[]>()
      const send = async (compression: CasCompression): Promise<void> => {
        const batch = asked.get(compression)!
        asked.delete(compression)
        const plains = batch.map(one => one.plain)
        const bodies = worth(batch.length, plains.reduce((sum, plain) => sum + plain.byteLength, 0))
          ? await workers.compressCas(plains, compression).catch(() => null) : null
        batch.forEach(({ plain, done, failed }, i) => {
          if (bodies !== null) done(bodies[i]!)
          else encodeCasBodyAsync(plain, compression).then(done, failed)
        })
      }
      return {
        hashNodes: async items => worth(items.length, items.reduce((sum, item) => sum + item.byteLength, 0)) ? workers.hashCas(items) : null,
        encode: (plain, compression) => {
          // Larger ones have a thread of their own already (`encodeCasBodyAsync`), smaller ones are not compressed
          if (compression === 'none' || plain.byteLength < CAS_COMPRESSION_MIN_BYTES || plain.byteLength >= NATIVE_POOLED_DEFLATE_MIN_BYTES) return undefined
          return new Promise((done, failed) => {
            let batch = asked.get(compression)
            if (batch === undefined) {
              asked.set(compression, batch = [])
              // After whoever asks alongside, those that one read of a store wakes included. Never a timer: a lone
              // write that waits for its own would be held up by it each time
              queueMicrotask(() => void send(compression))
            }
            batch.push({ plain, done, failed })
          })
        },
      }
    },
    close() {
      closed = true
      while (utilityWaiters.length > 0) utilityWaiters.shift()!(null)
      for (const worker of [...every]) {
        // What still waits for its answer is told there is none
        const { fail } = worker
        drop(worker)
        fail?.(new Error('PROCESS_WORKERS_CLOSED'))
      }
    },
  }
  return workers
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
    const active = new Set(sent.map(({ key }) => key))
    const [entry, ...libraries] = sent.map(({ key, opened }) => {
      let found = programs.get(key)
      if (found === undefined) {
        if (opened === null) throw new Error('WASI_PROCESS_WORKER_BUILD')
        found = { key, ...opened, program: stoppableProgram(opened.source, opened.exactTraps) }
      } else {
        programs.delete(key)
      }
      programs.set(key, found)
      return found
    }) as [OpenLibrary & { imagePages?: readonly number[] }, ...OpenLibrary[]]
    while (programs.size > Math.max(WORKER_PROGRAMS_LIMIT, active.size)) {
      const oldest = programs.keys().next().value as string
      if (active.has(oldest)) break
      takeOldest(programs)
    }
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
    if (message.t === 'emitModule') {
      let bytes: Uint8Array<ArrayBuffer> | null
      try {
        bytes = openPausing(message.prepared, message.pages ? 'checked' : undefined, message.exactTrap, message.importMemory).emit()
      } catch {
        bytes = null
      }
      post({ t: 'emittedModule', id: message.id, bytes }, bytes === null ? [] : [bytes.buffer])
      return
    }
    if (message.t === 'hashCas') {
      const hashes = new Array<string>(message.lengths.length)
      let at = 0
      for (let i = 0; i < message.lengths.length; i++) {
        const len = message.lengths[i]!
        hashes[i] = bytesToHex(hashDomainSync('cas', message.packed.subarray(at, at + len)))
        at += len
      }
      post({ t: 'hashedCas', id: message.id, hashes })
      return
    }
    if (message.t === 'compressCas') {
      const results = new Array<Uint8Array>(message.lengths.length)
      let at = 0, total = 0
      for (let i = 0; i < message.lengths.length; i++) {
        const len = message.lengths[i]!, slice = message.packed.subarray(at, at + len)
        at += len
        const encoded = encodeCasBody(slice, message.compression)
        results[i] = encoded
        total += encoded.byteLength
      }
      const packed = new Uint8Array(total), lengths = new Array<number>(results.length)
      let pos = 0
      for (let i = 0; i < results.length; i++) {
        const buf = results[i]!
        packed.set(buf, pos)
        lengths[i] = buf.byteLength
        pos += buf.byteLength
      }
      post({ t: 'compressedCas', id: message.id, packed, lengths }, [packed.buffer])
      return
    }
    if (message.t !== 'start') { const h = hear; hear = null; h?.(message); return }
    run(message).then(() => { post({ t: 'free' }) }, (error: unknown) => { post({ t: 'failed', message: error instanceof Error ? error.message : String(error) }) })
  })
  post({ t: 'ready' })
}
