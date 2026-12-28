/**
 * Which process of a job runs next, and what its processes wait for (docs/FASTER_PROGRAMS.md, "A job and its processes";
 * modelled in `specs/tla/ProcessSchedule.tla`).
 *
 * Every scheduling decision runs in the single Rust implementation (`proofs/system/core/src/schedule.rs`),
 * compiled into `wasm-passes.wasm` (`wasm-passes.ts`). This file keeps only the TypeScript types,
 * the `RunTime` clock helper, and the external pipe chunk storage (`Uint8Array | StoredBytes`).
 */
import { decodeUtf8, joinBytes, utf8 } from '@chronolog/canonical'
import {
  type RustSchedHandle,
  rustSchedBuf,
  rustSchedDrop,
  rustSchedExec,
  rustSchedNew,
  rustSchedQuery,
  rustSchedRestore,
} from './wasm-passes.js'

/** The fuel of one turn, after which a process lets the others go on. */
export const PROCESS_TURN_FUEL = 100_000_000
export const PROCESS_PIPE_CAPACITY = 65_536
/** The work that stands for a second, on the clocks and in a wait with a time limit. */
export const PROCESS_WORK_PER_SECOND = 1_500_000_000
/** So much work, in nanoseconds. */
export const workNs = (work: number | bigint): bigint => BigInt(work) * 1_000_000_000n / BigInt(PROCESS_WORK_PER_SECOND)

/** Up to here a run's clock moves on as its processes sleep, about 34 days: further it could not count on exactly. */
const FURTHEST_SLEEP = 2 ** 52

/**
 * The time of a one-shot run, counted in work: what the run has done, and what it slept through. Where all its processes
 * wait for a time nothing is left to do until the first is due, so the clock is set to that.
 */
export class RunTime {
  #slept = 0
  constructor(private readonly used: () => number) {}
  get now(): number { return this.used() + this.#slept }
  /** The time in so many nanoseconds. */
  after(nanoseconds: bigint): number {
    const due = BigInt(this.now) + (nanoseconds * BigInt(PROCESS_WORK_PER_SECOND) + 999_999_999n) / 1_000_000_000n
    return Number(due < BigInt(Number.MAX_SAFE_INTEGER) ? due : BigInt(Number.MAX_SAFE_INTEGER))
  }
  /** Sleeps until `due`. */
  reach(due: number): void { this.#slept = Math.max(this.#slept, Math.min(due, FURTHEST_SLEEP) - this.used()) }
  /** The time that the work done takes: a CPU clock. */
  get workNs(): bigint { return workNs(this.used()) }
  /** The time since the run began. */
  get ns(): bigint { return workNs(this.now) }
}
/** What it costs a process to start another. */
export const PROCESS_START_FUEL = 1_000_000
/** A write of no more than this goes into a pipe whole or not at all. */
export const PROCESS_PIPE_ATOMIC = 4096
export const MAX_JOB_PROCS = 4096
/** The linear memories a job's processes may have together. */
export const DEFAULT_MAX_JOB_MEMORY_BYTES = 4 * 1024 * 1024 * 1024

export type PipeEndKind = 'read' | 'write'
export interface PipeEnd { readonly pipe: number; readonly end: PipeEndKind }

/** What a process waits for that no other process of its job can give it: any of these. Only a long-running job has such waits. */
export interface OutsideWait {
  readonly stdin?: true
  /** Until this time, in milliseconds. */
  readonly until?: number
  /** The answer to the HTTP request of this id. */
  readonly http?: string
  /** Anything sent to it. */
  readonly event?: true
  /** What comes by a pipe that is written to from outside (`feed`): a schedule says so by itself. */
  readonly fed?: true
  /** The same where nobody has been asked for it, and it may never come (`feed` with `news`). */
  readonly news?: true
}

export type Wait =
  | { readonly kind: 'pipe'; readonly ends: readonly PipeEnd[]; readonly room: number; readonly outside?: OutsideWait }
  /** A child, or any (-1), or any of the process group `group`: until it ends, or has `news` of these kinds. */
  | { readonly kind: 'child'; readonly pid: number; readonly group?: number; readonly news?: number }
  /** The word at this address of the process's memory, or at this place of shared memory (a string), until another thread wakes those that wait there. */
  | { readonly kind: 'futex'; readonly at: number | string; readonly outside?: OutsideWait }

export interface ProcessEnd { readonly exitCode: number; readonly signal: number | null }

/** The options of `waitpid` that ask for what happens to a child before its end. */
export const NEWS_STOPPED = 2
export const NEWS_CONTINUED = 8
/** That a child was stopped by a signal, or goes on. */
export type ProcessNews = { readonly stopped: number } | { readonly continued: true }
export const SIGCONT = 18
export const SIGSTOP = 19
/** Ctrl-Z, and what a process group in the background gets that reads from its terminal or sets it. */
export const SIGTSTP = 20
export const SIGTTIN = 21
export const SIGTTOU = 22
/** Whether that signal stops a process that does not take it itself. */
export const isStop = (signal: number): boolean => signal >= SIGSTOP && signal <= SIGTTOU

/** One process as the others see it. */
export interface ProcessAbout {
  readonly parent: number
  readonly group: number
  readonly session: number
  readonly threads: number
  readonly memory: number
  readonly end: ProcessEnd | null
  /** Runs or could, waits, is stopped, or has ended. */
  readonly state: 'R' | 'S' | 'T' | 'Z'
}

/** Bytes in a pipe that lie in the store: they are read there when somebody takes them. */
export interface StoredBytes {
  readonly byteLength: number
  subarray(from: number, to?: number): StoredBytes
  /** Copies as many as `target` takes, from the first on. */
  readInto(target: Uint8Array): void
}
export type PipeBytes = Uint8Array | StoredBytes

/**
 * The last events at a pipe, by the numbers that a `PipeBell` gave them; 0 for none. `came`: something was written, or can be read now; `room`: something
 * was read; `again`: that made it writable; `shut`: nobody holds one of its ends any more.
 */
export interface PipeEvents { came: number; room: number; again: number; shut: number }
const NO_EVENTS: Readonly<PipeEvents> = Object.freeze({ came: 0, room: 0, again: 0, shut: 0 })
/** Who hears of every event at a pipe (`LocalNetwork`, for its epolls). `ring`: the event's number, or 0 while nobody wants to know. */
export interface PipeBell {
  ring(): number
  rang(pipe: number, what: 'came' | 'room' | 'shut', again: boolean): void
}

export type SchedulePick =
  | { readonly kind: 'run'; readonly pid: number; readonly tid: number }
  /** The first process has ended, and no other can go on. */
  | ({ readonly kind: 'done' } & ProcessEnd)
  /** The first process waits for what can no longer happen. */
  | { readonly kind: 'deadlock' }
  /** Nobody goes on before something happens outside the job (`outside`). */
  | { readonly kind: 'idle' }

/** A schedule between two turns, as a checkpoint keeps it (`ProcessSchedule.snapshot`). Lists go by PID and by pipe. */
export interface ProcessScheduleState {
  readonly nextPid: number
  readonly nextPipe: number
  /** The thread that a step stopped within its turn, and what it used of that. It is the next. */
  readonly cut?: { readonly pid: number; readonly used: number }
  /** The threads that are ready, the next first. */
  readonly ready: readonly number[]
  /** With a process that has several threads: the threads that wait, the one that has for longest first. */
  readonly waiting?: readonly number[]
  readonly processes: readonly {
    readonly pid: number
    readonly parent: number
    readonly wait: Wait | null
    readonly end: ProcessEnd | null
    readonly memory: number
    /** Of one that ended: which of the job's ends it was, for a parent that waits for any child. */
    readonly endedAt?: number
    /** A signal it takes itself ended its wait, and it has not heard of it yet. */
    readonly interrupted?: true
    /** Its process group and session, where they are not the first process's. */
    readonly group?: number
    readonly session?: number
    readonly stopped?: number
    readonly ending?: number
    readonly news?: number
    /** Its first thread has ended, and others go on. */
    readonly left?: true
    /** Its threads but the first, whose wait is the process's. */
    readonly threads?: readonly { readonly tid: number; readonly wait: Wait | null; readonly interrupted?: true }[]
    readonly ends: readonly { readonly at: PipeEnd; readonly count: number }[]
  }[]
  /** `parts`: in the place of `bytes`, where some of them lie in the store. */
  readonly pipes: readonly { readonly pipe: number; readonly bytes?: Uint8Array; readonly parts?: readonly PipeBytes[]; /** `PipeEvents`, in that order. */ readonly events?: readonly number[] }[]
  /** The ends that no process holds yet or any more, and that stay (`keep`), each as often as it is kept. */
  readonly kept?: readonly PipeEnd[]
}

const NOBODY: ReadonlySet<number> = new Set()

function joined(chunks: readonly PipeBytes[]): PipeBytes[] {
  const parts: PipeBytes[] = []
  let run: Uint8Array[] = []
  const flush = (): void => { if (run.length > 0) parts.push(joinBytes(run)); run = [] }
  for (const chunk of chunks) {
    if (chunk instanceof Uint8Array) run.push(chunk)
    else { flush(); parts.push(chunk) }
  }
  flush()
  return parts
}

const scheduleCleanup = typeof FinalizationRegistry === 'function'
  ? new FinalizationRegistry<RustSchedHandle>(handle => { rustSchedDrop(handle) })
  : undefined

const f64Buf = new ArrayBuffer(8)
const f64View = new DataView(f64Buf)
const f64ToBits = (v: number): bigint => { f64View.setFloat64(0, v, true); return f64View.getBigUint64(0, true) }
const bitsToF64 = (b: bigint): number => { f64View.setBigUint64(0, b, true); return f64View.getFloat64(0, true) }

class BinWriter {
  #buf: Uint8Array
  #view: DataView
  #len = 0
  constructor(cap = 256) {
    this.#buf = new Uint8Array(cap)
    this.#view = new DataView(this.#buf.buffer)
  }
  #grow(need: number): void {
    if (this.#len + need <= this.#buf.byteLength) return
    const next = new Uint8Array(Math.max(this.#buf.byteLength * 2, this.#len + need))
    next.set(this.#buf.subarray(0, this.#len))
    this.#buf = next
    this.#view = new DataView(next.buffer)
  }
  u8(v: number): void { this.#grow(1); this.#buf[this.#len++] = v & 0xff }
  u32(v: number): void { this.#grow(4); this.#view.setUint32(this.#len, v >>> 0, true); this.#len += 4 }
  i32(v: number): void { this.#grow(4); this.#view.setInt32(this.#len, v | 0, true); this.#len += 4 }
  u64(v: bigint): void { this.#grow(8); this.#view.setBigUint64(this.#len, v, true); this.#len += 8 }
  str(s: string): void {
    const b = utf8(s)
    this.u32(b.byteLength)
    this.#grow(b.byteLength)
    this.#buf.set(b, this.#len)
    this.#len += b.byteLength
  }
  pipeEnd(at: PipeEnd): void { this.u32(at.pipe); this.u8(at.end === 'read' ? 0 : 1) }
  optOutside(o: OutsideWait | undefined): void {
    if (o === undefined) { this.u8(0); return }
    this.u8(1)
    const flags = (o.stdin === true ? 1 : 0) | (o.until !== undefined ? 2 : 0) | (o.http !== undefined ? 4 : 0)
      | (o.event === true ? 8 : 0) | (o.fed === true ? 16 : 0) | (o.news === true ? 32 : 0)
    this.u8(flags)
    if (o.until !== undefined) this.u64(f64ToBits(o.until))
    if (o.http !== undefined) this.str(o.http)
  }
  optWait(w: Wait | null, sharedId: (key: string) => number): void {
    if (w === null) { this.u8(0); return }
    if (w.kind === 'pipe') {
      this.u8(1)
      this.u32(w.ends.length)
      for (const at of w.ends) this.pipeEnd(at)
      this.u32(w.room)
      this.optOutside(w.outside)
    } else if (w.kind === 'child') {
      this.u8(2)
      this.i32(w.pid)
      if (w.group === undefined) this.u8(0)
      else { this.u8(1); this.u32(w.group) }
      this.u32(w.news ?? 0)
    } else {
      this.u8(3)
      if (typeof w.at === 'string') { this.u8(1); this.u32(sharedId(w.at)) }
      else { this.u8(0); this.u32(w.at) }
      this.optOutside(w.outside)
    }
  }
  optEnd(e: ProcessEnd | null): void {
    if (e === null) { this.u8(0); return }
    this.u8(1)
    this.i32(e.exitCode)
    this.i32(e.signal === null ? -1 : e.signal)
  }
  bytes(): Uint8Array { return this.#buf.subarray(0, this.#len) }
}

class BinReader {
  readonly #view: DataView
  #pos = 0
  constructor(private readonly buf: Uint8Array) {
    this.#view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
  }
  u8(): number { return this.buf[this.#pos++]! }
  u32(): number { const v = this.#view.getUint32(this.#pos, true); this.#pos += 4; return v }
  i32(): number { const v = this.#view.getInt32(this.#pos, true); this.#pos += 4; return v }
  u64(): bigint { const v = this.#view.getBigUint64(this.#pos, true); this.#pos += 8; return v }
  str(): string {
    const n = this.u32()
    const s = decodeUtf8(this.buf.subarray(this.#pos, this.#pos + n))
    this.#pos += n
    return s
  }
  u32s(): number[] {
    const n = this.u32(), out: number[] = []
    for (let i = 0; i < n; i++) out.push(this.u32())
    return out
  }
  pipeEnd(): PipeEnd { const pipe = this.u32(), end = this.u8() === 0 ? 'read' : 'write'; return { pipe, end } }
  outside(): OutsideWait {
    const flags = this.u8()
    const until = (flags & 2) !== 0 ? bitsToF64(this.u64()) : undefined
    const http = (flags & 4) !== 0 ? this.str() : undefined
    return {
      ...((flags & 1) !== 0 ? { stdin: true as const } : {}),
      ...(until !== undefined ? { until } : {}),
      ...(http !== undefined ? { http } : {}),
      ...((flags & 8) !== 0 ? { event: true as const } : {}),
      ...((flags & 16) !== 0 ? { fed: true as const } : {}),
      ...((flags & 32) !== 0 ? { news: true as const } : {}),
    }
  }
  optOutside(): OutsideWait | undefined { return this.u8() === 0 ? undefined : this.outside() }
  optWait(sharedKey: (id: number) => string): Wait | null {
    const tag = this.u8()
    if (tag === 0) return null
    if (tag === 1) {
      const n = this.u32(), ends: PipeEnd[] = []
      for (let i = 0; i < n; i++) ends.push(this.pipeEnd())
      const room = this.u32(), outside = this.optOutside()
      return { kind: 'pipe', ends, room, ...(outside === undefined ? {} : { outside }) }
    }
    if (tag === 2) {
      const pid = this.i32(), group = this.u8() === 0 ? undefined : this.u32(), news = this.u32()
      return { kind: 'child', pid, ...(group === undefined ? {} : { group }), ...(news === 0 ? {} : { news }) }
    }
    const at = this.u8() === 0 ? this.u32() : sharedKey(this.u32())
    const outside = this.optOutside()
    return { kind: 'futex', at, ...(outside === undefined ? {} : { outside }) }
  }
  optEnd(): ProcessEnd | null {
    if (this.u8() === 0) return null
    const exitCode = this.i32(), sig = this.i32()
    return { exitCode, signal: sig < 0 ? null : sig }
  }
}

const u32Arg = (v: number): Uint8Array => { const w = new BinWriter(4); w.u32(v); return w.bytes() }

export class ProcessSchedule {
  readonly #h: RustSchedHandle
  readonly #chunks = new Map<number, PipeBytes[]>()
  readonly #sharedToId = new Map<string, number>()
  readonly #idToShared: string[] = ['']

  bell?: PipeBell
  readonly #events = new Map<number, PipeEvents>()

  constructor(
    readonly limits: { readonly memory: number; readonly processes: number } = { memory: DEFAULT_MAX_JOB_MEMORY_BYTES, processes: MAX_JOB_PROCS },
    existingHandle?: RustSchedHandle,
  ) {
    this.#h = existingHandle ?? rustSchedNew(limits.memory, limits.processes)
    scheduleCleanup?.register(this, this.#h)
  }

  #sharedId = (key: string): number => {
    let id = this.#sharedToId.get(key)
    if (id === undefined) {
      id = this.#idToShared.length
      this.#idToShared.push(key)
      this.#sharedToId.set(key, id)
    }
    return id
  }
  #sharedKey = (id: number): string => this.#idToShared[id] ?? ''

  /** The schedule that `snapshot` gave. A state that no schedule can be in is refused. */
  static restore(state: ProcessScheduleState, limits: ProcessSchedule['limits'] = { memory: DEFAULT_MAX_JOB_MEMORY_BYTES, processes: MAX_JOB_PROCS }): ProcessSchedule {
    const need = (ok: boolean): void => { if (!ok) throw new Error('PROCESS_SCHEDULE_STATE_INVALID') }
    need(Number.isSafeInteger(state.nextPid) && state.nextPid > 0 && Number.isSafeInteger(state.nextPipe) && state.nextPipe > 0)
    const sharedToId = new Map<string, number>()
    const idToShared: string[] = ['']
    const sharedId = (key: string): number => {
      let id = sharedToId.get(key)
      if (id === undefined) { id = idToShared.length; idToShared.push(key); sharedToId.set(key, id) }
      return id
    }
    const pipeChunks = new Map<number, PipeBytes[]>()
    const pipeEvents = new Map<number, PipeEvents>()
    const w = new BinWriter(512)
    w.u32(state.nextPid)
    w.u32(state.nextPipe)
    if (state.cut === undefined) w.u8(0)
    else {
      need(state.cut.pid > 0 && state.cut.used >= 0)
      w.u8(1); w.u32(state.cut.pid); w.u64(BigInt(Math.trunc(state.cut.used)))
    }
    w.u32(state.ready.length)
    for (const tid of state.ready) { need(tid > 0); w.u32(tid) }
    if (state.waiting === undefined) w.u8(0)
    else {
      w.u8(1); w.u32(state.waiting.length)
      for (const tid of state.waiting) { need(tid > 0); w.u32(tid) }
    }
    w.u32(state.processes.length)
    for (const p of state.processes) {
      need(p.pid > 0 && p.memory >= 0)
      w.u32(p.pid)
      w.u32(p.parent)
      w.optWait(p.wait, sharedId)
      w.optEnd(p.end)
      w.u64(BigInt(Math.trunc(p.memory)))
      if (p.endedAt === undefined) w.u8(0)
      else { need(p.endedAt > 0); w.u8(1); w.u64(BigInt(Math.trunc(p.endedAt))) }
      w.u8((p.interrupted === true ? 1 : 0) | (p.left === true ? 2 : 0))
      w.u32(p.group ?? 1)
      w.u32(p.session ?? 1)
      w.i32(p.stopped ?? 0)
      w.i32(p.ending ?? 0)
      w.u32(p.news ?? 0)
      const threads = p.threads ?? []
      w.u32(threads.length)
      for (const t of threads) {
        need(t.tid > 0)
        w.u32(t.tid)
        w.optWait(t.wait, sharedId)
        w.u8(t.interrupted === true ? 1 : 0)
      }
      w.u32(p.ends.length)
      for (const { at, count } of p.ends) {
        need(count > 0)
        w.pipeEnd(at)
        w.u32(count)
      }
    }
    w.u32(state.pipes.length)
    for (const { pipe, bytes, parts = bytes === undefined ? [] : [bytes], events } of state.pipes) {
      need(pipe > 0 && pipe < state.nextPipe && !pipeChunks.has(pipe))
      const chunks = parts.filter(part => part.byteLength > 0)
      const len = chunks.reduce((sum, c) => sum + c.byteLength, 0)
      pipeChunks.set(pipe, chunks)
      if (events !== undefined) {
        need(events.length === 4 && events.every(n => Number.isSafeInteger(n) && n >= 0) && events.some(n => n > 0))
        const [came, room, again, shut] = events as [number, number, number, number]
        pipeEvents.set(pipe, { came, room, again, shut })
      }
      w.u32(pipe)
      w.u32(len)
    }
    const kept = state.kept ?? []
    w.u32(kept.length)
    for (const at of kept) w.pipeEnd(at)
    const handle = rustSchedRestore(limits.memory, limits.processes, w.bytes())
    const s = new ProcessSchedule(limits, handle)
    for (const [pipe, chunks] of pipeChunks) s.#chunks.set(pipe, chunks)
    for (const [pipe, events] of pipeEvents) s.#events.set(pipe, events)
    for (const [k, v] of sharedToId) s.#sharedToId.set(k, v)
    s.#idToShared.length = 0
    s.#idToShared.push(...idToShared)
    return s
  }

  /** The schedule between two turns. */
  snapshot(): ProcessScheduleState {
    const r = new BinReader(rustSchedBuf(this.#h, 18))
    const nextPid = r.u32(), nextPipe = r.u32()
    const cut = r.u8() === 0 ? undefined : { pid: r.u32(), used: Number(r.u64()) }
    const ready = r.u32s()
    const waiting = r.u8() === 0 ? undefined : r.u32s()
    const nProcs = r.u32(), processes: ProcessScheduleState['processes'][number][] = []
    for (let i = 0; i < nProcs; i++) {
      const pid = r.u32(), parent = r.u32(), wait = r.optWait(this.#sharedKey), end = r.optEnd(), memory = Number(r.u64())
      const endedAt = r.u8() === 0 ? undefined : Number(r.u64())
      const flags = r.u8(), interrupted = (flags & 1) !== 0, left = (flags & 2) !== 0
      const group = r.u32(), session = r.u32(), stopped = r.i32(), ending = r.i32(), news = r.u32()
      const nThreads = r.u32(), threads: { readonly tid: number; readonly wait: Wait | null; readonly interrupted?: true }[] = []
      for (let j = 0; j < nThreads; j++) {
        const tid = r.u32(), tw = r.optWait(this.#sharedKey), ti = r.u8() !== 0
        threads.push({ tid, wait: tw, ...(ti ? { interrupted: true as const } : {}) })
      }
      const nEnds = r.u32(), ends: { readonly at: PipeEnd; readonly count: number }[] = []
      for (let j = 0; j < nEnds; j++) ends.push({ at: r.pipeEnd(), count: r.u32() })
      processes.push({
        pid, parent, wait, end, memory,
        ...(endedAt === undefined ? {} : { endedAt }),
        ...(interrupted ? { interrupted: true as const } : {}),
        ...(group === 1 ? {} : { group }),
        ...(session === 1 ? {} : { session }),
        ...(stopped === 0 ? {} : { stopped }),
        ...(ending === 0 ? {} : { ending }),
        ...(news === 0 ? {} : { news }),
        ...(left ? { left: true as const } : {}),
        ...(threads.length === 0 ? {} : { threads }),
        ends,
      })
    }
    const nPipes = r.u32(), pipes: ProcessScheduleState['pipes'][number][] = []
    for (let i = 0; i < nPipes; i++) {
      const pipe = r.u32()
      r.u32() // len
      const parts = joined(this.#chunks.get(pipe) ?? []), [bytes = new Uint8Array(0)] = parts
      const e = this.#events.get(pipe), events = e === undefined ? {} : { events: [e.came, e.room, e.again, e.shut] }
      pipes.push(parts.length < 2 && bytes instanceof Uint8Array ? { pipe, bytes, ...events } : { pipe, parts, ...events })
    }
    const nKept = r.u32(), kept: PipeEnd[] = []
    for (let i = 0; i < nKept; i++) kept.push(r.pipeEnd())
    return {
      nextPid, nextPipe, ready,
      ...(waiting === undefined ? {} : { waiting }),
      ...(cut === undefined ? {} : { cut }),
      processes, pipes,
      ...(kept.length === 0 ? {} : { kept }),
    }
  }

  get nextPid(): number { return Number(rustSchedQuery(this.#h, 0)) }
  get memory(): number { return Number(rustSchedQuery(this.#h, 1)) }
  get ready(): readonly number[] { return new BinReader(rustSchedBuf(this.#h, 6)).u32s() }
  get size(): number { return Number(rustSchedQuery(this.#h, 2)) }

  has(pid: number): boolean { return rustSchedQuery(this.#h, 9, pid) !== 0n }
  live(pid: number): boolean { return rustSchedQuery(this.#h, 10, pid) !== 0n }
  waits(pid: number): boolean { return rustSchedQuery(this.#h, 11, pid) !== 0n }
  threadsOf(pid: number): number[] { return new BinReader(rustSchedBuf(this.#h, 7, u32Arg(pid))).u32s() }
  /** All of them, those too that ended and nobody has asked about. */
  get pids(): number[] { return new BinReader(rustSchedBuf(this.#h, 21)).u32s() }
  /** What `/proc` says of `pid`, by its thread `tid`. */
  about(pid: number, tid = pid): ProcessAbout | undefined {
    const w = new BinWriter(8)
    w.u32(pid); w.u32(tid)
    const r = new BinReader(rustSchedBuf(this.#h, 22, w.bytes()))
    if (r.u8() === 0) return undefined
    const parent = r.u32(), group = r.u32(), session = r.u32(), threads = r.u32(), memory = Number(r.u64()), end = r.optEnd()
    return { parent, group, session, threads, memory, end, state: String.fromCharCode(r.u8()) as ProcessAbout['state'] }
  }

  next(below: ReadonlySet<number> = NOBODY, time?: RunTime): SchedulePick {
    const w = new BinWriter(16 + below.size * 4)
    w.u8(time === undefined ? 0 : 1)
    w.u64(BigInt(time === undefined ? 0 : Math.trunc(time.now)))
    w.u32(below.size)
    for (const tid of below) w.u32(tid)
    const r = new BinReader(rustSchedBuf(this.#h, 0, w.bytes()))
    const tag = r.u8()
    let pick: SchedulePick
    if (tag === 0) pick = { kind: 'run', pid: r.u32(), tid: r.u32() }
    else if (tag === 1) { const exitCode = r.i32(), sig = r.i32(); pick = { kind: 'done', exitCode, signal: sig < 0 ? null : sig } }
    else if (tag === 2) pick = { kind: 'deadlock' }
    else pick = { kind: 'idle' }
    const newNow = Number(r.u64())
    if (time !== undefined && newNow > time.now) time.reach(newNow)
    return pick
  }

  outside(): { readonly pid: number; readonly tid: number; readonly outside: OutsideWait }[] {
    const r = new BinReader(rustSchedBuf(this.#h, 16))
    const n = r.u32(), out: { readonly pid: number; readonly tid: number; readonly outside: OutsideWait }[] = []
    for (let i = 0; i < n; i++) out.push({ pid: r.u32(), tid: r.u32(), outside: r.outside() })
    return out
  }

  wake(tid: number): void { rustSchedExec(this.#h, 0, tid) }

  #listener(pid: number, may: (tid: number) => boolean = () => true): number | undefined {
    const tids = new BinReader(rustSchedBuf(this.#h, 17, u32Arg(pid))).u32s()
    for (const tid of tids) if (may(tid)) return tid
    return undefined
  }
  interrupt(pid: number, may?: (tid: number) => boolean): void {
    const tid = this.#listener(pid, may)
    if (tid !== undefined) this.interruptThread(pid, tid)
  }
  interruptThread(pid: number, tid: number): boolean { return rustSchedQuery(this.#h, 29, pid, tid) !== 0n }
  rouse(pid: number, may?: (tid: number) => boolean): void {
    const tid = this.#listener(pid, may)
    if (tid !== undefined) this.wake(tid)
  }

  interrupted(pid: number): boolean { return rustSchedQuery(this.#h, 18, pid) !== 0n }
  get untold(): boolean { return rustSchedQuery(this.#h, 6) !== 0n }
  unblock(pid: number): void { rustSchedExec(this.#h, 1, pid) }
  pass(pid: number): void { rustSchedExec(this.#h, 2, pid) }
  cut(pid: number, used: number): void { rustSchedExec(this.#h, 3, pid, 0, 0, BigInt(Math.trunc(used))) }
  taken(pid: number): number { return Number(rustSchedQuery(this.#h, 19, pid)) }

  start(parent: number, child: { readonly fork: true } | { readonly ends: readonly PipeEnd[]; readonly later?: boolean }): number | 'EAGAIN' | 'ENOMEM' {
    const fork = 'fork' in child
    const w = new BinWriter(16 + (fork ? 0 : child.ends.length * 5))
    w.u32(parent)
    w.u8(fork ? 1 : 0)
    w.u8(!fork && child.later === true ? 1 : 0)
    if (!fork) {
      w.u32(child.ends.length)
      for (const at of child.ends) w.pipeEnd(at)
    }
    const r = new BinReader(rustSchedBuf(this.#h, 1, w.bytes()))
    const tag = r.u8()
    return tag === 0 ? r.u32() : tag === 1 ? 'EAGAIN' : 'ENOMEM'
  }

  startThread(pid: number): number | 'EAGAIN' {
    const v = Number(rustSchedQuery(this.#h, 24, pid))
    return v < 0 ? 'EAGAIN' : v
  }
  endThread(pid: number): void { rustSchedExec(this.#h, 4, pid) }
  alone(pid: number): void { rustSchedExec(this.#h, 5, pid) }

  holds(pid: number, bytes: number): number | null {
    const v = rustSchedExec(this.#h, 6, pid, 0, 0, BigInt(Math.trunc(bytes)))
    return v === 0 ? null : v
  }
  over(): number | null {
    const v = Number(rustSchedQuery(this.#h, 20))
    return v < 0 ? null : v
  }

  end(pid: number, end: ProcessEnd): readonly number[] {
    const w = new BinWriter(12)
    w.u32(pid)
    w.i32(end.exitCode)
    w.i32(end.signal === null ? -1 : end.signal)
    const groups = new BinReader(rustSchedBuf(this.#h, 2, w.bytes())).u32s()
    this.#released()
    this.#pruneClosedPipes()
    return groups
  }

  /** Drops what is kept here for a pipe that nobody holds any more. */
  #forgetClosed(pipe: number): void {
    const { readers, writers } = this.state(pipe)
    if (readers || writers) return
    this.#chunks.delete(pipe)
    this.#events.delete(pipe)
  }
  #pruneClosedPipes(): void {
    if (this.#chunks.size > this.pipes) {
      for (const pipe of [...this.#chunks.keys()]) {
        this.#forgetClosed(pipe)
      }
    }
  }

  stop(pid: number, signal: number): boolean { return rustSchedQuery(this.#h, 25, pid, signal) !== 0n }
  continue(pid: number): number | null {
    const v = Number(rustSchedQuery(this.#h, 26, pid))
    return v < 0 ? null : v
  }
  stoppedBy(pid: number): number { return Number(rustSchedQuery(this.#h, 14, pid)) }
  endsLater(pid: number, signal: number): void { rustSchedExec(this.#h, 7, pid, signal) }
  orphaned(group: number): boolean { return rustSchedQuery(this.#h, 15, group) !== 0n }
  abandon(child: number): void { rustSchedExec(this.#h, 8, child); this.#released(); this.#pruneClosedPipes() }

  setsid(pid: number): 'EPERM' | null { return rustSchedQuery(this.#h, 27, pid) === 0n ? null : 'EPERM' }
  setpgid(pid: number, target: number, group: number): 'ESRCH' | 'EPERM' | null {
    const v = Number(rustSchedQuery(this.#h, 28, pid, target, group))
    return v === 0 ? null : v === 1 ? 'ESRCH' : 'EPERM'
  }
  within(session: number, group: number): boolean { return rustSchedQuery(this.#h, 16, session, group) !== 0n }
  mayStartIn(pid: number, group: number): boolean { return rustSchedQuery(this.#h, 17, pid, group | 0) !== 0n }
  startsIn(child: number, group: number): void { rustSchedExec(this.#h, 9, child, group | 0) }
  targets(pid: number, to: number): number[] | null {
    const w = new BinWriter(8)
    w.u32(pid); w.i32(to)
    const r = new BinReader(rustSchedBuf(this.#h, 10, w.bytes()))
    return r.u8() === 0 ? null : r.u32s()
  }
  placeOf(pid: number): { readonly group: number; readonly session: number } | undefined {
    const r = new BinReader(rustSchedBuf(this.#h, 11, u32Arg(pid)))
    return r.u8() === 0 ? undefined : { group: r.u32(), session: r.u32() }
  }
  members(group: number): number[] { return new BinReader(rustSchedBuf(this.#h, 9, u32Arg(group))).u32s() }
  childrenOf(pid: number): number { return Number(rustSchedQuery(this.#h, 13, pid)) }

  reap(pid: number, child: number, wait: boolean, about: { readonly group?: number; readonly news?: number } = {}): ProcessEnd | ProcessNews | 'ECHILD' | null {
    const w = new BinWriter(18)
    w.u32(pid)
    w.i32(child)
    w.u8(wait ? 1 : 0)
    if (about.group === undefined) { w.u8(0); w.u32(0) } else { w.u8(1); w.u32(about.group) }
    w.u32(about.news ?? 0)
    const r = new BinReader(rustSchedBuf(this.#h, 3, w.bytes()))
    const tag = r.u8()
    if (tag === 0) return 'ECHILD'
    if (tag === 1) return null
    if (tag === 2) { const exitCode = r.i32(), sig = r.i32(); return { exitCode, signal: sig < 0 ? null : sig } }
    if (tag === 3) return { stopped: r.i32() }
    return { continued: true }
  }

  firstToTell(pid: number, { group, news = 0 }: { readonly group?: number; readonly news?: number } = {}): number | null {
    if (group === 0) return null
    const v = Number(rustSchedQuery(this.#h, 21, pid, group ?? 0, news))
    return v === -2 ? null : v
  }

  pipe(pid: number): number {
    const p = Number(rustSchedQuery(this.#h, 22, pid))
    this.#chunks.set(p, [])
    return p
  }
  open(pid: number, at: PipeEnd): void { rustSchedExec(this.#h, 10, pid, at.pipe, at.end === 'read' ? 0 : 1) }
  close(pid: number, at: PipeEnd): void {
    rustSchedExec(this.#h, 11, pid, at.pipe, at.end === 'read' ? 0 : 1)
    this.#released()
    this.#forgetClosed(at.pipe)
  }
  keep(at: PipeEnd): void { rustSchedExec(this.#h, 12, at.pipe, at.end === 'read' ? 0 : 1) }
  leave(at: PipeEnd): void {
    rustSchedExec(this.#h, 13, at.pipe, at.end === 'read' ? 0 : 1)
    this.#released()
    this.#forgetClosed(at.pipe)
  }
  shut(at: PipeEnd): void {
    rustSchedExec(this.#h, 14, at.pipe, at.end === 'read' ? 0 : 1)
    this.#released()
    this.#forgetClosed(at.pipe)
  }

  /** Rings for the pipes that the last call left with one end that nobody holds. */
  #released(): void {
    if (this.bell === undefined) return
    for (const pipe of new BinReader(rustSchedBuf(this.#h, 19)).u32s()) this.#rings(pipe, 'shut')
  }

  /** Tells who wants to know that something has happened at the pipe. */
  #rings(pipe: number, what: 'came' | 'room' | 'shut', again = false): void {
    const number = this.bell?.ring() ?? 0
    if (number === 0) return
    // A pipe whose other end closed in the same call is gone, and was still heard of
    let events = this.#events.get(pipe)
    if (events === undefined) this.#events.set(pipe, events = { ...NO_EVENTS })
    events[what] = number
    if (again) events.again = number
    this.bell!.rang(pipe, what, again)
  }
  /** The last events at a pipe. */
  events(pipe: number): Readonly<PipeEvents> { return this.#events.get(pipe) ?? NO_EVENTS }
  /** The pipes that somebody waits to read. */
  awaited(): Set<number> { return new Set(new BinReader(rustSchedBuf(this.#h, 20)).u32s()) }

  state(pipe: number): { readonly length: number; readonly room: number; readonly readers: boolean; readonly writers: boolean } {
    const r = new BinReader(rustSchedBuf(this.#h, 14, u32Arg(pipe)))
    return { length: r.u32(), room: r.u32(), readers: r.u8() !== 0, writers: r.u8() !== 0 }
  }

  mayWrite(pid: number, pipe: number, bytes: number, wait: boolean, stays = false): number | 'EPIPE' {
    const flags = (wait ? 1 : 0) | (stays ? 2 : 0)
    const rc = rustSchedExec(this.#h, 22, pid, pipe, flags, BigInt(Math.max(0, Math.trunc(bytes))))
    return rc === -2 ? 'EPIPE' : rc
  }
  roomFor(pid: number, pipe: number, stays: boolean): number { return Number(rustSchedQuery(this.#h, 23, pid, pipe, stays ? 1 : 0)) }
  feed(pipe: number, fed: boolean | 'news'): void { rustSchedExec(this.#h, 15, pipe, fed === true ? 1 : fed === 'news' ? 2 : 0) }
  fedAt(pipe: number): boolean | 'news' {
    const fed = rustSchedBuf(this.#h, 23, u32Arg(pipe))[0]
    return fed === 1 ? true : fed === 2 ? 'news' : false
  }
  put(pipe: number, bytes: PipeBytes): void {
    if (bytes.byteLength === 0) return
    const list = this.#chunks.get(pipe)
    if (list !== undefined) list.push(bytes)
    rustSchedExec(this.#h, 16, pipe, 0, 0, BigInt(bytes.byteLength))
    this.#rings(pipe, 'came')
  }
  /** The pipe holds these bytes now in the place of all it did: it is a counter's (`eventfd`). `what`: whether they were written or left by a read. */
  replace(pipe: number, bytes: Uint8Array, what: 'came' | 'room'): void {
    this.#chunks.set(pipe, bytes.byteLength === 0 ? [] : [bytes])
    rustSchedExec(this.#h, 23, pipe, 0, 0, BigInt(bytes.byteLength))
    this.#rings(pipe, what)
  }

  chunks(pipe: number): readonly PipeBytes[] { return this.#chunks.get(pipe) ?? [] }
  empty(pipe: number): void {
    const { length } = this.state(pipe)
    if (length === 0) return
    const full = PROCESS_PIPE_CAPACITY - length < PROCESS_PIPE_ATOMIC
    const list = this.#chunks.get(pipe)
    if (list !== undefined) list.length = 0
    rustSchedExec(this.#h, 17, pipe)
    this.#rings(pipe, 'room', full)
  }
  stir(pipe: number): void {
    this.rouseReaders(pipe)
    if (this.#chunks.has(pipe)) this.#rings(pipe, 'came')
  }
  /** Those that wait to read the pipe look again whether they still have to. */
  rouseReaders(pipe: number): void { rustSchedExec(this.#h, 18, pipe) }
  waitForRoom(pid: number, pipe: number, bytes: number): void { rustSchedExec(this.#h, 19, pid, pipe, 0, BigInt(Math.max(0, Math.trunc(bytes)))) }

  read(pid: number, pipe: number, most: number, wait: boolean, keep = false): Uint8Array | null {
    const clamped = Math.min(Math.max(0, Math.trunc(most)), 0x7fff_ffff)
    const n = Number(rustSchedQuery(this.#h, 31, pid, pipe, (clamped | (wait ? 0x8000_0000 : 0)) >>> 0))
    if (n < 0) return null
    if (n === 0) return new Uint8Array(0)
    const list = this.#chunks.get(pipe)!
    const out = new Uint8Array(n)
    let filled = 0, whole = 0
    while (filled < n) {
      const head = list[whole]!, take = Math.min(head.byteLength, n - filled)
      if (head instanceof Uint8Array) out.set(head.subarray(0, take), filled)
      else head.readInto(out.subarray(filled, filled + take))
      filled += take
      if (take < head.byteLength && !keep) list[whole] = head.subarray(take); else whole++
    }
    if (keep) return out
    const full = this.state(pipe).room < PROCESS_PIPE_ATOMIC
    list.splice(0, whole)
    rustSchedExec(this.#h, 20, pipe, 0, 0, BigInt(filled))
    this.#rings(pipe, 'room', full && this.state(pipe).room >= PROCESS_PIPE_ATOMIC)
    return out
  }

  waitFor(pid: number, ends: readonly PipeEnd[], outside?: OutsideWait): void {
    const w = new BinWriter(24 + ends.length * 5)
    w.u32(pid); w.u8(0); w.u64(0n); w.u32(ends.length)
    for (const at of ends) w.pipeEnd(at)
    w.optOutside(outside)
    rustSchedBuf(this.#h, 4, w.bytes())
  }
  sleep(pid: number, ends: readonly PipeEnd[], due: number): void {
    const w = new BinWriter(24 + ends.length * 5)
    w.u32(pid); w.u8(1); w.u64(BigInt(Math.max(0, Math.trunc(due)))); w.u32(ends.length)
    for (const at of ends) w.pipeEnd(at)
    w.optOutside(undefined)
    rustSchedBuf(this.#h, 4, w.bytes())
  }
  waitAt(pid: number, at: number | string, until: { readonly due?: number; readonly outside?: OutsideWait } = {}): void {
    const w = new BinWriter(32)
    w.u32(pid)
    if (typeof at === 'string') { w.u8(1); w.u32(this.#sharedId(at)) }
    else { w.u8(0); w.u32(at) }
    if (until.due === undefined) { w.u8(0); w.u64(0n) }
    else { w.u8(1); w.u64(BigInt(Math.max(0, Math.trunc(until.due)))) }
    w.optOutside(until.outside)
    rustSchedBuf(this.#h, 5, w.bytes())
  }
  wakeAt(pid: number, at: number | string, count: number): number {
    const isShared = typeof at === 'string'
    const key = isShared ? (this.#sharedToId.get(at) ?? 0) : at
    if (isShared && key === 0) return 0
    const clamped = Math.min(Math.max(0, Math.trunc(count)), 0x7fff_ffff)
    return Number(rustSchedQuery(this.#h, 30, pid, key, (clamped | (isShared ? 0x8000_0000 : 0)) >>> 0))
  }

  timer(pid: number): { readonly due: number; readonly elapsed: boolean } | undefined {
    const r = new BinReader(rustSchedBuf(this.#h, 15, u32Arg(pid)))
    return r.u8() === 0 ? undefined : { due: Number(r.u64()), elapsed: r.u8() !== 0 }
  }
  awake(pid: number): void { rustSchedExec(this.#h, 21, pid) }
  get contended(): boolean { return rustSchedQuery(this.#h, 7) !== 0n }
  get running(): number | null { const v = Number(rustSchedQuery(this.#h, 4)); return v < 0 ? null : v }
  get thread(): number | null { const v = Number(rustSchedQuery(this.#h, 5)); return v < 0 ? null : v }
  get pipes(): number { return Number(rustSchedQuery(this.#h, 3)) }
  parentOf(pid: number): number { return Number(rustSchedQuery(this.#h, 12, pid)) }
  single(): boolean { return rustSchedQuery(this.#h, 8) !== 0n }
  living(): number[] { return new BinReader(rustSchedBuf(this.#h, 8)).u32s() }
  endOf(pid: number): ProcessEnd | null { return new BinReader(rustSchedBuf(this.#h, 12, u32Arg(pid))).optEnd() }
  waitOf(tid: number): Wait | null { return new BinReader(rustSchedBuf(this.#h, 13, u32Arg(tid))).optWait(this.#sharedKey) }

  *held(): Generator<Uint8Array> {
    for (const list of this.#chunks.values()) for (const chunk of list) if (chunk instanceof Uint8Array) yield chunk
  }
}
