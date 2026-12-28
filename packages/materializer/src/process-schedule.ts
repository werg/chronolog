/**
 * Which process of a job runs next, and what its processes wait for (docs/FASTER_PROGRAMS.md, "A job and its processes";
 * modelled in `specs/tla/ProcessSchedule.tla`). Nothing here depends on the host: the same calls in the same order give the
 * same schedule on every device, and `proofs/system/core/src/schedule.rs` makes the same choices in a proof.
 *
 * One process runs at a time. A new child runs at once and its parent next; one that has waited goes to the end of the
 * queue, several of them by PID.
 *
 * A process has one thread or several (docs/THREADS.md), and it is they that take turns and wait. A thread's ID is of the
 * same numbers as the PIDs, and the first one's is the process's PID. What is said here of a process that runs or waits is
 * said of the thread that does.
 */
import { joinBytes } from '@chronolog/canonical'

/** The fuel of one turn, after which a process lets the others go on. */
export const PROCESS_TURN_FUEL = 100_000_000
export const PROCESS_PIPE_CAPACITY = 65_536
/** What a pipe takes from a program that has no form that stops, where that would have to wait for another process to read. */
const UNSTOPPED_PIPE_BYTES = 64 * 1024 * 1024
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

interface Thread {
  readonly tid: number
  readonly of: Scheduled
  state: 'ready' | 'running' | 'waiting'
  wait: Wait | null
}

interface Scheduled {
  readonly pid: number
  /** 0 once its parent has ended: nobody can wait for it. */
  parent: number
  /** Those that live, by their IDs. None once it has ended. */
  readonly threads: Map<number, Thread>
  end: ProcessEnd | null
  memory: number
  /** Of one that ended: which of the job's ends it was. */
  endedAt?: number
  /** Its session and process group, each named by the process that began it. A child is in its parent's. */
  session: number
  group: number
  /** The signal that stopped it, or 0. None of its threads runs until it is continued. */
  stopped: number
  /** Of a stopped one: the signal that ends it once it is continued, or 0. */
  ending: number
  /** What its parent has not been told (`NEWS_STOPPED`, `NEWS_CONTINUED`), or 0. */
  news: number
  /** The pipe ends it holds, as often as it has descriptors for them. */
  readonly ends: Map<string, { readonly at: PipeEnd; count: number }>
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

interface Pipe {
  /** While somebody wants to know (`PipeBell`). */
  events?: PipeEvents
  chunks: PipeBytes[]
  length: number
  /** Who writes to it is outside the job. */
  fed: boolean | 'news'
  /** The processes that hold each end. */
  readonly read: Set<number>
  readonly write: Set<number>
  /** How often `keep` keeps each. */
  readonly kept: { read: number; write: number }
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
/** Who holds what `keep` keeps: no process. */
const KEPT = 0
const byPid = (a: number, b: number): number => a - b
/** `chunks` with those of the memory that are neighbours in one. */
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

export class ProcessSchedule {
  #nextPid = 2
  #nextPipe = 1
  #cut: { readonly pid: number; readonly used: number } | null = null
  #running: Thread | null = null
  #memory = 0
  readonly #ready: number[] = []
  /** The threads that wait, the one that has for longest first. */
  readonly #waiting = new Set<number>()
  readonly #threads = new Map<number, Thread>()
  readonly #procs = new Map<number, Scheduled>()
  readonly #pipes = new Map<number, Pipe>()
  /** How many processes have ended. */
  #ends = 0
  /** How many are stopped. While none is, nothing below looks at who is. */
  #halted = 0
  /** Whose wait a signal ended: the call that waited answers `AGAIN`, whatever there is to deliver by then. */
  readonly #interrupted = new Set<number>()
  /**
   * Who has a wait with a time limit that is not over, in a one-shot run: `due`, the time of the run (`RunTime`) at which it is, and
   * whether it has come. A checkpoint has none: a long-running job waits for the time outside (`OutsideWait.until`).
   */
  readonly #timers = new Map<number, { readonly due: number; elapsed: boolean }>()

  bell?: PipeBell

  /** `processes`: how many threads the processes may have together. */
  constructor(readonly limits: { readonly memory: number; readonly processes: number } = { memory: DEFAULT_MAX_JOB_MEMORY_BYTES, processes: MAX_JOB_PROCS }) {
    this.#thread(this.#process({ pid: 1, parent: 0, memory: 0, session: 1, group: 1 }), 1, 'ready')
    this.#ready.push(1)
  }

  #process(p: Pick<Scheduled, 'pid' | 'parent' | 'memory' | 'session' | 'group'>, end: ProcessEnd | null = null): Scheduled {
    const made: Scheduled = { ...p, end, stopped: 0, ending: 0, news: 0, threads: new Map(), ends: new Map() }
    this.#procs.set(p.pid, made)
    return made
  }
  #thread(of: Scheduled, tid: number, state: Thread['state'], wait: Wait | null = null): Thread {
    const thread: Thread = { tid, of, state, wait }
    of.threads.set(tid, thread)
    this.#threads.set(tid, thread)
    return thread
  }

  /** The schedule that `snapshot` gave. A state that no schedule can be in is refused. */
  static restore(state: ProcessScheduleState, limits?: ProcessSchedule['limits']): ProcessSchedule {
    const s = new ProcessSchedule(limits), ready = new Set(state.ready), waiting = new Set<number>()
    const need = (ok: boolean): void => { if (!ok) throw new Error('PROCESS_SCHEDULE_STATE_INVALID') }
    s.#procs.clear()
    s.#threads.clear()
    s.#ready.length = 0
    for (const { pipe, bytes, parts = bytes === undefined ? [] : [bytes], events } of state.pipes) {
      need(pipe > 0 && pipe < state.nextPipe && !s.#pipes.has(pipe))
      const chunks = parts.filter(part => part.byteLength > 0)
      s.#pipes.set(pipe, { chunks, length: chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0), fed: false, read: new Set(), write: new Set(), kept: { read: 0, write: 0 } })
      if (events === undefined) continue
      need(events.length === 4 && events.every(n => Number.isSafeInteger(n) && n >= 0) && events.some(n => n > 0))
      const [came, room, again, shut] = events as [number, number, number, number]
      s.#pipes.get(pipe)!.events = { came, room, again, shut }
    }
    for (const { pid, parent, wait, end, memory, endedAt, interrupted, group = 1, session = 1, stopped = 0, ending = 0, news = 0, left, threads = [], ends } of state.processes) {
      need(pid > 0 && pid < state.nextPid && !s.#procs.has(pid) && memory >= 0)
      const p = s.#process({ pid, parent, memory: end !== null ? 0 : memory, session, group }, end)
      if (endedAt !== undefined) {
        need(end !== null && endedAt > 0)
        p.endedAt = endedAt
        s.#ends = Math.max(s.#ends, endedAt)
      }
      need((stopped === 0 || isStop(stopped)) && (ending === 0 || (stopped !== 0 && ending > 0 && ending <= 64)) && (news === 0 || parent !== 0 && news === (stopped !== 0 ? NEWS_STOPPED : NEWS_CONTINUED)))
      need(end === null || (stopped === 0 && news === 0))
      Object.assign(p, { stopped, ending, news })
      if (stopped !== 0) s.#halted++
      need(left === undefined || (threads.length > 0 && wait === null && interrupted === undefined))
      if (end !== null) { need(ends.length === 0 && threads.length === 0 && wait === null && interrupted === undefined && !ready.has(pid)); continue }
      for (const t of [...left === true ? [] : [{ tid: pid, wait, interrupted }], ...threads]) {
        need(t.tid > 0 && t.tid < state.nextPid && !s.#threads.has(t.tid) && (t.wait !== null) !== ready.has(t.tid))
        if (t.interrupted === true) { need(t.wait === null); s.#interrupted.add(t.tid) }
        s.#thread(p, t.tid, t.wait !== null ? 'waiting' : 'ready', t.wait)
        if (t.wait !== null) waiting.add(t.tid)
      }
      s.#memory += memory
      for (const { at, count } of ends) { need(count > 0 && s.#pipes.has(at.pipe)); s.#hold(pid, at, count) }
    }
    need(s.#procs.has(1) && ready.size === state.ready.length && state.ready.every(tid => s.#threads.has(tid)))
    for (const tid of s.#threads.keys()) need(tid === s.#threads.get(tid)!.of.pid || !s.#procs.has(tid))
    const order = state.waiting ?? [...waiting].sort(byPid)
    need(order.length === waiting.size && new Set(order).size === order.length && order.every(tid => waiting.has(tid)))
    for (const tid of order) s.#waiting.add(tid)
    for (const at of state.kept ?? []) { need(s.#pipes.has(at.pipe)); s.keep(at) }
    for (const { read, write } of s.#pipes.values()) need(read.size + write.size > 0)
    need(state.cut === undefined || (state.ready[0] === state.cut.pid && state.cut.used >= 0))
    s.#ready.push(...state.ready)
    s.#cut = state.cut ?? null
    s.#nextPid = state.nextPid
    s.#nextPipe = state.nextPipe
    return s
  }

  /** The schedule between two turns. */
  snapshot(): ProcessScheduleState {
    if (this.#running !== null) throw new Error(`PROCESS_SCHEDULE_RUNNING:${this.#running.tid}`)
    const interrupted = (tid: number) => this.#interrupted.has(tid) ? { interrupted: true as const } : {}
    const kept = [...this.#pipes].sort(([a], [b]) => a - b).flatMap(([pipe, ends]) => (['read', 'write'] as const).flatMap(end => Array.from({ length: ends.kept[end] }, () => ({ pipe, end }))))
    return {
      nextPid: this.#nextPid, nextPipe: this.#nextPipe, ready: [...this.#ready],
      ...([...this.#procs.values()].some(p => p.threads.size > 1) ? { waiting: [...this.#waiting] } : {}),
      ...(this.#cut === null ? {} : { cut: this.#cut }),
      processes: [...this.#procs.values()].sort((a, b) => a.pid - b.pid).map(({ pid, parent, threads, end, memory, endedAt, group, session, stopped, ending, news, ends }) => ({
        pid, parent, wait: threads.get(pid)?.wait ?? null, end, memory: end !== null ? 0 : memory, ...(endedAt === undefined ? {} : { endedAt }), ...interrupted(pid), ...(group === 1 ? {} : { group }), ...(session === 1 ? {} : { session }),
        ...(stopped === 0 ? {} : { stopped }), ...(ending === 0 ? {} : { ending }), ...(news === 0 ? {} : { news }),
        ...(end !== null || threads.has(pid) ? {} : { left: true as const }),
        ...(threads.size < 2 && (end !== null || threads.has(pid)) ? {} : { threads: [...threads.values()].filter(t => t.tid !== pid).sort((a, b) => a.tid - b.tid).map(({ tid, wait }) => ({ tid, wait, ...interrupted(tid) })) }),
        ends: [...ends.values()].sort((a, b) => a.at.pipe - b.at.pipe || (a.at.end < b.at.end ? -1 : 1)).map(({ at, count }) => ({ at, count })),
      })),
      pipes: [...this.#pipes].sort(([a], [b]) => a - b).map(([pipe, { chunks, events: e }]) => {
        const parts = joined(chunks), [bytes = new Uint8Array(0)] = parts, events = e === undefined ? {} : { events: [e.came, e.room, e.again, e.shut] }
        return parts.length < 2 && bytes instanceof Uint8Array ? { pipe, bytes, ...events } : { pipe, parts, ...events }
      }),
      ...(kept.length === 0 ? {} : { kept }),
    }
  }

  /** The PID the next child gets. */
  get nextPid(): number { return this.#nextPid }
  /** The memories of the processes that live. */
  get memory(): number { return this.#memory }
  /** The processes of the threads that are ready to run, the next first. */
  get ready(): readonly number[] { return this.#ready.filter(this.#may).map(tid => this.#threads.get(tid)!.of.pid) }
  /** Whether that thread's process is not stopped. */
  readonly #may = (tid: number): boolean => this.#halted === 0 || this.#threads.get(tid)!.of.stopped === 0
  /** How many processes there is a record of. */
  get size(): number { return this.#procs.size }

  /** Whether there is a process `pid`: one that lives, or whose end nobody has asked about. */
  has(pid: number): boolean { return this.#procs.has(pid) }
  live(pid: number): boolean { return this.#procs.get(pid)?.end === null }
  /** Whether nothing of `pid` can go on now. */
  waits(pid: number): boolean { return this.live(pid) && [...this.#procs.get(pid)!.threads.values()].every(t => t.state === 'waiting') }
  /** All of them, those too that ended and nobody has asked about. */
  get pids(): number[] { return [...this.#procs.keys()].sort(byPid) }
  /** What `/proc` says of `pid`, by its thread `tid`. */
  about(pid: number, tid = pid): ProcessAbout | undefined {
    const p = this.#procs.get(pid), thread = p?.threads.get(tid)
    if (p === undefined || thread === undefined && tid !== pid) return undefined
    const { parent, group, session, threads, memory, end, stopped } = p, asked = thread === undefined ? [...threads.values()] : [thread]
    return { parent, group, session, threads: threads.size, memory, end, state: end !== null ? 'Z' : stopped !== 0 ? 'T' : asked.some(t => t.state !== 'waiting') ? 'R' : 'S' }
  }
  /** The threads of `pid`, by their IDs. */
  threadsOf(pid: number): number[] { return [...this.#procs.get(pid)?.threads.keys() ?? []].sort(byPid) }

  #one(pid: number): Scheduled {
    const p = this.#procs.get(pid)
    if (p === undefined || p.end !== null) throw new Error(`PROCESS_SCHEDULE_NOT_LIVE:${pid}`)
    return p
  }
  /** The thread of `pid` that runs. */
  #runs(pid: number): Thread {
    if (this.#running?.of.pid !== pid) throw new Error(`PROCESS_SCHEDULE_NOT_RUNNING:${pid}`)
    return this.#running
  }
  /** The thread of `pid` that runs, or its first. */
  #asks(pid: number): number { return this.#running?.of.pid === pid ? this.#running.tid : pid }

  /**
   * Who runs now. `below`: threads that cannot go on yet, whatever they wait for, because the host runs the others from
   * inside a call of theirs. They keep their place.
   */
  next(below: ReadonlySet<number> = NOBODY, time?: RunTime): SchedulePick {
    const run = (thread: Thread): SchedulePick => ({ kind: 'run', pid: thread.of.pid, tid: thread.tid })
    if (this.#running !== null) return run(this.#running)
    const may = (tid: number): boolean => !below.has(tid) && this.#may(tid)
    // Those whose time has come go on; where nobody can, the clock is set to the one that is due first
    const sleepers = this.#sleepers(), now = time?.now ?? 0
    for (const [tid, timer] of sleepers) if (timer.due <= now) this.#elapse(tid, timer)
    let at = this.#ready.findIndex(may)
    const first = at < 0 ? sleepers.find(([tid, timer]) => !timer.elapsed && may(tid)) : undefined
    if (first !== undefined) {
      time?.reach(first[1].due)
      this.#elapse(...first)
      at = this.#ready.findIndex(may)
    }
    if (at >= 0) {
      const thread = this.#threads.get(this.#ready.splice(at, 1)[0]!)!
      thread.state = 'running'
      this.#running = thread
      return run(thread)
    }
    const { end } = this.#procs.get(1)!
    if (this.#ready.some(this.#may)) return { kind: 'deadlock' }
    // Those that the first process leaves behind go on in a session of their own, or as long as what they wait for comes by itself
    for (const { pid, tid, outside } of this.outside()) if (this.#may(tid) && (end === null || outside.until !== undefined || outside.http !== undefined || outside.fed === true || this.#procs.get(pid)!.session !== 1)) return { kind: 'idle' }
    return end === null ? { kind: 'deadlock' } : { kind: 'done', ...end }
  }

  /** What of a wait is for something outside the job. */
  #outsideOf(wait: Wait | null): OutsideWait | undefined {
    if (wait === null || wait.kind === 'child') return undefined
    const fed = wait.kind === 'pipe' ? wait.ends.map(at => at.end === 'read' && this.#pipes.get(at.pipe)?.fed) : [], [answers, news] = [fed.includes(true), fed.includes('news')]
    return answers || news ? { ...wait.outside, ...(answers ? { fed: true } : {}), ...(news ? { news: true } : {}) } : wait.outside
  }
  /** The threads that wait for something outside the job, by their IDs. */
  outside(): { readonly pid: number; readonly tid: number; readonly outside: OutsideWait }[] {
    return [...this.#threads.values()].flatMap(({ tid, of, wait }) => { const outside = this.#outsideOf(wait); return outside === undefined ? [] : [{ pid: of.pid, tid, outside }] })
      .sort((a, b) => a.tid - b.tid)
  }

  /** Something happened outside the job: the thread `tid` looks whether it is what it waits for. */
  wake(tid: number): void { const thread = this.#threads.get(tid); if (thread?.state === 'waiting') this.#wake([thread]) }

  /** Whom a signal is for that `pid` takes itself: its first thread if that waits, as on Linux, or the one that has waited for longest. */
  #listener(pid: number, may: (tid: number) => boolean = () => true): number | undefined {
    if (this.#threads.get(pid)?.state === 'waiting' && may(pid)) return pid
    for (const tid of this.#waiting) if (this.#threads.get(tid)!.of.pid === pid && may(tid)) return tid
    return undefined
  }
  /** A signal is there that `pid` takes itself: a wait it is in ends, of a thread that `may` take it. */
  interrupt(pid: number, may?: (tid: number) => boolean): void {
    const tid = this.#listener(pid, may)
    if (tid !== undefined) this.interruptThread(pid, tid)
  }
  /** Ends the wait that the thread `tid` of `pid` may be in. Whether there is such a thread. */
  interruptThread(pid: number, tid: number): boolean {
    const thread = this.#threads.get(tid)
    if (thread?.of.pid !== pid) return false
    if (thread.state === 'waiting') {
      this.#interrupted.add(tid)
      this.#wake([thread])
    }
    return true
  }
  /** That thread looks again whether it has to wait. */
  rouse(pid: number, may?: (tid: number) => boolean): void {
    const tid = this.#listener(pid, may)
    if (tid !== undefined) this.wake(tid)
  }

  /** Whether a signal ended the wait of `pid`, or a thread that woke it, which is told once. */
  interrupted(pid: number): boolean { return this.#interrupted.delete(this.#asks(pid)) }

  /** Whether a wait was ended whose thread has not been told yet (`interrupted`). */
  get untold(): boolean { return this.#interrupted.size > 0 }

  /** The process that has just begun to wait does not after all. */
  unblock(pid: number): void {
    const last = [...this.#waiting].findLast(tid => this.#threads.get(tid)!.of.pid === pid), thread = last === undefined ? undefined : this.#threads.get(last)
    if (this.#running !== null || thread === undefined) throw new Error(`PROCESS_SCHEDULE_NOT_WAITING:${pid}`)
    this.#waiting.delete(thread.tid)
    thread.state = 'running'
    thread.wait = null
    this.#running = thread
  }

  /** The turn of the process that runs is over: it goes on after those that are ready. */
  pass(pid: number): void { this.#ready.push(this.#stops(pid)) }

  /**
   * The step is over within a turn of the process that runs, which has used `used` of it. It goes on with the rest in the next
   * step, so the processes take the same turns however a job is cut into steps.
   */
  cut(pid: number, used: number): void { const tid = this.#stops(pid); this.#ready.unshift(tid); this.#cut = { pid: tid, used } }

  #stops(pid: number): number {
    const thread = this.#runs(pid)
    thread.state = 'ready'
    this.#running = null
    return thread.tid
  }

  /** What the process that `next` has picked used of its turn before, in the last step. */
  taken(pid: number): number {
    const used = this.#cut?.pid === this.#asks(pid) ? this.#cut.used : 0
    this.#cut = null
    return used
  }

  /**
   * Starts a child of the process that runs: it runs now, and its parent next. A `fork` has its parent's pipe ends and memory,
   * another the `ends` given. `later`: the parent cannot be stopped here, and goes on; the child runs after those that are ready.
   */
  start(parent: number, child: { readonly fork: true } | { readonly ends: readonly PipeEnd[]; readonly later?: boolean }): number | 'EAGAIN' | 'ENOMEM' {
    const from = this.#one(parent), fork = 'fork' in child, later = !fork && child.later === true, memory = fork ? from.memory : 0
    const by = this.#runs(parent)
    if (this.#threads.size >= this.limits.processes) return 'EAGAIN'
    if (this.#memory + memory > this.limits.memory) return 'ENOMEM'
    const pid = this.#nextPid++, thread = this.#thread(this.#process({ pid, parent, memory, session: from.session, group: from.group }), pid, later ? 'ready' : 'running')
    this.#memory += memory
    if (fork) for (const { at, count } of from.ends.values()) this.#hold(pid, at, count)
    else for (const at of child.ends) this.#hold(pid, at, 1)
    if (later) this.#ready.push(pid)
    else {
      by.state = 'ready'
      this.#ready.unshift(by.tid)
      this.#running = thread
    }
    return pid
  }

  /** Starts a thread of the process that runs. It runs after those that are ready, and the one that started it goes on. */
  startThread(pid: number): number | 'EAGAIN' {
    const { of } = this.#runs(pid)
    if (this.#threads.size >= this.limits.processes) return 'EAGAIN'
    const { tid } = this.#thread(of, this.#nextPid++, 'ready')
    this.#ready.push(tid)
    return tid
  }

  /** The thread of `pid` that runs has ended, which is not the last. */
  endThread(pid: number): void {
    const { tid, of } = this.#runs(pid)
    if (of.threads.size < 2) throw new Error(`PROCESS_SCHEDULE_LAST_THREAD:${pid}`)
    this.#running = null
    this.#forget(tid)
  }

  /** Another program takes the place of the one in `pid`: the thread that runs is its first from here on, and the only one. */
  alone(pid: number): void {
    const { of } = this.#runs(pid)
    for (const tid of [...of.threads.keys()]) this.#forget(tid)
    this.#running = this.#thread(of, pid, 'running')
  }

  /** The thread `tid` is no more. */
  #forget(tid: number): void {
    const at = this.#ready.indexOf(tid)
    if (at >= 0) this.#ready.splice(at, 1)
    this.#waiting.delete(tid)
    this.#timers.delete(tid)
    this.#interrupted.delete(tid)
    this.#threads.get(tid)?.of.threads.delete(tid)
    this.#threads.delete(tid)
  }

  /**
   * The memory of `pid` is `bytes` now. Answers the process that has to end for the job to be within its limit, if one has to:
   * the youngest but the first, which alone always fits.
   */
  holds(pid: number, bytes: number): number | null {
    const p = this.#one(pid)
    this.#memory += bytes - p.memory
    p.memory = bytes
    return this.over()
  }
  over(): number | null {
    if (this.#memory <= this.limits.memory) return null
    let youngest = 1
    for (const p of this.#procs.values()) if (p.end === null && p.pid > youngest) youngest = p.pid
    return youngest === 1 ? null : youngest
  }

  /**
   * `pid` ended: its pipe ends close, and its parent may go on. Answers the process groups with stopped processes that nobody is
   * left to continue (`orphaned`): they are to be hung up.
   */
  end(pid: number, end: ProcessEnd): readonly number[] {
    const p = this.#one(pid)
    const watched = this.#halted === 0 ? [] : [...new Set([p.group, ...[...this.#procs.values()].filter(c => c.parent === pid && c.end === null).map(c => c.group)])].filter(group => !this.orphaned(group))
    if (p.stopped !== 0) this.#halted--
    p.stopped = p.ending = p.news = 0
    if (this.#running?.of === p) this.#running = null
    for (const tid of [...p.threads.keys()]) this.#forget(tid)
    p.end = end
    p.endedAt = ++this.#ends
    this.#memory -= p.memory
    for (const { at } of [...p.ends.values()].sort((a, b) => a.at.pipe - b.at.pipe || (a.at.end < b.at.end ? -1 : 1))) this.#drop(pid, at)
    p.ends.clear()
    // Nobody waits for the children it leaves
    for (const child of this.#procs.values()) {
      if (child.parent !== pid) continue
      child.parent = child.news = 0
      if (child.end !== null) this.#procs.delete(child.pid)
    }
    const parent = this.#procs.get(p.parent)
    if (parent === undefined) { if (pid !== 1) this.#procs.delete(pid) }
    else this.#tell(p)
    return watched.filter(group => this.orphaned(group) && this.members(group).some(at => this.#procs.get(at)!.stopped !== 0)).sort(byPid)
  }
  /** The parent of `p` goes on if it waits for what has happened to it. */
  #tell(p: Scheduled): void {
    this.#wake([...this.#procs.get(p.parent)?.threads.values() ?? []].filter(({ wait }) =>
      wait?.kind === 'child' && (wait.pid === p.pid || wait.pid === -1 && (wait.group ?? p.group) === p.group) && (p.end !== null || ((wait.news ?? 0) & p.news) !== 0)))
  }

  /** `signal` stops `pid`: none of its threads is picked any more. The one that runs goes on until it leaves its turn. Whether it was not stopped yet. */
  stop(pid: number, signal: number): boolean {
    const p = this.#one(pid)
    if (p.stopped !== 0) return false
    p.stopped = signal
    p.news = p.parent === 0 ? 0 : NEWS_STOPPED
    this.#halted++
    this.#tell(p)
    return true
  }
  /** `pid` goes on where it was; who waits to read or write asks again, since a terminal may have another foreground by now. Answers the signal that ends it now, or 0; null where it was not stopped. */
  continue(pid: number): number | null {
    const p = this.#one(pid), { ending } = p
    if (p.stopped === 0) return null
    p.stopped = p.ending = 0
    p.news = p.parent === 0 ? 0 : NEWS_CONTINUED
    this.#halted--
    this.#wake([...p.threads.values()].filter(({ wait }) => wait?.kind === 'pipe'))
    this.#tell(p)
    return ending
  }
  /** The signal that stopped `pid`, or 0. */
  stoppedBy(pid: number): number { return this.#halted === 0 ? 0 : this.#procs.get(pid)?.stopped ?? 0 }
  /** `signal` ends the stopped `pid` once it is continued. Of several the lowest does. */
  endsLater(pid: number, signal: number): void { const p = this.#one(pid); p.ending = p.ending === 0 ? signal : Math.min(p.ending, signal) }
  /** Whether no process of `group` has a parent in another group of its session, so that nobody is there who would continue it. */
  orphaned(group: number): boolean {
    return !this.members(group).some(pid => {
      const { parent, session } = this.#procs.get(pid)!, from = this.#procs.get(parent)
      return from !== undefined && from.end === null && from.session === session && from.group !== group
    })
  }

  /** `child` never ran, since its program is none: nobody hears of it. */
  abandon(child: number): void {
    this.end(child, { exitCode: 127, signal: null })
    this.#procs.delete(child)
  }

  /** `pid` begins a session and a process group of its own, or leads one already. Not one that leads a group alone: others may be in that. */
  setsid(pid: number): 'EPERM' | null {
    const p = this.#one(pid)
    if (p.session === pid) return null
    if (p.group === pid) return 'EPERM'
    p.session = p.group = pid
    return null
  }

  /** `pid` puts `target`, itself or a child, into the process group `group`, or into one that this begins. */
  setpgid(pid: number, target: number, group: number): 'ESRCH' | 'EPERM' | null {
    const { session } = this.#one(pid), p = this.#procs.get(target)
    if (p === undefined || p.end !== null || (target !== pid && p.parent !== pid)) return 'ESRCH'
    if (p.session !== session || p.session === target || (group !== target && !this.within(session, group))) return 'EPERM'
    p.group = group
    return null
  }
  /** Whether the process group `group` has a process that lives in `session`. */
  within(session: number, group: number): boolean { return this.members(group).some(at => this.#procs.get(at)!.session === session) }
  /** Whether `pid` may start a child in the process group `group` (`startsIn`). */
  mayStartIn(pid: number, group: number): boolean { return group === 0 || group === -1 || this.within(this.#one(pid).session, group) }
  /** `child` has just started: into the process group `group`, or one of its own (0), or a session of its own (-1). */
  startsIn(child: number, group: number): void {
    const p = this.#one(child)
    p.group = group > 0 ? group : child
    if (group === -1) p.session = child
  }
  /**
   * Whom a signal is for that `pid` sends to `to`, as `kill` has it: a process, the group of `pid` (0), all but `pid` and the first (-1), or
   * the group -`to`. Those that live, by PID and `pid` last, since it may end. Null where nobody is, not even one that has ended and nobody has asked about.
   */
  targets(pid: number, to: number): number[] | null {
    const group = to === 0 ? this.#one(pid).group : -to
    const all = to > 0 ? this.#procs.has(to) ? [to] : [] : [...this.#procs.values()].filter(p => to === -1 ? p.pid !== pid && p.pid !== 1 : p.group === group).map(p => p.pid).sort(byPid)
    if (all.length === 0) return null
    const live = all.filter(at => this.#procs.get(at)!.end === null)
    return live.includes(pid) ? [...live.filter(at => at !== pid), pid] : live
  }
  /** The process group and session of `pid`; undefined once it has ended and been asked about. */
  placeOf(pid: number): { readonly group: number; readonly session: number } | undefined {
    const p = this.#procs.get(pid)
    return p === undefined ? undefined : { group: p.group, session: p.session }
  }
  /** Those that live of a process group, by PID. */
  members(group: number): number[] { return [...this.#procs.values()].filter(p => p.end === null && p.group === group).map(p => p.pid).sort(byPid) }

  /** The children of `pid` that live or that it has not asked about. */
  childrenOf(pid: number): number {
    let n = 0
    for (const { parent } of this.#procs.values()) if (parent === pid) n++
    return n
  }

  /**
   * How child `child` ended, or its `news` of the kinds asked for: either can be asked once. `null` while there is neither; `wait`: then
   * the process waits for it. -1: any child, or any of the process group `about.group`, none of which has anything to tell (`firstToTell`).
   */
  reap(pid: number, child: number, wait: boolean, about: { readonly group?: number; readonly news?: number } = {}): ProcessEnd | ProcessNews | 'ECHILD' | null {
    this.#one(pid)
    const c = this.#procs.get(child), news = c === undefined ? 0 : c.news & (about.news ?? 0)
    if (child !== -1 && (c === undefined || c.parent !== pid)) return 'ECHILD'
    if (c !== undefined && c.end !== null) {
      this.#procs.delete(child)
      return c.end
    }
    if (news !== 0) {
      c!.news = 0
      return news === NEWS_STOPPED ? { stopped: c!.stopped } : { continued: true }
    }
    if (wait) this.#block(pid, { kind: 'child', pid: child, ...about })
    return null
  }

  /**
   * What `reap` of any child of `pid`, or of any in a process group, is about: of those that have ended the one that did first, else the
   * first by PID with `news`, -1 while none has either (which `reap` waits for), and `null` where there is no such child.
   */
  firstToTell(pid: number, { group, news = 0 }: { readonly group?: number; readonly news?: number } = {}): number | null {
    let first: Scheduled | undefined, told = Infinity, any = false
    for (const c of this.#procs.values()) {
      if (c.parent !== pid || (group !== undefined && c.group !== group)) continue
      any = true
      if (c.endedAt !== undefined && (first === undefined || c.endedAt < first.endedAt!)) first = c
      if ((c.news & news) !== 0) told = Math.min(told, c.pid)
    }
    return first?.pid ?? (told !== Infinity ? told : any ? -1 : null)
  }

  /** A new pipe, both ends of which `pid` holds. */
  pipe(pid: number): number {
    this.#one(pid)
    const pipe = this.#nextPipe++
    this.#pipes.set(pipe, { chunks: [], length: 0, fed: false, read: new Set(), write: new Set(), kept: { read: 0, write: 0 } })
    this.#hold(pid, { pipe, end: 'read' }, 1)
    this.#hold(pid, { pipe, end: 'write' }, 1)
    return pipe
  }

  /** `pid` has one more descriptor for an end. */
  open(pid: number, at: PipeEnd): void { this.#one(pid); this.#hold(pid, at, 1) }

  /** `pid` has one less. */
  close(pid: number, at: PipeEnd): void {
    const p = this.#procs.get(pid), key = `${at.pipe}:${at.end}`, held = p?.ends.get(key)
    if (p === undefined || held === undefined || --held.count > 0) return
    p.ends.delete(key)
    this.#drop(pid, at)
  }

  /** The end stays open though no process has it: a connection's that nobody has accepted yet, or a descriptor's on its way to another process. As often as that is so. */
  keep(at: PipeEnd): void {
    const pipe = this.#pipes.get(at.pipe)!
    pipe.kept[at.end]++
    pipe[at.end].add(KEPT)
  }
  /** It is kept once less. */
  leave(at: PipeEnd): void {
    const kept = this.#pipes.get(at.pipe)?.kept
    if (kept !== undefined && kept[at.end] > 0 && --kept[at.end] === 0) this.#drop(KEPT, at)
  }
  /** The end closes for all that hold it. */
  shut(at: PipeEnd): void {
    const holders = this.#pipes.get(at.pipe)?.[at.end]
    if (holders === undefined || holders.size === 0) return
    for (const pid of holders) this.#procs.get(pid)?.ends.delete(`${at.pipe}:${at.end}`)
    holders.clear()
    this.#pipes.get(at.pipe)!.kept[at.end] = 0
    this.#drop(KEPT, at)
  }

  #hold(pid: number, at: PipeEnd, count: number): void {
    const { ends } = this.#procs.get(pid)!, key = `${at.pipe}:${at.end}`, held = ends.get(key), pipe = this.#pipes.get(at.pipe)
    if (pipe === undefined) throw new Error(`PROCESS_SCHEDULE_UNKNOWN_PIPE:${at.pipe}`)
    if (held === undefined) ends.set(key, { at, count }); else held.count += count
    pipe[at.end].add(pid)
  }
  /** `pid` no longer holds the end `at`. Whoever waits at the other one goes on when nobody does. */
  #drop(pid: number, at: PipeEnd): void {
    const pipe = this.#pipes.get(at.pipe)!
    pipe[at.end].delete(pid)
    if (pipe[at.end].size > 0) return
    this.#changed(at.pipe)
    if (pipe.read.size === 0 && pipe.write.size === 0) this.#pipes.delete(at.pipe)
    else this.#rings(at.pipe, 'shut')
  }

  /** Tells who wants to know that something has happened at the pipe. */
  #rings(pipe: number, what: 'came' | 'room' | 'shut', again = false): void {
    const number = this.bell?.ring() ?? 0
    if (number === 0) return
    const events = this.#pipes.get(pipe)!.events ??= { ...NO_EVENTS }
    events[what] = number
    if (again) events.again = number
    this.bell!.rang(pipe, what, again)
  }
  /** The last events at a pipe. */
  events(pipe: number): Readonly<PipeEvents> { return this.#pipes.get(pipe)?.events ?? NO_EVENTS }
  /** The pipes that somebody waits to read. */
  awaited(): Set<number> {
    const pipes = new Set<number>()
    for (const tid of this.#waiting) {
      const { wait } = this.#threads.get(tid)!
      if (wait?.kind === 'pipe') for (const { pipe, end } of wait.ends) if (end === 'read') pipes.add(pipe)
    }
    return pipes
  }

  /** What a pipe holds, how much more goes into it, and whether anyone holds the other end. */
  state(pipe: number): { readonly length: number; readonly room: number; readonly readers: boolean; readonly writers: boolean } {
    const { length, read, write } = this.#pipes.get(pipe) ?? { length: 0, read: NOBODY, write: NOBODY }
    return { length, room: Math.max(0, PROCESS_PIPE_CAPACITY - length), readers: read.size > 0, writers: write.size > 0 }
  }

  /**
   * How many of `bytes` the process may write now (`put`). 0: none, and with `wait` it waits for room; `EPIPE`: nobody can read
   * them. `stays`: its program cannot stop where it waits.
   */
  mayWrite(pid: number, pipe: number, bytes: number, wait: boolean, stays = false): number | 'EPIPE' {
    const at = this.#pipes.get(pipe)
    if (at === undefined || at.read.size === 0) return 'EPIPE'
    const room = this.roomFor(pid, pipe, wait && stays), whole = Math.min(bytes, PROCESS_PIPE_ATOMIC)
    if (room >= whole) return Math.min(room, bytes)
    if (wait) this.#block(pid, { kind: 'pipe', ends: [{ pipe, end: 'write' }], room: whole })
    return 0
  }
  /**
   * How much goes into `pipe` before `pid` has to wait. The others run inside the wait of one that `stays`, and a reader that then
   * waits there for more would never get it: such a one writes on, unless nobody else could read.
   */
  roomFor(pid: number, pipe: number, stays: boolean): number {
    const { length, read } = this.#pipes.get(pipe)!
    const others = read.size > (read.has(pid) ? 1 : 0)
    return Math.max(0, (stays && others ? UNSTOPPED_PIPE_BYTES : PROCESS_PIPE_CAPACITY) - length)
  }
  /**
   * What is written to `pipe` comes from outside the job, by `put` between two steps: who waits to read it waits for that. A checkpoint does not say so:
   * who restores it has to. `news`: nobody has asked for it, so a job whose first process has ended does not go on for it alone.
   */
  feed(pipe: number, fed: boolean | 'news'): void { this.#pipes.get(pipe)!.fed = fed }
  fedAt(pipe: number): boolean | 'news' { return this.#pipes.get(pipe)?.fed ?? false }
  /** Puts in what `mayWrite` allowed. The bytes are the pipe's from here on. */
  put(pipe: number, bytes: PipeBytes): void {
    if (bytes.byteLength === 0) return
    const at = this.#pipes.get(pipe)!
    at.chunks.push(bytes)
    at.length += bytes.byteLength
    this.#changed(pipe)
    this.#rings(pipe, 'came')
  }
  /** The pipe holds these bytes now in the place of all it did: it is a counter's (`eventfd`). `what`: whether they were written or left by a read. */
  replace(pipe: number, bytes: Uint8Array, what: 'came' | 'room'): void {
    const at = this.#pipes.get(pipe)!
    at.chunks = bytes.byteLength === 0 ? [] : [bytes]
    at.length = bytes.byteLength
    this.#changed(pipe)
    this.#rings(pipe, what)
  }

  /** What a pipe holds, as it lies there. */
  chunks(pipe: number): readonly PipeBytes[] { return this.#pipes.get(pipe)?.chunks ?? [] }
  /** Nobody gets what the pipe holds any more. */
  empty(pipe: number): void {
    const at = this.#pipes.get(pipe)
    if (at === undefined || at.length === 0) return
    const full = PROCESS_PIPE_CAPACITY - at.length < PROCESS_PIPE_ATOMIC
    at.chunks.length = at.length = 0
    this.#changed(pipe)
    this.#rings(pipe, 'room', full)
  }
  /** Those that wait to read the pipe look again: it has no new bytes, but its terminal another mode, or the end of a file. */
  stir(pipe: number): void {
    this.rouseReaders(pipe)
    if (this.#pipes.has(pipe)) this.#rings(pipe, 'came')
  }
  /** Those that wait to read the pipe look again whether they still have to. */
  rouseReaders(pipe: number): void {
    this.#wake([...this.#threads.values()].filter(({ wait }) => wait?.kind === 'pipe' && wait.ends.some(at => at.pipe === pipe && at.end === 'read')))
  }

  /** Waits until `bytes` go into the pipe at once, or nobody can read them any more. */
  waitForRoom(pid: number, pipe: number, bytes: number): void { this.#block(pid, { kind: 'pipe', ends: [{ pipe, end: 'write' }], room: bytes }) }

  /** Up to `most` bytes; empty at the end of the pipe. `null`: there are none yet, and with `wait` the process waits for them. `keep`: they stay there. */
  read(pid: number, pipe: number, most: number, wait: boolean, keep = false): Uint8Array | null {
    const at = this.#pipes.get(pipe)
    if (at === undefined || most === 0 || at.length === 0 && at.write.size === 0) return new Uint8Array(0)
    if (at.length === 0) {
      if (wait) this.#block(pid, { kind: 'pipe', ends: [{ pipe, end: 'read' }], room: 0 })
      return null
    }
    const out = new Uint8Array(Math.min(most, at.length))
    let filled = 0, whole = 0
    while (filled < out.length) {
      const head = at.chunks[whole]!, take = Math.min(head.byteLength, out.length - filled)
      // Before anything here changes: who lacks bytes of the store makes the call again once it has them
      if (head instanceof Uint8Array) out.set(head.subarray(0, take), filled)
      else head.readInto(out.subarray(filled, filled + take))
      filled += take
      if (take < head.byteLength && !keep) at.chunks[whole] = head.subarray(take); else whole++
    }
    if (keep) return out
    const full = PROCESS_PIPE_CAPACITY - at.length < PROCESS_PIPE_ATOMIC
    at.chunks.splice(0, whole)
    at.length -= filled
    this.#changed(pipe)
    this.#rings(pipe, 'room', full && PROCESS_PIPE_CAPACITY - at.length >= PROCESS_PIPE_ATOMIC)
    return out
  }

  /** Waits until one of `ends` can be read or written, or for something `outside` the job. */
  waitFor(pid: number, ends: readonly PipeEnd[], outside?: OutsideWait): void {
    this.#block(pid, { kind: 'pipe', ends, room: PROCESS_PIPE_ATOMIC, ...(outside === undefined ? {} : { outside }) })
  }

  /** Waits as `waitFor` does, and until `due`, a time of the run (`RunTime`). */
  sleep(pid: number, ends: readonly PipeEnd[], due: number): void {
    const { tid } = this.#runs(pid)
    this.waitFor(pid, ends)
    this.#timers.set(tid, { due, elapsed: false })
  }

  /** The thread of `pid` that runs waits at the word `at` until one wakes it (`interrupted`), or until a time: `due` in a one-shot run, or `outside`. */
  waitAt(pid: number, at: number | string, until: { readonly due?: number; readonly outside?: OutsideWait } = {}): void {
    const { tid } = this.#runs(pid)
    this.#block(pid, { kind: 'futex', at, ...(until.outside === undefined ? {} : { outside: until.outside }) })
    if (until.due !== undefined) this.#timers.set(tid, { due: until.due, elapsed: false })
  }

  /** Wakes up to `count` threads of `pid`, or of any process at a word of shared memory, that wait at the word `at`, those that have for longest, in that order. Answers how many. */
  wakeAt(pid: number, at: number | string, count: number): number {
    const woken = [...this.#waiting].map(tid => this.#threads.get(tid)!).filter(({ of, wait }) => (of.pid === pid || typeof at === 'string') && wait?.kind === 'futex' && wait.at === at).slice(0, count)
    for (const thread of woken) { this.#interrupted.add(thread.tid); this.#wake([thread]) }
    return woken.length
  }

  /** The time limit of the wait that `pid` is in, or has been woken from and not left (`awake`). */
  timer(pid: number): { readonly due: number; readonly elapsed: boolean } | undefined { return this.#timers.get(this.#asks(pid)) }

  /** The wait of `pid` is over. */
  awake(pid: number): void { this.#timers.delete(this.#asks(pid)) }

  /** Whether another could run after a turn: one is ready, or waits until a time. */
  get contended(): boolean { return this.#ready.some(this.#may) || this.#sleepers().some(([tid]) => this.#may(tid)) }

  /** The threads that wait until a time, the first due first, then by their IDs. */
  #sleepers(): [number, { readonly due: number; elapsed: boolean }][] {
    return [...this.#timers].filter(([tid]) => this.#waiting.has(tid)).sort(([a, x], [b, y]) => x.due - y.due || byPid(a, b))
  }

  #elapse(tid: number, timer: { elapsed: boolean }): void {
    timer.elapsed = true
    this.wake(tid)
  }

  /** Whose turn it is, and of which thread. */
  get running(): number | null { return this.#running?.of.pid ?? null }
  get thread(): number | null { return this.#running?.tid ?? null }
  /** How many pipes there are. */
  get pipes(): number { return this.#pipes.size }
  /** The parent of `pid`; 0 once that has ended. */
  parentOf(pid: number): number { return this.#procs.get(pid)?.parent ?? 0 }
  /** Whether one process is all that runs: asked at every turn, so without a list of them. */
  single(): boolean {
    let running = 0
    for (const p of this.#procs.values()) if (p.end === null && ++running > 1) return false
    return running === 1
  }
  /** The processes that live, by PID. */
  living(): number[] { return [...this.#procs.values()].filter(p => p.end === null).map(p => p.pid).sort(byPid) }
  /** How `pid` ended, if there is a record of it. */
  endOf(pid: number): ProcessEnd | null { return this.#procs.get(pid)?.end ?? null }

  /** What the thread `tid` waits for now. */
  waitOf(tid: number): Wait | null { return this.#threads.get(tid)?.wait ?? null }

  /** The bytes in the pipes that take memory. */
  *held(): Generator<Uint8Array> { for (const { chunks } of this.#pipes.values()) for (const chunk of chunks) if (chunk instanceof Uint8Array) yield chunk }

  #block(pid: number, wait: Wait): void {
    const thread = this.#runs(pid)
    this.#running = null
    thread.state = 'waiting'
    thread.wait = wait
    this.#waiting.add(thread.tid)
  }

  #wake(woken: Thread[]): void {
    for (const thread of woken.sort((a, b) => byPid(a.tid, b.tid))) {
      thread.state = 'ready'
      thread.wait = null
      this.#waiting.delete(thread.tid)
      this.#ready.push(thread.tid)
    }
  }

  /** Whoever waits at `pipe` and has got what it waits for goes on. */
  #changed(pipe: number): void {
    const { length, room, readers, writers } = this.state(pipe)
    this.#wake([...this.#threads.values()].filter(({ wait }) =>
      wait?.kind === 'pipe' && wait.ends.some(at => at.pipe === pipe && (at.end === 'read' ? length > 0 || !writers : room >= wait.room || !readers))))
  }
}
