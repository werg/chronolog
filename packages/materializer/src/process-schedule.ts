/**
 * Which process of a job runs next, and what its processes wait for (docs/FASTER_PROGRAMS.md, "A job and its processes";
 * modelled in `specs/tla/ProcessSchedule.tla`). Nothing here depends on the host: the same calls in the same order give the
 * same schedule on every device, and `proofs/wasi/core/src/schedule.rs` makes the same choices in a proof.
 *
 * One process runs at a time. A new child runs at once and its parent next; one that has waited goes to the end of the
 * queue, several of them by PID.
 */

/** The fuel of one turn, after which a process lets the others go on. */
export const PROCESS_TURN_FUEL = 100_000_000
export const PROCESS_PIPE_CAPACITY = 65_536
/** The work that stands for a second of a wait with a time limit, while the processes of a one-shot run compute beside it. */
export const PROCESS_WORK_PER_SECOND = 1_500_000_000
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
}

export type Wait =
  | { readonly kind: 'pipe'; readonly ends: readonly PipeEnd[]; readonly room: number; readonly outside?: OutsideWait }
  | { readonly kind: 'child'; readonly pid: number }

export interface ProcessEnd { readonly exitCode: number; readonly signal: number | null }

interface Scheduled {
  readonly pid: number
  /** 0 once its parent has ended: nobody can wait for it. */
  parent: number
  state: 'ready' | 'running' | 'waiting' | 'ended'
  wait: Wait | null
  end: ProcessEnd | null
  memory: number
  /** Of one that ended: which of the job's ends it was. */
  endedAt?: number
  /** Its session and process group, each named by the process that began it. A child is in its parent's. */
  session: number
  group: number
  /** The pipe ends it holds, as often as it has descriptors for them. */
  readonly ends: Map<string, { readonly at: PipeEnd; count: number }>
}

interface Pipe {
  chunks: Uint8Array[]
  length: number
  /** The processes that hold each end. */
  readonly read: Set<number>
  readonly write: Set<number>
}

export type SchedulePick =
  | { readonly kind: 'run'; readonly pid: number }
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
  /** The process group at the terminal, where it is not the first process's. */
  readonly terminal?: number
  /** The process that a step stopped within its turn, and what it used of that. It is the next. */
  readonly cut?: { readonly pid: number; readonly used: number }
  /** The next first. */
  readonly ready: readonly number[]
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
    readonly ends: readonly { readonly at: PipeEnd; readonly count: number }[]
  }[]
  readonly pipes: readonly { readonly pipe: number; readonly bytes: Uint8Array }[]
}

const NOBODY: ReadonlySet<number> = new Set()
const byPid = (a: number, b: number): number => a - b

export class ProcessSchedule {
  #nextPid = 2
  #nextPipe = 1
  #terminal = 1
  #cut: { readonly pid: number; readonly used: number } | null = null
  #running: number | null = null
  #memory = 0
  #live = 1
  readonly #ready: number[] = [1]
  readonly #procs = new Map<number, Scheduled>([[1, { pid: 1, parent: 0, state: 'ready', wait: null, end: null, memory: 0, session: 1, group: 1, ends: new Map() }]])
  readonly #pipes = new Map<number, Pipe>()
  /** How many processes have ended. */
  #ends = 0
  /** Whose wait a signal ended: the call that waited answers `AGAIN`, whatever there is to deliver by then. */
  readonly #interrupted = new Set<number>()
  /**
   * Who has a wait with a time limit that is not over, in a one-shot run: `due`, the work of the run at which it is, and
   * whether it has come. A checkpoint has none: a long-running job waits for the time outside (`OutsideWait.until`).
   */
  readonly #timers = new Map<number, { readonly due: number; elapsed: boolean }>()

  constructor(readonly limits: { readonly memory: number; readonly processes: number } = { memory: DEFAULT_MAX_JOB_MEMORY_BYTES, processes: MAX_JOB_PROCS }) {}

  /** The schedule that `snapshot` gave. A state that no schedule can be in is refused. */
  static restore(state: ProcessScheduleState, limits?: ProcessSchedule['limits']): ProcessSchedule {
    const s = new ProcessSchedule(limits), ready = new Set(state.ready)
    const need = (ok: boolean): void => { if (!ok) throw new Error('PROCESS_SCHEDULE_STATE_INVALID') }
    s.#procs.clear()
    s.#ready.length = s.#live = 0
    for (const { pipe, bytes } of state.pipes) {
      need(pipe > 0 && pipe < state.nextPipe && !s.#pipes.has(pipe))
      s.#pipes.set(pipe, { chunks: bytes.byteLength === 0 ? [] : [bytes], length: bytes.byteLength, read: new Set(), write: new Set() })
    }
    for (const { pid, parent, wait, end, memory, endedAt, interrupted, group = 1, session = 1, ends } of state.processes) {
      if (interrupted === true) { need(wait === null && end === null); s.#interrupted.add(pid) }
      need(pid > 0 && pid < state.nextPid && !s.#procs.has(pid) && memory >= 0 && [wait !== null, end !== null, ready.has(pid)].filter(Boolean).length === 1)
      s.#procs.set(pid, { pid, parent, state: end !== null ? 'ended' : wait !== null ? 'waiting' : 'ready', wait, end, memory: end !== null ? 0 : memory, session, group, ends: new Map() })
      if (endedAt !== undefined) {
        need(end !== null && endedAt > 0)
        s.#procs.get(pid)!.endedAt = endedAt
        s.#ends = Math.max(s.#ends, endedAt)
      }
      if (end !== null) { need(ends.length === 0); continue }
      s.#live++
      s.#memory += memory
      for (const { at, count } of ends) { need(count > 0 && s.#pipes.has(at.pipe)); s.#hold(pid, at, count) }
    }
    need(s.#procs.has(1) && ready.size === state.ready.length && state.ready.every(pid => s.#procs.has(pid)))
    for (const { read, write } of s.#pipes.values()) need(read.size + write.size > 0)
    need(state.cut === undefined || (state.ready[0] === state.cut.pid && state.cut.used >= 0))
    s.#ready.push(...state.ready)
    s.#terminal = state.terminal ?? 1
    s.#cut = state.cut ?? null
    s.#nextPid = state.nextPid
    s.#nextPipe = state.nextPipe
    return s
  }

  /** The schedule between two turns. */
  snapshot(): ProcessScheduleState {
    if (this.#running !== null) throw new Error(`PROCESS_SCHEDULE_RUNNING:${this.#running}`)
    return {
      nextPid: this.#nextPid, nextPipe: this.#nextPipe, ready: [...this.#ready],
      ...(this.#terminal === 1 ? {} : { terminal: this.#terminal }), ...(this.#cut === null ? {} : { cut: this.#cut }),
      processes: [...this.#procs.values()].sort((a, b) => a.pid - b.pid).map(({ pid, parent, wait, end, memory, endedAt, group, session, ends }) => ({
        pid, parent, wait, end, memory: end !== null ? 0 : memory, ...(endedAt === undefined ? {} : { endedAt }), ...(this.#interrupted.has(pid) ? { interrupted: true as const } : {}), ...(group === 1 ? {} : { group }), ...(session === 1 ? {} : { session }),
        ends: [...ends.values()].sort((a, b) => a.at.pipe - b.at.pipe || (a.at.end < b.at.end ? -1 : 1)).map(({ at, count }) => ({ at, count })),
      })),
      pipes: [...this.#pipes].sort(([a], [b]) => a - b).map(([pipe, { chunks, length }]) => {
        const bytes = new Uint8Array(length)
        let at = 0
        for (const chunk of chunks) { bytes.set(chunk, at); at += chunk.byteLength }
        return { pipe, bytes }
      }),
    }
  }

  /** The PID the next child gets. */
  get nextPid(): number { return this.#nextPid }
  /** The memories of the processes that live. */
  get memory(): number { return this.#memory }
  /** The processes ready to run, the next first. */
  get ready(): readonly number[] { return this.#ready }
  /** How many processes there is a record of. */
  get size(): number { return this.#procs.size }

  /** Whether there is a process `pid`: one that lives, or whose end nobody has asked about. */
  has(pid: number): boolean { return this.#procs.has(pid) }
  live(pid: number): boolean { return (this.#procs.get(pid)?.state ?? 'ended') !== 'ended' }
  waits(pid: number): boolean { return this.#procs.get(pid)?.state === 'waiting' }

  #one(pid: number): Scheduled {
    const p = this.#procs.get(pid)
    if (p === undefined || p.state === 'ended') throw new Error(`PROCESS_SCHEDULE_NOT_LIVE:${pid}`)
    return p
  }

  /**
   * Who runs now. `below`: processes that cannot go on yet, whatever they wait for, because the host runs the others from
   * inside a call of theirs. They keep their place.
   */
  next(below: ReadonlySet<number> = NOBODY, used = 0): SchedulePick {
    if (this.#running !== null) return { kind: 'run', pid: this.#running }
    // Those whose time limit the run's work has reached go on; where nobody can, the one that is due first does
    const sleepers = this.#sleepers()
    for (const [pid, timer] of sleepers) if (timer.due <= used) this.#elapse(pid, timer)
    let at = this.#ready.findIndex(pid => !below.has(pid))
    const first = at < 0 ? sleepers.find(([pid, timer]) => !timer.elapsed && !below.has(pid)) : undefined
    if (first !== undefined) {
      this.#elapse(...first)
      at = this.#ready.findIndex(pid => !below.has(pid))
    }
    if (at >= 0) {
      const pid = this.#ready.splice(at, 1)[0]!
      this.#procs.get(pid)!.state = 'running'
      this.#running = pid
      return { kind: 'run', pid }
    }
    const { end } = this.#procs.get(1)!
    if (this.#ready.length > 0) return { kind: 'deadlock' }
    // Those that the first process leaves behind go on in a session of their own, or as long as what they wait for comes by itself
    for (const { pid, outside } of this.outside()) if (end === null || outside.until !== undefined || outside.http !== undefined || this.#procs.get(pid)!.session !== 1) return { kind: 'idle' }
    return end === null ? { kind: 'deadlock' } : { kind: 'done', ...end }
  }

  /** The processes that wait for something outside the job, by PID. */
  outside(): { readonly pid: number; readonly outside: OutsideWait }[] {
    return [...this.#procs.values()].flatMap(({ pid, wait }) => wait?.kind === 'pipe' && wait.outside !== undefined ? [{ pid, outside: wait.outside }] : [])
      .sort((a, b) => a.pid - b.pid)
  }

  /** Something happened outside the job: `pid` looks whether it is what it waits for. */
  wake(pid: number): void { if (this.waits(pid)) this.#wake([this.#procs.get(pid)!]) }

  /** A signal that `pid` takes itself is there: a wait it is in ends. */
  interrupt(pid: number): void {
    if (!this.waits(pid)) return
    this.#interrupted.add(pid)
    this.wake(pid)
  }

  /** Whether a signal ended the wait of `pid`, which is told once. */
  interrupted(pid: number): boolean { return this.#interrupted.delete(pid) }

  /** The process that has just begun to wait does not after all. */
  unblock(pid: number): void {
    const p = this.#one(pid)
    if (this.#running !== null || p.state !== 'waiting') throw new Error(`PROCESS_SCHEDULE_NOT_WAITING:${pid}`)
    p.state = 'running'
    p.wait = null
    this.#running = pid
  }

  /** The turn of the process that runs is over: it goes on after those that are ready. */
  pass(pid: number): void { this.#stops(pid); this.#ready.push(pid) }

  /**
   * The step is over within a turn of the process that runs, which has used `used` of it. It goes on with the rest in the next
   * step, so the processes take the same turns however a job is cut into steps.
   */
  cut(pid: number, used: number): void { this.#stops(pid); this.#ready.unshift(pid); this.#cut = { pid, used } }

  #stops(pid: number): void {
    const p = this.#one(pid)
    if (this.#running !== pid) throw new Error(`PROCESS_SCHEDULE_NOT_RUNNING:${pid}`)
    p.state = 'ready'
    this.#running = null
  }

  /** What the process that `next` has picked used of its turn before, in the last step. */
  taken(pid: number): number {
    const used = this.#cut?.pid === pid ? this.#cut.used : 0
    this.#cut = null
    return used
  }

  /**
   * Starts a child of the process that runs: it runs now, and its parent next. A `fork` has its parent's pipe ends and memory,
   * another the `ends` given. `later`: the parent cannot be stopped here, and goes on; the child runs after those that are ready.
   */
  start(parent: number, child: { readonly fork: true } | { readonly ends: readonly PipeEnd[]; readonly later?: boolean }): number | 'EAGAIN' | 'ENOMEM' {
    const from = this.#one(parent), fork = 'fork' in child, later = !fork && child.later === true, memory = fork ? from.memory : 0
    if (this.#running !== parent) throw new Error(`PROCESS_SCHEDULE_NOT_RUNNING:${parent}`)
    if (this.#live >= this.limits.processes) return 'EAGAIN'
    if (this.#memory + memory > this.limits.memory) return 'ENOMEM'
    const pid = this.#nextPid++
    this.#procs.set(pid, { pid, parent, state: later ? 'ready' : 'running', wait: null, end: null, memory, session: from.session, group: from.group, ends: new Map() })
    this.#live++
    this.#memory += memory
    if (fork) for (const { at, count } of from.ends.values()) this.#hold(pid, at, count)
    else for (const at of child.ends) this.#hold(pid, at, 1)
    if (later) this.#ready.push(pid)
    else {
      from.state = 'ready'
      this.#ready.unshift(parent)
      this.#running = pid
    }
    return pid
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
    for (const p of this.#procs.values()) if (p.state !== 'ended' && p.pid > youngest) youngest = p.pid
    return youngest === 1 ? null : youngest
  }

  /** `pid` ended: its pipe ends close, and its parent may go on. */
  end(pid: number, end: ProcessEnd): void {
    const p = this.#one(pid)
    if (this.#running === pid) this.#running = null
    const at = this.#ready.indexOf(pid)
    if (at >= 0) this.#ready.splice(at, 1)
    this.#timers.delete(pid)
    this.#interrupted.delete(pid)
    p.state = 'ended'
    p.wait = null
    p.end = end
    p.endedAt = ++this.#ends
    this.#memory -= p.memory
    this.#live--
    for (const { at } of [...p.ends.values()].sort((a, b) => a.at.pipe - b.at.pipe || (a.at.end < b.at.end ? -1 : 1))) this.#drop(pid, at)
    p.ends.clear()
    // Nobody waits for the children it leaves
    for (const child of this.#procs.values()) {
      if (child.parent !== pid) continue
      child.parent = 0
      if (child.state === 'ended') this.#procs.delete(child.pid)
    }
    const parent = this.#procs.get(p.parent)
    if (parent === undefined) { if (pid !== 1) this.#procs.delete(pid) }
    else if (parent.wait?.kind === 'child' && (parent.wait.pid === pid || parent.wait.pid === -1)) this.#wake([parent])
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
    if (p === undefined || p.state === 'ended' || (target !== pid && p.parent !== pid)) return 'ESRCH'
    if (p.session !== session || p.session === target || (group !== target && !this.members(group).some(at => this.#procs.get(at)!.session === session))) return 'EPERM'
    p.group = group
    return null
  }
  /** The process group and session of `pid`; undefined once it has ended. */
  placeOf(pid: number): { readonly group: number; readonly session: number } | undefined {
    const p = this.#procs.get(pid)
    return p === undefined || p.state === 'ended' ? undefined : { group: p.group, session: p.session }
  }
  /** Those that live of a process group, by PID. */
  members(group: number): number[] { return [...this.#procs.values()].filter(p => p.state !== 'ended' && p.group === group).map(p => p.pid).sort(byPid) }

  /** The process group at the terminal, which gets its signals. */
  get terminal(): number { return this.#terminal }
  /** `pid` puts a process group of its session at the terminal, which is that of the first session. */
  setTerminal(pid: number, group: number): 'ENOTTY' | 'EPERM' | null {
    if (this.#one(pid).session !== 1) return 'ENOTTY'
    if (!this.members(group).some(at => this.#procs.get(at)!.session === 1)) return 'EPERM'
    this.#terminal = group
    return null
  }

  /** The children of `pid` that live or that it has not asked about. */
  childrenOf(pid: number): number {
    let n = 0
    for (const { parent } of this.#procs.values()) if (parent === pid) n++
    return n
  }

  /** How child `child` ended, which can be asked once. `null` while it lives; `wait`: then the process waits for it. */
  reap(pid: number, child: number, wait: boolean): ProcessEnd | 'ECHILD' | null {
    const p = this.#one(pid), c = this.#procs.get(child)
    if (child === -1) {
      if (wait) this.#block(p, { kind: 'child', pid: -1 })
      return null
    }
    if (c === undefined || c.parent !== pid) return 'ECHILD'
    if (c.end === null) {
      if (wait) this.#block(p, { kind: 'child', pid: child })
      return null
    }
    this.#procs.delete(child)
    return c.end
  }

  /**
   * What `reap` of any child of `pid` is about: of those that have ended the one that did first, -1 while it has children and
   * all live (which `reap` waits for), and `null` without any.
   */
  firstEnded(pid: number): number | null {
    let first: Scheduled | undefined, any = false
    for (const c of this.#procs.values()) {
      if (c.parent !== pid) continue
      any = true
      if (c.endedAt !== undefined && (first === undefined || c.endedAt < first.endedAt!)) first = c
    }
    return first?.pid ?? (any ? -1 : null)
  }

  /** A new pipe, both ends of which `pid` holds. */
  pipe(pid: number): number {
    this.#one(pid)
    const pipe = this.#nextPipe++
    this.#pipes.set(pipe, { chunks: [], length: 0, read: new Set(), write: new Set() })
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
  }

  /** What a pipe holds, how much more goes into it, and whether anyone holds the other end. */
  state(pipe: number): { readonly length: number; readonly room: number; readonly readers: boolean; readonly writers: boolean } {
    const { length, read, write } = this.#pipes.get(pipe) ?? { length: 0, read: NOBODY, write: NOBODY }
    return { length, room: Math.max(0, PROCESS_PIPE_CAPACITY - length), readers: read.size > 0, writers: write.size > 0 }
  }

  /**
   * How many of `bytes` the process may write now (`put`). 0: none, and with `wait` it waits for room; `EPIPE`: nobody can read
   * them. `capacity`: what the pipe takes from a process that cannot be stopped where it waits.
   */
  mayWrite(pid: number, pipe: number, bytes: number, wait: boolean, capacity = PROCESS_PIPE_CAPACITY): number | 'EPIPE' {
    const p = this.#one(pid), at = this.#pipes.get(pipe)
    if (at === undefined || at.read.size === 0) return 'EPIPE'
    const room = Math.max(0, capacity - at.length), whole = Math.min(bytes, PROCESS_PIPE_ATOMIC)
    if (room >= whole) return Math.min(room, bytes)
    if (wait) this.#block(p, { kind: 'pipe', ends: [{ pipe, end: 'write' }], room: whole })
    return 0
  }
  /** Puts in what `mayWrite` allowed. The bytes are the pipe's from here on. */
  put(pipe: number, bytes: Uint8Array): void {
    if (bytes.byteLength === 0) return
    const at = this.#pipes.get(pipe)!
    at.chunks.push(bytes)
    at.length += bytes.byteLength
    this.#changed(pipe)
  }

  /** Up to `most` bytes; empty at the end of the pipe. `null`: there are none yet, and with `wait` the process waits for them. */
  read(pid: number, pipe: number, most: number, wait: boolean): Uint8Array | null {
    const p = this.#one(pid), at = this.#pipes.get(pipe)
    if (at === undefined || most === 0 || at.length === 0 && at.write.size === 0) return new Uint8Array(0)
    if (at.length === 0) {
      if (wait) this.#block(p, { kind: 'pipe', ends: [{ pipe, end: 'read' }], room: 0 })
      return null
    }
    const out = new Uint8Array(Math.min(most, at.length))
    let filled = 0, whole = 0
    while (filled < out.length) {
      const head = at.chunks[whole]!, take = Math.min(head.byteLength, out.length - filled)
      out.set(head.subarray(0, take), filled)
      filled += take
      if (take < head.byteLength) at.chunks[whole] = head.subarray(take); else whole++
    }
    at.chunks.splice(0, whole)
    at.length -= filled
    this.#changed(pipe)
    return out
  }

  /** Waits until one of `ends` can be read or written, or for something `outside` the job. */
  waitFor(pid: number, ends: readonly PipeEnd[], outside?: OutsideWait): void {
    this.#block(this.#one(pid), { kind: 'pipe', ends, room: PROCESS_PIPE_ATOMIC, ...(outside === undefined ? {} : { outside }) })
  }

  /** Waits as `waitFor` does, and until the run has used `due` fuel. */
  sleep(pid: number, ends: readonly PipeEnd[], due: number): void {
    this.waitFor(pid, ends)
    this.#timers.set(pid, { due, elapsed: false })
  }

  /** The time limit of the wait that `pid` is in, or has been woken from and not left (`awake`). */
  timer(pid: number): { readonly due: number; readonly elapsed: boolean } | undefined { return this.#timers.get(pid) }

  /** The wait of `pid` is over. */
  awake(pid: number): void { this.#timers.delete(pid) }

  /** Whether another could run after a turn: one is ready, or waits until a time. */
  get contended(): boolean { return this.#ready.length > 0 || this.#sleepers().length > 0 }

  /** Those that wait until a time, the first due first, then by PID. */
  #sleepers(): [number, { readonly due: number; elapsed: boolean }][] {
    return [...this.#timers].filter(([pid]) => this.waits(pid)).sort(([a, x], [b, y]) => x.due - y.due || byPid(a, b))
  }

  #elapse(pid: number, timer: { elapsed: boolean }): void {
    timer.elapsed = true
    this.wake(pid)
  }

  /** Whose turn it is. */
  get running(): number | null { return this.#running }
  /** How many pipes there are. */
  get pipes(): number { return this.#pipes.size }
  /** The parent of `pid`; 0 once that has ended. */
  parentOf(pid: number): number { return this.#procs.get(pid)?.parent ?? 0 }
  /** The processes that live, by PID. */
  living(): number[] { return [...this.#procs.values()].filter(p => p.state !== 'ended').map(p => p.pid).sort(byPid) }
  /** How `pid` ended, if there is a record of it. */
  endOf(pid: number): ProcessEnd | null { return this.#procs.get(pid)?.end ?? null }

  /** What `pid` waits for now. */
  waitOf(pid: number): Wait | null { return this.#procs.get(pid)?.wait ?? null }

  /** The bytes in the pipes. */
  *held(): Generator<Uint8Array> { for (const { chunks } of this.#pipes.values()) yield* chunks }

  #block(p: Scheduled, wait: Wait): void {
    if (this.#running !== p.pid) throw new Error(`PROCESS_SCHEDULE_NOT_RUNNING:${p.pid}`)
    this.#running = null
    p.state = 'waiting'
    p.wait = wait
  }

  #wake(woken: Scheduled[]): void {
    for (const p of woken.sort((a, b) => byPid(a.pid, b.pid))) {
      p.state = 'ready'
      p.wait = null
      this.#ready.push(p.pid)
    }
  }

  /** Whoever waits at `pipe` and has got what it waits for goes on. */
  #changed(pipe: number): void {
    const { length, room, readers, writers } = this.state(pipe), woken: Scheduled[] = []
    for (const p of this.#procs.values()) {
      const { wait } = p
      if (wait?.kind === 'pipe' && wait.ends.some(at => at.pipe === pipe && (at.end === 'read' ? length > 0 || !writers : room >= wait.room || !readers))) woken.push(p)
    }
    this.#wake(woken)
  }
}
