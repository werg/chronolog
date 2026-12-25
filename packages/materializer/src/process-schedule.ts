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
/** A write of no more than this goes into a pipe whole or not at all. */
export const PROCESS_PIPE_ATOMIC = 4096
export const MAX_JOB_PROCS = 4096
/** The linear memories a job's processes may have together. */
export const DEFAULT_MAX_JOB_MEMORY_BYTES = 4 * 1024 * 1024 * 1024

export type PipeEndKind = 'read' | 'write'
export interface PipeEnd { readonly pipe: number; readonly end: PipeEndKind }

type Wait =
  | { readonly kind: 'pipe'; readonly ends: readonly PipeEnd[]; readonly room: number }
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

const NOBODY: ReadonlySet<number> = new Set()
const byPid = (a: number, b: number): number => a - b

export class ProcessSchedule {
  #nextPid = 2
  #nextPipe = 1
  #running: number | null = null
  #memory = 0
  #live = 1
  readonly #ready: number[] = [1]
  readonly #procs = new Map<number, Scheduled>([[1, { pid: 1, parent: 0, state: 'ready', wait: null, end: null, memory: 0, ends: new Map() }]])
  readonly #pipes = new Map<number, Pipe>()

  constructor(readonly limits: { readonly memory: number; readonly processes: number } = { memory: DEFAULT_MAX_JOB_MEMORY_BYTES, processes: MAX_JOB_PROCS }) {}

  /** The PID the next child gets. */
  get nextPid(): number { return this.#nextPid }
  /** The memories of the processes that live. */
  get memory(): number { return this.#memory }
  /** The processes ready to run, the next first. */
  get ready(): readonly number[] { return this.#ready }
  /** How many processes there is a record of. */
  get size(): number { return this.#procs.size }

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
  next(below: ReadonlySet<number> = NOBODY): SchedulePick {
    if (this.#running !== null) return { kind: 'run', pid: this.#running }
    const at = this.#ready.findIndex(pid => !below.has(pid))
    if (at >= 0) {
      const pid = this.#ready.splice(at, 1)[0]!
      this.#procs.get(pid)!.state = 'running'
      this.#running = pid
      return { kind: 'run', pid }
    }
    const { end } = this.#procs.get(1)!
    return end === null || this.#ready.length > 0 ? { kind: 'deadlock' } : { kind: 'done', ...end }
  }

  /** The turn of the process that runs is over: it goes on after those that are ready. */
  pass(pid: number): void {
    const p = this.#one(pid)
    if (this.#running !== pid) throw new Error(`PROCESS_SCHEDULE_NOT_RUNNING:${pid}`)
    p.state = 'ready'
    this.#running = null
    this.#ready.push(pid)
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
    this.#procs.set(pid, { pid, parent, state: later ? 'ready' : 'running', wait: null, end: null, memory, ends: new Map() })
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
    p.state = 'ended'
    p.wait = null
    p.end = end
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
    else if (parent.wait?.kind === 'child' && parent.wait.pid === pid) this.#wake([parent])
  }

  /** How child `child` ended, which can be asked once. `null` while it lives; `wait`: then the process waits for it. */
  reap(pid: number, child: number, wait: boolean): ProcessEnd | 'ECHILD' | null {
    const p = this.#one(pid), c = this.#procs.get(child)
    if (c === undefined || c.parent !== pid) return 'ECHILD'
    if (c.end === null) {
      if (wait) this.#block(p, { kind: 'child', pid: child })
      return null
    }
    this.#procs.delete(child)
    return c.end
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

  /** Waits until one of `ends` can be read or written. */
  waitFor(pid: number, ends: readonly PipeEnd[]): void { this.#block(this.#one(pid), { kind: 'pipe', ends, room: PROCESS_PIPE_ATOMIC }) }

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
