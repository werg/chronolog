import { base64ToBytes, bytesToBase64, decodeUtf8 } from '@chronolog/canonical'
import { readTtyRecord, TTY_RECORD_BYTES, writeTtyRecord, type Termios } from './wasi-tty.js'
import { ENTRY_BYTES, type HeldVisitor } from './wasi-held.js'
import { PROCESS_PIPE_ATOMIC, type PipeEnd, type ProcessSchedule } from './process-schedule.js'

// WASI preview1 errno values. All operations are synchronous and non-blocking.
const ACCES = 2, ADDRINUSE = 3, AGAIN = 6, BADF = 8, CHILD = 12, CONNREFUSED = 14
const FAULT = 21, INVAL = 28, ISCONN = 30, MFILE = 33, MSGSIZE = 35, NOENT = 44
const NOMEM = 48, NOTCONN = 53, NOTSOCK = 57, NOTTY = 59, PIPE = 64
// Children run to completion inside posix_spawn, so a pipe holds a child's whole output. A pipe
// between processes (`SharedPipeState`) holds what Linux's does by default.
const MAX_FDS = 1024, MAX_ENDPOINTS = 128, CAPACITY = 65536, PIPE_CAPACITY = 4 * 1024 * 1024, MAX_DATAGRAMS = 256
/** The pipe ends and sockets of a job whose state is never written down. */
const MAX_JOB_ENDPOINTS = 8192
export const SHARED_PIPE_CAPACITY = 65536
const PAGE = 4096, MAX_MAPPINGS = 128, MAX_MAPPING_BYTES = 16 * 1024 * 1024
const POLLIN = 1, POLLOUT = 4, POLLERR = 8, POLLHUP = 16, POLLNVAL = 32
const STREAM = 1, DGRAM = 2
const FILETYPE_UNKNOWN = 0, FILETYPE_SOCKET_DGRAM = 5, FILETYPE_SOCKET_STREAM = 6
const RIGHTS_FD_READ = 2n, RIGHTS_FD_WRITE = 64n, RIGHTS_POLL = 1n << 27n
const FDFLAGS_NONBLOCK = 4
const MAX_CWD_BYTES = 4096
/** What one start may pass a child: argument bytes, arguments and environment bytes. */
export interface ExtSpawnLimits {
  readonly argBytes: number
  readonly args: number
  readonly envBytes: number
  /** Children a process may have that it has not reaped. */
  readonly children: number
}
const MAX_CHILDREN = 128
const SPAWN_LIMITS: ExtSpawnLimits = { argBytes: 65536, args: 1024, envBytes: 65536, children: MAX_CHILDREN }
/** A `posix-processes-v1` run's: Linux's `ARG_MAX` by default, for a link line or a `configure` with long lists. */
export const POSIX_SPAWN_LIMITS: ExtSpawnLimits = { argBytes: 2 * 1024 * 1024, args: 65536, envBytes: 2 * 1024 * 1024, children: 4096 }
/**
 * The PID past the last one a namespace gives (Linux's `PID_MAX_LIMIT`). A job's process tree
 * numbers its processes from one counter.
 */
const PID_MAX = 4_194_304
/**
 * The lowest descriptor a process child can be passed beyond its standard streams (3 is its
 * preopened root), and how many it can be passed.
 */
export const FIRST_PASSED_FD = 4, MAX_PASSED_FDS = 16

interface FileDescription {
  readonly kind: string
  readonly writable: boolean
  /** A file's content. */
  readonly content?: { readonly byteLength: number; readInto(offset: number, out: Uint8Array): unknown }
}

interface Endpoint {
  readonly id: number
  readonly kind: 'read' | 'write' | 'socket'
  readonly domain: number
  readonly type: number
  refs: number
  address?: string
  peer?: number
  backlog?: number
  pending: number[]
  packets: number[]
  buffer: Uint8Array
  start: number
  used: number
  /** A pipe between processes: its id (`ownerPid:n`). Its bytes live outside this process between steps. */
  shared?: string
  /** The pipe of the job's schedule this is an end of: its bytes are there (`ExtScheduler`). */
  readonly pipe?: number
}

/**
 * A pipe between processes, as one process's step sees it (docs/WASI_PROCESSES.md#child-processes):
 * the bytes it holds, and whether processes other than this one hold its read and write ends.
 */
export interface SharedPipeState {
  readonly id: string
  readonly data: Uint8Array
  readonly readersElsewhere: boolean
  readonly writersElsewhere: boolean
}

/** What a step leaves of a pipe between processes: the bytes it holds, and the ends this process still holds. */
export interface SharedPipeReport {
  readonly id: string
  readonly data: Uint8Array
  readonly read: boolean
  readonly write: boolean
}

/**
 * A process child's descriptor that is an end of a pipe between processes: a standard stream (0 to
 * 2), or one its parent passed it explicitly (`FIRST_PASSED_FD` or above).
 */
export interface SharedStdio {
  readonly fd: number
  readonly pipe: string
  readonly end: 'read' | 'write'
}

interface Mapping<F> {
  addr: number
  len: number
  prot: number
  offset: number
  shared?: F
}

export interface StoredWasiExt {
  readonly nextId: number
  readonly nextPid: number
  readonly endpoints: (Omit<Endpoint, 'buffer' | 'start' | 'used'> & { bytes: string })[]
  readonly handles: [number, number][]
  readonly children: [number, number][]
  readonly mappings: Mapping<number>[]
  /** Descriptors set non-blocking (`O_NONBLOCK`): a pipe between processes answers EAGAIN there instead of waiting. */
  readonly nonblock?: number[]
}

// One local namespace for a synchronous process tree. Only numeric references cross a checkpoint.
class LocalNetwork {
  readonly endpoints = new Map<number, Endpoint>()
  nextId = 1
  // PID 1 is the process that owns the namespace; spawned children start at 2.
  nextPid = 2
  /** The bytes each pipe between processes held when the step began. */
  readonly sharedAtStart = new Map<string, number>()

  create(kind: Endpoint['kind'], domain = 0, type = STREAM, pipe?: number): Endpoint {
    const ep: Endpoint = { kind, domain, type, ...(pipe === undefined ? {} : { pipe }), id: this.nextId++, refs: 1, pending: [], packets: [],
      buffer: new Uint8Array(0), start: 0, used: 0 }
    this.endpoints.set(ep.id, ep)
    return ep
  }

  walk(visit: HeldVisitor): void {
    for (const ep of this.endpoints.values()) {
      visit.buffer(ep.buffer)
      visit.bytes(ENTRY_BYTES + 16 * (ep.pending.length + ep.packets.length))
    }
  }

  release(id: number): void {
    const ep = this.endpoints.get(id)!
    if (--ep.refs !== 0) return
    this.endpoints.delete(id)
    for (const queued of ep.pending) this.release(queued)
  }
}

/** An inherited table copies the slots, not the underlying open file descriptions or endpoints. */
export class ExtDescriptors<F extends FileDescription> {
  readonly handles = new Map<number, number>()
  /** Pipe and socket descriptors set non-blocking. */
  readonly nonblock = new Set<number>()
  /**
   * Descriptors above 2 a spawn's file actions named as a `dup2` target, `dup2(fd, fd)` included:
   * not close-on-exec, so a process child gets them too.
   */
  readonly passed = new Set<number>()
  /** What the write to a pipe that waits has put in (`WasiExt.pipeTransfer`). */
  sent = 0
  constructor(readonly files: Map<number, F>, readonly net = new LocalNetwork(), readonly pid = 1, readonly ppid = 0,
    /** The first number a new descriptor may have: 0 as POSIX has it, 4 in the other runs. */
    readonly first = 4) {}

  /** The job's schedule, once the process is part of it: it knows which pipe ends the descriptors hold. */
  schedule?: ProcessSchedule

  /** The end of a pipe of the schedule that `fd` is. */
  pipeEnd(fd: number): PipeEnd | undefined {
    const ep = this.net.endpoints.get(this.handles.get(fd) ?? -1)
    return ep?.pipe === undefined ? undefined : { pipe: ep.pipe, end: ep.kind === 'read' ? 'read' : 'write' }
  }
  pipeEnds(): PipeEnd[] { return [...this.handles.keys()].flatMap(fd => this.pipeEnd(fd) ?? []) }

  /** The lowest free number from `start` on. 3 is the root directory's, also when a program closed it: wasi-libc goes on using it. */
  free(start = this.first): number {
    for (let fd = start; fd < MAX_FDS; fd++) if (fd !== 3 && !this.files.has(fd) && !this.handles.has(fd)) return fd
    return -1
  }

  openSlot(nextFd: number): number {
    if (this.first === 0) return this.free()
    const slot = this.free(nextFd)
    return slot < 0 && nextFd > 4 ? this.free() : slot
  }

  close(fd: number): number {
    const id = this.handles.get(fd)
    if (id === undefined) return this.files.delete(fd) ? 0 : BADF
    const pipe = this.pipeEnd(fd)
    if (pipe !== undefined) this.schedule?.close(this.pid, pipe)
    this.handles.delete(fd)
    this.nonblock.delete(fd)
    this.passed.delete(fd)
    this.net.release(id)
    return 0
  }

  dup2(from: number, to: number): number {
    const file = this.files.get(from), id = this.handles.get(from)
    if (to < 0 || to >= MAX_FDS || (!file && id === undefined)) return BADF
    if (from === to) return 0
    this.close(to)
    if (file) this.files.set(to, file)
    else {
      this.net.endpoints.get(id!)!.refs++
      this.handles.set(to, id!)
      const pipe = this.pipeEnd(to)
      if (pipe !== undefined) this.schedule?.open(this.pid, pipe)
    }
    return 0
  }

  /** Close every pipe and socket descriptor. */
  closeHandles(): void {
    for (const fd of [...this.handles.keys()]) this.close(fd)
  }

  inherit(pid = 0): ExtDescriptors<F> {
    const child = new ExtDescriptors(new Map(this.files), this.net, pid, this.pid, this.first)
    for (const [fd, id] of this.handles) {
      this.net.endpoints.get(id)!.refs++
      child.handles.set(fd, id)
    }
    return child
  }
}

/** A package name: also the command `/pkg/<name>` runs (`c++` and `clang++` included). */
export const WASI_PACKAGE_NAME_RE = /^[A-Za-z0-9._+-]{1,64}$/u

/** The package `path` names as a command (`/pkg/<name>`), or null for any other path. */
export function packageCommand(path: string): string | null {
  const name = path.startsWith('/pkg/') ? path.slice(5) : ''
  return WASI_PACKAGE_NAME_RE.test(name) && name !== '.' && name !== '..' ? name : null
}

/** Launch options a spawn's file actions may set: replaced environment, working directory and the child's most fuel. */
export interface ExtSpawnOptions {
  readonly maxFuel?: number
  readonly env?: Readonly<Record<string, string>>
  readonly cwd?: string
}

/** The terminal behind one open description: the host owns its size, mode and pending input. */
export interface ExtTerminal {
  readonly cols: number
  readonly rows: number
  readonly termios: Termios
  /** Store a mode set by the guest. `flush` discards unread input (TCSAFLUSH). */
  set(termios: Termios, flush: boolean): void
}

/**
 * How a spawned child ended: its exit code, or the signal that stopped it. `running`: it started
 * as a process of its own (docs/WASI_PROCESSES.md), and `waitpid` waits for it.
 */
export interface ExtSpawnResult {
  readonly exitCode: number
  readonly signal?: number
  readonly running?: true
}

/** A child that started as a process of its own and has not been reaped (its stored wait status). */
const RUNNING = -1

/** A wait status as POSIX encodes it: the exit code in the second byte, or the signal. */
const waitStatus = (result: ExtSpawnResult): number =>
  result.running ? RUNNING : result.signal !== undefined ? result.signal & 0x7f : (result.exitCode & 255) << 8

/** How the processes of a job share one host (`runJob`): each stops where it has to wait, and the schedule says who goes on. */
export interface ExtScheduler<F extends FileDescription> {
  readonly schedule: ProcessSchedule
  /** What a pipe takes from this process before it waits: more from one that cannot be stopped there. */
  readonly capacity: number
  /** Starts the child, whose PID is the schedule's next, with the table it is to have, and stops for it if it runs first. An errno when it cannot. */
  readonly start: (path: string, args: string[], child: ExtDescriptors<F>, options: ExtSpawnOptions) => number
  /** The process stops at this call. `again`: when it goes on it makes the call again; `after`: it goes on after it. */
  readonly stop: (how: 'again' | 'after') => number
}

/** The signal that stops a program which used its fuel budget, as `RLIMIT_CPU` does on Linux. */
export const SIGXCPU = 24
/** The signals that end a process whose program trapped, and one whose call stack ran out. */
export const SIGILL = 4, SIGSEGV = 11, SIGKILL = 9

interface ExtHost<F extends FileDescription> {
  readonly memory: () => Uint8Array
  /** A view of the same memory for words (by default one over `memory().buffer`). */
  readonly dataView?: () => DataView
  /** Pay for a call, for `bytes` it moves and for a list of `items` it walks: before it does. */
  readonly charge: (bytes?: number, items?: number) => void
  /**
   * Run `path`: a package's command (`packageCommand`) or the program file at that absolute path.
   * A child stopped by a signal (`SIGXCPU` when it used its program's fuel budget) reports it.
   * Answers an errno when it cannot start.
   */
  readonly spawn: (path: string, args: string[], child: ExtDescriptors<F>, options: ExtSpawnOptions) => ExtSpawnResult | number
  readonly write: (file: F, offset: number, bytes: Uint8Array) => number
  readonly flush?: (file: F) => void
  /** The terminal an open description refers to, if any. Without it every descriptor answers ENOTTY. */
  readonly terminal?: (file: F) => ExtTerminal | undefined
  /** Remove and return the oldest pending catchable signal, or 0. */
  readonly nextSignal?: () => number
  /** A running child's wait status once it has ended, else undefined. */
  readonly childEnded?: (pid: number) => number | undefined
  /** Wait for a running child: the process stops at its next poll until the child ends. */
  readonly waitChild?: (pid: number) => void
  /** The job this process is one of. Without it a child runs to its end inside `spawn`. */
  readonly scheduler?: ExtScheduler<F>
  /** What a start may pass a child (`SPAWN_LIMITS` by default). */
  readonly spawnLimits?: ExtSpawnLimits
}

const capacity = (ep: Endpoint): number => ep.kind === 'socket' ? CAPACITY : ep.shared !== undefined ? SHARED_PIPE_CAPACITY : PIPE_CAPACITY

/** Move `ep`'s bytes into a new buffer of `size`. */
function ringReserve(ep: Endpoint, size: number): void {
  const next = new Uint8Array(size), used = ep.used, head = Math.min(used, ep.buffer.length - ep.start)
  next.set(ep.buffer.subarray(ep.start, ep.start + head))
  next.set(ep.buffer.subarray(0, used - head), head)
  ep.buffer = next
  ep.start = 0
}

function ringCopy(ep: Endpoint, bytes: Uint8Array, write: boolean): void {
  if (!bytes.length) return
  if (write && ep.used + bytes.length > ep.buffer.length) {
    // Sockets keep one fixed ring. Pipes grow, linearizing the queued bytes, up to their capacity.
    ringReserve(ep, ep.kind === 'socket' ? CAPACITY : Math.min(capacity(ep), Math.max(4096, 2 ** Math.ceil(Math.log2(ep.used + bytes.length)))))
  }
  const size = ep.buffer.length
  const pos = (ep.start + (write ? ep.used : 0)) % size
  const first = Math.min(bytes.length, size - pos)
  if (write) {
    ep.buffer.set(bytes.subarray(0, first), pos)
    ep.buffer.set(bytes.subarray(first), 0)
    ep.used += bytes.length
  } else {
    bytes.set(ep.buffer.subarray(pos, pos + first))
    bytes.set(ep.buffer.subarray(0, bytes.length - first), first)
    ep.start = (pos + bytes.length) % size
    ep.used -= bytes.length
  }
}

/** `length` bytes of the vectors in a row, from the one at `from`. */
function gather(vectors: readonly Uint8Array[], from: number, length: number): Uint8Array {
  const bytes = new Uint8Array(length)
  let at = -from
  for (const vector of vectors) {
    if (at >= length) break
    const part = vector.subarray(Math.max(0, -at), length - at)
    if (at + vector.length > 0) bytes.set(part, Math.max(0, at))
    at += vector.length
  }
  return bytes
}

export class WasiExt<F extends FileDescription> {
  private readonly mappings = new Map<number, Mapping<F>>()
  private readonly children = new Map<number, number>()
  private readonly net: LocalNetwork
  private readonly endpoints: Map<number, Endpoint>

  constructor(readonly table: ExtDescriptors<F>, private readonly host: ExtHost<F>) {
    this.net = table.net
    this.endpoints = this.net.endpoints
  }

  snapshot(save: (file: F) => number): StoredWasiExt {
    const endpoints = [...this.endpoints.values()].map(({ buffer, start, used, ...ep }) => {
      const bytes = new Uint8Array(used)
      ringCopy({ ...ep, buffer, start, used }, bytes, false)
      return { ...ep, bytes: bytesToBase64(bytes) }
    })
    return { nextId: this.net.nextId, nextPid: this.net.nextPid, endpoints,
      handles: [...this.table.handles], children: [...this.children],
      mappings: [...this.mappings.values()].map(({ shared, ...m }) => shared ? { ...m, shared: save(shared) } : m),
      ...(this.table.nonblock.size > 0 ? { nonblock: [...this.table.nonblock].sort((a, b) => a - b) } : {}) }
  }

  restore(state: StoredWasiExt, load: (id: number) => F | undefined): void {
    if (state.endpoints.length > MAX_ENDPOINTS || state.handles.length > MAX_FDS || state.mappings.length > MAX_MAPPINGS ||
        state.children.length > MAX_CHILDREN || !(state.nextPid <= PID_MAX)) throw new Error('WASI_EXT_CHECKPOINT_LIMIT')
    this.net.nextId = state.nextId
    this.net.nextPid = Math.max(2, state.nextPid)
    for (const { bytes, ...saved } of state.endpoints) {
      const ep = { ...saved, start: 0, used: 0, buffer: new Uint8Array(0) }
      if (bytes.length > 4 * Math.ceil(capacity(ep) / 3) || ep.packets.length > MAX_DATAGRAMS || ep.pending.length > MAX_ENDPOINTS) {
        throw new Error('WASI_EXT_CHECKPOINT_LIMIT')
      }
      if (bytes.length) ringCopy(ep, base64ToBytes(bytes), true)
      this.endpoints.set(ep.id, ep)
    }
    for (const [fd, id] of state.handles) this.table.handles.set(fd, id)
    for (const fd of state.nonblock ?? []) if (this.table.handles.has(fd)) this.table.nonblock.add(fd)
    for (const [pid, status] of state.children) this.children.set(pid, status)
    for (const { shared, ...m } of state.mappings) {
      // A narrowed fork cannot write through a mapping whose file grant was removed.
      const file = shared === undefined ? undefined : load(shared)
      if (shared === undefined || file) this.mappings.set(m.addr, file ? { ...m, shared: file } : m)
    }
  }

  /** The PID the next spawned child gets. */
  get nextPid(): number {
    return this.net.nextPid
  }

  /** Number new children from `floor` on: PIDs below it belong to other processes of the job's tree. */
  reservePids(floor: number): void {
    if (floor > this.net.nextPid && floor <= PID_MAX) this.net.nextPid = floor
  }

  /** Whether a read or write on `fd` that cannot go on waits for another process: a blocking end of a pipe between processes. */
  waitsElsewhere(fd: number): boolean {
    return this.endpoint(fd)?.shared !== undefined && !this.table.nonblock.has(fd)
  }

  /**
   * Whether a step that waits on `fd` inside a child that runs in the step, and so is run again
   * from its start, could then get further: the pipe between processes was there when the step
   * began, and another process can still add bytes (a read) or make room (a write).
   */
  waitCanEnd(fd: number, write: boolean): boolean {
    const ep = this.endpoint(fd)
    if (ep?.shared === undefined || this.table.nonblock.has(fd)) return false
    const start = this.net.sharedAtStart.get(ep.shared)
    return start !== undefined && (write ? start > 0 : start < SHARED_PIPE_CAPACITY)
  }

  /**
   * Make the pipes whose ends a process child gets as its standard streams, or that its spawn
   * passed it explicitly (`passed`), pipes between processes, named `scope:n`. Its other
   * descriptors close as if close-on-exec. Null when one of them is a socket, or a passed one is
   * not a pipe end (a file) or below `FIRST_PASSED_FD`: such a child runs inside the step.
   */
  shareStdio(child: ExtDescriptors<F>, scope: string): SharedStdio[] | null {
    const stdio: SharedStdio[] = []
    const passed = [...child.passed].sort((a, b) => a - b)
    if (passed.length > MAX_PASSED_FDS || passed.some(fd => fd < FIRST_PASSED_FD || !child.handles.has(fd))) return null
    const fds = [0, 1, 2, ...passed].filter(fd => child.handles.has(fd))
    if (fds.some(fd => this.endpoints.get(child.handles.get(fd)!)!.kind === 'socket')) return null
    for (const fd of fds) {
      const ep = this.endpoints.get(child.handles.get(fd)!)!
      if (ep.shared === undefined) {
        const peer = this.peer(ep)
        ep.shared = `${scope}:${Math.min(ep.id, peer?.id ?? ep.id)}`
        if (peer !== undefined) peer.shared = ep.shared
      }
      stdio.push({ fd, pipe: ep.shared, end: ep.kind === 'read' ? 'read' : 'write' })
    }
    // Until the step ends the child's ends stay open here: the child holds them from its first step.
    for (const s of stdio) {
      const ep = this.endpoints.get(child.handles.get(s.fd)!)!
      ep.refs++
      this.#pins.push(ep.id)
    }
    return stdio
  }

  #sharedEnd(pipe: string, kind: 'read' | 'write'): Endpoint | undefined {
    for (const ep of this.endpoints.values()) if (ep.shared === pipe && ep.kind === kind) return ep
    return undefined
  }

  /** The ends held only for other processes while a step runs (released by `closeShared`). */
  #pins: number[] = []

  /**
   * Before a step: give a new process child its standard streams (`stdio`), then load each pipe
   * between processes this process holds an end of (`pipes`): the bytes it holds, and the ends
   * other processes hold, which keep it open here (a read waits instead of reading end of file,
   * a write waits instead of failing with EPIPE). An end nobody holds is closed.
   */
  openShared(pipes: readonly SharedPipeState[], stdio: readonly SharedStdio[] = []): void {
    const ids = new Set<string>(stdio.map(s => s.pipe))
    for (const ep of this.endpoints.values()) if (ep.shared !== undefined) ids.add(ep.shared)
    for (const pipe of pipes) ids.add(pipe.id)
    if (this.endpoints.size + 2 * ids.size > MAX_ENDPOINTS) throw new Error('WASI_EXT_CHECKPOINT_LIMIT')
    const end = (pipe: string, kind: 'read' | 'write'): Endpoint => {
      const found = this.#sharedEnd(pipe, kind)
      if (found !== undefined) return found
      const ep = this.net.create(kind)
      ep.refs = 0
      ep.shared = pipe
      return ep
    }
    for (const s of stdio) {
      const ep = end(s.pipe, s.end)
      ep.refs++
      this.table.handles.set(s.fd, ep.id)
    }
    const state = new Map(pipes.map(p => [p.id, p]))
    for (const id of [...ids].sort()) {
      const pipe = state.get(id)
      const r = end(id, 'read'), w = end(id, 'write')
      r.peer = w.id
      w.peer = r.id
      if (pipe?.readersElsewhere === true) { r.refs++; this.#pins.push(r.id) }
      if (pipe?.writersElsewhere === true) { w.refs++; this.#pins.push(w.id) }
      r.buffer = new Uint8Array(0)
      r.start = 0
      r.used = 0
      if (pipe !== undefined && pipe.data.length > 0) ringCopy(r, pipe.data, true)
      if (pipe !== undefined) this.net.sharedAtStart.set(id, pipe.data.length)
      for (const ep of [r, w]) if (ep.refs === 0) this.endpoints.delete(ep.id)
    }
  }

  /**
   * After a step: what it leaves of each pipe between processes (its bytes, and whether this
   * process still holds each end). The bytes leave this process with the report, and ends held
   * only for others close.
   */
  closeShared(): SharedPipeReport[] {
    const ids = new Set<string>()
    for (const ep of this.endpoints.values()) if (ep.shared !== undefined) ids.add(ep.shared)
    const pins = new Map<number, number>()
    for (const id of this.#pins) pins.set(id, (pins.get(id) ?? 0) + 1)
    this.#pins = []
    const reports: SharedPipeReport[] = []
    for (const id of [...ids].sort()) {
      const r = this.#sharedEnd(id, 'read'), w = this.#sharedEnd(id, 'write')
      const own = (ep: Endpoint | undefined): boolean => ep !== undefined && ep.refs - (pins.get(ep.id) ?? 0) > 0
      const data = new Uint8Array(r?.used ?? 0)
      if (r !== undefined) {
        ringCopy(r, data, false)
        r.buffer = new Uint8Array(0)
        r.start = 0
        r.used = 0
      }
      reports.push({ id, data, read: own(r), write: own(w) })
    }
    for (const [id, count] of pins) for (let i = 0; i < count; i++) if (this.endpoints.has(id)) this.net.release(id)
    return reports
  }

  /** What the process's descriptors keep, and once for all of a job its pipes and sockets. */
  walkHeld(visit: HeldVisitor, file: (file: F) => void): void {
    visit.bytes(ENTRY_BYTES * (1 + this.table.files.size + this.table.handles.size))
    for (const open of this.table.files.values()) file(open)
    if (visit.first(this.net)) this.net.walk(visit)
  }

  /** The process's memory mappings now, for a copy of its memory (`adopt`). */
  copyMappings(): readonly Mapping<F>[] {
    return [...this.mappings.values()].map(m => ({ ...m }))
  }

  /** Take over the mappings of the process this one is a copy of. */
  adopt(mappings: readonly Mapping<F>[]): void {
    for (const m of mappings) this.mappings.set(m.addr, { ...m })
  }

  private valid(ptr: number, length: number): boolean {
    return length >= 0 && (ptr >>> 0) + length <= this.host.memory().length
  }
  private view(): DataView { return this.host.dataView?.() ?? new DataView(this.host.memory().buffer) }
  private put(ptr: number, n: number): void { this.view().setUint32(ptr >>> 0, n, true) }
  private text(ptr: number, len: number): string | undefined {
    const span = this.host.memory().subarray(ptr >>> 0, (ptr >>> 0) + len)
    try { return decodeUtf8(span) } catch { return undefined }
  }
  private endpoint(fd: number): Endpoint | undefined {
    return this.endpoints.get(this.table.handles.get(fd) ?? -1)
  }
  private peer(ep: Endpoint): Endpoint | undefined { return this.endpoints.get(ep.peer ?? -1) }
  private socketError(fd: number): number { return this.endpoint(fd) || this.table.files.has(fd) ? NOTSOCK : BADF }

  // One writev is one datagram. Validate every iovec before consuming any bytes, even if a
  // read overlaps its own iovec array. Partial stream transfers leave the rest in the ring.
  transfer(fd: number, ptr: number, count: number, out: number, write: boolean): number {
    this.host.charge(0, count > 1024 ? 0 : count)
    const ep = this.endpoint(fd)!
    if (write ? ep.kind === 'read' : ep.kind === 'write') return BADF
    if (count < 0 || count > 1024) return INVAL
    if (!this.valid(ptr, count * 8) || !this.valid(out, 4)) return FAULT
    const view = this.view(), memory = this.host.memory(), vectors: Uint8Array[] = []
    let total = 0
    for (let i = 0; i < count; i++) {
      const at = (ptr >>> 0) + i * 8, base = view.getUint32(at, true), len = view.getUint32(at + 4, true)
      if (!this.valid(base, len)) return FAULT
      vectors.push(memory.subarray(base, base + len))
      total += len
    }
    if (ep.pipe !== undefined) return this.pipeTransfer(ep.pipe, vectors, total, out, write, !this.table.nonblock.has(fd))
    const peer = this.peer(ep), packet = ep.type === DGRAM
    if (ep.peer === undefined && (write || !packet)) return NOTCONN
    if (write && !peer) return PIPE
    if (write && packet && total > CAPACITY) return MSGSIZE
    const target = write ? peer! : ep
    let size = Math.min(total, write ? capacity(target) - target.used : packet ? target.packets[0] ?? 0 : target.used)
    if (packet && (write ? size < total || target.packets.length >= MAX_DATAGRAMS : !target.packets.length)) return AGAIN
    if (!packet && !size && total && peer) return AGAIN
    this.host.charge(size + count * 8)
    const transferred = size
    const discard = !write && packet ? target.packets.shift()! - size : 0
    if (write && packet) target.packets.push(size)
    for (const vector of vectors) {
      if (!size) break
      const part = vector.subarray(0, size)
      ringCopy(target, part, write)
      size -= part.length
    }
    if (discard) target.start = (target.start + discard) % target.buffer.length
    target.used -= discard
    this.put(out, transferred)
    return 0
  }

  private events(fd: number): number {
    if (fd < 0) return 0
    const ep = this.endpoint(fd)
    if (!ep) return this.table.files.has(fd) ? POLLIN | POLLOUT : POLLNVAL
    if (ep.pipe !== undefined) {
      const { length, room, readers, writers } = this.host.scheduler!.schedule.state(ep.pipe)
      return ep.kind === 'write' ? !readers ? POLLERR : room >= PROCESS_PIPE_ATOMIC ? POLLOUT : 0 : (length > 0 ? POLLIN : 0) | (writers ? 0 : POLLHUP)
    }
    if (ep.backlog !== undefined) return ep.pending.length ? POLLIN : 0
    const peer = this.peer(ep)
    let mask = ep.used || ep.packets.length ? POLLIN : 0
    if (ep.peer !== undefined && !peer) mask |= ep.kind === 'write' ? POLLERR : POLLHUP
    if (peer && ep.kind !== 'read' && peer.used < capacity(peer) && peer.packets.length < MAX_DATAGRAMS) mask |= POLLOUT
    return mask
  }

  private address(fd: number, ptr: number, len: number, bind: boolean): number {
    this.host.charge()
    const ep = this.endpoint(fd)
    if (ep?.kind !== 'socket') return this.socketError(fd)
    if (len <= 0 || len > 108) return INVAL
    if (!this.valid(ptr, len)) return FAULT
    const address = this.text(ptr, len)
    if (address === undefined) return INVAL
    if (ep.domain === 1) {
      if (!address.startsWith('/') || address.includes('\0') || address.split('/').slice(1).some(x => !x || x === '.' || x === '..')) return ACCES
    } else {
      const match = /^127\.0\.0\.1:([1-9][0-9]{0,4})$/u.exec(address)
      if (!match || Number(match[1]) > 65535) return ACCES
    }
    const dest = [...this.endpoints.values()].find(x => x.address === address && x.domain === ep.domain && x.type === ep.type)
    if (bind) {
      if (ep.address || ep.peer !== undefined) return INVAL
      if (dest) return ADDRINUSE
      ep.address = address
      return 0
    }
    if (ep.peer !== undefined || ep.backlog !== undefined) return ISCONN
    if (!dest) return CONNREFUSED
    if (ep.type === DGRAM) ep.peer = dest.id
    else {
      if (!dest.backlog) return CONNREFUSED
      if (dest.pending.length >= dest.backlog || this.endpoints.size >= MAX_ENDPOINTS) return AGAIN
      const server = this.net.create('socket', ep.domain)
      server.peer = ep.id
      ep.peer = server.id
      dest.pending.push(server.id)
    }
    return 0
  }

  private spawn(pathPtr: number, pathLen: number, argv: number, len: number, actions: number, count: number, out: number): number {
    this.host.charge()
    const limits = this.host.spawnLimits ?? SPAWN_LIMITS
    if (pathLen < 1 || pathLen > MAX_CWD_BYTES || len < 0 || len > limits.argBytes || count < 0 || count > 256) return INVAL
    if (!this.valid(pathPtr, pathLen) || !this.valid(argv, len) || !this.valid(actions, count * 12) || !this.valid(out, 4)) return FAULT
    if (this.children.size >= limits.children || (this.host.scheduler?.schedule.nextPid ?? this.net.nextPid) >= PID_MAX) return AGAIN
    this.host.charge(pathLen + len + count * 12)
    const path = this.text(pathPtr, pathLen)
    if (path === undefined) return INVAL
    // An absolute path, as the caller resolved it against its own working directory.
    if (!path.startsWith('/') || path.includes('\0')) return NOENT
    const argText = this.text(argv, len)
    if (argText === undefined) return INVAL
    const args = len ? argText.split('\0') : [path]
    if (args.at(-1) === '') args.pop()
    if (args.length > limits.args) return INVAL
    const pid = this.host.scheduler?.schedule.nextPid ?? this.net.nextPid
    const child = this.table.inherit(pid), view = this.view()
    const options: { env?: Record<string, string>; cwd?: string; maxFuel?: number } = {}
    let started = false
    try {
      // LE triples in caller order: (1, oldfd, newfd) dup2, (2, fd, 0) close,
      // (3, ptr, len) replace the environment with NUL-terminated KEY=VALUE entries,
      // (4, ptr, len) start in an absolute working directory,
      // (5, lo, hi) let the child use that much fuel at most: a positive safe integer in two u32 words.
      for (let i = 0; i < count; i++) {
        const at = (actions >>> 0) + i * 12, op = view.getInt32(at, true)
        const from = view.getInt32(at + 4, true), to = view.getInt32(at + 8, true)
        let rc: number
        if (op === 1) {
          rc = child.dup2(from, to)
          if (!rc && to > 2) child.passed.add(to)
        }
        else if (op === 2 && !to) rc = child.close(from)
        else if (op === 3 || op === 4) rc = this.launchOption(op, from, to, options)
        else if (op === 5) {
          const maxFuel = (to >>> 0) * 2 ** 32 + (from >>> 0)
          rc = Number.isSafeInteger(maxFuel) && maxFuel > 0 ? 0 : INVAL
          options.maxFuel = maxFuel
        }
        else rc = INVAL
        if (rc) return rc
      }
      if (this.host.scheduler !== undefined) {
        const errno = this.host.scheduler.start(path, args, child, options)
        if (errno !== 0) return errno
        started = true
        this.put(out, pid)
        return 0
      }
      this.net.nextPid++
      const ended = this.host.spawn(path, args, child, options)
      if (typeof ended === 'number') { this.net.nextPid--; return ended }
      this.children.set(pid, waitStatus(ended))
      this.put(out, pid)
      return 0
    } finally {
      if (!started) child.closeHandles()
    }
  }

  private launchOption(op: number, ptr: number, len: number, options: { env?: Record<string, string>; cwd?: string }): number {
    if (len < 0 || len > (op === 3 ? (this.host.spawnLimits ?? SPAWN_LIMITS).envBytes : MAX_CWD_BYTES) || (op === 4 && len < 1)) return INVAL
    if (!this.valid(ptr, len)) return FAULT
    this.host.charge(len)
    const text = this.text(ptr, len)
    if (text === undefined || (op === 3 && len && !text.endsWith('\0'))) return INVAL
    if (op === 4) {
      if (!text.startsWith('/') || text.includes('\0')) return INVAL
      options.cwd = text
      return 0
    }
    const env = new Map<string, string>()
    for (const entry of len ? text.slice(0, -1).split('\0') : []) {
      const eq = entry.indexOf('=')
      if (eq < 1) return INVAL
      env.set(entry.slice(0, eq), entry.slice(eq + 1))
    }
    options.env = Object.fromEntries(env)
    return 0
  }

  private map(len: number, prot: number, flags: number, fd: number, offset: bigint, out: number): number {
    this.host.charge()
    if (!this.valid(out, 4)) return FAULT
    if (len <= 0 || (prot & ~7) || ![1, 2, 0x22].includes(flags) || offset < 0n || offset % 4096n || offset > BigInt(Number.MAX_SAFE_INTEGER - len)) return INVAL
    if (len > MAX_MAPPING_BYTES || this.mappings.size >= MAX_MAPPINGS) return NOMEM
    const file = flags === 0x22 ? undefined : this.table.files.get(fd)
    if (flags !== 0x22 && file?.kind !== 'file') return BADF
    if (flags === 1 && (prot & 2) && !file!.writable) return ACCES
    // Guests reserve the top of their existing memory; no engine-dependent memory.grow.
    const memory = this.host.memory(), bytes = Math.ceil(len / PAGE) * PAGE
    let addr = memory.length - bytes
    for (const m of [...this.mappings.values()].sort((a, b) => b.addr - a.addr)) {
      if (addr >= m.addr + m.len) break
      addr = m.addr - bytes
    }
    if (addr < PAGE || ((out >>> 0) < addr + bytes && (out >>> 0) + 4 > addr)) return NOMEM
    this.host.charge(bytes)
    const dest = memory.subarray(addr, addr + bytes)
    dest.fill(0)
    const pos = Number(offset)
    file?.content?.readInto(pos, dest.subarray(0, len))
    this.mappings.set(addr, { addr, len, prot, offset: pos, ...(flags === 1 ? { shared: file! } : {}) })
    this.put(out, addr)
    return 0
  }

  /**
   * Preview 1 `fdstat` for a pipe or socket descriptor: pipes have no Preview 1 type, and both
   * kinds never block (an empty read or a full write answers EAGAIN). Returns BADF otherwise.
   */
  fdstat(fd: number, ptr: number): number {
    const ep = this.endpoint(fd)
    if (!ep) return BADF
    if (!this.valid(ptr, 24)) return FAULT
    const view = this.view(), p = ptr >>> 0
    this.host.memory().fill(0, p, p + 24)
    view.setUint8(p, ep.kind !== 'socket' ? FILETYPE_UNKNOWN : ep.type === DGRAM ? FILETYPE_SOCKET_DGRAM : FILETYPE_SOCKET_STREAM)
    view.setUint16(p + 2, this.host.scheduler === undefined || this.table.nonblock.has(fd) ? FDFLAGS_NONBLOCK : 0, true)
    const rights = RIGHTS_POLL | (ep.kind !== 'write' ? RIGHTS_FD_READ : 0n) | (ep.kind !== 'read' ? RIGHTS_FD_WRITE : 0n)
    view.setBigUint64(p + 8, rights, true)
    return 0
  }

  /** Preview 1 `fd_fdstat_set_flags` for a pipe or socket: only whether it blocks can change. */
  setFlags(fd: number, flags: number): number {
    if (flags & FDFLAGS_NONBLOCK) this.table.nonblock.add(fd)
    else this.table.nonblock.delete(fd)
    return 0
  }

  /** Preview 1 `filestat` for a pipe or socket: its type and the bytes queued for reading. */
  filestat(fd: number, ptr: number, extended = false): number {
    const ep = this.endpoint(fd)
    if (!ep) return BADF
    if (!this.valid(ptr, 64)) return FAULT
    const view = this.view(), p = ptr >>> 0
    this.host.memory().fill(0, p, p + 64)
    view.setBigUint64(p + 8, BigInt(ep.id), true)
    view.setUint8(p + 16, ep.kind !== 'socket' ? FILETYPE_UNKNOWN : ep.type === DGRAM ? FILETYPE_SOCKET_DGRAM : FILETYPE_SOCKET_STREAM)
    view.setBigUint64(p + 24, 1n, true)
    view.setBigUint64(p + 32, BigInt(ep.pipe === undefined ? ep.used : this.host.scheduler!.schedule.state(ep.pipe).length), true)
    if (extended) writePosixMode(view, p, { kind: 'device' })
    return 0
  }

  /**
   * Preview 1 `poll_oneoff` over ext endpoints and host descriptors. `ready(fd, write)` answers a
   * non-ext descriptor's readiness (bytes readable) or an errno. Answers the events when any
   * subscription is ready or a clock has expired; otherwise `block` holds the earliest clock
   * deadline in nanoseconds from `now` (null when only descriptors could wake the caller), and
   * the caller decides whether and how to wait. `elapse` lets that much time pass first.
   */
  /**
   * A poll that found nothing waits for the first of its pipes that changes. One with a time limit, as every sleep is, lets the
   * others go on as long as one of them can, since no time passes while they do not. Answers whether the process stops.
   */
  private waitForPipes(inPtr: number, count: number, limited: boolean): number | null {
    const { scheduler } = this.host, view = this.view(), ends: PipeEnd[] = []
    if (scheduler === undefined) return null
    for (let i = 0; i < count; i++) {
      const at = (inPtr >>> 0) + i * 48
      if (view.getUint8(at + 8) === 0) continue
      const end = this.table.pipeEnd(view.getInt32(at + 16, true))
      if (end !== undefined) ends.push(end)
    }
    if (limited ? scheduler.schedule.ready.length === 0 : ends.length === 0) return null
    if (limited) scheduler.schedule.pass(this.table.pid); else scheduler.schedule.waitFor(this.table.pid, ends)
    return scheduler.stop('again')
  }

  /** `transfer` for a pipe of the schedule. One that has to wait stops here, and makes the call again. */
  private pipeTransfer(pipe: number, vectors: readonly Uint8Array[], total: number, out: number, write: boolean, wait: boolean): number {
    const { schedule, capacity, stop } = this.host.scheduler!, { pid } = this.table
    let size = 0
    if (write) {
      // A write that waits goes in as room comes, and answers with all of it, as on Linux
      for (size = this.table.sent; ;) {
        const room = schedule.mayWrite(pid, pipe, total - size, wait, capacity)
        if (room === 'EPIPE') { if (size === 0) return PIPE; else break }
        if (room < Math.min(total - size, 1)) {
          if (!wait) return AGAIN
          this.table.sent = size
          return stop('again')
        }
        schedule.put(pipe, gather(vectors, size, room))
        size += room
        if (!wait || size === total) break
      }
      this.table.sent = 0
    } else {
      const bytes = schedule.read(pid, pipe, total, wait)
      if (bytes === null) return wait ? stop('again') : AGAIN
      for (const vector of vectors) {
        const part = bytes.subarray(size, size + vector.length)
        vector.set(part)
        size += part.length
      }
    }
    this.host.charge(size + vectors.length * 8)
    this.put(out, size)
    return 0
  }

  poll(inPtr: number, outPtr: number, count: number, neventsPtr: number,
    ready: (fd: number, write: boolean) => { readonly nbytes: number } | number | null,
    now: (clock: number) => bigint, elapse = 0n): { readonly rc: number; readonly block?: bigint | null } {
    this.host.charge()
    if (count <= 0 || count > MAX_FDS) return { rc: INVAL }
    if (!this.valid(inPtr, count * 48) || !this.valid(outPtr, count * 32) || !this.valid(neventsPtr, 4)) return { rc: FAULT }
    this.host.charge(count * 48, count)
    const view = this.view()
    const events: { userdata: bigint; error: number; type: number; nbytes: bigint; hangup: boolean }[] = []
    let deadline: bigint | null = null
    const expired: { userdata: bigint }[] = []
    for (let i = 0; i < count; i++) {
      const at = (inPtr >>> 0) + i * 48, userdata = view.getBigUint64(at, true), type = view.getUint8(at + 8)
      if (type === 0) {
        const clock = view.getUint32(at + 16, true), timeout = view.getBigUint64(at + 24, true)
        if (clock > 3) { events.push({ userdata, error: INVAL, type, nbytes: 0n, hangup: false }); continue }
        const left = (view.getUint16(at + 40, true) & 1 ? timeout - now(clock) : timeout) - elapse
        if (left <= 0n) expired.push({ userdata })
        else if (deadline === null || left < deadline) deadline = left
        continue
      }
      if (type !== 1 && type !== 2) { events.push({ userdata, error: INVAL, type, nbytes: 0n, hangup: false }); continue }
      const fd = view.getInt32(at + 16, true), write = type === 2
      const ep = this.endpoint(fd)
      if (ep) {
        const mask = this.events(fd)
        if (mask & (write ? POLLOUT | POLLERR : POLLIN | POLLHUP)) {
          const pipe = ep.pipe === undefined ? undefined : this.host.scheduler!.schedule.state(ep.pipe)
          const nbytes = pipe !== undefined ? BigInt(write ? pipe.room : pipe.length) : write ? BigInt(capacity(this.peer(ep) ?? ep) - (this.peer(ep)?.used ?? 0)) : BigInt(ep.used)
          events.push({ userdata, error: mask & POLLERR ? PIPE : 0, type, nbytes, hangup: (mask & (POLLHUP | POLLERR)) !== 0 })
        }
        continue
      }
      const state = ready(fd, write)
      if (typeof state === 'number') events.push({ userdata, error: state, type, nbytes: 0n, hangup: false })
      else if (state !== null) events.push({ userdata, error: 0, type, nbytes: BigInt(state.nbytes), hangup: false })
    }
    if (!events.length) for (const { userdata } of expired) events.push({ userdata, error: 0, type: 0, nbytes: 0n, hangup: false })
    if (!events.length) {
      const stops = this.waitForPipes(inPtr, count, deadline !== null)
      return stops === null ? { rc: 0, block: deadline } : { rc: stops }
    }
    const memory = this.host.memory()
    memory.fill(0, outPtr >>> 0, (outPtr >>> 0) + events.length * 32)
    events.forEach((event, i) => {
      const at = (outPtr >>> 0) + i * 32
      view.setBigUint64(at, event.userdata, true)
      view.setUint16(at + 8, event.error, true)
      view.setUint8(at + 10, event.type)
      view.setBigUint64(at + 16, event.nbytes, true)
      view.setUint16(at + 24, event.hangup ? 1 : 0, true)
    })
    this.put(neventsPtr, events.length)
    return { rc: 0 }
  }

  private terminal(fd: number) {
    const file = this.table.files.get(fd)
    if (!file) return this.table.handles.has(fd) ? NOTTY : BADF
    return this.host.terminal?.(file) ?? NOTTY
  }

  readonly imports = {
    pipe: (ptr: number) => {
      this.host.charge()
      if (!this.valid(ptr, 8)) return FAULT
      const r = this.table.free(), w = this.table.free(r + 1)
      if (r < 0 || w < 0 || this.endpoints.size + 2 > (this.host.scheduler === undefined ? MAX_ENDPOINTS : MAX_JOB_ENDPOINTS)) return MFILE
      const pipe = this.host.scheduler?.schedule.pipe(this.table.pid)
      const reader = this.net.create('read', 0, STREAM, pipe), writer = this.net.create('write', 0, STREAM, pipe)
      reader.peer = writer.id
      writer.peer = reader.id
      this.table.handles.set(r, reader.id)
      this.table.handles.set(w, writer.id)
      this.put(ptr, r)
      this.put(ptr + 4, w)
      return 0
    },
    dup2: (from: number, to: number) => {
      this.host.charge()
      const old = this.table.files.get(to)
      const rc = this.table.dup2(from, to)
      if (!rc && old && from !== to) this.host.flush?.(old)
      return rc
    },
    posix_spawn: (path: number, n: number, argv: number, len: number, actions: number, count: number, out: number) =>
      this.spawn(path, n, argv, len, actions, count, out),
    waitpid: (pid: number, out: number, options: number) => {
      this.host.charge()
      if (options & ~1) return INVAL
      if (!this.valid(out, 4)) return FAULT
      const { scheduler } = this.host
      if (scheduler !== undefined) {
        const wait = !(options & 1), ended = scheduler.schedule.reap(this.table.pid, pid, wait)
        if (ended === 'ECHILD') return CHILD
        if (ended === null) return wait ? scheduler.stop('again') : AGAIN
        this.put(out, ended.signal !== null ? ended.signal & 0x7f : (ended.exitCode & 255) << 8)
        return 0
      }
      let status = this.children.get(pid)
      if (status === undefined) return CHILD
      if (status === RUNNING) {
        const ended = this.host.childEnded?.(pid)
        if (ended === undefined) {
          // WNOHANG answers AGAIN while it runs; a blocking wait stops here until it ends.
          if (!(options & 1)) this.host.waitChild?.(pid)
          return AGAIN
        }
        status = ended
      }
      this.put(out, status)
      this.children.delete(pid)
      return 0
    },
    mmap: (_addr: number, len: number, prot: number, flags: number, fd: number, offset: bigint, out: number) =>
      this.map(len, prot, flags, fd, offset, out),
    munmap: (addr: number, len: number) => {
      this.host.charge()
      const m = this.mappings.get(addr >>> 0)
      if (!m || m.len !== len) return INVAL
      this.mappings.delete(m.addr)
      return 0
    },
    mprotect: (addr: number, len: number, prot: number) => {
      this.host.charge()
      const m = this.mappings.get(addr >>> 0)
      if (!m || len !== m.len || (prot & ~7)) return INVAL
      if ((prot & 2) && m.shared && !m.shared.writable) return ACCES
      // Wasm loads/stores cannot fault per page. Protection gates explicit shared writeback.
      m.prot = prot
      return 0
    },
    msync: (addr: number, len: number, flags: number) => {
      this.host.charge()
      const m = this.mappings.get(addr >>> 0)
      if (!m || len <= 0 || len > m.len || (flags & ~7) || (flags & 5) === 5) return INVAL
      if (!m.shared) return 0
      if (!(m.prot & 2) || !m.shared.writable) return ACCES
      const size = m.shared.content?.byteLength ?? 0
      if (m.offset >= size) return 0
      const length = Math.min(size - m.offset, len)
      return this.host.write(m.shared, m.offset, this.host.memory().subarray(m.addr, m.addr + length))
    },
    /** Read the terminal's mode and size as a `chronolog-tty/v1` record. ENOTTY for any other file. */
    tty_get: (fd: number, ptr: number) => {
      this.host.charge()
      const term = this.terminal(fd)
      if (typeof term === 'number') return term
      if (!this.valid(ptr, TTY_RECORD_BYTES)) return FAULT
      writeTtyRecord(this.view(), ptr, term.termios, term.cols, term.rows)
      return 0
    },
    /** Set the mode: action 0 now, 1 after output drains (always drained), 2 also discarding unread input. */
    tty_set: (fd: number, action: number, ptr: number) => {
      this.host.charge()
      const term = this.terminal(fd)
      if (typeof term === 'number') return term
      if (action < 0 || action > 2) return INVAL
      if (!this.valid(ptr, TTY_RECORD_BYTES)) return FAULT
      const next: Termios = readTtyRecord(this.view(), ptr)
      term.set(next, action === 2)
      return 0
    },
    /** Take the oldest pending catchable signal number (0 when none). */
    sig_next: (out: number) => {
      this.host.charge()
      if (!this.valid(out, 4)) return FAULT
      this.put(out, this.host.nextSignal?.() ?? 0)
      return 0
    },
    /** This process's PID and its parent's (0 for the namespace's first process). */
    proc_ids: (out: number) => {
      this.host.charge()
      if (!this.valid(out, 8)) return FAULT
      this.put(out, this.table.pid)
      this.put(out + 4, this.table.ppid)
      return 0
    },
    /** There is no terminal to leave and no group to lead: the new session is the process's own, whose number is its PID. */
    setsid: (out: number) => {
      this.host.charge()
      if (!this.valid(out, 4)) return FAULT
      this.put(out, this.table.pid)
      return 0
    },
    sock_open: (domain: number, type: number, out: number) => {
      this.host.charge()
      if (![1, 2].includes(domain) || ![STREAM, DGRAM].includes(type)) return INVAL
      if (!this.valid(out, 4)) return FAULT
      const fd = this.table.free()
      if (fd < 0 || this.endpoints.size >= MAX_ENDPOINTS) return MFILE
      this.table.handles.set(fd, this.net.create('socket', domain, type).id)
      this.put(out, fd)
      return 0
    },
    sock_bind: (fd: number, ptr: number, len: number) => this.address(fd, ptr, len, true),
    sock_connect: (fd: number, ptr: number, len: number) => this.address(fd, ptr, len, false),
    sock_listen: (fd: number, backlog: number) => {
      this.host.charge()
      const ep = this.endpoint(fd)
      if (ep?.kind !== 'socket') return this.socketError(fd)
      if (!ep.address || ep.type !== STREAM || ep.peer !== undefined || backlog < 0) return INVAL
      ep.backlog = Math.min(MAX_ENDPOINTS, Math.max(1, backlog))
      return 0
    },
    sock_accept: (fd: number, out: number) => {
      this.host.charge()
      const ep = this.endpoint(fd)
      if (ep?.kind !== 'socket') return this.socketError(fd)
      if (!ep.backlog) return INVAL
      if (!this.valid(out, 4)) return FAULT
      if (!ep.pending.length) return AGAIN
      const accepted = this.table.free()
      if (accepted < 0) return MFILE
      this.table.handles.set(accepted, ep.pending.shift()!)
      this.put(out, accepted)
      return 0
    },
    sock_poll: (ptr: number, count: number, out: number) => {
      this.host.charge()
      if (count < 0 || count > MAX_FDS) return INVAL
      if (!this.valid(ptr, count * 8) || !this.valid(out, 4)) return FAULT
      this.host.charge(count * 8, count)
      const view = this.view()
      let ready = 0
      for (let i = 0; i < count; i++) {
        const at = (ptr >>> 0) + i * 8
        const events = this.events(view.getInt32(at, true)) & (view.getUint16(at + 4, true) | POLLERR | POLLHUP | POLLNVAL)
        view.setUint16(at + 6, events, true)
        if (events) ready++
      }
      this.put(out, ready)
      return 0
    },
  }
}

/** A Preview 1 filestat followed by a little-endian permission word. The
 * extension uses the very same lookup, authorization and charge as Preview 1.
 * Keep permission metadata distinct from the descriptor's open flags. */
export function posixStatImports(
  memory: () => Uint8Array,
  fdStat: (fd: number, out: number, extended: boolean) => number,
  pathStat: (fd: number, flags: number, path: number, len: number, out: number, extended: boolean) => number,
) {
  const valid = (ptr: number, len: number) => (ptr >>> 0) + (len >>> 0) <= memory().byteLength
  return {
    fd_stat: (fd: number, out: number) => valid(out, 68) ? fdStat(fd, out, true) : FAULT,
    path_stat: (fd: number, flags: number, path: number, len: number, out: number) => {
      if (!valid(out, 68) || !valid(path, len)) return FAULT
      if (flags & ~1) return INVAL
      if (!len) return NOENT
      return pathStat(fd, flags, path, len, out, true)
    },
  }
}

export function writePosixMode(view: DataView, out: number,
  entry: { kind: string; mode?: number; readOnly?: boolean }) {
  const fallback = entry.kind === 'dir' ? 0o755 : entry.kind === 'symlink' ? 0o777
    : entry.kind === 'device' ? 0o666 : 0o644
  view.setUint32((out >>> 0) + 64, (entry.mode ?? fallback) & (entry.readOnly ? 0o555 : 0o777), true)
}
