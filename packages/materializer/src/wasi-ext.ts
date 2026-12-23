import { base64ToBytes, bytesToBase64, decodeUtf8 } from '@chronolog/canonical'
import { readTtyRecord, TTY_RECORD_BYTES, writeTtyRecord, type Termios } from './wasi-tty.js'
import { ENTRY_BYTES, type HeldMemory, type HeldVisitor, type Mark } from './wasi-held.js'

// WASI preview1 errno values. All operations are synchronous and non-blocking.
const ACCES = 2, ADDRINUSE = 3, AGAIN = 6, BADF = 8, CHILD = 12, CONNREFUSED = 14
const FAULT = 21, INVAL = 28, ISCONN = 30, MFILE = 33, MSGSIZE = 35, NOENT = 44
const DEADLK = 16, NOMEM = 48, NOTCONN = 53, NOTSOCK = 57, NOTTY = 59, PIPE = 64
// Children run to completion inside posix_spawn, so a pipe holds a child's whole output. A pipe
// between processes (`SharedPipeState`) holds what Linux's does by default.
const MAX_FDS = 1024, MAX_ENDPOINTS = 128, CAPACITY = 65536, PIPE_CAPACITY = 4 * 1024 * 1024, MAX_DATAGRAMS = 256
export const SHARED_PIPE_CAPACITY = 65536
/** In a `posix-processes-v1` run: the unpacked archive one process writes before `tar` starts to read it. */
const POSIX_PIPE_CAPACITY = 64 * 1024 * 1024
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
  /** `buffer` is also one a child's undoing needs (`LocalNetwork.mark`): the next write copies it. */
  frozen?: boolean
  start: number
  used: number
  /** Most bytes it holds, when that is not `PIPE_CAPACITY`. */
  capacity?: number
  /** A pipe between processes: its id (`ownerPid:n`). Its bytes live outside this process between steps. */
  shared?: string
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

  create(kind: Endpoint['kind'], domain = 0, type = STREAM): Endpoint {
    const ep: Endpoint = { kind, domain, type, id: this.nextId++, refs: 1, pending: [], packets: [],
      buffer: new Uint8Array(0), start: 0, used: 0 }
    this.endpoints.set(ep.id, ep)
    return ep
  }

  /** The endpoints as they were at each mark: at most `MAX_ENDPOINTS`, with as many connections waiting in all. */
  readonly #marks: Endpoint[][] = []

  /** Remember every pipe and socket. PIDs given since stay given. */
  mark(): Mark {
    const copy = (ep: Endpoint): Endpoint => {
      ep.frozen = true
      return { ...ep, pending: [...ep.pending], packets: [...ep.packets] }
    }
    const saved = [...this.endpoints.values()].map(copy), nextId = this.nextId
    this.#marks.push(saved)
    return {
      undo: () => {
        this.#marks.pop()
        this.endpoints.clear()
        for (const ep of saved) this.endpoints.set(ep.id, ep)
        this.nextId = nextId
      },
      keep: () => { this.#marks.pop() },
    }
  }

  walk(visit: HeldVisitor): void {
    for (const endpoints of [this.endpoints.values(), ...this.#marks]) for (const ep of endpoints) {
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
  constructor(readonly files: Map<number, F>, readonly net = new LocalNetwork(), readonly pid = 1, readonly ppid = 0,
    /** The first number a new descriptor may have: 0 as POSIX has it, 4 in the other runs. */
    readonly first = 4) {}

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
    }
    return 0
  }

  /** The same table for the same process, without references of its own: it stands in for this one (`WasiExt.attempt`). */
  clone(): ExtDescriptors<F> {
    const same = new ExtDescriptors(new Map(this.files), this.net, this.pid, this.ppid, this.first)
    for (const [fd, id] of this.handles) same.handles.set(fd, id)
    for (const fd of this.nonblock) same.nonblock.add(fd)
    for (const fd of this.passed) same.passed.add(fd)
    return same
  }

  holds(id: number, net: unknown): boolean {
    if (net !== this.net) return false
    for (const held of this.handles.values()) if (held === id) return true
    return false
  }

  /** Close every pipe and socket descriptor. */
  closeHandles(): void {
    for (const id of this.handles.values()) this.net.release(id)
    this.handles.clear()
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

/**
 * A process that would wait for bytes only a process above it can still write (docs/WASI_PROCESSES.md,
 * "Children that wait"): what it did is undone, and its parent runs it again later.
 */
export class ChildWaitsError extends Error {
  constructor(readonly read: number, readonly writer: number) { super('WASI_CHILD_WAITS') }
}

/** The processes of a run that are running, outermost first, and how to undo what one did. */
export interface ExtWaits<F extends FileDescription> {
  readonly chain: WasiExt<F>[]
  /** Remember the run's files, the open `files` among them. */
  readonly mark: (files: Iterable<F>) => Mark
  /** What the run holds: its processes' memories (`liveMemory`), pipes and files. */
  readonly held: HeldMemory
  readonly limits: ExtLiveLimits
}

/**
 * What the processes of a run may hold at one time: those that run (each but the innermost waits
 * for a child) and those that wait to run again. A start past a limit is refused as Linux refuses
 * one, and depends on the run's own state alone, so it is refused on every replica.
 */
export interface ExtLiveLimits {
  readonly processes: number
  /**
   * Call-depth units (`WASM_MAX_CALL_DEPTH`) below a new process: the frames of the processes there,
   * which share the host's stack, and `processDepth` for what the host itself has there for each.
   */
  readonly callDepth: number
  readonly processDepth: number
}

/** Run a child with its descriptors to its end; an errno when it cannot start. */
type ChildRun<F extends FileDescription> = (table: ExtDescriptors<F>) => ExtSpawnResult | number

/** How to run a child, and the bytes that keeps while the child runs, and while it waits to run again. */
interface ChildStart<F extends FileDescription> {
  readonly run: ChildRun<F>
  readonly bytes: number
}

/** A child to run again: with its descriptors as they were, once the pipe it read holds other bytes than `held`, or its write end fewer descriptors than `writers`. */
interface WaitingChild<F extends FileDescription> {
  readonly table: ExtDescriptors<F>
  readonly start: ChildStart<F>
  readonly read: number
  readonly writer: number
  readonly held: number
  readonly writers: number
  /**
   * The write ends it and its own children held where it stopped. `table` holds those of its start,
   * which keep the pipes there for it to run again, but nobody writes to an end it has closed since.
   */
  readonly holds: ReadonlySet<number>
}

/** The signal that stops a program which used its fuel budget, as `RLIMIT_CPU` does on Linux. */
export const SIGXCPU = 24
/** The signals that end a process whose program trapped, and one whose call stack ran out. */
export const SIGILL = 4, SIGSEGV = 11
const SIGKILL = 9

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
  /** The call-depth units the process's frames take now. */
  readonly callDepth?: () => number
  /** Set when a child that would wait for this process runs again later, instead of reading EAGAIN. */
  readonly waits?: ExtWaits<F>
  /** What a start may pass a child (`SPAWN_LIMITS` by default). */
  readonly spawnLimits?: ExtSpawnLimits
}

const capacity = (ep: Endpoint): number => ep.kind === 'socket' ? CAPACITY : ep.shared !== undefined ? SHARED_PIPE_CAPACITY : ep.capacity ?? PIPE_CAPACITY

/** The bytes a write of `length` into `ep`, which has room for it, allocates. */
function ringGrows(ep: Endpoint, length: number): number {
  if (ep.used + length <= ep.buffer.length) return ep.frozen === true ? ep.buffer.length : 0
  // Sockets keep one fixed ring. Pipes grow, linearizing the queued bytes, up to their capacity.
  return ep.kind === 'socket' ? CAPACITY : Math.min(capacity(ep), Math.max(4096, 2 ** Math.ceil(Math.log2(ep.used + length))))
}

/** Move `ep`'s bytes into a new buffer of `size`. */
function ringReserve(ep: Endpoint, size: number): void {
  const next = new Uint8Array(size), used = ep.used, head = Math.min(used, ep.buffer.length - ep.start)
  next.set(ep.buffer.subarray(ep.start, ep.start + head))
  next.set(ep.buffer.subarray(0, used - head), head)
  ep.buffer = next
  ep.start = 0
  delete ep.frozen
}

function ringCopy(ep: Endpoint, bytes: Uint8Array, write: boolean): void {
  if (!bytes.length) return
  if (write && ep.used + bytes.length > ep.buffer.length) {
    ringReserve(ep, ringGrows(ep, bytes.length))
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

  /**
   * Start a copy of this process (`fork`): it gets the next PID, the parent's descriptors with
   * their flags and its memory mappings, and none of its children. `run` runs the copy to its end
   * with that table (`adopt` its mappings into the copy's own `WasiExt`). Answers the PID, or an
   * errno when the process may not start another. `bytes` is the memory the copy starts from.
   */
  fork(run: ChildRun<F>, bytes: number): { readonly pid: number } | number {
    if (this.children.size >= (this.host.spawnLimits ?? SPAWN_LIMITS).children || this.net.nextPid >= PID_MAX) return AGAIN
    const pid = this.net.nextPid++
    const table = this.table.inherit(pid)
    for (const fd of this.table.nonblock) table.nonblock.add(fd)
    // Only a copy that may wait keeps the memory as it was at the call; another starts from its parent's
    const child = this.attempt(pid, table, { run, bytes: this.childMayWait(table) ? bytes : 0 })
    if (child.errno !== undefined) return child.errno
    this.children.set(pid, child.status)
    return { pid }
  }

  /** Children that would have waited, by PID, oldest first. */
  readonly #waiting = new Map<number, WaitingChild<F>>()
  /** What the start of the child that runs now keeps. */
  #starting = 0

  /** Charge this process what the host did for it. */
  charge(bytes: number): void { this.host.charge(bytes) }

  /** The linear memories of the run's processes, and what the waiting ones and the one that starts now keep. */
  liveMemory(): number {
    let bytes = 0
    for (const process of this.host.waits!.chain) {
      bytes += process.host.memory().length + process.#starting
      for (const { start } of process.#waiting.values()) bytes += start.bytes
    }
    return bytes
  }

  /** What the processes' descriptors keep. */
  walkHeld(visit: HeldVisitor, file: (file: F) => void): void {
    const tables = new Set<ExtDescriptors<F>>()
    for (const process of this.host.waits!.chain) {
      tables.add(process.table)
      for (const { table } of process.#waiting.values()) tables.add(table)
    }
    for (const { files, handles } of tables) {
      visit.bytes(ENTRY_BYTES * (1 + files.size + handles.size))
      for (const open of files.values()) file(open)
    }
    this.net.walk(visit)
  }

  /** The errno of a start that would take the run's processes past what they may be together (`ExtLiveLimits`), or 0. */
  refused(bytes: number): number {
    const { chain, limits, held } = this.host.waits!
    let processes = chain.length + 1, depth = 0
    for (const process of chain) {
      depth += limits.processDepth + (process.host.callDepth?.() ?? 0)
      processes += process.#waiting.size
    }
    return processes > limits.processes || depth > limits.callDepth ? AGAIN : held.fits(bytes) ? 0 : NOMEM
  }

  /** Whether a process other than the one `table` is for holds the write end of a pipe it can read. */
  childMayWait(table: ExtDescriptors<F>): boolean {
    for (const id of table.handles.values()) {
      const ep = this.endpoints.get(id)!
      const writer = ep.kind === 'read' ? this.peer(ep) : undefined
      if (writer === undefined) continue
      let own = 0
      for (const held of table.handles.values()) if (held === writer.id) own++
      if (writer.refs > own) return true
    }
    return false
  }

  /**
   * Run child `pid` to its end and answer its wait status, its descriptors closed. A child that
   * would wait for bytes only a process above it can write is undone instead (`RUNNING`): files,
   * pipes and output are as before it started, and it runs again from its start later
   * (`runWaiting`). What it used of the budget stays used. One that no longer fits what the run's
   * processes may hold (`refused`) is not started; run again, it ends as one out of memory does.
   */
  private attempt(pid: number, table: ExtDescriptors<F>, start: ChildStart<F>, again = false): { readonly status: number; readonly errno?: number } {
    const waits = this.host.waits
    if (waits === undefined) return this.ended(table, start.run(table))
    const errno = this.refused(start.bytes)
    if (errno !== 0) return this.ended(table, again ? { exitCode: 0, signal: SIGKILL } : errno)
    this.#starting = start.bytes
    try {
      return this.childMayWait(table) ? this.runOrWait(pid, table, start, waits) : this.ended(table, start.run(table))
    } finally { this.#starting = 0 }
  }

  private ended(table: ExtDescriptors<F>, result: ExtSpawnResult | number): { readonly status: number; readonly errno?: number } {
    table.closeHandles()
    return typeof result === 'number' ? { status: 127 << 8, errno: result } : { status: waitStatus(result) }
  }

  private runOrWait(pid: number, table: ExtDescriptors<F>, start: ChildStart<F>, waits: ExtWaits<F>): { readonly status: number; readonly errno?: number } {
    const before = table.clone(), pipes = this.net.mark(), files = waits.mark(table.files.values()), depth = waits.chain.length
    let result: ExtSpawnResult | number
    try {
      result = start.run(table)
    } catch (error) {
      if (!(error instanceof ChildWaitsError)) throw error
      const holds = new Set<number>()
      for (const process of waits.chain.slice(depth)) for (const id of process.writeEnds()) holds.add(id)
      waits.chain.length = depth
      files.undo()
      pipes.undo()
      this.#waiting.set(pid, { table: before, start, read: error.read, writer: error.writer, held: this.endpoints.get(error.read)?.used ?? 0, writers: this.endpoints.get(error.writer)?.refs ?? 0, holds })
      table.handles.clear() // its references are `before`'s now
      return { status: RUNNING }
    }
    files.keep()
    pipes.keep()
    return this.ended(table, result)
  }

  /** Run the waiting children again whose pipe changed, oldest first, until none can go on. Answers whether one ended. */
  private runWaiting(): boolean {
    let ended = false
    for (let again = true; again;) {
      again = false
      for (const pid of [...this.#waiting.keys()].sort((a, b) => a - b)) {
        const child = this.#waiting.get(pid)!
        if (this.endpoints.get(child.read)?.used === child.held && this.endpoints.get(child.writer)?.refs === child.writers) continue
        this.#waiting.delete(pid)
        const { status } = this.attempt(pid, child.table, child.start, true)
        again = true
        if (status === RUNNING) continue
        ended = true
        // An orphan (`end`) is nobody's to wait for.
        if (this.children.has(pid)) this.children.set(pid, status)
      }
    }
    return ended
  }

  private holds(id: number, net: unknown): boolean {
    return this.table.holds(id, net) || [...this.#waiting.values()].some(child => child.holds.has(id))
  }

  /** The write ends this process holds, and those its waiting children hold. */
  private *writeEnds(): Generator<number> {
    for (const id of this.table.handles.values()) if (this.endpoints.get(id)?.kind === 'write') yield id
    for (const child of this.#waiting.values()) yield* child.holds
  }

  /** The other end of the empty pipe or socket `ep`: none for a pipe nobody can write to any more. */
  private writer(ep: Endpoint): Endpoint | undefined {
    const peer = this.peer(ep)
    if (peer === undefined || ep.kind !== 'read' || this.host.waits === undefined) return peer
    return this.host.waits.chain.some(process => process.holds(peer.id, this.net)) ? peer : undefined
  }

  /** Whether a process above this one can still write to the pipe end `writer`, itself or through a child of this one that waits for it. */
  private heldAbove(writer: number, seen = new Set<number>()): boolean {
    const chain = this.host.waits!.chain
    for (let i = chain.indexOf(this) - 1; i >= 0; i--) if (chain[i]!.holds(writer, this.net)) return true
    if (seen.has(writer)) return false
    seen.add(writer)
    return [...this.#waiting.values()].some(child => child.holds.has(writer) && this.heldAbove(child.writer, seen))
  }

  /**
   * A blocking read of the empty pipe `read` (its write end `writer` is open): the children that wait
   * run first. Answers whether to look again; false when nothing can ever write to it. Throws when a
   * process above can (`ChildWaitsError`).
   */
  private waitFor(read: number, writer: number): boolean {
    if (this.host.waits === undefined) return false
    const used = this.endpoints.get(read)!.used
    this.runWaiting()
    const ep = this.endpoints.get(read)!
    if (ep.used !== used || this.writer(ep) === undefined) return true
    if (this.heldAbove(writer)) throw new ChildWaitsError(read, writer)
    return false
  }

  /** `waitFor` for a poll that found nothing: its first empty pipe a write end of which is open. */
  waitForPoll(inPtr: number, count: number): boolean {
    if (this.host.waits === undefined) return false
    if (this.runWaiting()) return true
    const view = this.view()
    for (let i = 0; i < count; i++) {
      const at = (inPtr >>> 0) + i * 48
      if (view.getUint8(at + 8) !== 1) continue
      const ep = this.endpoint(view.getInt32(at + 16, true))
      if (ep?.kind === 'read' && ep.peer !== undefined && this.writer(ep) !== undefined && this.waitFor(ep.id, ep.peer)) return true
    }
    return false
  }

  /**
   * The process ended: its pipes close, and the children it left waiting go on. One that waits for
   * a process further up is left to the parent, as an orphan is to `init`.
   */
  end(): void {
    const waits = this.host.waits
    if (waits === undefined) return
    this.table.closeHandles()
    this.children.clear()
    this.runWaiting()
    const parent = waits.chain[waits.chain.indexOf(this) - 1]
    for (const [pid, child] of this.#waiting) if (parent?.net === this.net) parent.#waiting.set(pid, child)
    this.#waiting.clear()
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
    const peer = this.peer(ep), packet = ep.type === DGRAM
    if (ep.peer === undefined && (write || !packet)) return NOTCONN
    if (write && !peer) return PIPE
    if (write && packet && total > CAPACITY) return MSGSIZE
    const target = write ? peer! : ep
    let size = Math.min(total, write ? capacity(target) - target.used : packet ? target.packets[0] ?? 0 : target.used)
    if (packet && (write ? size < total || target.packets.length >= MAX_DATAGRAMS : !target.packets.length)) return AGAIN
    const other = write || size ? peer : this.writer(ep)
    if (!packet && !size && total && other) {
      if (!write && ep.kind === 'read' && !this.table.nonblock.has(fd) && this.waitFor(ep.id, other.id)) return this.transfer(fd, ptr, count, out, write)
      return AGAIN
    }
    this.host.charge(size + count * 8)
    // All at once, since each vector would allocate for itself
    if (write && size > 0 && this.host.waits !== undefined) {
      const grows = ringGrows(target, size)
      if (!this.host.waits.held.take(grows)) return NOMEM
      if (grows > 0) ringReserve(target, grows)
    }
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
    if (ep.backlog !== undefined) return ep.pending.length ? POLLIN : 0
    const peer = ep.used ? this.peer(ep) : this.writer(ep)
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
    if (this.children.size >= limits.children || this.net.nextPid >= PID_MAX) return AGAIN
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
    const pid = this.net.nextPid
    const child = this.table.inherit(pid), view = this.view()
    const options: { env?: Record<string, string>; cwd?: string; maxFuel?: number; bytes: number } = { bytes: 0 }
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
      this.net.nextPid++
      // Text of two bytes a unit, and what a string takes besides
      const bytes = 2 * len + 32 * args.length + options.bytes
      const started = this.attempt(pid, child, { run: table => this.host.spawn(path, args, table, options), bytes })
      if (started.errno !== undefined) { this.net.nextPid--; return started.errno }
      this.children.set(pid, started.status)
      this.put(out, pid)
      return 0
    } finally {
      child.closeHandles()
    }
  }

  private launchOption(op: number, ptr: number, len: number, options: { env?: Record<string, string>; cwd?: string; bytes: number }): number {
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
    options.bytes = 2 * len + 64 * env.size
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
    view.setUint16(p + 2, this.host.waits === undefined || this.table.nonblock.has(fd) ? FDFLAGS_NONBLOCK : 0, true)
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
    view.setBigUint64(p + 32, BigInt(ep.used), true)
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
          const nbytes = write ? BigInt(capacity(this.peer(ep) ?? ep) - (this.peer(ep)?.used ?? 0)) : BigInt(ep.used)
          events.push({ userdata, error: mask & POLLERR ? PIPE : 0, type, nbytes, hangup: (mask & (POLLHUP | POLLERR)) !== 0 })
        }
        continue
      }
      const state = ready(fd, write)
      if (typeof state === 'number') events.push({ userdata, error: state, type, nbytes: 0n, hangup: false })
      else if (state !== null) events.push({ userdata, error: 0, type, nbytes: BigInt(state.nbytes), hangup: false })
    }
    if (!events.length) for (const { userdata } of expired) events.push({ userdata, error: 0, type: 0, nbytes: 0n, hangup: false })
    if (!events.length) return { rc: 0, block: deadline }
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
      if (r < 0 || w < 0 || this.endpoints.size + 2 > MAX_ENDPOINTS) return MFILE
      const reader = this.net.create('read'), writer = this.net.create('write')
      reader.peer = writer.id
      writer.peer = reader.id
      if (this.host.waits !== undefined) reader.capacity = POSIX_PIPE_CAPACITY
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
      let status = this.children.get(pid)
      if (status === undefined) return CHILD
      if (status === RUNNING) {
        const waiting = this.#waiting.get(pid)
        if (waiting !== undefined) {
          this.runWaiting()
          const still = this.#waiting.get(pid)
          if (still !== undefined) {
            if (options & 1) return AGAIN
            if (this.heldAbove(still.writer)) throw new ChildWaitsError(still.read, still.writer)
            return DEADLK // it waits for this process, which waits for it
          }
        }
        const ended = waiting !== undefined ? this.children.get(pid) : this.host.childEnded?.(pid)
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
