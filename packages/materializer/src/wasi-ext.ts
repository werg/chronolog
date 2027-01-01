import { decodeUtf8, utf8 } from '@chronolog/canonical'
import { postOutput, readTtyRecord, Terminal, TOSTOP, TTY_RECORD_BYTES, writeTtyRecord, type StoredTerminal, type TerminalInput } from './wasi-tty.js'
import { ENTRY_BYTES, type HeldVisitor } from './wasi-held.js'
import { Exchanges, HTTP_DEVICE, MAX_EXCHANGES, type ExchangeHost } from './wasi-exchange.js'
import { IN_CLOSE_NOWRITE, IN_CLOSE_WRITE, IN_DONT_FOLLOW, WATCH_NONBLOCK, Watches } from './wasi-watch.js'
import { MAX_MAPS, SharedMaps, type SharedContent, type SharedMap } from './wasi-shared-maps.js'
import { InvalidCheckpointError } from './sandbox-errors.js'
import { KernelParts, SIDE, type Side } from './kernel-parts.js'
import { ProcessSignals, SIGHUP, SIGWINCH, type JobSignals, type StoredSignals } from './process-signals.js'
import { AT_FDCWD, baseDirectory, type Directory, type FileKind, isRoot } from './wasi-vfs-router.js'
import { eachCall } from './guest-memory.js'
import { namedDescriptor } from './wasi-devices.js'
import { NEWS_CONTINUED, NEWS_STOPPED, PROCESS_PIPE_ATOMIC, PROCESS_PIPE_CAPACITY, SIGCONT, SIGTTIN, SIGTTOU, type OutsideWait, type PipeBell, type PipeEnd, type ProcessSchedule, type RunTime } from './process-schedule.js'

// WASI preview1 errno values. All operations are synchronous and non-blocking.
const ACCES = 2, ADDRINUSE = 3, AFNOSUPPORT = 5, AGAIN = 6, BADF = 8, CHILD = 12, CONNREFUSED = 14, CONNRESET = 15, EXIST = 20, SRCH = 71
const FAULT = 21, INTR = 27, INVAL = 28, IO = 29, ISCONN = 30, MFILE = 33, MSGSIZE = 35, NOENT = 44, NOTDIR = 54, RANGE = 68
const NOSYS = 52, NOTCONN = 53, NOTSOCK = 57, OPNOTSUPP = 58, DESTADDRREQ = 17, NOTTY = 59, NXIO = 60, PERM = 63, PIPE = 64
const MAX_FDS = 1024
/** Room to close, move and open every descriptor. */
const MAX_SPAWN_ACTIONS = 4 * MAX_FDS
/** Connections that may wait at a socket (Linux's `somaxconn`), and the bytes of an address. */
const MAX_BACKLOG = 4096, MAX_ADDRESS = 256
/** The ports given to who names none: Linux's go from 32768 to 60999, these from here up and around. */
const FIRST_PORT = 49152, LAST_PORT = 65535
/** The pipe ends and sockets of a job. */
const MAX_JOB_ENDPOINTS = 8192
/** The descriptors that go in one message, as on Linux, and that may be on their way at once in a job. */
const MAX_SCM_RIGHTS = 253, MAX_PASSED = 8192
/** Beside how many descriptors came: others found no room. */
const LOST = 0x8000_0000
const POLLIN = 1, POLLOUT = 4, POLLERR = 8, POLLHUP = 16, POLLNVAL = 32
const UNIX = 1, INET = 2, STREAM = 1, DGRAM = 2
const RECV_PEEK = 1, DONT_WAIT = 2
const SHUT_READ = 1, SHUT_WRITE = 2
const FILETYPE_UNKNOWN = 0, FILETYPE_CHARACTER_DEVICE = 2, FILETYPE_SOCKET_DGRAM = 5, FILETYPE_SOCKET_STREAM = 6
const RIGHTS_FD_READ = 2n, RIGHTS_FD_WRITE = 64n, RIGHTS_POLL = 1n << 27n
const FDFLAGS_NONBLOCK = 4
/** `event_open`: a read takes one off the count and not all of it. */
const EVENT_SEMAPHORE = 1
/** `epoll_ctl`'s first operation, and the most events that one `epoll_wait` gives. */
const EPOLL_ADD = 1, MAX_EPOLL_EVENTS = 4096
/** The flag of a call that makes descriptors: a program that takes this one's place does not get them (Linux's `O_CLOEXEC`). `fd_flags` has it as 1. */
export const CLOEXEC = 0x80000
const FD_CLOEXEC = 1
/** `dup2`: only onto a number that no descriptor has, else `EXIST`. So a thread that looks for a free one takes none that another has got meanwhile. */
const ONLY_FREE = 2
/** `path_hold`: a link at the end of the path is followed, and not held itself; and only a directory will do. */
const HOLD_FOLLOWS = 1, HOLD_DIRECTORY = 2
const FIRST_UMASK = 0o022
/** The mode of a new file or directory. A file has none of its own while the umask is what every run begins with: then one that a linker made is a program (`newMode`). */
export const madeWith = (umask: number, all = 0o666): number | undefined => umask === FIRST_UMASK ? undefined : all & ~umask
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
/** What a job's kernel holds to, as `/proc/sys` says it. */
export const JOB_LIMITS = { files: MAX_FDS, pid: PID_MAX, backlog: MAX_BACKLOG } as const
export interface FileDescription {
  readonly kind: string
  /** Where it is open. */
  readonly path: string
  readonly writable: boolean
  /** The name it was opened by, where that is another. */
  readonly name?: string
  readonly offset?: number
  readonly append?: boolean
  readonly writeOnly?: true
  /** Its file has no path any more. */
  readonly detached?: boolean
  /** A file's content. */
  readonly content?: SharedContent
  /** Of a `place` (`path_hold`), what is there: it is held and not open, so nothing reads, writes or changes it by this. */
  readonly of?: FileKind
}
/** The calls that a descriptor answers which is not open but held (`path_hold`): all others whose first word is one are `BADF` for it. */
const OF_A_PLACE: ReadonlySet<string> = new Set(['fd_close', 'fd_fdstat_get', 'fd_filestat_get', 'fd_stat', 'fd_flags'])
/** `calls`, where what is only held refuses what has to be open. */
export function openCalls(calls: WebAssembly.ModuleImports, files: () => ReadonlyMap<number, FileDescription>, charge: () => void): WebAssembly.ModuleImports {
  return eachCall(calls, (call, name) => !/^(?:fd|sock|tty)_/u.test(name) || OF_A_PLACE.has(name) ? call : (...args) => {
    if (files().get(args[0] as number)?.kind !== 'place') return call(...args)
    charge()
    return BADF
  })
}

/** `fd_lock`'s operations, with `flock`'s numbers; `LOCK_TEST` added to a lock only asks whether it could be taken. */
export const LOCK_SH = 1, LOCK_EX = 2, LOCK_UN = 8, LOCK_TEST = 16

/**
 * The advisory locks of one job's processes (`fd_lock`): of whole files, held by open descriptions, which
 * `fork` and `dup` share. A lock goes when no process has a descriptor of its holder any more.
 */
export class FileLocks {
  /** By holder: whether its lock is exclusive. */
  readonly held = new Map<{ readonly path: string }, boolean>()

  /** `open`: every description that a process of the job has a descriptor of, or gets one of. An errno. */
  take(file: { readonly path: string }, op: number, open: () => Iterable<unknown>): number {
    if (op === LOCK_UN) {
      this.held.delete(file)
      return 0
    }
    const exclusive = (op & LOCK_EX) !== 0
    let live: Set<unknown> | undefined
    for (const [holder, holds] of this.held) {
      if (holder === file || holder.path !== file.path || !(exclusive || holds)) continue
      if ((live ??= new Set(open())).has(holder)) return AGAIN
      this.held.delete(holder)
    }
    if ((op & LOCK_TEST) === 0) this.held.set(file, exclusive)
    return 0
  }

  /** The file at `path` was removed or replaced: what comes there is another, which nothing holds. */
  drop(path: string): void {
    for (const holder of this.held.keys()) if (holder.path === path) this.held.delete(holder)
  }
}

/** A descriptor on its way to who receives it: of an endpoint, by its ID, or of an open file. */
type Passed<F> = { readonly handle: number } | { readonly file: F }

/** Descriptors that were sent together (`SCM_RIGHTS`). They come with the first byte of what they were sent with. */
interface PassedWith<F> {
  /** Where in what comes to the socket that begins and ends, counted from where its `taken` does. */
  readonly at: number
  readonly end: number
  readonly fds: readonly Passed<F>[]
}

interface Endpoint<F = unknown> {
  readonly id: number
  /** `both`: a FIFO that is open to read and to write. */
  readonly kind: 'read' | 'write' | 'both' | 'socket'
  readonly domain: number
  readonly type: number
  refs: number
  /**
   * The pipes of the job's schedule that it reads from and writes to. An end of a pipe has one of them, a connected stream both. A
   * datagram socket has the one its datagrams come in by, and one that listens the one that says how many connections wait for it.
   */
  reads?: number
  writes?: number
  address?: string
  /** Others find it by its address. */
  bound?: true
  /** The other side of a stream, which may be gone, and where a datagram socket sends to. */
  peerAddress?: string
  /** Something was sent over TCP to a side that is gone, which it could not know yet. From now on it does. */
  lost?: boolean
  peer?: number
  backlog?: number
  pending: number[]
  /** The descriptors on their way to it, the first ones first, and how much has been read since there were any. */
  passed?: PassedWith<F>[]
  taken?: number
  /** The pseudo-terminal it is a side of, by its number, and whether that is the master's. It reads from one of its pipes and writes to the other. */
  pty?: number
  master?: true
  /** The path of the FIFO it is of, empty once that is removed. */
  fifo?: string
  /** It was opened where a mount is read-only: its mode and times can't be changed by it. */
  readOnly?: true
  /**
   * Nobody has had the FIFO's other side open since this one is, and so its end of the pipe is kept: what is read waits for a
   * writer. The number of a pipe that is written to by nobody once somebody has, for which `fifo_opened` waits.
   */
  alone?: number
  /** A stream whose last close breaks the connection (`SO_LINGER` of no time over TCP). */
  breaks?: true
  /** The other side has broken the connection off, and nobody was told yet (`CONNRESET`). */
  broken?: true
  /** The exchange with the outside it is, by its number (`Exchanges`). It reads the answer from a pipe. */
  exchange?: number
  /** The watches it reads the events of, by their number (`Watches`), from a pipe. */
  watch?: number
  /** An eventfd: its pipe holds the 8 bytes of the count, or none for 0. Whether a read takes `one` off or `all`. */
  counter?: 'one' | 'all'
  /** A signalfd: the signals it reads. Its pipe stays empty: who waits for them waits there. */
  signals?: SignalSet
  /** An epoll (`KernelParts`), known there by this ID. Its pipe stays empty, too. */
  epoll?: true
  /** The number of the last event by which it became something else, as by `sock_connect` and `sock_shutdown`, while an epoll watches it. */
  changed?: number
}
/** Signals 1-32 and 33-64. */
interface SignalSet { readonly low: number; readonly high: number }

/** The two pipes of a pseudo-terminal: from its master to who reads the terminal, and back. */
interface PtyPipes {
  readonly input: number
  readonly output: number
  /** Nobody has opened its slave yet, so the end that it writes to is kept: the master waits for it. */
  unopened?: true
}
interface Pty extends PtyPipes { readonly terminal: Terminal }
interface StoredPty extends PtyPipes, StoredTerminal { readonly n: number; readonly cols: number; readonly rows: number; readonly gone?: true }

/** The device files of terminals: `/dev/ptmx`, the directory of the slaves and each of those. */
const PTMX = '/dev/ptmx', PTS = '/dev/pts'
const TTY_INO = 30, PTMX_INO = 31, PTS_DIR_INO = 32, HTTP_INO = 33, PTS_INO = 2 ** 31
const NO_PTY = 0xffff_ffff
/** What a terminal's path, or that of `/dev/http`, is shown as. */
export interface DeviceNode { readonly name: string; readonly kind: 'device' | 'dir'; readonly ino: number }

/** The pipe ends, sockets and pseudo-terminals of a job, as a checkpoint keeps them. */
export interface StoredEndpoints {
  readonly nextId: number
  /** The port that is given next, where one has been. */
  readonly nextPort?: number
  /** The open files on their way are named by number. */
  readonly endpoints: readonly Endpoint<number>[]
  readonly ptys?: readonly StoredPty[]
  /** The epolls (`KernelParts.epolls`), what they watch that is an open file, by its ID and its number, and the last event at the job's input. */
  readonly epolls?: string
  readonly watched?: readonly (readonly [id: number, file: number])[]
  readonly input?: number
}

/** What one process has of them, and its memory mappings. */
export interface StoredWasiExt {
  readonly handles: [number, number][]
  /** Its shared memory, whose files are named by number. */
  readonly mappings: SharedMap<number>[]
  /** Descriptors set non-blocking (`O_NONBLOCK`): a pipe answers EAGAIN there instead of waiting. */
  readonly nonblock?: number[]
  /** What the write to a pipe that waits has put in. */
  readonly sent?: number
  /** The same of the threads but the first, by their IDs. */
  readonly sentBy?: readonly (readonly [number, number])[]
  /** Descriptors that a program which takes this one's place does not get. */
  readonly cloexec?: readonly number[]
  /** Its directory, if not `/`; null where that was removed. */
  readonly cwd?: string | null
  readonly cwdName?: string
  /** If not 022. */
  readonly umask?: number
  readonly signals?: StoredSignals
}

// One local namespace for a synchronous process tree. Only numeric references cross a checkpoint.
/** `0.0.0.0`, all addresses of the machine, is reached at its only one. */
const reached = (address: string): string => address.replace(/^0\.0\.0\.0:/u, '127.0.0.1:')
const placeOf = ({ domain, type }: Pick<Endpoint, 'domain' | 'type'>, address: string): string => `${domain}:${type}:${domain === INET ? reached(address) : address}`

export class LocalNetwork implements PipeBell {
  #parts: KernelParts | undefined
  /** The schedule of the job, once a process of it has been made. */
  schedule: ProcessSchedule | undefined
  /** The epolls that are open, and the signalfds. */
  readonly #epolls = new Set<number>()
  readonly #signalfds = new Set<number>()
  /** Open files that an epoll watches, which have no ID but by this. */
  readonly #files = new Map<number, unknown>()
  /** Of what epolls watch: which pipes have to do with it, and the other way round, with what is news to whom (`IN`, `OUT`). */
  readonly #pipes = new Map<number, readonly { readonly pipe: number; readonly of: number }[]>()
  readonly #users = new Map<number, Map<number, number>>()
  /** The last event at the job's input. */
  input = 0
  /** Over how many entries of epolls the events of this call went (`WasiExt.pays`). */
  looked = 0

  readonly locks = new FileLocks()
  readonly endpoints = new Map<number, Endpoint>()
  /** The pseudo-terminals, by their numbers. */
  readonly ptys = new Map<number, Pty>()
  /** The terminal that a long-running job is at. */
  outside: Terminal | undefined
  readonly exchanges = new Exchanges()
  readonly watches = new Watches()
  /** Every open file that a process of the job has, or that is on its way to one: with the last one of them it is closed. */
  opened: () => Iterable<unknown> = () => []
  /** The terminals whose masters have been closed, about whom nobody has heard yet (`JobSignals`). */
  readonly hungUp: Terminal[] = []
  nextId = 1
  nextPort = FIRST_PORT
  /** Those that have an address of their own, by it. */
  readonly #bound = new Map<string, number>()

  /** How many descriptors are on their way between processes. */
  underWay = 0

  snapshot<F>(save: (file: F) => number): StoredEndpoints {
    return { nextId: this.nextId, ...(this.nextPort === FIRST_PORT ? {} : { nextPort: this.nextPort }),
      endpoints: [...this.endpoints.values()].map(({ passed, taken = 0, ...ep }) => ({ ...ep, pending: [...ep.pending],
        ...(passed === undefined ? {} : { passed: passed.map(({ at, end, fds }) => ({ at: at - taken, end: end - taken, fds: fds.map(fd => 'handle' in fd ? fd : { file: save(fd.file as F) }) })) }) })),
      ...(this.ptys.size === 0 ? {} : { ptys: [...this.ptys].sort(([a], [b]) => a - b).map(([n, { terminal, ...pipes }]) =>
        ({ n, ...pipes, cols: terminal.cols, rows: terminal.rows, ...(terminal.gone ? { gone: true as const } : {}), ...terminal.snapshot() })) }),
      ...this.#storedEpolls(save) }
  }
  #storedEpolls<F>(save: (file: F) => number): Pick<StoredEndpoints, 'epolls' | 'watched' | 'input'> {
    const epolls = this.#parts?.epolls() ?? NO_EPOLLS
    return { ...(epolls === NO_EPOLLS ? {} : { epolls }), ...(this.input === 0 ? {} : { input: this.input }),
      ...(this.#files.size === 0 ? {} : { watched: [...this.#files].sort(([a], [b]) => a - b).map(([id, file]) => [id, save(file as F)] as const) }) }
  }

  /** A file that `load` does not have is one that a narrowed fork may not use: who receives it gets one descriptor less. */
  restore(state: StoredEndpoints, load: (id: number) => unknown, schedule: ProcessSchedule): void {
    if (state.endpoints.length > MAX_JOB_ENDPOINTS || state.endpoints.some(ep => ep.pending.length > MAX_BACKLOG)) throw new InvalidCheckpointError()
    this.nextId = state.nextId
    this.nextPort = state.nextPort ?? FIRST_PORT
    for (const { passed, ...saved } of state.endpoints) {
      const ep: Endpoint = { ...saved, pending: [...saved.pending] }
      if (passed !== undefined) {
        ep.passed = passed.map(({ at, end, fds }) => ({ at, end, fds: fds.flatMap((fd): Passed<unknown>[] => {
          if ('handle' in fd) return [fd]
          const file = load(fd.file)
          return file === undefined ? [] : [{ file }]
        }) }))
        for (const { fds } of ep.passed) this.underWay += fds.length
      }
      this.endpoints.set(ep.id, ep)
      if (ep.bound === true) this.#bound.set(placeOf(ep, ep.address!), ep.id)
    }
    for (const { n, input, output, unopened, cols, rows, gone, ...stored } of state.ptys ?? []) {
      const terminal = new Terminal(typedInto(schedule, input), cols, rows, stored)
      terminal.gone = gone === true
      this.ptys.set(n, { input, output, terminal, ...(unopened === undefined ? {} : { unopened }) })
    }
    if ([...this.endpoints.values()].some(ep => ep.pty !== undefined && !this.ptys.has(ep.pty))) throw new InvalidCheckpointError()
    if (this.underWay > MAX_PASSED) throw new InvalidCheckpointError()
    for (const fd of this.passing()) if ('handle' in fd && !this.endpoints.has(fd.handle)) throw new InvalidCheckpointError()
    this.schedule = schedule
    this.#restoreEpolls(state, load)
  }
  #restoreEpolls<F>({ epolls, watched = [], input = 0 }: StoredEndpoints, load: (id: number) => F | undefined): void {
    const need = (ok: boolean): void => { if (!ok) throw new InvalidCheckpointError() }
    for (const ep of this.endpoints.values()) {
      const parts = [ep.counter, ep.signals, ep.epoll].filter(part => part !== undefined).length
      need(parts === 0 || (parts === 1 && ep.reads !== undefined))
      if (ep.signals !== undefined) this.#signalfds.add(ep.id)
      if (ep.epoll === true) this.#epolls.add(ep.id)
    }
    if (epolls === undefined) { need(watched.length === 0 && input === 0 && this.#epolls.size === 0); return }
    const ids = new Set(Array.from(epolls.matchAll(/^e ([0-9]+) /gmu), ([, id]) => Number(id)))
    need(this.parts.readEpolls(epolls) && ids.size === this.#epolls.size && [...ids].every(id => this.#epolls.has(id)))
    this.input = input
    // A narrowed fork may not have a file: its entry goes, as with its last descriptor
    for (const [id, file] of watched) {
      const open = load(file)
      need(id < this.nextId && !this.endpoints.has(id))
      if (open === undefined) this.parts.gone(id)
      else this.#files.set(id, open)
    }
    for (const id of this.parts.watched()) { need(this.endpoints.has(id) || this.#files.has(id)); this.watch(id) }
  }

  /** Whether somebody could wait at an epoll or for the signals of a signalfd. */
  get hasSelectors(): boolean { return this.#epolls.size + this.#signalfds.size > 0 }
  /** The rules of eventfds, signalfds and epolls. */
  get parts(): KernelParts { return this.#parts ??= new KernelParts() }

  /** The ID by which epolls know an open file: the one it has, or the next. */
  fileId(file: unknown): number {
    for (const [id, open] of this.#files) if (open === file) return id
    return this.nextId
  }
  /** An epoll watches the file from now on, by the ID that `fileId` gave. */
  watchFile(id: number, file: unknown): void {
    if (this.#files.has(id)) return
    this.#files.set(id, file)
    this.nextId++
  }
  watchedFile(id: number): unknown { return this.#files.get(id) }

  /** What an epoll watches: from which pipes it hears. Asked again when they are others. */
  watch(id: number): void {
    const ep = this.endpoints.get(id)
    this.#unwatch(id)
    if (ep === undefined || ep.epoll === true) return
    const to = ep.kind === 'socket' && ep.type === DGRAM ? this.endpoints.get(ep.peer ?? -1)?.reads : ep.writes
    const pipes = [...ep.reads === undefined ? [] : [{ pipe: ep.reads, of: POLLIN }], ...to === undefined ? [] : [{ pipe: to, of: POLLOUT }]]
    this.#pipes.set(id, pipes)
    for (const { pipe, of } of pipes) {
      const users = this.#users.get(pipe) ?? new Map<number, number>()
      this.#users.set(pipe, users.set(id, (users.get(id) ?? 0) | of))
    }
  }
  #unwatch(id: number): void {
    for (const { pipe } of this.#pipes.get(id) ?? []) {
      const users = this.#users.get(pipe)
      users?.delete(id)
      if (users?.size === 0) this.#users.delete(pipe)
    }
    this.#pipes.delete(id)
  }
  /** `ep` has other pipes now, or is something else. */
  changes(ep: Endpoint): void {
    if (!this.#pipes.has(ep.id)) return
    this.watch(ep.id)
    const now = this.ring()
    if (now === 0) return
    ep.changed = now
    this.tell(ep.id, 0)
  }

  // --- The events at pipes, for epolls ---
  ring(): number { return this.#epolls.size === 0 ? 0 : this.#parts!.ring() }
  rang(pipe: number, what: 'came' | 'room' | 'shut', again: boolean): void {
    for (const [id, of] of this.#users.get(pipe) ?? []) {
      const news = what === 'shut' ? 0 : what === 'came' ? POLLIN : POLLOUT
      // Of a pipe, who writes hears of a read only when it makes room for a whole write
      if (news !== 0 && ((of & news) === 0 || (what === 'room' && !again && this.endpoints.get(id)?.kind === 'write'))) continue
      this.tell(id, news)
    }
  }
  /** Something has happened to what the ID is of: those that wait at an epoll that watches it look again. `of`: `IN`, `OUT`, or 0 for all. */
  tell(id: number, of: number): void {
    const awaited = this.schedule!.awaited(), waiting = [...this.#epolls].filter(epoll => awaited.has(this.endpoints.get(epoll)!.reads!))
    if (waiting.length === 0) return
    const { epolls, looked } = this.#parts!.woken(id, of, waiting)
    this.looked += looked
    for (const epoll of epolls) this.schedule!.rouseReaders(this.endpoints.get(epoll)!.reads!)
  }
  /** Something has come to the job's input, or it has ended. */
  typed(): void {
    const now = this.ring()
    if (now === 0) return
    this.input = now
    for (const id of this.#files.keys()) this.tell(id, POLLIN)
  }
  /** A signal waits for a process that has these. */
  signalled(signals: ProcessSignals): void {
    const now = this.ring()
    if (now !== 0) signals.came = now
    for (const id of this.#signalfds) {
      this.schedule!.rouseReaders(this.endpoints.get(id)!.reads!)
      if (now !== 0) this.tell(id, 0)
    }
  }

  create(kind: Endpoint['kind'], given: Partial<Endpoint> = {}): Endpoint {
    const ep: Endpoint = { kind, domain: 0, type: STREAM, ...given, id: this.nextId++, refs: 1, pending: [] }
    this.endpoints.set(ep.id, ep)
    if (ep.epoll === true) this.#epolls.add(ep.id)
    if (ep.signals !== undefined) this.#signalfds.add(ep.id)
    return ep
  }

  /** The socket at an address. */
  at(domain: number, type: number, address: string): Endpoint | undefined { return this.endpoints.get(this.#bound.get(placeOf({ domain, type }, address)) ?? -1) }

  /** Gives `ep` the address, or with the port 0 the next one that nobody has. False: another has it, or all are taken. */
  bind(ep: Endpoint, address: string): boolean {
    let own = address
    if (ep.domain === INET && address.endsWith(':0')) {
      const free = (): string | undefined => {
        for (let left = LAST_PORT - FIRST_PORT; left >= 0; left--) {
          const at = `${address.slice(0, -1)}${this.nextPort}`
          this.nextPort = this.nextPort === LAST_PORT ? FIRST_PORT : this.nextPort + 1
          if (this.at(ep.domain, ep.type, at) === undefined) return at
        }
        return undefined
      }
      const at = free()
      if (at === undefined) return false
      own = at
    } else if (this.at(ep.domain, ep.type, address) !== undefined) return false
    ep.address = own
    ep.bound = true
    this.#bound.set(placeOf(ep, own), ep.id)
    return true
  }

  /** A new pseudo-terminal, both of whose pipes `pid` holds: the lowest number that is free. */
  pty(schedule: ProcessSchedule, pid: number): readonly [number, Pty] {
    let n = 0
    while (this.ptys.has(n)) n++
    const input = schedule.pipe(pid), output = schedule.pipe(pid)
    const pty: Pty = { input, output, unopened: true, terminal: new Terminal(typedInto(schedule, input), 0, 0, { group: 0, session: 0 }) }
    this.ptys.set(n, pty)
    return [n, pty]
  }
  *terminals(): Generator<Terminal> {
    if (this.outside !== undefined) yield this.outside
    for (const { terminal } of this.ptys.values()) yield terminal
  }
  /** The terminal of a session. */
  terminalOf(session: number): Terminal | undefined {
    for (const terminal of this.terminals()) if (terminal.session === session) return terminal
    return undefined
  }
  /** The number of a session's terminal, as in `/dev/pts`, and the process group in its foreground. That of a long-running job has one behind those. */
  ttyOf(session: number): readonly [number: number, foreground: number] | undefined {
    if (this.outside?.session === session) return [4095, this.outside.group]
    for (const [n, { terminal }] of this.ptys) if (terminal.session === session) return [n, terminal.group]
    return undefined
  }
  /** What is at `path`, for a process of `session`, where that is of terminals or the outside. */
  deviceAt(path: string, session: number): DeviceNode | undefined {
    if (path === HTTP_DEVICE) return { name: 'http', kind: 'device', ino: HTTP_INO }
    if (path === PTMX) return { name: 'ptmx', kind: 'device', ino: PTMX_INO }
    if (path === PTS) return { name: 'pts', kind: 'dir', ino: PTS_DIR_INO }
    if (path === '/dev/tty') return this.terminalOf(session) === undefined ? undefined : { name: 'tty', kind: 'device', ino: TTY_INO }
    const name = /^\/dev\/pts\/(0|[1-9][0-9]{0,3})$/u.exec(path)?.[1]
    return name !== undefined && this.ptys.get(Number(name))?.terminal.gone === false ? { name, kind: 'device', ino: PTS_INO + Number(name) } : undefined
  }
  /** Those of them that `/dev`, or `/dev/pts`, has, by their names. */
  devicesIn(directory: string, session: number): DeviceNode[] {
    const names = directory === '/dev' ? ['http', 'ptmx', 'pts', 'tty'] : [...this.ptys.keys()].map(String).sort()
    return names.flatMap(name => this.deviceAt(`${directory}/${name}`, session) ?? [])
  }

  /** Those of the FIFO at `path`. */
  fifo(path: string): Endpoint[] { return [...this.endpoints.values()].filter(ep => ep.fifo === path) }
  /** What was at `path` is removed or replaced: what comes there is another. */
  removed(path: string): void {
    this.locks.drop(path)
    for (const ep of this.fifo(path)) ep.fifo = ''
  }
  /** What was at `from` or below it is at `to` now. */
  moved(from: string, to: string): void {
    for (const ep of this.endpoints.values()) if (ep.fifo === from || ep.fifo?.startsWith(`${from}/`) === true) ep.fifo = to + ep.fifo.slice(from.length)
  }

  /** The descriptors on their way. */
  *passing(): Generator<Passed<unknown>> {
    if (this.underWay > 0) for (const { passed = [] } of this.endpoints.values()) for (const { fds } of passed) yield* fds
  }
  /** The open files among them: they stay open, though no process may have them. */
  passingFiles<F>(): F[] { return [...this.passing()].flatMap(fd => 'handle' in fd ? [] : [fd.file as F]) }

  walk(visit: HeldVisitor): void {
    visit.bytes(16 * this.underWay + this.exchanges.held + this.watches.held)
    for (const ep of this.endpoints.values()) visit.bytes(ENTRY_BYTES + 16 * ep.pending.length + 2 * ((ep.address?.length ?? 0) + (ep.peerAddress?.length ?? 0)))
  }

  /** `fds` go to `ep` with the next `length` bytes that come to it, of which it has `ahead` before. */
  pass(ep: Endpoint, fds: readonly Passed<unknown>[], ahead: number, length: number): void {
    if (ep.passed === undefined) { ep.passed = []; ep.taken = 0 }
    const at = (ep.taken ??= 0) + ahead
    ep.passed.push({ at, end: at + length, fds })
    this.underWay += fds.length
    for (const fd of fds) if ('handle' in fd) this.endpoints.get(fd.handle)!.refs++
  }

  /** How much of `most` a read of `ep` may have. It ends with what the descriptors were sent with that it brings, so that it brings those of one. */
  upTo({ passed, taken = 0 }: Endpoint, most: number): number {
    const first = passed?.[0]
    return first === undefined || taken + most <= first.at ? most : Math.min(most, first.end - taken)
  }

  /** The descriptors that come with the next `size` bytes of `ep`. `keep`: the bytes stay there, and so do these; otherwise they are no longer on their way. */
  arrive(ep: Endpoint, size: number, keep: boolean): readonly Passed<unknown>[] {
    const { passed, taken = 0 } = ep
    if (passed === undefined || size === 0) return []
    const [first] = passed, fds = first !== undefined && taken + size > first.at ? first.fds : undefined
    if (keep) return fds ?? []
    ep.taken = taken + size
    if (fds === undefined) return []
    passed.shift()
    if (passed.length === 0) { delete ep.passed; delete ep.taken }
    this.underWay -= fds.length
    return fds
  }

  /**
   * One descriptor less for an endpoint. Answers the ends of pipes that nobody keeps any more: with its last descriptor go the connections that
   * nobody can accept now, and what was on its way to it. `kept`: no process had that descriptor, so its own ends were kept, too.
   */
  release(id: number, kept = false): PipeEnd[] {
    const ends: PipeEnd[] = [], less: { id: number; kept: boolean; waited?: true }[] = [{ id, kept }]
    // Goes on with those that it adds
    for (const { id, kept, waited } of less) {
      const ep = this.endpoints.get(id)
      if (ep === undefined) continue
      if (kept) { this.closing(ep, waited); ends.push(...endsOf(ep)) }
      if (--ep.refs !== 0) continue
      this.endpoints.delete(id)
      if (ep.bound === true) this.#bound.delete(placeOf(ep, ep.address!))
      ends.push(...aloneEnds(ep))
      if (ep.pty !== undefined) ends.push(...this.leaves(ep.pty, ep.master === true))
      const cancelled = ep.exchange === undefined ? undefined : this.exchanges.close(ep.exchange)
      if (cancelled !== undefined) ends.push({ pipe: cancelled, end: 'write' })
      if (ep.watch !== undefined) ends.push(this.watches.close(ep.watch))
      this.#signalfds.delete(id)
      this.#gone(id)
      this.#epolls.delete(id)
      for (const queued of ep.pending) less.push({ id: queued, kept: true, waited: true })
      for (const { fds } of ep.passed ?? []) {
        this.underWay -= fds.length
        for (const fd of fds) if ('handle' in fd) less.push({ id: fd.handle, kept: true })
      }
    }
    return ends
  }

  /**
   * One descriptor for `ep` closes, whose ends are open yet. The last one breaks a connection off, as on Linux, where something came that nobody has
   * read, where the socket is to (`breaks`), and where nobody had accepted it (`waited`). What went to the other side before can be read there still.
   */
  closing(ep: Endpoint, waited?: true): void {
    if (ep.refs !== 1 || ep.kind !== 'socket' || ep.type !== STREAM) return
    const peer = this.endpoints.get(ep.peer ?? -1)
    if (peer === undefined || !(waited === true || (ep.breaks === true && ep.domain === INET) || (ep.reads !== undefined && this.schedule!.state(ep.reads).length > 0))) return
    peer.broken = true
    if (peer.domain === INET) peer.lost = true
    this.changes(peer)
  }

  /** The last descriptor of what epolls know by this ID is closed. */
  #gone(id: number): void {
    if (this.#epolls.size === 0) return
    this.#unwatch(id)
    this.#files.delete(id)
    this.#parts!.gone(id)
  }

  /** Somebody has one descriptor less of `file`. */
  dropped(file: FileDescription): void {
    for (const [id, watched] of this.#files) if (watched === file && ![...this.opened()].includes(file)) this.#gone(id)
    if (!this.watches.any || file.detached === true || (file.kind !== 'file' && file.kind !== 'dir')) return
    for (const open of this.opened()) if (open === file) return
    this.watches.tell(file.path, file.writable && file.kind === 'file' ? IN_CLOSE_WRITE : IN_CLOSE_NOWRITE, file.kind === 'dir')
  }

  /** The last descriptor of a side of a pseudo-terminal is closed: the ends that nobody keeps any more. */
  private leaves(n: number, master: boolean): PipeEnd[] {
    const { input, output, unopened, terminal } = this.ptys.get(n)!
    if (![...this.endpoints.values()].some(ep => ep.pty === n)) this.ptys.delete(n)
    if (!master) return []
    this.hungUp.push(terminal)
    return [{ pipe: input, end: 'read' }, ...unopened === true ? [{ pipe: output, end: 'write' as const }] : []]
  }
}

/** What `KernelParts.epolls` says before the first epoll. */
const NO_EPOLLS = '0\n'
const NO_EVENTS = { came: 0, room: 0, shut: 0 }

/** The pipe `input` of a pseudo-terminal as its line discipline has it. */
const typedInto = (schedule: ProcessSchedule, input: number): TerminalInput => ({
  get length() { return schedule.state(input).length },
  chunks: () => schedule.chunks(input) as readonly Uint8Array[], put: bytes => { schedule.put(input, bytes) }, clear: () => { schedule.empty(input) }, changed: () => { schedule.stir(input) },
})

/** A socket that is not connected, or one that listens. */
const unconnected = (ep: Endpoint): boolean => ep.kind === 'socket' && ep.peerAddress === undefined
/** Whether a poll asks of a pipe's end what the other end is for. All it can hear is that nobody has that any more. */
const turned = ({ kind }: Endpoint, write: boolean): boolean => kind === (write ? 'read' : 'write')

/** The ends that are kept for `ep` while it is alone at its FIFO. */
const aloneEnds = ({ alone, kind, reads, writes }: Endpoint): PipeEnd[] => alone === undefined ? []
  : [{ pipe: alone, end: 'write' }, kind === 'read' ? { pipe: reads!, end: 'write' } : { pipe: writes!, end: 'read' }]

/** The pipe ends that a descriptor of `ep` holds. */
function endsOf(ep: Endpoint | undefined): PipeEnd[] {
  if (ep === undefined) return []
  // What comes to them comes by a pipe whose both ends are theirs, so that it never says that nobody writes
  const both = (ep.kind === 'socket' && (ep.type === DGRAM || ep.backlog !== undefined)) || (ep.epoll ?? ep.signals ?? ep.counter) !== undefined ? ep.reads : undefined
  return [...ep.reads === undefined ? [] : [{ pipe: ep.reads, end: 'read' as const }],
    ...[both, ep.writes].flatMap(pipe => pipe === undefined ? [] : [{ pipe, end: 'write' as const }])]
}

/** An inherited table copies the slots, not the underlying open file descriptions or endpoints. */
export class ExtDescriptors<F extends FileDescription> {
  readonly handles = new Map<number, number>()
  /** Pipe and socket descriptors set non-blocking. */
  readonly nonblock = new Set<number>()
  /** The memory it shares, by address (`SharedMaps`). A program that takes this one's place has none of it, nor has a child but by `fork`. */
  readonly maps = new Map<number, SharedMap<F>>()
  /** What the write to a pipe that waits has put in (`WasiExt.pipeTransfer`), of each thread in one. */
  readonly sent = new Map<number, number>()
  constructor(readonly files: Map<number, F>, readonly net = new LocalNetwork(), readonly pid = 1, public ppid = 0,
    /** The first number a new descriptor may have: 0 as POSIX has it, 4 in the other runs. */
    readonly first = 4) {}

  /** The descriptors that a program which takes this one's place, or is started, does not get. */
  readonly cloexec = new Set<number>()
  /** Where paths begin that don't begin with `/`. A process and its copies may have the same one, so another takes its place and none is changed but by a rename. */
  cwd: Directory = { path: '/' }
  /** The permissions that nothing gets which the process makes. */
  umask = FIRST_UMASK
  signals = new ProcessSignals()

  /** The job's schedule, once the process is part of it: it knows which pipe ends the descriptors hold. */
  schedule?: ProcessSchedule

  /** The ends of pipes of the schedule that `fd` holds. */
  endsOf(fd: number): PipeEnd[] { return endsOf(this.net.endpoints.get(this.handles.get(fd) ?? -1)) }
  pipeEnds(): PipeEnd[] { return [...this.handles.keys()].flatMap(fd => this.endsOf(fd)) }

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
    if (id === undefined) {
      const file = this.files.get(fd)
      if (file === undefined) return BADF
      this.files.delete(fd)
      this.cloexec.delete(fd)
      this.net.dropped(file)
      return 0
    }
    this.net.closing(this.net.endpoints.get(id)!)
    for (const end of this.endsOf(fd)) this.schedule?.close(this.pid, end)
    this.handles.delete(fd)
    this.nonblock.delete(fd)
    this.cloexec.delete(fd)
    for (const end of this.net.release(id)) this.schedule?.leave(end)
    return 0
  }

  /** `onlyFree`: nothing closes for it. 3 is never free (`free`). */
  dup2(from: number, to: number, onlyFree = false): number {
    const file = this.files.get(from), id = this.handles.get(from)
    if (to < 0 || to >= MAX_FDS || (!file && id === undefined)) return BADF
    if (onlyFree && this.free(to) !== to) return EXIST
    if (from === to) return 0
    this.close(to)
    if (file) this.files.set(to, file)
    else {
      this.net.endpoints.get(id!)!.refs++
      this.handles.set(to, id!)
      for (const end of this.endsOf(to)) this.schedule?.open(this.pid, end)
    }
    return 0
  }

  /** Close every pipe and socket descriptor. */
  closeHandles(): void {
    for (const fd of [...this.handles.keys()]) this.close(fd)
  }

  /** The thread that runs. */
  private get thread(): number { return this.schedule?.thread ?? this.pid }

  /** The table of the program that takes this process's place (`proc_exec`): its descriptors, until the actions close some. */
  replacement(): ExtDescriptors<F> {
    const next = this.copy(this.pid, this.ppid)
    for (const fd of this.nonblock) next.nonblock.add(fd)
    next.signals = this.signals.replaced(this.thread, this.pid)
    return next
  }
  /** That of a program that the process starts. */
  started(pid: number): ExtDescriptors<F> {
    const child = this.copy(pid, this.pid)
    child.signals = this.signals.started(this.thread, pid)
    return child
  }
  /** That of a copy of the process, whose thread `tid` asked for it. */
  forked(pid: number, tid: number): ExtDescriptors<F> {
    const child = this.copy(pid, this.pid)
    for (const fd of this.nonblock) child.nonblock.add(fd)
    child.signals = this.signals.forked(tid, pid)
    return child
  }

  /** Whether nothing of it but its files has to be in a checkpoint. */
  get plain(): boolean {
    return this.handles.size === 0 && this.nonblock.size === 0 && this.maps.size === 0 && this.cloexec.size === 0 && this.cwd.path === '/' && this.cwd.detached !== true && this.umask === FIRST_UMASK && this.signals.plain
  }
  private copy(pid: number, ppid: number): ExtDescriptors<F> {
    const next = new ExtDescriptors(new Map(this.files), this.net, pid, ppid, this.first)
    for (const [fd, id] of this.handles) {
      this.net.endpoints.get(id)!.refs++
      next.handles.set(fd, id)
    }
    for (const fd of this.cloexec) next.cloexec.add(fd)
    next.cwd = this.cwd
    next.umask = this.umask
    return next
  }
}

/** A package name: also the command `/pkg/<name>` runs (`c++` and `clang++` included). */
export const WASI_PACKAGE_NAME_RE = /^[A-Za-z0-9._+-]{1,64}$/u

/** The package `path` names as a command (`/pkg/<name>`), or null for any other path. */
export function packageCommand(path: string): string | null {
  const name = path.startsWith('/pkg/') ? path.slice(5) : ''
  return WASI_PACKAGE_NAME_RE.test(name) && name !== '.' && name !== '..' ? name : null
}

/** Launch options a spawn's file actions may set beside what its table has: replaced environment and the child's most fuel. */
export interface ExtSpawnOptions {
  readonly maxFuel?: number
  readonly env?: Readonly<Record<string, string>>
  /** The process group the child starts in: one that is there, 0 for one of its own, or -1 for a session of its own. */
  readonly group?: number
}

/** How the processes of a job share one host (`runJob`): each stops where it has to wait, and the schedule says who goes on. */
export interface ExtScheduler<F extends FileDescription> {
  readonly schedule: ProcessSchedule
  /** The program has no form that stops where it waits, on any device (`ProcessSchedule.roomFor`). */
  readonly stays?: boolean
  /**
   * Starts the child, whose PID is the schedule's next, with the table it is to have, and stops for it if it runs first. `path` counts from
   * the directory of that table. An errno when it cannot. `replaces`: the program takes the place of this process (`proc_exec`) and no child is made.
   */
  readonly start: (path: string, args: string[], child: ExtDescriptors<F>, options: ExtSpawnOptions, replaces: boolean) => number
  /** Ends the program that has started its replacement, in a host that does not stop it (`started`). */
  readonly leave?: () => never
  /** The process stops at this call. `again`: when it goes on it makes the call again; `after`: it goes on after it. */
  readonly stop: (how: 'again' | 'after' | 'yields') => number
  /** For a start that has to be asked again: the child, or the errno of one whose program does not run. */
  readonly started?: () => number | { readonly pid: number } | undefined
  /** The process may wait for what is outside the job, so its host says how a poll waits. */
  readonly outside?: true
  /** The signals between the processes of the job. Without them there is no `proc_kill`, nor any terminal. */
  readonly signals?: JobSignals
  /** This run cannot do that: a proof of it could not either. */
  readonly halts?: (what: string) => void
  /** The run's time, by which a time limit passes. Not of a host that waits `outside`. */
  readonly time?: RunTime
  /** Whether a signal is queued that the thread takes itself: no call of its then waits, but answers `AGAIN`. */
  readonly signalled?: () => boolean
  /** In a long-running job: until when a call waits that has so many nanoseconds, counted from when it first asked. Undefined once they are over, and with `null` it asks no more. */
  readonly until?: (nanoseconds: bigint | null) => OutsideWait | undefined
  /** Starts a thread that is entered with `arg`: its ID, or an errno below zero. Without it a program has the one it began with. */
  readonly startThread?: (arg: number) => number
  /** Throws what ends the thread that runs, and with the last one the process, with the status 0. */
  readonly endThread: () => never
  /** The root directory, which a program that starts has open at 3 where its parent has closed that. */
  readonly root: () => F
  /** The descriptors of each live process of the job. */
  readonly tables: () => Iterable<ExtDescriptors<F>>
}

interface Found { readonly path: string; readonly kind: FileKind | null; /** Where the view of the process has it elsewhere. */ readonly name?: string }
/** The path of shared memory that no file is for, which nothing opens. */
export const SHARED_MEMORY_PATH = '/tmp/(shared memory)'
interface ExtHost<F extends FileDescription> {
  readonly memory: () => Uint8Array
  /** A view of the same memory for words (by default one over `memory().buffer`). */
  readonly dataView?: () => DataView
  /** Pay for a call, for `bytes` it moves and for a list of `items` it walks: before it does. */
  readonly charge: (bytes?: number, items?: number) => void
  readonly write: (file: F, offset: number, bytes: Uint8Array) => number
  /** A new file of `size` zeros that no path has, for shared memory without a file, or an errno. */
  readonly anonymous?: (size: number) => F | number
  readonly flush?: (file: F) => void
  /** The terminal an open description refers to, if any. Without it every descriptor answers ENOTTY. */
  readonly terminal?: (file: F) => Terminal | undefined
  /** How the job's input, its output or its terminal stands that `file` is, as a poll would say. Nothing else that is a file can be waited for by an epoll. */
  readonly stream?: (file: F) => { readonly write: boolean; /** Bytes are there to read, or its end. */ readonly filled: boolean; /** Nothing comes any more. */ readonly ended: boolean; /** Input may come. */ readonly waits: boolean } | undefined
  /** Remove and return the oldest pending signal that the thread takes itself, or 0. */
  readonly nextSignal?: () => number
  /** Where a path leads that a call names, and what is there, or an errno. */
  readonly find: (dirFd: number, ptr: number, len: number, follow: boolean) => Found | number
  /** A new description that only holds what was found (`path_hold`). */
  readonly place: (found: Found) => F
  /** The same for a path that counts from `base`, through links. */
  readonly findFrom: (base: Directory, path: string) => Found | number
  /** The path by which the process knows a directory, or null where it has none any more. */
  readonly nameOf: (directory: Directory) => string | null
  /** Of a job whose exchanges reach somebody. Any other run's are `offline`. */
  readonly exchanges?: ExchangeHost
  /** The job this process is one of. */
  readonly scheduler: ExtScheduler<F>
  /** What a start may pass a child (`SPAWN_LIMITS` by default). */
  readonly spawnLimits?: ExtSpawnLimits
}

/** Signals 1-32 and 33-64 as one mask. */
const halves = (low: number, high: number): bigint => BigInt(low >>> 0) | BigInt(high >>> 0) << 32n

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

/** `bytes` into the vectors, as far as they go. */
function scatter(bytes: Uint8Array, vectors: readonly Uint8Array[]): void {
  let at = 0
  for (const vector of vectors) {
    const part = bytes.subarray(at, at + vector.length)
    vector.set(part)
    at += part.length
  }
}

export class WasiExt<F extends FileDescription> {
  readonly shared: SharedMaps<F>
  private readonly net: LocalNetwork
  private readonly endpoints: Map<number, Endpoint>

  constructor(readonly table: ExtDescriptors<F>, private readonly host: ExtHost<F>) {
    this.net = table.net
    this.endpoints = this.net.endpoints
    this.net.schedule = host.scheduler.schedule
    host.scheduler.schedule.bell = this.net
    const { memory, charge, write, anonymous, scheduler } = host
    this.shared = new SharedMaps(table.maps, { memory, charge, write, ...(anonymous === undefined ? {} : { anonymous }), *all() { for (const { maps } of scheduler.tables()) yield maps } })
  }

  snapshot(save: (file: F) => number): StoredWasiExt {
    const { sent, pid, cloexec, cwd, umask } = this.table, signals = this.table.signals.snapshot(), sentBy = [...sent].filter(([tid]) => tid !== pid).sort(([a], [b]) => a - b)
    return { handles: [...this.table.handles],
      mappings: [...this.table.maps.values()].sort((a, b) => a.addr - b.addr).map(m => ({ ...m, shared: save(m.shared) })),
      ...(this.table.nonblock.size > 0 ? { nonblock: [...this.table.nonblock].sort((a, b) => a - b) } : {}),
      ...(sent.has(pid) ? { sent: sent.get(pid)! } : {}), ...(sentBy.length > 0 ? { sentBy } : {}),
      ...(cloexec.size > 0 ? { cloexec: [...cloexec].sort((a, b) => a - b) } : {}), ...(cwd.detached === true ? { cwd: null } : cwd.path === '/' ? {} : { cwd: cwd.path }), ...(cwd.name === undefined ? {} : { cwdName: cwd.name }),
      ...(umask === FIRST_UMASK ? {} : { umask }), ...(Object.keys(signals).length > 0 ? { signals } : {}) }
  }

  /** The endpoints its handles are of are there already (`LocalNetwork.restore`). */
  restore(state: StoredWasiExt, load: (id: number) => F | undefined): void {
    if (state.handles.length > MAX_FDS || state.mappings.length > MAX_MAPS || state.handles.some(([, id]) => !this.endpoints.has(id))) throw new InvalidCheckpointError()
    for (const [fd, id] of state.handles) this.table.handles.set(fd, id)
    for (const fd of state.nonblock ?? []) if (this.table.handles.has(fd)) this.table.nonblock.add(fd)
    for (const fd of state.cloexec ?? []) if (this.table.handles.has(fd) || this.table.files.has(fd)) this.table.cloexec.add(fd)
    if (state.cwd !== undefined) this.table.cwd = state.cwd === null ? { path: '/', detached: true } : { path: state.cwd, ...(state.cwdName === undefined ? {} : { name: state.cwdName }) }
    if (state.umask !== undefined) this.table.umask = state.umask & 0o777
    if (state.signals !== undefined) this.table.signals = ProcessSignals.restore(state.signals)
    if (state.sent !== undefined) this.table.sent.set(this.table.pid, state.sent)
    for (const [tid, bytes] of state.sentBy ?? []) this.table.sent.set(tid, bytes)
    for (const { shared, ...m } of state.mappings) {
      // A narrowed fork cannot write through a mapping whose file grant was removed.
      const file = load(shared)
      if (file?.content !== undefined) this.table.maps.set(m.addr, { ...m, shared: file })
    }
  }

  /** What the process's descriptors keep, and once for all of a job its pipes and sockets. */
  walkHeld(visit: HeldVisitor, file: (file: F) => void): void {
    visit.bytes(ENTRY_BYTES * (1 + this.table.files.size + this.table.handles.size))
    for (const open of this.table.files.values()) file(open)
    if (!visit.first(this.net)) return
    this.net.walk(visit)
    for (const open of this.net.passingFiles<F>()) file(open)
  }

  /** The files that the process has mapped. */
  mappedFiles(): F[] { return [...this.table.maps.values()].map(m => m.shared) }

  /** Has the shared memory of the process that this one is a copy of. */
  adopt(from: WasiExt<F>): void {
    for (const [addr, m] of from.table.maps) this.table.maps.set(addr, m)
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
  private socketError(fd: number): number { return this.endpoint(fd) || this.table.files.has(fd) ? NOTSOCK : BADF }

  // One writev is one datagram. Validate every iovec before consuming any bytes, even if a
  // read overlaps its own iovec array.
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
    // A longer one than a pipe holds is refused, however long it is
    if (ep.kind === 'socket' && ep.type === DGRAM) return write ? this.sendDatagram(ep, fd, gather(vectors, 0, Math.min(total, PROCESS_PIPE_CAPACITY + 1)), out, undefined, 0) : this.receiveDatagram(ep, fd, vectors, out, 0, () => undefined)
    return this.stream(ep, fd, vectors, total, out, write, 0)
  }

  /** `transfer` for what has a pipe each way. `fds` go with it. What came with what was read goes to `came`; nobody gets it otherwise. */
  private stream(ep: Endpoint, fd: number, vectors: readonly Uint8Array[], total: number, out: number, write: boolean, flags: number, fds: readonly Passed<unknown>[] = [], came?: (fds: readonly Passed<unknown>[]) => void): number {
    const pipe = write ? ep.writes : ep.reads
    if (ep.pty !== undefined) return this.throughTerminal(ep, fd, vectors, total, out, write)
    if (ep.exchange !== undefined) return fds.length > 0 ? INVAL : this.exchange(ep, ep.exchange, fd, vectors, total, out, write, flags)
    if (ep.watch !== undefined) return this.watchTransfer(ep.reads!, ep.watch, fd, vectors, total, out)
    if (ep.counter !== undefined) return this.count(ep.reads!, ep.counter, fd, vectors, total, out, write)
    if (ep.signals !== undefined) return write ? INVAL : this.readSignals(ep.reads!, ep.signals, fd, vectors, total, out)
    if (ep.epoll === true) return INVAL
    if (ep.alone !== undefined) {
      // One that was opened without waiting for the other side waits here to write, and has nothing to read
      if (write) { const rc = this.met(ep, !this.table.nonblock.has(fd)); if (rc !== 0) return rc }
      else if (this.table.nonblock.has(fd)) { this.put(out, 0); return 0 }
    }
    if (ep.kind === 'socket' && (ep.peerAddress === undefined || ep.backlog !== undefined)) return NOTCONN
    if (ep.broken === true && this.hears(ep, write)) { this.host.scheduler.schedule.interrupted(this.table.pid); return CONNRESET }
    if (write && ep.domain === INET && ep.lost !== true && pipe !== undefined && !this.host.scheduler.schedule.state(pipe).readers) {
      ep.lost = true
      this.put(out, total)
      return 0
    }
    if (pipe !== undefined) {
      const keep = (flags & RECV_PEEK) !== 0, peer = this.endpoints.get(ep.peer ?? -1)
      const rc = this.pipeTransfer(pipe, vectors, write ? total : this.net.upTo(ep, total), out, write, (flags & DONT_WAIT) === 0 && !this.table.nonblock.has(fd), keep,
        size => { if (peer !== undefined) this.pass(peer, fds, size) })
      if (rc === 0 && !write && ep.passed !== undefined) this.arrive(ep, this.view().getUint32(out >>> 0, true), keep, came)
      return rc
    }
    // `sock_shutdown` has closed it
    if (write) return PIPE
    this.put(out, 0)
    return 0
  }

  /** Whether a read or a write is what tells that the connection is broken. A Unix socket's writes don't, and what came before is read first. */
  private hears(ep: Endpoint, write: boolean): boolean {
    const { schedule } = this.host.scheduler
    // A write that had put something in answers with that
    if (write ? ep.domain !== INET || (this.table.sent.get(schedule.thread ?? this.table.pid) ?? 0) > 0 : ep.reads !== undefined && schedule.state(ep.reads).length > 0) return false
    delete ep.broken
    return true
  }

  /** `transfer` for an exchange with the outside. A write never waits. */
  private exchange(ep: Endpoint, id: number, fd: number, vectors: readonly Uint8Array[], total: number, out: number, write: boolean, flags: number): number {
    const { schedule } = this.host.scheduler, { exchanges } = this.net
    if (!write) {
      // An answer that broke off is no whole one, however often it is read on
      if (exchanges.isBroken(id) && schedule.state(ep.reads!).length === 0) { schedule.interrupted(this.table.pid); return CONNRESET }
      return this.pipeTransfer(ep.reads!, vectors, total, out, false, (flags & DONT_WAIT) === 0 && !this.table.nonblock.has(fd), (flags & RECV_PEEK) !== 0)
    }
    // They are hashed too once the request is whole
    this.host.charge(2 * total + vectors.length * 8)
    const size = exchanges.write(id, gather(vectors, 0, total), schedule, this.host.exchanges)
    if (size === 0 && total > 0) return PIPE
    this.put(out, size)
    return 0
  }

  /** A read of what happened to the files that it watches: whole events, as many as fit. */
  private watchTransfer(pipe: number, id: number, fd: number, vectors: readonly Uint8Array[], total: number, out: number): number {
    const { watches } = this.net, wait = !this.table.nonblock.has(fd)
    if (this.host.scheduler.schedule.state(pipe).length === 0) return this.pipeTransfer(pipe, vectors, total, out, false, wait)
    const events = watches.whole(id, total)
    if (events.length === 0) return INVAL
    const rc = this.pipeTransfer(pipe, vectors, events.length, out, false, wait)
    if (rc === 0) watches.took(id, events)
    return rc
  }

  /** `transfer` for an eventfd, whose pipe holds the count. */
  private count(pipe: number, takes: 'one' | 'all', fd: number, vectors: readonly Uint8Array[], total: number, out: number, write: boolean): number {
    const { schedule } = this.host.scheduler, held = this.held(pipe)
    const done = write ? this.net.parts.countWrite(held, gather(vectors, 0, Math.min(total, 8))) : this.net.parts.countRead(held, takes === 'one', total)
    if (done === AGAIN) return this.waitsAt(pipe, write ? 'write' : 'read', fd)
    if (typeof done === 'number') return done
    if ('read' in done) scatter(done.read, vectors)
    this.host.charge(8)
    this.net.looked = 0
    schedule.replace(pipe, 'read' in done ? done.held : done, write ? 'came' : 'room')
    this.pays()
    this.put(out, 8)
    return 0
  }

  /** The count of an eventfd as its pipe has it. */
  private held(pipe: number): Uint8Array { return this.host.scheduler.schedule.read(this.table.pid, pipe, 8, false, true) ?? new Uint8Array(0) }

  /** A read of a signalfd: of the signals that wait for the process that reads, it takes those of the set, as many as fit. */
  private readSignals(pipe: number, { low, high }: SignalSet, fd: number, vectors: readonly Uint8Array[], total: number, out: number): number {
    const { signals } = this.table, read = this.net.parts.signalsRead(signals.pending.map(signal => ({ signal })), low, high, total)
    if (read === AGAIN) return this.waitsAt(pipe, 'read', fd)
    if (typeof read === 'number') return read
    signals.pending = signals.pending.filter((_, n) => !read.taken.includes(n))
    this.host.charge(read.records.byteLength)
    scatter(read.records, vectors)
    this.put(out, read.records.byteLength)
    return 0
  }

  /** The call has nothing to do yet: it waits until something changes at this end of the pipe, unless `fd` never waits or a signal is there. */
  private waitsAt(pipe: number, end: PipeEnd['end'], fd: number): number {
    const { schedule, stop, until } = this.host.scheduler, { pid } = this.table
    if (this.table.nonblock.has(fd) || schedule.interrupted(pid) || this.signalled()) return AGAIN
    // A signal may come from outside the job
    schedule.waitFor(pid, [{ pipe, end }], until === undefined ? undefined : { event: true })
    return stop('again')
  }

  /** Pays for the entries of epolls that the events of this call went over. */
  private pays(): void {
    const { looked } = this.net
    this.net.looked = 0
    if (looked > 0) this.host.charge(0, 2 * looked)
  }

  /** What the ID is of, as it stands for an epoll that this process asks. */
  private side(id: number): Side {
    const { schedule } = this.host.scheduler, ep = this.endpoints.get(id)
    if (ep === undefined) {
      const at = this.host.stream!(this.net.watchedFile(id) as F)!, rang = { ...NO_EVENTS, came: this.net.input }
      return at.write ? { kind: SIDE.writer, room: true, rang } : { kind: SIDE.stream, filled: at.filled, room: true, ended: at.ended, closed: at.ended, rang }
    }
    const mask = this.readiness(ep), filled = (mask & POLLIN) !== 0, room = (mask & POLLOUT) !== 0
    if (ep.signals !== undefined) return { kind: SIDE.signals, filled, rang: { ...NO_EVENTS, shut: Math.max(this.table.signals.came, ep.changed ?? 0) } }
    const to = ep.kind === 'socket' && ep.type === DGRAM ? this.connected(ep)?.reads : ep.writes
    const read = ep.reads === undefined ? undefined : schedule.events(ep.reads), written = to === undefined ? undefined : schedule.events(to)
    const rang = { came: read?.came ?? 0, room: (ep.kind === 'write' ? written?.again : (written ?? read)?.room) ?? 0, shut: Math.max(read?.shut ?? 0, written?.shut ?? 0, ep.changed ?? 0) }
    if (ep.counter !== undefined) return { kind: SIDE.counter, filled, room, rang }
    const { ended, closed } = this.ends(ep, mask)
    if (ep.kind === 'read') return { kind: SIDE.reader, filled, closed, rang }
    if (ep.kind === 'write') return { kind: SIDE.writer, room, closed, rang }
    return { kind: SIDE.stream, filled, room, ended, closed, broken: ep.broken === true, rang }
  }

  /** Whether nothing more comes, and whether that is a hang-up: that nothing more goes out, either. What has no halves is only the second. */
  private ends(ep: Endpoint, mask: number): { ended: boolean; closed: boolean } {
    // Of a pipe and of a terminal there is no half: one that has ended hangs up, and no more
    if (ep.kind === 'read' || ep.kind === 'write' || ep.pty !== undefined) return { ended: false, closed: (mask & (POLLHUP | POLLERR)) !== 0 }
    if (unconnected(ep)) return { ended: false, closed: ep.type === STREAM && ep.backlog === undefined }
    // Over TCP nobody knows that the other side is gone before something was sent to it
    const ended = (mask & POLLHUP) !== 0 || (ep.reads === undefined && ep.kind === 'socket' && ep.type === STREAM)
    return { ended, closed: ended && (ep.writes === undefined ? ep.exchange === undefined : ep.domain === INET ? ep.lost === true : !this.host.scheduler.schedule.state(ep.writes).readers) }
  }

  /** What a wait at the epoll is for outside the job: whatever it watches may come from there. */
  private outsideOf(epoll: number): OutsideWait {
    const { schedule } = this.host.scheduler, wait: { -readonly [K in keyof OutsideWait]: OutsideWait[K] } = {}
    for (const id of this.net.parts.epollAsks(epoll)) {
      const ep = this.endpoints.get(id)
      if (ep === undefined) { if (this.host.stream!(this.net.watchedFile(id) as F)!.waits) wait.stdin = true; continue }
      const fed = ep.reads === undefined ? false : schedule.fedAt(ep.reads)
      if (fed === true) wait.fed = true
      if (fed === 'news') wait.news = true
      if (ep.signals !== undefined) wait.event = true
    }
    return wait
  }

  /** `transfer` for a side of a pseudo-terminal. */
  private throughTerminal(ep: Endpoint, fd: number, vectors: readonly Uint8Array[], total: number, out: number, write: boolean): number {
    const { schedule, stop } = this.host.scheduler, { pid } = this.table, { terminal, output } = this.net.ptys.get(ep.pty!)!, wait = !this.table.nonblock.has(fd)
    if (ep.master === true) {
      if (write) return this.settle(this.answered(this.pipeTransfer(ep.writes!, vectors, total, out, true, wait, false, undefined, { grows: 1, put: bytes => { this.typed(terminal, output, bytes) } })))
      const { length, writers } = schedule.state(ep.reads!)
      if (length > 0 || writers) return this.pipeTransfer(ep.reads!, vectors, total, out, false, wait)
      // Nobody has the slave open any more
      schedule.interrupted(pid)
      return IO
    }
    const refused = write && !terminal.has(TOSTOP) ? 0 : this.inForeground(terminal, write ? SIGTTOU : SIGTTIN)
    if (refused !== 0) return this.stopped(refused)
    if (write) return this.answered(this.pipeTransfer(ep.writes!, vectors, total, out, true, wait, false, undefined, { grows: terminal.grows, put: bytes => { schedule.put(output, postOutput(terminal.termios, bytes)) } }))
    if (wait && schedule.interrupted(pid)) return AGAIN
    const { count, eof } = terminal.readable()
    if (count === 0 && !eof && total > 0 && !terminal.gone && terminal.waits) {
      if (!wait || this.signalled()) return AGAIN
      schedule.waitFor(pid, [{ pipe: ep.reads!, end: 'read' }])
      return stop('again')
    }
    if (eof && total > 0) terminal.took(null)
    const rc = this.pipeTransfer(ep.reads!, vectors, Math.min(total, count), out, false, false)
    if (rc === 0) terminal.took(Math.min(total, count))
    return rc
  }
  /** A terminal whose other side is closed fails, and sends no SIGPIPE. */
  private answered(rc: number): number { return rc === PIPE ? IO : rc }
  /** What the master writes is typed at the terminal. An echo for which there is no room is lost. */
  private typed(terminal: Terminal, output: number, bytes: Uint8Array): void {
    const { schedule, signals } = this.host.scheduler, { echo, signals: raised } = terminal.arrive(bytes)
    if (schedule.state(output).room >= echo.length) schedule.put(output, echo)
    for (const signal of raised) signals!.group(terminal.group, signal)
  }

  /**
   * 0 where the process may do what only the foreground of its terminal does. In the background its process group gets `signal`, which stops it:
   * then `INTR`, and once it is continued it makes the call again. `IO` where it ignores or blocks that signal, or nobody could continue it.
   */
  inForeground(terminal: Terminal, signal: number): number {
    const { schedule, signals } = this.host.scheduler, { pid } = this.table, { session, group } = schedule.placeOf(pid)!
    if (terminal.session !== session || terminal.group === group) return 0
    if (signals!.deaf(pid, signal)) return signal === SIGTTIN ? IO : 0
    if (schedule.orphaned(group)) return IO
    signals!.group(group, signal)
    return INTR
  }
  /** The answer of a read or write that `inForeground` refused. One that is stopped there makes the call again, and one that takes the signal itself does that first. */
  stopped(refused: number): number { return refused !== INTR ? refused : this.signalled() ? AGAIN : this.halt() }
  /**
   * Whether an earlier call of this turn has stopped the process, which has found no place to leave its turn since. The calls at which it can
   * are such places too, so that none of them does anything before it goes on.
   */
  get halted(): boolean { return this.host.scheduler.schedule.stoppedBy(this.table.pid) !== 0 }
  halt(): number {
    const { schedule, stop } = this.host.scheduler
    schedule.pass(this.table.pid)
    return stop('again')
  }
  /** `answer`, that of a call that may have sent signals, if the process that made it still lives. */
  settle(answer: number): number { return this.host.scheduler.signals?.settle(this.table.pid, answer) ?? answer }
  private isMaster(fd: number): boolean { return this.endpoint(fd)?.master === true }

  /**
   * Opens `/dev/http` as `fd`, which begins an exchange, or `/dev/ptmx`, which makes a pseudo-terminal, or a terminal by its name; undefined where
   * none has that name. It does not become the terminal of the process's session by that (`tty_control`).
   */
  openDevice(path: string, fd: number, reads: boolean, writes: boolean, nonblock: boolean): number | undefined {
    const { schedule, signals, halts } = this.host.scheduler, { pid } = this.table, { ptys } = this.net
    if (signals === undefined) return undefined
    if (path === HTTP_DEVICE) {
      halts?.(path)
      if (!reads || !writes) return ACCES
      return this.openExchange(fd, nonblock)
    }
    const node = this.net.deviceAt(path, this.session()), own = path === '/dev/tty' ? this.net.terminalOf(this.session()) : undefined
    if (node?.kind !== 'device') return undefined
    const n = path === PTMX ? null : own === undefined ? node.ino - PTS_INO : [...ptys].find(([, { terminal }]) => terminal === own)?.[0]
    // The one that the job is at is its host's
    if (n === undefined) return undefined
    halts?.(path)
    if (this.endpoints.size >= MAX_JOB_ENDPOINTS) return MFILE
    const [pty, { input, output, unopened }] = n === null ? this.net.pty(schedule, pid) : [n, ptys.get(n)!] as const
    const ep = this.net.create(reads === writes ? 'both' : reads ? 'read' : 'write', n === null ? { pty, master: true, reads: output, writes: input } : { pty, reads: input, writes: output })
    this.table.handles.set(fd, ep.id)
    if (nonblock) this.table.nonblock.add(fd)
    if (n === null) {
      // The master goes on writing while nobody has the slave open, and waits for who opens it first
      for (const end of [{ pipe: input, end: 'read' }, { pipe: output, end: 'write' }] as const) { schedule.keep(end); schedule.close(pid, end) }
      return 0
    }
    for (const end of endsOf(ep)) schedule.open(pid, end)
    if (unopened === true) {
      delete ptys.get(n)!.unopened
      schedule.leave({ pipe: output, end: 'write' })
    }
    return 0
  }

  private openExchange(fd: number, nonblock: boolean): number {
    const { schedule } = this.host.scheduler, { pid } = this.table, { exchanges } = this.net
    if (this.endpoints.size >= MAX_JOB_ENDPOINTS || exchanges.size >= MAX_EXCHANGES) return MFILE
    const pipe = schedule.pipe(pid), end = { pipe, end: 'write' } as const
    this.table.handles.set(fd, this.net.create('socket', { domain: UNIX, reads: pipe, address: '', peerAddress: '', exchange: exchanges.open(pipe) }).id)
    if (nonblock) this.table.nonblock.add(fd)
    // Its answer is written from outside
    schedule.keep(end)
    schedule.close(pid, end)
    return 0
  }

  /** 0 once somebody has had the FIFO's other side open; until then the call waits. */
  private met(ep: Endpoint, wait: boolean): number {
    const { schedule, stop } = this.host.scheduler, { pid } = this.table
    if (ep.alone === undefined) return 0
    if (!wait || schedule.interrupted(pid) || this.signalled()) return AGAIN
    schedule.waitFor(pid, [{ pipe: ep.alone, end: 'read' }])
    return stop('again')
  }

  /**
   * Opens the FIFO at `path` as `fd`, or answers an errno. It does not wait: a C library calls `fifo_opened` then, and for any
   * other program the first read or write waits. All that are open at one time have one pipe.
   */
  openFifo(path: string, fd: number, reads: boolean, writes: boolean, nonblock: boolean, readOnly = false): number {
    const { schedule } = this.host.scheduler, { pid } = this.table, there = this.net.fifo(path)
    const kind = !writes ? 'read' : reads ? 'both' : 'write'
    const others = there.filter(ep => ep.kind === 'both' || ep.kind !== kind)
    if (kind === 'write' && nonblock && others.length === 0) return NXIO
    if (this.endpoints.size >= MAX_JOB_ENDPOINTS) return MFILE
    const known = there[0]?.reads ?? there[0]?.writes, pipe = known ?? schedule.pipe(pid)
    const ep = this.net.create(kind, { fifo: path, ...(readOnly && { readOnly }), ...(kind === 'write' ? {} : { reads: pipe }), ...(kind === 'read' ? {} : { writes: pipe }) })
    this.table.handles.set(fd, ep.id)
    if (nonblock) this.table.nonblock.add(fd)
    if (known !== undefined) for (const end of endsOf(ep)) schedule.open(pid, end)
    if (kind !== 'both' && others.length === 0) {
      ep.alone = schedule.pipe(pid)
      for (const end of aloneEnds(ep)) schedule.keep(end)
      for (const end of ['read', 'write'] as const) schedule.close(pid, { pipe: ep.alone, end })
    }
    // A new pipe has both its ends with who made it
    if (known === undefined && kind !== 'both') schedule.close(pid, { pipe, end: kind === 'read' ? 'write' : 'read' })
    for (const other of others) {
      const ends = aloneEnds(other)
      delete other.alone
      for (const end of ends) schedule.leave(end)
    }
    return 0
  }

  /** `fds` go to `to` with the `length` bytes that are put into its pipe next. */
  private pass(to: Endpoint, fds: readonly Passed<unknown>[], length: number): void {
    if (fds.length === 0) return
    const { schedule } = this.host.scheduler
    this.net.pass(to, fds, schedule.state(to.reads!).length, length)
    for (const fd of fds) if ('handle' in fd) for (const end of endsOf(this.endpoints.get(fd.handle))) schedule.keep(end)
  }

  /** `size` bytes were read from `ep`, or looked at (`keep`): the process has what came with them once `came` has given it that. */
  private arrive(ep: Endpoint, size: number, keep: boolean, came?: (fds: readonly Passed<unknown>[]) => void): void {
    const fds = this.net.arrive(ep, size, keep)
    came?.(fds)
    if (!keep) for (const fd of fds) if ('handle' in fd) for (const end of this.net.release(fd.handle, true)) this.host.scheduler.schedule.leave(end)
  }

  /**
   * Puts a datagram in: 4 bytes with its length and 4 with that of the sender's address, and then both. It goes in whole or waits.
   */
  private sendDatagram(ep: Endpoint, fd: number, bytes: Uint8Array, out: number, to: string | undefined, flags: number, fds: readonly Passed<unknown>[] = []): number {
    const { schedule, stop, stays = false } = this.host.scheduler, { pid } = this.table
    const target = to === undefined ? this.connected(ep) : this.net.at(ep.domain, DGRAM, to)
    if (target === undefined) return to !== undefined || ep.peerAddress !== undefined ? CONNREFUSED : DESTADDRREQ
    if (ep.address === undefined && ep.domain === INET && !this.net.bind(ep, '0.0.0.0:0')) return ADDRINUSE
    const name = ep.address ?? '', from = utf8(ep.domain === INET ? reached(name) : name)
    // One that is connected takes them from there only
    if (target.peerAddress !== undefined && this.connected(target) !== ep) return ep.domain === INET ? CONNREFUSED : PERM
    const frame = new Uint8Array(8 + from.byteLength + bytes.byteLength), view = new DataView(frame.buffer)
    if (frame.byteLength > PROCESS_PIPE_CAPACITY) return MSGSIZE
    const waits = (flags & DONT_WAIT) === 0 && !this.table.nonblock.has(fd) && !schedule.interrupted(pid) && !this.signalled()
    if (schedule.roomFor(pid, target.reads!, waits && stays) < frame.byteLength) {
      if (!waits) return AGAIN
      schedule.waitForRoom(pid, target.reads!, frame.byteLength)
      return stop('again')
    }
    this.host.charge(frame.byteLength)
    view.setUint32(0, bytes.byteLength, true)
    view.setUint32(4, from.byteLength, true)
    frame.set(from, 8)
    frame.set(bytes, 8 + from.byteLength)
    this.pass(target, fds, frame.byteLength)
    schedule.put(target.reads!, frame)
    this.put(out, bytes.byteLength)
    return 0
  }

  /** What a datagram socket is connected with. On `INET` that is an address, which somebody may have later. */
  private connected(ep: Endpoint): Endpoint | undefined {
    return ep.domain === INET && ep.peerAddress !== undefined ? this.net.at(INET, DGRAM, ep.peerAddress) : this.endpoints.get(ep.peer ?? -1)
  }

  /** Takes one out, of which what does not fit is lost. `named` gets the sender's address and the whole length. */
  private receiveDatagram(ep: Endpoint, fd: number, vectors: readonly Uint8Array[], out: number, flags: number, came: (fds: readonly Passed<unknown>[], address: Uint8Array, length: number) => void): number {
    const { schedule, stop } = this.host.scheduler, { pid } = this.table, wait = (flags & DONT_WAIT) === 0 && !this.table.nonblock.has(fd)
    if (ep.reads === undefined) { this.put(out, 0); came([], new Uint8Array(0), 0); return 0 }
    if (wait && schedule.interrupted(pid)) return AGAIN
    const waits = wait && !this.signalled(), head = schedule.read(pid, ep.reads, 8, waits, true)
    if (head === null) return waits ? stop('again') : AGAIN
    const view = new DataView(head.buffer, head.byteOffset), length = view.getUint32(0, true), address = view.getUint32(4, true)
    const keep = (flags & RECV_PEEK) !== 0, frame = schedule.read(pid, ep.reads, 8 + address + length, false, keep)!
    this.host.charge(frame.byteLength)
    let size = 0
    for (const vector of vectors) {
      const part = frame.subarray(8 + address + size, 8 + address + Math.min(length, size + vector.length))
      vector.set(part)
      size += part.length
    }
    this.put(out, size)
    this.arrive(ep, frame.byteLength, keep, fds => { came(fds, frame.subarray(8, 8 + address), length) })
    return 0
  }

  private events(fd: number): number {
    if (fd < 0) return 0
    const ep = this.endpoint(fd)
    return ep ? this.readiness(ep) : this.table.files.has(fd) ? POLLIN | POLLOUT : POLLNVAL
  }
  private readiness(ep: Endpoint): number {
    if (ep.counter !== undefined) return this.net.parts.countReady(this.held(ep.reads!))
    if (ep.signals !== undefined) return (this.table.signals.waiting & halves(ep.signals.low, ep.signals.high)) === 0n ? 0 : POLLIN
    if (ep.epoll === true) {
      this.host.charge(0, 2 * this.net.parts.epollLooked(ep.id))
      return this.net.parts.epollReady(ep.id, id => this.side(id)) === 0 ? 0 : POLLIN
    }
    const state = (pipe: number) => this.host.scheduler.schedule.state(pipe)
    let mask = 0
    if (ep.pty !== undefined && ep.master !== true) {
      const { count, eof } = this.net.ptys.get(ep.pty)!.terminal.readable()
      mask |= (count > 0 || eof ? POLLIN : 0) | (state(ep.reads!).writers ? 0 : POLLHUP)
    } else if (ep.reads !== undefined) mask |= (state(ep.reads).length > 0 ? POLLIN : 0) | (state(ep.reads).writers ? 0 : POLLHUP)
    if (ep.kind === 'socket' && ep.type === DGRAM) {
      const peer = this.connected(ep)
      return mask | (peer === undefined || state(peer.reads!).room >= PROCESS_PIPE_ATOMIC ? POLLOUT : 0)
    }
    if (ep.writes !== undefined) {
      const { room, readers } = state(ep.writes)
      mask |= !readers ? ep.kind === 'socket' ? POLLOUT : POLLERR : room >= PROCESS_PIPE_ATOMIC ? POLLOUT : 0
    }
    // Before it is connected, and once `sock_shutdown` has closed a side: whoever asks gets an answer at once
    if (ep.kind === 'socket' && ep.backlog === undefined) mask |= ep.peerAddress === undefined ? POLLOUT | POLLHUP : (ep.reads === undefined ? POLLIN : 0) | (ep.writes === undefined ? POLLOUT : 0)
    return ep.broken === true ? mask | POLLIN | POLLOUT | POLLERR : mask
  }

  /** The address that a call names, or an errno. */
  private address(ep: Endpoint, ptr: number, len: number): string | number {
    if (len <= 0 || len > MAX_ADDRESS) return INVAL
    if (!this.valid(ptr, len)) return FAULT
    const address = this.text(ptr, len)
    if (address === undefined) return INVAL
    // Only this job can be reached. What a Unix socket is called is up to the program
    if (ep.domain === UNIX) return address
    const port = /^(?:127\.0\.0\.1|0\.0\.0\.0):(0|[1-9][0-9]{0,4})$/u.exec(address)?.[1]
    return port !== undefined && Number(port) <= LAST_PORT ? address : ACCES
  }
  private socket(fd: number): Endpoint | number {
    this.host.charge()
    const ep = this.endpoint(fd)
    return ep?.kind === 'socket' ? ep : this.socketError(fd)
  }
  private name(address: Uint8Array, ptr: number, cap: number, out: number): void {
    this.host.memory().set(address.subarray(0, cap), ptr >>> 0)
    this.put(out, address.byteLength)
  }
  /** The process has `ends` once, for the descriptor that the call was made with. They are those of every descriptor for `ep`, also of one on its way. */
  private shares(ep: Endpoint, ends: readonly PipeEnd[]): void {
    const { schedule, tables } = this.host.scheduler
    for (const table of tables()) {
      let more = [...table.handles.values()].filter(id => id === ep.id).length - (table === this.table ? 1 : 0)
      for (; more > 0; more--) for (const end of ends) schedule.open(table.pid, end)
    }
    for (const fd of this.net.passing()) if ('handle' in fd && fd.handle === ep.id) for (const end of ends) schedule.keep(end)
  }
  /** Two descriptors and two endpoints more, if there is room. */
  private twoFree(): readonly [number, number] | null {
    const a = this.table.free(), b = this.table.free(a + 1)
    return a < 0 || b < 0 || this.endpoints.size + 2 > MAX_JOB_ENDPOINTS ? null : [a, b]
  }

  /** `posix_spawn`, and `proc_exec`, which has nowhere to write a PID (`out` null). */
  private spawn(pathPtr: number, pathLen: number, argv: number, len: number, actions: number, count: number, out: number | null): number {
    const replaces = out === null
    const { scheduler } = this.host, { schedule } = scheduler, started = scheduler.started?.()
    if (typeof started === 'number') return started
    if (started !== undefined) { this.put(out!, started.pid); return 0 }
    this.host.charge()
    const limits = this.host.spawnLimits ?? SPAWN_LIMITS
    if (pathLen < 1 || pathLen > MAX_CWD_BYTES || len < 0 || len > limits.argBytes || count < 0 || count > MAX_SPAWN_ACTIONS) return INVAL
    if (!this.valid(pathPtr, pathLen) || !this.valid(argv, len) || !this.valid(actions, count * 12) || (!replaces && !this.valid(out, 4))) return FAULT
    if (!replaces && (schedule.childrenOf(this.table.pid) >= limits.children || schedule.nextPid >= PID_MAX)) return AGAIN
    this.host.charge(pathLen + len + count * 12)
    const path = this.text(pathPtr, pathLen)
    if (path === undefined) return INVAL
    if (path.includes('\0')) return NOENT
    const argText = this.text(argv, len)
    if (argText === undefined) return INVAL
    const args = len ? argText.split('\0') : [path]
    if (args.at(-1) === '') args.pop()
    if (args.length > limits.args) return INVAL
    const pid = replaces ? this.table.pid : schedule.nextPid
    const child = replaces ? this.table.replacement() : this.table.started(pid), view = this.view()
    const options: { env?: Record<string, string>; maxFuel?: number; group?: number } = {}
    let runs = false
    try {
      // LE triples in caller order: (1, oldfd, newfd) dup2, (2, fd, 0) close,
      // (3, ptr, len) replace the environment with NUL-terminated KEY=VALUE entries,
      // (4, ptr, len) start in another directory, which counts from the one that the child would have,
      // (5, lo, hi) let the child use that much fuel at most: a positive safe integer in two u32 words,
      // (6, group, 0) start in that process group, one of its own (0) or a session of its own (-1),
      // (7, lo, hi) block these signals and no others, (8, lo, hi) ignore none of these.
      for (let i = 0; i < count; i++) {
        const at = (actions >>> 0) + i * 12, op = view.getInt32(at, true)
        const from = view.getInt32(at + 4, true), to = view.getInt32(at + 8, true)
        let rc: number
        if (op === 1) {
          rc = child.dup2(from, to)
          child.cloexec.delete(to)
        }
        else if (op === 2 && !to) rc = child.close(from)
        else if (op === 3) rc = this.environment(from, to, options)
        else if (op === 4) rc = this.startsAt(from, to, child)
        else if (op === 5) {
          const maxFuel = (to >>> 0) * 2 ** 32 + (from >>> 0)
          rc = Number.isSafeInteger(maxFuel) && maxFuel > 0 ? 0 : INVAL
          options.maxFuel = maxFuel
        } else if (op === 6 && !to && from >= -1 && !replaces) {
          rc = schedule.mayStartIn(this.table.pid, from) ? 0 : PERM
          options.group = from
        } else if ((op === 7 || op === 8) && scheduler.signals !== undefined) {
          rc = 0
          if (op === 7) child.signals.block(pid, halves(from, to))
          else child.signals.ignored &= ~halves(from, to)
        }
        else rc = INVAL
        if (rc) return rc
      }
      for (const fd of [...child.cloexec]) child.close(fd)
      // A libc looks for its files there, and asks what it may do with them
      if (!child.files.has(3) && !child.handles.has(3)) child.files.set(3, scheduler.root())
      const errno = scheduler.start(path, args, child, options, replaces)
      if (errno !== 0) return errno
      runs = true
      if (scheduler.started !== undefined) return scheduler.stop('again')
      if (replaces) scheduler.leave!()
      this.put(out!, pid)
      return 0
    } finally {
      if (!runs) child.closeHandles()
    }
  }

  /** The text of a start's action, whose bytes are paid, or an errno. */
  private actionText(ptr: number, len: number, least: number, most: number): string | number {
    if (len < least || len > most) return INVAL
    if (!this.valid(ptr, len)) return FAULT
    this.host.charge(len)
    return this.text(ptr, len) ?? INVAL
  }

  private environment(ptr: number, len: number, options: { env?: Record<string, string> }): number {
    const text = this.actionText(ptr, len, 0, (this.host.spawnLimits ?? SPAWN_LIMITS).envBytes)
    if (typeof text === 'number') return text
    if (len && !text.endsWith('\0')) return INVAL
    const env = new Map<string, string>()
    for (const entry of len ? text.slice(0, -1).split('\0') : []) {
      const eq = entry.indexOf('=')
      if (eq < 1) return INVAL
      env.set(entry.slice(0, eq), entry.slice(eq + 1))
    }
    options.env = Object.fromEntries(env)
    return 0
  }

  private startsAt(ptr: number, len: number, child: ExtDescriptors<F>): number {
    const text = this.actionText(ptr, len, 1, MAX_CWD_BYTES)
    if (typeof text === 'number') return text
    if (text.includes('\0')) return INVAL
    return this.enters(child, this.host.findFrom(child.cwd, text))
  }

  /** `table`'s process goes on in the directory `found`. */
  private enters(table: ExtDescriptors<F>, found: Found | number): number {
    if (typeof found === 'number') return found
    if (found.kind !== 'dir') return found.kind === null ? NOENT : NOTDIR
    table.cwd = { path: found.path, ...(found.name === undefined ? {} : { name: found.name }) }
    return 0
  }

  /** `fd` is new: whether a program that takes this one's place gets it. */
  made(fd: number, flags: number): void { if ((flags & CLOEXEC) !== 0) this.table.cloexec.add(fd) }

  /**
   * Preview 1 `fdstat` for a pipe or socket descriptor: pipes have no Preview 1 type, and both
   * kinds never block (an empty read or a full write answers EAGAIN). A terminal is a character
   * device that cannot seek or tell, which is how a libc knows it. Returns BADF otherwise.
   */
  fdstat(fd: number, ptr: number): number {
    const ep = this.endpoint(fd)
    if (!ep) return BADF
    if (!this.valid(ptr, 24)) return FAULT
    const view = this.view(), p = ptr >>> 0
    this.host.memory().fill(0, p, p + 24)
    view.setUint8(p, ep.pty !== undefined ? FILETYPE_CHARACTER_DEVICE : ep.kind !== 'socket' ? FILETYPE_UNKNOWN : ep.type === DGRAM ? FILETYPE_SOCKET_DGRAM : FILETYPE_SOCKET_STREAM)
    view.setUint16(p + 2, this.table.nonblock.has(fd) ? FDFLAGS_NONBLOCK : 0, true)
    const rights = RIGHTS_POLL | (ep.kind !== 'write' ? RIGHTS_FD_READ : 0n) | (ep.kind !== 'read' ? RIGHTS_FD_WRITE : 0n)
    view.setBigUint64(p + 8, rights, true)
    return 0
  }

  /** The path of the FIFO that `fd` is of, while it is there. */
  fifoPath(fd: number): string | undefined { return this.endpoint(fd)?.fifo || undefined }
  /** Whether `fd` is of a FIFO that was opened where a mount is read-only. */
  fifoReadOnly(fd: number): boolean { return this.endpoint(fd)?.readOnly === true }

  /** Preview 1 `fd_fdstat_set_flags` for a pipe or socket: only whether it blocks can change. */
  setFlags(fd: number, flags: number): number {
    if (flags & FDFLAGS_NONBLOCK) this.table.nonblock.add(fd)
    else this.table.nonblock.delete(fd)
    return 0
  }

  /** The bytes that wait in a pipe of `ep`, of the input of a terminal those that a read may have. */
  private waiting(ep: Endpoint, pipe: number | undefined): number {
    return ep.pty !== undefined && ep.master !== true && pipe === ep.reads ? this.net.ptys.get(ep.pty)!.terminal.readable().count : this.host.scheduler.schedule.state(pipe ?? 0).length
  }

  /** Preview 1 `filestat` for a pipe or socket: its type and the bytes queued for reading. */
  filestat(fd: number, ptr: number, extended = false): number {
    const ep = this.endpoint(fd)
    if (!ep) return BADF
    if (!this.valid(ptr, 64)) return FAULT
    const view = this.view(), p = ptr >>> 0
    this.host.memory().fill(0, p, p + 64)
    view.setBigUint64(p + 8, BigInt(ep.pty === undefined ? ep.id : ep.master === true ? PTMX_INO : PTS_INO + ep.pty), true)
    view.setUint8(p + 16, ep.pty !== undefined ? FILETYPE_CHARACTER_DEVICE : ep.kind !== 'socket' ? FILETYPE_UNKNOWN : ep.type === DGRAM ? FILETYPE_SOCKET_DGRAM : FILETYPE_SOCKET_STREAM)
    view.setBigUint64(p + 24, 1n, true)
    view.setBigUint64(p + 32, BigInt(this.waiting(ep, ep.kind === 'write' ? ep.writes : ep.reads)), true)
    if (extended) writePosixMode(view, p, { kind: 'device' })
    return 0
  }

  /**
   * A poll that found nothing waits for the first of its pipes that changes. One with a time limit, as every sleep is, lets the
   * others go on: it elapses once the run's time has come there, which it does at once where none of them can go on
   * (`RunTime`). `limit`: what is left of it, in nanoseconds. Answers whether the process stops.
   */
  private waitForPipes(ends: readonly PipeEnd[], limit: bigint | null): number | null {
    const { scheduler: { schedule, stop, time } } = this.host, { pid } = this.table
    const timer = schedule.timer(pid)
    // A time limit that is over is something to deliver, which comes before a signal
    if (limit !== null && timer?.elapsed === true) return null
    if (this.signalled()) {
      schedule.awake(pid)
      return AGAIN
    }
    if (limit === null) {
      if (ends.length === 0) return null
      schedule.waitFor(pid, ends)
    } else {
      const due = timer?.due ?? time!.after(limit)
      if (this.over(due)) return null
      schedule.sleep(pid, ends, due)
    }
    return stop('again')
  }

  /** Whether it is `due`, as it is at once where nobody else can go on. */
  private over(due: number): boolean {
    const { schedule, time } = this.host.scheduler
    if (!schedule.contended) time!.reach(due)
    return !schedule.contended || time!.now >= due
  }

  private session(): number { return this.host.scheduler.schedule.placeOf(this.table.pid)!.session }
  private signalled(): boolean { return this.host.scheduler.signalled?.() === true }

  /** The pipe ends that a poll asks about. */
  private polledPipes(inPtr: number, count: number): PipeEnd[] {
    const view = this.view()
    return Array.from({ length: count }, (_, i) => (inPtr >>> 0) + i * 48).flatMap((at): PipeEnd[] => {
      const type = view.getUint8(at + 8), ep = type === 0 ? undefined : this.endpoint(view.getInt32(at + 16, true))
      if (ep === undefined) return []
      if (turned(ep, type === 2)) return endsOf(ep)
      if (type === 1) return ep.reads === undefined ? [] : [{ pipe: ep.reads, end: 'read' }]
      const to = ep.kind === 'socket' && ep.type === DGRAM ? this.endpoints.get(ep.peer ?? -1)?.reads : ep.writes
      return to === undefined ? [] : [{ pipe: to, end: 'write' }]
    })
  }

  /** What a poll waits for outside the job by the epolls and signalfds among `ends`. */
  private polledOutside(ends: readonly PipeEnd[]): OutsideWait {
    if (!this.net.hasSelectors) return {}
    const pipes = new Set(ends.map(({ pipe }) => pipe)), asked = [...new Set(this.table.handles.values())].flatMap(id => { const ep = this.endpoints.get(id)!; return (ep.epoll ?? ep.signals) !== undefined && pipes.has(ep.reads!) ? [ep] : [] })
    return Object.assign({}, ...asked.map(ep => ep.epoll === true ? this.outsideOf(ep.id) : { event: true })) as OutsideWait
  }

  /**
   * `transfer` for a pipe of the schedule. One that has to wait stops here, and makes the call again. `through`: how the bytes go in, which
   * become so many times as many at most.
   */
  private pipeTransfer(pipe: number, vectors: readonly Uint8Array[], total: number, out: number, write: boolean, wait: boolean, keep = false, begins?: (size: number) => void,
    through?: { readonly grows: number; readonly put: (bytes: Uint8Array) => void }): number {
    const { schedule, stop, stays } = this.host.scheduler, { pid, sent } = this.table, thread = schedule.thread ?? pid
    let size = 0
    this.net.looked = 0
    if (wait && schedule.interrupted(pid)) {
      // A write that had put something in answers with that; anything else only says that there is a signal
      size = write ? sent.get(thread) ?? 0 : 0
      if (size === 0) return AGAIN
      sent.delete(thread)
      this.host.charge(size + vectors.length * 8)
      this.put(out, size)
      return 0
    }
    // What can be delivered is; a signal that is queued only takes the place of the wait
    const waits = wait && !this.signalled()
    if (write) {
      // A write that waits goes in as room comes, and answers with all of it, as on Linux
      const grows = through?.grows ?? 1
      for (size = sent.get(thread) ?? 0; ;) {
        const free = schedule.mayWrite(pid, pipe, (total - size) * grows, waits, stays), room = free === 'EPIPE' ? free : Math.floor(free / grows)
        if (room === 'EPIPE') { if (size === 0) return PIPE; else break }
        if (room < Math.min(total - size, 1)) {
          // One that a signal ends has written what has gone in
          if (!waits) { if (size === 0) { sent.delete(thread); return AGAIN } break }
          sent.set(thread, size)
          return stop('again')
        }
        if (size === 0 && room > 0) begins?.(room)
        const bytes = gather(vectors, size, room)
        if (through === undefined) schedule.put(pipe, bytes)
        else through.put(bytes)
        size += room
        if (!wait || size === total) break
      }
      sent.delete(thread)
    } else {
      const bytes = schedule.read(pid, pipe, total, waits, keep)
      if (bytes === null) return waits ? stop('again') : AGAIN
      for (const vector of vectors) {
        const part = bytes.subarray(size, size + vector.length)
        vector.set(part)
        size += part.length
      }
    }
    this.host.charge(size + vectors.length * 8)
    this.pays()
    this.put(out, size)
    return 0
  }

  /**
   * Preview 1 `poll_oneoff` over ext endpoints and host descriptors. `ready(fd, write)` answers a
   * non-ext descriptor's readiness (bytes readable) or an errno. Answers the events when any
   * subscription is ready or a clock has expired; otherwise `block` holds the earliest clock
   * deadline in nanoseconds from `now` (null when only descriptors could wake the caller), and
   * the caller decides whether and how to wait. `elapse` lets that much time pass first, and `waited`
   * is what has passed since the call was first made: a time limit counts from there.
   */
  poll(inPtr: number, outPtr: number, count: number, neventsPtr: number,
    ready: (fd: number, write: boolean) => { readonly nbytes: number } | number | null,
    now: (clock: number) => bigint, elapse = 0n, waited = 0n): { readonly rc: number; readonly block?: bigint | null; readonly ends?: readonly PipeEnd[]; /** What it waits for outside the job. */ readonly outside?: OutsideWait } {
    this.host.charge()
    if (count <= 0 || count > MAX_FDS) return { rc: INVAL }
    if (!this.valid(inPtr, count * 48) || !this.valid(outPtr, count * 32) || !this.valid(neventsPtr, 4)) return { rc: FAULT }
    this.host.charge(count * 48, count)
    if (this.host.scheduler.schedule.interrupted(this.table.pid)) {
      this.host.scheduler.schedule.awake(this.table.pid)
      return { rc: AGAIN }
    }
    const view = this.view()
    const events: { userdata: bigint; error: number; type: number; nbytes: bigint; hangup: boolean }[] = []
    let deadline: bigint | null = null
    const expired: { userdata: bigint }[] = []
    for (let i = 0; i < count; i++) {
      const at = (inPtr >>> 0) + i * 48, userdata = view.getBigUint64(at, true), type = view.getUint8(at + 8)
      if (type === 0) {
        const clock = view.getUint32(at + 16, true), timeout = view.getBigUint64(at + 24, true)
        if (clock > 3) { events.push({ userdata, error: INVAL, type, nbytes: 0n, hangup: false }); continue }
        const left = (view.getUint16(at + 40, true) & 1 ? timeout - now(clock) : timeout - waited) - elapse
        if (left <= 0n) expired.push({ userdata })
        else if (deadline === null || left < deadline) deadline = left
        continue
      }
      if (type !== 1 && type !== 2) { events.push({ userdata, error: INVAL, type, nbytes: 0n, hangup: false }); continue }
      const fd = view.getInt32(at + 16, true), write = type === 2
      const ep = this.endpoint(fd)
      if (ep) {
        const mask = this.events(fd)
        if (turned(ep, write)) {
          if (mask & (POLLERR | POLLHUP)) events.push({ userdata, error: PIPE, type, nbytes: 0n, hangup: true })
        } else if (mask & (write ? POLLOUT | POLLERR : POLLIN | POLLHUP)) {
          const nbytes = BigInt(write ? this.host.scheduler.schedule.state(ep.writes ?? 0).room : this.waiting(ep, ep.reads))
          const { closed } = this.ends(ep, mask)
          events.push({ userdata, error: ep.broken === true ? CONNRESET : mask & POLLERR ? PIPE : closed && unconnected(ep) ? NOTCONN : 0, type, nbytes, hangup: closed || (mask & POLLERR) !== 0 })
        }
        continue
      }
      const state = ready(fd, write)
      if (typeof state === 'number') events.push({ userdata, error: state, type, nbytes: 0n, hangup: false })
      else if (state !== null) events.push({ userdata, error: 0, type, nbytes: BigInt(state.nbytes), hangup: false })
    }
    if (!events.length) for (const { userdata } of expired) events.push({ userdata, error: 0, type: 0, nbytes: 0n, hangup: false })
    if (!events.length) {
      const ends = this.polledPipes(inPtr, count)
      if (this.host.scheduler.outside === true) return { rc: 0, block: deadline, ends, outside: this.polledOutside(ends) }
      const stops = this.waitForPipes(ends, deadline)
      return stops === null ? { rc: 0, block: deadline } : { rc: stops }
    }
    this.host.scheduler.schedule.awake(this.table.pid)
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

  /** The terminal behind `fd`, on either side of it, or an errno. */
  private terminal(fd: number): Terminal | number {
    const file = this.table.files.get(fd), ep = this.endpoint(fd)
    if (file !== undefined) return this.host.terminal?.(file) ?? NOTTY
    if (ep === undefined) return BADF
    const terminal = ep.pty === undefined ? undefined : this.net.ptys.get(ep.pty)!.terminal
    return terminal === undefined ? NOTTY : terminal.gone ? IO : terminal
  }
  /** The same for a call by which the process that makes it changes it, if it is its own: only the foreground may (`INTR`: made again). */
  private changing(fd: number, terminal: Terminal): number { return this.isMaster(fd) ? 0 : this.inForeground(terminal, SIGTTOU) }

  readonly imports = {
    pipe: (ptr: number, flags: number) => {
      this.host.charge()
      if ((flags & ~CLOEXEC) !== 0) return INVAL
      if (!this.valid(ptr, 8)) return FAULT
      const free = this.twoFree()
      if (free === null) return MFILE
      const [r, w] = free, pipe = this.host.scheduler.schedule.pipe(this.table.pid)
      this.table.handles.set(r, this.net.create('read', { reads: pipe }).id)
      this.table.handles.set(w, this.net.create('write', { writes: pipe }).id)
      for (const fd of free) this.made(fd, flags)
      this.put(ptr, r)
      this.put(ptr + 4, w)
      return 0
    },
    /** Waits until somebody has had the other side of the FIFO `fd` open, as `open` does. */
    fifo_opened: (fd: number) => {
      if (this.halted) return this.halt()
      this.host.charge()
      const ep = this.endpoint(fd)
      return ep === undefined ? BADF : this.met(ep, true)
    },
    /** The new descriptor closes for a program that takes this one's place if `flags` say so, whatever `from` does. Onto itself nothing happens. */
    dup2: (from: number, to: number, flags: number) => {
      this.host.charge()
      const onlyFree = (flags & ONLY_FREE) !== 0
      if ((flags & ~(CLOEXEC | ONLY_FREE)) !== 0 || (!onlyFree && flags !== 0 && from === to)) return INVAL
      const old = this.table.files.get(to)
      const rc = this.table.dup2(from, to, onlyFree)
      if (rc === 0) this.made(to, flags)
      if (!rc && old && from !== to) this.host.flush?.(old)
      return this.settle(rc)
    },
    posix_spawn: (path: number, n: number, argv: number, len: number, actions: number, count: number, out: number) =>
      this.spawn(path, n, argv, len, actions, count, out),
    proc_exec: (path: number, n: number, argv: number, len: number, actions: number, count: number) =>
      this.spawn(path, n, argv, len, actions, count, null),
    waitpid: (pid: number, out: number, options: number) => {
      if (this.halted) return this.halt()
      this.host.charge()
      if (options & ~(1 | NEWS_STOPPED | NEWS_CONTINUED)) return INVAL
      // Any child (-1) and any of a process group (0: the caller's; -group) answer with the status and then the PID
      const any = pid <= 0
      if (!this.valid(out, any ? 8 : 4)) return FAULT
      const { scheduler } = this.host, { schedule } = scheduler, me = this.table.pid, news = options & (NEWS_STOPPED | NEWS_CONTINUED)
      if (!(options & 1) && schedule.interrupted(me)) return AGAIN
      const about = { ...(any && pid !== -1 ? { group: pid === 0 ? schedule.placeOf(me)!.group : -pid } : {}), ...(news === 0 ? {} : { news }) }
      const wait = !(options & 1) && !this.signalled(), child = any ? schedule.firstToTell(me, about) : pid
      if (child === null) return CHILD
      const told = schedule.reap(me, child, wait, about)
      if (told === 'ECHILD') return CHILD
      if (told === null) return wait ? scheduler.stop('again') : AGAIN
      this.put(out, 'stopped' in told ? told.stopped << 8 | 0x7f : 'continued' in told ? 0xffff : told.signal !== null ? told.signal & 0x7f : (told.exitCode & 255) << 8)
      if (any) this.put((out >>> 0) + 4, child)
      return 0
    },
    thread_start: (arg: number) => {
      this.host.charge()
      return this.host.scheduler.startThread?.(arg) ?? -AGAIN
    },
    /** The thread ends here, whatever it is in the middle of. */
    thread_exit: () => {
      this.host.charge()
      return this.host.scheduler.endThread()
    },
    /** Ends the wait that another thread of the process may be in: its call answers `AGAIN`, `futex_wait` 0. */
    thread_interrupt: (tid: number) => {
      this.host.charge()
      return this.host.scheduler.schedule.interruptThread(this.table.pid, tid) ? 0 : SRCH
    },
    /**
     * Waits at the word `at` of the memory, which other processes may share, until `futex_wake` (0) or for so many nanoseconds (2), without an end where that is
     * negative. The program has compared the word, and no other thread has run since. Also 0 where a signal ended the wait.
     */
    futex_wait: (at: number, nanoseconds: bigint) => {
      if (this.halted) return this.halt()
      this.host.charge()
      const { schedule, stop, time, until } = this.host.scheduler, { pid } = this.table, timer = schedule.timer(pid), word = this.shared.word(at >>> 0)
      if (schedule.interrupted(pid) || this.signalled()) { schedule.awake(pid); until?.(null); return 0 }
      if (nanoseconds < 0n) schedule.waitAt(pid, word)
      else if (until !== undefined) {
        const outside = until(nanoseconds)
        if (outside === undefined) return 2
        schedule.waitAt(pid, word, { outside })
      } else {
        const due = timer?.due ?? time!.after(nanoseconds)
        if (timer?.elapsed === true || this.over(due)) { schedule.awake(pid); return 2 }
        schedule.waitAt(pid, word, { due })
      }
      return stop('again')
    },
    /** Wakes up to `count` threads that wait at `at`: how many there were. */
    futex_wake: (at: number, count: number) => {
      const woken = this.host.scheduler.schedule.wakeAt(this.table.pid, this.shared.word(at >>> 0), count >>> 0)
      this.host.charge(0, woken)
      return woken
    },
    /** Shares the memory from `addr` on with the file at `offset`, or for `fd` -1 with the processes that this one forks. */
    map_shared: (addr: number, len: number, prot: number, fd: number, offset: bigint) => {
      this.host.charge()
      const file = this.table.files.get(fd)
      if (fd !== -1 && file?.kind !== 'file') return BADF
      if (offset < 0n || offset > BigInt(Number.MAX_SAFE_INTEGER) - (1n << 32n)) return INVAL
      return this.shared.map(addr >>> 0, len >>> 0, prot, file, Number(offset))
    },
    map_move: (addr: number, to: number, len: number) => {
      this.host.charge()
      return this.shared.move(addr >>> 0, to >>> 0, len >>> 0)
    },
    munmap: (addr: number, len: number) => {
      this.host.charge()
      return this.shared.unmap(addr >>> 0, len >>> 0)
    },
    /** A program's loads and stores ask nobody: what it writes to memory that it may only read stays its own. */
    mprotect: (addr: number, len: number, prot: number) => {
      this.host.charge()
      return this.shared.protect(addr >>> 0, len >>> 0, prot)
    },
    msync: (addr: number, len: number, flags: number) => {
      this.host.charge()
      return (flags & ~7) !== 0 || (flags & 5) === 5 ? INVAL : this.shared.sync(addr >>> 0, len >>> 0)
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
      const refused = this.changing(fd, term)
      if (refused === 0) term.set(readTtyRecord(this.view(), ptr), action === 2)
      return this.settle(refused)
    },
    /** `O_PATH`: a descriptor of what is at a path, which is not opened. It names the file or directory also after a rename. */
    path_hold: (dirFd: number, flags: number, ptr: number, len: number, out: number) => {
      this.host.charge(len >>> 0)
      if (this.table.first !== 0) return NOSYS
      this.host.scheduler.halts?.('path_hold')
      if ((flags & ~(HOLD_FOLLOWS | HOLD_DIRECTORY | CLOEXEC)) !== 0) return INVAL
      if (!this.valid(ptr, len) || !this.valid(out, 4)) return FAULT
      const { files, handles } = this.table
      let found = this.host.find(dirFd, ptr, len, (flags & HOLD_FOLLOWS) !== 0)
      if (typeof found === 'number') return found
      // One's own descriptor by its number: the file that it is of
      const own = namedDescriptor(found.path), file = own === undefined ? undefined : files.get(own)
      if (own !== undefined) {
        if (file === undefined) return handles.has(own) ? OPNOTSUPP : NOENT
        if (file.detached === true) return NOENT
        const { path, name } = file
        found = { path, kind: file.kind === 'place' ? file.of! : file.kind === 'file' ? 'file' : file.kind === 'dir' || file.kind === 'preopen' ? 'dir' : 'device', ...(name === undefined ? {} : { name }) }
      }
      if (found.kind === null) return NOENT
      if ((flags & HOLD_DIRECTORY) !== 0 && found.kind !== 'dir') return NOTDIR
      const fd = this.table.free()
      if (fd < 0) return MFILE
      files.set(fd, this.host.place(found))
      this.made(fd, flags)
      this.put(out, fd)
      return 0
    },
    /** `proc_chdir`: without a path into the directory that `fd` is of, as `fchdir`. */
    proc_chdir: (dirFd: number, ptr: number, len: number) => {
      this.host.charge(len >>> 0)
      if (len !== 0 || dirFd === AT_FDCWD) return this.enters(this.table, this.host.find(dirFd, ptr, len, true))
      const { files, handles } = this.table
      if (isRoot(files, dirFd)) return this.enters(this.table, this.host.findFrom(this.table.cwd, '/'))
      const there = baseDirectory(files, dirFd)
      if (there === undefined) return files.has(dirFd) || handles.has(dirFd) ? NOTDIR : BADF
      this.table.cwd = { path: there.path, ...(there.name === undefined ? {} : { name: there.name }), ...(there.detached === true ? { detached: true } : {}) }
      return 0
    },
    /** The path of the directory, without a zero after it, and at `out` how many bytes it has, also where they are more than `cap` (`RANGE`). */
    proc_getcwd: (ptr: number, cap: number, out: number) => {
      const name = this.host.nameOf(this.table.cwd), bytes = name === null ? undefined : utf8(name), fits = bytes !== undefined && bytes.byteLength <= cap >>> 0
      this.host.charge(fits ? bytes.byteLength : 0)
      if (!this.valid(ptr, cap >>> 0) || !this.valid(out, 4)) return FAULT
      if (bytes === undefined) return NOENT
      this.put(out, bytes.byteLength)
      if (!fits) return RANGE
      this.host.memory().set(bytes, ptr >>> 0)
      return 0
    },
    /** Another umask, and at `out` the one before. -1 only asks. */
    proc_umask: (mask: number, out: number) => {
      this.host.charge()
      if (this.host.scheduler.signals === undefined) return NOSYS
      if (mask !== -1 && (mask & ~0o777) !== 0) return INVAL
      if (!this.valid(out, 4)) return FAULT
      this.put(out, this.table.umask)
      if (mask !== -1) this.table.umask = mask
      return 0
    },
    /** The flags of a descriptor, of which there is one: 1, a program that takes this one's place does not get it. -1 only asks. */
    fd_flags: (fd: number, flags: number, out: number) => {
      this.host.charge()
      const { files, handles, cloexec } = this.table
      if (!files.has(fd) && !handles.has(fd)) return BADF
      if (flags !== -1 && (flags & ~FD_CLOEXEC) !== 0) return INVAL
      if (!this.valid(out, 4)) return FAULT
      this.put(out, cloexec.has(fd) ? FD_CLOEXEC : 0)
      if (flags === 0) cloexec.delete(fd)
      else if (flags === FD_CLOEXEC) cloexec.add(fd)
      return 0
    },
    /** Which signals the thread blocks: these too (0), these no more (1) or only these (2), and at `out` those before. A blocked one waits. */
    sig_mask: (how: number, low: number, high: number, out: number) => {
      this.host.charge()
      const { signals } = this.host.scheduler
      if (signals === undefined) return NOSYS
      if (how < 0 || how > 2) return INVAL
      if (!this.valid(out, 8)) return FAULT
      this.view().setBigUint64(out >>> 0, signals.mask(this.table.pid, how, halves(low, high)), true)
      return this.settle(0)
    },
    /** The signals of the process that wait, and those that it ignores: 8 bytes each. */
    sig_state: (out: number) => {
      this.host.charge()
      const { signals } = this.host.scheduler
      if (signals === undefined) return NOSYS
      if (!this.valid(out, 16)) return FAULT
      signals.state(this.table.pid).forEach((mask, i) => { this.view().setBigUint64((out >>> 0) + 8 * i, mask, true) })
      return 0
    },
    /** Take the oldest pending signal that the thread takes itself (0 when none). */
    sig_next: (out: number) => {
      this.host.charge()
      if (!this.valid(out, 4)) return FAULT
      this.put(out, this.host.nextSignal?.() ?? 0)
      return 0
    },
    proc_kill: (pid: number, signal: number) => {
      this.host.charge()
      this.net.looked = 0
      const rc = this.host.scheduler.signals?.kill(this.table.pid, pid, signal) ?? NOSYS
      this.pays()
      return rc
    },
    fd_lock: (fd: number, op: number) => {
      this.host.charge()
      const file = this.table.files.get(fd)
      if (file === undefined) return this.table.handles.has(fd) ? INVAL : BADF
      // Only what has a name in a file system is locked
      if ((file.kind !== 'file' && file.kind !== 'dir') || ![LOCK_SH, LOCK_EX, LOCK_UN, LOCK_TEST | LOCK_SH, LOCK_TEST | LOCK_EX].includes(op)) return INVAL
      return this.table.net.locks.take(file, op, () => [...[...this.host.scheduler.tables()].flatMap(table => [...table.files.values()]), ...this.net.passingFiles<F>()])
    },
    /** The signals that the process takes itself, and those that it ignores: each as the halves of a mask, signals 1-32 and 33-64. */
    sig_catch: (caughtLow: number, caughtHigh: number, ignoredLow: number, ignoredHigh: number) => {
      this.host.charge()
      return this.host.scheduler.signals?.dispose(this.table.pid, halves(caughtLow, caughtHigh), halves(ignoredLow, ignoredHigh)) ?? NOSYS
    },
    /** This process's PID and its parent's (0 for the namespace's first process). */
    proc_ids: (out: number) => {
      this.host.charge()
      if (!this.valid(out, 8)) return FAULT
      this.put(out, this.table.pid)
      this.put(out + 4, this.table.ppid)
      return 0
    },
    /** The new session is the process's own, whose number is its PID: its job goes on for it once the first process has ended. */
    setsid: (out: number) => {
      this.host.charge()
      if (!this.valid(out, 4)) return FAULT
      if (this.host.scheduler.schedule.setsid(this.table.pid) !== null) return PERM
      this.put(out, this.table.pid)
      return 0
    },
    /** The process group and session of a process, or of the one that asks (0). */
    proc_group: (pid: number, out: number) => {
      this.host.charge()
      if (!this.valid(out, 8)) return FAULT
      const place = this.host.scheduler.schedule.placeOf(pid || this.table.pid)
      if (place === undefined) return SRCH
      this.put(out, place.group)
      this.put((out >>> 0) + 4, place.session)
      return 0
    },
    /** Puts itself (0) or a child into a process group, or into one that it begins (0). */
    setpgid: (pid: number, group: number) => {
      this.host.charge()
      if (group < 0) return INVAL
      const target = pid || this.table.pid, refused = this.host.scheduler.schedule.setpgid(this.table.pid, target, group || target)
      return refused === null ? 0 : refused === 'ESRCH' ? SRCH : PERM
    },
    /** The process group in the foreground of the terminal, which only those of its session and its master are told. 0: none. */
    tty_group: (fd: number, out: number) => {
      this.host.charge()
      const term = this.terminal(fd)
      if (typeof term === 'number') return term
      if (!this.valid(out, 4)) return FAULT
      if (!this.isMaster(fd) && this.session() !== term.session) return NOTTY
      this.put(out, term.group)
      return 0
    },
    /** Puts a process group of its session in the foreground of its terminal. */
    tty_set_group: (fd: number, group: number) => {
      this.host.charge()
      const term = this.terminal(fd), session = this.session()
      if (typeof term === 'number') return term
      if (group <= 0) return INVAL
      if (session !== term.session) return NOTTY
      if (!this.host.scheduler.schedule.within(session, group)) return PERM
      const refused = this.changing(fd, term)
      if (refused === 0) term.group = group
      return this.settle(refused)
    },
    /** Which terminal `fd` is of: the number of a pseudo-terminal, or the highest for the one that the job is at; and 1 for its master. */
    tty_info: (fd: number, out: number) => {
      this.host.charge()
      const term = this.terminal(fd)
      if (typeof term === 'number') return term
      if (!this.valid(out, 8)) return FAULT
      this.put(out, this.endpoint(fd)?.pty ?? NO_PTY)
      this.put((out >>> 0) + 4, this.isMaster(fd) ? 1 : 0)
      return 0
    },
    /** Sets the size of a pseudo-terminal, from either side: its foreground hears of another one (SIGWINCH). */
    tty_size_set: (fd: number, cols: number, rows: number) => {
      this.host.charge()
      const term = this.terminal(fd)
      if (typeof term === 'number') return term
      if (this.endpoint(fd) === undefined) return PERM
      if (cols < 0 || cols > 0xffff || rows < 0 || rows > 0xffff) return INVAL
      if (term.resize(cols, rows)) this.host.scheduler.signals!.group(term.group, SIGWINCH)
      return this.settle(0)
    },
    /**
     * Who leads a session without a terminal takes this one for it, if that is nobody's (`take` 1), or gives up the one that it has (0): then
     * the foreground is hung up.
     */
    tty_control: (fd: number, take: number) => {
      this.host.charge()
      const term = this.terminal(fd), session = this.session(), { pid } = this.table, { schedule, signals } = this.host.scheduler
      if (typeof term === 'number') return term
      if (take !== 0 && take !== 1) return INVAL
      if (take === 0) {
        if (term.session !== session) return NOTTY
        if (session !== pid) return PERM
        const { group } = term
        term.leave()
        for (const signal of [SIGHUP, SIGCONT]) signals!.group(group, signal)
        return this.settle(0)
      }
      if (session !== pid || (term.session !== 0 && term.session !== session)) return PERM
      if (term.session === 0) {
        if (this.net.terminalOf(session) !== undefined) return PERM
        term.take(session, schedule.placeOf(pid)!.group)
      }
      return 0
    },
    /** inotify: a descriptor that reads what happens to the files and directories that `watch_add` names (`Watches`). */
    watch_open: (flags: number, out: number) => {
      this.host.charge()
      const { signals, schedule, halts } = this.host.scheduler, { pid } = this.table
      if (signals === undefined) return NOSYS
      halts?.('watch_open')
      if ((flags & ~(WATCH_NONBLOCK | CLOEXEC)) !== 0) return INVAL
      if (!this.valid(out, 4)) return FAULT
      const fd = this.table.free()
      if (fd < 0 || this.endpoints.size >= MAX_JOB_ENDPOINTS) return MFILE
      const pipe = schedule.pipe(pid)
      schedule.keep({ pipe, end: 'write' })
      schedule.close(pid, { pipe, end: 'write' })
      if (this.host.scheduler.outside === true) schedule.feed(pipe, 'news')
      this.table.handles.set(fd, this.net.create('read', { reads: pipe, watch: this.net.watches.open(pipe, schedule) }).id)
      if ((flags & WATCH_NONBLOCK) !== 0) this.table.nonblock.add(fd)
      this.made(fd, flags)
      this.put(out, fd)
      return 0
    },
    watch_add: (fd: number, dirFd: number, ptr: number, len: number, mask: number, out: number) => {
      this.host.charge(Math.max(0, len))
      const ep = this.endpoint(fd)
      if (ep?.watch === undefined) return ep !== undefined || this.table.files.has(fd) ? INVAL : BADF
      if (!this.valid(ptr, len) || !this.valid(out, 4)) return FAULT
      const found = this.host.find(dirFd, ptr, len, (mask & IN_DONT_FOLLOW) === 0)
      if (typeof found === 'number') return found
      const wd = this.net.watches.add(ep.watch, found.path, found.kind, mask)
      if (wd < 0) return -wd
      this.put(out, wd)
      return 0
    },
    watch_remove: (fd: number, wd: number) => {
      this.host.charge()
      const ep = this.endpoint(fd)
      if (ep?.watch === undefined) return ep !== undefined || this.table.files.has(fd) ? INVAL : BADF
      return this.net.watches.remove(ep.watch, wd) ? 0 : INVAL
    },
    /** eventfd: a count that writes add to and reads take from. `flags`: 1 (`EVENT_SEMAPHORE`), 4 (it never waits) and `CLOEXEC`. */
    event_open: (initial: number, flags: number, out: number) => {
      this.host.charge()
      this.host.scheduler.halts?.('event_open')
      if ((flags & ~(EVENT_SEMAPHORE | FDFLAGS_NONBLOCK | CLOEXEC)) !== 0) return INVAL
      const made = this.opens(out, flags, { kind: 'both', counter: (flags & EVENT_SEMAPHORE) === 0 ? 'all' : 'one' })
      if (typeof made === 'number') return made
      const count = new Uint8Array(8)
      new DataView(count.buffer).setUint32(0, initial >>> 0, true)
      if (initial !== 0) this.host.scheduler.schedule.put(made.reads!, count)
      return 0
    },
    /** signalfd: a descriptor that reads the signals of this set which wait for whoever reads. `fd`: one that is there and gets another set, or -1. */
    sig_open: (fd: number, low: number, high: number, flags: number, out: number) => {
      this.host.charge()
      this.host.scheduler.halts?.('sig_open')
      if (this.host.scheduler.signals === undefined) return NOSYS
      if ((flags & ~(FDFLAGS_NONBLOCK | CLOEXEC)) !== 0) return INVAL
      const signals = { low: low >>> 0, high: high >>> 0 }
      if (fd === -1) { const made = this.opens(out, flags, { kind: 'read', signals }); return typeof made === 'number' ? made : 0 }
      const ep = this.endpoint(fd)
      if (ep?.signals === undefined) return ep !== undefined || this.table.files.has(fd) ? INVAL : BADF
      if (!this.valid(out, 4)) return FAULT
      ep.signals = signals
      this.host.scheduler.schedule.rouseReaders(ep.reads!)
      this.net.changes(ep)
      this.put(out, fd)
      return 0
    },
    epoll_open: (flags: number, out: number) => {
      this.host.charge()
      this.host.scheduler.halts?.('epoll_open')
      if ((flags & ~CLOEXEC) !== 0) return INVAL
      const made = this.opens(out, flags, { kind: 'both', epoll: true })
      if (typeof made === 'number') return made
      return this.net.parts.epollOpen(made.id)
    },
    /** `op`: 1 add, 2 delete, 3 change, for what `fd` leads to. `events` and the 8 bytes `data` as Linux has them. */
    epoll_ctl: (epfd: number, op: number, fd: number, events: number, low: number, high: number) => {
      this.host.charge()
      const { net } = this, ep = this.endpoint(epfd), target = this.endpoint(fd), named = this.table.files.get(fd), file = named?.kind === 'place' ? undefined : named
      const waits = target !== undefined || (file !== undefined && this.host.stream?.(file) !== undefined)
      const id = target?.id ?? (file === undefined ? undefined : net.fileId(file))
      const epoll = ep?.id ?? (this.table.files.has(epfd) ? 0 : undefined)
      if (ep?.epoll === true && target?.epoll === true) this.host.charge(0, 2 * net.parts.epollNesting(ep.id, target.id))
      const rc = net.parts.epollCtl(epoll, op, fd, id, waits, events >>> 0, low, high)
      if (rc !== 0) return rc
      if (op === EPOLL_ADD) {
        if (target === undefined) net.watchFile(id!, file)
        net.watch(id!)
      }
      net.looked = 0
      this.host.scheduler.schedule.rouseReaders(ep!.reads!)
      net.tell(ep!.id, POLLIN)
      this.pays()
      return 0
    },
    /** Waits until something is due, for so many nanoseconds, or below 0 without an end. At `out` up to `most` `struct epoll_event`s (16 bytes each), and their number at `count`. */
    epoll_wait: (epfd: number, out: number, most: number, nanoseconds: bigint, count: number) => {
      if (this.halted) return this.halt()
      this.host.charge()
      const { schedule, stop, until } = this.host.scheduler, { pid } = this.table, { net } = this, ep = this.endpoint(epfd)
      if (ep?.epoll !== true) return ep !== undefined || this.table.files.has(epfd) ? INVAL : BADF
      if (most <= 0) return INVAL
      const max = Math.min(most, MAX_EPOLL_EVENTS)
      if (!this.valid(out, max * 16) || !this.valid(count, 4)) return FAULT
      this.host.charge(0, 2 * net.parts.epollLooked(ep.id))
      // What is due comes before a signal and the end of the time, as on Linux
      const interrupted = schedule.interrupted(pid), due = net.parts.epollWait(ep.id, max, id => this.side(id))
      const over = (rc: number, bytes: Uint8Array = new Uint8Array(0)): number => {
        schedule.awake(pid)
        until?.(null)
        if (rc !== 0) return rc
        this.host.memory().set(bytes, out >>> 0)
        this.put(count, bytes.byteLength / 16)
        return 0
      }
      if (due.byteLength > 0) { this.host.charge(due.byteLength); return over(0, due) }
      if (nanoseconds === 0n) return over(0)
      const ends: PipeEnd[] = [{ pipe: ep.reads!, end: 'read' }], limit = nanoseconds < 0n ? null : nanoseconds
      if (until === undefined) {
        if (interrupted) return over(INTR)
        const stops = this.waitForPipes(ends, limit)
        return stops === null ? over(0) : stops === AGAIN ? over(INTR) : stops
      }
      const time = limit === null ? undefined : until(limit)
      if (limit !== null && time === undefined) return over(0)
      if (interrupted || this.signalled()) return over(INTR)
      schedule.waitFor(pid, ends, { ...this.outsideOf(ep.id), ...time })
      return stop('again')
    },
    /** `type`: also with `CLOEXEC`, as in `sock_pair`. */
    sock_open: (domain: number, kind: number, out: number) => {
      this.host.charge()
      const type = kind & ~CLOEXEC
      if (domain !== UNIX && domain !== INET) return AFNOSUPPORT
      if (type !== STREAM && type !== DGRAM) return INVAL
      if (!this.valid(out, 4)) return FAULT
      const fd = this.table.free()
      if (fd < 0 || this.endpoints.size >= MAX_JOB_ENDPOINTS) return MFILE
      this.table.handles.set(fd, this.net.create('socket', { domain, type, ...(type === DGRAM ? { reads: this.host.scheduler.schedule.pipe(this.table.pid) } : {}) }).id)
      this.made(fd, kind)
      this.put(out, fd)
      return 0
    },
    /** Two that are connected to each other and have no address. */
    sock_pair: (kind: number, out: number) => {
      this.host.charge()
      const type = kind & ~CLOEXEC
      if (type !== STREAM && type !== DGRAM) return INVAL
      if (!this.valid(out, 8)) return FAULT
      const free = this.twoFree()
      if (free === null) return MFILE
      const { schedule } = this.host.scheduler, there = schedule.pipe(this.table.pid), back = schedule.pipe(this.table.pid)
      const a = this.net.create('socket', { domain: UNIX, type, reads: back, ...(type === STREAM ? { writes: there } : {}), address: '', peerAddress: '' })
      const b = this.net.create('socket', { domain: UNIX, type, reads: there, ...(type === STREAM ? { writes: back } : {}), address: '', peerAddress: '' })
      a.peer = b.id
      b.peer = a.id
      for (const [i, ep] of [a, b].entries()) { this.table.handles.set(free[i]!, ep.id); this.made(free[i]!, kind); this.put((out >>> 0) + i * 4, free[i]!) }
      return 0
    },
    sock_bind: (fd: number, ptr: number, len: number) => {
      const ep = this.socket(fd)
      if (typeof ep === 'number') return ep
      const address = this.address(ep, ptr, len)
      if (typeof address === 'number') return address
      if (ep.bound === true || ep.peerAddress !== undefined) return INVAL
      return this.net.bind(ep, address) ? 0 : ADDRINUSE
    },
    /** A stream is connected at once, before the other side has accepted it. `AGAIN`: as many wait there as may. */
    sock_connect: (fd: number, ptr: number, len: number) => {
      const ep = this.socket(fd)
      if (typeof ep === 'number') return ep
      const address = this.address(ep, ptr, len)
      if (typeof address === 'number') return address
      if (ep.type === STREAM && (ep.peerAddress !== undefined || ep.backlog !== undefined)) return ep.backlog !== undefined ? INVAL : ISCONN
      const to = this.net.at(ep.domain, ep.type, address)
      if (to === undefined ? ep.type === STREAM || ep.domain === UNIX : ep.type === STREAM && to.backlog === undefined) return CONNREFUSED
      if (ep.type === STREAM && to!.pending.length >= to!.backlog!) return AGAIN
      if (ep.address === undefined && ep.domain === INET && !this.net.bind(ep, '0.0.0.0:0')) return ADDRINUSE
      // Who is connected has the address that the other side sees
      if (ep.domain === INET) ep.address = reached(ep.address!)
      ep.peerAddress = ep.domain === INET ? reached(address) : address
      if (ep.type === DGRAM) {
        if (ep.domain === UNIX) ep.peer = to!.id
        this.net.changes(ep)
        return 0
      }
      if (this.endpoints.size >= MAX_JOB_ENDPOINTS) { delete ep.peerAddress; return MFILE }
      const { schedule } = this.host.scheduler, { pid } = this.table, there = schedule.pipe(pid), back = schedule.pipe(pid)
      const other = this.net.create('socket', { domain: ep.domain, type: STREAM, reads: there, writes: back, address: ep.peerAddress, peerAddress: ep.address ?? '', peer: ep.id, ...(to!.breaks === true ? { breaks: true } : {}) })
      for (const end of endsOf(other)) { schedule.keep(end); schedule.close(pid, end) }
      ep.reads = back
      ep.writes = there
      ep.peer = other.id
      this.net.changes(ep)
      // Another descriptor for this socket, here or in another process, is one of the connection too
      this.shares(ep, [{ pipe: back, end: 'read' }, { pipe: there, end: 'write' }])
      to!.pending.push(other.id)
      schedule.put(to!.reads!, new Uint8Array(1))
      this.pays()
      return 0
    },
    sock_listen: (fd: number, backlog: number) => {
      const ep = this.socket(fd)
      if (typeof ep === 'number') return ep
      if (ep.type !== STREAM) return OPNOTSUPP
      if (ep.peerAddress !== undefined) return INVAL
      if (ep.bound !== true && (ep.domain === UNIX || !this.net.bind(ep, '0.0.0.0:0'))) return ep.domain === UNIX ? INVAL : ADDRINUSE
      if (ep.backlog === undefined) {
        ep.reads = this.host.scheduler.schedule.pipe(this.table.pid)
        ep.backlog = 1
        this.shares(ep, endsOf(ep))
        this.net.changes(ep)
      }
      ep.backlog = Math.min(MAX_BACKLOG, Math.max(1, backlog))
      return 0
    },
    sock_accept: (fd: number, out: number, flags: number) => {
      if (this.halted) return this.halt()
      const ep = this.socket(fd)
      if (typeof ep === 'number') return ep
      if (ep.type !== STREAM) return OPNOTSUPP
      if (ep.backlog === undefined || (flags & ~CLOEXEC) !== 0) return INVAL
      if (!this.valid(out, 4)) return FAULT
      const accepted = this.table.free()
      if (accepted < 0) return MFILE
      const { schedule, stop } = this.host.scheduler, { pid } = this.table, wait = !this.table.nonblock.has(fd)
      if (wait && schedule.interrupted(pid)) return AGAIN
      const waits = wait && !this.signalled()
      if (schedule.read(pid, ep.reads!, 1, waits) === null) return waits ? stop('again') : AGAIN
      const other = this.endpoints.get(ep.pending.shift()!)!
      this.table.handles.set(accepted, other.id)
      this.made(accepted, flags)
      for (const end of endsOf(other)) { schedule.open(pid, end); schedule.leave(end) }
      this.put(out, accepted)
      return 0
    },
    /**
     * A stream's side closes for everybody that has the socket: `SHUT_READ`, `SHUT_WRITE` or both. 4: its last close is to break the connection, 0: it is
     * not. 8 answers with what is wrong with the connection, which is told once (`SO_ERROR`).
     */
    sock_shutdown: (fd: number, how: number) => {
      const ep = this.socket(fd)
      if (typeof ep === 'number') return ep
      if (how === 0) delete ep.breaks
      if (how === 4) ep.breaks = true
      if (how === 0 || how === 4) return 0
      if (how === 8) { const { broken } = ep; delete ep.broken; return broken === true ? CONNRESET : 0 }
      if (how < 1 || how > 3) return INVAL
      if (ep.peerAddress === undefined) return NOTCONN
      if (ep.type === DGRAM) return 0
      if (ep.exchange !== undefined) {
        if ((how & SHUT_WRITE) !== 0) this.net.exchanges.end(ep.exchange, this.host.scheduler.schedule)
        return 0
      }
      const { schedule } = this.host.scheduler, { reads, writes } = ep
      if ((how & SHUT_READ) !== 0 && reads !== undefined) { delete ep.reads; schedule.shut({ pipe: reads, end: 'read' }) }
      if ((how & SHUT_WRITE) !== 0 && writes !== undefined) { delete ep.writes; schedule.shut({ pipe: writes, end: 'write' }) }
      this.net.changes(ep)
      return 0
    },
    /** Its address (`peer` 0) or the other side's: up to `cap` bytes, and at `out` how many it has and then its domain. Empty: it has none. */
    sock_name: (fd: number, peer: number, ptr: number, cap: number, out: number) => {
      const ep = this.socket(fd)
      if (typeof ep === 'number') return ep
      if (!this.valid(ptr, cap) || !this.valid(out, 8)) return FAULT
      if (peer !== 0 && ep.peerAddress === undefined) return NOTCONN
      this.name(utf8((peer !== 0 ? ep.peerAddress : ep.address) ?? ''), ptr, cap, out)
      this.put((out >>> 0) + 4, ep.domain)
      return 0
    },
    /** `flags`: 2 (`DONT_WAIT`). An address is for a datagram. At `out`: how many bytes went. */
    sock_send: (fd: number, ptr: number, len: number, flags: number, addressPtr: number, addressLen: number, out: number) => this.send(fd, ptr, len, flags, addressPtr, addressLen, 0, 0, out),
    /**
     * The same with descriptors (`SCM_RIGHTS`), over a Unix socket. They come with the first byte, so that on a stream none go without one, as on Linux.
     * `MFILE`: as many as may be are on their way.
     */
    sock_send_fds: (fd: number, ptr: number, len: number, flags: number, addressPtr: number, addressLen: number, fdsPtr: number, fdsCount: number, out: number) =>
      this.send(fd, ptr, len, flags, addressPtr, addressLen, fdsPtr, fdsCount, out),
    /** `flags`: 1 (`RECV_PEEK`), 2. At `out`: the bytes that came, the length of the sender's address and that of the whole datagram. */
    sock_recv: (fd: number, ptr: number, len: number, flags: number, addressPtr: number, cap: number, out: number) => this.receive(fd, ptr, len, flags, addressPtr, cap, 0, 0, out, false),
    /** The same with room for `fdsCap` descriptors, and at `out` then how many it got. Those without room, or that the process may not have, are lost, and the highest bit says so. `flags`: also `CLOEXEC`. */
    sock_recv_fds: (fd: number, ptr: number, len: number, flags: number, addressPtr: number, cap: number, fdsPtr: number, fdsCap: number, out: number) =>
      this.receive(fd, ptr, len, flags, addressPtr, cap, fdsPtr, fdsCap, out, true),
  }

  /** A new descriptor, its number at `out`, for something with a pipe of its own, both of whose ends it holds. An errno where there is no room. */
  private opens(out: number, flags: number, given: Partial<Endpoint> & Pick<Endpoint, 'kind'>): Endpoint | number {
    if (!this.valid(out, 4)) return FAULT
    const fd = this.table.free()
    if (fd < 0 || this.endpoints.size >= MAX_JOB_ENDPOINTS) return MFILE
    const ep = this.net.create(given.kind, { ...given, reads: this.host.scheduler.schedule.pipe(this.table.pid) })
    this.table.handles.set(fd, ep.id)
    if ((flags & FDFLAGS_NONBLOCK) !== 0) this.table.nonblock.add(fd)
    this.made(fd, flags)
    this.put(out, fd)
    return ep
  }

  private send(fd: number, ptr: number, len: number, flags: number, addressPtr: number, addressLen: number, fdsPtr: number, fdsCount: number, out: number): number {
    if (this.halted) return this.halt()
    const ep = this.socket(fd)
    if (typeof ep === 'number') return ep
    if (flags & ~DONT_WAIT || fdsCount < 0 || fdsCount > MAX_SCM_RIGHTS) return INVAL
    if (!this.valid(ptr, len) || !this.valid(fdsPtr, fdsCount * 4) || !this.valid(out, 4)) return FAULT
    if (fdsCount > 0 && ep.domain !== UNIX) return OPNOTSUPP
    const view = this.view(), fds: Passed<unknown>[] = []
    for (let i = 0; i < fdsCount; i++) {
      const sent = view.getInt32((fdsPtr >>> 0) + i * 4, true), handle = this.table.handles.get(sent), file = this.table.files.get(sent)
      if (handle !== undefined) fds.push({ handle })
      else if (file !== undefined) fds.push({ file })
      else return BADF
    }
    if (fdsCount > 0 && this.net.underWay + fdsCount > MAX_PASSED) return MFILE
    if (fdsCount > 0) this.host.charge(0, fdsCount)
    const bytes = this.host.memory().subarray(ptr >>> 0, (ptr >>> 0) + len)
    if (ep.type === STREAM) return addressLen !== 0 ? ISCONN : this.stream(ep, fd, [bytes], len, out, true, flags, fds)
    const to = addressLen === 0 ? undefined : this.address(ep, addressPtr, addressLen)
    return typeof to === 'number' ? to : this.sendDatagram(ep, fd, bytes, out, to, flags, fds)
  }

  private receive(fd: number, ptr: number, len: number, flags: number, addressPtr: number, cap: number, fdsPtr: number, fdsCap: number, out: number, counts: boolean): number {
    if (this.halted) return this.halt()
    const ep = this.socket(fd)
    if (typeof ep === 'number') return ep
    if (flags & ~(RECV_PEEK | DONT_WAIT | (counts ? CLOEXEC : 0)) || fdsCap < 0 || fdsCap > MAX_SCM_RIGHTS) return INVAL
    if (!this.valid(ptr, len) || !this.valid(addressPtr, cap) || !this.valid(fdsPtr, fdsCap * 4) || !this.valid(out, counts ? 16 : 12)) return FAULT
    const vectors = [this.host.memory().subarray(ptr >>> 0, (ptr >>> 0) + len)]
    let received = 0
    const came = (fds: readonly Passed<unknown>[]): void => { received = this.take(fds, fdsPtr, fdsCap, flags); if (received < fds.length) received += LOST }
    if (ep.type === DGRAM) {
      const rc = this.receiveDatagram(ep, fd, vectors, out, flags, (fds, from, length) => {
        came(fds)
        this.name(from, addressPtr, cap, (out >>> 0) + 4)
        this.put((out >>> 0) + 8, length)
      })
      if (rc !== 0) return rc
    } else {
      const rc = this.stream(ep, fd, vectors, len, out, false, flags, [], came)
      if (rc !== 0) return rc
      this.put((out >>> 0) + 4, 0)
      this.put((out >>> 0) + 8, this.view().getUint32(out >>> 0, true))
    }
    if (counts) this.put((out >>> 0) + 12, received)
    return this.settle(0)
  }

  /** Gives the process descriptors for `fds`, as many as there is room for, and says how many. */
  private take(fds: readonly Passed<unknown>[], ptr: number, cap: number, flags: number): number {
    if (fds.length === 0) return 0
    const { schedule } = this.host.scheduler
    this.host.charge(0, fds.length)
    let n = 0
    for (const fd of fds.slice(0, cap)) {
      const slot = this.table.free()
      if (slot < 0) break
      if ('handle' in fd) {
        const ep = this.endpoints.get(fd.handle)!
        ep.refs++
        this.table.handles.set(slot, ep.id)
        for (const end of endsOf(ep)) schedule.open(this.table.pid, end)
      } else this.table.files.set(slot, fd.file as F)
      this.made(slot, flags)
      this.put((ptr >>> 0) + n++ * 4, slot)
    }
    return n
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
