// `/proc` of a job, as one of its processes sees it (docs/WASI_PROCESSES.md, "/proc"). Which names there are and what the texts say is in
// `rust/kernel-parts` (`proc.rs`); here is where each value comes from, the same for one-shot runs and long-running jobs: the schedule, and what each process has.
import type { KernelParts, ProcDescriptor, ProcPlace, ProcProcess } from './kernel-parts.js'
import { PROCESS_PIPE_CAPACITY, type ProcessSchedule } from './process-schedule.js'
import { type ExtDescriptors, type FileDescription, JOB_LIMITS } from './wasi-ext.js'
import { MAX_QUEUED_EVENTS, MAX_WATCHES } from './wasi-watch.js'

/** What a process was started with. */
export interface ProcessLaunch {
  readonly args: readonly string[]
  readonly env: Readonly<Record<string, string>>
  /** Where its program is. The first process of a run has none: it is the command by its first argument's name, if there is one (`commandPath`). */
  readonly exe?: string
}

/** Where a package's command is. */
export const commandPath = (command: string): string => `/bin/${command}`

export interface ProcNode {
  readonly kind: 'dir' | 'file' | 'symlink'
  readonly ino: number
  readonly size: number
  readonly mode: number
  readonly updatedAtMs: 0
  readonly readOnly: true
  /** Its file system has inodes of its own. */
  readonly dev: 2
  /** Where a link leads that is followed, which for one in `fd` is not what it says (`says`). */
  readonly target?: string
}

/** The job of the process that looks, whose calls the host answers. */
export interface ProcJobHost<F extends FileDescription> {
  readonly table: ExtDescriptors<F>
  readonly schedule: ProcessSchedule
  readonly parts: KernelParts
  readonly tables: () => Iterable<ExtDescriptors<F>>
  readonly launchOf: (pid: number) => ProcessLaunch | undefined
  readonly isCommand: (name: string) => boolean
  /** The account that the process writes for, where a job tells accounts apart (docs/WASI_PROCESSES.md, "Whose writes a step sends"). Whoever asks learns it. */
  readonly account?: (pid: number) => string | undefined
  /** The bytes that the memory of the process has now. */
  readonly memory: () => number
  /** The most that a process may have. */
  readonly memoryLimit: number
  /** Nanoseconds since the job began, and how many of them something ran; when that was, in ms since 1970; and 32 digits that no other job has. Whoever asks learns them. */
  readonly clock: () => { readonly now: bigint; readonly busy: bigint }
  readonly beganMs: () => number
  readonly bootId: () => string
  /** Whether a file is the job's terminal. */
  readonly isTerminal: (file: F) => boolean
  /** What is mounted where, for the process. */
  readonly mounts: () => readonly { readonly at: string; readonly path: string; readonly readOnly: boolean }[]
  /** Nothing in `/proc` is in what a proof is of: refuses there. The directory itself is the same in every run. */
  readonly halts?: ((what: string) => void) | undefined
}
/** What everybody has who has no view of files of their own. */
export const ALL_MOUNTS = [{ at: '/', path: '/', readOnly: false }, { at: '/proc', path: 'proc', readOnly: false }] as const

const PAGE = 65_536
const HOST_NAME = 'chronolog-wasm', RELEASE = '6.8.0', VERSION = '#1 Chronolog'
const ID = 1000

export const isProc = (path: string): boolean => path === '/proc' || path.startsWith('/proc/')
const nameOf = (path: string): string => path.slice(path.lastIndexOf('/') + 1)

/** What the files of a run ask of it. */
export type ProcTree = Pick<ProcFs<FileDescription>, 'stat' | 'says' | 'readdir' | 'read'>

export class ProcFs<F extends FileDescription> {
  constructor(private readonly host: ProcJobHost<F>) {}

  #tableOf(pid: number): ExtDescriptors<F> | undefined {
    for (const table of this.host.tables()) if (table.pid === pid) return table
    return undefined
  }
  /** What `path` is, with `self` in it left as the link that it is. Null where nothing is. */
  #at(path: string): ProcPlace | null {
    const { schedule, parts, halts } = this.host
    if (path !== '/proc') halts?.('/proc')
    const at = parts.procWalk(path.slice(6))
    if (typeof at === 'number' || at.rest !== '') return null
    if (at.pid === undefined) return at
    if (schedule.about(at.pid, at.thread) === undefined) return null
    return at.number === undefined || this.#descriptors(at.pid).includes(at.number) ? at : null
  }
  #descriptors(pid: number): number[] {
    const table = this.#tableOf(pid)
    return table === undefined ? [] : [...table.files.keys(), ...table.handles.keys()].sort((a, b) => a - b)
  }

  stat(path: string): ProcNode | null {
    const at = this.#at(path)
    if (at === null) return null
    const node = { ino: at.inode, size: 0, updatedAtMs: 0, readOnly: true, dev: 2 } as const
    if (at.kind !== 'link') return { ...node, kind: at.kind === 'directory' ? 'dir' : 'file', mode: at.mode }
    const target = this.#leads(at)
    // Of a process that has ended nothing is there to lead to
    return target === null ? null : { ...node, kind: 'symlink', mode: at.what === 'descriptor' ? this.#modeOf(at) : at.mode, target }
  }

  #exeOf(pid: number): string | undefined {
    const launch = this.host.launchOf(pid), command = nameOf(launch?.args[0] ?? '')
    return launch?.exe ?? (this.host.isCommand(command) ? commandPath(command) : undefined)
  }
  /** Where a link leads that a path goes through. */
  #leads(at: ProcPlace): string | null {
    const { table, schedule } = this.host, pid = at.pid ?? table.pid
    if (at.what === 'self') return `/proc/${pid}`
    if (at.what === 'thread-self') return `/proc/${pid}/task/${schedule.thread ?? pid}`
    if (at.pid === undefined) return `/proc/${pid}/mounts`
    if (at.what === 'root') return '/'
    if (at.what === 'exe') return this.#exeOf(pid) ?? null
    const its = this.#tableOf(pid)
    if (its === undefined) return null
    if (at.what === 'cwd') return its.cwd.name ?? its.cwd.path
    if (at.what !== 'descriptor') return `/proc/${pid}/ns/${this.#says(at)!}`
    const file = its.files.get(at.number!)
    if (file !== undefined && file.detached !== true && (file.kind === 'file' || file.kind === 'dir' || file.kind === 'preopen' || (file.kind === 'place' && file.of !== 'symlink'))) return file.name ?? file.path
    // One's own that no path leads to is had again by its number
    return pid === table.pid ? `/dev/fd/${at.number!}` : `/proc/${pid}/fd/${this.#says(at)!}`
  }
  /** What `readlink` answers, as Linux writes it. Null where there is no link. */
  says(path: string): string | null {
    const at = this.#at(path)
    return at?.kind === 'link' ? this.#says(at) : null
  }
  #says(at: ProcPlace): string | null {
    const { parts, table, schedule, isTerminal } = this.host, pid = at.pid ?? table.pid
    if (at.what === 'self') return String(pid)
    if (at.what === 'thread-self') return `${pid}/task/${schedule.thread ?? pid}`
    if (at.pid === undefined) return 'self/mounts'
    // All processes of a job are in the same ones
    if (at.what === 'namespace') return parts.procNameless(NAMESPACES[at.inode % 2 ** 24]!, 1)
    const gone = (path: string, detached: boolean | undefined): string => detached === true ? `${path} (deleted)` : path
    const its = this.#tableOf(pid)
    if (at.what === 'cwd') return its === undefined ? null : gone(its.cwd.name ?? its.cwd.path, its.cwd.detached)
    if (at.what !== 'descriptor') return at.what === 'root' ? '/' : this.#exeOf(pid) ?? null
    const file = its?.files.get(at.number!)
    if (file !== undefined) return ['stdin', 'stdout', 'stderr'].includes(file.kind) ? isTerminal(file) ? '/dev/tty' : parts.procNameless('pipe', 0) : gone(file.name ?? file.path, file.detached)
    const ep = its?.net.endpoints.get(its.handles.get(at.number!) ?? -1)
    if (ep === undefined) return null
    if (ep.pty !== undefined) return ep.master === true ? '/dev/ptmx' : `/dev/pts/${ep.pty}`
    if (ep.fifo !== undefined && ep.fifo !== '') return ep.fifo
    if (ep.exchange !== undefined) return '/dev/http'
    if (ep.watch !== undefined) return parts.procNameless('inotify')
    if (ep.epoll === true) return parts.procNameless('epoll')
    if (ep.counter !== undefined) return parts.procNameless('counter')
    if (ep.signals !== undefined) return parts.procNameless('signals')
    return ep.kind === 'socket' ? parts.procNameless('socket', ep.id) : parts.procNameless('pipe', ep.reads ?? ep.writes ?? ep.id)
  }
  #how(at: ProcPlace): ProcDescriptor {
    const its = this.#tableOf(at.pid!)!, fd = at.number!, file = its.files.get(fd), open = { cloexec: its.cloexec.has(fd), nonblock: its.nonblock.has(fd), mount: 1, inode: 0 }
    if (file !== undefined) {
      const directory = file.kind === 'dir' || file.kind === 'preopen'
      return { ...open, position: file.offset ?? 0, read: file.writeOnly !== true, write: file.writable && !directory, append: file.append === true, directory }
    }
    const ep = its.net.endpoints.get(its.handles.get(fd)!)!, { counter, signals } = ep
    return { ...open, position: 0, read: ep.kind !== 'write', write: ep.kind !== 'read',
      ...(counter !== undefined ? { more: { counter: this.#countOf(its.pid, ep.reads!), semaphore: counter === 'one', id: ep.id } }
        : signals !== undefined ? { more: { signals: BigInt(signals.low >>> 0) | BigInt(signals.high >>> 0) << 32n } } : ep.epoll === true ? { more: { epoll: ep.id } } : {}) }
  }
  /** The count of an eventfd, which its pipe holds. */
  #countOf(pid: number, pipe: number): bigint {
    const held = this.host.schedule.read(pid, pipe, 8, false, true)
    return held === null || held.length < 8 ? 0n : new DataView(held.buffer, held.byteOffset, 8).getBigUint64(0, true)
  }
  #modeOf(at: ProcPlace): number {
    const { read, write } = this.#how(at)
    return 0o100 | (read === true ? 0o400 : 0) | (write === true ? 0o200 : 0)
  }

  /** The names in the directory `path`; null where none is. What it costs goes by how many there are. */
  readdir(path: string): { readonly name: string; readonly kind: 'dir' | 'file' | 'symlink'; readonly ino: number }[] | null {
    this.host.halts?.('/proc')
    const at = this.#at(path)
    if (at?.kind !== 'directory') return null
    const { schedule, parts } = this.host, below = path.slice(6)
    const numbers = at.what === 'top' ? schedule.pids : at.what === 'task' ? schedule.threadsOf(at.pid!) : at.what === 'fd' || at.what === 'fdinfo' ? this.#descriptors(at.pid!) : []
    const names = parts.procNames(below, numbers)
    if (typeof names === 'number') return null
    return names.map(([kind, name]) => {
      const there = parts.procWalk(below === '' ? name : `${below}/${name}`)
      return { name, kind: kind === 'directory' ? 'dir' as const : kind === 'link' ? 'symlink' as const : 'file' as const, ino: typeof there === 'number' ? at.inode : there.inode }
    })
  }

  /** The text of the file `path`, as it is now; null where there is no file. */
  read(path: string): Uint8Array | null {
    const at = this.#at(path)
    if (at?.kind !== 'file') return null
    const { parts, schedule, launchOf, mounts, account } = this.host, below = path.slice(6)
    if (at.pid === undefined) return this.#job(below)
    const its = this.#tableOf(at.pid)
    switch (at.what) {
      case 'stat': case 'statm': case 'status': case 'comm': return parts.procProcess(below, this.#process(at.pid, at.thread ?? at.pid))
      case 'account': { const who = its === undefined ? undefined : account?.(at.pid); return parts.procList(below, who === undefined ? [] : [who]) }
      // One that has ended has neither
      case 'cmdline': return parts.procList(below, its === undefined ? [] : launchOf(at.pid)?.args ?? [])
      case 'environ': return parts.procList(below, its === undefined ? [] : Object.entries(launchOf(at.pid)?.env ?? {}).sort(([a], [b]) => a < b ? -1 : 1).map(([name, value]) => `${name}=${value}`))
      case 'maps': case 'smaps': return its === undefined ? new Uint8Array(0) : this.#maps(below, its)
      case 'mounts': case 'mountinfo': return parts.procMounts(below, mounts())
      case 'uid_map': case 'gid_map': return parts.procIds(below, [[0, 0, 4_294_967_295]])
      case 'setgroups': return parts.procSetgroups(below, true)
      case 'cgroup': return parts.procCgroup(below)
      case 'info': return parts.procDescriptor(below, this.#how(at))
      default: throw new Error(`PROC_FILE:${at.what}:${schedule.pids.length}`)
    }
  }

  #job(below: string): Uint8Array {
    const { parts, schedule, clock, beganMs, bootId } = this.host, { now, busy } = below === 'uptime' || below === 'stat' ? clock() : { now: 0n, busy: 0n }
    return parts.procJob(below, {
      now: Number(now), busy: Number(busy), memory: schedule.limits.memory, used: Math.min(schedule.memory, schedule.limits.memory),
      // Only who reads these learns when the job began, and by which operation: a start that looks at neither is the same for all
      began: below === 'stat' ? Math.floor(beganMs() / 1000) : 0, bootId: below.endsWith('/boot_id') ? bootId() : '0'.repeat(32),
      made: schedule.nextPid - 1, last: schedule.nextPid - 1, running: 1 + schedule.ready.length, threads: schedule.pids.reduce((sum, pid) => sum + schedule.threadsOf(pid).length, 0),
      system: 'Linux', host: HOST_NAME, release: RELEASE, version: VERSION, machine: 'wasm32',
      limits: { files: JOB_LIMITS.files, pipe: PROCESS_PIPE_CAPACITY, pid: JOB_LIMITS.pid, backlog: JOB_LIMITS.backlog, inotifyQueue: MAX_QUEUED_EVENTS, inotifyInstances: JOB_LIMITS.files, inotifyWatches: MAX_WATCHES },
    })
  }

  #process(pid: number, tid: number): ProcProcess {
    const { schedule, table, memory, memoryLimit, launchOf } = this.host, about = schedule.about(pid, tid)!, its = this.#tableOf(pid), launch = launchOf(pid)
    const terminal = its?.net.ttyOf(about.session), has = pid === table.pid ? memory() : about.memory, uid = Number(launch?.env.UID ?? ID), { signals } = its ?? {}
    return {
      pids: [pid], tids: [tid], groups: [about.group], sessions: [about.session], parent: about.parent, ...(terminal === undefined ? {} : { terminal }),
      state: about.state, threads: about.threads, comm: nameOf(launch?.args[0] ?? ''),
      memory: has, most: has, shared: [...its?.maps.values() ?? []].reduce((sum, map) => sum + map.len, 0), limit: memoryLimit, page: PAGE,
      // How long each has run is not kept, nor when it began
      ran: 0, children: 0, began: 0,
      own: 0n, pending: signals?.waiting ?? 0n, blocked: signals?.blockedBy(tid) ?? 0n, ignored: signals?.ignored ?? 0n, caught: signals?.caught ?? 0n,
      umask: its?.umask ?? 0, uid: Number.isSafeInteger(uid) && uid >= 0 ? uid : ID, gid: Number(launch?.env.GID ?? uid) || 0, files: JOB_LIMITS.files,
      exit: about.end === null ? 0 : about.end.signal ?? about.end.exitCode << 8,
    }
  }

  #maps(below: string, its: ExtDescriptors<F>): Uint8Array {
    const { parts, schedule, table, memory, tables } = this.host, all = [...tables()], maps = [...its.maps.values()].sort((a, b) => a.addr - b.addr)
    const size = maps.reduce((most, { addr, len }) => Math.max(most, addr + len), its === table ? memory() : schedule.about(its.pid)!.memory)
    return parts.procMaps(below, size, PAGE, maps.map(({ addr, len, prot, offset, shared, region }) => ({
      start: addr, end: addr + len, write: (prot & 2) !== 0, shared: true, holders: all.filter(other => [...other.maps.values()].some(map => map.region === region)).length,
      offset, device: 1, inode: 0, path: shared.detached === true ? '' : shared.name ?? shared.path,
    })))
  }
}
const NAMESPACES = ['ipc', 'mnt', 'net', 'pid', 'user', 'uts'] as const
