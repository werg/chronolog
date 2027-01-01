/**
 * What the process kernel keeps for eventfd, signalfd and epoll, and the texts of `/proc`. The rules are in `rust/kernel-parts`, for every host
 * and for proofs; this is how the hosts here call them. Errors are WASI's errnos, as numbers above 0. What each call costs stands with it there.
 */
import { compileWasmSync, instantiateShipped, unpack } from '@chronolog/canonical'
import { KERNEL_PARTS_WASM } from './kernel-parts-wasm.js'
import { shippedExports } from './shipped-exports.js'

interface Exports {
  readonly memory: WebAssembly.Memory
  input(size: number): number
  output(): number
  output_size(): number
  count_read(held: number, semaphore: number, room: number): number
  count_write(held: number, size: number): number
  count_ready(held: number): number
  signals_read(pending: number, low: number, high: number, room: number): number
  epoll_ring(): number
  epoll_open(description: number): number
  epoll_ctl(epoll: number, op: number, fd: number, target: number, waits: number, events: number, low: number, high: number): number
  epoll_nesting(epoll: number, target: number): number
  epoll_gone(description: number): number
  epoll_looked(epoll: number): number
  epoll_wait(epoll: number, max: number, count: number): number
  epoll_ready(epoll: number, count: number): number
  epoll_woken(description: number, of: number, waiting: number): number
  epoll_text(): void
  epoll_read(size: number): number
  epoll_descriptions(): void
  epoll_info(epoll: number): number
  proc_walk(size: number): number
  proc_names(size: number): number
  proc_text(size: number): number
  proc_nameless(size: number): number
}

/** What a description is to an epoll, and how it stands (`Side` in `ready.rs`). */
export const SIDE = { reader: 0, writer: 1, stream: 2, counter: 3, signals: 4 } as const
export interface Side {
  readonly kind: (typeof SIDE)[keyof typeof SIDE]
  readonly filled?: boolean
  readonly room?: boolean
  readonly ended?: boolean
  readonly closed?: boolean
  /** The other side broke the connection off, and nobody was told yet. */
  readonly broken?: boolean
  /** The last events at its pipe: numbers that `ring` gave. */
  readonly rang: { readonly came: number; readonly room: number; readonly shut: number }
}
/** A signal that is pending; what is not known of it is 0. */
export interface PendingSignal {
  readonly signal: number
  readonly code?: number
  readonly pid?: number
  readonly uid?: number
  readonly status?: number
  readonly user?: number
  readonly system?: number
}

export interface ProcPlace {
  readonly kind: 'directory' | 'link' | 'file'
  /** `top`, `self`, `thread-self`, `folder`, `job`; of a process `itself` or the name of its part; `descriptor` (in `fd`), `info` (in `fdinfo`) or `namespace`. */
  readonly what: string
  readonly pid?: number
  readonly thread?: number
  readonly number?: number
  readonly mode: number
  readonly inode: number
  /** What is left of the path behind a link. */
  readonly rest: string
}
/** The job for its files in `/proc`: nanoseconds, bytes and numbers as the reader sees them (`Job` in `proc.rs`). */
export interface ProcJob {
  readonly now: number, busy: number, began: number, memory: number, used: number, made: number, last: number, running: number, threads: number
  readonly system: string, host: string, release: string, version: string, machine: string
  /** 32 hexadecimal digits. */
  readonly bootId: string
  readonly limits: { readonly files: number, pipe: number, pid: number, backlog: number, inotifyQueue: number, inotifyInstances: number, inotifyWatches: number }
}
/** A thread or its process (`Process` in `proc.rs`). */
export interface ProcProcess {
  readonly pids: readonly number[], tids: readonly number[], groups: readonly number[], sessions: readonly number[]
  readonly parent: number
  readonly terminal?: readonly [number: number, foreground: number]
  readonly state: 'R' | 'S' | 'T' | 'Z'
  readonly threads: number
  readonly comm: string
  readonly memory: number, most: number, shared: number, limit: number, page: number
  readonly ran: number, children: number, began: number
  readonly own: bigint, pending: bigint, blocked: bigint, ignored: bigint, caught: bigint
  readonly umask: number, uid: number, gid: number, files: number, exit: number
}
export interface ProcDescriptor {
  readonly position: number
  readonly read?: boolean, write?: boolean, append?: boolean, nonblock?: boolean, cloexec?: boolean, directory?: boolean, pathOnly?: boolean
  readonly mount: number, inode: number
  readonly more?: { readonly counter: bigint; readonly semaphore: boolean; readonly id: number } | { readonly signals: bigint } | { readonly epoll: number }
}
export interface ProcMap {
  readonly start: number, end: number
  readonly write: boolean, shared: boolean
  readonly holders: number, offset: number, device: number, inode: number
  readonly path: string
}

type Field = string | number | bigint | boolean | undefined
let compiled: WebAssembly.Module | undefined
const encoder = new TextEncoder(), decoder = new TextDecoder('utf-8', { ignoreBOM: true })
const ROOM = 16_384
const KINDS = ['directory', 'link', 'file'] as const

/** The parts of one job's kernel: its epolls are in here. */
export class KernelParts {
  readonly #calls = shippedExports<Exports>('kernel-parts', instantiateShipped(compiled ??= compileWasmSync(unpack(KERNEL_PARTS_WASM), 'kernel-parts'), 'kernel-parts'))
  #room = 0
  #at = 0
  /** What the last epoll that was looked at has to know, until entries come or go. */
  #looked: { readonly epoll: number; readonly entries: number; readonly asked: readonly number[] } | undefined

  #input(size: number): DataView {
    if (size > this.#room || this.#room === 0) this.#at = this.#calls.input(this.#room = Math.max(ROOM, size)) >>> 0
    return new DataView(this.#calls.memory.buffer, this.#at, size)
  }
  #put(...parts: readonly Uint8Array[]): void {
    const size = parts.reduce((sum, part) => sum + part.byteLength, 0), { buffer, byteOffset } = this.#input(size), input = new Uint8Array(buffer, byteOffset, size)
    parts.reduce((at, part) => (input.set(part, at), at + part.byteLength), 0)
  }
  /** Lasts until the next call. */
  #said(): Uint8Array {
    const at = this.#calls.output() >>> 0
    return new Uint8Array(this.#calls.memory.buffer, at, this.#calls.output_size())
  }
  #words(): number[] {
    const { buffer, byteOffset, byteLength } = this.#said(), view = new DataView(buffer, byteOffset, byteLength)
    return Array.from({ length: byteLength >> 2 }, (_, n) => view.getUint32(4 * n, true))
  }
  #fields(fields: readonly Field[]): number {
    const bytes = encoder.encode(fields.map(field => `${typeof field === 'boolean' || field === undefined ? Number(field ?? 0) : field}\0`).join(''))
    this.#put(bytes)
    return bytes.byteLength
  }

  /** A read of an eventfd into `room` bytes, whose pipe holds `held` (8 bytes, or none for 0): what the reader gets, and what the pipe holds then. Or the errno, `AGAIN` where it may wait. */
  countRead(held: Uint8Array, semaphore: boolean, room: number): { readonly read: Uint8Array; readonly held: Uint8Array } | number {
    this.#put(held)
    const errno = this.#calls.count_read(held.byteLength, Number(semaphore), room)
    return errno < 0 ? -errno : { read: this.#said().slice(0, 8), held: this.#said().slice(8) }
  }
  /** What the pipe holds after a write, or the errno. */
  countWrite(held: Uint8Array, written: Uint8Array): Uint8Array | number {
    this.#put(held, written)
    const errno = this.#calls.count_write(held.byteLength, written.byteLength)
    return errno < 0 ? -errno : this.#said().slice()
  }
  /** `IN` and `OUT` as epoll has them, or the errno where no eventfd holds that. */
  countReady(held: Uint8Array): number {
    this.#put(held)
    return this.#calls.count_ready(held.byteLength)
  }

  /** What a signalfd reads into `room` bytes: its records, and which of the pending signals they took. Or the errno. */
  signalsRead(pending: readonly PendingSignal[], low: number, high: number, room: number): { readonly records: Uint8Array; readonly taken: readonly number[] } | number {
    const input = this.#input(pending.length * 32)
    pending.forEach((p, n) => {
      [p.signal, p.code, p.pid, p.uid, p.status, p.user, p.system, 0].forEach((word, at) => { input.setUint32(32 * n + 4 * at, (word ?? 0) >>> 0, true) })
    })
    const count = this.#calls.signals_read(pending.length, low, high, room)
    return count < 0 ? -count : { records: this.#said().slice(0, count * 128), taken: this.#words().slice(count * 32) }
  }

  /** The number of an event that happens now; 0 while no epoll is open. */
  ring(): number { return this.#calls.epoll_ring() }
  epollOpen(description: number): number { return 0 - this.#calls.epoll_open(description) }
  /** `epoll` and `target` are open descriptions, undefined where the descriptor leads nowhere. 0, or the errno. */
  epollCtl(epoll: number | undefined, op: number, fd: number, target: number | undefined, waits: boolean, events: number, low: number, high: number): number {
    this.#looked = undefined
    return 0 - this.#calls.epoll_ctl(epoll ?? -1, op, fd, target ?? -1, Number(waits), events, low, high)
  }
  /** How many entries `epollCtl` goes over. */
  epollNesting(epoll: number, target: number): number { return this.#calls.epoll_nesting(epoll, target) }
  /** An open description is gone, an epoll or what one watched: how many entries went with it. */
  gone(description: number): number {
    this.#looked = undefined
    return this.#calls.epoll_gone(description)
  }
  /** How many entries a wait at this epoll goes over. */
  epollLooked(epoll: number): number { return this.#look(epoll).entries }
  /** What it asks the state of, besides epolls. */
  epollAsks(epoll: number): readonly number[] { return this.#look(epoll).asked }
  #look(epoll: number): { readonly entries: number; readonly asked: readonly number[] } {
    if (this.#looked?.epoll === epoll) return this.#looked
    const entries = this.#calls.epoll_looked(epoll), looked = { epoll, entries, asked: this.#words() }
    this.#looked = looked
    return looked
  }
  /** `side` says how each description stands that is asked for. */
  #tell(epoll: number, side: (description: number) => Side): number {
    // All of them first: saying how an eventfd stands asks the parts, which takes their input
    const { asked } = this.#look(epoll), sides = asked.map(description => side(description))
    const { buffer, byteOffset } = this.#input(asked.length * 40)
    const words = new Uint32Array(buffer, byteOffset, asked.length * 10), numbers = new Float64Array(buffer, byteOffset, asked.length * 5)
    asked.forEach((description, n) => {
      const { kind, filled, room, ended, closed, broken, rang } = sides[n]!
      words[10 * n] = description
      words[10 * n + 1] = kind
      words[10 * n + 2] = Number(filled ?? 0) | Number(room ?? 0) << 1 | Number(ended ?? 0) << 2 | Number(closed ?? 0) << 3 | Number(broken ?? 0) << 4
      numbers[5 * n + 2] = rang.came
      numbers[5 * n + 3] = rang.room
      numbers[5 * n + 4] = rang.shut
    })
    return asked.length
  }
  /** `struct epoll_event`s of what is due, at most `max`; none where it has to wait. */
  epollWait(epoll: number, max: number, side: (description: number) => Side): Uint8Array {
    this.#calls.epoll_wait(epoll, max, this.#tell(epoll, side))
    return this.#said().slice()
  }
  /** What `poll` hears of an epoll. */
  epollReady(epoll: number, side: (description: number) => Side): number { return this.#calls.epoll_ready(epoll, this.#tell(epoll, side)) }
  /** Which of the epolls at which somebody waits have to look again after an event at this description, and over how many entries that went. `of`: 0 where a side closed or a signal came. */
  woken(description: number, of: number, waiting: readonly number[]): { readonly epolls: readonly number[]; readonly looked: number } {
    const input = this.#input(waiting.length * 4)
    waiting.forEach((epoll, n) => { input.setUint32(4 * n, epoll, true) })
    const looked = this.#calls.epoll_woken(description, of, waiting.length)
    return { epolls: this.#words(), looked }
  }
  /** As a checkpoint has them. */
  epolls(): string {
    this.#calls.epoll_text()
    return decoder.decode(this.#said())
  }
  /** False where that is no text of epolls. */
  readEpolls(text: string): boolean {
    const bytes = encoder.encode(text)
    this.#put(bytes)
    this.#looked = undefined
    return this.#calls.epoll_read(bytes.byteLength) === 0
  }
  /** All that is watched: a checkpoint has to have these descriptions. */
  watched(): readonly number[] {
    this.#calls.epoll_descriptions()
    return this.#words()
  }

  /** What `path` is, below `/proc`, or the errno. Whether there is such a process, thread or descriptor is the kernel's to say. */
  procWalk(path: string): ProcPlace | number {
    const kind = this.#calls.proc_walk(this.#fields([path]))
    if (kind < 0) return -kind
    const [what = '', pid = '', thread = '', number = '', mode, inode, rest = ''] = decoder.decode(this.#said()).split('\0')
    return {
      kind: KINDS[kind]!, what, mode: Number(mode), inode: Number(inode), rest,
      ...(pid === '' ? {} : { pid: Number(pid) }), ...(thread === '' ? {} : { thread: Number(thread) }), ...(number === '' ? {} : { number: Number(number) }),
    }
  }
  /** What a directory lists. `numbers`: the processes the reader sees, a process's threads, or its descriptors. */
  procNames(path: string, numbers: readonly number[] = []): (readonly [kind: ProcPlace['kind'], name: string])[] | number {
    const count = this.#calls.proc_names(this.#fields([path, ...numbers]))
    if (count < 0) return -count
    return decoder.decode(this.#said()).split('\0').slice(0, -1).map(name => [({ d: 'directory', l: 'link', f: 'file' } as const)[name[0] as 'd' | 'l' | 'f'], name.slice(1)])
  }
  #text(path: string, fields: readonly Field[]): Uint8Array {
    const errno = this.#calls.proc_text(this.#fields([path, ...fields]))
    if (errno < 0) throw new Error(`PROC_TEXT: ${path} (${-errno})`)
    return this.#said().slice()
  }
  procJob(path: string, j: ProcJob): Uint8Array {
    const { files, pipe, pid, backlog, inotifyQueue, inotifyInstances, inotifyWatches } = j.limits
    return this.#text(path, [j.now, j.busy, j.began, j.memory, j.used, j.made, j.last, j.running, j.threads, j.system, j.host, j.release, j.version, j.machine, j.bootId,
      files, pipe, pid, backlog, inotifyQueue, inotifyInstances, inotifyWatches])
  }
  /** `stat`, `statm`, `status` and `comm`. */
  procProcess(path: string, p: ProcProcess): Uint8Array {
    const all = (numbers: readonly number[]): Field[] => [numbers.length, ...numbers]
    return this.#text(path, [...all(p.pids), ...all(p.tids), ...all(p.groups), ...all(p.sessions), p.parent, ...(p.terminal === undefined ? [0] : [1, ...p.terminal]), p.state, p.threads, p.comm,
      p.memory, p.most, p.shared, p.limit, p.page, p.ran, p.children, p.began, p.own, p.pending, p.blocked, p.ignored, p.caught, p.umask, p.uid, p.gid, p.files, p.exit])
  }
  /** `account` (none or one text), `cmdline` and `environ`. */
  procList(path: string, texts: readonly string[]): Uint8Array { return this.#text(path, texts) }
  procDescriptor(path: string, d: ProcDescriptor): Uint8Array {
    const { more } = d
    return this.#text(path, [d.position, d.read, d.write, d.append, d.nonblock, d.cloexec, d.directory, d.pathOnly, d.mount, d.inode,
      ...(more === undefined ? [] : 'counter' in more ? ['counter', more.counter, more.semaphore, more.id] : 'signals' in more ? ['signals', more.signals] : ['epoll', more.epoll])])
  }
  /** `maps` and `smaps`. */
  procMaps(path: string, memory: number, page: number, maps: readonly ProcMap[]): Uint8Array {
    return this.#text(path, [memory, page, ...maps.flatMap(m => [m.start, m.end, m.write, m.shared, m.holders, m.offset, m.device, m.inode, m.path])])
  }
  /** `mounts` and `mountinfo`: names and places as a file view has them, `proc` for `/proc` itself. */
  procMounts(path: string, mounts: readonly { readonly at: string; readonly path: string; readonly readOnly: boolean }[]): Uint8Array {
    return this.#text(path, mounts.flatMap(({ at, path, readOnly }) => [at, path, readOnly]))
  }
  /** `uid_map` and `gid_map`. */
  procIds(path: string, ranges: readonly (readonly [inside: number, outside: number, count: number])[]): Uint8Array { return this.#text(path, ranges.flat()) }
  procSetgroups(path: string, allowed: boolean): Uint8Array { return this.#text(path, [allowed]) }
  procCgroup(path: string): Uint8Array { return this.#text(path, []) }
  /** What a link in `fd` or `ns` says that leads to no name. */
  procNameless(what: 'pipe' | 'socket' | 'counter' | 'signals' | 'epoll' | 'inotify' | 'ipc' | 'mnt' | 'net' | 'pid' | 'user' | 'uts', inode = 0): string {
    const errno = this.#calls.proc_nameless(this.#fields([what, inode]))
    if (errno < 0) throw new Error(`PROC_NAMELESS: ${what}`)
    return decoder.decode(this.#said())
  }
}
