/**
 * inotify (docs/WASI_PROCESSES.md, "Watching files"): a descriptor that reads what happens to files and directories. What the programs of a job do is
 * told where the host does it (`watchedCalls`), in the order of their turns. What others do to the drive a long-running job finds out at the start
 * of a step (`WatchedDrive`). Masks, records and their order are Linux's.
 */
import { decodeUtf8, joinBytes, utf8 } from '@chronolog/canonical'
import type { PipeEnd, ProcessSchedule } from './process-schedule.js'
import type { StoredContent } from './paged-file.js'
import { InvalidCheckpointError } from './sandbox-errors.js'
import { ENTRY_BYTES } from './wasi-held.js'

export const IN_ACCESS = 0x1, IN_MODIFY = 0x2, IN_ATTRIB = 0x4, IN_CLOSE_WRITE = 0x8, IN_CLOSE_NOWRITE = 0x10, IN_OPEN = 0x20, IN_MOVED_FROM = 0x40, IN_MOVED_TO = 0x80,
  IN_CREATE = 0x100, IN_DELETE = 0x200, IN_DELETE_SELF = 0x400, IN_MOVE_SELF = 0x800, IN_Q_OVERFLOW = 0x4000, IN_IGNORED = 0x8000, IN_ISDIR = 0x4000_0000
const ALL_EVENTS = 0xfff, IN_ONLYDIR = 0x0100_0000, IN_MASK_CREATE = 0x1000_0000, IN_MASK_ADD = 0x2000_0000, IN_ONESHOT = 0x8000_0000
/** The flag of `watch_open`, as preview 1 has it for descriptors. */
export const WATCH_NONBLOCK = 4
/** A flag of `watch_add`: a link itself is watched, not what it leads to. */
export const IN_DONT_FOLLOW = 0x0200_0000

/** The watches that a job may have. */
export const MAX_WATCHES = 20_000
/** The events that wait to be read from one descriptor. After them it reads one `IN_Q_OVERFLOW`. */
export const MAX_QUEUED_EVENTS = 16_384
const HEADER_BYTES = 16
const NOENT = 44, NOTDIR = 54, EXIST = 20, INVAL = 28, NOSPC = 51

interface Watch { readonly of: Watcher; readonly wd: number; path: string; mask: number }
/** What waits to be read: how many events, the last one, and whether some were lost after them. */
interface Queue { count: number; last: Uint8Array | null; lost: boolean }
interface Watcher {
  readonly id: number
  /** Its events, as they are read. The end that is written to is kept. */
  readonly pipe: number
  nextWd: number
  readonly watches: Map<number, Watch>
  queue?: Queue
}

/** The descriptors in a checkpoint. `list` has the watches: `[watcher, wd, mask, path]` of each. */
export interface StoredWatches {
  readonly nextId: number
  readonly cookie: number
  readonly open: readonly { readonly id: number; readonly pipe: number; readonly nextWd: number }[]
  readonly list?: StoredContent
}
type ListedWatch = readonly [watcher: number, wd: number, mask: number, path: string]

/** A list is as long as a tree has directories, and most steps leave it as it is. */
const lists = new Map<string, readonly ListedWatch[]>()
const MAX_KEPT_LISTS = 8
const listed = (key: string, read: () => Uint8Array): readonly ListedWatch[] => {
  const list = lists.get(key) ?? JSON.parse(decodeUtf8(read())) as readonly ListedWatch[]
  lists.delete(key)
  lists.set(key, list)
  if (lists.size > MAX_KEPT_LISTS) lists.delete(lists.keys().next().value!)
  return list
}
const contentKey = (content: StoredContent): string => 'ref' in content ? content.ref : content.pageRoot

export const parentPath = (path: string): string => path.slice(0, path.lastIndexOf('/')) || '/'

function record(wd: number, mask: number, cookie: number, name: string): Uint8Array {
  const text = utf8(name), bytes = new Uint8Array(HEADER_BYTES + (text.length === 0 ? 0 : (text.length + 16) & ~15)), view = new DataView(bytes.buffer)
  view.setInt32(0, wd, true)
  view.setUint32(4, mask, true)
  view.setUint32(8, cookie, true)
  view.setUint32(12, bytes.length - HEADER_BYTES, true)
  bytes.set(text, HEADER_BYTES)
  return bytes
}
/** The whole records that `bytes` begins with. */
function* records(bytes: Uint8Array): Generator<Uint8Array> {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  for (let at = 0; at + HEADER_BYTES <= bytes.length;) {
    const end = at + HEADER_BYTES + view.getUint32(at + 12, true)
    if (end > bytes.length) return
    yield bytes.subarray(at, end)
    at = end
  }
}
const same = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((byte, i) => byte === b[i])
const isLoss = (event: Uint8Array): boolean => (event[5]! & (IN_Q_OVERFLOW >> 8)) !== 0

/** The inotify descriptors of a job and what they watch. */
export class Watches {
  readonly #open = new Map<number, Watcher>()
  readonly #at = new Map<string, Watch[]>()
  #nextId = 1
  #cookie = 0
  #count = 0
  #kept: StoredContent | undefined
  #schedule!: ProcessSchedule
  /** Whether paths have come or gone since the list was kept, and which have come. */
  changed = false
  readonly added = new Set<Watch>()

  /** Whether anybody watches anything. Nothing is told otherwise. */
  get any(): boolean { return this.#count > 0 }
  has(id: number): boolean { return this.#open.has(id) }
  /** Whether there has been any descriptor: the numbers go on from there. */
  get used(): boolean { return this.#nextId > 1 }
  paths(): Iterable<string> { return this.#at.keys() }
  watched(path: string): boolean { return this.#at.has(path) }

  /** A new one, whose events come by `pipe`: its number. */
  open(pipe: number, schedule: ProcessSchedule): number {
    this.#schedule = schedule
    const id = this.#nextId++
    this.#open.set(id, { id, pipe, nextWd: 1, watches: new Map(), queue: { count: 0, last: null, lost: false } })
    return id
  }
  /** Its last descriptor is closed. The end of its pipe that was kept. */
  close(id: number): PipeEnd {
    const of = this.#open.get(id)!
    this.#open.delete(id)
    for (const watch of of.watches.values()) this.#forget(watch)
    return { pipe: of.pipe, end: 'write' }
  }

  /** Watches `path`, which is a `kind`: the number of the watch, or an errno below zero. */
  add(id: number, path: string, kind: string | null, mask: number): number {
    const of = this.#open.get(id)!, adds = (mask & IN_MASK_ADD) !== 0, creates = (mask & IN_MASK_CREATE) !== 0
    if ((mask & ALL_EVENTS) === 0 || (adds && creates)) return -INVAL
    if (kind === null) return -NOENT
    if ((mask & IN_ONLYDIR) !== 0 && kind !== 'dir') return -NOTDIR
    const known = this.#at.get(path)?.find(watch => watch.of === of), kept = (mask & (ALL_EVENTS | IN_ONESHOT)) >>> 0
    if (known !== undefined) {
      if (creates) return -EXIST
      known.mask = adds ? (known.mask | kept) >>> 0 : kept
      this.#kept = undefined
      return known.wd
    }
    if (this.#count >= MAX_WATCHES) return -NOSPC
    const watch: Watch = { of, wd: of.nextWd++, path, mask: kept }
    this.#has(watch)
    this.added.add(watch)
    this.changed = true
    this.#kept = undefined
    return watch.wd
  }
  /** Whether there was such a watch. */
  remove(id: number, wd: number): boolean {
    const watch = this.#open.get(id)!.watches.get(wd)
    if (watch !== undefined) this.#ends(watch)
    return watch !== undefined
  }

  #has(watch: Watch): void {
    const there = this.#at.get(watch.path)
    if (there === undefined) this.#at.set(watch.path, [watch])
    else there.push(watch)
    watch.of.watches.set(watch.wd, watch)
    this.#count++
  }
  #forget(watch: Watch): void {
    const left = this.#at.get(watch.path)!.filter(other => other !== watch)
    if (left.length === 0) this.#at.delete(watch.path)
    else this.#at.set(watch.path, left)
    watch.of.watches.delete(watch.wd)
    this.added.delete(watch)
    this.#count--
    this.changed = true
    this.#kept = undefined
  }
  #ends(watch: Watch): void {
    this.#forget(watch)
    this.#put(watch.of, watch.wd, IN_IGNORED, 0, '')
  }

  #put(of: Watcher, wd: number, mask: number, cookie: number, name: string): void {
    const event = record(wd, mask, cookie, name), queue = this.#queueOf(of)
    // Nobody misses the same thing told twice in a row
    if (queue.last !== null && same(queue.last, event)) return
    if (queue.count >= MAX_QUEUED_EVENTS) {
      if (queue.lost) return
      queue.lost = true
      queue.last = record(-1, IN_Q_OVERFLOW, 0, '')
    } else queue.last = event
    queue.count++
    this.#schedule.put(of.pipe, queue.last)
  }
  #waiting(of: Watcher, most = Infinity): Uint8Array {
    const parts: Uint8Array[] = []
    let size = 0
    for (const chunk of this.#schedule.chunks(of.pipe)) {
      if (size >= most) break
      const part = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk.byteLength)
      if (!(chunk instanceof Uint8Array)) chunk.readInto(part)
      parts.push(part)
      size += part.length
    }
    return parts.length === 1 ? parts[0]! : joinBytes(parts)
  }
  #queueOf(of: Watcher): Queue {
    if (of.queue === undefined) {
      const queue: Queue = { count: 0, last: null, lost: false }
      for (const event of records(this.#waiting(of))) {
        queue.count++
        queue.last = event
        queue.lost ||= isLoss(event)
      }
      of.queue = queue
    }
    return of.queue
  }

  /** What a read of `room` bytes takes: whole events. Empty: not even the first one fits. */
  whole(id: number, room: number): Uint8Array {
    const waiting = this.#waiting(this.#open.get(id)!, room)
    let size = 0
    for (const event of records(waiting)) {
      if (size + event.length > room) break
      size += event.length
    }
    return waiting.subarray(0, size)
  }
  /** Those are read. */
  took(id: number, events: Uint8Array): void {
    const queue = this.#queueOf(this.#open.get(id)!)
    for (const event of records(events)) {
      queue.count--
      if (isLoss(event)) queue.lost = false
    }
    if (queue.count === 0) queue.last = null
  }

  /** `bits` happened to `path`: those who watch it hear, and before them those who watch the directory that it is in. */
  tell(path: string, bits: number, dir = false): void {
    const mask = dir ? bits | IN_ISDIR : bits
    this.#name(path, mask)
    this.#self(path, bits, mask)
  }
  #name(path: string, mask: number, cookie = 0): void {
    if (path !== '/') this.#each(parentPath(path), mask, mask, cookie, path.slice(path.lastIndexOf('/') + 1))
  }
  #self(path: string, bits: number, mask = bits): void { this.#each(path, bits, mask, 0, '') }
  #each(path: string, bits: number, mask: number, cookie: number, name: string): void {
    for (const watch of this.#at.get(path) ?? []) {
      if ((watch.mask & bits & ALL_EVENTS) === 0) continue
      this.#put(watch.of, watch.wd, mask, cookie, name)
      if ((watch.mask & IN_ONESHOT) !== 0) this.#ends(watch)
    }
  }

  created(path: string, dir: boolean): void { this.#name(path, dir ? IN_CREATE | IN_ISDIR : IN_CREATE) }
  removed(path: string, dir: boolean): void {
    if (!dir) this.#self(path, IN_ATTRIB)
    this.#gone(path)
    this.#name(path, dir ? IN_DELETE | IN_ISDIR : IN_DELETE)
  }
  #gone(path: string): void {
    this.#self(path, IN_DELETE_SELF)
    for (const watch of this.#at.get(path) ?? []) this.#ends(watch)
  }
  /** What was at `from` is at `to`, in the place of a file or directory where `over` says so. Who watches it or something below it goes on there. */
  moved(from: string, to: string, dir: boolean, over: 'dir' | 'file' | null): void {
    const flag = dir ? IN_ISDIR : 0, cookie = this.#cookie = this.#cookie % 0xffff_ffff + 1
    this.#name(from, IN_MOVED_FROM | flag, cookie)
    this.#name(to, IN_MOVED_TO | flag, cookie)
    if (over !== null) this.#self(to, IN_ATTRIB, over === 'dir' ? IN_ATTRIB | IN_ISDIR : IN_ATTRIB)
    this.#self(from, IN_MOVE_SELF)
    if (over !== null) this.#gone(to)
    const below = [...this.#at].filter(([path]) => path === from || path.startsWith(`${from}/`))
    for (const [path] of below) this.#at.delete(path)
    for (const [path, watches] of below) {
      const now = to + path.slice(from.length)
      for (const watch of watches) watch.path = now
      this.#at.set(now, [...this.#at.get(now) ?? [], ...watches])
    }
    if (below.length > 0) this.#kept = undefined
  }

  /** `save` keeps a list that is not kept yet, `link` one that is. */
  snapshot(save: (list: Uint8Array) => StoredContent, link: (list: StoredContent) => void): StoredWatches {
    if (this.any && this.#kept === undefined) {
      const list = [...this.#open.values()].flatMap(({ id, watches }) => [...watches.values()].map(({ wd, mask, path }): ListedWatch => [id, wd, mask, path]))
      this.#kept = save(utf8(JSON.stringify(list)))
    } else if (this.any) link(this.#kept!)
    return { nextId: this.#nextId, cookie: this.#cookie, open: [...this.#open.values()].map(({ id, pipe, nextWd }) => ({ id, pipe, nextWd })), ...(this.any ? { list: this.#kept! } : {}) }
  }
  /** `allowed`: whether the job may still look at a path. A narrowed fork may not at some, whose watches end. */
  restore({ nextId, cookie, open, list }: StoredWatches, load: (list: StoredContent) => Uint8Array, schedule: ProcessSchedule, allowed: (path: string) => boolean): void {
    this.#schedule = schedule
    this.#nextId = nextId
    this.#cookie = cookie
    for (const { id, pipe, nextWd } of open) {
      if (!schedule.state(pipe).writers) throw new InvalidCheckpointError()
      this.#open.set(id, { id, pipe, nextWd, watches: new Map() })
      schedule.feed(pipe, 'news')
    }
    const kept = list === undefined ? [] : listed(contentKey(list), () => load(list))
    if (kept.length > MAX_WATCHES || kept.some(([id]) => !this.#open.has(id))) throw new InvalidCheckpointError()
    for (const [id, wd, mask, path] of kept) this.#has({ of: this.#open.get(id)!, wd, path, mask })
    this.#kept = list
    for (const { watches } of this.#open.values()) for (const watch of [...watches.values()]) if (!allowed(watch.path)) this.#ends(watch)
  }

  /** The bytes that they take, for the bound on a one-shot run. */
  get held(): number {
    let bytes = ENTRY_BYTES * this.#open.size
    for (const [path, watches] of this.#at) bytes += watches.length * (ENTRY_BYTES + 2 * path.length)
    return bytes
  }
}

/** An open file as the calls below see it. */
interface WatchedFile { readonly kind: string; readonly path: string; readonly writable: boolean; readonly detached?: boolean }
/** How a host finds what its calls name. It pays nothing here: the call has. */
export interface WatchedHost {
  readonly watches: Watches
  /** Where a path of a call leads; the call has answered 0, or is about to be made. */
  readonly at: (dirFd: number, ptr: number, len: number, follow: boolean) => string | number
  readonly kind: (path: string) => string | null | undefined
  readonly file: (fd: number) => WatchedFile | undefined
  readonly word: (ptr: number) => number
}

type Call = (...args: never[]) => unknown
/** `calls` of preview 1 and `wasi_ext` on files, which tell those who watch what they have done. Without a watch they are the calls themselves. */
export function watchedCalls(calls: WebAssembly.ModuleImports, host: WatchedHost): WebAssembly.ModuleImports {
  const { watches, at, kind, file, word } = host, own = calls as Record<string, Call>
  /** `before` looks at what there is, and gives what to tell once the call has done its work. */
  const telling = <A extends unknown[]>(name: string, before: (...args: A) => (() => void) | undefined): WebAssembly.ModuleImports => {
    const call = own[name] as ((...args: A) => unknown) | undefined
    return call === undefined ? {} : { [name]: (...args: A): unknown => {
      const tell = watches.any ? before(...args) : undefined, rc = call(...args)
      if (rc === 0) tell?.()
      return rc
    } }
  }
  /** Something about the file or directory open as `fd`. */
  const ofFd = (fd: number, bits: number, moved?: number) => (): void => {
    const open = file(fd)
    if (open === undefined || open.detached === true || (open.kind !== 'file' && open.kind !== 'dir') || (moved !== undefined && word(moved) === 0)) return
    watches.tell(open.path, bits, open.kind === 'dir')
  }
  const ofPath = (path: string | number, tell: (path: string, was: string | null) => void) => {
    const was = typeof path === 'string' ? kind(path) ?? null : null
    return typeof path === 'string' ? (): void => { tell(path, was) } : undefined
  }
  const reads = (out: number) => (...args: (number | bigint)[]) => ofFd(args[0] as number, IN_ACCESS, args[out] as number)
  const writes = (out: number) => (...args: (number | bigint)[]) => ofFd(args[0] as number, IN_MODIFY, args[out] as number)
  const attributes = (path: string, was: string | null): void => { watches.tell(path, IN_ATTRIB, was === 'dir') }
  const creates = (path: string): void => { watches.created(path, false) }
  return {
    ...calls,
    ...telling('fd_read', reads(3)), ...telling('fd_pread', reads(4)), ...telling('fd_write', writes(3)), ...telling('fd_pwrite', writes(4)),
    ...telling('fd_readdir', (fd: number) => ofFd(fd, IN_ACCESS)),
    ...telling('fd_filestat_set_size', (fd: number) => ofFd(fd, IN_MODIFY)), ...telling('fd_allocate', (fd: number) => ofFd(fd, IN_MODIFY)),
    ...telling('fd_filestat_set_times', (fd: number) => ofFd(fd, IN_ATTRIB)), ...telling('fd_chmod', (fd: number) => ofFd(fd, IN_ATTRIB)),
    ...telling('path_filestat_set_times', (dirFd: number, lookup: number, ptr: number, len: number) => ofPath(at(dirFd, ptr, len, (lookup & 1) !== 0), attributes)),
    ...telling('path_chmod', (dirFd: number, ptr: number, len: number) => ofPath(at(dirFd, ptr, len, true), attributes)),
    ...telling('path_open', (dirFd: number, lookup: number, ptr: number, len: number, oflags: number, _rights: bigint, _inheriting: bigint, _flags: number, out: number) =>
      ofPath(at(dirFd, ptr, len, (lookup & 1) !== 0 && (oflags & 5) !== 5), (path, was) => {
        const open = file(word(out))
        // Neither a device nor a pipe
        if (open?.path !== path || (open.kind !== 'file' && open.kind !== 'dir')) return
        if (was === null) watches.created(path, false)
        watches.tell(path, IN_OPEN, open.kind === 'dir')
        if (was !== null && (oflags & 8) !== 0) watches.tell(path, IN_MODIFY)
      })),
    ...telling('path_create_directory', (dirFd: number, ptr: number, len: number) => ofPath(at(dirFd, ptr, len, false), path => { watches.created(path, true) })),
    ...telling('path_symlink', (_target: number, _length: number, dirFd: number, ptr: number, len: number) => ofPath(at(dirFd, ptr, len, false), creates)),
    ...telling('path_mkfifo', (dirFd: number, ptr: number, len: number) => ofPath(at(dirFd, ptr, len, false), creates)),
    ...telling('path_unlink_file', (dirFd: number, ptr: number, len: number) => ofPath(at(dirFd, ptr, len, false), path => { watches.removed(path, false) })),
    ...telling('path_remove_directory', (dirFd: number, ptr: number, len: number) => ofPath(at(dirFd, ptr, len, false), path => { watches.removed(path, true) })),
    ...telling('path_rename', (oldFd: number, oldPtr: number, oldLen: number, newFd: number, newPtr: number, newLen: number) => {
      const to = at(newFd, newPtr, newLen, false), over = typeof to === 'string' ? kind(to) ?? null : null
      return ofPath(at(oldFd, oldPtr, oldLen, false), (from, was) => {
        if (typeof to === 'string' && from !== to) watches.moved(from, to, was === 'dir', over === null ? null : over === 'dir' ? 'dir' : 'file')
      })
    }),
  }
}
