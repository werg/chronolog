// SPDX-License-Identifier: MIT
// Shared POSIX/Plan 9 VFS router & `/dev/chronolog` dispatcher used by BOTH one-shot runs
// (`wasi-proc-v3.ts`) and resident continuation processes (`wasi-proc-v3-quantum.ts`).
//
// Guarantees 100% behavioral parity between one-shot commands (`ls`, `rg`, `tendril-build`) and
// interactive/resident processes (`python3`, `sqlite3`, `nano`, `js`) across `/src`, `/db`, `/www`,
// `/proc`, `/sys`, and `/dev/chronolog` with zero duplicated logic.

import type { JsonValue } from '@chronolog/protocol'
import {
  CHRONOLOG_DEVICE_UNAUTHORIZED, sqlTopicQuery,
  type ChronologDeviceReply, type ChronologDeviceRequest,
} from './wasi-chronolog-device.js'
import type { ChronologFs, ChronologFsStat, ControlFile } from './wasi-chronolog-fs.js'
import type { PagedFile, StoredFile } from './paged-file.js'

export const SQL_TOPIC_RE = /^db(\/[A-Za-z0-9_.-]+)?$/u
export const SOURCE_TOPIC_RE = /^source(\/[A-Za-z0-9_.-]+)?$/u

const ERRNO_EXIST = 20
const ERRNO_ISDIR = 31
const ERRNO_NOENT = 44
const ERRNO_NOTDIR = 54
const ERRNO_ROFS = 69
const ERRNO_NOSPC = 51

const FILETYPE_UNKNOWN = 0
const FILETYPE_CHARACTER_DEVICE = 2
const FILETYPE_DIRECTORY = 3
const FILETYPE_REGULAR_FILE = 4
const FILETYPE_SYMBOLIC_LINK = 7

export interface WasiFilestatLike {
  /** The file system; 1 where none is said. */
  readonly dev?: number
  readonly kind: 'file' | 'dir' | 'symlink' | 'device'
  readonly ino?: number
  readonly mode?: number
  readonly size?: number
  readonly updatedAtMs?: number
  readonly mtimeNs?: bigint
}

/** The bits of a mode that say what a file is, and what they are for a FIFO: an empty file with these. */
export const MODE_TYPE = 0o170000, MODE_FIFO = 0o010000
export const isFifo = (entry: { readonly kind: string; readonly mode?: number | null } | null | undefined): boolean =>
  entry?.kind === 'file' && ((entry.mode ?? 0) & MODE_TYPE) === MODE_FIFO

export type FileKind = 'file' | 'dir' | 'symlink' | 'device'
/** Map a POSIX/Chronolog entry kind to its WASI `filetype` byte. Preview 1 has none for a FIFO. */
export function wasiFileType(kind: FileKind, mode?: number): number {
  if (isFifo({ kind, ...(mode === undefined ? {} : { mode }) })) return FILETYPE_UNKNOWN
  return kind === 'device' ? FILETYPE_CHARACTER_DEVICE
    : kind === 'dir' ? FILETYPE_DIRECTORY
    : kind === 'symlink' ? FILETYPE_SYMBOLIC_LINK
    : FILETYPE_REGULAR_FILE
}

/** Write a canonical 64-byte WASI `filestat` record into guest linear memory (shared by one-shot & resident runtimes). */
export function writeWasiFilestat(mem: Uint8Array, view: DataView, outPtr: number, st: WasiFilestatLike): void {
  const p = outPtr >>> 0
  mem.fill(0, p, p + 64)
  view.setBigUint64(p, BigInt(st.dev ?? 1), true)
  view.setBigUint64(p + 8, BigInt(st.ino ?? 10), true) // ino
  view.setUint8(p + 16, wasiFileType(st.kind, st.mode))
  view.setBigUint64(p + 24, 1n, true) // nlink
  view.setBigUint64(p + 32, BigInt(st.size ?? 0), true) // size
  const ns = st.mtimeNs ?? BigInt(st.updatedAtMs ?? 0) * 1_000_000n
  view.setBigUint64(p + 40, ns, true) // atime (noatime -> updatedAtMs)
  view.setBigUint64(p + 48, ns, true) // mtime
  view.setBigUint64(p + 56, ns, true) // ctime
}

interface ControlFd {
  readonly content?: PagedFile
  readonly control?: ControlFile
  offset: number
}

/**
 * Send what was written to a control file since it last was: that empties it, so nothing is sent
 * twice. What this step has no room for (NOSPC) it keeps, for the next sync.
 */
export function flushChronologControlFd(entry: ControlFd, send: (control: ControlFile, bytes: Uint8Array) => number): number {
  if (entry.control === undefined || !entry.content?.byteLength) return 0
  const bytes = entry.content.bytes()
  const rc = send(entry.control, bytes)
  if (rc !== ERRNO_NOSPC) {
    entry.content.truncate(0)
    entry.offset = 0
  }
  return rc
}

/** Normalize a POSIX absolute path (collapsing `.`, `..`, and repeated `/`); null on NUL bytes or overlong segments. */
export function normalizePosixPath(raw: string, opts?: { readonly rejectBackslash?: boolean }): string | null {
  if (typeof raw !== 'string' || raw.includes('\0') || (opts?.rejectBackslash && raw.includes('\\'))) return null
  const out: string[] = []
  for (const part of raw.split('/')) {
    if (part === '' || part === '.') continue
    if (part === '..') { out.pop(); continue }
    if (part.length > 255) return null
    out.push(part)
  }
  return '/' + out.join('/')
}

/** The errno of a path that `normalizePosixPath` refuses: `EINVAL` for a zero character in it, or `ENAMETOOLONG`. */
export const unnameable = (path: string): number => path.includes('\0') ? 28 : 37

export interface ChronologDeviceHost {
  readonly askTopic: (topic: string, query: JsonValue) => { readonly value?: JsonValue; readonly error?: string }
  readonly canWrite: (topic: string) => boolean
  readonly stageWrite: (topic: string, command: string, args: Record<string, JsonValue>) => string | null
  readonly handleHttp?: (request: Readonly<Record<string, JsonValue>>) => ChronologDeviceReply
  readonly handleLink?: (request: Readonly<Record<string, JsonValue>>) => ChronologDeviceReply
}

/** Whether a path, as a program wrote it, names a directory by its form: it ends in `/` or `/.`, or is `.`. */
export const namesDirectory = (path: string): boolean => /(?:^|\/)\.?$/u.test(path)

/**
 * `..` steps out of a directory that is there, so none is taken away unseen: `directory` answers
 * where the directory before each one is, or the errno. The path with every `..` taken, or that errno.
 */
export function leaveDirectories(path: string, directory: (before: string) => string | number): string | number {
  const parts = path.split('/')
  for (let up = parts.indexOf('..'); up > 0; up = parts.indexOf('..')) {
    const left = directory(parts.slice(0, up).join('/') || '/')
    if (typeof left === 'number') return left
    const parent = left.slice(0, left.lastIndexOf('/')).split('/')
    parts.splice(0, up + 1, ...(parent.length > 1 ? parent : ['']))
  }
  return parts.join('/') || '/'
}

/**
 * Unified `/dev/chronolog` request dispatcher shared by one-shot and resident WASI runtimes.
 * Handles `sql_query`, `sql_exec`, `source_query`, `source_push`, `topic_write`, `log_query`,
 * and (in resident processes) `http` and `link`.
 */
export function dispatchChronologDevice(req: ChronologDeviceRequest, host: ChronologDeviceHost): ChronologDeviceReply {
  if (req.call === 'link') {
    return host.handleLink ? host.handleLink(req.request as Readonly<Record<string, JsonValue>>) : { error: 'chronolog:unavailable' }
  }
  if (req.call === 'http') {
    return host.handleHttp ? host.handleHttp(req.request as Readonly<Record<string, JsonValue>>) : { error: 'chronolog:unavailable' }
  }
  if (req.call === 'topic_write') {
    if (!host.canWrite(req.topic)) return { error: CHRONOLOG_DEVICE_UNAUTHORIZED }
    const body = req.request as Record<string, JsonValue>
    if (typeof body.command !== 'string' || !body.command) return { error: 'chronolog:invalid_request' }
    const rawArgs = body.arguments
    const args = (rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs) ? rawArgs : {}) as Record<string, JsonValue>
    const err = host.stageWrite(req.topic, body.command, args)
    return err !== null ? { error: err } : { value: null }
  }
  if (req.call === 'source_push') {
    if (!SOURCE_TOPIC_RE.test(req.topic)) return { error: 'source:invalid_topic' }
    if (!host.canWrite(req.topic)) return { error: CHRONOLOG_DEVICE_UNAUTHORIZED }
    const body = req.request as Record<string, JsonValue>
    const action = typeof body.action === 'string' && body.action.length > 0 ? body.action : 'push'
    const rawArgs = body.arguments !== undefined ? body.arguments : body
    const args = (rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs) ? { ...rawArgs } : {}) as Record<string, JsonValue>
    const err = host.stageWrite(req.topic, action, args)
    return err !== null ? { error: err } : { value: null }
  }
  if (req.call === 'sql_exec') {
    if (!SQL_TOPIC_RE.test(req.topic)) return { error: 'db:invalid_topic' }
    if (!host.canWrite(req.topic)) return { error: CHRONOLOG_DEVICE_UNAUTHORIZED }
    const err = host.stageWrite(req.topic, 'exec', { ...(req.request as Record<string, JsonValue>) })
    return err !== null ? { error: err } : { value: null }
  }
  if (req.call === 'source_query') {
    if (!SOURCE_TOPIC_RE.test(req.topic)) return { error: 'source:invalid_topic' }
    const ans = host.askTopic(req.topic, req.request)
    if (ans.error === 'PROC_LOG_QUERY_DISABLED') return { error: CHRONOLOG_DEVICE_UNAUTHORIZED }
    return ans.error !== undefined ? { error: ans.error } : { value: ans.value ?? null }
  }
  if (req.call === 'sql_query' && !SQL_TOPIC_RE.test(req.topic)) return { error: 'db:invalid_topic' }
  const ans = host.askTopic(req.topic, req.call === 'sql_query' ? sqlTopicQuery(req.request as { sql?: string }) : req.request)
  if (ans.error === 'PROC_LOG_QUERY_DISABLED') return { error: CHRONOLOG_DEVICE_UNAUTHORIZED }
  return ans.error !== undefined ? { error: ans.error } : { value: ans.value ?? null }
}

export type ChronologOpenResult =
  | { readonly ok: false; readonly errno: number }
  | {
    readonly ok: true
    readonly kind: 'file' | 'dir'
    readonly writable: boolean
    /** A file's content: bytes, or what is read in place. */
    readonly content: Uint8Array | StoredFile
    readonly control?: ControlFile
    readonly stat: ChronologFsStat
  }

/** The content of a virtual file: bytes the host made, or what is read in place. */
export function chronologFileContent(node: ChronologFsStat): Uint8Array | StoredFile {
  return node.reader ?? node.bytes ?? new Uint8Array(0)
}

/** The descriptor by which a program's libc reaches every absolute path. */
const ROOT_FD = 3, ROOT = { path: '/' }
interface Opened { readonly kind: string; readonly path: string; readonly of?: FileKind }
/** Whether paths are looked up from this one: a directory that is open, or that `path_hold` holds. */
export const isDirectory = (file: Opened | undefined): boolean => file?.kind === 'dir' || (file?.kind === 'place' && file.of === 'dir')
/**
 * Whether `fd` is the root directory to a libc that looks for it: also where the program closed the number or put a file or a
 * pipe there. It doesn't know that its libc holds one, and the next `open`, its own or a child's, would find no path at all.
 */
export const isRoot = (files: ReadonlyMap<number, Opened>, fd: number): boolean => {
  const file = files.get(fd)
  return file?.kind === 'preopen' || (fd === ROOT_FD && !isDirectory(file))
}
/** A directory that a process holds without a descriptor: a rename moves it, and once it was removed (`detached`) nothing is found from it. */
export interface Directory { path: string; /** The name by which the process came there, where its view has it elsewhere. */ name?: string; detached?: true }
type Held = (Opened & { readonly name?: string; readonly detached?: boolean }) | undefined
/** What `path_readlink` without a path reads by what `path_hold` holds: a link, and all else is `NOENT`. */
export const heldLink = (file: Held, pathLen: number): string | number | undefined =>
  pathLen !== 0 || file?.kind !== 'place' ? undefined : file.of === 'symlink' && file.detached !== true ? file.path : 44
/** Where a descriptor's own name leads when it is opened, or the errno: what is only held is opened by its path. Undefined where the description is shared. */
export const heldPath = (file: Held): string | number | undefined =>
  file?.kind !== 'place' ? undefined : file.of === 'symlink' ? 32 : file.detached === true ? 44 : file.name ?? file.path
/** In place of a descriptor: the directory of the process, as on Linux. */
export const AT_FDCWD = -100
/** The directory that a path begins from in a call with `fd`: `cwd` is that of the process. */
export const baseDirectory = (files: ReadonlyMap<number, Opened & { readonly detached?: boolean }>, fd: number, cwd?: Directory): { readonly path: string; readonly name?: string; readonly detached?: boolean } | undefined =>
  fd === AT_FDCWD ? cwd : isRoot(files, fd) ? ROOT : isDirectory(files.get(fd)) ? files.get(fd) : undefined

const ALL_RIGHTS = 0x1fff_ffffn, RIGHT_FD_READ = 0x2n, RIGHT_FD_WRITE = 0x40n
/** Whether `path_open` with these rights opens to read (`opensToWrite`): then it counts as read. */
export const opensToRead = (rights: bigint): boolean => rights === 0n || (rights & RIGHT_FD_READ) !== 0n
/** Whether `path_open` with these rights opens to write. Without any, it is a caller that does not use rights. */
export const opensToWrite = (rights: bigint): boolean => rights === 0n || (rights & RIGHT_FD_WRITE) !== 0n
/** The rights `fd_fdstat_get` tells of: every one, but a file opened to read has not the one to write, nor the other way round. */
export const descriptorRights = (entry: { readonly kind: string; readonly writable: boolean; readonly writeOnly?: true }): bigint =>
  entry.kind === 'place' ? 0n : entry.kind !== 'file' ? ALL_RIGHTS : ALL_RIGHTS & ~(entry.writable ? 0n : RIGHT_FD_WRITE) & ~(entry.writeOnly ? RIGHT_FD_READ : 0n)
/** The rights that what is opened from `fd` may have: those of a file that lies on the root directory's number say nothing about other files. */
export const openingRights = (files: ReadonlyMap<number, Opened & Parameters<typeof descriptorRights>[0]>, fd: number): bigint =>
  isRoot(files, fd) || files.get(fd)!.kind === 'place' ? ALL_RIGHTS : descriptorRights(files.get(fd)!)

/**
 * Shared `path_open` semantics for the unified Chronolog virtual mounts (`/src`, `/db`, `/www`,
 * `/proc`, `/sys`), enforcing identical `O_CREAT`, `O_EXCL`, `O_DIRECTORY`, `O_TRUNC`, and Plan 9
 * control-file buffering across one-shot and resident processes.
 */
export function openChronologVirtualPath(
  fs: ChronologFs,
  full: string,
  oflags: number,
): ChronologOpenResult {
  const creat = (oflags & 1) !== 0
  const directory = (oflags & 2) !== 0
  const exclusive = (oflags & 4) !== 0
  const trunc = (oflags & 8) !== 0

  let node = fs.stat(full)
  if (node !== null && creat && exclusive) return { ok: false, errno: ERRNO_EXIST }
  if (node === null) {
    if (!creat || directory) return { ok: false, errno: ERRNO_NOENT }
    const rc = fs.writeFile(full, new Uint8Array(0))
    if (rc !== 0) return { ok: false, errno: rc }
    node = fs.stat(full)
  }
  if (node === null) return { ok: false, errno: ERRNO_NOENT }
  if (directory && node.kind !== 'dir') return { ok: false, errno: ERRNO_NOTDIR }
  if (node.kind === 'dir' && (creat || trunc)) return { ok: false, errno: ERRNO_ISDIR }
  if (trunc && node.readOnly) return { ok: false, errno: ERRNO_ROFS }

  const isControl = node.control !== undefined
  const content = trunc || isControl ? new Uint8Array(0) : chronologFileContent(node)
  if (trunc && !isControl && node.kind === 'file') {
    const rc = fs.writeFile(full, new Uint8Array(0))
    if (rc !== 0) return { ok: false, errno: rc }
  }
  return {
    ok: true,
    kind: node.kind,
    writable: !node.readOnly && node.kind === 'file',
    content,
    ...(isControl ? { control: node.control } : {}),
    stat: node,
  }
}
