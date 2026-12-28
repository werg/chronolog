/** What the host calls of a program touch in its memory: for a worker that sends it along, and for pages that have to be there before a call begins. */
import { DYNAMIC_LINK_FUNCTIONS } from './wasm-dynamic-linking.js'

/** Where in a program's memory a call reads or writes, by its arguments. */
type Places = readonly (readonly [at: number, length: number])[]
/** `most`: of a list of buffers, no more than so many. */
type Touched = (args: readonly number[], memory: DataView, most?: number) => Places
const at = (i: number, length: number): Touched => args => [[args[i]!, length]]
const path = (...pairs: readonly number[]): Touched => args => pairs.map(i => [args[i]!, args[i + 1]!])
const all = (...parts: readonly Touched[]): Touched => (args, memory, most) => parts.flatMap(part => part(args, memory, most))
/** The list of words at an argument, whose number is the next one. */
const words = (i: number): Touched => args => [[args[i]!, args[i + 1]! * 4]]
const none: Touched = () => []
/** The list of buffers at argument 1, and the buffers. */
const buffers: Touched = (args, memory, most = Infinity) => {
  const list = args[1]! >>> 0, length = Math.min(args[2]! >>> 0, most) * 8, places: [number, number][] = [[list, length]]
  for (let i = list; i < list + length && i + 8 <= memory.byteLength; i += 8) places.push([memory.getUint32(i, true), memory.getUint32(i + 4, true)])
  return places
}

/**
 * The places in a program's memory that a call may read or write. A call that is not here may touch any of it:
 * those that programs make while they compute are here.
 */
const TOUCHED: Readonly<Record<string, Readonly<Record<string, Touched>>>> = {
  wasi_snapshot_preview1: {
    clock_res_get: at(1, 8), clock_time_get: at(2, 8), random_get: path(0), proc_exit: none, sched_yield: none,
    fd_read: all(buffers, at(3, 4)), fd_write: all(buffers, at(3, 4)), fd_pread: all(buffers, at(4, 4)), fd_pwrite: all(buffers, at(4, 4)),
    fd_close: none, fd_sync: none, fd_datasync: none, fd_advise: none, fd_allocate: none, fd_renumber: none, fd_seek: at(3, 8), fd_tell: at(1, 8),
    fd_fdstat_get: at(1, 24), fd_fdstat_set_flags: none, fd_prestat_get: at(1, 8), fd_prestat_dir_name: path(1), fd_readdir: all(path(1), at(4, 4)),
    fd_filestat_get: at(1, 64), fd_filestat_set_size: none, fd_filestat_set_times: none,
    path_open: all(path(2), at(8, 4)), path_filestat_get: all(path(2), at(4, 64)), path_filestat_set_times: path(2), path_create_directory: path(1),
    path_remove_directory: path(1), path_unlink_file: path(1), path_rename: path(1, 4), path_symlink: path(0, 3), path_readlink: all(path(1, 3), at(5, 4)),
    poll_oneoff: args => [[args[0]!, (args[2]! >>> 0) * 48], [args[1]!, (args[2]! >>> 0) * 32], [args[3]!, 4]],
  },
  // Made at home
  env: Object.fromEntries(Object.keys(DYNAMIC_LINK_FUNCTIONS).map(name => [name, none])),
  wasi_ext: {
    fd_stat: at(1, 68), path_stat: all(path(2), at(4, 68)), path_chmod: path(1), path_hold: all(path(2), at(4, 4)), fd_chmod: none, path_mkfifo: path(1), fifo_opened: none, pipe: at(0, 8), dup2: none, waitpid: args => [[args[1]!, args[0]! > 0 ? 4 : 8]], proc_ids: at(0, 8), proc_group: at(1, 8), setpgid: none, tty_group: at(1, 4), tty_set_group: none, tty_info: at(1, 8), tty_size_set: none, tty_control: none, watch_open: at(1, 4), watch_add: all(path(2), at(5, 4)), watch_remove: none, event_open: at(2, 4), sig_open: at(4, 4), epoll_open: at(1, 4), epoll_ctl: none,
    epoll_wait: args => [[args[1]!, Math.min(4096, Math.max(0, args[2]!)) * 16], [args[4]!, 4]], proc_kill: none, sig_catch: none, sig_mask: at(3, 8), sig_state: at(0, 16), fd_lock: none, fd_flags: at(2, 4), proc_chdir: path(1), proc_getcwd: all(path(0), at(2, 4)), proc_umask: at(1, 4), futex_wait: none, futex_wake: none, sig_next: at(0, 4),
    sock_accept: at(1, 4), sock_send: all(path(1), path(4), at(6, 4)), sock_recv: all(path(1), path(4), at(6, 12)),
    sock_send_fds: all(path(1), path(4), words(6), at(8, 4)), sock_recv_fds: all(path(1), path(4), words(6), at(8, 16)),
  },
}

/** The places that the call `module.name` may touch, or undefined: any. */
export const placesOf = (module: string, name: string): Touched | undefined => TOUCHED[module]?.[name]
/** The calls that touch the memory at places known before they begin. */
export const callsWithPlaces = (): readonly (readonly [module: string, name: string])[] =>
  Object.entries(TOUCHED).flatMap(([module, calls]) => Object.entries(calls).flatMap(([name, places]) => places === none ? [] : [[module, name] as const]))

/** `places` as they lie within a memory of `size` bytes, none twice. */
export function placesWithin(places: Places, size: number): [number, number][] {
  const sorted = places.map(([from, length]): [number, number] => [from >>> 0, Math.min(size, (from >>> 0) + (length >>> 0))])
    .filter(([from, to]) => from < to).sort((a, b) => a[0] - b[0])
  const out: [number, number][] = []
  for (const [from, to] of sorted) {
    const last = out.at(-1)
    if (last !== undefined && from <= last[1]) last[1] = Math.max(last[1], to)
    else out.push([from, to])
  }
  return out
}
