// The character devices of a run. None of the host's: nothing comes from outside, and `random` is the run's own.
import { sha256Sync, utf8 } from '@chronolog/canonical'

export const DEVICE_INODES: Readonly<Record<string, number>> = { chronolog: 27, full: 21, null: 22, random: 28, stderr: 23, stdin: 24, stdout: 25, urandom: 29, zero: 26 }
export const DEVICE_NAMES: readonly string[] = Object.keys(DEVICE_INODES).sort()
export const STDIO_DEVICE_FDS: ReadonlyMap<string, number> = new Map([['/dev/stdin', 0], ['/dev/stdout', 1], ['/dev/stderr', 2]])

/** The descriptor `/dev/fd/<n>` or a standard stream's name stands for, else undefined. */
export const namedDescriptor = (path: string): number | undefined =>
  STDIO_DEVICE_FDS.get(path) ?? (/^\/dev\/fd\/(?:0|[1-9][0-9]{0,4})$/u.test(path) ? Number(path.slice(8)) : undefined)

/** `/dev/null` and those like it: every open is a descriptor of its own, whose position stays at 0. */
export const isPlainDevice = (path: string): boolean => /^\/dev\/(?:full|null|u?random|zero)$/u.test(path)

/**
 * Whether a descriptor can be read (or written) at a position, as on Linux: 0, or why not. Files and plain devices can; pipes, sockets, terminals,
 * standard streams and `/dev/chronolog` have no positions, and a held place isn't open. `handle`: one of the schedule's own, a pipe or a socket.
 */
export function positionErrno(handle: boolean, entry: { kind: string; path: string; writable?: boolean; writeOnly?: boolean } | undefined, writing: boolean): number {
  if (handle) return 70
  if (entry === undefined || entry.kind === 'place') return 8
  if (entry.kind === 'dir' || entry.kind === 'preopen') return writing ? 8 : 31
  if (entry.kind !== 'file' && !isPlainDevice(entry.path)) return 70
  return (writing ? entry.writable !== true : entry.writeOnly === true) ? 8 : 0
}

/** What a read of a plain device into `parts` gives. The number of bytes. */
export function readDevice(path: string, parts: readonly Uint8Array[], random: (length: number) => Uint8Array): number {
  const total = path === '/dev/null' ? 0 : parts.reduce((sum, part) => sum + part.byteLength, 0)
  if (total === 0) return 0
  const bytes = path.endsWith('random') ? random(total) : undefined
  let at = 0
  for (const part of parts) {
    if (bytes === undefined) part.fill(0)
    else part.set(bytes.subarray(at, at += part.byteLength))
  }
  return total
}

/** How many blocks of `randomBytes` that many bytes take. */
export const randomBlocks = (length: number): number => Math.ceil(length / 32)

/** The bytes of a seed from its block `counter` on. The next ones begin at `counter + randomBlocks(length)`. */
export function randomBytes(seed: string, counter: number, length: number): Uint8Array {
  const out = new Uint8Array(length)
  for (let at = 0; at < length; at += 32) out.set(sha256Sync(utf8(`${seed}${counter++}`)).subarray(0, length - at), at)
  return out
}
