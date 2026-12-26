// What a one-shot run keeps in its host's memory besides its programs' own
// (`posix-processes-v1`, docs/WASI_PROCESSES.md, "Processes as POSIX programs expect").

/** What a visited holder reports: a buffer it alone or with others keeps (counted once), or bytes of its own. */
export interface HeldVisitor {
  readonly buffer: (bytes: Uint8Array) => void
  readonly bytes: (count: number) => void
  /** Whether `holder`, which more than one may hold, has not been visited. */
  readonly first: (holder: object) => boolean
}
export type HeldWalk = (visit: HeldVisitor) => void

/** What a map entry takes besides its key and value, and a file, directory or link besides its content: rounded up. */
export const ENTRY_BYTES = 256, NODE_BYTES = 1024
/** The same for a value inside a JSON document. */
const JSON_ENTRY_BYTES = 32
/** What walking one holder costs, in the bytes a host call processes for the same fuel. */
const WALKED_BYTES = 1024

/**
 * The bytes a run's files, pipes and output keep. `#most` is what they were
 * when last counted and all that was allocated since: only when that would pass the limit is
 * everything counted again (which the run pays for), small tables included. So the check is cheap, what a program lets go of is free again, and the
 * answer depends on what the run did alone. Buffers counted here are ones this runtime allocated.
 */
export class HeldMemory {
  #most = 0
  constructor(
    private readonly limit: number,
    private readonly walk: HeldWalk,
    private readonly charge: (bytes: number) => void,
  ) {}

  /** Whether `bytes` more fit. */
  fits(bytes: number): boolean {
    if (bytes + this.#most <= this.limit) return true
    const buffers = new Map<ArrayBufferLike, number>(), holders = new Set<object>()
    let held = 0, walked = 0
    this.walk({
      buffer: ({ buffer }) => { walked++; buffers.set(buffer, buffer.byteLength) },
      bytes: count => { walked++; held += count },
      first: holder => holders.size < holders.add(holder).size,
    })
    for (const size of buffers.values()) held += size
    this.#most = held
    this.charge(walked * WALKED_BYTES)
    return bytes + held <= this.limit
  }

  /** `fits`, and if so they are held from now on. */
  take(bytes: number): boolean {
    if (bytes > 0 && !this.fits(bytes)) return false
    this.#most += bytes
    return true
  }

  /** What takes the count back to where it is now, with what was charged for it (`FuelMeter.mark`). */
  mark(): () => void {
    const most = this.#most
    return () => { this.#most = most }
  }

  /** Count bytes that are held whatever the limit. */
  note(bytes: number): void { this.#most += bytes }
}

/** What a parsed JSON value takes: its entries, its texts at two bytes a character, and `NODE_BYTES` for the whole. */
export function jsonBytes(value: unknown): number {
  let bytes = NODE_BYTES
  const left: unknown[] = [value]
  while (left.length > 0) {
    const item = left.pop()
    if (typeof item === 'string') bytes += JSON_ENTRY_BYTES + 2 * item.length
    else if (typeof item !== 'object' || item === null) bytes += JSON_ENTRY_BYTES
    else if (Array.isArray(item)) {
      bytes += 2 * JSON_ENTRY_BYTES
      for (const inner of item) left.push(inner)
    } else {
      bytes += 2 * JSON_ENTRY_BYTES
      for (const [key, inner] of Object.entries(item)) {
        bytes += JSON_ENTRY_BYTES + 2 * key.length
        left.push(inner)
      }
    }
  }
  return bytes
}

export type OutputStream = 'stdout' | 'stderr'

/** What was written to the standard streams: up to `limit` bytes of each, and how many there were. */
export class CapturedOutput {
  readonly #streams = {
    stdout: { buffer: new Uint8Array(0), used: 0, length: 0 },
    stderr: { buffer: new Uint8Array(0), used: 0, length: 0 },
  }
  constructor(private readonly limit: number) {}

  #size(stream: OutputStream, bytes: number): number {
    const { buffer, used, length } = this.#streams[stream]
    if (length + bytes > this.limit || used + bytes <= buffer.byteLength) return buffer.byteLength
    return Math.min(this.limit, Math.max(256, 2 * buffer.byteLength, used + bytes))
  }

  /** The bytes a write of `bytes` allocates past a stream's first 4 KiB, which a program at its limit has to say so. */
  grows(stream: OutputStream, bytes: number): number {
    const size = this.#size(stream, bytes)
    return size <= 4096 || size === this.#streams[stream].buffer.byteLength ? 0 : size
  }

  /** `length`: what `chunk` stands for, when it is less than all of it. */
  write(stream: OutputStream, chunk: Uint8Array, length = chunk.byteLength): void {
    const to = this.#streams[stream]
    if (to.length + chunk.byteLength <= this.limit) {
      const size = this.#size(stream, chunk.byteLength)
      if (size !== to.buffer.byteLength) {
        const next = new Uint8Array(size)
        next.set(to.buffer.subarray(0, to.used))
        to.buffer = next
      }
      to.buffer.set(chunk, to.used)
      to.used += chunk.byteLength
    }
    to.length += length
  }

  bytes(stream: OutputStream): Uint8Array { return this.#streams[stream].buffer.subarray(0, this.#streams[stream].used) }
  length(stream: OutputStream): number { return this.#streams[stream].length }

  walk(visit: HeldVisitor): void {
    for (const { buffer } of Object.values(this.#streams)) visit.buffer(buffer)
  }
}
