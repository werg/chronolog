// What a one-shot run keeps in its host's memory besides its programs' own, and how what a child
// did is taken back (`posix-processes-v1`, docs/WASI_PROCESSES.md, "Processes as POSIX programs expect").

/** Puts the state back as it was at the mark, or lets go of the mark. Marks end innermost first. */
export interface Mark {
  readonly undo: () => void
  readonly keep: () => void
}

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
 * The bytes a run's files, pipes, output and marks keep. `#most` is what they were
 * when last counted and all that was allocated since: only when that would pass the limit is
 * everything counted again (which the run pays for), small tables included. So the check is cheap, what a program lets go of is free again, and the
 * answer depends on what the run did alone. Buffers counted here are ones this runtime allocated.
 */
export class HeldMemory {
  #most = 0
  constructor(
    private readonly limit: number,
    /** The linear memories of the live processes, and what waiting ones start from. */
    private readonly processes: () => number,
    private readonly walk: HeldWalk,
    private readonly charge: (bytes: number) => void,
  ) {}

  /** Whether `bytes` more fit. */
  fits(bytes: number): boolean {
    const others = this.processes() + bytes
    if (others + this.#most <= this.limit) return true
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
    return others + held <= this.limit
  }

  /** `fits`, and if so they are held from now on. */
  take(bytes: number): boolean {
    if (bytes > 0 && !this.fits(bytes)) return false
    this.#most += bytes
    return true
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

type Undoable = UndoMap<unknown> | UndoSet
const ABSENT = Symbol('absent')

/**
 * The changes to maps and sets since each mark: for a key changed, what it held at the mark. A mark
 * copies nothing, and undoing one costs what was changed since.
 */
export class Journal {
  readonly #levels: Map<Undoable, Map<string, unknown>>[] = []
  constructor(private readonly note: (bytes: number) => void = () => {}) {}

  changing(target: Undoable, key: string): void {
    const level = this.#levels.at(-1)
    if (level !== undefined) this.#log(level, target, key, target.has(key) ? target.held(key) : ABSENT)
  }

  #log(level: Map<Undoable, Map<string, unknown>>, target: Undoable, key: string, before: unknown): void {
    let log = level.get(target)
    if (log === undefined) level.set(target, log = new Map<string, unknown>())
    if (log.has(key)) return
    log.set(key, before)
    this.note(ENTRY_BYTES + 2 * key.length)
  }

  mark(): Mark {
    this.#levels.push(new Map())
    return {
      undo: () => {
        for (const [target, log] of this.#levels.pop()!) for (const [key, before] of log) target.put(key, before === ABSENT ? undefined : before)
      },
      keep: () => {
        const level = this.#levels.pop()!, outer = this.#levels.at(-1)
        if (outer !== undefined) for (const [target, log] of level) for (const [key, before] of log) this.#log(outer, target, key, before)
      },
    }
  }

  /** What the marks keep: `value` reports the values. */
  walk(visit: HeldVisitor, value: (before: unknown) => void): void {
    for (const level of this.#levels) for (const log of level.values()) for (const [key, before] of log) {
      visit.bytes(ENTRY_BYTES + 2 * key.length)
      if (before !== ABSENT) value(before)
    }
  }
}

/** A map whose changes `journal` can take back. A value in it is replaced, never changed. */
export class UndoMap<V> extends Map<string, V> {
  readonly #journal: Journal
  constructor(journal: Journal) {
    super()
    this.#journal = journal
  }
  override set(key: string, value: V): this {
    this.#journal.changing(this, key)
    return super.set(key, value)
  }
  override delete(key: string): boolean {
    this.#journal.changing(this, key)
    return super.delete(key)
  }
  override clear(): void { for (const key of [...this.keys()]) this.delete(key) }
  held(key: string): unknown { return this.get(key) }
  /** Put back what `held` gave; undefined for no entry. */
  put(key: string, value: unknown): void {
    if (value === undefined) super.delete(key)
    else super.set(key, value as V)
  }
}

export class UndoSet extends Set<string> {
  readonly #journal: Journal
  constructor(journal: Journal) {
    super()
    this.#journal = journal
  }
  override add(key: string): this {
    this.#journal.changing(this, key)
    return super.add(key)
  }
  override delete(key: string): boolean {
    this.#journal.changing(this, key)
    return super.delete(key)
  }
  override clear(): void { for (const key of [...this]) this.delete(key) }
  held(_key: string): unknown { return true }
  put(key: string, value: unknown): void {
    if (value === undefined) super.delete(key)
    else super.add(key)
  }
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
