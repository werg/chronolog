/**
 * Memory that processes share (docs/WASI_PROCESSES.md, "Shared memory"). A process has a memory of its own, so what it shares is
 * the content of a file, which anonymous memory has too, and each map is a copy of it in the memory of a process. One process runs
 * at a time: what it has written there goes to the content when its turn is over, and what others have changed comes from it when
 * its next turn begins. So every process sees all that was written before, in the one order in which the turns were.
 *
 * Which bytes a process changed is found by comparing them with the content, 4 KiB at a time. What others changed is noted with
 * the map (`behind`), so a map that nobody writes to costs nothing.
 */
const ACCES = 2, BADF = 8, EXIST = 20, FAULT = 21, INVAL = 28, NOMEM = 48
export const MAP_BLOCK = 4096
/** Linux's `vm.max_map_count`. */
export const MAX_MAPS = 65_530
const READ_WRITE = 3, WRITE = 2

export interface SharedContent {
  readonly byteLength: number
  readInto(offset: number, out: Uint8Array): unknown
  /** Where `bytes`, which stand at `offset`, are not the content's, by blocks of 4 KiB: the ranges, as places in `bytes`. */
  changes?(offset: number, bytes: Uint8Array): readonly (readonly [from: number, to: number])[]
}
export interface SharedFile {
  readonly kind: string
  readonly writable: boolean
  readonly writeOnly?: true
  readonly content?: SharedContent
}

export interface SharedMap<F> {
  readonly addr: number
  readonly len: number
  readonly prot: number
  /** Where it begins in the content. */
  readonly offset: number
  readonly shared: F
  /** The content's number among those the job has mapped: the same in all processes, for those that wait at a word of it. */
  readonly region: number
  /** The bytes of the content that others may have changed since. */
  readonly behind?: readonly [from: number, to: number]
}

export interface SharedMapsHost<F> {
  readonly memory: () => Uint8Array
  readonly charge: (bytes: number) => void
  /** Writes to the file, by `written`: an errno. */
  readonly write: (file: F, offset: number, bytes: Uint8Array) => number
  /** A file of `size` zeros that no path has, or an errno. */
  readonly anonymous?: (size: number) => F | number
  /** The maps of each live process of the job. */
  readonly all: () => Iterable<Map<number, SharedMap<F>>>
}

const reach = <F>({ offset, len }: SharedMap<F>): number => offset + len
const wholeBlocks = (bytes: number): number => Math.ceil(bytes / MAP_BLOCK) * MAP_BLOCK

/** The shared memory of one process. */
export class SharedMaps<F extends SharedFile> {
  /** Where the map begins whose bytes are being written, which has them. */
  #from: number | undefined
  #giving = false

  constructor(readonly maps: Map<number, SharedMap<F>>, private readonly host: SharedMapsHost<F>) {}

  /**
   * Maps `len` bytes of the open file, or with `file` undefined new memory, at `addr`, which is the program's own. Where the process
   * shows this part of the file already, and may do there what it asks for, it hears `EXIST`, and the word at `addr` says where: what
   * it writes by one of its addresses it has to read by the other at once, and two copies would agree only at its next turn.
   */
  map(addr: number, len: number, prot: number, file: F | undefined, offset: number): number {
    const size = wholeBlocks(len)
    if (addr % MAP_BLOCK !== 0 || len <= 0 || (prot & ~7) !== 0 || offset % MAP_BLOCK !== 0) return INVAL
    if (addr + size > this.host.memory().length) return FAULT
    if (this.#within(addr, addr + size).length > 0) return INVAL
    if (this.maps.size >= MAX_MAPS) return NOMEM
    const shared = file ?? this.host.anonymous?.(size) ?? NOMEM
    if (typeof shared === 'number') return shared
    const { content } = shared
    if (content === undefined || shared.kind !== 'file') return BADF
    if (shared.writeOnly || ((prot & WRITE) !== 0 && !shared.writable)) return ACCES
    const same = [...this.maps.values()].find(map => map.shared.content === content && map.offset === offset && map.len >= size && (prot & READ_WRITE & ~map.prot) === 0)
    if (same !== undefined) {
      const memory = this.host.memory()
      new DataView(memory.buffer, memory.byteOffset + addr, 4).setUint32(0, same.addr, true)
      return EXIST
    }
    const rc = this.give(content)
    if (rc !== 0) return rc
    this.maps.set(addr, { addr, len: size, prot: prot & READ_WRITE, offset, shared, region: this.#region(content), behind: [offset, offset + size] })
    this.take()
    return 0
  }

  /** The map that begins at `addr` goes to `to`, `len` bytes long. */
  move(addr: number, to: number, len: number): number {
    const map = this.maps.get(addr), size = wholeBlocks(len)
    if (map === undefined || to % MAP_BLOCK !== 0 || len <= 0) return INVAL
    if (to + size > this.host.memory().length) return FAULT
    if (this.#within(to, to + size).some(other => other !== map)) return INVAL
    const rc = this.give(map.shared.content)
    if (rc !== 0) return rc
    this.maps.delete(addr)
    this.maps.set(to, { ...map, addr: to, len: size, behind: [map.offset, map.offset + size] })
    this.take()
    return 0
  }

  unmap(addr: number, len: number): number {
    const end = addr + wholeBlocks(len)
    if (addr % MAP_BLOCK !== 0 || len <= 0) return INVAL
    const rc = this.#giveOf(addr, end)
    for (const map of this.#cut(addr, end)) this.maps.delete(map.addr)
    return rc
  }

  protect(addr: number, len: number, prot: number): number {
    const end = addr + wholeBlocks(len)
    if (addr % MAP_BLOCK !== 0 || (prot & ~7) !== 0) return INVAL
    const within = this.#within(addr, end)
    if ((prot & WRITE) !== 0 && within.some(({ shared }) => !shared.writable)) return ACCES
    // What it wrote while it could stays written
    const rc = this.#giveOf(addr, end)
    if (rc !== 0) return rc
    for (const map of this.#cut(addr, end)) this.maps.set(map.addr, { ...map, prot: prot & READ_WRITE })
    return 0
  }

  sync(addr: number, len: number): number {
    const end = addr + wholeBlocks(len)
    if (addr % MAP_BLOCK !== 0) return INVAL
    const mapped = this.#within(addr, end).reduce((sum, map) => sum + Math.min(end, map.addr + map.len) - Math.max(addr, map.addr), 0)
    return mapped < end - addr ? NOMEM : this.#giveOf(addr, end)
  }

  /** What the word at `at` is known by to all who may wait for it: a place in shared memory, or in the process's own. */
  word(at: number): number | string {
    const map = this.maps.size === 0 ? undefined : this.#within(at, at + 1)[0]
    return map === undefined ? at : `${map.region}:${map.offset + at - map.addr}`
  }

  /**
   * What the process has written to its shared memory, or to that of `content` alone, goes to the content. An errno, where there is
   * no room for it.
   */
  give(content?: SharedContent): number {
    return this.#give(map => content === undefined || map.shared.content === content)
  }

  /** What others have written since comes into the process's memory. */
  take(): void {
    if (this.#giving) return
    for (const map of this.maps.values()) {
      if (map.behind === undefined) continue
      const { behind, ...upToDate } = map
      const from = Math.max(behind[0], map.offset), to = Math.min(behind[1], reach(map))
      this.maps.set(map.addr, upToDate)
      if (from >= to) continue
      this.host.charge(to - from)
      const at = map.addr - map.offset, bytes = this.host.memory().subarray(at + from, at + to)
      const { content } = map.shared, there = Math.max(0, Math.min(bytes.length, content!.byteLength - from))
      content!.readInto(from, bytes.subarray(0, there))
      bytes.fill(0, there)
    }
  }

  /** A call of the process reads `content`: with what it wrote to its shared memory before. An errno. */
  read(content: SharedContent): number { return this.maps.size === 0 ? 0 : this.give(content) }

  /** A call of the process has `write` put `length` bytes at `offset`, or give `content` another size: after what it wrote to its shared memory, and all who share it see it. An errno. */
  written(content: SharedContent, offset: number, length: number, write: () => void): number {
    const rc = this.read(content)
    if (rc !== 0) return rc
    const before = content.byteLength
    write()
    const after = content.byteLength
    let from = Infinity, to = -Infinity
    if (before !== after) { from = Math.min(before, after); to = Math.max(before, after) }
    if (length > 0) { from = Math.min(from, offset); to = Math.max(to, offset + length) }
    this.#changed(content, from, to)
    return 0
  }

  /** Notes that the bytes from `from` to `to` of `content` have changed, for each map that shows them. */
  #changed(content: SharedContent, from: number, to: number): void {
    for (const maps of this.host.all()) {
      if (maps.size === 0) continue
      for (const map of maps.values()) {
        if ((maps === this.maps && map.addr === this.#from) || map.shared.content !== content || from >= reach(map) || to <= map.offset) continue
        const [a, b] = map.behind ?? [from, to]
        maps.set(map.addr, { ...map, behind: [Math.min(a, from), Math.max(b, to)] })
      }
    }
    if (this.maps.size > 0) this.take()
  }

  #giveOf(from: number, to: number): number {
    const contents = new Set(this.#within(from, to).map(({ shared }) => shared.content))
    return contents.size === 0 ? 0 : this.#give(({ shared }) => contents.has(shared.content))
  }

  #give(which: (map: SharedMap<F>) => boolean): number {
    if (this.#giving || this.maps.size === 0) return 0
    const written = [...this.maps.values()].flatMap(map => {
      if ((map.prot & WRITE) === 0 || !which(map)) return []
      // A map never makes its file longer
      const shown = Math.min(map.len, map.shared.content!.byteLength - map.offset)
      return shown > 0 ? [{ map, shown }] : []
    })
    if (written.length === 0) return 0
    this.host.charge(written.reduce((sum, { shown }) => sum + shown, 0))
    const memory = this.host.memory()
    // All are found before any is written: two maps of one content may each have changed their part of it
    const changes = written.flatMap(({ map, shown }) => map.shared.content!.changes!(map.offset, memory.subarray(map.addr, map.addr + shown)).map(range => ({ map, range })))
    let failed = 0
    this.#giving = true
    try {
      for (const { map, range: [from, to] } of changes) {
        this.#from = map.addr
        const rc = this.host.write(map.shared, map.offset + from, memory.subarray(map.addr + from, map.addr + to))
        if (rc !== 0) failed = rc
      }
    } finally {
      this.#giving = false
      this.#from = undefined
    }
    this.take()
    return failed
  }

  #within(from: number, to: number): SharedMap<F>[] {
    return [...this.maps.values()].filter(({ addr, len }) => addr < to && addr + len > from)
  }

  /** Has maps end at `from` and `to`. Those in between. */
  #cut(from: number, to: number): SharedMap<F>[] {
    for (const at of [from, to]) for (const map of this.#within(at, at + 1)) {
      const before = at - map.addr
      if (before === 0) continue
      this.maps.set(map.addr, { ...map, len: before })
      this.maps.set(at, { ...map, addr: at, len: map.len - before, offset: map.offset + before })
    }
    return this.#within(from, to)
  }

  /** The number of `content`: the first that no other has, so that it follows from what is mapped alone. */
  #region(content: SharedContent): number {
    const taken = new Set<number>()
    for (const maps of this.host.all()) for (const { shared, region } of maps.values()) {
      if (shared.content === content) return region
      taken.add(region)
    }
    let free = 1
    while (taken.has(free)) free++
    return free
  }
}
