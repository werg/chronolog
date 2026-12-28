/** Runs the modules: an instance for each program, nodes out of `Nodes`, calls from one to the next. */
import { compressInto } from './compress.ts'
import { INNER, LEAF, Nodes } from './tree.ts'

export const HOST_HASH = 1, HOST_NODES = 2, MEMO = 4, ROOTS = 8, UNCHECKED = 16, APART = 32
export const NO = 0, YES = 1, LACKS = 2
export const WHY = ['', 'not signed', 'removed', 'no power', 'condition', 'no topic', 'below', 'fuel', 'message'] as const

interface Exports {
  readonly memory: WebAssembly.Memory
  input(): number; output(): number; counts(): number; set_mode(mode: number): void; forget(): void; take(len: number): void; fresh(): bigint
  commit(len: number): number; nothing(len: number): number; spin(n: number): number; again(): number; step(len: number): number
  admit_only(len: number): number; settle_only(len: number, back: number): number; down(): number; back(): number
}
const LACK_WORDS = 17

/** How the host brings what a call lacks: the one node, or all from there down the way it asked for. */
export type Bring = 'node' | 'path'

export class Machine {
  readonly x: Exports
  readonly #in: number
  readonly #out: number
  u8!: Uint8Array
  u32!: Uint32Array
  /** The program below it. */
  below: Machine | null = null
  /** Calls made again because something was lacking, and nodes brought that way. */
  rounds = 0
  brought = 0
  asked = 0
  constructor(module: WebAssembly.Module, readonly nodes: Nodes, readonly mode: number, readonly bring: Bring = 'path') {
    const instance = new WebAssembly.Instance(module, { chronolog_proc: {
      cas_get: (digest: number, out: number): number => {
        this.asked++
        this.#views()
        const { words } = nodes, at = nodes.find(this.u32, digest >> 2)
        if (at === 0) return 0
        const bytes = words[at + 8]!, n = (bytes + 3) >> 2, to = out >> 2, u32 = this.u32
        for (let i = 0; i < n; i++) u32[to + i] = words[at + 9 + i]!
        return bytes
      },
      sha256: (cv: number, block: number, out: number, how: number): number => { this.#views(); compressInto(this.u32, cv >> 2, block >> 2, out >> 2, how & 255, how >>> 8); return 0 },
      topic_write: (at: number, len: number, out: number): number => {
        const below = this.below!
        this.#views()
        const n = below.callFrom(this.u8, at, len)
        this.u8.set(below.u8.subarray(below.#out, below.#out + n), out)
        return n
      },
    } })
    this.x = instance.exports as unknown as Exports
    if ('__chronolog_fuel' in this.x) (this.x['__chronolog_fuel'] as WebAssembly.Global).value = 1n << 60n
    this.#in = this.x.input()
    this.#out = this.x.output()
    this.x.set_mode(mode)
    this.x.forget()
    this.#views()
  }
  #views(): void {
    if (this.u8?.buffer === this.x.memory.buffer) return
    this.u8 = new Uint8Array(this.x.memory.buffer)
    this.u32 = new Uint32Array(this.x.memory.buffer)
  }
  /** Bring what the last call lacked. */
  #fill(bytes: number): void {
    const { words } = this.nodes, most = (1 << 18) - 1100
    let end = this.#in
    const flush = (): void => { this.x.take(end - this.#in); this.#views(); end = this.#in }
    const lacks = this.u32.slice(this.#out >> 2, (this.#out + bytes) >> 2), seen = new Set<number>()
    for (let l = 0; l < lacks.length; l += LACK_WORDS) {
      let from = lacks, digest = l, depth = lacks[l + 16]!
      for (;;) {
        const at = this.nodes.find(from, digest)
        if (at === 0) { if (from === lacks) throw new Error('a node that nobody has'); break }
        const len = words[at + 8]! - 4, tag = words[at + 9]!
        if (!seen.has(at)) {
          seen.add(at)
          if (end - this.#in > most) flush()
          const to = end >> 2, n = (len + 3) >> 2
          this.u32[to] = tag
          this.u32[to + 1] = len
          for (let i = 0; i < n; i++) this.u32[to + 2 + i] = words[at + 10 + i]!
          end += 8 + 4 * n
          this.brought++
        }
        if (this.bring === 'node') break
        // As the module goes: by the place's bits, and from a leaf that is the one to its value
        if (tag === INNER) {
          digest = at + 10 + 8 * (lacks[l + 8 + (depth >> 5)]! >>> 8 * (depth >> 3 & 3) >> (7 - (depth & 7)) & 1)
          depth++
        } else if (tag === LEAF && [0, 1, 2, 3, 4, 5, 6, 7].every(i => words[at + 10 + i] === lacks[l + 8 + i])) digest = at + 18
        else break
        from = words
        if (words[digest] === 0 && words[digest + 1] === 0) break
      }
    }
    flush()
  }
  /** Until it doesn't lack anything. The bytes of the answer. */
  #run(from: Uint8Array, at: number, len: number, call: (len: number) => number, status: { of: number }): number {
    for (;;) {
      if (len > 0) this.u8.set(at === 0 && len === from.length ? from : from.subarray(at, at + len), this.#in)
      const done = call(len)
      this.#views()
      status.of = done & 3
      if (status.of !== LACKS) return done >>> 2
      this.rounds++
      this.#fill(done >>> 2)
    }
  }
  readonly #status = { of: 0 }
  readonly #step = (len: number): number => this.x.step(len)
  readonly #admit = (len: number): number => this.x.admit_only(len)
  callFrom(from: Uint8Array, at: number, len: number): number { return this.#run(from, at, len, this.#step, this.#status) }
  /** One step, the program below called from within it. The answer lies in the module's memory. */
  step(input: Uint8Array): Uint8Array {
    const n = this.callFrom(input, 0, input.length)
    return this.u8.subarray(this.#out, this.#out + n)
  }
  /** The same in three calls side by side: admit, the program below, settle. */
  phases(input: Uint8Array): Uint8Array {
    let n = this.#run(input, 0, input.length, this.#admit, this.#status)
    if (this.#status.of === NO) return this.u8.subarray(this.#out, this.#out + n)
    const below = this.below!, at = this.x.down(), back = this.x.back()
    n = below.callFrom(this.u8, at, n)
    this.u8.set(below.u8.subarray(below.#out, below.#out + n), back)
    const done = this.x.settle_only(input.length, n)
    this.#views()
    return this.u8.subarray(this.#out, this.#out + (done >>> 2))
  }
  /** Time in the module, for `commit`. */
  committing = 0
  /** Many new values into the map with this top: the new top. Up to 1,000 at once share the nodes above them. */
  commit(top: Uint8Array, table: number, rows: readonly (readonly [key: Uint8Array, value: Uint8Array])[]): Uint8Array {
    let now = top
    for (let from = 0; from < rows.length; from += 1000) {
      const some = rows.slice(from, from + 1000), u8 = this.u8
      let at = this.#in
      u8.set(now, at); at += 32
      u8[at++] = table
      this.#bytes4(at, some.length); at += 4
      for (const [key, value] of some) { u8[at++] = key.length; u8.set(key, at); at += key.length; u8[at++] = value.length; u8.set(value, at); at += value.length }
      const t = performance.now()
      if (this.x.commit(at - this.#in) !== 1) throw new Error('commit')
      this.committing += performance.now() - t
      this.#views()
      now = this.u8.slice(this.#out, this.#out + 32)
    }
    return now
  }
  #bytes4(at: number, n: number): void { for (let i = 0; i < 4; i++) this.u8[at + i] = n >> 8 * i & 255 }
  set(mode: number): void { this.x.set_mode(mode) }
  answer(n: number): Uint8Array { return this.u8.subarray(this.#out, this.#out + n) }
  /** Where the nodes lie that came since the last time. */
  freshRange(): [from: number, to: number] {
    const packed = this.x.fresh(), from = Number(packed >> 32n)
    this.#views()
    return [from, from + Number(packed & 0xffff_ffffn)]
  }
  put(input: Uint8Array): void { this.u8.set(input, this.#in) }
  counts(): { hashes: number; steps: number; rows: number; nodes: number; kept: number } {
    const at = this.x.counts() >> 2, [hashes, steps, rows, nodes, kept] = this.u32.subarray(at, at + 5) as unknown as [number, number, number, number, number]
    return { hashes, steps, rows, nodes, kept }
  }
  clearCounts(): void { this.u32.fill(0, this.x.counts() >> 2, (this.x.counts() >> 2) + 5) }
  /** Take the nodes that this instance made into `Nodes`, and how many bytes that were. */
  keep(): number {
    const packed = this.x.fresh(), from = Number(packed >> 32n), len = Number(packed & 0xffff_ffffn)
    this.#views()
    for (let at = from; at < from + len;) {
      const n = this.u32[(at >> 2) + 9]!
      this.nodes.put(this.u8.slice(at, at + 32), this.u32[(at >> 2) + 8]!, this.u8.slice(at + 48, at + 48 + n))
      at += 48 + ((n + 3) & ~3)
    }
    return len
  }
}
