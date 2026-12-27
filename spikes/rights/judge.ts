/** The module, over rows that stand in a map. */
import { readFileSync } from 'node:fs'
import { Out, setName, wordName, type Rows } from './rows.ts'

interface Calls { readonly memory: WebAssembly.Memory; alloc(len: number): number; call(at: number, len: number): bigint }
export interface Asked { readonly author: string; readonly at: number; readonly along: readonly string[]; readonly facts: readonly Fact[]; readonly edits: readonly (readonly [string, string | undefined])[] }
/** Ids and rows as text, one character a byte. `who`: its key without the table. */
export type Fact = readonly ['vouched' | 'asked', key: string, person: string] | readonly ['shown', who: string, set: number] | readonly ['agreed', place: string]
export const WHY = ['ok', 'door', 'gives', 'takes', 'rule', 'voice', 'limit', 'theirs', 'enter', 'nobody']

const TABLES: Readonly<Record<string, number>> = { who: 1, rules: 2, voices: 3, held: 4, in: 5, given: 6, keys: 7, topics: 8 }
/** The steps of a path, each with its kind before it. */
function stepsAt(m: Buffer, at: number, size: number): string[] {
  const out: string[] = [], end = at + size
  for (at += 4; at < end;) { const n = m.readUInt32LE(at); out.push(m.toString('latin1', at + 4, at + 4 + n)); at += 4 + n }
  return out
}
function keyAt(m: Buffer, at: number, size: number): string {
  const [table, ...rest] = stepsAt(m, at, size), t = TABLES[table!.slice(1)]!
  return String.fromCharCode(t) + (t === 4 || t === 6 ? `${rest[0]!.slice(1)}\0${(rest[1] ?? ' ').slice(1)}` : rest.map(s => s.slice(1)).join(''))
}
const head = (major: number, n: number): string => (n < 24 ? String.fromCharCode(major << 5 | n) : n < 256 ? String.fromCharCode(major << 5 | 24, n) : n < 65536 ? String.fromCharCode(major << 5 | 25, n >> 8, n & 255) : String.fromCharCode(major << 5 | 26, n >>> 24, n >> 16 & 255, n >> 8 & 255, n & 255))
/** What the words cost (batch-words.ts of the runner), in instructions. */
const WORD = 5_000, BYTE = 16

/** The module, asked as the runner asks it: with the runner's words over rows in a map, and a memory that begins anew at each call. */
export class Judge {
  readonly #module: WebAssembly.Module
  #x!: Calls
  #image!: Uint8Array
  #rows: Rows = new Map()
  #groups = new Map<string, string[]>()
  #said = ''
  reads = 0
  /** How often the memory was made anew because a call had let it grow, and how large the last call left it. */
  begun = 0
  bytes = 0
  /** What the words of the last call cost, by the runner's prices. */
  fuel = 0
  /** What the last call wrote. */
  wrote: [string, string | undefined][] = []
  constructor(wasm: BufferSource = readFileSync(process.env['RIGHTS_WASM'] ?? new URL('../../rust/core/target/wasm32-unknown-unknown/release/chronolog_rights.wasm', import.meta.url))) {
    this.#module = new WebAssembly.Module(wasm)
    this.#start()
  }
  #start(): void {
    const mem = (): Buffer => Buffer.from(this.#x.memory.buffer), pay = (size: number, steps: number): void => { this.reads++; this.fuel += WORD + BYTE * size + WORD * steps }
    const say = (s: string): number => { this.#said = s; this.fuel += BYTE * s.length; return s.length }
    this.#x = new WebAssembly.Instance(this.#module, { state: {
      topic: () => 0,
      get: (_: number, at: number, size: number): number => {
        pay(size, 2)
        const key = keyAt(mem(), at, size), v = this.#rows.get(key)
        return v === undefined ? -1 : say(key[0] === '\x04' ? head(0, Buffer.from(v, 'latin1').readUInt32LE(0)) : head(2, v.length) + v)
      },
      answer: (to: number) => { mem().write(this.#said, to, 'latin1') },
      list: (_: number, at: number, size: number, most: number, after: number, afterSize: number): number => {
        pay(size, 2)
        const m = mem(), keys = this.#group(keyAt(m, at, size)), a = m.toString('latin1', after, after + afterSize), i = a === '' ? 0 : from(keys, a) + 1, some = keys.slice(i, i + most)
        this.fuel += WORD * some.length
        return say(some.map(k => new Out().u32(k.length).raw(k).done()).join(''))
      },
      set: (_: number, at: number, size: number, value: number, valueSize: number) => { const m = mem(); this.wrote.push([keyAt(m, at, size), m.toString('latin1', value, value + valueSize)]) },
      drop: (_: number, at: number, size: number) => { this.wrote.push([keyAt(mem(), at, size), undefined]) },
    } }).exports as unknown as Calls
    this.#image = new Uint8Array(this.#x.memory.buffer).slice()
  }
  /** The steps of a group, as the runner lists them: each once, with its kind before it. */
  #group(prefix: string): string[] {
    let g = this.#groups.get(prefix)
    if (g === undefined) this.#groups.set(prefix, g = [...this.#rows.keys()].filter(k => k.startsWith(prefix)).map(k => `\x02${k.slice(prefix.length)}`).sort())
    return g
  }
  over(rows: Rows): this { if (rows !== this.#rows) { this.#rows = rows; this.#groups = new Map() } return this }
  call(input: string): Buffer {
    if (this.#x.memory.buffer.byteLength !== this.#image.length) { this.begun++; this.#start() }
    else new Uint8Array(this.#x.memory.buffer).set(this.#image)
    this.reads = this.fuel = 0
    this.wrote = []
    const at = this.#x.alloc(input.length)
    Buffer.from(this.#x.memory.buffer).write(input, at, 'latin1')
    const said = BigInt.asUintN(64, this.#x.call(0, 0)), from = Number(said >> 32n)
    this.bytes = this.#x.memory.buffer.byteLength
    return Buffer.from(this.#x.memory.buffer).subarray(from, from + Number(said & 0xffff_ffffn))
  }
  /** `who`: a row's key without its table. */
  may(who: string, word: number, place: string): number { return Number(this.call(new Out().u8(1).raw(who).u32(word).name(place).done()).readBigInt64LE(0)) }
  holders(word: number, at: number, place: string): Map<string, number> {
    const b = this.call(new Out().u8(2).u32(word).u64(at).name(place).done()), out = new Map<string, number>()
    for (let i = 0; i < b.length;) { const n = b[i] === 1 ? 5 : 33; out.set(b.toString('latin1', i, i + n), Number(b.readBigInt64LE(i + n))); i += n + 8 }
    return out
  }
  static input(c: Asked, make = false): string {
    const o = new Out().u8(make ? 4 : 3).raw(c.author).u64(c.at).u16(c.along.length)
    for (const k of c.along) o.raw(k)
    o.u16(c.facts.length)
    for (const f of c.facts) {
      if (f[0] === 'agreed') o.u8(4).name(f[1])
      else if (f[0] === 'shown') o.u8(3).raw(f[1]).u32(f[2])
      else o.u8(f[0] === 'vouched' ? 1 : 2).raw(f[1]).raw(f[2])
    }
    o.u32(c.edits.length)
    for (const [k, v] of c.edits) { o.name(k); if (v === undefined) o.u8(0); else o.u8(1).u32(v.length).raw(v) }
    return o.done()
  }
  judge(c: Asked | string): { readonly why: string; readonly what?: string } {
    const b = this.call(typeof c === 'string' ? c : Judge.input(c))
    if (b[0] === 0) return { why: 'ok' }
    const n = b[1]!, who = b.subarray(2, 2 + n)
    return { why: WHY[b[0]!]!, what: `${n === 0 ? '' : who[0] === 1 ? setName(who.readUInt32LE(1)) : `${who[0] === 2 ? 'person' : 'key'} ${who.toString('hex', 1, 5)}`} ${wordName(b.readUInt32LE(2 + n))} on ${b.toString('latin1', 6 + n)}`.trim() }
  }
}
function from(keys: readonly string[], k: string): number { let a = 0, b = keys.length; while (a < b) { const m = a + b >> 1; if (keys[m]! < k) a = m + 1; else b = m } return a }
/** What somebody says themselves, of a change of rows: what follows from it the module works out. */
const said = (k: string): boolean => k < '\x03' || k[0] === '\x08'
export const editsOf = (before: Rows, after: Rows): (readonly [string, string | undefined])[] => [
  ...[...after].filter(([k, v]) => said(k) && before.get(k) !== v), ...[...before.keys()].filter(k => said(k) && !after.has(k)).map(k => [k, undefined] as const)].sort((a, b) => (a[0] < b[0] ? -1 : 1))
