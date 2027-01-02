/**
 * The module that says who may do what in a log (`rust/core/rights`), and its runner. It gets the state by the words that every program has (docs/BATCH_PROGRAMS.md, "The
 * words"), and begins each call with the memory that it was compiled with: so nothing but the rows and the question makes an answer.
 */
import { compileWasm, compileWasmSync, HostFaultError, instantiateWasm, unpack, unpackAhead, type PackedBytes } from '@chronolog/canonical'
import { RIGHTS_WASM } from './rights-wasm.js'

type LazyWasmSource = PackedBytes | { readonly async: () => Promise<PackedBytes> }
const wasmSource: LazyWasmSource = RIGHTS_WASM

/** The rows by their key: the table's number, then what is in it, a character for each byte. Values are as the module writes them, in CBOR. */
export interface RightsRows {
  get(key: string): Uint8Array | undefined
  /** What stands after `group` in each key that begins with it, sorted. */
  list(group: string): readonly string[]
}
/** Rows that a change writes, or (undefined) takes out. */
export type RightsEdits = readonly (readonly [key: string, value: Uint8Array | undefined])[]

const TABLES: Readonly<Record<string, number>> = { who: 1, rules: 2, voices: 3, held: 4, in: 5, given: 6, keys: 7, topics: 8, powers: 9, from: 10 }
/** Tables whose keys have a zero between their two steps. */
const PARTED: ReadonlySet<number> = new Set([TABLES['held']!, TABLES['given']!])

export const latin = (bytes: Uint8Array): string => {
  let out = ''
  for (let i = 0; i < bytes.length; i += 8192) out += String.fromCharCode(...bytes.subarray(i, i + 8192))
  return out
}
const write = (to: Uint8Array, at: number, text: string): void => { for (let i = 0; i < text.length; i++) to[at + i] = text.charCodeAt(i) }

/** Questions asked of the module, and the rows that it read for them: what a change costs, the same on every machine. */
export const rightsWork = { calls: 0, reads: 0 }

interface Calls { readonly memory: WebAssembly.Memory; alloc(size: number): number; call(at: number, size: number): bigint; untouched(): bigint }
/** Two numbers that the module gives as one. */
const parts = (both: bigint): readonly [number, number] => [Number(BigInt.asUintN(64, both) >> 32n), Number(both & 0xffff_ffffn)]
const NONE: RightsRows = { get: () => undefined, list: () => [] }

class Runner {
  readonly #x: Calls
  readonly #image: Uint8Array
  #rows = NONE
  #said: Uint8Array = new Uint8Array(0)
  #wrote: [string, Uint8Array | undefined][] = []
  constructor(module: WebAssembly.Module) {
    this.#x = instantiateWasm(module, { state: {
      topic: () => 0,
      get: (_: number, at: number, size: number) => this.#say(this.#rows.get(this.#key(at, size))),
      answer: (to: number) => { this.#memory.set(this.#said, to) },
      list: (_: number, at: number, size: number, most: number, after: number, afterSize: number) => this.#list(this.#key(at, size), most, this.#memory.subarray(after, after + afterSize)),
      set: (_: number, at: number, size: number, value: number, valueSize: number) => { this.#wrote.push([this.#key(at, size), this.#memory.slice(value, value + valueSize)]) },
      drop: (_: number, at: number, size: number) => { this.#wrote.push([this.#key(at, size), undefined]) },
    } }).exports as unknown as Calls
    this.#image = this.#memory.slice()
  }
  get #memory(): Uint8Array { return new Uint8Array(this.#x.memory.buffer) }
  #say(value: Uint8Array | undefined, reads = 1): number {
    rightsWork.reads += reads
    if (value === undefined) return -1
    this.#said = value
    return value.length
  }
  /** A row's key by its path: so many steps, each with its size and its kind before it. */
  #key(at: number, size: number): string {
    const view = new DataView(this.#x.memory.buffer, at, size), memory = this.#memory, steps: string[] = []
    for (let i = 4; i < size;) { const n = view.getUint32(i, true); steps.push(latin(memory.subarray(at + i + 5, at + i + 4 + n))); i += 4 + n }
    const [name, group = '', leaf = ''] = steps, table = TABLES[name!]!
    return String.fromCharCode(table) + group + (PARTED.has(table) ? '\0' : '') + leaf
  }
  /** So many of the steps below a group that come after this one, each with its size and its kind before it. */
  #list(group: string, most: number, after: Uint8Array): number {
    const all = this.#rows.list(group), last = after.length === 0 ? undefined : latin(after.subarray(1))
    let from = 0
    if (last !== undefined) for (let to = all.length; from < to;) { const mid = from + to >> 1; if (all[mid]! <= last) from = mid + 1; else to = mid }
    const some = all.slice(from, from + most), out = new Uint8Array(some.reduce((n, step) => n + 5 + step.length, 0)), view = new DataView(out.buffer)
    let at = 0
    for (const step of some) { view.setUint32(at, step.length + 1, true); out[at + 4] = 2; write(out, at + 5, step); at += 5 + step.length }
    return this.#say(out, 1 + some.length)
  }
  /** Null where the memory had to grow: that can't be taken back. */
  get spent(): boolean { return this.#x.memory.buffer.byteLength !== this.#image.length }
  call(rows: RightsRows, question: Uint8Array): { readonly said: Uint8Array; readonly wrote: RightsEdits } {
    rightsWork.calls++
    // All but what the call before never took, which is most of it
    const [taken, end] = parts(this.#x.untouched()), memory = this.#memory
    memory.set(this.#image.subarray(0, taken))
    memory.set(this.#image.subarray(end), end)
    this.#rows = rows
    this.#wrote = []
    try {
      const at = this.#x.alloc(question.length)
      this.#memory.set(question, at)
      const [from, size] = parts(this.#x.call(at, question.length))
      return { said: this.#memory.slice(from, from + size), wrote: this.#wrote }
    } finally { this.#rows = NONE }
  }
}

let compiled: WebAssembly.Module | undefined, runner: Runner | undefined
let preloading: Promise<void> | undefined
/** Takes `rights.wasm` ready compiled, for a runtime that compiles none itself (workerd). */
export const installRights = (module: WebAssembly.Module): void => { compiled ??= module }
/** Compiles the module before its first use, without blocking. */
export function preloadRights(): Promise<void> {
  if (compiled !== undefined) return Promise.resolve()
  preloading ??= (async () => {
    const packed = 'async' in wasmSource ? await wasmSource.async() : wasmSource
    const ready = await compileWasm(await unpackAhead(packed), 'rights', { cacheCode: true })
    compiled ??= ready
  })().finally(() => { preloading = undefined })
  return preloading
}
/** Ask the module over these rows. The rows are never changed: what a change writes is told. */
export function askRights(rows: RightsRows, question: Uint8Array): { readonly said: Uint8Array; readonly wrote: RightsEdits } {
  try {
    if (runner === undefined || runner.spent) {
      if (compiled === undefined) {
        if ('async' in wasmSource) throw new HostFaultError('RIGHTS_NOT_LOADED: call preloadRights() or installRights() before evaluating rights')
        compiled = compileWasmSync(unpack(wasmSource), 'rights')
      }
      runner = new Runner(compiled)
    }
    return runner.call(rows, question)
  } catch (error) {
    // Every row is the module's own, and every question this package's: a call that breaks off is no answer about anybody's rights
    runner = undefined
    throw error instanceof HostFaultError ? error : new HostFaultError(`rights: ${String(error)}`, { cause: error })
  }
}
