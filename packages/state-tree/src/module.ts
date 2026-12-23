/**
 * The state tree's WebAssembly module (rust/core/tree-wasm): how calls get in and answers out. Two builds share it. `tree.wasm` has everything;
 * `tree-check.wasm` only opens witnesses and reads them, for a reader that keeps no state.
 */
import { compileWasm, compileWasmSync, instantiateWasm } from '@chronolog/canonical'
import { Bytes, decodePlain, type Path, type Plain } from './value.js'

/** What a state has at a path. Digests are 32 bytes. */
export type Answer =
  | { readonly found: false }
  | { readonly found: 'value'; readonly digest: Uint8Array; readonly value: Plain }
  | { readonly found: 'record'; readonly digest: Uint8Array; readonly bytes: Uint8Array }
  | { readonly found: 'map' | 'list' | 'text' | 'bytes'; readonly digest: Uint8Array; readonly count: number }
/** The part with this digest would have to be known, and was not handed over. */
export interface NotShown { readonly found: 'missing'; readonly digest: Uint8Array }

export interface WitnessLimits { readonly maxBytes: number; readonly maxNodes: number }

/**
 * The most that an honest proof of `path` takes, whatever others keep beside it: every step counted as a key of a map, and a plain value of the greatest size
 * (docs/STATE_TREE.md §8.7, `Limits::of` in the crate).
 */
export function pathLimits(path: Path): WitnessLimits {
  const steps = Math.min(path.length, 256)
  return { maxBytes: 1 + steps * (41 + 256 * 34 + 66) + 97 + 4099, maxNodes: 516 * steps + 2 }
}

/** Why a witness is refused. */
export class WitnessError extends Error {
  constructor(reason: string) { super(`STATE_TREE_WITNESS: ${reason}`) }
}

/**
 * This device could not do it: too little memory, or the module broke off. It says nothing about the state or the witness, so nobody makes a verdict of it.
 */
export class TreeDeviceError extends Error {}

/**
 * None of the state keys opens the place with this digest. This device lacks a key or has a wrong one, so it says nothing about the state or an edit of it, and
 * nobody makes a verdict of it.
 */
export class TreeKeyError extends Error {
  constructor(readonly digest: Uint8Array) { super('STATE_TREE_UNKNOWN_KEY: none of the state keys opens this place') }
}

export interface CheckExports {
  readonly memory: WebAssembly.Memory
  input(size: number): number
  output(): number
  output_size(): number
  open(size: number, nodes: number): number
  get(tree: number, size: number): number
  digest(tree: number): void
  release(tree: number): void
  nodes(): number
  seated(size: number): number
}

/** What `get` calls the kinds from 3 on. */
const KINDS = ['map', 'list', 'text', 'bytes'] as const

export class TreeModule<E extends CheckExports = CheckExports> {
  readonly #exports: E
  #lost = false
  constructor(module: WebAssembly.Module) { this.#exports = instantiateWasm(module).exports as unknown as E }

  /** Whether the module broke off in the middle of a call. Then nobody knows what its memory holds, and all its trees are gone. */
  get lost(): boolean { return this.#lost }

  /** Every way into the module. It never throws by itself, so what is thrown is a trap. */
  run<T>(run: (exports: E) => T): T {
    if (this.#lost) throw new TreeDeviceError('STATE_TREE_LOST: the module that held this tree broke off in an earlier call. Make the tree anew')
    try {
      return run(this.#exports)
    } catch (cause) {
      this.#lost = true
      throw new TreeDeviceError('STATE_TREE_LOST: the module broke off, most likely for want of memory, and its trees are gone', { cause })
    }
  }

  /** Runs a call on the bytes of `args`. The result is a tree or a kind, or `NotShown`. */
  call(args: Bytes, run: (exports: E, size: number) => number): number | NotShown {
    const { size } = args
    // An address over 2 GB comes back as a negative number
    const at = this.run(e => e.input(size)) >>> 0
    if (at === 0) throw new TreeDeviceError('STATE_TREE_MEMORY: there is no room for it')
    new Uint8Array(this.#exports.memory.buffer, at, size).set(args.done())
    return this.result(e => run(e, size))
  }

  /** What a call gave: `call` for one without bytes. */
  result(run: (exports: E) => number): number | NotShown {
    const result = this.run(run)
    if (result >= 0) return result
    if (result === -1) return { found: 'missing', digest: this.output() }
    if (result === -7) throw new TreeKeyError(this.output())
    const reason = new TextDecoder().decode(this.output())
    if (result === -2) throw new WitnessError(reason)
    if (result === -6) throw new TreeDeviceError(`STATE_TREE_MEMORY: ${reason}`)
    throw new Error(`${result === -5 ? 'STATE_TREE_NEIGHBOUR' : result === -4 ? 'STATE_TREE_VALUE' : 'STATE_TREE_EDIT'}: ${reason}`)
  }

  /** What the last call gave besides its number. */
  output(): Uint8Array {
    const [at, size] = this.run(e => [e.output() >>> 0, e.output_size() >>> 0] as const)
    return new Uint8Array(this.#exports.memory.buffer, at, size).slice()
  }

  /** Gives a tree back. A module that broke off has none any more. */
  release(tree: number): void { if (!this.#lost) this.run(e => { e.release(tree) }) }

  open(root: Uint8Array, witness: Uint8Array, limits: WitnessLimits): number {
    if (root.length !== 32) throw new Error('STATE_TREE_DIGEST: a digest has 32 bytes')
    if (witness.length > limits.maxBytes) throw new WitnessError('it has too many bytes')
    return this.call(new Bytes().put(root).put(witness), (e, size) => e.open(size, limits.maxNodes)) as number
  }

  get(tree: number, path: Path): Answer | NotShown {
    const kind = this.call(new Bytes().path(path), (e, size) => e.get(tree, size))
    if (typeof kind === 'object') return kind
    if (kind === 0) return { found: false }
    const out = this.output()
    const digest = out.slice(0, 32)
    const rest = out.subarray(32)
    if (kind === 1) return { found: 'value', digest, value: decodePlain(rest) }
    if (kind === 2) return { found: 'record', digest, bytes: rest.slice() }
    return { found: KINDS[kind - 3]!, digest, count: Number(new DataView(rest.buffer, rest.byteOffset).getBigUint64(0, true)) }
  }

  /** What the state with this root has at `path`, which must come from whoever asks, not from whoever answers. */
  check(root: Uint8Array, path: Path, proof: Uint8Array): Answer { return this.checkAll(root, [path], proof)[0]! }

  /** The same for several paths in one proof. */
  checkAll(root: Uint8Array, paths: readonly Path[], proof: Uint8Array): readonly Answer[] {
    const limits = paths.map(pathLimits)
    const tree = this.open(root, proof, { maxBytes: limits.reduce((n, l) => n + l.maxBytes, 0), maxNodes: limits.reduce((n, l) => n + l.maxNodes, 0) })
    try {
      return paths.map(path => {
        const answer = this.get(tree, path)
        if (answer.found === 'missing') throw new WitnessError('it does not show this path')
        return answer
      })
    } finally {
      this.release(tree)
    }
  }

  /** Whether the seat with this record has the device (its key's id) and the cohort until `until` (minutes), as `slots` shows. */
  seated(record: Uint8Array, device: Uint8Array, cohort: number, until: number, slots: Uint8Array): boolean {
    if (record.length !== 64 || device.length !== 32) throw new Error('SEAT_RECORD: a record has 64 bytes, and a key id 32')
    return this.call(new Bytes().put(record).put(device).u32(cohort).u32(until).put(slots), (e, size) => e.seated(size)) === 1
  }
}

function decodeBase64(text: string): Uint8Array<ArrayBuffer> {
  const fromBase64 = (Uint8Array as { fromBase64?: (s: string) => Uint8Array<ArrayBuffer> }).fromBase64
  if (typeof fromBase64 === 'function') return fromBase64(text)
  const binary = globalThis.atob(text)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

/**
 * One instance for the whole program, compiled from the embedded copy on first use, or before that by `preload` without blocking. When it breaks off, the next
 * use starts another one.
 */
export function lazily<T extends { readonly lost: boolean }>(name: string, base64: string, make: (module: WebAssembly.Module) => T): { readonly load: () => T; readonly preload: () => Promise<void>; readonly install: (module: WebAssembly.Module) => void } {
  let compiled: WebAssembly.Module | undefined
  let loaded: T | undefined
  return {
    load: () => {
      if (loaded === undefined || loaded.lost) loaded = make(compiled ??= compileWasmSync(decodeBase64(base64), name))
      return loaded
    },
    preload: async () => {
      if (compiled !== undefined) return
      const ready = await compileWasm(decodeBase64(base64), name)
      loaded ??= make(compiled ??= ready)
    },
    // A runtime that refuses to compile WebAssembly hands over the module it was built with, before the first use
    install: module => { compiled ??= module },
  }
}
