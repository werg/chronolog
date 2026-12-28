/**
 * The state tree's WebAssembly module (rust/core/tree-wasm): how calls get in and answers out. Two builds share it. `tree.wasm` has everything;
 * `tree-check.wasm` only opens witnesses and reads them, for a reader that keeps no state.
 */
import { compileWasm, compileWasmSync, HostFaultError, instantiateShipped, unpack, unpackAhead, type PackedBytes } from '@chronolog/canonical'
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
  seated_bound(size: number): number
}

/** Optional subject and/or handle digests verified alongside a seat's device and cohort slots. */
export interface SeatBinding {
  readonly subject?: Uint8Array
  readonly handle?: Uint8Array
}

/** What `get` calls the kinds from 3 on. */
const KINDS = ['map', 'list', 'text', 'bytes'] as const

export class TreeModule<E extends CheckExports = CheckExports> {
  readonly #exports: E
  #lost = false
  /** All of its memory. Once that has grown this has no bytes any more. */
  #view = new Uint8Array(0)
  constructor(module: WebAssembly.Module) { this.#exports = instantiateShipped(module, 'state tree').exports as unknown as E }

  /** Whether the module broke off in the middle of a call. Then nobody knows what its memory holds, and all its trees are gone. */
  get lost(): boolean { return this.#lost }

  get #memory(): Uint8Array { return this.#view.length === 0 ? this.#view = new Uint8Array(this.#exports.memory.buffer) : this.#view }

  /** Every way into the module. It never throws by itself, so what is thrown is a trap. */
  run<T>(run: (exports: E) => T): T {
    if (this.#lost) throw new HostFaultError('STATE_TREE_LOST: the module that held this tree broke off in an earlier call. Make the tree anew')
    try {
      return run(this.#exports)
    } catch (cause) {
      this.#lost = true
      throw new HostFaultError('STATE_TREE_LOST: the module broke off, most likely for want of memory, and its trees are gone', { cause })
    }
  }

  /** Runs a call on the bytes of `args`. The result is a tree or a kind, or `NotShown`. */
  call(args: Bytes, run: (exports: E, size: number) => number): number | NotShown {
    const { size } = args
    // An address over 2 GB comes back as a negative number
    const at = this.run(e => e.input(size)) >>> 0
    if (at === 0) throw new HostFaultError('STATE_TREE_MEMORY: there is no room for it')
    this.#memory.set(args.done(), at)
    return this.result(e => run(e, size))
  }

  /** The same on bytes that are there already, one behind the other. */
  callOn(parts: readonly Uint8Array[], run: (exports: E, size: number) => number): number | NotShown {
    let size = 0
    for (const part of parts) size += part.length
    let at = this.run(e => e.input(size)) >>> 0
    if (at === 0) throw new HostFaultError('STATE_TREE_MEMORY: there is no room for it')
    const memory = this.#memory
    for (const part of parts) { memory.set(part, at); at += part.length }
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
    if (result === -6) throw new HostFaultError(`STATE_TREE_MEMORY: ${reason}`)
    throw new Error(`${result === -5 ? 'STATE_TREE_NEIGHBOUR' : result === -4 ? 'STATE_TREE_VALUE' : 'STATE_TREE_EDIT'}: ${reason}`)
  }

  /** What the last call gave besides its number. */
  output(): Uint8Array {
    const at = this.run(e => e.output()) >>> 0, size = this.run(e => e.output_size()) >>> 0
    return this.#memory.slice(at, at + size)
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

  /** Whether the seat with this record has the device (its key's id), the cohort until `until` (minutes), and any requested subject/handle binding, as `slots` shows. */
  seated(record: Uint8Array, device: Uint8Array, cohort: number, until: number, slots: Uint8Array, bound?: SeatBinding): boolean {
    if (record.length !== 64 || device.length !== 32) throw new Error('SEAT_RECORD: a record has 64 bytes, and a key id 32')
    if (bound?.subject === undefined && bound?.handle === undefined) {
      return this.call(new Bytes().put(record).put(device).u32(cohort).u32(until).put(slots), (e, size) => e.seated(size)) === 1
    }
    if (bound.subject !== undefined && bound.subject.length !== 32) throw new Error('SEAT_RECORD: a subject digest has 32 bytes')
    if (bound.handle !== undefined && bound.handle.length !== 32) throw new Error('SEAT_RECORD: a handle digest has 32 bytes')
    const flags = (bound.subject !== undefined ? 1 : 0) | (bound.handle !== undefined ? 2 : 0)
    const args = new Bytes().put(record).put(device).u32(cohort).u32(until).byte(flags)
    if (bound.subject !== undefined) args.put(bound.subject)
    if (bound.handle !== undefined) args.put(bound.handle)
    args.put(slots)
    return this.call(args, (e, size) => e.seated_bound(size)) === 1
  }
}

/**
 * One instance for the whole program, compiled from the embedded copy on first use, or before that by `preload` without blocking. When it breaks off, the next
 * use starts another one.
 */
let installedTreeModule: WebAssembly.Module | undefined

export type LazyWasmSource = PackedBytes | { readonly async: () => Promise<PackedBytes> }

export function lazily<T extends { readonly lost: boolean }>(name: string, wasm: LazyWasmSource, make: (module: WebAssembly.Module) => T): { readonly load: () => T; readonly preload: () => Promise<void>; readonly install: (module: WebAssembly.Module) => void; readonly isLoaded: () => boolean } {
  let compiled: WebAssembly.Module | undefined
  let loaded: T | undefined
  const installed = (): WebAssembly.Module | undefined => compiled ?? (name === 'tree-check' ? installedTreeModule : undefined)
  return {
    load: () => {
      if (loaded === undefined || loaded.lost) {
        const mod = installed()
        if (mod !== undefined) {
          loaded = make(mod)
        } else if ('async' in wasm) {
          throw new Error(`STATE_TREE_NOT_LOADED: call preloadStateTree() or installStateTree() before using ${name}`)
        } else {
          loaded = make(compiled = compileWasmSync(unpack(wasm), name))
        }
      }
      return loaded
    },
    preload: async () => {
      if (installed() !== undefined) return
      const packed = 'async' in wasm ? await wasm.async() : wasm
      const ready = await compileWasm(await unpackAhead(packed), name, { cacheCode: true })
      loaded ??= make(compiled ??= ready)
    },
    // A runtime that refuses to compile WebAssembly hands over the module it was built with, before the first use.
    // `tree.wasm` exports every check entry too, so installing `tree` satisfies `tree-check` unless one is given for it.
    install: module => {
      compiled ??= module
      if (name === 'tree') installedTreeModule ??= module
    },
    isLoaded: () => installed() !== undefined,
  }
}
