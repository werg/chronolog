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

/** What a proof of one path may take. */
export const PATH_LIMITS: WitnessLimits = { maxBytes: 1 << 20, maxNodes: 1 << 16 }

/** Why a witness is refused. */
export class WitnessError extends Error {
  constructor(reason: string) { super(`STATE_TREE_WITNESS: ${reason}`) }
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
}

/** What `get` calls the kinds from 3 on. */
const KINDS = ['map', 'list', 'text', 'bytes'] as const

export class TreeModule<E extends CheckExports = CheckExports> {
  readonly exports: E
  constructor(module: WebAssembly.Module) { this.exports = instantiateWasm(module).exports as unknown as E }

  /** Runs a call on the bytes of `args`. The result is a tree or a kind, or `NotShown`. */
  call(args: Bytes, run: (exports: E, size: number) => number): number | NotShown {
    const { size } = args
    const at = this.exports.input(size)
    new Uint8Array(this.exports.memory.buffer, at, size).set(args.done())
    const result = run(this.exports, size)
    if (result >= 0) return result
    if (result === -1) return { found: 'missing', digest: this.output() }
    const reason = new TextDecoder().decode(this.output())
    if (result === -2) throw new WitnessError(reason)
    throw new Error(`${result === -4 ? 'STATE_TREE_VALUE' : 'STATE_TREE_EDIT'}: ${reason}`)
  }

  /** What the last call gave besides its number. */
  output(): Uint8Array {
    return new Uint8Array(this.exports.memory.buffer, this.exports.output(), this.exports.output_size()).slice()
  }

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
  check(root: Uint8Array, path: Path, proof: Uint8Array): Answer {
    const tree = this.open(root, proof, PATH_LIMITS)
    try {
      const answer = this.get(tree, path)
      if (answer.found === 'missing') throw new WitnessError('it does not show this path')
      return answer
    } finally {
      this.exports.release(tree)
    }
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

/** One instance for the whole program, compiled from the embedded copy on first use, or before that by `preload` without blocking. */
export function lazily<T>(name: string, base64: string, make: (module: WebAssembly.Module) => T): { readonly load: () => T; readonly preload: (module?: WebAssembly.Module) => Promise<void> } {
  let loaded: T | undefined
  return {
    load: () => loaded ??= make(compileWasmSync(decodeBase64(base64), name)),
    // A runtime that refuses to compile WebAssembly hands over the module it was built with
    preload: async module => {
      if (loaded !== undefined) return
      const compiled = module ?? await compileWasm(decodeBase64(base64), name)
      loaded ??= make(compiled)
    },
  }
}
