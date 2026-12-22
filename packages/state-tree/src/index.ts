/**
 * The state tree (docs/STATE_TREE.md): one digest for a whole state, and proofs of what is in it. The rules are in Rust (rust/core/tree); this gives
 * them values and paths.
 *
 * A `Tree` never changes, and shares what stayed the same with the one it was made from. Its nodes are in the module's memory, so whoever
 * holds a tree gives it back with `release`.
 */
import { changes, type Edit } from './changes.js'
import { type Answer, type CheckExports, lazily, type NotShown, TreeModule, WitnessError, type WitnessLimits } from './module.js'
import { TREE_WASM_BASE64 } from './tree-wasm.js'
import { Bytes, type Path } from './value.js'

/** The name signed beside a root. */
export const TREE_FORMAT = 'chronolog/state-tree/v1'

interface TreeExports extends CheckExports {
  build(size: number): number
  edit(tree: number, size: number): number
  record(): void
  recorded(tree: number, size: number): number
  salts_of(size: number): number
  salts_at(tree: number, size: number): number
}

const host = lazily('tree', TREE_WASM_BASE64, module => new TreeModule<TreeExports>(module))
/** Loads the module before its first use, without blocking. */
export const preloadStateTree = host.preload
/** Nodes in use, over all trees. */
export const treeNodes = (): number => host.load().exports.nodes()

/**
 * Where the salts below one place of a private state come from: 32 bytes. Those of a container open all of it and nothing beside it.
 */
export type Salts = Uint8Array & { readonly salts: unique symbol }

/** The salts of a whole state, from the 32-byte key its readers hold. */
export function saltsOf(stateKey: Uint8Array): Salts {
  if (stateKey.length !== 32) throw new Error('STATE_TREE_SECRET: a state key has 32 bytes')
  const module = host.load()
  module.call(new Bytes().put(stateKey), (e, size) => e.salts_of(size))
  return module.output() as Salts
}

const withSalts = (salts: Salts | undefined): Bytes => (salts === undefined ? new Bytes().byte(0) : new Bytes().byte(1).put(salts))

export class Tree {
  readonly #module: TreeModule<TreeExports>
  readonly #salts: Salts | undefined
  #id: number
  private constructor(module: TreeModule<TreeExports>, id: number, salts: Salts | undefined) {
    this.#module = module
    this.#id = id
    this.#salts = salts
  }

  /** The tree of a value; in a private domain with the salts of its place. */
  static of(value: unknown, salts?: Salts): Tree {
    const args = withSalts(salts)
    args.value(value)
    const module = host.load()
    return new Tree(module, module.call(args, (e, size) => e.build(size)) as number, salts)
  }

  /**
   * The state with this root, as far as `witness` shows it. Throws a `WitnessError` unless it leads to `root` within `limits`. From then on each read and
   * change works as on the whole tree. `salts` are needed only to change a private state.
   */
  static open(root: Uint8Array, witness: Uint8Array, limits: WitnessLimits, salts?: Salts): Tree {
    const module = host.load()
    return new Tree(module, module.open(root, witness, limits), salts)
  }

  /** Its number in the module. */
  get #at(): number {
    if (this.#id < 0) throw new Error('STATE_TREE_RELEASED: this tree was given back')
    return this.#id
  }

  get root(): Uint8Array {
    this.#module.exports.digest(this.#at)
    return this.#module.output()
  }

  get(path: Path): Answer | NotShown { return this.#module.get(this.#at, path) }

  /** The state after `edits`, all at once. */
  with(edits: readonly Edit[]): Tree | NotShown {
    const args = withSalts(this.#salts)
    for (const e of edits) {
      args.path(e.path)
      if ('gone' in e) args.byte(0)
      else if ('record' in e) {
        if (e.record.length !== 64) throw new Error('STATE_TREE_RECORD: a record has 64 bytes')
        args.byte(2).put(e.record)
      } else args.byte(1).sized(() => args.value(e.value))
    }
    const id = this.#module.call(args, (exports, size) => exports.edit(this.#at, size))
    return typeof id === 'number' ? new Tree(this.#module, id, this.#salts) : id
  }

  /** The tree of `after`, when this is the one of `before`. */
  next(before: unknown, after: unknown): Tree {
    const tree = this.with(changes(before, after))
    if (!(tree instanceof Tree)) throw new Error('STATE_TREE_MISSING: this tree does not hold the whole state')
    return tree
  }

  /** A witness for everything `run` looks into and changes, starting from this tree. */
  record(run: (tree: Tree) => void): Uint8Array {
    const args = withSalts(this.#salts)
    this.#module.exports.record()
    try {
      run(this)
    } finally {
      this.#module.call(args, (e, size) => e.recorded(this.#at, size))
    }
    return this.#module.output()
  }

  /** The proof of what is at `path`. */
  prove(path: Path): Uint8Array { return this.record(tree => { tree.get(path) }) }

  /** The salts of the place at `path`, for someone who may read all of it. */
  saltsAt(path: Path): Salts {
    this.#module.call(withSalts(this.#salts).path(path), (e, size) => e.salts_at(this.#at, size))
    return this.#module.output() as Salts
  }

  /** Gives the nodes back that no other tree uses. */
  release(): void {
    this.#module.exports.release(this.#at)
    this.#id = -1
  }
}

/** What the state with this root has at `path`, which must come from whoever asks, not from whoever answers. */
export const check = (root: Uint8Array, path: Path, proof: Uint8Array): Answer => host.load().check(root, path, proof)

/**
 * Whether the state with this root has exactly `value` at `path`, with nothing missing and nothing added. For a private state `salts` are those of
 * the place (`saltsAt`).
 */
export function checkWhole(root: Uint8Array, path: Path, proof: Uint8Array, value: unknown, salts?: Salts): boolean {
  const answer = check(root, path, proof)
  if (answer.found === false) return false
  const same = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((x, i) => x === b[i])
  if (answer.found === 'record') return value instanceof Uint8Array && same(value, answer.bytes)
  const tree = Tree.of(value, salts)
  try {
    return same(tree.root, answer.digest)
  } finally {
    tree.release()
  }
}

export { type Answer, changes, type Edit, type NotShown, WitnessError, type WitnessLimits }
export type { Path, Plain, Step } from './value.js'
