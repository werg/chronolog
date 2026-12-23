/**
 * The state tree (docs/STATE_TREE.md): one digest for a whole state, and proofs of what is in it. The rules are in Rust (rust/core/tree); this gives
 * them values and paths.
 *
 * A `Tree` never changes, and shares what stayed the same with the one it was made from. Its nodes are in the module's memory, so whoever
 * holds a tree gives it back with `release`.
 */
import { changes, type Edit } from './changes.js'
import { type Answer, type CheckExports, lazily, type NotShown, pathLimits, TreeDeviceError, TreeModule, WitnessError, type WitnessLimits } from './module.js'
import { TREE_WASM_BASE64 } from './tree-wasm.js'
import { Bytes, type Path } from './value.js'

/** The name signed beside a root. */
export const TREE_FORMAT = 'chronolog/state-tree/v1'

interface TreeExports extends CheckExports {
  build(size: number): number
  edit(tree: number, size: number): number
  covered(tree: number, size: number): number
  record(): void
  recorded(tree: number, neighbours: number): number
  key_of(size: number): number
  key_at(tree: number, size: number): number
  keys_of_edit(tree: number, size: number): number
  keys_hash(size: number): number
}

const host = lazily('tree', TREE_WASM_BASE64, module => new TreeModule<TreeExports>(module))
/** Loads the module before its first use, without blocking. */
export const preloadStateTree = host.preload
/** Nodes in use, over all trees. */
export const treeNodes = (): number => host.load().run(e => e.nodes()) >>> 0

/**
 * The two keys of one place in a private state, 32 bytes each. `secret` makes the salt of what stands there and leads nowhere else; `inside` opens all that is
 * in the map or list there, now and later. So both are for whoever may read that place for good. Anyone else gets a witness.
 */
export interface PlaceKey { readonly secret: Uint8Array; readonly inside: Uint8Array }

/**
 * The keys that one edit needs, for a judge who makes a private step again and must not become a reader. **The tree cannot tell every wrong one:** at a place
 * that is new, or whose old content stays closed, it gives another root and no error. So keys from somebody else count only if `editKeysHash` of them is what
 * the maker of the step committed to. Then `Tree.covered` tells whether they fit.
 */
export type EditKeys = Uint8Array & { readonly editKeys: unique symbol }

function ask(module: TreeModule<TreeExports>, args: Bytes, run: (exports: TreeExports, size: number) => number): Uint8Array {
  if (typeof module.call(args, run) === 'object') throw new Error('STATE_TREE_MISSING: this tree does not hold the way there')
  return module.output()
}
const placeKey = (bytes: Uint8Array): PlaceKey => ({ secret: bytes.slice(0, 32), inside: bytes.slice(32) })

/** The key of a whole state, from the 32-byte key its readers hold. */
export function keyOf(stateKey: Uint8Array): PlaceKey {
  if (stateKey.length !== 32) throw new Error('STATE_TREE_SECRET: a state key has 32 bytes')
  return placeKey(ask(host.load(), new Bytes().put(stateKey), (e, size) => e.key_of(size)))
}

/** What the maker of a private step commits to, and what a judge compares the handed-over keys with first. */
export const editKeysHash = (keys: EditKeys): Uint8Array => ask(host.load(), new Bytes().put(keys), (e, size) => e.keys_hash(size))

function putKey(args: Bytes, key: PlaceKey): Bytes {
  if (key.secret.length !== 32 || key.inside.length !== 32) throw new Error('STATE_TREE_SECRET: a secret and an inside have 32 bytes each')
  return args.put(key.secret).put(key.inside)
}

function putEdits(args: Bytes, edits: readonly Edit[]): Bytes {
  for (const e of edits) {
    args.path(e.path)
    if ('gone' in e) args.byte(0)
    else if ('record' in e) {
      if (e.record.length !== 64) throw new Error('STATE_TREE_RECORD: a record has 64 bytes')
      args.byte(2).put(e.record)
    } else args.byte(1).sized(() => args.value(e.value))
  }
  return args
}

export interface WitnessOptions {
  /**
   * A private state's witness may show the places of entries that nobody asked for. It has to when a key is not there, comes or goes. From a place anyone can
   * try out what the key is, so the default is an error (`STATE_TREE_NEIGHBOUR`).
   */
  readonly neighbours?: boolean
}

export class Tree {
  readonly #module: TreeModule<TreeExports>
  readonly #keys: PlaceKey | EditKeys | undefined
  #id: number
  private constructor(module: TreeModule<TreeExports>, id: number, keys: PlaceKey | EditKeys | undefined) {
    this.#module = module
    this.#id = id
    this.#keys = keys
  }

  /** The tree of a value; for a private state with the key of its place. */
  static of(value: unknown, key?: PlaceKey): Tree {
    const args = key === undefined ? new Bytes().byte(0) : putKey(new Bytes().byte(1), key)
    args.value(value)
    const module = host.load()
    return new Tree(module, module.call(args, (e, size) => e.build(size)) as number, key)
  }

  /**
   * The state with this root, as far as `witness` shows it. Throws a `WitnessError` unless it leads to `root` within `limits`. From then on each read and
   * change works as on the whole tree. `keys` are needed only to change a private state: that of the whole, or those of one edit (`EditKeys`).
   */
  static open(root: Uint8Array, witness: Uint8Array, limits: WitnessLimits, keys?: PlaceKey | EditKeys): Tree {
    const module = host.load()
    return new Tree(module, module.open(root, witness, limits), keys)
  }

  /** Its number in the module. */
  get #at(): number {
    if (this.#id < 0) throw new Error('STATE_TREE_RELEASED: this tree was given back')
    return this.#id
  }

  get root(): Uint8Array {
    const at = this.#at
    this.#module.run(e => { e.digest(at) })
    return this.#module.output()
  }

  get(path: Path): Answer | NotShown { return this.#module.get(this.#at, path) }

  /** The state after `edits`, all at once. */
  with(edits: readonly Edit[]): Tree | NotShown {
    const id = this.#change(edits, (e, at, size) => e.edit(at, size))
    return typeof id === 'number' ? new Tree(this.#module, id, this.#keys) : id
  }

  /**
   * Whether the keys of this tree cover `edits`: if not, `with` refuses them for that. A judge asks after comparing `editKeysHash` and before `with`, and so tells
   * a step that is bad from keys that do not fit. A part that would have to be open for the answer is `missing`.
   */
  covered(edits: readonly Edit[]): boolean | NotShown {
    const covered = this.#change(edits, (e, at, size) => e.covered(at, size))
    return typeof covered === 'number' ? covered === 1 : covered
  }

  #change(edits: readonly Edit[], run: (exports: TreeExports, at: number, size: number) => number): number | NotShown {
    const keys = this.#keys
    const args = new Bytes().byte(keys === undefined ? 0 : keys instanceof Uint8Array ? 2 : 1)
    if (keys instanceof Uint8Array) args.sized(() => args.put(keys))
    else if (keys !== undefined) putKey(args, keys)
    const at = this.#at
    return this.#module.call(putEdits(args, edits), (exports, size) => run(exports, at, size))
  }

  /** The tree of `after`, when this is the one of `before`. */
  next(before: unknown, after: unknown): Tree {
    const tree = this.with(changes(before, after))
    if (!(tree instanceof Tree)) throw new Error('STATE_TREE_MISSING: this tree does not hold the whole state')
    return tree
  }

  /**
   * A witness for everything `run` looks into and changes, starting from this tree. One may be made while another is. For the witness of an edit that is
   * refused, `run` catches that error itself.
   */
  record(run: (tree: Tree) => void, { neighbours = false }: WitnessOptions = {}): Uint8Array {
    const at = this.#at
    this.#module.run(e => { e.record() })
    const end = (): void => { this.#module.result(e => e.recorded(at, neighbours ? 1 : 0)) }
    try {
      run(this)
    } catch (error) {
      try { end() } catch { /* the first error says more */ }
      throw error
    }
    end()
    return this.#module.output()
  }

  /** The proof of what is at `path`. */
  prove(path: Path, options?: WitnessOptions): Uint8Array { return this.record(tree => { tree.get(path) }, options) }

  /** The key of the place at `path`, for someone who may read all of it, now and later. */
  keyAt(path: Path): PlaceKey {
    const at = this.#at
    return placeKey(ask(this.#module, this.#whole().path(path), (e, size) => e.key_at(at, size)))
  }

  /** The keys that `edits` need and no more, for someone who is to make this one step again. */
  keysFor(edits: readonly Edit[]): EditKeys {
    const at = this.#at
    return ask(this.#module, putEdits(this.#whole(), edits), (e, size) => e.keys_of_edit(at, size)) as EditKeys
  }

  /** A call that begins with the key of the whole state. */
  #whole(): Bytes {
    if (this.#keys === undefined || this.#keys instanceof Uint8Array) throw new Error('STATE_TREE_SECRET: only whoever has the key of a whole private state can hand on keys')
    return putKey(new Bytes(), this.#keys)
  }

  /** Gives the nodes back that no other tree uses. */
  release(): void {
    this.#module.release(this.#at)
    this.#id = -1
  }
}

/** What the state with this root has at `path`, which must come from whoever asks, not from whoever answers. */
export const check = (root: Uint8Array, path: Path, proof: Uint8Array): Answer => host.load().check(root, path, proof)

/**
 * Whether the state with this root has exactly `value` at `path`, with nothing missing and nothing added. For a private state `key` is that of the place
 * (`keyAt`). A record is no value, not even the byte string with the same bytes; `check` gives all of it.
 */
export function checkWhole(root: Uint8Array, path: Path, proof: Uint8Array, value: unknown, key?: PlaceKey): boolean {
  const answer = check(root, path, proof)
  if (answer.found === false || answer.found === 'record') return false
  const tree = Tree.of(value, key)
  try {
    return tree.root.every((byte, i) => byte === answer.digest[i])
  } finally {
    tree.release()
  }
}

export { type Answer, changes, type Edit, type NotShown, pathLimits, TreeDeviceError, WitnessError, type WitnessLimits }
export type { Path, Plain, Step } from './value.js'
