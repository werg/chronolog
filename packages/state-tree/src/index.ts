/**
 * The state tree (docs/STATE_TREE.md): one digest for a whole state, and proofs of what is in it. The rules are in Rust (rust/core/tree); this gives
 * them values and paths.
 *
 * A `Tree` never changes, and shares what stayed the same with the one it was made from. Its nodes are in the module's memory, so whoever
 * holds a tree gives it back with `release`.
 */
import { rightPaths } from '@chronolog/authority/seats'
import { changes, type Edit } from './changes.js'
import { type PlaceKey, putEdits, type TreeExports } from './exports.js'
import { type Answer, lazily, type NotShown, pathLimits, type SeatBinding, TreeKeyError, TreeModule, WitnessError, type WitnessLimits } from './module.js'
import { StateParts } from './parts.js'
import type { ShownRight } from './rights.js'
import { TREE_WASM } from './tree-wasm.js'
import { Bytes, type Path, placesIn } from './value.js'

/** The name signed beside a root. */
export const TREE_FORMAT = 'chronolog/state-tree/v1'

const host = /* @__PURE__ */ lazily('tree', TREE_WASM, module => new TreeModule<TreeExports>(module))
/** Loads the module before its first use, without blocking. */
export const preloadStateTree = (): Promise<void> => host.preload()
/** Whether `tree.wasm` is already compiled or installed in this process. */
export const isStateTreeLoaded = (): boolean => host.isLoaded()
/** Takes `tree.wasm` ready compiled, for a runtime that compiles none itself (workerd). */
export const installStateTree = (module: WebAssembly.Module): void => host.install(module)
/** Nodes in use, over all trees. */
export const treeNodes = (): number => host.load().run(e => e.nodes()) >>> 0

/**
 * All the keys that a state has had, the oldest first; for a part of a state, those of its place (`keysAt`). A state gets another key when a member leaves. What an
 * edit writes gets the last one, and everything else keeps the one it has, which the tree finds out by itself (docs/STATE_TREE.md §8.6).
 */
export type StateKeys = readonly PlaceKey[]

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

/** One of the keys of a whole state, from the 32 bytes that its readers hold. */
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
const putKeys = (args: Bytes, keys: StateKeys): Bytes => keys.reduce(putKey, args.u32(keys.length))

export interface WitnessOptions {
  /**
   * A private state's witness may show the places of entries that nobody asked for. It has to when a key is not there, comes or goes. From a place anyone can
   * try out what the key is, so the default is an error (`STATE_TREE_NEIGHBOUR`).
   */
  readonly neighbours?: boolean
}

export class Tree {
  readonly #module: TreeModule<TreeExports>
  readonly #keys: StateKeys | EditKeys | undefined
  #id: number
  private constructor(module: TreeModule<TreeExports>, id: number, keys: StateKeys | EditKeys | undefined) {
    this.#module = module
    this.#id = id
    this.#keys = keys
  }

  /** The tree of a value; for a private state with its keys, all of it written with the last. */
  static of(value: unknown, keys?: StateKeys): Tree {
    const key = keys?.at(-1)
    if (keys !== undefined && key === undefined) throw new Error('STATE_TREE_SECRET: a private state has a key')
    const args = key === undefined ? new Bytes().byte(0) : putKey(new Bytes().byte(1), key)
    args.value(value)
    const module = host.load()
    return new Tree(module, module.call(args, (e, size) => e.build(size)) as number, keys)
  }

  /**
   * The state with this root, as far as `witness` shows it. Throws a `WitnessError` unless it leads to `root` within `limits`. From then on each read and
   * change works as on the whole tree. `keys` are needed only to change a private state: those of the state, or those of one edit (`EditKeys`).
   */
  static open(root: Uint8Array, witness: Uint8Array, limits: WitnessLimits, keys?: StateKeys | EditKeys): Tree {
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

  /**
   * The same tree for somebody with other keys, for instance when the state gets a new one. It is a tree of its own, so both are given back.
   */
  withKeys(keys: StateKeys): Tree {
    const id = this.#module.call(new Bytes().byte(0), (e, size) => e.edit(this.#at, size)) as number
    return new Tree(this.#module, id, keys)
  }

  /** The state after `edits`, all at once. A private one throws a `TreeKeyError` if none of its keys opens a place on the way. */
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
    else if (keys !== undefined) putKeys(args, keys)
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

  /**
   * Whether exactly `value` stands at `path`, with nothing missing and nothing added. It needs no key, but in a private state all of the place open. A record is no
   * value, not even the byte string with the same bytes; `get` gives all of it.
   */
  holds(path: Path, value: unknown): boolean | NotShown {
    const args = new Bytes().path(path)
    args.value(value)
    const at = this.#at
    const holds = this.#module.call(args, (e, size) => e.holds(at, size))
    return typeof holds === 'number' ? holds === 1 : holds
  }

  /** The proof for `checkWhole`. */
  proveWhole(path: Path, value: unknown, options?: WitnessOptions): Uint8Array { return this.record(tree => { tree.holds(path, value) }, options) }

  /** The keys of the place at `path`, one for each of the state, for someone who may read all of it, now and later: with them it is a state of its own.
   * One made with exactly these keys can be put in here by its root (`known` in `Edit`). */
  keysAt(path: Path): StateKeys {
    const at = this.#at
    const bytes = ask(this.#module, this.#whole().path(path), (e, size) => e.keys_at(at, size))
    return Array.from({ length: bytes.length / 64 }, (_, i) => placeKey(bytes.slice(64 * i, 64 * (i + 1))))
  }

  /** Which of the state's keys the place at `path` was last written with, counted from 0. */
  writtenWith(path: Path): number | NotShown {
    const at = this.#at
    return this.#module.call(this.#whole().path(path), (e, size) => e.written_with(at, size))
  }

  /** The keys that `edits` need and no more, for someone who is to make this one step again. */
  keysFor(edits: readonly Edit[]): EditKeys {
    const at = this.#at
    return ask(this.#module, putEdits(this.#whole(), edits), (e, size) => e.keys_of_edit(at, size)) as EditKeys
  }

  /** A call that begins with the keys of the whole state. */
  #whole(): Bytes {
    if (this.#keys === undefined || this.#keys instanceof Uint8Array) throw new Error('STATE_TREE_SECRET: only whoever has the keys of a whole private state can do this')
    return putKeys(new Bytes(), this.#keys)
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
 * Whether the state with this root has exactly `value` at `path` (`Tree.holds`). `proof` is that of `Tree.proveWhole`; in a public state that of the path is enough.
 * Its size is limited by what was asked, and not by whoever answers.
 */
export function checkWhole(root: Uint8Array, path: Path, proof: Uint8Array, value: unknown): boolean {
  const { places, bytes } = placesIn(value)
  // Every place in it as one more step to a key of a map
  const [around, all] = [pathLimits(path), pathLimits([''])]
  const tree = Tree.open(root, proof, { maxBytes: around.maxBytes + bytes + places * all.maxBytes, maxNodes: around.maxNodes + places * all.maxNodes })
  try {
    const holds = tree.holds(path, value)
    if (typeof holds !== 'boolean') throw new WitnessError('it does not show all of this place')
    return holds
  } finally {
    tree.release()
  }
}

/** What a log knows of one person: the fact that last wrote the seat, the ids of their devices' keys, their cohorts with ends in minutes, and optional committed subject/handle digests. */
export interface Seated {
  readonly fact: Uint8Array
  readonly seat: number
  readonly devices: readonly Uint8Array[]
  readonly cohorts: readonly (readonly [number: number, until: number])[]
  readonly subject?: Uint8Array
  readonly handle?: Uint8Array
}

export interface ShowSeatOptions {
  readonly subject?: boolean
  readonly handle?: boolean
}

const compare = (a: Uint8Array, b: Uint8Array): number => {
  for (let i = 0; i < 32; i++) if (a[i] !== b[i]) return a[i]! - b[i]!
  return 0
}
function putSeated(args: Bytes, person: Seated): Bytes {
  if (person.fact.length !== 32 || person.devices.some(d => d.length !== 32)) throw new Error('SEAT_RECORD: ids have 32 bytes')
  if (person.subject !== undefined && person.subject.length !== 32) throw new Error('SEAT_RECORD: subject digest has 32 bytes')
  if (person.handle !== undefined && person.handle.length !== 32) throw new Error('SEAT_RECORD: handle digest has 32 bytes')
  args.put(person.fact).u32(person.seat).u32(person.devices.length)
  for (const device of [...person.devices].sort(compare)) args.put(device)
  args.u32(person.cohorts.length)
  for (const [number, until] of [...person.cohorts].sort((a, b) => a[0] - b[0])) args.u32(number).u32(until)
  const flags = (person.subject !== undefined ? 1 : 0) | (person.handle !== undefined ? 2 : 0)
  args.byte(flags)
  if (person.subject !== undefined) args.put(person.subject)
  if (person.handle !== undefined) args.put(person.handle)
  return args
}

/** The records of these seats, 64 bytes each; `unnamed` is the record behind the half without a name (`encodeUnnamed` in packages/authority). */
export function seatRecords(people: readonly (Seated & { readonly unnamed: Uint8Array })[]): readonly Uint8Array[] {
  const args = new Bytes()
  for (const person of people) {
    if (person.unnamed.length !== 64) throw new Error('SEAT_RECORD: a record has 64 bytes')
    putSeated(args.put(person.unnamed), person)
  }
  const out = ask(host.load(), args, (e, size) => e.seats(size))
  return people.map((_, i) => out.slice(64 * i, 64 * (i + 1)))
}

/** The opened slots of a seat that show one of its devices, one of its cohorts, and optional committed subject/handle digests, or null if any requested slot is absent. */
export function showSeat(person: Seated, device: Uint8Array, cohort: number, options?: ShowSeatOptions): Uint8Array | null {
  if (device.length !== 32) throw new Error('SEAT_RECORD: ids have 32 bytes')
  const flags = (options?.subject ? 1 : 0) | (options?.handle ? 2 : 0)
  const module = host.load()
  return module.call(putSeated(new Bytes().put(device).u32(cohort).byte(flags), person), (e, size) => e.show_seat(size)) === 1 ? module.output() : null
}

/** What `person` shows of a right they have through `cohort`, from the tree of the log's authority (`checkRight`), or null if their seat lacks any requested slot. */
export function showRight(tree: Tree, audience: string, person: Seated, device: Uint8Array, cohort: number, options?: ShowSeatOptions): ShownRight | null {
  const slots = showSeat(person, device, cohort, options)
  if (slots === null) return null
  const proof = tree.record(t => { for (const path of rightPaths(audience, person.seat, cohort)) t.get(path) })
  return { seat: person.seat, cohort, until: person.cohorts.find(c => c[0] === cohort)![1], slots, proof }
}

export { type Answer, changes, type Edit, type NotShown, pathLimits, type SeatBinding, TreeKeyError, WitnessError, type WitnessLimits }
/** Whether these bytes are a whole number, a byte string, a boolean or null, as most values are, in canonical form. If not they may still be a value, which the module knows. */
function isSmall(value: Uint8Array): boolean {
  const { length } = value, major = value[0]! >> 5, short = value[0]! & 31
  if (major < 2) return short < 24 ? length === 1 : short === 24 ? length === 2 && value[1]! >= 24 : short === 25 ? length === 3 && value[1]! > 0 : short === 26 && length === 5 && (value[1]! | value[2]!) > 0
  if (major === 2) return short < 24 ? length === 1 + short : short === 24 && value[1]! >= 24 && length === 2 + value[1]!
  return major === 7 && short >= 20 && short <= 22 && length === 1
}
/** Whether these bytes are one value that a state can have so many steps from its root. */
export const isTreeValue = (value: Uint8Array, depth: number): boolean => isSmall(value) || host.load().callOn([value], (e, size) => e.whole_value(depth, size)) === 1
/** An empty shelf for states in parts (`StateParts`), of a private state with its keys by number and the number to write with. */
export const stateParts = (keys?: { readonly all: ReadonlyMap<number, PlaceKey>; readonly write: number }, states?: boolean): StateParts => new StateParts(host.load(), keys, states)

export { deriveMapPlaceKey, encodeStepBytes, extractPrivatePathSalt, placeOfStep, seatHandleDigest, seatSubjectDigest } from './witness.js'
export { valuesIn } from './values-in.js'
export type { PlaceKey } from './exports.js'
export type { NewPart, PartLink, PartPlace, PartsTree, PlaceKind, StateParts, TreeWords, WholeAnswer, WordAnswer, WordEdits } from './parts.js'
export type { Path, Plain, Step } from './value.js'
export { type Scope, scopeOf, type Use, useOf } from './uses.js'
