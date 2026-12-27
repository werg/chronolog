/**
 * A state in parts of a few KB (rust/core/tree/src/nodes.rs), for a store that keeps each by itself. A state is opened from its root alone, and only the
 * parts that somebody looks into are loaded. After a change only the new parts are written. No root depends on where the parts are cut.
 */
import type { Edit } from './changes.js'
import type { NotShown, TreeModule } from './module.js'
import { Bytes, decodeValue, type Path } from './value.js'
import { type PlaceKey, putEdits, type TreeExports } from './exports.js'

/** Where a part that is needed is found: what link `at` of the part `node` names. The root's own part is named by nobody. */
export interface PartPlace { readonly node: Uint8Array; readonly at: number }

/** What a new part names, by its digest, and where that is found: a part made with it by its number, one that link `at` of a known part names, or else the
 * top part of a state of its own. */
export type PartLink = { readonly digest: Uint8Array } & ({ readonly made: number } | PartPlace | { readonly own: true })

/** A new part. Parts come with the ones they name first, and the root's own last. */
export interface NewPart {
  readonly digest: Uint8Array
  readonly bytes: Uint8Array
  readonly links: readonly PartLink[]
  /** 0 for the lowest, and rising. */
  readonly level: number
  /** Where in the outermost map it begins: the first 16 bits of the place. */
  readonly near: number
}

/** What a place holds as a whole, or the parts to load before that can be said. */
export type WholeAnswer = { readonly found: false } | { readonly found: 'value'; readonly value: unknown } | { readonly found: 'lacking'; readonly digests: readonly Uint8Array[] }

/** A state in parts. Its number is only good with the `StateParts` that made it. */
export interface PartsTree { readonly root: Uint8Array; readonly id: number }

export class StateParts {
  readonly #module: TreeModule<TreeExports>
  #id: number

  /**
   * `keys`: those that a private state has had, by number, and which one to write with. `states`: the states that stand in this one with parts of their own
   * (`known` in `Edit`) can be read here too. Whoever doesn't say so has them refused as values that nobody would have cut off.
   */
  constructor(module: TreeModule<TreeExports>, keys?: { readonly all: ReadonlyMap<number, PlaceKey>; readonly write: number }, states = false) {
    this.#module = module
    const parts = keys === undefined ? [] : [u32(keys.write), ...[...keys.all].flatMap(([number, key]) => [u32(number), key.secret, key.inside])]
    this.#id = module.callOn(parts, (e, size) => e.nodes_new(states ? 1 : 0, size)) as number
  }

  get #at(): number {
    if (this.#id < 0) throw new Error('STATE_TREE_RELEASED: these parts were given back')
    return this.#id
  }
  #tree(id: number | NotShown): PartsTree | NotShown {
    if (typeof id !== 'number') return id
    this.#module.run(e => { e.digest(id) })
    return { id, root: this.#module.output() }
  }

  /** The state with this root, of which nothing is loaded. */
  open(root: Uint8Array): PartsTree {
    const at = this.#at
    return { root, id: this.#module.callOn([root], (e, size) => e.nodes_open(at, size)) as number }
  }

  /** The state with this value. */
  of(value: unknown): PartsTree {
    const at = this.#at, args = new Bytes()
    args.value(value)
    return this.#tree(this.#module.call(args, (e, size) => e.nodes_build(at, size))) as PartsTree
  }

  /** The state after `edits`, all at once, or a part that it takes to make them. */
  with(tree: PartsTree, edits: readonly Edit[]): PartsTree | NotShown {
    const at = this.#at
    return this.#tree(this.#module.call(putEdits(new Bytes(), edits), (e, size) => e.nodes_edit(at, tree.id, size)))
  }

  /** All that stands at `path`. What it lacks comes in one answer as far as it can be told, so it is loaded side by side. */
  whole(tree: PartsTree, path: Path): WholeAnswer { return this.#look(path, (e, at, size) => e.nodes_whole(at, tree.id, size)) }

  /** The digest of what stands at `path`, loaded or not, or null; or a part on the way there that is not loaded. */
  digest(tree: PartsTree, path: Path): Uint8Array | null | NotShown {
    const kind = this.#module.call(new Bytes().path(path), (e, size) => e.nodes_digest(tree.id, size))
    return typeof kind !== 'number' ? kind : kind === 0 ? null : this.#module.output()
  }

  /**
   * The witness for what stands at `path`, or that nothing does, made as if the place `start` steps down that path were a state of its own: it leads to the digest
   * that stands there (`digest`). Null if nothing does; or a part that is not loaded. `neighbours`: see `WitnessOptions`.
   */
  proof(tree: PartsTree, start: number, path: Path, { neighbours = false }: { readonly neighbours?: boolean } = {}): Uint8Array | null | NotShown {
    const kind = this.#module.call(new Bytes().u32(start).path(path), (e, size) => e.nodes_proof(tree.id, neighbours ? 1 : 0, size))
    return typeof kind !== 'number' ? kind : kind === 0 ? null : this.#module.output()
  }

  /** One witness for what stands at each of these paths, or a part that is not loaded. */
  proofOf(tree: PartsTree, paths: readonly Path[], { neighbours = false }: { readonly neighbours?: boolean } = {}): Uint8Array | NotShown {
    // Whoever looks for what is missing first doesn't have to end a recording for nothing
    for (const path of paths) {
      const answer = this.#module.get(tree.id, path)
      if (answer.found === 'missing') return answer
    }
    this.#module.run(e => { e.record() })
    for (const path of paths) this.#module.get(tree.id, path)
    this.#module.result(e => e.recorded(tree.id, neighbours ? 1 : 0))
    return this.#module.output()
  }

  /** The keys of the map at `path` as a list in no order that means anything, without what stands under them. Otherwise like `whole`. */
  keys(tree: PartsTree, path: Path): WholeAnswer { return this.#look(path, (e, at, size) => e.nodes_keys(at, tree.id, size)) }

  #look(path: Path, look: (exports: TreeExports, at: number, size: number) => number): WholeAnswer {
    const at = this.#at
    const kind = this.#module.call(new Bytes().path(path), (e, size) => look(e, at, size)) as number
    if (kind === 0) return { found: false }
    const out = this.#module.output()
    if (kind === 1) return { found: 'value', value: decodeValue(out) }
    return { found: 'lacking', digests: Array.from({ length: out.length / 32 }, (_, i) => out.slice(32 * i, 32 * (i + 1))) }
  }

  /** Where the part with this digest is found, or null for the top one. */
  placeOf(digest: Uint8Array): PartPlace | null {
    const at = this.#at
    if (this.#module.callOn([digest], (e, size) => e.nodes_place(at, size)) === 0) return null
    const out = this.#module.output()
    return { node: out.slice(0, 32), at: new DataView(out.buffer, out.byteOffset).getUint32(32, true) }
  }

  /** Takes a part that was asked for. Throws a `WitnessError` if these are not its bytes, and then waits for the right ones. */
  load(digest: Uint8Array, bytes: Uint8Array): void {
    const at = this.#at
    this.#module.callOn([digest, bytes], (e, size) => e.nodes_load(at, size))
  }

  /** The parts of `tree` that nobody has yet: those not given since the last `keep`, and not kept at that. */
  write(tree: PartsTree): readonly NewPart[] | NotShown {
    const at = this.#at
    const count = this.#module.result(e => e.nodes_write(at, tree.id))
    return typeof count === 'number' ? readParts(this.#module.output(), count) : count
  }

  /** The parts of `tree` that `before` doesn't have at the same place (null: all of them), for whoever has all of that state and maybe no other. */
  writeAfter(tree: PartsTree, before: PartsTree | null): readonly NewPart[] | NotShown {
    const at = this.#at
    const count = this.#module.result(e => e.nodes_write_after(at, tree.id, before === null ? 0xffff_ffff : before.id))
    return typeof count === 'number' ? readParts(this.#module.output(), count) : count
  }

  /** For whoever has paths and values as bytes and hands them on (`TreeWords`). */
  words(): TreeWords { return new TreeWords(this.#module, () => this.#at) }

  /**
   * From here on the parts of the states with these roots are kept, and nobody has to have kept any other: `write` gives those again that were made here, and
   * `placeOf` names no part that may be gone. Only parts that were loaded can't be given again, so every state that still lacks some has to be among these.
   */
  keep(roots: readonly Uint8Array[]): void {
    const at = this.#at, args = new Bytes()
    for (const root of roots) args.put(root)
    this.#module.call(args, (e, size) => e.nodes_keep(at, size))
  }

  /** Gives a state back that nobody needs any more. */
  release(tree: PartsTree): void {
    const at = this.#at
    if (!this.#module.lost) this.#module.run(e => { e.nodes_release(at, tree.id) })
  }

  /** Gives all of it back. The states made with it have to be given back before. */
  close(): void {
    const at = this.#at
    if (!this.#module.lost) this.#module.run(e => { e.nodes_free(at) })
    this.#id = -1
  }
}

const u32 = (n: number): Uint8Array => Uint8Array.of(n, n >>> 8, n >>> 16, n >>> 24)
const NOTHING = new Uint8Array(0)

/** Edits, each a path with its new value or null. */
export type WordEdits = readonly (readonly [path: Uint8Array, value: Uint8Array | null])[]
/** As `putEdits` writes them. */
function editParts(edits: WordEdits): Uint8Array[] {
  const parts: Uint8Array[] = []
  for (const [path, value] of edits) if (value === null) parts.push(path, GONE); else parts.push(path, PUT, u32(value.length), value)
  return parts
}
const GONE = Uint8Array.of(0), PUT = Uint8Array.of(1)

/** What stands somewhere: bytes, null for nothing, or the digests of the parts to load before that can be said. */
export type WordAnswer = Uint8Array | null | { readonly lacking: readonly Uint8Array[] }
/** What a place holds: `value` for a plain one, `long` for a long text or byte string. */
export type PlaceKind = 'nothing' | 'value' | 'record' | 'map' | 'list' | 'long'
const PLACE_KINDS: readonly PlaceKind[] = ['nothing', 'value', 'record', 'map', 'list', 'long', 'long']

/**
 * The states of one `StateParts` by bytes: a path as the module reads it, a count (4, the lower byte first) and for each step its length (4) and its bytes; a value in
 * canonical CBOR. A path that is none, or an edit that can't be made, throws an `Error`.
 */
export class TreeWords {
  readonly #module: TreeModule<TreeExports>
  readonly #of: () => number
  constructor(module: TreeModule<TreeExports>, of: () => number) { this.#module = module; this.#of = of }

  #say(kind: number | NotShown): WordAnswer {
    if (typeof kind !== 'number') return { lacking: [kind.digest] }
    if (kind === 0) return null
    const out = this.#module.output()
    return kind === 1 ? out : { lacking: Array.from({ length: out.length / 32 }, (_, i) => out.slice(32 * i, 32 * (i + 1))) }
  }
  /** All that stands there. */
  value(tree: PartsTree, path: Uint8Array): WordAnswer {
    const at = this.#of()
    return this.#say(this.#module.callOn([path], (e, size) => e.nodes_whole(at, tree.id, size)))
  }
  /** What stands there: a plain value, or how much, bytes of a long text or byte string, members of a map or list. */
  place(tree: PartsTree, path: Uint8Array): { readonly kind: PlaceKind; readonly count: number; readonly value?: Uint8Array } | { readonly lacking: readonly Uint8Array[] } {
    const kind = this.#module.callOn([path], (e, size) => e.get(tree.id, size))
    if (typeof kind !== 'number') return { lacking: [kind.digest] }
    const name = PLACE_KINDS[kind]!
    if (kind === 0) return { kind: name, count: 0 }
    const out = this.#module.output()
    if (kind === 1) return { kind: name, count: 1, value: out.subarray(32) }
    return { kind: name, count: kind === 2 ? 64 : Number(new DataView(out.buffer, out.byteOffset).getBigUint64(32, true)) }
  }
  /** Up to `most` keys of the map there that come after the key `after`, each with its length (4) before it. */
  list(tree: PartsTree, path: Uint8Array, most: number, after: Uint8Array = NOTHING): WordAnswer {
    const at = this.#of()
    return this.#say(this.#module.callOn([path, u32(most), after], (e, size) => e.nodes_list(at, tree.id, size)))
  }
  /** The same for the keys under which `tree` has something else than `was`. */
  differ(was: PartsTree, tree: PartsTree, path: Uint8Array, most: number, after: Uint8Array = NOTHING): WordAnswer {
    const at = this.#of()
    return this.#say(this.#module.callOn([path, u32(most), after], (e, size) => e.nodes_differ(at, was.id, tree.id, size)))
  }
  /** The state after the edits, each a path with its new value or null. `keys`: those of this one edit, for a tree from a witness (`open`). */
  with(tree: PartsTree, edits: WordEdits, keys?: Uint8Array): PartsTree | NotShown {
    const at = this.#of(), parts = editParts(edits)
    const id = keys === undefined ? this.#module.callOn(parts, (e, size) => e.nodes_edit(at, tree.id, size))
      : this.#module.callOn([keys.length === 0 ? Uint8Array.of(0) : Uint8Array.of(2), ...keys.length === 0 ? [] : [u32(keys.length), keys], ...parts], (e, size) => e.nodes_edit_with(at, tree.id, size))
    return typeof id !== 'number' ? id : this.#tree(id)
  }
  #tree(id: number): PartsTree {
    this.#module.run(e => { e.digest(id) })
    return { id, root: this.#module.output() }
  }

  // ---- for a judge ----

  /** Notes from here on what is looked into. */
  record(): void { this.#module.run(e => { e.record() }) }
  /** The witness for all since the last `record` that has no such end yet, as far as it lies in `tree`. */
  recorded(tree: PartsTree, neighbours: boolean): Uint8Array {
    this.#module.result(e => e.recorded(tree.id, neighbours ? 1 : 0))
    return this.#module.output()
  }
  /** Ends a recording that nobody needs. */
  unrecorded(tree: PartsTree): void { this.#module.run(e => { e.recorded(tree.id, 1) }) }
  /** The keys that these edits of a private state need, from all it has, the one to write with last. */
  keysFor(tree: PartsTree, edits: WordEdits, keys: readonly PlaceKey[]): Uint8Array {
    const parts = editParts(edits)
    this.#module.callOn([u32(keys.length), ...keys.flatMap(k => [k.secret, k.inside]), ...parts], (e, size) => e.keys_of_edit(tree.id, size))
    return this.#module.output()
  }
  /** Whether the keys of one edit cover it. */
  covered(tree: PartsTree, edits: WordEdits, keys: Uint8Array): boolean | NotShown {
    const parts = editParts(edits)
    const covered = this.#module.callOn([Uint8Array.of(2), u32(keys.length), keys, ...parts], (e, size) => e.covered(tree.id, size))
    return typeof covered === 'number' ? covered === 1 : covered
  }
  /** The state with this root as far as `witness` shows it. */
  open(root: Uint8Array, witness: Uint8Array): PartsTree { return this.#tree(this.#module.open(root, witness, { maxBytes: 2 ** 26, maxNodes: 2 ** 20 })) }
  /** Takes in the keys of maps and the pieces of long values that `value` has: a witness has only their places and digests. */
  told(value: Uint8Array): void {
    const at = this.#of()
    this.#module.callOn([value], (e, size) => e.nodes_told(at, size))
  }
}

function readParts(out: Uint8Array, count: number): NewPart[] {
  const view = new DataView(out.buffer, out.byteOffset, out.length)
  let at = 0
  const take = (size: number): Uint8Array => out.slice(at, at += size)
  const number = (): number => { at += 4; return view.getUint32(at - 4, true) }
  return Array.from({ length: count }, () => {
    const digest = take(32), level = out[at++]!, near = view.getUint16(at, true)
    at += 2
    const names = number(), size = number()
    const links = Array.from({ length: names }, (): PartLink => {
      const digest = take(32), kind = out[at++]
      return kind === 0 ? { digest, made: number() } : kind === 1 ? { digest, node: take(32), at: number() } : { digest, own: true }
    })
    return { digest, bytes: take(size), links, level, near }
  })
}
