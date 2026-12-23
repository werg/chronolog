/**
 * A state seen through the nodes somebody handed over, and nothing else: read a path, show that there is nothing, change
 * many entries and get the next root. There is one entry, `openWitness`. It hashes every node once and refuses the lot unless
 * they make the expected root; from then on each read and change works as on the whole tree. What was not handed over is
 * an answer (`missing`), not an error, so a contract or a judge can deal with it.
 *
 * The bytes are those of docs/STATE_TREE.md §8.7, and the numbers in comments below are its rules for a reader. It is written from that text, not from the
 * Rust, so that the two can disagree.
 */
import { type Digest, digestBytes, digestOf, sameDigest } from './blake3.js'
import { isEmpty, KIND, listDepth, MAX_DEPTH, type Path, PIECE_BYTES, topDigest, turn, valueDigest } from './layout.js'
import { joinList, type ListInner, type ListNode } from './list.js'
import { joinMap, Look, mapLeafDigest, type MapNode, Missing, type Seen, type Stub } from './map.js'
import { blindNode, closeList, closeMap, type Content, covered, type Edit, holds, type Keys, nodeAt, type Plain, plainOf, recordNode, topOf, treeEdited, type TreeNode } from './tree.js'

/** What a state has at a path. The digest is that of the place, so in a private state its blind. */
export type Answer =
  | { readonly found: false }
  | { readonly found: 'value'; readonly digest: Digest; readonly value: Plain }
  | { readonly found: 'record'; readonly digest: Digest; readonly bytes: Uint8Array }
  | { readonly found: 'map' | 'list' | 'text' | 'bytes'; readonly digest: Digest; readonly count: number }
/** The part with this digest would have to be known, and was not handed over. */
export interface NotShown { readonly found: 'missing'; readonly digest: Digest }

export interface WitnessLimits { readonly maxBytes: number; readonly maxNodes: number }

/** Why a witness is refused. */
export class WitnessError extends Error {
  constructor(reason: string) { super(`STATE_TREE_WITNESS: ${reason}`) }
}

function need(ok: boolean, reason: string): asserts ok {
  if (!ok) throw new WitnessError(reason)
}

const orMissing = <T>(run: () => T): T | NotShown => {
  try { return run() } catch (error) {
    if (error instanceof Missing) return { found: 'missing', digest: error.digest }
    throw error
  }
}

/** A state to read and change, whole or in part. It never changes itself. */
export class StateView {
  readonly #keys: Keys | undefined
  readonly #seen: Seen
  constructor(readonly tree: TreeNode, keys?: Keys, seen?: Seen) {
    this.#keys = keys
    this.#seen = seen
  }

  get root(): Digest { return this.tree.digest }

  get(path: Path): Answer | NotShown {
    return orMissing((): Answer => {
      const at = nodeAt(this.tree, path, this.#seen)
      if (at === undefined) return { found: false }
      const { content, digest } = at
      if (content.type === 'value') return { found: 'value', digest, value: plainOf(content.bytes)! }
      if (content.type === 'record') return { found: 'record', digest, bytes: content.bytes }
      return { found: content.type, digest, count: topOf(content).count }
    })
  }

  /** The state after `edits`, all at once. */
  with(edits: readonly Edit[]): StateView | NotShown {
    return orMissing(() => new StateView(treeEdited(this.tree, edits, this.#keys, this.#seen), this.#keys, this.#seen))
  }

  /** Whether the keys of this view cover `edits`. */
  covered(edits: readonly Edit[]): boolean | NotShown { return orMissing(() => covered(this.tree, edits, this.#keys, this.#seen)) }

  /** Whether exactly `value` stands at `path`. */
  holds(path: Path, value: unknown): boolean | NotShown { return orMissing(() => holds(this.tree, path, value, this.#seen)) }
}

/**
 * The state with this root, as far as `bytes` show it. Throws a `WitnessError` unless they lead to `root` within `limits`.
 * `keys` are needed only to change a private state.
 */
export function openWitness(root: Digest, bytes: Uint8Array, limits: WitnessLimits, keys?: Keys): StateView {
  need(bytes.length <= limits.maxBytes, 'it has too many bytes')
  const tree = new Reader(bytes, limits.maxNodes).tree()
  need(sameDigest(tree.digest, root), 'it does not lead to this root')
  return new StateView(tree, keys)
}

/** A witness for everything `run` does with the state of `tree`. In a private state it shows neighbours only with leave. */
export function recordWitness(tree: TreeNode, run: (state: StateView) => void, keys?: Keys, neighbours = false): Uint8Array {
  const seen = new Look()
  run(new StateView(tree, keys, seen))
  if (seen.neighbours && !neighbours) throw new Error('STATE_TREE_NEIGHBOUR: it would show entries that nobody asked for')
  return Uint8Array.from([tree.type === 'blind' ? 1 : 0, ...placeBytes(tree, seen)])
}

/** The proof of what `tree` has at `path`. */
export const prove = (tree: TreeNode, path: Path, neighbours = false): Uint8Array => recordWitness(tree, state => state.get(path), undefined, neighbours)

/** What a reader allows who knows only the path: every step a key of a map (§8.7, limits). */
export const pathLimits = (path: Path): WitnessLimits =>
  ({ maxBytes: 1 + path.length * (41 + 256 * 34 + 66) + 97 + 4099, maxNodes: 516 * path.length + 2 })

/** What the state with this root has at `path`, which must come from whoever asks, not from whoever answers. */
export function check(root: Digest, path: Path, proof: Uint8Array): Answer {
  const answer = openWitness(root, proof, pathLimits(path)).get(path)
  need(answer.found !== 'missing', 'it does not show this path')
  return answer
}

/** The witness that exactly this value stands at `path`, or that it does not. */
export const proveWhole = (tree: TreeNode, path: Path, value: unknown, neighbours = false): Uint8Array => recordWitness(tree, state => state.holds(path, value), undefined, neighbours)

/** Whether the state with this root has exactly `value` at `path`, with nothing missing and nothing added. In a private state the proof has to show all of the place (`proveWhole`). */
export function checkWhole(root: Digest, path: Path, proof: Uint8Array, value: unknown, limits: WitnessLimits): boolean {
  const holds = openWitness(root, proof, limits).holds(path, value)
  need(typeof holds === 'boolean', 'it does not show all of this place')
  return holds
}

// ---------------------------------------------------------------------------------------------
// The bytes

const CLOSED = 0
const VALUE = 1
const RECORD = 2
const MAP = 3
const LIST = 4
const TEXT = 5
const BYTES = 6
const NOTHING = 7
const ENTRY = 8
const INNER = 9

const number = (n: number, size: 4 | 8): Uint8Array => {
  const b = new Uint8Array(8)
  new DataView(b.buffer).setBigUint64(0, BigInt(n), true)
  return b.subarray(0, size)
}
const closed = (part: { readonly digest: Digest }): number[] => [CLOSED, ...digestBytes(part.digest)]

function placeBytes(place: TreeNode, seen: Look): number[] {
  if (place.type === 'stub' || !seen.has(place)) return closed(place)
  const salt = place.type === 'blind' ? digestBytes(place.salt) : []
  const content = place.type === 'blind' ? place.content : place
  switch (content.type) {
    case 'value': return [VALUE, ...salt, ...number(content.bytes.length, 4), ...content.bytes]
    case 'record': return [RECORD, ...salt, ...content.bytes]
    case 'map': return [MAP, ...salt, ...number(content.count, 8), ...mapBytes(content.root, seen, false)]
    case 'list': return [LIST, ...salt, ...number(content.list.count, 8), ...(content.list.root === null ? [] : listBytes(content.list.root, listDepth(content.list.count), seen))]
    default: return [content.type === 'text' ? TEXT : BYTES, ...salt, ...number(content.count, 8), ...digestBytes(content.root)]
  }
}

/** `alone`: the part beside it is empty, so it has to show that it is no single entry. */
function mapBytes(part: MapNode<TreeNode> | null, seen: Look, alone: boolean): number[] {
  if (part === null) return [NOTHING]
  if (part.type === 'stub' || !(seen.has(part) || alone)) return closed(part)
  if (part.type === 'leaf') return [ENTRY, ...digestBytes(part.place), ...placeBytes(part.value, seen)]
  return [INNER, ...mapBytes(part.left, seen, part.right === null), ...mapBytes(part.right, seen, part.left === null)]
}

function listBytes(part: ListNode<TreeNode>, level: number, seen: Look): number[] {
  if (level === 0) return placeBytes(part as TreeNode, seen)
  if (part.type === 'stub' || !seen.has(part)) return closed(part)
  const { left, right } = part as ListInner<TreeNode>
  return [INNER, ...listBytes(left, level - 1, seen), ...(right === null ? [] : listBytes(right, level - 1, seen))]
}

/** What a map's reader has met in it so far. */
interface Met { shown: number; closed: number }

class Reader {
  readonly #private: boolean
  #at = 1
  #nodes = 0

  constructor(readonly input: Uint8Array, readonly maxNodes: number) {
    // 1
    need(input[0] === 0 || input[0] === 1, 'its first byte is no form')
    this.#private = input[0] === 1
  }

  tree(): TreeNode {
    const tree = this.#place(this.#begin(), 0)
    need(this.#at === this.input.length, 'something follows its end')
    return tree
  }

  /** The place that begins with `tag`, `depth` steps below the root. */
  #place(tag: number, depth: number): TreeNode {
    if (tag === CLOSED) return this.#closed()
    // 9
    need(depth <= MAX_DEPTH, 'a place is too deep')
    need(tag <= BYTES, 'no place begins like this')
    const salt = this.#private ? this.#digest() : undefined
    const content = this.#content(tag, depth)
    return salt === undefined ? content : blindNode(content, salt)
  }

  #content(tag: number, depth: number): Content {
    if (tag === VALUE) {
      const bytes = this.#take(Number(this.#number(4)))
      // 4
      need(plainOf(bytes) !== undefined, 'a plain value is not in its one spelling')
      return { type: 'value', digest: valueDigest(bytes), bytes }
    }
    if (tag === RECORD) return recordNode(this.#take(64))
    const wide = this.#number(8)
    // 5
    need(wide <= BigInt(Number.MAX_SAFE_INTEGER), 'a count is too large')
    const count = Number(wide)
    if (tag === TEXT || tag === BYTES) {
      need(count > PIECE_BYTES, 'a short text or byte string is cut in pieces')
      const type = tag === TEXT ? 'text' : 'bytes'
      const root = this.#digest()
      return { type, digest: topDigest(root, KIND[type], count), count, root }
    }
    // 9
    need(depth < MAX_DEPTH || count === 0, 'a map or list is too deep to have something in it')
    if (tag === LIST) return closeList({ count, root: count === 0 ? null : this.#listPart(listDepth(count), 0, count, depth) })
    const met: Met = { shown: 0, closed: 0 }
    const root = this.#mapPart([], met, depth)
    // 8
    need(met.closed === 0 ? count === met.shown : count >= met.shown + met.closed, 'the count of a map is wrong')
    return closeMap(root, count)
  }

  /** The part of a map to which `turns` lead. */
  #mapPart(turns: readonly (0 | 1)[], met: Met, depth: number): MapNode<TreeNode> | null {
    const tag = this.#begin()
    if (tag === CLOSED) {
      met.closed += 1
      return this.#closed()
    }
    if (tag === NOTHING) return null
    if (tag === ENTRY) {
      met.shown += 1
      const place = this.#digest()
      // 6
      need(turns.every((t, at) => t === turn(place, at)), 'an entry is not where its key belongs')
      const value = this.#place(this.#begin(), depth + 1)
      return { type: 'leaf', digest: mapLeafDigest(place, value.digest), place, value }
    }
    need(tag === INNER, 'no part of a map begins like this')
    need(turns.length < 256, 'a map has more turns than a place has bits')
    const left = this.#mapPart([...turns, 0], met, depth)
    const right = this.#mapPart([...turns, 1], met, depth)
    // 7
    need(left !== null || right?.type === 'inner', 'a part with one entry or none is not written as that')
    need(right !== null || left?.type === 'inner', 'a part with one entry or none is not written as that')
    return joinMap(left, right)
  }

  /** The part of a list with the items from `start`, `level` levels above them. */
  #listPart(level: number, start: number, count: number, depth: number): ListNode<TreeNode> {
    const tag = this.#begin()
    if (level === 0) return this.#place(tag, depth + 1)
    if (tag === CLOSED) return this.#closed()
    need(tag === INNER, 'no part of a list begins like this')
    const middle = start + 2 ** (level - 1)
    const left = this.#listPart(level - 1, start, count, depth)
    return joinList(left, middle >= count ? null : this.#listPart(level - 1, middle, count, depth), level)
  }

  #closed(): Stub {
    const digest = this.#digest()
    // 3
    need(!isEmpty(digest), 'an empty part is written as a closed one')
    return { type: 'stub', digest }
  }

  /** The byte with which a place or a part begins. */
  #begin(): number {
    this.#nodes += 1
    // 2
    need(this.#nodes <= this.maxNodes, 'it has too many nodes')
    return this.#take(1)[0]!
  }
  #take(size: number): Uint8Array {
    need(this.#at + size <= this.input.length, 'it ends too early')
    this.#at += size
    return this.input.slice(this.#at - size, this.#at)
  }
  #digest(): Digest { return digestOf(this.#take(32)) }
  #number(size: 4 | 8): bigint { return this.#take(size).reduceRight((n, b) => n << 8n | BigInt(b), 0n) }
}
