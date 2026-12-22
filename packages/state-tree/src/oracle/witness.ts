/**
 * A state seen through the nodes somebody handed over, and nothing else: read a path, show that there is nothing, change
 * many entries and get the next root. There is one entry, `openWitness`. It hashes every node once and refuses the lot unless
 * they make the expected root; from then on each read and change works as on the whole tree. What was not handed over is
 * an answer (`missing`), not an error, so a contract or a judge can deal with it.
 *
 * The proof of one path is the witness that opens one path. Its form is a byte (1 with salts, 0 without), then the tree from
 * the top, every part before what is inside it. Numbers are little-endian:
 *
 *     0 stub    digest                            a part that is not opened
 *     1 value   [salt] length (4) bytes           2 record  64 bytes
 *     3 map     count (8) [salt] part of a map    4 list    count (8) [salt] part of a list, unless empty
 *     5 text    count (8) [salt] root             6 bytes   the same
 *
 *     part of a map:   0 stub | 7 empty | 8 leaf: place, what it holds | 9 inner: left part, right part
 *     part of a list:  0 stub | 9 inner: left part, right part unless it lies past the end | at the bottom what the item is
 */
import { equalBytes } from '@chronolog/canonical'
import { type Digest, digestBytes, sameDigest } from './blake3.js'
import { isEmpty, KIND, listDepth, memberSalted, type Path, PIECE_BYTES, SALT_BYTES, type Salted, topDigest, turn, valueDigest } from './layout.js'
import { joinList, type ListInner, type ListNode } from './list.js'
import { joinMap, mapLeafDigest, type MapNode, Missing, type Seen, type Stub } from './map.js'
import { closeList, closeMap, type Edit, nodeAt, type Plain, plainOf, recordNode, topOf, treeEdited, type TreeNode, treeOf } from './tree.js'

const STUB = 0
const VALUE = 1
const RECORD = 2
const MAP = 3
const LIST = 4
const TEXT = 5
const BYTES = 6
const NOTHING = 7
const LEAF = 8
const INNER = 9

/** The most containers inside each other, as in any value. A map can be 256 levels deep in each, so there is no smaller limit on the whole. */
const MAX_CONTAINERS = 64

/** What a state has at a path. */
export type Answer =
  | { readonly found: false }
  | { readonly found: 'value'; readonly digest: Digest; readonly value: Plain }
  | { readonly found: 'record'; readonly digest: Digest; readonly bytes: Uint8Array }
  | { readonly found: 'map' | 'list' | 'text' | 'bytes'; readonly digest: Digest; readonly count: number }
/** The part with this digest would have to be known, and was not handed over. */
export interface NotShown { readonly found: 'missing'; readonly digest: Digest }

export interface WitnessLimits { readonly maxBytes: number; readonly maxNodes: number }

/** What a proof of one path may take. */
const PATH_LIMITS: WitnessLimits = { maxBytes: 1 << 20, maxNodes: 1 << 16 }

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
  readonly #salted: Salted | undefined
  readonly #seen: Seen
  constructor(readonly tree: TreeNode, salted?: Salted, seen?: Seen) {
    this.#salted = salted
    this.#seen = seen
  }

  get root(): Digest { return this.tree.digest }

  get(path: Path): Answer | NotShown {
    return orMissing((): Answer => {
      const node = nodeAt(this.tree, path, this.#seen)
      if (node === undefined) return { found: false }
      const { digest } = node
      if (node.type === 'value') return { found: 'value', digest, value: plainOf(node.bytes)! }
      if (node.type === 'record') return { found: 'record', digest, bytes: node.bytes }
      return { found: node.type, digest, count: topOf(node).count }
    })
  }

  /** The state after `edits`, all at once. */
  with(edits: readonly Edit[]): StateView | NotShown {
    return orMissing(() => new StateView(treeEdited(this.tree, edits, this.#salted, this.#seen), this.#salted, this.#seen))
  }
}

/**
 * The state with this root, as far as `bytes` show it. Throws a `WitnessError` unless they lead to `root` within `limits`.
 * `salted` is needed only to change a private state.
 */
export function openWitness(root: Digest, bytes: Uint8Array, limits: WitnessLimits, salted?: Salted): StateView {
  need(bytes.length <= limits.maxBytes, 'it has too many bytes')
  const tree = new Reader(bytes, limits.maxNodes).tree()
  need(sameDigest(tree.digest, root), 'it does not lead to this root')
  return new StateView(tree, salted)
}

/** A witness for everything `run` does with the state of `tree`. */
export function recordWitness(tree: TreeNode, run: (state: StateView) => void, salted?: Salted): Uint8Array {
  const seen = new Set<object>()
  run(new StateView(tree, salted, seen))
  const w = new Writer(seen, salted !== undefined)
  w.node(tree, salted)
  return w.done()
}

/** The proof of what `tree` has at `path`. */
export const prove = (tree: TreeNode, path: Path, salted?: Salted): Uint8Array => recordWitness(tree, state => state.get(path), salted)

/** What the state with this root has at `path`, which must come from whoever asks, not from whoever answers. */
export function check(root: Digest, path: Path, proof: Uint8Array): Answer {
  const answer = openWitness(root, proof, PATH_LIMITS).get(path)
  need(answer.found !== 'missing', 'it does not show this path')
  return answer
}

/**
 * Whether the state with this root has exactly `value` at `path`, with nothing missing and nothing added. For a private
 * state `salted` is that of the place (`saltedAt`), which opens all of it and nothing beside it.
 */
export function checkWhole(root: Digest, path: Path, proof: Uint8Array, value: unknown, salted?: Salted): boolean {
  const answer = check(root, path, proof)
  if (answer.found === false) return false
  if (answer.found === 'record') return value instanceof Uint8Array && value.length === 64 && equalBytes(value, answer.bytes)
  return sameDigest(treeOf(value, salted).digest, answer.digest)
}

// ---------------------------------------------------------------------------------------------
// The bytes

class Writer {
  #bytes = new Uint8Array(1024)
  #size = 0
  constructor(readonly seen: Set<object>, readonly salted: boolean) { this.#byte(salted ? 1 : 0) }

  done(): Uint8Array { return this.#bytes.slice(0, this.#size) }

  node(node: TreeNode, salts: Salted | undefined): void {
    if (node.type === 'stub' || !this.seen.has(node)) this.#stub(node)
    else if (node.type === 'value') {
      this.#byte(VALUE)
      this.#salt(salts)
      this.#number(node.bytes.length, 4)
      this.#put(node.bytes)
    } else if (node.type === 'record') {
      this.#byte(RECORD)
      this.#put(node.bytes)
    } else {
      this.#byte({ map: MAP, list: LIST, text: TEXT, bytes: BYTES }[node.type])
      this.#number(topOf(node).count, 8)
      this.#salt(salts)
      if (node.type === 'map') this.#map(node.root, salts, false)
      else if (node.type === 'list') { if (node.list.root !== null) this.#list(node.list.root, listDepth(node.list.count), 0, node.list.count, salts) } else this.#put(digestBytes(node.root))
    }
  }

  /** `opened`: the part beside it is empty, so it has to show that it is no single entry. */
  #map(part: MapNode<TreeNode> | null, salts: Salted | undefined, opened: boolean): void {
    if (part === null) this.#byte(NOTHING)
    else if (part.type === 'stub' || !(opened || this.seen.has(part))) this.#stub(part)
    else if (part.type === 'leaf') {
      this.#byte(LEAF)
      this.#put(digestBytes(part.place))
      this.node(part.value, salts && memberSalted(salts, part.place))
    } else {
      this.#byte(INNER)
      this.#map(part.left, salts, part.right === null)
      this.#map(part.right, salts, part.left === null)
    }
  }

  #list(part: ListNode<TreeNode>, level: number, start: number, count: number, salts: Salted | undefined): void {
    if (level === 0) return this.node(part as TreeNode, salts && memberSalted(salts, start))
    if (part.type === 'stub' || !this.seen.has(part)) return this.#stub(part)
    const inner = part as ListInner<TreeNode>
    this.#byte(INNER)
    this.#list(inner.left, level - 1, start, count, salts)
    if (inner.right !== null) this.#list(inner.right, level - 1, start + 2 ** (level - 1), count, salts)
  }

  #stub(part: { readonly digest: Digest }): void { this.#byte(STUB); this.#put(digestBytes(part.digest)) }
  #salt(salts: Salted | undefined): void { if (salts !== undefined) this.#put(salts.salt) }
  #byte(n: number): void { this.#put(Uint8Array.of(n)) }
  #number(n: number, size: 4 | 8): void {
    const b = new Uint8Array(8)
    new DataView(b.buffer).setBigUint64(0, BigInt(n), true)
    this.#put(b.subarray(0, size))
  }
  #put(b: Uint8Array): void {
    if (this.#size + b.length > this.#bytes.length) {
      const more = new Uint8Array(Math.max(2 * this.#bytes.length, this.#size + b.length))
      more.set(this.#bytes)
      this.#bytes = more
    }
    this.#bytes.set(b, this.#size)
    this.#size += b.length
  }
}

class Reader {
  readonly #view: DataView
  readonly #salted: boolean
  #at = 1
  #nodes: number
  #containers = 0
  /** Entries seen in the part of a map being read, and whether a part of it is a stub (which has at least one). */
  #entries = 0
  #stubs = false

  constructor(readonly input: Uint8Array, maxNodes: number) {
    need(input.length > 0 && input[0]! <= 1, 'unknown form')
    this.#view = new DataView(input.buffer, input.byteOffset, input.length)
    this.#salted = input[0] === 1
    this.#nodes = maxNodes
  }

  tree(): TreeNode {
    const tree = this.#node(this.#tag())
    need(this.#at === this.input.length, 'something follows its end')
    return tree
  }

  #node(tag: number): TreeNode {
    if (tag !== MAP && tag !== LIST && tag !== TEXT && tag !== BYTES) return this.#plain(tag)
    need((this.#containers += 1) <= MAX_CONTAINERS, 'it is nested too deep')
    const container = this.#container(tag)
    this.#containers -= 1
    return container
  }

  #plain(tag: number): TreeNode {
    if (tag === STUB) return this.#stub()
    if (tag === VALUE) {
      const salt = this.#salt()
      const bytes = this.#bytes(this.#number(4))
      need(plainOf(bytes) !== undefined, 'a value is not written as a plain value is')
      return { type: 'value', digest: valueDigest(bytes, salt), bytes, ...(salt && { salt }) }
    }
    need(tag === RECORD, 'unknown part')
    return recordNode(this.#bytes(64))
  }

  #container(tag: number): TreeNode {
    const count = this.#number(8)
    const salt = this.#salt()
    if (tag === MAP) {
      const [entries, stubs] = [this.#entries, this.#stubs]
      this.#entries = 0
      this.#stubs = false
      const root = this.#map([])
      need(this.#stubs ? count >= this.#entries : count === this.#entries, 'a count is wrong')
      this.#entries = entries
      this.#stubs = stubs
      return closeMap(root, count, salt)
    }
    if (tag === LIST) return closeList({ count, root: count === 0 ? null : this.#list(listDepth(count), 0, count) }, salt)
    need(count > PIECE_BYTES, 'a short text or byte string is cut in pieces')
    const root = this.#digest()
    const type = tag === TEXT ? 'text' : 'bytes'
    return { type, digest: topDigest(root, KIND[type], count, salt), count, root, ...(salt && { salt }) }
  }

  /** The part of a map that `turns` lead to. */
  #map(turns: number[]): MapNode<TreeNode> | null {
    const tag = this.#tag()
    if (tag === NOTHING) return null
    if (tag === INNER) {
      need(turns.length < 256, 'a map is too deep')
      turns.push(0)
      const left = this.#map(turns)
      turns[turns.length - 1] = 1
      const right = this.#map(turns)
      turns.pop()
      // Beside an empty part there must be more than one entry, and that has to be shown
      if (left === null || right === null) need((left ?? right)?.type === 'inner', 'an entry that is alone in its part is not written as one')
      return joinMap(left, right)
    }
    this.#entries += 1
    if (tag === STUB) {
      this.#stubs = true
      return this.#stub()
    }
    need(tag === LEAF, 'unknown part')
    const place = this.#digest()
    need(turns.every((t, depth) => t === turn(place, depth)), 'an entry stands where its key does not belong')
    const value = this.#node(this.#tag())
    return { type: 'leaf', digest: mapLeafDigest(place, value.digest), place, value }
  }

  #list(level: number, start: number, count: number): ListNode<TreeNode> {
    const tag = this.#tag()
    if (level === 0) return this.#node(tag)
    if (tag === STUB) return this.#stub()
    need(tag === INNER, 'unknown part')
    const half = start + 2 ** (level - 1)
    const left = this.#list(level - 1, start, count)
    return joinList(left, half < count ? this.#list(level - 1, half, count) : null, level)
  }

  #tag(): number {
    need((this.#nodes -= 1) >= 0, 'it has too many nodes')
    this.#need(1)
    return this.input[this.#at++]!
  }

  #stub(): Stub {
    const digest = this.#digest()
    need(!isEmpty(digest), 'an empty part is written out')
    return { type: 'stub', digest }
  }

  #need(size: number): void { need(this.#at + size <= this.input.length, 'it ends too early') }
  #bytes(size: number): Uint8Array {
    this.#need(size)
    return this.input.slice(this.#at, this.#at += size)
  }
  #digest(): Digest {
    this.#need(32)
    const d = new Int32Array(8)
    for (let i = 0; i < 8; i++) d[i] = this.#view.getInt32(this.#at + 4 * i, true)
    this.#at += 32
    return d
  }
  #salt(): Uint8Array | undefined { return this.#salted ? this.#bytes(SALT_BYTES) : undefined }
  #number(size: 4 | 8): number {
    this.#need(size)
    const n = size === 4 ? this.#view.getUint32(this.#at, true) : Number(this.#view.getBigUint64(this.#at, true))
    need(n <= Number.MAX_SAFE_INTEGER, 'a number is too large')
    this.#at += size
    return n
  }
}
