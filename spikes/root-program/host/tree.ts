/** Builds states of the tree `chronolog/state-tree/v1` (docs/STATE_TREE.md) and holds their nodes by digest, as a device's memory would. */
import { blake3Key, blake3Keyed, blake3Sync, placeOf, utf8, type Blake3Key } from '@chronolog/canonical'

export const INNER = 1, LEAF = 2, TOP = 3, VALUE = 4, RECORD = 5
const use = (name: string): Blake3Key => blake3Key(blake3Sync(utf8(`chronolog/state-tree/v1/${name}`)))
const KEYS: readonly Blake3Key[] = [use('key'), use('map-inner'), use('map-leaf'), use('top'), use('value'), use('record')]

const HEAD = 9 // digest, bytes that follow (tag and content)
/** Nodes: `digest (8 words) | bytes | tag | content`, one after the other, and an index by digest. */
export class Nodes {
  words = new Uint32Array(1 << 16)
  #slots = new Uint32Array(1 << 12)
  #end = 1
  count = 0
  #grow(): void {
    this.#slots = new Uint32Array(this.#slots.length * 2)
    for (let at = 1; at < this.#end; at += HEAD + 1 + ((this.words[at + 8]! - 1) >> 2)) this.#slots[this.#slot(this.words, at)] = at
  }
  /** The slot of the digest at `at` of `from`: where it is, or where it would go. */
  #slot(from: Uint32Array, at: number): number {
    const mask = this.#slots.length - 1
    for (let slot = from[at]! & mask; ; slot = (slot + 1) & mask) {
      const held = this.#slots[slot]!
      if (held === 0) return slot
      const w = this.words
      if (w[held] === from[at] && w[held + 1] === from[at + 1] && w[held + 2] === from[at + 2] && w[held + 3] === from[at + 3] &&
        w[held + 4] === from[at + 4] && w[held + 5] === from[at + 5] && w[held + 6] === from[at + 6] && w[held + 7] === from[at + 7]) return slot
    }
  }
  /** Where the node with the digest at `at` of `from` lies, or 0. */
  find(from: Uint32Array, at: number): number { return this.#slots[this.#slot(from, at)]! }
  put(digest: Uint8Array, tag: number, content: Uint8Array): void {
    const need = this.#end + HEAD + 1 + ((content.length + 3) >> 2)
    if (need > this.words.length) { const more = new Uint32Array(Math.max(need, this.words.length * 2)); more.set(this.words); this.words = more }
    if (this.count * 2 > this.#slots.length) this.#grow()
    const d = new Uint32Array(digest.slice().buffer), slot = this.#slot(d, 0)
    if (this.#slots[slot] !== 0) return
    const at = this.#end
    this.words.set(d, at)
    this.words[at + 8] = 4 + content.length
    this.words[at + 9] = tag
    new Uint8Array(this.words.buffer, 4 * (at + 10), content.length).set(content)
    this.#slots[slot] = at
    this.#end = need
    this.count++
  }
  /** Hash a node and keep it. */
  make(tag: number, content: Uint8Array): Uint8Array {
    const digest = blake3Keyed(KEYS[tag]!, content)
    this.put(digest, tag, content)
    return digest
  }
  get bytes(): number { return this.#end * 4 }
  /** To send to another thread, and there back into nodes. */
  parts(): { words: Uint32Array<ArrayBuffer>; end: number; count: number } { return { words: this.words.slice(0, this.#end), end: this.#end, count: this.count } }
  static from({ words, end, count }: ReturnType<Nodes['parts']>): Nodes {
    const nodes = new Nodes()
    nodes.words = words; nodes.#end = end; nodes.count = count
    nodes.#slots = new Uint32Array(1 << Math.ceil(Math.log2(count * 2 + 2)))
    for (let at = 1; at < end; at += HEAD + 1 + ((words[at + 8]! - 1) >> 2)) nodes.#slots[nodes.#slot(words, at)] = at
    return nodes
  }
}

const join = (a: Uint8Array, b: Uint8Array): Uint8Array => { const out = new Uint8Array(64); out.set(a); out.set(b, 32); return out }
const EMPTY = new Uint8Array(32)
export const record = (nodes: Nodes, a: Uint8Array, b: Uint8Array): Uint8Array => nodes.make(RECORD, join(a, b))

/** A row's bytes as the tree has them: a CBOR byte string. */
export function cborBytes(b: Uint8Array): Uint8Array {
  if (b.length > 1000) throw new Error(`a row of ${b.length} bytes: the spike takes one chunk at most`)
  const head = b.length < 24 ? [0x40 + b.length] : b.length < 256 ? [0x58, b.length] : [0x59, b.length >> 8, b.length & 255]
  return Uint8Array.from([...head, ...b])
}
export interface Row { readonly table: number; readonly key: Uint8Array; readonly value: Uint8Array }
export const keyOf = ({ table, key }: Pick<Row, 'table' | 'key'>): Uint8Array => Uint8Array.from([table, ...key])

/** The map of these rows; its digest. */
export function mapOf(nodes: Nodes, rows: readonly Row[]): Uint8Array {
  const leaves = rows.map(row => ({ place: placeOf(keyOf(row)), value: nodes.make(VALUE, cborBytes(row.value)) }))
    .sort((a, b) => Buffer.compare(a.place, b.place))
  const bit = (place: Uint8Array, depth: number): number => place[depth >> 3]! >> (7 - (depth & 7)) & 1
  const part = (from: number, to: number, depth: number): Uint8Array => {
    if (from === to) return EMPTY
    if (to - from === 1) return nodes.make(LEAF, join(leaves[from]!.place, leaves[from]!.value))
    let middle = from
    while (middle < to && bit(leaves[middle]!.place, depth) === 0) middle++
    return nodes.make(INNER, join(part(from, middle, depth + 1), part(middle, to, depth + 1)))
  }
  const top = new Uint8Array(64)
  top.set(part(0, leaves.length, 0))
  top[32] = 1
  new DataView(top.buffer).setBigUint64(33, BigInt(leaves.length), true)
  return nodes.make(TOP, top)
}
