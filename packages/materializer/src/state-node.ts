/**
 * How a node of a state tree lies in the content store.
 *
 * A tree names its nodes by their digests, and a link as "number n of that node". It never sees a content hash. A content node keeps its
 * links sorted and each only once, so what they are is written beside them. The bytes of the content node are
 *
 *     number of links (2) ‖ number of contents (2)
 *     for each link, in the node's order: its place in the content node's links (2) ‖ `level` (1) ‖ `near` (2)
 *     for each content, in the order of their hashes: its place there (2)
 *     the node's own bytes
 *
 * with the lower byte of each number first. The links are the content hashes of the nodes below, and of the *contents*: what the node's own
 * values name, such as a file. So a store follows both and knows what a state needs. All of this holds, or it is no node of a state: at most
 * 256 links and 256 contents; at most `MAX_STATE_PART_BYTES` of the node's bytes; every place names a link of the content node; each of those is named, a
 * content only once; `level` is at most 63. A node that breaks one of these is a wrong node (`WrongNodeError`), like one whose digest is
 * another: whoever served the state served a bad copy, and no fact is refused for it.
 *
 * Content hashes of nodes, `level` and `near` are in no digest. So the tree checks what a node says, and nobody checks its links until they
 * are followed. The contents are checked by whoever knows what the values mean: they have to be the ones named in them, no more and no
 * fewer. Otherwise whoever serves a copy could hang content on it that everybody then keeps.
 *
 * The same hash can be a link and a content of one node, since a value may name whatever its author likes. So each has a place of its own.
 *
 * `level` and `near` say where in the tree a part lies, so that a store can put together what is read together. Both follow from what is
 * in the tree, and a link names them for the part it leads to: whoever reads knows where to look for it. One that is wrong leads
 * nowhere, as if the part were missing.
 */
import { prepareCasNode, type CasNode, type PreparedCasNode } from '@chronolog/records'

/** The longest node that a tree makes, without the digests of its links' content. */
export const MAX_STATE_NODE_BYTES = 8_192 + 16 + 256
/** Links of one node: a node holds a digest of 32 bytes for each. */
export const MAX_STATE_NODE_LINKS = 256
/** Contents that one node names: a hash of 32 bytes for each. */
export const MAX_STATE_NODE_CONTENT = 256
/** The longest one in a store. A private state's lie sealed there: that takes up to 64 bytes, and 33 for each content. */
export const MAX_STATE_PART_BYTES = MAX_STATE_NODE_BYTES + 64 + 33 * MAX_STATE_NODE_CONTENT
export const MAX_STATE_LEVEL = 63
export const MAX_STATE_NEAR = 0xffff

/** Where a part of a state is found. Two devices may have cut the same state into other parts, so it is never signed or compared. */
export interface StatePart {
  /** The hash of its content node. */
  readonly hash: string
  /** 0 for the lowest parts, and rising. */
  readonly level: number
  /** The first 16 bits of the place in the tree where it begins. */
  readonly near: number
}

/** What a node is besides its place in the store. */
export interface StateNode {
  readonly bytes: Uint8Array
  /** In the node's order. */
  readonly links: readonly StatePart[]
  /** The hashes of the contents its values name, sorted, each once. */
  readonly content: readonly string[]
}

const COUNTS = 4
const LINK = 5
const CONTENT = 2

/** The content node for a node. */
export function encodeStateNode({ bytes, links, content }: StateNode): CasNode & { readonly prepared: PreparedCasNode } {
  const sorted = [...new Set([...links.map(l => l.hash), ...content])].sort()
  const places = new Map(sorted.map((hash, i) => [hash, i]))
  const from = COUNTS + LINK * links.length, own = from + CONTENT * content.length
  const out = new Uint8Array(own + bytes.length)
  const view = new DataView(out.buffer)
  view.setUint16(0, links.length, true)
  view.setUint16(2, content.length, true)
  links.forEach(({ hash, level, near }, i) => {
    const at = COUNTS + LINK * i
    view.setUint16(at, places.get(hash)!, true)
    out[at + 2] = level
    view.setUint16(at + 3, near, true)
  })
  content.forEach((hash, i) => { view.setUint16(from + CONTENT * i, places.get(hash)!, true) })
  out.set(bytes, own)
  return { bytes: out, links: sorted, prepared: prepareCasNode(out, sorted) }
}

/** The node, or null if this content is no node of a state. */
export function decodeStateNode(node: CasNode): StateNode | null {
  const all = node.bytes
  if (all.length < COUNTS) return null
  const view = new DataView(all.buffer, all.byteOffset, all.length)
  const count = view.getUint16(0, true), contents = view.getUint16(2, true)
  if (count > MAX_STATE_NODE_LINKS || contents > MAX_STATE_NODE_CONTENT) return null
  const from = COUNTS + LINK * count, own = from + CONTENT * contents
  if (all.length < own || all.length - own > MAX_STATE_PART_BYTES) return null
  const named = new Set<string>()
  const links = new Array<StatePart>(count), content = new Array<string>(contents)
  for (let i = 0; i < count; i++) {
    const at = COUNTS + LINK * i
    const hash = node.links[view.getUint16(at, true)]
    const level = all[at + 2]!
    if (hash === undefined || level > MAX_STATE_LEVEL) return null
    links[i] = { hash, level, near: view.getUint16(at + 3, true) }
    named.add(hash)
  }
  for (let i = 0, before = -1; i < contents; i++) {
    const place = view.getUint16(from + CONTENT * i, true)
    const hash = node.links[place]
    if (hash === undefined || place <= before) return null
    before = place
    content[i] = hash
    named.add(hash)
  }
  return named.size === node.links.length ? { bytes: all.subarray(own), links, content } : null
}
