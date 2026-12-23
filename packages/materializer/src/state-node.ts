/**
 * How a node of a state tree lies in the content store.
 *
 * A tree names its nodes by their digests, and a link as "number n of that node". It never sees a content hash. A content node keeps its
 * links sorted and each only once, so their order is written beside them. The bytes of the content node are
 *
 *     number of links (2, the lower byte first)
 *     for each link, in the node's order: its place in the content node's links (1) ‖ `level` (1) ‖ `near` (2, the lower byte first)
 *     the node's own bytes
 *
 * and its links are the content hashes of the nodes below, as for any content. All of this holds, or it is no node of a state: at most
 * 256 links; at most 8,208 of the node's bytes; every place names a link; every link is named; `level` is at most 63. A node that breaks
 * one of these is a wrong node (`WrongNodeError`), like one whose digest is another: whoever served the state served a bad copy, and no
 * fact is refused for it. Content hashes, `level` and `near` are in no digest. So the tree checks what a node says, and nobody checks its
 * links until they are followed.
 *
 * `level` and `near` say where in the tree a part lies, so that a store can put together what is read together. Both follow from what is
 * in the tree, and a link names them for the part it leads to: whoever reads knows where to look for it. One that is wrong leads
 * nowhere, as if the part were missing.
 */
import { prepareCasNode, type CasNode, type PreparedCasNode } from '@chronolog/records'

/** The longest node, without the digests of its links' content: 8 KiB, and 16 bytes more where a private state's part is sealed. */
export const MAX_STATE_NODE_BYTES = 8_192 + 16
/** Links of one node: a node holds a digest of 32 bytes for each. */
export const MAX_STATE_NODE_LINKS = 256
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

const LINK = 4

/** The content node for a node's bytes and its links, in the node's order. */
export function encodeStateNode(bytes: Uint8Array, links: readonly StatePart[]): CasNode & { readonly prepared: PreparedCasNode } {
  const sorted = [...new Set(links.map(l => l.hash))].sort()
  const places = new Map(sorted.map((hash, i) => [hash, i]))
  const content = new Uint8Array(2 + LINK * links.length + bytes.length)
  const view = new DataView(content.buffer)
  view.setUint16(0, links.length, true)
  links.forEach(({ hash, level, near }, i) => {
    content[2 + LINK * i] = places.get(hash)!
    content[3 + LINK * i] = level
    view.setUint16(4 + LINK * i, near, true)
  })
  content.set(bytes, 2 + LINK * links.length)
  return { bytes: content, links: sorted, prepared: prepareCasNode(content, sorted) }
}

/** The node's bytes and its links in its order, or null if this content is no node of a state. */
export function decodeStateNode(node: CasNode): { readonly bytes: Uint8Array; readonly links: readonly StatePart[] } | null {
  const content = node.bytes
  if (content.length < 2) return null
  const view = new DataView(content.buffer, content.byteOffset, content.length)
  const count = view.getUint16(0, true)
  const start = 2 + LINK * count
  if (count > MAX_STATE_NODE_LINKS || content.length < start || content.length - start > MAX_STATE_NODE_BYTES) return null
  const links = new Array<StatePart>(count)
  const named = new Set<string>()
  for (let i = 0; i < count; i++) {
    const hash = node.links[content[2 + LINK * i]!]
    const level = content[3 + LINK * i]!
    if (hash === undefined || level > MAX_STATE_LEVEL) return null
    links[i] = { hash, level, near: view.getUint16(4 + LINK * i, true) }
    named.add(hash)
  }
  return named.size === node.links.length ? { bytes: content.subarray(start), links } : null
}
