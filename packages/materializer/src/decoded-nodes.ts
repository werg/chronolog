import { decodeTreeNode, tryDecodePackageNode, type CasNode, type ChronologPackageNode, type ChronologTreeNode } from '@chronolog/records'

// What the package and tree nodes a store holds say, decoded once for as long as it holds them.
// Every run of a program looks through the listings of its packages (Python's library alone names
// 2,000 files). Kept by the node object a store's `getSyncView` answers, so a reader has been given
// the node by its store each time, and nothing stays that the store let go.

const packages = new WeakMap<CasNode, ChronologPackageNode | null>()
const trees = new WeakMap<CasNode, ChronologTreeNode>()

/** `tryDecodePackageNode` of a node read from a store. The result is shared: never change it. */
export function packageNodeOf(node: CasNode): ChronologPackageNode | null {
  let decoded = packages.get(node)
  if (decoded === undefined) packages.set(node, decoded = tryDecodePackageNode(node.bytes, node.links))
  return decoded
}

/** `decodeTreeNode` of a node read from a store: a node that is none throws each time. The result is shared: never change it. */
export function treeNodeOf(node: CasNode): ChronologTreeNode {
  let decoded = trees.get(node)
  if (decoded === undefined) trees.set(node, decoded = decodeTreeNode(node.bytes, node.links))
  return decoded
}
