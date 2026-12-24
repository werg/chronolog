/**
 * What came of every entry of a domain, under its root (docs/STATE_TREE.md §1): `history` is a list with one item for each entry that folded, in the order of
 * the fold. The list is a state of its own, and its root stands there. An item is the root of one more: the entry's id, and what came of its commands.
 *
 * Nobody has to keep the items. Whoever goes on with the list needs its right edge alone, a few hundred bytes, which stands beside the root.
 * Whoever has the entries can make any path into it.
 * In a private domain an item's places are hidden with the entry's own seed, and not with a key of the group: so the list is the same under every key, on a
 * device that folded an entry when it came as on one that folds it years later.
 */
import { hexToBytes, utf8 } from '@chronolog/canonical'
import { hkdfSha256 } from '@chronolog/crypto'
import type { FoldedEntry } from '@chronolog/kernel'
import { keyOf, type Path, Tree } from '@chronolog/state-tree'

/** The list as far as its next item needs it. */
export interface HistoryEnd { readonly list: Uint8Array; readonly edge: Uint8Array }

/** More than any edge has: a digest a level and what closes the list. */
const EDGE = { maxBytes: 4_096, maxNodes: 256 }
const HERE: Path = []

/** The tree of an item. The caller gives it back. */
export function outcomeTree({ id, seed, parts }: FoldedEntry): Tree {
  return Tree.of({ id: hexToBytes(id), parts }, seed !== null ? [keyOf(hkdfSha256(seed, hexToBytes(id), utf8('chronolog/outcome'), 32))] : undefined)
}
export function outcomeRoot(entry: FoldedEntry): Uint8Array {
  const tree = outcomeTree(entry)
  try { return tree.root } finally { tree.release() }
}

/** What is to be shown of `tree` so that an item can follow its `count`. */
const edgeOf = (tree: Tree, count: number): Uint8Array => tree.record(at => {
  const next = at.with([{ path: [count], value: null }])
  if (next instanceof Tree) next.release()
}, { neighbours: true })
const ended = (tree: Tree, count: number): HistoryEnd => ({ list: tree.root, edge: edgeOf(tree, count) })

/** How many items a list has, by its end. */
export const historyLength = (end: HistoryEnd): number => opened(end, (_tree, count) => count)

/** `run` on the list once these items follow. `end`: null for a list that begins with them. */
export function withItems<T>(end: HistoryEnd | null, items: readonly Uint8Array[], run: (tree: Tree, count: number) => T): T {
  if (end === null) {
    const tree = Tree.of(items)
    try { return run(tree, items.length) } finally { tree.release() }
  }
  return opened(end, (tree, count) => {
    const after = tree.with(items.map((value, i) => ({ path: [count + i], value })))
    if (!(after instanceof Tree)) throw damaged()
    try { return run(after, count + items.length) } finally { after.release() }
  })
}
/** Its end then. */
export const historyAfter = (end: HistoryEnd | null, items: readonly Uint8Array[]): HistoryEnd => withItems(end, items, ended)

const damaged = (): Error => new Error('DOMAIN_STATE_INVALID: the edge of the history')

function opened<T>({ list, edge }: HistoryEnd, run: (tree: Tree, count: number) => T): T {
  const tree = Tree.open(list, edge, EDGE)
  try {
    const whole = tree.get(HERE)
    if (whole.found !== 'list') throw damaged()
    return run(tree, whole.count)
  } finally { tree.release() }
}
