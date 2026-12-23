/**
 * What came of every entry of a domain, as one list under its root (docs/STATE_TREE.md §1): `history` → `{ list, edge }`.
 *
 * `list` is a state of its own that stands there by its root. Nobody has to keep its items: whoever goes on with it needs its right edge alone, a few
 * hundred bytes, and that is `edge`. Whoever has the entries can make any path into it.
 */
import { type Path, type PlaceKey, Tree } from '@chronolog/state-tree'

/** One part of an entry: what was asked of which topic, and what came of it. */
export type PartOutcome = { readonly topic: string; readonly command: string; readonly input: unknown } & ({ readonly answer: unknown } | { readonly refused: string })
/** An entry that folded, the refused ones included. */
export interface EntryOutcome {
  readonly id: Uint8Array
  /** Who signed it. */
  readonly by: Uint8Array
  readonly parts: readonly PartOutcome[]
}
/** The list as far as its next item needs it. */
export interface HistoryEnd { readonly list: Uint8Array; readonly edge: Uint8Array }

/** More than any edge has: a digest a level and what closes the list. */
const EDGE = { maxBytes: 4_096, maxNodes: 256 }
const HERE: Path = []

/** What is to be shown of `tree` so that an item can follow its `count`. */
const edgeOf = (tree: Tree, count: number): Uint8Array => tree.record(at => {
  const next = at.with([{ path: [count], value: null }])
  if (next instanceof Tree) next.release()
}, { neighbours: true })

const ended = (tree: Tree, count: number): HistoryEnd => ({ list: tree.root, edge: edgeOf(tree, count) })

/** The end of a list without items. `keys`: in a private domain those of the list's place, one for each of the group's keys, the newest last. */
export function emptyHistory(keys?: readonly PlaceKey[]): HistoryEnd {
  const tree = Tree.of([], keys)
  try { return ended(tree, 0) } finally { tree.release() }
}

/** How many items a list has, by its end. */
export function historyLength(end: HistoryEnd): number { return opened(end, undefined, (_tree, count) => count) }

/** The end of the list once `items` follow. */
export function historyAfter(end: HistoryEnd, items: readonly EntryOutcome[], keys?: readonly PlaceKey[]): HistoryEnd {
  if (items.length === 0) return end
  return opened(end, keys, (tree, count) => {
    const after = tree.with(items.map((value, i) => ({ path: [count + i], value })))
    if (!(after instanceof Tree)) throw damaged()
    try { return ended(after, count + items.length) } finally { after.release() }
  })
}

const damaged = (): Error => new Error('DOMAIN_STATE_INVALID: the edge of the history')

function opened<T>({ list, edge }: HistoryEnd, keys: readonly PlaceKey[] | undefined, run: (tree: Tree, count: number) => T): T {
  const tree = Tree.open(list, edge, EDGE, keys)
  try {
    const whole = tree.get(HERE)
    if (whole.found !== 'list') throw damaged()
    return run(tree, whole.count)
  } finally { tree.release() }
}
