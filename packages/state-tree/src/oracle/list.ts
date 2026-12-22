/**
 * A list as a binary tree by number, filled from the left. Its depth follows from its length, and what lies past the end is
 * a known constant for each size. Nodes are never changed in place, and any part may be a `Stub` (map.ts).
 */
import { type Digest, hashPair } from './blake3.js'
import { emptyList, listDepth, USES } from './layout.js'
import { type Hashed, open, type Seen, type Stub } from './map.js'

export interface ListInner<T extends Hashed> {
  readonly type: 'inner'
  readonly digest: Digest
  readonly left: ListNode<T>
  readonly right: ListNode<T> | null
}
/** At the bottom an item itself, above it an inner node. How deep it is says which. */
export type ListNode<T extends Hashed> = T | ListInner<T> | Stub

/** The items a list has: `root` is null when it is empty. */
export interface List<T extends Hashed> { readonly count: number; readonly root: ListNode<T> | null }

export interface ListChange<T extends Hashed> { readonly index: number; readonly value: T }

export const EMPTY_LIST: List<never> = { count: 0, root: null }

export const listRoot = (list: List<Hashed>): Digest => list.root?.digest ?? emptyList(0)
export const listInnerDigest = (left: Digest, right: Digest): Digest => hashPair(USES.listInner, left, right)

export function joinList<T extends Hashed>(left: ListNode<T>, right: ListNode<T> | null, level: number): ListInner<T> {
  return { type: 'inner', digest: listInnerDigest(left.digest, right?.digest ?? emptyList(level - 1)), left, right }
}

/** The list cut or grown to `count` items, with `changes`. Every item past the old end must be among them, once. */
export function listWith<T extends Hashed>(list: List<T>, count: number, changes: readonly ListChange<T>[], seen?: Seen): List<T> {
  const sorted = [...changes].sort((a, b) => a.index - b.index)
  sorted.forEach((c, i) => {
    if (!Number.isSafeInteger(c.index) || c.index < 0 || c.index >= count) throw new Error('STATE_TREE_INDEX: a change past the end of the list')
    if (sorted[i - 1]?.index === c.index) throw new Error('STATE_TREE_TWICE: one item is changed twice')
  })
  const grown = count - list.count
  if (grown > 0 && (sorted.length < grown || sorted[sorted.length - grown]!.index !== list.count)) throw new Error('STATE_TREE_GAP: a new item is missing')
  if (count === 0) return EMPTY_LIST as List<T>
  const depth = listDepth(count)
  let root = list.root
  // Shorter: the part that stays is the leftmost. Longer: the old tree becomes the leftmost part
  for (let d = listDepth(list.count); d > depth; d--) root = open(root as ListInner<T> | Stub, seen).left
  const old = root === null ? 0 : listDepth(list.count)
  return { count, root: change(root, Math.min(old, depth), depth, 0, count, list.count, sorted, 0, sorted.length, seen) }
}

/** The part of `2 ** level` items from `start`. `node` is the old one, `height` levels high (lower than `level` only at the left edge). */
function change<T extends Hashed>(node: ListNode<T> | null, height: number, level: number, start: number, count: number, before: number, changes: readonly ListChange<T>[], from: number, to: number, seen: Seen): ListNode<T> {
  const size = 2 ** level
  if (level === 0) return from === to ? node! : changes[from]!.value
  // Unchanged, and the end of the list does not move inside it
  if (from === to && height === level && (count === before || Math.min(count, before) >= start + size)) return node!
  const half = start + size / 2
  let middle = from
  for (let high = to; middle < high;) {
    const m = (middle + high) >>> 1
    if (changes[m]!.index < half) middle = m + 1
    else high = m
  }
  const inner = node !== null && height === level ? open(node as ListInner<T> | Stub, seen) : null
  const oldLeft = inner === null ? node : inner.left
  const left = change(oldLeft, inner === null ? height : level - 1, level - 1, start, count, before, changes, from, middle, seen)
  const right = half >= count ? null : change(inner?.right ?? null, inner?.right ? level - 1 : 0, level - 1, half, count, before, changes, middle, to, seen)
  return inner !== null && left === inner.left && right === inner.right ? inner : joinList(left, right, level)
}

/** Item `index`, if the list is that long. */
export function listGet<T extends Hashed>(list: List<T>, index: number, seen?: Seen): T | undefined {
  if (!Number.isSafeInteger(index) || index < 0 || index >= list.count) return undefined
  let node = list.root!
  for (let level = listDepth(list.count) - 1; level >= 0; level--) {
    const inner = open(node as ListInner<T> | Stub, seen)
    node = Math.floor(index / 2 ** level) % 2 === 0 ? inner.left : inner.right!
  }
  return node as T
}
