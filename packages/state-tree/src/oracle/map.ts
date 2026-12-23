/**
 * A map as a binary tree by the hash of the key. A part with exactly one entry *is* that leaf and an empty part a
 * constant, so the shape depends on the entries alone, never on how they came. Nodes are never changed in place: a new
 * version shares every part that stayed the same.
 *
 * Any part may be a `Stub`: its digest is known and its content was not handed over (witness.ts). What needs the content
 * throws `Missing`.
 */
import { type Digest, hashPair, sameDigest } from './blake3.js'
import { comparePlaces, EMPTY, turn, USES } from './layout.js'

/** What an entry holds: anything with a digest. */
export interface Hashed { readonly digest: Digest }

/** A part of which only the digest is known. */
export interface Stub { readonly type: 'stub'; readonly digest: Digest }

/** Something was asked of a part that is only a stub. Callers of this package get it as a value (witness.ts). */
export class Missing extends Error {
  constructor(readonly digest: Digest) { super('STATE_TREE_MISSING: a part of the tree was not handed over') }
}

/** The nodes someone looked into, to hand over exactly those, and whether that shows entries of a private map that nobody asked for. */
export class Look extends Set<object> { neighbours = false }
export type Seen = Look | undefined

/** `node`, about to be looked into. */
export function open<N extends { readonly type: string; readonly digest: Digest }>(node: N, seen: Seen): Exclude<N, Stub> {
  if (node.type === 'stub') throw new Missing(node.digest)
  seen?.add(node)
  return node as Exclude<N, Stub>
}

export interface MapLeaf<T extends Hashed> { readonly type: 'leaf'; readonly digest: Digest; readonly place: Digest; readonly value: T }
export interface MapInner<T extends Hashed> {
  readonly type: 'inner'
  readonly digest: Digest
  readonly left: MapNode<T> | null
  readonly right: MapNode<T> | null
}
export type MapNode<T extends Hashed> = MapLeaf<T> | MapInner<T> | Stub

/** One change: the entry at `place` gets `value`, or goes (`null`). */
export interface MapChange<T extends Hashed> { readonly place: Digest; readonly value: T | null }

export const mapRoot = (node: MapNode<Hashed> | null): Digest => node?.digest ?? EMPTY

export const mapLeafDigest = (place: Digest, value: Digest): Digest => hashPair(USES.mapLeaf, place, value)
export const mapInnerDigest = (left: Digest, right: Digest): Digest => hashPair(USES.mapInner, left, right)

const leafOf = <T extends Hashed>(place: Digest, value: T): MapLeaf<T> =>
  ({ type: 'leaf', digest: mapLeafDigest(place, value.digest), place, value })

export function joinMap<T extends Hashed>(left: MapNode<T> | null, right: MapNode<T> | null, seen?: Seen): MapNode<T> | null {
  // What stands alone moves up if it is a leaf, so one has to look
  if (left === null && (right === null || open(right, seen).type === 'leaf')) return right
  if (right === null && open(left!, seen).type === 'leaf') return left
  return { type: 'inner', digest: mapInnerDigest(mapRoot(left), mapRoot(right)), left, right }
}

/** How many entries a change brought, less those it took, how many of its keys were there before, and what it looked into. */
interface Tally { added: number; found: number; readonly seen: Seen }

/** The tree after `changes`, how many entries it has more than before, and how many of the changed keys were there. Only what they touch is hashed. Two changes of one place are refused. */
export function mapWith<T extends Hashed>(node: MapNode<T> | null, changes: readonly MapChange<T>[], seen?: Seen): { readonly root: MapNode<T> | null; readonly added: number; readonly found: number } {
  const sorted = [...changes].sort((a, b) => comparePlaces(a.place, b.place))
  for (let i = 1; i < sorted.length; i++) {
    if (sameDigest(sorted[i - 1]!.place, sorted[i]!.place)) throw new Error('STATE_TREE_TWICE: one entry is changed twice')
  }
  const tally: Tally = { added: 0, found: 0, seen }
  const root = change(node, 0, sorted, 0, sorted.length, tally)
  return { root, added: tally.added, found: tally.found }
}

function change<T extends Hashed>(part: MapNode<T> | null, depth: number, changes: readonly MapChange<T>[], from: number, to: number, tally: Tally): MapNode<T> | null {
  if (from === to) return part
  const node = part && open(part, tally.seen)
  if (node === null || node.type === 'leaf') {
    const entries: (MapLeaf<T> | MapChange<T>)[] = []
    let old = node
    for (let i = from; i < to; i++) {
      const c = changes[i]!
      if (old !== null) {
        const order = comparePlaces(old.place, c.place)
        if (order < 0) entries.push(old)
        if (order === 0) tally.found += 1
        if (order <= 0) old = null
      }
      if (c.value !== null) entries.push(c)
    }
    if (old !== null) entries.push(old)
    tally.added += entries.length - (node === null ? 0 : 1)
    return build(entries, depth, 0, entries.length, tally.seen)
  }
  const middle = firstRight(changes, depth, from, to)
  const left = change(node.left, depth + 1, changes, from, middle, tally)
  const right = change(node.right, depth + 1, changes, middle, to, tally)
  return left === node.left && right === node.right ? node : joinMap(left, right, tally.seen)
}

/** The first of the sorted `entries[from..to)`, which agree before `depth`, that turns right there. */
function firstRight(entries: readonly { readonly place: Digest }[], depth: number, from: number, to: number): number {
  let low = from
  let high = to
  while (low < high) {
    const middle = (low + high) >>> 1
    if (turn(entries[middle]!.place, depth) === 0) low = middle + 1
    else high = middle
  }
  return low
}

function build<T extends Hashed>(entries: readonly (MapLeaf<T> | MapChange<T>)[], depth: number, from: number, to: number, seen: Seen): MapNode<T> | null {
  if (from === to) return null
  if (to - from === 1) {
    const e = entries[from]!
    return 'type' in e ? e : leafOf(e.place, e.value!)
  }
  const middle = firstRight(entries, depth, from, to)
  return joinMap(build(entries, depth + 1, from, middle, seen), build(entries, depth + 1, middle, to, seen), seen)
}

/** The entry at `place`, if there is one. */
export function mapGet<T extends Hashed>(root: MapNode<T> | null, place: Digest, seen?: Seen): T | undefined {
  let part = root
  for (let depth = 0; part !== null; depth++) {
    const node = open(part, seen)
    if (node.type === 'leaf') return sameDigest(node.place, place) ? node.value : undefined
    part = turn(place, depth) === 0 ? node.left : node.right
  }
  return undefined
}
