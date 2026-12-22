/**
 * The state tree of a value (docs/STATE_TREE.md §1): an object or a `Map` is a map of its members, an array a list, a
 * long text or byte string a list of pieces, and anything else a plain value in the kernel's canonical encoding. There is
 * no size below which an object stays whole, so a path to one member shows no other.
 */
import { DEFAULT_DECODE_LIMITS, decodeCanonicalCbor, encodeCanonicalCbor, equalBytes, utf8 } from '@chronolog/canonical'
import type { Digest } from './blake3.js'
import {
  type Kind, KIND, keyBytes, memberSalted, type Path, PIECE_BYTES, pieceDigest, placeOf, recordDigest, type Salted, type Step, topDigest, valueDigest,
} from './layout.js'
import { EMPTY_LIST, type List, type ListChange, listGet, listRoot, listWith } from './list.js'
import { type MapChange, mapGet, type MapNode, mapRoot, mapWith, open, type Seen, type Stub } from './map.js'

/** `salt`, here and below: the one a witness showed. A tree made from its value derives them (`Salted`). */
export interface ValueNode { readonly type: 'value'; readonly digest: Digest; readonly bytes: Uint8Array; readonly salt?: Uint8Array }
export interface RecordNode { readonly type: 'record'; readonly digest: Digest; readonly bytes: Uint8Array }
export interface TreeMap { readonly type: 'map'; readonly digest: Digest; readonly count: number; readonly root: MapNode<TreeNode> | null; readonly salt?: Uint8Array }
export interface TreeList { readonly type: 'list'; readonly digest: Digest; readonly list: List<TreeNode>; readonly salt?: Uint8Array }
export interface PieceNode { readonly digest: Digest; readonly bytes: Uint8Array }
/** A text or byte string over `PIECE_BYTES`, `count` bytes long. A witness shows no pieces of it. */
export interface LongNode { readonly type: 'text' | 'bytes'; readonly digest: Digest; readonly count: number; readonly root: Digest; readonly list?: List<PieceNode>; readonly salt?: Uint8Array }
export type TreeNode = ValueNode | RecordNode | TreeMap | TreeList | LongNode | Stub

/** The kind, count and root a container's `top` closes. */
export function topOf(node: TreeMap | TreeList | LongNode): { readonly kind: Kind; readonly count: number; readonly root: Digest } {
  if (node.type === 'map') return { kind: KIND.map, count: node.count, root: mapRoot(node.root) }
  if (node.type === 'list') return { kind: KIND.list, count: node.list.count, root: listRoot(node.list) }
  return { kind: KIND[node.type], count: node.count, root: node.root }
}

/** `count` entries under `root` as one node, to put into another map or list. */
export function closeMap(root: MapNode<TreeNode> | null, count: number, salt?: Uint8Array): TreeMap {
  return { type: 'map', digest: topDigest(mapRoot(root), KIND.map, count, salt), count, root, ...(salt && { salt }) }
}

export function closeList(list: List<TreeNode>, salt?: Uint8Array): TreeList {
  return { type: 'list', digest: topDigest(listRoot(list), KIND.list, list.count, salt), list, ...(salt && { salt }) }
}

/** Exactly 64 bytes laid out by someone's own rules. */
export const recordNode = (bytes: Uint8Array): RecordNode => ({ type: 'record', digest: recordDigest(bytes), bytes })

/** The tree of `value`; in a private domain with the salts of its place. */
export function treeOf(value: unknown, salted?: Salted): TreeNode {
  if (Array.isArray(value)) {
    const items = Array.from(value as unknown[], (v, index): ListChange<TreeNode> => ({ index, value: treeOf(v, below(salted, index)) }))
    return closeList(listWith(EMPTY_LIST as List<TreeNode>, items.length, items), salted?.salt)
  }
  if (isObject(value)) {
    const entries: MapChange<TreeNode>[] = []
    for (const [key, v] of members(value)) {
      const place = placeOf(key)
      entries.push({ place, value: treeOf(v, below(salted, place)) })
    }
    return closeMap(mapWith(null, entries).root, entries.length, salted?.salt)
  }
  return plainNode(value, salted)
}

const below = (salted: Salted | undefined, member: Digest | number): Salted | undefined => (salted === undefined ? undefined : memberSalted(salted, member))

function plainNode(value: unknown, salted: Salted | undefined): ValueNode | LongNode {
  // No text of fewer characters than a third of the limit can pass it in UTF-8
  if (typeof value === 'string' && value.length * 3 > PIECE_BYTES) {
    keyBytes(value)
    const bytes = utf8(value)
    if (bytes.length > PIECE_BYTES) return longNode('text', bytes, salted)
  }
  if (value instanceof Uint8Array && value.length > PIECE_BYTES) return longNode('bytes', value, salted)
  const bytes = plainBytes(value)
  return { type: 'value', digest: valueDigest(bytes, salted?.salt), bytes, ...(salted && { salt: salted.salt }) }
}

function longNode(type: 'text' | 'bytes', bytes: Uint8Array, salted: Salted | undefined): LongNode {
  const pieces: ListChange<PieceNode>[] = []
  for (let at = 0, index = 0; at < bytes.length; at += PIECE_BYTES, index += 1) {
    const piece = bytes.slice(at, at + PIECE_BYTES)
    pieces.push({ index, value: { digest: pieceDigest(piece, below(salted, index)?.salt), bytes: piece } })
  }
  const list = listWith(EMPTY_LIST as List<PieceNode>, pieces.length, pieces)
  const root = listRoot(list)
  return { type, digest: topDigest(root, KIND[type], bytes.length, salted?.salt), count: bytes.length, root, list, ...(salted && { salt: salted.salt }) }
}

/** A plain value's bytes, as `encodeKernelCbor` writes them (tree.test.ts compares the two). */
export function plainBytes(value: unknown): Uint8Array {
  if (value === undefined || value === null) return encodeCanonicalCbor(null)
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('STATE_TREE_VALUE: a number is not finite')
    return encodeCanonicalCbor(Number.isSafeInteger(value) ? BigInt(value) : new Map([['$f64', String(value)]]))
  }
  if (typeof value === 'string') keyBytes(value)
  else if (typeof value !== 'boolean' && typeof value !== 'bigint' && !(value instanceof Uint8Array)) throw new Error(`STATE_TREE_VALUE: ${typeof value} is no value`)
  return encodeCanonicalCbor(value)
}

export type Plain = null | boolean | number | bigint | string | Uint8Array

/** The plain value `bytes` spell, or undefined when `treeOf` would not have written them. */
export function plainOf(bytes: Uint8Array): Plain | undefined {
  try {
    let value: unknown = decodeCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
    if (value instanceof Map) value = Number(value.get('$f64'))
    else if (typeof value === 'bigint' && Number.isSafeInteger(Number(value))) value = Number(value)
    const node = plainNode(value, undefined)
    return node.type === 'value' && equalBytes(node.bytes, bytes) ? value as Plain : undefined
  } catch {
    return undefined
  }
}

const isObject = (value: unknown): value is object => typeof value === 'object' && value !== null && !(value instanceof Uint8Array) && !Array.isArray(value)

/** The members of an object (those not `undefined`) or a `Map`. */
function members(value: object): readonly (readonly [Step, unknown])[] {
  return value instanceof Map ? [...value as Map<Step, unknown>] : Object.entries(value).filter(([, v]) => v !== undefined)
}

// ---------------------------------------------------------------------------------------------
// From one state to the next

/** What to change, found without touching the tree. */
type Change =
  | { readonly kind: 'record'; readonly bytes: Uint8Array }
  | { readonly kind: 'steps'; readonly steps: Map<string, { readonly step: Step; change: Change | null }> }
  | { readonly kind: 'set'; readonly value: unknown }
  | { readonly kind: 'map'; readonly members: readonly (readonly [Step, Change | null])[] }
  | { readonly kind: 'list'; readonly count: number; readonly items: readonly (readonly [number, Change])[] }

function difference(before: unknown, after: unknown): Change | null {
  if (Object.is(before, after)) return null
  if (Array.isArray(before) && Array.isArray(after)) {
    const items: [number, Change][] = []
    for (let i = 0; i < after.length; i++) {
      const c = i < before.length ? difference(before[i] ?? null, after[i] ?? null) : { kind: 'set', value: after[i] } as const
      if (c !== null) items.push([i, c])
    }
    return items.length === 0 && before.length === after.length ? null : { kind: 'list', count: after.length, items }
  }
  if (isObject(before) && isObject(after)) {
    const changed: [Step, Change | null][] = []
    if (before instanceof Map || after instanceof Map) {
      // Seldom, so by content: an object and a `Map` with the same members have the same tree
      const old = new Map(members(before))
      const now = new Map(members(after))
      for (const [key, v] of now) add(changed, key, old.has(key), old.get(key), v)
      for (const key of old.keys()) if (!now.has(key)) changed.push([key, null])
    } else {
      const old = before as Record<string, unknown>
      const now = after as Record<string, unknown>
      const has = (o: object, key: string): boolean => Object.prototype.hasOwnProperty.call(o, key)
      for (const key of Object.keys(now)) if (now[key] !== undefined) add(changed, key, has(old, key) && old[key] !== undefined, old[key], now[key])
      for (const key of Object.keys(old)) if (old[key] !== undefined && (!has(now, key) || now[key] === undefined)) changed.push([key, null])
    }
    return changed.length === 0 ? null : { kind: 'map', members: changed }
  }
  if (before instanceof Uint8Array && after instanceof Uint8Array && before.length === after.length && before.every((b, i) => b === after[i])) return null
  return { kind: 'set', value: after }
}

function add(changed: [Step, Change | null][], key: Step, known: boolean, before: unknown, after: unknown): void {
  const c = known ? difference(before ?? null, after ?? null) : { kind: 'set', value: after } as const
  if (c !== null) changed.push([key, c])
}

/**
 * The tree of `after`, made from `tree`, which is the one of `before`. It hashes only what differs, and shares the rest.
 * The two values are compared member by member, so parts that are the same object cost nothing.
 */
export function treeWith(tree: TreeNode, before: unknown, after: unknown, salted?: Salted): TreeNode {
  const c = difference(before, after)
  return c === null ? tree : apply(tree, c, salted)
}

/** One edit: a value or a record at `path`, or nothing there any more. A list grows by an edit at its end. */
export type Edit = { readonly path: Path } & ({ readonly value: unknown } | { readonly record: Uint8Array } | { readonly gone: true })

/** The tree after `edits`, all at once. Every place an edit goes through must exist; no edit may lie inside another. */
export function treeEdited(tree: TreeNode, edits: readonly Edit[], salted?: Salted, seen?: Seen): TreeNode {
  let root: Change | null = null
  for (const e of edits) {
    const end: Change | null = 'gone' in e ? null : 'record' in e ? { kind: 'record', bytes: e.record } : { kind: 'set', value: e.value }
    if (e.path.length === 0) {
      if (edits.length > 1) throw new Error('STATE_TREE_TWICE: one place is changed twice')
      if (end === null) throw new Error('STATE_TREE_EDIT: a state cannot go')
      return apply(undefined, end, salted, seen)
    }
    root ??= { kind: 'steps', steps: new Map() }
    let at: Change & { kind: 'steps' } = root as Change & { kind: 'steps' }
    e.path.forEach((step, i) => {
      const name = typeof step === 'string' ? `t${step}` : step instanceof Uint8Array ? `b${String(step)}` : `n${step}`
      const known = at.steps.get(name)
      const last = i === e.path.length - 1
      if (known !== undefined && (last || known.change?.kind !== 'steps')) throw new Error('STATE_TREE_TWICE: one place is changed twice')
      const next = known?.change ?? (last ? end : { kind: 'steps', steps: new Map() } as const)
      if (known === undefined) at.steps.set(name, { step, change: next })
      if (!last) at = next as Change & { kind: 'steps' }
    })
  }
  return root === null ? tree : apply(tree, root, salted, seen)
}

function apply(part: TreeNode | undefined, c: Change, salted: Salted | undefined, seen?: Seen): TreeNode {
  if (c.kind === 'set') return treeOf(c.value, salted)
  if (c.kind === 'record') return recordNode(c.bytes)
  const node = part && open(part, seen)
  if (node !== undefined && 'salt' in node && salted === undefined) throw new Error('STATE_TREE_SECRET: a private state is changed only with its secret')
  const inside = (m: Change | null, old: () => TreeNode | undefined, below: Salted | undefined): TreeNode | null =>
    (m === null ? null : apply(m.kind === 'set' || m.kind === 'record' ? undefined : old(), m, below, seen))
  if (node?.type === 'map' && c.kind !== 'list') {
    const members = c.kind === 'map' ? c.members : [...c.steps.values()].map(s => [s.step, s.change] as const)
    const { root, added } = mapWith(node.root, members.map(([key, m]): MapChange<TreeNode> => {
      const place = placeOf(key)
      return { place, value: inside(m, () => mapGet(node.root, place, seen), below(salted, place)) }
    }), seen)
    return root === node.root ? node : closeMap(root, node.count + added, salted?.salt)
  }
  if (node?.type === 'list' && c.kind !== 'map') {
    const items = c.kind === 'list' ? c.items : [...c.steps.values()].map(({ step, change }) => {
      if (typeof step !== 'number' && typeof step !== 'bigint') throw new Error('STATE_TREE_EDIT: an item of a list has a number')
      if (change === null) throw new Error('STATE_TREE_EDIT: an item of a list cannot go')
      return [Number(step), change] as const
    })
    const count = c.kind === 'list' ? c.count : items.reduce((n, [index]) => Math.max(n, index + 1), node.list.count)
    return closeList(listWith(node.list, count, items.map(([index, m]): ListChange<TreeNode> =>
      ({ index, value: inside(m, () => listGet(node.list, index, seen), below(salted, index))! })), seen), salted?.salt)
  }
  throw new Error('STATE_TREE_EDIT: an edit goes through a place that is not there, or that has nothing inside')
}

/** The node at `path`, if there is one. */
export function nodeAt(tree: TreeNode, path: Path, seen?: Seen): Exclude<TreeNode, Stub> | undefined {
  // Every step is looked at first, so that a wrong one is an error wherever it stands
  const places = path.map(placeOf)
  let node = open(tree, seen)
  for (let i = 0; i < path.length; i++) {
    const step = path[i]!
    const next = node.type === 'map' ? mapGet(node.root, places[i]!, seen)
      : node.type === 'list' && (typeof step === 'number' || typeof step === 'bigint') ? listGet(node.list, Number(step), seen)
        : undefined
    if (next === undefined) return undefined
    node = open(next, seen)
  }
  return node
}

/** The salts of the node at `path`, given those of the whole tree, whose node is `tree`. */
export function saltedAt(salted: Salted, tree: TreeNode, path: Path): Salted {
  return path.reduce<Salted>((at, step, i) => memberSalted(at, nodeAt(tree, path.slice(0, i))?.type === 'list' ? Number(step) : placeOf(step)), salted)
}
