/**
 * The state tree of a value (docs/STATE_TREE.md §1): an object or a `Map` is a map of its members, an array a list, a
 * long text or byte string a list of pieces, and anything else a plain value. There is
 * no size below which an object stays whole, so a path to one member shows no other.
 */
import { DEFAULT_DECODE_LIMITS, decodeCanonicalCbor, encodeCanonicalCbor, equalBytes } from '@chronolog/canonical'
import { blake3 } from '@noble/hashes/blake3.js'
import { type Digest, digestBytes, digestOf, sameDigest } from './blake3.js'
import {
  blindDigest, type Kind, KIND, keyBytes, keyWithin, MAX_DEPTH, type Path, PIECE_BYTES, pieceDigest, type PlaceKey, placeOf, recordDigest, rootKey, saltOf, type Step, topDigest,
  USES, utf8, valueDigest,
} from './layout.js'
import { EMPTY_LIST, type List, type ListChange, listGet, listRoot, listWith } from './list.js'
import { type MapChange, mapGet, Missing, type MapNode, mapRoot, mapWith, open, type Seen, type Stub } from './map.js'

export interface ValueNode { readonly type: 'value'; readonly digest: Digest; readonly bytes: Uint8Array }
export interface RecordNode { readonly type: 'record'; readonly digest: Digest; readonly bytes: Uint8Array }
export interface TreeMap { readonly type: 'map'; readonly digest: Digest; readonly count: number; readonly root: MapNode<TreeNode> | null }
export interface TreeList { readonly type: 'list'; readonly digest: Digest; readonly list: List<TreeNode> }
export interface PieceNode { readonly digest: Digest; readonly bytes: Uint8Array }
/** A text or byte string over `PIECE_BYTES`, `count` bytes long. A witness shows no pieces of it. */
export interface LongNode { readonly type: 'text' | 'bytes'; readonly digest: Digest; readonly count: number; readonly root: Digest; readonly list?: List<PieceNode> }
/** What can stand at a place. */
export type Content = ValueNode | RecordNode | TreeMap | TreeList | LongNode
/** A place of a private state, with what stands there. */
export interface BlindNode { readonly type: 'blind'; readonly digest: Digest; readonly salt: Digest; readonly content: Content }
/** A place. In a private state a `BlindNode` or a stub, in a public one never a `BlindNode`. */
export type TreeNode = Content | BlindNode | Stub

/** The kind, count and root a container's `top` closes. */
export function topOf(node: TreeMap | TreeList | LongNode): { readonly kind: Kind; readonly count: number; readonly root: Digest } {
  if (node.type === 'map') return { kind: KIND.map, count: node.count, root: mapRoot(node.root) }
  if (node.type === 'list') return { kind: KIND.list, count: node.list.count, root: listRoot(node.list) }
  return { kind: KIND[node.type], count: node.count, root: node.root }
}

/** `count` entries under `root` as one node, to put into another map or list. */
export const closeMap = (root: MapNode<TreeNode> | null, count: number): TreeMap => ({ type: 'map', digest: topDigest(mapRoot(root), KIND.map, count), count, root })
export const closeList = (list: List<TreeNode>): TreeList => ({ type: 'list', digest: topDigest(listRoot(list), KIND.list, list.count), list })
export const blindNode = (content: Content, salt: Digest): BlindNode => ({ type: 'blind', digest: blindDigest(salt, content.digest), salt, content })

/** A place with `content`; in a private state with the secret of that place. */
const placed = (content: Content, secret: Digest | undefined): TreeNode => (secret === undefined ? content : blindNode(content, saltOf(secret, content.digest)))

/** What stands at a place that is about to be looked into. */
export function enter(place: TreeNode, seen: Seen): Content {
  const node = open(place, seen)
  return node.type === 'blind' ? open(node.content, seen) : node
}

/** Exactly 64 bytes laid out by someone's own rules. */
export const recordNode = (bytes: Uint8Array): RecordNode => ({ type: 'record', digest: recordDigest(bytes), bytes })

/** The tree of `value`; in a private state with the keys of its place, which lies `depth` steps below the root. */
export const treeOf = (value: unknown, key?: PlaceKey, depth = 0): TreeNode => placed(contentOf(value, key, depth), key?.secret)

function contentOf(value: unknown, key: PlaceKey | undefined, depth: number): Content {
  if (depth > MAX_DEPTH) throw new Error('STATE_TREE_VALUE: nested too deep')
  const within = (member: Digest | number): PlaceKey | undefined => key && keyWithin(key.inside, member)
  if (Array.isArray(value)) {
    const items = Array.from(value as unknown[], (v, index): ListChange<TreeNode> => ({ index, value: treeOf(v, within(index), depth + 1) }))
    return closeList(listWith(EMPTY_LIST as List<TreeNode>, items.length, items))
  }
  if (isObject(value)) {
    const entries = members(value).map(([step, v]): MapChange<TreeNode> => {
      const place = placeOf(step)
      return { place, value: treeOf(v, within(place), depth + 1) }
    })
    return closeMap(mapWith(null, entries).root, entries.length)
  }
  return plainNode(value)
}

function plainNode(value: unknown): ValueNode | LongNode {
  // No text of fewer characters than a third of the limit can pass it in UTF-8
  if (typeof value === 'string' && value.length * 3 > PIECE_BYTES) {
    keyBytes(value)
    const bytes = utf8(value)
    if (bytes.length > PIECE_BYTES) return longNode('text', bytes)
  }
  if (value instanceof Uint8Array && value.length > PIECE_BYTES) return longNode('bytes', value)
  const bytes = plainBytes(value)
  return { type: 'value', digest: valueDigest(bytes), bytes }
}

function longNode(type: 'text' | 'bytes', bytes: Uint8Array): LongNode {
  const pieces: ListChange<PieceNode>[] = []
  for (let at = 0, index = 0; at < bytes.length; at += PIECE_BYTES, index += 1) {
    const piece = bytes.slice(at, at + PIECE_BYTES)
    pieces.push({ index, value: { digest: pieceDigest(piece), bytes: piece } })
  }
  const list = listWith(EMPTY_LIST as List<PieceNode>, pieces.length, pieces)
  const root = listRoot(list)
  return { type, digest: topDigest(root, KIND[type], bytes.length), count: bytes.length, root, list }
}

/** A plain value's bytes: canonical CBOR, and a number that is no safe whole one as a double. */
export function plainBytes(value: unknown): Uint8Array {
  if (value === undefined || value === null) return encodeCanonicalCbor(null)
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('STATE_TREE_VALUE: a number is not finite')
    if (Number.isSafeInteger(value)) return encodeCanonicalCbor(BigInt(value))
    const double = new DataView(new ArrayBuffer(9))
    double.setUint8(0, 0xfb)
    double.setFloat64(1, value)
    return new Uint8Array(double.buffer)
  }
  if (typeof value === 'string') {
    keyBytes(value)
    // A text is written as its bytes are, under another major type (3 for 2)
    const bytes = encodeCanonicalCbor(utf8(value)).slice()
    bytes[0]! ^= 0x20
    return bytes
  }
  if (typeof value !== 'boolean' && typeof value !== 'bigint' && !(value instanceof Uint8Array)) throw new Error(`STATE_TREE_VALUE: ${typeof value} is no value`)
  // A tag, a head of three bytes at most, and 1,024 bytes
  const bytes = encodeCanonicalCbor(value)
  if (typeof value === 'bigint' && bytes.length > 1 + 3 + 1024) throw new Error('STATE_TREE_VALUE: a whole number is too large')
  return bytes
}

export type Plain = null | boolean | number | bigint | string | Uint8Array

const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
/** The text in an item of major type 3, whatever its head: `plainOf` writes it again and compares. */
const textOf = (bytes: Uint8Array): string => decoder.decode(bytes.subarray((bytes[0]! & 31) < 24 ? 1 : 1 + (1 << (bytes[0]! & 31) - 24)))

/** The plain value `bytes` spell, or undefined when `treeOf` would not have written them. */
export function plainOf(bytes: Uint8Array): Plain | undefined {
  try {
    let value: unknown = bytes[0] === 0xfb ? new DataView(bytes.buffer, bytes.byteOffset).getFloat64(1) : bytes[0]! >> 5 === 3 ? textOf(bytes) : decodeCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
    if (typeof value === 'bigint' && Number.isSafeInteger(Number(value))) value = Number(value)
    const node = plainNode(value)
    return node.type === 'value' && equalBytes(node.bytes, bytes) ? value as Plain : undefined
  } catch {
    return undefined
  }
}

const isObject = (value: unknown): value is object => typeof value === 'object' && value !== null && !(value instanceof Uint8Array) && !Array.isArray(value)

/** The members of an object (those not `undefined`) or a `Map`. Nothing else that is an object is a value. */
function members(value: object): readonly (readonly [Step, unknown])[] {
  const kind: unknown = Object.getPrototypeOf(value)
  if (!(value instanceof Map) && kind !== null && kind !== Object.prototype) throw new Error('STATE_TREE_VALUE: neither a map nor a list nor a plain value')
  return value instanceof Map ? [...value as Map<Step, unknown>] : Object.entries(value).filter(([, v]) => v !== undefined)
}

// ---------------------------------------------------------------------------------------------
// Changes

/** What to change, found without touching the tree. */
type Change =
  | { readonly kind: 'record'; readonly bytes: Uint8Array }
  | { readonly kind: 'known'; readonly root: Uint8Array; readonly private: boolean }
  | { readonly kind: 'steps'; readonly steps: Map<string, { readonly step: Step; change: Change | null }> }
  | { readonly kind: 'set'; readonly value: unknown }

/** One edit: a value, a record or a state of its own by its root at `path`, or nothing there any more. A list grows by an edit right after its end, and only its end can go. */
export type Edit = { readonly path: Path } & ({ readonly value: unknown } | { readonly record: Uint8Array } | { readonly known: Uint8Array; readonly private: boolean } | { readonly gone: true })

/** All the keys a state has had, for its root's place, the oldest first. The last one is the one to write with. */
export type StateKeys = readonly PlaceKey[]
/** What a judge gets for one place: the new secret; the inside, if a map or list with something in it is set there; and the secret that made the salt there, if it is another. */
export interface EditKey { readonly secret: Digest; readonly inside?: Digest; readonly old?: Digest }
export type EditKeys = readonly { readonly path: Path; readonly key: EditKey }[]
/** The keys an edit is made with (§8.8). */
export type Keys = { readonly state: StateKeys } | { readonly edit: EditKeys }
export const stateKeys = (...keys: readonly Uint8Array[]): StateKeys => keys.map(rootKey)

const refuse = (why: string): never => { throw new Error(`STATE_TREE_EDIT: ${why}`) }
const stepName = (step: Step): string => (typeof step === 'string' ? `t${step}` : step instanceof Uint8Array ? `b${String(step)}` : `n${String(step)}`)
const pathName = (path: Path): string => JSON.stringify(path.map(stepName))

/** None of the state keys opens a place. That says something about this device and nothing about the state. */
export class KeyError extends Error {
  constructor(readonly digest: Digest) { super('STATE_TREE_UNKNOWN_KEY: none of the state keys opens this place') }
}

/** What somebody knows about the keys of one place. `write` makes the salt of what is written there, `inside` the keys of what is set in it. */
interface Within { readonly write: Digest | undefined; readonly inside: Digest | undefined; readonly opens: readonly Digest[]; readonly state: StateKeys | undefined }

const ofState = (state: StateKeys): Within => ({ write: state.at(-1)!.secret, inside: state.at(-1)!.inside, opens: state.map(k => k.secret), state })
function ofEdit(keys: EditKeys, path: Path): Within {
  const key = keys.find(k => pathName(k.path) === pathName(path))?.key
  const opens = key === undefined ? [] : [key.old ?? key.secret]
  return { write: key?.secret, inside: key?.inside, opens, state: undefined }
}
/** The keys of the place at `path`, which is `member` in the map or list whose place has those of `around`. */
const inner = (keys: Keys, around: Within | undefined, path: Path, member: Digest | number | bigint): Within =>
  ('edit' in keys ? ofEdit(keys.edit, path) : ofState(around!.state!.map(k => keyWithin(k.inside, member))))
const outermost = (keys: Keys): Within => ('edit' in keys ? ofEdit(keys.edit, []) : ofState(keys.state))

/** Which of the known secrets makes the salt that stands at `place`, or -1. */
const openedBy = (within: Within, place: BlindNode): number => within.opens.findIndex(secret => sameDigest(saltOf(secret, place.content.digest), place.salt))

/** `enter` on the way of an edit: one of the secrets has to make the salt that stands there. */
function unlock(place: TreeNode, within: Within | undefined, seen: Seen): Content {
  const content = enter(place, seen)
  if (place.type !== 'blind') return within === undefined ? content : refuse('a public state has no keys')
  if (within === undefined) return refuse('a private state needs keys')
  if (openedBy(within, place) < 0) throw within.state ? new KeyError(place.digest) : new Error('STATE_TREE_EDIT: a key is missing or does not open what stands there')
  return content
}
/** The secret to write a place with. */
const writes = (within: Within | undefined): Digest | undefined => within && (within.write ?? refuse('a key is missing'))

/** What makes no sense in any state is refused before anything is looked at. */
function checkPaths(edits: readonly Edit[]): void {
  for (const e of edits) {
    e.path.forEach(keyBytes)
    if (e.path.length > MAX_DEPTH) refuse('a path is too long')
  }
  const all = new Set(edits.map(e => pathName(e.path)))
  if (all.size < edits.length || edits.some(e => e.path.some((_, steps) => all.has(pathName(e.path.slice(0, steps)))))) refuse('one place is changed twice')
}

/** What `step` is in a map or list: its place or number. Nothing if no place can be there. */
function memberOf(content: Content, step: Step): Digest | number | bigint | undefined {
  if (content.type === 'map') return placeOf(step)
  return content.type === 'list' && (typeof step === 'number' || typeof step === 'bigint') && step >= 0 ? step : undefined
}

/** Whether an edit sets a map or list with something in it, whose places need keys of their own. */
const hasSomething = (value: unknown): boolean => (Array.isArray(value) ? value.length > 0 : isObject(value) && members(value).length > 0)
const holdsSomething = (e: Edit): boolean => 'value' in e && hasSomething(e.value)

/** Whether `keys` cover `edits`: if the edit is refused then, it is not because of them (§8.8). Looks at every place on the way of every edit, so a closed one is missing in any case. */
export function covered(tree: TreeNode, edits: readonly Edit[], keys?: Keys, seen?: Seen): boolean {
  checkPaths(edits)
  if (edits.length === 0) return true
  enter(tree, seen)
  const hidden = tree.type === 'blind'
  let covers = hidden === (keys !== undefined)
  for (const e of edits) {
    onTheWay(tree, e, hidden ? keys : undefined, seen, ({ place, within, through, set }) => {
      if (!hidden) return
      if ((through || set) && within?.write === undefined) covers = false
      if (set && holdsSomething(e) && within?.inside === undefined) covers = false
      if (place?.type === 'blind' && (within === undefined || openedBy(within, place) < 0)) covers = false
    })
  }
  return covers
}

/** A place of an edit's path: the way goes `through` it, or it is `set`. `place` is given where what stands there counts: on the way, and always for the root. */
interface Stop { readonly path: Path; readonly place: TreeNode | undefined; readonly within: Within | undefined; readonly through: boolean; readonly set: boolean }

/** Every place on the way of an edit that needs a key, from the root on, as far as there can be any. */
function onTheWay(tree: TreeNode, e: Edit, keys: Keys | undefined, seen: Seen, visit: (stop: Stop) => void): void {
  let place: TreeNode | undefined = tree
  let within = keys && outermost(keys)
  for (let steps = 0; ; steps++) {
    const ends = steps === e.path.length
    // The root always counts as one on the way
    const through = !ends || steps === 0
    const looked = through ? place : undefined
    if (looked !== undefined) enter(looked, seen)
    visit({ path: e.path.slice(0, steps), place: looked, within, through, set: ends && !('gone' in e) })
    if (ends || place === undefined) return
    const content = enter(place, seen)
    const step = e.path[steps]!
    const member = memberOf(content, step)
    if (member === undefined) return
    within = keys && inner(keys, within, e.path.slice(0, steps + 1), member)
    if (steps + 1 === e.path.length) { place = undefined; continue }
    place = content.type === 'map' ? mapGet(content.root, member as Digest, seen) : listGet((content as TreeList).list, Number(member), seen)
    if (place === undefined && tree.type === 'blind' && seen && content.type === 'map' && content.count > 0) seen.neighbours = true
  }
}

/** The tree after `edits`, all at once. Every place an edit goes through must exist; no edit may lie inside another. */
export function treeEdited(tree: TreeNode, edits: readonly Edit[], keys?: Keys, seen?: Seen): TreeNode {
  checkPaths(edits)
  try {
    return edited(tree, edits, keys, seen)
  } catch (error) {
    // The witness of a refused edit has to be enough for `covered`
    if (seen && tree.type === 'blind' && !(error instanceof Missing)) covered(tree, edits, keys, seen)
    throw error
  }
}

function edited(tree: TreeNode, edits: readonly Edit[], keys: Keys | undefined, seen: Seen): TreeNode {
  if (edits.length === 0) return tree
  let root: Change | null = null
  for (const e of edits) {
    const end: Change | null = 'gone' in e ? null : 'record' in e ? { kind: 'record', bytes: e.record }
      : 'known' in e ? { kind: 'known', root: e.known, private: e.private } : { kind: 'set', value: e.value }
    if (e.path.length === 0) {
      root = end ?? refuse('a state cannot go')
      break
    }
    root ??= { kind: 'steps', steps: new Map() }
    let at = root
    e.path.forEach((step, i) => {
      const known = at.steps.get(stepName(step))
      const last = i === e.path.length - 1
      const change = known?.change ?? (last ? end : { kind: 'steps', steps: new Map() } as const)
      if (known === undefined) at.steps.set(stepName(step), { step, change })
      if (!last) at = change as Change & { kind: 'steps' }
    })
  }
  const within = keys && outermost(keys)
  return apply(unlock(tree, within, seen), root!, keys, within, [], seen)
}

/** The place at `path` anew, where `node` stood. All that is written gets its salt from the newest key. */
function apply(node: Content | undefined, c: Change, keys: Keys | undefined, within: Within | undefined, path: Path, seen: Seen): TreeNode {
  if (c.kind === 'set') {
    const secret = writes(within)
    const inside = within?.inside
    // What has something in it needs the inside; nothing else has any use for it
    if (secret && inside === undefined && hasSomething(c.value)) refuse('a key is missing')
    return treeOf(c.value, secret && { secret, inside: inside ?? secret }, path.length)
  }
  if (c.kind === 'record') return placed(recordNode(c.bytes), writes(within))
  if (c.kind === 'known') {
    // Its place is already in the root, so nothing is closed again
    const secret = writes(within)
    if (path.length === 0 || c.private !== (secret !== undefined)) refuse('a root of another kind of state, or in place of a whole one')
    return { type: 'stub', digest: digestOf(c.root) }
  }
  const steps = [...c.steps.values()]
  // What it goes through is looked up in the old state; what it sets is not looked at
  const one = (step: Step, m: Change, member: Digest | number, old: () => TreeNode | undefined): TreeNode => {
    const at = [...path, step]
    const there = keys && inner(keys, within, at, member)
    return apply(m.kind === 'steps' ? unlock(old() ?? refuse('an edit goes through a place that is not there'), there, seen) : undefined, m, keys, there, at, seen)
  }
  if (node?.type === 'map') {
    const { root, added, found } = mapWith(node.root, steps.map(({ step, change }): MapChange<TreeNode> => {
      const place = placeOf(step)
      return { place, value: change && one(step, change, place, () => mapGet(node.root, place, seen)) }
    }), seen)
    if (within && seen && node.count > found && (found < steps.length || steps.some(s => s.change === null))) seen.neighbours = true
    if (!Number.isSafeInteger(node.count + added)) refuse('too many entries')
    return placed(closeMap(root, node.count + added), writes(within))
  }
  if (node?.type === 'list') {
    if (!steps.every(s => (typeof s.step === 'number' || typeof s.step === 'bigint') && s.step >= 0)) refuse('an item of a list has a number')
    if (steps.some(s => s.change?.kind === 'known')) refuse('a state of its own stands in a map')
    const items = steps.map(s => [Number(s.step), s.change, s.step] as const).sort((a, b) => a[0] - b[0])
    const gone = items.filter(i => i[1] === null).map(i => i[0])
    const count = gone[0] ?? items.reduce((n, [index]) => Math.max(n, index + 1), node.list.count)
    if (!Number.isSafeInteger(count)) refuse('too many items')
    if (gone.some((index, i) => index !== count + i) || (gone.length > 0 && count + gone.length !== node.list.count)) refuse('an item goes from the middle of a list')
    return placed(closeList(listWith(node.list, count, items.filter(i => i[1] !== null).map(([index, m, step]): ListChange<TreeNode> =>
      ({ index, value: one(step, m!, index, () => listGet(node.list, index, seen)) })), seen)), writes(within))
  }
  return refuse('an edit goes through a place that has nothing inside')
}

/** What stands at `path`, and the digest of its place, if there is something. */
export function nodeAt(tree: TreeNode, path: Path, seen?: Seen): { readonly content: Content; readonly digest: Digest; readonly place: TreeNode } | undefined {
  // Every step is looked at first, so that a wrong one is an error wherever it stands
  const places = path.map(placeOf)
  if (path.length > MAX_DEPTH) return undefined
  let place = tree
  let content = enter(place, seen)
  for (let i = 0; i < path.length; i++) {
    const step = path[i]!
    const found: TreeNode | undefined = content.type === 'map' ? mapGet(content.root, places[i]!, seen)
      : content.type === 'list' && (typeof step === 'number' || typeof step === 'bigint') ? listGet(content.list, Number(step), seen)
        : undefined
    if (found === undefined) {
      if (seen && tree.type === 'blind' && content.type === 'map' && content.count > 0) seen.neighbours = true
      return undefined
    }
    place = found
    content = enter(place, seen)
  }
  return { content, digest: place.digest, place }
}

/** The state keys of the place at `path`, as if it were a state of its own, given those of the whole tree. A place that is not there yet has keys too. */
export const keysAt = (tree: TreeNode, path: Path, keys: StateKeys): StateKeys => keys.map(key =>
  path.reduce<PlaceKey>((at, step, i) => keyWithin(at.inside, nodeAt(tree, path.slice(0, i))?.content.type === 'list' ? step as number | bigint : placeOf(step)), key))

/** Which of the keys the place at `path` was last written with. */
export function writtenWith(tree: TreeNode, path: Path, keys: StateKeys): number {
  const place = nodeAt(tree, path)?.place ?? refuse('nothing stands there')
  if (place.type !== 'blind') return refuse('a public state has no keys')
  const number = openedBy(ofState(keysAt(tree, path, keys)), place)
  if (number < 0) throw new KeyError(place.digest)
  return number
}

/** Whether exactly `value` stands at `path`, by comparing part with part. Needs no key, but all of the place open. */
export function holds(tree: TreeNode, path: Path, value: unknown, seen?: Seen): boolean {
  const at = nodeAt(tree, path, seen)
  const model = treeOf(value) as Content
  if (tree.type !== 'blind') return at !== undefined && sameDigest(at.digest, model.digest)
  const same = at !== undefined && sameContent(at.content, model, seen)
  if (!same && seen) seen.neighbours = true
  return same
}
function sameContent(there: Content, model: Content, seen: Seen): boolean {
  if (there.type !== model.type) return false
  const samePlace = (a: TreeNode, b: TreeNode): boolean => sameContent(enter(a, seen), b as Content, seen)
  if (there.type === 'map' && model.type === 'map') return there.count === model.count && sameMap(there.root, model.root, samePlace, seen)
  if (there.type === 'list' && model.type === 'list') return there.list.count === model.list.count && Array.from({ length: there.list.count }, (_, i) => i).every(i => samePlace(listGet(there.list, i, seen)!, listGet(model.list, i)!))
  return sameDigest(there.digest, model.digest)
}
function sameMap(a: MapNode<TreeNode> | null, b: MapNode<TreeNode> | null, samePlace: (a: TreeNode, b: TreeNode) => boolean, seen: Seen): boolean {
  if (a === null || b === null) return a === b
  const [x, y] = [open(a, seen), open(b, undefined)]
  if (x.type === 'leaf' && y.type === 'leaf') return sameDigest(x.place, y.place) && samePlace(x.value, y.value)
  return x.type === 'inner' && y.type === 'inner' && sameMap(x.left, y.left, samePlace, seen) && sameMap(x.right, y.right, samePlace, seen)
}

/** The keys that `edits` need and no more, by path (§8.8). */
export function keysOfEdit(tree: TreeNode, edits: readonly Edit[], state: StateKeys): EditKeys {
  checkPaths(edits)
  const all = new Map<string, EditKeys[number]>()
  for (const e of edits) {
    onTheWay(tree, e, { state }, undefined, ({ path, place, within, through, set }) => {
      if (!through && !set) return
      const by = place?.type === 'blind' ? openedBy(within!, place) : undefined
      if (by === -1) throw new KeyError(place!.digest)
      const { secret, inside } = within!.state!.at(-1)!
      const old = by === undefined ? secret : within!.opens[by]!
      all.set(pathName(path), { path, key: { secret, ...(set && holdsSomething(e) && { inside }), ...(!sameDigest(old, secret) && { old }) } })
    })
  }
  const keys = [...all.values()].sort((a, b) => comparePaths(a.path, b.path))
  if (!covered(tree, edits, { edit: keys })) refuse('the keys made for this edit do not cover it')
  return keys
}

export function comparePaths(a: Path, b: Path): number {
  for (let i = 0; i < a.length && i < b.length; i++) {
    const order = Buffer.compare(keyBytes(a[i]!), keyBytes(b[i]!))
    if (order !== 0) return order
  }
  return a.length - b.length
}

/** The bytes a signer's hash of an edit's keys is made of, and that hash. */
export function editKeysHash(keys: EditKeys): { readonly bytes: Uint8Array; readonly hash: Uint8Array } {
  const u32 = (n: number): Uint8Array => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b }
  const parts = keys.flatMap(({ path, key }) => [
    u32(path.length), ...path.flatMap(step => [u32(keyBytes(step).length), keyBytes(step)]),
    Uint8Array.of(1 + (key.inside ? 1 : 0) + (key.old ? 2 : 0)), ...[key.secret, key.inside, key.old].flatMap(k => (k ? [digestBytes(k)] : [])),
  ])
  const bytes = new Uint8Array(Buffer.concat(parts))
  return { bytes, hash: blake3(bytes, { key: digestBytes(USES.editKeys) }) }
}
