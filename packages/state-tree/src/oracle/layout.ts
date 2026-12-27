/**
 * What a node of the state tree is, in bytes (docs/STATE_TREE.md §8). Every use of the hash has a key of its own, so a
 * node of one use never passes for one of another. Other implementations build the same roots: `vectors/tree-v1.json`.
 */
import { blake3 } from '@noble/hashes/blake3.js'
import { type Digest, digestBytes, digestOf, hashBytes, hashPair } from './blake3.js'

const encoder = new TextEncoder()
/** The model's own, so that nothing here depends on whether a decoder keeps a mark (U+FEFF) at the start of a text. */
export const utf8 = (text: string): Uint8Array => encoder.encode(text)

/** The format's name, as a header names it beside the root. Every key below is `BLAKE3(TREE_FORMAT ‖ '/' ‖ use)`. */
export const TREE_FORMAT = 'chronolog/state-tree/v1'

const use = (name: string): Digest => digestOf(blake3(utf8(`${TREE_FORMAT}/${name}`)))

export const USES = {
  /** A map key: its place in the map. */
  key: use('key'),
  mapInner: use('map-inner'),
  /** place ‖ digest of the value */
  mapLeaf: use('map-leaf'),
  listInner: use('list-inner'),
  /** What closes a map, a list, or a text or bytes cut in pieces: root ‖ kind ‖ count ‖ zeros */
  top: use('top'),
  /** A plain value's canonical bytes. */
  value: use('value'),
  /** One piece of a long text or byte string. */
  piece: use('piece'),
  /** Exactly 64 bytes laid out by someone's own rules, such as a ledger's account. */
  record: use('record'),
  /** The two keys of a place in a private state. */
  inside: use('inside'),
  secret: use('secret'),
  /** secret ‖ digest, and then salt ‖ digest: what stands at a place of a private state */
  salt: use('salt'),
  blind: use('blind'),
  /** All keys that one edit needs. */
  editKeys: use('edit-keys'),
  /** An unnamed member's secret as it stands in the members' list, and what they show for a purpose. */
  commitment: use('commitment'),
  tag: use('tag'),
} as const

/** What a `top` closes. */
export const KIND = { map: 1, list: 2, text: 3, bytes: 4 } as const
export type Kind = (typeof KIND)[keyof typeof KIND]

/** An empty part of a map. No input is known that hashes to it. */
export const EMPTY: Digest = new Int32Array(8)

export const isEmpty = (d: Digest): boolean => (d[0]! | d[1]! | d[2]! | d[3]! | d[4]! | d[5]! | d[6]! | d[7]!) === 0

const emptyLists: Digest[] = [EMPTY]
/** An empty part of a list, `level` steps above the items. */
export function emptyList(level: number): Digest {
  while (emptyLists.length <= level) emptyLists.push(hashPair(USES.listInner, emptyLists.at(-1)!, emptyLists.at(-1)!))
  return emptyLists[level]!
}

/** The steps from a list of `count` items to its root. */
export function listDepth(count: number): number {
  let depth = 0
  for (let room = 1; room < count; room *= 2) depth += 1
  return depth
}

export const PIECE_BYTES = 4096
/** Every value lies at most so many steps below the root. */
export const MAX_DEPTH = 256

const topBytes = new Uint8Array(32)
const topView = new DataView(topBytes.buffer)
const topWords = new Int32Array(topBytes.buffer)

/** `keyed_hash(K_top, root ‖ kind (1) | count (8, little-endian) | zeros (23))`. */
export function topDigest(root: Digest, kind: Kind, count: number): Digest {
  topBytes[0] = kind
  topView.setUint32(1, count >>> 0, true)
  topView.setUint32(5, Math.floor(count / 2 ** 32), true)
  return hashPair(USES.top, root, topWords)
}

export const valueDigest = (bytes: Uint8Array): Digest => hashBytes(USES.value, bytes)
export const pieceDigest = (bytes: Uint8Array): Digest => hashBytes(USES.piece, bytes)

export function recordDigest(bytes: Uint8Array): Digest {
  if (bytes.length !== 64) throw new Error('STATE_TREE_RECORD: a record has 64 bytes')
  return hashBytes(USES.record, bytes)
}

export type PlainStep = string | number | bigint | Uint8Array
/** One step of a path: a member of a map (text, bytes or a whole number), or an item of a list (a whole number); 4 before the key of an amount, 5 before that of a map of amounts. */
export type Step = PlainStep | readonly [kind: 4 | 5, key: PlainStep]
/** A path is a list of steps. Nothing here splits a string, so a step may hold any character. */
export type Path = readonly Step[]

/**
 * The bytes of a map key: its kind (1 text, 2 bytes, 3 whole number), then UTF-8, the bytes, or eight bytes
 * little-endian. So `1` and `'1'` are two keys. Anything else is refused, also a list or an object from a payload.
 */
export function keyBytes(step: Step): Uint8Array {
  if (typeof step === 'object' && step !== null && !(step instanceof Uint8Array)) {
    const [kind, key] = Array.isArray(step) && step.length === 2 ? step as readonly unknown[] : []
    if (kind !== 4 && kind !== 5 || Array.isArray(key)) throw new Error('STATE_TREE_KEY: an amount has a kind and a key')
    return tagged(kind, keyBytes(key as PlainStep))
  }
  if (typeof step === 'string') {
    // UTF-8 would write every lone surrogate as the same character, and two keys would share one place
    if (/\p{Surrogate}/u.test(step)) throw new Error('STATE_TREE_KEY: a key is not well-formed text')
    return tagged(1, utf8(step))
  }
  if (step instanceof Uint8Array) return tagged(2, step)
  if (typeof step === 'bigint' ? BigInt.asIntN(64, step) === step : Number.isSafeInteger(step)) {
    const out = new Uint8Array(9)
    out[0] = 3
    new DataView(out.buffer).setBigInt64(1, BigInt(step), true)
    return out
  }
  throw new Error('STATE_TREE_KEY: a step of a path is text, bytes or a whole number')
}

function tagged(tag: number, bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(1 + bytes.length)
  out[0] = tag
  out.set(bytes, 1)
  return out
}

/** Where a map keeps the entry of `key`. */
export const placeOf = (key: Step): Digest => hashBytes(USES.key, keyBytes(key))

/** The turn a map takes at `depth`: the bits of the place's bytes in order, highest first. 0 is left. */
export function turn(place: Digest, depth: number): 0 | 1 {
  return (place[depth >> 5]! >>> ((depth & 24) + 7 - (depth & 7)) & 1) as 0 | 1
}

/** Orders places as a map does, from left to right. */
export function comparePlaces(a: Digest, b: Digest): number {
  for (let i = 0; i < 8; i++) {
    const x = a[i]! ^ b[i]!
    if (x === 0) continue
    // The first differing byte is the lowest one that differs
    const shift = 24 - (Math.clz32(x & -x) & 24)
    return (a[i]! >>> shift & 255) - (b[i]! >>> shift & 255)
  }
  return 0
}

/** The two keys of one place in a private state, made with one state key (§8.6). */
export interface PlaceKey {
  /** Makes the salt of what stands there. */
  readonly secret: Digest
  /** Gives both keys of each place in the map or list that stands there. */
  readonly inside: Digest
}

/** The keys of a whole state, from the 32-byte key its readers hold. */
export function rootKey(stateKey: Uint8Array): PlaceKey {
  if (stateKey.length !== 32) throw new Error('STATE_TREE_SECRET: a state key has 32 bytes')
  return { secret: hashBytes(USES.secret, stateKey), inside: hashBytes(USES.inside, stateKey) }
}

/** The keys of the member at `place`, or of item `index`, of a map or list whose place has this `inside`. */
export function keyWithin(inside: Digest, member: Digest | number | bigint): PlaceKey {
  if (typeof member === 'object') return { secret: hashPair(USES.secret, inside, member), inside: hashPair(USES.inside, inside, member) }
  // An item's number has eight bytes, the lowest first, so it is never taken for a member's place
  const bytes = new Uint8Array(40)
  bytes.set(digestBytes(inside))
  new DataView(bytes.buffer).setBigUint64(32, BigInt(member), true)
  return { secret: hashBytes(USES.secret, bytes), inside: hashBytes(USES.inside, bytes) }
}

export const saltOf = (secret: Digest, digest: Digest): Digest => hashPair(USES.salt, secret, digest)
export const blindDigest = (salt: Digest, digest: Digest): Digest => hashPair(USES.blind, salt, digest)
