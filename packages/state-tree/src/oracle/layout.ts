/**
 * What a node of the state tree is, in bytes (docs/STATE_TREE.md §1). Every use of the hash has a key of its own, so a
 * node of one use never passes for one of another. Other implementations build the same roots: `vectors/tree-v1.json`.
 */
import { blake3 } from '@noble/hashes/blake3'
import { type Digest, digestOf, hashBytes, hashPair } from './blake3.js'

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
  /** What closes a map, a list, or a text or bytes cut in pieces: root ‖ kind ‖ count ‖ salt ‖ zeros */
  top: use('top'),
  /** A plain value's canonical bytes, in a public and in a private domain (there after 16 bytes of salt). */
  value: use('value'),
  saltedValue: use('salted-value'),
  /** One piece of a long text or byte string. */
  piece: use('piece'),
  saltedPiece: use('salted-piece'),
  /** Exactly 64 bytes laid out by someone's own rules, such as a ledger's account. */
  record: use('record'),
  /** The secrets salts come from. */
  secret: use('secret'),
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
export const SALT_BYTES = 16
const NO_SALT = new Uint8Array(SALT_BYTES)

const topBytes = new Uint8Array(32)
const topView = new DataView(topBytes.buffer)
const topWords = new Int32Array(topBytes.buffer)

/** `keyed_hash(K_top, root ‖ kind (1) | count (8, little-endian) | salt (16) | zeros (7))`. */
export function topDigest(root: Digest, kind: Kind, count: number, salt: Uint8Array = NO_SALT): Digest {
  topBytes[0] = kind
  topView.setUint32(1, count >>> 0, true)
  topView.setUint32(5, Math.floor(count / 2 ** 32), true)
  topBytes.set(salt, 9)
  return hashPair(USES.top, root, topWords)
}

export function valueDigest(bytes: Uint8Array, salt?: Uint8Array): Digest {
  return salt === undefined ? hashBytes(USES.value, bytes) : hashBytes(USES.saltedValue, bytes, salt)
}

export function pieceDigest(bytes: Uint8Array, salt?: Uint8Array): Digest {
  return salt === undefined ? hashBytes(USES.piece, bytes) : hashBytes(USES.saltedPiece, bytes, salt)
}

export function recordDigest(bytes: Uint8Array): Digest {
  if (bytes.length !== 64) throw new Error('STATE_TREE_RECORD: a record has 64 bytes')
  return hashBytes(USES.record, bytes)
}

/** One step of a path: a member of a map (text, bytes or a whole number), or an item of a list (a whole number). */
export type Step = string | number | bigint | Uint8Array
/** A path is a list of steps. Nothing here splits a string, so a step may hold any character. */
export type Path = readonly Step[]

/**
 * The bytes of a map key: its kind (1 text, 2 bytes, 3 whole number), then UTF-8, the bytes, or eight bytes
 * little-endian. So `1` and `'1'` are two keys. Anything else is refused, also a list or an object from a payload.
 */
export function keyBytes(step: Step): Uint8Array {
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

/**
 * Where the salts below one map, list or value come from. A member's own is made from its container's, so handing
 * over that of a container opens all of it and nothing beside it.
 */
export interface Salted {
  /** Shown with the value or with every path through the container. */
  readonly salt: Uint8Array
  /** Shown only with a whole container. */
  readonly secret: Uint8Array
}

const split = (digest: Digest): Salted => {
  const bytes = new Uint8Array(digest.buffer)
  return { salt: bytes.subarray(0, SALT_BYTES), secret: bytes.subarray(SALT_BYTES) }
}

/** The salts of a whole state, from the 32-byte key its readers hold. */
export function rootSalted(stateKey: Uint8Array): Salted {
  if (stateKey.length !== 32) throw new Error('STATE_TREE_SECRET: a state key has 32 bytes')
  return split(hashBytes(USES.secret, stateKey))
}

/** The salts of the member at `place`, or of item `index`, of a container. */
export function memberSalted(container: Salted, member: Digest | number): Salted {
  if (typeof member !== 'number') return split(hashBytes(USES.secret, new Uint8Array(member.buffer, member.byteOffset, 32), container.secret))
  const index = new Uint8Array(8)
  new DataView(index.buffer).setBigUint64(0, BigInt(member), true)
  return split(hashBytes(USES.secret, index, container.secret))
}
