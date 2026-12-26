/**
 * Reads what a state-tree witness opens: the places on a path and their blind salts, and the
 * domain-separated digests of a seat's `subject` and `handle` slots. Every session needs it; what
 * proofs in zero knowledge take from a witness is in `seats-witness.ts`.
 */
import { blake3Key, blake3Keyed, blake3Sync, concatBytes, equalBytes, utf8, type Blake3Key, type Path, type Step } from '@chronolog/canonical'

const SUBJECT_PREFIX = /* @__PURE__ */ utf8('chronolog/seat-subject/v1\0')
const HANDLE_PREFIX = /* @__PURE__ */ utf8('chronolog/seat-handle/v1\0')

/** Canonical 32-byte digest committed into a seat's `subject` slot (e.g. accountId). */
export function seatSubjectDigest(subject: string): Uint8Array {
  return blake3Sync(concatBytes(SUBJECT_PREFIX, utf8(subject)))
}

/** Canonical 32-byte digest committed into a seat's optional `handle` slot. */
export function seatHandleDigest(handle: string): Uint8Array {
  return blake3Sync(concatBytes(HANDLE_PREFIX, utf8(handle)))
}

const keyCache = new Map<string, Blake3Key>()
function treeKey(use: string): Blake3Key {
  let k = keyCache.get(use)
  if (k === undefined) keyCache.set(use, k = blake3Key(blake3Sync(utf8(`chronolog/state-tree/v1/${use}`))))
  return k
}

export function hashPair(use: string, left: Uint8Array, right: Uint8Array): Uint8Array {
  const block = new Uint8Array(64)
  block.set(left, 0)
  block.set(right, 32)
  return blake3Keyed(treeKey(use), block)
}

export function hashRecord(record64: Uint8Array): Uint8Array {
  return blake3Keyed(treeKey('record'), record64)
}

const emptyLevels: Uint8Array[] = [new Uint8Array(32)]
export function emptyAt(level: number): Uint8Array {
  while (emptyLevels.length <= level) {
    const prev = emptyLevels[emptyLevels.length - 1]!
    emptyLevels.push(hashPair('list-inner', prev, prev))
  }
  return emptyLevels[level]!
}

/** Encode a single state-tree path step (`string`, `Uint8Array`, or integer `number`), matching `rust/core/tree/src/layout.rs`. */
export function encodeStepBytes(step: Step): Uint8Array {
  if (typeof step === 'string') return concatBytes(new Uint8Array([1]), utf8(step))
  if (step instanceof Uint8Array) return concatBytes(new Uint8Array([2]), step)
  const out = new Uint8Array(9)
  out[0] = 3
  new DataView(out.buffer).setBigInt64(1, BigInt(step), true)
  return out
}

/** Canonical 32-byte map key place hash (`K_key(encodeStepBytes(step))`). */
export function placeOfStep(step: Step): Uint8Array {
  return blake3Keyed(treeKey('key'), encodeStepBytes(step))
}

/**
 * Derive the state-tree `{ secret, inside }` `PlaceKey` down a map path from a domain's root `StateKey`,
 * matching `rust/core/tree/src/layout.rs::Key::member`.
 */
export function deriveMapPlaceKey(
  root: { readonly secret: Uint8Array; readonly inside: Uint8Array },
  mapPath: readonly Step[],
): { readonly secret: Uint8Array; readonly inside: Uint8Array } {
  let secret = root.secret
  let inside = root.inside
  for (const step of mapPath) {
    const place = placeOfStep(step)
    secret = hashPair('secret', inside, place)
    inside = hashPair('inside', inside, place)
  }
  return { secret, inside }
}

function hashTop(innerRoot: Uint8Array, kind: 1 | 2 | 3 | 4, count: number): Uint8Array {
  const block = new Uint8Array(64)
  block.set(innerRoot, 0)
  block[32] = kind
  const view = new DataView(block.buffer)
  view.setUint32(33, count >>> 0, true)
  view.setUint32(37, Math.floor(count / 2 ** 32), true)
  return blake3Keyed(treeKey('top'), block)
}

function hashValue(bytes: Uint8Array): Uint8Array {
  return blake3Keyed(treeKey('value'), bytes)
}

export type ParsedPlace =
  | { readonly kind: 'stub'; readonly salt: null; readonly digest: Uint8Array }
  | { readonly kind: 'value'; readonly salt: Uint8Array | null; readonly bytes: Uint8Array; readonly digest: Uint8Array }
  | { readonly kind: 'record'; readonly salt: Uint8Array | null; readonly record64: Uint8Array; readonly digest: Uint8Array }
  | { readonly kind: 'map'; readonly salt: Uint8Array | null; readonly count: number; readonly innerRoot: Uint8Array; readonly rootPart: ParsedMapPart; readonly digest: Uint8Array }
  | { readonly kind: 'list'; readonly salt: Uint8Array | null; readonly count: number; readonly innerRoot: Uint8Array; readonly rootPart: ParsedListPart | null; readonly digest: Uint8Array }
  | { readonly kind: 'long'; readonly salt: Uint8Array | null; readonly longKind: 3 | 4; readonly count: number; readonly root: Uint8Array; readonly digest: Uint8Array }

export type ParsedMapPart =
  | { readonly kind: 'stub'; readonly digest: Uint8Array }
  | { readonly kind: 'empty'; readonly digest: Uint8Array }
  | { readonly kind: 'leaf'; readonly place: Uint8Array; readonly value: ParsedPlace; readonly digest: Uint8Array }
  | { readonly kind: 'inner'; readonly left: ParsedMapPart; readonly right: ParsedMapPart; readonly digest: Uint8Array }

type ParsedListPart =
  | { readonly kind: 'stub'; readonly digest: Uint8Array }
  | { readonly kind: 'leaf'; readonly place: ParsedPlace; readonly digest: Uint8Array }
  | { readonly kind: 'inner'; readonly left: ParsedListPart; readonly right: ParsedListPart | null; readonly digest: Uint8Array }

export function parseWitness(witness: Uint8Array): { readonly isPrivate: boolean; readonly root: ParsedPlace } {
  let at = 0
  const take = (n: number): Uint8Array => {
    if (at + n > witness.length) throw new Error('STATE_TREE_WITNESS: truncated witness')
    const slice = witness.subarray(at, at + n)
    at += n
    return slice
  }
  const fail = (msg: string): never => { throw new Error(`STATE_TREE_WITNESS: ${msg}`) }
  const mode = take(1)[0]
  if (mode !== 0 && mode !== 1) fail(`unexpected witness mode ${mode}`)
  const isPrivate = mode === 1

  const maybeBlind = (salt: Uint8Array | null, contentDigest: Uint8Array): Uint8Array =>
    salt === null ? contentDigest : hashPair('blind', salt, contentDigest)

  const parseMapPart = (): ParsedMapPart => {
    const tag = take(1)[0]
    if (tag === 0) return { kind: 'stub', digest: take(32).slice() }
    if (tag === 7) return { kind: 'empty', digest: new Uint8Array(32) }
    if (tag === 8) {
      const place = take(32).slice()
      const value = parsePlace()
      return { kind: 'leaf', place, value, digest: hashPair('map-leaf', place, value.digest) }
    }
    if (tag === 9) {
      const left = parseMapPart()
      const right = parseMapPart()
      return { kind: 'inner', left, right, digest: hashPair('map-inner', left.digest, right.digest) }
    }
    return fail(`unexpected map part tag ${tag}`)
  }

  const parseListPart = (level: number, start: number, count: number): ParsedListPart => {
    if (level === 0) {
      const place = parsePlace()
      return { kind: 'leaf', place, digest: place.digest }
    }
    const tag = take(1)[0]
    if (tag === 0) return { kind: 'stub', digest: take(32).slice() }
    if (tag === 9) {
      const half = 2 ** (level - 1)
      const left = parseListPart(level - 1, start, count)
      const right = start + half < count ? parseListPart(level - 1, start + half, count) : null
      const rightDigest = right === null ? emptyAt(level - 1) : right.digest
      return { kind: 'inner', left, right, digest: hashPair('list-inner', left.digest, rightDigest) }
    }
    return fail(`unexpected list part tag ${tag}`)
  }

  const parsePlace = (): ParsedPlace => {
    const tag = take(1)[0]
    if (tag === 0) return { kind: 'stub', salt: null, digest: take(32).slice() }
    const salt = isPrivate ? take(32).slice() : null
    if (tag === 1) {
      const lenBytes = take(4)
      const len = new DataView(lenBytes.buffer, lenBytes.byteOffset, 4).getUint32(0, true)
      const bytes = take(len).slice()
      return { kind: 'value', salt, bytes, digest: maybeBlind(salt, hashValue(bytes)) }
    }
    if (tag === 2) {
      const record64 = take(64).slice()
      return { kind: 'record', salt, record64, digest: maybeBlind(salt, hashRecord(record64)) }
    }
    if (tag === 3) {
      const countBytes = take(8)
      const count = Number(new DataView(countBytes.buffer, countBytes.byteOffset, 8).getBigUint64(0, true))
      const rootPart = parseMapPart()
      const innerRoot = rootPart.digest
      return { kind: 'map', salt, count, innerRoot, rootPart, digest: maybeBlind(salt, hashTop(innerRoot, 1, count)) }
    }
    if (tag === 4) {
      const countBytes = take(8)
      const count = Number(new DataView(countBytes.buffer, countBytes.byteOffset, 8).getBigUint64(0, true))
      if (count === 0) {
        const innerRoot = new Uint8Array(32)
        return { kind: 'list', salt, count, innerRoot, rootPart: null, digest: maybeBlind(salt, hashTop(innerRoot, 2, 0)) }
      }
      const rawDepth = count < 2 ? 0 : 32 - Math.clz32(count - 1)
      const rootPart = parseListPart(rawDepth, 0, count)
      const innerRoot = rootPart.digest
      return { kind: 'list', salt, count, innerRoot, rootPart, digest: maybeBlind(salt, hashTop(innerRoot, 2, count)) }
    }
    if (tag === 5 || tag === 6) {
      const countBytes = take(8)
      const count = Number(new DataView(countBytes.buffer, countBytes.byteOffset, 8).getBigUint64(0, true))
      const root = take(32).slice()
      const longKind = tag === 5 ? 3 : 4
      return { kind: 'long', salt, longKind, count, root, digest: maybeBlind(salt, hashTop(root, longKind, count)) }
    }
    return fail(`unexpected place tag ${tag}`)
  }

  const root = parsePlace()
  if (at !== witness.length) fail('trailing bytes in witness')
  return { isPrivate, root }
}

function findMapLeaf(part: ParsedMapPart, keyPlace: Uint8Array): ParsedPlace | null {
  if (part.kind === 'leaf') return equalBytes(part.place, keyPlace) ? part.value : null
  if (part.kind === 'inner') return findMapLeaf(part.left, keyPlace) ?? findMapLeaf(part.right, keyPlace)
  return null
}

function findListItem(part: ParsedListPart | null, level: number, index: number): ParsedPlace | null {
  if (part === null || part.kind === 'stub') return null
  if (level === 0) return part.kind === 'leaf' ? part.place : null
  if (part.kind !== 'inner') return null
  const right = Math.floor(index / 2 ** (level - 1)) % 2 === 1
  return findListItem(right ? part.right : part.left, level - 1, index)
}

export function findPlace(root: ParsedPlace, path: Path): ParsedPlace | null {
  let cur: ParsedPlace | null = root
  for (const step of path) {
    if (cur === null) return null
    if (cur.kind === 'map') {
      cur = findMapLeaf(cur.rootPart, placeOfStep(step))
    } else if (cur.kind === 'list') {
      if (typeof step !== 'number' || !Number.isInteger(step) || step < 0 || step >= cur.count) return null
      const rawDepth = cur.count < 2 ? 0 : 32 - Math.clz32(cur.count - 1)
      cur = findListItem(cur.rootPart, rawDepth, step)
    } else {
      return null
    }
  }
  return cur
}

/**
 * Extract the 32-byte blind salt of the node at `path` from any (single- or multi-path) private
 * `@chronolog/state-tree` witness (`witness[0] === 1`). Returns `null` for public witnesses or
 * if `path` is not opened in `witness`.
 */
export function extractPrivatePathSalt(witness: Uint8Array, path: Path): Uint8Array | null {
  if (witness.length === 0 || witness[0] !== 1) return null
  const parsed = parseWitness(witness)
  return findPlace(parsed.root, path)?.salt ?? null
}
