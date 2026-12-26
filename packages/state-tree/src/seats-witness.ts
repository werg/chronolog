/**
 * Shared state-tree helpers for the `seats` list Merkle witness (used by `@chronolog/zk-seat` and
 * `@chronolog/home-identity`) and domain-separated digests for seat `subject` / `handle` slots.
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

function hashPair(use: string, left: Uint8Array, right: Uint8Array): Uint8Array {
  const block = new Uint8Array(64)
  block.set(left, 0)
  block.set(right, 32)
  return blake3Keyed(treeKey(use), block)
}

function hashRecord(record64: Uint8Array): Uint8Array {
  return blake3Keyed(treeKey('record'), record64)
}

const emptyLevels: Uint8Array[] = [new Uint8Array(32)]
function emptyAt(level: number): Uint8Array {
  while (emptyLevels.length <= level) {
    const prev = emptyLevels[emptyLevels.length - 1]!
    emptyLevels.push(hashPair('list-inner', prev, prev))
  }
  return emptyLevels[level]!
}

/**
 * Bare `seats` list Merkle proof extracted from a public `@chronolog/state-tree` witness (`tree.prove(['seats', seat])`).
 * If the list has only 1 seat (`count === 1`), lifts it to `depth = 1` with one empty sibling (`emptyAt(0)`)
 * because the STARK circuit requires `depth >= 1`.
 */
export interface SeatsListWitness {
  readonly root: Uint8Array
  readonly depth: number
  readonly count: number
  readonly beside: readonly Uint8Array[]
  readonly record64: Uint8Array
  readonly namedHalf: Uint8Array
}

export function extractSeatsListWitness(witness: Uint8Array, seat: number): SeatsListWitness {
  let at = 0
  const take = (n: number): Uint8Array => {
    if (at + n > witness.length) throw new Error('STATE_TREE_WITNESS: truncated seats witness')
    const slice = witness.subarray(at, at + n)
    at += n
    return slice
  }
  const fail = (msg: string): never => { throw new Error(`STATE_TREE_WITNESS: ${msg}`) }
  if (take(1)[0] !== 0 || take(1)[0] !== 3) fail('expected public root map witness')
  take(8) // map count

  let found: { root: Uint8Array; depth: number; count: number; beside: Uint8Array[]; record64: Uint8Array } | undefined
  let count = 0

  const part = (): Uint8Array => {
    const kind = take(1)[0]
    if (kind === 0) return take(32).slice()
    if (kind === 7) return new Uint8Array(32)
    return fail(`unexpected sibling node kind ${kind}`)
  }

  const walkList = (level: number): { digest: Uint8Array; beside: Uint8Array[]; record64: Uint8Array } => {
    if (level === 0) {
      if (take(1)[0] !== 2) fail('expected 64-byte seat record')
      const record64 = take(64).slice()
      return { digest: hashRecord(record64), beside: [], record64 }
    }
    if (take(1)[0] !== 9) fail('expected list inner node')
    if (Math.floor(seat / 2 ** (level - 1)) % 2 === 1) {
      const beside = part()
      const below = walkList(level - 1)
      return {
        digest: hashPair('list-inner', beside, below.digest),
        beside: [...below.beside, beside],
        record64: below.record64,
      }
    }
    const below = walkList(level - 1)
    const rightStartsAt = (Math.floor(seat / 2 ** level) * 2 + 1) * 2 ** (level - 1)
    const beside = rightStartsAt >= count ? emptyAt(level - 1) : part()
    return {
      digest: hashPair('list-inner', below.digest, beside),
      beside: [...below.beside, beside],
      record64: below.record64,
    }
  }

  const walkMap = (): void => {
    const kind = take(1)[0]
    if (kind === 8) {
      take(32) // map key place hash
      if (take(1)[0] !== 4) fail('expected seats list header')
      const countBytes = take(8)
      count = Number(new DataView(countBytes.buffer, countBytes.byteOffset, 8).getBigUint64(0, true))
      const rawDepth = count < 2 ? 0 : 32 - Math.clz32(count - 1)
      const { digest, beside, record64 } = walkList(rawDepth)
      if (rawDepth === 0) {
        const lifted = hashPair('list-inner', digest, emptyAt(0))
        found = { root: lifted, depth: 1, count, beside: [emptyAt(0)], record64 }
      } else {
        found = { root: digest, depth: rawDepth, count, beside, record64 }
      }
    } else if (kind === 9) {
      const nextKind = witness[at]
      if (nextKind === 8 || nextKind === 9) {
        walkMap()
        part()
      } else {
        part()
        walkMap()
      }
    } else {
      fail(`unexpected map node kind ${kind}`)
    }
  }

  walkMap()
  if (at !== witness.length || found === undefined) {
    throw new Error('STATE_TREE_WITNESS: trailing bytes or missing seats list')
  }
  return {
    root: found.root,
    depth: found.depth,
    count: found.count,
    beside: found.beside,
    record64: found.record64,
    namedHalf: found.record64.slice(32, 64),
  }
}

/** Extract the bare `seats` Merkle root & depth directly from an authority `Tree` (matching `extractSeatsListWitness`). */
export function seatsMerkleSummary(tree: { prove(path: readonly (string | number)[]): Uint8Array }): { readonly root: Uint8Array; readonly depth: number; readonly count: number } {
  const w = extractSeatsListWitness(tree.prove(['seats', 0]), 0)
  return { root: w.root, depth: w.depth, count: w.count }
}

/**
 * Bare 64-byte record-list Merkle witness extracted from a public or private `@chronolog/state-tree`
 * witness (`tree.prove([...anchorPath, index])`), matching `rust/zk-seat/src/list.rs`.
 * Works for arbitrary nested map paths leading to a list of 64-byte `K_record` leaves (`Seat`, `Message`, `Total`).
 */
export interface RecordListWitness {
  readonly isPrivate: boolean
  readonly anchorSalt: Uint8Array | null
  readonly root: Uint8Array
  readonly depth: number
  readonly count: number
  readonly beside: readonly Uint8Array[]
  readonly record64: Uint8Array
  readonly salt: Uint8Array | null
}

/**
 * Extract the bare list Merkle witness for element `index` from a single-path witness
 * `tree.prove([...anchorPath, index])` (supports both public and private/blinded trees).
 */
export function extractRecordListWitness(witness: Uint8Array, index: number): RecordListWitness {
  let at = 0
  const take = (n: number): Uint8Array => {
    if (at + n > witness.length) throw new Error('STATE_TREE_WITNESS: truncated record-list witness')
    const slice = witness.subarray(at, at + n)
    at += n
    return slice
  }
  const fail = (msg: string): never => { throw new Error(`STATE_TREE_WITNESS: ${msg}`) }
  const mode = take(1)[0]
  if (mode !== 0 && mode !== 1) fail(`unexpected witness mode ${mode}`)
  const isPrivate = mode === 1

  const part = (): Uint8Array => {
    const kind = take(1)[0]
    if (kind === 0) return take(32).slice()
    if (kind === 7) return new Uint8Array(32)
    return fail(`unexpected sibling node kind ${kind}`)
  }

  let found: RecordListWitness | undefined
  let count = 0

  const walkList = (level: number): { digest: Uint8Array; beside: Uint8Array[]; record64: Uint8Array; salt: Uint8Array | null } => {
    if (level === 0) {
      if (take(1)[0] !== 2) fail('expected 64-byte record leaf')
      const salt = isPrivate ? take(32).slice() : null
      const record64 = take(64).slice()
      const recDigest = hashRecord(record64)
      const digest = salt !== null ? hashPair('blind', salt, recDigest) : recDigest
      return { digest, beside: [], record64, salt }
    }
    if (take(1)[0] !== 9) fail('expected list inner node')
    if (Math.floor(index / 2 ** (level - 1)) % 2 === 1) {
      const beside = part()
      const below = walkList(level - 1)
      return {
        digest: hashPair('list-inner', beside, below.digest),
        beside: [...below.beside, beside],
        record64: below.record64,
        salt: below.salt,
      }
    }
    const below = walkList(level - 1)
    const rightStartsAt = (Math.floor(index / 2 ** level) * 2 + 1) * 2 ** (level - 1)
    const beside = rightStartsAt >= count ? emptyAt(level - 1) : part()
    return {
      digest: hashPair('list-inner', below.digest, beside),
      beside: [...below.beside, beside],
      record64: below.record64,
      salt: below.salt,
    }
  }

  const walkPlace = (): void => {
    const kind = take(1)[0]
    if (kind === 3) {
      if (isPrivate) take(32) // map salt
      take(8) // map count
      walkMap()
    } else if (kind === 4) {
      const anchorSalt = isPrivate ? take(32).slice() : null
      const countBytes = take(8)
      count = Number(new DataView(countBytes.buffer, countBytes.byteOffset, 8).getBigUint64(0, true))
      const rawDepth = count < 2 ? 0 : 32 - Math.clz32(count - 1)
      const { digest, beside, record64, salt } = walkList(rawDepth)
      if (rawDepth === 0) {
        const lifted = hashPair('list-inner', digest, emptyAt(0))
        found = { isPrivate, anchorSalt, root: lifted, depth: 1, count, beside: [emptyAt(0)], record64, salt }
      } else {
        found = { isPrivate, anchorSalt, root: digest, depth: rawDepth, count, beside, record64, salt }
      }
    } else {
      fail(`unexpected place node kind ${kind}`)
    }
  }

  const walkMap = (): void => {
    const kind = take(1)[0]
    if (kind === 8) {
      take(32) // map key place hash
      walkPlace()
    } else if (kind === 9) {
      const nextKind = witness[at]
      if (nextKind === 8 || nextKind === 9) {
        walkMap()
        part()
      } else {
        part()
        walkMap()
      }
    } else {
      fail(`unexpected map node kind ${kind}`)
    }
  }

  walkPlace()
  if (at !== witness.length || found === undefined) {
    throw new Error('STATE_TREE_WITNESS: trailing bytes or missing record list')
  }
  return found
}

/**
 * Extract the 32-byte blind salt of the target container at the end of a single-path witness
 * `tree.prove(anchorPath)` (returns `null` for public trees).
 */
export function extractAnchorSalt(witness: Uint8Array): Uint8Array | null {
  let at = 0
  const take = (n: number): Uint8Array => {
    if (at + n > witness.length) throw new Error('STATE_TREE_WITNESS: truncated anchor witness')
    const slice = witness.subarray(at, at + n)
    at += n
    return slice
  }
  const mode = take(1)[0]
  if (mode === 0) return null
  if (mode !== 1) throw new Error(`STATE_TREE_WITNESS: unexpected mode ${mode}`)

  const skipStub = (): void => {
    const kind = take(1)[0]
    if (kind === 0) take(32)
    else if (kind !== 7) throw new Error(`STATE_TREE_WITNESS: unexpected sibling kind ${kind}`)
  }

  let leafSalt: Uint8Array | null = null
  const walkPlace = (): void => {
    const kind = take(1)[0]
    if (kind === 3) {
      const salt = take(32).slice()
      take(8)
      if (at < witness.length && witness[at] !== 0 && witness[at] !== 7) {
        walkMap()
      } else {
        if (at < witness.length) skipStub()
        leafSalt = salt
      }
    } else if (kind === 4) {
      leafSalt = take(32).slice()
      take(8)
      if (at < witness.length) skipStub()
    } else if (kind === 2) {
      leafSalt = take(32).slice()
      take(64)
    } else if (kind === 1) {
      leafSalt = take(32).slice()
      const lenBytes = take(4)
      const len = new DataView(lenBytes.buffer, lenBytes.byteOffset, 4).getUint32(0, true)
      take(len)
    } else if (kind === 5 || kind === 6) {
      leafSalt = take(32).slice()
      take(8)
      take(32)
    } else {
      throw new Error(`STATE_TREE_WITNESS: unexpected anchor kind ${kind}`)
    }
  }

  const walkMap = (): void => {
    const kind = take(1)[0]
    if (kind === 8) {
      take(32)
      walkPlace()
    } else if (kind === 9) {
      const nextKind = witness[at]
      if (nextKind === 8 || nextKind === 9) {
        walkMap()
        skipStub()
      } else {
        skipStub()
        walkMap()
      }
    } else {
      throw new Error(`STATE_TREE_WITNESS: unexpected map kind ${kind}`)
    }
  }

  walkPlace()
  return leafSalt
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

type ParsedPlace =
  | { readonly kind: 'stub'; readonly salt: null; readonly digest: Uint8Array }
  | { readonly kind: 'value'; readonly salt: Uint8Array | null; readonly bytes: Uint8Array; readonly digest: Uint8Array }
  | { readonly kind: 'record'; readonly salt: Uint8Array | null; readonly record64: Uint8Array; readonly digest: Uint8Array }
  | { readonly kind: 'map'; readonly salt: Uint8Array | null; readonly count: number; readonly innerRoot: Uint8Array; readonly rootPart: ParsedMapPart; readonly digest: Uint8Array }
  | { readonly kind: 'list'; readonly salt: Uint8Array | null; readonly count: number; readonly innerRoot: Uint8Array; readonly rootPart: ParsedListPart | null; readonly digest: Uint8Array }
  | { readonly kind: 'long'; readonly salt: Uint8Array | null; readonly longKind: 3 | 4; readonly count: number; readonly root: Uint8Array; readonly digest: Uint8Array }

type ParsedMapPart =
  | { readonly kind: 'stub'; readonly digest: Uint8Array }
  | { readonly kind: 'empty'; readonly digest: Uint8Array }
  | { readonly kind: 'leaf'; readonly place: Uint8Array; readonly value: ParsedPlace; readonly digest: Uint8Array }
  | { readonly kind: 'inner'; readonly left: ParsedMapPart; readonly right: ParsedMapPart; readonly digest: Uint8Array }

type ParsedListPart =
  | { readonly kind: 'stub'; readonly digest: Uint8Array }
  | { readonly kind: 'leaf'; readonly place: ParsedPlace; readonly digest: Uint8Array }
  | { readonly kind: 'inner'; readonly left: ParsedListPart; readonly right: ParsedListPart | null; readonly digest: Uint8Array }

function parseWitness(witness: Uint8Array): { readonly isPrivate: boolean; readonly root: ParsedPlace } {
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

function findPlace(root: ParsedPlace, path: Path): ParsedPlace | null {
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

function walkMapPath(
  part: ParsedMapPart,
  keyPlace: Uint8Array,
): { readonly value: ParsedPlace; readonly realDepth: number; readonly dirs: bigint; readonly beside: Uint8Array[] } | null {
  if (part.kind === 'leaf') {
    return equalBytes(part.place, keyPlace) ? { value: part.value, realDepth: 0, dirs: 0n, beside: [] } : null
  }
  if (part.kind === 'inner') {
    const leftRes = walkMapPath(part.left, keyPlace)
    if (leftRes !== null) {
      return {
        value: leftRes.value,
        realDepth: leftRes.realDepth + 1,
        dirs: leftRes.dirs,
        beside: [...leftRes.beside, part.right.digest],
      }
    }
    const rightRes = walkMapPath(part.right, keyPlace)
    if (rightRes !== null) {
      return {
        value: rightRes.value,
        realDepth: rightRes.realDepth + 1,
        dirs: rightRes.dirs | (1n << BigInt(rightRes.realDepth)),
        beside: [...rightRes.beside, part.left.digest],
      }
    }
  }
  return null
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

/**
 * Extracted padded map-path Merkle witness for `key` inside map `mapPath`, matching
 * `rust/zk-seat` `Shape::Balance` (`kind=5`) and general padded map proofs.
 */
export interface MapPathWitness {
  readonly isPrivate: boolean
  readonly anchorSalt: Uint8Array | null
  readonly mapRoot: Uint8Array
  readonly count: number
  readonly keyPlace: Uint8Array
  readonly valueSalt: Uint8Array | null
  readonly valueKind: 'value' | 'record' | 'map' | 'list' | 'long'
  readonly valueBytes: Uint8Array | null
  readonly record64: Uint8Array | null
  readonly realDepth: number
  readonly dirs: bigint
  readonly beside: readonly Uint8Array[]
}

/** Extract the padded map-path witness for `key` inside `mapPath` from `tree.prove([...mapPath, key])`. */
export function extractMapPathWitness(witness: Uint8Array, mapPath: Path, key: Step): MapPathWitness {
  const { isPrivate, root } = parseWitness(witness)
  const mapNode = findPlace(root, mapPath)
  if (mapNode === null || mapNode.kind !== 'map') {
    throw new Error('STATE_TREE_WITNESS: mapPath did not resolve to an opened map')
  }
  const keyPlace = placeOfStep(key)
  const walked = walkMapPath(mapNode.rootPart, keyPlace)
  if (walked === null || walked.value.kind === 'stub') {
    throw new Error('STATE_TREE_WITNESS: key not opened in map witness')
  }
  return {
    isPrivate,
    anchorSalt: mapNode.salt,
    mapRoot: mapNode.innerRoot,
    count: mapNode.count,
    keyPlace,
    valueSalt: walked.value.salt,
    valueKind: walked.value.kind,
    valueBytes: walked.value.kind === 'value' ? walked.value.bytes : null,
    record64: walked.value.kind === 'record' ? walked.value.record64 : null,
    realDepth: walked.realDepth,
    dirs: walked.dirs,
    beside: walked.beside,
  }
}

/**
 * Extracted nested two-level padded map witness for a private outbox row (`out/<receiver>/<id>/head`),
 * matching `rust/zk-seat` `Shape::MapMessage` (`kind=4`).
 */
export interface MapMessageWitness {
  readonly anchorSalt: Uint8Array
  readonly mapRoot: Uint8Array
  readonly count: number
  readonly idPlace: Uint8Array
  readonly rowSalt: Uint8Array
  readonly outRealDepth: number
  readonly outDirs: bigint
  readonly outBeside: readonly Uint8Array[]
  readonly rowCount: number
  readonly rowRealDepth: number
  readonly rowDirs: number
  readonly rowBeside: readonly Uint8Array[]
  readonly headRecord64: Uint8Array
  readonly headSalt: Uint8Array
}

/**
 * Extract a complete `Shape::MapMessage` witness from a private `tree.prove([...mapPath, rowId, 'head'])`
 * witness (typically `mapPath = ['out', receiverKey]`).
 */
export function extractMapMessageWitness(witness: Uint8Array, mapPath: Path, rowId: Step): MapMessageWitness {
  const { isPrivate, root } = parseWitness(witness)
  if (!isPrivate) throw new Error('STATE_TREE_WITNESS: Shape::MapMessage requires a private witness')
  const outMap = findPlace(root, mapPath)
  if (outMap === null || outMap.kind !== 'map' || outMap.salt === null) {
    throw new Error('STATE_TREE_WITNESS: mapPath did not resolve to a private map')
  }
  const idPlace = placeOfStep(rowId)
  const outer = walkMapPath(outMap.rootPart, idPlace)
  const rowNode = outer?.value
  if (outer === null || rowNode === undefined || rowNode.kind !== 'map' || rowNode.salt === null) {
    throw new Error('STATE_TREE_WITNESS: rowId did not resolve to a private row map')
  }
  const rowSalt = rowNode.salt
  if (rowNode.count < 1 || rowNode.count > 15) {
    throw new Error(`STATE_TREE_WITNESS: outbox row map count ${rowNode.count} out of 1..=15`)
  }
  const inner = walkMapPath(rowNode.rootPart, placeOfStep('head'))
  if (inner === null || inner.value.kind !== 'record' || inner.value.salt === null) {
    throw new Error('STATE_TREE_WITNESS: head did not resolve to a private 64-byte record')
  }
  if (inner.realDepth > 4) {
    throw new Error(`STATE_TREE_WITNESS: outbox row head depth ${inner.realDepth} exceeds ROW_MAP_DEPTH (4)`)
  }
  return {
    anchorSalt: outMap.salt,
    mapRoot: outMap.innerRoot,
    count: outMap.count,
    idPlace,
    rowSalt,
    outRealDepth: outer.realDepth,
    outDirs: outer.dirs,
    outBeside: outer.beside,
    rowCount: rowNode.count,
    rowRealDepth: inner.realDepth,
    rowDirs: Number(inner.dirs),
    rowBeside: inner.beside,
    headRecord64: inner.value.record64,
    headSalt: inner.value.salt,
  }
}
