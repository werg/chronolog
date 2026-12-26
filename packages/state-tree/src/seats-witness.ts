/**
 * Shared state-tree helpers for the `seats` list Merkle witness (used by `@chronolog/zk-seat` and
 * `@chronolog/home-identity`) and domain-separated digests for seat `subject` / `handle` slots.
 */
import { blake3Key, blake3Keyed, blake3Sync, concatBytes, utf8, type Blake3Key } from '@chronolog/canonical'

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
