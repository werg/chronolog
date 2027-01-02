/**
 * What a proof in zero knowledge takes from a state-tree witness (`@chronolog/zk-seat`, `@chronolog/home-identity`):
 * a seat, a record of a list, a row of a map. Its own import, so a page that proves nothing does not load it.
 */
import { equalBytes, type Path, type Step } from '@chronolog/canonical'
import { emptyAt, findPlace, hashPair, hashRecord, type ParsedMapPart, type ParsedPlace, parseWitness, placeOfStep } from './witness.js'
export { decodeZkStatement, STATEMENT_BYTES, type DecodedZkStatement, type ZkShownShape } from './zk-statement.js'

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
  const w = extractRecordListWitness(witness, seat)
  if (w.isPrivate) throw new Error('STATE_TREE_WITNESS: expected public root map witness')
  return {
    root: w.root,
    depth: w.depth,
    count: w.count,
    beside: w.beside,
    record64: w.record64,
    namedHalf: w.record64.slice(32, 64),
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
