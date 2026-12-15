import {
  assertCanonicalCbor,
  bytesToHex,
  compareBytes,
  copyBytes,
  DEFAULT_DECODE_LIMITS,
  encodeCanonicalCbor,
  equalBytes,
  hexToBytes,
} from '@chronolog/canonical'
import type { CborMapKey, CborValue } from '@chronolog/canonical'
import type { CasNode, CasPartition } from '@chronolog/records'
import { ProllyMissingNodeError } from './errors.js'
import {
  buildBinaryMerkleSteps,
  computeCasHashPure,
  prollyValueLinks,
  computeProllyRootHeaderHash,
  decodeProllyNodeCached,
  decodeSafeNonNegInt,
  EMPTY_TREE_MERKLE_HASH,
  hashProllyEntry,
  hashProllyInnerBranch,
  hashProllyNodeMerkle,
  isHex32,
  toStorageKey,
  validateChunkerConfig,
  validateDomain,
} from './chunker.js'
import type {
  MerkleLeafItem,
  ProllyBranchNode,
  ProllyKeyMode,
  ProllyLeafNode,
  ProllyLevelProof,
  ProllyMerkleStep,
  ProllyRootHeader,
} from './chunker.js'

export const PROLLY_PROOF_FORMAT = 'chronolog-prolly-proof/v1' as const
export const PROLLY_RANGE_PROOF_FORMAT = 'chronolog-prolly-range-proof/v1' as const
/** Default upper bound on entries returned by one range proof. */
export const DEFAULT_MAX_RANGE_PROOF_ENTRIES = 1024

/** Minimal read-only CAS interface satisfied by `ContentAddressedStore`. */
export interface ProllyCasReader {
  get(hash: string, allowedPartition?: CasPartition | 'any'): Promise<CasNode | null>
}

export interface ProllyEntryProof {
  /** Storage key: raw key in order-keyed mode, or 32-byte key hash in hash-keyed mode. */
  readonly storageKey: Uint8Array
  /** 64-char hex CAS hash of the value blob (never discloses value bytes unless explicitly included). */
  readonly valueHash: string
  /** Bottom-up level proofs from level 0 (leaf) through root level (header.height). */
  readonly levels: readonly ProllyLevelProof[]
}

export interface ProllyInclusionProof {
  readonly kind: 'inclusion'
  readonly rootHeader: ProllyRootHeader
  /** Unhashed target key. */
  readonly key: Uint8Array
  /** Target value bytes (verified against `entry.valueHash`). */
  readonly value: Uint8Array
  /** Blinded Merkle path to the target entry (zero sibling keys or values disclosed). */
  readonly entry: ProllyEntryProof
}

export type ProllyAbsenceReason = 'empty' | 'below-min' | 'above-max' | 'between'

export interface ProllyAbsenceProof {
  readonly kind: 'absence'
  readonly reason: ProllyAbsenceReason
  readonly rootHeader: ProllyRootHeader
  /** Unhashed target key whose absence is proven. */
  readonly key: Uint8Array
  /** Left bracketing neighbour (value bytes NOT disclosed; only key/keyHash + valueHash). */
  readonly left?: ProllyEntryProof
  /** Right bracketing neighbour (value bytes NOT disclosed; only key/keyHash + valueHash). */
  readonly right?: ProllyEntryProof
}

export type ProllyProof = ProllyInclusionProof | ProllyAbsenceProof

export interface ProllyRangeProofEntry {
  /** Unhashed key inside the proven range `[startKey, endKey)`. */
  readonly key: Uint8Array
  /** Value bytes verified against `entry.valueHash`. */
  readonly value: Uint8Array
  /** Blinded Merkle path proving this entry and its exact global sorted index. */
  readonly entry: ProllyEntryProof
}

export interface ProllyRangeProof {
  readonly kind: 'range'
  readonly rootHeader: ProllyRootHeader
  /** Inclusive lower bound of the proven range. */
  readonly startKey: Uint8Array
  /** Exclusive upper bound of the proven range, or `null` for unbounded tail (`>= startKey`). */
  readonly endKey: Uint8Array | null
  /** Complete, strictly contiguous sorted entries inside `[startKey, endKey)`. */
  readonly entries: readonly ProllyRangeProofEntry[]
  /** Immediate predecessor (`index = startIndex - 1`, `< startKey`) when `startIndex > 0`. */
  readonly left?: ProllyEntryProof
  /** Immediate successor (`index = endIndex`, `>= endKey`) when `endIndex < count`. */
  readonly right?: ProllyEntryProof
}

export interface ProveProllyRangeQuery {
  /** Convenience prefix query: proves `[prefix, nextPrefixBytes(prefix))`. Mutually exclusive with `startKey`/`endKey`. */
  readonly prefix?: Uint8Array
  /** Inclusive lower bound (when not using `prefix`). */
  readonly startKey?: Uint8Array
  /** Exclusive upper bound, or `null`/omitted for unbounded tail (when not using `prefix`). */
  readonly endKey?: Uint8Array | null
  readonly partition?: CasPartition | 'any'
  /** Upper bound on entries included in the range proof (default `DEFAULT_MAX_RANGE_PROOF_ENTRIES`). */
  readonly maxEntries?: number
}

export interface VerifyProllyRangeProofOptions {
  /** Assert the proof covers exactly this prefix's `[prefix, nextPrefix(prefix))` bounds. */
  readonly expectedPrefix?: Uint8Array
  /** Assert the proof has this exact inclusive `startKey`. */
  readonly expectedStartKey?: Uint8Array
  /** Assert the proof has this exact exclusive `endKey` (`null` for unbounded tail). */
  readonly expectedEndKey?: Uint8Array | null
  /** Assert the tree uses this domain separator. */
  readonly expectedDomain?: string
  /** Upper bound on accepted entries (default `DEFAULT_MAX_RANGE_PROOF_ENTRIES`). */
  readonly maxEntries?: number
}

export interface ProllyRangeProofVerificationResult {
  readonly valid: boolean
  readonly reason?: string
  readonly domain?: string
  readonly startIndex?: number
  readonly endIndex?: number
  readonly count?: number
}

export interface ProveProllyOptions {
  readonly partition?: CasPartition | 'any'
}

export interface VerifyProllyProofOptions {
  /** Assert the proof targets this exact unhashed key. */
  readonly expectedKey?: Uint8Array
  /** Assert (for inclusion proofs) the proven value equals these bytes. */
  readonly expectedValue?: Uint8Array
  /** Assert the tree uses this keying mode. */
  readonly expectedKeyMode?: ProllyKeyMode
  /** Assert the tree uses this domain separator. */
  readonly expectedDomain?: string
}

export interface ProllyProofVerificationResult {
  readonly valid: boolean
  readonly reason?: string
  readonly kind?: 'inclusion' | 'absence'
  readonly keyMode?: ProllyKeyMode
  readonly domain?: string
  /** Verified 0-based global sorted index (present for valid inclusion proofs). */
  readonly index?: number
}

// ---------------------------------------------------------------------------
// Proof generation (reads only O(log N) CAS nodes; never loads sibling values)
// ---------------------------------------------------------------------------

async function loadRootHeader(
  store: ProllyCasReader,
  root: string,
  partition: CasPartition | 'any',
): Promise<ProllyRootHeader> {
  if (!isHex32(root)) throw new Error(`PROLLY_ROOT_HASH_INVALID: ${root}`)
  const casNode = await store.get(root, partition)
  if (casNode === null) throw new ProllyMissingNodeError(root, 'node')
  const decoded = decodeProllyNodeCached(store, root, casNode.bytes)
  if (decoded.kind !== 'root') throw new Error(`PROLLY_ROOT_INVALID: ${root}`)
  return {
    keyMode: decoded.keyMode,
    domain: decoded.domain,
    chunker: decoded.chunker,
    count: decoded.count,
    height: decoded.height,
    merkleRoot: decoded.merkleRoot,
    nodeCasHash: decoded.nodeCasHash,
  }
}

async function loadLeafOrBranch(
  store: ProllyCasReader,
  hash: string,
  partition: CasPartition | 'any',
): Promise<ProllyLeafNode | ProllyBranchNode> {
  const casNode = await store.get(hash, partition)
  if (casNode === null) throw new ProllyMissingNodeError(hash, 'node')
  const decoded = decodeProllyNodeCached(store, hash, casNode.bytes)
  if (decoded.kind === 'root') throw new Error(`PROLLY_UNEXPECTED_ROOT_NODE: ${hash}`)
  return decoded
}

const branchMerkleItemsCache = new WeakMap<ProllyBranchNode, readonly MerkleLeafItem[]>()
const leafMerkleItemsCache = new WeakMap<ProllyLeafNode, readonly MerkleLeafItem[]>()

function buildBranchLevelProof(node: ProllyBranchNode, childIndex: number): ProllyLevelProof {
  let items = branchMerkleItemsCache.get(node)
  if (items === undefined) {
    items = node.children.map(c => ({ count: c.count, hash: c.merkleHash }))
    branchMerkleItemsCache.set(node, items)
  }
  return { steps: buildBinaryMerkleSteps(items, childIndex) }
}

function buildLeafLevelProof(node: ProllyLeafNode, entryIndex: number): ProllyLevelProof {
  let items = leafMerkleItemsCache.get(node)
  if (items === undefined) {
    items = node.entries.map(e => ({
      count: 1,
      hash: hashProllyEntry(e.storageKey, e.valueHash),
    }))
    leafMerkleItemsCache.set(node, items)
  }
  return { steps: buildBinaryMerkleSteps(items, entryIndex) }
}

async function proveEntryByIndex(
  store: ProllyCasReader,
  header: ProllyRootHeader,
  globalIndex: number,
  partition: CasPartition | 'any',
): Promise<ProllyEntryProof> {
  if (globalIndex < 0 || globalIndex >= header.count) {
    throw new Error('PROLLY_INDEX_OUT_OF_RANGE')
  }
  const levels: ProllyLevelProof[] = new Array<ProllyLevelProof>(header.height + 1)
  let remaining = globalIndex
  let currentHash = header.nodeCasHash
  let expectedLevel = header.height

  while (expectedLevel > 0) {
    const node = await loadLeafOrBranch(store, currentHash, partition)
    if (node.kind !== 'branch' || node.level !== expectedLevel) {
      throw new Error(`PROLLY_CORRUPT_LEVEL: expected branch at ${expectedLevel}`)
    }
    let chosen = -1
    for (let i = 0; i < node.children.length; i++) {
      const child = node.children[i]!
      if (remaining < child.count) {
        chosen = i
        break
      }
      remaining -= child.count
    }
    if (chosen === -1) throw new Error('PROLLY_CORRUPT_COUNTS')
    levels[expectedLevel] = buildBranchLevelProof(node, chosen)
    currentHash = node.children[chosen]!.casHash
    expectedLevel -= 1
  }

  const leaf = await loadLeafOrBranch(store, currentHash, partition)
  if (leaf.kind !== 'leaf') throw new Error('PROLLY_CORRUPT_LEVEL: expected leaf at 0')
  const entry = leaf.entries[remaining]
  if (entry === undefined) throw new Error('PROLLY_CORRUPT_COUNTS')
  levels[0] = buildLeafLevelProof(leaf, remaining)
  return {
    storageKey: copyBytes(entry.storageKey),
    valueHash: entry.valueHash,
    levels,
  }
}

function lowerBoundKeys<T>(
  items: readonly T[],
  getKey: (item: T) => Uint8Array,
  target: Uint8Array,
): number {
  let lo = 0
  let hi = items.length
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (compareBytes(getKey(items[mid]!), target) < 0) {
      lo = mid + 1
    } else {
      hi = mid
    }
  }
  return lo
}

interface LocateResult {
  readonly found: boolean
  /** When found: exact global index. When absent: 0-based insertion index in [0, count]. */
  readonly index: number
  /** Recorded path when found (for zero-extra-read inclusion proof construction). */
  readonly entryProof?: ProllyEntryProof
  /** Recorded branch path & leaf when absent inside a leaf, enabling zero-extra-read neighbour proofs. */
  readonly absentPath?: {
    readonly leaf: ProllyLeafNode
    readonly pos: number
    readonly branchPath: readonly { readonly level: number; readonly node: ProllyBranchNode; readonly chosen: number }[]
  }
}

async function locateStorageKey(
  store: ProllyCasReader,
  header: ProllyRootHeader,
  targetStorageKey: Uint8Array,
  partition: CasPartition | 'any',
  wantInclusionProof = true,
): Promise<LocateResult> {
  if (header.count === 0) return { found: false, index: 0 }

  const branchPath: { readonly level: number; readonly node: ProllyBranchNode; readonly chosen: number }[] = []
  let baseIndex = 0
  let currentHash = header.nodeCasHash
  let expectedLevel = header.height

  while (expectedLevel > 0) {
    const node = await loadLeafOrBranch(store, currentHash, partition)
    if (node.kind !== 'branch' || node.level !== expectedLevel) {
      throw new Error(`PROLLY_CORRUPT_LEVEL: expected branch at ${expectedLevel}`)
    }
    const chosen = lowerBoundKeys(node.children, c => c.maxKey, targetStorageKey)
    if (chosen === node.children.length) {
      return { found: false, index: header.count }
    }
    for (let i = 0; i < chosen; i++) {
      baseIndex += node.children[i]!.count
    }
    branchPath.push({ level: expectedLevel, node, chosen })
    currentHash = node.children[chosen]!.casHash
    expectedLevel -= 1
  }

  const leaf = await loadLeafOrBranch(store, currentHash, partition)
  if (leaf.kind !== 'leaf') throw new Error('PROLLY_CORRUPT_LEVEL: expected leaf at 0')
  const pos = lowerBoundKeys(leaf.entries, e => e.storageKey, targetStorageKey)
  if (pos < leaf.entries.length && equalBytes(leaf.entries[pos]!.storageKey, targetStorageKey)) {
    if (!wantInclusionProof) {
      return { found: true, index: baseIndex + pos }
    }
    const entry = leaf.entries[pos]!
    const levels: ProllyLevelProof[] = new Array<ProllyLevelProof>(header.height + 1)
    levels[0] = buildLeafLevelProof(leaf, pos)
    for (let i = 0; i < branchPath.length; i++) {
      const bp = branchPath[i]!
      levels[bp.level] = buildBranchLevelProof(bp.node, bp.chosen)
    }
    return {
      found: true,
      index: baseIndex + pos,
      entryProof: {
        storageKey: copyBytes(entry.storageKey),
        valueHash: entry.valueHash,
        levels,
      },
    }
  }
  return { found: false, index: baseIndex + pos, absentPath: { leaf, pos, branchPath } }
}

/**
 * Generate a selective-disclosure Merkle inclusion proof for `key`.
 * Returns `null` if `key` is not present in the tree.
 * Discloses zero neighboring keys, key hashes, value hashes, or value bytes.
 */
export async function proveInclusion(
  store: ProllyCasReader,
  root: string,
  key: Uint8Array,
  options: ProveProllyOptions = {},
): Promise<ProllyInclusionProof | null> {
  const partition = options.partition ?? 'any'
  const header = await loadRootHeader(store, root, partition)
  if (header.count === 0) return null
  const targetStorageKey = toStorageKey(key, header.keyMode, header.domain)
  const located = await locateStorageKey(store, header, targetStorageKey, partition)
  if (!located.found || located.entryProof === undefined) return null
  const valueNode = await store.get(located.entryProof.valueHash, partition)
  if (valueNode === null) {
    throw new ProllyMissingNodeError(located.entryProof.valueHash, 'value')
  }
  return {
    kind: 'inclusion',
    rootHeader: header,
    key: copyBytes(key),
    value: copyBytes(valueNode.bytes),
    entry: located.entryProof,
  }
}

/**
 * Generate a Merkle absence (neighbour) proof for `key`.
 * Returns `null` if `key` IS present in the tree.
 * - In `hash-keyed` mode, only bracketing 32-byte key hashes are exposed (zero plaintext keys).
 * - Never discloses value bytes of bracketing neighbours.
 */
export async function proveAbsence(
  store: ProllyCasReader,
  root: string,
  key: Uint8Array,
  options: ProveProllyOptions = {},
): Promise<ProllyAbsenceProof | null> {
  const partition = options.partition ?? 'any'
  const header = await loadRootHeader(store, root, partition)
  if (header.count === 0) {
    return {
      kind: 'absence',
      reason: 'empty',
      rootHeader: header,
      key: copyBytes(key),
    }
  }
  const targetStorageKey = toStorageKey(key, header.keyMode, header.domain)
  const located = await locateStorageKey(store, header, targetStorageKey, partition, false)
  if (located.found) return null

  const buildFromAbsentPath = (
    path: NonNullable<LocateResult['absentPath']>,
    entryPos: number,
    sharedBranchLevels?: readonly ProllyLevelProof[],
  ): ProllyEntryProof => {
    const entry = path.leaf.entries[entryPos]!
    const levels: ProllyLevelProof[] = new Array<ProllyLevelProof>(header.height + 1)
    levels[0] = buildLeafLevelProof(path.leaf, entryPos)
    if (sharedBranchLevels !== undefined) {
      for (let l = 1; l <= header.height; l++) {
        levels[l] = sharedBranchLevels[l]!
      }
    } else {
      for (let i = 0; i < path.branchPath.length; i++) {
        const bp = path.branchPath[i]!
        levels[bp.level] = buildBranchLevelProof(bp.node, bp.chosen)
      }
    }
    return {
      storageKey: copyBytes(entry.storageKey),
      valueHash: entry.valueHash,
      levels,
    }
  }

  if (located.index === 0) {
    const right =
      located.absentPath !== undefined && located.absentPath.pos === 0
        ? buildFromAbsentPath(located.absentPath, 0)
        : await proveEntryByIndex(store, header, 0, partition)
    return {
      kind: 'absence',
      reason: 'below-min',
      rootHeader: header,
      key: copyBytes(key),
      right,
    }
  }
  if (located.index === header.count) {
    const left = await proveEntryByIndex(store, header, header.count - 1, partition)
    return {
      kind: 'absence',
      reason: 'above-max',
      rootHeader: header,
      key: copyBytes(key),
      left,
    }
  }
  // Fast path: when both bracketing neighbours lie inside the same leaf, share the branch proofs!
  if (
    located.absentPath !== undefined &&
    located.absentPath.pos > 0 &&
    located.absentPath.pos < located.absentPath.leaf.entries.length
  ) {
    const sharedBranchLevels: ProllyLevelProof[] = new Array<ProllyLevelProof>(header.height + 1)
    for (let i = 0; i < located.absentPath.branchPath.length; i++) {
      const bp = located.absentPath.branchPath[i]!
      sharedBranchLevels[bp.level] = buildBranchLevelProof(bp.node, bp.chosen)
    }
    const left = buildFromAbsentPath(located.absentPath, located.absentPath.pos - 1, sharedBranchLevels)
    const right = buildFromAbsentPath(located.absentPath, located.absentPath.pos, sharedBranchLevels)
    return {
      kind: 'absence',
      reason: 'between',
      rootHeader: header,
      key: copyBytes(key),
      left,
      right,
    }
  }
  const rightFromPath =
    located.absentPath !== undefined && located.absentPath.pos < located.absentPath.leaf.entries.length
      ? buildFromAbsentPath(located.absentPath, located.absentPath.pos)
      : undefined
  const [left, right] = await Promise.all([
    proveEntryByIndex(store, header, located.index - 1, partition),
    rightFromPath !== undefined
      ? Promise.resolve(rightFromPath)
      : proveEntryByIndex(store, header, located.index, partition),
  ])
  return {
    kind: 'absence',
    reason: 'between',
    rootHeader: header,
    key: copyBytes(key),
    left,
    right,
  }
}

/** Convenience helper: returns an inclusion proof if `key` exists, or an absence proof otherwise. */
export async function proveProllyLookup(
  store: ProllyCasReader,
  root: string,
  key: Uint8Array,
  options: ProveProllyOptions = {},
): Promise<ProllyProof> {
  const inclusion = await proveInclusion(store, root, key, options)
  if (inclusion !== null) return inclusion
  const absence = await proveAbsence(store, root, key, options)
  if (absence === null) throw new Error('PROLLY_PROOF_STATE_CHANGED')
  return absence
}

// ---------------------------------------------------------------------------
// Pure-JS Proof Verifier (ZERO SQLite / WASM / CAS runtime dependencies)
// ---------------------------------------------------------------------------

interface PathVerificationResult {
  readonly valid: boolean
  readonly index?: number
  readonly reason?: string
}

function verifyEntryPath(
  header: ProllyRootHeader,
  entry: ProllyEntryProof,
): PathVerificationResult {
  if (!(entry.storageKey instanceof Uint8Array)) {
    return { valid: false, reason: 'invalid storageKey' }
  }
  if (header.keyMode === 'hash-keyed' && entry.storageKey.length !== 32) {
    return { valid: false, reason: 'hash-keyed storageKey must be 32 bytes' }
  }
  if (typeof entry.valueHash !== 'string' || !isHex32(entry.valueHash)) {
    return { valid: false, reason: 'invalid valueHash' }
  }
  if (!Array.isArray(entry.levels) || entry.levels.length !== header.height + 1) {
    return { valid: false, reason: 'level proof length mismatch' }
  }
  const levels: readonly ProllyLevelProof[] = entry.levels

  let curHash = hashProllyEntry(entry.storageKey, entry.valueHash)
  let curCount = 1
  let curOffset = 0

  for (let level = 0; level <= header.height; level++) {
    const levelProof = levels[level]
    if (levelProof === undefined || !Array.isArray(levelProof.steps)) {
      return { valid: false, reason: `missing level proof at level ${level}` }
    }
    const steps: readonly ProllyMerkleStep[] = levelProof.steps
    for (const step of steps) {
      if (step.side !== 'left' && step.side !== 'right') {
        return { valid: false, reason: 'invalid step side' }
      }
      if (!Number.isSafeInteger(step.count) || step.count < 1) {
        return { valid: false, reason: 'invalid step count' }
      }
      if (!(step.hash instanceof Uint8Array) || step.hash.length !== 32) {
        return { valid: false, reason: 'invalid sibling hash' }
      }
      const nextCount = curCount + step.count
      if (!Number.isSafeInteger(nextCount) || nextCount > header.count) {
        return { valid: false, reason: 'step count overflow' }
      }
      if (step.side === 'left') {
        curOffset += step.count
        curHash = hashProllyInnerBranch(step.count, step.hash, curCount, curHash)
      } else {
        curHash = hashProllyInnerBranch(curCount, curHash, step.count, step.hash)
      }
      curCount = nextCount
    }
    curHash = hashProllyNodeMerkle(level, curCount, curHash)
  }

  if (curCount !== header.count) {
    return { valid: false, reason: 'reconstructed entry count mismatch' }
  }
  if (!equalBytes(curHash, header.merkleRoot)) {
    return { valid: false, reason: 'merkle root mismatch' }
  }
  if (curOffset < 0 || curOffset >= header.count) {
    return { valid: false, reason: 'reconstructed index out of range' }
  }
  return { valid: true, index: curOffset }
}

/**
 * Pure-JS verifier for Prolly tree inclusion and absence proofs.
 * Depends ONLY on `@chronolog/canonical` (SHA-256 + canonical CBOR) — zero SQLite/WASM/CAS deps.
 */
export function verifyProllyProof(
  root: string,
  proof: ProllyProof,
  options: VerifyProllyProofOptions = {},
): ProllyProofVerificationResult {
  if (typeof root !== 'string' || !isHex32(root)) {
    return { valid: false, reason: 'invalid root hash' }
  }
  if (proof == null || typeof proof !== 'object' || proof.rootHeader == null) {
    return { valid: false, reason: 'malformed proof' }
  }
  const header = proof.rootHeader
  if (header.keyMode !== 'hash-keyed' && header.keyMode !== 'order-keyed') {
    return { valid: false, reason: 'invalid keyMode' }
  }
  let computedRoot: string
  try {
    validateDomain(header.domain)
    validateChunkerConfig(header.chunker)
    computedRoot = computeProllyRootHeaderHash(header)
  } catch {
    return { valid: false, reason: 'invalid root header' }
  }
  if (computedRoot !== root) {
    return { valid: false, reason: 'root header does not match root hash' }
  }

  if (options.expectedKeyMode !== undefined && header.keyMode !== options.expectedKeyMode) {
    return { valid: false, reason: 'keyMode mismatch' }
  }
  if (options.expectedDomain !== undefined && header.domain !== options.expectedDomain) {
    return { valid: false, reason: 'domain mismatch' }
  }
  if (!(proof.key instanceof Uint8Array)) {
    return { valid: false, reason: 'invalid key' }
  }
  if (options.expectedKey !== undefined && !equalBytes(proof.key, options.expectedKey)) {
    return { valid: false, reason: 'expectedKey mismatch' }
  }

  const targetStorageKey = toStorageKey(proof.key, header.keyMode, header.domain)

  if (proof.kind === 'inclusion') {
    if (header.count === 0) {
      return { valid: false, reason: 'cannot prove inclusion in empty tree' }
    }
    if (!(proof.value instanceof Uint8Array)) {
      return { valid: false, reason: 'invalid value' }
    }
    if (options.expectedValue !== undefined && !equalBytes(proof.value, options.expectedValue)) {
      return { valid: false, reason: 'expectedValue mismatch' }
    }
    if (proof.entry == null) {
      return { valid: false, reason: 'missing entry proof' }
    }
    if (!equalBytes(proof.entry.storageKey, targetStorageKey)) {
      return { valid: false, reason: 'entry key does not match target key' }
    }
    const actualValueHash = computeCasHashPure(proof.value, prollyValueLinks(proof.value))
    if (actualValueHash !== proof.entry.valueHash) {
      return { valid: false, reason: 'value bytes do not match valueHash' }
    }
    const pathResult = verifyEntryPath(header, proof.entry)
    if (!pathResult.valid || pathResult.index === undefined) {
      return { valid: false, reason: pathResult.reason ?? 'invalid entry path' }
    }
    return {
      valid: true,
      kind: 'inclusion',
      keyMode: header.keyMode,
      domain: header.domain,
      index: pathResult.index,
    }
  }

  if (proof.kind === 'absence') {
    if (proof.reason === 'empty') {
      if (header.count !== 0 || header.height !== 0 || header.nodeCasHash !== '') {
        return { valid: false, reason: 'tree is not empty' }
      }
      if (!equalBytes(header.merkleRoot, EMPTY_TREE_MERKLE_HASH)) {
        return { valid: false, reason: 'invalid empty tree merkle root' }
      }
      if (proof.left !== undefined || proof.right !== undefined) {
        return { valid: false, reason: 'unexpected neighbours in empty absence proof' }
      }
      return { valid: true, kind: 'absence', keyMode: header.keyMode, domain: header.domain }
    }

    if (proof.reason === 'below-min') {
      if (header.count === 0 || proof.left !== undefined || proof.right === undefined) {
        return { valid: false, reason: 'invalid below-min absence proof' }
      }
      const rightResult = verifyEntryPath(header, proof.right)
      if (!rightResult.valid || rightResult.index !== 0) {
        return { valid: false, reason: 'right neighbour is not the minimum entry (index 0)' }
      }
      if (compareBytes(targetStorageKey, proof.right.storageKey) >= 0) {
        return { valid: false, reason: 'target key is not strictly less than minimum key' }
      }
      return { valid: true, kind: 'absence', keyMode: header.keyMode, domain: header.domain }
    }

    if (proof.reason === 'above-max') {
      if (header.count === 0 || proof.left === undefined || proof.right !== undefined) {
        return { valid: false, reason: 'invalid above-max absence proof' }
      }
      const leftResult = verifyEntryPath(header, proof.left)
      if (!leftResult.valid || leftResult.index !== header.count - 1) {
        return { valid: false, reason: 'left neighbour is not the maximum entry (index count - 1)' }
      }
      if (compareBytes(proof.left.storageKey, targetStorageKey) >= 0) {
        return { valid: false, reason: 'target key is not strictly greater than maximum key' }
      }
      return { valid: true, kind: 'absence', keyMode: header.keyMode, domain: header.domain }
    }

    if (proof.reason === 'between') {
      if (header.count < 2 || proof.left === undefined || proof.right === undefined) {
        return { valid: false, reason: 'invalid between absence proof' }
      }
      const leftResult = verifyEntryPath(header, proof.left)
      if (!leftResult.valid || leftResult.index === undefined) {
        return { valid: false, reason: `invalid left neighbour proof: ${leftResult.reason ?? 'unknown'}` }
      }
      const rightResult = verifyEntryPath(header, proof.right)
      if (!rightResult.valid || rightResult.index === undefined) {
        return { valid: false, reason: `invalid right neighbour proof: ${rightResult.reason ?? 'unknown'}` }
      }
      if (rightResult.index !== leftResult.index + 1) {
        return { valid: false, reason: 'bracketing neighbours are not adjacent' }
      }
      if (compareBytes(proof.left.storageKey, targetStorageKey) >= 0) {
        return { valid: false, reason: 'target key is not strictly greater than left neighbour' }
      }
      if (compareBytes(targetStorageKey, proof.right.storageKey) >= 0) {
        return { valid: false, reason: 'target key is not strictly less than right neighbour' }
      }
      return { valid: true, kind: 'absence', keyMode: header.keyMode, domain: header.domain }
    }

    return { valid: false, reason: 'unknown absence reason' }
  }

  return { valid: false, reason: 'unknown proof kind' }
}

// ---------------------------------------------------------------------------
// Canonical CBOR serialization for wire transfer / fact embedding
// ---------------------------------------------------------------------------

function encodeEntryProofCbor(entry: ProllyEntryProof): CborValue {
  return [
    entry.storageKey,
    hexToBytes(entry.valueHash),
    entry.levels.map(level =>
      level.steps.map(step => [step.side === 'left' ? 0n : 1n, BigInt(step.count), step.hash]),
    ),
  ]
}

function decodeEntryProofCbor(raw: CborValue | undefined): ProllyEntryProof {
  if (!Array.isArray(raw) || raw.length !== 3) throw new Error('PROLLY_PROOF_INVALID')
  const [storageKey, valueHashBytes, rawLevels] = raw as readonly CborValue[]
  if (
    !(storageKey instanceof Uint8Array) ||
    !(valueHashBytes instanceof Uint8Array) ||
    valueHashBytes.length !== 32 ||
    !Array.isArray(rawLevels)
  ) {
    throw new Error('PROLLY_PROOF_INVALID')
  }
  const levels: ProllyLevelProof[] = (rawLevels as readonly CborValue[]).map(rawSteps => {
    if (!Array.isArray(rawSteps)) throw new Error('PROLLY_PROOF_INVALID')
    const steps: ProllyMerkleStep[] = (rawSteps as readonly CborValue[]).map(rawStep => {
      if (!Array.isArray(rawStep) || rawStep.length !== 3) throw new Error('PROLLY_PROOF_INVALID')
      const [sideNum, rawCount, hash] = rawStep as readonly CborValue[]
      const count = decodeSafeNonNegInt(rawCount)
      if (
        (sideNum !== 0n && sideNum !== 1n) ||
        count === null ||
        count < 1 ||
        !(hash instanceof Uint8Array) ||
        hash.length !== 32
      ) {
        throw new Error('PROLLY_PROOF_INVALID')
      }
      return {
        side: sideNum === 0n ? 'left' : 'right',
        count,
        hash: copyBytes(hash),
      }
    })
    return { steps }
  })
  return {
    storageKey: copyBytes(storageKey),
    valueHash: bytesToHex(valueHashBytes),
    levels,
  }
}

function encodeRootHeaderCbor(header: ProllyRootHeader): CborValue {
  return [
    header.keyMode,
    header.domain,
    [BigInt(header.chunker.targetSize), BigInt(header.chunker.minSize), BigInt(header.chunker.maxSize)],
    BigInt(header.count),
    BigInt(header.height),
    header.merkleRoot,
    header.count === 0 ? new Uint8Array(0) : hexToBytes(header.nodeCasHash),
  ]
}

function decodeRootHeaderCbor(raw: CborValue | undefined): ProllyRootHeader {
  if (!Array.isArray(raw) || raw.length !== 7) throw new Error('PROLLY_PROOF_INVALID')
  const [keyMode, domain, rawChunker, rawCount, rawHeight, merkleRoot, nodeBytes] = raw as readonly CborValue[]
  const count = decodeSafeNonNegInt(rawCount)
  const height = decodeSafeNonNegInt(rawHeight)
  if (
    (keyMode !== 'hash-keyed' && keyMode !== 'order-keyed') ||
    typeof domain !== 'string' ||
    !Array.isArray(rawChunker) ||
    rawChunker.length !== 3 ||
    count === null ||
    height === null ||
    !(merkleRoot instanceof Uint8Array) ||
    merkleRoot.length !== 32 ||
    !(nodeBytes instanceof Uint8Array)
  ) {
    throw new Error('PROLLY_PROOF_INVALID')
  }
  const [rawTarget, rawMin, rawMax] = rawChunker as readonly CborValue[]
  const targetSize = decodeSafeNonNegInt(rawTarget)
  const minSize = decodeSafeNonNegInt(rawMin)
  const maxSize = decodeSafeNonNegInt(rawMax)
  if (targetSize === null || minSize === null || maxSize === null) {
    throw new Error('PROLLY_PROOF_INVALID')
  }
  validateDomain(domain)
  const chunker = validateChunkerConfig({ targetSize, minSize, maxSize })
  if (count === 0) {
    if (height !== 0 || nodeBytes.length !== 0) throw new Error('PROLLY_PROOF_INVALID')
  } else if (nodeBytes.length !== 32) {
    throw new Error('PROLLY_PROOF_INVALID')
  }
  return {
    keyMode,
    domain,
    chunker,
    count,
    height,
    merkleRoot: copyBytes(merkleRoot),
    nodeCasHash: count === 0 ? '' : bytesToHex(nodeBytes),
  }
}

export function encodeProllyProof(proof: ProllyProof): Uint8Array {
  if (proof.kind === 'inclusion') {
    return encodeCanonicalCbor(
      new Map<CborMapKey, CborValue>([
        ['format', PROLLY_PROOF_FORMAT],
        ['kind', 'inclusion'],
        ['rootHeader', encodeRootHeaderCbor(proof.rootHeader)],
        ['key', proof.key],
        ['value', proof.value],
        ['entry', encodeEntryProofCbor(proof.entry)],
      ]),
    )
  }
  const entries: [CborMapKey, CborValue][] = [
    ['format', PROLLY_PROOF_FORMAT],
    ['kind', 'absence'],
    ['reason', proof.reason],
    ['rootHeader', encodeRootHeaderCbor(proof.rootHeader)],
    ['key', proof.key],
  ]
  if (proof.left !== undefined) entries.push(['left', encodeEntryProofCbor(proof.left)])
  if (proof.right !== undefined) entries.push(['right', encodeEntryProofCbor(proof.right)])
  return encodeCanonicalCbor(new Map<CborMapKey, CborValue>(entries))
}

export function decodeProllyProof(bytes: Uint8Array): ProllyProof {
  const raw = assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
  if (!(raw instanceof Map)) {
    throw new Error('PROLLY_PROOF_INVALID')
  }
  const decoded: ReadonlyMap<CborMapKey, CborValue> = raw
  if (decoded.get('format') !== PROLLY_PROOF_FORMAT) throw new Error('PROLLY_PROOF_INVALID')
  const kind = decoded.get('kind')
  const rootHeader = decodeRootHeaderCbor(decoded.get('rootHeader'))
  const key = decoded.get('key')
  if (!(key instanceof Uint8Array)) throw new Error('PROLLY_PROOF_INVALID')

  if (kind === 'inclusion') {
    const value = decoded.get('value')
    if (!(value instanceof Uint8Array)) throw new Error('PROLLY_PROOF_INVALID')
    return {
      kind: 'inclusion',
      rootHeader,
      key: copyBytes(key),
      value: copyBytes(value),
      entry: decodeEntryProofCbor(decoded.get('entry')),
    }
  }
  if (kind === 'absence') {
    const reason = decoded.get('reason')
    if (reason !== 'empty' && reason !== 'below-min' && reason !== 'above-max' && reason !== 'between') {
      throw new Error('PROLLY_PROOF_INVALID')
    }
    const leftRaw = decoded.get('left')
    const rightRaw = decoded.get('right')
    return {
      kind: 'absence',
      reason,
      rootHeader,
      key: copyBytes(key),
      ...(leftRaw === undefined ? {} : { left: decodeEntryProofCbor(leftRaw) }),
      ...(rightRaw === undefined ? {} : { right: decodeEntryProofCbor(rightRaw) }),
    }
  }
  throw new Error('PROLLY_PROOF_INVALID')
}

// ---------------------------------------------------------------------------
// Order-keyed Range / Prefix Completeness Proofs (`chronolog-prolly-range-proof/v1`)
// ---------------------------------------------------------------------------

/** Compute the exclusive byte upper bound for all keys starting with `prefix`, or `null` if unbounded. */
export function nextPrefixBytes(prefix: Uint8Array): Uint8Array | null {
  if (prefix.length === 0) return null
  for (let i = prefix.length - 1; i >= 0; i--) {
    if (prefix[i]! < 0xff) {
      const out = new Uint8Array(i + 1)
      out.set(prefix.subarray(0, i))
      out[i] = prefix[i]! + 1
      return out
    }
  }
  return null
}

/** Convert a prefix into canonical `[startKey, endKey)` byte bounds. */
export function prefixRangeBounds(prefix: Uint8Array): { readonly startKey: Uint8Array; readonly endKey: Uint8Array | null } {
  return { startKey: copyBytes(prefix), endKey: nextPrefixBytes(prefix) }
}

function resolveRangeQuery(query: ProveProllyRangeQuery): { readonly startKey: Uint8Array; readonly endKey: Uint8Array | null } {
  if (query.prefix !== undefined) {
    if (query.startKey !== undefined || query.endKey !== undefined) {
      throw new Error('PROLLY_RANGE_QUERY_INVALID: specify either prefix or startKey/endKey, not both')
    }
    return prefixRangeBounds(query.prefix)
  }
  const startKey = query.startKey !== undefined ? copyBytes(query.startKey) : new Uint8Array(0)
  const endKey = query.endKey !== undefined && query.endKey !== null ? copyBytes(query.endKey) : null
  if (endKey !== null && compareBytes(startKey, endKey) > 0) {
    throw new Error('PROLLY_RANGE_QUERY_INVALID: startKey must be <= endKey')
  }
  return { startKey, endKey }
}

/**
 * Generate a complete Merkle range/prefix proof over an `order-keyed` Prolly tree.
 * Proves every key-value pair in `[startKey, endKey)` and proves via adjacent count-Merkle
 * boundaries that no entry inside the range was omitted.
 */
export async function proveProllyRange(
  store: ProllyCasReader,
  root: string,
  query: ProveProllyRangeQuery = {},
): Promise<ProllyRangeProof> {
  const partition = query.partition ?? 'any'
  const maxEntries = query.maxEntries ?? DEFAULT_MAX_RANGE_PROOF_ENTRIES
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 0) {
    throw new Error('PROLLY_RANGE_MAX_ENTRIES_INVALID')
  }
  const { startKey, endKey } = resolveRangeQuery(query)
  const header = await loadRootHeader(store, root, partition)
  if (header.keyMode !== 'order-keyed') {
    throw new Error('PROLLY_RANGE_ORDER_KEYED_REQUIRED: range proofs require an order-keyed Prolly tree')
  }
  if (header.count === 0) {
    return {
      kind: 'range',
      rootHeader: header,
      startKey,
      endKey,
      entries: [],
    }
  }
  const startLoc = await locateStorageKey(store, header, startKey, partition, false)
  const startIndex = startLoc.index
  const endIndex =
    endKey === null
      ? header.count
      : (await locateStorageKey(store, header, endKey, partition, false)).index
  const rangeCount = Math.max(0, endIndex - startIndex)
  if (rangeCount > maxEntries) {
    throw new Error(`PROLLY_RANGE_LIMIT_EXCEEDED: ${rangeCount} entries exceeds maxEntries (${maxEntries})`)
  }

  const entries: ProllyRangeProofEntry[] = []
  for (let idx = startIndex; idx < endIndex; idx++) {
    const entryProof = await proveEntryByIndex(store, header, idx, partition)
    const valueNode = await store.get(entryProof.valueHash, partition)
    if (valueNode === null) {
      throw new ProllyMissingNodeError(entryProof.valueHash, 'value')
    }
    entries.push({
      key: copyBytes(entryProof.storageKey),
      value: copyBytes(valueNode.bytes),
      entry: entryProof,
    })
  }

  const [left, right] = await Promise.all([
    startIndex > 0 ? proveEntryByIndex(store, header, startIndex - 1, partition) : Promise.resolve(undefined),
    endIndex < header.count ? proveEntryByIndex(store, header, endIndex, partition) : Promise.resolve(undefined),
  ])

  return {
    kind: 'range',
    rootHeader: header,
    startKey,
    endKey,
    entries,
    ...(left !== undefined ? { left } : {}),
    ...(right !== undefined ? { right } : {}),
  }
}

/**
 * Pure-JS verifier for `ProllyRangeProof`.
 * Verifies exact root binding, strict key order, value hashes, contiguous global sorted indices,
 * and bracketing boundaries so no key in `[startKey, endKey)` can be omitted or altered.
 */
export function verifyProllyRangeProof(
  root: string,
  proof: ProllyRangeProof,
  options: VerifyProllyRangeProofOptions = {},
): ProllyRangeProofVerificationResult {
  if (typeof root !== 'string' || !isHex32(root)) {
    return { valid: false, reason: 'invalid root hash' }
  }
  if (proof == null || typeof proof !== 'object' || proof.kind !== 'range' || proof.rootHeader == null) {
    return { valid: false, reason: 'malformed range proof' }
  }
  const header = proof.rootHeader
  if (header.keyMode !== 'order-keyed') {
    return { valid: false, reason: 'range proofs require order-keyed mode' }
  }
  let computedRoot: string
  try {
    validateDomain(header.domain)
    validateChunkerConfig(header.chunker)
    computedRoot = computeProllyRootHeaderHash(header)
  } catch {
    return { valid: false, reason: 'invalid root header' }
  }
  if (computedRoot !== root) {
    return { valid: false, reason: 'root header does not match root hash' }
  }
  if (options.expectedDomain !== undefined && header.domain !== options.expectedDomain) {
    return { valid: false, reason: 'domain mismatch' }
  }
  if (!(proof.startKey instanceof Uint8Array)) {
    return { valid: false, reason: 'invalid startKey' }
  }
  if (proof.endKey !== null && !(proof.endKey instanceof Uint8Array)) {
    return { valid: false, reason: 'invalid endKey' }
  }
  if (proof.endKey !== null && compareBytes(proof.startKey, proof.endKey) > 0) {
    return { valid: false, reason: 'startKey exceeds endKey' }
  }
  if (options.expectedPrefix !== undefined) {
    const bounds = prefixRangeBounds(options.expectedPrefix)
    if (!equalBytes(proof.startKey, bounds.startKey)) {
      return { valid: false, reason: 'expectedPrefix startKey mismatch' }
    }
    if (bounds.endKey === null ? proof.endKey !== null : proof.endKey === null || !equalBytes(proof.endKey, bounds.endKey)) {
      return { valid: false, reason: 'expectedPrefix endKey mismatch' }
    }
  }
  if (options.expectedStartKey !== undefined && !equalBytes(proof.startKey, options.expectedStartKey)) {
    return { valid: false, reason: 'expectedStartKey mismatch' }
  }
  if (options.expectedEndKey !== undefined) {
    const expected = options.expectedEndKey
    if (expected === null ? proof.endKey !== null : proof.endKey === null || !equalBytes(proof.endKey, expected)) {
      return { valid: false, reason: 'expectedEndKey mismatch' }
    }
  }
  const isArray: (value: unknown) => boolean = Array.isArray
  if (!isArray(proof.entries)) {
    return { valid: false, reason: 'invalid entries array' }
  }
  const maxEntries = options.maxEntries ?? DEFAULT_MAX_RANGE_PROOF_ENTRIES
  if (proof.entries.length > maxEntries) {
    return { valid: false, reason: 'range proof exceeds maxEntries' }
  }

  // Empty tree case
  if (header.count === 0) {
    if (header.height !== 0 || header.nodeCasHash !== '' || !equalBytes(header.merkleRoot, EMPTY_TREE_MERKLE_HASH)) {
      return { valid: false, reason: 'invalid empty tree header' }
    }
    if (proof.entries.length !== 0 || proof.left !== undefined || proof.right !== undefined) {
      return { valid: false, reason: 'unexpected entries or boundaries for empty tree' }
    }
    return { valid: true, domain: header.domain, startIndex: 0, endIndex: 0, count: 0 }
  }

  // Verify boundaries (if provided)
  let leftIndex: number | undefined
  if (proof.left !== undefined) {
    const leftRes = verifyEntryPath(header, proof.left)
    if (!leftRes.valid || leftRes.index === undefined) {
      return { valid: false, reason: `invalid left boundary: ${leftRes.reason ?? 'unknown'}` }
    }
    if (compareBytes(proof.left.storageKey, proof.startKey) >= 0) {
      return { valid: false, reason: 'left boundary key is not strictly less than startKey' }
    }
    leftIndex = leftRes.index
  }

  let rightIndex: number | undefined
  if (proof.right !== undefined) {
    if (proof.endKey === null) {
      return { valid: false, reason: 'unexpected right boundary for unbounded range' }
    }
    const rightRes = verifyEntryPath(header, proof.right)
    if (!rightRes.valid || rightRes.index === undefined) {
      return { valid: false, reason: `invalid right boundary: ${rightRes.reason ?? 'unknown'}` }
    }
    if (compareBytes(proof.right.storageKey, proof.endKey) < 0) {
      return { valid: false, reason: 'right boundary key is less than endKey' }
    }
    rightIndex = rightRes.index
  }

  const expectedStartIndex = leftIndex === undefined ? 0 : leftIndex + 1
  const expectedEndIndex = rightIndex === undefined ? header.count : rightIndex

  if (expectedStartIndex > expectedEndIndex) {
    return { valid: false, reason: 'invalid boundary indices' }
  }
  if (expectedEndIndex - expectedStartIndex !== proof.entries.length) {
    return { valid: false, reason: 'entry count does not match proven boundary gap' }
  }

  // Verify every entry in [expectedStartIndex, expectedEndIndex)
  let prevKey: Uint8Array | null = null
  for (let i = 0; i < proof.entries.length; i++) {
    const item = proof.entries[i]!
    if (item == null || !(item.key instanceof Uint8Array) || !(item.value instanceof Uint8Array) || item.entry == null) {
      return { valid: false, reason: `malformed range entry at ${i}` }
    }
    if (!equalBytes(item.entry.storageKey, item.key)) {
      return { valid: false, reason: `entry key mismatch at ${i}` }
    }
    if (compareBytes(item.key, proof.startKey) < 0) {
      return { valid: false, reason: `entry key below startKey at ${i}` }
    }
    if (proof.endKey !== null && compareBytes(item.key, proof.endKey) >= 0) {
      return { valid: false, reason: `entry key at or above endKey at ${i}` }
    }
    if (prevKey !== null && compareBytes(prevKey, item.key) >= 0) {
      return { valid: false, reason: `entries not strictly ascending at ${i}` }
    }
    const actualValueHash = computeCasHashPure(item.value, prollyValueLinks(item.value))
    if (actualValueHash !== item.entry.valueHash) {
      return { valid: false, reason: `value hash mismatch at ${i}` }
    }
    const pathRes = verifyEntryPath(header, item.entry)
    if (!pathRes.valid || pathRes.index !== expectedStartIndex + i) {
      return { valid: false, reason: `entry index mismatch at ${i}: ${pathRes.reason ?? 'non-contiguous index'}` }
    }
    prevKey = item.key
  }

  return {
    valid: true,
    domain: header.domain,
    startIndex: expectedStartIndex,
    endIndex: expectedEndIndex,
    count: proof.entries.length,
  }
}

export function encodeProllyRangeProof(proof: ProllyRangeProof): Uint8Array {
  const fields: [CborMapKey, CborValue][] = [
    ['format', PROLLY_RANGE_PROOF_FORMAT],
    ['kind', 'range'],
    ['rootHeader', encodeRootHeaderCbor(proof.rootHeader)],
    ['startKey', proof.startKey],
    ['endKey', proof.endKey],
    ['entries', proof.entries.map(e => [e.key, e.value, encodeEntryProofCbor(e.entry)])],
  ]
  if (proof.left !== undefined) fields.push(['left', encodeEntryProofCbor(proof.left)])
  if (proof.right !== undefined) fields.push(['right', encodeEntryProofCbor(proof.right)])
  return encodeCanonicalCbor(new Map<CborMapKey, CborValue>(fields))
}

export function decodeProllyRangeProof(bytes: Uint8Array): ProllyRangeProof {
  const raw = assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
  if (!(raw instanceof Map)) throw new Error('PROLLY_RANGE_PROOF_INVALID')
  const decoded: ReadonlyMap<CborMapKey, CborValue> = raw
  if (decoded.get('format') !== PROLLY_RANGE_PROOF_FORMAT || decoded.get('kind') !== 'range') {
    throw new Error('PROLLY_RANGE_PROOF_INVALID')
  }
  const rootHeader = decodeRootHeaderCbor(decoded.get('rootHeader'))
  const startKey = decoded.get('startKey')
  const endKey = decoded.get('endKey')
  const rawEntries = decoded.get('entries')
  if (
    !(startKey instanceof Uint8Array) ||
    (endKey !== null && !(endKey instanceof Uint8Array)) ||
    !Array.isArray(rawEntries)
  ) {
    throw new Error('PROLLY_RANGE_PROOF_INVALID')
  }
  const entries: ProllyRangeProofEntry[] = (rawEntries as readonly CborValue[]).map(item => {
    if (!Array.isArray(item) || item.length !== 3) throw new Error('PROLLY_RANGE_PROOF_INVALID')
    const [key, value, rawEntry] = item as readonly CborValue[]
    if (!(key instanceof Uint8Array) || !(value instanceof Uint8Array)) throw new Error('PROLLY_RANGE_PROOF_INVALID')
    return {
      key: copyBytes(key),
      value: copyBytes(value),
      entry: decodeEntryProofCbor(rawEntry),
    }
  })
  const leftRaw = decoded.get('left')
  const rightRaw = decoded.get('right')
  return {
    kind: 'range',
    rootHeader,
    startKey: copyBytes(startKey),
    endKey: endKey === null ? null : copyBytes(endKey),
    entries,
    ...(leftRaw === undefined ? {} : { left: decodeEntryProofCbor(leftRaw) }),
    ...(rightRaw === undefined ? {} : { right: decodeEntryProofCbor(rightRaw) }),
  }
}
