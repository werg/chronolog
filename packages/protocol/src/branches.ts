import {
  assertCanonicalCbor,
  DEFAULT_DECODE_LIMITS,
  encodeCanonicalCbor,
  equalBytes,
  hashDomainSync,
  type CborMapKey,
  type CborValue,
} from '@chronolog/canonical'
import { bytesToHex, hexToBytes } from './bytes.js'
import { protocolInvariant } from './errors.js'
import { domainSeparatedBytes, signDomain, verifyEd25519Sync, type ProtocolDomain } from './primitives.js'
import type { ComputationResult } from './computation.js'

/** Branch origins are signed separately from ordinary state-reducer operations. */
export const BRANCH_ORIGIN_DOMAIN = 'chronolog/branch-origin-signature/v1' as unknown as ProtocolDomain
export const MAX_BRANCH_DEPTH = 64
export const MAX_BRANCH_EXCLUDED_OPS = 100_000
export const MAX_BRANCH_PROOF_BYTES = 8 * 1024 * 1024
const HEX32 = /^[0-9a-f]{64}$/u
const MAX_INT64 = (1n << 63n) - 1n

/**
 * An unconstrained rewrite of a parent's state, committed by the effective genesis hash.
 * It is authority for the new child only: it grants no rights in the parent.
 */
export interface BranchOrigin {
  readonly version: 1
  /** Every fork starts from an exact source history and the computation of its base state. */
  readonly sourceHistoryRef: string
  readonly sourceDerivation: ComputationResult
  readonly parentLogId: Uint8Array
  readonly author: Uint8Array
  readonly authorTimestampMs: bigint
  readonly nonce: Uint8Array
  /** Hash of this child's canonical genesis with its `branch` field omitted. */
  readonly genesisHash: Uint8Array
  /** Sorted, unique source operation ids already represented by the rewritten state. */
  readonly excludedOpIds: readonly string[]
  readonly sourceStateRoot?: Uint8Array
  readonly sourceHistoryDigest?: Uint8Array
}

export interface SignedBranchOrigin {
  readonly coreBytes: Uint8Array
  readonly signature: Uint8Array
}

export interface BranchLineage {
  readonly rootLogId: Uint8Array
  readonly origins: readonly SignedBranchOrigin[]
}

export interface GenesisLineage {
  readonly rootLogId: Uint8Array
  readonly parentLogId?: Uint8Array
  /** Root first, followed by each successive branch head, including this log. */
  readonly logIds: readonly Uint8Array[]
  /** Sorted union of copied operation ids from every origin in the lineage. */
  readonly excludedOpIds: readonly string[]
}

function hashBytes(value: unknown, name: string): asserts value is Uint8Array {
  protocolInvariant(value instanceof Uint8Array && value.length === 32, 'SCHEMA_INVALID', `${name} must be 32 bytes`)
}

export function encodeBranchOrigin(origin: BranchOrigin): Uint8Array {
  protocolInvariant(origin.version === 1, 'UNSUPPORTED_VERSION', 'Branch origin version must be 1')
  protocolInvariant(Object.keys(origin).every(key => ['version', 'parentLogId', 'author', 'authorTimestampMs', 'nonce', 'genesisHash', 'excludedOpIds', 'sourceHistoryRef', 'sourceDerivation', 'sourceStateRoot', 'sourceHistoryDigest'].includes(key)), 'SCHEMA_INVALID', 'Invalid branch origin fields')
  protocolInvariant(typeof origin.sourceHistoryRef === 'string' && /^cas:sha256-[0-9a-f]{64}$/u.test(origin.sourceHistoryRef), 'SCHEMA_INVALID', 'Branches require an exact source history reference')
  const derivation = origin.sourceDerivation
  protocolInvariant(derivation !== undefined && derivation !== null && typeof derivation === 'object' && Object.keys(derivation).length === 3 &&
    /^cas:sha256-[0-9a-f]{64}$/u.test(derivation.drvRef) && /^cas:sha256-[0-9a-f]{64}$/u.test(derivation.outputRef) &&
    typeof derivation.runtime === 'string' && derivation.runtime.length > 0 && derivation.runtime.length <= 256,
  'SCHEMA_INVALID', 'Branches require a source computation descriptor')
  hashBytes(origin.parentLogId, 'parentLogId')
  hashBytes(origin.author, 'author')
  hashBytes(origin.genesisHash, 'genesisHash')
  protocolInvariant(typeof origin.authorTimestampMs === 'bigint' && origin.authorTimestampMs >= 0n && origin.authorTimestampMs <= MAX_INT64,
    'SCHEMA_INVALID', 'Invalid branch origin timestamp')
  protocolInvariant(origin.nonce instanceof Uint8Array && origin.nonce.length >= 16 && origin.nonce.length <= 64,
    'SCHEMA_INVALID', 'Invalid branch origin nonce')
  protocolInvariant(Array.isArray(origin.excludedOpIds) && origin.excludedOpIds.length <= MAX_BRANCH_EXCLUDED_OPS,
    'SCHEMA_INVALID', 'Invalid branch excluded operation ids')
  const excludedIds: readonly string[] = origin.excludedOpIds
  for (let i = 0; i < excludedIds.length; i++) {
    const id = excludedIds[i]!
    protocolInvariant(typeof id === 'string' && HEX32.test(id) && (i === 0 || excludedIds[i - 1]! < id),
      'SCHEMA_INVALID', 'Branch excluded operation ids must be sorted and unique')
  }
  const map = new Map<CborMapKey, CborValue>([
    [0n, 1n], [1n, origin.parentLogId], [2n, origin.author], [3n, origin.authorTimestampMs],
    [4n, origin.nonce], [5n, origin.genesisHash], [6n, excludedIds.map(hexToBytes)],
    [7n, origin.sourceHistoryRef], [8n, [derivation.drvRef, derivation.outputRef, derivation.runtime]],
  ])
  if (origin.sourceStateRoot !== undefined) {
    hashBytes(origin.sourceStateRoot, 'sourceStateRoot')
    map.set(9n, origin.sourceStateRoot)
  }
  if (origin.sourceHistoryDigest !== undefined) {
    hashBytes(origin.sourceHistoryDigest, 'sourceHistoryDigest')
    map.set(10n, origin.sourceHistoryDigest)
  }
  return encodeCanonicalCbor(map)
}

export function decodeBranchOrigin(bytes: Uint8Array): BranchOrigin {
  const raw = assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
  protocolInvariant(raw instanceof Map && raw.size >= 9 && raw.size <= 11 && [...raw.keys()].every(k => typeof k === 'bigint' && k >= 0n && k <= 10n),
    'SCHEMA_INVALID', 'Invalid branch origin fields')
  const map = raw as ReadonlyMap<CborMapKey, CborValue>
  protocolInvariant(map.get(0n) === 1n, 'UNSUPPORTED_VERSION', 'Unsupported branch origin version')
  const parentLogId = map.get(1n), author = map.get(2n), timestamp = map.get(3n), nonce = map.get(4n), genesisHash = map.get(5n)
  hashBytes(parentLogId, 'parentLogId')
  hashBytes(author, 'author')
  hashBytes(genesisHash, 'genesisHash')
  protocolInvariant(typeof timestamp === 'bigint', 'SCHEMA_INVALID', 'Invalid branch origin timestamp')
  protocolInvariant(nonce instanceof Uint8Array, 'SCHEMA_INVALID', 'Invalid branch origin nonce')
  const excluded = map.get(6n)
  protocolInvariant(Array.isArray(excluded) && excluded.length <= MAX_BRANCH_EXCLUDED_OPS, 'SCHEMA_INVALID', 'Invalid branch excluded operation ids')
  const excludedOpIds = excluded.map(value => { hashBytes(value, 'Excluded operation id'); return bytesToHex(value) })
  const sourceStateRoot = map.get(9n), sourceHistoryDigest = map.get(10n)
  if (sourceStateRoot !== undefined) hashBytes(sourceStateRoot, 'sourceStateRoot')
  if (sourceHistoryDigest !== undefined) hashBytes(sourceHistoryDigest, 'sourceHistoryDigest')
  const sourceHistoryRef = map.get(7n), sourceComputation = map.get(8n)
  protocolInvariant(typeof sourceHistoryRef === 'string', 'SCHEMA_INVALID', 'Invalid source history reference')
  protocolInvariant(Array.isArray(sourceComputation) && sourceComputation.length === 3 && sourceComputation.every(value => typeof value === 'string'), 'SCHEMA_INVALID', 'Invalid source computation descriptor')
  const sourceDerivation = { drvRef: sourceComputation[0] as string, outputRef: sourceComputation[1] as string, runtime: sourceComputation[2] as string }
  const origin: BranchOrigin = {
    version: 1, sourceHistoryRef, sourceDerivation, parentLogId: parentLogId.slice(), author: author.slice(), authorTimestampMs: timestamp,
    nonce: nonce.slice(), genesisHash: genesisHash.slice(), excludedOpIds,
    ...(sourceStateRoot === undefined ? {} : { sourceStateRoot: sourceStateRoot.slice() }),
    ...(sourceHistoryDigest === undefined ? {} : { sourceHistoryDigest: sourceHistoryDigest.slice() }),
  }
  protocolInvariant(equalBytes(encodeBranchOrigin(origin), bytes), 'CBOR_NON_CANONICAL', 'Branch origin bytes not canonical')
  return origin
}

export async function signBranchOrigin(origin: BranchOrigin, privateKey: CryptoKey): Promise<SignedBranchOrigin> {
  const coreBytes = encodeBranchOrigin(origin)
  const signature = await signDomain(BRANCH_ORIGIN_DOMAIN, coreBytes, privateKey)
  const signed = { coreBytes, signature }
  verifyBranchOrigin(signed)
  return signed
}

export function encodeSignedBranchOrigin(origin: SignedBranchOrigin): Uint8Array {
  protocolInvariant(origin.coreBytes instanceof Uint8Array && origin.signature instanceof Uint8Array && origin.signature.length === 64,
    'SCHEMA_INVALID', 'Invalid signed branch origin')
  return encodeCanonicalCbor([origin.coreBytes, origin.signature])
}

export function decodeSignedBranchOrigin(bytes: Uint8Array): SignedBranchOrigin {
  return signedOriginFields(assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS))
}

function signedOriginFields(raw: CborValue): SignedBranchOrigin {
  protocolInvariant(Array.isArray(raw) && raw.length === 2 && raw[0] instanceof Uint8Array && raw[1] instanceof Uint8Array && raw[1].length === 64,
    'SCHEMA_INVALID', 'Invalid signed branch origin')
  return { coreBytes: raw[0].slice(), signature: raw[1].slice() }
}

/** The same strict Ed25519 rule as every other Chronolog signature, available synchronously. */
export function verifyBranchOrigin(origin: SignedBranchOrigin): { readonly core: BranchOrigin; readonly originId: Uint8Array } {
  const signedBytes = encodeSignedBranchOrigin(origin)
  const core = decodeBranchOrigin(origin.coreBytes)
  protocolInvariant(verifyEd25519Sync(core.author, domainSeparatedBytes(BRANCH_ORIGIN_DOMAIN, origin.coreBytes), origin.signature),
    'INVALID_SIGNATURE', 'Branch origin signature verification failed')
  return { core, originId: hashDomainSync('branchOrigin', signedBytes) }
}

export function branchLogId(parentLogId: Uint8Array, origin: SignedBranchOrigin): Uint8Array {
  hashBytes(parentLogId, 'parentLogId')
  const verified = verifyBranchOrigin(origin)
  protocolInvariant(equalBytes(verified.core.parentLogId, parentLogId), 'DIGEST_MISMATCH', 'Branch parent identity mismatch')
  return hashDomainSync('branch', encodeCanonicalCbor([parentLogId, verified.originId]))
}

/** Verify the complete Merkle chain and optionally its final effective-state commitment. */
export function verifyBranchLineage(branch: BranchLineage, genesisHash?: Uint8Array): GenesisLineage {
  hashBytes(branch.rootLogId, 'rootLogId')
  protocolInvariant(Array.isArray(branch.origins) && branch.origins.length > 0 && branch.origins.length <= MAX_BRANCH_DEPTH,
    'SCHEMA_INVALID', 'Branch lineage must contain 1..64 origins')
  if (genesisHash !== undefined) hashBytes(genesisHash, 'genesisHash')
  const origins: readonly SignedBranchOrigin[] = branch.origins
  let proofBytes = 0
  for (const origin of origins) {
    protocolInvariant(origin.coreBytes instanceof Uint8Array && origin.signature instanceof Uint8Array && origin.signature.length === 64,
      'SCHEMA_INVALID', 'Invalid signed branch origin')
    proofBytes += origin.coreBytes.length + origin.signature.length
    protocolInvariant(proofBytes <= MAX_BRANCH_PROOF_BYTES, 'SCHEMA_INVALID', 'Branch lineage proof is too large')
  }
  const logIds: Uint8Array[] = [branch.rootLogId.slice()]
  const excluded = new Set<string>()
  for (let i = 0; i < origins.length; i++) {
    const origin = origins[i]!
    const verified = verifyBranchOrigin(origin)
    const parent = logIds[logIds.length - 1]!
    protocolInvariant(equalBytes(verified.core.parentLogId, parent), 'DIGEST_MISMATCH', 'Branch lineage parent identity mismatch')
    if (i === origins.length - 1 && genesisHash !== undefined) {
      protocolInvariant(equalBytes(verified.core.genesisHash, genesisHash), 'DIGEST_MISMATCH', 'Branch origin genesis commitment mismatch')
    }
    for (const id of verified.core.excludedOpIds) excluded.add(id)
    protocolInvariant(excluded.size <= MAX_BRANCH_EXCLUDED_OPS, 'SCHEMA_INVALID', 'Branch lineage excludes too many operations')
    logIds.push(hashDomainSync('branch', encodeCanonicalCbor([parent, verified.originId])))
  }
  return {
    rootLogId: branch.rootLogId.slice(), parentLogId: logIds[logIds.length - 2]!.slice(),
    logIds, excludedOpIds: [...excluded].sort(),
  }
}

/** Canonical CBOR value used by the optional sixth genesis field. */
export function branchLineageToCbor(branch: BranchLineage): CborValue {
  protocolInvariant(Object.keys(branch).length === 2, 'SCHEMA_INVALID', 'Invalid branch lineage fields')
  verifyBranchLineage(branch)
  return [branch.rootLogId, branch.origins.map(origin => [origin.coreBytes, origin.signature])]
}

export function branchLineageFromCbor(raw: CborValue): BranchLineage {
  protocolInvariant(Array.isArray(raw) && raw.length === 2 && Array.isArray(raw[1]), 'SCHEMA_INVALID', 'Invalid branch lineage')
  hashBytes(raw[0], 'rootLogId')
  protocolInvariant(raw[1].length > 0 && raw[1].length <= MAX_BRANCH_DEPTH, 'SCHEMA_INVALID', 'Branch lineage must contain 1..64 origins')
  const branch: BranchLineage = { rootLogId: raw[0].slice(), origins: raw[1].map(signedOriginFields) }
  verifyBranchLineage(branch)
  return branch
}
