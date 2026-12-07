import {
  DEFAULT_DECODE_LIMITS,
  assertCanonicalCbor,
  bytesToHex,
  encodeCanonicalCbor,
  equalBytes,
  utf8,
} from '@chronolog/canonical'
import type { CborMapKey, CborValue } from '@chronolog/canonical'
import {
  buildProllyTree,
  getProllyEntry,
  mutateProllyTree,
} from '@chronolog/prolly'
import type {
  ProllyChunkerConfig,
  ProllyEntry,
  ProllyKeyMode,
  ProllyMutation,
  ProllyTreeOptions,
} from '@chronolog/prolly'
import {
  proveAbsence,
  proveInclusion,
  proveProllyLookup,
  verifyProllyProof,
} from '@chronolog/prolly/proof'
import type {
  ProllyAbsenceProof,
  ProllyCasReader,
  ProllyInclusionProof,
  ProllyProof,
} from '@chronolog/prolly/proof'

import type { DatalogProgram, EnforcementKind } from './parser.js'
import { parseProgram } from './parser.js'
import type {
  CanAnswer,
  NegatedAtomObligation,
  ProvenanceProof,
} from './reference.js'
import type { AnalyzedProgram, RelationInfo } from './stratify.js'
import { analyzeProgram } from './stratify.js'
import type { DatalogTuple, DatalogValue } from './values.js'
import {
  cborToValue,
  compareTuples,
  encodeTuple,
  tupleKeyHex,
  tuplesEqual,
  valueToCbor,
} from './values.js'

export const AUTHORITY_ROOT_DOMAIN = 'chronolog/authority-root/v1' as const
export const AUTHORITY_CAN_PROOF_FORMAT = 'chronolog-authority-can-proof/v1' as const

/** CAS store accepted by `@chronolog/prolly` (`ContentAddressedStore`). */
export type ProllyCasStore = Parameters<typeof buildProllyTree>[0]
export type ProllyPartition = ProllyTreeOptions['partition']

/** Any evaluator output or relation map that can be committed to canonical prolly trees. */
export type AuthorityRelationSource =
  | {
      relationNames(): readonly string[]
      query(relation: string): readonly DatalogTuple[]
    }
  | ReadonlyMap<string, readonly DatalogTuple[]>
  | Readonly<Record<string, readonly DatalogTuple[]>>

export interface CommittedRelationRoot {
  readonly relation: string
  readonly root: string
  readonly keyMode: ProllyKeyMode
  readonly domain: string
  readonly keyColumns: readonly number[]
  readonly tupleCount: number
}

export interface AuthorityCommitment {
  readonly authorityRoot: string
  readonly relationRoots: Readonly<Record<string, CommittedRelationRoot>>
  readonly committedRelations: readonly string[]
}

export interface CommitAuthorityOptions {
  /** Which relations to commit: `'proof-relevant'` (default) or `'all'`. */
  readonly scope?: 'proof-relevant' | 'all'
  /** Additional relation names to force-include in the commitment. */
  readonly includeRelations?: readonly string[]
  /** Optional Prolly chunker configuration. */
  readonly chunker?: Partial<ProllyChunkerConfig>
  /** Optional CAS partition (default `'public'`). */
  readonly partition?: ProllyPartition
}

export interface AuthorityHeightSnapshot extends AuthorityCommitment {
  readonly height: bigint
}

export interface AuthorityCanQuery {
  readonly principal: DatalogValue
  readonly action: DatalogValue
  readonly resource: DatalogValue
}

export interface SupportingFactProllyProof {
  readonly kind: 'base' | 'imported' | 'view'
  readonly relation: string
  readonly committedRelation: string
  readonly scope?: DatalogValue
  readonly tuple: DatalogTuple
  readonly keyValues: DatalogTuple
  readonly prollyProof: ProllyInclusionProof
}

export interface NegatedAtomProllyProof {
  readonly obligation: NegatedAtomObligation
  readonly prollyProof: ProllyAbsenceProof
}

export interface AuthorityCanProof {
  readonly format: typeof AUTHORITY_CAN_PROOF_FORMAT
  readonly authorityRoot: string
  readonly height?: bigint
  readonly query: AuthorityCanQuery
  readonly allowed: boolean
  readonly enforcement: EnforcementKind
  readonly usedPredicateProgram: boolean
  readonly relationRootProofs: Readonly<Record<string, ProllyInclusionProof>>
  readonly canLookupProof: ProllyProof
  readonly provenance: ProvenanceProof | null
  readonly supportingFactProofs: readonly SupportingFactProllyProof[]
  readonly negatedAtomProofs: readonly NegatedAtomProllyProof[]
}

export interface ProveAuthorityCanOptions {
  /** Precomputed on-demand provenance proof (from Reference Interpreter or SQL/DBSP evaluator). */
  readonly provenance?: ProvenanceProof | null
  /** Evaluator capable of reconstructing on-demand provenance when `provenance` is omitted. */
  readonly evaluator?: {
    queryCan(principal: DatalogValue, action: DatalogValue, resource: DatalogValue): CanAnswer
  }
  readonly partition?: ProllyPartition | 'any'
}

export interface VerifyAuthorityCanResult {
  readonly valid: boolean
  readonly reason?: string
  readonly allowed?: boolean
  readonly enforcement?: EnforcementKind
  readonly usedPredicateProgram?: boolean
  readonly verifiedSupportingFacts?: number
  readonly verifiedNegatedAtoms?: number
}

// ---------------------------------------------------------------------------
// Internal canonical encoding helpers
// ---------------------------------------------------------------------------

function resolveAnalyzed(program: string | DatalogProgram | AnalyzedProgram): AnalyzedProgram {
  if (typeof program === 'string') return analyzeProgram(parseProgram(program))
  if ('strata' in program) return program
  return analyzeProgram(program)
}

function getRelationTuples(source: AuthorityRelationSource, relation: string): readonly DatalogTuple[] {
  if ('query' in source && typeof source.query === 'function') {
    return source.query(relation)
  }
  if (source instanceof Map) {
    return (source as ReadonlyMap<string, readonly DatalogTuple[]>).get(relation) ?? []
  }
  return (source as Readonly<Record<string, readonly DatalogTuple[]>>)[relation] ?? []
}

function getSourceRelationNames(source: AuthorityRelationSource): readonly string[] {
  if ('relationNames' in source && typeof source.relationNames === 'function') {
    return source.relationNames()
  }
  if (source instanceof Map) {
    return Array.from((source as ReadonlyMap<string, readonly DatalogTuple[]>).keys())
  }
  return Object.keys(source)
}

function storedArityForInfo(relName: string, info: RelationInfo | undefined, sampleTuples: readonly DatalogTuple[]): number {
  if (info !== undefined) {
    return relName.startsWith('imported::') || relName.startsWith('view::')
      ? info.arity + 1
      : info.arity
  }
  return sampleTuples[0]?.length ?? 0
}

function resolveRelationKeySpec(
  relName: string,
  info: RelationInfo | undefined,
  sampleTuples: readonly DatalogTuple[],
): {
  readonly keyMode: ProllyKeyMode
  readonly domain: string
  readonly keyColumns: readonly number[]
} {
  if (info?.proofKey !== undefined) {
    const isScoped = relName.startsWith('imported::') || relName.startsWith('view::')
    const keyColumns = isScoped
      ? [0, ...info.proofKey.columnIndices.map(c => c + 1)]
      : [...info.proofKey.columnIndices]
    return {
      keyMode: info.proofKey.mode,
      domain: info.proofKey.domainSep,
      keyColumns,
    }
  }
  const arity = storedArityForInfo(relName, info, sampleTuples)
  return {
    keyMode: 'hash-keyed',
    domain: `chronolog/prolly/rel/${relName}/v1`,
    keyColumns: Array.from({ length: arity }, (_, i) => i),
  }
}

function extractKeyValues(tuple: DatalogTuple, keyColumns: readonly number[]): DatalogTuple {
  if (keyColumns.length === 0) return tuple
  const out: DatalogValue[] = []
  for (const idx of keyColumns) {
    const val = tuple[idx]
    if (val === undefined) {
      throw new Error(`Tuple arity ${tuple.length} missing proof_key column index ${idx}`)
    }
    out.push(val)
  }
  return out
}

function encodeTupleList(tuples: readonly DatalogTuple[]): Uint8Array {
  return encodeCanonicalCbor(tuples.map(t => t.map(valueToCbor)))
}

function decodeTupleList(bytes: Uint8Array): readonly DatalogTuple[] {
  const raw = assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
  if (!Array.isArray(raw)) throw new Error('AUTHORITY_TUPLE_LIST_INVALID')
  return raw.map(entry => {
    if (!Array.isArray(entry)) throw new Error('AUTHORITY_TUPLE_INVALID')
    return (entry as readonly CborValue[]).map(cborToValue)
  })
}

interface RelationManifestDescriptor {
  readonly root: string
  readonly keyMode: ProllyKeyMode
  readonly domain: string
  readonly keyColumns: readonly number[]
  readonly tupleCount: number
}

function encodeRelationDescriptor(desc: RelationManifestDescriptor): Uint8Array {
  return encodeCanonicalCbor(
    new Map<CborMapKey, CborValue>([
      ['domain', desc.domain],
      ['keyColumns', desc.keyColumns.map(c => BigInt(c))],
      ['keyMode', desc.keyMode],
      ['root', desc.root],
      ['tupleCount', BigInt(desc.tupleCount)],
    ]),
  )
}

function decodeRelationDescriptor(bytes: Uint8Array): RelationManifestDescriptor {
  const raw = assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
  if (!(raw instanceof Map)) throw new Error('AUTHORITY_DESCRIPTOR_INVALID')
  const map: ReadonlyMap<CborMapKey, CborValue> = raw
  const root = map.get('root')
  const keyMode = map.get('keyMode')
  const domain = map.get('domain')
  const rawCols = map.get('keyColumns')
  const rawCount = map.get('tupleCount')
  if (
    typeof root !== 'string' ||
    (keyMode !== 'hash-keyed' && keyMode !== 'order-keyed') ||
    typeof domain !== 'string' ||
    !Array.isArray(rawCols) ||
    typeof rawCount !== 'bigint' ||
    rawCount < 0n
  ) {
    throw new Error('AUTHORITY_DESCRIPTOR_INVALID')
  }
  const keyColumns: number[] = []
  for (const c of rawCols as readonly CborValue[]) {
    if (typeof c !== 'bigint' || c < 0n || c > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error('AUTHORITY_DESCRIPTOR_INVALID')
    }
    keyColumns.push(Number(c))
  }
  return {
    root,
    keyMode,
    domain,
    keyColumns,
    tupleCount: Number(rawCount),
  }
}

function selectRelationsToCommit(
  analyzed: AnalyzedProgram,
  source: AuthorityRelationSource,
  options: CommitAuthorityOptions,
): readonly string[] {
  const scope = options.scope ?? 'proof-relevant'
  const selected = new Set<string>()

  if (scope === 'all') {
    for (const rel of analyzed.relations.keys()) selected.add(rel)
    for (const rel of getSourceRelationNames(source)) selected.add(rel)
  } else {
    for (const [rel, info] of analyzed.relations.entries()) {
      if (
        info.role === 'base' ||
        info.role === 'imported' ||
        info.proofKey !== undefined ||
        rel === 'can' ||
        rel === 'settled'
      ) {
        selected.add(rel)
      }
    }
  }

  if (options.includeRelations !== undefined) {
    for (const rel of options.includeRelations) selected.add(rel)
  }

  return Array.from(selected).sort()
}

// ---------------------------------------------------------------------------
// Public API: commitAuthorityToProlly
// ---------------------------------------------------------------------------

function encodeRelationBuckets(
  rawTuples: readonly DatalogTuple[],
  spec: {
    readonly keyMode: ProllyKeyMode
    readonly domain: string
    readonly keyColumns: readonly number[]
  },
): {
  readonly buckets: Map<string, { readonly keyBytes: Uint8Array; readonly valueBytes: Uint8Array }>
  readonly tupleCount: number
} {
  // Fast path: when every column is in keyColumns in order [0..arity-1], each unique tuple IS its own bucket.
  const firstTuple = rawTuples[0]
  const isFullKey =
    firstTuple !== undefined &&
    spec.keyColumns.length === firstTuple.length &&
    spec.keyColumns.every((c, idx) => c === idx)

  if (isFullKey) {
    const buckets = new Map<string, { readonly keyBytes: Uint8Array; readonly valueBytes: Uint8Array }>()
    for (let i = 0; i < rawTuples.length; i += 1) {
      const t = rawTuples[i]!
      const keyBytes = encodeTuple(t)
      const keyHex = bytesToHex(keyBytes)
      if (!buckets.has(keyHex)) {
        // Canonical CBOR of [t] (1-element array of already-encoded tuple) is `0x81 || keyBytes`!
        const valueBytes = new Uint8Array(1 + keyBytes.length)
        valueBytes[0] = 0x81
        valueBytes.set(keyBytes, 1)
        buckets.set(keyHex, { keyBytes, valueBytes })
      }
    }
    return { buckets, tupleCount: buckets.size }
  }

  // General path: deduplicate tuples and group by declared proof_key columns.
  const uniqueMap = new Map<string, DatalogTuple>()
  for (const t of rawTuples) {
    uniqueMap.set(tupleKeyHex(t), t)
  }
  const sortedTuples = Array.from(uniqueMap.values()).sort(compareTuples)

  const grouped = new Map<string, { readonly keyBytes: Uint8Array; readonly tuples: DatalogTuple[] }>()
  for (const t of sortedTuples) {
    const keyVals = extractKeyValues(t, spec.keyColumns)
    const keyBytes = encodeTuple(keyVals)
    const keyHex = bytesToHex(keyBytes)
    let bucket = grouped.get(keyHex)
    if (bucket === undefined) {
      bucket = { keyBytes, tuples: [] }
      grouped.set(keyHex, bucket)
    }
    bucket.tuples.push(t)
  }

  const buckets = new Map<string, { readonly keyBytes: Uint8Array; readonly valueBytes: Uint8Array }>()
  for (const [keyHex, { keyBytes, tuples }] of grouped.entries()) {
    if (tuples.length > 1) tuples.sort(compareTuples)
    buckets.set(keyHex, {
      keyBytes,
      valueBytes: encodeTupleList(tuples),
    })
  }
  return { buckets, tupleCount: sortedTuples.length }
}

/**
 * Commits all proof-relevant base and derived relations from ANY evaluator
 * (Reference Interpreter, SQL/DBSP+DRed, or Rust WASM Jet) into canonical
 * `@chronolog/prolly` trees (`hash-keyed` or `order-keyed` per relation declaration)
 * and combines per-relation roots into a single canonical `authorityRoot` prolly tree.
 */
export async function commitAuthorityToProlly(
  cas: ProllyCasStore,
  program: string | DatalogProgram | AnalyzedProgram,
  relations: AuthorityRelationSource,
  options: CommitAuthorityOptions = {},
): Promise<AuthorityCommitment> {
  const analyzed = resolveAnalyzed(program)
  const committedRelations = selectRelationsToCommit(analyzed, relations, options)
  const relationRoots: Record<string, CommittedRelationRoot> = {}
  const manifestEntries: ProllyEntry[] = []

  for (const relName of committedRelations) {
    const info = analyzed.relations.get(relName)
    const rawTuples = getRelationTuples(relations, relName)
    const spec = resolveRelationKeySpec(relName, info, rawTuples)
    const { buckets, tupleCount } = encodeRelationBuckets(rawTuples, spec)

    const prollyEntries: ProllyEntry[] = []
    for (const { keyBytes, valueBytes } of buckets.values()) {
      prollyEntries.push({ key: keyBytes, value: valueBytes })
    }

    const relRoot = await buildProllyTree(cas, prollyEntries, {
      keyMode: spec.keyMode,
      domain: spec.domain,
      ...(options.chunker !== undefined ? { chunker: options.chunker } : {}),
      ...(options.partition !== undefined ? { partition: options.partition } : {}),
    })

    const committed: CommittedRelationRoot = {
      relation: relName,
      root: relRoot,
      keyMode: spec.keyMode,
      domain: spec.domain,
      keyColumns: spec.keyColumns,
      tupleCount,
    }
    relationRoots[relName] = committed

    manifestEntries.push({
      key: utf8(relName),
      value: encodeRelationDescriptor({
        root: relRoot,
        keyMode: spec.keyMode,
        domain: spec.domain,
        keyColumns: spec.keyColumns,
        tupleCount,
      }),
    })
  }

  const authorityRoot = await buildProllyTree(cas, manifestEntries, {
    keyMode: 'order-keyed',
    domain: AUTHORITY_ROOT_DOMAIN,
    ...(options.chunker !== undefined ? { chunker: options.chunker } : {}),
    ...(options.partition !== undefined ? { partition: options.partition } : {}),
  })

  return {
    authorityRoot,
    relationRoots,
    committedRelations,
  }
}

// ---------------------------------------------------------------------------
// Public API: AuthoritySnapshotStore (Historical `@ position` queries)
// ---------------------------------------------------------------------------

interface CachedRelationSnapshotState {
  readonly root: string
  readonly keyMode: ProllyKeyMode
  readonly domain: string
  readonly chunkerKey: string
  readonly partition: string
  readonly buckets: Map<string, { readonly keyBytes: Uint8Array; readonly valueBytes: Uint8Array }>
}

/**
 * Retains CAS-shared `authorityRoot @ height` snapshots so linked domain folds,
 * replays, and cross-log imports can query `can(principal, action, resource) @ position`
 * at arbitrary historical heights simultaneously without perturbing tip DBSP state.
 */
export class AuthoritySnapshotStore {
  private readonly snapshots = new Map<bigint, AuthorityHeightSnapshot>()
  private readonly prevRelationState = new Map<string, CachedRelationSnapshotState>()

  constructor(private readonly cas: ProllyCasStore) {}

  async commitHeight(
    height: bigint | number,
    program: string | DatalogProgram | AnalyzedProgram,
    relations: AuthorityRelationSource,
    options: CommitAuthorityOptions = {},
  ): Promise<AuthorityHeightSnapshot> {
    const h = typeof height === 'bigint' ? height : BigInt(height)
    const analyzed = resolveAnalyzed(program)
    const committedRelations = selectRelationsToCommit(analyzed, relations, options)
    const relationRoots: Record<string, CommittedRelationRoot> = {}
    const manifestEntries: ProllyEntry[] = []
    const chunkerKey = options.chunker !== undefined
      ? `${options.chunker.targetSize ?? ''}:${options.chunker.minSize ?? ''}:${options.chunker.maxSize ?? ''}`
      : 'default'
    const partitionKey = options.partition ?? 'public'

    for (const relName of committedRelations) {
      const info = analyzed.relations.get(relName)
      const rawTuples = getRelationTuples(relations, relName)
      const spec = resolveRelationKeySpec(relName, info, rawTuples)
      const { buckets, tupleCount } = encodeRelationBuckets(rawTuples, spec)

      const prev = this.prevRelationState.get(relName)
      let relRoot: string
      if (
        prev !== undefined &&
        prev.keyMode === spec.keyMode &&
        prev.domain === spec.domain &&
        prev.chunkerKey === chunkerKey &&
        prev.partition === partitionKey
      ) {
        // Prolly trees are strictly history-independent: incremental mutateProllyTree produces
        // the bit-identical root hash while touching only O(diff log N) CAS nodes!
        const mutations: ProllyMutation[] = []
        for (const [k, nextBucket] of buckets.entries()) {
          const oldBucket = prev.buckets.get(k)
          if (oldBucket === undefined || !equalBytes(oldBucket.valueBytes, nextBucket.valueBytes)) {
            mutations.push({ type: 'set', key: nextBucket.keyBytes, value: nextBucket.valueBytes })
          }
        }
        for (const [k, oldBucket] of prev.buckets.entries()) {
          if (!buckets.has(k)) {
            mutations.push({ type: 'delete', key: oldBucket.keyBytes })
          }
        }
        if (mutations.length === 0) {
          relRoot = prev.root
        } else if (mutations.length * 4 < buckets.size + prev.buckets.size) {
          relRoot = await mutateProllyTree(this.cas, prev.root, mutations, {
            ...(options.partition !== undefined ? { partition: options.partition } : {}),
          })
        } else {
          const prollyEntries: ProllyEntry[] = []
          for (const { keyBytes, valueBytes } of buckets.values()) {
            prollyEntries.push({ key: keyBytes, value: valueBytes })
          }
          relRoot = await buildProllyTree(this.cas, prollyEntries, {
            keyMode: spec.keyMode,
            domain: spec.domain,
            ...(options.chunker !== undefined ? { chunker: options.chunker } : {}),
            ...(options.partition !== undefined ? { partition: options.partition } : {}),
          })
        }
      } else {
        const prollyEntries: ProllyEntry[] = []
        for (const { keyBytes, valueBytes } of buckets.values()) {
          prollyEntries.push({ key: keyBytes, value: valueBytes })
        }
        relRoot = await buildProllyTree(this.cas, prollyEntries, {
          keyMode: spec.keyMode,
          domain: spec.domain,
          ...(options.chunker !== undefined ? { chunker: options.chunker } : {}),
          ...(options.partition !== undefined ? { partition: options.partition } : {}),
        })
      }

      this.prevRelationState.set(relName, {
        root: relRoot,
        keyMode: spec.keyMode,
        domain: spec.domain,
        chunkerKey,
        partition: partitionKey,
        buckets,
      })

      const committed: CommittedRelationRoot = {
        relation: relName,
        root: relRoot,
        keyMode: spec.keyMode,
        domain: spec.domain,
        keyColumns: spec.keyColumns,
        tupleCount,
      }
      relationRoots[relName] = committed

      manifestEntries.push({
        key: utf8(relName),
        value: encodeRelationDescriptor({
          root: relRoot,
          keyMode: spec.keyMode,
          domain: spec.domain,
          keyColumns: spec.keyColumns,
          tupleCount,
        }),
      })
    }

    const authorityRoot = await buildProllyTree(this.cas, manifestEntries, {
      keyMode: 'order-keyed',
      domain: AUTHORITY_ROOT_DOMAIN,
      ...(options.chunker !== undefined ? { chunker: options.chunker } : {}),
      ...(options.partition !== undefined ? { partition: options.partition } : {}),
    })

    const snapshot: AuthorityHeightSnapshot = {
      height: h,
      authorityRoot,
      relationRoots,
      committedRelations,
    }
    this.snapshots.set(h, snapshot)
    return snapshot
  }

  registerSnapshot(snapshot: AuthorityHeightSnapshot): void {
    this.snapshots.set(snapshot.height, snapshot)
  }

  getSnapshot(height: bigint | number): AuthorityHeightSnapshot | undefined {
    const h = typeof height === 'bigint' ? height : BigInt(height)
    return this.snapshots.get(h)
  }

  listHeights(): readonly bigint[] {
    return Array.from(this.snapshots.keys()).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
  }

  /**
   * Queries `can(principal, action, resource) @ height` purely from the CAS-shared
   * Prolly tree at `height` without touching tip DBSP state.
   */
  async queryCanAt(
    height: bigint | number,
    principal: DatalogValue,
    action: DatalogValue,
    resource: DatalogValue,
    options: { readonly partition?: ProllyPartition | 'any' } = {},
  ): Promise<{
    readonly allowed: boolean
    readonly height: bigint
    readonly authorityRoot: string
  }> {
    const h = typeof height === 'bigint' ? height : BigInt(height)
    const snapshot = this.snapshots.get(h)
    if (snapshot === undefined) {
      throw new Error(`No authority snapshot retained at height ${h.toString()}`)
    }
    const partition = options.partition ?? 'any'
    let canRoot: string
    let canKeyColumns: readonly number[]
    const cachedCan = snapshot.relationRoots['can']
    if (cachedCan !== undefined) {
      canRoot = cachedCan.root
      canKeyColumns = cachedCan.keyColumns
    } else {
      const descBytes = await getProllyEntry(this.cas, snapshot.authorityRoot, utf8('can'), { partition })
      if (descBytes === null) {
        return { allowed: false, height: h, authorityRoot: snapshot.authorityRoot }
      }
      const desc = decodeRelationDescriptor(descBytes)
      canRoot = desc.root
      canKeyColumns = desc.keyColumns
    }
    const targetTuple: DatalogTuple = [principal, action, resource]
    const keyVals = extractKeyValues(targetTuple, canKeyColumns)
    const valueBytes = await getProllyEntry(this.cas, canRoot, encodeTuple(keyVals), { partition })
    if (valueBytes === null) {
      return { allowed: false, height: h, authorityRoot: snapshot.authorityRoot }
    }
    const tuples = decodeTupleList(valueBytes)
    const allowed = tuples.some(t => tuplesEqual(t, targetTuple))
    return { allowed, height: h, authorityRoot: snapshot.authorityRoot }
  }

  /**
   * Reads matching tuples for `keyValues` in any committed relation at historical `height`.
   */
  async queryRelationAt(
    height: bigint | number,
    relation: string,
    keyValues: DatalogTuple,
    options: { readonly partition?: ProllyPartition | 'any' } = {},
  ): Promise<readonly DatalogTuple[] | null> {
    const h = typeof height === 'bigint' ? height : BigInt(height)
    const snapshot = this.snapshots.get(h)
    if (snapshot === undefined) {
      throw new Error(`No authority snapshot retained at height ${h.toString()}`)
    }
    const partition = options.partition ?? 'any'
    let relRoot: string
    const cachedRel = snapshot.relationRoots[relation]
    if (cachedRel !== undefined) {
      relRoot = cachedRel.root
    } else {
      const descBytes = await getProllyEntry(this.cas, snapshot.authorityRoot, utf8(relation), { partition })
      if (descBytes === null) return null
      relRoot = decodeRelationDescriptor(descBytes).root
    }
    const valueBytes = await getProllyEntry(this.cas, relRoot, encodeTuple(keyValues), { partition })
    if (valueBytes === null) return null
    return decodeTupleList(valueBytes)
  }

  /**
   * Generates a thin-client verifiable proof for `can(principal, action, resource) @ height`.
   */
  async proveCanAt(
    height: bigint | number,
    program: string | DatalogProgram | AnalyzedProgram,
    query: AuthorityCanQuery,
    options: ProveAuthorityCanOptions = {},
  ): Promise<AuthorityCanProof> {
    const h = typeof height === 'bigint' ? height : BigInt(height)
    const snapshot = this.snapshots.get(h)
    if (snapshot === undefined) {
      throw new Error(`No authority snapshot retained at height ${h.toString()}`)
    }
    return proveAuthorityCan(this.cas, program, snapshot, query, options)
  }
}

// ---------------------------------------------------------------------------
// Public API: Thin-client Prolly Proof Generation & Pure-JS Verification
// ---------------------------------------------------------------------------

/**
 * Generates a self-contained thin-client proof for `can(principal, action, resource)`
 * against a committed `AuthorityCommitment` / `AuthorityHeightSnapshot`, combining
 * on-demand provenance base facts with `@chronolog/prolly/proof` inclusion and
 * neighbour-absence proofs.
 */
export async function proveAuthorityCan(
  cas: ProllyCasReader,
  program: string | DatalogProgram | AnalyzedProgram,
  snapshot: AuthorityCommitment | AuthorityHeightSnapshot,
  query: AuthorityCanQuery,
  options: ProveAuthorityCanOptions = {},
): Promise<AuthorityCanProof> {
  const analyzed = resolveAnalyzed(program)
  const partition = options.partition ?? 'any'
  const relationRootProofs: Record<string, ProllyInclusionProof> = {}
  const relationDescriptors = new Map<string, RelationManifestDescriptor>()

  const loadAndProveRelationRoot = async (relName: string): Promise<RelationManifestDescriptor> => {
    const cached = relationDescriptors.get(relName)
    if (cached !== undefined) return cached
    const proof = await proveInclusion(cas, snapshot.authorityRoot, utf8(relName), { partition })
    if (proof === null) {
      throw new Error(`Relation '${relName}' is not committed in authorityRoot ${snapshot.authorityRoot}`)
    }
    relationRootProofs[relName] = proof
    const desc = decodeRelationDescriptor(proof.value)
    relationDescriptors.set(relName, desc)
    return desc
  }

  const canDesc = await loadAndProveRelationRoot('can')
  const targetTuple: DatalogTuple = [query.principal, query.action, query.resource]
  const canKeyBytes = encodeTuple(extractKeyValues(targetTuple, canDesc.keyColumns))
  const canLookupProof = await proveProllyLookup(cas, canDesc.root, canKeyBytes, { partition })

  let allowed = false
  if (canLookupProof.kind === 'inclusion') {
    const tuples = decodeTupleList(canLookupProof.value)
    allowed = tuples.some(t => tuplesEqual(t, targetTuple))
  }

  let provenance: ProvenanceProof | null = null
  let enforcement: EnforcementKind = analyzed.relations.get('can')?.enforcement ?? 'cryptographic'
  let usedPredicateProgram = false

  if (allowed) {
    if (options.provenance !== undefined) {
      provenance = options.provenance
    } else if (options.evaluator !== undefined) {
      const ans = options.evaluator.queryCan(query.principal, query.action, query.resource)
      provenance = ans.provenance
      enforcement = ans.enforcement
      usedPredicateProgram = ans.usedPredicateProgram
    }
    if (provenance !== null) {
      enforcement = provenance.enforcement
      usedPredicateProgram = provenance.usedPredicateProgram
    }
  }

  const supportingFactProofs: SupportingFactProllyProof[] = []
  const negatedAtomProofs: NegatedAtomProllyProof[] = []

  if (allowed && provenance !== null) {
    for (const fact of provenance.supportingFacts) {
      const committedRelation =
        fact.kind === 'imported'
          ? `imported::${fact.relation}`
          : fact.kind === 'view'
            ? `view::${fact.relation}`
            : fact.relation
      const relDesc = await loadAndProveRelationRoot(committedRelation)
      const fullTuple: DatalogTuple =
        fact.scope !== undefined ? [fact.scope, ...fact.tuple] : fact.tuple
      const keyValues = extractKeyValues(fullTuple, relDesc.keyColumns)
      const incProof = await proveInclusion(cas, relDesc.root, encodeTuple(keyValues), { partition })
      if (incProof === null) {
        throw new Error(
          `Supporting fact '${committedRelation}' missing from committed authorityRoot ${snapshot.authorityRoot}`,
        )
      }
      supportingFactProofs.push({
        kind: fact.kind,
        relation: fact.relation,
        committedRelation,
        ...(fact.scope !== undefined ? { scope: fact.scope } : {}),
        tuple: fact.tuple,
        keyValues,
        prollyProof: incProof,
      })
    }

    for (const obligation of provenance.negatedAtoms) {
      const relDesc = await loadAndProveRelationRoot(obligation.relation)
      const absProof = await proveAbsence(cas, relDesc.root, encodeTuple(obligation.keyValues), { partition })
      if (absProof === null) {
        throw new Error(
          `Negated atom obligation on '${obligation.relation}' is unexpectedly present in authorityRoot ${snapshot.authorityRoot}`,
        )
      }
      negatedAtomProofs.push({
        obligation,
        prollyProof: absProof,
      })
    }
  }

  return {
    format: AUTHORITY_CAN_PROOF_FORMAT,
    authorityRoot: snapshot.authorityRoot,
    ...('height' in snapshot ? { height: snapshot.height } : {}),
    query,
    allowed,
    enforcement,
    usedPredicateProgram,
    relationRootProofs,
    canLookupProof,
    provenance,
    supportingFactProofs,
    negatedAtomProofs,
  }
}

/**
 * Pure-JS verifier for thin-client `AuthorityCanProof`s (zero SQLite, WASM, or CAS runtime deps).
 * Verifies:
 *  1. Every referenced relation root is committed in `authorityRoot`.
 *  2. `can(principal, action, resource)` inclusion (when allowed) or neighbour absence (when denied).
 *  3. Every supporting provenance base/imported/view fact inclusion proof against its relation root.
 *  4. Every negated atom obligation neighbour-absence proof against its relation root.
 */
export function verifyAuthorityCanProof(
  authorityRoot: string,
  proof: AuthorityCanProof,
): VerifyAuthorityCanResult {
  if (proof == null || typeof proof !== 'object') {
    return { valid: false, reason: 'malformed proof' }
  }
  if (proof.format !== AUTHORITY_CAN_PROOF_FORMAT) {
    return { valid: false, reason: 'unsupported proof format' }
  }
  if (proof.authorityRoot !== authorityRoot) {
    return { valid: false, reason: 'authorityRoot mismatch' }
  }

  // 1. Verify every relation root proof against the trusted `authorityRoot`.
  const verifiedRelations = new Map<string, RelationManifestDescriptor>()
  for (const [relName, rootProof] of Object.entries(proof.relationRootProofs)) {
    const res = verifyProllyProof(authorityRoot, rootProof, {
      expectedKey: utf8(relName),
      expectedKeyMode: 'order-keyed',
      expectedDomain: AUTHORITY_ROOT_DOMAIN,
    })
    if (!res.valid || res.kind !== 'inclusion') {
      return { valid: false, reason: `invalid relationRootProof for '${relName}': ${res.reason ?? 'unknown'}` }
    }
    try {
      verifiedRelations.set(relName, decodeRelationDescriptor(rootProof.value))
    } catch {
      return { valid: false, reason: `corrupt relation descriptor for '${relName}'` }
    }
  }

  const canDesc = verifiedRelations.get('can')
  if (canDesc === undefined) {
    return { valid: false, reason: 'missing relationRootProof for can' }
  }

  // 2. Verify the `can(principal, action, resource)` lookup proof.
  const targetTuple: DatalogTuple = [proof.query.principal, proof.query.action, proof.query.resource]
  let canKeyBytes: Uint8Array
  try {
    canKeyBytes = encodeTuple(extractKeyValues(targetTuple, canDesc.keyColumns))
  } catch {
    return { valid: false, reason: 'invalid can key columns' }
  }

  const canCheck = verifyProllyProof(canDesc.root, proof.canLookupProof, {
    expectedKey: canKeyBytes,
    expectedKeyMode: canDesc.keyMode,
    expectedDomain: canDesc.domain,
  })
  if (!canCheck.valid) {
    return { valid: false, reason: `invalid canLookupProof: ${canCheck.reason ?? 'unknown'}` }
  }

  if (proof.allowed) {
    if (proof.canLookupProof.kind !== 'inclusion') {
      return { valid: false, reason: 'allowed=true requires inclusion proof for can' }
    }
    try {
      const tuples = decodeTupleList(proof.canLookupProof.value)
      if (!tuples.some(t => tuplesEqual(t, targetTuple))) {
        return { valid: false, reason: 'can inclusion value does not contain queried tuple' }
      }
    } catch {
      return { valid: false, reason: 'corrupt can inclusion value' }
    }
  } else {
    if (proof.canLookupProof.kind === 'inclusion') {
      // Allowed=false can only hold with an inclusion proof if the bucket shares a proof_key
      // prefix and the specific tuple is absent from the bucket's tuple list.
      try {
        const tuples = decodeTupleList(proof.canLookupProof.value)
        if (tuples.some(t => tuplesEqual(t, targetTuple))) {
          return { valid: false, reason: 'allowed=false contradicted by can inclusion proof' }
        }
      } catch {
        return { valid: false, reason: 'corrupt can value' }
      }
    }
  }

  // 3. When allowed with provenance, verify EVERY supporting fact inclusion & EVERY negated absence obligation.
  let verifiedSupportingFacts = 0
  let verifiedNegatedAtoms = 0

  if (proof.allowed && proof.provenance !== null) {
    if (proof.supportingFactProofs.length !== proof.provenance.supportingFacts.length) {
      return { valid: false, reason: 'supportingFactProofs count does not match provenance' }
    }
    if (proof.negatedAtomProofs.length !== proof.provenance.negatedAtoms.length) {
      return { valid: false, reason: 'negatedAtomProofs count does not match provenance' }
    }

    for (let i = 0; i < proof.provenance.supportingFacts.length; i += 1) {
      const expected = proof.provenance.supportingFacts[i]!
      const item = proof.supportingFactProofs[i]!
      const expectedCommitted =
        expected.kind === 'imported'
          ? `imported::${expected.relation}`
          : expected.kind === 'view'
            ? `view::${expected.relation}`
            : expected.relation
      if (item.committedRelation !== expectedCommitted || !tuplesEqual(item.tuple, expected.tuple)) {
        return { valid: false, reason: `supportingFactProof[${i}] does not match provenance` }
      }
      const relDesc = verifiedRelations.get(expectedCommitted)
      if (relDesc === undefined) {
        return { valid: false, reason: `missing relationRootProof for '${expectedCommitted}'` }
      }
      const fullTuple: DatalogTuple =
        expected.scope !== undefined ? [expected.scope, ...expected.tuple] : expected.tuple
      let expectedKeyBytes: Uint8Array
      try {
        expectedKeyBytes = encodeTuple(extractKeyValues(fullTuple, relDesc.keyColumns))
      } catch {
        return { valid: false, reason: `invalid keyColumns for '${expectedCommitted}'` }
      }
      const factCheck = verifyProllyProof(relDesc.root, item.prollyProof, {
        expectedKey: expectedKeyBytes,
        expectedKeyMode: relDesc.keyMode,
        expectedDomain: relDesc.domain,
      })
      if (!factCheck.valid || factCheck.kind !== 'inclusion') {
        return {
          valid: false,
          reason: `invalid supporting fact inclusion proof for '${expectedCommitted}': ${factCheck.reason ?? 'unknown'}`,
        }
      }
      try {
        const tuples = decodeTupleList(item.prollyProof.value)
        if (!tuples.some(t => tuplesEqual(t, fullTuple))) {
          return {
            valid: false,
            reason: `supporting fact tuple missing from proven bucket in '${expectedCommitted}'`,
          }
        }
      } catch {
        return { valid: false, reason: `corrupt supporting fact value in '${expectedCommitted}'` }
      }
      verifiedSupportingFacts += 1
    }

    for (let i = 0; i < proof.provenance.negatedAtoms.length; i += 1) {
      const expected = proof.provenance.negatedAtoms[i]!
      const item = proof.negatedAtomProofs[i]!
      if (
        item.obligation.relation !== expected.relation ||
        item.obligation.canonicalKeyHex !== expected.canonicalKeyHex
      ) {
        return { valid: false, reason: `negatedAtomProof[${i}] does not match provenance obligation` }
      }
      const relDesc = verifiedRelations.get(expected.relation)
      if (relDesc === undefined) {
        return { valid: false, reason: `missing relationRootProof for negated '${expected.relation}'` }
      }
      const expectedKeyBytes = encodeTuple(expected.keyValues)
      const negCheck = verifyProllyProof(relDesc.root, item.prollyProof, {
        expectedKey: expectedKeyBytes,
        expectedKeyMode: expected.keyMode,
        ...(expected.domainSep !== undefined ? { expectedDomain: expected.domainSep } : {}),
      })
      if (!negCheck.valid || negCheck.kind !== 'absence') {
        return {
          valid: false,
          reason: `invalid negated atom absence proof for '${expected.relation}': ${negCheck.reason ?? 'unknown'}`,
        }
      }
      verifiedNegatedAtoms += 1
    }
  }

  return {
    valid: true,
    allowed: proof.allowed,
    enforcement: proof.enforcement,
    usedPredicateProgram: proof.usedPredicateProgram,
    verifiedSupportingFacts,
    verifiedNegatedAtoms,
  }
}
