/**
 * Declarative release-channel tracking, selective Prolly inclusion/range proof verification,
 * chunked pending-import assembly, private-channel confidentiality boundary, and deterministic
 * activation evaluation (docs/SOVEREIGN_UPDATES.md §4–§6).
 */
import { bytesToHex, decodeUtf8, sha256Sync, utf8, principalOf } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'
import {
  decodeProllyProof,
  decodeProllyRangeProof,
  verifyProllyProof,
  verifyProllyRangeProof,
  type ProllyProof,
  type ProllyRangeProof,
} from '@chronolog/prolly'
import { canonicalQuorumState, type QuorumState } from './log-signatures.js'

const HEX64 = /^[0-9a-f]{64}$/u
const PUBKEY_HEX = /^[0-9a-f]{3904}$/u
const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/u
const TRACK_ID_RE = /^[a-z0-9][a-z0-9._:-]{0,63}$/u
const KEY_SPEC_RE = /^[a-z0-9][a-z0-9._:/-]{0,127}\*?$/u

export const MAX_TRACK_RULES = 32
export const MAX_TRACK_KEYS = 64
export const MAX_IMPORT_CHUNKS = 32
export const MAX_IMPORT_ENTRIES_PER_FACT = 64
export const MAX_IMPORT_RANGES_PER_FACT = 16
export const MAX_CHANNEL_HOPS = 8
export const PRIVATE_TRACK_TOPIC_PREFIX = 'chronolog.track.'

export type TrackScopeKind = 'std' | 'pkg' | 'template' | 'verifier' | 'migration' | 'advisory'
export const ALL_TRACK_SCOPES: readonly TrackScopeKind[] = Object.freeze([
  'std', 'pkg', 'template', 'verifier', 'migration', 'advisory',
])
const TRACK_SCOPE_SET = new Set<string>(ALL_TRACK_SCOPES)

export type TrackPolicy = 'auto' | 'preview' | 'advisory' | 'off'
export type TrackAuthPolicy = 'quorum' | 'observation'

/** Governed release-channel tracking rule pinning `(alias, sourceLogId, sourceDomain, viewName, authPolicy)`. */
export interface TrackRule {
  readonly alias: string
  readonly sourceLogId: string
  readonly sourceDomain: string
  readonly viewName: string
  readonly authPolicy: TrackAuthPolicy
  /** Target private domain when tracking a private encrypted channel; omitted for public channels. */
  readonly targetPrivateDomain?: string
  /** Explicit declassification flag required for private-source -> public-destination (default false). */
  readonly declassify?: boolean
  /** Exact keys (`template/project-hub`) or prefix wildcards (`std/*`, `advisory/*`). */
  readonly keys: readonly string[]
  /** Bounded set of layers allowed to auto-update. `authority_rules` is never included here. */
  readonly scopes: readonly TrackScopeKind[]
  readonly policy: TrackPolicy
  /** Optional local soak window in ms (0 by default on `channel/production`). */
  readonly delayMs: number
  readonly expediteCritical: boolean
  readonly pinMajor: boolean
  readonly detachOnLocalOverride: boolean
  /** Optional expected publication cadence for `channel_stale` diagnostics (ms). */
  readonly expectedCadenceMs?: number
}

/** Chunk metadata for multi-fact partial import assembly (docs/SOVEREIGN_UPDATES.md §5.2). */
export interface ImportChunkMeta {
  readonly chunkIndex: number
  readonly chunkCount: number
  readonly chunkDigest: string
  readonly partial: boolean
}

/** Exact-key Prolly inclusion/absence proof carried inside an `import` authority fact. */
export interface ImportedViewEntryProof {
  readonly key: string
  /** Canonical CBOR bytes of `ProllyProof` (`encodeProllyProof`). */
  readonly proof: Uint8Array
}

/** Prefix completeness Prolly range proof carried inside an `import` authority fact. */
export interface ImportedViewRangeProof {
  readonly prefix: string
  /** Canonical CBOR bytes of `ProllyRangeProof` (`encodeProllyRangeProof`). */
  readonly proof: Uint8Array
}

/** Selective Prolly proof bundle attached to an `import` assertion (or encrypted `chronolog.track.<group>` fact). */
export interface ReleaseEvidence {
  readonly ref: string
  readonly nodes: readonly { readonly hash: string; readonly bytes: Uint8Array }[]
}

export interface ImportProofBundle {
  readonly observation?: ReleaseEvidence
  readonly entries?: readonly ImportedViewEntryProof[]
  readonly ranges?: readonly ImportedViewRangeProof[]
  readonly chunk?: ImportChunkMeta
  /** Public commitment only when importing a private encrypted org channel (zero entry leakage publicly). */
  readonly opaquePrivateCommitment?: { readonly sourceGroupId: string }
}

/** One assembled chunk staged in `ImportRegister.pending` until all `0..chunkCount-1` arrive. */
export interface StagedImportChunk {
  readonly chunkDigest: string
  readonly entries: ReadonlyMap<string, Uint8Array | null>
  readonly ranges: ReadonlyMap<string, ReadonlyMap<string, Uint8Array>>
}

/** Per-author pending chunked import assembly state (never alters active cut until complete). */
export interface PendingImportAssembly {
  readonly cutTimeMs: number
  readonly viewRoot: string
  readonly chunkCount: number
  readonly chunks: ReadonlyMap<number, StagedImportChunk>
}

/** Per-track runtime register kept inside `AuthorityRegisters.tracks`. */
export interface TrackRegister {
  readonly id: string
  readonly rule: TrackRule
  /** Highest monotonically activated `seq` per entry key. */
  readonly activeEntries: ReadonlyMap<string, ReleaseChannelEntry>
  readonly activeSeqs: ReadonlyMap<string, number>
  /** Entries imported before `delayMs` elapsed, awaiting `track_activate`. */
  readonly soaking: ReadonlyMap<string, { readonly seq: number; readonly publishedAtMs: number; readonly readyAtMs: number }>
  /** Keys/targets detached by local override (`rebind` / local commit). */
  readonly detachedTargets: ReadonlySet<string>
}

/** Pinned migration program template published in a release entry (instantiated locally against `S_before`). */
export interface MigrationProgramSpec {
  readonly pkgRef: string
  readonly exportName?: string
  readonly profile: 'quickjs-inline' | 'wasi-proc-v3'
  readonly maxFuel?: number
  readonly maxMemoryBytes?: number
  readonly testPkgRef?: string
  readonly fromSchemaVersions: readonly string[]
  readonly toSchemaVersion: string
}

/** Parsed release entry inside `chronolog-release-view/v1`. */
export interface ReleaseChannelEntry {
  readonly version: string
  readonly seq: number
  readonly commitSha?: string
  readonly pkgRef?: string
  readonly libRoot?: string
  readonly treeRoot?: string
  readonly drvRef?: string
  readonly ref?: string
  readonly profile?: string
  readonly entry?: string
  readonly sha256?: string
  readonly manifestHash?: string
  readonly urls?: readonly string[]
  readonly files?: Readonly<Record<string, { readonly hash: string; readonly size: number; readonly type: string }>>
  readonly requiredInterpreter?: string
  readonly stateSchemaVersion?: string
  readonly compatibleSchemaVersions?: readonly string[]
  readonly migration?: 'none' | 'auto-drv' | 'manual'
  readonly migrationProgram?: MigrationProgramSpec
  readonly security: 'normal' | 'critical'
  readonly publishedAtMs: number
  readonly revoked: boolean
  readonly mirrorHints?: readonly string[]
}

export type TrackActivationDecision =
  | { readonly action: 'activate'; readonly mode: 'direct' | 'auto-drv'; readonly seq: number }
  | { readonly action: 'soaking'; readonly readyAtMs: number; readonly seq: number }
  | { readonly action: 'hold'; readonly code:
      | 'TRACK_BLOCKED_BY_SEAL'
      | 'TRACK_DETACHED_LOCAL_OVERRIDE'
      | 'TRACK_INTERPRETER_MISMATCH'
      | 'TRACK_MIGRATION_REQUIRED'
      | 'TRACK_ROLLBACK_MIGRATION_REQUIRED'
      | 'TRACK_MAJOR_HELD'
      | 'TRACK_REVOKED'
      | 'TRACK_STALE_OR_UNCHANGED'
      | 'TRACK_POLICY_NON_AUTO' }

/** Default standard updatable track rule: `policy: 'auto'` across all self-sovereign components. */
export function defaultTrackRule(params: {
  readonly alias?: string
  readonly sourceLogId: string
  readonly sourceDomain?: string
  readonly viewName?: string
  readonly authPolicy?: TrackAuthPolicy
  readonly keys?: readonly string[]
  readonly scopes?: readonly TrackScopeKind[]
  readonly delayMs?: number
  readonly targetPrivateDomain?: string
  readonly declassify?: boolean
  readonly expectedCadenceMs?: number
}): TrackRule {
  return canonicalTrackRule({
    alias: params.alias ?? 'release',
    sourceLogId: params.sourceLogId,
    sourceDomain: params.sourceDomain ?? 'release',
    viewName: params.viewName ?? 'channel/production',
    authPolicy: params.authPolicy ?? 'quorum',
    ...(params.targetPrivateDomain !== undefined ? { targetPrivateDomain: params.targetPrivateDomain } : {}),
    ...(params.declassify !== undefined ? { declassify: params.declassify } : {}),
    keys: params.keys ?? ['std/*', 'pkg/*', 'template/*', 'verifier/*', 'advisory/*'],
    scopes: params.scopes ?? ALL_TRACK_SCOPES.filter(scope => scope !== 'verifier'),
    policy: 'auto',
    delayMs: params.delayMs ?? 0,
    expediteCritical: true,
    pinMajor: false,
    detachOnLocalOverride: true,
    ...(params.expectedCadenceMs !== undefined ? { expectedCadenceMs: params.expectedCadenceMs } : {}),
  })
}

export function validTrackId(id: unknown): id is string {
  return typeof id === 'string' && TRACK_ID_RE.test(id)
}

export function canonicalTrackRule(rule: TrackRule): TrackRule {
  return {
    alias: rule.alias,
    sourceLogId: rule.sourceLogId,
    sourceDomain: rule.sourceDomain,
    viewName: rule.viewName,
    authPolicy: rule.authPolicy,
    ...(rule.targetPrivateDomain !== undefined ? { targetPrivateDomain: rule.targetPrivateDomain } : {}),
    ...(rule.declassify === true ? { declassify: true } : {}),
    keys: [...new Set(rule.keys)].sort(),
    scopes: [...new Set(rule.scopes)].sort(),
    policy: rule.policy,
    delayMs: rule.delayMs,
    expediteCritical: rule.expediteCritical,
    pinMajor: rule.pinMajor,
    detachOnLocalOverride: rule.detachOnLocalOverride,
    ...(rule.expectedCadenceMs !== undefined ? { expectedCadenceMs: rule.expectedCadenceMs } : {}),
  }
}

export function parseTrackRule(raw: unknown): TrackRule | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const r = raw as Record<string, unknown>
  if (
    typeof r['alias'] !== 'string' || r['alias'].length === 0 || r['alias'].length > 64
    || typeof r['sourceLogId'] !== 'string' || !HEX64.test(r['sourceLogId'])
    || typeof r['sourceDomain'] !== 'string' || r['sourceDomain'].length === 0 || r['sourceDomain'].length > 128
    || typeof r['viewName'] !== 'string' || r['viewName'].length === 0 || r['viewName'].length > 128
    || (r['authPolicy'] !== 'quorum' && r['authPolicy'] !== 'observation')
    || (r['policy'] !== 'auto' && r['policy'] !== 'preview' && r['policy'] !== 'advisory' && r['policy'] !== 'off')
    || typeof r['delayMs'] !== 'number' || !Number.isSafeInteger(r['delayMs']) || r['delayMs'] < 0 || r['delayMs'] > 365 * 86_400_000
    || typeof r['expediteCritical'] !== 'boolean'
    || typeof r['pinMajor'] !== 'boolean'
    || typeof r['detachOnLocalOverride'] !== 'boolean'
    || !Array.isArray(r['keys']) || r['keys'].length === 0 || r['keys'].length > MAX_TRACK_KEYS
    || !Array.isArray(r['scopes']) || r['scopes'].length === 0 || r['scopes'].length > ALL_TRACK_SCOPES.length
  ) {
    return null
  }
  const keys: string[] = []
  for (const k of r['keys']) {
    if (typeof k !== 'string' || !KEY_SPEC_RE.test(k)) return null
    keys.push(k)
  }
  const scopes: TrackScopeKind[] = []
  for (const s of r['scopes']) {
    if (typeof s !== 'string' || !TRACK_SCOPE_SET.has(s)) return null
    scopes.push(s as TrackScopeKind)
  }
  let targetPrivateDomain: string | undefined
  if (r['targetPrivateDomain'] !== undefined) {
    if (typeof r['targetPrivateDomain'] !== 'string' || r['targetPrivateDomain'].length === 0 || r['targetPrivateDomain'].length > 128) return null
    targetPrivateDomain = r['targetPrivateDomain']
  }
  let declassify: boolean | undefined
  if (r['declassify'] !== undefined) {
    if (typeof r['declassify'] !== 'boolean') return null
    declassify = r['declassify']
  }
  let expectedCadenceMs: number | undefined
  if (r['expectedCadenceMs'] !== undefined) {
    if (typeof r['expectedCadenceMs'] !== 'number' || !Number.isSafeInteger(r['expectedCadenceMs']) || r['expectedCadenceMs'] < 1000) return null
    expectedCadenceMs = r['expectedCadenceMs']
  }
  return canonicalTrackRule({
    alias: r['alias'],
    sourceLogId: r['sourceLogId'],
    sourceDomain: r['sourceDomain'],
    viewName: r['viewName'],
    authPolicy: r['authPolicy'],
    ...(targetPrivateDomain !== undefined ? { targetPrivateDomain } : {}),
    ...(declassify === true ? { declassify: true } : {}),
    keys,
    scopes,
    policy: r['policy'],
    delayMs: r['delayMs'],
    expediteCritical: r['expediteCritical'],
    pinMajor: r['pinMajor'],
    detachOnLocalOverride: r['detachOnLocalOverride'],
    ...(expectedCadenceMs !== undefined ? { expectedCadenceMs } : {}),
  })
}

/** Compute canonical SHA-256 digest of a chunk's `(entries, ranges)` payload. */
export function computeImportChunkDigest(bundle: Pick<ImportProofBundle, 'entries' | 'ranges'>): string {
  const entries = [...(bundle.entries ?? [])]
    .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))
    .map(e => [e.key, e.proof])
  const ranges = [...(bundle.ranges ?? [])]
    .sort((a, b) => (a.prefix < b.prefix ? -1 : a.prefix > b.prefix ? 1 : 0))
    .map(r => [r.prefix, r.proof])
  return bytesToHex(sha256Sync(encodeKernelCbor([entries, ranges])))
}

export function encodeImportProofBundleCbor(bundle: ImportProofBundle): unknown {
  return {
    ...(bundle.entries !== undefined ? { entries: bundle.entries.map(e => [e.key, e.proof]) } : {}),
    ...(bundle.ranges !== undefined ? { ranges: bundle.ranges.map(r => [r.prefix, r.proof]) } : {}),
    ...(bundle.observation ? { observation: bundle.observation } : {}),
    ...(bundle.chunk !== undefined ? { chunk: bundle.chunk } : {}),
    ...(bundle.opaquePrivateCommitment !== undefined ? { opaquePrivateCommitment: bundle.opaquePrivateCommitment } : {}),
  }
}

export function decodeImportProofBundleCbor(raw: unknown): ImportProofBundle | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const r = raw as Record<string, unknown>
  let entries: ImportedViewEntryProof[] | undefined
  if (r['entries'] !== undefined) {
    if (!Array.isArray(r['entries']) || r['entries'].length > MAX_IMPORT_ENTRIES_PER_FACT) return null
    entries = []
    for (const item of r['entries']) {
      if (!Array.isArray(item) || item.length !== 2 || typeof item[0] !== 'string' || !(item[1] instanceof Uint8Array)) return null
      entries.push({ key: item[0], proof: item[1] })
    }
  }
  let ranges: ImportedViewRangeProof[] | undefined
  if (r['ranges'] !== undefined) {
    if (!Array.isArray(r['ranges']) || r['ranges'].length > MAX_IMPORT_RANGES_PER_FACT) return null
    ranges = []
    for (const item of r['ranges']) {
      if (!Array.isArray(item) || item.length !== 2 || typeof item[0] !== 'string' || !(item[1] instanceof Uint8Array)) return null
      ranges.push({ prefix: item[0], proof: item[1] })
    }
  }
  let chunk: ImportChunkMeta | undefined
  if (r['chunk'] !== undefined) {
    const c = r['chunk'] as Record<string, unknown>
    if (
      c === null || typeof c !== 'object'
      || typeof c['chunkIndex'] !== 'number' || !Number.isSafeInteger(c['chunkIndex']) || c['chunkIndex'] < 0
      || typeof c['chunkCount'] !== 'number' || !Number.isSafeInteger(c['chunkCount']) || c['chunkCount'] < 1 || c['chunkCount'] > MAX_IMPORT_CHUNKS
      || c['chunkIndex'] >= c['chunkCount']
      || typeof c['chunkDigest'] !== 'string' || !HEX64.test(c['chunkDigest'])
      || typeof c['partial'] !== 'boolean'
    ) return null
    chunk = { chunkIndex: c['chunkIndex'], chunkCount: c['chunkCount'], chunkDigest: c['chunkDigest'], partial: c['partial'] }
  }
  let opaquePrivateCommitment: { readonly sourceGroupId: string } | undefined
  if (r['opaquePrivateCommitment'] !== undefined) {
    const o = r['opaquePrivateCommitment'] as Record<string, unknown>
    if (o === null || typeof o !== 'object' || typeof o['sourceGroupId'] !== 'string' || !/^(?:default|[0-9a-f]{64})$/u.test(o['sourceGroupId'])) return null
    opaquePrivateCommitment = { sourceGroupId: o['sourceGroupId'] }
  }
  return {
    ...(r['observation'] !== undefined ? { observation: r['observation'] as ReleaseEvidence } : {}),
    ...(entries !== undefined ? { entries } : {}),
    ...(ranges !== undefined ? { ranges } : {}),
    ...(chunk !== undefined ? { chunk } : {}),
    ...(opaquePrivateCommitment !== undefined ? { opaquePrivateCommitment } : {}),
  }
}

export interface VerifiedProofBundleResult {
  readonly ok: true
  readonly entries: ReadonlyMap<string, Uint8Array | null>
  readonly ranges: ReadonlyMap<string, ReadonlyMap<string, Uint8Array>>
  readonly chunkDigest: string
}

/**
 * Verify every single-key Prolly proof and every prefix Prolly range proof in `bundle` against
 * `(viewRoot, 'export:' + viewName)`.
 */
export function verifyImportProofBundle(
  viewRoot: string,
  viewName: string,
  bundle: ImportProofBundle,
): VerifiedProofBundleResult | { readonly ok: false; readonly reason: string } {
  const expectedDomain = `export:${viewName}`
  const chunkDigest = computeImportChunkDigest(bundle)
  if (bundle.chunk !== undefined && bundle.chunk.chunkDigest !== chunkDigest) {
    return { ok: false, reason: 'import chunk digest mismatch' }
  }
  const entries = new Map<string, Uint8Array | null>()
  for (const item of bundle.entries ?? []) {
    let decoded: ProllyProof
    try { decoded = decodeProllyProof(item.proof) } catch { return { ok: false, reason: `malformed Prolly proof for ${item.key}` } }
    const res = verifyProllyProof(viewRoot, decoded, { expectedKey: utf8(item.key), expectedDomain })
    if (!res.valid) return { ok: false, reason: `invalid Prolly proof for ${item.key}: ${res.reason ?? 'unknown'}` }
    entries.set(item.key, decoded.kind === 'inclusion' ? decoded.value : null)
  }
  const ranges = new Map<string, ReadonlyMap<string, Uint8Array>>()
  for (const item of bundle.ranges ?? []) {
    let decoded: ProllyRangeProof
    try { decoded = decodeProllyRangeProof(item.proof) } catch { return { ok: false, reason: `malformed Prolly range proof for ${item.prefix}` } }
    const res = verifyProllyRangeProof(viewRoot, decoded, { expectedPrefix: utf8(item.prefix), expectedDomain })
    if (!res.valid) return { ok: false, reason: `invalid Prolly range proof for ${item.prefix}: ${res.reason ?? 'unknown'}` }
    const map = new Map<string, Uint8Array>()
    try { for (const e of decoded.entries) map.set(decodeUtf8(e.key), e.value) } catch { return { ok: false, reason: `a key under ${item.prefix} is not text` } }
    ranges.set(item.prefix, map)
  }
  return { ok: true, entries, ranges, chunkDigest }
}

/**
 * Verify that an assembled import satisfies every active public `TrackRule` on the alias:
 * - Every wildcard `foo/*` key spec MUST have an exact verified range proof for prefix `foo/`.
 * - Every exact key spec MUST be present in `entries` OR covered by a verified range proof prefix.
 */
export function checkTrackedSubscriptionCompleteness(
  tracks: readonly TrackRule[],
  entries: ReadonlyMap<string, Uint8Array | null>,
  ranges: ReadonlyMap<string, ReadonlyMap<string, Uint8Array>>,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  for (const rule of tracks) {
    if (rule.policy === 'off' || rule.targetPrivateDomain !== undefined) continue
    for (const spec of rule.keys) {
      if (spec.endsWith('*')) {
        const prefix = spec.slice(0, -1)
        if (!ranges.has(prefix)) {
          return { ok: false, reason: `missing Prolly range proof for tracked prefix ${spec}` }
        }
      } else {
        const coveredByRange = [...ranges.keys()].some(prefix => spec.startsWith(prefix))
        if (!entries.has(spec) && !coveredByRange) {
          return { ok: false, reason: `missing Prolly proof for tracked key ${spec}` }
        }
      }
    }
  }
  return { ok: true }
}

/** Derive the initial `QuorumState` (`authoritySeq: 0`) from a source log's verified genesis. */
export function deriveInitialQuorumFromGenesis(sourceGenesis: {
  readonly creatorPublicKeyHex: string
  readonly authorityFinality?: { readonly policy?: unknown }
  readonly settlement?: unknown
}, viewName?: string): QuorumState {
  // A page's settlement notary does not sign the creator's ordinary lookup views.
  // Channel streams use the genesis committee, including single-signer committees.
  if (viewName !== undefined && !viewName.startsWith('channel/')) {
    return { authoritySeq: 0, signers: [principalOf(sourceGenesis.creatorPublicKeyHex)], threshold: 1 }
  }
  const rawPolicy = (sourceGenesis.authorityFinality?.policy ?? sourceGenesis.settlement) as
    | { readonly signers?: { readonly keys?: readonly unknown[] }; readonly quorum?: number | 'majority' }
    | 'none'
    | undefined
  // A quorum here counts signers: a weighted committee is not one, and goes to the creator as a
  // roles-only policy does (never to a count over some of its keys)
  const counted = rawPolicy && typeof rawPolicy === 'object' && Array.isArray(rawPolicy.signers?.keys) && rawPolicy.signers.keys.every(k => typeof k === 'string')
  if (counted && rawPolicy.signers.keys.length > 0) {
    const validKeys = rawPolicy.signers.keys.filter((k): k is string => typeof k === 'string' && PUBKEY_HEX.test(k))
    if (validKeys.length > 0) {
      const unique = [...new Set(validKeys.map(principalOf))].sort()
      const threshold = typeof rawPolicy.quorum === 'number' && Number.isSafeInteger(rawPolicy.quorum)
        ? Math.max(1, Math.min(unique.length, rawPolicy.quorum))
        : Math.floor(unique.length / 2) + 1
      const state = canonicalQuorumState({ authoritySeq: 0, signers: unique, threshold })
      if (state !== null) return state
    }
  }
  return { authoritySeq: 0, signers: [principalOf(sourceGenesis.creatorPublicKeyHex)], threshold: 1 }
}

/**
 * Verify decrypted release proofs inside a destination private domain (`chronolog.track.<group>`)
 * against the committed public `cut.viewRoot`, enforcing the strict confidentiality boundary (§4.1).
 */
export function verifyPrivateChannelTrackPayload(params: {
  readonly committedViewRoot: string
  readonly viewName: string
  readonly rule: TrackRule
  readonly bundle: ImportProofBundle
}): VerifiedProofBundleResult | { readonly ok: false; readonly reason: string } {
  if (params.rule.targetPrivateDomain === undefined && params.rule.declassify !== true) {
    return { ok: false, reason: 'TRACK_PRIVATE_TO_PUBLIC_FORBIDDEN: private channel requires targetPrivateDomain or explicit declassify: true' }
  }
  const verified = verifyImportProofBundle(params.committedViewRoot, params.viewName, params.bundle)
  if (!verified.ok) return verified
  // Check completeness against the private track's keys directly
  for (const spec of params.rule.keys) {
    if (spec.endsWith('*')) {
      const prefix = spec.slice(0, -1)
      if (!verified.ranges.has(prefix)) {
        return { ok: false, reason: `missing private Prolly range proof for ${spec}` }
      }
    } else {
      const covered = verified.entries.has(spec) || [...verified.ranges.keys()].some(p => spec.startsWith(p))
      if (!covered) return { ok: false, reason: `missing private Prolly proof for ${spec}` }
    }
  }
  return verified
}

function majorVersionOf(v: string | undefined): number | null {
  if (typeof v !== 'string') return null
  const m = /^v?(\d+)\./u.exec(v.trim())
  return m ? Number(m[1]) : null
}

/** Parse canonical JSON release entry bytes from a verified Prolly leaf. */
export function parseReleaseChannelEntry(bytes: Uint8Array): ReleaseChannelEntry | null {
  try {
    const raw = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
    if (typeof raw['version'] !== 'string' || !Number.isSafeInteger(raw['seq']) || (raw['seq'] as number) < 1) return null
    if (!Number.isSafeInteger(raw['publishedAtMs']) || (raw['publishedAtMs'] as number) < 0) return null
    if (raw['security'] !== 'normal' && raw['security'] !== 'critical') return null
    if (typeof raw['revoked'] !== 'boolean') return null
    for (const field of ['pkgRef', 'ref', 'treeRoot', 'libRoot']) {
      if (raw[field] !== undefined && (typeof raw[field] !== 'string' || !CAS_REF.test(raw[field]))) return null
    }
    for (const field of ['stateSchemaVersion', 'requiredInterpreter', 'entry', 'profile']) {
      if (raw[field] !== undefined && typeof raw[field] !== 'string') return null
    }
    if (raw['compatibleSchemaVersions'] !== undefined && (!Array.isArray(raw['compatibleSchemaVersions']) || raw['compatibleSchemaVersions'].some(v => typeof v !== 'string'))) return null
    if (raw['migration'] !== undefined && raw['migration'] !== 'none' && raw['migration'] !== 'auto-drv' && raw['migration'] !== 'manual') return null
    if (raw['migrationProgram'] !== undefined) {
      const mp = raw['migrationProgram'] as Record<string, unknown>
      if (
        mp === null || typeof mp !== 'object'
        || typeof mp['pkgRef'] !== 'string' || !CAS_REF.test(mp['pkgRef'])
        || (mp['profile'] !== 'quickjs-inline' && mp['profile'] !== 'wasi-proc-v3')
        || !Array.isArray(mp['fromSchemaVersions']) || mp['fromSchemaVersions'].some(v => typeof v !== 'string')
        || (mp['testPkgRef'] !== undefined && (typeof mp['testPkgRef'] !== 'string' || !CAS_REF.test(mp['testPkgRef'])))
        || (mp['exportName'] !== undefined && mp['exportName'] !== 'default')
        || ['maxFuel', 'maxMemoryBytes'].some(k => mp[k] !== undefined && (!Number.isSafeInteger(mp[k]) || (mp[k] as number) < 1))
        || typeof mp['toSchemaVersion'] !== 'string'
      ) return null
    }
    return raw as unknown as ReleaseChannelEntry
  } catch {
    return null
  }
}

/**
 * Deterministic activation evaluator for one tracked release entry (docs/SOVEREIGN_UPDATES.md §6.3).
 * Checks seals, local-override detachment, monotonicity, revocations, interpreter compatibility,
 * major pinning, authenticated `authorityFinalThroughMs` soak, and schema/migration compatibility
 * (including schema-safe emergency rollbacks).
 */
export function evaluateTrackedEntryActivation(params: {
  readonly rule: TrackRule
  readonly entry: ReleaseChannelEntry
  readonly currentSeq: number
  readonly currentVersion?: string
  readonly currentSchemaVersion?: string
  readonly currentInterpreterRef?: string
  readonly authorityFinalThroughMs: number
  readonly isSealed: boolean
  readonly isDetached: boolean
}): TrackActivationDecision {
  const { rule, entry } = params
  if (params.isSealed) return { action: 'hold', code: 'TRACK_BLOCKED_BY_SEAL' }
  if (params.isDetached && rule.detachOnLocalOverride) return { action: 'hold', code: 'TRACK_DETACHED_LOCAL_OVERRIDE' }
  if (entry.revoked) return { action: 'hold', code: 'TRACK_REVOKED' }
  if (entry.seq <= params.currentSeq) return { action: 'hold', code: 'TRACK_STALE_OR_UNCHANGED' }
  if (rule.policy !== 'auto') return { action: 'hold', code: 'TRACK_POLICY_NON_AUTO' }
  if (
    entry.requiredInterpreter !== undefined
    && entry.requiredInterpreter !== params.currentInterpreterRef
  ) {
    return { action: 'hold', code: 'TRACK_INTERPRETER_MISMATCH' }
  }
  if (rule.pinMajor) {
    const curMajor = majorVersionOf(params.currentVersion)
    const nextMajor = majorVersionOf(entry.version)
    if (curMajor === null || nextMajor === null || nextMajor > curMajor) {
      return { action: 'hold', code: 'TRACK_MAJOR_HELD' }
    }
  }
  // Schema compatibility & migration gate (covers both forward upgrades and emergency rollbacks!)
  const migration = entry.migration ?? 'none'
  if (migration === 'manual') {
    return { action: 'hold', code: 'TRACK_MIGRATION_REQUIRED' }
  }
  if (params.currentSchemaVersion === undefined && (entry.compatibleSchemaVersions !== undefined ||
      entry.stateSchemaVersion !== undefined || migration === 'auto-drv')) return { action: 'hold', code: 'TRACK_MIGRATION_REQUIRED' }
  if (params.currentSchemaVersion !== undefined) {
    const compatible = Array.isArray(entry.compatibleSchemaVersions)
      ? entry.compatibleSchemaVersions.includes(params.currentSchemaVersion)
      : entry.stateSchemaVersion === undefined || entry.stateSchemaVersion === params.currentSchemaVersion
    if (!compatible) {
      const mp = entry.migrationProgram
      if (migration === 'auto-drv' && mp !== undefined && mp.fromSchemaVersions.includes(params.currentSchemaVersion)) {
        return eligible('auto-drv')
      }
      // Emergency rollback or incompatible schema without matching reverse/forward migration program
      return {
        action: 'hold',
        code: entry.security === 'critical' ? 'TRACK_ROLLBACK_MIGRATION_REQUIRED' : 'TRACK_MIGRATION_REQUIRED',
      }
    }
  }
  if (migration === 'auto-drv') {
    if (entry.migrationProgram === undefined) return { action: 'hold', code: 'TRACK_MIGRATION_REQUIRED' }
    return eligible('auto-drv')
  }
  return eligible('direct')

  function eligible(mode: 'direct' | 'auto-drv'): TrackActivationDecision {
    // Authenticated soak check against finalized authority time (default delayMs = 0 activates immediately)
    const expedite = entry.security === 'critical' && rule.expediteCritical
    if (!expedite && rule.delayMs > 0) {
      const readyAtMs = entry.publishedAtMs + rule.delayMs
      if (params.authorityFinalThroughMs < readyAtMs) {
        return { action: 'soaking', readyAtMs, seq: entry.seq }
      }
    }
    return { action: 'activate', mode, seq: entry.seq }
  }
}
