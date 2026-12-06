import type { InputSettlement, SettlementOperation } from './settlement.js'
import { MLDSA65_PUBLIC_KEY_BYTES, isSigningPublicKeyHex, isSignatureHex } from '@chronolog/protocol'
import { signMLDSA65 } from '@chronolog/protocol'
import { bytesToHex, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalClaimMessage, canonicalEventPayload, canonicalJson, HOST_ATTESTATION_MAX_AGE_MS, HOST_ATTESTATION_SKEW_MS, HOST_PASS_CAPABILITIES, signClaim, verifyMLDSA65, type ComputationResult, type JsonValue } from '@chronolog/protocol'
import { hex, recordDigest, signRecord, verifyRecord, type Signed, type SigningIdentity } from './codec.js'

/**
 * Canonical checkpoint payload attested by external evidence (notary signature,
 * M-of-N quorum, optimistic proposal, Merkle/L1 anchor, or surgical descent anchor).
 * Its covered operation IDs live in public CAS in the one shared coverage format
 * (`putCoverage` / `readCoverageIds`: a `chronolog-coverage/v1` blob or a history root),
 * so the signed record stays small at any history size and is never re-encoded inline.
 */
export interface AdmissionCheckpointPayload {
  readonly logId: string
  readonly scopeId?: string
  readonly closedThroughMs: bigint
  readonly includedSetDigest: string
  readonly historyDigest: string
  readonly stateRoot: string
  /** The exact CAS input computation and its claimed state output. Hashes identify, replay verifies. */
  readonly derivation: ComputationResult
  /** `cas:sha256-…` of the exact covered op IDs; their set digest is `includedSetDigest`. */
  readonly coverageRef: string
}

/** Is this a checkpoint payload with a well-formed coverage reference? */
export function hasCheckpointCoverage(payload: unknown): payload is AdmissionCheckpointPayload {
  const ref = (payload as Partial<AdmissionCheckpointPayload> | null)?.coverageRef
  return typeof ref === 'string' && /^cas:sha256-[0-9a-f]{64}$/u.test(ref)
}

/**
 * Protocol-agnostic external admission evidence handed to the log's state-defined
 * `$admission.admit(state, { ops, evidence, pinnedFrontier }, ctx)` function.
 *
 * Chronolog does not hardcode consensus or history-admission kinds in the protocol:
 * `kind` and `data` are interpreted deterministically by the log's own `$admission` module.
 */
export interface AdmissionEvidence {
  readonly kind: string
  readonly payload: AdmissionCheckpointPayload | JsonValue
  readonly data: JsonValue
}

export interface PinnedFrontier {
  readonly closedThroughMs: bigint
  readonly stateRoot: string
  readonly historyDigest: string
  readonly includedOpIds: readonly string[]
}

export interface AdmissionEquivocation {
  readonly signer: string
  readonly scopeId?: string
  readonly reason: string
  readonly detail?: string
}

export interface AdmissionDecision {
  /** Optional primary input settlement evaluated by the same pinned admission boundary. */
  readonly settlement?: InputSettlement
  /** All active partition-scoped input settlements keyed by `settlementScopeKey(scope)`. */
  readonly settlements?: ReadonlyMap<string, InputSettlement>

  readonly closedThroughMs: bigint | null
  readonly includedOpIds: ReadonlySet<string>
  readonly excludedOpIds: ReadonlySet<string>
  readonly latestCheckpoint: AdmissionEvidence | null
  readonly verifiedEvidence: readonly AdmissionEvidence[]
  readonly equivocations: readonly AdmissionEquivocation[]
  /**
   * Verified evidence a later verified record of the same scope contains, signed by at least its
   * signers (never for an equivocating signer). It changes nothing in this decision, so replicas
   * drop it: evaluation then costs the latest coverage, not checkpoints x history.
   */
  readonly supersededEvidence: readonly AdmissionEvidence[]
}

export interface AdmissionEvaluatorInput {
  readonly logId: string
  readonly ops: readonly {
    readonly opId: string
    readonly author: string
    readonly authorTimestampMs: bigint
    readonly visibility: 'public' | 'encrypted'
    readonly group?: string
    readonly topics?: readonly string[]
    readonly envelopeDigests?: readonly string[]
  }[]
  readonly evidence: readonly AdmissionEvidence[]
  readonly pinnedFrontier?: PinnedFrontier | null
}

export interface RawAdmissionEvaluation {
  /** Attached by the kernel only after the on-log verifier and admit program agree. */
  readonly settlement?: InputSettlement
  readonly settlementId?: string
  readonly settlements?: ReadonlyMap<string, InputSettlement>
  readonly settlementIds?: Readonly<Record<string, string>>

  readonly closedThroughMs?: number | string | bigint | null
  readonly includedOpIds?: readonly string[]
  readonly excludedOpIds?: readonly string[]
  readonly verifiedEvidenceIndices?: readonly number[]
  readonly latestCheckpointIndex?: number | null
  readonly equivocations?: readonly AdmissionEquivocation[]
  readonly supersededEvidenceIndices?: readonly number[]
}

export type AdmissionEvaluator = (
  input: AdmissionEvaluatorInput,
) => RawAdmissionEvaluation | null | Promise<RawAdmissionEvaluation | null>

export function computeIncludedSetDigest(opIds: readonly string[]): string {
  const sorted = [...new Set(opIds)].sort()
  return bytesToHex(sha256Sync(utf8(JSON.stringify(sorted))))
}

/** Deterministic scope ID for a scheduled `$admission` history policy entry. */
export function computeAdmissionScopeId(
  logId: string,
  effectiveAfterMs: number | bigint,
  policy: JsonValue,
): string {
  hex(logId)
  return bytesToHex(sha256Sync(utf8(canonicalJson([
    'chronolog/admission-scope/v1',
    logId,
    typeof effectiveAfterMs === 'bigint' ? Number(effectiveAfterMs) : effectiveAfterMs,
    policy,
  ]))))
}

export function checkpointPayloadToJson(payload: AdmissionCheckpointPayload): JsonValue {
  if (!hasCheckpointCoverage(payload)) throw new Error('CHECKPOINT_COVERAGE_REF_INVALID')
  return {
    logId: payload.logId,
    ...(payload.scopeId === undefined ? {} : { scopeId: payload.scopeId }),
    closedThroughMs: Number(payload.closedThroughMs),
    includedSetDigest: payload.includedSetDigest,
    historyDigest: payload.historyDigest,
    stateRoot: payload.stateRoot,
    derivation: { ...payload.derivation },
    coverageRef: payload.coverageRef,
  }
}

export function canonicalAdmissionCheckpointMessage(payload: AdmissionCheckpointPayload): string {
  hex(payload.logId)
  hex(payload.stateRoot)
  hex(payload.historyDigest)
  return canonicalClaimMessage({
    format: 'chronolog-attestation/v1', kind: 'checkpoint',
    ...payload.derivation, context: checkpointPayloadToJson(payload),
  })
}

/** Sign the common computation envelope with checkpoint-specific policy context. */
export async function signAdmissionCheckpoint(
  payload: AdmissionCheckpointPayload,
  signer: SigningIdentity,
): Promise<{ readonly signer: string; readonly signature: string }> {
  canonicalAdmissionCheckpointMessage(payload)
  const signed = await signClaim({
    kind: 'checkpoint', ...payload.derivation, context: checkpointPayloadToJson(payload),
  }, signer.publicKey, signer.privateKey)
  return { signer: signed.signer, signature: signed.signature }
}

/** Sign an arbitrary canonical admission message (e.g. fraud challenge, Merkle anchor root). */
export async function signAdmissionMessage(
  domain: string,
  value: JsonValue,
  signer: SigningIdentity,
): Promise<{ readonly signer: string; readonly signature: string }> {
  const msg = utf8(canonicalJson([domain, value]))
  const sig = new Uint8Array(await signMLDSA65(signer.privateKey, new Uint8Array(new Uint8Array(msg))))
  return { signer: signer.publicKey, signature: bytesToHex(sig) }
}

export async function evidenceDigest(evidence: AdmissionEvidence): Promise<string> {
  return recordDigest(evidence)
}

function toOptionalBigInt(val: number | string | bigint | null | undefined): bigint | null {
  if (val === null || val === undefined) return null
  if (typeof val === 'bigint') return val
  if (typeof val === 'number' && Number.isSafeInteger(val)) return BigInt(val)
  if (typeof val === 'string' && /^-?\d+$/u.test(val)) return BigInt(val)
  return null
}

/**
 * Evaluate history admission using the log's state-defined `$admission.admit(...)` evaluator,
 * while strictly enforcing any locally pinned checkpoint frontier (so a verified frontier can
 * never be unwound by backdated ops).
 */
export async function evaluateAdmission(options: {
  readonly logId: string
  readonly ops: readonly {
    readonly opId: string
    readonly author: string
    readonly authorTimestampMs: bigint
    readonly visibility: 'public' | 'encrypted'
    readonly group?: string
    readonly topics?: readonly string[]
    readonly envelopeDigests?: readonly string[]
  }[]
  /** The policy's history scope on a private log. Public control closure never closes private groups. */
  readonly policyOps?: AdmissionEvaluatorInput['ops']
  readonly evidence: readonly AdmissionEvidence[]
  readonly pinnedFrontier?: PinnedFrontier | null
  readonly evaluator?: AdmissionEvaluator | null
}): Promise<AdmissionDecision> {
  hex(options.logId)
  const raw = options.evaluator
    ? await options.evaluator({
        logId: options.logId,
        ops: options.policyOps ?? options.ops,
        evidence: options.evidence,
        pinnedFrontier: options.pinnedFrontier ?? null,
      })
    : null

  let closedThroughMs = toOptionalBigInt(raw?.closedThroughMs)
  const includedOpIds = new Set<string>(raw?.includedOpIds ?? [])
  const excludedOpIds = new Set<string>(raw?.excludedOpIds ?? [])
  if (options.policyOps !== undefined) {
    const scoped = new Set(options.policyOps.map(op => op.opId))
    for (const op of options.ops) {
      if (!scoped.has(op.opId)) {
        includedOpIds.delete(op.opId)
        excludedOpIds.delete(op.opId)
      }
    }
  }
  const verifiedEvidence: AdmissionEvidence[] = []
  const verifiedIndices = new Set<number>()
  if (Array.isArray(raw?.verifiedEvidenceIndices)) {
    for (const idx of raw.verifiedEvidenceIndices as readonly unknown[]) {
      if (typeof idx === 'number' && Number.isSafeInteger(idx) && idx >= 0 && idx < options.evidence.length && !verifiedIndices.has(idx)) {
        verifiedIndices.add(idx)
        verifiedEvidence.push(options.evidence[idx]!)
      }
    }
  }
  const latestCheckpoint =
    typeof raw?.latestCheckpointIndex === 'number' &&
    verifiedIndices.has(raw.latestCheckpointIndex)
      ? options.evidence[raw.latestCheckpointIndex]!
      : raw?.latestCheckpointIndex === null ? null : (verifiedEvidence.length > 0 ? verifiedEvidence[verifiedEvidence.length - 1]! : null)

  // Always honor a locally pinned frontier (surgical descent / non-rewinding checkpoint)
  if (options.pinnedFrontier !== undefined && options.pinnedFrontier !== null) {
    const pf = options.pinnedFrontier
    const pinnedIds = new Set(pf.includedOpIds)
    for (const op of options.ops) {
      if (op.authorTimestampMs <= pf.closedThroughMs && !pinnedIds.has(op.opId)) {
        includedOpIds.delete(op.opId)
        excludedOpIds.add(op.opId)
      }
    }
    for (const id of pinnedIds) {
      includedOpIds.add(id)
      excludedOpIds.delete(id)
    }
    if (closedThroughMs === null || pf.closedThroughMs > closedThroughMs) {
      closedThroughMs = pf.closedThroughMs
    }
  }

  // An excluded fact cannot also enter the finalized view.
  for (const id of excludedOpIds) includedOpIds.delete(id)

  const settlement = raw?.settlement
  const settlements = raw?.settlements
  const hasSettlement = settlement !== undefined || (settlements !== undefined && settlements.size > 0)

  // A policy closes only the facts in its scope. A blind-readable public checkpoint cannot
  // attest or exclude private histories its signers may not possess; explicit local pins above can.
  // When input settlement is active, each scope classifies only its own in-scope operations.
  if (closedThroughMs !== null && !hasSettlement) {
    for (const op of options.policyOps ?? options.ops) {
      if (op.authorTimestampMs <= closedThroughMs && !includedOpIds.has(op.opId)) {
        excludedOpIds.add(op.opId)
      }
    }
  }

  if (settlements !== undefined && settlements.size > 0) {
    for (const active of settlements.values()) {
      for (const op of options.ops as readonly SettlementOperation[]) {
        const status = active.classify(op)
        if (status === 'included') { includedOpIds.add(op.opId); excludedOpIds.delete(op.opId) }
        if (status === 'excluded') { excludedOpIds.add(op.opId); includedOpIds.delete(op.opId) }
      }
    }
  } else if (settlement !== undefined) {
    for (const op of options.ops as readonly SettlementOperation[]) {
      const status = settlement.classify(op)
      if (status === 'included') { includedOpIds.add(op.opId); excludedOpIds.delete(op.opId) }
      if (status === 'excluded') { excludedOpIds.add(op.opId); includedOpIds.delete(op.opId) }
    }
  }
  return {
    ...(settlement === undefined ? {} : { settlement }),
    ...(settlements === undefined || settlements.size === 0 ? {} : { settlements }),
    closedThroughMs,
    includedOpIds,
    excludedOpIds,
    latestCheckpoint,
    verifiedEvidence,
    equivocations: raw?.equivocations ?? [],
    supersededEvidence: [...new Set(raw?.supersededEvidenceIndices ?? [])]
      .filter(idx => verifiedIndices.has(idx) && options.evidence[idx] !== latestCheckpoint)
      .map(idx => options.evidence[idx]!),
  }
}

/** Domain tag of host attestations verified by `chronolog/admission` (`setMember` with `attestation`). */
export const HOST_ATTESTATION_DOMAIN = 'chronolog/host-attestation/v2'

/**
 * Fields every host attestation must carry: the attested device key, the log it may join, its
 * issue time and expiry (ms). `chronolog/admission` rejects an attestation whose `logId` is not the
 * materializing log, whose `expiresAtMs` is not after the admitting operation's
 * `authorTimestampMs`, or whose `issuedAt` puts that timestamp outside
 * `[issuedAt - HOST_ATTESTATION_SKEW_MS, issuedAt + HOST_ATTESTATION_MAX_AGE_MS]`
 * (`hostAttestationTimeError`). `grant` names what the record is: `member` (the default when
 * absent) admits a member through `setMember`; `pass` is a host pass (`HostPassPayload`), which
 * never admits a member. A member record may carry `groups`, the account's host-verified org groups
 * (at most 256 distinct lowercase ids, ascending), which `read.groups` branch policies read and
 * `refreshAttestation` updates.
 */
export interface HostAttestationPayload {
  readonly logId: string
  readonly publicKey: string
  readonly issuedAt: number
  readonly expiresAtMs: number
  /**
   * `'member'` (or absent) admits a member; `'pass'` is a host pass (`HostPassPayload`). Typed
   * through the index signature: an optional named property would add `undefined`, which
   * `JsonValue` does not allow for consumers without `exactOptionalPropertyTypes`.
   */
  readonly [field: string]: JsonValue
}

/** The bytes a host attestation signs (what `chronolog/admission` verifies). */
export function hostAttestationMessage(payload: HostAttestationPayload): Uint8Array {
  hex(payload.logId)
  hex(payload.publicKey, MLDSA65_PUBLIC_KEY_BYTES)
  if (!Number.isSafeInteger(payload.expiresAtMs) || payload.expiresAtMs <= 0) {
    throw Object.assign(new Error('HOST_ATTESTATION_EXPIRY_INVALID'), { code: 'HOST_ATTESTATION_EXPIRY_INVALID' })
  }
  if (!Number.isSafeInteger(payload.issuedAt) || payload.issuedAt <= 0 || payload.issuedAt >= payload.expiresAtMs) {
    throw Object.assign(new Error('HOST_ATTESTATION_ISSUED_INVALID'), { code: 'HOST_ATTESTATION_ISSUED_INVALID' })
  }
  return utf8(canonicalEventPayload([HOST_ATTESTATION_DOMAIN, payload]))
}

/** Sign a host attestation in the canonical `chronolog/host-attestation/v2` format verified by `chronolog/admission`. */
export async function signHostAttestationV2<T extends HostAttestationPayload>(
  payload: T,
  hostIdentity: SigningIdentity,
): Promise<{ readonly payload: T; readonly signature: string }> {
  const captured = structuredClone(payload)
  const msg = hostAttestationMessage(captured)
  const sig = new Uint8Array(await signMLDSA65(hostIdentity.privateKey, new Uint8Array(Uint8Array.from(msg).buffer)))
  return { payload: captured, signature: bytesToHex(sig) }
}

/**
 * The time rejection `chronolog/admission` gives an attestation for an operation authored at
 * `atMs`, or null when it is in its window: `attestation_expired`, `attestation_issued_invalid`,
 * `attestation_not_yet_valid` (dated more than the skew before `issuedAt`) or `attestation_stale`
 * (more than the maximum age after it).
 */
export function hostAttestationTimeError(payload: { readonly issuedAt?: unknown; readonly expiresAtMs?: unknown }, atMs: number): string | null {
  const { issuedAt, expiresAtMs } = payload
  if (typeof expiresAtMs !== 'number' || !Number.isSafeInteger(expiresAtMs) || !(expiresAtMs > atMs)) return 'attestation_expired'
  if (typeof issuedAt !== 'number' || !Number.isSafeInteger(issuedAt) || issuedAt <= 0 || !(issuedAt < expiresAtMs)) return 'attestation_issued_invalid'
  if (atMs < issuedAt - HOST_ATTESTATION_SKEW_MS) return 'attestation_not_yet_valid'
  if (atMs > issuedAt + HOST_ATTESTATION_MAX_AGE_MS) return 'attestation_stale'
  return null
}

/**
 * Verify a host attestation exactly as `chronolog/admission` does: signature under `hostPublicKeyHex`,
 * `payload.logId === expected.logId`, and `expected.atMs` inside its time window
 * (`hostAttestationTimeError`).
 */
export async function verifyHostAttestationV2<T extends HostAttestationPayload>(
  attestation: { readonly payload: T; readonly signature: string },
  hostPublicKeyHex: string,
  expected: { readonly logId: string; readonly atMs: number },
): Promise<boolean> {
  if (!isSigningPublicKeyHex(hostPublicKeyHex) || !isSignatureHex(attestation.signature)) return false
  const p = attestation.payload
  if (p === null || typeof p !== 'object' || p.logId !== expected.logId) return false
  if (p.grant !== undefined && p.grant !== 'member') return false
  if (hostAttestationTimeError(p, expected.atMs) !== null) return false
  let msg: Uint8Array
  try { msg = hostAttestationMessage(p) } catch { return false }
  return verifyMLDSA65(hexToBytes(hostPublicKeyHex), msg, hexToBytes(attestation.signature))
}

/**
 * A host pass: the same `chronolog/host-attestation/v2` record with `grant: 'pass'`, the
 * `capabilities` it carries (a subset of `HOST_PASS_CAPABILITIES`, i.e. `writer`) and its
 * `expiresAtMs`, attached to `OperationCore.attestation`. `chronolog/admission` honours it per
 * operation under the policy's `passes`, never on a private log, and never as a member admission.
 */
export interface HostPassPayload extends HostAttestationPayload {
  readonly grant: 'pass'
  readonly capabilities: readonly string[]
}

/** Sign a host pass (`grant: 'pass'`) with the page's host attestation key. */
export async function signHostPass(
  payload: {
    readonly logId: string
    readonly publicKey: string
    readonly capabilities: readonly string[]
    readonly issuedAt: number
    readonly expiresAtMs: number
    readonly [field: string]: JsonValue
  },
  hostIdentity: SigningIdentity,
): Promise<{ readonly payload: HostPassPayload; readonly signature: string }> {
  const raw: unknown = payload.capabilities
  const caps: readonly string[] = Array.isArray(raw) ? raw.filter((c): c is string => typeof c === 'string') : []
  if (!Array.isArray(raw) || caps.length !== raw.length || caps.length === 0 || caps.some(c => !HOST_PASS_CAPABILITIES.includes(c))) {
    throw Object.assign(new Error('HOST_PASS_CAPABILITIES_INVALID'), { code: 'HOST_PASS_CAPABILITIES_INVALID' })
  }
  const full: HostPassPayload = { ...payload, capabilities: [...caps], grant: 'pass' }
  return signHostAttestationV2(full, hostIdentity)
}

/** Verify a signed CBOR record (helper re-exported for host/client consumers). */
export { signRecord, verifyRecord, recordDigest, type Signed }
