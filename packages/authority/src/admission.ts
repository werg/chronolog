import { bytesToHex, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalComputationAttestationMessage, canonicalEventPayload, canonicalJson, HOST_ATTESTATION_MAX_AGE_MS, HOST_ATTESTATION_SKEW_MS, signComputationAttestation, verifyEd25519, type ComputationResult, type JsonValue } from '@chronolog/protocol'
import { hex, recordDigest, signRecord, verifyRecord, type Signed, type SigningIdentity } from './codec.js'

export interface AdmissionInclusion {
  readonly opId: string
  readonly authorTimestampMs: bigint
  readonly author: string
}

/**
 * Canonical checkpoint payload attested by external evidence (notary signature,
 * M-of-N quorum, optimistic proposal, Merkle/L1 anchor, or surgical descent anchor).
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
  readonly inclusions: readonly AdmissionInclusion[]
}

/** Compact, public checkpoint coverage is read from the signed replay output's CAS graph. */
export interface ReplayAdmissionCheckpointPayload extends Omit<AdmissionCheckpointPayload, 'inclusions'> {
  readonly coverage: 'chronolog-replay-output/v2'
  readonly inclusions?: never
}

export type SignedAdmissionCheckpointPayload = AdmissionCheckpointPayload | ReplayAdmissionCheckpointPayload

export function hasReplayCheckpointCoverage(payload: unknown): payload is ReplayAdmissionCheckpointPayload {
  return payload !== null && typeof payload === 'object' &&
    (payload as Partial<ReplayAdmissionCheckpointPayload>).coverage === 'chronolog-replay-output/v2'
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
  readonly payload: SignedAdmissionCheckpointPayload | JsonValue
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
  readonly closedThroughMs: bigint | null
  readonly includedOpIds: ReadonlySet<string>
  readonly excludedOpIds: ReadonlySet<string>
  readonly latestCheckpoint: AdmissionEvidence | null
  readonly verifiedEvidence: readonly AdmissionEvidence[]
  readonly equivocations: readonly AdmissionEquivocation[]
}

export interface AdmissionEvaluatorInput {
  readonly logId: string
  readonly ops: readonly {
    readonly opId: string
    readonly author: string
    readonly authorTimestampMs: bigint
    readonly visibility: 'public' | 'encrypted'
  }[]
  readonly evidence: readonly AdmissionEvidence[]
  readonly pinnedFrontier?: PinnedFrontier | null
}

export interface RawAdmissionEvaluation {
  readonly closedThroughMs?: number | string | bigint | null
  readonly includedOpIds?: readonly string[]
  readonly excludedOpIds?: readonly string[]
  readonly verifiedEvidenceIndices?: readonly number[]
  readonly latestCheckpointIndex?: number | null
  readonly equivocations?: readonly AdmissionEquivocation[]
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

export function checkpointPayloadToJson(payload: SignedAdmissionCheckpointPayload): JsonValue {
  return {
    logId: payload.logId,
    ...(payload.scopeId === undefined ? {} : { scopeId: payload.scopeId }),
    closedThroughMs: Number(payload.closedThroughMs),
    includedSetDigest: payload.includedSetDigest,
    historyDigest: payload.historyDigest,
    stateRoot: payload.stateRoot,
    derivation: { ...payload.derivation },
    ...(hasReplayCheckpointCoverage(payload) ? { coverage: payload.coverage } : {
      inclusions: payload.inclusions.map(i => ({
        opId: i.opId,
        authorTimestampMs: Number(i.authorTimestampMs),
        author: i.author,
      })),
    }),
  }
}

export function canonicalAdmissionCheckpointMessage(payload: SignedAdmissionCheckpointPayload): string {
  hex(payload.logId)
  hex(payload.stateRoot)
  hex(payload.historyDigest)
  const message = canonicalComputationAttestationMessage({
    format: 'chronolog-attestation/v1', kind: 'checkpoint',
    ...payload.derivation, context: checkpointPayloadToJson(payload),
  })
  // An older reducer must reject this signature instead of closing an empty inclusion set.
  return hasReplayCheckpointCoverage(payload) ? `chronolog/admission-replay/v1:${message}` : message
}

/** Sign the common computation envelope with checkpoint-specific policy context. */
export async function signAdmissionCheckpoint(
  payload: SignedAdmissionCheckpointPayload,
  signer: SigningIdentity,
): Promise<{ readonly signer: string; readonly signature: string }> {
  const message = canonicalAdmissionCheckpointMessage(payload)
  if (hasReplayCheckpointCoverage(payload)) {
    hex(signer.publicKey)
    const bytes = utf8(message)
    const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', signer.privateKey, new Uint8Array(bytes)))
    if (!await verifyEd25519(hexToBytes(signer.publicKey), bytes, sig)) throw new Error('COMPUTATION_SIGNER_KEY_MISMATCH')
    return { signer: signer.publicKey, signature: bytesToHex(sig) }
  }
  const signed = await signComputationAttestation({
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
  const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', signer.privateKey, new Uint8Array(msg)))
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
      : (verifiedEvidence.length > 0 ? verifiedEvidence[verifiedEvidence.length - 1]! : null)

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

  // A policy closes only the facts in its scope. A blind-readable public checkpoint cannot
  // attest or exclude private histories its signers may not possess; explicit local pins above can.
  if (closedThroughMs !== null) {
    for (const op of options.policyOps ?? options.ops) {
      if (op.authorTimestampMs <= closedThroughMs && !includedOpIds.has(op.opId)) {
        excludedOpIds.add(op.opId)
      }
    }
  }

  return {
    closedThroughMs,
    includedOpIds,
    excludedOpIds,
    latestCheckpoint,
    verifiedEvidence,
    equivocations: raw?.equivocations ?? [],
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
 * (`hostAttestationTimeError`).
 */
export interface HostAttestationPayload {
  readonly logId: string
  readonly publicKey: string
  readonly issuedAt: number
  readonly expiresAtMs: number
  readonly [field: string]: JsonValue
}

/** The bytes a host attestation signs (what `chronolog/admission` verifies). */
export function hostAttestationMessage(payload: HostAttestationPayload): Uint8Array {
  hex(payload.logId)
  hex(payload.publicKey)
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
  const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', hostIdentity.privateKey, Uint8Array.from(msg).buffer))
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
  if (!/^[0-9a-f]{64}$/u.test(hostPublicKeyHex) || !/^[0-9a-f]{128}$/u.test(attestation.signature)) return false
  const p = attestation.payload
  if (p === null || typeof p !== 'object' || p.logId !== expected.logId) return false
  if (hostAttestationTimeError(p, expected.atMs) !== null) return false
  let msg: Uint8Array
  try { msg = hostAttestationMessage(p) } catch { return false }
  return verifyEd25519(hexToBytes(hostPublicKeyHex), msg, hexToBytes(attestation.signature))
}

/** Domain tag of stateless per-operation capability attestations verified by `chronolog/admission`. */
export const CAPABILITY_ATTESTATION_DOMAIN = 'chronolog/capability-attestation/v1'
/** Default maximum lifetime (24 hours) for a capability attestation when the log policy does not override it. */
export const CAPABILITY_ATTESTATION_DEFAULT_MAX_AGE_MS = 24 * 60 * 60 * 1000

/**
 * Issuer-signed capability attestation attached to `OperationCore.attestation`: grants bounded
 * capabilities (e.g. `writer`, `scope:comment`) to `publicKey` on `logId` without adding the
 * author to `$admission.members` (keeps public-collaborative `$admission` O(moderators + bans)).
 */
export interface CapabilityAttestationPayload {
  readonly logId: string
  readonly publicKey: string
  readonly capabilities: readonly string[]
  readonly issuedAt: number
  readonly expiresAtMs: number
  readonly [field: string]: JsonValue
}

/** The canonical bytes signed by a `chronolog/capability-attestation/v1` attestation. */
export function capabilityAttestationMessage(payload: CapabilityAttestationPayload): Uint8Array {
  hex(payload.logId)
  hex(payload.publicKey)
  if (!Array.isArray(payload.capabilities) || payload.capabilities.length === 0 || payload.capabilities.length > 32 ||
      payload.capabilities.some(c => typeof c !== 'string' || c.length === 0 || c.length > 64)) {
    throw Object.assign(new Error('CAPABILITY_ATTESTATION_CAPS_INVALID'), { code: 'CAPABILITY_ATTESTATION_CAPS_INVALID' })
  }
  if (!Number.isSafeInteger(payload.expiresAtMs) || payload.expiresAtMs <= 0) {
    throw Object.assign(new Error('CAPABILITY_ATTESTATION_EXPIRY_INVALID'), { code: 'CAPABILITY_ATTESTATION_EXPIRY_INVALID' })
  }
  if (!Number.isSafeInteger(payload.issuedAt) || payload.issuedAt <= 0 || payload.issuedAt >= payload.expiresAtMs) {
    throw Object.assign(new Error('CAPABILITY_ATTESTATION_ISSUED_INVALID'), { code: 'CAPABILITY_ATTESTATION_ISSUED_INVALID' })
  }
  return utf8(canonicalEventPayload([CAPABILITY_ATTESTATION_DOMAIN, payload]))
}

/** Sign a stateless capability attestation in `chronolog/capability-attestation/v1` format. */
export async function signCapabilityAttestation<T extends CapabilityAttestationPayload>(
  payload: T,
  issuerIdentity: SigningIdentity,
): Promise<{ readonly payload: T; readonly signature: string }> {
  const captured = structuredClone(payload)
  const msg = capabilityAttestationMessage(captured)
  const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', issuerIdentity.privateKey, Uint8Array.from(msg).buffer))
  return { payload: captured, signature: bytesToHex(sig) }
}

/** Verify a `chronolog/capability-attestation/v1` attestation against `issuerPublicKeyHex`. */
export async function verifyCapabilityAttestation<T extends CapabilityAttestationPayload>(
  attestation: { readonly payload: T; readonly signature: string },
  issuerPublicKeyHex: string,
  expected: { readonly logId: string; readonly atMs: number; readonly actor?: string; readonly capability?: string; readonly maxAgeMs?: number; readonly minIssuedAtMs?: number },
): Promise<boolean> {
  if (!/^[0-9a-f]{64}$/u.test(issuerPublicKeyHex) || !/^[0-9a-f]{128}$/u.test(attestation.signature)) return false
  const p = attestation.payload
  if (p === null || typeof p !== 'object' || p.logId !== expected.logId) return false
  if (expected.actor !== undefined && p.publicKey !== expected.actor) return false
  if (expected.capability !== undefined && (!Array.isArray(p.capabilities) || !p.capabilities.includes(expected.capability))) return false
  const maxAge = expected.maxAgeMs ?? CAPABILITY_ATTESTATION_DEFAULT_MAX_AGE_MS
  if (!Number.isSafeInteger(p.expiresAtMs) || !(p.expiresAtMs > expected.atMs)) return false
  if (!Number.isSafeInteger(p.issuedAt) || p.issuedAt <= 0 || !(p.issuedAt < p.expiresAtMs)) return false
  if (expected.minIssuedAtMs !== undefined && p.issuedAt < expected.minIssuedAtMs) return false
  if (expected.atMs < p.issuedAt - HOST_ATTESTATION_SKEW_MS || expected.atMs > p.issuedAt + maxAge) return false
  let msg: Uint8Array
  try { msg = capabilityAttestationMessage(p) } catch { return false }
  return verifyEd25519(hexToBytes(issuerPublicKeyHex), msg, hexToBytes(attestation.signature))
}

/** Verify a signed CBOR record (helper re-exported for host/client consumers). */
export { signRecord, verifyRecord, recordDigest, type Signed }
