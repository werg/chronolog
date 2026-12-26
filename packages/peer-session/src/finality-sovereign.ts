/**
 * Sovereign domain finality policies and deterministic verifiers for `optimistic` (challenge-window
 * + dispute watch) and `zk-validity` (hash-based STARK proof verifier in the log's `'proof'`
 * registry + public-input commitment check), per `docs/SOVEREIGN_DOMAINS.md` §3.
 *
 * Strictly post-quantum:
 * - ML-DSA-65 signatures (FIPS 204, 1952-byte keys, 3309-byte signatures)
 * - SHA-256 commitments over deterministic canonical CBOR
 * - Hash-based STARK proof systems only (no trusted setup, zero elliptic-curve SNARKs / Groth16)
 *
 * Every verifier preserves Chronolog Principle 5 invariants:
 * - final cuts are strictly monotone and never move backwards;
 * - refuted or invalid evidence never advances finality;
 * - finalized heights and cuts are never reverted by late disputes.
 */
import { assertKnownOptions, bytesToHex, concatBytes, hexToBytes, optionKeys, sha256Sync, utf8 } from '@chronolog/canonical'
import { signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import { encodeKernelCbor } from '@chronolog/kernel'
import { MAX_SETTLEMENT_WEIGHT, type SettlementKey } from './log-anchors.js'
import { REGISTRY_NAME, registryEntryAt, type RegistrySegment } from './program-registry.js'
import { MAX_SEQUENCE_MEMBERS, type MemberSignature } from './settled-sequence.js'

const HEX_KEY = /^[0-9a-f]{3904}$/u
const HEX_HASH = /^[0-9a-f]{64}$/u
const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/u
const STATE_FORMAT = /^[a-z0-9][a-z0-9._/-]{0,31}$/u
const SIGNATURE_BYTES = 3309
const YEAR_MS = 365 * 86_400_000
const MAX_WATCHERS = 256
const MAX_TIME_MS = 1e15

export const OPTIMISTIC_FINALITY_PROFILE = 'finality-verifier-v1/optimistic'
export const ZK_VALIDITY_FINALITY_PROFILE = 'finality-verifier-v1/zk-validity'

export const DEFAULT_OPTIMISTIC_TIMING = Object.freeze({
  askMs: 600_000,
  maxFutureSkewMs: 60_000,
})

/** Default and hard cap for a ZK validity proof's byte length. */
export const DEFAULT_MAX_ZK_PROOF_BYTES = 4 * 1024 * 1024
export const MAX_ZK_PROOF_BYTES = 16 * 1024 * 1024

/** Strictly post-quantum, hash-based STARK proof systems allowed for `zk-validity` domains. */
export type PqStarkProofSystem = 'plonky3-blake3-stark' | 'risc0-stark' | 'sp1-stark' | 'hash-stark'

export const PQ_STARK_PROOF_SYSTEMS: readonly PqStarkProofSystem[] = Object.freeze([
  'plonky3-blake3-stark',
  'risc0-stark',
  'sp1-stark',
  'hash-stark',
])

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Uint8Array) && !(v instanceof Map)

const isTimeMs = (v: unknown): v is number =>
  typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v < MAX_TIME_MS

export interface SovereignMember {
  readonly key: string
  readonly weight: number
}

const canonicalKey = (m: SettlementKey): SettlementKey =>
  typeof m !== 'string' && m?.weight === 1 ? m.key : m

function parseWeightedMembers(raw: unknown, label: string): { readonly members: readonly SovereignMember[]; readonly totalWeight: number } | string {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_SEQUENCE_MEMBERS) {
    return `${label} must list 1 to ${MAX_SEQUENCE_MEMBERS} members`
  }
  const seen = new Set<string>()
  const members: SovereignMember[] = []
  let totalWeight = 0
  for (const item of raw as unknown[]) {
    const key = typeof item === 'string' ? item : isPlainObject(item) ? item['key'] : undefined
    const weight = typeof item === 'string' ? 1 : isPlainObject(item) ? item['weight'] : undefined
    if (typeof key !== 'string' || !HEX_KEY.test(key)) {
      return `${label} must contain ML-DSA-65 public keys (3904 hex chars) or { key, weight }`
    }
    if (typeof item !== 'string' && (!isPlainObject(item) || Object.keys(item).length !== 2 || typeof weight !== 'number' || !Number.isSafeInteger(weight) || weight < 2)) {
      return `weighted ${label} entries must be { key, weight } with integer weight >= 2`
    }
    if (seen.has(key)) return `${label} must be distinct`
    seen.add(key)
    const w = weight as number
    totalWeight += w
    members.push({ key, weight: w })
  }
  if (totalWeight > MAX_SETTLEMENT_WEIGHT) {
    return `${label} may weigh at most ${MAX_SETTLEMENT_WEIGHT} together`
  }
  return { members, totalWeight }
}

// ============================================================================
// 1. Optimistic Finality (challenge window `askMs` + dispute watch)
// ============================================================================

/** Domain finality policy where assertions finalize after an unchallenged `askMs` dispute window. */
export interface OptimisticPolicy {
  readonly kind: 'optimistic'
  /** ML-DSA-65 public keys (hex) or `{ key, weight }` authorized to post state assertions. */
  readonly proposers: readonly SettlementKey[]
  /** Minimum proposer weight required for a valid assertion. */
  readonly quorum: number
  /** Challenge window duration in milliseconds during which a valid dispute refutes an assertion. */
  readonly askMs: number
  /** Optional allowlist of ML-DSA-65 watcher keys (hex); omitted means permissionless dispute watching. */
  readonly watchers?: readonly string[]
  /** Optional application state format name (`SequencePolicy.stateBefore` grammar). */
  readonly stateFormat?: string
  /** Maximum future clock skew tolerated for incoming assertions (ms). */
  readonly maxFutureSkewMs: number
}

export type OptimisticPolicyOptions = Partial<Pick<OptimisticPolicy, 'quorum' | 'askMs' | 'watchers' | 'stateFormat' | 'maxFutureSkewMs'>>

const OPTIMISTIC_OPTIONS = optionKeys<OptimisticPolicyOptions>()(['quorum', 'askMs', 'watchers', 'stateFormat', 'maxFutureSkewMs'])
const OPTIMISTIC_FIELDS = ['kind', 'proposers', 'quorum', 'askMs', 'watchers', 'stateFormat', 'maxFutureSkewMs'] as const

export function isOptimisticPolicy(policy: unknown): policy is OptimisticPolicy {
  return isPlainObject(policy) && policy['kind'] === 'optimistic'
}

export function optimisticProposers(policy: OptimisticPolicy): readonly SovereignMember[] {
  return policy.proposers.map(m => typeof m === 'string' ? { key: m, weight: 1 } : m)
}

/** Why `policy` is not a canonical `OptimisticPolicy`, or null. */
export function optimisticPolicyProblem(policy: unknown): string | null {
  if (!isPlainObject(policy)) return 'malformed policy'
  if (Object.keys(policy).some(k => !(OPTIMISTIC_FIELDS as readonly string[]).includes(k))) return 'malformed policy'
  if (policy['kind'] !== 'optimistic') return 'kind must be optimistic'
  const parsed = parseWeightedMembers(policy['proposers'], 'proposers')
  if (typeof parsed === 'string') return parsed
  const quorum = policy['quorum']
  if (typeof quorum !== 'number' || !Number.isSafeInteger(quorum) || quorum < 1 || quorum > parsed.totalWeight) {
    return `quorum must be an integer in 1..${parsed.totalWeight}`
  }
  const askMs = policy['askMs']
  if (typeof askMs !== 'number' || !Number.isSafeInteger(askMs) || askMs < 1 || askMs > YEAR_MS) {
    return 'askMs must be a positive integer of at most a year'
  }
  const maxFutureSkewMs = policy['maxFutureSkewMs']
  if (typeof maxFutureSkewMs !== 'number' || !Number.isSafeInteger(maxFutureSkewMs) || maxFutureSkewMs < 0 || maxFutureSkewMs > YEAR_MS) {
    return 'maxFutureSkewMs must be a non-negative integer of at most a year'
  }
  if ('watchers' in policy) {
    const watchers = policy['watchers']
    if (!Array.isArray(watchers) || watchers.length === 0 || watchers.length > MAX_WATCHERS) {
      return `watchers must be a non-empty list of at most ${MAX_WATCHERS} ML-DSA-65 public keys`
    }
    const seen = new Set<string>()
    for (const w of watchers as unknown[]) {
      if (typeof w !== 'string' || !HEX_KEY.test(w)) return 'watchers must be ML-DSA-65 public keys (hex)'
      if (seen.has(w)) return 'watchers must be distinct'
      seen.add(w)
    }
  }
  if ('stateFormat' in policy && (typeof policy['stateFormat'] !== 'string' || !STATE_FORMAT.test(policy['stateFormat']))) {
    return `stateFormat must match ${STATE_FORMAT}`
  }
  return null
}

/** Construct and validate a canonical `OptimisticPolicy`. */
export function optimisticPolicy(proposers: readonly SettlementKey[], options: OptimisticPolicyOptions = {}): OptimisticPolicy {
  assertKnownOptions(options, OPTIMISTIC_OPTIONS, 'optimistic policy')
  const normalized = proposers.map(canonicalKey)
  const parsed = parseWeightedMembers(normalized, 'proposers')
  if (typeof parsed === 'string') throw new Error(`OPTIMISTIC_POLICY_INVALID: ${parsed}`)
  const defaultQuorum = parsed.members.length === 1 ? parsed.totalWeight : Math.floor(parsed.totalWeight / 2) + 1
  const policy: OptimisticPolicy = {
    kind: 'optimistic',
    proposers: normalized,
    quorum: options.quorum ?? defaultQuorum,
    askMs: options.askMs ?? DEFAULT_OPTIMISTIC_TIMING.askMs,
    maxFutureSkewMs: options.maxFutureSkewMs ?? DEFAULT_OPTIMISTIC_TIMING.maxFutureSkewMs,
    ...(options.watchers !== undefined ? { watchers: [...options.watchers] } : {}),
    ...(options.stateFormat !== undefined ? { stateFormat: options.stateFormat } : {}),
  }
  const problem = optimisticPolicyProblem(policy)
  if (problem !== null) throw new Error(`OPTIMISTIC_POLICY_INVALID: ${problem}`)
  return policy
}

export interface OptimisticAssertionBody {
  readonly logId: string
  readonly domain: string
  readonly height: number
  readonly prev: string
  readonly throughMs: number
  readonly stateRoot: string
  readonly factsRoot: string
  readonly assertedAtMs: number
}

export interface OptimisticAssertion extends OptimisticAssertionBody {
  readonly v: 1
  readonly signatures: readonly MemberSignature[]
}

export type OptimisticFaultKind = 'invalid-transition' | 'equivocation' | 'invalid-facts-root'

export interface OptimisticDisputeBody {
  readonly logId: string
  readonly domain: string
  readonly height: number
  readonly assertionDigest: string
  readonly challengerKeyHex: string
  readonly disputedAtMs: number
  readonly faultKind: OptimisticFaultKind
  readonly evidenceHash: string
}

export interface OptimisticDispute extends OptimisticDisputeBody {
  readonly v: 1
  readonly evidenceBytes: Uint8Array
  readonly signature: Uint8Array
}

export function optimisticGenesisHead(logId: string, domain: string): string {
  return bytesToHex(sha256Sync(concatBytes(utf8('chronolog/optimistic-genesis/v1'), encodeKernelCbor([logId, domain]))))
}

export function optimisticAssertionDigest(body: OptimisticAssertionBody): string {
  return bytesToHex(sha256Sync(concatBytes(
    utf8('chronolog/optimistic-assertion/v1'),
    encodeKernelCbor([body.logId, body.domain, body.height, body.prev, body.throughMs, body.stateRoot, body.factsRoot, body.assertedAtMs]),
  )))
}

export function optimisticDisputeMessage(body: OptimisticDisputeBody): Uint8Array {
  return concatBytes(
    utf8('chronolog/optimistic-dispute/v1'),
    encodeKernelCbor([body.logId, body.domain, body.height, body.assertionDigest, body.challengerKeyHex, body.disputedAtMs, body.faultKind, body.evidenceHash]),
  )
}

/** Sign an optimistic assertion with one or more proposers' ML-DSA-65 seeds. */
export function signOptimisticAssertion(
  body: OptimisticAssertionBody,
  signers: readonly { readonly member: number; readonly signingSeed: Uint8Array }[],
): OptimisticAssertion {
  const digest = optimisticAssertionDigest(body)
  const msg = concatBytes(utf8('chronolog/optimistic-assertion-sig/v1'), hexToBytes(digest))
  const signatures: MemberSignature[] = [...signers]
    .sort((a, b) => a.member - b.member)
    .map(s => ({ member: s.member, signature: signMLDSA65Sync(s.signingSeed, msg) }))
  return { v: 1, ...body, signatures }
}

/** Verify an optimistic assertion's structure and proposer quorum ML-DSA-65 signatures. */
export function verifyOptimisticAssertion(policy: OptimisticPolicy, assertion: OptimisticAssertion): { readonly valid: true; readonly digest: string } | { readonly valid: false; readonly reason: string } {
  if (assertion.v !== 1) return { valid: false, reason: 'invalid version' }
  if (!HEX_HASH.test(assertion.logId) || assertion.domain.length === 0) return { valid: false, reason: 'invalid log or domain' }
  if (!Number.isSafeInteger(assertion.height) || assertion.height < 1) return { valid: false, reason: 'invalid height' }
  if (!HEX_HASH.test(assertion.prev) || !HEX_HASH.test(assertion.stateRoot) || !HEX_HASH.test(assertion.factsRoot)) return { valid: false, reason: 'invalid commitment hash' }
  if (!isTimeMs(assertion.throughMs) || !isTimeMs(assertion.assertedAtMs)) return { valid: false, reason: 'invalid timestamp' }

  const members = optimisticProposers(policy)
  const digest = optimisticAssertionDigest(assertion)
  const msg = concatBytes(utf8('chronolog/optimistic-assertion-sig/v1'), hexToBytes(digest))
  let weight = 0
  let lastMember = -1
  for (const sig of assertion.signatures) {
    if (!Number.isSafeInteger(sig.member) || sig.member <= lastMember || sig.member >= members.length) {
      return { valid: false, reason: 'member indices must be strictly ascending and in range' }
    }
    if (!(sig.signature instanceof Uint8Array) || sig.signature.length !== SIGNATURE_BYTES) {
      return { valid: false, reason: 'invalid signature size' }
    }
    lastMember = sig.member
    const member = members[sig.member]!
    if (!verifyMLDSA65Sync(hexToBytes(member.key), msg, sig.signature)) {
      return { valid: false, reason: `invalid ML-DSA-65 signature for proposer ${sig.member}` }
    }
    weight += member.weight
  }
  if (weight < policy.quorum) return { valid: false, reason: `insufficient proposer weight ${weight} < ${policy.quorum}` }
  return { valid: true, digest }
}

/** Sign an optimistic dispute challenge with the challenger's ML-DSA-65 seed. */
export function signOptimisticDispute(
  body: Omit<OptimisticDisputeBody, 'evidenceHash'>,
  evidenceBytes: Uint8Array,
  signingSeed: Uint8Array,
): OptimisticDispute {
  const evidenceHash = bytesToHex(sha256Sync(evidenceBytes))
  const fullBody: OptimisticDisputeBody = { ...body, evidenceHash }
  const signature = signMLDSA65Sync(signingSeed, optimisticDisputeMessage(fullBody))
  return { v: 1, ...fullBody, evidenceBytes, signature }
}

/** Verify an optimistic dispute's structure, watcher eligibility, evidence hash, and ML-DSA-65 signature. */
export function verifyOptimisticDispute(policy: OptimisticPolicy, dispute: OptimisticDispute): { readonly valid: true } | { readonly valid: false; readonly reason: string } {
  if (dispute.v !== 1) return { valid: false, reason: 'invalid version' }
  if (!HEX_HASH.test(dispute.logId) || dispute.domain.length === 0) return { valid: false, reason: 'invalid log or domain' }
  if (!Number.isSafeInteger(dispute.height) || dispute.height < 1) return { valid: false, reason: 'invalid height' }
  if (!HEX_HASH.test(dispute.assertionDigest) || !HEX_HASH.test(dispute.evidenceHash)) return { valid: false, reason: 'invalid hash' }
  if (!HEX_KEY.test(dispute.challengerKeyHex)) return { valid: false, reason: 'invalid challenger public key' }
  if (!isTimeMs(dispute.disputedAtMs)) return { valid: false, reason: 'invalid disputedAtMs' }
  if (policy.watchers !== undefined && !policy.watchers.includes(dispute.challengerKeyHex)) {
    return { valid: false, reason: 'challenger is not in watchers allowlist' }
  }
  if (!(dispute.evidenceBytes instanceof Uint8Array)) return { valid: false, reason: 'missing evidence bytes' }
  if (bytesToHex(sha256Sync(dispute.evidenceBytes)) !== dispute.evidenceHash) {
    return { valid: false, reason: 'evidence bytes do not match evidenceHash' }
  }
  if (!(dispute.signature instanceof Uint8Array) || dispute.signature.length !== SIGNATURE_BYTES) {
    return { valid: false, reason: 'invalid signature size' }
  }
  if (!verifyMLDSA65Sync(hexToBytes(dispute.challengerKeyHex), optimisticDisputeMessage(dispute), dispute.signature)) {
    return { valid: false, reason: 'invalid ML-DSA-65 dispute signature' }
  }
  return { valid: true }
}

export interface OptimisticFinalitySnapshot {
  readonly height: number
  readonly head: string
  readonly stateRoot: string | null
  readonly finalThroughMs: number | null
  readonly pendingCount: number
  readonly disputedHeights: readonly number[]
}

interface PendingAssertion {
  readonly assertion: OptimisticAssertion
  readonly digest: string
  readonly deadlineMs: number
  disputed: boolean
}

/**
 * Deterministic `optimistic` domain finality verifier: enforces challenge window (`askMs`),
 * dispute watch, equivocation detection, strict timestamp monotonicity, and Principle 5 finality
 * monotonicity (once finalized, a cut never moves back).
 */
export class OptimisticFinalityVerifier {
  readonly #logId: string
  readonly #domain: string
  readonly #policy: OptimisticPolicy
  readonly #verifyEvidence: (assertion: OptimisticAssertion, dispute: OptimisticDispute) => boolean
  readonly #pendingByHeight = new Map<number, PendingAssertion>()
  readonly #disputedHeights = new Set<number>()
  #height = 0
  #head: string
  #stateRoot: string | null = null
  #finalThroughMs: number | null = null

  constructor(options: {
    readonly logId: string
    readonly domain: string
    readonly policy: OptimisticPolicy
    /** Deterministic fraud-evidence predicate; defaults to accepting any signed non-empty dispute evidence. */
    readonly verifyDisputeEvidence?: (assertion: OptimisticAssertion, dispute: OptimisticDispute) => boolean
  }) {
    const problem = optimisticPolicyProblem(options.policy)
    if (problem !== null) throw new Error(`OPTIMISTIC_POLICY_INVALID: ${problem}`)
    this.#logId = options.logId
    this.#domain = options.domain
    this.#policy = options.policy
    this.#head = optimisticGenesisHead(options.logId, options.domain)
    this.#verifyEvidence = options.verifyDisputeEvidence ?? ((_a, d) => d.evidenceBytes.length > 0)
  }

  snapshot(): OptimisticFinalitySnapshot {
    return {
      height: this.#height,
      head: this.#head,
      stateRoot: this.#stateRoot,
      finalThroughMs: this.#finalThroughMs,
      pendingCount: this.#pendingByHeight.size,
      disputedHeights: [...this.#disputedHeights].sort((a, b) => a - b),
    }
  }

  /** Submit a signed proposer assertion; rejects invalid signatures, future skew, or conflicting heights. */
  submitAssertion(assertion: OptimisticAssertion, nowMs: number): { readonly accepted: true; readonly digest: string; readonly deadlineMs: number } | { readonly accepted: false; readonly reason: string } {
    if (assertion.logId !== this.#logId || assertion.domain !== this.#domain) {
      return { accepted: false, reason: 'assertion belongs to another log or domain' }
    }
    const check = verifyOptimisticAssertion(this.#policy, assertion)
    if (!check.valid) return { accepted: false, reason: check.reason }
    if (assertion.assertedAtMs > nowMs + this.#policy.maxFutureSkewMs) {
      return { accepted: false, reason: 'assertion timestamp exceeds maxFutureSkewMs' }
    }
    if (assertion.height <= this.#height) {
      return { accepted: false, reason: `height ${assertion.height} is already finalized` }
    }
    const existing = this.#pendingByHeight.get(assertion.height)
    if (existing !== undefined) {
      if (existing.digest === check.digest) {
        return { accepted: true, digest: check.digest, deadlineMs: existing.deadlineMs }
      }
      // Equivocation: two valid signed assertions at the same height halt finality at that height.
      existing.disputed = true
      this.#disputedHeights.add(assertion.height)
      return { accepted: false, reason: `equivocation detected at height ${assertion.height}` }
    }
    const prevEntry = assertion.height === this.#height + 1
      ? { head: this.#head, throughMs: this.#finalThroughMs ?? Number.NEGATIVE_INFINITY }
      : (() => {
          const p = this.#pendingByHeight.get(assertion.height - 1)
          return p === undefined || p.disputed ? null : { head: p.digest, throughMs: p.assertion.throughMs }
        })()
    if (prevEntry === null) return { accepted: false, reason: `missing parent height ${assertion.height - 1}` }
    if (assertion.prev !== prevEntry.head) return { accepted: false, reason: 'prev digest mismatch' }
    if (assertion.throughMs <= prevEntry.throughMs) return { accepted: false, reason: 'throughMs must be strictly greater than parent' }

    const deadlineMs = assertion.assertedAtMs + this.#policy.askMs
    this.#pendingByHeight.set(assertion.height, {
      assertion,
      digest: check.digest,
      deadlineMs,
      disputed: false,
    })
    return { accepted: true, digest: check.digest, deadlineMs }
  }

  /** Submit a watcher dispute; a valid dispute within `askMs` permanently blocks finality for that height. */
  submitDispute(dispute: OptimisticDispute): { readonly accepted: true } | { readonly accepted: false; readonly reason: string } {
    if (dispute.logId !== this.#logId || dispute.domain !== this.#domain) {
      return { accepted: false, reason: 'dispute belongs to another log or domain' }
    }
    const check = verifyOptimisticDispute(this.#policy, dispute)
    if (!check.valid) return { accepted: false, reason: check.reason }
    if (dispute.height <= this.#height) {
      return { accepted: false, reason: 'cannot dispute an already finalized height' }
    }
    const pending = this.#pendingByHeight.get(dispute.height)
    if (pending === undefined || pending.digest !== dispute.assertionDigest) {
      return { accepted: false, reason: 'no matching pending assertion' }
    }
    if (dispute.disputedAtMs > pending.deadlineMs) {
      return { accepted: false, reason: 'dispute arrived after challenge window closed' }
    }
    if (!this.#verifyEvidence(pending.assertion, dispute)) {
      return { accepted: false, reason: 'dispute evidence did not prove fault' }
    }
    pending.disputed = true
    this.#disputedHeights.add(dispute.height)
    return { accepted: true }
  }

  /** Advance finality through all consecutive unchallenged pending assertions whose `askMs` window elapsed by `nowMs`. */
  advance(nowMs: number): OptimisticFinalitySnapshot {
    for (;;) {
      const nextHeight = this.#height + 1
      const pending = this.#pendingByHeight.get(nextHeight)
      if (pending === undefined || pending.disputed) break
      if (nowMs < pending.deadlineMs) break
      if (pending.assertion.prev !== this.#head) break
      if (this.#finalThroughMs !== null && pending.assertion.throughMs <= this.#finalThroughMs) break
      this.#height = nextHeight
      this.#head = pending.digest
      this.#stateRoot = pending.assertion.stateRoot
      this.#finalThroughMs = pending.assertion.throughMs
      this.#pendingByHeight.delete(nextHeight)
    }
    return this.snapshot()
  }
}

// ============================================================================
// 2. ZK-Validity Finality (hash-based STARK verifier in `'proof'` registry)
// ============================================================================

/** Domain finality policy backed by a pinned hash-based STARK verifier in the log's `'proof'` registry. */
export interface ZkValidityPolicy {
  readonly kind: 'zk-validity'
  /** Name of the verifier entry in the log's `'proof'` registry (e.g. `'zk-shown'`, `'risc0'`). */
  readonly verifierName: string
  /** Pinned CAS ref (`cas:sha256-<64hex>`) of the hash-based STARK verifier program. */
  readonly verifierRef: string
  /** Strictly post-quantum hash-based STARK proof system (zero classical SNARKs / Groth16). */
  readonly proofSystem: PqStarkProofSystem
  /** Optional pinned guest/program commitment (64 lowercase hex) every validity proof must attest. */
  readonly programCommitment?: string
  /** Optional application state format name (`SequencePolicy.stateBefore` grammar). */
  readonly stateFormat?: string
  /** Maximum proof payload length in bytes (bounded verification cap). */
  readonly maxProofBytes: number
}

export interface ZkValidityPolicyOptions {
  readonly verifierName: string
  readonly verifierRef: string
  readonly proofSystem: PqStarkProofSystem
  readonly programCommitment?: string
  readonly stateFormat?: string
  readonly maxProofBytes?: number
}

const ZK_VALIDITY_OPTIONS = optionKeys<ZkValidityPolicyOptions>()(['verifierName', 'verifierRef', 'proofSystem', 'programCommitment', 'stateFormat', 'maxProofBytes'])
const ZK_VALIDITY_FIELDS = ['kind', 'verifierName', 'verifierRef', 'proofSystem', 'programCommitment', 'stateFormat', 'maxProofBytes'] as const

export function isZkValidityPolicy(policy: unknown): policy is ZkValidityPolicy {
  return isPlainObject(policy) && policy['kind'] === 'zk-validity'
}

/** Why `policy` is not a canonical post-quantum `ZkValidityPolicy`, or null. */
export function zkValidityPolicyProblem(policy: unknown): string | null {
  if (!isPlainObject(policy)) return 'malformed policy'
  if (Object.keys(policy).some(k => !(ZK_VALIDITY_FIELDS as readonly string[]).includes(k))) return 'malformed policy'
  if (policy['kind'] !== 'zk-validity') return 'kind must be zk-validity'
  if (typeof policy['verifierName'] !== 'string' || !REGISTRY_NAME.test(policy['verifierName'])) {
    return 'verifierName must be a valid proof registry name'
  }
  if (typeof policy['verifierRef'] !== 'string' || !CAS_REF.test(policy['verifierRef'])) {
    return 'verifierRef must be a canonical cas:sha256-<64hex> reference'
  }
  if (!PQ_STARK_PROOF_SYSTEMS.includes(policy['proofSystem'] as PqStarkProofSystem)) {
    return `proofSystem must be a post-quantum hash-based STARK (${PQ_STARK_PROOF_SYSTEMS.join(', ')})`
  }
  if ('programCommitment' in policy && (typeof policy['programCommitment'] !== 'string' || !HEX_HASH.test(policy['programCommitment']))) {
    return 'programCommitment must be a 64-character lowercase hex digest'
  }
  if ('stateFormat' in policy && (typeof policy['stateFormat'] !== 'string' || !STATE_FORMAT.test(policy['stateFormat']))) {
    return `stateFormat must match ${STATE_FORMAT}`
  }
  const maxProofBytes = policy['maxProofBytes']
  if (typeof maxProofBytes !== 'number' || !Number.isSafeInteger(maxProofBytes) || maxProofBytes < 1 || maxProofBytes > MAX_ZK_PROOF_BYTES) {
    return `maxProofBytes must be an integer in 1..${MAX_ZK_PROOF_BYTES}`
  }
  return null
}

/** Construct and validate a strictly post-quantum `ZkValidityPolicy`. */
export function zkValidityPolicy(options: ZkValidityPolicyOptions): ZkValidityPolicy {
  assertKnownOptions(options, ZK_VALIDITY_OPTIONS, 'zk-validity policy')
  const policy: ZkValidityPolicy = {
    kind: 'zk-validity',
    verifierName: options.verifierName,
    verifierRef: options.verifierRef,
    proofSystem: options.proofSystem,
    maxProofBytes: options.maxProofBytes ?? DEFAULT_MAX_ZK_PROOF_BYTES,
    ...(options.programCommitment !== undefined ? { programCommitment: options.programCommitment } : {}),
    ...(options.stateFormat !== undefined ? { stateFormat: options.stateFormat } : {}),
  }
  const problem = zkValidityPolicyProblem(policy)
  if (problem !== null) throw new Error(`ZK_VALIDITY_POLICY_INVALID: ${problem}`)
  return policy
}

/** Public inputs attested by a `zk-validity` STARK proof. */
export interface ZkValidityPublicInputs {
  readonly logId: string
  readonly domain: string
  readonly height: number
  readonly prevStateRoot: string
  readonly nextStateRoot: string
  readonly throughMs: number
  readonly authorityMs: number
  readonly factsRoot: string
  readonly programCommitment: string
}

/** A hash-based STARK validity proof submitted to finalize a domain state transition. */
export interface ZkValidityProof {
  readonly v: 1
  readonly verifierName: string
  readonly verifierRef: string
  readonly proofSystem: PqStarkProofSystem
  readonly publicInputs: ZkValidityPublicInputs
  /** SHA-256 commitment over `publicInputs` (`zkValidityPublicInputsCommitment`). */
  readonly publicInputsHash: string
  readonly proofBytes: Uint8Array
}

/** Deterministic SHA-256 commitment over `ZkValidityPublicInputs`. */
export function zkValidityPublicInputsCommitment(inputs: ZkValidityPublicInputs): string {
  return bytesToHex(sha256Sync(concatBytes(
    utf8('chronolog/zk-validity-public-inputs/v1'),
    encodeKernelCbor([
      inputs.logId,
      inputs.domain,
      inputs.height,
      inputs.prevStateRoot,
      inputs.nextStateRoot,
      inputs.throughMs,
      inputs.authorityMs,
      inputs.factsRoot,
      inputs.programCommitment,
    ]),
  )))
}

/** Resolve and validate `policy.verifierName` in the log's `'proof'` registry at `position`. */
export function resolveZkValidityRegistryEntry(
  policy: ZkValidityPolicy,
  registry: ReadonlyMap<string, readonly RegistrySegment[]>,
  position: number,
): { readonly ok: true; readonly entry: Omit<RegistrySegment, 'from'> } | { readonly ok: false; readonly reason: string } {
  const entry = registryEntryAt(registry, policy.verifierName, position)
  if (entry === undefined) return { ok: false, reason: `REGISTRY_NAME_UNKNOWN: ${policy.verifierName}` }
  if (entry.registry !== 'proof') return { ok: false, reason: `ZK_VERIFIER_WRONG_REGISTRY: ${policy.verifierName} is ${entry.registry}, not proof` }
  if (entry.ref !== policy.verifierRef) return { ok: false, reason: `ZK_VERIFIER_REF_MISMATCH: registry holds ${entry.ref}, policy pins ${policy.verifierRef}` }
  return { ok: true, entry }
}

/** Pinned hash-based STARK verifier callback invoked by `ZkValidityFinalityVerifier`. */
export type ZkStarkProofChecker = (call: {
  readonly verifierRef: string
  readonly proofSystem: PqStarkProofSystem
  readonly publicInputsHash: string
  readonly publicInputs: ZkValidityPublicInputs
  readonly proofBytes: Uint8Array
}) => boolean

export interface ZkValidityFinalitySnapshot {
  readonly height: number
  readonly stateRoot: string
  readonly finalThroughMs: number | null
  readonly lastProofCommitment: string | null
}

/**
 * Deterministic `zk-validity` domain finality verifier: verifies `'proof'` registry pinning,
 * SHA-256 public-input commitment, sequential state transition continuity, strict timestamp
 * monotonicity, and the pinned hash-based STARK verifier check.
 */
export class ZkValidityFinalityVerifier {
  readonly #logId: string
  readonly #domain: string
  readonly #policy: ZkValidityPolicy
  readonly #registry: ReadonlyMap<string, readonly RegistrySegment[]>
  readonly #verifyStark: ZkStarkProofChecker
  #height = 0
  #stateRoot: string
  #finalThroughMs: number | null = null
  #lastProofCommitment: string | null = null

  constructor(options: {
    readonly logId: string
    readonly domain: string
    readonly initialStateRoot: string
    readonly policy: ZkValidityPolicy
    readonly registry: ReadonlyMap<string, readonly RegistrySegment[]>
    readonly verifyStark: ZkStarkProofChecker
  }) {
    const problem = zkValidityPolicyProblem(options.policy)
    if (problem !== null) throw new Error(`ZK_VALIDITY_POLICY_INVALID: ${problem}`)
    if (!HEX_HASH.test(options.initialStateRoot)) throw new Error('ZK_VALIDITY_INITIAL_ROOT_INVALID')
    this.#logId = options.logId
    this.#domain = options.domain
    this.#stateRoot = options.initialStateRoot
    this.#policy = options.policy
    this.#registry = options.registry
    this.#verifyStark = options.verifyStark
  }

  snapshot(): ZkValidityFinalitySnapshot {
    return {
      height: this.#height,
      stateRoot: this.#stateRoot,
      finalThroughMs: this.#finalThroughMs,
      lastProofCommitment: this.#lastProofCommitment,
    }
  }

  /** Verify a STARK validity proof and advance finality atomically if every check passes. */
  verifyAndAdvance(proof: ZkValidityProof): { readonly accepted: true; readonly snapshot: ZkValidityFinalitySnapshot } | { readonly accepted: false; readonly reason: string } {
    if (proof.v !== 1) return { accepted: false, reason: 'invalid version' }
    if (proof.verifierName !== this.#policy.verifierName || proof.verifierRef !== this.#policy.verifierRef || proof.proofSystem !== this.#policy.proofSystem) {
      return { accepted: false, reason: 'proof verifier binding does not match domain policy' }
    }
    if (!(proof.proofBytes instanceof Uint8Array) || proof.proofBytes.length === 0 || proof.proofBytes.length > this.#policy.maxProofBytes) {
      return { accepted: false, reason: 'proofBytes empty or exceeds maxProofBytes' }
    }
    const pub = proof.publicInputs
    if (pub.logId !== this.#logId || pub.domain !== this.#domain) {
      return { accepted: false, reason: 'publicInputs belong to another log or domain' }
    }
    if (!Number.isSafeInteger(pub.height) || pub.height !== this.#height + 1) {
      return { accepted: false, reason: `expected height ${this.#height + 1}, got ${pub.height}` }
    }
    if (!HEX_HASH.test(pub.prevStateRoot) || !HEX_HASH.test(pub.nextStateRoot) || !HEX_HASH.test(pub.factsRoot) || !HEX_HASH.test(pub.programCommitment)) {
      return { accepted: false, reason: 'malformed hash in publicInputs' }
    }
    if (!isTimeMs(pub.throughMs) || !isTimeMs(pub.authorityMs)) {
      return { accepted: false, reason: 'malformed timestamp in publicInputs' }
    }
    if (pub.prevStateRoot !== this.#stateRoot) {
      return { accepted: false, reason: 'prevStateRoot does not match current finalized stateRoot' }
    }
    if (this.#finalThroughMs !== null && pub.throughMs <= this.#finalThroughMs) {
      return { accepted: false, reason: 'throughMs must strictly increase' }
    }
    if (this.#policy.programCommitment !== undefined && pub.programCommitment !== this.#policy.programCommitment) {
      return { accepted: false, reason: 'programCommitment does not match policy pin' }
    }
    const resolved = resolveZkValidityRegistryEntry(this.#policy, this.#registry, pub.authorityMs)
    if (!resolved.ok) return { accepted: false, reason: resolved.reason }

    const expectedCommitment = zkValidityPublicInputsCommitment(pub)
    if (proof.publicInputsHash !== expectedCommitment) {
      return { accepted: false, reason: 'publicInputsHash commitment mismatch' }
    }
    const ok = this.#verifyStark({
      verifierRef: resolved.entry.ref,
      proofSystem: this.#policy.proofSystem,
      publicInputsHash: expectedCommitment,
      publicInputs: pub,
      proofBytes: proof.proofBytes,
    })
    if (!ok) return { accepted: false, reason: 'STARK verifier rejected proof' }

    this.#height = pub.height
    this.#stateRoot = pub.nextStateRoot
    this.#finalThroughMs = pub.throughMs
    this.#lastProofCommitment = expectedCommitment
    return { accepted: true, snapshot: this.snapshot() }
  }
}

// ============================================================================
// 3. Unified Sovereign Finality Policy Helpers & Dispatch
// ============================================================================

export type SovereignFinalityPolicy = OptimisticPolicy | ZkValidityPolicy

export interface SovereignFinalityBinding {
  readonly verifier: string
  readonly profile: string
  readonly policy: SovereignFinalityPolicy
}

export function isSovereignFinalityPolicy(policy: unknown): policy is SovereignFinalityPolicy {
  return isOptimisticPolicy(policy) || isZkValidityPolicy(policy)
}

export function sovereignFinalityPolicyProblem(policy: unknown): string | null {
  if (isOptimisticPolicy(policy)) return optimisticPolicyProblem(policy)
  if (isZkValidityPolicy(policy)) return zkValidityPolicyProblem(policy)
  return 'policy kind must be optimistic or zk-validity'
}

/** Build the canonical binding record for an `optimistic` or `zk-validity` domain finality policy. */
export function sovereignFinalityBinding(policy: SovereignFinalityPolicy): SovereignFinalityBinding {
  const problem = sovereignFinalityPolicyProblem(policy)
  if (problem !== null) throw new Error(`SOVEREIGN_FINALITY_POLICY_INVALID: ${problem}`)
  if (policy.kind === 'optimistic') {
    return { verifier: 'optimistic', profile: OPTIMISTIC_FINALITY_PROFILE, policy }
  }
  return { verifier: policy.verifierName, profile: ZK_VALIDITY_FINALITY_PROFILE, policy }
}
