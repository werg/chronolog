/**
 * Chronolog Membership Roll verifiers, log-signed heads (`LogRollHead` / `LogRollAnchor` /
 * `RollHeadTracker`), Named seat proofs, zero-leak `PublicSeatsBundle` witness opening, and
 * non-revocation proofs over the `chronolog/roll` Chronolog domain program.
 *
 * Replaces the legacy single-signer `MembershipRoll` / `RollPoint` / `RollLogEntry` JSON paths:
 * every Roll state root is verified directly from the Roll log's own genesis, signer-step chain,
 * and committee ML-DSA-65 root votes (`@chronolog/state-tree/shown` + `@chronolog/state-tree/check`).
 */
import {
  encodeUnnamed,
  endMinute,
  endMs,
  MINUTE,
  NO_END,
  onSignIn,
  type UnnamedSeat,
} from '@chronolog/authority/seats'
import {
  blake3Key,
  blake3Keyed,
  blake3Sync,
  bytesToHex,
  concatBytes,
  equalBytes,
  hexToBytes,
  NO_STEP,
  sameStep,
  utf8,
  type Path,
  type StepName,
} from '@chronolog/canonical'
import {
  decodeKernelCbor,
  encodeKernelCbor,
  idOfKey,
  isZkShownProof,
  keysBeside,
  readShown,
  shownPart,
  type EntryPart,
  type ShownRows,
  type SourceOf,
  type WholeKey,
} from '@chronolog/kernel'
import { Tree } from '@chronolog/state-tree'
import { check, checkAll, seated, type SeatBinding } from '@chronolog/state-tree/check'
import type { HeldRight } from '@chronolog/state-tree/rights'
import {
  firstRecord,
  readWord,
  ShownError,
  ShownKeyMissing,
  takeWord,
  type SourceRecord,
  type SourceRule,
  type Word,
} from '@chronolog/state-tree/shown'
import { extractSeatsListWitness, seatsMerkleSummary, type SeatsListWitness } from '@chronolog/state-tree/witnesses'

/** Well-known cohorts in the Membership Roll. */
export const COHORT_VERIFIED_HUMAN = 0
export const COHORT_CURRENT_MEMBER = 1
export const COHORT_STANDING = 2
export const COHORT_AGENT = 3
/** Composite timed cohort active iff verified human, not an agent, not revoked, and currently paid. */
export const COHORT_VOTING_MEMBER = 4

/** Standard audiences declared on the Membership Roll. */
export const AUDIENCE_ADMITTED = 'admitted'
export const AUDIENCE_CURRENT_MEMBER = 'current_member'
export const AUDIENCE_STANDING = 'standing'
export const AUDIENCE_VOTING_MEMBER = 'voting_member'

/** Grace window (14 days in minutes) before a paid-membership lapse resets continuous membership tenure. */
export const GRACE_WINDOW_MIN = 14 * 24 * 60

/** Default domain hosting the `chronolog/roll` topic. */
export const DEFAULT_ROLL_DOMAIN = '/'
/** Default topic name bound to `chronolog/roll`. */
export const DEFAULT_ROLL_TOPIC = 'roll'
/** Default aligned cadence (6 hours) for batched rotations and revocations. */
export const DEFAULT_ROLL_BATCH_CADENCE_MS = 6 * 60 * 60 * 1000
/** Default minimum queued rotations + revocations per batch (prevents anonymity-set-of-1 flushes). */
export const DEFAULT_ROLL_MIN_BATCH_SIZE = 2
/** Maximum clock skew tolerated on a Roll head's `throughMs` and `authorityMs`. */
export const ROLL_HEAD_CLOCK_SKEW_MS = 5 * MINUTE

/** The cohort that an audience is made of. */
export const AUDIENCE_COHORTS = {
  [AUDIENCE_ADMITTED]: COHORT_VERIFIED_HUMAN,
  [AUDIENCE_CURRENT_MEMBER]: COHORT_CURRENT_MEMBER,
  [AUDIENCE_STANDING]: COHORT_STANDING,
  [AUDIENCE_VOTING_MEMBER]: COHORT_VOTING_MEMBER,
} as const

export const AUDIENCES = [
  AUDIENCE_ADMITTED,
  AUDIENCE_CURRENT_MEMBER,
  AUDIENCE_STANDING,
  AUDIENCE_VOTING_MEMBER,
] as const

const ROLL_SUBJECT_KEY = /* @__PURE__ */ blake3Key(blake3Sync(utf8('chronolog/roll-subject/v1')))
const ROLL_HANDLE_KEY = /* @__PURE__ */ blake3Key(blake3Sync(utf8('chronolog/roll-handle/v1')))
const ROLL_PAYMENT_KEY = /* @__PURE__ */ blake3Key(blake3Sync(utf8('chronolog/roll-payment/v1')))
const TREE_KEY_TOP = /* @__PURE__ */ blake3Key(blake3Sync(utf8('chronolog/state-tree/v1/top')))
const TREE_KEY_RECORD = /* @__PURE__ */ blake3Key(blake3Sync(utf8('chronolog/state-tree/v1/record')))
const TREE_KEY_LIST_INNER = /* @__PURE__ */ blake3Key(blake3Sync(utf8('chronolog/state-tree/v1/list-inner')))
const TREE_KEY_SEAT_SELF = /* @__PURE__ */ blake3Key(blake3Sync(utf8('chronolog/state-tree/v1/seat-self')))

const ZERO_BYTES_32 = new Uint8Array(32)
const ZERO_HASH_HEX = '0'.repeat(64)
const HEX_32_RE = /^[0-9a-f]{64}$/u
const HEX_64_RE = /^[0-9a-f]{128}$/u
const LOWER_HEX_RE = /^(?:[0-9a-f]{2})*$/u
const MAX_SHOWN_KEYS = 256
const MAX_TRACKED_EPOCHS = 128
const MAX_SEATS_U32 = 0xffff_ffff

function hashTop(innerRoot: Uint8Array, kind: 1 | 2, count: number): Uint8Array {
  const block = new Uint8Array(64)
  block.set(innerRoot, 0)
  block[32] = kind
  const view = new DataView(block.buffer)
  view.setUint32(33, count >>> 0, true)
  view.setUint32(37, Math.floor(count / 2 ** 32), true)
  return blake3Keyed(TREE_KEY_TOP, block)
}

function hashRecord(record64: Uint8Array): Uint8Array {
  return blake3Keyed(TREE_KEY_RECORD, record64)
}

function hashListInner(left: Uint8Array, right: Uint8Array): Uint8Array {
  const block = new Uint8Array(64)
  block.set(left, 0)
  block.set(right, 32)
  return blake3Keyed(TREE_KEY_LIST_INNER, block)
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isNonNegativeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

function isArrayValue(value: unknown): boolean {
  return Array.isArray(value)
}

/** Salted 32-byte commitment to an account id stored in a seat's `subject` slot (keeps account id off the Roll). */
export function rollSubjectCommitment(accountId: string, salt: Uint8Array): Uint8Array {
  if (typeof accountId !== 'string' || accountId.length === 0) {
    throw new Error('ROLL_SUBJECT: accountId must be a non-empty string')
  }
  if (!(salt instanceof Uint8Array) || salt.length !== 32) {
    throw new Error('ROLL_SUBJECT: salt must be 32 bytes')
  }
  return blake3Keyed(ROLL_SUBJECT_KEY, concatBytes(salt, utf8(accountId)))
}

/** Salted 32-byte commitment to a handle stored in a seat's optional `handle` slot (keeps handle off the Roll). */
export function rollHandleCommitment(handle: string, salt: Uint8Array): Uint8Array {
  if (typeof handle !== 'string' || handle.length === 0) {
    throw new Error('ROLL_HANDLE: handle must be a non-empty string')
  }
  if (!(salt instanceof Uint8Array) || salt.length !== 32) {
    throw new Error('ROLL_HANDLE: salt must be 32 bytes')
  }
  return blake3Keyed(ROLL_HANDLE_KEY, concatBytes(salt, utf8(handle)))
}

/** Salted 32-byte commitment to an external payment reference (keeps billing/Stripe IDs off the public Roll). */
export function rollPaymentCommitment(paymentId: string, salt: Uint8Array): Uint8Array {
  if (typeof paymentId !== 'string' || paymentId.length === 0) {
    throw new Error('ROLL_PAYMENT: paymentId must be a non-empty string')
  }
  if (!(salt instanceof Uint8Array) || salt.length !== 32) {
    throw new Error('ROLL_PAYMENT: salt must be 32 bytes')
  }
  return blake3Keyed(ROLL_PAYMENT_KEY, concatBytes(salt, utf8(paymentId)))
}

/**
 * Trust anchor identifying the Membership Roll Chronolog log (replaces `trustedRollSignerPublicKeyHex`).
 * Verifiers trust ONLY the log's genesis identity (`rollLogId`), its signer-step chain, and optional
 * additional quorum/signer constraints (`need`, `who`, `fromStep`, `stronger`).
 */
export interface LogRollAnchor {
  /** 64-hex Chronolog genesis log id of the Membership Roll. */
  readonly rollLogId: string
  /** Domain hosting the Roll topic (defaults to `'/'`). */
  readonly domain?: string
  /** Topic bound to `chronolog/roll` (defaults to `'roll'`). */
  readonly topic?: string
  /** Extra quorum fraction `(n, d)` required beyond the Roll log's own signer list (`weight * d > total * n`). */
  readonly need?: readonly [n: number, d: number] | null
  /** Optional list of signer keyIds (64-hex) that must participate (with `need`, or at least one if `need` is null). */
  readonly who?: readonly string[] | null
  /** What `RollHeadTracker` does if a stronger signer step supersedes an already seen step (defaults to `'stop'`). */
  readonly stronger?: 'follow' | 'stop'
  /** Optional checkpointed signer step to anchor verification from (defaults to genesis `NO_STEP`). */
  readonly fromStep?: StepName | null
}

/**
 * Log-signed Membership Roll head (replaces single-key `RollPoint`).
 * Carries one canonical Chronolog `shown` part + keys proving the Roll domain root, its genesis/signer-step
 * votes, the `head` counters, `revokedCommitments` map digest, and `export/<topic>/seats` list digest.
 */
export interface LogRollHead {
  readonly version: 2
  readonly rollLogId: string
  readonly domain: string
  readonly topic: string
  /** Lowercase hex of canonical Kernel CBOR `[shownPart(0, part), keys]`. */
  readonly shownHex: string
  /** Bare `seats` Merkle root (32-byte hex; lifted to depth 1 when `seatsCount === 1`, 32 zero bytes when 0). */
  readonly seatsRootHex: string
}

/** Cryptographically verified facts extracted from a `LogRollHead`. */
export interface VerifiedLogRollHead {
  readonly rollLogId: string
  readonly domain: string
  readonly topic: string
  readonly domainRootHex: string
  readonly domainRoot: Uint8Array
  readonly seatsRootHex: string
  readonly seatsRoot: Uint8Array
  readonly seatsDepth: number
  readonly seatsCount: number
  readonly revokedCommitmentsRootHex: string
  readonly revokedCount: number
  readonly audiencesRootHex: string
  readonly audienceLost: Readonly<Record<string, number>>
  readonly epoch: number
  readonly batchEpoch: number
  readonly minRotationBatchEpoch: number
  readonly placeMs: number
  readonly nextBatchAtMs: number
  readonly throughMs: number
  readonly authorityMs: number
  readonly step: StepName
  readonly weight: number
  readonly need: number
  readonly total: number
  readonly signers: readonly string[]
}

export interface VerifyLogRollHeadOptions {
  readonly nowMs?: number
  readonly minRollEpoch?: number
  readonly minRollBatchEpoch?: number
  readonly minRollThroughMs?: number
  readonly maxRollAgeMs?: number
  readonly tracker?: RollHeadTracker
}

export interface SerializedUnnamedSeat {
  readonly whoHex: string
  readonly cohorts: string
  readonly ending: string
  readonly end: number
  readonly secretSince: number
  readonly memberSince: number
}

/** Public seat entry containing ZERO PII (no accountId, no homeLogId, no device list). */
export interface PublicSeatEntry {
  readonly seat: number
  readonly record64Hex: string
  readonly unnamed: SerializedUnnamedSeat
}

/**
 * Cacheable, identical-for-all-users public Roll seats bundle backed by a log-signed `LogRollHead`.
 * Clients verify `head` against `LogRollAnchor` and derive Plonky3 Merkle witnesses 100% locally
 * with ZERO per-seat HTTP fetch (eliminating timing/seat correlation!).
 */
export interface PublicSeatsBundle {
  readonly version: 2
  readonly head: LogRollHead
  readonly seats: readonly PublicSeatEntry[]
}

/** Merkle proof against a log-signed `LogRollHead` that `commitmentHex` is NOT in `revokedCommitments`. */
export interface LogRollNonRevocationProof {
  readonly version: 1
  readonly head: LogRollHead
  readonly commitmentHex: string
  readonly proofHex: string
}

/** PII-free Roll member record stored on the `chronolog/roll` topic. */
export interface RollMemberRecord {
  readonly seat: number
  readonly subjectCommitmentHex: string
  readonly handleCommitmentHex: string | null
  readonly devices: readonly string[]
  readonly changingDigestHex: string | null
  readonly lastingDigestHex: string | null
  readonly seatCommitmentHex: string
  readonly verifiedHuman: boolean
  readonly paidUntilMs: number | null
  readonly standing: boolean
  readonly isAgent: boolean
  readonly secretSinceMin: number
  readonly continuousSinceMin: number
  readonly lastPaidEndMin: number
  readonly lastFactHex: string
  readonly revoked: boolean
  readonly rotationNonce: number
  readonly retiredChangingDigests: readonly string[]
  readonly retiredLastingDigests: readonly string[]
}

export interface RollBatchConfig {
  /** Aligned batch schedule cadence in ms (minimum 1000 ms; default 6 hours). */
  readonly cadenceMs?: number
  /** Minimum queued rotations + revocations required before `commit_batch` can settle (default 2). */
  readonly minBatchSize?: number
  /** Optional authority policy override (`word` for admin commands, `queueWord` for `queue_rotation`, `commitWord` for `commit_batch`). */
  readonly policy?: { readonly word?: string; readonly queueWord?: string; readonly commitWord?: string }
}

export interface RollBatchSummary {
  readonly batchEpoch: number
  readonly committedAtMs: number
  readonly scheduledForMs: number
  readonly totalApplied: number
}

export interface RollSeasonRecord {
  readonly seasonId: string
  readonly validUntilMs: number
  readonly closedAtMs: number
  readonly epoch: number
  readonly batchEpoch: number
}

/** Private binding material revealed bilaterally by a member (or issuer) to open a Named proof against a Roll seat. */
export interface NamedSeatBinding {
  readonly accountId: string
  readonly subjectSalt: Uint8Array
  readonly handle?: string | null
  readonly handleSalt?: Uint8Array | null
  readonly includeHandle?: boolean
}

export interface NamedSeatProofPayload {
  readonly seat: number
  readonly cohort: number
  readonly untilMinute: number
  readonly slotsHex: string
  readonly proofHex: string
  readonly accountId: string
  readonly subjectSaltHex: string
  readonly handle?: string | null
  readonly handleSaltHex?: string | null
  readonly handleAttested?: boolean
}

/** Named right verified against a log-signed `LogRollHead`. */
export interface VerifiedNamedRight extends HeldRight {
  readonly head: VerifiedLogRollHead
}

/** State-tree paths proven inside a `LogRollHead`'s `shownHex`. */
export function rollHeadRowPaths(topic: string, includeSeat0 = false): Path[] {
  const base: Path[] = [
    ['topic', topic, 'head', 'epoch'],
    ['topic', topic, 'head', 'batchEpoch'],
    ['topic', topic, 'head', 'minRotationBatchEpoch'],
    ['topic', topic, 'head', 'placeMs'],
    ['topic', topic, 'head', 'nextBatchAtMs'],
    ['topic', topic, 'head', 'seatsCount'],
    ['topic', topic, 'revokedCommitments'],
    ['topic', topic, 'audiences'],
    ['topic', topic, 'audiences', AUDIENCE_ADMITTED, 'lost'],
    ['topic', topic, 'audiences', AUDIENCE_CURRENT_MEMBER, 'lost'],
    ['topic', topic, 'audiences', AUDIENCE_STANDING, 'lost'],
    ['topic', topic, 'audiences', AUDIENCE_VOTING_MEMBER, 'lost'],
    ['export', topic, 'seats'],
  ]
  if (includeSeat0) base.push(['export', topic, 'seats', 0])
  return base
}

/** State-tree paths proving a Named right under a `chronolog/roll` domain root. */
export function rollNamedRightPaths(topic: string, audience: string, seat: number, cohort: number): readonly Path[] {
  return [
    ['topic', topic, 'audiences', audience, 'lost'],
    ['topic', topic, 'audiences', audience, 'cohorts', String(cohort)],
    ['export', topic, 'seats', seat],
  ]
}

/** State-tree path proving non-revocation of a seat commitment under a `chronolog/roll` domain root. */
export function rollNonRevocationPath(topic: string, commitmentHex: string): Path {
  return ['topic', topic, 'revokedCommitments', commitmentHex]
}

function normalizeAnchor(anchor: unknown): {
  readonly rollLogId: string
  readonly domain: string
  readonly topic: string
  readonly need: readonly [number, number] | null
  readonly who: readonly string[] | null
  readonly stronger: 'follow' | 'stop'
  readonly fromStep: StepName | null
} | null {
  if (!isPlainRecord(anchor)) return null
  const rollLogId = anchor['rollLogId']
  if (typeof rollLogId !== 'string' || !HEX_32_RE.test(rollLogId)) return null
  const domain = anchor['domain'] === undefined ? DEFAULT_ROLL_DOMAIN : anchor['domain']
  if (typeof domain !== 'string' || domain.length === 0 || domain.length > 128) return null
  const topic = anchor['topic'] === undefined ? DEFAULT_ROLL_TOPIC : anchor['topic']
  if (typeof topic !== 'string' || topic.length === 0 || topic.length > 128) return null
  const rawNeed = anchor['need']
  let need: readonly [number, number] | null = null
  if (rawNeed !== undefined && rawNeed !== null) {
    if (
      !Array.isArray(rawNeed)
      || rawNeed.length !== 2
      || !isNonNegativeInt(rawNeed[0])
      || !isNonNegativeInt(rawNeed[1])
      || rawNeed[1] <= 0
      || rawNeed[0] >= rawNeed[1]
      || rawNeed[1] >= 2 ** 20
    ) {
      return null
    }
    need = [rawNeed[0], rawNeed[1]]
  }
  const rawWho = anchor['who']
  let who: readonly string[] | null = null
  if (rawWho !== undefined && rawWho !== null) {
    if (
      !Array.isArray(rawWho)
      || rawWho.length === 0
      || rawWho.length > 256
      || !rawWho.every((id): id is string => typeof id === 'string' && HEX_32_RE.test(id))
      || new Set(rawWho).size !== rawWho.length
    ) {
      return null
    }
    who = [...rawWho]
  }
  const stronger = anchor['stronger'] === undefined ? 'stop' : anchor['stronger']
  if (stronger !== 'follow' && stronger !== 'stop') return null
  const rawFrom = anchor['fromStep']
  let fromStep: StepName | null = null
  if (rawFrom !== undefined && rawFrom !== null) {
    if (
      !isPlainRecord(rawFrom)
      || !isNonNegativeInt(rawFrom['number'])
      || typeof rawFrom['hash'] !== 'string'
      || !HEX_32_RE.test(rawFrom['hash'])
    ) {
      return null
    }
    if (rawFrom['number'] === 0 && rawFrom['hash'] !== NO_STEP.hash) return null
    fromStep = { number: rawFrom['number'], hash: rawFrom['hash'] }
  }
  return { rollLogId, domain, topic, need, who, stronger, fromStep }
}

function sourceRuleForAnchor(anchor: NonNullable<ReturnType<typeof normalizeAnchor>>): SourceRule {
  return {
    of: [anchor.rollLogId, anchor.domain],
    at: [['topic', anchor.topic], ['export', anchor.topic, 'seats']],
    need: anchor.need,
    who: anchor.who,
    sample: null,
    old: null,
    age: null,
    stronger: anchor.stronger,
    from: anchor.fromStep,
  }
}

/** Validate a `LogRollAnchor` (returns true iff well-formed). */
export function isValidRollAnchor(anchor: unknown): anchor is LogRollAnchor {
  return normalizeAnchor(anchor) !== null
}

/** Encode a single `ShownRows` + `WholeKey[]` bundle into a canonical `LogRollHead`. */
export function encodeLogRollHead(params: {
  readonly rollLogId: string
  readonly domain?: string
  readonly topic?: string
  readonly shown: ShownRows
  readonly keys: readonly WholeKey[]
  readonly seatsRootHex: string
}): LogRollHead {
  if (!HEX_32_RE.test(params.rollLogId)) throw new Error('ROLL_HEAD: rollLogId must be 64 lowercase hex')
  if (!HEX_32_RE.test(params.seatsRootHex)) throw new Error('ROLL_HEAD: seatsRootHex must be 64 lowercase hex')
  const domain = params.domain ?? DEFAULT_ROLL_DOMAIN
  const topic = params.topic ?? DEFAULT_ROLL_TOPIC
  const encoded = encodeKernelCbor([shownPart(0, params.shown), params.keys])
  return {
    version: 2,
    rollLogId: params.rollLogId,
    domain,
    topic,
    shownHex: bytesToHex(encoded),
    seatsRootHex: params.seatsRootHex,
  }
}

interface EpochStateCommitment {
  readonly stepNumber: number
  readonly stepHash: string
  readonly epoch: number
  readonly batchEpoch: number
  readonly minRotationBatchEpoch: number
  readonly placeMs: number
  readonly nextBatchAtMs: number
  readonly seatsCount: number
  readonly seatsRootHex: string
  readonly revokedCommitmentsRootHex: string
  readonly revokedCount: number
  readonly audiencesRootHex: string
  readonly audienceLost: Readonly<Record<string, number>>
  readonly throughMs: number
  readonly authorityMs: number
}

export interface RollHeadTrackerState {
  readonly version: 1
  readonly anchor: LogRollAnchor
  readonly record: SourceRecord
  readonly epochs: readonly EpochStateCommitment[]
  readonly rollEquivocation: readonly [string, string] | null
  readonly evictedMaxEpoch: number
}

function sameEpochCommitment(a: EpochStateCommitment, b: EpochStateCommitment): boolean {
  return a.batchEpoch === b.batchEpoch
    && a.minRotationBatchEpoch === b.minRotationBatchEpoch
    && a.placeMs === b.placeMs
    && a.nextBatchAtMs === b.nextBatchAtMs
    && a.seatsCount === b.seatsCount
    && a.seatsRootHex === b.seatsRootHex
    && a.revokedCommitmentsRootHex === b.revokedCommitmentsRootHex
    && a.revokedCount === b.revokedCount
    && a.audiencesRootHex === b.audiencesRootHex
    && AUDIENCES.every(name => (a.audienceLost[name] ?? 0) === (b.audienceLost[name] ?? 0))
}

function validateEpochCommitment(raw: unknown): EpochStateCommitment {
  if (!isPlainRecord(raw)) throw new Error('ROLL_TRACKER: malformed epoch commitment')
  if (
    !isNonNegativeInt(raw['stepNumber'])
    || typeof raw['stepHash'] !== 'string' || !HEX_32_RE.test(raw['stepHash'])
    || !isNonNegativeInt(raw['epoch'])
    || !isNonNegativeInt(raw['batchEpoch'])
    || !isNonNegativeInt(raw['minRotationBatchEpoch'])
    || raw['minRotationBatchEpoch'] > raw['batchEpoch']
    || !isNonNegativeInt(raw['placeMs'])
    || !isNonNegativeInt(raw['nextBatchAtMs'])
    || !isNonNegativeInt(raw['seatsCount'])
    || typeof raw['seatsRootHex'] !== 'string' || !HEX_32_RE.test(raw['seatsRootHex'])
    || typeof raw['revokedCommitmentsRootHex'] !== 'string' || !HEX_32_RE.test(raw['revokedCommitmentsRootHex'])
    || !isNonNegativeInt(raw['revokedCount'])
    || typeof raw['audiencesRootHex'] !== 'string' || !HEX_32_RE.test(raw['audiencesRootHex'])
    || !isNonNegativeInt(raw['throughMs'])
    || !isNonNegativeInt(raw['authorityMs'])
    || !isPlainRecord(raw['audienceLost'])
  ) {
    throw new Error('ROLL_TRACKER: malformed epoch commitment fields')
  }
  const audienceLost: Record<string, number> = {}
  for (const name of AUDIENCES) {
    const v = raw['audienceLost'][name]
    if (!isNonNegativeInt(v)) throw new Error('ROLL_TRACKER: malformed audienceLost')
    audienceLost[name] = v
  }
  return {
    stepNumber: raw['stepNumber'],
    stepHash: raw['stepHash'],
    epoch: raw['epoch'],
    batchEpoch: raw['batchEpoch'],
    minRotationBatchEpoch: raw['minRotationBatchEpoch'],
    placeMs: raw['placeMs'],
    nextBatchAtMs: raw['nextBatchAtMs'],
    seatsCount: raw['seatsCount'],
    seatsRootHex: raw['seatsRootHex'],
    revokedCommitmentsRootHex: raw['revokedCommitmentsRootHex'],
    revokedCount: raw['revokedCount'],
    audiencesRootHex: raw['audiencesRootHex'],
    audienceLost,
    throughMs: raw['throughMs'],
    authorityMs: raw['authorityMs'],
  }
}

/**
 * Stateful Roll head tracker for relying parties & peers.
 *
 * Wraps `@chronolog/state-tree/shown` (`SourceRecord` / `takeWord`) to:
 *   1. Advance through verified Roll log signer-step rotations while refusing rollbacks to retired signers;
 *   2. Detect and permanently freeze on equivocation — both Chronolog root splits at `(throughMs, authorityMs, step)`
 *      AND Roll-state splits where two signed heads claim the same `epoch` with conflicting Roll state
 *      (including `audiences`) or violate monotonic `placeMs`/`batchEpoch`/`seatsCount`/`revokedCount`/`throughMs`/`authorityMs` invariants;
 *   3. Track `latestMinRotationBatchEpoch` and per-audience `lost` watermarks to block stale pre-revocation proofs.
 */
export class RollHeadTracker {
  readonly #anchor: NonNullable<ReturnType<typeof normalizeAnchor>>
  #record: SourceRecord
  #epochs: EpochStateCommitment[]
  #rollEquivocation: readonly [string, string] | null
  #evictedMaxEpoch: number

  constructor(
    anchor: LogRollAnchor,
    restored?: {
      readonly record: SourceRecord
      readonly epochs: readonly EpochStateCommitment[]
      readonly rollEquivocation: readonly [string, string] | null
      readonly evictedMaxEpoch: number
    },
  ) {
    const normalized = normalizeAnchor(anchor)
    if (normalized === null) throw new Error('ROLL_TRACKER: invalid LogRollAnchor')
    this.#anchor = normalized
    this.#record = restored ? restored.record : firstRecord(sourceRuleForAnchor(normalized))
    this.#epochs = restored ? restored.epochs.map(e => ({ ...e, audienceLost: { ...e.audienceLost } })) : []
    this.#rollEquivocation = restored ? restored.rollEquivocation : null
    this.#evictedMaxEpoch = restored ? restored.evictedMaxEpoch : 0
  }

  static fromState(state: RollHeadTrackerState): RollHeadTracker {
    if (!isPlainRecord(state) || state.version !== 1) throw new Error('ROLL_TRACKER: unsupported tracker state version')
    const norm = normalizeAnchor(state.anchor)
    if (norm === null) throw new Error('ROLL_TRACKER: invalid LogRollAnchor')
    if (
      !isPlainRecord(state.record)
      || !isPlainRecord(state.record.rule)
      || !Array.isArray(state.record.rule.of)
      || state.record.rule.of[0] !== norm.rollLogId
      || state.record.rule.of[1] !== norm.domain
      || !Array.isArray(state.record.steps)
      || state.record.steps.length === 0
      || !Array.isArray(state.record.roots)
      || (state.record.ended !== null && (!isPlainRecord(state.record.ended) || (!('split' in state.record.ended) && !('step' in state.record.ended))))
    ) {
      throw new Error('ROLL_TRACKER: malformed tracker record')
    }
    if (!Array.isArray(state.epochs) || state.epochs.length > MAX_TRACKED_EPOCHS) {
      throw new Error('ROLL_TRACKER: malformed tracker epochs')
    }
    const epochs = state.epochs.map(validateEpochCommitment)
    let rollEquivocation: readonly [string, string] | null = null
    if (state.rollEquivocation !== null) {
      if (
        !Array.isArray(state.rollEquivocation)
        || state.rollEquivocation.length !== 2
        || typeof state.rollEquivocation[0] !== 'string'
        || typeof state.rollEquivocation[1] !== 'string'
      ) {
        throw new Error('ROLL_TRACKER: malformed rollEquivocation')
      }
      rollEquivocation = [state.rollEquivocation[0], state.rollEquivocation[1]]
    }
    if (!isNonNegativeInt(state.evictedMaxEpoch)) {
      throw new Error('ROLL_TRACKER: malformed evictedMaxEpoch')
    }
    return new RollHeadTracker(state.anchor, {
      record: state.record,
      epochs,
      rollEquivocation,
      evictedMaxEpoch: state.evictedMaxEpoch,
    })
  }

  get anchor(): LogRollAnchor {
    return {
      rollLogId: this.#anchor.rollLogId,
      domain: this.#anchor.domain,
      topic: this.#anchor.topic,
      need: this.#anchor.need,
      who: this.#anchor.who,
      stronger: this.#anchor.stronger,
      fromStep: this.#anchor.fromStep,
    }
  }

  get record(): SourceRecord { return this.#record }
  get ended(): SourceRecord['ended'] { return this.#record.ended }
  get equivocated(): boolean {
    return this.#rollEquivocation !== null || (this.#record.ended !== null && 'split' in this.#record.ended)
  }
  get currentStep(): StepName {
    const last = this.#record.steps[this.#record.steps.length - 1]!
    return { number: last.number, hash: last.hash }
  }
  get latestEpoch(): number {
    return this.#epochs.reduce((max, e) => Math.max(max, e.epoch), this.#evictedMaxEpoch)
  }
  get latestBatchEpoch(): number {
    return this.#epochs.reduce((max, e) => Math.max(max, e.batchEpoch), 0)
  }
  get latestMinRotationBatchEpoch(): number {
    return this.#epochs.reduce((max, e) => Math.max(max, e.minRotationBatchEpoch), 0)
  }
  get latestPlaceMs(): number {
    return this.#epochs.reduce((max, e) => Math.max(max, e.placeMs), 0)
  }
  latestAudienceLost(audience: string): number {
    return this.#epochs.reduce((max, e) => Math.max(max, Object.hasOwn(e.audienceLost, audience) ? e.audienceLost[audience]! : 0), 0)
  }

  exportState(): RollHeadTrackerState {
    return {
      version: 1,
      anchor: this.anchor,
      record: this.#record,
      epochs: this.#epochs.map(e => ({ ...e, audienceLost: { ...e.audienceLost } })),
      rollEquivocation: this.#rollEquivocation,
      evictedMaxEpoch: this.#evictedMaxEpoch,
    }
  }

  matchesAnchor(anchor: LogRollAnchor): boolean {
    const other = normalizeAnchor(anchor)
    if (other === null) return false
    if (other.rollLogId !== this.#anchor.rollLogId || other.domain !== this.#anchor.domain || other.topic !== this.#anchor.topic) {
      return false
    }
    if (other.stronger !== this.#anchor.stronger) return false
    if ((other.need === null) !== (this.#anchor.need === null)) return false
    if (other.need !== null && this.#anchor.need !== null && (other.need[0] !== this.#anchor.need[0] || other.need[1] !== this.#anchor.need[1])) {
      return false
    }
    if ((other.who === null) !== (this.#anchor.who === null)) return false
    if (other.who !== null && this.#anchor.who !== null && (other.who.length !== this.#anchor.who.length || other.who.some((id, i) => id !== this.#anchor.who![i]))) {
      return false
    }
    return true
  }

  /** Verify a `LogRollHead` against this tracker's anchor and record it. */
  verifyHead(
    head: LogRollHead,
    options?: Omit<VerifyLogRollHeadOptions, 'tracker'>,
  ): { readonly ok: true; readonly head: VerifiedLogRollHead } | { readonly ok: false; readonly reason: string } {
    return verifyLogRollHead(head, this.anchor, { ...options, tracker: this })
  }

  /** @internal Apply a cryptographically checked `Word` and Roll head fields to this tracker. */
  applyVerified(word: Word, verified: VerifiedLogRollHead): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
    if (this.#rollEquivocation !== null) {
      return { ok: false, reason: 'roll_equivocated' }
    }
    let nextRecord: SourceRecord
    try {
      const taken = takeWord(this.#record, word, null)
      nextRecord = taken.record
    } catch (error) {
      if (error instanceof ShownError) {
        if (error.code === 'shown:ended') return { ok: false, reason: this.equivocated ? 'roll_equivocated' : 'roll_source_ended' }
        if (error.code === 'shown:step') return { ok: false, reason: 'roll_step_invalid' }
        if (error.code === 'shown:few') return { ok: false, reason: 'roll_quorum_insufficient' }
        return { ok: false, reason: 'roll_head_invalid' }
      }
      return { ok: false, reason: 'roll_head_invalid' }
    }
    if (nextRecord.ended !== null) {
      this.#record = nextRecord
      if ('split' in nextRecord.ended) {
        // Freeze permanently across signer-step advances until governance pins an explicit new `fromStep`.
        this.#rollEquivocation = nextRecord.ended.split
        return { ok: false, reason: 'roll_equivocated' }
      }
      return { ok: false, reason: 'roll_step_contested' }
    }

    if (this.#evictedMaxEpoch > 0 && verified.epoch <= this.#evictedMaxEpoch) {
      return { ok: false, reason: 'roll_epoch_too_old' }
    }

    const candidate: EpochStateCommitment = {
      stepNumber: verified.step.number,
      stepHash: verified.step.hash,
      epoch: verified.epoch,
      batchEpoch: verified.batchEpoch,
      minRotationBatchEpoch: verified.minRotationBatchEpoch,
      placeMs: verified.placeMs,
      nextBatchAtMs: verified.nextBatchAtMs,
      seatsCount: verified.seatsCount,
      seatsRootHex: verified.seatsRootHex,
      revokedCommitmentsRootHex: verified.revokedCommitmentsRootHex,
      revokedCount: verified.revokedCount,
      audiencesRootHex: verified.audiencesRootHex,
      audienceLost: { ...verified.audienceLost },
      throughMs: verified.throughMs,
      authorityMs: verified.authorityMs,
    }

    // Check against previously observed states on the active step lineage:
    //   - Same `epoch` MUST commit to identical Roll state (including `audiences`).
    //   - Advancing `epoch` MUST strictly advance `placeMs` and never regress `batchEpoch`,
    //     `minRotationBatchEpoch`, `seatsCount`, `revokedCount`, `audienceLost`, `throughMs`, or `authorityMs`.
    for (const prev of this.#epochs) {
      if (prev.epoch === candidate.epoch) {
        if (!sameEpochCommitment(prev, candidate)) {
          this.#record = nextRecord
          this.#rollEquivocation = [prev.seatsRootHex, candidate.seatsRootHex]
          return { ok: false, reason: 'roll_equivocated' }
        }
      } else if (prev.epoch < candidate.epoch) {
        if (
          candidate.batchEpoch < prev.batchEpoch
          || candidate.minRotationBatchEpoch < prev.minRotationBatchEpoch
          || candidate.placeMs <= prev.placeMs
          || candidate.seatsCount < prev.seatsCount
          || candidate.revokedCount < prev.revokedCount
          || candidate.throughMs < prev.throughMs
          || candidate.authorityMs < prev.authorityMs
          || AUDIENCES.some(a => (candidate.audienceLost[a] ?? 0) < (prev.audienceLost[a] ?? 0))
        ) {
          this.#record = nextRecord
          this.#rollEquivocation = [prev.seatsRootHex, candidate.seatsRootHex]
          return { ok: false, reason: 'roll_equivocated' }
        }
      } else {
        if (
          candidate.batchEpoch > prev.batchEpoch
          || candidate.minRotationBatchEpoch > prev.minRotationBatchEpoch
          || candidate.placeMs >= prev.placeMs
          || candidate.seatsCount > prev.seatsCount
          || candidate.revokedCount > prev.revokedCount
          || candidate.throughMs > prev.throughMs
          || candidate.authorityMs > prev.authorityMs
          || AUDIENCES.some(a => (candidate.audienceLost[a] ?? 0) > (prev.audienceLost[a] ?? 0))
        ) {
          this.#record = nextRecord
          this.#rollEquivocation = [prev.seatsRootHex, candidate.seatsRootHex]
          return { ok: false, reason: 'roll_equivocated' }
        }
      }
    }

    this.#record = nextRecord
    if (!this.#epochs.some(e => e.epoch === candidate.epoch && e.stepNumber === candidate.stepNumber && e.stepHash === candidate.stepHash)) {
      this.#epochs.push(candidate)
      if (this.#epochs.length > MAX_TRACKED_EPOCHS) {
        this.#epochs.sort((a, b) => a.epoch - b.epoch)
        const evicted = this.#epochs.splice(0, this.#epochs.length - MAX_TRACKED_EPOCHS)
        for (const e of evicted) {
          if (e.epoch > this.#evictedMaxEpoch) this.#evictedMaxEpoch = e.epoch
        }
      }
    }
    return { ok: true }
  }
}

function samePathList(shownRows: ShownRows['rows'], expectedPaths: readonly Path[]): boolean {
  if (shownRows.length !== expectedPaths.length) return false
  for (let i = 0; i < expectedPaths.length; i++) {
    const row = shownRows[i]!
    if (row.taker !== null) return false
    if (!equalBytes(encodeKernelCbor(row.path), encodeKernelCbor(expectedPaths[i]!))) return false
  }
  return true
}

/**
 * Cryptographically verify a log-signed `LogRollHead` against `anchor` (and optional `RollHeadTracker`).
 *
 * Verifies:
 *   1. Canonical Kernel CBOR framing and valid ML-DSA-65 `WholeKey[]`;
 *   2. Exact Roll genesis / signer-step lineage and committee root votes (`readWord`, refusing `'early'` words);
 *   3. `anchor.need`, `anchor.who`, `anchor.fromStep`, and `RollHeadTracker` equivocation / step-rollback checks;
 *   4. Merkle proofs of `head/*`, `revokedCommitments`, and `export/<topic>/seats` directly under `domainRoot`;
 *   5. Exact cryptographic binding of `seatsRootHex` to `['export', topic, 'seats']` (defeats a lying operator!).
 */
export function verifyLogRollHead(
  head: LogRollHead,
  anchor: LogRollAnchor,
  options: VerifyLogRollHeadOptions = {},
): { readonly ok: true; readonly head: VerifiedLogRollHead } | { readonly ok: false; readonly reason: string } {
  const norm = normalizeAnchor(anchor)
  if (norm === null) return { ok: false, reason: 'invalid_roll_anchor' }
  if (!isPlainRecord(head) || head.version !== 2) return { ok: false, reason: 'unsupported_roll_head_version' }
  if (
    typeof head.rollLogId !== 'string' || !HEX_32_RE.test(head.rollLogId)
    || typeof head.domain !== 'string' || head.domain.length === 0
    || typeof head.topic !== 'string' || head.topic.length === 0
    || typeof head.seatsRootHex !== 'string' || !HEX_32_RE.test(head.seatsRootHex)
    || typeof head.shownHex !== 'string' || head.shownHex.length === 0 || !LOWER_HEX_RE.test(head.shownHex)
  ) {
    return { ok: false, reason: 'malformed_roll_head' }
  }
  if (head.rollLogId !== norm.rollLogId || head.domain !== norm.domain || head.topic !== norm.topic) {
    return { ok: false, reason: 'roll_mismatch' }
  }
  if (options.tracker !== undefined && !options.tracker.matchesAnchor(anchor)) {
    return { ok: false, reason: 'roll_anchor_mismatch' }
  }
  if (options.nowMs !== undefined && !isNonNegativeInt(options.nowMs)) {
    return { ok: false, reason: 'invalid_time' }
  }
  if (options.maxRollAgeMs !== undefined && (!isNonNegativeInt(options.maxRollAgeMs) || options.maxRollAgeMs <= 0)) {
    return { ok: false, reason: 'invalid_roll_options' }
  }
  if (options.minRollEpoch !== undefined && !isNonNegativeInt(options.minRollEpoch)) {
    return { ok: false, reason: 'roll_epoch_too_old' }
  }
  if (options.minRollBatchEpoch !== undefined && !isNonNegativeInt(options.minRollBatchEpoch)) {
    return { ok: false, reason: 'roll_batch_epoch_too_old' }
  }
  if (options.minRollThroughMs !== undefined && !isNonNegativeInt(options.minRollThroughMs)) {
    return { ok: false, reason: 'roll_head_stale' }
  }

  let raw: Uint8Array
  let decoded: unknown
  try {
    raw = hexToBytes(head.shownHex)
    decoded = decodeKernelCbor(raw)
    if (!equalBytes(encodeKernelCbor(decoded), raw)) {
      return { ok: false, reason: 'non_canonical_roll_head' }
    }
  } catch {
    return { ok: false, reason: 'malformed_roll_head' }
  }

  if (!Array.isArray(decoded) || decoded.length !== 2) return { ok: false, reason: 'malformed_roll_head' }
  const [partRaw, keysRaw] = decoded as readonly unknown[]
  if (!Array.isArray(partRaw) || !Array.isArray(keysRaw) || keysRaw.length === 0 || keysRaw.length > MAX_SHOWN_KEYS) {
    return { ok: false, reason: 'malformed_roll_head' }
  }
  for (const key of keysRaw as readonly unknown[]) {
    if (idOfKey(key) === null) return { ok: false, reason: 'malformed_roll_head' }
  }

  const part = readShown(partRaw as unknown as EntryPart)
  if (part === null || !Array.isArray(part.of) || part.of.length !== 2 || !(part.of[0] instanceof Uint8Array) || part.of[0].length !== 32) {
    return { ok: false, reason: 'malformed_roll_head' }
  }
  if (bytesToHex(part.of[0]) !== norm.rollLogId || part.of[1] !== norm.domain) {
    return { ok: false, reason: 'roll_mismatch' }
  }
  if (part.word === null || isZkShownProof(part.proof)) {
    return { ok: false, reason: 'malformed_roll_head' }
  }

  const keyOf = keysBeside(keysRaw as WholeKey[])
  let word: Word
  try {
    word = readWord(part.of as SourceOf, part.root, part.word, keyOf)
  } catch (error) {
    if (error instanceof ShownKeyMissing) return { ok: false, reason: 'roll_signer_key_missing' }
    if (error instanceof ShownError) {
      if (error.code === 'shown:step') return { ok: false, reason: 'roll_step_invalid' }
      if (error.code === 'shown:few') return { ok: false, reason: 'roll_quorum_insufficient' }
      return { ok: false, reason: 'invalid_roll_signature' }
    }
    return { ok: false, reason: 'invalid_roll_signature' }
  }

  if (word.early !== undefined) {
    return { ok: false, reason: 'roll_head_early_not_allowed' }
  }
  if (!isNonNegativeInt(word.throughMs) || !isNonNegativeInt(word.authorityMs)) {
    return { ok: false, reason: 'roll_head_invalid' }
  }
  if (word.authorityMs < word.throughMs) {
    return { ok: false, reason: 'roll_head_authority_stale' }
  }

  // Statelessly validate anchor quorum (`need`/`who`) and `fromStep` BEFORE reading rows (when no tracker is supplied).
  if (options.tracker === undefined) {
    try {
      const taken = takeWord(firstRecord(sourceRuleForAnchor(norm)), word, null)
      if (taken.record.ended !== null) {
        return { ok: false, reason: 'split' in taken.record.ended ? 'roll_equivocated' : 'roll_step_contested' }
      }
    } catch (error) {
      if (error instanceof ShownError) {
        if (error.code === 'shown:step') return { ok: false, reason: 'roll_step_invalid' }
        if (error.code === 'shown:few') return { ok: false, reason: 'roll_quorum_insufficient' }
      }
      return { ok: false, reason: 'invalid_roll_signature' }
    }
  }

  // Check Roll head state rows directly against signed `part.root`.
  const basePaths = rollHeadRowPaths(norm.topic, false)
  let answers: ReturnType<typeof checkAll>
  try {
    answers = checkAll(part.root, basePaths, part.proof)
  } catch {
    return { ok: false, reason: 'roll_head_proof_invalid' }
  }

  const readInt = (idx: number): number | null => {
    const ans = answers[idx]
    if (ans?.found !== 'value' || !isNonNegativeInt(ans.value)) return null
    return ans.value
  }
  const epoch = readInt(0)
  const batchEpoch = readInt(1)
  const minRotationBatchEpoch = readInt(2)
  const placeMs = readInt(3)
  const nextBatchAtMs = readInt(4)
  const seatsCount = readInt(5)
  const revokedAns = answers[6]
  const audiencesAns = answers[7]
  const audienceLostAdmitted = readInt(8)
  const audienceLostCurrent = readInt(9)
  const audienceLostStanding = readInt(10)
  const audienceLostVoting = readInt(11)
  const seatsListAns = answers[12]
  if (
    epoch === null
    || batchEpoch === null
    || minRotationBatchEpoch === null
    || minRotationBatchEpoch > batchEpoch
    || placeMs === null
    || nextBatchAtMs === null
    || seatsCount === null
    || seatsCount > MAX_SEATS_U32
    || revokedAns?.found !== 'map'
    || audiencesAns?.found !== 'map'
    || audienceLostAdmitted === null
    || audienceLostCurrent === null
    || audienceLostStanding === null
    || audienceLostVoting === null
    || seatsListAns?.found !== 'list'
    || seatsListAns.count !== seatsCount
  ) {
    return { ok: false, reason: 'roll_head_proof_invalid' }
  }
  const audienceLost: Readonly<Record<string, number>> = {
    [AUDIENCE_ADMITTED]: audienceLostAdmitted,
    [AUDIENCE_CURRENT_MEMBER]: audienceLostCurrent,
    [AUDIENCE_STANDING]: audienceLostStanding,
    [AUDIENCE_VOTING_MEMBER]: audienceLostVoting,
  }

  const expectedPaths = rollHeadRowPaths(norm.topic, seatsCount === 1)
  if (!samePathList(part.rows, expectedPaths)) {
    return { ok: false, reason: 'roll_head_rows_invalid' }
  }

  const seatsRoot = hexToBytes(head.seatsRootHex)
  let seatsDepth: number
  if (seatsCount === 0) {
    if (head.seatsRootHex !== ZERO_HASH_HEX || !equalBytes(seatsListAns.digest, hashTop(ZERO_BYTES_32, 2, 0))) {
      return { ok: false, reason: 'roll_seats_root_mismatch' }
    }
    seatsDepth = 1
  } else if (seatsCount === 1) {
    let seat0Ans: ReturnType<typeof check>
    try {
      seat0Ans = check(part.root, ['export', norm.topic, 'seats', 0], part.proof)
    } catch {
      return { ok: false, reason: 'roll_seats_root_mismatch' }
    }
    if (seat0Ans.found !== 'record' || seat0Ans.bytes.length !== 64) {
      return { ok: false, reason: 'roll_seats_root_mismatch' }
    }
    const recDigest = hashRecord(seat0Ans.bytes)
    const lifted = hashListInner(recDigest, ZERO_BYTES_32)
    if (!equalBytes(seatsListAns.digest, hashTop(recDigest, 2, 1)) || !equalBytes(seatsRoot, lifted)) {
      return { ok: false, reason: 'roll_seats_root_mismatch' }
    }
    seatsDepth = 1
  } else {
    if (!equalBytes(seatsListAns.digest, hashTop(seatsRoot, 2, seatsCount))) {
      return { ok: false, reason: 'roll_seats_root_mismatch' }
    }
    seatsDepth = 32 - Math.clz32(seatsCount - 1)
  }

  const lastStep = word.through[word.through.length - 1]!
  const verified: VerifiedLogRollHead = {
    rollLogId: norm.rollLogId,
    domain: norm.domain,
    topic: norm.topic,
    domainRootHex: bytesToHex(part.root),
    domainRoot: part.root,
    seatsRootHex: head.seatsRootHex,
    seatsRoot,
    seatsDepth,
    seatsCount,
    revokedCommitmentsRootHex: bytesToHex(revokedAns.digest),
    revokedCount: revokedAns.count,
    audiencesRootHex: bytesToHex(audiencesAns.digest),
    audienceLost,
    epoch,
    batchEpoch,
    minRotationBatchEpoch,
    placeMs,
    nextBatchAtMs,
    throughMs: word.throughMs,
    authorityMs: word.authorityMs,
    step: { number: lastStep.number, hash: lastStep.hash },
    weight: word.weight,
    need: word.need,
    total: word.total,
    signers: word.by,
  }

  // Reject future-dated heads BEFORE mutating tracker state so a future-dated head cannot poison `RollHeadTracker`.
  if (
    options.nowMs !== undefined
    && (
      verified.throughMs > options.nowMs + ROLL_HEAD_CLOCK_SKEW_MS
      || verified.authorityMs > options.nowMs + ROLL_HEAD_CLOCK_SKEW_MS
    )
  ) {
    return { ok: false, reason: 'roll_head_in_future' }
  }

  // Stateful tracker ingestion (equivocation, step rollback, contested stronger steps).
  if (options.tracker !== undefined) {
    const tracked = options.tracker.applyVerified(word, verified)
    if (!tracked.ok) return tracked
  }

  // Freshness & epoch floors checked AFTER tracker ingestion so equivocated past/present heads are always caught & recorded.
  if (options.nowMs !== undefined && options.maxRollAgeMs !== undefined) {
    if (options.nowMs - verified.throughMs > options.maxRollAgeMs) {
      return { ok: false, reason: 'roll_head_stale' }
    }
  }
  if (options.minRollEpoch !== undefined && verified.epoch < options.minRollEpoch) {
    return { ok: false, reason: 'roll_epoch_too_old' }
  }
  if (options.minRollBatchEpoch !== undefined && verified.batchEpoch < options.minRollBatchEpoch) {
    return { ok: false, reason: 'roll_batch_epoch_too_old' }
  }
  if (options.minRollThroughMs !== undefined && verified.throughMs < options.minRollThroughMs) {
    return { ok: false, reason: 'roll_head_stale' }
  }

  return { ok: true, head: verified }
}

/** Whether a member qualifies for `COHORT_VOTING_MEMBER`. */
export function isVotingMember(member: Pick<RollMemberRecord, 'revoked' | 'verifiedHuman' | 'isAgent' | 'paidUntilMs'>): boolean {
  return !member.revoked && member.verifiedHuman && !member.isAgent && member.paidUntilMs !== null
}

/** Build the `UnnamedSeat` struct for a member record (matching `encodeUnnamed` & Plonky3 circuit). */
export function memberUnnamedSeat(member: RollMemberRecord): UnnamedSeat {
  if (member.revoked) {
    return {
      who: hexToBytes(member.seatCommitmentHex),
      cohorts: 0n,
      ending: 0n,
      end: 0,
      secretSince: 0,
      memberSince: 0,
    }
  }
  let cohorts = 0n
  let ending = 0n
  let end = 0
  if (member.verifiedHuman) cohorts |= 1n << BigInt(COHORT_VERIFIED_HUMAN)
  if (member.standing) cohorts |= 1n << BigInt(COHORT_STANDING)
  if (member.isAgent) cohorts |= 1n << BigInt(COHORT_AGENT)
  if (member.paidUntilMs !== null) {
    ending |= 1n << BigInt(COHORT_CURRENT_MEMBER)
    if (isVotingMember(member)) ending |= 1n << BigInt(COHORT_VOTING_MEMBER)
    end = endMinute(member.paidUntilMs)
  }
  return {
    who: hexToBytes(member.seatCommitmentHex),
    cohorts,
    ending,
    end,
    secretSince: member.secretSinceMin,
    memberSince: member.paidUntilMs !== null && member.continuousSinceMin > 0 ? member.continuousSinceMin : NO_END,
  }
}

/** Sorted `[cohort, untilMinute]` list for a member (shared by `RollClient.openNamedRight` and fixtures). */
export function memberCohortsList(member: RollMemberRecord): Array<readonly [number, number]> {
  if (member.revoked) return []
  const list: Array<readonly [number, number]> = []
  if (member.verifiedHuman) list.push([COHORT_VERIFIED_HUMAN, NO_END])
  if (member.paidUntilMs !== null) list.push([COHORT_CURRENT_MEMBER, endMinute(member.paidUntilMs)])
  if (member.standing) list.push([COHORT_STANDING, NO_END])
  if (member.isAgent) list.push([COHORT_AGENT, NO_END])
  if (isVotingMember(member)) list.push([COHORT_VOTING_MEMBER, endMinute(member.paidUntilMs!)])
  return list
}

/**
 * Verify a Named seat proof directly against an already-verified `VerifiedLogRollHead`
 * (avoids re-verifying the Roll log's ML-DSA-65 root votes when the caller verified the head first).
 */
export function verifyNamedRightAtHead(
  verifiedHead: VerifiedLogRollHead,
  ask: {
    readonly audience: string
    readonly deviceKeyIdHex: string
    readonly atMs: number
    readonly accountId?: string
    readonly handle?: string | null
  },
  shown: NamedSeatProofPayload,
): VerifiedNamedRight | null {
  const expectedAccountId = ask.accountId ?? shown.accountId
  if (typeof expectedAccountId !== 'string' || expectedAccountId.length === 0 || shown.accountId !== expectedAccountId) {
    return null
  }
  if (typeof shown.subjectSaltHex !== 'string' || !HEX_32_RE.test(shown.subjectSaltHex)) {
    return null
  }
  if (!HEX_32_RE.test(ask.deviceKeyIdHex)) return null
  if (
    !Number.isInteger(shown.seat) || shown.seat < 0 || shown.seat >= verifiedHead.seatsCount
    || !Number.isInteger(shown.cohort) || shown.cohort < 0
    || !Number.isInteger(shown.untilMinute) || shown.untilMinute < 0 || shown.untilMinute > NO_END
    || typeof shown.slotsHex !== 'string' || !LOWER_HEX_RE.test(shown.slotsHex)
    || typeof shown.proofHex !== 'string' || !LOWER_HEX_RE.test(shown.proofHex)
  ) {
    return null
  }

  let subjectDigest: Uint8Array
  try {
    subjectDigest = rollSubjectCommitment(expectedAccountId, hexToBytes(shown.subjectSaltHex))
  } catch {
    return null
  }
  let handleDigest: Uint8Array | undefined
  if (shown.handleAttested || (ask.handle !== undefined && ask.handle !== null)) {
    const expectedHandle = ask.handle !== undefined ? ask.handle : shown.handle
    if (typeof expectedHandle !== 'string' || expectedHandle.length === 0 || shown.handle !== expectedHandle) {
      return null
    }
    if (typeof shown.handleSaltHex !== 'string' || !HEX_32_RE.test(shown.handleSaltHex)) {
      return null
    }
    try {
      handleDigest = rollHandleCommitment(expectedHandle, hexToBytes(shown.handleSaltHex))
    } catch {
      return null
    }
  }

  try {
    const [lostAns, cohortAns, seatAns] = checkAll(
      verifiedHead.domainRoot,
      rollNamedRightPaths(verifiedHead.topic, ask.audience, shown.seat, shown.cohort),
      hexToBytes(shown.proofHex),
    )
    if (lostAns?.found !== 'value' || !isNonNegativeInt(lostAns.value)) return null
    if (cohortAns?.found !== 'value' || !isNonNegativeInt(cohortAns.value) || cohortAns.value > NO_END) return null
    if (seatAns?.found !== 'record' || seatAns.bytes.length !== 64) return null

    const bound: SeatBinding = {
      subject: subjectDigest,
      ...(handleDigest !== undefined ? { handle: handleDigest } : {}),
    }
    const deviceBytes = hexToBytes(ask.deviceKeyIdHex)
    const slotsBytes = hexToBytes(shown.slotsHex)
    const confirmed = seated(seatAns.bytes, deviceBytes, shown.cohort, shown.untilMinute, slotsBytes, bound)
    if (!confirmed && !seated(seatAns.bytes, onSignIn(deviceBytes), shown.cohort, shown.untilMinute, slotsBytes, bound)) {
      return null
    }
    const until = Math.min(endMs(cohortAns.value), endMs(shown.untilMinute))
    if (until < ask.atMs) return null
    return { until, lost: lostAns.value, confirmed, head: verifiedHead }
  } catch {
    return null
  }
}

/**
 * Statelessly verify a Named seat proof against a log-signed `LogRollHead` + `LogRollAnchor`
 * (and optional `RollHeadTracker`), proving `(seat, device, cohort, accountId[, handle])`
 * via salted commitments directly under the Roll log's signed `domainRoot`.
 */
export function verifyNamedRight(
  head: LogRollHead,
  ask: {
    readonly audience: string
    readonly deviceKeyIdHex: string
    readonly atMs: number
    readonly accountId?: string
    readonly handle?: string | null
  },
  shown: NamedSeatProofPayload,
  anchor: LogRollAnchor,
  options?: VerifyLogRollHeadOptions,
): VerifiedNamedRight | null {
  const headCheck = verifyLogRollHead(head, anchor, options)
  if (!headCheck.ok) return null
  return verifyNamedRightAtHead(headCheck.head, ask, shown)
}

/**
 * Zero-leak local witness builder: verifies a public `PublicSeatsBundle` against the log-signed
 * `LogRollHead` and `LogRollAnchor`, verifies `K_SEAT_SELF(encodeUnnamed(unnamed)) === record64[0..32]`
 * (defeating a lying Roll operator serving tampered `unnamed` metadata), rebuilds the bare `seats`
 * Merkle tree locally, asserts byte-for-byte equality with `head.seatsRootHex`, and extracts
 * `listWitness` + `unnamed` for `seat` with ZERO server query!
 */
export function openZkSeatWitnessFromPublicSeats(
  bundle: PublicSeatsBundle,
  seat: number,
  anchor: LogRollAnchor,
  options?: VerifyLogRollHeadOptions,
): {
  readonly head: LogRollHead
  readonly verified: VerifiedLogRollHead
  readonly unnamed: UnnamedSeat
  readonly listWitness: SeatsListWitness
} {
  if (!isPlainRecord(bundle) || bundle.version !== 2) {
    throw new Error('PUBLIC_SEATS_INVALID: unsupported bundle version')
  }
  const headCheck = verifyLogRollHead(bundle.head, anchor, options)
  if (!headCheck.ok) {
    throw new Error(`PUBLIC_SEATS_INVALID:${headCheck.reason}`)
  }
  const verified = headCheck.head
  if (!isArrayValue(bundle.seats) || bundle.seats.length !== verified.seatsCount) {
    throw new Error(`PUBLIC_SEATS_INVALID: seat count mismatch (${isArrayValue(bundle.seats) ? bundle.seats.length : -1} != ${verified.seatsCount})`)
  }
  if (!Number.isInteger(seat) || seat < 0 || seat >= bundle.seats.length) {
    throw new Error(`PUBLIC_SEATS_INVALID: seat ${String(seat)} not found in bundle`)
  }
  const entry = bundle.seats[seat]
  if (!entry || entry.seat !== seat) {
    throw new Error(`PUBLIC_SEATS_INVALID: seat ${seat} not found in bundle`)
  }
  if (typeof entry.record64Hex !== 'string' || !HEX_64_RE.test(entry.record64Hex)) {
    throw new Error('PUBLIC_SEATS_INVALID: malformed seat record')
  }
  const targetRecord64 = hexToBytes(entry.record64Hex)
  let unnamed: UnnamedSeat
  let encodedUnnamed: Uint8Array
  try {
    unnamed = {
      who: hexToBytes(entry.unnamed.whoHex),
      cohorts: BigInt(entry.unnamed.cohorts),
      ending: BigInt(entry.unnamed.ending),
      end: entry.unnamed.end,
      secretSince: entry.unnamed.secretSince,
      memberSince: entry.unnamed.memberSince,
    }
    encodedUnnamed = encodeUnnamed(unnamed)
  } catch {
    throw new Error('PUBLIC_SEATS_INVALID: malformed unnamed seat metadata')
  }
  if (!equalBytes(blake3Keyed(TREE_KEY_SEAT_SELF, encodedUnnamed), targetRecord64.subarray(0, 32))) {
    throw new Error('PUBLIC_SEATS_INVALID: unnamed metadata does not match committed seat record')
  }

  const base = Tree.of({ seats: [] })
  let built: ReturnType<Tree['with']>
  try {
    const edits = bundle.seats.map((s, i) => {
      if (s.seat !== i || typeof s.record64Hex !== 'string' || !HEX_64_RE.test(s.record64Hex)) {
        throw new Error(`PUBLIC_SEATS_INVALID: malformed seat entry at index ${i}`)
      }
      return { path: ['seats', i] as const, record: hexToBytes(s.record64Hex) }
    })
    built = base.with(edits)
  } finally {
    base.release()
  }
  if (!(built instanceof Tree)) throw new Error('PUBLIC_SEATS_INVALID: incomplete tree')
  try {
    const summary = seatsMerkleSummary(built)
    if (bytesToHex(summary.root) !== verified.seatsRootHex || summary.depth !== verified.seatsDepth) {
      throw new Error('PUBLIC_SEATS_INVALID: seats Merkle root does not match signed Roll head')
    }
    const witnessBytes = built.prove(['seats', seat])
    const listWitness = extractSeatsListWitness(witnessBytes, seat)
    if (bytesToHex(listWitness.root) !== verified.seatsRootHex) {
      throw new Error('PUBLIC_SEATS_INVALID: witness root mismatch')
    }
    return { head: bundle.head, verified, unnamed, listWitness }
  } finally {
    built.release()
  }
}

/**
 * Verify a Merkle non-membership proof that `commitmentHex` is NOT in `revokedCommitments`
 * under the log-signed `proof.head`.
 */
export function verifyNonRevocationProof(
  proof: LogRollNonRevocationProof,
  expectedCommitmentHex: string,
  anchor: LogRollAnchor,
  options?: VerifyLogRollHeadOptions,
): { readonly ok: true; readonly head: VerifiedLogRollHead } | { readonly ok: false; readonly reason: string } {
  if (
    !isPlainRecord(proof)
    || proof.version !== 1
    || !HEX_32_RE.test(expectedCommitmentHex)
    || proof.commitmentHex !== expectedCommitmentHex
    || typeof proof.proofHex !== 'string'
    || proof.proofHex.length === 0
    || !LOWER_HEX_RE.test(proof.proofHex)
  ) {
    return { ok: false, reason: 'malformed_non_revocation_proof' }
  }
  const headCheck = verifyLogRollHead(proof.head, anchor, options)
  if (!headCheck.ok) return headCheck
  try {
    const answer = check(
      headCheck.head.domainRoot,
      rollNonRevocationPath(headCheck.head.topic, expectedCommitmentHex),
      hexToBytes(proof.proofHex),
    )
    if (answer.found !== false) {
      return { ok: false, reason: 'commitment_revoked' }
    }
    return { ok: true, head: headCheck.head }
  } catch {
    return { ok: false, reason: 'invalid_non_revocation_proof' }
  }
}

/** Required cohort bitmask for ZK seat verification of a Roll audience. */
export function audienceCohortMask(audience: string): bigint {
  if (audience === AUDIENCE_ADMITTED) return 1n << BigInt(COHORT_VERIFIED_HUMAN)
  if (audience === AUDIENCE_CURRENT_MEMBER) return 1n << BigInt(COHORT_CURRENT_MEMBER)
  if (audience === AUDIENCE_STANDING) return 1n << BigInt(COHORT_STANDING)
  if (audience === AUDIENCE_VOTING_MEMBER) return 1n << BigInt(COHORT_VOTING_MEMBER)
  throw new Error(`ROLL_AUDIENCE_UNKNOWN: unrecognized audience ${JSON.stringify(audience)}`)
}

/**
 * Forbidden cohort bitmask for ZK seat verification of a Roll audience.
 * Human Roll audiences forbid `COHORT_AGENT` in-circuit so an agent seat cannot authenticate
 * as a human ZK pseudonym or forge a human pseudonym's device revocation.
 */
export function audienceForbiddenCohortMask(audience: string): bigint {
  audienceCohortMask(audience)
  return 1n << BigInt(COHORT_AGENT)
}

export { MINUTE, NO_END, NO_STEP, sameStep }
export type { StepName }
