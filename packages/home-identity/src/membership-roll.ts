/**
 * Chronolog Membership Roll: the signed state-tree directory of verified, current members.
 *
 * This is the ONLY centralized identity/membership authority Namlu operates:
 *   - Identity verification (one unique verified human -> seat admission)
 *   - Membership fees & current-member validation (paid_until -> COHORT_CURRENT_MEMBER expiry)
 *   - Standing / vouching tier (COHORT_STANDING)
 *
 * Everything downstream (Spaces, Postgres proxy, Workers, CAS, Push, Tendriller pages, third-party
 * relying parties) verifies either:
 *   1. Open seat-path proofs (~1.5 KB, `checkRight`) for Named mode, OR
 *   2. Plonky3 BLAKE3 ZK proofs (`@chronolog/zk-seat`) over the Roll's `seats` Merkle root for
 *      Keyless ZK Pseudonyms — with ZERO knowledge of which human seat produced the proof!
 */
import {
  encodeLeft,
  encodeUnnamed,
  endMinute,
  MINUTE,
  NO_END,
  startMinute,
  type AudienceRow,
  type UnnamedSeat,
} from '@chronolog/authority/seats'
import {
  blake3Key,
  blake3Keyed,
  blake3Sync,
  bytesToHex,
  concatBytes,
  encodeCanonicalCbor,
  hexToBytes,
  sha256Sync,
  utf8,
} from '@chronolog/canonical'
import { memberCommitment, vacantSeat } from '@chronolog/crypto'
import { seatRecords, showRight, Tree } from '@chronolog/state-tree'
import { extractSeatsListWitness, seatsMerkleSummary, type SeatsListWitness } from '@chronolog/state-tree/witnesses'
import { checkRight, type HeldRight, type ShownRight } from '@chronolog/state-tree/rights'
import { mldsaKeyPairFromSeed, signBytes, verifyBytes, type MlDsaKeyPair } from './device-keys.js'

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

/** The cohort that an audience is made of. */
const AUDIENCE_COHORTS = {
  [AUDIENCE_ADMITTED]: COHORT_VERIFIED_HUMAN,
  [AUDIENCE_CURRENT_MEMBER]: COHORT_CURRENT_MEMBER,
  [AUDIENCE_STANDING]: COHORT_STANDING,
  [AUDIENCE_VOTING_MEMBER]: COHORT_VOTING_MEMBER,
} as const
const AUDIENCES = [
  AUDIENCE_ADMITTED,
  AUDIENCE_CURRENT_MEMBER,
  AUDIENCE_STANDING,
  AUDIENCE_VOTING_MEMBER,
] as const

const POINT_SIGN_DOMAIN = 'chronolog/roll-point/v1:'
const ROLL_LOG_ENTRY_DOMAIN = 'chronolog/roll-log-entry/v1:'
const ROLL_SUBJECT_KEY = /* @__PURE__ */ blake3Key(blake3Sync(utf8('chronolog/roll-subject/v1')))
const ROLL_HANDLE_KEY = /* @__PURE__ */ blake3Key(blake3Sync(utf8('chronolog/roll-handle/v1')))
const ZERO_HASH_HEX = '0'.repeat(64)
const HEX_32_RE = /^[0-9a-f]{64}$/u

function requireHex32(hex: string, label: string): string {
  if (typeof hex !== 'string' || !HEX_32_RE.test(hex)) {
    throw new Error(`ROLL_SEAT: ${label} must be 64 lowercase hex characters`)
  }
  return hex
}

function requireBytes32(bytes: Uint8Array, label: string): Uint8Array {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) {
    throw new Error(`ROLL_SEAT: ${label} must be 32 bytes`)
  }
  return bytes
}

function validatePaidUntilMs(paidUntilMs: number | null): void {
  if (paidUntilMs === null) return
  if (!Number.isSafeInteger(paidUntilMs) || endMinute(paidUntilMs) <= 0) {
    throw new Error('ROLL_SEAT: paidUntilMs must be null or a safe integer >= 1 minute')
  }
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

export type RollLogAction =
  | {
      readonly kind: 'admit'
      readonly seat: number
      readonly subjectCommitmentHex: string
      readonly handleCommitmentHex: string | null
      readonly deviceKeyIdHex: string
      readonly changingDigestHex: string
      readonly lastingDigestHex: string
      readonly paidUntilMs: number | null
      readonly standing: boolean
      readonly isAgent: boolean
    }
  | { readonly kind: 'renew'; readonly seat: number; readonly paidUntilMs: number | null }
  | { readonly kind: 'add_device'; readonly seat: number; readonly deviceKeyIdHex: string }
  | {
      readonly kind: 'rotate_changing'
      readonly seat: number
      readonly newChangingDigestHex: string
      readonly removeDeviceKeyIdHex: string | null
    }
  | {
      readonly kind: 'rotate_lasting'
      readonly seat: number
      readonly newChangingDigestHex: string
      readonly newLastingDigestHex: string
      readonly removeDeviceKeyIdHex: string | null
    }
  | { readonly kind: 'set_standing'; readonly seat: number; readonly standing: boolean }
  | { readonly kind: 'revoke'; readonly seat: number }
  | {
      readonly kind: 'reinstate'
      readonly seat: number
      readonly newChangingDigestHex: string
      readonly newLastingDigestHex: string | null
      readonly deviceKeyIdHex: string | null
      readonly handleCommitmentHex: string | null
      readonly paidUntilMs: number | null
      readonly standing: boolean
      readonly preserveContinuousTenure: boolean
    }
  | { readonly kind: 'weekly_snapshot'; readonly seasonId: string; readonly validUntilMs: number }

/** Append-only, hash-chained, ML-DSA-65 signed Chronolog Membership Roll log entry. */
export interface RollLogEntry {
  readonly version: 1
  readonly seq: number
  readonly rollLogId: string
  readonly epoch: number
  readonly atMs: number
  readonly prevEntryHashHex: string
  readonly entryHashHex: string
  readonly action: RollLogAction
  readonly authorityRootHex: string
  readonly seatsRootHex: string
  readonly seatsCount: number
  readonly signerPublicKeyHex: string
  readonly signatureHex: string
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
 * Cacheable, identical-for-all-users public Roll seats bundle.
 * Clients download this (or follow the Roll log) and derive Plonky3 Merkle witnesses 100% locally
 * with ZERO per-seat HTTP fetch (eliminating timing/seat correlation!).
 */
export interface PublicSeatsBundle {
  readonly version: 1
  readonly point: RollPoint
  readonly seats: readonly PublicSeatEntry[]
}

export interface RollPoint {
  readonly version: 1
  readonly rollLogId: string
  readonly epoch: number
  readonly placeMs: number
  readonly atMs: number
  readonly authorityRootHex: string
  readonly seatsRootHex: string
  readonly seatsDepth: number
  readonly seatsCount: number
  readonly signerPublicKeyHex: string
  readonly signatureHex: string
}

export interface RollSnapshot {
  readonly seasonId: string
  readonly closedAtMs: number
  readonly validUntilMs: number
  readonly point: RollPoint
}

export interface RollMemberRecord {
  readonly seat: number
  readonly subjectCommitmentHex: string
  readonly handleCommitmentHex: string | null
  readonly devices: string[] // keyIdHex[]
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
}

export interface RollPersistedState {
  readonly rollLogId: string
  readonly signerSeedHex: string
  readonly epoch: number
  readonly placeMs: number
  readonly audienceLost: Record<string, number>
  readonly audienceLeft: Record<string, Array<[number, number]>>
  readonly members: RollMemberRecord[]
  readonly weeklySnapshots: RollSnapshot[]
  readonly log: RollLogEntry[]
}

type RollRoots = Pick<RollPoint, 'authorityRootHex' | 'seatsRootHex' | 'seatsDepth' | 'seatsCount'>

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

function pointSigningBytes(point: Omit<RollPoint, 'signatureHex'>): Uint8Array {
  return encodeCanonicalCbor([
    BigInt(point.version),
    point.rollLogId,
    BigInt(point.epoch),
    BigInt(point.placeMs),
    BigInt(point.atMs),
    point.authorityRootHex,
    point.seatsRootHex,
    BigInt(point.seatsDepth),
    BigInt(point.seatsCount),
    point.signerPublicKeyHex,
  ])
}

function canonicalActionCbor(action: RollLogAction): (string | bigint | boolean | null)[] {
  switch (action.kind) {
    case 'admit':
      return [
        action.kind,
        BigInt(action.seat),
        action.subjectCommitmentHex,
        action.handleCommitmentHex,
        action.deviceKeyIdHex,
        action.changingDigestHex,
        action.lastingDigestHex,
        action.paidUntilMs !== null ? BigInt(action.paidUntilMs) : null,
        action.standing,
        action.isAgent,
      ]
    case 'renew':
      return [action.kind, BigInt(action.seat), action.paidUntilMs !== null ? BigInt(action.paidUntilMs) : null]
    case 'add_device':
      return [action.kind, BigInt(action.seat), action.deviceKeyIdHex]
    case 'rotate_changing':
      return [action.kind, BigInt(action.seat), action.newChangingDigestHex, action.removeDeviceKeyIdHex]
    case 'rotate_lasting':
      return [action.kind, BigInt(action.seat), action.newChangingDigestHex, action.newLastingDigestHex, action.removeDeviceKeyIdHex]
    case 'set_standing':
      return [action.kind, BigInt(action.seat), action.standing]
    case 'revoke':
      return [action.kind, BigInt(action.seat)]
    case 'reinstate':
      return [
        action.kind,
        BigInt(action.seat),
        action.newChangingDigestHex,
        action.newLastingDigestHex,
        action.deviceKeyIdHex,
        action.handleCommitmentHex,
        action.paidUntilMs !== null ? BigInt(action.paidUntilMs) : null,
        action.standing,
        action.preserveContinuousTenure,
      ]
    case 'weekly_snapshot':
      return [action.kind, action.seasonId, BigInt(action.validUntilMs)]
  }
}

function rollLogEntryBodyBytes(entry: Omit<RollLogEntry, 'entryHashHex' | 'signatureHex'>): Uint8Array {
  return encodeCanonicalCbor([
    BigInt(entry.version),
    BigInt(entry.seq),
    entry.rollLogId,
    BigInt(entry.epoch),
    BigInt(entry.atMs),
    entry.prevEntryHashHex,
    canonicalActionCbor(entry.action),
    entry.authorityRootHex,
    entry.seatsRootHex,
    BigInt(entry.seatsCount),
    entry.signerPublicKeyHex,
  ])
}

/** Verify a single RollLogEntry's hash and ML-DSA-65 signature. */
export function verifyRollLogEntry(entry: RollLogEntry, trustedSignerPublicKeyHex?: string): boolean {
  if (entry.version !== 1) return false
  if (trustedSignerPublicKeyHex && entry.signerPublicKeyHex !== trustedSignerPublicKeyHex) return false
  try {
    const { entryHashHex, signatureHex, ...body } = entry
    const bodyBytes = rollLogEntryBodyBytes(body)
    const expectedHash = bytesToHex(sha256Sync(concatBytes(utf8(ROLL_LOG_ENTRY_DOMAIN), bodyBytes)))
    if (expectedHash !== entryHashHex) return false
    return verifyBytes(hexToBytes(entry.signerPublicKeyHex), ROLL_LOG_ENTRY_DOMAIN, hexToBytes(entryHashHex), hexToBytes(signatureHex))
  } catch {
    return false
  }
}

/** Verify an entire hash-chained Chronolog Membership Roll log from genesis. */
export function verifyRollLog(
  entries: readonly RollLogEntry[],
  trustedSignerPublicKeyHex?: string,
): { readonly ok: true; readonly headHashHex: string; readonly epoch: number; readonly seatsRootHex: string } | { readonly ok: false; readonly reason: string } {
  if (entries.length === 0) {
    return { ok: true, headHashHex: ZERO_HASH_HEX, epoch: 0, seatsRootHex: ZERO_HASH_HEX }
  }
  const expectedRollLogId = entries[0]!.rollLogId
  const expectedSigner = trustedSignerPublicKeyHex ?? entries[0]!.signerPublicKeyHex
  let prevHash = ZERO_HASH_HEX
  let lastEpoch = 0
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!
    if (entry.seq !== i + 1) return { ok: false, reason: `bad_seq_at_${i}` }
    if (entry.rollLogId !== expectedRollLogId) return { ok: false, reason: `roll_log_id_mismatch_at_${i}` }
    if (entry.prevEntryHashHex !== prevHash) return { ok: false, reason: `broken_hash_chain_at_${i}` }
    if (entry.epoch < lastEpoch) return { ok: false, reason: `non_monotonic_epoch_at_${i}` }
    if (!verifyRollLogEntry(entry, expectedSigner)) return { ok: false, reason: `invalid_signature_at_${i}` }
    prevHash = entry.entryHashHex
    lastEpoch = entry.epoch
  }
  const head = entries[entries.length - 1]!
  return { ok: true, headHashHex: head.entryHashHex, epoch: head.epoch, seatsRootHex: head.seatsRootHex }
}

/** Verify a signed Membership Roll point offline against a trusted roll signer public key. */
export function verifyRollPoint(point: RollPoint, trustedSignerPublicKeyHex: string): boolean {
  if (point.version !== 1) return false
  if (!trustedSignerPublicKeyHex || point.signerPublicKeyHex !== trustedSignerPublicKeyHex) return false
  try {
    const pub = hexToBytes(point.signerPublicKeyHex)
    const sig = hexToBytes(point.signatureHex)
    const { signatureHex: _, ...unsigned } = point
    return verifyBytes(pub, POINT_SIGN_DOMAIN, pointSigningBytes(unsigned), sig)
  } catch {
    return false
  }
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function restoreAudienceLost(lost: unknown): Record<string, number> {
  if (!isPlainRecord(lost)) throw new Error('ROLL_STATE_INVALID: audienceLost must be an object')
  const keys = Object.keys(lost)
  if (keys.length !== AUDIENCES.length || keys.some(k => !Object.hasOwn(AUDIENCE_COHORTS, k))) {
    throw new Error('ROLL_STATE_INVALID: audienceLost must contain exactly the declared Roll audiences')
  }
  const out: Record<string, number> = {}
  for (const name of AUDIENCES) {
    const value = lost[name]
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
      throw new Error(`ROLL_STATE_INVALID: invalid audienceLost value for ${name}`)
    }
    out[name] = value
  }
  return out
}

function restoreAudienceLeft(left: unknown): Record<string, Array<[number, number]>> {
  if (!isPlainRecord(left)) throw new Error('ROLL_STATE_INVALID: audienceLeft must be an object')
  const keys = Object.keys(left)
  if (keys.length !== AUDIENCES.length || keys.some(k => !Object.hasOwn(AUDIENCE_COHORTS, k))) {
    throw new Error('ROLL_STATE_INVALID: audienceLeft must contain exactly the declared Roll audiences')
  }
  const out: Record<string, Array<[number, number]>> = {}
  for (const name of AUDIENCES) {
    const entries = left[name]
    if (!Array.isArray(entries)) {
      throw new Error(`ROLL_STATE_INVALID: invalid audienceLeft entry for ${name}`)
    }
    out[name] = entries.map((pair: unknown): [number, number] => {
      if (!Array.isArray(pair) || pair.length !== 2) {
        throw new Error(`ROLL_STATE_INVALID: invalid audienceLeft pair for ${name}`)
      }
      const seat: unknown = pair[0]
      const at: unknown = pair[1]
      if (typeof seat !== 'number' || !Number.isSafeInteger(seat) || seat < 0 || typeof at !== 'number' || !Number.isSafeInteger(at) || at < 0) {
        throw new Error(`ROLL_STATE_INVALID: invalid audienceLeft pair for ${name}`)
      }
      return [seat, at]
    })
  }
  return out
}

function isVotingMember(member: RollMemberRecord): boolean {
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

function memberCohortsList(member: RollMemberRecord): Array<readonly [number, number]> {
  if (member.revoked) return []
  const list: Array<readonly [number, number]> = []
  if (member.verifiedHuman) list.push([COHORT_VERIFIED_HUMAN, NO_END])
  if (member.paidUntilMs !== null) list.push([COHORT_CURRENT_MEMBER, endMinute(member.paidUntilMs)])
  if (member.standing) list.push([COHORT_STANDING, NO_END])
  if (member.isAgent) list.push([COHORT_AGENT, NO_END])
  if (isVotingMember(member)) list.push([COHORT_VOTING_MEMBER, endMinute(member.paidUntilMs!)])
  return list
}

function nextFactHash(rollLogId: string, epoch: number, detail: string): Uint8Array {
  return sha256Sync(concatBytes(utf8('chronolog/roll-fact/v1:'), utf8(rollLogId), encodeCanonicalCbor([BigInt(epoch), detail])))
}

/**
 * In-memory / persistable Chronolog Membership Roll.
 *
 * Maintains a real `@chronolog/state-tree` containing `seats` (64-byte records) and `audience/*` rows,
 * signs `RollPoint` headers with ML-DSA-65, and exports both compact Named seat path proofs and
 * ZK Merkle witnesses for `@chronolog/zk-seat`.
 */
export class MembershipRoll {
  readonly rollLogId: string
  readonly #signer: MlDsaKeyPair
  #epoch: number
  #placeMs: number
  #audienceLost: Record<string, number>
  #audienceLeft: Record<string, Array<[number, number]>>
  #members: RollMemberRecord[]
  #weeklySnapshots: RollSnapshot[]
  #log: RollLogEntry[]
  #seatRecords: Uint8Array[] = []
  #tree: Tree | null = null
  /** What the tree of now commits to. It stays when the tree is given back. */
  #roots: RollRoots | null = null
  /** When the Roll last changed. */
  #changedAtMs = 0
  /** Of the Roll as it is now, once somebody asked for it. */
  #latestPoint: RollPoint | null = null

  private constructor(
    rollLogId: string,
    signer: MlDsaKeyPair,
    state?: Omit<RollPersistedState, 'rollLogId' | 'signerSeedHex'>,
  ) {
    this.rollLogId = rollLogId
    this.#signer = signer
    this.#epoch = state?.epoch ?? 0
    this.#placeMs = state?.placeMs ?? 0
    this.#audienceLost = state
      ? restoreAudienceLost(state.audienceLost)
      : Object.fromEntries(AUDIENCES.map(name => [name, 0]))
    this.#audienceLeft = state
      ? restoreAudienceLeft(state.audienceLeft)
      : Object.fromEntries(AUDIENCES.map(name => [name, [] as Array<[number, number]>]))
    this.#members = state ? state.members.map(m => ({ ...m, devices: [...m.devices] })) : []
    this.#weeklySnapshots = state ? [...state.weeklySnapshots] : []
    this.#log = state ? [...state.log] : []
    if (this.#members.length > 0) {
      this.#rebuildTree(this.#placeMs || Date.now())
    }
  }

  static create(rollLogId: string, signerSeed?: Uint8Array): MembershipRoll {
    const seed = signerSeed ?? globalThis.crypto.getRandomValues(new Uint8Array(32))
    const signer = mldsaKeyPairFromSeed(seed)
    return new MembershipRoll(rollLogId, signer)
  }

  static fromPersisted(state: RollPersistedState): MembershipRoll {
    const signer = mldsaKeyPairFromSeed(hexToBytes(state.signerSeedHex))
    return new MembershipRoll(state.rollLogId, signer, state)
  }

  /**
   * Reconstruct and cryptographically audit a MembershipRoll directly from its append-only
   * signed Chronolog Roll Log entries! Verifies every hash link, every ML-DSA-65 signature,
   * and asserts that replaying every action reproduces the exact committed authority & seats roots.
   */
  static fromLog(entries: readonly RollLogEntry[], options?: { readonly signerSeed?: Uint8Array; readonly trustedSignerPublicKeyHex?: string }): MembershipRoll {
    if (entries.length === 0) throw new Error('ROLL_LOG_EMPTY: cannot replay an empty roll log without genesis info')
    const check = verifyRollLog(entries, options?.trustedSignerPublicKeyHex)
    if (!check.ok) throw new Error(`ROLL_LOG_INVALID:${check.reason}`)
    const rollLogId = entries[0]!.rollLogId
    // Without the seed the Roll is there to be audited: its points are signed by a key that nobody trusts
    const roll = MembershipRoll.create(rollLogId, options?.signerSeed)
    if (options?.signerSeed && roll.signerPublicKeyHex !== entries[0]!.signerPublicKeyHex) {
      throw new Error('ROLL_LOG_SIGNER_MISMATCH: signerSeed is not the key that signed this log')
    }
    for (const entry of entries) {
      roll.#applyActionNoLog(entry.action, entry.atMs)
      const roots = roll.#rootsNow(entry.atMs)
      if (
        roots.authorityRootHex !== entry.authorityRootHex
        || roots.seatsRootHex !== entry.seatsRootHex
        || roll.epoch !== entry.epoch
        || roots.seatsCount !== entry.seatsCount
      ) {
        roll.release()
        throw new Error(`ROLL_LOG_STATE_MISMATCH: seq ${entry.seq} state mismatch`)
      }
      roll.#log.push(entry)
    }
    return roll
  }

  exportState(): RollPersistedState {
    return {
      rollLogId: this.rollLogId,
      signerSeedHex: bytesToHex(this.#signer.seed),
      epoch: this.#epoch,
      placeMs: this.#placeMs,
      audienceLost: { ...this.#audienceLost },
      audienceLeft: Object.fromEntries(
        Object.entries(this.#audienceLeft).map(([k, v]) => [k, v.map(x => [x[0], x[1]] as [number, number])]),
      ),
      members: this.#members.map(m => ({ ...m, devices: [...m.devices] })),
      weeklySnapshots: [...this.#weeklySnapshots],
      log: [...this.#log],
    }
  }

  get signerPublicKeyHex(): string { return bytesToHex(this.#signer.publicKey) }
  get epoch(): number { return this.#epoch }
  get seatCount(): number { return this.#members.length }
  get log(): readonly RollLogEntry[] { return this.#log }
  get latestLogEntry(): RollLogEntry | undefined { return this.#log[this.#log.length - 1] }
  get latestPoint(): RollPoint {
    if (this.#latestPoint) return this.#latestPoint
    this.#rootsNow(Date.now())
    return this.signPoint(this.#changedAtMs)
  }
  get weeklySnapshots(): readonly RollSnapshot[] { return this.#weeklySnapshots }

  getMember(seat: number): RollMemberRecord | undefined {
    return this.#members[seat]
  }

  findMemberBySubjectCommitment(subjectCommitmentHex: string): RollMemberRecord | undefined {
    return this.#members.find(m => m.subjectCommitmentHex === subjectCommitmentHex)
  }

  /** Admit a verified human (or agent) into the Membership Roll using only salted commitments (no account id, handle, or Home log id). */
  admitMember(params: {
    readonly subjectCommitment: Uint8Array
    readonly handleCommitment?: Uint8Array | null
    readonly deviceKeyIdHex: string
    readonly changingDigest: Uint8Array
    readonly lastingDigest: Uint8Array
    readonly paidUntilMs: number | null
    readonly standing?: boolean
    readonly isAgent?: boolean
    readonly atMs?: number
  }): RollMemberRecord {
    const subjectCommitmentHex = bytesToHex(requireBytes32(params.subjectCommitment, 'subjectCommitment'))
    const existing = this.findMemberBySubjectCommitment(subjectCommitmentHex)
    if (existing) throw new Error(`ROLL_MEMBER_EXISTS: subject commitment already holds seat ${existing.seat}`)
    const handleCommitmentHex = params.handleCommitment != null
      ? bytesToHex(requireBytes32(params.handleCommitment, 'handleCommitment'))
      : null
    requireHex32(params.deviceKeyIdHex, 'deviceKeyIdHex')
    const changingDigestHex = bytesToHex(requireBytes32(params.changingDigest, 'changingDigest'))
    const lastingDigestHex = bytesToHex(requireBytes32(params.lastingDigest, 'lastingDigest'))
    validatePaidUntilMs(params.paidUntilMs)
    const nowMs = params.atMs ?? Date.now()
    return this.#commit({
      kind: 'admit',
      seat: this.#members.length,
      subjectCommitmentHex,
      handleCommitmentHex,
      deviceKeyIdHex: params.deviceKeyIdHex,
      changingDigestHex,
      lastingDigestHex,
      paidUntilMs: params.paidUntilMs,
      standing: params.standing ?? false,
      isAgent: params.isAgent ?? false,
    }, nowMs)
  }

  /** Extend or update a member's paid-through current-member timestamp (tracks continuous membership tenure with grace window). */
  renewMembership(seat: number, paidUntilMs: number | null, atMs = Date.now()): RollMemberRecord {
    validatePaidUntilMs(paidUntilMs)
    return this.#commit({ kind: 'renew', seat, paidUntilMs }, atMs)
  }

  /** Update a member's `COHORT_STANDING` flag without altering tenure, devices, secrets, or revocation state. */
  setStanding(seat: number, standing: boolean, atMs = Date.now()): RollMemberRecord {
    return this.#commit({ kind: 'set_standing', seat, standing }, atMs)
  }

  /** Add an authorized Home device keyId to a member's seat (for Named proofs). */
  addDevice(seat: number, deviceKeyIdHex: string, atMs = Date.now()): RollMemberRecord {
    requireHex32(deviceKeyIdHex, 'deviceKeyIdHex')
    const m = this.#requireHeld(seat)
    if (m.devices.includes(deviceKeyIdHex)) return m
    return this.#commit({ kind: 'add_device', seat, deviceKeyIdHex }, atMs)
  }

  /**
   * Remove a device from a seat and rotate `changingDigest` while keeping immutable `lastingDigest`.
   * Immediately invalidates the removed device for Named proofs and prevents it from generating new ZK proofs,
   * while PRESERVING the member's deterministic pseudonym marks `M`!
   */
  rotateChangingSecret(
    seat: number,
    newChangingDigest: Uint8Array,
    removeDeviceKeyIdHex?: string,
    atMs = Date.now(),
  ): RollMemberRecord {
    const newChangingDigestHex = bytesToHex(requireBytes32(newChangingDigest, 'newChangingDigest'))
    if (removeDeviceKeyIdHex !== undefined) requireHex32(removeDeviceKeyIdHex, 'removeDeviceKeyIdHex')
    return this.#commit({
      kind: 'rotate_changing',
      seat,
      newChangingDigestHex,
      removeDeviceKeyIdHex: removeDeviceKeyIdHex ?? null,
    }, atMs)
  }

  /**
   * Emergency vault recovery: rotate BOTH `s_changing` AND `s_lasting` on the Roll.
   * Use when a vault/prover device holding `s_lasting` was compromised: permanently retires
   * compromised `s_lasting` linkability and generates fresh unlinkable ZK marks `M'` going forward.
   */
  rotateLastingSecret(
    seat: number,
    newChangingDigest: Uint8Array,
    newLastingDigest: Uint8Array,
    removeDeviceKeyIdHex?: string,
    atMs = Date.now(),
  ): RollMemberRecord {
    const newChangingDigestHex = bytesToHex(requireBytes32(newChangingDigest, 'newChangingDigest'))
    const newLastingDigestHex = bytesToHex(requireBytes32(newLastingDigest, 'newLastingDigest'))
    if (removeDeviceKeyIdHex !== undefined) requireHex32(removeDeviceKeyIdHex, 'removeDeviceKeyIdHex')
    return this.#commit({
      kind: 'rotate_lasting',
      seat,
      newChangingDigestHex,
      newLastingDigestHex,
      removeDeviceKeyIdHex: removeDeviceKeyIdHex ?? null,
    }, atMs)
  }

  /** Revoke a member's seat completely (empties commitment to `vacantSeat` and clears cohorts/devices). */
  revokeMember(seat: number, atMs = Date.now()): RollMemberRecord {
    const m = this.#requireSeat(seat)
    return m.revoked ? m : this.#commit({ kind: 'revoke', seat }, atMs)
  }

  /**
   * Reinstate a previously revoked seat in place (preserving the exact same seat index and 1-person-1-seat invariant).
   * Requires a fresh `newChangingDigest` so stolen prior secrets stay permanently dead; optionally rotates `s_lasting`,
   * attaches an initial device, updates handle commitment, and restores or resets continuous tenure.
   */
  reinstateMember(
    seat: number,
    params: {
      readonly newChangingDigest: Uint8Array
      readonly newLastingDigest?: Uint8Array | null
      readonly deviceKeyIdHex?: string | null
      readonly handleCommitment?: Uint8Array | null
      readonly paidUntilMs: number | null
      readonly standing: boolean
      readonly preserveContinuousTenure: boolean
      readonly atMs?: number
    },
  ): RollMemberRecord {
    const m = this.#requireSeat(seat)
    if (!m.revoked) throw new Error(`ROLL_SEAT_NOT_REVOKED: seat ${seat} is not revoked`)
    const newChangingDigestHex = bytesToHex(requireBytes32(params.newChangingDigest, 'newChangingDigest'))
    const newLastingDigestHex = params.newLastingDigest != null
      ? bytesToHex(requireBytes32(params.newLastingDigest, 'newLastingDigest'))
      : null
    const deviceKeyIdHex = params.deviceKeyIdHex != null
      ? requireHex32(params.deviceKeyIdHex, 'deviceKeyIdHex')
      : null
    const handleCommitmentHex = params.handleCommitment === undefined
      ? m.handleCommitmentHex
      : params.handleCommitment === null
        ? null
        : bytesToHex(requireBytes32(params.handleCommitment, 'handleCommitment'))
    validatePaidUntilMs(params.paidUntilMs)
    const nowMs = params.atMs ?? Date.now()
    return this.#commit({
      kind: 'reinstate',
      seat,
      newChangingDigestHex,
      newLastingDigestHex,
      deviceKeyIdHex,
      handleCommitmentHex,
      paidUntilMs: params.paidUntilMs,
      standing: params.standing,
      preserveContinuousTenure: params.preserveContinuousTenure,
    }, nowMs)
  }

  /** Publish a synchronized seasonal anonymity roll snapshot (e.g. weekly roll for ZK proofs). */
  publishWeeklySnapshot(seasonId: string, validUntilMs: number, atMs = Date.now()): RollSnapshot {
    const snapshot = this.#applyWeeklySnapshot(seasonId, validUntilMs, atMs)
    this.#appendLogEntry({ kind: 'weekly_snapshot', seasonId, validUntilMs }, atMs)
    return snapshot
  }

  /** Produce a fresh ML-DSA-65 signed RollPoint for the current tree state. */
  signPoint(atMs = Date.now()): RollPoint {
    const unsigned: Omit<RollPoint, 'signatureHex'> = {
      version: 1,
      rollLogId: this.rollLogId,
      epoch: this.#epoch,
      placeMs: this.#placeMs,
      atMs,
      ...this.#rootsNow(atMs),
      signerPublicKeyHex: this.signerPublicKeyHex,
    }
    const sig = signBytes(this.#signer, POINT_SIGN_DOMAIN, pointSigningBytes(unsigned))
    const point: RollPoint = { ...unsigned, signatureHex: bytesToHex(sig) }
    this.#latestPoint = point
    return point
  }

  /** Produce a compact ~1.6 KB Named seat proof (`showRight`) committing `(seat, device, cohort, subjectCommitment[, handleCommitment])` under one authorityRoot. */
  openNamedRight(
    seat: number,
    deviceKeyIdHex: string,
    audience: string,
    binding: NamedSeatBinding,
  ): {
    readonly point: RollPoint
    readonly shown: NamedSeatProofPayload
  } | null {
    const m = this.#requireSeat(seat)
    if (m.revoked || !this.#tree) return null
    const cohort = Object.hasOwn(AUDIENCE_COHORTS, audience)
      ? AUDIENCE_COHORTS[audience as keyof typeof AUDIENCE_COHORTS]
      : -1
    if (cohort < 0) return null
    if (!HEX_32_RE.test(deviceKeyIdHex)) return null
    let expectedSubjectHex: string
    try {
      expectedSubjectHex = bytesToHex(rollSubjectCommitment(binding.accountId, binding.subjectSalt))
    } catch {
      return null
    }
    if (expectedSubjectHex !== m.subjectCommitmentHex) return null
    const wantHandle = binding.includeHandle ?? Boolean(m.handleCommitmentHex && binding.handle && binding.handleSalt)
    if (wantHandle) {
      if (!m.handleCommitmentHex || !binding.handle || !binding.handleSalt) return null
      let expectedHandleHex: string
      try {
        expectedHandleHex = bytesToHex(rollHandleCommitment(binding.handle, binding.handleSalt))
      } catch {
        return null
      }
      if (expectedHandleHex !== m.handleCommitmentHex) return null
    }
    const shown = showRight(
      this.#tree,
      audience,
      {
        fact: hexToBytes(m.lastFactHex),
        seat: m.seat,
        devices: m.devices.map(hexToBytes),
        cohorts: memberCohortsList(m),
        subject: hexToBytes(m.subjectCommitmentHex),
        ...(m.handleCommitmentHex ? { handle: hexToBytes(m.handleCommitmentHex) } : {}),
      },
      hexToBytes(deviceKeyIdHex),
      cohort,
      { subject: true, handle: wantHandle },
    )
    if (!shown) return null
    return {
      point: this.latestPoint,
      shown: {
        seat: shown.seat,
        cohort: shown.cohort,
        untilMinute: shown.until,
        slotsHex: bytesToHex(shown.slots),
        proofHex: bytesToHex(shown.proof),
        accountId: binding.accountId,
        subjectSaltHex: bytesToHex(binding.subjectSalt),
        ...(wantHandle ? { handle: binding.handle!, handleSaltHex: bytesToHex(binding.handleSalt!), handleAttested: true } : {}),
      },
    }
  }

  /**
   * Export the public, zero-PII seats bundle for cacheable whole-tree download.
   * Clients verify `point.signatureHex` and compute `openZkSeatWitnessFromPublicSeats(bundle, mySeat)`
   * 100% locally so the server NEVER observes which seat is proving!
   */
  exportPublicSeatsBundle(): PublicSeatsBundle {
    if (!this.#tree) this.#rebuildTree(Date.now())
    const seats: PublicSeatEntry[] = this.#members.map((m, i) => {
      const u = memberUnnamedSeat(m)
      return {
        seat: i,
        record64Hex: bytesToHex(this.#seatRecords[i]!),
        unnamed: {
          whoHex: bytesToHex(u.who),
          cohorts: u.cohorts.toString(),
          ending: u.ending.toString(),
          end: u.end,
          secretSince: u.secretSince,
          memberSince: u.memberSince,
        },
      }
    })
    return {
      version: 1,
      point: this.latestPoint,
      seats,
    }
  }

  /** Extract the exact `SeatsListWitness` and `UnnamedSeat` for generating a Plonky3 ZK proof. */
  openZkSeatWitness(seat: number): {
    readonly point: RollPoint
    readonly unnamed: UnnamedSeat
    readonly listWitness: SeatsListWitness
  } {
    const m = this.#requireSeat(seat)
    if (!this.#tree) this.#rebuildTree(Date.now())
    const witnessBytes = this.#tree!.prove(['seats', seat])
    const listWitness = extractSeatsListWitness(witnessBytes, seat)
    return {
      point: this.latestPoint,
      unnamed: memberUnnamedSeat(m),
      listWitness,
    }
  }

  release(): void {
    this.#tree?.release()
    this.#tree = null
  }

  #appendLogEntry(action: RollLogAction, atMs: number): RollLogEntry {
    const { authorityRootHex, seatsRootHex, seatsCount } = this.#rootsNow(atMs)
    const prevEntryHashHex = this.#log.length > 0 ? this.#log[this.#log.length - 1]!.entryHashHex : ZERO_HASH_HEX
    const body: Omit<RollLogEntry, 'entryHashHex' | 'signatureHex'> = {
      version: 1,
      seq: this.#log.length + 1,
      rollLogId: this.rollLogId,
      epoch: this.#epoch,
      atMs,
      prevEntryHashHex,
      action,
      authorityRootHex,
      seatsRootHex,
      seatsCount,
      signerPublicKeyHex: this.signerPublicKeyHex,
    }
    const entryHash = sha256Sync(concatBytes(utf8(ROLL_LOG_ENTRY_DOMAIN), rollLogEntryBodyBytes(body)))
    const entryHashHex = bytesToHex(entryHash)
    const sig = signBytes(this.#signer, ROLL_LOG_ENTRY_DOMAIN, entryHash)
    const entry: RollLogEntry = { ...body, entryHashHex, signatureHex: bytesToHex(sig) }
    this.#log.push(entry)
    return entry
  }

  /** The one way that the Roll changes: as `fromLog` replays it, then written down. */
  #commit(action: Exclude<RollLogAction, { readonly kind: 'weekly_snapshot' }>, atMs: number): RollMemberRecord {
    this.#applyActionNoLog(action, atMs)
    this.#appendLogEntry(action, atMs)
    return this.#members[action.seat]!
  }

  #applyActionNoLog(action: RollLogAction, atMs: number): void {
    switch (action.kind) {
      case 'admit': {
        if (action.seat !== this.#members.length) {
          throw new Error(`ROLL_LOG_STATE_MISMATCH: admit seat ${action.seat} !== expected ${this.#members.length}`)
        }
        requireHex32(action.subjectCommitmentHex, 'subjectCommitmentHex')
        if (action.handleCommitmentHex !== null) requireHex32(action.handleCommitmentHex, 'handleCommitmentHex')
        requireHex32(action.deviceKeyIdHex, 'deviceKeyIdHex')
        requireHex32(action.changingDigestHex, 'changingDigestHex')
        requireHex32(action.lastingDigestHex, 'lastingDigestHex')
        validatePaidUntilMs(action.paidUntilMs)
        if (this.#members.some(m => m.subjectCommitmentHex === action.subjectCommitmentHex)) {
          throw new Error('ROLL_MEMBER_EXISTS: subject commitment already holds a seat')
        }
        this.#epoch += 1
        this.#placeMs = Math.max(atMs, this.#placeMs + 1)
        const fact = nextFactHash(this.rollLogId, this.#epoch, `admit:${action.seat}:${action.subjectCommitmentHex}`)
        const commitment = memberCommitment(hexToBytes(action.changingDigestHex), hexToBytes(action.lastingDigestHex))
        const atMin = Math.max(1, startMinute(atMs))
        const activePaid = action.paidUntilMs !== null && action.paidUntilMs > atMs
        this.#members.push({
          seat: action.seat,
          subjectCommitmentHex: action.subjectCommitmentHex,
          handleCommitmentHex: action.handleCommitmentHex,
          devices: [action.deviceKeyIdHex],
          changingDigestHex: action.changingDigestHex,
          lastingDigestHex: action.lastingDigestHex,
          seatCommitmentHex: bytesToHex(commitment),
          verifiedHuman: !action.isAgent,
          paidUntilMs: action.paidUntilMs,
          standing: action.standing,
          isAgent: action.isAgent,
          secretSinceMin: Math.max(1, atMin - 1),
          continuousSinceMin: activePaid ? atMin : 0,
          lastPaidEndMin: action.paidUntilMs !== null ? endMinute(action.paidUntilMs) : 0,
          lastFactHex: bytesToHex(fact),
          revoked: false,
        })
        this.#writeSeat(action.seat, [], atMs)
        return
      }
      case 'renew':
        this.#applyRenew(action.seat, action.paidUntilMs, atMs)
        return
      case 'set_standing':
        this.#applySetStanding(action.seat, action.standing, atMs)
        return
      case 'add_device':
        this.#applyAddDevice(action.seat, action.deviceKeyIdHex, atMs)
        return
      case 'rotate_changing':
        requireHex32(action.newChangingDigestHex, 'newChangingDigestHex')
        if (action.removeDeviceKeyIdHex !== null) requireHex32(action.removeDeviceKeyIdHex, 'removeDeviceKeyIdHex')
        this.#applyRotateChanging(action.seat, hexToBytes(action.newChangingDigestHex), action.removeDeviceKeyIdHex ?? undefined, atMs)
        return
      case 'rotate_lasting':
        requireHex32(action.newChangingDigestHex, 'newChangingDigestHex')
        requireHex32(action.newLastingDigestHex, 'newLastingDigestHex')
        if (action.removeDeviceKeyIdHex !== null) requireHex32(action.removeDeviceKeyIdHex, 'removeDeviceKeyIdHex')
        this.#applyRotateLasting(
          action.seat,
          hexToBytes(action.newChangingDigestHex),
          hexToBytes(action.newLastingDigestHex),
          action.removeDeviceKeyIdHex ?? undefined,
          atMs,
        )
        return
      case 'revoke':
        this.#applyRevoke(action.seat, atMs)
        return
      case 'reinstate':
        this.#applyReinstate(action, atMs)
        return
      case 'weekly_snapshot':
        this.#applyWeeklySnapshot(action.seasonId, action.validUntilMs, atMs)
        return
    }
  }

  #applyRenew(seat: number, paidUntilMs: number | null, atMs: number): RollMemberRecord {
    const m = this.#requireHeld(seat)
    validatePaidUntilMs(paidUntilMs)
    const prev = m.paidUntilMs ?? 0
    const next = paidUntilMs ?? 0
    const atMin = Math.max(1, startMinute(atMs))
    const nowFloorMin = endMinute(atMs)
    let continuousSinceMin = m.continuousSinceMin
    let lastPaidEndMin = m.lastPaidEndMin
    if (paidUntilMs === null) {
      if (m.paidUntilMs !== null) {
        lastPaidEndMin = Math.min(endMinute(m.paidUntilMs), nowFloorMin)
      }
      if (continuousSinceMin > 0 && lastPaidEndMin > 0 && (nowFloorMin - lastPaidEndMin) > GRACE_WINDOW_MIN) {
        continuousSinceMin = 0
      }
    } else {
      const nextEndMin = endMinute(paidUntilMs)
      if (paidUntilMs <= atMs) {
        lastPaidEndMin = nextEndMin
        if (continuousSinceMin > 0 && (nowFloorMin - nextEndMin) > GRACE_WINDOW_MIN) {
          continuousSinceMin = 0
        }
      } else {
        const prevEndMin = m.paidUntilMs !== null ? endMinute(m.paidUntilMs) : m.lastPaidEndMin
        if (continuousSinceMin > 0 && prevEndMin > 0) {
          const gapMin = Math.max(0, nowFloorMin - prevEndMin)
          if (gapMin > GRACE_WINDOW_MIN) continuousSinceMin = atMin
        } else {
          continuousSinceMin = atMin
        }
        lastPaidEndMin = nextEndMin
      }
    }
    this.#epoch += 1
    this.#placeMs = Math.max(atMs, this.#placeMs + 1)
    const fact = nextFactHash(this.rollLogId, this.#epoch, `renew:${seat}:${next}`)
    const updated: RollMemberRecord = {
      ...m,
      paidUntilMs,
      continuousSinceMin,
      lastPaidEndMin,
      lastFactHex: bytesToHex(fact),
    }
    this.#members[seat] = updated
    const lost: (keyof typeof AUDIENCE_COHORTS)[] = next < prev
      ? (m.verifiedHuman && !m.isAgent ? [AUDIENCE_CURRENT_MEMBER, AUDIENCE_VOTING_MEMBER] : [AUDIENCE_CURRENT_MEMBER])
      : []
    this.#writeSeat(seat, lost, atMs)
    return updated
  }

  #applySetStanding(seat: number, standing: boolean, atMs: number): RollMemberRecord {
    const m = this.#requireHeld(seat)
    this.#epoch += 1
    this.#placeMs = Math.max(atMs, this.#placeMs + 1)
    const fact = nextFactHash(this.rollLogId, this.#epoch, `set-standing:${seat}:${standing ? 1 : 0}`)
    const updated: RollMemberRecord = {
      ...m,
      standing,
      lastFactHex: bytesToHex(fact),
    }
    this.#members[seat] = updated
    this.#writeSeat(seat, m.standing && !standing ? [AUDIENCE_STANDING] : [], atMs)
    return updated
  }

  #applyAddDevice(seat: number, deviceKeyIdHex: string, atMs: number): RollMemberRecord {
    requireHex32(deviceKeyIdHex, 'deviceKeyIdHex')
    const m = this.#requireHeld(seat)
    if (m.devices.includes(deviceKeyIdHex)) return m
    this.#epoch += 1
    this.#placeMs = Math.max(atMs, this.#placeMs + 1)
    const fact = nextFactHash(this.rollLogId, this.#epoch, `add-device:${seat}:${deviceKeyIdHex}`)
    const updated: RollMemberRecord = { ...m, devices: [...m.devices, deviceKeyIdHex], lastFactHex: bytesToHex(fact) }
    this.#members[seat] = updated
    this.#writeSeat(seat, [], atMs)
    return updated
  }

  #applyRotateChanging(seat: number, newChangingDigest: Uint8Array, removeDeviceKeyIdHex: string | undefined, atMs: number): RollMemberRecord {
    const m = this.#requireHeld(seat)
    if (!m.lastingDigestHex) throw new Error(`ROLL_SEAT: seat ${seat} has no lasting digest`)
    this.#epoch += 1
    this.#placeMs = Math.max(atMs, this.#placeMs + 1)
    const fact = nextFactHash(this.rollLogId, this.#epoch, `rotate:${seat}`)
    const commitment = memberCommitment(newChangingDigest, hexToBytes(m.lastingDigestHex))
    const devices = removeDeviceKeyIdHex ? m.devices.filter(d => d !== removeDeviceKeyIdHex) : [...m.devices]
    const updated: RollMemberRecord = {
      ...m,
      devices,
      changingDigestHex: bytesToHex(newChangingDigest),
      seatCommitmentHex: bytesToHex(commitment),
      secretSinceMin: Math.max(1, endMinute(atMs)),
      lastFactHex: bytesToHex(fact),
    }
    this.#members[seat] = updated
    this.#writeSeat(seat, AUDIENCES, atMs)
    return updated
  }

  #applyRotateLasting(
    seat: number,
    newChangingDigest: Uint8Array,
    newLastingDigest: Uint8Array,
    removeDeviceKeyIdHex: string | undefined,
    atMs: number,
  ): RollMemberRecord {
    const m = this.#requireHeld(seat)
    this.#epoch += 1
    this.#placeMs = Math.max(atMs, this.#placeMs + 1)
    const fact = nextFactHash(this.rollLogId, this.#epoch, `rotate-lasting:${seat}`)
    const commitment = memberCommitment(newChangingDigest, newLastingDigest)
    const devices = removeDeviceKeyIdHex ? m.devices.filter(d => d !== removeDeviceKeyIdHex) : [...m.devices]
    const updated: RollMemberRecord = {
      ...m,
      devices,
      changingDigestHex: bytesToHex(newChangingDigest),
      lastingDigestHex: bytesToHex(newLastingDigest),
      seatCommitmentHex: bytesToHex(commitment),
      secretSinceMin: Math.max(1, endMinute(atMs)),
      lastFactHex: bytesToHex(fact),
    }
    this.#members[seat] = updated
    this.#writeSeat(seat, AUDIENCES, atMs)
    return updated
  }

  #applyRevoke(seat: number, atMs: number): RollMemberRecord {
    const m = this.#requireHeld(seat)
    this.#epoch += 1
    this.#placeMs = Math.max(atMs, this.#placeMs + 1)
    const fact = nextFactHash(this.rollLogId, this.#epoch, `revoke:${seat}`)
    const vacant = vacantSeat(hexToBytes(m.seatCommitmentHex), fact)
    const nowFloorMin = endMinute(atMs)
    const lastPaidEndMin = m.paidUntilMs !== null ? Math.min(endMinute(m.paidUntilMs), nowFloorMin) : m.lastPaidEndMin
    const updated: RollMemberRecord = {
      ...m,
      devices: [],
      changingDigestHex: null,
      seatCommitmentHex: bytesToHex(vacant),
      verifiedHuman: false,
      paidUntilMs: null,
      standing: false,
      secretSinceMin: 0,
      lastPaidEndMin,
      lastFactHex: bytesToHex(fact),
      revoked: true,
    }
    this.#members[seat] = updated
    this.#writeSeat(seat, AUDIENCES, atMs)
    return updated
  }

  #applyReinstate(
    action: Extract<RollLogAction, { readonly kind: 'reinstate' }>,
    atMs: number,
  ): RollMemberRecord {
    const m = this.#requireSeat(action.seat)
    if (!m.revoked) throw new Error(`ROLL_SEAT_NOT_REVOKED: seat ${action.seat} is not revoked`)
    requireHex32(action.newChangingDigestHex, 'newChangingDigestHex')
    if (action.newLastingDigestHex !== null) requireHex32(action.newLastingDigestHex, 'newLastingDigestHex')
    if (action.deviceKeyIdHex !== null) requireHex32(action.deviceKeyIdHex, 'deviceKeyIdHex')
    if (action.handleCommitmentHex !== null) requireHex32(action.handleCommitmentHex, 'handleCommitmentHex')
    validatePaidUntilMs(action.paidUntilMs)
    const effectiveLastingHex = action.newLastingDigestHex ?? m.lastingDigestHex
    if (!effectiveLastingHex) {
      throw new Error(`ROLL_SEAT: seat ${action.seat} requires newLastingDigest on reinstate`)
    }
    this.#epoch += 1
    this.#placeMs = Math.max(atMs, this.#placeMs + 1)
    const fact = nextFactHash(this.rollLogId, this.#epoch, `reinstate:${action.seat}`)
    const commitment = memberCommitment(hexToBytes(action.newChangingDigestHex), hexToBytes(effectiveLastingHex))
    const atMin = Math.max(1, startMinute(atMs))
    const nowFloorMin = endMinute(atMs)
    const withinGrace = action.preserveContinuousTenure
      && m.continuousSinceMin > 0
      && m.lastPaidEndMin > 0
      && Math.max(0, nowFloorMin - m.lastPaidEndMin) <= GRACE_WINDOW_MIN
    let continuousSinceMin: number
    let lastPaidEndMin: number
    if (action.paidUntilMs !== null && action.paidUntilMs > atMs) {
      continuousSinceMin = withinGrace ? m.continuousSinceMin : atMin
      lastPaidEndMin = endMinute(action.paidUntilMs)
    } else {
      continuousSinceMin = withinGrace ? m.continuousSinceMin : 0
      lastPaidEndMin = action.paidUntilMs !== null ? endMinute(action.paidUntilMs) : (withinGrace ? m.lastPaidEndMin : 0)
    }
    const updated: RollMemberRecord = {
      ...m,
      handleCommitmentHex: action.handleCommitmentHex,
      devices: action.deviceKeyIdHex !== null ? [action.deviceKeyIdHex] : [],
      changingDigestHex: action.newChangingDigestHex,
      lastingDigestHex: effectiveLastingHex,
      seatCommitmentHex: bytesToHex(commitment),
      verifiedHuman: !m.isAgent,
      paidUntilMs: action.paidUntilMs,
      standing: action.standing,
      secretSinceMin: Math.max(1, endMinute(atMs)),
      continuousSinceMin,
      lastPaidEndMin,
      lastFactHex: bytesToHex(fact),
      revoked: false,
    }
    this.#members[action.seat] = updated
    this.#writeSeat(action.seat, [], atMs)
    return updated
  }

  #applyWeeklySnapshot(seasonId: string, validUntilMs: number, atMs: number): RollSnapshot {
    const point = this.signPoint(atMs)
    const snapshot: RollSnapshot = { seasonId, closedAtMs: atMs, validUntilMs, point }
    this.#weeklySnapshots.push(snapshot)
    return snapshot
  }

  #requireSeat(seat: number): RollMemberRecord {
    const m = this.#members[seat]
    if (!m) throw new Error(`ROLL_SEAT_UNKNOWN: no seat ${seat}`)
    return m
  }

  /** A revoked seat stays empty until explicitly reinstated on the same seat via `reinstateMember`. */
  #requireHeld(seat: number): RollMemberRecord {
    const m = this.#requireSeat(seat)
    if (m.revoked) throw new Error(`ROLL_SEAT_REVOKED: seat ${seat} is revoked`)
    return m
  }

  #audienceRow(name: keyof typeof AUDIENCE_COHORTS): AudienceRow {
    const cohort = AUDIENCE_COHORTS[name]
    return {
      may: [name],
      at: 'namlu',
      cohorts: { [String(cohort)]: NO_END },
      agents: [],
      bits: { [String(cohort)]: cohort },
      lost: this.#audienceLost[name] ?? 0,
      left: encodeLeft({
        since: 0,
        seats: this.#audienceLeft[name] ?? [],
      }),
    }
  }

  #seatRecordsOf(members: readonly RollMemberRecord[]): readonly Uint8Array[] {
    return seatRecords(
      members.map(m => ({
        fact: hexToBytes(m.lastFactHex),
        seat: m.seat,
        devices: m.devices.map(hexToBytes),
        cohorts: memberCohortsList(m),
        ...(m.revoked ? {} : { subject: hexToBytes(m.subjectCommitmentHex) }),
        ...(!m.revoked && m.handleCommitmentHex ? { handle: hexToBytes(m.handleCommitmentHex) } : {}),
        unnamed: encodeUnnamed(memberUnnamedSeat(m)),
      })),
    )
  }

  /** Writes a seat that has changed, and that it has left the audiences `lost`. The rest of the tree stays as it is. */
  #writeSeat(seat: number, lost: readonly (keyof typeof AUDIENCE_COHORTS)[], atMs: number): void {
    for (const name of lost) {
      this.#audienceLost[name] = this.#placeMs
      const list = (this.#audienceLeft[name] ??= [])
      list.push([seat, this.#placeMs])
      if (list.length > 32) list.splice(0, list.length - 32)
    }
    const before = this.#tree
    if (before === null) return this.#rebuildTree(atMs)
    const record = this.#seatRecordsOf([this.#members[seat]!])[0]!
    this.#seatRecords[seat] = record
    this.#show(before.with([
      ...lost.map(name => ({ path: ['audience', name], value: this.#audienceRow(name) })),
      { path: ['seats', seat], record },
    ]), atMs)
    before.release()
  }

  #rebuildTree(atMs: number): void {
    this.#tree?.release()
    this.#tree = null
    const base = Tree.of({ audience: Object.fromEntries(AUDIENCES.map(name => [name, this.#audienceRow(name)])), seats: [] })
    this.#seatRecords = this.#members.length === 0 ? [] : [...this.#seatRecordsOf(this.#members)]
    if (this.#seatRecords.length === 0) return this.#show(base, atMs)
    this.#show(base.with(this.#seatRecords.map((record, i) => ({ path: ['seats', i], record }))), atMs)
    base.release()
  }

  /** `tree` is that of the Roll from now on. */
  #show(tree: ReturnType<Tree['with']>, atMs: number): void {
    if (!(tree instanceof Tree)) throw new Error('ROLL_TREE: unexpected incomplete state tree')
    const seats = this.#members.length > 0 ? seatsMerkleSummary(tree) : { root: new Uint8Array(32), depth: 1, count: 0 }
    this.#tree = tree
    this.#roots = { authorityRootHex: bytesToHex(tree.root), seatsRootHex: bytesToHex(seats.root), seatsDepth: seats.depth, seatsCount: seats.count }
    this.#changedAtMs = atMs
    this.#latestPoint = null
  }

  #rootsNow(atMs: number): RollRoots {
    if (this.#roots === null) this.#rebuildTree(atMs)
    return this.#roots!
  }
}

/** Statelessly verify a Named seat proof against a verified `RollPoint`, proving `(seat, device, cohort, accountId[, handle])` via salted commitments under one authorityRoot. */
export function verifyNamedRight(
  point: RollPoint,
  ask: {
    readonly audience: string
    readonly deviceKeyIdHex: string
    readonly atMs: number
    readonly accountId?: string
    readonly handle?: string | null
  },
  shown: NamedSeatProofPayload,
  trustedSignerPublicKeyHex: string,
): HeldRight | null {
  if (!verifyRollPoint(point, trustedSignerPublicKeyHex)) return null
  const expectedAccountId = ask.accountId ?? shown.accountId
  if (typeof expectedAccountId !== 'string' || expectedAccountId.length === 0 || shown.accountId !== expectedAccountId) {
    return null
  }
  if (typeof shown.subjectSaltHex !== 'string' || !HEX_32_RE.test(shown.subjectSaltHex)) {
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
    const decoded: ShownRight = {
      seat: shown.seat,
      cohort: shown.cohort,
      until: shown.untilMinute,
      slots: hexToBytes(shown.slotsHex),
      proof: hexToBytes(shown.proofHex),
    }
    return checkRight(
      hexToBytes(point.authorityRootHex),
      {
        audience: ask.audience,
        device: hexToBytes(ask.deviceKeyIdHex),
        at: ask.atMs,
        subject: subjectDigest,
        ...(handleDigest !== undefined ? { handle: handleDigest } : {}),
      },
      decoded,
    )
  } catch {
    return null
  }
}

/**
 * Zero-leak local witness builder: verifies a public `PublicSeatsBundle` against the signed
 * `RollPoint`, rebuilds the `seats` Merkle tree locally, asserts byte-for-byte equality with
 * `point.seatsRootHex`, and extracts `listWitness` + `unnamed` for `seat` with ZERO server query!
 */
export function openZkSeatWitnessFromPublicSeats(
  bundle: PublicSeatsBundle,
  seat: number,
  trustedSignerPublicKeyHex: string,
): {
  readonly point: RollPoint
  readonly unnamed: UnnamedSeat
  readonly listWitness: SeatsListWitness
} {
  if (bundle.version !== 1) throw new Error('PUBLIC_SEATS_INVALID: unsupported bundle version')
  if (!verifyRollPoint(bundle.point, trustedSignerPublicKeyHex)) {
    throw new Error('PUBLIC_SEATS_INVALID: roll point signature check failed')
  }
  if (bundle.seats.length !== bundle.point.seatsCount) {
    throw new Error(`PUBLIC_SEATS_INVALID: seat count mismatch (${bundle.seats.length} != ${bundle.point.seatsCount})`)
  }
  const entry = bundle.seats[seat]
  if (!entry || entry.seat !== seat) {
    throw new Error(`PUBLIC_SEATS_INVALID: seat ${seat} not found in bundle`)
  }
  const base = Tree.of({ seats: [] })
  const edits = bundle.seats.map((s, i) => ({
    path: ['seats', i] as const,
    record: hexToBytes(s.record64Hex),
  }))
  const built = base.with(edits)
  base.release()
  if (!(built instanceof Tree)) throw new Error('PUBLIC_SEATS_INVALID: incomplete tree')
  try {
    const summary = seatsMerkleSummary(built)
    if (bytesToHex(summary.root) !== bundle.point.seatsRootHex) {
      throw new Error('PUBLIC_SEATS_INVALID: seats Merkle root does not match signed RollPoint')
    }
    const witnessBytes = built.prove(['seats', seat])
    const listWitness = extractSeatsListWitness(witnessBytes, seat)
    if (bytesToHex(listWitness.root) !== bundle.point.seatsRootHex) {
      throw new Error('PUBLIC_SEATS_INVALID: witness root mismatch')
    }
    const unnamed: UnnamedSeat = {
      who: hexToBytes(entry.unnamed.whoHex),
      cohorts: BigInt(entry.unnamed.cohorts),
      ending: BigInt(entry.unnamed.ending),
      end: entry.unnamed.end,
      secretSince: entry.unnamed.secretSince,
      memberSince: entry.unnamed.memberSince,
    }
    return { point: bundle.point, unnamed, listWitness }
  } finally {
    built.release()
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

export { MINUTE, NO_END }
