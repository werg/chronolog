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
import { bytesToHex, concatBytes, encodeCanonicalCbor, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { memberCommitment, vacantSeat } from '@chronolog/crypto'
import { seatHandleDigest, seatRecords, seatSubjectDigest, showRight, Tree } from '@chronolog/state-tree'
import { extractSeatsListWitness, seatsMerkleSummary, type SeatsListWitness } from '@chronolog/state-tree/witnesses'
import { checkRight, type HeldRight, type ShownRight } from '@chronolog/state-tree/rights'
import { mldsaKeyPairFromSeed, signBytes, verifyBytes, type MlDsaKeyPair } from './device-keys.js'

/** Well-known cohorts in Namlu's Membership Roll. */
export const COHORT_VERIFIED_HUMAN = 0
export const COHORT_CURRENT_MEMBER = 1
export const COHORT_STANDING = 2
export const COHORT_AGENT = 3

/** Standard audiences declared on the Membership Roll. */
export const AUDIENCE_ADMITTED = 'admitted'
export const AUDIENCE_CURRENT_MEMBER = 'current_member'
export const AUDIENCE_STANDING = 'standing'
/** The cohort that an audience is made of. */
const AUDIENCE_COHORTS = {
  [AUDIENCE_ADMITTED]: COHORT_VERIFIED_HUMAN,
  [AUDIENCE_CURRENT_MEMBER]: COHORT_CURRENT_MEMBER,
  [AUDIENCE_STANDING]: COHORT_STANDING,
} as const
const AUDIENCES = [AUDIENCE_ADMITTED, AUDIENCE_CURRENT_MEMBER, AUDIENCE_STANDING] as const

const POINT_SIGN_DOMAIN = 'chronolog/roll-point/v1:'
const ROLL_LOG_ENTRY_DOMAIN = 'chronolog/roll-log-entry/v1:'
const ZERO_HASH_HEX = '0'.repeat(64)

export type RollLogAction =
  | {
      readonly kind: 'admit'
      readonly seat: number
      readonly accountId: string
      readonly handle?: string | null
      readonly homeLogId: string | null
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
  | { readonly kind: 'revoke'; readonly seat: number }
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
  readonly accountId: string
  readonly handle?: string | null
  readonly homeLogId: string | null
  readonly devices: string[] // keyIdHex[]
  readonly changingDigestHex: string | null
  readonly lastingDigestHex: string | null
  readonly seatCommitmentHex: string
  readonly verifiedHuman: boolean
  readonly paidUntilMs: number | null
  readonly standing: boolean
  readonly isAgent: boolean
  readonly secretSinceMin: number
  readonly memberSinceMin: number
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

export interface NamedSeatProofPayload {
  readonly seat: number
  readonly cohort: number
  readonly untilMinute: number
  readonly slotsHex: string
  readonly proofHex: string
  readonly accountId: string
  readonly handle?: string | null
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
        action.accountId,
        action.homeLogId,
        action.deviceKeyIdHex,
        action.changingDigestHex,
        action.lastingDigestHex,
        action.paidUntilMs !== null ? BigInt(action.paidUntilMs) : null,
        action.standing,
        action.isAgent,
        ...(action.handle ? [action.handle] : []),
      ]
    case 'renew':
      return [action.kind, BigInt(action.seat), action.paidUntilMs !== null ? BigInt(action.paidUntilMs) : null]
    case 'add_device':
      return [action.kind, BigInt(action.seat), action.deviceKeyIdHex]
    case 'rotate_changing':
      return [action.kind, BigInt(action.seat), action.newChangingDigestHex, action.removeDeviceKeyIdHex]
    case 'rotate_lasting':
      return [action.kind, BigInt(action.seat), action.newChangingDigestHex, action.newLastingDigestHex, action.removeDeviceKeyIdHex]
    case 'revoke':
      return [action.kind, BigInt(action.seat)]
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
    end = endMinute(member.paidUntilMs)
  }
  return {
    who: hexToBytes(member.seatCommitmentHex),
    cohorts,
    ending,
    end,
    secretSince: member.secretSinceMin,
    memberSince: member.memberSinceMin,
  }
}

function memberCohortsList(member: RollMemberRecord): Array<readonly [number, number]> {
  if (member.revoked) return []
  const list: Array<readonly [number, number]> = []
  if (member.verifiedHuman) list.push([COHORT_VERIFIED_HUMAN, NO_END])
  if (member.paidUntilMs !== null) list.push([COHORT_CURRENT_MEMBER, endMinute(member.paidUntilMs)])
  if (member.standing) list.push([COHORT_STANDING, NO_END])
  if (member.isAgent) list.push([COHORT_AGENT, NO_END])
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
      ? { ...state.audienceLost }
      : { [AUDIENCE_ADMITTED]: 0, [AUDIENCE_CURRENT_MEMBER]: 0, [AUDIENCE_STANDING]: 0 }
    this.#audienceLeft = state
      ? Object.fromEntries(Object.entries(state.audienceLeft).map(([k, v]) => [k, v.map(x => [x[0], x[1]] as [number, number])]))
      : { [AUDIENCE_ADMITTED]: [], [AUDIENCE_CURRENT_MEMBER]: [], [AUDIENCE_STANDING]: [] }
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

  findMemberByAccount(accountId: string): RollMemberRecord | undefined {
    return this.#members.find(m => m.accountId === accountId)
  }

  /** Admit a verified human (or agent) into the Membership Roll, assigning a permanent seat number. */
  admitMember(params: {
    readonly accountId: string
    readonly handle?: string | null
    readonly homeLogId?: string | null
    readonly deviceKeyIdHex: string
    readonly changingDigest: Uint8Array
    readonly lastingDigest: Uint8Array
    readonly paidUntilMs: number | null
    readonly standing?: boolean
    readonly isAgent?: boolean
    readonly atMs?: number
  }): RollMemberRecord {
    const existing = this.findMemberByAccount(params.accountId)
    if (existing) throw new Error(`ROLL_MEMBER_EXISTS: account ${params.accountId} already holds seat ${existing.seat}`)
    const nowMs = params.atMs ?? Date.now()
    return this.#commit({
      kind: 'admit',
      seat: this.#members.length,
      accountId: params.accountId,
      ...(params.handle ? { handle: params.handle } : {}),
      homeLogId: params.homeLogId ?? null,
      deviceKeyIdHex: params.deviceKeyIdHex,
      changingDigestHex: bytesToHex(params.changingDigest),
      lastingDigestHex: bytesToHex(params.lastingDigest),
      paidUntilMs: params.paidUntilMs,
      standing: params.standing ?? false,
      isAgent: params.isAgent ?? false,
    }, nowMs)
  }

  /** Extend or update a member's paid-through current-member timestamp (called on Stripe or Ku fee payment). */
  renewMembership(seat: number, paidUntilMs: number | null, atMs = Date.now()): RollMemberRecord {
    return this.#commit({ kind: 'renew', seat, paidUntilMs }, atMs)
  }

  /** Add an authorized Home device keyId to a member's seat (for Named proofs). */
  addDevice(seat: number, deviceKeyIdHex: string, atMs = Date.now()): RollMemberRecord {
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
    return this.#commit({
      kind: 'rotate_changing',
      seat,
      newChangingDigestHex: bytesToHex(newChangingDigest),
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
    return this.#commit({
      kind: 'rotate_lasting',
      seat,
      newChangingDigestHex: bytesToHex(newChangingDigest),
      newLastingDigestHex: bytesToHex(newLastingDigest),
      removeDeviceKeyIdHex: removeDeviceKeyIdHex ?? null,
    }, atMs)
  }

  /** Revoke a member's seat completely (empties commitment to `vacantSeat` and clears cohorts/devices). */
  revokeMember(seat: number, atMs = Date.now()): RollMemberRecord {
    const m = this.#requireSeat(seat)
    return m.revoked ? m : this.#commit({ kind: 'revoke', seat }, atMs)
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

  /** Produce a compact ~1.6 KB Named seat proof (`showRight`) committing `(seat, device, cohort, accountId[, handle])` under one authorityRoot. */
  openNamedRight(
    seat: number,
    deviceKeyIdHex: string,
    audience: string,
    options?: { readonly includeHandle?: boolean },
  ): {
    readonly point: RollPoint
    readonly shown: NamedSeatProofPayload
  } | null {
    const m = this.#requireSeat(seat)
    if (m.revoked || !this.#tree) return null
    const cohort = audience === AUDIENCE_ADMITTED
      ? COHORT_VERIFIED_HUMAN
      : audience === AUDIENCE_CURRENT_MEMBER
        ? COHORT_CURRENT_MEMBER
        : audience === AUDIENCE_STANDING
          ? COHORT_STANDING
          : -1
    if (cohort < 0) return null
    const includeHandle = Boolean(m.handle) && (options?.includeHandle ?? true)
    const shown = showRight(
      this.#tree,
      audience,
      {
        fact: hexToBytes(m.lastFactHex),
        seat: m.seat,
        devices: m.devices.map(hexToBytes),
        cohorts: memberCohortsList(m),
        subject: seatSubjectDigest(m.accountId),
        ...(m.handle ? { handle: seatHandleDigest(m.handle) } : {}),
      },
      hexToBytes(deviceKeyIdHex),
      cohort,
      { subject: true, handle: includeHandle },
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
        accountId: m.accountId,
        ...(includeHandle && m.handle ? { handle: m.handle, handleAttested: true } : {}),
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
        this.#epoch += 1
        this.#placeMs = Math.max(atMs, this.#placeMs + 1)
        const fact = nextFactHash(this.rollLogId, this.#epoch, `admit:${action.seat}:${action.accountId}`)
        const commitment = memberCommitment(hexToBytes(action.changingDigestHex), hexToBytes(action.lastingDigestHex))
        const nowMin = startMinute(atMs)
        this.#members.push({
          seat: action.seat,
          accountId: action.accountId,
          ...(action.handle ? { handle: action.handle } : {}),
          homeLogId: action.homeLogId,
          devices: [action.deviceKeyIdHex],
          changingDigestHex: action.changingDigestHex,
          lastingDigestHex: action.lastingDigestHex,
          seatCommitmentHex: bytesToHex(commitment),
          verifiedHuman: !action.isAgent,
          paidUntilMs: action.paidUntilMs,
          standing: action.standing,
          isAgent: action.isAgent,
          secretSinceMin: Math.max(1, nowMin - 1),
          memberSinceMin: Math.max(1, nowMin - 1),
          lastFactHex: bytesToHex(fact),
          revoked: false,
        })
        this.#writeSeat(action.seat, [], atMs)
        return
      }
      case 'renew':
        this.#applyRenew(action.seat, action.paidUntilMs, atMs)
        return
      case 'add_device':
        this.#applyAddDevice(action.seat, action.deviceKeyIdHex, atMs)
        return
      case 'rotate_changing':
        this.#applyRotateChanging(action.seat, hexToBytes(action.newChangingDigestHex), action.removeDeviceKeyIdHex ?? undefined, atMs)
        return
      case 'rotate_lasting':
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
      case 'weekly_snapshot':
        this.#applyWeeklySnapshot(action.seasonId, action.validUntilMs, atMs)
        return
    }
  }

  #applyRenew(seat: number, paidUntilMs: number | null, atMs: number): RollMemberRecord {
    const m = this.#requireHeld(seat)
    const prev = m.paidUntilMs ?? 0
    const next = paidUntilMs ?? 0
    this.#epoch += 1
    this.#placeMs = Math.max(atMs, this.#placeMs + 1)
    const fact = nextFactHash(this.rollLogId, this.#epoch, `renew:${seat}:${next}`)
    const updated: RollMemberRecord = { ...m, paidUntilMs, lastFactHex: bytesToHex(fact) }
    this.#members[seat] = updated
    this.#writeSeat(seat, next < prev ? [AUDIENCE_CURRENT_MEMBER] : [], atMs)
    return updated
  }

  #applyAddDevice(seat: number, deviceKeyIdHex: string, atMs: number): RollMemberRecord {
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
    const updated: RollMemberRecord = {
      ...m,
      devices: [],
      changingDigestHex: null,
      seatCommitmentHex: bytesToHex(vacant),
      verifiedHuman: false,
      paidUntilMs: null,
      standing: false,
      secretSinceMin: 0,
      memberSinceMin: 0,
      lastFactHex: bytesToHex(fact),
      revoked: true,
    }
    this.#members[seat] = updated
    this.#writeSeat(seat, AUDIENCES, atMs)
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

  /** A revoked seat stays empty: it can't be paid for, get a device or a new secret. */
  #requireHeld(seat: number): RollMemberRecord {
    const m = this.#requireSeat(seat)
    if (m.revoked) throw new Error(`ROLL_SEAT_REVOKED: seat ${seat} is revoked`)
    return m
  }

  #audienceRow(name: keyof typeof AUDIENCE_COHORTS): AudienceRow {
    const cohort = AUDIENCE_COHORTS[name]
    return {
      caps: [name],
      target: 'namlu',
      cohorts: { [String(cohort)]: NO_END },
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
        ...(m.revoked ? {} : { subject: seatSubjectDigest(m.accountId) }),
        ...(!m.revoked && m.handle ? { handle: seatHandleDigest(m.handle) } : {}),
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

/** Statelessly verify a Named seat proof against a verified `RollPoint`, proving `(seat, device, cohort, accountId[, handle])` under one authorityRoot. */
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
  let handleDigest: Uint8Array | undefined
  if (shown.handleAttested || (ask.handle !== undefined && ask.handle !== null)) {
    const expectedHandle = ask.handle !== undefined ? ask.handle : shown.handle
    if (typeof expectedHandle !== 'string' || expectedHandle.length === 0 || shown.handle !== expectedHandle) {
      return null
    }
    handleDigest = seatHandleDigest(expectedHandle)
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
        subject: seatSubjectDigest(expectedAccountId),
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
