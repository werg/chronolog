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
import { seatRecords, showRight, Tree } from '@chronolog/state-tree'
import { checkRight, type HeldRight, type ShownRight } from '@chronolog/state-tree/rights'
import { extractSeatsListWitness, seatsMerkleSummary, type SeatsListWitness } from '@chronolog/zk-seat'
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

const POINT_SIGN_DOMAIN = 'chronolog/roll-point/v1:'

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
}

export interface NamedSeatProofPayload {
  readonly seat: number
  readonly cohort: number
  readonly untilMinute: number
  readonly slotsHex: string
  readonly proofHex: string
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

/** Verify a signed Membership Roll point offline against a trusted roll signer public key. */
export function verifyRollPoint(point: RollPoint, trustedSignerPublicKeyHex?: string): boolean {
  if (point.version !== 1) return false
  if (trustedSignerPublicKeyHex && point.signerPublicKeyHex !== trustedSignerPublicKeyHex) return false
  const pub = hexToBytes(point.signerPublicKeyHex)
  const sig = hexToBytes(point.signatureHex)
  const { signatureHex: _, ...unsigned } = point
  return verifyBytes(pub, POINT_SIGN_DOMAIN, pointSigningBytes(unsigned), sig)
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
  #tree: Tree | null = null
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
    this.#audienceLost = state?.audienceLost
      ? { ...state.audienceLost }
      : { [AUDIENCE_ADMITTED]: 0, [AUDIENCE_CURRENT_MEMBER]: 0, [AUDIENCE_STANDING]: 0 }
    this.#audienceLeft = state?.audienceLeft
      ? Object.fromEntries(Object.entries(state.audienceLeft).map(([k, v]) => [k, v.map(x => [x[0], x[1]] as [number, number])]))
      : { [AUDIENCE_ADMITTED]: [], [AUDIENCE_CURRENT_MEMBER]: [], [AUDIENCE_STANDING]: [] }
    this.#members = state?.members ? state.members.map(m => ({ ...m, devices: [...m.devices] })) : []
    this.#weeklySnapshots = state?.weeklySnapshots ? [...state.weeklySnapshots] : []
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
    }
  }

  get signerPublicKeyHex(): string { return bytesToHex(this.#signer.publicKey) }
  get epoch(): number { return this.#epoch }
  get seatCount(): number { return this.#members.length }
  get latestPoint(): RollPoint {
    if (!this.#latestPoint) {
      this.#rebuildTree(Date.now())
    }
    return this.#latestPoint!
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
    const seat = this.#members.length
    this.#epoch += 1
    this.#placeMs = Math.max(nowMs, this.#placeMs + 1)
    const fact = nextFactHash(this.rollLogId, this.#epoch, `admit:${seat}:${params.accountId}`)
    const commitment = memberCommitment(params.changingDigest, params.lastingDigest)
    const nowMin = startMinute(nowMs)
    const record: RollMemberRecord = {
      seat,
      accountId: params.accountId,
      homeLogId: params.homeLogId ?? null,
      devices: [params.deviceKeyIdHex],
      changingDigestHex: bytesToHex(params.changingDigest),
      lastingDigestHex: bytesToHex(params.lastingDigest),
      seatCommitmentHex: bytesToHex(commitment),
      verifiedHuman: !(params.isAgent ?? false),
      paidUntilMs: params.paidUntilMs,
      standing: params.standing ?? false,
      isAgent: params.isAgent ?? false,
      secretSinceMin: Math.max(1, nowMin - 1),
      memberSinceMin: Math.max(1, nowMin - 1),
      lastFactHex: bytesToHex(fact),
      revoked: false,
    }
    this.#members.push(record)
    this.#rebuildTree(nowMs)
    return record
  }

  /** Extend or update a member's paid-through current-member timestamp (called on Stripe or Ku fee payment). */
  renewMembership(seat: number, paidUntilMs: number | null, atMs = Date.now()): RollMemberRecord {
    const m = this.#requireSeat(seat)
    const prev = m.paidUntilMs ?? 0
    const next = paidUntilMs ?? 0
    this.#epoch += 1
    this.#placeMs = Math.max(atMs, this.#placeMs + 1)
    const fact = nextFactHash(this.rollLogId, this.#epoch, `renew:${seat}:${next}`)
    const updated: RollMemberRecord = {
      ...m,
      paidUntilMs,
      lastFactHex: bytesToHex(fact),
    }
    this.#members[seat] = updated
    if (next < prev) {
      this.#markLost(AUDIENCE_CURRENT_MEMBER, seat)
    }
    this.#rebuildTree(atMs)
    return updated
  }

  /** Add an authorized Home device keyId to a member's seat (for Named proofs). */
  addDevice(seat: number, deviceKeyIdHex: string, atMs = Date.now()): RollMemberRecord {
    const m = this.#requireSeat(seat)
    if (m.devices.includes(deviceKeyIdHex)) return m
    this.#epoch += 1
    this.#placeMs = Math.max(atMs, this.#placeMs + 1)
    const fact = nextFactHash(this.rollLogId, this.#epoch, `add-device:${seat}:${deviceKeyIdHex}`)
    const updated: RollMemberRecord = {
      ...m,
      devices: [...m.devices, deviceKeyIdHex],
      lastFactHex: bytesToHex(fact),
    }
    this.#members[seat] = updated
    this.#rebuildTree(atMs)
    return updated
  }

  /**
   * Remove a device from a seat and rotate `changingDigest` while keeping immutable `lastingDigest`.
   * Immediately invalidates the removed device for Named proofs and prevents it from generating new ZK proofs!
   */
  rotateChangingSecret(
    seat: number,
    newChangingDigest: Uint8Array,
    removeDeviceKeyIdHex?: string,
    atMs = Date.now(),
  ): RollMemberRecord {
    const m = this.#requireSeat(seat)
    if (!m.lastingDigestHex) throw new Error(`ROLL_SEAT: seat ${seat} has no lasting digest`)
    this.#epoch += 1
    this.#placeMs = Math.max(atMs, this.#placeMs + 1)
    const fact = nextFactHash(this.rollLogId, this.#epoch, `rotate:${seat}`)
    const commitment = memberCommitment(newChangingDigest, hexToBytes(m.lastingDigestHex))
    const devices = removeDeviceKeyIdHex
      ? m.devices.filter(d => d !== removeDeviceKeyIdHex)
      : [...m.devices]
    const updated: RollMemberRecord = {
      ...m,
      devices,
      changingDigestHex: bytesToHex(newChangingDigest),
      seatCommitmentHex: bytesToHex(commitment),
      secretSinceMin: Math.max(1, endMinute(atMs)),
      lastFactHex: bytesToHex(fact),
    }
    this.#members[seat] = updated
    for (const aud of [AUDIENCE_ADMITTED, AUDIENCE_CURRENT_MEMBER, AUDIENCE_STANDING]) {
      this.#markLost(aud, seat)
    }
    this.#rebuildTree(atMs)
    return updated
  }

  /** Revoke a member's seat completely (empties commitment to `vacantSeat` and clears cohorts/devices). */
  revokeMember(seat: number, atMs = Date.now()): RollMemberRecord {
    const m = this.#requireSeat(seat)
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
    for (const aud of [AUDIENCE_ADMITTED, AUDIENCE_CURRENT_MEMBER, AUDIENCE_STANDING]) {
      this.#markLost(aud, seat)
    }
    this.#rebuildTree(atMs)
    return updated
  }

  /** Publish a synchronized seasonal anonymity roll snapshot (e.g. weekly roll for ZK proofs). */
  publishWeeklySnapshot(seasonId: string, validUntilMs: number, atMs = Date.now()): RollSnapshot {
    const point = this.signPoint(atMs)
    const snapshot: RollSnapshot = {
      seasonId,
      closedAtMs: atMs,
      validUntilMs,
      point,
    }
    this.#weeklySnapshots.push(snapshot)
    return snapshot
  }

  /** Produce a fresh ML-DSA-65 signed RollPoint for the current tree state. */
  signPoint(atMs = Date.now()): RollPoint {
    if (!this.#tree) this.#rebuildTree(atMs)
    const summary = this.#members.length > 0
      ? seatsMerkleSummary(this.#tree!)
      : { root: new Uint8Array(32), depth: 1, count: 0 }
    const unsigned: Omit<RollPoint, 'signatureHex'> = {
      version: 1,
      rollLogId: this.rollLogId,
      epoch: this.#epoch,
      placeMs: this.#placeMs,
      atMs,
      authorityRootHex: bytesToHex(this.#tree!.root),
      seatsRootHex: bytesToHex(summary.root),
      seatsDepth: summary.depth,
      seatsCount: summary.count,
      signerPublicKeyHex: this.signerPublicKeyHex,
    }
    const sig = signBytes(this.#signer, POINT_SIGN_DOMAIN, pointSigningBytes(unsigned))
    const point: RollPoint = { ...unsigned, signatureHex: bytesToHex(sig) }
    this.#latestPoint = point
    return point
  }

  /** Produce a compact ~1.5 KB Named seat proof (`showRight`) for a device and audience. */
  openNamedRight(seat: number, deviceKeyIdHex: string, audience: string): {
    readonly point: RollPoint
    readonly shown: NamedSeatProofPayload
  } | null {
    const m = this.#requireSeat(seat)
    if (m.revoked || !this.#tree) return null
    const cohort = audience === AUDIENCE_CURRENT_MEMBER
      ? COHORT_CURRENT_MEMBER
      : audience === AUDIENCE_STANDING
        ? COHORT_STANDING
        : COHORT_VERIFIED_HUMAN
    const shown = showRight(
      this.#tree,
      audience,
      {
        fact: hexToBytes(m.lastFactHex),
        seat: m.seat,
        devices: m.devices.map(hexToBytes),
        cohorts: memberCohortsList(m),
      },
      hexToBytes(deviceKeyIdHex),
      cohort,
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
      },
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

  #requireSeat(seat: number): RollMemberRecord {
    const m = this.#members[seat]
    if (!m) throw new Error(`ROLL_SEAT_UNKNOWN: no seat ${seat}`)
    return m
  }

  #markLost(audience: string, seat: number): void {
    this.#audienceLost[audience] = this.#placeMs
    const list = (this.#audienceLeft[audience] ??= [])
    list.push([seat, this.#placeMs])
    if (list.length > 32) list.splice(0, list.length - 32)
  }

  #buildAudienceRows(): Record<string, AudienceRow> {
    const row = (name: string, cohort: number, cap: string): AudienceRow => ({
      caps: [cap],
      target: 'namlu',
      cohorts: { [String(cohort)]: NO_END },
      bits: { [String(cohort)]: cohort },
      lost: this.#audienceLost[name] ?? 0,
      left: encodeLeft({
        since: 0,
        seats: this.#audienceLeft[name] ?? [],
      }),
    })
    return {
      [AUDIENCE_ADMITTED]: row(AUDIENCE_ADMITTED, COHORT_VERIFIED_HUMAN, 'admitted'),
      [AUDIENCE_CURRENT_MEMBER]: row(AUDIENCE_CURRENT_MEMBER, COHORT_CURRENT_MEMBER, 'current_member'),
      [AUDIENCE_STANDING]: row(AUDIENCE_STANDING, COHORT_STANDING, 'standing'),
    }
  }

  #rebuildTree(atMs: number): void {
    this.#tree?.release()
    const audiences = this.#buildAudienceRows()
    const base = Tree.of({ audience: audiences, seats: [] })
    if (this.#members.length === 0) {
      this.#tree = base
      this.#latestPoint = this.signPoint(atMs)
      return
    }
    const records = seatRecords(
      this.#members.map(m => ({
        fact: hexToBytes(m.lastFactHex),
        seat: m.seat,
        devices: m.devices.map(hexToBytes),
        cohorts: memberCohortsList(m),
        unnamed: encodeUnnamed(memberUnnamedSeat(m)),
      })),
    )
    const edits = records.map((record, i) => ({
      path: ['seats', i] as const,
      record,
    }))
    const next = base.with(edits)
    base.release()
    if (!(next instanceof Tree)) throw new Error('ROLL_TREE: unexpected incomplete state tree')
    this.#tree = next
    this.#latestPoint = this.signPoint(atMs)
  }
}

/** Statelessly verify a Named seat proof against a verified `RollPoint`. */
export function verifyNamedRight(
  point: RollPoint,
  ask: { readonly audience: string; readonly deviceKeyIdHex: string; readonly atMs: number },
  shown: NamedSeatProofPayload,
  trustedSignerPublicKeyHex?: string,
): HeldRight | null {
  if (!verifyRollPoint(point, trustedSignerPublicKeyHex)) return null
  const decoded: ShownRight = {
    seat: shown.seat,
    cohort: shown.cohort,
    until: shown.untilMinute,
    slots: hexToBytes(shown.slotsHex),
    proof: hexToBytes(shown.proofHex),
  }
  try {
    return checkRight(
      hexToBytes(point.authorityRootHex),
      {
        audience: ask.audience,
        device: hexToBytes(ask.deviceKeyIdHex),
        at: ask.atMs,
      },
      decoded,
    )
  } catch {
    return null
  }
}

/** Required cohort bitmask for ZK seat verification of a Roll audience. */
export function audienceCohortMask(audience: string): bigint {
  if (audience === AUDIENCE_CURRENT_MEMBER) return 1n << BigInt(COHORT_CURRENT_MEMBER)
  if (audience === AUDIENCE_STANDING) return 1n << BigInt(COHORT_STANDING)
  return 1n << BigInt(COHORT_VERIFIED_HUMAN)
}

export { MINUTE, NO_END }
