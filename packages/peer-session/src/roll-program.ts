/**
 * Chronolog peer-session client & topic binding helpers for the `chronolog/roll` standard program.
 *
 * Binds `chronolog/roll` with `config.exports.seats = { from: 'seatRecords', layout: 'record64' }`
 * so every signed domain checkpoint commits `['export', topic, 'seats']` alongside `head`,
 * `audiences`, and `revokedCommitments` under one state-tree root.
 *
 * Keeps zero static imports of `LogApplicationSession`, QuickJS, SQLite, or Node builtins so
 * `@chronolog/peer-session/home-identity` stays light and portable across browsers and Workers.
 */
import { encodeUnnamed, type UnnamedSeat } from '@chronolog/authority/seats'
import { blake3Key, blake3Keyed, blake3Sync, bytesToHex, equalBytes, hexToBytes, utf8, type StepName } from '@chronolog/canonical'
import {
  AUDIENCE_COHORTS,
  AUDIENCES,
  DEFAULT_ROLL_BATCH_CADENCE_MS,
  DEFAULT_ROLL_MIN_BATCH_SIZE,
  DEFAULT_ROLL_TOPIC,
  encodeLogRollHead,
  memberCohortsList,
  memberUnnamedSeat,
  NO_END,
  openZkSeatWitnessFromPublicSeats,
  rollHandleCommitment,
  rollHeadRowPaths,
  rollNamedRightPaths,
  rollNonRevocationPath,
  rollSubjectCommitment,
  verifyLogRollHead,
  verifyNamedRightAtHead,
  type LogRollAnchor,
  type LogRollHead,
  type LogRollNonRevocationProof,
  type NamedSeatBinding,
  type NamedSeatProofPayload,
  type PublicSeatEntry,
  type PublicSeatsBundle,
  type RollBatchConfig,
  type RollBatchSummary,
  type RollHeadTracker,
  type RollMemberRecord,
  type RollSeasonRecord,
  type VerifiedLogRollHead,
} from '@chronolog/home-identity'
import { isZkShownProof, type ShownRows } from '@chronolog/kernel'
import { STANDARD_MODULE_IMPORTS } from '@chronolog/materializer/std-modules'
import { preloadStateTree, showSeat } from '@chronolog/state-tree'
import { check, preloadTreeCheck } from '@chronolog/state-tree/check'
import { extractRecordListWitness, type SeatsListWitness } from '@chronolog/state-tree/witnesses'
import type { LogApplicationSession, LogOperation } from './log-application.js'
import type { BoundThen, ShownBinding } from './shown-binding.js'

const HEX_32_RE = /^[0-9a-f]{64}$/u
const HEX_64_RE = /^[0-9a-f]{128}$/u
const ZERO_HASH_HEX = '0'.repeat(64)
const MAX_ATOMIC_SHOW_RETRIES = 3
const TREE_KEY_SEAT_SELF = /* @__PURE__ */ blake3Key(blake3Sync(utf8('chronolog/state-tree/v1/seat-self')))

/** Minimal application-session surface needed by `RollClient` (avoids pulling runtime code into passive entrypoints). */
export interface RollApplicationHost {
  readonly logId: string
  readonly session: {
    domainOf(name: string): string
  }
  write: LogApplicationSession['write']
  query: LogApplicationSession['query']
  queryFinal: LogApplicationSession['queryFinal']
  show: LogApplicationSession['show']
  showBinding: LogApplicationSession['showBinding']
}

export interface RollBindingOptions extends RollBatchConfig {
  /** Topic name for the Roll (defaults to `'roll'`). */
  readonly topic?: string
  /** Optional explicit CAS module reference (defaults to `STANDARD_MODULE_IMPORTS['chronolog/roll']`). */
  readonly module?: string
}

/** Empty initial state matching `chronolog/roll` so `head`, `audiences`, `revokedCommitments`, and `export/<topic>/seats` exist from bind time. */
export function emptyRollInitialState(): Record<string, unknown> {
  const audiences: Record<string, unknown> = {}
  for (const name of AUDIENCES) {
    const cohort = AUDIENCE_COHORTS[name]
    audiences[name] = { cohorts: { [String(cohort)]: NO_END }, lost: 0, left: [] }
  }
  return {
    head: {
      epoch: 0,
      batchEpoch: 0,
      minRotationBatchEpoch: 0,
      placeMs: 0,
      nextBatchAtMs: 0,
      seatsCount: 0,
    },
    audiences,
    seatRecords: [],
    members: [],
    subjectIndex: {},
    admissionNullifiers: {},
    deviceIndex: {},
    handleIndex: {},
    usedChangingDigests: {},
    usedLastingDigests: {},
    revokedCommitments: {},
    pendingRotations: {},
    pendingRevocations: {},
    appliedPayments: {},
    seasons: [],
    lastBatch: null,
  }
}

/**
 * Topic binding configuration for the `chronolog/roll` standard program:
 *
 *     await app.bindTopic(rollBinding({ cadenceMs: 6 * 3_600_000, minBatchSize: 8 }))
 */
export function rollBinding(options: RollBindingOptions = {}) {
  const topic = options.topic ?? DEFAULT_ROLL_TOPIC
  const module = options.module ?? STANDARD_MODULE_IMPORTS['chronolog/roll']
  if (module === undefined) {
    throw new Error('ROLL_MODULE_MISSING: chronolog/roll standard program ref is not generated (run pnpm std:generate)')
  }
  const cadenceMs = options.cadenceMs ?? DEFAULT_ROLL_BATCH_CADENCE_MS
  const minBatchSize = options.minBatchSize ?? DEFAULT_ROLL_MIN_BATCH_SIZE
  return {
    topic,
    module,
    initialState: emptyRollInitialState(),
    config: {
      cadenceMs,
      minBatchSize,
      ...(options.policy !== undefined ? { policy: options.policy } : {}),
      exports: {
        seats: { from: 'seatRecords', layout: 'record64' as const },
      },
    },
  }
}

export interface RollHeadState {
  readonly epoch: number
  readonly batchEpoch: number
  readonly minRotationBatchEpoch: number
  readonly placeMs: number
  readonly nextBatchAtMs: number
  readonly seatsCount: number
  readonly lastBatch: RollBatchSummary | null
}

export interface RollPendingBatchState {
  readonly nextBatchAtMs: number
  readonly pendingCount: number
  readonly rotationCount: number
  readonly revocationCount: number
}

export interface RollWriteOptions {
  readonly operationId?: string
  readonly authorTimeMs?: number
}

export interface RollAnchorPolicy {
  readonly need?: readonly [number, number] | null
  readonly who?: readonly string[] | null
  readonly stronger?: 'follow' | 'stop'
  readonly fromStep?: StepName | null
}

export interface RollClientOptions {
  readonly topic?: string
  /** Optional verifier anchor policy (`need`, `who`, `stronger`, `fromStep`) applied by `anchor()` and local head verification. */
  readonly anchor?: RollAnchorPolicy
  /** Optional stateful `RollHeadTracker` checked on every exported head to catch equivocation or rollback from a lying service. */
  readonly tracker?: RollHeadTracker
}

/**
 * Client over a `LogApplicationSession` bound to `chronolog/roll`.
 *
 * Submits PII-free Roll mutations as ordinary Chronolog writes, queries final/live Roll state,
 * exports log-signed `LogRollHead`s, `PublicSeatsBundle`s, Named seat proofs, ZK list witnesses,
 * non-revocation proofs, and `ShownBinding` program proofs — always verifying every exported proof
 * against the Roll log's signed root and local verified finality rather than trusting the log service.
 */
export class RollClient {
  readonly #app: RollApplicationHost
  readonly #topic: string
  readonly #anchorPolicy: RollAnchorPolicy
  readonly #tracker: RollHeadTracker | undefined

  constructor(app: RollApplicationHost, options: RollClientOptions = {}) {
    this.#app = app
    this.#topic = options.topic ?? DEFAULT_ROLL_TOPIC
    this.#anchorPolicy = options.anchor ?? {}
    this.#tracker = options.tracker
  }

  get rollLogId(): string { return this.#app.logId }
  get topic(): string { return this.#topic }
  get domain(): string { return this.#app.session.domainOf(this.#topic) }

  /** Construct the `LogRollAnchor` identifying this Roll log, domain, and topic. */
  anchor(options: RollAnchorPolicy = {}): LogRollAnchor {
    const merged = { ...this.#anchorPolicy, ...options }
    return {
      rollLogId: this.#app.logId,
      domain: this.domain,
      topic: this.#topic,
      ...(merged.need !== undefined ? { need: merged.need } : {}),
      ...(merged.who !== undefined ? { who: merged.who } : {}),
      ...(merged.stronger !== undefined ? { stronger: merged.stronger } : {}),
      ...(merged.fromStep !== undefined ? { fromStep: merged.fromStep } : {}),
    }
  }

  /** Admit a verified member seat using salted commitments only (zero PII). */
  admitMember(params: {
    readonly subjectCommitment: Uint8Array
    readonly handleCommitment?: Uint8Array | null
    readonly admissionNullifier?: Uint8Array | null
    readonly deviceKeyIdHex: string
    readonly changingDigest: Uint8Array
    readonly lastingDigest: Uint8Array
    readonly paidUntilMs: number | null
    readonly standing?: boolean
    readonly isAgent?: boolean
  } & RollWriteOptions): Promise<LogOperation> {
    return this.#app.write(
      this.#topic,
      'admit_member',
      {
        subjectCommitmentHex: bytesToHex(params.subjectCommitment),
        handleCommitmentHex: params.handleCommitment != null ? bytesToHex(params.handleCommitment) : null,
        ...(params.admissionNullifier !== undefined
          ? { admissionNullifierHex: params.admissionNullifier === null ? null : bytesToHex(params.admissionNullifier) }
          : {}),
        deviceKeyIdHex: params.deviceKeyIdHex,
        changingDigestHex: bytesToHex(params.changingDigest),
        lastingDigestHex: bytesToHex(params.lastingDigest),
        paidUntilMs: params.paidUntilMs,
        standing: params.standing === true,
        isAgent: params.isAgent === true,
      },
      writeOpts(params),
    )
  }

  /** Extend or clear a member's paid-through timestamp (with optional PII-free salted `paymentCommitment`). */
  renewMembership(params: {
    readonly seat: number
    readonly paidUntilMs: number | null
    readonly paymentCommitment?: Uint8Array | null
  } & RollWriteOptions): Promise<LogOperation> {
    return this.#app.write(
      this.#topic,
      'renew',
      {
        seat: params.seat,
        paidUntilMs: params.paidUntilMs,
        ...(params.paymentCommitment !== undefined
          ? { paymentCommitmentHex: params.paymentCommitment === null ? null : bytesToHex(params.paymentCommitment) }
          : {}),
      },
      writeOpts(params),
    )
  }

  /** Toggle a member's `COHORT_STANDING` flag without altering tenure, devices, or secrets. */
  setStanding(params: {
    readonly seat: number
    readonly standing: boolean
  } & RollWriteOptions): Promise<LogOperation> {
    return this.#app.write(
      this.#topic,
      'set_standing',
      { seat: params.seat, standing: params.standing },
      writeOpts(params),
    )
  }

  /** Attach an authorized Home device keyId to a member seat. */
  addDevice(params: {
    readonly seat: number
    readonly deviceKeyIdHex: string
  } & RollWriteOptions): Promise<LogOperation> {
    return this.#app.write(
      this.#topic,
      'add_device',
      { seat: params.seat, deviceKeyIdHex: params.deviceKeyIdHex },
      writeOpts(params),
    )
  }

  /** Reinstate a previously revoked seat in place with fresh secret digests. */
  reinstateMember(params: {
    readonly seat: number
    readonly newChangingDigest: Uint8Array
    readonly newLastingDigest?: Uint8Array | null
    readonly deviceKeyIdHex?: string | null
    readonly handleCommitment?: Uint8Array | null
    readonly paidUntilMs: number | null
    readonly standing: boolean
    readonly preserveContinuousTenure: boolean
  } & RollWriteOptions): Promise<LogOperation> {
    return this.#app.write(
      this.#topic,
      'reinstate',
      {
        seat: params.seat,
        newChangingDigestHex: bytesToHex(params.newChangingDigest),
        newLastingDigestHex: params.newLastingDigest != null ? bytesToHex(params.newLastingDigest) : null,
        deviceKeyIdHex: params.deviceKeyIdHex ?? null,
        ...(params.handleCommitment !== undefined
          ? { handleCommitmentHex: params.handleCommitment === null ? null : bytesToHex(params.handleCommitment) }
          : {}),
        paidUntilMs: params.paidUntilMs,
        standing: params.standing,
        preserveContinuousTenure: params.preserveContinuousTenure,
      },
      writeOpts(params),
    )
  }

  /**
   * Queue a scheduled secret rotation (`changing` or `lasting`) for the next aligned batch boundary.
   * Cover traffic uses `kind: 'changing'` with `removeDeviceKeyIdHex: null` (`createCoverRotationInput`)
   * so it is indistinguishable on the log from real secret rotations.
   */
  queueRotation(params: {
    readonly seat: number
    readonly kind: 'changing' | 'lasting'
    readonly rotationNonce: number
    readonly newChangingDigest: Uint8Array
    readonly newLastingDigest?: Uint8Array | null
    readonly removeDeviceKeyIdHex?: string | null
  } & RollWriteOptions): Promise<LogOperation> {
    return this.#app.write(
      this.#topic,
      'queue_rotation',
      {
        seat: params.seat,
        kind: params.kind,
        rotationNonce: params.rotationNonce,
        newChangingDigestHex: bytesToHex(params.newChangingDigest),
        newLastingDigestHex: params.newLastingDigest != null ? bytesToHex(params.newLastingDigest) : null,
        removeDeviceKeyIdHex: params.removeDeviceKeyIdHex ?? null,
      },
      writeOpts(params),
    )
  }

  /** Queue a scheduled seat revocation for the next aligned batch boundary. */
  queueRevoke(params: { readonly seat: number } & RollWriteOptions): Promise<LogOperation> {
    return this.#app.write(this.#topic, 'queue_revoke', { seat: params.seat }, writeOpts(params))
  }

  /** Settle all eligible queued rotations and revocations atomically once their batch deadline passes. */
  commitBatch(options: RollWriteOptions = {}): Promise<LogOperation> {
    return this.#app.write(this.#topic, 'commit_batch', {}, writeOpts(options))
  }

  /** Record a synchronized seasonal checkpoint on the Roll. */
  publishSeason(params: {
    readonly seasonId: string
    readonly validUntilMs: number
  } & RollWriteOptions): Promise<LogOperation> {
    return this.#app.write(
      this.#topic,
      'publish_season',
      { seasonId: params.seasonId, validUntilMs: params.validUntilMs },
      writeOpts(params),
    )
  }

  /** Read the current Roll head counters. */
  head(): Promise<RollHeadState> {
    return this.#app.query<RollHeadState>(this.#topic, { kind: 'head' })
  }

  /** Read the pending batch count and next scheduled boundary. */
  pendingBatch(): Promise<RollPendingBatchState> {
    return this.#app.query<RollPendingBatchState>(this.#topic, { kind: 'pendingBatch' })
  }

  /** Read one PII-free member record by seat index. */
  getMember(seat: number): Promise<RollMemberRecord | null> {
    return this.#app.query<RollMemberRecord | null>(this.#topic, { kind: 'member', seat })
  }

  /** Find a PII-free member record by salted subject commitment hex. */
  findMemberBySubjectCommitment(subjectCommitmentHex: string): Promise<RollMemberRecord | null> {
    return this.#app.query<RollMemberRecord | null>(this.#topic, { kind: 'member', subjectCommitmentHex })
  }

  /** List published seasonal checkpoints. */
  async seasons(): Promise<readonly RollSeasonRecord[]> {
    const res = await this.#app.query<{ readonly seasons: readonly RollSeasonRecord[] }>(this.#topic, { kind: 'seasons' })
    return res.seasons
  }

  /** Show the Roll topic's bound program (`chronolog/roll`) and sealing rules for offline `checkBinding`. */
  showBinding(): Promise<ShownBinding | null> {
    return this.#app.showBinding(this.#topic)
  }

  /**
   * Show AND verify the Roll topic's bound program (`chronolog/roll`) offline via `checkBinding`.
   * Defeats a Roll operator or lying service that swapped the topic away from `chronolog/roll`
   * (or omitted sealing when `sealed: true` is required). Throws `BindingRefused` on mismatch.
   */
  async verifyProgramBinding(options: {
    readonly module?: string
    readonly programHash?: string
    readonly unchangedSinceMs?: number
    readonly throughMs?: number
    readonly sealed?: true
  } = {}): Promise<{ readonly proof: ShownBinding; readonly bound: BoundThen } | null> {
    const proof = await this.showBinding()
    if (proof === null) return null
    const { checkBinding } = await import('./shown-binding.js')
    const expectedModule = options.module ?? (options.programHash === undefined ? STANDARD_MODULE_IMPORTS['chronolog/roll'] : undefined)
    if (expectedModule === undefined && options.programHash === undefined) {
      throw new Error('ROLL_MODULE_MISSING: chronolog/roll standard program ref is not generated (run pnpm std:generate)')
    }
    const bound = checkBinding(proof, {
      log: this.#app.logId,
      topic: this.#topic,
      ...(expectedModule !== undefined ? { module: expectedModule } : {}),
      ...(options.programHash !== undefined ? { programHash: options.programHash } : {}),
      ...(options.unchangedSinceMs !== undefined ? { unchangedSinceMs: options.unchangedSinceMs } : {}),
      ...(options.throughMs !== undefined ? { throughMs: options.throughMs } : {}),
      ...(options.sealed !== undefined ? { sealed: options.sealed } : {}),
    })
    return { proof, bound }
  }

  /**
   * Export and cryptographically verify a log-signed `LogRollHead` anchored to the Roll log's
   * newest signed checkpoint root. Refuses any head that fails `verifyLogRollHead`, violates
   * `tracker`, or lags behind this session's own verified final state (defeating a lying log
   * service serving stale checkpoints).
   */
  async exportHead(): Promise<LogRollHead | null> {
    const res = await this.#exportVerifiedHead()
    return res === null ? null : res.head
  }

  async #exportVerifiedHead(): Promise<{ readonly head: LogRollHead; readonly verified: VerifiedLogRollHead } | null> {
    await preloadTreeCheck()
    const domain = this.domain
    const anchor = this.anchor()

    for (let attempt = 0; attempt < MAX_ATOMIC_SHOW_RETRIES; attempt++) {
      const finalHeadRes = await this.#app.queryFinal(this.#topic, { kind: 'head' })
      const finalHead = finalHeadRes.kind === 'final' ? (finalHeadRes.value as RollHeadState) : null

      const baseShown = await this.#app.show(
        domain,
        rollHeadRowPaths(this.#topic, false).map(path => ({ path, taker: null })),
      )
      if (baseShown === null || baseShown.rows.length !== 1) return null
      const basePart = baseShown.rows[0]!
      if (isZkShownProof(basePart.proof)) return null

      const countAns = check(basePart.root, ['topic', this.#topic, 'head', 'seatsCount'], basePart.proof)
      if (countAns.found !== 'value' || typeof countAns.value !== 'number' || !Number.isSafeInteger(countAns.value) || countAns.value < 0) {
        return null
      }
      const seatsCount = countAns.value
      let candidateHead: LogRollHead
      if (seatsCount === 0) {
        candidateHead = encodeLogRollHead({
          rollLogId: this.#app.logId,
          domain,
          topic: this.#topic,
          shown: basePart,
          keys: baseShown.keys,
          seatsRootHex: ZERO_HASH_HEX,
        })
      } else {
        const seat0Shown = await this.#app.show(
          domain,
          [{ path: ['export', this.#topic, 'seats', 0], taker: null }],
        )
        if (seat0Shown === null || seat0Shown.rows.length !== 1) return null
        const seat0Part = seat0Shown.rows[0]!
        if (isZkShownProof(seat0Part.proof)) return null

        const listWit = extractRecordListWitness(seat0Part.proof, 0)
        const seatsRootHex = bytesToHex(listWit.root)

        if (seatsCount === 1) {
          const fullShown = await this.#app.show(
            domain,
            rollHeadRowPaths(this.#topic, true).map(path => ({ path, taker: null })),
          )
          if (fullShown === null || fullShown.rows.length !== 1) return null
          const fullPart = fullShown.rows[0]!
          if (!equalBytes(fullPart.root, seat0Part.root)) continue
          candidateHead = encodeLogRollHead({
            rollLogId: this.#app.logId,
            domain,
            topic: this.#topic,
            shown: fullPart,
            keys: fullShown.keys,
            seatsRootHex,
          })
        } else {
          if (!equalBytes(basePart.root, seat0Part.root)) continue
          candidateHead = encodeLogRollHead({
            rollLogId: this.#app.logId,
            domain,
            topic: this.#topic,
            shown: basePart,
            keys: baseShown.keys,
            seatsRootHex,
          })
        }
      }

      const checkRes = verifyLogRollHead(
        candidateHead,
        anchor,
        this.#tracker !== undefined ? { tracker: this.#tracker } : undefined,
      )
      if (!checkRes.ok) return null
      if (
        finalHead !== null
        && (
          checkRes.head.epoch < finalHead.epoch
          || checkRes.head.batchEpoch < finalHead.batchEpoch
          || checkRes.head.minRotationBatchEpoch < finalHead.minRotationBatchEpoch
          || checkRes.head.seatsCount < finalHead.seatsCount
        )
      ) {
        return null
      }
      return { head: candidateHead, verified: checkRes.head }
    }
    return null
  }

  /**
   * Export a cacheable, zero-PII `PublicSeatsBundle` (version 2) backed by a log-signed `LogRollHead`.
   * Verifies every seat entry and the reconstructed `seats` Merkle root against `head.seatsRootHex`
   * before returning.
   */
  async exportPublicSeatsBundle(): Promise<PublicSeatsBundle | null> {
    await Promise.all([preloadStateTree(), preloadTreeCheck()])
    const anchor = this.anchor()
    for (let attempt = 0; attempt < MAX_ATOMIC_SHOW_RETRIES; attempt++) {
      const exported = await this.#exportVerifiedHead()
      if (exported === null) return null
      const { head, verified } = exported
      const finalRes = await this.#app.queryFinal(this.#topic, { kind: 'publicSeats' })
      if (finalRes.kind !== 'final') return null
      const data = finalRes.value as { readonly head: RollHeadState; readonly seats: readonly PublicSeatEntry[] }
      if (
        data.head.epoch !== verified.epoch
        || data.head.batchEpoch !== verified.batchEpoch
        || data.seats.length !== verified.seatsCount
      ) {
        continue
      }
      let allSeatsMatch = true
      for (let i = 0; i < data.seats.length; i++) {
        const s = data.seats[i]!
        if (s.seat !== i || typeof s.record64Hex !== 'string' || !HEX_64_RE.test(s.record64Hex)) {
          allSeatsMatch = false
          break
        }
        try {
          const encoded = encodeUnnamed({
            who: hexToBytes(s.unnamed.whoHex),
            cohorts: BigInt(s.unnamed.cohorts),
            ending: BigInt(s.unnamed.ending),
            end: s.unnamed.end,
            secretSince: s.unnamed.secretSince,
            memberSince: s.unnamed.memberSince,
          })
          if (!equalBytes(blake3Keyed(TREE_KEY_SEAT_SELF, encoded), hexToBytes(s.record64Hex).subarray(0, 32))) {
            allSeatsMatch = false
            break
          }
        } catch {
          allSeatsMatch = false
          break
        }
      }
      if (!allSeatsMatch) continue
      const bundle: PublicSeatsBundle = {
        version: 2,
        head,
        seats: data.seats,
      }
      if (bundle.seats.length > 0) {
        try {
          openZkSeatWitnessFromPublicSeats(bundle, 0, anchor)
        } catch {
          continue
        }
      }
      return bundle
    }
    return null
  }

  /**
   * Open a compact Named seat proof (`NamedSeatProofPayload`) and matching log-signed `LogRollHead`
   * verified under the exact same `domainRoot`.
   */
  async openNamedRight(
    seat: number,
    deviceKeyIdHex: string,
    audience: string,
    binding: NamedSeatBinding,
  ): Promise<{ readonly head: LogRollHead; readonly shown: NamedSeatProofPayload } | null> {
    await Promise.all([preloadStateTree(), preloadTreeCheck()])
    const cohort = Object.hasOwn(AUDIENCE_COHORTS, audience)
      ? AUDIENCE_COHORTS[audience as keyof typeof AUDIENCE_COHORTS]
      : -1
    if (cohort < 0 || !HEX_32_RE.test(deviceKeyIdHex)) return null

    let expectedSubjectHex: string
    try {
      expectedSubjectHex = bytesToHex(rollSubjectCommitment(binding.accountId, binding.subjectSalt))
    } catch {
      return null
    }

    const domain = this.domain

    for (let attempt = 0; attempt < MAX_ATOMIC_SHOW_RETRIES; attempt++) {
      const exported = await this.#exportVerifiedHead()
      if (exported === null) return null
      const { head, verified } = exported

      const memberRes = await this.#app.queryFinal(this.#topic, { kind: 'member', seat })
      if (memberRes.kind !== 'final') return null
      const member = memberRes.value as RollMemberRecord | null
      if (member === null || member.revoked) return null
      if (member.subjectCommitmentHex !== expectedSubjectHex) return null

      const wantHandle = binding.includeHandle ?? Boolean(member.handleCommitmentHex && binding.handle && binding.handleSalt)
      if (wantHandle) {
        if (!member.handleCommitmentHex || !binding.handle || !binding.handleSalt) return null
        try {
          if (bytesToHex(rollHandleCommitment(binding.handle, binding.handleSalt)) !== member.handleCommitmentHex) {
            return null
          }
        } catch {
          return null
        }
      }

      const cohorts = memberCohortsList(member)
      const cohortEntry = cohorts.find(([c]) => c === cohort)
      if (cohortEntry === undefined) return null

      const slots = showSeat(
        {
          fact: hexToBytes(member.lastFactHex),
          seat: member.seat,
          devices: member.devices.map(hexToBytes),
          cohorts,
          subject: hexToBytes(member.subjectCommitmentHex),
          ...(member.handleCommitmentHex !== null ? { handle: hexToBytes(member.handleCommitmentHex) } : {}),
        },
        hexToBytes(deviceKeyIdHex),
        cohort,
        { subject: true, handle: wantHandle },
      )
      if (slots === null) return null

      const namedShown = await this.#app.show(
        domain,
        rollNamedRightPaths(this.#topic, audience, seat, cohort).map(path => ({ path, taker: null })),
      )
      if (namedShown === null || namedShown.rows.length !== 1) return null
      const namedPart: ShownRows = namedShown.rows[0]!
      if (isZkShownProof(namedPart.proof)) return null
      if (!equalBytes(namedPart.root, verified.domainRoot)) continue

      const payload: NamedSeatProofPayload = {
        seat,
        cohort,
        untilMinute: cohortEntry[1],
        slotsHex: bytesToHex(slots),
        proofHex: bytesToHex(namedPart.proof),
        accountId: binding.accountId,
        subjectSaltHex: bytesToHex(binding.subjectSalt),
        ...(wantHandle ? { handle: binding.handle!, handleSaltHex: bytesToHex(binding.handleSalt!), handleAttested: true } : {}),
      }
      if (verifyNamedRightAtHead(verified, {
        audience,
        deviceKeyIdHex,
        atMs: 0,
        accountId: binding.accountId,
        ...(wantHandle ? { handle: binding.handle } : {}),
      }, payload) === null) {
        continue
      }

      return { head, shown: payload }
    }
    return null
  }

  /** Extract the exact `LogRollHead`, `UnnamedSeat`, and `SeatsListWitness` for seat `seat` directly from the signed Roll domain. */
  async openZkSeatWitness(
    seat: number,
  ): Promise<{ readonly head: LogRollHead; readonly unnamed: UnnamedSeat; readonly listWitness: SeatsListWitness } | null> {
    await preloadTreeCheck()
    const domain = this.domain

    for (let attempt = 0; attempt < MAX_ATOMIC_SHOW_RETRIES; attempt++) {
      const exported = await this.#exportVerifiedHead()
      if (exported === null) return null
      const { head, verified } = exported

      const memberRes = await this.#app.queryFinal(this.#topic, { kind: 'member', seat })
      if (memberRes.kind !== 'final') return null
      const member = memberRes.value as RollMemberRecord | null
      if (member === null) return null

      const seatShown = await this.#app.show(
        domain,
        [{ path: ['export', this.#topic, 'seats', seat], taker: null }],
      )
      if (seatShown === null || seatShown.rows.length !== 1) return null
      const seatPart = seatShown.rows[0]!
      if (isZkShownProof(seatPart.proof)) return null
      if (!equalBytes(seatPart.root, verified.domainRoot)) continue

      const raw = extractRecordListWitness(seatPart.proof, seat)
      const listWitness: SeatsListWitness = {
        root: raw.root,
        depth: raw.depth,
        count: raw.count,
        beside: raw.beside,
        record64: raw.record64,
        namedHalf: raw.record64.slice(32, 64),
      }
      const unnamed = memberUnnamedSeat(member)
      if (
        bytesToHex(listWitness.root) !== verified.seatsRootHex
        || !equalBytes(blake3Keyed(TREE_KEY_SEAT_SELF, encodeUnnamed(unnamed)), listWitness.record64.subarray(0, 32))
      ) {
        continue
      }
      return { head, unnamed, listWitness }
    }
    return null
  }

  /**
   * Prove non-membership of `commitmentHex` in `revokedCommitments` under a log-signed `LogRollHead`.
   * Returns `null` if no signed root exists yet, if local verified finality already knows
   * `commitmentHex` is revoked, or if `commitmentHex` is revoked in the signed state.
   */
  async proveNonRevoked(
    commitmentHex: string,
  ): Promise<LogRollNonRevocationProof | null> {
    if (!HEX_32_RE.test(commitmentHex)) return null
    await preloadTreeCheck()
    const domain = this.domain
    const path = rollNonRevocationPath(this.#topic, commitmentHex)

    for (let attempt = 0; attempt < MAX_ATOMIC_SHOW_RETRIES; attempt++) {
      const finalRev = await this.#app.queryFinal(this.#topic, { kind: 'revoked', commitmentHex })
      if (finalRev.kind === 'final' && (finalRev.value as { readonly revoked?: boolean } | null)?.revoked === true) {
        return null
      }

      const exported = await this.#exportVerifiedHead()
      if (exported === null) return null
      const { head, verified } = exported

      const revShown = await this.#app.show(domain, [{ path, taker: null }], { neighbours: true })
      if (revShown === null || revShown.rows.length !== 1) return null
      const revPart = revShown.rows[0]!
      if (isZkShownProof(revPart.proof)) return null
      if (!equalBytes(revPart.root, verified.domainRoot)) continue

      const ans = check(revPart.root, path, revPart.proof)
      if (ans.found !== false) return null
      return {
        version: 1,
        head,
        commitmentHex,
        proofHex: bytesToHex(revPart.proof),
      }
    }
    return null
  }
}

function writeOpts(opts: RollWriteOptions): { readonly operationId?: string; readonly authorTimeMs?: number } {
  return {
    ...(opts.operationId !== undefined ? { operationId: opts.operationId } : {}),
    ...(opts.authorTimeMs !== undefined ? { authorTimeMs: opts.authorTimeMs } : {}),
  }
}
