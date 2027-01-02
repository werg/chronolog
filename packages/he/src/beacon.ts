/**
 * Ungrindable epoch randomness beacons backed by labelled key reveals (docs/HOMOMORPHIC.md §6).
 *
 * A beacon introduces no new cryptographic primitive: it derives 32 bytes of domain-separated
 * randomness from the `f + 1`-settled subset seeds of an epoch's named or window label once
 * its closing condition holds. Because at most `f` keyholders are corrupt, at least one subset
 * `H` has no corrupt members; its seed is fixed when the epoch becomes ready and unknown until
 * honest seats reveal after close. If more than `f` seats are offline, the beacon waits and
 * never falls back to grindable batch hashes.
 */
import { equalBytes } from '@chronolog/canonical'
import { encode, HeFormatError, hex } from './codec.js'
import { committeeOf } from './committee.js'
import { DAY_MS, H, labelId, le, openedDigest, u64be, windowLabelId } from './names.js'
import { type HeEpoch, type HeReveal, LabelRequest, type Rows, type Scope } from './records.js'
import type { HeState } from './state.js'

const EMPTY = new Uint8Array(0)
const U64_MAX = (1n << 64n) - 1n

/**
 * Cryptographic review gate (docs/HOMOMORPHIC.md §17, §18 R1–R4).
 *
 * `@chronolog/he` has not yet completed independent cryptographic review, and keyholder
 * roster selection (R1) is set by governance rather than hard-coded. Consumers guarding
 * real-value custody check this status before enabling production payouts.
 */
export const HE_CRYPTO_REVIEW_STATUS = Object.freeze({
  reviewed: false,
  keyholderSelection: 'governance-configured' as const,
  openRisks: Object.freeze(['R1', 'R2', 'R3', 'R4', 'R5', 'R7'] as const),
})

/** Which window a time lies in, and its label. */
export interface WindowAt {
  readonly domain: Uint8Array
  readonly windowMs: number
  readonly day: bigint
  readonly window: number
  readonly lid: Uint8Array
}

export type BeaconRefusal =
  | 'epoch-not-ready'
  | 'epoch-mismatch'
  | 'label-missing'
  | 'label-refused'
  | 'not-open'
  | 'early'
  | 'quorum'
  | 'corrupt'
  | 'scope-mismatch'

/** Reading or settling a beacon was refused. `StateMovedError` is never wrapped here. */
export class HeBeaconError extends Error {
  readonly code = 'HE_BEACON' as const
  override readonly name = 'HeBeaconError'
  constructor(readonly reason: BeaconRefusal, detail: string) {
    super(`HE_BEACON: ${reason}: ${detail}`)
  }
}

/** The verified output of an epoch beacon. */
export interface EpochBeacon {
  /** 32-byte `domainId` of the served domain. */
  readonly domain: Uint8Array
  /** Epoch number (`HeEpoch.number`). */
  readonly epoch: bigint
  /** 32-byte epoch id (`HeEpoch.eid`). */
  readonly eid: Uint8Array
  /** 32-byte label id (`lid`) whose reveal produced this beacon. */
  readonly lid: Uint8Array
  /** 32-byte `openedDigest(seeds)` recorded in `label/<lid>.open`. */
  readonly opened: Uint8Array
  /** 32-byte ungrindable beacon output: `H("beacon", domain ‖ eid ‖ lid ‖ opened)`. */
  readonly value: Uint8Array
  /** All `S = C(n, f)` settled subset seeds when verified from `HeState` or reveals. */
  readonly seeds?: readonly Uint8Array[] | undefined
  /** Author time (ms) through which the domain had to close before reveal, when known. */
  readonly closesAtMs?: bigint | undefined
}

/** Minimal `HeState` surface needed by `beacon()`. */
export type BeaconState = Pick<HeState, 'row' | 'settled'>

export type BeaconTarget =
  | { readonly kind: 'named'; readonly request: LabelRequest; readonly context?: Uint8Array | undefined }
  | { readonly kind: 'window'; readonly windowMs: number; readonly day?: bigint | undefined; readonly window?: number | undefined }
  | { readonly kind: 'label'; readonly lid: Uint8Array; readonly closesAtMs?: bigint | undefined }

export interface BeaconOptions {
  /** The `he` domain state at one finalized cut (`finalState(session, topic)`). */
  readonly state: BeaconState
  /** Which label of `(domain, epoch)` backs this beacon. */
  readonly target: BeaconTarget
  /**
   * Verified final author time (ms) through which the condition's domain is closed.
   * When provided and strictly before the label's close time, `beacon()` refuses with `'early'`.
   */
  readonly closedThroughMs?: bigint | undefined
  /**
   * Expected commitment context for `target.kind === 'named'` (e.g. prior Roll root):
   * refuses with `'scope-mismatch'` unless `request.label` equals `beaconLabel(domain, epoch.number, expectedContext)`.
   */
  readonly expectedContext?: Uint8Array | undefined
}

export interface BeaconRequestOptions {
  readonly epoch: Pick<HeEpoch, 'eid' | 'number' | 'startDay' | 'days'>
  readonly scope: Scope
  /** Optional commitment bytes (e.g. prior Roll root or draw id) bound into the beacon label. */
  readonly context?: Uint8Array | undefined
  /** Reveal condition; defaults to `{ kind: 'final', domain: scope.domain, at: epochEndMs(epoch) }`. */
  readonly cond?: LabelRequest['cond'] | undefined
}

export interface BeaconFromSeedsOptions {
  readonly domain: Uint8Array
  readonly epoch: Pick<HeEpoch, 'number' | 'eid' | 'f' | 'seats'>
  readonly lid: Uint8Array
  readonly seeds: readonly Uint8Array[]
  /** Expected `openedDigest` (e.g. from `label/<lid>.open`) to cross-check against `seeds`. */
  readonly expectedOpened?: Uint8Array | undefined
  readonly closesAtMs?: bigint | undefined
  readonly closedThroughMs?: bigint | undefined
}

export interface BeaconLabelRowOptions {
  readonly closesAtMs?: bigint | undefined
  readonly closedThroughMs?: bigint | undefined
  readonly expectedKind?: 'named' | 'window' | undefined
  readonly expectedWindow?: { readonly windowMs: number; readonly day: bigint; readonly window: number } | undefined
}

export interface SettleBeaconRevealsOptions {
  readonly domain: Uint8Array
  readonly epoch: Pick<HeEpoch, 'number' | 'eid' | 'f' | 'seats'>
  readonly lid: Uint8Array
  readonly reveals: readonly HeReveal[]
  readonly expectedOpened?: Uint8Array | undefined
  readonly closesAtMs?: bigint | undefined
  readonly closedThroughMs?: bigint | undefined
}

function assertBytes32(bytes: Uint8Array, what: string): Uint8Array {
  if (bytes.length !== 32) throw new HeFormatError(`${what} must be 32 bytes`)
  return bytes
}

function assertEpochNumber(number: bigint): bigint {
  if (number < 0n || number > U64_MAX) throw new HeFormatError('epoch number out of u64 range')
  return number
}

function assertWindowMs(windowMs: number): number {
  if (!Number.isInteger(windowMs) || windowMs < 1 || windowMs > DAY_MS || DAY_MS % windowMs !== 0) {
    throw new HeFormatError('windowMs must be a positive integer dividing a day')
  }
  return windowMs
}

function assertNotEarly(closedThroughMs: bigint | undefined, closesAtMs: bigint | undefined): void {
  if (closedThroughMs !== undefined && closesAtMs !== undefined && closedThroughMs < closesAtMs) {
    throw new HeBeaconError('early', `domain closed through ${closedThroughMs}ms before beacon close ${closesAtMs}ms`)
  }
}

/** Author time (ms) at which an epoch's days end and its tail begins. */
export function epochEndMs(epoch: Pick<HeEpoch, 'startDay' | 'days'>): bigint {
  if (epoch.startDay < 0n || !Number.isInteger(epoch.days) || epoch.days < 1) {
    throw new HeFormatError('invalid epoch day range')
  }
  return (epoch.startDay + BigInt(epoch.days)) * BigInt(DAY_MS)
}

/** Author time (ms) at which a window ends. */
export function windowEndMs(at: Pick<WindowAt, 'day' | 'window' | 'windowMs'>): bigint {
  const windowMs = assertWindowMs(at.windowMs)
  const perDay = DAY_MS / windowMs
  if (at.day < 0n || !Number.isInteger(at.window) || at.window < 0 || at.window >= perDay) {
    throw new HeFormatError('window out of range for day')
  }
  return at.day * BigInt(DAY_MS) + BigInt(at.window + 1) * BigInt(windowMs)
}

/**
 * Canonical 32-byte label bytes for a named epoch beacon (`LabelRequest.label`).
 * Binding `context` (such as a prior Roll root or draw id) ensures changing it after reveal yields a different `lid`.
 */
export function beaconLabel(domain: Uint8Array, epoch: bigint | Pick<HeEpoch, 'number'>, context: Uint8Array = EMPTY): Uint8Array {
  assertBytes32(domain, 'domain')
  const number = assertEpochNumber(typeof epoch === 'bigint' ? epoch : epoch.number)
  return H('beacon-label', domain, le(number, 8), context)
}

/** Canonical `LabelRequest` for a named epoch beacon. Defaults to revealing when `scope.domain` closes through `epochEndMs(epoch)`. */
export function beaconRequest(options: BeaconRequestOptions): LabelRequest {
  assertBytes32(options.epoch.eid, 'eid')
  assertBytes32(options.scope.domain, 'scope.domain')
  assertBytes32(options.scope.program, 'scope.program')
  const request: LabelRequest = {
    eid: options.epoch.eid,
    scope: options.scope,
    label: beaconLabel(options.scope.domain, options.epoch.number, options.context),
    cond: options.cond ?? { kind: 'final', domain: options.scope.domain, at: epochEndMs(options.epoch) },
  }
  encode(LabelRequest, request)
  return request
}

/**
 * The window backing a window-based epoch beacon.
 * Without `at`, selects the closing window of `epoch` (whose end equals `epochEndMs(epoch)`).
 */
export function beaconWindow(
  epoch: Pick<HeEpoch, 'eid' | 'startDay' | 'days'>,
  domain: Uint8Array,
  windowMs: number,
  at?: { readonly day: bigint; readonly window: number } | bigint,
): WindowAt {
  assertBytes32(epoch.eid, 'eid')
  assertBytes32(domain, 'domain')
  assertWindowMs(windowMs)
  if (epoch.startDay < 0n || !Number.isInteger(epoch.days) || epoch.days < 1) {
    throw new HeFormatError('invalid epoch day range')
  }
  const endDay = epoch.startDay + BigInt(epoch.days)
  const perDay = DAY_MS / windowMs
  let day: bigint
  let window: number
  if (at === undefined) {
    day = endDay - 1n
    window = perDay - 1
  } else if (typeof at === 'bigint') {
    if (at < 0n) throw new RangeError('HE_EPOCH: timestamp must be non-negative')
    day = at / BigInt(DAY_MS)
    window = Math.floor(Number(at % BigInt(DAY_MS)) / windowMs)
  } else {
    day = at.day
    window = at.window
  }
  if (day < epoch.startDay || day >= endDay) {
    throw new RangeError('HE_EPOCH: the window lies in another epoch')
  }
  if (!Number.isInteger(window) || window < 0 || window >= perDay) {
    throw new HeFormatError('window out of range for day')
  }
  return { domain, windowMs, day, window, lid: windowLabelId(epoch.eid, domain, windowMs, day, window) }
}

/** Pure domain-separated beacon randomness: `H("beacon", domain ‖ eid ‖ lid ‖ opened)`. */
export function deriveBeacon(domain: Uint8Array, eid: Uint8Array, lid: Uint8Array, opened: Uint8Array): Uint8Array {
  assertBytes32(domain, 'domain')
  assertBytes32(eid, 'eid')
  assertBytes32(lid, 'lid')
  assertBytes32(opened, 'opened')
  return H('beacon', domain, eid, lid, opened)
}

/** Derive and verify an `EpochBeacon` from the full list of `S = C(n, f)` settled subset seeds. */
export function beaconFromSeeds(options: BeaconFromSeedsOptions): EpochBeacon {
  const { domain, epoch, lid, seeds, expectedOpened, closesAtMs, closedThroughMs } = options
  assertBytes32(domain, 'domain')
  assertBytes32(epoch.eid, 'eid')
  assertBytes32(lid, 'lid')
  assertEpochNumber(epoch.number)
  const committee = committeeOf(epoch)
  assertNotEarly(closedThroughMs, closesAtMs)
  if (seeds.length !== committee.subsets.length) {
    throw new HeBeaconError('not-open', `expected ${committee.subsets.length} subset seeds, got ${seeds.length}`)
  }
  for (let rank = 0; rank < seeds.length; rank++) {
    if (seeds[rank]!.length !== 32) {
      throw new HeBeaconError('corrupt', `subset ${rank} seed must be 32 bytes`)
    }
  }
  const opened = openedDigest(seeds)
  if (expectedOpened !== undefined) {
    if (expectedOpened.length !== 32 || !equalBytes(opened, expectedOpened)) {
      throw new HeBeaconError('corrupt', 'revealed subset seeds do not match the label open digest')
    }
  }
  return {
    domain: domain.slice(),
    epoch: epoch.number,
    eid: epoch.eid.slice(),
    lid: lid.slice(),
    opened,
    value: deriveBeacon(domain, epoch.eid, lid, opened),
    seeds: seeds.map(seed => seed.slice()),
    ...(closesAtMs === undefined ? {} : { closesAtMs }),
  }
}

/**
 * Derive and verify an `EpochBeacon` directly from a finalized `label/<lid>` row (e.g. via `ShownPart`).
 * Produces the exact same 32-byte `value` and `opened` digest as `beacon()`.
 */
export function beaconFromLabelRow(
  domain: Uint8Array,
  epoch: Pick<HeEpoch, 'number' | 'eid'>,
  lid: Uint8Array,
  row: Rows['label'],
  options?: BeaconLabelRowOptions,
): EpochBeacon {
  assertBytes32(domain, 'domain')
  assertBytes32(epoch.eid, 'eid')
  assertBytes32(lid, 'lid')
  assertEpochNumber(epoch.number)
  if (!equalBytes(row.eid, epoch.eid)) {
    throw new HeBeaconError('epoch-mismatch', 'label row belongs to another epoch')
  }
  if (options?.expectedKind !== undefined && row.kind !== options.expectedKind) {
    throw new HeBeaconError('scope-mismatch', `expected ${options.expectedKind} label row, got ${row.kind}`)
  }
  if (row.kind === 'window') {
    if (!equalBytes(row.domain, domain)) {
      throw new HeBeaconError('scope-mismatch', 'window label row belongs to another domain')
    }
    const expectedWindow = options?.expectedWindow
    if (
      expectedWindow !== undefined
      && (row.windowMs !== expectedWindow.windowMs || row.day !== expectedWindow.day || row.window !== expectedWindow.window)
    ) {
      throw new HeBeaconError('scope-mismatch', 'window label row coordinates do not match target')
    }
    const expectedLid = windowLabelId(epoch.eid, domain, row.windowMs, row.day, row.window)
    if (!equalBytes(expectedLid, lid)) {
      throw new HeBeaconError('scope-mismatch', 'window label id does not match row coordinates')
    }
  }
  const closesAtMs = row.kind === 'window' ? row.endsMs : options?.closesAtMs
  assertNotEarly(options?.closedThroughMs, closesAtMs)
  if (row.open === undefined) {
    throw new HeBeaconError('not-open', 'beacon label is not open yet')
  }
  if (row.open.length !== 32) {
    throw new HeBeaconError('corrupt', 'label open digest must be 32 bytes')
  }
  return {
    domain: domain.slice(),
    epoch: epoch.number,
    eid: epoch.eid.slice(),
    lid: lid.slice(),
    opened: row.open.slice(),
    value: deriveBeacon(domain, epoch.eid, lid, row.open),
    ...(closesAtMs === undefined ? {} : { closesAtMs }),
  }
}

/**
 * Settle per-seat `HeReveal` posts for `lid` under the `f + 1` rule of docs/HOMOMORPHIC.md §5.5
 * (first valid post per `(rank, seat)` counts; non-members and duplicates never count) and derive the beacon.
 */
export function settleBeaconReveals(options: SettleBeaconRevealsOptions): EpochBeacon {
  const { domain, epoch, lid, reveals, expectedOpened, closesAtMs, closedThroughMs } = options
  assertBytes32(domain, 'domain')
  assertBytes32(epoch.eid, 'eid')
  assertBytes32(lid, 'lid')
  assertEpochNumber(epoch.number)
  const committee = committeeOf(epoch)
  assertNotEarly(closedThroughMs, closesAtMs)

  const votes: Map<number, Uint8Array>[] = Array.from({ length: committee.subsets.length }, () => new Map<number, Uint8Array>())
  for (const reveal of reveals) {
    if (!Number.isInteger(reveal.seat) || reveal.seat < 0 || reveal.seat >= committee.n) continue
    for (const [entryLid, items] of reveal.labels) {
      if (!equalBytes(entryLid, lid)) continue
      for (const [rank, seed] of items) {
        if (!Number.isInteger(rank) || rank < 0 || rank >= committee.subsets.length) continue
        if (!committee.has(rank, reveal.seat)) continue
        if (seed.length !== 32) continue
        const byRank = votes[rank]!
        if (!byRank.has(reveal.seat)) byRank.set(reveal.seat, seed.slice())
      }
    }
  }

  const seeds: Uint8Array[] = []
  for (let rank = 0; rank < committee.subsets.length; rank++) {
    const counts = new Map<string, { readonly seed: Uint8Array; count: number }>()
    for (const seed of votes[rank]!.values()) {
      const key = hex(seed)
      const entry = counts.get(key)
      if (entry === undefined) counts.set(key, { seed, count: 1 })
      else entry.count++
    }
    const winners = [...counts.values()].filter(entry => entry.count >= committee.quorum)
    if (winners.length === 0) {
      throw new HeBeaconError('quorum', `subset ${rank} lacks ${committee.quorum} agreeing reveals`)
    }
    if (winners.length > 1) {
      throw new HeBeaconError('corrupt', `subset ${rank} has conflicting quorums`)
    }
    seeds.push(winners[0]!.seed)
  }

  return beaconFromSeeds({ domain, epoch, lid, seeds, expectedOpened, closesAtMs, closedThroughMs })
}

/**
 * Read and verify an epoch's ungrindable beacon from finalized `HeState`.
 *
 * Refuses if the epoch is not ready or mismatched, if the label is missing, refused, or unopened,
 * if `closedThroughMs` precedes the close time, or if settled reveal seeds disagree with `label.open`.
 * Lets `StateMovedError` propagate untouched so callers retry from a fresh `finalState`.
 */
export async function beacon(domain: Uint8Array, epoch: HeEpoch, options: BeaconOptions): Promise<EpochBeacon> {
  assertBytes32(domain, 'domain')
  assertBytes32(epoch.eid, 'eid')
  assertEpochNumber(epoch.number)
  const committee = committeeOf(epoch)

  const { state, target, closedThroughMs, expectedContext } = options
  let lid: Uint8Array
  let closesAtMs: bigint | undefined
  let expectedKind: 'named' | 'window' | undefined
  let expectedWindow: { readonly windowMs: number; readonly day: bigint; readonly window: number } | undefined

  if (target.kind === 'named') {
    const { request } = target
    if (!equalBytes(request.eid, epoch.eid)) {
      throw new HeBeaconError('epoch-mismatch', 'label request eid does not match epoch')
    }
    if (!equalBytes(request.scope.domain, domain)) {
      throw new HeBeaconError('scope-mismatch', 'label request scope domain does not match domain')
    }
    const contextToCheck = expectedContext ?? target.context
    if (contextToCheck !== undefined && !equalBytes(request.label, beaconLabel(domain, epoch.number, contextToCheck))) {
      throw new HeBeaconError('scope-mismatch', 'label request does not match expected beacon context')
    }
    lid = labelId(request)
    closesAtMs = request.cond.kind === 'final' ? request.cond.at : undefined
    expectedKind = 'named'
  } else if (target.kind === 'window') {
    if ((target.day === undefined) !== (target.window === undefined)) {
      throw new HeFormatError('day and window must be given together')
    }
    const at = target.day !== undefined && target.window !== undefined
      ? beaconWindow(epoch, domain, target.windowMs, { day: target.day, window: target.window })
      : beaconWindow(epoch, domain, target.windowMs)
    lid = at.lid
    closesAtMs = windowEndMs(at)
    expectedKind = 'window'
    expectedWindow = { windowMs: at.windowMs, day: at.day, window: at.window }
  } else {
    lid = assertBytes32(target.lid, 'lid')
    closesAtMs = target.closesAtMs
  }

  assertNotEarly(closedThroughMs, closesAtMs)

  const epochRow = await state.row('epoch', u64be(epoch.number))
  if (epochRow === null) {
    throw new HeBeaconError('epoch-not-ready', `epoch ${epoch.number} is not ready`)
  }
  if (
    !equalBytes(epochRow.eid, epoch.eid)
    || epochRow.f !== epoch.f
    || epochRow.n !== epoch.seats.length
    || epochRow.startDay !== epoch.startDay
    || epochRow.days !== epoch.days
    || epochRow.tailDays !== epoch.tailDays
  ) {
    throw new HeBeaconError('epoch-mismatch', `epoch ${epoch.number} row does not match expected epoch`)
  }

  const refusedRow = await state.row('refused', lid)
  if (refusedRow !== null) {
    throw new HeBeaconError('label-refused', `beacon label was refused: ${refusedRow.why}`)
  }

  const labelRow = await state.row('label', lid)
  if (labelRow === null) {
    throw new HeBeaconError('label-missing', 'beacon label has not been created')
  }

  const fromRow = beaconFromLabelRow(domain, epoch, lid, labelRow, {
    closesAtMs,
    closedThroughMs,
    expectedKind,
    expectedWindow,
  })

  const settled = await state.settled(lid, 'reveal')
  const seeds = settled?.filter((seed): seed is Uint8Array => seed !== null)
  if (settled === null || settled.length !== committee.subsets.length || seeds === undefined || seeds.length !== committee.subsets.length) {
    throw new HeBeaconError('not-open', 'not all subset reveals are settled')
  }

  return beaconFromSeeds({
    domain,
    epoch,
    lid,
    seeds,
    expectedOpened: fromRow.opened,
    closesAtMs: fromRow.closesAtMs,
    closedThroughMs,
  })
}
