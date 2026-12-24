import { bytesToHex, sha256Sync } from '@chronolog/canonical'

/**
 * Content-Intrinsic Negentropy Set Reconciliation (§11.1).
 *
 * Strictly keyed by content-intrinsic `(authorTime, factId)` (or `(0, factId)` when outer
 * `authorTime` is hidden under Hardened Metadata) — NEVER by local or sequencer-assigned
 * positions — ensuring identical range boundaries across every peer.
 */
export interface NegentropyItem {
  /** Content-intrinsic timestamp (authorTime, or 0 when hidden). */
  readonly timestamp: number
  /** 32-byte factId (64-hex). */
  readonly id: string
}

export interface NegentropyBound {
  readonly timestamp: number
  readonly id: string // '' means minimum bound for that timestamp
}

export type NegentropyRangeMode = 'skip' | 'fingerprint' | 'idlist'

export interface NegentropyRange {
  readonly upperBound: NegentropyBound
  readonly mode: NegentropyRangeMode
  readonly fingerprint?: string
  readonly ids?: readonly NegentropyItem[]
}

export interface NegentropyMessage {
  readonly v: 1
  readonly ranges: readonly NegentropyRange[]
}

const INF_BOUND: NegentropyBound = Object.freeze({ timestamp: Number.MAX_SAFE_INTEGER, id: 'f'.repeat(64) })
const ZERO_BOUND: NegentropyBound = Object.freeze({ timestamp: 0, id: '' })

export function compareBounds(a: NegentropyBound, b: NegentropyBound): number {
  if (a.timestamp !== b.timestamp) return a.timestamp < b.timestamp ? -1 : 1
  if (a.id === b.id) return 0
  return a.id < b.id ? -1 : 1
}

export function sortNegentropyItems(items: readonly NegentropyItem[]): NegentropyItem[] {
  const n = items.length
  if (n === 0) return []
  if (n === 1) return [items[0]!]

  // Fast check: if already strictly sorted with no duplicates, just return a shallow copy.
  let strictlySorted = true
  for (let i = 1; i < n; i++) {
    if (compareBounds(items[i - 1]!, items[i]!) >= 0) {
      strictlySorted = false
      break
    }
  }
  if (strictlySorted) return items.slice()

  const sorted = items.slice().sort(compareBounds)
  // Deduplicate equal (timestamp, id) pairs in-place in O(N) with zero Map/string allocations.
  let write = 1
  for (let i = 1; i < n; i++) {
    const prev = sorted[write - 1]!
    const cur = sorted[i]!
    if (prev.timestamp !== cur.timestamp || prev.id !== cur.id) {
      sorted[write++] = cur
    } else {
      // Preserve last-write-wins semantics identically to Map insertion
      sorted[write - 1] = cur
    }
  }
  if (write < n) sorted.length = write
  return sorted
}

/**
 * Range fingerprints.
 *
 * A range's fingerprint is `sha256(sum ‖ count)[0..16]`, where `sum` is the arithmetic sum of its
 * ids, each read as a 256-bit little-endian integer, mod 2^256 (not XOR: under XOR any 257 ids
 * have a subset matching any target by linear algebra), and `count` is a 32-bit big-endian item
 * count. Addition lets a persistent index keep per-subtree sums (`NegentropyIndex` in
 * `@chronolog/peer-session`), so every implementation must fingerprint through
 * `negentropyFingerprintOfSum` / `negentropyIdValue` here.
 *
 * Limitation: the fingerprint is unkeyed. Someone who can mint many accepted facts (grinding a
 * nonce) can, with a generalized-birthday search (Wagner's k-tree, roughly 2^30–2^40 hash work),
 * build two different sets of their own facts with equal count and sum in one range, hand one to
 * each of two peers, and the peers will skip that range without exchanging them. Honest ids
 * collide with probability 2^-128. A per-reconciliation keyed hash of each id would stop this, but
 * the `v: 1` message has no field to agree a session nonce on, and a session key forfeits the
 * precomputed sums that make the persistent index O(height). Settled facts are not affected:
 * sessions verify them against the sequencer's signed delta roots, not by reconciliation.
 */

/** A fact id as reconciliation takes it: 32 bytes as 64 lowercase hex digits. */
export const NEGENTROPY_ID_PATTERN = /^[0-9a-f]{64}$/u

export function isNegentropyId(id: unknown): id is string {
  return typeof id === 'string' && NEGENTROPY_ID_PATTERN.test(id)
}

function isTimestamp(t: unknown): t is number {
  return typeof t === 'number' && Number.isSafeInteger(t) && t >= 0
}

/** Throws `NEGENTROPY_INVALID_ITEM` unless `item` has a non-negative integer timestamp and a 64-hex id. */
export function assertNegentropyItem(item: NegentropyItem): void {
  if (typeof item !== 'object' || item === null || !isTimestamp(item.timestamp) || !isNegentropyId(item.id)) {
    throw new Error('NEGENTROPY_INVALID_ITEM: an item needs a non-negative integer timestamp and a 64-lowercase-hex id')
  }
}

const FINGERPRINT_PATTERN = /^[0-9a-f]{32}$/u

/**
 * Throws `NEGENTROPY_INVALID_MESSAGE` unless `message` is a well-formed `v: 1` message: bounds with
 * non-negative integer timestamps and ids that are `''` or 64 lowercase hex, strictly increasing;
 * 16-byte hex fingerprints; and id lists of valid items. Both reconcilers check every incoming
 * message with it, so they read a peer's message the same way or not at all.
 */
export function assertNegentropyMessage(message: NegentropyMessage): void {
  const bad = (why: string): never => {
    throw new Error(`NEGENTROPY_INVALID_MESSAGE: ${why}`)
  }
  if (typeof message !== 'object' || message === null || message.v !== 1 || !Array.isArray(message.ranges)) {
    bad('expected { v: 1, ranges: [...] }')
  }
  let prev: NegentropyBound | null = null
  for (const range of message.ranges) {
    if (typeof range !== 'object' || range === null) bad('malformed range')
    const upper = range.upperBound
    if (typeof upper !== 'object' || upper === null || !isTimestamp(upper.timestamp) || (upper.id !== '' && !isNegentropyId(upper.id))) {
      bad('malformed range bound')
    }
    if (prev !== null && compareBounds(prev, upper) >= 0) bad('range bounds must increase')
    prev = upper
    if (range.mode === 'fingerprint') {
      if (typeof range.fingerprint !== 'string' || !FINGERPRINT_PATTERN.test(range.fingerprint)) bad('malformed fingerprint')
    } else if (range.mode === 'idlist') {
      if (!Array.isArray(range.ids)) bad('an idlist range needs ids')
      for (const item of range.ids!) {
        if (typeof item !== 'object' || item === null || !isTimestamp(item.timestamp) || !isNegentropyId(item.id)) bad('malformed id')
      }
    } else if (range.mode !== 'skip') {
      bad('unknown range mode')
    }
  }
}

/** A valid id (`isNegentropyId`) as the fingerprint adds it: its 32 bytes, little-endian. */
export function negentropyIdValue(hexId: string): bigint {
  if (!isNegentropyId(hexId)) throw new Error('NEGENTROPY_INVALID_ITEM: ids are 64 lowercase hex digits')
  let v = 0n
  for (let i = 31; i >= 0; i--) v = (v << 8n) | BigInt(parseInt(hexId.slice(i * 2, i * 2 + 2), 16))
  return v
}

const FP_SCRATCH = new Uint8Array(36)

/** Finish a fingerprint from a 32-byte little-endian sum already in `FP_SCRATCH[0..32]`. */
function finishFingerprint(count: number): string {
  if (count <= 0) FP_SCRATCH.fill(0, 0, 32)
  FP_SCRATCH[32] = (count >>> 24) & 0xff
  FP_SCRATCH[33] = (count >>> 16) & 0xff
  FP_SCRATCH[34] = (count >>> 8) & 0xff
  FP_SCRATCH[35] = count & 0xff
  return bytesToHex(sha256Sync(FP_SCRATCH).subarray(0, 16))
}

const MOD_256 = 1n << 256n

/** The fingerprint of a range of `count` items whose ids sum (`negentropyIdValue`) to `sum`. */
export function negentropyFingerprintOfSum(sum: bigint, count: number): string {
  let v = ((sum % MOD_256) + MOD_256) % MOD_256
  for (let i = 0; i < 32; i++) {
    FP_SCRATCH[i] = Number(v & 0xffn)
    v >>= 8n
  }
  return finishFingerprint(count)
}

function hexNibble(code: number): number {
  if (code >= 48 && code <= 57) return code - 48
  return code - 87 // 'a'..'f': ids are checked lowercase hex before they get here
}

function addHexIdInto(acc: Uint8Array, accOff: number, hexId: string): void {
  let carry = 0
  for (let i = 0; i < 32; i++) {
    const b = (hexNibble(hexId.charCodeAt(i * 2)) << 4) | hexNibble(hexId.charCodeAt(i * 2 + 1))
    const sum = acc[accOff + i]! + b + carry
    acc[accOff + i] = sum & 0xff
    carry = sum >>> 8
  }
}

/** Order-independent 16-byte fingerprint of `items` (see "Range fingerprints" above). */
export function computeNegentropyFingerprint(items: readonly NegentropyItem[]): string {
  FP_SCRATCH.fill(0, 0, 32)
  for (let idx = 0; idx < items.length; idx++) {
    assertNegentropyItem(items[idx]!)
    addHexIdInto(FP_SCRATCH, 0, items[idx]!.id)
  }
  return finishFingerprint(items.length)
}

function lowerBoundFrom(
  sorted: readonly NegentropyItem[],
  from: number,
  target: NegentropyBound,
): number {
  let lo = from
  let hi = sorted.length
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (compareBounds(sorted[mid]!, target) < 0) lo = mid + 1
    else hi = mid
  }
  return lo
}

/** Of somebody who has nothing. Whoever is asked this answers with what it has to say of itself, or with nothing if it has nothing either. */
export const NOTHING_HELD: NegentropyMessage = { v: 1, ranges: [{ upperBound: INF_BOUND, mode: 'fingerprint', fingerprint: negentropyFingerprintOfSum(0n, 0) }] }

export class NegentropyReconciler {
  readonly #sorted: readonly NegentropyItem[]
  readonly #prefixSums: Uint8Array
  readonly #idListThreshold: number
  readonly #splitBuckets: number

  constructor(
    items: readonly NegentropyItem[],
    options?: { readonly idListThreshold?: number; readonly splitBuckets?: number },
  ) {
    for (const item of items) assertNegentropyItem(item)
    this.#sorted = sortNegentropyItems(items)
    this.#idListThreshold = options?.idListThreshold ?? 16
    this.#splitBuckets = options?.splitBuckets ?? 8
    // Precompute O(N) 256-bit little-endian prefix sums so every range fingerprint [start, end) is O(1)!
    const n = this.#sorted.length
    const prefix = new Uint8Array((n + 1) * 32)
    for (let i = 0; i < n; i++) {
      const prevOff = i * 32
      const nextOff = prevOff + 32
      prefix.copyWithin(nextOff, prevOff, prevOff + 32)
      addHexIdInto(prefix, nextOff, this.#sorted[i]!.id)
    }
    this.#prefixSums = prefix
  }

  #fingerprintRange(start: number, end: number): string {
    const count = end - start
    if (count <= 0) return finishFingerprint(0)
    const startOff = start * 32
    const endOff = end * 32
    const prefix = this.#prefixSums
    let borrow = 0
    for (let i = 0; i < 32; i++) {
      const diff = prefix[endOff + i]! - prefix[startOff + i]! - borrow
      if (diff < 0) {
        FP_SCRATCH[i] = (diff + 256) & 0xff
        borrow = 1
      } else {
        FP_SCRATCH[i] = diff & 0xff
        borrow = 0
      }
    }
    return finishFingerprint(count)
  }

  /** The first message. `fromMs`: nothing dated before it is compared. */
  initiate(fromMs = 0): NegentropyMessage {
    const bound = { timestamp: fromMs, id: '' }, start = fromMs === 0 ? 0 : lowerBoundFrom(this.#sorted, 0, bound), length = this.#sorted.length
    return {
      v: 1,
      ranges: [
        ...(fromMs === 0 ? [] : [{ upperBound: bound, mode: 'skip' as const }]),
        length - start <= this.#idListThreshold
          ? { upperBound: INF_BOUND, mode: 'idlist', ids: this.#sorted.slice(start) }
          : { upperBound: INF_BOUND, mode: 'fingerprint', fingerprint: this.#fingerprintRange(start, length) },
      ],
    }
  }

  reconcile(incoming: NegentropyMessage): {
    readonly nextMessage: NegentropyMessage | null
    readonly haveIds: readonly string[]
    readonly needIds: readonly string[]
  } {
    assertNegentropyMessage(incoming)
    const outRanges: NegentropyRange[] = []
    const haveIds: string[] = []
    const needIds: string[] = []
    let prevBound: NegentropyBound = ZERO_BOUND
    let cursor = 0

    for (const range of incoming.ranges) {
      const upper = range.upperBound
      const start = cursor === 0 || compareBounds(prevBound, ZERO_BOUND) === 0
        ? lowerBoundFrom(this.#sorted, cursor, prevBound)
        : cursor
      const end = lowerBoundFrom(this.#sorted, start, upper)
      cursor = end
      const sliceLen = end - start

      const pushSkip = (bound: NegentropyBound) => {
        const last = outRanges[outRanges.length - 1]
        if (last?.mode === 'skip') {
          outRanges[outRanges.length - 1] = { upperBound: bound, mode: 'skip' }
        } else {
          outRanges.push({ upperBound: bound, mode: 'skip' })
        }
      }

      if (range.mode === 'skip') {
        // Preserve skipped range boundary so subsequent differing ranges keep their exact lower bound!
        pushSkip(upper)
      } else if (range.mode === 'fingerprint') {
        const myFp = this.#fingerprintRange(start, end)
        if (myFp === range.fingerprint) {
          pushSkip(upper)
        } else if (sliceLen <= this.#idListThreshold) {
          outRanges.push({ upperBound: upper, mode: 'idlist', ids: this.#sorted.slice(start, end) })
        } else {
          // Split differing range into sub-buckets with O(1) prefix-sum fingerprints
          const buckets = Math.min(this.#splitBuckets, sliceLen)
          const step = Math.ceil(sliceLen / buckets)
          for (let i = 0; i < sliceLen; i += step) {
            const subStart = start + i
            const subEnd = Math.min(end, subStart + step)
            const nextItem = subEnd < end ? this.#sorted[subEnd] : undefined
            const subUpper = nextItem ? { timestamp: nextItem.timestamp, id: nextItem.id } : upper
            if (subEnd - subStart <= this.#idListThreshold) {
              outRanges.push({
                upperBound: subUpper,
                mode: 'idlist',
                ids: this.#sorted.slice(subStart, subEnd),
              })
            } else {
              outRanges.push({
                upperBound: subUpper,
                mode: 'fingerprint',
                fingerprint: this.#fingerprintRange(subStart, subEnd),
              })
            }
          }
        }
      } else if (range.mode === 'idlist') {
        const remoteIds = range.ids ?? []
        const remoteSet = new Set<string>()
        for (let i = 0; i < remoteIds.length; i++) remoteSet.add(remoteIds[i]!.id)
        const localSet = new Set<string>()
        for (let i = start; i < end; i++) {
          const id = this.#sorted[i]!.id
          localSet.add(id)
          if (!remoteSet.has(id)) haveIds.push(id)
        }
        for (let i = 0; i < remoteIds.length; i++) {
          const id = remoteIds[i]!.id
          if (!localSet.has(id)) needIds.push(id)
        }
        pushSkip(upper)
      }
      prevBound = upper
    }

    const allSkipped = outRanges.every(r => r.mode === 'skip')
    return {
      nextMessage: allSkipped ? null : { v: 1, ranges: outRanges },
      haveIds,
      needIds,
    }
  }
}
