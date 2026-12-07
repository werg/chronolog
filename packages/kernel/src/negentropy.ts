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

const FP_SCRATCH = new Uint8Array(36)

function hexNibble(code: number): number {
  if (code >= 48 && code <= 57) return code - 48
  if (code >= 97 && code <= 102) return code - 87
  if (code >= 65 && code <= 70) return code - 55
  return 0
}

function addHexIdInto(acc: Uint8Array, accOff: number, hexId: string): void {
  const byteLen = Math.min(32, hexId.length >>> 1)
  let carry = 0
  for (let i = 0; i < 32; i++) {
    const b =
      i < byteLen
        ? (hexNibble(hexId.charCodeAt(i * 2)) << 4) | hexNibble(hexId.charCodeAt(i * 2 + 1))
        : 0
    const sum = acc[accOff + i]! + b + carry
    acc[accOff + i] = sum & 0xff
    carry = sum >>> 8
  }
}

/** Order-independent 16-byte range fingerprint: sum mod 2^256 (XOR + count hashed via SHA-256). */
export function computeNegentropyFingerprint(items: readonly NegentropyItem[]): string {
  FP_SCRATCH.fill(0, 0, 32)
  for (let idx = 0; idx < items.length; idx++) {
    addHexIdInto(FP_SCRATCH, 0, items[idx]!.id)
  }
  FP_SCRATCH[32] = (items.length >>> 24) & 0xff
  FP_SCRATCH[33] = (items.length >>> 16) & 0xff
  FP_SCRATCH[34] = (items.length >>> 8) & 0xff
  FP_SCRATCH[35] = items.length & 0xff
  return bytesToHex(sha256Sync(FP_SCRATCH).subarray(0, 16))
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

export class NegentropyReconciler {
  readonly #sorted: readonly NegentropyItem[]
  readonly #prefixSums: Uint8Array
  readonly #idListThreshold: number
  readonly #splitBuckets: number

  constructor(
    items: readonly NegentropyItem[],
    options?: { readonly idListThreshold?: number; readonly splitBuckets?: number },
  ) {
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
    if (count <= 0) {
      FP_SCRATCH.fill(0, 0, 36)
      return bytesToHex(sha256Sync(FP_SCRATCH).subarray(0, 16))
    }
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
    FP_SCRATCH[32] = (count >>> 24) & 0xff
    FP_SCRATCH[33] = (count >>> 16) & 0xff
    FP_SCRATCH[34] = (count >>> 8) & 0xff
    FP_SCRATCH[35] = count & 0xff
    return bytesToHex(sha256Sync(FP_SCRATCH).subarray(0, 16))
  }

  initiate(): NegentropyMessage {
    if (this.#sorted.length <= this.#idListThreshold) {
      return {
        v: 1,
        ranges: [{ upperBound: INF_BOUND, mode: 'idlist', ids: this.#sorted }],
      }
    }
    return {
      v: 1,
      ranges: [
        {
          upperBound: INF_BOUND,
          mode: 'fingerprint',
          fingerprint: this.#fingerprintRange(0, this.#sorted.length),
        },
      ],
    }
  }

  reconcile(incoming: NegentropyMessage): {
    readonly nextMessage: NegentropyMessage | null
    readonly haveIds: readonly string[]
    readonly needIds: readonly string[]
  } {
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
