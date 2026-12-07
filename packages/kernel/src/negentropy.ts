import { bytesToHex, hexToBytes, sha256Sync } from '@chronolog/canonical'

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
  const dedup = new Map<string, NegentropyItem>()
  for (const item of items) {
    dedup.set(`${item.timestamp}:${item.id}`, item)
  }
  return [...dedup.values()].sort(compareBounds)
}

/** Order-independent 16-byte range fingerprint: sum mod 2^256 (XOR + count hashed via SHA-256). */
export function computeNegentropyFingerprint(items: readonly NegentropyItem[]): string {
  const acc = new Uint8Array(32)
  for (const item of items) {
    const idBytes = hexToBytes(item.id)
    // Add 256-bit little-endian mod 2^256 (exact Negentropy accumulator algebra)
    let carry = 0
    for (let i = 0; i < 32; i++) {
      const sum = (acc[i] ?? 0) + (idBytes[i] ?? 0) + carry
      acc[i] = sum & 0xff
      carry = sum >>> 8
    }
  }
  const lenBytes = new Uint8Array(4)
  new DataView(lenBytes.buffer).setUint32(0, items.length, false)
  const buf = new Uint8Array(36)
  buf.set(acc, 0)
  buf.set(lenBytes, 32)
  return bytesToHex(sha256Sync(buf).subarray(0, 16))
}

function findRangeIndices(
  sorted: readonly NegentropyItem[],
  lower: NegentropyBound,
  upper: NegentropyBound,
): { start: number; end: number } {
  let lo = 0
  let hi = sorted.length
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (compareBounds(sorted[mid]!, lower) < 0) lo = mid + 1
    else hi = mid
  }
  const start = lo
  lo = start
  hi = sorted.length
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (compareBounds(sorted[mid]!, upper) < 0) lo = mid + 1
    else hi = mid
  }
  return { start, end: lo }
}

export class NegentropyReconciler {
  readonly #sorted: readonly NegentropyItem[]
  readonly #idListThreshold: number
  readonly #splitBuckets: number

  constructor(
    items: readonly NegentropyItem[],
    options?: { readonly idListThreshold?: number; readonly splitBuckets?: number },
  ) {
    this.#sorted = sortNegentropyItems(items)
    this.#idListThreshold = options?.idListThreshold ?? 16
    this.#splitBuckets = options?.splitBuckets ?? 8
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
          fingerprint: computeNegentropyFingerprint(this.#sorted),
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

    for (const range of incoming.ranges) {
      const upper = range.upperBound
      const { start, end } = findRangeIndices(this.#sorted, prevBound, upper)
      const localSlice = this.#sorted.slice(start, end)

      if (range.mode === 'skip') {
        // Nothing to do
      } else if (range.mode === 'fingerprint') {
        const myFp = computeNegentropyFingerprint(localSlice)
        if (myFp === range.fingerprint) {
          outRanges.push({ upperBound: upper, mode: 'skip' })
        } else if (localSlice.length <= this.#idListThreshold) {
          outRanges.push({ upperBound: upper, mode: 'idlist', ids: localSlice })
        } else {
          // Split differing range into sub-buckets
          const buckets = Math.min(this.#splitBuckets, localSlice.length)
          const step = Math.ceil(localSlice.length / buckets)
          for (let i = 0; i < localSlice.length; i += step) {
            const sub = localSlice.slice(i, i + step)
            const nextItem = localSlice[i + step]
            const subUpper = nextItem ? { timestamp: nextItem.timestamp, id: nextItem.id } : upper
            if (sub.length <= this.#idListThreshold) {
              outRanges.push({ upperBound: subUpper, mode: 'idlist', ids: sub })
            } else {
              outRanges.push({
                upperBound: subUpper,
                mode: 'fingerprint',
                fingerprint: computeNegentropyFingerprint(sub),
              })
            }
          }
        }
      } else if (range.mode === 'idlist') {
        const remoteSet = new Set((range.ids ?? []).map(i => i.id))
        const localSet = new Set(localSlice.map(i => i.id))
        for (const item of localSlice) {
          if (!remoteSet.has(item.id)) haveIds.push(item.id)
        }
        for (const item of range.ids ?? []) {
          if (!localSet.has(item.id)) needIds.push(item.id)
        }
        outRanges.push({ upperBound: upper, mode: 'skip' })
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
