import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { NegentropyReconciler, type NegentropyItem, type NegentropyMessage } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'

// Facts whose author time is sealed take timestamp 0 in every Negentropy set (host-facing and peer
// links alike). The reconciler orders and splits equal timestamps by fact id, so a sealed page keeps
// O(log n) rounds; what it gives up is only the time locality of a reconnect after a gap, where the
// missing facts cluster at the end of real time.

const id = (i: number): string => bytesToHex(sha256Sync(utf8(`fact-${i}`)))
const realTime = (i: number): number => 1_700_000_000_000 + i * 1000

function reconcile(items: readonly NegentropyItem[], missing: ReadonlySet<number>): { rounds: number; bytes: number; found: number } {
  const full = new NegentropyReconciler(items)
  const behind = new NegentropyReconciler(items.filter((_, i) => !missing.has(i)))
  let message: NegentropyMessage | null = behind.initiate()
  let rounds = 0
  let bytes = 0
  let fullSide = true
  const found = new Set<string>()
  while (message !== null && rounds < 64) {
    bytes += utf8(JSON.stringify(message)).length
    rounds++
    const result = (fullSide ? full : behind).reconcile(message)
    for (const x of fullSide ? result.haveIds : result.needIds) found.add(x)
    message = result.nextMessage
    fullSide = !fullSide
  }
  return { rounds, bytes, found: found.size }
}

const page = (n: number, sealed: boolean): NegentropyItem[] => Array.from({ length: n }, (_, i) => ({ timestamp: sealed ? 0 : realTime(i), id: id(i) }))
const clustered = (n: number, d: number): Set<number> => new Set(Array.from({ length: d }, (_, k) => n - 1 - k))
const scattered = (n: number, d: number): Set<number> => new Set(Array.from({ length: d }, (_, k) => (Math.floor((k * n) / d) + 7) % n))

describe('Negentropy over sealed author times (timestamp 0)', () => {
  it('reconciles a 2,000-fact sealed page in the rounds a public page takes, after a gap clustered at the end or scattered', () => {
    const n = 2000
    const results = Object.fromEntries([1, 10, 100].flatMap(d => [
      [`public-clustered-${d}`, reconcile(page(n, false), clustered(n, d))],
      [`public-scattered-${d}`, reconcile(page(n, false), scattered(n, d))],
      [`sealed-clustered-${d}`, reconcile(page(n, true), clustered(n, d))],
      [`sealed-scattered-${d}`, reconcile(page(n, true), scattered(n, d))],
    ]))
    for (const [name, r] of Object.entries(results)) {
      expect(r.found, name).toBe(Number(name.split('-').at(-1)))
      expect(r.rounds, name).toBe(4)
    }
    // In sync: one round either way
    expect(reconcile(page(n, true), new Set())).toEqual({ rounds: 1, bytes: reconcile(page(n, false), new Set()).bytes, found: 0 })
    // Bytes: sealed pages lose the time locality of a gap at the end, and nothing for scattered gaps
    // (exact counters: a change to the reconciler or the item keys must show up here)
    expect(Object.fromEntries(Object.entries(results).map(([k, r]) => [k, r.bytes]))).toEqual({
      'public-clustered-1': 7060, 'public-scattered-1': 7760, 'sealed-clustered-1': 7334, 'sealed-scattered-1': 7334,
      'public-clustered-10': 8599, 'public-scattered-10': 57765, 'sealed-clustered-10': 49101, 'sealed-scattered-10': 44208,
      'public-clustered-100': 16299, 'public-scattered-100': 284757, 'sealed-clustered-100': 202697, 'sealed-scattered-100': 195394,
    })
  })

  it('keeps rounds logarithmic in the page size for sealed and public pages alike', () => {
    const rounds = [500, 2000, 8000, 32000].map(n => [reconcile(page(n, true), clustered(n, 10)).rounds, reconcile(page(n, false), clustered(n, 10)).rounds])
    expect(rounds).toEqual([[3, 3], [4, 4], [4, 4], [5, 5]])
  })
})
