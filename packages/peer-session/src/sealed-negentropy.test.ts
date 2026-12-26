import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { NegentropyReconciler, type NegentropyItem, type NegentropyMessage } from '@chronolog/kernel/negentropy'
import { expect, it } from 'vitest'

// Facts whose author time is sealed take timestamp 0 in every Negentropy set (host-facing and peer
// links alike). The reconciler orders and splits equal timestamps by fact id, so a sealed page keeps
// O(log n) rounds; what it gives up is only the time locality of a reconnect after a gap, where the
// missing facts cluster at the end of real time.

const id = (i: number): string => bytesToHex(sha256Sync(utf8(`fact-${i}`)))

/** Reconcile a side that lacks the last `d` of `items` with one holding all: the rounds it took and the ids found. */
function reconcile(items: readonly NegentropyItem[], d: number): { rounds: number; found: number } {
  const full = new NegentropyReconciler(items)
  const behind = new NegentropyReconciler(items.slice(0, -d))
  let message: NegentropyMessage | null = behind.initiate()
  let rounds = 0
  const found = new Set<string>()
  for (; message !== null && rounds < 64; rounds++) {
    const fullSide = rounds % 2 === 0
    const result = (fullSide ? full : behind).reconcile(message)
    for (const x of fullSide ? result.haveIds : result.needIds) found.add(x)
    message = result.nextMessage
  }
  return { rounds, found: found.size }
}

it('keeps rounds logarithmic in the size of a sealed page, finding every missing fact', () => {
  for (const n of [500, 32_000]) {
    const { rounds, found } = reconcile(Array.from({ length: n }, (_, i) => ({ timestamp: 0, id: id(i) })), 10)
    expect(found).toBe(10)
    expect(rounds).toBeLessThanOrEqual(5)
  }
})
