import { describe, expect, it } from 'vitest'
import { EPOCH_MS, SKEW_MS, firstLiveEpoch, isLiveEpoch } from './epoch.js'
import { exposes, rememberUntil, sealings, seesAddress, seesService, sizeClass, takesDate } from './rules.js'

/** The laws that stand in `rules.ts`, over every small case. */
describe('the rules', () => {
  const upTo = (count: number): number[] => Array.from({ length: count }, (_, at) => at)

  it('takes the smallest class that fits', () => {
    for (const length of upTo(70)) for (const largest of [4, 32, 33]) {
      const classes = [4, 8, 16, 32].filter(size => size <= largest && size >= length)
      expect(sizeClass(length, 4, largest)).toBe(classes[0] ?? 0)
    }
  })

  it('remembers a request for as long as a key could open it', () => {
    for (const keyLife of [0, 3, 9]) for (const skew of [1, 2]) for (const now of upTo(12)) {
      expect(rememberUntil(now, skew, keyLife)).toBeGreaterThan(now + keyLife)
    }
  })

  it('takes no date that is none', () => { expect(takesDate(0, Number.NaN, 5)).toBe(false) })

  it('keeps every key that is still taken', () => {
    for (const day of [3, 4]) for (const ms of [0, SKEW_MS - 1, SKEW_MS, EPOCH_MS - 1]) for (const epoch of upTo(8)) {
      const now = day * EPOCH_MS + ms
      expect(epoch >= firstLiveEpoch(now) && epoch <= day + 1).toBe(isLiveEpoch(epoch, now))
    }
  })

  it('lets one party see both ends only on a path of one relay', () => {
    for (const relays of upTo(5)) for (const isDirect of [true, false]) {
      expect(exposes(relays, isDirect)).toBe(relays === 0 && isDirect)
      expect(sealings(relays)).toBe(Math.max(1, relays))
      for (const at of upTo(relays)) expect(seesAddress(at, isDirect) && seesService(at, relays)).toBe(relays === 1 && isDirect)
    }
  })
})
