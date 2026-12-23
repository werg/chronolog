import { describe, expect, it } from 'vitest'
import { goesOver, mayStop, signerChange, usualWithout, type OwnerKeys, type SignersRow } from './signers.js'

const DAY = 24 * 60 * 60 * 1000
const keys = (which: string): OwnerKeys => ({ passkey: which.includes('p'), code: which.includes('c'), half: which.includes('h') })
const service = usualWithout('pid:s', 'acct:o', 3, 2), alone = usualWithout(null, 'acct:o', 3, 2), nobody = usualWithout('pid:s', null, 3, 2)

describe('the owner\'s three keys', () => {
  it('any two change the list at once, one alone after the days the service counted', () => {
    const at = 100, from = 500, to = from + 7 * DAY, waited = { from, to }
    const when = (without: typeof service, word: typeof waited | null) => ['', 'p', 'c', 'h', 'pc', 'ph', 'ch', 'pch'].map(k => signerChange(keys(k), at, word, without))
    expect(when(service, waited)).toEqual([null, to, to, to, at, at, at, at])
    expect(when(service, null)).toEqual([null, null, null, null, at, at, at, at])
    expect(when(service, { from: from + 1, to })).toEqual([null, null, null, null, at, at, at, at])
    // Without a service nobody counts, whatever somebody says
    expect(when(alone, waited)).toEqual([null, null, null, null, at, at, at, at])
    // Where the log names no account there are only the votes
    expect(when(nobody, waited)).toEqual([null, null, null, to, null, to, to, to])
    expect(signerChange(keys('p'), at, { from, to: from + DAY }, { ...service, waitMs: DAY })).toBe(from + DAY)
  })

  it('any one of them stops what waits, from a device on the list', () => {
    const stops = (signer: boolean, without = service) => ['', 'p', 'c', 'h', 'pc'].map(k => mayStop({ ...keys(k), signer }, without))
    expect(stops(true)).toEqual([false, true, true, true, true])
    expect(stops(false)).toEqual([false, false, false, false, false])
    expect(stops(true, nobody)).toEqual([false, false, false, true, false])
  })

  it('of two steps the one with more keys counts, for as long as the other has not settled', () => {
    const order = ['p', 'ph', 'pc', 'pch'], before = { without: service }
    for (const [i, held] of order.entries()) for (const [j, other] of order.entries()) {
      expect(goesOver(keys(held), 7 * DAY, keys(other), before)).toBe(j > i)
      expect(goesOver(keys(held), 7 * DAY + 1, keys(other), before)).toBe(false)
    }
    expect([goesOver(keys('ph'), 0, keys('ch'), before), goesOver(keys('p'), 0, keys('h'), before)]).toEqual([false, false])
  })

  it('a step goes by the days of the list before it, whatever it sets them to', () => {
    const row = (waitMs: number): SignersRow => ({
      step: { number: 0, hash: new Uint8Array(32), keys: keys('') }, rules: '', need: 1, signers: {}, liars: null, spanMs: null, without: { ...service, waitMs },
    })
    const before = row(7 * DAY), thief = row(0)
    // A stolen passkey and laptop set the days to none; the owner comes with passkey and code a day later
    expect(goesOver(keys('ph'), DAY, keys('pc'), before)).toBe(true)
    expect(goesOver(keys('ph'), DAY, keys('pc'), thief)).toBe(false)
    // One key alone waits as long as before, too
    expect(signerChange(keys('p'), 0, { from: 0, to: DAY }, before.without)).toBeNull()
  })
})
