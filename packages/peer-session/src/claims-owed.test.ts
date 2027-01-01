/** Which device claims what it and others ran, and when: with one clock, and no log. */
import type { PrincipalId } from '@chronolog/canonical'
import type { DerivationAnswer } from '@chronolog/materializer/derivation-table'
import { expect, it } from 'vitest'
import { ASKED_MS, CLAIM_TURN_MS, CLAIMS_LATEST_MS, CLAIMS_QUIET_MS, CLAIMS_TOGETHER_MOST_MS, CLAIMS_TOGETHER_MS, MOST_CLAIMS, OwedClaims, type ClaimAsk } from './claims-needed.js'

const [ADA, BEN, CAT, DAN] = ['a', 'b', 'c', 'd'] as unknown as [PrincipalId, PrincipalId, PrincipalId, PrincipalId]
const ABLE: ClaimAsk = { runs: true, signers: 1, of: null }, RUNS_NOTHING: ClaimAsk = { runs: false, signers: 1, of: null }

/** Devices that all ran the same things, each with what it owes. `there`: who is online; null: nobody can know. `may`: who may claim. */
function devices(there: PrincipalId[] | null, may: readonly PrincipalId[] = [ADA, BEN, CAT, DAN]) {
  const clock = { t: 0 }, claimed = new Map<string, Set<PrincipalId>>(), online = { of: there }
  const of = (id: PrincipalId) => new OwedClaims({ id, now: () => clock.t, online: () => online.of === null ? null : new Set(online.of), mayClaim: who => may.includes(who), claimedBy: run => claimed.get(run.factId) ?? new Set() })
  const owed = new Map([ADA, BEN, CAT, DAN].map(id => [id, of(id)]))
  const ran = (by: PrincipalId, factId: string, forLater = true) => { for (const one of owed.values()) one.ran(factId, { domain: '/', answer: {} as DerivationAnswer, factId, by, forLater }) }
  /** Everything that is claimed until `atMs`, by whom and when. */
  const until = (atMs: number) => {
    const out: [PrincipalId, number, ...string[]][] = []
    for (;;) {
      const next = [...owed].filter(([id]) => online.of?.includes(id) !== false).map(([id, one]) => [id, one, one.dueAt()] as const).sort((a, b) => a[2] - b[2])[0]!
      if (next[2] > atMs) break
      clock.t = Math.max(clock.t, next[2])
      const { runs } = next[1].take(clock.t)
      for (const key of runs.keys()) claimed.set(key, (claimed.get(key) ?? new Set()).add(next[0]))
      if (runs.size > 0) out.push([next[0], clock.t, ...runs.keys()])
    }
    clock.t = atMs
    return out
  }
  const come = (...ids: PrincipalId[]) => { online.of = ids; for (const one of owed.values()) one.peersChanged() }
  const asks = (by: PrincipalId, ask: ClaimAsk) => { for (const [id, one] of owed) if (id !== by) one.asked(by, ask) }
  return { clock, owed, ran, until, come, asks, claimed }
}

it('while two are there nobody claims, and the one who stays claims for both once it is quiet', () => {
  const p = devices([ADA, BEN])
  p.ran(ADA, 'one')
  p.ran(BEN, 'two')
  expect(p.until(3_600_000)).toEqual([])
  p.come(BEN)
  expect(p.until(3_600_000 + CLAIMS_QUIET_MS - 1)).toEqual([])
  expect(p.until(3_600_000 + CLAIMS_QUIET_MS)).toEqual([[BEN, 3_600_000 + CLAIMS_QUIET_MS, 'one', 'two']])
  expect(p.until(9_000_000)).toEqual([])
})

it('a write that was made again is claimed for as it is now', () => {
  const run = { domain: '/', answer: {} as DerivationAnswer, by: ADA, forLater: true }
  const one = new OwedClaims({ id: ADA, now: () => 0, online: () => new Set([ADA]), mayClaim: () => true, claimedBy: () => new Set() })
  one.ran('run', { ...run, factId: 'first' })
  one.ran('run', { ...run, factId: 'again' })
  one.ran('run', { ...run, by: BEN, factId: 'of another' })
  expect([...one.take(CLAIMS_QUIET_MS).runs.values()].map(({ factId }) => factId)).toEqual(['again'])
})

it('whoever is gone for a moment costs no claim', () => {
  const p = devices([ADA, BEN])
  p.ran(ADA, 'one')
  p.come(ADA)
  p.until(CLAIMS_QUIET_MS - 1)
  p.come(ADA, BEN)
  expect(p.until(3_600_000)).toEqual([])
})

it('where nobody can know who is there, each claims its own', () => {
  const p = devices(null)
  p.ran(ADA, 'one')
  p.ran(BEN, 'two')
  expect(p.until(CLAIMS_QUIET_MS)).toEqual([[ADA, CLAIMS_QUIET_MS, 'one'], [BEN, CLAIMS_QUIET_MS, 'two']])
})

it('of three who hear somebody ask only the author claims, and where it is gone or runs nothing one of the others', () => {
  const p = devices([ADA, BEN, CAT, DAN])
  p.ran(CAT, 'one')
  p.asks(DAN, ABLE)
  expect(p.until(ASKED_MS / 2)).toEqual([[CAT, 0, 'one']])
  // The author isn't there any more
  p.come(ADA, BEN, DAN)
  p.ran(CAT, 'two')
  expect(p.until(ASKED_MS - 1)).toEqual([[ADA, ASKED_MS / 2, 'two']])
  // It is there, and said that it runs nothing. Its own words don't hold it up
  p.clock.t = 2 * ASKED_MS
  p.come(ADA, BEN, DAN)
  p.asks(DAN, RUNS_NOTHING)
  p.ran(DAN, 'three')
  expect(p.until(3 * ASKED_MS - 1)).toEqual([[ADA, 2 * ASKED_MS, 'three']])
})

it('an author who doesn\'t answer costs those who ask one turn', () => {
  const p = devices([ADA, BEN, DAN])
  p.ran(BEN, 'one')
  p.owed.delete(BEN)
  p.asks(DAN, ABLE)
  expect(p.until(ASKED_MS - 1)).toEqual([[ADA, CLAIM_TURN_MS, 'one']])
})

it('an ask for two signers gets two, and one for a certain signer gets that one', () => {
  const p = devices([ADA, BEN, CAT, DAN])
  p.asks(DAN, { runs: false, signers: 2, of: null })
  p.ran(ADA, 'one')
  expect(p.until(ASKED_MS - 1).map(([id]) => id)).toEqual([ADA, BEN])
  p.clock.t = 2 * ASKED_MS
  p.asks(DAN, { runs: false, signers: 1, of: [CAT] })
  p.ran(ADA, 'two')
  expect(p.until(3 * ASKED_MS - 1).map(([id]) => id)).toEqual([CAT])
})

it('whoever may not claim about others is no one\'s turn, and claims none of theirs', () => {
  const p = devices([ADA, BEN, DAN], [BEN])
  p.ran(CAT, 'one')
  p.asks(DAN, ABLE)
  expect(p.until(ASKED_MS - 1)).toEqual([[BEN, 0, 'one']])
})

it('what was written long ago is claimed for whoever asks, and never for having been read', () => {
  const p = devices([ADA])
  p.ran(BEN, 'old', false)
  expect(p.until(3_600_000)).toEqual([])
  p.asks(DAN, RUNS_NOTHING)
  expect(p.until(3_600_000)).toEqual([[ADA, 3_600_000, 'old']])
})

it('what is too large to be worth it is claimed only for one that runs nothing', () => {
  const p = devices([ADA]), ada = p.owed.get(ADA)!
  p.ran(ADA, 'large')
  const [run] = ada.take(CLAIMS_QUIET_MS).runs.values()
  expect(run!.anySize).toBe(false)
  ada.back('large', run!, true)
  expect(ada.dueAt()).toBe(Number.POSITIVE_INFINITY)
  ada.asked(DAN, ABLE)
  expect(ada.dueAt()).toBe(Number.POSITIVE_INFINITY)
  ada.asked(DAN, RUNS_NOTHING)
  expect([...ada.take(ada.dueAt()).runs.values()]).toMatchObject([{ factId: 'large', anySize: true }])
})

it('leaving, a device that can not know who is there claims nothing', () => {
  const p = devices(null)
  p.ran(ADA, 'one')
  expect(p.owed.get(ADA)!.take(0, { leaving: true }).runs.size).toBe(0)
})

it('leaving, a device claims what the others would lack: nothing where somebody stays', () => {
  const p = devices([ADA, BEN])
  p.ran(ADA, 'one')
  expect(p.owed.get(ADA)!.take(0, { leaving: true }).runs.size).toBe(0)
  p.come(BEN)
  expect([...p.owed.get(BEN)!.take(0, { leaving: true }).runs.keys()]).toEqual(['one'])
})

it('one entry holds the newest runs, and whoever asks gets the others after it', () => {
  const p = devices([ADA]), ada = p.owed.get(ADA)!
  for (let n = 0; n <= MOST_CLAIMS; n++) { p.clock.t = n * (CLAIMS_LATEST_MS / MOST_CLAIMS / 2); ada.ran(`run ${n}`, { domain: '/', answer: {} as DerivationAnswer, factId: `run ${n}`, by: ADA, forLater: true }) }
  const at = ada.dueAt(), { runs } = ada.take(at)
  expect([runs.size, runs.has('run 0'), runs.has(`run ${MOST_CLAIMS}`)]).toEqual([MOST_CLAIMS, false, true])
  expect(ada.dueAt()).toBe(Number.POSITIVE_INFINITY)
  ada.asked(DAN, ABLE)
  expect(ada.dueAt()).toBe(p.clock.t + CLAIMS_TOGETHER_MS)
  expect([...ada.take(ada.dueAt()).runs.keys()]).toEqual(['run 0'])
})

it('claims that keep following one another are further and further apart, and after a rest the next comes soon again', () => {
  const p = devices([ADA]), ada = p.owed.get(ADA)!, gaps: number[] = []
  const claim = (n: number): number => {
    const before = p.clock.t
    p.ran(ADA, `run ${n}`)
    ada.asked(DAN, ABLE)
    p.clock.t = Math.max(before, ada.dueAt())
    expect(ada.take(p.clock.t).runs.size).toBe(1)
    return p.clock.t - before
  }
  claim(0)
  for (let n = 1; n <= 6; n++) gaps.push(claim(n))
  expect(gaps).toEqual([1, 2, 4, 8, 16, 32].map(times => Math.min(times * CLAIMS_TOGETHER_MS, CLAIMS_TOGETHER_MOST_MS)))
  p.clock.t += 2 * CLAIMS_TOGETHER_MOST_MS
  expect(claim(7)).toBe(0)
  expect(claim(8)).toBe(CLAIMS_TOGETHER_MS)
})
