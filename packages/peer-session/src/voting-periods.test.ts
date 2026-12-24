import { describe, expect, it } from 'vitest'
import { committeePolicy, resolveSettlement } from './log-anchors.js'
import { VotingPeriods, type VotersThen } from './voting-periods.js'

const HOUR = 3_600_000, START = 1_766_401_200_000 + 20 * 60_000, times = { periodMs: HOUR, noticeMs: 300_000 }
const ids = (...n: number[]) => n.map(i => i.toString(16).padStart(64, '0'))
const voters = (who: readonly string[], liars = 0): VotersThen => ({ policy: resolveSettlement(committeePolicy(who, 'majority', { equivocators: liars }))!, groups: [{ signers: who }], seed: '' })

describe('who votes in a period', () => {
  const firstHour = START - 20 * 60_000
  /** The authority names others from `at` on, and is final through `final.ms`. */
  const log = (changes: readonly (readonly [number, VotersThen | null])[], final: { ms: number }, startsMs = START) => {
    const periods = new VotingPeriods({ genesisMs: START, startsMs, times, authorityFinalMs: () => final.ms, votersAt: ms => changes.findLast(([at]) => at <= ms)?.[1] ?? null })
    return { at: (ms: number) => { const all = periods.at(ms)?.all; expect(all?.length ?? 1).toBe(1); return all?.[0] ?? null } }
  }

  it('is whom the authority named some time before it began, for all of it', () => {
    const one = voters(ids(1)), two = voters(ids(1, 2)), three = voters(ids(1, 2, 3)), second = firstHour + HOUR
    const p = log([[START, one], [START + 1, two], [second - 300_000 + 1, three]], { ms: second + 2 * HOUR })
    expect([p.at(START - 1), p.at(START)?.voters.signers, p.at(second - 1)?.voters.signers]).toEqual([null, ids(1), ids(1)])
    // The third came too late for the second hour
    expect(p.at(second)).toMatchObject({ from: second, untilMs: second + HOUR - 1, voters: { from: second, signers: ids(1, 2) } })
    expect(p.at(second + HOUR)?.voters.signers).toEqual(ids(1, 2, 3))
  })
  it('is known only once the authority is final up to then, and never changes after', () => {
    const second = firstHour + HOUR, final = { ms: second - 300_001 }, changes: [number, VotersThen][] = [[START, voters(ids(1))]], p = log(changes, final)
    // What is written in the first hour waits for nobody
    expect([p.at(second - 1)?.voters.signers, p.at(second)]).toEqual([ids(1), null])
    final.ms++
    expect(p.at(second)?.voters.signers).toEqual(ids(1))
    changes.push([START + 5, voters(ids(2))])
    expect(p.at(second)?.voters.signers).toEqual(ids(1))
  })
  it('is the same for a device that starts in the middle of it, from its beginning on', () => {
    const second = firstHour + HOUR, started = log([[START, voters(ids(1))], [second + 5, voters(ids(2))]], { ms: Number.POSITIVE_INFINITY }, second + 600_000)
    expect([started.at(second - 1), started.at(second)?.voters]).toEqual([null, { from: second, signers: ids(1) }])
    expect(started.at(second + 600_000)).toEqual(started.at(second))
  })
  it('stays as it was where nobody could vote, or too few for those that may lie', () => {
    const second = firstHour + HOUR, at = (then: VotersThen | null) => log([[START, voters(ids(1, 2, 3, 4), 1)], [START + 1, then]], { ms: Number.POSITIVE_INFINITY }).at(second)?.voters.signers
    expect([at(null), at({ ...voters(ids(1)), groups: [{ signers: [] }], seed: '' })]).toEqual([ids(1, 2, 3, 4), ids(1, 2, 3, 4)])
    expect(at({ ...voters(ids(5, 6, 7), 1), groups: [{ signers: ids(5, 6, 7), liars: 1 }], seed: '' })).toEqual(ids(1, 2, 3, 4))
    expect(at(voters(ids(5, 6, 7, 8), 1))).toEqual(ids(5, 6, 7, 8))
    // A log that grows: of three none may lie, and that is no reason to leave it to one
    expect(at(voters(ids(5, 6, 7), 1))).toEqual(ids(5, 6, 7))
  })
})
