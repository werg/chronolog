import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8, type PrincipalId } from '@chronolog/canonical'
import { afterChange, ANSWER_MS, liarsAmong, type Enrolled, type PresentVoters } from './member-presence.js'
import { changeOf, HEARD_MS, rightly, turnMs, TURN_MS } from './member-call.js'
import { CALL_MS, holdsFromMs, nextCall, votersFixedMs, VOTING_PERIODS } from './periods.js'

const HOUR = VOTING_PERIODS.periodMs, FROM = 1_000 * HOUR
const key = (name: string) => bytesToHex(sha256Sync(utf8(name))) as PrincipalId
const all = Array.from({ length: 20 }, (_, i) => key(`m${i}`)).sort()
const enrolledOf = (keys: readonly PrincipalId[]): Enrolled => new Map(keys.map(k => [k, `pid:${k}`]))
const before: PresentVoters = { from: FROM - HOUR, keys: all, enrolled: 20 }, enrolled = enrolledOf(all)
const without = (...gone: readonly PrincipalId[]) => (k: PrincipalId) => !gone.includes(k)

describe('members who validate while they are there', () => {
  it('asks once a period, before its voters are fixed, and agrees with the periods on when that is', () => {
    for (const ms of [FROM, FROM + 1, FROM + HOUR - VOTING_PERIODS.noticeMs, FROM + HOUR - VOTING_PERIODS.noticeMs + 1, FROM + HOUR - 1]) {
      const call = nextCall(VOTING_PERIODS, ms)
      expect(ms).toBeLessThanOrEqual(call.fixedMs)
      expect(call).toMatchObject({ fixedMs: votersFixedMs(VOTING_PERIODS, 0, call.from), callMs: call.fixedMs - CALL_MS })
      expect(holdsFromMs(VOTING_PERIODS, call.fixedMs)).toBe(call.from)
      expect(nextCall(VOTING_PERIODS, call.fixedMs + 1).from).toBe(call.from + HOUR)
    }
  })

  it('gives each voter a turn of its own to write, another one first every period, and none that comes too late', () => {
    const few = { keys: all.slice(0, 4) }, first = (from: number) => few.keys.find(me => turnMs(few, me, nextCall(VOTING_PERIODS, from - HOUR / 2), VOTING_PERIODS) === nextCall(VOTING_PERIODS, from - HOUR / 2).callMs + ANSWER_MS)
    expect(new Set([0, 1, 2, 3].map(i => first(FROM + i * HOUR)))).toEqual(new Set(few.keys))
    const call = nextCall(VOTING_PERIODS, FROM - HOUR / 2), turns = all.map(me => turnMs(before, me, call, VOTING_PERIODS)).filter(ms => ms !== null)
    expect(turns).toHaveLength((CALL_MS - ANSWER_MS) / TURN_MS + 1)
    expect(Math.max(...turns)).toBe(call.fixedMs)
    expect(turnMs(before, key('nobody'), call, VOTING_PERIODS)).toBeNull()
  })

  it('writes who comes and who goes, and nothing where that is nobody', () => {
    const newcomer = key('new'), more = enrolledOf([...all, newcomer])
    expect(changeOf(before, FROM, enrolled, 10, () => true)).toBeNull()
    const change = changeOf(before, FROM, more, 10, without(all[3]!))!
    expect(change).toEqual({ from: FROM, came: [newcomer], gone: [all[3]] })
    const keys = [...all.filter(without(all[3]!)), newcomer].sort()
    expect(afterChange(before, change, more, 10)).toEqual({ from: FROM, keys, people: keys.map(k => more.get(k)), enrolled: 21 })
  })

  it('keeps the former voters where too few are left for the liars reckoned with, however few are awake', () => {
    // 20 enrolled, 2 of them may lie: more than 6 have to be there
    expect(changeOf(before, FROM, enrolled, 10, k => all.indexOf(k) < 6)).toBeNull()
    expect(changeOf(before, FROM, enrolled, 10, k => all.indexOf(k) < 7)?.gone).toHaveLength(13)
    expect([1, 3, 4, 19, 20, 100].map(n => liarsAmong(10, n))).toEqual([0, 0, 1, 1, 2, 10])
  })

  it('gives a person one vote, and lets them go on with the device they vote with', () => {
    const [phone, laptop] = [all[0]!, key('laptop')], people: Enrolled = new Map([...enrolled, [phone, 'acct:ann'], [laptop, 'acct:ann']])
    expect(changeOf(before, FROM, people, 10, () => true)).toBeNull()
    // The phone sleeps: the laptop takes its place, and nobody has to say anything about the person
    const change = changeOf(before, FROM, people, 10, without(phone))!
    expect(change).toEqual({ from: FROM, came: [laptop], gone: [phone] })
    expect(afterChange(before, { from: FROM, came: [laptop], gone: [] }, people, 10)).toBe('a person votes once')
    // Whoever heard both is content with either
    expect(rightly(before, change, 100_000, people, () => 0)).toBe(true)
  })

  it('takes no change that says what is not so', () => {
    const stranger = key('stranger')
    for (const [came, gone, why] of [[[], [], 'nobody'], [[all[0]!], [], 'whoever'], [[], [stranger], 'whoever'], [[stranger], [], 'enrolled']] as const) expect(afterChange(before, { from: FROM, came, gone }, enrolled, 10)).toContain(why)
  })

  it('lists no entry that leaves out somebody heard in time, or brings in somebody not heard', () => {
    const at = 100_000, newcomer = key('new'), more = enrolledOf([...all, newcomer]), out = all[0]!
    const says = (came: readonly PrincipalId[], gone: readonly PrincipalId[], heard: (k: PrincipalId) => number | undefined) => rightly(before, { from: FROM, came, gone }, at, more, heard)
    const early = (k: PrincipalId) => k === newcomer ? undefined : 0
    expect(says([], [out], early)).toBe(false)
    expect(says([], [out], k => k === out ? undefined : early(k))).toBe(true)
    // On its way when the entry was written: whoever wrote it may not have heard it
    expect(says([], [out], k => k === out ? at - HEARD_MS + 1 : early(k))).toBe(true)
    expect(says([], [out], k => k === out ? at - HEARD_MS : early(k))).toBe(false)
    expect(says([newcomer], [], early)).toBe(false)
    expect(says([newcomer], [], () => at + 5_000)).toBe(true)
    // One who was heard and is enrolled can't be passed over in silence
    expect(says([], [out], k => k === out ? undefined : 0)).toBe(false)
  })
})
