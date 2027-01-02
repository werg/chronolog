import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8, type PrincipalId } from '@chronolog/canonical'
import { mostLiars, piecesOf } from './group-size.js'
import { HEARD_MS, presenceDue, rightly, turnMs, TURN_MS } from './member-call.js'
import { afterPresence, afterStanding, AGED, ASKED, askedAt, CHAIN, isNumber, KEPT, nextSeed, OPENERS, ownNumber, presenceOf, type Presence, type PresentVoters, type Standing, type Validators } from './member-draw.js'
import { groupOfTopic } from './member-groups.js'
import { ANSWER_MS, CALL_MS, nextCall, VOTING_PERIODS } from './periods.js'

const HOUR = VOTING_PERIODS.periodMs, FROM = 1_000 * HOUR, LOG = '11'.repeat(32), RULES = { oneLiarIn: 20, groups: 1, periodMs: HOUR }
const key = (name: string) => bytesToHex(sha256Sync(utf8(name))) as PrincipalId
const seedOf = (id: string) => sha256Sync(utf8(id))
const may = () => true
/** Numbers in a short chain of its own, so that many devices cost little: the one for `from`, and those before it. */
const number = (id: string, from: number, first = FROM) => ownNumber(seedOf(id), LOG, first - (CHAIN - 400) * HOUR, from, HOUR)

/** `n` people with a device each who stand from `FROM` on, and nobody votes yet but the first of them. */
function world(n: number, made = 0) {
  const keys = Array.from({ length: n }, (_, i) => key(`m${i}`))
  const validators: Validators = { standing: new Map(keys.map((k, i) => [k, { person: `acct:${i}`, first: FROM, made: made === 0 ? 0 : -AGED, from: FROM, number: number(k, FROM) }])), draw: made === 0 ? null : { from: FROM, seed: '02'.repeat(32), made }, voters: [] }
  const now: PresentVoters = { from: Number.NEGATIVE_INFINITY, seed: '0'.repeat(64), groups: [keys.slice(0, 5).sort()], liars: 1 }
  return { keys, validators, now }
}
const shown = (keys: readonly PrincipalId[], from: number) => new Map(keys.map(k => [k, number(k, from)]))

describe('members who validate while they are there', () => {
  it('reckons with as many liars as could ever fall into a piece, and cuts no piece too small for them', () => {
    expect([mostLiars(5, 1, 1), mostLiars(5, 1, 3), mostLiars(0, 1, 3)]).toEqual([5, 5, 0])
    expect(piecesOf(100, 5, 1, 1)).toEqual({ pieces: 1, liars: 5 })
    expect(piecesOf(300, 15, 1, 1)).toEqual({ pieces: 3, liars: 15 })
    expect([piecesOf(1_000, 50, 1, 1), piecesOf(1_000, 100, 1, 1)]).toEqual([{ pieces: 4, liars: 38 }, { pieces: 1, liars: 100 }])
    // The same chance by floating point: more than that many less than once in a million years of hours, between 4,096 choices
    for (const [liars, den] of [[50, 4], [500, 29], [1_000, 20]] as const) {
      const most = mostLiars(liars, 1, den), at = (l: number) => { let p = Math.exp(liars * Math.log1p(-1 / den)), sum = 0; for (let k = 0; k <= liars; k++) { if (k > l) sum += p; p *= (liars - k) / (k + 1) / (den - 1) } return sum * 1e6 * 8_766 * 4_096 }
      expect([at(most) <= 1, at(most - 1) > 1]).toEqual([true, true])
    }
  })

  it('takes a number only for its own period and from its own chain', () => {
    const known = { from: FROM, number: number('a', FROM) }
    expect([isNumber(known, number('a', FROM), FROM, HOUR), isNumber(known, number('a', FROM + 3 * HOUR), FROM + 3 * HOUR, HOUR)]).toEqual([true, true])
    expect([isNumber(known, number('a', FROM + 3 * HOUR), FROM + 2 * HOUR, HOUR), isNumber(known, number('b', FROM), FROM, HOUR), isNumber({ ...known, from: FROM + HOUR }, known.number, FROM, HOUR)]).toEqual([false, false, false])
  })

  it('lets in those who are there, keeps the ones before where too few are, and forgets nobody who only sleeps', () => {
    const { keys, validators, now } = world(8), from = FROM + HOUR
    const say = (there: readonly PrincipalId[]) => presenceDue(validators, now, from, shown(there, from), may, RULES)!
    const after = afterPresence(validators, now, say(keys.slice(1)), may, RULES) as Validators
    expect(after.voters).toEqual([{ from, seed: '0'.repeat(64), groups: [keys.slice(1).sort()], liars: 1 }])
    expect(after.standing.size).toBe(8)
    // More than three have to be there for the one who may lie: with three nothing changes
    expect(presenceDue(validators, now, from, shown(keys.slice(0, 3), from), may, RULES)).toBeNull()
    // Nor where the same ones are there
    expect(presenceDue(after, after.voters[0]!, from + HOUR, shown(keys.slice(1), from + HOUR), may, RULES)).toBeNull()
    // Who may not vote any more is left out, whoever says they are there
    expect((afterPresence(validators, now, say(keys), k => k !== keys[2], RULES) as Validators).voters[0]!.groups[0]).not.toContain(keys[2])
    // Not there for seven days: not reckoned with
    const late = FROM + (KEPT + 1) * HOUR, last = afterPresence(validators, now, presenceOf(askedAt(validators, now, late, HOUR), new Map(keys.slice(1).map(k => [k, number(k, late)])), HOUR), may, RULES)
    expect(typeof last === 'string' ? last : [...last.standing.keys()].sort()).toEqual(keys.slice(1).sort())
  })

  it('refuses an entry about others than those asked, and one with a wrong number', () => {
    const { keys, validators, now } = world(40, 1), from = FROM + HOUR, asked = askedAt(validators, now, from, HOUR), right = presenceOf(asked, shown(keys, from), HOUR)
    const say = (change: Partial<Presence>) => afterPresence(validators, now, { ...right, ...change }, may, RULES)
    expect(right.numbers).toHaveLength(32 * OPENERS)
    expect(typeof say({})).toBe('object')
    for (const wrong of [{ there: new Uint8Array(4) }, { there: new Uint8Array(6) }, { numbers: right.numbers.slice(32) }, { numbers: right.numbers.map((b, i) => i === 0 ? b ^ 1 : b) }]) expect(typeof say(wrong)).toBe('string')
    // Without an opener's number there is another seed, and a new one also where nobody shows any
    const quiet = [...asked.openers][0]!, less = afterPresence(validators, now, presenceOf(asked, shown(keys.filter(k => k !== quiet), from), HOUR), may, RULES) as Validators
    expect(less.draw!.seed).not.toBe((say({}) as Validators).draw!.seed)
    expect([less.draw!.made, nextSeed(less.draw!.seed, []) === less.draw!.seed]).toEqual([2, false])
  })

  it('asks about two thousand of many, draws them anew each hour, and nobody by a chain begun after a seed was known', async () => {
    const yieldLoop = (): Promise<void> => new Promise(done => { setImmediate(done) })
    const keys = Array.from({ length: 3_000 }, (_, i) => key(`m${i}`))
    const standing = new Map<PrincipalId, Standing>()
    for (let i = 0; i < keys.length; i++) {
      if (i % 500 === 0) await yieldLoop()
      const k = keys[i]!
      standing.set(k, { person: `acct:${i}`, first: FROM, made: -AGED, from: FROM, number: number(k, FROM) })
    }
    const validators: Validators = { standing, draw: { from: FROM, seed: '02'.repeat(32), made: 1 }, voters: [] }
    const now: PresentVoters = { from: Number.NEGATIVE_INFINITY, seed: '0'.repeat(64), groups: [keys.slice(0, 5).sort()], liars: 1 }
    const at = (from: number) => askedAt(validators, now, from, HOUR), first = at(FROM + HOUR), second = at(FROM + 2 * HOUR)
    for (const { devices, asks, enrolled } of [first, second]) { expect([asks, enrolled]).toEqual([ASKED, 3_000]); expect(Math.abs(devices.length - ASKED)).toBeLessThan(130) }
    const both = new Set(first.devices.map(d => d.key)), again = second.devices.filter(d => both.has(d.key)).length
    expect(again).toBeLessThan(1_600)
    // Half of them sleep: the groups are cut from those who are there, and nobody else's place changes by it
    const awake = keys.filter((_, i) => i % 2 === 0), young = awake.slice(0, 100), said = async (standing: Validators['standing'], who: readonly PrincipalId[], groups = 1) => {
      const mine = { ...validators, standing }, asked = askedAt(mine, now, FROM + HOUR, HOUR), numbers = new Map<PrincipalId, string>()
      for (const [i, d] of asked.devices.entries()) {
        if (i % 500 === 0) await yieldLoop()
        if (who.includes(d.key)) numbers.set(d.key, number(d.key, FROM + HOUR))
      }
      return (afterPresence(mine, now, presenceOf(asked, numbers, HOUR), may, { ...RULES, groups }) as Validators).voters[0]!
    }
    const all = await said(validators.standing, keys, 64), some = await said(validators.standing, awake, 64)
    expect(all.groups.length).toBeGreaterThan(some.groups.length)
    for (const v of [all, some]) for (const g of v.groups) expect(g.length).toBeGreaterThan(5 * v.liars)
    expect((await said(validators.standing, awake)).groups).toEqual([some.groups[0]])
    const later = new Map(validators.standing)
    for (const k of young) later.set(k, { ...later.get(k)!, made: 0 })
    expect((await said(later, awake, 64)).groups.flat().filter(k => young.includes(k))).toEqual([])
  }, 60_000)

  it('counts a person once, with the device that votes already, and opens with the one that stands the longest', () => {
    const { keys, validators, now } = world(30, 1), from = FROM + HOUR, laptop = key('laptop'), standing = new Map(validators.standing), person = 'acct:7'
    standing.set(laptop, { ...standing.get(keys[7]!)!, first: FROM + HOUR, from: FROM + HOUR, number: number(laptop, FROM + HOUR), person })
    const mine = { ...validators, standing }, votes = (now: PresentVoters) => {
      const asked = askedAt(mine, now, from, HOUR), after = afterPresence(mine, now, presenceOf(asked, shown([...keys, laptop], from), HOUR), may, RULES)
      return typeof after === 'string' ? [] : after.voters.at(-1)!.groups[0]!.filter(k => k === keys[7] || k === laptop)
    }
    expect(votes({ ...now, groups: [[keys[7]!]] })).toEqual([keys[7]])
    expect(votes({ ...now, groups: [[laptop]] })).toEqual([laptop])
    for (let i = 1; i < 6; i++) expect(askedAt(mine, now, FROM + i * HOUR, HOUR).openers.has(laptop)).toBe(false)
  })

  it('lets a device stand once, with four of a person at most', () => {
    const { validators } = world(3), said = { from: FROM + HOUR, number: 'ab'.repeat(32) }, stand = (v: Validators, k: PrincipalId, person: string, more = {}) => afterStanding(v, k, person, { ...said, ...more }, FROM + HOUR, HOUR)
    let v = validators
    for (let i = 0; i < 4; i++) v = stand(v, key(`d${i}`), 'acct:x') as Validators
    expect(stand(v, key('d4'), 'acct:x')).toMatch(/4 devices/)
    expect(stand(v, key('d0'), 'acct:x')).toMatch(/goes on/)
    expect(stand(v, key('d5'), 'acct:y', { from: FROM })).toMatch(/begins/)
  })

  it('lists no entry that leaves out somebody heard in time, or brings in somebody not heard', () => {
    const { keys, validators, now } = world(8), from = FROM + HOUR, asked = askedAt(validators, now, from, HOUR), at = 100_000, out = keys[3]!, said = presenceOf(asked, shown(keys.filter(k => k !== out), from), HOUR)
    const heard = (ms: number | undefined) => rightly(asked, said, at, k => k === out ? ms : 0)
    expect([heard(undefined), heard(at - HEARD_MS + 1), heard(at - HEARD_MS)]).toEqual([true, true, false])
    expect(rightly(asked, presenceOf(asked, shown(keys, from), HOUR), at, k => k === out ? undefined : 0)).toBe(false)
  })

  it('gives each voter a turn of its own to write, another one first every period, and none that comes too late', () => {
    const { keys } = world(20), groups = [[...keys].sort()], first = (from: number) => groups[0]!.find(me => turnMs({ groups }, me, nextCall(VOTING_PERIODS, from - HOUR / 2), VOTING_PERIODS) === nextCall(VOTING_PERIODS, from - HOUR / 2).callMs + ANSWER_MS)
    expect(new Set(Array.from({ length: 20 }, (_, i) => first(FROM + i * HOUR)))).toEqual(new Set(keys))
    const call = nextCall(VOTING_PERIODS, FROM - HOUR / 2), turns = keys.map(me => turnMs({ groups }, me, call, VOTING_PERIODS)).filter(ms => ms !== null)
    expect([turns.length, Math.max(...turns)]).toEqual([(CALL_MS - ANSWER_MS) / TURN_MS + 1, call.fixedMs])
  })

  it('shares the topics out evenly', () => {
    const load = [0, 0, 0, 0]
    for (let t = 0; t < 4_000; t++) load[groupOfTopic('01'.repeat(32), `account/${t}`, 4)]!++
    for (const n of load) expect(Math.abs(n - 1_000)).toBeLessThan(150)
  })
})
