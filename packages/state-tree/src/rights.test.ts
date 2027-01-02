import { encodeLeft, AUDIENCE, type AudienceRow, encodeUnnamed, NO_END, parseAudience, SEATS } from '@chronolog/authority/seats'
import { describe, expect, it } from 'vitest'
import vectors from '../vectors/seats-v1.json' with { type: 'json' }
import { type Seated, seatHandleDigest, seatRecords, seatSubjectDigest, showRight, showSeat, Tree } from './index.js'
import { checkRight, type ShownRight } from './rights.js'

const id = (n: number): Uint8Array => new Uint8Array(32).fill(n)
const hex = (s: string): Uint8Array => Uint8Array.from(s.match(/../gu)!, b => Number.parseInt(b, 16))
const MIN = 60_000, NOW = 29_700_000

const people: readonly Seated[] = [
  { fact: id(200), seat: 0, devices: [id(1), id(2)], cohorts: [[0, NO_END], [7, NO_END]] },
  { fact: id(201), seat: 1, devices: [id(3)], cohorts: [[0, NO_END], [7, NOW + 60], [9, NO_END]] },
  { fact: id(202), seat: 2, devices: [], cohorts: [] },
]
const unnamed = encodeUnnamed({ who: id(99), cohorts: 1n, ending: 0n, end: 0, secretSince: 0, memberSince: 1 })
function log(): Tree {
  const audience = (cohorts: Record<string, number>, lost: number): AudienceRow => parseAudience({ may: ['write'], at: '/', cohorts, agents: [], bits: {}, lost, left: encodeLeft({ since: lost, seats: [] }) })
  const tree = Tree.of({ [AUDIENCE]: { writers: audience({ 7: NO_END, 9: NOW + 30 }, 5_000), empty: audience({}, 0) }, [SEATS]: people.map(() => 0) })
  const filled = tree.with(seatRecords(people.map(p => ({ ...p, unnamed }))).map((record, i) => ({ path: [SEATS, i], record })))
  tree.release()
  return filled as Tree
}

describe('a right shown by name', () => {
  it('has the bytes of the vectors', () => {
    for (const v of vectors.seats) {
      const person: Seated = { fact: hex(v.fact), seat: v.seat, devices: v.devices.map(hex), cohorts: v.cohorts as [number, number][] }
      expect(seatRecords([{ ...person, unnamed: hex(v.unnamed) }])[0]).toEqual(hex(v.record))
    }
  })

  it('has the bytes of the vectors for the half without a name', () => {
    for (const v of vectors.unnamed) expect(encodeUnnamed({ ...v, who: hex(v.who), cohorts: BigInt(v.cohorts), ending: BigInt(v.ending) })).toEqual(hex(v.bytes))
  })

  it('is held until the earlier of two ends, by each device of the person', () => {
    const tree = log(), root = tree.root
    const ask = (device: Uint8Array, at = NOW * MIN) => ({ audience: 'writers', device, at })
    const right = (seat: number, device: Uint8Array, cohort: number) => showRight(tree, 'writers', people[seat]!, device, cohort)!
    for (const device of people[0]!.devices) expect(checkRight(root, ask(device), right(0, device, 7))).toEqual({ until: Number.MAX_SAFE_INTEGER, lost: 5_000, confirmed: true })
    expect(checkRight(root, ask(id(3)), right(1, id(3), 7))).toEqual({ until: (NOW + 60) * MIN, lost: 5_000, confirmed: true })
    expect(checkRight(root, ask(id(3)), right(1, id(3), 9))).toEqual({ until: (NOW + 30) * MIN, lost: 5_000, confirmed: true })
    // Over, and a cohort that leads to nothing
    expect(checkRight(root, ask(id(3), (NOW + 31) * MIN), right(1, id(3), 9))).toBeNull()
    expect(checkRight(root, ask(id(3)), right(1, id(3), 0))).toBeNull()
    expect(showRight(tree, 'writers', people[0]!, id(3), 7)).toBeNull()
    expect(showSeat(people[0]!, id(1), 9)).toBeNull()
    expect(right(0, id(1), 7).proof.length + right(0, id(1), 7).slots.length).toBeLessThan(1_500)
    tree.release()
  })

  it('is refused with anything exchanged', () => {
    const tree = log(), root = tree.root
    const mine = showRight(tree, 'writers', people[1]!, id(3), 7)!, other = showRight(tree, 'writers', people[0]!, id(1), 7)!
    const ask = { audience: 'writers', device: id(3), at: NOW * MIN }
    const wrong: readonly Partial<ShownRight>[] = [
      { until: NO_END }, { until: NOW + 61 }, { cohort: 9 }, { seat: 0 }, { seat: 2 }, { slots: other.slots }, { proof: other.proof },
      { slots: mine.slots.slice(1) }, { slots: new Uint8Array() }, { proof: mine.proof.slice(0, -1) }, { proof: new Uint8Array() },
      // The two slots the other way round: a cohort is no device
      { slots: Uint8Array.from([mine.slots[0]!, ...mine.slots.slice(1 + (mine.slots.length - 1) / 2), ...mine.slots.slice(1, 1 + (mine.slots.length - 1) / 2)]) },
    ]
    for (const change of wrong) expect(() => checkRight(root, ask, { ...mine, ...change }), JSON.stringify(Object.keys(change))).toThrow(/STATE_TREE/u)
    for (let i = 0; i < mine.slots.length; i += 7) expect(() => checkRight(root, ask, { ...mine, slots: mine.slots.map((b, k) => (k === i ? b ^ 1 : b)) })).toThrow(/STATE_TREE/u)
    // The proof shows too that this cohort leads nowhere, and that there is no such seat
    expect(checkRight(root, ask, { ...mine, cohort: 0 })).toBeNull()
    expect(checkRight(root, ask, { ...mine, seat: 9 })).toBeNull()
    expect(() => checkRight(root, { ...ask, device: id(1) }, mine)).toThrow(/STATE_TREE/u)
    expect(() => checkRight(root, { ...ask, audience: 'nobody' }, mine)).toThrow(/STATE_TREE/u)
    expect(() => checkRight(root.map(b => b ^ 1), ask, mine)).toThrow(/STATE_TREE/u)
    tree.release()
  })

  it('commits subject and optional handle digests into the seat slot tree under one authority root', () => {
    const aliceSubject = seatSubjectDigest('11111111-1111-4111-8111-111111111111')
    const bobSubject = seatSubjectDigest('22222222-2222-4222-8222-222222222222')
    const aliceHandle = seatHandleDigest('alice')
    const bobHandle = seatHandleDigest('bob')
    const boundPeople: readonly Seated[] = [
      { fact: id(210), seat: 0, devices: [id(11)], cohorts: [[7, NO_END]], subject: aliceSubject, handle: aliceHandle },
      { fact: id(211), seat: 1, devices: [id(12)], cohorts: [[7, NO_END]], subject: bobSubject },
    ]
    const audience = parseAudience({ may: ['write'], at: '/', cohorts: { 7: NO_END }, agents: [], bits: {}, lost: 5_000, left: encodeLeft({ since: 5_000, seats: [] }) })
    const base = Tree.of({ [AUDIENCE]: { writers: audience }, [SEATS]: boundPeople.map(() => 0) })
    const tree = base.with(seatRecords(boundPeople.map(p => ({ ...p, unnamed }))).map((record, i) => ({ path: [SEATS, i], record }))) as Tree
    base.release()
    try {
      const root = tree.root
      const alice3 = showRight(tree, 'writers', boundPeople[0]!, id(11), 7, { subject: true })!
      const alice4 = showRight(tree, 'writers', boundPeople[0]!, id(11), 7, { subject: true, handle: true })!
      const bob3 = showRight(tree, 'writers', boundPeople[1]!, id(12), 7, { subject: true })!
      expect(showRight(tree, 'writers', boundPeople[1]!, id(12), 7, { subject: true, handle: true })).toBeNull()

      expect(checkRight(root, { audience: 'writers', device: id(11), at: NOW * MIN, subject: aliceSubject }, alice3)).toEqual({ until: Number.MAX_SAFE_INTEGER, lost: 5_000, confirmed: true })
      expect(checkRight(root, { audience: 'writers', device: id(11), at: NOW * MIN, subject: aliceSubject, handle: aliceHandle }, alice4)).toEqual({ until: Number.MAX_SAFE_INTEGER, lost: 5_000, confirmed: true })
      expect(checkRight(root, { audience: 'writers', device: id(12), at: NOW * MIN, subject: bobSubject }, bob3)).toEqual({ until: Number.MAX_SAFE_INTEGER, lost: 5_000, confirmed: true })

      // Wrong subject, wrong handle, or cross-seat splicing is refused
      expect(() => checkRight(root, { audience: 'writers', device: id(11), at: NOW * MIN, subject: bobSubject }, alice3)).toThrow(/STATE_TREE/u)
      expect(() => checkRight(root, { audience: 'writers', device: id(11), at: NOW * MIN, subject: aliceSubject, handle: bobHandle }, alice4)).toThrow(/STATE_TREE/u)
      expect(() => checkRight(root, { audience: 'writers', device: id(12), at: NOW * MIN, subject: aliceSubject }, { ...bob3, slots: alice3.slots })).toThrow(/STATE_TREE/u)
      // 3-slot proof cannot satisfy a 4-slot (subject + handle) ask or a 2-slot ask
      expect(() => checkRight(root, { audience: 'writers', device: id(11), at: NOW * MIN, subject: aliceSubject, handle: aliceHandle }, alice3)).toThrow(/STATE_TREE/u)
      expect(() => checkRight(root, { audience: 'writers', device: id(11), at: NOW * MIN }, alice3)).toThrow(/STATE_TREE/u)
    } finally {
      tree.release()
    }
  })
})
