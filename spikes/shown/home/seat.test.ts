// The seat's layout: the same as in Rust, and what an asker can find out from two opened slots.
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { fits, NO_END, seatOf, showsRight, slotsOf, type OpenedSeatEvidence, type SeatListRef, type SlotContent } from './seat.ts'
import { hash, hex, u32 } from './tree.ts'

interface SeatVector {
  readonly fact: string
  readonly seat: number
  readonly devices: readonly string[]
  readonly cohorts: readonly (readonly [number, number])[]
  readonly slots: readonly { readonly digest: string; readonly salt: string; readonly is: string; readonly beside: readonly string[] }[]
  readonly shown: string
  readonly unnamed: string
  readonly record: string
  readonly digest: string
}

const bytes = (h: string): Uint8Array => new Uint8Array(Buffer.from(h, 'hex'))
const vectors = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8')) as { readonly seats: readonly SeatVector[] }
const named = (c: SlotContent | null): string => (!c ? 'empty' : c.device ? `device ${hex(c.device)}` : `cohort ${c.cohort} ${c.until}`)

void test('the same bytes as in Rust, from 4 slots to 8', () => {
  assert.deepEqual(vectors.seats.map(v => v.slots.length), [4, 4, 8, 4])
  for (const v of vectors.seats) {
    const { slots, root } = slotsOf({ fact: bytes(v.fact), seat: v.seat, devices: v.devices.map(bytes), cohorts: v.cohorts })
    assert.deepEqual(slots.map(s => ({ digest: hex(s.digest), salt: hex(s.salt), is: named(s.content), beside: s.beside.map(hex) })), v.slots)
    assert.equal(hex(root), v.shown)
    assert.equal(hex(seatOf(bytes(v.unnamed), root)), v.record)
    assert.equal(hex(hash('record', bytes(v.record))), v.digest)
  }
})

const zeros = (n: number): Uint8Array => new Uint8Array(n)
const all = Array.from({ length: 200 }, (_, i) => i)
const contents = (devices: readonly Uint8Array[]): ((salt: Uint8Array) => Uint8Array)[] => [
  ...devices.map(d => (salt: Uint8Array) => hash('seat-device', salt, d)),
  (salt: Uint8Array) => hash('seat-empty', salt, zeros(32)),
  ...all.flatMap(c => [NO_END, 29_000_000, 29_800_000].map(until => (salt: Uint8Array) => hash('seat-cohort', salt, u32(c), u32(until), zeros(24)))),
]

void test('two opened slots, everybody\'s keys, all cohorts and dates: nothing about a closed slot can be tried out', () => {
  const fact = new Uint8Array(randomBytes(32))
  const device = new Uint8Array(randomBytes(32))
  const other = new Uint8Array(randomBytes(32))
  const seat = { fact, seat: 17, devices: [device, other], cohorts: [[7, NO_END], [8, 29_800_000], [9, NO_END]] as const }
  const { slots, root } = slotsOf(seat)
  const shown = slots.filter(s => (s.content?.device && hex(s.content.device) === hex(device)) || s.content?.cohort === 7)
  const closed = new Set(slots.filter(s => !shown.includes(s)).map(s => hex(s.digest)))
  assert.equal(closed.size, 6)
  const try_ = (salts: readonly Uint8Array[]): number => {
    let found = 0
    for (const salt of salts) for (const make of contents([device, other])) if (closed.has(hex(make(salt)))) found++
    return found
  }
  // everything the asker has or can make from it in one step: digests, salts, the seat's number, and these taken as a seed or as a fact
  const have = [zeros(32), root, device, other, hash('seat-self', zeros(64)), ...shown.flatMap(s => [s.salt, s.digest, ...s.beside])]
  const salts = [
    ...have,
    ...have.flatMap(x => all.slice(0, 16).map(i => hash('seat-salt', x, u32(i), zeros(28)))),
    ...have.flatMap(x => {
      const seed = hash('seat-seed', x, u32(17), zeros(28))
      return all.slice(0, 16).map(i => hash('seat-salt', seed, u32(i), zeros(28)))
    }),
  ]
  assert.equal(try_(salts), 0)
  // the test can find something: whoever knows the fact's id finds all six
  const seed = hash('seat-seed', fact, u32(17), zeros(28))
  assert.equal(try_(all.slice(0, 8).map(i => hash('seat-salt', seed, u32(i), zeros(28)))), 6)
  // somebody who was a member then: once a later fact wrote the slots, the old id opens none of them, though all but one are the same
  const later = slotsOf({ ...seat, fact: new Uint8Array(randomBytes(32)), cohorts: seat.cohorts.slice(0, 2) })
  const now = new Set(later.slots.map(s => hex(s.digest)))
  assert.ok(slots.every(s => !now.has(hex(s.digest))))
})

void test('the place of a slot says nothing: over many seats each kind stands everywhere', () => {
  const at = { device: [0, 0, 0, 0], cohort: [0, 0, 0, 0] }
  for (let n = 0; n < 2000; n++) {
    slotsOf({ fact: new Uint8Array(randomBytes(32)), seat: n, devices: [new Uint8Array(randomBytes(32))], cohorts: [[7, NO_END]] }).slots.forEach((s, i) => {
      if (s.content) {
        const bucket = s.content.device ? at.device : at.cohort
        bucket[i] = (bucket[i] ?? 0) + 1
      }
    })
  }
  for (const counts of Object.values(at)) for (const c of counts) assert.ok(c > 400 && c < 600, JSON.stringify(at))
})

void test('what a checker refuses', () => {
  const device = new Uint8Array(randomBytes(32))
  const unnamed = new Uint8Array(64).fill(3)
  const { slots, root } = slotsOf({ fact: new Uint8Array(randomBytes(32)), seat: 0, devices: [device], cohorts: [[7, 100], [8, NO_END]] })
  const openDevice = () => {
    const at = slots.findIndex(s => Boolean(s.content?.device))
    const slot = slots[at]!
    return { at, salt: slot.salt, beside: slot.beside }
  }
  const openCohort = (cohort: number) => {
    const at = slots.findIndex(s => s.content?.cohort === cohort)
    const slot = slots[at]!
    return { at, salt: slot.salt, beside: slot.beside, cohort: slot.content!.cohort!, until: slot.content!.until! }
  }
  const beside = [new Uint8Array(32).fill(5)]
  const list: SeatListRef = { depth: 1, root: hash('list-inner', hash('record', seatOf(unnamed, root)), beside[0]!) }
  const evidence: OpenedSeatEvidence = {
    seat: 0,
    unnamed: hash('seat-self', unnamed),
    beside,
    slots: { device: openDevice(), cohort: openCohort(7) },
  }
  assert.deepEqual(showsRight(list, evidence, device, [7], 100), { cohort: 7, until: 100 })
  interface MutableEvidence {
    seat: number
    unnamed: Uint8Array
    beside: Uint8Array[]
    slots: {
      device: { at: number; salt: Uint8Array; beside: Uint8Array[] }
      cohort: { at: number; salt: Uint8Array; beside: Uint8Array[]; cohort: number; until: number }
    }
  }
  const no = (
    why: string,
    change: (e: MutableEvidence) => void,
    d: Uint8Array = device,
    cohorts: readonly number[] = [7],
    now = 100,
    l: SeatListRef = list,
  ): void => {
    const e = structuredClone(evidence) as MutableEvidence
    change(e)
    assert.equal(showsRight(l, e, d, cohorts, now), null, why)
  }
  no('ended', () => {}, device, [7], 101)
  no('another cohort asked', () => {}, device, [8])
  no('another device', () => {}, new Uint8Array(32))
  no('a later end', e => { e.slots.cohort.until = 200 })
  no('another cohort said', e => { e.slots.cohort.cohort = 8 }, device, [8])
  no('another seat', e => { e.seat = 1 })
  no('a seat beyond the list', e => { e.seat = 2 })
  no('another half', e => { e.unnamed[0] = (e.unnamed[0] ?? 0) ^ 1 })
  no('the device slot passed off as the cohort', e => { e.slots.cohort = { ...e.slots.device, cohort: 7, until: 100 } })
  no('a shorter way', e => { e.beside = [] })
  no('another list', () => {}, device, [7], 100, { ...list, root: new Uint8Array(32) })
  no('slots without a tree', e => { e.slots.cohort.beside = []; e.slots.device.beside = [] })
})

void test('from a checkpoint: a seat is checked when it is needed, and a false one is noticed then', () => {
  const v = vectors.seats[2]!
  const person = { fact: bytes(v.fact), seat: v.seat, devices: v.devices.map(bytes), cohorts: v.cohorts }
  assert.ok(fits(bytes(v.record), bytes(v.unnamed), person))
  for (const more of [{ cohorts: [...v.cohorts, [9, NO_END] as const] }, { cohorts: v.cohorts.slice(1) }, { devices: person.devices.slice(1) }, { seat: 6 }, { fact: zeros(32) }]) {
    assert.ok(!fits(bytes(v.record), bytes(v.unnamed), { ...person, ...more }), JSON.stringify(Object.keys(more)))
  }
})
