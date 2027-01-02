/**
 * The state of a log's authority as a state tree (docs/STATE_TREE.md, docs/AUTHORITY_MODEL.md §2.10): the
 * root whoever signs for the log names, and the short proofs others check under it.
 *
 *     seats, seats/1, …   the records of all seats, in lists by number (`SeatRegister`)
 *     audience            each question's row, by name (`AudienceRow`)
 *     registers           every other register, a row each (`registerRowPath`)
 *
 * The register of a seat itself is under the root through its record only: the record is made from it
 * and the person's devices, and a device that needs a seat compares the two (`seatHolds`). So a new
 * device opens a log of 100,000 people without making the slots of all of them.
 */
import { type AudienceRow, COHORT_BITS, encodeLeft, encodeUnnamed, NO_END, onSignIn } from '@chronolog/authority'
import { hexToBytes } from '@chronolog/canonical'
import { type Edit, type Seated, seatRecords, showRight, showSeat, Tree } from '@chronolog/state-tree'
import type { ShownRight } from '@chronolog/state-tree/rights'
import { registerRowChanges, registerRowPath } from './authority-index.js'
import { isOfAgents, type AudienceRegister, type CohortRegister, type SeatRegister } from './authority-seats.js'
import { keysChanged } from './layered-map.js'
import { seatDevices } from './authority-asked.js'
import { withheldFrom, type AuthorityRegisters } from './authority-registers.js'

/** Registers that stand in the tree in a form of their own. */
const SHAPED: ReadonlySet<string> = new Set(['seats', 'audiences'])
const seatList = (k: number): string => (k === 0 ? 'seats' : `seats/${k}`)
/** Seats made in one call to the tree's module. */
const BATCH = 4096

/** The bits of cohorts by number, those that have one. */
function bitsOf(cohorts: ReadonlyMap<string, CohortRegister>): ReadonlyMap<number, number> {
  const out = new Map<number, number>()
  for (const { number, bit } of cohorts.values()) {
    if (number < COHORT_BITS) out.set(number, number)
    else if (bit !== undefined) out.set(number, bit)
  }
  return out
}
/** The numbers of the cohorts that only agents are in. */
const agentsOf = (cohorts: ReadonlyMap<string, CohortRegister>): ReadonlySet<number> => new Set([...cohorts].filter(([name]) => isOfAgents(name)).map(([, { number }]) => number))
const listsOf = (bits: ReadonlyMap<number, number>): number => {
  let most = 0
  for (const bit of bits.values()) most = Math.max(most, bit)
  return Math.floor(most / COHORT_BITS) + 1
}

/** The record behind the half without a name, with the cohorts whose bits are in list `k`. */
function unnamed(seat: SeatRegister, bits: ReadonlyMap<number, number>, k: number): Uint8Array {
  let [cohorts, ending, end] = [0n, 0n, 0]
  for (const [number, until] of seat.cohorts) {
    const bit = bits.get(number)
    if (bit === undefined || Math.floor(bit / COHORT_BITS) !== k) continue
    const mask = 1n << BigInt(bit % COHORT_BITS)
    if (until === NO_END) cohorts |= mask
    else { ending |= mask; end = end === 0 ? until : Math.min(end, until) }
  }
  return encodeUnnamed({ who: seat.who, cohorts, ending, end, secretSince: seat.secretSince, memberSince: seat.since })
}

const seated = (registers: AuthorityRegisters, who: string, seat: SeatRegister): Seated =>
  ({ fact: seat.fact, seat: seat.seat, devices: seatDevices(registers, who).map(d => inSlot(registers, d)), cohorts: seat.cohorts })
/** What stands in a device's slot: its key's id, or what says that nothing but a host's word stands behind it (`withheldFrom`). */
function inSlot(registers: AuthorityRegisters, device: string): Uint8Array {
  const id = hexToBytes(device.slice(4))
  return withheldFrom(registers, device) !== null ? onSignIn(id) : id
}

/** The records of these people in list `k`. The later lists serve only proofs without a name: their other half is a seat with no slot taken. */
function records(registers: AuthorityRegisters, people: readonly string[], bits: ReadonlyMap<number, number>, k: number): Uint8Array[] {
  const out: Uint8Array[] = []
  for (let i = 0; i < people.length; i += BATCH) {
    out.push(...seatRecords(people.slice(i, i + BATCH).map(who => {
      const seat = registers.seats.get(who)!
      const slots = seated(registers, who, seat)
      return { ...(k === 0 ? slots : { ...slots, devices: [], cohorts: [] }), unnamed: unnamed(seat, bits, k) }
    })))
  }
  return out
}

/** Whether `record` is that of the seat the registers have for `who`: they came from somebody else, and only the record is under the root. */
export function seatHolds(registers: AuthorityRegisters, who: string, record: Uint8Array): boolean {
  return registers.seats.has(who) && records(registers, [who], bitsOf(registers.cohorts), 0)[0]!.every((b, i) => b === record[i])
}

/** An audience's row (`AudienceRow`). */
function audienceRow(audience: AudienceRegister, bits: ReadonlyMap<number, number>, agents: ReadonlySet<number>): AudienceRow {
  return {
    may: audience.may,
    at: audience.at,
    ...(audience.anyone !== undefined ? { anyone: audience.anyone } : {}),
    cohorts: Object.fromEntries(audience.cohorts),
    agents: audience.cohorts.map(([n]) => n).filter(n => agents.has(n)),
    bits: Object.fromEntries(audience.cohorts.flatMap(([n]) => (bits.has(n) ? [[n, bits.get(n)!]] : []))),
    lost: audience.lost,
    left: encodeLeft(audience.left),
  }
}

export class AuthorityTree {
  private constructor(readonly registers: AuthorityRegisters, readonly tree: Tree) {}

  get root(): Uint8Array { return this.tree.root }
  release(): void { this.tree.release() }

  /** The tree of these registers. `given` are the seats' records by number, where they came with the registers: the root shows whether they are right. */
  static of(registers: AuthorityRegisters, given?: readonly Uint8Array[]): AuthorityTree {
    const bits = bitsOf(registers.cohorts), agents = agentsOf(registers.cohorts)
    const people = inOrder(registers, registers.seats.keys())
    const lists = Array.from({ length: listsOf(bits) }, (_, k) => k)
    const bare = Tree.of({
      audience: Object.fromEntries([...registers.audiences].map(([name, a]) => [name, audienceRow(a, bits, agents)])),
      registers: Object.fromEntries(registerRowChanges(null, registers).filter(r => !SHAPED.has(r.field)).map(r => [registerRowPath(r), r.value])),
      ...Object.fromEntries(lists.map(k => [seatList(k), []])),
    })
    const edits = lists.flatMap(k => (k === 0 && given !== undefined ? given : records(registers, people, bits, k)).map((record, i): Edit => ({ path: [seatList(k), i], record })))
    const tree = changed(bare, edits)
    bare.release()
    return new AuthorityTree(registers, tree)
  }

  /** The tree after a fact, from what the fact changed. This one stays, and is given back by itself. */
  next(registers: AuthorityRegisters): AuthorityTree {
    const before = this.registers
    const edits: Edit[] = []
    for (const row of registerRowChanges(before, registers)) {
      if (SHAPED.has(row.field)) continue
      const path = ['registers', registerRowPath(row)]
      edits.push(row.value === undefined ? { path, gone: true } : { path, value: row.value })
    }
    const bits = bitsOf(registers.cohorts), had = bitsOf(before.cohorts), agents = agentsOf(registers.cohorts)
    for (const [name, audience] of registers.audiences) {
      if (before.audiences.get(name) !== audience || audience.cohorts.some(([n]) => bits.get(n) !== had.get(n))) edits.push({ path: ['audience', name], value: audienceRow(audience, bits, agents) })
    }
    for (const name of before.audiences.keys()) if (!registers.audiences.has(name)) edits.push({ path: ['audience', name], gone: true })
    const written = [...keysChanged(before.seats, registers.seats)].filter(who => before.seats.get(who) !== registers.seats.get(who))
    const [had1, lists] = [listsOf(had), listsOf(bits)]
    for (let k = 0; k < lists; k++) {
      // A new list has a record of everybody, and a cohort's first bit goes into those of all its members
      const fresh = new Set([...bits].filter(([n, bit]) => !had.has(n) && n >= COHORT_BITS && Math.floor(bit / COHORT_BITS) === k).map(([n]) => n))
      const members = fresh.size === 0 ? [] : [...registers.seats].filter(([, s]) => s.cohorts.some(([n]) => fresh.has(n))).map(([who]) => who)
      const people = inOrder(registers, k >= had1 ? registers.seats.keys() : new Set([...written, ...members]))
      const made = records(registers, people, bits, k)
      people.forEach((who, i) => { edits.push({ path: [seatList(k), registers.seats.get(who)!.seat], record: made[i]! }) })
    }
    const longer = had1 === lists ? this.tree : changed(this.tree, Array.from({ length: lists - had1 }, (_, i) => ({ path: [seatList(had1 + i)], value: [] })))
    const tree = changed(longer, edits)
    if (longer !== this.tree) longer.release()
    return new AuthorityTree(registers, tree)
  }

  /** What `person` shows of the right of `audience` with their key `device` (its subject), or null: they have it through no cohort, or this key is not theirs. */
  show(audience: string, person: string, device: string, at: number): ShownRight | null {
    const cohort = this.#leads(audience, person, at)
    return cohort === null ? null : showRight(this.tree, audience, seated(this.registers, person, this.registers.seats.get(person)!), inSlot(this.registers, device), cohort)
  }

  /** The same without the proof, for whoever shows many seats with one (`seat-news.ts`). */
  seat(audience: string, person: string, device: string, at: number): Omit<ShownRight, 'proof'> | null {
    const cohort = this.#leads(audience, person, at)
    return cohort === null ? null : this.#open(person, device, cohort)
  }

  /** That this key has this seat, by whichever of its person's cohorts lasts longest: for whoever doesn't ask what they may do. */
  sits(person: string, device: string): Omit<ShownRight, 'proof'> | null {
    const last = this.registers.seats.get(person)?.cohorts.toSorted((a, b) => b[1] - a[1] || a[0] - b[0])[0]
    return last === undefined ? null : this.#open(person, device, last[0])
  }

  #open(person: string, device: string, cohort: number): Omit<ShownRight, 'proof'> | null {
    const seat = this.registers.seats.get(person)
    if (seat === undefined) return null
    const slots = showSeat(seated(this.registers, person, seat), inSlot(this.registers, device), cohort)
    return slots === null ? null : { seat: seat.seat, cohort, until: seat.cohorts.find(c => c[0] === cohort)![1], slots }
  }

  /** The record of somebody's seat. */
  recordOf(person: string): Uint8Array { return records(this.registers, [person], bitsOf(this.registers.cohorts), 0)[0]! }

  /** Of the cohorts by which somebody is in an audience the one that lasts longest. */
  #leads(audience: string, person: string, at: number): number | null {
    const seat = this.registers.seats.get(person), row = this.registers.audiences.get(audience)
    if (seat === undefined || row === undefined) return null
    const minute = at / 60_000
    const [cohort] = row.cohorts.flatMap(([n, until]) => seat.cohorts.filter(c => c[0] === n).map(c => [n, Math.min(until, c[1])] as const))
      .filter(([, until]) => until >= Math.floor(minute)).sort((a, b) => b[1] - a[1] || a[0] - b[0])
    return cohort?.[0] ?? null
  }
}

/** People in the order of their seats: a list grows at its end only. */
const inOrder = (registers: AuthorityRegisters, people: Iterable<string>): string[] =>
  [...people].sort((a, b) => registers.seats.get(a)!.seat - registers.seats.get(b)!.seat)

function changed(whole: Tree, edits: readonly Edit[]): Tree {
  const tree = whole.with(edits)
  if (!(tree instanceof Tree)) throw new Error('STATE_TREE_MISSING: this tree does not hold the whole authority')
  return tree
}
