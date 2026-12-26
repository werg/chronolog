// A seat's two halves (src/seat.rs says the same in Rust; home/vectors.json, which is the kernel's, holds both to it). What a checker needs is only `showsRight`.
import { hash, u32 } from './tree.ts'

export const NO_END = 0xffffffff

export type SlotContent =
  | { readonly device: Uint8Array; readonly cohort?: undefined; readonly until?: undefined }
  | { readonly device?: undefined; readonly cohort: number; readonly until: number }

export interface SeatSlot {
  readonly digest: Uint8Array
  readonly salt: Uint8Array
  readonly content: SlotContent | null
  readonly beside: Uint8Array[]
}

export interface SeatSlotsInput {
  readonly fact: Uint8Array
  readonly seat: number
  readonly devices: readonly Uint8Array[]
  readonly cohorts: readonly (readonly [number, number])[]
}

export interface WireSlotProof {
  readonly at: number
  readonly salt: string
  readonly beside: readonly string[]
}

export interface WireCohortSlotProof extends WireSlotProof {
  readonly cohort: number
  readonly until: number
}

export interface WireSeatEvidence {
  readonly seat: number
  readonly unnamed: string
  readonly beside: readonly string[]
  readonly slots: {
    readonly device: WireSlotProof
    readonly cohort: WireCohortSlotProof
  }
}

export interface OpenedSlotProof {
  readonly at: number
  readonly salt: Uint8Array
  readonly beside: readonly Uint8Array[]
}

export interface OpenedCohortSlotProof extends OpenedSlotProof {
  readonly cohort: number
  readonly until: number
}

export interface OpenedSeatEvidence {
  readonly seat: number
  readonly unnamed: Uint8Array
  readonly beside: readonly Uint8Array[]
  readonly slots: {
    readonly device: OpenedSlotProof
    readonly cohort: OpenedCohortSlotProof
  }
}

export interface SeatListRef {
  readonly root: Uint8Array
  readonly depth: number
}

const zeros = (n: number): Uint8Array => new Uint8Array(n)
const seedOf = (fact: Uint8Array, seat: number): Uint8Array => hash('seat-seed', fact, u32(seat), zeros(28))
const saltOf = (seed: Uint8Array, i: number): Uint8Array => hash('seat-salt', seed, u32(i), zeros(28))
const deviceSlot = (salt: Uint8Array, id: Uint8Array): Uint8Array => hash('seat-device', salt, id)
const cohortSlot = (salt: Uint8Array, cohort: number, until: number): Uint8Array => hash('seat-cohort', salt, u32(cohort), u32(until), zeros(24))
const slotOf = (salt: Uint8Array, content: SlotContent | undefined): Uint8Array =>
  !content ? hash('seat-empty', salt, zeros(32)) : content.device ? deviceSlot(salt, content.device) : cohortSlot(salt, content.cohort, content.until)
const compare = (a: Uint8Array, b: Uint8Array): number => Buffer.compare(Buffer.from(a), Buffer.from(b))

/** All slots of a seat with the digests beside their ways, and the half's root. `fact`: the id of the fact that last wrote the slots. */
export function slotsOf({ fact, seat, devices, cohorts }: SeatSlotsInput): { readonly slots: SeatSlot[]; readonly root: Uint8Array } {
  const contents: SlotContent[] = [
    ...devices.toSorted(compare).map(device => ({ device })),
    ...cohorts.toSorted((a, b) => a[0] - b[0]).map(([cohort, until]) => ({ cohort, until })),
  ]
  let count = 4
  while (count < contents.length) count *= 2
  const seed = seedOf(fact, seat)
  const slots: SeatSlot[] = Array.from({ length: count }, (_, i) => {
    const salt = saltOf(seed, i)
    const content = contents[i]
    return { digest: slotOf(salt, content), salt, content: content ?? null, beside: [] as Uint8Array[] }
  }).sort((a, b) => compare(a.digest, b.digest))
  let row: Uint8Array[] = slots.map(s => s.digest)
  for (let level = 0; row.length > 1; level++) {
    slots.forEach((s, i) => s.beside.push(row[(i >> level) ^ 1]!))
    row = Array.from({ length: row.length / 2 }, (_, i) => hash('seat-inner', row[2 * i]!, row[2 * i + 1]!))
  }
  return { slots, root: row[0]! }
}

/**
 * Whether what a device holds about one person is what the signed list says of them. A device that starts from a checkpoint asks this for a seat when it
 * needs that seat, and never makes the slots of the others.
 */
export const fits = (record: Uint8Array, unnamed: Uint8Array, person: SeatSlotsInput): boolean =>
  compare(record, seatOf(unnamed, slotsOf(person).root)) === 0

export const seatOf = (unnamed: Uint8Array, slotsRoot: Uint8Array): Uint8Array =>
  new Uint8Array(Buffer.concat([hash('seat-self', unnamed), slotsRoot]))

/** Where a slot leads: `at` is its number among the slots, needed only for left and right. */
const climb = (use: 'seat-inner', digest: Uint8Array, at: number, beside: readonly Uint8Array[]): Uint8Array =>
  beside.reduce((d, b, l) => ((at >> l) & 1 ? hash(use, b, d) : hash(use, d, b)), digest)

const bytes = (h: string): Uint8Array => new Uint8Array(Buffer.from(h, 'hex'))

/** Evidence as it travels, with its digests as bytes again. */
export const opened = (e: WireSeatEvidence): OpenedSeatEvidence => ({
  seat: e.seat,
  unnamed: bytes(e.unnamed),
  beside: e.beside.map(bytes),
  slots: {
    device: { at: e.slots.device.at, salt: bytes(e.slots.device.salt), beside: e.slots.device.beside.map(bytes) },
    cohort: {
      at: e.slots.cohort.at,
      salt: bytes(e.slots.cohort.salt),
      beside: e.slots.cohort.beside.map(bytes),
      cohort: e.slots.cohort.cohort,
      until: e.slots.cohort.until,
    },
  },
})

/**
 * What an opened seat shows: that `device` and one of `cohorts` (numbers) stand in the seat `seat` of the list with this root, and until when. Null if not.
 */
export function showsRight(
  list: SeatListRef,
  evidence: OpenedSeatEvidence,
  device: Uint8Array,
  cohorts: readonly number[],
  now: number,
): { readonly cohort: number; readonly until: number } | null {
  const { device: d, cohort: c } = evidence.slots
  if (evidence.beside.length !== list.depth || d.beside.length !== c.beside.length || d.beside.length < 2 || d.beside.length > 10) return null
  // which kind a slot is, is said here and never by the evidence
  if (!cohorts.includes(c.cohort) || !(c.until >= now)) return null
  const root = climb('seat-inner', deviceSlot(d.salt, device), d.at, d.beside)
  if (compare(root, climb('seat-inner', cohortSlot(c.salt, c.cohort, c.until), c.at, c.beside)) !== 0) return null
  const item = hash('record', evidence.unnamed, root)
  let at = evidence.seat
  let digest = item
  for (const b of evidence.beside) {
    digest = at % 2 === 1 ? hash('list-inner', b, digest) : hash('list-inner', digest, b)
    at = Math.floor(at / 2)
  }
  return at === 0 && compare(digest, list.root) === 0 ? { cohort: c.cohort, until: c.until } : null
}
