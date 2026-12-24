// @ts-nocheck: a prototype whose types are not written down; what becomes of it in packages/ is TypeScript
// A seat's two halves (src/seat.rs says the same in Rust; home/vectors.json, which is the kernel's, holds both to it). What a checker needs is only `showsRight`.
/* global Buffer */
import { hash, u32 } from './tree.mjs'

export const NO_END = 0xffffffff
const zeros = (n) => new Uint8Array(n)
const seedOf = (fact, seat) => hash('seat-seed', fact, u32(seat), zeros(28))
const saltOf = (seed, i) => hash('seat-salt', seed, u32(i), zeros(28))
const deviceSlot = (salt, id) => hash('seat-device', salt, id)
const cohortSlot = (salt, cohort, until) => hash('seat-cohort', salt, u32(cohort), u32(until), zeros(24))
const slotOf = (salt, content) => !content ? hash('seat-empty', salt, zeros(32)) : content.device ? deviceSlot(salt, content.device) : cohortSlot(salt, content.cohort, content.until)
const compare = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))

/** All slots of a seat with the digests beside their ways, and the half's root. `fact`: the id of the fact that last wrote the slots. */
export function slotsOf({ fact, seat, devices, cohorts }) {
  const contents = [...devices.toSorted(compare).map((device) => ({ device })), ...cohorts.toSorted((a, b) => a[0] - b[0]).map(([cohort, until]) => ({ cohort, until }))]
  let count = 4
  while (count < contents.length) count *= 2
  const seed = seedOf(fact, seat)
  const slots = Array.from({ length: count }, (_, i) => { const salt = saltOf(seed, i); return { digest: slotOf(salt, contents[i]), salt, content: contents[i] ?? null, beside: [] } }).sort((a, b) => compare(a.digest, b.digest))
  let row = slots.map((s) => s.digest)
  for (let level = 0; row.length > 1; level++) {
    slots.forEach((s, i) => s.beside.push(row[(i >> level) ^ 1]))
    row = Array.from({ length: row.length / 2 }, (_, i) => hash('seat-inner', row[2 * i], row[2 * i + 1]))
  }
  return { slots, root: row[0] }
}
/**
 * Whether what a device holds about one person is what the signed list says of them. A device that starts from a checkpoint asks this for a seat when it
 * needs that seat, and never makes the slots of the others.
 */
export const fits = (record, unnamed, person) => compare(record, seatOf(unnamed, slotsOf(person).root)) === 0
export const seatOf = (unnamed, slotsRoot) => new Uint8Array(Buffer.concat([hash('seat-self', unnamed), slotsRoot]))

/** Where a slot leads: `at` is its number among the slots, needed only for left and right. */
const climb = (use, digest, at, beside) => beside.reduce((d, b, l) => at >> l & 1 ? hash(use, b, d) : hash(use, d, b), digest)
const bytes = (h) => new Uint8Array(Buffer.from(h, 'hex'))
/** Evidence as it travels, with its digests as bytes again. */
export const opened = (e) => ({ seat: e.seat, unnamed: bytes(e.unnamed), beside: e.beside.map(bytes),
  slots: Object.fromEntries(Object.entries(e.slots).map(([k, s]) => [k, { ...s, salt: bytes(s.salt), beside: s.beside.map(bytes) }])) })
/**
 * What an opened seat shows: that `device` and one of `cohorts` (numbers) stand in the seat `seat` of the list with this root, and until when. Null if not.
 * evidence: { seat, unnamed, beside, slots: { device: { salt, at, beside }, cohort: { salt, at, beside, cohort, until } } }
 */
export function showsRight(list, evidence, device, cohorts, now) {
  const { device: d, cohort: c } = evidence.slots
  if (evidence.beside.length !== list.depth || d.beside.length !== c.beside.length || d.beside.length < 2 || d.beside.length > 10) return null
  // which kind a slot is, is said here and never by the evidence
  if (!cohorts.includes(c.cohort) || !(c.until >= now)) return null
  const root = climb('seat-inner', deviceSlot(d.salt, device), d.at, d.beside)
  if (compare(root, climb('seat-inner', cohortSlot(c.salt, c.cohort, c.until), c.at, c.beside)) !== 0) return null
  const item = hash('record', evidence.unnamed, root)
  let at = evidence.seat, digest = item
  for (const b of evidence.beside) { digest = at % 2 === 1 ? hash('list-inner', b, digest) : hash('list-inner', digest, b); at = Math.floor(at / 2) }
  return at === 0 && compare(digest, list.root) === 0 ? { cohort: c.cohort, until: c.until } : null
}
