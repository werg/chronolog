/**
 * What a log that goes by another one's audiences is to be shown of it (docs/SHOWN.md §1), from the other's authority under a root its signers signed:
 * the seat of somebody who comes in, and whoever may have lost their right since. Whoever has both logs can say it: a device, or their service.
 */
import { accountSubject, endMs, fromOf, NEVER, subjectKind } from '@chronolog/authority'
import { equalBytes, hexToBytes, type PrincipalId } from '@chronolog/canonical'
import { MAX_SHOWN, MAX_SHOWN_ROWS, type SeatOpened, type ShownRow } from '@chronolog/kernel'
import { ageOf, type SeatedAssertion, type SeatShown } from './authority-sources.js'
import type { AuthorityTree } from './authority-tree.js'
import { mayHaveLost, removedPath } from './source-rules.js'
import { personOf } from './authority-members.js'
import { deviceSubjectOf } from './authority-values.js'
import type { AuthorityRegisters, GroupMemberRegister } from './authority-registers.js'

/** What one entry says, and the rows it shows for that. */
export interface SeatNews { readonly says: readonly SeatedAssertion[]; readonly rows: readonly ShownRow[] }

/** One entry has room for more, and a page's first word on who signs may be long. */
const MAX_ROWS = MAX_SHOWN_ROWS * MAX_SHOWN / 2

/** The audiences of a source that fill a group here, or that somebody is seen in, both by their full names. */
export function audiencesOf(here: AuthorityRegisters, source: string): string[] {
  const filling = [...here.fills.values()].flatMap(({ filled }) => ('log' in filled && filled.log === source ? [filled.audience] : []))
  return [...new Set([...filling, ...[...here.groupMembers.values()].map(m => fromOf(m.group)).flatMap(of => (of?.source === source ? [of.audience] : []))])].sort()
}

class Rows {
  readonly #rows = new Map<string, ShownRow>()
  readonly #people = new Map<string, SeatShown[]>()
  constructor(readonly source: string) {}
  get size(): number { return this.#rows.size }
  add(...path: ShownRow['path']): void { this.#rows.set(JSON.stringify(path), { path, taker: null }) }
  seat(audience: string, seat: number, cohort: number): void { this.add('seats', seat); this.add('audience', audience, 'cohorts', String(cohort)) }
  show(audience: string, person: SeatShown): void {
    this.seat(audience, person.seat, person.cohort)
    this.#people.set(audience, [...this.#people.get(audience) ?? [], person])
  }
  news(): SeatNews { return { says: [...this.#people].map(([audience, people]) => ({ relation: 'seated', source: this.source, audience, people })), rows: [...this.#rows.values()] } }
}

/** How `device` shows that it is in those of these audiences of `source` that it is in; null where it is in none. */
export function ownSeat(source: string, audiences: readonly string[], there: AuthorityTree, device: PrincipalId, at: number): SeatNews | null {
  const rows = new Rows(source), subject = deviceSubjectOf(device)
  for (const audience of audiences) {
    const seat = there.seat(audience, personOf(there.registers, subject), subject, at)
    if (seat !== null) rows.show(audience, { deviceHex: device, ...seat })
  }
  return rows.size === 0 ? null : rows.news()
}

/**
 * What changed there for people who are in here: whoever may have lost their right is shown as they stand now, and so is somebody whose right lasts longer.
 * Empty: nothing did. More than one: entries to be written one after the other, since only the last one says that everybody was looked at.
 */
export function seatNews(here: AuthorityRegisters, source: string, there: AuthorityTree, at: number): readonly SeatNews[] {
  const register = here.sources.get(source), out: SeatNews[] = []
  if (register === undefined) return []
  let rows = new Rows(source), seats: ReadonlyMap<number, string> | undefined
  const lost: (() => void)[] = [], age = ageOf(register.record), aged = age === null ? NEVER : at + age
  // Who waits to be let in is looked at too
  const people = [...here.groupMembers.values(), ...[...here.joinRequests.values()].flatMap(r => r.seats ?? [])]
  for (const audience of audiencesOf(here, source)) {
    const row = there.registers.audiences.get(audience), known = register.lost[audience] ?? 0
    const members = people.flatMap(m => { const of = fromOf(m.group); return m.seen !== undefined && of?.source === source && of.audience === audience ? [{ ...m, seen: m.seen }] : [] })
    if (row === undefined) { if (members.length > 0) lost.push(() => { rows.add('audience', audience, 'lost') }); continue }
    // Where nobody here lost anything, nothing is written
    if (members.some(m => mayHaveLost(m.seen, known, row.lost, row.left))) lost.push(() => { rows.add('audience', audience, 'lost'); rows.add('audience', audience, 'left') })
    for (const m of members) {
      const { seen } = m, gone = mayHaveLost(seen, known, row.lost, row.left)
      if (!gone && m.until === undefined && here.settledJoins.size === 0) continue
      const person = (seats ??= new Map([...there.registers.seats].map(([who, s]) => [s.seat, who]))).get(seen.seat)!
      const leads = row.cohorts.find(([n]) => n === seen.cohort)?.[1], same = equalBytes(there.recordOf(person), seen.record)
      const stays = same && leads !== undefined && Math.min(endMs(leads), endMs(seen.until)) >= at
      const best = devicesOf(here, m).map(device => ({ deviceHex: device, seat: there.seat(audience, person, deviceSubjectOf(device), at) })).find(d => d.seat !== null)
      // Where the word of the other log ages, it is said anew once half its time is gone
      const until = m.until ?? NEVER, end = best === undefined ? 0 : Math.min(aged, endMs(best.seat!.until), endMs(row.cohorts.find(([n]) => n === best.seat!.cohort)![1]))
      const longer = end > until && (end < aged || end - until >= age! / 2)
      // Whom a sign-in let in there, and somebody confirmed since
      if (here.settledJoins.size > 0) for (const device of devicesOf(here, m)) if (here.settledJoins.get(device) === false && there.registers.settledJoins.get(device) !== false) {
        const seat = there.seat(audience, person, deviceSubjectOf(device), at)
        if (seat !== null) rows.show(audience, { deviceHex: device, ...seat })
      }
      if (!gone && !longer) continue
      if (best !== undefined && (longer || !stays)) rows.show(audience, { deviceHex: best.deviceHex, ...best.seat! })
      else rows.seat(audience, seen.seat, seen.cohort)
      if (rows.size >= MAX_ROWS) { out.push(rows.news()); rows = new Rows(source) }
    }
  }
  for (const add of lost) add()
  return rows.size === 0 ? out : [...out, rows.news()]
}

/** What shows, under the last root that enough signers signed, what an early word of `by` may do (`earlySays`). */
export interface EarlyGrounds {
  readonly opens: readonly SeatOpened[]
  readonly rows: readonly ShownRow[]
  /** Whether it may put out whoever has this seat. */
  readonly mayTake: (seat: number, keys: readonly string[]) => boolean
}

/** The same for a key with a seat there; null: by that state it may put out nobody. One of the owner's proofs needs none. */
export function earlyGrounds(there: AuthorityTree, by: PrincipalId, signers: readonly string[], at: number): EarlyGrounds | null {
  const { registers } = there, rows = new Map<string, ShownRow>(), opens: SeatOpened[] = [], kept = new Set<number>()
  const add = (...path: ShownRow['path']): void => { rows.set(JSON.stringify(path), { path, taker: null }) }
  const open = (device: string, seat: ReturnType<AuthorityTree['sits']>): number | null => {
    if (seat === null) return null
    add('seats', seat.seat)
    opens.push({ device: hexToBytes(device), ...seat })
    return seat.seat
  }
  const subject = deviceSubjectOf(by), person = personOf(registers, subject)
  // By which audience they let people in, if by any
  const lets = [...registers.audiences].flatMap(([name, { may, at: place }]) => { const seat = place === '/' && may.includes('admit') ? there.seat(name, person, subject, at + 60_000) : null; return seat === null ? [] : [{ name, may, seat }] })[0]
  if (lets !== undefined) for (const path of [['may', lets.may.indexOf('admit')], ['at'], ['cohorts', String(lets.seat.cohort)]]) add('audience', lets.name, ...path)
  const own = open(by, lets?.seat ?? there.sits(person, subject))
  if (own === null) return null
  for (const device of signers) {
    if (registers.revoked.has(device as PrincipalId)) { add(...removedPath(device)); continue }
    const seat = device === by ? own : open(device, there.sits(personOf(registers, deviceSubjectOf(device)), deviceSubjectOf(device)))
    if (seat === null) return null
    kept.add(seat)
  }
  return { opens, rows: [...rows.values()], mayTake: seat => !kept.has(seat) && (lets !== undefined || seat === own) }
}

/** One entry shows an early state in one part. */
const EARLY_ROWS = MAX_SHOWN_ROWS - 8

/**
 * Whom an early word puts out here, or whose right it shortens (docs/SHOWN.md §1); `signers`: null, or for a proof's word the devices that sign there, of which it bars those that were removed.
 * Unlike `seatNews` it needs nobody to be complete: the next root of enough signers looks at everybody.
 */
export function earlyNews(here: AuthorityRegisters, source: string, there: AuthorityTree, at: number, mayTake: EarlyGrounds['mayTake'], signers: readonly string[] | null): readonly SeatNews[] {
  const register = here.sources.get(source), out: SeatNews[] = []
  if (register === undefined) return []
  let rows = new Rows(source)
  const full = (): void => { if (rows.size > 0) out.push(rows.news()); rows = new Rows(source) }
  for (const device of signers ?? []) if (there.registers.revoked.has(device as PrincipalId) && !Object.hasOwn(register.barred, device)) rows.add(...removedPath(device))
  if (rows.size >= EARLY_ROWS) full()
  const seats = new Map([...there.registers.seats].map(([who, s]) => [s.seat, who]))
  for (const audience of audiencesOf(here, source)) {
    const row = there.registers.audiences.get(audience), known = register.lost[audience] ?? 0
    for (const m of here.groupMembers.values()) {
      const { seen } = m, of = fromOf(m.group), person = seen === undefined ? undefined : seats.get(seen.seat)
      if (seen === undefined || of?.source !== source || of.audience !== audience || !mayTake(seen.seat, devicesOf(here, m))) continue
      if (row !== undefined && person !== undefined) {
        const until = row.cohorts.find(([n]) => n === seen.cohort)?.[1], same = equalBytes(there.recordOf(person), seen.record)
        const ends = until === undefined ? null : Math.min(endMs(until), endMs(seen.until))
        // Their seat is as it was, and as long as they have it here
        if (same && ends !== null && ends >= (m.until ?? NEVER)) continue
        // Written anew when a device came: still theirs, unless a proof asks and they never were in it
        if (!same && !mayHaveLost(seen, known, row.lost, row.left) && (signers === null || devicesOf(here, m).some(d => there.sits(person, deviceSubjectOf(d)) !== null))) continue
        rows.add('audience', audience, 'left')
        const best = same ? undefined : devicesOf(here, m).map(device => ({ deviceHex: device, seat: there.seat(audience, person, deviceSubjectOf(device), at) })).find(d => d.seat !== null)
        if (best !== undefined) rows.show(audience, { deviceHex: best.deviceHex, ...best.seat! })
        else rows.seat(audience, seen.seat, seen.cohort)
      } else if (signers !== null && person === undefined) rows.seat(audience, seen.seat, seen.cohort)
      rows.add('audience', audience, 'lost')
      if (rows.size >= EARLY_ROWS) full()
    }
  }
  full()
  return out
}

/** The devices by which a member can be shown: the key itself, or those of the account that are here. */
const devicesOf = (here: AuthorityRegisters, { member }: GroupMemberRegister): readonly PrincipalId[] =>
  subjectKind(member) === 'device' ? [member.slice(4) as PrincipalId] : [...here.accounts].filter(([d, account]) => accountSubject(account) === member && !here.revoked.has(d)).map(([d]) => d).sort()
