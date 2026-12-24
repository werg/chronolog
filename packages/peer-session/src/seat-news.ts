/**
 * What a log that goes by another one's audiences is to be shown of it (docs/SHOWN.md §1), from the other's authority under a root its signers signed:
 * the seat of somebody who comes in, and whoever may have lost their right since. Whoever has both logs can say it: a device, or their service.
 */
import { accountSubject, endMs, fromOf, NEVER, subjectKind } from '@chronolog/authority'
import { equalBytes, type PrincipalId } from '@chronolog/canonical'
import { MAX_SHOWN, MAX_SHOWN_ROWS, type ShownRow } from '@chronolog/kernel'
import { ageOf, mayHaveLost, type SeatedAssertion, type SeatShown } from './authority-sources.js'
import type { AuthorityTree } from './authority-tree.js'
import { personOf } from './authority-members.js'
import { deviceSubjectOf, type AuthorityRegisters, type GroupMemberRegister } from './datalog-authority.js'

/** What one entry says, and the rows it shows for that. */
export interface SeatNews { readonly says: readonly SeatedAssertion[]; readonly rows: readonly ShownRow[] }

/** One entry has room for more, and a page's first word on who signs may be long. */
const MAX_ROWS = MAX_SHOWN_ROWS * MAX_SHOWN / 2

/** The audiences of a source that are given something here. */
export function audiencesOf(here: AuthorityRegisters, source: string): string[] {
  const named = [...[...here.grants.values()].map(g => g.subject), ...[...here.groupMembers.values()].flatMap(m => [m.member, m.group])]
  return [...new Set(named.map(fromOf).flatMap(of => (of?.source === source ? [of.audience] : [])))].sort()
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
      if (!gone && m.untilMs === undefined && here.settledJoins.size === 0) continue
      const person = (seats ??= new Map([...there.registers.seats].map(([who, s]) => [s.seat, who]))).get(seen.seat)!
      const leads = row.cohorts.find(([n]) => n === seen.cohort)?.[1], same = equalBytes(there.recordOf(person), seen.record)
      const stays = same && leads !== undefined && Math.min(endMs(leads), endMs(seen.until)) >= at
      const best = devicesOf(here, m).map(device => ({ deviceHex: device, seat: there.seat(audience, person, deviceSubjectOf(device), at) })).find(d => d.seat !== null)
      // Where the word of the other log ages, it is said anew once half its time is gone
      const until = m.untilMs ?? NEVER, end = best === undefined ? 0 : Math.min(aged, endMs(best.seat!.until), endMs(row.cohorts.find(([n]) => n === best.seat!.cohort)![1]))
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

/** The devices by which a member can be shown: the key itself, or those of the account that are here. */
const devicesOf = (here: AuthorityRegisters, { member }: GroupMemberRegister): readonly PrincipalId[] =>
  subjectKind(member) === 'device' ? [member.slice(4) as PrincipalId] : [...here.accounts].filter(([d, account]) => accountSubject(account) === member && !here.revoked.has(d)).map(([d]) => d).sort()
