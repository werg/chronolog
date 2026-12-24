/**
 * How a log's rights follow another log's (docs/SHOWN.md §1): people are in here because they are in an audience there.
 *
 *     source  home  { of: [<Home>, "authority"], … }        the authority says that it goes by Home, under this name
 *     grant   from:home/admins  owner                       and what whoever is in Home's audience `admins` may do here
 *     seated  home/admins  { device, seat, cohort, … }      somebody shows their seat there: they are in
 *
 * `from:<source>/<audience>` is a group like any other, only that nobody is put into it by name. A member keeps the seat's record as it was
 * shown last. When the audience's `lost` moves, everybody's seat is shown again, or the entry is refused: so nobody is left out by whoever
 * brings the news. A seat that is written anew puts its person out until they show it, which their own device does by itself.
 *
 * Whoever takes a right away there need not be one of those who sign roots, and none of those need be there. So the other log's word may come early, by one
 * key (`ShownCheck.early`): it only puts out and shortens, and the next root of enough signers puts right whatever it said wrongly.
 */
import { endMs, NEVER, onSignIn, readLeft, type LeftSeats } from '@chronolog/authority'
import { bytesToHex, equalBytes, hexToBytes, type PrincipalId } from '@chronolog/canonical'
import type { AuthorityRegisters } from './datalog-authority.js'
import { personOf } from './authority-members.js'
import { AUTHORITY_DOMAIN } from './authority-values.js'
import { FoldInterruptedError, type EarlyRight, type Given, type ShownCheck, type ShownRows } from '@chronolog/kernel'

/** How a member of a followed audience was seen there last. */
export interface SeenSeat {
  readonly seat: number
  /** The seat's 64 bytes. */
  readonly record: Uint8Array
  readonly cohort: number
  /** Until when they are in that cohort, in minutes, as their seat has it. */
  readonly until: number
  /** The closed time of the root it stood under. */
  readonly atMs: number
}
export interface SourceRegister {
  /** What the signers' rule goes by (`SourceRecord` of `@chronolog/state-tree/shown`). */
  readonly record: unknown
  /** By audience: the last time anybody lost the right there, as far as it was shown here. */
  readonly lost: Readonly<Record<string, number>>
  /** Seats of people who were removed here: only somebody who lets people in brings them back. */
  readonly out: readonly number[]
  /** By audience: when somebody lost the right there, as an early word has it. Until enough signers said more, nobody comes in by a state from before. */
  readonly early: Readonly<Record<string, number>>
  /** Devices that sign for the source and that its owner put out there: until its next step their word counts for nothing here. */
  readonly barred: readonly string[]
}
export interface SourceAssertion {
  readonly relation: 'source'
  readonly name: string
  /** What `sourceValue` makes of a rule, without the name. Null: the log goes by this source no longer. */
  readonly rule: Readonly<Record<string, unknown>> | null
}
/** A device shows its person's seat, or somebody shows it for a device that is here. The rows stand in the entry's `shown` parts. */
export interface SeatedAssertion {
  readonly relation: 'seated'
  readonly source: string
  readonly audience: string
  readonly people: readonly SeatShown[]
}
export interface SeatShown {
  readonly deviceHex: PrincipalId
  readonly seat: number
  readonly cohort: number
  readonly until: number
  /** The two slots of the seat, opened. */
  readonly slots: Uint8Array
}

/** The rows that entries show of one source, all under one root. */
export interface SourceRows {
  readonly atMs: number
  /** How long the source's word lasts here, in ms (`age`); null: until there is another. */
  readonly age: number | null
  /** When anybody last lost an audience; null: there is no such audience. */
  readonly lost: ReadonlyMap<string, number | null>
  /** Whose seats lost it last. */
  readonly left: ReadonlyMap<string, LeftSeats>
  /** Until when a cohort leads to an audience, by `<audience>/<cohort>`; null: it doesn't. */
  readonly cohorts: ReadonlyMap<string, number | null>
  readonly seats: ReadonlyMap<number, Uint8Array | null>
  /** One key said it, and may put out these. */
  readonly early?: EarlyRight
}
/** What was shown of a topic's state, by path (`JSON.stringify`): the value there, null for nothing. A map or a list is no value. */
export type ShownValues = ReadonlyMap<string, unknown>
export interface TakenSources {
  readonly sources: ReadonlyMap<string, SourceRegister>
  /** Of authorities. */
  readonly rows: ReadonlyMap<string, SourceRows>
  /** Of topics. */
  readonly values: ReadonlyMap<string, ShownValues>
  /** Sources that stopped counting by this very entry. */
  readonly ended: readonly string[]
}

export class SourceRefused extends Error {
  constructor(readonly code: 'AUTHORITY_SOURCE' | 'AUTHORITY_MALFORMED', readonly reason: string) { super(`${code}: ${reason}`) }
}
const malformed = (reason: string) => new SourceRefused('AUTHORITY_MALFORMED', reason)

/** Check what an entry of the authority shows of its sources. A device that can't check yet doesn't answer: the fold waits. */
export function takeSources(before: ReadonlyMap<string, SourceRegister>, shown: readonly ShownRows[], atMs: number, check: ShownCheck | undefined): TakenSources {
  if (shown.length > 0 && check === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: 'SHOWN_CHECK_MISSING' })
  const sources = new Map<string, SourceRegister>(), given = new Map<string, Given[]>(), early = new Map<string, Given>(), ended: string[] = []
  for (const part of shown) {
    if (typeof part.of !== 'string') throw malformed('the authority goes by a source it has named, and by no other log')
    const source = sources.get(part.of) ?? before.get(part.of)
    if (source === undefined) throw new SourceRefused('AUTHORITY_SOURCE', `this log has no source ${part.of}`)
    const taken = check!.take(part, source.record, atMs, { early: true, barred: source.barred })
    if ('refused' in taken) throw new SourceRefused('AUTHORITY_SOURCE', `${part.of}: ${taken.refused}`)
    if (taken.takes.length > 0) throw malformed('the authority takes nothing from another log')
    if (taken.record !== source.record) sources.set(part.of, { ...source, record: taken.record, barred: stepOf(taken.record) === stepOf(source.record) ? source.barred : [] })
    if (taken.ended) { if (!ended.includes(part.of)) ended.push(part.of) }
    else if (taken.given.early !== undefined) {
      if (early.has(part.of)) throw malformed('an entry shows one early state of a source')
      early.set(part.of, taken.given)
    } else given.set(part.of, [...given.get(part.of) ?? [], taken.given])
  }
  const rows = new Map<string, SourceRows>(), values = new Map<string, ShownValues>()
  for (const [name, said] of early) if (!ended.includes(name)) {
    const { record } = (sources.get(name) ?? before.get(name))!, by = given.get(name) ?? [], plain = said.rows.filter(r => r.path[0] !== 'registers')
    given.delete(name)
    const early = check!.early(said, by, record)
    if ('refused' in early) throw new SourceRefused('AUTHORITY_SOURCE', `an early state: ${early.refused}`)
    rows.set(name, { ...rowsOf([{ ...said, rows: plain }], ageOf(record)), early })
  }
  for (const [name, parts] of given) if (!ended.includes(name)) {
    const { record } = (sources.get(name) ?? before.get(name))!, root = bytesToHex(parts[0]!.root)
    if (parts.some(part => bytesToHex(part.root) !== root)) throw malformed('an entry shows a source under one root')
    if (logOf(record).endsWith(`/${AUTHORITY_DOMAIN}`)) rows.set(name, rowsOf(parts, ageOf(record)))
    else values.set(name, new Map(parts.flatMap(part => part.rows.flatMap(({ path, found, value }) => (found === false || found === 'value' ? [[JSON.stringify(path), found === false ? null : value] as const] : [])))))
  }
  return { sources, ended, rows, values }
}

function rowsOf(parts: readonly Given[], age: number | null): SourceRows {
  const lost = new Map<string, number | null>(), left = new Map<string, LeftSeats>(), cohorts = new Map<string, number | null>(), seats = new Map<number, Uint8Array | null>()
  for (const part of parts) {
    for (const { path, found, value } of part.rows) {
      const [kind, name, field, cohort] = path
      const minute = found === false ? null : found === 'value' && Number.isSafeInteger(value) ? value as number : undefined
      if (kind === 'seats' && path.length === 2 && typeof name === 'number' && (found === false || found === 'record')) seats.set(name, found === false ? null : value as Uint8Array)
      else if (kind === 'audience' && path.length === 3 && typeof name === 'string' && field === 'lost' && minute !== undefined) lost.set(name, minute)
      else if (kind === 'audience' && path.length === 3 && typeof name === 'string' && field === 'left' && found === 'value' && readLeft(value) !== null) left.set(name, readLeft(value)!)
      else if (kind === 'audience' && path.length === 4 && typeof name === 'string' && field === 'cohorts' && typeof cohort === 'string' && minute !== undefined) cohorts.set(`${name}/${cohort}`, minute)
      else throw malformed('of a source the authority reads seats, and of an audience its cohorts, when it was lost last and by whom')
    }
  }
  const { throughMs } = parts[0]!.by!
  // Nobody would come in again before that time
  if ([...lost.values()].some(ms => ms !== null && ms > throughMs)) throw malformed('nobody has lost a right later than the state it stands in')
  return { atMs: throughMs, age, lost, left, cohorts, seats }
}

/** Until when a seat is in an audience (ms), as these rows show it; null: it isn't. */
export function endOf({ cohorts, atMs, age }: Pick<SourceRows, 'cohorts' | 'atMs' | 'age'>, audience: string, { cohort, until }: Pick<SeenSeat, 'cohort' | 'until'>): number | null {
  const leads = cohorts.get(`${audience}/${cohort}`)
  if (leads === undefined) throw malformed(`the row of cohort ${cohort} in ${audience} is not shown`)
  return leads === null ? null : Math.min(endMs(leads), endMs(until), age === null ? NEVER : atMs + age)
}

/** What stands of a member once these rows are shown: the same (undefined), out (null), or seen again, until then. */
export function seenAgain(rows: SourceRows, audience: string, seen: SeenSeat): { readonly seen: SeenSeat; readonly untilMs: number } | null | undefined {
  const record = rows.seats.get(seen.seat)
  if (record === undefined || rows.atMs < seen.atMs) return undefined
  if (record === null || !equalBytes(record, seen.record)) return null
  if (!rows.cohorts.has(`${audience}/${seen.cohort}`)) return undefined
  const end = endOf(rows, audience, seen)
  return end === null ? null : { seen: { ...seen, atMs: rows.atMs }, untilMs: end }
}

/** The seat somebody shows, checked: whose record it is, that this device and this cohort are in it, and whether the device was confirmed there or is there on a sign-in's word. */
export function seatShown(rows: SourceRows | undefined, audience: string, { deviceHex, seat, cohort, until, slots }: SeatShown, check: ShownCheck | undefined): { readonly seen: SeenSeat; readonly untilMs: number; readonly confirmed: boolean } {
  const record = rows?.seats.get(seat)
  if (rows === undefined || record === undefined) throw malformed(`the row of seat ${seat} is not shown`)
  const id = hexToBytes(deviceHex), has = (device: Uint8Array): boolean => record !== null && check?.seated(record, device, cohort, until, slots) === true, confirmed = has(id)
  if (record === null || !(confirmed || has(onSignIn(id)))) throw new SourceRefused('AUTHORITY_SOURCE', 'the seat has not this key and this cohort')
  const seen = { seat, record, cohort, until, atMs: rows.atMs }, end = endOf(rows, audience, seen)
  if (end === null) throw new SourceRefused('AUTHORITY_SOURCE', `this cohort does not lead to ${audience}`)
  return { seen, untilMs: end, confirmed }
}

/** Whether the member may be one of those who lost the right by `when`. `known`: up to when everybody was looked at. */
export function mayHaveLost({ seat, atMs }: Pick<SeenSeat, 'seat' | 'atMs'>, known: number, when: number, left: LeftSeats | undefined): boolean {
  const stood = Math.max(atMs, known)
  return stood < when && (left === undefined || stood < left.since || left.seats.some(([n, ms]) => n === seat && ms > stood))
}

/** How old the newest root of a source may be. Whoever is in by it is out so long after the last one that showed them. */
export const ageOf = (record: unknown): number | null => (record as { readonly rule: { readonly age: number | null } }).rule.age
/** The hash of the last step of a source that an entry here has shown. */
export const stepOf = (record: unknown): string => (record as { readonly steps: readonly { readonly hash: string }[] }).steps.at(-1)!.hash
/** The time of the newest root of a source that an entry here has shown; null: none has. */
export const heardOf = (record: unknown): number | null => (record as { readonly roots: readonly { readonly throughMs: number }[] }).roots[0]?.throughMs ?? null
/** So long after the last root one is shown that changes nothing, so that people see that news still comes. */
export const HEARD_ANEW_MS = 7 * 86_400_000
/** Whether a root of `atMs` is worth an entry by itself. */
export const heardLongAgo = (record: unknown, atMs: number): boolean => atMs - (heardOf(record) ?? Number.NEGATIVE_INFINITY) >= HEARD_ANEW_MS
/** Whether a device's person is in by a seat in another log, and their time by it was over at `at`. */
export function seatOver(regs: AuthorityRegisters, device: PrincipalId, at: number): boolean {
  if (regs.sources.size === 0) return false
  const person = personOf(regs, `pid:${device}`)
  return [...regs.groupMembers.values()].some(m => m.member === person && m.seen !== undefined && (m.untilMs ?? at) < at)
}
/** Which log and domain a source's record is of. */
export const logOf = (record: unknown): string => (record as { readonly rule: { readonly of: readonly string[] } }).rule.of.join('/')
export const sameSeat = (a: SeenSeat, b: SeenSeat): boolean => a.seat === b.seat && a.cohort === b.cohort && a.until === b.until && equalBytes(a.record, b.record)
export const endsAt = (untilMs: number): { readonly untilMs?: number } => (untilMs >= NEVER ? {} : { untilMs })
