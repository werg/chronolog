/**
 * Seats, cohorts and audiences (docs/AUTHORITY_MODEL.md §2.10): what the fold keeps so that people can
 * show a right to others with one short proof. A person's seat has their own cohorts and nothing of
 * what those lead to; an audience's row has, for each cohort, until when it leads there. So a role
 * for a group of any size, a cut or a changed role writes audience rows and nobody's seat.
 *
 * Both follow from the rows that rights are judged by, before a fact and after it, by the
 * `cohortsOf` and `cohortUntil` of `authority-rights.ts`: there is no second rule for who may do what.
 */
import {
  ACCOUNT_COHORT, AGENT_COHORT, ANYONE, COHORT_BITS, MAX_LEFT, MAX_SLOTS, MINUTE, NEVER, NOT_HELD, PAGE, SIGNED_IN, UNNAMED, UNNAMED_COHORT, directGrant, endMinute,
  isSomebody, jobCohort, jobOf, startMinute, type LeftSeats, type RoleDefinition,
} from '@chronolog/authority'
import { memberCommitment, vacantSeat } from '@chronolog/crypto'
import type { Members } from './authority-members.js'
import { cohortsOf, cohortUntil, type AuthorityState } from './authority-rights.js'
import { isAgentAccount } from './datalog-authority.js'

/** A lockbox of a group that begins like this has one of a person's secrets (`SeatSecrets`): its digest in their seat follows. */
export const SEAT_GROUP = 'seat:'
export const isSeatGroup = (group: string): boolean => group.startsWith(SEAT_GROUP)

/** `[number, end]` of cohorts, by number; ends in minutes, `NO_END` for none. */
export type CohortEnds = readonly (readonly [number: number, until: number])[]

/** A person's seat, or that of a key without an account. The records in the state's lists are made from it and the person's devices. */
export interface SeatRegister {
  /** Its number in the list, for good: whoever comes back gets their old one. */
  readonly seat: number
  /** The id of the fact that last wrote it. */
  readonly fact: Uint8Array
  /** `memberCommitment` of the two digests below, or `vacantSeat` where the first is none. */
  readonly who: Uint8Array
  /** Digest of the person's secret that changes, where one counts. */
  readonly changing?: Uint8Array
  /** Digest of the one that stays: the first the seat got, for good. */
  readonly lasting?: Uint8Array
  readonly cohorts: CohortEnds
  /** Since when they are a member, and since when the secret counts (minutes; 0: they are none, or none does). */
  readonly since: number
  readonly secretSince: number
}

/** A question others may ask of the log: who holds all of `caps` on `target`. */
export interface AudienceQuestion {
  readonly caps: readonly string[]
  readonly target: string
}

/** A question and its answer (`AudienceRow`). */
export interface AudienceRegister extends AudienceQuestion {
  /** Until when any key at all holds it; not there where only cohorts do. */
  readonly anyone?: number
  /** The cohorts that lead to it. */
  readonly cohorts: CohortEnds
  /** The author time of the last act by which anybody lost the right. */
  readonly lost: number
  /** Whose seats did, those after some time (`LeftSeats`). */
  readonly left: LeftSeats
}

/** A cohort's number, for good. */
export interface CohortRegister {
  readonly number: number
  /** Its bit in the records without a name, where that is not its number. */
  readonly bit?: number
}

export interface SeatRegisters {
  readonly seats: Map<string, SeatRegister>
  readonly cohorts: Map<string, CohortRegister>
  readonly audiences: Map<string, AudienceRegister>
}

/** The cohort of agents' accounts. No subject: rights are not given to all agents. */
const AGENTS = 'agents'
/** The cohorts every page has without anybody making them. */
export const firstCohorts = (): readonly (readonly [string, CohortRegister])[] =>
  [[SIGNED_IN, { number: ACCOUNT_COHORT }], [AGENTS, { number: AGENT_COHORT }], [UNNAMED, { number: UNNAMED_COHORT }]]

/** A number for each of these that has none yet, the same on every replica. Returns the new ones. */
export function numberCohorts(cohorts: Map<string, CohortRegister>, names: Iterable<string>): readonly string[] {
  const fresh = [...new Set(names)].filter(name => name !== ANYONE && !isSomebody(name) && !cohorts.has(name)).sort()
  for (const name of fresh) cohorts.set(name, { number: cohorts.size })
  return fresh
}

/** The keys on one side of a fact. */
export interface SeatSide {
  /** The keys of an account, and whom a key acts as; null: it was removed or banned. */
  readonly devicesOf: (account: string) => readonly string[]
  readonly actsAs: (device: string) => string | null
  /** Whether a key belongs to the page: it joined, or a list names it. */
  readonly knows: (device: string) => boolean
  /** Whether nothing but a host's word stands behind a key. Its seat says so. */
  readonly onSignIn: (device: string) => boolean
}

/** The keys a person acts with, those removed or banned left out. */
export function liveDevices({ devicesOf, actsAs, knows }: SeatSide, who: string): readonly string[] {
  const keys = who.startsWith('acct:') ? devicesOf(who) : who.startsWith('pid:') && knows(who) ? [who] : []
  return keys.filter(device => actsAs(device) === who).sort()
}

/** The digests of the secrets somebody's device sent. */
export interface SeatDigests {
  readonly changing: Uint8Array
  readonly lasting?: Uint8Array
}

/** The name of a seat that nobody has any more: whoever had it got a new one (`new_seat`). */
const leftSeat = (seat: number): string => `seat:${seat}`

/** What a fact says of seats and audiences beside what it changes in the authority. */
export interface SeatFact {
  readonly id: Uint8Array
  readonly atMs: number
  /** People whose own part may have changed, and those whose seat it asks to write anew. */
  readonly people: ReadonlySet<string>
  /** Digests of new secrets, by person, and those of joins, which count only where none does. */
  readonly secrets: ReadonlyMap<string, SeatDigests>
  readonly offered: ReadonlyMap<string, SeatDigests>
  /** Who gets a seat as if they were new here. */
  readonly anew: ReadonlySet<string>
  /** Whether cohorts may lead elsewhere now: roles, cuts, groups in groups, grants to sets, a topic's domain, what a list gives. */
  readonly ways: boolean
  /** Cohorts made in this fact. */
  readonly fresh: readonly string[]
  /** What the page's owners declared (undefined: taken back). The page's roles are asked about without that. */
  readonly declared: ReadonlyMap<string, AudienceQuestion | undefined>
  readonly roles: ReadonlyMap<string, RoleDefinition>
}

const NO_ONE = new Uint8Array(32)
const same = (a: CohortEnds, b: CohortEnds): boolean => a.length === b.length && a.every(([n, until], i) => n === b[i]![0] && until === b[i]![1])
const byNumber = (a: readonly [number, number], b: readonly [number, number]): number => a[0] - b[0]
const endIn = (cohorts: CohortEnds, number: number): number => cohorts.find(c => c[0] === number)?.[1] ?? NOT_HELD

/**
 * Bring seats and audiences in `next` up to date with a fact, once its cohorts have their numbers.
 * Returns somebody who has more devices and cohorts than a seat has room for, if there is one.
 */
export function settleSeats(next: SeatRegisters, before: SeatSide, after: SeatSide & { readonly state: AuthorityState }, members: Members, fact: SeatFact): string | null {
  const now = Math.floor(fact.atMs / MINUTE)
  const losses: Loss[] = []
  for (const who of [...fact.people].sort()) {
    const devices = liveDevices(after, who), stood = next.seats.get(who)
    // Somebody whom the same fact takes off the page gets no new one
    const old = fact.anew.has(who) && devices.length > 0 ? undefined : stood
    if (stood !== undefined && old === undefined) {
      // Nobody passes with the old one and the new one: every pass that one of their rights led to is looked at again
      losses.push({ seat: stood.seat, had: stood.cohorts, has: [] })
      next.seats.delete(who)
      next.seats.set(leftSeat(stood.seat), { seat: stood.seat, fact: fact.id, who: vacantSeat(stood.who, fact.id), cohorts: [], since: 0, secretSince: 0 })
    }
    const had = old === undefined || old.since === 0 ? [] : liveDevices(before, who), confirmed = had.some(d => before.onSignIn(d) !== after.onSignIn(d))
    if (old === undefined && devices.length === 0) continue
    const gone = had.some(d => !devices.includes(d))
    const cohorts = devices.length === 0 ? [] : ownCohorts(next.cohorts, after.state, who, fact.atMs)
    if (devices.length + cohorts.length > MAX_SLOTS) return who
    const emptied = old === undefined || gone
    const given = devices.length === 0 ? undefined : fact.secrets.get(who) ?? (emptied || old.secretSince === 0 ? fact.offered.get(who) : undefined)
    const lasting = old?.lasting ?? given?.lasting, changing = lasting === undefined ? undefined : given?.changing
    if (old !== undefined && !confirmed && had.join() === devices.join() && changing === undefined && same(old.cohorts, cohorts)) continue
    // Whoever lost a device lost all they had on it
    if (gone || (old?.cohorts ?? []).some(([number, until]) => until >= now && endIn(cohorts, number) < until)) losses.push({ seat: old!.seat, had: old!.cohorts, has: gone ? [] : cohorts })
    const since = devices.length === 0 ? 0 : old === undefined || old.since === 0 ? startMinute(fact.atMs) : old.since
    next.seats.set(who, {
      seat: old?.seat ?? next.seats.size,
      fact: fact.id,
      who: changing !== undefined ? memberCommitment(changing, lasting!) : emptied ? vacantSeat(old?.who ?? NO_ONE, fact.id) : old.who,
      ...(changing !== undefined ? { changing } : !emptied && old.changing !== undefined ? { changing: old.changing } : {}),
      ...(lasting !== undefined ? { lasting } : {}),
      cohorts,
      since,
      // The same minute as `since` means the seat's first secret: no later one gets it, not after a removal either
      secretSince: changing !== undefined ? Math.max(startMinute(fact.atMs), old?.lasting === undefined ? 0 : since + 1) : emptied ? 0 : old.secretSince,
    })
  }
  settleAudiences(next, after.state, members, fact, losses, now)
  return null
}

/** The cohorts somebody is in themselves that have not ended; the latest end where one is there twice. */
function ownCohorts(numbers: ReadonlyMap<string, CohortRegister>, state: AuthorityState, who: string, atMs: number): CohortEnds {
  // A job has one cohort, its own: what its person and its grants give it is worked out in the audiences' rows
  if (who.startsWith('acct:') && state.regs.worksFor.has(who)) return [[numbers.get(jobCohort(who.slice(5)))!.number, endMinute(NEVER)]]
  const out = new Map<number, number>()
  const put = (cohort: string, until: number): void => {
    const { number } = numbers.get(cohort)!
    out.set(number, Math.max(endMinute(until), out.get(number) ?? NOT_HELD))
  }
  for (const [cohort, until] of cohortsOf(state, who)) if (cohort !== ANYONE && !isSomebody(cohort) && until >= atMs) put(cohort, until)
  if (who.startsWith('acct:') && isAgentAccount(state.regs, who.slice(5))) put(AGENTS, NEVER)
  return [...out].sort(byNumber)
}

function settleAudiences(next: SeatRegisters, state: AuthorityState, members: Members, fact: SeatFact, losses: readonly Loss[], now: number): void {
  const questions = new Map<string, AudienceQuestion>()
  for (const [name, { caps }] of fact.roles) if (caps.length > 0) questions.set(name, { caps, target: PAGE })
  // A name is a role's or was declared, never both
  for (const [name, row] of next.audiences) if (!fact.roles.has(name) && !fact.declared.has(name)) questions.set(name, row)
  for (const [name, question] of fact.declared) if (question !== undefined) questions.set(name, question)
  for (const name of [...next.audiences.keys()]) if (!questions.has(name)) next.audiences.delete(name)

  let all: readonly string[] | undefined
  // Jobs whose own rights, or whose person's, may be others now
  const jobs = [...fact.people].flatMap(who => (who.startsWith('acct:') && next.cohorts.has(jobCohort(who.slice(5))) ? [jobCohort(who.slice(5))] : []))
  const anew = [...new Set([...fact.fresh, ...jobs])]
  for (const [name, question] of [...questions].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const old = next.audiences.get(name)
    const other = old === undefined || old.target !== question.target || old.caps.join() !== question.caps.join()
    // A cohort leads somewhere only by a grant of its own, or through a group it is in
    const row = other || fact.ways ? answer(next.cohorts, all ??= [...next.cohorts.keys()].filter(c => members.leading.has(c) || directGrant(c) !== null || jobOf(c) !== null || c === UNNAMED), state, question, now)
      : anew.length > 0 ? merged(old, answer(next.cohorts, anew, state, question, now), new Set(jobs.map(c => next.cohorts.get(c)!.number))) : old
    // Passes under another question of this name end too
    const wide = other || (old.anyone ?? NOT_HELD) >= now && (row.anyone ?? NOT_HELD) < old.anyone! || old.cohorts.some(([number, until]) => until >= now && endIn(row.cohorts, number) < until)
    const gone = wide ? [] : whoLost(losses, old.cohorts, row.cohorts, now), taken = wide || gone.length > 0
    if (!fact.roles.has(name)) giveBits(next.cohorts, row.cohorts)
    if (taken || !same(row.cohorts, old.cohorts) || row.anyone !== old.anyone) next.audiences.set(name, { ...row, ...(taken ? { lost: fact.atMs, left: leftAfter(old?.left, gone, fact.atMs) } : { lost: old.lost, left: old.left }) })
  }
}

/** Somebody's cohorts before and after a fact that took one from them. */
interface Loss { readonly seat: number; readonly had: CohortEnds; readonly has: CohortEnds }

/** The seats that have the right for less long now. Whoever keeps it through another cohort lost nothing. */
function whoLost(losses: readonly Loss[], was: CohortEnds, is: CohortEnds, now: number): readonly number[] {
  if (losses.length === 0) return []
  const [before, after] = [new Map(was), new Map(is)]
  const until = (cohorts: CohortEnds, row: ReadonlyMap<number, number>): number =>
    cohorts.reduce((end, [number, own]) => Math.max(end, Math.min(own, row.get(number) ?? NOT_HELD)), NOT_HELD)
  return losses.filter(({ had, has }) => {
    const end = until(had, before)
    return end >= now && until(has, after) < end
  }).map(l => l.seat)
}

/** `gone`: whose seats lost the right by this act alone; none: it wasn't theirs alone. */
function leftAfter(old: LeftSeats | undefined, gone: readonly number[], atMs: number): LeftSeats {
  if (old === undefined || gone.length === 0 || gone.length > MAX_LEFT) return { since: atMs, seats: [] }
  const all = [...old.seats.filter(([seat]) => !gone.includes(seat)), ...gone.map(seat => [seat, atMs] as const)], over = all.length - MAX_LEFT
  return over <= 0 ? { since: old.since, seats: all } : { since: all[over - 1]![1], seats: all.slice(over) }
}

type Answer = Omit<AudienceRegister, 'lost' | 'left'>

/** Until when each of `among` leads to `question`, by the rows. */
function answer(numbers: ReadonlyMap<string, CohortRegister>, among: readonly string[], state: AuthorityState, { caps, target }: AudienceQuestion, now: number): Answer {
  const until = (cohort: string): number => {
    const ms = cohortUntil(state, cohort, caps, target)
    return ms === NOT_HELD ? NOT_HELD : endMinute(ms)
  }
  const anyone = until(ANYONE)
  const cohorts = among.map(c => [numbers.get(c)!.number, until(c)] as const).filter(c => c[1] >= now).sort(byNumber)
  return { caps, target, ...(anyone >= now ? { anyone } : {}), cohorts }
}
const merged = (old: AudienceRegister, more: Answer, anew: ReadonlySet<number>): Answer => ({ ...old, cohorts: [...old.cohorts.filter(([n]) => !anew.has(n)), ...more.cohorts].sort(byNumber) })

/** A bit for each of these cohorts that has none: the first ones have that of their number, a later one the next free one. */
function giveBits(cohorts: Map<string, CohortRegister>, asked: CohortEnds): void {
  const late = new Set(asked.map(c => c[0]).filter(n => n >= COHORT_BITS))
  if (late.size === 0) return
  let free = COHORT_BITS
  const without: [string, CohortRegister][] = []
  for (const [name, cohort] of cohorts) {
    if (cohort.bit !== undefined) free = Math.max(free, cohort.bit + 1)
    else if (late.has(cohort.number)) without.push([name, cohort])
  }
  for (const [name, cohort] of without.sort((a, b) => a[1].number - b[1].number)) cohorts.set(name, { ...cohort, bit: free++ })
}

