/**
 * Seats, cohorts and audiences (docs/AUTHORITY_MODEL.md §2.10): what the fold keeps so that people can
 * show a right to others with one short proof. A person's seat has their own cohorts and nothing of
 * what those lead to; an audience's row has, for each cohort, until when it leads there. So a role
 * for a group of any size, a cut or a changed role writes audience rows and nobody's seat.
 *
 * A cohort is a set that somebody is in, or everybody who was given the same: the same words at the same place under the same laws (`Gives`). A thousand people with
 * `role:writer` at one place are in one. What is lent makes none, so no other log is told that a right is a loan, or takes it for one that lasts.
 * What is narrowed (`Power.only`) makes none either: no other log reads the narrowings.
 *
 * Where a cohort leads says `cohortUntil` of `authority-rights.ts`, by the rows that rights are judged by: there is no second rule for who may do what.
 */
import {
  ACCOUNT_COHORT, AGENT_COHORT, ALL_JOINED, ANYONE, COHORT_BITS, JOINED_COHORT, MAX_LEFT, MAX_SLOTS, MINUTE, NEVER, NOT_HELD, PAGE, PAGE_WORDS, placeOfNamed, RUNTIME_CAPABILITIES,
  SIGNED_IN, UNNAMED, UNNAMED_COHORT, accountSubject, endMinute, isSomebody, startMinute, topicTarget, wayTo, type LeftSeats, type May, type Place, type Power, type PowerRow,
} from '@chronolog/authority'
import { bytesToHex, encodeCanonicalCbor, sha256Sync } from '@chronolog/canonical'
import { memberCommitment, vacantSeat } from '@chronolog/crypto'
import type { Members } from './authority-members.js'
import { cohortsOf, cohortUntil, type AuthorityState } from './authority-rights.js'
import { isAgentAccount } from './authority-asked.js'

/** A lockbox of a group that begins like this has one of a person's secrets (`SeatSecrets`): its digest in their seat follows. */
export const SEAT_GROUP = 'seat:'
export const isSeatGroup = (group: string): boolean => group.startsWith(SEAT_GROUP)

/** `[number, end]` of cohorts, by number; ends in minutes, `NO_END` for none. */
export type CohortEnds = readonly (readonly [number: number, until: number])[]

/**
 * A person's seat, that of a key without an account, or an agent's. An agent has one as long as it has a key, also where it was given nothing and only has loans: who has
 * no seat has no voice where the voices stand in a domain of their own. The records in the state's lists are made from it and the person's devices.
 */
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

/** A question others may ask of the log: who was given all of these words there. */
interface Question {
  readonly may: readonly string[]
  /** Where the audience's name stands. */
  readonly at: Place
}

/** A question and its answer (`AudienceRow`). */
export interface AudienceRegister extends Question {
  /** Until when any key at all holds it; not there where only cohorts do. */
  readonly anyone?: number
  /** The cohorts that lead to it. */
  readonly cohorts: CohortEnds
  /** The author time of the last act by which anybody lost the right. */
  readonly lost: number
  /** Whose seats did, those after some time (`LeftSeats`). */
  readonly left: LeftSeats
}

/** What a power gives, whoever has it and until when. */
export type Gives = Pick<Power, 'may' | 'at' | 'except' | 'laws'>

/** A cohort's number, for good. */
export interface CohortRegister {
  readonly number: number
  /** Of a cohort of those who were given the same: what. It is there also when nobody has it any more. */
  readonly gives?: Gives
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
/** The cohorts every log has without anybody making them. All others get their numbers as soon as somebody is in them. */
export const firstCohorts = (): readonly (readonly [string, CohortRegister])[] =>
  [[SIGNED_IN, { number: ACCOUNT_COHORT }], [AGENTS, { number: AGENT_COHORT }], [UNNAMED, { number: UNNAMED_COHORT }], [ALL_JOINED, { number: JOINED_COHORT }]]

const OF_AGENTS = 'agents:'
/**
 * The cohort of those who were given the same. Agents have one of their own: a proof opens one cohort, or says "one of these", so an agent in a person's cohort could
 * not be told from them.
 */
function givenCohort({ may, at, except = [], laws = [] }: Gives, agents: boolean): string {
  return `${agents ? OF_AGENTS : 'given:'}${bytesToHex(sha256Sync(encodeCanonicalCbor(['chronolog/given-cohort/v1', [...may], at, [...except], [...laws]])))}`
}
/** Whether only agents are in a cohort that leads somewhere. */
export const isOfAgents = (cohort: string): boolean => cohort.startsWith(OF_AGENTS)
const givesOf = ({ may, at, except, laws }: Power): Gives => ({ may, at, ...(except === undefined ? {} : { except }), ...(laws === undefined ? {} : { laws }) })

/** The keys on one side of a fact. */
export interface SeatSide {
  /** The keys of an account, and whom a key acts as; null: it was removed or banned. */
  readonly devicesOf: (account: string) => readonly string[]
  readonly actsAs: (device: string) => string | null
  /** Whether a key is somebody by itself: it joined, or was given something by name. Never a keyring, nor a key that counts as somebody else by a loan (`deputies`). */
  readonly knows: (device: string) => boolean
  /** Whether nothing but a host's word stands behind a key. Its seat says so. */
  readonly onSignIn: (device: string) => boolean
}

/** The side after it, with the rights that follow. */
interface Settled extends SeatSide { readonly state: AuthorityState }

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
  /** Whether cohorts may lead elsewhere now: roles, rules, groups in groups, what sets are given, a topic's domain. */
  readonly ways: boolean
  /** The audiences that were declared, by full name (undefined: taken back). Roles are asked about without that. */
  readonly declared: ReadonlyMap<string, Question | undefined>
  /** Every role, by its full name. */
  readonly words: ReadonlyMap<string, { readonly may: readonly May[] }>
}

const NO_ONE = new Uint8Array(32)
const same = (a: CohortEnds, b: CohortEnds): boolean => a.length === b.length && a.every(([n, until], i) => n === b[i]![0] && until === b[i]![1])
const byNumber = (a: readonly [number, number], b: readonly [number, number]): number => a[0] - b[0]
const endIn = (cohorts: CohortEnds, number: number): number => cohorts.find(c => c[0] === number)?.[1] ?? NOT_HELD

/**
 * Bring seats, cohorts and audiences in `next` up to date with a fact.
 * Returns somebody who has more devices and cohorts than a seat has room for, if there is one.
 */
export function settleSeats(next: SeatRegisters, before: SeatSide, after: Settled, members: Members, fact: SeatFact): string | null {
  const now = Math.floor(fact.atMs / MINUTE), known = next.cohorts.size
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
    const cohorts = devices.length === 0 ? [] : ownCohorts(next.cohorts, after, who, fact.atMs)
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
  settleAudiences(next, after.state, members, fact, losses, now, [...next.cohorts].filter(([, { number }]) => number >= known).map(([name]) => name))
  return null
}

/** What somebody was given by name, and not lent. */
const givenTo = (regs: AuthorityState['regs'], who: string): readonly PowerRow[] => (regs.powerOf.get(who) ?? []).map(id => regs.powers.get(id)!).filter(p => p.from === undefined)
/** Until when somebody is in at a place or above it: they were let in there, or given something. Who is in by a tied loan isn't counted, since nothing of that is to be seen elsewhere. */
function inUntil(regs: AuthorityState['regs'], who: string, place: Place): number {
  const way = wayTo(place)
  if (way.some(at => { const came = regs.admissions.get(`${who}\0${at}`); return came !== undefined && came.tie === undefined })) return NEVER
  return givenTo(regs, who).reduce((until, p) => (way.includes(p.at) ? Math.max(until, p.until ?? NEVER) : until), NOT_HELD)
}
/** Until when somebody answers for an agent at a place. While nobody does, what it was given there rests (docs/POWERS.md §6.1). */
function answeredUntil({ actsAs, state: { regs } }: Settled, account: string, place: Place): number {
  const agent = regs.agents.get(account)
  // (one that only its issuer calls an agent has nobody yet, and doesn't rest)
  if (agent === undefined) return NEVER
  return agent.person === null || actsAs(accountSubject(agent.person)) === null ? NOT_HELD : inUntil(regs, accountSubject(agent.person), place)
}

/** The cohorts somebody is in themselves that have not ended; the latest end where one is there twice. One that is new gets its number. */
function ownCohorts(numbers: Map<string, CohortRegister>, after: Settled, who: string, atMs: number): CohortEnds {
  const { state } = after, account = who.startsWith('acct:') ? who.slice(5) : undefined, agent = account !== undefined && isAgentAccount(state.regs, account)
  // An agent is in no set here: what it has is what it was given itself
  const own: (readonly [name: string, until: number, gives?: Gives])[] = agent ? [[AGENTS, NEVER]] : cohortsOf(state, who).filter(([set]) => set !== ANYONE && !isSomebody(set))
  const given = givenTo(state.regs, who).filter(p => p.only === undefined).map(p => {
    const gives = givesOf(p), until = p.until ?? NEVER
    return [givenCohort(gives, agent), agent ? Math.min(until, answeredUntil(after, account, p.at)) : until, gives] as const
  })
  const out = new Map<number, number>()
  for (const [name, until, gives] of [...own, ...given].filter(([, end]) => end >= atMs).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    let cohort = numbers.get(name)
    if (cohort === undefined) numbers.set(name, cohort = { number: numbers.size, ...(gives === undefined ? {} : { gives }) })
    out.set(cohort.number, Math.max(endMinute(until), out.get(cohort.number) ?? NOT_HELD))
  }
  return [...out].sort(byNumber)
}

/** Every word that `*` has and no program declares. */
const EVERY_WORD: readonly string[] = RUNTIME_CAPABILITIES.filter(word => !PAGE_WORDS.has(word))
/** What a role asks: who was given all that it stands for. */
const askedBy = (may: readonly May[]): readonly string[] => [...new Set(may.flatMap(word => (word === '*' ? EVERY_WORD : [word])))].sort()

/** `fresh`: the cohorts that are new with this fact. */
function settleAudiences(next: SeatRegisters, state: AuthorityState, members: Members, fact: SeatFact, losses: readonly Loss[], now: number, fresh: readonly string[]): void {
  const questions = new Map<string, Question>()
  for (const [name, { may }] of fact.words) if (may.length > 0) questions.set(name, { may: askedBy(may), at: placeOfNamed(name).at })
  // A name is a role's or was declared, never both
  for (const [name, row] of next.audiences) if (!fact.words.has(name) && !fact.declared.has(name)) questions.set(name, row)
  for (const [name, asked] of fact.declared) if (asked !== undefined) questions.set(name, asked)
  for (const name of [...next.audiences.keys()]) if (!questions.has(name)) next.audiences.delete(name)

  for (const [name, question] of [...questions].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const old = next.audiences.get(name)
    const other = old === undefined || old.may.join() !== question.may.join()
    const row = other || fact.ways ? answer(next.cohorts, next.cohorts.keys(), state, members, question, now)
      : fresh.length > 0 ? merged(old, answer(next.cohorts, fresh, state, members, question, now)) : old
    // Passes under another question of this name end too
    const wide = other || (old.anyone ?? NOT_HELD) >= now && (row.anyone ?? NOT_HELD) < old.anyone! || old.cohorts.some(([number, until]) => until >= now && endIn(row.cohorts, number) < until)
    const gone = wide ? [] : whoLost(losses, old.cohorts, row.cohorts, now), taken = wide || gone.length > 0
    if (!fact.words.has(name)) giveBits(next.cohorts, row.cohorts)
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

/** Where whoever is in this cohort was let in, or null: it isn't one of these (`@joined`, `@joined@games`). */
const joinedAt = (cohort: string): Place | null => (cohort === ALL_JOINED ? '/' : cohort.startsWith(`${ALL_JOINED}@`) ? cohort.slice(ALL_JOINED.length + 1) : null)

/** Until when each of `among` leads to what is asked, by the rows. */
function answer(numbers: ReadonlyMap<string, CohortRegister>, among: Iterable<string>, state: AuthorityState, { leading }: Members, { may, at }: Question, now: number): Answer {
  const target = at === '/' ? PAGE : topicTarget(at === '*' ? '/*' : at), way = new Set(wayTo(at))
  const until = (cohort: string | Gives): number => {
    const ms = cohortUntil(state, cohort, may, target)
    return ms === NOT_HELD ? NOT_HELD : endMinute(ms)
  }
  // What was given at a place leads to nothing above or beside it, and a set leads somewhere only if it was given something, or is in one that was
  const leads = (cohort: string, gives: Gives | undefined): boolean => {
    const joined = joinedAt(cohort)
    return gives !== undefined ? way.has(gives.at) : joined !== null ? way.has(joined) && leading.has(ALL_JOINED) : leading.has(cohort)
  }
  const anyone = until(ANYONE), cohorts: (readonly [number, number])[] = []
  for (const name of among) {
    const { number, gives } = numbers.get(name)!, end = leads(name, gives) ? until(gives ?? name) : NOT_HELD
    if (end >= now) cohorts.push([number, end])
  }
  return { may, at, ...(anyone >= now ? { anyone } : {}), cohorts: cohorts.sort(byNumber) }
}
/** The row with what the new cohorts add to it. */
const merged = (old: AudienceRegister, more: Answer): Answer => ({ ...old, cohorts: [...old.cohorts, ...more.cohorts].sort(byNumber) })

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

