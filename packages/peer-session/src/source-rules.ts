/**
 * What an entry of the authority says of the logs that this one goes by, judged (docs/SHOWN.md §1, `authority-sources.ts`): whose rows they are, who is in by
 * them, who is out, and how far one key's early word goes. Most pages never have such an entry, so this loads with the first one (`AuthorityCheck`).
 */
import { endMs, fromOf, fromSubject, NEVER, onSignIn, PAGE, readLeft, subjectKind, type LeftSeats } from '@chronolog/authority'
import { bytesToHex, equalBytes, hexToBytes, type PrincipalId } from '@chronolog/canonical'
import type { Given, ShownCheck, ShownRows, SignInClaim } from '@chronolog/kernel'
import { ageOf, heardOf, logOf, type SeatedAssertion, type SeatShown, type SeenSeat, type ShownValues, type SourceRegister } from './authority-sources.js'
import { AUTHORITY_DOMAIN, deviceSubjectOf } from './authority-values.js'
import { groupMemberKey, type AuthorityRegisters, type AuthorityRejection, type GroupMemberRegister, type JoinRequest } from './datalog-authority.js'

interface EarlyRight {
  /** Whether it may put out somebody with this seat, who is here by these devices. */
  readonly mayTake: (seat: number, keys: readonly string[]) => boolean
  /** One of the owner's proofs says it: whoever it names is out if they aren't in the seat they were seen in, and so are these devices that sign there, whose word counts no more. */
  readonly proof?: { readonly barred: readonly string[]; readonly place: string | null }
  /** Only a sign-in stands behind it: nobody goes by it, and somebody is asked (`JoinRequest.signIn`). */
  readonly signIn?: SignInClaim
}

/** The rows that entries show of one source, all under one root. */
interface SourceRows {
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
export interface TakenSources {
  readonly sources: ReadonlyMap<string, SourceRegister>
  /** Of authorities. */
  readonly rows: ReadonlyMap<string, SourceRows>
  /** Of topics. */
  readonly values: ReadonlyMap<string, ShownValues>
  /** Sources that stopped counting by this very entry. */
  readonly ended: readonly string[]
}

class SourceRefused extends Error {
  constructor(readonly code: 'AUTHORITY_SOURCE' | 'AUTHORITY_MALFORMED', readonly reason: string) { super(`${code}: ${reason}`) }
}
const malformed = (reason: string) => new SourceRefused('AUTHORITY_MALFORMED', reason)

/** Check what an entry of the authority shows of its sources. */
function takeSources(before: ReadonlyMap<string, SourceRegister>, shown: readonly ShownRows[], atMs: number, check: ShownCheck): TakenSources {
  const sources = new Map<string, SourceRegister>(), given = new Map<string, Given[]>(), early = new Map<string, Given>(), ended: string[] = []
  for (const part of shown) {
    if (typeof part.of !== 'string') throw malformed('the authority goes by a source it has named, and by no other log')
    const source = sources.get(part.of) ?? before.get(part.of)
    if (source === undefined) throw new SourceRefused('AUTHORITY_SOURCE', `this log has no source ${part.of}`)
    const taken = check.take(part, source.record, atMs, { early: true, barred: Object.keys(source.barred) })
    if ('refused' in taken) throw new SourceRefused('AUTHORITY_SOURCE', `${part.of}: ${taken.refused}`)
    if (taken.takes.length > 0) throw malformed('the authority takes nothing from another log')
    if (taken.record !== source.record) sources.set(part.of, { ...source, record: taken.record, barred: taken.settled === true ? {} : source.barred })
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
    rows.set(name, { ...rowsOf([{ ...said, rows: plain }], ageOf(record)), early: earlySays(said, by, record, check) })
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
function endOf({ cohorts, atMs, age }: Pick<SourceRows, 'cohorts' | 'atMs' | 'age'>, audience: string, { cohort, until }: Pick<SeenSeat, 'cohort' | 'until'>): number | null {
  const leads = cohorts.get(`${audience}/${cohort}`)
  if (leads === undefined) throw malformed(`the row of cohort ${cohort} in ${audience} is not shown`)
  return leads === null ? null : Math.min(endMs(leads), endMs(until), age === null ? NEVER : atMs + age)
}

/** What stands of a member once these rows are shown: the same (undefined), out (null), or seen again, until then. */
function seenAgain(rows: SourceRows, audience: string, seen: SeenSeat): { readonly seen: SeenSeat; readonly untilMs: number } | null | undefined {
  const record = rows.seats.get(seen.seat)
  if (record === undefined || rows.atMs < seen.atMs) return undefined
  if (record === null || !equalBytes(record, seen.record)) return null
  if (!rows.cohorts.has(`${audience}/${seen.cohort}`)) return undefined
  const end = endOf(rows, audience, seen)
  return end === null ? null : { seen: { ...seen, atMs: rows.atMs }, untilMs: end }
}

/** The seat somebody shows, checked: whose record it is, that this device and this cohort are in it, and whether the device was confirmed there or is there on a sign-in's word. */
function seatShown(rows: SourceRows | undefined, audience: string, { deviceHex, seat, cohort, until, slots }: SeatShown, check: ShownCheck): { readonly seen: SeenSeat; readonly untilMs: number; readonly confirmed: boolean } {
  const record = rows?.seats.get(seat)
  if (rows === undefined || record === undefined) throw malformed(`the row of seat ${seat} is not shown`)
  const id = hexToBytes(deviceHex), has = (device: Uint8Array): boolean => record !== null && check.seated(record, device, cohort, until, slots), confirmed = has(id)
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

/** So long after the last root one is shown that changes nothing, so that people see that news still comes. */
const HEARD_ANEW_MS = 7 * 86_400_000
/** Whether a root of `atMs` is worth an entry by itself. */
export const heardLongAgo = (record: unknown, atMs: number): boolean => atMs - (heardOf(record) ?? Number.NEGATIVE_INFINITY) >= HEARD_ANEW_MS
const sameSeat = (a: SeenSeat, b: SeenSeat): boolean => a.seat === b.seat && a.cohort === b.cohort && a.until === b.until && equalBytes(a.record, b.record)
const endsAt = (untilMs: number): { readonly untilMs?: number } => (untilMs >= NEVER ? {} : { untilMs })
/** The row that says that a device was removed there. */
export const removedPath = (device: string): readonly [string, string] => ['registers', `m/revoked/${device}`]

/**
 * What an early word may do. One of the owner's proofs: put out anybody all of whose devices here it names, and bar a device of theirs that signs and that they
 * removed. Whoever gave that word saw these names and no state, so the state alone puts out nobody and lets nobody take such a device's place. Any other key goes by the newest root
 * of enough signers that this log knows, shown beside it (`under`): it may put out devices of its own person, and anybody if that person lets people in there.
 * But nobody who signs for the source, whom it has to name by their seats: whoever may be put out by a word can't be outvoted by whoever put them out.
 */
function earlySays(said: Given, under: readonly Given[], record: unknown, check: ShownCheck): EarlyRight {
  const { by, devices, proofs, opens, out } = said.early!, no = (reason: string) => new SourceRefused('AUTHORITY_SOURCE', `an early state: ${reason}`)
  const gone = said.rows.flatMap(({ path, found }) => (path[0] === 'registers' && found !== false ? [String(path[1]).slice('m/revoked/'.length)] : []))
  if (said.rows.some(({ path }) => path[0] === 'registers' && !devices.some(d => removedPath(d).every((step, i) => step === path[i]) && path.length === 2))) throw no('of the rest an early state shows which signers were removed')
  if (said.early!.signIn !== undefined) {
    if (under.length > 0 || gone.length > 0) throw no('who has nothing but a sign-in shows their own seat')
    return { mayTake: () => false, signIn: said.early!.signIn }
  }
  if (proofs.includes(by)) {
    if (under.length > 0) throw no('a proof needs nothing beside it')
    if (out === undefined) throw no('a proof names whom it puts out')
    return { mayTake: (_, keys) => keys.length > 0 && keys.every(key => out.devices.includes(key)), proof: { barred: gone.filter(key => out.devices.includes(key)), place: out.place } }
  }
  if (gone.length > 0) throw no('only the owner\'s proofs put out a device that signs')
  const { roots } = record as { readonly roots: readonly { readonly root: string }[] }
  if (roots[0] === undefined || under.length === 0 || under.some(part => bytesToHex(part.root) !== roots[0]!.root)) throw no('it goes with rows under the newest root that enough signers signed')
  const rows = new Map(under.flatMap(part => part.rows.map(r => [JSON.stringify(r.path), r] as const))), at = (...path: (string | number)[]) => { const row = rows.get(JSON.stringify(path)); return row === undefined || row.found === false ? null : row.value }
  const seats = opens.map(({ device, seat, cohort, until, slots }) => {
    const seatRecord = at('seats', seat)
    if (!(seatRecord instanceof Uint8Array) || !check.seated(seatRecord, device, cohort, until, slots)) throw no('a seat is not as it says')
    return { device: bytesToHex(device), seat, cohort, untilMs: endMs(until) }
  })
  const kept = new Set(devices.flatMap(d => {
    const sit = seats.find(s => s.device === d)
    if (sit === undefined && at(...removedPath(d)) === null) throw no('it does not show the seat of everybody who signs')
    return sit === undefined ? [] : [sit.seat]
  }))
  const own = seats.filter(s => s.device === by && s.untilMs > said.by!.throughMs)
  if (own.length === 0) throw no('its author has no seat there')
  const lets = own.some(({ cohort }) => [...rows.values()].some(({ path: [kind, audience, field, i], value }) => {
    if (kind !== 'audience' || field !== 'caps' || value !== 'admit' || typeof audience !== 'string' || typeof i !== 'number') return false
    const until = at('audience', audience, 'cohorts', String(cohort))
    return at('audience', audience, 'target') === PAGE && typeof until === 'number' && endMs(until) > said.by!.throughMs
  }))
  return { mayTake: seat => !kept.has(seat) && (lets || own.some(o => o.seat === seat)) }
}

/** A seat that this entry shows, and the device that is in by it. */
export interface SeatHere { readonly deviceHex: PrincipalId; readonly source: string; readonly audience: string; readonly seen: SeenSeat; readonly untilMs: number; readonly confirmed: boolean }
interface Refusal { readonly code: AuthorityRejection; readonly reason: string }
const reject = (code: AuthorityRejection, reason: string): Refusal => ({ code, reason })

/** What an entry shows of other logs, and whose seats there. */
export function readSources(before: ReadonlyMap<string, SourceRegister>, shown: readonly ShownRows[], atMs: number, seated: readonly SeatedAssertion[], check: ShownCheck): Refusal | { readonly taken: TakenSources; readonly shows: readonly SeatHere[] } {
  try {
    const taken = takeSources(before, shown, atMs, check)
    return { taken, shows: seated.flatMap(a => a.people.map(p => ({ deviceHex: p.deviceHex, source: a.source, audience: a.audience, ...seatShown(taken.rows.get(a.source), a.audience, p, check) }))) }
  } catch (error) {
    if (error instanceof SourceRefused) return error
    throw error
  }
}

/** What `settleSources` needs of the fold that applies the entry. */
interface SettledIn {
  readonly regs: AuthorityRegisters
  readonly next: AuthorityRegisters
  readonly author: PrincipalId
  readonly nowMs: number
  /** Who was given something by this entry. */
  readonly given: Set<string>
  /** Whoever came in or went by what this entry shows. */
  readonly bySource: Set<string>
  /** Whether the entry says something beside whose seats it shows. */
  readonly saysMore: boolean
  /** Whether its author reads this page, or is its host. */
  readonly tells: () => boolean
  /** Whether whoever is in this group holds here all that the account does. */
  readonly confirms: (group: string, account: string) => boolean
  /** Whether its author lets people into this group. */
  readonly letsIn: (group: string) => boolean
  readonly seatReads: (seat: { readonly source: string; readonly audience: string }) => boolean
  readonly holderOf: (subject: string) => string
  /** The devices by which this member is here. */
  readonly keysOf: (member: string) => readonly string[]
  readonly welcome: (person: string) => void
  readonly enrol: (device: PrincipalId) => void
  readonly queue: (device: string, request: JoinRequest) => void
  /** Somebody's right got less. */
  readonly narrows: () => void
}

/** Who is in through other logs, after what this entry shows of them (docs/SHOWN.md §1). */
export function settleSources(fold: SettledIn, { sources, rows, ended }: TakenSources, shows: readonly SeatHere[]): Refusal | null {
  const { regs, next, author, nowMs, given, bySource } = fold
  // Whoever reads the page tells it what is new there, and so does its host; everybody shows their own seat
  if (!fold.tells() && !regs.signers.by.includes(author) && !shows.some(s => s.deviceHex === author)) {
    return reject('AUTHORITY_UNAUTHORIZED', 'only who reads this page says what its sources say')
  }
  // A root alone changes nothing here, and nobody fills the log with them
  let news = fold.saysMore
  for (const [name, source] of sources) {
    const { record } = next.sources.get(name)!
    if ((source.record as { readonly steps: unknown }).steps !== (record as { readonly steps: unknown }).steps || heardLongAgo(record, heardOf(source.record) ?? 0)) news = true
    next.sources.set(name, source)
  }
  const put = (key: string, m: GroupMemberRegister): void => {
    const old = next.groupMembers.get(key)
    if ((m.untilMs ?? NEVER) < (old?.untilMs ?? 0)) fold.narrows()
    if (old?.seen === undefined || m.seen!.atMs > old.seen.atMs || !sameSeat(m.seen!, old.seen)) { next.groupMembers.set(key, old?.replaces === undefined ? m : { ...m, replaces: old.replaces }); bySource.add(key); news = true }
  }
  const drop = (key: string): void => { next.groupMembers.delete(key); bySource.add(key); news = true; fold.narrows() }

  /** What an early word leaves of somebody's right: never more than before. */
  const less = (key: string, m: GroupMemberRegister, seen: SeenSeat, untilMs: number): void => {
    const ends = Math.min(m.untilMs ?? NEVER, untilMs)
    if (ends === (m.untilMs ?? NEVER) && sameSeat(seen, m.seen!)) return
    if (ends < (m.untilMs ?? NEVER)) fold.narrows()
    next.groupMembers.set(key, { group: m.group, member: m.member, ...endsAt(ends), seen, ...(m.replaces === undefined ? {} : { replaces: m.replaces }) })
    bySource.add(key)
    news = true
  }

  // Whom a proof bars is out by that alone. What they had is kept for whoever takes their place
  for (const [name, { early, atMs }] of rows) for (const device of early?.proof?.barred ?? []) {
    const source = next.sources.get(name)!, held: Record<string, number | null> = {}
    if (Object.hasOwn(source.barred, device)) continue
    let seat: number | null = null
    for (const [key, m] of [...next.groupMembers]) {
      const from = m.seen !== undefined && m.member === deviceSubjectOf(device) ? fromOf(m.group) : null
      if (from?.source !== name) continue
      held[from.audience] = m.untilMs ?? null
      seat = m.seen!.seat
      drop(key)
    }
    next.sources.set(name, { ...source, barred: { ...source.barred, [device]: { atMs, seat, held, place: null } } })
    news = true
  }

  const now = new Set<string>(), waiting = new Map<string, GroupMemberRegister[]>()
  let place: readonly [string, string] | undefined
  for (const { deviceHex: device, source: name, audience, seen, untilMs, confirmed } of shows) {
    const subject = deviceSubjectOf(device), group = fromSubject(name, audience)
    if (next.revoked.has(device) || next.keyringScopes.has(device)) return reject('AUTHORITY_SELF_ADMISSION_REJECTED', 'this device was removed, or is a keyring')
    if (!next.devices.has(device)) {
      if (device !== author) return reject('AUTHORITY_MALFORMED', 'only a device that is here is shown by another')
      if ([...next.banned].some(who => who === subject || next.groupMembers.get(groupMemberKey(group, who))?.seen?.seat === seen.seat)) return reject('AUTHORITY_BANNED', 'this device or its person is banned from the log')
      if (!fold.seatReads({ source: name, audience })) return reject('AUTHORITY_OPEN_ROLE_REJECTED', `who is in ${group} does not read this page`)
    }
    const person = fold.holderOf(subject), account = subjectKind(person) === 'account' ? person.slice('acct:'.length) : undefined, source = next.sources.get(name)!
    if (source.out.includes(seen.seat) || (account !== undefined && next.removedPeople.has(account))) {
      if (device === author || !fold.letsIn(group)) return reject('AUTHORITY_SELF_ADMISSION_REJECTED', 'this person was removed; who lets people in here brings them back')
      next.sources.set(name, { ...source, out: source.out.filter(seat => seat !== seen.seat) })
      fold.welcome(person)
    }
    const early = rows.get(name)?.early
    if (early !== undefined) {
      if (early.signIn !== undefined) {
        // It asks to be in the place of their person's lost devices here, with what these have
        const lost = early.signIn.lost.map(id => id as PrincipalId).filter(id => next.devices.has(id) && !next.revoked.has(id) && [...next.groupMembers.values()].some(m => m.member === deviceSubjectOf(id) && m.seen?.seat === seen.seat && fromOf(m.group)?.source === name))
        if (device !== author || next.devices.has(device) || lost.length === 0) return reject('AUTHORITY_SOURCE', 'by a sign-in alone somebody only asks to be in the place of a lost device of theirs')
        const asked = [...waiting.get(device) ?? [], { group, member: subject, ...endsAt(untilMs), seen: { ...seen, atMs: 0 }, replaces: lost[0]! }], before = next.joinRequests.get(device)
        if (asked.length === 1) news = before?.signIn === undefined || before.signIn.lost.join() !== lost.join() || before.signIn.step.hash !== early.signIn.step.hash
        waiting.set(device, asked)
        fold.queue(device, { requestedAtMs: nowMs, seats: asked, signIn: { source: name, lost, step: early.signIn.step } })
        continue
      }
      const key = groupMemberKey(group, person), m = next.groupMembers.get(key)
      if (m?.seen?.seat !== seen.seat || !next.devices.has(device) || !early.mayTake(seen.seat, fold.keysOf(m.member))) {
        // Only its own device, and only for one that this very word barred
        const free = early.proof?.place !== author || device !== author || person !== subject ? undefined
          : place ?? Object.entries(source.barred).filter(([, b]) => b.atMs === seen.atMs && b.seat === seen.seat && b.place === null).map(([barred]) => [name, barred] as const)[0]
        if (free === undefined || free[0] !== name) return reject('AUTHORITY_SOURCE', 'what one key says early lets nobody in')
        const [, replaces] = free, had = source.barred[replaces]!.held
        if (!Object.hasOwn(had, audience)) continue
        place = free
        // As if never seen: the next root of enough signers looks at them
        const theirs: GroupMemberRegister = { group, member: person, ...endsAt(Math.min(had[audience] ?? NEVER, untilMs)), seen: { ...seen, atMs: 0 }, replaces }
        if (!next.devices.has(device)) {
          // A page that approves every device approves this one too
          if (next.admissionMode === 'approval' && next.approvalScope === 'every') {
            const asked = [...waiting.get(device) ?? [], theirs]
            waiting.set(device, asked)
            fold.queue(device, { requestedAtMs: nowMs, seats: asked })
            news = true
            continue
          }
          fold.enrol(device)
          if (!confirmed) next.settledJoins.set(device, false)
        }
        next.joinRequests.delete(device)
        next.groupMembers.set(key, theirs)
        given.add(subject).add(person)
        now.add(key)
        bySource.add(key)
        news = true
        continue
      }
      given.add(subject).add(person)
      now.add(key)
      // As new as before: the next root of enough signers looks at them all the same
      less(key, m, { ...seen, atMs: m.seen.atMs }, untilMs)
      continue
    }
    if (seen.atMs < Math.max(source.lost[audience] ?? 0, source.early[audience] ?? 0, ...Object.values(source.barred).map(b => b.atMs))) return reject('AUTHORITY_SOURCE', `somebody lost ${audience} after this root, so it takes a newer one`)
    if (!next.devices.has(device)) {
      // A right given to the source's audience names everybody in it. A device that is there on a sign-in's word counts as named only if its person is here already, as with an account
      const named = confirmed || [...next.groupMembers.values()].some(m => m.seen?.seat === seen.seat && fromOf(m.group)?.source === name)
      if (next.admissionMode === 'approval' && (next.approvalScope === 'every' || !named)) {
        const asked = waiting.get(device) ?? []
        if (asked.length === 0) news = !(next.joinRequests.get(device)?.seats ?? []).some(m => m.group === group && sameSeat(m.seen!, seen))
        asked.push({ group, member: subject, ...endsAt(untilMs), seen })
        waiting.set(device, asked)
        fold.queue(device, { requestedAtMs: nowMs, seats: asked })
        continue
      }
      fold.enrol(device)
      // In on a sign-in's word there, and so here
      if (!confirmed) next.settledJoins.set(device, false)
      news = true
    } else if (confirmed && next.settledJoins.get(device) === false && (account === undefined || fold.confirms(group, account))) {
      // Confirmed there, by somebody whose list here holds all that this person does, as their own Home's does
      next.settledJoins.delete(device)
      news = true
    }
    const key = groupMemberKey(group, person)
    given.add(subject).add(person)
    now.add(key)
    put(key, { group, member: person, ...endsAt(untilMs), seen })
  }

  if (place !== undefined) {
    const [name, barred] = place, source = next.sources.get(name)!
    next.sources.set(name, { ...source, barred: { ...source.barred, [barred]: { ...source.barred[barred]!, place: author } } })
  }

  // Somebody who only comes in looks at nobody else
  const others = ended.length > 0 || [...rows.values()].some(r => r.lost.size > 0 || [...r.seats.keys()].some(seat => !shows.some(s => s.seen.seat === seat)))
  const members = !others ? [] : [...next.groupMembers].flatMap(([key, m]) => { const from = m.seen === undefined ? null : fromOf(m.group); return from !== null && (rows.has(from.source) || ended.includes(from.source)) ? [{ key, m, ...from }] : [] })
  /** Whether somebody lost this right after the member was seen, and it may have been them. */
  const open = ({ key, source, audience }: typeof members[number]): boolean => {
    const { lost, left } = rows.get(source)!, when = lost.get(audience)
    return typeof when === 'number' && mayHaveLost(next.groupMembers.get(key)!.seen!, next.sources.get(source)!.lost[audience] ?? 0, when, left.get(audience))
  }
  for (const of of members) {
    const { key, m, source, audience } = of, early = rows.get(source)?.early
    if (early !== undefined && !early.mayTake(m.seen!.seat, fold.keysOf(m.member))) continue
    if (ended.includes(source) || rows.get(source)!.lost.get(audience) === null) { drop(key); continue }
    if (now.has(key)) continue
    const again = seenAgain(rows.get(source)!, audience, m.seen!)
    // A seat is also written anew when a device comes. Then nobody goes for it
    if (again === null) { if (early?.proof !== undefined || open(of)) drop(key) }
    else if (again !== undefined && early !== undefined) less(key, m, m.seen!, again.untilMs)
    else if (again !== undefined) put(key, { group: m.group, member: m.member, ...endsAt(again.untilMs), seen: again.seen })
  }
  // Who waits is looked at like who is in, only that nobody has to show them: they ask again
  for (const [device, request] of others ? [...next.joinRequests] : []) {
    // Its seat is from a state that the roots known here say nothing of
    if (request.signIn !== undefined) continue
    const stay = request.seats?.flatMap(m => {
      const { source, audience } = fromOf(m.group)!, shownNow = rows.get(source)
      if (shownNow === undefined && !ended.includes(source) || shownNow?.early?.mayTake(m.seen!.seat, fold.keysOf(m.member)) === false) return [m]
      const when = shownNow?.lost.get(audience)
      if (shownNow === undefined || when === null) return []
      const again = seenAgain(shownNow, audience, m.seen!)
      if (again !== undefined && again !== null) return shownNow.early !== undefined ? [m] : [{ group: m.group, member: m.member, ...endsAt(again.untilMs), seen: again.seen }]
      return again === null && shownNow.early?.proof !== undefined || when !== undefined && mayHaveLost(m.seen!, next.sources.get(source)!.lost[audience] ?? 0, when, shownNow.left.get(audience)) ? [] : [m]
    })
    if (stay === undefined || stay.every((m, i) => m === request.seats![i]) && stay.length === request.seats!.length) continue
    const { seats: _, ...rest } = request
    if (stay.length > 0) next.joinRequests.set(device, { ...rest, seats: stay })
    else if (request.accountId !== undefined || request.inviteId !== undefined) next.joinRequests.set(device, rest)
    else next.joinRequests.delete(device)
    news = true
  }
  const missing = members.filter(m => next.groupMembers.has(m.key) && !ended.includes(m.source) && rows.get(m.source)!.early === undefined && open(m)).map(m => next.groupMembers.get(m.key)!.seen!.seat)
  if (missing.length > 0) return reject('AUTHORITY_SOURCE', `somebody lost this right, so these seats are to be shown again: ${missing.slice(0, 16).join(', ')}${missing.length > 16 ? `, and ${missing.length - 16} more` : ''}`)
  for (const [name, { lost, atMs, early }] of rows) for (const [audience, when] of lost) {
    const source = next.sources.get(name)!, place = when ?? atMs
    // That it is so by itself is no news: nobody fills the log with it
    if (early !== undefined) { if (early.signIn === undefined && news && place > (source.early[audience] ?? 0)) next.sources.set(name, { ...source, early: { ...source.early, [audience]: place } }); continue }
    if (place > (source.lost[audience] ?? 0)) { next.sources.set(name, { ...source, lost: { ...source.lost, [audience]: place } }); news = true }
  }
  return news || ended.length > 0 ? null : reject('AUTHORITY_MALFORMED', 'this shows nothing that is new here')
}
