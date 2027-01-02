/**
 * Rights as rows of the state tree (docs/AUTHORITY_MODEL.md §2.10), for whoever checks them with one
 * short proof: another log, a page, Postgres. It has no other part of Chronolog behind it.
 *
 *     seats             a list of 64-byte records, one for each person and each key that has no account
 *     audience/<name>   { may, at, anyone?: until, cohorts: { number: until }, agents: [number], bits: { number: bit }, lost, left }
 *
 * A cohort is a group, a kind of sign-in, or everybody who was given the same, and has a number. What is lent makes no cohort, so nothing here tells of it.
 * The kernel works out which cohorts lead to a right (climbing, cuts, nested groups, ends), so a
 * reader compares numbers and climbs nothing. Times in rows are whole minutes since 1970 in 32 bits,
 * an end rounded down and a beginning up; `lost` is a place, the author time in ms of an authority fact.
 *
 * A record is two digests (rust/core/tree/src/seat.rs): the half without a name, over a record of its
 * own (`encodeUnnamed`), and the root of the slots, one for each device and cohort. The slot of a device
 * that nobody confirmed holds another id in place of the key's (`onSignIn`): it is here on a sign-in's word.
 */
import { concatBytes, sha256Sync, utf8 } from '@chronolog/canonical'

export const SEATS = 'seats'
export const AUDIENCE = 'audience'
/** Cohorts that a record without a name has room for. One with a higher number gets a bit when an audience asks for it without a name. */
export const COHORT_BITS = 64
/** Audiences a log may declare beside those of its roles. */
export const MAX_AUDIENCES = 64
/** Devices and cohorts of one person, together. */
export const MAX_SLOTS = 1024
/** The cohorts every log has: whoever has an account, agents, whoever was given nothing by name at `/` (`UNNAMED`), and whoever was let in there (`ALL_JOINED`). */
export const ACCOUNT_COHORT = 0
export const AGENT_COHORT = 1
export const UNNAMED_COHORT = 2
export const JOINED_COHORT = 3

/** What stands in the slot of a device that is in the log on a sign-in's word alone, by its key's id. */
export const onSignIn = (device: Uint8Array): Uint8Array => sha256Sync(concatBytes(ON_SIGN_IN, device))
const ON_SIGN_IN = /* @__PURE__ */ utf8('chronolog/seat/on-a-sign-in/v1')

/** The rows that show one right by name: when anybody last lost it, until when the cohort has it, and the seat. */
export const rightPaths = (audience: string, seat: number, cohort: number): readonly (readonly (string | number)[])[] =>
  [[AUDIENCE, audience, 'lost'], [AUDIENCE, audience, 'cohorts', String(cohort)], [SEATS, seat]]

/** A row names so many seats that lost the right last. */
export const MAX_LEFT = 32

export const MINUTE = 60_000
/** The minute that stands for no end. */
export const NO_END = 0xffff_ffff
/** An end in ms as a row has it. */
export const endMinute = (ms: number): number => Math.min(Math.floor(ms / MINUTE), NO_END)
/** A beginning in ms as a row has it. */
export const startMinute = (ms: number): number => Math.min(Math.ceil(ms / MINUTE), NO_END - 1)
/** An end from a row in ms. */
export const endMs = (minute: number): number => (minute === NO_END ? Number.MAX_SAFE_INTEGER : minute * MINUTE)

/** What only a proof without a name opens. */
export interface UnnamedSeat {
  /** `commitment` of the two secrets' digests, or `vacant(…)` where no secret counts: which of the two, nobody can tell. */
  readonly who: Uint8Array
  /** Cohorts without an end, and cohorts that end, by bit. */
  readonly cohorts: bigint
  readonly ending: bigint
  /** The earliest end among those that end (minutes), 0 for none. */
  readonly end: number
  /** Since when the secret counts, 0 where none does. */
  readonly secretSince: number
  readonly memberSince: number
}

const MAX_BITS = (1n << BigInt(COHORT_BITS)) - 1n

export function encodeUnnamed(seat: UnnamedSeat): Uint8Array {
  if (seat.who.length !== 32 || seat.cohorts > MAX_BITS || seat.ending > MAX_BITS || (seat.ending === 0n) !== (seat.end === 0)) throw new Error('SEAT_RECORD: not a seat')
  const out = new Uint8Array(64)
  const view = new DataView(out.buffer)
  out.set(seat.who)
  view.setBigUint64(32, seat.cohorts, true)
  view.setBigUint64(40, seat.ending, true)
  view.setUint32(48, seat.end, true)
  view.setUint32(52, seat.secretSince, true)
  view.setUint32(56, seat.memberSince, true)
  return out
}

/** One question others may ask of a log, as its row answers it. */
export interface AudienceRow {
  /** Who is in one of the cohorts was given all of these words there. */
  readonly may: readonly string[]
  /** The place where the audience's name stands. */
  readonly at: string
  /** Until when any key at all holds the right (minutes); not there where only cohorts do. */
  readonly anyone?: number
  /** Until when each cohort holds it, by number (minutes, `NO_END`). */
  readonly cohorts: Readonly<Record<string, number>>
  /**
   * Those of them that agents alone are in, ascending. No person is in one of these, and no agent in another one that stands here. So whoever counts people asks about the others: a proof
   * without a name is for all the cohorts of its mask at once, thus one cohort for each question, and a mask of forbidden ones isn't needed for it.
   */
  readonly agents: readonly number[]
  /** The cohorts' bits in the records without a name; not there for one that nobody has asked for that way yet. */
  readonly bits: Readonly<Record<string, number>>
  /** The place of the last act by which anybody lost this right (`passStands`). */
  readonly lost: number
  /** Whose seats did (`encodeLeft`). */
  readonly left: Uint8Array
}
/**
 * Whose seats lost the right last, and when: all of them after `since`. So another log that let people in by it, and has seen all up to `since`,
 * looks at these again and at nobody else. Where a cohort lost it, everybody has to be looked at, and `since` is that time.
 */
export interface LeftSeats {
  readonly since: number
  readonly seats: readonly (readonly [seat: number, atMs: number])[]
}

const isNumber = (v: unknown): v is number => Number.isInteger(v) && (v as number) >= 0 && (v as number) <= NO_END

const isNumbers = (v: unknown, below: number): v is Readonly<Record<string, number>> => v !== null && typeof v === 'object' && !Array.isArray(v) &&
  Object.entries(v).every(([name, n]) => /^(?:0|[1-9]\d{0,9})$/u.test(name) && isNumber(Number(name)) && isNumber(n) && n <= below)

/** `LeftSeats` as a row has them, in one value: `since` in 8 bytes, then 4 for each seat and 8 for its time, the lowest byte first. */
export function encodeLeft({ since, seats }: LeftSeats): Uint8Array {
  const out = new Uint8Array(8 + seats.length * 12), view = new DataView(out.buffer)
  view.setBigUint64(0, BigInt(since), true)
  seats.forEach(([seat, atMs], i) => { view.setUint32(8 + i * 12, seat, true); view.setBigUint64(12 + i * 12, BigInt(atMs), true) })
  return out
}
/** The same read back, or null. */
export function readLeft(v: unknown): LeftSeats | null {
  if (!(v instanceof Uint8Array) || v.length < 8 || (v.length - 8) % 12 !== 0 || v.length > 8 + MAX_LEFT * 12) return null
  const view = new DataView(v.buffer, v.byteOffset, v.length), ms = (at: number): number => Number(view.getBigUint64(at, true))
  return { since: ms(0), seats: Array.from({ length: (v.length - 8) / 12 }, (_, i) => [view.getUint32(8 + i * 12, true), ms(12 + i * 12)] as const) }
}

/** An audience from its row; throws where the value is none. */
export function parseAudience(value: unknown): AudienceRow {
  const row = value as { [K in keyof AudienceRow]?: unknown } | null
  const bad = (what: string): never => { throw new Error(`AUDIENCE_ROW: ${what}`) }
  if (row === null || typeof row !== 'object' || Array.isArray(row)) return bad('no row')
  const { may, at, cohorts, agents, bits, lost, left } = row
  if (Object.keys(row).filter(k => k !== 'anyone').sort().join() !== 'agents,at,bits,cohorts,left,lost,may') return bad('other fields than a row has')
  if (!Array.isArray(may) || may.length === 0 || !may.every(w => typeof w === 'string') || typeof at !== 'string') return bad('may or at')
  if ('anyone' in row && !isNumber(row.anyone)) return bad('anyone')
  if (!Number.isSafeInteger(lost) || (lost as number) < 0) return bad('lost')
  if (readLeft(left) === null) return bad('left')
  if (!isNumbers(cohorts, NO_END)) return bad('cohorts')
  if (!Array.isArray(agents) || !(agents as unknown[]).every((n, i, all) => isNumber(n) && String(n) in cohorts && (i === 0 || (all[i - 1] as number) < n))) return bad('agents')
  if (!isNumbers(bits, COHORT_BITS * MAX_SLOTS) || Object.keys(bits).some(n => !(n in cohorts)) || new Set(Object.values(bits)).size !== Object.keys(bits).length) return bad('bits')
  return row as AudienceRow
}

/**
 * Whether a pass made under an earlier point still stands under a newer one with this row, without
 * looking at its holder again. `closedMs` is the authority's **closed** cut that the pass's point
 * names: up to there no entry comes any more. Never the time of an early point, since a removal
 * dated before that may still arrive, and `lost` would lie before the pass. A pass from a point
 * that is not closed has no such cut, and its holder is looked at again.
 * At the same place it does not stand: which of the two came first, nobody can tell.
 */
export const passStands = (audience: Pick<AudienceRow, 'lost'>, closedMs: number | null): boolean =>
  closedMs !== null && audience.lost < closedMs

/**
 * Whether a seat may take part, by its secret, in a question of the time `askedAtMs` (ms). Together
 * with a point whose own time is not before `askedAtMs`, one person has one secret that passes, also
 * when they made a new one in the same minute: at equal minutes the answer is no.
 */
export const secretCounts = (seat: Pick<UnnamedSeat, 'secretSince'>, askedAtMs: number): boolean =>
  seat.secretSince > 0 && seat.secretSince < Math.floor(askedAtMs / MINUTE)
