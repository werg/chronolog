/**
 * Rights as rows of the state tree (docs/AUTHORITY_MODEL.md §2.10), for whoever checks them with one
 * short proof: another log, a page, Postgres. It has no other part of Chronolog behind it.
 *
 *     seats             a list of 64-byte records, one for each person and each key that has no account
 *     audience/<name>   { caps, target, anyone?: until, cohorts: { number: until }, bits: { number: bit }, lost }
 *
 * A cohort is a group, a kind of sign-in, or "granted directly" for one audience, and has a number.
 * The kernel works out which cohorts lead to a right (climbing, cuts, nested groups, ends), so a
 * reader compares numbers and climbs nothing. Times in rows are whole minutes since 1970 in 32 bits,
 * an end rounded down and a beginning up; `lost` is a place, the author time in ms of an authority fact.
 *
 * A record is two digests (rust/core/tree/src/seat.rs): the half without a name, over a record of its
 * own (`encodeUnnamed`), and the root of the slots, one for each device and cohort.
 */
export const SEATS = 'seats'
export const AUDIENCE = 'audience'
/** Cohorts that a record without a name has room for. One with a higher number gets a bit when an audience asks for it without a name. */
export const COHORT_BITS = 64
/** Audiences an owner may declare beside those of the page's roles. */
export const MAX_AUDIENCES = 64
/** Devices and cohorts of one person, together. */
export const MAX_SLOTS = 1024
/** The cohorts every page has: whoever has an account, accounts of agents, and accounts that the page does not name (`UNNAMED`). */
export const ACCOUNT_COHORT = 0
export const AGENT_COHORT = 1
export const UNNAMED_COHORT = 2

/** The rows that show one right by name: when anybody last lost it, until when the cohort has it, and the seat. */
export const rightPaths = (audience: string, seat: number, cohort: number): readonly (readonly (string | number)[])[] =>
  [[AUDIENCE, audience, 'lost'], [AUDIENCE, audience, 'cohorts', String(cohort)], [SEATS, seat]]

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
  /** Who is in one of the cohorts holds all of these on `target`. */
  readonly caps: readonly string[]
  readonly target: string
  /** Until when any key at all holds the right (minutes); not there where only cohorts do. */
  readonly anyone?: number
  /** Until when each cohort holds it, by number (minutes, `NO_END`). */
  readonly cohorts: Readonly<Record<string, number>>
  /** The cohorts' bits in the records without a name; not there for one that nobody has asked for that way yet. */
  readonly bits: Readonly<Record<string, number>>
  /** The place of the last act by which anybody lost this right (`passStands`). */
  readonly lost: number
}

const isNumber = (v: unknown): v is number => Number.isInteger(v) && (v as number) >= 0 && (v as number) <= NO_END

const isNumbers = (v: unknown, below: number): v is Readonly<Record<string, number>> => v !== null && typeof v === 'object' && !Array.isArray(v) &&
  Object.entries(v).every(([name, n]) => /^(?:0|[1-9]\d{0,9})$/u.test(name) && isNumber(Number(name)) && isNumber(n) && n <= below)

/** An audience from its row; throws where the value is none. */
export function parseAudience(value: unknown): AudienceRow {
  const row = value as { [K in keyof AudienceRow]?: unknown } | null
  const bad = (what: string): never => { throw new Error(`AUDIENCE_ROW: ${what}`) }
  if (row === null || typeof row !== 'object' || Array.isArray(row)) return bad('no row')
  const { caps, target, cohorts, bits, lost } = row
  if (Object.keys(row).filter(k => k !== 'anyone').sort().join() !== 'bits,caps,cohorts,lost,target') return bad('other fields than a row has')
  if (!Array.isArray(caps) || caps.length === 0 || !caps.every(c => typeof c === 'string') || typeof target !== 'string') return bad('caps or target')
  if ('anyone' in row && !isNumber(row.anyone)) return bad('anyone')
  if (!Number.isSafeInteger(lost) || (lost as number) < 0) return bad('lost')
  if (!isNumbers(cohorts, NO_END)) return bad('cohorts')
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
