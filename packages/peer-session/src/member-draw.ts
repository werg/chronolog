/**
 * Members who validate while they are there: who is asked, who votes, and what draws them (chronolog-ledger, docs/specs/10-MEMBER-CONSENSUS.md sections 5
 * and 6). All of it follows from what the authority holds, so every replica draws the same.
 *
 * - **Whoever wants to validate says so once** (`stands`), with the first number of a hash chain that has one for each period. Nobody else can know the
 *   next one. So whoever shows it is there, without a signature.
 * - **Each person's own hash with the seed says where they are,** between 0 and 1. Asked are the lowest, `ASKED` people or so. Whoever stays away, comes or goes moves
 *   nobody else.
 * - **Those asked who are there are cut into pieces** of equal width (group-size.ts). The first decides the authority, and the first few the topics (member-groups.ts).
 * - **The next seed** is the hash of the last one and of the numbers that a few *openers* showed, drawn from those asked. An entry of the authority says who was
 *   there and holds these numbers (`present`).
 *
 * **Nothing that somebody can pick gets them anywhere,** also where all openers lie and so know the next seed long before the others:
 *
 * - It draws *people* and not keys. Anybody can make a key that a seed they know puts first.
 * - A chain takes part only once `AGED` seeds were made after it began. That counts seeds and not hours: a time in which nobody shows a number gives nobody anything.
 * - All a liar can do is keep its number back, or stay away. The pieces are large enough for that.
 */
import { bytesToHex, concatBytes, encodeCanonicalCbor, hexToBytes, sha256Sync, utf8, type PrincipalId } from '@chronolog/canonical'
import { piecesOf } from './group-size.js'

/** About so many people are asked, at most. */
export const ASKED = 2_048
/** How many show a number for the next seed: enough that an honest one is there nearly always, few enough that they have little to choose from. */
export const OPENERS = 16
/** After how many more seeds a chain takes part. */
export const AGED = 3
/** A chain has a number for each period of about a year. Then its device begins another. */
export const CHAIN = 8_784
/** So many periods after somebody was there last they aren't reckoned with any more: seven days. Whoever lies may always be awake, so those who only sleep still count. */
export const KEPT = 168
/** After so many periods the authority takes down a device's number again: that says it was there, and nobody has to count from one long ago. */
const TAKEN_DOWN = 96
/** So many devices of one person may stand. Each one more is work for all who vote. */
export const DEVICES = 4

/** A device that would validate. */
export interface Standing {
  readonly person: string
  /** The first period it may be asked for: its chain begins there. */
  readonly first: number
  /** How many seeds with numbers had been made when it said so. */
  readonly made: number
  /** The latest of its numbers that the authority took down, and the period it was for. */
  readonly from: number
  readonly number: string
}
export type StandingBy = ReadonlyMap<PrincipalId, Standing>
/** What the period from `from` on is drawn by. `made`: how many seeds before it had numbers. */
export interface Draw { readonly from: number; readonly seed: string; readonly made: number }
/** Who votes from `from` on, until the next of them. */
export interface PresentVoters {
  readonly from: number
  readonly seed: string
  /** Each ascending. The first of them decides the authority. */
  readonly groups: readonly (readonly PrincipalId[])[]
  /** How many may lie in each. */
  readonly liars: number
}
/** What the authority holds of it. */
export interface Validators { readonly standing: StandingBy; readonly draw: Draw | null; readonly voters: readonly PresentVoters[] }
/** What `present` says of the period from `from` on: who of those asked was there, a bit for each device, and the numbers of those who have to show theirs (`due`), 32 bytes each. */
export interface Presence { readonly from: number; readonly there: Uint8Array; readonly numbers: Uint8Array }

export const NO_SEED = '0'.repeat(64)
export const hash = (label: string, ...parts: Uint8Array[]): string => bytesToHex(sha256Sync(encodeCanonicalCbor([`chronolog/member-draw/${label}`, ...parts])))
export const keyed = (label: string, seed: string, name: string): string => hash(label, hexToBytes(seed), utf8(name))

/** The number for the period before that of `number`. */
export const before = (number: string): string => hash('chain', hexToBytes(number))
/** Whether `number` is the one of this chain for the period from `from` on. */
export function isNumber(known: Pick<Standing, 'from' | 'number'>, number: string, from: number, periodMs: number): boolean {
  let at = number
  for (let i = (from - known.from) / periodMs; i > 0; i--) at = before(at)
  return from >= known.from && at === known.number
}
/** This device's own number for the period from `from` on, in the chain that it began with the one from `first` on. Nothing of it has to be kept. */
export function ownNumber(signingSeed: Uint8Array, logId: string, first: number, from: number, periodMs: number): string {
  let at = hash('secret', signingSeed, hexToBytes(logId), utf8(String(first)))
  for (let i = CHAIN - (from - first) / periodMs; i > 0; i--) at = before(at)
  return at
}

/** With one liar in so many. At least one wherever there are enough others to stand it: with none, a signer with two chains could split the replicas. */
export const liarsAmong = (oneLiarIn: number, enrolled: number): number => enrolled < 4 ? 0 : Math.max(1, Math.floor(enrolled / oneLiarIn))

/** The seed after `seed`: `opened` are the numbers that are in, by opener. With none it follows from the last one alone. */
export function nextSeed(seed: string, opened: Iterable<readonly [string, string]>): string {
  const parts = [...opened].sort(([a], [b]) => a < b ? -1 : 1).flatMap(([who, number]) => [utf8(who), hexToBytes(number)])
  return hash('seed', hexToBytes(seed), ...parts)
}
/** What the period from `from` on is drawn by, where `last` is the latest there is. */
export function drawFor(last: Draw | null, from: number, periodMs: number): Draw {
  if (last === null) return { from, seed: NO_SEED, made: 0 }
  let { seed } = last
  for (let at = last.from; at < from; at += periodMs) seed = nextSeed(seed, [])
  return { from, seed, made: last.made }
}

/** Where a person is, in 2 ** 64ths. */
const placeOf = (seed: string, person: string): bigint => BigInt(`0x${keyed('person', seed, person).slice(0, 16)}`)
const WHOLE = 1n << 64n

/** Whom the call for one period asks. */
export interface Asked {
  readonly draw: Draw
  /** Ascending by key: `Presence.there` has a bit for each. */
  readonly devices: readonly (Standing & { readonly key: PrincipalId; readonly place: bigint; readonly aged: boolean })[]
  /** How many people are enrolled: whoever stands, and those of who votes now who don't yet. */
  readonly enrolled: number
  /** How many of them are asked, about. */
  readonly asks: number
  /** Whose numbers make the next seed. */
  readonly openers: ReadonlySet<PrincipalId>
}
const ASKS = new WeakMap<StandingBy, { readonly from: number; readonly draw: Draw | null; readonly now: PresentVoters; readonly asked: Asked }>()

export function askedAt({ standing, draw: last }: Pick<Validators, 'standing' | 'draw'>, now: PresentVoters, from: number, periodMs: number): Asked {
  const known = ASKS.get(standing)
  if (known?.from === from && known.draw === last && known.now === now) return known.asked
  const draw = drawFor(last, from, periodMs), able = [...standing].filter(([, s]) => s.first <= from && from <= s.first + CHAIN * periodMs)
  const people = new Set(able.map(([, s]) => s.person)), enrolled = people.size + now.groups[0]!.filter(key => !standing.has(key)).length
  const asks = Math.min(ASKED, enrolled), places = new Map([...people].map(person => [person, placeOf(draw.seed, person)]))
  const devices = able.flatMap(([key, s]) => {
    const place = places.get(s.person)!
    return place * BigInt(enrolled) < BigInt(asks) * WHOLE ? [{ ...s, key, place, aged: draw.made - s.made >= AGED }] : []
  }).sort((a, b) => a.key < b.key ? -1 : 1)
  const asked = { draw, devices, enrolled, asks, openers: openersOf(draw.seed, devices) }
  ASKS.set(standing, { from, draw: last, now, asked })
  return asked
}
/** A person opens with the device that stands the longest: with each one more they would have another number to choose. While too few chains are old enough all count. */
function openersOf(seed: string, devices: Asked['devices']): ReadonlySet<PrincipalId> {
  const eldest = (of: Asked['devices']) => {
    const by = new Map<string, Asked['devices'][number]>()
    for (const d of of) { const had = by.get(d.person); if (had === undefined || d.first < had.first) by.set(d.person, d) }
    return [...by.values()]
  }
  const aged = eldest(devices.filter(d => d.aged)), all = aged.length < OPENERS ? eldest(devices) : aged
  if (all.length < OPENERS) return new Set()
  return new Set(all.map(({ key, person }) => [keyed('opener', seed, person), key] as const).sort(([a], [b]) => a < b ? -1 : 1).slice(0, OPENERS).map(([, key]) => key))
}

/** Which of those there have to show their number in the entry: the openers, and those whose last one is old. In the order of `there`. */
export const due = ({ openers, draw }: Asked, there: Asked['devices'], periodMs: number): Asked['devices'] =>
  there.filter(d => openers.has(d.key) || draw.from - d.from > TAKEN_DOWN * periodMs)

/** Who votes, of those `there` who still may: one device a person, first the one that votes now. Null where too few are there for the liars reckoned with. */
function votersOf({ draw, devices, enrolled, asks }: Asked, there: Asked['devices'], now: PresentVoters, oneLiarIn: number, groups: number): PresentVoters | null {
  const votes = new Set(now.groups.flat()), chosen = new Map<string, Asked['devices'][number]>()
  for (const d of there) { const had = chosen.get(d.person); if (had === undefined || (!votes.has(had.key) && votes.has(d.key))) chosen.set(d.person, d) }
  // A person's chain is as old as the oldest of their devices: whoever takes a new one doesn't have to wait
  const aged = new Set(devices.filter(d => d.aged).map(d => d.person)), old = [...chosen.values()].filter(d => aged.has(d.person)), liars = liarsAmong(oneLiarIn, enrolled)
  const cut = piecesOf(old.length, liars, asks, enrolled), all = cut.pieces === 1 && asks === enrolled
  const of = Array.from({ length: Math.min(cut.pieces, groups) }, (): PrincipalId[] => [])
  for (const { key, place } of all ? chosen.values() : old) of[Number(place * BigInt(enrolled) * BigInt(cut.pieces) / (BigInt(asks) * WHOLE))]?.push(key)
  // Each group has to have more than those liars and as many honest ones twice. One that hasn't leaves the draw to the next period
  return of.some(keys => keys.length <= 3 * cut.liars) ? null : { from: draw.from, seed: draw.seed, groups: of.map(keys => keys.sort()), liars: cut.liars }
}

const bitOf = (there: Uint8Array, i: number): boolean => ((there[i >> 3]! >> (i & 7)) & 1) === 1
/** Whom an entry says to be there, or undefined where it is about others than those asked. */
export function thereOf({ devices }: Asked, { there }: Pick<Presence, 'there'>): Asked['devices'] | undefined {
  if (there.length !== Math.ceil(devices.length / 8) || (devices.length % 8 !== 0 && there.at(-1)! >> devices.length % 8 !== 0)) return undefined
  return devices.filter((_, i) => bitOf(there, i))
}
/** The entry's words where the devices in `numbers` showed theirs. */
export function presenceOf(asked: Asked, numbers: ReadonlyMap<string, string>, periodMs: number): Presence {
  const there = new Uint8Array(Math.ceil(asked.devices.length / 8))
  asked.devices.forEach(({ key }, i) => { if (numbers.has(key)) there[i >> 3]! |= 1 << (i & 7) })
  return { from: asked.draw.from, there, numbers: concatBytes(...due(asked, asked.devices.filter(({ key }) => numbers.has(key)), periodMs).map(({ key }) => hexToBytes(numbers.get(key)!))) }
}

export interface MemberRules { readonly oneLiarIn: number; readonly groups: number; readonly periodMs: number }

/** `members` after an entry that says who was there, or why it can't be. `now`: who votes. `may`: whether a device may vote still. */
export function afterPresence(validators: Validators, now: PresentVoters, said: Presence, may: (key: PrincipalId, person: string) => boolean, { oneLiarIn, groups, periodMs }: MemberRules): Validators | string {
  const asked = askedAt(validators, now, said.from, periodMs), there = thereOf(asked, said)
  if (there === undefined) return 'it has a bit for each device that was asked'
  const shows = due(asked, there, periodMs)
  if (said.numbers.length !== 32 * shows.length) return 'it has the number of each opener there, and of each whose last one is old'
  const numbers = shows.map((d, i) => [d, bytesToHex(said.numbers.subarray(32 * i, 32 * i + 32))] as const)
  if (numbers.some(([d, number]) => !isNumber(d, number, said.from, periodMs))) return 'a number is not the next of its chain'
  const standing = new Map(validators.standing)
  for (const [{ key }, number] of numbers) standing.set(key, { ...standing.get(key)!, from: said.from, number })
  for (const [key, { from }] of standing) if (from < said.from - KEPT * periodMs) standing.delete(key)
  const opened = numbers.flatMap(([{ key, person }, number]) => asked.openers.has(key) ? [[person, number] as const] : [])
  const voters = votersOf(asked, there.filter(({ key, person }) => may(key, person)), now, oneLiarIn, groups)
  return {
    standing, draw: { from: said.from + periodMs, seed: nextSeed(asked.draw.seed, opened), made: asked.draw.made + (opened.length > 0 ? 1 : 0) },
    voters: voters === null ? validators.voters : [...validators.voters.filter(v => v.from === now.from), voters],
  }
}

/** `members` after `key` said at `ms` that it would validate, or why it can't. `from`: the period its chain begins with. */
export function afterStanding(validators: Validators, key: PrincipalId, person: string, { from, number }: { readonly from: number; readonly number: string }, next: number, periodMs: number): Validators | string {
  const known = validators.standing.get(key)
  if (from !== next) return 'a chain begins with the first period that nobody was asked for yet'
  if (known !== undefined && from <= known.first + CHAIN * periodMs) return 'its chain goes on'
  if ([...validators.standing].filter(([k, s]) => k !== key && s.person === person).length >= DEVICES) return `a person validates with ${DEVICES} devices at most`
  return { ...validators, standing: new Map([...validators.standing, [key, { person, first: from, made: validators.draw?.made ?? 0, from, number }]]) }
}
