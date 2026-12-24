/**
 * Members present are drawn into groups, and each topic is decided by one of them (chronolog-ledger,
 * docs/specs/10-MEMBER-CONSENSUS.md section 6). While there are few there is one group: everybody.
 *
 * **The draw** needs no secret that others hold. Whoever may vote fixes a hash chain, one number for each
 * period, so all numbers are settled before anybody knows a seed. Once the voters of the next period are fixed, a few
 * *openers*, drawn from those who vote now, say their next numbers (`opens`, an ordinary entry of the authority). The
 * next seed is the hash of the last one and of the numbers that are in. All a liar can do is keep its
 * number back, so `n` liars among the openers choose between `2 ** n` seeds, and the groups are large
 * enough for that.
 *
 * **A seed draws groups only once several before it were drawn in a row** (`WARM`). Whoever knew a seed long before could pick
 * keys by it, and be all of the next openers. Every further seed takes that power away again. Until then, whenever nobody opens a number,
 * and while there are too few for two groups, all decide together, which is never less safe.
 *
 * Integers only, so that every replica draws the same.
 */
import { bytesToHex, encodeCanonicalCbor, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import type { SignerSegment, Stretch } from './log-anchors.js'
import { nextCall, type PeriodTimes } from './periods.js'

/** How many open a number: enough that one of them is honest nearly always, few enough that they have little to choose from. */
export const OPENERS = 8
/** Of how many in a group fewer than one may lie, so that the honest alone make an entry final (`placeWeight`). */
const SHARE = 5
/** With hourly periods and the worst choice of seeds each time, a group has more liars than it reckons with less than once in a million years. */
const PERIODS_PER_BAD_GROUP = 1_000_000n * 8_766n * 2n ** BigInt(OPENERS)

/** How long after the voters of a period are fixed the openers say their numbers. */
export const DRAW_MS = 60_000
/** How many seeds in a row come before the first that draws groups. */
const WARM = 3
/** A chain has a number for each period of about a year. Then its member begins another. */
export const CHAIN = 8_784

const hash = (label: string, ...parts: Uint8Array[]): string => bytesToHex(sha256Sync(encodeCanonicalCbor([`chronolog/member-groups/${label}`, ...parts])))
const keyed = (label: string, seed: string, name: string): string => hash(label, hexToBytes(seed), utf8(name))

/** The number for the period before that of `number`. */
export const before = (number: string): string => hash('chain', hexToBytes(number))

/** What is known of a member's chain: its number for the period from `from` on. The first one it gave was for `first`. */
export interface Chain { readonly first: number; readonly from: number; readonly number: string }

/** Whether `number` is the one for `steps` periods after that in which `known` was. */
export function opens(known: string, number: string, steps: number): boolean {
  let at = number
  for (let i = 0; i < steps; i++) at = before(at)
  return at === known
}

/** This device's own number for the period from `from` on, in the chain that it began with the one from `first` on. Nothing of it has to be kept. */
export function ownNumber(signingSeed: Uint8Array, logId: string, { first, from }: Pick<Chain, 'first' | 'from'>, { periodMs }: PeriodTimes): string {
  let at = hash('secret', signingSeed, hexToBytes(logId), utf8(String(first)))
  for (let i = CHAIN - (from - first) / periodMs; i > 0; i--) at = before(at)
  return at
}

/** The numbers opened for the period from `from` on, on top of the seed `base`. `row`: how many seeds in a row came before. */
export interface Draw { readonly from: number; readonly base: string; readonly row: number; readonly opened: readonly (readonly [string, string])[] }
/** What the authority holds of it: each member's chain, and the draw that is on or was the last. */
export interface Draws { readonly chains: ReadonlyMap<string, Chain>; readonly draw: Draw | null }

const seedAfter = ({ base, opened }: Draw): string => nextSeed(base, opened)
/** The draw for the period from `from` on, where `last` is the latest that somebody opened a number for. */
function drawFor(last: Draw | null, from: number, { periodMs }: PeriodTimes): Draw {
  if (last?.from === from) return last
  return { from, base: last === null ? '0'.repeat(64) : seedAfter(last), row: last?.from === from - periodMs ? last.row + 1 : 0, opened: [] }
}
/** What the voters of the period from `from` on are drawn by, once its numbers are in; undefined: they decide together. */
export const seedOf = ({ draw }: Pick<Draws, 'draw'>, from: number): string | undefined => draw?.from === from && draw.row >= WARM ? seedAfter(draw) : undefined
/** Whether the voters of the period from `from` on may be drawn into groups, as far as `draws` say when they are fixed. */
export const mayDraw = (draws: Pick<Draws, 'draw'>, { from, signers, liars = 0 }: SignerSegment<string>, times: PeriodTimes): boolean => drawFor(draws.draw, from, times).row >= WARM && groupCount(signers.length, liars) > 1

/**
 * Who says a number for the period from `from` on, of those who vote before it. A chain begun after the last seed was known may have been
 * picked by it, and has to wait for the next one. Nobody does while there are too few for groups, or too few chains to draw from.
 */
export function openersAt({ chains, draw }: Draws, { signers, liars = 0 }: Pick<SignerSegment<string>, 'signers' | 'liars'>, from: number, times: PeriodTimes): readonly string[] {
  if (groupCount(signers.length, liars) === 1) return []
  const known = DRAWN.get(signers) ?? new Map<number, Drawn>(), had = known.get(from)
  if (had?.chains === chains && had.draw === draw) return had.openers
  const openers = drawOpeners({ chains, draw }, signers, from, times)
  DRAWN.set(signers, known.set(from, { chains, draw, openers }))
  return openers
}
type Drawn = Draws & { readonly openers: readonly string[] }
/** By the voters and the period: a session asks again and again. */
const DRAWN = new WeakMap<readonly string[], Map<number, Drawn>>()
function drawOpeners(draws: Draws, signers: readonly string[], from: number, times: PeriodTimes): readonly string[] {
  const able = signers.filter(who => (draws.chains.get(who)?.first ?? Number.POSITIVE_INFINITY) < from)
  return able.length < OPENERS ? [] : openersOf(drawFor(draws.draw, from, times).base, able)
}

/** When `opens` at `ms` is about which period: the one whose voters were just fixed, or, for a chain that begins, the first whose voters aren't. */
export function opensAt(times: PeriodTimes, ms: number): { readonly draws: number | null; readonly begins: number } {
  const { from: begins } = nextCall(times, ms), draws = begins - times.periodMs
  return { begins, draws: ms <= draws - times.noticeMs + DRAW_MS ? draws : null }
}

/** `draws` after `who` said `number` for the period from `from` on at `ms`, or why it can't. `voters`: those who vote then. */
export function afterOpening(draws: Draws, who: string, { from, number }: Pick<Chain, 'from' | 'number'>, voters: Pick<SignerSegment<string>, 'signers' | 'liars'>, ms: number, times: PeriodTimes): Draws | string {
  const at = opensAt(times, ms), known = draws.chains.get(who)
  if (from === at.begins) {
    if (known !== undefined && from <= known.first + CHAIN * times.periodMs) return 'its chain goes on'
    return { ...draws, chains: new Map([...draws.chains, [who, { first: from, from, number }]]) }
  }
  if (from !== at.draws) return 'the numbers of a period are said once its voters are fixed'
  if (known === undefined || !openersAt(draws, voters, from, times).includes(who)) return 'others are drawn to say theirs'
  if (from <= known.from || !opens(known.number, number, (from - known.from) / times.periodMs)) return 'it is not the next of its chain'
  const draw = drawFor(draws.draw, from, times)
  return { chains: new Map([...draws.chains, [who, { first: known.first, from, number }]]), draw: { ...draw, opened: [...draw.opened, [who, number] as const].sort(([a], [b]) => a < b ? -1 : 1) } }
}

/** Members in the order a seed puts them into. */
const inOrder = (label: string, seed: string, members: readonly string[]): readonly string[] =>
  members.map(m => [keyed(label, seed, m), m] as const).sort(([a], [b]) => a < b ? -1 : 1).map(([, m]) => m)

const openersOf = (seed: string, present: readonly string[]): readonly string[] => inOrder('opener', seed, present).slice(0, OPENERS)

/** The seed after `seed`: `opened` are the numbers that are in, by opener. With none it follows from the last one alone. */
export function nextSeed(seed: string, opened: Iterable<readonly [string, string]>): string {
  const parts = [...opened].sort(([a], [b]) => a < b ? -1 : 1).flatMap(([who, number]) => [utf8(who), hexToBytes(number)])
  return hash('seed', hexToBytes(seed), ...parts)
}

function choose(n: number, k: number): bigint {
  if (k < 0 || k > n) return 0n
  let c = 1n
  for (let i = 1; i <= Math.min(k, n - k); i++) c = c * BigInt(n - i + 1) / BigInt(i)
  return c
}

/** Whether `count` groups of `size`, drawn from `present` of whom `liars` lie, are all sound often enough. */
function sound(present: number, liars: number, size: number, count: number): boolean {
  const reckoned = Math.floor((size - 1) / SHARE), most = Math.min(liars, size)
  // The ways to draw a group with more liars than it reckons with
  let bad = 0n, i = Math.max(reckoned + 1, size - (present - liars))
  let ways = choose(liars, i) * choose(present - liars, size - i)
  for (; i <= most; i++) {
    bad += ways
    ways = ways * BigInt(liars - i) * BigInt(size - i) / (BigInt(i + 1) * BigInt(present - liars - size + i + 1))
  }
  return bad * BigInt(count) * PERIODS_PER_BAD_GROUP <= choose(present, size)
}

const COUNTS = new Map<string, number>()
/** Into how many groups `present` members are drawn when `liars` of them may lie. */
export function groupCount(present: number, liars: number): number {
  const of = `${present}/${liars}`, known = COUNTS.get(of) ?? countGroups(present, liars)
  if (COUNTS.size > 1_000) COUNTS.clear()
  COUNTS.set(of, known)
  return known
}
function countGroups(present: number, liars: number): number {
  const fits = (count: number): boolean => {
    const size = Math.floor(present / count)
    return size > SHARE && sound(present, liars, size, count) && (present % count === 0 || sound(present, liars, size + 1, count))
  }
  let low = 1, high = Math.max(1, Math.floor(present / (SHARE + 1)))
  while (low < high) {
    const mid = Math.ceil((low + high) / 2)
    if (fits(mid)) low = mid; else high = mid - 1
  }
  return low
}

/** The groups of the period that begins at `segment.from`. Each member present is in one, and each group reckons with less than a fifth of liars; one alone with all there may be. */
export function drawGroups(seed: string, segment: SignerSegment<string>): readonly SignerSegment<string>[] {
  const { from, signers, liars = 0, stopped = [] } = segment, count = groupCount(signers.length, liars)
  if (count === 1) return [segment]
  const row = inOrder('group', seed, signers)
  return Array.from({ length: count }, (_, g) => {
    const of = row.filter((_, i) => i % count === g).sort()
    const out = stopped.filter(m => of.includes(m))
    return { from, signers: of, liars: Math.floor((of.length - 1) / SHARE), ...out.length === 0 ? {} : { stopped: out } }
  })
}

/** Which of `count` groups decides about `topic`. */
export const groupOfTopic = (seed: string, topic: string, count: number): number => Number(BigInt('0x' + keyed('topic', seed, topic)) % BigInt(count))

/** The voters of one stretch of time as they are drawn: each group decides its own topics, and closes them. */
export interface Groups {
  readonly from: number
  readonly untilMs: number
  readonly all: readonly Stretch[]
  /** Who decides about `topic`. */
  of(topic: string): Stretch
}
/** All of them decide about every topic. */
export const oneGroup = (stretch: Stretch): Groups => ({ from: stretch.from, untilMs: stretch.untilMs, all: [stretch], of: () => stretch })

/** `drawn`: those that `seed` makes of them. */
export function groupsOf(stretch: Stretch, seed: string, drawn = drawGroups(seed, stretch.voters)): Groups {
  if (drawn.length === 1) return oneGroup(stretch)
  const all = drawn.map((voters, group) => ({ ...stretch, voters, group })), known = new Map<string, Stretch>()
  return {
    from: stretch.from, untilMs: stretch.untilMs, all,
    of: topic => { let of = known.get(topic); if (of === undefined) known.set(topic, of = all[groupOfTopic(seed, topic, all.length)]!); return of },
  }
}
