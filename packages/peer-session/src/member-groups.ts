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
 * **Nothing that somebody can pick gets them anywhere,** also where all openers lie and so know the next seed long before the others:
 *
 * - It draws *people* and not keys (`SignerSegment.people`). Anybody can make a key that a seed they know puts first.
 * - A chain takes part only `AGED` periods after it began. So those who know a seed can't begin one with numbers that suit them, unless all openers lie that often in a row.
 * - Each person's own hash says which group they are in, whoever else is there. If they were counted off, those who stay away would move all others.
 * - A seed draws groups only once `AGED` before it were drawn in a row. The first in a row begins from a seed that everybody has known for long, so many more say a number for it.
 *
 * Until then, whenever nobody opens a number, and while there are too few for two groups, all decide together, which is never less safe.
 *
 * Integers only, so that every replica draws the same.
 */
import { bytesToHex, encodeCanonicalCbor, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { groupCount, SHARE } from './group-size.js'
import type { SignerSegment, Stretch } from './log-anchors.js'
import { nextCall, type PeriodTimes } from './periods.js'

/** How many open a number: enough that one of them is honest nearly always, few enough that they have little to choose from. */
export const OPENERS = 8

/** How long after the voters of a period are fixed the openers say their numbers. */
export const DRAW_MS = 60_000
/** How many periods a chain is there before it takes part, and how many seeds in a row come before the first that draws groups. */
export const AGED = 3
/** How many open a number in the first period of a row. */
export const FIRST_OPENERS = 64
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
export const seedOf = ({ draw }: Pick<Draws, 'draw'>, from: number): string | undefined => draw?.from === from && draw.row >= AGED ? seedAfter(draw) : undefined
/** Whether the voters of the period from `from` on may be drawn into groups, as far as `draws` say when they are fixed. */
export const mayDraw = (draws: Pick<Draws, 'draw'>, { from, signers, liars = 0 }: SignerSegment<string>, times: PeriodTimes): boolean => drawFor(draws.draw, from, times).row >= AGED && groupCount(signers.length, liars) > 1

type Voters = Pick<SignerSegment<string>, 'signers' | 'people' | 'liars'>
/** Who says a number for the period from `from` on, of those who vote before it. Nobody does while there are too few for groups, or too few chains to draw from. */
export function openersAt({ chains, draw }: Draws, voters: Voters, from: number, times: PeriodTimes): readonly string[] {
  const { signers, liars = 0 } = voters
  if (groupCount(signers.length, liars) === 1) return []
  const known = DRAWN.get(signers) ?? new Map<number, Drawn>(), had = known.get(from)
  if (had?.chains === chains && had.draw === draw) return had.openers
  const openers = drawOpeners({ chains, draw }, voters, from, times)
  DRAWN.set(signers, known.set(from, { chains, draw, openers }))
  return openers
}
type Drawn = Draws & { readonly openers: readonly string[] }
/** By the voters and the period: a session asks again and again. */
const DRAWN = new WeakMap<readonly string[], Map<number, Drawn>>()
function drawOpeners(draws: Draws, voters: Voters, from: number, times: PeriodTimes): readonly string[] {
  const able = voters.signers.map((key, i) => ({ key, person: personOf(voters, i) })).filter(({ key }) => (draws.chains.get(key)?.first ?? Number.POSITIVE_INFINITY) + AGED * times.periodMs <= from)
  const { base, row } = drawFor(draws.draw, from, times)
  return able.length < OPENERS ? [] : able.map(({ key, person }) => [keyed('opener', base, person), key] as const).sort(([a], [b]) => a < b ? -1 : 1).slice(0, row === 0 ? FIRST_OPENERS : OPENERS).map(([, key]) => key)
}
const personOf = ({ signers, people }: Voters, i: number): string => people?.[i] ?? signers[i]!

/** When `opens` at `ms` is about which period: the one whose voters were just fixed, or, for a chain that begins, the first whose voters aren't. */
export function opensAt(times: PeriodTimes, ms: number): { readonly draws: number | null; readonly begins: number } {
  const { from: begins } = nextCall(times, ms), draws = begins - times.periodMs
  return { begins, draws: ms <= draws - times.noticeMs + DRAW_MS ? draws : null }
}

/** `draws` after `who` said `number` for the period from `from` on at `ms`, or why it can't. `voters`: those who vote then. */
export function afterOpening(draws: Draws, who: string, { from, number }: Pick<Chain, 'from' | 'number'>, voters: Voters, ms: number, times: PeriodTimes): Draws | string {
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

/** The seed after `seed`: `opened` are the numbers that are in, by opener. With none it follows from the last one alone. */
export function nextSeed(seed: string, opened: Iterable<readonly [string, string]>): string {
  const parts = [...opened].sort(([a], [b]) => a < b ? -1 : 1).flatMap(([who, number]) => [utf8(who), hexToBytes(number)])
  return hash('seed', hexToBytes(seed), ...parts)
}

/** Which of `count` groups the hash of `name` falls into. */
const fallsInto = (label: string, seed: string, name: string, count: number): number => Number(BigInt('0x' + keyed(label, seed, name)) % BigInt(count))

/** The groups of the period that begins at `segment.from`. Each member present is in one, and each group reckons with less than a fifth of liars; one alone with all there may be. */
export function drawGroups(seed: string, segment: SignerSegment<string>): readonly SignerSegment<string>[] {
  const { from, signers, liars = 0, stopped = [] } = segment, count = groupCount(signers.length, liars)
  if (count === 1) return [segment]
  const groups = Array.from({ length: count }, (): string[] => [])
  signers.forEach((key, i) => { groups[fallsInto('group', seed, personOf(segment, i), count)]!.push(key) })
  return groups.map(of => {
    const out = stopped.filter(m => of.includes(m))
    return { from, signers: of.sort(), liars: Math.max(0, Math.floor((of.length - 1) / SHARE)), ...out.length === 0 ? {} : { stopped: out } }
  })
}

/** Which of `count` groups decides about `topic`. */
export const groupOfTopic = (seed: string, topic: string, count: number): number => fallsInto('topic', seed, topic, count)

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
