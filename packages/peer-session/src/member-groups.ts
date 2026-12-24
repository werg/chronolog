/**
 * Members present are drawn into groups, and each topic is decided by one of them (chronolog-ledger, docs/specs/10-MEMBER-CONSENSUS.md
 * section 6). While there are few there is one group: everybody. What draws them is in member-draw.ts.
 */
import { hexToBytes, utf8 } from '@chronolog/canonical'
import { groupCount, SHARE } from './group-size.js'
import type { SignerSegment, Stretch } from './log-anchors.js'
import { before, CHAIN, hash, keyed, personOf, type Chain } from './member-draw.js'
import type { PeriodTimes } from './periods.js'

/** This device's own number for the period from `from` on, in the chain that it began with the one from `first` on. Nothing of it has to be kept. */
export function ownNumber(signingSeed: Uint8Array, logId: string, { first, from }: Pick<Chain, 'first' | 'from'>, { periodMs }: PeriodTimes): string {
  let at = hash('secret', signingSeed, hexToBytes(logId), utf8(String(first)))
  for (let i = CHAIN - (from - first) / periodMs; i > 0; i--) at = before(at)
  return at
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
