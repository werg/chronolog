/**
 * Members who are there are drawn into groups, and each topic is decided by one of them (chronolog-ledger, docs/specs/10-MEMBER-CONSENSUS.md
 * section 6). While there are few there is one group: everybody. What draws them is in member-draw.ts.
 */
import type { SignerSegment, Stretch } from './log-anchors.js'
import { keyed } from './member-draw.js'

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

/** Several groups: the seed that drew them says which one decides about a topic. */
export function groupsOf(stretch: Omit<Stretch, 'voters'>, seed: string, drawn: readonly SignerSegment<string>[]): Groups {
  if (drawn.length === 1) return oneGroup({ ...stretch, voters: drawn[0]! })
  const all = drawn.map((voters, group) => ({ ...stretch, voters, group })), known = new Map<string, Stretch>()
  return {
    from: stretch.from, untilMs: stretch.untilMs, all,
    of: topic => { let of = known.get(topic); if (of === undefined) known.set(topic, of = all[groupOfTopic(seed, topic, all.length)]!); return of },
  }
}
