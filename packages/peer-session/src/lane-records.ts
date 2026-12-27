/**
 * What a domain with an order of its own is told by: its segments, and what was decided there. Every session goes by
 * it; the code that decides (log-session-lane.ts) comes with the first order.
 */
import type { StepName } from '@chronolog/canonical'
import { laneOfPolicy } from './domain-records.js'
import type { DomainDecisions } from './log-anchors.js'
import type { OrderingLane, VerifierBinding } from './log-session-types.js'
import type { SequenceConflict, SequenceWait } from './sequence-runtime.js'
import type { SequenceBatch, SequenceChain, SequencePolicy } from './settled-sequence.js'

/** Whether the chain only waits for its next certificate. One that names an unknown step may be a forgery, and holds nobody up. */
export const awaitsBatch = (waiting: SequenceWait | null): boolean => waiting?.kind === 'certificate' || waiting?.kind === 'step'
/** Where a batch stands: of two at one place, one is a lie. */
export const batchPlace = (domain: string, { step, height }: Pick<SequenceBatch, 'step' | 'height'>): string => `${stepPlace(domain, step)}${height}`
export const stepPlace = (domain: string, step: StepName): string => `${domain}\0${step.hash}\0`

export interface BindingAt { readonly from: number; readonly verifier: VerifierBinding; readonly step: StepName; readonly rulesMs?: number; readonly after?: string }

/** One stretch of a domain's history on one lane, in the authority domain's positions. */
export interface LaneSegment {
  readonly lane: OrderingLane
  /** Its first author time (-Infinity for the first segment). */
  readonly from: number
  /** Its last author time (+Infinity for the latest). */
  readonly until: number
  readonly bindings: readonly BindingAt[]
}

/** A domain's segments, from its finality register; neighbours on one lane are one segment. */
export function laneSegments(bindings: readonly BindingAt[]): readonly LaneSegment[] {
  const lanes = bindings.map(b => ({ from: b.from, lane: laneOfPolicy(b.verifier.policy) }))
  const starts = lanes.filter((l, i) => i === 0 || lanes[i - 1]!.lane !== l.lane)
  return starts.map(({ lane, from }, i) => {
    const until = i + 1 < starts.length ? starts[i + 1]!.from - 1 : Number.POSITIVE_INFINITY
    return { lane, from: i === 0 ? Number.NEGATIVE_INFINITY : from, until, bindings: bindings.filter(b => (i === 0 || b.from >= from) && b.from <= until) }
  })
}

/** Up to when every date is decided once the entry at this place of the order is folded. */
export const reachedBy = ({ floors, cuts }: Pick<LaneRecord, 'floors' | 'cuts'>, place: number): number => Math.min(floors[place]! - 1, cuts[place]!)

/** A domain's decisions on its lanes. */
export interface LaneRecord extends DomainDecisions {
  /** Every final fact past the base, in the order it folds. */
  readonly order: readonly string[]
  /** For each of them the position its topics' bindings are read at: the authority cut of its batch, or its author time where it settled in authored order. */
  readonly cuts: readonly number[]
  /** Of each, its batch's time; its own where no batch settled it. */
  readonly times: readonly number[]
  /** For each of them the floor of its batch; null where it settled in authored order. */
  readonly floors: readonly (number | null)[]
  readonly chain: SequenceChain
  /** Why the chain does not advance now; null while the domain is in authored order. */
  readonly waiting: SequenceWait | null
  readonly conflicts: readonly SequenceConflict[]
  /** The policy that certifies the next height; null while the domain is in authored order. */
  readonly policy: SequencePolicy | null
  /** How far behind its own time that batch's rules can be (`TopicSettings.rulesMs`). */
  readonly rulesMs: number
  /** The position of that policy's binding (what its committee's votes name). */
  readonly epoch: number | null
  /** The log's last step at that position (`SequenceBinding.step`). */
  readonly step: StepName
  /** Whether a batch under that step settled here (`SequenceRecord.begun`). */
  readonly begun: boolean
}
