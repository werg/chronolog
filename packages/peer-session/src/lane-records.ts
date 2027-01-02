/**
 * What a domain with an order of its own is told by: its segments, and what was decided there. Every session goes by
 * it; the code that decides (log-session-lane.ts) comes with the first order.
 */
import { bytesToHex, NO_STEP, sha256Sync, type StepName } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'
import type { FinalitySegment } from './authority-registers.js'
import { laneOfPolicy } from './domain-records.js'
import type { DomainDecisions } from './log-anchors.js'
import type { OrderingLane } from './log-session-types.js'
import type { SequenceConflict, SequenceWait } from './sequence-runtime.js'
import type { SequenceBatch, SequenceChain, SequencePolicy } from './settled-sequence.js'

/** Whether the chain only waits for its next certificate. One that names an unknown step may be a forgery, and holds nobody up. */
export const awaitsBatch = (waiting: SequenceWait | null): boolean => waiting?.kind === 'certificate' || waiting?.kind === 'step'
/** Where a batch stands: of two at one place, one is a lie. */
export const batchPlace = (domain: string, { step, height }: Pick<SequenceBatch, 'step' | 'height'>): string => `${stepPlace(domain, step)}${height}`
export const stepPlace = (domain: string, step: StepName): string => `${domain}\0${step.hash}\0`

/** A segment of a domain's finality, by the name that its batches bear. */
export interface BindingAt extends FinalitySegment { readonly step: StepName; readonly after?: string }

/**
 * The segments by what their batches name. A step has its own name. Where the place itself decided who orders it, that entry gives one: with it the first batch of whoever
 * orders now says where it goes on, and no batch under either counts as one of the other, as after a step. Its number is that of the step before it, as the signers took none, and 1 before their first: 0 is the genesis's own name and nothing else's.
 */
export function namedBindings(segments: readonly FinalitySegment[]): readonly BindingAt[] {
  let before = NO_STEP
  return segments.map(s => {
    before = 'step' in s.by ? s.by.step : { number: Math.max(1, before.number), hash: bytesToHex(sha256Sync(encodeKernelCbor(['chronolog/decided-order/v1', s.by.decided]))) }
    return { ...s, step: before }
  })
}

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
export function laneSegments(segments: readonly FinalitySegment[]): readonly LaneSegment[] {
  const bindings = namedBindings(segments)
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
