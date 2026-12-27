/**
 * A log session's domains on the `settled-sequence` lane (docs/SOVEREIGN_DOMAINS.md §2, §7).
 *
 * A domain's history is a list of lane segments the authority domain states: stretches in authored
 * order, final by votes, and stretches certified batch by batch. `decide` composes
 * one record of them: the final facts in the order they fold (`order`), those refused, and the author
 * time everything is decided through. A domain that was never on the lane has no record here, and
 * nothing of this module runs for it.
 */
import { type PrincipalId, NO_STEP, type StepName } from '@chronolog/canonical'
import { compareAuthored } from './log-entries.js'
import { SEQUENCE_PROGRAM } from './finality-sequence.js'
import { laneOfPolicy } from './domain-records.js'
import type { VerifierHeldFact } from './finality-call.js'
import type { DomainDecisions, FactDecision } from './log-anchors.js'
import type { ChainRow, LogRows } from './log-rows.js'
import type { FinalityVerifierReport } from './finality-runtime.js'
import type { ResolveRegistry } from './log-session-finality.js'
import type { OrderingLane, VerifierBinding } from './log-session-types.js'
import { sequenceProfile } from './program-registry.js'
import { SequenceRuntime, sequenceBindingRef, type SequenceBinding, type SequenceConflict, type SequenceProgram, type SequenceRecord, type SequenceWait, type HeldSince, type SettledBatch, type Since } from './sequence-runtime.js'
import { isSequencePolicy, sequenceGenesis, type SequenceBatch, type SequenceCertificate, type SequenceChain, type SequencePolicy } from './settled-sequence.js'

/** Whether the chain only waits for its next certificate. One that names an unknown step may be a forgery, and holds nobody up. */
export const awaitsBatch = (waiting: SequenceWait | null): boolean => waiting?.kind === 'certificate' || waiting?.kind === 'step'
/** Where a batch stands: of two at one place, one is a lie. */
export const batchPlace = (domain: string, { step, height }: Pick<SequenceBatch, 'step' | 'height'>): string => `${stepPlace(domain, step)}${height}`
export const stepPlace = (domain: string, step: StepName): string => `${domain}\0${step.hash}\0`

export interface BindingAt { readonly from: number; readonly verifier: VerifierBinding; readonly step: StepName; readonly rulesMs?: number }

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

export interface LaneInput {
  readonly segments: readonly LaneSegment[]
  readonly held: readonly VerifierHeldFact[]
  /** The authority domain's final cut. */
  readonly ceiling: number
  /** A fact dated before it is refused. */
  readonly genesisMs?: number
  readonly resolve: ResolveRegistry
  readonly isVoid: (id: string) => boolean
  /** Whether this device certifies batches under `policy`. */
  readonly certifies?: (policy: SequencePolicy) => boolean
  /** Whether this device may give up by itself a batch it settled (`SequenceInput.mayGiveUp`). */
  readonly mayGiveUp?: (batch: HeldSince) => boolean
  readonly base?: { readonly throughMs: number; readonly log: Pick<LogRows, 'settled'> }
  /** Decide one authored-order segment over the facts dated in it. */
  readonly authored: (segment: LaneSegment, held: readonly VerifierHeldFact[]) => DomainDecisions | null
}

export interface SessionLanesOptions {
  readonly logId: string
  readonly loadBody: (ref: string) => Promise<Uint8Array>
  readonly onReady: (domain: string) => void
  readonly onReport?: (r: FinalityVerifierReport) => void
  readonly onSettled?: (domain: string, batch: SettledBatch) => void
  readonly onGivenUp?: (domain: string, batches: readonly SettledBatch[]) => void
  readonly onStartOver?: (domain: string) => void
  readonly since?: () => Since
}

export class SessionLanes {
  readonly runtime: SequenceRuntime
  readonly #options: SessionLanesOptions
  readonly #programs = new Map<string, SequenceProgram>()
  readonly #records = new Map<string, LaneRecord>()

  constructor(options: SessionLanesOptions) {
    this.#options = options
    this.runtime = new SequenceRuntime({
      logId: options.logId, onReady: options.onReady,
      ...(options.onReport !== undefined ? { onReport: options.onReport } : {}),
      ...(options.onSettled !== undefined ? { onSettled: options.onSettled } : {}),
      ...(options.onGivenUp !== undefined ? { onGivenUp: options.onGivenUp } : {}),
      ...(options.onStartOver !== undefined ? { onStartOver: options.onStartOver } : {}),
      ...(options.since !== undefined ? { since: options.since } : {}),
    })
  }

  /** The last record of `domain`; undefined for one never on the lane. */
  record(domain: string): LaneRecord | undefined { return this.#records.get(domain) }

  /** The program a binding's verifier name stands for where the binding starts. */
  #programFor(name: string, policy: SequencePolicy, entry: ReturnType<ResolveRegistry>): SequenceProgram {
    const fits = entry?.registry === 'finality' && entry.profile === sequenceProfile(policy.kind)
    if (fits && entry.ref === SEQUENCE_PROGRAM.ref) return SEQUENCE_PROGRAM
    const ref = entry?.ref ?? `registry:${name}`
    const key = `${name}\0${ref}\0${fits}`
    let program = this.#programs.get(key)
    if (program === undefined) {
      const refusal = entry === undefined ? `REGISTRY_NAME_UNKNOWN: ${name}` : fits ? null : `FINALITY_PROFILE_UNSUPPORTED: ${name} (${entry.registry}, ${entry.profile})`
      program = { name, ref, load: refusal === null ? () => this.#options.loadBody(ref) : async () => { throw new Error(refusal) } }
      this.#programs.set(key, program)
    }
    return program
  }

  /** The certifying bindings of `segments`, the program of each resolved where it starts. */
  bindings(segments: readonly LaneSegment[], resolve: ResolveRegistry): readonly SequenceBinding[] {
    return segments.flatMap(s => s.lane === 'settled-sequence' ? this.#certifying(s, resolve) : [])
  }

  #certifying(segment: LaneSegment, resolve: ResolveRegistry): readonly SequenceBinding[] {
    return segment.bindings.flatMap(b => {
      const { verifier, policy } = b.verifier
      return isSequencePolicy(policy) ? [{ from: b.from, policy, ...(b.rulesMs === undefined ? {} : { rulesMs: b.rulesMs }), program: this.#programFor(verifier, policy, resolve(verifier, b.from)), step: b.step }] : []
    })
  }

  /** Start `domain` where a state's chain stands: heights go on from there. With none, from the domain's first height. */
  startAt(domain: string, from: (Pick<LogRows, 'settled'> & { readonly chain: ChainRow; readonly since?: Since }) | null): void {
    if (from === null) this.runtime.startAt(domain, { chain: sequenceGenesis(this.#options.logId, domain), settled: [], bindingRef: null })
    else {
      const { binding, throughMs: _, ...chain } = from.chain
      this.runtime.startAt(domain, { chain, settled: [...from.settled.keys()], bindingRef: binding, ...(from.since !== undefined ? { since: from.since } : {}) })
    }
    this.#records.delete(domain)
  }

  /** Hold nothing of `domain` any more: it is read again from an earlier place. */
  forget(domain: string): void { this.runtime.forget(domain); this.#records.delete(domain) }

  /** Decide `domain` over its lane segments, in order: each only once the one before it is decided whole. */
  decide(domain: string, input: LaneInput): LaneRecord {
    const decisions = new Map<string, FactDecision>()
    const order: string[] = [], cuts: number[] = [], times: number[] = [], floors: (number | null)[] = []
    const base = input.base
    let through: number | null = base?.throughMs ?? null
    let last: SequenceRecord | null = null
    const certifying = new Map(input.segments.map(s => [s, this.bindings([s], input.resolve)] as const))
    const standing = new Set([...certifying.values()].flat().map(sequenceBindingRef))
    let waitingOn: readonly PrincipalId[] = []
    let taken = 0
    const before = input.genesisMs ?? Number.NEGATIVE_INFINITY
    for (const f of input.held) if (f.t < before) decisions.set(f.id, 'refused')
    const held = input.held.filter(f => f.t >= before)
    for (const segment of input.segments) {
      if (base !== undefined && segment.until <= base.throughMs) continue
      // A rotation applies only once the authority domain is final behind it (§7)
      if (Number.isFinite(segment.from) && segment.from - 1 > input.ceiling) break
      last = null
      if (segment.lane === 'authored-order') {
        // Those a batch of the lane before settled, whatever their date, are done
        const inside = held.filter(f => f.t >= segment.from && f.t <= segment.until && base?.log.settled.has(f.id) !== true && decisions.get(f.id) !== 'accepted')
        const decided = input.authored(segment, inside)
        const cut = decided?.finalThroughMs ?? null
        const final: VerifierHeldFact[] = []
        for (const f of inside) {
          const d = decided?.decisions.get(f.id)
          if (d !== undefined) decisions.set(f.id, d)
          if (d === 'accepted' && cut !== null && f.t <= cut) final.push(f)
        }
        for (const f of final.sort(compareAuthored)) { order.push(f.id); cuts.push(f.t); times.push(f.t); floors.push(null) }
        waitingOn = decided?.waitingOn ?? []
        if (cut !== null) through = Math.max(through ?? cut, Math.min(cut, segment.until))
        if (cut === null || cut < segment.until) break
      } else {
        const record = this.runtime.evaluate(domain, { segment: { from: segment.from, until: segment.until, bindings: certifying.get(segment)! }, held, ceiling: input.ceiling, isVoid: input.isVoid, standing, ...(input.certifies !== undefined ? { certifies: input.certifies } : {}), ...(input.mayGiveUp !== undefined ? { mayGiveUp: input.mayGiveUp } : {}) })
        // It went back, maybe into an earlier segment
        if (record.wentBack === true) return this.decide(domain, input)
        const end = record.ends.get(segment.until)
        const settled = record.order.slice(taken, end)
        cuts.push(...record.cuts.slice(taken, end))
        times.push(...record.times.slice(taken, end))
        floors.push(...record.floors.slice(taken, end))
        taken = end ?? record.order.length
        order.push(...settled)
        for (const id of settled) decisions.set(id, 'accepted')
        for (const f of held) if (record.refused.has(f.id)) decisions.set(f.id, 'refused')
        waitingOn = []
        // Every fact dated before the floor is decided, and none before it comes in any more. Never past
        // the authority cut the batches name: whoever starts there must be able to check who may write
        const reached = end !== undefined ? segment.until : Math.min(record.chain.floorMs - 1, record.chain.authorityMs, segment.until)
        if (Number.isFinite(reached)) through = Math.max(through ?? reached, reached)
        last = record
        if (end === undefined) break
      }
    }
    const record: LaneRecord = {
      decisions, finalThroughMs: through, waitingOn, order, cuts, times, floors, chain: this.runtime.position(domain).chain,
      waiting: last?.waiting ?? null, conflicts: last?.conflicts ?? [], policy: last?.active?.policy ?? null, rulesMs: last?.active?.rulesMs ?? last?.active?.policy.windowMs ?? 0, epoch: last?.active?.from ?? null, step: last?.active?.step ?? NO_STEP, begun: last?.begun ?? true,
    }
    this.#records.set(domain, record)
    return record
  }

  /** Where the chain of `domain` stands, for its state (log-rows.ts); null before its first batch. */
  chainRow(domain: string): ChainRow | null {
    const { chain, bindingRef } = this.runtime.position(domain), record = this.record(domain)
    return chain.height === 0 || bindingRef === null || record === undefined ? null : { ...chain, binding: bindingRef, throughMs: record.waiting === null ? null : record.finalThroughMs }
  }
}

export type { SequenceCertificate, SettledBatch }
