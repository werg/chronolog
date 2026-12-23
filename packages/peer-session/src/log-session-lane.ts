/**
 * A log session's domains on the `settled-sequence` lane (docs/SOVEREIGN_DOMAINS.md §2, §7).
 *
 * A domain's history is a list of lane segments the authority domain states: stretches in authored
 * order, final under anchor statements, and stretches certified batch by batch. `decide` composes
 * one record of them: the final facts in the order they fold (`order`), those refused, and the author
 * time everything is decided through. A domain that was never on the lane has no record here, and
 * nothing of this module runs for it.
 */
import { NO_STEP, type StepName } from '@chronolog/canonical'
import { compareAuthored } from './log-entries.js'
import { SEQUENCE_PROGRAM } from './finality-sequence.js'
import { laneOfPolicy } from './domain-records.js'
import type { DomainDecisions, FactDecision, HeldFact } from './log-anchors.js'
import type { FinalityVerifierReport } from './finality-runtime.js'
import type { ResolveRegistry } from './log-session-finality.js'
import type { OrderingLane, VerifierBinding } from './log-session-types.js'
import { sequenceProfile } from './program-registry.js'
import { SequenceRuntime, sequenceBindingRef, type SequenceBinding, type SequenceConflict, type SequenceProgram, type SequenceRecord, type SequenceWait, type HeldSince, type SettledBatch, type Since } from './sequence-runtime.js'
import { isSequencePolicy, sequenceGenesis, type SequenceCertificate, type SequenceChain, type SequencePolicy } from './settled-sequence.js'

export interface BindingAt { readonly from: number; readonly verifier: VerifierBinding; readonly step: StepName }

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

/** Where a checkpoint of a domain that has been on the lane stands (`LogCheckpointHeader.sequence`). */
export interface CheckpointSequence {
  readonly height: number
  readonly head: string
  /** Null before the first batch. */
  readonly atMs: number | null
  readonly authorityMs: number | null
  readonly floorMs: number | null
  /** The number of the key its last batch with a state wrote under (`BatchState.key`). */
  readonly stateKey: number
  /** The binding that judged the batch at that height (`sequenceBindingRef`); null before the first. */
  readonly bindingRef: string | null
  /** The bindings' position the fold reached: the latest author time it folded. */
  readonly positionMs: number
  /** The ids, every alias, of facts settled at or before the height and dated after `throughMs`; ascending. */
  readonly settled: readonly string[]
}

/** The most ids a checkpoint names (`CheckpointSequence.settled`): past it, the next cut publishes. */
export const MAX_CHECKPOINT_SETTLED = 65_536

const HASH = /^[0-9a-f]{64}$/u
const time = (t: unknown): boolean => t === null || (typeof t === 'number' && Number.isSafeInteger(t))

/** Whether `s` is a well-formed checkpoint position on the lane. */
export function validCheckpointSequence(s: unknown): s is CheckpointSequence {
  if (s === null || typeof s !== 'object') return false
  const c = s as CheckpointSequence
  return Number.isSafeInteger(c.height) && c.height >= 0 && typeof c.head === 'string' && HASH.test(c.head) &&
    time(c.atMs) && time(c.authorityMs) && time(c.floorMs) && (c.height === 0) === (c.atMs === null) && (c.atMs === null) === (c.authorityMs === null) && Number.isSafeInteger(c.stateKey) && c.stateKey >= 0 &&
    (c.bindingRef === null || HASH.test(c.bindingRef)) && Number.isSafeInteger(c.positionMs) &&
    Array.isArray(c.settled) && c.settled.length <= MAX_CHECKPOINT_SETTLED && c.settled.every((id, i) => typeof id === 'string' && HASH.test(id) && (i === 0 || c.settled[i - 1]! < id))
}

const orNull = (t: number): number | null => Number.isFinite(t) ? t : null
const orNever = (t: number | null): number => t ?? Number.NEGATIVE_INFINITY

export function checkpointChain(s: CheckpointSequence): SequenceChain {
  return { height: s.height, head: s.head, atMs: orNever(s.atMs), authorityMs: orNever(s.authorityMs), floorMs: orNever(s.floorMs), stateKey: s.stateKey }
}

/** A domain's decisions on its lanes. */
export interface LaneRecord extends DomainDecisions {
  /** Every final fact past the base, in the order it folds. */
  readonly order: readonly string[]
  /** For each of them the position its topics' bindings are read at: the authority cut of its batch, or its author time where it settled in authored order. */
  readonly cuts: readonly number[]
  readonly chain: SequenceChain
  /** Why the chain does not advance now; null while the domain is in authored order. */
  readonly waiting: SequenceWait | null
  readonly conflicts: readonly SequenceConflict[]
  /** The policy that certifies the next height; null while the domain is in authored order. */
  readonly policy: SequencePolicy | null
  /** The position of that policy's binding (what its committee's votes name). */
  readonly epoch: number | null
  /** The log's last step at that position (`SequenceBinding.step`). */
  readonly step: StepName
  /** Whether a batch under that step settled here (`SequenceRecord.begun`). */
  readonly begun: boolean
}

export interface LaneInput {
  readonly segments: readonly LaneSegment[]
  readonly held: readonly HeldFact[]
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
  readonly base?: { readonly throughMs: number; readonly sequence?: CheckpointSequence }
  /** Decide one authored-order segment over the facts dated in it. */
  readonly authored: (segment: LaneSegment, held: readonly HeldFact[]) => DomainDecisions | null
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
      return isSequencePolicy(policy) ? [{ from: b.from, policy, program: this.#programFor(verifier, policy, resolve(verifier, b.from)), step: b.step }] : []
    })
  }

  /** Start `domain` at a checkpoint: heights go on from its position. With none, from the domain's first height. */
  startAt(domain: string, sequence: CheckpointSequence | null, since?: Since): void {
    this.runtime.startAt(domain, sequence === null ? { chain: sequenceGenesis(this.#options.logId, domain), settled: [], bindingRef: null }
      : { chain: checkpointChain(sequence), settled: sequence.settled, bindingRef: sequence.bindingRef, ...(since !== undefined ? { since } : {}) })
    this.#records.delete(domain)
  }

  /** Decide `domain` over its lane segments, in order: each only once the one before it is decided whole. */
  decide(domain: string, input: LaneInput): LaneRecord {
    const decisions = new Map<string, FactDecision>()
    const order: string[] = [], cuts: number[] = []
    const base = input.base
    let through: number | null = base?.throughMs ?? null
    let last: SequenceRecord | null = null
    const certifying = new Map(input.segments.map(s => [s, this.bindings([s], input.resolve)] as const))
    const standing = new Set([...certifying.values()].flat().map(sequenceBindingRef))
    let waitingOn: readonly string[] = []
    let taken = 0
    const before = input.genesisMs ?? Number.NEGATIVE_INFINITY
    const settledInBase = new Set(base?.sequence?.settled ?? [])
    const held = input.held.filter(f => {
      if (f.t < before) { decisions.set(f.id, 'refused'); return false }
      return !f.aliases.some(id => settledInBase.has(id))
    })
    for (const segment of input.segments) {
      if (base !== undefined && segment.until <= base.throughMs) continue
      // A rotation applies only once the authority domain is final behind it (§7)
      if (Number.isFinite(segment.from) && segment.from - 1 > input.ceiling) break
      last = null
      if (segment.lane === 'authored-order') {
        const inside = held.filter(f => f.t >= segment.from && f.t <= segment.until)
        const decided = input.authored(segment, inside)
        const cut = decided?.finalThroughMs ?? null
        const final: HeldFact[] = []
        for (const f of inside) {
          const d = decided?.decisions.get(f.id)
          if (d !== undefined) decisions.set(f.id, d)
          if (d === 'accepted' && cut !== null && f.t <= cut) final.push(f)
        }
        for (const f of final.sort(compareAuthored)) { order.push(f.id); cuts.push(f.t) }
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
      decisions, finalThroughMs: through, waitingOn, order, cuts, chain: this.runtime.position(domain).chain,
      waiting: last?.waiting ?? null, conflicts: last?.conflicts ?? [], policy: last?.active?.policy ?? null, epoch: last?.active?.from ?? null, step: last?.active?.step ?? NO_STEP, begun: last?.begun ?? true,
    }
    this.#records.set(domain, record)
    return record
  }

  /** What a checkpoint of `domain` records of its position, over the ids settled and dated after `throughMs`; null past the bound. */
  checkpoint(domain: string, positionMs: number, settled: readonly string[]): CheckpointSequence | null {
    if (settled.length > MAX_CHECKPOINT_SETTLED) return null
    const { chain, bindingRef } = this.runtime.position(domain)
    return {
      height: chain.height, head: chain.head, atMs: orNull(chain.atMs), authorityMs: orNull(chain.authorityMs), floorMs: orNull(chain.floorMs), stateKey: chain.stateKey,
      bindingRef, positionMs, settled: [...new Set(settled)].sort(),
    }
  }
}

export type { SequenceCertificate, SettledBatch }
