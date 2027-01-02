/**
 * The rules of a log where somebody orders them (docs/ONE_TREE.md, "Who orders the rules"): their batches settle one after the
 * other, and each says from when on its changes count and who judges the next one. The replacement of an orderer needs no batch.
 * A step of the log's signers names the batch it goes on from, and is judged by the rules as they were after that one, whatever was placed since.
 */
import { sameStep, type StepName, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { LogEntry } from '@chronolog/kernel'
import { GENESIS_POSITION } from './domain-records.js'
import { assertionOf } from './authority-fold.js'
import { registryAt } from './authority-names.js'
import type { AuthorityRegisters } from './authority-registers.js'
import type { AuthorityCheck } from './authority-sources.js'
import { compareAuthored } from './log-entries.js'
import { LogAuthorityView } from './log-authority-view.js'
import { namedBindings, type LaneRecord, type LaneSegment } from './lane-records.js'
import { SessionLanes, type LaneInput } from './log-session-lane.js'
import { NO_LOG_ROWS } from './log-rows.js'
import type { DomainLogGenesis } from './log-session-types.js'
import { sequenceBindingRef, type SequenceBinding, type SettledBatch } from './sequence-runtime.js'
import { sequenceGenesisHead, type SequenceCertificate } from './settled-sequence.js'

/** A step that replaces whoever ordered: what made it, in order, and the rules after it. */
interface Replacement { readonly afterMs: number; readonly entries: readonly LogEntry[]; readonly registers: AuthorityRegisters; readonly step: StepName }
/** What asks for one, with every word on it, and the batch that it names. */
interface Asked { readonly afterMs: number; readonly head: string; readonly entries: readonly LogEntry[] }

/** The batch that `entry` asks to go on from in the place of whoever orders the rules. */
const asksFrom = (entry: LogEntry): readonly [atMs: number, head: string] | null => {
  for (const s of entry.says) {
    const a = s.relation === 'signers_ask' ? assertionOf(s) : null
    if (a?.relation !== 'signers_ask') continue
    for (const c of a.changes) if ('goesOn' in c && c.goesOn[AUTHORITY_DOMAIN] !== undefined) return [c.goesOn[AUTHORITY_DOMAIN][0], c.goesOn[AUTHORITY_DOMAIN][1][0] ?? '']
  }
  return null
}

export class OrderedRules {
  readonly #view: LogAuthorityView
  readonly #lanes: SessionLanes
  readonly #genesisHead: string
  /** Each batch placed since the view's start, by its time, with the step it was made under. */
  #placed: { readonly atMs: number; readonly step: StepName }[] = []
  #asked: readonly Asked[] = []

  /** The view and the chain start from another state. */
  startOver(): void { this.#placed = [] }

  constructor(logId: string, view: LogAuthorityView, lanes: SessionLanes) {
    this.#view = view
    this.#lanes = lanes
    this.#genesisHead = sequenceGenesisHead(logId, AUTHORITY_DOMAIN)
  }

  /** Settle what can settle now. `mine`: whose word keeps this device where it was when it said yes to a replacement. */
  decide(input: Pick<LaneInput, 'resolve' | 'isVoid' | 'certifies' | 'genesisMs'>, mine: string | null): LaneRecord {
    const entries = [...this.#view.entries().values()], { base } = this.#view
    this.#asked = entries.flatMap(ask => {
      const from = asksFrom(ask)
      if (from === null) return []
      const says = entries.filter(e => e.says.some(s => { const a = s.relation === 'signers_say' ? assertionOf(s) : null; return a?.relation === 'signers_say' && a.ask === ask.id }))
      return [{ afterMs: from[1] === this.#genesisHead ? Number.NEGATIVE_INFINITY : from[0], head: from[1], entries: [ask, ...says.sort((a, b) => compareAuthored({ t: a.head.at!, id: a.id }, { t: b.head.at!, id: b.id }))] }]
    })
    const record = this.#lanes.decide(AUTHORITY_DOMAIN, {
      ...input, segments: [this.segment()], ceiling: Number.POSITIVE_INFINITY, authored: () => null,
      held: entries.flatMap(({ id, head: { at } }) => (this.#view.behindBase({ id, at }) ? [] : [{ id, aliases: [], t: at! }])),
      ...(base === null ? {} : { base: { throughMs: base.throughMs, log: NO_LOG_ROWS } }),
      rules: {
        settled: batch => this.#settled(batch),
        back: () => { this.#placed = []; this.#view.unplace(); return this.segment() },
        stays: () => mine !== null && this.#saidYes(mine),
      },
    })
    this.#view.exclude(new Set([...record.decisions].flatMap(([id, d]) => (d === 'refused' ? [id] : []))))
    return record
  }

  /** Who judges the next batch: as the rules say after the last one, or the step that replaces them. */
  segment(): LaneSegment {
    const registers = this.#replaced()?.registers ?? this.#view.settled()!
    return {
      lane: 'settled-sequence', from: Number.NEGATIVE_INFINITY, until: Number.POSITIVE_INFINITY,
      bindings: namedBindings(registers.domainFinality.get(AUTHORITY_DOMAIN)!).map(({ goesOn, ...b }) => ({ ...b, ...(goesOn === undefined ? {} : { after: goesOn.votes[0]! }) })),
    }
  }

  #settled(batch: SettledBatch): LaneSegment {
    const { step } = this.#lanes.runtime.lastBatch(AUTHORITY_DOMAIN)!, made = this.#replaced(), { bindingRef, order, since: _, ...chain } = batch
    // The step counts from its orderer's first batch on, whether that names it or not
    const first = made !== null && sameStep(made.step, step) ? made.entries.map(e => e.id) : []
    this.#view.place([...new Set([...first, ...order])], { ...chain, binding: bindingRef })
    this.#placed.push({ atMs: chain.atMs, step })
    return this.segment()
  }

  /** The first step here that goes on from a batch of this chain, and whose own batches don't follow that one yet. */
  #replaced(): Replacement | null {
    for (const asked of this.#onChain()) {
      let i = 0
      for (const registers of this.#view.after(asked.afterMs, asked.entries)) {
        i++
        const { goesOn, step } = namedBindings(registers.domainFinality.get(AUTHORITY_DOMAIN)!).at(-1)!
        if (goesOn?.votes[0] !== asked.head) continue
        const next = this.#placed.find(b => b.atMs > asked.afterMs)
        if (next === undefined || !sameStep(next.step, step)) return { afterMs: asked.afterMs, entries: asked.entries.slice(0, i), registers, step }
        break
      }
    }
    return null
  }

  #onChain(): readonly Asked[] {
    return this.#asked.filter(({ afterMs, head }) => { const at = this.#view.settled(afterMs); return at !== undefined && (at.order?.head ?? this.#genesisHead) === head }).sort((a, b) => a.afterMs - b.afterMs)
  }

  /** Whether `who` said yes to a step that goes on from the last batch here, and it is still asked for: they take no more of the orderer it replaces. */
  #saidYes(who: string): boolean {
    const last = this.#view.settled()!.order?.atMs ?? Number.NEGATIVE_INFINITY
    return this.#onChain().some(({ afterMs, entries }) => {
      if (afterMs !== last || !entries.some(e => e.by === who)) return false
      const all = [...this.#view.after(afterMs, entries)]
      return all.at(-1)!.signersAsks.has(entries[0]!.id)
    })
  }
}

/** The rules of such a log where all its entries and certificates are at hand, as with a service: folded as devices do. */
export class HeldRules {
  readonly view: LogAuthorityView
  /** What checks an entry that shows another log. */
  check: AuthorityCheck | undefined
  readonly #lanes: SessionLanes
  readonly #rules: OrderedRules
  readonly #genesisMs: number

  constructor(genesis: DomainLogGenesis, loadBody: (ref: string) => Promise<Uint8Array>) {
    this.view = new LogAuthorityView(genesis, undefined, () => this.check)
    this.#lanes = new SessionLanes({ logId: genesis.logId, onReady: () => undefined, loadBody })
    this.#rules = new OrderedRules(genesis.logId, this.view, this.#lanes)
    this.#genesisMs = genesis.createdAtMs
  }

  #resolve = (name: string, position: number) => registryAt(this.view.latest().registers, name, Math.max(position, GENESIS_POSITION), '/')

  /** Whoever judges a batch of the rules, as far as these are known here. */
  bindings(): readonly SequenceBinding[] { return this.#lanes.bindings([this.#rules.segment()], this.#resolve) }

  /** Take these. The certificates come from below, each checked. */
  async add(entries: readonly LogEntry[], certificates: readonly SequenceCertificate[] = []): Promise<void> {
    this.view.ingest(entries)
    for (const c of certificates) {
      // Who judges it may come with one of those before
      if (await this.#lanes.runtime.take(c, this.bindings()) === 'unjudged') await this.#settle()
    }
    await this.#settle()
  }

  async #settle(): Promise<void> {
    for (let judged = ''; ;) {
      this.#rules.decide({ resolve: this.#resolve, isVoid: () => false, genesisMs: this.#genesisMs }, null)
      const bindings = this.bindings(), under = bindings.map(sequenceBindingRef).join()
      if (under === judged || !this.#lanes.runtime.holdsUnjudged(AUTHORITY_DOMAIN)) return
      judged = under
      await this.#lanes.runtime.rejudge(AUTHORITY_DOMAIN, bindings)
    }
  }
}
