/**
 * Reads of the past (`LogSession.snapshotAt`, `branchBaseAt`): a domain folded up to a moment, never running a guest step. Loaded with the first one.
 */
import { bytesToHex, perfCount, templateOf } from '@chronolog/canonical'
import { type CommandOutcomeRecord, type DomainFoldEngine, type FoldedEntry, type FoldedFact, FoldInterruptedError, type LogEntry, partOutcome } from '@chronolog/kernel'
import type { DerivationAnswer, DerivationClaimIndex } from '@chronolog/materializer/derivation-table'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { domainLabel } from './domain-records.js'
import type { StateRef } from './domain-tree.js'
import type { EntryLogs } from './entry-log.js'
import type { DomainDecisions } from './log-anchors.js'
import type { LogAuthorityView } from './log-authority-view.js'
import { forkBaseTailDigest } from './log-branch.js'
import type { CostMeter } from './log-costs.js'
import { compareAuthored } from './log-entries.js'
import { bindingDerivations, isDeterministicSandboxCode, ModulePrograms } from './log-programs.js'
import type { LogBase, LogCheckpointBase } from './log-session-checkpoint-format.js'
import type { DerivationModule } from './log-session-derivations.js'
import { type FoldItem, itemOf, LIVE_KEEP_EVERY, type LogRow, positionOf } from './log-session-fold-snapshot.js'
import type { LaneRecord } from './log-session-lane.js'
import type { DomainStates } from './log-session-states.js'
import type { DomainReadEvidence, DomainRecord, FoldedCut, ForkBase, LogMomentPending, LogMomentSnapshot, LogMomentTarget, LogSessionOptions, LogSessionSnapshot, SettledCommandRecord } from './log-session-types.js'
import type { FoldBasis, FoldRowsOptions, LogSession } from './log-session.js'

/** What reads of the past need of the session. The maps are its own and go on changing. */
export interface PastReadsAccess {
  readonly session: Pick<LogSession, 'logId' | 'identity' | 'holdFact' | 'holdEarlier'>
  readonly entries: EntryLogs
  readonly states: DomainStates
  readonly costs: CostMeter
  /** The programs of the live fold. */
  readonly programs: ModulePrograms | null
  readonly derive: NonNullable<LogSessionOptions['modules']>['derive']
  /** What derivations came to here, by execution key. */
  readonly answers: ReadonlyMap<string, DerivationAnswer>
  readonly specs: ReadonlyMap<string, DomainRecord>
  readonly engines: ReadonlyMap<string, DomainFoldEngine>
  /** What each domain started from, */
  readonly bases: ReadonlyMap<string, LogBase>
  /** and the published checkpoints kept beside that, oldest first. */
  readonly published: ReadonlyMap<string, readonly LogCheckpointBase[]>
  readonly startedOwn: ReadonlyMap<string, { readonly own: { readonly base: LogBase } }>
  readonly decisions: ReadonlyMap<string, DomainDecisions>
  readonly settledEngines: ReadonlyMap<string, { readonly engine: DomainFoldEngine; readonly applied: number; readonly withdrawn: ReadonlySet<string> }>
  readonly settledHistory: ReadonlyMap<string, readonly SettledCommandRecord[]>
  readonly liveFolds: ReadonlyMap<string, FoldBasis & { readonly engine: DomainFoldEngine; readonly kept: readonly { readonly count: number; readonly engine: DomainFoldEngine }[] }>
  readonly folding: ReadonlySet<string>
  view(): LogAuthorityView | null
  createdAtMs(): number | undefined
  derivations(): Promise<{ readonly module: DerivationModule; readonly claims: DerivationClaimIndex }>
  claimAllowed(claim: { readonly signerHex: string; readonly factId: string }): boolean
  fetchClaimNodes(domain: string, hashes: readonly string[], sealed?: readonly (readonly [string, string])[]): Promise<void>
  coverAuthority(domains?: Iterable<string>, fromMs?: number): Promise<void>
  domainOfFact(factId: string): string | undefined
  laneRecord(domain: string): LaneRecord | undefined
  laneRows(domain: string, lane: LaneRecord, withdrawn: ReadonlySet<string>): { readonly rows: LogRow[]; readonly finalCount: number }
  hasLanes(domain: string): boolean
  withdrawnNow(domain: string): ReadonlySet<string>
  withdrawnAsIn(domain: string, held: { readonly withdrawn: ReadonlySet<string> }): boolean
  foldedAlike(domain: string, items: readonly (FoldItem | { readonly id: string })[], rows: readonly FoldItem[]): number
  liveStanding(domain: string, held: FoldBasis): number
  liveStands(domain: string, last: FoldItem | undefined): boolean
  freshEngine(domain: string): DomainFoldEngine
  syncBindings(engine: DomainFoldEngine, domain: string, cutTimeMs: number, programs?: ModulePrograms | null, restoring?: boolean): Promise<void>
  startFrom(engine: DomainFoldEngine, domain: string, ref: StateRef, atMs: number): Promise<void>
  registerStatePrograms(engine: DomainFoldEngine, domain: string, programs?: ModulePrograms | null): Promise<void>
  foldRows(engine: DomainFoldEngine, domain: string, rows: readonly LogRow[], options?: FoldRowsOptions): Promise<readonly CommandOutcomeRecord[]>
  evidenceOf(domain: string, folded: Pick<FoldedCut, 'settledCount' | 'provisional' | 'decided'>, refused: number): DomainReadEvidence
  commitmentParts(engines: ReadonlyMap<string, DomainFoldEngine>, grantsAtMs: number, withViews: boolean): Pick<LogSessionSnapshot, 'authorityRoot' | 'bindingsRoot' | 'viewRoots' | 'stateRoot'>
}

/** A branch's base at a past moment (`LogSession.branchBaseAt`). */
export interface BranchBase { readonly engine: DomainFoldEngine; readonly base: ForkBase; readonly tail: readonly LogEntry[] }

/** What came of every entry of a domain that is final here, in its order, after the state that this device began with (null: from the domain's first). */
export interface SettledOutcomes { readonly base: StateRef | null; readonly entries: readonly FoldedEntry[] }
/** A fold of all these entries that nothing else goes on from, and what came of them. */
interface OutcomesFold extends SettledOutcomes { readonly items: readonly FoldItem[]; readonly authorityVersion: number; readonly engine: DomainFoldEngine }
/** A fold that sees each entry itself: it goes on from `from` alone, or from what the log starts with here. */
interface Watched { readonly from: OutcomesFold | null; readonly committed: (row: LogRow, folded: FoldedFact) => void }

/** Reads of the past keep their own copies (every LIVE_KEEP_EVERY entries), the last this many per domain. */
const PAST_KEPT_COPIES = 16
/** The cut of a read at a time (`atMs`): after every entry at that time (entry ids are lowercase hex). */
const AFTER_EVERY_FACT = '\uffff'

/** A refused read of the past, with its code. */
function timeTravelError(code: string, why: string): Error {
  return Object.assign(new Error(`${code}: ${why}`), { code })
}

export class PastReads {
  readonly #at: PastReadsAccess
  /** Programs whose `chronolog:derive` never runs anything (`#programsReady`). */
  #programs: ModulePrograms | null = null
  /** Copies of engines folded here, every LIVE_KEEP_EVERY entries, under the authority they folded with. */
  readonly #kept = new Map<string, { readonly items: readonly FoldItem[]; readonly authorityVersion: number; readonly engine: DomainFoldEngine }[]>()

  /** By domain, for whoever shows what came of an entry. */
  readonly #outcomes = new Map<string, OutcomesFold>()

  constructor(at: PastReadsAccess) { this.#at = at }

  /**
   * The programs reads of the past fold with: the log's bindings, whose derivations answer only
   * from what this device recorded (an answer it executed or proved) and from claims under its
   * trust (`claims-only`; a session that executes trusts its own claims, so its answers survive a
   * reopen). Nothing runs: a step neither answers interrupts the fold of that read.
   */
  async #programsReady(): Promise<ModulePrograms | null> {
    const live = this.#at.programs
    if (live === null || this.#programs !== null) return this.#programs
    const { module, claims } = await this.#at.derivations()
    if (this.#programs !== null) return this.#programs
    const derive = this.#at.derive
    const policy = derive?.policy
    const trusted = policy === undefined || policy.mode === 'execute'
      ? { trustedSigners: new Set([this.#at.session.identity.id]), threshold: 1 }
      : { trustedSigners: policy.trustedSigners, threshold: policy.threshold }
    this.#programs = new ModulePrograms({
      ...live.options,
      deriveHost: binding => {
        const descriptors = bindingDerivations(binding)
        if (descriptors === null) return undefined
        const label = domainLabel(this.#at.specs.get(binding.domain))
        const isPrivate = label !== 'public'
        return new module.DerivationTable({
          cas: live.options.cas,
          partition: isPrivate ? 'private' : 'public',
          sandbox: live.options.sandbox,
          allowed: new Set(descriptors),
          policy: { mode: 'claims-only', ...trusted },
          ...(derive?.processProofs !== undefined ? { processProofs: derive.processProofs } : {}),
          proofs: hash => claims.proofs(hash, label),
          vkAttestations: () => claims.vkAttestations(label, c => this.#at.claimAllowed(c)),
          compileProofs: () => claims.compileProofs(label),
          claims: hash => claims.claims(hash, label).filter(c => this.#at.claimAllowed(c)),
          fetchClaimNodes: (hashes, sealed) => this.#at.fetchClaimNodes(binding.domain, hashes, sealed),
          logId: this.#at.session.logId,
          isDeterministicCode: isDeterministicSandboxCode,
          recorded: execKey => this.#at.answers.get(execKey),
        })
      },
    })
    return this.#programs
  }

  /** Register `to`'s program for every binding of `domain` that `from` made a program for. */
  async #swapPrograms(engine: DomainFoldEngine, domain: string, from: ModulePrograms | null, to: ModulePrograms | null): Promise<void> {
    if (from === null || to === null) return
    for (const program of [...from.ofDomain(domain)]) if (engine.hasProgram(program.hash)) engine.registerProgram(await to.prepare(program.binding))
  }

  /**
   * `domain`'s state just after `cut` in this device's fold order (the entries it holds, less those
   * refused and those its checkpoint covers, in authored order). It goes on from the furthest
   * engine at or before the cut that folded exactly those entries (a kept copy of the live fold or of
   * an earlier read of the past, the live or settled engine, else the checkpoint or genesis), and
   * folds the rest with the past programs: nothing runs. A step those cannot answer stops the fold
   * before its entry (`pending`). The engine's bindings are those as of the cut. `without`: as if these weren't there. `watched`: see there.
   */
  async foldAt(domain: string, cut: { readonly t: number; readonly id: string }, without?: ReadonlySet<string>, watched?: Watched): Promise<{
    readonly engine: DomainFoldEngine; readonly folded: FoldedCut; readonly pending: LogMomentPending | null; readonly reused: number; readonly refolded: number
  }> {
    const past = await this.#programsReady()
    const decided = this.#at.decisions.get(domain)
    const base = this.#at.bases.get(domain)
    const lane = this.#at.laneRecord(domain)
    const withdrawn = this.#at.withdrawnNow(domain)
    let rows: LogRow[], finalCount = 0, position = cut.t
    if (lane !== undefined) {
      // The fold's own order: through the entry named, else every row up to the first at a later position
      const held = this.#at.laneRows(domain, lane, withdrawn), all = { ...held, rows: held.rows.filter(r => r.late !== true && !without?.has(r.id)) }
      const named = all.rows.findIndex(r => r.id === cut.id)
      const end = named >= 0 ? named + 1 : all.rows.findIndex(r => positionOf(r) > cut.t)
      rows = end < 0 ? all.rows : all.rows.slice(0, end)
      finalCount = Math.min(all.finalCount, rows.length)
      if (named >= 0) position = positionOf(rows[named]!)
    } else {
      rows = [...(this.#at.entries.known.get(domain) ?? [])]
        .map(([id, entry]) => ({ id, entry, t: entry.head.at! }))
        .filter(r => decided?.decisions.get(r.id) !== 'refused' && !withdrawn.has(r.id) && !without?.has(r.id) && !(base && r.t <= base.throughMs) && compareAuthored(r, cut) <= 0)
      rows.sort(compareAuthored)
      const through = decided?.finalThroughMs ?? null
      while (through !== null && finalCount < rows.length && rows[finalCount]!.t <= through) finalCount++
    }
    // Every candidate is cloned before the next await below: the live and settled engines go on changing
    const best: { start: { readonly count: number; readonly engine: DomainFoldEngine } | null } = { start: null }
    const consider = (count: number, engine: () => DomainFoldEngine) => {
      if (count <= rows.length && count > (best.start?.count ?? 0)) best.start = { count, engine: engine().clone() }
    }
    const version = this.#at.view()?.version ?? -1
    const kept = watched === undefined ? this.#kept.get(domain) ?? [] : watched.from === null ? [] : [watched.from]
    for (const k of kept) if (k.authorityVersion === version && this.#at.foldedAlike(domain, k.items, rows) === k.items.length) consider(k.items.length, () => k.engine)
    const held = this.#at.liveFolds.get(domain)
    if (held !== undefined && watched === undefined) {
      const valid = Math.min(this.#at.foldedAlike(domain, held.items, rows), this.#at.liveStanding(domain, held))
      for (const k of held.kept) if (k.count <= valid) consider(k.count, () => k.engine)
      const last = held.items[held.items.length - 1]
      if (!this.#at.folding.has(domain) && valid === held.items.length && this.#at.engines.get(domain) === held.engine && this.#at.liveStands(domain, last)) {
        consider(valid, () => held.engine)
      }
    }
    const settled = this.#at.settledEngines.get(domain)
    if (settled !== undefined && watched === undefined && this.#at.withdrawnAsIn(domain, settled) && !this.#at.folding.has(domain) && this.#at.foldedAlike(domain, (this.#at.settledHistory.get(domain) ?? []).slice(0, settled.applied).map(r => ({ id: r.factId })), rows) === settled.applied) {
      consider(settled.applied, () => settled.engine)
    }
    // The latest checkpoint at or before the cut (this domain's base, or a published one kept for
    // the past that no withdrawal since outdates) starts the fold where it covers more of it than
    // any kept engine. Before the base only a checkpoint's own cut is read (`#momentOf` refuses
    // the rest): the entries between it and the base are not held here.
    const start = watched === undefined ? this.#checkpointStart(domain, { t: position }) : base
    const after = start === undefined ? -1 : rows.findIndex(r => r.t > start.throughMs)
    const covered = start === undefined ? 0
      // On the lane a checkpoint covers a count of settled entries, whatever their times
      : lane !== undefined ? Math.min(rows.length, (await this.#at.states.log(domain, start.state!)).count - (base?.log.count ?? 0))
      : after < 0 ? rows.length : after
    const from: { readonly count: number; readonly engine: DomainFoldEngine } = best.start !== null && best.start.count >= covered ? best.start : { count: covered, engine: await (async () => {
      const engine = this.#at.freshEngine(domain)
      if (start) {
        await this.#at.syncBindings(engine, domain, start.positionMs, past, true)
        await this.#at.startFrom(engine, domain, start.state!, start.positionMs)
        await this.#at.registerStatePrograms(engine, domain, past)
      }
      return engine
    })() }
    const engine = from.engine
    await this.#swapPrograms(engine, domain, this.#at.programs, past)
    let pending: LogMomentPending | null = null
    let count = from.count
    // Only the last PAST_KEPT_COPIES copies stay (`#keep`), each O(entries folded): copy only where one can
    const keepAfter = rows.length - PAST_KEPT_COPIES * LIVE_KEEP_EVERY
    try {
      await this.#at.foldRows(engine, domain, rows.slice(from.count), { programs: past, after: rows[from.count - 1], committed: (row, folded) => {
        count++
        if (watched !== undefined) watched.committed(row, folded)
        else if (count % LIVE_KEEP_EVERY === 0 && count > keepAfter) this.#keep(domain, rows.slice(0, count).map(itemOf), version, engine.clone())
      } })
    } catch (err) {
      if (!(err instanceof FoldInterruptedError)) throw err
      pending = { domain, factId: rows[count]!.id, reason: err.detail ?? err.reason }
    }
    await this.#at.syncBindings(engine, domain, position, past)
    const refolded = count - from.count
    perfCount('session.time-travel.reused', from.count)
    perfCount('session.time-travel.folded', refolded)
    this.#at.costs.add('pastReusedFacts', from.count)
    this.#at.costs.add('pastFoldedFacts', refolded)
    const folded: FoldedCut = {
      settled: rows.slice(0, Math.min(finalCount, count)).map(r => ({ factId: r.id, entry: r.entry })),
      settledCount: Math.min(finalCount, count),
      provisional: rows.slice(finalCount, count).map(r => r.entry),
      decided: decided ?? null, engine,
    }
    return { engine, folded, pending, reused: from.count, refolded }
  }

  /** The latest checkpoint at or before `cut` a read of the past may start `domain` from. */
  #checkpointStart(domain: string, cut: { readonly t: number }): LogCheckpointBase | undefined {
    const base = this.#at.bases.get(domain)
    const withdrawn = this.#at.withdrawnNow(domain).size
    let start: LogCheckpointBase | undefined
    for (const c of [...(base ? [base] : []), ...(this.#at.published.get(domain) ?? [])]) {
      if (c.positionMs > cut.t || (c !== base && (c.withdrawn ?? 0) < withdrawn)) continue
      if (start === undefined || c.throughMs > start.throughMs) start = c
    }
    return start
  }

  #keep(domain: string, items: readonly FoldItem[], authorityVersion: number, engine: DomainFoldEngine): void {
    const kept = (this.#kept.get(domain) ?? []).filter(k => k.authorityVersion === authorityVersion && k.items.length !== items.length)
    kept.push({ items, authorityVersion, engine })
    this.#kept.set(domain, kept.slice(-PAST_KEPT_COPIES))
  }

  /** The time of an entry held here. */
  #moment(factId: string): number | undefined {
    const domain = this.#at.domainOfFact(factId)
    return (domain === undefined ? this.#at.view()?.entries().get(factId) : this.#at.entries.known.get(domain)?.get(factId))?.head.at ?? undefined
  }

  /** Have the authority answer for `target` (a time, or an entry held here) before it is read. */
  async #coverMoment(target: LogMomentTarget): Promise<void> {
    if ('factId' in target) await this.#at.session.holdFact(target.factId)
    const t = 'factId' in target ? this.#moment(target.factId) : target.atMs
    for (const [domain, { own }] of [...this.#at.startedOwn]) if (t === undefined || t <= own.base.positionMs) await this.#at.session.holdEarlier(domain)
    if ('factId' in target) await this.#at.coverAuthority()
    // An invalid time, or one before the log, is refused by `#momentOf`
    else if (Number.isSafeInteger(target.atMs) && target.atMs >= (this.#at.createdAtMs() ?? 0)) await this.#at.coverAuthority(undefined, target.atMs)
  }

  /**
   * Where a read of the past stops, and which private domains it leaves out: refuses as
   * `snapshotAt` documents (`TIME_TRAVEL_UNKNOWN_FACT`, `TIME_TRAVEL_BEFORE_HISTORY`, and
   * `TIME_TRAVEL_NO_ACCESS` for an entry in a domain this device could not read then or cannot now).
   */
  #momentOf(target: LogMomentTarget): { readonly cut: { readonly t: number; readonly id: string }; readonly withheld: readonly { readonly domain: string; readonly access: 'then' | 'now' }[] } {
    const view = this.#at.view()
    let targetDomain = null as string | null
    const cut = ((): { readonly t: number; readonly id: string } => {
      if (!('factId' in target)) {
        if (!Number.isSafeInteger(target.atMs) || target.atMs < 0) throw new Error('TIME_TRAVEL_TARGET_INVALID')
        return { t: target.atMs, id: AFTER_EVERY_FACT }
      }
      const id = target.factId
      for (const [domain, facts] of this.#at.entries.known) {
        const entry = facts.get(id)
        if (entry !== undefined) { targetDomain = domain; return { t: entry.head.at!, id } }
      }
      const authorityFact = view?.entries().get(id)
      if (authorityFact !== undefined) return { t: authorityFact.head.at!, id }
      throw timeTravelError('TIME_TRAVEL_UNKNOWN_FACT', `this device holds no entry ${id}`)
    })()
    const createdAtMs = this.#at.createdAtMs()
    if (createdAtMs !== undefined && cut.t < createdAtMs) {
      throw timeTravelError('TIME_TRAVEL_BEFORE_HISTORY', `${new Date(cut.t).toISOString()} is before the log began (${new Date(createdAtMs).toISOString()})`)
    }
    // A domain started from a checkpoint holds no entries at or before its cut: a moment there is
    // served only at the exact cut of a checkpoint it holds (its base, or a published one it kept)
    for (const [domain, base] of this.#at.bases) {
      if (cut.t > base.positionMs) continue
      // The authority's history before its cut was read back (`#coverMoment`)
      if (domain === AUTHORITY_DOMAIN && cut.t >= (view?.startsAtMs ?? Number.NEGATIVE_INFINITY)) continue
      if (cut.id === AFTER_EVERY_FACT && this.#checkpointStart(domain, cut)?.throughMs === cut.t) continue
      throw timeTravelError('TIME_TRAVEL_BEFORE_HISTORY', `domain ${domain} starts here from a checkpoint through ${new Date(base.throughMs).toISOString()}: its history before then is not held on this device, and no checkpoint it holds is cut at ${new Date(cut.t).toISOString()}`)
    }
    const me = this.#at.session.identity.publicKeyHex
    const withheld: { domain: string; access: 'then' | 'now' }[] = []
    for (const [domain, spec] of this.#at.specs) {
      if (domainLabel(spec) === 'public' || view === null) continue
      const access = !view.can(me, 'read', this.#at.session.logId, Number.MAX_SAFE_INTEGER) ? 'now' as const
        : !view.can(me, 'read', this.#at.session.logId, cut.t) ? 'then' as const : null
      if (access === null) continue
      if (domain === targetDomain) {
        throw Object.assign(timeTravelError('TIME_TRAVEL_NO_ACCESS', access === 'now'
          ? `${domain} is private, and this device holds no read of the log now`
          : `${domain} is private, and this device held no read of the log at ${new Date(cut.t).toISOString()}`), { access, domain })
      }
      withheld.push({ domain, access })
    }
    return { cut, withheld }
  }

  /** `LogSession.snapshotAt`. */
  async snapshotAt(target: LogMomentTarget): Promise<LogMomentSnapshot> {
    await this.#coverMoment(target)
    const view = this.#at.view()
    const { cut, withheld } = this.#momentOf(target)
    const past = await this.#programsReady()
    this.#at.costs.add('pastReads')
    const engines = new Map<string, DomainFoldEngine>()
    const domains: Map<string, LogSessionSnapshot['domains'] extends ReadonlyMap<string, infer D> ? D : never> = new Map()
    const pending: LogMomentPending[] = []
    let reused = 0, refolded = 0, final = true
    let last = null as { readonly t: number; readonly id: string } | null
    for (const domain of [...this.#at.engines.keys()].sort()) {
      if (withheld.some(w => w.domain === domain)) continue
      const at = await this.foldAt(domain, cut)
      await at.engine.mergeAdds()
      engines.set(domain, at.engine)
      reused += at.reused
      refolded += at.refolded
      if (at.pending !== null) pending.push(at.pending)
      const through = this.#at.decisions.get(domain)?.finalThroughMs ?? null
      if (this.#at.laneRecord(domain) !== undefined ? at.folded.provisional.length > 0 : through === null || cut.t > through) final = false
      const rows = [...at.folded.settled.map(r => ({ t: r.entry.head.at!, id: r.factId })), ...at.folded.provisional.map(f => ({ t: f.head.at!, id: f.id }))]
      const tail = at.pending !== null ? { t: this.#at.entries.known.get(domain)!.get(at.pending.factId)!.head.at!, id: at.pending.factId } : rows[rows.length - 1]
      if (tail !== undefined && (last === null || compareAuthored(tail, last) > 0)) last = tail
      const engine = at.engine
      const topicPrograms = engine.topicPrograms(), modules = this.#at.programs
      const programOf = (topic: string) => {
        const hash = topicPrograms.get(topic) ?? topicPrograms.get(templateOf(topic) ?? '')
        // The past program for the topic's binding (created by the fold, or now for a binding it reused)
        const binding = hash === undefined ? undefined : (past?.get(hash, domain) ?? modules?.get(hash, domain))?.binding
        return binding === undefined ? undefined : past?.forBinding(binding)
      }
      const foldRows = engine.rows()
      // The moment's entries as decided now: those refused dated at or before it
      let refused = 0
      for (const [id, d] of this.#at.decisions.get(domain)?.decisions ?? []) {
        const entry = d === 'refused' ? this.#at.entries.known.get(domain)?.get(id) : undefined
        if (entry !== undefined && compareAuthored({ t: entry.head.at!, id }, cut) <= 0) refused++
      }
      const evidence = this.#at.evidenceOf(domain, at.folded, refused)
      domains.set(domain, { label: engine.label, stateRoot: bytesToHex(this.#at.states.root(domain, foldRows, cut.t)), states: engine.topicStates(true), topicPrograms, programOf, topicRoots: this.#at.states.topicRoots(domain, foldRows, cut.t), foldHeads: engine.foldHeads(), results: engine.topicResults(), folded: at.folded, evidence })
    }
    const parts = this.#at.commitmentParts(engines, cut.t, false)
    const rawGrants = view?.grants(cut.t)
    const snapshot: LogSessionSnapshot = {
      // Never pinned: it holds no local view roots
      pinId: -1,
      stateRoot: parts.stateRoot,
      authorityRoot: parts.authorityRoot,
      bindingsRoot: parts.bindingsRoot,
      viewRoots: parts.viewRoots,
      domainOf: topic => [...domains].findLast(([, { states }]) => states.has(topic))?.[0],
      domains,
      authorityGrants: rawGrants === undefined ? undefined : Object.freeze(Object.fromEntries(Object.entries(rawGrants).map(([k, v]) => [k, Object.freeze([...v])]))),
      declaredCapabilities: view?.declaredCapabilities(cut.t),
    }
    const factId = 'factId' in target ? target.factId : last?.id ?? null
    return {
      snapshot,
      at: { factId, authorTimeMs: cut.t, final: final && pending.length === 0, pending, withheld },
      cost: { reused, folded: refolded },
    }
  }

  /** `LogSession.branchBaseAt`. */
  async branchBaseAt(domain: string, target: { readonly factId: string }): Promise<BranchBase> {
    if (!this.#at.specs.has(domain)) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    if (this.#at.hasLanes(domain)) throw new Error(`BRANCH_LANE_UNSUPPORTED: a fork base names a cut in author time, and ${domain} settles in a certified order`)
    await this.#coverMoment(target)
    const { cut, withheld } = this.#momentOf(target)
    const hidden = withheld.find(w => w.domain === domain)
    if (hidden !== undefined) {
      throw Object.assign(timeTravelError('TIME_TRAVEL_NO_ACCESS', `${domain} is private, and this device ${hidden.access === 'now' ? 'holds no read of the log now' : `held no read of the log at ${new Date(cut.t).toISOString()}`}`), { access: hidden.access, domain })
    }
    this.#at.costs.add('pastReads')
    const at = await this.foldAt(domain, cut)
    if (at.pending !== null) {
      throw Object.assign(new Error(`BRANCH_AT_PENDING: ${at.pending.factId} waits for a step this device cannot answer without running it (${at.pending.reason})`), { code: 'BRANCH_AT_PENDING' })
    }
    await this.#goOn(at.engine, domain)
    const final = this.#at.decisions.get(domain)?.finalThroughMs ?? null
    const held = this.#at.entries.known.get(domain) ?? new Map<string, LogEntry>()
    let through = final === null ? null : Math.min(final, cut.t)
    // A time cut: when an entry at the moment's time sorts after it, the final prefix stops before that time
    if (through !== null && through === cut.t && [...held].some(([id, f]) => f.head.at! === cut.t && id > cut.id)) through = cut.t - 1
    const rows = [...held].map(([id, entry]) => ({ id, entry, t: entry.head.at! }))
      .filter(r => (through === null || r.t > through) && compareAuthored(r, cut) <= 0)
      .sort(compareAuthored)
    const last = rows[rows.length - 1]
    return {
      engine: at.engine,
      base: {
        domain,
        finalThroughMs: through,
        tailThrough: last === undefined ? null : { authorTimeMs: last.t, factId: last.id },
        tailCount: rows.length,
        tailDigest: forkBaseTailDigest(rows.map(r => r.id)),
      },
      tail: rows.map(r => r.entry),
    }
  }

  /** The domain's state now as if `ids` weren't there, to go on from. Null where a step in it cannot be answered without running it. */
  async foldWithout(domain: string, ids: ReadonlySet<string>): Promise<DomainFoldEngine | null> {
    const { engine, pending } = await this.foldAt(domain, { t: Number.MAX_SAFE_INTEGER, id: 'g' }, ids)
    if (pending !== null) return null
    await this.#goOn(engine, domain)
    return engine
  }

  /** From here on `engine` runs the log's own programs, by its latest bindings. */
  async #goOn(engine: DomainFoldEngine, domain: string): Promise<void> {
    await this.#swapPrograms(engine, domain, this.#programs, this.#at.programs)
    await this.#at.syncBindings(engine, domain, Number.MAX_SAFE_INTEGER)
  }

  /**
   * What came of every entry that is final here (docs/SHOWN.md §2). Nobody keeps that, so they are folded again: all of them the first time, and then those that
   * came since. Null where a step cannot be answered without running it.
   */
  async outcomes(domain: string): Promise<SettledOutcomes | null> {
    await this.#at.session.holdEarlier(domain)
    // A device that opened again may know the authority from later on only
    try {
      await this.#at.coverAuthority([domain], Math.min(this.#at.settledHistory.get(domain)?.[0]?.entry.head.at ?? Number.POSITIVE_INFINITY, this.#at.bases.get(domain)?.positionMs ?? Number.POSITIVE_INFINITY))
    } catch (error) {
      if ((error as { readonly code?: string } | null)?.code === 'AUTHORITY_HISTORY_UNAVAILABLE') return null
      throw error
    }
    const last = this.#at.settledHistory.get(domain)?.at(-1), base = this.#at.bases.get(domain)
    if (last === undefined) return null
    const from = this.#outcomes.get(domain) ?? null, version = this.#at.view()?.version ?? -1, items: FoldItem[] = [], entries: FoldedEntry[] = []
    const isPublic = this.#at.engines.get(domain)?.label === 'public'
    const { engine, pending, reused } = await this.foldAt(domain, { t: last.entry.head.at!, id: last.factId }, undefined, { from, committed: (row, { outcomes }) => {
      items.push(itemOf(row))
      if (outcomes.length > 0) entries.push({ id: row.entry.id, seed: isPublic ? null : row.entry.seed, parts: outcomes.map(partOutcome) })
    } })
    if (pending !== null) return null
    const before = from !== null && reused === from.items.length ? from : null
    const made: OutcomesFold = { base: before === null ? base?.state ?? null : before.base, items: [...before?.items ?? [], ...items], entries: [...before?.entries ?? [], ...entries], authorityVersion: version, engine }
    this.#outcomes.set(domain, made)
    return made
  }

  /** The domain is folded anew from its base: nothing kept of it stands. */
  forget(domain: string): void { this.#kept.delete(domain); this.#outcomes.delete(domain) }
}
