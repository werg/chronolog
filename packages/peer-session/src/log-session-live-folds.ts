import { perfCount } from '@chronolog/canonical'
import { type CommandOutcomeRecord, type DomainFoldEngine, type FoldedFact, FoldInterruptedError, type FoldRow, type LogEntry } from '@chronolog/kernel'
import { isBatch } from './batch-config.js'
import { factsNamedIn } from './authority-registers.js'
import { isJoined } from './authority-asked.js'
import { domainLabel } from './domain-records.js'
import { FoldedTail } from './folded-tail.js'
import { reachedBy } from './lane-records.js'
import { compareAuthored } from './log-entries.js'
import type { ModulePrograms } from './log-programs.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import { type LogBase, sameCheckpointBase } from './log-session-checkpoint-format.js'
import type { SessionClaims } from './log-session-claims.js'
import type { SessionDecisions } from './log-session-decisions.js'
import { commandTopics, stepsOf } from './log-session-derivations.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFoldSaving } from './log-session-fold-saving.js'
import { compareFolded, type FoldItem, type FoldPlace, itemOf, LIVE_KEEP_EVERY, type LogRow, positioned, positionOf } from './log-session-fold-snapshot.js'
import type { SessionFoldWork } from './log-session-fold-work.js'
import { NOTHING_FOLDED, type SessionFolding } from './log-session-folding.js'
import type { SessionGuests } from './log-session-guests.js'
import type { SessionIdle } from './log-session-idle.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionRefolding } from './log-session-refolding.js'
import type { SessionSteps } from './log-session-steps.js'
import type { SessionTables } from './log-session-tables.js'
import type { SessionVoting } from './log-session-voting.js'

/** How often a fold still going on tells the page what it shows by now. */
const SHOW_RUN_MS = 100

/** Where the fold after `base` begins. */
export const placeAfter = (base: Pick<LogBase, 'positionMs' | 'log'> | undefined): FoldPlace | undefined => base && { at: base.positionMs, ms: base.log.chain?.atMs ?? Number.NEGATIVE_INFINITY }

export const rowOf = (entry: LogEntry): LogRow => ({ id: entry.id, entry, t: entry.head.at! })

/** How `foldRows` folds. */
export interface FoldRowsOptions {
  /** The fold of the domain's own state: what each entry used is recorded, and what it came to before is taken over where it still stands (`FoldedTail`). */
  readonly live?: boolean
  readonly programs?: ModulePrograms | null
  readonly tried?: Set<string>
  /** What came of some of these elsewhere: taken over where it still stands. */
  readonly given?: ReadonlyMap<string, FoldedFact>
  /** The last entry the engine has; none: it is where the domain starts. */
  readonly after?: FoldItem | undefined
  /** An entry is folded in order: the engine holds exactly the rows up to it. */
  readonly committed?: (row: LogRow, folded: FoldedFact) => void
  /** An entry has its outcomes, in order or ahead of it (`DomainFoldEngine.ahead`). */
  readonly shown?: (row: LogRow, outcomes: readonly CommandOutcomeRecord[]) => void
  /** The last bindings are in place: entries under them may join from here on. */
  readonly last?: (t: number) => void
}

/** A domain's live fold while it goes on (docs/PARALLEL_FOLDS.md): entries join it without waiting for it. */
export interface LiveRun {
  readonly engine: DomainFoldEngine
  /** Every entry it holds or was given, in log order: the first `committed` are folded. */
  readonly items: FoldItem[]
  committed: number
  readonly authorityVersion: number
  readonly authorityIds: ReadonlySet<string>
  readonly withdrawn: ReadonlySet<string>
  readonly base: { readonly throughMs: number; readonly stateRoot: string } | undefined
  /** `foldDrops` of its domain when it began: once that moved, nothing goes on from this run. */
  readonly drops: number
  readonly tried: Set<string>
  /** Readers see it as it goes (`engines`); else the fold it replaces, until it has folded the last entry of that, `behind`, or is done. */
  visible: boolean
  readonly behind?: string
  /** The time of the bindings its last entries fold under, once in place: entries under the same may join. */
  boundAt: number | null
  /** It stopped for one that takes what it could not (`makeWay`): who waits for an entry in it waits for that one. */
  halted?: boolean
  /** The folds joined to it, still going on. */
  readonly joined: Set<Promise<unknown>>
  /** How many of its entries are final. */
  readonly finalCount: number
  /** Who waits for an entry's outcomes. */
  readonly waiting: Map<string, (outcomes: readonly CommandOutcomeRecord[]) => void>
  /** Resolves when it is over, however it ended; `done` rejects when it broke. */
  readonly over: Promise<void>
  readonly done: Promise<void>
}

/** The entries a kept fold holds, and what it folded them under. */
export type FoldBasis = Pick<LiveRun, 'authorityVersion' | 'authorityIds' | 'withdrawn' | 'base'> & { readonly items: readonly FoldItem[] }

export const LIVE_KEPT_COPIES = 8

/**
 * Older copies the live fold keeps beside those: one every LIVE_SPARSE_EVERY entries over the last
 * LIVE_SPARSE_SPAN (at most LIVE_SPARSE_SPAN / LIVE_SPARSE_EVERY = 8), so an entry dated up to that
 * far back folds again from at most LIVE_SPARSE_EVERY entries before it, not from the settled engine.
 * The spacing matches the dense copies' reach (LIVE_KEPT_COPIES × LIVE_KEEP_EVERY = 64): an entry just
 * behind them, as on a short page of ~130 entries, finds a sparse copy before it instead of folding
 * everything from the start. 16 copies in all.
 */
export const LIVE_SPARSE_EVERY = 64

export const LIVE_SPARSE_SPAN = 512

/** Whether the live fold keeps its copy at `count` once it holds `total` entries (`keptLiveCopies`). */
export function sparseLiveCount(count: number, total: number): boolean {
  return count > 0 && count % LIVE_SPARSE_EVERY === 0 && count > total - LIVE_SPARSE_SPAN
}

/** The live fold's copies kept (ascending by count): the last LIVE_KEPT_COPIES, and the sparse older ones. */
function keptLiveCopies<T extends { readonly count: number }>(kept: readonly T[], total: number): T[] {
  const dense = kept.slice(-LIVE_KEPT_COPIES)
  const denseFrom = dense[0]?.count ?? Number.POSITIVE_INFINITY
  return [...kept.filter(k => k.count < denseFrom && sparseLiveCount(k.count, total)), ...dense]
}

/** Entries folded without a pause. */
const FOLD_PIECE = 32

/** The clock of the machine, whatever a test puts in its place. */
export const later = setTimeout

/** What `engine` made of an entry, or null while it holds none of it. */
const outcomesIn = (engine: DomainFoldEngine, factId: string): readonly CommandOutcomeRecord[] | null => {
  const out: CommandOutcomeRecord[] = []
  for (let i = 0, one; (one = engine.getOutcome(factId, i)) !== undefined; i++) out.push(one)
  return out.length > 0 ? out : null
}

/** What `SessionLiveFolds` uses of the session. */
export interface SessionLiveFoldsParts extends Pick<SessionBase, 'entries' | 'meter' | 'modulePrograms' | 'states'> {
  readonly guests: Pick<SessionGuests, 'guestAllowance'>
  readonly claims: Pick<SessionClaims, 'claimsDue_' | 'due_'>
  readonly tables: Pick<SessionTables, 'derivationTables_'>
  readonly steps: Pick<SessionSteps, 'factSteps_' | 'foldedHere_' | 'keptOutputs_' | 'keptSteps_'>
  readonly idle: Pick<SessionIdle, 'prefetcher_'>
  readonly programs: Pick<SessionPrograms, 'bindingsAt_' | 'marksAfter_' | 'marksBetween_' | 'rulesAt_' | 'syncBindings_'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly bases: Pick<SessionBases, 'checkpointBases_'>
  readonly lanes: Pick<SessionBatchLanes, 'lanePositions_' | 'laneRecord_'>
  readonly decisions: Pick<SessionDecisions, 'byDomain_'>
  readonly voting: Pick<SessionVoting, 'trialsHere_'>
  readonly work: Pick<SessionFoldWork, 'fold_' | 'interrupted_' | 'programsAt_' | 'retries_' | 'setInterruption_'>
  readonly folding: Pick<SessionFolding, 'foldHeld_' | 'inDomain_' | 'settledEngines_' | 'shownFolds_'>
  readonly saving: Pick<SessionFoldSaving, 'captureFold_'>
  readonly earlier: Pick<SessionOwnBases, 'ownBases_'>
  readonly refolding: Pick<SessionRefolding, 'deferredFoldDomains_'>
  readonly domains: Pick<SessionDomains, 'engines_' | 'specs_'>
  readonly life: Pick<SessionLife, 'closing_' | 'notifyChange_'>
}

/** The provisional fold, which goes on from itself: its runs, its kept copies, and when it still stands. */
export class SessionLiveFolds {
  readonly #parts: SessionLiveFoldsParts

  constructor(parts: SessionLiveFoldsParts) {
    this.#parts = parts
  }

  // --- The live fold, kept from one rebuild or write to the next ---

  /**
   * Per domain, what the live engine folded (every entry, in authored order, final or not), under
   * which authority (its entries and withdrawals), and copies of it every LIVE_KEEP_EVERY entries.
   * A rebuild goes on from it while what it folded is still the start of what is held; a write
   * after its last entry folds onto it directly.
   */
  readonly liveFolds_ = new Map<string, {
    readonly engine: DomainFoldEngine
    readonly items: FoldItem[]
    readonly authorityVersion: number
    readonly authorityIds: ReadonlySet<string>
    readonly withdrawn: ReadonlySet<string>
    readonly kept: { count: number; engine: DomainFoldEngine }[]
    /** The settled engine the live fold went on from, and how many final entries it holds. */
    readonly settled: { readonly engine: DomainFoldEngine; readonly applied: number }
    /** The checkpoint base it started from (none: the domain's whole history). */
    readonly base: { readonly throughMs: number; readonly stateRoot: string } | undefined
  }>()
  /** Domains folding right now (between awaits of a rebuild or a write): not saved until done. */
  readonly folding_ = new Set<string>()

  /** How often the folds of each domain, and of all of them (`''`), were dropped. A fold going on meanwhile may rest on what was dropped: it is not kept either. */
  readonly #dropped = new Map<string, number>()

  foldDrops_(domain: string): number {
    return (this.#dropped.get('') ?? 0) + (this.#dropped.get(domain) ?? 0)
  }

  /** Nothing goes on from what was folded of `domain` (every domain): the next fold starts from its base. */
  dropFolds_(domain?: string): void {
    this.#dropped.set(domain ?? '', (this.#dropped.get(domain ?? '') ?? 0) + 1)
    // A base of its own made from such a fold goes with it; the one the session started from stays
    for (const folds of [this.#parts.folding.settledEngines_, this.liveFolds_, this.#tails, this.#parts.earlier.ownBases_]) if (domain === undefined) folds.clear(); else folds.delete(domain)
  }

  /** The entries of `domain` the log withdrew, as the latest authority says: they apply wherever an entry stands. */
  withdrawnNow_(domain: string): ReadonlySet<string> { return factsNamedIn(this.#parts.authority.view_?.latest().registers.withdrawn ?? new Map(), domain) }

  /** Whether the log withdrew the same entries of `domain` now as when `held` was folded. */
  withdrawnAsIn_(domain: string, held: { readonly withdrawn: ReadonlySet<string> }): boolean {
    const withdrawn = this.withdrawnNow_(domain)
    return withdrawn.size === held.withdrawn.size && [...withdrawn].every(id => held.withdrawn.has(id))
  }

  /**
   * How many of the kept live fold's entries still fold as they did under the authority as it is now:
   * those before the first authority entry added since (an entry folds under the authority as of its
   * author time). -1 when none do: the domain starts from another checkpoint base than the fold did
   * (an installed or rebased checkpoint: its state replaces everything before it), or the latest
   * withdrawals (they apply to every entry) changed.
   */
  liveStanding_(domain: string, held: FoldBasis): number {
    const view = this.#parts.authority.view_
    if (!sameCheckpointBase(held.base, this.#parts.bases.checkpointBases_.get(domain))) return -1
    if ((view?.version ?? -1) === held.authorityVersion) return held.items.length
    if (view === null) return -1
    if (!this.withdrawnAsIn_(domain, held)) return -1
    let earliest = Infinity
    for (const [id, entry] of view.entries()) if (!held.authorityIds.has(id)) earliest = Math.min(earliest, view.positionOf(entry))
    let valid = held.items.length
    while (valid > 0 && positionOf(held.items[valid - 1]!) >= earliest) valid--
    return valid
  }

  /**
   * Whether the live engine's bindings in `domain` (brought to the latest after each rebuild) are
   * those as of `t`, its last entry's time: no binding in the domain came after it.
   */
  bindingsStand_(domain: string, t: number): boolean {
    const view = this.#parts.authority.view_
    if (view === null) return true
    const then = this.#parts.programs.bindingsAt_(t), now = this.#parts.programs.bindingsAt_(Number.MAX_SAFE_INTEGER)
    if (then === now) return true
    for (const [key, b] of now) if (b.domain === domain && then.get(key) !== b) return false
    return true
  }

  /**
   * Whether the live engine, whose last fact is `last`, can fold more: it runs what is bound now, and a batch program that took over since doesn't give its topics
   * back. One without a fact yet also goes on where all that came since is each topic's first program, bound by the time of `next`.
   */
  liveStands_(domain: string, last: FoldItem | undefined, next?: FoldItem): boolean {
    if (last !== undefined) return this.bindingsStand_(domain, positionOf(last))
    const since = this.#parts.bases.checkpointBases_.get(domain)?.positionMs ?? Number.NEGATIVE_INFINITY, by = next === undefined ? Number.POSITIVE_INFINITY : positionOf(next)
    return [...this.#parts.programs.bindingsAt_(Number.MAX_SAFE_INTEGER).values()].every(b => b.domain !== domain || b.sinceMs <= since || b.earlier === undefined && b.sinceMs <= by)
  }

  /**
   * Entries in log order onto an engine, as every fold of this session applies them: each judged by the
   * authority and the bindings as of its author time. Entries that share nothing run at once
   * (docs/PARALLEL_FOLDS.md). An engine holds one set of bindings at a time, so what follows a
   * rebind of the domain waits for what comes before it. Rejects with `FoldInterruptedError`,
   * `folded` counting from the first row.
   */
  async foldRows_(engine: DomainFoldEngine, domain: string, rows: readonly LogRow[], options: FoldRowsOptions = {}): Promise<readonly CommandOutcomeRecord[]> {
    const { programs = this.#parts.modulePrograms, tried = new Set<string>() } = options
    const outcomes: CommandOutcomeRecord[] = []
    // What another tab deleted since: the reducers' workers must not count on it (`casId`). Once for
    // all rows, and not for none: each read waits behind the store's writes
    if (rows.length > 0) await programs?.options.cas.observeSweeps()
    let left: FoldRow[] | null = null
    for (let at = 0; at < rows.length;) {
      let next = at + 1
      // Whoever waits for this session gets a turn between two pieces, however much there is to fold
      if (at > 0) await new Promise<void>(resolve => { later(resolve, 0) })
      // Behind the final ones the dates begin again with a late write (`SessionFolding.#lateRows`), and a mark goes by its date
      while (next < rows.length && next - at < FOLD_PIECE && !(rows[next]!.late === true && rows[next]!.t < rows[next - 1]!.t) && this.sameBindings_(domain, positionOf(rows[at]!), positionOf(rows[next]!))) next++
      const batch = rows.slice(at, next)
      try {
        // What withdrawn entries leave goes to their own places among them
        left ??= await this.#parts.programs.marksAfter_(domain, options.after)
        await this.#parts.programs.syncBindings_(engine, domain, positionOf(rows[at]!), programs)
        if (next === rows.length) options.last?.(positionOf(rows[at]!))
        this.#parts.states.comesTo(domain, positionOf(rows[at]!), () => engine.rows())
        const last = batch.at(-1)!, marks = left.splice(0, left.findLastIndex(({ entry }) => compareAuthored(rowOf(entry), last) < 0) + 1)
        const placed = this.#placed(domain, batch, options), folding = marks.length === 0 ? placed : [...placed, ...marks].sort((a, b) => compareAuthored(rowOf(a.entry), rowOf(b.entry)))
        outcomes.push(...await this.#parts.work.fold_(engine, folding, tried, undefined, options.live === true ? domain : undefined))
      } catch (err) {
        if (!(err instanceof FoldInterruptedError)) throw err
        const folded = err.folded ?? { facts: 0, outcomes: [] }
        throw err.after({ facts: at + folded.facts, outcomes: [...outcomes, ...folded.outcomes] })
      }
      at = next
    }
    return outcomes
  }

  /** `rows` as the engine takes them: each at its own place in the log. */
  #placed(domain: string, rows: readonly LogRow[], options: Pick<FoldRowsOptions, 'live' | 'given' | 'committed' | 'shown'>): FoldRow[] {
    const view = this.#parts.authority.view_, tail = options.live === true ? this.tailOf_(domain) : undefined, lane = this.#parts.lanes.laneRecord_(domain)
    return rows.map(row => {
      const { id, entry, t, ms, late } = row, placeMs = positionOf(row), kept = late === true && this.#parts.guests.guestAllowance(domain) !== null ? undefined : tail?.get(id)
      const taken = kept !== undefined && this.#placedAlike(domain, { id, t, ...kept }, row) ? kept.folded : options.given?.get(id)
      return {
        // It counts nowhere, so a guest has it to spend again
        entry, rules: this.#parts.programs.rulesAt_(domain, { position: t, ...(ms === undefined ? {} : { placeMs }), dateMs: entry.head.at! }, late), placeMs, ...(ms === undefined ? {} : { atMs: ms }),
        ...(lane !== undefined && row.rank !== undefined ? { decidedMs: reachedBy(lane, row.rank) } : {}),
        ...(options.live === true && options.shown !== undefined ? { basis: view?.version ?? -1 } : {}),
        ...(taken !== undefined ? { folded: taken } : {}),
        // What this fold of the entry uses replaces what an earlier fold of it used
        ...(options.live === true ? { begin: () => { this.#parts.steps.factSteps_.delete(id); this.#parts.work.retries_.begin(id, () => this.#parts.work.programsAt_(domain, t)) } } : {}),
        ...(options.shown !== undefined ? { shown: (o: readonly CommandOutcomeRecord[]) => options.shown!(row, o) } : {}),
        committed: folded => {
          // What is taken over ran no program: it was counted, and its steps kept, where it folded
          if (folded === taken) perfCount('session.live-fold.taken')
          else {
            // `fold` counted the others
            if (taken !== undefined) this.#parts.meter.add('foldedFacts')
            if (options.live === true) this.#foldedNow(domain, id)
          }
          options.committed?.(row, folded)
        },
      }
    })
  }

  #foldedNow(domain: string, id: string): void {
    this.#parts.voting.trialsHere_?.offerAgain(domain, id)
    this.#foldMoved(domain)
    this.#parts.steps.keptSteps_.delete(id)
    this.#parts.steps.keptOutputs_.delete(id)
    this.#parts.steps.foldedHere_.add(id)
    // It asked for these on a state that was not its own, ahead of its turn
    for (const table of this.#parts.tables.derivationTables_.get(domain) ?? []) if (table.hasPending) table.endFold(new Set([id]))
  }

  /** The fold stopped before the first of `left`: only what that one waits for counts as pending. */
  stoppedAt_(domain: string, left: readonly FoldItem[], err: FoldInterruptedError): void {
    const [stop, ...rest] = left
    if (stop === undefined) return
    this.#parts.steps.foldedHere_.add(stop.id)
    // Those that finished ahead keep theirs: they are not run again (`FoldRow.basis`)
    const engine = this.#parts.domains.engines_.get(domain)?.ahead
    for (const { id } of rest) if (engine?.getOutcome(id, 0) === undefined) this.#parts.steps.factSteps_.delete(id)
    for (const table of this.#parts.tables.derivationTables_.get(domain) ?? []) if (table.hasPending) table.endFold(new Set(left.map(r => r.id)), stepsOf(err))
  }

  /** The number of the epoch of the group that reads `domain` at this time; null for a public one, and while there is none. */
  epochAt_(domain: string, atMs: number): number | null {
    const label = domainLabel(this.#parts.domains.specs_.get(domain))
    const g = label === undefined || label === 'public' ? undefined : this.#parts.authority.view_?.atTime(atMs).registers.groups.get(label)
    return g?.epochs.get(g.currentEpoch) ?? null
  }

  /** Whether `domain`'s topics run the same bindings at both times, answering or stopped alike by the laws they are held to, and its state is written with the same key. */
  sameBindings_(domain: string, a: number, b: number): boolean {
    const view = this.#parts.authority.view_
    if (view === null || a === b) return true
    // Under another key a private state gets another root
    if (this.epochAt_(domain, a) !== this.epochAt_(domain, b)) return false
    const before = view.bindings(a), after = view.bindings(b)
    for (const [topic, { domain: of, laws, programHash }] of after) if (of === domain && laws !== undefined && view.unshown(topic, programHash, { position: a }) !== view.unshown(topic, programHash, { position: b })) return false
    if (before === after) return true
    for (const [topic, binding] of after) if (binding.domain === domain && before.get(topic) !== binding) return false
    for (const [topic, binding] of before) if (binding.domain === domain && !after.has(topic)) return false
    return true
  }

  /**
   * Whether an entry folds alike at both places: under the same bindings, and in a domain that batches order also with the same
   * rights and, where the time itself counts, at the same time. A batch gives an entry another place than its author's date did.
   */
  #placedAlike(domain: string, a: FoldItem, b: FoldItem): boolean {
    const from = positionOf(a), to = positionOf(b), view = this.#parts.authority.view_
    if (!this.sameBindings_(domain, from, to)) return false
    if (view === null || a.ms === b.ms && from === to) return true
    if (a.ms === undefined || b.ms === undefined) return a.ms === b.ms
    const registers = view.registersAt(from)
    if (registers !== view.registersAt(to)) return false
    return a.ms === b.ms || !this.#timeCounts(domain, a.id, to)
  }

  /** Whether what an entry comes to depends on the time of its batch: a batch program is told it, and it says in which window a guest's entry is counted. */
  #timeCounts(domain: string, id: string, placeMs: number): boolean {
    const entry = this.#parts.entries.known.get(domain)?.get(id), view = this.#parts.authority.view_!
    if (entry === undefined || view.account(entry.by, placeMs) === undefined && !isJoined(view.registersAt(placeMs), entry.by)) return true
    const engine = this.#parts.domains.engines_.get(domain)
    return entry.commands.some(({ topic }) => { const hash = engine?.programAt(topic); return hash === undefined || isBatch(this.#parts.modulePrograms?.get(hash, domain)) })
  }

  /**
   * How many of `rows`, from the first, `items` folded in the same order and at an equal place (`#placedAlike`): a batch
   * that settles an entry gives it the batch's position, and the topic may have been bound anew before that.
   * Items without a time are settled ones, whose position never changes.
   */
  foldedAlike_(domain: string, items: readonly (FoldItem | { readonly id: string })[], rows: readonly FoldItem[]): number {
    let n = 0
    for (; n < items.length && n < rows.length; n++) {
      const item = items[n]!, row = rows[n]!
      if (item.id !== row.id || ('t' in item && (item.late !== row.late || !this.#placedAlike(domain, item, row)))) break
    }
    return n
  }

  keepLive_(domain: string, engine: DomainFoldEngine, rows: readonly FoldItem[], kept: { count: number; engine: DomainFoldEngine }[], settled: { readonly engine: DomainFoldEngine; readonly applied: number },
    under?: Pick<LiveRun, 'authorityVersion' | 'authorityIds' | 'withdrawn' | 'base'>): void {
    const view = this.#parts.authority.view_
    this.liveFolds_.set(domain, {
      engine, items: rows.map(itemOf), kept: keptLiveCopies(kept, rows.length), settled,
      // The authority its entries folded under: one that changed since is noticed (`liveStanding`)
      authorityVersion: under?.authorityVersion ?? view?.version ?? -1,
      authorityIds: under?.authorityIds ?? new Set(view?.entries().keys() ?? []), withdrawn: under?.withdrawn ?? this.withdrawnNow_(domain),
      base: under === undefined ? this.#parts.bases.checkpointBases_.get(domain) : under.base,
    })
  }

  /** What each domain's entries that are not final yet came to. */
  readonly #tails = new Map<string, FoldedTail>()

  /** `domain`'s tail, with only what the authority of now judges the same. */
  tailOf_(domain: string): FoldedTail {
    let tail = this.#tails.get(domain)
    if (tail === undefined) this.#tails.set(domain, tail = new FoldedTail())
    const view = this.#parts.authority.view_
    return view === null ? tail : tail.judgedBy(view.version, view.entries())
  }

  keepFolded_(domain: string, row: LogRow, folded: FoldedFact, authorityVersion: number): void {
    this.tailOf_(domain).put(row.id, folded, { at: positionOf(row), ms: row.ms }, authorityVersion, this.#parts.decisions.byDomain_.get(domain)?.finalThroughMs != null)
  }

  dropLive_(domain: string): void {
    this.liveFolds_.delete(domain)
    this.#tails.delete(domain)
  }

  /** How many entries of the kept live fold are the start of `rows` and still fold as they did (-1: none, not even its base). */
  #liveValid(domain: string, held: FoldBasis, rows: readonly FoldItem[]): number {
    return Math.min(this.foldedAlike_(domain, held.items, rows), this.liveStanding_(domain, held))
  }

  /**
   * Where the kept live fold of `domain` can go on for `rows`. Its entries stay folded as far as they
   * are still the start of `rows` under the same bindings and no authority entry was added at or before
   * them (an entry folds under the authority as of its author time); the latest withdrawals apply to every entry, so a
   * change there keeps nothing. The live engine itself goes on when all of it stands and its
   * bindings (brought to the latest after each rebuild) are still those as of its last entry; else
   * its kept copy furthest along that stands.
   */
  resumeLive_(domain: string, rows: readonly FoldItem[], atLeast: number): { readonly count: number; readonly whole: boolean; engine(): DomainFoldEngine; readonly kept: readonly { count: number; engine: DomainFoldEngine }[] } | null {
    const held = this.liveFolds_.get(domain)
    if (held === undefined) return null
    const valid = this.#liveValid(domain, held, rows)
    if (valid < 0) return null
    const last = held.items[held.items.length - 1]
    if (valid === held.items.length && valid >= atLeast && this.#parts.domains.engines_.get(domain) === held.engine && this.liveStands_(domain, last, rows[valid])) {
      return { count: valid, whole: true, engine: () => held.engine, kept: held.kept }
    }
    // Only copies of what still stands go on being kept
    const standing = held.kept.filter(k => k.count <= valid)
    const copy = standing.findLast(k => k.count >= atLeast)
    if (copy === undefined) return null
    return { count: copy.count, whole: false, engine: () => copy.engine.clone(), kept: standing }
  }

  /** The live folds going on, by domain. */
  readonly runs_ = new Map<string, LiveRun>()

  /**
   * Start folding `todo` onto `from.engine`, which holds `from.items`. Returns at once: the run goes
   * on, entries may join it (`join`), and `end` runs when nothing of it is left to fold.
   */
  startRun_(domain: string, from: { readonly engine: DomainFoldEngine; readonly items: readonly FoldItem[]; readonly visible: boolean; readonly behind?: string | undefined; readonly tried?: Set<string>; readonly drops?: number; readonly withdrawn?: ReadonlySet<string>; readonly finalCount: number }, todo: readonly LogRow[],
    committed: (run: LiveRun) => void, end: (run: LiveRun, stopped: FoldInterruptedError | null) => Promise<void> | void): LiveRun {
    const view = this.#parts.authority.view_
    let over!: () => void
    const run: { -readonly [K in keyof LiveRun]: LiveRun[K] } = {
      engine: from.engine, items: [...from.items, ...todo.map(itemOf)], committed: from.items.length,
      authorityVersion: view?.version ?? -1,
      authorityIds: new Set(view?.entries().keys() ?? []), withdrawn: from.withdrawn ?? this.withdrawnNow_(domain),
      base: this.#parts.bases.checkpointBases_.get(domain), drops: from.drops ?? this.foldDrops_(domain), tried: from.tried ?? new Set(), visible: from.visible, ...(from.behind === undefined ? {} : { behind: from.behind }), boundAt: null,
      finalCount: from.finalCount,
      joined: new Set(), waiting: new Map(), over: new Promise<void>(resolve => { over = resolve }), done: Promise.resolve(),
    }
    this.runs_.set(domain, run)
    this.#runCommitted.set(run, committed)
    if (run.visible) this.#parts.domains.engines_.set(domain, run.engine)
    run.engine.moved = () => { this.#foldMoved(domain) }
    this.folding_.add(domain)
    this.#parts.idle.prefetcher_?.preempt('all', 'finish')
    const work = async () => {
      let stopped: FoldInterruptedError | null = null
      try {
        run.joined.add(this.foldRows_(run.engine, domain, todo, { ...this.#runOptions(domain, run), after: from.items.at(-1), last: t => { run.boundAt = t } }))
        // An entry may join while the last of the others end
        while (run.joined.size > 0) {
          const [next] = run.joined
          try { await next } catch (err) {
            if (!(err instanceof FoldInterruptedError)) throw err
            stopped ??= err
          }
          run.joined.delete(next!)
        }
        run.boundAt = null
        if (run.halted === true) stopped = null
        if (stopped !== null) this.stoppedAt_(domain, run.items.slice(run.committed), stopped)
        await end(run, stopped)
      } catch (err) {
        // It stopped part way: nothing goes on from it
        this.dropLive_(domain)
        throw err
      } finally {
        // Dropped meanwhile, however it ended: nothing it left stays
        if (run.drops !== this.foldDrops_(domain)) { this.dropLive_(domain); this.#parts.folding.settledEngines_.delete(domain) }
        this.runs_.delete(domain)
        this.folding_.delete(domain)
        run.engine.moved = null
        over()
        this.#foldMoved(domain)
      }
    }
    run.done = work()
    run.done.catch(() => undefined)
    return run
  }

  /**
   * `done`, the end of `run`, or sooner: once everything it holds now is folded and shown, while it
   * goes on with entries that joined since. Those may never stop coming.
   */
  foldedThrough_(domain: string, run: LiveRun, done: Promise<void>): Promise<void> {
    const last = run.items.at(-1)?.id
    if (last === undefined || run.committed === run.items.length) return done
    let at = run.committed, ended = false
    const shown = async (): Promise<void> => {
      // What is folded stays at its place: entries join behind it
      for (let passed = false; ;) {
        while (!passed && at < run.committed) passed = run.items[at++]!.id === last
        if (passed && run.committed < run.items.length) {
          // One that folds again what readers see is shown when it ends: nothing more joins it now
          if (!run.visible) await this.#parts.folding.inDomain_(domain, () => run.over)
          return run.visible ? undefined : done
        }
        const moved = ended || this.runs_.get(domain) !== run ? undefined : this.nextFoldMove_(domain)
        if (moved === undefined) return done
        await moved
      }
    }
    done.then(() => { ended = true }, () => { ended = true })
    return Promise.race([done, shown()])
  }

  /** How often each domain's fold moved on, and who waits for it to. */
  readonly foldMoves_ = new Map<string, { count: number; waiting: (() => void)[] }>()

  /**
   * `done`, the end of the fold going on in `domain`, or sooner: once every entry in it is shown except those that rest on writes of this device
   * whose programs still run. Whoever wrote one waits for it (`authorCommand`); no sync and no neighbour's entry does.
   */
  foldedBesideOwn_(domain: string, done: Promise<void>): Promise<void> {
    let ended = false
    const beside = async (): Promise<void> => {
      for (;;) {
        const run = this.runs_.get(domain)
        if (ended || run === undefined) return done
        if (this.heldByOwn_(domain)) return
        await this.nextFoldMove_(domain)
      }
    }
    done.then(() => { ended = true }, () => { ended = true })
    return Promise.race([done, beside()])
  }

  #foldMoved(domain: string): void {
    const moves = this.foldMoves_.get(domain)
    if (moves === undefined) { this.foldMoves_.set(domain, { count: 1, waiting: [] }); return }
    moves.count++
    for (const go of moves.waiting.splice(0)) go()
  }

  /** The next time the fold of `domain` going on finishes an entry or ends (undefined: none is going on). */
  nextFoldMove_(domain: string): Promise<void> | undefined {
    if (!this.runs_.has(domain)) return undefined
    const moves = this.foldMoves_.get(domain) ?? { count: 0, waiting: [] }
    this.foldMoves_.set(domain, moves)
    return new Promise(resolve => { moves.waiting.push(resolve) })
  }

  readonly #runCommitted = new WeakMap<LiveRun, (run: LiveRun) => void>()

  #runOptions(domain: string, run: LiveRun): FoldRowsOptions {
    return {
      live: true, tried: run.tried,
      committed: (row, folded) => {
        if (run.committed >= run.finalCount) this.keepFolded_(domain, row, folded, run.authorityVersion)
        run.committed++
        this.#parts.claims.claimsDue_()
        this.#runCommitted.get(run)?.(run)
        if (!run.visible && row.id === run.behind) queueMicrotask(() => { this.#reveal(domain, run) })
      },
      shown: ({ id }, outcomes) => {
        if (!run.visible) return
        run.waiting.get(id)?.(outcomes)
        run.waiting.delete(id)
        this.#showRun(domain, run)
      },
    }
  }

  /** Readers go over to `run`, which holds what they saw so far: a long run in it keeps nothing else from them. */
  #reveal(domain: string, run: LiveRun): void {
    if (run.visible || this.#parts.life.closing_ !== null || this.runs_.get(domain) !== run || run.drops !== this.foldDrops_(domain)) return
    run.visible = true
    this.#parts.domains.engines_.set(domain, run.engine)
    for (const [id, tell] of run.waiting) {
      const outcomes = outcomesIn(run.engine.ahead, id)
      if (outcomes === null) continue
      run.waiting.delete(id)
      tell(outcomes)
    }
    this.#foldMoved(domain)
    this.#showRun(domain, run)
  }

  /** Tell the page what a fold still going on shows by now, a few times a second at most. */
  #showRun(domain: string, run: LiveRun): void {
    this.#parts.claims.due_.in(`show ${domain}`, SHOW_RUN_MS, () => { if (this.runs_.get(domain) === run) this.#parts.life.notifyChange_([domain]) })
  }

  /**
   * Give the fold going on more entries, each at its place in the log. False when it cannot take them:
   * one belongs before an entry already folded, the authority or bindings changed for it, or it ends.
   */
  join_(domain: string, run: LiveRun, rows: readonly LogRow[]): boolean {
    if (run.boundAt === null || !run.engine.folding || run.drops !== this.foldDrops_(domain) || this.liveStanding_(domain, run) !== run.items.length) return false
    const last = run.items[run.committed - 1]
    if (rows.some(r => (last !== undefined && compareFolded(r, last) < 0) || !this.sameBindings_(domain, run.boundAt!, positionOf(r)))) return false
    // What a withdrawn entry leaves before one of them, and after all that this fold was given, is still to come
    if (rows.some(r => this.#parts.programs.marksBetween_(domain, run.items.at(-1), r))) return false
    // The engine places an entry that joins by author time among those it has not folded: settled entries are not in that order
    if (rows.some(r => r.rank !== undefined) || run.items.slice(run.committed).some(r => r.rank !== undefined)) return false
    for (const row of rows) {
      let at = run.items.length
      while (at > run.committed && compareFolded(row, run.items[at - 1]!) < 0) at--
      run.items.splice(at, 0, itemOf(row))
    }
    const fold = this.#parts.work.fold_(run.engine, this.#placed(domain, rows, this.#runOptions(domain, run)), run.tried, undefined, domain)
    fold.catch(() => undefined)
    run.joined.add(fold)
    perfCount('session.live-fold.joined', rows.length)
    return true
  }

  /** The outcomes of an entry in `run`: once readers see it folded, or null when the run stopped before it. */
  #outcomeIn(domain: string, run: LiveRun, factId: string): Promise<readonly CommandOutcomeRecord[] | null> {
    const ended = async () => outcomesIn(run.engine.ahead, factId) ?? (run.halted === true ? await this.#outcomeAfter(domain, factId) : null)
    return Promise.race([new Promise<readonly CommandOutcomeRecord[]>(resolve => { run.waiting.set(factId, resolve); this.#foldMoved(domain) }), run.over.then(ended)])
  }

  /** The outcomes of an entry of this device whose fold made way for another: that one is under way, or starts here. */
  async #outcomeAfter(domain: string, factId: string): Promise<readonly CommandOutcomeRecord[] | null> {
    if (this.#parts.life.closing_ !== null) return null
    const run = await this.#parts.folding.inDomain_(domain, async () => {
      if (!this.runs_.has(domain)) await this.#parts.folding.foldHeld_(domain)
      return this.runs_.get(domain)
    })
    if (run !== undefined) return this.#outcomeIn(domain, run, factId)
    const engine = this.#parts.domains.engines_.get(domain)
    return engine === undefined ? null : outcomesIn(engine.ahead, factId)
  }

  /** Whether the fold going on in `domain` has nothing left but writes of this device whose programs run, and what rests on those. */
  heldByOwn_(domain: string): boolean {
    const run = this.runs_.get(domain)
    return run !== undefined && run.visible && run.waiting.size > 0 && run.engine.restsOn(new Set(run.waiting.keys()))
  }

  /** Domains whose fold made way for another that did not start yet: what is shown lacks writes held before now. */
  readonly stoppedShort_ = new Set<string>()

  /**
   * For what the fold going on in `domain` cannot take: resolves once it is over. Where nothing is left of it but long runs of this
   * device it stops there, and the fold after it takes what those come to: they go on meanwhile, each once.
   */
  async makeWay_(domain: string): Promise<void> {
    const run = this.runs_.get(domain)
    if (run === undefined) return
    await this.foldedBesideOwn_(domain, run.over)
    if (this.runs_.get(domain) !== run) return
    run.halted = true
    this.stoppedShort_.add(domain)
    run.engine.halt()
    await run.over
  }

  /**
   * Fold an entry this device authored, held by now: joined to the fold going on, onto the live fold
   * when it sorts after everything that holds and that still stands, else by a rebuild from the
   * furthest kept engine. Briefly, under the domain's lock; `outcomes` follows when it is folded.
   */
  async appendLive_(domain: string, entry: LogEntry, factId: string): Promise<{ readonly outcomes: Promise<readonly CommandOutcomeRecord[] | null> }> {
    const t = entry.head.at!
    const [row] = positioned<LogRow>(this.#parts.lanes.laneRecord_(domain) === undefined ? [{ id: factId, entry, t }] : [{ id: factId, entry, t, ms: t }], this.#parts.lanes.laneRecord_(domain) === undefined ? undefined : this.#parts.lanes.lanePositions_.get(domain)) as [LogRow]
    const going = this.runs_.get(domain)
    if (going !== undefined && this.join_(domain, going, [row])) return { outcomes: this.#outcomeIn(domain, going, factId) }
    if (going !== undefined) {
      // Another fold takes it. Nobody waits for that under the lock, which other writes need
      return { outcomes: this.makeWay_(domain).then(() => this.#outcomeAfter(domain, factId)) }
    }
    const refold = async () => {
      this.#parts.refolding.deferredFoldDomains_.delete(domain)
      const { done } = (await this.#parts.folding.foldHeld_(domain))!
      const run = this.runs_.get(domain)
      const engine = () => this.#parts.domains.engines_.get(domain)!
      return { outcomes: run !== undefined ? this.#outcomeIn(domain, run, factId) : done.then(() => commandTopics(entry).flatMap((_, i) => engine().ahead.getOutcome(factId, i) ?? [])) }
    }
    if (this.#parts.refolding.deferredFoldDomains_.has(domain) || this.stoppedShort_.has(domain)) return refold()
    const held = this.liveFolds_.get(domain)
    if (held === undefined || this.#parts.work.interrupted_.has(domain)) return refold()
    const last = held.items[held.items.length - 1]
    const after = last === undefined || compareFolded(row, last) > 0
    // An entry without commands (one that carries claims for a command of the same time, say) alters zero reducer state, outcomes, or topic heads. Inserting it directly
    // at its canonical provisional position avoids a 50%-chance full domain rebuild on the writer.
    if (!after && commandTopics(entry).length === 0 && this.liveStanding_(domain, held) === held.items.length) {
      let insertAt = held.items.length
      while (insertAt > 0 && compareFolded(row, held.items[insertAt - 1]!) < 0) insertAt--
      if (insertAt >= held.settled.applied) {
        this.#parts.steps.foldedHere_.add(factId)
        this.keepLive_(domain, held.engine, [...held.items.slice(0, insertAt), row, ...held.items.slice(insertAt)], held.kept.filter(k => k.count <= insertAt), held.settled)
        this.#afterAppend(domain)
        return { outcomes: Promise.resolve([]) }
      }
    }
    if (!after || this.resumeLive_(domain, [...held.items, row], held.items.length)?.whole !== true) return refold()
    const kept = [...held.kept]
    const run = this.startRun_(domain, { engine: held.engine, items: held.items, visible: true, finalCount: held.settled.applied }, [row],
      going => { if (going.committed % LIVE_KEEP_EVERY === 0) kept.push({ count: going.committed, engine: going.engine.clone() }) },
      async (going, stopped) => {
        this.#parts.work.setInterruption_(domain, stopped ?? await this.mergeAdds_([...kept.map(k => k.engine), going.engine]))
        this.keepLive_(domain, going.engine, going.items.slice(0, going.committed), kept, held.settled, going)
        this.#afterAppend(domain)
      })
    return { outcomes: this.#outcomeIn(domain, run, factId) }
  }

  /** Puts what entries added to topics of batch programs into them, as a state's root needs it: the earliest fold first, since the others go on from it. What stopped it, if anything did. */
  async mergeAdds_(engines: readonly DomainFoldEngine[]): Promise<FoldInterruptedError | null> {
    for (const engine of engines) if (engine.whole !== engine) {
      try { await engine.mergeAdds() } catch (error) {
        if (error instanceof FoldInterruptedError) return error
        throw error
      }
    }
    return null
  }

  /** What the live fold holds past the final entries, after a write went onto it. */
  #afterAppend(domain: string): void {
    const held = this.liveFolds_.get(domain)!
    const known = this.#parts.entries.known.get(domain)!
    const liveFold = this.#parts.folding.shownFolds_.get(domain) ?? { ...NOTHING_FOLDED, settledCount: held.settled.applied }
    this.#parts.folding.shownFolds_.set(domain, { ...liveFold, provisional: held.items.slice(liveFold.settled.length).flatMap(r => known.get(r.id) ?? []) })
    this.#parts.saving.captureFold_(domain)
    perfCount('session.live-fold.appended')
  }
}
