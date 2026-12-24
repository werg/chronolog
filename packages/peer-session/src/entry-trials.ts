import { FoldInterruptedError, type DomainFoldEngine, type FoldedFact, type LogEntry } from '@chronolog/kernel'
import { positioned, type FoldItem, type FoldPlace } from './log-session-fold-snapshot.js'

/** What of refused entries one sender may have tried, and all of them together, counted in the costliest entries the domain takes. It is there again after `windowMs`. */
export const TRIED = { each: 16, all: 64, windowMs: 60_000 } as const
/** An entry dated further back is tried at the time it is now, which is when a batch would take it. */
const RECENT_MS = 60_000
/** How often a trial begins anew because the fold it follows went on. */
const TURNS = 4
/** For how long an entry that passed counts for the next ones before this device's own fold has it. */
const PASSED_MS = 30_000

export interface TriedRow extends FoldItem { readonly entry: LogEntry }

export interface EntryTrialsHost {
  /** The engine of all that is held of the domain; none while nothing of it is folded. */
  live(domain: string): DomainFoldEngine | undefined
  /** Fold what is held of the domain. */
  begin(domain: string): Promise<unknown>
  /** Another number whenever that fold went on. */
  moves(domain: string): number
  /** When the fold going on has ended. */
  rest(domain: string): Promise<void>
  /** Whether batches order the domain. */
  ordered(domain: string): boolean
  /** Where the settled part ends. */
  place(domain: string): FoldPlace | undefined
  /** The most fuel one entry of the domain may cost. */
  mostFuel(domain: string): number
  /** `given`: what came of some of them, for as long as they read the same. */
  fold(domain: string, engine: DomainFoldEngine, rows: readonly TriedRow[], given: ReadonlyMap<string, FoldedFact>, committed: (row: TriedRow, folded: FoldedFact) => void): Promise<unknown>
  /** An entry passed: the fold of what is held needs not run it again where it reads the same. */
  passed(domain: string, row: TriedRow, folded: FoldedFact): void
  now(): number
}

interface Passed { readonly row: TriedRow; readonly folded: FoldedFact; readonly sinceMs: number }
interface Trial { readonly live: DomainFoldEngine; readonly moves: number; readonly engine: DomainFoldEngine; /** Of what it refused since the last one that passed: asked again, it says the same. */ readonly refused: Set<string> }

/** Work that comes back with time. */
class Allowance {
  /** In parts of the whole. */
  #left = 1
  #atMs = Number.NEGATIVE_INFINITY
  take(part: number, nowMs: number): boolean {
    this.#left = Math.min(1, this.#left + Math.max(0, nowMs - this.#atMs) / TRIED.windowMs)
    this.#atMs = Math.max(this.#atMs, nowMs)
    if (this.#left < part) return false
    this.#left -= part
    return true
  }
  /** How long (ms) until `part` is there. */
  missing(part: number, nowMs: number): number { return Math.ceil(Math.max(0, part - this.#left) * TRIED.windowMs - Math.max(0, nowMs - this.#atMs)) }
  giveBack(part: number): void { this.#left = Math.min(1, this.#left + part) }
}

/**
 * Entries of keys that have no right in a domain whose programs decide by themselves what a key may do (docs/BATCH_PROGRAMS.md).
 * Anybody makes such keys without end, so a signature is no reason to hold what they send. Each entry is tried first, behind all that
 * is held and not ordered yet, one after the other: if the program accepts it, or takes something for it, it is covered. The
 * others leave nothing here. What they cost is counted against who sent them.
 */
export class EntryTrials {
  readonly #host: EntryTrialsHost
  readonly #trials = new Map<string, Trial>()
  readonly #passed = new Map<string, Map<string, Passed>>()
  readonly #queues = new Map<string, Promise<unknown>>()
  readonly #each = new WeakMap<object, Allowance>()
  readonly #all = new Allowance()

  constructor(host: EntryTrialsHost) { this.#host = host }

  /** What came of `entries`, by id: true for one that is covered, and none for one that wasn't tried. `payer`: who answers for the others; `alone`: only for itself. */
  try(domain: string, entries: readonly LogEntry[], payer: object, alone = false): Promise<ReadonlyMap<string, boolean>> {
    const run = (this.#queues.get(domain) ?? Promise.resolve()).then(() => this.#run(domain, entries, payer, alone))
    const over = run.catch(() => undefined).then(() => { if (this.#queues.get(domain) === over) this.#queues.delete(domain) })
    this.#queues.set(domain, over)
    return run
  }

  async #run(domain: string, entries: readonly LogEntry[], payer: object, alone: boolean): Promise<ReadonlyMap<string, boolean>> {
    const out = new Map<string, boolean>()
    let left: readonly LogEntry[] = entries
    for (let turn = 0; left.length > 0 && turn < TURNS; turn++) {
      const trial = await this.#trial(domain)
      if (trial === null) break
      for (const { id } of left) if (trial.refused.has(id)) out.set(id, false)
      left = left.filter(e => !out.has(e.id))
      if (left.length === 0 || !this.#canAffordAny(payer, alone)) break
      const most = this.#host.mostFuel(domain), costs = trial.engine.announced(left)
      const paid = new Map<string, number>()
      for (const [i, { id }] of left.entries()) {
        // One that is refused before it runs costs something as well
        const cost = Math.min(1, Math.max(0.01, costs[i]! / most))
        if (!this.#pay(payer, alone, cost)) break
        paid.set(id, cost)
      }
      const rows = this.#rows(domain, left.filter(e => paid.has(e.id)))
      if (rows.length === 0) break
      let over = true
      try {
        await this.#host.fold(domain, trial.engine, rows, NONE, (row, folded) => {
          const covered = folded.change !== undefined || folded.outcomes.some(o => o.status === 'accepted')
          out.set(row.id, covered)
          if (!covered) { trial.refused.add(row.id); return }
          trial.refused.clear()
          this.#giveBack(payer, alone, paid.get(row.id)!)
          this.#passedOf(domain).set(row.id, { row, folded, sinceMs: this.#host.now() })
          this.#host.passed(domain, row, folded)
        })
      } catch (error) {
        this.#trials.delete(domain)
        for (const { id } of rows) if (!out.has(id)) this.#giveBack(payer, alone, paid.get(id)!)
        if (!(error instanceof FoldInterruptedError)) throw error
        // It rests on what is being folded right now. Anything else this device lacks
        over = error.reason !== 'fact-unfinished'
        if (!over) await this.#host.rest(domain)
      }
      left = over ? [] : left.filter(e => paid.has(e.id) && !out.has(e.id))
    }
    return out
  }

  /** For how long nothing more of `payer` is tried, where the costliest entry is too much for it now; 0: it is not. */
  spentFor(payer: object): number { return this.#each.get(payer)?.missing(1 / TRIED.each, this.#host.now()) ?? 0 }

  #canAffordAny(payer: object, alone: boolean): boolean {
    const now = this.#host.now()
    const own = this.#each.get(payer)
    if (own !== undefined && own.missing(0.01 / TRIED.each, now) > 0) return false
    return alone || this.#all.missing(0.01 / TRIED.all, now) <= 0
  }

  #pay(payer: object, alone: boolean, cost: number): boolean {
    const now = this.#host.now()
    let own = this.#each.get(payer)
    if (own === undefined) this.#each.set(payer, own = new Allowance())
    if (!own.take(cost / TRIED.each, now)) return false
    if (alone || this.#all.take(cost / TRIED.all, now)) return true
    own.giveBack(cost / TRIED.each)
    return false
  }
  #giveBack(payer: object, alone: boolean, cost: number): void {
    this.#each.get(payer)?.giveBack(cost / TRIED.each)
    if (!alone) this.#all.giveBack(cost / TRIED.all)
  }

  #passedOf(domain: string): Map<string, Passed> {
    let passed = this.#passed.get(domain)
    if (passed === undefined) this.#passed.set(domain, passed = new Map<string, Passed>())
    return passed
  }

  /** In the order and at the times this device's own fold will give them. */
  #rows(domain: string, entries: readonly LogEntry[]): TriedRow[] {
    const ordered = this.#host.ordered(domain), now = this.#host.now()
    const rows = entries.map(entry => { const t = entry.head.at!; return { id: entry.id, entry, t, ...(ordered ? { ms: t < now - RECENT_MS ? now : t } : {}) } })
    return positioned(rows.sort((a, b) => a.t - b.t || (a.id < b.id ? -1 : 1)), this.#host.place(domain))
  }

  /** The engine to try the next ones on: with all that is folded here, and what passed since. */
  async #trial(domain: string, turns: number = TURNS): Promise<Trial | null> {
    if (this.#host.live(domain) === undefined) await this.#host.begin(domain)
    const live = this.#host.live(domain), moves = this.#host.moves(domain), before = this.#trials.get(domain)
    if (before !== undefined && before.live === live && before.moves === moves) return before
    this.#trials.delete(domain)
    if (live === undefined) return null
    const passed = this.#passedOf(domain), old = this.#host.now() - PASSED_MS, trial = { live, moves, engine: live.trial(), refused: new Set<string>() }
    for (const [id, { sinceMs }] of passed) if (sinceMs < old || live.ahead.getOutcome(id, 0) !== undefined) passed.delete(id)
    const rows = [...passed.values()]
    if (rows.length > 0) try {
      await this.#host.fold(domain, trial.engine, positioned(rows.map(p => p.row).sort((a, b) => a.t - b.t || (a.id < b.id ? -1 : 1)), this.#host.place(domain)), new Map(rows.map(p => [p.row.id, p.folded])), () => undefined)
    } catch (error) {
      if (!(error instanceof FoldInterruptedError)) throw error
      await this.#host.rest(domain)
      return turns === 0 ? null : this.#trial(domain, turns - 1)
    }
    this.#trials.set(domain, trial)
    return trial
  }
}

const NONE: ReadonlyMap<string, FoldedFact> = new Map()
