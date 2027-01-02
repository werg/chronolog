import { perfCount, ROOT_TOPIC } from '@chronolog/canonical'
import type { DomainFoldEngine } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { keptEntry, votesDomain } from './entry-log.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import { baseOf, checkpointBaseRecord, type EarlierVotes, type LogBase, standingAt } from './log-session-checkpoint-format.js'
import type { SessionCommands } from './log-session-commands.js'
import type { SessionDecisions } from './log-session-decisions.js'
import type { SessionDomains } from './log-session-domains.js'
import { endsIn } from './log-session-ends.js'
import type { SessionFoldSaving } from './log-session-fold-saving.js'
import { earlierParts, type FoldItem, OWN_BASE_EVERY, OWN_BASE_TAIL, type OwnBase, readableFoldSnapshot } from './log-session-fold-snapshot.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLaws } from './log-session-laws.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPast } from './log-session-past.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionSteps } from './log-session-steps.js'
import { loadAfter } from './log-session-store.js'
import type { SessionVoting } from './log-session-voting.js'

/** What `SessionOwnBases` uses of the session. */
export interface SessionOwnBasesParts extends Pick<SessionBase, 'entries' | 'logId' | 'members' | 'piece' | 'states' | 'store' | 'votes'> {
  readonly host: Pick<SessionHost, 'at_'>
  readonly steps: Pick<SessionSteps, 'keepSteps_'>
  readonly programs: Pick<SessionPrograms, 'lagsBehind_' | 'marksBetween_'>
  readonly commands: Pick<SessionCommands, 'logRows_'>
  readonly laws: Pick<SessionLaws, 'readyFor_'>
  readonly authority: Pick<SessionAuthority, 'lacksHistory_' | 'rereading_' | 'view_'>
  readonly bases: Pick<SessionBases, 'checkpointBases_' | 'stale_'>
  readonly lanes: Pick<SessionBatchLanes, 'lanePositions_' | 'laneRecord_' | 'laneRuntime_' | 'restoreLanes_' | 'startLane_'>
  readonly decisions: Pick<SessionDecisions, 'byDomain_' | 'byTopic_' | 'cutReached_' | 'finalityBindings_' | 'forgetDecided_' | 'startVotes_' | 'workedOut_'>
  readonly voting: Pick<SessionVoting, 'votesOn'>
  readonly own: Pick<SessionOwnWrites, 'hasOwnUndecided' | 'origins_'>
  readonly folding: Pick<SessionFolding, 'rebuildDomainEngineNow_' | 'withDomainLock_'>
  readonly live: Pick<SessionLiveFolds, 'dropFolds_' | 'withdrawnNow_'>
  readonly saving: Pick<SessionFoldSaving, 'foldAuthority_' | 'foldSnapshots_' | 'saveFoldsWhole_'>
  readonly past: Pick<SessionPast, 'pastReads_'>
  readonly domains: Pick<SessionDomains, 'domainOf'>
  readonly life: Pick<SessionLife, 'whileOpen_'>
}

/** Starting from a state of this device's own, and bringing back the entries before it. */
export class SessionOwnBases {
  readonly #parts: SessionOwnBasesParts

  constructor(parts: SessionOwnBasesParts) {
    this.#parts = parts
  }

  /** Hold the entry `factId`, if this device's store has it from before its own base (`holdEarlier`). */
  async holdFact(factId: string): Promise<void> {
    for (const domain of [...this.startedOwn_.keys()]) {
      if (this.domainOfFact_(factId) !== undefined) return
      await this.holdEarlier(domain)
    }
  }

  /** The domain holding an entry this device knows (`undefined`: none). */
  domainOfFact_(factId: string): string | undefined {
    for (const [domain, facts] of this.#parts.entries.known) if (facts.has(factId)) return domain
    return undefined
  }

  /** The one each domain starts from next time, as last read or written. */
  readonly ownBases_ = new Map<string, { readonly record: OwnBase; readonly base: LogBase }>()
  /** The domains this session started from one: which, and the published base under it. What lies before it is in the store alone (`holdEarlier`). */
  readonly startedOwn_ = new Map<string, { readonly own: { readonly record: OwnBase; readonly base: LogBase }; readonly published: LogBase | undefined }>()

  /** The published checkpoint `domain` starts from, whatever base of its own this device put on it since. */
  publishedBase_(domain: string): LogBase | undefined {
    return this.startedOwn_.has(domain) ? this.startedOwn_.get(domain)!.published : this.#parts.bases.checkpointBases_.get(domain)
  }

  /**
   * The base a fold of `settled` is kept over, and how many of those entries lie before it. A later one
   * is made once `OWN_BASE_EVERY` entries were settled after the last, of the kept copy of the fold
   * that leaves at least `OWN_BASE_TAIL` of them out, or of the final fold where none does.
   */
  ownBaseFor_(domain: string, settled: readonly FoldItem[], held: { readonly items: readonly FoldItem[]; readonly kept: readonly { count: number; engine: DomainFoldEngine }[] }, final: DomainFoldEngine): { readonly own: { readonly record: OwnBase; readonly base: LogBase } | undefined; readonly before: number } {
    const started = this.startedOwn_.get(domain)?.own
    let own = this.ownBases_.get(domain) ?? started, before = 0
    if (own !== undefined && own !== started) {
      const { last } = own.record
      before = own.base.withdrawn < this.#parts.live.withdrawnNow_(domain).size || this.#parts.authority.view_!.historyThrough(own.base.positionMs) !== own.record.authority ? 0
        : settled.findLastIndex(r => r.id === last) + 1
      // What it was made of folds another way now
      if (before === 0) own = started
    }
    const lane = this.#parts.lanes.laneRecord_(domain) !== undefined
    /** Where a base over the first `n` of them can end, or null. */
    const cutAfter = (n: number): number | null => { const [last, next] = [settled[n - 1]!.t, settled[n]!.t], at = this.#parts.decisions.byTopic_(domain) ? this.cutBy_(domain, next - 1) : last; return last < next && at >= last ? at : null }
    const copy = lane || !settled.every((r, i) => held.items[i]?.id === r.id) ? undefined
      : held.kept.findLast(k => k.engine.whole === k.engine && k.count > before && k.count <= settled.length - OWN_BASE_TAIL && cutAfter(k.count) !== null)
    if (settled.length - before >= OWN_BASE_EVERY * (lane || copy !== undefined ? 1 : 2)) {
      const count = copy?.count ?? settled.length
      const throughMs = copy === undefined ? this.#parts.decisions.workedOut_(domain)?.finalThroughMs ?? null : cutAfter(count)
      // Neither engine has the marks that withdrawn entries left after its last one
      const next = throughMs === null || this.#parts.programs.marksBetween_(domain, settled[count - 1], { t: throughMs, id: 'g' }) ? null
        : this.makeOwnBase_(domain, settled.slice(before, count), count, copy?.engine ?? final, throughMs, own?.record)
      if (next !== null && next.base.throughMs <= (this.#parts.piece?.until.get(domain) ?? Number.POSITIVE_INFINITY)) { own = next; before = count }
    }
    if (own === undefined) this.ownBases_.delete(domain)
    else this.ownBases_.set(domain, own)
    return { own, before }
  }

  /** The state of `engine`, which folded `count` entries since the base, the last of them `entries`, as this device's own base; null where something before the cut may still change. `rows`: its rows, with the exports where the root is compared with a signed one. */
  makeOwnBase_(domain: string, facts: readonly FoldItem[], count: number, engine: DomainFoldEngine, throughMs: number | null, before: OwnBase | undefined, rows = engine.rows()): { readonly record: OwnBase; readonly base: LogBase } | null {
    if (throughMs === null || (facts.length === 0 && before === undefined) || this.#parts.entries.unread(domain) !== undefined || this.#parts.host.at_.prunedBehind.has(domain) || this.#parts.authority.rereading_.has(domain) || this.#parts.bases.stale_.has(domain) || this.#parts.authority.lacksHistory_(domain) !== null || this.#parts.own.hasOwnUndecided(domain, throughMs)) return null
    const log = this.#parts.commands.logRows_(domain, count), { cut, positionMs } = standingAt(this.#parts.authority.view_!, domain, throughMs, log)
    if (cut.authorityMs > (this.#parts.decisions.byDomain_.get(AUTHORITY_DOMAIN)?.finalThroughMs ?? Number.NEGATIVE_INFINITY)) return null
    if (this.#parts.programs.lagsBehind_(engine, domain, positionMs)) return null
    const state = this.#parts.states.save(domain, rows, positionMs, log), base = baseOf(this.#parts.logId, domain, { stateRoot: state.root, cut }, { log, state, before: this.votesBefore_(domain, throughMs) })
    const earlier = earlierParts(facts.map(r => r.id), engine.listOutcomes(), ids => this.#parts.steps.keepSteps_(ids.map(id => ({ id, t: 0 }))), before?.earlier)
    this.#parts.states.parts(domain).put(earlier)
    const on = this.publishedBase_(domain)
    perfCount('session.own-base.made')
    return { base, record: { ...checkpointBaseRecord(base), on: on === undefined ? null : [on.throughMs, on.stateRoot],
      authority: this.#parts.saving.foldAuthority_()!.historyThrough(positionMs), count: (before?.count ?? 0) + facts.length, last: facts.at(-1)?.id ?? before!.last, earlier: earlier.at(-1)?.hash ?? before!.earlier } }
  }

  /** The latest time up to `ms` that somebody can start `domain` from. */
  cutBy_(domain: string, ms: number): number { return this.#parts.decisions.byTopic_(domain) ? this.#parts.members.on?.places.closingBy(domain, ms) ?? Number.NEGATIVE_INFINITY : ms }

  /** The votes on `domain` that whoever starts it at `throughMs` needs from before (`VoteBook.startAt`). */
  votesBefore_(domain: string, throughMs: number): EarlierVotes {
    const ids = new Set([...this.#parts.votes.held_(domain)?.startAt(throughMs) ?? [], ...endsIn(this.#parts.decisions.finalityBindings_(domain)).flatMap(end => (end.throughMs > throughMs ? end.votes : [])), ...this.#parts.members.on?.closings.shows(domain, throughMs) ?? [], ...this.#parts.members.on?.places.shows(domain, throughMs) ?? []])
    return ids.size === 0 ? [] : this.#parts.voting.votesOn(domain).flatMap(({ id, copy, head }) => (ids.has(id) && head.at! <= throughMs ? [[head.at!, copy] as const] : []))
  }

  /** Whether the domain's own base still holds: nothing it was made of counts another way since, and its state is here. */
  async ownBaseHolds_(domain: string): Promise<boolean> {
    const own = this.startedOwn_.get(domain)?.own, view = this.#parts.authority.view_
    if (own === undefined) return true
    if (view === null || view.historyThrough(own.base.positionMs) !== own.record.authority || !this.withdrawnSince_(domain)) return false
    try { await this.#parts.states.open(domain, own.base.state!); return true } catch { return false }
  }

  /** Whether all that the log withdrew of `domain` since its base was made is held here, so that none of it is in the base. */
  withdrawnSince_(domain: string): boolean {
    const withdrawn = this.#parts.live.withdrawnNow_(domain), since = withdrawn.size - (this.#parts.bases.checkpointBases_.get(domain)?.withdrawn ?? 0)
    if (since <= 0) return true
    let held = 0
    for (const id of this.#parts.entries.known.get(domain)?.keys() ?? []) if (this.#parts.entries.outerIds(domain, id).some(alias => withdrawn.has(alias))) held++
    return held >= since
  }

  /** Whether entries of `domain` lie in this device's store that the session does not hold (`holdEarlier`). */
  lacksEarlier(domain: string): boolean { return this.startedOwn_.has(domain) }

  readonly holding_ = new Map<string, Promise<void>>()

  /**
   * Hold the entries of `domain` that lie in this device's store before its own base as well: the
   * whole history as far as the device has it. An open session does without them; whoever asks for
   * what was before (a list of the history, a read of the past, a service that lost the log) waits for
   * this first. It costs what reading them costs. Nothing is folded again: what became of them was kept.
   */
  holdEarlier(name = ROOT_TOPIC): Promise<void> {
    const domain = this.#parts.domains.domainOf(name)
    if (!this.startedOwn_.has(domain)) return Promise.resolve()
    let run = this.holding_.get(domain)
    if (run === undefined) this.holding_.set(domain, run = this.#parts.life.whileOpen_(() => this.#parts.folding.withDomainLock_(domain, () => this.#holdEarlierNow(domain))).finally(() => { this.holding_.delete(domain) }))
    return run
  }

  /** Fold a domain again under its lock because an answer its folds used was false: that may stand in this device's own base too. */
  async foldAnew_(domain: string): Promise<void> {
    this.#parts.live.dropFolds_(domain)
    this.#parts.saving.foldSnapshots_.delete(domain)
    if (this.startedOwn_.has(domain)) await this.#holdEarlierNow(domain, false)
    else await this.#parts.folding.rebuildDomainEngineNow_(domain)
  }

  /** `holdEarlier`, under the domain's lock. `kept`: with what was kept of its folds. */
  async #holdEarlierNow(domain: string, kept = true): Promise<void> {
    const started = this.startedOwn_.get(domain), store = this.#parts.store
    if (started === undefined || store === null) return
    if (kept) await this.#parts.saving.saveFoldsWhole_()
    await store.flush()
    const { published } = started, rows = await store.domainRows(domain, published && loadAfter(published)), snapshot = kept ? await store.foldSnapshot(domain) : undefined
    const entries = rows.entries.flatMap(row => { const entry = this.#parts.entries.row(domain, row.copy) === undefined ? keptEntry(row) : null; return entry === null ? [] : [{ row, entry }] })
    if (rows.votes.length > 0) await this.#parts.entries.take(votesDomain(domain), rows.votes, 'store')
    await this.#parts.laws.readyFor_(entries.map(({ entry }) => entry))
    // From here to the fold in one go: nobody sees half of it
    const known = this.#parts.entries.known.get(domain)!
    this.startedOwn_.delete(domain)
    if (published === undefined) this.#parts.bases.checkpointBases_.delete(domain)
    else this.#parts.bases.checkpointBases_.set(domain, published)
    for (const map of [this.#parts.decisions.cutReached_, this.#parts.decisions.byDomain_, this.#parts.lanes.lanePositions_]) map.delete(domain)
    this.#parts.past.pastReads_?.forget(domain)
    this.#parts.decisions.forgetDecided_(domain)
    this.#parts.lanes.laneRuntime_?.forget(domain)
    this.#parts.decisions.startVotes_(domain, published?.throughMs)
    if (published !== undefined) this.#parts.lanes.startLane_(domain, published)
    this.#parts.lanes.restoreLanes_(rows.certificates, new Map([[domain, rows.batches]]), new Map())
    for (const { row, entry } of entries) this.#parts.entries.hold(domain, row, entry)
    for (const [id, origin] of rows.origins) if (known.has(id) && !this.#parts.own.origins_.has(id)) this.#parts.own.origins_.set(id, origin)
    const own = this.ownBases_.get(domain)
    this.#parts.live.dropFolds_(domain)
    if (own !== undefined) this.ownBases_.set(domain, own)
    if (snapshot !== undefined && readableFoldSnapshot(snapshot, this.#parts.logId, domain)) this.#parts.saving.foldSnapshots_.set(domain, snapshot)
    perfCount('session.earlier.held', entries.length)
    await this.#parts.folding.rebuildDomainEngineNow_(domain)
  }
}

/** What `LogSession` hands on to `SessionOwnBases`. */
export type SessionOwnBasesCalls = Pick<SessionOwnBases, 'holdFact' | 'lacksEarlier' | 'holdEarlier'>
