import { perfCount, reportFault } from '@chronolog/canonical'
import type { DomainFoldEngine } from '@chronolog/kernel'
import { domainLabel } from './domain-records.js'
import { ContentPlaceMissing } from './domain-tree.js'
import { claimedContent } from './log-result-nodes.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import { readCheckpointBaseRecord } from './log-session-checkpoint-format.js'
import type { SessionClaims } from './log-session-claims.js'
import type { SessionDomains } from './log-session-domains.js'
import { FOLD_SNAPSHOT_MIN_FACTS, type FoldAuthority, foldDigest, type FoldItem, type FoldSnapshotPart, LOG_FOLD_SNAPSHOT_FORMAT, type LogFoldSnapshot, outcomeParts, partsNamed, positioned, positionOf, readEarlier, readOutcomes } from './log-session-fold-snapshot.js'
import type { SessionFoldWork } from './log-session-fold-work.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLife } from './log-session-life.js'
import { placeAfter, type SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPast } from './log-session-past.js'
import type { SessionPeerAccess } from './log-session-peer-access.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionSteps } from './log-session-steps.js'
import type { LogCheckpointBase } from './log-session-store.js'

/** How long changes to a fold are gathered before it is saved. */
const SAVE_FOLD_MS = 1_000

/** What `SessionFoldSaving` uses of the session. */
export interface SessionFoldSavingParts extends Pick<SessionBase, 'entries' | 'logId' | 'modulePrograms' | 'states' | 'store'> {
  readonly claims: Pick<SessionClaims, 'due_'>
  readonly steps: Pick<SessionSteps, 'keepSteps_' | 'restoreSteps_'>
  readonly programs: Pick<SessionPrograms, 'freshEngine_' | 'registerStatePrograms_' | 'startFrom_' | 'syncBindings_'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly bases: Pick<SessionBases, 'checkpointBases_' | 'madeCheckpoints_'>
  readonly lanes: Pick<SessionBatchLanes, 'laneRecord_'>
  readonly own: Pick<SessionOwnWrites, 'ownUndecided_'>
  readonly work: Pick<SessionFoldWork, 'interrupted_'>
  readonly folding: Pick<SessionFolding, 'settledHistory_' | 'withDomainLock_'>
  readonly live: Pick<SessionLiveFolds, 'bindingsStand_' | 'folding_' | 'liveFolds_' | 'liveStanding_'>
  readonly earlier: Pick<SessionOwnBases, 'foldAnew_' | 'ownBaseFor_'>
  readonly past: Pick<SessionPast, 'pastCheckpoints_' | 'pastReads_'>
  readonly peers: Pick<SessionPeerAccess, 'peerCheckpoints_'>
  readonly domains: Pick<SessionDomains, 'specs_'>
  readonly life: Pick<SessionLife, 'closing_'>
}

/** Keeping folds in the store, and taking them up again. */
export class SessionFoldSaving {
  readonly #parts: SessionFoldSavingParts

  constructor(parts: SessionFoldSavingParts) {
    this.#parts = parts
  }

  // --- This device's own fold, kept across reopen (log-session-fold-snapshot.ts) ---

  /** Folds reopened from the store, each tried once by its domain's first fold. */
  readonly foldSnapshots_ = new Map<string, LogFoldSnapshot>()
  /** Domains whose fold changed since it was last saved. */
  readonly #foldCaptures = new Set<string>()
  /** The digests last saved for each domain (`settled live`), so an unchanged fold is not written again. */
  readonly foldSaved_ = new Map<string, string>()
  /** The parts with outcomes last written for each domain: of its final fold, and of the one shown. */
  readonly #keptOutcomes = new Map<string, readonly [ReturnType<typeof outcomeParts>['made'], ReturnType<typeof outcomeParts>['made']]>()

  /** The states of the checkpoints a domain stands on or keeps, of the one it offers its peers, and of the one it made that waits for votes or the service: their parts stay. */
  #checkpointParts(domain: string): string[] {
    const base = this.#parts.bases.checkpointBases_.get(domain), made = this.#parts.bases.madeCheckpoints_.get(domain)?.state
    return [...(base === undefined ? [] : [base]), ...(this.#parts.past.pastCheckpoints_.get(domain) ?? [])].flatMap(c => c.state?.hash ?? []).concat(this.#parts.peers.peerCheckpoints_.get(domain)?.bundle?.first ?? [], made ?? [])
  }

  foldAuthority_(): FoldAuthority | null {
    const view = this.#parts.authority.view_
    if (view === null) return null
    return { historyThrough: ms => view.historyThrough(ms) }
  }

  /**
   * The engines of this device's own fold of `domain`, when its digest matches what is held now:
   * the settled engine at its count of final entries and, when every final entry is in it, the live
   * engine at its count of provisional ones. A fold that no longer matches is discarded.
   */
  async restoreFold_(domain: string, base: LogCheckpointBase | undefined, final: readonly FoldItem[], provisional: readonly FoldItem[], fresh: () => Promise<DomainFoldEngine>): Promise<{
    readonly settled: DomainFoldEngine; readonly applied: number; readonly live?: { readonly engine: DomainFoldEngine; readonly count: number }
  } | null> {
    const snapshot = this.foldSnapshots_.get(domain)
    if (snapshot === undefined) return null
    this.foldSnapshots_.delete(domain)
    const authority = this.foldAuthority_(), { settled: s, own } = snapshot
    // It counts from this device's own base, if it names one. A session that holds the entries before that as well has what became of them from there
    const kept = own === undefined ? null : readCheckpointBaseRecord(own), before = own === undefined || base?.stateRoot === kept?.stateRoot ? 0 : own.count, from = before === 0 ? base : kept ?? undefined
    const earlier = before === 0 ? [] : await readEarlier(own!.earlier, hashes => this.#parts.states.parts(domain).read(hashes))
    const ids = earlier?.flatMap(e => e.ids)
    if (authority === null || ids?.length !== before || before + s.count > final.length || !ids.every((id, i) => final[i]!.id === id) ||
        (before > 0 && authority.historyThrough(from!.positionMs) !== own!.authority) ||
        foldDigest(this.#parts.logId, domain, from, final.slice(before, before + s.count), s.count, authority) !== s.digest) {
      perfCount('session.fold-snapshot.discarded')
      return null
    }
    const earlierOutcomes = earlier!.flatMap(e => e.outcomes)
    const engineAt = async (part: FoldSnapshotPart, items: readonly FoldItem[]) => {
      if (part.count === 0 && items.length === 0) return fresh()
      const engine = this.#parts.programs.freshEngine_(domain)
      const atMs = items.length > 0 ? positionOf(items[items.length - 1]!) : base !== undefined ? base.positionMs : 0
      await this.#parts.programs.syncBindings_(engine, domain, atMs, this.#parts.modulePrograms, true)
      const outcomes = readOutcomes(part.outcomes, await this.#parts.states.parts(domain).read(part.outcomes))
      if (outcomes === null) return null
      // A part that is neither here nor to be had: the domain is folded again
      try { await this.#parts.programs.startFrom_(engine, domain, part.state, atMs) } catch { return null }
      engine.restoreHistory({ outcomes: [...earlierOutcomes, ...outcomes] })
      await this.#parts.programs.registerStatePrograms_(engine, domain)
      return engine
    }
    this.#parts.states.parts(domain).resume(snapshot.size)
    const applied = before + s.count, settled = await engineAt(s, final.slice(0, applied))
    if (!settled) {
      // Whatever of it was read before the fault: the fold that comes now writes its state anew
      this.#parts.states.forget(domain)
      perfCount('session.fold-snapshot.discarded')
      return null
    }
    let live: { engine: DomainFoldEngine; count: number } | undefined
    const l = snapshot.live
    // (Its digest names how many of its entries were final: an entry settled since then discards it too)
    if (l !== undefined && applied === final.length && l.count <= provisional.length) {
      const items = [...final, ...provisional.slice(0, l.count)]
      if (foldDigest(this.#parts.logId, domain, from, items.slice(before), s.count, authority) === l.digest) {
        const engine = await engineAt(l, items)
        if (engine) live = { engine, count: l.count }
      }
    }
    perfCount('session.fold-snapshot.restored')
    for (const e of earlier!) this.#parts.steps.restoreSteps_(e.steps)
    this.#parts.steps.restoreSteps_(snapshot.steps)
    return { settled, applied, ...(live !== undefined ? { live } : {}) }
  }

  /** Save this domain's fold shortly (`#saveFolds`): a rebuild or a write changed it. The longer it `took`, the sooner: a page that ends before folds it again. */
  captureFold_(domain: string, tookMs = 0): void {
    if (this.#parts.store === null || this.#parts.authority.view_ === null) return
    this.#foldCaptures.add(domain)
    this.#parts.claims.due_.in('save', Math.max(0, SAVE_FOLD_MS - tookMs), () => { this.#saveFolds() })
  }

  /**
   * Write each changed domain's fold as it stands: its settled engine with the final entries it holds,
   * and the live fold over them when it holds every final entry and still stands under the authority
   * (a rebuild after an authority change captures again).
   */
  #saveFolds(): void {
    this.#parts.claims.due_.drop('save')
    const authority = this.foldAuthority_(), cas = this.#parts.modulePrograms?.options.cas
    for (const domain of this.#foldCaptures) {
      this.#foldCaptures.delete(domain)
      if (cas?.storing === true) {
        // It names results that are shown already and still being stored. If the page ends before, they are computed again
        const storing = cas.stored().then(whole => {
          if (whole) {
            this.#foldCaptures.add(domain)
            // It waited already. One that closes saves them itself
            if (this.#parts.life.closing_ === null) this.#saveFolds()
          } else { perfCount('session.fold-snapshot.content-missing'); this.#noteUnsaved(domain, 'CONTENT_NOT_STORED') }
        }).finally(() => { this.#placing.delete(storing) })
        this.#placing.add(storing)
        continue
      }
      if (this.#foldBroken.has(domain)) { this.#saveAnew(domain); continue }
      try { this.#saveFold(domain, authority) } catch (error) {
        if (!(error instanceof ContentPlaceMissing)) { this.#foldNotSaved(domain, error); continue }
        // A private state names new content, which has to be sealed first: then the fold is saved as it stands by then
        const placing = this.#parts.states.placeContent(domain).then(() => { this.captureFold_(domain) }, () => { perfCount('session.fold-snapshot.content-missing') })
          .finally(() => { this.#placing.delete(placing) })
        this.#placing.add(placing)
      }
    }
  }

  readonly #unsavedFolds = new Map<string, string>()
  readonly #unsavedFoldListeners = new Set<() => void>()
  /** Domains whose last save failed: what is in memory of their state's parts may be wrong. */
  readonly #foldBroken = new Set<string>()
  readonly foldingAnew_ = new Map<string, Promise<void>>()

  /** By domain, why this device couldn't save its fold. The entries are all kept, and what is shown is right. Until a save succeeds the log opens slower here: from the last fold that was saved, or from the start. */
  get unsavedFolds(): ReadonlyMap<string, string> { return this.#unsavedFolds }

  onUnsavedFold(listener: () => void): () => void {
    this.#unsavedFoldListeners.add(listener)
    return () => { this.#unsavedFoldListeners.delete(listener) }
  }

  #noteUnsaved(domain: string, why: string | null): void {
    if (why === null ? !this.#unsavedFolds.delete(domain) : this.#unsavedFolds.get(domain) === why) return
    if (why !== null) this.#unsavedFolds.set(domain, why)
    for (const listener of [...this.#unsavedFoldListeners]) {
      try { listener() } catch { /* A listener's failure is its own */ }
    }
  }

  /** A fault of ours, which must end neither a process that has other logs too nor go unseen. */
  #foldNotSaved(domain: string, error: unknown): void {
    this.#foldBroken.add(domain)
    this.foldSaved_.delete(domain)
    this.#keptOutcomes.delete(domain)
    this.#noteUnsaved(domain, error instanceof Error ? error.message : String(error))
    reportFault(error)
  }

  /** Folds `domain` once more from its base and saves that. Where this fails too, the next change tries again, and nothing before it. */
  #saveAnew(domain: string): void {
    if (this.#parts.life.closing_ !== null || this.foldingAnew_.has(domain)) return
    const run = this.#parts.folding.withDomainLock_(domain, async () => {
      this.#foldBroken.delete(domain)
      this.#parts.past.pastReads_?.forget(domain)
      const release = this.#parts.states.renew(domain)
      try { await this.#parts.earlier.foldAnew_(domain) } finally { release() }
      this.captureFold_(domain)
    }).catch((error: unknown) => { if (this.#parts.life.closing_ === null) this.#foldNotSaved(domain, error) }).finally(() => { this.foldingAnew_.delete(domain) })
    this.foldingAnew_.set(domain, run)
  }

  /** Content being sealed or stored for folds that wait to be saved (`#saveFolds`). */
  readonly #placing = new Set<Promise<void>>()

  /** The folds that can be saved, with the content that some of them wait for. */
  async saveFoldsWhole_(): Promise<void> {
    this.#saveFolds()
    while (this.#placing.size > 0) {
      await Promise.all(this.#placing)
      this.#saveFolds()
    }
  }

  #saveFold(domain: string, authority: FoldAuthority | null): void {
    // Folding right now: the fold's end captures it again
    if (this.#parts.live.folding_.has(domain)) return
    const held = this.#parts.live.liveFolds_.get(domain)
    const cached = held?.settled
    // Folded under an authority since changed for its entries: the rebuild that change causes captures again
    if (authority === null || held === undefined || cached === undefined || this.#parts.live.liveStanding_(domain, held) !== held.items.length) return
    // A read failed while the last sums were made: the fold that tries again captures it
    if (cached.engine.whole !== cached.engine || held.engine.whole !== held.engine) return
    const from = this.#parts.bases.checkpointBases_.get(domain)
    const lane = this.#parts.lanes.laneRecord_(domain), places = lane === undefined ? undefined : new Map(lane.order.map((id, i) => [id, { at: lane.cuts[i]!, ms: lane.times[i]! }]))
    const settledItems = positioned((this.#parts.folding.settledHistory_.get(domain) ?? []).slice(0, cached.applied).map(r => ({ id: r.factId, t: r.entry.head.at!, ...places?.get(r.factId) })), placeAfter(from))
    if (settledItems.length !== cached.applied) return
    const standing = !this.#parts.work.interrupted_.has(domain)
      && cached.applied === (this.#parts.folding.settledHistory_.get(domain)?.length ?? 0) && held.items.length > cached.applied
      && settledItems.every((r, i) => held.items[i]!.id === r.id) && this.#parts.live.bindingsStand_(domain, positionOf(held.items[held.items.length - 1]!))
    if (settledItems.length + (standing ? held.items.length - cached.applied : 0) < FOLD_SNAPSHOT_MIN_FACTS) return
    const { own, before } = this.#parts.earlier.ownBaseFor_(domain, settledItems, held, cached.engine)
    const base = own?.base ?? from, count = settledItems.length - before
    // An empty sync can capture the same fold again. Check its inputs before exporting
    // and hashing either engine's entire state (including process and filesystem data).
    const settledDigest = foldDigest(this.#parts.logId, domain, base, settledItems.slice(before), count, authority)
    const liveDigest = standing ? foldDigest(this.#parts.logId, domain, base, held.items.slice(before), count, authority) : undefined
    const key = `${settledDigest} ${liveDigest ?? ''}`
    if (this.foldSaved_.get(domain) === key) return
    // Nothing is settled yet: as of where the authority starts here
    const authorityStart = this.#parts.authority.view_!.startsAtMs, parts = this.#parts.states.parts(domain), finalMs = settledItems.length > 0 ? positionOf(settledItems.at(-1)!) : Math.max(base?.positionMs ?? 0, authorityStart)
    const gone = new Set(settledItems.slice(0, before).map(r => r.id))
    const part = (digest: string, engine: DomainFoldEngine, count: number, atMs: number, which: 0 | 1): FoldSnapshotPart => {
      const { nodes, made } = outcomeParts(engine.listOutcomes().filter(o => !gone.has(o.factId)), this.#keptOutcomes.get(domain)?.[which])
      this.#keptOutcomes.set(domain, which === 0 ? [made, this.#keptOutcomes.get(domain)?.[1] ?? []] : [this.#keptOutcomes.get(domain)?.[0] ?? [], made])
      parts.put(nodes)
      return { count, digest, state: this.#parts.states.save(domain, engine.rows(), atMs), outcomes: made.map(m => m.hash) }
    }
    const settled = part(settledDigest, cached.engine, count, finalMs, 0)
    const live = liveDigest === undefined ? undefined : part(liveDigest, held.engine, held.items.length - settledItems.length, Number.MAX_SAFE_INTEGER, 1)
    const snapshot: LogFoldSnapshot = { format: LOG_FOLD_SNAPSHOT_FORMAT, logId: this.#parts.logId, domain, ...(own !== undefined ? { own: own.record } : {}), settled, ...(live !== undefined ? { live } : {}),
      steps: this.#parts.steps.keepSteps_((standing ? held.items : settledItems).slice(before)), size: parts.size }
    this.#parts.store?.putFoldSnapshot(domain, snapshot)
    // The trees its results name, which the next page opens
    void this.#parts.modulePrograms?.options.cas.keepWhole().catch(() => {})
    this.foldSaved_.set(domain, key)
    this.#noteUnsaved(domain, null)
    perfCount('session.fold-snapshot.saved')
    // The claims of this device's own writes go to the service after them
    const entries = this.#parts.entries.known.get(domain), claimed = [...this.#parts.own.ownUndecided_.get(domain) ?? []].flatMap(id => { const entry = entries?.get(id); return entry === undefined ? [] : claimedContent(entry, domainLabel(this.#parts.domains.specs_.get(domain))!) })
    // A live fold that isn't saved is folded anew soon, and saved then. Until then its parts are only in this store
    if (live !== undefined || held.items.length === cached.applied) this.#parts.states.sweep(domain, finalMs, [...partsNamed(snapshot), ...this.#checkpointParts(domain), ...claimed], async () => await this.#parts.store?.namedParts(domain) ?? [])
  }
}

/** What `LogSession` hands on to `SessionFoldSaving`. */
export type SessionFoldSavingCalls = Pick<SessionFoldSaving, 'unsavedFolds' | 'onUnsavedFold'>
