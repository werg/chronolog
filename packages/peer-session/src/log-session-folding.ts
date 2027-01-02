import { perfCount, perfTimeAsync } from '@chronolog/canonical'
import { claimsIn, sealedClaim } from '@chronolog/derivations'
import { commandIdOf, type DomainFoldEngine, FoldInterruptedError } from '@chronolog/kernel'
import { tryParseCasRef } from '@chronolog/records'
import { domainLabel } from './domain-records.js'
import type { LaneRecord } from './lane-records.js'
import type { DomainDecisions } from './log-anchors.js'
import { compareAuthored } from './log-entries.js'
import { resultRoots } from './log-result-nodes.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import { claimed, type SessionClaims } from './log-session-claims.js'
import type { SessionContent } from './log-session-content.js'
import type { SessionDecisions } from './log-session-decisions.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFoldSaving } from './log-session-fold-saving.js'
import { LIVE_KEEP_EVERY, type LogRow, positioned, positionOf } from './log-session-fold-snapshot.js'
import type { SessionFoldWork } from './log-session-fold-work.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionIdle } from './log-session-idle.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLife } from './log-session-life.js'
import { LIVE_KEPT_COPIES, placeAfter, type SessionLiveFolds, sparseLiveCount } from './log-session-live-folds.js'
import { NO_IDS, type SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionRefolding } from './log-session-refolding.js'
import type { SessionRewriting } from './log-session-rewriting.js'
import type { SessionRoots } from './log-session-roots.js'
import type { SessionStatus } from './log-session-status.js'
import type { LogCheckpointBase } from './log-session-store.js'
import type { FoldedCut, SettledCommandRecord } from './log-session-types.js'
import { errorMessage } from './log-session-wire-limits.js'

/** How often work that needs a domain at rest lets writes go first. */
const DOMAIN_LOCK_YIELDS = 3

export const NOTHING_FOLDED: Omit<FoldedCut, 'engine'> = { settled: [], settledCount: 0, provisional: [], decided: null }

/** What `SessionFolding` uses of the session. */
export interface SessionFoldingParts extends Pick<SessionBase, 'deriveOptions' | 'entries' | 'modulePrograms' | 'states'> {
  readonly host: Pick<SessionHost, 'host' | 'online'>
  readonly claims: Pick<SessionClaims, 'claimAllowed_' | 'fetchClaimNodes_'>
  readonly idle: Pick<SessionIdle, 'prefetcher_'>
  readonly content: Pick<SessionContent, 'fetchContent'>
  readonly programs: Pick<SessionPrograms, 'bindingsAfterCheckpoint_' | 'freshEngine_' | 'programs_' | 'registerStatePrograms_' | 'startFrom_' | 'syncBindings_'>
  readonly authority: Pick<SessionAuthority, 'authorityReadFailed_' | 'authorityReplay_' | 'coverAuthority_' | 'lacksHistory_' | 'rereading_' | 'shows_' | 'view_' | 'waitsThrough_'>
  readonly bases: Pick<SessionBases, 'checkpointBases_'>
  readonly roots: Pick<SessionRoots, 'compareSoon_'>
  readonly lanes: Pick<SessionBatchLanes, 'appStates_' | 'askAppState_' | 'lanePositions_' | 'laneRecord_'>
  readonly decisions: Pick<SessionDecisions, 'decide_'>
  readonly status: Pick<SessionStatus, 'evidenceMoved_'>
  readonly own: Pick<SessionOwnWrites, 'movable_' | 'origins_' | 'ownUndecided_' | 'releaseHeldBack_' | 'revisedWrite' | 'sweepOwnWrites_' | 'unsent_'>
  readonly rewriting: Pick<SessionRewriting, 'scheduleRequeue_'>
  readonly work: Pick<SessionFoldWork, 'interrupted_' | 'setInterruption_'>
  readonly live: Pick<SessionLiveFolds, 'dropLive_' | 'foldDrops_' | 'foldRows_' | 'foldedAlike_' | 'foldedBesideOwn_' | 'foldedThrough_' | 'folding_' | 'heldByOwn_' | 'join_' | 'keepLive_' | 'liveFolds_' | 'liveStanding_' | 'makeWay_' | 'mergeAdds_' | 'resumeLive_' | 'runs_' | 'startRun_' | 'stoppedAt_' | 'stoppedShort_' | 'tailOf_' | 'withdrawnAsIn_' | 'withdrawnNow_'>
  readonly saving: Pick<SessionFoldSaving, 'captureFold_' | 'restoreFold_'>
  readonly refolding: Pick<SessionRefolding, 'cameTo_' | 'rest_' | 'resting_' | 'wakeTouched_'>
  readonly domains: Pick<SessionDomains, 'engines_' | 'specs_'>
  readonly life: Pick<SessionLife, 'notifyChange_'>
}

/** Bringing a domain's engines up to its entries, one piece of work at a time in each. */
export class SessionFolding {
  readonly #parts: SessionFoldingParts

  constructor(parts: SessionFoldingParts) {
    this.#parts = parts
  }

  /** Each domain's settled prefix, applied once: a sync applies only the records it added. `withdrawn`: the withdrawals it was folded under. */
  readonly settledEngines_ = new Map<string, { readonly engine: DomainFoldEngine; applied: number; readonly withdrawn: ReadonlySet<string> }>()

  readonly settledHistory_ = new Map<string, SettledCommandRecord[]>()
 // domain -> ordered settled commands with exact links
  readonly settledFactIds_ = new Map<string, Set<string>>()

 // topics with prior fold content fetches (warm CoW deltas)
  /**
   * Per domain, what the live engine folded: the first `settledCount` records of `settled`, then
   * `provisional` in fold order. Never changed in place (a snapshot keeps it): a settled record
   * inserted inside that prefix copies the history array first.
   */
  readonly shownFolds_ = new Map<string, Omit<FoldedCut, 'engine'>>()

  /**
   * Run `fn` alone among this domain's engine changes. A rebuild reads how far the settled engine
   * got, awaits, then records how far it got: two at once (a sibling tab's notice during a host
   * sync) would both apply the same settled entries, and an author applying to an engine a rebuild is
   * about to replace would vanish from view.
   */
  /** `fn` alone in `domain`, for the short steps that start or join its fold: a fold may be going on. */
  inDomain_<T>(domain: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.domainLocks_.get(domain) ?? Promise.resolve()
    const run = prev.then(fn, fn)
    const settledRun = run.then(() => undefined, () => undefined)
    this.domainLocks_.set(domain, settledRun)
    void settledRun.then(() => {
      if (this.domainLocks_.get(domain) === settledRun) this.domainLocks_.delete(domain)
    })
    return run
  }

  readonly domainLocks_ = new Map<string, Promise<void>>()

  /**
   * `fn` alone in `domain` with its fold at rest, for what needs the ordered state still (a
   * checkpoint, a final read). It lets writes that come meanwhile go first, a few times: they join
   * the fold going on, which may take long.
   */
  async withDomainLock_<T>(domain: string, fn: () => Promise<T>): Promise<T> {
    for (let tries = 0; ; tries++) {
      const last = tries >= DOMAIN_LOCK_YIELDS
      const got = await this.inDomain_(domain, async () => {
        if (this.#parts.live.runs_.has(domain)) {
          // Its own long run holds up no write of this device: those need the lock
          if (!last || this.#parts.live.heldByOwn_(domain)) return null
          await this.#parts.live.runs_.get(domain)?.over
        }
        return { value: await fn() }
      })
      if (got !== null) return got.value
      await this.#parts.live.runs_.get(domain)?.over
    }
  }

  /**
   * Bring `domain`'s fold to what this device holds: joined to the fold going on, when it can be.
   * Ends with the fold at rest; with `until` `'held'`, once what is held now is folded, though more may join;
   * with `'others'`, sooner still: once nothing is left but writes of this device whose author waits for them, and what rests on those (`foldedBesideOwn`).
   */
  async rebuildDomainEngine_(domain: string, until: 'rest' | 'held' | 'others' = 'rest', tries = 0): Promise<void> {
    const lacks = this.#parts.authority.lacksHistory_(domain)
    if (this.#parts.authority.authorityReplay_ !== null || lacks === 'fold' || (lacks === 'finality' && !(this.#parts.authority.shows_(domain) && (this.#parts.authority.authorityReadFailed_ || !this.#parts.host.online)))) {
      try { await this.#parts.authority.coverAuthority_([domain]) }
      catch (cause) {
        // This device never had it, and what it holds of it cannot be judged yet: the next pull tries
        // again. Without the finality alone it goes on
        if (this.#parts.authority.lacksHistory_(domain) === 'fold') {
          this.#parts.work.setInterruption_(domain, new FoldInterruptedError({ reason: 'host-fault', detail: errorMessage(cause), cause }))
          return
        }
      }
    }
    if (this.#parts.authority.rereading_.has(domain)) return
    const got = await this.inDomain_(domain, () => this.foldHeld_(domain))
    if (got !== null) return until === 'held' && got.held !== undefined ? got.held() : until === 'others' ? this.#parts.live.foldedBesideOwn_(domain, got.done) : got.done
    if (tries < DOMAIN_LOCK_YIELDS) {
      // It ends first, and this folds after it: not under the lock, where writes would wait for that
      await this.#parts.live.makeWay_(domain)
      return this.rebuildDomainEngine_(domain, until, tries + 1)
    }
    await this.withDomainLock_(domain, () => this.rebuildDomainEngineNow_(domain))
  }

  /** Bring the domain's fold to what is held, and wait for it; under the caller's `withDomainLock`. */
  async rebuildDomainEngineNow_(domain: string): Promise<void> {
    return perfTimeAsync(`fold.rebuild:${domain}`, async () => { await (await this.foldHeld_(domain))!.done })
  }

  /** A write nobody was given, whose command a newer entry of this device carries: a sibling tab wrote it again. */
  #movedElsewhere(factId: string): boolean {
    return this.#parts.own.unsent_.has(factId) && this.#parts.own.revisedWrite(factId) !== undefined
  }

  /**
   * Of `rows`, which the signers refused, this device's writes that came too late and are still to be written again. They show until then, as what they
   * are: written here, and not final. So they stand behind all that is final, and before what was written later.
   */
  #lateRows(domain: string, rows: readonly LogRow[]): LogRow[] {
    const own = this.#parts.own.ownUndecided_.get(domain)
    return own === undefined ? [] : rows.filter(r => own.has(r.id) && this.#parts.own.movable_(domain, r.id)).map(r => ({ ...r, late: true as const }))
  }

  /** The held entries `domain` folds, in log order, and how many of them are final. */
  heldRows_(domain: string): { readonly rows: LogRow[]; readonly finalCount: number; readonly base: LogCheckpointBase | undefined; readonly decided: DomainDecisions | null } {
    const decided = this.#parts.decisions.decide_(domain)
    const decisions = decided?.decisions
    const through = decided?.finalThroughMs ?? null
    const base = this.#parts.bases.checkpointBases_.get(domain), waits = this.#parts.authority.waitsThrough_(domain)
    // A withdrawn entry never happened: the latest withdrawals apply wherever it stands
    const withdrawn = this.#parts.live.withdrawnNow_(domain)
    const lane = this.#parts.lanes.laneRecord_(domain)
    if (lane !== undefined) return { ...this.laneRows_(domain, lane, withdrawn), base, decided }
    const held: LogRow[] = [...this.#parts.entries.known.get(domain)!]
      .map(([id, entry]) => ({ id, entry, t: entry.head.at! }))
      .filter(r => !withdrawn.has(r.id) && r.t > waits && !this.#movedElsewhere(r.id))
    const late = this.#lateRows(domain, held.filter(r => decisions?.get(r.id) === 'refused'))
    const rows = held.filter(r => decisions?.get(r.id) !== 'refused' && !(base && r.t <= base.throughMs))
    const again = this.#writtenAgain(rows.filter(r => decisions?.get(r.id) === undefined), [])
    const shown = again.size === 0 ? rows : rows.filter(r => !again.has(r.id))
    shown.sort(compareAuthored)
    // The final prefix: every entry at or before the cut is decided (refused ones are out) and held
    const finalCount = through === null ? 0 : shown.filter(r => r.t <= through).length
    if (late.length === 0) return { rows: shown, base, decided, finalCount }
    return { rows: positioned([...shown.slice(0, finalCount), ...[...shown.slice(finalCount), ...late].sort(compareAuthored)], placeAfter(base)), base, decided, finalCount }
  }

  /**
   * Of `open`, entries of others nobody decided yet, those their author has written again (the same request
   * for the same commands: something else under one name is a write of its own), by the newer copy held (among `open` or the `settled` ones): the signers refused the old one, and
   * their statement is only not here yet. A request then shows once while both copies are held.
   */
  #writtenAgain(open: readonly LogRow[], settled: readonly LogRow[]): ReadonlySet<string> {
    const copies = new Map<string, LogRow[]>()
    for (const row of [...open, ...settled]) {
      const request = row.entry.request?.id
      if (request === undefined) continue
      const same = copies.get(request)
      if (same === undefined) copies.set(request, [row])
      else same.push(row)
    }
    if (copies.size === 0) return NO_IDS
    const again = new Set<string>()
    for (const { id, entry, t } of open) {
      // This device's own: `#movedElsewhere`
      if (this.#parts.own.origins_.has(id)) continue
      if (entry.request !== null && copies.get(entry.request.id)?.some(c => c.t > t && c.entry.by === entry.by && commandIdOf(c.entry, 0) === commandIdOf(entry, 0)) === true) again.add(id)
    }
    return again
  }

  /** A lane domain's rows: the final entries in their settled order, then the held entries none has settled, by author time. */
  laneRows_(domain: string, lane: LaneRecord, withdrawn: ReadonlySet<string>): { readonly rows: LogRow[]; readonly finalCount: number } {
    const known = this.#parts.entries.known.get(domain)!
    const base = this.#parts.bases.checkpointBases_.get(domain), waits = this.#parts.authority.waitsThrough_(domain)
    const from = placeAfter(base)
    const settled = lane.order.flatMap((id, rank) => { const entry = known.get(id); return entry === undefined || withdrawn.has(id) ? [] : [{ id, entry, t: entry.head.at!, at: lane.cuts[rank]!, ms: lane.times[rank]!, rank }] })
    const placed = new Set(lane.order), behind = base?.log.settled
    const tail: LogRow[] = [], refused: LogRow[] = []
    for (const [id, entry] of known) {
      const t = entry.head.at!
      if (placed.has(id) || withdrawn.has(id) || t <= waits || this.#movedElsewhere(id)) continue
      if (lane.decisions.get(id) === 'refused') { refused.push({ id, entry, t, ms: t }); continue }
      if (base !== undefined && t <= base.throughMs) continue
      if (behind?.has(id) === true) continue
      tail.push({ id, entry, t, ms: t })
    }
    const again = this.#writtenAgain(tail, settled)
    const rows = positioned<LogRow>([...settled, ...[...tail.filter(r => !again.has(r.id)), ...this.#lateRows(domain, refused)].sort(compareAuthored)], from)
    const last = rows[settled.length - 1]
    const position = last !== undefined ? { at: positionOf(last), ms: last.ms! } : from
    if (position === undefined) this.#parts.lanes.lanePositions_.delete(domain)
    else this.#parts.lanes.lanePositions_.set(domain, position)
    return { rows, finalCount: settled.length }
  }

  /** What `domain` shows is the same under these decisions: only up to when it is final, or what is refused, is another. */
  #showDecided(domain: string, decided: DomainDecisions | null): void {
    this.shownFolds_.set(domain, { ...(this.shownFolds_.get(domain) ?? NOTHING_FOLDED), decided })
    if (this.#parts.status.evidenceMoved_(domain)) this.#parts.life.notifyChange_([domain])
  }

  /**
   * Bring the domain's fold to what is held: `done` resolves when it is and the fold is at rest,
   * entries that joined it meanwhile included; `held` as soon as it is (`foldedThrough`). Under the
   * domain's lock only until the fold goes on. Null when one goes on that cannot take the change: it
   * ends first.
   */
  async foldHeld_(domain: string): Promise<{ readonly done: Promise<void>; held?(): Promise<void> } | null> {
    this.#parts.roots.compareSoon_()
    this.#parts.refolding.wakeTouched_()
    const rested = this.#parts.refolding.resting_.get(domain) === this.#parts.refolding.cameTo_(domain)
    this.#parts.refolding.resting_.delete(domain)
    const view = this.#parts.authority.view_
    const { rows, finalCount, base, decided } = this.heldRows_(domain)
    const going = this.#parts.live.runs_.get(domain)
    if (going !== undefined) {
      if (going.drops !== this.#parts.live.foldDrops_(domain)) return null
      const ids = new Set(going.items.map(r => r.id))
      const fresh = rows.filter(r => !ids.has(r.id))
      if (rows.length - fresh.length !== ids.size) return null
      // One found late stands elsewhere than it did
      if (fresh.some(r => r.late === true)) return null
      if (rows.some(r => r.rank !== undefined || r.late === true)) {
        // A batch settled meanwhile: the run goes on only while it folds in the new order, and takes
        // more entries only while none it still has to fold is settled
        if (this.#parts.live.foldedAlike_(domain, going.items, rows.filter(r => ids.has(r.id))) !== ids.size) return null
        const unfolded = new Set(going.items.slice(going.committed).map(r => r.id))
        if (fresh.length > 0 && rows.some(r => r.rank !== undefined && unfolded.has(r.id))) return null
      }
      if (fresh.length > 0 && !this.#parts.live.join_(domain, going, fresh)) return null
      if (fresh.length === 0 && this.#parts.live.liveStanding_(domain, going) !== going.items.length) return null
      // What turned final meanwhile is kept apart once the fold is at rest
      const done = going.done.then(() => {
        if ((this.shownFolds_.get(domain)?.settled.length ?? 0) < finalCount) return this.rebuildDomainEngine_(domain)
        this.#showDecided(domain, decided)
      })
      return { done, held: () => this.#parts.live.foldedThrough_(domain, going, done) }
    }
    this.#parts.live.stoppedShort_.delete(domain)
    // One that comes while this folds counts for none of it: the fold after it starts over
    const tip = this.#parts.live.liveFolds_.get(domain), drops = this.#parts.live.foldDrops_(domain), withdrawn = this.#parts.live.withdrawnNow_(domain)
    // A withdrawal takes an entry out of the final prefix too, whenever it came
    const before = this.settledEngines_.get(domain), cached = before !== undefined && this.#parts.live.withdrawnAsIn_(domain, before) ? before : undefined
    if (rows.length === 0 && this.#parts.entries.known.get(domain)!.size === 0 && cached !== undefined && cached.applied === 0 &&
        tip !== undefined && tip.items.length === 0 && tip.authorityVersion === (view?.version ?? -1) &&
        !this.#parts.work.interrupted_.has(domain) && this.#parts.domains.engines_.has(domain)) {
      this.#showDecided(domain, decided)
      this.#parts.refolding.rest_(domain, 0, 0, decided)
      return { done: Promise.resolve() }
    }
    this.#parts.live.folding_.add(domain)
    this.#parts.idle.prefetcher_?.preempt('all', 'finish')
    const beganMs = performance.now()
    try {
      const final = rows.slice(0, finalCount)
      const fresh = async () => {
        const engine = this.#parts.programs.freshEngine_(domain)
        if (base) {
          await this.#parts.programs.syncBindings_(engine, domain, base.positionMs, this.#parts.modulePrograms, true)
          await this.#parts.programs.startFrom_(engine, domain, base.state!, base.positionMs)
          await this.#parts.programs.registerStatePrograms_(engine, domain)
        }
        return engine
      }
      const tried = new Set<string>()
      const prefetch = async (items: readonly LogRow[]) => {
        // Cold/multi-entry replay on a trusting replica: prefetch all shallow claim JSON nodes
        // (`outputRoot` & `readsRoot`, never RAM checkpoints or program closures) in one batched
        // `{ links: false }` round instead of one serial 2-hash HTTP RTT per claimed entry.
        const policy = this.#parts.deriveOptions?.policy
        if (this.#parts.host.host === null || policy === undefined || policy.mode === 'execute') return
        // One claim's nodes its own step asks for, with one request too: asked for here first, those that nobody has would be asked for twice
        if (items.filter(r => claimed(r.entry)).length < 2) return
        const cas = this.#parts.modulePrograms!.options.cas
        if (domainLabel(this.#parts.domains.specs_.get(domain)) === 'public') {
          const claimRoots = resultRoots(items.map(r => r.entry), 1024)
          if (claimRoots.length > 0) await this.#parts.content.fetchContent(claimRoots, undefined, { links: false, isPublic: true }).catch(() => undefined)
          return
        }
        const sealed: (readonly [string, string])[] = []
        for (const { entry } of items) for (const claim of claimsIn(entry)) {
          const at = sealedClaim((claim.context as { readonly sealed?: unknown } | null)?.sealed), reads = (claim.context as { readonly reads?: unknown } | null)?.reads
          if (at === undefined || typeof reads !== 'string' || policy.trustedSigners !== '*' && !policy.trustedSigners.has(claim.signerHex) || !this.#parts.claims.claimAllowed_({ signerHex: claim.signerHex, factId: entry.id })) continue
          for (const [ref, place] of [[claim.outputRoot, at[0]], [reads, at[1]]] as const) {
            const hash = tryParseCasRef(ref)
            if (hash !== null && sealed.length < 1024 && await cas.getRaw(hash) === null) sealed.push([hash, place])
          }
        }
        if (sealed.length > 0) await this.#parts.claims.fetchClaimNodes_(domain, [], sealed)
      }
      const previous = this.settledHistory_.get(domain) ?? []
      const reuseCached = cached !== undefined && cached.applied <= finalCount &&
        previous.slice(0, cached.applied).every((e, i) => e.factId === final[i]?.id)
      // A first fold since reopening starts from this device's own fold when it still holds
      const kept = !reuseCached ? await this.#parts.saving.restoreFold_(domain, base, final, rows.slice(finalCount), fresh) : null
      // The live engine goes on from the furthest engine that folded exactly these entries so far: the
      // live fold kept from the last rebuild or write, one of its kept copies, or the fold kept across
      // reopen. Whether an entry is final does not change what it folds to, so an entry folded live stays
      // folded when it turns final.
      const resumed = this.#parts.live.resumeLive_(domain, rows, 0)
      const starts: { readonly count: number; engine(): DomainFoldEngine | Promise<DomainFoldEngine>; readonly whole?: boolean }[] = [
        ...(kept?.live !== undefined ? [{ count: finalCount + kept.live.count, engine: () => kept.live!.engine }] : []),
        ...(resumed !== null ? [resumed] : []),
        ...(kept !== null ? [{ count: kept.applied, engine: () => kept.settled.clone() }] : []),
        ...(reuseCached ? [{ count: cached.applied, engine: () => cached.engine.clone() }] : []),
        { count: 0, engine: fresh },
      ]
      const start = starts.reduce((a, b) => b.count > a.count ? b : a)
      const tail = this.#parts.live.tailOf_(domain)
      // The final prefix is kept apart, for checkpoints and final reads: a copy of the live fold as it
      // passes the cut, or, where the live fold is past it already, the last one gone on with what
      // the live fold's entries came to
      let settled: { engine: DomainFoldEngine; applied: number } | null = null
      let interruption: FoldInterruptedError | null = null
      if (start.count >= finalCount) {
        // The live engine runs what is bound now: nothing may have been bound after the last final entry
        const lastFinal = final.at(-1), boundBefore = () => lastFinal !== undefined && [...view?.latest().registers.bindings.values() ?? []].every(b => b.domain !== domain || b.sinceMs <= positionOf(lastFinal))
        const from = reuseCached && cached.applied < finalCount && final.slice(cached.applied).every(r => tail.has(r.id))
          ? { engine: cached.engine, applied: cached.applied }
          : start.whole === true && start.count === finalCount && this.#parts.programs.programs_.size === 0 && !this.#parts.work.interrupted_.has(domain) && !(reuseCached && cached.applied === finalCount) && boundBefore()
          ? { engine: (await start.engine()).clone(), applied: finalCount }
          : resumed?.kept.filter(k => k.count <= finalCount && k.count > (kept?.applied ?? (reuseCached ? cached.applied : -1))).map(k => ({ engine: k.engine.clone(), applied: k.count })).at(-1) ??
            (kept !== null ? { engine: kept.settled, applied: kept.applied } : reuseCached ? { engine: cached.engine, applied: cached.applied } : { engine: await fresh(), applied: 0 })
        if (from.applied === finalCount && !(reuseCached && cached.applied === finalCount)) perfCount('session.live-fold.promoted', finalCount - (reuseCached ? cached.applied : 0))
        const todo = final.slice(from.applied), again = todo.filter(r => !tail.has(r.id))
        await prefetch(again)
        if (again.length > 0) perfCount('session.live-fold.again', again.length)
        try { await this.#parts.live.foldRows_(from.engine, domain, todo, { live: true, tried, after: final[from.applied - 1], committed: () => { from.applied++ } }) }
        catch (err) {
          if (!(err instanceof FoldInterruptedError)) throw err
          interruption = err
          this.#parts.live.stoppedAt_(domain, todo.slice(err.folded?.facts ?? 0), err)
        }
        settled = from
      }
      // Where the final prefix stops, what does not rest on the entry it stopped at still folds and shows
      const engine = interruption !== null ? settled!.engine.clone() : await start.engine()
      const count = interruption !== null ? settled!.applied : start.count
      const todo = rows.slice(count)
      const onTip = start === resumed && resumed.whole && (rested || tip?.authorityVersion === (view?.version ?? -1))
      const copies = (resumed?.kept ?? []).filter(k => k.count <= count).slice()
      // `keepLive` keeps only the last LIVE_KEPT_COPIES copies and the sparse ones, and a copy costs
      // O(entries folded) (its outcomes): a long refold copies only where a copy is still among them
      // once it completes
      const copyAt = (n: number, total: number) => (n % LIVE_KEEP_EVERY === 0 && n > total - LIVE_KEPT_COPIES * LIVE_KEEP_EVERY) || sparseLiveCount(n, total)
      await prefetch(todo)
      // Readers follow it unless it folds again what they already see: they go over from that in one step
      const visible = tip === undefined ? !this.shownFolds_.has(domain) : (start === resumed && resumed.whole) || count >= tip.items.length
      const seen = this.shownFolds_.get(domain), behind = tip?.items.at(-1)?.id ?? seen?.provisional.at(-1)?.id ?? seen?.settled.at(-1)?.factId
      const run = this.#parts.live.startRun_(domain, { engine, items: rows.slice(0, count), visible, behind, tried, drops, withdrawn, finalCount }, todo, going => {
        if (settled === null && going.committed === finalCount) settled = { engine: going.engine.clone(), applied: finalCount }
        if (copyAt(going.committed, going.items.length)) copies.push({ count: going.committed, engine: going.engine.clone() })
      }, async (going, stopped) => {
        interruption = stopped ?? interruption
        if (count < going.committed) perfCount(start !== resumed ? 'session.live-fold.refolded' : 'session.live-fold.extended', going.committed - count)
        settled ??= { engine: going.engine.clone(), applied: Math.min(going.committed, finalCount) }
        // Before the checkpoint that a boot is installing, whose bundle carries the programs, there is nothing to run them on
        if (view && !interruption && !this.#parts.programs.bindingsAfterCheckpoint_.has(domain)) {
          try { await this.#parts.programs.syncBindings_(going.engine, domain, Number.MAX_SAFE_INTEGER) }
          catch (err) {
            if (!(err instanceof FoldInterruptedError)) throw err
            interruption = err
          }
        }
        interruption = await this.#parts.live.mergeAdds_([...copies.map(k => k.engine), settled.engine, going.engine]) ?? interruption
        // A new key writes all of the state anew: for that it has to be here
        // Nothing settled: the state is as of its checkpoint, and never before the time the authority starts to answer here
        const finalMs = settled.applied > 0 ? positionOf(final[settled.applied - 1]!) : Math.max(base?.positionMs ?? 0, view?.startsAtMs ?? 0)
        for (const [engine, atMs] of [[settled.engine, finalMs], [going.engine, Number.MAX_SAFE_INTEGER]] as const) {
          if (this.#parts.states.anew(domain, atMs)) await engine.hydrate().catch(() => { perfCount('session.state-key.waits') })
        }
        this.settledEngines_.set(domain, { ...settled, withdrawn })
        this.settledFactIds_.set(domain, new Set(final.slice(0, settled.applied).map(r => r.id)))
        const records = final.map(r => ({ factId: r.id, entry: r.entry }))
        this.settledHistory_.set(domain, records)
        if (this.#parts.lanes.appStates_.has(domain)) queueMicrotask(() => { this.#parts.lanes.askAppState_(domain) })
        const unchanged = onTip && going.committed === tip?.items.length && tip.settled.applied === settled.applied
        const stop = this.#parts.work.setInterruption_(domain, interruption)
        this.#parts.domains.engines_.set(domain, going.engine)
        this.#parts.live.keepLive_(domain, going.engine, going.items.slice(0, going.committed), copies, settled, going)
        this.#parts.live.tailOf_(domain).only(new Set(going.items.slice(settled.applied).map(r => r.id)))
        this.#parts.saving.captureFold_(domain, performance.now() - beganMs)
        const known = this.#parts.entries.known.get(domain)!
        this.shownFolds_.set(domain, { decided, settled: records, settledCount: settled.applied, provisional: going.items.slice(finalCount, going.committed).flatMap(r => known.get(r.id) ?? []) })
        if (going.items.length === rows.length) this.#parts.refolding.rest_(domain, this.#parts.entries.known.get(domain)!.size, settled.applied, decided)
        // A write of this device refused as late goes into the open window again; one refused for good is counted
        if (this.#parts.own.sweepOwnWrites_(domain).length > 0) this.#parts.rewriting.scheduleRequeue_()
        else if (this.#parts.own.ownUndecided_.has(domain)) this.#parts.own.releaseHeldBack_(domain)
        // An entry turned final or refused, or the cut moved, with the state unchanged: what the state rests on did change.
        // A fold that stopped where it did before tells nobody anything
        if (this.#parts.status.evidenceMoved_(domain) || !unchanged || stop) this.#parts.life.notifyChange_([domain])
      })
      return { done: run.done, held: () => this.#parts.live.foldedThrough_(domain, run, run.done) }
    } catch (err) {
      this.#parts.live.dropLive_(domain)
      this.#parts.live.folding_.delete(domain)
      throw err
    }
  }
}
