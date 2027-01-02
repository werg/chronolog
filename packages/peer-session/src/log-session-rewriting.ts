import { perfCount } from '@chronolog/canonical'
import { type DomainFoldEngine, draftOf, FoldInterruptedError, type LogEntry } from '@chronolog/kernel'
import { isReadRefused } from './authority-fold.js'
import { opensWrites } from './authority-asked.js'
import { domainLabel } from './domain-records.js'
import { keptEntry } from './entry-log.js'
import { forkStateDigest } from './log-branch.js'
import { compareAuthored } from './log-entries.js'
import { latestOut, type OwnWrite } from './log-late-writes.js'
import type { SessionAsks } from './log-session-asks.js'
import type { openOwn as OpenOwnFn } from './log-session-authoring.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import { claimed, type SessionClaims } from './log-session-claims.js'
import type { SessionDecisions } from './log-session-decisions.js'
import { commandTopics, type OwnDraft } from './log-session-derivations.js'
import type { SessionDomains } from './log-session-domains.js'
import type { LogRow } from './log-session-fold-snapshot.js'
import type { SessionFoldWork } from './log-session-fold-work.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionGuests } from './log-session-guests.js'
import type { SessionHost } from './log-session-host.js'
import { authoring } from './log-session-later.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionOutbox } from './log-session-outbox.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPast } from './log-session-past.js'
import { syncFromStore } from './log-session-persistence.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionStanding } from './log-session-standing.js'
import type { SessionSteps } from './log-session-steps.js'
import type { OwnMove, StoredRefusal } from './log-session-store.js'
import type { SessionSyncing } from './log-session-syncing.js'
import type { SessionTimes } from './log-session-times.js'
import type { SessionWriting } from './log-session-writing.js'

/** What this device's late writes of one domain are tried on, in one pass over them: the state (null: not asked for yet), and those written again meanwhile that aren't on it. */
interface LateTrial { engine: DomainFoldEngine | null; readonly entries: LogEntry[] }

/** Newer writes of this device a late one is tried against (`#undoesNewer`) before all of them move with it: with more, they do untried. */
const MAX_LATE_CHECKS = 256

/** What `SessionRewriting` uses of the session. */
export interface SessionRewritingParts extends Pick<SessionBase, 'entries' | 'now' | 'store'> {
  readonly host: Pick<SessionHost, 'at_' | 'host' | 'online'>
  readonly standing: Pick<SessionStanding, 'refreshAuthority_'>
  readonly guests: Pick<SessionGuests, 'mayWriteIn_'>
  readonly claims: Pick<SessionClaims, 'abortable_' | 'due_'>
  readonly steps: Pick<SessionSteps, 'factSteps_'>
  readonly programs: Pick<SessionPrograms, 'syncBindings_' | 'trialOf_'>
  readonly outbox: Pick<SessionOutbox, 'pendingOutbox_' | 'writers_'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly bases: Pick<SessionBases, 'awaited_'>
  readonly decisions: Pick<SessionDecisions, 'byDomain_' | 'settlement_'>
  readonly asks: Pick<SessionAsks, 'askThrough_'>
  readonly own: Pick<SessionOwnWrites, 'againAt_' | 'agedAt_' | 'awayUntil_' | 'forgetOwn_' | 'lateRewritable_' | 'madeWhileOut_' | 'noteAway_' | 'noteMoved_' | 'noteOwnWrite_' | 'origins_' | 'ownUndecided_' | 'ownWritesAfter_' | 'pastLimit_' | 'refusedWrites_' | 'releaseHeldBack_' | 'rowOf_' | 'signInOf_' | 'sweepOwnWrites_' | 'unsent_' | 'withdrawal'>
  readonly times: Pick<SessionTimes, 'authorNow_' | 'noteAuthored_' | 'startWriting_' | 'writingNow_'>
  readonly work: Pick<SessionFoldWork, 'fold_' | 'interrupted_'>
  readonly folding: Pick<SessionFolding, 'heldRows_' | 'rebuildDomainEngine_' | 'rebuildDomainEngineNow_' | 'withDomainLock_'>
  readonly live: Pick<SessionLiveFolds, 'epochAt_'>
  readonly past: Pick<SessionPast, 'past_'>
  readonly sync: Pick<SessionSyncing, 'pullDomain_' | 'pullVotes_'>
  readonly writing: Pick<SessionWriting, 'authoringAccess_'>
  readonly domains: Pick<SessionDomains, 'engines_' | 'specs_'>
  readonly life: Pick<SessionLife, 'notifyChange_' | 'persistenceAccess_'>
}

/** Writing again what came too late or was not counted. */
export class SessionRewriting {
  readonly #parts: SessionRewritingParts

  constructor(parts: SessionRewritingParts) {
    this.#parts = parts
  }

  /**
   * Take back a write of this device that nobody was given yet: it was never written. False: it isn't here, or somebody may have it already, and
   * only the log can withdraw it.
   */
  async takeBack(factId: string): Promise<boolean> {
    const domain = this.#parts.own.unsent_.get(factId)
    if (domain === undefined) return false
    return this.#parts.folding.withDomainLock_(domain, async () => {
      const from = this.#parts.entries.known.get(domain)?.get(factId)
      if (from === undefined || !this.#parts.own.unsent_.has(factId)) return false
      const move: OwnMove = { domain, from, row: this.#parts.own.rowOf_(domain, factId), onlyUnsent: true, origin: null, serving: [], to: [], code: 'withdrawn', reason: 'its author took it back' }
      if (this.#parts.store !== null && await this.#parts.store.moveAuthored([move]) === null) return false
      this.#parts.own.noteMoved_(domain, from, move.code, move.reason)
      this.#parts.own.forgetOwn_(domain, factId)
      await this.#parts.folding.rebuildDomainEngineNow_(domain)
      this.#parts.life.notifyChange_([domain])
      return true
    })
  }

  /** Refused writes of this device whose withdrawal is open: written again only if it is refused (`#requeueNow`). */
  readonly withdrawalOpen_ = new Map<string, string>()

  /** Late writes of this device that stay refused: written again, each would undo a newer write of it. */
  readonly superseded_ = new Set<string>()

  /**
   * This device's live writes after its write `factId` on a topic that one writes, in log order.
   * Other devices can share the identity, so author equality alone is insufficient.
   */
  #newerOwnWrites(domain: string, factId: string): LogRow[] {
    const facts = this.#parts.entries.known.get(domain)
    const entry = facts?.get(factId), origin = this.#parts.own.origins_.get(factId)
    if (facts === undefined || entry === undefined || origin == null) return []
    const topics = new Set(commandTopics(entry)), command = entry.request?.id
    const newer: LogRow[] = []
    for (const [id, f] of facts) {
      const made = this.#parts.own.origins_.get(id)
      // One dated at a time asked for stands at that time
      if (id === factId || made === undefined || (made ?? f.head.at!) <= origin || f.request?.id === command) continue
      if (this.#parts.own.refusedWrites_.has(id) || this.#parts.decisions.byDomain_.get(domain)?.decisions.get(id) === 'refused') continue
      if (commandTopics(f).some(t => topics.has(t))) newer.push({ id, entry: f, t: f.head.at! })
    }
    return newer.sort(compareAuthored)
  }

  /**
   * Whether `moved`, writes of this device written again now in this order, would undo one of
   * `newer` (its writes after them). Topics are opaque, so it is tried on a copy of the state: the
   * moved ones, then each newer one again. Where each of those is still accepted and changes nothing, what it did
   * stands beside the late write (two notes of one topic); a second value of the same record, an
   * append, a removed record or an assumed last write shows as a change or a refusal. Null: the state it would be tried on is not folded yet.
   */
  async #undoesNewer(domain: string, moved: readonly LogEntry[], newer: readonly LogEntry[], beside: LateTrial): Promise<boolean | null> {
    if (newer.length === 0) return false
    const unknown = (error: unknown): null | true => error instanceof FoldInterruptedError && error.reason === 'fact-unfinished' ? null : true
    const state = await this.#withoutLate(domain, beside).catch(unknown)
    if (state === null || state === true) return state
    const engine = state.trial()
    // What a guest has left is asked before (`againAt`), and is less here by the writes that are tried again
    const tryOn = async (f: LogEntry): Promise<boolean> => {
      const outcomes = await this.#parts.work.fold_(engine, [this.#parts.programs.trialOf_(domain, f, { unlimited: true })])
      return outcomes.length > 0 && outcomes.every(o => o.status === 'accepted')
    }
    try {
      await this.#parts.programs.syncBindings_(engine, domain, Number.MAX_SAFE_INTEGER)
      // Refused by its own program it changes nothing: written again, it says why
      let changes = false
      for (const f of moved) if (await tryOn(f)) changes = true
      if (!changes) return false
      const before = engine.rows()
      const changed = (topic: string): boolean => {
        if (!before.states.has(topic)) return false
        const now = engine.getTopicState(topic), was = before.states.get(topic)
        return now !== was && forkStateDigest(now) !== forkStateDigest(was)
      }
      for (const f of newer) if (!await tryOn(f) || commandTopics(f).some(changed)) return true
      return [...engine.changedSince(before)].some(changed)
    } catch (error) {
      return unknown(error)
    }
  }

  /**
   * The state a late write is tried on: `domain`'s without the late ones that only show (`SessionFolding.#lateRows`), and with those of `beside` on top. `true` where a later
   * write read what a late one wrote, so that it can't be folded without it unless its programs run again: it goes behind it then.
   */
  async #withoutLate(domain: string, beside: LateTrial): Promise<DomainFoldEngine | true> {
    const live = this.#parts.domains.engines_.get(domain)
    if (live === undefined) return true
    if (beside.engine === null) {
      const late = new Set(this.#parts.folding.heldRows_(domain).rows.flatMap(r => r.late === true ? [r.id] : []))
      const engine = late.size === 0 || this.#parts.work.interrupted_.has(domain) ? live.trial() : await this.#foldWithout(domain, late)
      if (engine === null) return true
      await this.#parts.programs.syncBindings_(engine, domain, Number.MAX_SAFE_INTEGER)
      beside.engine = engine
    }
    for (const entry of beside.entries.splice(0)) await this.#parts.work.fold_(beside.engine, [this.#parts.programs.trialOf_(domain, entry, { unlimited: true })])
    return beside.engine
  }

  /**
   * Before the outbox goes: where a write of it is older than its window, or the service did not
   * answer last, read what the signers said and settle the late ones. When this looked.
   */
  async checkLateWrites_(): Promise<number> {
    const at = this.#parts.now()
    if (this.#parts.host.host === null || !this.#parts.host.online) return at
    if (!this.#parts.host.at_.answers || this.#parts.own.awayUntil_ === Number.NEGATIVE_INFINITY) this.#parts.own.noteAway_(at)
    const old = new Set(this.#parts.outbox.pendingOutbox_.filter(item => this.#parts.own.agedAt_(item, at)).map(item => item.domain))
    // A request that says nothing about the writes goes first: while it fails, none of them counts as given away
    if (old.size > 0 || (!this.#parts.host.at_.answers && this.#parts.outbox.pendingOutbox_.length > 0)) {
      const reads = await this.#parts.standing.refreshAuthority_()
      this.#parts.host.at_.answers = true
      // The service refuses each write by itself: nothing of the log can be read first
      if (!reads) return at
    }
    for (const domain of old) {
      try {
        await this.#parts.sync.pullDomain_(domain)
      } catch (err) {
        if (!isReadRefused(err)) throw err
      }
      if (!this.#parts.host.at_.prunedBehind.has(domain) && !this.#parts.bases.awaited_.has(domain)) continue
      await this.#parts.sync.pullVotes_(domain)
      await this.#parts.folding.rebuildDomainEngine_(domain)
    }
    if ([...this.#parts.own.ownUndecided_.keys()].some(d => this.#parts.own.sweepOwnWrites_(d).length > 0)) await this.writeLateAgain()
    return at
  }

  /**
   * What becomes of the late write `factId`:
   * - `again`: written again now, and with it `following`, its later writes, in their old order. `after`: the later ones it was judged by;
   * - `waits`: a later one may be with somebody. Until its signers decided it, `following` is kept back (`heldBackWrites`);
   * - `stays`: refused for good. It would undo a write the log has;
   * - `soon`: asked again shortly. `gone`: nothing to do any more.
   */
  async #judgeLate(domain: string, factId: string, beside: LateTrial): Promise<{ readonly kind: 'again'; readonly following: readonly OwnWrite[]; readonly after: readonly OwnWrite[] } | { readonly kind: 'waits'; readonly following: readonly OwnWrite[] } | { readonly kind: 'stays' } | { readonly kind: 'soon' } | { readonly kind: 'gone' }> {
    if (this.#parts.own.againAt_(domain, factId) === null) return { kind: 'gone' }
    const entry = this.#parts.entries.known.get(domain)!.get(factId)!, newer = this.#newerOwnWrites(domain, factId).map(r => r.entry)
    const tried = newer.length <= MAX_LATE_CHECKS
    const undoes = tried ? await this.#undoesNewer(domain, [entry], newer, beside) : true
    if (undoes === null) return { kind: 'soon' }
    // The later ones keep their dates
    if (!undoes) return { kind: 'again', following: [], after: [] }
    const after = this.#parts.own.ownWritesAfter_(domain, factId)
    const free = after.filter(w => w.standing === 'free'), taken = after.filter(w => w.standing === 'taken')
    // None of them goes past a write that keeps its place, where it would undo that one. Those between the same two such writes are tried together
    for (let from = Number.NEGATIVE_INFINITY; ;) {
      const later = taken.filter(w => w.place > from)
      if (later.length === 0) break
      const until = Math.min(...later.map(w => w.place))
      const moved = [...from === Number.NEGATIVE_INFINITY ? [entry] : [], ...free.filter(w => w.place > from && w.place <= until).map(w => w.entry)]
      const harms = await this.#undoesNewer(domain, moved, later.map(w => ({ id: w.id, entry: w.entry, t: w.entry.head.at! })).sort(compareAuthored).map(r => r.entry), beside)
      if (harms === null) return { kind: 'soon' }
      if (harms) {
        // Perhaps it can go without the others after all
        const alone = tried ? true : await this.#undoesNewer(domain, [entry], newer, beside)
        return alone === null ? { kind: 'soon' } : alone ? { kind: 'stays' } : { kind: 'again', following: [], after: [] }
      }
      from = until
    }
    if (after.some(w => w.standing === 'out')) return { kind: this.#parts.decisions.settlement_(domain) === null ? 'stays' : 'waits', following: after }
    // Under its old date a later one may still count where a new one would not
    if (free.length > 0 && (!this.#mayWriteNow(domain, free.flatMap(w => w.topics)) || !this.#expectationsHold(domain, factId, free))) return { kind: 'stays' }
    return { kind: 'again', following: free, after }
  }

  #mayWriteNow(domain: string, topics: readonly string[]): boolean {
    if (this.#parts.guests.mayWriteIn_(domain) || this.#parts.authority.view_?.latest().registers.programsDecide(domain, topics) === true) return true
    return domainLabel(this.#parts.domains.specs_.get(domain)) === 'public' && this.#parts.authority.view_ != null && opensWrites(this.#parts.authority.view_.latest().registers)
  }

  /** Whether each of `free` still finds what it expects (`LogEntry.expects`) once written again behind everything held now. */
  #expectationsHold(domain: string, factId: string, free: readonly OwnWrite[]): boolean {
    const moving = new Set([factId, ...free.map(w => w.id)])
    const expected = free.flatMap(w => this.#parts.decisions.byDomain_.get(domain)?.decisions.get(w.id) === 'refused' ? [] : w.entry.expects).filter(e => e.entry === null || !moving.has(e.entry))
    if (expected.length === 0) return true
    const last = new Map<string, LogRow>()
    const engine = this.#parts.domains.engines_.get(domain)?.ahead
    for (const row of this.#parts.folding.heldRows_(domain).rows) {
      if (row.late !== true && !moving.has(row.id) && engine?.getOutcome(row.id, 0)?.status === 'accepted') for (const t of commandTopics(row.entry)) last.set(t, row)
    }
    return expected.every(e => {
      const held = last.get(e.topic)
      return held === undefined || held.id === e.entry
    })
  }

  /**
   * Write the late writes `first` again, and `following` after them, each as a new entry with its
   * command id dated now: the old ones go and the new ones are stored in one step
   * (`LogSessionStore.moveAuthored`). Several first ones have nothing following. How many it wrote: less where something changed since they were
   * judged, which are then judged again.
   */
  async #writeAgain(domain: string, first: readonly string[], following: readonly OwnWrite[], after: readonly OwnWrite[]): Promise<number> {
    let taken = false
    const written = await this.#parts.folding.withDomainLock_(domain, async () => {
      const facts = this.#parts.entries.known.get(domain)!
      // One being written now has its date already and must not come before these
      const due = first.filter(id => this.#parts.own.againAt_(domain, id) !== null && this.#parts.own.withdrawal(domain, id) === 'none'), factId = due[0]
      if (this.#parts.times.writingNow_(domain).length > 0 || factId === undefined) return []
      const now = following.length > 0 ? this.#parts.own.ownWritesAfter_(domain, factId) : []
      if (following.length > 0 && (now.length !== after.length || now.some((w, i) => w.id !== after[i]!.id || w.standing !== after[i]!.standing))) return []
      const renamed = new Map<string, string>(), made: { readonly from: LogEntry; readonly open: ReturnType<typeof OpenOwnFn> }[] = []
      // By date, the entries that serve a write (previews, claims): they carry its date
      const serving = new Map<number, string[]>()
      for (const { domain: d, factId: id, entry } of this.#parts.outbox.pendingOutbox_) {
        if (d !== domain || commandTopics(entry).length > 0) continue
        const at = entry.head.at!, ids = serving.get(at)
        if (ids === undefined) serving.set(at, [id])
        else ids.push(id)
      }
      const ids = [...due, ...following.map(w => w.id)]
      const from = this.#parts.times.authorNow_(domain, this.#parts.own.lateRewritable_(domain, factId) ? facts.get(factId) : undefined), writing = this.#parts.times.startWriting_(domain, from)
      // Whatever is written while these are signed is dated after all of them
      this.#parts.times.noteAuthored_(from + ids.length - 1)
      try {
        const again = await this.#runsAgain(domain, ids)
        for (const [i, id] of ids.entries()) {
          const old = facts.get(id)
          // Of what it expects, one of these goes by its new id
          const open = old === undefined ? null : await again.of(old, { ...draftOf(old), at: from + i, notes: this.#parts.own.signInOf_(old).notes,
            expects: old.expects.map(e => ({ ...e, entry: e.entry === null ? null : renamed.get(e.entry) ?? e.entry })) })
          if (open === null) {
            if (following.length > 0) return []
            continue
          }
          renamed.set(id, open.entry.id)
          made.push({ from: old!, open })
        }
        if (made.length === 0) return []
        const items = await (await authoring()).signAgain(this.#parts.writing.authoringAccess_, domain, made.map(({ open }) => open)), moves: OwnMove[] = made.map(({ from }, i) => {
          const late = this.#parts.decisions.byDomain_.get(domain)?.decisions.get(from.id) === 'refused', limited = !late && this.#parts.own.pastLimit_(domain, from.id) !== null, { entry, row } = items[i]!
          return {
            domain, from, row: this.#parts.own.rowOf_(domain, from.id), onlyUnsent: !late && !(limited && !this.#parts.own.unsent_.has(from.id)), origin: this.#parts.own.origins_.get(from.id)!,
            serving: (serving.get(from.head.at!) ?? []).filter(s => s !== from.id),
            to: [{ domain, entry, row: { ...row, unsent: true as const }, ...(this.#parts.outbox.writers_ === null ? {} : { writer: this.#parts.outbox.writers_.id }) }],
            ...(late ? { code: 'late', reason: 'authored before a closed window' } : limited ? { code: 'limit', reason: 'past what a guest may write in its window' } : { code: 'moved', reason: 'written again behind an earlier write that came too late' }),
          }
        })
        let forgotten: ReadonlySet<string>, seqs: readonly number[] = []
        if (this.#parts.store === null) {
          if (moves.some(m => m.onlyUnsent && !this.#parts.own.unsent_.has(m.from.id))) return []
          forgotten = new Set(moves.flatMap(m => [m.from.id, ...m.serving]).filter(id => this.#parts.own.unsent_.has(id)))
        } else {
          const stored = await this.#parts.store.moveAuthored(moves)
          if (stored === null) { taken = true; return [] }
          ;({ forgotten, seqs } = stored)
        }
        for (const m of moves) this.#parts.own.noteMoved_(domain, m.from, m.code, m.reason)
        for (const id of forgotten) this.#parts.own.forgetOwn_(domain, id)
        for (const [i, item] of items.entries()) {
          const seq = seqs[i], { factId: id, entry, row } = item
          this.#parts.entries.hold(domain, row, entry)
          if (commandTopics(entry).length > 0) this.#parts.own.noteOwnWrite_(domain, id, moves[i]!.origin)
          this.#parts.own.unsent_.set(id, domain)
          this.#parts.outbox.pendingOutbox_.push(seq === undefined ? item : { ...item, seq })
        }
        await this.#parts.folding.rebuildDomainEngineNow_(domain)
        for (const m of moves) perfCount(`session.ownWrite.rewritten:${m.code}`)
        return items.map(item => item.factId)
      } finally {
        writing.end()
      }
    })
    // One was handed out meanwhile, or a sibling tab was faster: take what the store has
    if (taken) await syncFromStore(this.#parts.life.persistenceAccess_)
    if (written.length > 0) this.#parts.writing.authoringAccess_.notifyAuthored(domain, written)
    return written.length
  }

  /**
   * For writing `ids` again, one after the other: the entry that says the same again. What its run found stays with it, and the clock that run saw, as long
   * as nothing it read has changed. Else it runs once more, by the clock of now. Null: what it rests on isn't folded yet.
   */
  async #runsAgain(domain: string, ids: readonly string[]): Promise<{ of(from: LogEntry, draft: OwnDraft): Promise<ReturnType<typeof OpenOwnFn> | null> }> {
    const { openOwn } = await authoring()
    const ran = (from: LogEntry): boolean => from.clock !== null || claimed(from) || (this.#parts.steps.factSteps_.get(from.id)?.size ?? 0) > 0
    const known = this.#parts.entries.known.get(domain)!, engine = ids.some(id => ran(known.get(id)!)) ? await this.#foldWithout(domain, new Set(ids)) : null
    const folds = async (entry: LogEntry): Promise<boolean | null> => {
      // The run that is stopped before it begins is the one nobody has an answer for
      this.#parts.claims.abortable_.set(entry.id, AbortSignal.abort())
      try {
        await this.#parts.work.fold_(engine!, [this.#parts.programs.trialOf_(domain, entry)])
        return true
      } catch (error) {
        return error instanceof FoldInterruptedError && error.reason === 'fact-unfinished' ? null : false
      } finally { this.#parts.claims.abortable_.delete(entry.id) }
    }
    return {
      of: async (from, draft) => {
        const saw = from.clock ?? from.head.at!, topics = commandTopics(from)
        const kept = ran(from) && draft.at - saw <= (this.#parts.domains.engines_.get(domain)?.clockBehindMs(topics) ?? 0)
        const unclaimed = draft.notes!.filter(n => n.relation !== 'claim')
        // In a private domain what it claims is sealed for who could read at its date. Another epoch by now: it is claimed once more
        const stays = this.#parts.live.epochAt_(domain, from.head.at!) === this.#parts.live.epochAt_(domain, draft.at)
        const same = openOwn(this.#parts.writing.authoringAccess_, domain, { ...draft, clock: kept ? saw : null, ...(stays ? {} : { notes: unclaimed }) })
        if (engine === null) return same
        const holds = await folds(same.entry)
        if (holds !== false) return holds === null ? null : same
        return openOwn(this.#parts.writing.authoringAccess_, domain, { ...draft, clock: null, notes: unclaimed })
      },
    }
  }

  /** A copy of the domain's fold without `ids`, to try facts on. */
  async #foldWithout(domain: string, ids: ReadonlySet<string>): Promise<DomainFoldEngine | null> {
    if (!this.#parts.folding.heldRows_(domain).rows.some(r => ids.has(r.id))) return this.#parts.domains.engines_.get(domain)?.trial() ?? null
    return (await this.#parts.past.past_()).foldWithout(domain, ids)
  }

  #requeueing: Promise<void> | null = null

  /** A refusal read back from the store. */
  restoreRefusal_({ domain, factId, row, code, reason }: StoredRefusal): void {
    this.#parts.own.refusedWrites_.set(factId, { domain, code, ...(reason !== undefined ? { reason } : {}), commandId: keptEntry(row)!.request!.id })
  }

  scheduleRequeue_(): void {
    if (this.#requeueing !== null) return
    this.#requeueing = new Promise<void>(resolve => setTimeout(resolve, 0))
      .then(async () => { await this.#requeueNow() })
      .catch(() => undefined)
      .finally(() => { this.#requeueing = null })
  }

  /** Write again now what is due (tests, and before a sync pushes), and what a checkpoint of `before` would take the place of. */
  async writeLateAgain(before?: { readonly domain: string; readonly throughMs: number }): Promise<number> {
    await this.#requeueing
    return this.#requeueNow(before)
  }

  /**
   * Each write of this device that is due (`againAt`) is signed again as a new entry with the same command id, dated now. Its
   * first entry stays refused (`late`, `limit`); `revisedWrite` names the new one. Returns how many it wrote.
   */
  async #requeueNow(before?: { readonly domain: string; readonly throughMs: number }): Promise<number> {
    this.withdrawalOpen_.clear()
    let written = 0, waiting = false
    const moved = new Set<string>(), superseded = new Set<string>(), behind = new Set<string>()
    // A restart enumerates stored entries by hash. Preserve the fold's original
    // order when assigning fresh times, or an older edit can overwrite a later one.
    const due = [...this.#parts.own.ownUndecided_.keys()].flatMap(d => this.#parts.own.sweepOwnWrites_(d, d === before?.domain ? before.throughMs : undefined)), swept = new Set(due.map(w => w.id))
    for (const { domain, factId: id, entry } of this.#parts.outbox.pendingOutbox_) if (!swept.has(id) && this.#parts.own.madeWhileOut_(domain, entry) && this.#parts.own.againAt_(domain, id) === 0) due.push({ domain, id, entry })
    const retries = due.map(({ id, domain, entry }) => ({ id, domain, t: this.#parts.own.origins_.get(id) ?? entry.head.at! }))
    retries.sort(compareAuthored)
    // Late writes that go without any later one are written together, in one step and with one fold: a device may be back with hundreds
    const alone = new Map<string, string[]>(), trials = new Map<string, LateTrial>()
    const write = async (domain: string, first: readonly string[], following: readonly OwnWrite[] = [], after: readonly OwnWrite[] = []): Promise<void> => {
      const wrote = await this.#writeAgain(domain, first, following, after)
      // Something changed since it was judged
      if (wrote < first.length + following.length) waiting = true
      if (wrote > 0) moved.add(domain)
      written += wrote
    }
    const writeAlone = async (domain: string): Promise<void> => {
      const ids = alone.get(domain)
      alone.delete(domain)
      if (ids !== undefined) await write(domain, ids)
    }
    for (const { id, domain } of retries) {
      // It goes with an earlier late write, or waits with it
      if (behind.has(id)) continue
      if (this.#parts.own.withdrawal(domain, id) === 'open') { this.withdrawalOpen_.set(id, domain); continue }
      let beside = trials.get(domain)
      if (beside === undefined) trials.set(domain, beside = { engine: null, entries: [] })
      const verdict = await this.#judgeLate(domain, id, beside)
      if (verdict.kind === 'gone') continue
      if (verdict.kind === 'stays') { this.superseded_.add(id); superseded.add(domain); continue }
      // What it rests on is still folding: again shortly
      if (verdict.kind === 'soon') { waiting = true; continue }
      for (const w of verdict.following) {
        behind.add(w.id)
        if (this.#parts.own.withdrawal(domain, w.id) === 'open') this.withdrawalOpen_.set(w.id, domain)
      }
      // Once its date is closed it is decided, also where nobody ever got it
      if (verdict.kind === 'waits') { const last = latestOut(verdict.following)!; this.#parts.asks.askThrough_(domain, last.id, last.entry.head.at!); continue }
      if (verdict.following.length === 0) {
        const ids = alone.get(domain), entry = this.#parts.entries.known.get(domain)?.get(id)
        if (ids === undefined) alone.set(domain, [id])
        else ids.push(id)
        if (entry !== undefined) beside.entries.push(entry)
        continue
      }
      await writeAlone(domain)
      await write(domain, [id], verdict.following, verdict.after)
      trials.delete(domain)
    }
    for (const domain of [...alone.keys()]) await writeAlone(domain)
    // One whose withdrawal is open waits for the authority's signers instead (`decideAuthority`)
    if (waiting) this.#parts.claims.due_.in('write again', 250, () => { this.scheduleRequeue_() })
    // Refused for good now: it shows no more, is counted, and its outcome reads as refused
    for (const domain of superseded) {
      this.#parts.own.sweepOwnWrites_(domain)
      await this.#parts.folding.rebuildDomainEngine_(domain)
    }
    for (const domain of this.#parts.domains.specs_.keys()) if (this.#parts.own.releaseHeldBack_(domain)) superseded.add(domain)
    if (moved.size + superseded.size > 0) this.#parts.life.notifyChange_([...new Set([...moved, ...superseded])])
    return written
  }

  /** Whether this device's write `factId` is still to be written again (`againAt`). */
  requeuePending(factId: string): boolean {
    for (const [domain, ids] of this.#parts.own.ownUndecided_) if (ids.has(factId) && this.#parts.own.againAt_(domain, factId) !== null) return true
    return false
  }
}

/** What `LogSession` hands on to `SessionRewriting`. */
export type SessionRewritingCalls = Pick<SessionRewriting, 'takeBack' | 'writeLateAgain' | 'requeuePending'>
