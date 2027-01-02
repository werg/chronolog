import { CONTACT_MS, ContactClock, type ContactTime, type GivenUp } from './contact-clock.js'
import { USUAL_WAIT_MS } from '@chronolog/authority'
import { ROOT_TOPIC, sameStep, type StepName } from '@chronolog/canonical'
import type { LogEntry } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionDecisions } from './log-session-decisions.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFoldSaving } from './log-session-fold-saving.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionRefolding } from './log-session-refolding.js'
import type { SessionStatus } from './log-session-status.js'
import type { SessionSyncing } from './log-session-syncing.js'
import type { FactStatus } from './log-session-types.js'
import type { HeldSince, SettledBatch, Since } from './sequence-runtime.js'

/** What `SessionGivenUp` uses of the session. */
export interface SessionGivenUpParts extends Pick<SessionBase, 'entries' | 'identity' | 'now' | 'options' | 'store'> {
  readonly host: Pick<SessionHost, 'host'>
  readonly authority: Pick<SessionAuthority, 'dropBase_' | 'rereading_' | 'view_'>
  readonly bases: Pick<SessionBases, 'checkpointBases_'>
  readonly lanes: Pick<SessionBatchLanes, 'laneBindings_' | 'laneRecord_' | 'laneRuntime_' | 'lanes_'>
  readonly decisions: Pick<SessionDecisions, 'byDomain_' | 'cutReached_' | 'goesBack_' | 'held_'>
  readonly status: Pick<SessionStatus, 'factStatus'>
  readonly own: Pick<SessionOwnWrites, 'noteOwnWrite_' | 'origins_' | 'revisedWrite'>
  readonly folding: Pick<SessionFolding, 'rebuildDomainEngine_' | 'rebuildDomainEngineNow_' | 'withDomainLock_'>
  readonly live: Pick<SessionLiveFolds, 'dropFolds_'>
  readonly saving: Pick<SessionFoldSaving, 'foldSnapshots_'>
  readonly earlier: Pick<SessionOwnBases, 'foldAnew_' | 'startedOwn_'>
  readonly refolding: Pick<SessionRefolding, 'refold_'>
  readonly sync: Pick<SessionSyncing, 'pullDomain_'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'specs_'>
  readonly life: Pick<SessionLife, 'assertOpen_' | 'closing_' | 'notifyChange_'>
}

/** What a domain gave up when its orderers were lost, and following the next one. */
export class SessionGivenUp {
  readonly #parts: SessionGivenUpParts

  constructor(parts: SessionGivenUpParts) {
    this.#parts = parts
    this.gatherMs_ = parts.options.gatherMs ?? CONTACT_MS
    this.validates = parts.options.validates ?? true
  }

  // --- When another orderer goes on from before what is final here ---

  readonly gatherMs_: number
  /**
   * Whether this device votes while it is there, where a log's members do. Switched off, it doesn't answer the next call, and so votes no more from the period after it on. Until then
   * it does, as the others count on it. Closing the session is always possible too: then they wait for it until the period ends.
   */
  validates: boolean
  readonly contactClock_ = new ContactClock()
  /** By domain and fact: what was final here and is so no more, until this device's person has seen it. */
  readonly #givenUp = new Map<string, Map<string, GivenUp>>()
  readonly #givenUpListeners = new Set<(entries: readonly GivenUp[]) => void>()

  /** Somebody answered this device or sent it something: the service, or a peer over a link. */
  heardFrom(): void {
    const time = this.contactClock_.contact(this.#parts.now(), this.#parts.authority.view_?.latest().registers.signers.waitMs ?? USUAL_WAIT_MS)
    if (time !== null) this.#parts.store?.putContactTime(time)
  }

  /** For how much longer in touch (ms) this device would still give `batch` up by itself, by the waiting time of the log's signers when it was made; 0: its person says. */
  timeLeft_(batch: HeldSince): number {
    const view = this.#parts.authority.view_
    if (view === null) return 0
    const { waitMs } = view.registersAt(Math.max(batch.authorityMs, view.startsAtMs)).signers
    return Math.max(0, waitMs - this.contactClock_.heldMs(batch.since))
  }

  batchesGivenUp_(domain: string, batches: readonly SettledBatch[], endMs: number): void {
    // Whoever went by the rules past their new end does so no more
    if (domain === AUTHORITY_DOMAIN) for (const d of this.#parts.domains.specs_.keys()) {
      const { runtime } = this.#parts.lanes.lanes_
      if (runtime.has(d) && runtime.position(d).chain.authorityMs > endMs) runtime.startAt(d, runtime.base(d))
      if ((this.#parts.decisions.cutReached_.get(d) ?? Number.NEGATIVE_INFINITY) > endMs) this.#parts.decisions.goesBack_(d, endMs, this.#parts.now())
    }
    // The cut goes back with them, and the state is folded again from what stays
    this.#parts.decisions.cutReached_.delete(domain)
    this.#parts.decisions.byDomain_.delete(domain)
    const entries = this.noteGivenUp_(domain, batches)
    this.#parts.store?.putGivenUp(domain, batches.map(b => b.height), entries)
    if (entries.length > 0) queueMicrotask(() => { this.tellGivenUp_(entries) })
  }

  tellGivenUp_(entries: readonly GivenUp[]): void {
    for (const listener of [...this.#givenUpListeners]) {
      try { listener(entries) } catch { /* A listener's failure is its own */ }
    }
  }

  readonly startingOver_ = new Set<string>()
  /** By domain and head: the checkpoints this device left, since the chain goes on from before them. */
  readonly leftBases_ = new Set<string>()

  /** Since when this device has had what it holds of `domain`: a checkpoint it installs now stands for all of that. */
  baseSince_(domain: string): Since {
    return this.#parts.bases.checkpointBases_.get(domain)?.since ?? this.#parts.lanes.laneRuntime_?.runtime.settledAbove(domain, 0)[0]?.since ?? this.contactClock_.since(this.#parts.now())
  }

  /**
   * The next orderer goes on from before the checkpoint `domain` started at here, and this device follows: the domain is read again from
   * its start. If the service keeps no history that old, it starts from a checkpoint of the chain that counts now (`prunedBehind`).
   */
  async startOver_(domain: string): Promise<void> {
    const base = this.#parts.bases.checkpointBases_.get(domain)
    const chain = base?.log.chain ?? null
    if (base === undefined || chain === null || this.#parts.life.closing_ !== null) return
    this.startingOver_.add(domain)
    try {
      // Past a state of its own fold, all of it is in this device's store: from the published one on, the batches there go back one by one
      if (this.#parts.earlier.startedOwn_.has(domain)) {
        const { runtime } = this.#parts.lanes.lanes_, follows = runtime.follows(domain)
        await this.#parts.folding.withDomainLock_(domain, async () => {
          await this.#parts.earlier.foldAnew_(domain)
          if (!follows) return
          runtime.follow(domain)
          await this.#parts.folding.rebuildDomainEngineNow_(domain)
        })
        this.#parts.life.notifyChange_([domain])
        return
      }
      await this.#parts.folding.withDomainLock_(domain, async () => {
        const { height, head } = chain, settled = [...base.log.settled].sort(([a, t], [b, u]) => t - u || (a < b ? -1 : 1)).map(([id]) => id)
        this.leftBases_.add(`${domain}\0${head}`)
        const entries = this.noteGivenUp_(domain, [{ height, order: settled, since: base.since ?? this.contactClock_.since(this.#parts.now()) }, ...this.#parts.lanes.lanes_.runtime.settledAbove(domain, 0)])
        this.#parts.store?.putGivenUp(domain, [], entries)
        this.#parts.live.dropFolds_(domain)
        this.#parts.saving.foldSnapshots_.delete(domain)
        this.#parts.store?.dropFoldSnapshot(domain)
        this.#parts.authority.dropBase_(domain)
      })
      // Out of the service's reach, peers may have it all: the next pull reads it from the start
      if (this.#parts.host.host !== null) await this.#parts.sync.pullDomain_(domain).catch(() => { this.#parts.authority.rereading_.delete(domain) })
      await this.#parts.folding.rebuildDomainEngine_(domain)
      this.#parts.life.notifyChange_([domain])
      const gone = this.givenUp(domain)
      if (gone.length > 0) this.tellGivenUp_(gone)
    } finally { this.startingOver_.delete(domain) }
  }

  noteGivenUp_(domain: string, batches: readonly Pick<SettledBatch, 'height' | 'order' | 'since'>[]): readonly GivenUp[] {
    const step = this.#parts.authority.view_!.latest().registers.signers.step, givenUpMs = this.#parts.now()
    let kept = this.#givenUp.get(domain)
    if (kept === undefined) this.#givenUp.set(domain, kept = new Map<string, GivenUp>())
    const entries: GivenUp[] = []
    for (const { height, order, since } of batches) for (const [place, factId] of order.entries()) {
      // One that is given up twice was final since the first time
      const entry: GivenUp = { domain, factId, height, place, finalMs: kept.get(factId)?.finalMs ?? since.atMs, givenUpMs, step: { number: step.number, hash: step.hash } }
      kept.set(factId, entry)
      entries.push(entry)
      // Its own are looked after again until they are decided: one that comes too late now is written again
      const origin = this.#parts.own.origins_.get(factId)
      if (origin !== undefined) this.#parts.own.noteOwnWrite_(domain, factId, origin)
    }
    return entries
  }

  restoreOrderChanges_(time: ContactTime | null, givenUp: readonly GivenUp[]): void {
    if (time !== null) this.contactClock_.take(time)
    for (const e of givenUp) {
      let kept = this.#givenUp.get(e.domain)
      if (kept === undefined) this.#givenUp.set(e.domain, kept = new Map<string, GivenUp>())
      if (!kept.has(e.factId)) kept.set(e.factId, e)
    }
  }

  /**
   * The entries of `domain` that were final here and fell away when another orderer went on from before them, in their old
   * order, each with what has become of it (of the one written in its place, `again`, where this device had to). They stay on this list until `acknowledgeGivenUp`: whoever saw them as
   * final has to be told.
   */
  givenUp(name = ROOT_TOPIC): readonly (GivenUp & { readonly status: FactStatus; readonly again?: string })[] {
    const domain = this.#parts.domains.domainOf(name)
    const kept = this.#givenUp.get(domain), last = this.#parts.authority.view_?.latest().registers.signers.step
    if (kept === undefined || last === undefined || this.#parts.lanes.laneRuntime_ === null) return []
    const { runtime } = this.#parts.lanes.lanes_, known = this.#parts.decisions.held_(domain), under = new Set(this.#parts.lanes.laneBindings_(domain).filter(b => sameStep(b.step, last)).map(this.#parts.lanes.lanes_.refOf))
    // What a checkpoint stood for and is still final below the last step never fell away
    const stayed = (id: string) => { const ref = runtime.settledUnder(domain, id); return ref !== undefined && !under.has(ref) }
    return [...kept.values()].filter(e => known?.has(e.factId) === true && !stayed(e.factId)).sort((a, b) => a.height - b.height || a.place - b.place).map(e => {
      let now = e.factId
      for (let next = this.#parts.own.revisedWrite(now); next !== undefined && next !== now; next = this.#parts.own.revisedWrite(now)) now = next
      return { ...e, status: this.#parts.status.factStatus(domain, now), ...(now !== e.factId ? { again: now } : {}) }
    })
  }

  /** The entry `factId` of `domain`, if this device wrote it and holds it. */
  ownEntry(name: string, factId: string): LogEntry | null {
    const domain = this.#parts.domains.domainOf(name)
    const entry = this.#parts.entries.known.get(domain)?.get(factId)
    return entry?.by === this.#parts.identity.id ? entry : null
  }

  /** This device's person has seen these (all of `domain`, unless named). */
  acknowledgeGivenUp(name = ROOT_TOPIC, factIds?: readonly string[]): void {
    const domain = this.#parts.domains.domainOf(name)
    const kept = this.#givenUp.get(domain)
    for (const id of factIds ?? [...kept?.keys() ?? []]) if (kept?.delete(id) === true) this.#parts.store?.dropGivenUp(domain, id)
  }

  /** Call `listener` with the entries that fall away, whenever some do. */
  onGivenUp(listener: (entries: readonly GivenUp[]) => void): () => void {
    this.#parts.life.assertOpen_()
    this.#givenUpListeners.add(listener)
    return () => { this.#givenUpListeners.delete(listener) }
  }

  /**
   * What this device would give up if it followed `domain`'s next orderer, who goes on from before what has been final here for
   * longer than the log's waiting time. Only its person can say so (`followOrderer`): somebody with the owner's keys may be taking back
   * what was paid long ago. Null while there is nothing to decide. `earlier`: more than these are missing, from before the checkpoint this device
   * started at, so it can't name them.
   */
  ordererToFollow(name = ROOT_TOPIC): { readonly height: number; readonly step: StepName; readonly earlier: boolean; readonly entries: readonly { readonly factId: string; readonly finalMs: number }[] } | null {
    const domain = this.#parts.domains.domainOf(name), lane = this.#parts.lanes.laneRecord_(domain)
    if (lane?.waiting?.kind !== 'back') return null
    const { height } = lane.waiting, { number, hash } = this.#parts.authority.view_!.latest().registers.signers.step
    return { height, step: { number, hash }, earlier: height < this.#parts.lanes.lanes_.runtime.base(domain).chain.height, entries: this.#parts.lanes.lanes_.runtime.settledAbove(domain, height).flatMap(b => b.order.map(factId => ({ factId, finalMs: b.since.atMs }))) }
  }

  /** This device's person says to go on with the next orderer (`ordererToFollow`). What falls away is entered again where it still counts. */
  async followOrderer(name = ROOT_TOPIC): Promise<void> {
    const domain = this.#parts.domains.domainOf(name)
    this.#parts.life.assertOpen_()
    if (this.ordererToFollow(domain) === null) throw new Error(`NO_ORDERER_TO_FOLLOW: ${domain}`)
    this.#parts.lanes.lanes_.runtime.follow(domain)
    await this.#parts.refolding.refold_([domain])
  }

  /** For how much longer in touch (ms) a final entry could still be given up here with nobody asked; null for one that no batch settled past this device's start. */
  settledFor(domain: string, factId: string): number | null {
    const batch = this.#parts.lanes.laneRuntime_?.runtime.settledAbove(domain, 0).findLast(b => b.order.includes(factId))
    return batch === undefined ? null : this.timeLeft_(batch)
  }
}

/** What `LogSession` hands on to `SessionGivenUp`. */
export type SessionGivenUpCalls = Pick<SessionGivenUp, 'validates' | 'heardFrom' | 'givenUp' | 'ownEntry' | 'acknowledgeGivenUp' | 'onGivenUp' | 'ordererToFollow' | 'followOrderer' | 'settledFor'>
