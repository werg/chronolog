import { domainLabel } from './domain-records.js'
import type { LogGroupKeys } from './log-application-group-keys.js'
import type { LogLife } from './log-application-life.js'
import type { LogSync } from './log-application-sync.js'
import type { LogRevision } from './log-application-view-types.js'
import type { LogViews } from './log-application-views.js'
import type { LogMaterialized, LogOperation, LogOperationInspection, RefusedRevision } from './log-application-write-types.js'
import type { LogWrites } from './log-application-writes.js'
import type { LogApplicationSession } from './log-application.js'
import type { DomainFinality } from './log-session-types.js'
import type { DomainLogGenesis, LogPrincipalIdentity, LogSession } from './log-session.js'
import { operationError } from './operation-error.js'
import { observeOperation } from './operation-observer.js'
import { ROOT_TOPIC, utf8 } from '@chronolog/canonical'
import type { CommandOutcomeRecord, FoldInterruption } from '@chronolog/kernel'
import type { BytesStore, BytesStoreEntry } from '@chronolog/records'

/** The names a caller may give its writes (`LogSubmission.operationId`). */
export const OPERATION_ID = /^[A-Za-z0-9][A-Za-z0-9_.:#-]{0,127}$/u

export interface StoredOperation {
  readonly domain: string
  readonly factId: string
  readonly parts: number
  /** What its programs know its commands by (`LogOperation.commandIds`). */
  readonly commandIds: readonly string[]
  readonly authorTimeMs: number
  readonly visibility: 'public' | 'encrypted'
  /** Facts it was signed as before (`LogOperationInspection.revisions`). */
  readonly revisions?: readonly RefusedRevision[]
}

const outcomeOf = (opId: string, revision: LogRevision, outcomes: readonly CommandOutcomeRecord[]): LogMaterialized => {
  // A refused write names its cause: the part that refused, not the parts rolled back with it
  const refused = outcomes.find(o => o.status !== 'accepted' && o.reason !== 'ATOMIC_FACT_ROLLED_BACK')
    ?? outcomes.find(o => o.status !== 'accepted')
  return refused === undefined
    ? { opId, revision, outcome: 'accepted', rejectionCode: null }
    : { opId, revision, outcome: 'rejected', rejectionCode: refused.reason ?? refused.status, ...(refused.lacks === undefined ? {} : { lacks: refused.lacks }), ...(refused.at === undefined ? {} : { rejectedAt: refused.at }) }
}

const FACT_ID = /^[0-9a-f]{64}$/u

/** What `LogOperations` works with. */
export interface LogOperationsParts {
  readonly app: LogApplicationSession
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly store: BytesStore
  readonly life: LogLife
  readonly groups: Pick<LogGroupKeys, 'missingKeys_'>
  readonly sync: Pick<LogSync, 'askNow_' | 'askedInVain_' | 'error_' | 'goneError_' | 'hostGone_' | 'kick_' | 'synced_'>
  readonly views: Pick<LogViews, 'revision'>
  readonly writes: Pick<LogWrites, 'signAgain_'>
}

/** This device's writes as an application follows them: where each stands, and who waits for its outcome. */
export class LogOperations {
  readonly #parts: LogOperationsParts
  readonly #session: LogSession

  constructor(parts: LogOperationsParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  readonly #operations = new Map<string, StoredOperation>()

  readonly #settleWaiters = new Map<() => void, string>()

  /** Callers awaiting a write's local outcome (`materialized`): woken by every change, never a sync. */
  readonly #foldWaiters = new Map<() => void, string>()

  /** Whether this write is refused for good, so that the same request is free again: nobody counts it, unless an earlier entry did. */
  isFree_({ domain, factId, ...record }: StoredOperation): boolean {
    const now = this.outcome_({ ...record, domain, factId })
    return now?.outcome === 'rejected' && now.rejectionCode?.startsWith('operation:counted') !== true && this.#session.factStatus(domain, factId) === 'final'
  }

  indexes_(operationId: string, record: StoredOperation): BytesStoreEntry[] {
    const value = utf8(JSON.stringify(record))
    return [this.#operationKey(operationId), ...[record.factId, ...record.commandIds].map(id => this.#factOperationKey(id))].map(key => ({ key, value }))
  }

  #operationKey(operationId: string): string {
    return `la/${this.#parts.genesis.logId}/op/${operationId}`
  }

  #factOperationKey(factId: string): string {
    return `la/${this.#parts.genesis.logId}/fact-op/${factId}`
  }

  /**
   * Resolve once every fact this device holds in the domain is final or refused and everything shows it:
   * the final commands, the final state, `finality` and the change event (syncing, and signing as a
   * signer, meanwhile). A write of this device that came too late is waited for until it is in anew; what
   * a checkpoint stands for counts as there. What comes by itself is waited for: a device offline, a slow
   * answer, content or a key that is not there yet, a step that others may still answer. `status` says what for.
   * Rejects where this device can't get further by itself: `LOG_GONE` once the service says the log is gone, and
   * after `WAIT_PROMPT_TRIES` syncs that reached the service and brought nothing, `FOLD_INTERRUPTED` for a fold that
   * stopped on a fault or at content nobody has (`interruption`), `CONTENT_MISSING` for a program nobody has, and
   * `KEY_MISSING` for a key of the domain (`missing`). It can be asked again.
   * Never resolves for a domain whose policy is `'none'`.
   */
  async whenFinal(name?: string, options: { readonly signal?: AbortSignal } = {}): Promise<DomainFinality> {
    const d = this.#session.domainOf(name ?? ROOT_TOPIC), synced = this.#parts.sync.synced_
    const done = () => this.#session.settled(d) && this.#missingKeyOf(d) === undefined
    if (done()) return this.#session.finality(d)
    await new Promise<void>((resolve, reject) => {
      const check = () => {
        if (done()) { this.#settleWaiters.delete(check); resolve(); return }
        const error = this.#parts.life.closed ? new Error('SESSION_CLOSED') : this.#parts.sync.hostGone_ ? this.#parts.sync.goneError_() : options.signal?.aborted === true ? new Error('ABORTED')
          : this.#parts.sync.askedInVain_(synced) ? this.#stoppedAt(d) : null
        if (error !== null) { this.#settleWaiters.delete(check); reject(error) }
      }
      this.#settleWaiters.set(check, d)
      options.signal?.addEventListener('abort', check, { once: true })
      if (this.#parts.sync.hostGone_) check()
      else this.#parts.sync.kick_(0)
    })
    return this.#session.finality(d)
  }

  /** The key of `domain`'s own group that this device waits for. */
  #missingKeyOf(domain: string): { readonly group: string; readonly epoch: string } | undefined {
    const spec = this.#session.domains.find(d => d.domain === domain), label = spec === undefined ? 'public' : domainLabel(spec)
    return label === 'public' ? undefined : this.#parts.groups.missingKeys_().find(k => k.group === label)
  }

  /** What `domain` lacks to be read on, as the error a wait for it ends with; null: nothing, or a step that somebody may still answer. */
  #stoppedAt(domain: string): Error | null {
    const interruption = this.#session.interruptedFolds.get(domain), missing = this.#missingKeyOf(domain)
    if (this.#parts.sync.error_?.startsWith('CONTENT_MISSING:') === true) return Object.assign(new Error(this.#parts.sync.error_), { code: 'CONTENT_MISSING' })
    if (interruption !== undefined && interruption.reason !== 'derivation-pending' && (interruption.reason !== 'missing-content' || interruption.missing.some(h => this.#session.contentAbsent(h)))) return Object.assign(new Error(interruption.message), { code: 'FOLD_INTERRUPTED', interruption })
    return missing === undefined ? null : Object.assign(new Error(`KEY_MISSING: the key of ${missing.group}, epoch ${missing.epoch}`), { code: 'KEY_MISSING', missing })
  }

  /** This device's writes, by the caller's operation id or by fact id. */
  readonly api_ = {
    get: async (operationId: string): Promise<LogOperation | null> => {
      let record = this.#operations.get(operationId)
      if (record === undefined && OPERATION_ID.test(operationId)) {
        const raw = (await this.#parts.store.get(this.#operationKey(operationId)))
          ?? (FACT_ID.test(operationId) ? await this.#parts.store.get(this.#factOperationKey(operationId)) : null)
        if (raw !== null) {
          record = JSON.parse(new TextDecoder().decode(raw)) as StoredOperation
          this.#operations.set(operationId, record)
        }
      }
      if (record === undefined) return null
      if (record.authorTimeMs <= this.#session.startsAfter(record.domain)) await this.#session.holdEarlier(record.domain)
      // What its commands answered lies with their topics
      const engine = this.#session.getEngine(record.domain)
      for (let i = 0; i < record.parts; i++) { const topic = engine.getOutcome(record.factId, i)?.topic; if (topic !== undefined) await engine.hydrateTopics([topic]) }
      return this.handle_(operationId, record)
    },
    /**
     * A stored write is retried by every sync until the service settles or refuses it: retrying syncs now.
     * One refused for good is signed again on the current state, under the same operation id.
     * Where it waits for a step this device lets rest after several faults (`pending.resting`), that step runs again.
     */
    retry: async (operationId: string): Promise<LogOperation | null> => {
      const op = await this.api_.get(operationId)
      if (op === null) return null
      if (await this.#parts.writes.signAgain_(operationId)) return this.api_.get(operationId)
      this.#parts.sync.askNow_()
      const { domain } = this.#operations.get(operationId)!
      if (this.#session.interruptedFolds.has(domain)) void this.#session.retryFold(domain).catch(() => undefined)
      return op
    },
    /** Inspections of one write as it changes, until `signal` aborts or the session closes. */
    subscribe: (params: { readonly operationId: string; readonly signal?: AbortSignal }): AsyncIterable<LogOperationInspection> => {
      return observeOperation<LogOperationInspection>(this.#parts.app, params, {
        key: value => JSON.stringify([value.opId, value.status, value.materialized?.outcome, value.materialized?.rejectionCode, value.materialized?.rejectedAt, value.finalized, value.lasts, value.pending]),
        terminal: value => value.finalized,
      })
    },
  }

  /** What a write of `domain` without an outcome waits for: what the fold stopped at, or the key it is to be sealed under. */
  #pendingOf(domain: string): FoldInterruption | null {
    const stopped = this.#session.interruptedFolds.get(domain), key = stopped === undefined ? this.#missingKeyOf(domain) : undefined
    return stopped ?? (key === undefined ? null : { reason: 'key-missing', missing: [], key, message: `KEY_MISSING: the key of ${key.group}, epoch ${key.epoch}` })
  }

  outcome_(record: StoredOperation): LogMaterialized | null {
    // Past the limit for guests: it is written again
    if (this.#session.waitsFor(record.factId) !== null) return null
    const engine = this.#session.getEngine(record.domain)
    const outcomes: CommandOutcomeRecord[] = []
    for (let i = 0; i < record.parts; i++) {
      const o = this.#session.factStatus(record.domain,record.factId) === 'final'
        ? this.#session.settledOutcome(record.domain,record.factId,i) : engine.getOutcome(record.factId, i)
      if (o === undefined) return null
      outcomes.push(o)
    }
    return outcomeOf(record.factId, this.#parts.views.revision, outcomes)
  }

  handle_(operationId: string, first: StoredOperation): LogOperation {
    const inspect = (): LogOperationInspection => {
      const { record, revisions } = this.#current(operationId, first)
      const withdrawal = this.#session.withdrawal(record.domain, record.factId)
      const refused = withdrawal === 'none' ? this.#refused(record) : null, materialized = withdrawal === 'none' ? refused ?? this.outcome_(record) : this.#withdrawnOutcome(record)
      const finalized = refused !== null || (withdrawal === 'none' ? this.#session.factStatus(record.domain, record.factId) === 'final' && materialized !== null : withdrawal === 'final')
      return {
        applicationId: this.#parts.genesis.logId,
        author: this.#parts.identity.id,
        authorTimestampMs: String(record.authorTimeMs),
        opId: record.factId,
        operationId,
        visibility: record.visibility,
        stored: true,
        pending: materialized !== null ? null : this.#session.waitsFor(record.factId) ?? this.#pendingOf(record.domain),
        materialized,
        finalized,
        lasts: finalized || (withdrawal === 'none' && materialized !== null && this.#session.lasts(record.domain, record.factId)),
        status: this.#status(record),
        excluded: false,
        revisions,
      }
    }
    return {
      // The fact it was first signed as, across revisions and reopens
      id: first.revisions?.[0]?.factId ?? first.factId,
      operationId,
      commandIds: first.commandIds,
      stored: true,
      inspect: () => Promise.resolve(inspect()),
      materialized: options => this.#folded(operationId, first, options?.signal).catch(error => { throw operationError(error, operationId, 'materialized') }),
      finalized: options => this.#settled(operationId, first, options?.signal).catch(error => { throw operationError(error, operationId, 'finalized') }),
    }
  }

  /**
   * Where write `first` stands now: a write refused as late is written again as a
   * new fact by the session (`LogSession.revisedWrite`); the record follows it (and is kept so), and
   * the facts it replaced are its revisions.
   */
  #current(operationId: string, first: StoredOperation): { readonly record: StoredOperation; readonly revisions: readonly RefusedRevision[] } {
    const known = this.#operations.get(operationId) ?? first
    const revisions = [...(known.revisions ?? [])]
    let record = known
    for (let next = this.#session.revisedWrite(record.factId); next !== undefined && next !== record.factId; next = this.#session.revisedWrite(record.factId)) {
      // Refused as late (`late`), or rebased after a refusal in the fold
      const refused = this.#session.refusalOf(record.factId), folded = refused === undefined ? this.outcome_(record) : null
      revisions.push({ factId: record.factId, code: refused?.code ?? folded?.rejectionCode ?? 'late', ...(folded?.lacks === undefined ? {} : { lacks: folded.lacks }) })
      const entry = this.#session.knownFact(record.domain, next)
      record = { ...record, factId: next, authorTimeMs: entry?.head.at ?? record.authorTimeMs, revisions }
    }
    if (record !== known) {
      this.#operations.set(operationId, record)
      const bytes = utf8(JSON.stringify(record))
      void this.#parts.store.put(this.#operationKey(operationId), bytes).catch(() => undefined)
      void this.#parts.store.put(this.#factOperationKey(record.factId), bytes).catch(() => undefined)
    }
    return { record, revisions }
  }

  /** A write the log withdrew counts as never sent, whatever its signers decided and the fold still shows. */
  #withdrawnOutcome(record: StoredOperation): LogMaterialized {
    return { opId: record.factId, revision: this.#parts.views.revision, outcome: 'rejected', rejectionCode: 'withdrawn' }
  }

  /** The refusal of a write that never enters the log, or null: also for one that is written again, past the guest limits or late (`requeuePending`). */
  #refused({ factId }: StoredOperation): LogMaterialized | null {
    const refused = this.#session.refusalOf(factId)
    if (refused === undefined || this.#session.requeuePending(factId)) return null
    return { opId: factId, revision: this.#parts.views.revision, outcome: 'rejected', rejectionCode: refused.code, ...(refused.reason === undefined ? {} : { rejectionReason: refused.reason }) }
  }

  /** Where a write of this device stands (`refused`: the service refused it for good, its signers refused it as late, or the log withdrew it). */
  #status(record: StoredOperation): 'provisional' | 'accepted' | 'final' | 'refused' {
    if (this.#refused(record) !== null || this.#session.withdrawal(record.domain, record.factId) === 'final') return 'refused'
    // Its signers refused it as late, and it is written again
    if (this.#session.requeuePending(record.factId)) return 'provisional'
    const status = this.#session.factStatus(record.domain, record.factId)
    return status === 'unknown' ? 'provisional' : status
  }

  /**
   * The write's outcome in this device's fold, as soon as the fold has it (or the service's refusal
   * for good). Never a wait for finality: a fold that does not hold the write yet (a rebuild under
   * way, a fold interrupted before it) answers on the change that brings it. A write refused as
   * late and written again answers for its current revision. Rejects with `FOLD_INTERRUPTED` and its
   * `interruption` where this device stands still before the write at a step that it lets rest
   * (`FoldInterruption.resting`). The write stays, and `operations.retry` goes on.
   */
  async #folded(operationId: string, first: StoredOperation, signal?: AbortSignal): Promise<LogMaterialized> {
    // What it came to on a state that is still on its way nobody knows yet
    await this.#session.arrived([first.domain], signal)
    return this.#whenOutcome(operationId, first, this.#foldWaiters, record => this.outcome_(record), signal)
  }

  #settled(operationId: string, first: StoredOperation, signal?: AbortSignal): Promise<LogMaterialized> {
    // Final, not merely settled: an earlier peer write still to be pulled could change the outcome
    return this.#whenOutcome(operationId, first, this.#settleWaiters, record =>
      this.#session.factStatus(record.domain, record.factId) === 'final' ? this.outcome_(record) : null, signal)
  }

  #whenOutcome(
    operationId: string,
    first: StoredOperation,
    waiters: Map<() => void, string>,
    outcome: (record: StoredOperation) => LogMaterialized | null,
    signal?: AbortSignal,
  ): Promise<LogMaterialized> {
    // A write the service refused for good is final too: it never reaches the log (unless it was
    // written again)
    const read = (): LogMaterialized | null => {
      const { record } = this.#current(operationId, first)
      // Withdrawn: the local outcome says so at once, the final one when no signer can refuse the withdrawal any more
      const withdrawal = this.#session.withdrawal(record.domain, record.factId)
      if (withdrawal !== 'none') return withdrawal === 'final' || waiters === this.#foldWaiters ? this.#withdrawnOutcome(record) : null
      const refused = this.#refused(record)
      if (refused !== null) return refused
      // Written again (`LogSession.requeuePending`): its next revision answers
      if (this.#session.refusalOf(record.factId) !== undefined) return null
      const out = outcome(record)
      // Whoever waits for it to be final isn't held up by what others write meanwhile
      if (out === null && waiters === this.#settleWaiters) this.#session.askClosing(record.domain, record.factId)
      return out
    }
    if (signal?.aborted) return Promise.reject(new Error('ABORTED'))
    const now = read()
    if (now !== null) return Promise.resolve(now)
    if (this.#parts.life.closed || this.#session.closed) return Promise.reject(new Error('SESSION_CLOSED'))
    // The fold goes on without the service; no write settles without it
    const gone = (): boolean => this.#parts.sync.hostGone_ && waiters === this.#settleWaiters
    /** What this device stands still at, before the write. */
    const rests = (): FoldInterruption | null => {
      const at = waiters === this.#foldWaiters ? this.#session.interruptedFolds.get(this.#current(operationId, first).record.domain) : undefined
      return at?.resting === true ? at : null
    }
    return new Promise((resolve, reject) => {
      const remove = () => {
        waiters.delete(check)
        signal?.removeEventListener('abort', check)
      }
      const check = () => {
        // A closed log session answers no read: a waiter its abort wakes after `close` ends here
        const got = this.#session.closed ? null : read()
        if (got !== null) {
          remove()
          resolve(got)
          return
        }
        const ended = this.#parts.life.closed || this.#session.closed, stopped = ended ? null : rests()
        if (ended || gone() || stopped !== null || signal?.aborted === true) {
          remove()
          reject(ended ? new Error('SESSION_CLOSED') : gone() ? this.#parts.sync.goneError_()
            : stopped !== null ? Object.assign(new Error(stopped.message), { code: 'FOLD_INTERRUPTED', interruption: stopped }) : new Error('ABORTED'))
        }
      }
      waiters.set(check, first.domain)
      signal?.addEventListener('abort', check, { once: true })
      if (gone() || rests() !== null) check()
      else if (waiters === this.#settleWaiters) this.#parts.sync.kick_(0)
    })
  }

  /** What is kept of the write `operationId`, as far as it was read. */
  known_(operationId: string): StoredOperation | undefined { return this.#operations.get(operationId) }
  keep_(operationId: string, record: StoredOperation): void { this.#operations.set(operationId, record) }
  /** It was not stored after all. */
  drop_(operationId: string): void { this.#operations.delete(operationId) }

  /** How many wait for something to be final. */
  get awaitingFinality_(): number { return this.#settleWaiters.size }
  /** The domains in which they do. */
  awaitedDomains_(): Iterable<string> { return this.#settleWaiters.values() }
  /** Who waits for something to be final looks again. */
  wakeFinal_(): void { for (const w of [...this.#settleWaiters.keys()]) w() }
  /** Who waits for a write's outcome here looks again. */
  wakeFolded_(): void { for (const w of [...this.#foldWaiters.keys()]) w() }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogOperationsCalls = Pick<LogOperations, 'whenFinal'>
