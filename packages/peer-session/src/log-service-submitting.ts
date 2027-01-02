import type { AuthorityRegisters } from './datalog-authority.js';
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { votedOn } from './entry-log.js'
import type { ServiceAdmission } from './log-service-admission.js'
import type { ServiceAuthorityChanges } from './log-service-authority-changes.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceContentUploads } from './log-service-content-uploads.js'
import type { ServiceEntries } from './log-service-entries.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { ServiceNotices } from './log-service-notices.js'
import { maxFutureSkewMs, receiptOf, shownAuthorTime } from './log-service-state.js'
import type { ServiceVoter } from './log-service-voter.js'
import type { ServiceVoting } from './log-service-voting.js'
import { domainRecordOf } from './log-session-genesis.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import type { EntryReceipt, GivenEntry, JointEntry, OpenLogParams, PendingEntry, PutContentRequest, StoredLogEntry, SubmitEntriesParams, SubmitEntryResult, SubmitTogetherResult } from './log-session-types.js'
import { MAX_WANTED, SUBMIT_BATCH_ENTRIES } from './log-session-wire-limits.js'
import { CLOCK_NOISE_MS } from './vote-due.js'

interface SubmitWaiter {
  readonly items: readonly GivenEntry[]
  readonly caller: string | undefined
  readonly resolve: (results: readonly SubmitEntryResult[]) => void
  readonly reject: (err: unknown) => void
}

/** Undoes a joint write (`submitTogether`): the entry refused, and why. */
class JointRefusal extends Error {
  constructor(readonly index: number, readonly refusal: Extract<SubmitTogetherResult, { readonly ok: false }>['refusal']) {
    super(`${refusal.code}${'reason' in refusal ? `: ${refusal.reason}` : ''}`)
  }
}

/** What `ServiceSubmitting` works with. */
export interface ServiceSubmittingParts {
  readonly identity: LogPrincipalIdentity
  readonly now: () => number
  readonly calls: ServiceCallQueue
  readonly admission: Pick<ServiceAdmission, 'admitEntry_'>
  readonly changes: Pick<ServiceAuthorityChanges, 'submitAuthorityEntry_' | 'submitChanges_'>
  readonly entries: Pick<ServiceEntries, 'storeEntry_'>
  readonly logs: Pick<ServiceLogs, 'held_'>
  readonly notices: Pick<ServiceNotices, 'announce_'>
  readonly uploads: Pick<ServiceContentUploads, 'ingestContent_' | 'nameResults_'>
  readonly voter: Pick<ServiceVoter, 'dutyPolicy_'>
  readonly voting: Pick<ServiceVoting, 'askBudget_' | 'cameNow_' | 'closeDeadlines_'>
}

/** Entries handed in: by themselves, or several in one step. */
export class ServiceSubmitting {
  readonly #parts: ServiceSubmittingParts
  readonly #calls: ServiceCallQueue
  /** Submits waiting to share a storage batch, by log and domain (`submitEntries`). */
  readonly #submitQueues = new Map<string, { waiters: SubmitWaiter[]; scheduled: boolean }>()

  constructor(parts: ServiceSubmittingParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /**
   * Store up to `SUBMIT_BATCH_ENTRIES` entries of one domain, `authority` and the votes on a domain too; a result per item.
   * Each is checked by itself: its signatures, who may write what (the rules of the log), the epoch it is sealed under
   * (`EPOCH_ROTATION_REQUIRED`), and how many of them come at once (`INGRESS_RATE_LIMITED`).
   */
  submitEntries(logId: string, params: SubmitEntriesParams, caller?: string): Promise<readonly SubmitEntryResult[]> {
    if (params.items.length > SUBMIT_BATCH_ENTRIES) return Promise.reject(new Error(`SUBMIT_BATCH_TOO_LARGE: at most ${SUBMIT_BATCH_ENTRIES} entries`))
    if (params.items.length === 0) return Promise.resolve([])
    if (params.domain === AUTHORITY_DOMAIN) return this.#parts.changes.submitChanges_(logId, params)
    // When small public CAS nodes ride inline on `submitEntries`, ingest them and the facts in
    // one atomic service transaction (1 RTT instead of `putContent` + `submitEntries`).
    if (params.content !== undefined) {
      const content = params.content
      if (content.logId !== logId) return Promise.reject(new Error('CONTENT_UNAUTHORIZED:REQUEST_LOG_MISMATCH'))
      return this.#calls.run_(async () => {
        // Where a root lacks a node, the entries that declare it say so, each for itself
        const { plainNodes } = await this.#parts.uploads.ingestContent_(content)
        const stored = await this.takeEntries_(logId, params.domain, params.items, params.items.map(() => caller), plainNodes)
        await this.#parts.uploads.nameResults_(content)
        return stored
      })
    }
    // Coalesce durable writes; each entry still gets its own result.
    const key = `${logId}\0${params.domain}`
    return new Promise<readonly SubmitEntryResult[]>((resolve, reject) => {
      let q = this.#submitQueues.get(key)
      if (q === undefined) this.#submitQueues.set(key, (q = { waiters: [], scheduled: false }))
      q.waiters.push({ items: params.items, caller, resolve, reject })
      if (!q.scheduled) this.#scheduleSubmits(key, logId, params.domain)
    })
  }

  /**
   * Store entries of several domains of a log, `authority` too, all or none. Each is checked in
   * order, under what the ones before it leave: a member's admission with its first write, a key
   * group's epoch with its lockboxes and what is sealed under it. An entry the log holds already
   * counts as stored, so the call may be repeated when its answer was lost.
   */
  submitTogether(logId: string, params: { readonly entries: readonly JointEntry[]; readonly content?: PutContentRequest }, caller?: string): Promise<SubmitTogetherResult> {
    return this.#calls.run_(async () => ({ ok: true as const, entries: await this.takeTogether_(logId, params, caller) }))
      .catch((err: unknown) => {
        if (err instanceof JointRefusal) return { ok: false as const, index: err.index, refusal: err.refusal }
        throw err
      })
  }

  async takeTogether_(logId: string, { entries = [], content }: Pick<OpenLogParams, 'entries' | 'content'>, caller?: string): Promise<EntryReceipt[]> {
    if (entries.length > SUBMIT_BATCH_ENTRIES) throw new Error(`SUBMIT_BATCH_TOO_LARGE: at most ${SUBMIT_BATCH_ENTRIES} entries`)
    if (content !== undefined && content.logId !== logId) throw new Error('CONTENT_UNAUTHORIZED:REQUEST_LOG_MISMATCH')
    const taken = content === undefined ? undefined : await this.#parts.uploads.ingestContent_(content), plainNodes = taken?.plainNodes
    if (taken !== undefined && taken.refused !== null) throw new Error(taken.refused)
    const stored: EntryReceipt[] = []
    for (const [index, { domain, lockboxes, ...item }] of entries.entries()) {
      const refuse = (refusal: JointRefusal['refusal']): never => { throw new JointRefusal(index, refusal) }
      let result: SubmitEntryResult
      if (domain === AUTHORITY_DOMAIN) result = await this.#parts.changes.submitAuthorityEntry_(logId, lockboxes === undefined ? item : { ...item, lockboxes })
      else {
        if (lockboxes !== undefined) return refuse({ ok: false, code: 'LOCKBOX_REJECTED', reason: 'Lockboxes go with the entry of the authority that starts or lists their epoch' })
        result = (await this.takeEntries_(logId, domain, [item], [caller], plainNodes))[0]!
      }
      if (!result.ok) return refuse(result)
      stored.push(result.entry)
    }
    if (content !== undefined) await this.#parts.uploads.nameResults_(content)
    return stored
  }

  #scheduleSubmits(key: string, logId: string, domain: string): void {
    const q = this.#submitQueues.get(key)!
    q.scheduled = true
    // A waiter hears of its entries once they are stored, or that they are not
    const taken: SubmitWaiter[] = []
    this.#calls.run_(() => this.#flushSubmits(key, logId, domain, taken)).then(results => {
      let at = 0
      for (const w of taken) w.resolve(results.slice(at, at += w.items.length))
    }, err => { for (const w of taken) w.reject(err) })
  }

  /** Commit the waiting submits of one domain, up to a batch at a time; `taken` gets the waiters of this one. */
  async #flushSubmits(key: string, logId: string, domain: string, taken: SubmitWaiter[]): Promise<SubmitEntryResult[]> {
    const q = this.#submitQueues.get(key)
    if (q === undefined) return []
    let count = 0
    while (q.waiters.length > 0 && count + q.waiters[0]!.items.length <= SUBMIT_BATCH_ENTRIES) {
      const w = q.waiters.shift()!
      taken.push(w)
      count += w.items.length
    }
    if (q.waiters.length === 0) this.#submitQueues.delete(key)
    else {
      // The rest go in the next batch, at once
      q.scheduled = false
      this.#scheduleSubmits(key, logId, domain)
    }
    return this.takeEntries_(logId, domain, taken.flatMap(w => w.items), taken.flatMap(w => w.items.map(() => w.caller)))
  }

  /** Check each item independently; a retry answers with the entry already stored. */
  async takeEntries_(
    logId: string,
    domain: string,
    items: readonly GivenEntry[],
    callers: readonly (string | undefined)[],
    inlineNodes?: ReadonlyMap<string, Uint8Array>,
  ): Promise<SubmitEntryResult[]> {
    const log = await this.#parts.logs.held_(logId)
    if (!log || log.state !== 'open') return items.map(() => ({ ok: false, code: 'UNKNOWN_LOG', reason: `Log ${logId} not found` }))
    const spec = domainRecordOf(log.authority.began, domain), on = votedOn(domain)
    if (items.length > SUBMIT_BATCH_ENTRIES) throw new Error(`SUBMIT_BATCH_TOO_LARGE: at most ${SUBMIT_BATCH_ENTRIES} entries`)
    const batch = new Map<string, PendingEntry>()
    if (on === null) await this.#parts.voting.closeDeadlines_(log)
    const evaluations = new Map<number, AuthorityRegisters>()
    const admitted: (SubmitEntryResult | PendingEntry)[] = []
    for (const [i, item] of items.entries()) admitted.push(await this.#parts.admission.admitEntry_(log, spec, on, item, callers[i], batch, evaluations))
    const pending = [...batch.values()]
    if (pending.length === 0) return admitted as SubmitEntryResult[]
    if (inlineNodes !== undefined && inlineNodes.size > 0) {
      const announced = this.#parts.notices.announce_(logId)
      const map = announced.inlineNodes ??= new Map<string, Uint8Array>()
      for (const [h, b] of inlineNodes) map.set(h, b)
    }
    const skew = maxFutureSkewMs(log, on ?? domain)
    const entries: StoredLogEntry[] = []
    for (const entry of pending) entries.push(await this.#parts.entries.storeEntry_(logId, entry, skew))
    if (on === null) { this.#parts.voting.askBudget_(logId).came(domain, pending.length); await this.#parts.voting.cameNow_(log) }
    const by = this.#parts.voter.dutyPolicy_(log, domain) === null ? {} : { by: this.#parts.identity.id }, at = this.#parts.now()
    return admitted.map(a => {
      if (!('pendingIndex' in a)) return a
      const row = entries[a.pendingIndex]!, dated = shownAuthorTime(row)
      return { ok: true, entry: { ...receiptOf(row), ...(a.wants.length > 0 ? { wants: a.wants.slice(0, MAX_WANTED) } : {}) }, ...(dated !== null && Math.abs(at - dated) > CLOCK_NOISE_MS ? { clock: { ...by, at } } : {}) }
    })
  }
}

/** What of it is called on a `LogService`. */
export type ServiceSubmittingCalls = Pick<ServiceSubmitting, 'submitEntries' | 'submitTogether'>
