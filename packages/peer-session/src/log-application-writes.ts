import type { GivenUp } from './contact-clock.js'
import { domainLabel } from './domain-records.js'
import type { LogEntering } from './log-application-entering.js'
import type { LogGroupKeys } from './log-application-group-keys.js'
import type { LogLife } from './log-application-life.js'
import { OPERATION_ID, type LogOperations, type StoredOperation } from './log-application-operations.js'
import type { OpenLogApplicationOptions } from './log-application-options.js'
import type { LogRights } from './log-application-rights.js'
import type { LogSync } from './log-application-sync.js'
import type { LogAnswer, LogAsking, LogOperation, LogRef, LogSubmission, LogTopicUpdate, LogTrial, NamedStates, RefusedRevision } from './log-application-write-types.js'
import type { LogApplicationSession } from './log-application.js'
import { commandOfUpdate, mapBranchOutcomes } from './log-branch.js'
import { DEFAULT_REBASE_ON, OwnWrites, type LogRefusal, type OwnWriteRecord, type OwnWriteState } from './log-own-writes.js'
import { PREVIEW_MAX_BYTES, type PreviewAttachment } from './log-previews.js'
import { commandTopics, commandsOf } from './log-session-derivations.js'
import type { ShownWithKeys } from './log-session-types.js'
import { familyRootOf, type DomainLogGenesis, type LogSession } from './log-session.js'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
import { operationError } from './operation-error.js'
import { bytesToHex, perfCount } from '@chronolog/canonical'
import { MAX_REQUEST_MS, SET_REDUCER, commandIdOf, type EntryExpectation, type EntryRequest, type LogEntry } from '@chronolog/kernel'
import { writeBytesMany, type BytesStore, type ContentAddressedStore } from '@chronolog/records'

/** Simulations whose time `submit` still knows. */
const SIMULATIONS_KEPT = 64

const commandIdsOf = (entry: LogEntry): string[] => (entry.takes?.entry ?? entry).commands.map((_, i) => commandIdOf(entry, i))

/** What `LogWrites` works with. */
export interface LogWritesParts {
  readonly app: LogApplicationSession
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly store: BytesStore
  readonly cas: ContentAddressedStore
  readonly options: Pick<OpenLogApplicationOptions, 'writeTarget'>
  readonly life: LogLife
  readonly entering: Pick<LogEntering, 'joinOpenPage_'>
  readonly groups: Pick<LogGroupKeys, 'epochExpired_' | 'groupOfTopic' | 'holdsGroup' | 'rotateStale_'>
  readonly operations: Pick<LogOperations, 'api_' | 'drop_' | 'handle_' | 'indexes_' | 'isFree_' | 'keep_' | 'known_' | 'outcome_'>
  readonly rights: Pick<LogRights, 'isMember'>
  readonly sync: Pick<LogSync, 'publicationDue_'>
}

/** What an application writes and simulates, and what becomes of a write that is refused later. */
export class LogWrites {
  readonly #parts: LogWritesParts
  readonly #session: LogSession

  constructor(parts: LogWritesParts) {
    this.#parts = parts
    this.#session = parts.session
    this.#writeTarget = parts.options.writeTarget ?? 'log'
    this.#own = new OwnWrites({
      store: parts.store,
      logId: parts.genesis.logId,
      closed: () => parts.life.closed || parts.session.closed,
      state: record => this.#ownState(record),
      rebase: (record, refused) => this.#rebase(record, refused),
    })
  }

  readonly #writeTarget: 'log' | 'family'
  get target_(): 'log' | 'family' { return this.#writeTarget }

  /** The one domain of a write. A topic that isn't there needs a command in the write that introduces it, unless this device hasn't read the log's rules: the write waits for them. */
  domainOf_(updates: readonly LogTopicUpdate[]): string {
    if (updates.length === 0) throw Object.assign(new Error('SUBMIT_EMPTY'), { code: 'SUBMIT_EMPTY' })
    const introduced = new Set(updates.filter(u => u.command === SET_REDUCER).map(u => u.topic)), topics = updates.map(u => u.topic), domain = this.#session.domainOfAll(topics)
    const unknown = !this.#session.readRules ? undefined : topics.find(topic => !introduced.has(topic) && !this.#session.hasTopic(topic))
    if (unknown !== undefined) {
      const code = this.#session.readDomainOf(unknown) === undefined ? 'UNKNOWN_TOPIC' : 'TOPIC_IN_DOMAIN'
      throw Object.assign(new Error(code === 'UNKNOWN_TOPIC' ? `UNKNOWN_TOPIC:${unknown}` : `TOPIC_IN_DOMAIN:${unknown}:${domain}`), { code })
    }
    return domain
  }

  /** Submissions in flight by operation id: a second submit of one (a double click, a retry) joins the first. */
  readonly #submitting = new Map<string, Promise<LogOperation | LogAnswer>>()

  /** When the last simulations ran, by operation id: `submit` with that id makes the write of it. */
  readonly #simulated = new Map<string, number>()

  /**
   * One atomic write of one or more topic updates (all in one domain). With `operationId`, the
   * write happens once on this device however often it is submitted, concurrently or later.
   */
  submit(submission: LogAsking): Promise<LogOperation | LogAnswer>

  submit(submission: LogSubmission): Promise<LogOperation>

  submit(submission: LogSubmission | LogAsking): Promise<LogOperation | LogAnswer> {
    // Dated by this device's clock, not at a time the caller asked for: refused as late (it reached
    // the signers after its window), it is written again
    const datedByClock = submission.authorTimeMs === undefined
    let request: EntryRequest | undefined
    try { request = this.#requestOf(submission) } catch (error) { return Promise.reject(error instanceof Error ? error : new Error(String(error))) }
    if (request === undefined) return this.#submit(submission, datedByClock)
    const operationId = request.id
    const inFlight = this.#submitting.get(operationId)
    if (inFlight !== undefined) return inFlight
    const run = this.#submit(submission, datedByClock, request, this.#simulated.get(operationId))
      .catch(error => { throw operationError(error, operationId, 'submit') })
      .finally(() => this.#submitting.delete(operationId))
    this.#submitting.set(operationId, run)
    return run
  }

  /** The request that a submission names, or undefined: then the write gets an id of its own. */
  #requestOf({ operationId, once }: Pick<LogSubmission, 'operationId' | 'once'>): EntryRequest | undefined {
    if (once === undefined) return operationId === undefined ? undefined : { id: operationId }
    if (operationId !== undefined || typeof once.name !== 'string' || once.name.length === 0 || (once.ends !== null && !(Number.isSafeInteger(once.ends) && once.ends >= 0))) {
      throw Object.assign(new Error('ONCE_INVALID'), { code: 'ONCE_INVALID' })
    }
    return this.#session.requestNamed(once.name, once.ends)
  }

  async #submit(submission: LogSubmission | LogAsking, datedByClock: boolean, request?: EntryRequest, ranAtMs?: number): Promise<LogOperation | LogAnswer> {
    if (this.#parts.life.closed) throw new Error('SESSION_CLOSED')
    submission.signal?.throwIfAborted()
    const operationId = request?.id
    if (operationId !== undefined) {
      if (!OPERATION_ID.test(operationId)) throw Object.assign(new Error('OPERATION_ID_INVALID'), { code: 'OPERATION_ID_INVALID' })
      const existing = await this.#parts.operations.api_.get(operationId)
      if (existing !== null && !(submission.once !== undefined && this.#parts.operations.isFree_(this.#parts.operations.known_(operationId)!))) return existing
      // Stored, but its record not (the page closed between the two): the same request, not a second one
      // It is asked for again: what was said of the earlier one is over
      if (existing !== null) await this.#own.acknowledge(operationId)
      const lost = existing !== null ? null : await this.#session.ownEntryFor(operationId)
      if (lost !== null) return this.#recoverOperation(operationId, lost, submission)
    }
    const [first, ...rest] = submission.updates
    if (first === undefined) throw new Error('SUBMIT_EMPTY')
    const onLateRefusal = submission.onLateRefusal ?? 'report'
    if (onLateRefusal !== 'report' && onLateRefusal !== 'rebase') throw Object.assign(new Error('ON_LATE_REFUSAL_INVALID'), { code: 'ON_LATE_REFUSAL_INVALID' })
    const approver = typeof submission.approved === 'object' ? submission.approved : undefined
    if (approver !== undefined && onLateRefusal === 'rebase') throw Object.assign(new Error('REBASE_OF_APPROVED'), { code: 'REBASE_OF_APPROVED' })
    if (submission.rebaseOn !== undefined && (!Array.isArray(submission.rebaseOn) || submission.rebaseOn.some(c => typeof c !== 'string' || c.length === 0))) {
      throw Object.assign(new Error('REBASE_ON_INVALID'), { code: 'REBASE_ON_INVALID' })
    }
    const domain = this.domainOf_(submission.updates)
    this.checkExpectations_(domain, submission.expects)
    // A member writes only to the groups it holds (others' keys never reach it)
    const group = this.#parts.groups.groupOfTopic(first.topic)
    if (group !== null && this.#session.authority !== null && this.#parts.rights.isMember() && !this.#parts.groups.holdsGroup(group)) {
      throw Object.assign(new Error(`GROUP_NOT_HELD:${first.topic}`), { code: 'GROUP_NOT_HELD' })
    }
    this.#parts.entering.joinOpenPage_()
    // A group a removed device still reads is rekeyed before new writes go to it, when this device
    // may (where it isn't allowed to, the write goes ahead, and is rewrapped once the group rotates)
    // A group whose epoch a reader's `until` passed is rekeyed first the same way: the service and
    // peers refuse content sealed under it (`EPOCH_EXPIRED`), and a write that went out anyway (offline)
    // stays queued until the rotation after the next sync
    const latest = this.#session.authority?.latest()
    if (group !== null && latest !== undefined && (latest.registers.staleGroups.has(group) || this.#parts.groups.epochExpired_(group, latest))) {
      await this.#parts.groups.rotateStale_().catch(() => false)
    }
    const commandOf = commandOfUpdate
    // This device's clock, kept above all that votes have closed (no service clock is trusted)
    const authorTimeMs = submission.authorTimeMs ?? this.#session.nextAuthorTime(domain)
    // What a write is refused for may fall away again once it was written anew, and then both would count: so the log counts them once
    if (onLateRefusal === 'rebase' && request?.ends === undefined) request = { id: request?.id ?? bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32))), ends: authorTimeMs + MAX_REQUEST_MS }
    const publicDomain = domainLabel(this.#session.peerDomain(domain)) === 'public'
    if (submission.target === 'family' && !publicDomain) {
      throw Object.assign(new Error(`FAMILY_WRITE_PRIVATE:${first.topic}`), { code: 'FAMILY_WRITE_PRIVATE' })
    }
    // A session that writes to its family by default keeps private domains to this log
    const family = approver === undefined && (submission.target ?? this.#writeTarget) === 'family' && publicDomain ? familyRootOf(this.#parts.genesis) : null
    let preview: PreviewAttachment | undefined
    if (submission.preview !== undefined) {
      const { bytes, mediaType, topic = first.topic } = submission.preview
      if (!publicDomain) throw Object.assign(new Error(`PREVIEW_PRIVATE_DOMAIN:${domain}`), { code: 'PREVIEW_PRIVATE_DOMAIN' })
      if (bytes.byteLength < 1 || bytes.byteLength > PREVIEW_MAX_BYTES) throw Object.assign(new Error('PREVIEW_TOO_LARGE'), { code: 'PREVIEW_TOO_LARGE' })
      // One leaf (at most one chunk): store locally now and let publishOutbox upload it
      // alongside the entry's declared content without blocking signing or local broadcast.
      const ref = `cas:sha256-${await this.#parts.cas.put(bytes, [], 'public')}`
      preview = { topic, ref, bytes: bytes.byteLength, mediaType }
    }
    const visibility: StoredOperation['visibility'] = domainLabel(this.#session.peerDomain(domain)) === 'public' ? 'public' : 'encrypted'
    const recordOf = (entry: LogEntry): StoredOperation => ({
      domain,
      factId: entry.id,
      parts: commandTopics(entry).length,
      commandIds: commandIdsOf(entry),
      authorTimeMs: entry.head.at!,
      visibility,
    })
    // Known by its operation id before the fold shows it: a change that shows the write is never
    // ahead of `operations.get` (a page reads the write's fact id as soon as it renders it)
    let early: string | null = null
    const onFactId = (_: string, entry: LogEntry) => {
      early = entry.request!.id
      this.#parts.operations.keep_(early, recordOf(entry))
    }
    let resolvedShown: ShownWithKeys | undefined = submission.shown
    if (submission.refs !== undefined && submission.refs.length > 0) {
      resolvedShown = await (await import('./log-refs.js')).resolveRefs(this.#parts.app, submission.refs, resolvedShown)
    }
    const begins = 'mayOnlyRead' in submission && submission.mayOnlyRead === true && approver === undefined && ranAtMs === undefined
    if (begins) request ??= { id: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32))) }
    const author = (running: boolean, sent?: () => void): ReturnType<LogSession['authorCommand']> => this.#session.authorCommand({
      onFactId,
      topic: first.topic,
      family,
      command: commandOf(first),
      input: first.input,
      authorTimeMs,
      ...(datedByClock ? { datedByClock } : {}),
      ...(running ? { ranAtMs: authorTimeMs, running } : ranAtMs !== undefined ? { ranAtMs } : {}),
      ...(rest.length > 0 ? { more: rest.map(u => ({ topic: u.topic, command: commandOf(u), input: u.input })) } : {}),
      // Programs see it as `tx.operationId`
      ...(request !== undefined ? { request } : {}),
      // To the service at once, while its programs run here
      onSent: () => { sent?.(); this.#parts.sync.publicationDue_() },
      ...(submission.expects !== undefined ? { expects: submission.expects } : {}),
      ...(submission.approved !== undefined ? { approved: submission.approved } : {}),
      ...(submission.content !== undefined && submission.content.length > 0 ? { content: submission.content } : {}),
      ...(resolvedShown !== undefined ? { shown: resolvedShown } : {}),
      ...(submission.signal !== undefined ? { signal: submission.signal } : {}),
      ...(preview !== undefined ? { previews: [preview] } : {}),
    })
    let authored: Awaited<ReturnType<typeof author>>
    try {
      if (!begins) authored = await author(false)
      else {
        const parts = submission.updates.map(u => ({ topic: u.topic, command: commandOf(u), input: u.input }))
        const came = await this.#session.readOrWrite({
          parts, request: request!, authorTimeMs, family,
          ...(submission.expects !== undefined ? { expects: submission.expects } : {}),
          ...(submission.content !== undefined && submission.content.length > 0 ? { content: submission.content } : {}),
          ...(resolvedShown !== undefined ? { shown: resolvedShown } : {}),
          ...(submission.signal !== undefined ? { signal: submission.signal } : {}),
        }, sent => author(true, sent))
        if ('read' in came) return { stored: false, operationId: request!.id, authorTimeMs, outcomes: mapBranchOutcomes(parts, came.read.outcomes) }
        authored = came.written
      }
    } catch (error) {
      // Not stored (refused, aborted, or the store failed and the write was undone)
      if (early !== null) this.#parts.operations.drop_(early)
      throw error
    }
    const record = recordOf(authored.entry), id = authored.entry.request!.id
    this.#parts.operations.keep_(id, record)
    // Kept by its request's id, its fact's, and those of its commands, which programs see (`tx.opId`)
    // Followed until final: refused later, it is rebased or reported, never lost unseen
    const folded = this.#parts.operations.outcome_(record)
    await this.#own.track({
      operationId: id,
      domain,
      parts: record.parts,
      updates: encodeLogWire(submission.updates.map(u => ({ topic: u.topic, command: commandOf(u), input: u.input }))),
      expects: (submission.expects ?? []).map(e => e.topic),
      onLateRefusal,
      rebaseOn: submission.rebaseOn ?? DEFAULT_REBASE_ON,
      ...(family !== null ? { family: true as const } : {}),
      ...(submission.approved !== undefined && submission.approved !== false ? { approved: true as const } : {}),
      ...(submission.content !== undefined && submission.content.length > 0 ? { content: submission.content } : {}),
      ...(submission.shown !== undefined ? { shown: encodeLogWire(submission.shown) } : {}),
      ...(request?.ends !== undefined ? { ends: request.ends } : {}),
      first: folded === null ? null : folded.outcome,
      attempts: [authored.factId],
      authorTimeMs: record.authorTimeMs,
    }, this.#parts.operations.indexes_(id, record))
      .catch(error => { throw operationError(error, id, 'track') })
    this.#own.schedule()
    return this.#parts.operations.handle_(id, record)
  }

  /**
   * The operation record of a write this device stored under `operationId` without its record (and
   * without being followed): written now from the stored entry, followed from here as `#submit`
   * follows a new write, with the retry's options (the same request).
   */
  async #recoverOperation(operationId: string, lost: { readonly domain: string; readonly entry: LogEntry }, submission: LogSubmission): Promise<LogOperation> {
    const { domain, entry } = lost, commands = commandsOf(entry), factId = entry.id
    const record: StoredOperation = {
      domain,
      factId,
      parts: commands.length,
      commandIds: commandIdsOf(entry),
      authorTimeMs: entry.head.at!,
      visibility: domainLabel(this.#session.peerDomain(domain)) === 'public' ? 'public' : 'encrypted',
    }
    this.#parts.operations.keep_(operationId, record)
    await this.#followStored(operationId, record, entry, submission)
      .catch(error => { throw operationError(error, operationId, 'track') })
    perfCount('app.operation.recovered')
    return this.#parts.operations.handle_(operationId, record)
  }

  /**
   * Writes of this device that were final and are open again, since another orderer goes on from before them
   * (`LogSession.givenUp`): followed again as `#submit` follows a new write, so one that is refused now is reported.
   */
  async followGivenUp_(entries: readonly GivenUp[]): Promise<void> {
    for (const { domain, factId } of entries) {
      const entry = this.#session.ownEntry(domain, factId)
      if (entry === null || this.#own.follows(factId) || entry.commands.length === 0) continue
      await this.#followStored(factId, { domain, factId, parts: commandsOf(entry).length, commandIds: commandIdsOf(entry), authorTimeMs: entry.head.at!, visibility: 'public' }, entry, {})
    }
  }

  /** Follow a write read back from this device's store (`OwnWrites`). */
  async #followStored(operationId: string, record: StoredOperation, entry: LogEntry, submission: Pick<LogSubmission, 'onLateRefusal' | 'rebaseOn' | 'content' | 'shown'>): Promise<void> {
    const { domain, factId } = record
    const updates = commandsOf(entry).map(({ topic, command, input }) => ({ topic, command, input }))
    const folded = this.#parts.operations.outcome_(record)
    await this.#own.track({
      operationId,
      domain,
      parts: record.parts,
      updates: encodeLogWire(updates),
      expects: entry.expects.map(e => e.topic),
      onLateRefusal: submission.onLateRefusal ?? 'report',
      rebaseOn: submission.rebaseOn ?? DEFAULT_REBASE_ON,
      ...(entry.family !== null ? { family: true as const } : {}),
      ...(entry.approved ? { approved: true as const } : {}),
      ...(submission.content !== undefined && submission.content.length > 0 ? { content: submission.content } : {}),
      ...(submission.shown !== undefined ? { shown: encodeLogWire(submission.shown) } : {}),
      ...(entry.request?.ends !== undefined ? { ends: entry.request.ends } : {}),
      first: folded === null ? null : folded.outcome,
      attempts: [factId],
      authorTimeMs: record.authorTimeMs,
    }, this.#parts.operations.indexes_(operationId, record))
    this.#own.schedule()
  }

  readonly #own: OwnWrites

  /**
   * This device's writes refused (by the fold, its signers or the service) and not acknowledged,
   * oldest first: kept in the device store, so a refusal while the page was closed, or in another
   * tab, is listed too. A write accepted is never listed; a refusal the fold takes back is removed.
   */
  refusals(): Promise<readonly LogRefusal[]> {
    return this.#own.refusals()
  }

  /** The app showed refusal `operationId`: it leaves `refusals()`, and the write is no longer followed. */
  acknowledgeRefusal(operationId: string): Promise<void> {
    return this.#own.acknowledge(operationId)
  }

  /** Each refusal of a write of this device as this session records it (once), and each that is over (`withdrawn: true`). */
  onRefusal(listener: (refusal: LogRefusal) => void): () => void {
    return this.#own.onRefusal(listener)
  }

  /** Recheck this device's unsettled writes now and settle what that does (rebases, reports). */
  async recheckOwnWrites(): Promise<void> {
    await this.#own.settled()
    this.#own.schedule()
    await this.#own.settled()
  }

  /**
   * A followed write across its attempts: accepted when one is (a rebased write whose original
   * turned accepted after all is not reported), pending while its newest has no outcome yet or the
   * session will write it again, refused otherwise (as its newest attempt was).
   */
  #ownState(own: OwnWriteRecord): { readonly state: OwnWriteState; readonly attempts: readonly string[] } {
    const attempts = [...own.attempts]
    // Written again by the session (late and dated by the clock): only a
    // write the session refused is (`revisedWrite` scans the domain's facts, so only then)
    while (this.#session.refusalOf(attempts.at(-1)!) !== undefined) {
      const next = this.#session.revisedWrite(attempts.at(-1)!)
      if (next === undefined || attempts.includes(next)) break
      attempts.push(next)
    }
    const base: StoredOperation = { domain: own.domain, factId: own.attempts[0]!, parts: own.parts, commandIds: [], authorTimeMs: own.authorTimeMs, visibility: 'public' }
    let rejected: Extract<OwnWriteState, { kind: 'rejected' }> | null = null
    for (const [i, factId] of attempts.entries()) {
      const newest = i === attempts.length - 1
      const refused = this.#session.refusalOf(factId)
      if (refused !== undefined) {
        if (newest && this.#session.requeuePending(factId)) return { state: { kind: 'pending' }, attempts }
        // The service takes no withdrawn write: that is why, not the author's rights
        rejected = this.#session.withdrawal(own.domain, factId) !== 'none' ? { kind: 'rejected', factId, code: 'withdrawn', reason: 'the log withdrew it', final: true }
          : { kind: 'rejected', factId, code: refused.code, ...(refused.reason !== undefined ? { reason: refused.reason } : {}), final: true }
        continue
      }
      const outcome = this.#parts.operations.outcome_({ ...base, factId })
      const final = this.#session.factStatus(own.domain, factId) === 'final'
      if (outcome?.outcome === 'accepted') return { state: { kind: 'accepted', final }, attempts }
      if (outcome === null) {
        if (newest) return { state: { kind: 'pending' }, attempts }
        continue
      }
      rejected = { kind: 'rejected', factId, code: outcome.rejectionCode ?? 'rejected', ...(outcome.lacks === undefined ? {} : { lacks: outcome.lacks }), final }
    }
    return { state: rejected ?? { kind: 'pending' }, attempts }
  }

  /** Programs that ran for `operationId` saw this time: `submit` makes that write (`ranAlready`). */
  ranAt_(operationId: string, authorTimeMs: number): void {
    this.#simulated.delete(operationId)
    this.#simulated.set(operationId, authorTimeMs)
    if (this.#simulated.size > SIMULATIONS_KEPT) this.#simulated.delete(this.#simulated.keys().next().value!)
  }

  /** Sign write `own` again on the current state, as the same request (`onLateRefusal: 'rebase'`). */
  async #rebase(own: OwnWriteRecord, refused: RefusedRevision): Promise<string> {
    const [first, ...rest] = decodeLogWire(own.updates) as { readonly topic: string; readonly command: string; readonly input: unknown }[]
    const authorTimeMs = this.#session.nextAuthorTime(own.domain)
    const authored = await this.#session.authorCommand({
      topic: first!.topic,
      command: first!.command,
      input: first!.input,
      authorTimeMs,
      datedByClock: true,
      ...(rest.length > 0 ? { more: rest } : {}),
      ...(own.family === true ? { family: familyRootOf(this.#parts.genesis) } : {}),
      request: { id: own.operationId, ...(own.ends !== undefined ? { ends: own.ends } : {}) },
      onSent: () => { this.#parts.sync.publicationDue_() },
      // Planned anew: each topic it relied on, as it stands now
      expects: own.expects.map(topic => ({ topic, entry: this.#session.topicLastOp(topic) })),
      ...(own.content !== undefined ? { content: own.content } : {}),
      ...(own.shown !== undefined ? { shown: decodeLogWire(own.shown) as ShownWithKeys } : {}),
      // The same commands the person agreed to
      ...(own.approved === true ? { approved: true } : {}),
    })
    perfCount('app.ownWrite.rebased')
    if (this.#parts.operations.known_(own.operationId) === undefined) await this.#parts.operations.api_.get(own.operationId)
    const known = this.#parts.operations.known_(own.operationId)
    const { domain } = own, record: StoredOperation = {
      domain,
      factId: authored.factId,
      parts: own.parts,
      commandIds: commandIdsOf(authored.entry),
      authorTimeMs,
      visibility: known?.visibility ?? (domainLabel(this.#session.peerDomain(domain)) === 'public' ? 'public' : 'encrypted'),
      revisions: [...(known?.revisions ?? []), refused],
    }
    this.#parts.operations.keep_(own.operationId, record)
    await writeBytesMany(this.#parts.store, this.#parts.operations.indexes_(own.operationId, record))
    this.#parts.sync.publicationDue_()
    return authored.factId
  }

  /**
   * What a submission would do, without making it: each part's outcome and the touched topics'
   * state after it, folded into a fork of this device's local state (`LogSession.simulateCommand`).
   * No fact is stored or sent. `submit` with its operation id runs nothing that this ran and that still
   * holds. It is for a person to look at before they decide: a write that is to be made anyway goes to `submit`. With `signal`,
   * an abort rejects it with the signal's reason: at once for a one-shot run on a run lane
   * (`derive.runLane`), otherwise once the run in progress returns.
   */
  async simulate(submission: Pick<LogSubmission, 'updates' | 'operationId' | 'once' | 'authorTimeMs' | 'expects' | 'content' | 'shown' | 'signal'> & NamedStates): Promise<LogTrial> {
    if (this.#parts.life.closed) throw new Error('SESSION_CLOSED')
    submission.signal?.throwIfAborted()
    if (submission.operationId !== undefined && !OPERATION_ID.test(submission.operationId)) {
      throw Object.assign(new Error('OPERATION_ID_INVALID'), { code: 'OPERATION_ID_INVALID' })
    }
    const domain = this.domainOf_(submission.updates)
    this.checkExpectations_(domain, submission.expects)
    const parts = submission.updates.map(u => ({ topic: u.topic, command: commandOfUpdate(u), input: u.input }))
    const request = this.#requestOf(submission)
    const operationId = request?.id ?? `sim.${bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(16)))}`
    const authorTimeMs = submission.authorTimeMs ?? this.#session.nextAuthorTime(domain)
    const { outcomes, topicStates, onlyRead } = await this.#session.simulateCommand({
      parts, request: request ?? { id: operationId }, authorTimeMs,
      ...(this.#writeTarget === 'family' && domainLabel(this.#session.peerDomain(domain)) === 'public'
        ? { family: familyRootOf(this.#parts.genesis) } : {}),
      ...(submission.expects !== undefined ? { expects: submission.expects } : {}),
      ...(submission.content !== undefined && submission.content.length > 0 ? { content: submission.content } : {}),
      ...(submission.shown !== undefined ? { shown: submission.shown } : {}),
      ...(submission.signal !== undefined ? { signal: submission.signal } : {}),
      ...(submission.states !== undefined ? { states: submission.states } : {}),
    })
    submission.signal?.throwIfAborted()
    this.ranAt_(operationId, authorTimeMs)
    return {
      operationId, authorTimeMs,
      outcomes: mapBranchOutcomes(parts, outcomes),
      states: topicStates,
      onlyRead,
    }
  }

  /** A write relies only on topics of its own domain: not on what it cannot read. */
  checkExpectations_(domain: string, expects: readonly EntryExpectation[] | undefined): void {
    for (const { topic } of expects ?? []) {
      if (this.#session.domainOf(topic) !== domain) {
        throw Object.assign(new Error(`ASSUMPTION_CROSS_DOMAIN:${topic}`), { code: 'ASSUMPTION_CROSS_DOMAIN' })
      }
    }
  }

  /** A single-topic write: the reducer gets `input` as `tx.payload`, `command` as `tx.intent`. */
  write(topic: string, command: string, input: unknown, options: {
    readonly operationId?: string
    readonly once?: LogSubmission['once']
    readonly authorTimeMs?: number
    readonly target?: 'log' | 'family'
    readonly refs?: readonly LogRef[]
    readonly shown?: ShownWithKeys
  } = {}): Promise<LogOperation> {
    return this.submit({
      updates: [{ topic, command, input }],
      ...(options.operationId !== undefined ? { operationId: options.operationId } : {}),
      ...(options.once !== undefined ? { once: options.once } : {}),
      ...(options.authorTimeMs !== undefined ? { authorTimeMs: options.authorTimeMs } : {}),
      ...(options.target !== undefined ? { target: options.target } : {}),
      ...(options.refs !== undefined ? { refs: options.refs } : {}),
      ...(options.shown !== undefined ? { shown: options.shown } : {}),
    })
  }

  /** Follow again what earlier sessions left unsettled: a refusal while closed is reported now. */
  load_(): Promise<void> { return this.#own.load() }
  /** A change may have refused a write of this device, or accepted it after all: it is rebased or reported. */
  recheckSoon_(): void { this.#own.schedule() }
  /** What is being done about them is over. */
  settled_(): Promise<void> { return this.#own.settled() }
  /** Sign a write that was refused for good again on the current state. Whether it was. */
  signAgain_(operationId: string): ReturnType<OwnWrites['signAgain']> { return this.#own.signAgain(operationId) }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogWritesCalls = Pick<LogWrites, 'submit' | 'refusals' | 'acknowledgeRefusal' | 'onRefusal' | 'recheckOwnWrites' | 'simulate' | 'write'>
