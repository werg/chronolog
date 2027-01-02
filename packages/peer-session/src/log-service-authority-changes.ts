import type { AuthorityRegisters } from './authority-registers.js'
import { isJoined } from './authority-asked.js'
import { applyAuthorityEntry } from './authority-fold.js'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { signersIn } from './entry-log.js'
import { keysBeside } from './log-keys.js'
import { contentOf } from './log-programs.js'
import type { ServiceAdmission } from './log-service-admission.js'
import type { ServiceAuthority } from './log-service-authority.js'
import type { ServiceBoot } from './log-service-boot.js'
import type { ServiceCallers } from './log-service-callers.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceContentUploads } from './log-service-content-uploads.js'
import type { ServiceCopies } from './log-service-copies.js'
import type { ServiceEntries } from './log-service-entries.js'
import type { ServiceForgetting } from './log-service-forgetting.js'
import { KEY_NEEDED, type NewEntry, type ReadEntry, readGiven, suspended } from './log-service-given.js'
import type { ServiceLockboxes } from './log-service-lockboxes.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { ServicePulls } from './log-service-pulls.js'
import { type HostLogState, maxFutureSkewMs, receiptOf, registersBeforeIn } from './log-service-state.js'
import type { ServiceVoting } from './log-service-voting.js'
import { authorityGenesisOf, domainRecordOf, isOpen } from './log-session-genesis.js'
import type { GroupLockbox } from './log-session-identity.js'
import type { AuthorityChange, AuthorityRefusal, BootRequest, SelfAdmitted, SubmitEntriesParams, SubmitEntryResult, SubmitRefusal, SubmittedEntry } from './log-session-types.js'
import type { SequenceCertificate } from './settled-sequence.js'
import { bytesToHex, type PrincipalId } from '@chronolog/canonical'
import { decodeEntry } from '@chronolog/kernel'

/** What `ServiceAuthorityChanges` works with. */
export interface ServiceAuthorityChangesParts {
  readonly now: () => number
  readonly calls: ServiceCallQueue
  readonly admission: Pick<ServiceAdmission, 'signersOf_'>
  readonly authority: Pick<ServiceAuthority, 'authorityAt_' | 'authorityFold_' | 'checkOfShown_' | 'rulesOf_'>
  readonly boot: Pick<ServiceBoot, 'boot'>
  readonly callers: Pick<ServiceCallers, 'allows_' | 'isSuspended_' | 'reads_' | 'refusedSigners_' | 'standingOf_'>
  readonly copies: Pick<ServiceCopies, 'storeCopies_'>
  readonly entries: Pick<ServiceEntries, 'storeEntry_' | 'storedCopy_'>
  readonly forgetting: Pick<ServiceForgetting, 'forgetWithdrawn_'>
  readonly lockboxes: Pick<ServiceLockboxes, 'checkLockboxes_' | 'lockboxesFor_' | 'putLockbox_'>
  readonly logs: Pick<ServiceLogs, 'getLog_' | 'saveAuthority_'>
  readonly pulls: Pick<ServicePulls, 'pullAfter'>
  readonly uploads: Pick<ServiceContentUploads, 'absentContent_' | 'contentUnavailable_' | 'ingestContent_'>
  readonly voting: Pick<ServiceVoting, 'askBudget_' | 'cameNow_'>
}

/** Changes of a log's authority, judged by its rules and stored. */
export class ServiceAuthorityChanges {
  readonly #parts: ServiceAuthorityChangesParts
  readonly #calls: ServiceCallQueue
  /** The authority changes of the call in progress: `authorityListener` hears of them once they are stored. */
  readonly #authorityChanges: [logId: string, change: AuthorityChange][] = []
  /**
   * Called after each authority fact settles, with the registers before and after it: an operator
   * serves what they name (a page host serves each branch's `releases`).
   */
  authorityListener: ((logId: string, change: AuthorityChange) => void) | null = null

  constructor(parts: ServiceAuthorityChangesParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /**
   * Take changes of the authority, each judged by itself where its date puts it: the rules of the log decide, and what
   * holds only here (a suspended account, content or a lockbox that is missing). One the log has already is
   * answered as taken. `after`: what the log has past these cursors comes back in the same answer.
   */
  async submitChanges_(logId: string, { items, content, after }: SubmitEntriesParams): Promise<readonly SubmitEntryResult[]> {
    const results = await this.#calls.run_(async () => {
      if (content !== undefined) await this.#parts.uploads.ingestContent_(content)
      const results: SubmitEntryResult[] = []
      for (const item of items) results.push(await this.submitAuthorityEntry_(logId, item))
      return results
    })
    const last = results.findLastIndex(r => r.ok)
    if (last < 0 || typeof after?.entries !== 'string' || typeof after.votes !== 'string') return results
    // Read once the write is done. It only spares a round: where it fails, the changes are taken all the same
    const have = results.flatMap(r => r.ok ? [r.entry.copy] : [])
    const page = await this.#parts.pulls.pullAfter(logId, AUTHORITY_DOMAIN, after.entries, { votesAfter: after.votes, have, ...(after.reader !== undefined ? { reader: after.reader } : {}) }).catch(() => undefined)
    return page === undefined ? results : results.map((r, i) => i === last ? { ...r, page } as SubmitEntryResult : r)
  }

  /** Say what the call changed. */
  tellAuthorityChanges_(): void {
    for (const change of this.#authorityChanges) try { this.authorityListener?.(...change) } catch { /* its own fault */ }
  }

  forgetChanges_(): void { this.#authorityChanges.length = 0 }

  async submitAuthorityEntry_(logId: string, given: SubmittedEntry, now = false): Promise<SubmitEntryResult> {
    const log = await this.#parts.logs.getLog_(logId), signers = await this.#parts.admission.signersOf_(logId, given)
    if (signers?.needsKey() === true) return KEY_NEEDED
    const read = readGiven(logId, domainRecordOf(log.authority.began, AUTHORITY_DOMAIN)!, given, signers)
    const result = 'ok' in read ? read : await this.#judgeAuthorityEntry(log, read, signers!.holds, given.lockboxes ?? [], now)
    // Why, in words, is for those who read the log
    return result.ok || isOpen(log.genesis) || (!('ok' in read) && this.#parts.callers.allows_(log, read.said!.by, 'read', logId)) ? result : { ...result, reason: result.code }
  }

  /** `now`: its author asks here and now, from outside the log. */
  async #judgeAuthorityEntry(log: HostLogState, checked: ReadEntry, holds: () => boolean, lockboxes: readonly GroupLockbox[], now: boolean): Promise<Extract<SubmitEntryResult, { readonly ok: true }> | AuthorityRefusal | typeof KEY_NEEDED> {
    const { logId } = log.genesis, { row, said: entry, keys } = checked, said = entry!, factId = said.id
    // Whoever gives one that is here need not be its author: lockboxes that come with it are nobody's word
    const held = await this.#parts.entries.storedCopy_(logId, AUTHORITY_DOMAIN, factId)
    if (held !== null) return { ok: true, entry: receiptOf(held) }
    const refused = this.#parts.callers.refusedSigners_(log, checked, holds)
    if (refused !== null) return refused
    // A binding declares its module, imports, config and initial state: folds read them from here
    const absent = await this.#parts.uploads.absentContent_(logId, contentOf(row))
    if (absent !== null) return this.#parts.uploads.contentUnavailable_(row.id, absent)
    const authorTime = row.at
    // Dated before the log existed: every replica refuses it (`before_genesis`), so it is never stored
    if (authorTime < log.genesis.createdAtMs) {
      return { ok: false, code: 'BEFORE_GENESIS', reason: `BEFORE_GENESIS: authored at ${authorTime}, before the log was created at ${log.genesis.createdAtMs}` }
    }
    const skew = maxFutureSkewMs(log, AUTHORITY_DOMAIN)
    if (authorTime > this.#parts.now() + skew) {
      // Held by replicas until due: the author retries then (nothing about it is wrong)
      return { ok: false, code: 'FACT_FROM_FUTURE', retryAtMs: authorTime - skew, reason: `FACT_FROM_FUTURE: dated more than ${skew} ms ahead; retry at ${authorTime - skew}` }
    }
    const genesis = authorityGenesisOf(log.genesis)
    // Judged where it counts: under the authority before that time, at that time.
    // Fold stored authority facts on first authority write after reopen so corrupted records never admit.
    const fold = await this.#parts.authority.authorityFold_(log)
    const { rules } = log, countsAt = rules?.view.positionOf(said) ?? authorTime, prior = registersBeforeIn(log, fold, countsAt)
    // Whoever isn't on the page yet may have a clock that is behind, and would date the entry into a time that is closed for the others.
    // The keys that say who signs may have been away for days: what they send counts from when the service saw it
    if (now && authorTime < this.#parts.now() - skew && !isJoined(prior, said.by) && !said.says.every(s => /^signers_/u.test(s.relation))) {
      return { ok: false, code: 'FACT_STALE', nowMs: this.#parts.now(), reason: 'FACT_STALE: a key that is not on the page yet dates its entries by the service clock' }
    }
    // Whose word it shows, their keys are here or come with it
    const check = await this.#parts.authority.checkOfShown_(logId, [said], keys, prior), beside = keysBeside(keys)
    if (said.shown.length > 0 && signersIn(said).some(id => beside(id) === null)) return KEY_NEEDED
    const res = applyAuthorityEntry(genesis, prior, said, countsAt, check)
    if (!res.ok) return res
    // A key that comes to the log for such an account
    if (this.#parts.callers.isSuspended_({ genesis: log.genesis, authority: res.registers }, said.by)) return suspended(said.by)
    const before = log.authority
    // A fact that counts after every held one (the usual case) ends their order: the fold through
    // it is the fold before it plus this fact, so nothing is replayed. One sorting inside the held
    // facts is folded again from the start, taking the held facts on the store's word (they were
    // checked when admitted, and this one just now)
    const atTip = rules === undefined && countsAt > fold.latestTimeMs
    const registers = atTip ? res.registers : (await this.#parts.authority.authorityAt_(log, [checked])).registers
    const boxes = await this.#parts.lockboxes.checkLockboxes_(log, registers, lockboxes, said.by)
    if (!boxes.ok) { rules?.view.forget(factId); return { ok: false, code: 'LOCKBOX_REJECTED', reason: boxes.reason } }
    await this.#parts.entries.storeEntry_(logId, { row, said, keys }, skew)
    this.#parts.voting.askBudget_(logId).came(AUTHORITY_DOMAIN)
    this.#authorityIs(log, registers)
    if (atTip) {
      // A role a key never held may now be held: only the positive answers stay known
      const signers = new Map([...fold.signers].filter(([, holds]) => holds))
      log.fold = { times: [...fold.times, authorTime], registers: [...fold.registers, registers], latestTimeMs: authorTime, signers }
    } else {
      log.fold = null
    }
    this.#parts.logs.saveAuthority_(log)
    await this.#parts.voting.cameNow_(log)
    for (const lb of boxes.fresh) await this.#parts.lockboxes.putLockbox_(log, lb)
    await this.#parts.forgetting.forgetWithdrawn_(log, before)
    this.#authorityChanges.push([logId, { before, after: log.authority, factId, authorTimeMs: authorTime }])
    return { ok: true, entry: receiptOf(row) }
  }

  /**
   * Take a change that somebody makes from outside the log, here and now: a new device's `join`, or what one says while
   * it waits. The rules judge it like any other. What the device then holds comes from the page's grants (to its account,
   * the groups that a sign-in fills), never from the device. Dated by a clock that is behind, it is refused (`FACT_STALE`) and made again.
   * The answer has what it opens the log with: `genesis`. While it does not read the log that is null, and `standing` says how it stands.
   */
  async selfAdmit(logId: string, given: SubmittedEntry, boot?: BootRequest): Promise<SelfAdmitted | SubmitRefusal> {
    const res = await this.#calls.run_(async () => {
      const admitted = await this.submitAuthorityEntry_(logId, given, true)
      if (!admitted.ok) return admitted
      const log = await this.#parts.logs.getLog_(logId), by = bytesToHex(decodeEntry(given.entry).head.by) as PrincipalId
      return { ok: true as const, entry: admitted.entry, lockboxes: await this.#parts.lockboxes.lockboxesFor_(log, by), ...(this.#parts.callers.reads_(log, by) ? { genesis: log.genesis, standing: null } : { genesis: null, standing: this.#parts.callers.standingOf_(log, by) }) }
    })
    if (!res.ok || res.genesis === null || boot === undefined || boot.logId !== logId) return res
    const booted = await this.#parts.boot.boot(boot).catch(() => undefined)
    return booted === undefined ? res : { ...res, boot: booted }
  }

  #authorityIs(log: HostLogState, registers: AuthorityRegisters): void {
    log.authority = registers
    log.fold = null
  }

  /** Authority entries that another copy has, whatever their dates, or a batch of them (`ServiceCertificates.#putCertificate`): it is folded again, and what they withdraw or hide goes. */
  async addAuthority_(log: HostLogState, entries: readonly NewEntry[], batch?: SequenceCertificate): Promise<void> {
    const rules = await this.#parts.authority.rulesOf_(log), fresh = new Set((await this.#parts.copies.storeCopies_(log, entries)).map(row => row.id))
    if (fresh.size === 0 && batch === undefined) return
    if (batch !== undefined) await rules!.add([], [batch])
    const before = log.authority, { registers } = await this.#parts.authority.authorityAt_(log, rules === undefined ? [] : entries.filter(({ row, said }) => said !== null && fresh.has(row.id)))
    this.#authorityIs(log, registers)
    this.#parts.logs.saveAuthority_(log)
    await this.#parts.forgetting.forgetWithdrawn_(log, before)
    await this.#parts.voting.cameNow_(log)
  }
}

/** What of it is called on a `LogService`. */
export type ServiceAuthorityChangesCalls = Pick<ServiceAuthorityChanges, 'selfAdmit' | 'authorityListener'>
