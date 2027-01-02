import { domainLabel } from './domain-records.js'
import { isReadRefused } from './authority-fold.js'
import type { LogStanding } from './authority-standing.js'
import type { StoredLogEntry } from './log-session-types.js'
import type { LogEntry } from '@chronolog/kernel'
import { signerKeys, type EntryLogs, type TakenEntries } from './entry-log.js'
import type { KeyOf, WholeKey } from './log-keys.js'
import type { LogAuthorityView } from './log-authority-view.js'
import type { LogSessionStore } from './log-session-store.js'
import type { BootResponse, DomainRecord, GivenEntry, SubmitEntryResult, SessionSyncResult, PendingOutboxItem, PutContentRequest } from './log-session-types.js'
import { SUBMIT_BATCH_ENTRIES, LOG_BATCH_BYTES, errorMessage, isRefusal } from './log-session-wire-limits.js'
import type { LogSession } from './log-session.js'

/** Refusals a later sync may get past: the item stays in the outbox. */
// A write dated ahead of the service's clock (FACT_FROM_FUTURE) stays queued: it goes out once due
// EPOCH_UNKNOWN: the change that starts the epoch is still on its way there, or the write is sealed again
// EPOCH_EXPIRED: kept until the application layer starts the group's next epoch (`#rotateStale`
// after a sync), then sealed under the new key
const RETRYABLE_SUBMIT_CODES: ReadonlySet<string> = new Set(['RATE_LIMITED', 'INGRESS_RATE_LIMITED', 'EPOCH_ROTATION_REQUIRED', 'FACT_FROM_FUTURE', 'EPOCH_EXPIRED', 'EPOCH_UNKNOWN', 'VOTERS_JUDGE'])

/** The code of a failed service request (`CODE:detail` messages), for the sync result. */
function submitErrorCode(err: unknown): string {
  const message = errorMessage(err)
  const code = /^[A-Z][A-Z0-9_]+/.exec(message)?.[0]
  return code ?? 'SUBMIT_FAILED'
}

export interface LogSessionSyncAccess {
  ingestEntries(domain: string, entries: readonly StoredLogEntry[], keys?: readonly WholeKey[]): Promise<TakenEntries>
  submitEntries(domain: string, items: readonly GivenEntry[], content?: PutContentRequest): Promise<readonly SubmitEntryResult[]>
  pullDomain(domain: string, told?: boolean): Promise<number>
  publishVotes(): Promise<readonly unknown[]>
  /** Read the service's certificates not read yet since the session opened. */
  pullCertificates(): Promise<void>
  /** Settle what is due in the `settled-sequence` domains this device sequences. */
  publishBatches(): Promise<readonly unknown[]>
  /** Give the service the certificates it lacks. */
  pushCertificates(): Promise<void>
  /** Give the service this device's own votes it has not got yet. */
  sendVotes(): Promise<void>
  readonly logId: LogSession['logId']
  readonly host: LogSession['host']
  readonly domainSpecs: Map<string, DomainRecord>
  readonly online: boolean
  readonly pendingOutbox: PendingOutboxItem[]
  /** Remember that a write was refused for good, and why, also after a restart (`refusalOf`). */
  keepRefusal(domain: string, factId: string, entry: LogEntry, refusal: { readonly code: string; readonly reason?: string }): void
  /** Writes of the outbox kept back for now (`SessionOwnWrites.heldBackWrites_`): they stay in it. */
  heldBackWrites(domain: string): ReadonlySet<string>
  /** Whether a write that names content which is nowhere waits until this device has caught up, since a run may make it. */
  mayStillMake(factId: string): boolean
  /** Note durably that these go to the service now; answers those that must not (written again meanwhile). */
  handOut(domain: string, factIds: readonly string[]): Promise<ReadonlySet<string>>
  /** Whether an item had waited so long at `at`, on this device's clock (`now`), that its signers may have closed its date. */
  agedAt(item: PendingOutboxItem, at: number): boolean
  now(): number
  /** Whether a certificate held here names the write `factId`: it has its place in the order, and nobody can refuse it any more. */
  isOrdered(domain: string, factId: string): boolean
  readonly entries: EntryLogs
  readonly store: LogSessionStore | null
  readonly getGroupKey: LogSession['getGroupKey']
  /** Seals private writes for the newest epoch this device has a key of, where they aren't yet (`sealForNow`). */
  sealForNow(items: readonly PendingOutboxItem[]): Promise<void>
  /** An author's whole key, as the service is given it beside the entry. */
  readonly keyOf: KeyOf
  publishDeclaredContent(domain: string, entries: readonly LogEntry[]): Promise<void>
  prepareInlineDeclaredContent(domain: string, entries: readonly LogEntry[]): Promise<
    | { readonly kind: 'none' }
    | { readonly kind: 'separate' }
    | { readonly kind: 'inline'; readonly request: PutContentRequest; readonly hashes: readonly string[]; readonly results: boolean }
  >
  /** Sends what the claims of these entries name, which the service has by now. Nothing waits for it, and what fails is let go. */
  publishResults(domain: string, entries: readonly LogEntry[]): void
  noteHostHolds(hashes: readonly string[]): void
  /** The service handed a write on to those who can judge it, or nobody was there, and doesn't keep it. */
  noteOffered(domain: string, id: string): Promise<void>
  /** Whether a write waits until something changes that could have the voters judge it otherwise. */
  withVoters(domain: string, id: string): boolean
  clearHostHolds(): void
  obtainGroupKey(group: string, epoch: string): Promise<Uint8Array | null>
  refreshAuthority(told?: boolean): Promise<boolean>
  readonly outside: LogStanding | null
  readonly authorityView: LogAuthorityView | null
  authorityAllowsMe(action: string): boolean
  mayWriteIn(domain?: string): boolean
  rewrappedTotal: number
  rebuildDomainEngine(domain: string): Promise<void>
  hasOtherForWrite?(factId: string): boolean
  noteWriteRefused?(domain: string, factId: string, code: string, reason?: string): void
  noteWriteAccepted?(domain: string, factId: string): void
  noteWriteFinalizedRefused?(factId: string): void
  noteSubmitError?(domain: string, err: unknown): void
}
/**
 * Send the outbox. `checkedAt`: when the writes past their window were last settled; one that came
 * past it since stops its domain there (`agedMeanwhile`), to be settled before it and the later ones go.
 * `ordered`: the service refused one that has its place in the order already. It stays, and goes again once the service has the batch.
 */
export async function publishOutbox(session: LogSessionSyncAccess, checkedAt: number): Promise<SessionSyncResult & { readonly agedMeanwhile: boolean; readonly ordered: boolean }> {
  let agedMeanwhile = false, ordered = false
  if (!session.host || !session.online) {
    return { agedMeanwhile, ordered, pulledCount: 0, pushedCount: 0, rewrappedCount: 0, rejected: [] }
  }

  let pushedCount = 0
  let rewrappedCount = 0
  const rejected: Array<{ factId: string; code: string; reason?: string }> = []

  // 1. Flush offline outbox first so offline writes trigger rewrap retry if epoch rotated while offline
  // Each domain's items go in order, a storage batch at a time
  // An item leaves the outbox once it settled or the service refused it for good; anything else
  // (no key yet, a failed request, an error part-way) stays for the next sync, in order
  const taken = session.pendingOutbox.slice()
  const done = new Set<PendingOutboxItem>()
  const byDomain = new Map<string, PendingOutboxItem[]>()
  for (const item of taken) {
    const list = byDomain.get(item.domain) ?? []
    list.push(item)
    byDomain.set(item.domain, list)
  }
  const refuse = async (domain: string, item: PendingOutboxItem, code: string, reason?: string): Promise<void> => {
    if (code === 'VOTERS_JUDGE') await session.noteOffered(domain, item.factId)
    rejected.push({ factId: item.factId, code, ...(reason !== undefined ? { reason } : {}) })
    if (RETRYABLE_SUBMIT_CODES.has(code)) return
    if (session.isOrdered(domain, item.factId)) { ordered = true; return }
    // Another listed host has not judged this write yet: keep it in the outbox and try that host before trusting a refusal
    if (session.hasOtherForWrite?.(item.factId) === true) {
      session.noteWriteRefused?.(domain, item.factId, code, reason)
      return
    }
    session.noteWriteFinalizedRefused?.(item.factId)
    // Refused for good: the write leaves the outbox and this device's state (no ghost write that
    // only this device sees); its outcome stays readable by fact id
    done.add(item)
    session.keepRefusal(domain, item.factId, item.entry, { code, ...(reason !== undefined ? { reason } : {}) })
    session.entries.forget(domain, session.entries.rows(domain, item.factId).map(row => row.copy))
    refusedDomains.add(domain)
  }
  const refusedDomains = new Set<string>()
  let authorityRefreshed = false
  const settle = async (domain: string, item: PendingOutboxItem, res: SubmitEntryResult & { ok: true }) => {
    if (res.entry.copy !== item.row.copy) throw new Error('SUBMIT_ACK_MISMATCH')
    session.noteWriteAccepted?.(domain, item.factId)
    await session.ingestEntries(domain, [item.row])
    pushedCount += 1
    done.add(item)
  }
  try {
    for (const [domain, items] of byDomain) {
      // A device's own writes go below a name as soon as it says that a domain begins there. Where the log takes that back, they count nowhere
      const named = () => session.authorityView === null ? session.domainSpecs.has(domain) : session.authorityView.latest().registers.began.get(domain) !== undefined
      if (!named()) {
        authorityRefreshed ||= await session.refreshAuthority()
        if (authorityRefreshed && !named()) for (const item of items) await refuse(domain, item, 'UNKNOWN_DOMAIN', `the log has no domain ${domain}`)
        if (!named()) continue
      }
      const spec = session.domainSpecs.get(domain)!
      try {
        for (let at = 0; at < items.length; ) {
          const batch: PendingOutboxItem[] = []
          const heldBack = session.heldBackWrites(domain), now = session.now()
          let bytes = 0
          for (; at < items.length && batch.length < SUBMIT_BATCH_ENTRIES; at++) {
            const item = items[at]!
            if (heldBack.has(item.factId) || session.withVoters(domain, item.factId)) continue
            if (session.agedAt(item, now) && !session.agedAt(item, checkedAt)) { agedMeanwhile = true; break }
            // A batch stays well inside a request body: a large entry goes in a batch of its own
            const size = (item.row.entry ?? item.row.unsealed!).length
            if (batch.length > 0 && bytes + size > LOG_BATCH_BYTES) break
            bytes += size
            batch.push(item)
          }
          // One made before a rotation this device knows of goes out under the new key at once
          await session.sealForNow(batch)
          // Without a key it goes nowhere yet, and can still be moved
          const sendable = batch.filter(item => item.row.entry !== undefined)
          const moved = await session.handOut(domain, sendable.map(item => item.factId))
          // Taken back while the batches before it went out, or just now: it isn't queued any more
          const chunk = sendable.filter(item => !moved.has(item.factId) && session.pendingOutbox.includes(item))
          for (const item of batch) if (item.row.entry === undefined && session.pendingOutbox.includes(item)) rejected.push({ factId: item.factId, code: 'MISSING_GROUP_KEY', reason: `No key for ${domainLabel(spec)}, or no pseudonym in it` })
          if (chunk.length === 0) { if (agedMeanwhile) break; continue }
          const said = chunk.map(item => item.entry), submitItems = given(session, chunk)
          const prepared = await session.prepareInlineDeclaredContent(domain, said)
          let results: readonly SubmitEntryResult[], whole = false
          if (prepared.kind === 'inline') {
            try {
              results = await session.submitEntries(domain, submitItems, prepared.request)
              session.noteHostHolds(prepared.hashes)
              whole = prepared.results
            } catch (err) {
              // Only fall back to separate content upload on a service refusal (e.g. clock skew on
              // put_content or inline-content rejection); transport/timeout/5xx/429 errors propagate
              // instead of hammering an unreachable host with redundant requests.
              if (!isRefusal(err)) throw err
              session.clearHostHolds()
              await session.publishDeclaredContent(domain, said)
              results = await session.submitEntries(domain, submitItems)
            }
          } else {
            if (prepared.kind === 'separate') await session.publishDeclaredContent(domain, said)
            results = await session.submitEntries(domain, submitItems)
          }
          if (!whole) session.publishResults(domain, results.flatMap((res, i) => res.ok ? [said[i]!] : []))
          // Items the service wants under a newer epoch: open that key once, seal the same
          // entries for it and send them again as one batch
          const rewrap = new Map<string, PendingOutboxItem[]>()
          for (const [i, res] of results.entries()) {
            const item = chunk[i]!
            if (res.ok) {
              await settle(domain, item, res)
            } else if (res.code === 'CONTENT_UNAVAILABLE' && res.nowhere === true && session.mayStillMake(item.factId)) {
              // It stays in the outbox
            } else if (res.code === 'EPOCH_ROTATION_REQUIRED' && domainLabel(spec) !== 'public') {
              const list = rewrap.get(res.currentEpoch) ?? []
              list.push(item)
              rewrap.set(res.currentEpoch, list)
            } else {
              await refuse(domain, item, res.code, 'reason' in res ? res.reason : undefined)
            }
          }
          // The service only says that there is a newer one. Which it is, the log says, and the push runs before this sync's pull
          if (rewrap.size > 0 && !authorityRefreshed) authorityRefreshed = await session.refreshAuthority()
          for (const [epoch, list] of rewrap) {
            const newKey = await session.obtainGroupKey(domainLabel(spec), epoch)
            if (newKey === null) {
              // Only a principal the log no longer lets write has lost these writes; anyone else
              // waits for a member to seal the new key to it
              if (session.outside?.removed === true || session.authorityView !== null && !session.mayWriteIn(domain)) {
                for (const item of list) await refuse(domain, item, 'MEMBER_REMOVED_NO_KEY', `No key for epoch ${epoch}`)
              } else {
                for (const item of list) rejected.push({ factId: item.factId, code: 'AWAITING_GROUP_KEY', reason: `${domainLabel(spec)}@${epoch}` })
              }
              continue
            }
            await session.sealForNow(list)
            const ready = list.filter(item => item.row.entry !== undefined && session.pendingOutbox.includes(item))
            if (ready.length === 0) continue
            const again = given(session, ready), retried = await session.submitEntries(domain, again)
            session.publishResults(domain, retried.flatMap((res, i) => res.ok ? [ready[i]!.entry] : []))
            for (const [i, res] of retried.entries()) {
              const item = ready[i]!
              if (res.ok) {
                await settle(domain, item, res)
                rewrappedCount += 1
                session.rewrappedTotal += 1
              } else {
                await refuse(domain, item, res.code, 'reason' in res ? res.reason : undefined)
              }
            }
          }
          if (agedMeanwhile) break
        }
      } catch (err) {
        // A service-wide rate limit applies to the pull and other domains too. The finally below
        // keeps every unfinished item queued for the session's retry.
        if ((err as { status?: unknown } | null)?.status === 429) throw err
        session.noteSubmitError?.(domain, err)
        // A failed request leaves this domain's remaining items queued, in order; other domains
        // and the pull below still run (a write that cannot go out never stops reading)
        rejected.push({ factId: `domain:${domain}`, code: submitErrorCode(err), reason: errorMessage(err) })
      }
    }
  } finally {
    // Keep in-flight submissions visible as pending. Compact without spreading
    // an unbounded offline backlog, preserving appends made during the request.
    let keep = 0
    for (const item of session.pendingOutbox) {
      if (!done.has(item)) session.pendingOutbox[keep++] = item
    }
    session.pendingOutbox.length = keep
    for (const item of done) session.store?.deleteOutbox(item.factId)
  }
  for (const domain of refusedDomains) if (session.domainSpecs.has(domain)) await session.rebuildDomainEngine(domain)

  if (done.size) await session.store?.flush()
  return { agedMeanwhile, ordered, pulledCount: 0, pushedCount, rewrappedCount, rejected }
}

/** What the service is given of `items`, which are sealed by now. */
const given = (session: LogSessionSyncAccess, items: readonly PendingOutboxItem[]): GivenEntry[] =>
  items.map(({ row }) => ({ entry: row.entry!, keys: signerKeys([row.entry!], session.keyOf) }))

export async function syncWithHostOnce(session: LogSessionSyncAccess, published: SessionSyncResult, afterBoot: BootResponse | undefined, told: boolean): Promise<SessionSyncResult> {
    if (!session.host || !session.online) return published
    const { pushedCount, rewrappedCount } = published
    const rejected = [...published.rejected]
    if (afterBoot) {
      await giveFinality(session)
      await session.store?.flush()
      return {pulledCount:0, pushedCount, rewrappedCount, rejected}
    }
    if (!await session.refreshAuthority(told)) return { pulledCount: 0, pushedCount, rewrappedCount, rejected }
    let pulledCount = 0
    // A key-group domain is a read of the log's readers: a device the authority names no reader
    // (a visitor, a device still joining) would only be refused it, on every sync.
    const reader = session.authorityView === null || session.authorityAllowsMe('read')
    const readable = [...session.domainSpecs].filter(([, spec]) => reader || domainLabel(spec) === 'public').map(([domain]) => domain)
    await Promise.all(readable.map(async domain => {
      try { const added = await session.pullDomain(domain, told); pulledCount += added } catch (err) {
        if (!isReadRefused(err)) throw err
        rejected.push({ factId: `domain:${domain}`, code: 'PULL_UNAUTHORIZED', reason: errorMessage(err) })
      }
    }))
    await giveFinality(session)
    await session.store?.flush()
    return { pulledCount, pushedCount, rewrappedCount, rejected }
}

/** Give the votes and batches this device owes, and hand the service all it has not taken (it only stores and relays them). */
async function giveFinality(session: LogSessionSyncAccess): Promise<void> {
  await session.publishVotes()
  if (session.host && session.online) await session.pullCertificates()
  await session.publishBatches()
  await session.pushCertificates()
  try { await session.sendVotes() } catch (err) {
    // They stay unsent, and go with the next sync
    if ((err as { status?: unknown } | null)?.status !== 429) throw err
  }
}
