import { equalBytes } from '@chronolog/canonical'
import { domainLabel } from './domain-records.js'
import type { AnchorStatement } from './log-anchors.js'
import type { StoredLogEntry } from './log-session-types.js'
import type { LogEntry } from '@chronolog/kernel'
import { signerKeys, type EntryLogs, type KeyOf, type TakenEntries } from './entry-log.js'
import type { WholeKey } from './log-keys.js'
import type { LogAuthorityView } from './log-authority-view.js'
import type { LogSessionStore } from './log-session-store.js'
import type { BootResponse, DomainRecord, GivenEntry, SubmitEntryResult, SessionSyncResult, PendingOutboxItem, PutContentRequest } from './log-session-types.js'
import { SUBMIT_BATCH_ENTRIES, LOG_BATCH_BYTES, errorMessage } from './log-session-wire-limits.js'
import type { LogSession } from './log-session.js'

/** Refusals a later sync may get past: the item stays in the outbox. */
// A write dated ahead of the service's clock (FACT_FROM_FUTURE) stays queued: it goes out once due
// EPOCH_EXPIRED: kept until the application layer starts the group's next epoch (`#rotateStale`
// after a sync), then sealed under the new key
const RETRYABLE_SUBMIT_CODES: ReadonlySet<string> = new Set(['RATE_LIMITED', 'INGRESS_RATE_LIMITED', 'EPOCH_ROTATION_REQUIRED', 'FACT_FROM_FUTURE', 'EPOCH_EXPIRED'])

/** The code of a failed service request (`CODE:detail` messages), for the sync result. */
function submitErrorCode(err: unknown): string {
  const message = errorMessage(err)
  const code = /^[A-Z][A-Z0-9_]+/.exec(message)?.[0]
  return code ?? 'SUBMIT_FAILED'
}

export interface LogSessionSyncAccess {
  ingestEntries(domain: string, entries: readonly StoredLogEntry[], keys?: readonly WholeKey[]): Promise<TakenEntries>
  pullDomain(domain: string): Promise<number>
  publishAnchors(): Promise<readonly AnchorStatement[]>
  /** Read the service's certificates not read yet since the session opened. */
  pullCertificates(): Promise<void>
  /** Settle what is due in the `settled-sequence` domains this device sequences. */
  publishBatches(): Promise<readonly unknown[]>
  /** Give the service the certificates it lacks. */
  pushCertificates(): Promise<void>
  /** Give the service this device's own votes it has not got yet. */
  sendVotes(): Promise<void>
  /** Statements signed here the service has not taken yet. */
  readonly pendingAnchors: AnchorStatement[]
  readonly logId: LogSession['logId']
  readonly host: LogSession['host']
  readonly domainSpecs: Map<string, DomainRecord>
  readonly online: boolean
  readonly pendingOutbox: PendingOutboxItem[]
  readonly refusedWrites: Map<string, { readonly domain: string; readonly code: string; readonly reason?: string; readonly commandId?: string }>
  /** A write of this device the service refused as past the guest limits: written again in a later window. */
  requeueQuota(domain: string, entry: LogEntry): void
  /** Writes of the outbox kept back for now (`LogSession.#heldBackWrites`): they stay in it. */
  heldBackWrites(domain: string): ReadonlySet<string>
  /** Note durably that these go to the service now; answers those that must not (written again meanwhile). */
  handOut(domain: string, factIds: readonly string[]): Promise<ReadonlySet<string>>
  /** Whether an item's window had passed at `at`, on the service's clock (`hostNow`). */
  agedAt(item: PendingOutboxItem, at: number): boolean
  hostNow(): number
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
    | { readonly kind: 'inline'; readonly request: PutContentRequest; readonly hashes: readonly string[] }
  >
  noteHostHolds(hashes: readonly string[]): void
  clearHostHolds(): void
  obtainGroupKey(group: string, epoch: number): Promise<Uint8Array | null>
  pullAuthority(): Promise<number>
  readonly authorityView: LogAuthorityView | null
  authorityAllowsMe(action: string): boolean
  rewrappedTotal: number
  rebuildDomainEngine(domain: string): Promise<void>
}
/**
 * Send the outbox. `checkedAt`: when the writes past their window were last settled; one that came
 * past it since stops its domain there (`agedMeanwhile`), to be settled before it and the later ones go.
 */
export async function publishOutbox(session: LogSessionSyncAccess, checkedAt: number): Promise<SessionSyncResult & { readonly agedMeanwhile: boolean }> {
  let agedMeanwhile = false
  if (!session.host || !session.online) {
    return { agedMeanwhile, pulledCount: 0, pushedCount: 0, rewrappedCount: 0, rejected: [] }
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
  const refuse = (domain: string, item: PendingOutboxItem, code: string, reason?: string) => {
    rejected.push({ factId: item.factId, code, ...(reason !== undefined ? { reason } : {}) })
    if (RETRYABLE_SUBMIT_CODES.has(code)) return
    // Refused for good: the write leaves the outbox and this device's state (no ghost write that
    // only this device sees); its outcome stays readable by fact id
    done.add(item)
    session.refusedWrites.set(item.factId, { domain, code, ...(reason !== undefined ? { reason } : {}), commandId: item.entry.request!.id })
    // Past the guest limits: recorded (before the outbox forgets it) and written again later
    if (code === 'quota') session.requeueQuota(domain, item.entry)
    session.entries.forget(domain, session.entries.rows(domain, item.factId).map(row => row.copy))
    refusedDomains.add(domain)
  }
  const refusedDomains = new Set<string>()
  let authorityRefreshed = false
  const settle = async (domain: string, item: PendingOutboxItem, sent: GivenEntry, res: SubmitEntryResult & { ok: true }) => {
    if (!equalBytes(res.entry.entry ?? new Uint8Array(), sent.entry) || res.entry.entry === undefined) throw new Error('SUBMIT_ACK_MISMATCH')
    await session.ingestEntries(domain, [res.entry])
    pushedCount += 1
    done.add(item)
  }
  try {
    for (const [domain, items] of byDomain) {
      const spec = session.domainSpecs.get(domain)!
      try {
        for (let at = 0; at < items.length; ) {
          const batch: PendingOutboxItem[] = []
          const heldBack = session.heldBackWrites(domain), now = session.hostNow()
          let bytes = 0
          for (; at < items.length && batch.length < SUBMIT_BATCH_ENTRIES; at++) {
            const item = items[at]!
            if (heldBack.has(item.factId)) continue
            if (session.agedAt(item, now) && !session.agedAt(item, checkedAt)) { agedMeanwhile = true; break }
            // A batch stays well inside a request body: a large entry goes in a batch of its own
            const size = (item.row.entry ?? item.row.unsealed!).length
            if (batch.length > 0 && bytes + size > LOG_BATCH_BYTES) break
            bytes += size
            batch.push(item)
          }
          // An offline write made before a rotation this device already knows of goes out under the new key at once
          await session.sealForNow(batch)
          // Without a key it goes nowhere yet, and can still be moved
          const sendable = batch.filter(item => item.row.entry !== undefined)
          const moved = await session.handOut(domain, sendable.map(item => item.factId)), chunk = sendable.filter(item => !moved.has(item.factId))
          for (const item of batch) if (item.row.entry === undefined) rejected.push({ factId: item.factId, code: 'MISSING_GROUP_KEY', reason: `No key for ${domainLabel(spec)}` })
          if (chunk.length === 0) { if (agedMeanwhile) break; continue }
          const said = chunk.map(item => item.entry), submitItems = given(session, chunk)
          const prepared = await session.prepareInlineDeclaredContent(domain, said)
          let results: readonly SubmitEntryResult[]
          if (prepared.kind === 'inline') {
            try {
              results = await session.host.submitEntries(session.logId, {
                domain,
                items: submitItems,
                content: prepared.request,
              })
              if (results.some(r => !r.ok && r.code === 'CONTENT_UNAVAILABLE')) {
                // Optimistic `#hostHolds` missed an unheld subtree (e.g. host reset); clear and republish cleanly.
                session.clearHostHolds()
                await session.publishDeclaredContent(domain, said)
                results = await session.host.submitEntries(session.logId, { domain, items: submitItems })
              } else {
                session.noteHostHolds(prepared.hashes)
              }
            } catch (err) {
              // If inline content fails (e.g. clock skew on put_content or a refused root in a
              // batch of several), fall back to standard per-root publishDeclaredContent + submitEntries.
              if ((err as { status?: unknown } | null)?.status === 429) throw err
              session.clearHostHolds()
              await session.publishDeclaredContent(domain, said)
              results = await session.host.submitEntries(session.logId, { domain, items: submitItems })
            }
          } else {
            if (prepared.kind === 'separate') await session.publishDeclaredContent(domain, said)
            results = await session.host.submitEntries(session.logId, { domain, items: submitItems })
            // A `#hostHolds` hint the service does not bear out (a link of a node it served, a
            // subtree it holds only in part) skipped content it lacks, on either path: clear the
            // hints and publish again, or the write is refused for content this device holds
            if (results.some(r => !r.ok && r.code === 'CONTENT_UNAVAILABLE')) {
              session.clearHostHolds()
              await session.publishDeclaredContent(domain, said)
              results = await session.host.submitEntries(session.logId, { domain, items: submitItems })
            }
          }
          // Items the service wants under a newer epoch: open that key once, seal the same
          // entries for it and send them again as one batch
          const rewrap = new Map<number, PendingOutboxItem[]>()
          for (const [i, res] of results.entries()) {
            const item = chunk[i]!
            if (res.ok) {
              await settle(domain, item, submitItems[i]!, res)
            } else if (res.code === 'EPOCH_ROTATION_REQUIRED' && domainLabel(spec) !== 'public') {
              const list = rewrap.get(res.minWriteEpoch) ?? []
              list.push(item)
              rewrap.set(res.minWriteEpoch, list)
            } else {
              refuse(domain, item, res.code, 'reason' in res ? res.reason : undefined)
            }
          }
          for (const [epoch, list] of rewrap) {
            const newKey = await session.obtainGroupKey(domainLabel(spec), epoch)
            if (newKey === null) {
              // Only a principal the log no longer lets write has lost these writes; anyone else
              // waits for a member to seal the new key to it. Decide on the log's current authority
              // (the push runs before this sync's authority pull)
              if (!authorityRefreshed) {
                authorityRefreshed = true
                await session.pullAuthority()
              }
              if (session.authorityView !== null && !session.authorityAllowsMe('write')) {
                for (const item of list) refuse(domain, item, 'MEMBER_REMOVED_NO_KEY', `No key for epoch ${epoch}`)
              } else {
                for (const item of list) rejected.push({ factId: item.factId, code: 'AWAITING_GROUP_KEY', reason: `${domainLabel(spec)}@${epoch}` })
              }
              continue
            }
            await session.sealForNow(list)
            const again = given(session, list), retried = await session.host.submitEntries(session.logId, { domain, items: again })
            for (const [i, res] of retried.entries()) {
              const item = list[i]!
              if (res.ok) {
                await settle(domain, item, again[i]!, res)
                rewrappedCount += 1
                session.rewrappedTotal += 1
              } else {
                refuse(domain, item, res.code, 'reason' in res ? res.reason : undefined)
              }
            }
          }
          if (agedMeanwhile) break
        }
      } catch (err) {
        // A service-wide rate limit applies to the pull and other domains too. The finally below
        // keeps every unfinished item queued for the session's retry.
        if ((err as { status?: unknown } | null)?.status === 429) throw err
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
  for (const domain of refusedDomains) await session.rebuildDomainEngine(domain)

  if (done.size) await session.store?.flush()
  return { agedMeanwhile, pulledCount: 0, pushedCount, rewrappedCount, rejected }
}

/** What the service is given of `items`, which are sealed by now. */
const given = (session: LogSessionSyncAccess, items: readonly PendingOutboxItem[]): GivenEntry[] =>
  items.map(({ row }) => ({ entry: row.entry!, keys: signerKeys([row.entry!], session.keyOf) }))

export async function syncWithHostOnce(session: LogSessionSyncAccess, published: SessionSyncResult, afterBoot?: BootResponse): Promise<SessionSyncResult> {
    if (!session.host || !session.online) return published
    const { pushedCount, rewrappedCount } = published
    const rejected = [...published.rejected]
    if (afterBoot) {
      await pushAnchors(session)
      await session.store?.flush()
      return {pulledCount:0, pushedCount, rewrappedCount, rejected}
    }
    await session.pullAuthority()
    let pulledCount = 0
    // A key-group domain is a read of the log's readers: a device the authority names no reader
    // (a visitor, a device still joining) would only be refused it, on every sync.
    const reader = session.authorityView === null || session.authorityAllowsMe('read')
    const readable = [...session.domainSpecs].filter(([, spec]) => reader || domainLabel(spec) === 'public').map(([domain]) => domain)
    await Promise.all(readable.map(async domain => {
      try { const added = await session.pullDomain(domain); pulledCount += added } catch (err) {
        if (!errorMessage(err).startsWith('PULL_UNAUTHORIZED')) throw err
        rejected.push({ factId: `domain:${domain}`, code: 'PULL_UNAUTHORIZED', reason: errorMessage(err) })
      }
    }))
    await pushAnchors(session)
    await session.store?.flush()
    return { pulledCount, pushedCount, rewrappedCount, rejected }
}

/** Sign what this device owes as a signer and hand the service every statement it has not taken (it only stores and relays them). */
async function pushAnchors(session: LogSessionSyncAccess): Promise<void> {
  await session.publishAnchors()
  if (session.host && session.online) await session.pullCertificates()
  await session.publishBatches()
  await session.pushCertificates()
  await session.sendVotes()
  const pending = session.pendingAnchors.splice(0)
  if (pending.length === 0 || !session.host) return
  try {
    for (let at = 0; at < pending.length; at += 64) await session.host.putAnchors(session.logId, pending.slice(at, at + 64))
  } catch (err) {
    session.pendingAnchors.unshift(...pending)
    if ((err as { status?: unknown } | null)?.status === 429) return
    throw err
  }
}
