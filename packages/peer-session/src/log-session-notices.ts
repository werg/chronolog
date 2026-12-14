import { domainLabel } from './domain-records.js'
import { metadataHiddenAt } from './log-session-genesis.js'
import type { OuterNoticeHeader, SignedFact } from '@chronolog/kernel'
import type { HostRequestAction, SignedHostRequest } from './datalog-authority.js'
import {
  deriveNotifyKey,
  computeOpaqueNoticeTag,
  type NotificationViewSpec,
  decryptFactFromGroup,
} from './log-session-identity.js'
import type { DomainRecord, StoredLogEntry, NoticeSubscription, ProcessedNoticeReport } from './log-session-types.js'
import { entryFactId } from './log-entries.js'
import { reportBadNotice, confirmBadNotice } from './log-session-authority-commands.js'
import { errorMessage } from './log-session-wire-limits.js'
import { deviceSubscriptionId } from './log-service-runtime.js'
import type { LogSession } from './log-session.js'

export interface LogSessionNoticesAccess {
  readonly host: LogSession['host']
  readonly getGroupKey: LogSession['getGroupKey']
  readonly privacyAt: LogSession['privacyAt']
  readonly subscriptionsByGroup: Map<string, { subscriptionId: string; selectors: readonly string[]; layer1Wakeups: boolean }>
  withHostClock<T>(call: () => Promise<T>): Promise<T>
  request<B>(action: HostRequestAction, logId: string, body: B): SignedHostRequest<B>
  readonly logId: LogSession['logId']
  readonly identity: LogSession['identity']
  obtainGroupKey(group: string, epoch: number): Promise<Uint8Array | null>
  readonly notificationViews: Map<string, NotificationViewSpec>
  readonly domainSpecs: Map<string, DomainRecord>
  /** This device's own id for the log (`LogSessionStore.deviceId`; per session with no store). */
  deviceId(): Promise<string>
}

/**
 * Whether a key group's notices go without opaque tags: some domain sealed under the group seals
 * author times now (`metadataHiddenAt`). Notices are per group, not per domain, so a group shared
 * by a sealed and a shown domain is treated as sealed.
 */
function groupHidesMetadata(session: LogSessionNoticesAccess, group: string): boolean {
  for (const spec of session.domainSpecs.values()) {
    if (domainLabel(spec) === group && metadataHiddenAt(session, spec.domain, Number.MAX_SAFE_INTEGER)) return true
  }
  return false
}

// --- Notifications: Subscribe, Epoch-Rotation Re-Register, View-Pinned Verification (§9) ---
export async function subscribeNotices(session: LogSessionNoticesAccess, params: {
  readonly group: string
  readonly selectors: readonly string[]
  readonly layer1Wakeups?: boolean
}): Promise<NoticeSubscription> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  const keyInfo = session.getGroupKey(params.group)
  const opaqueTags =
    keyInfo !== null && !groupHidesMetadata(session, params.group)
      ? params.selectors.map(s => computeOpaqueNoticeTag(deriveNotifyKey(keyInfo.key, params.group, keyInfo.epoch), s))
      : []
  const existing = session.subscriptionsByGroup.get(params.group)
  if (existing !== undefined) {
    await session.withHostClock(() => session.host!.updateSubscriptionTags(
      session.request('update_subscription', session.logId, { subscriptionId: existing.subscriptionId, opaqueTags }),
    ))
    session.subscriptionsByGroup.set(params.group, {
      subscriptionId: existing.subscriptionId,
      selectors: [...params.selectors],
      layer1Wakeups: params.layer1Wakeups ?? existing.layer1Wakeups,
    })
    return {
      subscriptionId: existing.subscriptionId,
      logId: session.logId,
      subscriberHex: session.identity.publicKeyHex,
      group: params.group,
      opaqueTags: groupHidesMetadata(session, params.group) ? [] : [...new Set(opaqueTags)].sort(),
      layer1Wakeups: params.layer1Wakeups ?? existing.layer1Wakeups,
    }
  }
  // Keyed by this device: a reopen replaces the subscription the service holds for it (and what
  // was queued while closed stays for it); another device of the same principal holds its own
  const device = await session.deviceId()
  const sub = await session.withHostClock(() => session.host!.registerSubscription(
    session.request('subscribe', session.logId, {
      group: params.group,
      opaqueTags,
      ...(params.layer1Wakeups !== undefined ? { layer1Wakeups: params.layer1Wakeups } : {}),
      device,
    }),
  ))
  session.subscriptionsByGroup.set(params.group, {
    subscriptionId: sub.subscriptionId,
    selectors: [...params.selectors],
    layer1Wakeups: sub.layer1Wakeups,
  })
  return sub
}

/**
 * End this device's notice subscription for `group` at the service (`unregisterSubscription`): for
 * a real departure (leaving the log, forgetting the device). Closing keeps it, so notices queue
 * while the device is away. A group this device holds none for is no change (`false`).
 */
export async function unsubscribeNotices(session: LogSessionNoticesAccess, group: string): Promise<boolean> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  // A reopened session has not subscribed again: the device's subscription id is known anyway
  const subscriptionId = session.subscriptionsByGroup.get(group)?.subscriptionId ??
    deviceSubscriptionId(session.identity.publicKeyHex, session.logId, group, await session.deviceId())
  const { removed } = await session.withHostClock(() => session.host!.unregisterSubscription(session.request('unsubscribe', session.logId, { subscriptionId })))
  session.subscriptionsByGroup.delete(group)
  return removed
}

export async function pollAndVerifyNotices(session: LogSessionNoticesAccess, options?: { readonly domain?: string; readonly confirmExisting?: boolean }): Promise<ProcessedNoticeReport> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  const host = session.host
  // Read without draining: each notice is acknowledged once processed, so one that fails (or a
  // poll that stops part-way) comes again instead of being lost
  const notices = await session.withHostClock(() => session.host!.deliverNotices(session.request('deliver_notices', session.logId, { consume: false })))

  let epochRotationsHandled = 0
  const acceptedNotices: Array<{ factHash: string; viewHash: string; matchedTags: readonly string[] }> = []
  const flaggedBadNotices: Array<{ factHash: string; senderHex: string; viewHash: string }> = []
  const layer1ReceiptTimes: number[] = []
  const failedNotices: Array<{ id: string | null; reason: string }> = []
  const processed: string[] = []

  for (const notice of notices) {
    try {
      await (async () => {
        if (notice.layer === 1) {
          if (notice.kind === 'epoch_rotation' && notice.newEpoch !== undefined) {
            // Wake up, sync new epoch key, and re-register opaque tags for the new epoch!
            const newKey = await session.obtainGroupKey(notice.group, notice.newEpoch)
            if (newKey !== null) {
              const subMeta = session.subscriptionsByGroup.get(notice.group)
              if (subMeta && !groupHidesMetadata(session, notice.group)) {
                const notifyKey = deriveNotifyKey(newKey, notice.group, notice.newEpoch)
                const refreshedTags = subMeta.selectors.map(s => computeOpaqueNoticeTag(notifyKey, s))
                await session.withHostClock(() => session.host!.updateSubscriptionTags(
                  session.request('update_subscription', session.logId, {
                    subscriptionId: subMeta.subscriptionId,
                    opaqueTags: refreshedTags,
                  }),
                ))
              }
              epochRotationsHandled += 1
            }
          } else {
            layer1ReceiptTimes.push(notice.atMs)
          }
          return
        }

        // Layer-2 opaque_tag verification against pinned `notice.viewHash`, in the domain of the
        // notice's group (`options.domain` first, when it holds that group)
        let entry: StoredLogEntry | undefined
        for (const domain of noticeDomains(session, notice.group, options?.domain)) {
          const entries = await session.withHostClock(() => session.host!.getEntriesByFactIds(session.logId, domain, [notice.factHash], {
            reader: session.request('pull', session.logId, { domain }),
          }))
          entry = entries.find(e => e.factId === notice.factHash && entryFactId(e) === notice.factHash)
          if (entry !== undefined) break
        }
        if (!entry) return

        let fact: SignedFact | null = null
        let header: OuterNoticeHeader | undefined
        if (entry.encryptedEnvelope !== undefined) {
          header = entry.encryptedEnvelope.outerNoticeHeader
          const key = await session.obtainGroupKey(notice.group, notice.epoch)
          if (key !== null) {
            try {
              fact = await decryptFactFromGroup(entry.encryptedEnvelope, key)
            } catch {
              // A notice pointing at an unreadable entry is skipped, not fatal to the rest of the batch
              fact = null
            }
          }
        } else if (entry.publicFact !== undefined) {
          fact = entry.publicFact
          header = entry.publicFact.outerNoticeHeader
        }

        if (!fact || !header) return
        const pinnedView = session.notificationViews.get(header.viewHash)
        const keyInfo = session.getGroupKey(notice.group, header.epoch)
        if (!pinnedView || !keyInfo) return

        const notifyKey = deriveNotifyKey(keyInfo.key, notice.group, header.epoch)
        const expectedTags = [
          ...new Set(pinnedView.extractSelectors(fact).map(s => computeOpaqueNoticeTag(notifyKey, s))),
        ].sort()
        const actualTags = [...header.tags].sort()
        const matches =
          expectedTags.length === actualTags.length &&
          expectedTags.every((t, idx) => t === actualTags[idx])

        if (matches) {
          acceptedNotices.push({
            factHash: notice.factHash,
            viewHash: header.viewHash,
            matchedTags: notice.matchedTags,
          })
        } else {
          flaggedBadNotices.push({
            factHash: notice.factHash,
            senderHex: notice.senderHex,
            viewHash: header.viewHash,
          })
          if (options?.confirmExisting) {
            await confirmBadNotice(host, session.logId, {
              group: notice.group,
              senderHex: notice.senderHex,
              factHash: notice.factHash,
              confirmer: session.identity,
            })
          } else {
            await reportBadNotice(host, session.logId, {
              group: notice.group,
              senderHex: notice.senderHex,
              factHash: notice.factHash,
              reporter: session.identity,
              viewHash: header.viewHash,
            })
          }
        }
      })()
      if (notice.id !== undefined) processed.push(notice.id)
    } catch (err) {
      failedNotices.push({ id: notice.id ?? null, reason: errorMessage(err) })
    }
  }
  if (processed.length > 0) {
    await session.withHostClock(() => session.host!.ackNotices(session.request('deliver_notices', session.logId, { ids: processed })))
  }

  return {
    epochRotationsHandled,
    acceptedNotices,
    flaggedBadNotices,
    layer1ReceiptTimes,
    failedNotices,
  }
}

/**
 * Poll pending notices from the host:
 *  - On Layer-1 `epoch_rotation` wakeup: fetches the new epoch key lockbox and automatically
 *    re-registers Layer-2 opaque tags derived from the new epoch key!
 *  - On Layer-2 `opaque_tag` notice: decrypts the fact and verifies tags against the EXACT
 *    pinned `viewHash` named in the outer notice header (so honest offline senders using an
 *    older notification view version before an upgrade are NEVER falsely flagged, while forged
 *    tags are flagged via `reportBadNotice` / `confirmBadNotice`!).
 */
/** The domains a notice of `group` can name a fact in: those holding that label (`preferred` first). */
function noticeDomains(session: LogSessionNoticesAccess, group: string, preferred?: string): string[] {
  const out: string[] = []
  if (preferred !== undefined && domainLabel(session.domainSpecs.get(preferred)) === group) out.push(preferred)
  for (const [name, spec] of session.domainSpecs) if (domainLabel(spec) === group && name !== preferred) out.push(name)
  if (out.length === 0 && preferred !== undefined && session.domainSpecs.has(preferred)) out.push(preferred)
  return out
}
