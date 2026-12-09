/**
 * The service's ingress rate windows and notify capability (`FUEL_AND_NOTIFICATIONS_RULES`), asked
 * about one principal. Every rule that decides `rate_allowed(P, _)`, `can(P, "notify", G)`,
 * `notify_revoked(G, P)` and `confirmed_bad_notice(G, P, _)` reads only P's ingress events, P's
 * label, the bad notices against P in G and the labels of their reporters and confirmers. So the
 * facts given are those, and a write or notice costs O(its sender's events and reports), not
 * O(members + every event) as evaluating the whole log did.
 */
import { evaluateProgram, FUEL_AND_NOTIFICATIONS_RULES, vInt, vString } from '@chronolog/datalog'
import type { DatalogTuple, ReferenceResult } from '@chronolog/datalog'
import type { BadNoticeRecord } from './datalog-authority.js'

export interface NotificationInputs {
  /** The label (key group) notices go to. */
  readonly group: string
  readonly nowMs: number
  readonly rateLimit: number
  readonly windowMs: number
  readonly badNoticeThreshold: number
  /** Whether a principal is an active label holder (not removed, may read). */
  readonly isActive: (principalHex: string) => boolean
  readonly events: readonly { readonly principal: string; readonly eventId: string; readonly time: number }[]
  readonly badNotices: Iterable<BadNoticeRecord>
  readonly badNoticeConfirms: Iterable<BadNoticeRecord>
}

const noticeTuple = (b: BadNoticeRecord): DatalogTuple => [vString(b.group), vString(b.sender), vString(b.factHash), vString(b.by)]

/**
 * The rules evaluated for `subject` alone. `rateAlone` rates it whether or not it holds the label
 * (a hidden sender's epoch pseudonym, which never does).
 */
export function evaluateNotificationRules(inputs: NotificationInputs, subject: string, options: { readonly rateAlone?: boolean } = {}): ReferenceResult {
  const against = (b: BadNoticeRecord): boolean => b.group === inputs.group && b.sender === subject
  const notices = [...inputs.badNotices].filter(against)
  const confirms = [...inputs.badNoticeConfirms].filter(against)
  const holders = new Set([subject, ...notices.map(b => b.by), ...confirms.map(b => b.by)].filter(p => inputs.isActive(p)))
  return evaluateProgram(FUEL_AND_NOTIFICATIONS_RULES, {
    facts: {
      config: [
        [vString('clock_time'), vInt(inputs.nowMs)],
        [vString('ingress_rate_limit'), vInt(inputs.rateLimit)],
        [vString('ingress_window_ms'), vInt(inputs.windowMs)],
        [vString('bad_notice_threshold'), vInt(inputs.badNoticeThreshold)],
      ],
      principal_active: options.rateAlone === true || holders.has(subject) ? [[vString(subject)]] : [],
      label_holder: [...holders].map(p => [vString(inputs.group), vString(p)]),
      ingress_event: inputs.events.filter(e => e.principal === subject).map(e => [vString(e.principal), vString(e.eventId), vInt(e.time)]),
      bad_notice: notices.map(noticeTuple),
      bad_notice_confirm: confirms.map(noticeTuple),
    },
    windowOverrides: {
      ingress_event: { timeColumnIndex: 2, windowMs: BigInt(inputs.windowMs), retainBuckets: 0n },
    },
    currentTime: BigInt(inputs.nowMs),
  })
}
