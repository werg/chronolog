/**
 * Layer 3: the service asks the notification and ingress rate rules about one principal at a time
 * (`evaluateNotificationRules`), giving them only that principal's events, the bad notices against
 * it and their reporters' and confirmers' labels. Differential: for random members (some removed),
 * ingress events across windows, and bad notices and confirmations in several groups, every answer
 * about a principal (`rate_allowed`, `can(_, "notify", _)`, `notify_revoked`,
 * `confirmed_bad_notice`) equals the whole-log evaluation of `FUEL_AND_NOTIFICATIONS_RULES`.
 */
import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { FUEL_AND_NOTIFICATIONS_RULES, evaluateProgram, vInt, vString } from '@chronolog/datalog'
import { evaluateNotificationRules, type BadNoticeRecord, type NotificationInputs } from '@chronolog/peer-session'

const PRINCIPALS = Array.from({ length: 6 }, (_, i) => `p${i}`)
const GROUPS = ['g0', 'g1']
const WINDOW = 1_000

const noticeArb = fc.record({
  group: fc.constantFrom(...GROUPS),
  sender: fc.constantFrom(...PRINCIPALS),
  factHash: fc.constantFrom('f0', 'f1', 'f2'),
  by: fc.constantFrom(...PRINCIPALS),
})

describe('notification rules asked about one principal (Layer 3)', () => {
  it('answer as the whole-log evaluation does', () => {
    fc.assert(fc.property(
      fc.subarray(PRINCIPALS),
      fc.array(fc.record({ principal: fc.constantFrom(...PRINCIPALS, 'pseudonym:x'), time: fc.integer({ min: 0, max: 3 * WINDOW }) }), { maxLength: 30 }),
      fc.array(noticeArb, { maxLength: 10 }),
      fc.array(noticeArb, { maxLength: 10 }),
      fc.integer({ min: 1, max: 4 }),
      fc.integer({ min: 1, max: 3 }),
      fc.integer({ min: 0, max: 3 * WINDOW }),
      fc.constantFrom(...GROUPS),
      (activeList, rawEvents, badNotices, badNoticeConfirms, rateLimit, threshold, nowMs, group) => {
        const active = new Set(activeList)
        const events = rawEvents.map((e, i) => ({ ...e, eventId: `e${i}` }))
        const inputs: NotificationInputs = {
          group, nowMs, rateLimit, windowMs: WINDOW, badNoticeThreshold: threshold,
          isActive: p => active.has(p), events, badNotices: badNotices as BadNoticeRecord[], badNoticeConfirms: badNoticeConfirms as BadNoticeRecord[],
        }
        const tuple = (b: BadNoticeRecord) => [vString(b.group), vString(b.sender), vString(b.factHash), vString(b.by)]
        const whole = (rated: readonly string[]) => evaluateProgram(FUEL_AND_NOTIFICATIONS_RULES, {
          facts: {
            config: [
              [vString('clock_time'), vInt(nowMs)],
              [vString('ingress_rate_limit'), vInt(rateLimit)],
              [vString('ingress_window_ms'), vInt(WINDOW)],
              [vString('bad_notice_threshold'), vInt(threshold)],
            ],
            principal_active: rated.map(p => [vString(p)]),
            label_holder: [...active].map(p => [vString(group), vString(p)]),
            ingress_event: events.map(e => [vString(e.principal), vString(e.eventId), vInt(e.time)]),
            bad_notice: badNotices.map(tuple),
            bad_notice_confirm: badNoticeConfirms.map(tuple),
          },
          windowOverrides: { ingress_event: { timeColumnIndex: 2, windowMs: BigInt(WINDOW), retainBuckets: 0n } },
          currentTime: BigInt(nowMs),
        })
        const all = whole([...active])
        const bucket = vInt(BigInt(Math.floor(nowMs / WINDOW)))
        const confirmed = (r: ReturnType<typeof whole>, p: string) =>
          r.query('confirmed_bad_notice').filter(t => (t[0] as { value: string }).value === group && (t[1] as { value: string }).value === p).length
        for (const p of PRINCIPALS) {
          const one = evaluateNotificationRules(inputs, p)
          expect(one.contains('rate_allowed', [vString(p), bucket]), `${p} rate`).toBe(all.contains('rate_allowed', [vString(p), bucket]))
          expect(one.contains('can', [vString(p), vString('notify'), vString(group)]), `${p} notify`).toBe(all.contains('can', [vString(p), vString('notify'), vString(group)]))
          expect(one.contains('notify_revoked', [vString(group), vString(p)]), `${p} revoked`).toBe(all.contains('notify_revoked', [vString(group), vString(p)]))
          expect(confirmed(one, p), `${p} confirmed`).toBe(confirmed(all, p))
        }
        // A hidden sender's pseudonym is rated alone, holding no label
        const pseudonym = 'pseudonym:x'
        expect(evaluateNotificationRules(inputs, pseudonym, { rateAlone: true }).contains('rate_allowed', [vString(pseudonym), bucket]))
          .toBe(whole([pseudonym]).contains('rate_allowed', [vString(pseudonym), bucket]))
      },
    ), { numRuns: 300 })
  })
})
