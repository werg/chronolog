/** What a device does at the call for those who validate while they are there (member-draw.ts): who writes the entry about it, when there is one, and who lists it. */
import type { PrincipalId } from '@chronolog/canonical'
import { afterPresence, askedAt, OPENERS, presenceOf, thereOf, type Asked, type MemberRules, type Validators, type Presence, type PresentVoters } from './member-draw.js'
import type { PeriodTimes } from './periods.js'

/** So long after the call the entry is dated at the earliest: by then whoever is there has said so, and that went around. */
export const ANSWER_MS = 10_000
/** Whom a voter heard no longer than this before the entry's date may be missing in it: they may not have reached its author. */
export const HEARD_MS = 2_000
/** The first voter in turn writes the entry `ANSWER_MS` after the call, and each next one so much later if there is no right one yet. */
export const TURN_MS = 5_000

/** When the voter `me` writes the entry, if there is no right one by then; null for one that doesn't vote now. Another one begins every period. */
export function turnMs({ groups }: Pick<PresentVoters, 'groups'>, me: PrincipalId, { from, callMs, fixedMs }: { readonly from: number; readonly callMs: number; readonly fixedMs: number }, { periodMs }: PeriodTimes): number | null {
  const keys = groups[0]!, i = keys.indexOf(me), n = keys.length, ms = callMs + ANSWER_MS + ((i - from / periodMs) % n + n) % n * TURN_MS
  return i < 0 || ms > fixedMs ? null : ms
}

/** What to write where the devices in `numbers` showed theirs; null where nothing would change. With enough for a draw there is a new seed every period. */
export function presenceDue(validators: Validators, now: PresentVoters, from: number, numbers: ReadonlyMap<string, string>, may: (key: PrincipalId, person: string) => boolean, rules: MemberRules): Presence | null {
  const asked = askedAt(validators, now, from, rules.periodMs), said = presenceOf(asked, numbers, rules.periodMs), after = afterPresence(validators, now, said, may, rules)
  if (typeof after === 'string') return null
  const next = after.voters.at(-1), keys = (v: PresentVoters | undefined) => v?.groups.flat().join()
  return asked.enrolled >= OPENERS || said.numbers.length > 0 || (next?.from === from && (keys(next) !== keys(now) || next.liars !== now.liars)) ? said : null
}

/**
 * Whether a voter lists the entry: whoever is there by it has shown this voter their number, and nobody is left out whom this voter heard longer than `HEARD_MS` before
 * the entry's date. `heardMs`: when it first heard that; undefined: not yet.
 */
export function rightly(asked: Asked, said: Presence, atMs: number, heardMs: (key: PrincipalId) => number | undefined): boolean {
  const there = new Set(thereOf(asked, said)?.map(d => d.key))
  return asked.devices.every(({ key }) => { const ms = heardMs(key); return there.has(key) ? ms !== undefined : ms === undefined || ms > atMs - HEARD_MS })
}
