/**
 * When a voter votes on a domain, and how far it closes it (docs/FINALITY.md#when-a-signer-votes). It closes
 * nothing for the passing of time alone: only through the dates of entries it has known for `quietMs`. So a quiet domain costs nothing, and an entry is final about `quietMs` after
 * its voters heard of it. It gives votes only; what they mean goes by them alone, and no clock is asked (vote-decision.ts).
 */
import type { ResolvedSettlement } from './log-anchors.js'

export type VotePace = Pick<ResolvedSettlement, 'quietMs' | 'intervalMs'>

/** A date this voter hasn't closed yet. */
export interface OpenDate {
  readonly t: number
  /** When this voter first knew of it, by its own clock; never before `t`, since a vote says nothing about what is dated later than itself. */
  readonly knownMs: number
  /** Something that its next vote would list. */
  readonly unlisted: boolean
  /** Until when nothing from `t` on is closed for the sake of an entry that isn't whole here: its content is on its way, or this device is still writing it. */
  readonly holdsMs?: number
  /** Somebody waits for it to be final. */
  readonly asked?: boolean
}

/**
 * When this voter next votes, by its clock, or null: it owes nothing. Once it has heard of nothing new for `quietMs`, and while
 * entries keep coming, `intervalMs` after the first one; no sooner than `intervalMs` after its last vote. Where somebody waits for an entry,
 * once it has known that one for `quietMs`, and no sooner than `quietMs` after its last vote.
 */
export function voteDueAt(pace: VotePace, open: readonly OpenDate[], lastVoteMs: number | null, nowMs: number): number | null {
  const first = dueAt(pace, open, lastVoteMs, nowMs)
  // What is dated ahead now has come by then, and may put it off
  for (let at = first; ; ) {
    if (at === null || at <= nowMs) return at
    const due = dueAt(pace, open, lastVoteMs, at)
    if (due === null || due <= at) return at
    at = due
  }
}

function dueAt({ quietMs, intervalMs }: VotePace, open: readonly OpenDate[], lastVoteMs: number | null, nowMs: number): number | null {
  const held = open.filter(o => o.holdsMs !== undefined && o.holdsMs > nowMs), before = Math.min(...held.map(o => o.t)), voted = lastVoteMs ?? Number.NEGATIVE_INFINITY
  let first = Number.POSITIVE_INFINITY, last = Number.NEGATIVE_INFINITY, unlisted = Number.POSITIVE_INFINITY, asked = Number.POSITIVE_INFINITY, ahead = Number.POSITIVE_INFINITY
  for (const o of open) {
    // Those from the first held one on wait with it, once they are listed
    if (o.t >= before && (!o.unlisted || held.includes(o))) continue
    if (o.asked === true && o.t < before) asked = Math.min(asked, o.knownMs)
    // One dated ahead of this clock, and a deadline to come, holds up nothing that is here
    if (o.knownMs > nowMs) { ahead = Math.min(ahead, o.knownMs); continue }
    first = Math.min(first, o.knownMs)
    last = Math.max(last, o.knownMs)
    if (o.unlisted) unlisted = Math.min(unlisted, o.knownMs)
  }
  const due = Math.min(
    Math.max(voted + intervalMs, Math.min(last === Number.NEGATIVE_INFINITY ? Number.POSITIVE_INFINITY : last + quietMs, first + Math.max(quietMs, intervalMs), unlisted + intervalMs, ahead + quietMs)),
    Math.max(voted, asked) + quietMs,
    ...held.map(o => o.holdsMs!))
  // No two votes of a key have the same date
  return Number.isFinite(due) ? Math.max(due, voted + 1) : null
}

/** Through which time a vote dated `atMs` closes the domain: -Infinity where it only lists. */
export function closesThrough({ quietMs }: VotePace, open: readonly OpenDate[], atMs: number): number {
  let through = Number.NEGATIVE_INFINITY, before = Number.POSITIVE_INFINITY
  for (const { t, knownMs, holdsMs = Number.NEGATIVE_INFINITY } of open) {
    if (knownMs + quietMs <= atMs) through = Math.max(through, t)
    if (holdsMs > atMs) before = Math.min(before, t)
  }
  return Math.min(through, before - 1, atMs)
}

/** A voter's clock and an entry's date closer than this are as good as the same: it waits longer than that for what is on its way. */
export const CLOCK_NOISE_MS = 250

/** How often one person may have a voter vote sooner than it would: so many times at once, and once more each `intervalMs`. */
const ASKS_AT_ONCE = 8
/** What each person has asked of the voters of a log. Whoever asks without pause at most doubles how often they vote. */
export class AskBudget {
  readonly #used = new Map<string, { readonly count: number; readonly atMs: number }>()
  /** Whether `by` may ask once more now. */
  take(by: string, intervalMs: number, nowMs: number): boolean {
    const used = this.#used.get(by), left = used === undefined ? 0 : Math.max(0, used.count - Math.max(0, nowMs - used.atMs) / Math.max(1, intervalMs))
    if (left > ASKS_AT_ONCE - 1) return false
    if (this.#used.size >= 1_024) this.#used.delete(this.#used.keys().next().value!)
    this.#used.delete(by)
    this.#used.set(by, { count: left + 1, atMs: nowMs })
    return true
  }
}
