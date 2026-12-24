/**
 * When a voter votes on a domain, and how far it closes it (docs/FINALITY.md#when-a-signer-votes). It closes
 * nothing for the passing of time alone: only through the dates of entries it has known for `quietMs`. So a quiet domain costs nothing, and an entry is final about `quietMs` after
 * its voters heard of it. It gives votes only; what they mean goes by them alone, and no clock is asked (vote-decision.ts).
 */
import type { ResolvedSettlement } from './log-anchors.js'

export type VotePace = Pick<ResolvedSettlement, 'quietMs' | 'intervalMs'>

/** Asks for a domain that follow each other without a pause of `intervalMs`: when the first and the last of them came. */
export interface Rush { readonly fromMs: number; readonly lastMs: number }
export const rushed = (rush: Rush | undefined, atMs: number, { intervalMs }: VotePace): Rush => ({ fromMs: rush !== undefined && atMs - rush.lastMs < intervalMs ? rush.fromMs : atMs, lastMs: atMs })

/** Where somebody waits in a domain all the time, the pause between two votes for that grows up to so many `quietMs`, over so long. */
const RUSH_PAUSES = 4, RUSH_GROWS_MS = 300_000
/** How long after its last vote a voter gives the next one for somebody who waits. */
export const askedPause = ({ quietMs, intervalMs }: VotePace, rush: Rush | undefined): number =>
  Math.max(quietMs, Math.min(intervalMs, rush === undefined ? 0 : quietMs * RUSH_PAUSES * Math.min(1, (rush.lastMs - rush.fromMs) / RUSH_GROWS_MS)))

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
  /** How long after its last vote it votes for that at the soonest, by the domain where they wait (`askedPause`). Without it `quietMs`. */
  readonly pauseMs?: number
  /** Only those who vote here go by it that this is closed: a vote that does nothing else needs no signature yet (docs/FINALITY.md, "Votes by tag"). */
  readonly byTag?: boolean
}

/**
 * When this voter next votes, by its clock, or null: it owes nothing. Once it has heard of nothing new for `quietMs`, and while
 * entries keep coming, `intervalMs` after the first one; no sooner than `intervalMs` after its last vote. Where somebody waits for an entry,
 * once it has known that one for `quietMs`, and no sooner than `quietMs` after its last vote, or up to four times that where somebody waits in its domain for minutes on end.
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
    if (o.asked === true && o.t < before) asked = Math.min(asked, Math.max(voted + (o.pauseMs ?? quietMs), o.knownMs + quietMs))
    // One dated ahead of this clock, and a deadline to come, holds up nothing that is here
    if (o.knownMs > nowMs) { ahead = Math.min(ahead, o.knownMs); continue }
    first = Math.min(first, o.knownMs)
    last = Math.max(last, o.knownMs)
    if (o.unlisted) unlisted = Math.min(unlisted, o.knownMs)
  }
  const due = Math.min(
    Math.max(voted + intervalMs, Math.min(last === Number.NEGATIVE_INFINITY ? Number.POSITIVE_INFINITY : last + quietMs, first + Math.max(quietMs, intervalMs), unlisted + intervalMs, ahead + quietMs)),
    asked,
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

/** Most deadlines a service keeps of one person and of one domain, and how often a domain with more of them is closed. */
export const DEADLINES_EACH = 256, DEADLINES_KEPT = 1_024
const MINUTE = 60_000

/** The deadlines of a domain that a voter without its content was told: each with who told it, ascending. `manyUntilMs`: there are more than it keeps, up to then. */
export interface ToldDeadlines { readonly kept: readonly (readonly [t: number, by: string])[]; readonly manyUntilMs?: number }

/**
 * `had` with `times`, told by `by`. Whoever has too many shares only among their own: of the two closest the earlier one is closed with the later one. A domain with too many
 * leaves out the farthest, and is closed once a minute as long as that lasts.
 */
export function keepDeadlines({ kept, manyUntilMs }: ToldDeadlines, times: readonly number[], by: string): ToldDeadlines {
  const known = new Set(kept.map(([t]) => t)), own = kept.filter(k => k[1] === by).map(([t]) => t), fresh = [...new Set(times)].filter(t => !known.has(t))
  const mine = [...own, ...fresh].sort((a, b) => a - b)
  while (mine.length > DEADLINES_EACH) {
    let closest = 0
    for (let i = 1; i + 1 < mine.length; i++) if (mine[i + 1]! - mine[i]! < mine[closest + 1]! - mine[closest]!) closest = i
    mine.splice(closest, 1)
  }
  const all = [...kept.filter(k => k[1] !== by), ...mine.map(t => [t, by] as const)].sort((a, b) => a[0] - b[0]), last = Math.max(manyUntilMs ?? 0, all.length > DEADLINES_KEPT ? all.at(-1)![0] : 0)
  return { kept: all.slice(0, DEADLINES_KEPT), ...(last > 0 ? { manyUntilMs: last } : {}) }
}

/** The dates for `voteDueAt` that come of deadlines, ascending, in a domain closed through `closed`: the last one that has passed, and the next. Up to `manyUntilMs` every minute is one. */
export function deadlineDates(times: readonly number[], manyUntilMs: number | undefined, closed: number, nowMs: number): OpenDate[] {
  let passed = Number.NEGATIVE_INFINITY, next = Number.POSITIVE_INFINITY
  for (const t of times) if (t <= nowMs) passed = t; else { next = t; break }
  if (manyUntilMs !== undefined && manyUntilMs > closed) {
    const minute = Math.floor(nowMs / MINUTE) * MINUTE
    passed = Math.max(passed, minute)
    if (minute < manyUntilMs) next = Math.min(next, minute + MINUTE)
  }
  return [passed, next].flatMap(t => (Number.isFinite(t) && t > closed ? [{ t, knownMs: t, unlisted: false, asked: true }] : []))
}

/** So many entries that came are kept in mind for whoever asks, and so often one person may ask beyond that at once, and once more each `intervalMs`. */
const ASKS_OF_ENTRIES = 256, ASKS_AT_ONCE = 8
/**
 * What a log's voters were asked. Each entry that comes to a domain lets somebody ask once, so a busy domain has at most as many votes as if each of
 * its entries had come alone, and whoever writes one thing after the other never waits longer for the tenth than for the first. Only who asks more than that uses up a budget of their own.
 */
export class AskBudget {
  readonly #came = new Map<string, number>()
  readonly #used = new Map<string, { readonly count: number; readonly atMs: number }>()
  /** `count` entries came to `domain`. */
  came(domain: string, count = 1): void { this.#came.set(domain, Math.min(ASKS_OF_ENTRIES, (this.#came.get(domain) ?? 0) + count)) }
  /** Whether `by` may ask about `domain` once more now. */
  take(domain: string, by: string, intervalMs: number, nowMs: number): boolean {
    const came = this.#came.get(domain) ?? 0
    if (came > 0) { this.#came.set(domain, came - 1); return true }
    const used = this.#used.get(by), left = used === undefined ? 0 : Math.max(0, used.count - Math.max(0, nowMs - used.atMs) / Math.max(1, intervalMs))
    if (left > ASKS_AT_ONCE - 1) return false
    if (this.#used.size >= 1_024) this.#used.delete(this.#used.keys().next().value!)
    this.#used.delete(by)
    this.#used.set(by, { count: left + 1, atMs: nowMs })
    return true
  }
}
