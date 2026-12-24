import type { ResolvedSettlement } from './log-anchors.js'

/** The periods for which those who vote are fixed, and what comes before each of them (voting-periods.ts, member-draw.ts). */
export interface PeriodTimes {
  readonly periodMs: number
  /** How long before a period begins its voters are fixed: by then everybody has to hold the authority's entries up to that time. */
  readonly noticeMs: number
}
export const VOTING_PERIODS: PeriodTimes = { periodMs: 3_600_000, noticeMs: 300_000 }

/** As of when the authority names the voters of the period that `ms` lies in. */
export const votersFixedMs = ({ periodMs, noticeMs }: PeriodTimes, genesisMs: number, ms: number): number => Math.max(genesisMs, Math.floor(ms / periodMs) * periodMs - noticeMs)

/** From when on what the authority says at `saidMs` holds in such a domain: from the first period whose voters are fixed no earlier. */
export const holdsFromMs = ({ periodMs, noticeMs }: PeriodTimes, saidMs: number): number => Math.ceil((saidMs + noticeMs) / periodMs) * periodMs

/** How long before the voters of a period are fixed everybody who is there says so. In between the entry is written. */
export const CALL_MS = 60_000
/** How long before the call whoever would validate has to have said so, to be asked: by the call everybody has to know the same ones. */
const STANDS_MS = 60_000
/** The first period whose voters aren't fixed yet at `ms`: until when somebody has to stand for it, when those who are there show it, and when it is fixed. */
export function nextCall({ periodMs, noticeMs }: PeriodTimes, ms: number): { readonly from: number; readonly standsMs: number; readonly callMs: number; readonly fixedMs: number } {
  const from = Math.ceil((ms + noticeMs) / periodMs) * periodMs, fixedMs = from - noticeMs, callMs = fixedMs - CALL_MS
  return { from, standsMs: callMs - STANDS_MS, callMs, fixedMs }
}

/** A closing every `everyMs`. Voters name what is dated before one until `waitMs` after it. */
export interface PlaceTimes { readonly everyMs: number; readonly waitMs: number }
/** The first closing of the calendar at `ms` or later, and the last one up to it. */
export const closingFrom = ({ everyMs }: Pick<PlaceTimes, 'everyMs'>, ms: number): number => Math.ceil((ms + 1) / everyMs) * everyMs - 1
export const closingUpTo = ({ everyMs }: Pick<PlaceTimes, 'everyMs'>, ms: number): number => Math.floor((ms + 1) / everyMs) * everyMs - 1

/** Through what times the authority has to be final for a topic's entry dated `ms` to be settled for good: when the voters of its period are fixed, and the closing it falls under. */
export const settlingTimes = ({ closingEveryMs }: Pick<ResolvedSettlement, 'closingEveryMs'>, genesisMs: number, ms: number): readonly number[] =>
  [votersFixedMs(VOTING_PERIODS, genesisMs, ms), closingFrom({ everyMs: closingEveryMs! }, ms)]

/**
 * Whether a voter that had closed `fromMs` and now closes `toMs` comes past the end of a period. Such a vote is signed, for all who don't vote there: one signature
 * stands for all that it said before (docs/FINALITY.md, "Votes by tag").
 */
export const endsPeriod = ({ periodMs }: PeriodTimes, fromMs: number, toMs: number): boolean => Math.floor((toMs + 1) / periodMs) > Math.floor((fromMs + 1) / periodMs)

/** So long after the call the entry about who is there is dated at the earliest: by then whoever is there has said so, and that went around. */
export const ANSWER_MS = 10_000
