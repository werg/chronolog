/**
 * Who votes in a domain that settles its topics singly (docs/FINALITY.md#histories-by-topic): the same ones for a whole
 * period. Whom the authority named by a set time before a period begins, they have the say in it. So nothing that is
 * written waits for the authority, and whoever holds its entries up to that time comes to the same voters. The same goes for the
 * programs that judge the entries: another one in place of the first takes over with the next period (`LogAuthorityView.bindings`).
 *
 * Where nobody could vote by what it says then, or fewer are present than it takes for the liars reckoned with, those of the period before go on.
 */
import { segmentWeight, type ResolvedSettlement, type SignerSegment, type Stretch } from './log-anchors.js'

/** A closing every `everyMs`. Voters name what is dated before one until `waitMs` after it. */
export interface PlaceTimes { readonly everyMs: number; readonly waitMs: number }
/** The first closing of the calendar at `ms` or later, and the last one up to it. */
export const closingFrom = ({ everyMs }: Pick<PlaceTimes, 'everyMs'>, ms: number): number => Math.ceil((ms + 1) / everyMs) * everyMs - 1
export const closingUpTo = ({ everyMs }: Pick<PlaceTimes, 'everyMs'>, ms: number): number => Math.floor((ms + 1) / everyMs) * everyMs - 1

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

export interface VotersThen { readonly policy: ResolvedSettlement; readonly voters: Omit<SignerSegment<string>, 'from'> }

export interface VotingPeriodsHost {
  readonly genesisMs: number
  /** Where this device starts. */
  readonly startsMs: number
  readonly times: PeriodTimes
  /** Through which time the authority is final here. */
  authorityFinalMs(): number
  /** Whom the authority names at `ms`, or null where no votes decide the domain then or this device's authority starts later. */
  votersAt(ms: number): VotersThen | null
}

export class VotingPeriods {
  readonly #host: VotingPeriodsHost
  /** One for each period from this device's start on, as far as they are known. */
  readonly #known: Stretch[] = []

  constructor(host: VotingPeriodsHost) { this.#host = host }

  /** The period `ms` lies in with its voters, or null while nobody can know them. */
  at(ms: number): Stretch | null {
    const { genesisMs, startsMs, times } = this.#host, { periodMs } = times
    const first = Math.floor(startsMs / periodMs), index = Math.floor(ms / periodMs) - first
    if (ms < genesisMs || index < 0) return null
    for (let i = this.#known.length; i <= index; i++) {
      const from = Math.max(genesisMs, (first + i) * periodMs), asOf = votersFixedMs(times, genesisMs, from)
      if (asOf > genesisMs && this.#host.authorityFinalMs() < asOf) return null
      const now = this.#host.votersAt(asOf), before = this.#known[i - 1], named = now !== null && able(now) ? now : before
      if (named === undefined) return null
      this.#known.push({ from, untilMs: (first + i + 1) * periodMs - 1, policy: named.policy, voters: { ...named.voters, from } })
    }
    return this.#known[index] ?? null
  }
}

/** How many may lie follows from who votes, unless a list of those present says it for all who are enrolled. */
const able = ({ voters }: VotersThen): boolean => voters.signers.length > 0 && (voters.liars === undefined || segmentWeight({ ...voters, from: 0 }) > 3 * voters.liars)
