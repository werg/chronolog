/**
 * Who votes in a domain that settles its topics singly (docs/FINALITY.md#histories-by-topic): the same ones for a whole
 * period. Whom the authority named by a set time before a period begins, they have the say in it. So nothing that is
 * written waits for the authority, and whoever holds its entries up to that time comes to the same voters. The same goes for the
 * programs that judge the entries: another one in place of the first takes over with the next period (`LogAuthorityView.bindings`).
 *
 * Where nobody could vote by what it says then, or fewer are present than it takes for the liars reckoned with, those of the period before go on.
 */
import { segmentWeight, type ResolvedSettlement, type SignerSegment } from './log-anchors.js'
import { DRAW_MS, groupsOf, oneGroup, type Groups } from './member-groups.js'
import { votersFixedMs, VOTING_PERIODS, type PeriodTimes } from './periods.js'

/** A closing every `everyMs`. Voters name what is dated before one until `waitMs` after it. */
export interface PlaceTimes { readonly everyMs: number; readonly waitMs: number }
/** The first closing of the calendar at `ms` or later, and the last one up to it. */
export const closingFrom = ({ everyMs }: Pick<PlaceTimes, 'everyMs'>, ms: number): number => Math.ceil((ms + 1) / everyMs) * everyMs - 1
export const closingUpTo = ({ everyMs }: Pick<PlaceTimes, 'everyMs'>, ms: number): number => Math.floor((ms + 1) / everyMs) * everyMs - 1

/** Through what times the authority has to be final for a topic's entry dated `ms` to be settled for good: when the voters of its period are fixed and drawn, and the closing it falls under. */
export const settlingTimes = ({ closingEveryMs, oneLiarIn }: Pick<ResolvedSettlement, 'closingEveryMs' | 'oneLiarIn'>, genesisMs: number, ms: number): readonly number[] => {
  const fixedMs = votersFixedMs(VOTING_PERIODS, genesisMs, ms)
  return [fixedMs, ...oneLiarIn === null ? [] : [fixedMs + DRAW_MS], closingFrom({ everyMs: closingEveryMs! }, ms)]
}

export interface VotersThen {
  readonly policy: ResolvedSettlement
  readonly voters: Omit<SignerSegment<string>, 'from'>
  /** What they are drawn into groups by (member-groups.ts); left out where all of them decide everything. */
  readonly seed?: string
}

export interface VotingPeriodsHost {
  readonly genesisMs: number
  /** Where this device starts. */
  readonly startsMs: number
  readonly times: PeriodTimes
  /** Through which time the authority is final here. */
  authorityFinalMs(): number
  /** Whom the authority names at `ms`, or null where no votes decide the domain then or this device's authority starts later. 'later': how they are drawn isn't known yet. */
  votersAt(ms: number): VotersThen | null | 'later'
}

export class VotingPeriods {
  readonly #host: VotingPeriodsHost
  /** One for each period from this device's start on, as far as they are known. */
  readonly #known: { readonly now: VotersThen; readonly groups: Groups }[] = []

  constructor(host: VotingPeriodsHost) { this.#host = host }

  /** The period `ms` lies in with its voters, as they are drawn, or null while nobody can know them. */
  at(ms: number): Groups | null {
    const { genesisMs, startsMs, times } = this.#host, { periodMs } = times
    const first = Math.floor(startsMs / periodMs), index = Math.floor(ms / periodMs) - first
    if (ms < genesisMs || index < 0) return null
    for (let i = this.#known.length; i <= index; i++) {
      const from = Math.max(genesisMs, (first + i) * periodMs), asOf = votersFixedMs(times, genesisMs, from)
      if (asOf > genesisMs && this.#host.authorityFinalMs() < asOf) return null
      const now = this.#host.votersAt(asOf), before = this.#known[i - 1]?.now
      if (now === 'later') return null
      const named = now !== null && able(now) ? now : before
      if (named === undefined) return null
      const stretch = { from, untilMs: (first + i + 1) * periodMs - 1, policy: named.policy, voters: { ...named.voters, from } }
      this.#known.push({ now: named, groups: named.seed === undefined ? oneGroup(stretch) : groupsOf(stretch, named.seed) })
    }
    return this.#known[index]?.groups ?? null
  }
}

/** How many may lie follows from who votes, unless a list of those present says it for all who are enrolled. */
const able = ({ voters }: VotersThen): boolean => voters.signers.length > 0 && (voters.liars === undefined || segmentWeight({ ...voters, from: 0 }) > 3 * voters.liars)
