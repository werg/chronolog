/**
 * What counts of a request to run something, and of the claim that it was run (docs/DERIVATIONS.md "Runs that somebody else makes").
 *
 * The program `chronolog/builders` is bundled from this file, and `specs/tla/RunRequests*.tla.ts` check these very functions in every order of entries. So:
 * no imports, no loops, no look at a state, whole numbers only. Whoever calls them reads the rows, and asks `ctx.before` for every `inTime` and `before…`.
 */

/** What an entry has made of a request. That it is late stands nowhere: it follows from the deadline. */
export type RequestPhase = 'open' | 'claimed' | 'refused'
/** Whether the asker said that the output can't be had, and whether the executor showed it again. */
export type Asked = 'no' | 'open' | 'answered'
/** How a challenge of the claim stands. */
export type Dispute = 'none' | 'open' | 'upheld' | 'refuted'
export type RequestState = 'open' | 'late' | 'refused' | 'claimed' | 'disputed' | 'refuted' | 'withheld' | 'doubted' | 'accepted'

/** The longest that an executor can be given: 30 days. In minutes, since the checker of the models takes no number above 2^31. */
export const MAX_REQUEST_MINUTES = 43_200
/** Open requests of one asker, and requests without a claim in all. */
export const MAX_OPEN_EACH = 64
export const MAX_UNCLAIMED = 1_024
/** Execution claims of one executor, apart from their claims of other kinds. */
export const MAX_RUNS_EACH = 256
/** With fewer voices for it no output is settled, whatever rule the log has. */
export const LEAST_VOICES = 2

/** What stands under a request's id: an ended one can be asked again. */
export function standing(phase: RequestPhase | 'none', inTime: boolean): 'none' | 'open' | 'claimed' | 'ended' {
  if (phase === 'none') return 'none'
  if (phase === 'claimed') return 'claimed'
  return phase === 'open' && inTime ? 'open' : 'ended'
}

export interface Asking {
  /** The executor offers to run things, and isn't distrusted. */
  readonly served: boolean
  readonly trusted: boolean
  readonly offeredFuel: number
  readonly maxFuel: number
  /** From the entry's date to the deadline. */
  readonly spanMs: number
  readonly was: 'none' | 'open' | 'claimed' | 'ended'
  /** Open ones of this asker, and of everybody. */
  readonly openOfAsker: number
  readonly openInAll: number
}

export function requestRefusal(a: Asking, inTime: boolean): 'invalid_request' | 'executor_unknown' | 'executor_distrusted' | 'fuel_over' | 'deadline_passed' | 'request_exists' | 'request_limit' | null {
  if (Math.floor((a.spanMs - 1) / 60_000) >= MAX_REQUEST_MINUTES) return 'invalid_request'
  if (!a.served) return 'executor_unknown'
  if (!a.trusted) return 'executor_distrusted'
  if (a.maxFuel > a.offeredFuel) return 'fuel_over'
  if (!inTime) return 'deadline_passed'
  if (a.was === 'open' || a.was === 'claimed') return 'request_exists'
  return a.openOfAsker >= MAX_OPEN_EACH || a.openInAll >= MAX_UNCLAIMED ? 'request_limit' : null
}

export interface RequestTerms {
  readonly phase: RequestPhase
  readonly executor: string
  readonly mode: string
  readonly maxFuel: number
}
export interface ClaimSaid {
  readonly by: string
  readonly mode: string
  readonly units: number
}

/** A claim counts only from the executor whom the request names, in its mode, before its deadline, and once. */
export function claimRefusal(request: RequestTerms, said: ClaimSaid, inTime: boolean): 'not_the_executor' | 'request_refused' | 'claimed_already' | 'other_mode' | 'late' | 'units_over' | null {
  if (said.by !== request.executor) return 'not_the_executor'
  if (request.phase === 'refused') return 'request_refused'
  if (request.phase === 'claimed') return 'claimed_already'
  if (said.mode !== request.mode) return 'other_mode'
  if (!inTime) return 'late'
  return said.units > request.maxFuel ? 'units_over' : null
}

/** The executor says no. After the deadline the request is late and stays that. */
export function declineRefusal(request: RequestTerms, by: string, inTime: boolean): 'not_the_executor' | 'request_refused' | 'claimed_already' | 'late' | null {
  if (by !== request.executor) return 'not_the_executor'
  if (request.phase === 'refused') return 'request_refused'
  if (request.phase === 'claimed') return 'claimed_already'
  return inTime ? null : 'late'
}

/** The asker says that the output can't be had: once for a claim, and before its time is over. */
export function missingRefusal(phase: RequestPhase, byAsker: boolean, asked: Asked, beforeEnd: boolean): 'not_a_party' | 'not_claimed' | 'asked_already' | 'late' | null {
  if (!byAsker) return 'not_a_party'
  if (phase !== 'claimed') return 'not_claimed'
  if (asked !== 'no') return 'asked_already'
  return beforeEnd ? null : 'late'
}

/** The executor shows it again. Who doesn't in time has lost the claim. */
export function showRefusal(byExecutor: boolean, asked: Asked, beforeEnd: boolean): 'not_the_executor' | 'not_asked' | 'late' | null {
  if (!byExecutor) return 'not_the_executor'
  if (asked !== 'open') return 'not_asked'
  return beforeEnd ? null : 'late'
}

/** Up to when a claim can't be taken as accepted: a whole window from the claim, from the question and from its answer. Never earlier than it was. */
export function endsAfter(untilMs: number, dateMs: number, windowMs: number): number {
  return Math.max(untilMs, dateMs + windowMs)
}

export interface RequestSeen {
  readonly phase: RequestPhase
  readonly asked: Asked
  readonly dispute: Dispute
  /** The executor isn't distrusted: who was shown wrong once has no other claim accepted either. */
  readonly trusted: boolean
}

/** How a request stands at a time up to which the domain is final. */
export function stateOf(r: RequestSeen, beforeDeadline: boolean, beforeEnd: boolean): RequestState {
  if (r.phase === 'refused') return 'refused'
  if (r.phase === 'open') return beforeDeadline ? 'open' : 'late'
  if (r.dispute === 'open') return 'disputed'
  if (r.dispute === 'refuted') return 'refuted'
  if (r.asked === 'open' && !beforeEnd) return 'withheld'
  if (!r.trusted) return 'doubted'
  return beforeEnd ? 'claimed' : 'accepted'
}

/** Whether a claim can go to make room for another one. */
export function makesRoom(beforeEnd: boolean, dispute: Dispute): boolean {
  return !beforeEnd && dispute !== 'open'
}

/** Whether one more has room: beside the others, in place of the oldest, or not. */
export function roomFor(held: number, most: number, oldestGoes: boolean): 'free' | 'instead' | 'full' {
  if (held < most) return 'free'
  return oldestGoes ? 'instead' : 'full'
}

/** Nobody decides a dispute that they are a party to. */
export function voteRefusal(party: boolean, eligible: boolean): 'party_cannot_verify' | 'verifier_not_eligible' | null {
  if (party) return 'party_cannot_verify'
  return eligible ? null : 'verifier_not_eligible'
}

/** Whether an output is settled that so many verifiers got. `passed`: by the log's own rule, which can ask for more and never for less. */
export function settles(passed: boolean, agree: number): boolean {
  return passed && agree >= LEAST_VOICES
}
