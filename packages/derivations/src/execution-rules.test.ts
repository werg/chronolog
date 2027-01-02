import { describe, expect, it } from 'vitest'
import {
  claimRefusal, declineRefusal, endsAfter, makesRoom, MAX_OPEN_EACH, MAX_REQUEST_MINUTES, MAX_UNCLAIMED, missingRefusal, requestRefusal, roomFor, settles, showRefusal, standing, stateOf, voteRefusal,
  type Asking, type ClaimSaid, type RequestSeen, type RequestTerms,
} from './execution-rules.js'

// What holds in every order of entries is checked over these functions by specs/tla/RunRequests*.tla.ts. Here: each answer once, and which comes first.
const MAX_REQUEST_MS = MAX_REQUEST_MINUTES * 60_000
const asking: Asking = { served: true, trusted: true, offeredFuel: 10, maxFuel: 10, spanMs: MAX_REQUEST_MS, was: 'none', openOfAsker: MAX_OPEN_EACH - 1, openInAll: MAX_UNCLAIMED - 1 }
const terms: RequestTerms = { phase: 'open', executor: 'eve', mode: 'trusted', maxFuel: 10 }, said: ClaimSaid = { by: 'eve', mode: 'trusted', units: 10 }
const seen: RequestSeen = { phase: 'claimed', asked: 'no', dispute: 'none', trusted: true }

describe('execution rules', () => {
  it('takes a request up to every limit, and names the first thing that is wrong', () => {
    expect(requestRefusal(asking, true)).toBeNull()
    expect(requestRefusal({ ...asking, was: 'ended' }, true)).toBeNull()
    // Each with all that is checked after it wrong too
    const wrong = { ...asking, openOfAsker: MAX_OPEN_EACH }
    expect(requestRefusal(wrong, true)).toBe('request_limit')
    expect(requestRefusal({ ...asking, openInAll: MAX_UNCLAIMED }, true)).toBe('request_limit')
    for (const was of ['open', 'claimed'] as const) expect(requestRefusal({ ...wrong, was }, true)).toBe('request_exists')
    const exists = { ...wrong, was: 'open' as const }
    expect(requestRefusal(exists, false)).toBe('deadline_passed')
    expect(requestRefusal({ ...exists, maxFuel: 11 }, false)).toBe('fuel_over')
    expect(requestRefusal({ ...exists, maxFuel: 11, trusted: false }, false)).toBe('executor_distrusted')
    expect(requestRefusal({ ...exists, maxFuel: 11, trusted: false, served: false }, false)).toBe('executor_unknown')
    expect(requestRefusal({ ...exists, maxFuel: 11, trusted: false, served: false, spanMs: MAX_REQUEST_MS + 1 }, false)).toBe('invalid_request')
  })

  it('tells what stands under an id', () => {
    expect([standing('none', true), standing('open', true), standing('open', false), standing('refused', true), standing('claimed', false)]).toEqual(['none', 'open', 'ended', 'ended', 'claimed'])
  })

  it('takes a claim from the executor as asked, and one alone', () => {
    expect(claimRefusal(terms, said, true)).toBeNull()
    expect(claimRefusal(terms, { ...said, units: 11 }, true)).toBe('units_over')
    expect(claimRefusal(terms, { ...said, units: 11 }, false)).toBe('late')
    expect(claimRefusal(terms, { ...said, units: 11, mode: 'split' }, false)).toBe('other_mode')
    expect(claimRefusal({ ...terms, phase: 'claimed' }, { ...said, mode: 'split' }, false)).toBe('claimed_already')
    expect(claimRefusal({ ...terms, phase: 'refused' }, { ...said, mode: 'split' }, false)).toBe('request_refused')
    expect(claimRefusal({ ...terms, phase: 'refused' }, { ...said, by: 'bob' }, false)).toBe('not_the_executor')
  })

  it('lets the executor refuse as long as nothing ended it', () => {
    expect(declineRefusal(terms, 'eve', true)).toBeNull()
    expect(declineRefusal(terms, 'eve', false)).toBe('late')
    expect(declineRefusal({ ...terms, phase: 'claimed' }, 'eve', false)).toBe('claimed_already')
    expect(declineRefusal({ ...terms, phase: 'refused' }, 'eve', true)).toBe('request_refused')
    expect(declineRefusal(terms, 'bob', true)).toBe('not_the_executor')
  })

  it('asks for the output once, and takes an answer in time', () => {
    expect(missingRefusal('claimed', true, 'no', true)).toBeNull()
    expect(missingRefusal('claimed', true, 'no', false)).toBe('late')
    for (const asked of ['open', 'answered'] as const) expect(missingRefusal('claimed', true, asked, true)).toBe('asked_already')
    expect(missingRefusal('open', true, 'no', true)).toBe('not_claimed')
    expect(missingRefusal('claimed', false, 'no', true)).toBe('not_a_party')
    expect(showRefusal(true, 'open', true)).toBeNull()
    expect(showRefusal(true, 'open', false)).toBe('late')
    for (const asked of ['no', 'answered'] as const) expect(showRefusal(true, asked, true)).toBe('not_asked')
    expect(showRefusal(false, 'open', true)).toBe('not_the_executor')
    expect([endsAfter(0, 5, 10), endsAfter(20, 5, 10)]).toEqual([15, 20])
  })

  it('tells how it stands', () => {
    expect([stateOf(seen, false, true), stateOf(seen, false, false)]).toEqual(['claimed', 'accepted'])
    expect([stateOf({ ...seen, phase: 'open' }, true, false), stateOf({ ...seen, phase: 'open' }, false, false), stateOf({ ...seen, phase: 'refused' }, false, false)]).toEqual(['open', 'late', 'refused'])
    expect([stateOf({ ...seen, asked: 'open' }, false, true), stateOf({ ...seen, asked: 'open' }, false, false), stateOf({ ...seen, asked: 'answered' }, false, false)]).toEqual(['claimed', 'withheld', 'accepted'])
    expect((['open', 'refuted', 'upheld'] as const).map(dispute => stateOf({ ...seen, dispute }, false, false))).toEqual(['disputed', 'refuted', 'accepted'])
    expect(stateOf({ ...seen, trusted: false }, false, false)).toBe('doubted')
  })

  it('makes room by what is over and not disputed', () => {
    expect([makesRoom(true, 'none'), makesRoom(false, 'open'), makesRoom(false, 'none'), makesRoom(false, 'refuted')]).toEqual([false, false, true, true])
    expect([roomFor(1, 2, false), roomFor(2, 2, true), roomFor(2, 2, false)]).toEqual(['free', 'instead', 'full'])
  })

  it('lets nobody judge alone, or in their own case', () => {
    expect([voteRefusal(true, true), voteRefusal(false, false), voteRefusal(false, true)]).toEqual(['party_cannot_verify', 'verifier_not_eligible', null])
    expect([settles(true, 1), settles(true, 2), settles(false, 9)]).toEqual([false, true, false])
  })
})
