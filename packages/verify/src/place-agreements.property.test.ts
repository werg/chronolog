import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import type { SignerSegment } from '../../peer-session/src/log-anchors.js'
import { judgeForPlace, proposeForPlace, type PlaceAsked, type PlaceVote } from '../../peer-session/src/place-agreements.js'

const id = (n: number) => n.toString(16).padStart(2, '0').repeat(32)
const POLICY = { quorum: 'majority', equivocators: null } as const

/**
 * Whether `entry` may be final somewhere, given what the voters showed: count it without the driver's
 * code. Whoever showed nothing here may have voted for it, and liars weighing `L` may have shown
 * others something else. Final is what more than half of the weight and one and a half times `L` name.
 */
function mayBeFinal(entry: string, weights: readonly number[], shown: readonly (string | null)[], liars: number): boolean {
  const total = weights.reduce((a, b) => a + b, 0)
  let most = 0
  // Every set of voters weighing at most L may have lied
  for (let set = 0; set < 1 << weights.length; set++) {
    let lying = 0, forIt = 0
    for (const [i, w] of weights.entries()) {
      if (set >> i & 1) lying += w
      if (set >> i & 1 || shown[i] === entry || shown[i] === null) forIt += w
    }
    if (lying <= liars) most = Math.max(most, forIt)
  }
  return 2 * most > total + 3 * liars
}

const setting = fc.record({
  weights: fc.array(fc.integer({ min: 1, max: 4 }), { minLength: 1, maxLength: 7 }),
  share: fc.nat({ max: 100 }),
  // By voter: an entry, or none shown
  votes: fc.array(fc.option(fc.integer({ min: 1, max: 4 }), { freq: 6 }), { minLength: 7, maxLength: 7 }),
  // Which entries may not come next, can't be judged, or aren't here
  not: fc.subarray([1, 2, 3, 4]), unjudged: fc.subarray([1, 2, 3, 4], { maxLength: 1 }), missing: fc.subarray([1, 2, 3, 4], { maxLength: 1 }),
})

describe('what first votes allow for a place', () => {
  it('is never something else than what may be final already, and everybody judges it alike', () => {
    let proposed = 0, contested = 0
    fc.assert(fc.property(setting, s => {
      const n = s.weights.length, total = s.weights.reduce((a, b) => a + b, 0), liars = Math.floor(Math.floor((total - 1) / 3) * s.share / 100)
      const signers = s.weights.map((_, i) => id(100 + i)), segment: SignerSegment<string> = { from: 0, signers, weights: s.weights, liars }
      const votes: PlaceVote[] = s.votes.slice(0, n).flatMap((v, i) => v === null ? [] : [{ id: id(200 + i), by: signers[i]!, entry: id(v) }])
      const asked = (over: Partial<PlaceAsked> = {}): PlaceAsked => ({
        policy: POLICY, segment, topic: 't', last: null,
        entryOf: e => ({ id: e, atMs: Number.parseInt(e.slice(0, 2), 16), writes: ['t'] }),
        mayComeNext: e => s.not.some(x => id(x) === e.id) ? false : { waitMs: 0 }, clock: { nowMs: 9, aheadMs: 0 }, ...over,
      })
      const poorer = asked({
        entryOf: e => s.missing.some(x => id(x) === e) ? undefined : asked().entryOf(e),
        mayComeNext: (e, topic) => s.unjudged.some(x => id(x) === e.id) ? null : asked().mayComeNext(e, topic),
      })
      const voteOf = (v: string) => votes.find(x => x.id === v)
      for (const by of [asked(), poorer]) {
        const own = proposeForPlace(by, votes)
        if (own === null) continue
        proposed++
        const answer = bytesToHex(own.answer), named = own.votes.map(v => voteOf(bytesToHex(v))!)
        expect(s.not.map(id)).not.toContain(answer)
        expect(named.map(v => v.entry)).toContain(answer)
        // Nothing else that may stand there can be final by what this voter was shown
        const shown = signers.map(voter => named.find(v => v.by === voter)?.entry ?? null)
        for (const other of [1, 2, 3, 4].map(id)) if (other !== answer && !s.not.some(x => id(x) === other)) expect(mayBeFinal(other, s.weights, shown, liars)).toBe(false)
        if (new Set(named.map(v => v.entry)).size > 1) contested++
        // Who has all of it finds it valid, and no other answer by the same votes
        expect(judgeForPlace(asked(), own, voteOf)).toEqual({ verdict: 'valid' })
        for (const other of [1, 2, 3, 4].map(id)) if (other !== answer) expect(judgeForPlace(asked(), { ...own, answer: hexToBytes(other) }, voteOf).verdict).toBe('invalid')
        // Who lacks something asks for exactly that, and says neither yes nor no
        const poor = judgeForPlace(poorer, own, voteOf), weightOf = (vs: readonly PlaceVote[]) => vs.reduce((sum, v) => sum + s.weights[signers.indexOf(v.by)]!, 0)
        // Once more than half of what is named is for one entry, the others don't matter
        const most = named.filter(v => 2 * weightOf(named.filter(w => w.entry === v.entry)) > weightOf(named))
        const lacks = new Set((most.length > 0 ? most : named).map(v => v.entry).filter(e => [...s.missing, ...s.unjudged].some(x => id(x) === e)))
        if (lacks.size === 0) expect(poor).toEqual({ verdict: 'valid' })
        else {
          if (poor.verdict !== 'wait') throw new Error('judged without what it lacks')
          expect(new Set([...poor.missing.entries, ...poor.missing.unjudged])).toEqual(lacks)
        }
        // A liar's second vote can't be named beside its first
        const twin = { ...named[0]!, id: id(250) }
        expect(judgeForPlace(asked(), { ...own, votes: [...own.votes, hexToBytes(twin.id)] }, v => v === twin.id ? twin : voteOf(v)).verdict).toBe('invalid')
        const without = judgeForPlace(asked(), own, v => v === named[0]!.id ? undefined : voteOf(v))
        expect(without).toMatchObject({ verdict: 'wait', missing: { votes: [named[0]!.id] } })
      }
    }), { numRuns: 3_000 })
    expect(proposed).toBeGreaterThan(500)
    expect(contested).toBeGreaterThan(200)
  })
})
